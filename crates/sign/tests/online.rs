//! Online revocation checking ([`pdfcraft_sign::online`]) over an in-memory transport: which
//! answers count (only those that verify), what they do to the verdict, and the request bounds.
//! No sockets: the fetcher here is a closure, so every case is deterministic.

use std::cell::RefCell;
use std::sync::Arc;

use pdfcraft_cos::Document;
use pdfcraft_sign::der::{self, Time, Tlv, tag};
use pdfcraft_sign::keys::DigestAlg;
use pdfcraft_sign::online::{self, FetchRequest, Limits, Outcome, RevocationFetcher};
use pdfcraft_sign::pkcs12::DigitalId;
use pdfcraft_sign::revocation::build_ocsp_request;
use pdfcraft_sign::x509::{Certificate, Name};
use pdfcraft_sign::{PrivateKey, SignOptions, SignatureInfo, Status, TrustStore, signatures};

// ── a small PKI ─────────────────────────────────────────────────────────────────────────────

struct Party {
    name: Name,
    key: PrivateKey,
    cert: Certificate,
}

fn year(y: u32) -> Time {
    Time { year: y, month: 6, day: 1, hour: 12, minute: 0, second: 0 }
}

fn ext(oid: &str, critical: bool, value: &[u8]) -> Vec<u8> {
    if critical { der::seq(&[&der::oid(oid), &der::boolean(true), &der::octets(value)]) } else { der::seq(&[&der::oid(oid), &der::octets(value)]) }
}

fn basic_constraints(ca: bool) -> Vec<u8> {
    ext("2.5.29.19", true, &if ca { der::seq(&[&der::boolean(true)]) } else { der::seq(&[]) })
}

fn key_usage(bits: u8) -> Vec<u8> {
    ext("2.5.29.15", true, &der::tlv(tag::BIT_STRING, &[1, bits]))
}

fn eku(oid: &str) -> Vec<u8> {
    ext("2.5.29.37", false, &der::seq(&[&der::oid(oid)]))
}

/// Authority Information Access with these OCSP responders.
fn aia(urls: &[&str]) -> Vec<u8> {
    let items: Vec<Vec<u8>> = urls.iter().map(|u| der::seq(&[&der::oid("1.3.6.1.5.5.7.48.1"), &der::tlv(tag::ctx_prim(6), u.as_bytes())])).collect();
    let refs: Vec<&[u8]> = items.iter().map(Vec::as_slice).collect();
    ext("1.3.6.1.5.5.7.1.1", false, &der::seq(&refs))
}

/// CRL distribution points, one full-name URI each.
fn crldp(urls: &[&str]) -> Vec<u8> {
    let items: Vec<Vec<u8>> =
        urls.iter().map(|u| der::seq(&[&der::tlv(tag::ctx(0), &der::tlv(tag::ctx(0), &der::tlv(tag::ctx_prim(6), u.as_bytes())))])).collect();
    let refs: Vec<&[u8]> = items.iter().map(Vec::as_slice).collect();
    ext("2.5.29.31", false, &der::seq(&refs))
}

fn issue(cn: &str, serial: u8, issuer: Option<&Party>, extensions: &[Vec<u8>]) -> Party {
    let key = PrivateKey::generate_p256().unwrap();
    let name = Name::build(cn, "", "Online Revocation Tests", "", "US");
    let signer = issuer.map_or(&key, |i| &i.key);
    let issuer_name = issuer.map_or(&name, |i| &i.name);
    let alg = signer.preferred_digest();
    let sig_alg = signer.signature_algorithm(alg);
    let exts: Vec<&[u8]> = extensions.iter().map(Vec::as_slice).collect();
    let tbs = der::seq(&[
        &der::explicit(0, &der::int(2)),
        &der::uint(&[serial]),
        &sig_alg,
        &issuer_name.raw,
        &der::seq(&[&year(2020).encode(), &year(2040).encode()]),
        &name.raw,
        &key.public_key().spki(),
        &der::explicit(3, &der::seq(&exts)),
    ]);
    let signature = signer.sign(alg, &tbs).unwrap();
    let cert = Certificate::parse(&der::seq(&[&tbs, &sig_alg, &der::bit_string(&signature)])).unwrap();
    Party { name, key, cert }
}

fn root() -> Party {
    issue("Online Test Root", 1, None, &[basic_constraints(true), key_usage(0x06)])
}

fn signer_under(ca: &Party, ocsp: &[&str], crl: &[&str]) -> Party {
    issue("Online Test Signer", 42, Some(ca), &[basic_constraints(false), key_usage(0xC0), aia(ocsp), crldp(crl)])
}

fn fixture() -> Vec<u8> {
    std::fs::read(format!("{}/tests/data/openssl-signed.pdf", env!("CARGO_MANIFEST_DIR"))).unwrap()
}

/// Sign the fixture with `leaf` (embedding `chain`) and validate it trusting `anchors`; the
/// signer's certificate comes back too.
fn refs(u: &[String]) -> Vec<&str> {
    u.iter().map(String::as_str).collect()
}

fn signed_info(leaf: Party, chain: Vec<Certificate>, anchors: Vec<Certificate>) -> (SignatureInfo, TrustStore, Certificate) {
    let cert = leaf.cert.clone();
    let id = DigitalId { key: leaf.key, certificate: leaf.cert, chain, friendly_name: None };
    let doc = Document::open(Arc::new(fixture())).unwrap();
    let opts = SignOptions { page: 0, rect: None, date: "D:20260601120000Z".into(), ..SignOptions::default() };
    let signed = pdfcraft_sign::sign(&doc, &id, &opts).unwrap();
    let trust = TrustStore { certs: anchors, ..TrustStore::default() };
    let info = signatures(&Document::open(Arc::new(signed.clone())).unwrap(), &signed, &trust).into_iter().rfind(|s| s.signed).unwrap();
    (info, trust, cert)
}

fn now() -> Time {
    Time::from_unix(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64)
}

// ── responses ───────────────────────────────────────────────────────────────────────────────

#[derive(Clone, Copy)]
enum Says {
    Good,
    Revoked,
}

/// The nonce extension's `extnValue` contents in an OCSP request, if any.
fn request_nonce(body: &[u8]) -> Option<Vec<u8>> {
    let req = Tlv::parse_all(body).ok()?.children().ok()?;
    let tbs = req.first()?.children().ok()?;
    let exts = tbs.iter().find(|t| t.tag == tag::ctx(2))?.inner().ok()?.children().ok()?;
    exts.iter().find_map(|e| {
        let p = e.children().ok()?;
        (p.first()?.oid().ok()? == "1.3.6.1.5.5.7.48.1.2").then(|| p.get(1).map(|v| v.value.to_vec()))?
    })
}

struct OcspSpec<'a> {
    /// Who signs: the issuer itself, or a delegated responder (embedded).
    signer: &'a Party,
    delegated: bool,
    says: Says,
    this: Time,
    next: Option<Time>,
    /// The nonce `extnValue` to echo.
    nonce: Option<Vec<u8>>,
}

fn ocsp_response(cert: &Certificate, issuer: &Certificate, s: &OcspSpec<'_>) -> Vec<u8> {
    let cert_id = der::seq(&[
        &DigestAlg::Sha1.algorithm(),
        &der::octets(&DigestAlg::Sha1.digest(&[&cert.issuer.raw])),
        &der::octets(&DigestAlg::Sha1.digest(&[&issuer.public_key.key_bits()])),
        &der::uint(&cert.serial),
    ]);
    let status = match s.says {
        Says::Good => der::tlv(tag::ctx_prim(0), &[]),
        Says::Revoked => der::tlv(tag::ctx(1), &year(2026).add_seconds(86_400 * 30).encode()),
    };
    let mut single = vec![cert_id, status, s.this.encode()];
    if let Some(n) = s.next {
        single.push(der::tlv(tag::ctx(0), &n.encode()));
    }
    let refs: Vec<&[u8]> = single.iter().map(Vec::as_slice).collect();
    let single = der::seq(&refs);
    let mut tbs = vec![der::tlv(tag::ctx(1), &s.signer.cert.subject.raw), s.this.encode(), der::seq(&[&single])];
    if let Some(n) = &s.nonce {
        let e = der::seq(&[&der::oid("1.3.6.1.5.5.7.48.1.2"), &der::octets(n)]);
        tbs.push(der::explicit(1, &der::seq(&[&e])));
    }
    let refs: Vec<&[u8]> = tbs.iter().map(Vec::as_slice).collect();
    let tbs = der::seq(&refs);
    let alg = s.signer.key.signature_algorithm(DigestAlg::Sha256);
    let sig = s.signer.key.sign(DigestAlg::Sha256, &tbs).unwrap();
    let basic = if s.delegated {
        der::seq(&[&tbs, &alg, &der::bit_string(&sig), &der::explicit(0, &der::seq(&[&s.signer.cert.raw]))])
    } else {
        der::seq(&[&tbs, &alg, &der::bit_string(&sig)])
    };
    der::seq(&[&der::tlv(0x0A, &[0]), &der::explicit(0, &der::seq(&[&der::oid("1.3.6.1.5.5.7.48.1.1"), &der::octets(&basic)]))])
}

fn crl(issuer: &Party, revoked: Option<&Certificate>, this: Time, next: Time) -> Vec<u8> {
    let alg = issuer.key.signature_algorithm(DigestAlg::Sha256);
    let mut tbs = vec![der::int(1), alg.clone(), issuer.cert.subject.raw.clone(), this.encode(), next.encode()];
    if let Some(c) = revoked {
        tbs.push(der::seq(&[&der::seq(&[&der::uint(&c.serial), &year(2026).encode()])]));
    }
    let refs: Vec<&[u8]> = tbs.iter().map(Vec::as_slice).collect();
    let tbs = der::seq(&refs);
    let sig = issuer.key.sign(DigestAlg::Sha256, &tbs).unwrap();
    der::seq(&[&tbs, &alg, &der::bit_string(&sig)])
}

/// A transport that answers from a closure and records every URL it was asked for.
struct Mock<F: Fn(&FetchRequest<'_>) -> Result<Vec<u8>, String>> {
    answer: F,
    calls: RefCell<Vec<String>>,
}

impl<F: Fn(&FetchRequest<'_>) -> Result<Vec<u8>, String>> RevocationFetcher for Mock<F> {
    fn fetch(&self, request: &FetchRequest<'_>) -> Result<Vec<u8>, String> {
        self.calls.borrow_mut().push(request.url().to_string());
        (self.answer)(request)
    }
}

fn mock<F: Fn(&FetchRequest<'_>) -> Result<Vec<u8>, String>>(answer: F) -> Mock<F> {
    Mock { answer, calls: RefCell::new(Vec::new()) }
}

const OCSP: &str = "http://ocsp.ca.test/";
const CRL: &str = "http://crl.ca.test/ca.crl";

fn window() -> (Time, Option<Time>) {
    (now().add_seconds(-60), Some(now().add_seconds(3600)))
}

// ── tests ───────────────────────────────────────────────────────────────────────────────────

#[test]
fn a_good_ocsp_answer_is_reported_and_kept_as_evidence() {
    let ca = root();
    let leaf = signer_under(&ca, &[OCSP], &[CRL]);
    let (mut info, trust, leaf) = signed_info(leaf, vec![], vec![ca.cert.clone()]);
    assert_eq!(info.status, Status::Valid, "{:?}", info.details);
    assert!(info.details.iter().any(|d| d.starts_with("Revocation was not checked")));
    assert_eq!(online::planned_urls(&info, &trust, &Limits::default()), [OCSP, CRL]);
    let (this, next) = window();
    let fetcher = mock(|r| match r {
        FetchRequest::Ocsp { body, .. } => {
            Ok(ocsp_response(&leaf, &ca.cert, &OcspSpec { signer: &ca, delegated: false, says: Says::Good, this, next, nonce: request_nonce(body) }))
        }
        FetchRequest::Crl { .. } => panic!("the CRL is only a fallback"),
    });
    let check = online::check(&info, &trust, &fetcher, now(), &Limits::default());
    assert_eq!(check.outcome, Outcome::Good, "{check:?}");
    assert_eq!(*fetcher.calls.borrow(), [OCSP]);
    assert_eq!(check.evidence.ocsps.len(), 1);
    assert_eq!(check.certificates[0].source.as_deref(), Some("OCSP http://ocsp.ca.test/"));
    online::apply(&mut info, &check);
    assert_eq!(info.status, Status::Valid);
    assert!(!info.details.iter().any(|d| d.starts_with("Revocation was not checked")), "{:?}", info.details);
    let line = info.details.iter().find(|d| d.starts_with("Revocation checked online at ")).unwrap();
    assert!(line.contains(": good"), "{line}");
}

#[test]
fn a_verified_revocation_makes_the_signature_invalid() {
    let ca = root();
    let leaf = signer_under(&ca, &[OCSP], &[]);
    let (mut info, trust, leaf) = signed_info(leaf, vec![], vec![ca.cert.clone()]);
    let (this, next) = window();
    let fetcher = mock(|r| {
        let FetchRequest::Ocsp { body, .. } = r else { unreachable!() };
        Ok(ocsp_response(&leaf, &ca.cert, &OcspSpec { signer: &ca, delegated: false, says: Says::Revoked, this, next, nonce: request_nonce(body) }))
    });
    let check = online::check(&info, &trust, &fetcher, now(), &Limits::default());
    assert!(matches!(check.outcome, Outcome::Revoked { .. }), "{check:?}");
    online::apply(&mut info, &check);
    assert_eq!(info.status, Status::Invalid);
    let line = info.details.iter().find(|d| d.starts_with("Revocation checked online at ")).unwrap();
    assert!(line.contains(": revoked") && line.contains("Online Test Signer"), "{line}");
}

#[test]
fn a_crl_is_the_fallback_when_ocsp_gives_nothing_usable() {
    let ca = root();
    let leaf = signer_under(&ca, &[OCSP], &[CRL]);
    let (info, trust, leaf) = signed_info(leaf, vec![], vec![ca.cert.clone()]);
    let (this, next) = window();
    let fetcher = mock(|r| match r {
        FetchRequest::Ocsp { .. } => Ok(b"<html>not an OCSP response</html>".to_vec()),
        FetchRequest::Crl { .. } => Ok(crl(&ca, None, this, next.unwrap())),
    });
    let check = online::check(&info, &trust, &fetcher, now(), &Limits::default());
    assert_eq!(check.outcome, Outcome::Good, "{check:?}");
    assert_eq!(*fetcher.calls.borrow(), [OCSP, CRL]);
    assert!(check.evidence.ocsps.is_empty(), "the malformed answer is discarded");
    assert_eq!(check.evidence.crls.len(), 1);
    assert!(check.certificates[0].notes[0].starts_with("OCSP http://ocsp.ca.test/: unusable response"), "{check:?}");
    // A revoking CRL invalidates.
    let fetcher = mock(|r| match r {
        FetchRequest::Ocsp { .. } => Err("connection refused".into()),
        FetchRequest::Crl { .. } => Ok(crl(&ca, Some(&leaf), this, next.unwrap())),
    });
    assert!(matches!(online::check(&info, &trust, &fetcher, now(), &Limits::default()).outcome, Outcome::Revoked { .. }));
}

#[test]
fn malformed_oversized_and_failed_answers_leave_the_status_unknown() {
    let ca = root();
    let leaf = signer_under(&ca, &[OCSP], &[CRL]);
    let (mut info, trust, _) = signed_info(leaf, vec![], vec![ca.cert.clone()]);
    for answer in [Ok(Vec::new()), Ok(vec![0x30; 3 * 1024 * 1024]), Ok(b"\x30\x03\x0a\x01\x00".to_vec()), Err("timed out".to_string())] {
        let fetcher = mock(|_| answer.clone());
        let check = online::check(&info, &trust, &fetcher, now(), &Limits::default());
        assert!(matches!(&check.outcome, Outcome::Unknown(_)), "{check:?}");
        assert!(check.evidence.ocsps.is_empty() && check.evidence.crls.is_empty(), "nothing unverified is kept");
    }
    // A CRL from the right issuer that is out of date doesn't count either.
    let fetcher = mock(|r| match r {
        FetchRequest::Ocsp { .. } => Err("refused".into()),
        FetchRequest::Crl { .. } => Ok(crl(&ca, None, year(2024), year(2025))),
    });
    let check = online::check(&info, &trust, &fetcher, now(), &Limits::default());
    let Outcome::Unknown(why) = &check.outcome else { panic!("{check:?}") };
    assert!(why.contains("out of date"), "{why}");
    online::apply(&mut info, &check);
    assert_eq!(info.status, Status::Valid, "unknown doesn't change the verdict");
    assert!(info.details.iter().any(|d| d.starts_with("Revocation checked online at ") && d.contains(": unknown (")), "{:?}", info.details);
}

#[test]
fn an_untrusted_responder_is_unknown_never_good() {
    let ca = root();
    let leaf = signer_under(&ca, &[OCSP], &[]);
    let (info, trust, leaf) = signed_info(leaf, vec![], vec![ca.cert.clone()]);
    let (this, next) = window();
    // A stranger signs a "good" answer naming itself as the responder.
    let stranger = issue("Stranger", 7, None, &[basic_constraints(true), key_usage(0x06)]);
    // A responder issued by the CA but without the OCSP-signing purpose.
    let no_eku = issue("No EKU Responder", 8, Some(&ca), &[basic_constraints(false), key_usage(0x80)]);
    // A responder with the purpose, but issued by the stranger.
    let wrong_issuer = issue("Wrong Issuer Responder", 9, Some(&stranger), &[basic_constraints(false), key_usage(0x80), eku("1.3.6.1.5.5.7.3.9")]);
    for responder in [&stranger, &no_eku, &wrong_issuer] {
        let fetcher = mock(|r| {
            let FetchRequest::Ocsp { body, .. } = r else { unreachable!() };
            Ok(ocsp_response(
                &leaf,
                &ca.cert,
                &OcspSpec { signer: responder, delegated: true, says: Says::Good, this, next, nonce: request_nonce(body) },
            ))
        });
        let check = online::check(&info, &trust, &fetcher, now(), &Limits::default());
        assert!(matches!(&check.outcome, Outcome::Unknown(why) if why.contains("untrusted responder")), "{check:?}");
        assert!(check.evidence.ocsps.is_empty());
    }
    // A proper delegated responder is accepted.
    let delegate = issue("Delegated Responder", 10, Some(&ca), &[basic_constraints(false), key_usage(0x80), eku("1.3.6.1.5.5.7.3.9")]);
    let fetcher = mock(|r| {
        let FetchRequest::Ocsp { body, .. } = r else { unreachable!() };
        Ok(ocsp_response(&leaf, &ca.cert, &OcspSpec { signer: &delegate, delegated: true, says: Says::Good, this, next, nonce: request_nonce(body) }))
    });
    assert_eq!(online::check(&info, &trust, &fetcher, now(), &Limits::default()).outcome, Outcome::Good);
}

#[test]
fn a_wrong_nonce_or_a_stale_answer_is_unknown() {
    let ca = root();
    let leaf = signer_under(&ca, &[OCSP], &[]);
    let (info, trust, leaf) = signed_info(leaf, vec![], vec![ca.cert.clone()]);
    let (this, next) = window();
    let wrong = mock(|_| {
        Ok(ocsp_response(
            &leaf,
            &ca.cert,
            &OcspSpec { signer: &ca, delegated: false, says: Says::Good, this, next, nonce: Some(der::octets(b"replayed")) },
        ))
    });
    let check = online::check(&info, &trust, &wrong, now(), &Limits::default());
    assert!(matches!(&check.outcome, Outcome::Unknown(why) if why.contains("nonce")), "{check:?}");
    // No nonce and no nextUpdate: fine when fresh, refused when old.
    let fresh =
        mock(|_| Ok(ocsp_response(&leaf, &ca.cert, &OcspSpec { signer: &ca, delegated: false, says: Says::Good, this, next: None, nonce: None })));
    assert_eq!(online::check(&info, &trust, &fresh, now(), &Limits::default()).outcome, Outcome::Good);
    let old = now().add_seconds(-3 * 86_400);
    let stale = mock(|_| {
        Ok(ocsp_response(&leaf, &ca.cert, &OcspSpec { signer: &ca, delegated: false, says: Says::Good, this: old, next: None, nonce: None }))
    });
    let check = online::check(&info, &trust, &stale, now(), &Limits::default());
    assert!(matches!(&check.outcome, Outcome::Unknown(why) if why.contains("stale")), "{check:?}");
    // A responder clock a minute ahead is tolerated.
    let ahead = now().add_seconds(60);
    let skewed = mock(|r| {
        let FetchRequest::Ocsp { body, .. } = r else { unreachable!() };
        Ok(ocsp_response(
            &leaf,
            &ca.cert,
            &OcspSpec { signer: &ca, delegated: false, says: Says::Good, this: ahead, next, nonce: request_nonce(body) },
        ))
    });
    assert_eq!(online::check(&info, &trust, &skewed, now(), &Limits::default()).outcome, Outcome::Good);
}

#[test]
fn good_answers_for_an_untrusted_chain_stay_unknown_but_a_revocation_still_counts() {
    let ca = root();
    let leaf = signer_under(&ca, &[OCSP], &[]);
    // The CA is embedded but not trusted.
    let (mut info, trust, leaf) = signed_info(leaf, vec![ca.cert.clone()], vec![]);
    assert_eq!(info.status, Status::Unknown);
    let (this, next) = window();
    let good = mock(|r| {
        let FetchRequest::Ocsp { body, .. } = r else { unreachable!() };
        Ok(ocsp_response(&leaf, &ca.cert, &OcspSpec { signer: &ca, delegated: false, says: Says::Good, this, next, nonce: request_nonce(body) }))
    });
    let check = online::check(&info, &trust, &good, now(), &Limits::default());
    assert!(matches!(&check.outcome, Outcome::Unknown(why) if why.contains("not trusted")), "{check:?}");
    let revoked = mock(|r| {
        let FetchRequest::Ocsp { body, .. } = r else { unreachable!() };
        Ok(ocsp_response(&leaf, &ca.cert, &OcspSpec { signer: &ca, delegated: false, says: Says::Revoked, this, next, nonce: request_nonce(body) }))
    });
    let check = online::check(&info, &trust, &revoked, now(), &Limits::default());
    online::apply(&mut info, &check);
    assert_eq!(info.status, Status::Invalid);
}

#[test]
fn requests_are_capped_per_certificate_and_per_check() {
    let ca = root();
    let urls = |kind: &str| -> Vec<String> { (0..6).map(|i| format!("http://{kind}{i}.test/")).collect() };
    let (mid_ocsp, mid_crl, leaf_ocsp, leaf_crl) = (urls("mo"), urls("mc"), urls("lo"), urls("lc"));
    let mid =
        issue("Online Test Intermediate", 2, Some(&ca), &[basic_constraints(true), key_usage(0x06), aia(&refs(&mid_ocsp)), crldp(&refs(&mid_crl))]);
    let leaf = signer_under(&mid, &refs(&leaf_ocsp), &refs(&leaf_crl));
    let (info, trust, _) = signed_info(leaf, vec![mid.cert.clone()], vec![ca.cert.clone()]);
    assert_eq!(info.chain.len(), 3);
    let fetcher = mock(|_| Err("refused".into()));
    let check = online::check(&info, &trust, &fetcher, now(), &Limits::default());
    // Two OCSP and two CRL URLs per certificate, two certificates: 8, the default cap.
    assert_eq!(
        *fetcher.calls.borrow(),
        [
            "http://lo0.test/",
            "http://lo1.test/",
            "http://lc0.test/",
            "http://lc1.test/",
            "http://mo0.test/",
            "http://mo1.test/",
            "http://mc0.test/",
            "http://mc1.test/"
        ]
    );
    assert_eq!(check.contacted.len(), 8);
    assert_eq!(online::planned_urls(&info, &trust, &Limits::default()), *fetcher.calls.borrow());
    let fetcher = mock(|_| Err("refused".into()));
    let limits = Limits { max_requests: 3, ..Limits::default() };
    let check = online::check(&info, &trust, &fetcher, now(), &limits);
    assert_eq!(fetcher.calls.borrow().len(), 3);
    assert!(matches!(&check.certificates[1].outcome, Outcome::Unknown(why) if why.contains("limit of 3 requests")), "{check:?}");
    assert_eq!(online::planned_urls(&info, &trust, &limits).len(), 3);
}

#[test]
fn nothing_to_check_is_unknown_without_any_request() {
    let ca = root();
    let leaf = issue("No Locations", 43, Some(&ca), &[basic_constraints(false), key_usage(0xC0)]);
    let (info, trust, _) = signed_info(leaf, vec![], vec![ca.cert.clone()]);
    let fetcher = mock(|_| panic!("no request expected"));
    let check = online::check(&info, &trust, &fetcher, now(), &Limits::default());
    assert!(matches!(&check.outcome, Outcome::Unknown(why) if why.contains("names no OCSP responder")), "{check:?}");
    // A self-signed signer has no issuer to ask about it.
    let lone = issue("Lone Signer", 44, None, &[basic_constraints(false), key_usage(0xC0), aia(&[OCSP])]);
    let (info, trust, _) = signed_info(lone, vec![], vec![]);
    assert!(online::planned_urls(&info, &trust, &Limits::default()).is_empty());
    assert!(matches!(online::check(&info, &trust, &fetcher, now(), &Limits::default()).outcome, Outcome::Unknown(_)));
}

#[test]
fn the_ocsp_request_names_the_certificate_and_carries_the_nonce() {
    let ca = root();
    let leaf = signer_under(&ca, &[OCSP], &[]);
    let body = build_ocsp_request(&leaf.cert, &ca.cert, Some(b"0123456789abcdef"));
    assert_eq!(request_nonce(&body), Some(der::octets(b"0123456789abcdef")));
    let req = Tlv::parse_all(&body).unwrap().children().unwrap();
    let tbs = req[0].children().unwrap();
    let cert_id = tbs[0].children().unwrap()[0].children().unwrap()[0].children().unwrap();
    assert_eq!(cert_id[0].children().unwrap()[0].oid().unwrap(), "1.3.14.3.2.26");
    assert_eq!(cert_id[1].value, DigestAlg::Sha1.digest(&[&leaf.cert.issuer.raw]).as_slice());
    assert_eq!(cert_id[2].value, DigestAlg::Sha1.digest(&[&ca.cert.public_key.key_bits()]).as_slice());
    assert_eq!(cert_id[3].uint_bytes(), [42]);
    assert_eq!(request_nonce(&build_ocsp_request(&leaf.cert, &ca.cert, None)), None);
}
