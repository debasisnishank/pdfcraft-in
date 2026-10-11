//! `sign_check_revocation` end to end against in-process OCSP/CRL responders on the loopback.
//! Loopback is reachable only through the test-only `Policy::allow_loopback`; in the normal
//! policy the same responders must never see a request. Name resolution is a fixed table, so
//! nothing here touches real DNS or the internet.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use pdfcraft_engine::sign::der::{self, Time, Tlv, tag};
use pdfcraft_engine::sign::keys::DigestAlg;
use pdfcraft_engine::sign::online::{FetchRequest, RevocationFetcher};
use pdfcraft_engine::sign::pkcs12::DigitalId;
use pdfcraft_engine::sign::x509::{Certificate, Name};
use pdfcraft_engine::sign::{PrivateKey, SignOptions};
use serde_json::{Value, json};

use crate::net::{self, Online, Policy, Resolve};
use crate::{Automation, Content};

// ── a loopback responder ────────────────────────────────────────────────────────────────────

type Handler = dyn Fn(&str, &str, &[u8]) -> Vec<u8> + Send + Sync;

/// An HTTP server on 127.0.0.1 answering every request with `handler(method, path, body)`
/// (the full raw response), counting requests.
struct Responder {
    port: u16,
    hits: Arc<AtomicUsize>,
}

fn responder(handler: Arc<Handler>) -> Responder {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = hits.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            counter.fetch_add(1, Ordering::SeqCst);
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            let head_end = loop {
                if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break i;
                }
                match stream.read(&mut chunk) {
                    Ok(0) | Err(_) => break buf.len(),
                    Ok(n) => buf.extend_from_slice(&chunk[..n]),
                }
            };
            let head = String::from_utf8_lossy(&buf[..head_end.min(buf.len())]).into_owned();
            let length: usize =
                head.lines().find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse().unwrap_or(0))).unwrap_or(0);
            while buf.len() < head_end + 4 + length {
                match stream.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => buf.extend_from_slice(&chunk[..n]),
                }
            }
            let body = buf.get(head_end + 4..).unwrap_or_default();
            let mut first = head.lines().next().unwrap_or_default().split(' ');
            let (method, path) = (first.next().unwrap_or_default().to_string(), first.next().unwrap_or_default().to_string());
            let _ = stream.write_all(&handler(&method, &path, body));
        }
    });
    Responder { port, hits }
}

fn ok(content_type: &str, body: &[u8]) -> Vec<u8> {
    let mut r =
        format!("HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).into_bytes();
    r.extend_from_slice(body);
    r
}

// ── a small PKI ─────────────────────────────────────────────────────────────────────────────

struct Party {
    name: Name,
    key: PrivateKey,
    cert: Certificate,
}

fn year(y: u32) -> Time {
    Time { year: y, month: 6, day: 1, hour: 12, minute: 0, second: 0 }
}

fn now() -> Time {
    Time::from_unix(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64)
}

fn ext(oid: &str, value: &[u8]) -> Vec<u8> {
    der::seq(&[&der::oid(oid), &der::octets(value)])
}

fn issue(cn: &str, serial: u8, issuer: Option<&Party>, ocsp: &[String], crl: &[String]) -> Party {
    let key = PrivateKey::generate_p256().unwrap();
    let name = Name::build(cn, "", "PdfCraft Online Tests", "", "US");
    let signer = issuer.map_or(&key, |i| &i.key);
    let issuer_name = issuer.map_or(&name, |i| &i.name);
    let alg = signer.preferred_digest();
    let sig_alg = signer.signature_algorithm(alg);
    let ca = issuer.is_none();
    let mut exts = vec![
        der::seq(&[&der::oid("2.5.29.19"), &der::boolean(true), &der::octets(&if ca { der::seq(&[&der::boolean(true)]) } else { der::seq(&[]) })]),
        der::seq(&[&der::oid("2.5.29.15"), &der::boolean(true), &der::octets(&der::tlv(tag::BIT_STRING, &[1, if ca { 0x06 } else { 0xC0 }]))]),
    ];
    if !ocsp.is_empty() {
        let items: Vec<Vec<u8>> =
            ocsp.iter().map(|u| der::seq(&[&der::oid("1.3.6.1.5.5.7.48.1"), &der::tlv(tag::ctx_prim(6), u.as_bytes())])).collect();
        let refs: Vec<&[u8]> = items.iter().map(Vec::as_slice).collect();
        exts.push(ext("1.3.6.1.5.5.7.1.1", &der::seq(&refs)));
    }
    if !crl.is_empty() {
        let items: Vec<Vec<u8>> =
            crl.iter().map(|u| der::seq(&[&der::tlv(tag::ctx(0), &der::tlv(tag::ctx(0), &der::tlv(tag::ctx_prim(6), u.as_bytes())))])).collect();
        let refs: Vec<&[u8]> = items.iter().map(Vec::as_slice).collect();
        exts.push(ext("2.5.29.31", &der::seq(&refs)));
    }
    let ext_refs: Vec<&[u8]> = exts.iter().map(Vec::as_slice).collect();
    let tbs = der::seq(&[
        &der::explicit(0, &der::int(2)),
        &der::uint(&[serial]),
        &sig_alg,
        &issuer_name.raw,
        &der::seq(&[&year(2020).encode(), &year(2040).encode()]),
        &name.raw,
        &key.public_key().spki(),
        &der::explicit(3, &der::seq(&ext_refs)),
    ]);
    let signature = signer.sign(alg, &tbs).unwrap();
    let cert = Certificate::parse(&der::seq(&[&tbs, &sig_alg, &der::bit_string(&signature)])).unwrap();
    Party { name, key, cert }
}

/// The nonce extension's `extnValue` contents in an OCSP request.
fn request_nonce(body: &[u8]) -> Option<Vec<u8>> {
    let req = Tlv::parse_all(body).ok()?.children().ok()?;
    let tbs = req.first()?.children().ok()?;
    let exts = tbs.iter().find(|t| t.tag == tag::ctx(2))?.inner().ok()?.children().ok()?;
    exts.iter().find_map(|e| {
        let p = e.children().ok()?;
        (p.first()?.oid().ok()? == "1.3.6.1.5.5.7.48.1.2").then(|| p.get(1).map(|v| v.value.to_vec()))?
    })
}

/// An OCSP response from `ca` about `cert`: good, or revoked.
fn ocsp_response(ca: &Party, cert: &Certificate, revoked: bool, nonce: Option<Vec<u8>>) -> Vec<u8> {
    let cert_id = der::seq(&[
        &DigestAlg::Sha1.algorithm(),
        &der::octets(&DigestAlg::Sha1.digest(&[&cert.issuer.raw])),
        &der::octets(&DigestAlg::Sha1.digest(&[&ca.cert.public_key.key_bits()])),
        &der::uint(&cert.serial),
    ]);
    let status = if revoked { der::tlv(tag::ctx(1), &year(2026).encode()) } else { der::tlv(tag::ctx_prim(0), &[]) };
    let this = now().add_seconds(-60);
    let single = der::seq(&[&cert_id, &status, &this.encode(), &der::tlv(tag::ctx(0), &now().add_seconds(3600).encode())]);
    let mut tbs = vec![der::tlv(tag::ctx(1), &ca.cert.subject.raw), this.encode(), der::seq(&[&single])];
    if let Some(n) = nonce {
        tbs.push(der::explicit(1, &der::seq(&[&der::seq(&[&der::oid("1.3.6.1.5.5.7.48.1.2"), &der::octets(&n)])])));
    }
    let refs: Vec<&[u8]> = tbs.iter().map(Vec::as_slice).collect();
    let tbs = der::seq(&refs);
    let alg = ca.key.signature_algorithm(DigestAlg::Sha256);
    let sig = ca.key.sign(DigestAlg::Sha256, &tbs).unwrap();
    let basic = der::seq(&[&tbs, &alg, &der::bit_string(&sig)]);
    der::seq(&[&der::tlv(0x0A, &[0]), &der::explicit(0, &der::seq(&[&der::oid("1.3.6.1.5.5.7.48.1.1"), &der::octets(&basic)]))])
}

/// A CRL from `ca`, revoking `revoked` if given.
fn crl(ca: &Party, revoked: Option<&Certificate>) -> Vec<u8> {
    let alg = ca.key.signature_algorithm(DigestAlg::Sha256);
    let mut tbs = vec![der::int(1), alg.clone(), ca.cert.subject.raw.clone(), now().add_seconds(-60).encode(), now().add_seconds(86_400).encode()];
    if let Some(c) = revoked {
        tbs.push(der::seq(&[&der::seq(&[&der::uint(&c.serial), &year(2026).encode()])]));
    }
    let refs: Vec<&[u8]> = tbs.iter().map(Vec::as_slice).collect();
    let tbs = der::seq(&refs);
    let sig = ca.key.sign(DigestAlg::Sha256, &tbs).unwrap();
    der::seq(&[&tbs, &alg, &der::bit_string(&sig)])
}

// ── the setup ───────────────────────────────────────────────────────────────────────────────

/// Fixed name resolution: what a (possibly hostile) name server would answer.
struct Table(HashMap<String, Vec<std::net::IpAddr>>);

impl Resolve for Table {
    fn resolve(&self, host: &str, port: u16) -> std::io::Result<Vec<SocketAddr>> {
        self.0
            .get(host)
            .map(|ips| ips.iter().map(|ip| SocketAddr::new(*ip, port)).collect())
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "unknown host (test table)"))
    }
}

fn table(entries: &[(&str, &[&str])]) -> Arc<Table> {
    Arc::new(Table(entries.iter().map(|(h, ips)| (h.to_string(), ips.iter().map(|i| i.parse().unwrap()).collect())).collect()))
}

fn test_online(allow_loopback: bool, resolver: Arc<Table>) -> Online {
    Online { policy: Policy { allow_loopback, ..Policy::default() }, resolver }
}

/// How the CA's responder behaves.
#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Good,
    Revoked,
    /// Garbage for OCSP and CRL alike.
    Garbage,
    /// A declared body over the size cap.
    Oversized,
    /// A body streamed past the size cap without a length.
    Endless,
    /// A redirect to another loopback port.
    Redirect,
    /// A good answer signed by a key that isn't the CA's.
    Untrusted,
}

/// What the responder answers with, filled in once the certificates exist.
struct State {
    ca: Party,
    stranger: Party,
    cert: Certificate,
}

struct Fixture {
    a: Automation,
    doc: u64,
    responder: Responder,
    _dir: tempdir::Dir,
}

/// A loopback responder for a CA, a signer certificate naming it (OCSP and CRL URLs on its port,
/// plus `extra_ocsp` first), a document signed with it open in a session that trusts the CA.
fn fixture(mode: Mode, extra_ocsp: &[String]) -> Fixture {
    let state: Arc<Mutex<Option<State>>> = Arc::new(Mutex::new(None));
    let shared = state.clone();
    let responder = responder(Arc::new(move |method: &str, _path: &str, body: &[u8]| {
        let guard = shared.lock().unwrap();
        let st = guard.as_ref().unwrap();
        match mode {
            Mode::Garbage => ok("application/octet-stream", b"\x30\x82\xff\xff not DER at all"),
            Mode::Oversized => b"HTTP/1.1 200 OK\r\nContent-Length: 3000000\r\n\r\n0".to_vec(),
            Mode::Endless => [b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n".as_slice(), &vec![0x30; 3 * 1024 * 1024]].concat(),
            Mode::Redirect => b"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1/\r\nContent-Length: 0\r\n\r\n".to_vec(),
            Mode::Untrusted => ok("application/ocsp-response", &ocsp_response(&st.stranger, &st.cert, false, request_nonce(body))),
            Mode::Good | Mode::Revoked => match method {
                "POST" => ok("application/ocsp-response", &ocsp_response(&st.ca, &st.cert, mode == Mode::Revoked, request_nonce(body))),
                _ => ok("application/pkix-crl", &crl(&st.ca, (mode == Mode::Revoked).then_some(&st.cert))),
            },
        }
    }));
    let ca = issue("Loopback Test CA", 1, None, &[], &[]);
    let ocsp: Vec<String> = extra_ocsp.iter().cloned().chain([format!("http://127.0.0.1:{}/ocsp", responder.port)]).collect();
    let leaf = issue("Loopback Test Signer", 42, Some(&ca), &ocsp, &[format!("http://127.0.0.1:{}/ca.crl", responder.port)]);
    let cert = leaf.cert.clone();
    let id = DigitalId { key: leaf.key, certificate: leaf.cert, chain: vec![], friendly_name: None };
    let fixture = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/../sign/tests/data/openssl-signed.pdf")).unwrap();
    let doc = pdfcraft_cos::Document::open(Arc::new(fixture)).unwrap();
    let opts = SignOptions { page: 0, rect: None, date: "D:20260601120000Z".into(), ..SignOptions::default() };
    let signed = pdfcraft_engine::sign::sign(&doc, &id, &opts).unwrap();
    let dir = tempdir::Dir::new();
    let path = dir.path.join("signed.pdf");
    std::fs::write(&path, &signed).unwrap();
    let mut a = Automation::new().with_root(&dir.path).unwrap();
    a.session.set_trusted_certificates(vec![ca.cert.clone()]);
    let stranger = issue("Loopback Test CA", 1, None, &[], &[]);
    *state.lock().unwrap() = Some(State { ca, stranger, cert });
    let opened = json_of(a.call("doc_open", &json!({ "path": "signed.pdf" })).unwrap());
    let doc = opened["doc"].as_u64().unwrap();
    Fixture { a, doc, responder, _dir: dir }
}

mod tempdir {
    /// A fresh directory under the system temp dir, removed on drop.
    pub struct Dir {
        pub path: std::path::PathBuf,
    }
    impl Dir {
        pub fn new() -> Dir {
            static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
            let n = N.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let path = std::env::temp_dir().join(format!("pdfcraft-online-{}-{n}", std::process::id()));
            std::fs::create_dir_all(&path).unwrap();
            Dir { path }
        }
    }
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }
}

fn json_of(content: Vec<Content>) -> Value {
    match content.into_iter().next() {
        Some(Content::Json(v)) => v,
        _ => panic!("expected JSON"),
    }
}

fn check(a: &mut Automation, args: Value) -> Result<Value, String> {
    a.call("sign_check_revocation", &args).map(json_of).map_err(|e| e.to_string())
}

/// The fixture already carries an (untrusted) signature; ours is the second.
const FIELD: &str = "Signature1";

fn status(a: &mut Automation, doc: u64) -> (String, Vec<String>) {
    let list = json_of(a.call("sign_list", &json!({ "doc": doc })).unwrap());
    let s = list["signatures"].as_array().unwrap().iter().find(|s| s["field"] == FIELD).unwrap().clone();
    (s["status"].as_str().unwrap().to_string(), s["details"].as_array().unwrap().iter().map(|d| d.as_str().unwrap().to_string()).collect())
}

fn online_line(details: &[String]) -> String {
    details.iter().find(|d| d.starts_with("Revocation checked online at ")).cloned().unwrap_or_else(|| panic!("no online line in {details:?}"))
}

fn hits(f: &Fixture) -> usize {
    f.responder.hits.load(Ordering::SeqCst)
}

// ── tests ───────────────────────────────────────────────────────────────────────────────────

#[test]
fn by_default_nothing_goes_online() {
    let mut f = fixture(Mode::Good, &[]);
    assert!(!f.a.online_revocation_allowed());
    // Opening, validating and listing make no request.
    let (st, details) = status(&mut f.a, f.doc);
    assert_eq!(st, "valid", "{details:?}");
    assert!(details.iter().any(|d| d.starts_with("Revocation was not checked")));
    // The tool refuses, and says how to allow it.
    let err = check(&mut f.a, json!({ "doc": f.doc, "field": FIELD })).unwrap_err();
    assert!(err.contains("off") && err.contains("--allow-online-revocation"), "{err}");
    // Planning names the hosts without contacting them.
    let plan = check(&mut f.a, json!({ "doc": f.doc, "field": FIELD, "plan_only": true })).unwrap();
    assert_eq!(plan["allowed"], false);
    assert_eq!(plan["hosts"], json!(["127.0.0.1"]));
    assert_eq!(plan["urls"].as_array().unwrap().len(), 2);
    assert!(plan["sends"].as_str().unwrap().contains("No document content"));
    std::thread::sleep(Duration::from_millis(50));
    assert_eq!(hits(&f), 0, "no network call in the default configuration");
    // The MCP annotation says this one tool reaches the outside world.
    let tools = crate::tools();
    assert!(tools.iter().find(|t| t.name == "sign_check_revocation").unwrap().open_world);
    assert_eq!(tools.iter().filter(|t| t.open_world).count(), 1);
    // Allowed, the normal policy still refuses the loopback: still no request.
    f.a = std::mem::take(&mut f.a).allow_online_revocation();
    let r = check(&mut f.a, json!({ "doc": f.doc, "field": FIELD })).unwrap();
    assert_eq!(r["checked"][0]["outcome"]["status"], "unknown", "{r}");
    assert!(r["checked"][0]["certificates"][0]["notes"][0].as_str().unwrap().contains("non-public address (127.0.0.1)"), "{r}");
    assert_eq!(hits(&f), 0);
}

#[test]
fn a_good_answer_is_reported_in_the_details() {
    let mut f = fixture(Mode::Good, &[]);
    f.a.online = Some(test_online(true, table(&[])));
    let r = check(&mut f.a, json!({ "doc": f.doc, "field": FIELD })).unwrap();
    assert_eq!(r["checked"][0]["outcome"]["status"], "good", "{r}");
    assert_eq!(r["hosts"], json!(["127.0.0.1"]));
    assert_eq!(hits(&f), 1, "OCSP answered, so the CRL wasn't fetched");
    let (st, details) = status(&mut f.a, f.doc);
    assert_eq!(st, "valid");
    assert!(online_line(&details).contains(": good"), "{details:?}");
    assert!(!details.iter().any(|d| d.starts_with("Revocation was not checked")));
    // The verified answer can be saved as evidence, as its own step.
    let r = check(&mut f.a, json!({ "doc": f.doc, "field": FIELD, "save_evidence": true, "out": "with-evidence.pdf" })).unwrap();
    let saved = std::fs::read(f._dir.path.join("with-evidence.pdf")).unwrap();
    assert_eq!(r["evidence"]["bytes"].as_u64().unwrap() as usize, saved.len());
    assert!(saved.windows(4).any(|w| w == b"/DSS"));
    let (st, details) = status(&mut f.a, f.doc);
    assert_eq!(st, "valid", "{details:?}");
    assert!(online_line(&details).contains(": good"));
    assert!(check(&mut f.a, json!({ "doc": f.doc, "field": FIELD, "save_evidence": true })).unwrap_err().contains("out"));
}

#[test]
fn a_revoked_answer_makes_the_signature_invalid() {
    let mut f = fixture(Mode::Revoked, &[]);
    f.a.online = Some(test_online(true, table(&[])));
    let r = check(&mut f.a, json!({ "doc": f.doc, "field": FIELD })).unwrap();
    assert_eq!(r["checked"][0]["outcome"]["status"], "revoked", "{r}");
    let (st, details) = status(&mut f.a, f.doc);
    assert_eq!(st, "invalid");
    assert!(online_line(&details).contains(": revoked"), "{details:?}");
}

#[test]
fn malformed_oversized_redirected_and_untrusted_answers_are_unknown() {
    for (mode, why) in [
        (Mode::Garbage, "unusable"),
        (Mode::Oversized, "limit"),
        (Mode::Endless, "limit"),
        (Mode::Redirect, "redirect"),
        (Mode::Untrusted, "untrusted responder"),
    ] {
        let mut f = fixture(mode, &[]);
        f.a.online = Some(test_online(true, table(&[])));
        let r = check(&mut f.a, json!({ "doc": f.doc, "field": FIELD })).unwrap();
        assert_eq!(r["checked"][0]["outcome"]["status"], "unknown", "{r}");
        assert!(r["checked"][0]["certificates"][0]["notes"][0].as_str().unwrap().contains(why), "{why}: {r}");
        assert_eq!(r["checked"][0]["verified_answers"], 0);
        let (st, details) = status(&mut f.a, f.doc);
        assert_eq!(st, "valid", "unknown doesn't change the verdict");
        assert!(online_line(&details).contains(": unknown ("), "{details:?}");
        assert!(
            check(&mut f.a, json!({ "doc": f.doc, "field": FIELD, "save_evidence": true, "out": "x.pdf" })).is_err(),
            "nothing unverified is saved"
        );
    }
}

#[test]
fn hostile_certificate_urls_are_refused_before_connecting() {
    let mut f = fixture(Mode::Good, &[]);
    let port = f.responder.port;
    let resolver = table(&[
        ("127.0.0.1.nip.io", &["127.0.0.1"]),
        ("localhost.evil.example", &["127.0.0.1"]),
        ("evil.example", &["::1"]),
        ("metadata.evil.example", &["169.254.169.254"]),
        ("intranet.evil.example", &["10.0.0.1"]),
        ("rebind.evil.example", &["93.184.216.34", "127.0.0.1"]),
        ("v6.evil.example", &["fd00::1"]),
    ]);
    let online = test_online(false, resolver);
    for url in [
        format!("http://127.0.0.1:{port}/"),
        "http://10.0.0.1/".into(),
        "http://169.254.169.254/latest/meta-data/".into(),
        format!("http://[::1]:{port}/"),
        format!("http://[::ffff:127.0.0.1]:{port}/"),
        format!("http://localhost:{port}/"),
        format!("http://localhost@evil.example:{port}/"),
        format!("http://127.0.0.1.nip.io:{port}/"),
        format!("http://localhost.evil.example:{port}/"),
        format!("http://0x7f000001:{port}/"),
        format!("http://2130706433:{port}/"),
        format!("http://0177.0.0.1:{port}/"),
        "http://metadata.evil.example/".into(),
        "http://intranet.evil.example/".into(),
        format!("http://rebind.evil.example:{port}/"),
        "http://v6.evil.example/".into(),
        format!("gopher://127.0.0.1:{port}/"),
        "file:///etc/passwd".to_string(),
    ] {
        let fetcher = net::fetcher(&online).unwrap();
        let err = fetcher.fetch(&FetchRequest::Crl { url: &url }).unwrap_err();
        assert!(["non-public", "local name", "user name", "only http"].iter().any(|w| err.contains(w)), "{url}: {err}");
        let err = fetcher.fetch(&FetchRequest::Ocsp { url: &url, body: b"\x30\x00" });
        assert!(err.is_err(), "{url}");
    }
    std::thread::sleep(Duration::from_millis(50));
    assert_eq!(hits(&f), 0, "nothing reached the loopback responder");
    // End to end: a document whose certificate points at the cloud metadata address first.
    let mut g = fixture(Mode::Good, &["http://169.254.169.254/latest/meta-data/".into()]);
    g.a.online = Some(test_online(false, table(&[])));
    let r = check(&mut g.a, json!({ "doc": g.doc, "field": FIELD })).unwrap();
    assert_eq!(r["checked"][0]["outcome"]["status"], "unknown", "{r}");
    assert_eq!(hits(&g), 0);
    f.a.online = None;
}

#[test]
fn the_request_cap_holds_per_call() {
    let f = fixture(Mode::Good, &[]);
    let online = Online { policy: Policy { allow_loopback: true, max_requests: 2, ..Policy::default() }, resolver: table(&[]) };
    let fetcher = net::fetcher(&online).unwrap();
    let url = format!("http://127.0.0.1:{}/ca.crl", f.responder.port);
    assert!(fetcher.fetch(&FetchRequest::Crl { url: &url }).is_ok());
    assert!(fetcher.fetch(&FetchRequest::Crl { url: &url }).is_ok());
    let err = fetcher.fetch(&FetchRequest::Crl { url: &url }).unwrap_err();
    assert!(err.contains("limit of 2 requests"), "{err}");
    std::thread::sleep(Duration::from_millis(50));
    assert_eq!(hits(&f), 2);
}
