//! Online revocation checking (opt-in): ask a signer chain's own OCSP responders, falling back
//! to its CRL distribution points, whether its certificates have been revoked.
//!
//! This module never opens a socket. It decides *what* to ask (an RFC 6960 request PdfCraft
//! builds itself, or a GET of a CRL) and judges every answer with the offline verification in
//! [`crate::revocation`]; the transport is the caller's [`RevocationFetcher`], which is where
//! URL vetting, address filtering, timeouts and size caps live.
//!
//! What counts:
//! - Only an answer that parses **and** verifies for the certificate (issuer- or delegated-
//!   responder signature, CertID, validity window, nonce when echoed) is used or kept as
//!   evidence. Anything else is discarded and the certificate stays **unknown**, never good.
//! - A verified revocation makes the signature invalid.
//! - "Good" only means something when the chain reaches a trust anchor: the responder's
//!   authority comes from the issuer, so for an untrusted chain the summary stays unknown.

use crate::Time;
use crate::dss::Evidence;
use crate::pdf::{SignatureInfo, Status, TrustStore};
use crate::revocation::{CertificateList, OcspResponse, RevocationStatus, build_ocsp_request};
use crate::x509::Certificate;

/// One request the check wants made. Bodies are built here, never taken from the document.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FetchRequest<'a> {
    /// POST `body` (`application/ocsp-request`) to `url`.
    Ocsp { url: &'a str, body: &'a [u8] },
    /// GET a DER CRL from `url`.
    Crl { url: &'a str },
}

impl FetchRequest<'_> {
    pub fn url(&self) -> &str {
        match self {
            FetchRequest::Ocsp { url, .. } | FetchRequest::Crl { url } => url,
        }
    }
}

/// The transport for online checks. Implementations must refuse unsafe destinations (see the
/// automation crate's fetcher) and return the response body, or why there is none.
pub trait RevocationFetcher {
    fn fetch(&self, request: &FetchRequest<'_>) -> Result<Vec<u8>, String>;
}

/// Bounds on one check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Requests per check, across the whole chain.
    pub max_requests: usize,
    /// OCSP URLs and CRL URLs tried per certificate (each).
    pub urls_per_certificate: usize,
    /// Clock difference tolerated around a response's validity window, in seconds.
    pub skew_secs: i64,
    /// How old an OCSP response with neither our nonce nor a `nextUpdate` may be, in seconds.
    pub max_age_without_next_update: i64,
}

impl Default for Limits {
    fn default() -> Self {
        Limits { max_requests: 8, urls_per_certificate: 2, skew_secs: 300, max_age_without_next_update: 86_400 }
    }
}

/// What the check concluded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    Good,
    Revoked {
        at: Time,
    },
    /// Why it could not be established.
    Unknown(String),
}

impl Outcome {
    fn describe(&self) -> String {
        match self {
            Outcome::Good => "good".into(),
            Outcome::Revoked { at } => format!("revoked (on {at})"),
            Outcome::Unknown(why) => format!("unknown ({why})"),
        }
    }
}

/// The result for one certificate of the chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertificateCheck {
    /// The certificate's display name.
    pub name: String,
    pub outcome: Outcome,
    /// Where the verified answer came from (`"OCSP <url>"` / `"CRL <url>"`).
    pub source: Option<String>,
    /// What went wrong with the answers that were discarded.
    pub notes: Vec<String>,
}

/// One online check of a signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OnlineCheck {
    /// The signature field and the signer's certificate (DER) it was made for.
    pub field: String,
    pub signer: Vec<u8>,
    pub checked_at: Time,
    pub outcome: Outcome,
    /// Signer first, up to (not including) the trust anchor.
    pub certificates: Vec<CertificateCheck>,
    /// Every URL a request was handed to the fetcher for, in order.
    pub contacted: Vec<String>,
    /// Only answers that verified, plus the chain, ready for [`crate::dss::embed`].
    pub evidence: Evidence,
}

/// The (certificate, issuer) pairs to check: signer first, stopping at the first certificate
/// that is itself a trust anchor (an anchor is trusted as configured, not by revocation).
fn links<'a>(info: &'a SignatureInfo, trust: &TrustStore) -> Vec<(&'a Certificate, &'a Certificate)> {
    let mut out = Vec::new();
    for pair in info.chain.windows(2) {
        let [cert, issuer] = pair else { break };
        if trust.source_of(cert).is_some() {
            break;
        }
        out.push((cert, issuer));
    }
    out
}

/// Every URL a check of `info` could contact, in the order it would try them, capped at the
/// request limit: what to name to the user before asking for consent. Empty for an unsigned
/// field or a chain with nothing to check.
pub fn planned_urls(info: &SignatureInfo, trust: &TrustStore, limits: &Limits) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for (cert, _) in links(info, trust) {
        for u in cert.ocsp_urls.iter().take(limits.urls_per_certificate).chain(cert.crl_urls.iter().take(limits.urls_per_certificate)) {
            if !out.contains(u) {
                out.push(u.clone());
            }
        }
    }
    out.truncate(limits.max_requests);
    out
}

fn nonce() -> Option<[u8; 16]> {
    let mut n = [0u8; 16];
    getrandom::fill(&mut n).ok().map(|_| n)
}

/// Judge an OCSP answer for `cert`.
fn verify_ocsp(
    bytes: &[u8],
    cert: &Certificate,
    issuer: &Certificate,
    now: Time,
    sent_nonce: Option<&[u8]>,
    limits: &Limits,
) -> Result<Outcome, String> {
    let resp = OcspResponse::parse(bytes).map_err(|e| format!("unusable response ({e})"))?;
    let echoed = sent_nonce.is_some_and(|n| resp.echoes_nonce(n));
    if resp.nonce.is_some() && !echoed {
        return Err("the response's nonce does not match the request".into());
    }
    // Without our nonce, only the validity window says the answer is current; a response with
    // no nextUpdate must at least be recent.
    if !echoed
        && resp.responses.iter().all(|r| r.next_update.is_none())
        && now.unix().saturating_sub(resp.produced_at.unix()) > limits.max_age_without_next_update
    {
        return Err("the response is stale".into());
    }
    match resp.check_skewed(cert, issuer, now, limits.skew_secs) {
        RevocationStatus::Good => Ok(Outcome::Good),
        RevocationStatus::Revoked { at } => Ok(Outcome::Revoked { at }),
        RevocationStatus::Unknown => Err(
            "the response does not vouch for this certificate (untrusted responder, a different certificate, outside its validity period, or status unknown)".into(),
        ),
    }
}

/// Judge a CRL for `cert`.
fn verify_crl(bytes: &[u8], cert: &Certificate, issuer: &Certificate, now: Time, limits: &Limits) -> Result<Outcome, String> {
    let list = CertificateList::parse(bytes).map_err(|e| format!("unusable CRL ({e})"))?;
    match list.check_skewed(cert, issuer, now, limits.skew_secs) {
        RevocationStatus::Good => Ok(Outcome::Good),
        RevocationStatus::Revoked { at } => Ok(Outcome::Revoked { at }),
        RevocationStatus::Unknown => Err("the CRL is not from the certificate's issuer, does not verify, or is out of date".into()),
    }
}

/// Check the chain of the signature `info` online at `now`, OCSP first and CRLs as the
/// fallback, through `fetcher`, within `limits`.
pub fn check(info: &SignatureInfo, trust: &TrustStore, fetcher: &dyn RevocationFetcher, now: Time, limits: &Limits) -> OnlineCheck {
    let signer = info.certificate.as_ref().map(|c| c.raw.clone()).unwrap_or_default();
    let mut result = OnlineCheck {
        field: info.field.clone(),
        signer,
        checked_at: now,
        outcome: Outcome::Unknown(String::new()),
        certificates: Vec::new(),
        contacted: Vec::new(),
        evidence: Evidence::default(),
    };
    if !info.signed || info.certificate.is_none() {
        result.outcome = Outcome::Unknown("the field is not signed".into());
        return result;
    }
    let pairs = links(info, trust);
    if pairs.is_empty() {
        result.outcome = Outcome::Unknown("the signer's certificate has no issuer certificate to check it against".into());
        return result;
    }
    let mut requests = 0usize;
    for (cert, issuer) in pairs {
        let mut c = CertificateCheck { name: cert.display_name(), outcome: Outcome::Unknown(String::new()), source: None, notes: Vec::new() };
        let mut decided = false;
        let mut limited = false;
        for url in cert.ocsp_urls.iter().take(limits.urls_per_certificate) {
            if requests >= limits.max_requests {
                limited = true;
                break;
            }
            requests += 1;
            result.contacted.push(url.clone());
            let n = nonce();
            let body = build_ocsp_request(cert, issuer, n.as_ref().map(|n| n.as_slice()));
            let verdict = fetcher
                .fetch(&FetchRequest::Ocsp { url, body: &body })
                .and_then(|bytes| verify_ocsp(&bytes, cert, issuer, now, n.as_ref().map(|n| n.as_slice()), limits).map(|o| (o, bytes)));
            match verdict {
                Ok((outcome, bytes)) => {
                    result.evidence.ocsps.push(bytes);
                    c.outcome = outcome;
                    c.source = Some(format!("OCSP {url}"));
                    decided = true;
                    break;
                }
                Err(e) => c.notes.push(format!("OCSP {url}: {e}")),
            }
        }
        if !decided && !limited {
            for url in cert.crl_urls.iter().take(limits.urls_per_certificate) {
                if requests >= limits.max_requests {
                    limited = true;
                    break;
                }
                requests += 1;
                result.contacted.push(url.clone());
                let verdict =
                    fetcher.fetch(&FetchRequest::Crl { url }).and_then(|bytes| verify_crl(&bytes, cert, issuer, now, limits).map(|o| (o, bytes)));
                match verdict {
                    Ok((outcome, bytes)) => {
                        result.evidence.crls.push(bytes);
                        c.outcome = outcome;
                        c.source = Some(format!("CRL {url}"));
                        decided = true;
                        break;
                    }
                    Err(e) => c.notes.push(format!("CRL {url}: {e}")),
                }
            }
        }
        if !decided {
            let why = if limited {
                format!("the limit of {} requests per check was reached", limits.max_requests)
            } else if cert.ocsp_urls.is_empty() && cert.crl_urls.is_empty() {
                "the certificate names no OCSP responder or CRL distribution point".into()
            } else {
                c.notes.join("; ")
            };
            c.outcome = Outcome::Unknown(why);
        }
        result.certificates.push(c);
    }
    // Keep the chain with the evidence, so saved evidence can be checked offline.
    result.evidence.certs = info.chain.iter().map(|c| c.raw.clone()).collect();
    result.outcome = summarize(&result.certificates, trust.anchor(&info.chain, true).0.is_some());
    result
}

fn summarize(certs: &[CertificateCheck], trusted: bool) -> Outcome {
    if let Some(at) = certs.iter().find_map(|c| match c.outcome {
        Outcome::Revoked { at } => Some(at),
        _ => None,
    }) {
        return Outcome::Revoked { at };
    }
    if let Some(c) = certs.iter().find(|c| c.outcome != Outcome::Good) {
        let why = match &c.outcome {
            Outcome::Unknown(why) => why.clone(),
            _ => String::new(),
        };
        return Outcome::Unknown(format!("{}: {why}", c.name));
    }
    if !trusted {
        return Outcome::Unknown("the certificate chain is not trusted, so its revocation answers cannot be relied on".into());
    }
    Outcome::Good
}

/// The detail line for `check` (also what [`apply`] adds).
pub fn detail(check: &OnlineCheck) -> String {
    let mut line = format!("Revocation checked online at {}: {}", check.checked_at, check.outcome.describe());
    if let Outcome::Revoked { .. } = check.outcome
        && let Some(c) = check.certificates.iter().find(|c| matches!(c.outcome, Outcome::Revoked { .. }))
    {
        line.push_str(&format!("; the revoked certificate is {}", c.name));
        if let Some(s) = &c.source {
            line.push_str(&format!(" ({s})"));
        }
    }
    line.push('.');
    line
}

/// Fold `check` into the validation result `info` when it is for the same field and signer: the
/// offline "revocation was not checked" line gives way to the online result, and a verified
/// revocation makes the signature invalid. "Good" never raises the verdict: trust, integrity
/// and the certificate's validity are still what make a signature valid.
pub fn apply(info: &mut SignatureInfo, check: &OnlineCheck) {
    if info.field != check.field || info.certificate.as_ref().is_none_or(|c| c.raw != check.signer) {
        return;
    }
    info.details.retain(|d| d != crate::pdf::REVOCATION_NOT_CHECKED && !d.starts_with("Revocation checked online at "));
    if let Outcome::Revoked { .. } = check.outcome {
        info.status = Status::Invalid;
    }
    info.details.push(detail(check));
}
