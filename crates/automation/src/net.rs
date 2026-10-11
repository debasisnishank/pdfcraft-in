//! The transport for online revocation checks (`sign_check_revocation`): the only place the
//! automation layer opens a socket, and only when the session was started with online checks
//! allowed. `pdfcraft-sign` and the engine never do; they hand requests to a
//! [`RevocationFetcher`], and this is the one PdfCraft ships.
//!
//! The URLs come from certificates inside the document, so they are hostile input:
//! - A URL is parsed (the `url` crate, WHATWG rules): `http` or `https` only, no user name or
//!   password, a host, at most 2048 bytes. Hosts are compared exactly, never by prefix:
//!   `localhost` and `*.localhost` are refused by name.
//! - The host is resolved once, and **every** address it resolves to must be public: no
//!   loopback, private (RFC 1918), shared (CGNAT), link-local, unspecified, multicast,
//!   broadcast, documentation, benchmarking or reserved IPv4, and no loopback, unspecified,
//!   unique-local, link-local, site-local, multicast or documentation IPv6 (embedded IPv4 in
//!   mapped, NAT64 and 6to4 addresses is checked as IPv4; Teredo is refused). The connection then
//!   goes to one of those vetted addresses, so a second DNS answer can't redirect it.
//! - Plain http is allowed (CRLs and OCSP responses are signed, and real AIA/CRLDP URLs are
//!   almost always http); https verifies the server against the system's roots.
//! - Redirects are not followed; a request count cap, a response size cap and timeouts bound
//!   every check. OCSP is a POST of the body PdfCraft built; CRLs are a GET. Nothing else.
//!
//! Loopback is allowed only by a policy that exists in this crate's own unit tests.
//! In the browser build, and without the `online-revocation` feature, there is no transport:
//! [`fetcher`] says so.

// Without a transport (wasm32, or the feature off) the limits are configured but never read.
#![cfg_attr(not(all(feature = "online-revocation", not(target_arch = "wasm32"))), allow(dead_code))]

use std::sync::Arc;

#[cfg(all(feature = "online-revocation", not(target_arch = "wasm32")))]
pub use native::{Resolve, SystemResolver};
#[cfg(all(feature = "online-revocation", not(target_arch = "wasm32")))]
use pdfcraft_engine::sign::online::RevocationFetcher;

/// Limits for one tool call.
#[derive(Clone, Copy, Debug)]
pub struct Policy {
    /// Requests per fetcher (one per tool call), on top of the engine's own cap.
    pub max_requests: usize,
    /// Bytes per response body; more is refused, not truncated.
    pub max_body: usize,
    pub connect_timeout_secs: u64,
    /// For the whole exchange, connection to last byte.
    pub total_timeout_secs: u64,
    /// Test-only: let the loopback through (the in-process responders of the unit tests).
    #[cfg(test)]
    pub allow_loopback: bool,
}

impl Default for Policy {
    fn default() -> Self {
        Policy {
            max_requests: 16,
            max_body: 2 * 1024 * 1024,
            connect_timeout_secs: 5,
            total_timeout_secs: 15,
            #[cfg(test)]
            allow_loopback: false,
        }
    }
}

/// Online checks as allowed for a session: the limits, and how host names are resolved.
#[derive(Clone)]
pub struct Online {
    pub policy: Policy,
    #[cfg(all(feature = "online-revocation", not(target_arch = "wasm32")))]
    pub resolver: Arc<dyn Resolve>,
    #[cfg(not(all(feature = "online-revocation", not(target_arch = "wasm32"))))]
    _resolver: Arc<()>,
}

impl Default for Online {
    fn default() -> Self {
        Online {
            policy: Policy::default(),
            #[cfg(all(feature = "online-revocation", not(target_arch = "wasm32")))]
            resolver: Arc::new(SystemResolver),
            #[cfg(not(all(feature = "online-revocation", not(target_arch = "wasm32"))))]
            _resolver: Arc::new(()),
        }
    }
}

/// The transport for one tool call.
#[cfg(all(feature = "online-revocation", not(target_arch = "wasm32")))]
pub fn fetcher(online: &Online) -> Result<native::HttpFetcher, String> {
    Ok(native::HttpFetcher::new(online.policy, online.resolver.clone()))
}

/// No transport in this build.
#[cfg(not(all(feature = "online-revocation", not(target_arch = "wasm32"))))]
pub fn fetcher(_online: &Online) -> Result<NoTransport, String> {
    Err(if cfg!(target_arch = "wasm32") {
        "online revocation checks are not available in the browser build".into()
    } else {
        "this build leaves out online revocation checks (built without the `online-revocation` feature)".into()
    })
}

/// Stands in for the transport where there is none; never constructed.
#[cfg(not(all(feature = "online-revocation", not(target_arch = "wasm32"))))]
pub struct NoTransport;

#[cfg(not(all(feature = "online-revocation", not(target_arch = "wasm32"))))]
impl pdfcraft_engine::sign::online::RevocationFetcher for NoTransport {
    fn fetch(&self, _: &pdfcraft_engine::sign::online::FetchRequest<'_>) -> Result<Vec<u8>, String> {
        Err("no transport".into())
    }
}

/// The hosts of `urls`, in order and without repeats (what to name to the user).
pub fn hosts(urls: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for u in urls {
        let host = host_of(u);
        if !out.contains(&host) {
            out.push(host);
        }
    }
    out
}

#[cfg(all(feature = "online-revocation", not(target_arch = "wasm32")))]
fn host_of(u: &str) -> String {
    url::Url::parse(u).ok().and_then(|p| p.host_str().map(str::to_string)).unwrap_or_else(|| format!("(unusable URL {u:?})"))
}

#[cfg(not(all(feature = "online-revocation", not(target_arch = "wasm32"))))]
fn host_of(u: &str) -> String {
    u.to_string()
}

#[cfg(all(feature = "online-revocation", not(target_arch = "wasm32")))]
impl RevocationFetcher for native::HttpFetcher {
    fn fetch(&self, request: &pdfcraft_engine::sign::online::FetchRequest<'_>) -> Result<Vec<u8>, String> {
        self.fetch_request(request)
    }
}

#[cfg(all(feature = "online-revocation", not(target_arch = "wasm32")))]
mod native {
    use std::cell::{Cell, RefCell};
    use std::io::{Read, Write};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use pdfcraft_engine::sign::online::FetchRequest;

    use super::Policy;

    const MAX_URL: usize = 2048;
    const MAX_HEADERS: usize = 16 * 1024;
    /// Addresses tried per host.
    const MAX_ADDRS: usize = 4;

    /// Turns a host name into addresses. The system resolver in production; tests substitute
    /// fixed answers (so "DNS" says what a hostile name server would).
    pub trait Resolve: Send + Sync {
        fn resolve(&self, host: &str, port: u16) -> std::io::Result<Vec<SocketAddr>>;
    }

    pub struct SystemResolver;

    impl Resolve for SystemResolver {
        fn resolve(&self, host: &str, port: u16) -> std::io::Result<Vec<SocketAddr>> {
            Ok((host, port).to_socket_addrs()?.collect())
        }
    }

    /// A URL that passed the syntactic checks.
    #[derive(Debug)]
    pub struct Vetted {
        pub https: bool,
        /// The host as parsed (lowercase domain, or an address literal without brackets).
        pub host: url::Host<String>,
        pub port: u16,
        /// The request target: path and query.
        pub target: String,
        /// The `Host` header value.
        pub host_header: String,
    }

    /// Parse and check `raw` before anything is resolved or contacted.
    pub fn vet_url(raw: &str) -> Result<Vetted, String> {
        if raw.len() > MAX_URL {
            return Err("the URL is too long".into());
        }
        if raw.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err("the URL contains spaces or control characters".into());
        }
        let u = url::Url::parse(raw).map_err(|e| format!("not a usable URL ({e})"))?;
        let https = match u.scheme() {
            "http" => false,
            "https" => true,
            other => return Err(format!("only http and https are allowed, not {other:?}")),
        };
        if !u.username().is_empty() || u.password().is_some() {
            return Err("URLs with a user name or password are refused".into());
        }
        let host = u.host().ok_or("the URL has no host")?.to_owned();
        if let url::Host::Domain(d) = &host {
            let d = d.trim_end_matches('.');
            if d.is_empty() || d == "localhost" || d.ends_with(".localhost") {
                return Err(format!("{d:?} is a local name"));
            }
        }
        let port = u.port_or_known_default().ok_or("the URL has no port")?;
        let mut target = u.path().to_string();
        if let Some(q) = u.query() {
            target.push('?');
            target.push_str(q);
        }
        let host_str = u.host_str().ok_or("the URL has no host")?;
        let host_header = match u.port() {
            Some(p) => format!("{host_str}:{p}"),
            None => host_str.to_string(),
        };
        // `url` percent-encodes, but the request line and Host header are built from these, so
        // make sure nothing could split them.
        if target.bytes().chain(host_header.bytes()).any(|b| b.is_ascii_control() || b == b' ') {
            return Err("the URL can't be sent safely".into());
        }
        Ok(Vetted { https, host, port, target, host_header })
    }

    fn public_v4(ip: Ipv4Addr) -> bool {
        let [a, b, c, _] = ip.octets();
        !(a == 0 // "this network", including 0.0.0.0
            || a == 10
            || a == 127
            || (a == 100 && (64..128).contains(&b)) // shared address space (CGNAT)
            || (a == 169 && b == 254) // link-local, cloud metadata
            || (a == 172 && (16..32).contains(&b))
            || (a == 192 && b == 168)
            || (a == 192 && b == 0 && c == 0) // IETF protocol assignments
            || (a == 192 && b == 0 && c == 2) // documentation
            || (a == 198 && (18..20).contains(&b)) // benchmarking
            || (a == 198 && b == 51 && c == 100)
            || (a == 203 && b == 0 && c == 113)
            || a >= 224) // multicast, reserved, broadcast
    }

    fn public_v6(ip: Ipv6Addr) -> bool {
        let s = ip.segments();
        if let Some(v4) = ip.to_ipv4_mapped() {
            return public_v4(v4);
        }
        // NAT64 (64:ff9b::/96) and 6to4 (2002::/16) reach an IPv4 address: judge that.
        if s[0] == 0x64 && s[1] == 0xff9b && s[2..6] == [0, 0, 0, 0] {
            return public_v4(Ipv4Addr::new((s[6] >> 8) as u8, s[6] as u8, (s[7] >> 8) as u8, s[7] as u8));
        }
        if s[0] == 0x2002 {
            return public_v4(Ipv4Addr::new((s[1] >> 8) as u8, s[1] as u8, (s[2] >> 8) as u8, s[2] as u8));
        }
        !(ip.is_unspecified()
            || ip.is_loopback()
            || s[0..6] == [0, 0, 0, 0, 0, 0] // IPv4-compatible (deprecated)
            || s[0] & 0xfe00 == 0xfc00 // unique local
            || s[0] & 0xffc0 == 0xfe80 // link-local
            || s[0] & 0xffc0 == 0xfec0 // site-local (deprecated)
            || s[0] & 0xff00 == 0xff00 // multicast
            || (s[0] == 0x2001 && s[1] == 0x0db8) // documentation
            || (s[0] == 0x2001 && s[1] == 0) // Teredo
            || (s[0] == 0x0100 && s[1..4] == [0, 0, 0])) // discard
    }

    /// Whether `ip` is an address a document may make PdfCraft connect to.
    pub fn is_public(ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => public_v4(v4),
            IpAddr::V6(v6) => public_v6(v6),
        }
    }

    trait Stream: Read + Write {}
    impl<T: Read + Write> Stream for T {}

    /// The fetcher of one tool call.
    pub struct HttpFetcher {
        policy: Policy,
        resolver: Arc<dyn Resolve>,
        used: Cell<usize>,
        tls: RefCell<Option<Arc<rustls::ClientConfig>>>,
    }

    impl HttpFetcher {
        pub fn new(policy: Policy, resolver: Arc<dyn Resolve>) -> Self {
            HttpFetcher { policy, resolver, used: Cell::new(0), tls: RefCell::new(None) }
        }

        fn allowed(&self, ip: IpAddr) -> bool {
            #[cfg(test)]
            if self.policy.allow_loopback && ip.is_loopback() {
                return true;
            }
            is_public(ip)
        }

        /// Resolve and vet: every address must be allowed, and the vetted ones are returned.
        fn addresses(&self, v: &Vetted) -> Result<Vec<SocketAddr>, String> {
            let addrs: Vec<SocketAddr> = match &v.host {
                url::Host::Ipv4(ip) => vec![SocketAddr::new(IpAddr::V4(*ip), v.port)],
                url::Host::Ipv6(ip) => vec![SocketAddr::new(IpAddr::V6(*ip), v.port)],
                url::Host::Domain(d) => self.resolver.resolve(d, v.port).map_err(|e| format!("{d} could not be resolved ({e})"))?,
            };
            if addrs.is_empty() {
                return Err("the host has no address".into());
            }
            if let Some(bad) = addrs.iter().find(|a| !self.allowed(a.ip())) {
                return Err(format!("refused: the host is or resolves to a non-public address ({})", bad.ip()));
            }
            Ok(addrs.into_iter().take(MAX_ADDRS).collect())
        }

        fn tls_config(&self) -> Result<Arc<rustls::ClientConfig>, String> {
            if let Some(c) = self.tls.borrow().as_ref() {
                return Ok(c.clone());
            }
            let mut roots = rustls::RootCertStore::empty();
            for c in rustls_native_certs::load_native_certs().certs {
                let _ = roots.add(c);
            }
            if roots.is_empty() {
                return Err("no trusted certificates found on this system for https".into());
            }
            let config = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions()
                .map_err(|e| e.to_string())?
                .with_root_certificates(roots)
                .with_no_client_auth();
            let config = Arc::new(config);
            *self.tls.borrow_mut() = Some(config.clone());
            Ok(config)
        }

        pub fn fetch_request(&self, request: &FetchRequest<'_>) -> Result<Vec<u8>, String> {
            if self.used.get() >= self.policy.max_requests {
                return Err(format!("the limit of {} requests was reached", self.policy.max_requests));
            }
            self.used.set(self.used.get() + 1);
            let v = vet_url(request.url())?;
            let addrs = self.addresses(&v)?;
            let deadline = Instant::now() + Duration::from_secs(self.policy.total_timeout_secs);
            let (head, body): (String, &[u8]) = match request {
                FetchRequest::Ocsp { body, .. } => (
                    format!(
                        "POST {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: PdfCraft/{}\r\nContent-Type: application/ocsp-request\r\nAccept: application/ocsp-response\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        v.target,
                        v.host_header,
                        env!("CARGO_PKG_VERSION"),
                        body.len()
                    ),
                    body,
                ),
                FetchRequest::Crl { .. } => (
                    format!(
                        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: PdfCraft/{}\r\nAccept: application/pkix-crl, */*\r\nConnection: close\r\n\r\n",
                        v.target,
                        v.host_header,
                        env!("CARGO_PKG_VERSION")
                    ),
                    &[],
                ),
            };
            let mut last = String::from("no address could be reached");
            for addr in addrs {
                // The vetted address itself: no second lookup between the check and the connect.
                let tcp = match TcpStream::connect_timeout(&addr, Duration::from_secs(self.policy.connect_timeout_secs)) {
                    Ok(s) => s,
                    Err(e) => {
                        last = format!("couldn't connect ({e})");
                        continue;
                    }
                };
                let io = Duration::from_secs(self.policy.total_timeout_secs);
                let _ = tcp.set_read_timeout(Some(io));
                let _ = tcp.set_write_timeout(Some(io));
                let mut stream: Box<dyn Stream> = if v.https {
                    let name = match &v.host {
                        url::Host::Domain(d) => rustls::pki_types::ServerName::try_from(d.clone()).map_err(|e| e.to_string())?,
                        url::Host::Ipv4(ip) => rustls::pki_types::ServerName::IpAddress(IpAddr::V4(*ip).into()),
                        url::Host::Ipv6(ip) => rustls::pki_types::ServerName::IpAddress(IpAddr::V6(*ip).into()),
                    };
                    let conn = rustls::ClientConnection::new(self.tls_config()?, name).map_err(|e| e.to_string())?;
                    Box::new(rustls::StreamOwned::new(conn, tcp))
                } else {
                    Box::new(tcp)
                };
                stream
                    .write_all(head.as_bytes())
                    .and_then(|_| stream.write_all(body))
                    .and_then(|_| stream.flush())
                    .map_err(|e| format!("couldn't send ({e})"))?;
                return read_response(&mut *stream, self.policy.max_body, deadline);
            }
            Err(last)
        }
    }

    /// Read until `buf` holds `want` bytes or the peer closes, never more than `cap` in all.
    fn fill(stream: &mut dyn Read, buf: &mut Vec<u8>, want: Option<usize>, cap: usize, deadline: Instant) -> Result<(), String> {
        let mut chunk = [0u8; 16 * 1024];
        loop {
            if want.is_some_and(|w| buf.len() >= w) {
                return Ok(());
            }
            if Instant::now() > deadline {
                return Err("timed out".into());
            }
            let n = match stream.read(&mut chunk) {
                Ok(0) => return Ok(()),
                Ok(n) => n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                // A TLS peer that closes without close_notify still delivered what it sent.
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(()),
                Err(e) => return Err(format!("couldn't read the answer ({e})")),
            };
            buf.extend_from_slice(chunk.get(..n).unwrap_or_default());
            if buf.len() > cap {
                return Err(format!("the answer exceeds the {cap}-byte limit"));
            }
        }
    }

    fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
        hay.windows(needle.len()).position(|w| w == needle)
    }

    /// Read one HTTP/1.x response: 2xx only (redirects are not followed), its body capped.
    pub(super) fn read_response(stream: &mut dyn Read, max_body: usize, deadline: Instant) -> Result<Vec<u8>, String> {
        let cap = max_body.saturating_add(MAX_HEADERS);
        let mut buf = Vec::new();
        let end = loop {
            if let Some(i) = find(&buf, b"\r\n\r\n") {
                break i;
            }
            if buf.len() > MAX_HEADERS {
                return Err("the answer's headers are too long".into());
            }
            let before = buf.len();
            fill(stream, &mut buf, Some(before + 1), cap, deadline)?;
            if buf.len() == before {
                return Err("the server closed the connection without a complete answer".into());
            }
        };
        let head = String::from_utf8_lossy(buf.get(..end).unwrap_or_default()).into_owned();
        let mut lines = head.split("\r\n");
        let status_line = lines.next().unwrap_or_default();
        let mut parts = status_line.split(' ');
        if !parts.next().is_some_and(|p| p.starts_with("HTTP/1.")) {
            return Err("not an HTTP answer".into());
        }
        let status: u16 = parts.next().and_then(|c| c.parse().ok()).ok_or("not an HTTP answer")?;
        let mut length: Option<usize> = None;
        let mut chunked = false;
        for line in lines {
            let Some((k, v)) = line.split_once(':') else { continue };
            let (k, v) = (k.trim().to_ascii_lowercase(), v.trim());
            if k == "content-length" {
                length = Some(v.parse().map_err(|_| "the answer has an unreadable Content-Length")?);
            } else if k == "transfer-encoding" {
                chunked = v.to_ascii_lowercase().contains("chunked");
            }
        }
        if (300..400).contains(&status) {
            return Err(format!("the server answered with a redirect ({status}), which is not followed"));
        }
        if !(200..300).contains(&status) {
            return Err(format!("the server answered with HTTP status {status}"));
        }
        let body_start = end + 4;
        if let Some(n) = length
            && !chunked
        {
            if n > max_body {
                return Err(format!("the answer exceeds the {max_body}-byte limit"));
            }
            let want = body_start.saturating_add(n);
            fill(stream, &mut buf, Some(want), cap, deadline)?;
            return buf.get(body_start..want).map(<[u8]>::to_vec).ok_or_else(|| "the answer was cut short".into());
        }
        fill(stream, &mut buf, None, cap, deadline)?;
        let raw = buf.get(body_start..).unwrap_or_default();
        let body = if chunked { dechunk(raw, max_body)? } else { raw.to_vec() };
        if body.len() > max_body {
            return Err(format!("the answer exceeds the {max_body}-byte limit"));
        }
        Ok(body)
    }

    /// Decode a chunked body (RFC 9112 §7.1), capped at `max` bytes.
    fn dechunk(mut raw: &[u8], max: usize) -> Result<Vec<u8>, String> {
        let mut out = Vec::new();
        loop {
            let line_end = find(raw, b"\r\n").ok_or("a malformed chunked answer")?;
            let size_text = String::from_utf8_lossy(raw.get(..line_end).unwrap_or_default()).into_owned();
            let size = usize::from_str_radix(size_text.split(';').next().unwrap_or_default().trim(), 16).map_err(|_| "a malformed chunked answer")?;
            raw = raw.get(line_end + 2..).unwrap_or_default();
            if size == 0 {
                return Ok(out);
            }
            if out.len().saturating_add(size) > max {
                return Err(format!("the answer exceeds the {max}-byte limit"));
            }
            out.extend_from_slice(raw.get(..size).ok_or("the answer was cut short")?);
            raw = raw.get(size..).unwrap_or_default().strip_prefix(b"\r\n").ok_or("a malformed chunked answer")?;
        }
    }
}

#[cfg(test)]
#[cfg(all(feature = "online-revocation", not(target_arch = "wasm32")))]
mod tests {
    use std::net::IpAddr;
    use std::time::{Duration, Instant};

    use super::native::{is_public, read_response, vet_url};

    #[test]
    fn urls_are_parsed_not_sliced() {
        for ok in ["http://ocsp.example.com", "http://ocsp.example.com/", "https://crl.example.com:8443/a.crl?x=1", "http://93.184.216.34/ocsp"] {
            assert!(vet_url(ok).is_ok(), "{ok}");
        }
        for bad in [
            "",
            "h",
            "http:/",
            "http://",
            "ftp://ocsp.example.com/",
            "file:///etc/passwd",
            "ldap://ldap.example.com/cn=CA",
            "http://localhost/",
            "http://LOCALHOST./",
            "http://foo.localhost/",
            "http://localhost@evil.example/",
            "http://user:pw@ocsp.example.com/",
            "http://ocsp.example.com/a b",
            "http://ocsp.example.com/\r\nHost: x",
            "javascript:alert(1)",
        ] {
            assert!(vet_url(bad).is_err(), "{bad:?} should be refused");
        }
        // Non-ASCII and very long input doesn't panic.
        let _ = vet_url("http://éxample.com/ö");
        assert!(vet_url(&format!("http://a.example/{}", "x".repeat(5000))).is_err());
        // The host is the parsed host, compared exactly: these are domains to resolve, not loopback.
        assert!(vet_url("http://localhost.evil.example/").is_ok());
        assert!(vet_url("http://127.0.0.1.nip.io/").is_ok());
    }

    #[test]
    fn only_public_addresses_pass() {
        for blocked in [
            "127.0.0.1",
            "127.1.2.3",
            "10.0.0.1",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "224.0.0.1",
            "255.255.255.255",
            "192.0.2.1",
            "::1",
            "::",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "ff02::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "64:ff9b::a9fe:a9fe",
            "2002:7f00:1::",
            "2001:db8::1",
            "2001::1",
            "::127.0.0.1",
        ] {
            assert!(!is_public(blocked.parse::<IpAddr>().unwrap()), "{blocked}");
        }
        for public in ["93.184.216.34", "8.8.8.8", "172.32.0.1", "100.128.0.1", "2606:4700::1111", "::ffff:8.8.8.8", "64:ff9b::808:808"] {
            assert!(is_public(public.parse::<IpAddr>().unwrap()), "{public}");
        }
    }

    fn read(raw: &[u8], max: usize) -> Result<Vec<u8>, String> {
        let mut r: &[u8] = raw;
        read_response(&mut r, max, Instant::now() + Duration::from_secs(5))
    }

    #[test]
    fn answers_are_read_within_limits() {
        assert_eq!(read(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabcdef", 100).unwrap(), b"abc");
        assert_eq!(read(b"HTTP/1.0 200 OK\r\n\r\nabcdef", 100).unwrap(), b"abcdef");
        assert_eq!(read(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2;x=y\r\nde\r\n0\r\n\r\n", 100).unwrap(), b"abcde");
        assert!(read(b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\nabc", 100).unwrap_err().contains("limit"));
        assert!(read(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc", 100).unwrap_err().contains("cut short"));
        assert!(read(&[b"HTTP/1.1 200 OK\r\n\r\n".as_slice(), &[b'x'; 200]].concat(), 100).unwrap_err().contains("limit"));
        assert!(read(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nffffffff\r\nabc", 100).unwrap_err().contains("limit"));
        assert!(read(b"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1/\r\n\r\n", 100).unwrap_err().contains("redirect"));
        assert!(read(b"HTTP/1.1 500 Oops\r\n\r\n", 100).unwrap_err().contains("500"));
        assert!(read(b"SSH-2.0-OpenSSH\r\n\r\n", 100).is_err());
        assert!(read(b"HTTP/1.1 200", 100).is_err());
        assert!(read(&[b'x'; 40_000], 100).is_err());
        assert!(read(b"HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\n", 100).is_err());
    }
}
