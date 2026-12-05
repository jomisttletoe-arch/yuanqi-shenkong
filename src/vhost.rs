//! Domain (virtual-host) routing helpers: domain-name validation,
//! HTTP `Host` header extraction, and TLS SNI extraction from a
//! ClientHello.
//!
//! The server gateway reads only the first bytes of a public
//! connection — the HTTP request head, or the TLS ClientHello —
//! decides which registered domain it belongs to, and then relays
//! the connection byte-for-byte (the buffered head included) to the
//! owning client. HTTPS is passed through untouched: the server
//! never decrypts, terminates, or re-encrypts it; the local service
//! terminates TLS with its own certificate for the domain.
//!
//! Everything here is a pure function over byte slices with strict
//! bounds checking: malformed or truncated input yields `None` /
//! [`Peek::NeedMore`], never a panic. The parsers are deliberately
//! small and original; they implement just enough of RFC 9110
//! (Host) and RFC 8446/6066 (ClientHello server_name) to route.

/// Result of peeking at the head of a public connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Peek {
    /// A routable domain was found (normalized: lowercase, no
    /// trailing dot, no port).
    Domain(String),
    /// More bytes could complete the head; read more (up to the
    /// caller's cap) and peek again.
    NeedMore,
    /// The head is complete enough to judge and is not routable:
    /// malformed, missing Host/SNI, or an invalid domain. The
    /// gateway rejects the connection.
    Invalid,
}

/// Maximum domain length (RFC 1035).
pub const MAX_DOMAIN_LEN: usize = 253;

/// Validate and normalize a domain name for registration/routing:
/// ASCII letters/digits/hyphens/dots only (punycode `xn--` labels
/// are fine), labels 1-63 chars not starting/ending with a hyphen,
/// at least two labels, last label not all-numeric, total length
/// <= 253. One trailing dot is stripped; the result is lowercase.
/// Wildcards are not supported and are rejected.
pub fn normalize_domain(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let name = trimmed.strip_suffix('.').unwrap_or(trimmed);
    if name.is_empty() || name.len() > MAX_DOMAIN_LEN {
        return None;
    }
    if !name.is_ascii() {
        return None;
    }
    let lower = name.to_ascii_lowercase();
    let labels: Vec<&str> = lower.split('.').collect();
    if labels.len() < 2 {
        return None;
    }
    for label in &labels {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        if label.starts_with('-') || label.ends_with('-') {
            return None;
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return None;
        }
    }
    // An all-numeric last label is an IP-ish literal, not a domain
    // we route by name.
    if labels[labels.len() - 1].bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(lower)
}

/// True when `domain` equals an allowlist entry or is a subdomain
/// of one (`example.com` allows `example.com` and
/// `app.example.com`, but not `badexample.com`). Both sides are
/// expected normalized already; un-normalizable allowlist entries
/// simply never match.
pub fn domain_allowed(domain: &str, allowlist: &[String]) -> bool {
    allowlist.iter().any(|entry| match normalize_domain(entry) {
        Some(allowed) => {
            domain == allowed
                || domain
                    .strip_suffix(&allowed)
                    .map(|prefix| prefix.ends_with('.'))
                    .unwrap_or(false)
        }
        None => false,
    })
}

/// Find the end of an HTTP request head: the index just past the
/// blank line (`\r\n\r\n` or `\n\n`). `None` = head not complete yet.
pub fn http_head_end(buf: &[u8]) -> Option<usize> {
    let mut i = 0;
    while i < buf.len() {
        if buf[i] == b'\n' {
            // Blank line: previous line was empty. Check the bytes
            // before this \n: "\n\n" or "\n\r\n".
            if i >= 1 && buf[i - 1] == b'\n' {
                return Some(i + 1);
            }
            if i >= 2 && buf[i - 1] == b'\r' && buf[i - 2] == b'\n' {
                return Some(i + 1);
            }
            if i == 0 {
                // Head starts with a blank line: malformed, but the
                // head is "complete" for judging purposes.
                return Some(1);
            }
        }
        i += 1;
    }
    None
}

/// Extract the routing domain from an HTTP request head buffer.
/// The buffer may hold a partial head ([`Peek::NeedMore`]) or a
/// complete one. Rules: the request line must look like
/// `METHOD SP target SP HTTP/x.y`; exactly one `Host` header is
/// required (HTTP/1.1 style); the host value may carry a port,
/// which is stripped; userinfo, whitespace and non-ASCII are
/// rejected via [`normalize_domain`].
pub fn peek_http_domain(buf: &[u8]) -> Peek {
    let end = match http_head_end(buf) {
        Some(end) => end,
        None => return Peek::NeedMore,
    };
    let head = &buf[..end];
    let text = match std::str::from_utf8(head) {
        Ok(t) => t,
        Err(_) => return Peek::Invalid,
    };
    let mut lines = text.split('\n');
    let request_line = lines.next().unwrap_or("").trim_end_matches('\r');
    let mut parts = request_line.split(' ');
    let method = parts.next().unwrap_or("");
    let _target = parts.next().unwrap_or("");
    let version = parts.next().unwrap_or("");
    if method.is_empty()
        || !method.bytes().all(|b| b.is_ascii_uppercase() || b == b'-')
        || !version.starts_with("HTTP/")
        || parts.next().is_some()
    {
        return Peek::Invalid;
    }
    let mut host: Option<&str> = None;
    for line in lines {
        let line = line.trim_end_matches('\r');
        if line.is_empty() {
            break;
        }
        // Header continuation (obs-fold) is rejected: it is a
        // classic request-smuggling shape and no sane client sends it.
        if line.starts_with(' ') || line.starts_with('\t') {
            return Peek::Invalid;
        }
        let Some((name, value)) = line.split_once(':') else {
            return Peek::Invalid;
        };
        if name.eq_ignore_ascii_case("host") {
            if host.is_some() {
                return Peek::Invalid; // duplicate Host
            }
            host = Some(value.trim());
        }
    }
    let Some(host) = host else {
        return Peek::Invalid;
    };
    // Strip an optional :port. Bracketed IPv6 hosts are not
    // routable domains here.
    let name = match host.rsplit_once(':') {
        Some((name, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => name,
        _ => host,
    };
    match normalize_domain(name) {
        Some(domain) => Peek::Domain(domain),
        None => Peek::Invalid,
    }
}

/// Bounds-checked cursor over a byte slice.
struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(n)?;
        let slice = self.buf.get(self.pos..end)?;
        self.pos = end;
        Some(slice)
    }
    fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }
    fn u16(&mut self) -> Option<u16> {
        let b = self.take(2)?;
        Some(u16::from_be_bytes([b[0], b[1]]))
    }
    fn u24(&mut self) -> Option<usize> {
        let b = self.take(3)?;
        Some(((b[0] as usize) << 16) | ((b[1] as usize) << 8) | b[2] as usize)
    }
    fn skip(&mut self, n: usize) -> Option<()> {
        self.take(n).map(|_| ())
    }
    fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }
}

/// Extract the SNI host name from a TLS ClientHello at the start of
/// `buf`. The buffer may hold a partial record ([`Peek::NeedMore`]
/// while the declared record length says more is coming). Only the
/// first record is examined; a ClientHello fragmented across
/// records is rejected as [`Peek::Invalid`] once the first record
/// is complete without containing the whole hello (real clients do
/// not fragment a hello that fits the gateway's read cap).
pub fn peek_tls_sni(buf: &[u8]) -> Peek {
    // TLS record header: type(1) version(2) length(2).
    if buf.len() < 5 {
        // Could still become a handshake record; but a first byte
        // that is not 0x16 never will.
        return if buf.first().map(|b| *b == 0x16).unwrap_or(true) {
            Peek::NeedMore
        } else {
            Peek::Invalid
        };
    }
    if buf[0] != 0x16 {
        return Peek::Invalid; // not a handshake record
    }
    let record_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    if record_len == 0 || record_len > 64 * 1024 {
        return Peek::Invalid;
    }
    if buf.len() < 5 + record_len {
        return Peek::NeedMore;
    }
    let record = &buf[5..5 + record_len];
    match parse_client_hello_sni(record) {
        Some(domain) => Peek::Domain(domain),
        None => Peek::Invalid,
    }
}

fn parse_client_hello_sni(record: &[u8]) -> Option<String> {
    let mut cur = Cursor {
        buf: record,
        pos: 0,
    };
    if cur.u8()? != 0x01 {
        return None; // not ClientHello
    }
    let hello_len = cur.u24()?;
    if hello_len > cur.remaining() {
        return None;
    }
    // client_version(2) + random(32)
    cur.skip(34)?;
    // session_id: u8 length + bytes
    let session_len = cur.u8()? as usize;
    cur.skip(session_len)?;
    // cipher_suites: u16 length + bytes (even, non-empty)
    let ciphers_len = cur.u16()? as usize;
    if ciphers_len == 0 || !ciphers_len.is_multiple_of(2) {
        return None;
    }
    cur.skip(ciphers_len)?;
    // compression_methods: u8 length + bytes
    let compression_len = cur.u8()? as usize;
    if compression_len == 0 {
        return None;
    }
    cur.skip(compression_len)?;
    // extensions: u16 length + bytes. Absent extensions = no SNI.
    if cur.remaining() == 0 {
        return None;
    }
    let extensions_len = cur.u16()? as usize;
    if extensions_len > cur.remaining() {
        return None;
    }
    let extensions_end = cur.pos + extensions_len;
    while cur.pos + 4 <= extensions_end {
        let ext_type = cur.u16()?;
        let ext_len = cur.u16()? as usize;
        if cur.pos + ext_len > extensions_end {
            return None;
        }
        if ext_type == 0x0000 {
            // server_name: list_len(2), then entries of
            // name_type(1) + name_len(2) + name. host_name = 0.
            let mut ext = Cursor {
                buf: cur.take(ext_len)?,
                pos: 0,
            };
            let list_len = ext.u16()? as usize;
            if list_len > ext.remaining() {
                return None;
            }
            while ext.remaining() >= 3 {
                let name_type = ext.u8()?;
                let name_len = ext.u16()? as usize;
                let name = ext.take(name_len)?;
                if name_type == 0 {
                    let name = std::str::from_utf8(name).ok()?;
                    return normalize_domain(name);
                }
            }
            return None;
        }
        cur.skip(ext_len)?;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_domain_rules() {
        assert_eq!(
            normalize_domain("Example.COM").as_deref(),
            Some("example.com")
        );
        assert_eq!(
            normalize_domain("app.example.com.").as_deref(),
            Some("app.example.com")
        );
        assert_eq!(
            normalize_domain("xn--nxasmq6b.example").as_deref(),
            Some("xn--nxasmq6b.example")
        );
        for bad in [
            "",
            "localhost",
            "-bad.example.com",
            "bad-.example.com",
            "a..example.com",
            ".example.com",
            "example.com..",
            "*.example.com",
            "under_score.example.com",
            "exa mple.com",
            "127.0.0.1",
            "example.123",
            "例子.example.com",
        ] {
            assert_eq!(normalize_domain(bad), None, "{:?} must be rejected", bad);
        }
        let long_label = format!("{}.example.com", "a".repeat(64));
        assert_eq!(normalize_domain(&long_label), None);
    }

    #[test]
    fn allowlist_exact_and_subdomain() {
        let list = vec!["example.com".to_string()];
        assert!(domain_allowed("example.com", &list));
        assert!(domain_allowed("app.example.com", &list));
        assert!(domain_allowed("deep.app.example.com", &list));
        assert!(!domain_allowed("badexample.com", &list));
        assert!(!domain_allowed("example.com.evil.test", &list));
        assert!(!domain_allowed("other.test", &list));
    }

    #[test]
    fn http_host_extraction() {
        let req = b"GET /index HTTP/1.1\r\nHost: App.Example.com:8080\r\nAccept: */*\r\n\r\nbody";
        assert_eq!(
            peek_http_domain(req),
            Peek::Domain("app.example.com".to_string())
        );
        // Partial head: need more.
        assert_eq!(
            peek_http_domain(b"GET / HTTP/1.1\r\nHost: a.test\r\n"),
            Peek::NeedMore
        );
        assert_eq!(peek_http_domain(b""), Peek::NeedMore);
        // LF-only head works.
        assert_eq!(
            peek_http_domain(b"GET / HTTP/1.0\nHost: b.test\n\n"),
            Peek::Domain("b.test".to_string())
        );
        // Missing / duplicate / folded Host, garbage request line.
        assert_eq!(
            peek_http_domain(b"GET / HTTP/1.1\r\nAccept: */*\r\n\r\n"),
            Peek::Invalid
        );
        assert_eq!(
            peek_http_domain(b"GET / HTTP/1.1\r\nHost: a.test\r\nHost: b.test\r\n\r\n"),
            Peek::Invalid
        );
        assert_eq!(
            peek_http_domain(b"GET / HTTP/1.1\r\nHost: a.test\r\n folded\r\n\r\n"),
            Peek::Invalid
        );
        assert_eq!(peek_http_domain(b"garbage\r\n\r\n"), Peek::Invalid);
        assert_eq!(
            peek_http_domain(b"GET / HTTP/1.1\r\nHost: user@a.test\r\n\r\n"),
            Peek::Invalid
        );
    }

    /// Build a minimal but well-formed TLS ClientHello record
    /// carrying `sni` (or no server_name extension when None).
    fn client_hello(sni: Option<&str>) -> Vec<u8> {
        let mut hello = Vec::new();
        hello.extend_from_slice(&[0x03, 0x03]); // client_version
        hello.extend_from_slice(&[7u8; 32]); // random
        hello.push(0); // session_id len
        hello.extend_from_slice(&[0, 2, 0x13, 0x01]); // cipher suites
        hello.extend_from_slice(&[1, 0]); // compression methods
        let mut extensions = Vec::new();
        if let Some(name) = sni {
            let mut entry = vec![0u8]; // host_name
            entry.extend_from_slice(&(name.len() as u16).to_be_bytes());
            entry.extend_from_slice(name.as_bytes());
            let mut ext_data = Vec::new();
            ext_data.extend_from_slice(&(entry.len() as u16).to_be_bytes());
            ext_data.extend_from_slice(&entry);
            extensions.extend_from_slice(&[0, 0]); // server_name
            extensions.extend_from_slice(&(ext_data.len() as u16).to_be_bytes());
            extensions.extend_from_slice(&ext_data);
        }
        hello.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        hello.extend_from_slice(&extensions);
        let mut record = vec![0x16, 0x03, 0x01];
        let body_len = 4 + hello.len();
        record.extend_from_slice(&(body_len as u16).to_be_bytes());
        record.push(0x01); // ClientHello
        record.extend_from_slice(&[
            ((hello.len() >> 16) & 0xff) as u8,
            ((hello.len() >> 8) & 0xff) as u8,
            (hello.len() & 0xff) as u8,
        ]);
        record.extend_from_slice(&hello);
        record
    }

    #[test]
    fn tls_sni_extraction() {
        let hello = client_hello(Some("App.Example.com"));
        assert_eq!(
            peek_tls_sni(&hello),
            Peek::Domain("app.example.com".to_string())
        );
        // Truncated record: need more, at every prefix length.
        for cut in 0..hello.len() {
            assert_eq!(peek_tls_sni(&hello[..cut]), Peek::NeedMore, "cut {}", cut);
        }
        // No SNI extension.
        assert_eq!(peek_tls_sni(&client_hello(None)), Peek::Invalid);
        // Not TLS at all.
        assert_eq!(peek_tls_sni(b"GET / HTTP/1.1\r\n\r\n"), Peek::Invalid);
        // Corrupted lengths must not panic and must reject.
        for i in 0..hello.len() {
            let mut broken = hello.clone();
            broken[i] ^= 0xff;
            let _ = peek_tls_sni(&broken); // any verdict, no panic
        }
    }
}
