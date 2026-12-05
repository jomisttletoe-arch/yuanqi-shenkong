//! Connection codes (连接码): one pasteable string that carries
//! everything a client or operator needs to connect — the server
//! address, the server TLS certificate fingerprint (pinned exactly
//! as `--tls-fingerprint` would pin it), the token, and a role hint.
//!
//! Format (version 1):
//!
//! ```text
//! yq1.<base64url-no-pad(payload || checksum)>
//! payload  = version(1) || role(1) || server_len(u16 BE) || server
//!            || fingerprint(32) || token_len(u16 BE) || token
//! checksum = first 4 bytes of
//!            SHA256("yuanqi-shenkong connection code v1\0" || payload)
//! ```
//!
//! The checksum exists to catch a truncated or mistyped paste before
//! any connection is attempted; it is not a signature — anyone who
//! has the code has the token inside it, so a connection code must
//! be treated exactly like a password. It is never logged by this
//! crate (the `Debug` impl redacts the token) and error messages
//! never echo the code or the token.
//!
//! Role hints: `Any` is the single-token mode code (the same token
//! works as client and as operator; the server decides the role
//! from the hello). `Client` / `Operator` come from a dual-token
//! server, where each code carries only that role's token. The hint
//! is advisory for the UI/CLI (it stops you pasting an operator code
//! into a client command); the server still binds the role to the
//! credential it matches, so a hint can never widen access.

use crate::config::validate_token;
use crate::tls::Fingerprint;
use anyhow::Result;
use sha2::{Digest, Sha256};
use std::fmt;

/// Version prefix of every connection code this build emits.
pub const CODE_PREFIX: &str = "yq1.";
const VERSION: u8 = 1;
const CHECKSUM_LEN: usize = 4;
const CHECKSUM_DOMAIN: &[u8] = b"yuanqi-shenkong connection code v1\0";
/// Sanity caps so a hostile paste cannot make the parser allocate
/// unbounded memory (the decoded payload is also capped).
const MAX_SERVER_BYTES: usize = 512;
const MAX_CODE_CHARS: usize = 8192;

/// Which role a connection code's token is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CodeRole {
    /// Single-token mode: one token, client and operator both.
    Any,
    /// Dual-token mode: the client token only.
    Client,
    /// Dual-token mode: the operator token only.
    Operator,
}

impl CodeRole {
    fn to_byte(self) -> u8 {
        match self {
            CodeRole::Any => 0,
            CodeRole::Client => 1,
            CodeRole::Operator => 2,
        }
    }

    fn from_byte(byte: u8) -> Option<CodeRole> {
        match byte {
            0 => Some(CodeRole::Any),
            1 => Some(CodeRole::Client),
            2 => Some(CodeRole::Operator),
            _ => None,
        }
    }

    /// Stable machine-readable name (`any` / `client` / `operator`).
    pub fn as_str(self) -> &'static str {
        match self {
            CodeRole::Any => "any",
            CodeRole::Client => "client",
            CodeRole::Operator => "operator",
        }
    }

    /// Parse the machine-readable name (CLI `--role`).
    pub fn parse(text: &str) -> Option<CodeRole> {
        match text.trim().to_ascii_lowercase().as_str() {
            "any" | "single" => Some(CodeRole::Any),
            "client" => Some(CodeRole::Client),
            "operator" => Some(CodeRole::Operator),
            _ => None,
        }
    }

    /// True when a code with this hint may drive a client connection.
    pub fn allows_client(self) -> bool {
        matches!(self, CodeRole::Any | CodeRole::Client)
    }

    /// True when a code with this hint may drive an operator connection.
    pub fn allows_operator(self) -> bool {
        matches!(self, CodeRole::Any | CodeRole::Operator)
    }
}

/// A decoded connection code. Holds the token: treat like a password.
#[derive(Clone, PartialEq, Eq)]
pub struct ConnectionCode {
    /// Server address, `host:port` (IPv6 in brackets).
    pub server: String,
    /// Pinned server TLS certificate fingerprint.
    pub fingerprint: Fingerprint,
    /// The token (single-token, client, or operator per `role`).
    pub token: String,
    /// Role hint (see module docs; advisory, server decides).
    pub role: CodeRole,
}

impl fmt::Debug for ConnectionCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectionCode")
            .field("server", &self.server)
            .field("fingerprint", &self.fingerprint)
            .field("token", &"<redacted>")
            .field("role", &self.role)
            .finish()
    }
}

/// Why a connection code was rejected. Messages are user-facing and
/// never contain the code or the token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CodeError {
    Empty,
    /// Not a `yq<N>.` code at all.
    BadPrefix,
    /// A `yq<N>.` code from a newer format version.
    UnsupportedVersion(String),
    /// Characters outside base64url, bad length, non-canonical bits.
    BadEncoding,
    /// Checksum mismatch: truncated or corrupted paste.
    ChecksumMismatch,
    /// Structurally invalid payload (message says what).
    BadPayload(String),
}

impl fmt::Display for CodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CodeError::Empty => write!(f, "连接码是空的 connection code is empty"),
            CodeError::BadPrefix => write!(
                f,
                "这不是连接码（应以 {} 开头）not a connection code (must start with {})",
                CODE_PREFIX, CODE_PREFIX
            ),
            CodeError::UnsupportedVersion(v) => write!(
                f,
                "连接码版本 {} 不受支持，请升级软件 unsupported connection code version {}; upgrade the app",
                v, v
            ),
            CodeError::BadEncoding => write!(
                f,
                "连接码格式损坏（含有非法字符或长度不对），请整串重新复制 \
                 connection code is malformed (bad characters or length); copy the whole string again"
            ),
            CodeError::ChecksumMismatch => write!(
                f,
                "连接码校验失败：多半是复制时截断了或改动了字符，请整串重新复制 \
                 connection code checksum failed: it was probably truncated or altered while copying; copy the whole string again"
            ),
            CodeError::BadPayload(msg) => {
                write!(f, "连接码内容无效：{} invalid connection code: {}", msg, msg)
            }
        }
    }
}

impl std::error::Error for CodeError {}

/// Validate a `host:port` server address for embedding in a code
/// (no DNS lookup: a hostname is fine, it resolves at connect time).
/// Wildcard addresses are refused: a code pointing at `0.0.0.0`
/// could never connect, so generating one would only mislead.
pub fn validate_code_server(server: &str) -> Result<(), CodeError> {
    let bad = |msg: &str| Err(CodeError::BadPayload(msg.to_string()));
    let server = server.trim();
    if server.is_empty() || server.len() > MAX_SERVER_BYTES {
        return bad("服务器地址为空或太长 server address is empty or too long");
    }
    if server
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '/' | '@' | '\\'))
    {
        return bad("服务器地址含有非法字符 server address contains invalid characters");
    }
    let (host, port_text) = if let Some(rest) = server.strip_prefix('[') {
        // [ipv6]:port
        let Some((host, after)) = rest.split_once(']') else {
            return bad("IPv6 地址缺少 ] IPv6 address is missing ]");
        };
        let Some(port) = after.strip_prefix(':') else {
            return bad("服务器地址缺少端口 server address is missing its port");
        };
        (host, port)
    } else {
        let Some((host, port)) = server.rsplit_once(':') else {
            return bad("服务器地址缺少端口（应为 host:port）server address must be host:port");
        };
        if host.contains(':') {
            return bad(
                "IPv6 地址要用方括号，如 [::1]:7000 bracket IPv6 addresses, e.g. [::1]:7000",
            );
        }
        (host, port)
    };
    if host.is_empty() {
        return bad("服务器地址缺少主机名 server address is missing its host");
    }
    match port_text.parse::<u32>() {
        Ok(port) if (1..=65535).contains(&port) => {}
        _ => return bad("服务器端口必须是 1-65535 server port must be 1-65535"),
    }
    if host == "0.0.0.0" || host == "::" {
        return bad(
            "0.0.0.0 / :: 是监听地址、不是可连接的地址，请填服务器的公网地址或域名 \
             0.0.0.0 / :: is a listen address, not a connectable one; use the server's public address or domain",
        );
    }
    Ok(())
}

impl ConnectionCode {
    /// Build and validate a code from its parts.
    pub fn new(
        server: &str,
        fingerprint: Fingerprint,
        token: &str,
        role: CodeRole,
    ) -> Result<ConnectionCode, CodeError> {
        let server = server.trim().to_string();
        validate_code_server(&server)?;
        validate_token(token, "token in connection code")
            .map_err(|e| CodeError::BadPayload(e.to_string()))?;
        Ok(ConnectionCode {
            server,
            fingerprint,
            token: token.to_string(),
            role,
        })
    }

    /// Encode as `yq1.<base64url>`. The result contains the token:
    /// handle it like a password.
    pub fn encode(&self) -> String {
        let mut payload =
            Vec::with_capacity(1 + 1 + 2 + self.server.len() + 32 + 2 + self.token.len());
        payload.push(VERSION);
        payload.push(self.role.to_byte());
        payload.extend_from_slice(&(self.server.len() as u16).to_be_bytes());
        payload.extend_from_slice(self.server.as_bytes());
        payload.extend_from_slice(self.fingerprint.as_bytes());
        payload.extend_from_slice(&(self.token.len() as u16).to_be_bytes());
        payload.extend_from_slice(self.token.as_bytes());
        let mut hasher = Sha256::new();
        hasher.update(CHECKSUM_DOMAIN);
        hasher.update(&payload);
        let digest = hasher.finalize();
        payload.extend_from_slice(&digest[..CHECKSUM_LEN]);
        format!("{}{}", CODE_PREFIX, base64url_encode(&payload))
    }

    /// Decode and strictly validate a pasted/scanned code. Outer and
    /// inner whitespace (line wraps from copying) is ignored;
    /// everything else must be exact, checksum included.
    pub fn decode(text: &str) -> Result<ConnectionCode, CodeError> {
        let compact: String = text.chars().filter(|c| !c.is_whitespace()).collect();
        if compact.is_empty() {
            return Err(CodeError::Empty);
        }
        if compact.len() > MAX_CODE_CHARS {
            return Err(CodeError::BadEncoding);
        }
        let Some(body) = compact.strip_prefix(CODE_PREFIX) else {
            // A yq<N>. prefix with another N is a version problem,
            // not a "not a code" problem: say so.
            if let Some(rest) = compact.strip_prefix("yq") {
                if let Some((digits, _)) = rest.split_once('.') {
                    if !digits.is_empty() && digits.chars().all(|c| c.is_ascii_digit()) {
                        return Err(CodeError::UnsupportedVersion(format!("yq{}", digits)));
                    }
                }
            }
            return Err(CodeError::BadPrefix);
        };
        let raw = base64url_decode(body).ok_or(CodeError::BadEncoding)?;
        if raw.len() < CHECKSUM_LEN + 1 + 1 + 2 + 1 + 32 + 2 + 1 {
            return Err(CodeError::ChecksumMismatch);
        }
        let (payload, checksum) = raw.split_at(raw.len() - CHECKSUM_LEN);
        let mut hasher = Sha256::new();
        hasher.update(CHECKSUM_DOMAIN);
        hasher.update(payload);
        let digest = hasher.finalize();
        // Constant-time compare; the checksum is not secret, but
        // there is no reason to leak a prefix oracle either.
        let mut diff = 0u8;
        for i in 0..CHECKSUM_LEN {
            diff |= digest[i] ^ checksum[i];
        }
        if diff != 0 {
            return Err(CodeError::ChecksumMismatch);
        }
        parse_payload(payload)
    }
}

fn parse_payload(payload: &[u8]) -> Result<ConnectionCode, CodeError> {
    let bad = |msg: &str| CodeError::BadPayload(msg.to_string());
    fn take<'a>(payload: &'a [u8], pos: &mut usize, n: usize) -> Result<&'a [u8], CodeError> {
        if payload.len() - *pos < n {
            return Err(CodeError::BadPayload(
                "内容被截断 payload is truncated".to_string(),
            ));
        }
        let slice = &payload[*pos..*pos + n];
        *pos += n;
        Ok(slice)
    }
    let mut pos = 0usize;
    let version = take(payload, &mut pos, 1)?[0];
    if version != VERSION {
        return Err(CodeError::UnsupportedVersion(format!("yq{}", version)));
    }
    let role = CodeRole::from_byte(take(payload, &mut pos, 1)?[0])
        .ok_or_else(|| bad("角色标记无效 unknown role marker"))?;
    let server_len = u16::from_be_bytes(take(payload, &mut pos, 2)?.try_into().unwrap()) as usize;
    if server_len == 0 || server_len > MAX_SERVER_BYTES {
        return Err(bad("服务器地址长度无效 bad server address length"));
    }
    let server = std::str::from_utf8(take(payload, &mut pos, server_len)?)
        .map_err(|_| bad("服务器地址不是有效文本 server address is not valid text"))?
        .to_string();
    validate_code_server(&server)?;
    let fingerprint_bytes: [u8; 32] = take(payload, &mut pos, 32)?.try_into().unwrap();
    let token_len = u16::from_be_bytes(take(payload, &mut pos, 2)?.try_into().unwrap()) as usize;
    let token = std::str::from_utf8(take(payload, &mut pos, token_len)?)
        .map_err(|_| bad("token 不是有效文本 token is not valid text"))?
        .to_string();
    if pos != payload.len() {
        return Err(bad("尾部有多余数据 trailing data after payload"));
    }
    validate_token(&token, "token in connection code")
        .map_err(|e| CodeError::BadPayload(e.to_string()))?;
    Ok(ConnectionCode {
        server,
        fingerprint: Fingerprint::from_bytes(fingerprint_bytes),
        token,
        role,
    })
}

const B64_ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn base64url_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity((data.len() * 4).div_ceil(3));
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64_ALPHABET[(n >> 18) as usize & 63] as char);
        out.push(B64_ALPHABET[(n >> 12) as usize & 63] as char);
        if chunk.len() > 1 {
            out.push(B64_ALPHABET[(n >> 6) as usize & 63] as char);
        }
        if chunk.len() > 2 {
            out.push(B64_ALPHABET[n as usize & 63] as char);
        }
    }
    out
}

/// Strict base64url without padding: rejects padding, foreign
/// characters, impossible lengths, and non-canonical trailing bits
/// (so two different strings never decode to the same code).
fn base64url_decode(text: &str) -> Option<Vec<u8>> {
    if text.is_empty() || text.len() % 4 == 1 {
        return None;
    }
    let mut values = Vec::with_capacity(text.len());
    for c in text.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return None,
        };
        values.push(v);
    }
    let mut out = Vec::with_capacity(values.len() * 3 / 4);
    for chunk in values.chunks(4) {
        let mut n: u32 = 0;
        for (i, v) in chunk.iter().enumerate() {
            n |= (*v as u32) << (18 - 6 * i);
        }
        out.push((n >> 16) as u8);
        if chunk.len() > 2 {
            out.push((n >> 8) as u8);
        }
        if chunk.len() > 3 {
            out.push(n as u8);
        }
        // Canonical form: unused low bits of the last symbol are 0.
        let unused_bits = match chunk.len() {
            2 => 4,
            3 => 2,
            _ => 0,
        };
        if unused_bits > 0 {
            let last = chunk[chunk.len() - 1];
            if last & ((1u8 << unused_bits) - 1) != 0 {
                return None;
            }
        }
    }
    // Belt and braces: re-encoding must reproduce the input exactly.
    if base64url_encode(&out) != text {
        return None;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOKEN: &str = "test-token-0123456789-abcdefghijklmnopqrstuv";

    fn sample(role: CodeRole) -> ConnectionCode {
        ConnectionCode::new(
            "example.com:7000",
            Fingerprint::from_bytes([7u8; 32]),
            TOKEN,
            role,
        )
        .unwrap()
    }

    #[test]
    fn round_trip_all_roles() {
        for role in [CodeRole::Any, CodeRole::Client, CodeRole::Operator] {
            let code = sample(role);
            let text = code.encode();
            assert!(text.starts_with("yq1."));
            assert_eq!(ConnectionCode::decode(&text).unwrap(), code);
            // Whitespace from a wrapped copy is tolerated.
            let wrapped = format!("  {}\n{}  ", &text[..20], &text[20..]);
            assert_eq!(ConnectionCode::decode(&wrapped).unwrap(), code);
        }
    }

    #[test]
    fn round_trip_ipv6_and_unicode_token() {
        let code = ConnectionCode::new(
            "[2001:db8::1]:7000",
            Fingerprint::from_bytes([255u8; 32]),
            "令牌令牌令牌令牌令牌令牌令牌令牌令牌令牌令牌令牌令牌令牌令牌令牌",
            CodeRole::Any,
        )
        .unwrap();
        assert_eq!(ConnectionCode::decode(&code.encode()).unwrap(), code);
    }

    #[test]
    fn truncation_is_caught() {
        let text = sample(CodeRole::Any).encode();
        for cut in [4, 10, text.len() / 2, text.len() - 1, text.len() - 5] {
            let err = ConnectionCode::decode(&text[..cut]).unwrap_err();
            assert!(
                matches!(
                    err,
                    CodeError::ChecksumMismatch | CodeError::BadEncoding | CodeError::BadPrefix
                ),
                "cut {} gave {:?}",
                cut,
                err
            );
        }
    }

    #[test]
    fn tampering_is_caught() {
        let text = sample(CodeRole::Any).encode();
        // Flip one payload character to another valid base64url char.
        let mut bytes = text.clone().into_bytes();
        let idx = 12;
        bytes[idx] = if bytes[idx] == b'A' { b'B' } else { b'A' };
        let tampered = String::from_utf8(bytes).unwrap();
        assert_eq!(
            ConnectionCode::decode(&tampered).unwrap_err(),
            CodeError::ChecksumMismatch
        );
        // Foreign characters and padding are rejected outright.
        assert_eq!(
            ConnectionCode::decode(&format!("{}=", text)).unwrap_err(),
            CodeError::BadEncoding
        );
        assert_eq!(
            ConnectionCode::decode("yq1.!!!not-base64!!!").unwrap_err(),
            CodeError::BadEncoding
        );
    }

    #[test]
    fn version_and_prefix_errors_are_clear() {
        assert_eq!(ConnectionCode::decode("").unwrap_err(), CodeError::Empty);
        assert_eq!(
            ConnectionCode::decode("hello").unwrap_err(),
            CodeError::BadPrefix
        );
        let text = sample(CodeRole::Any).encode();
        let future = format!("yq2.{}", &text[4..]);
        assert_eq!(
            ConnectionCode::decode(&future).unwrap_err(),
            CodeError::UnsupportedVersion("yq2".to_string())
        );
    }

    #[test]
    fn bad_parts_are_rejected_at_build() {
        let fp = Fingerprint::from_bytes([1u8; 32]);
        // Short token, wildcard server, missing port, port 0.
        assert!(ConnectionCode::new("example.com:7000", fp, "short", CodeRole::Any).is_err());
        assert!(ConnectionCode::new("0.0.0.0:7000", fp, TOKEN, CodeRole::Any).is_err());
        assert!(ConnectionCode::new("[::]:7000", fp, TOKEN, CodeRole::Any).is_err());
        assert!(ConnectionCode::new("example.com", fp, TOKEN, CodeRole::Any).is_err());
        assert!(ConnectionCode::new("example.com:0", fp, TOKEN, CodeRole::Any).is_err());
        assert!(ConnectionCode::new("example.com:99999", fp, TOKEN, CodeRole::Any).is_err());
        assert!(ConnectionCode::new("exa mple.com:7000", fp, TOKEN, CodeRole::Any).is_err());
    }

    #[test]
    fn debug_and_errors_never_leak_the_token() {
        let code = sample(CodeRole::Any);
        let debug = format!("{:?}", code);
        assert!(!debug.contains(TOKEN));
        assert!(debug.contains("<redacted>"));
    }

    #[test]
    fn role_hint_permissions() {
        assert!(CodeRole::Any.allows_client() && CodeRole::Any.allows_operator());
        assert!(CodeRole::Client.allows_client() && !CodeRole::Client.allows_operator());
        assert!(!CodeRole::Operator.allows_client() && CodeRole::Operator.allows_operator());
        assert_eq!(CodeRole::parse("operator"), Some(CodeRole::Operator));
        assert_eq!(CodeRole::parse("bogus"), None);
    }
}
