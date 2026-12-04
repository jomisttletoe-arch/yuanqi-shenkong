//! TLS for the control channel: trust model, client connect, server
//! identity.
//!
//! Every control connection (tunnel client or operator) is TLS 1.2 or
//! 1.3 with ALPN `yuanqi-shenkong/1`. There is no plaintext mode and
//! no silent fallback: a peer that does not speak TLS, or whose
//! certificate is not trusted under the rules below, never sees an
//! auth token or any application frame.
//!
//! How a client decides to trust the server certificate, in order:
//!
//! 1. **Pinned fingerprint.** If the user configured a fingerprint
//!    (`--tls-fingerprint`) or a previous first-use confirmation stored
//!    one in the known-hosts file, the leaf certificate's SHA-256
//!    fingerprint must match exactly. A mismatch is a hard failure
//!    before auth; it is never silently updated. An explicit
//!    fingerprint that disagrees with the stored pin also fails.
//! 2. **Custom CA.** If `--tls-ca-cert` is configured, the chain must
//!    verify against that CA and the name (endpoint host, or
//!    `--tls-server-name`) must match the certificate. Failure is a
//!    hard failure with no first-use fallback. A configured/stored
//!    pin must *also* match.
//! 3. **Public CA.** With no pin and no custom CA, the Mozilla root
//!    store (webpki-roots) is tried. A publicly valid certificate for
//!    the right name is accepted with no prompt and no stored pin, so
//!    CA rotation keeps working.
//! 4. **Confirmed first use.** If public-CA verification fails (the
//!    usual case for the server's generated self-signed identity), a
//!    provisional handshake completes *only* to learn the fingerprint.
//!    No auth or application frame is sent on it. The user is asked to
//!    confirm the fingerprint through the [`TrustPrompt`] callback;
//!    on approval the pin is stored in known-hosts and a fresh
//!    connection is made under rule 1. Rejection, or no prompt
//!    callback (non-interactive), fails before auth and reports the
//!    fingerprint plus the exact `--tls-fingerprint` flag to use.
//!
//! Certificate expiry (not-before / not-after) is enforced in every
//! mode, including pinned and first-use, and handshake signatures are
//! always verified by rustls/webpki. Client session resumption is
//! disabled so the certificate is checked on every reconnect.
//!
//! The server identity is either a supplied PEM chain + key
//! (`--tls-cert` / `--tls-key`, e.g. a CA-issued domain certificate)
//! or a persistent generated self-signed ECDSA P-256 identity stored
//! next to the server (`yuanqi-server-cert.pem` /
//! `yuanqi-server-key.pem`, key mode 0600 on Unix). Its fingerprint
//! is logged at startup so the operator can pin or compare it.
//!
//! Traffic counters, when supplied, wrap the raw TCP stream *below*
//! TLS, so they count actual ciphertext bytes on the socket
//! (handshake + records), never double-counted with frame bytes.

use crate::config::sanitize_for_log;
use crate::stats::TrafficCounters;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{CertificateError, ClientConfig, DigitallySignedStruct, Error as RustlsError};
use rustls::{RootCertStore, ServerConfig, SignatureScheme};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fmt;
use std::future::Future;
use std::io::{self, Write};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{lookup_host, TcpStream};
use tokio::time::timeout;
use tokio_rustls::{TlsAcceptor, TlsConnector};

/// ALPN protocol offered by Rust clients and required to match when a
/// client offers ALPN at all. A client that offers no ALPN (older
/// Android cannot set it) is still accepted.
pub const ALPN_PROTOCOL: &[u8] = b"yuanqi-shenkong/1";

/// Generated server certificate file name (in the cert directory).
pub const SERVER_CERT_FILE: &str = "yuanqi-server-cert.pem";
/// Generated server key file name (in the cert directory).
pub const SERVER_KEY_FILE: &str = "yuanqi-server-key.pem";
/// Known-hosts file name (in the OS config directory by default).
pub const KNOWN_HOSTS_FILE: &str = "known_hosts.toml";

/// TLS handshake budget on both sides. The trust prompt is *not*
/// inside this budget: it runs after a provisional handshake, on a
/// connection that is then dropped and remade, so a slow human cannot
/// eat the server's auth window.
pub const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

const MAX_PEM_FILE_BYTES: u64 = 1024 * 1024;
const MAX_KNOWN_HOSTS_BYTES: u64 = 1024 * 1024;

// ---------------------------------------------------------------------------
// Fingerprint
// ---------------------------------------------------------------------------

/// SHA-256 fingerprint of a leaf certificate (DER), displayed as
/// `SHA256:AA:BB:...`. Parsing accepts an optional `SHA256:` /
/// `SHA256=` prefix, optional colons or whitespace between byte
/// pairs, and either case.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Fingerprint([u8; 32]);

impl Fingerprint {
    /// Fingerprint of a DER-encoded certificate.
    pub fn of_der(der: &[u8]) -> Fingerprint {
        let digest = Sha256::digest(der);
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(&digest);
        Fingerprint(bytes)
    }

    pub fn from_bytes(bytes: [u8; 32]) -> Fingerprint {
        Fingerprint(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Display for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SHA256:")?;
        for (i, b) in self.0.iter().enumerate() {
            if i > 0 {
                write!(f, ":")?;
            }
            write!(f, "{:02X}", b)?;
        }
        Ok(())
    }
}

impl fmt::Debug for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Fingerprint({})", self)
    }
}

impl FromStr for Fingerprint {
    type Err = TlsError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let invalid = || {
            TlsError::InvalidFingerprint(
                "invalid SHA-256 fingerprint: expected 64 hex digits, \
                 optionally colon-separated and optionally prefixed \
                 with SHA256: (for example SHA256:AA:BB:...)"
                    .to_string(),
            )
        };
        let mut text = s.trim();
        // Optional prefix, either case, ':' or '=' separator. Note a
        // bare colon-separated fingerprint also contains ':' early,
        // so only strip when the word SHA256 really leads.
        if text.len() > 7 && text[..6].eq_ignore_ascii_case("sha256") {
            let rest = &text[6..];
            if let Some(stripped) = rest.strip_prefix(':').or_else(|| rest.strip_prefix('=')) {
                text = stripped.trim();
            }
        }
        let mut hex = String::with_capacity(64);
        for c in text.chars() {
            match c {
                ':' | ' ' | '\t' => {}
                c if c.is_ascii_hexdigit() => hex.push(c),
                _ => return Err(invalid()),
            }
        }
        if hex.len() != 64 {
            return Err(invalid());
        }
        let mut bytes = [0u8; 32];
        for i in 0..32 {
            bytes[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).map_err(|_| invalid())?;
        }
        Ok(Fingerprint(bytes))
    }
}

impl serde::Serialize for Fingerprint {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> serde::Deserialize<'de> for Fingerprint {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        text.parse().map_err(serde::de::Error::custom)
    }
}

// ---------------------------------------------------------------------------
// Trust types
// ---------------------------------------------------------------------------

/// How the server certificate came to be trusted on a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TrustMethod {
    /// Leaf fingerprint matched a configured or stored pin.
    Pinned,
    /// The user confirmed the fingerprint on first use; it has been
    /// stored in known-hosts and will be a pin from now on.
    ConfirmedFirstUse,
    /// Chain + name verified against a CA (custom `--tls-ca-cert`,
    /// or the Mozilla root store when nothing was configured).
    CaVerified,
}

impl TrustMethod {
    /// Short stable label for logs / UI badges.
    pub fn as_str(&self) -> &'static str {
        match self {
            TrustMethod::Pinned => "pinned",
            TrustMethod::ConfirmedFirstUse => "confirmed-first-use",
            TrustMethod::CaVerified => "ca-verified",
        }
    }
}

impl fmt::Display for TrustMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TrustMethod::Pinned => write!(f, "pinned fingerprint"),
            TrustMethod::ConfirmedFirstUse => write!(f, "confirmed on first use"),
            TrustMethod::CaVerified => write!(f, "CA verified"),
        }
    }
}

/// What a client learned about the TLS connection it just made.
/// Safe to log and to show in a UI: no secrets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsConnectionInfo {
    /// Leaf certificate fingerprint (always known: pin, CA and
    /// first-use paths all capture it).
    pub fingerprint: Fingerprint,
    pub trust_method: TrustMethod,
    /// e.g. `TLS 1.3`; `None` only if rustls did not report one.
    pub protocol_version: Option<String>,
    /// e.g. `TLS13_AES_256_GCM_SHA384`.
    pub cipher_suite: Option<String>,
    /// Negotiated ALPN, e.g. `yuanqi-shenkong/1`.
    pub alpn: Option<String>,
    /// Name the certificate was checked against (endpoint host or
    /// the `--tls-server-name` override).
    pub server_name: String,
}

impl fmt::Display for TlsConnectionInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} ({}, {}, {})",
            self.fingerprint,
            self.trust_method,
            self.protocol_version.as_deref().unwrap_or("TLS"),
            self.cipher_suite.as_deref().unwrap_or("unknown suite")
        )
    }
}

/// A first-use confirmation request handed to the [`TrustPrompt`]
/// callback. No auth frame has been sent when this is shown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustPromptRequest {
    /// Server endpoint as configured (`host:port`).
    pub server: String,
    /// Fingerprint the user is being asked to trust.
    pub fingerprint: Fingerprint,
    /// Why CA verification did not already settle it.
    pub ca_error: Option<String>,
}

/// The user's answer to a [`TrustPromptRequest`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustDecision {
    Trust,
    Reject,
}

/// Async first-use prompt. The CLI implements it with a stderr
/// question + typed `yes`; the GUI implements it with a dialog. The
/// future must be `Send` so it can run on the connection task.
pub type TrustPrompt = Arc<
    dyn Fn(TrustPromptRequest) -> Pin<Box<dyn Future<Output = TrustDecision> + Send>> + Send + Sync,
>;

/// Build a [`TrustPrompt`] from an async closure.
pub fn trust_prompt<F, Fut>(f: F) -> TrustPrompt
where
    F: Fn(TrustPromptRequest) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = TrustDecision> + Send + 'static,
{
    Arc::new(move |req| Box::pin(f(req)))
}

// ---------------------------------------------------------------------------
// Options
// ---------------------------------------------------------------------------

/// Client/operator TLS settings. `Default` is the zero-config path:
/// public-CA verification, else confirmed-first-use against the
/// default known-hosts file, prompting via `prompt` (which the
/// caller must supply for first use to be possible).
#[derive(Clone, Default)]
pub struct ClientTlsOptions {
    /// Explicit leaf fingerprint pin (`--tls-fingerprint`).
    pub fingerprint: Option<Fingerprint>,
    /// Known-hosts file (`--tls-known-hosts`); `None` uses
    /// [`default_known_hosts_path`].
    pub known_hosts: Option<PathBuf>,
    /// Custom CA bundle PEM (`--tls-ca-cert`); strict, no fallback.
    pub ca_cert: Option<PathBuf>,
    /// Name to verify the certificate against (`--tls-server-name`);
    /// `None` derives it from the endpoint host.
    pub server_name: Option<String>,
    /// First-use confirmation callback; `None` means non-interactive
    /// (first use then fails with the fingerprint + flag to pass).
    pub prompt: Option<TrustPrompt>,
}

impl fmt::Debug for ClientTlsOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientTlsOptions")
            .field("fingerprint", &self.fingerprint)
            .field("known_hosts", &self.known_hosts)
            .field("ca_cert", &self.ca_cert)
            .field("server_name", &self.server_name)
            .field("prompt", &self.prompt.as_ref().map(|_| "<prompt callback>"))
            .finish()
    }
}

/// Server TLS identity settings. With neither `cert_path` nor
/// `key_path`, a persistent self-signed identity is loaded or
/// generated in `cert_dir` (default: current directory). With both,
/// that PEM chain + key is loaded. Exactly one is an error.
#[derive(Debug, Clone, Default)]
pub struct ServerTlsOptions {
    pub cert_path: Option<PathBuf>,
    pub key_path: Option<PathBuf>,
    pub cert_dir: Option<PathBuf>,
    /// Extra SANs for a generated identity (DNS names or IPs),
    /// repeatable `--tls-name`. Ignored for a supplied cert/key.
    pub names: Vec<String>,
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// Typed TLS/trust failures. The client reconnect loop uses
/// [`TlsError::is_fatal`] to tell "retry with backoff" (network,
/// generic handshake) from "stop and tell the user" (pin mismatch,
/// rejected/unavailable prompt, invalid TLS configuration, CA or
/// expiry failure). Messages are actionable and contain no secrets;
/// fingerprints are public and are shown on purpose.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TlsError {
    /// Bad local TLS configuration (unparseable CA file, bad server
    /// name, only one of cert/key, ...).
    InvalidConfig(String),
    /// A fingerprint string that does not parse.
    InvalidFingerprint(String),
    /// Leaf fingerprint differs from the configured/stored pin.
    FingerprintMismatch {
        server: String,
        expected: Fingerprint,
        actual: Fingerprint,
    },
    /// Explicit `--tls-fingerprint` disagrees with the stored pin.
    /// Checked before connecting; nothing is silently updated.
    PinConflict {
        server: String,
        explicit: Fingerprint,
        stored: Fingerprint,
    },
    /// The user rejected the first-use prompt.
    TrustRejected {
        server: String,
        fingerprint: Fingerprint,
    },
    /// First use needs confirmation but no prompt is available
    /// (non-interactive). Carries the fingerprint and the exact flag.
    PromptUnavailable {
        server: String,
        fingerprint: Fingerprint,
        reason: String,
    },
    /// Certificate failed strict verification: custom-CA chain/name,
    /// expiry, not-yet-valid, or unparseable. No fallback was tried.
    CertificateInvalid {
        server: String,
        fingerprint: Option<Fingerprint>,
        reason: String,
    },
    /// Handshake failed without a trust verdict: plaintext peer,
    /// protocol error, timeout, reset. Retried by the client loop.
    Handshake { server: String, reason: String },
    /// Known-hosts file unreadable/corrupt/unwritable. A corrupt
    /// file is never overwritten.
    KnownHosts { path: PathBuf, reason: String },
    /// DNS/TCP connect failure. Retried by the client loop.
    Connect { server: String, reason: String },
    /// Server identity could not be loaded or generated.
    Identity(String),
}

impl TlsError {
    /// True when retrying cannot fix it and the user must act:
    /// trust failures and invalid configuration. Network and generic
    /// handshake failures return false (backoff and retry).
    pub fn is_fatal(&self) -> bool {
        !matches!(self, TlsError::Connect { .. } | TlsError::Handshake { .. })
    }

    /// The leaf fingerprint involved, when one was seen.
    pub fn fingerprint(&self) -> Option<Fingerprint> {
        match self {
            TlsError::FingerprintMismatch { actual, .. } => Some(*actual),
            TlsError::TrustRejected { fingerprint, .. } => Some(*fingerprint),
            TlsError::PromptUnavailable { fingerprint, .. } => Some(*fingerprint),
            TlsError::CertificateInvalid { fingerprint, .. } => *fingerprint,
            _ => None,
        }
    }
}

impl fmt::Display for TlsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TlsError::InvalidConfig(msg) => write!(f, "invalid TLS configuration: {}", msg),
            TlsError::InvalidFingerprint(msg) => write!(f, "{}", msg),
            TlsError::FingerprintMismatch {
                server,
                expected,
                actual,
            } => write!(
                f,
                "TLS fingerprint mismatch for {}: expected pinned {}, \
                 but the server presented {}. The connection was \
                 refused before authentication. If the server identity \
                 was deliberately rotated, verify the new fingerprint \
                 out of band (the server logs it at startup), then \
                 forget the old pin and reconnect; otherwise treat \
                 this as a possible man-in-the-middle and do not \
                 connect",
                server, expected, actual
            ),
            TlsError::PinConflict {
                server,
                explicit,
                stored,
            } => write!(
                f,
                "configured TLS fingerprint {} for {} disagrees with \
                 the stored known-hosts pin {}. Nothing was updated. \
                 Verify which fingerprint the server really has (it \
                 logs it at startup), then either fix \
                 --tls-fingerprint or forget the stored pin",
                explicit, server, stored
            ),
            TlsError::TrustRejected {
                server,
                fingerprint,
            } => write!(
                f,
                "TLS trust for {} ({}) was rejected; connection \
                 refused before authentication. If this fingerprint \
                 is the server's (it logs it at startup), reconnect \
                 and confirm it, or pass --tls-fingerprint {}",
                server, fingerprint, fingerprint
            ),
            TlsError::PromptUnavailable {
                server,
                fingerprint,
                reason,
            } => write!(
                f,
                "cannot verify TLS certificate for {} automatically \
                 ({}), and no interactive confirmation is available. \
                 The server presented {}. Verify that fingerprint \
                 out of band (the server logs it at startup), then \
                 reconnect interactively to confirm it once, or pass \
                 --tls-fingerprint {}",
                server, reason, fingerprint, fingerprint
            ),
            TlsError::CertificateInvalid {
                server,
                fingerprint,
                reason,
            } => {
                write!(
                    f,
                    "TLS certificate for {} is not acceptable: {}",
                    server, reason
                )?;
                if let Some(fp) = fingerprint {
                    write!(f, " (leaf {})", fp)?;
                }
                write!(f, ". The connection was refused before authentication")
            }
            TlsError::Handshake { server, reason } => write!(
                f,
                "TLS handshake with {} failed: {}. The peer may not \
                 speak TLS (an old plaintext server?), may require a \
                 different protocol, or the connection was reset. \
                 There is no plaintext fallback",
                server, reason
            ),
            TlsError::KnownHosts { path, reason } => {
                write!(f, "known-hosts file {}: {}", path.display(), reason)
            }
            TlsError::Connect { server, reason } => {
                write!(f, "cannot connect to {}: {}", server, reason)
            }
            TlsError::Identity(msg) => write!(f, "server TLS identity: {}", msg),
        }
    }
}

impl std::error::Error for TlsError {}

// ---------------------------------------------------------------------------
// Counting stream (ciphertext byte accounting below TLS)
// ---------------------------------------------------------------------------

/// TCP stream wrapper that counts bytes actually read/written at the
/// socket, i.e. TLS ciphertext including handshake and record
/// overhead. Sits below the TLS layer so frame bytes are never
/// double-counted. With no counters it is a pass-through.
pub struct CountingStream {
    inner: TcpStream,
    stats: Option<Arc<TrafficCounters>>,
}

impl fmt::Debug for CountingStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CountingStream")
            .field("peer", &self.inner.peer_addr().ok())
            .field("counting", &self.stats.is_some())
            .finish()
    }
}

impl CountingStream {
    pub fn new(inner: TcpStream, stats: Option<Arc<TrafficCounters>>) -> CountingStream {
        CountingStream { inner, stats }
    }

    pub fn peer_addr(&self) -> io::Result<SocketAddr> {
        self.inner.peer_addr()
    }
}

impl AsyncRead for CountingStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        let before = buf.filled().len();
        let result = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let std::task::Poll::Ready(Ok(())) = &result {
            if let Some(stats) = &self.stats {
                stats.add_down((buf.filled().len() - before) as u64);
            }
        }
        result
    }
}

impl AsyncWrite for CountingStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let std::task::Poll::Ready(Ok(n)) = &result {
            if let Some(stats) = &self.stats {
                stats.add_up(*n as u64);
            }
        }
        result
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// A client-side TLS control stream.
pub type ClientTlsStream = tokio_rustls::client::TlsStream<CountingStream>;
/// A server-side TLS control stream.
pub type ServerTlsStream = tokio_rustls::server::TlsStream<CountingStream>;
/// Read half of a split [`ClientTlsStream`].
pub type ClientReadHalf = tokio::io::ReadHalf<ClientTlsStream>;
/// Write half of a split [`ClientTlsStream`].
pub type ClientWriteHalf = tokio::io::WriteHalf<ClientTlsStream>;
/// Read half of a split [`ServerTlsStream`].
pub type ServerReadHalf = tokio::io::ReadHalf<ServerTlsStream>;
/// Write half of a split [`ServerTlsStream`].
pub type ServerWriteHalf = tokio::io::WriteHalf<ServerTlsStream>;

// ---------------------------------------------------------------------------
// Endpoint parsing and known-hosts
// ---------------------------------------------------------------------------

struct Endpoint {
    /// Host part as dialled (DNS name, IPv4, or bare IPv6).
    host: String,
    /// Normalized `host:port` known-hosts key: DNS lower-cased with
    /// any trailing dot stripped, IPs canonical, IPv6 bracketed.
    key: String,
}

fn parse_endpoint(server: &str) -> Result<Endpoint, TlsError> {
    let invalid = |msg: &str| {
        TlsError::InvalidConfig(format!(
            "bad server address {:?}: {}; expected host:port, \
             [ipv6]:port, or name:port",
            sanitize_for_log(server),
            msg
        ))
    };
    let text = server.trim();
    if text.is_empty()
        || text.chars().any(|c| c.is_control() || c.is_whitespace())
        || text.contains("://")
        || text.contains('/')
    {
        return Err(invalid("not a host:port endpoint"));
    }
    let (host, port) = if let Some(rest) = text.strip_prefix('[') {
        let (host, after) = rest.split_once(']').ok_or_else(|| invalid("missing ']'"))?;
        let port = after
            .strip_prefix(':')
            .ok_or_else(|| invalid("expected ]:port"))?;
        (host.to_string(), port.to_string())
    } else {
        let (host, port) = text
            .rsplit_once(':')
            .ok_or_else(|| invalid("missing :port"))?;
        if host.contains(':') {
            return Err(invalid("IPv6 addresses must be in brackets"));
        }
        (host.to_string(), port.to_string())
    };
    if host.is_empty() {
        return Err(invalid("empty host"));
    }
    // Port: numeric (normalized, 1-65535) or a service name.
    let port_key = match port.parse::<u32>() {
        Ok(n) if (1..=65535).contains(&n) => n.to_string(),
        Ok(_) => return Err(invalid("port out of range")),
        Err(_) => {
            if port.is_empty() || !port.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
                return Err(invalid("bad port"));
            }
            port.to_ascii_lowercase()
        }
    };
    let host_key = if let Ok(ip) = host.parse::<IpAddr>() {
        match ip {
            IpAddr::V6(v6) => format!("[{}]", v6),
            IpAddr::V4(v4) => v4.to_string(),
        }
    } else {
        host.trim_end_matches('.').to_ascii_lowercase()
    };
    if host_key.is_empty() {
        return Err(invalid("empty host"));
    }
    Ok(Endpoint {
        key: format!("{}:{}", host_key, port_key),
        host,
    })
}

/// Normalized known-hosts key for a `host:port` endpoint, e.g.
/// `Example.COM.:7000` and `example.com:7000` are the same host.
pub fn normalize_endpoint(server: &str) -> Result<String, TlsError> {
    Ok(parse_endpoint(server)?.key)
}

/// Default known-hosts path: `yuanqi-shenkong/known_hosts.toml`
/// inside the OS config directory. `None` when the OS reports no
/// config directory (then first-use storage is unavailable unless
/// the caller configures a path).
pub fn default_known_hosts_path() -> Option<PathBuf> {
    dirs::config_dir().map(|d| d.join("yuanqi-shenkong").join(KNOWN_HOSTS_FILE))
}

#[derive(serde::Serialize, serde::Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct KnownHostsFile {
    #[serde(default)]
    hosts: BTreeMap<String, String>,
}

/// Load and validate the known-hosts map. A missing file is an empty
/// map; a corrupt file is a hard error (callers must never overwrite
/// it, so a typo cannot silently reset every pin).
fn load_known_hosts(path: &Path) -> Result<BTreeMap<String, Fingerprint>, TlsError> {
    let err = |reason: String| TlsError::KnownHosts {
        path: path.to_path_buf(),
        reason,
    };
    let metadata = match std::fs::metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(e) => return Err(err(format!("cannot stat file: {}", e))),
    };
    if !metadata.is_file() {
        return Err(err("not a regular file".to_string()));
    }
    if metadata.len() > MAX_KNOWN_HOSTS_BYTES {
        return Err(err(format!(
            "file is {} bytes (max {}); refusing to parse it",
            metadata.len(),
            MAX_KNOWN_HOSTS_BYTES
        )));
    }
    let text =
        std::fs::read_to_string(path).map_err(|e| err(format!("cannot read file: {}", e)))?;
    let parsed: KnownHostsFile = toml::from_str(&text).map_err(|e| {
        err(format!(
            "file is corrupt ({}); fix or remove it deliberately — \
             it will not be overwritten automatically",
            sanitize_for_log(&e.to_string())
        ))
    })?;
    let mut out = BTreeMap::new();
    for (key, value) in parsed.hosts {
        // Keys must already be normalized endpoints; anything else
        // means the file was hand-edited into a shape we cannot
        // trust to match lookups.
        let normalized = normalize_endpoint(&key).map_err(|_| {
            err(format!(
                "entry {:?} is not a valid host:port endpoint; fix or \
                 remove the file deliberately",
                sanitize_for_log(&key)
            ))
        })?;
        if normalized != key {
            return Err(err(format!(
                "entry {:?} is not normalized (expected {:?}); fix or \
                 remove the file deliberately",
                sanitize_for_log(&key),
                normalized
            )));
        }
        let fingerprint: Fingerprint = value.parse().map_err(|_| {
            err(format!(
                "entry {:?} does not hold a valid SHA-256 fingerprint; \
                 fix or remove the file deliberately",
                sanitize_for_log(&key)
            ))
        })?;
        out.insert(key, fingerprint);
    }
    Ok(out)
}

/// Atomically replace the known-hosts file: write a temp file in the
/// same directory (0600 on Unix), fsync, rename over the target,
/// fsync the directory. A directory we create is 0700 on Unix; an
/// existing directory's permissions are left alone.
fn store_known_hosts(path: &Path, hosts: &BTreeMap<String, Fingerprint>) -> Result<(), TlsError> {
    let err = |reason: String| TlsError::KnownHosts {
        path: path.to_path_buf(),
        reason,
    };
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."));
    if !parent.exists() {
        std::fs::create_dir_all(&parent).map_err(|e| {
            err(format!(
                "cannot create directory {}: {}",
                parent.display(),
                e
            ))
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o700));
        }
    }
    let file = KnownHostsFile {
        hosts: hosts
            .iter()
            .map(|(k, v)| (k.clone(), v.to_string()))
            .collect(),
    };
    let mut text = String::from(
        "# 元启深空 known hosts: pinned TLS server fingerprints.\n\
         # Managed automatically on confirmed first use; deleting an\n\
         # entry forgets that pin and the next connection asks again.\n",
    );
    text.push_str(
        &toml::to_string(&file).map_err(|e| err(format!("cannot serialize known hosts: {}", e)))?,
    );
    let tmp_name = format!(
        ".known_hosts.toml.tmp-{}-{:08x}",
        std::process::id(),
        random_u32()
    );
    let tmp_path = parent.join(tmp_name);
    let write_result = (|| -> io::Result<()> {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut tmp = options.open(&tmp_path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // Exactly 0600 regardless of umask.
            tmp.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
        tmp.write_all(text.as_bytes())?;
        tmp.sync_all()?;
        drop(tmp);
        std::fs::rename(&tmp_path, path)?;
        #[cfg(unix)]
        {
            // Best effort: make the rename itself durable.
            if let Ok(dir) = std::fs::File::open(&parent) {
                let _ = dir.sync_all();
            }
        }
        Ok(())
    })();
    if let Err(e) = write_result {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err(format!("cannot store pin: {}", e)));
    }
    Ok(())
}

fn random_u32() -> u32 {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let mut z = nanos ^ ((std::process::id() as u64) << 32);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    (z ^ (z >> 31)) as u32
}

fn resolve_known_hosts_path(path: Option<&Path>) -> Result<PathBuf, TlsError> {
    match path {
        Some(p) => Ok(p.to_path_buf()),
        None => default_known_hosts_path().ok_or_else(|| {
            TlsError::InvalidConfig(
                "no OS config directory is available for the default \
                 known-hosts file; configure an explicit known-hosts \
                 path (--tls-known-hosts)"
                    .to_string(),
            )
        }),
    }
}

/// Stored pin for `server`, if any. `path: None` uses the default
/// known-hosts file. For GUI display / forget flows.
pub fn known_host_fingerprint(
    server: &str,
    path: Option<&Path>,
) -> Result<Option<Fingerprint>, TlsError> {
    let key = normalize_endpoint(server)?;
    let path = resolve_known_hosts_path(path)?;
    Ok(load_known_hosts(&path)?.get(&key).copied())
}

/// Forget the stored pin for `server`. Returns true when an entry
/// was removed. The next connection to that server will go through
/// CA verification / first-use confirmation again. A corrupt file
/// is an error and is left untouched.
pub fn forget_known_host(server: &str, path: Option<&Path>) -> Result<bool, TlsError> {
    let key = normalize_endpoint(server)?;
    let path = resolve_known_hosts_path(path)?;
    let mut hosts = load_known_hosts(&path)?;
    if hosts.remove(&key).is_none() {
        return Ok(false);
    }
    store_known_hosts(&path, &hosts)?;
    Ok(true)
}

// ---------------------------------------------------------------------------
// Certificate validity (minimal DER walk; expiry in every mode)
// ---------------------------------------------------------------------------

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Days since 1970-01-01 for a civil date (Howard Hinnant's
/// algorithm, reimplemented).
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = ((m + 9) % 12) as i64;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

/// Inverse of [`days_from_civil`]: (year, month, day).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn format_unix_date(unix: i64) -> String {
    let days = unix.div_euclid(86400);
    let secs = unix.rem_euclid(86400);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02} UTC",
        y,
        m,
        d,
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

/// One DER TLV: returns (tag, content, rest). Rejects indefinite
/// lengths and multi-byte tags, neither of which appears in the
/// certificate header fields walked here.
fn der_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    if tag & 0x1f == 0x1f {
        return None;
    }
    let (&first_len, rest) = rest.split_first()?;
    let (len, rest) = if first_len & 0x80 == 0 {
        (first_len as usize, rest)
    } else {
        let n = (first_len & 0x7f) as usize;
        if n == 0 || n > 4 || rest.len() < n {
            return None;
        }
        let mut len = 0usize;
        for &b in &rest[..n] {
            len = (len << 8) | b as usize;
        }
        (len, &rest[n..])
    };
    if rest.len() < len {
        return None;
    }
    Some((tag, &rest[..len], &rest[len..]))
}

fn parse_asn1_time(tag: u8, content: &[u8]) -> Option<i64> {
    let text = std::str::from_utf8(content).ok()?;
    let digits = |s: &str| -> Option<i64> {
        if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        s.parse().ok()
    };
    // Split off the zone: 'Z' or ±HHMM at the end.
    let (body, offset_secs) = if let Some(body) = text.strip_suffix('Z') {
        (body, 0i64)
    } else if text.len() > 5 {
        let (body, zone) = text.split_at(text.len() - 5);
        let sign = match zone.as_bytes()[0] {
            b'+' => 1i64,
            b'-' => -1i64,
            _ => return None,
        };
        let zh = digits(&zone[1..3])?;
        let zm = digits(&zone[3..5])?;
        if zh > 23 || zm > 59 {
            return None;
        }
        (body, sign * (zh * 3600 + zm * 60))
    } else {
        return None;
    };
    // Fractional seconds (GeneralizedTime only): drop them; expiry
    // granularity of a second is plenty here.
    let body = match body.split_once('.') {
        Some((head, frac)) => {
            if frac.is_empty() || !frac.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            head
        }
        None => body,
    };
    let (year, rest) = match tag {
        0x17 => {
            // UTCTime YYMMDDHHMM[SS]
            if body.len() != 10 && body.len() != 12 {
                return None;
            }
            let yy = digits(&body[..2])?;
            (if yy >= 50 { 1900 + yy } else { 2000 + yy }, &body[2..])
        }
        0x18 => {
            // GeneralizedTime YYYYMMDDHHMM[SS]
            if body.len() != 12 && body.len() != 14 {
                return None;
            }
            (digits(&body[..4])?, &body[4..])
        }
        _ => return None,
    };
    let month = digits(&rest[0..2])? as u32;
    let day = digits(&rest[2..4])? as u32;
    let hour = digits(&rest[4..6])?;
    let minute = digits(&rest[6..8])?;
    let second = if rest.len() == 10 {
        digits(&rest[8..10])?
    } else {
        0
    };
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }
    Some(
        days_from_civil(year, month, day) * 86400 + hour * 3600 + minute * 60 + second
            - offset_secs,
    )
}

/// (not_before, not_after) unix seconds from a DER certificate:
/// Certificate ::= SEQUENCE { tbsCertificate SEQUENCE {
/// [0] version OPTIONAL, serial, signature, issuer,
/// validity SEQUENCE { notBefore, notAfter }, ... }, ... }
fn cert_validity(der: &[u8]) -> Option<(i64, i64)> {
    let (tag, cert, _) = der_tlv(der)?;
    if tag != 0x30 {
        return None;
    }
    let (tag, tbs, _) = der_tlv(cert)?;
    if tag != 0x30 {
        return None;
    }
    let mut rest = tbs;
    // Optional [0] EXPLICIT version.
    let (tag, _, after) = der_tlv(rest)?;
    if tag == 0xa0 {
        rest = after;
    }
    // serialNumber, signature, issuer: three TLVs to skip.
    for _ in 0..3 {
        let (_, _, after) = der_tlv(rest)?;
        rest = after;
    }
    let (tag, validity, _) = der_tlv(rest)?;
    if tag != 0x30 {
        return None;
    }
    let (tag1, not_before, rest) = der_tlv(validity)?;
    let (tag2, not_after, _) = der_tlv(rest)?;
    Some((
        parse_asn1_time(tag1, not_before)?,
        parse_asn1_time(tag2, not_after)?,
    ))
}

// ---------------------------------------------------------------------------
// Client verifier: one handshake, every trust rule
// ---------------------------------------------------------------------------

#[derive(Clone)]
enum VerifyMode {
    /// Custom CA configured: chain + name must verify; pin (explicit
    /// or stored) must also match when present.
    StrictCa { pin: Option<Fingerprint> },
    /// Pin configured or stored, no custom CA: fingerprint + expiry
    /// decide; CA chain is not consulted.
    Pinned { expected: Fingerprint },
    /// Nothing configured: try the Mozilla roots. Success is
    /// CA-verified; failure completes provisionally so the caller
    /// can ask the user about the captured fingerprint. Expiry is
    /// still a hard failure here.
    Provisional,
}

/// What the verifier saw, read back after the handshake to build the
/// typed error / trust verdict. The verifier itself can only return
/// rustls errors, which do not carry our context.
#[derive(Default, Debug)]
struct Capture {
    leaf: Mutex<Option<Fingerprint>>,
    /// CA verification failure reason (provisional or strict).
    ca_error: Mutex<Option<String>>,
    /// Expiry / encoding failure reason: always fatal.
    cert_error: Mutex<Option<String>>,
    pin_mismatch: Mutex<Option<(Fingerprint, Fingerprint)>>,
}

impl Capture {
    fn set<T>(slot: &Mutex<Option<T>>, value: T) {
        *slot.lock().unwrap_or_else(|e| e.into_inner()) = Some(value);
    }
    fn get<T: Clone>(slot: &Mutex<Option<T>>) -> Option<T> {
        slot.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

#[derive(Debug)]
struct TrustVerifier {
    inner: Arc<rustls::client::WebPkiServerVerifier>,
    mode: VerifyMode,
    capture: Arc<Capture>,
}

impl fmt::Debug for VerifyMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            VerifyMode::StrictCa { .. } => write!(f, "StrictCa"),
            VerifyMode::Pinned { .. } => write!(f, "Pinned"),
            VerifyMode::Provisional => write!(f, "Provisional"),
        }
    }
}

impl ServerCertVerifier for TrustVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        let fingerprint = Fingerprint::of_der(end_entity.as_ref());
        Capture::set(&self.capture.leaf, fingerprint);

        // Expiry in every mode, checked ourselves so pinned /
        // first-use connections get the same clear verdict as CA
        // ones. An unparseable certificate is never trusted.
        match cert_validity(end_entity.as_ref()) {
            Some((not_before, not_after)) => {
                let now_secs = now.as_secs() as i64;
                if now_secs < not_before {
                    Capture::set(
                        &self.capture.cert_error,
                        format!(
                            "certificate is not valid yet (not before {}); \
                             check the server clock and certificate",
                            format_unix_date(not_before)
                        ),
                    );
                    return Err(RustlsError::InvalidCertificate(
                        CertificateError::NotValidYet,
                    ));
                }
                if now_secs > not_after {
                    Capture::set(
                        &self.capture.cert_error,
                        format!(
                            "certificate expired on {}; the server must \
                             renew or regenerate its identity (a new \
                             fingerprint will need confirming again)",
                            format_unix_date(not_after)
                        ),
                    );
                    return Err(RustlsError::InvalidCertificate(CertificateError::Expired));
                }
            }
            None => {
                Capture::set(
                    &self.capture.cert_error,
                    "certificate could not be parsed".to_string(),
                );
                return Err(RustlsError::InvalidCertificate(
                    CertificateError::BadEncoding,
                ));
            }
        }
        // Full webpki parse (signature algorithm, extensions) even
        // when the chain will not be consulted.
        if let Err(e) = rustls::server::ParsedCertificate::try_from(end_entity) {
            Capture::set(
                &self.capture.cert_error,
                format!("certificate could not be parsed: {}", e),
            );
            return Err(e);
        }

        // Pin first: a mismatch is the strongest signal and must be
        // reported as itself, not masked by a CA complaint.
        let pin = match &self.mode {
            VerifyMode::StrictCa { pin } => *pin,
            VerifyMode::Pinned { expected } => Some(*expected),
            VerifyMode::Provisional => None,
        };
        if let Some(expected) = pin {
            if expected != fingerprint {
                Capture::set(&self.capture.pin_mismatch, (expected, fingerprint));
                return Err(RustlsError::General(
                    "pinned fingerprint mismatch".to_string(),
                ));
            }
        }

        match &self.mode {
            VerifyMode::Pinned { .. } => Ok(ServerCertVerified::assertion()),
            VerifyMode::StrictCa { .. } => {
                match self.inner.verify_server_cert(
                    end_entity,
                    intermediates,
                    server_name,
                    ocsp_response,
                    now,
                ) {
                    Ok(v) => Ok(v),
                    Err(e) => {
                        Capture::set(
                            &self.capture.ca_error,
                            format!(
                                "custom CA verification failed for name \
                                 {}: {}",
                                server_name.to_str(),
                                e
                            ),
                        );
                        Err(e)
                    }
                }
            }
            VerifyMode::Provisional => {
                match self.inner.verify_server_cert(
                    end_entity,
                    intermediates,
                    server_name,
                    ocsp_response,
                    now,
                ) {
                    Ok(v) => Ok(v),
                    Err(e) => {
                        // Provisional accept: the caller must not send
                        // anything until the user confirms this exact
                        // fingerprint, and then reconnects pinned.
                        Capture::set(
                            &self.capture.ca_error,
                            format!(
                                "not verified by a public CA for name {}: {}",
                                server_name.to_str(),
                                e
                            ),
                        );
                        Ok(ServerCertVerified::assertion())
                    }
                }
            }
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

fn mozilla_roots() -> RootCertStore {
    RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    }
}

fn load_ca_roots(path: &Path) -> Result<RootCertStore, TlsError> {
    let invalid = |msg: String| {
        TlsError::InvalidConfig(format!("CA certificate file {}: {}", path.display(), msg))
    };
    let metadata =
        std::fs::metadata(path).map_err(|e| invalid(format!("cannot read file: {}", e)))?;
    if metadata.len() > MAX_PEM_FILE_BYTES {
        return Err(invalid(format!(
            "file is {} bytes (max {})",
            metadata.len(),
            MAX_PEM_FILE_BYTES
        )));
    }
    let mut reader = io::BufReader::new(
        std::fs::File::open(path).map_err(|e| invalid(format!("cannot open file: {}", e)))?,
    );
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut reader)
        .collect::<Result<_, _>>()
        .map_err(|e| invalid(format!("cannot parse PEM: {}", e)))?;
    if certs.is_empty() {
        return Err(invalid(
            "no CERTIFICATE block found; pass a PEM CA bundle".to_string(),
        ));
    }
    let mut roots = RootCertStore::empty();
    for (i, cert) in certs.into_iter().enumerate() {
        roots
            .add(cert)
            .map_err(|e| invalid(format!("certificate {} is not a usable CA: {}", i + 1, e)))?;
    }
    Ok(roots)
}

fn build_client_config(
    mode: VerifyMode,
    roots: RootCertStore,
) -> Result<(Arc<ClientConfig>, Arc<Capture>), TlsError> {
    let capture = Arc::new(Capture::default());
    // `builder()` resolves the process-default provider from crate
    // features (ring only here), avoiding the deprecated
    // `crypto::ring::default_provider()` call. Versions default to
    // TLS 1.2 + 1.3.
    let inner = rustls::client::WebPkiServerVerifier::builder(Arc::new(roots))
        .build()
        .map_err(|e| TlsError::InvalidConfig(format!("cannot build CA verifier: {}", e)))?;
    let verifier = Arc::new(TrustVerifier {
        inner,
        mode,
        capture: capture.clone(),
    });
    let mut config = ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    config.alpn_protocols = vec![ALPN_PROTOCOL.to_vec()];
    // No resumption: the certificate is re-checked on every
    // reconnect, so a rotated/revoked identity cannot ride a ticket.
    config.resumption = rustls::client::Resumption::disabled();
    Ok((Arc::new(config), capture))
}

/// Resolve every address for `server` (10 s) and TCP-connect to the
/// first that answers (5 s each). Once a TCP connection exists the
/// TLS verdict on it is final; we never shop other addresses for a
/// certificate we like better.
async fn tcp_connect(server: &str) -> Result<(TcpStream, SocketAddr), TlsError> {
    let connect_err = |reason: String| TlsError::Connect {
        server: server.to_string(),
        reason,
    };
    let addrs: Vec<SocketAddr> = timeout(Duration::from_secs(10), lookup_host(server))
        .await
        .map_err(|_| connect_err("DNS lookup timed out".to_string()))?
        .map_err(|e| connect_err(format!("cannot resolve address: {}", e)))?
        .collect();
    if addrs.is_empty() {
        return Err(connect_err("cannot resolve address".to_string()));
    }
    let mut last_err = String::new();
    for addr in addrs {
        match timeout(Duration::from_secs(5), TcpStream::connect(addr)).await {
            Ok(Ok(stream)) => {
                let _ = stream.set_nodelay(true);
                return Ok((stream, addr));
            }
            Ok(Err(e)) => last_err = format!("connect to {} failed: {}", addr, e),
            Err(_) => last_err = format!("connect to {} timed out", addr),
        }
    }
    Err(connect_err(last_err))
}

struct Attempt {
    stream: ClientTlsStream,
    peer: SocketAddr,
    fingerprint: Fingerprint,
    /// Set when this connection is only provisional (public CA
    /// failed, no pin): the caller must prompt before any use, and
    /// this stream must be dropped either way.
    provisional_ca_error: Option<String>,
    protocol_version: Option<String>,
    cipher_suite: Option<String>,
    alpn: Option<String>,
}

async fn attempt_connect(
    server: &str,
    server_name: &ServerName<'static>,
    mode: VerifyMode,
    roots: RootCertStore,
    stats: &Option<Arc<TrafficCounters>>,
) -> Result<Attempt, TlsError> {
    let (config, capture) = build_client_config(mode.clone(), roots)?;
    let (tcp, peer) = tcp_connect(server).await?;
    let counting = CountingStream::new(tcp, stats.clone());
    let connector = TlsConnector::from(config);
    let handshake = connector.connect(server_name.clone(), counting);
    let stream = match timeout(TLS_HANDSHAKE_TIMEOUT, handshake).await {
        Ok(Ok(stream)) => stream,
        Ok(Err(e)) => return Err(map_handshake_error(server, &capture, &e)),
        Err(_) => {
            return Err(TlsError::Handshake {
                server: server.to_string(),
                reason: format!(
                    "handshake timed out after {}s",
                    TLS_HANDSHAKE_TIMEOUT.as_secs()
                ),
            })
        }
    };
    let fingerprint = Capture::get(&capture.leaf).ok_or_else(|| TlsError::Handshake {
        server: server.to_string(),
        reason: "server presented no certificate".to_string(),
    })?;
    let provisional_ca_error = match mode {
        VerifyMode::Provisional => Capture::get(&capture.ca_error),
        _ => None,
    };
    let (_, conn) = stream.get_ref();
    let protocol_version = conn.protocol_version().map(|v| match v {
        rustls::ProtocolVersion::TLSv1_3 => "TLS 1.3".to_string(),
        rustls::ProtocolVersion::TLSv1_2 => "TLS 1.2".to_string(),
        other => format!("{:?}", other),
    });
    let cipher_suite = conn
        .negotiated_cipher_suite()
        .map(|s| format!("{:?}", s.suite()));
    let alpn = conn
        .alpn_protocol()
        .map(|p| String::from_utf8_lossy(p).into_owned());
    Ok(Attempt {
        stream,
        peer,
        fingerprint,
        provisional_ca_error,
        protocol_version,
        cipher_suite,
        alpn,
    })
}

fn map_handshake_error(server: &str, capture: &Capture, error: &io::Error) -> TlsError {
    if let Some((expected, actual)) = Capture::get(&capture.pin_mismatch) {
        return TlsError::FingerprintMismatch {
            server: server.to_string(),
            expected,
            actual,
        };
    }
    if let Some(reason) = Capture::get(&capture.cert_error) {
        return TlsError::CertificateInvalid {
            server: server.to_string(),
            fingerprint: Capture::get(&capture.leaf),
            reason,
        };
    }
    if let Some(reason) = Capture::get(&capture.ca_error) {
        // Only strict mode reaches here with a CA error (provisional
        // mode accepts and reports through the prompt path).
        return TlsError::CertificateInvalid {
            server: server.to_string(),
            fingerprint: Capture::get(&capture.leaf),
            reason,
        };
    }
    TlsError::Handshake {
        server: server.to_string(),
        reason: sanitize_for_log(&error.to_string()),
    }
}

/// Connect to `server` (`host:port`) over TLS under the trust rules
/// in the module docs. On success returns the stream, the peer
/// address, and what was verified. No auth/application frame may be
/// sent before this returns, and none ever is inside it: a
/// first-use provisional connection is dropped and remade pinned
/// after approval, so the returned stream is always fully trusted.
pub async fn connect_tls(
    server: &str,
    options: &ClientTlsOptions,
    stats: Option<Arc<TrafficCounters>>,
) -> Result<(ClientTlsStream, SocketAddr, TlsConnectionInfo), TlsError> {
    let endpoint = parse_endpoint(server)?;
    let name_text = options
        .server_name
        .clone()
        .unwrap_or_else(|| endpoint.host.trim_end_matches('.').to_string());
    let server_name = ServerName::try_from(name_text.clone()).map_err(|_| {
        TlsError::InvalidConfig(format!(
            "{:?} is not a valid TLS server name; pass \
             --tls-server-name with the DNS name or IP the server \
             certificate is issued for",
            sanitize_for_log(&name_text)
        ))
    })?;

    // Stored pin (if a known-hosts path resolves). A corrupt file is
    // fatal here even in CA mode: pins must never be silently
    // skipped because the file broke.
    let known_hosts_path = options
        .known_hosts
        .clone()
        .or_else(default_known_hosts_path);
    let stored_pin = match &known_hosts_path {
        Some(path) => load_known_hosts(path)?.get(&endpoint.key).copied(),
        None => None,
    };
    if let (Some(explicit), Some(stored)) = (options.fingerprint, stored_pin) {
        if explicit != stored {
            return Err(TlsError::PinConflict {
                server: server.to_string(),
                explicit,
                stored,
            });
        }
    }
    let pin = options.fingerprint.or(stored_pin);

    let (mode, roots, trust_method) = if let Some(ca_path) = &options.ca_cert {
        (
            VerifyMode::StrictCa { pin },
            load_ca_roots(ca_path)?,
            if options.fingerprint.is_some() {
                TrustMethod::Pinned
            } else {
                TrustMethod::CaVerified
            },
        )
    } else if let Some(expected) = pin {
        (
            VerifyMode::Pinned { expected },
            mozilla_roots(),
            TrustMethod::Pinned,
        )
    } else {
        (
            VerifyMode::Provisional,
            mozilla_roots(),
            TrustMethod::CaVerified,
        )
    };

    let attempt = attempt_connect(server, &server_name, mode, roots, &stats).await?;
    let Some(ca_error) = attempt.provisional_ca_error.clone() else {
        let info = TlsConnectionInfo {
            fingerprint: attempt.fingerprint,
            trust_method,
            protocol_version: attempt.protocol_version,
            cipher_suite: attempt.cipher_suite,
            alpn: attempt.alpn,
            server_name: name_text,
        };
        return Ok((attempt.stream, attempt.peer, info));
    };

    // First use: this stream carried no auth and is dropped now.
    // Ask, store, then reconnect pinned so the real session runs on
    // a connection whose certificate matched the confirmed pin.
    let fingerprint = attempt.fingerprint;
    drop(attempt);
    let Some(prompt) = &options.prompt else {
        return Err(TlsError::PromptUnavailable {
            server: server.to_string(),
            fingerprint,
            reason: ca_error,
        });
    };
    let decision = prompt(TrustPromptRequest {
        server: server.to_string(),
        fingerprint,
        ca_error: Some(ca_error.clone()),
    })
    .await;
    if decision != TrustDecision::Trust {
        return Err(TlsError::TrustRejected {
            server: server.to_string(),
            fingerprint,
        });
    }
    let Some(path) = &known_hosts_path else {
        return Err(TlsError::PromptUnavailable {
            server: server.to_string(),
            fingerprint,
            reason: format!(
                "{}; the confirmation also could not be stored \
                 because no known-hosts path is available — pass \
                 --tls-known-hosts PATH or --tls-fingerprint {}",
                ca_error, fingerprint
            ),
        });
    };
    // Re-load before storing: the file may have changed (or broken)
    // while the prompt was up, and a corrupt file is never
    // overwritten. A pin that appeared meanwhile must agree.
    let mut hosts = load_known_hosts(path)?;
    if let Some(existing) = hosts.get(&endpoint.key) {
        if *existing != fingerprint {
            return Err(TlsError::PinConflict {
                server: server.to_string(),
                explicit: fingerprint,
                stored: *existing,
            });
        }
    }
    hosts.insert(endpoint.key.clone(), fingerprint);
    store_known_hosts(path, &hosts).map_err(|e| match e {
        TlsError::KnownHosts { path, reason } => TlsError::KnownHosts {
            path,
            reason: format!(
                "{}; the confirmed fingerprint {} was not stored, so \
                 the connection was refused — fix the path or pass \
                 --tls-fingerprint {}",
                reason, fingerprint, fingerprint
            ),
        },
        other => other,
    })?;
    tracing::info!(
        "pinned TLS fingerprint {} for {} in {}",
        fingerprint,
        server,
        path.display()
    );

    let attempt = attempt_connect(
        server,
        &server_name,
        VerifyMode::Pinned {
            expected: fingerprint,
        },
        mozilla_roots(),
        &stats,
    )
    .await?;
    let info = TlsConnectionInfo {
        fingerprint: attempt.fingerprint,
        trust_method: TrustMethod::ConfirmedFirstUse,
        protocol_version: attempt.protocol_version,
        cipher_suite: attempt.cipher_suite,
        alpn: attempt.alpn,
        server_name: name_text,
    };
    Ok((attempt.stream, attempt.peer, info))
}

/// Accept one TLS connection on the server side, with the handshake
/// timeout. Plaintext peers fail here; the caller logs the failure
/// and counts it toward the auth-failure limiter. Absent ALPN is
/// accepted (older Android); a mismatched offered ALPN is rejected
/// by rustls.
pub async fn accept_tls(
    acceptor: &TlsAcceptor,
    stream: TcpStream,
    peer: SocketAddr,
    stats: Option<Arc<TrafficCounters>>,
) -> Result<ServerTlsStream, TlsError> {
    let counting = CountingStream::new(stream, stats);
    match timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(counting)).await {
        Ok(Ok(stream)) => Ok(stream),
        Ok(Err(e)) => Err(TlsError::Handshake {
            server: peer.to_string(),
            reason: sanitize_for_log(&e.to_string()),
        }),
        Err(_) => Err(TlsError::Handshake {
            server: peer.to_string(),
            reason: format!(
                "handshake timed out after {}s",
                TLS_HANDSHAKE_TIMEOUT.as_secs()
            ),
        }),
    }
}

// ---------------------------------------------------------------------------
// Server identity
// ---------------------------------------------------------------------------

/// A loaded (or freshly generated) server identity, ready to accept.
pub struct ServerIdentity {
    pub acceptor: TlsAcceptor,
    /// Leaf fingerprint: log it, pin it, compare it out of band.
    pub fingerprint: Fingerprint,
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
    /// True when this call generated a new self-signed identity.
    pub generated: bool,
}

impl fmt::Debug for ServerIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerIdentity")
            .field("fingerprint", &self.fingerprint)
            .field("cert_path", &self.cert_path)
            .field("key_path", &self.key_path)
            .field("generated", &self.generated)
            .finish()
    }
}

fn identity_err(msg: String) -> TlsError {
    TlsError::Identity(msg)
}

fn read_pem_file(path: &Path, what: &str) -> Result<Vec<u8>, TlsError> {
    let metadata = std::fs::metadata(path)
        .map_err(|e| identity_err(format!("cannot read {} {}: {}", what, path.display(), e)))?;
    if metadata.len() > MAX_PEM_FILE_BYTES {
        return Err(identity_err(format!(
            "{} {} is {} bytes (max {})",
            what,
            path.display(),
            metadata.len(),
            MAX_PEM_FILE_BYTES
        )));
    }
    std::fs::read(path)
        .map_err(|e| identity_err(format!("cannot read {} {}: {}", what, path.display(), e)))
}

/// Warn (never fail) on identity problems the operator should fix
/// but clients enforce anyway: expired / not-yet-valid leaf, and a
/// key file readable beyond its owner.
fn warn_identity_problems(cert_path: &Path, key_path: &Path, leaf_der: &[u8]) {
    #[cfg(not(unix))]
    let _ = key_path; // key-permission warning is Unix-only
    if let Some((not_before, not_after)) = cert_validity(leaf_der) {
        let now = now_unix();
        if now > not_after {
            tracing::warn!(
                "server TLS certificate {} expired on {}; clients will \
                 refuse it until it is renewed or regenerated",
                cert_path.display(),
                format_unix_date(not_after)
            );
        } else if now < not_before {
            tracing::warn!(
                "server TLS certificate {} is not valid before {}; \
                 clients will refuse it until then (check the clock)",
                cert_path.display(),
                format_unix_date(not_before)
            );
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(md) = std::fs::metadata(key_path) {
            let mode = md.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                tracing::warn!(
                    "server TLS key {} is accessible beyond its owner \
                     (mode {:o}); restrict it with: chmod 600 {}",
                    key_path.display(),
                    mode,
                    key_path.display()
                );
            }
        }
    }
}

fn build_acceptor(
    cert_path: &Path,
    key_path: &Path,
    generated: bool,
) -> Result<ServerIdentity, TlsError> {
    let cert_pem = read_pem_file(cert_path, "certificate file")?;
    let mut cert_reader = io::BufReader::new(&cert_pem[..]);
    let chain: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_reader)
        .collect::<Result<_, _>>()
        .map_err(|e| {
            identity_err(format!(
                "cannot parse certificate file {}: {}",
                cert_path.display(),
                e
            ))
        })?;
    if chain.is_empty() {
        return Err(identity_err(format!(
            "certificate file {} holds no CERTIFICATE block; expected \
             a PEM chain with the leaf first, then intermediates",
            cert_path.display()
        )));
    }
    let fingerprint = Fingerprint::of_der(chain[0].as_ref());
    warn_identity_problems(cert_path, key_path, chain[0].as_ref());

    let key_pem = read_pem_file(key_path, "key file")?;
    let mut key_reader = io::BufReader::new(&key_pem[..]);
    // Accepts PKCS#8, EC (SEC1) and RSA (PKCS#1) PEM keys. The key
    // bytes are never logged or included in errors.
    let key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut key_reader)
        .map_err(|e| {
            identity_err(format!(
                "cannot parse key file {}: {}",
                key_path.display(),
                e
            ))
        })?
        .ok_or_else(|| {
            identity_err(format!(
                "key file {} holds no supported private key (expected \
                 an unencrypted PKCS#8, EC or RSA PEM key)",
                key_path.display()
            ))
        })?;

    let mut config = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .map_err(|e| {
            identity_err(format!(
                "certificate {} and key {} do not form a usable \
                 identity (mismatched or unsupported key?): {}",
                cert_path.display(),
                key_path.display(),
                e
            ))
        })?;
    config.alpn_protocols = vec![ALPN_PROTOCOL.to_vec()];
    Ok(ServerIdentity {
        acceptor: TlsAcceptor::from(Arc::new(config)),
        fingerprint,
        cert_path: cert_path.to_path_buf(),
        key_path: key_path.to_path_buf(),
        generated,
    })
}

/// Validate one configured SAN name for a generated identity.
fn validate_san_name(name: &str) -> Result<String, TlsError> {
    let name = name.trim().trim_end_matches('.');
    if name.is_empty() || name.len() > 253 {
        return Err(TlsError::InvalidConfig(format!(
            "bad TLS name {:?}: expected a DNS name or IP address",
            sanitize_for_log(name)
        )));
    }
    ServerName::try_from(name.to_string()).map_err(|_| {
        TlsError::InvalidConfig(format!(
            "bad TLS name {:?}: expected a DNS name or IP address \
             (no wildcards, underscores, or ports)",
            sanitize_for_log(name)
        ))
    })?;
    Ok(name.to_string())
}

fn generate_identity(
    cert_path: &Path,
    key_path: &Path,
    listen: SocketAddr,
    names: &[String],
) -> Result<ServerIdentity, TlsError> {
    // SANs: localhost + loopback IPs always, the specific listen IP
    // when there is one, then configured names. De-duplicated,
    // order-stable.
    let mut sans: Vec<String> = vec![
        "localhost".to_string(),
        "127.0.0.1".to_string(),
        "::1".to_string(),
    ];
    if !listen.ip().is_unspecified() {
        sans.push(listen.ip().to_string());
    }
    if names.len() > 64 {
        return Err(TlsError::InvalidConfig(
            "too many TLS names (max 64)".to_string(),
        ));
    }
    for name in names {
        sans.push(validate_san_name(name)?);
    }
    let mut seen = std::collections::HashSet::new();
    sans.retain(|s| seen.insert(s.to_ascii_lowercase()));

    let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
        .map_err(|e| identity_err(format!("cannot generate ECDSA P-256 key: {}", e)))?;
    let mut params = rcgen::CertificateParams::new(sans)
        .map_err(|e| identity_err(format!("cannot build certificate parameters: {}", e)))?;
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "yuanqi-shenkong server");
    params.is_ca = rcgen::IsCa::ExplicitNoCa;
    params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    // About one day of clock-skew grace, ten years of life. Dates
    // are whole days (UTC midnight) around today.
    let today_days = now_unix().div_euclid(86400);
    let (by, bm, bd) = civil_from_days(today_days - 1);
    let (ny, nm, nd) = civil_from_days(today_days);
    let not_after_day = if nm == 2 && nd == 29 { 28 } else { nd };
    params.not_before = rcgen::date_time_ymd(by as i32, bm as u8, bd as u8);
    params.not_after = rcgen::date_time_ymd((ny + 10) as i32, nm as u8, not_after_day as u8);
    let cert = params
        .self_signed(&key_pair)
        .map_err(|e| identity_err(format!("cannot self-sign certificate: {}", e)))?;

    // Key first, create_new, 0600: never overwrite an existing
    // identity, and never leave a cert whose key we failed to write
    // (the reverse order could strand a mismatched pair).
    let write_new = |path: &Path, contents: &str, mode: u32| -> Result<(), TlsError> {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(mode);
        }
        #[cfg(not(unix))]
        let _ = mode;
        let mut file = options.open(path).map_err(|e| {
            if e.kind() == io::ErrorKind::AlreadyExists {
                identity_err(format!(
                    "{} appeared while generating the server identity; \
                     restart to load the existing identity instead of \
                     overwriting it",
                    path.display()
                ))
            } else {
                identity_err(format!("cannot create {}: {}", path.display(), e))
            }
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // Exactly `mode` regardless of umask (key 0600, cert 0644).
            file.set_permissions(std::fs::Permissions::from_mode(mode))
                .map_err(|e| {
                    identity_err(format!(
                        "cannot set permissions on {}: {}",
                        path.display(),
                        e
                    ))
                })?;
        }
        file.write_all(contents.as_bytes())
            .and_then(|()| file.sync_all())
            .map_err(|e| identity_err(format!("cannot write {}: {}", path.display(), e)))
    };
    write_new(key_path, &key_pair.serialize_pem(), 0o600)?;
    if let Err(e) = write_new(cert_path, &cert.pem(), 0o644) {
        // Do not strand a lone key we just created.
        let _ = std::fs::remove_file(key_path);
        return Err(e);
    }
    build_acceptor(cert_path, key_path, true)
}

/// Load or generate the server identity described by `options`.
/// `listen` contributes its IP to a generated certificate's SANs
/// when it is a specific (non-unspecified) address.
///
/// - Both `cert_path` and `key_path`: load that PEM chain + key.
/// - Exactly one: error.
/// - Neither: `yuanqi-server-cert.pem` / `yuanqi-server-key.pem` in
///   `cert_dir` (default current directory) — loaded when both
///   exist, generated when neither does, and an error when exactly
///   one exists, so an identity is never silently replaced.
pub fn load_server_identity(
    options: &ServerTlsOptions,
    listen: SocketAddr,
) -> Result<ServerIdentity, TlsError> {
    match (&options.cert_path, &options.key_path) {
        (Some(cert), Some(key)) => {
            if options.cert_dir.is_some() || !options.names.is_empty() {
                tracing::warn!(
                    "TLS cert/key files are configured; cert directory \
                     and TLS names only apply to a generated identity \
                     and are ignored"
                );
            }
            build_acceptor(cert, key, false)
        }
        (Some(_), None) | (None, Some(_)) => Err(TlsError::InvalidConfig(
            "TLS certificate and key must be configured together \
             (--tls-cert and --tls-key), or neither to use the \
             generated identity"
                .to_string(),
        )),
        (None, None) => {
            let dir = options
                .cert_dir
                .clone()
                .unwrap_or_else(|| PathBuf::from("."));
            if !dir.exists() {
                std::fs::create_dir_all(&dir).map_err(|e| {
                    identity_err(format!(
                        "cannot create cert directory {}: {}",
                        dir.display(),
                        e
                    ))
                })?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
                }
            }
            let cert_path = dir.join(SERVER_CERT_FILE);
            let key_path = dir.join(SERVER_KEY_FILE);
            match (cert_path.exists(), key_path.exists()) {
                (true, true) => build_acceptor(&cert_path, &key_path, false),
                (false, false) => generate_identity(&cert_path, &key_path, listen, &options.names),
                (true, false) => Err(identity_err(format!(
                    "{} exists but {} is missing; refusing to silently \
                     change the server identity. Restore the key, or \
                     deliberately remove the certificate to generate a \
                     fresh identity (clients will need to confirm the \
                     new fingerprint)",
                    cert_path.display(),
                    key_path.display()
                ))),
                (false, true) => Err(identity_err(format!(
                    "{} exists but {} is missing; refusing to silently \
                     change the server identity. Restore the \
                     certificate, or deliberately remove the key to \
                     generate a fresh identity (clients will need to \
                     confirm the new fingerprint)",
                    key_path.display(),
                    cert_path.display()
                ))),
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> TempDir {
            let path = std::env::temp_dir().join(format!(
                "yuanqi-tls-test-{}-{}-{:08x}",
                tag,
                std::process::id(),
                random_u32()
            ));
            std::fs::create_dir_all(&path).unwrap();
            TempDir(path)
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn test_identity(dir: &Path) -> ServerIdentity {
        load_server_identity(
            &ServerTlsOptions {
                cert_dir: Some(dir.to_path_buf()),
                ..Default::default()
            },
            "127.0.0.1:7000".parse().unwrap(),
        )
        .unwrap()
    }

    /// Echo server over TLS; handshake failures are dropped.
    async fn spawn_echo_server(acceptor: TlsAcceptor) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((stream, peer)) = listener.accept().await else {
                    break;
                };
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    if let Ok(mut tls) = accept_tls(&acceptor, stream, peer, None).await {
                        let mut buf = [0u8; 1024];
                        loop {
                            match tls.read(&mut buf).await {
                                Ok(0) | Err(_) => break,
                                Ok(n) => {
                                    if tls.write_all(&buf[..n]).await.is_err() {
                                        break;
                                    }
                                }
                            }
                        }
                    }
                });
            }
        });
        addr
    }

    fn client_options(dir: &Path) -> ClientTlsOptions {
        ClientTlsOptions {
            known_hosts: Some(dir.join("known_hosts.toml")),
            ..Default::default()
        }
    }

    #[test]
    fn fingerprint_parse_and_format() {
        let fp = Fingerprint::of_der(b"certificate der bytes");
        let text = fp.to_string();
        assert!(text.starts_with("SHA256:"));
        assert_eq!(text.len(), 7 + 32 * 3 - 1);
        assert_eq!(text.parse::<Fingerprint>().unwrap(), fp);
        // No prefix, no colons, lower case.
        let bare: String = text[7..].chars().filter(|c| *c != ':').collect();
        assert_eq!(
            bare.to_ascii_lowercase().parse::<Fingerprint>().unwrap(),
            fp
        );
        // sha256= prefix, spaces.
        let spaced = format!("sha256={}", text[7..].replace(':', " "));
        assert_eq!(spaced.parse::<Fingerprint>().unwrap(), fp);
        for bad in [
            "",
            "SHA256:",
            "SHA256:AA:BB",
            "zzzz",
            &"AB".repeat(33),
            &format!("{}G", "AB".repeat(31)),
        ] {
            assert!(bad.parse::<Fingerprint>().is_err(), "accepted {:?}", bad);
        }
    }

    #[test]
    fn endpoint_normalization() {
        assert_eq!(
            normalize_endpoint("Example.COM.:7000").unwrap(),
            "example.com:7000"
        );
        assert_eq!(
            normalize_endpoint("127.0.0.1:07000").unwrap(),
            "127.0.0.1:7000"
        );
        assert_eq!(normalize_endpoint("[::1]:7000").unwrap(), "[::1]:7000");
        assert_eq!(
            normalize_endpoint("[0:0:0:0:0:0:0:1]:7000").unwrap(),
            "[::1]:7000"
        );
        for bad in [
            "",
            "host",
            "host:",
            ":7000",
            "https://host:7000",
            "::1:7000",
            "host:0",
            "host:99999",
        ] {
            assert!(normalize_endpoint(bad).is_err(), "accepted {:?}", bad);
        }
    }

    #[test]
    fn known_hosts_store_load_forget_and_corrupt() {
        let dir = TempDir::new("known-hosts");
        // Parent does not exist yet: store creates it (0700 on Unix).
        let path = dir.path().join("cfg").join("known_hosts.toml");
        let fp = Fingerprint::of_der(b"leaf");
        assert_eq!(
            known_host_fingerprint("example.com:7000", Some(&path)).unwrap(),
            None
        );
        let mut hosts = BTreeMap::new();
        hosts.insert("example.com:7000".to_string(), fp);
        store_known_hosts(&path, &hosts).unwrap();
        assert_eq!(
            known_host_fingerprint("EXAMPLE.com.:7000", Some(&path)).unwrap(),
            Some(fp)
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let file_mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(file_mode, 0o600);
            let dir_mode = std::fs::metadata(path.parent().unwrap())
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(dir_mode, 0o700);
        }
        assert!(forget_known_host("example.com:7000", Some(&path)).unwrap());
        assert!(!forget_known_host("example.com:7000", Some(&path)).unwrap());
        assert_eq!(
            known_host_fingerprint("example.com:7000", Some(&path)).unwrap(),
            None
        );
        // Corrupt file: hard error, bytes untouched.
        std::fs::write(&path, "this is [not toml").unwrap();
        let before = std::fs::read(&path).unwrap();
        assert!(matches!(
            known_host_fingerprint("example.com:7000", Some(&path)),
            Err(TlsError::KnownHosts { .. })
        ));
        assert!(forget_known_host("example.com:7000", Some(&path)).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), before);
        // Valid TOML, invalid fingerprint value: also corrupt.
        std::fs::write(&path, "[hosts]\n\"example.com:7000\" = \"nope\"\n").unwrap();
        assert!(known_host_fingerprint("example.com:7000", Some(&path)).is_err());
    }

    #[test]
    fn generated_identity_persists_and_key_is_private() {
        let dir = TempDir::new("identity");
        let first = test_identity(dir.path());
        assert!(first.generated);
        assert_eq!(first.cert_path, dir.path().join(SERVER_CERT_FILE));
        assert_eq!(first.key_path, dir.path().join(SERVER_KEY_FILE));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&first.key_path)
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
            assert_eq!(
                std::fs::metadata(&first.cert_path)
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o644
            );
        }
        let second = test_identity(dir.path());
        assert!(!second.generated);
        assert_eq!(first.fingerprint, second.fingerprint);
        // Exactly one of the pair: refuse to silently re-identify.
        std::fs::remove_file(&first.key_path).unwrap();
        let err = load_server_identity(
            &ServerTlsOptions {
                cert_dir: Some(dir.path().to_path_buf()),
                ..Default::default()
            },
            "127.0.0.1:7000".parse().unwrap(),
        )
        .unwrap_err();
        assert!(err.to_string().contains("refusing to silently"), "{}", err);
    }

    #[test]
    fn supplied_identity_errors() {
        let dir = TempDir::new("supplied");
        let identity = test_identity(dir.path());
        let listen: SocketAddr = "127.0.0.1:7000".parse().unwrap();
        // Both supplied: loads, same fingerprint.
        let loaded = load_server_identity(
            &ServerTlsOptions {
                cert_path: Some(identity.cert_path.clone()),
                key_path: Some(identity.key_path.clone()),
                ..Default::default()
            },
            listen,
        )
        .unwrap();
        assert_eq!(loaded.fingerprint, identity.fingerprint);
        assert!(!loaded.generated);
        // Only one supplied.
        assert!(load_server_identity(
            &ServerTlsOptions {
                cert_path: Some(identity.cert_path.clone()),
                ..Default::default()
            },
            listen,
        )
        .is_err());
        // Missing files.
        assert!(load_server_identity(
            &ServerTlsOptions {
                cert_path: Some(dir.path().join("nope-cert.pem")),
                key_path: Some(dir.path().join("nope-key.pem")),
                ..Default::default()
            },
            listen,
        )
        .is_err());
        // Mismatched key: generate a second identity elsewhere.
        let other_dir = TempDir::new("supplied-other");
        let other = test_identity(other_dir.path());
        let err = load_server_identity(
            &ServerTlsOptions {
                cert_path: Some(identity.cert_path.clone()),
                key_path: Some(other.key_path.clone()),
                ..Default::default()
            },
            listen,
        )
        .unwrap_err();
        assert!(err.to_string().contains("do not form"), "{}", err);
    }

    #[tokio::test]
    async fn handshake_pin_match_and_info() {
        let dir = TempDir::new("pin-match");
        let identity = test_identity(dir.path());
        let fingerprint = identity.fingerprint;
        let addr = spawn_echo_server(identity.acceptor).await;
        let stats = TrafficCounters::new();
        let mut options = client_options(dir.path());
        options.fingerprint = Some(fingerprint);
        let (mut stream, peer, info) =
            connect_tls(&addr.to_string(), &options, Some(stats.clone()))
                .await
                .unwrap();
        assert_eq!(peer, addr);
        assert_eq!(info.fingerprint, fingerprint);
        assert_eq!(info.trust_method, TrustMethod::Pinned);
        assert_eq!(info.protocol_version.as_deref(), Some("TLS 1.3"));
        assert_eq!(info.alpn.as_deref(), Some("yuanqi-shenkong/1"));
        assert!(info.cipher_suite.is_some());
        stream.write_all(b"ping").await.unwrap();
        let mut buf = [0u8; 4];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");
        // Socket-layer counting: handshake + records, both ways,
        // strictly more than the 4 plaintext bytes.
        let snap = stats.snapshot();
        assert!(snap.up_bytes > 4, "up {}", snap.up_bytes);
        assert!(snap.down_bytes > 4, "down {}", snap.down_bytes);
    }

    #[tokio::test]
    async fn pin_mismatch_rejected_before_any_application_bytes() {
        let dir = TempDir::new("pin-mismatch");
        let identity = test_identity(dir.path());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let acceptor = identity.acceptor.clone();
        // Server side: after the handshake, report how many
        // application bytes arrive. A mismatched client must send
        // none (in particular, no auth token).
        let server = tokio::spawn(async move {
            let (stream, peer) = listener.accept().await.unwrap();
            match accept_tls(&acceptor, stream, peer, None).await {
                Ok(mut tls) => {
                    let mut buf = [0u8; 64];
                    match timeout(Duration::from_secs(5), tls.read(&mut buf)).await {
                        Ok(Ok(n)) => n,
                        _ => 0,
                    }
                }
                Err(_) => 0,
            }
        });
        let mut options = client_options(dir.path());
        options.fingerprint = Some(Fingerprint::of_der(b"some other cert"));
        let err = connect_tls(&addr.to_string(), &options, None)
            .await
            .unwrap_err();
        assert!(
            matches!(err, TlsError::FingerprintMismatch { .. }),
            "{}",
            err
        );
        assert!(err.is_fatal());
        assert!(err.to_string().contains("before authentication"));
        assert_eq!(server.await.unwrap(), 0);
    }

    #[tokio::test]
    async fn first_use_approve_stores_pin_then_reconnect_is_pinned() {
        let dir = TempDir::new("tofu-approve");
        let identity = test_identity(dir.path());
        let fingerprint = identity.fingerprint;
        let addr = spawn_echo_server(identity.acceptor).await;
        let prompts = Arc::new(AtomicUsize::new(0));
        let seen = Arc::new(Mutex::new(Vec::new()));
        let mut options = client_options(dir.path());
        {
            let prompts = prompts.clone();
            let seen = seen.clone();
            options.prompt = Some(trust_prompt(move |req| {
                prompts.fetch_add(1, Ordering::SeqCst);
                seen.lock().unwrap().push(req);
                async { TrustDecision::Trust }
            }));
        }
        let (mut stream, _, info) = connect_tls(&addr.to_string(), &options, None)
            .await
            .unwrap();
        assert_eq!(info.trust_method, TrustMethod::ConfirmedFirstUse);
        assert_eq!(info.fingerprint, fingerprint);
        stream.write_all(b"hi").await.unwrap();
        let mut buf = [0u8; 2];
        stream.read_exact(&mut buf).await.unwrap();
        drop(stream);
        assert_eq!(prompts.load(Ordering::SeqCst), 1);
        let req = &seen.lock().unwrap()[0];
        assert_eq!(req.fingerprint, fingerprint);
        assert!(req.ca_error.is_some());
        // Pin stored; second connect needs no prompt.
        assert_eq!(
            known_host_fingerprint(
                &addr.to_string(),
                Some(&dir.path().join("known_hosts.toml"))
            )
            .unwrap(),
            Some(fingerprint)
        );
        let (_stream, _, info) = connect_tls(&addr.to_string(), &options, None)
            .await
            .unwrap();
        assert_eq!(info.trust_method, TrustMethod::Pinned);
        assert_eq!(prompts.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn first_use_reject_and_no_prompt_fail_before_auth() {
        let dir = TempDir::new("tofu-reject");
        let identity = test_identity(dir.path());
        let fingerprint = identity.fingerprint;
        let addr = spawn_echo_server(identity.acceptor).await;
        // No prompt callback (non-interactive).
        let options = client_options(dir.path());
        let err = connect_tls(&addr.to_string(), &options, None)
            .await
            .unwrap_err();
        match &err {
            TlsError::PromptUnavailable {
                fingerprint: fp, ..
            } => assert_eq!(*fp, fingerprint),
            other => panic!("wrong error: {}", other),
        }
        assert!(err.to_string().contains("--tls-fingerprint"));
        assert!(err.is_fatal());
        // Prompt that rejects.
        let mut options = client_options(dir.path());
        options.prompt = Some(trust_prompt(|_req| async { TrustDecision::Reject }));
        let err = connect_tls(&addr.to_string(), &options, None)
            .await
            .unwrap_err();
        assert!(matches!(err, TlsError::TrustRejected { .. }), "{}", err);
        // Nothing was stored by either failure.
        assert_eq!(
            known_host_fingerprint(
                &addr.to_string(),
                Some(&dir.path().join("known_hosts.toml"))
            )
            .unwrap(),
            None
        );
    }

    #[tokio::test]
    async fn explicit_fingerprint_conflicting_with_stored_pin_fails() {
        let dir = TempDir::new("pin-conflict");
        let identity = test_identity(dir.path());
        let addr = spawn_echo_server(identity.acceptor).await;
        let mut hosts = BTreeMap::new();
        hosts.insert(addr.to_string(), Fingerprint::of_der(b"old cert"));
        store_known_hosts(&dir.path().join("known_hosts.toml"), &hosts).unwrap();
        let mut options = client_options(dir.path());
        options.fingerprint = Some(identity.fingerprint);
        let err = connect_tls(&addr.to_string(), &options, None)
            .await
            .unwrap_err();
        assert!(matches!(err, TlsError::PinConflict { .. }), "{}", err);
    }

    #[tokio::test]
    async fn plaintext_client_to_tls_server_rejected() {
        let dir = TempDir::new("plaintext-client");
        let identity = test_identity(dir.path());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let acceptor = identity.acceptor.clone();
        let server = tokio::spawn(async move {
            let (stream, peer) = listener.accept().await.unwrap();
            accept_tls(&acceptor, stream, peer, None).await
        });
        let mut plain = TcpStream::connect(addr).await.unwrap();
        // A plaintext frame: length prefix + type byte + token-ish
        // payload. The TLS server must reject the handshake.
        plain.write_all(b"\x00\x00\x00\x05\x01junk").await.unwrap();
        let result = timeout(Duration::from_secs(5), server)
            .await
            .unwrap()
            .unwrap();
        assert!(result.is_err());
        // And the plaintext side gets no application answer.
        let mut buf = [0u8; 64];
        let read = timeout(Duration::from_secs(5), plain.read(&mut buf)).await;
        match read {
            Ok(Ok(n)) => {
                // At most a TLS alert record (starts 0x15), never a frame.
                assert!(n == 0 || buf[0] == 0x15, "got {} bytes: {:?}", n, &buf[..n]);
            }
            Ok(Err(_)) => {}
            Err(_) => panic!("plaintext peer left hanging"),
        }
    }

    #[tokio::test]
    async fn tls_client_to_plaintext_server_rejected_no_fallback() {
        let dir = TempDir::new("plaintext-server");
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 5];
            stream.read_exact(&mut buf).await.unwrap();
            // Answer in plaintext, like an old server would.
            let _ = stream.write_all(b"\x00\x00\x00\x02\x02\x01").await;
            buf[0]
        });
        let mut options = client_options(dir.path());
        options.fingerprint = Some(Fingerprint::of_der(b"whatever"));
        let err = connect_tls(&addr.to_string(), &options, None)
            .await
            .unwrap_err();
        assert!(matches!(err, TlsError::Handshake { .. }), "{}", err);
        assert!(!err.is_fatal(), "generic handshake retries with backoff");
        // The client spoke TLS (handshake record 0x16), never plaintext.
        assert_eq!(server.await.unwrap(), 0x16);
    }

    /// CA + leaf fixture in `dir`: returns (ca_pem_path, identity).
    fn ca_fixture(dir: &Path) -> (PathBuf, ServerIdentity) {
        let ca_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "yuanqi test CA");
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::CrlSign,
        ];
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();

        let leaf_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut leaf_params =
            rcgen::CertificateParams::new(vec!["localhost".to_string(), "127.0.0.1".to_string()])
                .unwrap();
        leaf_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "localhost");
        leaf_params.is_ca = rcgen::IsCa::ExplicitNoCa;
        leaf_params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
        leaf_params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        let issuer = rcgen::Issuer::from_params(&ca_params, &ca_key);
        let leaf_cert = leaf_params.signed_by(&leaf_key, &issuer).unwrap();

        let ca_path = dir.join("ca.pem");
        std::fs::write(&ca_path, ca_cert.pem()).unwrap();
        let cert_path = dir.join("leaf-cert.pem");
        std::fs::write(&cert_path, format!("{}{}", leaf_cert.pem(), ca_cert.pem())).unwrap();
        let key_path = dir.join("leaf-key.pem");
        std::fs::write(&key_path, leaf_key.serialize_pem()).unwrap();
        let identity = load_server_identity(
            &ServerTlsOptions {
                cert_path: Some(cert_path),
                key_path: Some(key_path),
                ..Default::default()
            },
            "127.0.0.1:7000".parse().unwrap(),
        )
        .unwrap();
        (ca_path, identity)
    }

    #[tokio::test]
    async fn custom_ca_valid_hostname_mismatch_and_wrong_ca() {
        let dir = TempDir::new("custom-ca");
        let (ca_path, identity) = ca_fixture(dir.path());
        let addr = spawn_echo_server(identity.acceptor).await;
        // Valid chain + IP SAN: CA-verified, no prompt, no pin stored.
        let mut options = client_options(dir.path());
        options.ca_cert = Some(ca_path.clone());
        let (_stream, _, info) = connect_tls(&addr.to_string(), &options, None)
            .await
            .unwrap();
        assert_eq!(info.trust_method, TrustMethod::CaVerified);
        assert_eq!(
            known_host_fingerprint(
                &addr.to_string(),
                Some(&dir.path().join("known_hosts.toml"))
            )
            .unwrap(),
            None
        );
        // Hostname mismatch: hard failure, no first-use fallback
        // even with a prompt that would approve.
        let mut options = client_options(dir.path());
        options.ca_cert = Some(ca_path.clone());
        options.server_name = Some("wrong.example".to_string());
        options.prompt = Some(trust_prompt(|_req| async { TrustDecision::Trust }));
        let err = connect_tls(&addr.to_string(), &options, None)
            .await
            .unwrap_err();
        assert!(
            matches!(err, TlsError::CertificateInvalid { .. }),
            "{}",
            err
        );
        // Wrong CA entirely.
        let other_dir = TempDir::new("custom-ca-other");
        let (other_ca, _other_identity) = ca_fixture(other_dir.path());
        let mut options = client_options(dir.path());
        options.ca_cert = Some(other_ca);
        let err = connect_tls(&addr.to_string(), &options, None)
            .await
            .unwrap_err();
        assert!(
            matches!(err, TlsError::CertificateInvalid { .. }),
            "{}",
            err
        );
        // CA + correct pin both pass; CA + wrong pin fails as mismatch.
        let mut options = client_options(dir.path());
        options.ca_cert = Some(ca_path.clone());
        options.fingerprint = Some(Fingerprint::of_der(b"not the leaf"));
        let err = connect_tls(&addr.to_string(), &options, None)
            .await
            .unwrap_err();
        assert!(
            matches!(err, TlsError::FingerprintMismatch { .. }),
            "{}",
            err
        );
    }

    #[tokio::test]
    async fn expired_certificate_rejected_even_when_pinned() {
        let dir = TempDir::new("expired");
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = rcgen::CertificateParams::new(vec!["127.0.0.1".to_string()]).unwrap();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "expired");
        params.not_before = rcgen::date_time_ymd(2020, 1, 1);
        params.not_after = rcgen::date_time_ymd(2021, 1, 1);
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        let cert = params.self_signed(&key).unwrap();
        let cert_path = dir.path().join("cert.pem");
        let key_path = dir.path().join("key.pem");
        std::fs::write(&cert_path, cert.pem()).unwrap();
        std::fs::write(&key_path, key.serialize_pem()).unwrap();
        let identity = load_server_identity(
            &ServerTlsOptions {
                cert_path: Some(cert_path),
                key_path: Some(key_path),
                ..Default::default()
            },
            "127.0.0.1:7000".parse().unwrap(),
        )
        .unwrap();
        let addr = spawn_echo_server(identity.acceptor).await;
        // Correct pin: still refused, expiry wins.
        let mut options = client_options(dir.path());
        options.fingerprint = Some(identity.fingerprint);
        let err = connect_tls(&addr.to_string(), &options, None)
            .await
            .unwrap_err();
        match &err {
            TlsError::CertificateInvalid { reason, .. } => {
                assert!(reason.contains("expired"), "{}", reason)
            }
            other => panic!("wrong error: {}", other),
        }
        // First use: prompt is never offered for an expired cert.
        let prompts = Arc::new(AtomicUsize::new(0));
        let mut options = client_options(dir.path());
        {
            let prompts = prompts.clone();
            options.prompt = Some(trust_prompt(move |_req| {
                prompts.fetch_add(1, Ordering::SeqCst);
                async { TrustDecision::Trust }
            }));
        }
        let err = connect_tls(&addr.to_string(), &options, None)
            .await
            .unwrap_err();
        assert!(
            matches!(err, TlsError::CertificateInvalid { .. }),
            "{}",
            err
        );
        assert_eq!(prompts.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn absent_alpn_is_accepted() {
        // Older Android cannot set ALPN; the server must not reject
        // a client that offers none.
        let dir = TempDir::new("no-alpn");
        let identity = test_identity(dir.path());
        let addr = spawn_echo_server(identity.acceptor).await;
        let (config, _capture) = build_client_config(
            VerifyMode::Pinned {
                expected: identity.fingerprint,
            },
            mozilla_roots(),
        )
        .unwrap();
        let mut config = (*config).clone();
        config.alpn_protocols = Vec::new();
        let tcp = TcpStream::connect(addr).await.unwrap();
        let connector = TlsConnector::from(Arc::new(config));
        let stream = connector
            .connect(
                ServerName::try_from("127.0.0.1").unwrap(),
                CountingStream::new(tcp, None),
            )
            .await
            .unwrap();
        assert!(stream.get_ref().1.alpn_protocol().is_none());
    }

    #[tokio::test]
    async fn slow_first_use_prompt_reconnects_fresh() {
        // The prompt may take far longer than the server's 10 s
        // pre-auth deadline. The provisional connection is dropped
        // before the prompt runs, so approval lands on a fresh
        // pinned connection, never a dead one.
        let dir = TempDir::new("tofu-slow");
        let identity = test_identity(dir.path());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let acceptor = identity.acceptor.clone();
        let connections = Arc::new(AtomicUsize::new(0));
        let first_closed = Arc::new(AtomicUsize::new(0));
        {
            let connections = connections.clone();
            let first_closed = first_closed.clone();
            tokio::spawn(async move {
                loop {
                    let Ok((stream, peer)) = listener.accept().await else {
                        break;
                    };
                    let n = connections.fetch_add(1, Ordering::SeqCst);
                    let acceptor = acceptor.clone();
                    let first_closed = first_closed.clone();
                    tokio::spawn(async move {
                        if let Ok(mut tls) = accept_tls(&acceptor, stream, peer, None).await {
                            let mut buf = [0u8; 64];
                            loop {
                                match tls.read(&mut buf).await {
                                    Ok(0) | Err(_) => {
                                        if n == 0 {
                                            first_closed.store(1, Ordering::SeqCst);
                                        }
                                        break;
                                    }
                                    Ok(m) => {
                                        if tls.write_all(&buf[..m]).await.is_err() {
                                            break;
                                        }
                                    }
                                }
                            }
                        }
                    });
                }
            });
        }
        let prompt_saw_first_closed = Arc::new(AtomicUsize::new(0));
        let mut options = client_options(dir.path());
        {
            let first_closed = first_closed.clone();
            let prompt_saw_first_closed = prompt_saw_first_closed.clone();
            options.prompt = Some(trust_prompt(move |_req| {
                let first_closed = first_closed.clone();
                let prompt_saw_first_closed = prompt_saw_first_closed.clone();
                async move {
                    // Slower than any pre-auth deadline.
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    prompt_saw_first_closed
                        .store(first_closed.load(Ordering::SeqCst), Ordering::SeqCst);
                    TrustDecision::Trust
                }
            }));
        }
        let (mut stream, _, info) = connect_tls(&addr.to_string(), &options, None)
            .await
            .unwrap();
        assert_eq!(info.trust_method, TrustMethod::ConfirmedFirstUse);
        // Provisional connection was already closed while the
        // prompt was still waiting, and a second connection carried
        // the real session.
        assert_eq!(prompt_saw_first_closed.load(Ordering::SeqCst), 1);
        assert!(connections.load(Ordering::SeqCst) >= 2);
        stream.write_all(b"ok").await.unwrap();
        let mut buf = [0u8; 2];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ok");
    }

    #[test]
    fn validity_parser_reads_generated_cert() {
        let dir = TempDir::new("validity");
        let identity = test_identity(dir.path());
        let pem = std::fs::read(&identity.cert_path).unwrap();
        let mut reader = io::BufReader::new(&pem[..]);
        let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut reader)
            .collect::<Result<_, _>>()
            .unwrap();
        let (not_before, not_after) = cert_validity(certs[0].as_ref()).unwrap();
        let now = now_unix();
        assert!(not_before <= now - 3600, "not_before {}", not_before);
        assert!(not_after > now + 9 * 365 * 86400, "not_after {}", not_after);
        assert_eq!(Fingerprint::of_der(certs[0].as_ref()), identity.fingerprint);
        // ASN.1 time shapes.
        assert_eq!(
            parse_asn1_time(0x17, b"260101000000Z"),
            Some(days_from_civil(2026, 1, 1) * 86400)
        );
        assert_eq!(
            parse_asn1_time(0x18, b"20260101000000+0800"),
            Some(days_from_civil(2026, 1, 1) * 86400 - 8 * 3600)
        );
        assert_eq!(parse_asn1_time(0x17, b"garbage"), None);
        assert_eq!(cert_validity(b"not a certificate"), None);
    }
}
