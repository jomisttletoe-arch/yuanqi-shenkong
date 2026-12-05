//! TLS for the control channel: trust model, client connect, server
//! identity.
//!
//! Every control connection (tunnel client or operator) is TLS 1.2 or
//! 1.3 with ALPN `yuanqi-shenkong/2` (falling back to
//! `yuanqi-shenkong/1` for older peers, and accepting no ALPN from
//! older Android). There is no plaintext mode and no silent
//! fallback: a peer that does not speak TLS, or whose certificate
//! is not trusted under the rules below, never sees an auth token
//! or any application frame.
//!
//! Optional mutual TLS: with `--tls-client-ca` configured, the
//! server requires a client certificate chaining to that CA during
//! the handshake; no certificate, a certificate from another CA, or
//! an expired one fails the handshake and no auth frame is read or
//! processed. Clients/operators present one with
//! `--tls-client-cert` / `--tls-client-key`. The certificate is a
//! second factor only: the role-bound token is still required and
//! still decides client vs operator. On ALPN `/2` connections the
//! server sends a pre-auth `ServerReady` frame once its side of
//! the handshake (including client-certificate verification) has
//! completed, and the client waits for it before sending its auth
//! token — under TLS 1.3 the client side of the handshake finishes
//! before the server verifies the client certificate, so this is
//! what guarantees the token is never written into a connection
//! the server is about to reject for a bad client certificate.
//! Older peers on ALPN `/1` (or no ALPN) never see that frame and
//! behave exactly as before; a legacy peer without a client
//! certificate is still rejected by an mTLS server at the
//! handshake, it just learns about it from the TLS alert instead.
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
use rustls::pki_types::pem::PemObject;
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

/// Legacy ALPN protocol. Peers negotiating this (older clients, or
/// an older server) get the original behaviour: no pre-auth
/// `ServerReady` frame.
pub const ALPN_PROTOCOL: &[u8] = b"yuanqi-shenkong/1";
/// Current ALPN protocol. The server sends a pre-auth
/// `ServerReady` frame on these connections (see the module docs),
/// and the client waits for it before sending its auth token.
pub const ALPN_PROTOCOL_V2: &[u8] = b"yuanqi-shenkong/2";

/// ALPN protocols this build offers (client) / accepts (server),
/// most preferred first. A client that offers no ALPN (older
/// Android cannot set it) is still accepted.
fn alpn_protocols() -> Vec<Vec<u8>> {
    vec![ALPN_PROTOCOL_V2.to_vec(), ALPN_PROTOCOL.to_vec()]
}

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
        // get(..6), not [..6]: a multi-byte character straddling
        // byte 6 must be a clean parse error, never a panic.
        if text.len() > 7
            && text
                .get(..6)
                .map(|head| head.eq_ignore_ascii_case("sha256"))
                .unwrap_or(false)
        {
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
    /// Negotiated ALPN, e.g. `yuanqi-shenkong/2`.
    pub alpn: Option<String>,
    /// Name the certificate was checked against (endpoint host or
    /// the `--tls-server-name` override).
    pub server_name: String,
    /// A client certificate is configured locally
    /// (`--tls-client-cert` / `--tls-client-key`).
    pub client_cert_configured: bool,
    /// Leaf fingerprint of the configured client certificate, when
    /// one is configured. Public; safe to log and display.
    pub client_cert_fingerprint: Option<Fingerprint>,
    /// Whether the server requires a client certificate (mTLS), as
    /// reported in its pre-auth `ServerReady` frame. `None` when
    /// the server did not report it (older server on ALPN `/1`).
    pub mtls_required: Option<bool>,
    /// The server confirmed in `ServerReady` that it verified a
    /// client certificate whose fingerprint matches the configured
    /// one. False when no certificate is configured, when the
    /// server did not request one (mTLS off), or when the server
    /// is too old to report it.
    pub client_cert_confirmed: bool,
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
        )?;
        if self.client_cert_confirmed {
            write!(f, ", mTLS client certificate verified")?;
        } else if self.client_cert_configured {
            write!(f, ", client certificate configured")?;
        }
        Ok(())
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
    /// Client certificate chain PEM (`--tls-client-cert`, leaf
    /// first) presented when the server requests one (mTLS). Must
    /// be configured together with `client_key`; neither means no
    /// client certificate is presented.
    pub client_cert: Option<PathBuf>,
    /// Client private key PEM (`--tls-client-key`, unencrypted
    /// PKCS#8/EC/RSA). Never logged or included in errors.
    pub client_key: Option<PathBuf>,
}

impl fmt::Debug for ClientTlsOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientTlsOptions")
            .field("fingerprint", &self.fingerprint)
            .field("known_hosts", &self.known_hosts)
            .field("ca_cert", &self.ca_cert)
            .field("server_name", &self.server_name)
            .field("prompt", &self.prompt.as_ref().map(|_| "<prompt callback>"))
            .field("client_cert", &self.client_cert)
            .field("client_key", &self.client_key)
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
    /// Client CA bundle PEM (`--tls-client-ca`). When set, mTLS is
    /// required: every client/operator must present a certificate
    /// chaining to this CA during the handshake, or the connection
    /// is rejected before any auth frame is read. `None` (default)
    /// keeps the original behaviour: no client certificate is
    /// requested. The token is still required either way.
    pub client_ca: Option<PathBuf>,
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
    /// The server rejected (or requires) a client certificate:
    /// mTLS is on at the server and this peer presented no
    /// certificate, or one the server's client CA does not accept
    /// (wrong CA, expired, ...). No auth token was processed; on
    /// ALPN `/2` connections none was even sent.
    ClientCertificateRejected { server: String, reason: String },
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
            TlsError::ClientCertificateRejected { server, reason } => write!(
                f,
                "client certificate rejected by {}: {}. The server                  requires mutual TLS (--tls-client-ca) and the                  connection was refused at the handshake, before                  authentication. Configure a client certificate                  issued by the server's client CA with                  --tls-client-cert / --tls-client-key (see the cert                  subcommand), and check it has not expired",
                server, reason
            ),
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
    // ASN.1 times are ASCII digits plus 'Z'/'+'/'-'/'.'. Reject
    // anything else up front: the fixed-offset slicing below must
    // never land inside a multi-byte character (a hostile or
    // corrupt certificate must not panic the verifier).
    if !text.is_ascii() {
        return None;
    }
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
    load_ca_roots_labeled(path, "CA certificate file")
}

fn load_ca_roots_labeled(path: &Path, what: &str) -> Result<RootCertStore, TlsError> {
    let invalid =
        |msg: String| TlsError::InvalidConfig(format!("{} {}: {}", what, path.display(), msg));
    let metadata =
        std::fs::metadata(path).map_err(|e| invalid(format!("cannot read file: {}", e)))?;
    if metadata.len() > MAX_PEM_FILE_BYTES {
        return Err(invalid(format!(
            "file is {} bytes (max {})",
            metadata.len(),
            MAX_PEM_FILE_BYTES
        )));
    }
    let pem = std::fs::read(path).map_err(|e| invalid(format!("cannot read file: {}", e)))?;
    // A CA bundle must hold certificates only. A private key in
    // it means a combined cert+key file was passed where only the
    // public CA belongs (and, for a client CA, that the issuing
    // key is sitting on a machine that only needs to verify).
    if pem_contains_private_key(&String::from_utf8_lossy(&pem)) {
        return Err(invalid(
            "contains a private key; pass a certificate-only CA bundle              and keep the CA key in its own file, off this machine if possible"
                .to_string(),
        ));
    }
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&pem)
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

/// A loaded client certificate + key (mTLS), ready to present when
/// the server requests one. The key bytes are never logged.
struct LoadedClientCert {
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    fingerprint: Fingerprint,
}

impl LoadedClientCert {
    fn clone_for_attempt(&self) -> LoadedClientCert {
        LoadedClientCert {
            chain: self.chain.clone(),
            key: self.key.clone_key(),
            fingerprint: self.fingerprint,
        }
    }
}

/// Load the configured client certificate, if any. Both paths or
/// neither; exactly one is a configuration error naming both
/// flags. A permissive key file or an expired/not-yet-valid leaf
/// warns (the same standard as the server identity key) — the
/// server still enforces expiry and chain at the handshake.
fn load_client_cert(options: &ClientTlsOptions) -> Result<Option<LoadedClientCert>, TlsError> {
    let (cert_path, key_path) = match (&options.client_cert, &options.client_key) {
        (None, None) => return Ok(None),
        (Some(cert), Some(key)) => (cert, key),
        _ => {
            return Err(TlsError::InvalidConfig(
                "client certificate and key must be configured together                  (--tls-client-cert and --tls-client-key), or neither"
                    .to_string(),
            ))
        }
    };
    let invalid = |msg: String| TlsError::InvalidConfig(msg);
    let read = |path: &Path, what: &str| -> Result<Vec<u8>, TlsError> {
        let metadata = std::fs::metadata(path)
            .map_err(|e| invalid(format!("cannot read {} {}: {}", what, path.display(), e)))?;
        if metadata.len() > MAX_PEM_FILE_BYTES {
            return Err(invalid(format!(
                "{} {} is {} bytes (max {})",
                what,
                path.display(),
                metadata.len(),
                MAX_PEM_FILE_BYTES
            )));
        }
        std::fs::read(path)
            .map_err(|e| invalid(format!("cannot read {} {}: {}", what, path.display(), e)))
    };
    let cert_pem = read(cert_path, "client certificate file")?;
    let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&cert_pem)
        .collect::<Result<_, _>>()
        .map_err(|e| {
            invalid(format!(
                "cannot parse client certificate file {}: {}",
                cert_path.display(),
                e
            ))
        })?;
    if chain.is_empty() {
        return Err(invalid(format!(
            "client certificate file {} holds no CERTIFICATE block;              expected a PEM chain with the leaf first, then intermediates",
            cert_path.display()
        )));
    }
    if let Err(e) = rustls::server::ParsedCertificate::try_from(&chain[0]) {
        return Err(invalid(format!(
            "client certificate file {} leaf cannot be parsed: {}",
            cert_path.display(),
            e
        )));
    }
    let fingerprint = Fingerprint::of_der(chain[0].as_ref());
    warn_certificate_problems("client TLS", cert_path, key_path, chain[0].as_ref());
    let key_pem = read(key_path, "client key file")?;
    let key: PrivateKeyDer<'static> = PrivateKeyDer::from_pem_slice(&key_pem).map_err(|e| {
        invalid(format!(
            "client key file {} holds no supported private key (expected              an unencrypted PKCS#8, EC or RSA PEM key): {}",
            key_path.display(),
            e
        ))
    })?;
    Ok(Some(LoadedClientCert {
        chain,
        key,
        fingerprint,
    }))
}

fn build_client_config(
    mode: VerifyMode,
    roots: RootCertStore,
    client_cert: Option<LoadedClientCert>,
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
    let builder = ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(verifier);
    let mut config = match client_cert {
        Some(identity) => builder
            .with_client_auth_cert(identity.chain, identity.key)
            .map_err(|e| {
                TlsError::InvalidConfig(format!(
                    "client certificate and key do not form a usable                      identity (mismatched or unsupported key?): {}",
                    e
                ))
            })?,
        None => builder.with_no_client_auth(),
    };
    config.alpn_protocols = alpn_protocols();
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
    /// mTLS status from the server's pre-auth `ServerReady` frame
    /// (ALPN `/2` only; `None` fields on older peers).
    mtls_required: Option<bool>,
    client_cert_confirmed: bool,
}

async fn attempt_connect(
    server: &str,
    server_name: &ServerName<'static>,
    mode: VerifyMode,
    roots: RootCertStore,
    stats: &Option<Arc<TrafficCounters>>,
    client_cert: &Option<LoadedClientCert>,
) -> Result<Attempt, TlsError> {
    let (config, capture) = build_client_config(
        mode.clone(),
        roots,
        client_cert.as_ref().map(|c| c.clone_for_attempt()),
    )?;
    let (tcp, peer) = tcp_connect(server).await?;
    let counting = CountingStream::new(tcp, stats.clone());
    let connector = TlsConnector::from(config);
    let handshake = connector.connect(server_name.clone(), counting);
    let mut stream = match timeout(TLS_HANDSHAKE_TIMEOUT, handshake).await {
        Ok(Ok(stream)) => stream,
        Ok(Err(e)) => {
            return Err(map_handshake_error(
                server,
                &capture,
                &e,
                client_cert.is_some(),
            ))
        }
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
    // ALPN /2: wait for the server's pre-auth ServerReady frame.
    // The server sends it only after its side of the handshake —
    // including client-certificate verification — has completed,
    // so a rejected client certificate surfaces here as an alert /
    // close, before any auth token is sent. Older peers (ALPN /1
    // or none) send no such frame and proceed exactly as before.
    let (mtls_required, client_cert_confirmed) = if alpn.as_deref() == Some("yuanqi-shenkong/2") {
        let ready = wait_server_ready(server, &mut stream, client_cert).await?;
        (Some(ready.0), ready.1)
    } else {
        (None, false)
    };
    Ok(Attempt {
        stream,
        peer,
        fingerprint,
        provisional_ca_error,
        protocol_version,
        cipher_suite,
        alpn,
        mtls_required,
        client_cert_confirmed,
    })
}

/// Read and validate the pre-auth `ServerReady` frame on an ALPN
/// `/2` connection. Returns `(mtls_required, client_cert_confirmed)`.
/// Any failure — alert, close, timeout, wrong frame, or a report
/// that contradicts the configured client certificate — refuses
/// the connection before authentication.
async fn wait_server_ready(
    server: &str,
    stream: &mut ClientTlsStream,
    client_cert: &Option<LoadedClientCert>,
) -> Result<(bool, bool), TlsError> {
    let frame = match timeout(
        TLS_HANDSHAKE_TIMEOUT,
        crate::protocol::read_frame_limited(stream, 1024),
    )
    .await
    {
        Ok(Ok(Some(frame))) => frame,
        Ok(Ok(None)) => {
            return Err(client_cert_rejected(
                server,
                client_cert.is_some(),
                "the server closed the connection during the TLS handshake",
            ))
        }
        Ok(Err(e)) => {
            return Err(map_handshake_error(
                server,
                &Capture::default(),
                &e,
                client_cert.is_some(),
            ))
        }
        Err(_) => {
            return Err(TlsError::Handshake {
                server: server.to_string(),
                reason: format!(
                    "timed out after {}s waiting for the server to \
                     confirm the TLS handshake",
                    TLS_HANDSHAKE_TIMEOUT.as_secs()
                ),
            })
        }
    };
    let (mtls_required, reported) = match frame {
        crate::protocol::Frame::ServerReady {
            mtls_required,
            client_cert_sha256,
        } => (mtls_required, client_cert_sha256),
        other => {
            return Err(TlsError::Handshake {
                server: server.to_string(),
                reason: format!(
                    "server sent an unexpected frame before authentication: {:?}",
                    other
                ),
            })
        }
    };
    let reported_fingerprint = reported.map(Fingerprint::from_bytes);
    match (client_cert, reported_fingerprint) {
        (Some(local), Some(seen)) if seen == local.fingerprint => Ok((mtls_required, true)),
        (Some(local), Some(seen)) => Err(TlsError::ClientCertificateRejected {
            server: server.to_string(),
            reason: format!(
                "the server verified a different client certificate \
                 ({}) than the configured one ({})",
                seen, local.fingerprint
            ),
        }),
        (Some(_), None) if mtls_required => Err(client_cert_rejected(
            server,
            true,
            "the server requires a client certificate but did not \
             accept the configured one",
        )),
        // Certificate configured but the server did not request one
        // (mTLS off there): proceed; status shows it as configured
        // but not confirmed.
        (Some(_), None) => Ok((mtls_required, false)),
        (None, Some(seen)) => Err(TlsError::ClientCertificateRejected {
            server: server.to_string(),
            reason: format!(
                "the server reports a verified client certificate \
                 ({}) but none is configured here",
                seen
            ),
        }),
        (None, None) if mtls_required => Err(client_cert_rejected(
            server,
            false,
            "the server requires a client certificate and none is \
             configured here",
        )),
        (None, None) => Ok((mtls_required, false)),
    }
}

/// Build the fatal client-certificate error with the hint that
/// fits whether a certificate is configured at all.
fn client_cert_rejected(server: &str, cert_configured: bool, what: &str) -> TlsError {
    let reason = if cert_configured {
        format!(
            "{}; the configured client certificate may be expired, \
             issued by a different CA than the server's \
             --tls-client-ca, or missing the clientAuth usage",
            what
        )
    } else {
        format!(
            "{}; this usually means the server requires mutual TLS \
             (--tls-client-ca) and no client certificate is \
             configured here",
            what
        )
    };
    TlsError::ClientCertificateRejected {
        server: server.to_string(),
        reason,
    }
}

/// True when a rustls/io error text carries a certificate-related
/// TLS alert from the server (the mTLS rejection signal).
fn is_client_cert_alert(text: &str) -> bool {
    [
        "CertificateRequired",
        "UnknownCA",
        "BadCertificate",
        "CertificateExpired",
        "CertificateRevoked",
        "CertificateUnknown",
        "UnsupportedCertificate",
        "AccessDenied",
    ]
    .iter()
    .any(|alert| text.contains(alert))
}

fn map_handshake_error(
    server: &str,
    capture: &Capture,
    error: &io::Error,
    cert_configured: bool,
) -> TlsError {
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
    let reason = sanitize_for_log(&error.to_string());
    // rustls reports a failed client-certificate verification to
    // the client as a decrypt_error alert (it deliberately does
    // not say which check failed). With a client certificate
    // configured, that alert at handshake time is the mTLS
    // rejection signal; without one it stays a generic handshake
    // failure (plaintext server, reset, ...).
    if is_client_cert_alert(&reason) || (cert_configured && reason.contains("DecryptError")) {
        return client_cert_rejected(
            server,
            cert_configured,
            &format!("the server rejected the client certificate ({})", reason),
        );
    }
    TlsError::Handshake {
        server: server.to_string(),
        reason,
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

    // Client certificate (mTLS), loaded once and presented on
    // every attempt (provisional first-use included: an mTLS
    // server rejects the provisional handshake too without it).
    let client_cert = load_client_cert(options)?;
    let attempt = attempt_connect(server, &server_name, mode, roots, &stats, &client_cert).await?;
    let Some(ca_error) = attempt.provisional_ca_error.clone() else {
        let info = TlsConnectionInfo {
            fingerprint: attempt.fingerprint,
            trust_method,
            protocol_version: attempt.protocol_version,
            cipher_suite: attempt.cipher_suite,
            alpn: attempt.alpn,
            server_name: name_text,
            client_cert_configured: client_cert.is_some(),
            client_cert_fingerprint: client_cert.as_ref().map(|c| c.fingerprint),
            mtls_required: attempt.mtls_required,
            client_cert_confirmed: attempt.client_cert_confirmed,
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
        &client_cert,
    )
    .await?;
    let info = TlsConnectionInfo {
        fingerprint: attempt.fingerprint,
        trust_method: TrustMethod::ConfirmedFirstUse,
        protocol_version: attempt.protocol_version,
        cipher_suite: attempt.cipher_suite,
        alpn: attempt.alpn,
        server_name: name_text,
        client_cert_configured: client_cert.is_some(),
        client_cert_fingerprint: client_cert.as_ref().map(|c| c.fingerprint),
        mtls_required: attempt.mtls_required,
        client_cert_confirmed: attempt.client_cert_confirmed,
    };
    Ok((attempt.stream, attempt.peer, info))
}

/// One accepted TLS control connection plus what the handshake
/// established. Safe to log: fingerprints are public.
#[derive(Debug)]
pub struct AcceptedTls {
    pub stream: ServerTlsStream,
    /// Negotiated ALPN, e.g. `yuanqi-shenkong/2`; `None` for a
    /// client that offered none (older Android).
    pub alpn: Option<String>,
    /// e.g. `TLS 1.3`; `None` only if rustls did not report one.
    pub protocol_version: Option<String>,
    /// Fingerprint of the client leaf certificate the handshake
    /// verified, when the client presented one (mTLS).
    pub client_cert_fingerprint: Option<Fingerprint>,
}

/// Accept one TLS connection on the server side, with the handshake
/// timeout. Plaintext peers fail here; the caller logs the failure
/// and counts it toward the auth-failure limiter. Absent ALPN is
/// accepted (older Android); a mismatched offered ALPN is rejected
/// by rustls. When the client certificate is required
/// (`mtls_required`, i.e. the acceptor was built with a client CA)
/// a missing/invalid/expired client certificate fails this
/// handshake, before any auth frame is read.
///
/// On ALPN `/2` connections the pre-auth `ServerReady` frame is
/// written here, immediately after the handshake, reporting
/// `mtls_required` and the verified client-certificate fingerprint
/// (if any). The client waits for it before sending its auth
/// token, which is what keeps the token out of a connection the
/// server rejects for a bad client certificate under TLS 1.3.
/// Older peers (ALPN `/1` or none) are sent nothing extra and
/// behave exactly as before.
pub async fn accept_tls(
    acceptor: &TlsAcceptor,
    stream: TcpStream,
    peer: SocketAddr,
    stats: Option<Arc<TrafficCounters>>,
    mtls_required: bool,
) -> Result<AcceptedTls, TlsError> {
    let counting = CountingStream::new(stream, stats);
    let mut stream = match timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(counting)).await {
        Ok(Ok(stream)) => stream,
        Ok(Err(e)) => {
            return Err(TlsError::Handshake {
                server: peer.to_string(),
                reason: sanitize_for_log(&e.to_string()),
            })
        }
        Err(_) => {
            return Err(TlsError::Handshake {
                server: peer.to_string(),
                reason: format!(
                    "handshake timed out after {}s",
                    TLS_HANDSHAKE_TIMEOUT.as_secs()
                ),
            })
        }
    };
    let (alpn, protocol_version, client_cert_fingerprint) = {
        let (_, conn) = stream.get_ref();
        let alpn = conn
            .alpn_protocol()
            .map(|p| String::from_utf8_lossy(p).into_owned());
        let protocol_version = conn.protocol_version().map(|v| match v {
            rustls::ProtocolVersion::TLSv1_3 => "TLS 1.3".to_string(),
            rustls::ProtocolVersion::TLSv1_2 => "TLS 1.2".to_string(),
            other => format!("{:?}", other),
        });
        let client_cert_fingerprint = conn
            .peer_certificates()
            .and_then(|certs| certs.first())
            .map(|leaf| Fingerprint::of_der(leaf.as_ref()));
        (alpn, protocol_version, client_cert_fingerprint)
    };
    if alpn.as_deref() == Some("yuanqi-shenkong/2") {
        let ready = crate::protocol::Frame::ServerReady {
            mtls_required,
            client_cert_sha256: client_cert_fingerprint.map(|fp| *fp.as_bytes()),
        };
        let write = async {
            crate::protocol::write_frame(&mut stream, &ready).await?;
            tokio::io::AsyncWriteExt::flush(&mut stream).await
        };
        match timeout(TLS_HANDSHAKE_TIMEOUT, write).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                return Err(TlsError::Handshake {
                    server: peer.to_string(),
                    reason: format!(
                        "cannot confirm TLS handshake to peer: {}",
                        sanitize_for_log(&e.to_string())
                    ),
                })
            }
            Err(_) => {
                return Err(TlsError::Handshake {
                    server: peer.to_string(),
                    reason: "timed out confirming TLS handshake to peer".to_string(),
                })
            }
        }
    }
    Ok(AcceptedTls {
        stream,
        alpn,
        protocol_version,
        client_cert_fingerprint,
    })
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
    /// True when mTLS is required (`--tls-client-ca` configured):
    /// clients/operators must present a certificate chaining to
    /// that CA or the handshake fails before authentication.
    pub client_auth_required: bool,
    /// The configured client CA bundle path, when mTLS is on.
    pub client_ca_path: Option<PathBuf>,
}

impl fmt::Debug for ServerIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerIdentity")
            .field("fingerprint", &self.fingerprint)
            .field("cert_path", &self.cert_path)
            .field("key_path", &self.key_path)
            .field("generated", &self.generated)
            .field("client_auth_required", &self.client_auth_required)
            .field("client_ca_path", &self.client_ca_path)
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
    warn_certificate_problems("server TLS", cert_path, key_path, leaf_der);
}

/// Warn (never fail) on certificate problems the operator should
/// fix but the peer enforces anyway: expired / not-yet-valid leaf,
/// and a key file readable beyond its owner. `label` is "server
/// TLS" or "client TLS". The same standard applies to the server
/// identity key and the mTLS client key.
fn warn_certificate_problems(label: &str, cert_path: &Path, key_path: &Path, leaf_der: &[u8]) {
    #[cfg(not(unix))]
    let _ = key_path; // key-permission warning is Unix-only
    if let Some((not_before, not_after)) = cert_validity(leaf_der) {
        let now = now_unix();
        if now > not_after {
            tracing::warn!(
                "{} certificate {} expired on {}; the peer will \
                 refuse it until it is renewed or regenerated",
                label,
                cert_path.display(),
                format_unix_date(not_after)
            );
        } else if now < not_before {
            tracing::warn!(
                "{} certificate {} is not valid before {}; \
                 the peer will refuse it until then (check the clock)",
                label,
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
                    "{} key {} is accessible beyond its owner \
                     (mode {:o}); restrict it with: chmod 600 {}",
                    label,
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
    client_ca: Option<&Path>,
) -> Result<ServerIdentity, TlsError> {
    let cert_pem = read_pem_file(cert_path, "certificate file")?;
    let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&cert_pem)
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
    // Accepts PKCS#8, EC (SEC1) and RSA (PKCS#1) PEM keys. The key
    // bytes are never logged or included in errors.
    let key: PrivateKeyDer<'static> = PrivateKeyDer::from_pem_slice(&key_pem).map_err(|e| {
        identity_err(format!(
            "key file {} holds no supported private key (expected \
                 an unencrypted PKCS#8, EC or RSA PEM key): {}",
            key_path.display(),
            e
        ))
    })?;

    // mTLS: with a client CA configured, require a client
    // certificate chaining to it (chain, expiry and clientAuth
    // usage verified by webpki during the handshake). Without
    // one, no client certificate is requested — the original
    // behaviour, unchanged.
    let builder = ServerConfig::builder();
    let builder = match client_ca {
        Some(ca_path) => {
            let roots = load_ca_roots_labeled(ca_path, "client CA certificate file")?;
            let verifier = rustls::server::WebPkiClientVerifier::builder(Arc::new(roots))
                .build()
                .map_err(|e| {
                    TlsError::InvalidConfig(format!(
                        "client CA certificate file {}: cannot build \
                             client certificate verifier: {}",
                        ca_path.display(),
                        e
                    ))
                })?;
            builder.with_client_cert_verifier(verifier)
        }
        None => builder.with_no_client_auth(),
    };
    let mut config = builder.with_single_cert(chain, key).map_err(|e| {
        identity_err(format!(
            "certificate {} and key {} do not form a usable \
             identity (mismatched or unsupported key?): {}",
            cert_path.display(),
            key_path.display(),
            e
        ))
    })?;
    config.alpn_protocols = alpn_protocols();
    Ok(ServerIdentity {
        acceptor: TlsAcceptor::from(Arc::new(config)),
        fingerprint,
        cert_path: cert_path.to_path_buf(),
        key_path: key_path.to_path_buf(),
        generated,
        client_auth_required: client_ca.is_some(),
        client_ca_path: client_ca.map(|p| p.to_path_buf()),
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

/// Write a brand-new PEM file: `create_new` (never overwrite an
/// existing identity/certificate), exactly `mode` on Unix
/// regardless of umask (keys 0600, certificates 0644), fsynced.
fn write_new_pem(path: &Path, contents: &str, mode: u32, what: &str) -> Result<(), TlsError> {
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
                "{} already exists; refusing to overwrite it. Move it \
                 aside deliberately or choose another output directory",
                path.display()
            ))
        } else {
            identity_err(format!("cannot create {} {}: {}", what, path.display(), e))
        }
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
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
}

fn generate_identity(
    cert_path: &Path,
    key_path: &Path,
    listen: SocketAddr,
    names: &[String],
    client_ca: Option<&Path>,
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
    write_new_pem(
        key_path,
        &key_pair.serialize_pem(),
        0o600,
        "server identity",
    )?;
    if let Err(e) = write_new_pem(cert_path, &cert.pem(), 0o644, "server identity") {
        // Do not strand a lone key we just created.
        let _ = std::fs::remove_file(key_path);
        return Err(e);
    }
    build_acceptor(cert_path, key_path, true, client_ca)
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
            build_acceptor(cert, key, false, options.client_ca.as_deref())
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
                (true, true) => {
                    build_acceptor(&cert_path, &key_path, false, options.client_ca.as_deref())
                }
                (false, false) => generate_identity(
                    &cert_path,
                    &key_path,
                    listen,
                    &options.names,
                    options.client_ca.as_deref(),
                ),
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
// Client CA / client certificate generation (the `cert` subcommand)
// ---------------------------------------------------------------------------

/// File names written by [`generate_client_ca`].
pub const CLIENT_CA_CERT_FILE: &str = "ca.pem";
/// File names written by [`generate_client_ca`].
pub const CLIENT_CA_KEY_FILE: &str = "ca-key.pem";
/// File names written by [`issue_client_certificate`].
pub const CLIENT_CERT_FILE: &str = "client-cert.pem";
/// File names written by [`issue_client_certificate`].
pub const CLIENT_KEY_FILE: &str = "client-key.pem";

/// A freshly generated client CA (paths + public fingerprint).
#[derive(Debug, Clone)]
pub struct GeneratedClientCa {
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
    pub fingerprint: Fingerprint,
}

/// A freshly issued client certificate (paths + public fingerprint).
#[derive(Debug, Clone)]
pub struct IssuedClientCertificate {
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
    pub fingerprint: Fingerprint,
}

fn validate_cert_name(name: &str, what: &str) -> Result<String, TlsError> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > 64 || name.chars().any(|c| c.is_control()) {
        return Err(TlsError::InvalidConfig(format!(
            "bad {} name {:?}: expected 1-64 characters without control characters",
            what,
            sanitize_for_log(name)
        )));
    }
    Ok(name.to_string())
}

fn validate_cert_days(days: u32) -> Result<u32, TlsError> {
    if days == 0 || days > 36500 {
        return Err(TlsError::InvalidConfig(
            "certificate validity must be 1-36500 days".to_string(),
        ));
    }
    Ok(days)
}

/// Set validity on `params`: about a day of clock-skew grace,
/// then `days` of life, as whole UTC days around today.
fn set_validity(params: &mut rcgen::CertificateParams, days: u32) {
    let today_days = now_unix().div_euclid(86400);
    let (by, bm, bd) = civil_from_days(today_days - 1);
    let (ay, am, ad) = civil_from_days(today_days + days as i64);
    params.not_before = rcgen::date_time_ymd(by as i32, bm as u8, bd as u8);
    params.not_after = rcgen::date_time_ymd(ay as i32, am as u8, ad as u8);
}

fn ensure_output_dir(dir: &Path) -> Result<(), TlsError> {
    if !dir.exists() {
        std::fs::create_dir_all(dir).map_err(|e| {
            identity_err(format!(
                "cannot create output directory {}: {}",
                dir.display(),
                e
            ))
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // A directory we create may hold private keys: 0700.
            let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
        }
    }
    Ok(())
}

/// Generate a self-signed client CA for mTLS: `ca.pem` (0644) and
/// `ca-key.pem` (0600) in `out_dir`, ECDSA P-256, CA basic
/// constraints with certificate/CRL signing usage. Refuses to
/// overwrite existing files. The server only ever needs `ca.pem`
/// (`--tls-client-ca`); keep `ca-key.pem` private and preferably
/// off the server — whoever holds it can issue client
/// certificates the server will accept.
pub fn generate_client_ca(
    out_dir: &Path,
    name: &str,
    days: u32,
) -> Result<GeneratedClientCa, TlsError> {
    let name = validate_cert_name(name, "client CA")?;
    let days = validate_cert_days(days)?;
    ensure_output_dir(out_dir)?;
    let cert_path = out_dir.join(CLIENT_CA_CERT_FILE);
    let key_path = out_dir.join(CLIENT_CA_KEY_FILE);
    let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
        .map_err(|e| identity_err(format!("cannot generate ECDSA P-256 key: {}", e)))?;
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new())
        .map_err(|e| identity_err(format!("cannot build certificate parameters: {}", e)))?;
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, name);
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::CrlSign,
    ];
    set_validity(&mut params, days);
    let cert = params
        .self_signed(&key_pair)
        .map_err(|e| identity_err(format!("cannot self-sign client CA: {}", e)))?;
    // Key first, create_new: never overwrite, never strand a cert
    // whose key failed to write.
    write_new_pem(&key_path, &key_pair.serialize_pem(), 0o600, "client CA key")?;
    if let Err(e) = write_new_pem(&cert_path, &cert.pem(), 0o644, "client CA certificate") {
        let _ = std::fs::remove_file(&key_path);
        return Err(e);
    }
    Ok(GeneratedClientCa {
        fingerprint: Fingerprint::of_der(cert.der().as_ref()),
        cert_path,
        key_path,
    })
}

/// True when PEM text carries any private-key block (PKCS#8, EC,
/// RSA, DSA, OpenSSH or encrypted forms).
fn pem_contains_private_key(text: &str) -> bool {
    text.lines().any(|line| {
        let line = line.trim().to_ascii_uppercase();
        line.starts_with("-----BEGIN ") && line.contains("PRIVATE KEY-----")
    })
}

/// Serialize one parsed certificate DER as a PEM block. Used for
/// the issued chain so that only parsed certificates are ever
/// copied into `client-cert.pem` — never raw input file text,
/// which could smuggle a private key (or anything else) into a
/// file that is meant to be distributed.
fn certificate_pem(der: &[u8]) -> String {
    const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut body = String::with_capacity(der.len().div_ceil(3) * 4);
    for chunk in der.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        body.push(B64[(n >> 18) as usize & 63] as char);
        body.push(B64[(n >> 12) as usize & 63] as char);
        body.push(if chunk.len() > 1 {
            B64[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        body.push(if chunk.len() > 2 {
            B64[n as usize & 63] as char
        } else {
            '='
        });
    }
    let mut out = String::from("-----BEGIN CERTIFICATE-----\n");
    for line in body.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(line).expect("base64 is ASCII"));
        out.push('\n');
    }
    out.push_str("-----END CERTIFICATE-----\n");
    out
}

/// Issue one client certificate from an existing client CA:
/// `client-cert.pem` (0644, leaf + CA chain) and
/// `client-key.pem` (0600) in `out_dir`, ECDSA P-256, clientAuth
/// usage, common name `name` (also a DNS SAN, so the name is
/// visible in the certificate). Refuses to overwrite existing
/// files. Issue a separate certificate per client/operator so one
/// can be retired without touching the others. There is no
/// revocation list: retiring a certificate means rotating the CA
/// (or waiting for expiry), so keep validity periods deliberate.
pub fn issue_client_certificate(
    ca_cert_path: &Path,
    ca_key_path: &Path,
    out_dir: &Path,
    name: &str,
    days: u32,
) -> Result<IssuedClientCertificate, TlsError> {
    let name = validate_cert_name(name, "client certificate")?;
    let days = validate_cert_days(days)?;
    ensure_output_dir(out_dir)?;
    let cert_path = out_dir.join(CLIENT_CERT_FILE);
    let key_path = out_dir.join(CLIENT_KEY_FILE);

    let ca_cert_pem = read_pem_file(ca_cert_path, "client CA certificate file")?;
    let ca_cert_text = String::from_utf8(ca_cert_pem).map_err(|_| {
        TlsError::InvalidConfig(format!(
            "client CA certificate file {} is not PEM text",
            ca_cert_path.display()
        ))
    })?;
    // The CA certificate file must hold certificates only. A
    // combined cert+key file (a common operator mistake) is
    // refused outright: the CA chain is copied into the issued
    // client-cert.pem, a distributable 0644 file, and the CA
    // private key must never travel with it.
    if pem_contains_private_key(&ca_cert_text) {
        return Err(TlsError::InvalidConfig(format!(
            "client CA certificate file {} contains a private key; \
             pass the certificate-only file (ca.pem) as the CA \
             certificate and the key file (ca-key.pem) separately. \
             Refusing to issue: the CA chain is copied into \
             client-cert.pem, which must never contain key material",
            ca_cert_path.display()
        )));
    }
    // The CA file must hold exactly the CA certificate we sign
    // with; it is also appended to the issued chain.
    let ca_chain: Vec<CertificateDer<'static>> =
        CertificateDer::pem_slice_iter(ca_cert_text.as_bytes())
            .collect::<Result<_, _>>()
            .map_err(|e| {
                TlsError::InvalidConfig(format!(
                    "cannot parse client CA certificate file {}: {}",
                    ca_cert_path.display(),
                    e
                ))
            })?;
    if ca_chain.is_empty() {
        return Err(TlsError::InvalidConfig(format!(
            "client CA certificate file {} holds no CERTIFICATE block",
            ca_cert_path.display()
        )));
    }
    warn_certificate_problems("client CA", ca_cert_path, ca_key_path, ca_chain[0].as_ref());
    let ca_key_pem = read_pem_file(ca_key_path, "client CA key file")?;
    let ca_key_text = String::from_utf8(ca_key_pem).map_err(|_| {
        TlsError::InvalidConfig(format!(
            "client CA key file {} is not PEM text",
            ca_key_path.display()
        ))
    })?;
    // The key bytes are never logged or included in errors.
    let ca_key = rcgen::KeyPair::from_pem(&ca_key_text).map_err(|e| {
        TlsError::InvalidConfig(format!(
            "client CA key file {} holds no supported private key \
             (expected an unencrypted PKCS#8 PEM key): {}",
            ca_key_path.display(),
            e
        ))
    })?;
    // Sign with the re-serialized parsed CA certificate, never
    // the raw file text.
    let issuer_pem = certificate_pem(ca_chain[0].as_ref());
    let issuer = rcgen::Issuer::from_ca_cert_pem(&issuer_pem, &ca_key).map_err(|e| {
        TlsError::InvalidConfig(format!(
            "cannot use client CA certificate {} as an issuer: {}",
            ca_cert_path.display(),
            e
        ))
    })?;

    let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
        .map_err(|e| identity_err(format!("cannot generate ECDSA P-256 key: {}", e)))?;
    // SAN: the name when it is a valid DNS name / IP, so the
    // certificate carries a human-checkable identity. Names that
    // are not valid SANs live in the common name only.
    let sans = if validate_san_name(&name).is_ok() {
        vec![name.clone()]
    } else {
        Vec::new()
    };
    let mut params = rcgen::CertificateParams::new(sans)
        .map_err(|e| identity_err(format!("cannot build certificate parameters: {}", e)))?;
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, name);
    params.is_ca = rcgen::IsCa::ExplicitNoCa;
    params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
    set_validity(&mut params, days);
    let cert = params.signed_by(&key_pair, &issuer).map_err(|e| {
        identity_err(format!(
            "cannot sign client certificate with CA {} (does the CA \
             key match the CA certificate?): {}",
            ca_cert_path.display(),
            e
        ))
    })?;
    // Leaf first, then the CA chain re-serialized from the parsed
    // certificates only, so the chain is complete wherever the
    // certificate is presented and nothing else from the input
    // file (comments, stray blocks, key material) can ride along.
    let mut chain_pem = cert.pem();
    for ca_cert in &ca_chain {
        chain_pem.push_str(&certificate_pem(ca_cert.as_ref()));
    }
    write_new_pem(&key_path, &key_pair.serialize_pem(), 0o600, "client key")?;
    if let Err(e) = write_new_pem(&cert_path, &chain_pem, 0o644, "client certificate") {
        let _ = std::fs::remove_file(&key_path);
        return Err(e);
    }
    Ok(IssuedClientCertificate {
        fingerprint: Fingerprint::of_der(cert.der().as_ref()),
        cert_path,
        key_path,
    })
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
        spawn_echo_server_mtls(acceptor, false).await
    }

    async fn spawn_echo_server_mtls(acceptor: TlsAcceptor, mtls_required: bool) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((stream, peer)) = listener.accept().await else {
                    break;
                };
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    if let Ok(accepted) =
                        accept_tls(&acceptor, stream, peer, None, mtls_required).await
                    {
                        let mut tls = accepted.stream;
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
        assert_eq!(info.alpn.as_deref(), Some("yuanqi-shenkong/2"));
        assert_eq!(info.mtls_required, Some(false));
        assert!(!info.client_cert_configured);
        assert!(!info.client_cert_confirmed);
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
            match accept_tls(&acceptor, stream, peer, None, false).await {
                Ok(accepted) => {
                    let mut tls = accepted.stream;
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
        let req = seen.lock().unwrap()[0].clone();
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
            accept_tls(&acceptor, stream, peer, None, false).await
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
            None,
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
                        if let Ok(accepted) = accept_tls(&acceptor, stream, peer, None, false).await
                        {
                            let mut tls = accepted.stream;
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

    /// mTLS fixture: generated client CA + one issued client
    /// certificate + a server identity requiring that CA.
    /// Returns (identity, ca, issued).
    fn mtls_fixture(dir: &Path) -> (ServerIdentity, GeneratedClientCa, IssuedClientCertificate) {
        let ca = generate_client_ca(&dir.join("ca"), "test client CA", 365).unwrap();
        let issued = issue_client_certificate(
            &ca.cert_path,
            &ca.key_path,
            &dir.join("client"),
            "office-pc",
            365,
        )
        .unwrap();
        let identity = load_server_identity(
            &ServerTlsOptions {
                cert_dir: Some(dir.join("server")),
                client_ca: Some(ca.cert_path.clone()),
                ..Default::default()
            },
            "127.0.0.1:7000".parse().unwrap(),
        )
        .unwrap();
        assert!(identity.client_auth_required);
        (identity, ca, issued)
    }

    fn mtls_client_options(dir: &Path, issued: &IssuedClientCertificate) -> ClientTlsOptions {
        let mut options = client_options(dir);
        options.client_cert = Some(issued.cert_path.clone());
        options.client_key = Some(issued.key_path.clone());
        options
    }

    #[tokio::test]
    async fn mtls_correct_client_certificate_connects_and_is_confirmed() {
        let dir = TempDir::new("mtls-ok");
        let (identity, _ca, issued) = mtls_fixture(dir.path());
        let fingerprint = identity.fingerprint;
        let addr = spawn_echo_server_mtls(identity.acceptor, true).await;
        let mut options = mtls_client_options(dir.path(), &issued);
        options.fingerprint = Some(fingerprint);
        let (mut stream, _, info) = connect_tls(&addr.to_string(), &options, None)
            .await
            .unwrap();
        assert_eq!(info.mtls_required, Some(true));
        assert!(info.client_cert_configured);
        assert!(info.client_cert_confirmed);
        assert_eq!(info.client_cert_fingerprint, Some(issued.fingerprint));
        assert!(info.to_string().contains("mTLS"));
        stream.write_all(b"ping").await.unwrap();
        let mut buf = [0u8; 4];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");
    }

    #[tokio::test]
    async fn mtls_no_client_certificate_rejected_before_auth() {
        let dir = TempDir::new("mtls-none");
        let (identity, _ca, _issued) = mtls_fixture(dir.path());
        let fingerprint = identity.fingerprint;
        let addr = spawn_echo_server_mtls(identity.acceptor, true).await;
        let mut options = client_options(dir.path());
        options.fingerprint = Some(fingerprint);
        let err = connect_tls(&addr.to_string(), &options, None)
            .await
            .unwrap_err();
        assert!(
            matches!(err, TlsError::ClientCertificateRejected { .. }),
            "{}",
            err
        );
        assert!(err.is_fatal());
        assert!(err.to_string().contains("--tls-client-cert"), "{}", err);
    }

    #[test]
    fn decrypt_error_alert_maps_to_client_cert_rejection_only_with_cert() {
        let error = io::Error::new(
            io::ErrorKind::InvalidData,
            "received fatal alert: DecryptError",
        );
        let with_cert = map_handshake_error("example:7000", &Capture::default(), &error, true);
        assert!(
            matches!(with_cert, TlsError::ClientCertificateRejected { .. }),
            "{}",
            with_cert
        );
        assert!(with_cert.is_fatal());
        let without_cert = map_handshake_error("example:7000", &Capture::default(), &error, false);
        assert!(
            matches!(without_cert, TlsError::Handshake { .. }),
            "{}",
            without_cert
        );
    }

    #[tokio::test]
    async fn mtls_wrong_ca_client_certificate_rejected() {
        let dir = TempDir::new("mtls-wrong-ca");
        let (identity, _ca, _issued) = mtls_fixture(dir.path());
        let fingerprint = identity.fingerprint;
        let addr = spawn_echo_server_mtls(identity.acceptor, true).await;
        // A perfectly valid client certificate — from another CA.
        let other_ca = generate_client_ca(&dir.path().join("other-ca"), "other CA", 365).unwrap();
        let other = issue_client_certificate(
            &other_ca.cert_path,
            &other_ca.key_path,
            &dir.path().join("other-client"),
            "office-pc",
            365,
        )
        .unwrap();
        let mut options = mtls_client_options(dir.path(), &other);
        options.fingerprint = Some(fingerprint);
        let err = connect_tls(&addr.to_string(), &options, None)
            .await
            .unwrap_err();
        assert!(
            matches!(err, TlsError::ClientCertificateRejected { .. }),
            "{}",
            err
        );
        assert!(err.is_fatal());
    }

    /// Hand-crafted CA + client leaf with caller-chosen validity,
    /// for the expired-certificate case the generator cannot make.
    fn client_leaf_fixture(
        dir: &Path,
        not_before: (i32, u8, u8),
        not_after: (i32, u8, u8),
    ) -> (PathBuf, PathBuf, PathBuf) {
        let ca_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "leaf fixture CA");
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::CrlSign,
        ];
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let leaf_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut leaf_params = rcgen::CertificateParams::new(vec!["office-pc".to_string()]).unwrap();
        leaf_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "office-pc");
        leaf_params.is_ca = rcgen::IsCa::ExplicitNoCa;
        leaf_params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
        leaf_params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
        leaf_params.not_before = rcgen::date_time_ymd(not_before.0, not_before.1, not_before.2);
        leaf_params.not_after = rcgen::date_time_ymd(not_after.0, not_after.1, not_after.2);
        let issuer = rcgen::Issuer::from_params(&ca_params, &ca_key);
        let leaf_cert = leaf_params.signed_by(&leaf_key, &issuer).unwrap();
        let ca_path = dir.join("leaf-ca.pem");
        std::fs::write(&ca_path, ca_cert.pem()).unwrap();
        let cert_path = dir.join("leaf-client-cert.pem");
        std::fs::write(&cert_path, format!("{}{}", leaf_cert.pem(), ca_cert.pem())).unwrap();
        let key_path = dir.join("leaf-client-key.pem");
        std::fs::write(&key_path, leaf_key.serialize_pem()).unwrap();
        (ca_path, cert_path, key_path)
    }

    #[tokio::test]
    async fn mtls_expired_client_certificate_rejected() {
        let dir = TempDir::new("mtls-expired");
        let (ca_path, cert_path, key_path) =
            client_leaf_fixture(dir.path(), (2020, 1, 1), (2021, 1, 1));
        let identity = load_server_identity(
            &ServerTlsOptions {
                cert_dir: Some(dir.path().join("server")),
                client_ca: Some(ca_path),
                ..Default::default()
            },
            "127.0.0.1:7000".parse().unwrap(),
        )
        .unwrap();
        let fingerprint = identity.fingerprint;
        let addr = spawn_echo_server_mtls(identity.acceptor, true).await;
        let mut options = client_options(dir.path());
        options.fingerprint = Some(fingerprint);
        options.client_cert = Some(cert_path);
        options.client_key = Some(key_path);
        let err = connect_tls(&addr.to_string(), &options, None)
            .await
            .unwrap_err();
        assert!(
            matches!(err, TlsError::ClientCertificateRejected { .. }),
            "{}",
            err
        );
        assert!(err.is_fatal());
    }

    #[tokio::test]
    async fn mtls_off_by_default_and_configured_cert_is_not_required() {
        // Default server (no client CA): a client without a
        // certificate connects exactly as before, and a client
        // with one configured also connects (the server simply
        // does not request it; status says configured, not
        // confirmed).
        let dir = TempDir::new("mtls-off");
        let identity = test_identity(dir.path());
        assert!(!identity.client_auth_required);
        let fingerprint = identity.fingerprint;
        let addr = spawn_echo_server(identity.acceptor).await;

        let mut options = client_options(dir.path());
        options.fingerprint = Some(fingerprint);
        let (_stream, _, info) = connect_tls(&addr.to_string(), &options, None)
            .await
            .unwrap();
        assert_eq!(info.mtls_required, Some(false));
        assert!(!info.client_cert_configured);
        assert!(!info.client_cert_confirmed);

        let ca = generate_client_ca(&dir.path().join("ca"), "unused CA", 365).unwrap();
        let issued = issue_client_certificate(
            &ca.cert_path,
            &ca.key_path,
            &dir.path().join("client"),
            "office-pc",
            365,
        )
        .unwrap();
        let mut options = mtls_client_options(dir.path(), &issued);
        options.fingerprint = Some(fingerprint);
        let (mut stream, _, info) = connect_tls(&addr.to_string(), &options, None)
            .await
            .unwrap();
        assert_eq!(info.mtls_required, Some(false));
        assert!(info.client_cert_configured);
        assert!(!info.client_cert_confirmed);
        stream.write_all(b"hi").await.unwrap();
        let mut buf = [0u8; 2];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hi");
    }

    #[tokio::test]
    async fn mtls_first_use_prompt_still_works_with_client_certificate() {
        // TOFU + mTLS: the provisional handshake presents the
        // client certificate, the user confirms the server
        // fingerprint, and the pinned reconnect is mTLS-confirmed.
        let dir = TempDir::new("mtls-tofu");
        let (identity, _ca, issued) = mtls_fixture(dir.path());
        let addr = spawn_echo_server_mtls(identity.acceptor, true).await;
        let mut options = mtls_client_options(dir.path(), &issued);
        options.prompt = Some(trust_prompt(|_req| async { TrustDecision::Trust }));
        let (_stream, _, info) = connect_tls(&addr.to_string(), &options, None)
            .await
            .unwrap();
        assert_eq!(info.trust_method, TrustMethod::ConfirmedFirstUse);
        assert_eq!(info.mtls_required, Some(true));
        assert!(info.client_cert_confirmed);

        // Without a client certificate the mTLS rejection surfaces
        // before any first-use prompt is offered.
        let dir = TempDir::new("mtls-tofu-none");
        let (identity, _ca, _issued) = mtls_fixture(dir.path());
        let addr = spawn_echo_server_mtls(identity.acceptor, true).await;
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
            matches!(err, TlsError::ClientCertificateRejected { .. }),
            "{}",
            err
        );
        assert_eq!(prompts.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn mtls_legacy_alpn1_peer_still_rejected_without_certificate() {
        // An older peer negotiating ALPN /1 gets no ServerReady
        // frame, but an mTLS server still rejects it at the
        // handshake when it presents no client certificate: the
        // connection is unusable and no application bytes echo.
        let dir = TempDir::new("mtls-legacy");
        let (identity, _ca, issued) = mtls_fixture(dir.path());
        let fingerprint = identity.fingerprint;
        let addr = spawn_echo_server_mtls(identity.acceptor, true).await;

        let raw_connect = |client_cert: Option<LoadedClientCert>| async move {
            let (config, _capture) = build_client_config(
                VerifyMode::Pinned {
                    expected: fingerprint,
                },
                mozilla_roots(),
                client_cert,
            )
            .unwrap();
            let mut config = (*config).clone();
            config.alpn_protocols = vec![ALPN_PROTOCOL.to_vec()];
            let tcp = TcpStream::connect(addr).await.unwrap();
            TlsConnector::from(Arc::new(config))
                .connect(
                    ServerName::try_from("127.0.0.1").unwrap(),
                    CountingStream::new(tcp, None),
                )
                .await
        };

        // With a valid certificate the legacy peer works and no
        // ready frame is consumed (echo answers immediately).
        let loaded = load_client_cert(&mtls_client_options(dir.path(), &issued)).unwrap();
        let mut stream = raw_connect(loaded).await.unwrap();
        assert_eq!(stream.get_ref().1.alpn_protocol(), Some(ALPN_PROTOCOL));
        stream.write_all(b"ping").await.unwrap();
        let mut buf = [0u8; 4];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");
        drop(stream);

        // Without one: handshake may complete locally under
        // TLS 1.3, but the server's alert/close makes the
        // connection unusable and nothing echoes back.
        match raw_connect(None).await {
            Err(_) => {}
            Ok(mut stream) => {
                let _ = stream.write_all(b"ping").await;
                let mut buf = [0u8; 4];
                let read = timeout(Duration::from_secs(5), stream.read_exact(&mut buf)).await;
                assert!(
                    !matches!(read, Ok(Ok(_))),
                    "legacy peer without a client certificate echoed data"
                );
            }
        }
    }

    #[test]
    fn ca_file_with_private_key_is_refused_and_never_copied() {
        let dir = TempDir::new("ca-key-in-cert");
        let ca = generate_client_ca(&dir.path().join("ca"), "my CA", 365).unwrap();
        // Operator mistake: combined cert+key file passed as the
        // CA certificate. Issuing must refuse, and no client
        // certificate may be produced.
        let combined = dir.path().join("combined.pem");
        let combined_text = format!(
            "{}{}",
            std::fs::read_to_string(&ca.cert_path).unwrap(),
            std::fs::read_to_string(&ca.key_path).unwrap()
        );
        std::fs::write(&combined, &combined_text).unwrap();
        let out = dir.path().join("client");
        let err =
            issue_client_certificate(&combined, &ca.key_path, &out, "office-pc", 365).unwrap_err();
        assert!(
            err.to_string().contains("contains a private key"),
            "{}",
            err
        );
        assert!(!out.join(CLIENT_CERT_FILE).exists());
        // The same combined file is refused as a CA bundle too.
        assert!(load_ca_roots(&combined).is_err());
        // Stray non-certificate text in the CA file does not ride
        // along into the issued chain: only parsed certificates
        // are re-serialized.
        let noisy = dir.path().join("noisy-ca.pem");
        std::fs::write(
            &noisy,
            format!(
                "# operator note\n{}\n# trailing note\n",
                std::fs::read_to_string(&ca.cert_path).unwrap()
            ),
        )
        .unwrap();
        let issued =
            issue_client_certificate(&noisy, &ca.key_path, &out, "office-pc", 365).unwrap();
        let chain_text = std::fs::read_to_string(&issued.cert_path).unwrap();
        assert!(!chain_text.contains("operator note"));
        assert!(!chain_text.contains("PRIVATE KEY"));
        assert_eq!(chain_text.matches("BEGIN CERTIFICATE").count(), 2);
    }

    #[test]
    fn multibyte_input_never_panics_parsers() {
        // Fingerprint: multi-byte chars straddling byte 6.
        for bad in [
            "éééééééé".to_string(),
            "sha25é:AA".to_string(),
            "é".repeat(40),
        ] {
            assert!(bad.parse::<Fingerprint>().is_err(), "accepted {:?}", bad);
        }
        // ASN.1 time with multi-byte content at slicing offsets.
        assert_eq!(parse_asn1_time(0x17, "éééééééééé".as_bytes()), None);
        assert_eq!(parse_asn1_time(0x18, "2026é101000000Z".as_bytes()), None);
        assert_eq!(parse_asn1_time(0x17, "260101000000+éééé".as_bytes()), None);
        // Sane times still parse.
        assert!(parse_asn1_time(0x17, b"260101000000Z").is_some());
    }

    #[test]
    fn cert_generation_files_permissions_and_no_overwrite() {
        let dir = TempDir::new("cert-gen");
        let ca = generate_client_ca(&dir.path().join("ca"), "my CA", 365).unwrap();
        assert!(ca.cert_path.is_file());
        assert!(ca.key_path.is_file());
        let issued = issue_client_certificate(
            &ca.cert_path,
            &ca.key_path,
            &dir.path().join("client"),
            "office-pc",
            365,
        )
        .unwrap();
        assert!(issued.cert_path.is_file());
        assert!(issued.key_path.is_file());
        // Issued chain: leaf + CA, leaf fingerprint as reported.
        let pem = std::fs::read(&issued.cert_path).unwrap();
        let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&pem)
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(chain.len(), 2);
        assert_eq!(Fingerprint::of_der(chain[0].as_ref()), issued.fingerprint);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for key in [&ca.key_path, &issued.key_path] {
                assert_eq!(
                    std::fs::metadata(key).unwrap().permissions().mode() & 0o777,
                    0o600,
                    "{}",
                    key.display()
                );
            }
            for cert in [&ca.cert_path, &issued.cert_path] {
                assert_eq!(
                    std::fs::metadata(cert).unwrap().permissions().mode() & 0o777,
                    0o644,
                    "{}",
                    cert.display()
                );
            }
        }
        // Refuses to overwrite either pair.
        assert!(generate_client_ca(&dir.path().join("ca"), "my CA", 365).is_err());
        assert!(issue_client_certificate(
            &ca.cert_path,
            &ca.key_path,
            &dir.path().join("client"),
            "office-pc",
            365,
        )
        .is_err());
        // Bad inputs are configuration errors, not panics.
        assert!(generate_client_ca(&dir.path().join("x"), "", 365).is_err());
        assert!(generate_client_ca(&dir.path().join("x"), "ok", 0).is_err());
        assert!(issue_client_certificate(
            &ca.cert_path,
            &ca.key_path,
            &dir.path().join("y"),
            "bad\nname",
            365,
        )
        .is_err());
        // A CA key that does not match the CA certificate cannot
        // issue a usable certificate: signing succeeds locally in
        // rcgen only if the key matches the issuer name, so use a
        // second CA's key and expect the issued chain to be
        // rejected by a server trusting the first CA — covered by
        // the wrong-CA handshake test. Here a missing CA file is
        // a clean error.
        assert!(issue_client_certificate(
            &dir.path().join("nope-ca.pem"),
            &ca.key_path,
            &dir.path().join("z"),
            "office-pc",
            365,
        )
        .is_err());
    }

    #[tokio::test]
    async fn client_cert_config_errors_are_fatal_and_pre_network() {
        let dir = TempDir::new("mtls-config");
        // Only one of cert/key.
        let mut options = client_options(dir.path());
        options.client_cert = Some(dir.path().join("client-cert.pem"));
        let err = connect_tls("127.0.0.1:1", &options, None)
            .await
            .unwrap_err();
        assert!(matches!(err, TlsError::InvalidConfig(_)), "{}", err);
        assert!(err.to_string().contains("--tls-client-key"), "{}", err);
        // Missing files.
        let mut options = client_options(dir.path());
        options.client_cert = Some(dir.path().join("nope-cert.pem"));
        options.client_key = Some(dir.path().join("nope-key.pem"));
        let err = connect_tls("127.0.0.1:1", &options, None)
            .await
            .unwrap_err();
        assert!(matches!(err, TlsError::InvalidConfig(_)), "{}", err);
        // Mismatched cert/key pair.
        let ca = generate_client_ca(&dir.path().join("ca"), "cfg CA", 365).unwrap();
        let a = issue_client_certificate(
            &ca.cert_path,
            &ca.key_path,
            &dir.path().join("a"),
            "a-pc",
            365,
        )
        .unwrap();
        let b = issue_client_certificate(
            &ca.cert_path,
            &ca.key_path,
            &dir.path().join("b"),
            "b-pc",
            365,
        )
        .unwrap();
        let mut options = client_options(dir.path());
        options.client_cert = Some(a.cert_path.clone());
        options.client_key = Some(b.key_path.clone());
        let err = connect_tls("127.0.0.1:1", &options, None)
            .await
            .unwrap_err();
        assert!(matches!(err, TlsError::InvalidConfig(_)), "{}", err);
        assert!(err.is_fatal());
    }

    #[test]
    fn validity_parser_reads_generated_cert() {
        let dir = TempDir::new("validity");
        let identity = test_identity(dir.path());
        let pem = std::fs::read(&identity.cert_path).unwrap();
        let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&pem)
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
