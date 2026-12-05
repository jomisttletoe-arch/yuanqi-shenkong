//! Optional TOML config file support.
//!
//! A config file can hold the same options as the CLI flags; CLI flags
//! always win over the file, and environment variables
//! (`YUANQI_TOKEN`, `YUANQI_OPERATOR_TOKEN`) sit between the two.
//! Example:
//!
//! ```toml
//! [server]
//! listen = "0.0.0.0:7000"
//! # TLS identity: omit tls_cert/tls_key to load-or-generate a
//! # persistent self-signed identity in tls_cert_dir (default ".").
//! # tls_cert = "fullchain.pem"
//! # tls_key = "privkey.pem"
//! # tls_cert_dir = "."
//! # tls_names = ["example.com"]
//! # Optional mTLS: require a client certificate issued by this CA.
//! # tls_client_ca = "ca.pem"
//! token = "YOUR-SECRET-CLIENT-TOKEN-AT-LEAST-32-CHARS"
//! operator_token = "YOUR-SECRET-OPERATOR-TOKEN-AT-LEAST-32"
//! bind = "0.0.0.0"
//! allow_privileged_ports = false
//!
//! # Optional: per-client tokens. When this table is non-empty the
//! # shared [server] token no longer authenticates clients; each
//! # client must present its own token and announce the matching name.
//! # [server.client_tokens]
//! # office-pc = "YOUR-SECRET-PER-CLIENT-TOKEN-32-CHARS-MIN"
//!
//! # Optional: per-client remote-port allowlist.
//! # [server.client_ports]
//! # office-pc = [8080, 2222]
//!
//! [client]
//! server = "example.com:7000"
//! # TLS trust: pin the server fingerprint, or confirm it on first
//! # use (stored in tls_known_hosts), or verify against a CA file.
//! # tls_fingerprint = "SHA256:AA:BB:..."
//! # tls_known_hosts = "known_hosts.toml"
//! # tls_ca_cert = "ca.pem"
//! # tls_server_name = "example.com"
//! # Optional mTLS client certificate (both or neither):
//! # tls_client_cert = "client-cert.pem"
//! # tls_client_key = "client-key.pem"
//! token = "YOUR-SECRET-CLIENT-TOKEN-AT-LEAST-32-CHARS"
//! forward = ["8080:127.0.0.1:80", "2222:127.0.0.1:22"]
//! enable_shell = false
//! enable_files = false
//!
//! [operator]
//! server = "example.com:7000"
//! # tls_fingerprint / tls_known_hosts / tls_ca_cert /
//! # tls_server_name / tls_client_cert / tls_client_key work here
//! # exactly as in [client].
//! operator_token = "YOUR-SECRET-OPERATOR-TOKEN-AT-LEAST-32"
//! ```
//!
//! Unknown fields are rejected (`deny_unknown_fields`): a typo in a
//! security-relevant key must fail loudly instead of silently doing
//! nothing.

use anyhow::{Context, Result};
use serde::Deserialize;
use std::collections::HashMap;
use std::fmt;
use std::net::{SocketAddr, ToSocketAddrs};
use std::path::Path;

/// Minimum token length, in characters. Tokens are the only credential
/// gating shell/file/desktop access, so short human-chosen passwords
/// are refused everywhere a token is configured.
pub const MIN_TOKEN_CHARS: usize = 32;

/// Validate a configured token: at least [`MIN_TOKEN_CHARS`]
/// characters and no control characters. `what` names the token in
/// the error (e.g. "server client token"); the token itself is never
/// included in the message.
pub fn validate_token(token: &str, what: &str) -> Result<()> {
    if token.chars().any(|c| c.is_control()) {
        anyhow::bail!(
            "{} contains control characters; use a generated random token \
             (for example the output of: openssl rand -hex 32)",
            what
        );
    }
    if token.chars().count() > 4096 {
        anyhow::bail!("{} is too long (max 4096 characters)", what);
    }
    if token.chars().count() < MIN_TOKEN_CHARS {
        anyhow::bail!(
            "{} is too short: tokens must be at least {} characters. \
             Use a generated random token (for example the output of: \
             openssl rand -hex 32) instead of a human-chosen password",
            what,
            MIN_TOKEN_CHARS
        );
    }
    Ok(())
}

/// Make a peer-supplied string safe to put in a log line or on a
/// terminal: control characters (including ESC, so no ANSI escape
/// injection, and newlines, so no log forging) are replaced with
/// `?`, and the result is capped at 128 characters.
pub fn sanitize_for_log(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars().take(128) {
        if c.is_control() || ('\u{202a}'..='\u{202e}').contains(&c) || ('\u{2066}'..='\u{2069}').contains(&c) {
            out.push('?');
        } else {
            out.push(c);
        }
    }
    if s.chars().count() > 128 {
        out.push_str("...");
    }
    out
}

/// Warn loudly when a config file that may hold tokens is readable by
/// group or other users (Unix). No-op on other platforms.
pub fn warn_if_config_permissive(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(md) = std::fs::metadata(path) {
            let mode = md.permissions().mode();
            if mode & 0o077 != 0 {
                tracing::warn!(
                    "config file {} is group/world-readable (mode {:o}); \
                     it may contain tokens — restrict it with: chmod 600 {}",
                    path.display(),
                    mode & 0o777,
                    path.display()
                );
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct FileConfig {
    pub server: Option<ServerSection>,
    pub client: Option<ClientSection>,
    pub operator: Option<OperatorSection>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct ServerSection {
    pub listen: Option<String>,
    /// Client token (authenticates tunnel clients).
    pub token: Option<String>,
    /// Operator token (authenticates operators). When unset, operator
    /// connections are rejected.
    pub operator_token: Option<String>,
    pub bind: Option<String>,
    /// Allow clients to register remote ports below 1024.
    pub allow_privileged_ports: Option<bool>,
    /// Per-client tokens, name -> token. Non-empty disables the
    /// shared client token.
    #[serde(default)]
    pub client_tokens: HashMap<String, String>,
    /// Per-client remote-port allowlist, name -> ports.
    #[serde(default)]
    pub client_ports: HashMap<String, Vec<u16>>,
    /// TLS certificate chain PEM (leaf first). Must be set together
    /// with `tls_key`; omit both for the generated identity.
    pub tls_cert: Option<String>,
    /// TLS private key PEM. Must be set together with `tls_cert`.
    pub tls_key: Option<String>,
    /// Directory holding the generated identity
    /// (`yuanqi-server-cert.pem` / `yuanqi-server-key.pem`).
    pub tls_cert_dir: Option<String>,
    /// Extra SANs (DNS names or IPs) for a generated identity.
    pub tls_names: Option<Vec<String>>,
    /// Client CA bundle PEM. When set, mTLS is required: every
    /// client/operator must present a certificate chaining to
    /// this CA during the handshake. The token is still required.
    pub tls_client_ca: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct ClientSection {
    pub server: Option<String>,
    pub token: Option<String>,
    pub forward: Option<Vec<String>>,
    pub name: Option<String>,
    pub file_root: Option<String>,
    pub desktop: Option<bool>,
    pub desktop_fps: Option<u8>,
    pub desktop_quality: Option<u8>,
    pub desktop_format: Option<String>,
    /// Opt in to serving remote shell requests (default off).
    pub enable_shell: Option<bool>,
    /// Opt in to serving remote file requests (default off).
    pub enable_files: Option<bool>,
    /// Pinned server TLS fingerprint (`SHA256:AA:BB:...`).
    pub tls_fingerprint: Option<String>,
    /// Known-hosts file for confirmed-first-use pins.
    pub tls_known_hosts: Option<String>,
    /// Custom CA bundle PEM for strict chain+name verification.
    pub tls_ca_cert: Option<String>,
    /// Name to verify the server certificate against.
    pub tls_server_name: Option<String>,
    /// mTLS client certificate chain PEM (leaf first). Must be
    /// set together with `tls_client_key`.
    pub tls_client_cert: Option<String>,
    /// mTLS client private key PEM. Must be set together with
    /// `tls_client_cert`.
    pub tls_client_key: Option<String>,
}

/// Shared by the operator subcommands (shell, clients, ls, download,
/// upload): which server to talk to and the operator token.
#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct OperatorSection {
    pub server: Option<String>,
    /// Operator token.
    pub operator_token: Option<String>,
    /// Legacy name for the operator token; `operator_token` wins.
    pub token: Option<String>,
    /// Pinned server TLS fingerprint (`SHA256:AA:BB:...`).
    pub tls_fingerprint: Option<String>,
    /// Known-hosts file for confirmed-first-use pins.
    pub tls_known_hosts: Option<String>,
    /// Custom CA bundle PEM for strict chain+name verification.
    pub tls_ca_cert: Option<String>,
    /// Name to verify the server certificate against.
    pub tls_server_name: Option<String>,
    /// mTLS client certificate chain PEM (leaf first). Must be
    /// set together with `tls_client_key`.
    pub tls_client_cert: Option<String>,
    /// mTLS client private key PEM. Must be set together with
    /// `tls_client_cert`.
    pub tls_client_key: Option<String>,
}

// Manual Debug impls: config sections hold tokens, and a stray `{:?}`
// must never print them.
fn redacted(present: bool) -> &'static str {
    if present {
        "<redacted>"
    } else {
        "<unset>"
    }
}

impl fmt::Debug for FileConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FileConfig")
            .field("server", &self.server)
            .field("client", &self.client)
            .field("operator", &self.operator)
            .finish()
    }
}

impl fmt::Debug for ServerSection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerSection")
            .field("listen", &self.listen)
            .field("token", &redacted(self.token.is_some()))
            .field("operator_token", &redacted(self.operator_token.is_some()))
            .field("bind", &self.bind)
            .field("allow_privileged_ports", &self.allow_privileged_ports)
            .field("client_tokens", &format_args!("<{} entries>", self.client_tokens.len()))
            .field("client_ports", &self.client_ports)
            .field("tls_cert", &self.tls_cert)
            .field("tls_key", &self.tls_key)
            .field("tls_cert_dir", &self.tls_cert_dir)
            .field("tls_names", &self.tls_names)
            .field("tls_client_ca", &self.tls_client_ca)
            .finish()
    }
}

impl fmt::Debug for ClientSection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientSection")
            .field("server", &self.server)
            .field("token", &redacted(self.token.is_some()))
            .field("forward", &self.forward)
            .field("name", &self.name)
            .field("file_root", &self.file_root)
            .field("desktop", &self.desktop)
            .field("desktop_fps", &self.desktop_fps)
            .field("desktop_quality", &self.desktop_quality)
            .field("desktop_format", &self.desktop_format)
            .field("enable_shell", &self.enable_shell)
            .field("enable_files", &self.enable_files)
            .field("tls_fingerprint", &self.tls_fingerprint)
            .field("tls_known_hosts", &self.tls_known_hosts)
            .field("tls_ca_cert", &self.tls_ca_cert)
            .field("tls_server_name", &self.tls_server_name)
            .field("tls_client_cert", &self.tls_client_cert)
            .field("tls_client_key", &self.tls_client_key)
            .finish()
    }
}

impl fmt::Debug for OperatorSection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OperatorSection")
            .field("server", &self.server)
            .field("operator_token", &redacted(self.operator_token.is_some()))
            .field("token", &redacted(self.token.is_some()))
            .field("tls_fingerprint", &self.tls_fingerprint)
            .field("tls_known_hosts", &self.tls_known_hosts)
            .field("tls_ca_cert", &self.tls_ca_cert)
            .field("tls_server_name", &self.tls_server_name)
            .field("tls_client_cert", &self.tls_client_cert)
            .field("tls_client_key", &self.tls_client_key)
            .finish()
    }
}

impl FileConfig {
    pub fn load(path: &Path) -> Result<FileConfig> {
        warn_if_config_permissive(path);
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("cannot read config file {}", path.display()))?;
        let cfg: FileConfig = toml::from_str(&text)
            .with_context(|| format!("cannot parse config file {}", path.display()))?;
        Ok(cfg)
    }
}

/// A single port forward: remote port on the server -> local host:port.
#[derive(Debug, Clone)]
pub struct Forward {
    pub remote_port: u16,
    pub local_host: String,
    pub local_port: u16,
}

impl Forward {
    /// Parse `remote:local_host:local_port`, the shorthand
    /// `remote:local_port` (local host defaults to 127.0.0.1), or an
    /// IPv6 local host in brackets: `remote:[::1]:local_port`.
    /// Port 0 is rejected on both ends.
    pub fn parse(spec: &str) -> Result<Forward> {
        let (remote_s, rest) = spec
            .split_once(':')
            .with_context(|| format!("bad forward spec {:?}: expected remote:host:local", spec))?;
        let remote_port: u16 = remote_s.parse().with_context(|| {
            format!("bad forward spec {:?}: remote port must be a number", spec)
        })?;
        let (local_host, local_port_s) = if let Some(bracketed) = rest.strip_prefix('[') {
            // [ipv6]:port
            let (host, after) = bracketed
                .split_once(']')
                .with_context(|| format!("bad forward spec {:?}: missing ']'", spec))?;
            let port_s = after
                .strip_prefix(':')
                .with_context(|| format!("bad forward spec {:?}: expected ]:port", spec))?;
            (host.to_string(), port_s)
        } else if let Some((host, port_s)) = rest.rsplit_once(':') {
            if host.contains(':') {
                anyhow::bail!(
                    "bad forward spec {:?}: IPv6 local host must be in brackets, \
                     e.g. 8080:[::1]:80",
                    spec
                );
            }
            if host.is_empty() {
                anyhow::bail!("bad forward spec {:?}: empty local host", spec);
            }
            (host.to_string(), port_s)
        } else {
            // Shorthand remote:local.
            ("127.0.0.1".to_string(), rest)
        };
        let local_port: u16 = local_port_s.parse().with_context(|| {
            format!("bad forward spec {:?}: local port must be a number", spec)
        })?;
        if remote_port == 0 {
            anyhow::bail!("bad forward spec {:?}: remote port 0 is not allowed", spec);
        }
        if local_port == 0 {
            anyhow::bail!("bad forward spec {:?}: local port 0 is not allowed", spec);
        }
        if local_host.is_empty()
            || local_host.chars().any(|c| c.is_control() || c.is_whitespace())
        {
            anyhow::bail!("bad forward spec {:?}: bad local host", spec);
        }
        Ok(Forward {
            remote_port,
            local_host,
            local_port,
        })
    }
}

/// Parse a `host:port` string into a SocketAddr. Hostnames are
/// resolved (first result wins), so `--listen localhost:7000` works
/// as well as a literal IP.
pub fn parse_socket_addr(s: &str) -> Result<SocketAddr> {
    if let Ok(addr) = s.parse::<SocketAddr>() {
        return Ok(addr);
    }
    let mut addrs = s
        .to_socket_addrs()
        .with_context(|| format!("bad socket address {:?}", s))?;
    addrs
        .next()
        .with_context(|| format!("cannot resolve socket address {:?}", s))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_validation() {
        assert!(validate_token("", "client token").is_err());
        assert!(validate_token("short", "client token").is_err());
        assert!(validate_token(&"x".repeat(31), "client token").is_err());
        assert!(validate_token(&"x".repeat(32), "client token").is_ok());
        assert!(validate_token(&format!("{}\n", "x".repeat(40)), "client token").is_err());
        // Error names the token kind but never echoes the token.
        let err = validate_token("hunter2", "operator token").unwrap_err().to_string();
        assert!(err.contains("operator token"));
        assert!(!err.contains("hunter2"));
    }

    #[test]
    fn sanitize_strips_control_and_caps() {
        assert_eq!(sanitize_for_log("plain-name_1"), "plain-name_1");
        assert_eq!(sanitize_for_log("a\nb\rc\x1b[31md"), "a?b?c?[31md");
        let long = "x".repeat(500);
        let out = sanitize_for_log(&long);
        assert_eq!(out.chars().count(), 131);
        assert!(out.ends_with("..."));
    }

    #[test]
    fn forward_parse_ipv6_and_shorthand() {
        let f = Forward::parse("8080:[::1]:80").unwrap();
        assert_eq!((f.remote_port, f.local_host.as_str(), f.local_port), (8080, "::1", 80));
        let f = Forward::parse("8080:127.0.0.1:80").unwrap();
        assert_eq!((f.remote_port, f.local_host.as_str(), f.local_port), (8080, "127.0.0.1", 80));
        let f = Forward::parse("2222:22").unwrap();
        assert_eq!((f.remote_port, f.local_host.as_str(), f.local_port), (2222, "127.0.0.1", 22));
        let f = Forward::parse("8080:localhost:80").unwrap();
        assert_eq!(f.local_host, "localhost");
        assert!(Forward::parse("0:127.0.0.1:80").is_err());
        assert!(Forward::parse("8080:127.0.0.1:0").is_err());
        assert!(Forward::parse("8080:::1:80").is_err());
        assert!(Forward::parse("8080").is_err());
    }

    #[test]
    fn unknown_config_fields_rejected() {
        let bad = "[client]\nenable_shel = true\n";
        assert!(toml::from_str::<FileConfig>(bad).is_err());
        let good = "[server]\ntls_cert_dir = \".\"\ntls_names = [\"example.com\"]\noperator_token = \"x\"\nallow_privileged_ports = true\n\
                    [server.client_tokens]\noffice = \"y\"\n\
                    [server.client_ports]\noffice = [8080]\n\
                    [client]\nenable_shell = true\nenable_files = true\ntls_fingerprint = \"SHA256:AA\"\ntls_server_name = \"example.com\"\n\
                    [operator]\noperator_token = \"z\"\n";
        let cfg: FileConfig = toml::from_str(good).unwrap();
        assert_eq!(cfg.server.as_ref().unwrap().client_tokens.len(), 1);
        assert_eq!(cfg.server.as_ref().unwrap().client_ports["office"], vec![8080]);
        assert_eq!(cfg.client.as_ref().unwrap().enable_shell, Some(true));
        assert_eq!(
            cfg.client.as_ref().unwrap().tls_server_name.as_deref(),
            Some("example.com")
        );
        assert_eq!(
            cfg.server.as_ref().unwrap().tls_names.as_deref(),
            Some(&["example.com".to_string()][..])
        );
    }

    #[test]
    fn parse_socket_addr_resolves_hostname() {
        let addr = parse_socket_addr("localhost:7000").unwrap();
        assert_eq!(addr.port(), 7000);
        assert!(addr.ip().is_loopback());
        let addr = parse_socket_addr("127.0.0.1:7001").unwrap();
        assert_eq!(addr.port(), 7001);
    }
}
