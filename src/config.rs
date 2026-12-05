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
//! # public_addr = "YOUR-SERVER:7000"  # address embedded in the startup connection code
//! # print_code = true                # print connection code(s) at startup (default; they contain tokens)
//! # token_file = "yuanqi-server-token.txt" # saved auto-generated token (used when no token configured)
//! # auto_token = true                # auto-generate+save token when none configured (default)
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
//! # Optional HTTP/HTTPS domain gateways (off unless set): clients
//! # claim domains, the gateway routes by Host / TLS SNI.
//! # http_port = 8080
//! # https_port = 8443
//! # Optional bandwidth limits in bytes/second (0/unset = unlimited):
//! # rate_limit_bps = 1048576        # per client, each direction
//! # tunnel_rate_limit_bps = 262144  # per forward/domain, each direction
//! # Optional read-only status dashboard (off unless enabled;
//! # default bind 127.0.0.1:7500; a non-loopback bind requires
//! # dashboard_token):
//! # dashboard = true
//! # dashboard_listen = "127.0.0.1:7500"
//! # dashboard_token = "YOUR-SECRET-DASHBOARD-TOKEN-32-CHARS-MIN"
//!
//! # Optional: per-client tokens. When this table is non-empty the
//! # shared [server] token no longer authenticates clients; each
//! # client must present its own token and announce the matching name.
//! # Per-name rules (client_ports / client_domains / client_rates)
//! # require this table: under the shared token any client could
//! # claim any name, so the server refuses that combination.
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
//! # udp_forward = ["5353:127.0.0.1:53"]
//! # http_domain = ["app.example.com:127.0.0.1:3000"]
//! # https_domain = ["app.example.com:127.0.0.1:8443"]
//! # rate_limit_bps = 1048576  # self limit, bytes/second, each direction
//! enable_shell = false
//! enable_files = false
//! # p2p = true  # opt in to encrypted UDP direct links with
//! # operators (both sides must opt in; falls back to relay)
//!
//! [operator]
//! server = "example.com:7000"
//! # tls_fingerprint / tls_known_hosts / tls_ca_cert /
//! # tls_server_name / tls_client_cert / tls_client_key work here
//! # exactly as in [client].
//! operator_token = "YOUR-SECRET-OPERATOR-TOKEN-AT-LEAST-32"
//! # p2p = true  # opt in to direct links (client must too)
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

/// Generate a fresh token: 24 bytes (192 bits) from the OS CSPRNG,
/// base64url-encoded to exactly 32 characters — the minimum length,
/// so it is as short to copy as a token may be while staying far
/// beyond guessing. Users should never have to invent a 32-char
/// password themselves; the server, GUI, and Android app all call
/// this (Android mirrors it with SecureRandom).
pub fn generate_token() -> Result<String> {
    let mut bytes = [0u8; 24];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut bytes)
        .map_err(|_| anyhow::anyhow!("system RNG unavailable; cannot generate a token"))?;
    Ok(token_from_bytes(&bytes))
}

/// Base64url (no padding) of 24 random bytes = 32 token characters.
fn token_from_bytes(bytes: &[u8; 24]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(32);
    for chunk in bytes.chunks(3) {
        let n = ((chunk[0] as u32) << 16) | ((chunk[1] as u32) << 8) | chunk[2] as u32;
        out.push(ALPHABET[(n >> 18) as usize & 63] as char);
        out.push(ALPHABET[(n >> 12) as usize & 63] as char);
        out.push(ALPHABET[(n >> 6) as usize & 63] as char);
        out.push(ALPHABET[n as usize & 63] as char);
    }
    out
}

/// Make a peer-supplied string safe to put in a log line or on a
/// terminal: control characters (including ESC, so no ANSI escape
/// injection, and newlines, so no log forging) are replaced with
/// `?`, and the result is capped at 128 characters.
pub fn sanitize_for_log(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars().take(128) {
        if c.is_control()
            || ('\u{202a}'..='\u{202e}').contains(&c)
            || ('\u{2066}'..='\u{2069}').contains(&c)
        {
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
    /// Per-client domain allowlist, name -> domains (an entry
    /// allows itself and its subdomains).
    #[serde(default)]
    pub client_domains: HashMap<String, Vec<String>>,
    /// HTTP domain gateway port (Host-header routing). Unset = off.
    pub http_port: Option<u16>,
    /// HTTPS domain gateway port (SNI passthrough). Unset = off.
    pub https_port: Option<u16>,
    /// Per-client bandwidth limit, bytes/second per direction.
    /// Unset or 0 = unlimited (the default).
    pub rate_limit_bps: Option<u64>,
    /// Per-forward/domain bandwidth limit, bytes/second per
    /// direction. Unset or 0 = unlimited (the default).
    pub tunnel_rate_limit_bps: Option<u64>,
    /// Per-client rate-limit overrides, name -> bytes/second.
    #[serde(default)]
    pub client_rates: HashMap<String, u64>,
    /// Enable the read-only status dashboard (default off).
    /// `false` disables it unconditionally, even when
    /// `dashboard_listen` / `dashboard_token` are also present.
    pub dashboard: Option<bool>,
    /// Dashboard bind address (default 127.0.0.1:7500). A
    /// non-loopback bind requires `dashboard_token`.
    pub dashboard_listen: Option<String>,
    /// Public host:port embedded in the startup connection code.
    /// Unset derives it from `listen` when that is not a wildcard.
    pub public_addr: Option<String>,
    /// Print connection code(s) at startup (they contain tokens).
    /// Unset = print (CLI default); `false` suppresses them.
    pub print_code: Option<bool>,
    /// Forward-only mode: reject all operator connections.
    pub no_operator: Option<bool>,
    /// File for the auto-generated token (default
    /// yuanqi-server-token.txt in tls_cert_dir / working dir).
    pub token_file: Option<String>,
    /// Auto-generate + save the token when none is configured
    /// (default true via the CLI); false requires an explicit one.
    pub auto_token: Option<bool>,
    /// Dashboard access token. Required for non-loopback binds;
    /// when set it is enforced on loopback binds too.
    pub dashboard_token: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct ClientSection {
    /// Connection code (yq1.…): supplies server, fingerprint and
    /// token in one string. CLI --code wins; explicit server/token/
    /// tls_fingerprint in this section or on the CLI conflict with
    /// it and are rejected rather than silently overriding.
    pub code: Option<String>,
    pub server: Option<String>,
    pub token: Option<String>,
    pub forward: Option<Vec<String>>,
    pub name: Option<String>,
    pub file_root: Option<String>,
    pub desktop: Option<bool>,
    pub desktop_fps: Option<u8>,
    pub desktop_quality: Option<u8>,
    pub desktop_format: Option<String>,
    /// Opt in to clipboard text sync with operators (default
    /// off). Independent of `desktop`: sync works with or
    /// without screen sharing, but only when the operator also
    /// turns it on for the session.
    pub clipboard: Option<bool>,
    /// Opt in to P2P direct links with operators (default off).
    /// Both sides must opt in; shell/file/desktop/clipboard
    /// traffic then tries a UDP hole-punched, encrypted direct
    /// link and falls back to relay when that fails. Public
    /// forwards always stay on relay.
    pub p2p: Option<bool>,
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
    /// UDP forward specs, same syntax as `forward`.
    pub udp_forward: Option<Vec<String>>,
    /// HTTP domain specs: `domain:local_host:local_port` or
    /// `domain:local_port`.
    pub http_domain: Option<Vec<String>>,
    /// HTTPS domain specs (SNI passthrough), same syntax.
    pub https_domain: Option<Vec<String>>,
    /// Self-imposed bandwidth limit, bytes/second per direction.
    /// Unset or 0 = unlimited (the default).
    pub rate_limit_bps: Option<u64>,
}

/// Shared by the operator subcommands (shell, clients, ls, download,
/// upload): which server to talk to and the operator token.
#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct OperatorSection {
    /// Connection code (yq1.…), as in [client].
    pub code: Option<String>,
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
    /// Opt in to P2P direct links to clients (default off).
    /// The client must opt in too; failure falls back to relay.
    pub p2p: Option<bool>,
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
            .field(
                "client_tokens",
                &format_args!("<{} entries>", self.client_tokens.len()),
            )
            .field("client_ports", &self.client_ports)
            .field("tls_cert", &self.tls_cert)
            .field("tls_key", &self.tls_key)
            .field("tls_cert_dir", &self.tls_cert_dir)
            .field("tls_names", &self.tls_names)
            .field("tls_client_ca", &self.tls_client_ca)
            .field("client_domains", &self.client_domains)
            .field("http_port", &self.http_port)
            .field("https_port", &self.https_port)
            .field("rate_limit_bps", &self.rate_limit_bps)
            .field("tunnel_rate_limit_bps", &self.tunnel_rate_limit_bps)
            .field("client_rates", &self.client_rates)
            .field("public_addr", &self.public_addr)
            .field("print_code", &self.print_code)
            .field("no_operator", &self.no_operator)
            .field("token_file", &self.token_file)
            .field("auto_token", &self.auto_token)
            .field("dashboard", &self.dashboard)
            .field("dashboard_listen", &self.dashboard_listen)
            .field("dashboard_token", &redacted(self.dashboard_token.is_some()))
            .finish()
    }
}

impl fmt::Debug for ClientSection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientSection")
            .field("code", &redacted(self.code.is_some()))
            .field("server", &self.server)
            .field("token", &redacted(self.token.is_some()))
            .field("forward", &self.forward)
            .field("name", &self.name)
            .field("file_root", &self.file_root)
            .field("desktop", &self.desktop)
            .field("desktop_fps", &self.desktop_fps)
            .field("desktop_quality", &self.desktop_quality)
            .field("desktop_format", &self.desktop_format)
            .field("clipboard", &self.clipboard)
            .field("p2p", &self.p2p)
            .field("enable_shell", &self.enable_shell)
            .field("enable_files", &self.enable_files)
            .field("tls_fingerprint", &self.tls_fingerprint)
            .field("tls_known_hosts", &self.tls_known_hosts)
            .field("tls_ca_cert", &self.tls_ca_cert)
            .field("tls_server_name", &self.tls_server_name)
            .field("tls_client_cert", &self.tls_client_cert)
            .field("tls_client_key", &self.tls_client_key)
            .field("udp_forward", &self.udp_forward)
            .field("http_domain", &self.http_domain)
            .field("https_domain", &self.https_domain)
            .field("rate_limit_bps", &self.rate_limit_bps)
            .finish()
    }
}

impl fmt::Debug for OperatorSection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OperatorSection")
            .field("code", &redacted(self.code.is_some()))
            .field("server", &self.server)
            .field("operator_token", &redacted(self.operator_token.is_some()))
            .field("token", &redacted(self.token.is_some()))
            .field("tls_fingerprint", &self.tls_fingerprint)
            .field("tls_known_hosts", &self.tls_known_hosts)
            .field("tls_ca_cert", &self.tls_ca_cert)
            .field("tls_server_name", &self.tls_server_name)
            .field("tls_client_cert", &self.tls_client_cert)
            .field("tls_client_key", &self.tls_client_key)
            .field("p2p", &self.p2p)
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
#[derive(Debug, Clone, PartialEq, Eq)]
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
        let local_port: u16 = local_port_s
            .parse()
            .with_context(|| format!("bad forward spec {:?}: local port must be a number", spec))?;
        if remote_port == 0 {
            anyhow::bail!("bad forward spec {:?}: remote port 0 is not allowed", spec);
        }
        if local_port == 0 {
            anyhow::bail!("bad forward spec {:?}: local port 0 is not allowed", spec);
        }
        if local_host.is_empty()
            || local_host
                .chars()
                .any(|c| c.is_control() || c.is_whitespace())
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

/// A domain route: an HTTP or HTTPS domain claimed on the server
/// gateway, forwarded to a local service. `kind` is
/// [`crate::protocol::ForwardKind::HttpDomain`] or
/// [`crate::protocol::ForwardKind::HttpsDomain`]; the domain is
/// stored normalized (lowercase, no trailing dot).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainForward {
    pub kind: crate::protocol::ForwardKind,
    pub domain: String,
    pub local_host: String,
    pub local_port: u16,
}

impl DomainForward {
    /// Parse `domain:local_host:local_port`, the shorthand
    /// `domain:local_port` (local host defaults to 127.0.0.1), or
    /// an IPv6 local host in brackets:
    /// `domain:[::1]:local_port`. The domain must be a valid
    /// fully-qualified name (see [`crate::vhost::normalize_domain`]).
    pub fn parse(spec: &str, kind: crate::protocol::ForwardKind) -> Result<DomainForward> {
        if !kind.is_domain() {
            anyhow::bail!("domain forward kind must be http or https");
        }
        let (domain_s, rest) = spec
            .split_once(':')
            .with_context(|| format!("bad domain spec {:?}: expected domain:host:local", spec))?;
        let domain = crate::vhost::normalize_domain(domain_s).with_context(|| {
            format!(
                "bad domain spec {:?}: {:?} is not a valid domain name",
                spec, domain_s
            )
        })?;
        // Reuse the forward grammar for the local end by parsing a
        // synthetic port forward and keeping its local half.
        let local = Forward::parse(&format!("1:{}", rest))
            .with_context(|| format!("bad domain spec {:?}", spec))?;
        Ok(DomainForward {
            kind,
            domain,
            local_host: local.local_host,
            local_port: local.local_port,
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
        let err = validate_token("hunter2", "operator token")
            .unwrap_err()
            .to_string();
        assert!(err.contains("operator token"));
        assert!(!err.contains("hunter2"));
    }

    #[test]
    fn generated_tokens_are_32_chars_and_unique() {
        let a = generate_token().unwrap();
        let b = generate_token().unwrap();
        assert_eq!(a.chars().count(), 32);
        assert!(validate_token(&a, "generated token").is_ok());
        assert!(a
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'));
        assert_ne!(a, b, "two generated tokens must differ (192-bit RNG)");
        // Deterministic encoder check.
        assert_eq!(token_from_bytes(&[0u8; 24]), "A".repeat(32));
        assert_eq!(token_from_bytes(&[255u8; 24]), "_".repeat(32));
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
        assert_eq!(
            (f.remote_port, f.local_host.as_str(), f.local_port),
            (8080, "::1", 80)
        );
        let f = Forward::parse("8080:127.0.0.1:80").unwrap();
        assert_eq!(
            (f.remote_port, f.local_host.as_str(), f.local_port),
            (8080, "127.0.0.1", 80)
        );
        let f = Forward::parse("2222:22").unwrap();
        assert_eq!(
            (f.remote_port, f.local_host.as_str(), f.local_port),
            (2222, "127.0.0.1", 22)
        );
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
        assert_eq!(
            cfg.server.as_ref().unwrap().client_ports["office"],
            vec![8080]
        );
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
    fn tunnel_breadth_config_fields_parse_and_redact() {
        let text = "[server]\nhttp_port = 8080\nhttps_port = 8443\nrate_limit_bps = 1048576\n\
                    tunnel_rate_limit_bps = 262144\ndashboard = true\n\
                    dashboard_listen = \"127.0.0.1:7500\"\n\
                    dashboard_token = \"dashboard-secret-value-0123456789\"\n\
                    [server.client_domains]\nmy-laptop = [\"example.com\"]\n\
                    [server.client_rates]\nmy-laptop = 524288\n\
                    [client]\nudp_forward = [\"5353:127.0.0.1:53\"]\n\
                    http_domain = [\"app.example.com:127.0.0.1:3000\"]\n\
                    https_domain = [\"app.example.com:8443\"]\n\
                    rate_limit_bps = 131072\n";
        let cfg: FileConfig = toml::from_str(text).unwrap();
        let server = cfg.server.as_ref().unwrap();
        assert_eq!(server.http_port, Some(8080));
        assert_eq!(server.https_port, Some(8443));
        assert_eq!(server.rate_limit_bps, Some(1048576));
        assert_eq!(server.tunnel_rate_limit_bps, Some(262144));
        assert_eq!(server.dashboard, Some(true));
        assert_eq!(server.client_domains["my-laptop"], vec!["example.com"]);
        assert_eq!(server.client_rates["my-laptop"], 524288);
        // Dashboard token never appears in Debug output.
        let debug = format!("{:?}", server);
        assert!(!debug.contains("dashboard-secret-value"));
        let client = cfg.client.as_ref().unwrap();
        assert_eq!(client.udp_forward.as_deref().unwrap().len(), 1);
        assert_eq!(client.http_domain.as_deref().unwrap().len(), 1);
        assert_eq!(client.https_domain.as_deref().unwrap().len(), 1);
        assert_eq!(client.rate_limit_bps, Some(131072));
        // Unknown breadth keys are still rejected.
        assert!(toml::from_str::<FileConfig>("[server]\nhttp_ports = 8080\n").is_err());
    }

    #[test]
    fn domain_forward_parse_forms() {
        use crate::protocol::ForwardKind;
        let d = DomainForward::parse("App.Example.COM:127.0.0.1:3000", ForwardKind::HttpDomain)
            .unwrap();
        assert_eq!(
            (d.domain.as_str(), d.local_host.as_str(), d.local_port),
            ("app.example.com", "127.0.0.1", 3000)
        );
        let d = DomainForward::parse("app.example.com:8443", ForwardKind::HttpsDomain).unwrap();
        assert_eq!((d.local_host.as_str(), d.local_port), ("127.0.0.1", 8443));
        let d =
            DomainForward::parse("app.example.com:[::1]:8443", ForwardKind::HttpsDomain).unwrap();
        assert_eq!((d.local_host.as_str(), d.local_port), ("::1", 8443));
        assert!(DomainForward::parse("app.example.com:80", ForwardKind::Tcp).is_err());
        assert!(DomainForward::parse("not a domain:80", ForwardKind::HttpDomain).is_err());
        assert!(DomainForward::parse("*.example.com:80", ForwardKind::HttpDomain).is_err());
        assert!(DomainForward::parse("app.example.com:0", ForwardKind::HttpDomain).is_err());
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
