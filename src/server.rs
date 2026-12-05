//! Server side of 元启深空.
//!
//! The server listens for control connections and, for each
//! registered forward, listens on a public port. Every connection
//! that arrives on a public port is multiplexed over the owning
//! client's control connection as a numbered stream.
//!
//! Credentials are split by role by default: the client token
//! authenticates tunnel clients, the operator token authenticates
//! operators, and the role is bound to whichever credential matched
//! — a client credential cannot become an operator by sending
//! OperatorHello. Optional per-client tokens bind a client name to
//! its own credential.
//!
//! Single-token mode is the deliberate exception: when only the
//! shared client token is configured (no operator token, no
//! per-client tokens), that one token authenticates both roles and
//! the hello decides which role the connection takes. That is the
//! easy path paired with connection codes (see [`crate::conncode`]);
//! it is announced with a loud startup warning, because anyone
//! holding the token can then operate every connected client.
//! Configuring an operator token (or per-client tokens) restores
//! strict role separation exactly as before.
//!
//! Every control connection is TLS (see [`crate::tls`]): the server
//! identity is loaded or generated before listening, plaintext peers
//! fail the handshake and count toward the auth-failure limiter, and
//! no auth frame is read until TLS is established. With
//! `--tls-client-ca` configured, mTLS is required on top: a client
//! certificate chaining to that CA must verify during the
//! handshake or the connection is rejected before auth; the
//! role-bound token is still required either way.
//!
//! Backpressure: every peer connection is written by one writer task
//! fed through a bounded [`FrameSink`]. Relay paths await queue
//! capacity for a bounded time (`sink::RELAY_WAIT`), so a full queue
//! backpressures the sender instead of killing a healthy bulk
//! transfer; only a consumer stuck past the bound loses its
//! stream/transfer. Public-socket writes go through per-stream
//! bounded queues with dedicated writer tasks.

use crate::config::{generate_token, sanitize_for_log, validate_token, FileConfig, Forward};
use crate::conncode::{validate_code_server, CodeRole, ConnectionCode};
use crate::dashboard::{
    serve_dashboard, DashboardClient, DashboardForward, DashboardOptions, DashboardSnapshot,
    SnapshotFn,
};
use crate::protocol::{
    read_frame, read_frame_limited, ClientInfo, ForwardKind, Frame, DATA_CHUNK_SIZE,
    MAX_UDP_PACKET_SIZE,
};
use crate::ratelimit::DirectionLimiters;
use crate::sink::{spawn_writer, FrameSink, SinkError, RELAY_WAIT};
use crate::stats::{format_bytes, TrafficCounters};
use crate::tls::{accept_tls, load_server_identity, ServerReadHalf, ServerTlsOptions};
use anyhow::Result;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::OwnedReadHalf;
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, Mutex, Notify, RwLock};
use tokio::task::{AbortHandle, JoinSet};
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;

/// Global concurrent control-connection cap.
pub const MAX_CONNECTIONS: usize = 1024;
/// Per-source-IP concurrent control-connection cap.
pub const MAX_CONNECTIONS_PER_IP: usize = 32;
/// Per-client registered forwards cap (TCP + UDP + domains combined).
pub const MAX_FORWARDS_PER_CLIENT: usize = 64;
/// Per-UDP-forward live session (sender address) cap.
pub const MAX_UDP_SESSIONS_PER_FORWARD: usize = 256;
/// Per-client live UDP session cap across all its UDP forwards.
pub const MAX_UDP_SESSIONS_PER_CLIENT: usize = 1024;
/// A UDP session with no datagram in either direction for this
/// long is reaped and the client is told (UdpSessionClose).
pub const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// Per-UDP-session datagram rate cap (both directions combined):
/// an anti-amplification / anti-flood bound on top of the byte
/// rate limits. Excess datagrams are dropped and counted.
pub const MAX_UDP_PPS_PER_SESSION: u32 = 1000;
/// Gateway head read cap (HTTP request head / TLS ClientHello).
const GATEWAY_HEAD_CAP: usize = 16 * 1024;
/// Gateway head read deadline.
const GATEWAY_HEAD_TIMEOUT: Duration = Duration::from_secs(10);
/// Concurrent gateway connections still in the head-read/routing
/// phase (total / per source IP). Established streams are capped
/// separately per client; without this, unauthenticated slow-loris
/// connections to the gateway ports could spawn tasks without
/// bound for the whole head deadline.
pub const MAX_GATEWAY_CONNECTIONS: usize = 2048;
pub const MAX_GATEWAY_CONNECTIONS_PER_IP: usize = 256;
/// Per-client open proxied streams cap.
pub const MAX_STREAMS_PER_CLIENT: usize = 512;
/// Per-client concurrent shell runs cap.
pub const MAX_SHELL_PER_CLIENT: usize = 8;
/// Per-client concurrent file requests/transfers cap.
pub const MAX_FILE_PER_CLIENT: usize = 8;
/// Per-client concurrent desktop sessions cap.
pub const MAX_DESKTOP_PER_CLIENT: usize = 4;
/// Per-client concurrent clipboard sync sessions cap.
pub const MAX_CLIPBOARD_PER_CLIENT: usize = 4;
/// Pending operator requests expire after this long without activity.
pub const PENDING_TTL: Duration = Duration::from_secs(120);
/// A control connection with no inbound frame for this long is closed.
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// Pre-auth / hello frames must fit in this many bytes.
const PRE_AUTH_MAX_FRAME: usize = 8 * 1024;
/// Per-stream public-socket writer queue capacity.
const STREAM_QUEUE_CAPACITY: usize = 32;
/// Auth failures from one IP inside the window trigger a ban.
const AUTH_BAN_THRESHOLD: usize = 10;
const AUTH_BAN_WINDOW: Duration = Duration::from_secs(600);
const AUTH_BAN_DURATION: Duration = Duration::from_secs(600);

/// Server configuration. Tokens are validated in [`run_server`]:
/// each must be at least 32 characters and all must differ.
#[derive(Clone)]
pub struct ServerOptions {
    pub listen: SocketAddr,
    /// Shared client token. May be `None` only when `client_tokens`
    /// is non-empty.
    pub client_token: Option<String>,
    /// Operator token. `None` rejects all operator connections.
    pub operator_token: Option<String>,
    /// Address forwarded public ports bind on.
    pub bind_host: IpAddr,
    /// Allow remote ports below 1024.
    pub allow_privileged_ports: bool,
    /// Per-client tokens, name -> token. Non-empty disables the
    /// shared client token; the hello name must match the entry.
    pub client_tokens: HashMap<String, String>,
    /// Per-client remote-port allowlist, name -> ports.
    pub client_ports: HashMap<String, Vec<u16>>,
    /// TLS identity: supplied cert/key, or generated self-signed
    /// identity in a cert directory. There is no plaintext mode.
    pub tls: ServerTlsOptions,
    /// Per-client domain allowlist, name -> domains (an entry
    /// allows itself and its subdomains). Clients without an
    /// entry are unrestricted, mirroring `client_ports`.
    pub client_domains: HashMap<String, Vec<String>>,
    /// HTTP domain gateway port (Host-header routing). `None` = off.
    pub http_port: Option<u16>,
    /// HTTPS domain gateway port (SNI passthrough, never
    /// decrypted). `None` = off.
    pub https_port: Option<u16>,
    /// Per-client bandwidth limit, bytes/second per direction,
    /// tunnel data only (control frames are never limited).
    /// 0 = unlimited (the default).
    pub rate_limit_bps: u64,
    /// Per-forward/domain bandwidth limit, bytes/second per
    /// direction. 0 = unlimited (the default).
    pub tunnel_rate_limit_bps: u64,
    /// Per-client rate-limit overrides, name -> bytes/second.
    pub client_rates: HashMap<String, u64>,
    /// Read-only status dashboard. `None` = off (the default).
    pub dashboard: Option<DashboardOptions>,
    /// Config file to watch for hot reload of the forwarding
    /// rules (allowlists, privileged ports, gateway ports, rate
    /// limits, dashboard). `None` = no reload watching.
    pub config_path: Option<PathBuf>,
    /// Public `host:port` clients/operators dial, embedded in the
    /// connection code printed at startup. `None` derives it from
    /// `listen` when that is not a wildcard address; with a
    /// wildcard listen and no public address, no usable code can
    /// be printed (a warning says so instead of printing a code
    /// pointing at 0.0.0.0).
    pub public_addr: Option<String>,
    /// Print connection code(s) at startup (they contain tokens:
    /// treat the log like a password file while this is on). The
    /// CLI enables it by default (`--no-print-code` opts out);
    /// library embedders opt in explicitly.
    pub print_connection_code: bool,
    /// Forward-only mode: reject every operator connection even
    /// in single-token mode (the pre-connection-code behaviour of
    /// leaving the operator token unset). Conflicts with setting
    /// an operator token.
    pub operator_disabled: bool,
    /// File holding the auto-generated token (see
    /// `auto_generate_token`). `None` = `yuanqi-server-token.txt`
    /// in the TLS cert directory (or the working directory).
    pub token_file: Option<PathBuf>,
    /// When no client token is configured (and no per-client
    /// tokens), load the token from `token_file`, generating and
    /// saving one (owner-only) on first start — the user never
    /// has to invent a 32-char password, and restarts keep the
    /// same token so saved connection codes keep working. The
    /// CLI enables it by default (`--no-auto-token` opts out);
    /// library embedders opt in explicitly.
    pub auto_generate_token: bool,
}

impl std::fmt::Debug for ServerOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerOptions")
            .field("listen", &self.listen)
            .field(
                "client_token",
                &self.client_token.as_ref().map(|_| "<redacted>"),
            )
            .field(
                "operator_token",
                &self.operator_token.as_ref().map(|_| "<redacted>"),
            )
            .field("bind_host", &self.bind_host)
            .field("allow_privileged_ports", &self.allow_privileged_ports)
            .field(
                "client_tokens",
                &format_args!("<{} entries>", self.client_tokens.len()),
            )
            .field("client_ports", &self.client_ports)
            .field("tls", &self.tls)
            .field("client_domains", &self.client_domains)
            .field("http_port", &self.http_port)
            .field("https_port", &self.https_port)
            .field("rate_limit_bps", &self.rate_limit_bps)
            .field("tunnel_rate_limit_bps", &self.tunnel_rate_limit_bps)
            .field("client_rates", &self.client_rates)
            .field("dashboard", &self.dashboard)
            .field("config_path", &self.config_path)
            .field("public_addr", &self.public_addr)
            .field("print_connection_code", &self.print_connection_code)
            .field("operator_disabled", &self.operator_disabled)
            .field("token_file", &self.token_file)
            .field("auto_generate_token", &self.auto_generate_token)
            .finish()
    }
}

impl Default for ServerOptions {
    fn default() -> Self {
        ServerOptions {
            listen: SocketAddr::from(([0, 0, 0, 0], 7000)),
            client_token: None,
            operator_token: None,
            bind_host: IpAddr::from([0, 0, 0, 0]),
            allow_privileged_ports: false,
            client_tokens: HashMap::new(),
            client_ports: HashMap::new(),
            tls: ServerTlsOptions::default(),
            client_domains: HashMap::new(),
            http_port: None,
            https_port: None,
            rate_limit_bps: 0,
            tunnel_rate_limit_bps: 0,
            client_rates: HashMap::new(),
            dashboard: None,
            config_path: None,
            public_addr: None,
            print_connection_code: false,
            operator_disabled: false,
            token_file: None,
            auto_generate_token: false,
        }
    }
}

/// The reloadable slice of the server configuration: everything a
/// config-file hot reload may change without restarting. Tokens,
/// listen/bind addresses and TLS material are *not* in here; a
/// reload that tries to change them is rejected whole and the old
/// configuration keeps running (never half-applied).
#[derive(Clone)]
struct LiveConfig {
    allow_privileged_ports: bool,
    client_ports: HashMap<String, Vec<u16>>,
    client_domains: HashMap<String, Vec<String>>,
    client_rates: HashMap<String, u64>,
    rate_limit_bps: u64,
    tunnel_rate_limit_bps: u64,
    http_port: Option<u16>,
    https_port: Option<u16>,
    dashboard: Option<DashboardOptions>,
}

impl LiveConfig {
    fn from_options(opts: &ServerOptions) -> LiveConfig {
        LiveConfig {
            allow_privileged_ports: opts.allow_privileged_ports,
            client_ports: opts.client_ports.clone(),
            client_domains: opts.client_domains.clone(),
            client_rates: opts.client_rates.clone(),
            rate_limit_bps: opts.rate_limit_bps,
            tunnel_rate_limit_bps: opts.tunnel_rate_limit_bps,
            http_port: opts.http_port,
            https_port: opts.https_port,
            dashboard: opts.dashboard.clone(),
        }
    }

    /// Build the candidate live config from a parsed config file.
    /// Full-file semantics: a forwarding-rule key that is absent
    /// means its default (gateway off, unlimited, no allowlist),
    /// exactly as at startup.
    fn from_file(cfg: &FileConfig) -> Result<LiveConfig> {
        let srv = cfg
            .server
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("config file has no [server] section"))?;
        let dashboard = dashboard_from_parts(
            srv.dashboard,
            srv.dashboard_listen.as_deref(),
            srv.dashboard_token.clone(),
        )?;
        Ok(LiveConfig {
            allow_privileged_ports: srv.allow_privileged_ports.unwrap_or(false),
            client_ports: srv.client_ports.clone(),
            client_domains: srv.client_domains.clone(),
            client_rates: srv.client_rates.clone(),
            rate_limit_bps: srv.rate_limit_bps.unwrap_or(0),
            tunnel_rate_limit_bps: srv.tunnel_rate_limit_bps.unwrap_or(0),
            http_port: srv.http_port,
            https_port: srv.https_port,
            dashboard,
        })
    }

    fn validate(&self) -> Result<()> {
        for (name, ports) in &self.client_ports {
            validate_client_name(name)
                .map_err(|e| anyhow::anyhow!("bad client_ports name: {}", e))?;
            if ports.contains(&0) {
                anyhow::bail!(
                    "client_ports for {:?} contains port 0",
                    sanitize_for_log(name)
                );
            }
        }
        for (name, domains) in &self.client_domains {
            validate_client_name(name)
                .map_err(|e| anyhow::anyhow!("bad client_domains name: {}", e))?;
            for domain in domains {
                if crate::vhost::normalize_domain(domain).is_none() {
                    anyhow::bail!(
                        "client_domains for {:?} contains invalid domain {:?}",
                        sanitize_for_log(name),
                        sanitize_for_log(domain)
                    );
                }
            }
        }
        for name in self.client_rates.keys() {
            validate_client_name(name)
                .map_err(|e| anyhow::anyhow!("bad client_rates name: {}", e))?;
        }
        if self.http_port == Some(0) || self.https_port == Some(0) {
            anyhow::bail!("gateway port 0 is not allowed");
        }
        if self.http_port.is_some() && self.http_port == self.https_port {
            anyhow::bail!("http_port and https_port must differ");
        }
        if let Some(dashboard) = &self.dashboard {
            dashboard.validate()?;
        }
        Ok(())
    }

    /// Effective per-client rate limit (override wins).
    fn client_rate(&self, name: &str) -> u64 {
        self.client_rates
            .get(name)
            .copied()
            .unwrap_or(self.rate_limit_bps)
    }

    /// Port allowlist check: no entry for the client means
    /// unrestricted (the long-standing client_ports rule).
    fn port_allowed(&self, name: &str, port: u16) -> bool {
        match self.client_ports.get(name) {
            Some(ports) => ports.contains(&port),
            None => true,
        }
    }

    /// Domain allowlist check, same no-entry rule.
    fn domain_allowed(&self, name: &str, domain: &str) -> bool {
        match self.client_domains.get(name) {
            Some(domains) => crate::vhost::domain_allowed(domain, domains),
            None => true,
        }
    }

    /// Any per-client-name rule configured (port/domain allowlist
    /// or rate override). Such rules are only meaningful when the
    /// name is bound to a per-client credential.
    fn has_per_name_rules(&self) -> bool {
        !self.client_ports.is_empty()
            || !self.client_domains.is_empty()
            || !self.client_rates.is_empty()
    }

    fn gateway_enabled(&self, kind: ForwardKind) -> bool {
        match kind {
            ForwardKind::HttpDomain => self.http_port.is_some(),
            ForwardKind::HttpsDomain => self.https_port.is_some(),
            _ => false,
        }
    }
}

/// Dashboard options from the three config/CLI parts. Any part
/// present enables the dashboard; the bind defaults to loopback.
/// An explicit `dashboard = false` disables it unconditionally,
/// even when a listen address or token is also present (a stale
/// token left in the file must not resurrect a dashboard the
/// operator turned off).
pub fn dashboard_from_parts(
    enabled: Option<bool>,
    listen: Option<&str>,
    token: Option<String>,
) -> Result<Option<DashboardOptions>> {
    if enabled == Some(false) {
        return Ok(None);
    }
    if enabled != Some(true) && listen.is_none() && token.is_none() {
        return Ok(None);
    }
    let listen = match listen {
        Some(text) => crate::config::parse_socket_addr(text)
            .map_err(|e| anyhow::anyhow!("bad dashboard_listen: {}", e))?,
        None => crate::dashboard::DEFAULT_DASHBOARD_ADDR
            .parse()
            .expect("default dashboard addr parses"),
    };
    let opts = DashboardOptions { listen, token };
    opts.validate()?;
    Ok(Some(opts))
}

/// Which credential a peer presented; determines its role.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Credential {
    ClientShared,
    ClientNamed(String),
    Operator,
    /// Single-token mode: the one shared token, either role; the
    /// hello decides. Only built when no operator token and no
    /// per-client tokens are configured.
    Shared,
}

struct Credentials {
    entries: Vec<([u8; 32], Credential)>,
    /// Digests of every credential token (shared, operator,
    /// per-client), for checking a dashboard token introduced by
    /// hot reload against them. The dashboard token itself is
    /// deliberately not in here.
    credential_digests: Vec<[u8; 32]>,
    /// True when per-client tokens bind names to credentials.
    named_clients: bool,
    /// True in single-token mode (see module docs).
    single_token: bool,
}

fn token_digest(token: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(token.as_bytes());
    h.finalize().into()
}

/// Constant-time equality over fixed-size digests: no early exit, no
/// length leak (digests are always 32 bytes).
fn digests_match(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

impl Credentials {
    fn build(opts: &ServerOptions) -> Result<Credentials> {
        if opts.client_token.is_none() && opts.client_tokens.is_empty() {
            anyhow::bail!(
                "no client credential configured: set a client token or per-client tokens"
            );
        }
        let mut entries: Vec<([u8; 32], Credential)> = Vec::new();
        let mut seen_digests: Vec<[u8; 32]> = Vec::new();
        let mut push = |token: &str, what: &str, cred: Option<Credential>| -> Result<()> {
            validate_token(token, what)?;
            let digest = token_digest(token);
            if seen_digests.iter().any(|d| digests_match(d, &digest)) {
                anyhow::bail!(
                    "{} duplicates another configured token; client, operator and \
                     per-client tokens must all differ",
                    what
                );
            }
            seen_digests.push(digest);
            if let Some(cred) = cred {
                entries.push((digest, cred));
            }
            Ok(())
        };
        if opts.operator_disabled && opts.operator_token.is_some() {
            anyhow::bail!(
                "operator connections are disabled (--no-operator) but an operator \
                 token is also configured; pick one"
            );
        }
        // Single-token mode: only the shared token, nothing else.
        // The same token then serves both roles (hello decides).
        let single_token = opts.client_token.is_some()
            && opts.operator_token.is_none()
            && opts.client_tokens.is_empty()
            && !opts.operator_disabled;
        if let Some(token) = &opts.client_token {
            // When per-client tokens are configured the shared token
            // no longer authenticates anyone; it is still validated
            // and must differ from the other tokens.
            let cred = if single_token {
                Some(Credential::Shared)
            } else if opts.client_tokens.is_empty() {
                Some(Credential::ClientShared)
            } else {
                None
            };
            push(token, "server client token", cred)?;
        }
        if let Some(token) = &opts.operator_token {
            push(token, "server operator token", Some(Credential::Operator))?;
        }
        let mut names: Vec<&String> = opts.client_tokens.keys().collect();
        names.sort();
        for name in names {
            validate_client_name(name)
                .map_err(|e| anyhow::anyhow!("bad per-client token name: {}", e))?;
            push(
                &opts.client_tokens[name],
                &format!("per-client token for {:?}", sanitize_for_log(name)),
                Some(Credential::ClientNamed(name.clone())),
            )?;
        }
        for (name, ports) in &opts.client_ports {
            validate_client_name(name)
                .map_err(|e| anyhow::anyhow!("bad client_ports name: {}", e))?;
            if ports.contains(&0) {
                anyhow::bail!(
                    "client_ports for {:?} contains port 0",
                    sanitize_for_log(name)
                );
            }
        }
        // Per-name rules (port/domain allowlists, rate overrides)
        // key on the hello name. Under the shared client token any
        // client can claim any name, so the rules would be
        // unenforceable decoration — refuse the combination at
        // startup instead of silently pretending they protect
        // something.
        if opts.client_tokens.is_empty()
            && (!opts.client_ports.is_empty()
                || !opts.client_domains.is_empty()
                || !opts.client_rates.is_empty())
        {
            anyhow::bail!(
                "per-client rules (client_ports / client_domains / client_rates) \
                 require per-client tokens (client_tokens): with the shared \
                 client token any client can claim any name, so name-keyed \
                 rules cannot be enforced"
            );
        }
        // The dashboard token must differ from every credential
        // token: it is a read-only status credential and must
        // never double as a client/operator credential (or the
        // reverse). Checked manually (not via `push`) so that
        // `credential_digests` below excludes it.
        if let Some(token) = opts.dashboard.as_ref().and_then(|d| d.token.as_ref()) {
            validate_token(token, "dashboard token")?;
            let digest = token_digest(token);
            if seen_digests.iter().any(|d| digests_match(d, &digest)) {
                anyhow::bail!(
                    "dashboard token duplicates another configured token; \
                     dashboard, client, operator and per-client tokens \
                     must all differ"
                );
            }
        }
        let credential_digests = seen_digests;
        Ok(Credentials {
            entries,
            credential_digests,
            named_clients: !opts.client_tokens.is_empty(),
            single_token,
        })
    }

    /// Match a presented token against every configured credential
    /// without early exit, so timing does not reveal which entry (if
    /// any) matched.
    fn match_token(&self, given: &str) -> Option<Credential> {
        let digest = token_digest(given);
        let mut matched: Option<Credential> = None;
        for (entry_digest, cred) in &self.entries {
            if digests_match(entry_digest, &digest) {
                matched = Some(cred.clone());
            }
        }
        matched
    }

    fn has_operator(&self) -> bool {
        self.entries
            .iter()
            .any(|(_, c)| matches!(c, Credential::Operator | Credential::Shared))
    }

    /// Validate a (possibly reloaded) live config against the
    /// startup credentials: per-name rules need named clients, and
    /// a dashboard token must not duplicate any credential token.
    fn check_live_config(&self, live: &LiveConfig) -> Result<()> {
        if !self.named_clients && live.has_per_name_rules() {
            anyhow::bail!(
                "per-client rules (client_ports / client_domains / client_rates) \
                 require per-client tokens (client_tokens): with the shared \
                 client token any client can claim any name, so name-keyed \
                 rules cannot be enforced; restart with per-client tokens \
                 to use them"
            );
        }
        if let Some(token) = live.dashboard.as_ref().and_then(|d| d.token.as_ref()) {
            let digest = token_digest(token);
            if self
                .credential_digests
                .iter()
                .any(|d| digests_match(d, &digest))
            {
                anyhow::bail!(
                    "dashboard token duplicates another configured token; \
                     dashboard, client, operator and per-client tokens \
                     must all differ"
                );
            }
        }
        Ok(())
    }
}

fn validate_client_name(name: &str) -> Result<()> {
    if name.is_empty() || name.chars().count() > 128 {
        anyhow::bail!("client name must be 1-128 characters");
    }
    if name.chars().any(|c| c.is_control()) {
        anyhow::bail!("client name contains control characters");
    }
    Ok(())
}

/// Cap a message that will travel in a frame, on a char boundary.
fn trunc_msg(s: &str) -> String {
    const MAX: usize = 512;
    if s.len() <= MAX {
        return s.to_string();
    }
    let mut end = MAX;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &s[..end])
}

/// Per-IP authentication failure backoff and temporary bans.
#[derive(Default)]
struct AuthLimiter {
    inner: StdMutex<HashMap<IpAddr, IpAuth>>,
}

#[derive(Default)]
struct IpAuth {
    failures: Vec<Instant>,
    consecutive: u32,
    banned_until: Option<Instant>,
}

impl AuthLimiter {
    fn is_banned(&self, ip: IpAddr) -> bool {
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        match map.get_mut(&ip) {
            Some(entry) => match entry.banned_until {
                Some(until) if until > Instant::now() => true,
                Some(_) => {
                    entry.banned_until = None;
                    entry.failures.clear();
                    entry.consecutive = 0;
                    false
                }
                None => false,
            },
            None => false,
        }
    }

    /// Record a failure; returns the delay to impose before replying.
    fn record_failure(&self, ip: IpAddr) -> Duration {
        let now = Instant::now();
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if map.len() > 10_000 {
            map.retain(|_, e| {
                e.banned_until.map(|u| u > now).unwrap_or(false)
                    || e.failures
                        .iter()
                        .any(|t| now.duration_since(*t) < AUTH_BAN_WINDOW)
            });
        }
        let entry = map.entry(ip).or_default();
        entry
            .failures
            .retain(|t| now.duration_since(*t) < AUTH_BAN_WINDOW);
        entry.failures.push(now);
        entry.consecutive = entry.consecutive.saturating_add(1);
        if entry.failures.len() >= AUTH_BAN_THRESHOLD {
            entry.banned_until = Some(now + AUTH_BAN_DURATION);
            tracing::warn!(
                "auth: {} banned for {}s after {} failures",
                ip,
                AUTH_BAN_DURATION.as_secs(),
                entry.failures.len()
            );
        }
        // Exponential backoff: 1s, 2s, 4s, ... capped at 30s.
        let shift = entry.consecutive.saturating_sub(1).min(5);
        Duration::from_secs((1u64 << shift).min(30))
    }

    fn record_success(&self, ip: IpAddr) {
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = map.get_mut(&ip) {
            // Reset the backoff ladder but keep the failure window:
            // a legitimate login from a shared NAT must not erase an
            // attacker's failure history.
            entry.consecutive = 0;
        }
    }

    fn prune(&self) {
        let now = Instant::now();
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        map.retain(|_, e| {
            e.banned_until.map(|u| u > now).unwrap_or(false)
                || e.failures
                    .iter()
                    .any(|t| now.duration_since(*t) < AUTH_BAN_WINDOW)
        });
    }
}

/// Global + per-IP concurrent connection caps.
struct ConnLimiter {
    inner: StdMutex<(usize, HashMap<IpAddr, usize>)>,
    max_total: usize,
    max_per_ip: usize,
}

impl Default for ConnLimiter {
    fn default() -> Self {
        ConnLimiter::new(MAX_CONNECTIONS, MAX_CONNECTIONS_PER_IP)
    }
}

impl ConnLimiter {
    fn new(max_total: usize, max_per_ip: usize) -> ConnLimiter {
        ConnLimiter {
            inner: StdMutex::new((0, HashMap::new())),
            max_total,
            max_per_ip,
        }
    }
}

struct ConnGuard {
    limiter: Arc<ConnLimiter>,
    ip: IpAddr,
}

impl ConnLimiter {
    fn try_acquire(self: &Arc<Self>, ip: IpAddr) -> Option<ConnGuard> {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let per_ip = inner.1.get(&ip).copied().unwrap_or(0);
        if inner.0 >= self.max_total || per_ip >= self.max_per_ip {
            return None;
        }
        inner.0 += 1;
        *inner.1.entry(ip).or_insert(0) += 1;
        Some(ConnGuard {
            limiter: self.clone(),
            ip,
        })
    }
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        let mut inner = self.limiter.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.0 = inner.0.saturating_sub(1);
        if let Some(count) = inner.1.get_mut(&self.ip) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                inner.1.remove(&self.ip);
            }
        }
    }
}

fn set_keepalive(stream: &TcpStream) {
    let _ = stream.set_nodelay(true);
    let keepalive = socket2::TcpKeepalive::new()
        .with_time(Duration::from_secs(30))
        .with_interval(Duration::from_secs(10));
    let _ = socket2::SockRef::from(stream).set_tcp_keepalive(&keepalive);
}

fn random_u32() -> u32 {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let mixed = nanos ^ ((std::process::id() as u64) << 32) ^ (nanos >> 32);
    let v = (mixed as u32).wrapping_mul(0x9e37_79b1);
    if v == 0 {
        1
    } else {
        v
    }
}

/// Kind of a pending operator request. File sub-kinds are separate so
/// a list/get/put cannot collide in the pending map.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum PendingKind {
    Shell,
    FileList,
    FileGet,
    FilePut,
    Desktop,
    /// One display-list request/response (multi-monitor).
    DesktopMonitors,
    Clipboard,
}

impl PendingKind {
    fn is_file(self) -> bool {
        matches!(
            self,
            PendingKind::FileList | PendingKind::FileGet | PendingKind::FilePut
        )
    }
    /// Wire-id namespace on the client: shell, file and desktop ids
    /// live in separate client-side maps.
    fn same_namespace(self, other: PendingKind) -> bool {
        self == other || (self.is_file() && other.is_file())
    }
}

/// Operator-side routing state shared with pending entries so a
/// client reject/stop/disconnect can clean the operator's
/// upload/desktop maps even though the operator loop is elsewhere.
#[derive(Default)]
struct OperatorState {
    /// original request_id -> (target session, wire request_id)
    uploads: StdMutex<HashMap<u32, (Arc<Session>, u32)>>,
    /// original session_id -> (target session, wire session_id)
    desktop_sessions: StdMutex<HashMap<u32, (Arc<Session>, u32)>>,
    /// original session_id -> (target session, wire session_id)
    clipboard_sessions: StdMutex<HashMap<u32, (Arc<Session>, u32)>>,
}

impl OperatorState {
    fn remove_upload(&self, original_id: u32) {
        self.uploads
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&original_id);
    }
    fn remove_desktop(&self, original_id: u32) {
        self.desktop_sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&original_id);
    }
    fn remove_clipboard(&self, original_id: u32) {
        self.clipboard_sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&original_id);
    }
}

#[derive(Clone)]
struct PendingEntry {
    operator_id: u32,
    operator_tx: FrameSink,
    operator_state: Arc<OperatorState>,
    /// The id the operator used; responses are rewritten to it.
    original_id: u32,
    last_activity: Instant,
    /// True once the client acknowledged / started answering.
    established: bool,
    /// Absolute expiry for long-running requests whose legitimate
    /// silence can exceed the idle TTL (a shell command with its
    /// own timeout): the entry lives until this instant no matter
    /// how quiet it is, and expires then even if output trickles.
    deadline: Option<Instant>,
}

/// How long a shell pending entry may live: the command's own
/// timeout (0 = 60 s default, capped at 3600 s, mirroring the
/// client clamp) plus grace for the exit frame to arrive. A
/// silent long-running command must not be killed by the generic
/// idle TTL at 120 s.
fn shell_pending_lifetime(timeout_secs: u32) -> Duration {
    let effective = if timeout_secs == 0 {
        60
    } else {
        timeout_secs.min(3600)
    };
    Duration::from_secs(effective as u64 + 30)
}

/// Whether a pending entry has expired at `now`.
fn pending_expired(kind: PendingKind, entry: &PendingEntry, now: Instant) -> bool {
    match kind {
        // Clipboard sync is a long-lived session that may sit idle
        // for hours between copies; it ends on disconnect/stop.
        PendingKind::Clipboard => false,
        // An established desktop session is likewise long-lived:
        // a static screen (or a paused capture) sends nothing for
        // far longer than the idle TTL. It ends on stop,
        // disconnect, or operator disconnect — not TTL. Only the
        // pre-ack wait is TTL-bound.
        PendingKind::Desktop if entry.established => false,
        // A shell lives by its command timeout, not by output
        // activity: silence is not death, and output past the
        // deadline does not extend it.
        PendingKind::Shell => match entry.deadline {
            Some(deadline) => now > deadline,
            None => now.duration_since(entry.last_activity) > PENDING_TTL,
        },
        _ => now.duration_since(entry.last_activity) > PENDING_TTL,
    }
}

type PendingKey = (u32, PendingKind, u32); // (operator session, kind, wire id)

enum StreamMsg {
    Data(Vec<u8>),
    CloseWrite,
    Close,
}

#[derive(Default)]
struct StreamState {
    /// Public socket EOF: we sent StreamCloseWrite to the client.
    public_eof: bool,
    /// Client sent StreamCloseWrite: public write half shut down.
    client_eof: bool,
    closed: bool,
}

/// One proxied stream: bounded queue to its public-socket writer task.
struct StreamHandle {
    queue: mpsc::Sender<StreamMsg>,
    state: StdMutex<StreamState>,
    pump: StdMutex<Option<AbortHandle>>,
    writer: StdMutex<Option<AbortHandle>>,
    /// Per-tunnel rate limiters for this stream's forward/domain.
    tunnel_limiters: DirectionLimiters,
    /// Per-client rate limiters of the owning session.
    client_limiters: DirectionLimiters,
    /// Dashboard label: "tcp:<port>", "http:<domain>", ...
    label: String,
}

impl StreamHandle {
    fn new(
        queue: mpsc::Sender<StreamMsg>,
        tunnel_limiters: DirectionLimiters,
        client_limiters: DirectionLimiters,
        label: String,
    ) -> Self {
        StreamHandle {
            queue,
            state: StdMutex::new(StreamState::default()),
            pump: StdMutex::new(None),
            writer: StdMutex::new(None),
            tunnel_limiters,
            client_limiters,
            label,
        }
    }

    fn abort_tasks(&self) {
        if let Some(h) = self.pump.lock().unwrap_or_else(|e| e.into_inner()).take() {
            h.abort();
        }
        if let Some(h) = self.writer.lock().unwrap_or_else(|e| e.into_inner()).take() {
            h.abort();
        }
    }
}

/// One registered TCP forward: its accept-loop task plus the
/// declared local target (kept for the dashboard and for
/// re-registration updates; the client dials by remote port).
struct TcpForwardEntry {
    fwd: StdMutex<Forward>,
    abort: StdMutex<Option<AbortHandle>>,
    limiters: DirectionLimiters,
}

/// One live UDP session: a public sender address mapped to a
/// session id on one UDP forward. Replies are sent from the
/// forward's public socket, so they leave from the exact
/// address/port the sender addressed.
struct UdpSessionState {
    id: u32,
    peer: SocketAddr,
    last_seen: StdMutex<Instant>,
    /// Datagram-rate window (anti-amplification cap).
    window_start: StdMutex<Instant>,
    window_packets: StdMutex<u32>,
}

impl UdpSessionState {
    fn new(id: u32, peer: SocketAddr) -> UdpSessionState {
        UdpSessionState {
            id,
            peer,
            last_seen: StdMutex::new(Instant::now()),
            window_start: StdMutex::new(Instant::now()),
            window_packets: StdMutex::new(0),
        }
    }

    fn touch(&self) {
        *self.last_seen.lock().unwrap_or_else(|e| e.into_inner()) = Instant::now();
    }

    fn idle_for(&self) -> Duration {
        self.last_seen
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .elapsed()
    }

    /// Count one datagram against the per-session pps cap.
    fn allow_packet(&self) -> bool {
        let mut start = self.window_start.lock().unwrap_or_else(|e| e.into_inner());
        let mut count = self
            .window_packets
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if start.elapsed() >= Duration::from_secs(1) {
            *start = Instant::now();
            *count = 0;
        }
        if *count >= MAX_UDP_PPS_PER_SESSION {
            return false;
        }
        *count += 1;
        true
    }
}

/// One registered UDP forward: the bound public socket, its
/// receive loop, and the session map in both directions.
struct UdpForwardEntry {
    fwd: StdMutex<Forward>,
    socket: Arc<UdpSocket>,
    abort: StdMutex<Option<AbortHandle>>,
    limiters: DirectionLimiters,
    sessions: StdMutex<HashMap<SocketAddr, Arc<UdpSessionState>>>,
    by_id: StdMutex<HashMap<u32, Arc<UdpSessionState>>>,
    /// Datagrams dropped by size/session/pps/rate caps.
    dropped: AtomicU64,
}

impl UdpForwardEntry {
    fn session_count(&self) -> usize {
        self.by_id.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    fn remove_session(&self, session_id: u32) -> Option<Arc<UdpSessionState>> {
        let removed = self
            .by_id
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&session_id);
        if let Some(session) = &removed {
            self.sessions
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&session.peer);
        }
        removed
    }
}

/// One claimed domain route. Held by the hub registry and by the
/// owning session; the session reference is weak so the registry
/// never keeps a dead session alive.
struct DomainEntry {
    local_host: StdMutex<String>,
    local_port: StdMutex<u16>,
    limiters: DirectionLimiters,
    session_id: u32,
    session: Weak<Session>,
}

/// Per-client session state, shared by the tasks serving one client.
struct Session {
    id: u32,
    name: String,
    tx: FrameSink,
    peer: SocketAddr,
    registry: Mutex<HashMap<u32, Arc<StreamHandle>>>,
    forwards: Mutex<HashMap<u16, Arc<TcpForwardEntry>>>,
    udp_forwards: Mutex<HashMap<u16, Arc<UdpForwardEntry>>>,
    domains: Mutex<HashMap<(ForwardKind, String), Arc<DomainEntry>>>,
    pending: Mutex<HashMap<PendingKey, PendingEntry>>,
    next_stream_id: AtomicU32,
    next_wire_id: AtomicU32,
    next_udp_session_id: AtomicU32,
    tasks: Mutex<JoinSet<()>>,
    closed: AtomicBool,
    shutdown_notify: Notify,
    /// Per-client bandwidth limiters (both directions). Rate 0 =
    /// unlimited; hot reload retunes in place.
    limiters: DirectionLimiters,
    /// Per-connection traffic counters (dashboard).
    stats: Arc<TrafficCounters>,
}

impl Session {
    fn new(
        id: u32,
        name: String,
        tx: FrameSink,
        peer: SocketAddr,
        client_rate_bps: u64,
        stats: Arc<TrafficCounters>,
    ) -> Self {
        Session {
            id,
            name,
            tx,
            peer,
            registry: Mutex::new(HashMap::new()),
            forwards: Mutex::new(HashMap::new()),
            udp_forwards: Mutex::new(HashMap::new()),
            domains: Mutex::new(HashMap::new()),
            pending: Mutex::new(HashMap::new()),
            next_stream_id: AtomicU32::new(random_u32()),
            next_wire_id: AtomicU32::new(random_u32()),
            next_udp_session_id: AtomicU32::new(random_u32()),
            tasks: Mutex::new(JoinSet::new()),
            closed: AtomicBool::new(false),
            shutdown_notify: Notify::new(),
            limiters: DirectionLimiters::new(client_rate_bps),
            stats,
        }
    }

    /// Combined forward count against MAX_FORWARDS_PER_CLIENT.
    async fn forward_count(&self) -> usize {
        self.forwards.lock().await.len()
            + self.udp_forwards.lock().await.len()
            + self.domains.lock().await.len()
    }

    async fn udp_session_count(&self) -> usize {
        self.udp_forwards
            .lock()
            .await
            .values()
            .map(|e| e.session_count())
            .sum()
    }

    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }

    /// Spawn a per-session task tracked for teardown.
    async fn spawn<F>(&self, fut: F) -> AbortHandle
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        let mut tasks = self.tasks.lock().await;
        while tasks.try_join_next().is_some() {}
        tasks.spawn(fut)
    }

    /// Allocate a wire id unique within its namespace on this client,
    /// skipping 0 on wrap. Caller holds the pending lock.
    fn alloc_wire_id(&self, pending: &HashMap<PendingKey, PendingEntry>, kind: PendingKind) -> u32 {
        loop {
            let candidate = self.next_wire_id.fetch_add(1, Ordering::Relaxed);
            if candidate == 0 {
                continue;
            }
            let in_use = pending
                .keys()
                .any(|(_, k, wire)| *wire == candidate && k.same_namespace(kind));
            if !in_use {
                return candidate;
            }
        }
    }

    /// Full teardown: stop listeners and streams, release domain
    /// claims, notify operators with pending requests, abort
    /// every session task. Idempotent.
    async fn shutdown(&self, hub: &Hub) {
        if self.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        self.shutdown_notify.notify_waiters();
        self.tx.close();
        {
            let mut forwards = self.forwards.lock().await;
            for (_, entry) in forwards.drain() {
                if let Some(handle) = entry.abort.lock().unwrap_or_else(|e| e.into_inner()).take() {
                    handle.abort();
                }
            }
        }
        {
            let mut udp_forwards = self.udp_forwards.lock().await;
            for (_, entry) in udp_forwards.drain() {
                if let Some(handle) = entry.abort.lock().unwrap_or_else(|e| e.into_inner()).take() {
                    handle.abort();
                }
            }
        }
        {
            // Release domain claims, but only entries still owned
            // by this session (a same-name reconnect may already
            // have re-claimed them under a new session id).
            let domains: Vec<(ForwardKind, String)> =
                self.domains.lock().await.drain().map(|(k, _)| k).collect();
            if !domains.is_empty() {
                let mut registry = hub.domains.lock().await;
                for key in domains {
                    if registry
                        .get(&key)
                        .map(|e| e.session_id == self.id)
                        .unwrap_or(false)
                    {
                        registry.remove(&key);
                    }
                }
            }
        }
        {
            let mut registry = self.registry.lock().await;
            for (_, handle) in registry.drain() {
                handle
                    .state
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .closed = true;
                let _ = handle.queue.try_send(StreamMsg::Close);
                handle.abort_tasks();
            }
        }
        // Notify operators waiting on this client; clean their
        // upload/desktop routing entries.
        let pending: Vec<(PendingKey, PendingEntry)> = {
            let mut pending = self.pending.lock().await;
            pending.drain().collect()
        };
        for ((_, kind, _), entry) in pending {
            cleanup_operator_routing(kind, &entry);
            let frame = pending_error_frame(
                kind,
                entry.original_id,
                entry.established,
                "client disconnected",
            );
            let tx = entry.operator_tx.clone();
            tokio::spawn(async move {
                let _ = timeout(Duration::from_secs(2), tx.send_control(frame)).await;
            });
        }
        // Abort every per-session task and wait briefly for them.
        let mut tasks = self.tasks.lock().await;
        tasks.abort_all();
        let _ = timeout(Duration::from_secs(2), async {
            while tasks.join_next().await.is_some() {}
        })
        .await;
        tasks.abort_all();
    }
}

fn cleanup_operator_routing(kind: PendingKind, entry: &PendingEntry) {
    match kind {
        PendingKind::FilePut => entry.operator_state.remove_upload(entry.original_id),
        PendingKind::Desktop => entry.operator_state.remove_desktop(entry.original_id),
        PendingKind::Clipboard => entry.operator_state.remove_clipboard(entry.original_id),
        _ => {}
    }
}

/// Error frame that unblocks an operator waiting on `kind`.
fn pending_error_frame(
    kind: PendingKind,
    original_id: u32,
    established: bool,
    message: &str,
) -> Frame {
    let message = trunc_msg(message);
    match kind {
        PendingKind::DesktopMonitors => Frame::DesktopMonitors {
            request_id: original_id,
            ok: false,
            message,
            monitors: Vec::new(),
        },
        PendingKind::Shell => Frame::ShellExit {
            session_id: original_id,
            code: -1,
            message,
        },
        PendingKind::FileList => Frame::FileListResult {
            request_id: original_id,
            ok: false,
            message,
            entries: Vec::new(),
        },
        PendingKind::FileGet => Frame::FileGetMeta {
            request_id: original_id,
            ok: false,
            message,
            size: 0,
            sha256: [0u8; 32],
        },
        PendingKind::FilePut => {
            if established {
                Frame::FileResult {
                    request_id: original_id,
                    ok: false,
                    message,
                }
            } else {
                Frame::FilePutAck {
                    request_id: original_id,
                    ok: false,
                    message,
                }
            }
        }
        PendingKind::Desktop => Frame::DesktopStop {
            session_id: original_id,
        },
        PendingKind::Clipboard => Frame::ClipboardSyncState {
            session_id: original_id,
            enabled: false,
            message,
        },
    }
}

/// One pending P2P signalling exchange. Created when an
/// operator asks for a direct link, destroyed when the client's
/// answer is forwarded or the TTL passes — the punch token is
/// single-use by construction.
struct P2pPending {
    operator_id: u32,
    operator_tx: FrameSink,
    request_id: u32,
    client_id: u32,
    token: [u8; 32],
    expires: Instant,
}

/// Pending P2P signalling cap per operator / per client.
const MAX_P2P_PENDING: usize = 4;

/// Registry of connected tunnel clients and claimed domains.
struct Hub {
    clients: Mutex<HashMap<u32, Arc<Session>>>,
    /// (kind, normalized domain) -> route. First authenticated
    /// claimant wins; conflicts are rejected, never stolen. An
    /// entry is released when its owning session ends.
    domains: Mutex<HashMap<(ForwardKind, String), Arc<DomainEntry>>>,
    /// Live P2P signalling exchanges by session id.
    p2p_pending: Mutex<HashMap<[u8; 16], P2pPending>>,
    next_client_id: AtomicU32,
    next_operator_id: AtomicU32,
}

impl Hub {
    fn new() -> Self {
        Hub {
            clients: Mutex::new(HashMap::new()),
            domains: Mutex::new(HashMap::new()),
            p2p_pending: Mutex::new(HashMap::new()),
            next_client_id: AtomicU32::new(1),
            next_operator_id: AtomicU32::new(1),
        }
    }

    fn alloc_client_id(&self) -> u32 {
        loop {
            let id = self.next_client_id.fetch_add(1, Ordering::Relaxed);
            if id != 0 {
                return id;
            }
        }
    }

    fn alloc_operator_id(&self) -> u32 {
        loop {
            let id = self.next_operator_id.fetch_add(1, Ordering::Relaxed);
            if id != 0 {
                return id;
            }
        }
    }

    /// Register a session; returns the previous session with the same
    /// name, if any, which the caller must shut down (duplicate-name
    /// replacement).
    async fn register(&self, session: Arc<Session>) -> Option<Arc<Session>> {
        let mut clients = self.clients.lock().await;
        let old_id = clients
            .values()
            .find(|s| s.name == session.name && s.id != session.id)
            .map(|s| s.id);
        let old = old_id.and_then(|id| clients.remove(&id));
        clients.insert(session.id, session);
        old
    }

    async fn unregister(&self, id: u32) {
        self.clients.lock().await.remove(&id);
    }

    async fn get(&self, id: u32) -> Option<Arc<Session>> {
        self.clients.lock().await.get(&id).cloned()
    }

    async fn snapshot(&self) -> Vec<ClientInfo> {
        let clients = self.clients.lock().await;
        let mut list: Vec<ClientInfo> = clients
            .values()
            .map(|s| ClientInfo {
                id: s.id,
                name: s.name.clone(),
                peer: s.peer.to_string(),
            })
            .collect();
        list.sort_by_key(|c| c.id);
        list.truncate(1024);
        list
    }

    /// Drop every pending entry owned by `operator_id`, stopping its
    /// desktop sessions on the clients.
    async fn sweep_operator(&self, operator_id: u32) {
        let clients: Vec<Arc<Session>> = self.clients.lock().await.values().cloned().collect();
        for session in clients {
            let (desktop_wire_ids, clipboard_wire_ids): (Vec<u32>, Vec<u32>) = {
                let mut pending = session.pending.lock().await;
                let mut stops = Vec::new();
                let mut clipboard_stops = Vec::new();
                pending.retain(|(op, kind, wire), _| {
                    if *op == operator_id {
                        if *kind == PendingKind::Desktop {
                            stops.push(*wire);
                        }
                        if *kind == PendingKind::Clipboard {
                            clipboard_stops.push(*wire);
                        }
                        false
                    } else {
                        true
                    }
                });
                (stops, clipboard_stops)
            };
            for wire_id in desktop_wire_ids {
                let tx = session.tx.clone();
                tokio::spawn(async move {
                    let _ = timeout(
                        Duration::from_secs(2),
                        tx.send_control(Frame::DesktopStop {
                            session_id: wire_id,
                        }),
                    )
                    .await;
                });
                tracing::info!(
                    "desktop session {} on client {} stopped (operator disconnected)",
                    wire_id,
                    session.id
                );
            }
            for wire_id in clipboard_wire_ids {
                let tx = session.tx.clone();
                tokio::spawn(async move {
                    let _ = timeout(
                        Duration::from_secs(2),
                        tx.send_control(Frame::ClipboardSyncState {
                            session_id: wire_id,
                            enabled: false,
                            message: String::new(),
                        }),
                    )
                    .await;
                });
                tracing::info!(
                    "clipboard sync session {} on client {} stopped (operator disconnected)",
                    wire_id,
                    session.id
                );
            }
        }
    }

    /// Expire pending requests idle longer than the TTL.
    async fn sweep_pending_ttl(&self) {
        let clients: Vec<Arc<Session>> = self.clients.lock().await.values().cloned().collect();
        for session in clients {
            let expired: Vec<(PendingKey, PendingEntry)> = {
                let mut pending = session.pending.lock().await;
                let now = Instant::now();
                let keys: Vec<PendingKey> = pending
                    .iter()
                    .filter(|((_, kind, _), e)| pending_expired(*kind, e, now))
                    .map(|(k, _)| *k)
                    .collect();
                keys.into_iter()
                    .filter_map(|k| pending.remove(&k).map(|e| (k, e)))
                    .collect()
            };
            for ((_, kind, wire_id), entry) in expired {
                cleanup_operator_routing(kind, &entry);
                if kind == PendingKind::Desktop {
                    let tx = session.tx.clone();
                    tokio::spawn(async move {
                        let _ = timeout(
                            Duration::from_secs(2),
                            tx.send_control(Frame::DesktopStop {
                                session_id: wire_id,
                            }),
                        )
                        .await;
                    });
                }
                let frame = pending_error_frame(
                    kind,
                    entry.original_id,
                    entry.established,
                    "request timed out",
                );
                let tx = entry.operator_tx.clone();
                tokio::spawn(async move {
                    let _ = timeout(Duration::from_secs(2), tx.send_control(frame)).await;
                });
                tracing::info!(
                    "pending {:?} request {} on client {} expired",
                    kind,
                    wire_id,
                    session.id
                );
            }
        }
    }
}

struct ServerState {
    credentials: Credentials,
    bind_host: IpAddr,
    listen: SocketAddr,
    /// Reloadable forwarding rules (see [`LiveConfig`]).
    live: RwLock<LiveConfig>,
    auth_limiter: Arc<AuthLimiter>,
    conn_limiter: Arc<ConnLimiter>,
    /// Cap on gateway connections in the head-read/routing phase.
    gateway_limiter: Arc<ConnLimiter>,
    hub: Arc<Hub>,
    /// Process-wide traffic total; each connection counts into a
    /// child of this (see `handle_connection`).
    traffic_total: Arc<TrafficCounters>,
    /// TLS acceptor for control connections.
    tls_acceptor: TlsAcceptor,
    /// mTLS required (`--tls-client-ca` configured): the acceptor
    /// verifies a client certificate during the handshake.
    mtls_required: bool,
    started: Instant,
    /// Running gateway listeners by kind: (port, accept task).
    gateways: Mutex<HashMap<ForwardKind, (u16, AbortHandle)>>,
    /// Running dashboard: (options, serve task).
    dashboard_task: Mutex<Option<(DashboardOptions, AbortHandle)>>,
    /// Non-reloadable startup values a reload must not contradict.
    baseline: ReloadBaseline,
}

/// Startup values that hot reload may not change. Token digests
/// only — the tokens themselves are not retained.
struct ReloadBaseline {
    listen: SocketAddr,
    bind_host: IpAddr,
    client_token_digest: Option<[u8; 32]>,
    operator_token_digest: Option<[u8; 32]>,
    client_token_digests: HashMap<String, [u8; 32]>,
    tls_cert: Option<PathBuf>,
    tls_key: Option<PathBuf>,
    tls_cert_dir: Option<PathBuf>,
    tls_names: Vec<String>,
    tls_client_ca: Option<PathBuf>,
    public_addr: Option<String>,
    print_connection_code: bool,
    operator_disabled: bool,
    token_file: Option<PathBuf>,
    /// Which credential/mTLS keys the config file itself held at
    /// startup. Deleting one of those keys is a removal attempt,
    /// not "unchanged": credentials cannot be removed (or mTLS
    /// turned off) by hot reload, and silently keeping the old
    /// value would leave the operator believing a compromised
    /// token / the mTLS requirement is gone when it is not.
    /// Keys that came from CLI/env instead stay absent-tolerant.
    file_keys: FileCredentialKeys,
}

#[derive(Default, Clone, Copy)]
struct FileCredentialKeys {
    token: bool,
    operator_token: bool,
    client_tokens: bool,
    tls_cert: bool,
    tls_key: bool,
    tls_client_ca: bool,
}

impl ReloadBaseline {
    fn from_options(opts: &ServerOptions) -> ReloadBaseline {
        ReloadBaseline {
            listen: opts.listen,
            bind_host: opts.bind_host,
            client_token_digest: opts.client_token.as_deref().map(token_digest),
            operator_token_digest: opts.operator_token.as_deref().map(token_digest),
            client_token_digests: opts
                .client_tokens
                .iter()
                .map(|(name, token)| (name.clone(), token_digest(token)))
                .collect(),
            tls_cert: opts.tls.cert_path.clone(),
            tls_key: opts.tls.key_path.clone(),
            tls_cert_dir: opts.tls.cert_dir.clone(),
            tls_names: opts.tls.names.clone(),
            tls_client_ca: opts.tls.client_ca.clone(),
            public_addr: opts.public_addr.clone(),
            print_connection_code: opts.print_connection_code,
            operator_disabled: opts.operator_disabled,
            token_file: opts.token_file.clone(),
            file_keys: FileCredentialKeys::default(),
        }
    }

    /// Record which credential/mTLS keys the startup config file
    /// held, so a later deletion of one is caught by `check_file`.
    fn note_file_presence(&mut self, cfg: &FileConfig) {
        if let Some(srv) = &cfg.server {
            self.file_keys = FileCredentialKeys {
                token: srv.token.is_some(),
                operator_token: srv.operator_token.is_some(),
                client_tokens: !srv.client_tokens.is_empty(),
                tls_cert: srv.tls_cert.is_some(),
                tls_key: srv.tls_key.is_some(),
                tls_client_ca: srv.tls_client_ca.is_some(),
            };
        }
    }

    /// Reject a reload whose file contradicts a non-reloadable
    /// startup value. A key the file does not specify is treated
    /// as unchanged (so CLI/env-supplied tokens keep working);
    /// a key it specifies differently rejects the whole reload.
    fn check_file(&self, cfg: &FileConfig) -> Result<()> {
        let srv = cfg
            .server
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("config file has no [server] section"))?;
        // Deleting a credential/mTLS key that the file held at
        // startup is rejected whole: the old value stays active
        // until a restart, and the operator is told so instead of
        // believing the removal took effect.
        let removed = |what: &str| -> anyhow::Error {
            anyhow::anyhow!(
                "{} was removed from the config file: credentials and mTLS \
                 cannot be removed by hot reload and the old value is still \
                 active; restart required, reload rejected",
                what
            )
        };
        if self.file_keys.token && srv.token.is_none() {
            return Err(removed("client token"));
        }
        if self.file_keys.operator_token && srv.operator_token.is_none() {
            return Err(removed("operator token"));
        }
        if self.file_keys.client_tokens && srv.client_tokens.is_empty() {
            return Err(removed("per-client tokens"));
        }
        if self.file_keys.tls_client_ca && srv.tls_client_ca.is_none() {
            return Err(removed("tls_client_ca (mTLS)"));
        }
        if self.file_keys.tls_cert && srv.tls_cert.is_none() {
            return Err(removed("tls_cert"));
        }
        if self.file_keys.tls_key && srv.tls_key.is_none() {
            return Err(removed("tls_key"));
        }
        if let Some(listen) = &srv.listen {
            let addr = crate::config::parse_socket_addr(listen)
                .map_err(|e| anyhow::anyhow!("bad listen in config: {}", e))?;
            if addr != self.listen {
                anyhow::bail!(
                    "listen changed ({} -> {}): restart required, reload rejected",
                    self.listen,
                    addr
                );
            }
        }
        if let Some(bind) = &srv.bind {
            let ip: IpAddr = bind
                .parse()
                .map_err(|_| anyhow::anyhow!("bad bind in config: {:?}", bind))?;
            if ip != self.bind_host {
                anyhow::bail!("bind changed: restart required, reload rejected");
            }
        }
        if let Some(token) = &srv.token {
            if self.client_token_digest != Some(token_digest(token)) {
                anyhow::bail!("client token changed: restart required, reload rejected");
            }
        }
        if let Some(token) = &srv.operator_token {
            if self.operator_token_digest != Some(token_digest(token)) {
                anyhow::bail!("operator token changed: restart required, reload rejected");
            }
        }
        if !srv.client_tokens.is_empty() {
            let digests: HashMap<String, [u8; 32]> = srv
                .client_tokens
                .iter()
                .map(|(name, token)| (name.clone(), token_digest(token)))
                .collect();
            if digests != self.client_token_digests {
                anyhow::bail!("per-client tokens changed: restart required, reload rejected");
            }
        }
        let tls_checks: [(&str, &Option<String>, &Option<PathBuf>); 4] = [
            ("tls_cert", &srv.tls_cert, &self.tls_cert),
            ("tls_key", &srv.tls_key, &self.tls_key),
            ("tls_cert_dir", &srv.tls_cert_dir, &self.tls_cert_dir),
            ("tls_client_ca", &srv.tls_client_ca, &self.tls_client_ca),
        ];
        for (what, file_value, baseline) in tls_checks {
            if let Some(value) = file_value {
                if baseline.as_deref() != Some(std::path::Path::new(value)) {
                    anyhow::bail!("{} changed: restart required, reload rejected", what);
                }
            }
        }
        if let Some(names) = &srv.tls_names {
            if *names != self.tls_names {
                anyhow::bail!("tls_names changed: restart required, reload rejected");
            }
        }
        // Connection-code / operator-mode settings are startup
        // decisions: a reload must not silently ignore (or apply)
        // a change to them, above all no_operator.
        if let Some(public) = &srv.public_addr {
            if self.public_addr.as_deref() != Some(public.as_str()) {
                anyhow::bail!("public_addr changed: restart required, reload rejected");
            }
        }
        if let Some(print) = srv.print_code {
            if print != self.print_connection_code {
                anyhow::bail!("print_code changed: restart required, reload rejected");
            }
        }
        if let Some(token_file) = &srv.token_file {
            if self.token_file.as_deref() != Some(std::path::Path::new(token_file)) {
                anyhow::bail!("token_file changed: restart required, reload rejected");
            }
        }
        if let Some(no_operator) = srv.no_operator {
            if no_operator != self.operator_disabled {
                anyhow::bail!("no_operator changed: restart required, reload rejected");
            }
        }
        Ok(())
    }
}

/// Print the connection code(s) for this server at startup. Codes
/// contain tokens, so this runs only when explicitly enabled (the
/// CLI default, `--no-print-code` opts out) and every line is
/// labelled as password material. Per-client tokens are never
/// dumped wholesale: each named client's code is generated on
/// demand with the `code` subcommand instead.
fn print_connection_codes(
    opts: &ServerOptions,
    fingerprint: crate::tls::Fingerprint,
    single_token: bool,
) {
    let server = match &opts.public_addr {
        Some(public) => public.trim().to_string(),
        None if !opts.listen.ip().is_unspecified() => opts.listen.to_string(),
        None => {
            tracing::warn!(
                "连接码未打印：监听地址 {} 是通配地址，猜不出客户端要拨的公网地址。\
                 加 --public-addr YOUR-SERVER:{} 后重启即可打印，或用 code 子命令生成。\
                 connection code not printed: listen address {} is a wildcard; \
                 restart with --public-addr YOUR-SERVER:{} or generate one with the code subcommand",
                opts.listen,
                opts.listen.port(),
                opts.listen,
                opts.listen.port()
            );
            return;
        }
    };
    let print_one = |role: CodeRole, token: &str, label_zh: &str, label_en: &str| {
        match ConnectionCode::new(&server, fingerprint, token, role) {
            Ok(code) => {
                tracing::info!(
                    "{}连接码 {} connection code (contains the token — treat it like a password, do not share it publicly):",
                    label_zh, label_en
                );
                tracing::info!("{}", code.encode());
            }
            Err(e) => tracing::warn!("connection code not printed: {}", e),
        }
    };
    if single_token {
        if let Some(token) = &opts.client_token {
            print_one(
                CodeRole::Any,
                token,
                "单 token（客户端和操作端通用）",
                "single-token (client and operator)",
            );
        }
    } else {
        if opts.client_tokens.is_empty() {
            if let Some(token) = &opts.client_token {
                print_one(CodeRole::Client, token, "客户端", "client");
            }
        } else {
            tracing::info!(
                "per-client tokens configured: client connection codes are not printed \
                 wholesale; generate one per client with the code subcommand"
            );
        }
        if let Some(token) = &opts.operator_token {
            print_one(CodeRole::Operator, token, "操作端", "operator");
        }
    }
    if opts.tls.client_ca.is_some() {
        tracing::warn!(
            "mTLS is required: a connection code alone is not enough — each client/operator \
             must also present its client certificate (--tls-client-cert/--tls-client-key)"
        );
    }
}

/// Resolve the client token when none was configured: load the
/// saved auto-generated token, or generate one and save it
/// owner-only (0600) so restarts — and every connection code
/// already handed out — keep working. The token itself is never
/// logged here; the startup connection code carries it.
fn resolve_auto_token(opts: &mut ServerOptions) -> Result<()> {
    if opts.client_token.is_some() || !opts.client_tokens.is_empty() {
        return Ok(());
    }
    if !opts.auto_generate_token {
        anyhow::bail!(
            "no client token configured: pass --token, set it in the config file, \
             configure per-client tokens, or allow auto-generation (the CLI default)"
        );
    }
    let path = match &opts.token_file {
        Some(path) => path.clone(),
        None => opts
            .tls
            .cert_dir
            .clone()
            .unwrap_or_else(|| PathBuf::from("."))
            .join("yuanqi-server-token.txt"),
    };
    if let Ok(text) = std::fs::read_to_string(&path) {
        let token = text.trim().to_string();
        validate_token(&token, "saved auto-generated token")
            .map_err(|e| anyhow::anyhow!("{} in {}: fix or delete the file", e, path.display()))?;
        crate::config::warn_if_config_permissive(&path);
        tracing::info!(
            "using the saved auto-generated token from {} (delete the file and restart to rotate it; old connection codes then stop working)",
            path.display()
        );
        opts.client_token = Some(token);
        return Ok(());
    }
    let token = generate_token()?;
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
            }
        }
    }
    // create_new: never overwrite an existing token file. If a
    // concurrent first start won the race, load its token instead.
    let mut open = std::fs::OpenOptions::new();
    open.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open.mode(0o600);
    }
    match open.open(&path) {
        Ok(mut file) => {
            use std::io::Write;
            writeln!(file, "{}", token)?;
            file.sync_all()?;
            tracing::warn!(
                "已自动生成 token 并保存到 {}（仅本人可读）。以后重启自动载入，不用再找密码；备份服务端时把这个文件和 TLS 身份一起备份，泄露就删掉它重启轮换（旧连接码随之失效）。\
                 generated a token and saved it to {} (owner-only); restarts load it automatically. Back it up with the TLS identity; delete it and restart to rotate (old connection codes then stop working)",
                path.display(),
                path.display()
            );
            opts.client_token = Some(token);
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let text = std::fs::read_to_string(&path)?;
            let token = text.trim().to_string();
            validate_token(&token, "saved auto-generated token")?;
            opts.client_token = Some(token);
            Ok(())
        }
        Err(e) => Err(anyhow::anyhow!(
            "cannot save the auto-generated token to {}: {}",
            path.display(),
            e
        )),
    }
}

/// Run the server until the process is stopped.
pub async fn run_server(mut opts: ServerOptions) -> Result<()> {
    resolve_auto_token(&mut opts)?;
    if let Some(public) = &opts.public_addr {
        validate_code_server(public).map_err(|e| anyhow::anyhow!("bad --public-addr: {}", e))?;
    }
    let credentials = Credentials::build(&opts)?;
    let live = LiveConfig::from_options(&opts);
    live.validate()?;
    credentials.check_live_config(&live)?;
    if opts.http_port == Some(opts.listen.port()) && opts.bind_host == opts.listen.ip() {
        anyhow::bail!("http_port collides with the control listen address");
    }
    if opts.https_port == Some(opts.listen.port()) && opts.bind_host == opts.listen.ip() {
        anyhow::bail!("https_port collides with the control listen address");
    }
    // Identity before listening: a bad cert/key or a half-present
    // generated pair fails startup, never a half-open server.
    let identity = load_server_identity(&opts.tls, opts.listen)?;
    tracing::info!(
        "TLS server identity {}: fingerprint {} (cert {}, key {})",
        if identity.generated {
            "generated"
        } else {
            "loaded"
        },
        identity.fingerprint,
        identity.cert_path.display(),
        identity.key_path.display()
    );
    tracing::info!(
        "clients verify this fingerprint on first use, or pin it with --tls-fingerprint {}",
        identity.fingerprint
    );
    if identity.client_auth_required {
        tracing::info!(
            "mTLS required: clients/operators must present a client \
             certificate issued by the client CA {}              (--tls-client-cert / --tls-client-key); the token is still required",
            identity
                .client_ca_path
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_default()
        );
    } else {
        tracing::info!(
            "mTLS off: no client certificate is requested              (configure --tls-client-ca to require one)"
        );
    }
    let listener = TcpListener::bind(opts.listen).await?;
    let mut baseline = ReloadBaseline::from_options(&opts);
    if let Some(config_path) = &opts.config_path {
        // Remember which credential/mTLS keys the file held, so
        // deleting one later is a rejected removal, not a silent
        // keep-the-old-value (see ReloadBaseline::file_keys).
        let cfg = FileConfig::load(config_path)?;
        baseline.note_file_presence(&cfg);
    }
    let state = Arc::new(ServerState {
        credentials,
        bind_host: opts.bind_host,
        listen: opts.listen,
        live: RwLock::new(live),
        auth_limiter: Arc::new(AuthLimiter::default()),
        conn_limiter: Arc::new(ConnLimiter::default()),
        gateway_limiter: Arc::new(ConnLimiter::new(
            MAX_GATEWAY_CONNECTIONS,
            MAX_GATEWAY_CONNECTIONS_PER_IP,
        )),
        hub: Arc::new(Hub::new()),
        traffic_total: TrafficCounters::new(),
        mtls_required: identity.client_auth_required,
        tls_acceptor: identity.acceptor,
        started: Instant::now(),
        gateways: Mutex::new(HashMap::new()),
        dashboard_task: Mutex::new(None),
        baseline,
    });
    // Gateways + dashboard bind before the accept loop: a bad
    // gateway/dashboard address fails startup, never a half-open
    // server that silently lacks the configured surface.
    {
        let live = state.live.read().await.clone();
        apply_gateways_and_dashboard(&state, &live).await?;
    }
    // UDP reflector on the control port's UDP twin: P2P ends
    // learn their server-observed address from it. Best effort —
    // if the UDP port is taken or firewalled, candidates fall
    // back to the observed-IP guess and punching may still work.
    match crate::p2p::bind_reuse_udp_addr(opts.listen) {
        Ok(socket) => {
            tracing::info!("p2p udp reflector listening on udp/{}", opts.listen.port());
            tokio::spawn(crate::p2p::run_reflector(socket));
        }
        Err(e) => {
            tracing::warn!(
                "p2p udp reflector unavailable on udp/{}: {}",
                opts.listen.port(),
                e
            );
        }
    }
    tracing::info!("server listening for TLS clients on {}", opts.listen);
    tracing::info!("forwarded ports will bind on {}", opts.bind_host);
    if state.credentials.single_token {
        tracing::warn!(
            "单 token 模式 SINGLE-TOKEN MODE: only one token is configured, so the same \
             token works as client AND as operator — anyone holding it can operate every \
             connected client (shell/files/desktop where the client enabled them). \
             这是图省事的模式：拿到这条 token 的人就能操作所有在线客户端。\
             For strict separation set --operator-token to a different token."
        );
    } else if state.credentials.has_operator() {
        tracing::info!("operator connections enabled (operator token configured)");
    } else if opts.operator_disabled {
        tracing::info!(
            "operator connections disabled (--no-operator): forward-only mode, \
             every operator connection will be rejected"
        );
    } else {
        tracing::warn!(
            "per-client tokens configured but no operator token: operator connections \
             will be rejected (set --operator-token to enable operators)"
        );
    }
    if opts.print_connection_code {
        print_connection_codes(&opts, identity.fingerprint, state.credentials.single_token);
    }

    // Config hot-reload watcher (forwarding rules only).
    if let Some(config_path) = &opts.config_path {
        tracing::info!(
            "watching {} for forwarding-rule changes (hot reload, 1s poll)",
            config_path.display()
        );
        let state = state.clone();
        let config_path = config_path.clone();
        tokio::spawn(async move {
            watch_config(state, config_path).await;
        });
    }

    // Pending-request TTL sweep + auth limiter pruning.
    {
        let state = state.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(30));
            loop {
                tick.tick().await;
                state.hub.sweep_pending_ttl().await;
                state
                    .hub
                    .p2p_pending
                    .lock()
                    .await
                    .retain(|_, p| p.expires > Instant::now());
                state.auth_limiter.prune();
            }
        });
    }

    let mut accept_backoff = Duration::from_millis(100);
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(v) => {
                accept_backoff = Duration::from_millis(100);
                v
            }
            Err(e) => {
                // Transient accept errors (e.g. EMFILE under a
                // connection flood) must not kill the server.
                tracing::warn!("accept error: {}; retrying in {:?}", e, accept_backoff);
                tokio::time::sleep(accept_backoff).await;
                accept_backoff = (accept_backoff * 2).min(Duration::from_secs(5));
                continue;
            }
        };
        let guard = match state.conn_limiter.try_acquire(peer.ip()) {
            Some(g) => g,
            None => {
                tracing::warn!("connection from {} refused: connection cap reached", peer);
                drop(stream);
                continue;
            }
        };
        set_keepalive(&stream);
        let state = state.clone();
        tokio::spawn(async move {
            let _guard = guard;
            handle_connection(stream, peer, state).await;
        });
    }
}

/// Await the writer task with a timeout, then abort it. The sink
/// must already be closed so queued frames flush first.
async fn finish_writer(sink: &FrameSink, writer_task: &mut tokio::task::JoinHandle<()>) {
    sink.close();
    if timeout(Duration::from_secs(5), &mut *writer_task)
        .await
        .is_err()
    {
        writer_task.abort();
        let _ = writer_task.await;
    }
}

/// Serve one control connection: authenticate (role bound to the
/// credential), check the hello matches the role, then dispatch.
async fn handle_connection(stream: TcpStream, peer: SocketAddr, state: Arc<ServerState>) {
    if state.auth_limiter.is_banned(peer.ip()) {
        tracing::warn!("connection from {} refused: temporarily banned", peer);
        return;
    }
    // Per-connection traffic counters feeding the server total;
    // counting is at the socket, below TLS, so handshake bytes are
    // included. Logged when the connection ends.
    let stats = TrafficCounters::child_of(state.traffic_total.clone());
    // TLS first: a plaintext or otherwise failing handshake never
    // reaches auth, and counts toward the auth-failure limiter so
    // handshake flooding trips the same ban as token guessing. The
    // connection cap guard was already acquired before this point.
    let accepted = match accept_tls(
        &state.tls_acceptor,
        stream,
        peer,
        Some(stats.clone()),
        state.mtls_required,
    )
    .await
    {
        Ok(accepted) => accepted,
        Err(e) => {
            state.auth_limiter.record_failure(peer.ip());
            tracing::info!("peer {} TLS handshake rejected: {}", peer, e);
            return;
        }
    };
    tracing::debug!(
        "peer {} TLS established (ALPN {:?}, {})",
        peer,
        accepted.alpn,
        accepted.protocol_version.as_deref().unwrap_or("TLS")
    );
    if let Some(fp) = accepted.client_cert_fingerprint {
        tracing::info!("peer {} presented client certificate {}", peer, fp);
    }
    let (mut reader, writer) = tokio::io::split(accepted.stream);
    let (sink, mut writer_task) = spawn_writer(writer);

    // First frame must be an AuthRequest, within 10 seconds, small.
    let given = match timeout(
        Duration::from_secs(10),
        read_frame_limited(&mut reader, PRE_AUTH_MAX_FRAME),
    )
    .await
    {
        Ok(Ok(Some(Frame::AuthRequest { token }))) => Some(token),
        Ok(Ok(Some(_frame))) => None,
        Ok(Ok(None)) => {
            finish_writer(&sink, &mut writer_task).await;
            return;
        }
        Ok(Err(e)) => {
            tracing::info!("peer {} auth read failed: {}", peer, e);
            None
        }
        Err(_) => {
            tracing::info!("peer {} auth timed out", peer);
            None
        }
    };

    let credential = given
        .as_deref()
        .and_then(|token| state.credentials.match_token(token));
    let credential = match credential {
        Some(c) => {
            state.auth_limiter.record_success(peer.ip());
            c
        }
        None => {
            let delay = state.auth_limiter.record_failure(peer.ip());
            tracing::info!("peer {} rejected: authentication failed", peer);
            tokio::time::sleep(delay).await;
            // Generic message: never reveal which token kind exists.
            let _ = sink
                .send_control(Frame::AuthResponse {
                    ok: false,
                    message: "authentication failed".to_string(),
                })
                .await;
            finish_writer(&sink, &mut writer_task).await;
            return;
        }
    };

    if sink
        .send_control(Frame::AuthResponse {
            ok: true,
            message: "welcome".to_string(),
        })
        .await
        .is_err()
    {
        finish_writer(&sink, &mut writer_task).await;
        return;
    }

    // The hello must match the credential's role.
    let hello = match timeout(
        Duration::from_secs(10),
        read_frame_limited(&mut reader, PRE_AUTH_MAX_FRAME),
    )
    .await
    {
        Ok(Ok(Some(f))) => f,
        _ => {
            tracing::info!("peer {} sent no hello frame; closing", peer);
            finish_writer(&sink, &mut writer_task).await;
            return;
        }
    };

    match (credential, hello) {
        (Credential::ClientShared | Credential::Shared, Frame::ClientHello { name }) => {
            if let Err(e) = validate_client_name(&name) {
                tracing::info!("client {} rejected: {}", peer, e);
                finish_writer(&sink, &mut writer_task).await;
                return;
            }
            run_client_session(reader, sink, writer_task, peer, state, name, stats).await;
        }
        (Credential::ClientNamed(expected), Frame::ClientHello { name }) => {
            if name != expected {
                tracing::info!(
                    "client {} rejected: name {:?} does not match its credential",
                    peer,
                    sanitize_for_log(&name)
                );
                finish_writer(&sink, &mut writer_task).await;
                return;
            }
            run_client_session(reader, sink, writer_task, peer, state, name, stats).await;
        }
        (Credential::Operator | Credential::Shared, Frame::OperatorHello) => {
            let operator_id = state.hub.alloc_operator_id();
            tracing::info!("operator {} connected from {}", operator_id, peer);
            let ping_task = spawn_ping(sink.clone());
            run_operator_loop(&mut reader, sink.clone(), state.clone(), operator_id, peer).await;
            ping_task.abort();
            state.hub.sweep_operator(operator_id).await;
            tracing::info!("operator {} disconnected", peer);
            finish_writer(&sink, &mut writer_task).await;
        }
        (credential, hello) => {
            tracing::warn!(
                "peer {} rejected: hello {:?} does not match credential role {:?}",
                peer,
                hello,
                match credential {
                    Credential::Operator => "operator",
                    Credential::Shared => "shared (single-token)",
                    _ => "client",
                }
            );
            finish_writer(&sink, &mut writer_task).await;
        }
    }
}

fn spawn_ping(sink: FrameSink) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(20)).await;
            if timeout(Duration::from_secs(5), sink.send_control(Frame::Ping))
                .await
                .map(|r| r.is_err())
                .unwrap_or(true)
            {
                break;
            }
        }
    })
}

async fn run_client_session(
    mut reader: ServerReadHalf,
    sink: FrameSink,
    mut writer_task: tokio::task::JoinHandle<()>,
    peer: SocketAddr,
    state: Arc<ServerState>,
    name: String,
    stats: Arc<TrafficCounters>,
) {
    let id = state.hub.alloc_client_id();
    let client_rate = state.live.read().await.client_rate(&name);
    let session = Arc::new(Session::new(
        id,
        name,
        sink.clone(),
        peer,
        client_rate,
        stats.clone(),
    ));
    tracing::info!(
        "client {} registered as id {} ({})",
        peer,
        id,
        sanitize_for_log(&session.name)
    );
    if let Some(old) = state.hub.register(session.clone()).await {
        tracing::warn!(
            "client name {:?} reconnected from {}; replacing previous session {} from {}",
            sanitize_for_log(&session.name),
            peer,
            old.id,
            old.peer
        );
        old.shutdown(&state.hub).await;
    }
    let ping_task = spawn_ping(sink.clone());
    run_tunnel_loop(&mut reader, session.clone(), state.clone()).await;
    ping_task.abort();
    state.hub.unregister(id).await;
    session.shutdown(&state.hub).await;
    finish_writer(&sink, &mut writer_task).await;
    let snap = stats.snapshot();
    let total = state.traffic_total.snapshot();
    tracing::info!(
        "client {} session ended (traffic up {} down {}; server total up {} down {})",
        peer,
        format_bytes(snap.up_bytes),
        format_bytes(snap.down_bytes),
        format_bytes(total.up_bytes),
        format_bytes(total.down_bytes)
    );
}

/// Rewrite a response frame's id from wire id to the operator's id.
fn rewrite_id(frame: &mut Frame, original_id: u32) {
    match frame {
        Frame::ShellOutput { session_id, .. }
        | Frame::ShellExit { session_id, .. }
        | Frame::DesktopStartAck { session_id, .. }
        | Frame::DesktopFrame { session_id, .. }
        | Frame::DesktopStop { session_id }
        | Frame::DesktopSelectMonitorAck { session_id, .. }
        | Frame::DesktopCursor { session_id, .. }
        | Frame::ClipboardSyncState { session_id, .. }
        | Frame::ClipboardSet { session_id, .. } => *session_id = original_id,
        Frame::FileListResult { request_id, .. }
        | Frame::FileGetMeta { request_id, .. }
        | Frame::FileData { request_id, .. }
        | Frame::FileDataEnd { request_id }
        | Frame::FilePutAck { request_id, .. }
        | Frame::DesktopMonitors { request_id, .. }
        | Frame::FileResult { request_id, .. } => *request_id = original_id,
        _ => {}
    }
}

/// Relay one client response to the operator that asked for it.
///
/// `kinds` are the pending kinds this response can belong to;
/// `remove` drops the pending entry (terminal reply). Data frames
/// await operator-channel capacity for a bounded `RELAY_WAIT`
/// (backpressure towards the client); only an operator stuck past
/// the bound has the transfer closed and is notified.
async fn relay_to_operator(
    session: &Arc<Session>,
    kinds: &[PendingKind],
    wire_id: u32,
    mut frame: Frame,
    remove: bool,
) {
    let found = {
        let mut pending = session.pending.lock().await;
        let key = pending
            .keys()
            .find(|(_, k, wire)| *wire == wire_id && kinds.contains(k))
            .copied();
        match key {
            Some(key) => {
                if remove {
                    pending.remove(&key).map(|e| (key, e))
                } else if let Some(entry) = pending.get_mut(&key) {
                    entry.last_activity = Instant::now();
                    entry.established = true;
                    Some((key, entry.clone()))
                } else {
                    None
                }
            }
            None => None,
        }
    };
    let (key, entry) = match found {
        Some(v) => v,
        None => {
            tracing::debug!(
                "client {} response for unknown pending id {} dropped: {:?}",
                session.id,
                wire_id,
                frame
            );
            return;
        }
    };
    let kind = key.1;
    rewrite_id(&mut frame, entry.original_id);

    // Terminal replies clean the operator's routing maps.
    let terminal_cleanup = matches!(
        &frame,
        Frame::FilePutAck { ok: false, .. }
            | Frame::FileResult { .. }
            | Frame::DesktopStartAck { ok: false, .. }
            | Frame::DesktopStop { .. }
            | Frame::ClipboardSyncState { enabled: false, .. }
    );
    if terminal_cleanup {
        cleanup_operator_routing(kind, &entry);
    }

    match &frame {
        Frame::DesktopFrame { .. } => {
            // Latest-frame mailbox towards the operator. An
            // overwritten diff frame may be the base of the next
            // delta, so ask the client for a keyframe (droppable;
            // the client throttles and the operator also asks).
            if entry.operator_tx.send_desktop(frame) {
                let _ = session.tx.try_send_control(Frame::DesktopKeyframeRequest {
                    session_id: wire_id,
                    last_good_seq: 0,
                });
            }
        }
        Frame::DesktopCursor { .. } => {
            // Pointer position: priority lane, droppable (the
            // next move supersedes it).
            let _ = entry.operator_tx.try_send_control(frame.clone());
        }
        Frame::ShellOutput { .. }
        | Frame::FileData { .. }
        | Frame::ShellExit { .. }
        | Frame::FileDataEnd { .. } => {
            // Ordered behind earlier data: same channel. Bounded
            // wait for capacity; on Full (operator stuck past
            // RELAY_WAIT) close the transfer and notify via the
            // control channel.
            match entry.operator_tx.send_data_timeout(frame, RELAY_WAIT).await {
                Ok(()) => {}
                Err(SinkError::Full) => {
                    tracing::warn!(
                        "operator {} too slow; closing {:?} transfer {} from client {}",
                        entry.operator_id,
                        kind,
                        entry.original_id,
                        session.id
                    );
                    session.pending.lock().await.remove(&key);
                    cleanup_operator_routing(kind, &entry);
                    let notice = match kind {
                        PendingKind::Shell => Frame::ShellExit {
                            session_id: entry.original_id,
                            code: -1,
                            message: "transfer closed: operator too slow".to_string(),
                        },
                        PendingKind::FileGet => Frame::FileDataEnd {
                            request_id: entry.original_id,
                        },
                        _ => pending_error_frame(
                            kind,
                            entry.original_id,
                            entry.established,
                            "transfer closed: operator too slow",
                        ),
                    };
                    let tx = entry.operator_tx.clone();
                    tokio::spawn(async move {
                        let _ = timeout(Duration::from_secs(2), tx.send_control(notice)).await;
                    });
                }
                Err(SinkError::Closed) => {
                    session.pending.lock().await.remove(&key);
                    cleanup_operator_routing(kind, &entry);
                }
            }
        }
        _ => {
            if timeout(
                Duration::from_secs(5),
                entry.operator_tx.send_control(frame),
            )
            .await
            .map(|r| r.is_err())
            .unwrap_or(true)
            {
                tracing::warn!(
                    "operator {} unreachable; dropping {:?} reply {}",
                    entry.operator_id,
                    kind,
                    entry.original_id
                );
                if !remove {
                    session.pending.lock().await.remove(&key);
                    cleanup_operator_routing(kind, &entry);
                }
            }
        }
    }
}

/// Close one proxied stream fully and optionally tell the client.
async fn close_stream(session: &Arc<Session>, stream_id: u32, notify_client: bool) {
    let handle = session.registry.lock().await.remove(&stream_id);
    if let Some(handle) = handle {
        handle
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .closed = true;
        // Let the writer drain queued data before closing: aborting
        // it here would discard a half-close reply still in queue.
        // Only abort the writer when the queue is full (slow public
        // consumer) and Close cannot be queued.
        if handle.queue.try_send(StreamMsg::Close).is_err() {
            if let Some(h) = handle
                .writer
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take()
            {
                h.abort();
            }
        }
        if let Some(h) = handle.pump.lock().unwrap_or_else(|e| e.into_inner()).take() {
            h.abort();
        }
    }
    if notify_client {
        let tx = session.tx.clone();
        session
            .spawn(async move {
                let _ = timeout(
                    Duration::from_secs(30),
                    tx.send_data(Frame::StreamClose { stream_id }),
                )
                .await;
            })
            .await;
    }
}

/// Serve one tunnel client: forwards, streams, and relaying
/// operator-request responses back to their operator.
async fn run_tunnel_loop(
    reader: &mut ServerReadHalf,
    session: Arc<Session>,
    state: Arc<ServerState>,
) {
    let peer = session.peer;
    loop {
        let shutdown = session.shutdown_notify.notified();
        tokio::pin!(shutdown);
        shutdown.as_mut().enable();
        if session.is_closed() {
            break;
        }
        let frame = tokio::select! {
            biased;
            _ = &mut shutdown => break,
            r = timeout(IDLE_TIMEOUT, read_frame(reader)) => match r {
                Ok(Ok(Some(f))) => f,
                Ok(Ok(None)) => {
                    tracing::info!("client {} closed control connection", peer);
                    break;
                }
                Ok(Err(e)) => {
                    tracing::info!("client {} control read error: {}", peer, e);
                    break;
                }
                Err(_) => {
                    tracing::info!("client {} idle for {:?}; closing", peer, IDLE_TIMEOUT);
                    break;
                }
            },
        };
        match frame {
            Frame::RegisterForward {
                remote_port,
                local_host,
                local_port,
            } => {
                let fwd = Forward {
                    remote_port,
                    local_host,
                    local_port,
                };
                let result = start_forward_listener(&session, &state, fwd).await;
                let ack = match result {
                    Ok(()) => Frame::ForwardAck {
                        remote_port,
                        ok: true,
                        message: "listening".to_string(),
                    },
                    Err(e) => {
                        tracing::info!("client {} forward {} failed: {}", peer, remote_port, e);
                        Frame::ForwardAck {
                            remote_port,
                            ok: false,
                            message: trunc_msg(&e.to_string()),
                        }
                    }
                };
                if timeout(Duration::from_secs(5), session.tx.send_control(ack))
                    .await
                    .map(|r| r.is_err())
                    .unwrap_or(true)
                {
                    break;
                }
            }
            Frame::RegisterUdpForward {
                remote_port,
                local_host,
                local_port,
            } => {
                let fwd = Forward {
                    remote_port,
                    local_host,
                    local_port,
                };
                let result = start_udp_forward(&session, &state, fwd).await;
                let ack = match result {
                    Ok(()) => Frame::UdpForwardAck {
                        remote_port,
                        ok: true,
                        message: "listening".to_string(),
                    },
                    Err(e) => {
                        tracing::info!("client {} udp forward {} failed: {}", peer, remote_port, e);
                        Frame::UdpForwardAck {
                            remote_port,
                            ok: false,
                            message: trunc_msg(&e.to_string()),
                        }
                    }
                };
                if timeout(Duration::from_secs(5), session.tx.send_control(ack))
                    .await
                    .map(|r| r.is_err())
                    .unwrap_or(true)
                {
                    break;
                }
            }
            Frame::RegisterDomain {
                kind,
                domain,
                local_host,
                local_port,
            } => {
                let result =
                    register_domain(&session, &state, kind, &domain, local_host, local_port).await;
                let ack = match result {
                    Ok(normalized) => Frame::DomainAck {
                        kind,
                        domain: normalized,
                        ok: true,
                        message: "registered".to_string(),
                    },
                    Err(e) => {
                        tracing::info!(
                            "client {} domain {} ({}) failed: {}",
                            peer,
                            sanitize_for_log(&domain),
                            kind.as_str(),
                            e
                        );
                        Frame::DomainAck {
                            kind,
                            domain: domain.clone(),
                            ok: false,
                            message: trunc_msg(&e.to_string()),
                        }
                    }
                };
                if timeout(Duration::from_secs(5), session.tx.send_control(ack))
                    .await
                    .map(|r| r.is_err())
                    .unwrap_or(true)
                {
                    break;
                }
            }
            Frame::UnregisterForward {
                kind,
                remote_port,
                domain,
            } => {
                let (ok, message) =
                    unregister_forward(&session, &state, kind, remote_port, &domain).await;
                let ack = Frame::UnregisterAck {
                    kind,
                    remote_port,
                    domain,
                    ok,
                    message,
                };
                if timeout(Duration::from_secs(5), session.tx.send_control(ack))
                    .await
                    .map(|r| r.is_err())
                    .unwrap_or(true)
                {
                    break;
                }
            }
            Frame::UdpPacket {
                session_id,
                remote_port,
                data,
            } => {
                relay_udp_reply(&session, session_id, remote_port, data).await;
            }
            Frame::UdpSessionClose { session_id } => {
                let entries: Vec<Arc<UdpForwardEntry>> = session
                    .udp_forwards
                    .lock()
                    .await
                    .values()
                    .cloned()
                    .collect();
                for entry in entries {
                    entry.remove_session(session_id);
                }
            }
            Frame::StreamData { stream_id, data } => {
                let handle = session.registry.lock().await.get(&stream_id).cloned();
                if let Some(handle) = handle {
                    // Bounded wait: a full queue backpressures the
                    // client (this dispatch loop pauses reading its
                    // control channel) instead of killing a healthy
                    // bulk stream; only a public consumer stuck past
                    // RELAY_WAIT loses the stream. When the stream
                    // is rate limited the writer paces per queue
                    // message, so split into 8 KiB messages: a queue
                    // slot then frees every 8 KiB/rate seconds and
                    // even a very low rate cannot look like a stuck
                    // consumer.
                    let limited = handle.tunnel_limiters.from_client.is_limited()
                        || handle.client_limiters.from_client.is_limited();
                    let chunk_size = if limited { 8192 } else { usize::MAX };
                    let mut failed = false;
                    for chunk in data.chunks(chunk_size) {
                        if timeout(
                            RELAY_WAIT,
                            handle.queue.send(StreamMsg::Data(chunk.to_vec())),
                        )
                        .await
                        .map(|r| r.is_err())
                        .unwrap_or(true)
                        {
                            failed = true;
                            break;
                        }
                    }
                    if failed {
                        tracing::warn!(
                            "client {} stream {} public side too slow; closing stream",
                            peer,
                            stream_id
                        );
                        close_stream(&session, stream_id, true).await;
                    }
                }
            }
            Frame::StreamCloseWrite { stream_id } => {
                let handle = session.registry.lock().await.get(&stream_id).cloned();
                if let Some(handle) = handle {
                    let both_eof = {
                        let mut st = handle.state.lock().unwrap_or_else(|e| e.into_inner());
                        st.client_eof = true;
                        st.public_eof
                    };
                    if timeout(RELAY_WAIT, handle.queue.send(StreamMsg::CloseWrite))
                        .await
                        .map(|r| r.is_err())
                        .unwrap_or(true)
                    {
                        close_stream(&session, stream_id, true).await;
                    } else if both_eof {
                        // Both directions half-closed: retire the
                        // stream; the writer drains CloseWrite+Close.
                        session.registry.lock().await.remove(&stream_id);
                        let _ = handle.queue.try_send(StreamMsg::Close);
                        if let Some(h) =
                            handle.pump.lock().unwrap_or_else(|e| e.into_inner()).take()
                        {
                            h.abort();
                        }
                    }
                }
            }
            Frame::StreamClose { stream_id } => {
                close_stream(&session, stream_id, false).await;
            }
            // --- operator-request responses ---
            Frame::ShellOutput {
                session_id,
                stream,
                data,
            } => {
                relay_to_operator(
                    &session,
                    &[PendingKind::Shell],
                    session_id,
                    Frame::ShellOutput {
                        session_id,
                        stream,
                        data,
                    },
                    false,
                )
                .await;
            }
            Frame::ShellExit {
                session_id,
                code,
                message,
            } => {
                relay_to_operator(
                    &session,
                    &[PendingKind::Shell],
                    session_id,
                    Frame::ShellExit {
                        session_id,
                        code,
                        message: trunc_msg(&message),
                    },
                    true,
                )
                .await;
            }
            Frame::FileListResult {
                request_id,
                ok,
                message,
                entries,
            } => {
                relay_to_operator(
                    &session,
                    &[PendingKind::FileList],
                    request_id,
                    Frame::FileListResult {
                        request_id,
                        ok,
                        message: trunc_msg(&message),
                        entries,
                    },
                    true,
                )
                .await;
            }
            Frame::FileGetMeta {
                request_id,
                ok,
                message,
                size,
                sha256,
            } => {
                relay_to_operator(
                    &session,
                    &[PendingKind::FileGet],
                    request_id,
                    Frame::FileGetMeta {
                        request_id,
                        ok,
                        message: trunc_msg(&message),
                        size,
                        sha256,
                    },
                    !ok,
                )
                .await;
            }
            Frame::FileData { request_id, data } => {
                relay_to_operator(
                    &session,
                    &[PendingKind::FileGet],
                    request_id,
                    Frame::FileData { request_id, data },
                    false,
                )
                .await;
            }
            Frame::FileDataEnd { request_id } => {
                relay_to_operator(
                    &session,
                    &[PendingKind::FileGet],
                    request_id,
                    Frame::FileDataEnd { request_id },
                    true,
                )
                .await;
            }
            Frame::FilePutAck {
                request_id,
                ok,
                message,
            } => {
                relay_to_operator(
                    &session,
                    &[PendingKind::FilePut],
                    request_id,
                    Frame::FilePutAck {
                        request_id,
                        ok,
                        message: trunc_msg(&message),
                    },
                    !ok,
                )
                .await;
            }
            Frame::FileResult {
                request_id,
                ok,
                message,
            } => {
                relay_to_operator(
                    &session,
                    &[PendingKind::FilePut],
                    request_id,
                    Frame::FileResult {
                        request_id,
                        ok,
                        message: trunc_msg(&message),
                    },
                    true,
                )
                .await;
            }
            Frame::DesktopStartAck {
                session_id,
                ok,
                message,
                width,
                height,
            } => {
                relay_to_operator(
                    &session,
                    &[PendingKind::Desktop],
                    session_id,
                    Frame::DesktopStartAck {
                        session_id,
                        ok,
                        message: trunc_msg(&message),
                        width,
                        height,
                    },
                    !ok,
                )
                .await;
            }
            Frame::DesktopFrame {
                session_id,
                seq,
                width,
                height,
                format,
                data,
            } => {
                relay_to_operator(
                    &session,
                    &[PendingKind::Desktop],
                    session_id,
                    Frame::DesktopFrame {
                        session_id,
                        seq,
                        width,
                        height,
                        format,
                        data,
                    },
                    false,
                )
                .await;
            }
            Frame::DesktopStop { session_id } => {
                relay_to_operator(
                    &session,
                    &[PendingKind::Desktop],
                    session_id,
                    Frame::DesktopStop { session_id },
                    true,
                )
                .await;
            }
            Frame::DesktopCursor {
                session_id,
                x,
                y,
                visible,
            } => {
                relay_to_operator(
                    &session,
                    &[PendingKind::Desktop],
                    session_id,
                    Frame::DesktopCursor {
                        session_id,
                        x,
                        y,
                        visible,
                    },
                    false,
                )
                .await;
            }
            Frame::DesktopMonitors {
                request_id,
                ok,
                message,
                monitors,
            } => {
                relay_to_operator(
                    &session,
                    &[PendingKind::DesktopMonitors],
                    request_id,
                    Frame::DesktopMonitors {
                        request_id,
                        ok,
                        message: trunc_msg(&message),
                        monitors,
                    },
                    true,
                )
                .await;
            }
            Frame::DesktopSelectMonitorAck {
                session_id,
                ok,
                message,
                monitor,
                width,
                height,
            } => {
                // Not terminal even when ok=false (a refused or
                // fallen-back selection keeps the session running
                // on the previous canvas).
                relay_to_operator(
                    &session,
                    &[PendingKind::Desktop],
                    session_id,
                    Frame::DesktopSelectMonitorAck {
                        session_id,
                        ok,
                        message: trunc_msg(&message),
                        monitor,
                        width,
                        height,
                    },
                    false,
                )
                .await;
            }
            Frame::ClipboardSyncState {
                session_id,
                enabled,
                message,
            } => {
                // enabled=false is terminal (refused / failed);
                // enabled=true is the ack or a drop notice.
                relay_to_operator(
                    &session,
                    &[PendingKind::Clipboard],
                    session_id,
                    Frame::ClipboardSyncState {
                        session_id,
                        enabled,
                        message: trunc_msg(&message),
                    },
                    !enabled,
                )
                .await;
            }
            Frame::ClipboardSet { session_id, data } => {
                relay_to_operator(
                    &session,
                    &[PendingKind::Clipboard],
                    session_id,
                    Frame::ClipboardSet { session_id, data },
                    false,
                )
                .await;
            }
            Frame::P2pAnswer {
                session_id,
                ok,
                public_key,
                candidates,
                message,
                ..
            } => {
                // Forward the answer to the waiting operator and
                // forget the session: the token is single-use,
                // a replayed answer finds nothing here.
                let pending = state.hub.p2p_pending.lock().await.remove(&session_id);
                match pending {
                    Some(p) if p.client_id == session.id && p.expires > Instant::now() => {
                        let parsed = crate::p2p::parse_candidates(&candidates);
                        let (ok, token, answer_candidates, message) = if ok && !parsed.is_empty() {
                            (
                                true,
                                p.token,
                                crate::p2p::format_candidates(&crate::p2p::with_observed(
                                    &parsed,
                                    peer.ip(),
                                )),
                                message,
                            )
                        } else if ok {
                            (
                                false,
                                [0u8; 32],
                                Vec::new(),
                                "client sent no usable p2p candidates".to_string(),
                            )
                        } else {
                            (false, [0u8; 32], Vec::new(), message)
                        };
                        tracing::info!(
                            "client {} p2p answer ok={} for operator {}",
                            session.id,
                            ok,
                            p.operator_id
                        );
                        send_operator(
                            &p.operator_tx,
                            Frame::P2pAnswer {
                                session_id,
                                request_id: p.request_id,
                                ok,
                                token,
                                public_key: if ok { public_key } else { [0u8; 32] },
                                candidates: answer_candidates,
                                message: trunc_msg(&message),
                            },
                        )
                        .await;
                    }
                    Some(_) => {
                        tracing::warn!(
                            "client {} sent p2p answer for a session that is not theirs or expired; dropped",
                            session.id
                        );
                    }
                    None => {
                        tracing::info!(
                            "client {} sent p2p answer for unknown session; dropped (replay?)",
                            session.id
                        );
                    }
                }
            }
            Frame::Ping => {
                let tx = session.tx.clone();
                tokio::spawn(async move {
                    let _ = timeout(Duration::from_secs(5), tx.send_control(Frame::Pong)).await;
                });
            }
            Frame::Pong => {}
            Frame::Unknown { ty, .. } => {
                tracing::info!(
                    "client {} sent unknown frame type {:#04x}; ignored",
                    peer,
                    ty
                );
            }
            other => {
                tracing::info!("client {} sent unexpected frame: {:?}", peer, other);
            }
        }
    }
}

/// Validate a port forward (TCP or UDP) against the live rules:
/// port sanity, privileged-port rule, per-client allowlist. The
/// same rules govern both transports.
async fn validate_port_forward(
    session: &Arc<Session>,
    state: &Arc<ServerState>,
    fwd: &Forward,
) -> Result<LiveConfig> {
    if fwd.remote_port == 0 {
        anyhow::bail!("remote port 0 is not allowed");
    }
    if fwd.local_port == 0 {
        anyhow::bail!("local port 0 is not allowed");
    }
    if fwd.local_host.is_empty() || fwd.local_host.len() > 255 {
        anyhow::bail!("bad local host");
    }
    let live = state.live.read().await.clone();
    if fwd.remote_port < 1024 && !live.allow_privileged_ports {
        anyhow::bail!(
            "remote port {} is privileged (<1024) and not allowed on this server",
            fwd.remote_port
        );
    }
    if !live.port_allowed(&session.name, fwd.remote_port) {
        anyhow::bail!(
            "remote port {} is not in the allowlist for client {:?}",
            fwd.remote_port,
            sanitize_for_log(&session.name)
        );
    }
    Ok(live)
}

/// Validate and bind one TCP forward; spawn its accept loop.
/// Re-registering a port this session already holds updates the
/// declared local target (config hot reload) instead of failing.
async fn start_forward_listener(
    session: &Arc<Session>,
    state: &Arc<ServerState>,
    fwd: Forward,
) -> Result<()> {
    let live = validate_port_forward(session, state, &fwd).await?;
    {
        let forwards = session.forwards.lock().await;
        if let Some(entry) = forwards.get(&fwd.remote_port) {
            *entry.fwd.lock().unwrap_or_else(|e| e.into_inner()) = fwd.clone();
            tracing::info!(
                "client {} ({}) tcp forward :{} updated -> {}:{}",
                session.peer,
                sanitize_for_log(&session.name),
                fwd.remote_port,
                sanitize_for_log(&fwd.local_host),
                fwd.local_port
            );
            return Ok(());
        }
    }
    if session.forward_count().await >= MAX_FORWARDS_PER_CLIENT {
        anyhow::bail!("too many forwards (max {})", MAX_FORWARDS_PER_CLIENT);
    }
    let addr = SocketAddr::new(state.bind_host, fwd.remote_port);
    let listener = TcpListener::bind(addr).await?;
    tracing::info!(
        "client {} ({}) forwarding public {} -> {}:{}",
        session.peer,
        sanitize_for_log(&session.name),
        addr,
        sanitize_for_log(&fwd.local_host),
        fwd.local_port
    );
    let entry = Arc::new(TcpForwardEntry {
        fwd: StdMutex::new(fwd.clone()),
        abort: StdMutex::new(None),
        limiters: DirectionLimiters::new(live.tunnel_rate_limit_bps),
    });
    let handle = session
        .spawn(accept_loop(session.clone(), listener, entry.clone()))
        .await;
    *entry.abort.lock().unwrap_or_else(|e| e.into_inner()) = Some(handle);
    let mut forwards = session.forwards.lock().await;
    if session.is_closed() {
        if let Some(h) = entry.abort.lock().unwrap_or_else(|e| e.into_inner()).take() {
            h.abort();
        }
        anyhow::bail!("client session closed");
    }
    forwards.insert(fwd.remote_port, entry);
    Ok(())
}

/// Validate and bind one UDP forward; spawn its receive loop.
/// Same privileged/allowlist rules as TCP. Re-registering updates
/// the declared local target.
async fn start_udp_forward(
    session: &Arc<Session>,
    state: &Arc<ServerState>,
    fwd: Forward,
) -> Result<()> {
    let live = validate_port_forward(session, state, &fwd).await?;
    {
        let udp_forwards = session.udp_forwards.lock().await;
        if let Some(entry) = udp_forwards.get(&fwd.remote_port) {
            *entry.fwd.lock().unwrap_or_else(|e| e.into_inner()) = fwd.clone();
            tracing::info!(
                "client {} ({}) udp forward :{} updated -> {}:{}",
                session.peer,
                sanitize_for_log(&session.name),
                fwd.remote_port,
                sanitize_for_log(&fwd.local_host),
                fwd.local_port
            );
            return Ok(());
        }
    }
    if session.forward_count().await >= MAX_FORWARDS_PER_CLIENT {
        anyhow::bail!("too many forwards (max {})", MAX_FORWARDS_PER_CLIENT);
    }
    let addr = SocketAddr::new(state.bind_host, fwd.remote_port);
    let socket = Arc::new(UdpSocket::bind(addr).await?);
    tracing::info!(
        "client {} ({}) forwarding public udp {} -> {}:{}",
        session.peer,
        sanitize_for_log(&session.name),
        addr,
        sanitize_for_log(&fwd.local_host),
        fwd.local_port
    );
    let entry = Arc::new(UdpForwardEntry {
        fwd: StdMutex::new(fwd.clone()),
        socket,
        abort: StdMutex::new(None),
        limiters: DirectionLimiters::new(live.tunnel_rate_limit_bps),
        sessions: StdMutex::new(HashMap::new()),
        by_id: StdMutex::new(HashMap::new()),
        dropped: AtomicU64::new(0),
    });
    let handle = session
        .spawn(udp_recv_loop(session.clone(), entry.clone()))
        .await;
    *entry.abort.lock().unwrap_or_else(|e| e.into_inner()) = Some(handle);
    let mut udp_forwards = session.udp_forwards.lock().await;
    if session.is_closed() {
        if let Some(h) = entry.abort.lock().unwrap_or_else(|e| e.into_inner()).take() {
            h.abort();
        }
        anyhow::bail!("client session closed");
    }
    udp_forwards.insert(fwd.remote_port, entry);
    Ok(())
}

/// Receive loop for one UDP forward: map sender addresses to
/// session ids, enforce size/session/pps/rate caps (drop + count,
/// never queue), relay datagrams to the client, and reap idle
/// sessions.
async fn udp_recv_loop(session: Arc<Session>, entry: Arc<UdpForwardEntry>) {
    let remote_port = entry
        .fwd
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remote_port;
    let mut buf = vec![0u8; 65536];
    loop {
        if session.is_closed() {
            return;
        }
        let received = timeout(Duration::from_secs(5), entry.socket.recv_from(&mut buf)).await;
        // Idle-session reaping on every wakeup.
        let idle: Vec<u32> = entry
            .by_id
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .filter(|s| s.idle_for() > UDP_IDLE_TIMEOUT)
            .map(|s| s.id)
            .collect();
        for session_id in idle {
            if entry.remove_session(session_id).is_some() {
                tracing::debug!(
                    "client {} udp session {} on :{} reaped (idle)",
                    session.peer,
                    session_id,
                    remote_port
                );
                let tx = session.tx.clone();
                tokio::spawn(async move {
                    let _ = timeout(
                        Duration::from_secs(2),
                        tx.send_control(Frame::UdpSessionClose { session_id }),
                    )
                    .await;
                });
            }
        }
        let (n, peer) = match received {
            Ok(Ok(v)) => v,
            Ok(Err(e)) => {
                tracing::warn!(
                    "client {} udp forward :{} recv error: {}",
                    session.peer,
                    remote_port,
                    e
                );
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
            Err(_) => continue, // tick: reaping above was the point
        };
        if n > MAX_UDP_PACKET_SIZE {
            entry.dropped.fetch_add(1, Ordering::Relaxed);
            continue;
        }
        // Find or create the session for this sender.
        let existing = entry
            .sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&peer)
            .cloned();
        let udp_session = match existing {
            Some(existing) => existing,
            None => {
                if entry.session_count() >= MAX_UDP_SESSIONS_PER_FORWARD
                    || session.udp_session_count().await >= MAX_UDP_SESSIONS_PER_CLIENT
                {
                    entry.dropped.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                let mut id = session.next_udp_session_id.fetch_add(1, Ordering::Relaxed);
                let created = {
                    let mut sessions = entry.sessions.lock().unwrap_or_else(|e| e.into_inner());
                    let mut by_id = entry.by_id.lock().unwrap_or_else(|e| e.into_inner());
                    while id == 0 || by_id.contains_key(&id) {
                        id = session.next_udp_session_id.fetch_add(1, Ordering::Relaxed);
                    }
                    let created = Arc::new(UdpSessionState::new(id, peer));
                    sessions.insert(peer, created.clone());
                    by_id.insert(id, created.clone());
                    created
                };
                created
            }
        };
        forward_udp_datagram(&session, &entry, &udp_session, remote_port, &buf[..n]);
    }
}

/// Apply pps/rate caps and relay one public datagram to the
/// client. Datagram semantics throughout: drop + count, never
/// queue.
fn forward_udp_datagram(
    session: &Arc<Session>,
    entry: &Arc<UdpForwardEntry>,
    udp_session: &Arc<UdpSessionState>,
    remote_port: u16,
    data: &[u8],
) {
    if !udp_session.allow_packet()
        || !entry.limiters.to_client.try_acquire(data.len())
        || !session.limiters.to_client.try_acquire(data.len())
    {
        entry.dropped.fetch_add(1, Ordering::Relaxed);
        return;
    }
    udp_session.touch();
    let frame = Frame::UdpPacket {
        session_id: udp_session.id,
        remote_port,
        data: data.to_vec(),
    };
    if session.tx.try_send_data(frame).is_err() {
        entry.dropped.fetch_add(1, Ordering::Relaxed);
    }
}

/// Relay one client UDP reply to its public sender. Unknown
/// forward/session, oversize, pps or rate excess: drop + count.
async fn relay_udp_reply(session: &Arc<Session>, session_id: u32, remote_port: u16, data: Vec<u8>) {
    let entry = session.udp_forwards.lock().await.get(&remote_port).cloned();
    let Some(entry) = entry else {
        return;
    };
    let udp_session = entry
        .by_id
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&session_id)
        .cloned();
    let Some(udp_session) = udp_session else {
        entry.dropped.fetch_add(1, Ordering::Relaxed);
        return;
    };
    if data.len() > MAX_UDP_PACKET_SIZE
        || !udp_session.allow_packet()
        || !entry.limiters.from_client.try_acquire(data.len())
        || !session.limiters.from_client.try_acquire(data.len())
    {
        entry.dropped.fetch_add(1, Ordering::Relaxed);
        return;
    }
    udp_session.touch();
    if entry.socket.send_to(&data, udp_session.peer).await.is_err() {
        entry.dropped.fetch_add(1, Ordering::Relaxed);
    }
}

/// Claim a domain route for this session. First authenticated
/// claimant wins; a conflicting claim by another session is
/// rejected (the owner's identity is not revealed). Re-claiming
/// by the same session updates the local target. Returns the
/// normalized domain.
async fn register_domain(
    session: &Arc<Session>,
    state: &Arc<ServerState>,
    kind: ForwardKind,
    domain_raw: &str,
    local_host: String,
    local_port: u16,
) -> Result<String> {
    if !kind.is_domain() {
        anyhow::bail!("register-domain kind must be http or https");
    }
    let domain = crate::vhost::normalize_domain(domain_raw)
        .ok_or_else(|| anyhow::anyhow!("invalid domain name"))?;
    if local_port == 0 {
        anyhow::bail!("local port 0 is not allowed");
    }
    if local_host.is_empty() || local_host.len() > 255 {
        anyhow::bail!("bad local host");
    }
    let live = state.live.read().await.clone();
    if !live.gateway_enabled(kind) {
        anyhow::bail!(
            "{} gateway is not enabled on this server (set {}_port in the server config)",
            kind.as_str(),
            kind.as_str()
        );
    }
    if !live.domain_allowed(&session.name, &domain) {
        anyhow::bail!(
            "domain {} is not in the allowlist for client {:?}",
            domain,
            sanitize_for_log(&session.name)
        );
    }
    let key = (kind, domain.clone());
    let mut registry = state.hub.domains.lock().await;
    if let Some(existing) = registry.get(&key) {
        if existing.session_id != session.id {
            anyhow::bail!("domain {} is already registered", domain);
        }
        *existing
            .local_host
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = local_host;
        *existing
            .local_port
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = local_port;
        tracing::info!(
            "client {} ({}) {} domain {} updated",
            session.peer,
            sanitize_for_log(&session.name),
            kind.as_str(),
            domain
        );
        return Ok(domain);
    }
    if session.forward_count().await >= MAX_FORWARDS_PER_CLIENT {
        anyhow::bail!("too many forwards (max {})", MAX_FORWARDS_PER_CLIENT);
    }
    let entry = Arc::new(DomainEntry {
        local_host: StdMutex::new(local_host),
        local_port: StdMutex::new(local_port),
        limiters: DirectionLimiters::new(live.tunnel_rate_limit_bps),
        session_id: session.id,
        session: Arc::downgrade(session),
    });
    registry.insert(key.clone(), entry.clone());
    drop(registry);
    session.domains.lock().await.insert(key, entry);
    if session.is_closed() {
        // Session died mid-registration: release the claim.
        let mut registry = state.hub.domains.lock().await;
        if registry
            .get(&(kind, domain.clone()))
            .map(|e| e.session_id == session.id)
            .unwrap_or(false)
        {
            registry.remove(&(kind, domain.clone()));
        }
        anyhow::bail!("client session closed");
    }
    tracing::info!(
        "client {} ({}) claimed {} domain {}",
        session.peer,
        sanitize_for_log(&session.name),
        kind.as_str(),
        domain
    );
    Ok(domain)
}

/// Remove one of the session's forwards. Idempotent: removing a
/// forward that is already gone succeeds ("already removed"), so
/// config-reload diffs never fail on a race with server-side
/// removal. `notify` sends the client a ForwardRemoved notice
/// (server-initiated removal; not used for client-initiated
/// unregister, which gets an UnregisterAck instead).
async fn remove_forward(
    session: &Arc<Session>,
    state: &Arc<ServerState>,
    kind: ForwardKind,
    remote_port: u16,
    domain: &str,
    notify: bool,
    reason: &str,
) -> bool {
    let removed = match kind {
        ForwardKind::Tcp => {
            let entry = session.forwards.lock().await.remove(&remote_port);
            if let Some(entry) = entry {
                if let Some(handle) = entry.abort.lock().unwrap_or_else(|e| e.into_inner()).take() {
                    handle.abort();
                }
                true
            } else {
                false
            }
        }
        ForwardKind::Udp => {
            let entry = session.udp_forwards.lock().await.remove(&remote_port);
            if let Some(entry) = entry {
                if let Some(handle) = entry.abort.lock().unwrap_or_else(|e| e.into_inner()).take() {
                    handle.abort();
                }
                true
            } else {
                false
            }
        }
        ForwardKind::HttpDomain | ForwardKind::HttpsDomain => {
            let normalized = crate::vhost::normalize_domain(domain)
                .unwrap_or_else(|| domain.to_ascii_lowercase());
            let key = (kind, normalized);
            let owned = session.domains.lock().await.remove(&key).is_some();
            if owned {
                let mut registry = state.hub.domains.lock().await;
                if registry
                    .get(&key)
                    .map(|e| e.session_id == session.id)
                    .unwrap_or(false)
                {
                    registry.remove(&key);
                }
            }
            owned
        }
    };
    if removed {
        tracing::info!(
            "client {} ({}) {} forward {} removed ({})",
            session.peer,
            sanitize_for_log(&session.name),
            kind.as_str(),
            if kind.is_domain() {
                domain.to_string()
            } else {
                remote_port.to_string()
            },
            reason
        );
        if notify {
            let tx = session.tx.clone();
            let frame = Frame::ForwardRemoved {
                kind,
                remote_port,
                domain: domain.to_string(),
                message: trunc_msg(reason),
            };
            tokio::spawn(async move {
                let _ = timeout(Duration::from_secs(2), tx.send_control(frame)).await;
            });
        }
    }
    removed
}

/// Client-initiated unregister (config hot reload on the client).
async fn unregister_forward(
    session: &Arc<Session>,
    state: &Arc<ServerState>,
    kind: ForwardKind,
    remote_port: u16,
    domain: &str,
) -> (bool, String) {
    let removed = remove_forward(
        session,
        state,
        kind,
        remote_port,
        domain,
        false,
        "unregistered by client",
    )
    .await;
    if removed {
        (true, "removed".to_string())
    } else {
        (true, "already removed".to_string())
    }
}

/// Open one public connection as a stream on `session`: allocate
/// the stream id (per-client cap), spawn writer + pump, tell the
/// client to dial (`open_frame`), and relay `initial` bytes
/// (gateway head) ahead of the socket pump. Returns false when
/// the connection was refused (cap / client unreachable).
#[allow(clippy::too_many_arguments)]
async fn open_public_stream(
    session: &Arc<Session>,
    conn: TcpStream,
    peer: SocketAddr,
    tunnel_limiters: DirectionLimiters,
    label: String,
    open_frame: impl FnOnce(u32) -> Frame,
    initial: Vec<u8>,
) -> bool {
    let (stream_id, handle, queue_rx) = {
        let mut registry = session.registry.lock().await;
        if registry.len() >= MAX_STREAMS_PER_CLIENT {
            tracing::warn!(
                "client {} stream cap reached; refusing public connection from {}",
                session.peer,
                peer
            );
            return false;
        }
        let mut id = session.next_stream_id.fetch_add(1, Ordering::Relaxed);
        while id == 0 || registry.contains_key(&id) {
            id = session.next_stream_id.fetch_add(1, Ordering::Relaxed);
        }
        let (queue_tx, queue_rx) = mpsc::channel(STREAM_QUEUE_CAPACITY);
        let handle = Arc::new(StreamHandle::new(
            queue_tx,
            tunnel_limiters,
            session.limiters.clone(),
            label,
        ));
        registry.insert(id, handle.clone());
        (id, handle, queue_rx)
    };
    tracing::info!(
        "client {} stream {} opened: {} -> {}",
        session.peer,
        stream_id,
        peer,
        handle.label
    );
    let (conn_reader, conn_writer) = conn.into_split();
    let writer_handle = session
        .spawn(stream_writer(
            session.clone(),
            stream_id,
            handle.clone(),
            conn_writer,
            queue_rx,
        ))
        .await;
    *handle.writer.lock().unwrap_or_else(|e| e.into_inner()) = Some(writer_handle);
    if timeout(
        Duration::from_secs(5),
        session.tx.send_control(open_frame(stream_id)),
    )
    .await
    .map(|r| r.is_err())
    .unwrap_or(true)
    {
        close_stream(session, stream_id, false).await;
        return false;
    }
    let pump_handle = session
        .spawn(stream_pump(
            session.clone(),
            stream_id,
            handle.clone(),
            conn_reader,
            initial,
        ))
        .await;
    *handle.pump.lock().unwrap_or_else(|e| e.into_inner()) = Some(pump_handle);
    true
}

/// Accept loop for one forwarded public TCP port.
async fn accept_loop(session: Arc<Session>, listener: TcpListener, entry: Arc<TcpForwardEntry>) {
    let remote_port = entry
        .fwd
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remote_port;
    let mut consecutive_errors = 0u32;
    let mut backoff = Duration::from_millis(100);
    loop {
        if session.is_closed() {
            return;
        }
        let (conn, peer) = match listener.accept().await {
            Ok(v) => {
                consecutive_errors = 0;
                backoff = Duration::from_millis(100);
                v
            }
            Err(e) => {
                consecutive_errors += 1;
                tracing::warn!(
                    "client {} forward {} accept error ({}): {}",
                    session.peer,
                    remote_port,
                    consecutive_errors,
                    e
                );
                if consecutive_errors >= 10 {
                    // Listener is dead: clean up and tell the client
                    // so it does not believe the forward still works.
                    {
                        let mut forwards = session.forwards.lock().await;
                        if forwards
                            .get(&remote_port)
                            .map(|e| Arc::ptr_eq(e, &entry))
                            .unwrap_or(false)
                        {
                            forwards.remove(&remote_port);
                        }
                    }
                    let tx = session.tx.clone();
                    tokio::spawn(async move {
                        let _ = timeout(
                            Duration::from_secs(2),
                            tx.send_control(Frame::ForwardRemoved {
                                kind: ForwardKind::Tcp,
                                remote_port,
                                domain: String::new(),
                                message: "forward listener died".to_string(),
                            }),
                        )
                        .await;
                    });
                    return;
                }
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(Duration::from_secs(5));
                continue;
            }
        };
        set_keepalive(&conn);
        open_public_stream(
            &session,
            conn,
            peer,
            entry.limiters.clone(),
            format!("tcp:{}", remote_port),
            |stream_id| Frame::OpenStream {
                stream_id,
                remote_port,
            },
            Vec::new(),
        )
        .await;
        if session.tx.is_closed() {
            return;
        }
    }
}

/// Pump public-socket bytes into the control channel, `initial`
/// (gateway head) first. Rate limiting is paid here, before the
/// frame enters the sink, so pacing backpressures the public
/// socket; control frames never wait behind it. Awaits sink
/// capacity, so a slow client pauses reading the public socket.
async fn stream_pump(
    session: Arc<Session>,
    stream_id: u32,
    handle: Arc<StreamHandle>,
    mut conn_reader: OwnedReadHalf,
    initial: Vec<u8>,
) {
    for chunk in initial.chunks(DATA_CHUNK_SIZE) {
        handle.tunnel_limiters.to_client.acquire(chunk.len()).await;
        handle.client_limiters.to_client.acquire(chunk.len()).await;
        if session
            .tx
            .send_data(Frame::StreamData {
                stream_id,
                data: chunk.to_vec(),
            })
            .await
            .is_err()
        {
            return;
        }
    }
    let mut buf = vec![0u8; DATA_CHUNK_SIZE];
    loop {
        match conn_reader.read(&mut buf).await {
            Ok(0) => {
                // Public EOF: half-close towards the client, ordered
                // behind the data frames already queued.
                let both_eof = {
                    let mut st = handle.state.lock().unwrap_or_else(|e| e.into_inner());
                    st.public_eof = true;
                    st.client_eof
                };
                let _ = session
                    .tx
                    .send_data(Frame::StreamCloseWrite { stream_id })
                    .await;
                if both_eof {
                    session.registry.lock().await.remove(&stream_id);
                    let _ = handle.queue.try_send(StreamMsg::Close);
                }
                break;
            }
            Ok(n) => {
                handle.tunnel_limiters.to_client.acquire(n).await;
                handle.client_limiters.to_client.acquire(n).await;
                let data = buf[..n].to_vec();
                if session
                    .tx
                    .send_data(Frame::StreamData { stream_id, data })
                    .await
                    .is_err()
                {
                    break;
                }
            }
            Err(_) => {
                close_stream(&session, stream_id, true).await;
                break;
            }
        }
    }
    tracing::debug!("client {} stream {} pump ended", session.peer, stream_id);
}

/// Write queued stream bytes to the public socket, pacing the
/// client -> public direction through the rate limiters (the
/// enforcement point for a client that does not pace itself).
async fn stream_writer(
    session: Arc<Session>,
    stream_id: u32,
    handle: Arc<StreamHandle>,
    mut conn_writer: tokio::net::tcp::OwnedWriteHalf,
    mut queue_rx: mpsc::Receiver<StreamMsg>,
) {
    let mut write_closed = false;
    while let Some(msg) = queue_rx.recv().await {
        match msg {
            StreamMsg::Data(data) => {
                if write_closed {
                    continue;
                }
                handle.tunnel_limiters.from_client.acquire(data.len()).await;
                handle.client_limiters.from_client.acquire(data.len()).await;
                if conn_writer.write_all(&data).await.is_err() {
                    // Public socket gone: close the stream and tell
                    // the client. Do not abort ourselves.
                    session.registry.lock().await.remove(&stream_id);
                    handle
                        .state
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .closed = true;
                    if let Some(h) = handle.pump.lock().unwrap_or_else(|e| e.into_inner()).take() {
                        h.abort();
                    }
                    let tx = session.tx.clone();
                    tokio::spawn(async move {
                        let _ = timeout(
                            Duration::from_secs(30),
                            tx.send_data(Frame::StreamClose { stream_id }),
                        )
                        .await;
                    });
                    break;
                }
            }
            StreamMsg::CloseWrite => {
                write_closed = true;
                let _ = conn_writer.shutdown().await;
            }
            StreamMsg::Close => break,
        }
    }
    let _ = conn_writer.shutdown().await;
}

/// Gateway accept loop for one kind (HTTP Host / HTTPS SNI).
async fn gateway_loop(state: Arc<ServerState>, listener: TcpListener, kind: ForwardKind) {
    let mut backoff = Duration::from_millis(100);
    loop {
        match listener.accept().await {
            Ok((conn, peer)) => {
                backoff = Duration::from_millis(100);
                let Some(guard) = state.gateway_limiter.try_acquire(peer.ip()) else {
                    tracing::warn!(
                        "{} gateway connection from {} refused: connection cap reached",
                        kind.as_str(),
                        peer
                    );
                    drop(conn);
                    continue;
                };
                set_keepalive(&conn);
                let state = state.clone();
                tokio::spawn(async move {
                    // Held for the head-read/routing phase; once
                    // routed, the stream is capped per client.
                    let _guard = guard;
                    handle_gateway_conn(state, conn, peer, kind).await;
                });
            }
            Err(e) => {
                tracing::warn!(
                    "{} gateway accept error: {}; retrying in {:?}",
                    kind.as_str(),
                    e,
                    backoff
                );
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(Duration::from_secs(5));
            }
        }
    }
}

async fn gateway_reject(mut conn: TcpStream, kind: ForwardKind, status: &str, body: &str) {
    if kind == ForwardKind::HttpDomain {
        let response = format!(
            "HTTP/1.1 {}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            status,
            body.len(),
            body
        );
        let _ = timeout(Duration::from_secs(2), conn.write_all(response.as_bytes())).await;
    }
    // HTTPS: no certificate to present for an unknown SNI, so the
    // only honest answer is to close.
    let _ = conn.shutdown().await;
}

/// Serve one gateway connection: peek at the head (HTTP Host or
/// TLS SNI), route to the claiming session, relay byte-for-byte.
/// Unknown domain: HTTP 404 / HTTPS close. Malformed head:
/// HTTP 400 / HTTPS close. Nothing is decrypted or rewritten.
async fn handle_gateway_conn(
    state: Arc<ServerState>,
    mut conn: TcpStream,
    peer: SocketAddr,
    kind: ForwardKind,
) {
    let deadline = Instant::now() + GATEWAY_HEAD_TIMEOUT;
    let mut buf: Vec<u8> = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let domain = loop {
        let peek = match kind {
            ForwardKind::HttpDomain => crate::vhost::peek_http_domain(&buf),
            _ => crate::vhost::peek_tls_sni(&buf),
        };
        match peek {
            crate::vhost::Peek::Domain(domain) => break domain,
            crate::vhost::Peek::Invalid => {
                gateway_reject(conn, kind, "400 Bad Request", "bad request\n").await;
                return;
            }
            crate::vhost::Peek::NeedMore => {
                if buf.len() >= GATEWAY_HEAD_CAP {
                    gateway_reject(
                        conn,
                        kind,
                        "431 Request Header Fields Too Large",
                        "head too large\n",
                    )
                    .await;
                    return;
                }
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return;
                }
                match timeout(remaining, conn.read(&mut chunk)).await {
                    Ok(Ok(0)) => return,
                    Ok(Ok(n)) => buf.extend_from_slice(&chunk[..n]),
                    _ => return,
                }
            }
        }
    };
    let entry = state
        .hub
        .domains
        .lock()
        .await
        .get(&(kind, domain.clone()))
        .cloned();
    let Some(entry) = entry else {
        tracing::info!(
            "{} gateway: unknown domain {} from {} rejected",
            kind.as_str(),
            domain,
            peer
        );
        gateway_reject(conn, kind, "404 Not Found", "unknown domain\n").await;
        return;
    };
    let Some(session) = entry.session.upgrade() else {
        // Owning session is gone but the claim was not yet reaped.
        let mut registry = state.hub.domains.lock().await;
        if registry
            .get(&(kind, domain.clone()))
            .map(|e| e.session_id == entry.session_id)
            .unwrap_or(false)
        {
            registry.remove(&(kind, domain.clone()));
        }
        gateway_reject(conn, kind, "404 Not Found", "unknown domain\n").await;
        return;
    };
    if session.is_closed() {
        gateway_reject(conn, kind, "502 Bad Gateway", "client offline\n").await;
        return;
    }
    let label = format!("{}:{}", kind.as_str(), domain);
    open_public_stream(
        &session,
        conn,
        peer,
        entry.limiters.clone(),
        label,
        |stream_id| Frame::OpenDomainStream {
            stream_id,
            kind,
            domain: domain.clone(),
        },
        buf,
    )
    .await;
}

/// Listeners pre-bound for a gateway/dashboard change, so a bind
/// failure aborts the reload with the old configuration intact.
/// `None` listener = bind deferred to install time (the address
/// is currently held by the task being replaced: port swap or a
/// dashboard token-only change).
struct Prebound {
    gateways: HashMap<ForwardKind, Option<TcpListener>>,
    dashboard: Option<Option<TcpListener>>,
}

async fn prebind_gateways_and_dashboard(
    state: &Arc<ServerState>,
    live: &LiveConfig,
) -> Result<Prebound> {
    let mut prebound = Prebound {
        gateways: HashMap::new(),
        dashboard: None,
    };
    let current_gateways: HashMap<ForwardKind, u16> = state
        .gateways
        .lock()
        .await
        .iter()
        .map(|(kind, (port, _))| (*kind, *port))
        .collect();
    for (kind, desired) in [
        (ForwardKind::HttpDomain, live.http_port),
        (ForwardKind::HttpsDomain, live.https_port),
    ] {
        if current_gateways.get(&kind).copied() == desired {
            continue; // unchanged (including both off)
        }
        if let Some(port) = desired {
            let held_by_sibling = current_gateways
                .iter()
                .any(|(other, held)| *other != kind && *held == port);
            if held_by_sibling {
                prebound.gateways.insert(kind, None);
            } else {
                let addr = SocketAddr::new(state.bind_host, port);
                let listener = TcpListener::bind(addr).await.map_err(|e| {
                    anyhow::anyhow!("cannot bind {} gateway {}: {}", kind.as_str(), addr, e)
                })?;
                prebound.gateways.insert(kind, Some(listener));
            }
        } else {
            prebound.gateways.insert(kind, None);
        }
    }
    let current_dashboard = state
        .dashboard_task
        .lock()
        .await
        .as_ref()
        .map(|(opts, _)| opts.clone());
    let dashboard_changed = match (&current_dashboard, &live.dashboard) {
        (None, None) => false,
        (Some(current), Some(desired)) => {
            current.listen != desired.listen || current.token != desired.token
        }
        _ => true,
    };
    if dashboard_changed {
        match &live.dashboard {
            None => prebound.dashboard = Some(None),
            Some(desired) => {
                if current_dashboard
                    .as_ref()
                    .map(|c| c.listen == desired.listen)
                    .unwrap_or(false)
                {
                    // Token-only change: rebind after aborting.
                    prebound.dashboard = Some(None);
                } else {
                    let listener = TcpListener::bind(desired.listen).await.map_err(|e| {
                        anyhow::anyhow!("cannot bind dashboard {}: {}", desired.listen, e)
                    })?;
                    prebound.dashboard = Some(Some(listener));
                }
            }
        }
    }
    Ok(prebound)
}

/// Install pre-bound gateway/dashboard listeners, aborting the
/// tasks they replace. Deferred binds retry briefly (the old
/// listener has just been aborted).
async fn install_gateways_and_dashboard(
    state: &Arc<ServerState>,
    live: &LiveConfig,
    prebound: Prebound,
) {
    for (kind, listener) in prebound.gateways {
        let desired = match kind {
            ForwardKind::HttpDomain => live.http_port,
            _ => live.https_port,
        };
        if let Some((_, handle)) = state.gateways.lock().await.remove(&kind) {
            handle.abort();
        }
        let Some(port) = desired else {
            tracing::info!("{} gateway off", kind.as_str());
            continue;
        };
        let listener = match listener {
            Some(listener) => Some(listener),
            None => bind_with_retry(SocketAddr::new(state.bind_host, port)).await,
        };
        match listener {
            Some(listener) => {
                tracing::info!(
                    "{} gateway listening on {}:{}",
                    kind.as_str(),
                    state.bind_host,
                    port
                );
                let handle = tokio::spawn(gateway_loop(state.clone(), listener, kind));
                state
                    .gateways
                    .lock()
                    .await
                    .insert(kind, (port, handle.abort_handle()));
            }
            None => {
                tracing::error!(
                    "{} gateway port {} could not be bound after reload; gateway is off until the next reload",
                    kind.as_str(),
                    port
                );
            }
        }
    }
    if let Some(listener) = prebound.dashboard {
        if let Some((_, handle)) = state.dashboard_task.lock().await.take() {
            handle.abort();
        }
        if let Some(desired) = &live.dashboard {
            let listener = match listener {
                Some(listener) => Some(listener),
                None => bind_with_retry(desired.listen).await,
            };
            match listener {
                Some(listener) => {
                    tracing::info!(
                        "dashboard listening on http://{} ({})",
                        desired.listen,
                        if desired.token.is_some() {
                            "token required"
                        } else {
                            "loopback, no token"
                        }
                    );
                    let snapshot_state = state.clone();
                    let snapshot: SnapshotFn = Arc::new(move || {
                        let state = snapshot_state.clone();
                        Box::pin(async move { dashboard_snapshot(&state).await })
                    });
                    let handle =
                        tokio::spawn(serve_dashboard(listener, desired.token.clone(), snapshot));
                    *state.dashboard_task.lock().await =
                        Some((desired.clone(), handle.abort_handle()));
                }
                None => {
                    tracing::error!(
                        "dashboard {} could not be bound after reload; dashboard is off until the next reload",
                        desired.listen
                    );
                }
            }
        } else {
            tracing::info!("dashboard off");
        }
    }
}

async fn bind_with_retry(addr: SocketAddr) -> Option<TcpListener> {
    for _ in 0..20 {
        match TcpListener::bind(addr).await {
            Ok(listener) => return Some(listener),
            Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
        }
    }
    None
}

/// Startup path: pre-bind + install (bind failure fails startup).
async fn apply_gateways_and_dashboard(state: &Arc<ServerState>, live: &LiveConfig) -> Result<()> {
    let prebound = prebind_gateways_and_dashboard(state, live).await?;
    install_gateways_and_dashboard(state, live, prebound).await;
    Ok(())
}

/// Build the dashboard snapshot: no tokens, no paths, no key
/// material — connections, forwards, traffic, version.
async fn dashboard_snapshot(state: &Arc<ServerState>) -> DashboardSnapshot {
    let live = state.live.read().await.clone();
    let sessions: Vec<Arc<Session>> = state.hub.clients.lock().await.values().cloned().collect();
    let mut clients = Vec::new();
    for session in sessions {
        // Active streams per label.
        let mut active_by_label: HashMap<String, usize> = HashMap::new();
        let open_streams = {
            let registry = session.registry.lock().await;
            for handle in registry.values() {
                *active_by_label.entry(handle.label.clone()).or_insert(0) += 1;
            }
            registry.len()
        };
        let mut forwards = Vec::new();
        for (port, entry) in session.forwards.lock().await.iter() {
            let fwd = entry.fwd.lock().unwrap_or_else(|e| e.into_inner()).clone();
            forwards.push(DashboardForward {
                kind: "tcp".to_string(),
                remote_port: *port,
                domain: String::new(),
                local: format!("{}:{}", fwd.local_host, fwd.local_port),
                active: active_by_label
                    .get(&format!("tcp:{}", port))
                    .copied()
                    .unwrap_or(0),
                dropped: 0,
            });
        }
        let mut udp_sessions = 0usize;
        for (port, entry) in session.udp_forwards.lock().await.iter() {
            let fwd = entry.fwd.lock().unwrap_or_else(|e| e.into_inner()).clone();
            udp_sessions += entry.session_count();
            forwards.push(DashboardForward {
                kind: "udp".to_string(),
                remote_port: *port,
                domain: String::new(),
                local: format!("{}:{}", fwd.local_host, fwd.local_port),
                active: entry.session_count(),
                dropped: entry.dropped.load(Ordering::Relaxed),
            });
        }
        for ((kind, domain), entry) in session.domains.lock().await.iter() {
            let local_host = entry
                .local_host
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            let local_port = *entry.local_port.lock().unwrap_or_else(|e| e.into_inner());
            forwards.push(DashboardForward {
                kind: kind.as_str().to_string(),
                remote_port: 0,
                domain: domain.clone(),
                local: format!("{}:{}", local_host, local_port),
                active: active_by_label
                    .get(&format!("{}:{}", kind.as_str(), domain))
                    .copied()
                    .unwrap_or(0),
                dropped: 0,
            });
        }
        forwards.sort_by(|a, b| {
            a.kind
                .cmp(&b.kind)
                .then(a.remote_port.cmp(&b.remote_port))
                .then(a.domain.cmp(&b.domain))
        });
        let snap = session.stats.snapshot();
        clients.push(DashboardClient {
            id: session.id,
            name: session.name.clone(),
            peer: session.peer.to_string(),
            forwards,
            open_streams,
            udp_sessions,
            rate_limit_bps: session.limiters.rate_bps(),
            traffic_up_bytes: snap.up_bytes,
            traffic_down_bytes: snap.down_bytes,
        });
    }
    clients.sort_by_key(|c| c.id);
    let total = state.traffic_total.snapshot();
    DashboardSnapshot {
        version: env!("CARGO_PKG_VERSION").to_string(),
        uptime_secs: state.started.elapsed().as_secs(),
        listen: state.listen.to_string(),
        bind_host: state.bind_host.to_string(),
        http_port: live.http_port,
        https_port: live.https_port,
        mtls_required: state.mtls_required,
        clients,
        traffic_up_bytes: total.up_bytes,
        traffic_down_bytes: total.down_bytes,
    }
}

/// After a reload: retune every live limiter and tear down
/// forwards/domains the new rules no longer allow (with a
/// ForwardRemoved notice; the session stays up).
async fn reconcile_sessions(state: &Arc<ServerState>, live: &LiveConfig) {
    let sessions: Vec<Arc<Session>> = state.hub.clients.lock().await.values().cloned().collect();
    for session in sessions {
        session.limiters.set_rate(live.client_rate(&session.name));
        let tcp_ports: Vec<u16> = session.forwards.lock().await.keys().copied().collect();
        for port in tcp_ports {
            if let Some(entry) = session.forwards.lock().await.get(&port).cloned() {
                entry.limiters.set_rate(live.tunnel_rate_limit_bps);
            }
            let privileged_blocked = port < 1024 && !live.allow_privileged_ports;
            if privileged_blocked || !live.port_allowed(&session.name, port) {
                remove_forward(
                    &session,
                    state,
                    ForwardKind::Tcp,
                    port,
                    "",
                    true,
                    "removed by server config reload (rule no longer allows it)",
                )
                .await;
            }
        }
        let udp_ports: Vec<u16> = session.udp_forwards.lock().await.keys().copied().collect();
        for port in udp_ports {
            if let Some(entry) = session.udp_forwards.lock().await.get(&port).cloned() {
                entry.limiters.set_rate(live.tunnel_rate_limit_bps);
            }
            let privileged_blocked = port < 1024 && !live.allow_privileged_ports;
            if privileged_blocked || !live.port_allowed(&session.name, port) {
                remove_forward(
                    &session,
                    state,
                    ForwardKind::Udp,
                    port,
                    "",
                    true,
                    "removed by server config reload (rule no longer allows it)",
                )
                .await;
            }
        }
        let domain_keys: Vec<(ForwardKind, String)> =
            session.domains.lock().await.keys().cloned().collect();
        for (kind, domain) in domain_keys {
            if let Some(entry) = session
                .domains
                .lock()
                .await
                .get(&(kind, domain.clone()))
                .cloned()
            {
                entry.limiters.set_rate(live.tunnel_rate_limit_bps);
            }
            if !live.gateway_enabled(kind) || !live.domain_allowed(&session.name, &domain) {
                remove_forward(
                    &session,
                    state,
                    kind,
                    0,
                    &domain,
                    true,
                    "removed by server config reload (rule no longer allows it)",
                )
                .await;
            }
        }
    }
}

/// One hot-reload attempt. All-or-nothing: parse, baseline check,
/// validation and pre-binding all happen before the live config
/// is swapped; any failure leaves the old configuration running.
async fn reload_config(state: &Arc<ServerState>, path: &std::path::Path) -> Result<()> {
    let cfg = FileConfig::load(path)?;
    state.baseline.check_file(&cfg)?;
    let candidate = LiveConfig::from_file(&cfg)?;
    candidate.validate()?;
    state.credentials.check_live_config(&candidate)?;
    let prebound = prebind_gateways_and_dashboard(state, &candidate).await?;
    // Point of no return: swap, install, reconcile.
    *state.live.write().await = candidate.clone();
    install_gateways_and_dashboard(state, &candidate, prebound).await;
    reconcile_sessions(state, &candidate).await;
    tracing::info!(
        "config reloaded from {}: http_port={:?} https_port={:?} rate_limit_bps={} tunnel_rate_limit_bps={} dashboard={}",
        path.display(),
        candidate.http_port,
        candidate.https_port,
        candidate.rate_limit_bps,
        candidate.tunnel_rate_limit_bps,
        candidate.dashboard.is_some()
    );
    Ok(())
}

/// Poll the config file once a second (content hash, so mtime
/// granularity and touch-without-change do not matter) and reload
/// on change. A failed reload is logged and not retried until the
/// file changes again; the old configuration keeps running.
async fn watch_config(state: Arc<ServerState>, path: PathBuf) {
    fn file_hash(path: &std::path::Path) -> Option<[u8; 32]> {
        std::fs::read(path).ok().map(|bytes| {
            let mut h = Sha256::new();
            h.update(&bytes);
            h.finalize().into()
        })
    }
    let mut last = file_hash(&path);
    loop {
        tokio::time::sleep(Duration::from_secs(1)).await;
        let current = file_hash(&path);
        if current != last {
            last = current;
            if current.is_none() {
                tracing::warn!(
                    "config file {} disappeared; keeping current configuration",
                    path.display()
                );
                continue;
            }
            match reload_config(&state, &path).await {
                Ok(()) => {}
                Err(e) => {
                    tracing::error!(
                        "config reload from {} failed, keeping previous configuration: {}",
                        path.display(),
                        e
                    );
                }
            }
        }
    }
}

/// Send an error/ack frame to an operator without blocking forever.
async fn send_operator(tx: &FrameSink, frame: Frame) {
    let _ = timeout(Duration::from_secs(2), tx.send_control(frame)).await;
}

/// Register a pending request and forward it to the client with a
/// server-allocated wire id. On any failure the pending entry is
/// rolled back and an error string is returned for the operator.
#[allow(clippy::too_many_arguments)]
async fn start_pending(
    session: &Arc<Session>,
    kind: PendingKind,
    operator_id: u32,
    operator_tx: &FrameSink,
    operator_state: &Arc<OperatorState>,
    original_id: u32,
    deadline: Option<Instant>,
    build_frame: impl FnOnce(u32) -> Frame,
) -> std::result::Result<u32, String> {
    let wire_id = {
        let mut pending = session.pending.lock().await;
        let count = pending
            .keys()
            .filter(|(_, k, _)| match kind {
                PendingKind::Shell => *k == PendingKind::Shell,
                PendingKind::Desktop => *k == PendingKind::Desktop,
                PendingKind::DesktopMonitors => *k == PendingKind::DesktopMonitors,
                PendingKind::Clipboard => *k == PendingKind::Clipboard,
                _ => k.is_file(),
            })
            .count();
        let cap = match kind {
            PendingKind::Shell => MAX_SHELL_PER_CLIENT,
            PendingKind::Desktop => MAX_DESKTOP_PER_CLIENT,
            PendingKind::DesktopMonitors => MAX_DESKTOP_PER_CLIENT,
            PendingKind::Clipboard => MAX_CLIPBOARD_PER_CLIENT,
            _ => MAX_FILE_PER_CLIENT,
        };
        if count >= cap {
            return Err(format!(
                "too many concurrent {:?} requests on that client (max {})",
                kind, cap
            ));
        }
        if pending
            .iter()
            .any(|((op, k, _), e)| *op == operator_id && *k == kind && e.original_id == original_id)
        {
            return Err("request id already in use by this operator".to_string());
        }
        let wire_id = session.alloc_wire_id(&pending, kind);
        pending.insert(
            (operator_id, kind, wire_id),
            PendingEntry {
                operator_id,
                operator_tx: operator_tx.clone(),
                operator_state: operator_state.clone(),
                original_id,
                last_activity: Instant::now(),
                established: false,
                deadline,
            },
        );
        wire_id
    };
    let frame = build_frame(wire_id);
    // Pre-validate: an over-long string field (shell command,
    // path) fails this request with a visible error instead of
    // being dropped by the writer task while the operator waits
    // for a reply that will never come.
    if let Err(e) = frame.validate_encodable() {
        session
            .pending
            .lock()
            .await
            .remove(&(operator_id, kind, wire_id));
        return Err(format!("request cannot be sent: {}", e));
    }
    let sent = timeout(Duration::from_secs(5), session.tx.send_control(frame))
        .await
        .map(|r| r.is_ok())
        .unwrap_or(false);
    if !sent {
        session
            .pending
            .lock()
            .await
            .remove(&(operator_id, kind, wire_id));
        return Err("client unreachable".to_string());
    }
    Ok(wire_id)
}

/// Touch a pending entry's activity timestamp (upload data, input).
async fn touch_pending(session: &Arc<Session>, kind: PendingKind, wire_id: u32) {
    let mut pending = session.pending.lock().await;
    for ((_, k, wire), entry) in pending.iter_mut() {
        if *wire == wire_id && *k == kind {
            entry.last_activity = Instant::now();
        }
    }
}

/// Serve one operator connection.
async fn run_operator_loop(
    reader: &mut ServerReadHalf,
    tx: FrameSink,
    state: Arc<ServerState>,
    operator_id: u32,
    peer: SocketAddr,
) {
    let hub = state.hub.clone();
    let op_state = Arc::new(OperatorState::default());
    loop {
        let frame = match timeout(IDLE_TIMEOUT, read_frame(reader)).await {
            Ok(Ok(Some(f))) => f,
            Ok(Ok(None)) => break,
            Ok(Err(e)) => {
                tracing::info!("operator {} read error: {}", peer, e);
                break;
            }
            Err(_) => {
                tracing::info!("operator {} idle for {:?}; closing", peer, IDLE_TIMEOUT);
                break;
            }
        };
        match frame {
            Frame::ListClients => {
                let clients = hub.snapshot().await;
                send_operator(&tx, Frame::ClientsList { clients }).await;
            }
            Frame::ShellRun {
                session_id,
                client_id,
                shell,
                command,
                timeout_secs,
            } => match hub.get(client_id).await {
                None => {
                    send_operator(
                        &tx,
                        Frame::ShellExit {
                            session_id,
                            code: -1,
                            message: format!("no connected client with id {}", client_id),
                        },
                    )
                    .await;
                }
                Some(session) => {
                    tracing::info!(
                        "operator {} runs shell on client {} (session {})",
                        peer,
                        client_id,
                        session_id
                    );
                    let result = start_pending(
                        &session,
                        PendingKind::Shell,
                        operator_id,
                        &tx,
                        &op_state,
                        session_id,
                        Some(Instant::now() + shell_pending_lifetime(timeout_secs)),
                        |wire_id| Frame::ShellRun {
                            session_id: wire_id,
                            client_id,
                            shell,
                            command,
                            timeout_secs,
                        },
                    )
                    .await;
                    if let Err(message) = result {
                        send_operator(
                            &tx,
                            Frame::ShellExit {
                                session_id,
                                code: -1,
                                message: trunc_msg(&message),
                            },
                        )
                        .await;
                    }
                }
            },
            Frame::FileList {
                request_id,
                client_id,
                path,
            } => match hub.get(client_id).await {
                None => {
                    send_operator(
                        &tx,
                        Frame::FileListResult {
                            request_id,
                            ok: false,
                            message: format!("no connected client with id {}", client_id),
                            entries: Vec::new(),
                        },
                    )
                    .await;
                }
                Some(session) => {
                    let result = start_pending(
                        &session,
                        PendingKind::FileList,
                        operator_id,
                        &tx,
                        &op_state,
                        request_id,
                        None,
                        |wire_id| Frame::FileList {
                            request_id: wire_id,
                            client_id,
                            path,
                        },
                    )
                    .await;
                    if let Err(message) = result {
                        send_operator(
                            &tx,
                            Frame::FileListResult {
                                request_id,
                                ok: false,
                                message: trunc_msg(&message),
                                entries: Vec::new(),
                            },
                        )
                        .await;
                    }
                }
            },
            Frame::FileGet {
                request_id,
                client_id,
                path,
            } => match hub.get(client_id).await {
                None => {
                    send_operator(
                        &tx,
                        Frame::FileGetMeta {
                            request_id,
                            ok: false,
                            message: format!("no connected client with id {}", client_id),
                            size: 0,
                            sha256: [0u8; 32],
                        },
                    )
                    .await;
                }
                Some(session) => {
                    let result = start_pending(
                        &session,
                        PendingKind::FileGet,
                        operator_id,
                        &tx,
                        &op_state,
                        request_id,
                        None,
                        |wire_id| Frame::FileGet {
                            request_id: wire_id,
                            client_id,
                            path,
                        },
                    )
                    .await;
                    if let Err(message) = result {
                        send_operator(
                            &tx,
                            Frame::FileGetMeta {
                                request_id,
                                ok: false,
                                message: trunc_msg(&message),
                                size: 0,
                                sha256: [0u8; 32],
                            },
                        )
                        .await;
                    }
                }
            },
            Frame::FilePut {
                request_id,
                client_id,
                path,
                size,
                sha256,
            } => match hub.get(client_id).await {
                None => {
                    send_operator(
                        &tx,
                        Frame::FilePutAck {
                            request_id,
                            ok: false,
                            message: format!("no connected client with id {}", client_id),
                        },
                    )
                    .await;
                }
                Some(session) => {
                    tracing::info!(
                        "operator {} uploads {} bytes to client {}",
                        peer,
                        size,
                        client_id
                    );
                    let result = start_pending(
                        &session,
                        PendingKind::FilePut,
                        operator_id,
                        &tx,
                        &op_state,
                        request_id,
                        None,
                        |wire_id| Frame::FilePut {
                            request_id: wire_id,
                            client_id,
                            path,
                            size,
                            sha256,
                        },
                    )
                    .await;
                    match result {
                        Ok(wire_id) => {
                            op_state
                                .uploads
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .insert(request_id, (session, wire_id));
                        }
                        Err(message) => {
                            send_operator(
                                &tx,
                                Frame::FilePutAck {
                                    request_id,
                                    ok: false,
                                    message: trunc_msg(&message),
                                },
                            )
                            .await;
                        }
                    }
                }
            },
            Frame::FileData { request_id, data } => {
                let target = op_state
                    .uploads
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(&request_id)
                    .cloned();
                if let Some((session, wire_id)) = target {
                    touch_pending(&session, PendingKind::FilePut, wire_id).await;
                    match session
                        .tx
                        .send_data_timeout(
                            Frame::FileData {
                                request_id: wire_id,
                                data,
                            },
                            RELAY_WAIT,
                        )
                        .await
                    {
                        Ok(()) => {}
                        Err(_) => {
                            // Client stuck past RELAY_WAIT / gone:
                            // close the transfer, clean routing,
                            // tell both sides.
                            tracing::warn!(
                                "upload {} to client {} closed: client too slow",
                                request_id,
                                session.id
                            );
                            op_state.remove_upload(request_id);
                            session.pending.lock().await.retain(|(_, k, wire), _| {
                                !(*k == PendingKind::FilePut && *wire == wire_id)
                            });
                            let client_tx = session.tx.clone();
                            tokio::spawn(async move {
                                let _ = timeout(
                                    Duration::from_secs(2),
                                    client_tx.send_control(Frame::FileDataEnd {
                                        request_id: wire_id,
                                    }),
                                )
                                .await;
                            });
                            send_operator(
                                &tx,
                                Frame::FileResult {
                                    request_id,
                                    ok: false,
                                    message: "upload closed: client too slow".to_string(),
                                },
                            )
                            .await;
                        }
                    }
                }
            }
            Frame::FileDataEnd { request_id } => {
                let target = op_state
                    .uploads
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&request_id);
                if let Some((session, wire_id)) = target {
                    touch_pending(&session, PendingKind::FilePut, wire_id).await;
                    // Ordered behind queued FileData; bounded wait
                    // for capacity, then the control channel still
                    // gets the end marker through so the client
                    // cleans up.
                    if session
                        .tx
                        .send_data_timeout(
                            Frame::FileDataEnd {
                                request_id: wire_id,
                            },
                            RELAY_WAIT,
                        )
                        .await
                        .is_err()
                    {
                        let client_tx = session.tx.clone();
                        tokio::spawn(async move {
                            let _ = timeout(
                                Duration::from_secs(2),
                                client_tx.send_control(Frame::FileDataEnd {
                                    request_id: wire_id,
                                }),
                            )
                            .await;
                        });
                    }
                }
            }
            Frame::DesktopStart {
                session_id,
                client_id,
                fps,
                quality,
                format,
            } => match hub.get(client_id).await {
                None => {
                    send_operator(
                        &tx,
                        Frame::DesktopStartAck {
                            session_id,
                            ok: false,
                            message: format!("no connected client with id {}", client_id),
                            width: 0,
                            height: 0,
                        },
                    )
                    .await;
                }
                Some(session) => {
                    tracing::info!(
                        "operator {} starts desktop on client {} (session {}, {} fps)",
                        peer,
                        client_id,
                        session_id,
                        fps
                    );
                    let result = start_pending(
                        &session,
                        PendingKind::Desktop,
                        operator_id,
                        &tx,
                        &op_state,
                        session_id,
                        None,
                        |wire_id| Frame::DesktopStart {
                            session_id: wire_id,
                            client_id,
                            fps,
                            quality,
                            format,
                        },
                    )
                    .await;
                    match result {
                        Ok(wire_id) => {
                            op_state
                                .desktop_sessions
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .insert(session_id, (session, wire_id));
                        }
                        Err(message) => {
                            send_operator(
                                &tx,
                                Frame::DesktopStartAck {
                                    session_id,
                                    ok: false,
                                    message: trunc_msg(&message),
                                    width: 0,
                                    height: 0,
                                },
                            )
                            .await;
                        }
                    }
                }
            },
            Frame::DesktopInput {
                session_id,
                kind,
                x,
                y,
                key,
                pressed,
            } => {
                let target = op_state
                    .desktop_sessions
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(&session_id)
                    .cloned();
                if let Some((session, wire_id)) = target {
                    touch_pending(&session, PendingKind::Desktop, wire_id).await;
                    // Input is droppable under pressure (mouse moves
                    // especially); never block the operator loop.
                    let _ = session.tx.try_send_control(Frame::DesktopInput {
                        session_id: wire_id,
                        kind,
                        x,
                        y,
                        key,
                        pressed,
                    });
                }
            }
            Frame::DesktopKeyframeRequest {
                session_id,
                last_good_seq,
            } => {
                let target = op_state
                    .desktop_sessions
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(&session_id)
                    .cloned();
                if let Some((session, wire_id)) = target {
                    touch_pending(&session, PendingKind::Desktop, wire_id).await;
                    // Droppable like input: the operator
                    // re-requests while desynchronised and
                    // keyframes also arrive periodically.
                    let _ = session.tx.try_send_control(Frame::DesktopKeyframeRequest {
                        session_id: wire_id,
                        last_good_seq,
                    });
                }
            }
            Frame::DesktopStop { session_id } => {
                let target = op_state
                    .desktop_sessions
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&session_id);
                if let Some((session, wire_id)) = target {
                    session.pending.lock().await.retain(|(_, k, wire), _| {
                        !(*k == PendingKind::Desktop && *wire == wire_id)
                    });
                    let client_tx = session.tx.clone();
                    tokio::spawn(async move {
                        let _ = timeout(
                            Duration::from_secs(2),
                            client_tx.send_control(Frame::DesktopStop {
                                session_id: wire_id,
                            }),
                        )
                        .await;
                    });
                    tracing::info!(
                        "operator {} stops desktop session {} on client {}",
                        peer,
                        session_id,
                        session.id
                    );
                }
            }
            Frame::DesktopMonitorsRequest {
                request_id,
                client_id,
            } => match hub.get(client_id).await {
                None => {
                    send_operator(
                        &tx,
                        Frame::DesktopMonitors {
                            request_id,
                            ok: false,
                            message: format!("no connected client with id {}", client_id),
                            monitors: Vec::new(),
                        },
                    )
                    .await;
                }
                Some(session) => {
                    let result = start_pending(
                        &session,
                        PendingKind::DesktopMonitors,
                        operator_id,
                        &tx,
                        &op_state,
                        request_id,
                        None,
                        |wire_id| Frame::DesktopMonitorsRequest {
                            request_id: wire_id,
                            client_id,
                        },
                    )
                    .await;
                    if let Err(message) = result {
                        send_operator(
                            &tx,
                            Frame::DesktopMonitors {
                                request_id,
                                ok: false,
                                message: trunc_msg(&message),
                                monitors: Vec::new(),
                            },
                        )
                        .await;
                    }
                }
            },
            Frame::DesktopSelectMonitor {
                session_id,
                monitor,
            } => {
                let target = op_state
                    .desktop_sessions
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(&session_id)
                    .cloned();
                if let Some((session, wire_id)) = target {
                    touch_pending(&session, PendingKind::Desktop, wire_id).await;
                    // Droppable like input: the operator sees no
                    // ack, reports it, and can select again; the
                    // session keeps its current canvas meanwhile.
                    let _ = session.tx.try_send_control(Frame::DesktopSelectMonitor {
                        session_id: wire_id,
                        monitor,
                    });
                }
            }
            Frame::ClipboardSyncStart {
                session_id,
                client_id,
            } => match hub.get(client_id).await {
                None => {
                    send_operator(
                        &tx,
                        Frame::ClipboardSyncState {
                            session_id,
                            enabled: false,
                            message: format!("no connected client with id {}", client_id),
                        },
                    )
                    .await;
                }
                Some(session) => {
                    tracing::info!(
                        "operator {} starts clipboard sync on client {} (session {})",
                        peer,
                        client_id,
                        session_id
                    );
                    let result = start_pending(
                        &session,
                        PendingKind::Clipboard,
                        operator_id,
                        &tx,
                        &op_state,
                        session_id,
                        None,
                        |wire_id| Frame::ClipboardSyncState {
                            session_id: wire_id,
                            enabled: true,
                            message: String::new(),
                        },
                    )
                    .await;
                    match result {
                        Ok(wire_id) => {
                            op_state
                                .clipboard_sessions
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .insert(session_id, (session, wire_id));
                        }
                        Err(message) => {
                            send_operator(
                                &tx,
                                Frame::ClipboardSyncState {
                                    session_id,
                                    enabled: false,
                                    message: trunc_msg(&message),
                                },
                            )
                            .await;
                        }
                    }
                }
            },
            Frame::ClipboardSyncState {
                session_id,
                enabled,
                ..
            } => {
                if enabled {
                    // Enabling goes through ClipboardSyncStart so
                    // the server can allocate routing state; a
                    // bare enabled=true has nowhere to go.
                    tracing::info!(
                        "operator {} sent clipboard enable without start (session {}); ignored",
                        peer,
                        session_id
                    );
                } else {
                    let target = op_state
                        .clipboard_sessions
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .remove(&session_id);
                    if let Some((session, wire_id)) = target {
                        session.pending.lock().await.retain(|(_, k, wire), _| {
                            !(*k == PendingKind::Clipboard && *wire == wire_id)
                        });
                        let client_tx = session.tx.clone();
                        tokio::spawn(async move {
                            let _ = timeout(
                                Duration::from_secs(2),
                                client_tx.send_control(Frame::ClipboardSyncState {
                                    session_id: wire_id,
                                    enabled: false,
                                    message: String::new(),
                                }),
                            )
                            .await;
                        });
                        tracing::info!(
                            "operator {} stops clipboard sync session {} on client {}",
                            peer,
                            session_id,
                            session.id
                        );
                    }
                }
            }
            Frame::ClipboardSet { session_id, data } => {
                let target = op_state
                    .clipboard_sessions
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(&session_id)
                    .cloned();
                if let Some((session, wire_id)) = target {
                    touch_pending(&session, PendingKind::Clipboard, wire_id).await;
                    // Control channel: clipboard text must stay
                    // ordered with the state frames around it.
                    // Bounded wait; a wedged client drops this
                    // update, the next copy supersedes it.
                    let _ = timeout(
                        Duration::from_secs(5),
                        session.tx.send_control(Frame::ClipboardSet {
                            session_id: wire_id,
                            data,
                        }),
                    )
                    .await;
                }
            }
            Frame::P2pRequest {
                request_id,
                client_id,
                public_key,
                candidates,
            } => {
                // Signalling only: mint the one-time session +
                // token, forward the offer, forget everything
                // once the answer goes back. The data plane
                // never touches the server.
                let refuse = |message: &str| Frame::P2pAnswer {
                    session_id: [0u8; 16],
                    request_id,
                    ok: false,
                    token: [0u8; 32],
                    public_key: [0u8; 32],
                    candidates: Vec::new(),
                    message: message.to_string(),
                };
                let parsed = crate::p2p::parse_candidates(&candidates);
                match hub.get(client_id).await {
                    None => {
                        send_operator(
                            &tx,
                            refuse(&format!("no connected client with id {}", client_id)),
                        )
                        .await;
                    }
                    Some(_) if parsed.is_empty() => {
                        send_operator(&tx, refuse("no usable p2p candidates")).await;
                    }
                    Some(session) => {
                        let mut session_id = [0u8; 16];
                        let mut token = [0u8; 32];
                        let minted = crate::p2p::random_bytes(&mut session_id)
                            .and_then(|_| crate::p2p::random_bytes(&mut token));
                        if minted.is_err() {
                            send_operator(&tx, refuse("server RNG unavailable")).await;
                            continue;
                        }
                        let over_cap = {
                            let mut pending = hub.p2p_pending.lock().await;
                            pending.retain(|_, p| p.expires > Instant::now());
                            let mine = pending
                                .values()
                                .filter(|p| p.operator_id == operator_id)
                                .count();
                            let theirs = pending
                                .values()
                                .filter(|p| p.client_id == client_id)
                                .count();
                            if mine >= MAX_P2P_PENDING || theirs >= MAX_P2P_PENDING {
                                true
                            } else {
                                pending.insert(
                                    session_id,
                                    P2pPending {
                                        operator_id,
                                        operator_tx: tx.clone(),
                                        request_id,
                                        client_id,
                                        token,
                                        expires: Instant::now()
                                            + Duration::from_secs(
                                                crate::p2p::SIGNAL_TTL_SECS as u64,
                                            ),
                                    },
                                );
                                false
                            }
                        };
                        if over_cap {
                            send_operator(&tx, refuse("too many pending p2p requests")).await;
                            continue;
                        }
                        let offer_candidates = crate::p2p::format_candidates(
                            &crate::p2p::with_observed(&parsed, peer.ip()),
                        );
                        tracing::info!(
                            "operator {} requests p2p direct link to client {}",
                            peer,
                            client_id
                        );
                        let sent = timeout(
                            Duration::from_secs(5),
                            session.tx.send_control(Frame::P2pOffer {
                                session_id,
                                token,
                                ttl_secs: crate::p2p::SIGNAL_TTL_SECS,
                                public_key,
                                candidates: offer_candidates,
                            }),
                        )
                        .await
                        .map(|r| r.is_ok())
                        .unwrap_or(false);
                        if !sent {
                            hub.p2p_pending.lock().await.remove(&session_id);
                            send_operator(&tx, refuse("client unreachable")).await;
                        }
                    }
                }
            }
            Frame::Ping => {
                let tx2 = tx.clone();
                tokio::spawn(async move {
                    let _ = timeout(Duration::from_secs(5), tx2.send_control(Frame::Pong)).await;
                });
            }
            Frame::Pong => {}
            Frame::Unknown { ty, .. } => {
                tracing::info!(
                    "operator {} sent unknown frame type {:#04x}; ignored",
                    peer,
                    ty
                );
            }
            other => {
                tracing::info!("operator {} sent unexpected frame: {:?}", peer, other);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{read_frame, write_frame};

    const CLIENT_TOKEN: &str = "client-token-for-tests-0123456789abcdef";
    const OPERATOR_TOKEN: &str = "operator-token-for-tests-0123456789abc";

    fn test_options(listen: SocketAddr) -> ServerOptions {
        // Unique cert dir per call: the generated identity must
        // never land in the repo working tree.
        let cert_dir = std::env::temp_dir().join(format!(
            "yuanqi-server-test-{}-{}",
            std::process::id(),
            crate::client::random_suffix()
        ));
        ServerOptions {
            listen,
            client_token: Some(CLIENT_TOKEN.to_string()),
            operator_token: Some(OPERATOR_TOKEN.to_string()),
            bind_host: "127.0.0.1".parse().unwrap(),
            allow_privileged_ports: false,
            client_tokens: HashMap::new(),
            client_ports: HashMap::new(),
            tls: ServerTlsOptions {
                cert_dir: Some(cert_dir),
                ..Default::default()
            },
            ..Default::default()
        }
    }

    #[test]
    fn credentials_split_and_distinct() {
        let mut opts = test_options("127.0.0.1:0".parse().unwrap());
        let creds = Credentials::build(&opts).unwrap();
        assert_eq!(
            creds.match_token(CLIENT_TOKEN),
            Some(Credential::ClientShared)
        );
        assert_eq!(
            creds.match_token(OPERATOR_TOKEN),
            Some(Credential::Operator)
        );
        assert_eq!(
            creds.match_token("wrong-token-that-is-long-enough-123456"),
            None
        );
        // Equal tokens refused.
        opts.operator_token = Some(CLIENT_TOKEN.to_string());
        assert!(Credentials::build(&opts).is_err());
        // Short token refused.
        opts.operator_token = Some("short".to_string());
        assert!(Credentials::build(&opts).is_err());
        // Per-client token binds the name.
        opts.operator_token = None;
        opts.client_tokens.insert(
            "office".to_string(),
            "per-client-token-for-tests-012345678".to_string(),
        );
        let creds = Credentials::build(&opts).unwrap();
        assert_eq!(
            creds.match_token("per-client-token-for-tests-012345678"),
            Some(Credential::ClientNamed("office".to_string()))
        );
        assert!(!creds.has_operator());
        // Shared client token no longer authenticates once per-client
        // tokens exist.
        assert_eq!(creds.match_token(CLIENT_TOKEN), None);
    }

    #[test]
    fn single_token_mode_and_no_operator() {
        // Only the shared token: Shared credential, operator on.
        let mut opts = test_options("127.0.0.1:0".parse().unwrap());
        opts.operator_token = None;
        let creds = Credentials::build(&opts).unwrap();
        assert!(creds.single_token);
        assert!(creds.has_operator());
        assert_eq!(creds.match_token(CLIENT_TOKEN), Some(Credential::Shared));
        // --no-operator: forward-only, back to client-only.
        opts.operator_disabled = true;
        let creds = Credentials::build(&opts).unwrap();
        assert!(!creds.single_token);
        assert!(!creds.has_operator());
        assert_eq!(
            creds.match_token(CLIENT_TOKEN),
            Some(Credential::ClientShared)
        );
        // --no-operator plus an operator token is a contradiction.
        opts.operator_token = Some(OPERATOR_TOKEN.to_string());
        assert!(Credentials::build(&opts).is_err());
        // Per-client tokens never enable single-token mode.
        let mut opts = test_options("127.0.0.1:0".parse().unwrap());
        opts.operator_token = None;
        opts.client_tokens.insert(
            "office".to_string(),
            "per-client-token-for-tests-012345678".to_string(),
        );
        let creds = Credentials::build(&opts).unwrap();
        assert!(!creds.single_token);
        assert!(!creds.has_operator());
    }

    #[test]
    fn dashboard_false_disables_unconditionally() {
        // Stale listen/token left in the file must not resurrect
        // a dashboard the operator explicitly turned off.
        assert!(
            dashboard_from_parts(Some(false), Some("127.0.0.1:7500"), Some("d".repeat(32)),)
                .unwrap()
                .is_none()
        );
        assert!(dashboard_from_parts(Some(false), None, None)
            .unwrap()
            .is_none());
        // Without the explicit false, a token alone still enables.
        assert!(dashboard_from_parts(None, None, Some("d".repeat(32)))
            .unwrap()
            .is_some());
    }

    #[test]
    fn shared_token_with_per_name_rules_refused() {
        // Each per-name rule kind under the shared token: refused.
        for mutate in [
            (|o: &mut ServerOptions| {
                o.client_ports.insert("office".to_string(), vec![8080]);
            }) as fn(&mut ServerOptions),
            |o: &mut ServerOptions| {
                o.client_domains
                    .insert("office".to_string(), vec!["app.example.com".to_string()]);
            },
            |o: &mut ServerOptions| {
                o.client_rates.insert("office".to_string(), 1024);
            },
        ] {
            let mut opts = test_options("127.0.0.1:0".parse().unwrap());
            mutate(&mut opts);
            let err = Credentials::build(&opts).err().expect("must refuse");
            assert!(err.to_string().contains("per-client tokens"), "{}", err);
        }
        // With a per-client token binding the name, rules are fine.
        let mut opts = test_options("127.0.0.1:0".parse().unwrap());
        opts.client_tokens.insert(
            "office".to_string(),
            "per-client-token-for-tests-012345678".to_string(),
        );
        opts.client_ports.insert("office".to_string(), vec![8080]);
        assert!(Credentials::build(&opts).is_ok());
        // Reload path: introducing rules under shared auth is
        // refused by check_live_config too.
        let opts = test_options("127.0.0.1:0".parse().unwrap());
        let creds = Credentials::build(&opts).unwrap();
        let mut live = LiveConfig::from_options(&opts);
        live.client_rates.insert("office".to_string(), 1024);
        assert!(creds.check_live_config(&live).is_err());
    }

    #[test]
    fn dashboard_token_must_differ_from_credentials() {
        // At startup, against each credential kind.
        for dup in [CLIENT_TOKEN, OPERATOR_TOKEN] {
            let mut opts = test_options("127.0.0.1:0".parse().unwrap());
            opts.dashboard = Some(DashboardOptions {
                listen: "127.0.0.1:7500".parse().unwrap(),
                token: Some(dup.to_string()),
            });
            assert!(Credentials::build(&opts).is_err(), "dup {:?}", dup);
        }
        let mut opts = test_options("127.0.0.1:0".parse().unwrap());
        opts.client_tokens.insert(
            "office".to_string(),
            "per-client-token-for-tests-012345678".to_string(),
        );
        opts.dashboard = Some(DashboardOptions {
            listen: "127.0.0.1:7500".parse().unwrap(),
            token: Some("per-client-token-for-tests-012345678".to_string()),
        });
        assert!(Credentials::build(&opts).is_err());
        // A distinct dashboard token is fine, and re-checking the
        // same live config (reload with no change) still passes:
        // the dashboard token is not in credential_digests.
        let mut opts = test_options("127.0.0.1:0".parse().unwrap());
        opts.dashboard = Some(DashboardOptions {
            listen: "127.0.0.1:7500".parse().unwrap(),
            token: Some("dashboard-token-for-tests-0123456789".to_string()),
        });
        let creds = Credentials::build(&opts).unwrap();
        let live = LiveConfig::from_options(&opts);
        assert!(creds.check_live_config(&live).is_ok());
        // Reload introducing a dashboard token equal to the
        // operator token is refused.
        let mut live = LiveConfig::from_options(&opts);
        live.dashboard = Some(DashboardOptions {
            listen: "127.0.0.1:7500".parse().unwrap(),
            token: Some(OPERATOR_TOKEN.to_string()),
        });
        assert!(creds.check_live_config(&live).is_err());
    }

    #[test]
    fn reload_deleting_credential_or_mtls_key_refused() {
        let mut opts = test_options("127.0.0.1:0".parse().unwrap());
        opts.tls.client_ca = Some(PathBuf::from("ca.pem"));
        let mut baseline = ReloadBaseline::from_options(&opts);
        let full: FileConfig = toml::from_str(&format!(
            "[server]\nlisten = \"127.0.0.1:0\"\ntoken = \"{}\"\n\
             operator_token = \"{}\"\ntls_client_ca = \"ca.pem\"\n",
            CLIENT_TOKEN, OPERATOR_TOKEN
        ))
        .unwrap();
        baseline.note_file_presence(&full);
        assert!(baseline.check_file(&full).is_ok());
        // Deleting each credential/mTLS key is a rejected removal
        // that names the restart requirement.
        for text in [
            format!(
                "[server]\noperator_token = \"{}\"\ntls_client_ca = \"ca.pem\"\n",
                OPERATOR_TOKEN
            ),
            format!(
                "[server]\ntoken = \"{}\"\ntls_client_ca = \"ca.pem\"\n",
                CLIENT_TOKEN
            ),
            format!(
                "[server]\ntoken = \"{}\"\noperator_token = \"{}\"\n",
                CLIENT_TOKEN, OPERATOR_TOKEN
            ),
        ] {
            let cfg: FileConfig = toml::from_str(&text).unwrap();
            let err = baseline.check_file(&cfg).unwrap_err();
            assert!(err.to_string().contains("restart required"), "{}", err);
            assert!(err.to_string().contains("removed"), "{}", err);
        }
        // Keys that were never in the file (CLI/env supplied)
        // stay absent-tolerant.
        let cli_baseline = ReloadBaseline::from_options(&opts);
        let bare: FileConfig = toml::from_str("[server]\n").unwrap();
        assert!(cli_baseline.check_file(&bare).is_ok());
    }

    #[tokio::test]
    async fn pending_ttl_spares_established_desktop_and_long_shell() {
        let (sink, _writer) = spawn_writer(tokio::io::sink());
        let entry = |established: bool, idle_secs: u64, deadline: Option<Instant>| PendingEntry {
            operator_id: 1,
            operator_tx: sink.clone(),
            operator_state: Arc::new(OperatorState::default()),
            original_id: 1,
            last_activity: Instant::now() - Duration::from_secs(idle_secs),
            established,
            deadline,
        };
        let now = Instant::now();
        // Established desktop idle for an hour: not expired.
        assert!(!pending_expired(
            PendingKind::Desktop,
            &entry(true, 3600, None),
            now
        ));
        // Desktop still waiting for its ack past the TTL: expired.
        assert!(pending_expired(
            PendingKind::Desktop,
            &entry(false, 3600, None),
            now
        ));
        // Silent shell inside its command timeout: not expired,
        // even though idle far past the generic TTL.
        let shell_deadline = now + Duration::from_secs(600);
        assert!(!pending_expired(
            PendingKind::Shell,
            &entry(false, 3600, Some(shell_deadline)),
            now
        ));
        // Shell past its deadline: expired even if recently active.
        assert!(pending_expired(
            PendingKind::Shell,
            &entry(true, 1, Some(now - Duration::from_secs(1))),
            now
        ));
        // Lifetime mirrors the client clamp plus grace.
        assert_eq!(shell_pending_lifetime(0), Duration::from_secs(90));
        assert_eq!(shell_pending_lifetime(600), Duration::from_secs(630));
        assert_eq!(shell_pending_lifetime(999_999), Duration::from_secs(3630));
        // Ordinary requests still expire on idle TTL.
        assert!(pending_expired(
            PendingKind::FileList,
            &entry(false, 3600, None),
            now
        ));
        assert!(!pending_expired(
            PendingKind::Clipboard,
            &entry(true, 3600, None),
            now
        ));
    }

    #[test]
    fn gateway_limiter_caps_total_and_per_ip() {
        let limiter = Arc::new(ConnLimiter::new(3, 2));
        let a: IpAddr = "192.0.2.1".parse().unwrap();
        let b: IpAddr = "192.0.2.2".parse().unwrap();
        let _g1 = limiter.try_acquire(a).unwrap();
        let g2 = limiter.try_acquire(a).unwrap();
        assert!(limiter.try_acquire(a).is_none(), "per-IP cap");
        let _g3 = limiter.try_acquire(b).unwrap();
        assert!(limiter.try_acquire(b).is_none(), "total cap");
        drop(g2);
        assert!(limiter.try_acquire(b).is_some(), "slot freed on drop");
    }

    #[test]
    fn auth_limiter_backoff_and_ban() {
        let limiter = AuthLimiter::default();
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        assert_eq!(limiter.record_failure(ip), Duration::from_secs(1));
        assert_eq!(limiter.record_failure(ip), Duration::from_secs(2));
        assert_eq!(limiter.record_failure(ip), Duration::from_secs(4));
        assert!(!limiter.is_banned(ip));
        for _ in 0..7 {
            limiter.record_failure(ip);
        }
        assert!(limiter.is_banned(ip));
    }

    #[test]
    fn conn_limiter_caps() {
        let limiter = Arc::new(ConnLimiter::default());
        let ip: IpAddr = "192.0.2.2".parse().unwrap();
        let mut guards = Vec::new();
        for _ in 0..MAX_CONNECTIONS_PER_IP {
            guards.push(limiter.try_acquire(ip).expect("under cap"));
        }
        assert!(limiter.try_acquire(ip).is_none());
        guards.pop();
        assert!(limiter.try_acquire(ip).is_some());
    }

    async fn auth_and_hello(
        addr: SocketAddr,
        token: &str,
        hello: Frame,
    ) -> (
        crate::tls::ClientReadHalf,
        crate::tls::ClientWriteHalf,
        bool,
    ) {
        // Confirmed-first-use with an approving prompt and a
        // throwaway known-hosts file, like a first CLI connect.
        let known_hosts = std::env::temp_dir().join(format!(
            "yuanqi-server-test-kh-{}-{}.toml",
            std::process::id(),
            crate::client::random_suffix()
        ));
        let options = crate::tls::ClientTlsOptions {
            known_hosts: Some(known_hosts),
            prompt: Some(crate::tls::trust_prompt(|_req| async {
                crate::tls::TrustDecision::Trust
            })),
            ..Default::default()
        };
        let (stream, _peer, _info) = crate::tls::connect_tls(&addr.to_string(), &options, None)
            .await
            .unwrap();
        let (mut r, mut w) = tokio::io::split(stream);
        write_frame(
            &mut w,
            &Frame::AuthRequest {
                token: token.to_string(),
            },
        )
        .await
        .unwrap();
        let ok = match timeout(Duration::from_secs(5), read_frame(&mut r)).await {
            Ok(Ok(Some(Frame::AuthResponse { ok, .. }))) => ok,
            _ => false,
        };
        if ok {
            write_frame(&mut w, &hello).await.unwrap();
        }
        (r, w, ok)
    }

    #[tokio::test]
    async fn role_bound_to_credential_and_privileged_port_rejected() {
        // Reserve a free port, then hand it to the server.
        let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = probe.local_addr().unwrap();
        drop(probe);
        let server = tokio::spawn(run_server(test_options(addr)));
        tokio::time::sleep(Duration::from_millis(200)).await;

        // Client credential + OperatorHello: connection closed.
        let (mut r, _w, ok) = auth_and_hello(addr, CLIENT_TOKEN, Frame::OperatorHello).await;
        assert!(ok);
        let closed = timeout(Duration::from_secs(5), read_frame(&mut r)).await;
        assert!(matches!(closed, Ok(Ok(None)) | Ok(Err(_))));

        // Operator credential + ClientHello: connection closed.
        let (mut r, _w, ok) = auth_and_hello(
            addr,
            OPERATOR_TOKEN,
            Frame::ClientHello {
                name: "sneaky".to_string(),
            },
        )
        .await;
        assert!(ok);
        let closed = timeout(Duration::from_secs(5), read_frame(&mut r)).await;
        assert!(matches!(closed, Ok(Ok(None)) | Ok(Err(_))));

        // Proper client: privileged remote port rejected, port 0
        // rejected, normal port accepted.
        let (mut r, mut w, ok) = auth_and_hello(
            addr,
            CLIENT_TOKEN,
            Frame::ClientHello {
                name: "office".to_string(),
            },
        )
        .await;
        assert!(ok);
        for (port, expect_ok) in [(80u16, false), (0u16, false)] {
            write_frame(
                &mut w,
                &Frame::RegisterForward {
                    remote_port: port,
                    local_host: "127.0.0.1".to_string(),
                    local_port: 9,
                },
            )
            .await
            .unwrap();
            match timeout(Duration::from_secs(5), read_frame(&mut r)).await {
                Ok(Ok(Some(Frame::ForwardAck {
                    remote_port, ok, ..
                }))) => {
                    assert_eq!(remote_port, port);
                    assert_eq!(ok, expect_ok);
                }
                other => panic!("expected ForwardAck, got {:?}", other),
            }
        }
        server.abort();
    }

    #[tokio::test]
    async fn plaintext_handshake_failures_count_toward_ban() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = probe.local_addr().unwrap();
        drop(probe);
        let server = tokio::spawn(run_server(test_options(addr)));
        tokio::time::sleep(Duration::from_millis(200)).await;
        // Ten plaintext attempts: each is rejected at the TLS
        // handshake and recorded as an auth failure.
        for _ in 0..AUTH_BAN_THRESHOLD {
            let mut plain = TcpStream::connect(addr).await.unwrap();
            plain.write_all(b"\x00\x00\x00\x05\x01junk").await.unwrap();
            let mut buf = [0u8; 64];
            let _ = timeout(Duration::from_secs(5), plain.read(&mut buf)).await;
            drop(plain);
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        // Now even a well-formed TLS client from this IP is refused
        // (banned), before any auth exchange.
        let known_hosts = std::env::temp_dir().join(format!(
            "yuanqi-server-test-kh-{}-{}.toml",
            std::process::id(),
            crate::client::random_suffix()
        ));
        let options = crate::tls::ClientTlsOptions {
            known_hosts: Some(known_hosts),
            prompt: Some(crate::tls::trust_prompt(|_req| async {
                crate::tls::TrustDecision::Trust
            })),
            ..Default::default()
        };
        let result = crate::tls::connect_tls(&addr.to_string(), &options, None).await;
        assert!(result.is_err(), "banned IP must be refused");
        server.abort();
    }
}
