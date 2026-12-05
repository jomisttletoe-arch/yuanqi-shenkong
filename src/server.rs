//! Server side of 元启深空.
//!
//! The server listens for control connections and, for each
//! registered forward, listens on a public port. Every connection
//! that arrives on a public port is multiplexed over the owning
//! client's control connection as a numbered stream.
//!
//! Credentials are split by role: the client token authenticates
//! tunnel clients, the operator token authenticates operators, and
//! the role is bound to whichever credential matched — a client
//! credential cannot become an operator by sending OperatorHello.
//! Optional per-client tokens bind a client name to its own
//! credential. When no operator token is configured, operator
//! connections are rejected.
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

use crate::config::{sanitize_for_log, validate_token, Forward};
use crate::protocol::{read_frame, read_frame_limited, ClientInfo, Frame, DATA_CHUNK_SIZE};
use crate::sink::{spawn_writer, FrameSink, SinkError, RELAY_WAIT};
use crate::tls::{accept_tls, load_server_identity, ServerReadHalf, ServerTlsOptions};
use crate::stats::{format_bytes, TrafficCounters};
use anyhow::Result;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::OwnedReadHalf;
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use tokio::sync::{mpsc, Mutex, Notify};
use tokio::task::{AbortHandle, JoinSet};
use tokio::time::timeout;

/// Global concurrent control-connection cap.
pub const MAX_CONNECTIONS: usize = 1024;
/// Per-source-IP concurrent control-connection cap.
pub const MAX_CONNECTIONS_PER_IP: usize = 32;
/// Per-client registered forwards cap.
pub const MAX_FORWARDS_PER_CLIENT: usize = 64;
/// Per-client open proxied streams cap.
pub const MAX_STREAMS_PER_CLIENT: usize = 512;
/// Per-client concurrent shell runs cap.
pub const MAX_SHELL_PER_CLIENT: usize = 8;
/// Per-client concurrent file requests/transfers cap.
pub const MAX_FILE_PER_CLIENT: usize = 8;
/// Per-client concurrent desktop sessions cap.
pub const MAX_DESKTOP_PER_CLIENT: usize = 4;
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
}

impl std::fmt::Debug for ServerOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerOptions")
            .field("listen", &self.listen)
            .field("client_token", &self.client_token.as_ref().map(|_| "<redacted>"))
            .field("operator_token", &self.operator_token.as_ref().map(|_| "<redacted>"))
            .field("bind_host", &self.bind_host)
            .field("allow_privileged_ports", &self.allow_privileged_ports)
            .field("client_tokens", &format_args!("<{} entries>", self.client_tokens.len()))
            .field("client_ports", &self.client_ports)
            .field("tls", &self.tls)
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
        }
    }
}

/// Which credential a peer presented; determines its role.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Credential {
    ClientShared,
    ClientNamed(String),
    Operator,
}

struct Credentials {
    entries: Vec<([u8; 32], Credential)>,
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
        if let Some(token) = &opts.client_token {
            // When per-client tokens are configured the shared token
            // no longer authenticates anyone; it is still validated
            // and must differ from the other tokens.
            let cred = if opts.client_tokens.is_empty() {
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
                anyhow::bail!("client_ports for {:?} contains port 0", sanitize_for_log(name));
            }
        }
        Ok(Credentials { entries })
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
        self.entries.iter().any(|(_, c)| *c == Credential::Operator)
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
                    || e.failures.iter().any(|t| now.duration_since(*t) < AUTH_BAN_WINDOW)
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
                || e.failures.iter().any(|t| now.duration_since(*t) < AUTH_BAN_WINDOW)
        });
    }
}

/// Global + per-IP concurrent connection caps.
#[derive(Default)]
struct ConnLimiter {
    inner: StdMutex<(usize, HashMap<IpAddr, usize>)>,
}

struct ConnGuard {
    limiter: Arc<ConnLimiter>,
    ip: IpAddr,
}

impl ConnLimiter {
    fn try_acquire(self: &Arc<Self>, ip: IpAddr) -> Option<ConnGuard> {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let per_ip = inner.1.get(&ip).copied().unwrap_or(0);
        if inner.0 >= MAX_CONNECTIONS || per_ip >= MAX_CONNECTIONS_PER_IP {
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
}

impl PendingKind {
    fn is_file(self) -> bool {
        matches!(self, PendingKind::FileList | PendingKind::FileGet | PendingKind::FilePut)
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
}

impl StreamHandle {
    fn new(queue: mpsc::Sender<StreamMsg>) -> Self {
        StreamHandle {
            queue,
            state: StdMutex::new(StreamState::default()),
            pump: StdMutex::new(None),
            writer: StdMutex::new(None),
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

/// Per-client session state, shared by the tasks serving one client.
struct Session {
    id: u32,
    name: String,
    tx: FrameSink,
    peer: SocketAddr,
    registry: Mutex<HashMap<u32, Arc<StreamHandle>>>,
    forwards: Mutex<HashMap<u16, AbortHandle>>,
    pending: Mutex<HashMap<PendingKey, PendingEntry>>,
    next_stream_id: AtomicU32,
    next_wire_id: AtomicU32,
    tasks: Mutex<JoinSet<()>>,
    closed: AtomicBool,
    shutdown_notify: Notify,
    allowed_ports: Option<Vec<u16>>,
}

impl Session {
    fn new(
        id: u32,
        name: String,
        tx: FrameSink,
        peer: SocketAddr,
        allowed_ports: Option<Vec<u16>>,
    ) -> Self {
        Session {
            id,
            name,
            tx,
            peer,
            registry: Mutex::new(HashMap::new()),
            forwards: Mutex::new(HashMap::new()),
            pending: Mutex::new(HashMap::new()),
            next_stream_id: AtomicU32::new(random_u32()),
            next_wire_id: AtomicU32::new(random_u32()),
            tasks: Mutex::new(JoinSet::new()),
            closed: AtomicBool::new(false),
            shutdown_notify: Notify::new(),
            allowed_ports,
        }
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
    fn alloc_wire_id(
        &self,
        pending: &HashMap<PendingKey, PendingEntry>,
        kind: PendingKind,
    ) -> u32 {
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

    /// Full teardown: stop listeners and streams, notify operators
    /// with pending requests, abort every session task. Idempotent.
    async fn shutdown(&self) {
        if self.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        self.shutdown_notify.notify_waiters();
        self.tx.close();
        {
            let mut forwards = self.forwards.lock().await;
            for (_, handle) in forwards.drain() {
                handle.abort();
            }
        }
        {
            let mut registry = self.registry.lock().await;
            for (_, handle) in registry.drain() {
                handle.state.lock().unwrap_or_else(|e| e.into_inner()).closed = true;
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
            let frame = pending_error_frame(kind, entry.original_id, entry.established, "client disconnected");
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
    }
}

/// Registry of connected tunnel clients.
struct Hub {
    clients: Mutex<HashMap<u32, Arc<Session>>>,
    next_client_id: AtomicU32,
    next_operator_id: AtomicU32,
}

impl Hub {
    fn new() -> Self {
        Hub {
            clients: Mutex::new(HashMap::new()),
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
        let clients: Vec<Arc<Session>> =
            self.clients.lock().await.values().cloned().collect();
        for session in clients {
            let desktop_wire_ids: Vec<u32> = {
                let mut pending = session.pending.lock().await;
                let mut stops = Vec::new();
                pending.retain(|(op, kind, wire), _| {
                    if *op == operator_id {
                        if *kind == PendingKind::Desktop {
                            stops.push(*wire);
                        }
                        false
                    } else {
                        true
                    }
                });
                stops
            };
            for wire_id in desktop_wire_ids {
                let tx = session.tx.clone();
                tokio::spawn(async move {
                    let _ = timeout(
                        Duration::from_secs(2),
                        tx.send_control(Frame::DesktopStop { session_id: wire_id }),
                    )
                    .await;
                });
                tracing::info!(
                    "desktop session {} on client {} stopped (operator disconnected)",
                    wire_id,
                    session.id
                );
            }
        }
    }

    /// Expire pending requests idle longer than the TTL.
    async fn sweep_pending_ttl(&self) {
        let clients: Vec<Arc<Session>> =
            self.clients.lock().await.values().cloned().collect();
        for session in clients {
            let expired: Vec<(PendingKey, PendingEntry)> = {
                let mut pending = session.pending.lock().await;
                let now = Instant::now();
                let keys: Vec<PendingKey> = pending
                    .iter()
                    .filter(|(_, e)| now.duration_since(e.last_activity) > PENDING_TTL)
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
                            tx.send_control(Frame::DesktopStop { session_id: wire_id }),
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
    allow_privileged_ports: bool,
    client_ports: HashMap<String, Vec<u16>>,
    auth_limiter: Arc<AuthLimiter>,
    conn_limiter: Arc<ConnLimiter>,
    hub: Arc<Hub>,
    /// Process-wide traffic total; each connection counts into a
    /// child of this (see `handle_connection`).
    traffic_total: Arc<TrafficCounters>,
    /// TLS acceptor for control connections.
    tls_acceptor: TlsAcceptor,
    /// mTLS required (`--tls-client-ca` configured): the acceptor
    /// verifies a client certificate during the handshake.
    mtls_required: bool,
}

/// Run the server until the process is stopped.
pub async fn run_server(opts: ServerOptions) -> Result<()> {
    let credentials = Credentials::build(&opts)?;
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
    let state = Arc::new(ServerState {
        credentials,
        bind_host: opts.bind_host,
        allow_privileged_ports: opts.allow_privileged_ports,
        client_ports: opts.client_ports.clone(),
        auth_limiter: Arc::new(AuthLimiter::default()),
        conn_limiter: Arc::new(ConnLimiter::default()),
        hub: Arc::new(Hub::new()),
        traffic_total: TrafficCounters::new(),
        mtls_required: identity.client_auth_required,
        tls_acceptor: identity.acceptor,
    });
    tracing::info!("server listening for TLS clients on {}", opts.listen);
    tracing::info!("forwarded ports will bind on {}", opts.bind_host);
    if state.credentials.has_operator() {
        tracing::info!("operator connections enabled (operator token configured)");
    } else {
        tracing::warn!(
            "no operator token configured: operator connections will be rejected"
        );
    }

    // Pending-request TTL sweep + auth limiter pruning.
    {
        let state = state.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(30));
            loop {
                tick.tick().await;
                state.hub.sweep_pending_ttl().await;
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
    if timeout(Duration::from_secs(5), &mut *writer_task).await.is_err() {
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
        (Credential::ClientShared, Frame::ClientHello { name }) => {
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
        (Credential::Operator, Frame::OperatorHello) => {
            let operator_id = state.hub.alloc_operator_id();
            tracing::info!("operator {} connected from {}", operator_id, peer);
            let ping_task = spawn_ping(sink.clone());
            run_operator_loop(
                &mut reader,
                sink.clone(),
                state.clone(),
                operator_id,
                peer,
            )
            .await;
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
    let allowed_ports = state.client_ports.get(&name).cloned();
    let session = Arc::new(Session::new(id, name, sink.clone(), peer, allowed_ports));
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
        old.shutdown().await;
    }
    let ping_task = spawn_ping(sink.clone());
    run_tunnel_loop(&mut reader, session.clone(), state.clone()).await;
    ping_task.abort();
    state.hub.unregister(id).await;
    session.shutdown().await;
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
        | Frame::DesktopStop { session_id } => *session_id = original_id,
        Frame::FileListResult { request_id, .. }
        | Frame::FileGetMeta { request_id, .. }
        | Frame::FileData { request_id, .. }
        | Frame::FileDataEnd { request_id }
        | Frame::FilePutAck { request_id, .. }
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
    );
    if terminal_cleanup {
        cleanup_operator_routing(kind, &entry);
    }

    match &frame {
        Frame::DesktopFrame { .. } => {
            entry.operator_tx.send_desktop(frame);
        }
        Frame::ShellOutput { .. }
        | Frame::FileData { .. }
        | Frame::ShellExit { .. }
        | Frame::FileDataEnd { .. } => {
            // Ordered behind earlier data: same channel. Bounded
            // wait for capacity; on Full (operator stuck past
            // RELAY_WAIT) close the transfer and notify via the
            // control channel.
            match entry
                .operator_tx
                .send_data_timeout(frame, RELAY_WAIT)
                .await
            {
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
            if timeout(Duration::from_secs(5), entry.operator_tx.send_control(frame))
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
        handle.state.lock().unwrap_or_else(|e| e.into_inner()).closed = true;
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
        if let Some(h) = handle
            .pump
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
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
            Frame::StreamData { stream_id, data } => {
                let handle = session.registry.lock().await.get(&stream_id).cloned();
                if let Some(handle) = handle {
                    // Bounded wait: a full queue backpressures the
                    // client (this dispatch loop pauses reading its
                    // control channel) instead of killing a healthy
                    // bulk stream; only a public consumer stuck past
                    // RELAY_WAIT loses the stream.
                    if timeout(RELAY_WAIT, handle.queue.send(StreamMsg::Data(data)))
                        .await
                        .map(|r| r.is_err())
                        .unwrap_or(true)
                    {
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
                        if let Some(h) = handle
                            .pump
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .take()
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
            Frame::ShellOutput { session_id, stream, data } => {
                relay_to_operator(
                    &session,
                    &[PendingKind::Shell],
                    session_id,
                    Frame::ShellOutput { session_id, stream, data },
                    false,
                )
                .await;
            }
            Frame::ShellExit { session_id, code, message } => {
                relay_to_operator(
                    &session,
                    &[PendingKind::Shell],
                    session_id,
                    Frame::ShellExit { session_id, code, message: trunc_msg(&message) },
                    true,
                )
                .await;
            }
            Frame::FileListResult { request_id, ok, message, entries } => {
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
            Frame::FileGetMeta { request_id, ok, message, size, sha256 } => {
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
            Frame::FilePutAck { request_id, ok, message } => {
                relay_to_operator(
                    &session,
                    &[PendingKind::FilePut],
                    request_id,
                    Frame::FilePutAck { request_id, ok, message: trunc_msg(&message) },
                    !ok,
                )
                .await;
            }
            Frame::FileResult { request_id, ok, message } => {
                relay_to_operator(
                    &session,
                    &[PendingKind::FilePut],
                    request_id,
                    Frame::FileResult { request_id, ok, message: trunc_msg(&message) },
                    true,
                )
                .await;
            }
            Frame::DesktopStartAck { session_id, ok, message, width, height } => {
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
            Frame::DesktopFrame { session_id, seq, width, height, format, data } => {
                relay_to_operator(
                    &session,
                    &[PendingKind::Desktop],
                    session_id,
                    Frame::DesktopFrame { session_id, seq, width, height, format, data },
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

/// Validate and bind one forward; spawn its accept loop.
async fn start_forward_listener(
    session: &Arc<Session>,
    state: &Arc<ServerState>,
    fwd: Forward,
) -> Result<()> {
    if fwd.remote_port == 0 {
        anyhow::bail!("remote port 0 is not allowed");
    }
    if fwd.local_port == 0 {
        anyhow::bail!("local port 0 is not allowed");
    }
    if fwd.local_host.is_empty() || fwd.local_host.len() > 255 {
        anyhow::bail!("bad local host");
    }
    if fwd.remote_port < 1024 && !state.allow_privileged_ports {
        anyhow::bail!(
            "remote port {} is privileged (<1024) and not allowed on this server",
            fwd.remote_port
        );
    }
    if let Some(allowed) = &session.allowed_ports {
        if !allowed.contains(&fwd.remote_port) {
            anyhow::bail!(
                "remote port {} is not in the allowlist for client {:?}",
                fwd.remote_port,
                sanitize_for_log(&session.name)
            );
        }
    }
    {
        let forwards = session.forwards.lock().await;
        if forwards.contains_key(&fwd.remote_port) {
            anyhow::bail!("remote port {} already registered by this client", fwd.remote_port);
        }
        if forwards.len() >= MAX_FORWARDS_PER_CLIENT {
            anyhow::bail!("too many forwards (max {})", MAX_FORWARDS_PER_CLIENT);
        }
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
    let remote_port = fwd.remote_port;
    let handle = session
        .spawn(accept_loop(session.clone(), listener, fwd))
        .await;
    let mut forwards = session.forwards.lock().await;
    if session.is_closed() {
        handle.abort();
        anyhow::bail!("client session closed");
    }
    forwards.insert(remote_port, handle);
    Ok(())
}

/// Accept loop for one forwarded public port.
async fn accept_loop(session: Arc<Session>, listener: TcpListener, fwd: Forward) {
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
                    fwd.remote_port,
                    consecutive_errors,
                    e
                );
                if consecutive_errors >= 10 {
                    // Listener is dead: clean up and tell the client
                    // so it does not believe the forward still works.
                    session.forwards.lock().await.remove(&fwd.remote_port);
                    let tx = session.tx.clone();
                    let remote_port = fwd.remote_port;
                    tokio::spawn(async move {
                        let _ = timeout(
                            Duration::from_secs(2),
                            tx.send_control(Frame::ForwardAck {
                                remote_port,
                                ok: false,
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
        // Allocate a stream id (skip 0 on wrap, avoid collisions)
        // and enforce the per-client stream cap.
        let (stream_id, handle, queue_rx) = {
            let mut registry = session.registry.lock().await;
            if registry.len() >= MAX_STREAMS_PER_CLIENT {
                tracing::warn!(
                    "client {} stream cap reached; refusing public connection from {}",
                    session.peer,
                    peer
                );
                drop(conn);
                continue;
            }
            let mut id = session.next_stream_id.fetch_add(1, Ordering::Relaxed);
            while id == 0 || registry.contains_key(&id) {
                id = session.next_stream_id.fetch_add(1, Ordering::Relaxed);
            }
            let (queue_tx, queue_rx) = mpsc::channel(STREAM_QUEUE_CAPACITY);
            let handle = Arc::new(StreamHandle::new(queue_tx));
            registry.insert(id, handle.clone());
            (id, handle, queue_rx)
        };
        tracing::info!(
            "client {} stream {} opened: {} -> public :{}",
            session.peer,
            stream_id,
            peer,
            fwd.remote_port
        );
        let (conn_reader, conn_writer) = conn.into_split();
        // Per-stream writer task: dispatch never writes inline.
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
        // Tell the client to dial the local service.
        let open = Frame::OpenStream {
            stream_id,
            remote_port: fwd.remote_port,
        };
        if timeout(Duration::from_secs(5), session.tx.send_control(open))
            .await
            .map(|r| r.is_err())
            .unwrap_or(true)
        {
            close_stream(&session, stream_id, false).await;
            if session.tx.is_closed() {
                return;
            }
            continue;
        }
        let pump_handle = session
            .spawn(stream_pump(session.clone(), stream_id, handle.clone(), conn_reader))
            .await;
        *handle.pump.lock().unwrap_or_else(|e| e.into_inner()) = Some(pump_handle);
    }
}

/// Pump public-socket bytes into the control channel. Awaits sink
/// capacity, so a slow client pauses reading the public socket.
async fn stream_pump(
    session: Arc<Session>,
    stream_id: u32,
    handle: Arc<StreamHandle>,
    mut conn_reader: OwnedReadHalf,
) {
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

/// Write queued stream bytes to the public socket.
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
                if conn_writer.write_all(&data).await.is_err() {
                    // Public socket gone: close the stream and tell
                    // the client. Do not abort ourselves.
                    session.registry.lock().await.remove(&stream_id);
                    handle.state.lock().unwrap_or_else(|e| e.into_inner()).closed = true;
                    if let Some(h) = handle
                        .pump
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .take()
                    {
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
    build_frame: impl FnOnce(u32) -> Frame,
) -> std::result::Result<u32, String> {
    let wire_id = {
        let mut pending = session.pending.lock().await;
        let count = pending
            .keys()
            .filter(|(_, k, _)| match kind {
                PendingKind::Shell => *k == PendingKind::Shell,
                PendingKind::Desktop => *k == PendingKind::Desktop,
                _ => k.is_file(),
            })
            .count();
        let cap = match kind {
            PendingKind::Shell => MAX_SHELL_PER_CLIENT,
            PendingKind::Desktop => MAX_DESKTOP_PER_CLIENT,
            _ => MAX_FILE_PER_CLIENT,
        };
        if count >= cap {
            return Err(format!("too many concurrent {:?} requests on that client (max {})", kind, cap));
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
            },
        );
        wire_id
    };
    let frame = build_frame(wire_id);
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
            Frame::ShellRun { session_id, client_id, shell, command, timeout_secs } => {
                match hub.get(client_id).await {
                    None => {
                        send_operator(&tx, Frame::ShellExit {
                            session_id,
                            code: -1,
                            message: format!("no connected client with id {}", client_id),
                        })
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
                            send_operator(&tx, Frame::ShellExit {
                                session_id,
                                code: -1,
                                message: trunc_msg(&message),
                            })
                            .await;
                        }
                    }
                }
            }
            Frame::FileList { request_id, client_id, path } => {
                match hub.get(client_id).await {
                    None => {
                        send_operator(&tx, Frame::FileListResult {
                            request_id,
                            ok: false,
                            message: format!("no connected client with id {}", client_id),
                            entries: Vec::new(),
                        })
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
                            |wire_id| Frame::FileList { request_id: wire_id, client_id, path },
                        )
                        .await;
                        if let Err(message) = result {
                            send_operator(&tx, Frame::FileListResult {
                                request_id,
                                ok: false,
                                message: trunc_msg(&message),
                                entries: Vec::new(),
                            })
                            .await;
                        }
                    }
                }
            }
            Frame::FileGet { request_id, client_id, path } => {
                match hub.get(client_id).await {
                    None => {
                        send_operator(&tx, Frame::FileGetMeta {
                            request_id,
                            ok: false,
                            message: format!("no connected client with id {}", client_id),
                            size: 0,
                            sha256: [0u8; 32],
                        })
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
                            |wire_id| Frame::FileGet { request_id: wire_id, client_id, path },
                        )
                        .await;
                        if let Err(message) = result {
                            send_operator(&tx, Frame::FileGetMeta {
                                request_id,
                                ok: false,
                                message: trunc_msg(&message),
                                size: 0,
                                sha256: [0u8; 32],
                            })
                            .await;
                        }
                    }
                }
            }
            Frame::FilePut { request_id, client_id, path, size, sha256 } => {
                match hub.get(client_id).await {
                    None => {
                        send_operator(&tx, Frame::FilePutAck {
                            request_id,
                            ok: false,
                            message: format!("no connected client with id {}", client_id),
                        })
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
                                send_operator(&tx, Frame::FilePutAck {
                                    request_id,
                                    ok: false,
                                    message: trunc_msg(&message),
                                })
                                .await;
                            }
                        }
                    }
                }
            }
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
                            session
                                .pending
                                .lock()
                                .await
                                .retain(|(_, k, wire), _| !(*k == PendingKind::FilePut && *wire == wire_id));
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
                            send_operator(&tx, Frame::FileResult {
                                request_id,
                                ok: false,
                                message: "upload closed: client too slow".to_string(),
                            })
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
                            Frame::FileDataEnd { request_id: wire_id },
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
            Frame::DesktopStart { session_id, client_id, fps, quality, format } => {
                match hub.get(client_id).await {
                    None => {
                        send_operator(&tx, Frame::DesktopStartAck {
                            session_id,
                            ok: false,
                            message: format!("no connected client with id {}", client_id),
                            width: 0,
                            height: 0,
                        })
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
                                send_operator(&tx, Frame::DesktopStartAck {
                                    session_id,
                                    ok: false,
                                    message: trunc_msg(&message),
                                    width: 0,
                                    height: 0,
                                })
                                .await;
                            }
                        }
                    }
                }
            }
            Frame::DesktopInput { session_id, kind, x, y, key, pressed } => {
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
                    let _ = session.tx.try_send_data(Frame::DesktopInput {
                        session_id: wire_id,
                        kind,
                        x,
                        y,
                        key,
                        pressed,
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
                    session
                        .pending
                        .lock()
                        .await
                        .retain(|(_, k, wire), _| !(*k == PendingKind::Desktop && *wire == wire_id));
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
            Frame::Ping => {
                let tx2 = tx.clone();
                tokio::spawn(async move {
                    let _ = timeout(Duration::from_secs(5), tx2.send_control(Frame::Pong)).await;
                });
            }
            Frame::Pong => {}
            Frame::Unknown { ty, .. } => {
                tracing::info!("operator {} sent unknown frame type {:#04x}; ignored", peer, ty);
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
        }
    }

    #[test]
    fn credentials_split_and_distinct() {
        let mut opts = test_options("127.0.0.1:0".parse().unwrap());
        let creds = Credentials::build(&opts).unwrap();
        assert_eq!(creds.match_token(CLIENT_TOKEN), Some(Credential::ClientShared));
        assert_eq!(creds.match_token(OPERATOR_TOKEN), Some(Credential::Operator));
        assert_eq!(creds.match_token("wrong-token-that-is-long-enough-123456"), None);
        // Equal tokens refused.
        opts.operator_token = Some(CLIENT_TOKEN.to_string());
        assert!(Credentials::build(&opts).is_err());
        // Short token refused.
        opts.operator_token = Some("short".to_string());
        assert!(Credentials::build(&opts).is_err());
        // Per-client token binds the name.
        opts.operator_token = None;
        opts.client_tokens
            .insert("office".to_string(), "per-client-token-for-tests-012345678".to_string());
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
        let (stream, _peer, _info) =
            crate::tls::connect_tls(&addr.to_string(), &options, None)
                .await
                .unwrap();
        let (mut r, mut w) = tokio::io::split(stream);
        write_frame(&mut w, &Frame::AuthRequest { token: token.to_string() })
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
            Frame::ClientHello { name: "sneaky".to_string() },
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
            Frame::ClientHello { name: "office".to_string() },
        )
        .await;
        assert!(ok);
        for (port, expect_ok) in [(80u16, false), (0u16, false)] {
            write_frame(&mut w, &Frame::RegisterForward {
                remote_port: port,
                local_host: "127.0.0.1".to_string(),
                local_port: 9,
            })
            .await
            .unwrap();
            match timeout(Duration::from_secs(5), read_frame(&mut r)).await {
                Ok(Ok(Some(Frame::ForwardAck { remote_port, ok, .. }))) => {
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
