//! Client side of 元启深空.
//!
//! The client keeps one TLS control connection to the server (see
//! [`crate::tls`] for the trust rules; there is no plaintext mode),
//! registers its forwards, and dials the local service whenever the server asks for a
//! new stream. If the control connection drops, it reconnects with
//! jittered backoff and re-registers everything.
//!
//! Phase 2: the client also serves remote-control requests that the
//! server routes to it from an operator — run a shell command and stream
//! its output back, list a directory, send a file, receive a file.
//! Shell, file access, desktop sharing and clipboard sync are all
//! opt-in (`--enable-shell`, `--enable-files`, `--desktop`,
//! `--clipboard`); with an opt-in off, requests are refused cleanly
//! so the operator never hangs, and a clipboard that was never
//! opted in is never read or written.
//! File access is confined to a file root (default: the working
//! directory); paths are canonicalized and must stay inside it, so `..`
//! and symlinks cannot escape. Shell commands run under the platform
//! shell with stdin closed, cwd = file root, a clamped timeout, an
//! output cap, and process-tree kill.
//!
//! Backpressure (audit C1): everything the client originates (local
//! stream bytes, shell output, file chunks) awaits capacity on the
//! bounded [`FrameSink`]; relayed bytes (server -> local socket,
//! operator -> upload temp file) go through bounded per-stream /
//! per-upload queues with a try-send-and-close policy, so a slow
//! consumer can never grow memory or stall the dispatch loop.
//! Desktop frames go through the sink's latest-frame mailbox.

use crate::clipboard::ClipboardBackend;
use crate::config::{sanitize_for_log, validate_token, DomainForward, FileConfig, Forward};
use crate::desktop::{negotiate_format, DesktopConfig, DesktopService};
use crate::protocol::{
    read_frame, read_frame_limited, FileEntry, ForwardKind, Frame, DATA_CHUNK_SIZE,
    MAX_UDP_PACKET_SIZE,
};
use crate::ratelimit::DirectionLimiters;
use crate::sink::{spawn_writer, FrameSink, RELAY_WAIT};
use crate::stats::TrafficCounters;
use crate::tls::{connect_tls, ClientReadHalf, ClientTlsOptions, TlsConnectionInfo, TlsError};
use anyhow::{Context, Result};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, UNIX_EPOCH};
use tokio::fs;
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::process::Command;
use tokio::sync::{mpsc, oneshot, Semaphore};
use tokio::task::{AbortHandle, JoinSet};
use tokio::time::{sleep, timeout};

/// Default shell timeout (seconds) when the operator sends 0.
const DEFAULT_SHELL_TIMEOUT_SECS: u64 = 60;
/// Hard cap on a shell run's timeout (audit M6).
const MAX_SHELL_TIMEOUT_SECS: u64 = 3600;
/// A shell run is killed once its combined stdout+stderr pass this
/// many bytes (10 MiB).
const SHELL_OUTPUT_CAP: u64 = 10 * 1024 * 1024;
/// A single file transfer may not exceed this many bytes (100 MiB).
pub(crate) const MAX_FILE_SIZE: u64 = 100 * 1024 * 1024;
/// An upload with no chunks for this long is abandoned and its temp
/// file deleted.
const UPLOAD_IDLE_TIMEOUT: Duration = Duration::from_secs(600);
/// Resource caps per client (audit M2).
const MAX_FORWARDS: usize = 64;
const MAX_UDP_SESSIONS: usize = 1024;
const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_STREAMS: usize = 512;
const MAX_SHELL_RUNS: usize = 8;
const MAX_TRANSFERS: usize = 8;
const MAX_LISTS: usize = 4;
const MAX_DIALS: usize = 64;
/// Per-stream local-socket writer queue bound (audit C1).
const STREAM_QUEUE_CAP: usize = 32;
/// Per-upload chunk queue bound.
const UPLOAD_QUEUE_CAP: usize = 64;
/// File list entry cap; truncation is noted in the result message.
const MAX_LIST_ENTRIES: usize = 4096;
/// No frame from the server (Pong included) for this long ends the
/// session and triggers reconnect (audit H3). Ping stays at 20 s.
const FRAME_DEADLINE: Duration = Duration::from_secs(45);
const PING_INTERVAL: Duration = Duration::from_secs(20);
/// Auth rejection is retried slowly: a wrong token will not fix
/// itself in 30 s, and hammering only trips the server's rate limit.
const AUTH_REJECT_DELAY: Duration = Duration::from_secs(60);

// ---------------------------------------------------------------------------
// Shared helpers (also used by operator.rs / session.rs).
// ---------------------------------------------------------------------------

static RANDOM_COUNTER: AtomicU64 = AtomicU64::new(0);

/// A random u32 from time + pid + counter, mixed with splitmix64.
/// Used for request/session id bases and temp-file suffixes; not
/// cryptographic, just unpredictable enough to avoid collisions and
/// pre-planted temp names.
pub(crate) fn random_u32() -> u32 {
    let nanos = std::time::SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let counter = RANDOM_COUNTER.fetch_add(0x9e37_79b9_7f4a_7c15, Ordering::SeqCst);
    let mut z = nanos ^ ((std::process::id() as u64) << 32) ^ counter;
    // splitmix64 finalizer
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    (z ^ (z >> 31)) as u32
}

/// Random hex suffix for temp file names.
pub(crate) fn random_suffix() -> String {
    format!("{:08x}{:08x}", random_u32(), random_u32())
}

/// Request/session id allocator: random base per process/session,
/// incrementing, never 0, never fixed at 1 (audit M2).
pub(crate) struct IdGen {
    next: u32,
}

impl IdGen {
    pub(crate) fn new() -> IdGen {
        let mut base = random_u32();
        if base == 0 {
            base = 1;
        }
        IdGen { next: base }
    }

    #[cfg(test)]
    pub(crate) fn from_base(base: u32) -> IdGen {
        IdGen {
            next: if base == 0 { 1 } else { base },
        }
    }

    pub(crate) fn next_id(&mut self) -> u32 {
        let id = self.next;
        self.next = self.next.wrapping_add(1);
        if self.next == 0 {
            self.next = 1;
        }
        id
    }
}

/// Download chunk accounting (audit H10): the received total after a
/// chunk must never pass the announced total.
pub(crate) fn check_download_chunk(received_after: u64, total: u64) -> Result<(), String> {
    if received_after > total {
        Err(format!(
            "received more data than announced ({} > {} bytes); download aborted",
            received_after, total
        ))
    } else {
        Ok(())
    }
}

/// Send a control frame with a bounded wait, so a wedged writer can
/// never stall the dispatch loop forever.
async fn send_ctrl(sink: &FrameSink, frame: Frame) -> Result<(), String> {
    match timeout(Duration::from_secs(5), sink.send_control(frame)).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(_)) => Err("control writer gone".to_string()),
        Err(_) => Err("control writer wedged (send timed out)".to_string()),
    }
}

async fn send_ctrl_best_effort(sink: &FrameSink, frame: Frame) {
    if let Err(e) = send_ctrl(sink, frame).await {
        tracing::warn!("failed to send control frame: {}", e);
    }
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/// Everything needed to run a client. Shell, file access and desktop
/// sharing are opt-in and default off at the CLI/config layer.
pub struct ClientOptions {
    pub server: String,
    pub token: String,
    pub forwards: Vec<Forward>,
    /// UDP forwards (public UDP port -> local UDP service).
    pub udp_forwards: Vec<Forward>,
    /// HTTP/HTTPS domain routes claimed on the server gateway.
    pub domains: Vec<DomainForward>,
    /// Self-imposed bandwidth limit, bytes/second per direction,
    /// tunnel data only. 0 = unlimited (the default).
    pub rate_limit_bps: u64,
    /// Config file to watch for hot reload of the forwarding
    /// rules (forwards/udp/domains/rate). `None` = no watching.
    pub config_path: Option<PathBuf>,
    pub name: String,
    pub file_root: PathBuf,
    pub desktop: Option<DesktopConfig>,
    pub enable_shell: bool,
    pub enable_files: bool,
    /// Opt in to clipboard text sync (default off at the
    /// CLI/config layer). The operator must also turn it on per
    /// session; with this off, sync requests are refused and the
    /// clipboard is never read or written.
    pub clipboard_sync: bool,
    /// Injected clipboard backend for tests/embedding. `None`
    /// (production) runs clipboard sync in the desktop helper
    /// against the system clipboard.
    pub clipboard_backend: Option<Arc<dyn ClipboardBackend>>,
    /// Opt in to P2P direct links with operators (default off
    /// at the CLI/config layer). The operator must also turn it
    /// on; with this off, every direct-link offer is refused and
    /// no UDP socket is opened. Shell/file/desktop/clipboard
    /// opt-ins above still gate what a direct operator may do.
    pub p2p: bool,
    /// Optional traffic counters for the control connection
    /// (TLS ciphertext bytes up/down at the socket, cumulative
    /// across reconnects). The GUI passes its own so it can draw a
    /// live traffic graph; the CLI leaves this `None`.
    pub stats: Option<Arc<TrafficCounters>>,
    /// TLS trust settings: pin, known-hosts, custom CA, server
    /// name, and the first-use prompt callback. Default is
    /// public-CA verification else confirmed-first-use.
    pub tls: ClientTlsOptions,
}

/// Status events a client session reports, for the GUI (the CLI just
/// logs them via `tracing`). Sent on a bounded channel with
/// `try_send`; a slow or dropped receiver never blocks the client.
#[derive(Debug, Clone)]
pub enum ClientEvent {
    /// Resolved `server` to an address and started connecting.
    Connecting { addr: String },
    /// TLS connected to the server (auth not yet done). Carries
    /// what was verified: fingerprint, trust method, version.
    Connected {
        peer: String,
        tls: TlsConnectionInfo,
    },
    /// The server accepted our token.
    Authenticated,
    /// A session ended with an error; the client will reconnect.
    SessionError { message: String },
    /// Waiting `delay_secs` before the next reconnect attempt.
    Reconnecting { delay_secs: u64 },
    /// The server rejected our token. Retried slowly; the token or
    /// the server configuration needs fixing.
    AuthRejected { message: String },
    /// A forward registration was refused by the server. Fatal to
    /// the session: the client reconnects rather than running with
    /// a dead forward (audit L2).
    ForwardFailed { remote_port: u16, message: String },
    /// A config hot-reload attempt finished. `ok` false means the
    /// previous rules are still in effect (nothing half-applied).
    ConfigReloaded { ok: bool, message: String },
    /// The server tore down one of our forwards (its rules
    /// changed). The session stays up.
    /// P2P direct-link state changed: `direct` true once a
    /// punched link is carrying operator traffic, false when it
    /// ends or an attempt fails (relay carries on either way).
    P2pState {
        direct: bool,
        peer: String,
        message: String,
    },
    ForwardRemoved {
        kind: ForwardKind,
        remote_port: u16,
        domain: String,
        message: String,
    },
}

/// The client's forwarding rules: what it asks the server to
/// expose. Hot reload diffs a new `ClientRules` against the
/// current one and applies the difference without reconnecting.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClientRules {
    pub tcp: Vec<Forward>,
    pub udp: Vec<Forward>,
    pub domains: Vec<DomainForward>,
    pub rate_limit_bps: u64,
}

impl ClientRules {
    pub fn validate(&self) -> Result<()> {
        let total = self.tcp.len() + self.udp.len() + self.domains.len();
        if total > MAX_FORWARDS {
            anyhow::bail!("too many forwards: {} (max {})", total, MAX_FORWARDS);
        }
        let mut seen = HashSet::new();
        for fwd in &self.tcp {
            if !seen.insert(fwd.remote_port) {
                anyhow::bail!("duplicate tcp forward remote port {}", fwd.remote_port);
            }
        }
        let mut seen = HashSet::new();
        for fwd in &self.udp {
            if !seen.insert(fwd.remote_port) {
                anyhow::bail!("duplicate udp forward remote port {}", fwd.remote_port);
            }
        }
        let mut seen = HashSet::new();
        for domain in &self.domains {
            if !seen.insert((domain.kind, domain.domain.clone())) {
                anyhow::bail!(
                    "duplicate {} domain {}",
                    domain.kind.as_str(),
                    domain.domain
                );
            }
        }
        Ok(())
    }

    fn tcp_forward(&self, remote_port: u16) -> Option<Forward> {
        self.tcp
            .iter()
            .find(|f| f.remote_port == remote_port)
            .cloned()
    }

    fn udp_forward(&self, remote_port: u16) -> Option<Forward> {
        self.udp
            .iter()
            .find(|f| f.remote_port == remote_port)
            .cloned()
    }

    fn domain_forward(&self, kind: ForwardKind, domain: &str) -> Option<DomainForward> {
        self.domains
            .iter()
            .find(|d| d.kind == kind && d.domain == domain)
            .cloned()
    }
}

/// Key correlating a registration/unregister request with its ack,
/// so hot reload can await outcomes instead of treating a failed
/// ack as session-fatal.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum AckKey {
    Tcp(u16),
    Udp(u16),
    Domain(ForwardKind, String),
    Unregister(ForwardKind, u16, String),
}

type AckWaiters = Arc<Mutex<HashMap<AckKey, oneshot::Sender<(bool, String)>>>>;

/// State shared between the reconnect loop, the live session and
/// the config watcher.
struct SharedClient {
    rules: Mutex<ClientRules>,
    limiters: DirectionLimiters,
    /// The live session's sink + ack waiters, while connected.
    session: Mutex<Option<(FrameSink, AckWaiters)>>,
}

fn report_status(tx: &Option<mpsc::Sender<ClientEvent>>, ev: ClientEvent) {
    if let Some(tx) = tx {
        let _ = tx.try_send(ev);
    }
}

/// Run the client forever: connect, authenticate, register forwards,
/// serve streams, reconnect on failure.
pub async fn run_client(opts: ClientOptions) -> Result<()> {
    run_client_with_status(opts, None).await
}

/// Same as [`run_client`], but also reports [`ClientEvent`]s on
/// `status` (used by the desktop GUI to show connection state). The
/// channel is bounded by the caller; reporting never blocks.
pub async fn run_client_with_status(
    mut opts: ClientOptions,
    status: Option<mpsc::Sender<ClientEvent>>,
) -> Result<()> {
    let initial_rules = ClientRules {
        tcp: opts.forwards.clone(),
        udp: opts.udp_forwards.clone(),
        domains: opts.domains.clone(),
        rate_limit_bps: opts.rate_limit_bps,
    };
    let startup = (|| -> Result<PathBuf> {
        validate_token(&opts.token, "client token")?;
        initial_rules.validate()?;
        // ClientHello names are length-prefixed u16 on the wire and
        // shown to operators; keep them short and printable-ish.
        if opts.name.chars().count() > 128 {
            opts.name = opts.name.chars().take(128).collect();
            tracing::warn!("client name truncated to 128 characters");
        }
        std::fs::create_dir_all(&opts.file_root)
            .with_context(|| format!("cannot create file root {:?}", opts.file_root))?;
        let root = opts
            .file_root
            .canonicalize()
            .with_context(|| format!("cannot resolve file root {:?}", opts.file_root))?;
        Ok(root)
    })();
    let file_root = match startup {
        Ok(root) => root,
        Err(e) => {
            // Report before returning so the GUI does not sit in
            // "starting" forever (audit M11).
            report_status(
                &status,
                ClientEvent::SessionError {
                    message: e.to_string(),
                },
            );
            return Err(e);
        }
    };
    tracing::info!("file root: {}", file_root.display());
    tracing::info!(
        "p2p direct links {}",
        if opts.p2p { "enabled" } else { "disabled" }
    );
    tracing::info!(
        "clipboard sync {}",
        if opts.clipboard_sync {
            "enabled"
        } else {
            "disabled"
        }
    );
    tracing::info!(
        "remote shell {}, file access {}",
        if opts.enable_shell {
            "enabled"
        } else {
            "disabled"
        },
        if opts.enable_files {
            "enabled"
        } else {
            "disabled"
        }
    );
    if let Some(cfg) = opts.desktop {
        tracing::info!(
            "desktop sharing enabled ({} fps, quality {}, format {})",
            cfg.fps,
            cfg.quality,
            cfg.format.as_str()
        );
    }

    let shared = Arc::new(SharedClient {
        limiters: DirectionLimiters::new(initial_rules.rate_limit_bps),
        rules: Mutex::new(initial_rules),
        session: Mutex::new(None),
    });
    // Config hot-reload watcher (forwarding rules only). It diffs
    // against the shared rules and applies to the live session
    // when connected, or to the next registration when not.
    let watcher = opts.config_path.clone().map(|config_path| {
        tracing::info!(
            "watching {} for forwarding-rule changes (hot reload, 1s poll)",
            config_path.display()
        );
        let shared = shared.clone();
        let status = status.clone();
        let baseline = ReloadBaseline::from_options(&opts);
        tokio::spawn(async move {
            watch_client_config(shared, baseline, config_path, status).await;
        })
    });

    let mut delay = Duration::from_secs(1);
    let max_delay = Duration::from_secs(30);
    loop {
        let outcome = run_session(&opts, &file_root, &status, &shared).await;
        if let Some(tls_error) = outcome.fatal_tls {
            // Pin mismatch / rejected prompt / invalid TLS config:
            // retrying would fail identically (or worse, train the
            // user to ignore it). Report and stop.
            tracing::error!("fatal TLS trust failure: {}", tls_error);
            report_status(
                &status,
                ClientEvent::SessionError {
                    message: tls_error.to_string(),
                },
            );
            if let Some(watcher) = &watcher {
                watcher.abort();
            }
            return Err(tls_error.into());
        }
        let wait = if outcome.auth_rejected {
            let message = outcome
                .error
                .clone()
                .unwrap_or_else(|| "server rejected auth".to_string());
            tracing::error!(
                "server rejected our token ({}); check the client token and the \
                 server configuration. Retrying slowly in {:?}",
                sanitize_for_log(&message),
                AUTH_REJECT_DELAY
            );
            report_status(&status, ClientEvent::AuthRejected { message });
            AUTH_REJECT_DELAY
        } else {
            match &outcome.error {
                Some(e) => {
                    tracing::info!("session error: {}", sanitize_for_log(e));
                    report_status(&status, ClientEvent::SessionError { message: e.clone() });
                }
                None => {
                    tracing::info!("control connection closed by the server");
                    report_status(
                        &status,
                        ClientEvent::SessionError {
                            message: "control connection closed by the server".to_string(),
                        },
                    );
                }
            }
            if outcome.authenticated && outcome.duration >= Duration::from_secs(10) {
                // A stable session resets the backoff (audit M9):
                // a client that ran for weeks must not wait 30 s
                // after its first drop.
                delay = Duration::from_secs(1);
                Duration::from_secs(1)
            } else {
                let wait = delay;
                delay = std::cmp::min(delay * 2, max_delay);
                wait
            }
        };
        let wait = jittered(wait);
        tracing::info!("reconnecting in {:?}", wait);
        report_status(
            &status,
            ClientEvent::Reconnecting {
                delay_secs: wait.as_secs().max(1),
            },
        );
        sleep(wait).await;
    }
}

/// ±20% jitter so a fleet of clients does not reconnect in lockstep.
fn jittered(d: Duration) -> Duration {
    let factor = 0.8 + (random_u32() % 400) as f64 / 1000.0;
    d.mul_f64(factor)
}

struct SessionOutcome {
    authenticated: bool,
    auth_rejected: bool,
    duration: Duration,
    error: Option<String>,
    /// Fatal TLS/trust failure: reconnecting cannot fix it, so
    /// `run_client` returns this instead of retrying forever.
    fatal_tls: Option<TlsError>,
}

impl SessionOutcome {
    fn failed(started: Instant, authenticated: bool, error: String) -> SessionOutcome {
        SessionOutcome {
            authenticated,
            auth_rejected: false,
            duration: started.elapsed(),
            error: Some(error),
            fatal_tls: None,
        }
    }
}

// ---------------------------------------------------------------------------
// Session task tracking (audit H4): every per-session task goes into
// one JoinSet; teardown aborts them all, so a stuck stream pump can
// never wedge reconnect.
// ---------------------------------------------------------------------------

struct TaskSet {
    inner: Mutex<JoinSet<()>>,
    shutdown: AtomicBool,
}

impl TaskSet {
    fn new() -> Arc<TaskSet> {
        Arc::new(TaskSet {
            inner: Mutex::new(JoinSet::new()),
            shutdown: AtomicBool::new(false),
        })
    }

    fn spawn<F>(&self, fut: F) -> Option<AbortHandle>
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        if self.shutdown.load(Ordering::SeqCst) {
            return None;
        }
        let mut set = self.inner.lock().unwrap();
        // Reap finished tasks so the set does not grow unboundedly
        // over a long session.
        while set.try_join_next().is_some() {}
        Some(set.spawn(fut))
    }

    async fn teardown(&self) {
        self.shutdown.store(true, Ordering::SeqCst);
        let mut set = {
            let mut guard = self.inner.lock().unwrap();
            std::mem::take(&mut *guard)
        };
        set.abort_all();
        // Bounded drain: aborted tasks should finish immediately;
        // never let teardown hang reconnect.
        let drain = async { while set.join_next().await.is_some() {} };
        let _ = timeout(Duration::from_secs(2), drain).await;
    }
}

// ---------------------------------------------------------------------------
// Streams: per-stream writer task + bounded queue, half-close state
// machine (audit C1/H5/M3/L3).
// ---------------------------------------------------------------------------

enum StreamMsg {
    Data(Vec<u8>),
    /// Server half-closed: shut down the local write half after
    /// queued data drains; the local->server direction may continue.
    CloseWrite,
    /// Full close after queued messages drain.
    Close,
}

#[derive(Default)]
struct StreamState {
    local_eof: bool,
    remote_eof: bool,
    closed: bool,
}

struct StreamHandle {
    tx: mpsc::Sender<StreamMsg>,
    state: Arc<Mutex<StreamState>>,
    reader_abort: Arc<Mutex<Option<AbortHandle>>>,
    writer_abort: Arc<Mutex<Option<AbortHandle>>>,
}

type StreamRegistry = Arc<Mutex<HashMap<u32, StreamHandle>>>;

/// Remove a stream and abort both pump tasks immediately. Used for
/// errors and relay-queue overflow; queued-but-unwritten bytes are
/// dropped, which is the point of a hard close.
fn hard_close_stream(registry: &StreamRegistry, stream_id: u32) {
    let handle = registry.lock().unwrap().remove(&stream_id);
    if let Some(handle) = handle {
        handle.state.lock().unwrap().closed = true;
        if let Some(a) = handle.reader_abort.lock().unwrap().take() {
            a.abort();
        }
        if let Some(a) = handle.writer_abort.lock().unwrap().take() {
            a.abort();
        }
    }
}

/// Remove a stream gracefully: the writer drains its queue (data,
/// then CloseWrite) before closing the local socket. Used when both
/// directions have EOF'd, so no response bytes are lost.
fn graceful_close_stream(registry: &StreamRegistry, stream_id: u32) {
    let handle = registry.lock().unwrap().remove(&stream_id);
    if let Some(handle) = handle {
        handle.state.lock().unwrap().closed = true;
        if handle.tx.try_send(StreamMsg::Close).is_err() {
            if let Some(a) = handle.writer_abort.lock().unwrap().take() {
                a.abort();
            }
        }
        if let Some(a) = handle.reader_abort.lock().unwrap().take() {
            a.abort();
        }
    }
}

/// Dial the local service for one stream (spawned, concurrency
/// capped), then wire up its reader pump and writer task.
#[allow(clippy::too_many_arguments)]
async fn dial_stream(
    stream_id: u32,
    fwd: Forward,
    label: String,
    limiters: DirectionLimiters,
    registry: StreamRegistry,
    sink: FrameSink,
    dial_sem: Arc<Semaphore>,
    tasks: Arc<TaskSet>,
    rx: mpsc::Receiver<StreamMsg>,
) {
    let _permit = match dial_sem.acquire_owned().await {
        Ok(p) => p,
        Err(_) => return,
    };
    // IPv6 local hosts need brackets in host:port form (audit L2).
    let local = if fwd.local_host.contains(':') && !fwd.local_host.starts_with('[') {
        format!("[{}]:{}", fwd.local_host, fwd.local_port)
    } else {
        format!("{}:{}", fwd.local_host, fwd.local_port)
    };
    let local_stream = match timeout(Duration::from_secs(10), TcpStream::connect(&local)).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            tracing::info!(
                "stream {} refused: cannot dial local {}: {}",
                stream_id,
                sanitize_for_log(&local),
                e
            );
            hard_close_stream(&registry, stream_id);
            send_ctrl_best_effort(&sink, Frame::StreamClose { stream_id }).await;
            return;
        }
        Err(_) => {
            tracing::info!(
                "stream {} refused: dial to local {} timed out",
                stream_id,
                sanitize_for_log(&local)
            );
            hard_close_stream(&registry, stream_id);
            send_ctrl_best_effort(&sink, Frame::StreamClose { stream_id }).await;
            return;
        }
    };
    // The stream may have been closed while dialling.
    let state = {
        let reg = registry.lock().unwrap();
        match reg.get(&stream_id) {
            Some(h) if !h.state.lock().unwrap().closed => h.state.clone(),
            _ => return,
        }
    };
    tracing::info!(
        "stream {} opened: {} -> local {}",
        stream_id,
        label,
        sanitize_for_log(&local)
    );
    let (local_reader, local_writer) = local_stream.into_split();

    // Writer task: the only place StreamData is written to the
    // local socket, so a slow local service never stalls dispatch.
    let writer_abort = tasks.spawn(stream_writer(
        stream_id,
        local_writer,
        rx,
        registry.clone(),
        sink.clone(),
        limiters.clone(),
    ));
    let reader_abort = tasks.spawn(stream_reader(
        stream_id,
        local_reader,
        state,
        registry.clone(),
        sink,
        limiters,
    ));
    let reg = registry.lock().unwrap();
    if let Some(handle) = reg.get(&stream_id) {
        *handle.writer_abort.lock().unwrap() = writer_abort;
        *handle.reader_abort.lock().unwrap() = reader_abort;
    } else {
        // Closed between dial and wiring: stop the pumps we made.
        if let Some(a) = writer_abort {
            a.abort();
        }
        if let Some(a) = reader_abort {
            a.abort();
        }
    }
}

async fn stream_writer(
    stream_id: u32,
    mut writer: tokio::net::tcp::OwnedWriteHalf,
    mut rx: mpsc::Receiver<StreamMsg>,
    registry: StreamRegistry,
    sink: FrameSink,
    limiters: DirectionLimiters,
) {
    while let Some(msg) = rx.recv().await {
        match msg {
            StreamMsg::Data(data) => {
                // Self-imposed downstream limit (server -> local).
                limiters.to_client.acquire(data.len()).await;
                if writer.write_all(&data).await.is_err() {
                    hard_close_stream(&registry, stream_id);
                    send_ctrl_best_effort(&sink, Frame::StreamClose { stream_id }).await;
                    break;
                }
            }
            StreamMsg::CloseWrite => {
                let _ = writer.shutdown().await;
                // Keep draining: a following Close ends the task.
            }
            StreamMsg::Close => {
                let _ = writer.shutdown().await;
                break;
            }
        }
    }
    let _ = writer.shutdown().await;
}

/// Pump local -> server. Originating producer: awaits sink capacity,
/// which pauses reading the local socket (true backpressure).
async fn stream_reader(
    stream_id: u32,
    mut reader: tokio::net::tcp::OwnedReadHalf,
    state: Arc<Mutex<StreamState>>,
    registry: StreamRegistry,
    sink: FrameSink,
    limiters: DirectionLimiters,
) {
    let mut buf = vec![0u8; DATA_CHUNK_SIZE];
    loop {
        match reader.read(&mut buf).await {
            Ok(0) => {
                // Local EOF: half-close towards the server. If the
                // server already half-closed, both directions are
                // done and the stream closes fully.
                let both = {
                    let mut st = state.lock().unwrap();
                    st.local_eof = true;
                    st.remote_eof
                };
                // CloseWrite/Close go through the data channel so
                // they cannot overtake StreamData still queued
                // there (the writer drains control first).
                if both {
                    graceful_close_stream(&registry, stream_id);
                    let _ = sink.send_data(Frame::StreamClose { stream_id }).await;
                } else {
                    let _ = sink.send_data(Frame::StreamCloseWrite { stream_id }).await;
                }
                tracing::info!("stream {} local side EOF", stream_id);
                break;
            }
            Ok(n) => {
                // Self-imposed upstream limit (local -> server):
                // paid before the frame enters the sink, so pacing
                // pauses reading the local socket.
                limiters.from_client.acquire(n).await;
                let frame = Frame::StreamData {
                    stream_id,
                    data: buf[..n].to_vec(),
                };
                if sink.send_data(frame).await.is_err() {
                    break; // control channel gone; session teardown
                }
            }
            Err(_) => {
                hard_close_stream(&registry, stream_id);
                send_ctrl_best_effort(&sink, Frame::StreamClose { stream_id }).await;
                break;
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Uploads: per-upload task + bounded queue; no global lock is held
// during disk IO (audit H5).
// ---------------------------------------------------------------------------

enum UploadMsg {
    Data(Vec<u8>),
    End,
    Abort,
}

struct UploadHandle {
    /// Sink the upload arrived on (relay or a direct link), so
    /// a dead direct link aborts only its own uploads.
    owner_sink: u64,
    tx: mpsc::Sender<UploadMsg>,
    last_activity: Arc<Mutex<Instant>>,
    temp_path: Arc<Mutex<Option<PathBuf>>>,
    abort: Option<AbortHandle>,
}

type UploadMap = Arc<Mutex<HashMap<u32, UploadHandle>>>;

/// Hard-abort an upload (relay queue overflow): stop the task and
/// delete its temp file.
fn abort_upload(uploads: &UploadMap, request_id: u32) {
    let handle = uploads.lock().unwrap().remove(&request_id);
    if let Some(handle) = handle {
        if let Some(a) = handle.abort {
            a.abort();
        }
        let temp = handle.temp_path.lock().unwrap().take();
        if let Some(temp) = temp {
            tokio::spawn(async move {
                let _ = fs::remove_file(&temp).await;
            });
        }
    }
}

// ---------------------------------------------------------------------------
// One control session.
// ---------------------------------------------------------------------------

async fn run_session(
    opts: &ClientOptions,
    file_root: &Path,
    status: &Option<mpsc::Sender<ClientEvent>>,
    shared: &Arc<SharedClient>,
) -> SessionOutcome {
    let started = Instant::now();
    report_status(
        status,
        ClientEvent::Connecting {
            addr: opts.server.clone(),
        },
    );
    let (stream, peer, tls_info) =
        match connect_tls(&opts.server, &opts.tls, opts.stats.clone()).await {
            Ok(v) => v,
            Err(e) if e.is_fatal() => {
                return SessionOutcome {
                    authenticated: false,
                    auth_rejected: false,
                    duration: started.elapsed(),
                    error: Some(e.to_string()),
                    fatal_tls: Some(e),
                };
            }
            Err(e) => return SessionOutcome::failed(started, false, e.to_string()),
        };
    report_status(
        status,
        ClientEvent::Connected {
            peer: peer.to_string(),
            tls: tls_info.clone(),
        },
    );
    tracing::info!("connected to server {} over {}", peer, tls_info);
    let (mut reader, writer) = tokio::io::split(stream);
    let (sink, writer_task) = spawn_writer(writer);

    // Authenticate.
    if let Err(e) = send_ctrl(
        &sink,
        Frame::AuthRequest {
            token: opts.token.clone(),
        },
    )
    .await
    {
        sink.close();
        let _ = timeout(Duration::from_secs(2), writer_task).await;
        return SessionOutcome::failed(started, false, e);
    }
    let auth = timeout(
        Duration::from_secs(10),
        read_frame_limited(&mut reader, 64 * 1024),
    )
    .await;
    let authenticated = match auth {
        Ok(Ok(Some(Frame::AuthResponse { ok: true, .. }))) => true,
        Ok(Ok(Some(Frame::AuthResponse { ok: false, message }))) => {
            sink.close();
            let _ = timeout(Duration::from_secs(2), writer_task).await;
            return SessionOutcome {
                authenticated: false,
                auth_rejected: true,
                duration: started.elapsed(),
                error: Some(format!("server rejected auth: {}", message)),
                fatal_tls: None,
            };
        }
        Ok(Ok(Some(_))) => {
            sink.close();
            let _ = timeout(Duration::from_secs(2), writer_task).await;
            return SessionOutcome::failed(
                started,
                false,
                "server sent an unexpected frame during auth".to_string(),
            );
        }
        Ok(Ok(None)) => {
            sink.close();
            let _ = timeout(Duration::from_secs(2), writer_task).await;
            return SessionOutcome::failed(
                started,
                false,
                "server closed connection during auth".to_string(),
            );
        }
        Ok(Err(e)) => {
            sink.close();
            let _ = timeout(Duration::from_secs(2), writer_task).await;
            return SessionOutcome::failed(started, false, format!("auth read error: {}", e));
        }
        Err(_) => {
            sink.close();
            let _ = timeout(Duration::from_secs(2), writer_task).await;
            return SessionOutcome::failed(started, false, "auth timed out".to_string());
        }
    };
    debug_assert!(authenticated);
    report_status(status, ClientEvent::Authenticated);
    tracing::info!("authenticated with server {}", peer);

    let tasks = TaskSet::new();
    let registry: StreamRegistry = Arc::new(Mutex::new(HashMap::new()));
    let uploads: UploadMap = Arc::new(Mutex::new(HashMap::new()));
    let shell_sem = Arc::new(Semaphore::new(MAX_SHELL_RUNS));
    let transfer_sem = Arc::new(Semaphore::new(MAX_TRANSFERS));
    let list_sem = Arc::new(Semaphore::new(MAX_LISTS));
    let dial_sem = Arc::new(Semaphore::new(MAX_DIALS));
    let desktop_service = Arc::new(DesktopService::with_clipboard_backend(
        sink.clone(),
        opts.clipboard_backend.clone(),
    ));
    let ack_waiters: AckWaiters = Arc::new(Mutex::new(HashMap::new()));
    let udp_sessions: UdpSessions = Arc::new(Mutex::new(HashMap::new()));
    let operator_ctx = OperatorCtx {
        enable_shell: opts.enable_shell,
        enable_files: opts.enable_files,
        clipboard_sync: opts.clipboard_sync,
        desktop: opts.desktop,
        file_root: file_root.to_path_buf(),
        uploads: uploads.clone(),
        shell_sem: shell_sem.clone(),
        transfer_sem: transfer_sem.clone(),
        list_sem: list_sem.clone(),
        desktop_service: desktop_service.clone(),
        tasks: tasks.clone(),
        shell_tasks: Arc::new(Mutex::new(HashMap::new())),
    };
    // Publish the live session for the config watcher.
    *shared.session.lock().unwrap() = Some((sink.clone(), ack_waiters.clone()));
    let rules = shared.rules.lock().unwrap().clone();

    // Announce + register. A failure here is session-fatal.
    let mut fatal: Option<String> = None;
    if let Err(e) = send_ctrl(
        &sink,
        Frame::ClientHello {
            name: opts.name.clone(),
        },
    )
    .await
    {
        fatal = Some(e);
    } else {
        'register: {
            for fwd in &rules.tcp {
                if let Err(e) = send_ctrl(
                    &sink,
                    Frame::RegisterForward {
                        remote_port: fwd.remote_port,
                        local_host: fwd.local_host.clone(),
                        local_port: fwd.local_port,
                    },
                )
                .await
                {
                    fatal = Some(e);
                    break 'register;
                }
            }
            for fwd in &rules.udp {
                if let Err(e) = send_ctrl(
                    &sink,
                    Frame::RegisterUdpForward {
                        remote_port: fwd.remote_port,
                        local_host: fwd.local_host.clone(),
                        local_port: fwd.local_port,
                    },
                )
                .await
                {
                    fatal = Some(e);
                    break 'register;
                }
            }
            for domain in &rules.domains {
                if let Err(e) = send_ctrl(
                    &sink,
                    Frame::RegisterDomain {
                        kind: domain.kind,
                        domain: domain.domain.clone(),
                        local_host: domain.local_host.clone(),
                        local_port: domain.local_port,
                    },
                )
                .await
                {
                    fatal = Some(e);
                    break 'register;
                }
            }
        }
    }
    if fatal.is_none() {
        let total = rules.tcp.len() + rules.udp.len() + rules.domains.len();
        if total == 0 {
            tracing::info!("no forwards configured; waiting for server instructions");
        } else {
            tracing::info!(
                "registered {} forward(s): {} tcp, {} udp, {} domain(s)",
                total,
                rules.tcp.len(),
                rules.udp.len(),
                rules.domains.len()
            );
        }
        // Keepalive ping.
        let ping_sink = sink.clone();
        tasks.spawn(async move {
            loop {
                sleep(PING_INTERVAL).await;
                if ping_sink.send_control(Frame::Ping).await.is_err() {
                    break;
                }
            }
        });
        // Sweep: abandon stalled uploads, reap idle UDP sessions.
        let sweep_uploads = uploads.clone();
        let sweep_tasks = tasks.clone();
        let sweep_udp = udp_sessions.clone();
        let sweep_sink = sink.clone();
        tasks.spawn(async move {
            loop {
                sleep(Duration::from_secs(30)).await;
                let idle_udp: Vec<u32> = {
                    let sessions = sweep_udp.lock().unwrap();
                    sessions
                        .iter()
                        .filter(|(_, s)| s.last_seen.lock().unwrap().elapsed() > UDP_IDLE_TIMEOUT)
                        .map(|(id, _)| *id)
                        .collect()
                };
                for id in idle_udp {
                    close_udp_session(&sweep_udp, id);
                    send_ctrl_best_effort(&sweep_sink, Frame::UdpSessionClose { session_id: id })
                        .await;
                }
                let stale: Vec<u32> = {
                    let ups = sweep_uploads.lock().unwrap();
                    ups.iter()
                        .filter(|(_, h)| {
                            h.last_activity.lock().unwrap().elapsed() > UPLOAD_IDLE_TIMEOUT
                        })
                        .map(|(id, _)| *id)
                        .collect()
                };
                for id in stale {
                    let tx = {
                        let ups = sweep_uploads.lock().unwrap();
                        ups.get(&id).map(|h| h.tx.clone())
                    };
                    if let Some(tx) = tx {
                        if tx.try_send(UploadMsg::Abort).is_err() {
                            abort_upload(&sweep_uploads, id);
                        }
                        tracing::info!("abandoned stale upload (request {})", id);
                    }
                }
                // Reap via a no-op spawn check.
                let _ = &sweep_tasks;
            }
        });

        fatal = dispatch_loop(
            opts,
            status,
            &mut reader,
            &sink,
            &tasks,
            &registry,
            &dial_sem,
            &operator_ctx,
            shared,
            &ack_waiters,
            &udp_sessions,
        )
        .await;
    }

    // Unpublish from the config watcher before teardown.
    {
        let mut slot = shared.session.lock().unwrap();
        if slot
            .as_ref()
            .map(|(_, waiters)| Arc::ptr_eq(waiters, &ack_waiters))
            .unwrap_or(false)
        {
            *slot = None;
        }
    }
    // Teardown (audit H4): stop desktop helper, abort every session
    // task, close the sink, bounded writer wait, drop the reader.
    // Nothing here can hang reconnect.
    desktop_service.shutdown().await;
    tasks.teardown().await;
    sink.close();
    let mut writer_task = writer_task;
    if timeout(Duration::from_secs(2), &mut writer_task)
        .await
        .is_err()
    {
        writer_task.abort();
    }
    drop(reader);
    SessionOutcome {
        authenticated: true,
        auth_rejected: false,
        duration: started.elapsed(),
        error: fatal,
        fatal_tls: None,
    }
}

/// Deliver an ack to a hot-reload waiter, if one is registered
/// for this key. Returns true when a waiter took it (the dispatch
/// loop then does not apply session-fatal ack handling).
fn deliver_ack(waiters: &AckWaiters, key: &AckKey, ok: bool, message: &str) -> bool {
    let waiter = waiters.lock().unwrap().remove(key);
    match waiter {
        Some(tx) => {
            let _ = tx.send((ok, message.to_string()));
            true
        }
        None => false,
    }
}

/// Serve one OpenStream/OpenDomainStream: resolve the local
/// target from the current rules (unknown target = refuse),
/// enforce duplicate-id and stream caps, dial the local service.
#[allow(clippy::too_many_arguments)]
async fn handle_open_stream(
    stream_id: u32,
    fwd: Option<Forward>,
    label: String,
    registry: &StreamRegistry,
    sink: &FrameSink,
    dial_sem: &Arc<Semaphore>,
    tasks: &Arc<TaskSet>,
    limiters: &DirectionLimiters,
) {
    let fwd = match fwd {
        Some(fwd) => fwd,
        None => {
            tracing::info!(
                "server asked for unknown forward {}; refusing stream {}",
                label,
                stream_id
            );
            send_ctrl_best_effort(sink, Frame::StreamClose { stream_id }).await;
            return;
        }
    };
    let (tx, rx) = mpsc::channel::<StreamMsg>(STREAM_QUEUE_CAP);
    // Decide under the lock, act after dropping it: holding the
    // guard across an await would make the whole client future
    // !Send (the GUI spawns it).
    enum OpenDecision {
        Duplicate,
        CapReached,
        Inserted,
    }
    let decision = {
        let mut reg = registry.lock().unwrap();
        if reg.contains_key(&stream_id) {
            // Duplicate id (audit L3): refuse the new stream
            // without touching the existing one. Sending
            // StreamClose would kill the original on the server
            // side, so just log and drop.
            OpenDecision::Duplicate
        } else if reg.len() >= MAX_STREAMS {
            OpenDecision::CapReached
        } else {
            reg.insert(
                stream_id,
                StreamHandle {
                    tx,
                    state: Arc::new(Mutex::new(StreamState::default())),
                    reader_abort: Arc::new(Mutex::new(None)),
                    writer_abort: Arc::new(Mutex::new(None)),
                },
            );
            OpenDecision::Inserted
        }
    };
    match decision {
        OpenDecision::Duplicate => {
            tracing::warn!(
                "duplicate OpenStream id {}; ignoring the new stream",
                stream_id
            );
        }
        OpenDecision::CapReached => {
            tracing::warn!(
                "stream cap {} reached; refusing stream {}",
                MAX_STREAMS,
                stream_id
            );
            send_ctrl_best_effort(sink, Frame::StreamClose { stream_id }).await;
        }
        OpenDecision::Inserted => {
            tasks.spawn(dial_stream(
                stream_id,
                fwd,
                label,
                limiters.clone(),
                registry.clone(),
                sink.clone(),
                dial_sem.clone(),
                tasks.clone(),
                rx,
            ));
        }
    }
}

// ---------------------------------------------------------------------------
// UDP sessions (client side): one connected UDP socket per server
// session id, towards the local service declared for the forward.
// ---------------------------------------------------------------------------

struct UdpClientSession {
    remote_port: u16,
    /// `None` while the socket is still being created (resolve +
    /// bind + connect happen on a spawned task so dispatch never
    /// blocks); early datagrams queue in `pending` (capped).
    socket: Mutex<Option<Arc<UdpSocket>>>,
    pending: Mutex<Vec<Vec<u8>>>,
    last_seen: Mutex<Instant>,
    reader_abort: Mutex<Option<AbortHandle>>,
}

type UdpSessions = Arc<Mutex<HashMap<u32, Arc<UdpClientSession>>>>;

fn close_udp_session(sessions: &UdpSessions, session_id: u32) {
    let removed = sessions.lock().unwrap().remove(&session_id);
    if let Some(session) = removed {
        if let Some(abort) = session.reader_abort.lock().unwrap().take() {
            abort.abort();
        }
    }
}

/// Handle one UdpPacket from the server (public sender -> local
/// service). Unknown forward, oversize, session cap, or rate
/// excess: drop the datagram (never queue for pacing).
async fn handle_udp_packet(
    session_id: u32,
    remote_port: u16,
    data: Vec<u8>,
    shared: &Arc<SharedClient>,
    sessions: &UdpSessions,
    sink: &FrameSink,
    tasks: &Arc<TaskSet>,
) {
    if data.len() > MAX_UDP_PACKET_SIZE {
        return;
    }
    if !shared.limiters.to_client.try_acquire(data.len()) {
        return;
    }
    let existing = sessions.lock().unwrap().get(&session_id).cloned();
    if let Some(session) = existing {
        *session.last_seen.lock().unwrap() = Instant::now();
        let socket = session.socket.lock().unwrap().clone();
        match socket {
            Some(socket) => {
                // Await readiness (bounded): try_send on a fresh
                // socket can spuriously WouldBlock and lose the
                // session's first datagram.
                let _ = timeout(Duration::from_millis(200), socket.send(&data)).await;
            }
            None => {
                let mut pending = session.pending.lock().unwrap();
                if pending.len() < 16 {
                    pending.push(data);
                }
            }
        }
        return;
    }
    // New session: only for a UDP forward in the current rules.
    let fwd = shared.rules.lock().unwrap().udp_forward(remote_port);
    let Some(fwd) = fwd else {
        tracing::debug!("udp packet for unknown forward :{} dropped", remote_port);
        return;
    };
    let session = Arc::new(UdpClientSession {
        remote_port,
        socket: Mutex::new(None),
        pending: Mutex::new(vec![data]),
        last_seen: Mutex::new(Instant::now()),
        reader_abort: Mutex::new(None),
    });
    {
        let mut map = sessions.lock().unwrap();
        if map.len() >= MAX_UDP_SESSIONS {
            tracing::warn!(
                "udp session cap {} reached; dropping new session",
                MAX_UDP_SESSIONS
            );
            return;
        }
        if map.contains_key(&session_id) {
            return; // raced with another packet; it owns creation
        }
        map.insert(session_id, session.clone());
    }
    let sessions = sessions.clone();
    let sink = sink.clone();
    let limiters = shared.limiters.clone();
    let outer_tasks = tasks.clone();
    let tasks = tasks.clone();
    outer_tasks.spawn(async move {
        // Resolve the local target (hostname or IP, v4 or v6).
        let target = if fwd.local_host.contains(':') && !fwd.local_host.starts_with('[') {
            format!("[{}]:{}", fwd.local_host, fwd.local_port)
        } else {
            format!("{}:{}", fwd.local_host, fwd.local_port)
        };
        let resolved = match tokio::net::lookup_host(&target).await {
            Ok(mut addrs) => addrs.next(),
            Err(e) => {
                tracing::info!(
                    "udp session {} refused: cannot resolve local {}: {}",
                    session_id,
                    sanitize_for_log(&target),
                    e
                );
                close_udp_session(&sessions, session_id);
                send_ctrl_best_effort(&sink, Frame::UdpSessionClose { session_id }).await;
                return;
            }
        };
        let Some(addr) = resolved else {
            close_udp_session(&sessions, session_id);
            send_ctrl_best_effort(&sink, Frame::UdpSessionClose { session_id }).await;
            return;
        };
        let bind: std::net::SocketAddr = if addr.is_ipv6() {
            "[::]:0".parse().expect("ipv6 any parses")
        } else {
            "0.0.0.0:0".parse().expect("ipv4 any parses")
        };
        let socket = match UdpSocket::bind(bind).await {
            Ok(socket) => Arc::new(socket),
            Err(e) => {
                tracing::info!("udp session {} bind failed: {}", session_id, e);
                close_udp_session(&sessions, session_id);
                send_ctrl_best_effort(&sink, Frame::UdpSessionClose { session_id }).await;
                return;
            }
        };
        if let Err(e) = socket.connect(addr).await {
            tracing::info!(
                "udp session {} connect to {} failed: {}",
                session_id,
                addr,
                e
            );
            close_udp_session(&sessions, session_id);
            send_ctrl_best_effort(&sink, Frame::UdpSessionClose { session_id }).await;
            return;
        }
        // Publish the socket and flush queued early datagrams.
        let pending: Vec<Vec<u8>> = {
            let mut slot = session.socket.lock().unwrap();
            *slot = Some(socket.clone());
            std::mem::take(&mut *session.pending.lock().unwrap())
        };
        for packet in pending {
            // Await readiness (bounded) for the same reason as in
            // handle_udp_packet: the first datagram must not be
            // lost to a not-yet-ready fresh socket.
            let _ = timeout(Duration::from_millis(200), socket.send(&packet)).await;
        }
        tracing::debug!(
            "udp session {} opened: public :{} -> local {}",
            session_id,
            remote_port,
            addr
        );
        // Reader: local replies -> server. Datagram semantics:
        // oversize / rate excess / full sink drops the packet.
        let reader_sessions = sessions.clone();
        let reader_session = session.clone();
        let abort = tasks.spawn(async move {
            let mut buf = vec![0u8; 65536];
            while let Ok(n) = socket.recv(&mut buf).await {
                *reader_session.last_seen.lock().unwrap() = Instant::now();
                if n > MAX_UDP_PACKET_SIZE {
                    continue;
                }
                if !limiters.from_client.try_acquire(n) {
                    continue;
                }
                let frame = Frame::UdpPacket {
                    session_id,
                    remote_port: reader_session.remote_port,
                    data: buf[..n].to_vec(),
                };
                if sink.try_send_data(frame).is_err() && sink.is_closed() {
                    break;
                }
            }
            close_udp_session(&reader_sessions, session_id);
        });
        *session.reader_abort.lock().unwrap() = abort;
    });
}

// ---------------------------------------------------------------------------
// Config hot reload (client side)
// ---------------------------------------------------------------------------

/// Non-reloadable startup values a reload must not contradict.
/// The token is compared by digest only.
struct ReloadBaseline {
    server: String,
    token_digest: [u8; 32],
    name: String,
    file_root: PathBuf,
    enable_shell: bool,
    enable_files: bool,
    desktop: bool,
    clipboard: bool,
    p2p: bool,
    tls_fingerprint: Option<String>,
    tls_known_hosts: Option<PathBuf>,
    tls_ca_cert: Option<PathBuf>,
    tls_server_name: Option<String>,
    tls_client_cert: Option<PathBuf>,
    tls_client_key: Option<PathBuf>,
}

impl ReloadBaseline {
    fn from_options(opts: &ClientOptions) -> ReloadBaseline {
        let mut h = Sha256::new();
        h.update(opts.token.as_bytes());
        ReloadBaseline {
            server: opts.server.clone(),
            token_digest: h.finalize().into(),
            name: opts.name.clone(),
            file_root: opts.file_root.clone(),
            enable_shell: opts.enable_shell,
            enable_files: opts.enable_files,
            desktop: opts.desktop.is_some(),
            clipboard: opts.clipboard_sync,
            p2p: opts.p2p,
            tls_fingerprint: opts.tls.fingerprint.map(|f| f.to_string()),
            tls_known_hosts: opts.tls.known_hosts.clone(),
            tls_ca_cert: opts.tls.ca_cert.clone(),
            tls_server_name: opts.tls.server_name.clone(),
            tls_client_cert: opts.tls.client_cert.clone(),
            tls_client_key: opts.tls.client_key.clone(),
        }
    }

    /// Reject a reload whose file contradicts a non-reloadable
    /// startup value. Unspecified keys count as unchanged (so
    /// CLI/env-supplied values keep working).
    fn check_file(&self, cfg: &FileConfig) -> Result<()> {
        let cli = cfg
            .client
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("config file has no [client] section"))?;
        if let Some(server) = &cli.server {
            if *server != self.server {
                anyhow::bail!("server changed: restart required, reload rejected");
            }
        }
        if let Some(token) = &cli.token {
            let mut h = Sha256::new();
            h.update(token.as_bytes());
            let digest: [u8; 32] = h.finalize().into();
            if digest != self.token_digest {
                anyhow::bail!("token changed: restart required, reload rejected");
            }
        }
        if let Some(name) = &cli.name {
            if *name != self.name {
                anyhow::bail!("name changed: restart required, reload rejected");
            }
        }
        if let Some(file_root) = &cli.file_root {
            if Path::new(file_root) != self.file_root.as_path() {
                anyhow::bail!("file_root changed: restart required, reload rejected");
            }
        }
        if let Some(v) = cli.enable_shell {
            if v != self.enable_shell {
                anyhow::bail!("enable_shell changed: restart required, reload rejected");
            }
        }
        if let Some(v) = cli.enable_files {
            if v != self.enable_files {
                anyhow::bail!("enable_files changed: restart required, reload rejected");
            }
        }
        if let Some(v) = cli.desktop {
            if v != self.desktop {
                anyhow::bail!("desktop changed: restart required, reload rejected");
            }
        }
        if let Some(v) = cli.clipboard {
            if v != self.clipboard {
                anyhow::bail!("clipboard changed: restart required, reload rejected");
            }
        }
        if let Some(v) = cli.p2p {
            if v != self.p2p {
                anyhow::bail!("p2p changed: restart required, reload rejected");
            }
        }
        let checks: [(&str, Option<String>, Option<String>); 6] = [
            (
                "tls_fingerprint",
                cli.tls_fingerprint.clone(),
                self.tls_fingerprint.clone(),
            ),
            (
                "tls_known_hosts",
                cli.tls_known_hosts.clone(),
                self.tls_known_hosts
                    .as_ref()
                    .map(|p| p.display().to_string()),
            ),
            (
                "tls_ca_cert",
                cli.tls_ca_cert.clone(),
                self.tls_ca_cert.as_ref().map(|p| p.display().to_string()),
            ),
            (
                "tls_server_name",
                cli.tls_server_name.clone(),
                self.tls_server_name.clone(),
            ),
            (
                "tls_client_cert",
                cli.tls_client_cert.clone(),
                self.tls_client_cert
                    .as_ref()
                    .map(|p| p.display().to_string()),
            ),
            (
                "tls_client_key",
                cli.tls_client_key.clone(),
                self.tls_client_key
                    .as_ref()
                    .map(|p| p.display().to_string()),
            ),
        ];
        for (what, file_value, baseline) in checks {
            if let Some(value) = file_value {
                if baseline.as_deref() != Some(value.as_str()) {
                    anyhow::bail!("{} changed: restart required, reload rejected", what);
                }
            }
        }
        Ok(())
    }
}

/// Build candidate rules from a parsed config file. Full-file
/// semantics: an absent forward list means no forwards of that
/// kind, exactly as at startup.
fn rules_from_file(cfg: &FileConfig) -> Result<ClientRules> {
    let cli = cfg
        .client
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("config file has no [client] section"))?;
    let mut rules = ClientRules {
        rate_limit_bps: cli.rate_limit_bps.unwrap_or(0),
        ..Default::default()
    };
    for spec in cli.forward.clone().unwrap_or_default() {
        rules.tcp.push(Forward::parse(&spec)?);
    }
    for spec in cli.udp_forward.clone().unwrap_or_default() {
        rules.udp.push(Forward::parse(&spec)?);
    }
    for spec in cli.http_domain.clone().unwrap_or_default() {
        rules
            .domains
            .push(DomainForward::parse(&spec, ForwardKind::HttpDomain)?);
    }
    for spec in cli.https_domain.clone().unwrap_or_default() {
        rules
            .domains
            .push(DomainForward::parse(&spec, ForwardKind::HttpsDomain)?);
    }
    rules.validate()?;
    Ok(rules)
}

/// Send one registration/unregister frame and await its ack
/// (bounded). Used only by hot reload.
async fn request_ack(
    sink: &FrameSink,
    waiters: &AckWaiters,
    key: AckKey,
    frame: Frame,
) -> Result<(), String> {
    let (tx, rx) = oneshot::channel();
    waiters.lock().unwrap().insert(key.clone(), tx);
    if let Err(e) = send_ctrl(sink, frame).await {
        waiters.lock().unwrap().remove(&key);
        return Err(e);
    }
    match timeout(Duration::from_secs(5), rx).await {
        Ok(Ok((true, _))) => Ok(()),
        Ok(Ok((false, message))) => Err(message),
        Ok(Err(_)) => Err("session ended while waiting for ack".to_string()),
        Err(_) => {
            waiters.lock().unwrap().remove(&key);
            Err("timed out waiting for server ack".to_string())
        }
    }
}

/// Apply a rules diff to the live session. Adds and target
/// changes go first; on any failure they are rolled back and the
/// old rules stay in effect. Removes go last (idempotent on the
/// server). Returns a human summary.
async fn apply_rules_diff(
    shared: &Arc<SharedClient>,
    sink: &FrameSink,
    waiters: &AckWaiters,
    old: &ClientRules,
    new: &ClientRules,
) -> Result<String, String> {
    // (undo frame, undo key) for rollback.
    let mut undo: Vec<(AckKey, Frame)> = Vec::new();
    let mut applied = 0usize;

    let register_tcp = |fwd: &Forward| {
        (
            AckKey::Tcp(fwd.remote_port),
            Frame::RegisterForward {
                remote_port: fwd.remote_port,
                local_host: fwd.local_host.clone(),
                local_port: fwd.local_port,
            },
        )
    };
    let register_udp = |fwd: &Forward| {
        (
            AckKey::Udp(fwd.remote_port),
            Frame::RegisterUdpForward {
                remote_port: fwd.remote_port,
                local_host: fwd.local_host.clone(),
                local_port: fwd.local_port,
            },
        )
    };
    let register_domain = |domain: &DomainForward| {
        (
            AckKey::Domain(domain.kind, domain.domain.clone()),
            Frame::RegisterDomain {
                kind: domain.kind,
                domain: domain.domain.clone(),
                local_host: domain.local_host.clone(),
                local_port: domain.local_port,
            },
        )
    };

    // Adds + target changes.
    // (ack key, register frame, rollback frame if this add fails later)
    type ReloadAdd = (AckKey, Frame, Option<(AckKey, Frame)>);
    let mut adds: Vec<ReloadAdd> = Vec::new();
    for fwd in &new.tcp {
        match old.tcp_forward(fwd.remote_port) {
            None => {
                let (key, frame) = register_tcp(fwd);
                adds.push((
                    key,
                    frame,
                    Some((
                        AckKey::Unregister(ForwardKind::Tcp, fwd.remote_port, String::new()),
                        Frame::UnregisterForward {
                            kind: ForwardKind::Tcp,
                            remote_port: fwd.remote_port,
                            domain: String::new(),
                        },
                    )),
                ));
            }
            Some(previous) if previous != *fwd => {
                let (key, frame) = register_tcp(fwd);
                let (undo_key, undo_frame) = register_tcp(&previous);
                adds.push((key, frame, Some((undo_key, undo_frame))));
            }
            _ => {}
        }
    }
    for fwd in &new.udp {
        match old.udp_forward(fwd.remote_port) {
            None => {
                let (key, frame) = register_udp(fwd);
                adds.push((
                    key,
                    frame,
                    Some((
                        AckKey::Unregister(ForwardKind::Udp, fwd.remote_port, String::new()),
                        Frame::UnregisterForward {
                            kind: ForwardKind::Udp,
                            remote_port: fwd.remote_port,
                            domain: String::new(),
                        },
                    )),
                ));
            }
            Some(previous) if previous != *fwd => {
                let (key, frame) = register_udp(fwd);
                let (undo_key, undo_frame) = register_udp(&previous);
                adds.push((key, frame, Some((undo_key, undo_frame))));
            }
            _ => {}
        }
    }
    for domain in &new.domains {
        match old.domain_forward(domain.kind, &domain.domain) {
            None => {
                let (key, frame) = register_domain(domain);
                adds.push((
                    key,
                    frame,
                    Some((
                        AckKey::Unregister(domain.kind, 0, domain.domain.clone()),
                        Frame::UnregisterForward {
                            kind: domain.kind,
                            remote_port: 0,
                            domain: domain.domain.clone(),
                        },
                    )),
                ));
            }
            Some(previous) if previous != *domain => {
                let (key, frame) = register_domain(domain);
                let (undo_key, undo_frame) = register_domain(&previous);
                adds.push((key, frame, Some((undo_key, undo_frame))));
            }
            _ => {}
        }
    }

    for (key, frame, undo_op) in adds {
        match request_ack(sink, waiters, key, frame).await {
            Ok(()) => {
                applied += 1;
                if let Some(op) = undo_op {
                    undo.push(op);
                }
            }
            Err(message) => {
                // Roll back everything applied so far; the old
                // rules remain authoritative.
                for (undo_key, undo_frame) in undo.into_iter().rev() {
                    let _ = request_ack(sink, waiters, undo_key, undo_frame).await;
                }
                return Err(format!(
                    "registration rejected ({}); previous rules kept",
                    sanitize_for_log(&message)
                ));
            }
        }
    }

    // Removes (server-side unregister is idempotent; a failure
    // here is reported but does not roll back the adds — the
    // stale forward dies with the session or the next reload).
    let mut remove_warnings = Vec::new();
    let mut removes: Vec<(AckKey, Frame)> = Vec::new();
    for fwd in &old.tcp {
        if new.tcp_forward(fwd.remote_port).is_none() {
            removes.push((
                AckKey::Unregister(ForwardKind::Tcp, fwd.remote_port, String::new()),
                Frame::UnregisterForward {
                    kind: ForwardKind::Tcp,
                    remote_port: fwd.remote_port,
                    domain: String::new(),
                },
            ));
        }
    }
    for fwd in &old.udp {
        if new.udp_forward(fwd.remote_port).is_none() {
            removes.push((
                AckKey::Unregister(ForwardKind::Udp, fwd.remote_port, String::new()),
                Frame::UnregisterForward {
                    kind: ForwardKind::Udp,
                    remote_port: fwd.remote_port,
                    domain: String::new(),
                },
            ));
        }
    }
    for domain in &old.domains {
        if new.domain_forward(domain.kind, &domain.domain).is_none() {
            removes.push((
                AckKey::Unregister(domain.kind, 0, domain.domain.clone()),
                Frame::UnregisterForward {
                    kind: domain.kind,
                    remote_port: 0,
                    domain: domain.domain.clone(),
                },
            ));
        }
    }
    for (key, frame) in removes {
        match request_ack(sink, waiters, key, frame).await {
            Ok(()) => applied += 1,
            Err(message) => remove_warnings.push(message),
        }
    }

    // Commit locally only after the server accepted the adds.
    *shared.rules.lock().unwrap() = new.clone();
    shared.limiters.set_rate(new.rate_limit_bps);
    if remove_warnings.is_empty() {
        Ok(format!("{} change(s) applied", applied))
    } else {
        Ok(format!(
            "{} change(s) applied; {} removal(s) not confirmed ({})",
            applied,
            remove_warnings.len(),
            sanitize_for_log(&remove_warnings[0])
        ))
    }
}

/// One client hot-reload attempt: parse + baseline + validate,
/// then diff-apply. Any failure keeps the previous rules.
async fn reload_client_config(
    shared: &Arc<SharedClient>,
    baseline: &ReloadBaseline,
    path: &Path,
) -> Result<String, String> {
    let cfg = FileConfig::load(path).map_err(|e| e.to_string())?;
    baseline.check_file(&cfg).map_err(|e| e.to_string())?;
    let new_rules = rules_from_file(&cfg).map_err(|e| e.to_string())?;
    let old_rules = shared.rules.lock().unwrap().clone();
    if old_rules == new_rules {
        return Ok("no forwarding-rule changes".to_string());
    }
    let session = shared.session.lock().unwrap().clone();
    match session {
        Some((sink, waiters)) => {
            apply_rules_diff(shared, &sink, &waiters, &old_rules, &new_rules).await
        }
        None => {
            *shared.rules.lock().unwrap() = new_rules.clone();
            shared.limiters.set_rate(new_rules.rate_limit_bps);
            Ok("rules updated; will apply on next connect".to_string())
        }
    }
}

/// Poll the config file once a second (content hash) and reload
/// forwarding rules on change. Failures are logged + reported and
/// not retried until the file changes again.
async fn watch_client_config(
    shared: Arc<SharedClient>,
    baseline: ReloadBaseline,
    path: PathBuf,
    status: Option<mpsc::Sender<ClientEvent>>,
) {
    fn file_hash(path: &Path) -> Option<[u8; 32]> {
        std::fs::read(path).ok().map(|bytes| {
            let mut h = Sha256::new();
            h.update(&bytes);
            h.finalize().into()
        })
    }
    let mut last = file_hash(&path);
    loop {
        sleep(Duration::from_secs(1)).await;
        let current = file_hash(&path);
        if current != last {
            last = current;
            if current.is_none() {
                tracing::warn!(
                    "config file {} disappeared; keeping current rules",
                    path.display()
                );
                continue;
            }
            match reload_client_config(&shared, &baseline, &path).await {
                Ok(summary) => {
                    tracing::info!("config reloaded from {}: {}", path.display(), summary);
                    report_status(
                        &status,
                        ClientEvent::ConfigReloaded {
                            ok: true,
                            message: summary,
                        },
                    );
                }
                Err(message) => {
                    tracing::error!(
                        "config reload from {} failed, keeping previous rules: {}",
                        path.display(),
                        message
                    );
                    report_status(&status, ClientEvent::ConfigReloaded { ok: false, message });
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Operator-request handling, shared by the server-relay dispatch
// loop and P2P direct links: the same opt-in gates, caps and
// refusals apply on both paths, and replies go to the sink the
// request arrived on.
// ---------------------------------------------------------------------------

/// One live shell run in the registry: which sink owns it
/// (relay vs a P2P direct link), its abort handle once
/// spawned, and a token distinguishing this run from a later
/// run reusing the session id.
struct ShellTaskEntry {
    owner_sink: u64,
    abort: Option<AbortHandle>,
    token: u64,
}

type ShellTasks = Arc<Mutex<HashMap<u32, ShellTaskEntry>>>;

static NEXT_SHELL_TOKEN: AtomicU64 = AtomicU64::new(1);

#[derive(Clone)]
struct OperatorCtx {
    enable_shell: bool,
    enable_files: bool,
    clipboard_sync: bool,
    desktop: Option<DesktopConfig>,
    file_root: PathBuf,
    uploads: UploadMap,
    shell_sem: Arc<Semaphore>,
    transfer_sem: Arc<Semaphore>,
    list_sem: Arc<Semaphore>,
    desktop_service: Arc<DesktopService>,
    tasks: Arc<TaskSet>,
    /// Live shell runs by session id. Registered before the
    /// run spawns so a dying P2P link can abort exactly its
    /// own runs; removed by the run itself on completion.
    shell_tasks: ShellTasks,
}

/// True for frames an operator sends a client (shell / file /
/// desktop / clipboard / ping). Everything else on the relay
/// channel is server-originated (forwards, acks, streams).
fn is_operator_frame(frame: &Frame) -> bool {
    matches!(
        frame,
        Frame::ShellRun { .. }
            | Frame::FileList { .. }
            | Frame::FileGet { .. }
            | Frame::FilePut { .. }
            | Frame::FileData { .. }
            | Frame::FileDataEnd { .. }
            | Frame::DesktopStart { .. }
            | Frame::DesktopStop { .. }
            | Frame::DesktopInput { .. }
            | Frame::DesktopKeyframeRequest { .. }
            | Frame::DesktopMonitorsRequest { .. }
            | Frame::DesktopSelectMonitor { .. }
            | Frame::ClipboardSyncState { .. }
            | Frame::ClipboardSet { .. }
            | Frame::Ping
            | Frame::Pong
    )
}

/// Handle one operator frame arriving on `sink`. Returns false
/// for frames that are not operator requests (the caller logs
/// and ignores them); a direct link drops such frames, the relay
/// loop never routes them here.
async fn handle_operator_frame(frame: Frame, sink: &FrameSink, ctx: &OperatorCtx) -> bool {
    match frame {
        Frame::ShellRun {
            session_id,
            shell,
            command,
            timeout_secs,
            ..
        } => {
            // Never log the command text (audit H7): it may
            // contain passwords.
            if !ctx.enable_shell {
                tracing::info!(
                    "shell run refused (session {}): shell not enabled on this client",
                    session_id
                );
                send_ctrl_best_effort(
                    sink,
                    Frame::ShellExit {
                        session_id,
                        code: -1,
                        message: "shell is not enabled on this client \
                                  (restart it with --enable-shell)"
                            .to_string(),
                    },
                )
                .await;
                return true;
            }
            match ctx.shell_sem.clone().try_acquire_owned() {
                Ok(permit) => {
                    // Register before spawning: a dying P2P link
                    // aborts exactly the runs it owns via this
                    // registry, and a duplicate session id must
                    // not overwrite (and orphan) a live run's
                    // abort handle. The token lets the run
                    // remove only its own entry on completion,
                    // even if it finishes before the abort
                    // handle is filled in below.
                    let token = NEXT_SHELL_TOKEN.fetch_add(1, Ordering::SeqCst);
                    let duplicate = {
                        let mut shell_tasks = ctx.shell_tasks.lock().unwrap();
                        match shell_tasks.entry(session_id) {
                            std::collections::hash_map::Entry::Occupied(_) => true,
                            std::collections::hash_map::Entry::Vacant(entry) => {
                                entry.insert(ShellTaskEntry {
                                    owner_sink: sink.id(),
                                    abort: None,
                                    token,
                                });
                                false
                            }
                        }
                    };
                    if duplicate {
                        tracing::warn!("duplicate shell session id {}; refusing", session_id);
                        send_ctrl_best_effort(
                            sink,
                            Frame::ShellExit {
                                session_id,
                                code: -1,
                                message: "shell session id already in use".to_string(),
                            },
                        )
                        .await;
                        return true;
                    }
                    tracing::info!("shell run requested (session {})", session_id);
                    let shell_tasks = ctx.shell_tasks.clone();
                    let tasks = ctx.tasks.clone();
                    let sink2 = sink.clone();
                    let file_root = ctx.file_root.clone();
                    let abort = ctx.tasks.spawn(async move {
                        run_shell(
                            sink2,
                            session_id,
                            shell,
                            command,
                            timeout_secs,
                            file_root,
                            permit,
                            tasks,
                        )
                        .await;
                        let mut shell_tasks = shell_tasks.lock().unwrap();
                        if matches!(
                            shell_tasks.get(&session_id),
                            Some(e) if e.token == token
                        ) {
                            shell_tasks.remove(&session_id);
                        }
                    });
                    match abort {
                        Some(abort) => {
                            let mut shell_tasks = ctx.shell_tasks.lock().unwrap();
                            match shell_tasks.get_mut(&session_id) {
                                Some(entry) if entry.token == token => {
                                    entry.abort = Some(abort);
                                }
                                // Already finished and removed
                                // itself, or torn down by the
                                // owning link while spawning:
                                // abort rather than run orphaned.
                                _ => abort.abort(),
                            }
                        }
                        None => {
                            // Task set is shutting down; the run
                            // never started.
                            {
                                let mut shell_tasks = ctx.shell_tasks.lock().unwrap();
                                if matches!(
                                    shell_tasks.get(&session_id),
                                    Some(e) if e.token == token
                                ) {
                                    shell_tasks.remove(&session_id);
                                }
                            }
                            send_ctrl_best_effort(
                                sink,
                                Frame::ShellExit {
                                    session_id,
                                    code: -1,
                                    message: "client is shutting down".to_string(),
                                },
                            )
                            .await;
                        }
                    }
                }
                Err(_) => {
                    tracing::warn!(
                        "shell concurrency cap {} reached; refusing session {}",
                        MAX_SHELL_RUNS,
                        session_id
                    );
                    send_ctrl_best_effort(
                        sink,
                        Frame::ShellExit {
                            session_id,
                            code: -1,
                            message: format!(
                                "too many concurrent shell runs (max {})",
                                MAX_SHELL_RUNS
                            ),
                        },
                    )
                    .await;
                }
            }
        }
        Frame::FileList {
            request_id, path, ..
        } => {
            if !ctx.enable_files {
                send_ctrl_best_effort(
                    sink,
                    Frame::FileListResult {
                        request_id,
                        ok: false,
                        message: "file access is not enabled on this client \
                                  (restart it with --enable-files)"
                            .to_string(),
                        entries: Vec::new(),
                    },
                )
                .await;
                return true;
            }
            match ctx.list_sem.clone().try_acquire_owned() {
                Ok(permit) => {
                    let sink2 = sink.clone();
                    let root = ctx.file_root.clone();
                    ctx.tasks.spawn(async move {
                        let _permit = permit;
                        let (ok, message, entries) = match handle_file_list(&root, &path).await {
                            Ok((entries, note)) => (true, note, entries),
                            Err(e) => (false, sanitize_for_log(&e.to_string()), Vec::new()),
                        };
                        tracing::info!("file list {} -> ok={}", sanitize_for_log(&path), ok);
                        send_ctrl_best_effort(
                            &sink2,
                            Frame::FileListResult {
                                request_id,
                                ok,
                                message,
                                entries,
                            },
                        )
                        .await;
                    });
                }
                Err(_) => {
                    send_ctrl_best_effort(
                        sink,
                        Frame::FileListResult {
                            request_id,
                            ok: false,
                            message: "too many concurrent file lists".to_string(),
                            entries: Vec::new(),
                        },
                    )
                    .await;
                }
            }
        }
        Frame::FileGet {
            request_id, path, ..
        } => {
            if !ctx.enable_files {
                send_ctrl_best_effort(
                    sink,
                    Frame::FileGetMeta {
                        request_id,
                        ok: false,
                        message: "file access is not enabled on this client \
                                  (restart it with --enable-files)"
                            .to_string(),
                        size: 0,
                        sha256: [0u8; 32],
                    },
                )
                .await;
                return true;
            }
            match ctx.transfer_sem.clone().try_acquire_owned() {
                Ok(permit) => {
                    let sink2 = sink.clone();
                    let root = ctx.file_root.clone();
                    ctx.tasks.spawn(async move {
                        let _permit = permit;
                        if let Err(e) =
                            handle_file_get(sink2.clone(), request_id, &root, &path).await
                        {
                            tracing::info!(
                                "file download {} failed: {}",
                                sanitize_for_log(&path),
                                sanitize_for_log(&e.to_string())
                            );
                            send_ctrl_best_effort(
                                &sink2,
                                Frame::FileGetMeta {
                                    request_id,
                                    ok: false,
                                    message: sanitize_for_log(&e.to_string()),
                                    size: 0,
                                    sha256: [0u8; 32],
                                },
                            )
                            .await;
                        }
                    });
                }
                Err(_) => {
                    send_ctrl_best_effort(
                        sink,
                        Frame::FileGetMeta {
                            request_id,
                            ok: false,
                            message: format!(
                                "too many concurrent file transfers (max {})",
                                MAX_TRANSFERS
                            ),
                            size: 0,
                            sha256: [0u8; 32],
                        },
                    )
                    .await;
                }
            }
        }
        Frame::FilePut {
            request_id,
            path,
            size,
            sha256,
            ..
        } => {
            if !ctx.enable_files {
                send_ctrl_best_effort(
                    sink,
                    Frame::FilePutAck {
                        request_id,
                        ok: false,
                        message: "file access is not enabled on this client \
                                  (restart it with --enable-files)"
                            .to_string(),
                    },
                )
                .await;
                return true;
            }
            // Reserve the slot synchronously (duplicate id and
            // transfer cap), prepare on the upload task so disk
            // IO never stalls dispatch or holds a global lock.
            let permit = match ctx.transfer_sem.clone().try_acquire_owned() {
                Ok(p) => p,
                Err(_) => {
                    send_ctrl_best_effort(
                        sink,
                        Frame::FilePutAck {
                            request_id,
                            ok: false,
                            message: format!(
                                "too many concurrent file transfers (max {})",
                                MAX_TRANSFERS
                            ),
                        },
                    )
                    .await;
                    return true;
                }
            };
            let (tx, rx) = mpsc::channel::<UploadMsg>(UPLOAD_QUEUE_CAP);
            let temp_path: Arc<Mutex<Option<PathBuf>>> = Arc::new(Mutex::new(None));
            let duplicate = {
                let mut ups = ctx.uploads.lock().unwrap();
                if let std::collections::hash_map::Entry::Vacant(e) = ups.entry(request_id) {
                    e.insert(UploadHandle {
                        owner_sink: sink.id(),
                        tx: tx.clone(),
                        last_activity: Arc::new(Mutex::new(Instant::now())),
                        temp_path: temp_path.clone(),
                        abort: None,
                    });
                    false
                } else {
                    true
                }
            };
            if duplicate {
                tracing::warn!("duplicate upload request_id {}; refusing", request_id);
                send_ctrl_best_effort(
                    sink,
                    Frame::FilePutAck {
                        request_id,
                        ok: false,
                        message: "duplicate upload request_id".to_string(),
                    },
                )
                .await;
                return true;
            }
            let abort = ctx.tasks.spawn(upload_task(
                sink.clone(),
                request_id,
                ctx.file_root.clone(),
                path,
                size,
                sha256,
                rx,
                tx.clone(),
                ctx.uploads.clone(),
                temp_path,
                permit,
            ));
            if let Some(handle) = ctx.uploads.lock().unwrap().get_mut(&request_id) {
                handle.abort = abort;
            }
        }
        Frame::FileData { request_id, data } => {
            let handle = {
                let ups = ctx.uploads.lock().unwrap();
                ups.get(&request_id).map(|h| {
                    *h.last_activity.lock().unwrap() = Instant::now();
                    h.tx.clone()
                })
            };
            if let Some(tx) = handle {
                // Bounded wait for the disk-writer queue: bulk
                // uploads backpressure instead of aborting the
                // moment the queue fills.
                match timeout(RELAY_WAIT, tx.send(UploadMsg::Data(data))).await {
                    Ok(Ok(())) => {}
                    Ok(Err(_)) => {
                        abort_upload(&ctx.uploads, request_id);
                    }
                    Err(_) => {
                        tracing::warn!("upload {} writer stuck; aborting upload", request_id);
                        abort_upload(&ctx.uploads, request_id);
                        send_ctrl_best_effort(
                            sink,
                            Frame::FileResult {
                                request_id,
                                ok: false,
                                message: "upload aborted: client cannot keep up".to_string(),
                            },
                        )
                        .await;
                    }
                }
            }
            // Unknown request id: stale or duplicate chunk; ignore.
        }
        Frame::FileDataEnd { request_id } => {
            let tx = {
                let ups = ctx.uploads.lock().unwrap();
                ups.get(&request_id).map(|h| h.tx.clone())
            };
            if let Some(tx) = tx {
                if timeout(RELAY_WAIT, tx.send(UploadMsg::End))
                    .await
                    .map(|r| r.is_err())
                    .unwrap_or(true)
                {
                    abort_upload(&ctx.uploads, request_id);
                    send_ctrl_best_effort(
                        sink,
                        Frame::FileResult {
                            request_id,
                            ok: false,
                            message: "upload aborted: client cannot keep up".to_string(),
                        },
                    )
                    .await;
                }
            }
        }
        Frame::DesktopStart {
            session_id,
            fps,
            quality,
            format,
            ..
        } => {
            let Some(owner_cfg) = ctx.desktop else {
                tracing::info!(
                    "desktop session {} refused: sharing not enabled on this client",
                    session_id
                );
                send_ctrl_best_effort(
                    sink,
                    Frame::DesktopStartAck {
                        session_id,
                        ok: false,
                        message: "desktop sharing is not enabled on this client \
                            (restart it with --desktop)"
                            .to_string(),
                        width: 0,
                        height: 0,
                    },
                )
                .await;
                return true;
            };
            // Owner caps win: fps/quality are min(owner,
            // operator) (audit H1/M4). Format negotiation:
            // diff only when operator and owner both chose
            // it, full-frame fallback otherwise (diff.rs).
            let fmt = negotiate_format(format, owner_cfg.format);
            let cfg =
                DesktopConfig::new(owner_cfg.fps.min(fps), owner_cfg.quality.min(quality), fmt);
            if let Err(message) = ctx
                .desktop_service
                .start_with_sink(session_id, cfg, sink.clone())
                .await
            {
                send_ctrl_best_effort(
                    sink,
                    Frame::DesktopStartAck {
                        session_id,
                        ok: false,
                        message,
                        width: 0,
                        height: 0,
                    },
                )
                .await;
            }
        }
        Frame::DesktopStop { session_id } => {
            ctx.desktop_service.stop(session_id).await;
        }
        Frame::DesktopInput {
            session_id,
            kind,
            x,
            y,
            key,
            pressed,
        } => {
            ctx.desktop_service
                .input(session_id, kind, x, y, key, pressed);
        }
        Frame::DesktopKeyframeRequest {
            session_id,
            last_good_seq,
        } => {
            ctx.desktop_service
                .keyframe_request(session_id, last_good_seq);
        }
        Frame::DesktopMonitorsRequest { request_id, .. } => {
            // Display layout is part of screen sharing: a
            // client whose owner did not enable --desktop
            // refuses the list too, with a reason.
            if ctx.desktop.is_none() {
                tracing::info!(
                    "display list request {} refused: sharing not enabled on this client",
                    request_id
                );
                send_ctrl_best_effort(
                    sink,
                    Frame::DesktopMonitors {
                        request_id,
                        ok: false,
                        message: "desktop sharing is not enabled on this client \
                            (restart it with --desktop)"
                            .to_string(),
                        monitors: Vec::new(),
                    },
                )
                .await;
            } else if let Err(message) = ctx
                .desktop_service
                .monitors_with_sink(request_id, sink.clone())
                .await
            {
                send_ctrl_best_effort(
                    sink,
                    Frame::DesktopMonitors {
                        request_id,
                        ok: false,
                        message,
                        monitors: Vec::new(),
                    },
                )
                .await;
            }
        }
        Frame::DesktopSelectMonitor {
            session_id,
            monitor,
        } => {
            if ctx.desktop.is_none() {
                tracing::info!(
                    "display selection for session {} ignored: sharing not enabled",
                    session_id
                );
            } else {
                ctx.desktop_service.select_monitor(session_id, monitor);
            }
        }
        Frame::ClipboardSyncState {
            session_id,
            enabled,
            ..
        } => {
            if enabled && !ctx.clipboard_sync {
                // Owner never opted in: refuse cleanly, and
                // the clipboard is not read or written.
                tracing::info!(
                    "clipboard sync session {} refused: not enabled on this client",
                    session_id
                );
                send_ctrl_best_effort(
                    sink,
                    Frame::ClipboardSyncState {
                        session_id,
                        enabled: false,
                        message: "clipboard sync is not enabled on this client \
                            (restart it with --clipboard)"
                            .to_string(),
                    },
                )
                .await;
            } else if enabled {
                if let Err(message) = ctx
                    .desktop_service
                    .clipboard_enable_with_sink(session_id, sink.clone())
                    .await
                {
                    send_ctrl_best_effort(
                        sink,
                        Frame::ClipboardSyncState {
                            session_id,
                            enabled: false,
                            message,
                        },
                    )
                    .await;
                }
            } else {
                ctx.desktop_service.clipboard_disable(session_id).await;
            }
        }
        Frame::ClipboardSet { session_id, data } => {
            if !ctx.clipboard_sync {
                tracing::info!(
                    "clipboard text for session {} ignored: sync not enabled on this client",
                    session_id
                );
            } else {
                ctx.desktop_service.clipboard_set(session_id, data).await;
            }
        }
        Frame::Ping => {
            send_ctrl_best_effort(sink, Frame::Pong).await;
        }
        Frame::Pong => {}
        _ => return false,
    }
    true
}

// ---------------------------------------------------------------------------
// P2P direct links (client side). An offer arrives over the relay
// signalling channel; with the owner's opt-in on, we answer with
// our candidates + ephemeral key and punch. The established link
// carries the same operator frames as the relay, through the
// same handler and opt-in gates. Operator-chosen ids are
// translated into a client-local id space per link, so a direct
// session can never collide with a relayed wire id (or another
// link's ids) in the shared session/upload/desktop maps.
// ---------------------------------------------------------------------------

/// Concurrent direct links one client will hold.
const MAX_P2P_LINKS: usize = 4;

const ID_KIND_SHELL: u8 = 1;
const ID_KIND_FILE: u8 = 2;
const ID_KIND_DESKTOP: u8 = 3;
const ID_KIND_CLIPBOARD: u8 = 4;
const ID_KIND_MONITORS: u8 = 5;

/// (kind, id) of an operator->client frame, when it carries one.
fn operator_frame_id(frame: &Frame) -> Option<(u8, u32)> {
    match frame {
        Frame::ShellRun { session_id, .. } => Some((ID_KIND_SHELL, *session_id)),
        Frame::FileList { request_id, .. }
        | Frame::FileGet { request_id, .. }
        | Frame::FilePut { request_id, .. }
        | Frame::FileData { request_id, .. }
        | Frame::FileDataEnd { request_id } => Some((ID_KIND_FILE, *request_id)),
        Frame::DesktopStart { session_id, .. }
        | Frame::DesktopStop { session_id }
        | Frame::DesktopInput { session_id, .. }
        | Frame::DesktopKeyframeRequest { session_id, .. }
        | Frame::DesktopSelectMonitor { session_id, .. } => Some((ID_KIND_DESKTOP, *session_id)),
        Frame::DesktopMonitorsRequest { request_id, .. } => Some((ID_KIND_MONITORS, *request_id)),
        Frame::ClipboardSyncState { session_id, .. } | Frame::ClipboardSet { session_id, .. } => {
            Some((ID_KIND_CLIPBOARD, *session_id))
        }
        _ => None,
    }
}

/// True when the frame starts a new id (vs. continuing one).
fn operator_frame_starts(frame: &Frame) -> bool {
    matches!(
        frame,
        Frame::ShellRun { .. }
            | Frame::FileList { .. }
            | Frame::FileGet { .. }
            | Frame::FilePut { .. }
            | Frame::DesktopStart { .. }
            | Frame::DesktopMonitorsRequest { .. }
            | Frame::ClipboardSyncState { enabled: true, .. }
    )
}

fn set_operator_frame_id(frame: &mut Frame, id: u32) {
    match frame {
        Frame::ShellRun { session_id, .. }
        | Frame::DesktopStart { session_id, .. }
        | Frame::DesktopStop { session_id }
        | Frame::DesktopInput { session_id, .. }
        | Frame::DesktopKeyframeRequest { session_id, .. }
        | Frame::DesktopSelectMonitor { session_id, .. }
        | Frame::ClipboardSyncState { session_id, .. }
        | Frame::ClipboardSet { session_id, .. } => *session_id = id,
        Frame::FileList { request_id, .. }
        | Frame::FileGet { request_id, .. }
        | Frame::FilePut { request_id, .. }
        | Frame::FileData { request_id, .. }
        | Frame::FileDataEnd { request_id }
        | Frame::DesktopMonitorsRequest { request_id, .. } => *request_id = id,
        _ => {}
    }
}

/// (kind, id, terminal) of a client->operator reply frame.
fn reply_frame_id(frame: &Frame) -> Option<(u8, u32, bool)> {
    match frame {
        Frame::ShellOutput { session_id, .. } => Some((ID_KIND_SHELL, *session_id, false)),
        Frame::ShellExit { session_id, .. } => Some((ID_KIND_SHELL, *session_id, true)),
        Frame::FileListResult { request_id, .. } => Some((ID_KIND_FILE, *request_id, true)),
        Frame::FileGetMeta { request_id, ok, .. } => Some((ID_KIND_FILE, *request_id, !*ok)),
        Frame::FileData { request_id, .. } => Some((ID_KIND_FILE, *request_id, false)),
        Frame::FileDataEnd { request_id } => Some((ID_KIND_FILE, *request_id, true)),
        Frame::FilePutAck { request_id, ok, .. } => Some((ID_KIND_FILE, *request_id, !*ok)),
        Frame::FileResult { request_id, .. } => Some((ID_KIND_FILE, *request_id, true)),
        Frame::DesktopStartAck { session_id, ok, .. } => Some((ID_KIND_DESKTOP, *session_id, !*ok)),
        Frame::DesktopFrame { session_id, .. } => Some((ID_KIND_DESKTOP, *session_id, false)),
        Frame::DesktopStop { session_id } => Some((ID_KIND_DESKTOP, *session_id, true)),
        Frame::DesktopSelectMonitorAck { session_id, .. } => {
            Some((ID_KIND_DESKTOP, *session_id, false))
        }
        Frame::DesktopCursor { session_id, .. } => Some((ID_KIND_DESKTOP, *session_id, false)),
        Frame::DesktopMonitors { request_id, .. } => Some((ID_KIND_MONITORS, *request_id, true)),
        Frame::ClipboardSyncState {
            session_id,
            enabled,
            ..
        } => Some((ID_KIND_CLIPBOARD, *session_id, !*enabled)),
        Frame::ClipboardSet { session_id, .. } => Some((ID_KIND_CLIPBOARD, *session_id, false)),
        _ => None,
    }
}

fn set_reply_frame_id(frame: &mut Frame, id: u32) {
    match frame {
        Frame::ShellOutput { session_id, .. }
        | Frame::ShellExit { session_id, .. }
        | Frame::DesktopStartAck { session_id, .. }
        | Frame::DesktopFrame { session_id, .. }
        | Frame::DesktopStop { session_id }
        | Frame::DesktopSelectMonitorAck { session_id, .. }
        | Frame::DesktopCursor { session_id, .. }
        | Frame::ClipboardSyncState { session_id, .. }
        | Frame::ClipboardSet { session_id, .. } => *session_id = id,
        Frame::FileListResult { request_id, .. }
        | Frame::FileGetMeta { request_id, .. }
        | Frame::FileData { request_id, .. }
        | Frame::FileDataEnd { request_id }
        | Frame::FilePutAck { request_id, .. }
        | Frame::FileResult { request_id, .. }
        | Frame::DesktopMonitors { request_id, .. } => *request_id = id,
        _ => {}
    }
}

/// Per-link id translation tables.
#[derive(Default)]
struct IdMap {
    forward: HashMap<(u8, u32), u32>,
    reverse: HashMap<(u8, u32), u32>,
    next_local: u32,
}

impl IdMap {
    fn new() -> IdMap {
        IdMap {
            forward: HashMap::new(),
            reverse: HashMap::new(),
            next_local: random_u32().max(1),
        }
    }

    /// Translate an inbound operator frame's id to the local
    /// space. `None` = continuing frame for an unknown id (drop).
    fn inbound(&mut self, frame: &mut Frame) -> bool {
        let Some((kind, op_id)) = operator_frame_id(frame) else {
            return true;
        };
        if let Some(local) = self.forward.get(&(kind, op_id)).copied() {
            set_operator_frame_id(frame, local);
            return true;
        }
        if !operator_frame_starts(frame) {
            return false;
        }
        loop {
            let local = self.next_local;
            self.next_local = self.next_local.wrapping_add(1).max(1);
            if !self.reverse.contains_key(&(kind, local)) {
                self.forward.insert((kind, op_id), local);
                self.reverse.insert((kind, local), op_id);
                set_operator_frame_id(frame, local);
                return true;
            }
        }
    }

    /// Translate an outbound reply frame's id back. `None` =
    /// reply for an unknown local id (drop).
    fn outbound(&mut self, frame: &mut Frame) -> bool {
        let Some((kind, local, terminal)) = reply_frame_id(frame) else {
            return true;
        };
        let Some(op_id) = self.reverse.get(&(kind, local)).copied() else {
            return false;
        };
        set_reply_frame_id(frame, op_id);
        if terminal {
            self.reverse.remove(&(kind, local));
            self.forward.remove(&(kind, op_id));
        }
        true
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_p2p_offer(
    opts: &ClientOptions,
    status: &Option<mpsc::Sender<ClientEvent>>,
    sink: &FrameSink,
    ctx: &OperatorCtx,
    seen: &Arc<Mutex<crate::p2p::SeenSessions>>,
    links: &Arc<std::sync::atomic::AtomicUsize>,
    session_id: [u8; 16],
    token: [u8; 32],
    ttl_secs: u32,
    public_key: [u8; 32],
    candidates: Vec<String>,
) {
    let refuse = |message: &str| Frame::P2pAnswer {
        session_id,
        request_id: 0,
        ok: false,
        token: [0u8; 32],
        public_key: [0u8; 32],
        candidates: Vec::new(),
        message: message.to_string(),
    };
    if !opts.p2p {
        tracing::info!("p2p direct link refused: not enabled on this client");
        send_ctrl_best_effort(
            sink,
            refuse("p2p direct link is not enabled on this client (restart it with --p2p)"),
        )
        .await;
        return;
    }
    if ttl_secs == 0 || !seen.lock().unwrap().check_and_record(&session_id) {
        // Expired or replayed signalling: the token is
        // single-use, a second offer with the same session id
        // is never honoured.
        tracing::warn!("p2p offer refused: expired or replayed session");
        send_ctrl_best_effort(sink, refuse("p2p session expired or already used")).await;
        return;
    }
    if links.load(Ordering::SeqCst) >= MAX_P2P_LINKS {
        send_ctrl_best_effort(sink, refuse("too many p2p direct links")).await;
        return;
    }
    let peer_candidates = crate::p2p::parse_candidates(&candidates);
    if peer_candidates.is_empty() {
        send_ctrl_best_effort(sink, refuse("no usable p2p candidates")).await;
        return;
    }
    links.fetch_add(1, Ordering::SeqCst);
    let server = opts.server.clone();
    let status = status.clone();
    let sink = sink.clone();
    let ctx = ctx.clone();
    let links = links.clone();
    let tasks = ctx.tasks.clone();
    tasks.spawn(async move {
        let result = run_p2p_link(
            &server,
            &status,
            &sink,
            &ctx,
            session_id,
            token,
            public_key,
            peer_candidates,
        )
        .await;
        if let Err(message) = result {
            tracing::info!("p2p direct link failed: {}", message);
            report_status(
                &status,
                ClientEvent::P2pState {
                    direct: false,
                    peer: String::new(),
                    message,
                },
            );
        }
        links.fetch_sub(1, Ordering::SeqCst);
    });
}

/// Answer one offer, punch, then serve operator frames over the
/// direct link until it ends. Errors before the answer are
/// reported to the operator as a refusal; errors after it just
/// end the attempt (the operator's punch times out to relay).
#[allow(clippy::too_many_arguments)]
async fn run_p2p_link(
    server: &str,
    status: &Option<mpsc::Sender<ClientEvent>>,
    sink: &FrameSink,
    ctx: &OperatorCtx,
    session_id: [u8; 16],
    token: [u8; 32],
    peer_public_key: [u8; 32],
    peer_candidates: Vec<std::net::SocketAddr>,
) -> std::result::Result<(), String> {
    // Everything before the answer: on failure, refuse
    // explicitly so the operator falls back at once instead of
    // waiting out its signalling timeout.
    let prepared = async {
        let server_addr = resolve_server_addr(server).await;
        let (local_port, my_candidates) = crate::p2p::gather_candidates(server_addr)
            .await
            .map_err(|e| format!("p2p candidate gathering failed: {}", e))?;
        let ephemeral = crate::p2p::EphemeralKey::generate()
            .map_err(|e| format!("p2p key generation failed: {}", e))?;
        let my_public = ephemeral.public_key();
        let keys = ephemeral
            .derive(
                &peer_public_key,
                &token,
                &session_id,
                crate::p2p::Role::Client,
            )
            .map_err(|e| format!("p2p key agreement failed: {}", e))?;
        Ok::<_, String>((local_port, my_candidates, my_public, keys))
    }
    .await;
    let (local_port, my_candidates, my_public, keys) = match prepared {
        Ok(v) => v,
        Err(message) => {
            send_ctrl_best_effort(
                sink,
                Frame::P2pAnswer {
                    session_id,
                    request_id: 0,
                    ok: false,
                    token: [0u8; 32],
                    public_key: [0u8; 32],
                    candidates: Vec::new(),
                    message: message.clone(),
                },
            )
            .await;
            return Err(message);
        }
    };
    send_ctrl(
        sink,
        Frame::P2pAnswer {
            session_id,
            request_id: 0,
            ok: true,
            token: [0u8; 32],
            public_key: my_public,
            candidates: crate::p2p::format_candidates(&my_candidates),
            message: String::new(),
        },
    )
    .await?;
    let link = crate::p2p::establish(
        local_port,
        peer_candidates,
        keys,
        session_id,
        crate::p2p::Role::Client,
        crate::p2p::PUNCH_TIMEOUT,
    )
    .await
    .map_err(|e| format!("{}; staying on relay", e))?;
    let peer = link.peer.to_string();
    let link_close = link.close_handle();
    report_status(
        status,
        ClientEvent::P2pState {
            direct: true,
            peer: peer.clone(),
            message: "direct link established".to_string(),
        },
    );
    let (mut read_half, write_half) = tokio::io::split(link.stream);
    // Replies pass through an id-translating pump: handlers write
    // local ids into the direct sink, the pump rewrites them to
    // the operator's ids on the wire.
    let id_map = Arc::new(Mutex::new(IdMap::new()));
    let (pump_in, mut pump_out) = tokio::io::duplex(256 * 1024);
    let (direct_sink, writer_task) = spawn_writer(pump_in);
    let direct_sink_id = direct_sink.id();
    let pump_map = id_map.clone();
    let pump = tokio::spawn(async move {
        let mut write_half = write_half;
        while let Ok(Some(mut frame)) = read_frame(&mut pump_out).await {
            if !pump_map.lock().unwrap().outbound(&mut frame) {
                continue;
            }
            if crate::protocol::write_frame(&mut write_half, &frame)
                .await
                .is_err()
            {
                break;
            }
        }
        let _ = tokio::io::AsyncWriteExt::shutdown(&mut write_half).await;
    });
    loop {
        match timeout(FRAME_DEADLINE, read_frame(&mut read_half)).await {
            Ok(Ok(Some(mut frame))) => {
                if !is_operator_frame(&frame) {
                    tracing::info!("direct link sent non-operator frame: {:?}", frame);
                    continue;
                }
                if !id_map.lock().unwrap().inbound(&mut frame) {
                    tracing::info!("direct link frame for unknown id dropped: {:?}", frame);
                    continue;
                }
                handle_operator_frame(frame, &direct_sink, ctx).await;
            }
            Ok(Ok(None)) => break,
            Ok(Err(e)) => {
                tracing::info!("direct link read error: {}", e);
                break;
            }
            Err(_) => {
                tracing::info!("direct link idle for {:?}; closing", FRAME_DEADLINE);
                break;
            }
        }
    }
    // Link over: tear down only this link's sessions. Desktop /
    // clipboard operators re-establish over relay; shell runs
    // are killed and uploads aborted (no resume in the protocol,
    // the operator reports the failure explicitly).
    ctx.desktop_service
        .stop_sessions_for_sink(direct_sink_id)
        .await;
    let owned_uploads: Vec<u32> = {
        let uploads = ctx.uploads.lock().unwrap();
        uploads
            .iter()
            .filter(|(_, h)| h.owner_sink == direct_sink_id)
            .map(|(id, _)| *id)
            .collect()
    };
    for request_id in owned_uploads {
        abort_upload(&ctx.uploads, request_id);
    }
    let owned_shells: Vec<AbortHandle> = {
        let mut shell_tasks = ctx.shell_tasks.lock().unwrap();
        let ids: Vec<u32> = shell_tasks
            .iter()
            .filter(|(_, e)| e.owner_sink == direct_sink_id)
            .map(|(id, _)| *id)
            .collect();
        // An entry whose abort handle is not filled in yet is
        // mid-spawn on another task; removing it here makes
        // the spawner abort the run instead of registering it.
        ids.into_iter()
            .filter_map(|id| shell_tasks.remove(&id).and_then(|e| e.abort))
            .collect()
    };
    for abort in owned_shells {
        abort.abort();
    }
    direct_sink.close();
    let _ = timeout(Duration::from_secs(2), writer_task).await;
    pump.abort();
    link_close.close();
    report_status(
        status,
        ClientEvent::P2pState {
            direct: false,
            peer: peer.clone(),
            message: "direct link ended; relay carries on".to_string(),
        },
    );
    tracing::info!("p2p direct link to {} ended; relay carries on", peer);
    Ok(())
}

/// Resolve the control server address for candidate gathering
/// (reflector + LAN route). `None` just means fewer candidates.
pub(crate) async fn resolve_server_addr(server: &str) -> Option<std::net::SocketAddr> {
    if let Ok(addr) = server.parse::<std::net::SocketAddr>() {
        return Some(addr);
    }
    match tokio::net::lookup_host(server).await {
        Ok(mut addrs) => addrs.find(|a| a.is_ipv4()).or_else(|| addrs.next()),
        Err(_) => None,
    }
}

#[allow(clippy::too_many_arguments)]
async fn dispatch_loop(
    opts: &ClientOptions,
    status: &Option<mpsc::Sender<ClientEvent>>,
    reader: &mut ClientReadHalf,
    sink: &FrameSink,
    tasks: &Arc<TaskSet>,
    registry: &StreamRegistry,
    dial_sem: &Arc<Semaphore>,
    operator_ctx: &OperatorCtx,
    shared: &Arc<SharedClient>,
    ack_waiters: &AckWaiters,
    udp_sessions: &UdpSessions,
) -> Option<String> {
    let mut last_frame = Instant::now();
    // P2P signalling state for this control session: session ids
    // already answered (replay guard) and live direct links.
    let p2p_seen = Arc::new(Mutex::new(crate::p2p::SeenSessions::new()));
    let p2p_links = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    loop {
        let remaining = FRAME_DEADLINE.saturating_sub(last_frame.elapsed());
        if remaining.is_zero() {
            return Some(format!(
                "no frame from server for {:?}; reconnecting",
                FRAME_DEADLINE
            ));
        }
        let frame = match timeout(remaining, read_frame(reader)).await {
            Ok(Ok(Some(f))) => f,
            Ok(Ok(None)) => return None,
            Ok(Err(e)) => return Some(format!("control read error: {}", e)),
            Err(_) => {
                return Some(format!(
                    "no frame from server for {:?}; reconnecting",
                    FRAME_DEADLINE
                ))
            }
        };
        last_frame = Instant::now();
        if is_operator_frame(&frame) {
            handle_operator_frame(frame, sink, operator_ctx).await;
            continue;
        }
        match frame {
            Frame::OpenStream {
                stream_id,
                remote_port,
            } => {
                let fwd = shared.rules.lock().unwrap().tcp_forward(remote_port);
                handle_open_stream(
                    stream_id,
                    fwd,
                    format!("tcp:{}", remote_port),
                    registry,
                    sink,
                    dial_sem,
                    tasks,
                    &shared.limiters,
                )
                .await;
            }
            Frame::OpenDomainStream {
                stream_id,
                kind,
                domain,
            } => {
                // Only domains this client claimed (current rules)
                // are served; anything else is refused, so a
                // confused/compromised server cannot make the
                // client dial arbitrary local services by name.
                let fwd = shared
                    .rules
                    .lock()
                    .unwrap()
                    .domain_forward(kind, &domain)
                    .map(|d| Forward {
                        remote_port: 0,
                        local_host: d.local_host,
                        local_port: d.local_port,
                    });
                handle_open_stream(
                    stream_id,
                    fwd,
                    format!("{}:{}", kind.as_str(), sanitize_for_log(&domain)),
                    registry,
                    sink,
                    dial_sem,
                    tasks,
                    &shared.limiters,
                )
                .await;
            }
            Frame::UdpPacket {
                session_id,
                remote_port,
                data,
            } => {
                handle_udp_packet(
                    session_id,
                    remote_port,
                    data,
                    shared,
                    udp_sessions,
                    sink,
                    tasks,
                )
                .await;
            }
            Frame::UdpSessionClose { session_id } => {
                close_udp_session(udp_sessions, session_id);
            }
            Frame::ForwardRemoved {
                kind,
                remote_port,
                domain,
                message,
            } => {
                tracing::warn!(
                    "server removed {} forward {}: {}",
                    kind.as_str(),
                    if kind.is_domain() {
                        sanitize_for_log(&domain)
                    } else {
                        remote_port.to_string()
                    },
                    sanitize_for_log(&message)
                );
                report_status(
                    status,
                    ClientEvent::ForwardRemoved {
                        kind,
                        remote_port,
                        domain,
                        message,
                    },
                );
            }
            Frame::StreamData { stream_id, data } => {
                let tx = {
                    let reg = registry.lock().unwrap();
                    reg.get(&stream_id).map(|h| h.tx.clone())
                };
                if let Some(tx) = tx {
                    // Bounded wait: a full queue backpressures the
                    // server (this dispatch loop pauses reading the
                    // control channel) instead of killing a healthy
                    // bulk stream; only a local service stuck past
                    // RELAY_WAIT loses its stream (audit C1 bounds
                    // still hold: queues never grow). Split into
                    // 8 KiB messages when self-rate-limited, for
                    // the same queue-slot turnover reason as the
                    // server side.
                    let chunk_size = if shared.limiters.to_client.is_limited() {
                        8192
                    } else {
                        usize::MAX
                    };
                    let mut failed = false;
                    for chunk in data.chunks(chunk_size) {
                        match timeout(RELAY_WAIT, tx.send(StreamMsg::Data(chunk.to_vec()))).await {
                            Ok(Ok(())) => {}
                            Ok(Err(_)) => {
                                hard_close_stream(registry, stream_id);
                                failed = true;
                                break;
                            }
                            Err(_) => {
                                tracing::warn!(
                                    "stream {} local writer stuck; closing stream",
                                    stream_id
                                );
                                hard_close_stream(registry, stream_id);
                                send_ctrl_best_effort(sink, Frame::StreamClose { stream_id }).await;
                                failed = true;
                                break;
                            }
                        }
                    }
                    let _ = failed;
                }
            }
            Frame::StreamCloseWrite { stream_id } => {
                let handle = {
                    let reg = registry.lock().unwrap();
                    reg.get(&stream_id).map(|h| (h.tx.clone(), h.state.clone()))
                };
                if let Some((tx, state)) = handle {
                    let both = {
                        let mut st = state.lock().unwrap();
                        st.remote_eof = true;
                        st.local_eof
                    };
                    if timeout(RELAY_WAIT, tx.send(StreamMsg::CloseWrite))
                        .await
                        .map(|r| r.is_err())
                        .unwrap_or(true)
                    {
                        hard_close_stream(registry, stream_id);
                        send_ctrl_best_effort(sink, Frame::StreamClose { stream_id }).await;
                    } else if both {
                        graceful_close_stream(registry, stream_id);
                        send_ctrl_best_effort(sink, Frame::StreamClose { stream_id }).await;
                    }
                }
            }
            Frame::StreamClose { stream_id } => {
                hard_close_stream(registry, stream_id);
            }
            Frame::ForwardAck {
                remote_port,
                ok,
                message,
            } => {
                if deliver_ack(ack_waiters, &AckKey::Tcp(remote_port), ok, &message) {
                    // Hot-reload registration: outcome handled there.
                } else if ok {
                    tracing::info!(
                        "forward :{} is live ({})",
                        remote_port,
                        sanitize_for_log(&message)
                    );
                } else {
                    // Session-fatal (audit L2): running on with a
                    // dead forward looks healthy and is not.
                    report_status(
                        status,
                        ClientEvent::ForwardFailed {
                            remote_port,
                            message: message.clone(),
                        },
                    );
                    return Some(format!(
                        "forward :{} failed: {}",
                        remote_port,
                        sanitize_for_log(&message)
                    ));
                }
            }
            Frame::UdpForwardAck {
                remote_port,
                ok,
                message,
            } => {
                if deliver_ack(ack_waiters, &AckKey::Udp(remote_port), ok, &message) {
                } else if ok {
                    tracing::info!(
                        "udp forward :{} is live ({})",
                        remote_port,
                        sanitize_for_log(&message)
                    );
                } else {
                    report_status(
                        status,
                        ClientEvent::ForwardFailed {
                            remote_port,
                            message: message.clone(),
                        },
                    );
                    return Some(format!(
                        "udp forward :{} failed: {}",
                        remote_port,
                        sanitize_for_log(&message)
                    ));
                }
            }
            Frame::DomainAck {
                kind,
                domain,
                ok,
                message,
            } => {
                if deliver_ack(
                    ack_waiters,
                    &AckKey::Domain(kind, domain.clone()),
                    ok,
                    &message,
                ) {
                } else if ok {
                    tracing::info!(
                        "{} domain {} is live ({})",
                        kind.as_str(),
                        sanitize_for_log(&domain),
                        sanitize_for_log(&message)
                    );
                } else {
                    report_status(
                        status,
                        ClientEvent::ForwardFailed {
                            remote_port: 0,
                            message: message.clone(),
                        },
                    );
                    return Some(format!(
                        "{} domain {} failed: {}",
                        kind.as_str(),
                        sanitize_for_log(&domain),
                        sanitize_for_log(&message)
                    ));
                }
            }
            Frame::UnregisterAck {
                kind,
                remote_port,
                domain,
                ok,
                message,
            } => {
                if !deliver_ack(
                    ack_waiters,
                    &AckKey::Unregister(kind, remote_port, domain.clone()),
                    ok,
                    &message,
                ) {
                    tracing::info!(
                        "unregister {} {} -> ok={} ({})",
                        kind.as_str(),
                        if kind.is_domain() {
                            sanitize_for_log(&domain)
                        } else {
                            remote_port.to_string()
                        },
                        ok,
                        sanitize_for_log(&message)
                    );
                }
            }
            Frame::P2pOffer {
                session_id,
                token,
                ttl_secs,
                public_key,
                candidates,
            } => {
                handle_p2p_offer(
                    opts,
                    status,
                    sink,
                    operator_ctx,
                    &p2p_seen,
                    &p2p_links,
                    session_id,
                    token,
                    ttl_secs,
                    public_key,
                    candidates,
                )
                .await;
            }
            Frame::Unknown { ty, .. } => {
                tracing::info!("server sent unknown frame type {:#04x}; ignored", ty);
            }
            other => {
                // Frame Debug is redacted (type + ids + lengths).
                tracing::info!("server sent unexpected frame: {:?}", other);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Remote shell (audit M6): stdin null, cwd = file root, timeout
// clamped, process-tree kill, pipe-drain grace after child exit.
// ---------------------------------------------------------------------------

fn clamp_shell_timeout(timeout_secs: u32) -> Duration {
    let secs = if timeout_secs == 0 {
        DEFAULT_SHELL_TIMEOUT_SECS
    } else {
        (timeout_secs as u64).min(MAX_SHELL_TIMEOUT_SECS)
    };
    Duration::from_secs(secs)
}

/// Build the platform shell command for a ShellRun request.
/// `shell` is "auto", "sh", "cmd" or "powershell". On Unix the child
/// starts in its own process group so the whole tree can be killed.
///
/// On Windows the command text must reach the shell byte for byte.
/// Passing it as a normal Command argument lets Rust quote it with
/// C-runtime rules (`\"echo\" \"xxx\"`) that neither cmd.exe nor
/// powershell.exe undoes, which mangled every multi-argument
/// command. So cmd gets the command verbatim behind `/S /C "..."`
/// (raw_arg, no re-quoting; /S strips exactly the outer pair) and
/// PowerShell gets `-EncodedCommand` (base64 UTF-16LE), which has
/// no quoting layer at all.
fn build_shell_command(shell: &str, command: &str) -> Result<Command> {
    let shell = if shell == "auto" {
        if cfg!(windows) {
            "cmd"
        } else {
            "sh"
        }
    } else {
        shell
    };
    #[cfg_attr(windows, allow(unused_mut))]
    let mut std_cmd = match shell {
        "sh" => {
            if cfg!(windows) {
                anyhow::bail!("shell \"sh\" is not available on Windows");
            }
            let mut c = std::process::Command::new("sh");
            c.arg("-c").arg(command);
            c
        }
        "cmd" => cmd_process(command)?,
        "powershell" => powershell_process(command)?,
        other => anyhow::bail!("unknown shell {:?}", sanitize_for_log(other)),
    };
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        // New process group (pgid = child pid) for tree kill.
        std_cmd.process_group(0);
    }
    Ok(Command::from(std_cmd))
}

#[cfg(windows)]
fn cmd_process(command: &str) -> Result<std::process::Command> {
    use std::os::windows::process::CommandExt;
    let mut c = std::process::Command::new("cmd.exe");
    c.raw_arg(cmd_raw_arg(command)?);
    Ok(c)
}

#[cfg(not(windows))]
fn cmd_process(_command: &str) -> Result<std::process::Command> {
    anyhow::bail!("shell \"cmd\" is only available on Windows")
}

#[cfg(windows)]
fn powershell_process(command: &str) -> Result<std::process::Command> {
    let mut c = std::process::Command::new("powershell.exe");
    c.arg("-NoProfile")
        .arg("-EncodedCommand")
        .arg(powershell_encoded_command(command)?);
    Ok(c)
}

#[cfg(not(windows))]
fn powershell_process(_command: &str) -> Result<std::process::Command> {
    anyhow::bail!("shell \"powershell\" is only available on Windows")
}

/// The verbatim tail of the cmd.exe command line: `/S /C "<command>"`.
/// With /S, cmd strips the first and last quote and runs what is
/// between untouched, so quoted paths and arguments inside survive.
#[cfg(any(windows, test))]
fn cmd_raw_arg(command: &str) -> Result<String> {
    let raw = format!("/S /C \"{}\"", command);
    // CreateProcess caps the whole command line at 32767 chars.
    if raw.len() > 32_000 {
        anyhow::bail!("command too long for cmd ({} chars)", command.len());
    }
    Ok(raw)
}

/// PowerShell `-EncodedCommand` value: base64 of the command in
/// UTF-16LE, exactly as powershell.exe expects.
#[cfg(any(windows, test))]
fn powershell_encoded_command(command: &str) -> Result<String> {
    let utf16: Vec<u8> = command
        .encode_utf16()
        .flat_map(|u| u.to_le_bytes())
        .collect();
    let encoded = base64_encode(&utf16);
    // CreateProcess caps the whole command line at 32767 chars and
    // the encoding inflates the command roughly 8/3x, so a very
    // long script is refused here with a clear reason instead of a
    // spawn failure. Put long scripts in a file and run the file.
    if encoded.len() > 32_000 {
        anyhow::bail!(
            "command too long for powershell ({} chars); run a script file instead",
            command.len()
        );
    }
    Ok(encoded)
}

#[cfg(any(windows, test))]
fn base64_encode(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(TABLE[(n >> 18) as usize & 63] as char);
        out.push(TABLE[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            TABLE[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

/// Kill the child's whole process tree, then reap the child.
async fn kill_tree(child: &mut tokio::process::Child) {
    #[cfg(unix)]
    {
        if let Some(pid) = child.id() {
            // killpg via direct FFI (libc is linked anyway; no extra
            // crate needed). SIGKILL to the group the child leads.
            extern "C" {
                fn killpg(pgrp: i32, sig: i32) -> i32;
            }
            unsafe {
                killpg(pid as i32, 9);
            }
        }
    }
    #[cfg(windows)]
    {
        if let Some(pid) = child.id() {
            let _ = Command::new("taskkill")
                .args(["/T", "/F", "/PID", &pid.to_string()])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .await;
        }
    }
    let _ = child.kill().await;
    let _ = timeout(Duration::from_secs(5), child.wait()).await;
}

/// Kills the child's whole process tree if the shell task is
/// dropped (aborted) before the child exits — link teardown
/// and session teardown abort shell tasks, and neither
/// `kill_on_drop` (child only) nor a dropped future runs the
/// async `kill_tree`. Disarmed once the child has exited or
/// been tree-killed, so a deliberately daemonised grandchild
/// of a finished command is left alone.
struct ChildTreeGuard {
    pid: Option<u32>,
    armed: bool,
}

impl ChildTreeGuard {
    fn new(child: &tokio::process::Child) -> ChildTreeGuard {
        ChildTreeGuard {
            pid: child.id(),
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for ChildTreeGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let Some(pid) = self.pid else { return };
        #[cfg(unix)]
        {
            extern "C" {
                fn killpg(pgrp: i32, sig: i32) -> i32;
            }
            unsafe {
                killpg(pid as i32, 9);
            }
        }
        #[cfg(windows)]
        {
            let _ = std::process::Command::new("taskkill")
                .args(["/T", "/F", "/PID", &pid.to_string()])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn();
        }
        #[cfg(not(any(unix, windows)))]
        let _ = pid;
    }
}

/// Run one shell command and stream its output back, then report the
/// exit code. The command text is never logged (audit H7).
#[allow(clippy::too_many_arguments)]
async fn run_shell(
    sink: FrameSink,
    session_id: u32,
    shell: String,
    command: String,
    timeout_secs: u32,
    file_root: PathBuf,
    _permit: tokio::sync::OwnedSemaphorePermit,
    tasks: Arc<TaskSet>,
) {
    let timeout_dur = clamp_shell_timeout(timeout_secs);
    let (code, message) = match run_shell_inner(
        &sink,
        session_id,
        &shell,
        &command,
        timeout_dur,
        &file_root,
        &tasks,
    )
    .await
    {
        Ok(code) => (code, String::new()),
        Err((code, message)) => (code, message),
    };
    tracing::info!(
        "shell run finished (session {}): code={} {}",
        session_id,
        code,
        sanitize_for_log(&message)
    );
    // Via the data channel: ShellExit must not overtake ShellOutput
    // still queued there (the writer drains control first).
    let _ = sink
        .send_data(Frame::ShellExit {
            session_id,
            code,
            message,
        })
        .await;
}

/// Read one pipe (stdout or stderr) to EOF, forwarding each chunk as
/// (stream, bytes) through a bounded channel. Stops early if the
/// receiver is gone.
async fn pump_pipe<R>(stream: u8, mut pipe: R, out_tx: mpsc::Sender<(u8, Vec<u8>)>)
where
    R: tokio::io::AsyncRead + Unpin,
{
    let mut buf = vec![0u8; DATA_CHUNK_SIZE];
    loop {
        match pipe.read(&mut buf).await {
            Ok(0) => break,
            Ok(n) => {
                if out_tx.send((stream, buf[..n].to_vec())).await.is_err() {
                    break;
                }
            }
            Err(_) => break,
        }
    }
}

/// Run the command; Ok(exit code) on a normal finish, Err((-1,
/// reason)) when it was killed or never started.
async fn run_shell_inner(
    sink: &FrameSink,
    session_id: u32,
    shell: &str,
    command: &str,
    timeout_dur: Duration,
    file_root: &Path,
    tasks: &Arc<TaskSet>,
) -> Result<i32, (i32, String)> {
    let mut cmd = build_shell_command(shell, command).map_err(|e| (-1, format!("{}", e)))?;
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .current_dir(file_root)
        // Aborting the shell task (link/session teardown) must
        // kill the child, not orphan it; the tree guard below
        // extends that to grandchildren.
        .kill_on_drop(true);
    let mut child = cmd
        .spawn()
        .map_err(|e| (-1, format!("cannot start shell: {}", e)))?;
    let mut tree_guard = ChildTreeGuard::new(&child);
    let stdout = child.stdout.take().expect("stdout piped");
    let stderr = child.stderr.take().expect("stderr piped");

    // Reader tasks push (stream, chunk) into one bounded channel:
    // 1 = stdout, 2 = stderr. When both pipes hit EOF the channel
    // closes. Bounded, so a fast command pauses on the pipe instead
    // of filling memory (audit C1). The pumps belong to the
    // session task set, so teardown aborts them with everything
    // else instead of leaving them holding pipes/sink clones.
    let (out_tx, mut out_rx) = mpsc::channel::<(u8, Vec<u8>)>(32);
    let pump_out = tasks.spawn(pump_pipe(1, stdout, out_tx.clone()));
    let pump_err = tasks.spawn(pump_pipe(2, stderr, out_tx));
    if pump_out.is_none() || pump_err.is_none() {
        kill_tree(&mut child).await;
        tree_guard.disarm();
        return Err((-1, "client is shutting down".to_string()));
    }

    let deadline = sleep(timeout_dur);
    tokio::pin!(deadline);
    // After the child exits, pipes get a 2 s grace to drain: a
    // grandchild holding stdout open (`nohup sleep 100 & echo done`)
    // must not stretch the run to the full timeout (audit M6).
    let mut grace: Option<std::pin::Pin<Box<tokio::time::Sleep>>> = None;
    let mut total: u64 = 0;
    let mut exit_code: Option<i32> = None;
    let mut pipes_done = false;
    let mut pending: Option<Frame> = None;
    loop {
        if exit_code.is_some() && pipes_done && pending.is_none() {
            break;
        }
        // select! evaluates branch expressions eagerly, so the
        // pending frame is cloned out here (a dummy Ping stands in
        // when there is nothing to send; the guard keeps it unsent).
        let frame_to_send = pending.clone().unwrap_or(Frame::Ping);
        tokio::select! {
            _ = &mut deadline => {
                kill_tree(&mut child).await;
                tree_guard.disarm();
                return Err((-1, format!("command timed out after {}s", timeout_dur.as_secs())));
            }
            status = child.wait(), if exit_code.is_none() => {
                match status {
                    Ok(s) => {
                        // Child exited on its own: a daemonised
                        // grandchild is no longer ours to kill.
                        tree_guard.disarm();
                        exit_code = Some(s.code().unwrap_or(-1));
                        grace = Some(Box::pin(sleep(Duration::from_secs(2))));
                    }
                    Err(e) => return Err((-1, format!("wait failed: {}", e))),
                }
            }
            _ = async { grace.as_mut().unwrap().await }, if grace.is_some() && !pipes_done => {
                // Grace expired with pipes still open: stop
                // draining and report the child's real exit code.
                pipes_done = true;
                out_rx.close();
            }
            chunk = out_rx.recv(), if !pipes_done && pending.is_none() => {
                match chunk {
                    Some((stream, data)) => {
                        total += data.len() as u64;
                        if total > SHELL_OUTPUT_CAP {
                            kill_tree(&mut child).await;
                            tree_guard.disarm();
                            return Err((-1, format!(
                                "output exceeded {} bytes; command killed",
                                SHELL_OUTPUT_CAP
                            )));
                        }
                        pending = Some(Frame::ShellOutput { session_id, stream, data });
                    }
                    None => pipes_done = true,
                }
            }
            // Originating producer: await sink capacity. The frame
            // is cloned into the future and only cleared on
            // completion, so a cancelled poll loses nothing.
            res = sink.send_data(frame_to_send), if pending.is_some() => {
                if res.is_err() {
                    kill_tree(&mut child).await;
                    tree_guard.disarm();
                    return Err((-1, "operator disconnected".to_string()));
                }
                pending = None;
            }
        }
    }
    Ok(exit_code.unwrap_or(-1))
}

// ---------------------------------------------------------------------------
// File access (audit M5/L5): confined to the file root, single-open
// downloads with read caps, random create_new upload temps, fsync
// before rename, relative paths only in operator-facing messages.
// ---------------------------------------------------------------------------

/// Resolve an operator-supplied path inside the file root.
///
/// `requested` is treated as relative to the root (a leading `/` is
/// stripped). The resolved path must stay inside the root after
/// canonicalization, so `..` and symlinks cannot escape it. For paths
/// that do not exist yet (uploads), the parent directory must exist
/// and stay inside the root. Error messages carry only the requested
/// (relative) path, never the client's absolute paths.
fn resolve_in_root(root: &Path, requested: &str, must_exist: bool) -> Result<PathBuf> {
    let rel = requested.trim_start_matches('/');
    let joined = root.join(rel);
    if must_exist {
        let canon = joined.canonicalize().map_err(|_| {
            anyhow::anyhow!("cannot resolve path {:?}", sanitize_for_log(requested))
        })?;
        if !canon.starts_with(root) {
            anyhow::bail!(
                "path {:?} escapes the file root",
                sanitize_for_log(requested)
            );
        }
        Ok(canon)
    } else {
        let parent = joined
            .parent()
            .ok_or_else(|| anyhow::anyhow!("bad path {:?}", sanitize_for_log(requested)))?;
        let file_name = joined
            .file_name()
            .ok_or_else(|| anyhow::anyhow!("bad path {:?}", sanitize_for_log(requested)))?;
        let canon_parent = parent.canonicalize().map_err(|_| {
            anyhow::anyhow!(
                "parent directory of {:?} does not exist",
                sanitize_for_log(requested)
            )
        })?;
        if !canon_parent.starts_with(root) {
            anyhow::bail!(
                "path {:?} escapes the file root",
                sanitize_for_log(requested)
            );
        }
        Ok(canon_parent.join(file_name))
    }
}

/// List a directory inside the file root. Returns the entries (capped
/// at [`MAX_LIST_ENTRIES`]) and a note describing any truncation or
/// skipped entries. One unreadable entry never fails the whole list.
async fn handle_file_list(root: &Path, requested: &str) -> Result<(Vec<FileEntry>, String)> {
    let path = resolve_in_root(root, requested, true)?;
    let md = fs::metadata(&path)
        .await
        .map_err(|_| anyhow::anyhow!("cannot stat {:?}", sanitize_for_log(requested)))?;
    if !md.is_dir() {
        anyhow::bail!("path {:?} is not a directory", sanitize_for_log(requested));
    }
    let mut entries = Vec::new();
    let mut skipped: usize = 0;
    let mut truncated = false;
    let mut rd = fs::read_dir(&path).await?;
    while let Some(entry) = rd.next_entry().await? {
        if entries.len() >= MAX_LIST_ENTRIES {
            truncated = true;
            break;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.len() > 1024 {
            skipped += 1;
            continue;
        }
        let md = match entry.metadata().await {
            Ok(md) => md,
            Err(_) => {
                skipped += 1;
                continue;
            }
        };
        let modified = md
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(0);
        entries.push(FileEntry {
            name,
            is_dir: md.is_dir(),
            size: md.len(),
            modified,
        });
    }
    entries.sort_by(|a, b| a.name.cmp(&b.name));
    let mut notes = Vec::new();
    if truncated {
        notes.push(format!("listing truncated at {} entries", MAX_LIST_ENTRIES));
    }
    if skipped > 0 {
        notes.push(format!("{} entries skipped (unreadable)", skipped));
    }
    Ok((entries, notes.join("; ")))
}

/// Download a file: open it once, fstat the handle, hash exactly the
/// declared size, rewind, stream exactly the declared size. A file
/// that grows or is swapped mid-transfer cannot make us read past
/// the announced size or outside the root (audit M5).
async fn handle_file_get(
    sink: FrameSink,
    request_id: u32,
    root: &Path,
    requested: &str,
) -> Result<()> {
    let path = resolve_in_root(root, requested, true)?;
    let mut file = fs::File::open(&path)
        .await
        .map_err(|_| anyhow::anyhow!("cannot open {:?}", sanitize_for_log(requested)))?;
    let md = file.metadata().await?;
    if !md.is_file() {
        anyhow::bail!("path {:?} is not a file", sanitize_for_log(requested));
    }
    // The opened handle must be the file the canonical path names:
    // if a symlink was swapped between resolve and open, dev/ino
    // will not match.
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let path_md = std::fs::metadata(&path)?;
        if path_md.dev() != md.dev() || path_md.ino() != md.ino() {
            anyhow::bail!(
                "path {:?} changed during open; refusing",
                sanitize_for_log(requested)
            );
        }
    }
    let size = md.len();
    if size > MAX_FILE_SIZE {
        anyhow::bail!("file too large: {} bytes (max {})", size, MAX_FILE_SIZE);
    }
    // Pass 1: hash exactly `size` bytes.
    let mut hasher = Sha256::new();
    let mut remaining = size;
    let mut buf = vec![0u8; DATA_CHUNK_SIZE];
    while remaining > 0 {
        let want = remaining.min(buf.len() as u64) as usize;
        let n = file.read(&mut buf[..want]).await?;
        if n == 0 {
            anyhow::bail!(
                "file {:?} shrank during transfer",
                sanitize_for_log(requested)
            );
        }
        hasher.update(&buf[..n]);
        remaining -= n as u64;
    }
    // Size must not have changed under us.
    let md2 = file.metadata().await?;
    if md2.len() != size {
        anyhow::bail!(
            "file {:?} changed during transfer",
            sanitize_for_log(requested)
        );
    }
    let mut sha256 = [0u8; 32];
    sha256.copy_from_slice(hasher.finalize().as_slice());
    tracing::info!(
        "file download started: {} ({} bytes)",
        sanitize_for_log(requested),
        size
    );
    send_ctrl(
        &sink,
        Frame::FileGetMeta {
            request_id,
            ok: true,
            message: String::new(),
            size,
            sha256,
        },
    )
    .await
    .map_err(|e| anyhow::anyhow!(e))?;
    // Pass 2: rewind the same handle and stream exactly `size`.
    file.seek(std::io::SeekFrom::Start(0)).await?;
    let mut remaining = size;
    while remaining > 0 {
        let want = remaining.min(buf.len() as u64) as usize;
        let n = file.read(&mut buf[..want]).await?;
        if n == 0 {
            anyhow::bail!(
                "file {:?} shrank during transfer",
                sanitize_for_log(requested)
            );
        }
        sink.send_data(Frame::FileData {
            request_id,
            data: buf[..n].to_vec(),
        })
        .await
        .map_err(|_| anyhow::anyhow!("operator disconnected"))?;
        remaining -= n as u64;
    }
    // Via the data channel so the end marker cannot overtake the
    // chunks queued there (the writer drains control first).
    sink.send_data(Frame::FileDataEnd { request_id })
        .await
        .map_err(|_| anyhow::anyhow!("operator disconnected"))?;
    tracing::info!(
        "file download finished: {} ({} bytes)",
        sanitize_for_log(requested),
        size
    );
    Ok(())
}

/// One upload in progress: bytes land in a temp file next to the
/// target and are only renamed into place after size + hash verify.
struct UploadState {
    file: fs::File,
    hasher: Sha256,
    received: u64,
    expected_size: u64,
    expected_hash: [u8; 32],
    final_path: PathBuf,
    temp_path: PathBuf,
    requested: String,
}

/// O_NOFOLLOW value per platform (audit M5). `create_new` already
/// implies O_EXCL, which refuses to follow a pre-planted symlink;
/// O_NOFOLLOW is belt and braces where available.
#[cfg(target_os = "linux")]
const O_NOFOLLOW: i32 = 0o400000;
#[cfg(any(
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd"
))]
const O_NOFOLLOW: i32 = 0x0100;
#[cfg(all(
    unix,
    not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    ))
))]
const O_NOFOLLOW: i32 = 0;

/// Start an upload: create the temp file next to the target path
/// with a random suffix and `create_new`, so a pre-planted symlink
/// at a predictable temp name can never redirect the write.
async fn prepare_upload(
    root: &Path,
    requested: &str,
    size: u64,
    hash: &[u8; 32],
) -> Result<UploadState> {
    if size > MAX_FILE_SIZE {
        anyhow::bail!("file too large: {} bytes (max {})", size, MAX_FILE_SIZE);
    }
    let final_path = resolve_in_root(root, requested, false)?;
    if final_path.is_dir() {
        anyhow::bail!("path {:?} is a directory", sanitize_for_log(requested));
    }
    let base_name = final_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "upload".to_string());
    let mut last_err: Option<std::io::Error> = None;
    for _ in 0..8 {
        let temp_name = format!("{}.yuanqi-part-{}", base_name, random_suffix());
        let temp_path = final_path.with_file_name(temp_name);
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            options.custom_flags(O_NOFOLLOW);
        }
        match options.open(&temp_path).await {
            Ok(file) => {
                return Ok(UploadState {
                    file,
                    hasher: Sha256::new(),
                    received: 0,
                    expected_size: size,
                    expected_hash: *hash,
                    final_path,
                    temp_path,
                    requested: requested.to_string(),
                });
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                last_err = Some(e);
                continue;
            }
            Err(e) => {
                return Err(anyhow::anyhow!(
                    "cannot create temp file for {:?}: {}",
                    sanitize_for_log(requested),
                    e
                ));
            }
        }
    }
    Err(anyhow::anyhow!(
        "cannot create temp file for {:?}: {}",
        sanitize_for_log(requested),
        last_err.map(|e| e.to_string()).unwrap_or_default()
    ))
}

/// Finish an upload: verify size + hash, fsync, then rename the temp
/// file into place. A mismatch deletes the temp file.
async fn finish_upload(mut state: UploadState) -> Result<String> {
    state.file.flush().await?;
    state.file.sync_all().await?;
    drop(state.file);
    if state.received != state.expected_size {
        let _ = fs::remove_file(&state.temp_path).await;
        anyhow::bail!(
            "size mismatch: received {} bytes, expected {}",
            state.received,
            state.expected_size
        );
    }
    let digest = state.hasher.finalize();
    if digest.as_slice() != state.expected_hash {
        let _ = fs::remove_file(&state.temp_path).await;
        anyhow::bail!("sha256 mismatch: transfer corrupted");
    }
    // rename_replace, not plain rename: on Windows rename
    // refuses to overwrite, so uploading over an existing
    // file failed there after a fully verified transfer.
    if let Err(e) = crate::operator::rename_replace(&state.temp_path, &state.final_path).await {
        let _ = fs::remove_file(&state.temp_path).await;
        anyhow::bail!("cannot move upload into place: {}", e);
    }
    Ok(format!(
        "wrote {} bytes to {}",
        state.received,
        sanitize_for_log(&state.requested)
    ))
}

/// One upload's task: prepare (ack), then consume queued chunks in
/// order, writing to the temp file with no shared lock held.
#[allow(clippy::too_many_arguments)]
async fn upload_task(
    sink: FrameSink,
    request_id: u32,
    root: PathBuf,
    path: String,
    size: u64,
    sha256: [u8; 32],
    mut rx: mpsc::Receiver<UploadMsg>,
    own_tx: mpsc::Sender<UploadMsg>,
    uploads: UploadMap,
    temp_slot: Arc<Mutex<Option<PathBuf>>>,
    _permit: tokio::sync::OwnedSemaphorePermit,
) {
    let mut state = match prepare_upload(&root, &path, size, &sha256).await {
        Ok(state) => {
            *temp_slot.lock().unwrap() = Some(state.temp_path.clone());
            tracing::info!(
                "file upload started: {} ({} bytes)",
                sanitize_for_log(&path),
                size
            );
            send_ctrl_best_effort(
                &sink,
                Frame::FilePutAck {
                    request_id,
                    ok: true,
                    message: "ready".to_string(),
                },
            )
            .await;
            state
        }
        Err(e) => {
            tracing::info!(
                "file upload refused: {}: {}",
                sanitize_for_log(&path),
                sanitize_for_log(&e.to_string())
            );
            send_ctrl_best_effort(
                &sink,
                Frame::FilePutAck {
                    request_id,
                    ok: false,
                    message: sanitize_for_log(&e.to_string()),
                },
            )
            .await;
            remove_upload_entry(&uploads, request_id, &own_tx);
            return;
        }
    };

    let result: Result<String> = async {
        while let Some(msg) = rx.recv().await {
            match msg {
                UploadMsg::Data(data) => {
                    state.received += data.len() as u64;
                    if state.received > state.expected_size || state.received > MAX_FILE_SIZE {
                        anyhow::bail!("received more data than announced; upload aborted");
                    }
                    state.hasher.update(&data);
                    state
                        .file
                        .write_all(&data)
                        .await
                        .map_err(|e| anyhow::anyhow!("write failed: {}", e))?;
                }
                UploadMsg::End => {
                    return finish_upload(state).await;
                }
                UploadMsg::Abort => {
                    anyhow::bail!("upload abandoned (idle timeout)");
                }
            }
        }
        anyhow::bail!("upload interrupted");
    }
    .await;

    // On failure the temp file may still exist (finish_upload
    // deletes its own on verify failure; the bail paths above do
    // not). `state` was moved into the async block, so clean up via
    // the shared temp slot.
    let (ok, message) = match result {
        Ok(msg) => (true, msg),
        Err(e) => {
            let temp = temp_slot.lock().unwrap().take();
            if let Some(temp) = temp {
                let _ = fs::remove_file(&temp).await;
            }
            (false, sanitize_for_log(&e.to_string()))
        }
    };
    tracing::info!(
        "file upload finished (request {}): ok={} {}",
        request_id,
        ok,
        sanitize_for_log(&message)
    );
    send_ctrl_best_effort(
        &sink,
        Frame::FileResult {
            request_id,
            ok,
            message,
        },
    )
    .await;
    remove_upload_entry(&uploads, request_id, &own_tx);
}

fn remove_upload_entry(uploads: &UploadMap, request_id: u32, own_tx: &mpsc::Sender<UploadMsg>) {
    let mut ups = uploads.lock().unwrap();
    if matches!(ups.get(&request_id), Some(h) if h.tx.same_channel(own_tx)) {
        ups.remove(&request_id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn id_gen_increments_and_skips_zero() {
        let mut gen = IdGen::from_base(u32::MAX - 1);
        assert_eq!(gen.next_id(), u32::MAX - 1);
        assert_eq!(gen.next_id(), u32::MAX);
        assert_eq!(gen.next_id(), 1); // wraps, skips 0
        assert_eq!(gen.next_id(), 2);
        let mut gen = IdGen::new();
        let a = gen.next_id();
        let b = gen.next_id();
        assert_ne!(a, 0);
        assert_eq!(b, a.wrapping_add(1).max(1));
    }

    #[test]
    fn shell_timeout_is_clamped() {
        assert_eq!(clamp_shell_timeout(0), Duration::from_secs(60));
        assert_eq!(clamp_shell_timeout(30), Duration::from_secs(30));
        assert_eq!(clamp_shell_timeout(3600), Duration::from_secs(3600));
        assert_eq!(clamp_shell_timeout(u32::MAX), Duration::from_secs(3600));
    }

    #[test]
    fn cmd_command_line_is_verbatim() {
        // /S /C with exactly one outer quote pair: cmd strips that
        // pair and runs the inside untouched, builtins included.
        assert_eq!(cmd_raw_arg("echo xxx").unwrap(), "/S /C \"echo xxx\"");
        assert_eq!(
            cmd_raw_arg("echo say \"hi\"").unwrap(),
            "/S /C \"echo say \"hi\"\""
        );
        assert_eq!(
            cmd_raw_arg("\"C:\\Program Files\\app.exe\" \"a b\"").unwrap(),
            "/S /C \"\"C:\\Program Files\\app.exe\" \"a b\"\""
        );
        assert!(cmd_raw_arg(&"x".repeat(32_001)).is_err());
    }

    #[test]
    fn powershell_command_is_encoded_utf16le() {
        // Known vectors (base64 of UTF-16LE), the format
        // powershell.exe -EncodedCommand expects.
        assert_eq!(
            powershell_encoded_command("Write-Output 'xxx'").unwrap(),
            "VwByAGkAdABlAC0ATwB1AHQAcAB1AHQAIAAnAHgAeAB4ACcA"
        );
        assert_eq!(
            powershell_encoded_command("echo hi").unwrap(),
            "ZQBjAGgAbwAgAGgAaQA="
        );
        // Quotes and non-ASCII survive the round trip.
        let cmd = "Write-Output 'say \"hi\" \u{4f60}\u{597d}'";
        let encoded = powershell_encoded_command(cmd).unwrap();
        let bytes = base64_decode_for_test(&encoded);
        let units: Vec<u16> = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        assert_eq!(String::from_utf16(&units).unwrap(), cmd);
        assert!(powershell_encoded_command(&"x".repeat(20_000)).is_err());
    }

    fn base64_decode_for_test(s: &str) -> Vec<u8> {
        fn val(c: u8) -> u32 {
            match c {
                b'A'..=b'Z' => (c - b'A') as u32,
                b'a'..=b'z' => (c - b'a' + 26) as u32,
                b'0'..=b'9' => (c - b'0' + 52) as u32,
                b'+' => 62,
                b'/' => 63,
                _ => 0,
            }
        }
        let mut out = Vec::new();
        for chunk in s.as_bytes().chunks(4) {
            let n = chunk.iter().fold(0u32, |acc, &c| (acc << 6) | val(c));
            let pad = chunk.iter().filter(|&&c| c == b'=').count();
            out.push((n >> 16) as u8);
            if pad < 2 {
                out.push((n >> 8) as u8);
            }
            if pad < 1 {
                out.push(n as u8);
            }
        }
        out
    }

    #[test]
    fn download_chunk_cap() {
        assert!(check_download_chunk(0, 0).is_ok());
        assert!(check_download_chunk(100, 100).is_ok());
        assert!(check_download_chunk(101, 100).is_err());
        assert!(check_download_chunk(1, 0).is_err());
    }

    #[test]
    fn jitter_stays_within_bounds() {
        for _ in 0..100 {
            let d = jittered(Duration::from_secs(10));
            assert!(d >= Duration::from_millis(8000));
            assert!(d <= Duration::from_millis(12000));
        }
    }

    #[test]
    fn random_suffix_is_hex() {
        let s = random_suffix();
        assert_eq!(s.len(), 16);
        assert!(s.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[tokio::test]
    async fn upload_finish_overwrites_existing_file() {
        // Uploading over an existing file must replace it
        // (plain rename refuses this on Windows; finish_upload
        // goes through rename_replace).
        let root = std::env::temp_dir().join(format!("yq-upload-{}", random_suffix()));
        fs::create_dir_all(&root).await.unwrap();
        let root = root.canonicalize().unwrap();
        fs::write(root.join("file.txt"), b"old contents")
            .await
            .unwrap();
        let data = b"new contents";
        let mut hasher = Sha256::new();
        hasher.update(data);
        let mut hash = [0u8; 32];
        hash.copy_from_slice(hasher.finalize().as_slice());
        let mut state = prepare_upload(&root, "file.txt", data.len() as u64, &hash)
            .await
            .unwrap();
        state.file.write_all(data).await.unwrap();
        state.hasher.update(data);
        state.received = data.len() as u64;
        finish_upload(state).await.unwrap();
        assert_eq!(
            fs::read(root.join("file.txt")).await.unwrap(),
            b"new contents"
        );
        let _ = fs::remove_dir_all(&root).await;
    }

    #[tokio::test]
    async fn upload_finish_overwrites_readonly_existing_file() {
        // Regression (real Windows machine): operator upload
        // over an existing file failed at the final move
        // ("cannot move upload into place: cannot move file
        // into place at \\?\E:\\...") even after the
        // MoveFileExW replace fix — a read-only or briefly
        // locked destination still refuses replace. The full
        // prepare -> write -> finish path must overwrite it.
        let root = std::env::temp_dir().join(format!("yq-upload-ro-{}", random_suffix()));
        fs::create_dir_all(&root).await.unwrap();
        let root = root.canonicalize().unwrap();
        let target = root.join("file.txt");
        fs::write(&target, b"old contents").await.unwrap();
        let mut perms = fs::metadata(&target).await.unwrap().permissions();
        perms.set_readonly(true);
        fs::set_permissions(&target, perms).await.unwrap();
        let data = b"new contents";
        let mut hasher = Sha256::new();
        hasher.update(data);
        let mut hash = [0u8; 32];
        hash.copy_from_slice(hasher.finalize().as_slice());
        let mut state = prepare_upload(&root, "file.txt", data.len() as u64, &hash)
            .await
            .unwrap();
        state.file.write_all(data).await.unwrap();
        state.hasher.update(data);
        state.received = data.len() as u64;
        finish_upload(state).await.unwrap();
        assert_eq!(fs::read(&target).await.unwrap(), b"new contents");
        // No temp or backup files left behind.
        let mut entries = fs::read_dir(&root).await.unwrap();
        let mut names = Vec::new();
        while let Some(entry) = entries.next_entry().await.unwrap() {
            names.push(entry.file_name().to_string_lossy().into_owned());
        }
        assert_eq!(names, vec!["file.txt".to_string()]);
        let _ = fs::remove_dir_all(&root).await;
    }

    /// A shell run is registered (owner + abort handle) while
    /// it runs, a duplicate session id is refused without
    /// disturbing it, and aborting the registered handle
    /// kills the whole process tree — the command's delayed
    /// side effect must never happen.
    #[cfg(unix)]
    #[tokio::test]
    async fn shell_run_registered_and_abort_kills_tree() {
        let root = std::env::temp_dir().join(format!("yq-shell-{}", random_suffix()));
        fs::create_dir_all(&root).await.unwrap();
        let root = root.canonicalize().unwrap();
        let marker = root.join("marker");
        let (sink, _writer) = spawn_writer(tokio::io::sink());
        let ctx = OperatorCtx {
            enable_shell: true,
            enable_files: false,
            clipboard_sync: false,
            desktop: None,
            file_root: root.clone(),
            uploads: Arc::new(Mutex::new(HashMap::new())),
            shell_sem: Arc::new(Semaphore::new(MAX_SHELL_RUNS)),
            transfer_sem: Arc::new(Semaphore::new(MAX_TRANSFERS)),
            list_sem: Arc::new(Semaphore::new(MAX_LISTS)),
            desktop_service: Arc::new(DesktopService::new(sink.clone())),
            tasks: TaskSet::new(),
            shell_tasks: Arc::new(Mutex::new(HashMap::new())),
        };
        let frame = |command: String| Frame::ShellRun {
            session_id: 9,
            client_id: 0,
            shell: "sh".to_string(),
            command,
            timeout_secs: 30,
        };
        assert!(
            handle_operator_frame(
                frame(format!("sleep 1; touch {}", marker.display())),
                &sink,
                &ctx
            )
            .await
        );
        // Registered with this sink as owner and a live abort.
        let abort = {
            let shell_tasks = ctx.shell_tasks.lock().unwrap();
            let entry = shell_tasks.get(&9).expect("shell run registered");
            assert_eq!(entry.owner_sink, sink.id());
            entry.abort.clone().expect("abort handle filled in")
        };
        // Duplicate id refused; original registration intact.
        assert!(handle_operator_frame(frame("echo dup".to_string()), &sink, &ctx).await);
        {
            let shell_tasks = ctx.shell_tasks.lock().unwrap();
            assert_eq!(shell_tasks.len(), 1);
        }
        abort.abort();
        // Well past the sleep: the tree was killed, no marker.
        tokio::time::sleep(Duration::from_millis(1600)).await;
        assert!(!marker.exists(), "aborted shell tree still ran");
        ctx.tasks.teardown().await;
        let _ = fs::remove_dir_all(&root).await;
    }
}
