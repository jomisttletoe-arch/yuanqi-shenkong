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
//! Shell, file access and desktop sharing are all opt-in
//! (`--enable-shell`, `--enable-files`, `--desktop`); with an opt-in
//! off, requests are refused cleanly so the operator never hangs.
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

use crate::config::{sanitize_for_log, validate_token, Forward};
use crate::desktop::{DesktopConfig, DesktopFormat, DesktopService};
use crate::protocol::{read_frame, read_frame_limited, FileEntry, Frame, DATA_CHUNK_SIZE};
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
use tokio::net::TcpStream;
use tokio::process::Command;
use tokio::sync::{mpsc, Semaphore};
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
    pub name: String,
    pub file_root: PathBuf,
    pub desktop: Option<DesktopConfig>,
    pub enable_shell: bool,
    pub enable_files: bool,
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
    let startup = (|| -> Result<PathBuf> {
        validate_token(&opts.token, "client token")?;
        if opts.forwards.len() > MAX_FORWARDS {
            anyhow::bail!(
                "too many forwards: {} (max {})",
                opts.forwards.len(),
                MAX_FORWARDS
            );
        }
        let mut seen = HashSet::new();
        for fwd in &opts.forwards {
            if !seen.insert(fwd.remote_port) {
                anyhow::bail!(
                    "duplicate forward remote port {} in client configuration",
                    fwd.remote_port
                );
            }
        }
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

    let mut delay = Duration::from_secs(1);
    let max_delay = Duration::from_secs(30);
    loop {
        let outcome = run_session(&opts, &file_root, &status).await;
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
        "stream {} opened: public :{} -> local {}",
        stream_id,
        fwd.remote_port,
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
    ));
    let reader_abort = tasks.spawn(stream_reader(
        stream_id,
        local_reader,
        state,
        registry.clone(),
        sink,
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
) {
    while let Some(msg) = rx.recv().await {
        match msg {
            StreamMsg::Data(data) => {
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
    let desktop_service = Arc::new(DesktopService::new(sink.clone()));
    let mut forward_map: HashMap<u16, Forward> = HashMap::new();
    for fwd in &opts.forwards {
        forward_map.insert(fwd.remote_port, fwd.clone());
    }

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
        for fwd in &opts.forwards {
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
                break;
            }
        }
    }
    if fatal.is_none() {
        if opts.forwards.is_empty() {
            tracing::info!("no forwards configured; waiting for server instructions");
        } else {
            tracing::info!("registered {} forward(s)", opts.forwards.len());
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
        // Sweep: abandon stalled uploads, reap finished tasks.
        let sweep_uploads = uploads.clone();
        let sweep_tasks = tasks.clone();
        tasks.spawn(async move {
            loop {
                sleep(Duration::from_secs(60)).await;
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
            file_root,
            status,
            &mut reader,
            &sink,
            &tasks,
            &registry,
            &uploads,
            &shell_sem,
            &transfer_sem,
            &list_sem,
            &dial_sem,
            &desktop_service,
            &forward_map,
        )
        .await;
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

/// The main frame loop. Returns `Some(message)` on a session-fatal
/// error, `None` on a clean server close.
#[allow(clippy::too_many_arguments)]
async fn dispatch_loop(
    opts: &ClientOptions,
    file_root: &Path,
    status: &Option<mpsc::Sender<ClientEvent>>,
    reader: &mut ClientReadHalf,
    sink: &FrameSink,
    tasks: &Arc<TaskSet>,
    registry: &StreamRegistry,
    uploads: &UploadMap,
    shell_sem: &Arc<Semaphore>,
    transfer_sem: &Arc<Semaphore>,
    list_sem: &Arc<Semaphore>,
    dial_sem: &Arc<Semaphore>,
    desktop_service: &Arc<DesktopService>,
    forward_map: &HashMap<u16, Forward>,
) -> Option<String> {
    let mut last_frame = Instant::now();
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
        match frame {
            Frame::OpenStream {
                stream_id,
                remote_port,
            } => {
                let fwd = match forward_map.get(&remote_port) {
                    Some(f) => f.clone(),
                    None => {
                        tracing::info!(
                            "server asked for unknown remote port {}; refusing stream {}",
                            remote_port,
                            stream_id
                        );
                        send_ctrl_best_effort(sink, Frame::StreamClose { stream_id }).await;
                        continue;
                    }
                };
                let (tx, rx) = mpsc::channel::<StreamMsg>(STREAM_QUEUE_CAP);
                // Decide under the lock, act after dropping it: holding
                // the guard across an await would make the whole client
                // future !Send (the GUI spawns it).
                enum OpenDecision {
                    Duplicate,
                    CapReached,
                    Inserted,
                }
                let decision = {
                    let mut reg = registry.lock().unwrap();
                    if reg.contains_key(&stream_id) {
                        // Duplicate id (audit L3): refuse the new
                        // stream without touching the existing one.
                        // Sending StreamClose would kill the original
                        // on the server side, so just log and drop.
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
                            registry.clone(),
                            sink.clone(),
                            dial_sem.clone(),
                            tasks.clone(),
                            rx,
                        ));
                    }
                }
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
                    // still hold: queues never grow).
                    match timeout(RELAY_WAIT, tx.send(StreamMsg::Data(data))).await {
                        Ok(Ok(())) => {}
                        Ok(Err(_)) => {
                            hard_close_stream(registry, stream_id);
                        }
                        Err(_) => {
                            tracing::warn!(
                                "stream {} local writer stuck; closing stream",
                                stream_id
                            );
                            hard_close_stream(registry, stream_id);
                            send_ctrl_best_effort(sink, Frame::StreamClose { stream_id }).await;
                        }
                    }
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
            Frame::ShellRun {
                session_id,
                shell,
                command,
                timeout_secs,
                ..
            } => {
                // Never log the command text (audit H7): it may
                // contain passwords.
                if !opts.enable_shell {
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
                    continue;
                }
                match shell_sem.clone().try_acquire_owned() {
                    Ok(permit) => {
                        tracing::info!("shell run requested (session {})", session_id);
                        tasks.spawn(run_shell(
                            sink.clone(),
                            session_id,
                            shell,
                            command,
                            timeout_secs,
                            file_root.to_path_buf(),
                            permit,
                        ));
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
                if !opts.enable_files {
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
                    continue;
                }
                match list_sem.clone().try_acquire_owned() {
                    Ok(permit) => {
                        let sink2 = sink.clone();
                        let root = file_root.to_path_buf();
                        tasks.spawn(async move {
                            let _permit = permit;
                            let (ok, message, entries) = match handle_file_list(&root, &path).await
                            {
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
                if !opts.enable_files {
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
                    continue;
                }
                match transfer_sem.clone().try_acquire_owned() {
                    Ok(permit) => {
                        let sink2 = sink.clone();
                        let root = file_root.to_path_buf();
                        tasks.spawn(async move {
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
                if !opts.enable_files {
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
                    continue;
                }
                // Reserve the slot synchronously (duplicate id and
                // transfer cap), prepare on the upload task so disk
                // IO never stalls dispatch or holds a global lock.
                let permit = match transfer_sem.clone().try_acquire_owned() {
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
                        continue;
                    }
                };
                let (tx, rx) = mpsc::channel::<UploadMsg>(UPLOAD_QUEUE_CAP);
                let temp_path: Arc<Mutex<Option<PathBuf>>> = Arc::new(Mutex::new(None));
                let duplicate = {
                    let mut ups = uploads.lock().unwrap();
                    if let std::collections::hash_map::Entry::Vacant(e) =
                        ups.entry(request_id)
                    {
                        e.insert(UploadHandle {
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
                    continue;
                }
                let abort = tasks.spawn(upload_task(
                    sink.clone(),
                    request_id,
                    file_root.to_path_buf(),
                    path,
                    size,
                    sha256,
                    rx,
                    tx.clone(),
                    uploads.clone(),
                    temp_path,
                    permit,
                ));
                if let Some(handle) = uploads.lock().unwrap().get_mut(&request_id) {
                    handle.abort = abort;
                }
            }
            Frame::FileData { request_id, data } => {
                let handle = {
                    let ups = uploads.lock().unwrap();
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
                            abort_upload(uploads, request_id);
                        }
                        Err(_) => {
                            tracing::warn!("upload {} writer stuck; aborting upload", request_id);
                            abort_upload(uploads, request_id);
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
                    let ups = uploads.lock().unwrap();
                    ups.get(&request_id).map(|h| h.tx.clone())
                };
                if let Some(tx) = tx {
                    if timeout(RELAY_WAIT, tx.send(UploadMsg::End))
                        .await
                        .map(|r| r.is_err())
                        .unwrap_or(true)
                    {
                        abort_upload(uploads, request_id);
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
            Frame::ForwardAck {
                remote_port,
                ok,
                message,
            } => {
                if ok {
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
            Frame::DesktopStart {
                session_id,
                fps,
                quality,
                format,
                ..
            } => {
                let Some(owner_cfg) = opts.desktop else {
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
                    continue;
                };
                // Owner caps win: fps/quality are min(owner,
                // operator) (audit H1/M4).
                let fmt = DesktopFormat::from_u8(format).unwrap_or(owner_cfg.format);
                let cfg =
                    DesktopConfig::new(owner_cfg.fps.min(fps), owner_cfg.quality.min(quality), fmt);
                if let Err(message) = desktop_service.start(session_id, cfg).await {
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
                desktop_service.stop(session_id).await;
            }
            Frame::DesktopInput {
                session_id,
                kind,
                x,
                y,
                key,
                pressed,
            } => {
                desktop_service.input(session_id, kind, x, y, key, pressed);
            }
            Frame::Ping => {
                if let Err(e) = send_ctrl(sink, Frame::Pong).await {
                    return Some(e);
                }
            }
            Frame::Pong => {}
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
        "cmd" => {
            if !cfg!(windows) {
                anyhow::bail!("shell \"cmd\" is only available on Windows");
            }
            let mut c = std::process::Command::new("cmd.exe");
            c.arg("/C").arg(command);
            c
        }
        "powershell" => {
            if !cfg!(windows) {
                anyhow::bail!("shell \"powershell\" is only available on Windows");
            }
            let mut c = std::process::Command::new("powershell.exe");
            c.arg("-NoProfile").arg("-Command").arg(command);
            c
        }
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

/// Run one shell command and stream its output back, then report the
/// exit code. The command text is never logged (audit H7).
async fn run_shell(
    sink: FrameSink,
    session_id: u32,
    shell: String,
    command: String,
    timeout_secs: u32,
    file_root: PathBuf,
    _permit: tokio::sync::OwnedSemaphorePermit,
) {
    let timeout_dur = clamp_shell_timeout(timeout_secs);
    let (code, message) =
        match run_shell_inner(&sink, session_id, &shell, &command, timeout_dur, &file_root).await {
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
) -> Result<i32, (i32, String)> {
    let mut cmd = build_shell_command(shell, command).map_err(|e| (-1, format!("{}", e)))?;
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .current_dir(file_root);
    let mut child = cmd
        .spawn()
        .map_err(|e| (-1, format!("cannot start shell: {}", e)))?;
    let stdout = child.stdout.take().expect("stdout piped");
    let stderr = child.stderr.take().expect("stderr piped");

    // Reader tasks push (stream, chunk) into one bounded channel:
    // 1 = stdout, 2 = stderr. When both pipes hit EOF the channel
    // closes. Bounded, so a fast command pauses on the pipe instead
    // of filling memory (audit C1).
    let (out_tx, mut out_rx) = mpsc::channel::<(u8, Vec<u8>)>(32);
    tokio::spawn(pump_pipe(1, stdout, out_tx.clone()));
    tokio::spawn(pump_pipe(2, stderr, out_tx));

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
                return Err((-1, format!("command timed out after {}s", timeout_dur.as_secs())));
            }
            status = child.wait(), if exit_code.is_none() => {
                match status {
                    Ok(s) => {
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
    if let Err(e) = fs::rename(&state.temp_path, &state.final_path).await {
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
}
