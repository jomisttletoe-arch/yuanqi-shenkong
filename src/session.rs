//! Persistent operator session for the desktop GUI.
//!
//! The CLI operator commands (`operator.rs`) open one connection per
//! command and close it. A GUI needs one long-lived connection that
//! multiplexes many requests at once — list clients while a shell run
//! streams, a download progresses, and desktop frames arrive — so
//! this module owns the connection and pushes every answer back as a
//! [`SessionEvent`]. It speaks exactly the same frames as the CLI
//! (see `protocol.rs`); nothing about the wire format is duplicated
//! or reimplemented here.
//!
//! The connection is TLS with the trust rules in [`crate::tls`];
//! the caller supplies [`ClientTlsOptions`] including the first-use
//! prompt callback (a GUI dialog), and [`SessionEvent::Connected`]
//! reports what was verified.
//!
//! Usage: `connect()` returns a handle plus an event receiver. The
//! handle's methods are fire-and-forget: they queue a request and
//! return immediately, and the matching event (carrying the request
//! or session id the dispatcher assigned) arrives on the receiver.
//! The dispatcher runs on the caller's Tokio runtime; the GUI drains
//! the receiver from its own thread and forwards events to the UI.
//!
//! Backpressure (audit C1): the command, incoming-frame and event
//! channels are all bounded. Full desktop frames (PNG/JPEG) are
//! coalesced latest-only in the reader task, so a slow GUI never
//! accumulates stale screen data; diff frames form a chain (each
//! delta needs its base), so they queue in order up to a small cap
//! instead of being coalesced away. Upload producers await sink
//! capacity;
//! downloads abort past their announced size and land via a temp
//! file + rename (audit H10). Every pending request has a deadline
//! and expires with a failure event instead of hanging forever.

use crate::client::{check_download_chunk, random_u32, IdGen, MAX_FILE_SIZE};
use crate::config::{sanitize_for_log, validate_token};
use crate::desktop::{DesktopFormat, MonitorSelection};
use crate::operator::{create_temp_file, rename_replace};
use crate::protocol::{
    read_frame, read_frame_limited, ClientInfo, FileEntry, Frame, MonitorInfo, DATA_CHUNK_SIZE,
};
use crate::sink::{spawn_writer, FrameSink};
use crate::stats::{TrafficCounters, TrafficSnapshot};
use crate::tls::{connect_tls, ClientTlsOptions, TlsConnectionInfo};
use anyhow::Result;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot, Notify};
use tokio::time::timeout;

/// Event channel bound (GUI drains it; desktop frames coalesce
/// before ever reaching it).
const EVENT_CHANNEL_CAP: usize = 256;
/// Desktop frame queue caps (reader slot and dispatcher pending):
/// enough diff chain to ride out a scheduling hiccup, bounded so a
/// stalled GUI cannot accumulate screen data without limit.
const DESKTOP_QUEUE_CAP_FRAMES: usize = 4;
const DESKTOP_QUEUE_CAP_BYTES: usize = 8 * 1024 * 1024;
/// DesktopFrame format byte for the lossless diff payload.
const DESKTOP_FORMAT_DIFF: u8 = 2;
const CMD_CHANNEL_CAP: usize = 256;
const INCOMING_CHANNEL_CAP: usize = 64;
/// Total deadline for one file transfer (audit H10).
const TRANSFER_DEADLINE: Duration = Duration::from_secs(600);

/// Everything the session can report back to the GUI.
///
/// `Debug` is manual and redacted: clipboard text and shell
/// output routinely hold secrets, so only lengths print.
pub enum SessionEvent {
    /// The TLS control connection is up and authenticated.
    /// `tls` says what was verified (fingerprint, trust method,
    /// protocol version) for display in the UI.
    Connected { tls: TlsConnectionInfo },
    /// The control connection is gone: `reason` says why. After this
    /// event no further events arrive on this receiver.
    Disconnected(String),
    /// Answer to `list_clients`.
    Clients(Vec<ClientInfo>),
    /// A shell run started; output for it follows with this id.
    ShellStarted { session_id: u32 },
    /// One chunk of a shell run's output (`stderr` = stream 2).
    ShellOutput {
        session_id: u32,
        stderr: bool,
        text: String,
    },
    /// A shell run finished.
    ShellExit {
        session_id: u32,
        code: i32,
        message: String,
    },
    /// Answer to `list_dir`.
    FileList {
        request_id: u32,
        ok: bool,
        message: String,
        entries: Vec<FileEntry>,
    },
    /// A download's metadata arrived; chunks follow with this id.
    DownloadStarted {
        request_id: u32,
        total: u64,
        path: PathBuf,
    },
    /// Download progress (bytes received so far / total).
    DownloadProgress {
        request_id: u32,
        received: u64,
        total: u64,
    },
    /// A download finished (or failed); `ok` false means the partial
    /// temp file was deleted and the original file is untouched.
    DownloadDone {
        request_id: u32,
        ok: bool,
        message: String,
        path: PathBuf,
    },
    /// An upload was accepted by the client; chunks follow.
    UploadStarted { request_id: u32, total: u64 },
    /// Upload progress (bytes sent so far / total).
    UploadProgress {
        request_id: u32,
        sent: u64,
        total: u64,
    },
    /// An upload finished (or failed).
    UploadDone {
        request_id: u32,
        ok: bool,
        message: String,
    },
    /// A desktop session started; frames follow with this id.
    DesktopStarted {
        session_id: u32,
        width: u32,
        height: u32,
    },
    /// The client refused to share its screen.
    DesktopFailed { session_id: u32, message: String },
    /// One encoded screen frame (`format`: 0 = PNG, 1 = JPEG,
    /// 2 = lossless diff payload, see diff.rs).
    DesktopFrame {
        session_id: u32,
        seq: u32,
        width: u16,
        height: u16,
        format: u8,
        data: Vec<u8>,
    },
    /// A desktop session ended (client stopped, or we stopped it).
    DesktopStopped { session_id: u32 },
    /// Remote cursor position in frame coordinates (capture
    /// excludes the cursor sprite; the GUI draws it locally).
    DesktopCursor {
        session_id: u32,
        x: u16,
        y: u16,
        visible: bool,
    },
    /// Answer to a display-list request: the client's displays,
    /// or `ok` false with the reason (sharing disabled, no
    /// display, or an older client/server that never answered —
    /// the session then stays on the default stitched view).
    DesktopMonitors {
        client_id: u32,
        ok: bool,
        message: String,
        monitors: Vec<MonitorInfo>,
    },
    /// A display selection was applied (or refused / fell back):
    /// `monitor` is the selection now in effect and
    /// `width`/`height` the canvas size from the next frame on.
    DesktopMonitorSelected {
        session_id: u32,
        ok: bool,
        message: String,
        monitor: MonitorSelection,
        width: u32,
        height: u32,
    },
    /// Clipboard sync state for a session: `enabled` is what the
    /// client is actually doing (ack, refusal, drop notice, or
    /// session end), `message` says why.
    ClipboardSyncState {
        session_id: u32,
        enabled: bool,
        message: String,
    },
    /// P2P direct-link state for one client: `direct` true when
    /// a punched link is carrying that client's traffic, false
    /// when an attempt failed or a link ended and relay took
    /// over. `peer` is the address reached (empty on failure).
    P2pState {
        client_id: u32,
        direct: bool,
        peer: String,
        message: String,
    },
    /// Clipboard text from the client, as raw UTF-8 bytes. The
    /// consumer validates size/UTF-8 and loop-suppresses via
    /// `clipboard::apply_remote` before writing it locally.
    ClipboardText { session_id: u32, data: Vec<u8> },
    /// A request failed locally before it reached the server (bad
    /// path, unreadable file, ...).
    Error(String),
}

impl std::fmt::Debug for SessionEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SessionEvent::Connected { tls } => {
                f.debug_struct("Connected").field("tls", tls).finish()
            }
            SessionEvent::Disconnected(reason) => {
                write!(f, "Disconnected({:?})", reason)
            }
            SessionEvent::Clients(clients) => {
                write!(f, "Clients({} clients)", clients.len())
            }
            SessionEvent::ShellStarted { session_id } => {
                write!(f, "ShellStarted {{ session_id: {} }}", session_id)
            }
            SessionEvent::ShellOutput {
                session_id,
                stderr,
                text,
            } => write!(
                f,
                "ShellOutput {{ session_id: {}, stderr: {}, text_len: {} }}",
                session_id,
                stderr,
                text.len()
            ),
            SessionEvent::ShellExit {
                session_id,
                code,
                message,
            } => write!(
                f,
                "ShellExit {{ session_id: {}, code: {}, message_len: {} }}",
                session_id,
                code,
                message.len()
            ),
            SessionEvent::FileList {
                request_id,
                ok,
                message,
                entries,
            } => write!(
                f,
                "FileList {{ request_id: {}, ok: {}, message_len: {}, entries: {} }}",
                request_id,
                ok,
                message.len(),
                entries.len()
            ),
            SessionEvent::DownloadStarted {
                request_id,
                total,
                path,
            } => write!(
                f,
                "DownloadStarted {{ request_id: {}, total: {}, path: {:?} }}",
                request_id, total, path
            ),
            SessionEvent::DownloadProgress {
                request_id,
                received,
                total,
            } => write!(
                f,
                "DownloadProgress {{ request_id: {}, received: {}, total: {} }}",
                request_id, received, total
            ),
            SessionEvent::DownloadDone {
                request_id,
                ok,
                message,
                path,
            } => write!(
                f,
                "DownloadDone {{ request_id: {}, ok: {}, message_len: {}, path: {:?} }}",
                request_id,
                ok,
                message.len(),
                path
            ),
            SessionEvent::UploadStarted { request_id, total } => write!(
                f,
                "UploadStarted {{ request_id: {}, total: {} }}",
                request_id, total
            ),
            SessionEvent::UploadProgress {
                request_id,
                sent,
                total,
            } => write!(
                f,
                "UploadProgress {{ request_id: {}, sent: {}, total: {} }}",
                request_id, sent, total
            ),
            SessionEvent::UploadDone {
                request_id,
                ok,
                message,
            } => write!(
                f,
                "UploadDone {{ request_id: {}, ok: {}, message_len: {} }}",
                request_id,
                ok,
                message.len()
            ),
            SessionEvent::DesktopStarted {
                session_id,
                width,
                height,
            } => write!(
                f,
                "DesktopStarted {{ session_id: {}, width: {}, height: {} }}",
                session_id, width, height
            ),
            SessionEvent::DesktopFailed {
                session_id,
                message,
            } => write!(
                f,
                "DesktopFailed {{ session_id: {}, message_len: {} }}",
                session_id,
                message.len()
            ),
            SessionEvent::DesktopFrame {
                session_id,
                seq,
                width,
                height,
                format,
                data,
            } => write!(
                f,
                "DesktopFrame {{ session_id: {}, seq: {}, width: {}, height: {}, format: {}, data_len: {} }}",
                session_id,
                seq,
                width,
                height,
                format,
                data.len()
            ),
            SessionEvent::DesktopStopped { session_id } => {
                write!(f, "DesktopStopped {{ session_id: {} }}", session_id)
            }
            SessionEvent::DesktopCursor {
                session_id,
                x,
                y,
                visible,
            } => write!(
                f,
                "DesktopCursor {{ session_id: {}, x: {}, y: {}, visible: {} }}",
                session_id, x, y, visible
            ),
            SessionEvent::DesktopMonitors {
                client_id,
                ok,
                message,
                monitors,
            } => write!(
                f,
                "DesktopMonitors {{ client_id: {}, ok: {}, message_len: {}, monitors: {} }}",
                client_id,
                ok,
                message.len(),
                monitors.len()
            ),
            SessionEvent::DesktopMonitorSelected {
                session_id,
                ok,
                message,
                monitor,
                width,
                height,
            } => write!(
                f,
                "DesktopMonitorSelected {{ session_id: {}, ok: {}, message_len: {}, monitor: {:?}, width: {}, height: {} }}",
                session_id,
                ok,
                message.len(),
                monitor,
                width,
                height
            ),
            SessionEvent::ClipboardSyncState {
                session_id,
                enabled,
                message,
            } => write!(
                f,
                "ClipboardSyncState {{ session_id: {}, enabled: {}, message_len: {} }}",
                session_id,
                enabled,
                message.len()
            ),
            SessionEvent::ClipboardText { session_id, data } => write!(
                f,
                "ClipboardText {{ session_id: {}, data_len: {} }}",
                session_id,
                data.len()
            ),
            SessionEvent::P2pState {
                client_id,
                direct,
                peer,
                message,
            } => write!(
                f,
                "P2pState {{ client_id: {}, direct: {}, peer: {:?}, message_len: {} }}",
                client_id,
                direct,
                peer,
                message.len()
            ),
            SessionEvent::Error(message) => write!(f, "Error({:?})", message),
        }
    }
}

/// Commands the GUI sends to the dispatcher task.
enum SessionCmd {
    ListClients,
    ShellRun {
        client_id: u32,
        shell: String,
        command: String,
        timeout_secs: u32,
    },
    ListDir {
        client_id: u32,
        path: String,
    },
    Download {
        client_id: u32,
        remote: String,
        local: PathBuf,
    },
    Upload {
        client_id: u32,
        local: PathBuf,
        remote: String,
    },
    DesktopStart {
        client_id: u32,
        fps: u8,
        quality: u8,
        format: DesktopFormat,
    },
    DesktopInput {
        session_id: u32,
        kind: u8,
        x: u16,
        y: u16,
        key: u32,
        pressed: u8,
    },
    DesktopStop {
        session_id: u32,
    },
    DesktopKeyframeRequest {
        session_id: u32,
        last_good_seq: u32,
    },
    DesktopMonitors {
        client_id: u32,
    },
    DesktopSelectMonitor {
        session_id: u32,
        monitor: MonitorSelection,
    },
    ClipboardStart {
        session_id: u32,
        client_id: u32,
    },
    ClipboardStop {
        session_id: u32,
    },
    ClipboardText {
        session_id: u32,
        data: Vec<u8>,
    },
    CancelShell {
        session_id: u32,
    },
    CancelDownload {
        request_id: u32,
    },
    CancelUpload {
        request_id: u32,
    },
    /// Turn P2P direct links on/off for this session (default
    /// off; the client must also opt in). Turning it off closes
    /// every direct link; traffic falls back to relay.
    SetP2p {
        enabled: bool,
    },
    /// Start a direct-link attempt to `client_id` now (also
    /// happens automatically on the first request to a client
    /// while P2P is enabled).
    RequestP2p {
        client_id: u32,
    },
    Shutdown,
}

/// What the reader task hands the dispatcher. Desktop frames take a
/// separate latest-only slot instead (see `connect`).
enum Incoming {
    /// A frame from the relay (`None`) or from the direct link
    /// to that client (`Some(client_id)`).
    Frame(Frame, Option<u32>),
    Eof,
    Error(String),
}

/// Outcomes of P2P attempts / link lifetimes, fed back into the
/// dispatcher so all routing state stays single-threaded there.
enum P2pOutcome {
    Established {
        client_id: u32,
        sink: FrameSink,
        peer: String,
        close: crate::p2p::P2pCloseHandle,
    },
    Failed {
        client_id: u32,
        message: String,
    },
    LinkDead {
        client_id: u32,
        sink_id: u64,
    },
}

/// A live direct link to one client.
struct DirectLink {
    sink: FrameSink,
    peer: String,
    close: crate::p2p::P2pCloseHandle,
}

/// One in-flight direct-link attempt awaiting the client's
/// signalling answer.
struct P2pAttempt {
    client_id: u32,
    answer_tx: oneshot::Sender<Frame>,
    deadline: Instant,
}

/// Route of an in-flight request: `Some(client_id)` = direct
/// link to that client, `None` = server relay.
type Route = Option<u32>;

struct ShellState {
    deadline: Instant,
    route: Route,
}

struct ClipboardState {
    ack_deadline: Option<Instant>,
    client_id: u32,
    route: Route,
}

/// One download in progress, owned by the dispatcher. Bytes land in
/// `temp_path`; `final_path` is replaced only after verification.
struct DownloadState {
    route: Route,
    file: tokio::fs::File,
    temp_path: PathBuf,
    final_path: PathBuf,
    hasher: Sha256,
    received: u64,
    total: u64,
    expected_hash: [u8; 32],
    deadline: Instant,
}

struct PendingDownload {
    local: PathBuf,
    deadline: Instant,
    route: Route,
}

/// Cancellation flag for one upload task. Deliberately not a
/// oneshot channel: the dispatcher removes the `UploadWait` entry
/// when the final `FileResult` arrives, and dropping a oneshot
/// sender resolves its receiver with `Err` — which the upload
/// task's `select!` raced against the (successful) result and
/// sometimes reported a completed upload as "upload cancelled".
/// With a flag + notify, only an explicit cancel sets it; the
/// dispatcher dropping its handle means nothing.
#[derive(Default)]
struct CancelFlag {
    cancelled: AtomicBool,
    notify: Notify,
}

impl CancelFlag {
    fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
        self.notify.notify_waiters();
    }

    fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }

    /// Resolve only when explicitly cancelled.
    async fn wait(&self) {
        loop {
            // Register as a waiter *before* checking the flag:
            // checking first and only then creating the notified
            // future loses a cancel that lands in between
            // (notify_waiters wakes only already-registered
            // waiters and stores no permit).
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.is_cancelled() {
                return;
            }
            notified.await;
        }
    }
}

/// Where an in-flight upload waits for its two answers.
struct UploadWait {
    ack_tx: Option<oneshot::Sender<std::result::Result<(), String>>>,
    result_tx: Option<oneshot::Sender<std::result::Result<(), String>>>,
    cancel: Arc<CancelFlag>,
    abort: Option<tokio::task::AbortHandle>,
    route: Route,
}

struct DesktopState {
    acked: bool,
    ack_deadline: Instant,
    /// Deadline for a display-selection ack (an older peer never
    /// sends one; expiry is reported, the session continues).
    select_deadline: Option<Instant>,
    client_id: u32,
    route: Route,
    /// Start parameters, kept so a dead direct link can restart
    /// the session over relay without the GUI noticing more
    /// than a brief freeze.
    fps: u8,
    quality: u8,
    format: DesktopFormat,
}

/// Handle to a live operator session. Cheap to clone; every method
/// queues a request on the dispatcher and returns at once. The
/// command channel is bounded: if the dispatcher is wedged, methods
/// return an error instead of queueing without limit (mouse-move
/// input is dropped silently instead, it is superseded at once).
#[derive(Clone)]
pub struct OperatorSession {
    cmd_tx: mpsc::Sender<SessionCmd>,
    stats: Arc<TrafficCounters>,
    tls_info: TlsConnectionInfo,
}

impl OperatorSession {
    fn send(&self, cmd: SessionCmd) -> Result<()> {
        let is_move = matches!(cmd, SessionCmd::DesktopInput { kind: 0, .. });
        match self.cmd_tx.try_send(cmd) {
            Ok(()) => Ok(()),
            Err(mpsc::error::TrySendError::Full(_)) if is_move => Ok(()),
            Err(mpsc::error::TrySendError::Full(_)) => {
                anyhow::bail!("operator session command queue is full")
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                anyhow::bail!("operator session is closed")
            }
        }
    }

    /// What TLS verification established for this session
    /// (fingerprint, trust method, protocol version).
    pub fn tls_info(&self) -> &TlsConnectionInfo {
        &self.tls_info
    }

    /// Cumulative TLS ciphertext bytes up/down on this session's
    /// control connection (for the GUI traffic graph).
    pub fn traffic(&self) -> TrafficSnapshot {
        self.stats.snapshot()
    }

    /// The shared counters behind [`OperatorSession::traffic`].
    pub fn stats(&self) -> Arc<TrafficCounters> {
        self.stats.clone()
    }

    /// Ask the server for its connected clients.
    pub fn list_clients(&self) -> Result<()> {
        self.send(SessionCmd::ListClients)
    }

    /// Run `command` on `client_id`; output arrives as
    /// `ShellOutput` / `ShellExit` events.
    pub fn run_shell(
        &self,
        client_id: u32,
        shell: &str,
        command: &str,
        timeout_secs: u32,
    ) -> Result<()> {
        self.send(SessionCmd::ShellRun {
            client_id,
            shell: shell.to_string(),
            command: command.to_string(),
            timeout_secs,
        })
    }

    /// List directory `path` on `client_id` (relative to its file root).
    pub fn list_dir(&self, client_id: u32, path: &str) -> Result<()> {
        self.send(SessionCmd::ListDir {
            client_id,
            path: path.to_string(),
        })
    }

    /// Download `remote` from `client_id` into local file `local`.
    /// Progress arrives as `DownloadProgress` / `DownloadDone`.
    pub fn download(&self, client_id: u32, remote: &str, local: PathBuf) -> Result<()> {
        self.send(SessionCmd::Download {
            client_id,
            remote: remote.to_string(),
            local,
        })
    }

    /// Upload local file `local` to `remote` on `client_id`.
    /// Progress arrives as `UploadProgress` / `UploadDone`.
    pub fn upload(&self, client_id: u32, local: PathBuf, remote: &str) -> Result<()> {
        self.send(SessionCmd::Upload {
            client_id,
            local,
            remote: remote.to_string(),
        })
    }

    /// Ask `client_id` to share its screen. Frames arrive as
    /// `DesktopFrame` events until `stop_desktop` is called or the
    /// client ends the session.
    pub fn start_desktop(
        &self,
        client_id: u32,
        fps: u8,
        quality: u8,
        format: DesktopFormat,
    ) -> Result<()> {
        self.send(SessionCmd::DesktopStart {
            client_id,
            fps,
            quality,
            format,
        })
    }

    /// Send one mouse/keyboard event to a running desktop session.
    /// `kind`: 0 = mouse move, 1 = mouse button (key = button
    /// 1/2/3, 4/5 = wheel up/down), 2 = key (key = X11 keysym).
    /// Coordinates are absolute screen pixels in the frame's
    /// coordinate space.
    pub fn send_desktop_input(
        &self,
        session_id: u32,
        kind: u8,
        x: u16,
        y: u16,
        key: u32,
        pressed: u8,
    ) -> Result<()> {
        self.send(SessionCmd::DesktopInput {
            session_id,
            kind,
            x,
            y,
            key,
            pressed,
        })
    }

    /// End a desktop session.
    pub fn stop_desktop(&self, session_id: u32) -> Result<()> {
        self.send(SessionCmd::DesktopStop { session_id })
    }

    /// Ask the client to make the next diff frame a keyframe
    /// (the local decoder discarded a delta; see diff.rs).
    /// `last_good_seq` is the newest frame held, for logging.
    /// Droppable by design: callers throttle and re-ask while
    /// desynchronised.
    pub fn request_desktop_keyframe(&self, session_id: u32, last_good_seq: u32) -> Result<()> {
        self.send(SessionCmd::DesktopKeyframeRequest {
            session_id,
            last_good_seq,
        })
    }

    /// Ask `client_id` to list its displays. The answer arrives
    /// as a `DesktopMonitors` event; an older client or server
    /// never answers, which the dispatcher reports after a short
    /// deadline as `ok: false` (the desktop session, if any,
    /// keeps showing the default stitched view).
    pub fn list_desktop_monitors(&self, client_id: u32) -> Result<()> {
        self.send(SessionCmd::DesktopMonitors { client_id })
    }

    /// Switch a running desktop session to one display or to all
    /// displays stitched. The outcome arrives as a
    /// `DesktopMonitorSelected` event (including the no-answer
    /// old-peer case, reported after a short deadline).
    pub fn select_desktop_monitor(&self, session_id: u32, monitor: MonitorSelection) -> Result<()> {
        self.send(SessionCmd::DesktopSelectMonitor {
            session_id,
            monitor,
        })
    }

    /// Start clipboard text sync with `client_id`. Returns the
    /// session id at once; the client's answer arrives as
    /// `ClipboardSyncState` (enabled, or refused with a reason —
    /// including an older peer that never answers, which the
    /// dispatcher reports after the ack deadline). The caller is
    /// responsible for its own opt-in switch and for only
    /// sending text while sync is on.
    pub fn start_clipboard_sync(&self, client_id: u32) -> Result<u32> {
        let mut session_id = random_u32();
        while session_id == 0 {
            session_id = random_u32();
        }
        self.send(SessionCmd::ClipboardStart {
            session_id,
            client_id,
        })?;
        Ok(session_id)
    }

    /// Stop a clipboard sync session. Local tracking ends at
    /// once; the client is told to stop watching its clipboard.
    pub fn stop_clipboard_sync(&self, session_id: u32) -> Result<()> {
        self.send(SessionCmd::ClipboardStop { session_id })
    }

    /// Send new local clipboard text to a sync session. Text
    /// over the 64 KiB cap is refused here as well as in the
    /// caller's engine, so it can never reach the wire.
    pub fn send_clipboard_text(&self, session_id: u32, text: &str) -> Result<()> {
        if text.len() > crate::protocol::MAX_CLIPBOARD_TEXT {
            anyhow::bail!(
                "clipboard text is {} bytes (max {}); not synced",
                text.len(),
                crate::protocol::MAX_CLIPBOARD_TEXT
            );
        }
        self.send(SessionCmd::ClipboardText {
            session_id,
            data: text.as_bytes().to_vec(),
        })
    }

    /// Stop tracking a shell run locally: further output is dropped
    /// and a synthetic `ShellExit { code: -1, message: "cancelled" }`
    /// is emitted. The wire protocol has no shell-cancel frame, so
    /// the remote command itself runs to its timeout; this only
    /// frees the operator side.
    pub fn cancel_shell(&self, session_id: u32) -> Result<()> {
        self.send(SessionCmd::CancelShell { session_id })
    }

    /// Cancel a download: the temp file is deleted, the original
    /// file is untouched, and `DownloadDone { ok: false }` is
    /// emitted. Late chunks for the request are ignored.
    pub fn cancel_download(&self, request_id: u32) -> Result<()> {
        self.send(SessionCmd::CancelDownload { request_id })
    }

    /// Cancel an upload: streaming stops, the client is told the
    /// transfer ended (its size/hash check then discards the partial
    /// temp file), and `UploadDone { ok: false }` is emitted.
    pub fn cancel_upload(&self, request_id: u32) -> Result<()> {
        self.send(SessionCmd::CancelUpload { request_id })
    }

    /// Turn P2P direct links on or off for this session
    /// (default off). The client must also have opted in
    /// (`--p2p`); with either side off, everything stays on
    /// relay exactly as before. Turning it off closes live
    /// direct links and falls back to relay.
    pub fn set_p2p_enabled(&self, enabled: bool) -> Result<()> {
        self.send(SessionCmd::SetP2p { enabled })
    }

    /// Ask for a direct link to `client_id` now. The outcome
    /// arrives as `SessionEvent::P2pState`; requests issued
    /// before it lands still go over relay, later ones go
    /// direct. No-op when P2P is disabled or a link/attempt for
    /// that client already exists.
    pub fn request_p2p(&self, client_id: u32) -> Result<()> {
        self.send(SessionCmd::RequestP2p { client_id })
    }

    /// Close the session. The event receiver ends with a
    /// `Disconnected` event.
    pub fn disconnect(&self) {
        let _ = self.send(SessionCmd::Shutdown);
    }
}

/// Open an operator connection to `server` and authenticate with
/// `token` (the operator token). TLS trust is verified under
/// `tls` before the token is sent; a first-use prompt in `tls`
/// runs before auth as well. DNS lookup has a 10 s timeout and
/// every resolved address is tried for the TCP connect. Returns
/// the session handle and the bounded event receiver.
pub async fn connect(
    server: &str,
    token: &str,
    tls: ClientTlsOptions,
) -> Result<(OperatorSession, mpsc::Receiver<SessionEvent>)> {
    connect_with_stats(server, token, tls, TrafficCounters::new()).await
}

/// Like [`connect`], but traffic on the control connection is
/// counted into `stats` (the GUI passes counters it keeps across
/// reconnects so totals and the rate graph survive a server
/// restart). Counting is TLS ciphertext at the socket.
pub async fn connect_with_stats(
    server: &str,
    token: &str,
    tls: ClientTlsOptions,
    stats: Arc<TrafficCounters>,
) -> Result<(OperatorSession, mpsc::Receiver<SessionEvent>)> {
    validate_token(token, "operator token")?;
    let (stream, _peer, tls_info) = connect_tls(server, &tls, Some(stats.clone())).await?;
    tracing::info!("operator connected to {} over {}", server, tls_info);
    let (mut reader, writer) = tokio::io::split(stream);
    let (sink, _writer_task) = spawn_writer(writer);
    sink.send_control(Frame::AuthRequest {
        token: token.to_string(),
    })
    .await
    .map_err(|_| anyhow::anyhow!("control writer gone"))?;
    let auth = timeout(
        Duration::from_secs(10),
        read_frame_limited(&mut reader, 64 * 1024),
    )
    .await
    .map_err(|_| anyhow::anyhow!("timed out waiting for auth response"))??;
    match auth {
        Some(Frame::AuthResponse { ok: true, .. }) => {}
        Some(Frame::AuthResponse { ok: false, message }) => {
            anyhow::bail!("server rejected auth: {}", sanitize_for_log(&message));
        }
        _ => anyhow::bail!("server sent an unexpected frame during auth"),
    }
    sink.send_control(Frame::OperatorHello)
        .await
        .map_err(|_| anyhow::anyhow!("control writer gone"))?;

    let (cmd_tx, cmd_rx) = mpsc::channel::<SessionCmd>(CMD_CHANNEL_CAP);
    let (event_tx, event_rx) = mpsc::channel::<SessionEvent>(EVENT_CHANNEL_CAP);
    let (incoming_tx, incoming_rx) = mpsc::channel::<Incoming>(INCOMING_CHANNEL_CAP);
    // Desktop frame queue: full frames coalesce latest-only, diff
    // frames keep chain order (see queue_desktop_frame).
    let desktop_slot: Arc<Mutex<VecDeque<(Frame, Route)>>> = Arc::new(Mutex::new(VecDeque::new()));
    let desktop_notify = Arc::new(Notify::new());
    {
        let slot = desktop_slot.clone();
        let notify = desktop_notify.clone();
        let incoming_tx = incoming_tx.clone();
        tokio::spawn(async move {
            loop {
                match read_frame(&mut reader).await {
                    Ok(Some(frame @ Frame::DesktopFrame { .. })) => {
                        queue_desktop_frame(&mut slot.lock().unwrap(), frame, None);
                        notify.notify_one();
                    }
                    Ok(Some(frame)) => {
                        if incoming_tx
                            .send(Incoming::Frame(frame, None))
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                    Ok(None) => {
                        let _ = incoming_tx.send(Incoming::Eof).await;
                        break;
                    }
                    Err(e) => {
                        let _ = incoming_tx
                            .send(Incoming::Error(format!("read error: {}", e)))
                            .await;
                        break;
                    }
                }
            }
        });
    }
    tokio::spawn(dispatcher(
        cmd_rx,
        incoming_rx,
        incoming_tx,
        desktop_slot,
        desktop_notify,
        sink,
        event_tx,
        tls_info.clone(),
        server.to_string(),
    ));
    Ok((
        OperatorSession {
            cmd_tx,
            stats,
            tls_info,
        },
        event_rx,
    ))
}

/// Send a critical event, awaiting channel capacity (bounded
/// backpressure towards the GUI). A dropped receiver ends the wait.
async fn send_event(tx: &mpsc::Sender<SessionEvent>, ev: SessionEvent) {
    let _ = tx.send(ev).await;
}

/// Send a disposable event (progress); dropped if the GUI is behind.
fn try_event(tx: &mpsc::Sender<SessionEvent>, ev: SessionEvent) {
    let _ = tx.try_send(ev);
}

/// Queue one desktop frame for the dispatcher. Full frames
/// coalesce latest-only per session; diff frames keep their
/// order up to the queue caps. On overflow the session's whole
/// diff queue is dropped (an incoming keyframe is kept): once
/// one delta is lost the rest are undecodable until a keyframe,
/// and the decoder's keyframe request restarts the chain.
fn queue_desktop_frame(queue: &mut VecDeque<(Frame, Route)>, frame: Frame, source: Route) {
    let Frame::DesktopFrame {
        session_id, format, ..
    } = frame
    else {
        return;
    };
    if format != DESKTOP_FORMAT_DIFF {
        queue.retain(|(f, _)| {
            !matches!(f, Frame::DesktopFrame { session_id: id, format: fmt, .. }
                if *id == session_id && *fmt != DESKTOP_FORMAT_DIFF)
        });
    }
    let incoming_keyframe = format == DESKTOP_FORMAT_DIFF
        && matches!(&frame, Frame::DesktopFrame { data, .. }
            if data.len() >= 2 && data[1] & 0x01 != 0);
    queue.push_back((frame, source));
    let over_cap = queue.len() > DESKTOP_QUEUE_CAP_FRAMES
        || queue
            .iter()
            .map(|(f, _)| match f {
                Frame::DesktopFrame { data, .. } => data.len(),
                _ => 0,
            })
            .sum::<usize>()
            > DESKTOP_QUEUE_CAP_BYTES;
    if over_cap && format == DESKTOP_FORMAT_DIFF {
        let incoming = queue.pop_back();
        queue.retain(|(f, _)| {
            !matches!(f, Frame::DesktopFrame { session_id: id, format: fmt, .. }
                if *id == session_id && *fmt == DESKTOP_FORMAT_DIFF)
        });
        if incoming_keyframe {
            if let Some(frame) = incoming {
                queue.push_back(frame);
            }
        }
    } else if over_cap {
        while queue.len() > DESKTOP_QUEUE_CAP_FRAMES {
            queue.pop_front();
        }
    }
}

/// Same policy for frames already turned into events and waiting
/// for room in the event channel.
fn queue_desktop_event(queue: &mut VecDeque<SessionEvent>, ev: SessionEvent) {
    let SessionEvent::DesktopFrame {
        session_id, format, ..
    } = ev
    else {
        return;
    };
    if format != DESKTOP_FORMAT_DIFF {
        queue.retain(|e| {
            !matches!(e, SessionEvent::DesktopFrame { session_id: id, format: fmt, .. }
                if *id == session_id && *fmt != DESKTOP_FORMAT_DIFF)
        });
    }
    let incoming_keyframe = format == DESKTOP_FORMAT_DIFF
        && matches!(&ev, SessionEvent::DesktopFrame { data, .. }
            if data.len() >= 2 && data[1] & 0x01 != 0);
    queue.push_back(ev);
    if queue.len() > DESKTOP_QUEUE_CAP_FRAMES {
        if format == DESKTOP_FORMAT_DIFF {
            let incoming = queue.pop_back();
            queue.retain(|e| {
                !matches!(e, SessionEvent::DesktopFrame { session_id: id, format: fmt, .. }
                    if *id == session_id && *fmt == DESKTOP_FORMAT_DIFF)
            });
            if incoming_keyframe {
                if let Some(ev) = incoming {
                    queue.push_back(ev);
                }
            }
        } else {
            while queue.len() > DESKTOP_QUEUE_CAP_FRAMES {
                queue.pop_front();
            }
        }
    }
}

/// Send a control frame with a bounded wait. False = sink wedged or
/// gone; the caller reports an Error event.
async fn send_frame(sink: &FrameSink, frame: Frame) -> bool {
    // Pre-validate: an over-long string field (command, path)
    // fails this request visibly instead of being dropped by the
    // writer task after queueing.
    if let Err(e) = frame.validate_encodable() {
        tracing::warn!("not sending unencodable frame {:?}: {}", frame, e);
        return false;
    }
    matches!(
        timeout(Duration::from_secs(5), sink.send_control(frame)).await,
        Ok(Ok(()))
    )
}

/// A response is only accepted from the route its request was
/// sent on: relay (`None`) or the direct link to that client
/// (`Some(client_id)`). Without this, any client with a direct
/// link could forge answers (shell output, file data, desktop
/// frames) for requests routed to other clients by guessing ids.
fn route_matches(expected: Route, source: Route) -> bool {
    expected == source
}

/// Sink for a route: the direct link's sink, or relay.
fn route_sink(
    direct_links: &HashMap<u32, DirectLink>,
    relay: &FrameSink,
    route: Route,
) -> FrameSink {
    match route {
        Some(client_id) => direct_links
            .get(&client_id)
            .map(|l| l.sink.clone())
            .unwrap_or_else(|| relay.clone()),
        None => relay.clone(),
    }
}

/// Route + sink for a new request to `client_id`: direct when a
/// link is live, relay otherwise.
fn start_route(
    direct_links: &HashMap<u32, DirectLink>,
    relay: &FrameSink,
    client_id: u32,
) -> (Route, FrameSink) {
    match direct_links.get(&client_id) {
        Some(link) => (Some(client_id), link.sink.clone()),
        None => (None, relay.clone()),
    }
}

/// Start a direct-link attempt to `client_id` when P2P is on and
/// no link/attempt exists yet. Fire-and-forget: the current
/// request still goes relay, later ones go direct once the
/// `P2pState` event lands.
#[allow(clippy::too_many_arguments)]
fn maybe_start_p2p(
    ids: &mut IdGen,
    p2p_enabled: bool,
    direct_links: &HashMap<u32, DirectLink>,
    p2p_pending: &mut HashMap<u32, P2pAttempt>,
    client_id: u32,
    server: &str,
    relay: &FrameSink,
    incoming_tx: &mpsc::Sender<Incoming>,
    desktop_slot: &Arc<Mutex<VecDeque<(Frame, Route)>>>,
    desktop_notify: &Arc<Notify>,
    outcome_tx: &mpsc::Sender<P2pOutcome>,
) {
    if !p2p_enabled
        || direct_links.contains_key(&client_id)
        || p2p_pending.values().any(|a| a.client_id == client_id)
    {
        return;
    }
    let request_id = alloc_id(ids, |id| p2p_pending.contains_key(&id));
    let (answer_tx, answer_rx) = oneshot::channel::<Frame>();
    p2p_pending.insert(
        request_id,
        P2pAttempt {
            client_id,
            answer_tx,
            deadline: Instant::now() + Duration::from_secs(20),
        },
    );
    tokio::spawn(p2p_attempt_task(
        request_id,
        client_id,
        server.to_string(),
        relay.clone(),
        incoming_tx.clone(),
        desktop_slot.clone(),
        desktop_notify.clone(),
        outcome_tx.clone(),
        answer_rx,
    ));
}

/// One direct-link attempt: gather candidates, signal through
/// the server, punch, then forward direct frames into the
/// dispatcher's incoming channel until the link ends.
#[allow(clippy::too_many_arguments)]
async fn p2p_attempt_task(
    request_id: u32,
    client_id: u32,
    server: String,
    relay: FrameSink,
    incoming_tx: mpsc::Sender<Incoming>,
    desktop_slot: Arc<Mutex<VecDeque<(Frame, Route)>>>,
    desktop_notify: Arc<Notify>,
    outcome_tx: mpsc::Sender<P2pOutcome>,
    answer_rx: oneshot::Receiver<Frame>,
) {
    let fail = |message: String| {
        let outcome_tx = outcome_tx.clone();
        async move {
            let _ = outcome_tx
                .send(P2pOutcome::Failed { client_id, message })
                .await;
        }
    };
    let server_addr = crate::client::resolve_server_addr(&server).await;
    let (local_port, candidates) = match crate::p2p::gather_candidates(server_addr).await {
        Ok(v) => v,
        Err(e) => {
            fail(format!(
                "p2p candidate gathering failed: {}; staying on relay",
                e
            ))
            .await;
            return;
        }
    };
    let ephemeral = match crate::p2p::EphemeralKey::generate() {
        Ok(k) => k,
        Err(e) => {
            fail(format!(
                "p2p key generation failed: {}; staying on relay",
                e
            ))
            .await;
            return;
        }
    };
    let public_key = ephemeral.public_key();
    if relay
        .send_control(Frame::P2pRequest {
            request_id,
            client_id,
            public_key,
            candidates: crate::p2p::format_candidates(&candidates),
        })
        .await
        .is_err()
    {
        fail("control writer gone; staying on relay".to_string()).await;
        return;
    }
    // The dispatcher forwards the client's answer here; a closed
    // channel means the attempt expired or P2P was turned off,
    // and the dispatcher already reported it.
    let answer = match timeout(Duration::from_secs(25), answer_rx).await {
        Ok(Ok(frame)) => frame,
        _ => return,
    };
    let Frame::P2pAnswer {
        session_id,
        ok,
        token,
        public_key: peer_public_key,
        candidates: peer_candidates,
        message,
        ..
    } = answer
    else {
        return;
    };
    if !ok {
        fail(format!("{}; staying on relay", sanitize_for_log(&message))).await;
        return;
    }
    let peer_candidates = crate::p2p::parse_candidates(&peer_candidates);
    if peer_candidates.is_empty() {
        fail("client sent no usable p2p candidates; staying on relay".to_string()).await;
        return;
    }
    let keys = match ephemeral.derive(
        &peer_public_key,
        &token,
        &session_id,
        crate::p2p::Role::Operator,
    ) {
        Ok(k) => k,
        Err(e) => {
            fail(format!("p2p key agreement failed: {}; staying on relay", e)).await;
            return;
        }
    };
    let link = match crate::p2p::establish(
        local_port,
        peer_candidates,
        keys,
        session_id,
        crate::p2p::Role::Operator,
        crate::p2p::PUNCH_TIMEOUT,
    )
    .await
    {
        Ok(link) => link,
        Err(e) => {
            fail(format!("{}; staying on relay", e)).await;
            return;
        }
    };
    let peer = link.peer.to_string();
    let close = link.close_handle();
    let (mut read_half, write_half) = tokio::io::split(link.stream);
    let (direct_sink, writer_task) = spawn_writer(write_half);
    let sink_id = direct_sink.id();
    if outcome_tx
        .send(P2pOutcome::Established {
            client_id,
            sink: direct_sink.clone(),
            peer,
            close,
        })
        .await
        .is_err()
    {
        direct_sink.close();
        return;
    }
    loop {
        match read_frame(&mut read_half).await {
            Ok(Some(frame @ Frame::DesktopFrame { .. })) => {
                queue_desktop_frame(&mut desktop_slot.lock().unwrap(), frame, Some(client_id));
                desktop_notify.notify_one();
            }
            Ok(Some(frame)) => {
                if incoming_tx
                    .send(Incoming::Frame(frame, Some(client_id)))
                    .await
                    .is_err()
                {
                    break;
                }
            }
            _ => break,
        }
    }
    direct_sink.close();
    let _ = timeout(Duration::from_secs(2), writer_task).await;
    let _ = outcome_tx
        .send(P2pOutcome::LinkDead { client_id, sink_id })
        .await;
}

/// The dispatcher: one task owns all in-flight request state, sends
/// frames, and turns answers into `SessionEvent`s.
#[allow(clippy::too_many_arguments)]
async fn dispatcher(
    mut cmd_rx: mpsc::Receiver<SessionCmd>,
    mut incoming_rx: mpsc::Receiver<Incoming>,
    incoming_tx: mpsc::Sender<Incoming>,
    desktop_slot: Arc<Mutex<VecDeque<(Frame, Route)>>>,
    desktop_notify: Arc<Notify>,
    sink: FrameSink,
    event_tx: mpsc::Sender<SessionEvent>,
    tls_info: TlsConnectionInfo,
    server: String,
) {
    let mut ids = IdGen::new();
    let mut shell_sessions: HashMap<u32, ShellState> = HashMap::new();
    let mut list_pending: HashMap<u32, (Instant, Route)> = HashMap::new();
    let mut downloads: HashMap<u32, DownloadState> = HashMap::new();
    let mut pending_downloads: HashMap<u32, PendingDownload> = HashMap::new();
    let mut uploads: HashMap<u32, UploadWait> = HashMap::new();
    let mut desktop_sessions: HashMap<u32, DesktopState> = HashMap::new();
    // Clipboard sync sessions: ack deadline until the client
    // confirms (an older peer never answers; the deadline turns
    // that into a visible refusal instead of a hanging switch).
    let mut clipboard_sessions: HashMap<u32, ClipboardState> = HashMap::new();
    // Display-list requests in flight: request_id -> (client_id,
    // deadline). An older peer never answers; the deadline turns
    // that into a visible ok=false event instead of a hanging
    // selector.
    let mut monitor_requests: HashMap<u32, (u32, Instant, Route)> = HashMap::new();
    // P2P direct links: off until the GUI/CLI opts in, and the
    // client must opt in too. Requests to a client with a live
    // link go direct; everything else goes relay, exactly as
    // before P2P existed.
    let mut p2p_enabled = false;
    let mut direct_links: HashMap<u32, DirectLink> = HashMap::new();
    let mut p2p_pending: HashMap<u32, P2pAttempt> = HashMap::new();
    let (p2p_outcome_tx, mut p2p_outcome_rx) = mpsc::channel::<P2pOutcome>(64);
    // Desktop frames not yet accepted by the event channel.
    let mut pending_desktop: VecDeque<SessionEvent> = VecDeque::new();
    let mut disconnected_sent = false;
    let mut tick = tokio::time::interval(Duration::from_millis(250));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    send_event(&event_tx, SessionEvent::Connected { tls: tls_info }).await;

    'main: loop {
        // Flush queued desktop frames if the GUI has room. A frame
        // is never emitted before its session's DesktopStarted:
        // the ack and the first frame race through different
        // channels, and a consumer waiting for the start event
        // would otherwise drop the keyframe on the floor. Frames
        // for a session that is gone are dropped here.
        while let Some(ev) = pending_desktop.front() {
            if let SessionEvent::DesktopFrame { session_id, .. } = ev {
                match desktop_sessions.get(session_id) {
                    Some(state) if state.acked => {}
                    Some(_) => break,
                    None => {
                        pending_desktop.pop_front();
                        continue;
                    }
                }
            }
            let ev = pending_desktop.pop_front().unwrap();
            match event_tx.try_send(ev) {
                Ok(()) => {}
                Err(mpsc::error::TrySendError::Full(ev)) => {
                    pending_desktop.push_front(ev);
                    break;
                }
                Err(mpsc::error::TrySendError::Closed(_)) => break 'main,
            }
        }
        tokio::select! {
            _ = tick.tick() => {
                sweep_deadlines(
                    &event_tx,
                    &sink,
                    &direct_links,
                    &mut shell_sessions,
                    &mut list_pending,
                    &mut pending_downloads,
                    &mut downloads,
                    &mut desktop_sessions,
                    &mut clipboard_sessions,
                    &mut monitor_requests,
                ).await;
                let expired: Vec<u32> = p2p_pending
                    .iter()
                    .filter(|(_, a)| a.deadline <= Instant::now())
                    .map(|(id, _)| *id)
                    .collect();
                for request_id in expired {
                    if let Some(attempt) = p2p_pending.remove(&request_id) {
                        send_event(
                            &event_tx,
                            SessionEvent::P2pState {
                                client_id: attempt.client_id,
                                direct: false,
                                peer: String::new(),
                                message: "no answer from the client (p2p may not be \
                                    supported by that client or server version); \
                                    staying on relay"
                                    .to_string(),
                            },
                        )
                        .await;
                    }
                }
            }
            _ = desktop_notify.notified() => {
                let frames: Vec<(Frame, Route)> =
                    desktop_slot.lock().unwrap().drain(..).collect();
                for (frame, source) in frames {
                    if let Frame::DesktopFrame { session_id, seq, width, height, format, data } = frame {
                        // Source-route check: a frame that arrived
                        // over a direct link to another client (or
                        // over relay for a direct session, e.g.
                        // queued before a link-dead restart) must
                        // not be shown as this session's screen.
                        if desktop_sessions.get(&session_id).map(|st| st.route)
                            == Some(source)
                        {
                            queue_desktop_event(
                                &mut pending_desktop,
                                SessionEvent::DesktopFrame {
                                    session_id, seq, width, height, format, data,
                                },
                            );
                        }
                    }
                }
            }
            cmd = cmd_rx.recv() => {
                let Some(cmd) = cmd else { break 'main };
                match cmd {
                    SessionCmd::ListClients => {
                        if !send_frame(&sink, Frame::ListClients).await {
                            send_event(&event_tx, SessionEvent::Error(
                                "control writer gone".to_string())).await;
                        }
                    }
                    SessionCmd::ShellRun { client_id, shell, command, timeout_secs } => {
                        maybe_start_p2p(
                            &mut ids, p2p_enabled, &direct_links, &mut p2p_pending,
                            client_id, &server, &sink, &incoming_tx,
                            &desktop_slot, &desktop_notify, &p2p_outcome_tx,
                        );
                        let (route, route_sink) = start_route(&direct_links, &sink, client_id);
                        let session_id = alloc_id(&mut ids, |id| shell_sessions.contains_key(&id));
                        let effective = if timeout_secs == 0 { 60 } else { timeout_secs.min(3600) };
                        shell_sessions.insert(
                            session_id,
                            ShellState {
                                deadline: Instant::now()
                                    + Duration::from_secs(effective as u64 + 30),
                                route,
                            },
                        );
                        if send_frame(&route_sink, Frame::ShellRun {
                            session_id, client_id, shell, command, timeout_secs,
                        }).await {
                            send_event(&event_tx, SessionEvent::ShellStarted { session_id }).await;
                        } else {
                            shell_sessions.remove(&session_id);
                            send_event(&event_tx, SessionEvent::Error(
                                "control writer gone".to_string())).await;
                        }
                    }
                    SessionCmd::ListDir { client_id, path } => {
                        maybe_start_p2p(
                            &mut ids, p2p_enabled, &direct_links, &mut p2p_pending,
                            client_id, &server, &sink, &incoming_tx,
                            &desktop_slot, &desktop_notify, &p2p_outcome_tx,
                        );
                        let (route, route_sink) = start_route(&direct_links, &sink, client_id);
                        let request_id = alloc_id(&mut ids, |id| list_pending.contains_key(&id));
                        list_pending.insert(
                            request_id,
                            (Instant::now() + Duration::from_secs(30), route),
                        );
                        if !send_frame(&route_sink, Frame::FileList { request_id, client_id, path }).await {
                            list_pending.remove(&request_id);
                            send_event(&event_tx, SessionEvent::FileList {
                                request_id,
                                ok: false,
                                message: "control writer gone".to_string(),
                                entries: Vec::new(),
                            }).await;
                        }
                    }
                    SessionCmd::Download { client_id, remote, local } => {
                        maybe_start_p2p(
                            &mut ids, p2p_enabled, &direct_links, &mut p2p_pending,
                            client_id, &server, &sink, &incoming_tx,
                            &desktop_slot, &desktop_notify, &p2p_outcome_tx,
                        );
                        let (route, route_sink) = start_route(&direct_links, &sink, client_id);
                        let request_id = alloc_id(&mut ids, |id| {
                            pending_downloads.contains_key(&id) || downloads.contains_key(&id)
                        });
                        pending_downloads.insert(request_id, PendingDownload {
                            local: local.clone(),
                            deadline: Instant::now() + TRANSFER_DEADLINE,
                            route,
                        });
                        if !send_frame(&route_sink, Frame::FileGet {
                            request_id, client_id, path: remote,
                        }).await {
                            pending_downloads.remove(&request_id);
                            send_event(&event_tx, SessionEvent::DownloadDone {
                                request_id,
                                ok: false,
                                message: "control writer gone".to_string(),
                                path: local,
                            }).await;
                        }
                    }
                    SessionCmd::Upload { client_id, local, remote } => {
                        maybe_start_p2p(
                            &mut ids, p2p_enabled, &direct_links, &mut p2p_pending,
                            client_id, &server, &sink, &incoming_tx,
                            &desktop_slot, &desktop_notify, &p2p_outcome_tx,
                        );
                        let (route, route_sink) = start_route(&direct_links, &sink, client_id);
                        let request_id = alloc_id(&mut ids, |id| uploads.contains_key(&id));
                        let (ack_tx, ack_rx) = oneshot::channel();
                        let (result_tx, result_rx) = oneshot::channel();
                        let cancel = Arc::new(CancelFlag::default());
                        let task = tokio::spawn(upload_task(
                            request_id, client_id, local, remote,
                            route_sink, event_tx.clone(), ack_rx, result_rx,
                            cancel.clone(),
                        ));
                        uploads.insert(request_id, UploadWait {
                            ack_tx: Some(ack_tx),
                            result_tx: Some(result_tx),
                            cancel,
                            abort: Some(task.abort_handle()),
                            route,
                        });
                    }
                    SessionCmd::DesktopStart { client_id, fps, quality, format } => {
                        maybe_start_p2p(
                            &mut ids, p2p_enabled, &direct_links, &mut p2p_pending,
                            client_id, &server, &sink, &incoming_tx,
                            &desktop_slot, &desktop_notify, &p2p_outcome_tx,
                        );
                        let (route, route_sink) = start_route(&direct_links, &sink, client_id);
                        // Unique random session id per start (audit M4).
                        let mut session_id = random_u32();
                        while session_id == 0 || desktop_sessions.contains_key(&session_id) {
                            session_id = random_u32();
                        }
                        desktop_sessions.insert(session_id, DesktopState {
                            acked: false,
                            ack_deadline: Instant::now() + Duration::from_secs(30),
                            select_deadline: None,
                            client_id,
                            route,
                            fps,
                            quality,
                            format,
                        });
                        if !send_frame(&route_sink, Frame::DesktopStart {
                            session_id, client_id, fps, quality, format: format as u8,
                        }).await {
                            desktop_sessions.remove(&session_id);
                            send_event(&event_tx, SessionEvent::DesktopFailed {
                                session_id,
                                message: "control writer gone".to_string(),
                            }).await;
                        }
                    }
                    SessionCmd::DesktopInput { session_id, kind, x, y, key, pressed } => {
                        let frame = Frame::DesktopInput { session_id, kind, x, y, key, pressed };
                        let wait = if kind == 0 {
                            Duration::from_millis(500)
                        } else {
                            Duration::from_secs(5)
                        };
                        let route = desktop_sessions.get(&session_id).map(|s| s.route);
                        if let Some(route) = route {
                            let target = route_sink(&direct_links, &sink, route);
                            let _ = timeout(wait, target.send_control(frame)).await;
                        }
                    }
                    SessionCmd::DesktopStop { session_id } => {
                        let route = desktop_sessions
                            .get(&session_id)
                            .map(|s| s.route)
                            .unwrap_or(None);
                        let target = route_sink(&direct_links, &sink, route);
                        send_frame(&target, Frame::DesktopStop { session_id }).await;
                        desktop_sessions.remove(&session_id);
                        pending_desktop.retain(|e| {
                            !matches!(e, SessionEvent::DesktopFrame { session_id: id, .. }
                                if *id == session_id)
                        });
                        send_event(&event_tx, SessionEvent::DesktopStopped { session_id }).await;
                    }
                    SessionCmd::DesktopKeyframeRequest { session_id, last_good_seq } => {
                        if let Some(state) = desktop_sessions.get(&session_id) {
                            let frame = Frame::DesktopKeyframeRequest {
                                session_id,
                                last_good_seq,
                            };
                            let target = route_sink(&direct_links, &sink, state.route);
                            let _ = timeout(
                                Duration::from_millis(500),
                                target.send_control(frame),
                            )
                            .await;
                        }
                    }
                    SessionCmd::DesktopMonitors { client_id } => {
                        maybe_start_p2p(
                            &mut ids, p2p_enabled, &direct_links, &mut p2p_pending,
                            client_id, &server, &sink, &incoming_tx,
                            &desktop_slot, &desktop_notify, &p2p_outcome_tx,
                        );
                        let (route, route_sink) = start_route(&direct_links, &sink, client_id);
                        let request_id = alloc_id(&mut ids, |id| {
                            monitor_requests.contains_key(&id)
                        });
                        monitor_requests.insert(
                            request_id,
                            (client_id, Instant::now() + Duration::from_secs(5), route),
                        );
                        if !send_frame(&route_sink, Frame::DesktopMonitorsRequest {
                            request_id, client_id,
                        }).await {
                            monitor_requests.remove(&request_id);
                            send_event(&event_tx, SessionEvent::DesktopMonitors {
                                client_id,
                                ok: false,
                                message: "control writer gone".to_string(),
                                monitors: Vec::new(),
                            }).await;
                        }
                    }
                    SessionCmd::DesktopSelectMonitor { session_id, monitor } => {
                        let route = match desktop_sessions.get_mut(&session_id) {
                            Some(state) => {
                                state.select_deadline =
                                    Some(Instant::now() + Duration::from_secs(5));
                                Some(state.route)
                            }
                            None => None,
                        };
                        if let Some(route) = route {
                            let frame = Frame::DesktopSelectMonitor {
                                session_id,
                                monitor: monitor.to_wire(),
                            };
                            let target = route_sink(&direct_links, &sink, route);
                            let _ = timeout(
                                Duration::from_secs(2),
                                target.send_control(frame),
                            )
                            .await;
                        }
                    }
                    SessionCmd::ClipboardStart {
                        session_id,
                        client_id,
                    } => {
                        maybe_start_p2p(
                            &mut ids, p2p_enabled, &direct_links, &mut p2p_pending,
                            client_id, &server, &sink, &incoming_tx,
                            &desktop_slot, &desktop_notify, &p2p_outcome_tx,
                        );
                        let (route, route_sink) = start_route(&direct_links, &sink, client_id);
                        if let std::collections::hash_map::Entry::Vacant(slot) =
                            clipboard_sessions.entry(session_id)
                        {
                            slot.insert(ClipboardState {
                                ack_deadline: Some(
                                    Instant::now() + Duration::from_secs(10),
                                ),
                                client_id,
                                route,
                            });
                            // Over relay the server routes by
                            // client_id (ClipboardSyncStart); on a
                            // direct link the client is already the
                            // peer, so the enable state frame is
                            // the start signal.
                            let start_frame = if route.is_some() {
                                Frame::ClipboardSyncState {
                                    session_id,
                                    enabled: true,
                                    message: String::new(),
                                }
                            } else {
                                Frame::ClipboardSyncStart {
                                    session_id,
                                    client_id,
                                }
                            };
                            if !send_frame(&route_sink, start_frame).await {
                                clipboard_sessions.remove(&session_id);
                                send_event(
                                    &event_tx,
                                    SessionEvent::ClipboardSyncState {
                                        session_id,
                                        enabled: false,
                                        message: "control writer gone".to_string(),
                                    },
                                )
                                .await;
                            }
                        } else {
                            send_event(
                                &event_tx,
                                SessionEvent::ClipboardSyncState {
                                    session_id,
                                    enabled: false,
                                    message: "clipboard session id already in use".to_string(),
                                },
                            )
                            .await;
                        }
                    }
                    SessionCmd::ClipboardStop { session_id } => {
                        if let Some(state) = clipboard_sessions.remove(&session_id) {
                            let target = route_sink(&direct_links, &sink, state.route);
                            send_frame(
                                &target,
                                Frame::ClipboardSyncState {
                                    session_id,
                                    enabled: false,
                                    message: String::new(),
                                },
                            )
                            .await;
                        }
                    }
                    SessionCmd::ClipboardText { session_id, data } => {
                        if let Some(state) = clipboard_sessions.get(&session_id) {
                            let target = route_sink(&direct_links, &sink, state.route);
                            let _ = timeout(
                                Duration::from_secs(5),
                                target.send_control(Frame::ClipboardSet { session_id, data }),
                            )
                            .await;
                        }
                    }
                    SessionCmd::CancelShell { session_id } => {
                        if shell_sessions.remove(&session_id).is_some() {
                            send_event(&event_tx, SessionEvent::ShellExit {
                                session_id,
                                code: -1,
                                message: "cancelled".to_string(),
                            }).await;
                        }
                    }
                    SessionCmd::CancelDownload { request_id } => {
                        if let Some(pending) = pending_downloads.remove(&request_id) {
                            send_event(&event_tx, SessionEvent::DownloadDone {
                                request_id,
                                ok: false,
                                message: "download cancelled".to_string(),
                                path: pending.local,
                            }).await;
                        } else if let Some(dl) = downloads.remove(&request_id) {
                            let path = dl.final_path.clone();
                            drop(dl.file);
                            let _ = tokio::fs::remove_file(&dl.temp_path).await;
                            send_event(&event_tx, SessionEvent::DownloadDone {
                                request_id,
                                ok: false,
                                message: "download cancelled".to_string(),
                                path,
                            }).await;
                        }
                    }
                    SessionCmd::CancelUpload { request_id } => {
                        if let Some(wait) = uploads.remove(&request_id) {
                            wait.cancel.cancel();
                            // The upload task emits UploadDone; late
                            // ack/result frames find no entry and are
                            // ignored.
                        }
                    }
                    SessionCmd::SetP2p { enabled } => {
                        p2p_enabled = enabled;
                        if !enabled {
                            // Attempts die with their answer
                            // channel; live links close and the
                            // LinkDead path falls everything back
                            // to relay with visible events.
                            p2p_pending.clear();
                            for link in direct_links.values() {
                                link.close.close();
                            }
                        }
                    }
                    SessionCmd::RequestP2p { client_id } => {
                        maybe_start_p2p(
                            &mut ids, p2p_enabled, &direct_links, &mut p2p_pending,
                            client_id, &server, &sink, &incoming_tx,
                            &desktop_slot, &desktop_notify, &p2p_outcome_tx,
                        );
                    }
                    SessionCmd::Shutdown => break 'main,
                }
            }
            outcome = p2p_outcome_rx.recv() => {
                let Some(outcome) = outcome else { break 'main };
                match outcome {
                    P2pOutcome::Established { client_id, sink: direct_sink, peer, close } => {
                        if !p2p_enabled || direct_links.contains_key(&client_id) {
                            close.close();
                            direct_sink.close();
                        } else {
                            direct_links.insert(client_id, DirectLink {
                                sink: direct_sink,
                                peer: peer.clone(),
                                close,
                            });
                            send_event(&event_tx, SessionEvent::P2pState {
                                client_id,
                                direct: true,
                                peer,
                                message: "direct link established".to_string(),
                            }).await;
                        }
                    }
                    P2pOutcome::Failed { client_id, message } => {
                        p2p_pending.retain(|_, a| a.client_id != client_id);
                        send_event(&event_tx, SessionEvent::P2pState {
                            client_id,
                            direct: false,
                            peer: String::new(),
                            message,
                        }).await;
                    }
                    P2pOutcome::LinkDead { client_id, sink_id } => {
                        let current = direct_links.get(&client_id)
                            .map(|l| l.sink.id() == sink_id)
                            .unwrap_or(false);
                        if current {
                            let peer = direct_links
                                .remove(&client_id)
                                .map(|l| l.peer)
                                .unwrap_or_default();
                            handle_link_dead(
                                &event_tx,
                                &sink,
                                client_id,
                                &peer,
                                &mut shell_sessions,
                                &mut list_pending,
                                &mut pending_downloads,
                                &mut downloads,
                                &mut uploads,
                                &mut desktop_sessions,
                                &mut clipboard_sessions,
                                &mut monitor_requests,
                            ).await;
                        }
                    }
                }
            }
            incoming = incoming_rx.recv() => {
                let Some(incoming) = incoming else { break 'main };
                match incoming {
                    Incoming::Eof => {
                        send_event(&event_tx, SessionEvent::Disconnected(
                            "server closed the connection".to_string())).await;
                        disconnected_sent = true;
                        break 'main;
                    }
                    Incoming::Error(reason) => {
                        send_event(&event_tx, SessionEvent::Disconnected(reason)).await;
                        disconnected_sent = true;
                        break 'main;
                    }
                    Incoming::Frame(frame, source) => {
                        if let Frame::P2pAnswer { request_id, .. } = &frame {
                            // Signalling answers only ever come
                            // from the server over relay; one
                            // arriving over a direct link is a
                            // forgery attempt and must not consume
                            // the pending attempt.
                            if source.is_some() {
                                tracing::warn!(
                                    "dropping P2pAnswer from direct link {:?}: signalling is relay-only",
                                    source
                                );
                            } else if let Some(attempt) = p2p_pending.remove(request_id) {
                                let _ = attempt.answer_tx.send(frame);
                            }
                        } else {
                            handle_incoming(
                                frame,
                                source,
                                &event_tx,
                                &sink,
                                &direct_links,
                                &mut shell_sessions,
                                &mut list_pending,
                                &mut pending_downloads,
                                &mut downloads,
                                &mut uploads,
                                &mut desktop_sessions,
                                &mut clipboard_sessions,
                                &mut pending_desktop,
                                &mut monitor_requests,
                            ).await;
                        }
                    }
                }
            }
        }
    }

    // Teardown: close the sink and any direct links, abort
    // uploads, delete download temps (originals untouched), one
    // final Disconnected.
    sink.close();
    for (_, link) in direct_links.drain() {
        link.close.close();
        link.sink.close();
    }
    p2p_pending.clear();
    for (_, wait) in uploads.drain() {
        if let Some(abort) = wait.abort {
            abort.abort();
        }
    }
    for (_, dl) in downloads.drain() {
        drop(dl.file);
        let _ = tokio::fs::remove_file(&dl.temp_path).await;
    }
    if !disconnected_sent {
        let _ = timeout(
            Duration::from_secs(1),
            event_tx.send(SessionEvent::Disconnected("session closed".to_string())),
        )
        .await;
    }
}

fn alloc_id<F>(ids: &mut IdGen, taken: F) -> u32
where
    F: Fn(u32) -> bool,
{
    loop {
        let id = ids.next_id();
        if !taken(id) {
            return id;
        }
    }
}

/// Expire pending requests whose total deadline passed, each with a
/// failure event (audit H10/M2).
#[allow(clippy::too_many_arguments)]
async fn sweep_deadlines(
    event_tx: &mpsc::Sender<SessionEvent>,
    sink: &FrameSink,
    direct_links: &HashMap<u32, DirectLink>,
    shell_sessions: &mut HashMap<u32, ShellState>,
    list_pending: &mut HashMap<u32, (Instant, Route)>,
    pending_downloads: &mut HashMap<u32, PendingDownload>,
    downloads: &mut HashMap<u32, DownloadState>,
    desktop_sessions: &mut HashMap<u32, DesktopState>,
    clipboard_sessions: &mut HashMap<u32, ClipboardState>,
    monitor_requests: &mut HashMap<u32, (u32, Instant, Route)>,
) {
    let now = Instant::now();
    let expired: Vec<u32> = shell_sessions
        .iter()
        .filter(|(_, st)| st.deadline <= now)
        .map(|(id, _)| *id)
        .collect();
    for session_id in expired {
        shell_sessions.remove(&session_id);
        send_event(
            event_tx,
            SessionEvent::ShellExit {
                session_id,
                code: -1,
                message: "timed out waiting for shell result".to_string(),
            },
        )
        .await;
    }
    let expired: Vec<u32> = list_pending
        .iter()
        .filter(|(_, (d, _))| *d <= now)
        .map(|(id, _)| *id)
        .collect();
    for request_id in expired {
        list_pending.remove(&request_id);
        send_event(
            event_tx,
            SessionEvent::FileList {
                request_id,
                ok: false,
                message: "timed out waiting for directory listing".to_string(),
                entries: Vec::new(),
            },
        )
        .await;
    }
    let expired: Vec<u32> = pending_downloads
        .iter()
        .filter(|(_, p)| p.deadline <= now)
        .map(|(id, _)| *id)
        .collect();
    for request_id in expired {
        if let Some(pending) = pending_downloads.remove(&request_id) {
            send_event(
                event_tx,
                SessionEvent::DownloadDone {
                    request_id,
                    ok: false,
                    message: "download timed out".to_string(),
                    path: pending.local,
                },
            )
            .await;
        }
    }
    let expired: Vec<u32> = downloads
        .iter()
        .filter(|(_, d)| d.deadline <= now)
        .map(|(id, _)| *id)
        .collect();
    for request_id in expired {
        if let Some(dl) = downloads.remove(&request_id) {
            let path = dl.final_path.clone();
            drop(dl.file);
            let _ = tokio::fs::remove_file(&dl.temp_path).await;
            send_event(
                event_tx,
                SessionEvent::DownloadDone {
                    request_id,
                    ok: false,
                    message: "download timed out".to_string(),
                    path,
                },
            )
            .await;
        }
    }
    let expired: Vec<u32> = desktop_sessions
        .iter()
        .filter(|(_, s)| !s.acked && s.ack_deadline <= now)
        .map(|(id, _)| *id)
        .collect();
    for session_id in expired {
        let route = desktop_sessions
            .remove(&session_id)
            .map(|st| st.route)
            .unwrap_or(None);
        let target = route_sink(direct_links, sink, route);
        send_frame(&target, Frame::DesktopStop { session_id }).await;
        send_event(
            event_tx,
            SessionEvent::DesktopFailed {
                session_id,
                message: "timed out waiting for desktop start acknowledgement".to_string(),
            },
        )
        .await;
    }
    // Display-list requests an older peer never answered.
    let expired: Vec<u32> = monitor_requests
        .iter()
        .filter(|(_, (_, deadline, _))| *deadline <= now)
        .map(|(id, _)| *id)
        .collect();
    for request_id in expired {
        if let Some((client_id, _, _)) = monitor_requests.remove(&request_id) {
            send_event(
                event_tx,
                SessionEvent::DesktopMonitors {
                    client_id,
                    ok: false,
                    message: "no answer from the client (multi-monitor may not be \
                        supported by that client or server version; showing the \
                        default view)"
                        .to_string(),
                    monitors: Vec::new(),
                },
            )
            .await;
        }
    }
    // Display selections an older peer never acknowledged.
    let expired: Vec<u32> = desktop_sessions
        .iter()
        .filter(|(_, s)| s.select_deadline.map(|d| d <= now).unwrap_or(false))
        .map(|(id, _)| *id)
        .collect();
    for session_id in expired {
        if let Some(state) = desktop_sessions.get_mut(&session_id) {
            state.select_deadline = None;
        }
        send_event(
            event_tx,
            SessionEvent::DesktopMonitorSelected {
                session_id,
                ok: false,
                message: "no answer from the client (multi-monitor may not be \
                    supported by that client or server version; keeping the \
                    current view)"
                    .to_string(),
                monitor: MonitorSelection::All,
                width: 0,
                height: 0,
            },
        )
        .await;
    }
    let expired: Vec<u32> = clipboard_sessions
        .iter()
        .filter(|(_, st)| st.ack_deadline.map(|d| d <= now).unwrap_or(false))
        .map(|(id, _)| *id)
        .collect();
    for session_id in expired {
        let route = clipboard_sessions
            .remove(&session_id)
            .map(|st| st.route)
            .unwrap_or(None);
        let target = route_sink(direct_links, sink, route);
        send_frame(
            &target,
            Frame::ClipboardSyncState {
                session_id,
                enabled: false,
                message: String::new(),
            },
        )
        .await;
        send_event(
            event_tx,
            SessionEvent::ClipboardSyncState {
                session_id,
                enabled: false,
                message: "no answer from the client (clipboard sync may not be \
                    supported by that client or server version)"
                    .to_string(),
            },
        )
        .await;
    }
}

/// A direct link ended: everything that was riding it falls
/// back to relay. Desktop and clipboard sessions restart over
/// relay transparently (same session id and parameters; the
/// user sees a brief freeze and the P2pState event). Shell runs
/// and file transfers cannot resume mid-flight, so they fail
/// explicitly and can simply be re-run over relay.
#[allow(clippy::too_many_arguments)]
async fn handle_link_dead(
    event_tx: &mpsc::Sender<SessionEvent>,
    sink: &FrameSink,
    client_id: u32,
    peer: &str,
    shell_sessions: &mut HashMap<u32, ShellState>,
    list_pending: &mut HashMap<u32, (Instant, Route)>,
    pending_downloads: &mut HashMap<u32, PendingDownload>,
    downloads: &mut HashMap<u32, DownloadState>,
    uploads: &mut HashMap<u32, UploadWait>,
    desktop_sessions: &mut HashMap<u32, DesktopState>,
    clipboard_sessions: &mut HashMap<u32, ClipboardState>,
    monitor_requests: &mut HashMap<u32, (u32, Instant, Route)>,
) {
    send_event(
        event_tx,
        SessionEvent::P2pState {
            client_id,
            direct: false,
            peer: String::new(),
            message: format!("direct link to {} lost; back on relay", peer),
        },
    )
    .await;
    let route = Some(client_id);
    let dead_shells: Vec<u32> = shell_sessions
        .iter()
        .filter(|(_, st)| st.route == route)
        .map(|(id, _)| *id)
        .collect();
    for session_id in dead_shells {
        shell_sessions.remove(&session_id);
        send_event(
            event_tx,
            SessionEvent::ShellExit {
                session_id,
                code: -1,
                message: "direct link lost; run it again (relay is available)".to_string(),
            },
        )
        .await;
    }
    let dead_lists: Vec<u32> = list_pending
        .iter()
        .filter(|(_, (_, r))| *r == route)
        .map(|(id, _)| *id)
        .collect();
    for request_id in dead_lists {
        list_pending.remove(&request_id);
        send_event(
            event_tx,
            SessionEvent::FileList {
                request_id,
                ok: false,
                message: "direct link lost; try again (relay is available)".to_string(),
                entries: Vec::new(),
            },
        )
        .await;
    }
    let dead_pending: Vec<u32> = pending_downloads
        .iter()
        .filter(|(_, p)| p.route == route)
        .map(|(id, _)| *id)
        .collect();
    for request_id in dead_pending {
        if let Some(pending) = pending_downloads.remove(&request_id) {
            send_event(
                event_tx,
                SessionEvent::DownloadDone {
                    request_id,
                    ok: false,
                    message: "direct link lost; download again (relay is available)".to_string(),
                    path: pending.local,
                },
            )
            .await;
        }
    }
    let dead_downloads: Vec<u32> = downloads
        .iter()
        .filter(|(_, d)| d.route == route)
        .map(|(id, _)| *id)
        .collect();
    for request_id in dead_downloads {
        if let Some(dl) = downloads.remove(&request_id) {
            let path = dl.final_path.clone();
            drop(dl.file);
            let _ = tokio::fs::remove_file(&dl.temp_path).await;
            send_event(
                event_tx,
                SessionEvent::DownloadDone {
                    request_id,
                    ok: false,
                    message: "direct link lost; download again (relay is available)".to_string(),
                    path,
                },
            )
            .await;
        }
    }
    for wait in uploads.values() {
        if wait.route == route {
            wait.cancel.cancel();
        }
    }
    let dead_monitors: Vec<u32> = monitor_requests
        .iter()
        .filter(|(_, (_, _, r))| *r == route)
        .map(|(id, _)| *id)
        .collect();
    for request_id in dead_monitors {
        if let Some((cid, _, _)) = monitor_requests.remove(&request_id) {
            send_event(
                event_tx,
                SessionEvent::DesktopMonitors {
                    client_id: cid,
                    ok: false,
                    message: "direct link lost; try again (relay is available)".to_string(),
                    monitors: Vec::new(),
                },
            )
            .await;
        }
    }
    // Desktop sessions restart over relay with the same id and
    // parameters. The client's direct-side session used a
    // translated local id, so the relay start cannot collide
    // with the direct session still stopping there.
    let desktop_ids: Vec<u32> = desktop_sessions
        .iter()
        .filter(|(_, st)| st.route == route)
        .map(|(id, _)| *id)
        .collect();
    for session_id in desktop_ids {
        let (cid, fps, quality, format) = match desktop_sessions.get(&session_id) {
            Some(st) => (st.client_id, st.fps, st.quality, st.format),
            None => continue,
        };
        let sent = send_frame(
            sink,
            Frame::DesktopStart {
                session_id,
                client_id: cid,
                fps,
                quality,
                format: format as u8,
            },
        )
        .await;
        if sent {
            if let Some(st) = desktop_sessions.get_mut(&session_id) {
                st.route = None;
                st.acked = false;
                st.ack_deadline = Instant::now() + Duration::from_secs(30);
                st.select_deadline = None;
            }
        } else {
            desktop_sessions.remove(&session_id);
            send_event(
                event_tx,
                SessionEvent::DesktopFailed {
                    session_id,
                    message: "direct link lost and relay is unavailable".to_string(),
                },
            )
            .await;
        }
    }
    // Clipboard sessions likewise restart over relay.
    let clipboard_ids: Vec<u32> = clipboard_sessions
        .iter()
        .filter(|(_, st)| st.route == route)
        .map(|(id, _)| *id)
        .collect();
    for session_id in clipboard_ids {
        let cid = match clipboard_sessions.get(&session_id) {
            Some(st) => st.client_id,
            None => continue,
        };
        let sent = send_frame(
            sink,
            Frame::ClipboardSyncStart {
                session_id,
                client_id: cid,
            },
        )
        .await;
        if sent {
            if let Some(st) = clipboard_sessions.get_mut(&session_id) {
                st.route = None;
                st.ack_deadline = Some(Instant::now() + Duration::from_secs(10));
            }
        } else {
            clipboard_sessions.remove(&session_id);
            send_event(
                event_tx,
                SessionEvent::ClipboardSyncState {
                    session_id,
                    enabled: false,
                    message: "direct link lost and relay is unavailable".to_string(),
                },
            )
            .await;
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_incoming(
    frame: Frame,
    source: Route,
    event_tx: &mpsc::Sender<SessionEvent>,
    sink: &FrameSink,
    direct_links: &HashMap<u32, DirectLink>,
    shell_sessions: &mut HashMap<u32, ShellState>,
    list_pending: &mut HashMap<u32, (Instant, Route)>,
    pending_downloads: &mut HashMap<u32, PendingDownload>,
    downloads: &mut HashMap<u32, DownloadState>,
    uploads: &mut HashMap<u32, UploadWait>,
    desktop_sessions: &mut HashMap<u32, DesktopState>,
    clipboard_sessions: &mut HashMap<u32, ClipboardState>,
    pending_desktop: &mut VecDeque<SessionEvent>,
    monitor_requests: &mut HashMap<u32, (u32, Instant, Route)>,
) {
    match frame {
        Frame::Ping => {
            // Answer on the path the ping arrived on.
            let target = route_sink(direct_links, sink, source);
            send_frame(&target, Frame::Pong).await;
        }
        Frame::ClientsList { clients } => {
            // The client list only ever comes from the server over
            // relay; a direct-link peer must not be able to spoof
            // which clients exist.
            if source.is_some() {
                tracing::warn!(
                    "dropping ClientsList from direct link {:?}: relay-only frame",
                    source
                );
                return;
            }
            let clients = clients
                .into_iter()
                .map(|c| ClientInfo {
                    id: c.id,
                    name: sanitize_for_log(&c.name),
                    peer: sanitize_for_log(&c.peer),
                })
                .collect();
            send_event(event_tx, SessionEvent::Clients(clients)).await;
        }
        Frame::ShellOutput {
            session_id,
            stream,
            data,
        } => {
            if shell_sessions
                .get(&session_id)
                .map(|st| route_matches(st.route, source))
                .unwrap_or(false)
            {
                send_event(
                    event_tx,
                    SessionEvent::ShellOutput {
                        session_id,
                        stderr: stream == 2,
                        text: String::from_utf8_lossy(&data).into_owned(),
                    },
                )
                .await;
            }
        }
        Frame::ShellExit {
            session_id,
            code,
            message,
        } => {
            if shell_sessions
                .get(&session_id)
                .map(|st| route_matches(st.route, source))
                .unwrap_or(false)
                && shell_sessions.remove(&session_id).is_some()
            {
                send_event(
                    event_tx,
                    SessionEvent::ShellExit {
                        session_id,
                        code,
                        message: sanitize_for_log(&message),
                    },
                )
                .await;
            }
        }
        Frame::FileListResult {
            request_id,
            ok,
            message,
            entries,
        } => {
            if list_pending
                .get(&request_id)
                .map(|(_, route)| route_matches(*route, source))
                .unwrap_or(false)
                && list_pending.remove(&request_id).is_some()
            {
                let entries = entries
                    .into_iter()
                    .map(|e| FileEntry {
                        name: sanitize_for_log(&e.name),
                        is_dir: e.is_dir,
                        size: e.size,
                        modified: e.modified,
                    })
                    .collect();
                send_event(
                    event_tx,
                    SessionEvent::FileList {
                        request_id,
                        ok,
                        message: sanitize_for_log(&message),
                        entries,
                    },
                )
                .await;
            }
        }
        Frame::FileGetMeta {
            request_id,
            ok,
            message,
            size,
            sha256,
        } => {
            if !pending_downloads
                .get(&request_id)
                .map(|p| route_matches(p.route, source))
                .unwrap_or(false)
            {
                return;
            }
            let Some(pending) = pending_downloads.remove(&request_id) else {
                return;
            };
            if !ok {
                send_event(
                    event_tx,
                    SessionEvent::DownloadDone {
                        request_id,
                        ok: false,
                        message: sanitize_for_log(&message),
                        path: pending.local,
                    },
                )
                .await;
                return;
            }
            if size > MAX_FILE_SIZE {
                send_event(
                    event_tx,
                    SessionEvent::DownloadDone {
                        request_id,
                        ok: false,
                        message: format!(
                            "download refused: announced size {} exceeds max {}",
                            size, MAX_FILE_SIZE
                        ),
                        path: pending.local,
                    },
                )
                .await;
                return;
            }
            match create_temp_file(&pending.local).await {
                Ok((temp_path, file)) => {
                    send_event(
                        event_tx,
                        SessionEvent::DownloadStarted {
                            request_id,
                            total: size,
                            path: pending.local.clone(),
                        },
                    )
                    .await;
                    downloads.insert(
                        request_id,
                        DownloadState {
                            route: pending.route,
                            file,
                            temp_path,
                            final_path: pending.local,
                            hasher: Sha256::new(),
                            received: 0,
                            total: size,
                            expected_hash: sha256,
                            deadline: pending.deadline,
                        },
                    );
                }
                Err(e) => {
                    send_event(
                        event_tx,
                        SessionEvent::DownloadDone {
                            request_id,
                            ok: false,
                            message: format!("cannot create local temp file: {}", e),
                            path: pending.local,
                        },
                    )
                    .await;
                }
            }
        }
        Frame::FileData { request_id, data } => {
            let mut failure: Option<String> = None;
            if let Some(dl) = downloads
                .get_mut(&request_id)
                .filter(|dl| route_matches(dl.route, source))
            {
                dl.received += data.len() as u64;
                if let Err(e) = check_download_chunk(dl.received, dl.total) {
                    failure = Some(e);
                } else {
                    dl.hasher.update(&data);
                    if dl.file.write_all(&data).await.is_err() {
                        failure = Some("cannot write local file".to_string());
                    } else {
                        try_event(
                            event_tx,
                            SessionEvent::DownloadProgress {
                                request_id,
                                received: dl.received,
                                total: dl.total,
                            },
                        );
                    }
                }
            }
            if let Some(message) = failure {
                if let Some(dl) = downloads.remove(&request_id) {
                    let path = dl.final_path.clone();
                    drop(dl.file);
                    let _ = tokio::fs::remove_file(&dl.temp_path).await;
                    send_event(
                        event_tx,
                        SessionEvent::DownloadDone {
                            request_id,
                            ok: false,
                            message,
                            path,
                        },
                    )
                    .await;
                }
            }
        }
        Frame::FileDataEnd { request_id }
            if downloads
                .get(&request_id)
                .map(|dl| route_matches(dl.route, source))
                .unwrap_or(false) =>
        {
            if let Some(mut dl) = downloads.remove(&request_id) {
                let path = dl.final_path.clone();
                let flushed = dl.file.flush().await.is_ok() && dl.file.sync_all().await.is_ok();
                drop(dl.file);
                let verified = flushed
                    && dl.received == dl.total
                    && dl.hasher.finalize().as_slice() == dl.expected_hash;
                let (ok, message) = if verified {
                    match rename_replace(&dl.temp_path, &dl.final_path).await {
                        Ok(()) => (
                            true,
                            format!("downloaded {} bytes (sha256 OK)", dl.received),
                        ),
                        Err(e) => (false, format!("cannot move download into place: {}", e)),
                    }
                } else {
                    (
                        false,
                        format!(
                            "download failed verification: received {} of {} bytes",
                            dl.received, dl.total
                        ),
                    )
                };
                if !ok {
                    let _ = tokio::fs::remove_file(&dl.temp_path).await;
                }
                send_event(
                    event_tx,
                    SessionEvent::DownloadDone {
                        request_id,
                        ok,
                        message,
                        path,
                    },
                )
                .await;
            }
        }
        Frame::FilePutAck {
            request_id,
            ok,
            message,
        } => {
            if let Some(w) = uploads
                .get_mut(&request_id)
                .filter(|w| route_matches(w.route, source))
            {
                if let Some(tx) = w.ack_tx.take() {
                    let _ = tx.send(if ok {
                        Ok(())
                    } else {
                        Err(format!("upload refused: {}", sanitize_for_log(&message)))
                    });
                }
            }
        }
        Frame::FileResult {
            request_id,
            ok,
            message,
        } if uploads
            .get(&request_id)
            .map(|w| route_matches(w.route, source))
            .unwrap_or(false) =>
        {
            if let Some(mut w) = uploads.remove(&request_id) {
                if let Some(tx) = w.result_tx.take() {
                    let _ = tx.send(if ok {
                        Ok(())
                    } else {
                        Err(format!("upload failed: {}", sanitize_for_log(&message)))
                    });
                }
            }
        }
        Frame::DesktopStartAck {
            session_id,
            ok,
            message,
            width,
            height,
        } => {
            if let Some(state) = desktop_sessions
                .get_mut(&session_id)
                .filter(|st| route_matches(st.route, source))
            {
                if ok {
                    state.acked = true;
                    send_event(
                        event_tx,
                        SessionEvent::DesktopStarted {
                            session_id,
                            width,
                            height,
                        },
                    )
                    .await;
                } else {
                    desktop_sessions.remove(&session_id);
                    send_event(
                        event_tx,
                        SessionEvent::DesktopFailed {
                            session_id,
                            message: sanitize_for_log(&message),
                        },
                    )
                    .await;
                }
            }
        }
        Frame::DesktopMonitors {
            request_id,
            ok,
            message,
            monitors,
        } if monitor_requests
            .get(&request_id)
            .map(|(_, _, route)| route_matches(*route, source))
            .unwrap_or(false) =>
        {
            if let Some((client_id, _, _)) = monitor_requests.remove(&request_id) {
                send_event(
                    event_tx,
                    SessionEvent::DesktopMonitors {
                        client_id,
                        ok,
                        message: sanitize_for_log(&message),
                        monitors: monitors
                            .into_iter()
                            .map(|mut m| {
                                m.name = sanitize_for_log(&m.name);
                                m
                            })
                            .collect(),
                    },
                )
                .await;
            }
        }
        Frame::DesktopSelectMonitorAck {
            session_id,
            ok,
            message,
            monitor,
            width,
            height,
        } => {
            if let Some(state) = desktop_sessions
                .get_mut(&session_id)
                .filter(|st| route_matches(st.route, source))
            {
                state.select_deadline = None;
                send_event(
                    event_tx,
                    SessionEvent::DesktopMonitorSelected {
                        session_id,
                        ok,
                        message: sanitize_for_log(&message),
                        monitor: MonitorSelection::from_wire(monitor),
                        width,
                        height,
                    },
                )
                .await;
            }
        }
        Frame::DesktopCursor {
            session_id,
            x,
            y,
            visible,
        } => {
            if desktop_sessions
                .get(&session_id)
                .map(|st| route_matches(st.route, source))
                .unwrap_or(false)
            {
                send_event(
                    event_tx,
                    SessionEvent::DesktopCursor {
                        session_id,
                        x,
                        y,
                        visible,
                    },
                )
                .await;
            }
        }
        Frame::ClipboardSyncState {
            session_id,
            enabled,
            message,
        } => {
            if clipboard_sessions
                .get(&session_id)
                .map(|st| route_matches(st.route, source))
                .unwrap_or(false)
            {
                if enabled {
                    // Ack (or drop notice): session is live.
                    if let Some(state) = clipboard_sessions.get_mut(&session_id) {
                        state.ack_deadline = None;
                    }
                } else {
                    clipboard_sessions.remove(&session_id);
                }
                send_event(
                    event_tx,
                    SessionEvent::ClipboardSyncState {
                        session_id,
                        enabled,
                        message: sanitize_for_log(&message),
                    },
                )
                .await;
            }
        }
        Frame::ClipboardSet { session_id, data } => {
            if clipboard_sessions
                .get(&session_id)
                .map(|st| route_matches(st.route, source))
                .unwrap_or(false)
            {
                send_event(event_tx, SessionEvent::ClipboardText { session_id, data }).await;
            }
        }
        Frame::DesktopStop { session_id }
            if desktop_sessions
                .get(&session_id)
                .map(|st| route_matches(st.route, source))
                .unwrap_or(false)
                && desktop_sessions.remove(&session_id).is_some() =>
        {
            pending_desktop.retain(|e| {
                !matches!(e, SessionEvent::DesktopFrame { session_id: id, .. }
                        if *id == session_id)
            });
            send_event(event_tx, SessionEvent::DesktopStopped { session_id }).await;
        }
        _ => {}
    }
}

/// One upload, run as its own task so a big file never stalls the
/// dispatcher: open once, hash, announce, wait for the ack, stream
/// chunks awaiting sink capacity (backpressure), wait for the final
/// result. Cancellation is honoured at every wait.
#[allow(clippy::too_many_arguments)]
async fn upload_task(
    request_id: u32,
    client_id: u32,
    local: PathBuf,
    remote: String,
    sink: FrameSink,
    event_tx: mpsc::Sender<SessionEvent>,
    ack_rx: oneshot::Receiver<std::result::Result<(), String>>,
    result_rx: oneshot::Receiver<std::result::Result<(), String>>,
    cancel: Arc<CancelFlag>,
) {
    let deadline = Instant::now() + TRANSFER_DEADLINE;
    let mut announced = false;
    let outcome: std::result::Result<(), String> = async {
        let mut file = tokio::fs::File::open(&local)
            .await
            .map_err(|e| format!("cannot open {:?}: {}", local, e))?;
        let size = file
            .metadata()
            .await
            .map_err(|e| format!("cannot stat {:?}: {}", local, e))?
            .len();
        if size > MAX_FILE_SIZE {
            return Err(format!(
                "file too large: {} bytes (max {})",
                size, MAX_FILE_SIZE
            ));
        }
        let mut hasher = Sha256::new();
        let mut buf = vec![0u8; DATA_CHUNK_SIZE];
        let mut remaining = size;
        while remaining > 0 {
            if cancel.is_cancelled() {
                return Err("upload cancelled".to_string());
            }
            let want = remaining.min(buf.len() as u64) as usize;
            let n = file
                .read(&mut buf[..want])
                .await
                .map_err(|e| format!("cannot read {:?}: {}", local, e))?;
            if n == 0 {
                return Err("local file shrank during upload".to_string());
            }
            hasher.update(&buf[..n]);
            remaining -= n as u64;
        }
        let mut sha256 = [0u8; 32];
        sha256.copy_from_slice(hasher.finalize().as_slice());

        let announce = Frame::FilePut {
            request_id,
            client_id,
            path: remote,
            size,
            sha256,
        };
        announce
            .validate_encodable()
            .map_err(|e| format!("upload path cannot be sent: {}", e))?;
        sink.send_control(announce)
            .await
            .map_err(|_| "control writer gone".to_string())?;
        announced = true;
        tokio::select! {
            _ = cancel.wait() => return Err("upload cancelled".to_string()),
            ack = timeout(Duration::from_secs(30), ack_rx) => match ack {
                Ok(Ok(Ok(()))) => {}
                Ok(Ok(Err(msg))) => return Err(msg),
                Ok(Err(_)) => return Err("operator session closed during upload".to_string()),
                Err(_) => return Err("timed out waiting for upload acknowledgement".to_string()),
            }
        }
        send_event(
            &event_tx,
            SessionEvent::UploadStarted {
                request_id,
                total: size,
            },
        )
        .await;
        file.seek(std::io::SeekFrom::Start(0))
            .await
            .map_err(|e| format!("cannot rewind {:?}: {}", local, e))?;
        let mut sent: u64 = 0;
        let mut remaining = size;
        while remaining > 0 {
            let want = remaining.min(buf.len() as u64) as usize;
            let n = file
                .read(&mut buf[..want])
                .await
                .map_err(|e| format!("cannot read {:?}: {}", local, e))?;
            if n == 0 {
                return Err("local file shrank during upload".to_string());
            }
            // Await capacity: a slow link pauses reading the file
            // instead of queueing it in memory (audit C1).
            tokio::select! {
                _ = cancel.wait() => return Err("upload cancelled".to_string()),
                res = sink.send_data(Frame::FileData {
                    request_id,
                    data: buf[..n].to_vec(),
                }) => {
                    res.map_err(|_| "control writer gone".to_string())?;
                }
            }
            sent += n as u64;
            remaining -= n as u64;
            try_event(
                &event_tx,
                SessionEvent::UploadProgress {
                    request_id,
                    sent,
                    total: size,
                },
            );
        }
        // Via the data channel so the end marker cannot overtake
        // the chunks queued there (writer drains control first).
        sink.send_data(Frame::FileDataEnd { request_id })
            .await
            .map_err(|_| "control writer gone".to_string())?;
        announced = false; // transfer properly ended; no cleanup End needed
        let remaining_time = deadline.saturating_duration_since(Instant::now());
        tokio::select! {
            _ = cancel.wait() => Err("upload cancelled".to_string()),
            res = timeout(remaining_time, result_rx) => match res {
                Ok(Ok(Ok(()))) => Ok(()),
                Ok(Ok(Err(msg))) => Err(msg),
                Ok(Err(_)) => Err("operator session closed during upload".to_string()),
                Err(_) => Err("timed out waiting for upload result".to_string()),
            }
        }
    }
    .await;

    if outcome.is_err() && announced {
        // Tell the client the transfer ended so it discards the
        // partial temp file on its size/hash check instead of
        // holding it until the idle sweep.
        let _ = timeout(
            Duration::from_secs(2),
            sink.send_data(Frame::FileDataEnd { request_id }),
        )
        .await;
    }
    let (ok, message) = match outcome {
        Ok(()) => (true, "upload complete".to_string()),
        Err(msg) => (false, msg),
    };
    send_event(
        &event_tx,
        SessionEvent::UploadDone {
            request_id,
            ok,
            message,
        },
    )
    .await;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(session_id: u32, seq: u32, format: u8) -> Frame {
        Frame::DesktopFrame {
            session_id,
            seq,
            width: 64,
            height: 48,
            format,
            data: vec![0u8; 12],
        }
    }

    fn seqs(queue: &VecDeque<(Frame, Route)>) -> Vec<u32> {
        queue
            .iter()
            .map(|(f, _)| match f {
                Frame::DesktopFrame { seq, .. } => *seq,
                _ => unreachable!(),
            })
            .collect()
    }

    #[test]
    fn diff_frames_queue_in_chain_order() {
        // A scheduling hiccup must not coalesce the keyframe away:
        // the whole chain reaches the decoder in order.
        let mut q = VecDeque::new();
        for seq in 0..4 {
            queue_desktop_frame(&mut q, frame(1, seq, DESKTOP_FORMAT_DIFF), None);
        }
        assert_eq!(seqs(&q), vec![0, 1, 2, 3]);
    }

    #[test]
    fn full_frames_coalesce_latest_only() {
        let mut q = VecDeque::new();
        queue_desktop_frame(&mut q, frame(1, 0, 0), None);
        queue_desktop_frame(&mut q, frame(1, 1, 0), None);
        queue_desktop_frame(&mut q, frame(2, 0, 0), None);
        assert_eq!(seqs(&q), vec![1, 0]);
    }

    #[test]
    fn desktop_queue_cap_drops_whole_diff_chain() {
        // Overflow breaks the delta chain: the whole diff queue
        // for the session goes (later deltas are undecodable),
        // other sessions and full frames are untouched, and an
        // incoming keyframe is kept to restart the chain.
        let mut q = VecDeque::new();
        queue_desktop_frame(&mut q, frame(2, 0, DESKTOP_FORMAT_DIFF), None);
        for seq in 0..(DESKTOP_QUEUE_CAP_FRAMES as u32 - 1) {
            queue_desktop_frame(&mut q, frame(1, seq, DESKTOP_FORMAT_DIFF), None);
        }
        queue_desktop_frame(&mut q, frame(1, 99, DESKTOP_FORMAT_DIFF), None);
        assert_eq!(seqs(&q), vec![0], "only session 2's frame remains");
        for seq in 0..(DESKTOP_QUEUE_CAP_FRAMES as u32 - 1) {
            queue_desktop_frame(&mut q, frame(1, seq, DESKTOP_FORMAT_DIFF), None);
        }
        let mut keyframe = frame(1, 100, DESKTOP_FORMAT_DIFF);
        if let Frame::DesktopFrame { data, .. } = &mut keyframe {
            *data = vec![1, 0x01]; // version 1, keyframe flag
        }
        queue_desktop_frame(&mut q, keyframe, None);
        assert_eq!(seqs(&q), vec![0, 100]);
    }

    #[test]
    fn desktop_slot_keeps_frame_source() {
        let mut q = VecDeque::new();
        queue_desktop_frame(&mut q, frame(1, 0, DESKTOP_FORMAT_DIFF), Some(7));
        queue_desktop_frame(&mut q, frame(1, 1, DESKTOP_FORMAT_DIFF), None);
        let sources: Vec<Route> = q.iter().map(|(_, src)| *src).collect();
        assert_eq!(sources, vec![Some(7), None]);
        // Route matching is exact: relay answers do not satisfy a
        // direct request and vice versa, and another client's link
        // never matches.
        assert!(route_matches(None, None));
        assert!(route_matches(Some(7), Some(7)));
        assert!(!route_matches(None, Some(7)));
        assert!(!route_matches(Some(7), None));
        assert!(!route_matches(Some(7), Some(8)));
    }

    #[tokio::test]
    async fn cancel_flag_wakes_waiter_and_is_sticky() {
        // Cancel before wait: resolves immediately.
        let flag = CancelFlag::default();
        flag.cancel();
        timeout(Duration::from_secs(1), flag.wait()).await.unwrap();
        // Cancel while waiting: wakes the waiter (no lost wakeup).
        let flag = Arc::new(CancelFlag::default());
        let waiter = {
            let flag = flag.clone();
            tokio::spawn(async move { flag.wait().await })
        };
        tokio::task::yield_now().await;
        flag.cancel();
        timeout(Duration::from_secs(1), waiter)
            .await
            .unwrap()
            .unwrap();
        assert!(flag.is_cancelled());
    }
}
