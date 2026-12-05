//! Backend thread: owns the Tokio runtime and all network state.
//!
//! egui runs its own event loop on the main thread, so all async
//! work lives on a background thread with a Tokio runtime. Every
//! channel here is bounded (C1): commands from the UI (256), events
//! to the UI (512), the client status channel (256), and the
//! operator session channel (bounded by the session layer).
//! Every event queued for the UI also calls `request_repaint` on
//! the egui context, so frames/prompts/state changes are drained
//! immediately instead of waiting for the UI's polling cadence.
//!
//! Desktop frames are coalesced latest-only end to end — a newer
//! frame replaces any not-yet-decoded one, decoding happens on a
//! blocking thread (never the UI thread), and a decoded frame that
//! cannot be queued yet is held as the single latest pending frame
//! rather than accumulating. Droppable events (progress, client
//! list, shell output) are dropped when the UI falls behind instead
//! of growing memory; state-changing events wait briefly for room.
//!
//! The operator connect runs as its own task so a hanging DNS/TCP/
//! auth attempt never blocks the command loop and can be cancelled
//! (M10). A dead operator session is cleared as soon as its event
//! stream ends, so reconnecting after a server restart works
//! without restarting the GUI (H9). A finished client task is
//! reaped and reported instead of silently swallowing restarts
//! (M11). Both roles connect over TLS with the settings snapshot
//! from the UI and a role-labelled first-use prompt callback
//! (`tls_ui.rs`); disconnect/stop rejects that role's open
//! prompt before aborting its task.

use std::path::PathBuf;
use std::time::Duration;
use tokio::sync::mpsc;
use yuanqi_shenkong::client::{run_client_with_status, ClientEvent, ClientOptions};
use yuanqi_shenkong::clipboard::{
    apply_remote, enable_with_baseline, spawn_watcher, ClipboardWatcher, RemoteOutcome, SyncEngine,
    SystemClipboard, CLIPBOARD_POLL_INTERVAL,
};
use yuanqi_shenkong::config::{validate_token, DomainForward, Forward};
use yuanqi_shenkong::desktop::{DesktopConfig, DesktopFormat, MonitorSelection};
use yuanqi_shenkong::diff::{DiffDecoder, DiffError};
use yuanqi_shenkong::session::{connect_with_stats, OperatorSession, SessionEvent};
use yuanqi_shenkong::stats::{TrafficCounters, TrafficSnapshot};
use yuanqi_shenkong::tls::ClientTlsOptions;

use crate::config::TlsSettings;
use crate::tls_ui::{Role, TrustPromptInfo, TrustPromptRegistry};
use std::sync::Arc;

/// Commands from the UI to the backend thread.
pub enum BackendCmd {
    ConnectOperator {
        server: String,
        /// Opt in to P2P direct links for this operator session
        /// (default off in settings; client must opt in too).
        p2p: bool,
        token: String,
        /// TLS settings snapshot taken when Connect was clicked.
        tls: TlsSettings,
    },
    /// The user answered the first-use trust modal.
    TrustDecision {
        id: u64,
        trust: bool,
    },
    /// Disconnect, or cancel an in-flight connect attempt.
    DisconnectOperator,
    RefreshClients,
    RunShell {
        client_id: u32,
        shell: String,
        command: String,
        timeout_secs: u32,
    },
    CancelShell {
        session_id: u32,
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
    CancelDownload {
        request_id: u32,
    },
    Upload {
        client_id: u32,
        local: PathBuf,
        remote: String,
    },
    CancelUpload {
        request_id: u32,
    },
    StartDesktop {
        client_id: u32,
        fps: u8,
        quality: u8,
        format: DesktopFormat,
    },
    StopDesktop {
        session_id: u32,
    },
    DesktopInput {
        session_id: u32,
        kind: u8,
        x: u16,
        y: u16,
        key: u32,
        pressed: u8,
    },
    /// List one client's displays (multi-monitor selector). The
    /// answer arrives as a SessionEvent::DesktopMonitors.
    ListDesktopMonitors {
        client_id: u32,
    },
    /// Switch the running desktop session to one display or all.
    SelectDesktopMonitor {
        session_id: u32,
        monitor: MonitorSelection,
    },
    /// Operator clipboard sync switch for the selected client.
    /// Default off; turning it on is the only thing that starts
    /// reading the local clipboard.
    SetClipboardSync {
        client_id: u32,
        enabled: bool,
    },
    /// Operator P2P direct-link switch (default off). Applies
    /// to the live session and to the next connect.
    SetP2p {
        enabled: bool,
    },
    /// Internal: the clipboard watcher saw a new local copy.
    ClipboardLocalText {
        text: String,
    },
    StartClient {
        server: String,
        token: String,
        forwards: Vec<Forward>,
        udp_forwards: Vec<Forward>,
        domains: Vec<DomainForward>,
        rate_limit_bps: u64,
        name: String,
        file_root: PathBuf,
        desktop: Option<DesktopConfig>,
        enable_shell: bool,
        enable_files: bool,
        clipboard_sync: bool,
        p2p: bool,
        /// TLS settings snapshot taken when Start was clicked.
        tls: TlsSettings,
    },
    StopClient,
    Shutdown,
}

/// Manual Debug: tokens and shell command text must never be
/// printable (L6 — commands routinely contain secrets too).
impl std::fmt::Debug for BackendCmd {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BackendCmd::ConnectOperator { server, .. } => f
                .debug_struct("ConnectOperator")
                .field("server", server)
                .field("token", &"<redacted>")
                .finish(),
            BackendCmd::DisconnectOperator => write!(f, "DisconnectOperator"),
            BackendCmd::TrustDecision { id, trust } => f
                .debug_struct("TrustDecision")
                .field("id", id)
                .field("trust", trust)
                .finish(),
            BackendCmd::RefreshClients => write!(f, "RefreshClients"),
            BackendCmd::RunShell {
                client_id,
                shell,
                command,
                timeout_secs,
            } => f
                .debug_struct("RunShell")
                .field("client_id", client_id)
                .field("shell", shell)
                .field("command_len", &command.len())
                .field("timeout_secs", timeout_secs)
                .finish(),
            BackendCmd::CancelShell { session_id } => f
                .debug_struct("CancelShell")
                .field("session_id", session_id)
                .finish(),
            BackendCmd::ListDir { client_id, path } => f
                .debug_struct("ListDir")
                .field("client_id", client_id)
                .field("path", path)
                .finish(),
            BackendCmd::Download {
                client_id, remote, ..
            } => f
                .debug_struct("Download")
                .field("client_id", client_id)
                .field("remote", remote)
                .finish(),
            BackendCmd::CancelDownload { request_id } => f
                .debug_struct("CancelDownload")
                .field("request_id", request_id)
                .finish(),
            BackendCmd::Upload {
                client_id, remote, ..
            } => f
                .debug_struct("Upload")
                .field("client_id", client_id)
                .field("remote", remote)
                .finish(),
            BackendCmd::CancelUpload { request_id } => f
                .debug_struct("CancelUpload")
                .field("request_id", request_id)
                .finish(),
            BackendCmd::StartDesktop { client_id, .. } => f
                .debug_struct("StartDesktop")
                .field("client_id", client_id)
                .finish(),
            BackendCmd::StopDesktop { session_id } => f
                .debug_struct("StopDesktop")
                .field("session_id", session_id)
                .finish(),
            BackendCmd::DesktopInput { session_id, .. } => f
                .debug_struct("DesktopInput")
                .field("session_id", session_id)
                .finish(),
            BackendCmd::ListDesktopMonitors { client_id } => f
                .debug_struct("ListDesktopMonitors")
                .field("client_id", client_id)
                .finish(),
            BackendCmd::SelectDesktopMonitor {
                session_id,
                monitor,
            } => f
                .debug_struct("SelectDesktopMonitor")
                .field("session_id", session_id)
                .field("monitor", monitor)
                .finish(),
            BackendCmd::SetClipboardSync { client_id, enabled } => f
                .debug_struct("SetClipboardSync")
                .field("client_id", client_id)
                .field("enabled", enabled)
                .finish(),
            BackendCmd::SetP2p { enabled } => {
                f.debug_struct("SetP2p").field("enabled", enabled).finish()
            }
            // Clipboard text may hold secrets: length only.
            BackendCmd::ClipboardLocalText { text } => f
                .debug_struct("ClipboardLocalText")
                .field("text_len", &text.len())
                .finish(),
            BackendCmd::StartClient { server, name, .. } => f
                .debug_struct("StartClient")
                .field("server", server)
                .field("name", name)
                .field("token", &"<redacted>")
                .finish(),
            BackendCmd::StopClient => write!(f, "StopClient"),
            BackendCmd::Shutdown => write!(f, "Shutdown"),
        }
    }
}

/// Events from the backend thread to the UI.
pub enum BackendEvent {
    Session(SessionEvent),
    Client(ClientEvent),
    /// The operator connect attempt failed (or was cancelled /
    /// refused) before a session existed. Never silent (H9).
    OperatorConnectFailed(String),
    /// The tunnel client task ended with an error (bad file root,
    /// setup failure, panic) instead of running (M11).
    ClientFailed(String),
    /// The tunnel client task was stopped and has fully ended.
    ClientStopped,
    /// A client command was refused without changing client state
    /// (e.g. Start while already running).
    ClientNotice(String),
    /// One decoded desktop frame (RGB8), decoded off the UI thread.
    /// Geometry is the decoded frame's real size (M16).
    DesktopFrameDecoded {
        session_id: u32,
        width: u32,
        height: u32,
        rgb: Vec<u8>,
    },
    /// A desktop frame could not be decoded (bad format byte,
    /// oversize, corrupt data).
    DesktopFrameError {
        session_id: u32,
        message: String,
    },
    /// Cumulative wire bytes up/down per role, sampled once a
    /// second. Counters live in the backend across reconnects and
    /// client restarts, so totals cover the whole GUI session and
    /// the UI derives rates from successive snapshots. Droppable:
    /// a missed sample only widens the next rate window.
    Traffic {
        operator: TrafficSnapshot,
        client: TrafficSnapshot,
    },
    /// Present (or refresh) the first-use trust modal. Never
    /// droppable: an unseen prompt would park the connect until
    /// it times out as a rejection.
    TrustPrompt(TrustPromptInfo),
    /// The presented prompt was decided, timed out or cancelled;
    /// close its modal.
    TrustPromptClosed {
        id: u64,
    },
    /// Clipboard sync switch position + status line for the UI.
    ClipboardStatus {
        on: bool,
        message: String,
    },
}

/// Manual Debug: variant-level only, no payloads (shell output,
/// file names and frame bytes stay out of any future log line).
impl std::fmt::Debug for BackendEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BackendEvent::Session(ev) => write!(f, "Session({})", session_event_name(ev)),
            BackendEvent::Client(ev) => write!(f, "Client({})", client_event_name(ev)),
            BackendEvent::OperatorConnectFailed(_) => write!(f, "OperatorConnectFailed(..)"),
            BackendEvent::ClientFailed(_) => write!(f, "ClientFailed(..)"),
            BackendEvent::ClientStopped => write!(f, "ClientStopped"),
            BackendEvent::ClientNotice(_) => write!(f, "ClientNotice(..)"),
            BackendEvent::DesktopFrameDecoded {
                session_id,
                width,
                height,
                ..
            } => write!(
                f,
                "DesktopFrameDecoded(session {}, {}x{})",
                session_id, width, height
            ),
            BackendEvent::DesktopFrameError { session_id, .. } => {
                write!(f, "DesktopFrameError(session {})", session_id)
            }
            BackendEvent::Traffic { .. } => write!(f, "Traffic"),
            BackendEvent::TrustPrompt(info) => {
                write!(f, "TrustPrompt(id {}, roles {:?})", info.id, info.roles)
            }
            BackendEvent::TrustPromptClosed { id } => {
                write!(f, "TrustPromptClosed(id {})", id)
            }
            BackendEvent::ClipboardStatus { on, message } => write!(
                f,
                "ClipboardStatus(on {}, message_len {})",
                on,
                message.len()
            ),
        }
    }
}

fn session_event_name(ev: &SessionEvent) -> &'static str {
    match ev {
        SessionEvent::Connected { .. } => "Connected",
        SessionEvent::Disconnected(_) => "Disconnected",
        SessionEvent::Clients(_) => "Clients",
        SessionEvent::ShellStarted { .. } => "ShellStarted",
        SessionEvent::ShellOutput { .. } => "ShellOutput",
        SessionEvent::ShellExit { .. } => "ShellExit",
        SessionEvent::FileList { .. } => "FileList",
        SessionEvent::DownloadStarted { .. } => "DownloadStarted",
        SessionEvent::DownloadProgress { .. } => "DownloadProgress",
        SessionEvent::DownloadDone { .. } => "DownloadDone",
        SessionEvent::UploadStarted { .. } => "UploadStarted",
        SessionEvent::UploadProgress { .. } => "UploadProgress",
        SessionEvent::UploadDone { .. } => "UploadDone",
        SessionEvent::DesktopStarted { .. } => "DesktopStarted",
        SessionEvent::DesktopFailed { .. } => "DesktopFailed",
        SessionEvent::DesktopFrame { .. } => "DesktopFrame",
        SessionEvent::DesktopStopped { .. } => "DesktopStopped",
        SessionEvent::DesktopCursor { .. } => "DesktopCursor",
        SessionEvent::DesktopMonitors { .. } => "DesktopMonitors",
        SessionEvent::DesktopMonitorSelected { .. } => "DesktopMonitorSelected",
        SessionEvent::ClipboardSyncState { .. } => "ClipboardSyncState",
        SessionEvent::ClipboardText { .. } => "ClipboardText",
        SessionEvent::P2pState { .. } => "P2pState",
        SessionEvent::Error(_) => "Error",
    }
}

fn client_event_name(ev: &ClientEvent) -> &'static str {
    match ev {
        ClientEvent::Connecting { .. } => "Connecting",
        ClientEvent::Connected { .. } => "Connected",
        ClientEvent::Authenticated => "Authenticated",
        ClientEvent::SessionError { .. } => "SessionError",
        ClientEvent::Reconnecting { .. } => "Reconnecting",
        ClientEvent::AuthRejected { .. } => "AuthRejected",
        ClientEvent::ForwardFailed { .. } => "ForwardFailed",
        ClientEvent::ConfigReloaded { .. } => "ConfigReloaded",
        ClientEvent::ForwardRemoved { .. } => "ForwardRemoved",
        ClientEvent::P2pState { .. } => "P2pState",
    }
}

/// Handles the UI keeps: send commands, poll events. Both channels
/// are bounded; the UI uses `try_send`/`try_recv` and surfaces a
/// full/closed channel instead of blocking or ignoring it.
pub struct BackendHandle {
    pub cmd_tx: mpsc::Sender<BackendCmd>,
    pub event_rx: mpsc::Receiver<BackendEvent>,
}

const CMD_CHANNEL_CAP: usize = 256;
const EVENT_CHANNEL_CAP: usize = 512;
const CLIENT_STATUS_CAP: usize = 256;

/// Start the backend thread (and its Tokio runtime) and return the
/// handles the UI uses to talk to it. If the runtime cannot start,
/// the event channel closes after one failure event, which the UI
/// reports as a dead backend (M20).
pub fn spawn_backend(ctx: egui::Context) -> BackendHandle {
    let (cmd_tx, cmd_rx) = mpsc::channel::<BackendCmd>(CMD_CHANNEL_CAP);
    let (event_tx, event_rx) = mpsc::channel::<BackendEvent>(EVENT_CHANNEL_CAP);
    let cmd_tx_backend = cmd_tx.clone();
    std::thread::spawn(move || {
        let rt = match tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
        {
            Ok(rt) => rt,
            Err(e) => {
                let _ = event_tx.try_send(BackendEvent::OperatorConnectFailed(format!(
                    "cannot start async runtime: {}",
                    e
                )));
                ctx.request_repaint();
                return;
            }
        };
        rt.block_on(backend_main(cmd_tx_backend, cmd_rx, event_tx, ctx));
    });
    BackendHandle { cmd_tx, event_rx }
}

type ConnectResult = Result<(OperatorSession, mpsc::Receiver<SessionEvent>), String>;
/// One frame waiting for the decoder:
/// (session, seq, width, height, format, data).
type PendingFrame = (u32, u32, u16, u16, u8, Vec<u8>);

/// What one decode produced. A discarded diff delta is not an
/// error for the UI (the last good picture stays up); it only
/// asks the backend to request a keyframe.
enum DecodeOutcome {
    Frame(u32, u32, Vec<u8>),
    Skipped {
        request_keyframe: bool,
        last_good_seq: u32,
    },
    Error(String),
}

type DecodeResult = (u32, DecodeOutcome);

struct Backend {
    cmd_tx: mpsc::Sender<BackendCmd>,
    event_tx: mpsc::Sender<BackendEvent>,
    /// Wakes the UI the moment an event is queued.
    ctx: egui::Context,
    session: Option<OperatorSession>,
    session_ev_rx: Option<mpsc::Receiver<SessionEvent>>,
    connect_task: Option<tokio::task::JoinHandle<ConnectResult>>,
    client_task: Option<tokio::task::JoinHandle<Result<(), String>>>,
    client_stopping: bool,
    client_ev_rx: Option<mpsc::Receiver<ClientEvent>>,
    /// Desktop session the UI most recently started (learned from
    /// DesktopStarted); frames for any other id are dropped here
    /// so stale sessions never reach the decoder.
    desktop_session: Option<u32>,
    /// Frames waiting for the decoder. Full frames coalesce
    /// latest-only; diff frames queue (bounded) because dropping
    /// one breaks the delta chain and forces a keyframe.
    pending_frames: std::collections::VecDeque<PendingFrame>,
    /// Diff reconstruction state for the live desktop session.
    diff_decoder: Arc<std::sync::Mutex<DiffDecoder>>,
    decode_task: Option<tokio::task::JoinHandle<DecodeResult>>,
    /// Latest decoded frame that did not fit the event channel yet.
    pending_decoded: Option<BackendEvent>,
    /// Traffic counters per role, kept across reconnects/restarts
    /// so the UI graph and totals never reset mid-session.
    operator_stats: Arc<TrafficCounters>,
    client_stats: Arc<TrafficCounters>,
    /// First-use trust prompts for both roles (dedup/queue/
    /// timeout/cancel; see tls_ui.rs).
    trust_prompts: Arc<TrustPromptRegistry>,
    /// Operator clipboard sync (default off): engine + watcher +
    /// live session. The local clipboard is only read while the
    /// switch is on.
    clipboard_engine: Arc<std::sync::Mutex<SyncEngine>>,
    clipboard_backend: Option<Arc<SystemClipboard>>,
    clipboard_watcher: Option<ClipboardWatcher>,
    clipboard_session: Option<u32>,
    clipboard_client: Option<u32>,
    /// Operator P2P opt-in, applied to each new session.
    operator_p2p: bool,
}

impl Backend {
    /// Send an event to the UI. Droppable events (progress, lists,
    /// shell output) are dropped when the UI is behind; the rest
    /// wait up to 2s for room so state changes are not lost, then
    /// give up rather than wedging the backend behind a dead UI.
    async fn emit(&self, ev: BackendEvent) {
        if is_droppable(&ev) {
            let _ = self.event_tx.try_send(ev);
        } else {
            let _ = tokio::time::timeout(Duration::from_secs(2), self.event_tx.send(ev)).await;
        }
        self.ctx.request_repaint();
    }

    async fn emit_error(&self, message: String) {
        self.emit(BackendEvent::Session(SessionEvent::Error(message)))
            .await;
    }

    /// Start decoding the pending frame if the decoder is idle.
    fn kick_decoder(&mut self) {
        if self.decode_task.is_some() {
            return;
        }
        if let Some((session_id, seq, width, height, format, data)) =
            self.pending_frames.pop_front()
        {
            let decoder = self.diff_decoder.clone();
            self.decode_task = Some(tokio::task::spawn_blocking(move || {
                (
                    session_id,
                    decode_frame(seq, width, height, format, &data, &decoder),
                )
            }));
        }
    }

    fn clear_desktop(&mut self, session_id: Option<u32>) {
        if session_id.is_none() || self.desktop_session == session_id {
            self.desktop_session = None;
            self.pending_frames.clear();
            self.diff_decoder
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .reset();
            // A decode already running finishes into the void: its
            // result is checked against desktop_session on arrival.
        }
    }

    /// The operator session is gone (server dropped it, or its
    /// event stream ended): clear every trace so the next Connect
    /// starts clean (H9).
    fn clear_session(&mut self) {
        self.session = None;
        self.session_ev_rx = None;
        self.clear_desktop(None);
        self.pending_decoded = None;
        stop_clipboard_local(self);
    }
}

fn is_droppable(ev: &BackendEvent) -> bool {
    matches!(ev, BackendEvent::Traffic { .. })
        || matches!(
            ev,
            BackendEvent::Session(
                SessionEvent::Clients(_)
                    | SessionEvent::ShellOutput { .. }
                    | SessionEvent::DownloadProgress { .. }
                    | SessionEvent::UploadProgress { .. }
            )
        )
}

async fn backend_main(
    cmd_tx: mpsc::Sender<BackendCmd>,
    mut cmd_rx: mpsc::Receiver<BackendCmd>,
    event_tx: mpsc::Sender<BackendEvent>,
    ctx: egui::Context,
) {
    let trust_prompts = TrustPromptRegistry::new(event_tx.clone(), ctx.clone());
    let mut be = Backend {
        cmd_tx,
        event_tx,
        ctx,
        session: None,
        session_ev_rx: None,
        connect_task: None,
        client_task: None,
        client_stopping: false,
        client_ev_rx: None,
        desktop_session: None,
        pending_frames: std::collections::VecDeque::new(),
        diff_decoder: Arc::new(std::sync::Mutex::new(DiffDecoder::new())),
        decode_task: None,
        pending_decoded: None,
        operator_stats: TrafficCounters::new(),
        client_stats: TrafficCounters::new(),
        trust_prompts,
        clipboard_engine: Arc::new(std::sync::Mutex::new(SyncEngine::new())),
        clipboard_backend: None,
        clipboard_watcher: None,
        clipboard_session: None,
        clipboard_client: None,
        operator_p2p: false,
    };
    let mut tick = tokio::time::interval(Duration::from_millis(100));
    let mut traffic_tick = tokio::time::interval(Duration::from_secs(1));
    traffic_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        // Retry a decoded frame that did not fit last time; if a
        // newer frame has since been decoded it already replaced
        // this one (latest-only).
        if let Some(ev) = be.pending_decoded.take() {
            match be.event_tx.try_send(ev) {
                Ok(()) => be.ctx.request_repaint(),
                Err(mpsc::error::TrySendError::Full(ev)) => be.pending_decoded = Some(ev),
                Err(mpsc::error::TrySendError::Closed(_)) => break,
            }
        }

        tokio::select! {
            biased;
            cmd = cmd_rx.recv() => {
                match cmd {
                    Some(BackendCmd::Shutdown) | None => break,
                    Some(cmd) => {
                        if !handle_cmd(&mut be, cmd).await {
                            break;
                        }
                    }
                }
            }
            ev = recv_opt(&mut be.session_ev_rx) => {
                match ev {
                    Some(ev) => handle_session_event(&mut be, ev).await,
                    None => {
                        // Event stream ended without a Disconnected:
                        // the session died silently. Clear it and
                        // tell the UI, exactly like a disconnect.
                        if be.session.is_some() {
                            be.clear_session();
                            be.emit(BackendEvent::Session(SessionEvent::Disconnected(
                                "operator session ended".to_string(),
                            ))).await;
                        } else {
                            be.session_ev_rx = None;
                        }
                    }
                }
            }
            ev = recv_opt(&mut be.client_ev_rx) => {
                match ev {
                    Some(ev) => be.emit(BackendEvent::Client(ev)).await,
                    None => be.client_ev_rx = None,
                }
            }
            done = join_opt(&mut be.connect_task) => {
                be.connect_task = None;
                match done {
                    Ok(Ok((sess, ev_rx))) => {
                        if be.operator_p2p {
                            let _ = sess.set_p2p_enabled(true);
                        }
                        be.session = Some(sess);
                        be.session_ev_rx = Some(ev_rx);
                    }
                    Ok(Err(message)) => {
                        be.emit(BackendEvent::OperatorConnectFailed(message)).await;
                    }
                    Err(e) => {
                        be.emit(BackendEvent::OperatorConnectFailed(format!(
                            "connect task failed: {}", e
                        ))).await;
                    }
                }
            }
            done = join_opt(&mut be.client_task) => {
                be.client_task = None;
                let was_stopping = be.client_stopping;
                be.client_stopping = false;
                be.client_ev_rx = None;
                match done {
                    Ok(Ok(())) => {
                        if was_stopping {
                            be.emit(BackendEvent::ClientStopped).await;
                        } else {
                            be.emit(BackendEvent::ClientFailed(
                                "client stopped unexpectedly".to_string(),
                            )).await;
                        }
                    }
                    Ok(Err(message)) => {
                        if was_stopping {
                            be.emit(BackendEvent::ClientStopped).await;
                        } else {
                            be.emit(BackendEvent::ClientFailed(message)).await;
                        }
                    }
                    Err(e) if e.is_cancelled() => {
                        be.emit(BackendEvent::ClientStopped).await;
                    }
                    Err(e) => {
                        be.emit(BackendEvent::ClientFailed(format!(
                            "client task failed: {}", e
                        ))).await;
                    }
                }
            }
            done = join_opt(&mut be.decode_task) => {
                be.decode_task = None;
                if let Ok((session_id, result)) = done {
                    if be.desktop_session == Some(session_id) {
                        let ev = match result {
                            DecodeOutcome::Frame(width, height, rgb) => {
                                Some(BackendEvent::DesktopFrameDecoded {
                                    session_id,
                                    width,
                                    height,
                                    rgb,
                                })
                            }
                            DecodeOutcome::Skipped {
                                request_keyframe,
                                last_good_seq,
                            } => {
                                // Discarded delta: keep showing
                                // the last good frame and ask the
                                // client for a keyframe.
                                if request_keyframe {
                                    if let Some(sess) = &be.session {
                                        let _ = sess.request_desktop_keyframe(
                                            session_id,
                                            last_good_seq,
                                        );
                                    }
                                }
                                None
                            }
                            DecodeOutcome::Error(message) => {
                                Some(BackendEvent::DesktopFrameError {
                                    session_id,
                                    message,
                                })
                            }
                        };
                        if let Some(ev) = ev {
                            // Latest-only: replace any unsent
                            // decoded frame instead of queueing
                            // behind it.
                            match be.event_tx.try_send(ev) {
                                Ok(()) => be.ctx.request_repaint(),
                                Err(mpsc::error::TrySendError::Full(ev)) => {
                                    be.pending_decoded = Some(ev);
                                }
                                Err(mpsc::error::TrySendError::Closed(_)) => break,
                            }
                        }
                    }
                }
                be.kick_decoder();
            }
            _ = traffic_tick.tick() => {
                // 1 Hz traffic sample for the UI graph. try_send:
                // a full event channel drops this sample instead
                // of delaying commands (rates use real elapsed
                // time, so a dropped sample stays accurate).
                if be
                    .event_tx
                    .try_send(BackendEvent::Traffic {
                        operator: be.operator_stats.snapshot(),
                        client: be.client_stats.snapshot(),
                    })
                    .is_ok()
                {
                    be.ctx.request_repaint();
                }
            }
            _ = tick.tick() => {}
        }
    }

    // Shutdown: cancel everything we own. Open trust prompts
    // reject first so no connect task parks on a modal that will
    // never be answered.
    be.trust_prompts.cancel_all().await;
    if let Some(task) = be.connect_task.take() {
        task.abort();
    }
    if let Some(task) = be.client_task.take() {
        task.abort();
    }
    if let Some(task) = be.decode_task.take() {
        task.abort();
    }
    stop_clipboard_local(&mut be);
    if let Some(sess) = be.session.take() {
        sess.disconnect();
    }
}

/// `recv()` on an optional receiver; pending forever when absent.
async fn recv_opt<T>(rx: &mut Option<mpsc::Receiver<T>>) -> Option<T> {
    match rx {
        Some(rx) => rx.recv().await,
        None => std::future::pending().await,
    }
}

/// Await an optional join handle; pending forever when absent.
async fn join_opt<T>(
    task: &mut Option<tokio::task::JoinHandle<T>>,
) -> Result<T, tokio::task::JoinError> {
    match task {
        Some(task) => task.await,
        None => std::future::pending().await,
    }
}

/// Clipboard sync state for the UI toggle + status line.
/// `on` is the switch position the UI should show (pending ack
/// counts as on; refusal/failure flips it back off).
async fn emit_clipboard_status(be: &Backend, on: bool, message: String) {
    be.emit(BackendEvent::ClipboardStatus { on, message }).await;
}

/// Stop local clipboard sync: watcher, engine, session tracking.
/// Does not notify the client (callers that still have a session
/// send the stop themselves) and does not emit status.
fn stop_clipboard_local(be: &mut Backend) {
    if let Some(mut watcher) = be.clipboard_watcher.take() {
        watcher.stop();
    }
    be.clipboard_engine.lock().unwrap().disable();
    be.clipboard_session = None;
    be.clipboard_client = None;
}

async fn set_clipboard_sync(be: &mut Backend, client_id: u32, enabled: bool) {
    if !enabled {
        if let (Some(sess), Some(session_id)) = (&be.session, be.clipboard_session) {
            let _ = sess.stop_clipboard_sync(session_id);
        }
        stop_clipboard_local(be);
        emit_clipboard_status(be, false, "剪贴板同步已关闭 clipboard sync off".to_string()).await;
        return;
    }
    if be.clipboard_session.is_some() && be.clipboard_client == Some(client_id) {
        return; // already on for this client
    }
    // Switching target: stop the old session first.
    if let (Some(sess), Some(session_id)) = (&be.session, be.clipboard_session) {
        let _ = sess.stop_clipboard_sync(session_id);
    }
    stop_clipboard_local(be);
    let Some(sess) = be.session.clone() else {
        emit_clipboard_status(
            be,
            false,
            "操作端未连接 operator is not connected".to_string(),
        )
        .await;
        return;
    };
    let backend = be
        .clipboard_backend
        .get_or_insert_with(|| Arc::new(SystemClipboard::new()))
        .clone();
    // Baseline read: only because the user just flipped the
    // switch on. Failure (no display/clipboard) keeps sync off.
    let engine = be.clipboard_engine.clone();
    let backend2 = backend.clone();
    let baseline =
        tokio::task::spawn_blocking(move || enable_with_baseline(&engine, backend2.as_ref())).await;
    match baseline {
        Ok(Ok(())) => {}
        Ok(Err(e)) => {
            emit_clipboard_status(be, false, e).await;
            return;
        }
        Err(e) => {
            emit_clipboard_status(be, false, format!("clipboard task failed: {}", e)).await;
            return;
        }
    }
    let session_id = match sess.start_clipboard_sync(client_id) {
        Ok(id) => id,
        Err(e) => {
            be.clipboard_engine.lock().unwrap().disable();
            emit_clipboard_status(be, false, e.to_string()).await;
            return;
        }
    };
    be.clipboard_session = Some(session_id);
    be.clipboard_client = Some(client_id);
    // Watcher: local copies go through the command channel (the
    // backend loop owns the operator session), notices straight
    // to the UI as status.
    let cmd_tx = be.cmd_tx.clone();
    let event_tx = be.event_tx.clone();
    let ctx = be.ctx.clone();
    be.clipboard_watcher = Some(spawn_watcher(
        backend,
        be.clipboard_engine.clone(),
        CLIPBOARD_POLL_INTERVAL,
        move |text| {
            let _ = cmd_tx.blocking_send(BackendCmd::ClipboardLocalText { text });
        },
        move |message| {
            let _ = event_tx.blocking_send(BackendEvent::ClipboardStatus { on: true, message });
            ctx.request_repaint();
        },
    ));
    emit_clipboard_status(
        be,
        true,
        "等待对方确认… waiting for the client to confirm".to_string(),
    )
    .await;
}

async fn handle_session_event(be: &mut Backend, ev: SessionEvent) {
    match ev {
        SessionEvent::DesktopFrame {
            session_id,
            seq,
            width,
            height,
            format,
            data,
        } => {
            if be.desktop_session == Some(session_id) {
                if format == DesktopFormat::Diff as u8 {
                    // Diff frames queue in order (bounded): each
                    // delta builds on the previous one. Overflow
                    // drops the oldest, which desynchronises the
                    // decoder and triggers a keyframe request —
                    // bounded memory, never a torn picture.
                    if be.pending_frames.len() >= 8 {
                        be.pending_frames.pop_front();
                    }
                    be.pending_frames
                        .push_back((session_id, seq, width, height, format, data));
                } else {
                    // Full frames coalesce: only the newest is
                    // ever decoded.
                    be.pending_frames.clear();
                    be.pending_frames
                        .push_back((session_id, seq, width, height, format, data));
                }
                be.kick_decoder();
            }
        }
        SessionEvent::DesktopStarted { session_id, .. } => {
            be.desktop_session = Some(session_id);
            be.pending_frames.clear();
            be.diff_decoder
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .reset();
            be.emit(BackendEvent::Session(ev)).await;
        }
        SessionEvent::DesktopStopped { session_id } => {
            be.clear_desktop(Some(session_id));
            be.emit(BackendEvent::Session(ev)).await;
        }
        SessionEvent::DesktopFailed { session_id, .. } => {
            be.clear_desktop(Some(session_id));
            be.emit(BackendEvent::Session(ev)).await;
        }
        SessionEvent::ClipboardSyncState {
            session_id,
            enabled,
            message,
        } => {
            if be.clipboard_session == Some(session_id) {
                if enabled {
                    let text = if message == "clipboard sync on" {
                        "已开启：之后复制的文本会双向同步（上限64KiB） clipboard sync on"
                            .to_string()
                    } else {
                        message
                    };
                    emit_clipboard_status(be, true, text).await;
                } else {
                    stop_clipboard_local(be);
                    emit_clipboard_status(be, false, message).await;
                }
            }
        }
        SessionEvent::ClipboardText { session_id, data } => {
            if be.clipboard_session == Some(session_id) {
                if let Some(backend) = be.clipboard_backend.clone() {
                    let engine = be.clipboard_engine.clone();
                    let outcome = tokio::task::spawn_blocking(move || {
                        apply_remote(&engine, backend.as_ref(), &data)
                    })
                    .await;
                    match outcome {
                        Ok(Ok(RemoteOutcome::Write(text))) => {
                            emit_clipboard_status(
                                be,
                                true,
                                format!(
                                    "已收到对方文本（{}字节） received {} bytes",
                                    text.len(),
                                    text.len()
                                ),
                            )
                            .await;
                        }
                        Ok(Ok(RemoteOutcome::TooLarge { len })) => {
                            emit_clipboard_status(
                                be,
                                true,
                                yuanqi_shenkong::clipboard::ClipboardError::TooLarge { len }
                                    .to_string(),
                            )
                            .await;
                        }
                        Ok(Ok(RemoteOutcome::InvalidUtf8)) => {
                            emit_clipboard_status(
                                be,
                                true,
                                yuanqi_shenkong::clipboard::ClipboardError::InvalidUtf8.to_string(),
                            )
                            .await;
                        }
                        Ok(Err(e)) => emit_clipboard_status(be, true, e).await,
                        Err(e) => {
                            emit_clipboard_status(
                                be,
                                true,
                                format!("clipboard write task failed: {}", e),
                            )
                            .await
                        }
                        _ => {}
                    }
                }
            }
        }
        SessionEvent::Disconnected(_) => {
            // Forward first, then clear: the UI resets on this
            // event, and the next Connect must find no session.
            be.emit(BackendEvent::Session(ev)).await;
            be.clear_session();
        }
        ev => be.emit(BackendEvent::Session(ev)).await,
    }
}

/// Returns false when the backend should exit.
async fn handle_cmd(be: &mut Backend, cmd: BackendCmd) -> bool {
    match cmd {
        BackendCmd::ConnectOperator {
            server,
            token,
            p2p,
            tls,
        } => {
            be.operator_p2p = p2p;
            if be.session.is_some() {
                be.emit(BackendEvent::OperatorConnectFailed(
                    "already connected as operator; disconnect first".to_string(),
                ))
                .await;
                return true;
            }
            if be.connect_task.is_some() {
                be.emit(BackendEvent::OperatorConnectFailed(
                    "an operator connect attempt is already in progress".to_string(),
                ))
                .await;
                return true;
            }
            if let Err(e) = validate_token(token.trim(), "operator token") {
                be.emit(BackendEvent::OperatorConnectFailed(e.to_string()))
                    .await;
                return true;
            }
            // Spawned, never inline: a hanging connect must not
            // block Disconnect/StopClient/DesktopInput (M10), and
            // cancelling is just aborting this task.
            let stats = be.operator_stats.clone();
            let tls_options = build_tls_options(&tls, Role::Operator, &be.trust_prompts);
            be.connect_task = Some(tokio::spawn(async move {
                connect_with_stats(&server, token.trim(), tls_options, stats)
                    .await
                    .map_err(|e| format!("cannot connect to {}: {}", server, e))
            }));
        }
        BackendCmd::DisconnectOperator => {
            // Reject any operator trust prompt first: the modal
            // closes (or drops the operator role from a shared
            // prompt) and the parked connect refuses before auth.
            be.trust_prompts.cancel_role(Role::Operator).await;
            if let Some(task) = be.connect_task.take() {
                task.abort();
                be.emit(BackendEvent::OperatorConnectFailed(
                    "connect cancelled".to_string(),
                ))
                .await;
            }
            if be.session.is_some() {
                if let Some(sess) = be.session.take() {
                    sess.disconnect();
                }
                be.session_ev_rx = None;
                be.clear_desktop(None);
                be.pending_decoded = None;
                stop_clipboard_local(be);
                be.emit(BackendEvent::Session(SessionEvent::Disconnected(
                    "disconnected by user".to_string(),
                )))
                .await;
                emit_clipboard_status(be, false, "剪贴板同步已关闭 clipboard sync off".to_string())
                    .await;
            }
        }
        BackendCmd::TrustDecision { id, trust } => {
            be.trust_prompts.decide(id, trust).await;
        }
        BackendCmd::RefreshClients => {
            session_call(be, "refresh clients", |s| s.list_clients()).await;
        }
        BackendCmd::RunShell {
            client_id,
            shell,
            command,
            timeout_secs,
        } => {
            session_call(be, "shell request", |s| {
                s.run_shell(client_id, &shell, &command, timeout_secs)
            })
            .await;
        }
        BackendCmd::CancelShell { session_id } => {
            session_call(be, "cancel shell", |s| s.cancel_shell(session_id)).await;
        }
        BackendCmd::ListDir { client_id, path } => {
            session_call(be, "list request", |s| s.list_dir(client_id, &path)).await;
        }
        BackendCmd::Download {
            client_id,
            remote,
            local,
        } => {
            session_call(be, "download request", |s| {
                s.download(client_id, &remote, local)
            })
            .await;
        }
        BackendCmd::CancelDownload { request_id } => {
            session_call(be, "cancel download", |s| s.cancel_download(request_id)).await;
        }
        BackendCmd::Upload {
            client_id,
            local,
            remote,
        } => {
            session_call(be, "upload request", |s| {
                s.upload(client_id, local, &remote)
            })
            .await;
        }
        BackendCmd::CancelUpload { request_id } => {
            session_call(be, "cancel upload", |s| s.cancel_upload(request_id)).await;
        }
        BackendCmd::StartDesktop {
            client_id,
            fps,
            quality,
            format,
        } => {
            session_call(be, "desktop request", |s| {
                s.start_desktop(client_id, fps, quality, format)
            })
            .await;
        }
        BackendCmd::StopDesktop { session_id } => {
            // Silent when there is no session: stop is also sent
            // while tearing state down after a disconnect.
            if let Some(sess) = &be.session {
                let _ = sess.stop_desktop(session_id);
            }
            be.clear_desktop(Some(session_id));
        }
        BackendCmd::DesktopInput {
            session_id,
            kind,
            x,
            y,
            key,
            pressed,
        } => {
            // Input is high-rate; a dead session drops it silently
            // (the disconnect itself is reported separately).
            if let Some(sess) = &be.session {
                let _ = sess.send_desktop_input(session_id, kind, x, y, key, pressed);
            }
        }
        BackendCmd::ListDesktopMonitors { client_id } => {
            session_call(be, "display list request", |s| {
                s.list_desktop_monitors(client_id)
            })
            .await;
        }
        BackendCmd::SelectDesktopMonitor {
            session_id,
            monitor,
        } => {
            session_call(be, "display selection", |s| {
                s.select_desktop_monitor(session_id, monitor)
            })
            .await;
        }
        BackendCmd::SetClipboardSync { client_id, enabled } => {
            set_clipboard_sync(be, client_id, enabled).await;
        }
        BackendCmd::SetP2p { enabled } => {
            be.operator_p2p = enabled;
            if let Some(sess) = &be.session {
                if let Err(e) = sess.set_p2p_enabled(enabled) {
                    be.emit_error(format!("p2p switch failed: {}", e)).await;
                }
            }
        }
        BackendCmd::ClipboardLocalText { text } => {
            if let (Some(sess), Some(session_id)) = (&be.session, be.clipboard_session) {
                match sess.send_clipboard_text(session_id, &text) {
                    Ok(()) => {
                        emit_clipboard_status(
                            be,
                            true,
                            format!(
                                "已发送本机文本（{}字节） sent {} bytes",
                                text.len(),
                                text.len()
                            ),
                        )
                        .await;
                    }
                    Err(e) => emit_clipboard_status(be, true, e.to_string()).await,
                }
            }
        }
        BackendCmd::StartClient {
            server,
            token,
            forwards,
            udp_forwards,
            domains,
            rate_limit_bps,
            name,
            file_root,
            desktop,
            enable_shell,
            enable_files,
            clipboard_sync,
            p2p,
            tls,
        } => {
            // Reap a finished task before the already-running
            // check, so a client that died on setup can be
            // restarted without restarting the GUI (M11). The
            // select loop normally reaps it first; this covers a
            // finish that raced this command.
            if let Some(task) = &be.client_task {
                if task.is_finished() {
                    let task = be.client_task.take().unwrap();
                    be.client_stopping = false;
                    be.client_ev_rx = None;
                    match task.await {
                        Ok(Err(message)) => {
                            be.emit(BackendEvent::ClientFailed(message)).await;
                        }
                        Err(e) if !e.is_cancelled() => {
                            be.emit(BackendEvent::ClientFailed(format!(
                                "client task failed: {}",
                                e
                            )))
                            .await;
                        }
                        _ => {}
                    }
                }
            }
            if be.client_task.is_some() {
                be.emit(BackendEvent::ClientNotice(
                    "client is already running; stop it first".to_string(),
                ))
                .await;
                return true;
            }
            if let Err(e) = validate_token(token.trim(), "client token") {
                be.emit(BackendEvent::ClientFailed(e.to_string())).await;
                return true;
            }
            let (status_tx, status_rx) = mpsc::channel::<ClientEvent>(CLIENT_STATUS_CAP);
            be.client_ev_rx = Some(status_rx);
            be.client_stopping = false;
            let opts = ClientOptions {
                server,
                token: token.trim().to_string(),
                forwards,
                udp_forwards,
                domains,
                rate_limit_bps,
                config_path: None,
                name,
                file_root,
                desktop,
                enable_shell,
                enable_files,
                clipboard_sync,
                p2p,
                clipboard_backend: None,
                stats: Some(be.client_stats.clone()),
                tls: build_tls_options(&tls, Role::Client, &be.trust_prompts),
            };
            be.client_task = Some(tokio::spawn(async move {
                run_client_with_status(opts, Some(status_tx))
                    .await
                    .map_err(|e| e.to_string())
            }));
        }
        BackendCmd::StopClient => {
            // Reject any client trust prompt first, same as the
            // operator disconnect path.
            be.trust_prompts.cancel_role(Role::Client).await;
            // The client core exposes no graceful-stop handle, so
            // stopping is abort + await confirmation: the UI only
            // flips to "stopped" once the task has really ended
            // (ClientStopped), and a restart before that is
            // refused above instead of racing the old task.
            if let Some(task) = &be.client_task {
                be.client_stopping = true;
                task.abort();
            } else {
                be.emit(BackendEvent::ClientStopped).await;
            }
        }
        BackendCmd::Shutdown => return false,
    }
    true
}

/// Turn the settings snapshot into core TLS options with this
/// role's first-use prompt callback. Both roles share the same
/// settings and the same prompt registry, so connecting both at
/// once asks once.
fn build_tls_options(
    settings: &TlsSettings,
    role: Role,
    registry: &Arc<TrustPromptRegistry>,
) -> ClientTlsOptions {
    ClientTlsOptions {
        fingerprint: settings.fingerprint,
        known_hosts: settings.known_hosts.clone(),
        ca_cert: settings.ca_cert.clone(),
        server_name: settings.server_name.clone(),
        prompt: Some(registry.prompt_callback(role)),
        client_cert: settings.client_cert.clone(),
        client_key: settings.client_key.clone(),
    }
}

/// Run one operator-session call, reporting "not connected" and
/// queue failures as visible error events instead of silence.
async fn session_call<F>(be: &mut Backend, what: &str, call: F)
where
    F: FnOnce(&OperatorSession) -> anyhow::Result<()>,
{
    match &be.session {
        Some(sess) => {
            if let Err(e) = call(sess) {
                be.emit_error(format!("{} failed: {}", what, e)).await;
            }
        }
        None => {
            be.emit_error(format!("{} failed: operator is not connected", what))
                .await;
        }
    }
}

/// Decode one desktop frame to RGB8. Format byte: 0 = PNG,
/// 1 = JPEG (both full frames, explicit limits M16: validated
/// instead of sniffed, dimensions capped at 8192, decoder
/// allocation at 64 MiB), 2 = lossless diff payload reconstructed
/// through `decoder` (pixel-exact; a discarded delta yields
/// [`DecodeOutcome::Skipped`], never a torn picture).
fn decode_frame(
    seq: u32,
    width: u16,
    height: u16,
    format: u8,
    data: &[u8],
    decoder: &std::sync::Mutex<DiffDecoder>,
) -> DecodeOutcome {
    if format == DesktopFormat::Diff as u8 {
        let mut decoder = decoder.lock().unwrap_or_else(|e| e.into_inner());
        return match decoder.apply(seq, width, height, data) {
            Ok(_keyframe) => {
                let rgb = decoder
                    .current_rgb()
                    .expect("applied frame is current")
                    .to_vec();
                DecodeOutcome::Frame(width as u32, height as u32, rgb)
            }
            Err(DiffError::Stale) => DecodeOutcome::Skipped {
                request_keyframe: false,
                last_good_seq: decoder.current_seq().unwrap_or(0),
            },
            Err(_) => DecodeOutcome::Skipped {
                request_keyframe: decoder.should_request_keyframe(),
                last_good_seq: decoder.current_seq().unwrap_or(0),
            },
        };
    }
    // Full-frame mode (including fallback from a client that does
    // not do diff): any diff state is meaningless now.
    decoder.lock().unwrap_or_else(|e| e.into_inner()).reset();
    let image_format = match format {
        0 => image::ImageFormat::Png,
        1 => image::ImageFormat::Jpeg,
        other => return DecodeOutcome::Error(format!("unknown desktop frame format {}", other)),
    };
    if data.is_empty() {
        return DecodeOutcome::Error("empty desktop frame".to_string());
    }
    let mut reader = image::ImageReader::with_format(std::io::Cursor::new(data), image_format);
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(8192);
    limits.max_image_height = Some(8192);
    limits.max_alloc = Some(64 * 1024 * 1024);
    reader.limits(limits);
    let img = match reader.decode() {
        Ok(img) => img,
        Err(e) => return DecodeOutcome::Error(e.to_string()),
    };
    let rgb = match img {
        image::DynamicImage::ImageRgb8(buf) => buf,
        other => other.to_rgb8(),
    };
    let (w, h) = rgb.dimensions();
    if w == 0 || h == 0 {
        return DecodeOutcome::Error("desktop frame has zero size".to_string());
    }
    DecodeOutcome::Frame(w, h, rgb.into_raw())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_rejects_bad_format_byte_and_garbage() {
        let decoder = std::sync::Mutex::new(DiffDecoder::new());
        assert!(matches!(
            decode_frame(0, 8, 8, 7, b"whatever", &decoder),
            DecodeOutcome::Error(_)
        ));
        assert!(matches!(
            decode_frame(0, 8, 8, 1, b"not a jpeg", &decoder),
            DecodeOutcome::Error(_)
        ));
        assert!(matches!(
            decode_frame(0, 8, 8, 0, b"", &decoder),
            DecodeOutcome::Error(_)
        ));
    }

    #[test]
    fn decode_diff_keyframe_delta_and_desync() {
        use yuanqi_shenkong::diff::DiffEncoder;
        let (w, h) = (64u16, 48u16);
        let mut rgb = vec![0u8; w as usize * h as usize * 3];
        for (i, byte) in rgb.iter_mut().enumerate() {
            *byte = (i % 251) as u8;
        }
        let mut enc = DiffEncoder::new();
        let key = enc.encode(0, w, h, &rgb, false).unwrap();
        enc.commit(&key, rgb.clone());
        rgb[0] = 255;
        let delta = enc.encode(1, w, h, &rgb, false).unwrap();
        enc.commit(&delta, rgb.clone());
        let decoder = std::sync::Mutex::new(DiffDecoder::new());
        // Delta before keyframe: skipped, keyframe requested.
        match decode_frame(1, w, h, 2, &delta.payload, &decoder) {
            DecodeOutcome::Skipped {
                request_keyframe, ..
            } => assert!(request_keyframe),
            _ => panic!("delta before keyframe must be skipped"),
        }
        match decode_frame(0, w, h, 2, &key.payload, &decoder) {
            DecodeOutcome::Frame(fw, fh, pixels) => {
                assert_eq!((fw, fh), (64, 48));
                assert_eq!(pixels.len(), rgb.len());
                assert_eq!(pixels[0], 0);
            }
            _ => panic!("keyframe must decode"),
        }
        match decode_frame(1, w, h, 2, &delta.payload, &decoder) {
            DecodeOutcome::Frame(_, _, pixels) => assert_eq!(pixels, rgb),
            _ => panic!("delta must reconstruct pixel-exact"),
        }
    }

    #[test]
    fn cmd_debug_never_shows_token_or_command() {
        let cmd = BackendCmd::ConnectOperator {
            server: "example.invalid:7000".to_string(),
            p2p: false,
            token: "super-secret-token-value".to_string(),
            tls: TlsSettings {
                fingerprint: None,
                ca_cert: None,
                server_name: None,
                known_hosts: None,
                client_cert: None,
                client_key: None,
            },
        };
        assert!(!format!("{:?}", cmd).contains("super-secret"));
        let cmd = BackendCmd::RunShell {
            client_id: 1,
            shell: "sh".to_string(),
            command: "echo hunter2-secret".to_string(),
            timeout_secs: 60,
        };
        assert!(!format!("{:?}", cmd).contains("hunter2"));
    }
}
