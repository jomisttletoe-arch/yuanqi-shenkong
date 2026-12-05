//! The egui application: connection panel, clients list, and the
//! Shell / Files / Desktop tabs. All network work happens in the
//! backend thread (`backend.rs`); this file only renders state and
//! turns user actions into [`BackendCmd`]s.
//!
//! State discipline (H9/H11/M17): the desktop session, shell run,
//! file listing and transfer are all bound to the client they were
//! started for. Switching or losing the selected client stops the
//! desktop session, releases any held remote keys/buttons, and
//! clears shell/file/transfer state, so input can never land on
//! the wrong machine. Requests are correlated by id (bound when
//! the first answer arrives; list requests are serialised), stale
//! answers are dropped, and every pending request has a deadline.
//! Remote strings are length-capped and stripped of control
//! characters before rendering (L8/M18), retained text is capped
//! by bytes, and long lists render virtualised.

use crate::backend::{BackendCmd, BackendEvent, BackendHandle};
use crate::config::{parse_tls_fingerprint, GuiConfig, LoadedConfig, ProfileStore};
use crate::theme;
use crate::tls_ui::{
    effective_known_hosts_path, forget_saved_pin, parse_mismatch, saved_pin, short_fingerprint,
    trust_method_label, MismatchInfo, MismatchKind, Role, TrustPromptInfo, TRUST_PROMPT_TIMEOUT,
};
use crate::traffic::TrafficView;
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::mpsc as std_mpsc;
use std::time::{Duration, Instant};
use yuanqi_shenkong::client::ClientEvent;
use yuanqi_shenkong::config::{generate_token, validate_token, DomainForward, Forward};
use yuanqi_shenkong::conncode::{CodeRole, ConnectionCode};
use yuanqi_shenkong::desktop::{DesktopConfig, DesktopFormat, MonitorSelection};
use yuanqi_shenkong::protocol::{ClientInfo, FileEntry, ForwardKind, MonitorInfo};
use yuanqi_shenkong::session::SessionEvent;
use yuanqi_shenkong::tls::{Fingerprint, TlsConnectionInfo};

const SHELL_TEXT_CAP: usize = 1024 * 1024; // 1 MiB retained shell output
const SHELL_LINE_CAP: usize = 2048; // chars per retained line
const LOG_BYTES_CAP: usize = 64 * 1024;
const LOG_LINE_CAP: usize = 512;
const FILE_ENTRIES_CAP: usize = 10_000;
const CLIENTS_CAP: usize = 1024;
const DRAIN_TIME_BUDGET: Duration = Duration::from_millis(8);
const DRAIN_BYTES_BUDGET: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tab {
    Shell,
    Files,
    Desktop,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OperatorState {
    Disconnected,
    Connecting { since: Instant },
    Connected,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ClientState {
    Stopped,
    /// Task alive but not authenticated (connecting/reconnecting).
    Starting,
    /// Authenticated; forwards registered.
    Running,
    Stopping {
        since: Instant,
    },
    /// Task ended with an error (e.g. a fatal TLS trust failure).
    /// Distinct from Stopped so a refused connection never looks
    /// like it is still reconnecting; Start works from here.
    Failed,
}

/// Fingerprint-mismatch explanation modal contents. There is no
/// "connect anyway" action by design; the only button is close.
struct MismatchModal {
    role: Role,
    server: String,
    info: MismatchInfo,
}

struct PendingShell {
    client_id: u32,
    deadline: Instant,
}

struct PendingList {
    client_id: u32,
    /// Path the request was for (correlation record; the user may
    /// have edited the path field since).
    #[allow(dead_code)]
    path: String,
    deadline: Instant,
    /// Selection moved on; drop the answer when it arrives.
    cancelled: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TransferKind {
    Download,
    Upload,
}

struct PendingTransfer {
    kind: TransferKind,
    client_id: u32,
    /// Remote directory the transfer belongs to (upload refresh
    /// only fires when the user is still looking at it).
    dir: String,
    request_id: Option<u32>,
    last_progress: Instant,
}

struct PendingDesktop {
    client_id: u32,
    deadline: Instant,
}

/// A native file dialog running on its own thread (L7: rfd dialogs
/// must not freeze the UI/event drain). The snapshot is verified
/// again when the user picks a path.
enum DialogRequest {
    Download {
        client_id: u32,
        remote: String,
        size: u64,
    },
    Upload {
        client_id: u32,
        dir: String,
    },
    /// Pick a PEM file for the TLS settings (CA bundle or mTLS
    /// client certificate/key).
    TlsFile(TlsFileKind),
}

/// Which TLS settings field a file picker is filling.
#[derive(Clone, Copy, PartialEq)]
enum TlsFileKind {
    CaCert,
    ClientCert,
    ClientKey,
}

/// One queued discrete desktop-input event (see `pending_input`).
#[derive(Clone, Copy)]
struct PendingInput {
    session_id: u32,
    kind: u8,
    x: u16,
    y: u16,
    key: u32,
    pressed: u8,
}

impl PendingInput {
    fn to_cmd(self) -> BackendCmd {
        BackendCmd::DesktopInput {
            session_id: self.session_id,
            kind: self.kind,
            x: self.x,
            y: self.y,
            key: self.key,
            pressed: self.pressed,
        }
    }
}

pub struct GuiApp {
    backend: BackendHandle,
    backend_dead: bool,
    cfg: GuiConfig,
    /// All configuration profiles; `cfg` is the active one's
    /// working copy, folded back on save/switch.
    profiles: ProfileStore,
    profile_name_edit: String,
    profile_status: String,
    unknown_keys: toml::Table,
    config_warning: Option<String>,
    config_save_blocked: bool,
    cfg_saved: GuiConfig,
    cfg_prev: GuiConfig,
    cfg_last_edit: Option<Instant>,
    save_status: String,
    save_failed: bool,

    operator_state: OperatorState,
    operator_status: String,
    client_state: ClientState,
    client_status: String,
    /// TLS details of the live operator / client connection.
    operator_tls: Option<TlsConnectionInfo>,
    client_tls: Option<TlsConnectionInfo>,
    /// Server snapshots taken at Connect / Start click time, so
    /// modals name the server that was actually contacted even if
    /// the field is edited afterwards.
    operator_server: String,
    client_server: String,
    /// Presented first-use trust prompt (modal), if any.
    trust_prompt: Option<TrustPromptInfo>,
    trust_prompt_shown_at: Option<Instant>,
    /// Highest prompt id already closed; stale refresh events for
    /// it (or older) are ignored.
    trust_prompt_closed_max: u64,
    mismatch_modal: Option<MismatchModal>,
    forget_confirm: bool,
    /// Saved known-hosts pin for the current server field, and the
    /// (server, known-hosts field) it was read for.
    saved_pin: Option<Result<Option<Fingerprint>, String>>,
    saved_pin_key: Option<(String, String)>,
    tls_status: String,
    tls_status_error: bool,
    /// Which modal already had keyboard focus cleared once, so
    /// Enter can never land on a default trust button.
    focus_cleared_modal: String,

    new_forward: String,
    new_udp_forward: String,
    new_http_domain: String,
    new_https_domain: String,
    clients: Vec<ClientInfo>,
    selected_client: Option<u32>,
    last_refresh: Option<Instant>,

    tab: Tab,

    shell_input: String,
    shell_timeout_secs: u32,
    shell_lines: VecDeque<(bool, String)>,
    shell_bytes: usize,
    shell_exit: Option<String>,
    shell_running: bool,
    shell_session: Option<u32>,
    pending_shell: Option<PendingShell>,
    shell_cancelling: bool,

    file_path: String,
    file_entries: Vec<FileEntry>,
    file_error: String,
    selected_entry: Option<usize>,
    pending_list: Option<PendingList>,
    queued_list: Option<(u32, String)>,
    transfer_status: String,
    transfer_progress: Option<(u64, u64)>,
    pending_transfer: Option<PendingTransfer>,
    dialog: Option<(DialogRequest, std_mpsc::Receiver<Option<PathBuf>>)>,

    desktop_session: Option<u32>,
    desktop_client: Option<u32>,
    pending_desktop: Option<PendingDesktop>,
    /// A start was abandoned (switch/timeout); if DesktopStarted
    /// still arrives, stop that session immediately.
    desktop_start_cancelled: bool,
    desktop_claimed_size: Option<(u32, u32)>,
    desktop_size: Option<(u32, u32)>,
    desktop_texture: Option<egui::TextureHandle>,
    /// Remote cursor in frame coordinates (DesktopCursor sync;
    /// capture excludes the sprite, we draw it locally).
    desktop_cursor: Option<(u16, u16, bool)>,
    desktop_frames: u64,
    desktop_error: String,
    desktop_focused: bool,
    /// Displays of the selected client (multi-monitor selector),
    /// the client they belong to, and the current selection.
    /// Default is all displays stitched; a single-display choice
    /// is applied to a running session at once and re-applied
    /// after the next start.
    desktop_monitors: Vec<MonitorInfo>,
    desktop_monitors_client: Option<u32>,
    desktop_monitors_pending: bool,
    desktop_monitor_selection: MonitorSelection,
    desktop_monitor_status: String,
    /// Operator clipboard sync switch (default off, not
    /// persisted) and its status line.
    clipboard_on: bool,
    clipboard_status: String,
    /// Clients with a live P2P direct link: client_id -> peer
    /// address. Absent = relay. Plus the latest status lines
    /// for both roles (also pushed to the log column).
    p2p_direct: HashMap<u32, String>,
    p2p_status: String,
    client_p2p_status: String,
    window_focused: bool,
    desktop_last_pos: Option<(u16, u16)>,
    desktop_last_move_sent: Option<Instant>,
    pressed_keys: HashSet<u32>,
    pressed_buttons: HashSet<u32>,
    /// Discrete desktop input (key/button press+release) that did
    /// not fit the backend command channel yet. Releases must
    /// never be dropped — a lost release sticks the key/button on
    /// the remote — so they (and presses behind them, to keep
    /// order) queue here and flush on later frames. Mouse moves
    /// are still droppable.
    pending_input: VecDeque<PendingInput>,
    /// Tab/Escape/arrow events extracted before egui focus
    /// traversal can consume them; replayed into the desktop.
    stashed_keys: Vec<egui::Event>,

    log: VecDeque<String>,
    log_bytes: usize,

    /// Static branding texture (window icon artwork), also the
    /// fallback when the animated logo cannot be decoded.
    logo_texture: Option<egui::TextureHandle>,
    /// Looping animated logo for the top bar, when it decoded.
    logo_anim: Option<AnimatedLogo>,
    /// Live traffic graph state (fed by 1 Hz backend samples).
    traffic: TrafficView,
    /// Frames drawn so far; the first few (and every viewport
    /// size change) are logged to gui.log so a blank-window
    /// report can tell "never drew" from "drew but did not
    /// present" without a console.
    frame_count: u64,
    last_logged_rect: Option<egui::Rect>,
}

impl GuiApp {
    pub fn new(cc: &eframe::CreationContext<'_>, loaded: LoadedConfig) -> Self {
        crate::log_line("app: installing CJK font");
        install_cjk_font(&cc.egui_ctx);
        theme::apply(&cc.egui_ctx);
        crate::log_line("app: loading logo textures");
        let logo_texture = load_logo_texture(&cc.egui_ctx);
        let logo_anim = load_animated_logo(&cc.egui_ctx);
        crate::log_line(&format!(
            "app: logo static={} anim_frames={}",
            logo_texture.is_some(),
            logo_anim.as_ref().map(|a| a.frames.len()).unwrap_or(0)
        ));
        let mut cfg = loaded.config;
        // First run (no code, no token anywhere): generate the
        // 32-char token for the user instead of asking them to
        // invent one. It is saved to the active profile below, so
        // reopening loads it again; copy it to the server's
        // --token, or paste a server connection code instead
        // (which replaces it). Regenerate/copy buttons live in
        // the connection card's Advanced section.
        let auto_generated = cfg.connection_code.trim().is_empty()
            && cfg.token.trim().is_empty()
            && cfg.operator_token.trim().is_empty()
            && match generate_token() {
                Ok(token) => {
                    cfg.token = token;
                    true
                }
                Err(_) => false,
            };
        let profiles = loaded.profiles;
        let profile_name_edit = profiles.active_name().to_string();
        let mut app = GuiApp {
            profiles,
            profile_name_edit,
            profile_status: String::new(),
            backend: crate::backend::spawn_backend(cc.egui_ctx.clone()),
            backend_dead: false,
            cfg_saved: cfg.clone(),
            cfg_prev: cfg.clone(),
            cfg,
            unknown_keys: loaded.unknown,
            config_warning: loaded.warning,
            config_save_blocked: loaded.save_blocked,
            cfg_last_edit: None,
            save_status: String::new(),
            save_failed: false,
            operator_state: OperatorState::Disconnected,
            operator_status: "not connected".to_string(),
            client_state: ClientState::Stopped,
            client_status: "client not running".to_string(),
            operator_tls: None,
            client_tls: None,
            operator_server: String::new(),
            client_server: String::new(),
            trust_prompt: None,
            trust_prompt_shown_at: None,
            trust_prompt_closed_max: 0,
            mismatch_modal: None,
            forget_confirm: false,
            saved_pin: None,
            saved_pin_key: None,
            tls_status: String::new(),
            tls_status_error: false,
            focus_cleared_modal: String::new(),
            new_forward: String::new(),
            new_udp_forward: String::new(),
            new_http_domain: String::new(),
            new_https_domain: String::new(),
            clients: Vec::new(),
            selected_client: None,
            last_refresh: None,
            tab: Tab::Shell,
            shell_input: String::new(),
            shell_timeout_secs: 60,
            shell_lines: VecDeque::new(),
            shell_bytes: 0,
            shell_exit: None,
            shell_running: false,
            shell_session: None,
            pending_shell: None,
            shell_cancelling: false,
            file_path: ".".to_string(),
            file_entries: Vec::new(),
            file_error: String::new(),
            selected_entry: None,
            pending_list: None,
            queued_list: None,
            transfer_status: String::new(),
            transfer_progress: None,
            pending_transfer: None,
            dialog: None,
            desktop_session: None,
            desktop_client: None,
            pending_desktop: None,
            desktop_start_cancelled: false,
            desktop_claimed_size: None,
            desktop_size: None,
            desktop_texture: None,
            desktop_cursor: None,
            desktop_frames: 0,
            desktop_error: String::new(),
            desktop_focused: false,
            desktop_monitors: Vec::new(),
            desktop_monitors_client: None,
            desktop_monitors_pending: false,
            desktop_monitor_selection: MonitorSelection::All,
            desktop_monitor_status: String::new(),
            clipboard_on: false,
            clipboard_status: String::new(),
            p2p_direct: HashMap::new(),
            p2p_status: String::new(),
            client_p2p_status: String::new(),
            window_focused: true,
            desktop_last_pos: None,
            desktop_last_move_sent: None,
            pressed_keys: HashSet::new(),
            pressed_buttons: HashSet::new(),
            pending_input: VecDeque::new(),
            stashed_keys: Vec::new(),
            log: VecDeque::new(),
            log_bytes: 0,
            logo_texture,
            logo_anim,
            traffic: TrafficView::default(),
            frame_count: 0,
            last_logged_rect: None,
        };
        if auto_generated {
            app.save_status =
                "已自动生成 32 位 token 并保存到档案；复制到服务端 --token，或粘贴服务端连接码代替。\
                 Generated a 32-char token and saved it to the profile."
                    .to_string();
            if !app.config_save_blocked {
                app.do_save();
            }
        }
        app
    }

    fn operator_connected(&self) -> bool {
        self.operator_state == OperatorState::Connected
    }

    /// Append one line to the in-memory log column. The log is a
    /// bounded ring buffer (64 KiB) that is never written to
    /// disk; it exists so connection/auth/fingerprint/error
    /// events can be reviewed and copied for troubleshooting.
    /// Callers must never pass tokens, passwords, clipboard text
    /// or other secrets — events and byte counts only.
    fn push_log(&mut self, line: String) {
        let line = format!("[{}] {}", log_timestamp(), sanitize(&line, LOG_LINE_CAP));
        self.log_bytes += line.len();
        self.log.push_back(line);
        while self.log_bytes > LOG_BYTES_CAP {
            match self.log.pop_front() {
                Some(old) => self.log_bytes -= old.len(),
                None => break,
            }
        }
    }

    fn clear_log(&mut self) {
        self.log.clear();
        self.log_bytes = 0;
    }

    fn log_text(&self) -> String {
        self.log.iter().cloned().collect::<Vec<_>>().join("\n")
    }

    /// Queue a command; false (with visible feedback) when the
    /// backend is gone or its bounded queue is full (M20/C1).
    fn send(&mut self, cmd: BackendCmd) -> bool {
        if self.backend_dead {
            return false;
        }
        // Queued key/button releases enter the channel before any
        // later command (StopDesktop, Disconnect, ...), never after.
        self.flush_pending_input();
        match self.backend.cmd_tx.try_send(cmd) {
            Ok(()) => true,
            Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                self.push_log("backend busy: command dropped, try again".to_string());
                false
            }
            Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                self.on_backend_dead();
                false
            }
        }
    }

    /// Desktop input is high-rate: mouse moves drop when the
    /// backend queue is full (the next move supersedes them), but
    /// discrete key/button events — above all releases, whose loss
    /// sticks the key/button on the remote — queue in
    /// `pending_input` and flush in order on later frames.
    fn send_input(&mut self, cmd: BackendCmd) {
        if self.backend_dead {
            return;
        }
        let BackendCmd::DesktopInput {
            session_id,
            kind,
            x,
            y,
            key,
            pressed,
        } = cmd
        else {
            let _ = self.send(cmd);
            return;
        };
        let ev = PendingInput {
            session_id,
            kind,
            x,
            y,
            key,
            pressed,
        };
        self.flush_pending_input();
        if self.backend_dead {
            return;
        }
        if !self.pending_input.is_empty() {
            // Preserve order behind the backlog; moves drop.
            if kind != 0 {
                self.queue_pending_input(ev);
            }
            return;
        }
        match self.backend.cmd_tx.try_send(ev.to_cmd()) {
            Ok(()) => {}
            Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                if kind != 0 {
                    self.queue_pending_input(ev);
                }
            }
            Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                self.on_backend_dead();
            }
        }
    }

    fn queue_pending_input(&mut self, ev: PendingInput) {
        // Duplicate releases collapse (bounded by distinct keys /
        // buttons); presses keep their order and count.
        if ev.pressed == 0
            && self.pending_input.iter().any(|p| {
                p.session_id == ev.session_id
                    && p.kind == ev.kind
                    && p.key == ev.key
                    && p.pressed == 0
            })
        {
            return;
        }
        const PENDING_INPUT_CAP: usize = 1024;
        if self.pending_input.len() >= PENDING_INPUT_CAP {
            // Shed the oldest press first; a release is only ever
            // shed when the queue is nothing but (deduped)
            // releases, which cannot reach the cap in practice.
            if let Some(pos) = self.pending_input.iter().position(|p| p.pressed != 0) {
                self.pending_input.remove(pos);
            } else if ev.pressed != 0 {
                return;
            }
        }
        self.pending_input.push_back(ev);
    }

    /// Flush queued discrete input into the backend channel, in
    /// order, as far as it currently fits.
    fn flush_pending_input(&mut self) {
        while let Some(ev) = self.pending_input.front().copied() {
            match self.backend.cmd_tx.try_send(ev.to_cmd()) {
                Ok(()) => {
                    self.pending_input.pop_front();
                }
                Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => break,
                Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                    self.pending_input.clear();
                    self.on_backend_dead();
                    break;
                }
            }
        }
    }

    fn on_backend_dead(&mut self) {
        if self.backend_dead {
            return;
        }
        self.backend_dead = true;
        self.pending_input.clear();
        self.operator_state = OperatorState::Disconnected;
        self.operator_status = "backend died".to_string();
        self.client_state = ClientState::Stopped;
        self.client_status = "backend died".to_string();
        self.operator_tls = None;
        self.client_tls = None;
        self.trust_prompt = None;
        self.trust_prompt_shown_at = None;
        self.reset_target_state(false);
        self.clients.clear();
        self.selected_client = None;
        self.push_log("backend thread died; restart the GUI".to_string());
    }

    // -- settings persistence (debounced, with feedback) -------------

    fn check_config_dirty(&mut self) {
        if self.cfg != self.cfg_prev {
            self.cfg_prev = self.cfg.clone();
            self.cfg_last_edit = Some(Instant::now());
        }
        let due = match self.cfg_last_edit {
            Some(t) => t.elapsed() > Duration::from_millis(800),
            None => false,
        };
        if due && self.cfg != self.cfg_saved {
            self.cfg_last_edit = None;
            if self.config_save_blocked {
                self.save_status =
                    "settings not saved: original config file is being preserved".to_string();
                self.save_failed = true;
                self.cfg_saved = self.cfg.clone();
            } else {
                self.do_save();
            }
        }
    }

    fn do_save(&mut self) {
        self.profiles.update_active(&self.cfg);
        match self.profiles.save(&self.unknown_keys) {
            Ok(()) => {
                self.cfg_saved = self.cfg.clone();
                self.save_status = "settings saved".to_string();
                self.save_failed = false;
            }
            Err(e) => {
                self.save_status = format!("cannot save settings: {}", e);
                self.save_failed = true;
            }
        }
    }

    fn save_now(&mut self) {
        if !self.config_save_blocked && self.cfg != self.cfg_saved {
            self.cfg_last_edit = None;
            self.do_save();
        }
    }

    /// Switch the working copy to profile `index`: fold current
    /// edits into the old slot, disconnect both roles (credentials
    /// must never mix across profiles), load the new settings,
    /// persist. The user reconnects with one click afterwards.
    fn switch_profile(&mut self, index: usize) {
        if index == self.profiles.active_index() {
            return;
        }
        self.profiles.update_active(&self.cfg);
        if let Err(e) = self.profiles.switch(index) {
            self.profile_status = e;
            return;
        }
        self.disconnect_operator();
        self.stop_client();
        self.cfg = self.profiles.active_config().clone();
        self.cfg_saved = self.cfg.clone();
        self.cfg_prev = self.cfg.clone();
        self.cfg_last_edit = None;
        self.saved_pin_key = None;
        self.profile_name_edit = self.profiles.active_name().to_string();
        self.profile_status = format!(
            "已切换到档案「{}」，点连接即可用这个档案连接",
            self.profiles.active_name()
        );
        self.push_log(format!(
            "switched to profile {}",
            self.profiles.active_name()
        ));
        if !self.config_save_blocked {
            self.do_save();
        }
    }

    fn add_profile(&mut self) {
        let name = self.profile_name_edit.trim().to_string();
        self.profiles.update_active(&self.cfg);
        match self.profiles.add(&name, self.cfg.clone()) {
            Ok(index) => {
                self.profile_status = format!("已新增档案「{}」", name);
                self.switch_profile(index);
            }
            Err(e) => self.profile_status = e,
        }
    }

    fn rename_profile(&mut self) {
        let index = self.profiles.active_index();
        match self.profiles.rename(index, &self.profile_name_edit) {
            Ok(()) => {
                self.profile_name_edit = self.profiles.active_name().to_string();
                self.profile_status = format!("档案已改名为「{}」", self.profiles.active_name());
                if !self.config_save_blocked {
                    self.do_save();
                }
            }
            Err(e) => self.profile_status = e,
        }
    }

    fn delete_profile(&mut self) {
        let index = self.profiles.active_index();
        let name = self.profiles.active_name().to_string();
        self.profiles.update_active(&self.cfg);
        match self.profiles.delete(index) {
            Ok(()) => {
                self.disconnect_operator();
                self.stop_client();
                self.cfg = self.profiles.active_config().clone();
                self.cfg_saved = self.cfg.clone();
                self.cfg_prev = self.cfg.clone();
                self.cfg_last_edit = None;
                self.saved_pin_key = None;
                self.profile_name_edit = self.profiles.active_name().to_string();
                self.profile_status = format!(
                    "已删除档案「{}」，当前档案「{}」",
                    name,
                    self.profiles.active_name()
                );
                self.push_log(format!("deleted profile {}", name));
                if !self.config_save_blocked {
                    self.do_save();
                }
            }
            Err(e) => self.profile_status = e,
        }
    }

    fn selected_client_name(&self) -> String {
        self.clients
            .iter()
            .find(|c| Some(c.id) == self.selected_client)
            .map(|c| format!("{} (id {})", sanitize(&c.name, 128), c.id))
            .unwrap_or_else(|| "none".to_string())
    }

    // -- state reset --------------------------------------------------

    /// Clear everything bound to the selected client: desktop
    /// session, shell run, file listing, transfer. With
    /// `stop_remote`, a live desktop session is stopped on the
    /// client first. Held remote keys/buttons are released.
    fn reset_target_state(&mut self, stop_remote: bool) {
        self.release_all_input();
        if self.clipboard_on {
            self.clipboard_on = false;
            self.clipboard_status.clear();
            if stop_remote {
                if let Some(client_id) = self.selected_client {
                    self.send(BackendCmd::SetClipboardSync {
                        client_id,
                        enabled: false,
                    });
                }
            }
        }
        if let Some(session_id) = self.desktop_session.take() {
            if stop_remote {
                self.send(BackendCmd::StopDesktop { session_id });
            }
        }
        if self.pending_desktop.take().is_some() {
            self.desktop_start_cancelled = true;
        }
        self.desktop_client = None;
        self.desktop_claimed_size = None;
        self.desktop_size = None;
        self.desktop_texture = None;
        self.desktop_frames = 0;
        self.desktop_error.clear();
        self.desktop_focused = false;
        self.desktop_last_pos = None;
        self.desktop_monitors.clear();
        self.desktop_monitors_client = None;
        self.desktop_monitors_pending = false;
        self.desktop_monitor_selection = MonitorSelection::All;
        self.desktop_monitor_status.clear();

        self.shell_running = false;
        self.shell_session = None;
        self.pending_shell = None;
        self.shell_cancelling = false;
        self.shell_lines.clear();
        self.shell_bytes = 0;
        self.shell_exit = None;

        self.file_entries.clear();
        self.file_error.clear();
        self.selected_entry = None;
        if let Some(pending) = &mut self.pending_list {
            pending.cancelled = true;
        }
        self.queued_list = None;
        self.pending_transfer = None;
        self.transfer_progress = None;
        self.transfer_status.clear();
        self.dialog = None;
    }

    fn reset_operator_state(&mut self, stop_remote: bool) {
        self.reset_target_state(stop_remote);
        self.p2p_direct.clear();
        self.p2p_status.clear();
        self.clients.clear();
        self.selected_client = None;
        self.last_refresh = None;
    }

    // -- actions -------------------------------------------------------

    fn connect_operator(&mut self) {
        if self.operator_state != OperatorState::Disconnected {
            return;
        }
        if let Err(e) = self.cfg.apply_connection_code(Some(true)) {
            self.operator_status = e;
            return;
        }
        if let Err(e) = validate_server_addr(self.cfg.server.trim()) {
            self.operator_status = e;
            return;
        }
        let token = self.cfg.effective_operator_token().to_string();
        if let Err(e) = validate_token(&token, "operator token") {
            self.operator_status = e.to_string();
            return;
        }
        let tls = match self.cfg.tls_settings() {
            Ok(tls) => tls,
            Err(e) => {
                self.operator_status = e;
                return;
            }
        };
        self.save_now();
        self.operator_tls = None;
        self.operator_server = self.cfg.server.trim().to_string();
        self.operator_status = format!("connecting to {} …", self.cfg.server.trim());
        if self.send(BackendCmd::ConnectOperator {
            server: self.cfg.server.trim().to_string(),
            token,
            p2p: self.cfg.p2p_operator_enabled,
            tls,
        }) {
            self.operator_state = OperatorState::Connecting {
                since: Instant::now(),
            };
        } else {
            self.operator_status = "backend unavailable".to_string();
        }
    }

    fn disconnect_operator(&mut self) {
        self.drop_role_from_prompt(Role::Operator);
        self.operator_tls = None;
        match self.operator_state {
            OperatorState::Connecting { .. } => {
                self.send(BackendCmd::DisconnectOperator);
                self.operator_state = OperatorState::Disconnected;
                self.operator_status = "connect cancelled".to_string();
            }
            OperatorState::Connected => {
                self.reset_operator_state(true);
                self.send(BackendCmd::DisconnectOperator);
                self.operator_state = OperatorState::Disconnected;
                self.operator_status = "disconnected".to_string();
            }
            OperatorState::Disconnected => {}
        }
    }

    fn start_client(&mut self) {
        if !matches!(
            self.client_state,
            ClientState::Stopped | ClientState::Failed
        ) {
            return;
        }
        if let Err(e) = self.cfg.apply_connection_code(Some(false)) {
            self.client_status = e;
            return;
        }
        if let Err(e) = validate_server_addr(self.cfg.server.trim()) {
            self.client_status = e;
            return;
        }
        let token = self.cfg.client_token().to_string();
        if let Err(e) = validate_token(&token, "client token") {
            self.client_status = e.to_string();
            return;
        }
        if self.cfg.client_name.trim().is_empty() {
            self.client_status = "client name must not be empty".to_string();
            return;
        }
        let file_root = PathBuf::from(self.cfg.file_root.trim());
        if file_root.is_file() {
            self.client_status = format!(
                "file root {} is a file, not a directory",
                absolute_display(&file_root)
            );
            return;
        }
        let mut forwards = Vec::new();
        for spec in &self.cfg.forwards {
            match Forward::parse(spec) {
                Ok(f) => forwards.push(f),
                Err(e) => {
                    self.client_status = format!("bad forward {:?}: {}", spec, e);
                    return;
                }
            }
        }
        let mut udp_forwards = Vec::new();
        for spec in &self.cfg.udp_forwards {
            match Forward::parse(spec) {
                Ok(f) => udp_forwards.push(f),
                Err(e) => {
                    self.client_status = format!("bad udp forward {:?}: {}", spec, e);
                    return;
                }
            }
        }
        let mut domains = Vec::new();
        for spec in &self.cfg.http_domains {
            match DomainForward::parse(spec, ForwardKind::HttpDomain) {
                Ok(d) => domains.push(d),
                Err(e) => {
                    self.client_status = format!("bad http domain {:?}: {}", spec, e);
                    return;
                }
            }
        }
        for spec in &self.cfg.https_domains {
            match DomainForward::parse(spec, ForwardKind::HttpsDomain) {
                Ok(d) => domains.push(d),
                Err(e) => {
                    self.client_status = format!("bad https domain {:?}: {}", spec, e);
                    return;
                }
            }
        }
        let rate_limit_bps = {
            let text = self.cfg.rate_limit_bps.trim();
            if text.is_empty() {
                0
            } else {
                match text.parse::<u64>() {
                    Ok(v) => v,
                    Err(_) => {
                        self.client_status =
                            "限速必须是字节/秒的整数（留空或0=不限） rate limit must be bytes/second (empty or 0 = unlimited)"
                                .to_string();
                        return;
                    }
                }
            }
        };
        let desktop = if self.cfg.desktop_enabled {
            match DesktopFormat::parse(self.cfg.desktop_format.trim()) {
                Some(fmt) => Some(DesktopConfig::new(
                    self.cfg.desktop_fps,
                    self.cfg.desktop_quality,
                    fmt,
                )),
                None => {
                    self.client_status = format!(
                        "bad desktop format {:?} (use diff, jpeg or png)",
                        self.cfg.desktop_format
                    );
                    return;
                }
            }
        } else {
            None
        };
        let tls = match self.cfg.tls_settings() {
            Ok(tls) => tls,
            Err(e) => {
                self.client_status = e;
                return;
            }
        };
        self.save_now();
        self.client_tls = None;
        self.client_server = self.cfg.server.trim().to_string();
        self.client_status = format!("starting client → {} …", self.cfg.server.trim());
        if self.send(BackendCmd::StartClient {
            server: self.cfg.server.trim().to_string(),
            token,
            forwards,
            udp_forwards,
            domains,
            rate_limit_bps,
            name: self.cfg.client_name.trim().to_string(),
            file_root,
            desktop,
            enable_shell: self.cfg.shell_enabled,
            enable_files: self.cfg.files_enabled,
            clipboard_sync: self.cfg.clipboard_enabled,
            p2p: self.cfg.p2p_client_enabled,
            tls,
        }) {
            self.client_state = ClientState::Starting;
        } else {
            self.client_status = "backend unavailable".to_string();
        }
    }

    fn stop_client(&mut self) {
        if matches!(
            self.client_state,
            ClientState::Stopped | ClientState::Failed
        ) {
            return;
        }
        self.drop_role_from_prompt(Role::Client);
        self.client_tls = None;
        self.client_state = ClientState::Stopping {
            since: Instant::now(),
        };
        self.client_status = "stopping client …".to_string();
        self.send(BackendCmd::StopClient);
    }

    // -- TLS trust prompt / saved pin --------------------------------

    /// Locally remove one role from the open trust modal when its
    /// connection is cancelled; the backend registry does the
    /// authoritative reject and confirms with an event.
    fn drop_role_from_prompt(&mut self, role: Role) {
        if let Some(info) = &mut self.trust_prompt {
            if info.roles.contains(&role) {
                info.roles.retain(|r| *r != role);
                if info.roles.is_empty() {
                    self.trust_prompt_closed_max = self.trust_prompt_closed_max.max(info.id);
                    self.trust_prompt = None;
                    self.trust_prompt_shown_at = None;
                }
            }
        }
    }

    /// Answer the presented trust modal. The modal only closes
    /// once the decision is really queued to the backend.
    fn decide_trust_prompt(&mut self, trust: bool) {
        let Some(info) = self.trust_prompt.clone() else {
            return;
        };
        if self.send(BackendCmd::TrustDecision { id: info.id, trust }) {
            self.trust_prompt_closed_max = self.trust_prompt_closed_max.max(info.id);
            self.trust_prompt = None;
            self.trust_prompt_shown_at = None;
            for role in &info.roles {
                match role {
                    Role::Operator => {
                        self.operator_status = if trust {
                            "已信任服务器指纹，正在连接…".to_string()
                        } else {
                            "已取消信任，连接已拒绝（未发送 token）".to_string()
                        };
                    }
                    Role::Client => {
                        self.client_status = if trust {
                            "已信任服务器指纹，正在连接…".to_string()
                        } else {
                            "已取消信任，连接已拒绝（未发送 token）".to_string()
                        };
                    }
                }
            }
            self.push_log(if trust {
                format!("TLS fingerprint trusted for {}", info.server)
            } else {
                format!("TLS fingerprint rejected for {}", info.server)
            });
            // A trusted pin is stored by the core before it
            // reconnects; re-read the saved pin once connected
            // (and right away, in case it already landed).
            self.saved_pin_key = None;
        }
    }

    /// Show the mismatch explanation modal (deduplicated: the
    /// client path reports the same failure twice, as a session
    /// error and then as the task ending).
    fn show_mismatch(&mut self, role: Role, server: &str, message: &str) {
        let Some(info) = parse_mismatch(message) else {
            return;
        };
        if let Some(existing) = &self.mismatch_modal {
            if existing.role == role && existing.info == info {
                return;
            }
        }
        self.mismatch_modal = Some(MismatchModal {
            role,
            server: if server.is_empty() {
                self.cfg.server.trim().to_string()
            } else {
                server.to_string()
            },
            info,
        });
        self.push_log(format!(
            "TLS fingerprint mismatch for {} ({}): connection refused, no token sent",
            server,
            role.label_en()
        ));
    }

    /// Re-read the saved known-hosts pin for the server field when
    /// it (or the known-hosts path field) changed, debounced while
    /// typing, or immediately when `force` (connect / disconnect /
    /// forget / prompt decided).
    fn refresh_saved_pin(&mut self, force: bool) {
        let key = (
            self.cfg.server.trim().to_string(),
            self.cfg.tls_known_hosts.trim().to_string(),
        );
        if !force && self.saved_pin_key.as_ref() == Some(&key) {
            return;
        }
        if !force {
            if let Some(edited) = self.cfg_last_edit {
                if edited.elapsed() < Duration::from_millis(400) {
                    return; // still typing; retry on a later frame
                }
            }
        }
        self.saved_pin = Some(if validate_server_addr(&key.0).is_err() {
            Err("服务器地址填完整（host:port）后，这里会显示已保存的指纹".to_string())
        } else {
            let path = if key.1.is_empty() {
                None
            } else {
                Some(std::path::Path::new(&key.1))
            };
            saved_pin(&key.0, path)
        });
        self.saved_pin_key = Some(key);
    }

    /// Forget the saved pin exactly as displayed (server and
    /// known-hosts path from when it was read), via the core
    /// helper. Errors are shown, never swallowed.
    fn forget_saved_pin_now(&mut self) {
        self.forget_confirm = false;
        let Some((server, known_hosts)) = self.saved_pin_key.clone() else {
            return;
        };
        let path = if known_hosts.is_empty() {
            None
        } else {
            Some(std::path::Path::new(&known_hosts))
        };
        match forget_saved_pin(&server, path) {
            Ok(true) => {
                self.tls_status = format!(
                    "已忘记 {} 的已保存指纹；下次连接会像首次连接一样要求重新核对确认。",
                    server
                );
                self.tls_status_error = false;
                self.push_log(format!("forgot saved TLS fingerprint for {}", server));
            }
            Ok(false) => {
                self.tls_status =
                    "没有找到已保存的指纹（可能已经被删除），无需再忘记。".to_string();
                self.tls_status_error = false;
            }
            Err(e) => {
                self.tls_status = format!("忘记指纹失败：{}", sanitize(&e, 512));
                self.tls_status_error = true;
            }
        }
        self.refresh_saved_pin(true);
    }

    /// Pick a TLS PEM file with the native file dialog (same
    /// off-thread pattern as upload/download).
    fn pick_tls_file(&mut self, kind: TlsFileKind) {
        if self.dialog.is_some() {
            return;
        }
        let (tx, rx) = std_mpsc::channel();
        std::thread::spawn(move || {
            let picked = rfd::FileDialog::new()
                .add_filter("PEM certificate", &["pem", "crt", "cer", "key"])
                .pick_file();
            let _ = tx.send(picked);
        });
        self.dialog = Some((DialogRequest::TlsFile(kind), rx));
        self.tls_status = match kind {
            TlsFileKind::CaCert => "请选择 CA 证书文件（PEM）…".to_string(),
            TlsFileKind::ClientCert => "请选择 mTLS 客户端证书文件（PEM）…".to_string(),
            TlsFileKind::ClientKey => "请选择 mTLS 客户端私钥文件（PEM）…".to_string(),
        };
        self.tls_status_error = false;
    }

    fn run_shell(&mut self) {
        if self.shell_running {
            return;
        }
        let Some(client_id) = self.selected_client else {
            self.shell_exit = Some("pick a client first".to_string());
            return;
        };
        if !self.operator_connected() {
            self.shell_exit = Some("operator is not connected".to_string());
            return;
        }
        let command = self.shell_input.trim().to_string();
        if command.is_empty() {
            return;
        }
        let timeout_secs = self.shell_timeout_secs.clamp(1, 3600);
        self.shell_lines.clear();
        self.shell_bytes = 0;
        self.shell_exit = None;
        self.shell_session = None;
        self.shell_cancelling = false;
        if self.send(BackendCmd::RunShell {
            client_id,
            shell: self.cfg.shell.clone(),
            command,
            timeout_secs,
        }) {
            // Only clear the input once the request is really queued.
            self.shell_input.clear();
            self.shell_running = true;
            self.pending_shell = Some(PendingShell {
                client_id,
                deadline: Instant::now() + Duration::from_secs(timeout_secs as u64 + 20),
            });
        } else {
            self.shell_exit = Some("backend unavailable; command not sent".to_string());
        }
    }

    fn cancel_shell(&mut self) {
        match self.shell_session {
            Some(session_id) => {
                if self.send(BackendCmd::CancelShell { session_id }) {
                    self.shell_cancelling = true;
                    self.shell_exit = Some("cancelling …".to_string());
                }
            }
            None => {
                self.shell_exit =
                    Some("shell run has not started yet; nothing to cancel".to_string());
            }
        }
    }

    fn list_dir(&mut self) {
        let Some(client_id) = self.selected_client else {
            self.file_error = "pick a client first".to_string();
            return;
        };
        if !self.operator_connected() {
            self.file_error = "operator is not connected".to_string();
            return;
        }
        let path = self.file_path.clone();
        if self.pending_list.is_some() {
            // Serialise list requests so answers correlate exactly;
            // only the latest queued path is kept.
            self.queued_list = Some((client_id, path));
            return;
        }
        self.send_list(client_id, path);
    }

    fn send_list(&mut self, client_id: u32, path: String) {
        self.file_error.clear();
        self.selected_entry = None;
        if self.send(BackendCmd::ListDir {
            client_id,
            path: path.clone(),
        }) {
            self.pending_list = Some(PendingList {
                client_id,
                path,
                deadline: Instant::now() + Duration::from_secs(30),
                cancelled: false,
            });
        } else {
            self.file_error = "backend unavailable".to_string();
        }
    }

    fn download_selected(&mut self) {
        if !self.operator_connected() {
            self.file_error = "operator is not connected".to_string();
            return;
        }
        if self.pending_transfer.is_some() || self.dialog.is_some() {
            self.transfer_status = "another transfer is already in progress".to_string();
            return;
        }
        let (Some(idx), Some(client_id)) = (self.selected_entry, self.selected_client) else {
            self.file_error = "pick a client and a file first".to_string();
            return;
        };
        let Some(entry) = self.file_entries.get(idx) else {
            return;
        };
        if entry.is_dir {
            self.file_error = "that entry is a directory".to_string();
            return;
        }
        if !entry_name_safe(&entry.name) {
            self.file_error =
                "refusing entry with a path separator or control characters in its name"
                    .to_string();
            return;
        }
        let remote = join_remote_path(&self.file_path, &entry.name);
        let file_name = entry.name.clone();
        let size = entry.size;
        let (tx, rx) = std_mpsc::channel();
        std::thread::spawn(move || {
            let picked = rfd::FileDialog::new().set_file_name(&file_name).save_file();
            let _ = tx.send(picked);
        });
        self.dialog = Some((
            DialogRequest::Download {
                client_id,
                remote,
                size,
            },
            rx,
        ));
        self.transfer_status = "choose where to save …".to_string();
    }

    fn upload_picked(&mut self) {
        if !self.operator_connected() {
            self.file_error = "operator is not connected".to_string();
            return;
        }
        if self.pending_transfer.is_some() || self.dialog.is_some() {
            self.transfer_status = "another transfer is already in progress".to_string();
            return;
        }
        let Some(client_id) = self.selected_client else {
            self.file_error = "pick a client first".to_string();
            return;
        };
        let dir = self.file_path.clone();
        let (tx, rx) = std_mpsc::channel();
        std::thread::spawn(move || {
            let picked = rfd::FileDialog::new().pick_file();
            let _ = tx.send(picked);
        });
        self.dialog = Some((DialogRequest::Upload { client_id, dir }, rx));
        self.transfer_status = "choose a file to upload …".to_string();
    }

    fn poll_dialog(&mut self) {
        let Some((_request, rx)) = &self.dialog else {
            return;
        };
        let picked = match rx.try_recv() {
            Ok(picked) => picked,
            Err(std_mpsc::TryRecvError::Empty) => return,
            Err(std_mpsc::TryRecvError::Disconnected) => None,
        };
        let (request, _) = self.dialog.take().unwrap();
        // The TLS file pickers are settings actions: they work
        // whether or not the operator is connected.
        if let DialogRequest::TlsFile(kind) = request {
            let label = match kind {
                TlsFileKind::CaCert => "CA 证书文件",
                TlsFileKind::ClientCert => "mTLS 客户端证书文件",
                TlsFileKind::ClientKey => "mTLS 客户端私钥文件",
            };
            match picked {
                Some(path) => {
                    match kind {
                        TlsFileKind::CaCert => self.cfg.tls_ca_cert = path.display().to_string(),
                        TlsFileKind::ClientCert => {
                            self.cfg.tls_client_cert = path.display().to_string()
                        }
                        TlsFileKind::ClientKey => {
                            self.cfg.tls_client_key = path.display().to_string()
                        }
                    }
                    self.tls_status = format!("已选择{}：{}", label, path.display());
                    self.tls_status_error = false;
                }
                None => {
                    self.tls_status = format!("已取消选择{}。", label);
                    self.tls_status_error = false;
                }
            }
            return;
        }
        let Some(local) = picked else {
            self.transfer_status = "cancelled".to_string();
            return;
        };
        if !self.operator_connected() {
            self.transfer_status = "operator disconnected; transfer not started".to_string();
            return;
        }
        match request {
            DialogRequest::TlsFile(_) => unreachable!("handled above"),
            DialogRequest::Download {
                client_id,
                remote,
                size,
            } => {
                if self.selected_client != Some(client_id) {
                    self.transfer_status =
                        "selected client changed; download not started".to_string();
                    return;
                }
                self.transfer_status = format!("downloading {} …", sanitize(&remote, 256));
                self.transfer_progress = Some((0, size));
                if self.send(BackendCmd::Download {
                    client_id,
                    remote: remote.clone(),
                    local,
                }) {
                    self.pending_transfer = Some(PendingTransfer {
                        kind: TransferKind::Download,
                        client_id,
                        dir: self.file_path.clone(),
                        request_id: None,
                        last_progress: Instant::now(),
                    });
                } else {
                    self.transfer_progress = None;
                    self.transfer_status = "backend unavailable".to_string();
                }
            }
            DialogRequest::Upload { client_id, dir } => {
                if self.selected_client != Some(client_id) || self.file_path != dir {
                    self.transfer_status =
                        "selected client/path changed; upload not started".to_string();
                    return;
                }
                let name = local
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "upload".to_string());
                if !entry_name_safe(&name) {
                    self.transfer_status = "refusing file name with path separators".to_string();
                    return;
                }
                let remote = join_remote_path(&dir, &name);
                self.transfer_status = format!(
                    "uploading {} → {} …",
                    local.display(),
                    sanitize(&remote, 256)
                );
                self.transfer_progress = Some((0, 0));
                if self.send(BackendCmd::Upload {
                    client_id,
                    local,
                    remote,
                }) {
                    self.pending_transfer = Some(PendingTransfer {
                        kind: TransferKind::Upload,
                        client_id,
                        dir,
                        request_id: None,
                        last_progress: Instant::now(),
                    });
                } else {
                    self.transfer_progress = None;
                    self.transfer_status = "backend unavailable".to_string();
                }
            }
        }
    }

    fn cancel_transfer(&mut self) {
        let Some(pending) = &self.pending_transfer else {
            return;
        };
        match pending.request_id {
            Some(request_id) => {
                let cmd = match pending.kind {
                    TransferKind::Download => BackendCmd::CancelDownload { request_id },
                    TransferKind::Upload => BackendCmd::CancelUpload { request_id },
                };
                if self.send(cmd) {
                    self.transfer_status = "cancelling transfer …".to_string();
                }
            }
            None => {
                self.transfer_status =
                    "transfer has not started yet; nothing to cancel".to_string();
            }
        }
    }

    fn start_desktop(&mut self) {
        if self.desktop_session.is_some() || self.pending_desktop.is_some() {
            return;
        }
        let Some(client_id) = self.selected_client else {
            self.desktop_error = "pick a client first".to_string();
            return;
        };
        if !self.operator_connected() {
            self.desktop_error = "operator is not connected".to_string();
            return;
        }
        let Some(format) = DesktopFormat::parse(self.cfg.desktop_format.trim()) else {
            self.desktop_error = format!(
                "bad desktop format {:?} (use diff, jpeg or png)",
                self.cfg.desktop_format
            );
            return;
        };
        self.desktop_error.clear();
        self.desktop_frames = 0;
        self.desktop_texture = None;
        self.desktop_size = None;
        self.desktop_claimed_size = None;
        self.desktop_start_cancelled = false;
        if self.send(BackendCmd::StartDesktop {
            client_id,
            fps: self.cfg.desktop_fps,
            quality: self.cfg.desktop_quality,
            format,
        }) {
            self.pending_desktop = Some(PendingDesktop {
                client_id,
                deadline: Instant::now() + Duration::from_secs(30),
            });
        } else {
            self.desktop_error = "backend unavailable".to_string();
        }
    }

    fn stop_desktop(&mut self) {
        self.release_all_input();
        if let Some(session_id) = self.desktop_session.take() {
            self.send(BackendCmd::StopDesktop { session_id });
        }
        if self.pending_desktop.take().is_some() {
            self.desktop_start_cancelled = true;
        }
        self.desktop_client = None;
        self.desktop_claimed_size = None;
        self.desktop_size = None;
        self.desktop_texture = None;
        self.desktop_focused = false;
        self.desktop_last_pos = None;
    }

    /// Ask the selected client for its display list (fills the
    /// selector). The answer — or the old-peer no-answer report —
    /// arrives as a DesktopMonitors event.
    fn request_desktop_monitors(&mut self) {
        let Some(client_id) = self.selected_client else {
            return;
        };
        if !self.operator_connected() || self.desktop_monitors_pending {
            return;
        }
        self.desktop_monitors_pending = true;
        self.desktop_monitor_status = "正在读取显示器列表… listing displays…".to_string();
        if !self.send(BackendCmd::ListDesktopMonitors { client_id }) {
            self.desktop_monitors_pending = false;
            self.desktop_monitor_status = "backend unavailable".to_string();
        }
    }

    /// Apply the selector's current choice to the running
    /// session, if any. Before a session starts the choice is
    /// remembered and applied right after DesktopStarted.
    fn apply_monitor_selection(&mut self) {
        if let Some(session_id) = self.desktop_session {
            self.release_all_input();
            self.desktop_monitor_status = format!(
                "正在切换到{}… switching to {}…",
                match self.desktop_monitor_selection {
                    MonitorSelection::All => "全部显示器".to_string(),
                    MonitorSelection::Single(i) => format!("显示器 {}", i),
                },
                self.desktop_monitor_selection.label()
            );
            if !self.send(BackendCmd::SelectDesktopMonitor {
                session_id,
                monitor: self.desktop_monitor_selection,
            }) {
                self.desktop_monitor_status = "backend unavailable".to_string();
            }
        }
    }

    /// Send one desktop input event, but only to the session bound
    /// to the currently selected client (H11 double-check).
    fn send_desktop_input(&mut self, kind: u8, x: u16, y: u16, key: u32, pressed: u8) {
        if self.desktop_client != self.selected_client {
            return;
        }
        if let Some(session_id) = self.desktop_session {
            self.send_input(BackendCmd::DesktopInput {
                session_id,
                kind,
                x,
                y,
                key,
                pressed,
            });
        }
    }

    fn key_down(&mut self, keysym: u32) {
        if self.pressed_keys.insert(keysym) {
            self.send_desktop_input(2, 0, 0, keysym, 1);
        }
    }

    fn key_up(&mut self, keysym: u32) {
        if self.pressed_keys.remove(&keysym) {
            self.send_desktop_input(2, 0, 0, keysym, 0);
        }
    }

    /// Release every held remote key/button (focus loss, stop,
    /// switch, disconnect) so nothing sticks on the remote (M12).
    fn release_all_input(&mut self) {
        let keys: Vec<u32> = self.pressed_keys.drain().collect();
        for keysym in keys {
            self.send_desktop_input(2, 0, 0, keysym, 0);
        }
        let buttons: Vec<u32> = self.pressed_buttons.drain().collect();
        let (x, y) = self.desktop_last_pos.unwrap_or((0, 0));
        for button in buttons {
            self.send_desktop_input(1, x, y, button, 0);
        }
    }

    /// Send modifier keys themselves as key events whenever their
    /// state changes (egui reports no Key event for a bare modifier
    /// press, so this diffs the polled modifier state).
    fn sync_modifiers(&mut self, modifiers: egui::Modifiers) {
        for (down, keysym) in [
            (modifiers.shift, 0xffe1),   // Shift_L
            (modifiers.ctrl, 0xffe3),    // Control_L
            (modifiers.alt, 0xffe9),     // Alt_L
            (modifiers.mac_cmd, 0xffeb), // Super_L (macOS Cmd)
        ] {
            if down {
                self.key_down(keysym);
            } else {
                self.key_up(keysym);
            }
        }
    }

    /// Type one character as a key tap (IME/composed text, paste).
    fn tap_char(&mut self, c: char) {
        let Some((keysym, need_shift)) = char_to_keysym(c) else {
            return;
        };
        let shift_held = self.pressed_keys.contains(&0xffe1);
        if need_shift && !shift_held {
            self.key_down(0xffe1);
        }
        self.key_down(keysym);
        self.key_up(keysym);
        if need_shift && !shift_held {
            self.key_up(0xffe1);
        }
    }

    // -- backend events -------------------------------------------------

    /// Drain backend events with a time/byte budget so a flood
    /// (shell output, frames) cannot stall a UI frame (C1). Any
    /// remainder is handled next frame via an immediate repaint.
    fn drain_events(&mut self, ctx: &egui::Context) {
        let deadline = Instant::now() + DRAIN_TIME_BUDGET;
        let mut bytes = 0usize;
        loop {
            match self.backend.event_rx.try_recv() {
                Ok(ev) => {
                    bytes += event_bytes(&ev);
                    self.on_backend_event(ctx, ev);
                    if bytes > DRAIN_BYTES_BUDGET || Instant::now() > deadline {
                        ctx.request_repaint();
                        break;
                    }
                }
                Err(tokio::sync::mpsc::error::TryRecvError::Empty) => break,
                Err(tokio::sync::mpsc::error::TryRecvError::Disconnected) => {
                    self.on_backend_dead();
                    break;
                }
            }
        }
    }

    fn on_backend_event(&mut self, ctx: &egui::Context, ev: BackendEvent) {
        match ev {
            BackendEvent::Traffic { operator, client } => {
                self.traffic.on_sample(operator, client);
            }
            BackendEvent::Session(se) => self.on_session_event(se),
            BackendEvent::Client(ce) => self.on_client_event(ce),
            BackendEvent::TrustPrompt(info) => {
                if info.id <= self.trust_prompt_closed_max {
                    return; // stale refresh for a decided prompt
                }
                let same = self
                    .trust_prompt
                    .as_ref()
                    .map(|cur| cur.id == info.id)
                    .unwrap_or(false);
                if !same {
                    self.trust_prompt_shown_at = Some(Instant::now());
                    self.release_all_input();
                    self.desktop_focused = false;
                    self.push_log(format!(
                        "TLS first-use confirmation needed for {} ({})",
                        info.server, info.fingerprint
                    ));
                }
                for role in &info.roles {
                    match role {
                        Role::Operator => {
                            self.operator_status = "等待确认服务器 TLS 指纹…（见弹窗）".to_string();
                        }
                        Role::Client => {
                            self.client_status = "等待确认服务器 TLS 指纹…（见弹窗）".to_string();
                        }
                    }
                }
                self.trust_prompt = Some(info);
            }
            BackendEvent::TrustPromptClosed { id } => {
                self.trust_prompt_closed_max = self.trust_prompt_closed_max.max(id);
                if self
                    .trust_prompt
                    .as_ref()
                    .map(|cur| cur.id == id)
                    .unwrap_or(false)
                {
                    self.trust_prompt = None;
                    self.trust_prompt_shown_at = None;
                    // Timed out or cancelled from the backend side.
                    if matches!(self.operator_state, OperatorState::Connecting { .. }) {
                        self.operator_status =
                            "指纹确认已取消或超时，连接已拒绝（未发送 token）".to_string();
                    }
                }
                // A fresh handshake/auth gets its full budget after
                // a prompt decision instead of inheriting the time
                // the user spent comparing fingerprints.
                if let OperatorState::Connecting { since } = &mut self.operator_state {
                    *since = Instant::now();
                }
                self.saved_pin_key = None;
            }
            BackendEvent::OperatorConnectFailed(msg) => {
                self.show_mismatch(Role::Operator, &self.operator_server.clone(), &msg);
                self.operator_tls = None;
                self.saved_pin_key = None;
                let msg = sanitize(&msg, 512);
                match self.operator_state {
                    OperatorState::Connecting { .. } => {
                        self.operator_state = OperatorState::Disconnected;
                        self.operator_status = msg.clone();
                    }
                    OperatorState::Connected => {
                        // Refused duplicate connect; stay connected.
                    }
                    OperatorState::Disconnected => {
                        self.operator_status = msg.clone();
                    }
                }
                self.push_log(format!("operator: {}", msg));
            }
            BackendEvent::ClientFailed(msg) => {
                // Fatal (including TLS trust failures, which the
                // core never retries): a distinct Failed state, so
                // it cannot look like endless reconnecting.
                self.show_mismatch(Role::Client, &self.client_server.clone(), &msg);
                self.client_state = ClientState::Failed;
                self.client_tls = None;
                self.saved_pin_key = None;
                self.client_status = if parse_mismatch(&msg).is_some() {
                    "客户端已停止：TLS 指纹不一致，连接被拒绝，不会自动重连（见弹窗）".to_string()
                } else {
                    format!("client failed: {}", sanitize(&msg, 512))
                };
                self.push_log(self.client_status.clone());
            }
            BackendEvent::ClientNotice(msg) => {
                self.client_status = sanitize(&msg, 512);
                self.push_log(self.client_status.clone());
            }
            BackendEvent::ClientStopped => {
                self.client_state = ClientState::Stopped;
                self.client_tls = None;
                self.client_status = "client stopped".to_string();
                self.saved_pin_key = None;
                self.push_log("client stopped".to_string());
            }
            BackendEvent::DesktopFrameDecoded {
                session_id,
                width,
                height,
                rgb,
            } => {
                if self.desktop_session != Some(session_id)
                    || self.desktop_client != self.selected_client
                {
                    return; // stale frame for a session we left
                }
                if width == 0 || height == 0 || rgb.len() != (width * height * 3) as usize {
                    self.desktop_error = "decoded frame has inconsistent size".to_string();
                    return;
                }
                // Geometry comes from the decoded frame, never from
                // the DesktopStarted claim (M16).
                if let Some(claimed) = self.desktop_claimed_size {
                    if claimed != (width, height) && self.desktop_frames == 0 {
                        self.push_log(format!(
                            "desktop size is {}x{} (client announced {}x{})",
                            width, height, claimed.0, claimed.1
                        ));
                    }
                }
                self.desktop_size = Some((width, height));
                let image = egui::ColorImage::from_rgb([width as usize, height as usize], &rgb);
                match &mut self.desktop_texture {
                    Some(tex) => tex.set(image, egui::TextureOptions::LINEAR),
                    None => {
                        self.desktop_texture = Some(ctx.load_texture(
                            "desktop-frame",
                            image,
                            egui::TextureOptions::LINEAR,
                        ));
                    }
                }
                self.desktop_frames += 1;
                self.desktop_error.clear();
            }
            BackendEvent::DesktopFrameError {
                session_id,
                message,
            } => {
                if self.desktop_session == Some(session_id) {
                    self.desktop_error =
                        format!("cannot decode frame: {}", sanitize(&message, 256));
                }
            }
            BackendEvent::ClipboardStatus { on, message } => {
                self.clipboard_on = on;
                self.clipboard_status = sanitize(&message, 512);
                self.push_log(format!("clipboard: {}", self.clipboard_status));
            }
        }
    }

    fn on_session_event(&mut self, ev: SessionEvent) {
        match ev {
            SessionEvent::Connected { tls } => {
                self.operator_state = OperatorState::Connected;
                self.operator_status = format!(
                    "connected to {} · TLS 已加密 {}{}",
                    self.operator_server,
                    short_fingerprint(&tls.fingerprint),
                    if tls.client_cert_confirmed {
                        " · mTLS 已通过"
                    } else {
                        ""
                    }
                );
                self.push_log(format!(
                    "operator connected over TLS ({}, {})",
                    tls.fingerprint,
                    tls.trust_method.as_str()
                ));
                self.operator_tls = Some(tls);
                self.saved_pin_key = None;
                self.send(BackendCmd::RefreshClients);
                self.last_refresh = Some(Instant::now());
            }
            SessionEvent::Disconnected(reason) => {
                let was_connected = self.operator_connected();
                self.operator_state = OperatorState::Disconnected;
                self.operator_tls = None;
                self.saved_pin_key = None;
                self.reset_operator_state(false);
                if was_connected || !reason.contains("by user") {
                    self.operator_status = format!("disconnected: {}", sanitize(&reason, 256));
                }
                self.push_log(format!("operator disconnected: {}", sanitize(&reason, 256)));
            }
            SessionEvent::Clients(clients) => {
                self.clients = clients.into_iter().take(CLIENTS_CAP).collect();
                if let Some(sel) = self.selected_client {
                    if !self.clients.iter().any(|c| c.id == sel) {
                        // Selected client vanished: stop its desktop
                        // session and clear bound state (H11).
                        self.reset_target_state(true);
                        self.selected_client = None;
                        self.file_path = ".".to_string();
                        self.push_log("selected client disconnected".to_string());
                    }
                }
                self.last_refresh = Some(Instant::now());
            }
            SessionEvent::ShellStarted { session_id } => {
                let ours = self
                    .pending_shell
                    .as_ref()
                    .map(|p| Some(p.client_id) == self.selected_client)
                    .unwrap_or(false);
                if ours && self.shell_session.is_none() {
                    self.shell_session = Some(session_id);
                }
                // Otherwise stale/unknown: its output and exit are
                // dropped by id mismatch below.
            }
            SessionEvent::ShellOutput {
                session_id,
                stderr,
                text,
            } => {
                if Some(session_id) == self.shell_session {
                    self.append_shell_text(stderr, &text);
                }
            }
            SessionEvent::ShellExit {
                session_id,
                code,
                message,
            } => {
                let ours = Some(session_id) == self.shell_session
                    || (self.pending_shell.is_some() && self.shell_session.is_none());
                if ours {
                    self.shell_running = false;
                    self.shell_session = None;
                    self.pending_shell = None;
                    self.shell_cancelling = false;
                    let message = sanitize(&message, 512);
                    self.shell_exit = Some(if message.is_empty() {
                        format!("exit code {}", code)
                    } else {
                        format!("exit code {}: {}", code, message)
                    });
                }
            }
            SessionEvent::FileList {
                ok,
                message,
                entries,
                ..
            } => {
                let pending = self.pending_list.take();
                match pending {
                    Some(p) if !p.cancelled && Some(p.client_id) == self.selected_client => {
                        if ok {
                            self.file_entries =
                                entries.into_iter().take(FILE_ENTRIES_CAP).collect();
                            self.file_error.clear();
                        } else {
                            self.file_entries.clear();
                            self.file_error = sanitize(&message, 512);
                        }
                    }
                    _ => {} // stale or cancelled answer: drop it
                }
                if let Some((client_id, path)) = self.queued_list.take() {
                    if self.operator_connected() && self.selected_client == Some(client_id) {
                        self.file_path = path.clone();
                        self.send_list(client_id, path);
                    }
                }
            }
            SessionEvent::DownloadStarted {
                request_id, total, ..
            } => {
                if self.bind_transfer(TransferKind::Download, request_id) {
                    self.transfer_progress = Some((0, total));
                }
            }
            SessionEvent::DownloadProgress {
                request_id,
                received,
                total,
            } => {
                if self.transfer_matches(TransferKind::Download, request_id) {
                    self.transfer_progress = Some((received, total));
                    if let Some(p) = &mut self.pending_transfer {
                        p.last_progress = Instant::now();
                    }
                }
            }
            SessionEvent::DownloadDone {
                request_id,
                ok,
                message,
                path,
            } => {
                if self.bind_transfer(TransferKind::Download, request_id) {
                    self.pending_transfer = None;
                    self.transfer_progress = None;
                    self.transfer_status = if ok {
                        format!("downloaded → {}", path.display())
                    } else {
                        format!("download failed: {}", sanitize(&message, 512))
                    };
                    self.push_log(self.transfer_status.clone());
                }
            }
            SessionEvent::UploadStarted { request_id, total } => {
                if self.bind_transfer(TransferKind::Upload, request_id) {
                    self.transfer_progress = Some((0, total));
                }
            }
            SessionEvent::UploadProgress {
                request_id,
                sent,
                total,
            } => {
                if self.transfer_matches(TransferKind::Upload, request_id) {
                    self.transfer_progress = Some((sent, total));
                    if let Some(p) = &mut self.pending_transfer {
                        p.last_progress = Instant::now();
                    }
                }
            }
            SessionEvent::UploadDone {
                request_id,
                ok,
                message,
            } => {
                if self.bind_transfer(TransferKind::Upload, request_id) {
                    let pending = self.pending_transfer.take();
                    self.transfer_progress = None;
                    self.transfer_status = if ok {
                        format!("upload done: {}", sanitize(&message, 512))
                    } else {
                        format!("upload failed: {}", sanitize(&message, 512))
                    };
                    self.push_log(self.transfer_status.clone());
                    // Refresh only the listing the upload belonged
                    // to, and only if still looking at it (M17).
                    if ok {
                        if let Some(p) = pending {
                            if self.selected_client == Some(p.client_id)
                                && self.file_path == p.dir
                                && self.operator_connected()
                            {
                                self.list_dir();
                            }
                        }
                    }
                }
            }
            SessionEvent::DesktopStarted {
                session_id,
                width,
                height,
            } => {
                let expected = self
                    .pending_desktop
                    .as_ref()
                    .map(|p| p.client_id == self.selected_client.unwrap_or(0))
                    .unwrap_or(false)
                    && self.operator_connected();
                if expected {
                    let pending = self.pending_desktop.take().unwrap();
                    self.desktop_session = Some(session_id);
                    self.desktop_client = Some(pending.client_id);
                    self.desktop_claimed_size = Some((width, height));
                    self.desktop_size = None;
                    self.desktop_texture = None;
                    self.desktop_frames = 0;
                    self.desktop_error.clear();
                    self.desktop_start_cancelled = false;
                    self.push_log(format!(
                        "desktop session started (client announced {}x{})",
                        width, height
                    ));
                    if self.desktop_monitor_selection != MonitorSelection::All {
                        self.apply_monitor_selection();
                    }
                } else {
                    // Orphan: started after we switched client,
                    // timed out, or double-clicked. Stop it on the
                    // client instead of leaking a capture session.
                    self.desktop_start_cancelled = false;
                    self.send(BackendCmd::StopDesktop { session_id });
                    self.push_log("stopped an unexpected desktop session".to_string());
                }
            }
            SessionEvent::DesktopFailed {
                session_id,
                message,
            } => {
                if self.pending_desktop.is_some() {
                    self.pending_desktop = None;
                    self.desktop_error = sanitize(&message, 512);
                } else if self.desktop_session == Some(session_id) {
                    self.release_all_input();
                    self.desktop_session = None;
                    self.desktop_client = None;
                    self.desktop_size = None;
                    self.desktop_texture = None;
                    self.desktop_error = sanitize(&message, 512);
                }
                // Otherwise stale: ignore.
            }
            SessionEvent::DesktopMonitors {
                client_id,
                ok,
                message,
                monitors,
            } => {
                if self.selected_client == Some(client_id) {
                    self.desktop_monitors_pending = false;
                    if ok {
                        self.desktop_monitors_client = Some(client_id);
                        self.desktop_monitor_status = if monitors.len() <= 1 {
                            format!(
                                "共 {} 台显示器 {} display(s)",
                                monitors.len(),
                                monitors.len()
                            )
                        } else {
                            format!(
                                "共 {} 台显示器，可选单屏或全部拼接 {} displays; pick one or all stitched",
                                monitors.len(),
                                monitors.len()
                            )
                        };
                        self.desktop_monitors = monitors;
                        // A remembered single-display choice that
                        // no longer exists falls back to all.
                        if let MonitorSelection::Single(index) = self.desktop_monitor_selection {
                            if !self.desktop_monitors.iter().any(|m| m.index == index) {
                                self.desktop_monitor_selection = MonitorSelection::All;
                            }
                        }
                    } else {
                        self.desktop_monitors.clear();
                        self.desktop_monitors_client = Some(client_id);
                        self.desktop_monitor_selection = MonitorSelection::All;
                        self.desktop_monitor_status = sanitize(&message, 512);
                    }
                }
            }
            SessionEvent::DesktopMonitorSelected {
                session_id,
                ok,
                message,
                monitor,
                width,
                height,
            } => {
                if self.desktop_session == Some(session_id) {
                    // The ack names the selection now in effect
                    // (the fallback on refusal/disappearance).
                    self.desktop_monitor_selection = monitor;
                    if width > 0 && height > 0 {
                        self.desktop_claimed_size = Some((width, height));
                    }
                    self.desktop_monitor_status = if ok {
                        format!(
                            "正在显示{} {} ({}x{})",
                            match monitor {
                                MonitorSelection::All => "全部显示器".to_string(),
                                MonitorSelection::Single(i) => format!("显示器 {}", i),
                            },
                            monitor.label(),
                            width,
                            height
                        )
                    } else if message.is_empty() {
                        "显示器切换未生效 keeping the current view".to_string()
                    } else {
                        sanitize(&message, 512)
                    };
                    self.push_log(self.desktop_monitor_status.clone());
                }
            }
            SessionEvent::DesktopFrame { .. } => {
                // Frames are intercepted and decoded in the backend;
                // one arriving here is unexpected and dropped.
            }
            SessionEvent::DesktopCursor {
                session_id,
                x,
                y,
                visible,
            } => {
                if self.desktop_session == Some(session_id) {
                    self.desktop_cursor = Some((x, y, visible));
                }
            }
            SessionEvent::DesktopStopped { session_id } => {
                if self.desktop_session == Some(session_id) {
                    self.release_all_input();
                    self.desktop_session = None;
                    self.desktop_client = None;
                    self.desktop_claimed_size = None;
                    self.desktop_size = None;
                    self.desktop_texture = None;
                    self.desktop_focused = false;
                }
            }
            SessionEvent::P2pState {
                client_id,
                direct,
                peer,
                message,
            } => {
                if direct {
                    self.p2p_direct.insert(client_id, sanitize(&peer, 64));
                    self.p2p_status = format!(
                        "直连 direct: client {} via {}",
                        client_id,
                        sanitize(&peer, 64)
                    );
                } else {
                    self.p2p_direct.remove(&client_id);
                    self.p2p_status = format!(
                        "中继 relay: client {} — {}",
                        client_id,
                        sanitize(&message, 512)
                    );
                }
                self.push_log(format!("p2p: {}", self.p2p_status));
            }
            SessionEvent::ClipboardSyncState { .. } | SessionEvent::ClipboardText { .. } => {
                // Intercepted in the backend (engine + watcher
                // live there); the UI only sees ClipboardStatus.
            }
            SessionEvent::Error(msg) => {
                // Request-queue failures from the backend clear the
                // matching pending state so nothing sticks (M17).
                if msg.starts_with("display list request failed")
                    || msg.starts_with("display selection failed")
                {
                    self.desktop_monitors_pending = false;
                    self.desktop_monitor_status = sanitize(&msg, 512);
                } else if msg.starts_with("desktop request failed") {
                    self.pending_desktop = None;
                    self.desktop_error = sanitize(&msg, 512);
                } else if msg.starts_with("shell request failed") {
                    self.shell_running = false;
                    self.pending_shell = None;
                    self.shell_exit = Some(sanitize(&msg, 512));
                } else if msg.starts_with("list request failed") {
                    self.pending_list = None;
                    self.file_error = sanitize(&msg, 512);
                } else if msg.starts_with("download request failed")
                    || msg.starts_with("upload request failed")
                {
                    self.pending_transfer = None;
                    self.transfer_progress = None;
                    self.transfer_status = sanitize(&msg, 512);
                }
                self.push_log(sanitize(&msg, 512));
            }
        }
    }

    /// Bind a transfer request id on first answer; true when the
    /// event belongs to the pending transfer.
    fn bind_transfer(&mut self, kind: TransferKind, request_id: u32) -> bool {
        match &mut self.pending_transfer {
            Some(p) if p.kind == kind => match p.request_id {
                None => {
                    p.request_id = Some(request_id);
                    p.last_progress = Instant::now();
                    true
                }
                Some(id) => id == request_id,
            },
            _ => false,
        }
    }

    fn transfer_matches(&self, kind: TransferKind, request_id: u32) -> bool {
        match &self.pending_transfer {
            Some(p) => p.kind == kind && p.request_id == Some(request_id),
            None => false,
        }
    }

    fn append_shell_text(&mut self, stderr: bool, text: &str) {
        // One chunk can be megabytes; process a bounded slice and
        // say so, instead of stalling the UI splitting it all.
        let (text, truncated) = if text.len() > 256 * 1024 {
            let mut end = 256 * 1024;
            while !text.is_char_boundary(end) {
                end -= 1;
            }
            (&text[..end], true)
        } else {
            (text, false)
        };
        for raw_line in text.split('\n') {
            let line = sanitize_line(raw_line, SHELL_LINE_CAP);
            self.shell_bytes += line.len();
            self.shell_lines.push_back((stderr, line));
            while self.shell_bytes > SHELL_TEXT_CAP {
                match self.shell_lines.pop_front() {
                    Some((_, old)) => self.shell_bytes -= old.len(),
                    None => break,
                }
            }
        }
        if truncated {
            let marker = "… (output chunk truncated)".to_string();
            self.shell_bytes += marker.len();
            self.shell_lines.push_back((stderr, marker));
        }
    }

    fn on_client_event(&mut self, ev: ClientEvent) {
        // A live task only: events arriving after Stop/Failed are
        // stale and must not resurrect the client state. While
        // Stopping, status text may still update, but no event may
        // move the state back to Starting/Running.
        if matches!(
            self.client_state,
            ClientState::Stopped | ClientState::Failed
        ) {
            return;
        }
        let live = matches!(
            self.client_state,
            ClientState::Starting | ClientState::Running
        );
        match ev {
            ClientEvent::Connecting { addr } => {
                if live {
                    self.client_state = ClientState::Starting;
                    self.client_tls = None;
                    self.client_status = format!("connecting to {} …", sanitize(&addr, 256));
                }
            }
            ClientEvent::Connected { peer, tls } => {
                if !live {
                    return;
                }
                // TCP+TLS up is not "running" until authenticated.
                self.client_state = ClientState::Starting;
                self.client_status = format!(
                    "connected to {}, TLS 已加密 {}{}，authenticating …",
                    sanitize(&peer, 256),
                    short_fingerprint(&tls.fingerprint),
                    if tls.client_cert_confirmed {
                        "，mTLS 已通过"
                    } else {
                        ""
                    }
                );
                self.client_tls = Some(tls);
                self.push_log(self.client_status.clone());
            }
            ClientEvent::Authenticated => {
                // Stale Authenticated (queued before Stop, or from
                // a task that already failed) must not resurrect
                // Running: only Starting/Running may authenticate.
                if !live {
                    return;
                }
                self.client_state = ClientState::Running;
                self.client_status = "client connected and authenticated".to_string();
                self.saved_pin_key = None;
                self.push_log(self.client_status.clone());
            }
            ClientEvent::SessionError { message } => {
                if self.client_state == ClientState::Running
                    || self.client_state == ClientState::Starting
                {
                    self.client_state = ClientState::Starting;
                }
                self.client_tls = None;
                if parse_mismatch(&message).is_some() {
                    // Fatal trust failure: the task is ending and
                    // will not reconnect. Say so immediately; the
                    // ClientFailed event flips the state to Failed.
                    self.show_mismatch(Role::Client, &self.client_server.clone(), &message);
                    self.client_status =
                        "TLS 指纹不一致，连接被拒绝，不会自动重连（见弹窗）".to_string();
                } else {
                    self.client_status = format!("client error: {}", sanitize(&message, 512));
                }
                self.push_log(format!("client: {}", sanitize(&message, 512)));
            }
            ClientEvent::Reconnecting { delay_secs } => {
                if matches!(
                    self.client_state,
                    ClientState::Starting | ClientState::Running
                ) {
                    self.client_state = ClientState::Starting;
                    self.client_tls = None;
                    self.client_status = format!("reconnecting in {}s …", delay_secs);
                    self.push_log(self.client_status.clone());
                }
            }
            ClientEvent::AuthRejected { message } => {
                if matches!(
                    self.client_state,
                    ClientState::Starting | ClientState::Running
                ) {
                    self.client_state = ClientState::Starting;
                }
                self.client_status =
                    format!("authentication rejected: {}", sanitize(&message, 512));
                self.push_log(self.client_status.clone());
            }
            ClientEvent::ConfigReloaded { ok, message } => {
                self.client_status = format!(
                    "config reload {}: {}",
                    if ok {
                        "applied"
                    } else {
                        "rejected, previous rules kept"
                    },
                    sanitize(&message, 512)
                );
                self.push_log(self.client_status.clone());
            }
            ClientEvent::ForwardRemoved {
                kind,
                remote_port,
                domain,
                message,
            } => {
                self.client_status = format!(
                    "server removed {} forward {}: {}",
                    kind.as_str(),
                    if kind.is_domain() {
                        sanitize(&domain, 256)
                    } else {
                        remote_port.to_string()
                    },
                    sanitize(&message, 512)
                );
                self.push_log(self.client_status.clone());
            }
            ClientEvent::P2pState {
                direct,
                peer,
                message,
            } => {
                self.client_p2p_status = if direct {
                    format!("直连 direct: operator via {}", sanitize(&peer, 64))
                } else {
                    format!("中继 relay: {}", sanitize(&message, 512))
                };
                self.push_log(format!("p2p (client): {}", self.client_p2p_status));
            }
            ClientEvent::ForwardFailed {
                remote_port,
                message,
            } => {
                if matches!(
                    self.client_state,
                    ClientState::Starting | ClientState::Running
                ) {
                    self.client_state = ClientState::Starting;
                }
                self.client_status = format!(
                    "forward {} failed: {}",
                    remote_port,
                    sanitize(&message, 512)
                );
                self.push_log(self.client_status.clone());
            }
        }
    }

    /// Pending-request deadlines (M17) and connect/stop timeouts.
    fn check_deadlines(&mut self) {
        let now = Instant::now();
        let operator_prompt_open = self
            .trust_prompt
            .as_ref()
            .map(|info| info.roles.contains(&Role::Operator))
            .unwrap_or(false);
        if let OperatorState::Connecting { since } = self.operator_state {
            if !operator_prompt_open && now.duration_since(since) > Duration::from_secs(35) {
                self.send(BackendCmd::DisconnectOperator);
                self.operator_state = OperatorState::Disconnected;
                self.operator_status = "connect timed out".to_string();
            }
        }
        // Failsafe: the backend rejects an unanswered prompt at
        // TRUST_PROMPT_TIMEOUT and closes the modal; if that event
        // was somehow lost, reject from here a few seconds later
        // instead of leaving a dead modal over a parked connect.
        if let (Some(_), Some(shown_at)) = (&self.trust_prompt, self.trust_prompt_shown_at) {
            if now.duration_since(shown_at) > TRUST_PROMPT_TIMEOUT + Duration::from_secs(5) {
                self.decide_trust_prompt(false);
            }
        }
        if let ClientState::Stopping { since } = self.client_state {
            if now.duration_since(since) > Duration::from_secs(10) {
                self.client_status = "stopping client … (taking long)".to_string();
            }
        }
        if let Some(pending) = &self.pending_shell {
            if now > pending.deadline {
                if let Some(session_id) = self.shell_session {
                    self.send(BackendCmd::CancelShell { session_id });
                }
                self.shell_running = false;
                self.shell_session = None;
                self.pending_shell = None;
                self.shell_cancelling = false;
                self.shell_exit = Some("shell run timed out waiting for the client".to_string());
            }
        }
        if let Some(pending) = &self.pending_list {
            if now > pending.deadline {
                self.pending_list = None;
                self.file_error = "list request timed out".to_string();
                if let Some((client_id, path)) = self.queued_list.take() {
                    if self.operator_connected() && self.selected_client == Some(client_id) {
                        self.file_path = path.clone();
                        self.send_list(client_id, path);
                    }
                }
            }
        }
        if let Some(pending) = &self.pending_desktop {
            if now > pending.deadline {
                self.pending_desktop = None;
                self.desktop_start_cancelled = true;
                self.desktop_error = "desktop start timed out".to_string();
            }
        }
        if let Some(pending) = &self.pending_transfer {
            if now.duration_since(pending.last_progress) > Duration::from_secs(120) {
                let (kind, request_id) = (pending.kind, pending.request_id);
                if let Some(request_id) = request_id {
                    let cmd = match kind {
                        TransferKind::Download => BackendCmd::CancelDownload { request_id },
                        TransferKind::Upload => BackendCmd::CancelUpload { request_id },
                    };
                    self.send(cmd);
                }
                self.pending_transfer = None;
                self.transfer_progress = None;
                self.transfer_status = "transfer timed out (no progress for 120s)".to_string();
            }
        }
    }
}

fn event_bytes(ev: &BackendEvent) -> usize {
    match ev {
        BackendEvent::Session(SessionEvent::ShellOutput { text, .. }) => text.len(),
        BackendEvent::Session(SessionEvent::Clients(clients)) => clients.len() * 128,
        BackendEvent::Session(SessionEvent::FileList { entries, .. }) => entries.len() * 128,
        BackendEvent::DesktopFrameDecoded { rgb, .. } => rgb.len(),
        _ => 256,
    }
}

impl eframe::App for GuiApp {
    fn clear_color(&self, visuals: &egui::Visuals) -> [f32; 4] {
        // Diagnosis switch: a magenta clear colour proves the
        // surface presents even when no widget is visible
        // (blank-window reports), separating "never presented"
        // from "presented but drew nothing".
        if std::env::var_os("YUANQI_GUI_DIAG_CLEAR").is_some() {
            [1.0, 0.0, 1.0, 1.0]
        } else {
            visuals.window_fill.to_normalized_gamma_f32()
        }
    }

    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.frame_count += 1;
        let rect = ctx.screen_rect();
        if self.frame_count <= 3 || self.frame_count == 60 || self.last_logged_rect != Some(rect) {
            self.last_logged_rect = Some(rect);
            let vp = ctx.input(|i| i.viewport().clone());
            crate::log_line(&format!(
                "frame {} screen_rect={:?} pixels_per_point={} zoom={} focused={} vp_focused={:?} minimized={:?} maximized={:?} inner_rect={:?} native_ppp={:?}",
                self.frame_count,
                rect,
                ctx.pixels_per_point(),
                ctx.zoom_factor(),
                self.window_focused,
                vp.focused,
                vp.minimized,
                vp.maximized,
                vp.inner_rect,
                vp.native_pixels_per_point
            ));
        }
        self.flush_pending_input();
        self.drain_events(ctx);
        self.poll_dialog();
        self.check_deadlines();
        self.check_config_dirty();
        self.refresh_saved_pin(false);

        for ev in &ctx.input(|i| i.events.clone()) {
            if let egui::Event::WindowFocused(focused) = ev {
                self.window_focused = *focused;
                if !focused {
                    self.release_all_input();
                }
            }
        }
        if self.tab != Tab::Desktop {
            self.stashed_keys.clear();
        }
        // Extract Tab/Escape/arrow keys before egui focus traversal
        // or focus surrender can eat them while the desktop view
        // holds focus (M12); they are replayed to the remote in
        // show_desktop. Window focus loss releases held keys.
        let modal_open =
            self.trust_prompt.is_some() || self.mismatch_modal.is_some() || self.forget_confirm;
        if self.desktop_focused && self.desktop_session.is_some() && !modal_open {
            let events = ctx.input(|i| i.events.clone());
            let mut stash = Vec::new();
            for ev in &events {
                match ev {
                    egui::Event::Key {
                        key:
                            egui::Key::Tab
                            | egui::Key::Escape
                            | egui::Key::ArrowLeft
                            | egui::Key::ArrowRight
                            | egui::Key::ArrowUp
                            | egui::Key::ArrowDown,
                        ..
                    } => stash.push(ev.clone()),
                    egui::Event::WindowFocused(false) => {
                        self.release_all_input();
                    }
                    _ => {}
                }
            }
            if !stash.is_empty() {
                ctx.input_mut(|i| {
                    i.events.retain(|ev| {
                        !matches!(
                            ev,
                            egui::Event::Key {
                                key: egui::Key::Tab
                                    | egui::Key::Escape
                                    | egui::Key::ArrowLeft
                                    | egui::Key::ArrowRight
                                    | egui::Key::ArrowUp
                                    | egui::Key::ArrowDown,
                                ..
                            }
                        )
                    });
                });
                self.stashed_keys.extend(stash);
            }
        } else {
            let lost = ctx.input(|i| {
                i.events
                    .iter()
                    .any(|ev| matches!(ev, egui::Event::WindowFocused(false)))
            });
            if lost {
                self.release_all_input();
            }
        }

        // Auto-refresh the clients list while the operator is up.
        if self.operator_connected() {
            let due = match self.last_refresh {
                Some(t) => t.elapsed() > Duration::from_secs(5),
                None => true,
            };
            if due {
                self.send(BackendCmd::RefreshClients);
                self.last_refresh = Some(Instant::now());
            }
        }
        // Keep ticking while anything is live (events are only
        // drained in update), and at 1 Hz regardless so backend
        // death and deadlines surface without user input.
        let live = self.desktop_session.is_some()
            || self.pending_desktop.is_some()
            || self.shell_running
            || self.operator_state != OperatorState::Disconnected
            || matches!(
                self.client_state,
                ClientState::Starting | ClientState::Running | ClientState::Stopping { .. }
            )
            || self.trust_prompt.is_some()
            || self.pending_transfer.is_some()
            || self.pending_list.is_some()
            || self.dialog.is_some()
            || self.cfg_last_edit.is_some();
        // Backend events wake the UI immediately via
        // request_repaint (backend.rs); this cadence is only the
        // fallback for deadlines/death detection. A pending-input
        // backlog retries at frame rate until it drains.
        let mut repaint_after = if !self.pending_input.is_empty() {
            Duration::from_millis(16)
        } else if live {
            Duration::from_millis(200)
        } else {
            Duration::from_secs(1)
        };
        // The animated logo advances on its frame delays (40 ms
        // for the current asset); wake at the next frame boundary
        // instead of busy-looping. Unfocused windows keep the
        // slower cadence above.
        if self.window_focused {
            if let Some(anim) = &self.logo_anim {
                repaint_after =
                    repaint_after.min(anim.next_frame_in().max(Duration::from_millis(5)));
            }
        }
        ctx.request_repaint_after(repaint_after);

        // ---- Top bar: branding + prominent connection status ----
        egui::TopBottomPanel::top("top")
            .frame(
                egui::Frame::new()
                    .fill(theme::CARD)
                    .inner_margin(egui::Margin::symmetric(14, 10)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    let logo = self
                        .logo_anim
                        .as_ref()
                        .map(|anim| anim.current_texture())
                        .or(self.logo_texture.as_ref());
                    if let Some(logo) = logo {
                        // Transparent-background logo (animated,
                        // static fallback): no corner clipping, it
                        // blends into the light top bar.
                        ui.add(
                            egui::Image::new(logo).fit_to_exact_size(egui::vec2(46.0, 46.0)),
                        );
                    }
                    ui.vertical(|ui| {
                        ui.label(
                            egui::RichText::new("元启深空")
                                .strong()
                                .size(22.0)
                                .color(theme::TEXT),
                        );
                        ui.label(
                            egui::RichText::new(
                                "Yuanqi Shenkong · 内网穿透 · 远程控制 · 远程桌面",
                            )
                            .small()
                            .color(theme::MUTED),
                        );
                    });
                    ui.add_space(18.0);
                    let (op_label, op_color) = match self.operator_state {
                        OperatorState::Connected => ("操作端 已连接", theme::GREEN),
                        OperatorState::Connecting { .. } => ("操作端 连接中…", theme::AMBER),
                        OperatorState::Disconnected => ("操作端 未连接", theme::MUTED),
                    };
                    theme::status_pill(ui, op_label, op_color);
                    let (cl_label, cl_color) = match self.client_state {
                        ClientState::Running => ("本机客户端 运行中", theme::GREEN),
                        ClientState::Starting => ("本机客户端 连接中…", theme::AMBER),
                        ClientState::Stopping { .. } => ("本机客户端 停止中…", theme::AMBER),
                        ClientState::Stopped => ("本机客户端 未启动", theme::MUTED),
                        ClientState::Failed => ("本机客户端 已停止（错误）", theme::RED),
                    };
                    theme::status_pill(ui, cl_label, cl_color);
                    // TLS pill(s): one when both roles share a
                    // server fingerprint, labelled ones otherwise.
                    let op_fp = if self.operator_connected() {
                        self.operator_tls.as_ref().map(|t| t.fingerprint)
                    } else {
                        None
                    };
                    let cl_fp = if matches!(
                        self.client_state,
                        ClientState::Starting | ClientState::Running
                    ) {
                        self.client_tls.as_ref().map(|t| t.fingerprint)
                    } else {
                        None
                    };
                    match (op_fp, cl_fp) {
                        (Some(a), Some(b)) if a == b => {
                            theme::status_pill(
                                ui,
                                &format!("TLS 已加密 {}", short_fingerprint(&a)),
                                theme::GREEN,
                            );
                        }
                        (op, cl) => {
                            if let Some(fp) = op {
                                theme::status_pill(
                                    ui,
                                    &format!("TLS 已加密 操作端 {}", short_fingerprint(&fp)),
                                    theme::GREEN,
                                );
                            }
                            if let Some(fp) = cl {
                                theme::status_pill(
                                    ui,
                                    &format!("TLS 已加密 本机 {}", short_fingerprint(&fp)),
                                    theme::GREEN,
                                );
                            }
                        }
                    }
                    if self.selected_client.is_some() {
                        theme::status_pill(
                            ui,
                            &format!("目标 {}", self.selected_client_name()),
                            theme::PRIMARY,
                        );
                    }
                });
                if self.backend_dead {
                    ui.add_space(6.0);
                    theme::error_banner(
                        ui,
                        "后端线程已停止，全部连接已断开，请重启图形界面。Backend thread died — restart the GUI.",
                    );
                }
                if let Some(warning) = &self.config_warning {
                    ui.add_space(6.0);
                    theme::warning_banner(ui, warning);
                }
            });

        // ---- Bottom bar: status lines + log ----
        egui::TopBottomPanel::bottom("bottom")
            .frame(
                egui::Frame::new()
                    .fill(theme::CARD)
                    .inner_margin(egui::Margin::symmetric(14, 8)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        egui::RichText::new(format!("操作端：{}", self.operator_status))
                            .small()
                            .color(theme::MUTED),
                    );
                    ui.separator();
                    ui.label(
                        egui::RichText::new(format!("客户端：{}", self.client_status))
                            .small()
                            .color(theme::MUTED),
                    );
                    if !self.save_status.is_empty() {
                        ui.separator();
                        let text = egui::RichText::new(&self.save_status).small();
                        ui.label(if self.save_failed {
                            text.color(theme::RED)
                        } else {
                            text.color(theme::MUTED)
                        });
                    }
                });
                ui.horizontal(|ui| {
                    ui.label(
                        egui::RichText::new(format!(
                            "日志 Log（内存环形缓冲，不落盘，时间 UTC，共{}行）",
                            self.log.len()
                        ))
                        .small()
                        .strong()
                        .color(theme::MUTED),
                    );
                    if ui.small_button("复制全部 Copy all").clicked() {
                        ui.ctx().copy_text(self.log_text());
                    }
                    if ui.small_button("清除 Clear").clicked() {
                        self.clear_log();
                    }
                });
                if self.log.is_empty() {
                    ui.label(
                        egui::RichText::new("（暂无日志）")
                            .small()
                            .color(theme::MUTED),
                    );
                } else {
                    let row_height = ui.text_style_height(&egui::TextStyle::Small);
                    egui::ScrollArea::vertical()
                        .id_salt("log")
                        .max_height(96.0)
                        .stick_to_bottom(true)
                        .show_rows(ui, row_height, self.log.len(), |ui, range| {
                            for i in range {
                                if let Some(line) = self.log.get(i) {
                                    ui.label(egui::RichText::new(line).small().color(theme::MUTED));
                                }
                            }
                        });
                }
            });

        // ---- Left column: connection, clients, this machine ----
        egui::SidePanel::left("left")
            .default_width(352.0)
            .min_width(320.0)
            .frame(
                egui::Frame::new()
                    .fill(theme::PANEL)
                    .inner_margin(egui::Margin::same(12)),
            )
            .show(ctx, |ui| {
                egui::ScrollArea::vertical()
                    .id_salt("left-scroll")
                    .show(ui, |ui| self.show_left_panel(ui));
            });

        // ---- Centre: one-click features + live traffic + tab ----
        egui::CentralPanel::default()
            .frame(
                egui::Frame::new()
                    .fill(theme::PANEL)
                    .inner_margin(egui::Margin::same(12)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    if theme::nav_button(ui, "Shell 远程命令", self.tab == Tab::Shell).clicked()
                    {
                        self.tab = Tab::Shell;
                    }
                    if theme::nav_button(ui, "Files 文件", self.tab == Tab::Files).clicked() {
                        self.tab = Tab::Files;
                    }
                    if theme::nav_button(ui, "Desktop 远程桌面", self.tab == Tab::Desktop).clicked()
                    {
                        self.tab = Tab::Desktop;
                    }
                    ui.label(
                        egui::RichText::new(format!(
                            "目标 target: {}",
                            self.selected_client_name()
                        ))
                        .color(theme::MUTED),
                    );
                });
                ui.add_space(8.0);
                // Live traffic graph: always rendered, prominent
                // while either role is connected.
                let connected = self.operator_connected()
                    || matches!(
                        self.client_state,
                        ClientState::Running | ClientState::Starting
                    );
                self.traffic.show(ui, connected);
                ui.add_space(10.0);
                match self.tab {
                    Tab::Shell => self.show_shell(ui),
                    Tab::Files => self.show_files(ui),
                    Tab::Desktop => self.show_desktop(ctx, ui),
                }
            });

        // ---- Modals (trust prompt first, then mismatch, then
        // forget confirmation): one at a time, over everything ----
        self.show_modals(ctx);
    }
}

impl GuiApp {
    fn show_left_panel(&mut self, ui: &mut egui::Ui) {
        let connecting = matches!(self.operator_state, OperatorState::Connecting { .. });

        // ---- Profile card ----
        theme::card().show(ui, |ui| {
            theme::section_title(ui, "配置档案 Profiles");
            let names: Vec<String> =
                self.profiles.names().iter().map(|n| n.to_string()).collect();
            let active = self.profiles.active_index();
            // List-style profile picker: one row per profile,
            // the active row highlighted, click to switch.
            let mut chosen = active;
            for (i, name) in names.iter().enumerate() {
                let (fill, fg) = if i == active {
                    (theme::CARD_LIVE, theme::TEXT)
                } else {
                    (theme::CARD, theme::TEXT)
                };
                let label = if i == active {
                    format!("● {}", name)
                } else {
                    format!("○ {}", name)
                };
                let resp = ui.add(
                    egui::Button::new(egui::RichText::new(label).color(fg))
                        .fill(fill)
                        .stroke(egui::Stroke::new(1.0_f32, theme::BORDER))
                        .corner_radius(egui::CornerRadius::same(6))
                        .min_size(egui::vec2(ui.available_width(), 30.0)),
                );
                if resp.clicked() {
                    chosen = i;
                }
            }
            if chosen != active {
                self.switch_profile(chosen);
            }
            ui.add_space(4.0);
            ui.add(
                egui::TextEdit::singleline(&mut self.profile_name_edit)
                    .hint_text("档案名（新增/重命名用）")
                    .desired_width(f32::INFINITY),
            );
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                if ui.button("新增档案").clicked() {
                    self.add_profile();
                }
                if ui.button("重命名").clicked() {
                    self.rename_profile();
                }
                if ui
                    .add_enabled(self.profiles.len() > 1, egui::Button::new("删除档案"))
                    .clicked()
                {
                    self.delete_profile();
                }
            });
            theme::hint(
                ui,
                "每个档案存一套连接码/服务器/指纹/token/开关；切换档案会断开当前连接，点连接即用新档案。连接码和 token 只存在本机配置文件（0600），不进日志。",
            );
            if !self.profile_status.is_empty() {
                ui.label(
                    egui::RichText::new(&self.profile_status)
                        .small()
                        .color(theme::MUTED),
                );
            }
        });
        ui.add_space(10.0);

        // ---- Connection card ----
        // Default view is one box: paste the connection code the
        // server printed and connect. Everything manual (server,
        // dual tokens, TLS, P2P) lives in the collapsed advanced
        // section below; pasting a code fills those fields in.
        theme::card().show(ui, |ui| {
            theme::section_title(ui, "连接 Connection");
            ui.label(
                egui::RichText::new("连接码 Connection code（服务端启动时打印的那一串 yq1.…）")
                    .small()
                    .strong()
                    .color(theme::TEXT),
            );
            let code_resp = ui.add_enabled(
                !connecting,
                egui::TextEdit::singleline(&mut self.cfg.connection_code)
                    .password(true)
                    .hint_text("粘贴连接码 yq1.…，其余自动填好")
                    .desired_width(f32::INFINITY),
            );
            if code_resp.changed() {
                // Paste-to-fill: a valid code immediately populates
                // the advanced fields (visible when expanded).
                let _ = self.cfg.apply_connection_code(None);
            }
            let code_text = self.cfg.connection_code.trim();
            if code_text.is_empty() {
                theme::hint(
                    ui,
                    "只填这一串就能连：服务器地址、TLS 指纹、token 都在里面。没有连接码时，展开下面的高级设置手动填。连接码含 token，按密码保管，不要公开分享。",
                );
            } else {
                match ConnectionCode::decode(code_text) {
                    Ok(code) => {
                        let role_label = match code.role {
                            CodeRole::Any => "单 token（客户端和操作端通用）",
                            CodeRole::Client => "客户端",
                            CodeRole::Operator => "操作端",
                        };
                        theme::hint(
                            ui,
                            &format!(
                                "已识别：服务器 {} · {} · TLS 指纹已锁定（连接时严格核对，对不上拒绝且不发 token）。",
                                code.server, role_label
                            ),
                        );
                    }
                    Err(e) => {
                        ui.label(
                            egui::RichText::new(e.to_string())
                                .small()
                                .color(theme::RED),
                        );
                    }
                }
            }
            ui.horizontal(|ui| {
                if ui
                    .add_enabled(
                        !self.cfg.connection_code.trim().is_empty(),
                        egui::Button::new("复制连接码 Copy code"),
                    )
                    .clicked()
                {
                    ui.ctx().copy_text(self.cfg.connection_code.trim().to_string());
                    self.save_status = "连接码已复制（含 token，按密码保管）".to_string();
                }
                if ui.button("保存到档案 Save").clicked() {
                    // Explicit save: profile (code/token/server)
                    // persists and is auto-loaded next open. Also
                    // autosaved on edit/connect; this is the
                    // visible confirmation for multi-client setups.
                    let _ = self.cfg.apply_connection_code(None);
                    self.cfg_last_edit = None;
                    if self.config_save_blocked {
                        self.save_status =
                            "settings not saved: original config file is being preserved"
                                .to_string();
                        self.save_failed = true;
                    } else {
                        self.do_save();
                        if !self.save_failed {
                            self.save_status = format!(
                                "已保存到档案「{}」，下次打开自动载入。Saved to profile; auto-loaded next open.",
                                self.profiles.active_name()
                            );
                        }
                    }
                }
            });
            ui.add_space(4.0);
            egui::CollapsingHeader::new(
                "高级设置 Advanced（手动填服务器 / 双 token / TLS / P2P）",
            )
            .default_open(false)
            .show(ui, |ui| {
            ui.label(egui::RichText::new("服务器 Server (host:port)").small().color(theme::MUTED));
            ui.add_enabled(
                !connecting,
                egui::TextEdit::singleline(&mut self.cfg.server)
                    .hint_text("YOUR-SERVER:7000")
                    .desired_width(f32::INFINITY),
            );
            ui.add_space(4.0);
            ui.label(
                egui::RichText::new("Operator token（操作端：控制别的机器时用）")
                    .small()
                    .strong()
                    .color(theme::TEXT),
            );
            ui.add_enabled(
                !connecting,
                egui::TextEdit::singleline(&mut self.cfg.operator_token)
                    .password(true)
                    .hint_text("至少 32 字符，与服务端 --operator-token 一致（单 token 模式留空）")
                    .desired_width(f32::INFINITY),
            );
            ui.horizontal(|ui| {
                let label = if self.cfg.operator_token.trim().is_empty() {
                    "随机生成 Generate"
                } else {
                    "重新随机 Regenerate"
                };
                if ui.add_enabled(!connecting, egui::Button::new(label)).clicked() {
                    match generate_token() {
                        Ok(token) => {
                            self.cfg.operator_token = token;
                            self.cfg.connection_code.clear();
                            self.save_status =
                                "已生成新的 Operator token（连接码已清空）；记得同步到服务端并保存。".to_string();
                        }
                        Err(e) => self.save_status = e.to_string(),
                    }
                }
                if ui
                    .add_enabled(
                        !self.cfg.operator_token.trim().is_empty(),
                        egui::Button::new("复制 Copy"),
                    )
                    .clicked()
                {
                    ui.ctx().copy_text(self.cfg.operator_token.trim().to_string());
                }
            });
            ui.add_space(4.0);
            ui.label(
                egui::RichText::new("Client token（本机客户端：本机被连接时用）")
                    .small()
                    .strong()
                    .color(theme::TEXT),
            );
            ui.add_enabled(
                !connecting,
                egui::TextEdit::singleline(&mut self.cfg.token)
                    .password(true)
                    .hint_text("至少 32 字符，与服务端 --token 一致（不用自己想，点随机生成）")
                    .desired_width(f32::INFINITY),
            );
            ui.horizontal(|ui| {
                let label = if self.cfg.token.trim().is_empty() {
                    "随机生成 Generate"
                } else {
                    "重新随机 Regenerate"
                };
                if ui.add_enabled(!connecting, egui::Button::new(label)).clicked() {
                    match generate_token() {
                        Ok(token) => {
                            self.cfg.token = token;
                            self.cfg.connection_code.clear();
                            self.save_status =
                                "已生成新的 Client token（连接码已清空）；记得同步到服务端并保存。".to_string();
                        }
                        Err(e) => self.save_status = e.to_string(),
                    }
                }
                if ui
                    .add_enabled(
                        !self.cfg.token.trim().is_empty(),
                        egui::Button::new("复制 Copy"),
                    )
                    .clicked()
                {
                    ui.ctx().copy_text(self.cfg.token.trim().to_string());
                }
            });
            theme::hint(
                ui,
                "单 token 模式（服务端只配 --token）：只填 Client token 即可，Operator token 留空自动共用。双 token 高级模式：两个 token 必须不同、各至少 32 字符。填了连接码时以连接码为准，手动改这里前先清空连接码。",
            );
            ui.add_space(8.0);
            let p2p_resp = ui.checkbox(
                &mut self.cfg.p2p_operator_enabled,
                "P2P直连 Direct link（--p2p，对方客户端也要开启；失败自动回退中继）",
            );
            if p2p_resp.changed() && self.operator_connected() {
                let enabled = self.cfg.p2p_operator_enabled;
                self.send(BackendCmd::SetP2p { enabled });
            }
            theme::hint(
                ui,
                "直连只走终端/文件/桌面/剪贴板，加密传输；对称NAT等环境可能打不通，会自动走中继。公网转发始终走中继。",
            );
            if !self.p2p_status.is_empty() {
                ui.label(
                    egui::RichText::new(&self.p2p_status)
                        .weak()
                        .small(),
                );
            }
            self.show_tls_section(ui, connecting);
            });
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                match self.operator_state {
                    OperatorState::Connected => {
                        if ui.button("断开操作端 Disconnect").clicked() {
                            self.disconnect_operator();
                        }
                    }
                    OperatorState::Connecting { .. } => {
                        ui.spinner();
                        ui.label("连接中 connecting …");
                        if ui.button("取消 Cancel").clicked() {
                            self.disconnect_operator();
                        }
                    }
                    OperatorState::Disconnected => {
                        let resp = ui.add_enabled(
                            !self.backend_dead,
                            egui::Button::new(
                                egui::RichText::new("连接操作端 Connect as operator")
                                    .strong()
                                    .color(theme::ON_ACCENT),
                            )
                            .fill(theme::PRIMARY)
                            .corner_radius(egui::CornerRadius::same(8)),
                        );
                        if resp.clicked() {
                            self.connect_operator();
                        }
                    }
                }
                if ui
                    .add_enabled(
                        self.operator_connected(),
                        egui::Button::new("刷新 Refresh"),
                    )
                    .clicked()
                {
                    self.send(BackendCmd::RefreshClients);
                    self.last_refresh = Some(Instant::now());
                }
            });
            if self.operator_state == OperatorState::Disconnected
                && self.operator_status != "not connected"
            {
                ui.add_space(6.0);
                theme::error_banner(ui, &self.operator_status);
            }
        });

        ui.add_space(10.0);

        // ---- Clients card ----
        theme::card().show(ui, |ui| {
            theme::section_title(ui, "已连接客户端 Clients");
            if self.clients.is_empty() {
                theme::hint(
                    ui,
                    if self.operator_connected() {
                        "暂无客户端在线。先在目标机器上启动客户端。"
                    } else {
                        "先连接操作端，这里会列出在线客户端，点选一台作为目标。"
                    },
                );
            }
            // No per-frame clone of the client list (M18): render by
            // index, act on the click afterwards.
            let row_height = 30.0;
            let total = self.clients.len();
            let mut clicked: Option<u32> = None;
            egui::ScrollArea::vertical()
                .id_salt("clients")
                .max_height(200.0)
                .show_rows(ui, row_height, total, |ui, range| {
                    for i in range {
                        let c = &self.clients[i];
                        let selected = self.selected_client == Some(c.id);
                        let route = if self.p2p_direct.contains_key(&c.id) {
                            " [直连 direct]"
                        } else if self.cfg.p2p_operator_enabled {
                            " [中继 relay]"
                        } else {
                            ""
                        };
                        let label = format!(
                            "{} {}  (id {}, {}){}",
                            if selected { "●" } else { "○" },
                            sanitize(&c.name, 128),
                            c.id,
                            sanitize(&c.peer, 64),
                            route
                        );
                        let text = egui::RichText::new(label).color(if selected {
                            theme::PRIMARY
                        } else {
                            theme::TEXT
                        });
                        if ui.selectable_label(selected, text).clicked() {
                            clicked = Some(c.id);
                        }
                    }
                });
            if let Some(id) = clicked {
                if self.selected_client != Some(id) {
                    // Switching target stops the old desktop session
                    // and clears bound state before anything else (H11).
                    self.reset_target_state(true);
                    self.selected_client = Some(id);
                    self.file_path = ".".to_string();
                    self.list_dir();
                }
            }
        });

        ui.add_space(10.0);

        // ---- This machine (tunnel client) card ----
        theme::card().show(ui, |ui| {
            theme::section_title(ui, "本机客户端 This machine");
            ui.label(egui::RichText::new("名字 Name").small().color(theme::MUTED));
            ui.add(
                egui::TextEdit::singleline(&mut self.cfg.client_name).desired_width(f32::INFINITY),
            );
            ui.label(
                egui::RichText::new("文件根目录 File root（远程文件只能访问这里面）")
                    .small()
                    .color(theme::MUTED),
            );
            ui.add(
                egui::TextEdit::singleline(&mut self.cfg.file_root).desired_width(f32::INFINITY),
            );
            let root_abs = absolute_display(&PathBuf::from(self.cfg.file_root.trim()));
            theme::hint(ui, &format!("绝对路径：{}", root_abs));
            ui.add_space(6.0);
            ui.label(
                egui::RichText::new("允许别人对本机做什么（默认全关，勾选才开启）")
                    .small()
                    .color(theme::MUTED),
            );
            ui.checkbox(
                &mut self.cfg.shell_enabled,
                "远程命令 Shell（--enable-shell）",
            );
            ui.checkbox(
                &mut self.cfg.files_enabled,
                "远程文件 Files（--enable-files）",
            );
            ui.checkbox(
                &mut self.cfg.desktop_enabled,
                "分享屏幕 Desktop（--desktop）",
            );
            ui.checkbox(
                &mut self.cfg.clipboard_enabled,
                "剪贴板文本同步 Clipboard（--clipboard，对方也要开启）",
            );
            ui.checkbox(
                &mut self.cfg.p2p_client_enabled,
                "P2P直连 Direct link（--p2p，操作端也要开启；失败自动回退中继）",
            );
            if !self.client_p2p_status.is_empty() {
                ui.label(egui::RichText::new(&self.client_p2p_status).weak().small());
            }
            if self.cfg.shell_enabled
                || self.cfg.files_enabled
                || self.cfg.desktop_enabled
                || self.cfg.clipboard_enabled
            {
                ui.add_space(4.0);
                theme::warning_banner(
                    ui,
                    "已开启的功能，任何持有 Operator token 的人都能对本机使用。",
                );
            }
            ui.add_space(8.0);
            ui.horizontal(|ui| match self.client_state {
                ClientState::Stopped | ClientState::Failed => {
                    let resp = ui.add_enabled(
                        !self.backend_dead,
                        egui::Button::new(
                            egui::RichText::new("启动本机客户端 Start client")
                                .strong()
                                .color(theme::ON_ACCENT),
                        )
                        .fill(theme::PRIMARY)
                        .corner_radius(egui::CornerRadius::same(6)),
                    );
                    if resp.clicked() {
                        self.start_client();
                    }
                }
                ClientState::Stopping { .. } => {
                    ui.spinner();
                    ui.label("停止中 stopping …");
                }
                ClientState::Starting | ClientState::Running => {
                    if ui.button("停止客户端 Stop client").clicked() {
                        self.stop_client();
                    }
                    theme::status_pill(
                        ui,
                        if self.client_state == ClientState::Running {
                            "运行中 running"
                        } else {
                            "连接/重连中 reconnecting"
                        },
                        if self.client_state == ClientState::Running {
                            theme::GREEN
                        } else {
                            theme::AMBER
                        },
                    );
                }
            });
        });

        ui.add_space(10.0);

        // ---- Forwards card ----
        theme::card().show(ui, |ui| {
            theme::section_title(ui, "端口转发与域名 Forwards & Domains");
            theme::hint(
                ui,
                "把本机服务暴露到服务器。TCP/UDP 格式 remote:host:local，如 8080:127.0.0.1:80；域名格式 domain:host:local，如 app.example.com:127.0.0.1:3000（服务端须开启 --http-port / --https-port 网关）。",
            );
            let mut error: Option<String> = None;
            ui.label(egui::RichText::new("TCP 转发").strong());
            spec_list_editor(
                ui,
                &mut self.cfg.forwards,
                &mut self.new_forward,
                "8080:127.0.0.1:80",
                &mut error,
                |spec| Forward::parse(spec).map(|_| ()).map_err(|e| e.to_string()),
            );
            ui.add_space(6.0);
            ui.label(egui::RichText::new("UDP 转发").strong());
            spec_list_editor(
                ui,
                &mut self.cfg.udp_forwards,
                &mut self.new_udp_forward,
                "5353:127.0.0.1:53",
                &mut error,
                |spec| Forward::parse(spec).map(|_| ()).map_err(|e| e.to_string()),
            );
            ui.add_space(6.0);
            ui.label(egui::RichText::new("HTTP 域名（Host 路由）").strong());
            spec_list_editor(
                ui,
                &mut self.cfg.http_domains,
                &mut self.new_http_domain,
                "app.example.com:127.0.0.1:3000",
                &mut error,
                |spec| {
                    DomainForward::parse(spec, ForwardKind::HttpDomain)
                        .map(|_| ())
                        .map_err(|e| e.to_string())
                },
            );
            ui.add_space(6.0);
            ui.label(egui::RichText::new("HTTPS 域名（SNI 透传，本机服务自己终止 TLS）").strong());
            spec_list_editor(
                ui,
                &mut self.cfg.https_domains,
                &mut self.new_https_domain,
                "app.example.com:127.0.0.1:8443",
                &mut error,
                |spec| {
                    DomainForward::parse(spec, ForwardKind::HttpsDomain)
                        .map(|_| ())
                        .map_err(|e| e.to_string())
                },
            );
            if let Some(error) = error {
                self.client_status = error;
            }
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                ui.label("限速 Rate limit（字节/秒/方向，留空或0=不限）");
                ui.add(
                    egui::TextEdit::singleline(&mut self.cfg.rate_limit_bps)
                        .hint_text("1048576")
                        .desired_width(120.0),
                );
            });
            theme::hint(
                ui,
                "改完后重启本机客户端生效。服务端状态仪表盘在服务端开启（--dashboard，默认 http://127.0.0.1:7500，只读）。",
            );
        });
    }

    /// TLS settings + live TLS status, inside the connection card
    /// where the server/token fields are — surfaced, not buried
    /// in a settings page. Edits apply to the next connect/start
    /// (each attempt snapshots them).
    fn show_tls_section(&mut self, ui: &mut egui::Ui, connecting: bool) {
        ui.add_space(10.0);
        ui.separator();
        ui.add_space(6.0);
        theme::section_title(ui, "TLS 加密与服务器身份 TLS");
        theme::hint(
            ui,
            "所有连接都走 TLS 加密，旧版明文服务端连不上。首次连接会弹窗让你核对服务器指纹，确认后保存，之后自动核对。All connections are TLS-encrypted; old plaintext servers cannot connect.",
        );

        // Live connection details, per role.
        if let Some(info) = self.operator_tls.clone() {
            if self.operator_connected() {
                ui.add_space(6.0);
                show_tls_info(ui, "操作端 Operator", &info);
            }
        }
        if let Some(info) = self.client_tls.clone() {
            if matches!(
                self.client_state,
                ClientState::Starting | ClientState::Running
            ) {
                ui.add_space(6.0);
                show_tls_info(ui, "本机客户端 This machine", &info);
            }
        }

        ui.add_space(8.0);
        ui.label(
            egui::RichText::new("期望指纹 Expected fingerprint（可选，留空=首次连接弹窗确认）")
                .small()
                .color(theme::MUTED),
        );
        ui.add_enabled(
            !connecting,
            egui::TextEdit::singleline(&mut self.cfg.tls_fingerprint)
                .hint_text("SHA256:AA:BB:…（服务端启动时会打印）")
                .font(egui::FontId::monospace(12.0))
                .desired_width(f32::INFINITY),
        );
        if let Err(e) = parse_tls_fingerprint(&self.cfg.tls_fingerprint) {
            ui.label(egui::RichText::new(e).small().color(theme::RED));
        }
        ui.add_space(4.0);
        ui.label(
            egui::RichText::new("CA 证书文件 CA certificate (PEM)（可选，留空=系统公共根证书）")
                .small()
                .color(theme::MUTED),
        );
        ui.horizontal(|ui| {
            ui.add_enabled(
                !connecting,
                egui::TextEdit::singleline(&mut self.cfg.tls_ca_cert)
                    .hint_text("留空即可；自建 CA 时填 PEM 文件路径")
                    .desired_width(218.0),
            );
            if ui
                .add_enabled(
                    !connecting && self.dialog.is_none(),
                    egui::Button::new("浏览…"),
                )
                .clicked()
            {
                self.pick_tls_file(TlsFileKind::CaCert);
            }
        });
        ui.add_space(4.0);
        ui.label(
            egui::RichText::new(
                "mTLS 客户端证书 Client certificate (PEM)（可选，服务端要求双向认证时填）",
            )
            .small()
            .color(theme::MUTED),
        );
        ui.horizontal(|ui| {
            ui.add_enabled(
                !connecting,
                egui::TextEdit::singleline(&mut self.cfg.tls_client_cert)
                    .hint_text("留空=不出示客户端证书")
                    .desired_width(218.0),
            );
            if ui
                .add_enabled(
                    !connecting && self.dialog.is_none(),
                    egui::Button::new("浏览…"),
                )
                .clicked()
            {
                self.pick_tls_file(TlsFileKind::ClientCert);
            }
        });
        ui.add_space(4.0);
        ui.label(
            egui::RichText::new("mTLS 客户端私钥 Client key (PEM)（与证书一起填）")
                .small()
                .color(theme::MUTED),
        );
        ui.horizontal(|ui| {
            ui.add_enabled(
                !connecting,
                egui::TextEdit::singleline(&mut self.cfg.tls_client_key)
                    .hint_text("私钥文件路径，权限请设为仅本人可读")
                    .desired_width(218.0),
            );
            if ui
                .add_enabled(
                    !connecting && self.dialog.is_none(),
                    egui::Button::new("浏览…"),
                )
                .clicked()
            {
                self.pick_tls_file(TlsFileKind::ClientKey);
            }
        });
        // mTLS configuration status, visible before connecting.
        let cert_set = !self.cfg.tls_client_cert.trim().is_empty();
        let key_set = !self.cfg.tls_client_key.trim().is_empty();
        match (cert_set, key_set) {
            (true, true) => theme::hint(
                ui,
                "mTLS 状态：客户端证书已配置，下次连接/启动时出示；token 仍然必填。Client certificate configured; token still required.",
            ),
            (false, false) => theme::hint(
                ui,
                "mTLS 状态：未配置客户端证书。服务端开启 --tls-client-ca 时必须填上面两项（用 cert 子命令生成）。",
            ),
            _ => {
                ui.label(
                    egui::RichText::new(
                        "mTLS 客户端证书和私钥必须一起填（或都留空）。Client certificate and key must be set together.",
                    )
                    .small()
                    .color(theme::RED),
                );
            }
        }
        ui.add_space(4.0);
        ui.label(
            egui::RichText::new("服务器名 Server name（可选，留空=用服务器地址里的主机名）")
                .small()
                .color(theme::MUTED),
        );
        ui.add_enabled(
            !connecting,
            egui::TextEdit::singleline(&mut self.cfg.tls_server_name)
                .hint_text("证书里的名字与地址主机名不同时才填")
                .desired_width(f32::INFINITY),
        );
        ui.add_space(4.0);
        ui.label(
            egui::RichText::new("已保存指纹文件 Known-hosts file（可选，留空=默认位置）")
                .small()
                .color(theme::MUTED),
        );
        ui.add_enabled(
            !connecting,
            egui::TextEdit::singleline(&mut self.cfg.tls_known_hosts)
                .hint_text("留空用默认位置")
                .desired_width(f32::INFINITY),
        );
        let known_hosts_field = self.cfg.tls_known_hosts.trim();
        let effective = effective_known_hosts_path(if known_hosts_field.is_empty() {
            None
        } else {
            Some(std::path::Path::new(known_hosts_field))
        });
        theme::hint(
            ui,
            &match effective {
                Some(path) => format!("实际使用的文件：{}", path.display()),
                None => "实际使用的文件：（系统配置目录未知，请在上面填一个路径）".to_string(),
            },
        );

        ui.add_space(8.0);
        ui.label(
            egui::RichText::new(format!(
                "已保存的指纹 Saved fingerprint（{}）",
                sanitize(self.cfg.server.trim(), 128)
            ))
            .small()
            .color(theme::MUTED),
        );
        let mut forget_clicked = false;
        match &self.saved_pin {
            Some(Ok(Some(fp))) => {
                fingerprint_label(ui, fp);
                if ui
                    .button("忘记已保存指纹 Forget saved fingerprint")
                    .clicked()
                {
                    forget_clicked = true;
                }
                theme::hint(
                    ui,
                    "只有确认服务器有意更换了证书/身份时才忘记；忘记后下次连接会重新弹窗核对。",
                );
            }
            Some(Ok(None)) => {
                theme::hint(ui, "尚未保存。首次连接确认后会自动保存到这里。");
            }
            Some(Err(e)) => {
                ui.label(
                    egui::RichText::new(sanitize(e, 512))
                        .small()
                        .color(theme::AMBER),
                );
            }
            None => {
                theme::hint(ui, "读取中…");
            }
        }
        if forget_clicked {
            self.forget_confirm = true;
        }
        if !self.tls_status.is_empty() {
            ui.add_space(4.0);
            ui.label(egui::RichText::new(&self.tls_status).small().color(
                if self.tls_status_error {
                    theme::RED
                } else {
                    theme::MUTED
                },
            ));
        }
        theme::hint(ui, "以上 TLS 设置在下次连接/启动客户端时生效。");
    }

    /// One modal at a time, in priority order: first-use trust
    /// prompt, fingerprint mismatch, forget confirmation.
    fn show_modals(&mut self, ctx: &egui::Context) {
        if self.trust_prompt.is_some() {
            self.show_trust_modal(ctx);
        } else if self.mismatch_modal.is_some() {
            self.show_mismatch_modal(ctx);
        } else if self.forget_confirm {
            self.show_forget_modal(ctx);
        }
    }

    /// Clear keyboard focus once when a modal first appears, so
    /// a stray Enter (e.g. from the shell input) can never land
    /// on a trust button. Tabbing to a button afterwards is a
    /// deliberate act and still works.
    fn clear_focus_once(&mut self, ctx: &egui::Context, key: &str) {
        if self.focus_cleared_modal != key {
            self.focus_cleared_modal = key.to_string();
            ctx.memory_mut(|m| {
                if let Some(id) = m.focused() {
                    m.surrender_focus(id);
                }
            });
            self.release_all_input();
            self.desktop_focused = false;
        }
    }

    fn show_trust_modal(&mut self, ctx: &egui::Context) {
        let Some(info) = self.trust_prompt.clone() else {
            return;
        };
        self.clear_focus_once(ctx, &format!("trust-{}", info.id));
        let roles_zh = info
            .roles
            .iter()
            .map(|r| r.label_zh())
            .collect::<Vec<_>>()
            .join("和");
        let roles_en = info
            .roles
            .iter()
            .map(|r| r.label_en())
            .collect::<Vec<_>>()
            .join(" + ");
        let remaining = self
            .trust_prompt_shown_at
            .map(|t| {
                TRUST_PROMPT_TIMEOUT
                    .as_secs()
                    .saturating_sub(t.elapsed().as_secs())
            })
            .unwrap_or(TRUST_PROMPT_TIMEOUT.as_secs());
        let escape = ctx.input(|i| i.key_pressed(egui::Key::Escape));
        let mut action: Option<bool> = None;
        let mut open = true;
        modal_backdrop(ctx);
        egui::Window::new("首次连接：确认服务器身份 First connection")
            .order(egui::Order::Foreground)
            .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
            .collapsible(false)
            .resizable(false)
            .movable(false)
            .default_width(580.0)
            .open(&mut open)
            .show(ctx, |ui| {
                ui.label(format!(
                    "{}正在连接服务器 {}。这是第一次连接这台服务器（它的指纹还没有保存过），所以先请你确认它真的是你的服务器。在你确认之前，不会发送任何 token。",
                    roles_zh,
                    sanitize(&info.server, 256)
                ));
                ui.label(
                    egui::RichText::new(format!(
                        "The {} is connecting to {} for the first time. No token has been sent yet.",
                        roles_en,
                        sanitize(&info.server, 256)
                    ))
                    .small()
                    .color(theme::MUTED),
                );
                ui.add_space(8.0);
                ui.label(
                    egui::RichText::new("服务器出示的 TLS 指纹 Fingerprint presented by the server：")
                        .small()
                        .color(theme::MUTED),
                );
                theme::card().show(ui, |ui| {
                    fingerprint_label(ui, &info.fingerprint);
                });
                ui.add_space(8.0);
                ui.label(
                    "请到服务器上核对：服务端启动时会打印（并记录）它自己的 TLS 指纹。把上面这串和服务器打印的那串逐字对比，完全一致才点「信任并保存」。信任后指纹会被保存，以后每次连接自动核对；哪天对不上了会直接拒绝连接。",
                );
                if let Some(ca_error) = &info.ca_error {
                    ui.add_space(6.0);
                    theme::warning_banner(
                        ui,
                        &format!(
                            "自动验证没有通过，原因：{}。自签名证书会出现这种情况，所以才需要你手动核对指纹。",
                            sanitize(ca_error, 512)
                        ),
                    );
                }
                ui.add_space(6.0);
                theme::error_banner(
                    ui,
                    "如果指纹对不上，或者你根本不知道这台服务器是谁，请点「取消」，不要信任。If it does not match, or you do not recognize this server, cancel — do not trust it.",
                );
                if info.queued > 0 {
                    ui.add_space(6.0);
                    theme::hint(
                        ui,
                        &format!(
                            "还有 {} 个连接在排队等待确认，处理完这个会依次出现。",
                            info.queued
                        ),
                    );
                }
                ui.add_space(6.0);
                theme::hint(
                    ui,
                    &format!("约 {} 秒后自动取消（相当于点「取消」）。", remaining),
                );
                ui.add_space(10.0);
                ui.horizontal(|ui| {
                    if ui.button("取消 Cancel").clicked() {
                        action = Some(false);
                    }
                    let resp = ui.add(
                        egui::Button::new(
                            egui::RichText::new("信任并保存 Trust & save")
                                .strong()
                                .color(theme::ON_ACCENT),
                        )
                        .fill(theme::PRIMARY)
                        .corner_radius(egui::CornerRadius::same(8)),
                    );
                    if resp.clicked() {
                        action = Some(true);
                    }
                });
            });
        if escape || !open {
            action = Some(false);
        }
        if let Some(trust) = action {
            self.decide_trust_prompt(trust);
        }
    }

    fn show_mismatch_modal(&mut self, ctx: &egui::Context) {
        let Some(modal) = self
            .mismatch_modal
            .as_ref()
            .map(|m| (m.role, m.server.clone(), m.info))
        else {
            return;
        };
        let (role, server, info) = modal;
        self.clear_focus_once(ctx, &format!("mismatch-{}", info.actual));
        let escape = ctx.input(|i| i.key_pressed(egui::Key::Escape));
        let mut close = false;
        let mut open = true;
        modal_backdrop(ctx);
        egui::Window::new("警告：TLS 指纹不一致，已拒绝连接 Fingerprint mismatch")
            .order(egui::Order::Foreground)
            .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
            .collapsible(false)
            .resizable(false)
            .movable(false)
            .default_width(580.0)
            .open(&mut open)
            .show(ctx, |ui| {
                match info.kind {
                    MismatchKind::FingerprintMismatch => {
                        ui.label(format!(
                            "{}连接服务器 {} 时，服务器出示的指纹和已保存/填写的指纹对不上。连接已被拒绝，没有发送 token，也不会自动重连。",
                            role.label_zh(),
                            sanitize(&server, 256)
                        ));
                        ui.add_space(8.0);
                        ui.label(
                            egui::RichText::new("已保存/填写的指纹 Expected (saved or configured)：")
                                .small()
                                .color(theme::MUTED),
                        );
                        theme::card().show(ui, |ui| fingerprint_label(ui, &info.expected));
                        ui.add_space(6.0);
                        ui.label(
                            egui::RichText::new("服务器出示的指纹 Actual (presented by the server)：")
                                .small()
                                .color(theme::RED),
                        );
                        theme::card().show(ui, |ui| fingerprint_label(ui, &info.actual));
                        ui.add_space(8.0);
                        ui.label(
                            "先到服务器上核对它启动时打印的指纹。只有确认是服务器有意更换了证书/身份时，才在左侧连接卡片里点「忘记已保存指纹」，然后重新连接并再次逐字核对新指纹。如果不是你换的，可能有人在冒充这台服务器——不要连接，先联系服务器管理员。",
                        );
                    }
                    MismatchKind::PinConflict => {
                        ui.label(format!(
                            "设置里填写的指纹和已保存的指纹对不上（服务器 {}），所以尚未连接，也没有发送 token。",
                            sanitize(&server, 256)
                        ));
                        ui.add_space(8.0);
                        ui.label(
                            egui::RichText::new("已保存的指纹 Saved pin：")
                                .small()
                                .color(theme::MUTED),
                        );
                        theme::card().show(ui, |ui| fingerprint_label(ui, &info.expected));
                        ui.add_space(6.0);
                        ui.label(
                            egui::RichText::new("设置里填写的指纹 Configured in settings：")
                                .small()
                                .color(theme::RED),
                        );
                        theme::card().show(ui, |ui| fingerprint_label(ui, &info.actual));
                        ui.add_space(8.0);
                        ui.label(
                            "请到服务器上核对它启动时打印的指纹，确认哪一个是对的：填错了就改对设置里的指纹；只有确认服务器有意更换了证书/身份时，才在左侧连接卡片里点「忘记已保存指纹」。",
                        );
                    }
                }
                ui.add_space(8.0);
                theme::hint(
                    ui,
                    "这里没有「仍然连接」的选项：指纹对不上时连接就是不能建立。There is no connect-anyway option.",
                );
                ui.add_space(10.0);
                if ui.button("关闭 Close").clicked() {
                    close = true;
                }
            });
        if escape || !open {
            close = true;
        }
        if close {
            self.mismatch_modal = None;
        }
    }

    fn show_forget_modal(&mut self, ctx: &egui::Context) {
        self.clear_focus_once(ctx, "forget");
        let server = self
            .saved_pin_key
            .as_ref()
            .map(|(server, _)| server.clone())
            .unwrap_or_else(|| self.cfg.server.trim().to_string());
        let saved = match &self.saved_pin {
            Some(Ok(Some(fp))) => Some(*fp),
            _ => None,
        };
        let escape = ctx.input(|i| i.key_pressed(egui::Key::Escape));
        let mut action: Option<bool> = None;
        let mut open = true;
        modal_backdrop(ctx);
        egui::Window::new("忘记已保存的指纹？ Forget saved fingerprint")
            .order(egui::Order::Foreground)
            .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
            .collapsible(false)
            .resizable(false)
            .movable(false)
            .default_width(540.0)
            .open(&mut open)
            .show(ctx, |ui| {
                ui.label(format!(
                    "将忘记服务器 {} 已保存的指纹：",
                    sanitize(&server, 256)
                ));
                if let Some(fp) = saved {
                    ui.add_space(6.0);
                    theme::card().show(ui, |ui| fingerprint_label(ui, &fp));
                }
                ui.add_space(8.0);
                theme::warning_banner(
                    ui,
                    "只有在确认服务器有意更换了证书/身份（例如重装服务端、轮换证书）时才这样做。忘记后，下次连接会像首次连接一样弹窗要求重新核对；如果服务器其实是被冒充的，忘记旧指纹会让你失去发现冒充的机会。",
                );
                ui.add_space(10.0);
                ui.horizontal(|ui| {
                    if ui.button("取消 Cancel").clicked() {
                        action = Some(false);
                    }
                    let resp = ui.add(
                        egui::Button::new(
                            egui::RichText::new("确认忘记 Forget")
                                .strong()
                                .color(theme::ON_ACCENT),
                        )
                        .fill(theme::RED)
                        .corner_radius(egui::CornerRadius::same(8)),
                    );
                    if resp.clicked() {
                        action = Some(true);
                    }
                });
            });
        if escape || !open {
            action = Some(false);
        }
        match action {
            Some(true) => self.forget_saved_pin_now(),
            Some(false) => self.forget_confirm = false,
            None => {}
        }
    }

    fn show_shell(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            egui::ComboBox::from_label("Shell")
                .selected_text(self.cfg.shell.clone())
                .show_ui(ui, |ui| {
                    for name in ["auto", "sh", "cmd", "powershell"] {
                        ui.selectable_value(&mut self.cfg.shell, name.to_string(), name);
                    }
                });
            let resp = ui.text_edit_singleline(&mut self.shell_input);
            let can_run =
                self.operator_connected() && self.selected_client.is_some() && !self.shell_running;
            let run = ui.add_enabled(can_run, egui::Button::new("Run")).clicked()
                || (resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) && can_run);
            if run {
                self.run_shell();
            }
            if self.shell_running {
                if ui
                    .add_enabled(!self.shell_cancelling, egui::Button::new("Cancel"))
                    .clicked()
                {
                    self.cancel_shell();
                }
                ui.label(if self.shell_cancelling {
                    "cancelling …"
                } else {
                    "running …"
                });
            }
            if ui.button("Clear").clicked() {
                self.shell_lines.clear();
                self.shell_bytes = 0;
                self.shell_exit = None;
            }
            ui.label("timeout (s)");
            ui.add(egui::DragValue::new(&mut self.shell_timeout_secs).range(1..=3600));
        });
        if let Some(exit) = &self.shell_exit {
            ui.label(exit);
        }
        let row_height = ui.text_style_height(&egui::TextStyle::Monospace);
        egui::ScrollArea::vertical()
            .id_salt("shell-output")
            .stick_to_bottom(true)
            .show_rows(ui, row_height, self.shell_lines.len(), |ui, range| {
                for i in range {
                    if let Some((stderr, line)) = self.shell_lines.get(i) {
                        let text = egui::RichText::new(line).monospace();
                        let text = if *stderr {
                            text.color(theme::RED)
                        } else {
                            text
                        };
                        ui.add(egui::Label::new(text).wrap_mode(egui::TextWrapMode::Extend));
                    }
                }
            });
    }

    fn show_files(&mut self, ui: &mut egui::Ui) {
        let transfer_active = self.pending_transfer.is_some() || self.dialog.is_some();
        ui.horizontal(|ui| {
            ui.label("Path");
            ui.text_edit_singleline(&mut self.file_path);
            if ui
                .add_enabled(self.operator_connected(), egui::Button::new("List"))
                .clicked()
            {
                self.list_dir();
            }
            if ui
                .add_enabled(self.operator_connected(), egui::Button::new("Up"))
                .clicked()
            {
                self.file_path = parent_remote_path(&self.file_path);
                self.list_dir();
            }
            if ui
                .add_enabled(
                    self.operator_connected() && !transfer_active,
                    egui::Button::new("Download"),
                )
                .clicked()
            {
                self.download_selected();
            }
            if ui
                .add_enabled(
                    self.operator_connected() && !transfer_active,
                    egui::Button::new("Upload"),
                )
                .clicked()
            {
                self.upload_picked();
            }
            if self.pending_transfer.is_some() && ui.button("Cancel transfer").clicked() {
                self.cancel_transfer();
            }
        });
        if !self.file_error.is_empty() {
            theme::error_banner(ui, &self.file_error.clone());
        }
        if !self.transfer_status.is_empty() {
            ui.label(&self.transfer_status);
        }
        if let Some((done, total)) = self.transfer_progress {
            let frac = if total > 0 {
                (done as f32 / total as f32).clamp(0.0, 1.0)
            } else {
                0.0
            };
            ui.add(egui::ProgressBar::new(frac).show_percentage());
        }
        let row_height = ui.spacing().interact_size.y;
        let total = self.file_entries.len();
        let mut navigate: Option<String> = None;
        let mut select: Option<usize> = None;
        egui::ScrollArea::vertical().id_salt("files").show_rows(
            ui,
            row_height,
            total,
            |ui, range| {
                for i in range {
                    let entry = &self.file_entries[i];
                    let safe = entry_name_safe(&entry.name);
                    let label = if entry.is_dir {
                        format!("{}/", sanitize(&entry.name, 256))
                    } else {
                        format!("{}  ({} bytes)", sanitize(&entry.name, 256), entry.size)
                    };
                    let resp = ui.selectable_label(self.selected_entry == Some(i), label);
                    if resp.clicked() {
                        select = Some(i);
                    }
                    if resp.double_clicked() && entry.is_dir && safe {
                        navigate = Some(join_remote_path(&self.file_path, &entry.name));
                    }
                }
            },
        );
        if let Some(i) = select {
            self.selected_entry = Some(i);
        }
        if let Some(path) = navigate {
            self.file_path = path;
            self.list_dir();
        }
    }
}

impl GuiApp {
    fn show_desktop(&mut self, ctx: &egui::Context, ui: &mut egui::Ui) {
        let format_ok = DesktopFormat::parse(self.cfg.desktop_format.trim()).is_some();
        ui.horizontal(|ui| {
            if self.desktop_session.is_some() || self.pending_desktop.is_some() {
                if ui.button("Stop desktop").clicked() {
                    self.stop_desktop();
                }
                if self.pending_desktop.is_some() {
                    ui.label("starting …");
                }
            } else if ui
                .add_enabled(
                    self.operator_connected() && self.selected_client.is_some() && format_ok,
                    egui::Button::new("Start desktop"),
                )
                .clicked()
            {
                self.start_desktop();
            }
            if let Some((w, h)) = self.desktop_size {
                ui.label(format!(
                    "screen {}x{} · {} frames",
                    w, h, self.desktop_frames
                ));
            }
        });
        ui.horizontal(|ui| {
            ui.label("fps");
            ui.add(egui::Slider::new(&mut self.cfg.desktop_fps, 1..=60));
            ui.label("quality");
            ui.add(egui::Slider::new(&mut self.cfg.desktop_quality, 1..=100));
            egui::ComboBox::from_label("format")
                .selected_text(self.cfg.desktop_format.clone())
                .show_ui(ui, |ui| {
                    for name in ["diff", "jpeg", "png"] {
                        ui.selectable_value(&mut self.cfg.desktop_format, name.to_string(), name);
                    }
                });
        });
        ui.label(
            egui::RichText::new(
                "fps (1-60) / quality / format apply to the next desktop session. For diff, quality is the compression level: 1-33 fast, 34-85 balanced, 86-100 max (lossless at every level).",
            )
            .weak()
            .small(),
        );
        // Multi-monitor selector: list the selected client's
        // displays once (and on demand), then show one display or
        // all of them stitched. Switching mid-session forces a
        // keyframe at the new canvas size on the client.
        if self.operator_connected()
            && self.selected_client.is_some()
            && self.desktop_monitors_client != self.selected_client
            && !self.desktop_monitors_pending
        {
            self.request_desktop_monitors();
        }
        ui.horizontal(|ui| {
            ui.label("显示器 Display");
            let selected_text = match self.desktop_monitor_selection {
                MonitorSelection::All => "全部拼接 All displays".to_string(),
                MonitorSelection::Single(index) => self
                    .desktop_monitors
                    .iter()
                    .find(|m| m.index == index)
                    .map(monitor_label)
                    .unwrap_or_else(|| format!("显示器 {} Display {}", index, index)),
            };
            let mut selection = self.desktop_monitor_selection;
            egui::ComboBox::from_id_salt("yuanqi-desktop-monitor")
                .selected_text(selected_text)
                .show_ui(ui, |ui| {
                    ui.selectable_value(
                        &mut selection,
                        MonitorSelection::All,
                        "全部拼接 All displays",
                    );
                    for m in &self.desktop_monitors {
                        ui.selectable_value(
                            &mut selection,
                            MonitorSelection::Single(m.index),
                            monitor_label(m),
                        );
                    }
                });
            if selection != self.desktop_monitor_selection {
                self.desktop_monitor_selection = selection;
                self.apply_monitor_selection();
            }
            if ui
                .add_enabled(
                    self.operator_connected()
                        && self.selected_client.is_some()
                        && !self.desktop_monitors_pending,
                    egui::Button::new("刷新 Refresh"),
                )
                .clicked()
            {
                self.desktop_monitors_client = None;
                self.request_desktop_monitors();
            }
            if !self.desktop_monitor_status.is_empty() {
                ui.label(
                    egui::RichText::new(&self.desktop_monitor_status)
                        .weak()
                        .small(),
                );
            }
        });
        // Clipboard sync switch: independent of the desktop
        // session (works without screen sharing), default off.
        // The remote client must also have opted in
        // (--clipboard); refusal shows in the status line and
        // flips the switch back off.
        ui.horizontal(|ui| {
            let mut on = self.clipboard_on;
            let resp = ui.add_enabled(
                self.operator_connected() && self.selected_client.is_some(),
                egui::Checkbox::new(&mut on, "剪贴板同步 Clipboard sync（文本，上限64KiB）"),
            );
            if resp.changed() {
                if let Some(client_id) = self.selected_client {
                    self.clipboard_on = on;
                    self.clipboard_status = if on {
                        "等待对方确认… waiting for the client to confirm".to_string()
                    } else {
                        "剪贴板同步已关闭 clipboard sync off".to_string()
                    };
                    if !self.send(BackendCmd::SetClipboardSync {
                        client_id,
                        enabled: on,
                    }) {
                        self.clipboard_on = false;
                        self.clipboard_status = "backend unavailable".to_string();
                    }
                }
            }
            if !self.clipboard_status.is_empty() {
                ui.label(egui::RichText::new(&self.clipboard_status).weak().small());
            }
        });
        if !format_ok {
            ui.label(
                egui::RichText::new(format!(
                    "bad desktop format {:?} in settings — pick diff, jpeg or png above",
                    self.cfg.desktop_format
                ))
                .color(theme::RED),
            );
        }
        if !self.desktop_error.is_empty() {
            ui.label(egui::RichText::new(&self.desktop_error).color(theme::RED));
        }
        if self.desktop_session.is_none() {
            self.desktop_focused = false;
            self.stashed_keys.clear();
            ui.label("Start the desktop session to watch the selected client's screen. Click the picture, then type or click to send input. The remote client must share its screen.");
            return;
        }
        let (Some(tex), Some((fw, fh))) = (self.desktop_texture.clone(), self.desktop_size) else {
            ui.label("waiting for the first frame …");
            return;
        };
        if fw == 0 || fh == 0 {
            ui.label("remote screen has zero size");
            return;
        }
        let avail = ui.available_size();
        if avail.x < 10.0 || avail.y < 10.0 {
            return;
        }
        let scale = (avail.x / fw as f32).min(avail.y / fh as f32).min(1.0);
        let size = egui::vec2((fw as f32 * scale).max(1.0), (fh as f32 * scale).max(1.0));
        // Stable widget id (M12): focus must not drift when error
        // labels appear/disappear around the picture.
        let id = egui::Id::new("yuanqi-desktop-view");
        let (rect, _) = ui.allocate_exact_size(size, egui::Sense::hover());
        let resp = ui.interact(rect, id, egui::Sense::click_and_drag());
        ui.painter().image(
            tex.id(),
            rect,
            egui::Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0)),
            egui::Color32::WHITE,
        );
        if let Some((cx, cy, true)) = self.desktop_cursor {
            // Remote pointer, drawn locally (capture excludes the
            // cursor sprite). Classic arrow: white fill, dark edge.
            let px = rect.min.x + cx as f32 / fw as f32 * rect.width();
            let py = rect.min.y + cy as f32 / fh as f32 * rect.height();
            let tip = egui::pos2(px, py);
            let pts = vec![
                tip,
                tip + egui::vec2(0.0, 16.0),
                tip + egui::vec2(4.5, 12.0),
                tip + egui::vec2(7.0, 18.0),
                tip + egui::vec2(9.5, 17.0),
                tip + egui::vec2(7.0, 11.0),
                tip + egui::vec2(12.0, 11.0),
            ];
            ui.painter().add(egui::Shape::convex_polygon(
                pts,
                egui::Color32::WHITE,
                egui::Stroke::new(1.2_f32, egui::Color32::BLACK),
            ));
        }
        let focused = resp.has_focus();
        if focused {
            // Visible focus ring + lock Tab/arrows/Escape to us.
            ui.painter().rect_stroke(
                rect,
                0.0,
                egui::Stroke::new(2.0_f32, theme::PRIMARY),
                egui::StrokeKind::Inside,
            );
            ctx.memory_mut(|mem| {
                mem.set_focus_lock_filter(
                    id,
                    egui::EventFilter {
                        tab: true,
                        horizontal_arrows: true,
                        vertical_arrows: true,
                        escape: true,
                    },
                );
            });
        } else if self.desktop_focused && !self.pressed_keys.is_empty() {
            // Focus left the picture: never leave remote keys held.
            self.release_all_input();
        }
        self.desktop_focused = focused;
        ui.label(if focused {
            "keyboard/mouse go to the remote machine (click elsewhere to release)"
        } else {
            "click the picture to send keyboard/mouse to the remote machine"
        });

        let to_remote = |pos: egui::Pos2| -> (u16, u16) {
            let x = ((pos.x - rect.min.x) / rect.width() * fw as f32).floor();
            let y = ((pos.y - rect.min.y) / rect.height() * fh as f32).floor();
            (
                x.clamp(0.0, (fw - 1) as f32) as u16,
                y.clamp(0.0, (fh - 1) as f32) as u16,
            )
        };

        // Mouse (M13): button press/release edges for left/middle/
        // right, drag moves while a button is held, wheel as
        // buttons 4/5, hover moves only while focused.
        let events = ctx.input(|i| i.events.clone());
        for ev in &events {
            match ev {
                egui::Event::PointerButton {
                    pos,
                    button,
                    pressed,
                    ..
                } => {
                    let Some(remote_button) = remote_mouse_button(*button) else {
                        continue;
                    };
                    if *pressed {
                        if !rect.contains(*pos) {
                            continue;
                        }
                        resp.request_focus();
                        self.desktop_focused = true;
                        let (x, y) = to_remote(*pos);
                        self.send_desktop_input(0, x, y, 0, 0);
                        self.desktop_last_pos = Some((x, y));
                        if self.pressed_buttons.insert(remote_button) {
                            self.send_desktop_input(1, x, y, remote_button, 1);
                        }
                    } else if self.pressed_buttons.remove(&remote_button) {
                        // Release lands even outside the picture, at
                        // the clamped position, so buttons never stick.
                        let (x, y) = to_remote(*pos);
                        self.send_desktop_input(0, x, y, 0, 0);
                        self.desktop_last_pos = Some((x, y));
                        self.send_desktop_input(1, x, y, remote_button, 0);
                    }
                }
                egui::Event::PointerMoved(pos) => {
                    let dragging = !self.pressed_buttons.is_empty();
                    if (focused || dragging) && rect.contains(*pos) {
                        let (x, y) = to_remote(*pos);
                        let changed = self.desktop_last_pos != Some((x, y));
                        let due = match self.desktop_last_move_sent {
                            Some(t) => t.elapsed() > Duration::from_millis(30),
                            None => true,
                        };
                        if changed && (due || dragging) {
                            self.send_desktop_input(0, x, y, 0, 0);
                            self.desktop_last_pos = Some((x, y));
                            self.desktop_last_move_sent = Some(Instant::now());
                        }
                    }
                }
                egui::Event::MouseWheel { unit, delta, .. }
                    if focused && resp.hovered() && delta.y != 0.0 =>
                {
                    let button = if delta.y > 0.0 { 4 } else { 5 };
                    let notches = match unit {
                        egui::MouseWheelUnit::Line => delta.y.abs().round(),
                        egui::MouseWheelUnit::Point => (delta.y.abs() / 50.0).ceil(),
                        egui::MouseWheelUnit::Page => delta.y.abs() * 10.0,
                    }
                    .clamp(1.0, 10.0) as u32;
                    let (x, y) = self.desktop_last_pos.unwrap_or((0, 0));
                    for _ in 0..notches {
                        self.send_desktop_input(1, x, y, button, 1);
                        self.send_desktop_input(1, x, y, button, 0);
                    }
                }
                _ => {}
            }
        }

        // Keyboard (M12): only while the picture has focus.
        if focused || self.desktop_focused {
            // Modifier-only changes produce no Key event; diff the
            // polled state so Ctrl/Alt/Shift themselves reach the
            // remote before the keys they modify.
            let modifiers = ctx.input(|i| i.modifiers);
            if self.window_focused {
                self.sync_modifiers(modifiers);
            }

            let mut frame_events: Vec<egui::Event> = std::mem::take(&mut self.stashed_keys);
            frame_events.extend(events.iter().cloned());
            // Characters already produced by a Key press this frame
            // must not be typed again via Event::Text.
            let mut key_chars: Vec<char> = Vec::new();
            for ev in &frame_events {
                if let egui::Event::Key {
                    key,
                    pressed: true,
                    repeat: false,
                    modifiers,
                    ..
                } = ev
                {
                    if let Some(c) = key_char(*key, modifiers.shift) {
                        key_chars.push(c);
                    }
                }
            }
            for ev in &frame_events {
                match ev {
                    egui::Event::Key {
                        key,
                        pressed,
                        repeat,
                        modifiers,
                        ..
                    } => {
                        if *repeat {
                            continue; // remote auto-repeat handles holds
                        }
                        let Some(keysym) = egui_key_to_keysym(*key) else {
                            continue;
                        };
                        if *pressed {
                            self.sync_modifiers(*modifiers);
                            self.key_down(keysym);
                        } else {
                            self.key_up(keysym);
                            self.sync_modifiers(*modifiers);
                        }
                    }
                    egui::Event::Text(text) => {
                        // Composed/IME text and anything the Key
                        // path did not cover. With Ctrl/Alt held the
                        // Key event already carries the shortcut.
                        if modifiers.ctrl || modifiers.alt || modifiers.mac_cmd {
                            continue;
                        }
                        for c in text.chars().take(4096) {
                            if let Some(pos) = key_chars.iter().position(|k| *k == c) {
                                key_chars.remove(pos);
                                continue;
                            }
                            self.tap_char(c);
                        }
                    }
                    egui::Event::Ime(egui::ImeEvent::Commit(text)) => {
                        for c in text.chars().take(4096) {
                            self.tap_char(c);
                        }
                    }
                    egui::Event::Paste(text) => {
                        // Ctrl+V already went to the remote as a key
                        // shortcut (remote clipboard); only type a
                        // paste that arrived without modifiers.
                        if !modifiers.ctrl && !modifiers.command {
                            for c in text.chars().take(4096) {
                                self.tap_char(c);
                            }
                        }
                    }
                    egui::Event::Copy => {
                        if !key_chars.contains(&'c') {
                            self.key_down(0x63);
                            self.key_up(0x63);
                        }
                    }
                    egui::Event::Cut => {
                        if !key_chars.contains(&'x') {
                            self.key_down(0x78);
                            self.key_up(0x78);
                        }
                    }
                    egui::Event::WindowFocused(false) => {
                        self.release_all_input();
                    }
                    _ => {}
                }
            }
        } else {
            self.stashed_keys.clear();
        }
    }
}

/// Full fingerprint, selectable and wrapped, in monospace.
fn fingerprint_label(ui: &mut egui::Ui, fp: &Fingerprint) {
    ui.add(
        egui::Label::new(
            egui::RichText::new(fp.to_string())
                .monospace()
                .small()
                .color(theme::PRIMARY),
        )
        .selectable(true)
        .wrap(),
    );
}

/// Live TLS details for one connected role in the connection card.
fn show_tls_info(ui: &mut egui::Ui, title: &str, info: &TlsConnectionInfo) {
    ui.label(
        egui::RichText::new(format!("{} · TLS 已加密 encrypted", title))
            .strong()
            .small()
            .color(theme::GREEN),
    );
    ui.label(
        egui::RichText::new(format!(
            "协议 {} · 密码套件 {}",
            info.protocol_version.as_deref().unwrap_or("TLS"),
            info.cipher_suite.as_deref().unwrap_or("unknown suite")
        ))
        .small()
        .color(theme::MUTED),
    );
    ui.label(
        egui::RichText::new(format!(
            "信任方式 {} · 服务器名 {}",
            trust_method_label(info.trust_method),
            sanitize(&info.server_name, 256)
        ))
        .small()
        .color(theme::MUTED),
    );
    ui.label(
        egui::RichText::new("指纹 Fingerprint：")
            .small()
            .color(theme::MUTED),
    );
    fingerprint_label(ui, &info.fingerprint);
    // mTLS status of this live connection, as confirmed by the
    // server where it reports it.
    let mtls_line = if info.client_cert_confirmed {
        match info.client_cert_fingerprint {
            Some(fp) => format!(
                "mTLS 双向认证已通过 · 客户端证书 {}",
                crate::tls_ui::short_fingerprint(&fp)
            ),
            None => "mTLS 双向认证已通过".to_string(),
        }
    } else if info.client_cert_configured {
        "mTLS 客户端证书已配置（服务端未要求出示）".to_string()
    } else if info.mtls_required == Some(true) {
        "mTLS 服务端要求客户端证书".to_string()
    } else {
        "mTLS 未启用（服务端未要求客户端证书）".to_string()
    };
    ui.label(
        egui::RichText::new(mtls_line)
            .small()
            .color(if info.client_cert_confirmed {
                theme::GREEN
            } else {
                theme::MUTED
            }),
    );
}

/// Dimmed full-window backdrop that swallows clicks, so a modal
/// really is modal (egui windows alone do not block the UI
/// behind them).
fn modal_backdrop(ctx: &egui::Context) {
    // Middle sits above the Background panels but below the
    // Foreground modal window (same-order layers stack by id
    // hash in egui, which would make click blocking a coin flip).
    egui::Area::new(egui::Id::new("modal-backdrop"))
        .order(egui::Order::Middle)
        .fixed_pos(egui::Pos2::ZERO)
        .show(ctx, |ui| {
            let rect = ctx.screen_rect();
            ui.painter().rect_filled(
                rect,
                egui::CornerRadius::ZERO,
                egui::Color32::from_rgba_unmultiplied(0, 0, 0, 170),
            );
            ui.allocate_rect(rect, egui::Sense::click_and_drag());
        });
}

fn remote_mouse_button(button: egui::PointerButton) -> Option<u32> {
    // X11 button numbering: 1 left, 2 middle, 3 right.
    match button {
        egui::PointerButton::Primary => Some(1),
        egui::PointerButton::Middle => Some(2),
        egui::PointerButton::Secondary => Some(3),
        egui::PointerButton::Extra1 | egui::PointerButton::Extra2 => None,
    }
}

/// Map an egui key to the X11 keysym of the *unshifted* key; Shift
/// travels as its own key event, so the remote produces the shifted
/// character itself (and Windows VK mapping stays in its table).
fn egui_key_to_keysym(key: egui::Key) -> Option<u32> {
    use egui::Key::*;
    let sym = match key {
        A => 0x61,
        B => 0x62,
        C => 0x63,
        D => 0x64,
        E => 0x65,
        F => 0x66,
        G => 0x67,
        H => 0x68,
        I => 0x69,
        J => 0x6a,
        K => 0x6b,
        L => 0x6c,
        M => 0x6d,
        N => 0x6e,
        O => 0x6f,
        P => 0x70,
        Q => 0x71,
        R => 0x72,
        S => 0x73,
        T => 0x74,
        U => 0x75,
        V => 0x76,
        W => 0x77,
        X => 0x78,
        Y => 0x79,
        Z => 0x7a,
        Num0 => 0x30,
        Num1 => 0x31,
        Num2 => 0x32,
        Num3 => 0x33,
        Num4 => 0x34,
        Num5 => 0x35,
        Num6 => 0x36,
        Num7 => 0x37,
        Num8 => 0x38,
        Num9 => 0x39,
        Enter => 0xff0d,
        Escape => 0xff1b,
        Tab => 0xff09,
        Backspace => 0xff08,
        Delete => 0xffff,
        Insert => 0xff63,
        Home => 0xff50,
        End => 0xff57,
        PageUp => 0xff55,
        PageDown => 0xff56,
        ArrowLeft => 0xff51,
        ArrowUp => 0xff52,
        ArrowRight => 0xff53,
        ArrowDown => 0xff54,
        F1 => 0xffbe,
        F2 => 0xffbf,
        F3 => 0xffc0,
        F4 => 0xffc1,
        F5 => 0xffc2,
        F6 => 0xffc3,
        F7 => 0xffc4,
        F8 => 0xffc5,
        F9 => 0xffc6,
        F10 => 0xffc7,
        F11 => 0xffc8,
        F12 => 0xffc9,
        F13 => 0xffca,
        F14 => 0xffcb,
        F15 => 0xffcc,
        F16 => 0xffcd,
        F17 => 0xffce,
        F18 => 0xffcf,
        F19 => 0xffd0,
        F20 => 0xffd1,
        F21 => 0xffd2,
        F22 => 0xffd3,
        F23 => 0xffd4,
        F24 => 0xffd5,
        F25 => 0xffd6,
        F26 => 0xffd7,
        F27 => 0xffd8,
        F28 => 0xffd9,
        F29 => 0xffda,
        F30 => 0xffdb,
        F31 => 0xffdc,
        F32 => 0xffdd,
        F33 => 0xffde,
        F34 => 0xffdf,
        F35 => 0xffe0,
        Space => 0x0020,
        Colon | Semicolon => 0x3b,                // ;
        Comma => 0x2c,                            // ,
        Period => 0x2e,                           // .
        Slash | Questionmark => 0x2f,             // /
        Backslash | Pipe => 0x5c,                 // backslash
        OpenBracket | OpenCurlyBracket => 0x5b,   // [
        CloseBracket | CloseCurlyBracket => 0x5d, // ]
        Backtick => 0x60,                         // `
        Minus => 0x2d,                            // -
        Plus | Equals => 0x3d,                    // =
        Quote => 0x27,                            // '
        Exclamationmark => 0x31,                  // 1 (shift gives !)
        Copy | Cut | Paste => return None,        // shortcuts ride the Key events
    };
    Some(sym)
}

/// The character a key press produces (US layout), used to avoid
/// typing the same character twice via Key + Text.
fn key_char(key: egui::Key, shift: bool) -> Option<char> {
    use egui::Key::*;
    let c = match key {
        A => 'a',
        B => 'b',
        C => 'c',
        D => 'd',
        E => 'e',
        F => 'f',
        G => 'g',
        H => 'h',
        I => 'i',
        J => 'j',
        K => 'k',
        L => 'l',
        M => 'm',
        N => 'n',
        O => 'o',
        P => 'p',
        Q => 'q',
        R => 'r',
        S => 's',
        T => 't',
        U => 'u',
        V => 'v',
        W => 'w',
        X => 'x',
        Y => 'y',
        Z => 'z',
        Num0 => '0',
        Num1 => '1',
        Num2 => '2',
        Num3 => '3',
        Num4 => '4',
        Num5 => '5',
        Num6 => '6',
        Num7 => '7',
        Num8 => '8',
        Num9 => '9',
        Space => ' ',
        Semicolon => ';',
        Colon => ':',
        Comma => ',',
        Period => '.',
        Slash => '/',
        Questionmark => '?',
        Backslash => '\\',
        Pipe => '|',
        OpenBracket => '[',
        CloseBracket => ']',
        OpenCurlyBracket => '{',
        CloseCurlyBracket => '}',
        Backtick => '`',
        Minus => '-',
        Plus => '+',
        Equals => '=',
        Quote => '\'',
        Exclamationmark => '!',
        _ => return None,
    };
    if shift {
        Some(match c {
            'a'..='z' => c.to_ascii_uppercase(),
            '1' => '!',
            '2' => '@',
            '3' => '#',
            '4' => '$',
            '5' => '%',
            '6' => '^',
            '7' => '&',
            '8' => '*',
            '9' => '(',
            '0' => ')',
            '-' => '_',
            '=' => '+',
            '[' => '{',
            ']' => '}',
            '\\' => '|',
            ';' => ':',
            '\'' => '"',
            ',' => '<',
            '.' => '>',
            '/' => '?',
            '`' => '~',
            other => other,
        })
    } else {
        Some(c)
    }
}

/// Keysym (plus Shift requirement) to type one character. ASCII
/// printable characters use their codepoint as keysym; shifted
/// symbols tap their base key with Shift. Non-ASCII uses the X11
/// Unicode keysym range — the remote can only inject it if its
/// keymap has that keysym (documented limit; Windows drops it).
fn char_to_keysym(c: char) -> Option<(u32, bool)> {
    let (base, shift) = match c {
        'A'..='Z' => (c.to_ascii_lowercase(), true),
        '!' => ('1', true),
        '@' => ('2', true),
        '#' => ('3', true),
        '$' => ('4', true),
        '%' => ('5', true),
        '^' => ('6', true),
        '&' => ('7', true),
        '*' => ('8', true),
        '(' => ('9', true),
        ')' => ('0', true),
        '_' => ('-', true),
        '+' => ('=', true),
        '{' => ('[', true),
        '}' => (']', true),
        '|' => ('\\', true),
        ':' => (';', true),
        '"' => ('\'', true),
        '<' => (',', true),
        '>' => ('.', true),
        '?' => ('/', true),
        '~' => ('`', true),
        '\n' | '\r' => return Some((0xff0d, false)),
        '\t' => return Some((0xff09, false)),
        ' '..='~' => (c, false),
        c if !c.is_control() => return Some((0x0100_0000 | c as u32, false)),
        _ => return None,
    };
    Some((base as u32, shift))
}

/// One spec list (TCP/UDP/domain) with add/remove, validating new
/// entries with `parse` before they land in the config.
fn spec_list_editor(
    ui: &mut egui::Ui,
    specs: &mut Vec<String>,
    new_spec: &mut String,
    hint: &str,
    error: &mut Option<String>,
    parse: impl Fn(&str) -> Result<(), String>,
) {
    let mut remove: Option<usize> = None;
    for (i, spec) in specs.iter().enumerate() {
        ui.horizontal(|ui| {
            ui.label(
                egui::RichText::new(sanitize(spec, 128))
                    .monospace()
                    .color(theme::PRIMARY),
            );
            if ui.small_button("删除").clicked() {
                remove = Some(i);
            }
        });
    }
    if let Some(i) = remove {
        specs.remove(i);
    }
    ui.horizontal(|ui| {
        ui.add(
            egui::TextEdit::singleline(new_spec)
                .hint_text(hint)
                .desired_width(240.0),
        );
        if theme::primary_button(ui, "添加 Add").clicked() {
            let spec = new_spec.trim().to_string();
            if !spec.is_empty() {
                match parse(&spec) {
                    Ok(()) => {
                        specs.push(spec);
                        new_spec.clear();
                    }
                    Err(e) => {
                        *error = Some(format!("格式不对 bad spec {:?}: {}", spec, e));
                    }
                }
            }
        }
    });
}

/// Strip control characters (including ESC, so ANSI sequences in
/// remote strings render as inert text) and cap the length (L8).
/// Wall-clock time for log lines as HH:MM:SS UTC (no date
/// dependency; the header says UTC so lines correlate with
/// server logs). Falls back to 00:00:00 before the epoch.
fn log_timestamp() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let day = secs % 86_400;
    format!("{:02}:{:02}:{:02}", day / 3600, (day % 3600) / 60, day % 60)
}

/// One display's selector label: index, platform name, size,
/// primary marker. The name is remote-controlled text, so it is
/// sanitised like every other remote string.
fn monitor_label(m: &MonitorInfo) -> String {
    format!(
        "显示器 {} {} {}x{}{}",
        m.index,
        sanitize(&m.name, 64),
        m.width,
        m.height,
        if m.primary {
            "（主屏 primary）"
        } else {
            ""
        }
    )
}

fn sanitize(text: &str, max_chars: usize) -> String {
    let mut out = String::new();
    for (count, c) in text.chars().enumerate() {
        if count >= max_chars {
            out.push('…');
            break;
        }
        match c {
            '\n' | '\r' | '\t' => out.push(' '),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

/// Like `sanitize` for one shell output line: tabs kept, other
/// controls stripped, length capped.
fn sanitize_line(text: &str, max_chars: usize) -> String {
    let mut out = String::new();
    for (count, c) in text.chars().enumerate() {
        if count >= max_chars {
            out.push('…');
            break;
        }
        match c {
            '\t' => out.push_str("    "),
            '\r' => {}
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

/// A remote entry name is only ever a plain file name; anything
/// with a separator, dot-segment or control character is refused
/// for download/navigation (L8).
fn entry_name_safe(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && !name.contains('/')
        && !name.contains('\\')
        && !name.chars().any(|c| c.is_control())
}

/// Join a remote directory path and a file name the way the client
/// expects: "." + name is just the name.
fn join_remote_path(dir: &str, name: &str) -> String {
    let dir = dir.trim_end_matches('/');
    if dir.is_empty() || dir == "." {
        name.to_string()
    } else {
        format!("{}/{}", dir, name)
    }
}

fn parent_remote_path(path: &str) -> String {
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() || trimmed == "." {
        return ".".to_string();
    }
    match trimmed.rfind('/') {
        Some(0) => "/".to_string(),
        Some(i) => trimmed[..i].to_string(),
        None => ".".to_string(),
    }
}

/// Friendly server-address validation (L7): catch the common
/// paste mistakes here instead of a raw resolver error later.
fn validate_server_addr(server: &str) -> Result<(), String> {
    if server.is_empty() {
        return Err("server address is required (host:port)".to_string());
    }
    if server.contains("://") {
        return Err(format!(
            "server address {:?} looks like a URL; use host:port without a scheme",
            server
        ));
    }
    if server.chars().any(|c| c.is_whitespace()) {
        return Err(format!("server address {:?} contains spaces", server));
    }
    let (host, port) = if let Some(rest) = server.strip_prefix('[') {
        // Bracketed IPv6: [::1]:7000
        match rest.split_once("]:") {
            Some((host, port)) => (host, port),
            None => {
                return Err(format!(
                    "server address {:?}: bracketed IPv6 needs [address]:port",
                    server
                ))
            }
        }
    } else {
        match server.rsplit_once(':') {
            Some((host, port)) => {
                if host.contains(':') {
                    return Err(format!(
                        "server address {:?} looks like a bare IPv6 address; write it as [address]:port",
                        server
                    ));
                }
                (host, port)
            }
            None => {
                return Err(format!(
                    "server address {:?} has no port; use host:port",
                    server
                ))
            }
        }
    };
    if host.is_empty() {
        return Err("server host is empty; use host:port".to_string());
    }
    match port.parse::<u16>() {
        Ok(0) => Err("server port must not be 0".to_string()),
        Ok(_) => Ok(()),
        Err(_) => Err(format!(
            "server port {:?} is not a number between 1 and 65535",
            port
        )),
    }
}

/// Absolute form of a (possibly relative) path for display, so the
/// shared file root is never a mystery "." (L7).
fn absolute_display(path: &std::path::Path) -> String {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map(|cwd| cwd.join(path))
            .unwrap_or_else(|_| path.to_path_buf())
    };
    // Lexically collapse "." and ".." for display only.
    let mut parts: Vec<std::ffi::OsString> = Vec::new();
    for comp in abs.components() {
        match comp {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                parts.pop();
            }
            other => parts.push(other.as_os_str().to_os_string()),
        }
    }
    let mut out = PathBuf::new();
    for part in parts {
        out.push(part);
    }
    if out.as_os_str().is_empty() {
        "/".to_string()
    } else {
        out.display().to_string()
    }
}

/// Load a CJK font from the system so Chinese labels render instead
/// of tofu boxes. Each candidate carries its own TTC face index
/// (Noto Sans CJK SC is index 2; Windows msyh.ttc is index 0), and
/// the collection header is probed before `set_fonts`, because
/// epaint panics on an out-of-range index (M19). If nothing usable
/// is found the UI still works — Chinese text shows as boxes.
/// Decode the embedded logo (the hexagonal circuit board +
/// golden crescent; stored as `assets/logo.png.b64`, decoded by
/// `build.rs` into `OUT_DIR/logo.png`) into a texture for the top
/// bar. Failure is non-fatal: branding just falls back to text.
fn load_logo_texture(ctx: &egui::Context) -> Option<egui::TextureHandle> {
    let bytes = include_bytes!(concat!(env!("OUT_DIR"), "/logo.png"));
    let img = image::load_from_memory(bytes).ok()?.to_rgba8();
    // Displayed at 46 px; keep at most 92x92 (hidpi 2x) resident.
    let img = if img.width() > 92 || img.height() > 92 {
        image::imageops::thumbnail(&img, 92, 92)
    } else {
        img
    };
    let (w, h) = img.dimensions();
    let color = egui::ColorImage::from_rgba_unmultiplied([w as usize, h as usize], img.as_raw());
    Some(ctx.load_texture("yuanqi-logo", color, egui::TextureOptions::LINEAR))
}

/// Looping animated top-bar logo: every GIF frame decoded once at
/// startup, downscaled to 92x92 textures (2x the 46 px display
/// size, so hidpi stays sharp without 72 full-size textures), and
/// advanced by each frame's own delay. The program/window icon
/// stays the static artwork; this only animates in-app branding.
struct AnimatedLogo {
    frames: Vec<egui::TextureHandle>,
    durations: Vec<Duration>,
    total: Duration,
    started: Instant,
}

impl AnimatedLogo {
    fn current_texture(&self) -> &egui::TextureHandle {
        let (idx, _) = frame_at(&self.durations, self.total, self.started.elapsed());
        &self.frames[idx]
    }

    /// Time until the next frame should appear.
    fn next_frame_in(&self) -> Duration {
        frame_at(&self.durations, self.total, self.started.elapsed()).1
    }
}

/// Which frame is showing `elapsed` into the loop, and how long
/// until the next one. Pure, so the timing is unit-testable.
fn frame_at(durations: &[Duration], total: Duration, elapsed: Duration) -> (usize, Duration) {
    if durations.is_empty() || total.is_zero() {
        return (0, Duration::from_millis(100));
    }
    let mut pos = elapsed.as_nanos() % total.as_nanos();
    for (idx, delay) in durations.iter().enumerate() {
        if pos < delay.as_nanos() {
            return (idx, *delay - Duration::from_nanos(pos as u64));
        }
        pos -= delay.as_nanos();
    }
    (durations.len() - 1, durations[durations.len() - 1])
}

/// Decode the embedded animated logo (`assets/logo-anim.gif.b64`,
/// decoded by `build.rs` into `OUT_DIR/logo-anim.gif`) into
/// downscaled frames with their delays. `None` on any failure —
/// the caller falls back to the static logo texture.
fn decode_logo_animation() -> Option<Vec<(image::RgbaImage, Duration)>> {
    use image::{AnimationDecoder, ImageDecoder};
    let bytes = include_bytes!(concat!(env!("OUT_DIR"), "/logo-anim.gif"));
    let decoder = image::codecs::gif::GifDecoder::new(std::io::Cursor::new(bytes)).ok()?;
    // Reject hostile geometry before decoding anything.
    let (dw, dh) = decoder.dimensions();
    if dw == 0 || dh == 0 || dw > 2048 || dh > 2048 {
        return None;
    }
    // Stream frame by frame, downscaling and dropping each
    // full-size frame before decoding the next: collect_frames()
    // would hold every 1000x1000 RGBA frame at once (~288 MiB for
    // the current 72-frame asset) before any downscale ran.
    let mut out: Vec<(image::RgbaImage, Duration)> = Vec::new();
    for frame in decoder.into_frames() {
        if out.len() >= 512 {
            return None;
        }
        let frame = frame.ok()?;
        let (num, den) = frame.delay().numer_denom_ms();
        let ms = num.checked_div(den).unwrap_or(100);
        // A 0 ms delay would spin; clamp like browsers do. Real
        // delays (40 ms per frame in the current asset) pass
        // through untouched.
        let delay = Duration::from_millis((ms.max(10)) as u64);
        let buffer = frame.into_buffer();
        let (w, h) = buffer.dimensions();
        if w == 0 || h == 0 || w > 2048 || h > 2048 {
            return None;
        }
        let small = if w > 92 || h > 92 {
            image::imageops::thumbnail(&buffer, 92, 92)
        } else {
            buffer
        };
        out.push((small, delay));
    }
    if out.is_empty() {
        return None;
    }
    Some(out)
}

fn load_animated_logo(ctx: &egui::Context) -> Option<AnimatedLogo> {
    let decoded = decode_logo_animation()?;
    let total: Duration = decoded.iter().map(|(_, d)| *d).sum();
    if total.is_zero() {
        return None;
    }
    let mut frames = Vec::with_capacity(decoded.len());
    let mut durations = Vec::with_capacity(decoded.len());
    for (i, (img, delay)) in decoded.into_iter().enumerate() {
        let (w, h) = img.dimensions();
        let color =
            egui::ColorImage::from_rgba_unmultiplied([w as usize, h as usize], img.as_raw());
        frames.push(ctx.load_texture(
            format!("yuanqi-logo-anim-{}", i),
            color,
            egui::TextureOptions::LINEAR,
        ));
        durations.push(delay);
    }
    Some(AnimatedLogo {
        frames,
        durations,
        total,
        started: Instant::now(),
    })
}

fn install_cjk_font(ctx: &egui::Context) {
    #[allow(unused_mut)]
    let mut candidates: Vec<(PathBuf, u32)> = vec![
        (
            "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc".into(),
            2,
        ),
        (
            "/usr/share/fonts/truetype/noto/NotoSansCJK-Regular.ttc".into(),
            2,
        ),
        (
            "/usr/share/fonts/noto-cjk/NotoSansCJK-Regular.ttc".into(),
            2,
        ),
    ];
    #[cfg(windows)]
    {
        if let Some(win) = std::env::var_os("WINDIR") {
            let fonts = PathBuf::from(win).join("Fonts");
            // msyh.ttc: YaHei (0) + YaHei UI (1) — index 2 does
            // not exist and used to panic at startup.
            candidates.push((fonts.join("msyh.ttc"), 0));
            candidates.push((fonts.join("msyhl.ttc"), 0));
            candidates.push((fonts.join("simsun.ttc"), 0));
        }
    }
    #[cfg(target_os = "macos")]
    {
        candidates.push(("/System/Library/Fonts/PingFang.ttc".into(), 0));
    }
    for (path, index) in candidates {
        let Ok(bytes) = std::fs::read(&path) else {
            continue;
        };
        if !font_face_exists(&bytes, index) {
            continue;
        }
        let mut font_data = egui::FontData::from_owned(bytes);
        font_data.index = index;
        let mut fonts = egui::FontDefinitions::default();
        fonts.font_data.insert("cjk".to_owned(), font_data.into());
        if let Some(family) = fonts.families.get_mut(&egui::FontFamily::Proportional) {
            family.insert(0, "cjk".to_owned());
        }
        if let Some(family) = fonts.families.get_mut(&egui::FontFamily::Monospace) {
            family.insert(0, "cjk".to_owned());
        }
        ctx.set_fonts(fonts);
        return;
    }
}

/// Fallible probe: is `index` a real face in this font file?
/// Handles TrueType collections ('ttcf' + face count) and single
/// sfnt fonts (index must be 0).
fn font_face_exists(bytes: &[u8], index: u32) -> bool {
    if bytes.len() < 12 {
        return false;
    }
    if &bytes[0..4] == b"ttcf" {
        let count = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        return count > 0 && index < count;
    }
    // Single-face sfnt flavours.
    matches!(
        &bytes[0..4],
        b"\x00\x01\x00\x00" | b"OTTO" | b"true" | b"typ1"
    ) && index == 0
}

impl Drop for GuiApp {
    fn drop(&mut self) {
        // Persist pending edits, but never overwrite a config file
        // we promised to preserve (M15).
        if !self.config_save_blocked && self.cfg != self.cfg_saved {
            self.profiles.update_active(&self.cfg);
            let _ = self.profiles.save(&self.unknown_keys);
        }
        let _ = self.backend.cmd_tx.try_send(BackendCmd::Shutdown);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn punctuation_keysyms_are_mapped() {
        assert_eq!(egui_key_to_keysym(egui::Key::Semicolon), Some(0x3b));
        assert_eq!(egui_key_to_keysym(egui::Key::Colon), Some(0x3b));
        assert_eq!(egui_key_to_keysym(egui::Key::Comma), Some(0x2c));
        assert_eq!(egui_key_to_keysym(egui::Key::Slash), Some(0x2f));
        assert_eq!(egui_key_to_keysym(egui::Key::Minus), Some(0x2d));
        assert_eq!(egui_key_to_keysym(egui::Key::Equals), Some(0x3d));
        assert_eq!(egui_key_to_keysym(egui::Key::Quote), Some(0x27));
        assert_eq!(egui_key_to_keysym(egui::Key::OpenBracket), Some(0x5b));
        assert_eq!(egui_key_to_keysym(egui::Key::Backslash), Some(0x5c));
        assert_eq!(egui_key_to_keysym(egui::Key::Tab), Some(0xff09));
        assert_eq!(egui_key_to_keysym(egui::Key::Escape), Some(0xff1b));
    }

    #[test]
    fn char_taps_cover_shifted_symbols() {
        assert_eq!(char_to_keysym('a'), Some((0x61, false)));
        assert_eq!(char_to_keysym('A'), Some((0x61, true)));
        assert_eq!(char_to_keysym('!'), Some((0x31, true)));
        assert_eq!(char_to_keysym('@'), Some((0x32, true)));
        assert_eq!(char_to_keysym(':'), Some((0x3b, true)));
        assert_eq!(char_to_keysym(' '), Some((0x20, false)));
        assert_eq!(char_to_keysym('\n'), Some((0xff0d, false)));
        assert!(char_to_keysym('\u{4e2d}').is_some()); // CJK: Unicode keysym
        assert_eq!(char_to_keysym('\u{0007}'), None); // bell: dropped
    }

    #[test]
    fn sanitize_strips_controls_and_caps() {
        assert_eq!(sanitize("a\u{1b}[31mred\nnext", 100), "a[31mred next");
        assert_eq!(sanitize("abcdef", 3), "abc…");
    }

    #[test]
    fn entry_names_with_separators_are_unsafe() {
        assert!(entry_name_safe("report.txt"));
        assert!(!entry_name_safe("../secret"));
        assert!(!entry_name_safe("a/b"));
        assert!(!entry_name_safe("a\\b"));
        assert!(!entry_name_safe(".."));
        assert!(!entry_name_safe(""));
    }

    #[test]
    fn server_addr_validation_is_friendly() {
        assert!(validate_server_addr("127.0.0.1:7000").is_ok());
        assert!(validate_server_addr("example.invalid:7000").is_ok());
        assert!(validate_server_addr("[::1]:7000").is_ok());
        assert!(validate_server_addr("https://example.invalid:7000").is_err());
        assert!(validate_server_addr("example.invalid").is_err());
        assert!(validate_server_addr("::1:7000").is_err());
        assert!(validate_server_addr("example.invalid:0").is_err());
        assert!(validate_server_addr("example.invalid:abc").is_err());
        assert!(validate_server_addr("").is_err());
    }

    #[test]
    fn font_probe_checks_ttc_face_count() {
        let mut ttc = b"ttcf".to_vec();
        ttc.extend_from_slice(&[0, 1, 0, 0]); // version
        ttc.extend_from_slice(&2u32.to_be_bytes()); // 2 faces (msyh-like)
        ttc.extend_from_slice(&[0; 8]);
        assert!(font_face_exists(&ttc, 0));
        assert!(font_face_exists(&ttc, 1));
        assert!(!font_face_exists(&ttc, 2)); // the old Windows panic
        assert!(!font_face_exists(b"junkjunkjunk", 0));
        assert!(!font_face_exists(&[], 0));
    }

    #[test]
    fn animated_logo_decodes_with_frame_delays() {
        // The tracked asset: 1000x1000, 72 frames at 40 ms each,
        // a 2.88 s loop, transparent corners. Frames come back
        // downscaled for the top bar.
        let frames = decode_logo_animation().expect("embedded animated logo decodes");
        assert_eq!(frames.len(), 72);
        let total: Duration = frames.iter().map(|(_, d)| *d).sum();
        assert_eq!(total, Duration::from_millis(2880));
        assert_eq!(
            frames
                .iter()
                .filter(|(_, d)| *d == Duration::from_millis(40))
                .count(),
            72
        );
        for (img, _) in &frames {
            assert_eq!(img.dimensions(), (92, 92));
        }
        assert_eq!(
            frames[0].0.get_pixel(0, 0).0[3],
            0,
            "corner stays transparent"
        );
    }

    #[test]
    fn frame_at_walks_delays_and_wraps() {
        let durations = [
            Duration::from_millis(40),
            Duration::from_millis(440),
            Duration::from_millis(40),
        ];
        let total = Duration::from_millis(520);
        assert_eq!(
            frame_at(&durations, total, Duration::ZERO),
            (0, Duration::from_millis(40))
        );
        assert_eq!(
            frame_at(&durations, total, Duration::from_millis(39)),
            (0, Duration::from_millis(1))
        );
        assert_eq!(
            frame_at(&durations, total, Duration::from_millis(40)),
            (1, Duration::from_millis(440))
        );
        assert_eq!(
            frame_at(&durations, total, Duration::from_millis(479)),
            (1, Duration::from_millis(1))
        );
        assert_eq!(
            frame_at(&durations, total, Duration::from_millis(480)),
            (2, Duration::from_millis(40))
        );
        // Wraps into the next loop.
        assert_eq!(
            frame_at(&durations, total, Duration::from_millis(520)),
            (0, Duration::from_millis(40))
        );
        assert_eq!(
            frame_at(&durations, total, Duration::from_millis(520 * 10 + 100)),
            (1, Duration::from_millis(380))
        );
    }
}
