//! The egui application: connection panel, clients list, and the
//! Shell / Files / Desktop tabs. All network work happens in the
//! backend thread (`backend.rs`); this file only renders state and
//! turns user actions into [`BackendCmd`]s.

use crate::backend::{BackendCmd, BackendEvent, BackendHandle};
use crate::config::GuiConfig;
use std::path::PathBuf;
use std::time::{Duration, Instant};
use yuanqi_shenkong::client::ClientEvent;
use yuanqi_shenkong::config::Forward;
use yuanqi_shenkong::desktop::{DesktopConfig, DesktopFormat};
use yuanqi_shenkong::protocol::{ClientInfo, FileEntry};
use yuanqi_shenkong::session::SessionEvent;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tab {
    Shell,
    Files,
    Desktop,
}

/// Map an egui key to the X11 keysym the remote client expects
/// (see `desktop::parse_keyspec`). Letters honour Shift for case.
fn egui_key_to_keysym(key: egui::Key, shift: bool) -> Option<u32> {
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
        Space => 0x0020,
        _ => return None,
    };
    // Letters: Shift gives the uppercase keysym.
    if shift && (0x61..=0x7a).contains(&sym) {
        Some(sym - 0x20)
    } else {
        Some(sym)
    }
}

pub struct GuiApp {
    backend: BackendHandle,
    cfg: GuiConfig,

    operator_connected: bool,
    operator_status: String,
    client_running: bool,
    client_status: String,

    new_forward: String,
    clients: Vec<ClientInfo>,
    selected_client: Option<u32>,
    last_refresh: Option<Instant>,

    tab: Tab,

    shell_input: String,
    shell_chunks: Vec<(bool, String)>,
    shell_exit: Option<String>,
    shell_running: bool,
    shell_session: Option<u32>,

    file_path: String,
    file_entries: Vec<FileEntry>,
    file_error: String,
    selected_entry: Option<usize>,
    transfer_status: String,
    transfer_progress: Option<(u64, u64)>,

    desktop_session: Option<u32>,
    desktop_size: Option<(u32, u32)>,
    desktop_texture: Option<egui::TextureHandle>,
    desktop_frames: u64,
    desktop_error: String,
    desktop_last_move: Option<(u16, u16)>,
    desktop_last_move_sent: Option<Instant>,
    desktop_focused: bool,

    log: Vec<String>,
}

impl GuiApp {
    pub fn new(cc: &eframe::CreationContext<'_>, cfg: GuiConfig) -> Self {
        install_cjk_font(&cc.egui_ctx);
        GuiApp {
            backend: crate::backend::spawn_backend(),
            cfg,
            operator_connected: false,
            operator_status: "not connected".to_string(),
            client_running: false,
            client_status: "client not running".to_string(),
            new_forward: String::new(),
            clients: Vec::new(),
            selected_client: None,
            last_refresh: None,
            tab: Tab::Shell,
            shell_input: String::new(),
            shell_chunks: Vec::new(),
            shell_exit: None,
            shell_running: false,
            shell_session: None,
            file_path: ".".to_string(),
            file_entries: Vec::new(),
            file_error: String::new(),
            selected_entry: None,
            transfer_status: String::new(),
            transfer_progress: None,
            desktop_session: None,
            desktop_size: None,
            desktop_texture: None,
            desktop_frames: 0,
            desktop_error: String::new(),
            desktop_last_move: None,
            desktop_last_move_sent: None,
            desktop_focused: false,
            log: Vec::new(),
        }
    }

    fn push_log(&mut self, line: String) {
        self.log.push(line);
        if self.log.len() > 200 {
            self.log.drain(..self.log.len() - 200);
        }
    }

    fn send(&self, cmd: BackendCmd) {
        if self.backend.cmd_tx.send(cmd).is_err() {
            // Backend thread is gone; nothing more to do.
        }
    }

    fn save_config(&self) {
        self.cfg.save();
    }

    fn selected_client_name(&self) -> String {
        self.clients
            .iter()
            .find(|c| Some(c.id) == self.selected_client)
            .map(|c| format!("{} (id {})", c.name, c.id))
            .unwrap_or_else(|| "none".to_string())
    }

    // -- actions -------------------------------------------------------

    fn connect_operator(&mut self) {
        if self.cfg.server.trim().is_empty() || self.cfg.token.is_empty() {
            self.operator_status = "server and token are required".to_string();
            return;
        }
        self.operator_status = format!("connecting to {} …", self.cfg.server);
        self.save_config();
        self.send(BackendCmd::ConnectOperator {
            server: self.cfg.server.trim().to_string(),
            token: self.cfg.token.clone(),
        });
    }

    fn disconnect_operator(&mut self) {
        self.send(BackendCmd::DisconnectOperator);
        self.operator_connected = false;
        self.operator_status = "disconnected".to_string();
        self.clients.clear();
        self.selected_client = None;
        self.stop_desktop_local();
    }

    fn start_client(&mut self) {
        if self.cfg.server.trim().is_empty() || self.cfg.token.is_empty() {
            self.client_status = "server and token are required".to_string();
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
        let desktop = if self.cfg.desktop_enabled {
            match DesktopFormat::parse(&self.cfg.desktop_format) {
                Some(fmt) => Some(DesktopConfig::new(
                    self.cfg.desktop_fps,
                    self.cfg.desktop_quality,
                    fmt,
                )),
                None => {
                    self.client_status =
                        format!("bad desktop format {:?}", self.cfg.desktop_format);
                    return;
                }
            }
        } else {
            None
        };
        self.client_status = format!("starting client → {} …", self.cfg.server);
        self.save_config();
        self.send(BackendCmd::StartClient {
            server: self.cfg.server.trim().to_string(),
            token: self.cfg.token.clone(),
            forwards,
            name: self.cfg.client_name.clone(),
            file_root: PathBuf::from(self.cfg.file_root.clone()),
            desktop,
        });
    }

    fn stop_client(&mut self) {
        self.send(BackendCmd::StopClient);
        self.client_running = false;
        self.client_status = "client stopped".to_string();
    }

    fn run_shell(&mut self) {
        let Some(client_id) = self.selected_client else {
            self.shell_exit = Some("pick a client first".to_string());
            return;
        };
        let command = self.shell_input.trim().to_string();
        if command.is_empty() {
            return;
        }
        if !self.operator_connected {
            self.shell_exit = Some("operator is not connected".to_string());
            return;
        }
        self.shell_chunks.clear();
        self.shell_exit = None;
        self.shell_running = true;
        self.shell_input.clear();
        self.send(BackendCmd::RunShell {
            client_id,
            shell: self.cfg.shell.clone(),
            command,
            timeout_secs: 60,
        });
    }

    fn list_dir(&mut self) {
        let Some(client_id) = self.selected_client else {
            self.file_error = "pick a client first".to_string();
            return;
        };
        if !self.operator_connected {
            self.file_error = "operator is not connected".to_string();
            return;
        }
        self.file_error.clear();
        self.selected_entry = None;
        self.send(BackendCmd::ListDir {
            client_id,
            path: self.file_path.clone(),
        });
    }

    fn download_selected(&mut self) {
        let Some(idx) = self.selected_entry else {
            return;
        };
        let Some(entry) = self.file_entries.get(idx) else {
            return;
        };
        if entry.is_dir {
            return;
        }
        let Some(client_id) = self.selected_client else {
            return;
        };
        let remote = join_remote_path(&self.file_path, &entry.name);
        let Some(local) = rfd::FileDialog::new()
            .set_file_name(&entry.name)
            .save_file()
        else {
            return; // user cancelled
        };
        self.transfer_status = format!("downloading {} …", remote);
        self.transfer_progress = Some((0, entry.size));
        self.send(BackendCmd::Download {
            client_id,
            remote,
            local,
        });
    }

    fn upload_picked(&mut self) {
        let Some(client_id) = self.selected_client else {
            self.file_error = "pick a client first".to_string();
            return;
        };
        let Some(local) = rfd::FileDialog::new().pick_file() else {
            return; // user cancelled
        };
        let name = local
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "upload".to_string());
        let remote = join_remote_path(&self.file_path, &name);
        self.transfer_status = format!("uploading {} → {} …", local.display(), remote);
        self.transfer_progress = Some((0, 0));
        self.send(BackendCmd::Upload {
            client_id,
            local,
            remote,
        });
    }

    fn start_desktop(&mut self) {
        let Some(client_id) = self.selected_client else {
            self.desktop_error = "pick a client first".to_string();
            return;
        };
        if !self.operator_connected {
            self.desktop_error = "operator is not connected".to_string();
            return;
        }
        self.desktop_error.clear();
        self.desktop_frames = 0;
        self.send(BackendCmd::StartDesktop {
            client_id,
            fps: self.cfg.desktop_fps,
            quality: self.cfg.desktop_quality,
            format: DesktopFormat::parse(&self.cfg.desktop_format).unwrap_or(DesktopFormat::Jpeg),
        });
    }

    fn stop_desktop(&mut self) {
        if let Some(session_id) = self.desktop_session.take() {
            self.send(BackendCmd::StopDesktop { session_id });
        }
        self.desktop_size = None;
    }

    fn stop_desktop_local(&mut self) {
        self.desktop_session = None;
        self.desktop_size = None;
    }

    fn send_desktop_input(&self, kind: u8, x: u16, y: u16, key: u32, pressed: u8) {
        if let Some(session_id) = self.desktop_session {
            self.send(BackendCmd::DesktopInput {
                session_id,
                kind,
                x,
                y,
                key,
                pressed,
            });
        }
    }

    // -- backend events -------------------------------------------------

    fn drain_events(&mut self, ctx: &egui::Context) {
        for _ in 0..500 {
            let ev = match self.backend.event_rx.try_recv() {
                Ok(ev) => ev,
                Err(_) => break,
            };
            match ev {
                BackendEvent::Session(se) => self.on_session_event(ctx, se),
                BackendEvent::Client(ce) => self.on_client_event(ce),
                BackendEvent::OperatorConnectFailed(msg) => {
                    self.operator_connected = false;
                    self.operator_status = msg.clone();
                    self.push_log(format!("operator connect failed: {}", msg));
                }
            }
        }
    }

    fn on_session_event(&mut self, ctx: &egui::Context, ev: SessionEvent) {
        match ev {
            SessionEvent::Connected => {
                self.operator_connected = true;
                self.operator_status = format!("connected to {}", self.cfg.server);
                self.push_log("operator connected".to_string());
                self.send(BackendCmd::RefreshClients);
                self.last_refresh = Some(Instant::now());
            }
            SessionEvent::Disconnected(reason) => {
                self.operator_connected = false;
                self.operator_status = format!("disconnected: {}", reason);
                self.clients.clear();
                self.selected_client = None;
                self.stop_desktop_local();
                self.shell_running = false;
                self.push_log(format!("operator disconnected: {}", reason));
            }
            SessionEvent::Clients(clients) => {
                self.clients = clients;
                if let Some(sel) = self.selected_client {
                    if !self.clients.iter().any(|c| c.id == sel) {
                        self.selected_client = None;
                    }
                }
                self.last_refresh = Some(Instant::now());
            }
            SessionEvent::ShellStarted { session_id } => {
                self.shell_session = Some(session_id);
            }
            SessionEvent::ShellOutput {
                session_id,
                stderr,
                text,
            } => {
                if Some(session_id) == self.shell_session {
                    self.shell_chunks.push((stderr, text));
                    if self.shell_chunks.len() > 2000 {
                        self.shell_chunks.drain(..self.shell_chunks.len() - 2000);
                    }
                }
            }
            SessionEvent::ShellExit {
                session_id,
                code,
                message,
            } => {
                if Some(session_id) == self.shell_session {
                    self.shell_running = false;
                    self.shell_session = None;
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
                if ok {
                    self.file_entries = entries;
                    self.file_error.clear();
                } else {
                    self.file_entries.clear();
                    self.file_error = message;
                }
            }
            SessionEvent::DownloadStarted { total, .. } => {
                self.transfer_progress = Some((0, total));
            }
            SessionEvent::DownloadProgress {
                received, total, ..
            } => {
                self.transfer_progress = Some((received, total));
            }
            SessionEvent::DownloadDone {
                ok, message, path, ..
            } => {
                self.transfer_progress = None;
                self.transfer_status = if ok {
                    format!("downloaded → {}", path.display())
                } else {
                    format!("download failed: {}", message)
                };
                self.push_log(self.transfer_status.clone());
            }
            SessionEvent::UploadStarted { total, .. } => {
                self.transfer_progress = Some((0, total));
            }
            SessionEvent::UploadProgress { sent, total, .. } => {
                self.transfer_progress = Some((sent, total));
            }
            SessionEvent::UploadDone { ok, message, .. } => {
                self.transfer_progress = None;
                self.transfer_status = if ok {
                    format!("upload done: {}", message)
                } else {
                    format!("upload failed: {}", message)
                };
                self.push_log(self.transfer_status.clone());
                self.list_dir();
            }
            SessionEvent::DesktopStarted {
                session_id,
                width,
                height,
            } => {
                self.desktop_session = Some(session_id);
                self.desktop_size = Some((width, height));
                self.desktop_error.clear();
                self.desktop_frames = 0;
                self.desktop_texture = None;
                self.push_log(format!("desktop session started: {}x{}", width, height));
            }
            SessionEvent::DesktopFailed { message, .. } => {
                self.desktop_error = message;
            }
            SessionEvent::DesktopFrame {
                session_id,
                format,
                data,
                ..
            } => {
                if Some(session_id) != self.desktop_session {
                    return;
                }
                match decode_frame(format, &data) {
                    Ok((w, h, rgb)) => {
                        let image = egui::ColorImage::from_rgb([w, h], &rgb);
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
                    }
                    Err(e) => {
                        self.desktop_error = format!("cannot decode frame: {}", e);
                    }
                }
            }
            SessionEvent::DesktopStopped { session_id } => {
                if Some(session_id) == self.desktop_session {
                    self.stop_desktop_local();
                }
            }
            SessionEvent::Error(msg) => {
                self.push_log(msg);
            }
        }
    }

    fn on_client_event(&mut self, ev: ClientEvent) {
        match ev {
            ClientEvent::Connecting { addr } => {
                self.client_status = format!("connecting to {} …", addr);
            }
            ClientEvent::Connected { peer } => {
                self.client_running = true;
                self.client_status = format!("connected to {}", peer);
            }
            ClientEvent::Authenticated => {
                self.client_running = true;
                self.client_status = "client connected and authenticated".to_string();
            }
            ClientEvent::SessionError { message } => {
                self.client_status = format!("client error: {}", message);
                self.push_log(format!("client: {}", message));
            }
            ClientEvent::Reconnecting { delay_secs } => {
                self.client_status = format!("reconnecting in {}s …", delay_secs);
            }
        }
    }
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

/// Decode one desktop frame (JPEG format 1, PNG format 0) to RGB8.
fn decode_frame(format: u8, data: &[u8]) -> Result<(usize, usize, Vec<u8>), String> {
    let _ = format; // both formats go through the same decoder
    let img = image::load_from_memory(data).map_err(|e| e.to_string())?;
    let rgb = img.to_rgb8();
    let (w, h) = rgb.dimensions();
    Ok((w as usize, h as usize, rgb.into_raw()))
}

impl eframe::App for GuiApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.drain_events(ctx);

        // Auto-refresh the clients list while the operator is up.
        if self.operator_connected {
            let due = match self.last_refresh {
                Some(t) => t.elapsed() > Duration::from_secs(5),
                None => true,
            };
            if due {
                self.send(BackendCmd::RefreshClients);
                self.last_refresh = Some(Instant::now());
            }
        }
        // Keep the UI ticking while anything live is happening:
        // backend events only get drained in update(), and egui
        // otherwise goes idle — without a periodic repaint the
        // clients list, transfers, and reconnect status would freeze
        // until the user moves the mouse.
        if self.desktop_session.is_some()
            || self.shell_running
            || self.operator_connected
            || self.client_running
            || self.transfer_progress.is_some()
        {
            ctx.request_repaint_after(Duration::from_millis(200));
        }

        egui::TopBottomPanel::top("top").show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.heading("元启深空 Yuanqi Shenkong");
                ui.label("— tunnel client · operator · remote desktop");
            });
        });

        egui::TopBottomPanel::bottom("bottom").show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.label(format!("operator: {}", self.operator_status));
                ui.separator();
                ui.label(format!("client: {}", self.client_status));
            });
            if !self.log.is_empty() {
                egui::ScrollArea::vertical()
                    .max_height(60.0)
                    .show(ui, |ui| {
                        for line in &self.log {
                            ui.label(line);
                        }
                    });
            }
        });

        egui::SidePanel::left("left")
            .default_width(300.0)
            .show(ctx, |ui| {
                ui.heading("连接 Connection");
                ui.horizontal(|ui| {
                    ui.label("Server");
                    ui.text_edit_singleline(&mut self.cfg.server);
                });
                ui.horizontal(|ui| {
                    ui.label("Token ");
                    ui.add(egui::TextEdit::singleline(&mut self.cfg.token).password(true));
                });

                ui.separator();
                ui.label("Operator（操作端）");
                ui.horizontal(|ui| {
                    if self.operator_connected {
                        if ui.button("Disconnect").clicked() {
                            self.disconnect_operator();
                        }
                    } else if ui.button("Connect as operator").clicked() {
                        self.connect_operator();
                    }
                    if ui.button("Refresh clients").clicked() {
                        self.send(BackendCmd::RefreshClients);
                    }
                });

                ui.separator();
                ui.label("Client（本机客户端）");
                ui.horizontal(|ui| {
                    ui.label("Name");
                    ui.text_edit_singleline(&mut self.cfg.client_name);
                });
                ui.horizontal(|ui| {
                    ui.label("File root");
                    ui.text_edit_singleline(&mut self.cfg.file_root);
                });
                ui.checkbox(&mut self.cfg.desktop_enabled, "Share this screen (desktop)");
                ui.horizontal(|ui| {
                    if self.client_running {
                        if ui.button("Stop client").clicked() {
                            self.stop_client();
                        }
                    } else if ui.button("Start client").clicked() {
                        self.start_client();
                    }
                });

                ui.separator();
                ui.label("Forwards（端口转发）");
                let mut remove: Option<usize> = None;
                for (i, spec) in self.cfg.forwards.iter().enumerate() {
                    ui.horizontal(|ui| {
                        ui.label(spec);
                        if ui.small_button("x").clicked() {
                            remove = Some(i);
                        }
                    });
                }
                if let Some(i) = remove {
                    self.cfg.forwards.remove(i);
                    self.save_config();
                }
                ui.horizontal(|ui| {
                    ui.text_edit_singleline(&mut self.new_forward);
                    if ui.button("Add").clicked() {
                        let spec = self.new_forward.trim().to_string();
                        if !spec.is_empty() {
                            match Forward::parse(&spec) {
                                Ok(_) => {
                                    self.cfg.forwards.push(spec);
                                    self.new_forward.clear();
                                    self.save_config();
                                }
                                Err(e) => {
                                    self.client_status =
                                        format!("bad forward {:?}: {}", spec, e);
                                }
                            }
                        }
                    }
                });
                ui.label("format: remote:local  or  remote:host:local");

                ui.separator();
                ui.label("Clients（已连接客户端）");
                if self.clients.is_empty() {
                    ui.label("(none — connect as operator first)");
                }
                for c in self.clients.clone() {
                    let label = format!("{}  (id {}, {})", c.name, c.id, c.peer);
                    if ui
                        .selectable_label(self.selected_client == Some(c.id), label)
                        .clicked()
                    {
                        self.selected_client = Some(c.id);
                        self.file_path = ".".to_string();
                        self.list_dir();
                    }
                }
            });

        egui::CentralPanel::default().show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.selectable_value(&mut self.tab, Tab::Shell, "Shell 远程命令");
                ui.selectable_value(&mut self.tab, Tab::Files, "Files 文件");
                ui.selectable_value(&mut self.tab, Tab::Desktop, "Desktop 远程桌面");
                ui.separator();
                ui.label(format!("target: {}", self.selected_client_name()));
            });
            ui.separator();
            match self.tab {
                Tab::Shell => self.show_shell(ui),
                Tab::Files => self.show_files(ui),
                Tab::Desktop => self.show_desktop(ctx, ui),
            }
        });
    }
}

impl GuiApp {
    fn show_shell(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            egui::ComboBox::from_label("Shell")
                .selected_text(self.cfg.shell.clone())
                .show_ui(ui, |ui| {
                    for name in ["auto", "sh", "cmd", "powershell"] {
                        ui.selectable_value(
                            &mut self.cfg.shell,
                            name.to_string(),
                            name,
                        );
                    }
                });
            let resp = ui.text_edit_singleline(&mut self.shell_input);
            let run = ui
                .add_enabled(
                    self.operator_connected
                        && self.selected_client.is_some()
                        && !self.shell_running,
                    egui::Button::new("Run"),
                )
                .clicked()
                || (resp.lost_focus()
                    && ui.input(|i| i.key_pressed(egui::Key::Enter)));
            if run {
                self.run_shell();
            }
            if ui.button("Clear").clicked() {
                self.shell_chunks.clear();
                self.shell_exit = None;
            }
            if self.shell_running {
                ui.label("running …");
            }
        });
        if let Some(exit) = &self.shell_exit {
            ui.label(exit);
        }
        egui::ScrollArea::vertical()
            .stick_to_bottom(true)
            .show(ui, |ui| {
                for (stderr, chunk) in &self.shell_chunks {
                    let text = egui::RichText::new(chunk).monospace();
                    let text = if *stderr {
                        text.color(egui::Color32::LIGHT_RED)
                    } else {
                        text
                    };
                    ui.label(text);
                }
            });
    }

    fn show_files(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.label("Path");
            ui.text_edit_singleline(&mut self.file_path);
            if ui.button("List").clicked() {
                self.list_dir();
            }
            if ui.button("Up").clicked() {
                self.file_path = parent_remote_path(&self.file_path);
                self.list_dir();
            }
            if ui.button("Download").clicked() {
                self.download_selected();
            }
            if ui.button("Upload").clicked() {
                self.upload_picked();
            }
        });
        if !self.file_error.is_empty() {
            ui.label(egui::RichText::new(&self.file_error).color(egui::Color32::LIGHT_RED));
        }
        if !self.transfer_status.is_empty() {
            ui.label(&self.transfer_status);
        }
        if let Some((done, total)) = self.transfer_progress {
            let frac = if total > 0 {
                done as f32 / total as f32
            } else {
                0.0
            };
            ui.add(egui::ProgressBar::new(frac).show_percentage());
        }
        egui::ScrollArea::vertical().show(ui, |ui| {
            let mut navigate: Option<String> = None;
            for (i, entry) in self.file_entries.iter().enumerate() {
                let label = if entry.is_dir {
                    format!("{}/", entry.name)
                } else {
                    format!("{}  ({} bytes)", entry.name, entry.size)
                };
                let resp =
                    ui.selectable_label(self.selected_entry == Some(i), label);
                if resp.clicked() {
                    self.selected_entry = Some(i);
                }
                if resp.double_clicked() && entry.is_dir {
                    navigate = Some(join_remote_path(&self.file_path, &entry.name));
                }
            }
            if let Some(path) = navigate {
                self.file_path = path;
                self.list_dir();
            }
        });
    }

    fn show_desktop(&mut self, ctx: &egui::Context, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            if self.desktop_session.is_some() {
                if ui.button("Stop desktop").clicked() {
                    self.stop_desktop();
                }
            } else if ui.button("Start desktop").clicked() {
                self.start_desktop();
            }
            ui.label(format!(
                "fps {} · quality {} · format {}",
                self.cfg.desktop_fps, self.cfg.desktop_quality, self.cfg.desktop_format
            ));
            if let Some((w, h)) = self.desktop_size {
                ui.label(format!("screen {}x{} · {} frames", w, h, self.desktop_frames));
            }
        });
        ui.horizontal(|ui| {
            ui.label("fps");
            ui.add(egui::Slider::new(&mut self.cfg.desktop_fps, 1..=30));
            ui.label("quality");
            ui.add(egui::Slider::new(&mut self.cfg.desktop_quality, 1..=100));
            egui::ComboBox::from_label("format")
                .selected_text(self.cfg.desktop_format.clone())
                .show_ui(ui, |ui| {
                    for name in ["jpeg", "png"] {
                        ui.selectable_value(
                            &mut self.cfg.desktop_format,
                            name.to_string(),
                            name,
                        );
                    }
                });
        });
        if !self.desktop_error.is_empty() {
            ui.label(egui::RichText::new(&self.desktop_error).color(egui::Color32::LIGHT_RED));
        }
        if self.desktop_session.is_none() {
            ui.label("Start the desktop session to watch the selected client's screen. Click the picture, then type or click to send input.");
            return;
        }
        let Some(tex) = self.desktop_texture.clone() else {
            ui.label("waiting for the first frame …");
            return;
        };
        let Some((fw, fh)) = self.desktop_size else {
            ui.label("waiting for the first frame …");
            return;
        };
        let avail = ui.available_size();
        let scale = (avail.x / fw as f32).min(avail.y / fh as f32).min(1.0);
        let size = egui::vec2(fw as f32 * scale, fh as f32 * scale);
        let resp = ui.add(
            egui::Image::new((tex.id(), size)).sense(egui::Sense::click_and_drag()),
        );
        self.desktop_focused = resp.has_focus();
        let rect = resp.rect;

        // Mouse: hover moves the remote pointer; a click sends
        // move + button down + button up. `clicked()` is used
        // (not polling the button state) because it is driven by
        // the event stream — a fast click between two repaint ticks
        // would otherwise be missed entirely.
        if let Some(pos) = resp.hover_pos() {
            let x = ((pos.x - rect.min.x) / rect.width() * fw as f32) as u16;
            let y = ((pos.y - rect.min.y) / rect.height() * fh as f32) as u16;
            let changed = self.desktop_last_move != Some((x, y));
            let due = match self.desktop_last_move_sent {
                Some(t) => t.elapsed() > Duration::from_millis(30),
                None => true,
            };
            if changed && due {
                self.send_desktop_input(0, x, y, 0, 0);
                self.desktop_last_move = Some((x, y));
                self.desktop_last_move_sent = Some(Instant::now());
            }
            if resp.clicked() {
                // An Image never takes keyboard focus on its own
                // (egui only auto-focuses TextEdit/DragValue); without
                // this the keyboard handler below never fires.
                resp.request_focus();
                self.send_desktop_input(0, x, y, 0, 0);
                self.send_desktop_input(1, x, y, 1, 1);
                self.send_desktop_input(1, x, y, 1, 0);
            }
        }

        // Keyboard: only while the picture has focus (click it first).
        if self.desktop_focused {
            let events = ctx.input(|i| i.events.clone());
            for ev in &events {
                if let egui::Event::Key {
                    key,
                    pressed,
                    modifiers,
                    ..
                } = ev
                {
                    if let Some(keysym) = egui_key_to_keysym(*key, modifiers.shift) {
                        self.send_desktop_input(2, 0, 0, keysym, if *pressed { 1 } else { 0 });
                    }
                }
            }
        }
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

/// Load a CJK font from the system so Chinese labels render instead
/// of tofu boxes. egui's built-in font has no CJK glyphs. On Linux
/// the Noto Sans CJK collection is the usual one; on Windows the
/// system font directory is searched. If nothing is found the UI
/// still works — Chinese text just shows as boxes.
fn install_cjk_font(ctx: &egui::Context) {
    #[allow(unused_mut)]
    let mut candidates: Vec<std::path::PathBuf> = vec![
        "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc".into(),
        "/usr/share/fonts/truetype/noto/NotoSansCJK-Regular.ttc".into(),
    ];
    #[cfg(windows)]
    {
        if let Some(win) = std::env::var_os("WINDIR") {
            candidates.push(
                std::path::PathBuf::from(win)
                    .join("Fonts")
                    .join("msyh.ttc"),
            );
        }
    }
    for path in candidates {
        if let Ok(bytes) = std::fs::read(&path) {
            // TTC index 2 is the SC (Simplified Chinese) face of the
            // Noto CJK collection (0 = JP, 1 = KR, 2 = SC, 3 = TC).
            let mut font_data = egui::FontData::from_owned(bytes);
            font_data.index = 2;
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
}

impl Drop for GuiApp {
    fn drop(&mut self) {
        let _ = self.backend.cmd_tx.send(BackendCmd::Shutdown);
        self.cfg.save();
    }
}
