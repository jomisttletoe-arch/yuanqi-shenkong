//! Backend thread: owns the Tokio runtime and all network state.
//!
//! egui runs its own event loop on the main thread, so all async
//! work lives on a background thread with a Tokio runtime. The UI
//! sends [`BackendCmd`]s (fire-and-forget, via a Tokio unbounded
//! channel — `send` is synchronous) and polls [`BackendEvent`]s from
//! a std channel each frame. The operator session and the tunnel
//! client both run here; nothing network-related touches the UI
//! thread.

use std::path::PathBuf;
use std::sync::mpsc as std_mpsc;
use tokio::sync::mpsc as tokio_mpsc;
use yuanqi_shenkong::client::{run_client_with_status, ClientEvent};
use yuanqi_shenkong::config::Forward;
use yuanqi_shenkong::desktop::{DesktopConfig, DesktopFormat};
use yuanqi_shenkong::session::{connect as session_connect, OperatorSession, SessionEvent};

/// Commands from the UI to the backend thread.
#[derive(Debug)]
pub enum BackendCmd {
    ConnectOperator {
        server: String,
        token: String,
    },
    DisconnectOperator,
    RefreshClients,
    RunShell {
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
    StartClient {
        server: String,
        token: String,
        forwards: Vec<Forward>,
        name: String,
        file_root: PathBuf,
        desktop: Option<DesktopConfig>,
    },
    StopClient,
    Shutdown,
}

/// Events from the backend thread to the UI.
#[derive(Debug)]
pub enum BackendEvent {
    Session(SessionEvent),
    Client(ClientEvent),
    /// The operator connect attempt failed before a session existed.
    OperatorConnectFailed(String),
}

/// Handles the UI keeps: send commands, poll events.
pub struct BackendHandle {
    pub cmd_tx: tokio_mpsc::UnboundedSender<BackendCmd>,
    pub event_rx: std_mpsc::Receiver<BackendEvent>,
}

/// Start the backend thread (and its Tokio runtime) and return the
/// handles the UI uses to talk to it.
pub fn spawn_backend() -> BackendHandle {
    let (cmd_tx, cmd_rx) = tokio_mpsc::unbounded_channel::<BackendCmd>();
    let (event_tx, event_rx) = std_mpsc::channel::<BackendEvent>();
    std::thread::spawn(move || {
        let rt = match tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
        {
            Ok(rt) => rt,
            Err(e) => {
                let _ = event_tx.send(BackendEvent::OperatorConnectFailed(format!(
                    "cannot start async runtime: {}",
                    e
                )));
                return;
            }
        };
        rt.block_on(backend_main(cmd_rx, event_tx));
    });
    BackendHandle { cmd_tx, event_rx }
}

async fn backend_main(
    mut cmd_rx: tokio_mpsc::UnboundedReceiver<BackendCmd>,
    event_tx: std_mpsc::Sender<BackendEvent>,
) {
    let mut session: Option<OperatorSession> = None;
    let mut client_task: Option<tokio::task::JoinHandle<()>> = None;
    let (client_ev_tx, mut client_ev_rx) = tokio_mpsc::unbounded_channel::<ClientEvent>();
    // Client status events: forward them to the UI as they arrive.
    let forward_ev_tx = event_tx.clone();
    tokio::spawn(async move {
        while let Some(ev) = client_ev_rx.recv().await {
            if forward_ev_tx.send(BackendEvent::Client(ev)).is_err() {
                break;
            }
        }
    });

    while let Some(cmd) = cmd_rx.recv().await {
        match cmd {
            BackendCmd::ConnectOperator { server, token } => {
                if session.is_some() {
                    continue; // already connected; UI guards this too
                }
                match session_connect(&server, &token).await {
                    Ok((sess, mut ev_rx)) => {
                        session = Some(sess);
                        // Forward session events to the UI.
                        let fwd_tx = event_tx.clone();
                        tokio::spawn(async move {
                            while let Some(ev) = ev_rx.recv().await {
                                let done = matches!(ev, SessionEvent::Disconnected(_));
                                if fwd_tx.send(BackendEvent::Session(ev)).is_err() {
                                    break;
                                }
                                if done {
                                    break;
                                }
                            }
                        });
                    }
                    Err(e) => {
                        let _ = event_tx.send(BackendEvent::OperatorConnectFailed(format!(
                            "cannot connect to {}: {}",
                            server, e
                        )));
                    }
                }
            }
            BackendCmd::DisconnectOperator => {
                if let Some(sess) = session.take() {
                    sess.disconnect();
                }
            }
            BackendCmd::RefreshClients => {
                if let Some(sess) = &session {
                    let _ = sess.list_clients();
                }
            }
            BackendCmd::RunShell {
                client_id,
                shell,
                command,
                timeout_secs,
            } => {
                if let Some(sess) = &session {
                    if let Err(e) = sess.run_shell(client_id, &shell, &command, timeout_secs) {
                        let _ = event_tx.send(BackendEvent::Session(SessionEvent::Error(
                            format!("shell request failed: {}", e),
                        )));
                    }
                }
            }
            BackendCmd::ListDir { client_id, path } => {
                if let Some(sess) = &session {
                    if let Err(e) = sess.list_dir(client_id, &path) {
                        let _ = event_tx.send(BackendEvent::Session(SessionEvent::Error(
                            format!("list request failed: {}", e),
                        )));
                    }
                }
            }
            BackendCmd::Download {
                client_id,
                remote,
                local,
            } => {
                if let Some(sess) = &session {
                    if let Err(e) = sess.download(client_id, &remote, local) {
                        let _ = event_tx.send(BackendEvent::Session(SessionEvent::Error(
                            format!("download request failed: {}", e),
                        )));
                    }
                }
            }
            BackendCmd::Upload {
                client_id,
                local,
                remote,
            } => {
                if let Some(sess) = &session {
                    if let Err(e) = sess.upload(client_id, local, &remote) {
                        let _ = event_tx.send(BackendEvent::Session(SessionEvent::Error(
                            format!("upload request failed: {}", e),
                        )));
                    }
                }
            }
            BackendCmd::StartDesktop {
                client_id,
                fps,
                quality,
                format,
            } => {
                if let Some(sess) = &session {
                    if let Err(e) = sess.start_desktop(client_id, fps, quality, format) {
                        let _ = event_tx.send(BackendEvent::Session(SessionEvent::Error(
                            format!("desktop request failed: {}", e),
                        )));
                    }
                }
            }
            BackendCmd::StopDesktop { session_id } => {
                if let Some(sess) = &session {
                    let _ = sess.stop_desktop(session_id);
                }
            }
            BackendCmd::DesktopInput {
                session_id,
                kind,
                x,
                y,
                key,
                pressed,
            } => {
                if let Some(sess) = &session {
                    let _ = sess.send_desktop_input(session_id, kind, x, y, key, pressed);
                }
            }
            BackendCmd::StartClient {
                server,
                token,
                forwards,
                name,
                file_root,
                desktop,
            } => {
                if client_task.is_some() {
                    continue; // already running; UI guards this too
                }
                let ev_tx = client_ev_tx.clone();
                let handle = tokio::spawn(async move {
                    // run_client_with_status loops forever (reconnecting);
                    // it only returns if its own setup fails, which is
                    // reported through the status channel first.
                    let _ = run_client_with_status(
                        server,
                        token,
                        forwards,
                        name,
                        file_root,
                        desktop,
                        Some(ev_tx),
                    )
                    .await;
                });
                client_task = Some(handle);
            }
            BackendCmd::StopClient => {
                if let Some(handle) = client_task.take() {
                    handle.abort();
                }
            }
            BackendCmd::Shutdown => {
                break;
            }
        }
    }

    if let Some(handle) = client_task.take() {
        handle.abort();
    }
    if let Some(sess) = session.take() {
        sess.disconnect();
    }
}
