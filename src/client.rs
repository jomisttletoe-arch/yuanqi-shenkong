//! Client side of 元启深空.
//!
//! The client keeps one control connection to the server, registers its
//! forwards, and dials the local service whenever the server asks for a
//! new stream. If the control connection drops, it reconnects with
//! backoff and re-registers everything.
//!
//! Phase 2: the client also serves remote-control requests that the
//! server routes to it from an operator — run a shell command and stream
//! its output back, list a directory, send a file, receive a file.
//! File access is confined to a file root (default: the working
//! directory); paths are canonicalized and must stay inside it, so `..`
//! and symlinks cannot escape. Shell commands run under the platform
//! shell with a timeout and an output cap.

use crate::config::Forward;
use crate::desktop::{capture_loop, handle_input, DesktopConfig, DesktopFormat};
use crate::protocol::{read_frame, write_frame, FileEntry, Frame, DATA_CHUNK_SIZE};
use anyhow::{Context, Result};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant, UNIX_EPOCH};
use tokio::fs;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{lookup_host, TcpStream};
use tokio::process::Command;
use tokio::sync::{mpsc, Mutex};
use tokio::time::{sleep, timeout};

/// One open local connection: the write half of the socket dialed to the
/// local service.
type StreamRegistry = Arc<Mutex<HashMap<u32, Arc<Mutex<tokio::net::tcp::OwnedWriteHalf>>>>>;

/// Default shell timeout (seconds) when the operator sends 0.
const DEFAULT_SHELL_TIMEOUT_SECS: u64 = 60;
/// A shell run is killed once its combined stdout+stderr pass this many
/// bytes (10 MiB).
const SHELL_OUTPUT_CAP: u64 = 10 * 1024 * 1024;
/// A single file transfer may not exceed this many bytes (100 MiB).
const MAX_FILE_SIZE: u64 = 100 * 1024 * 1024;
/// An upload with no chunks for this long is abandoned and its temp file
/// deleted.
const UPLOAD_IDLE_TIMEOUT: Duration = Duration::from_secs(600);

/// One upload in progress: bytes land in a temp file next to the target
/// and are only renamed into place after size + hash verify.
struct UploadState {
    file: fs::File,
    hasher: Sha256,
    received: u64,
    expected_size: u64,
    expected_hash: [u8; 32],
    final_path: PathBuf,
    temp_path: PathBuf,
    last_chunk: Instant,
}

/// One desktop session running on this client: the stop channel for
/// its capture loop plus the loop's task handle, plus the screen size
/// that loop last reported. The size is per session, not shared: an
/// earlier version kept one shared size for all sessions, so stopping
/// one session cleared the size while another was still sharing and
/// that session's input was then rejected as "no desktop session is
/// sharing the screen".
struct DesktopHandle {
    stop_tx: std::sync::mpsc::Sender<()>,
    task: tokio::task::JoinHandle<()>,
    size: Arc<std::sync::Mutex<Option<(u16, u16)>>>,
}

/// Status events a client session reports, for the GUI (the CLI just
/// logs them via `tracing`). Sent on an unbounded channel; a dropped
/// receiver is fine — sends are best-effort.
#[derive(Debug, Clone)]
pub enum ClientEvent {
    /// Resolved `server` to an address and started connecting.
    Connecting { addr: String },
    /// TCP connected to the server.
    Connected { peer: String },
    /// The server accepted our token.
    Authenticated,
    /// A session ended with an error; the client will reconnect.
    SessionError { message: String },
    /// Waiting `delay_secs` before the next reconnect attempt.
    Reconnecting { delay_secs: u64 },
}

fn report_status(tx: &Option<mpsc::UnboundedSender<ClientEvent>>, ev: ClientEvent) {
    if let Some(tx) = tx {
        let _ = tx.send(ev);
    }
}

/// Run the client forever: connect, authenticate, register forwards,
/// serve streams, reconnect on failure.
pub async fn run_client(
    server: String,
    token: String,
    forwards: Vec<Forward>,
    name: String,
    file_root: PathBuf,
    desktop: Option<DesktopConfig>,
) -> Result<()> {
    run_client_with_status(server, token, forwards, name, file_root, desktop, None).await
}

/// Same as [`run_client`], but also reports [`ClientEvent`]s on
/// `status` (used by the desktop GUI to show connection state).
pub async fn run_client_with_status(
    server: String,
    token: String,
    forwards: Vec<Forward>,
    name: String,
    file_root: PathBuf,
    desktop: Option<DesktopConfig>,
    status: Option<mpsc::UnboundedSender<ClientEvent>>,
) -> Result<()> {
    // The file root must exist and be canonical before any transfer.
    fs::create_dir_all(&file_root)
        .await
        .with_context(|| format!("cannot create file root {:?}", file_root))?;
    let file_root = file_root
        .canonicalize()
        .with_context(|| format!("cannot resolve file root {:?}", file_root))?;
    tracing::info!("file root: {}", file_root.display());
    if let Some(cfg) = desktop {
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
        match run_session(&server, &token, &forwards, &name, &file_root, desktop, &status).await {
            Ok(()) => {
                // Clean session end (server closed it). Reconnect anyway.
                tracing::info!("control connection closed; reconnecting in {:?}", delay);
                report_status(
                    &status,
                    ClientEvent::SessionError {
                        message: "control connection closed by the server".to_string(),
                    },
                );
            }
            Err(e) => {
                tracing::info!("session error: {}; reconnecting in {:?}", e, delay);
                report_status(
                    &status,
                    ClientEvent::SessionError {
                        message: e.to_string(),
                    },
                );
            }
        }
        report_status(
            &status,
            ClientEvent::Reconnecting {
                delay_secs: delay.as_secs(),
            },
        );
        sleep(delay).await;
        delay = std::cmp::min(delay * 2, max_delay);
    }
}

/// One control session: connect, auth, register, serve until it breaks.
async fn run_session(
    server: &str,
    token: &str,
    forwards: &[Forward],
    name: &str,
    file_root: &Path,
    desktop: Option<DesktopConfig>,
    status: &Option<mpsc::UnboundedSender<ClientEvent>>,
) -> Result<()> {
    // Resolve the server address (hostname or IP).
    let addr = lookup_host(server)
        .await?
        .next()
        .ok_or_else(|| anyhow::anyhow!("cannot resolve server address {:?}", server))?;
    report_status(
        status,
        ClientEvent::Connecting {
            addr: addr.to_string(),
        },
    );
    tracing::info!("connecting to server {}", addr);
    let stream = timeout(Duration::from_secs(10), TcpStream::connect(addr)).await??;
    let peer = stream.peer_addr()?;
    report_status(
        status,
        ClientEvent::Connected {
            peer: peer.to_string(),
        },
    );
    tracing::info!("connected to server {}", peer);

    let (mut reader, writer) = stream.into_split();

    // One writer task owns the control write half.
    let (tx, mut rx) = mpsc::unbounded_channel::<Frame>();
    let writer_task = tokio::spawn(async move {
        let mut writer = writer;
        while let Some(frame) = rx.recv().await {
            if write_frame(&mut writer, &frame).await.is_err() {
                break;
            }
        }
        let _ = writer.shutdown().await;
    });

    // Authenticate.
    tx.send(Frame::AuthRequest {
        token: token.to_string(),
    })
    .map_err(|_| anyhow::anyhow!("control writer gone"))?;
    let auth = timeout(Duration::from_secs(10), read_frame(&mut reader)).await??;
    match auth {
        Some(Frame::AuthResponse { ok, message: _ }) if ok => {
            report_status(status, ClientEvent::Authenticated);
            tracing::info!("authenticated with server {}", peer);
        }
        Some(Frame::AuthResponse { ok: false, message }) => {
            anyhow::bail!("server rejected auth: {}", message);
        }
        Some(_) => anyhow::bail!("server sent an unexpected frame during auth"),
        None => anyhow::bail!("server closed connection during auth"),
    }

    // Announce ourselves so an operator can pick this client by name.
    tx.send(Frame::ClientHello {
        name: name.to_string(),
    })
    .map_err(|_| anyhow::anyhow!("control writer gone"))?;

    // Register all forwards.
    for fwd in forwards {
        tx.send(Frame::RegisterForward {
            remote_port: fwd.remote_port,
            local_host: fwd.local_host.clone(),
            local_port: fwd.local_port,
        })
        .map_err(|_| anyhow::anyhow!("control writer gone"))?;
    }
    if forwards.is_empty() {
        tracing::info!("no forwards configured; waiting for server instructions");
    } else {
        tracing::info!("registered {} forward(s)", forwards.len());
    }

    // Keepalive: ping the server every 20 seconds.
    let ping_tx = tx.clone();
    let ping_task = tokio::spawn(async move {
        loop {
            sleep(Duration::from_secs(20)).await;
            if ping_tx.send(Frame::Ping).is_err() {
                break;
            }
        }
    });

    // Uploads in flight, by request id.
    let uploads: Arc<Mutex<HashMap<u32, UploadState>>> = Arc::new(Mutex::new(HashMap::new()));
    // Abandon uploads that stalled mid-transfer and delete their temp files.
    let sweep_uploads = uploads.clone();
    let sweep_task = tokio::spawn(async move {
        loop {
            sleep(Duration::from_secs(60)).await;
            let mut ups = sweep_uploads.lock().await;
            let now = Instant::now();
            let stale: Vec<u32> = ups
                .iter()
                .filter(|(_, s)| now.duration_since(s.last_chunk) > UPLOAD_IDLE_TIMEOUT)
                .map(|(id, _)| *id)
                .collect();
            for id in stale {
                if let Some(state) = ups.remove(&id) {
                    let _ = fs::remove_file(&state.temp_path).await;
                    tracing::info!("abandoned stale upload (request {})", id);
                }
            }
        }
    });

    let registry: StreamRegistry = Arc::new(Mutex::new(HashMap::new()));
    // How to reach each local service, by the remote port the server
    // asked us to open a stream for.
    let mut forward_map: HashMap<u16, Forward> = HashMap::new();
    for fwd in forwards {
        forward_map.insert(fwd.remote_port, fwd.clone());
    }

    // --- phase 3: remote desktop ---
    // Desktop sessions running on this client, by session id. Each
    // session owns its capture loop, its stop channel, and the screen
    // size that loop reported (used to validate input events for that
    // session). All three are dropped when this session ends.
    let desktop_sessions: Arc<Mutex<HashMap<u32, DesktopHandle>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let desktop_default = desktop;

    // Main frame loop.
    let result = async {
        loop {
            let frame = match read_frame(&mut reader).await {
                Ok(Some(f)) => f,
                Ok(None) => anyhow::bail!("server closed control connection"),
                Err(e) => anyhow::bail!("control read error: {}", e),
            };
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
                            let _ = tx.send(Frame::StreamClose { stream_id });
                            continue;
                        }
                    };
                    let local = format!("{}:{}", fwd.local_host, fwd.local_port);
                    match timeout(Duration::from_secs(10), TcpStream::connect(&local)).await {
                        Ok(Ok(local_stream)) => {
                            tracing::info!(
                                "stream {} opened: public :{} -> local {}",
                                stream_id,
                                remote_port,
                                local
                            );
                            let (mut local_reader, local_writer) = local_stream.into_split();
                            let local_writer = Arc::new(Mutex::new(local_writer));
                            registry
                                .lock()
                                .await
                                .insert(stream_id, local_writer.clone());

                            // Pump bytes from the local service into the control channel.
                            let tx2 = tx.clone();
                            let registry2 = registry.clone();
                            tokio::spawn(async move {
                                let mut buf = vec![0u8; DATA_CHUNK_SIZE];
                                loop {
                                    match local_reader.read(&mut buf).await {
                                        Ok(0) => break,
                                        Ok(n) => {
                                            let data = buf[..n].to_vec();
                                            if tx2
                                                .send(Frame::StreamData { stream_id, data })
                                                .is_err()
                                            {
                                                break;
                                            }
                                        }
                                        Err(_) => break,
                                    }
                                }
                                let _ = tx2.send(Frame::StreamClose { stream_id });
                                registry2.lock().await.remove(&stream_id);
                                tracing::info!("stream {} closed", stream_id);
                            });
                        }
                        Ok(Err(e)) => {
                            tracing::info!(
                                "stream {} refused: cannot dial local {}: {}",
                                stream_id,
                                local,
                                e
                            );
                            let _ = tx.send(Frame::StreamClose { stream_id });
                        }
                        Err(_) => {
                            tracing::info!(
                                "stream {} refused: dial to local {} timed out",
                                stream_id,
                                local
                            );
                            let _ = tx.send(Frame::StreamClose { stream_id });
                        }
                    }
                }
                Frame::StreamData { stream_id, data } => {
                    let reg = registry.lock().await;
                    if let Some(w) = reg.get(&stream_id) {
                        let w = w.clone();
                        drop(reg);
                        let mut w = w.lock().await;
                        if w.write_all(&data).await.is_err() {
                            let mut reg = registry.lock().await;
                            reg.remove(&stream_id);
                        }
                    }
                }
                Frame::StreamClose { stream_id } => {
                    let mut reg = registry.lock().await;
                    if let Some(w) = reg.remove(&stream_id) {
                        let mut w = w.lock().await;
                        let _ = w.shutdown().await;
                    }
                }
                // --- phase 2: remote shell ---
                Frame::ShellRun {
                    session_id,
                    shell,
                    command,
                    timeout_secs,
                    ..
                } => {
                    tracing::info!(
                        "shell run requested (session {}): {:?}",
                        session_id,
                        command
                    );
                    let tx2 = tx.clone();
                    tokio::spawn(run_shell(tx2, session_id, shell, command, timeout_secs));
                }
                // --- phase 2: file access ---
                Frame::FileList {
                    request_id, path, ..
                } => {
                    let tx2 = tx.clone();
                    let root = file_root.to_path_buf();
                    tokio::spawn(async move {
                        let (ok, message, entries) = match handle_file_list(&root, &path).await {
                            Ok(entries) => (true, String::new(), entries),
                            Err(e) => (false, format!("{}", e), Vec::new()),
                        };
                        tracing::info!("file list {:?} -> ok={}", path, ok);
                        let _ = tx2.send(Frame::FileListResult {
                            request_id,
                            ok,
                            message,
                            entries,
                        });
                    });
                }
                Frame::FileGet {
                    request_id, path, ..
                } => {
                    let tx2 = tx.clone();
                    let root = file_root.to_path_buf();
                    tokio::spawn(async move {
                        if let Err(e) =
                            handle_file_get(tx2.clone(), request_id, &root, &path).await
                        {
                            tracing::info!("file download {:?} failed: {}", path, e);
                            let _ = tx2.send(Frame::FileGetMeta {
                                request_id,
                                ok: false,
                                message: format!("{}", e),
                                size: 0,
                                sha256: [0u8; 32],
                            });
                        }
                    });
                }
                Frame::FilePut {
                    request_id,
                    path,
                    size,
                    sha256,
                    ..
                } => match prepare_upload(file_root, request_id, &path, size, &sha256).await {
                    Ok(state) => {
                        uploads.lock().await.insert(request_id, state);
                        tracing::info!("file upload started: {:?} ({} bytes)", path, size);
                        let _ = tx.send(Frame::FilePutAck {
                            request_id,
                            ok: true,
                            message: "ready".to_string(),
                        });
                    }
                    Err(e) => {
                        tracing::info!("file upload refused: {:?}: {}", path, e);
                        let _ = tx.send(Frame::FilePutAck {
                            request_id,
                            ok: false,
                            message: format!("{}", e),
                        });
                    }
                },
                Frame::FileData { request_id, data } => {
                    let mut ups = uploads.lock().await;
                    if let Some(state) = ups.get_mut(&request_id) {
                        state.last_chunk = Instant::now();
                        state.received += data.len() as u64;
                        if state.received > state.expected_size
                            || state.received > MAX_FILE_SIZE
                        {
                            // Too much data: abort and delete the temp file.
                            let temp = state.temp_path.clone();
                            ups.remove(&request_id);
                            drop(ups);
                            let _ = fs::remove_file(&temp).await;
                            let _ = tx.send(Frame::FileResult {
                                request_id,
                                ok: false,
                                message: "received more data than announced; upload aborted"
                                    .to_string(),
                            });
                        } else {
                            state.hasher.update(&data);
                            if let Err(e) = state.file.write_all(&data).await {
                                let temp = state.temp_path.clone();
                                ups.remove(&request_id);
                                drop(ups);
                                let _ = fs::remove_file(&temp).await;
                                let _ = tx.send(Frame::FileResult {
                                    request_id,
                                    ok: false,
                                    message: format!("write failed: {}", e),
                                });
                            }
                        }
                    }
                    // Unknown request id: stale or duplicate chunk; ignore.
                }
                Frame::FileDataEnd { request_id } => {
                    let mut ups = uploads.lock().await;
                    if let Some(state) = ups.remove(&request_id) {
                        drop(ups);
                        let (ok, message) = match finish_upload(state).await {
                            Ok(msg) => (true, msg),
                            Err(e) => (false, format!("{}", e)),
                        };
                        tracing::info!(
                            "file upload finished (request {}): ok={} {}",
                            request_id,
                            ok,
                            message
                        );
                        let _ = tx.send(Frame::FileResult {
                            request_id,
                            ok,
                            message,
                        });
                    }
                }
                Frame::ForwardAck {
                    remote_port,
                    ok,
                    message,
                } => {
                    if ok {
                        tracing::info!("forward :{} is live ({})", remote_port, message);
                    } else {
                        tracing::info!("forward :{} failed: {}", remote_port, message);
                    }
                }
                // --- phase 3: remote desktop ---
                Frame::DesktopStart {
                    session_id,
                    fps,
                    quality,
                    format,
                    ..
                } => {
                    // Desktop sharing is opt-in: without --desktop the
                    // client refuses, so a token holder cannot watch a
                    // screen the owner never agreed to share.
                    let Some(default_cfg) = desktop_default else {
                        tracing::info!(
                            "desktop session {} refused: sharing not enabled on this client",
                            session_id
                        );
                        let _ = tx.send(Frame::DesktopStartAck {
                            session_id,
                            ok: false,
                            message: "desktop sharing is not enabled on this client \
                                (restart it with --desktop)"
                                .to_string(),
                            width: 0,
                            height: 0,
                        });
                        continue;
                    };
                    let mut sessions = desktop_sessions.lock().await;
                    if sessions.contains_key(&session_id) {
                        let _ = tx.send(Frame::DesktopStartAck {
                            session_id,
                            ok: false,
                            message: "desktop session id already in use".to_string(),
                            width: 0,
                            height: 0,
                        });
                        continue;
                    }
                    // The operator's fps/quality/format win over the
                    // client's defaults; all three are clamped.
                    let fmt = DesktopFormat::from_u8(format).unwrap_or(default_cfg.format);
                    let cfg = DesktopConfig::new(fps, quality, fmt);
                    let (stop_tx, stop_rx) = std::sync::mpsc::channel::<()>();
                    let tx2 = tx.clone();
                    let size = Arc::new(std::sync::Mutex::new(None));
                    let size2 = size.clone();
                    let task = tokio::task::spawn_blocking(move || {
                        capture_loop(tx2, session_id, cfg, size2, stop_rx);
                    });
                    sessions.insert(
                        session_id,
                        DesktopHandle {
                            stop_tx,
                            task,
                            size,
                        },
                    );
                    tracing::info!(
                        "desktop session {} starting ({} fps, quality {}, format {})",
                        session_id,
                        cfg.fps,
                        cfg.quality,
                        cfg.format.as_str()
                    );
                    // The capture loop sends DesktopStartAck itself
                    // once it knows the screen size (or why it cannot).
                }
                Frame::DesktopStop { session_id } => {
                    let mut sessions = desktop_sessions.lock().await;
                    if let Some(handle) = sessions.remove(&session_id) {
                        let _ = handle.stop_tx.send(());
                        tracing::info!("desktop session {} stop requested", session_id);
                    }
                }
                Frame::DesktopInput {
                    session_id,
                    kind,
                    x,
                    y,
                    key,
                    pressed,
                } => {
                    // Only accept input for a session that is actually
                    // running; anything else is a stale or forged id.
                    // The screen size comes from that session's own
                    // capture loop, not a shared slot.
                    let size = {
                        let sessions = desktop_sessions.lock().await;
                        match sessions.get(&session_id) {
                            Some(handle) => *handle.size.lock().unwrap(),
                            None => {
                                tracing::info!(
                                    "desktop input for unknown session {}; ignored",
                                    session_id
                                );
                                continue;
                            }
                        }
                    };
                    // Injection touches the display; keep it off the
                    // async runtime.
                    tokio::task::spawn_blocking(move || {
                        if let Err(e) = handle_input(size, kind, x, y, key, pressed) {
                            tracing::info!("desktop input rejected: {}", e);
                        }
                    });
                }
                Frame::Ping => {
                    let _ = tx.send(Frame::Pong);
                }
                Frame::Pong => {}
                Frame::Unknown { ty, .. } => {
                    // A newer message kind (phase 3). Ignore, keep the session.
                    tracing::info!("server sent unknown frame type {:#04x}; ignored", ty);
                }
                other => {
                    tracing::info!("server sent unexpected frame: {:?}", other);
                }
            }
        }
    }
    .await;

    // Session is over: stop the keepalive and the upload sweep, close
    // every local stream, and stop any desktop capture loops.
    ping_task.abort();
    sweep_task.abort();
    {
        let mut sessions = desktop_sessions.lock().await;
        for (id, handle) in sessions.drain() {
            let _ = handle.stop_tx.send(());
            handle.task.abort();
            tracing::info!("desktop session {} stopped (control session ended)", id);
        }
    }
    let mut reg = registry.lock().await;
    for (_, w) in reg.drain() {
        let mut w = w.lock().await;
        let _ = w.shutdown().await;
    }
    drop(tx);
    let _ = writer_task.await;
    result
}

// ---------------------------------------------------------------------------
// Remote shell
// ---------------------------------------------------------------------------

/// Build the platform shell command for a ShellRun request.
/// `shell` is "auto", "sh", "cmd" or "powershell".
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
    match shell {
        "sh" => {
            if cfg!(windows) {
                anyhow::bail!("shell \"sh\" is not available on Windows");
            }
            let mut c = Command::new("sh");
            c.arg("-c").arg(command);
            Ok(c)
        }
        "cmd" => {
            if !cfg!(windows) {
                anyhow::bail!("shell \"cmd\" is only available on Windows");
            }
            let mut c = Command::new("cmd.exe");
            c.arg("/C").arg(command);
            Ok(c)
        }
        "powershell" => {
            if !cfg!(windows) {
                anyhow::bail!("shell \"powershell\" is only available on Windows");
            }
            let mut c = Command::new("powershell.exe");
            c.arg("-NoProfile").arg("-Command").arg(command);
            Ok(c)
        }
        other => anyhow::bail!("unknown shell {:?}", other),
    }
}

/// Run one shell command and stream its output back, then report the exit
/// code. The command is killed on timeout or when its combined output
/// passes the cap.
async fn run_shell(
    tx: mpsc::UnboundedSender<Frame>,
    session_id: u32,
    shell: String,
    command: String,
    timeout_secs: u32,
) {
    let timeout_dur = Duration::from_secs(if timeout_secs == 0 {
        DEFAULT_SHELL_TIMEOUT_SECS
    } else {
        timeout_secs as u64
    });
    let (code, message) = match run_shell_inner(
        tx.clone(),
        session_id,
        &shell,
        &command,
        timeout_dur,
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
        message
    );
    let _ = tx.send(Frame::ShellExit {
        session_id,
        code,
        message,
    });
}

/// Read one pipe (stdout or stderr) to EOF, forwarding each chunk as
/// (stream, bytes). Stops early if the receiver is gone.
async fn pump_pipe<R>(stream: u8, mut pipe: R, out_tx: mpsc::UnboundedSender<(u8, Vec<u8>)>)
where
    R: tokio::io::AsyncRead + Unpin,
{
    let mut buf = vec![0u8; DATA_CHUNK_SIZE];
    loop {
        match pipe.read(&mut buf).await {
            Ok(0) => break,
            Ok(n) => {
                if out_tx.send((stream, buf[..n].to_vec())).is_err() {
                    break;
                }
            }
            Err(_) => break,
        }
    }
}

/// Run the command; Ok(exit code) on a normal finish, Err((-1, reason))
/// when it was killed or never started.
async fn run_shell_inner(
    tx: mpsc::UnboundedSender<Frame>,
    session_id: u32,
    shell: &str,
    command: &str,
    timeout_dur: Duration,
) -> Result<i32, (i32, String)> {
    let mut cmd = build_shell_command(shell, command).map_err(|e| (-1, format!("{}", e)))?;
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = cmd
        .spawn()
        .map_err(|e| (-1, format!("cannot start shell: {}", e)))?;
    let stdout = child.stdout.take().expect("stdout piped");
    let stderr = child.stderr.take().expect("stderr piped");

    // Reader tasks push (stream, chunk) into one channel: 1 = stdout,
    // 2 = stderr. When both pipes hit EOF the channel closes.
    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<(u8, Vec<u8>)>();
    tokio::spawn(pump_pipe(1, stdout, out_tx.clone()));
    tokio::spawn(pump_pipe(2, stderr, out_tx));
    // Both sender clones now live in the reader tasks; when both pipes
    // hit EOF the channel closes and out_rx returns None.

    let deadline = sleep(timeout_dur);
    tokio::pin!(deadline);
    let mut total: u64 = 0;
    let mut exit_code: Option<i32> = None;
    let mut pipes_done = false;
    loop {
        if exit_code.is_some() && pipes_done {
            break;
        }
        tokio::select! {
            _ = &mut deadline => {
                let _ = child.kill().await;
                let _ = child.wait().await;
                return Err((-1, format!("command timed out after {}s", timeout_dur.as_secs())));
            }
            status = child.wait(), if exit_code.is_none() => {
                match status {
                    Ok(s) => exit_code = Some(s.code().unwrap_or(-1)),
                    Err(e) => return Err((-1, format!("wait failed: {}", e))),
                }
            }
            chunk = out_rx.recv(), if !pipes_done => {
                match chunk {
                    Some((stream, data)) => {
                        total += data.len() as u64;
                        if total > SHELL_OUTPUT_CAP {
                            let _ = child.kill().await;
                            let _ = child.wait().await;
                            return Err((-1, format!(
                                "output exceeded {} bytes; command killed",
                                SHELL_OUTPUT_CAP
                            )));
                        }
                        if tx
                            .send(Frame::ShellOutput { session_id, stream, data })
                            .is_err()
                        {
                            // Operator is gone; stop the command.
                            let _ = child.kill().await;
                            let _ = child.wait().await;
                            return Err((-1, "operator disconnected".to_string()));
                        }
                    }
                    None => pipes_done = true,
                }
            }
        }
    }
    Ok(exit_code.unwrap_or(-1))
}

// ---------------------------------------------------------------------------
// File access
// ---------------------------------------------------------------------------

/// Resolve an operator-supplied path inside the file root.
///
/// `requested` is treated as relative to the root (a leading `/` is
/// stripped). The resolved path must stay inside the root after
/// canonicalization, so `..` and symlinks cannot escape it. For paths
/// that do not exist yet (uploads), the parent directory must exist and
/// stay inside the root.
fn resolve_in_root(root: &Path, requested: &str, must_exist: bool) -> Result<PathBuf> {
    let rel = requested.trim_start_matches('/');
    let joined = root.join(rel);
    if must_exist {
        let canon = joined
            .canonicalize()
            .with_context(|| format!("cannot resolve path {:?}", requested))?;
        if !canon.starts_with(root) {
            anyhow::bail!("path {:?} escapes the file root", requested);
        }
        Ok(canon)
    } else {
        // New file: resolve the parent, then append the file name.
        let parent = joined
            .parent()
            .ok_or_else(|| anyhow::anyhow!("bad path {:?}", requested))?;
        let file_name = joined
            .file_name()
            .ok_or_else(|| anyhow::anyhow!("bad path {:?}", requested))?;
        let canon_parent = parent.canonicalize().with_context(|| {
            format!("parent directory of {:?} does not exist", requested)
        })?;
        if !canon_parent.starts_with(root) {
            anyhow::bail!("path {:?} escapes the file root", requested);
        }
        Ok(canon_parent.join(file_name))
    }
}

/// List a directory inside the file root.
async fn handle_file_list(root: &Path, requested: &str) -> Result<Vec<FileEntry>> {
    let path = resolve_in_root(root, requested, true)?;
    let md = fs::metadata(&path)
        .await
        .with_context(|| format!("cannot stat {:?}", requested))?;
    if !md.is_dir() {
        anyhow::bail!("path {:?} is not a directory", requested);
    }
    let mut entries = Vec::new();
    let mut rd = fs::read_dir(&path).await?;
    while let Some(entry) = rd.next_entry().await? {
        let name = entry.file_name().to_string_lossy().into_owned();
        let md = entry.metadata().await?;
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
    Ok(entries)
}

/// Download a file: hash it first (so the operator can verify the
/// transfer), send the metadata, then stream the bytes in chunks.
async fn handle_file_get(
    tx: mpsc::UnboundedSender<Frame>,
    request_id: u32,
    root: &Path,
    requested: &str,
) -> Result<()> {
    let path = resolve_in_root(root, requested, true)?;
    let md = fs::metadata(&path)
        .await
        .with_context(|| format!("cannot stat {:?}", requested))?;
    if !md.is_file() {
        anyhow::bail!("path {:?} is not a file", requested);
    }
    let size = md.len();
    if size > MAX_FILE_SIZE {
        anyhow::bail!("file too large: {} bytes (max {})", size, MAX_FILE_SIZE);
    }
    // Pass 1: hash the file.
    let mut hasher = Sha256::new();
    let mut f = fs::File::open(&path).await?;
    let mut buf = vec![0u8; DATA_CHUNK_SIZE];
    loop {
        let n = f.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let mut sha256 = [0u8; 32];
    sha256.copy_from_slice(hasher.finalize().as_slice());
    tracing::info!("file download started: {:?} ({} bytes)", requested, size);
    tx.send(Frame::FileGetMeta {
        request_id,
        ok: true,
        message: String::new(),
        size,
        sha256,
    })
    .map_err(|_| anyhow::anyhow!("operator disconnected"))?;
    // Pass 2: stream the bytes.
    let mut f = fs::File::open(&path).await?;
    loop {
        let n = f.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        tx.send(Frame::FileData {
            request_id,
            data: buf[..n].to_vec(),
        })
        .map_err(|_| anyhow::anyhow!("operator disconnected"))?;
    }
    tx.send(Frame::FileDataEnd { request_id })
        .map_err(|_| anyhow::anyhow!("operator disconnected"))?;
    tracing::info!("file download finished: {:?} ({} bytes)", requested, size);
    Ok(())
}

/// Start an upload: create the temp file next to the target path.
async fn prepare_upload(
    root: &Path,
    request_id: u32,
    requested: &str,
    size: u64,
    hash: &[u8; 32],
) -> Result<UploadState> {
    if size > MAX_FILE_SIZE {
        anyhow::bail!("file too large: {} bytes (max {})", size, MAX_FILE_SIZE);
    }
    let final_path = resolve_in_root(root, requested, false)?;
    if final_path.is_dir() {
        anyhow::bail!("path {:?} is a directory", requested);
    }
    let mut temp_name = final_path
        .file_name()
        .map(|n| n.to_os_string())
        .unwrap_or_default();
    temp_name.push(format!(".yuanqi-part-{}", request_id));
    let temp_path = final_path.with_file_name(temp_name);
    let file = fs::File::create(&temp_path)
        .await
        .with_context(|| format!("cannot create {:?}", temp_path))?;
    Ok(UploadState {
        file,
        hasher: Sha256::new(),
        received: 0,
        expected_size: size,
        expected_hash: *hash,
        final_path,
        temp_path,
        last_chunk: Instant::now(),
    })
}

/// Finish an upload: verify size + hash, then rename the temp file into
/// place. A mismatch deletes the temp file and reports failure.
async fn finish_upload(mut state: UploadState) -> Result<String> {
    state.file.flush().await?;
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
    fs::rename(&state.temp_path, &state.final_path).await?;
    Ok(format!(
        "wrote {} bytes to {}",
        state.received,
        state.final_path.display()
    ))
}
