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
//! Usage: `connect()` returns a handle plus an event receiver. The
//! handle's methods are fire-and-forget: they queue a request and
//! return immediately, and the matching event (carrying the request
//! or session id the dispatcher assigned) arrives on the receiver.
//! The dispatcher runs on the caller's Tokio runtime; the GUI drains
//! the receiver from its own thread and forwards events to the UI.

use crate::desktop::DesktopFormat;
use crate::protocol::{read_frame, write_frame, ClientInfo, FileEntry, Frame, DATA_CHUNK_SIZE};
use anyhow::Result;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::net::{lookup_host, TcpStream};
use tokio::sync::{mpsc, oneshot};
use tokio::time::timeout;

/// Everything the session can report back to the GUI.
#[derive(Debug)]
pub enum SessionEvent {
    /// The control connection is up and authenticated.
    Connected,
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
    /// file was deleted.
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
    DesktopFailed {
        session_id: u32,
        message: String,
    },
    /// One encoded screen frame (JPEG or PNG bytes, see `format`).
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
    /// A request failed locally before it reached the server (bad
    /// path, unreadable file, ...).
    Error(String),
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
    Shutdown,
}

/// One download in progress, owned by the dispatcher.
struct DownloadState {
    file: tokio::fs::File,
    hasher: Sha256,
    received: u64,
    total: u64,
    expected_hash: [u8; 32],
    path: PathBuf,
}

/// Where an in-flight upload waits for its two answers.
struct UploadWait {
    ack_tx: Option<oneshot::Sender<std::result::Result<(), String>>>,
    result_tx: Option<oneshot::Sender<std::result::Result<(), String>>>,
}

/// Handle to a live operator session. Cheap to clone; every method
/// queues a request on the dispatcher and returns at once.
#[derive(Clone)]
pub struct OperatorSession {
    cmd_tx: mpsc::UnboundedSender<SessionCmd>,
}

impl OperatorSession {
    fn send(&self, cmd: SessionCmd) -> Result<()> {
        self.cmd_tx
            .send(cmd)
            .map_err(|_| anyhow::anyhow!("operator session is closed"))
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
    /// `kind`: 0 = mouse move, 1 = mouse button (key = button 1/2/3),
    /// 2 = key (key = X11 keysym). Coordinates are absolute screen
    /// pixels in the frame's coordinate space.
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

    /// Close the session. The event receiver ends with a
    /// `Disconnected` event.
    pub fn disconnect(&self) {
        let _ = self.send(SessionCmd::Shutdown);
    }
}

/// Open an operator connection to `server` and authenticate with
/// `token`. Returns the session handle and the event receiver.
pub async fn connect(
    server: &str,
    token: &str,
) -> Result<(OperatorSession, mpsc::UnboundedReceiver<SessionEvent>)> {
    let addr = lookup_host(server)
        .await?
        .next()
        .ok_or_else(|| anyhow::anyhow!("cannot resolve server address {:?}", server))?;
    let stream = timeout(Duration::from_secs(10), TcpStream::connect(addr)).await??;
    let (mut reader, writer) = stream.into_split();
    let (frame_tx, mut frame_rx) = mpsc::unbounded_channel::<Frame>();
    tokio::spawn(async move {
        let mut writer = writer;
        while let Some(frame) = frame_rx.recv().await {
            if write_frame(&mut writer, &frame).await.is_err() {
                break;
            }
        }
        let _ = writer.shutdown().await;
    });
    frame_tx
        .send(Frame::AuthRequest {
            token: token.to_string(),
        })
        .map_err(|_| anyhow::anyhow!("control writer gone"))?;
    let auth = timeout(Duration::from_secs(10), read_frame(&mut reader)).await??;
    match auth {
        Some(Frame::AuthResponse { ok, .. }) if ok => {}
        Some(Frame::AuthResponse {
            ok: false,
            message,
        }) => {
            anyhow::bail!("server rejected auth: {}", message);
        }
        _ => anyhow::bail!("server sent an unexpected frame during auth"),
    }
    frame_tx
        .send(Frame::OperatorHello)
        .map_err(|_| anyhow::anyhow!("control writer gone"))?;

    let (cmd_tx, cmd_rx) = mpsc::unbounded_channel::<SessionCmd>();
    let (event_tx, event_rx) = mpsc::unbounded_channel::<SessionEvent>();
    let (incoming_tx, incoming_rx) = mpsc::unbounded_channel::<Frame>();
    // Reader task: frames off the socket, into the dispatcher.
    tokio::spawn(async move {
        loop {
            match read_frame(&mut reader).await {
                Ok(Some(frame)) => {
                    if incoming_tx.send(frame).is_err() {
                        break;
                    }
                }
                Ok(None) => break, // clean EOF
                Err(e) => {
                    let _ = incoming_tx.send(Frame::Unknown {
                        ty: 0xFE,
                        payload: format!("read error: {}", e).into_bytes(),
                    });
                    break;
                }
            }
        }
    });
    tokio::spawn(dispatcher(cmd_rx, incoming_rx, frame_tx, event_tx));
    Ok((OperatorSession { cmd_tx }, event_rx))
}

/// The dispatcher: one task owns all in-flight request state, sends
/// frames, and turns answers into `SessionEvent`s.
async fn dispatcher(
    mut cmd_rx: mpsc::UnboundedReceiver<SessionCmd>,
    mut incoming_rx: mpsc::UnboundedReceiver<Frame>,
    frame_tx: mpsc::UnboundedSender<Frame>,
    event_tx: mpsc::UnboundedSender<SessionEvent>,
) {
    let mut next_id: u32 = 1;
    let mut shell_sessions: HashSet<u32> = HashSet::new();
    let mut downloads: HashMap<u32, DownloadState> = HashMap::new();
    // Downloads announced but not yet answered: request id -> local path.
    let mut pending_downloads: HashMap<u32, PathBuf> = HashMap::new();
    let mut uploads: HashMap<u32, UploadWait> = HashMap::new();
    let mut desktop_sessions: HashSet<u32> = HashSet::new();
    let mut closed = false;

    let send_event = |ev: SessionEvent| {
        let _ = event_tx.send(ev);
    };
    send_event(SessionEvent::Connected);

    loop {
        tokio::select! {
            cmd = cmd_rx.recv() => {
                let Some(cmd) = cmd else { break };
                match cmd {
                    SessionCmd::ListClients => {
                        send_frame(&frame_tx, Frame::ListClients);
                    }
                    SessionCmd::ShellRun { client_id, shell, command, timeout_secs } => {
                        let session_id = next_id;
                        next_id = next_id.wrapping_add(1).max(1);
                        shell_sessions.insert(session_id);
                        send_frame(&frame_tx, Frame::ShellRun {
                            session_id,
                            client_id,
                            shell,
                            command,
                            timeout_secs,
                        });
                        send_event(SessionEvent::ShellStarted { session_id });
                    }
                    SessionCmd::ListDir { client_id, path } => {
                        let request_id = next_id;
                        next_id = next_id.wrapping_add(1).max(1);
                        send_frame(&frame_tx, Frame::FileList { request_id, client_id, path });
                    }
                    SessionCmd::Download { client_id, remote, local } => {
                        let request_id = next_id;
                        next_id = next_id.wrapping_add(1).max(1);
                        pending_downloads.insert(request_id, local);
                        send_frame(&frame_tx, Frame::FileGet { request_id, client_id, path: remote });
                    }
                    SessionCmd::Upload { client_id, local, remote } => {
                        let request_id = next_id;
                        next_id = next_id.wrapping_add(1).max(1);
                        let (ack_tx, ack_rx) = oneshot::channel();
                        let (result_tx, result_rx) = oneshot::channel();
                        uploads.insert(request_id, UploadWait {
                            ack_tx: Some(ack_tx),
                            result_tx: Some(result_tx),
                        });
                        let ft = frame_tx.clone();
                        let et = event_tx.clone();
                        tokio::spawn(upload_task(
                            request_id, client_id, local, remote, ft, et, ack_rx, result_rx,
                        ));
                    }
                    SessionCmd::DesktopStart { client_id, fps, quality, format } => {
                        let session_id = next_id;
                        next_id = next_id.wrapping_add(1).max(1);
                        desktop_sessions.insert(session_id);
                        send_frame(&frame_tx, Frame::DesktopStart {
                            session_id,
                            client_id,
                            fps,
                            quality,
                            format: format as u8,
                        });
                    }
                    SessionCmd::DesktopInput { session_id, kind, x, y, key, pressed } => {
                        send_frame(&frame_tx, Frame::DesktopInput {
                            session_id, kind, x, y, key, pressed,
                        });
                    }
                    SessionCmd::DesktopStop { session_id } => {
                        send_frame(&frame_tx, Frame::DesktopStop { session_id });
                        desktop_sessions.remove(&session_id);
                        send_event(SessionEvent::DesktopStopped { session_id });
                    }
                    SessionCmd::Shutdown => {
                        closed = true;
                        break;
                    }
                }
            }
            frame = incoming_rx.recv() => {
                let Some(frame) = frame else { break };
                match frame {
                    Frame::Ping => send_frame(&frame_tx, Frame::Pong),
                    Frame::ClientsList { clients } => {
                        send_event(SessionEvent::Clients(clients));
                    }
                    Frame::ShellOutput { session_id, stream, data } => {
                        if shell_sessions.contains(&session_id) {
                            send_event(SessionEvent::ShellOutput {
                                session_id,
                                stderr: stream == 2,
                                text: String::from_utf8_lossy(&data).into_owned(),
                            });
                        }
                    }
                    Frame::ShellExit { session_id, code, message } => {
                        if shell_sessions.remove(&session_id) {
                            send_event(SessionEvent::ShellExit { session_id, code, message });
                        }
                    }
                    Frame::FileListResult { request_id, ok, message, entries } => {
                        send_event(SessionEvent::FileList { request_id, ok, message, entries });
                    }
                    Frame::FileGetMeta { request_id, ok, message, size, sha256 } => {
                        let Some(local) = pending_downloads.remove(&request_id) else {
                            continue;
                        };
                        if !ok {
                            send_event(SessionEvent::DownloadDone {
                                request_id,
                                ok: false,
                                message,
                                path: local,
                            });
                            continue;
                        }
                        match tokio::fs::File::create(&local).await {
                            Ok(file) => {
                                send_event(SessionEvent::DownloadStarted {
                                    request_id,
                                    total: size,
                                    path: local.clone(),
                                });
                                downloads.insert(request_id, DownloadState {
                                    file,
                                    hasher: Sha256::new(),
                                    received: 0,
                                    total: size,
                                    expected_hash: sha256,
                                    path: local,
                                });
                            }
                            Err(e) => {
                                send_event(SessionEvent::DownloadDone {
                                    request_id,
                                    ok: false,
                                    message: format!("cannot create local file {:?}: {}", local, e),
                                    path: local,
                                });
                            }
                        }
                    }
                    Frame::FileData { request_id, data } => {
                        if let Some(dl) = downloads.get_mut(&request_id) {
                            dl.received += data.len() as u64;
                            dl.hasher.update(&data);
                            if dl.file.write_all(&data).await.is_err() {
                                let path = dl.path.clone();
                                downloads.remove(&request_id);
                                let _ = tokio::fs::remove_file(&path).await;
                                send_event(SessionEvent::DownloadDone {
                                    request_id,
                                    ok: false,
                                    message: "cannot write local file".to_string(),
                                    path,
                                });
                                continue;
                            }
                            send_event(SessionEvent::DownloadProgress {
                                request_id,
                                received: dl.received,
                                total: dl.total,
                            });
                        }
                    }
                    Frame::FileDataEnd { request_id } => {
                        if let Some(mut dl) = downloads.remove(&request_id) {
                            let _ = dl.file.flush().await;
                            drop(dl.file);
                            let ok = dl.received == dl.total
                                && dl.hasher.finalize().as_slice() == dl.expected_hash;
                            let path = dl.path.clone();
                            if !ok {
                                let _ = tokio::fs::remove_file(&path).await;
                            }
                            send_event(SessionEvent::DownloadDone {
                                request_id,
                                ok,
                                message: if ok {
                                    format!("downloaded {} bytes (sha256 OK)", dl.received)
                                } else {
                                    format!(
                                        "download failed verification: received {} of {} bytes",
                                        dl.received, dl.total
                                    )
                                },
                                path,
                            });
                        }
                    }
                    Frame::FilePutAck { request_id, ok, message } => {
                        if let Some(w) = uploads.get_mut(&request_id) {
                            if let Some(tx) = w.ack_tx.take() {
                                let _ = tx.send(if ok {
                                    Ok(())
                                } else {
                                    Err(format!("upload refused: {}", message))
                                });
                            }
                        }
                    }
                    Frame::FileResult { request_id, ok, message } => {
                        if let Some(w) = uploads.get_mut(&request_id) {
                            if let Some(tx) = w.result_tx.take() {
                                let _ = tx.send(if ok {
                                    Ok(())
                                } else {
                                    Err(format!("upload failed: {}", message))
                                });
                            }
                        }
                        uploads.remove(&request_id);
                    }
                    Frame::DesktopStartAck { session_id, ok, message, width, height } => {
                        if desktop_sessions.contains(&session_id) {
                            if ok {
                                send_event(SessionEvent::DesktopStarted { session_id, width, height });
                            } else {
                                desktop_sessions.remove(&session_id);
                                send_event(SessionEvent::DesktopFailed { session_id, message });
                            }
                        }
                    }
                    Frame::DesktopFrame { session_id, seq, width, height, format, data } => {
                        if desktop_sessions.contains(&session_id) {
                            send_event(SessionEvent::DesktopFrame {
                                session_id, seq, width, height, format, data,
                            });
                        }
                    }
                    Frame::DesktopStop { session_id } => {
                        if desktop_sessions.remove(&session_id) {
                            send_event(SessionEvent::DesktopStopped { session_id });
                        }
                    }
                    Frame::Unknown { ty: 0xFE, payload } => {
                        // Reader-task error marker (see connect()).
                        let reason = String::from_utf8_lossy(&payload).into_owned();
                        send_event(SessionEvent::Disconnected(reason));
                        closed = true;
                        break;
                    }
                    _ => {}
                }
            }
        }
    }

    // Clean up: abort in-flight downloads (delete partial files).
    for (_, dl) in downloads {
        let _ = tokio::fs::remove_file(&dl.path).await;
    }
    let _ = event_tx.send(SessionEvent::Disconnected(if closed {
        "session closed".to_string()
    } else {
        "server closed the connection".to_string()
    }));
}

fn send_frame(tx: &mpsc::UnboundedSender<Frame>, frame: Frame) {
    let _ = tx.send(frame);
}

/// One upload, run as its own task so a big file never stalls the
/// dispatcher: hash, announce, wait for the ack, stream chunks with
/// progress events, wait for the final result.
#[allow(clippy::too_many_arguments)]
async fn upload_task(
    request_id: u32,
    client_id: u32,
    local: PathBuf,
    remote: String,
    frame_tx: mpsc::UnboundedSender<Frame>,
    event_tx: mpsc::UnboundedSender<SessionEvent>,
    ack_rx: oneshot::Receiver<std::result::Result<(), String>>,
    result_rx: oneshot::Receiver<std::result::Result<(), String>>,
) {
    let fail = |msg: String| {
        let _ = event_tx.send(SessionEvent::UploadDone {
            request_id,
            ok: false,
            message: msg,
        });
    };
    let md = match tokio::fs::metadata(&local).await {
        Ok(m) => m,
        Err(e) => return fail(format!("cannot stat {:?}: {}", local, e)),
    };
    let size = md.len();
    let mut hasher = Sha256::new();
    let mut f = match tokio::fs::File::open(&local).await {
        Ok(f) => f,
        Err(e) => return fail(format!("cannot open {:?}: {}", local, e)),
    };
    use tokio::io::AsyncReadExt;
    let mut buf = vec![0u8; DATA_CHUNK_SIZE];
    loop {
        match f.read(&mut buf).await {
            Ok(0) => break,
            Ok(n) => hasher.update(&buf[..n]),
            Err(e) => return fail(format!("cannot read {:?}: {}", local, e)),
        }
    }
    let mut sha256 = [0u8; 32];
    sha256.copy_from_slice(hasher.finalize().as_slice());
    drop(f);

    if frame_tx
        .send(Frame::FilePut {
            request_id,
            client_id,
            path: remote,
            size,
            sha256,
        })
        .is_err()
    {
        return fail("control writer gone".to_string());
    }
    match timeout(Duration::from_secs(30), ack_rx).await {
        Ok(Ok(Ok(()))) => {}
        Ok(Ok(Err(msg))) => return fail(msg),
        Ok(Err(_)) => return fail("upload cancelled".to_string()),
        Err(_) => return fail("timed out waiting for upload acknowledgement".to_string()),
    }
    let _ = event_tx.send(SessionEvent::UploadStarted {
        request_id,
        total: size,
    });
    let mut f = match tokio::fs::File::open(&local).await {
        Ok(f) => f,
        Err(e) => return fail(format!("cannot re-open {:?}: {}", local, e)),
    };
    let mut sent: u64 = 0;
    loop {
        match f.read(&mut buf).await {
            Ok(0) => break,
            Ok(n) => {
                if frame_tx
                    .send(Frame::FileData {
                        request_id,
                        data: buf[..n].to_vec(),
                    })
                    .is_err()
                {
                    return fail("control writer gone".to_string());
                }
                sent += n as u64;
                let _ = event_tx.send(SessionEvent::UploadProgress {
                    request_id,
                    sent,
                    total: size,
                });
            }
            Err(e) => return fail(format!("cannot read {:?}: {}", local, e)),
        }
    }
    let _ = frame_tx.send(Frame::FileDataEnd { request_id });
    match timeout(Duration::from_secs(600), result_rx).await {
        Ok(Ok(Ok(()))) => {
            let _ = event_tx.send(SessionEvent::UploadDone {
                request_id,
                ok: true,
                message: format!("uploaded {} bytes", size),
            });
        }
        Ok(Ok(Err(msg))) => fail(msg),
        Ok(Err(_)) => fail("upload cancelled".to_string()),
        Err(_) => fail("timed out waiting for upload result".to_string()),
    }
}
