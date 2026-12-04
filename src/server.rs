//! Server side of 元启深空.
//!
//! The server listens for control connections from clients and, for each
//! registered forward, listens on a public port. Every connection that
//! arrives on a public port is multiplexed over the owning client's
//! control connection as a numbered stream.
//!
//! The server also accepts operator connections: a second kind of peer
//! that authenticates with the same token, announces itself with
//! OperatorHello, and routes remote-shell and file requests to a chosen
//! tunnel client. Operator requests carry a client id; the server
//! forwards the request to that client's control connection and relays
//! the answers back to the operator. The token is the only gate — anyone
//! holding it can run commands and move files on any connected client,
//! so guard it like a password.

use crate::config::Forward;
use crate::protocol::{read_frame, write_frame, ClientInfo, Frame, DATA_CHUNK_SIZE};
use anyhow::Result;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, Mutex};
use tokio::task::JoinHandle;
use tokio::time::{timeout, Duration};

/// One open proxied connection: the write half of the inbound TCP socket
/// that arrived on a public forwarded port.
type StreamRegistry = Arc<Mutex<HashMap<u32, Arc<Mutex<OwnedWriteHalf>>>>>;

/// A channel that sends frames to one connected peer (a tunnel client or
/// an operator).
type PeerTx = mpsc::UnboundedSender<Frame>;

/// Compare tokens without leaking timing information about the secret.
fn tokens_match(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..ab.len() {
        diff |= ab[i] ^ bb[i];
    }
    diff == 0
}

/// Registry of connected tunnel clients, shared by every connection
/// handler so operators can find and address them by id.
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

    async fn register(&self, session: Arc<Session>) {
        self.clients.lock().await.insert(session.id, session);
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
        list
    }

    /// Drop every pending operator reply entry owned by `operator_id`
    /// (that operator disconnected; its requests are abandoned). For
    /// desktop sessions, also tell the client to stop capturing: a
    /// dead operator must not leave a screen streaming into the void.
    async fn sweep_operator(&self, operator_id: u32) {
        let clients = self.clients.lock().await;
        for session in clients.values() {
            session
                .shell_pending
                .lock()
                .await
                .retain(|_, (op, _)| *op != operator_id);
            session
                .file_pending
                .lock()
                .await
                .retain(|_, (op, _)| *op != operator_id);
            let mut desktop = session.desktop_pending.lock().await;
            let gone: Vec<u32> = desktop
                .iter()
                .filter(|(_, (op, _))| *op == operator_id)
                .map(|(id, _)| *id)
                .collect();
            for id in gone {
                desktop.remove(&id);
                let _ = session.tx.send(Frame::DesktopStop { session_id: id });
                tracing::info!(
                    "desktop session {} on client {} stopped (operator disconnected)",
                    id,
                    session.id
                );
            }
        }
    }
}

/// Per-client session state, shared by the tasks serving one client.
struct Session {
    /// Server-assigned id; operators address the client by this id.
    id: u32,
    /// Display name the client announced with ClientHello.
    name: String,
    /// Send frames to the client over the control connection.
    tx: PeerTx,
    /// Open proxied streams, by stream id.
    registry: StreamRegistry,
    /// Next stream id for this client.
    next_stream_id: AtomicU32,
    /// Public listeners started for this client's forwards.
    listeners: Mutex<Vec<JoinHandle<()>>>,
    /// Address the client connected from (for logging).
    peer: SocketAddr,
    /// Shell sessions running on this client:
    /// session_id -> (operator id, operator tx).
    shell_pending: Mutex<HashMap<u32, (u32, PeerTx)>>,
    /// File requests waiting on this client:
    /// request_id -> (operator id, operator tx).
    file_pending: Mutex<HashMap<u32, (u32, PeerTx)>>,
    /// Desktop sessions streaming from this client:
    /// session_id -> (operator id, operator tx). Frames go only to the
    /// operator that asked for them; nobody else ever sees a frame.
    desktop_pending: Mutex<HashMap<u32, (u32, PeerTx)>>,
}

impl Session {
    fn new(id: u32, name: String, tx: PeerTx, peer: SocketAddr) -> Self {
        Session {
            id,
            name,
            tx,
            registry: Arc::new(Mutex::new(HashMap::new())),
            next_stream_id: AtomicU32::new(1),
            listeners: Mutex::new(Vec::new()),
            peer,
            shell_pending: Mutex::new(HashMap::new()),
            file_pending: Mutex::new(HashMap::new()),
            desktop_pending: Mutex::new(HashMap::new()),
        }
    }

    /// Shut down every open stream and stop every public listener.
    async fn shutdown(&self) {
        let mut listeners = self.listeners.lock().await;
        for h in listeners.drain(..) {
            h.abort();
        }
        let mut reg = self.registry.lock().await;
        for (_, w) in reg.drain() {
            let mut w = w.lock().await;
            let _ = w.shutdown().await;
        }
    }
}

/// Forward one response frame from a tunnel client to the operator that
/// asked for it. When `remove` is true the pending entry is dropped
/// (single-shot replies); otherwise it stays for more frames.
async fn relay(
    pending: &Mutex<HashMap<u32, (u32, PeerTx)>>,
    id: u32,
    frame: Frame,
    remove: bool,
) {
    let target = if remove {
        pending.lock().await.remove(&id)
    } else {
        pending.lock().await.get(&id).cloned()
    };
    if let Some((_, op_tx)) = target {
        let _ = op_tx.send(frame);
    }
}

/// Run the server: listen for control connections on `listen`.
pub async fn run_server(listen: SocketAddr, token: String, bind_host: IpAddr) -> Result<()> {
    let listener = TcpListener::bind(listen).await?;
    let hub = Arc::new(Hub::new());
    tracing::info!("server listening for clients on {}", listen);
    tracing::info!("forwarded ports will bind on {}", bind_host);
    loop {
        let (stream, peer) = listener.accept().await?;
        let token = token.clone();
        let hub = hub.clone();
        tokio::spawn(async move {
            if let Err(e) = handle_client(stream, peer, token, bind_host, hub).await {
                tracing::info!("client {} disconnected: {}", peer, e);
            }
        });
    }
}

/// Serve one control connection: authenticate, then find out whether it
/// is a tunnel client or an operator from the hello frame that follows.
async fn handle_client(
    stream: TcpStream,
    peer: SocketAddr,
    token: String,
    bind_host: IpAddr,
    hub: Arc<Hub>,
) -> Result<()> {
    tracing::info!("client connected from {}", peer);
    let (mut reader, writer) = stream.into_split();

    // One writer task owns the control write half; everyone else sends
    // frames through this channel.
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

    // First frame must be an AuthRequest, within 10 seconds.
    let first = match timeout(Duration::from_secs(10), read_frame(&mut reader)).await {
        Ok(Ok(Some(Frame::AuthRequest { token: given }))) => Some(given),
        Ok(Ok(Some(_))) => {
            let _ = tx.send(Frame::AuthResponse {
                ok: false,
                message: "first frame must be AuthRequest".to_string(),
            });
            None
        }
        Ok(Ok(None)) => None,
        Ok(Err(e)) => {
            tracing::info!("client {} auth read failed: {}", peer, e);
            None
        }
        Err(_) => {
            tracing::info!("client {} auth timed out", peer);
            None
        }
    };

    let given = match first {
        Some(g) => g,
        None => {
            drop(tx);
            let _ = writer_task.await;
            return Ok(());
        }
    };

    if !tokens_match(&given, &token) {
        tracing::info!("client {} rejected: wrong token", peer);
        let _ = tx.send(Frame::AuthResponse {
            ok: false,
            message: "wrong token".to_string(),
        });
        drop(tx);
        let _ = writer_task.await;
        return Ok(());
    }

    let _ = tx.send(Frame::AuthResponse {
        ok: true,
        message: "welcome".to_string(),
    });
    tracing::info!("client {} authenticated", peer);

    // The hello frame decides the role: tunnel client or operator.
    let hello = match timeout(Duration::from_secs(10), read_frame(&mut reader)).await {
        Ok(Ok(Some(f))) => f,
        _ => {
            tracing::info!("client {} sent no hello frame; closing", peer);
            drop(tx);
            let _ = writer_task.await;
            return Ok(());
        }
    };

    match hello {
        Frame::ClientHello { name } => {
            let id = hub.next_client_id.fetch_add(1, Ordering::Relaxed);
            let session = Arc::new(Session::new(id, name, tx.clone(), peer));
            tracing::info!(
                "client {} registered as id {} ({})",
                peer,
                id,
                session.name
            );
            hub.register(session.clone()).await;
            run_tunnel_loop(&mut reader, session.clone(), bind_host).await;
            hub.unregister(id).await;
            session.shutdown().await;
            tracing::info!("client {} session ended", peer);
        }
        Frame::OperatorHello => {
            let operator_id = hub.next_operator_id.fetch_add(1, Ordering::Relaxed);
            tracing::info!("operator connected from {}", peer);
            run_operator_loop(&mut reader, tx.clone(), hub.clone(), operator_id, peer).await;
            tracing::info!("operator {} disconnected", peer);
        }
        other => {
            tracing::info!(
                "client {} sent unexpected frame after auth: {:?}",
                peer,
                other
            );
        }
    }

    drop(tx);
    let _ = writer_task.await;
    Ok(())
}

/// Serve one tunnel client: forwards plus relaying operator-request
/// responses (shell output, file results) back to their operator.
async fn run_tunnel_loop(
    reader: &mut OwnedReadHalf,
    session: Arc<Session>,
    bind_host: IpAddr,
) {
    let tx = session.tx.clone();
    let peer = session.peer;
    loop {
        let frame = match read_frame(reader).await {
            Ok(Some(f)) => f,
            Ok(None) => {
                tracing::info!("client {} closed control connection", peer);
                break;
            }
            Err(e) => {
                tracing::info!("client {} control read error: {}", peer, e);
                break;
            }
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
                match start_forward_listener(session.clone(), bind_host, fwd).await {
                    Ok(()) => {
                        let _ = tx.send(Frame::ForwardAck {
                            remote_port,
                            ok: true,
                            message: "listening".to_string(),
                        });
                    }
                    Err(e) => {
                        tracing::info!(
                            "client {} forward {} failed: {}",
                            peer,
                            remote_port,
                            e
                        );
                        let _ = tx.send(Frame::ForwardAck {
                            remote_port,
                            ok: false,
                            message: format!("{}", e),
                        });
                    }
                }
            }
            Frame::StreamData { stream_id, data } => {
                let reg = session.registry.lock().await;
                if let Some(w) = reg.get(&stream_id) {
                    let w = w.clone();
                    drop(reg);
                    let mut w = w.lock().await;
                    if w.write_all(&data).await.is_err() {
                        // Inbound socket is gone; drop the stream.
                        let mut reg = session.registry.lock().await;
                        reg.remove(&stream_id);
                    }
                }
            }
            Frame::StreamClose { stream_id } => {
                let mut reg = session.registry.lock().await;
                if let Some(w) = reg.remove(&stream_id) {
                    let mut w = w.lock().await;
                    let _ = w.shutdown().await;
                }
            }
            // --- operator-request responses: relay to the operator ---
            Frame::ShellOutput {
                session_id,
                stream,
                data,
            } => {
                relay(
                    &session.shell_pending,
                    session_id,
                    Frame::ShellOutput {
                        session_id,
                        stream,
                        data,
                    },
                    false,
                )
                .await;
            }
            Frame::ShellExit {
                session_id,
                code,
                message,
            } => {
                relay(
                    &session.shell_pending,
                    session_id,
                    Frame::ShellExit {
                        session_id,
                        code,
                        message,
                    },
                    true,
                )
                .await;
            }
            Frame::FileListResult {
                request_id,
                ok,
                message,
                entries,
            } => {
                relay(
                    &session.file_pending,
                    request_id,
                    Frame::FileListResult {
                        request_id,
                        ok,
                        message,
                        entries,
                    },
                    true,
                )
                .await;
            }
            Frame::FileGetMeta {
                request_id,
                ok,
                message,
                size,
                sha256,
            } => {
                // Keep the entry when ok: data chunks are still coming.
                // Drop it on failure: nothing follows.
                relay(
                    &session.file_pending,
                    request_id,
                    Frame::FileGetMeta {
                        request_id,
                        ok,
                        message,
                        size,
                        sha256,
                    },
                    !ok,
                )
                .await;
            }
            Frame::FileData { request_id, data } => {
                relay(
                    &session.file_pending,
                    request_id,
                    Frame::FileData { request_id, data },
                    false,
                )
                .await;
            }
            Frame::FileDataEnd { request_id } => {
                relay(
                    &session.file_pending,
                    request_id,
                    Frame::FileDataEnd { request_id },
                    true,
                )
                .await;
            }
            Frame::FilePutAck {
                request_id,
                ok,
                message,
            } => {
                // Keep the entry when ok: upload chunks are still coming.
                relay(
                    &session.file_pending,
                    request_id,
                    Frame::FilePutAck {
                        request_id,
                        ok,
                        message,
                    },
                    !ok,
                )
                .await;
            }
            Frame::FileResult {
                request_id,
                ok,
                message,
            } => {
                relay(
                    &session.file_pending,
                    request_id,
                    Frame::FileResult {
                        request_id,
                        ok,
                        message,
                    },
                    true,
                )
                .await;
            }
            // --- desktop replies: frames go only to the operator that
            // asked for this session ---
            Frame::DesktopStartAck {
                session_id,
                ok,
                message,
                width,
                height,
            } => {
                // Keep the entry when ok: frames are still coming.
                // Drop it on failure: nothing follows.
                relay(
                    &session.desktop_pending,
                    session_id,
                    Frame::DesktopStartAck {
                        session_id,
                        ok,
                        message,
                        width,
                        height,
                    },
                    !ok,
                )
                .await;
            }
            Frame::DesktopFrame {
                session_id,
                seq,
                width,
                height,
                format,
                data,
            } => {
                relay(
                    &session.desktop_pending,
                    session_id,
                    Frame::DesktopFrame {
                        session_id,
                        seq,
                        width,
                        height,
                        format,
                        data,
                    },
                    false,
                )
                .await;
            }
            Frame::DesktopStop { session_id } => {
                // The client ended the session; drop the routing entry
                // and pass the stop on so the operator exits cleanly.
                relay(
                    &session.desktop_pending,
                    session_id,
                    Frame::DesktopStop { session_id },
                    true,
                )
                .await;
            }
            Frame::Ping => {
                let _ = tx.send(Frame::Pong);
            }
            Frame::Pong => {}
            Frame::Unknown { ty, .. } => {
                // A newer message kind (phase 3). Ignore, keep the session.
                tracing::info!("client {} sent unknown frame type {:#04x}; ignored", peer, ty);
            }
            other => {
                tracing::info!("client {} sent unexpected frame: {:?}", peer, other);
            }
        }
    }
}

/// Serve one operator connection: resolve each request to its target
/// client, forward it, and remember where the answer goes.
async fn run_operator_loop(
    reader: &mut OwnedReadHalf,
    tx: PeerTx,
    hub: Arc<Hub>,
    operator_id: u32,
    peer: SocketAddr,
) {
    // In-flight uploads: request_id -> target client session, so the
    // upload chunks that follow a FilePut reach the right client.
    let mut uploads: HashMap<u32, Arc<Session>> = HashMap::new();
    // Live desktop sessions this operator started: session_id -> the
    // client session streaming it, so input events and the stop go to
    // the right client.
    let mut desktop_sessions: HashMap<u32, Arc<Session>> = HashMap::new();
    loop {
        let frame = match read_frame(reader).await {
            Ok(Some(f)) => f,
            Ok(None) => break,
            Err(e) => {
                tracing::info!("operator {} read error: {}", peer, e);
                break;
            }
        };
        match frame {
            Frame::ListClients => {
                let clients = hub.snapshot().await;
                let _ = tx.send(Frame::ClientsList { clients });
            }
            Frame::ShellRun {
                session_id,
                client_id,
                shell,
                command,
                timeout_secs,
            } => {
                match hub.get(client_id).await {
                    None => {
                        let _ = tx.send(Frame::ShellExit {
                            session_id,
                            code: -1,
                            message: format!("no connected client with id {}", client_id),
                        });
                    }
                    Some(session) => {
                        let mut pending = session.shell_pending.lock().await;
                        if pending.contains_key(&session_id) {
                            let _ = tx.send(Frame::ShellExit {
                                session_id,
                                code: -1,
                                message: "session id already in use on that client".to_string(),
                            });
                        } else {
                            pending.insert(session_id, (operator_id, tx.clone()));
                            drop(pending);
                            tracing::info!(
                                "operator {} runs shell on client {} (session {})",
                                peer,
                                client_id,
                                session_id
                            );
                            let _ = session.tx.send(Frame::ShellRun {
                                session_id,
                                client_id,
                                shell,
                                command,
                                timeout_secs,
                            });
                        }
                    }
                }
            }
            Frame::FileList {
                request_id,
                client_id,
                path,
            } => {
                match hub.get(client_id).await {
                    None => {
                        let _ = tx.send(Frame::FileListResult {
                            request_id,
                            ok: false,
                            message: format!("no connected client with id {}", client_id),
                            entries: Vec::new(),
                        });
                    }
                    Some(session) => {
                        let mut pending = session.file_pending.lock().await;
                        if pending.contains_key(&request_id) {
                            let _ = tx.send(Frame::FileListResult {
                                request_id,
                                ok: false,
                                message: "request id already in use on that client".to_string(),
                                entries: Vec::new(),
                            });
                        } else {
                            pending.insert(request_id, (operator_id, tx.clone()));
                            drop(pending);
                            tracing::info!(
                                "operator {} lists {:?} on client {}",
                                peer,
                                path,
                                client_id
                            );
                            let _ = session.tx.send(Frame::FileList {
                                request_id,
                                client_id,
                                path,
                            });
                        }
                    }
                }
            }
            Frame::FileGet {
                request_id,
                client_id,
                path,
            } => {
                match hub.get(client_id).await {
                    None => {
                        let _ = tx.send(Frame::FileGetMeta {
                            request_id,
                            ok: false,
                            message: format!("no connected client with id {}", client_id),
                            size: 0,
                            sha256: [0u8; 32],
                        });
                    }
                    Some(session) => {
                        let mut pending = session.file_pending.lock().await;
                        if pending.contains_key(&request_id) {
                            let _ = tx.send(Frame::FileGetMeta {
                                request_id,
                                ok: false,
                                message: "request id already in use on that client".to_string(),
                                size: 0,
                                sha256: [0u8; 32],
                            });
                        } else {
                            pending.insert(request_id, (operator_id, tx.clone()));
                            drop(pending);
                            tracing::info!(
                                "operator {} downloads {:?} from client {}",
                                peer,
                                path,
                                client_id
                            );
                            let _ = session.tx.send(Frame::FileGet {
                                request_id,
                                client_id,
                                path,
                            });
                        }
                    }
                }
            }
            Frame::FilePut {
                request_id,
                client_id,
                path,
                size,
                sha256,
            } => {
                match hub.get(client_id).await {
                    None => {
                        let _ = tx.send(Frame::FilePutAck {
                            request_id,
                            ok: false,
                            message: format!("no connected client with id {}", client_id),
                        });
                    }
                    Some(session) => {
                        let mut pending = session.file_pending.lock().await;
                        if pending.contains_key(&request_id) {
                            let _ = tx.send(Frame::FilePutAck {
                                request_id,
                                ok: false,
                                message: "request id already in use on that client".to_string(),
                            });
                        } else {
                            pending.insert(request_id, (operator_id, tx.clone()));
                            drop(pending);
                            uploads.insert(request_id, session.clone());
                            tracing::info!(
                                "operator {} uploads {:?} ({} bytes) to client {}",
                                peer,
                                path,
                                size,
                                client_id
                            );
                            let _ = session.tx.send(Frame::FilePut {
                                request_id,
                                client_id,
                                path,
                                size,
                                sha256,
                            });
                        }
                    }
                }
            }
            Frame::FileData { request_id, data } => {
                if let Some(session) = uploads.get(&request_id) {
                    let _ = session.tx.send(Frame::FileData { request_id, data });
                }
            }
            Frame::FileDataEnd { request_id } => {
                if let Some(session) = uploads.remove(&request_id) {
                    let _ = session.tx.send(Frame::FileDataEnd { request_id });
                }
            }
            // --- desktop: start a session, forward input, stop it ---
            Frame::DesktopStart {
                session_id,
                client_id,
                fps,
                quality,
                format,
            } => {
                match hub.get(client_id).await {
                    None => {
                        let _ = tx.send(Frame::DesktopStartAck {
                            session_id,
                            ok: false,
                            message: format!("no connected client with id {}", client_id),
                            width: 0,
                            height: 0,
                        });
                    }
                    Some(session) => {
                        let mut pending = session.desktop_pending.lock().await;
                        if pending.contains_key(&session_id) {
                            let _ = tx.send(Frame::DesktopStartAck {
                                session_id,
                                ok: false,
                                message: "session id already in use on that client".to_string(),
                                width: 0,
                                height: 0,
                            });
                        } else {
                            pending.insert(session_id, (operator_id, tx.clone()));
                            drop(pending);
                            desktop_sessions.insert(session_id, session.clone());
                            tracing::info!(
                                "operator {} starts desktop on client {} (session {}, {} fps)",
                                peer,
                                client_id,
                                session_id,
                                fps
                            );
                            let _ = session.tx.send(Frame::DesktopStart {
                                session_id,
                                client_id,
                                fps,
                                quality,
                                format,
                            });
                        }
                    }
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
                if let Some(session) = desktop_sessions.get(&session_id) {
                    let _ = session.tx.send(Frame::DesktopInput {
                        session_id,
                        kind,
                        x,
                        y,
                        key,
                        pressed,
                    });
                }
                // Unknown session id: stale input after a stop; ignore.
            }
            Frame::DesktopStop { session_id } => {
                if let Some(session) = desktop_sessions.remove(&session_id) {
                    // Drop the reply routing as well: the client will
                    // still send its own DesktopStop, but nobody is
                    // listening for it any more — and without this the
                    // operator's exit sweep would misreport a clean
                    // stop as a disconnect.
                    session.desktop_pending.lock().await.remove(&session_id);
                    let _ = session.tx.send(Frame::DesktopStop { session_id });
                    tracing::info!(
                        "operator {} stops desktop session {} on client {}",
                        peer,
                        session_id,
                        session.id
                    );
                }
            }
            Frame::Ping => {
                let _ = tx.send(Frame::Pong);
            }
            Frame::Pong => {}
            other => {
                tracing::info!("operator {} sent unexpected frame: {:?}", peer, other);
            }
        }
    }
    // Operator gone: its requests are abandoned; drop the reply entries.
    hub.sweep_operator(operator_id).await;
}

/// Bind a public port for one forward and accept connections on it.
async fn start_forward_listener(
    session: Arc<Session>,
    bind_host: IpAddr,
    fwd: Forward,
) -> Result<()> {
    let addr = SocketAddr::new(bind_host, fwd.remote_port);
    let listener = TcpListener::bind(addr).await?;
    tracing::info!(
        "client {} forwarding public {} -> {}:{}",
        session.peer,
        addr,
        fwd.local_host,
        fwd.local_port
    );
    let handle = tokio::spawn(accept_loop(session.clone(), listener, fwd));
    session.listeners.lock().await.push(handle);
    Ok(())
}

/// Accept loop for one forwarded public port.
async fn accept_loop(session: Arc<Session>, listener: TcpListener, fwd: Forward) {
    loop {
        let (conn, peer) = match listener.accept().await {
            Ok(v) => v,
            Err(e) => {
                tracing::info!(
                    "client {} forward {} accept error: {}",
                    session.peer,
                    fwd.remote_port,
                    e
                );
                return;
            }
        };
        let stream_id = session.next_stream_id.fetch_add(1, Ordering::Relaxed);
        tracing::info!(
            "client {} stream {} opened: {} -> public :{}",
            session.peer,
            stream_id,
            peer,
            fwd.remote_port
        );
        let (mut conn_reader, conn_writer) = conn.into_split();
        let conn_writer = Arc::new(Mutex::new(conn_writer));
        session
            .registry
            .lock()
            .await
            .insert(stream_id, conn_writer.clone());

        // Tell the client to dial the local service.
        if session
            .tx
            .send(Frame::OpenStream {
                stream_id,
                remote_port: fwd.remote_port,
            })
            .is_err()
        {
            // Control connection is gone; clean up.
            session.registry.lock().await.remove(&stream_id);
            return;
        }

        // Pump bytes from the public connection into the control channel.
        let session2 = session.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; DATA_CHUNK_SIZE];
            loop {
                match conn_reader.read(&mut buf).await {
                    Ok(0) => break, // EOF
                    Ok(n) => {
                        let data = buf[..n].to_vec();
                        if session2
                            .tx
                            .send(Frame::StreamData { stream_id, data })
                            .is_err()
                        {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
            let _ = session2.tx.send(Frame::StreamClose { stream_id });
            session2.registry.lock().await.remove(&stream_id);
            tracing::info!(
                "client {} stream {} closed",
                session2.peer,
                stream_id
            );
        });
    }
}
