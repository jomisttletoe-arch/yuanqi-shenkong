//! Server side of 元启深空.
//!
//! The server listens for control connections from clients and, for each
//! registered forward, listens on a public port. Every connection that
//! arrives on a public port is multiplexed over the owning client's
//! control connection as a numbered stream.

use crate::config::Forward;
use crate::protocol::{
    read_frame, write_frame, Frame, DATA_CHUNK_SIZE,
};
use anyhow::Result;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, Mutex};
use tokio::task::JoinHandle;
use tokio::time::{timeout, Duration};

/// One open proxied connection: the write half of the inbound TCP socket
/// that arrived on a public forwarded port.
type StreamRegistry = Arc<Mutex<HashMap<u32, Arc<Mutex<tokio::net::tcp::OwnedWriteHalf>>>>>;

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

/// Per-client session state, shared by the tasks serving one client.
struct Session {
    /// Send frames to the client over the control connection.
    tx: mpsc::UnboundedSender<Frame>,
    /// Open proxied streams, by stream id.
    registry: StreamRegistry,
    /// Next stream id for this client.
    next_stream_id: AtomicU32,
    /// Public listeners started for this client's forwards.
    listeners: Mutex<Vec<JoinHandle<()>>>,
    /// Address the client connected from (for logging).
    peer: SocketAddr,
}

impl Session {
    fn new(tx: mpsc::UnboundedSender<Frame>, peer: SocketAddr) -> Self {
        Session {
            tx,
            registry: Arc::new(Mutex::new(HashMap::new())),
            next_stream_id: AtomicU32::new(1),
            listeners: Mutex::new(Vec::new()),
            peer,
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

/// Run the server: listen for control connections on `listen`.
pub async fn run_server(listen: SocketAddr, token: String, bind_host: IpAddr) -> Result<()> {
    let listener = TcpListener::bind(listen).await?;
    tracing::info!("server listening for clients on {}", listen);
    tracing::info!("forwarded ports will bind on {}", bind_host);
    loop {
        let (stream, peer) = listener.accept().await?;
        let token = token.clone();
        tokio::spawn(async move {
            if let Err(e) = handle_client(stream, peer, token, bind_host).await {
                tracing::info!("client {} disconnected: {}", peer, e);
            }
        });
    }
}

/// Serve one client control connection.
async fn handle_client(
    stream: TcpStream,
    peer: SocketAddr,
    token: String,
    bind_host: IpAddr,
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

    let session = Arc::new(Session::new(tx.clone(), peer));

    // Main frame loop.
    loop {
        let frame = match read_frame(&mut reader).await {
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
            Frame::Ping => {
                let _ = tx.send(Frame::Pong);
            }
            Frame::Pong => {}
            Frame::Unknown { ty, .. } => {
                // A newer message kind (phase 2/3). Ignore, keep the session.
                tracing::info!("client {} sent unknown frame type {:#04x}; ignored", peer, ty);
            }
            other => {
                tracing::info!("client {} sent unexpected frame: {:?}", peer, other);
            }
        }
    }

    session.shutdown().await;
    drop(tx);
    let _ = writer_task.await;
    tracing::info!("client {} session ended", peer);
    Ok(())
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
