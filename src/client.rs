//! Client side of 元启深空.
//!
//! The client keeps one control connection to the server, registers its
//! forwards, and dials the local service whenever the server asks for a
//! new stream. If the control connection drops, it reconnects with
//! backoff and re-registers everything.

use crate::config::Forward;
use crate::protocol::{
    read_frame, write_frame, Frame, DATA_CHUNK_SIZE,
};
use anyhow::Result;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{lookup_host, TcpStream};
use tokio::sync::{mpsc, Mutex};
use tokio::time::{sleep, timeout};

/// One open local connection: the write half of the socket dialed to the
/// local service.
type StreamRegistry = Arc<Mutex<HashMap<u32, Arc<Mutex<tokio::net::tcp::OwnedWriteHalf>>>>>;

/// Run the client forever: connect, authenticate, register forwards,
/// serve streams, reconnect on failure.
pub async fn run_client(server: String, token: String, forwards: Vec<Forward>) -> Result<()> {
    let mut delay = Duration::from_secs(1);
    let max_delay = Duration::from_secs(30);
    loop {
        match run_session(&server, &token, &forwards).await {
            Ok(()) => {
                // Clean session end (server closed it). Reconnect anyway.
                tracing::info!("control connection closed; reconnecting in {:?}", delay);
            }
            Err(e) => {
                tracing::info!("session error: {}; reconnecting in {:?}", e, delay);
            }
        }
        sleep(delay).await;
        delay = std::cmp::min(delay * 2, max_delay);
    }
}

/// One control session: connect, auth, register, serve until it breaks.
async fn run_session(server: &str, token: &str, forwards: &[Forward]) -> Result<()> {
    // Resolve the server address (hostname or IP).
    let addr = lookup_host(server)
        .await?
        .next()
        .ok_or_else(|| anyhow::anyhow!("cannot resolve server address {:?}", server))?;
    tracing::info!("connecting to server {}", addr);
    let stream = timeout(Duration::from_secs(10), TcpStream::connect(addr)).await??;
    let peer = stream.peer_addr()?;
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
            tracing::info!("authenticated with server {}", peer);
        }
        Some(Frame::AuthResponse { ok: false, message }) => {
            anyhow::bail!("server rejected auth: {}", message);
        }
        Some(_) => anyhow::bail!("server sent an unexpected frame during auth"),
        None => anyhow::bail!("server closed connection during auth"),
    }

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

    let registry: StreamRegistry = Arc::new(Mutex::new(HashMap::new()));
    // How to reach each local service, by the remote port the server
    // asked us to open a stream for.
    let mut forward_map: HashMap<u16, Forward> = HashMap::new();
    for fwd in forwards {
        forward_map.insert(fwd.remote_port, fwd.clone());
    }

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
                Frame::Ping => {
                    let _ = tx.send(Frame::Pong);
                }
                Frame::Pong => {}
                Frame::Unknown { ty, .. } => {
                    // A newer message kind (phase 2/3). Ignore, keep the session.
                    tracing::info!("server sent unknown frame type {:#04x}; ignored", ty);
                }
                other => {
                    tracing::info!("server sent unexpected frame: {:?}", other);
                }
            }
        }
    }
    .await;

    // Session is over: stop the keepalive, close every local stream.
    ping_task.abort();
    let mut reg = registry.lock().await;
    for (_, w) in reg.drain() {
        let mut w = w.lock().await;
        let _ = w.shutdown().await;
    }
    drop(tx);
    let _ = writer_task.await;
    result
}
