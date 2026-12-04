//! Wire protocol for 元启深空 (yuanqi-shenkong).
//!
//! The client opens one persistent TCP control connection to the server.
//! Everything travels as length-prefixed frames:
//!
//! ```text
//! +----------------+----------------+------------------+
//! | u32 BE length  | u8 frame type  | payload (length-1)|
//! +----------------+----------------+------------------+
//! ```
//!
//! `length` counts the type byte plus the payload (not itself).
//! Maximum frame size is 16 MiB; data is chunked into 32 KiB frames.
//!
//! # Frame type allocation (extensible control channel)
//!
//! The control channel is intentionally multi-purpose: it carries tunnel
//! streams today, and remote control tomorrow. Frame types are allocated
//! in ranges so new message kinds never collide with old ones, and an
//! endpoint that receives a type it does not know keeps the frame as
//! `Frame::Unknown` and ignores it instead of dropping the connection.
//!
//! ```text
//! 0x01-0x0F  tunnel + auth (phase 1: this MVP)
//! 0x10-0x1F  remote shell: run a command, stream its output (phase 2)
//! 0x20-0x2F  file access: list, upload, download (phase 2)
//! 0x30-0x3F  remote desktop: screen frames, keyboard/mouse (phase 3)
//! 0xF0-0xFF  reserved
//! ```

use std::io;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Maximum allowed frame payload (type byte + payload), in bytes.
pub const MAX_FRAME_SIZE: usize = 16 * 1024 * 1024;
/// How many bytes of stream data go into a single StreamData frame.
pub const DATA_CHUNK_SIZE: usize = 32 * 1024;

pub const FRAME_AUTH_REQUEST: u8 = 0x01;
pub const FRAME_AUTH_RESPONSE: u8 = 0x02;
pub const FRAME_REGISTER_FORWARD: u8 = 0x03;
pub const FRAME_FORWARD_ACK: u8 = 0x04;
pub const FRAME_OPEN_STREAM: u8 = 0x05;
pub const FRAME_STREAM_DATA: u8 = 0x06;
pub const FRAME_STREAM_CLOSE: u8 = 0x07;
pub const FRAME_PING: u8 = 0x08;
pub const FRAME_PONG: u8 = 0x09;

/// A single protocol frame.
#[derive(Debug, Clone)]
pub enum Frame {
    /// Client -> server. First frame on the control connection.
    AuthRequest { token: String },
    /// Server -> client. Answers an AuthRequest.
    AuthResponse { ok: bool, message: String },
    /// Client -> server. Ask the server to listen on `remote_port` and
    /// forward connections to `local_host:local_port`.
    RegisterForward {
        remote_port: u16,
        local_host: String,
        local_port: u16,
    },
    /// Server -> client. Answers a RegisterForward.
    ForwardAck {
        remote_port: u16,
        ok: bool,
        message: String,
    },
    /// Server -> client. A new connection arrived on `remote_port`;
    /// please dial the local service for this stream.
    OpenStream { stream_id: u32, remote_port: u16 },
    /// Either direction. Bytes belonging to `stream_id`.
    StreamData { stream_id: u32, data: Vec<u8> },
    /// Either direction. `stream_id` is finished; stop sending data.
    StreamClose { stream_id: u32 },
    /// Either direction. Keepalive probe.
    Ping,
    /// Either direction. Answer to Ping.
    Pong,
    /// Either direction. A frame type this build does not know yet.
    /// Kept (not an error) so newer peers can add message kinds without
    /// breaking older endpoints: the frame is ignored, the connection lives.
    Unknown { ty: u8, payload: Vec<u8> },
}

fn put_u16(buf: &mut Vec<u8>, v: u16) {
    buf.extend_from_slice(&v.to_be_bytes());
}

fn put_u32(buf: &mut Vec<u8>, v: u32) {
    buf.extend_from_slice(&v.to_be_bytes());
}

fn put_bytes(buf: &mut Vec<u8>, data: &[u8]) {
    buf.extend_from_slice(data);
}

fn get_u16(src: &[u8], pos: &mut usize) -> io::Result<u16> {
    if src.len() < *pos + 2 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "short u16"));
    }
    let v = u16::from_be_bytes([src[*pos], src[*pos + 1]]);
    *pos += 2;
    Ok(v)
}

fn get_u32(src: &[u8], pos: &mut usize) -> io::Result<u32> {
    if src.len() < *pos + 4 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "short u32"));
    }
    let v = u32::from_be_bytes([src[*pos], src[*pos + 1], src[*pos + 2], src[*pos + 3]]);
    *pos += 4;
    Ok(v)
}

fn get_u8(src: &[u8], pos: &mut usize) -> io::Result<u8> {
    if src.len() < *pos + 1 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "short u8"));
    }
    let v = src[*pos];
    *pos += 1;
    Ok(v)
}

fn get_string(src: &[u8], pos: &mut usize) -> io::Result<String> {
    let rest = &src[*pos..];
    let s = String::from_utf8(rest.to_vec())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid utf-8 string"))?;
    *pos = src.len();
    Ok(s)
}

impl Frame {
    /// Serialize the frame (without the 4-byte length prefix).
    fn encode_payload(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        match self {
            Frame::AuthRequest { token } => {
                buf.push(FRAME_AUTH_REQUEST);
                put_bytes(&mut buf, token.as_bytes());
            }
            Frame::AuthResponse { ok, message } => {
                buf.push(FRAME_AUTH_RESPONSE);
                buf.push(if *ok { 1 } else { 0 });
                put_bytes(&mut buf, message.as_bytes());
            }
            Frame::RegisterForward {
                remote_port,
                local_host,
                local_port,
            } => {
                buf.push(FRAME_REGISTER_FORWARD);
                put_u16(&mut buf, *remote_port);
                put_u16(&mut buf, *local_port);
                put_bytes(&mut buf, local_host.as_bytes());
            }
            Frame::ForwardAck {
                remote_port,
                ok,
                message,
            } => {
                buf.push(FRAME_FORWARD_ACK);
                put_u16(&mut buf, *remote_port);
                buf.push(if *ok { 1 } else { 0 });
                put_bytes(&mut buf, message.as_bytes());
            }
            Frame::OpenStream {
                stream_id,
                remote_port,
            } => {
                buf.push(FRAME_OPEN_STREAM);
                put_u32(&mut buf, *stream_id);
                put_u16(&mut buf, *remote_port);
            }
            Frame::StreamData { stream_id, data } => {
                buf.push(FRAME_STREAM_DATA);
                put_u32(&mut buf, *stream_id);
                put_bytes(&mut buf, data);
            }
            Frame::StreamClose { stream_id } => {
                buf.push(FRAME_STREAM_CLOSE);
                put_u32(&mut buf, *stream_id);
            }
            Frame::Ping => buf.push(FRAME_PING),
            Frame::Pong => buf.push(FRAME_PONG),
            Frame::Unknown { ty, payload } => {
                buf.push(*ty);
                put_bytes(&mut buf, payload);
            }
        }
        buf
    }

    /// Parse a frame from its payload (type byte + fields).
    fn decode_payload(payload: &[u8]) -> io::Result<Frame> {
        if payload.is_empty() {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "empty frame"));
        }
        let mut pos = 0usize;
        let ty = payload[0];
        pos += 1;
        match ty {
            FRAME_AUTH_REQUEST => Ok(Frame::AuthRequest {
                token: get_string(payload, &mut pos)?,
            }),
            FRAME_AUTH_RESPONSE => {
                let ok = get_u8(payload, &mut pos)? != 0;
                let message = get_string(payload, &mut pos)?;
                Ok(Frame::AuthResponse { ok, message })
            }
            FRAME_REGISTER_FORWARD => {
                let remote_port = get_u16(payload, &mut pos)?;
                let local_port = get_u16(payload, &mut pos)?;
                let local_host = get_string(payload, &mut pos)?;
                Ok(Frame::RegisterForward {
                    remote_port,
                    local_host,
                    local_port,
                })
            }
            FRAME_FORWARD_ACK => {
                let remote_port = get_u16(payload, &mut pos)?;
                let ok = get_u8(payload, &mut pos)? != 0;
                let message = get_string(payload, &mut pos)?;
                Ok(Frame::ForwardAck {
                    remote_port,
                    ok,
                    message,
                })
            }
            FRAME_OPEN_STREAM => {
                let stream_id = get_u32(payload, &mut pos)?;
                let remote_port = get_u16(payload, &mut pos)?;
                Ok(Frame::OpenStream {
                    stream_id,
                    remote_port,
                })
            }
            FRAME_STREAM_DATA => {
                let stream_id = get_u32(payload, &mut pos)?;
                let data = payload[pos..].to_vec();
                Ok(Frame::StreamData { stream_id, data })
            }
            FRAME_STREAM_CLOSE => {
                let stream_id = get_u32(payload, &mut pos)?;
                Ok(Frame::StreamClose { stream_id })
            }
            FRAME_PING => Ok(Frame::Ping),
            FRAME_PONG => Ok(Frame::Pong),
            other => Ok(Frame::Unknown {
                ty: other,
                payload: payload[pos..].to_vec(),
            }),
        }
    }
}

/// Write one frame to `writer`.
pub async fn write_frame<W>(writer: &mut W, frame: &Frame) -> io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    let payload = frame.encode_payload();
    if payload.len() > MAX_FRAME_SIZE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "frame too large",
        ));
    }
    let len = payload.len() as u32;
    writer.write_all(&len.to_be_bytes()).await?;
    writer.write_all(&payload).await?;
    writer.flush().await?;
    Ok(())
}

/// Read one frame from `reader`.
///
/// Returns `Ok(None)` on a clean EOF before any byte of a frame.
/// Any other failure (short read, oversize frame, bad payload) is an error.
pub async fn read_frame<R>(reader: &mut R) -> io::Result<Option<Frame>>
where
    R: AsyncRead + Unpin,
{
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf).await {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_FRAME_SIZE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid frame length {}", len),
        ));
    }
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload).await?;
    Ok(Some(Frame::decode_payload(&payload)?))
}
