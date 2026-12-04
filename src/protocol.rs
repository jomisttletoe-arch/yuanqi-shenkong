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
pub const FRAME_CLIENT_HELLO: u8 = 0x0A;
pub const FRAME_OPERATOR_HELLO: u8 = 0x0B;
pub const FRAME_LIST_CLIENTS: u8 = 0x0C;
pub const FRAME_CLIENTS_LIST: u8 = 0x0D;
pub const FRAME_SHELL_RUN: u8 = 0x10;
pub const FRAME_SHELL_OUTPUT: u8 = 0x11;
pub const FRAME_SHELL_EXIT: u8 = 0x12;
pub const FRAME_FILE_LIST: u8 = 0x20;
pub const FRAME_FILE_LIST_RESULT: u8 = 0x21;
pub const FRAME_FILE_GET: u8 = 0x22;
pub const FRAME_FILE_GET_META: u8 = 0x23;
pub const FRAME_FILE_DATA: u8 = 0x24;
pub const FRAME_FILE_DATA_END: u8 = 0x25;
pub const FRAME_FILE_PUT: u8 = 0x26;
pub const FRAME_FILE_PUT_ACK: u8 = 0x27;
pub const FRAME_FILE_RESULT: u8 = 0x28;

/// One connected tunnel client, as shown to an operator.
#[derive(Debug, Clone)]
pub struct ClientInfo {
    pub id: u32,
    pub name: String,
    pub peer: String,
}

/// One directory entry returned by a file listing.
#[derive(Debug, Clone)]
pub struct FileEntry {
    pub name: String,
    pub is_dir: bool,
    pub size: u64,
    /// Last-modified time, seconds since the Unix epoch (0 if unknown).
    pub modified: u64,
}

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
    /// Client -> server. Sent right after a successful auth; announces
    /// the client's display name so an operator can pick it later.
    ClientHello { name: String },
    /// Operator -> server. Sent right after a successful auth; marks this
    /// connection as an operator session (no forwards, no listeners).
    /// An operator routes shell/file requests to a chosen client.
    OperatorHello,
    /// Operator -> server. Ask for the list of connected clients.
    ListClients,
    /// Server -> operator. Answers ListClients.
    ClientsList { clients: Vec<ClientInfo> },
    /// Operator -> server -> client. Run `command` on client `client_id`
    /// with the platform shell (`shell`: "auto", "sh", "cmd", "powershell").
    /// `timeout_secs` bounds the whole run (0 = server default).
    ShellRun {
        session_id: u32,
        client_id: u32,
        shell: String,
        command: String,
        timeout_secs: u32,
    },
    /// Client -> server -> operator. A chunk of shell output.
    /// `stream`: 1 = stdout, 2 = stderr.
    ShellOutput {
        session_id: u32,
        stream: u8,
        data: Vec<u8>,
    },
    /// Client -> server -> operator. The shell command finished.
    /// `code`: exit code, or -1 when it was killed / timed out / failed
    /// to start (see `message`).
    ShellExit {
        session_id: u32,
        code: i32,
        message: String,
    },
    /// Operator -> server -> client. List directory `path` (relative to
    /// the client's file root).
    FileList {
        request_id: u32,
        client_id: u32,
        path: String,
    },
    /// Client -> server -> operator. Answers FileList.
    FileListResult {
        request_id: u32,
        ok: bool,
        message: String,
        entries: Vec<FileEntry>,
    },
    /// Operator -> server -> client. Download file `path` from the client.
    FileGet {
        request_id: u32,
        client_id: u32,
        path: String,
    },
    /// Client -> server -> operator. Answers FileGet; `sha256` is the
    /// hash of the whole file, used by the operator to verify the download.
    /// `size` is 0 and `sha256` all zeros when `ok` is false.
    FileGetMeta {
        request_id: u32,
        ok: bool,
        message: String,
        size: u64,
        sha256: [u8; 32],
    },
    /// Either direction. One chunk of a file transfer (download:
    /// client -> operator; upload: operator -> client).
    FileData { request_id: u32, data: Vec<u8> },
    /// Either direction. No more chunks for `request_id`; the receiver
    /// verifies size + hash and answers (upload: FileResult).
    FileDataEnd { request_id: u32 },
    /// Operator -> server -> client. Upload a file to `path` on the client.
    /// `size` and `sha256` describe the whole file.
    FilePut {
        request_id: u32,
        client_id: u32,
        path: String,
        size: u64,
        sha256: [u8; 32],
    },
    /// Client -> server -> operator. Answers FilePut: ready to receive
    /// chunks, or refused (`ok` false with a reason).
    FilePutAck {
        request_id: u32,
        ok: bool,
        message: String,
    },
    /// Client -> server -> operator. Final result of an upload, after the
    /// client verified size + hash of the received bytes.
    FileResult {
        request_id: u32,
        ok: bool,
        message: String,
    },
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

fn put_u64(buf: &mut Vec<u8>, v: u64) {
    buf.extend_from_slice(&v.to_be_bytes());
}

fn put_i32(buf: &mut Vec<u8>, v: i32) {
    buf.extend_from_slice(&v.to_be_bytes());
}

/// Length-prefixed string (u16 length + UTF-8 bytes). Use for string
/// fields that are not the last field of a frame.
fn put_str(buf: &mut Vec<u8>, s: &str) {
    put_u16(buf, s.len() as u16);
    buf.extend_from_slice(s.as_bytes());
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

fn get_u64(src: &[u8], pos: &mut usize) -> io::Result<u64> {
    if src.len() < *pos + 8 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "short u64"));
    }
    let mut b = [0u8; 8];
    b.copy_from_slice(&src[*pos..*pos + 8]);
    *pos += 8;
    Ok(u64::from_be_bytes(b))
}

fn get_i32(src: &[u8], pos: &mut usize) -> io::Result<i32> {
    if src.len() < *pos + 4 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "short i32"));
    }
    let mut b = [0u8; 4];
    b.copy_from_slice(&src[*pos..*pos + 4]);
    *pos += 4;
    Ok(i32::from_be_bytes(b))
}

fn get_str(src: &[u8], pos: &mut usize) -> io::Result<String> {
    let len = get_u16(src, pos)? as usize;
    if src.len() < *pos + len {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "short string"));
    }
    let s = String::from_utf8(src[*pos..*pos + len].to_vec())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid utf-8 string"))?;
    *pos += len;
    Ok(s)
}

fn get_hash(src: &[u8], pos: &mut usize) -> io::Result<[u8; 32]> {
    if src.len() < *pos + 32 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "short hash"));
    }
    let mut h = [0u8; 32];
    h.copy_from_slice(&src[*pos..*pos + 32]);
    *pos += 32;
    Ok(h)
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
            Frame::ClientHello { name } => {
                buf.push(FRAME_CLIENT_HELLO);
                put_str(&mut buf, name);
            }
            Frame::OperatorHello => buf.push(FRAME_OPERATOR_HELLO),
            Frame::ListClients => buf.push(FRAME_LIST_CLIENTS),
            Frame::ClientsList { clients } => {
                buf.push(FRAME_CLIENTS_LIST);
                put_u32(&mut buf, clients.len() as u32);
                for c in clients {
                    put_u32(&mut buf, c.id);
                    put_str(&mut buf, &c.name);
                    put_str(&mut buf, &c.peer);
                }
            }
            Frame::ShellRun {
                session_id,
                client_id,
                shell,
                command,
                timeout_secs,
            } => {
                buf.push(FRAME_SHELL_RUN);
                put_u32(&mut buf, *session_id);
                put_u32(&mut buf, *client_id);
                put_str(&mut buf, shell);
                put_str(&mut buf, command);
                put_u32(&mut buf, *timeout_secs);
            }
            Frame::ShellOutput {
                session_id,
                stream,
                data,
            } => {
                buf.push(FRAME_SHELL_OUTPUT);
                put_u32(&mut buf, *session_id);
                buf.push(*stream);
                put_bytes(&mut buf, data);
            }
            Frame::ShellExit {
                session_id,
                code,
                message,
            } => {
                buf.push(FRAME_SHELL_EXIT);
                put_u32(&mut buf, *session_id);
                put_i32(&mut buf, *code);
                put_bytes(&mut buf, message.as_bytes());
            }
            Frame::FileList {
                request_id,
                client_id,
                path,
            } => {
                buf.push(FRAME_FILE_LIST);
                put_u32(&mut buf, *request_id);
                put_u32(&mut buf, *client_id);
                put_str(&mut buf, path);
            }
            Frame::FileListResult {
                request_id,
                ok,
                message,
                entries,
            } => {
                buf.push(FRAME_FILE_LIST_RESULT);
                put_u32(&mut buf, *request_id);
                buf.push(if *ok { 1 } else { 0 });
                put_str(&mut buf, message);
                put_u32(&mut buf, entries.len() as u32);
                for e in entries {
                    put_str(&mut buf, &e.name);
                    buf.push(if e.is_dir { 1 } else { 0 });
                    put_u64(&mut buf, e.size);
                    put_u64(&mut buf, e.modified);
                }
            }
            Frame::FileGet {
                request_id,
                client_id,
                path,
            } => {
                buf.push(FRAME_FILE_GET);
                put_u32(&mut buf, *request_id);
                put_u32(&mut buf, *client_id);
                put_str(&mut buf, path);
            }
            Frame::FileGetMeta {
                request_id,
                ok,
                message,
                size,
                sha256,
            } => {
                buf.push(FRAME_FILE_GET_META);
                put_u32(&mut buf, *request_id);
                buf.push(if *ok { 1 } else { 0 });
                put_str(&mut buf, message);
                put_u64(&mut buf, *size);
                put_bytes(&mut buf, sha256);
            }
            Frame::FileData { request_id, data } => {
                buf.push(FRAME_FILE_DATA);
                put_u32(&mut buf, *request_id);
                put_bytes(&mut buf, data);
            }
            Frame::FileDataEnd { request_id } => {
                buf.push(FRAME_FILE_DATA_END);
                put_u32(&mut buf, *request_id);
            }
            Frame::FilePut {
                request_id,
                client_id,
                path,
                size,
                sha256,
            } => {
                buf.push(FRAME_FILE_PUT);
                put_u32(&mut buf, *request_id);
                put_u32(&mut buf, *client_id);
                put_str(&mut buf, path);
                put_u64(&mut buf, *size);
                put_bytes(&mut buf, sha256);
            }
            Frame::FilePutAck {
                request_id,
                ok,
                message,
            } => {
                buf.push(FRAME_FILE_PUT_ACK);
                put_u32(&mut buf, *request_id);
                buf.push(if *ok { 1 } else { 0 });
                put_bytes(&mut buf, message.as_bytes());
            }
            Frame::FileResult {
                request_id,
                ok,
                message,
            } => {
                buf.push(FRAME_FILE_RESULT);
                put_u32(&mut buf, *request_id);
                buf.push(if *ok { 1 } else { 0 });
                put_bytes(&mut buf, message.as_bytes());
            }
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
            FRAME_CLIENT_HELLO => Ok(Frame::ClientHello {
                name: get_str(payload, &mut pos)?,
            }),
            FRAME_OPERATOR_HELLO => Ok(Frame::OperatorHello),
            FRAME_LIST_CLIENTS => Ok(Frame::ListClients),
            FRAME_CLIENTS_LIST => {
                let count = get_u32(payload, &mut pos)? as usize;
                let mut clients = Vec::with_capacity(count.min(1024));
                for _ in 0..count {
                    clients.push(ClientInfo {
                        id: get_u32(payload, &mut pos)?,
                        name: get_str(payload, &mut pos)?,
                        peer: get_str(payload, &mut pos)?,
                    });
                }
                Ok(Frame::ClientsList { clients })
            }
            FRAME_SHELL_RUN => {
                let session_id = get_u32(payload, &mut pos)?;
                let client_id = get_u32(payload, &mut pos)?;
                let shell = get_str(payload, &mut pos)?;
                let command = get_str(payload, &mut pos)?;
                let timeout_secs = get_u32(payload, &mut pos)?;
                Ok(Frame::ShellRun {
                    session_id,
                    client_id,
                    shell,
                    command,
                    timeout_secs,
                })
            }
            FRAME_SHELL_OUTPUT => {
                let session_id = get_u32(payload, &mut pos)?;
                let stream = get_u8(payload, &mut pos)?;
                let data = payload[pos..].to_vec();
                Ok(Frame::ShellOutput {
                    session_id,
                    stream,
                    data,
                })
            }
            FRAME_SHELL_EXIT => {
                let session_id = get_u32(payload, &mut pos)?;
                let code = get_i32(payload, &mut pos)?;
                let message = get_string(payload, &mut pos)?;
                Ok(Frame::ShellExit {
                    session_id,
                    code,
                    message,
                })
            }
            FRAME_FILE_LIST => {
                let request_id = get_u32(payload, &mut pos)?;
                let client_id = get_u32(payload, &mut pos)?;
                let path = get_str(payload, &mut pos)?;
                Ok(Frame::FileList {
                    request_id,
                    client_id,
                    path,
                })
            }
            FRAME_FILE_LIST_RESULT => {
                let request_id = get_u32(payload, &mut pos)?;
                let ok = get_u8(payload, &mut pos)? != 0;
                let message = get_str(payload, &mut pos)?;
                let count = get_u32(payload, &mut pos)? as usize;
                let mut entries = Vec::with_capacity(count.min(100_000));
                for _ in 0..count {
                    entries.push(FileEntry {
                        name: get_str(payload, &mut pos)?,
                        is_dir: get_u8(payload, &mut pos)? != 0,
                        size: get_u64(payload, &mut pos)?,
                        modified: get_u64(payload, &mut pos)?,
                    });
                }
                Ok(Frame::FileListResult {
                    request_id,
                    ok,
                    message,
                    entries,
                })
            }
            FRAME_FILE_GET => {
                let request_id = get_u32(payload, &mut pos)?;
                let client_id = get_u32(payload, &mut pos)?;
                let path = get_str(payload, &mut pos)?;
                Ok(Frame::FileGet {
                    request_id,
                    client_id,
                    path,
                })
            }
            FRAME_FILE_GET_META => {
                let request_id = get_u32(payload, &mut pos)?;
                let ok = get_u8(payload, &mut pos)? != 0;
                let message = get_str(payload, &mut pos)?;
                let size = get_u64(payload, &mut pos)?;
                let sha256 = get_hash(payload, &mut pos)?;
                Ok(Frame::FileGetMeta {
                    request_id,
                    ok,
                    message,
                    size,
                    sha256,
                })
            }
            FRAME_FILE_DATA => {
                let request_id = get_u32(payload, &mut pos)?;
                let data = payload[pos..].to_vec();
                Ok(Frame::FileData { request_id, data })
            }
            FRAME_FILE_DATA_END => {
                let request_id = get_u32(payload, &mut pos)?;
                Ok(Frame::FileDataEnd { request_id })
            }
            FRAME_FILE_PUT => {
                let request_id = get_u32(payload, &mut pos)?;
                let client_id = get_u32(payload, &mut pos)?;
                let path = get_str(payload, &mut pos)?;
                let size = get_u64(payload, &mut pos)?;
                let sha256 = get_hash(payload, &mut pos)?;
                Ok(Frame::FilePut {
                    request_id,
                    client_id,
                    path,
                    size,
                    sha256,
                })
            }
            FRAME_FILE_PUT_ACK => {
                let request_id = get_u32(payload, &mut pos)?;
                let ok = get_u8(payload, &mut pos)? != 0;
                let message = get_string(payload, &mut pos)?;
                Ok(Frame::FilePutAck {
                    request_id,
                    ok,
                    message,
                })
            }
            FRAME_FILE_RESULT => {
                let request_id = get_u32(payload, &mut pos)?;
                let ok = get_u8(payload, &mut pos)? != 0;
                let message = get_string(payload, &mut pos)?;
                Ok(Frame::FileResult {
                    request_id,
                    ok,
                    message,
                })
            }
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
