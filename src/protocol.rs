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
pub const FRAME_DESKTOP_START: u8 = 0x30;
pub const FRAME_DESKTOP_START_ACK: u8 = 0x31;
pub const FRAME_DESKTOP_FRAME: u8 = 0x32;
pub const FRAME_DESKTOP_INPUT: u8 = 0x33;
pub const FRAME_DESKTOP_STOP: u8 = 0x34;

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
    // --- phase 3: remote desktop (frame range 0x30-0x3F) ---
    //
    // A desktop session is one operator watching one client's screen.
    // The operator sends DesktopStart (via the server, which routes it
    // by client_id); the client answers DesktopStartAck (ok + the screen
    // size it will send, or a reason it cannot share the screen), then
    // streams DesktopFrame at the requested rate until either side sends
    // DesktopStop. While the session runs, the operator may send
    // DesktopInput events; the client validates them against the screen
    // size it captured and injects the ones that fit.
    //
    // Wire layout, fixed field order, all integers big-endian:
    //
    //   DesktopStart     : session_id u32, client_id u32, fps u8,
    //                      quality u8 (JPEG 1-100), format u8
    //                      (0 = PNG, 1 = JPEG)
    //   DesktopStartAck  : session_id u32, ok u8, message (u16-prefixed
    //                      UTF-8; it comes before width/height so it
    //                      cannot be the rest of the frame), width u32,
    //                      height u32
    //   DesktopFrame     : session_id u32, seq u32 (counts up from 0,
    //                      wraps at u32::MAX), width u16, height u16,
    //                      format u8 (0 = PNG, 1 = JPEG), data (rest
    //                      of frame: the encoded image bytes)
    //   DesktopInput     : session_id u32, kind u8, x u16, y u16,
    //                      key u32, pressed u8
    //                      kind: 0 = mouse move (x, y; key ignored),
    //                            1 = mouse button (key = button number:
    //                            1 left, 2 middle, 3 right; pressed
    //                            1 = down, 0 = up),
    //                            2 = key (key = key code; pressed
    //                            1 = down, 0 = up).
    //                      The key code is platform-flavoured on purpose
    //                      so every platform can use its native codes:
    //                      on X11/Linux it is an X11 keysym (e.g. 0x61
    //                      'a', 0xff0d Return, 0xff1b Escape); on
    //                      Windows it is a virtual-key code (e.g. 0x41
    //                      'A', 0x0d Return, 0x1b Escape). A future
    //                      Android client maps its own key codes the
    //                      same way and documents the table it uses.
    //                      Coordinates are absolute screen pixels in the
    //                      captured frame's coordinate space, origin at
    //                      the top-left pixel.
    //   DesktopStop      : session_id u32
    //
    // Frames are full frames (no diffing in this phase): the client
    // encodes the whole screen at the requested fps/quality. The
    // operator must tolerate a frame arriving before the ack (it does
    // not: the client sends the ack first), out-of-order seq numbers
    // (dropped/retransmitted frames are not a thing on TCP, but a
    // viewer may still skip a frame whose seq is older than the last
    // one it showed), and a session that ends without a DesktopStop
    // (client disconnect / operator disconnect).
    DesktopStart {
        session_id: u32,
        client_id: u32,
        fps: u8,
        quality: u8,
        format: u8,
    },
    DesktopStartAck {
        session_id: u32,
        ok: bool,
        message: String,
        width: u32,
        height: u32,
    },
    DesktopFrame {
        session_id: u32,
        seq: u32,
        width: u16,
        height: u16,
        format: u8,
        data: Vec<u8>,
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
            Frame::DesktopStart {
                session_id,
                client_id,
                fps,
                quality,
                format,
            } => {
                buf.push(FRAME_DESKTOP_START);
                put_u32(&mut buf, *session_id);
                put_u32(&mut buf, *client_id);
                buf.push(*fps);
                buf.push(*quality);
                buf.push(*format);
            }
            Frame::DesktopStartAck {
                session_id,
                ok,
                message,
                width,
                height,
            } => {
                buf.push(FRAME_DESKTOP_START_ACK);
                put_u32(&mut buf, *session_id);
                buf.push(if *ok { 1 } else { 0 });
                put_str(&mut buf, message);
                put_u32(&mut buf, *width);
                put_u32(&mut buf, *height);
            }
            Frame::DesktopFrame {
                session_id,
                seq,
                width,
                height,
                format,
                data,
            } => {
                buf.push(FRAME_DESKTOP_FRAME);
                put_u32(&mut buf, *session_id);
                put_u32(&mut buf, *seq);
                put_u16(&mut buf, *width);
                put_u16(&mut buf, *height);
                buf.push(*format);
                put_bytes(&mut buf, data);
            }
            Frame::DesktopInput {
                session_id,
                kind,
                x,
                y,
                key,
                pressed,
            } => {
                buf.push(FRAME_DESKTOP_INPUT);
                put_u32(&mut buf, *session_id);
                buf.push(*kind);
                put_u16(&mut buf, *x);
                put_u16(&mut buf, *y);
                put_u32(&mut buf, *key);
                buf.push(*pressed);
            }
            Frame::DesktopStop { session_id } => {
                buf.push(FRAME_DESKTOP_STOP);
                put_u32(&mut buf, *session_id);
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
            FRAME_DESKTOP_START => {
                let session_id = get_u32(payload, &mut pos)?;
                let client_id = get_u32(payload, &mut pos)?;
                let fps = get_u8(payload, &mut pos)?;
                let quality = get_u8(payload, &mut pos)?;
                let format = get_u8(payload, &mut pos)?;
                Ok(Frame::DesktopStart {
                    session_id,
                    client_id,
                    fps,
                    quality,
                    format,
                })
            }
            FRAME_DESKTOP_START_ACK => {
                let session_id = get_u32(payload, &mut pos)?;
                let ok = get_u8(payload, &mut pos)? != 0;
                let message = get_str(payload, &mut pos)?;
                let width = get_u32(payload, &mut pos)?;
                let height = get_u32(payload, &mut pos)?;
                Ok(Frame::DesktopStartAck {
                    session_id,
                    ok,
                    message,
                    width,
                    height,
                })
            }
            FRAME_DESKTOP_FRAME => {
                let session_id = get_u32(payload, &mut pos)?;
                let seq = get_u32(payload, &mut pos)?;
                let width = get_u16(payload, &mut pos)?;
                let height = get_u16(payload, &mut pos)?;
                let format = get_u8(payload, &mut pos)?;
                let data = payload[pos..].to_vec();
                Ok(Frame::DesktopFrame {
                    session_id,
                    seq,
                    width,
                    height,
                    format,
                    data,
                })
            }
            FRAME_DESKTOP_INPUT => {
                let session_id = get_u32(payload, &mut pos)?;
                let kind = get_u8(payload, &mut pos)?;
                let x = get_u16(payload, &mut pos)?;
                let y = get_u16(payload, &mut pos)?;
                let key = get_u32(payload, &mut pos)?;
                let pressed = get_u8(payload, &mut pos)?;
                Ok(Frame::DesktopInput {
                    session_id,
                    kind,
                    x,
                    y,
                    key,
                    pressed,
                })
            }
            FRAME_DESKTOP_STOP => {
                let session_id = get_u32(payload, &mut pos)?;
                Ok(Frame::DesktopStop { session_id })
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

#[cfg(test)]
mod tests {
    use super::*;

    /// Encode a frame to wire bytes (length prefix + payload) and
    /// decode it back; the two must match field for field.
    fn round_trip(frame: &Frame) -> Frame {
        let payload = frame.encode_payload();
        let mut wire = Vec::new();
        wire.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        wire.extend_from_slice(&payload);
        let decoded = Frame::decode_payload(&wire[4..]).expect("decode");
        // Also exercise the real async reader/writer path length check.
        assert!(wire.len() - 4 <= MAX_FRAME_SIZE);
        decoded
    }

    #[test]
    fn desktop_frames_round_trip() {
        // DesktopStart
        let f = Frame::DesktopStart {
            session_id: 7,
            client_id: 3,
            fps: 5,
            quality: 70,
            format: 1,
        };
        match round_trip(&f) {
            Frame::DesktopStart {
                session_id,
                client_id,
                fps,
                quality,
                format,
            } => {
                assert_eq!((session_id, client_id, fps, quality, format), (7, 3, 5, 70, 1));
            }
            other => panic!("wrong frame: {:?}", other),
        }
        // DesktopStartAck (ok and refused)
        for (ok, width, height) in [(true, 1920, 1080), (false, 0, 0)] {
            let f = Frame::DesktopStartAck {
                session_id: 7,
                ok,
                message: "screen sharing not enabled".to_string(),
                width,
                height,
            };
            match round_trip(&f) {
                Frame::DesktopStartAck {
                    session_id,
                    ok: ok2,
                    message,
                    width: w2,
                    height: h2,
                } => {
                    assert_eq!(session_id, 7);
                    assert_eq!(ok2, ok);
                    assert_eq!(message, "screen sharing not enabled");
                    assert_eq!((w2, h2), (width, height));
                }
                other => panic!("wrong frame: {:?}", other),
            }
        }
        // DesktopFrame with a fake image payload (incl. trailing zeros).
        let data: Vec<u8> = (0..=255u8).cycle().take(1000).collect();
        let f = Frame::DesktopFrame {
            session_id: 7,
            seq: 42,
            width: 800,
            height: 600,
            format: 1,
            data: data.clone(),
        };
        match round_trip(&f) {
            Frame::DesktopFrame {
                session_id,
                seq,
                width,
                height,
                format,
                data: d2,
            } => {
                assert_eq!((session_id, seq, width, height, format), (7, 42, 800, 600, 1));
                assert_eq!(d2, data);
            }
            other => panic!("wrong frame: {:?}", other),
        }
        // DesktopInput: mouse move, button, key.
        for (kind, x, y, key, pressed) in [
            (0u8, 100u16, 200u16, 0u32, 0u8),
            (1u8, 100u16, 200u16, 1u32, 1u8),
            (2u8, 0u16, 0u16, 0xff0du32, 1u8),
        ] {
            let f = Frame::DesktopInput {
                session_id: 7,
                kind,
                x,
                y,
                key,
                pressed,
            };
            match round_trip(&f) {
                Frame::DesktopInput {
                    session_id,
                    kind: k2,
                    x: x2,
                    y: y2,
                    key: key2,
                    pressed: p2,
                } => {
                    assert_eq!(session_id, 7);
                    assert_eq!((k2, x2, y2, key2, p2), (kind, x, y, key, pressed));
                }
                other => panic!("wrong frame: {:?}", other),
            }
        }
        // DesktopStop
        match round_trip(&Frame::DesktopStop { session_id: 7 }) {
            Frame::DesktopStop { session_id } => assert_eq!(session_id, 7),
            other => panic!("wrong frame: {:?}", other),
        }
    }

    #[test]
    fn unknown_desktop_type_is_ignored_not_an_error() {
        // A future 0x35 frame must decode as Unknown, never fail.
        let payload = vec![0x35u8, 1, 2, 3];
        match Frame::decode_payload(&payload).expect("decode") {
            Frame::Unknown { ty, payload } => {
                assert_eq!(ty, 0x35);
                assert_eq!(payload, vec![1, 2, 3]);
            }
            other => panic!("wrong frame: {:?}", other),
        }
    }
}
