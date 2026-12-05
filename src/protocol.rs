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
//! 0x40-0x4F  tunnel breadth: UDP forwards, HTTP/HTTPS domain
//!            routing, unregister / server-removed notices
//! 0x50-0x5F  clipboard text sync (opt-in on both ends)
//! 0x60-0x6F  P2P direct link signalling (opt-in on both ends;
//!            the data plane itself is encrypted UDP, see p2p.rs)
//! 0xF0-0xFF  reserved
//! ```

use std::io;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Maximum allowed frame payload (type byte + payload), in bytes.
pub const MAX_FRAME_SIZE: usize = 16 * 1024 * 1024;
/// How many bytes of stream data go into a single StreamData frame.
pub const DATA_CHUNK_SIZE: usize = 32 * 1024;

/// Per-type frame size caps (type byte + payload). A frame declaring
/// more than its type's cap is rejected before its body is read, so a
/// peer cannot force a huge allocation with a small message type.
fn max_frame_size_for(ty: u8) -> usize {
    match ty {
        FRAME_AUTH_REQUEST | FRAME_CLIENT_HELLO | FRAME_OPERATOR_HELLO => 8 * 1024,
        FRAME_STREAM_DATA | FRAME_FILE_DATA | FRAME_SHELL_OUTPUT => 256 * 1024,
        // Clipboard text is capped at MAX_CLIPBOARD_TEXT (64 KiB)
        // by both endpoints; the frame cap is higher so a peer that
        // sends moderately oversize text gets it dropped with a
        // notice instead of losing the connection.
        FRAME_CLIPBOARD_SET => 256 * 1024,
        // One UDP datagram (capped at 32 KiB by both endpoints)
        // plus its 6-byte header.
        FRAME_UDP_PACKET => 64 * 1024,
        FRAME_DESKTOP_FRAME => MAX_FRAME_SIZE,
        // Fixed layout: session_id u32 + x u16 + y u16 + visible u8
        // (+ type byte = 10 bytes). A small allowance keeps a future
        // field addition from being a hard break, but a cursor frame
        // must never be a bulk-allocation vector.
        FRAME_DESKTOP_CURSOR => 64,
        FRAME_FILE_LIST_RESULT | FRAME_CLIENTS_LIST => 4 * 1024 * 1024,
        FRAME_AUTH_RESPONSE
        | FRAME_SERVER_READY
        | FRAME_REGISTER_FORWARD
        | FRAME_FORWARD_ACK
        | FRAME_OPEN_STREAM
        | FRAME_STREAM_CLOSE
        | FRAME_STREAM_CLOSE_WRITE
        | FRAME_PING
        | FRAME_PONG
        | FRAME_LIST_CLIENTS
        | FRAME_SHELL_RUN
        | FRAME_SHELL_EXIT
        | FRAME_FILE_LIST
        | FRAME_FILE_GET
        | FRAME_FILE_GET_META
        | FRAME_FILE_DATA_END
        | FRAME_FILE_PUT
        | FRAME_FILE_PUT_ACK
        | FRAME_FILE_RESULT
        | FRAME_DESKTOP_START
        | FRAME_DESKTOP_START_ACK
        | FRAME_DESKTOP_INPUT
        | FRAME_DESKTOP_STOP
        | FRAME_DESKTOP_KEYFRAME_REQUEST
        | FRAME_DESKTOP_MONITORS_REQUEST
        | FRAME_DESKTOP_MONITORS
        | FRAME_DESKTOP_SELECT_MONITOR
        | FRAME_DESKTOP_SELECT_MONITOR_ACK
        | FRAME_REGISTER_UDP_FORWARD
        | FRAME_UDP_FORWARD_ACK
        | FRAME_UDP_SESSION_CLOSE
        | FRAME_REGISTER_DOMAIN
        | FRAME_DOMAIN_ACK
        | FRAME_OPEN_DOMAIN_STREAM
        | FRAME_UNREGISTER_FORWARD
        | FRAME_UNREGISTER_ACK
        | FRAME_FORWARD_REMOVED
        | FRAME_CLIPBOARD_SYNC_START
        | FRAME_CLIPBOARD_SYNC_STATE
        | FRAME_P2P_REQUEST
        | FRAME_P2P_OFFER
        | FRAME_P2P_ANSWER => 64 * 1024,
        // Unknown (future) types: forward compatibility is kept for
        // control-sized frames, which is what new message kinds are;
        // a multi-megabyte unknown frame is not a plausible future
        // control message and must not force a huge allocation (or
        // head-of-line block the channel) on an old peer. Bulk data
        // belongs in a known data type with its own cap.
        _ => 64 * 1024,
    }
}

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
/// Half-close: sender will send no more StreamData for this stream,
/// but may still receive. Old peers decode it as Unknown and ignore it.
pub const FRAME_STREAM_CLOSE_WRITE: u8 = 0x0E;
/// Server -> client, pre-auth, only on ALPN `yuanqi-shenkong/2`
/// connections: the TLS handshake (including client-certificate
/// verification when mTLS is required) completed on the server side,
/// so the client may now send its auth frame. Older peers negotiate
/// ALPN `yuanqi-shenkong/1` (or none) and never see this frame.
pub const FRAME_SERVER_READY: u8 = 0x0F;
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
/// Operator -> client: the diff decoder lost sync (dropped or
/// corrupted delta); make the next frame a keyframe. Older peers
/// decode it as Unknown and ignore it, and the periodic keyframe
/// still bounds recovery.
pub const FRAME_DESKTOP_KEYFRAME_REQUEST: u8 = 0x35;
/// Operator -> server -> client: list the client's displays
/// (multi-monitor). Older peers decode it as Unknown and ignore
/// it; the operator times out and falls back to the default view.
pub const FRAME_DESKTOP_MONITORS_REQUEST: u8 = 0x36;
/// Client -> server -> operator: the display list (or a refusal).
pub const FRAME_DESKTOP_MONITORS: u8 = 0x37;
/// Operator -> server -> client: show one display, or all of them
/// stitched, in a running desktop session. Older peers ignore it
/// and keep showing the default view; the session stays up.
pub const FRAME_DESKTOP_SELECT_MONITOR: u8 = 0x38;
/// Client -> server -> operator: the selection was applied (or
/// refused, e.g. that display is gone) plus the new canvas size.
pub const FRAME_DESKTOP_SELECT_MONITOR_ACK: u8 = 0x39;
/// Client -> server -> operator: remote cursor position in
/// frame coordinates, sent when it moves (capture does not
/// include the cursor sprite, so without this the operator
/// cannot see the pointer). Older peers decode it as Unknown
/// and simply show no cursor.
pub const FRAME_DESKTOP_CURSOR: u8 = 0x3A;

/// Monitor selection byte meaning "all displays, stitched into one
/// canvas". Any other value is a [`MonitorInfo::index`].
pub const MONITOR_ALL: u8 = 0xFF;
/// Most displays one DesktopMonitors frame may carry. Real desks
/// stay far below this; the cap bounds a hostile peer's list.
pub const MAX_MONITORS: usize = 16;
// --- tunnel breadth (frame range 0x40-0x4F) ---
pub const FRAME_REGISTER_UDP_FORWARD: u8 = 0x40;
pub const FRAME_UDP_FORWARD_ACK: u8 = 0x41;
pub const FRAME_UDP_PACKET: u8 = 0x42;
pub const FRAME_UDP_SESSION_CLOSE: u8 = 0x43;
pub const FRAME_REGISTER_DOMAIN: u8 = 0x44;
pub const FRAME_DOMAIN_ACK: u8 = 0x45;
pub const FRAME_OPEN_DOMAIN_STREAM: u8 = 0x46;
pub const FRAME_UNREGISTER_FORWARD: u8 = 0x47;
pub const FRAME_UNREGISTER_ACK: u8 = 0x48;
pub const FRAME_FORWARD_REMOVED: u8 = 0x49;
// --- clipboard text sync (frame range 0x50-0x5F) ---
pub const FRAME_CLIPBOARD_SYNC_START: u8 = 0x50;
pub const FRAME_CLIPBOARD_SYNC_STATE: u8 = 0x51;
pub const FRAME_CLIPBOARD_SET: u8 = 0x52;
// --- P2P direct link signalling (frame range 0x60-0x6F) ---
pub const FRAME_P2P_REQUEST: u8 = 0x60;
pub const FRAME_P2P_OFFER: u8 = 0x61;
pub const FRAME_P2P_ANSWER: u8 = 0x62;

/// Maximum clipboard text carried by one ClipboardSet frame, in
/// UTF-8 bytes (64 KiB). Larger local clipboard content is dropped
/// by the sender (with a notice to its user) and never sent; a
/// receiver drops oversize or non-UTF-8 payloads the same way.
/// The limit is on bytes, not characters, so multi-byte text
/// reaches it sooner.
pub const MAX_CLIPBOARD_TEXT: usize = 64 * 1024;

/// Maximum UDP datagram payload carried by one UdpPacket frame.
/// Larger datagrams are dropped (and counted) by both endpoints:
/// a hard cap keeps one datagram from becoming an amplification
/// or memory problem. 32 KiB is far above DNS/game/VoIP datagrams.
pub const MAX_UDP_PACKET_SIZE: usize = 32 * 1024;

/// Which kind of forward a frame refers to. Wire values are fixed:
/// 0 = TCP port forward, 1 = UDP port forward, 2 = HTTP domain,
/// 3 = HTTPS domain (SNI passthrough).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ForwardKind {
    Tcp,
    Udp,
    HttpDomain,
    HttpsDomain,
}

impl ForwardKind {
    pub fn as_u8(self) -> u8 {
        match self {
            ForwardKind::Tcp => 0,
            ForwardKind::Udp => 1,
            ForwardKind::HttpDomain => 2,
            ForwardKind::HttpsDomain => 3,
        }
    }

    pub fn from_u8(v: u8) -> Option<ForwardKind> {
        match v {
            0 => Some(ForwardKind::Tcp),
            1 => Some(ForwardKind::Udp),
            2 => Some(ForwardKind::HttpDomain),
            3 => Some(ForwardKind::HttpsDomain),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            ForwardKind::Tcp => "tcp",
            ForwardKind::Udp => "udp",
            ForwardKind::HttpDomain => "http",
            ForwardKind::HttpsDomain => "https",
        }
    }

    pub fn is_domain(self) -> bool {
        matches!(self, ForwardKind::HttpDomain | ForwardKind::HttpsDomain)
    }
}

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

/// One display attached to a client, as listed for an operator.
/// `x`/`y` are the display's top-left corner in the client's
/// virtual-desktop coordinate space (they can be negative on
/// Windows when a display sits left of / above the primary one);
/// `width`/`height` are its pixel size. `index` is the stable
/// handle a DesktopSelectMonitor frame uses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MonitorInfo {
    pub index: u8,
    pub name: String,
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
    pub primary: bool,
}

/// A single protocol frame.
///
/// `Debug` is implemented manually and redacted: it prints the frame
/// type, ids and payload lengths only — never tokens, commands, file
/// bytes or desktop pixels — so frames are safe to log.
#[derive(Clone)]
pub enum Frame {
    /// Client -> server. First frame on the control connection.
    AuthRequest {
        token: String,
    },
    /// Server -> client. Answers an AuthRequest.
    AuthResponse {
        ok: bool,
        message: String,
    },
    /// Server -> client. Pre-auth handshake confirmation, sent only
    /// when ALPN `yuanqi-shenkong/2` was negotiated, immediately
    /// after the server side of the TLS handshake completes. This
    /// matters for mTLS under TLS 1.3: the client side of the
    /// handshake finishes before the server has verified the client
    /// certificate, so without this frame a client could write its
    /// auth token into a connection the server is about to reject.
    /// With it, the token is only ever sent after the server has
    /// accepted the handshake. `client_cert_sha256` is the SHA-256
    /// fingerprint of the client leaf certificate the server
    /// verified, when one was presented.
    ServerReady {
        mtls_required: bool,
        client_cert_sha256: Option<[u8; 32]>,
    },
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
    OpenStream {
        stream_id: u32,
        remote_port: u16,
    },
    /// Either direction. Bytes belonging to `stream_id`.
    StreamData {
        stream_id: u32,
        data: Vec<u8>,
    },
    /// Either direction. `stream_id` is finished; stop sending data.
    StreamClose {
        stream_id: u32,
    },
    /// Either direction. Half-close: the sender will send no more
    /// StreamData for `stream_id` (its local socket hit EOF) but can
    /// still receive data for it. The stream is fully closed once
    /// both directions have half-closed, or on StreamClose.
    StreamCloseWrite {
        stream_id: u32,
    },
    /// Either direction. Keepalive probe.
    Ping,
    /// Either direction. Answer to Ping.
    Pong,
    /// Client -> server. Sent right after a successful auth; announces
    /// the client's display name so an operator can pick it later.
    ClientHello {
        name: String,
    },
    /// Operator -> server. Sent right after a successful auth; marks this
    /// connection as an operator session (no forwards, no listeners).
    /// An operator routes shell/file requests to a chosen client.
    OperatorHello,
    /// Operator -> server. Ask for the list of connected clients.
    ListClients,
    /// Server -> operator. Answers ListClients.
    ClientsList {
        clients: Vec<ClientInfo>,
    },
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
    FileData {
        request_id: u32,
        data: Vec<u8>,
    },
    /// Either direction. No more chunks for `request_id`; the receiver
    /// verifies size + hash and answers (upload: FileResult).
    FileDataEnd {
        request_id: u32,
    },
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
    //                      (0 = PNG full frame, 1 = JPEG full frame,
    //                      2 = lossless differential frames)
    //   DesktopStartAck  : session_id u32, ok u8, message (u16-prefixed
    //                      UTF-8; it comes before width/height so it
    //                      cannot be the rest of the frame), width u32,
    //                      height u32
    //   DesktopFrame     : session_id u32, seq u32 (counts up from 0,
    //                      wraps at u32::MAX), width u16, height u16,
    //                      format u8 (0 = PNG, 1 = JPEG, 2 = diff),
    //                      data (rest of frame: the encoded image
    //                      bytes, or a diff payload for format 2;
    //                      see diff.rs for that layout)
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
    //   DesktopKeyframeRequest : session_id u32, last_good_seq u32
    //   DesktopMonitorsRequest : request_id u32, client_id u32
    //   DesktopMonitors  : request_id u32, ok u8, message
    //                      (u16-prefixed UTF-8), count u32, then per
    //                      display: index u8, name (u16-prefixed
    //                      UTF-8), x i32, y i32, width u32,
    //                      height u32, primary u8
    //   DesktopSelectMonitor : session_id u32, monitor u8
    //                      (MONITOR_ALL = every display stitched
    //                      into one canvas, the default view;
    //                      otherwise a MonitorInfo index)
    //   DesktopCursor    : session_id u32, x u16, y u16,
    //                      visible u8 (frame coordinates; the
    //                      operator draws the pointer locally)
    //   DesktopSelectMonitorAck : session_id u32, ok u8, message
    //                      (u16-prefixed UTF-8), monitor u8 (the
    //                      selection now in effect), width u32,
    //                      height u32 (the new canvas size)
    //                      (the newest frame the operator holds;
    //                      informational, for logging)
    //
    // Format negotiation: diff frames (format 2) are sent only
    // when the operator requested format 2 and the client owner
    // also selected diff (see desktop::negotiate_format). An older
    // operator only ever requests 0/1 and only ever receives full
    // frames; an older client does not know format 2, substitutes
    // its owner's full-frame format, and the newer operator sees
    // that from the first frame's format byte. Either way the
    // session works, at full-frame bandwidth.
    //
    // Diff recovery: deltas name their reference (base_seq inside
    // the payload) and carry a CRC of the reconstructed frame, so
    // a delta dropped by the latest-frame mailbox, reordered, or
    // corrupted is discarded whole by the decoder, which keeps
    // showing the last good frame and sends
    // DesktopKeyframeRequest. Keyframes also arrive on their own:
    // first frame, resolution change, reconnect, near-total
    // change, and at least every 300 delta frames.
    //
    // Multi-monitor: a session starts on the default view — all
    // displays stitched into one canvas (on a single-display
    // machine that is exactly the historical behaviour). The
    // operator may list displays with DesktopMonitorsRequest
    // (independent of any session, but the client must have
    // desktop sharing enabled) and switch a running session to
    // one display or back to all with DesktopSelectMonitor. A
    // switch makes the next frame a keyframe at the new canvas
    // size; input coordinates always address the current canvas,
    // and the client adds the canvas origin before injecting.
    // Compatibility: an older server/client decodes the four
    // multi-monitor types as Unknown and ignores them, so the
    // list request and the selection simply get no answer — the
    // operator reports that after a short deadline and the
    // session keeps showing the default view. Nothing about
    // DesktopStart changed, so an older operator watching a newer
    // client sees the stitched canvas and its input lands
    // correctly with no negotiation at all.
    //
    // The operator must tolerate a frame arriving before the ack
    // (it does not: the client sends the ack first), out-of-order
    // seq numbers (a viewer may skip a frame whose seq is older
    // than the last one it showed), and a session that ends
    // without a DesktopStop (client disconnect / operator
    // disconnect).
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
    /// Operator -> server -> client. The operator's diff decoder
    /// discarded a delta (base mismatch or CRC failure) and needs
    /// the next frame to be a keyframe. Droppable under pressure:
    /// the operator re-requests (throttled) and keyframes also
    /// arrive periodically.
    DesktopKeyframeRequest {
        session_id: u32,
        last_good_seq: u32,
    },
    /// Operator -> server -> client. List the client's displays.
    /// Independent of any desktop session; refused (ok=false in
    /// the answer) when the client owner did not enable desktop
    /// sharing, so display layout never leaks from a machine
    /// that did not agree to share its screen.
    DesktopMonitorsRequest {
        request_id: u32,
        client_id: u32,
    },
    /// Client -> server -> operator. Answers
    /// DesktopMonitorsRequest; `monitors` is empty when `ok` is
    /// false (no display, enumeration failed, sharing disabled).
    DesktopMonitors {
        request_id: u32,
        ok: bool,
        message: String,
        monitors: Vec<MonitorInfo>,
    },
    /// Operator -> server -> client. Switch a running desktop
    /// session to one display (`monitor` = a MonitorInfo index)
    /// or to all displays stitched (`monitor` = MONITOR_ALL).
    DesktopSelectMonitor {
        session_id: u32,
        monitor: u8,
    },
    /// Client -> server -> operator. Answers
    /// DesktopSelectMonitor, and is also sent unsolicited when
    /// the selected display disappears mid-session (ok=false,
    /// `monitor` = the fallback selection now in effect).
    DesktopSelectMonitorAck {
        session_id: u32,
        ok: bool,
        message: String,
        monitor: u8,
        width: u32,
        height: u32,
    },
    /// Client -> server -> operator. Remote cursor position in
    /// the current frame's coordinate space (after any adaptive
    /// downscale), sent on change at capture rate. Droppable:
    /// the next change supersedes it.
    DesktopCursor {
        session_id: u32,
        x: u16,
        y: u16,
        visible: bool,
    },
    // --- tunnel breadth (frame range 0x40-0x4F) ---
    //
    // UDP: the client registers a public UDP port; the server maps
    // each public sender address to a session id and relays
    // datagrams as UdpPacket frames (session_id + remote_port +
    // payload). The client keeps one connected UDP socket per
    // session towards the local service and relays replies back
    // with the same session id. Either side may end a session with
    // UdpSessionClose (idle timeout / shutdown); unknown-session
    // packets are dropped.
    //
    // Domains: the client registers an HTTP or HTTPS domain; the
    // server gateway routes by Host header (HTTP) or TLS SNI
    // (HTTPS, passthrough — never decrypted) and opens a normal
    // stream with OpenDomainStream, after which StreamData /
    // StreamCloseWrite / StreamClose carry the connection exactly
    // like a TCP forward. First authenticated claimant wins a
    // domain; a conflicting claim is rejected.
    //
    // UnregisterForward removes one of the client's own forwards
    // (config hot reload). ForwardRemoved is the server telling
    // the client a forward was torn down server-side (config
    // reload tightened the rules); it is a notice, not an error,
    // and must not kill the session.
    /// Client -> server. Register a UDP forward (public UDP
    /// `remote_port` -> local `local_host:local_port`).
    RegisterUdpForward {
        remote_port: u16,
        local_host: String,
        local_port: u16,
    },
    /// Server -> client. Answers RegisterUdpForward.
    UdpForwardAck {
        remote_port: u16,
        ok: bool,
        message: String,
    },
    /// Either direction. One UDP datagram for `session_id` on the
    /// forward registered as `remote_port`.
    UdpPacket {
        session_id: u32,
        remote_port: u16,
        data: Vec<u8>,
    },
    /// Either direction. The UDP session is over; drop its state.
    UdpSessionClose {
        session_id: u32,
    },
    /// Client -> server. Claim `domain` for HTTP (kind HttpDomain)
    /// or HTTPS (kind HttpsDomain) gateway routing to
    /// `local_host:local_port`. Only domain kinds are valid here.
    RegisterDomain {
        kind: ForwardKind,
        domain: String,
        local_host: String,
        local_port: u16,
    },
    /// Server -> client. Answers RegisterDomain.
    DomainAck {
        kind: ForwardKind,
        domain: String,
        ok: bool,
        message: String,
    },
    /// Server -> client. A gateway connection for `domain`
    /// arrived; dial the local service registered for it and serve
    /// `stream_id` like a TCP-forward stream. The buffered request
    /// head / ClientHello follows as StreamData, byte-for-byte.
    OpenDomainStream {
        stream_id: u32,
        kind: ForwardKind,
        domain: String,
    },
    /// Client -> server. Remove one of this client's forwards:
    /// tcp/udp by `remote_port` (domain empty), http/https by
    /// `domain` (remote_port 0).
    UnregisterForward {
        kind: ForwardKind,
        remote_port: u16,
        domain: String,
    },
    /// Server -> client. Answers UnregisterForward.
    UnregisterAck {
        kind: ForwardKind,
        remote_port: u16,
        domain: String,
        ok: bool,
        message: String,
    },
    /// Server -> client. Notice: this forward was removed
    /// server-side (e.g. a config reload tightened the allowlist).
    /// The session stays up; the client stops expecting traffic
    /// for it. Re-registering happens on reconnect / reload if the
    /// client's own configuration still asks for it.
    ForwardRemoved {
        kind: ForwardKind,
        remote_port: u16,
        domain: String,
        message: String,
    },
    // --- clipboard text sync (frame range 0x50-0x5F) ---
    //
    // One clipboard session is one operator syncing text with one
    // client, independent of any desktop session (it works with or
    // without screen sharing). Both ends opt in explicitly and the
    // default is off everywhere: the client owner enables it in
    // the client configuration (`--clipboard`), the operator flips
    // a switch in the GUI / Android app. With either side off, no
    // clipboard is read or written and no ClipboardSet is sent.
    //
    //   ClipboardSyncStart : session_id u32, client_id u32
    //                        (operator -> server only; the server
    //                        forwards ClipboardSyncState enabled
    //                        to the client under a wire id)
    //   ClipboardSyncState : session_id u32, enabled u8,
    //                        message (rest of frame, UTF-8)
    //                        operator -> server -> client:
    //                        enabled=false stops the session;
    //                        client -> server -> operator: the
    //                        acknowledgement / notice (enabled is
    //                        the state the client is actually in,
    //                        message says why when it refused or
    //                        dropped something)
    //   ClipboardSet       : session_id u32, data (rest of frame:
    //                        UTF-8 text bytes, at most
    //                        MAX_CLIPBOARD_TEXT)
    //
    // The payload is raw bytes, not a protocol string, so a
    // receiver can drop invalid UTF-8 or oversize text with a
    // notice instead of treating it as a protocol error that
    // kills the connection (see clipboard::validate_clipboard_bytes).
    // Enabling sync does not push the current clipboard either
    // way: both ends baseline what is already there and only
    // changes made after enabling travel. Each end suppresses
    // the echo of text it just wrote from the peer, so a value
    // crosses once and never loops.
    //
    // Compatibility: an older server/client/operator decodes
    // these types as Unknown and ignores them, so the session
    // simply never starts (the operator sees no acknowledgement
    // and reports that) and the connection stays up.
    /// Operator -> server. Start clipboard sync with `client_id`.
    ClipboardSyncStart {
        session_id: u32,
        client_id: u32,
    },
    /// Either direction (see above). `enabled` is the requested
    /// state operator -> client, and the actual state plus a
    /// human-readable `message` client -> operator.
    ClipboardSyncState {
        session_id: u32,
        enabled: bool,
        message: String,
    },
    /// Either direction. New clipboard text for the session, as
    /// UTF-8 bytes (validated by the receiver, see above).
    ClipboardSet {
        session_id: u32,
        data: Vec<u8>,
    },
    // --- P2P direct link signalling (frame range 0x60-0x6F) ---
    //
    // The operator asks the server to coordinate a direct UDP
    // link to one client. The server mints a one-time session id
    // + punch token, forwards the operator's candidates and
    // ephemeral X25519 public key to the client as P2pOffer, and
    // forwards the client's P2pAnswer (its candidates + public
    // key, or a refusal) back to the operator with the token
    // filled in. Both ends then punch (see p2p.rs); signalling
    // state on the server is forgotten as soon as the answer is
    // forwarded, and expires after a short TTL otherwise, so a
    // token can never be replayed for a second link.
    //
    //   P2pRequest : request_id u32, client_id u32,
    //                public_key 32 bytes, candidate count u8,
    //                then per candidate a u16-prefixed string
    //                ("ip:port")
    //   P2pOffer   : session_id 16 bytes, token 32 bytes,
    //                ttl_secs u32, public_key 32 bytes,
    //                candidates as above (operator's, plus the
    //                server-observed forms)
    //   P2pAnswer  : session_id 16 bytes, request_id u32 (the
    //                operator's P2pRequest id, filled in by the
    //                server; zero on the client leg), ok u8,
    //                token 32 bytes
    //                (zero client -> server; filled by the
    //                server towards the operator), public_key
    //                32 bytes (zero when refused), candidates
    //                as above, message (rest of frame, UTF-8)
    //
    // Opt-in on both ends, default off: an operator that never
    // sends P2pRequest and a client that refuses every offer
    // behave exactly as before. An older server/client/operator
    // decodes these as Unknown and ignores them, so the request
    // simply times out and the operator stays on relay.
    /// Operator -> server. Coordinate a direct link to
    /// `client_id`; `candidates` are this operator's UDP
    /// addresses, `public_key` its ephemeral X25519 key.
    P2pRequest {
        request_id: u32,
        client_id: u32,
        public_key: [u8; 32],
        candidates: Vec<String>,
    },
    /// Server -> client. An operator wants a direct link;
    /// `token`/`session_id` are the one-time punch credentials,
    /// `candidates`/`public_key` are the operator's.
    P2pOffer {
        session_id: [u8; 16],
        token: [u8; 32],
        ttl_secs: u32,
        public_key: [u8; 32],
        candidates: Vec<String>,
    },
    /// Client -> server -> operator. The client's answer:
    /// `ok` with its candidates + public key, or a refusal with
    /// `message`. The server fills `token` in on the way to the
    /// operator (it is zero on the client -> server leg, so the
    /// client never has to echo the secret back).
    P2pAnswer {
        session_id: [u8; 16],
        request_id: u32,
        ok: bool,
        token: [u8; 32],
        public_key: [u8; 32],
        candidates: Vec<String>,
        message: String,
    },
    /// Either direction. A frame type this build does not know yet.
    /// Kept (not an error) so newer peers can add message kinds without
    /// breaking older endpoints: the frame is ignored, the connection lives.
    Unknown {
        ty: u8,
        payload: Vec<u8>,
    },
}

/// Redacted Debug: type name, ids and payload lengths only. Tokens,
/// shell commands, file/desktop bytes and names never appear, so a
/// frame can be logged safely with `{:?}`.
impl std::fmt::Debug for Frame {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Frame::AuthRequest { token } => {
                write!(f, "AuthRequest {{ token: <{} chars redacted> }}", token.chars().count())
            }
            Frame::AuthResponse { ok, message } => {
                write!(f, "AuthResponse {{ ok: {}, message_len: {} }}", ok, message.len())
            }
            Frame::ServerReady {
                mtls_required,
                client_cert_sha256,
            } => write!(
                f,
                "ServerReady {{ mtls_required: {}, client_cert: {} }}",
                mtls_required,
                client_cert_sha256.is_some()
            ),
            Frame::RegisterForward { remote_port, local_host, local_port } => write!(
                f,
                "RegisterForward {{ remote_port: {}, local_host_len: {}, local_port: {} }}",
                remote_port,
                local_host.len(),
                local_port
            ),
            Frame::ForwardAck { remote_port, ok, message } => write!(
                f,
                "ForwardAck {{ remote_port: {}, ok: {}, message_len: {} }}",
                remote_port,
                ok,
                message.len()
            ),
            Frame::OpenStream { stream_id, remote_port } => {
                write!(f, "OpenStream {{ stream_id: {}, remote_port: {} }}", stream_id, remote_port)
            }
            Frame::StreamData { stream_id, data } => {
                write!(f, "StreamData {{ stream_id: {}, data_len: {} }}", stream_id, data.len())
            }
            Frame::StreamClose { stream_id } => write!(f, "StreamClose {{ stream_id: {} }}", stream_id),
            Frame::StreamCloseWrite { stream_id } => {
                write!(f, "StreamCloseWrite {{ stream_id: {} }}", stream_id)
            }
            Frame::Ping => write!(f, "Ping"),
            Frame::Pong => write!(f, "Pong"),
            Frame::ClientHello { name } => {
                write!(f, "ClientHello {{ name_len: {} }}", name.len())
            }
            Frame::OperatorHello => write!(f, "OperatorHello"),
            Frame::ListClients => write!(f, "ListClients"),
            Frame::ClientsList { clients } => {
                write!(f, "ClientsList {{ clients: {} }}", clients.len())
            }
            Frame::ShellRun { session_id, client_id, shell, command, timeout_secs } => write!(
                f,
                "ShellRun {{ session_id: {}, client_id: {}, shell_len: {}, command_len: {}, timeout_secs: {} }}",
                session_id,
                client_id,
                shell.len(),
                command.len(),
                timeout_secs
            ),
            Frame::ShellOutput { session_id, stream, data } => write!(
                f,
                "ShellOutput {{ session_id: {}, stream: {}, data_len: {} }}",
                session_id,
                stream,
                data.len()
            ),
            Frame::ShellExit { session_id, code, message } => write!(
                f,
                "ShellExit {{ session_id: {}, code: {}, message_len: {} }}",
                session_id,
                code,
                message.len()
            ),
            Frame::FileList { request_id, client_id, path } => write!(
                f,
                "FileList {{ request_id: {}, client_id: {}, path_len: {} }}",
                request_id,
                client_id,
                path.len()
            ),
            Frame::FileListResult { request_id, ok, message, entries } => write!(
                f,
                "FileListResult {{ request_id: {}, ok: {}, message_len: {}, entries: {} }}",
                request_id,
                ok,
                message.len(),
                entries.len()
            ),
            Frame::FileGet { request_id, client_id, path } => write!(
                f,
                "FileGet {{ request_id: {}, client_id: {}, path_len: {} }}",
                request_id,
                client_id,
                path.len()
            ),
            Frame::FileGetMeta { request_id, ok, message, size, .. } => write!(
                f,
                "FileGetMeta {{ request_id: {}, ok: {}, message_len: {}, size: {} }}",
                request_id,
                ok,
                message.len(),
                size
            ),
            Frame::FileData { request_id, data } => {
                write!(f, "FileData {{ request_id: {}, data_len: {} }}", request_id, data.len())
            }
            Frame::FileDataEnd { request_id } => {
                write!(f, "FileDataEnd {{ request_id: {} }}", request_id)
            }
            Frame::FilePut { request_id, client_id, path, size, .. } => write!(
                f,
                "FilePut {{ request_id: {}, client_id: {}, path_len: {}, size: {} }}",
                request_id,
                client_id,
                path.len(),
                size
            ),
            Frame::FilePutAck { request_id, ok, message } => write!(
                f,
                "FilePutAck {{ request_id: {}, ok: {}, message_len: {} }}",
                request_id,
                ok,
                message.len()
            ),
            Frame::FileResult { request_id, ok, message } => write!(
                f,
                "FileResult {{ request_id: {}, ok: {}, message_len: {} }}",
                request_id,
                ok,
                message.len()
            ),
            Frame::DesktopStart { session_id, client_id, fps, quality, format } => write!(
                f,
                "DesktopStart {{ session_id: {}, client_id: {}, fps: {}, quality: {}, format: {} }}",
                session_id, client_id, fps, quality, format
            ),
            Frame::DesktopStartAck { session_id, ok, message, width, height } => write!(
                f,
                "DesktopStartAck {{ session_id: {}, ok: {}, message_len: {}, width: {}, height: {} }}",
                session_id,
                ok,
                message.len(),
                width,
                height
            ),
            Frame::DesktopFrame { session_id, seq, width, height, format, data } => write!(
                f,
                "DesktopFrame {{ session_id: {}, seq: {}, width: {}, height: {}, format: {}, data_len: {} }}",
                session_id,
                seq,
                width,
                height,
                format,
                data.len()
            ),
            Frame::DesktopInput { session_id, kind, x, y, key, pressed } => write!(
                f,
                "DesktopInput {{ session_id: {}, kind: {}, x: {}, y: {}, key: {}, pressed: {} }}",
                session_id, kind, x, y, key, pressed
            ),
            Frame::DesktopStop { session_id } => {
                write!(f, "DesktopStop {{ session_id: {} }}", session_id)
            }
            Frame::DesktopKeyframeRequest { session_id, last_good_seq } => write!(
                f,
                "DesktopKeyframeRequest {{ session_id: {}, last_good_seq: {} }}",
                session_id, last_good_seq
            ),
            Frame::DesktopMonitorsRequest { request_id, client_id } => write!(
                f,
                "DesktopMonitorsRequest {{ request_id: {}, client_id: {} }}",
                request_id, client_id
            ),
            Frame::DesktopMonitors { request_id, ok, message, monitors } => write!(
                f,
                "DesktopMonitors {{ request_id: {}, ok: {}, message_len: {}, monitors: {} }}",
                request_id,
                ok,
                message.len(),
                monitors.len()
            ),
            Frame::DesktopSelectMonitor { session_id, monitor } => write!(
                f,
                "DesktopSelectMonitor {{ session_id: {}, monitor: {} }}",
                session_id, monitor
            ),
            Frame::DesktopSelectMonitorAck { session_id, ok, message, monitor, width, height } => write!(
                f,
                "DesktopSelectMonitorAck {{ session_id: {}, ok: {}, message_len: {}, monitor: {}, width: {}, height: {} }}",
                session_id,
                ok,
                message.len(),
                monitor,
                width,
                height
            ),
            Frame::DesktopCursor { session_id, x, y, visible } => write!(
                f,
                "DesktopCursor {{ session_id: {}, x: {}, y: {}, visible: {} }}",
                session_id, x, y, visible
            ),
            Frame::RegisterUdpForward { remote_port, local_host, local_port } => write!(
                f,
                "RegisterUdpForward {{ remote_port: {}, local_host_len: {}, local_port: {} }}",
                remote_port,
                local_host.len(),
                local_port
            ),
            Frame::UdpForwardAck { remote_port, ok, message } => write!(
                f,
                "UdpForwardAck {{ remote_port: {}, ok: {}, message_len: {} }}",
                remote_port,
                ok,
                message.len()
            ),
            Frame::UdpPacket { session_id, remote_port, data } => write!(
                f,
                "UdpPacket {{ session_id: {}, remote_port: {}, data_len: {} }}",
                session_id,
                remote_port,
                data.len()
            ),
            Frame::UdpSessionClose { session_id } => {
                write!(f, "UdpSessionClose {{ session_id: {} }}", session_id)
            }
            Frame::RegisterDomain { kind, domain, local_host, local_port } => write!(
                f,
                "RegisterDomain {{ kind: {}, domain_len: {}, local_host_len: {}, local_port: {} }}",
                kind.as_str(),
                domain.len(),
                local_host.len(),
                local_port
            ),
            Frame::DomainAck { kind, domain, ok, message } => write!(
                f,
                "DomainAck {{ kind: {}, domain_len: {}, ok: {}, message_len: {} }}",
                kind.as_str(),
                domain.len(),
                ok,
                message.len()
            ),
            Frame::OpenDomainStream { stream_id, kind, domain } => write!(
                f,
                "OpenDomainStream {{ stream_id: {}, kind: {}, domain_len: {} }}",
                stream_id,
                kind.as_str(),
                domain.len()
            ),
            Frame::UnregisterForward { kind, remote_port, domain } => write!(
                f,
                "UnregisterForward {{ kind: {}, remote_port: {}, domain_len: {} }}",
                kind.as_str(),
                remote_port,
                domain.len()
            ),
            Frame::UnregisterAck { kind, remote_port, domain, ok, message } => write!(
                f,
                "UnregisterAck {{ kind: {}, remote_port: {}, domain_len: {}, ok: {}, message_len: {} }}",
                kind.as_str(),
                remote_port,
                domain.len(),
                ok,
                message.len()
            ),
            Frame::ForwardRemoved { kind, remote_port, domain, message } => write!(
                f,
                "ForwardRemoved {{ kind: {}, remote_port: {}, domain_len: {}, message_len: {} }}",
                kind.as_str(),
                remote_port,
                domain.len(),
                message.len()
            ),
            Frame::ClipboardSyncStart {
                session_id,
                client_id,
            } => write!(
                f,
                "ClipboardSyncStart {{ session_id: {}, client_id: {} }}",
                session_id, client_id
            ),
            Frame::ClipboardSyncState {
                session_id,
                enabled,
                message,
            } => write!(
                f,
                "ClipboardSyncState {{ session_id: {}, enabled: {}, message_len: {} }}",
                session_id,
                enabled,
                message.len()
            ),
            // Clipboard text routinely holds passwords: length only.
            Frame::ClipboardSet { session_id, data } => write!(
                f,
                "ClipboardSet {{ session_id: {}, data_len: {} }}",
                session_id,
                data.len()
            ),
            // Punch tokens and keys are secrets: lengths only.
            Frame::P2pRequest {
                request_id,
                client_id,
                candidates,
                ..
            } => write!(
                f,
                "P2pRequest {{ request_id: {}, client_id: {}, candidates: {} }}",
                request_id,
                client_id,
                candidates.len()
            ),
            Frame::P2pOffer {
                ttl_secs,
                candidates,
                ..
            } => write!(
                f,
                "P2pOffer {{ ttl_secs: {}, candidates: {} }}",
                ttl_secs,
                candidates.len()
            ),
            Frame::P2pAnswer {
                ok,
                candidates,
                message,
                ..
            } => write!(
                f,
                "P2pAnswer {{ ok: {}, candidates: {}, message_len: {} }}",
                ok,
                candidates.len(),
                message.len()
            ),
            Frame::Unknown { ty, payload } => {
                write!(f, "Unknown {{ ty: {:#04x}, payload_len: {} }}", ty, payload.len())
            }
        }
    }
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
fn put_str(buf: &mut Vec<u8>, s: &str) -> io::Result<()> {
    let len = u16::try_from(s.len()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "string field too long for u16 length prefix",
        )
    })?;
    put_u16(buf, len);
    buf.extend_from_slice(s.as_bytes());
    Ok(())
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

/// Strict boolean: only 0 and 1 are valid wire values.
fn get_bool(src: &[u8], pos: &mut usize) -> io::Result<bool> {
    match get_u8(src, pos)? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid bool byte",
        )),
    }
}

/// Forward-kind byte: only the four allocated values are valid.
fn get_forward_kind(src: &[u8], pos: &mut usize) -> io::Result<ForwardKind> {
    ForwardKind::from_u8(get_u8(src, pos)?)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid forward kind byte"))
}

/// Fixed-layout frames must consume the whole payload: trailing bytes
/// are a protocol error, not something to silently ignore.
fn ensure_end(src: &[u8], pos: usize) -> io::Result<()> {
    if pos != src.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "trailing bytes in frame",
        ));
    }
    Ok(())
}

fn put_candidates(buf: &mut Vec<u8>, candidates: &[String]) -> io::Result<()> {
    if candidates.len() > 16 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "too many p2p candidates",
        ));
    }
    buf.push(candidates.len() as u8);
    for c in candidates {
        put_str(buf, c)?;
    }
    Ok(())
}

fn get_candidates(src: &[u8], pos: &mut usize) -> io::Result<Vec<String>> {
    let count = get_u8(src, pos)? as usize;
    if count > 16 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "too many p2p candidates",
        ));
    }
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        out.push(get_str(src, pos)?);
    }
    Ok(out)
}

fn get_session_id(src: &[u8], pos: &mut usize) -> io::Result<[u8; 16]> {
    if src.len() < *pos + 16 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "short session id",
        ));
    }
    let mut id = [0u8; 16];
    id.copy_from_slice(&src[*pos..*pos + 16]);
    *pos += 16;
    Ok(id)
}

fn get_string(src: &[u8], pos: &mut usize) -> io::Result<String> {
    let rest = &src[*pos..];
    let s = String::from_utf8(rest.to_vec())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid utf-8 string"))?;
    *pos = src.len();
    Ok(s)
}

impl Frame {
    /// True for control frames; false for bulk data frames
    /// (StreamData, ShellOutput, FileData, DesktopFrame). The sink
    /// writer drains control ahead of data so keepalives and stops
    /// are not stuck behind bulk transfer.
    pub fn is_control(&self) -> bool {
        !matches!(
            self,
            Frame::StreamData { .. }
                | Frame::ShellOutput { .. }
                | Frame::FileData { .. }
                | Frame::DesktopFrame { .. }
                | Frame::UdpPacket { .. }
        )
    }

    /// Wire type byte for this frame.
    pub fn frame_type(&self) -> u8 {
        match self {
            Frame::AuthRequest { .. } => FRAME_AUTH_REQUEST,
            Frame::AuthResponse { .. } => FRAME_AUTH_RESPONSE,
            Frame::ServerReady { .. } => FRAME_SERVER_READY,
            Frame::RegisterForward { .. } => FRAME_REGISTER_FORWARD,
            Frame::ForwardAck { .. } => FRAME_FORWARD_ACK,
            Frame::OpenStream { .. } => FRAME_OPEN_STREAM,
            Frame::StreamData { .. } => FRAME_STREAM_DATA,
            Frame::StreamClose { .. } => FRAME_STREAM_CLOSE,
            Frame::StreamCloseWrite { .. } => FRAME_STREAM_CLOSE_WRITE,
            Frame::Ping => FRAME_PING,
            Frame::Pong => FRAME_PONG,
            Frame::ClientHello { .. } => FRAME_CLIENT_HELLO,
            Frame::OperatorHello => FRAME_OPERATOR_HELLO,
            Frame::ListClients => FRAME_LIST_CLIENTS,
            Frame::ClientsList { .. } => FRAME_CLIENTS_LIST,
            Frame::ShellRun { .. } => FRAME_SHELL_RUN,
            Frame::ShellOutput { .. } => FRAME_SHELL_OUTPUT,
            Frame::ShellExit { .. } => FRAME_SHELL_EXIT,
            Frame::FileList { .. } => FRAME_FILE_LIST,
            Frame::FileListResult { .. } => FRAME_FILE_LIST_RESULT,
            Frame::FileGet { .. } => FRAME_FILE_GET,
            Frame::FileGetMeta { .. } => FRAME_FILE_GET_META,
            Frame::FileData { .. } => FRAME_FILE_DATA,
            Frame::FileDataEnd { .. } => FRAME_FILE_DATA_END,
            Frame::FilePut { .. } => FRAME_FILE_PUT,
            Frame::FilePutAck { .. } => FRAME_FILE_PUT_ACK,
            Frame::FileResult { .. } => FRAME_FILE_RESULT,
            Frame::DesktopStart { .. } => FRAME_DESKTOP_START,
            Frame::DesktopStartAck { .. } => FRAME_DESKTOP_START_ACK,
            Frame::DesktopFrame { .. } => FRAME_DESKTOP_FRAME,
            Frame::DesktopInput { .. } => FRAME_DESKTOP_INPUT,
            Frame::DesktopStop { .. } => FRAME_DESKTOP_STOP,
            Frame::DesktopKeyframeRequest { .. } => FRAME_DESKTOP_KEYFRAME_REQUEST,
            Frame::DesktopMonitorsRequest { .. } => FRAME_DESKTOP_MONITORS_REQUEST,
            Frame::DesktopMonitors { .. } => FRAME_DESKTOP_MONITORS,
            Frame::DesktopSelectMonitor { .. } => FRAME_DESKTOP_SELECT_MONITOR,
            Frame::DesktopSelectMonitorAck { .. } => FRAME_DESKTOP_SELECT_MONITOR_ACK,
            Frame::DesktopCursor { .. } => FRAME_DESKTOP_CURSOR,
            Frame::RegisterUdpForward { .. } => FRAME_REGISTER_UDP_FORWARD,
            Frame::UdpForwardAck { .. } => FRAME_UDP_FORWARD_ACK,
            Frame::UdpPacket { .. } => FRAME_UDP_PACKET,
            Frame::UdpSessionClose { .. } => FRAME_UDP_SESSION_CLOSE,
            Frame::RegisterDomain { .. } => FRAME_REGISTER_DOMAIN,
            Frame::DomainAck { .. } => FRAME_DOMAIN_ACK,
            Frame::OpenDomainStream { .. } => FRAME_OPEN_DOMAIN_STREAM,
            Frame::UnregisterForward { .. } => FRAME_UNREGISTER_FORWARD,
            Frame::UnregisterAck { .. } => FRAME_UNREGISTER_ACK,
            Frame::ForwardRemoved { .. } => FRAME_FORWARD_REMOVED,
            Frame::ClipboardSyncStart { .. } => FRAME_CLIPBOARD_SYNC_START,
            Frame::ClipboardSyncState { .. } => FRAME_CLIPBOARD_SYNC_STATE,
            Frame::ClipboardSet { .. } => FRAME_CLIPBOARD_SET,
            Frame::P2pRequest { .. } => FRAME_P2P_REQUEST,
            Frame::P2pOffer { .. } => FRAME_P2P_OFFER,
            Frame::P2pAnswer { .. } => FRAME_P2P_ANSWER,
            Frame::Unknown { ty, .. } => *ty,
        }
    }

    /// Check that this frame can be encoded within its per-type
    /// size cap: every u16-length-prefixed string fits, list counts
    /// are within their caps, and the encoded size fits
    /// `max_frame_size_for`. Senders that can report an error to
    /// their caller should check this *before* queueing the frame,
    /// so an over-long string (a shell command, a path, a client
    /// name) fails that one request instead of reaching the writer
    /// task, where an encode error used to kill the whole control
    /// connection.
    pub fn validate_encodable(&self) -> io::Result<()> {
        let payload = self.encode_payload()?;
        if payload.len() > max_frame_size_for(self.frame_type()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "frame too large for its type",
            ));
        }
        Ok(())
    }

    /// Serialize the frame (without the 4-byte length prefix).
    fn encode_payload(&self) -> io::Result<Vec<u8>> {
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
            Frame::ServerReady {
                mtls_required,
                client_cert_sha256,
            } => {
                buf.push(FRAME_SERVER_READY);
                let mut flags = 0u8;
                if *mtls_required {
                    flags |= 0x01;
                }
                if client_cert_sha256.is_some() {
                    flags |= 0x02;
                }
                buf.push(flags);
                if let Some(hash) = client_cert_sha256 {
                    put_bytes(&mut buf, hash);
                }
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
            Frame::StreamCloseWrite { stream_id } => {
                buf.push(FRAME_STREAM_CLOSE_WRITE);
                put_u32(&mut buf, *stream_id);
            }
            Frame::Ping => buf.push(FRAME_PING),
            Frame::Pong => buf.push(FRAME_PONG),
            Frame::ClientHello { name } => {
                buf.push(FRAME_CLIENT_HELLO);
                put_str(&mut buf, name)?;
            }
            Frame::OperatorHello => buf.push(FRAME_OPERATOR_HELLO),
            Frame::ListClients => buf.push(FRAME_LIST_CLIENTS),
            Frame::ClientsList { clients } => {
                buf.push(FRAME_CLIENTS_LIST);
                put_u32(
                    &mut buf,
                    u32::try_from(clients.len()).map_err(|_| {
                        io::Error::new(io::ErrorKind::InvalidInput, "too many clients")
                    })?,
                );
                for c in clients {
                    put_u32(&mut buf, c.id);
                    put_str(&mut buf, &c.name)?;
                    put_str(&mut buf, &c.peer)?;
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
                put_str(&mut buf, shell)?;
                put_str(&mut buf, command)?;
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
                put_str(&mut buf, path)?;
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
                put_str(&mut buf, message)?;
                put_u32(
                    &mut buf,
                    u32::try_from(entries.len()).map_err(|_| {
                        io::Error::new(io::ErrorKind::InvalidInput, "too many entries")
                    })?,
                );
                for e in entries {
                    put_str(&mut buf, &e.name)?;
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
                put_str(&mut buf, path)?;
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
                put_str(&mut buf, message)?;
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
                put_str(&mut buf, path)?;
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
                put_str(&mut buf, message)?;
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
            Frame::DesktopKeyframeRequest {
                session_id,
                last_good_seq,
            } => {
                buf.push(FRAME_DESKTOP_KEYFRAME_REQUEST);
                put_u32(&mut buf, *session_id);
                put_u32(&mut buf, *last_good_seq);
            }
            Frame::DesktopMonitorsRequest {
                request_id,
                client_id,
            } => {
                buf.push(FRAME_DESKTOP_MONITORS_REQUEST);
                put_u32(&mut buf, *request_id);
                put_u32(&mut buf, *client_id);
            }
            Frame::DesktopMonitors {
                request_id,
                ok,
                message,
                monitors,
            } => {
                if monitors.len() > MAX_MONITORS {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "too many monitors",
                    ));
                }
                buf.push(FRAME_DESKTOP_MONITORS);
                put_u32(&mut buf, *request_id);
                buf.push(if *ok { 1 } else { 0 });
                put_str(&mut buf, message)?;
                put_u32(&mut buf, monitors.len() as u32);
                for m in monitors {
                    buf.push(m.index);
                    put_str(&mut buf, &m.name)?;
                    put_i32(&mut buf, m.x);
                    put_i32(&mut buf, m.y);
                    put_u32(&mut buf, m.width);
                    put_u32(&mut buf, m.height);
                    buf.push(if m.primary { 1 } else { 0 });
                }
            }
            Frame::DesktopSelectMonitor {
                session_id,
                monitor,
            } => {
                buf.push(FRAME_DESKTOP_SELECT_MONITOR);
                put_u32(&mut buf, *session_id);
                buf.push(*monitor);
            }
            Frame::DesktopSelectMonitorAck {
                session_id,
                ok,
                message,
                monitor,
                width,
                height,
            } => {
                buf.push(FRAME_DESKTOP_SELECT_MONITOR_ACK);
                put_u32(&mut buf, *session_id);
                buf.push(if *ok { 1 } else { 0 });
                put_str(&mut buf, message)?;
                buf.push(*monitor);
                put_u32(&mut buf, *width);
                put_u32(&mut buf, *height);
            }
            Frame::DesktopCursor {
                session_id,
                x,
                y,
                visible,
            } => {
                buf.push(FRAME_DESKTOP_CURSOR);
                put_u32(&mut buf, *session_id);
                put_u16(&mut buf, *x);
                put_u16(&mut buf, *y);
                buf.push(if *visible { 1 } else { 0 });
            }
            Frame::RegisterUdpForward {
                remote_port,
                local_host,
                local_port,
            } => {
                buf.push(FRAME_REGISTER_UDP_FORWARD);
                put_u16(&mut buf, *remote_port);
                put_u16(&mut buf, *local_port);
                put_bytes(&mut buf, local_host.as_bytes());
            }
            Frame::UdpForwardAck {
                remote_port,
                ok,
                message,
            } => {
                buf.push(FRAME_UDP_FORWARD_ACK);
                put_u16(&mut buf, *remote_port);
                buf.push(if *ok { 1 } else { 0 });
                put_bytes(&mut buf, message.as_bytes());
            }
            Frame::UdpPacket {
                session_id,
                remote_port,
                data,
            } => {
                buf.push(FRAME_UDP_PACKET);
                put_u32(&mut buf, *session_id);
                put_u16(&mut buf, *remote_port);
                put_bytes(&mut buf, data);
            }
            Frame::UdpSessionClose { session_id } => {
                buf.push(FRAME_UDP_SESSION_CLOSE);
                put_u32(&mut buf, *session_id);
            }
            Frame::RegisterDomain {
                kind,
                domain,
                local_host,
                local_port,
            } => {
                buf.push(FRAME_REGISTER_DOMAIN);
                buf.push(kind.as_u8());
                put_u16(&mut buf, *local_port);
                put_str(&mut buf, domain)?;
                put_bytes(&mut buf, local_host.as_bytes());
            }
            Frame::DomainAck {
                kind,
                domain,
                ok,
                message,
            } => {
                buf.push(FRAME_DOMAIN_ACK);
                buf.push(kind.as_u8());
                buf.push(if *ok { 1 } else { 0 });
                put_str(&mut buf, domain)?;
                put_bytes(&mut buf, message.as_bytes());
            }
            Frame::OpenDomainStream {
                stream_id,
                kind,
                domain,
            } => {
                buf.push(FRAME_OPEN_DOMAIN_STREAM);
                put_u32(&mut buf, *stream_id);
                buf.push(kind.as_u8());
                put_bytes(&mut buf, domain.as_bytes());
            }
            Frame::UnregisterForward {
                kind,
                remote_port,
                domain,
            } => {
                buf.push(FRAME_UNREGISTER_FORWARD);
                buf.push(kind.as_u8());
                put_u16(&mut buf, *remote_port);
                put_bytes(&mut buf, domain.as_bytes());
            }
            Frame::UnregisterAck {
                kind,
                remote_port,
                domain,
                ok,
                message,
            } => {
                buf.push(FRAME_UNREGISTER_ACK);
                buf.push(kind.as_u8());
                put_u16(&mut buf, *remote_port);
                buf.push(if *ok { 1 } else { 0 });
                put_str(&mut buf, domain)?;
                put_bytes(&mut buf, message.as_bytes());
            }
            Frame::ForwardRemoved {
                kind,
                remote_port,
                domain,
                message,
            } => {
                buf.push(FRAME_FORWARD_REMOVED);
                buf.push(kind.as_u8());
                put_u16(&mut buf, *remote_port);
                put_str(&mut buf, domain)?;
                put_bytes(&mut buf, message.as_bytes());
            }
            Frame::ClipboardSyncStart {
                session_id,
                client_id,
            } => {
                buf.push(FRAME_CLIPBOARD_SYNC_START);
                put_u32(&mut buf, *session_id);
                put_u32(&mut buf, *client_id);
            }
            Frame::ClipboardSyncState {
                session_id,
                enabled,
                message,
            } => {
                buf.push(FRAME_CLIPBOARD_SYNC_STATE);
                put_u32(&mut buf, *session_id);
                buf.push(if *enabled { 1 } else { 0 });
                put_bytes(&mut buf, message.as_bytes());
            }
            Frame::ClipboardSet { session_id, data } => {
                buf.push(FRAME_CLIPBOARD_SET);
                put_u32(&mut buf, *session_id);
                put_bytes(&mut buf, data);
            }
            Frame::P2pRequest {
                request_id,
                client_id,
                public_key,
                candidates,
            } => {
                buf.push(FRAME_P2P_REQUEST);
                put_u32(&mut buf, *request_id);
                put_u32(&mut buf, *client_id);
                put_bytes(&mut buf, public_key);
                put_candidates(&mut buf, candidates)?;
            }
            Frame::P2pOffer {
                session_id,
                token,
                ttl_secs,
                public_key,
                candidates,
            } => {
                buf.push(FRAME_P2P_OFFER);
                put_bytes(&mut buf, session_id);
                put_bytes(&mut buf, token);
                put_u32(&mut buf, *ttl_secs);
                put_bytes(&mut buf, public_key);
                put_candidates(&mut buf, candidates)?;
            }
            Frame::P2pAnswer {
                session_id,
                request_id,
                ok,
                token,
                public_key,
                candidates,
                message,
            } => {
                buf.push(FRAME_P2P_ANSWER);
                put_bytes(&mut buf, session_id);
                put_u32(&mut buf, *request_id);
                buf.push(if *ok { 1 } else { 0 });
                put_bytes(&mut buf, token);
                put_bytes(&mut buf, public_key);
                put_candidates(&mut buf, candidates)?;
                put_bytes(&mut buf, message.as_bytes());
            }
            Frame::Unknown { ty, payload } => {
                buf.push(*ty);
                put_bytes(&mut buf, payload);
            }
        }
        Ok(buf)
    }

    /// Parse a frame from its payload (type byte + fields).
    ///
    /// Strict: fixed-layout frames reject trailing bytes and boolean
    /// fields must be exactly 0 or 1.
    fn decode_payload(payload: &[u8]) -> io::Result<Frame> {
        if payload.is_empty() {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "empty frame"));
        }
        let mut pos = 0usize;
        let ty = payload[0];
        pos += 1;
        let frame = match ty {
            FRAME_AUTH_REQUEST => Frame::AuthRequest {
                token: get_string(payload, &mut pos)?,
            },
            FRAME_AUTH_RESPONSE => {
                let ok = get_bool(payload, &mut pos)?;
                let message = get_string(payload, &mut pos)?;
                Frame::AuthResponse { ok, message }
            }
            FRAME_SERVER_READY => {
                let flags = get_u8(payload, &mut pos)?;
                if flags & !0x03 != 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "unknown ServerReady flags",
                    ));
                }
                let client_cert_sha256 = if flags & 0x02 != 0 {
                    Some(get_hash(payload, &mut pos)?)
                } else {
                    None
                };
                ensure_end(payload, pos)?;
                Frame::ServerReady {
                    mtls_required: flags & 0x01 != 0,
                    client_cert_sha256,
                }
            }
            FRAME_REGISTER_FORWARD => {
                let remote_port = get_u16(payload, &mut pos)?;
                let local_port = get_u16(payload, &mut pos)?;
                let local_host = get_string(payload, &mut pos)?;
                Frame::RegisterForward {
                    remote_port,
                    local_host,
                    local_port,
                }
            }
            FRAME_FORWARD_ACK => {
                let remote_port = get_u16(payload, &mut pos)?;
                let ok = get_bool(payload, &mut pos)?;
                let message = get_string(payload, &mut pos)?;
                Frame::ForwardAck {
                    remote_port,
                    ok,
                    message,
                }
            }
            FRAME_OPEN_STREAM => {
                let stream_id = get_u32(payload, &mut pos)?;
                let remote_port = get_u16(payload, &mut pos)?;
                ensure_end(payload, pos)?;
                Frame::OpenStream {
                    stream_id,
                    remote_port,
                }
            }
            FRAME_STREAM_DATA => {
                let stream_id = get_u32(payload, &mut pos)?;
                let data = payload[pos..].to_vec();
                Frame::StreamData { stream_id, data }
            }
            FRAME_STREAM_CLOSE => {
                let stream_id = get_u32(payload, &mut pos)?;
                ensure_end(payload, pos)?;
                Frame::StreamClose { stream_id }
            }
            FRAME_STREAM_CLOSE_WRITE => {
                let stream_id = get_u32(payload, &mut pos)?;
                ensure_end(payload, pos)?;
                Frame::StreamCloseWrite { stream_id }
            }
            FRAME_PING => {
                ensure_end(payload, pos)?;
                Frame::Ping
            }
            FRAME_PONG => {
                ensure_end(payload, pos)?;
                Frame::Pong
            }
            FRAME_CLIENT_HELLO => {
                let name = get_str(payload, &mut pos)?;
                ensure_end(payload, pos)?;
                Frame::ClientHello { name }
            }
            FRAME_OPERATOR_HELLO => {
                ensure_end(payload, pos)?;
                Frame::OperatorHello
            }
            FRAME_LIST_CLIENTS => {
                ensure_end(payload, pos)?;
                Frame::ListClients
            }
            FRAME_CLIENTS_LIST => {
                let count = get_u32(payload, &mut pos)? as usize;
                if count > 1024 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "clients list too large",
                    ));
                }
                let mut clients = Vec::with_capacity(count);
                for _ in 0..count {
                    clients.push(ClientInfo {
                        id: get_u32(payload, &mut pos)?,
                        name: get_str(payload, &mut pos)?,
                        peer: get_str(payload, &mut pos)?,
                    });
                }
                ensure_end(payload, pos)?;
                Frame::ClientsList { clients }
            }
            FRAME_SHELL_RUN => {
                let session_id = get_u32(payload, &mut pos)?;
                let client_id = get_u32(payload, &mut pos)?;
                let shell = get_str(payload, &mut pos)?;
                let command = get_str(payload, &mut pos)?;
                let timeout_secs = get_u32(payload, &mut pos)?;
                ensure_end(payload, pos)?;
                Frame::ShellRun {
                    session_id,
                    client_id,
                    shell,
                    command,
                    timeout_secs,
                }
            }
            FRAME_SHELL_OUTPUT => {
                let session_id = get_u32(payload, &mut pos)?;
                let stream = get_u8(payload, &mut pos)?;
                let data = payload[pos..].to_vec();
                Frame::ShellOutput {
                    session_id,
                    stream,
                    data,
                }
            }
            FRAME_SHELL_EXIT => {
                let session_id = get_u32(payload, &mut pos)?;
                let code = get_i32(payload, &mut pos)?;
                let message = get_string(payload, &mut pos)?;
                Frame::ShellExit {
                    session_id,
                    code,
                    message,
                }
            }
            FRAME_FILE_LIST => {
                let request_id = get_u32(payload, &mut pos)?;
                let client_id = get_u32(payload, &mut pos)?;
                let path = get_str(payload, &mut pos)?;
                ensure_end(payload, pos)?;
                Frame::FileList {
                    request_id,
                    client_id,
                    path,
                }
            }
            FRAME_FILE_LIST_RESULT => {
                let request_id = get_u32(payload, &mut pos)?;
                let ok = get_bool(payload, &mut pos)?;
                let message = get_str(payload, &mut pos)?;
                let count = get_u32(payload, &mut pos)? as usize;
                if count > 100_000 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "file list too large",
                    ));
                }
                let mut entries = Vec::with_capacity(count.min(4096));
                for _ in 0..count {
                    entries.push(FileEntry {
                        name: get_str(payload, &mut pos)?,
                        is_dir: get_bool(payload, &mut pos)?,
                        size: get_u64(payload, &mut pos)?,
                        modified: get_u64(payload, &mut pos)?,
                    });
                }
                ensure_end(payload, pos)?;
                Frame::FileListResult {
                    request_id,
                    ok,
                    message,
                    entries,
                }
            }
            FRAME_FILE_GET => {
                let request_id = get_u32(payload, &mut pos)?;
                let client_id = get_u32(payload, &mut pos)?;
                let path = get_str(payload, &mut pos)?;
                ensure_end(payload, pos)?;
                Frame::FileGet {
                    request_id,
                    client_id,
                    path,
                }
            }
            FRAME_FILE_GET_META => {
                let request_id = get_u32(payload, &mut pos)?;
                let ok = get_bool(payload, &mut pos)?;
                let message = get_str(payload, &mut pos)?;
                let size = get_u64(payload, &mut pos)?;
                let sha256 = get_hash(payload, &mut pos)?;
                ensure_end(payload, pos)?;
                Frame::FileGetMeta {
                    request_id,
                    ok,
                    message,
                    size,
                    sha256,
                }
            }
            FRAME_FILE_DATA => {
                let request_id = get_u32(payload, &mut pos)?;
                let data = payload[pos..].to_vec();
                Frame::FileData { request_id, data }
            }
            FRAME_FILE_DATA_END => {
                let request_id = get_u32(payload, &mut pos)?;
                ensure_end(payload, pos)?;
                Frame::FileDataEnd { request_id }
            }
            FRAME_FILE_PUT => {
                let request_id = get_u32(payload, &mut pos)?;
                let client_id = get_u32(payload, &mut pos)?;
                let path = get_str(payload, &mut pos)?;
                let size = get_u64(payload, &mut pos)?;
                let sha256 = get_hash(payload, &mut pos)?;
                ensure_end(payload, pos)?;
                Frame::FilePut {
                    request_id,
                    client_id,
                    path,
                    size,
                    sha256,
                }
            }
            FRAME_FILE_PUT_ACK => {
                let request_id = get_u32(payload, &mut pos)?;
                let ok = get_bool(payload, &mut pos)?;
                let message = get_string(payload, &mut pos)?;
                Frame::FilePutAck {
                    request_id,
                    ok,
                    message,
                }
            }
            FRAME_FILE_RESULT => {
                let request_id = get_u32(payload, &mut pos)?;
                let ok = get_bool(payload, &mut pos)?;
                let message = get_string(payload, &mut pos)?;
                Frame::FileResult {
                    request_id,
                    ok,
                    message,
                }
            }
            FRAME_DESKTOP_START => {
                let session_id = get_u32(payload, &mut pos)?;
                let client_id = get_u32(payload, &mut pos)?;
                let fps = get_u8(payload, &mut pos)?;
                let quality = get_u8(payload, &mut pos)?;
                let format = get_u8(payload, &mut pos)?;
                ensure_end(payload, pos)?;
                Frame::DesktopStart {
                    session_id,
                    client_id,
                    fps,
                    quality,
                    format,
                }
            }
            FRAME_DESKTOP_START_ACK => {
                let session_id = get_u32(payload, &mut pos)?;
                let ok = get_bool(payload, &mut pos)?;
                let message = get_str(payload, &mut pos)?;
                let width = get_u32(payload, &mut pos)?;
                let height = get_u32(payload, &mut pos)?;
                ensure_end(payload, pos)?;
                Frame::DesktopStartAck {
                    session_id,
                    ok,
                    message,
                    width,
                    height,
                }
            }
            FRAME_DESKTOP_FRAME => {
                let session_id = get_u32(payload, &mut pos)?;
                let seq = get_u32(payload, &mut pos)?;
                let width = get_u16(payload, &mut pos)?;
                let height = get_u16(payload, &mut pos)?;
                let format = get_u8(payload, &mut pos)?;
                let data = payload[pos..].to_vec();
                Frame::DesktopFrame {
                    session_id,
                    seq,
                    width,
                    height,
                    format,
                    data,
                }
            }
            FRAME_DESKTOP_INPUT => {
                let session_id = get_u32(payload, &mut pos)?;
                let kind = get_u8(payload, &mut pos)?;
                let x = get_u16(payload, &mut pos)?;
                let y = get_u16(payload, &mut pos)?;
                let key = get_u32(payload, &mut pos)?;
                let pressed = get_u8(payload, &mut pos)?;
                if pressed > 1 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid pressed byte",
                    ));
                }
                ensure_end(payload, pos)?;
                Frame::DesktopInput {
                    session_id,
                    kind,
                    x,
                    y,
                    key,
                    pressed,
                }
            }
            FRAME_DESKTOP_STOP => {
                let session_id = get_u32(payload, &mut pos)?;
                ensure_end(payload, pos)?;
                Frame::DesktopStop { session_id }
            }
            FRAME_DESKTOP_KEYFRAME_REQUEST => {
                let session_id = get_u32(payload, &mut pos)?;
                let last_good_seq = get_u32(payload, &mut pos)?;
                ensure_end(payload, pos)?;
                Frame::DesktopKeyframeRequest {
                    session_id,
                    last_good_seq,
                }
            }
            FRAME_DESKTOP_MONITORS_REQUEST => {
                let request_id = get_u32(payload, &mut pos)?;
                let client_id = get_u32(payload, &mut pos)?;
                ensure_end(payload, pos)?;
                Frame::DesktopMonitorsRequest {
                    request_id,
                    client_id,
                }
            }
            FRAME_DESKTOP_MONITORS => {
                let request_id = get_u32(payload, &mut pos)?;
                let ok = get_bool(payload, &mut pos)?;
                let message = get_str(payload, &mut pos)?;
                let count = get_u32(payload, &mut pos)? as usize;
                if count > MAX_MONITORS {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "monitors list too large",
                    ));
                }
                let mut monitors = Vec::with_capacity(count);
                for _ in 0..count {
                    monitors.push(MonitorInfo {
                        index: get_u8(payload, &mut pos)?,
                        name: get_str(payload, &mut pos)?,
                        x: get_i32(payload, &mut pos)?,
                        y: get_i32(payload, &mut pos)?,
                        width: get_u32(payload, &mut pos)?,
                        height: get_u32(payload, &mut pos)?,
                        primary: get_bool(payload, &mut pos)?,
                    });
                }
                ensure_end(payload, pos)?;
                Frame::DesktopMonitors {
                    request_id,
                    ok,
                    message,
                    monitors,
                }
            }
            FRAME_DESKTOP_SELECT_MONITOR => {
                let session_id = get_u32(payload, &mut pos)?;
                let monitor = get_u8(payload, &mut pos)?;
                ensure_end(payload, pos)?;
                Frame::DesktopSelectMonitor {
                    session_id,
                    monitor,
                }
            }
            FRAME_DESKTOP_SELECT_MONITOR_ACK => {
                let session_id = get_u32(payload, &mut pos)?;
                let ok = get_bool(payload, &mut pos)?;
                let message = get_str(payload, &mut pos)?;
                let monitor = get_u8(payload, &mut pos)?;
                let width = get_u32(payload, &mut pos)?;
                let height = get_u32(payload, &mut pos)?;
                ensure_end(payload, pos)?;
                Frame::DesktopSelectMonitorAck {
                    session_id,
                    ok,
                    message,
                    monitor,
                    width,
                    height,
                }
            }
            FRAME_DESKTOP_CURSOR => {
                let session_id = get_u32(payload, &mut pos)?;
                let x = get_u16(payload, &mut pos)?;
                let y = get_u16(payload, &mut pos)?;
                let visible = get_bool(payload, &mut pos)?;
                ensure_end(payload, pos)?;
                Frame::DesktopCursor {
                    session_id,
                    x,
                    y,
                    visible,
                }
            }
            FRAME_REGISTER_UDP_FORWARD => {
                let remote_port = get_u16(payload, &mut pos)?;
                let local_port = get_u16(payload, &mut pos)?;
                let local_host = get_string(payload, &mut pos)?;
                Frame::RegisterUdpForward {
                    remote_port,
                    local_host,
                    local_port,
                }
            }
            FRAME_UDP_FORWARD_ACK => {
                let remote_port = get_u16(payload, &mut pos)?;
                let ok = get_bool(payload, &mut pos)?;
                let message = get_string(payload, &mut pos)?;
                Frame::UdpForwardAck {
                    remote_port,
                    ok,
                    message,
                }
            }
            FRAME_UDP_PACKET => {
                let session_id = get_u32(payload, &mut pos)?;
                let remote_port = get_u16(payload, &mut pos)?;
                let data = payload[pos..].to_vec();
                if data.len() > MAX_UDP_PACKET_SIZE {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "udp packet exceeds size cap",
                    ));
                }
                Frame::UdpPacket {
                    session_id,
                    remote_port,
                    data,
                }
            }
            FRAME_UDP_SESSION_CLOSE => {
                let session_id = get_u32(payload, &mut pos)?;
                ensure_end(payload, pos)?;
                Frame::UdpSessionClose { session_id }
            }
            FRAME_REGISTER_DOMAIN => {
                let kind = get_forward_kind(payload, &mut pos)?;
                let local_port = get_u16(payload, &mut pos)?;
                let domain = get_str(payload, &mut pos)?;
                let local_host = get_string(payload, &mut pos)?;
                Frame::RegisterDomain {
                    kind,
                    domain,
                    local_host,
                    local_port,
                }
            }
            FRAME_DOMAIN_ACK => {
                let kind = get_forward_kind(payload, &mut pos)?;
                let ok = get_bool(payload, &mut pos)?;
                let domain = get_str(payload, &mut pos)?;
                let message = get_string(payload, &mut pos)?;
                Frame::DomainAck {
                    kind,
                    domain,
                    ok,
                    message,
                }
            }
            FRAME_OPEN_DOMAIN_STREAM => {
                let stream_id = get_u32(payload, &mut pos)?;
                let kind = get_forward_kind(payload, &mut pos)?;
                let domain = get_string(payload, &mut pos)?;
                Frame::OpenDomainStream {
                    stream_id,
                    kind,
                    domain,
                }
            }
            FRAME_UNREGISTER_FORWARD => {
                let kind = get_forward_kind(payload, &mut pos)?;
                let remote_port = get_u16(payload, &mut pos)?;
                let domain = get_string(payload, &mut pos)?;
                Frame::UnregisterForward {
                    kind,
                    remote_port,
                    domain,
                }
            }
            FRAME_UNREGISTER_ACK => {
                let kind = get_forward_kind(payload, &mut pos)?;
                let remote_port = get_u16(payload, &mut pos)?;
                let ok = get_bool(payload, &mut pos)?;
                let domain = get_str(payload, &mut pos)?;
                let message = get_string(payload, &mut pos)?;
                Frame::UnregisterAck {
                    kind,
                    remote_port,
                    domain,
                    ok,
                    message,
                }
            }
            FRAME_FORWARD_REMOVED => {
                let kind = get_forward_kind(payload, &mut pos)?;
                let remote_port = get_u16(payload, &mut pos)?;
                let domain = get_str(payload, &mut pos)?;
                let message = get_string(payload, &mut pos)?;
                Frame::ForwardRemoved {
                    kind,
                    remote_port,
                    domain,
                    message,
                }
            }
            FRAME_CLIPBOARD_SYNC_START => {
                let session_id = get_u32(payload, &mut pos)?;
                let client_id = get_u32(payload, &mut pos)?;
                ensure_end(payload, pos)?;
                Frame::ClipboardSyncStart {
                    session_id,
                    client_id,
                }
            }
            FRAME_CLIPBOARD_SYNC_STATE => {
                let session_id = get_u32(payload, &mut pos)?;
                let enabled = get_bool(payload, &mut pos)?;
                let message = get_string(payload, &mut pos)?;
                Frame::ClipboardSyncState {
                    session_id,
                    enabled,
                    message,
                }
            }
            FRAME_CLIPBOARD_SET => {
                let session_id = get_u32(payload, &mut pos)?;
                // Raw bytes on purpose: UTF-8 and size validation
                // happen at the endpoint, which drops bad text
                // with a notice instead of failing the connection.
                let data = payload[pos..].to_vec();
                Frame::ClipboardSet { session_id, data }
            }
            FRAME_P2P_REQUEST => {
                let request_id = get_u32(payload, &mut pos)?;
                let client_id = get_u32(payload, &mut pos)?;
                let public_key = get_hash(payload, &mut pos)?;
                let candidates = get_candidates(payload, &mut pos)?;
                ensure_end(payload, pos)?;
                Frame::P2pRequest {
                    request_id,
                    client_id,
                    public_key,
                    candidates,
                }
            }
            FRAME_P2P_OFFER => {
                let session_id = get_session_id(payload, &mut pos)?;
                let token = get_hash(payload, &mut pos)?;
                let ttl_secs = get_u32(payload, &mut pos)?;
                let public_key = get_hash(payload, &mut pos)?;
                let candidates = get_candidates(payload, &mut pos)?;
                ensure_end(payload, pos)?;
                Frame::P2pOffer {
                    session_id,
                    token,
                    ttl_secs,
                    public_key,
                    candidates,
                }
            }
            FRAME_P2P_ANSWER => {
                let session_id = get_session_id(payload, &mut pos)?;
                let request_id = get_u32(payload, &mut pos)?;
                let ok = get_bool(payload, &mut pos)?;
                let token = get_hash(payload, &mut pos)?;
                let public_key = get_hash(payload, &mut pos)?;
                let candidates = get_candidates(payload, &mut pos)?;
                let message = get_string(payload, &mut pos)?;
                Frame::P2pAnswer {
                    session_id,
                    request_id,
                    ok,
                    token,
                    public_key,
                    candidates,
                    message,
                }
            }
            other => Frame::Unknown {
                ty: other,
                payload: payload[pos..].to_vec(),
            },
        };
        Ok(frame)
    }
}

/// Write one frame to `writer`.
///
/// A frame that cannot be encoded (a string field over the u16
/// length prefix, or an encoded size over its per-type cap) is
/// dropped with a warning and reported as `Ok(0)` bytes written:
/// one bad frame must never kill the connection or its writer
/// task. Callers that need to know should check
/// [`Frame::validate_encodable`] before queueing. Genuine I/O
/// errors still fail.
pub async fn write_frame<W>(writer: &mut W, frame: &Frame) -> io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    write_frame_counted(writer, frame).await.map(|_| ())
}

/// Like [`write_frame`], but returns the wire bytes written
/// (4-byte length prefix + payload) for traffic accounting.
pub async fn write_frame_counted<W>(writer: &mut W, frame: &Frame) -> io::Result<usize>
where
    W: AsyncWrite + Unpin,
{
    let payload = match frame.encode_payload() {
        Ok(payload) if payload.len() <= max_frame_size_for(frame.frame_type()) => payload,
        Ok(_) => {
            tracing::warn!(
                "dropping unencodable frame type {:#04x}: exceeds its size cap",
                frame.frame_type()
            );
            return Ok(0);
        }
        Err(e) if e.kind() == io::ErrorKind::InvalidInput => {
            tracing::warn!(
                "dropping unencodable frame type {:#04x}: {}",
                frame.frame_type(),
                e
            );
            return Ok(0);
        }
        Err(e) => return Err(e),
    };
    let len = payload.len() as u32;
    writer.write_all(&len.to_be_bytes()).await?;
    writer.write_all(&payload).await?;
    writer.flush().await?;
    Ok(4 + payload.len())
}

/// Read one frame from `reader`.
///
/// Returns `Ok(None)` on a clean EOF before any byte of a frame.
/// A partial length prefix followed by EOF is an error, not a clean
/// close. The payload buffer grows incrementally as bytes arrive —
/// the declared length is never allocated up front — and the
/// per-type cap is enforced as soon as the type byte is known.
pub async fn read_frame<R>(reader: &mut R) -> io::Result<Option<Frame>>
where
    R: AsyncRead + Unpin,
{
    read_frame_limited(reader, MAX_FRAME_SIZE).await
}

/// Like [`read_frame`], but also returns the wire bytes read
/// (4-byte length prefix + payload) for traffic accounting.
pub async fn read_frame_counted<R>(reader: &mut R) -> io::Result<Option<(Frame, usize)>>
where
    R: AsyncRead + Unpin,
{
    read_frame_limited_counted(reader, MAX_FRAME_SIZE).await
}

/// Like [`read_frame`], but the whole frame (type byte + payload)
/// must fit within `max_total` bytes. Used before authentication,
/// where legitimate frames are tiny.
pub async fn read_frame_limited<R>(reader: &mut R, max_total: usize) -> io::Result<Option<Frame>>
where
    R: AsyncRead + Unpin,
{
    Ok(read_frame_limited_counted(reader, max_total)
        .await?
        .map(|(frame, _bytes)| frame))
}

/// Like [`read_frame_limited`], but also returns the wire bytes
/// read (4-byte length prefix + payload) for traffic accounting.
pub async fn read_frame_limited_counted<R>(
    reader: &mut R,
    max_total: usize,
) -> io::Result<Option<(Frame, usize)>>
where
    R: AsyncRead + Unpin,
{
    // Length prefix: distinguish clean EOF (0 bytes) from a partial
    // prefix (1-3 bytes then EOF), which is a truncated frame.
    let mut len_buf = [0u8; 4];
    let first = reader.read(&mut len_buf[..1]).await?;
    if first == 0 {
        return Ok(None);
    }
    reader.read_exact(&mut len_buf[1..]).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_FRAME_SIZE || len > max_total {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid frame length {}", len),
        ));
    }
    // Type byte first: enforce the per-type cap before reading the body.
    let mut payload = Vec::new();
    let mut ty = [0u8; 1];
    reader.read_exact(&mut ty).await?;
    if len > max_frame_size_for(ty[0]) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("frame length {} exceeds cap for type {:#04x}", len, ty[0]),
        ));
    }
    payload.push(ty[0]);
    // Grow incrementally in bounded chunks as bytes actually arrive.
    let mut remaining = len - 1;
    let mut chunk = [0u8; 8192];
    while remaining > 0 {
        let want = remaining.min(chunk.len());
        reader.read_exact(&mut chunk[..want]).await?;
        payload.extend_from_slice(&chunk[..want]);
        remaining -= want;
    }
    Ok(Some((Frame::decode_payload(&payload)?, 4 + len)))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Encode a frame to wire bytes (length prefix + payload) and
    /// decode it back; the two must match field for field.
    fn round_trip(frame: &Frame) -> Frame {
        let payload = frame.encode_payload().expect("encode");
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
                assert_eq!(
                    (session_id, client_id, fps, quality, format),
                    (7, 3, 5, 70, 1)
                );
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
                assert_eq!(
                    (session_id, seq, width, height, format),
                    (7, 42, 800, 600, 1)
                );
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
        // DesktopKeyframeRequest (diff recovery), strict decode.
        let f = Frame::DesktopKeyframeRequest {
            session_id: 7,
            last_good_seq: 41,
        };
        assert_eq!(f.frame_type(), FRAME_DESKTOP_KEYFRAME_REQUEST);
        assert!(f.is_control());
        match round_trip(&f) {
            Frame::DesktopKeyframeRequest {
                session_id,
                last_good_seq,
            } => assert_eq!((session_id, last_good_seq), (7, 41)),
            other => panic!("wrong frame: {:?}", other),
        }
        let mut p = vec![FRAME_DESKTOP_KEYFRAME_REQUEST];
        p.extend_from_slice(&7u32.to_be_bytes());
        p.extend_from_slice(&41u32.to_be_bytes());
        assert!(Frame::decode_payload(&p).is_ok());
        p.push(0);
        assert!(Frame::decode_payload(&p).is_err(), "trailing byte rejected");
        assert!(
            Frame::decode_payload(&p[..5]).is_err(),
            "short frame rejected"
        );
    }

    #[test]
    fn unknown_desktop_type_is_ignored_not_an_error() {
        // A future 0x3B frame must decode as Unknown, never fail.
        // (This is also the old-peer story for the multi-monitor
        // frames: a build without them sees 0x36-0x39 as Unknown,
        // ignores them, and keeps the session on the default view.)
        let payload = vec![0x3Bu8, 1, 2, 3];
        match Frame::decode_payload(&payload).expect("decode") {
            Frame::Unknown { ty, payload } => {
                assert_eq!(ty, 0x3B);
                assert_eq!(payload, vec![1, 2, 3]);
            }
            other => panic!("wrong frame: {:?}", other),
        }
    }

    #[test]
    fn desktop_cursor_round_trip() {
        let f = Frame::DesktopCursor {
            session_id: 7,
            x: 640,
            y: 400,
            visible: true,
        };
        assert_eq!(f.frame_type(), FRAME_DESKTOP_CURSOR);
        assert!(f.is_control());
        match round_trip(&f) {
            Frame::DesktopCursor {
                session_id,
                x,
                y,
                visible,
            } => {
                assert_eq!((session_id, x, y, visible), (7, 640, 400, true));
            }
            other => panic!("wrong frame: {:?}", other),
        }
    }

    #[test]
    fn desktop_monitor_frames_round_trip() {
        let f = Frame::DesktopMonitorsRequest {
            request_id: 9,
            client_id: 3,
        };
        assert_eq!(f.frame_type(), FRAME_DESKTOP_MONITORS_REQUEST);
        assert!(f.is_control());
        match round_trip(&f) {
            Frame::DesktopMonitorsRequest {
                request_id,
                client_id,
            } => assert_eq!((request_id, client_id), (9, 3)),
            other => panic!("wrong frame: {:?}", other),
        }
        // Two displays, one left of the primary (negative x).
        let monitors = vec![
            MonitorInfo {
                index: 0,
                name: "DP-1".to_string(),
                x: 0,
                y: 0,
                width: 1920,
                height: 1080,
                primary: true,
            },
            MonitorInfo {
                index: 1,
                name: "HDMI-1".to_string(),
                x: -1280,
                y: 120,
                width: 1280,
                height: 1024,
                primary: false,
            },
        ];
        let f = Frame::DesktopMonitors {
            request_id: 9,
            ok: true,
            message: String::new(),
            monitors: monitors.clone(),
        };
        assert_eq!(f.frame_type(), FRAME_DESKTOP_MONITORS);
        match round_trip(&f) {
            Frame::DesktopMonitors {
                request_id,
                ok,
                monitors: got,
                ..
            } => {
                assert_eq!(request_id, 9);
                assert!(ok);
                assert_eq!(got, monitors);
            }
            other => panic!("wrong frame: {:?}", other),
        }
        // Refusal carries no displays.
        let f = Frame::DesktopMonitors {
            request_id: 9,
            ok: false,
            message: "no displays found".to_string(),
            monitors: Vec::new(),
        };
        match round_trip(&f) {
            Frame::DesktopMonitors { ok, monitors, .. } => {
                assert!(!ok);
                assert!(monitors.is_empty());
            }
            other => panic!("wrong frame: {:?}", other),
        }
        for monitor in [0u8, 1, MONITOR_ALL] {
            let f = Frame::DesktopSelectMonitor {
                session_id: 7,
                monitor,
            };
            assert_eq!(f.frame_type(), FRAME_DESKTOP_SELECT_MONITOR);
            match round_trip(&f) {
                Frame::DesktopSelectMonitor {
                    session_id,
                    monitor: got,
                } => assert_eq!((session_id, got), (7, monitor)),
                other => panic!("wrong frame: {:?}", other),
            }
        }
        let f = Frame::DesktopSelectMonitorAck {
            session_id: 7,
            ok: true,
            message: String::new(),
            monitor: 1,
            width: 1280,
            height: 1024,
        };
        assert_eq!(f.frame_type(), FRAME_DESKTOP_SELECT_MONITOR_ACK);
        match round_trip(&f) {
            Frame::DesktopSelectMonitorAck {
                session_id,
                ok,
                monitor,
                width,
                height,
                ..
            } => assert_eq!(
                (session_id, ok, monitor, width, height),
                (7, true, 1, 1280, 1024)
            ),
            other => panic!("wrong frame: {:?}", other),
        }
        // Strict decode: trailing bytes, a bad bool, and an
        // over-cap display count are protocol errors.
        let mut p = vec![FRAME_DESKTOP_SELECT_MONITOR];
        p.extend_from_slice(&7u32.to_be_bytes());
        p.push(0);
        assert!(Frame::decode_payload(&p).is_ok());
        p.push(0);
        assert!(Frame::decode_payload(&p).is_err(), "trailing byte rejected");
        let mut p = vec![FRAME_DESKTOP_MONITORS];
        p.extend_from_slice(&9u32.to_be_bytes());
        p.push(2); // bad bool
        assert!(Frame::decode_payload(&p).is_err());
        let mut p = vec![FRAME_DESKTOP_MONITORS];
        p.extend_from_slice(&9u32.to_be_bytes());
        p.push(1);
        p.extend_from_slice(&0u16.to_be_bytes()); // empty message
        p.extend_from_slice(&((MAX_MONITORS + 1) as u32).to_be_bytes());
        assert!(
            Frame::decode_payload(&p).is_err(),
            "count over cap rejected"
        );
        // Encoding more than the cap fails instead of truncating.
        let many: Vec<MonitorInfo> = (0..=MAX_MONITORS)
            .map(|i| MonitorInfo {
                index: i as u8,
                name: String::new(),
                x: 0,
                y: 0,
                width: 1,
                height: 1,
                primary: false,
            })
            .collect();
        let f = Frame::DesktopMonitors {
            request_id: 9,
            ok: true,
            message: String::new(),
            monitors: many,
        };
        assert!(f.encode_payload().is_err());
    }

    #[test]
    fn stream_close_write_round_trip() {
        match round_trip(&Frame::StreamCloseWrite { stream_id: 9 }) {
            Frame::StreamCloseWrite { stream_id } => assert_eq!(stream_id, 9),
            other => panic!("wrong frame: {:?}", other),
        }
        assert!(Frame::StreamCloseWrite { stream_id: 9 }.is_control());
        assert!(!Frame::StreamData {
            stream_id: 9,
            data: vec![]
        }
        .is_control());
        assert!(!Frame::DesktopFrame {
            session_id: 1,
            seq: 0,
            width: 1,
            height: 1,
            format: 1,
            data: vec![]
        }
        .is_control());
        assert!(Frame::Ping.is_control());
    }

    #[test]
    fn server_ready_round_trip_and_strict_decode() {
        for (mtls_required, hash) in [
            (false, None),
            (true, Some([7u8; 32])),
            (false, Some([9u8; 32])),
        ] {
            let f = Frame::ServerReady {
                mtls_required,
                client_cert_sha256: hash,
            };
            assert_eq!(f.frame_type(), FRAME_SERVER_READY);
            assert!(f.is_control());
            match round_trip(&f) {
                Frame::ServerReady {
                    mtls_required: m,
                    client_cert_sha256: h,
                } => assert_eq!((m, h), (mtls_required, hash)),
                other => panic!("wrong frame: {:?}", other),
            }
        }
        // Unknown flag bits, a missing hash, and trailing bytes are
        // all protocol errors (ALPN /2 defines this exact shape).
        assert!(Frame::decode_payload(&[FRAME_SERVER_READY, 0x04]).is_err());
        assert!(Frame::decode_payload(&[FRAME_SERVER_READY, 0x02]).is_err());
        assert!(Frame::decode_payload(&[FRAME_SERVER_READY, 0x00, 1]).is_err());
        assert!(Frame::decode_payload(&[FRAME_SERVER_READY]).is_err());
    }

    #[test]
    fn strict_decode_rejects_trailing_and_bad_bool() {
        // Ping with a trailing byte.
        assert!(Frame::decode_payload(&[FRAME_PING, 0]).is_err());
        // OperatorHello with trailing bytes.
        assert!(Frame::decode_payload(&[FRAME_OPERATOR_HELLO, 1, 2]).is_err());
        // OpenStream with trailing byte.
        let mut p = vec![FRAME_OPEN_STREAM];
        p.extend_from_slice(&7u32.to_be_bytes());
        p.extend_from_slice(&8080u16.to_be_bytes());
        assert!(Frame::decode_payload(&p).is_ok());
        p.push(0);
        assert!(Frame::decode_payload(&p).is_err());
        // AuthResponse bool must be 0 or 1.
        assert!(Frame::decode_payload(&[FRAME_AUTH_RESPONSE, 2]).is_err());
        assert!(Frame::decode_payload(&[FRAME_AUTH_RESPONSE, 1]).is_ok());
        // DesktopInput pressed must be 0 or 1.
        let mut p = vec![FRAME_DESKTOP_INPUT];
        p.extend_from_slice(&1u32.to_be_bytes());
        p.push(2);
        p.extend_from_slice(&0u16.to_be_bytes());
        p.extend_from_slice(&0u16.to_be_bytes());
        p.extend_from_slice(&0x61u32.to_be_bytes());
        p.push(7);
        assert!(Frame::decode_payload(&p).is_err());
        // ClientHello trailing bytes after the string.
        let mut p = vec![FRAME_CLIENT_HELLO];
        p.extend_from_slice(&3u16.to_be_bytes());
        p.extend_from_slice(b"abcX");
        assert!(Frame::decode_payload(&p).is_err());
    }

    #[test]
    fn oversize_string_encode_fails_instead_of_truncating() {
        let f = Frame::ShellRun {
            session_id: 1,
            client_id: 1,
            shell: "sh".to_string(),
            command: "x".repeat(65_536),
            timeout_secs: 60,
        };
        assert!(f.encode_payload().is_err());
        let f = Frame::ClientHello {
            name: "n".repeat(65_536),
        };
        assert!(f.encode_payload().is_err());
        // Exactly at the limit still encodes.
        let f = Frame::ClientHello {
            name: "n".repeat(65_535),
        };
        assert!(f.encode_payload().is_ok());
    }

    #[tokio::test]
    async fn unencodable_frame_is_dropped_not_fatal() {
        // Over-long u16-prefixed string: validate_encodable reports
        // it up front, and write_frame drops just that frame; the
        // next frame still goes out on the same connection.
        let bad = Frame::ShellRun {
            session_id: 1,
            client_id: 1,
            shell: "sh".to_string(),
            command: "x".repeat(65_536),
            timeout_secs: 60,
        };
        assert!(bad.validate_encodable().is_err());
        let mut buf: Vec<u8> = Vec::new();
        write_frame(&mut buf, &bad).await.unwrap();
        assert!(buf.is_empty(), "nothing partial may be written");
        write_frame(&mut buf, &Frame::Ping).await.unwrap();
        let mut cur = std::io::Cursor::new(buf);
        assert!(matches!(
            read_frame(&mut cur).await.unwrap(),
            Some(Frame::Ping)
        ));
        // Over the per-type cap (but encodable) is dropped the same way.
        let big = Frame::StreamData {
            stream_id: 1,
            data: vec![0u8; 300 * 1024],
        };
        assert!(big.validate_encodable().is_err());
        let mut buf: Vec<u8> = Vec::new();
        assert_eq!(write_frame_counted(&mut buf, &big).await.unwrap(), 0);
        assert!(buf.is_empty());
    }

    #[tokio::test]
    async fn desktop_cursor_and_unknown_caps_are_tight() {
        assert_eq!(max_frame_size_for(FRAME_DESKTOP_CURSOR), 64);
        // A cursor frame declaring a bulk size is rejected on the
        // type byte, before the body is read.
        let mut wire = Vec::new();
        wire.extend_from_slice(&(1024 * 1024u32).to_be_bytes());
        wire.push(FRAME_DESKTOP_CURSOR);
        let mut cur = std::io::Cursor::new(wire);
        assert!(read_frame(&mut cur).await.is_err());
        // Unknown types keep control-sized forward compatibility
        // only: 64 KiB, not the 16 MiB bulk cap.
        assert_eq!(max_frame_size_for(0x3B), 64 * 1024);
        let mut wire = Vec::new();
        wire.extend_from_slice(&(1024 * 1024u32).to_be_bytes());
        wire.push(0x3B);
        let mut cur = std::io::Cursor::new(wire);
        assert!(read_frame(&mut cur).await.is_err());
        // A small unknown frame still decodes as Unknown.
        let mut wire = Vec::new();
        wire.extend_from_slice(&4u32.to_be_bytes());
        wire.extend_from_slice(&[0x3B, 1, 2, 3]);
        let mut cur = std::io::Cursor::new(wire);
        match read_frame(&mut cur).await.unwrap() {
            Some(Frame::Unknown { ty, payload }) => {
                assert_eq!(ty, 0x3B);
                assert_eq!(payload, vec![1, 2, 3]);
            }
            other => panic!("expected Unknown, got {:?}", other),
        }
    }

    #[test]
    fn debug_is_redacted() {
        let f = Frame::AuthRequest {
            token: "YOUR-SECRET-TOKEN-VALUE".to_string(),
        };
        let d = format!("{:?}", f);
        assert!(!d.contains("YOUR-SECRET"), "debug leaked token: {}", d);
        let f = Frame::ShellRun {
            session_id: 1,
            client_id: 2,
            shell: "sh".to_string(),
            command: "echo hunter2".to_string(),
            timeout_secs: 5,
        };
        let d = format!("{:?}", f);
        assert!(!d.contains("hunter2"), "debug leaked command: {}", d);
        let f = Frame::StreamData {
            stream_id: 3,
            data: b"secret-bytes".to_vec(),
        };
        let d = format!("{:?}", f);
        assert!(!d.contains("secret"), "debug leaked data: {}", d);
        assert!(d.contains("data_len: 12"));
    }

    #[tokio::test]
    async fn read_frame_partial_header_is_error_not_clean_eof() {
        let mut cur = std::io::Cursor::new(vec![0u8, 0]);
        assert!(read_frame(&mut cur).await.is_err());
        let mut cur = std::io::Cursor::new(Vec::<u8>::new());
        assert!(matches!(read_frame(&mut cur).await, Ok(None)));
    }

    #[tokio::test]
    async fn read_frame_enforces_per_type_and_total_caps() {
        // Ping declaring 100 bytes: over the 64 KiB cap? No — but over
        // a small max_total for pre-auth reads.
        let mut wire = Vec::new();
        wire.extend_from_slice(&100u32.to_be_bytes());
        wire.push(FRAME_PING);
        wire.extend_from_slice(&[0u8; 99]);
        let mut cur = std::io::Cursor::new(wire);
        // 100-byte Ping fits the limit but has trailing bytes.
        assert!(read_frame_limited(&mut cur, 8 * 1024).await.is_err());
        // A type with a small cap and a large declared length is
        // rejected as soon as the type byte is read.
        let mut wire = Vec::new();
        wire.extend_from_slice(&(1024 * 1024u32).to_be_bytes());
        wire.push(FRAME_AUTH_REQUEST);
        let mut cur = std::io::Cursor::new(wire);
        assert!(read_frame(&mut cur).await.is_err());
        // Pre-auth limit: AuthRequest over 8 KiB rejected by limit
        // even though the type cap is also 8 KiB.
        let mut wire = Vec::new();
        wire.extend_from_slice(&9000u32.to_be_bytes());
        wire.push(FRAME_AUTH_REQUEST);
        wire.extend_from_slice(&vec![b'x'; 8999]);
        let mut cur = std::io::Cursor::new(wire);
        assert!(read_frame_limited(&mut cur, 8 * 1024).await.is_err());
    }

    #[tokio::test]
    async fn write_read_round_trip_async() {
        let mut buf: Vec<u8> = Vec::new();
        write_frame(&mut buf, &Frame::StreamCloseWrite { stream_id: 42 })
            .await
            .unwrap();
        let mut cur = std::io::Cursor::new(buf);
        match read_frame(&mut cur).await.unwrap() {
            Some(Frame::StreamCloseWrite { stream_id }) => assert_eq!(stream_id, 42),
            other => panic!("wrong frame: {:?}", other),
        }
    }

    #[test]
    fn tunnel_breadth_frames_round_trip() {
        match round_trip(&Frame::RegisterUdpForward {
            remote_port: 5353,
            local_host: "127.0.0.1".to_string(),
            local_port: 53,
        }) {
            Frame::RegisterUdpForward {
                remote_port,
                local_host,
                local_port,
            } => {
                assert_eq!(
                    (remote_port, local_host.as_str(), local_port),
                    (5353, "127.0.0.1", 53)
                );
            }
            other => panic!("wrong frame: {:?}", other),
        }
        match round_trip(&Frame::UdpPacket {
            session_id: 9,
            remote_port: 5353,
            data: vec![1, 2, 3],
        }) {
            Frame::UdpPacket {
                session_id,
                remote_port,
                data,
            } => {
                assert_eq!((session_id, remote_port, data), (9, 5353, vec![1, 2, 3]));
            }
            other => panic!("wrong frame: {:?}", other),
        }
        match round_trip(&Frame::RegisterDomain {
            kind: ForwardKind::HttpsDomain,
            domain: "app.example.com".to_string(),
            local_host: "127.0.0.1".to_string(),
            local_port: 8443,
        }) {
            Frame::RegisterDomain {
                kind,
                domain,
                local_host,
                local_port,
            } => {
                assert_eq!(kind, ForwardKind::HttpsDomain);
                assert_eq!(domain, "app.example.com");
                assert_eq!((local_host.as_str(), local_port), ("127.0.0.1", 8443));
            }
            other => panic!("wrong frame: {:?}", other),
        }
        match round_trip(&Frame::OpenDomainStream {
            stream_id: 7,
            kind: ForwardKind::HttpDomain,
            domain: "app.example.com".to_string(),
        }) {
            Frame::OpenDomainStream {
                stream_id,
                kind,
                domain,
            } => {
                assert_eq!(
                    (stream_id, kind, domain.as_str()),
                    (7, ForwardKind::HttpDomain, "app.example.com")
                );
            }
            other => panic!("wrong frame: {:?}", other),
        }
        for frame in [
            Frame::UdpForwardAck {
                remote_port: 1,
                ok: true,
                message: "listening".into(),
            },
            Frame::UdpSessionClose { session_id: 3 },
            Frame::DomainAck {
                kind: ForwardKind::HttpDomain,
                domain: "a.test".into(),
                ok: false,
                message: "taken".into(),
            },
            Frame::UnregisterForward {
                kind: ForwardKind::Udp,
                remote_port: 5353,
                domain: String::new(),
            },
            Frame::UnregisterAck {
                kind: ForwardKind::Tcp,
                remote_port: 8080,
                domain: String::new(),
                ok: true,
                message: "removed".into(),
            },
            Frame::ForwardRemoved {
                kind: ForwardKind::HttpDomain,
                remote_port: 0,
                domain: "a.test".into(),
                message: "rule changed".into(),
            },
        ] {
            let ty = frame.frame_type();
            assert_eq!(round_trip(&frame).frame_type(), ty);
        }
        // UdpPacket is bulk data, not control: it must not jump the
        // queue ahead of keepalives, and keepalives must not wait
        // behind it (sink priority handles the second half).
        assert!(!Frame::UdpPacket {
            session_id: 1,
            remote_port: 1,
            data: vec![]
        }
        .is_control());
    }

    #[test]
    fn tunnel_breadth_strict_decode() {
        // Bad forward-kind byte.
        let mut payload = vec![FRAME_REGISTER_DOMAIN, 9];
        payload.extend_from_slice(&80u16.to_be_bytes());
        payload.extend_from_slice(&6u16.to_be_bytes());
        payload.extend_from_slice(b"a.test");
        payload.extend_from_slice(b"127.0.0.1");
        assert!(Frame::decode_payload(&payload).is_err());
        // Oversize UDP datagram.
        let mut payload = vec![FRAME_UDP_PACKET];
        payload.extend_from_slice(&1u32.to_be_bytes());
        payload.extend_from_slice(&5353u16.to_be_bytes());
        payload.extend_from_slice(&vec![0u8; MAX_UDP_PACKET_SIZE + 1]);
        assert!(Frame::decode_payload(&payload).is_err());
        // Trailing bytes on a fixed-layout frame.
        let mut payload = vec![FRAME_UDP_SESSION_CLOSE];
        payload.extend_from_slice(&1u32.to_be_bytes());
        payload.push(0);
        assert!(Frame::decode_payload(&payload).is_err());
    }

    #[test]
    fn clipboard_frames_round_trip() {
        match round_trip(&Frame::ClipboardSyncStart {
            session_id: 7,
            client_id: 3,
        }) {
            Frame::ClipboardSyncStart {
                session_id,
                client_id,
            } => assert_eq!((session_id, client_id), (7, 3)),
            other => panic!("wrong frame: {:?}", other),
        }
        for enabled in [true, false] {
            match round_trip(&Frame::ClipboardSyncState {
                session_id: 7,
                enabled,
                message: "clipboard sync is not enabled on this client".to_string(),
            }) {
                Frame::ClipboardSyncState {
                    session_id,
                    enabled: e2,
                    message,
                } => {
                    assert_eq!(session_id, 7);
                    assert_eq!(e2, enabled);
                    assert_eq!(message, "clipboard sync is not enabled on this client");
                }
                other => panic!("wrong frame: {:?}", other),
            }
        }
        // Multi-byte UTF-8 text, empty text (clear), and the exact
        // size cap all round-trip byte for byte.
        for data in [
            "hello \u{4e16}\u{754c}".as_bytes().to_vec(),
            Vec::new(),
            vec![b'a'; MAX_CLIPBOARD_TEXT],
        ] {
            match round_trip(&Frame::ClipboardSet {
                session_id: 7,
                data: data.clone(),
            }) {
                Frame::ClipboardSet {
                    session_id,
                    data: d2,
                } => {
                    assert_eq!(session_id, 7);
                    assert_eq!(d2, data);
                }
                other => panic!("wrong frame: {:?}", other),
            }
        }
        assert!(Frame::ClipboardSet {
            session_id: 7,
            data: vec![]
        }
        .is_control());
    }

    #[test]
    fn clipboard_strict_decode_and_caps() {
        // Trailing bytes on the fixed-layout start frame.
        let mut p = vec![FRAME_CLIPBOARD_SYNC_START];
        p.extend_from_slice(&7u32.to_be_bytes());
        p.extend_from_slice(&3u32.to_be_bytes());
        p.push(0);
        assert!(Frame::decode_payload(&p).is_err());
        // Boolean byte must be exactly 0 or 1.
        let mut p = vec![FRAME_CLIPBOARD_SYNC_STATE];
        p.extend_from_slice(&7u32.to_be_bytes());
        p.push(2);
        assert!(Frame::decode_payload(&p).is_err());
        // Oversize / invalid-UTF-8 clipboard payloads still decode:
        // the endpoint drops them with a notice instead of the
        // connection dying on a protocol error.
        let mut p = vec![FRAME_CLIPBOARD_SET];
        p.extend_from_slice(&7u32.to_be_bytes());
        p.extend_from_slice(&vec![0xffu8; MAX_CLIPBOARD_TEXT + 1]);
        match Frame::decode_payload(&p).expect("decode oversize") {
            Frame::ClipboardSet { data, .. } => {
                assert_eq!(data.len(), MAX_CLIPBOARD_TEXT + 1)
            }
            other => panic!("wrong frame: {:?}", other),
        }
        // But the per-type frame cap still bounds allocation: a
        // ClipboardSet frame may not exceed 256 KiB on the wire.
        assert_eq!(max_frame_size_for(FRAME_CLIPBOARD_SET), 256 * 1024);
        assert_eq!(max_frame_size_for(FRAME_CLIPBOARD_SYNC_START), 64 * 1024);
        assert_eq!(max_frame_size_for(FRAME_CLIPBOARD_SYNC_STATE), 64 * 1024);
    }

    #[test]
    fn clipboard_debug_never_prints_text() {
        let frame = Frame::ClipboardSet {
            session_id: 7,
            data: b"hunter2-secret".to_vec(),
        };
        let dbg = format!("{:?}", frame);
        assert!(!dbg.contains("hunter2"), "debug leaked text: {}", dbg);
        assert!(dbg.contains("data_len: 14"), "debug: {}", dbg);
    }
    #[test]
    fn p2p_signalling_round_trip_and_redacted_debug() {
        let candidates = vec![
            "192.168.1.5:5000".to_string(),
            "203.0.113.9:5000".to_string(),
        ];
        match round_trip(&Frame::P2pRequest {
            request_id: 7,
            client_id: 3,
            public_key: [4u8; 32],
            candidates: candidates.clone(),
        }) {
            Frame::P2pRequest {
                request_id,
                client_id,
                public_key,
                candidates: c2,
            } => {
                assert_eq!((request_id, client_id), (7, 3));
                assert_eq!(public_key, [4u8; 32]);
                assert_eq!(c2, candidates);
            }
            other => panic!("wrong frame: {:?}", other),
        }
        let offer = Frame::P2pOffer {
            session_id: [1u8; 16],
            token: [0xABu8; 32],
            ttl_secs: 30,
            public_key: [5u8; 32],
            candidates: candidates.clone(),
        };
        match round_trip(&offer) {
            Frame::P2pOffer {
                session_id,
                token,
                ttl_secs,
                public_key,
                candidates: c2,
            } => {
                assert_eq!(session_id, [1u8; 16]);
                assert_eq!(token, [0xABu8; 32]);
                assert_eq!(ttl_secs, 30);
                assert_eq!(public_key, [5u8; 32]);
                assert_eq!(c2, candidates);
            }
            other => panic!("wrong frame: {:?}", other),
        }
        // The punch token never appears in Debug output.
        let dbg = format!("{:?}", offer);
        assert!(!dbg.contains("171"), "debug leaked token bytes: {}", dbg);
        match round_trip(&Frame::P2pAnswer {
            session_id: [1u8; 16],
            request_id: 9,
            ok: false,
            token: [0u8; 32],
            public_key: [0u8; 32],
            candidates: Vec::new(),
            message: "p2p not enabled".to_string(),
        }) {
            Frame::P2pAnswer {
                ok,
                candidates: c2,
                message,
                ..
            } => {
                assert!(!ok);
                assert!(c2.is_empty());
                assert_eq!(message, "p2p not enabled");
            }
            other => panic!("wrong frame: {:?}", other),
        }
        assert_eq!(max_frame_size_for(FRAME_P2P_REQUEST), 64 * 1024);
        assert_eq!(max_frame_size_for(FRAME_P2P_OFFER), 64 * 1024);
        assert_eq!(max_frame_size_for(FRAME_P2P_ANSWER), 64 * 1024);
    }
}
