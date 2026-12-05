// 元启深空 (yuanqi-shenkong) — Android client: wire protocol.
//
// Original code written for this project. It implements the frame protocol
// documented in the Rust core's src/protocol.rs (length-prefixed frames:
// u32 big-endian length, u8 frame type, payload). Field order and integer
// sizes below mirror the Rust encoder/decoder exactly, so frames produced
// here are byte-identical to frames produced by the Rust core.
//
// This file has no Android dependency: it compiles on a plain JVM, which
// is how it is tested (see android/README.md).

package dev.yuanqi.core

import java.io.DataInputStream
import java.io.EOFException
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.nio.charset.StandardCharsets

/** Maximum allowed frame payload (type byte + payload), in bytes. */
const val MAX_FRAME_SIZE = 16 * 1024 * 1024

/** How many bytes of stream data go into a single StreamData frame. */
const val DATA_CHUNK_SIZE = 32 * 1024

// Frame types: 0x01-0x0F tunnel + auth, 0x10-0x1F remote shell,
// 0x20-0x2F file access, 0x30-0x3F remote desktop,
// 0x40-0x4F tunnel breadth (UDP forwards, domain routing),
// 0x50-0x5F clipboard text sync (opt-in at both ends, default off;
// old peers ignore these frames and stay connected),
// 0x60-0x6F P2P direct-link signalling (same opt-in rule).
const val FRAME_AUTH_REQUEST = 0x01
const val FRAME_AUTH_RESPONSE = 0x02
const val FRAME_REGISTER_FORWARD = 0x03
const val FRAME_FORWARD_ACK = 0x04
const val FRAME_OPEN_STREAM = 0x05
const val FRAME_STREAM_DATA = 0x06
const val FRAME_STREAM_CLOSE = 0x07
const val FRAME_PING = 0x08
const val FRAME_PONG = 0x09
const val FRAME_CLIENT_HELLO = 0x0A
const val FRAME_OPERATOR_HELLO = 0x0B
const val FRAME_LIST_CLIENTS = 0x0C
const val FRAME_CLIENTS_LIST = 0x0D
const val FRAME_STREAM_CLOSE_WRITE = 0x0E
const val FRAME_SERVER_READY = 0x0F
const val FRAME_SHELL_RUN = 0x10
const val FRAME_SHELL_OUTPUT = 0x11
const val FRAME_SHELL_EXIT = 0x12
const val FRAME_FILE_LIST = 0x20
const val FRAME_FILE_LIST_RESULT = 0x21
const val FRAME_FILE_GET = 0x22
const val FRAME_FILE_GET_META = 0x23
const val FRAME_FILE_DATA = 0x24
const val FRAME_FILE_DATA_END = 0x25
const val FRAME_FILE_PUT = 0x26
const val FRAME_FILE_PUT_ACK = 0x27
const val FRAME_FILE_RESULT = 0x28
const val FRAME_DESKTOP_START = 0x30
const val FRAME_DESKTOP_START_ACK = 0x31
const val FRAME_DESKTOP_FRAME = 0x32
const val FRAME_DESKTOP_INPUT = 0x33
const val FRAME_DESKTOP_STOP = 0x34
/** Operator -> client: diff decoder lost sync; next frame a keyframe. */
const val FRAME_DESKTOP_KEYFRAME_REQUEST = 0x35
/** Operator -> client: list the client's displays (multi-monitor). */
const val FRAME_DESKTOP_MONITORS_REQUEST = 0x36
/** Client -> operator: the display list, or a refusal. */
const val FRAME_DESKTOP_MONITORS = 0x37
/** Operator -> client: show one display, or all stitched. */
const val FRAME_DESKTOP_SELECT_MONITOR = 0x38
/** Client -> operator: selection applied/refused + new canvas size. */
const val FRAME_DESKTOP_SELECT_MONITOR_ACK = 0x39
/** Client -> operator: remote cursor position in frame coordinates. */
const val FRAME_DESKTOP_CURSOR = 0x3A

/** Monitor selection byte: all displays stitched (the default). */
const val MONITOR_ALL = 0xFF
/** Most displays one DesktopMonitors frame may carry. */
const val MAX_MONITORS = 16
/** Most clients one ClientsList frame may carry. */
const val MAX_CLIENTS_LIST = 4096
/** Most entries one FileListResult frame may carry (mirrors the
 *  Rust client's MAX_LIST_ENTRIES). */
const val MAX_FILE_LIST_ENTRIES = 4096
const val FRAME_REGISTER_UDP_FORWARD = 0x40
const val FRAME_UDP_FORWARD_ACK = 0x41
const val FRAME_UDP_PACKET = 0x42
const val FRAME_UDP_SESSION_CLOSE = 0x43
const val FRAME_REGISTER_DOMAIN = 0x44
const val FRAME_DOMAIN_ACK = 0x45
const val FRAME_OPEN_DOMAIN_STREAM = 0x46
const val FRAME_UNREGISTER_FORWARD = 0x47
const val FRAME_UNREGISTER_ACK = 0x48
const val FRAME_FORWARD_REMOVED = 0x49
/** Operator -> server: start clipboard text sync with a client. */
const val FRAME_CLIPBOARD_SYNC_START = 0x50
/** Sync state / acknowledgement / notice; enabled=false stops. */
const val FRAME_CLIPBOARD_SYNC_STATE = 0x51
/** One clipboard text (raw UTF-8 bytes, capped by MAX_CLIPBOARD_TEXT). */
const val FRAME_CLIPBOARD_SET = 0x52
/** Operator -> server: coordinate a P2P direct link to a client. */
const val FRAME_P2P_REQUEST = 0x60
/** Server -> client: one-time session/token + operator candidates/key. */
const val FRAME_P2P_OFFER = 0x61
/** Client -> server -> operator: answer (candidates/key or refusal). */
const val FRAME_P2P_ANSWER = 0x62

/** Largest clipboard text synced, in UTF-8 bytes (64 KiB). */
const val MAX_CLIPBOARD_TEXT = 64 * 1024

/** Largest UDP datagram relayed through a UDP forward (32 KiB). */
const val MAX_UDP_PACKET_SIZE = 32 * 1024

/** Which kind of forward a frame refers to. Wire values mirror Rust. */
enum class ForwardKind(val wire: Int) {
    TCP(0), UDP(1), HTTP_DOMAIN(2), HTTPS_DOMAIN(3);

    companion object {
        @Throws(IOException::class)
        fun fromWire(v: Int): ForwardKind =
            values().firstOrNull { it.wire == v }
                ?: throw IOException("invalid forward kind $v")
    }
}

/** Desktop frame format byte: 0 = PNG, 1 = JPEG, 2 = lossless diff. */
const val DESKTOP_FORMAT_PNG = 0
const val DESKTOP_FORMAT_JPEG = 1
const val DESKTOP_FORMAT_DIFF = 2

/** Desktop input event kinds. */
const val DESKTOP_INPUT_MOUSE_MOVE = 0
const val DESKTOP_INPUT_MOUSE_BUTTON = 1
const val DESKTOP_INPUT_KEY = 2

/** One connected tunnel client, as shown to an operator. */
data class ClientInfo(val id: Int, val name: String, val peer: String)

/**
 * One display attached to a client. [x]/[y] are its top-left
 * corner in virtual-desktop coordinates (can be negative);
 * [index] is the handle a DesktopSelectMonitor frame uses.
 */
data class MonitorInfo(
    val index: Int,
    val name: String,
    val x: Int,
    val y: Int,
    val width: Int,
    val height: Int,
    val primary: Boolean
)

/** One directory entry returned by a file listing. */
data class FileEntry(
    val name: String,
    val isDir: Boolean,
    val size: Long,
    /** Last-modified time, seconds since the Unix epoch (0 if unknown). */
    val modified: Long
)

/** A single protocol frame. Mirrors the Rust `Frame` enum field for field. */
sealed class Frame {
    data class AuthRequest(val token: String) : Frame()
    data class AuthResponse(val ok: Boolean, val message: String) : Frame()
    data class RegisterForward(val remotePort: Int, val localHost: String, val localPort: Int) : Frame()
    data class ForwardAck(val remotePort: Int, val ok: Boolean, val message: String) : Frame()
    data class OpenStream(val streamId: Int, val remotePort: Int) : Frame()
    data class StreamData(val streamId: Int, val data: ByteArray) : Frame()
    data class StreamClose(val streamId: Int) : Frame()
    /** Half-close: sender will send no more StreamData for this stream. */
    data class StreamCloseWrite(val streamId: Int) : Frame()
    /**
     * Server -> client, pre-auth (ALPN "yuanqi-shenkong/2" only): the
     * server finished its side of the handshake, including client
     * certificate (mTLS) verification. [clientCertSha256] is the
     * SHA-256 of the verified client leaf, or null when no client
     * certificate was presented/required. The client must wait for
     * this frame before sending its auth token.
     */
    data class ServerReady(val mtlsRequired: Boolean, val clientCertSha256: ByteArray?) : Frame()
    object Ping : Frame()
    object Pong : Frame()
    data class ClientHello(val name: String) : Frame()
    object OperatorHello : Frame()
    object ListClients : Frame()
    data class ClientsList(val clients: List<ClientInfo>) : Frame()
    data class ShellRun(val sessionId: Int, val clientId: Int, val shell: String, val command: String, val timeoutSecs: Int) : Frame()
    data class ShellOutput(val sessionId: Int, val stream: Int, val data: ByteArray) : Frame()
    data class ShellExit(val sessionId: Int, val code: Int, val message: String) : Frame()
    data class FileList(val requestId: Int, val clientId: Int, val path: String) : Frame()
    data class FileListResult(val requestId: Int, val ok: Boolean, val message: String, val entries: List<FileEntry>) : Frame()
    data class FileGet(val requestId: Int, val clientId: Int, val path: String) : Frame()
    data class FileGetMeta(val requestId: Int, val ok: Boolean, val message: String, val size: Long, val sha256: ByteArray) : Frame()
    data class FileData(val requestId: Int, val data: ByteArray) : Frame()
    data class FileDataEnd(val requestId: Int) : Frame()
    data class FilePut(val requestId: Int, val clientId: Int, val path: String, val size: Long, val sha256: ByteArray) : Frame()
    data class FilePutAck(val requestId: Int, val ok: Boolean, val message: String) : Frame()
    data class FileResult(val requestId: Int, val ok: Boolean, val message: String) : Frame()
    data class DesktopStart(val sessionId: Int, val clientId: Int, val fps: Int, val quality: Int, val format: Int) : Frame()
    data class DesktopStartAck(val sessionId: Int, val ok: Boolean, val message: String, val width: Int, val height: Int) : Frame()
    data class DesktopFrame(val sessionId: Int, val seq: Int, val width: Int, val height: Int, val format: Int, val data: ByteArray) : Frame()
    data class DesktopInput(val sessionId: Int, val kind: Int, val x: Int, val y: Int, val key: Int, val pressed: Int) : Frame()
    data class DesktopStop(val sessionId: Int) : Frame()
    data class DesktopKeyframeRequest(val sessionId: Int, val lastGoodSeq: Int) : Frame()
    data class DesktopMonitorsRequest(val requestId: Int, val clientId: Int) : Frame()
    data class DesktopMonitors(
        val requestId: Int, val ok: Boolean, val message: String,
        val monitors: List<MonitorInfo>
    ) : Frame()
    /** [monitor]: MONITOR_ALL, or a MonitorInfo index. */
    data class DesktopSelectMonitor(val sessionId: Int, val monitor: Int) : Frame()
    data class DesktopSelectMonitorAck(
        val sessionId: Int, val ok: Boolean, val message: String,
        val monitor: Int, val width: Int, val height: Int
    ) : Frame()
    /** Remote cursor position (frame coords); capture excludes the sprite. */
    data class DesktopCursor(
        val sessionId: Int, val x: Int, val y: Int, val visible: Boolean
    ) : Frame()
    data class RegisterUdpForward(val remotePort: Int, val localHost: String, val localPort: Int) : Frame()
    data class UdpForwardAck(val remotePort: Int, val ok: Boolean, val message: String) : Frame()
    /** One UDP datagram for [sessionId] on the forward [remotePort]. */
    data class UdpPacket(val sessionId: Int, val remotePort: Int, val data: ByteArray) : Frame()
    data class UdpSessionClose(val sessionId: Int) : Frame()
    /** Claim [domain] for HTTP/HTTPS gateway routing (kind says which). */
    data class RegisterDomain(val kind: ForwardKind, val domain: String, val localHost: String, val localPort: Int) : Frame()
    data class DomainAck(val kind: ForwardKind, val domain: String, val ok: Boolean, val message: String) : Frame()
    /** Gateway connection for [domain]; dial its local service. */
    data class OpenDomainStream(val streamId: Int, val kind: ForwardKind, val domain: String) : Frame()
    data class UnregisterForward(val kind: ForwardKind, val remotePort: Int, val domain: String) : Frame()
    data class UnregisterAck(val kind: ForwardKind, val remotePort: Int, val domain: String, val ok: Boolean, val message: String) : Frame()
    /** Server removed this forward (e.g. allowlist tightened); session stays up. */
    data class ForwardRemoved(val kind: ForwardKind, val remotePort: Int, val domain: String, val message: String) : Frame()
    data class ClipboardSyncStart(val sessionId: Int, val clientId: Int) : Frame()
    data class ClipboardSyncState(
        val sessionId: Int, val enabled: Boolean, val message: String
    ) : Frame()
    // Raw bytes, not String: the receiver validates UTF-8 and the
    // size cap itself so a bad payload is dropped with a notice
    // instead of breaking the connection. Never log the content.
    data class ClipboardSet(val sessionId: Int, val data: ByteArray) : Frame()
    /**
     * P2P signalling. [publicKey] is an ephemeral X25519 key;
     * [candidates] are "ip:port" UDP addresses. The token/session
     * pair is one-time and short-lived; never log token or keys.
     */
    data class P2pRequest(
        val requestId: Int, val clientId: Int,
        val publicKey: ByteArray, val candidates: List<String>
    ) : Frame() {
        override fun toString(): String =
            "P2pRequest(requestId=$requestId, clientId=$clientId, candidates=${candidates.size})"
    }
    data class P2pOffer(
        val sessionId: ByteArray, val token: ByteArray, val ttlSecs: Int,
        val publicKey: ByteArray, val candidates: List<String>
    ) : Frame() {
        override fun toString(): String =
            "P2pOffer(ttlSecs=$ttlSecs, candidates=${candidates.size})"
    }
    data class P2pAnswer(
        val sessionId: ByteArray, val requestId: Int, val ok: Boolean,
        val token: ByteArray, val publicKey: ByteArray,
        val candidates: List<String>, val message: String
    ) : Frame() {
        override fun toString(): String =
            "P2pAnswer(ok=$ok, candidates=${candidates.size}, messageLen=${message.length})"
    }
    /** A frame type this build does not know yet; kept, not an error. */
    data class Unknown(val type: Int, val payload: ByteArray) : Frame()
}

/** Length-prefixed frame codec. All integers big-endian, as in the Rust core. */
object FrameCodec {

    /** Serialize one frame (without the 4-byte length prefix). */
    fun encode(frame: Frame): ByteArray {
        val out = FrameWriter()
        when (frame) {
            is Frame.AuthRequest -> {
                out.u8(FRAME_AUTH_REQUEST)
                out.raw(frame.token.toByteArray(StandardCharsets.UTF_8))
            }
            is Frame.AuthResponse -> {
                out.u8(FRAME_AUTH_RESPONSE)
                out.u8(if (frame.ok) 1 else 0)
                out.raw(frame.message.toByteArray(StandardCharsets.UTF_8))
            }
            is Frame.RegisterForward -> {
                out.u8(FRAME_REGISTER_FORWARD)
                out.u16(frame.remotePort)
                out.u16(frame.localPort)
                out.raw(frame.localHost.toByteArray(StandardCharsets.UTF_8))
            }
            is Frame.ForwardAck -> {
                out.u8(FRAME_FORWARD_ACK)
                out.u16(frame.remotePort)
                out.u8(if (frame.ok) 1 else 0)
                out.raw(frame.message.toByteArray(StandardCharsets.UTF_8))
            }
            is Frame.OpenStream -> {
                out.u8(FRAME_OPEN_STREAM)
                out.u32(frame.streamId)
                out.u16(frame.remotePort)
            }
            is Frame.StreamData -> {
                out.u8(FRAME_STREAM_DATA)
                out.u32(frame.streamId)
                out.raw(frame.data)
            }
            is Frame.StreamClose -> {
                out.u8(FRAME_STREAM_CLOSE)
                out.u32(frame.streamId)
            }
            is Frame.StreamCloseWrite -> {
                out.u8(FRAME_STREAM_CLOSE_WRITE)
                out.u32(frame.streamId)
            }
            is Frame.ServerReady -> {
                out.u8(FRAME_SERVER_READY)
                var flags = 0
                if (frame.mtlsRequired) flags = flags or 0x01
                if (frame.clientCertSha256 != null) flags = flags or 0x02
                out.u8(flags)
                frame.clientCertSha256?.let { out.raw(it) }
            }
            is Frame.Ping -> out.u8(FRAME_PING)
            is Frame.Pong -> out.u8(FRAME_PONG)
            is Frame.ClientHello -> {
                out.u8(FRAME_CLIENT_HELLO)
                out.str(frame.name)
            }
            is Frame.OperatorHello -> out.u8(FRAME_OPERATOR_HELLO)
            is Frame.ListClients -> out.u8(FRAME_LIST_CLIENTS)
            is Frame.ClientsList -> {
                out.u8(FRAME_CLIENTS_LIST)
                out.u32(frame.clients.size)
                for (c in frame.clients) {
                    out.u32(c.id)
                    out.str(c.name)
                    out.str(c.peer)
                }
            }
            is Frame.ShellRun -> {
                out.u8(FRAME_SHELL_RUN)
                out.u32(frame.sessionId)
                out.u32(frame.clientId)
                out.str(frame.shell)
                out.str(frame.command)
                out.u32(frame.timeoutSecs)
            }
            is Frame.ShellOutput -> {
                out.u8(FRAME_SHELL_OUTPUT)
                out.u32(frame.sessionId)
                out.u8(frame.stream)
                out.raw(frame.data)
            }
            is Frame.ShellExit -> {
                out.u8(FRAME_SHELL_EXIT)
                out.u32(frame.sessionId)
                out.i32(frame.code)
                out.raw(frame.message.toByteArray(StandardCharsets.UTF_8))
            }
            is Frame.FileList -> {
                out.u8(FRAME_FILE_LIST)
                out.u32(frame.requestId)
                out.u32(frame.clientId)
                out.str(frame.path)
            }
            is Frame.FileListResult -> {
                out.u8(FRAME_FILE_LIST_RESULT)
                out.u32(frame.requestId)
                out.u8(if (frame.ok) 1 else 0)
                out.str(frame.message)
                out.u32(frame.entries.size)
                for (e in frame.entries) {
                    out.str(e.name)
                    out.u8(if (e.isDir) 1 else 0)
                    out.u64(e.size)
                    out.u64(e.modified)
                }
            }
            is Frame.FileGet -> {
                out.u8(FRAME_FILE_GET)
                out.u32(frame.requestId)
                out.u32(frame.clientId)
                out.str(frame.path)
            }
            is Frame.FileGetMeta -> {
                out.u8(FRAME_FILE_GET_META)
                out.u32(frame.requestId)
                out.u8(if (frame.ok) 1 else 0)
                out.str(frame.message)
                out.u64(frame.size)
                out.raw(frame.sha256)
            }
            is Frame.FileData -> {
                out.u8(FRAME_FILE_DATA)
                out.u32(frame.requestId)
                out.raw(frame.data)
            }
            is Frame.FileDataEnd -> {
                out.u8(FRAME_FILE_DATA_END)
                out.u32(frame.requestId)
            }
            is Frame.FilePut -> {
                out.u8(FRAME_FILE_PUT)
                out.u32(frame.requestId)
                out.u32(frame.clientId)
                out.str(frame.path)
                out.u64(frame.size)
                out.raw(frame.sha256)
            }
            is Frame.FilePutAck -> {
                out.u8(FRAME_FILE_PUT_ACK)
                out.u32(frame.requestId)
                out.u8(if (frame.ok) 1 else 0)
                out.raw(frame.message.toByteArray(StandardCharsets.UTF_8))
            }
            is Frame.FileResult -> {
                out.u8(FRAME_FILE_RESULT)
                out.u32(frame.requestId)
                out.u8(if (frame.ok) 1 else 0)
                out.raw(frame.message.toByteArray(StandardCharsets.UTF_8))
            }
            is Frame.DesktopStart -> {
                out.u8(FRAME_DESKTOP_START)
                out.u32(frame.sessionId)
                out.u32(frame.clientId)
                out.u8(frame.fps)
                out.u8(frame.quality)
                out.u8(frame.format)
            }
            is Frame.DesktopStartAck -> {
                out.u8(FRAME_DESKTOP_START_ACK)
                out.u32(frame.sessionId)
                out.u8(if (frame.ok) 1 else 0)
                out.str(frame.message)
                out.u32(frame.width)
                out.u32(frame.height)
            }
            is Frame.DesktopFrame -> {
                out.u8(FRAME_DESKTOP_FRAME)
                out.u32(frame.sessionId)
                out.u32(frame.seq)
                out.u16(frame.width)
                out.u16(frame.height)
                out.u8(frame.format)
                out.raw(frame.data)
            }
            is Frame.DesktopInput -> {
                out.u8(FRAME_DESKTOP_INPUT)
                out.u32(frame.sessionId)
                out.u8(frame.kind)
                out.u16(frame.x)
                out.u16(frame.y)
                out.u32(frame.key)
                out.u8(frame.pressed)
            }
            is Frame.DesktopStop -> {
                out.u8(FRAME_DESKTOP_STOP)
                out.u32(frame.sessionId)
            }
            is Frame.DesktopKeyframeRequest -> {
                out.u8(FRAME_DESKTOP_KEYFRAME_REQUEST)
                out.u32(frame.sessionId)
                out.u32(frame.lastGoodSeq)
            }
            is Frame.DesktopMonitorsRequest -> {
                out.u8(FRAME_DESKTOP_MONITORS_REQUEST)
                out.u32(frame.requestId)
                out.u32(frame.clientId)
            }
            is Frame.DesktopMonitors -> {
                if (frame.monitors.size > MAX_MONITORS) {
                    throw IOException("too many monitors")
                }
                out.u8(FRAME_DESKTOP_MONITORS)
                out.u32(frame.requestId)
                out.u8(if (frame.ok) 1 else 0)
                out.str(frame.message)
                out.u32(frame.monitors.size)
                for (m in frame.monitors) {
                    out.u8(m.index)
                    out.str(m.name)
                    out.i32(m.x)
                    out.i32(m.y)
                    out.u32(m.width)
                    out.u32(m.height)
                    out.u8(if (m.primary) 1 else 0)
                }
            }
            is Frame.DesktopSelectMonitor -> {
                out.u8(FRAME_DESKTOP_SELECT_MONITOR)
                out.u32(frame.sessionId)
                out.u8(frame.monitor)
            }
            is Frame.DesktopSelectMonitorAck -> {
                out.u8(FRAME_DESKTOP_SELECT_MONITOR_ACK)
                out.u32(frame.sessionId)
                out.u8(if (frame.ok) 1 else 0)
                out.str(frame.message)
                out.u8(frame.monitor)
                out.u32(frame.width)
                out.u32(frame.height)
            }
            is Frame.DesktopCursor -> {
                out.u8(FRAME_DESKTOP_CURSOR)
                out.u32(frame.sessionId)
                out.u16(frame.x)
                out.u16(frame.y)
                out.u8(if (frame.visible) 1 else 0)
            }
            is Frame.RegisterUdpForward -> {
                out.u8(FRAME_REGISTER_UDP_FORWARD)
                out.u16(frame.remotePort)
                out.u16(frame.localPort)
                out.raw(frame.localHost.toByteArray(StandardCharsets.UTF_8))
            }
            is Frame.UdpForwardAck -> {
                out.u8(FRAME_UDP_FORWARD_ACK)
                out.u16(frame.remotePort)
                out.u8(if (frame.ok) 1 else 0)
                out.raw(frame.message.toByteArray(StandardCharsets.UTF_8))
            }
            is Frame.UdpPacket -> {
                out.u8(FRAME_UDP_PACKET)
                out.u32(frame.sessionId)
                out.u16(frame.remotePort)
                out.raw(frame.data)
            }
            is Frame.UdpSessionClose -> {
                out.u8(FRAME_UDP_SESSION_CLOSE)
                out.u32(frame.sessionId)
            }
            is Frame.RegisterDomain -> {
                out.u8(FRAME_REGISTER_DOMAIN)
                out.u8(frame.kind.wire)
                out.u16(frame.localPort)
                out.str(frame.domain)
                out.raw(frame.localHost.toByteArray(StandardCharsets.UTF_8))
            }
            is Frame.DomainAck -> {
                out.u8(FRAME_DOMAIN_ACK)
                out.u8(frame.kind.wire)
                out.u8(if (frame.ok) 1 else 0)
                out.str(frame.domain)
                out.raw(frame.message.toByteArray(StandardCharsets.UTF_8))
            }
            is Frame.OpenDomainStream -> {
                out.u8(FRAME_OPEN_DOMAIN_STREAM)
                out.u32(frame.streamId)
                out.u8(frame.kind.wire)
                out.raw(frame.domain.toByteArray(StandardCharsets.UTF_8))
            }
            is Frame.UnregisterForward -> {
                out.u8(FRAME_UNREGISTER_FORWARD)
                out.u8(frame.kind.wire)
                out.u16(frame.remotePort)
                out.raw(frame.domain.toByteArray(StandardCharsets.UTF_8))
            }
            is Frame.UnregisterAck -> {
                out.u8(FRAME_UNREGISTER_ACK)
                out.u8(frame.kind.wire)
                out.u16(frame.remotePort)
                out.u8(if (frame.ok) 1 else 0)
                out.str(frame.domain)
                out.raw(frame.message.toByteArray(StandardCharsets.UTF_8))
            }
            is Frame.ForwardRemoved -> {
                out.u8(FRAME_FORWARD_REMOVED)
                out.u8(frame.kind.wire)
                out.u16(frame.remotePort)
                out.str(frame.domain)
                out.raw(frame.message.toByteArray(StandardCharsets.UTF_8))
            }
            is Frame.ClipboardSyncStart -> {
                out.u8(FRAME_CLIPBOARD_SYNC_START)
                out.u32(frame.sessionId)
                out.u32(frame.clientId)
            }
            is Frame.ClipboardSyncState -> {
                out.u8(FRAME_CLIPBOARD_SYNC_STATE)
                out.u32(frame.sessionId)
                out.u8(if (frame.enabled) 1 else 0)
                out.str(frame.message)
            }
            is Frame.ClipboardSet -> {
                out.u8(FRAME_CLIPBOARD_SET)
                out.u32(frame.sessionId)
                out.raw(frame.data)
            }
            is Frame.P2pRequest -> {
                out.u8(FRAME_P2P_REQUEST)
                out.u32(frame.requestId)
                out.u32(frame.clientId)
                out.raw(frame.publicKey)
                out.candidates(frame.candidates)
            }
            is Frame.P2pOffer -> {
                out.u8(FRAME_P2P_OFFER)
                out.raw(frame.sessionId)
                out.raw(frame.token)
                out.u32(frame.ttlSecs)
                out.raw(frame.publicKey)
                out.candidates(frame.candidates)
            }
            is Frame.P2pAnswer -> {
                out.u8(FRAME_P2P_ANSWER)
                out.raw(frame.sessionId)
                out.u32(frame.requestId)
                out.u8(if (frame.ok) 1 else 0)
                out.raw(frame.token)
                out.raw(frame.publicKey)
                out.candidates(frame.candidates)
                out.raw(frame.message.toByteArray(StandardCharsets.UTF_8))
            }
            is Frame.Unknown -> {
                out.u8(frame.type)
                out.raw(frame.payload)
            }
        }
        return out.toByteArray()
    }

    /** Parse one frame from its payload (type byte + fields). */
    @Throws(IOException::class)
    fun decode(payload: ByteArray): Frame {
        if (payload.isEmpty()) throw IOException("empty frame")
        val r = FrameReader(payload)
        val ty = r.u8()
        return when (ty) {
            FRAME_AUTH_REQUEST -> Frame.AuthRequest(r.restString())
            FRAME_AUTH_RESPONSE -> {
                val ok = r.u8() != 0
                Frame.AuthResponse(ok, r.restString())
            }
            FRAME_REGISTER_FORWARD -> {
                val remotePort = r.u16()
                val localPort = r.u16()
                Frame.RegisterForward(remotePort, r.restString(), localPort)
            }
            FRAME_FORWARD_ACK -> {
                val remotePort = r.u16()
                val ok = r.u8() != 0
                Frame.ForwardAck(remotePort, ok, r.restString())
            }
            FRAME_OPEN_STREAM -> Frame.OpenStream(r.u32(), r.u16())
            FRAME_STREAM_DATA -> {
                val id = r.u32()
                Frame.StreamData(id, r.restBytes())
            }
            FRAME_STREAM_CLOSE -> Frame.StreamClose(r.u32())
            FRAME_STREAM_CLOSE_WRITE -> Frame.StreamCloseWrite(r.u32())
            FRAME_SERVER_READY -> {
                val flags = r.u8()
                if (flags and 0x03.inv() != 0) {
                    throw IOException("unknown ServerReady flags")
                }
                val hash = if (flags and 0x02 != 0) r.bytes(32) else null
                if (r.restBytes().isNotEmpty()) {
                    throw IOException("trailing bytes in ServerReady frame")
                }
                Frame.ServerReady(flags and 0x01 != 0, hash)
            }
            FRAME_PING -> Frame.Ping
            FRAME_PONG -> Frame.Pong
            FRAME_CLIENT_HELLO -> Frame.ClientHello(r.str())
            FRAME_OPERATOR_HELLO -> Frame.OperatorHello
            FRAME_LIST_CLIENTS -> Frame.ListClients
            FRAME_CLIENTS_LIST -> {
                // u32 read as signed Int: a hostile count with the
                // top bit set is negative here and must be rejected
                // as IOException, not crash repeat() / the read loop.
                val count = r.u32()
                if (count < 0 || count > MAX_CLIENTS_LIST) {
                    throw IOException("clients list too large")
                }
                val clients = ArrayList<ClientInfo>(count)
                repeat(count) {
                    clients.add(ClientInfo(r.u32(), r.str(), r.str()))
                }
                Frame.ClientsList(clients)
            }
            FRAME_SHELL_RUN -> Frame.ShellRun(r.u32(), r.u32(), r.str(), r.str(), r.u32())
            FRAME_SHELL_OUTPUT -> {
                val sessionId = r.u32()
                val stream = r.u8()
                Frame.ShellOutput(sessionId, stream, r.restBytes())
            }
            FRAME_SHELL_EXIT -> {
                val sessionId = r.u32()
                val code = r.i32()
                Frame.ShellExit(sessionId, code, r.restString())
            }
            FRAME_FILE_LIST -> Frame.FileList(r.u32(), r.u32(), r.str())
            FRAME_FILE_LIST_RESULT -> {
                val requestId = r.u32()
                val ok = r.u8() != 0
                val message = r.str()
                val count = r.u32()
                if (count < 0 || count > MAX_FILE_LIST_ENTRIES) {
                    throw IOException("file list too large")
                }
                val entries = ArrayList<FileEntry>(count)
                repeat(count) {
                    entries.add(FileEntry(r.str(), r.u8() != 0, r.u64(), r.u64()))
                }
                Frame.FileListResult(requestId, ok, message, entries)
            }
            FRAME_FILE_GET -> Frame.FileGet(r.u32(), r.u32(), r.str())
            FRAME_FILE_GET_META -> {
                val requestId = r.u32()
                val ok = r.u8() != 0
                val message = r.str()
                val size = r.u64()
                val sha256 = r.bytes(32)
                Frame.FileGetMeta(requestId, ok, message, size, sha256)
            }
            FRAME_FILE_DATA -> Frame.FileData(r.u32(), r.restBytes())
            FRAME_FILE_DATA_END -> Frame.FileDataEnd(r.u32())
            FRAME_FILE_PUT -> {
                val requestId = r.u32()
                val clientId = r.u32()
                val path = r.str()
                val size = r.u64()
                val sha256 = r.bytes(32)
                Frame.FilePut(requestId, clientId, path, size, sha256)
            }
            FRAME_FILE_PUT_ACK -> {
                val requestId = r.u32()
                val ok = r.u8() != 0
                Frame.FilePutAck(requestId, ok, r.restString())
            }
            FRAME_FILE_RESULT -> {
                val requestId = r.u32()
                val ok = r.u8() != 0
                Frame.FileResult(requestId, ok, r.restString())
            }
            FRAME_DESKTOP_START -> Frame.DesktopStart(r.u32(), r.u32(), r.u8(), r.u8(), r.u8())
            FRAME_DESKTOP_START_ACK -> {
                val sessionId = r.u32()
                val ok = r.u8() != 0
                val message = r.str()
                Frame.DesktopStartAck(sessionId, ok, message, r.u32(), r.u32())
            }
            FRAME_DESKTOP_FRAME -> {
                val sessionId = r.u32()
                val seq = r.u32()
                val width = r.u16()
                val height = r.u16()
                val format = r.u8()
                Frame.DesktopFrame(sessionId, seq, width, height, format, r.restBytes())
            }
            FRAME_DESKTOP_INPUT -> Frame.DesktopInput(r.u32(), r.u8(), r.u16(), r.u16(), r.u32(), r.u8())
            FRAME_DESKTOP_STOP -> Frame.DesktopStop(r.u32())
            FRAME_DESKTOP_KEYFRAME_REQUEST -> {
                val sessionId = r.u32()
                val lastGoodSeq = r.u32()
                if (r.restBytes().isNotEmpty()) {
                    throw IOException("trailing bytes in DesktopKeyframeRequest frame")
                }
                Frame.DesktopKeyframeRequest(sessionId, lastGoodSeq)
            }
            FRAME_DESKTOP_MONITORS_REQUEST -> {
                val requestId = r.u32()
                val clientId = r.u32()
                if (r.restBytes().isNotEmpty()) {
                    throw IOException("trailing bytes in DesktopMonitorsRequest frame")
                }
                Frame.DesktopMonitorsRequest(requestId, clientId)
            }
            FRAME_DESKTOP_MONITORS -> {
                val requestId = r.u32()
                val ok = r.bool()
                val message = r.str()
                val count = r.u32()
                if (count < 0 || count > MAX_MONITORS) {
                    throw IOException("monitors list too large")
                }
                val monitors = ArrayList<MonitorInfo>()
                repeat(count) {
                    monitors.add(
                        MonitorInfo(
                            r.u8(), r.str(), r.i32(), r.i32(),
                            r.u32(), r.u32(), r.bool()
                        )
                    )
                }
                if (r.restBytes().isNotEmpty()) {
                    throw IOException("trailing bytes in DesktopMonitors frame")
                }
                Frame.DesktopMonitors(requestId, ok, message, monitors)
            }
            FRAME_DESKTOP_SELECT_MONITOR -> {
                val sessionId = r.u32()
                val monitor = r.u8()
                if (r.restBytes().isNotEmpty()) {
                    throw IOException("trailing bytes in DesktopSelectMonitor frame")
                }
                Frame.DesktopSelectMonitor(sessionId, monitor)
            }
            FRAME_DESKTOP_SELECT_MONITOR_ACK -> {
                val sessionId = r.u32()
                val ok = r.bool()
                val message = r.str()
                val monitor = r.u8()
                val width = r.u32()
                val height = r.u32()
                if (r.restBytes().isNotEmpty()) {
                    throw IOException("trailing bytes in DesktopSelectMonitorAck frame")
                }
                Frame.DesktopSelectMonitorAck(sessionId, ok, message, monitor, width, height)
            }
            FRAME_DESKTOP_CURSOR -> {
                val sessionId = r.u32()
                val x = r.u16()
                val y = r.u16()
                val visible = r.bool()
                if (r.restBytes().isNotEmpty()) {
                    throw IOException("trailing bytes in DesktopCursor frame")
                }
                Frame.DesktopCursor(sessionId, x, y, visible)
            }
            FRAME_REGISTER_UDP_FORWARD -> {
                val remotePort = r.u16()
                val localPort = r.u16()
                Frame.RegisterUdpForward(remotePort, r.restString(), localPort)
            }
            FRAME_UDP_FORWARD_ACK -> {
                val remotePort = r.u16()
                val ok = r.bool()
                Frame.UdpForwardAck(remotePort, ok, r.restString())
            }
            FRAME_UDP_PACKET -> {
                val sessionId = r.u32()
                val remotePort = r.u16()
                val data = r.restBytes()
                if (data.size > MAX_UDP_PACKET_SIZE) {
                    throw IOException("udp packet exceeds size cap")
                }
                Frame.UdpPacket(sessionId, remotePort, data)
            }
            FRAME_UDP_SESSION_CLOSE -> {
                val sessionId = r.u32()
                if (r.restBytes().isNotEmpty()) {
                    throw IOException("trailing bytes in UdpSessionClose frame")
                }
                Frame.UdpSessionClose(sessionId)
            }
            FRAME_REGISTER_DOMAIN -> {
                val kind = ForwardKind.fromWire(r.u8())
                val localPort = r.u16()
                val domain = r.str()
                Frame.RegisterDomain(kind, domain, r.restString(), localPort)
            }
            FRAME_DOMAIN_ACK -> {
                val kind = ForwardKind.fromWire(r.u8())
                val ok = r.bool()
                val domain = r.str()
                Frame.DomainAck(kind, domain, ok, r.restString())
            }
            FRAME_OPEN_DOMAIN_STREAM -> {
                val streamId = r.u32()
                val kind = ForwardKind.fromWire(r.u8())
                Frame.OpenDomainStream(streamId, kind, r.restString())
            }
            FRAME_UNREGISTER_FORWARD -> {
                val kind = ForwardKind.fromWire(r.u8())
                val remotePort = r.u16()
                Frame.UnregisterForward(kind, remotePort, r.restString())
            }
            FRAME_UNREGISTER_ACK -> {
                val kind = ForwardKind.fromWire(r.u8())
                val remotePort = r.u16()
                val ok = r.bool()
                val domain = r.str()
                Frame.UnregisterAck(kind, remotePort, domain, ok, r.restString())
            }
            FRAME_FORWARD_REMOVED -> {
                val kind = ForwardKind.fromWire(r.u8())
                val remotePort = r.u16()
                val domain = r.str()
                Frame.ForwardRemoved(kind, remotePort, domain, r.restString())
            }
            FRAME_CLIPBOARD_SYNC_START -> {
                val sessionId = r.u32()
                val clientId = r.u32()
                if (r.restBytes().isNotEmpty()) {
                    throw IOException("trailing bytes in ClipboardSyncStart frame")
                }
                Frame.ClipboardSyncStart(sessionId, clientId)
            }
            FRAME_CLIPBOARD_SYNC_STATE -> {
                val sessionId = r.u32()
                val enabled = r.bool()
                Frame.ClipboardSyncState(sessionId, enabled, r.str())
            }
            FRAME_CLIPBOARD_SET -> {
                val sessionId = r.u32()
                Frame.ClipboardSet(sessionId, r.restBytes())
            }
            FRAME_P2P_REQUEST -> {
                val requestId = r.u32()
                val clientId = r.u32()
                val publicKey = r.bytes(32)
                Frame.P2pRequest(requestId, clientId, publicKey, r.candidates())
            }
            FRAME_P2P_OFFER -> {
                val sessionId = r.bytes(16)
                val token = r.bytes(32)
                val ttlSecs = r.u32()
                val publicKey = r.bytes(32)
                Frame.P2pOffer(sessionId, token, ttlSecs, publicKey, r.candidates())
            }
            FRAME_P2P_ANSWER -> {
                val sessionId = r.bytes(16)
                val requestId = r.u32()
                val ok = r.bool()
                val token = r.bytes(32)
                val publicKey = r.bytes(32)
                val candidates = r.candidates()
                Frame.P2pAnswer(
                    sessionId, requestId, ok, token, publicKey,
                    candidates, r.restString()
                )
            }
            else -> Frame.Unknown(ty, r.restBytes())
        }
    }

    /**
     * Write one frame to [out] with its 4-byte big-endian length prefix.
     * Callers must synchronize writes if several threads share one stream.
     */
    @Throws(IOException::class)
    fun writeFrame(out: OutputStream, frame: Frame) {
        val payload = encode(frame)
        if (payload.size > MAX_FRAME_SIZE) throw IOException("frame too large")
        val len = payload.size
        out.write((len ushr 24) and 0xFF)
        out.write((len ushr 16) and 0xFF)
        out.write((len ushr 8) and 0xFF)
        out.write(len and 0xFF)
        out.write(payload)
        out.flush()
    }

    /**
     * Read one frame from [input]. Returns null on a clean EOF before any
     * byte of a frame. Any other failure (short read, oversize frame, bad
     * payload) throws IOException.
     */
    @Throws(IOException::class)
    fun readFrame(input: DataInputStream): Frame? {
        val lenBuf = ByteArray(4)
        try {
            input.readFully(lenBuf)
        } catch (e: EOFException) {
            return null
        }
        val len = ((lenBuf[0].toInt() and 0xFF) shl 24) or
            ((lenBuf[1].toInt() and 0xFF) shl 16) or
            ((lenBuf[2].toInt() and 0xFF) shl 8) or
            (lenBuf[3].toInt() and 0xFF)
        if (len <= 0 || len > MAX_FRAME_SIZE) {
            throw IOException("invalid frame length $len")
        }
        val payload = ByteArray(len)
        input.readFully(payload)
        return decode(payload)
    }
}

/** Big-endian frame field writer (grows a byte array). */
private class FrameWriter {
    private val buf = java.io.ByteArrayOutputStream()
    fun u8(v: Int) { buf.write(v and 0xFF) }
    fun u16(v: Int) { buf.write((v ushr 8) and 0xFF); buf.write(v and 0xFF) }
    fun u32(v: Int) {
        buf.write((v ushr 24) and 0xFF)
        buf.write((v ushr 16) and 0xFF)
        buf.write((v ushr 8) and 0xFF)
        buf.write(v and 0xFF)
    }
    fun i32(v: Int) = u32(v)
    fun u64(v: Long) {
        for (shift in 56 downTo 0 step 8) buf.write(((v ushr shift) and 0xFF).toInt())
    }
    /** Length-prefixed string (u16 length + UTF-8 bytes). */
    fun str(s: String) {
        val bytes = s.toByteArray(StandardCharsets.UTF_8)
        u16(bytes.size)
        buf.write(bytes)
    }
    fun raw(bytes: ByteArray) { buf.write(bytes) }
    /** Candidate list: count u8, then u16-prefixed strings (cap 16). */
    fun candidates(list: List<String>) {
        require(list.size <= 16) { "too many p2p candidates" }
        u8(list.size)
        for (c in list) str(c)
    }
    fun toByteArray(): ByteArray = buf.toByteArray()
}

/** Big-endian frame field reader over a byte array. */
private class FrameReader(private val src: ByteArray) {
    private var pos = 0
    private fun need(n: Int) {
        if (n < 0 || pos < 0 || pos > src.size - n) {
            throw IOException("short frame field")
        }
    }
    fun u8(): Int { need(1); return src[pos++].toInt() and 0xFF }
    /** Strict boolean byte: only 0 and 1 are valid, as in Rust. */
    fun bool(): Boolean = when (val v = u8()) {
        0 -> false
        1 -> true
        else -> throw IOException("invalid boolean byte $v")
    }
    fun u16(): Int { need(2); val v = ((src[pos].toInt() and 0xFF) shl 8) or (src[pos + 1].toInt() and 0xFF); pos += 2; return v }
    fun u32(): Int {
        need(4)
        val v = ((src[pos].toInt() and 0xFF) shl 24) or
            ((src[pos + 1].toInt() and 0xFF) shl 16) or
            ((src[pos + 2].toInt() and 0xFF) shl 8) or
            (src[pos + 3].toInt() and 0xFF)
        pos += 4
        return v
    }
    fun i32(): Int = u32()
    fun u64(): Long {
        need(8)
        var v = 0L
        repeat(8) { v = (v shl 8) or (src[pos++].toLong() and 0xFF) }
        return v
    }
    /** Length-prefixed string (u16 length + UTF-8 bytes). */
    fun str(): String {
        val len = u16()
        return String(bytes(len), StandardCharsets.UTF_8)
    }
    fun bytes(n: Int): ByteArray { need(n); val b = src.copyOfRange(pos, pos + n); pos += n; return b }
    fun restBytes(): ByteArray { val b = src.copyOfRange(pos, src.size); pos = src.size; return b }
    fun restString(): String = String(restBytes(), StandardCharsets.UTF_8)
    /** Candidate list: count u8, then u16-prefixed strings (cap 16). */
    fun candidates(): List<String> {
        val count = u8()
        if (count > 16) throw IOException("too many p2p candidates")
        return List(count) { str() }
    }
}
