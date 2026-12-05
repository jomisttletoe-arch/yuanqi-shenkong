// 元启深空 (yuanqi-shenkong) — Android client: operator.
//
// Original code written for this project. Mirrors the Rust core's
// src/operator.rs: connect to the server over TLS (see Tls.kt for the
// trust model; no plaintext fallback, and the operator token is only
// sent after trust is decided — a trust failure throws a clear
// TlsException from connect()), authenticate with the
// operator token (split from the client token, at least 32 chars),
// announce OperatorHello, then route requests to a chosen tunnel
// client — run a shell command, list a directory, download a file,
// upload a file, watch a desktop. Downloads and uploads are verified
// end to end with size + SHA-256, and a failed verification deletes the
// half-written file instead of leaving it in place.
//
// One persistent connection serves all operations: a background read
// thread dispatches frames to the request that is waiting for them
// (by request/session id) or to the live desktop listener.
//
// This file has no Android dependency: it compiles on a plain JVM.

package dev.yuanqi.core

import java.io.DataInputStream
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.net.Socket
import java.security.MessageDigest
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.atomic.AtomicInteger

/** Stream of shell output: 1 = stdout, 2 = stderr (mirrors the Rust core). */
const val SHELL_STREAM_STDOUT = 1
const val SHELL_STREAM_STDERR = 2

/**
 * The operator: this phone drives a connected tunnel client through the
 * server. Call [connect] once, then use the operations below; call
 * [disconnect] when done.
 *
 * Network work happens on background threads owned by this class.
 * Listener callbacks come from the read thread, so a UI caller must
 * post to its own main thread.
 */
class OperatorClient(
    private val serverHost: String,
    private val serverPort: Int,
    private val token: String,
    private val tlsOptions: TlsOptions = TlsOptions()
) {
    /** Shell output sink. */
    interface ShellListener {
        /** A chunk of output; [stream] is 1 (stdout) or 2 (stderr). */
        fun onOutput(stream: Int, text: String)
        /** The command finished; [code] is -1 when killed / timed out. */
        fun onExit(code: Int, message: String)
    }

    /** Live desktop session sink. */
    interface DesktopListener {
        /** The client answered DesktopStart. */
        fun onAck(ok: Boolean, message: String, width: Int, height: Int)
        /** One full screen frame; [format] is 0 (PNG) or 1 (JPEG). */
        fun onFrame(seq: Int, width: Int, height: Int, format: Int, data: ByteArray)
        /**
         * One reconstructed diff frame as packed RGB24 pixels
         * (format 2, lossless; see DiffDecoder). A discarded
         * delta never reaches here: the last good frame stays up
         * and a keyframe is requested instead.
         */
        fun onRgbFrame(seq: Int, width: Int, height: Int, rgb: ByteArray) {}
        /**
         * A display selection was applied (or refused / fell
         * back): [monitor] is the selection now in effect
         * (MONITOR_ALL or an index), [width]/[height] the canvas
         * size from the next frame on.
         */
        fun onMonitorSelected(
            ok: Boolean, message: String, monitor: Int, width: Int, height: Int
        ) {}
    }

    /** Clipboard text sync sink. Callbacks come from the read thread. */
    interface ClipboardListener {
        /**
         * The client answered / reported state. [enabled] true is the
         * acknowledgement (or a notice while sync stays on, e.g. a
         * dropped oversize text); false means sync is off (refused,
         * stopped, or the client went away).
         */
        fun onState(enabled: Boolean, message: String)
        /** Text copied on the client. Never log the content. */
        fun onText(data: ByteArray)
    }

    /** Frame-byte counters for the traffic graph (decrypted, headers included). */
    val traffic = TrafficMeter()

    init {
        validateToken(token, "operator token")
    }

    private val nextId = AtomicInteger(1)

    @Volatile
    private var socket: Socket? = null

    /** Socket still handshaking / awaiting trust; closed by disconnect(). */
    @Volatile
    private var connectingSocket: Socket? = null

    /** Bumped by disconnect() so a connect in flight aborts before auth. */
    @Volatile
    private var generation = 0

    /** TLS facts of the current/last operator connection, if any. */
    @Volatile
    var tlsInfo: TlsInfo? = null
        private set

    private var out: java.io.OutputStream? = null
    private val writeLock = Any()

    @Volatile
    private var listClientsFuture: CompletableFuture<List<ClientInfo>>? = null

    /** Request/response futures, by request id. */
    private val pending = ConcurrentHashMap<Int, CompletableFuture<Frame>>()

    /** Streaming frame queues, by session/request id (shell, file data).
     *  Bounded: see [QUEUE_CAP]. */
    private val queues = ConcurrentHashMap<Int, LinkedBlockingQueue<Frame>>()

    /** Live desktop listeners, by session id. */
    private val desktopListeners = ConcurrentHashMap<Int, DesktopListener>()

    /** Last desktop frame seq shown, by session id (stale frames are skipped). */
    private val desktopLastSeq = ConcurrentHashMap<Int, Long>()

    /** Diff reconstruction state, by session id. */
    private val desktopDiffDecoders = ConcurrentHashMap<Int, DiffDecoder>()

    /** Live clipboard sync listeners, by session id. */
    private val clipboardListeners = ConcurrentHashMap<Int, ClipboardListener>()

    /** True while the operator connection is up. */
    fun isConnected(): Boolean = socket?.isConnected == true && socket?.isClosed == false

    /**
     * TLS-connect (trust decided first; a trust failure throws a
     * [TlsException] before any token is sent), authenticate, and
     * announce this connection as an operator session. Starts the
     * background read thread. Throws on failure.
     */
    @Throws(IOException::class)
    fun connect() {
        if (isConnected()) return
        val connectGeneration = generation
        val connection = TlsConnector.connect(serverHost, serverPort, tlsOptions) { tlsSocket ->
            connectingSocket = tlsSocket
        }
        val s = connection.socket
        connectingSocket = s
        tlsInfo = connection.info
        // Counting wraps the SSLSocket streams: decrypted frame bytes
        // (headers included), not TLS ciphertext. See TrafficMeter.
        val input: DataInputStream
        try {
            input = DataInputStream(traffic.countingIn(s.getInputStream()))
            val output = traffic.countingOut(s.getOutputStream())
            if (generation != connectGeneration) {
                // disconnect() ran while the handshake / first-use
                // prompt was in flight: never send the token.
                throw IOException("operator disconnected while connecting")
            }
            socket = s
            out = output
            s.soTimeout = 10_000
            send(Frame.AuthRequest(token))
            when (val auth = FrameCodec.readFrame(input)) {
                is Frame.AuthResponse -> {
                    if (!auth.ok) throw IOException("server rejected auth: ${auth.message}")
                }
                null -> throw IOException("server closed connection during auth")
                else -> throw IOException("server sent an unexpected frame during auth")
            }
            send(Frame.OperatorHello)
        } catch (e: IOException) {
            closeQuietly(s)
            if (socket === s || socket == null) {
                socket = null
                out = null
            }
            if (connectingSocket === s) connectingSocket = null
            throw e
        }
        connectingSocket = null
        s.soTimeout = 0
        Thread({ readLoop(input, s) }, "ys-operator-read").apply { isDaemon = true }.start()
    }

    /** Close the operator connection. Pending calls fail with IOException. */
    fun disconnect() {
        generation++
        closeQuietly(connectingSocket)
        connectingSocket = null
        closeQuietly(socket)
        socket = null
        out = null
        clipboardListeners.clear()
        failAllPending(IOException("operator disconnected"))
    }

    // -- clients ----------------------------------------------------------

    /** Ask the server for its connected clients (10s timeout). */
    @Throws(IOException::class)
    fun listClients(): List<ClientInfo> {
        ensureConnected()
        val future = CompletableFuture<List<ClientInfo>>()
        listClientsFuture = future
        try {
            send(Frame.ListClients)
            return future.get(10, TimeUnit.SECONDS)
        } catch (e: TimeoutException) {
            throw IOException("timed out waiting for client list")
        } catch (e: Exception) {
            throw IOException("list clients failed: ${e.message}")
        } finally {
            if (listClientsFuture === future) listClientsFuture = null
        }
    }

    // -- shell ------------------------------------------------------------

    /**
     * Run [command] on client [clientId] and stream its output to
     * [listener]. Blocks until the remote command exits; returns its exit
     * code (0-255), or -1 when the run itself failed. [shell] is "auto",
     * "sh", "cmd" or "powershell"; [timeoutSecs] bounds the whole run
     * (0 = server default).
     */
    @Throws(IOException::class)
    fun runShell(
        clientId: Int,
        shell: String,
        command: String,
        timeoutSecs: Int,
        listener: ShellListener
    ): Int {
        ensureConnected()
        val sessionId = nextId.getAndIncrement()
        val queue = LinkedBlockingQueue<Frame>(QUEUE_CAP)
        queues[sessionId] = queue
        try {
            send(Frame.ShellRun(sessionId, clientId, shell, command, timeoutSecs))
            // The remote run has its own timeout; allow 30s of slack for
            // the answer to travel back.
            val deadlineMs = System.currentTimeMillis() + (timeoutSecs.coerceAtLeast(1) + 30L) * 1000
            while (true) {
                val remaining = deadlineMs - System.currentTimeMillis()
                if (remaining <= 0) throw IOException("timed out waiting for shell result")
                val frame = queue.poll(remaining, TimeUnit.MILLISECONDS)
                    ?: throw IOException("timed out waiting for shell result")
                when (frame) {
                    is Frame.ShellOutput -> {
                        if (frame.sessionId == sessionId) {
                            listener.onOutput(frame.stream, String(frame.data, Charsets.UTF_8))
                        }
                    }
                    is Frame.ShellExit -> {
                        if (frame.sessionId == sessionId) {
                            listener.onExit(frame.code, frame.message)
                            return frame.code
                        }
                    }
                    else -> { /* not for this session; ignore */ }
                }
            }
        } finally {
            queues.remove(sessionId)
        }
    }

    // -- files ------------------------------------------------------------

    /** List directory [path] on client [clientId] (30s timeout). */
    @Throws(IOException::class)
    fun listFiles(clientId: Int, path: String): List<FileEntry> {
        ensureConnected()
        val requestId = nextId.getAndIncrement()
        val future = CompletableFuture<Frame>()
        pending[requestId] = future
        try {
            send(Frame.FileList(requestId, clientId, path))
            val frame = future.get(30, TimeUnit.SECONDS)
            if (frame is Frame.FileListResult) {
                if (!frame.ok) throw IOException("list failed: ${frame.message}")
                return frame.entries
            }
            throw IOException("server sent an unexpected frame")
        } catch (e: TimeoutException) {
            throw IOException("timed out waiting for directory listing")
        } finally {
            pending.remove(requestId)
        }
    }

    /**
     * Download [remotePath] from client [clientId] into [localFile],
     * verifying size + SHA-256. A failed verification deletes the
     * half-written file. [onProgress] gets (received, total) bytes.
     */
    @Throws(IOException::class)
    fun downloadFile(
        clientId: Int,
        remotePath: String,
        localFile: File,
        onProgress: ((received: Long, total: Long) -> Unit)? = null
    ) {
        ensureConnected()
        val requestId = nextId.getAndIncrement()
        val queue = LinkedBlockingQueue<Frame>(QUEUE_CAP)
        queues[requestId] = queue
        val metaFuture = CompletableFuture<Frame>()
        pending[requestId] = metaFuture
        try {
            send(Frame.FileGet(requestId, clientId, remotePath))
            val meta = try {
                metaFuture.get(30, TimeUnit.SECONDS)
            } catch (e: TimeoutException) {
                throw IOException("timed out waiting for download metadata")
            }
            if (meta !is Frame.FileGetMeta) throw IOException("server sent an unexpected frame")
            if (!meta.ok) throw IOException("download failed: ${meta.message}")
            val expectedSize = meta.size
            val expectedHash = meta.sha256
            pending.remove(requestId)

            val digest = MessageDigest.getInstance("SHA-256")
            var received = 0L
            FileOutputStream(localFile).use { fileOut ->
                val deadlineMs = System.currentTimeMillis() + 600_000
                while (true) {
                    val remaining = deadlineMs - System.currentTimeMillis()
                    if (remaining <= 0) throw IOException("timed out waiting for file data")
                    val frame = queue.poll(remaining, TimeUnit.MILLISECONDS)
                        ?: throw IOException("timed out waiting for file data")
                    when (frame) {
                        is Frame.FileData -> {
                            if (frame.requestId == requestId) {
                                received += frame.data.size
                                digest.update(frame.data)
                                fileOut.write(frame.data)
                                onProgress?.invoke(received, expectedSize)
                            }
                        }
                        is Frame.FileDataEnd -> {
                            if (frame.requestId == requestId) break
                        }
                        else -> { /* not for this transfer; ignore */ }
                    }
                }
            }
            if (received != expectedSize) {
                localFile.delete()
                throw IOException("size mismatch: received $received bytes, expected $expectedSize")
            }
            val actual = digest.digest()
            if (!actual.contentEquals(expectedHash)) {
                localFile.delete()
                throw IOException("sha256 mismatch: download corrupted")
            }
        } finally {
            queues.remove(requestId)
            pending.remove(requestId)
        }
    }

    /**
     * Upload [localFile] to [remotePath] on client [clientId]. The file
     * is hashed first so the client can verify the transfer; the server
     * answers with the final result after its own verification.
     */
    @Throws(IOException::class)
    fun uploadFile(clientId: Int, localFile: File, remotePath: String) {
        ensureConnected()
        val size = localFile.length()
        val digest = MessageDigest.getInstance("SHA-256")
        FileInputStream(localFile).use { input ->
            val buf = ByteArray(DATA_CHUNK_SIZE)
            while (true) {
                val n = input.read(buf)
                if (n < 0) break
                digest.update(buf, 0, n)
            }
        }
        val sha256 = digest.digest()
        val requestId = nextId.getAndIncrement()
        val ackFuture = CompletableFuture<Frame>()
        pending[requestId] = ackFuture
        try {
            send(Frame.FilePut(requestId, clientId, remotePath, size, sha256))
            val ack = try {
                ackFuture.get(30, TimeUnit.SECONDS)
            } catch (e: TimeoutException) {
                throw IOException("timed out waiting for upload acknowledgement")
            }
            if (ack !is Frame.FilePutAck) throw IOException("server sent an unexpected frame")
            if (!ack.ok) throw IOException("upload refused: ${ack.message}")
            pending.remove(requestId)
        } finally {
            pending.remove(requestId)
        }
        // Stream the file in 32 KiB chunks.
        FileInputStream(localFile).use { input ->
            val buf = ByteArray(DATA_CHUNK_SIZE)
            while (true) {
                val n = input.read(buf)
                if (n < 0) break
                send(Frame.FileData(requestId, buf.copyOf(n)))
            }
        }
        send(Frame.FileDataEnd(requestId))
        val resultFuture = CompletableFuture<Frame>()
        pending[requestId] = resultFuture
        try {
            val result = try {
                resultFuture.get(600, TimeUnit.SECONDS)
            } catch (e: TimeoutException) {
                throw IOException("timed out waiting for upload result")
            }
            if (result !is Frame.FileResult) throw IOException("server sent an unexpected frame")
            if (!result.ok) throw IOException("upload failed: ${result.message}")
        } finally {
            pending.remove(requestId)
        }
    }

    // -- desktop ----------------------------------------------------------

    /**
     * Start watching client [clientId]'s screen. Returns the session id.
     * Frames arrive on [listener] until [stopDesktop] is called or the
     * session ends. [fps] 1-30, [quality] 1-100 (JPEG), [format] 2
     * (lossless diff, default choice), 0 (PNG) or 1 (JPEG). Diff is
     * used only when the client owner also selected it; otherwise
     * full frames arrive on [DesktopListener.onFrame] instead.
     */
    @Throws(IOException::class)
    fun startDesktop(
        clientId: Int,
        fps: Int,
        quality: Int,
        format: Int,
        listener: DesktopListener
    ): Int {
        ensureConnected()
        val sessionId = nextId.getAndIncrement()
        desktopListeners[sessionId] = listener
        desktopLastSeq[sessionId] = -1L
        desktopDiffDecoders[sessionId] = DiffDecoder()
        try {
            send(Frame.DesktopStart(sessionId, clientId, fps, quality, format))
        } catch (e: IOException) {
            desktopListeners.remove(sessionId)
            desktopLastSeq.remove(sessionId)
            desktopDiffDecoders.remove(sessionId)
            throw e
        }
        return sessionId
    }

    /** Send one input event to a running desktop session. */
    @Throws(IOException::class)
    fun sendDesktopInput(sessionId: Int, kind: Int, x: Int, y: Int, key: Int, pressed: Int) {
        ensureConnected()
        send(Frame.DesktopInput(sessionId, kind, x, y, key, pressed))
    }

    /** Stop a desktop session started by [startDesktop]. */
    fun stopDesktop(sessionId: Int) {
        desktopListeners.remove(sessionId)
        desktopLastSeq.remove(sessionId)
        desktopDiffDecoders.remove(sessionId)
        try {
            send(Frame.DesktopStop(sessionId))
        } catch (ignored: IOException) {
        }
    }

    /**
     * List client [clientId]'s displays. Blocks up to 5 seconds;
     * throws IOException with the refusal reason, or a timeout
     * when an older client/server never answers (multi-monitor
     * unsupported there — the desktop session keeps the default
     * stitched view). Call from a background thread.
     */
    @Throws(IOException::class)
    fun listDesktopMonitors(clientId: Int): List<MonitorInfo> {
        ensureConnected()
        val requestId = nextId.getAndIncrement()
        val future = CompletableFuture<Frame>()
        pending[requestId] = future
        try {
            send(Frame.DesktopMonitorsRequest(requestId, clientId))
            val result = try {
                future.get(5, TimeUnit.SECONDS)
            } catch (e: TimeoutException) {
                throw IOException(
                    "no answer from the client (multi-monitor may not be " +
                        "supported by that client or server version)"
                )
            }
            if (result !is Frame.DesktopMonitors) {
                throw IOException("server sent an unexpected frame")
            }
            if (!result.ok) throw IOException(result.message)
            return result.monitors
        } finally {
            pending.remove(requestId)
        }
    }

    /**
     * Switch a running desktop session to one display
     * ([monitor] = a MonitorInfo index) or all displays stitched
     * ([MONITOR_ALL]). The outcome arrives on
     * [DesktopListener.onMonitorSelected]; an older peer never
     * answers and keeps showing the current view.
     */
    @Throws(IOException::class)
    fun selectDesktopMonitor(sessionId: Int, monitor: Int) {
        ensureConnected()
        send(Frame.DesktopSelectMonitor(sessionId, monitor))
    }

    // -- clipboard ----------------------------------------------------------

    /**
     * Start clipboard text sync with client [clientId]. Returns the
     * session id; the client's answer arrives on [listener]. Sync is
     * opt-in at both ends: a client whose owner did not enable it
     * refuses with onState(false, ...). Nothing is read or sent by
     * this class on its own — the caller owns the system clipboard
     * and only calls [sendClipboardText] while its switch is on.
     */
    @Throws(IOException::class)
    fun startClipboardSync(clientId: Int, listener: ClipboardListener): Int {
        ensureConnected()
        val sessionId = nextId.getAndIncrement()
        clipboardListeners[sessionId] = listener
        try {
            send(Frame.ClipboardSyncStart(sessionId, clientId))
        } catch (e: IOException) {
            clipboardListeners.remove(sessionId)
            throw e
        }
        return sessionId
    }

    /** Send text copied on this phone to the synced client. */
    @Throws(IOException::class)
    fun sendClipboardText(sessionId: Int, text: String) {
        ensureConnected()
        val data = text.toByteArray(Charsets.UTF_8)
        if (data.size > MAX_CLIPBOARD_TEXT) {
            throw IOException("clipboard text exceeds the 64 KiB cap")
        }
        send(Frame.ClipboardSet(sessionId, data))
    }

    /** Stop a clipboard sync session started by [startClipboardSync]. */
    fun stopClipboardSync(sessionId: Int) {
        clipboardListeners.remove(sessionId)
        try {
            send(Frame.ClipboardSyncState(sessionId, false, ""))
        } catch (ignored: IOException) {
        }
    }

    // -- internals ----------------------------------------------------------

    private fun ensureConnected() {
        if (!isConnected()) throw IOException("operator not connected")
    }

    @Throws(IOException::class)
    private fun send(frame: Frame) {
        val o = out ?: throw IOException("operator not connected")
        synchronized(writeLock) { FrameCodec.writeFrame(o, frame) }
    }

    private fun readLoop(input: DataInputStream, ownSocket: Socket) {
        try {
            while (true) {
                val frame = FrameCodec.readFrame(input) ?: break
                dispatch(frame)
            }
        } catch (e: IOException) {
            // connection broke; fall through to cleanup
        } finally {
            closeQuietly(ownSocket)
            // Only clear shared state when this loop still owns the
            // current connection (a reconnect may have replaced it).
            if (socket === ownSocket) {
                socket = null
                out = null
                failAllPending(IOException("server closed the connection"))
            }
        }
    }

    private fun dispatch(frame: Frame) {
        when (frame) {
            is Frame.Ping -> {
                try {
                    send(Frame.Pong)
                } catch (ignored: IOException) {
                }
            }
            is Frame.Pong -> { /* keepalive answer; nothing to do */ }
            is Frame.ClientsList -> listClientsFuture?.complete(frame.clients)
            is Frame.ShellOutput -> offerBounded(frame.sessionId, frame)
            is Frame.ShellExit -> offerBounded(frame.sessionId, frame)
            is Frame.FileListResult -> pending[frame.requestId]?.complete(frame)
            is Frame.FileGetMeta -> pending[frame.requestId]?.complete(frame)
            is Frame.FileData -> offerBounded(frame.requestId, frame)
            is Frame.FileDataEnd -> offerBounded(frame.requestId, frame)
            is Frame.FilePutAck -> pending[frame.requestId]?.complete(frame)
            is Frame.FileResult -> pending[frame.requestId]?.complete(frame)
            is Frame.DesktopStartAck -> {
                desktopListeners[frame.sessionId]?.onAck(frame.ok, frame.message, frame.width, frame.height)
                if (!frame.ok) {
                    desktopListeners.remove(frame.sessionId)
                    desktopLastSeq.remove(frame.sessionId)
                    desktopDiffDecoders.remove(frame.sessionId)
                }
            }
            is Frame.DesktopFrame -> {
                val listener = desktopListeners[frame.sessionId] ?: return
                if (frame.format == DESKTOP_FORMAT_DIFF) {
                    // Diff frames are judged by the decoder (base
                    // seq + CRC), not the stale-seq check: a
                    // discarded delta keeps the last good picture
                    // up and asks the client for a keyframe.
                    val decoder = desktopDiffDecoders.getOrPut(frame.sessionId) {
                        DiffDecoder()
                    }
                    try {
                        decoder.apply(frame.seq, frame.width, frame.height, frame.data)
                        desktopLastSeq[frame.sessionId] =
                            frame.seq.toLong() and 0xFFFFFFFFL
                        val rgb = decoder.currentRgb()
                        if (rgb != null) {
                            listener.onRgbFrame(
                                frame.seq, frame.width, frame.height, rgb.copyOf()
                            )
                        }
                    } catch (e: DiffError.Stale) {
                        // Older keyframe; ignore silently.
                    } catch (e: DiffError) {
                        if (decoder.shouldRequestKeyframe()) {
                            try {
                                send(
                                    Frame.DesktopKeyframeRequest(
                                        frame.sessionId, decoder.currentSeq() ?: 0
                                    )
                                )
                            } catch (ignored: IOException) {
                            }
                        }
                    }
                    return
                }
                // Full-frame mode (incl. fallback from a client
                // that does not do diff): diff state is moot.
                desktopDiffDecoders[frame.sessionId]?.reset()
                // Skip a frame whose seq is older than the last one shown
                // (seq wraps at u32::MAX; unsigned compare handles it).
                val last = desktopLastSeq[frame.sessionId] ?: -1L
                val seq = frame.seq.toLong() and 0xFFFFFFFFL
                if (last >= 0) {
                    val diff = seq - last
                    val newer = (diff > 0 && diff < 0x80000000L) || diff < -0x80000000L
                    if (!newer) return
                }
                desktopLastSeq[frame.sessionId] = seq
                listener.onFrame(frame.seq, frame.width, frame.height, frame.format, frame.data)
            }
            is Frame.DesktopStop -> {
                desktopListeners.remove(frame.sessionId)
                desktopLastSeq.remove(frame.sessionId)
                desktopDiffDecoders.remove(frame.sessionId)
            }
            is Frame.DesktopMonitors -> pending[frame.requestId]?.complete(frame)
            is Frame.DesktopSelectMonitorAck -> {
                // Canvas changed: the next frame is a keyframe at
                // the new size; reset diff state so a delta that
                // raced the switch cannot tear the picture.
                desktopDiffDecoders[frame.sessionId]?.reset()
                desktopListeners[frame.sessionId]?.onMonitorSelected(
                    frame.ok, frame.message, frame.monitor, frame.width, frame.height
                )
            }
            is Frame.ClipboardSyncState -> {
                val listener = clipboardListeners[frame.sessionId]
                if (!frame.enabled) {
                    clipboardListeners.remove(frame.sessionId)
                }
                listener?.onState(frame.enabled, frame.message)
            }
            is Frame.ClipboardSet -> {
                clipboardListeners[frame.sessionId]?.onText(frame.data)
            }
            else -> { /* tunnel-only or unknown frame; ignore */ }
        }
    }

    /**
     * Offer a streaming frame to its bounded queue. A full queue means
     * the consumer cannot keep up; dropping a chunk would corrupt the
     * stream silently, so the connection is closed instead and every
     * pending call fails visibly.
     */
    private fun offerBounded(id: Int, frame: Frame) {
        val queue = queues[id] ?: return
        if (!queue.offer(frame)) {
            disconnect()
        }
    }

    private fun failAllPending(e: IOException) {
        listClientsFuture?.completeExceptionally(e)
        for (f in pending.values) f.completeExceptionally(e)
        pending.clear()
    }

    private fun closeQuietly(s: Socket?) {
        try {
            s?.close()
        } catch (ignored: IOException) {
        }
    }

    companion object {
        /** Streaming queue bound: 256 frames x 32 KiB chunks = 8 MiB max. */
        private const val QUEUE_CAP = 256
    }
}
