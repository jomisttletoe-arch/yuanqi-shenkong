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
// end to end with size + SHA-256; downloads land in a temp file first
// (size-capped, never writing past the announced size) and are only
// renamed over the target after verification, so a failed or hostile
// transfer never truncates or deletes an existing local file.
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
        /** Remote cursor moved (frame coordinates; draw locally). */
        fun onCursor(x: Int, y: Int, visible: Boolean) {}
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

    /** P2P direct-link state sink. Callbacks from background threads. */
    interface P2pListener {
        /**
         * [direct] true when a punched link to [clientId] is
         * carrying traffic ([peer] is the address reached);
         * false when an attempt failed or a link ended and relay
         * took over ([message] says why).
         */
        fun onState(clientId: Int, direct: Boolean, peer: String, message: String)
    }

    /** Frame-byte counters for the traffic graph (decrypted, headers included). */
    val traffic = TrafficMeter()

    /** P2P opt-in (default off; the client must opt in too). */
    @Volatile
    var p2pEnabled: Boolean = false
        private set

    @Volatile
    var p2pListener: P2pListener? = null

    /** Live direct links by client id; absent = relay. */
    private val directLinks = ConcurrentHashMap<Int, P2pLink>()
    private val p2pAttempts = ConcurrentHashMap.newKeySet<Int>()
    /** Session/request id -> client id, for follow-up routing. */
    private val routes = ConcurrentHashMap<Int, Int>()
    /** Desktop start parameters, for relay restart on link death. */
    private val desktopParams = ConcurrentHashMap<Int, DesktopParams>()
    private val clipboardClients = ConcurrentHashMap<Int, Int>()

    private class DesktopParams(
        val clientId: Int, val fps: Int, val quality: Int, val format: Int
    )

    /** True when [clientId] currently rides a direct link. */
    fun isDirect(clientId: Int): Boolean = directLinks[clientId]?.isClosed == false

    /**
     * Turn P2P on/off. Turning it off closes live direct links;
     * desktop/clipboard sessions restart over relay, in-flight
     * shell/file work fails explicitly and can be re-run.
     */
    fun setP2pEnabled(enabled: Boolean) {
        p2pEnabled = enabled
        if (!enabled) {
            for (link in directLinks.values) link.close()
        }
    }

    /**
     * Start a direct-link attempt to [clientId] now (also happens
     * automatically on the first request while P2P is on). The
     * outcome arrives on [p2pListener]; requests issued before it
     * lands still go over relay.
     */
    fun requestP2p(clientId: Int) {
        maybeStartP2p(clientId)
    }

    private fun maybeStartP2p(clientId: Int) {
        if (!p2pEnabled || !isConnected()) return
        if (isDirect(clientId)) return
        if (!p2pAttempts.add(clientId)) return
        Thread({ runP2pAttempt(clientId) }, "ys-p2p-attempt").apply {
            isDaemon = true
        }.start()
    }

    private fun runP2pAttempt(clientId: Int) {
        val attemptGeneration = generation
        try {
            val serverAddr = try {
                java.net.InetSocketAddress(
                    java.net.InetAddress.getByName(serverHost), serverPort
                )
            } catch (e: Exception) {
                null
            }
            val (localPort, candidates) = P2pCandidates.gather(serverAddr)
            val ephemeral = EphemeralKey.generate()
            val requestId = nextId.getAndIncrement()
            val future = CompletableFuture<Frame>()
            pending[requestId] = future
            // Route ownership: a P2pAnswer arriving over another
            // client's direct link must not complete this request.
            routes[requestId] = clientId
            val answer = try {
                send(
                    Frame.P2pRequest(
                        requestId, clientId, ephemeral.publicKey,
                        P2pCandidates.format(candidates)
                    )
                )
                future.get(15, TimeUnit.SECONDS)
            } catch (e: TimeoutException) {
                p2pListener?.onState(
                    clientId, false, "",
                    "no answer from the client (p2p may not be supported " +
                        "by that client or server version); staying on relay"
                )
                return
            } finally {
                pending.remove(requestId)
                routes.remove(requestId)
            }
            if (generation != attemptGeneration) return
            if (answer !is Frame.P2pAnswer) return
            if (!answer.ok) {
                p2pListener?.onState(
                    clientId, false, "", "${answer.message}; staying on relay"
                )
                return
            }
            val peerCandidates = P2pCandidates.parse(answer.candidates)
            if (peerCandidates.isEmpty()) {
                p2pListener?.onState(
                    clientId, false, "",
                    "client sent no usable p2p candidates; staying on relay"
                )
                return
            }
            val keys = ephemeral.derive(
                answer.publicKey, answer.token, answer.sessionId, P2pRole.OPERATOR
            )
            val link = p2pEstablish(
                localPort, peerCandidates, keys, answer.sessionId, P2pRole.OPERATOR
            )
            if (!p2pEnabled || !isConnected() ||
                generation != attemptGeneration
            ) {
                link.closeNow()
                return
            }
            directLinks[clientId] = link
            val peerText = P2pCandidates.format(listOf(link.peer)).first()
            p2pListener?.onState(
                clientId, true, peerText, "direct link established"
            )
            directReadLoop(clientId, link)
        } catch (e: Exception) {
            // No stale status after disconnect / profile switch.
            if (generation == attemptGeneration) {
                p2pListener?.onState(
                    clientId, false, "", "${e.message}; staying on relay"
                )
            }
        } finally {
            p2pAttempts.remove(clientId)
        }
    }

    /** Forward direct-link frames into the same dispatch as relay. */
    private fun directReadLoop(clientId: Int, link: P2pLink) {
        try {
            val input = java.io.DataInputStream(link.input)
            while (true) {
                val frame = FrameCodec.readFrame(input) ?: break
                dispatch(frame, clientId)
            }
        } catch (ignored: Exception) {
        } finally {
            if (directLinks[clientId] === link) {
                directLinks.remove(clientId)
                onDirectLinkDead(clientId)
            }
        }
    }

    /**
     * A direct link ended: desktop/clipboard restart over relay
     * with the same session id; shell runs fail explicitly;
     * pending one-shot requests fail so callers can retry.
     */
    private fun onDirectLinkDead(clientId: Int) {
        if (!isConnected()) {
            // Full disconnect cleanup already failed every pending
            // call and cleared state; restarting sessions over a
            // dead relay (or reporting stale P2P state) is wrong.
            return
        }
        p2pListener?.onState(
            clientId, false, "", "direct link lost; back on relay"
        )
        for ((sessionId, params) in desktopParams) {
            if (params.clientId == clientId && desktopListeners.containsKey(sessionId)) {
                try {
                    send(
                        Frame.DesktopStart(
                            sessionId, clientId, params.fps, params.quality, params.format
                        )
                    )
                } catch (ignored: IOException) {
                }
            }
        }
        for ((sessionId, cid) in clipboardClients) {
            if (cid == clientId && clipboardListeners.containsKey(sessionId)) {
                try {
                    send(Frame.ClipboardSyncStart(sessionId, clientId))
                } catch (ignored: IOException) {
                }
            }
        }
        for ((id, cid) in routes) {
            if (cid == clientId) {
                queues[id]?.offer(
                    Frame.ShellExit(
                        id, -1,
                        "direct link lost; run it again (relay is available)"
                    )
                )
                pending[id]?.completeExceptionally(
                    IOException("direct link lost; try again (relay is available)")
                )
            }
        }
    }

    /** Send to [clientId] over its direct link when live, else relay. */
    @Throws(IOException::class)
    private fun sendTo(clientId: Int, frame: Frame) {
        val link = directLinks[clientId]
        if (link != null && !link.isClosed) {
            synchronized(link) { FrameCodec.writeFrame(link.output, frame) }
        } else {
            send(frame)
        }
    }

    /** Send a follow-up frame by its session/request route. */
    @Throws(IOException::class)
    private fun sendRouted(id: Int, frame: Frame) {
        val clientId = routes[id]
        if (clientId != null) sendTo(clientId, frame) else send(frame)
    }

    init {
        validateToken(token, "operator token")
    }

    private val nextId = AtomicInteger(1)

    @Volatile
    private var socket: Socket? = null

    /** Socket still handshaking / awaiting trust; closed by disconnect(). */
    @Volatile
    private var connectingSocket: Socket? = null

    /** Bumped by cleanup so a connect in flight aborts before auth. */
    @Volatile
    private var generation = 0

    /** Why the connection was torn down; queue consumers poll this
     *  (in short slices) so disconnect wakes them immediately
     *  instead of leaving them parked until their long deadline. */
    @Volatile
    private var closedCause: IOException? = null

    private val cleanupLock = Any()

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
        closedCause = null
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
            if (generation != connectGeneration) {
                throw IOException("operator disconnected while connecting")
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
        cleanup(IOException("operator disconnected"))
    }

    /**
     * Unified teardown for disconnect(), a dead read loop, and a
     * queue-overflow abort: bump the generation (in-flight connects
     * and P2P attempts abort), force-close direct links and sockets
     * (waking their readers), wake every queue consumer with a
     * terminal frame, fail every pending future, notify clipboard
     * listeners, and clear all session/route/listener state so a
     * reconnect starts clean. Idempotent.
     */
    private fun cleanup(cause: IOException) {
        val links: List<P2pLink>
        val queuesSnapshot: Map<Int, LinkedBlockingQueue<Frame>>
        val clipboardSnapshot: Map<Int, ClipboardListener>
        val desktopSnapshot: Map<Int, DesktopListener>
        synchronized(cleanupLock) {
            generation++
            closedCause = cause
            links = directLinks.values.toList()
            directLinks.clear()
            p2pAttempts.clear()
            queuesSnapshot = HashMap(queues)
            queues.clear()
            clipboardSnapshot = HashMap(clipboardListeners)
            clipboardListeners.clear()
            desktopSnapshot = HashMap(desktopListeners)
            clipboardClients.clear()
            desktopListeners.clear()
            desktopLastSeq.clear()
            desktopDiffDecoders.clear()
            desktopParams.clear()
            routes.clear()
            closeQuietly(connectingSocket)
            connectingSocket = null
            closeQuietly(socket)
            socket = null
            out = null
        }
        // Force-close: graceful close() would leave direct readers
        // parked until the link dead-timeout.
        for (link in links) link.closeNow()
        // Wake shell/download consumers now. Shell consumers take
        // the ShellExit; download consumers take the FileDataEnd
        // and then see closedCause and fail (temp file deleted,
        // target untouched). A full queue is drained first — the
        // terminal frame matters more than queued chunks.
        for ((id, queue) in queuesSnapshot) {
            queue.clear()
            queue.offer(Frame.ShellExit(id, -1, cause.message ?: "disconnected"))
            queue.offer(Frame.FileDataEnd(id))
        }
        // Desktop consumers have no disconnect callback; a failed
        // ack is how the UI learns the session is gone and resets.
        for (listener in desktopSnapshot.values) {
            try {
                listener.onAck(false, cause.message ?: "operator disconnected", 0, 0)
            } catch (ignored: Exception) {
            }
        }
        for (listener in clipboardSnapshot.values) {
            try {
                listener.onState(false, cause.message ?: "operator disconnected")
            } catch (ignored: Exception) {
            }
        }
        failAllPending(cause)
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
        maybeStartP2p(clientId)
        val sessionId = nextId.getAndIncrement()
        routes[sessionId] = clientId
        val queue = LinkedBlockingQueue<Frame>(QUEUE_CAP)
        queues[sessionId] = queue
        try {
            sendTo(clientId, Frame.ShellRun(sessionId, clientId, shell, command, timeoutSecs))
            // The remote run has its own timeout; allow 30s of slack for
            // the answer to travel back.
            val deadlineMs = System.currentTimeMillis() + (timeoutSecs.coerceAtLeast(1) + 30L) * 1000
            while (true) {
                val remaining = deadlineMs - System.currentTimeMillis()
                if (remaining <= 0) throw IOException("timed out waiting for shell result")
                val frame = queue.poll(
                    minOf(remaining, POLL_SLICE_MS), TimeUnit.MILLISECONDS
                )
                if (frame == null) {
                    closedCause?.let { throw it }
                    continue
                }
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
            routes.remove(sessionId)
        }
    }

    // -- files ------------------------------------------------------------

    /** List directory [path] on client [clientId] (30s timeout). */
    @Throws(IOException::class)
    fun listFiles(clientId: Int, path: String): List<FileEntry> {
        ensureConnected()
        maybeStartP2p(clientId)
        val requestId = nextId.getAndIncrement()
        routes[requestId] = clientId
        val future = CompletableFuture<Frame>()
        pending[requestId] = future
        try {
            sendTo(clientId, Frame.FileList(requestId, clientId, path))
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
            routes.remove(requestId)
        }
    }

    /**
     * Download [remotePath] from client [clientId] into [localFile],
     * verifying size + SHA-256. The announced size is capped
     * ([MAX_DOWNLOAD_SIZE]); bytes land in a temp file in the same
     * directory and never exceed the announced size, and the temp
     * file is renamed over [localFile] only after verification —
     * a failed, oversize or disconnected transfer deletes the temp
     * file and leaves any existing [localFile] untouched.
     * [onProgress] gets (received, total) bytes.
     */
    @Throws(IOException::class)
    fun downloadFile(
        clientId: Int,
        remotePath: String,
        localFile: File,
        onProgress: ((received: Long, total: Long) -> Unit)? = null
    ) {
        ensureConnected()
        maybeStartP2p(clientId)
        val requestId = nextId.getAndIncrement()
        routes[requestId] = clientId
        val queue = LinkedBlockingQueue<Frame>(QUEUE_CAP)
        queues[requestId] = queue
        val metaFuture = CompletableFuture<Frame>()
        pending[requestId] = metaFuture
        var tmpFile: File? = null
        try {
            sendTo(clientId, Frame.FileGet(requestId, clientId, remotePath))
            val meta = try {
                metaFuture.get(30, TimeUnit.SECONDS)
            } catch (e: TimeoutException) {
                throw IOException("timed out waiting for download metadata")
            }
            if (meta !is Frame.FileGetMeta) throw IOException("server sent an unexpected frame")
            if (!meta.ok) throw IOException("download failed: ${meta.message}")
            val expectedSize = meta.size
            if (expectedSize < 0 || expectedSize > MAX_DOWNLOAD_SIZE) {
                throw IOException(
                    "download too large: $expectedSize bytes " +
                        "(max ${MAX_DOWNLOAD_SIZE / (1024 * 1024)} MiB)"
                )
            }
            val expectedHash = meta.sha256
            pending.remove(requestId)

            val parent = localFile.absoluteFile.parentFile
                ?: throw IOException("download target has no directory")
            parent.mkdirs()
            val tmp = File.createTempFile(".ys-download-", ".tmp", parent)
            tmpFile = tmp
            val digest = MessageDigest.getInstance("SHA-256")
            var received = 0L
            FileOutputStream(tmp).use { fileOut ->
                val deadlineMs = System.currentTimeMillis() + 600_000
                var done = false
                while (!done) {
                    val remaining = deadlineMs - System.currentTimeMillis()
                    if (remaining <= 0) throw IOException("timed out waiting for file data")
                    val frame = queue.poll(
                        minOf(remaining, POLL_SLICE_MS), TimeUnit.MILLISECONDS
                    )
                    if (frame == null) {
                        closedCause?.let { throw it }
                        continue
                    }
                    when (frame) {
                        is Frame.FileData -> {
                            if (frame.requestId == requestId) {
                                if (frame.data.size > expectedSize - received) {
                                    throw IOException(
                                        "received more than announced size " +
                                            "($expectedSize bytes)"
                                    )
                                }
                                received += frame.data.size
                                digest.update(frame.data)
                                fileOut.write(frame.data)
                                onProgress?.invoke(received, expectedSize)
                            }
                        }
                        is Frame.FileDataEnd -> {
                            if (frame.requestId == requestId) {
                                // Cleanup also offers FileDataEnd to
                                // wake us; that is a failure, not a
                                // completed transfer.
                                closedCause?.let { throw it }
                                done = true
                            }
                        }
                        else -> { /* not for this transfer; ignore */ }
                    }
                }
            }
            if (received != expectedSize) {
                throw IOException("size mismatch: received $received bytes, expected $expectedSize")
            }
            val actual = digest.digest()
            if (!actual.contentEquals(expectedHash)) {
                throw IOException("sha256 mismatch: download corrupted")
            }
            // Verified: move into place (same directory, so the
            // rename is atomic on the same filesystem).
            if (!tmp.renameTo(localFile)) {
                // Some filesystems refuse to rename over an
                // existing file; only now is the old target removed.
                if (localFile.exists() && !localFile.delete()) {
                    throw IOException("cannot replace existing download target")
                }
                if (!tmp.renameTo(localFile)) {
                    throw IOException("cannot move downloaded file into place")
                }
            }
            tmpFile = null
        } finally {
            tmpFile?.delete()
            queues.remove(requestId)
            pending.remove(requestId)
            routes.remove(requestId)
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
        maybeStartP2p(clientId)
        val requestId = nextId.getAndIncrement()
        routes[requestId] = clientId
        val ackFuture = CompletableFuture<Frame>()
        pending[requestId] = ackFuture
        try {
            sendTo(clientId, Frame.FilePut(requestId, clientId, remotePath, size, sha256))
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
                sendTo(clientId, Frame.FileData(requestId, buf.copyOf(n)))
            }
        }
        sendTo(clientId, Frame.FileDataEnd(requestId))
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
            routes.remove(requestId)
        }
    }

    // -- desktop ----------------------------------------------------------

    /**
     * Start watching client [clientId]'s screen. Returns the session id.
     * Frames arrive on [listener] until [stopDesktop] is called or the
     * session ends. [fps] 1-60, [quality] 1-100 (JPEG quality, or diff compression level), [format] 2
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
        maybeStartP2p(clientId)
        val sessionId = nextId.getAndIncrement()
        routes[sessionId] = clientId
        desktopParams[sessionId] = DesktopParams(clientId, fps, quality, format)
        desktopListeners[sessionId] = listener
        desktopLastSeq[sessionId] = -1L
        desktopDiffDecoders[sessionId] = DiffDecoder()
        try {
            sendTo(clientId, Frame.DesktopStart(sessionId, clientId, fps, quality, format))
        } catch (e: IOException) {
            desktopListeners.remove(sessionId)
            desktopLastSeq.remove(sessionId)
            desktopDiffDecoders.remove(sessionId)
            desktopParams.remove(sessionId)
            routes.remove(sessionId)
            throw e
        }
        return sessionId
    }

    /** Send one input event to a running desktop session. */
    @Throws(IOException::class)
    fun sendDesktopInput(sessionId: Int, kind: Int, x: Int, y: Int, key: Int, pressed: Int) {
        ensureConnected()
        sendRouted(sessionId, Frame.DesktopInput(sessionId, kind, x, y, key, pressed))
    }

    /** Stop a desktop session started by [startDesktop]. */
    fun stopDesktop(sessionId: Int) {
        desktopListeners.remove(sessionId)
        desktopLastSeq.remove(sessionId)
        desktopDiffDecoders.remove(sessionId)
        desktopParams.remove(sessionId)
        try {
            sendRouted(sessionId, Frame.DesktopStop(sessionId))
        } catch (ignored: IOException) {
        }
        routes.remove(sessionId)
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
        maybeStartP2p(clientId)
        val requestId = nextId.getAndIncrement()
        routes[requestId] = clientId
        val future = CompletableFuture<Frame>()
        pending[requestId] = future
        try {
            sendTo(clientId, Frame.DesktopMonitorsRequest(requestId, clientId))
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
            routes.remove(requestId)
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
        sendRouted(sessionId, Frame.DesktopSelectMonitor(sessionId, monitor))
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
        maybeStartP2p(clientId)
        val sessionId = nextId.getAndIncrement()
        routes[sessionId] = clientId
        clipboardClients[sessionId] = clientId
        clipboardListeners[sessionId] = listener
        try {
            // Over relay the server routes by clientId; on a
            // direct link the enable state frame is the start.
            if (isDirect(clientId)) {
                sendTo(clientId, Frame.ClipboardSyncState(sessionId, true, ""))
            } else {
                send(Frame.ClipboardSyncStart(sessionId, clientId))
            }
        } catch (e: IOException) {
            clipboardListeners.remove(sessionId)
            clipboardClients.remove(sessionId)
            routes.remove(sessionId)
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
        sendRouted(sessionId, Frame.ClipboardSet(sessionId, data))
    }

    /** Stop a clipboard sync session started by [startClipboardSync]. */
    fun stopClipboardSync(sessionId: Int) {
        clipboardListeners.remove(sessionId)
        clipboardClients.remove(sessionId)
        try {
            sendRouted(sessionId, Frame.ClipboardSyncState(sessionId, false, ""))
        } catch (ignored: IOException) {
        }
        routes.remove(sessionId)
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
            // Only tear down shared state when this loop still owns
            // the current connection (a reconnect may have replaced
            // it); cleanup wakes every consumer, not just futures.
            if (socket === ownSocket) {
                cleanup(IOException("server closed the connection"))
            }
        }
    }

    /**
     * Route one inbound frame. [sourceClientId] is set when the
     * frame arrived over that client's P2P direct link: such a
     * frame may only complete requests/sessions routed to that
     * same client (routes[id] == sourceClientId). Without this, any
     * client with a direct link could forge shell/file/desktop/
     * clipboard answers for another client's session ids. Relay
     * frames (source null) come from the server, which routes by
     * construction. Server-only answers (ClientsList) are never
     * accepted over a direct link.
     */
    private fun dispatch(frame: Frame, sourceClientId: Int? = null) {
        fun owned(id: Int): Boolean =
            sourceClientId == null || routes[id] == sourceClientId
        when (frame) {
            is Frame.Ping -> {
                try {
                    if (sourceClientId != null) {
                        sendTo(sourceClientId, Frame.Pong)
                    } else {
                        send(Frame.Pong)
                    }
                } catch (ignored: IOException) {
                }
            }
            is Frame.P2pAnswer -> {
                if (owned(frame.requestId)) {
                    pending[frame.requestId]?.complete(frame)
                }
            }
            is Frame.Pong -> { /* keepalive answer; nothing to do */ }
            is Frame.ClientsList -> {
                if (sourceClientId == null) {
                    listClientsFuture?.complete(frame.clients)
                }
            }
            is Frame.ShellOutput -> {
                if (owned(frame.sessionId)) offerBounded(frame.sessionId, frame)
            }
            is Frame.ShellExit -> {
                if (owned(frame.sessionId)) offerBounded(frame.sessionId, frame)
            }
            is Frame.FileListResult -> {
                if (owned(frame.requestId)) {
                    pending[frame.requestId]?.complete(frame)
                }
            }
            is Frame.FileGetMeta -> {
                if (owned(frame.requestId)) {
                    pending[frame.requestId]?.complete(frame)
                }
            }
            is Frame.FileData -> {
                if (owned(frame.requestId)) offerBounded(frame.requestId, frame)
            }
            is Frame.FileDataEnd -> {
                if (owned(frame.requestId)) offerBounded(frame.requestId, frame)
            }
            is Frame.FilePutAck -> {
                if (owned(frame.requestId)) {
                    pending[frame.requestId]?.complete(frame)
                }
            }
            is Frame.FileResult -> {
                if (owned(frame.requestId)) {
                    pending[frame.requestId]?.complete(frame)
                }
            }
            is Frame.DesktopStartAck -> {
                if (!owned(frame.sessionId)) return
                desktopListeners[frame.sessionId]?.onAck(frame.ok, frame.message, frame.width, frame.height)
                if (!frame.ok) {
                    desktopListeners.remove(frame.sessionId)
                    desktopLastSeq.remove(frame.sessionId)
                    desktopDiffDecoders.remove(frame.sessionId)
                    desktopParams.remove(frame.sessionId)
                    routes.remove(frame.sessionId)
                }
            }
            is Frame.DesktopFrame -> {
                if (!owned(frame.sessionId)) return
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
                                sendRouted(
                                    frame.sessionId,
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
                if (!owned(frame.sessionId)) return
                desktopListeners.remove(frame.sessionId)
                desktopLastSeq.remove(frame.sessionId)
                desktopDiffDecoders.remove(frame.sessionId)
                desktopParams.remove(frame.sessionId)
                routes.remove(frame.sessionId)
            }
            is Frame.DesktopMonitors -> {
                if (owned(frame.requestId)) {
                    pending[frame.requestId]?.complete(frame)
                }
            }
            is Frame.DesktopSelectMonitorAck -> {
                if (!owned(frame.sessionId)) return
                // Canvas changed: the next frame is a keyframe at
                // the new size; reset diff state so a delta that
                // raced the switch cannot tear the picture.
                desktopDiffDecoders[frame.sessionId]?.reset()
                desktopListeners[frame.sessionId]?.onMonitorSelected(
                    frame.ok, frame.message, frame.monitor, frame.width, frame.height
                )
            }
            is Frame.DesktopCursor -> {
                if (owned(frame.sessionId)) {
                    desktopListeners[frame.sessionId]
                        ?.onCursor(frame.x, frame.y, frame.visible)
                }
            }
            is Frame.ClipboardSyncState -> {
                if (!owned(frame.sessionId)) return
                val listener = clipboardListeners[frame.sessionId]
                if (!frame.enabled) {
                    clipboardListeners.remove(frame.sessionId)
                    clipboardClients.remove(frame.sessionId)
                    routes.remove(frame.sessionId)
                }
                listener?.onState(frame.enabled, frame.message)
            }
            is Frame.ClipboardSet -> {
                if (owned(frame.sessionId)) {
                    clipboardListeners[frame.sessionId]?.onText(frame.data)
                }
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
            cleanup(IOException("stream consumer too slow; connection closed"))
        }
    }

    private fun failAllPending(e: IOException) {
        listClientsFuture?.completeExceptionally(e)
        listClientsFuture = null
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

        /** Largest download accepted (mirrors the Rust MAX_FILE_SIZE). */
        private const val MAX_DOWNLOAD_SIZE = 100L * 1024 * 1024

        /** Queue poll slice, so closedCause is noticed promptly. */
        private const val POLL_SLICE_MS = 250L
    }
}
