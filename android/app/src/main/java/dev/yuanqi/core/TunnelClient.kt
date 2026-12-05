// 元启深空 (yuanqi-shenkong) — Android client: tunnel client.
//
// Original code written for this project. Mirrors the Rust core's
// src/client.rs: one persistent TLS control connection to the server
// (see Tls.kt for the trust model; no plaintext fallback, and the
// client token is only sent after trust is decided), authenticate with
// the client token, announce a name, register forwards, dial the local
// service whenever the server opens a stream, answer pings, and
// reconnect with backoff (1s, doubling, max 30s; 60s after an auth
// rejection) when the connection drops. TLS trust failures (fingerprint
// mismatch, rejected first use, expired/invalid certificate) are fatal:
// the client stops instead of retrying. The local forwarded-service
// sockets are plain local TCP by design — that leg talks to a LAN
// service in its own protocol; only the server control connection is
// TLS.
//
// Serving remote-control requests is opt-in and default off, exactly
// like the Rust client (--enable-shell / --enable-files / --desktop):
// with an opt-in off, a routed request is refused cleanly with the
// protocol's own error frame so the operator never hangs. Shell and
// file serving, when the user turns them on, are bounded (concurrency
// caps, timeout, output/size caps, a confined file root, a bounded
// upload queue with try-offer-and-abort). Desktop sharing is not
// available in the Android client and is always refused as such.
//
// Backpressure: everything this client originates is written on the
// producing thread, so a slow server pauses the producer (local socket
// read, shell output pump, file read) instead of growing a queue.
// Relayed stream bytes are written to the local socket on the dispatch
// thread; a wedged local service therefore stalls dispatch rather than
// buffering without bound, and the 45s frame deadline ends a session
// whose peer has gone silent.
//
// This file has no Android dependency: it compiles on a plain JVM. The
// app passes an app-private directory as the file root.

package dev.yuanqi.core

import java.io.DataInputStream
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException
import java.security.MessageDigest
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.Semaphore
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

/** One forward: the server listens on [remotePort] and sends the traffic
 *  to [localHost]:[localPort] on this device. */
data class ForwardSpec(val remotePort: Int, val localHost: String, val localPort: Int)

/** One domain route: the server's HTTP/HTTPS gateway sends traffic
 *  for [domain] to [localHost]:[localPort] on this device. HTTPS is
 *  SNI passthrough; the local service terminates TLS itself. */
data class DomainSpec(
    val kind: ForwardKind,
    val domain: String,
    val localHost: String,
    val localPort: Int
)

/**
 * What this client agrees to serve to operators. All default off.
 * [fileRoot] confines file serving (and is the shell working
 * directory); file serving stays off when it is null.
 */
data class ServeOptions(
    val enableShell: Boolean = false,
    val enableFiles: Boolean = false,
    val fileRoot: File? = null
)

/**
 * Coarse connection state for the UI status pill. [TLS_FAILED] is
 * terminal (stopped, not retrying) until the user fixes the trust
 * problem and connects again.
 */
enum class ConnState { STOPPED, CONNECTING, CONNECTED, RECONNECTING, AUTH_FAILED, TLS_FAILED }

/**
 * The tunnel client: this phone joins the server as a client so the
 * server's public ports forward to services running on this phone.
 *
 * All work happens on background threads owned by this class; the
 * [Listener] is called from those threads, so a UI caller must post to
 * its own main thread.
 */
class TunnelClient(
    private val serverHost: String,
    private val serverPort: Int,
    private val token: String,
    private val clientName: String,
    private val forwards: List<ForwardSpec>,
    private val udpForwards: List<ForwardSpec> = emptyList(),
    private val domains: List<DomainSpec> = emptyList(),
    private val serve: ServeOptions = ServeOptions(),
    private val tlsOptions: TlsOptions = TlsOptions(),
    private val listener: Listener
) {
    interface Listener {
        /** Human-readable status line (connected, reconnecting, error...). */
        fun onStatus(text: String)
        /** The server answered a RegisterForward. */
        fun onForwardAck(remotePort: Int, ok: Boolean, message: String)
        /** The server answered a RegisterDomain. */
        fun onDomainAck(kind: ForwardKind, domain: String, ok: Boolean, message: String) {}
        /** Coarse state changed (for a prominent status indicator). */
        fun onState(next: ConnState) {}
        /**
         * Fatal TLS trust failure; the client has stopped and will not
         * retry. No token was sent on the failed connection.
         */
        fun onTlsFailure(error: TlsException) {}
    }

    /** Frame-byte counters for the traffic graph (decrypted, headers included). */
    val traffic = TrafficMeter()

    private val running = AtomicBoolean(false)

    @Volatile
    private var controlSocket: Socket? = null

    @Volatile
    var state: ConnState = ConnState.STOPPED
        private set

    /** TLS facts of the current/last control connection, if any. */
    @Volatile
    var tlsInfo: TlsInfo? = null
        private set

    /** Open local sockets, by stream id. */
    private val streams = ConcurrentHashMap<Int, Socket>()

    /** Streams whose local side hit EOF (we half-closed towards server). */
    private val localEof = ConcurrentHashMap.newKeySet<Int>()

    /** Live UDP sessions (connected local sockets), by session id. */
    private val udpSessions = ConcurrentHashMap<Int, DatagramSocket>()

    /** Last-activity millis per UDP session, for idle reaping. */
    private val udpLastSeen = ConcurrentHashMap<Int, Long>()

    /** In-flight uploads, by request id: bounded chunk queues. */
    private val uploads = ConcurrentHashMap<Int, LinkedBlockingQueue<Frame>>()

    private val shellPermits = Semaphore(MAX_SHELL_RUNS)
    private val transferPermits = Semaphore(MAX_TRANSFERS)

    init {
        validateToken(token, "client token")
        require(forwards.size + udpForwards.size + domains.size <= MAX_FORWARDS) {
            "too many forwards (max $MAX_FORWARDS)"
        }
    }

    /** True while the client is started (including while reconnecting). */
    fun isRunning(): Boolean = running.get()

    /** Start the client on its own thread. Safe to call once. */
    fun start() {
        if (!running.compareAndSet(false, true)) return
        Thread(::runLoop, "ys-tunnel").apply { isDaemon = true }.start()
    }

    /** Stop the client: close the control connection and every stream. */
    fun stop() {
        running.set(false)
        closeQuietly(controlSocket)
        for (s in streams.values) closeQuietly(s)
        streams.clear()
        for (s in udpSessions.values) s.close()
        udpSessions.clear()
        udpLastSeen.clear()
        setState(ConnState.STOPPED)
    }

    private fun setState(next: ConnState) {
        if (state != next) {
            state = next
            listener.onState(next)
        }
    }

    private class AuthRejected(message: String) : IOException(message)

    private fun runLoop() {
        var delayMs = 1000L
        val maxDelayMs = 30_000L
        var tlsFailed = false
        while (running.get()) {
            var authRejected = false
            try {
                setState(ConnState.CONNECTING)
                runSession()
                if (running.get()) {
                    listener.onStatus("control connection closed; reconnecting")
                    setState(ConnState.RECONNECTING)
                }
            } catch (e: TlsException) {
                // Fatal trust failure (fingerprint mismatch, rejected
                // first use, expired/invalid certificate): stop, do not
                // retry in a loop, and keep the failure state visible
                // until the user fixes it and connects again.
                tlsFailed = true
                running.set(false)
                listener.onStatus("TLS trust failure, not retrying: ${e.message}")
                listener.onTlsFailure(e)
                setState(ConnState.TLS_FAILED)
            } catch (e: AuthRejected) {
                authRejected = true
                if (running.get()) {
                    listener.onStatus(
                        "server rejected the client token (${e.message}); " +
                            "check the client token and server configuration. " +
                            "Retrying slowly in ${AUTH_REJECT_DELAY_MS / 1000}s"
                    )
                    setState(ConnState.AUTH_FAILED)
                }
            } catch (e: Exception) {
                if (running.get()) {
                    listener.onStatus("session error: ${e.message}; reconnecting in ${delayMs}ms")
                    setState(ConnState.RECONNECTING)
                }
            }
            if (!running.get()) break
            try {
                Thread.sleep(if (authRejected) AUTH_REJECT_DELAY_MS else delayMs)
            } catch (e: InterruptedException) {
                break
            }
            delayMs = if (authRejected) 1000L else minOf(delayMs * 2, maxDelayMs)
        }
        if (!tlsFailed) setState(ConnState.STOPPED)
        listener.onStatus(
            if (tlsFailed) "tunnel client stopped (TLS trust failure)"
            else "tunnel client stopped"
        )
    }

    /**
     * One control session: TLS connect + trust decision, auth,
     * register, serve until it breaks. The auth frame (with the token)
     * is sent only after [TlsConnector] returns, i.e. after trust is
     * established.
     */
    @Throws(IOException::class)
    private fun runSession() {
        val connection = TlsConnector.connect(serverHost, serverPort, tlsOptions) { tlsSocket ->
            // Registered early so stop() can close it mid-handshake.
            controlSocket = tlsSocket
        }
        val socket = connection.socket
        controlSocket = socket
        tlsInfo = connection.info
        if (!running.get()) {
            // Stopped while the handshake / first-use prompt was in
            // flight: never send the token on a stopped client.
            closeQuietly(socket)
            if (controlSocket === socket) controlSocket = null
            throw IOException("tunnel client stopped while connecting")
        }
        // Counting wraps the SSLSocket streams, so the meter counts
        // decrypted frame bytes (headers included), not TLS ciphertext
        // or handshake bytes. See TrafficMeter.
        val out: java.io.OutputStream
        val input: DataInputStream
        try {
            out = traffic.countingOut(socket.getOutputStream())
            input = DataInputStream(traffic.countingIn(socket.getInputStream()))
        } catch (e: IOException) {
            closeQuietly(socket)
            if (controlSocket === socket) controlSocket = null
            throw e
        }
        val writeLock = Any()
        fun send(frame: Frame) {
            synchronized(writeLock) { FrameCodec.writeFrame(out, frame) }
        }
        try {
            // Authenticate (10s deadline for the answer).
            socket.soTimeout = 10_000
            send(Frame.AuthRequest(token))
            when (val auth = FrameCodec.readFrame(input)) {
                is Frame.AuthResponse -> {
                    if (!auth.ok) throw AuthRejected(auth.message)
                }
                null -> throw IOException("server closed connection during auth")
                else -> throw IOException("server sent an unexpected frame during auth")
            }
            // Frame deadline: no frame (Pong included) for 45s ends the
            // session and triggers reconnect. Ping stays at 20s.
            socket.soTimeout = FRAME_DEADLINE_MS
            setState(ConnState.CONNECTED)
            listener.onStatus(
                "authenticated with ${connection.info.endpoint} over " +
                    "${connection.info.protocol} (${connection.info.trustMethod}, " +
                    "${connection.info.shortFingerprint()})"
            )

            // Announce ourselves so an operator can pick this client by name.
            send(Frame.ClientHello(clientName.take(128)))

            // Register all forwards (TCP, UDP, domains).
            for (fwd in forwards) {
                send(Frame.RegisterForward(fwd.remotePort, fwd.localHost, fwd.localPort))
            }
            for (fwd in udpForwards) {
                send(Frame.RegisterUdpForward(fwd.remotePort, fwd.localHost, fwd.localPort))
            }
            for (spec in domains) {
                send(Frame.RegisterDomain(spec.kind, spec.domain, spec.localHost, spec.localPort))
            }
            val totalForwards = forwards.size + udpForwards.size + domains.size
            if (totalForwards == 0) {
                listener.onStatus("no forwards configured; waiting for server instructions")
            } else {
                listener.onStatus(
                    "registered $totalForwards forward(s): ${forwards.size} tcp, " +
                        "${udpForwards.size} udp, ${domains.size} domain(s)"
                )
            }
            listener.onStatus(
                "serving on this device: shell ${onOff(serve.enableShell)}, " +
                    "files ${onOff(serve.enableFiles && serve.fileRoot != null)}, " +
                    "desktop off (not available on Android)"
            )

            // Keepalive: ping the server every 20 seconds.
            val pingThread = Thread({
                while (running.get() && !socket.isClosed) {
                    try {
                        Thread.sleep(20_000)
                    } catch (e: InterruptedException) {
                        break
                    }
                    try {
                        send(Frame.Ping)
                    } catch (e: IOException) {
                        break
                    }
                }
            }, "ys-tunnel-ping").apply { isDaemon = true }
            pingThread.start()

            val forwardByPort = forwards.associateBy { it.remotePort }
            val udpForwardByPort = udpForwards.associateBy { it.remotePort }
            val domainByKey = domains.associateBy { it.kind to it.domain.lowercase() }
            try {
                while (running.get()) {
                    val frame = try {
                        FrameCodec.readFrame(input)
                    } catch (e: SocketTimeoutException) {
                        throw IOException("no frame from server for ${FRAME_DEADLINE_MS / 1000}s")
                    } ?: throw IOException("server closed control connection")
                    when (frame) {
                        is Frame.OpenStream -> handleOpenStream(frame, forwardByPort, ::send)
                        is Frame.StreamData -> {
                            val local = streams[frame.streamId]
                            if (local != null) {
                                try {
                                    local.getOutputStream().write(frame.data)
                                    local.getOutputStream().flush()
                                } catch (e: IOException) {
                                    closeStream(frame.streamId, ::send)
                                }
                            }
                        }
                        is Frame.StreamCloseWrite -> {
                            // Peer will send no more; half-close the local
                            // side. If local already EOF'd, fully close.
                            val local = streams[frame.streamId]
                            if (local != null) {
                                try {
                                    local.shutdownOutput()
                                } catch (ignored: IOException) {
                                }
                                if (localEof.contains(frame.streamId)) {
                                    closeStream(frame.streamId, null)
                                }
                            }
                        }
                        is Frame.StreamClose -> closeStream(frame.streamId, null)
                        is Frame.Ping -> send(Frame.Pong)
                        is Frame.Pong -> { /* keepalive answer; nothing to do */ }
                        is Frame.ForwardAck -> listener.onForwardAck(frame.remotePort, frame.ok, frame.message)
                        is Frame.UdpForwardAck -> listener.onForwardAck(frame.remotePort, frame.ok, frame.message)
                        is Frame.DomainAck -> listener.onDomainAck(frame.kind, frame.domain, frame.ok, frame.message)
                        is Frame.OpenDomainStream -> {
                            val spec = domainByKey[frame.kind to frame.domain.lowercase()]
                            if (spec == null) {
                                listener.onStatus("server asked for unclaimed domain ${frame.domain}; refusing stream ${frame.streamId}")
                                sendQuietly(::send, Frame.StreamClose(frame.streamId))
                            } else {
                                openLocalStream(
                                    frame.streamId,
                                    spec.localHost,
                                    spec.localPort,
                                    "domain ${frame.domain}",
                                    ::send
                                )
                            }
                        }
                        is Frame.UdpPacket -> handleUdpPacket(frame, udpForwardByPort, ::send)
                        is Frame.UdpSessionClose -> closeUdpSession(frame.sessionId)
                        is Frame.ForwardRemoved -> listener.onStatus(
                            "server removed ${frame.kind} forward " +
                                (if (frame.domain.isNotEmpty()) frame.domain else ":${frame.remotePort}") +
                                ": ${frame.message}"
                        )
                        is Frame.UnregisterAck -> listener.onStatus(
                            "unregister ${frame.kind} " +
                                (if (frame.domain.isNotEmpty()) frame.domain else ":${frame.remotePort}") +
                                " ${if (frame.ok) "done" else "refused: ${frame.message}"}"
                        )
                        is Frame.ShellRun -> handleShellRun(frame, ::send)
                        is Frame.FileList -> handleFileList(frame, ::send)
                        is Frame.FileGet -> handleFileGet(frame, ::send)
                        is Frame.FilePut -> handleFilePut(frame, ::send)
                        is Frame.FileData -> {
                            val queue = uploads[frame.requestId]
                            if (queue != null && !queue.offer(frame)) {
                                // Bounded queue full: abort this upload
                                // rather than grow memory (backpressure).
                                uploads.remove(frame.requestId)
                                queue.offer(Frame.FileDataEnd(frame.requestId))
                                listener.onStatus("upload ${frame.requestId} aborted: too fast for this device")
                            }
                        }
                        is Frame.FileDataEnd -> uploads[frame.requestId]?.offer(frame)
                        is Frame.DesktopStart -> {
                            listener.onStatus("desktop session ${frame.sessionId} refused: sharing not available on Android")
                            send(
                                Frame.DesktopStartAck(
                                    frame.sessionId, false,
                                    "desktop sharing is not available in the Android client",
                                    0, 0
                                )
                            )
                        }
                        else -> { /* unknown or operator-only frame; ignore */ }
                    }
                }
            } finally {
                pingThread.interrupt()
            }
        } finally {
            closeQuietly(socket)
            if (controlSocket === socket) controlSocket = null
            for (s in streams.values) closeQuietly(s)
            streams.clear()
            localEof.clear()
            uploads.clear()
            for (s in udpSessions.values) s.close()
            udpSessions.clear()
            udpLastSeen.clear()
        }
    }

    private fun onOff(v: Boolean): String = if (v) "ON (opted in)" else "off"

    // -- forwards ---------------------------------------------------------

    private fun handleOpenStream(
        frame: Frame.OpenStream,
        forwardByPort: Map<Int, ForwardSpec>,
        send: (Frame) -> Unit
    ) {
        val fwd = forwardByPort[frame.remotePort]
        if (fwd == null) {
            listener.onStatus("server asked for unknown remote port ${frame.remotePort}; refusing stream ${frame.streamId}")
            sendQuietly(send, Frame.StreamClose(frame.streamId))
            return
        }
        openLocalStream(frame.streamId, fwd.localHost, fwd.localPort, "public :${frame.remotePort}", send)
    }

    /** Dial a local TCP service and serve [streamId] on it. Shared by
     *  TCP forwards and HTTP/HTTPS domain streams. */
    private fun openLocalStream(
        streamId: Int,
        localHost: String,
        localPort: Int,
        label: String,
        send: (Frame) -> Unit
    ) {
        if (streams.size >= MAX_STREAMS) {
            listener.onStatus("stream cap $MAX_STREAMS reached; refusing stream $streamId")
            sendQuietly(send, Frame.StreamClose(streamId))
            return
        }
        // Plain local TCP to the LAN service (its own protocol); only
        // the server control connection above is TLS.
        val local = Socket()
        try {
            local.connect(InetSocketAddress(localHost, localPort), 10_000)
        } catch (e: IOException) {
            listener.onStatus("cannot dial local $localHost:$localPort for stream $streamId")
            sendQuietly(send, Frame.StreamClose(streamId))
            closeQuietly(local)
            return
        }
        if (streams.putIfAbsent(streamId, local) != null) {
            listener.onStatus("duplicate stream $streamId; refusing")
            sendQuietly(send, Frame.StreamClose(streamId))
            closeQuietly(local)
            return
        }
        listener.onStatus("stream $streamId opened: $label -> local $localHost:$localPort")
        // Pump bytes from the local service into the control channel.
        // Writing blocks when the server is slow, which pauses the local
        // read: true backpressure, no intermediate queue.
        Thread({
            val buf = ByteArray(DATA_CHUNK_SIZE)
            try {
                val localIn = local.getInputStream()
                while (true) {
                    val n = localIn.read(buf)
                    if (n < 0) break
                    send(Frame.StreamData(streamId, buf.copyOf(n)))
                }
                // Local EOF: half-close towards the server; the other
                // direction may still deliver data.
                localEof.add(streamId)
                sendQuietly(send, Frame.StreamCloseWrite(streamId))
            } catch (e: IOException) {
                closeStream(streamId, send)
            }
        }, "ys-stream-$streamId").apply { isDaemon = true }.start()
    }

    /**
     * One inbound UDP datagram: find or create the connected local
     * socket for its session and pass the datagram to the local
     * service. Replies are pumped back as UdpPacket frames. Caps:
     * [MAX_UDP_SESSIONS] sessions, 60s idle reaping (checked on
     * each new datagram), oversize datagrams dropped.
     */
    private fun handleUdpPacket(
        frame: Frame.UdpPacket,
        udpForwardByPort: Map<Int, ForwardSpec>,
        send: (Frame) -> Unit
    ) {
        if (frame.data.size > MAX_UDP_PACKET_SIZE) return
        val fwd = udpForwardByPort[frame.remotePort] ?: return
        reapIdleUdpSessions()
        var socket = udpSessions[frame.sessionId]
        if (socket == null) {
            if (udpSessions.size >= MAX_UDP_SESSIONS) return
            val created = DatagramSocket()
            try {
                created.connect(InetSocketAddress(fwd.localHost, fwd.localPort))
            } catch (e: Exception) {
                created.close()
                listener.onStatus("cannot resolve local udp ${fwd.localHost}:${fwd.localPort}")
                return
            }
            val raced = udpSessions.putIfAbsent(frame.sessionId, created)
            if (raced != null) {
                created.close()
                socket = raced
            } else {
                socket = created
                startUdpReplyPump(frame.sessionId, frame.remotePort, created, send)
            }
        }
        udpLastSeen[frame.sessionId] = System.currentTimeMillis()
        try {
            socket.send(DatagramPacket(frame.data, frame.data.size))
        } catch (e: IOException) {
            closeUdpSession(frame.sessionId)
        }
    }

    private fun startUdpReplyPump(
        sessionId: Int,
        remotePort: Int,
        socket: DatagramSocket,
        send: (Frame) -> Unit
    ) {
        Thread({
            val buf = ByteArray(65536)
            try {
                while (true) {
                    val packet = DatagramPacket(buf, buf.size)
                    socket.receive(packet)
                    if (packet.length > MAX_UDP_PACKET_SIZE) continue
                    udpLastSeen[sessionId] = System.currentTimeMillis()
                    send(
                        Frame.UdpPacket(
                            sessionId,
                            remotePort,
                            buf.copyOf(packet.length)
                        )
                    )
                }
            } catch (e: IOException) {
                // Socket closed (reaped/stopped) or send failed:
                // drop the session either way.
                closeUdpSession(sessionId)
            }
        }, "ys-udp-$sessionId").apply { isDaemon = true }.start()
    }

    private fun closeUdpSession(sessionId: Int) {
        udpLastSeen.remove(sessionId)
        udpSessions.remove(sessionId)?.close()
    }

    private fun reapIdleUdpSessions() {
        val cutoff = System.currentTimeMillis() - UDP_IDLE_TIMEOUT_MS
        for ((sessionId, lastSeen) in udpLastSeen) {
            if (lastSeen < cutoff) closeUdpSession(sessionId)
        }
    }

    private fun closeStream(streamId: Int, send: ((Frame) -> Unit)?) {
        localEof.remove(streamId)
        val local = streams.remove(streamId) ?: return
        closeQuietly(local)
        if (send != null) sendQuietly(send, Frame.StreamClose(streamId))
    }

    // -- shell serving (opt-in, default off) ------------------------------

    private fun handleShellRun(frame: Frame.ShellRun, send: (Frame) -> Unit) {
        if (!serve.enableShell) {
            listener.onStatus("shell run refused (session ${frame.sessionId}): shell not enabled on this client")
            sendQuietly(
                send,
                Frame.ShellExit(
                    frame.sessionId, -1,
                    "shell is not enabled on this client (turn on the shell opt-in in the app)"
                )
            )
            return
        }
        if (frame.shell != "auto" && frame.shell != "sh") {
            sendQuietly(
                send,
                Frame.ShellExit(frame.sessionId, -1, "shell \"${frame.shell}\" is not available on Android (use auto/sh)")
            )
            return
        }
        if (!shellPermits.tryAcquire()) {
            sendQuietly(
                send,
                Frame.ShellExit(frame.sessionId, -1, "too many concurrent shell runs (max $MAX_SHELL_RUNS)")
            )
            return
        }
        // Never log the command text: it may contain passwords.
        listener.onStatus("shell run requested (session ${frame.sessionId})")
        Thread({
            try {
                runShell(frame, send)
            } finally {
                shellPermits.release()
            }
        }, "ys-serve-shell-${frame.sessionId}").apply { isDaemon = true }.start()
    }

    private fun runShell(frame: Frame.ShellRun, send: (Frame) -> Unit) {
        val timeoutSecs = when {
            frame.timeoutSecs <= 0 -> DEFAULT_SHELL_TIMEOUT_SECS
            else -> minOf(frame.timeoutSecs.toLong(), MAX_SHELL_TIMEOUT_SECS)
        }
        val process = try {
            val shellPath = if (File("/system/bin/sh").exists()) "/system/bin/sh" else "sh"
            val builder = ProcessBuilder(shellPath, "-c", frame.command)
            serve.fileRoot?.let { root ->
                root.mkdirs()
                builder.directory(root)
            }
            builder.start()
        } catch (e: Exception) {
            sendQuietly(send, Frame.ShellExit(frame.sessionId, -1, "cannot start shell: ${e.message}"))
            return
        }
        // Stdin closed: a command reading stdin gets EOF, never hangs us.
        try {
            process.outputStream.close()
        } catch (ignored: IOException) {
        }
        val sent = AtomicLong(0)
        val capped = AtomicBoolean(false)
        fun pump(input: java.io.InputStream, stream: Int): Thread {
            return Thread({
                val buf = ByteArray(DATA_CHUNK_SIZE)
                try {
                    while (true) {
                        val n = input.read(buf)
                        if (n < 0) break
                        if (sent.addAndGet(n.toLong()) > SHELL_OUTPUT_CAP) {
                            if (capped.compareAndSet(false, true)) {
                                listener.onStatus("shell session ${frame.sessionId} output cap reached; killing")
                                process.destroyForcibly()
                            }
                            break
                        }
                        send(Frame.ShellOutput(frame.sessionId, stream, buf.copyOf(n)))
                    }
                } catch (ignored: IOException) {
                    // process killed or control broke; exit frame follows
                }
            }, "ys-serve-shell-out-${frame.sessionId}-$stream").apply { isDaemon = true; start() }
        }
        val outThread = pump(process.inputStream, SHELL_STREAM_STDOUT)
        val errThread = pump(process.errorStream, SHELL_STREAM_STDERR)
        val finished = try {
            process.waitFor(timeoutSecs, TimeUnit.SECONDS)
        } catch (e: InterruptedException) {
            false
        }
        if (!finished) {
            process.destroyForcibly()
        }
        outThread.join(2_000)
        errThread.join(2_000)
        val (code, message) = when {
            capped.get() -> -1 to "output cap exceeded (${SHELL_OUTPUT_CAP / (1024 * 1024)} MiB)"
            !finished -> -1 to "timed out after ${timeoutSecs}s"
            else -> process.exitValue() to ""
        }
        sendQuietly(send, Frame.ShellExit(frame.sessionId, code, message))
    }

    // -- file serving (opt-in, default off, confined root) ----------------

    private fun filesEnabled(): Boolean = serve.enableFiles && serve.fileRoot != null

    private fun refuseFiles(send: (Frame) -> Unit, frame: Frame) {
        val message =
            "file access is not enabled on this client (turn on the files opt-in in the app)"
        when (frame) {
            is Frame.FileList ->
                sendQuietly(send, Frame.FileListResult(frame.requestId, false, message, emptyList()))
            is Frame.FileGet ->
                sendQuietly(send, Frame.FileGetMeta(frame.requestId, false, message, 0, ByteArray(32)))
            is Frame.FilePut ->
                sendQuietly(send, Frame.FilePutAck(frame.requestId, false, message))
            else -> { /* not a file request */ }
        }
    }

    /** Resolve [path] inside the file root; null when it escapes. */
    private fun resolveInRoot(path: String): File? {
        val root = serve.fileRoot ?: return null
        root.mkdirs()
        val rootCanon = root.canonicalFile
        val target = File(rootCanon, path).canonicalFile
        val rootPath = rootCanon.path
        return if (target.path == rootPath || target.path.startsWith(rootPath + File.separator)) {
            target
        } else {
            null
        }
    }

    private fun handleFileList(frame: Frame.FileList, send: (Frame) -> Unit) {
        if (!filesEnabled()) {
            refuseFiles(send, frame)
            return
        }
        Thread({
            val dir = resolveInRoot(frame.path)
            if (dir == null || !dir.isDirectory) {
                sendQuietly(
                    send,
                    Frame.FileListResult(frame.requestId, false, "not a directory inside the file root", emptyList())
                )
                return@Thread
            }
            val children = dir.listFiles()?.sortedBy { it.name } ?: emptyList()
            val truncated = children.size > MAX_LIST_ENTRIES
            val entries = children.take(MAX_LIST_ENTRIES).map { f ->
                FileEntry(
                    name = f.name,
                    isDir = f.isDirectory,
                    size = if (f.isFile) f.length() else 0L,
                    modified = f.lastModified() / 1000
                )
            }
            sendQuietly(
                send,
                Frame.FileListResult(
                    frame.requestId, true,
                    if (truncated) "truncated to $MAX_LIST_ENTRIES entries" else "",
                    entries
                )
            )
        }, "ys-serve-list-${frame.requestId}").apply { isDaemon = true }.start()
    }

    private fun handleFileGet(frame: Frame.FileGet, send: (Frame) -> Unit) {
        if (!filesEnabled()) {
            refuseFiles(send, frame)
            return
        }
        if (!transferPermits.tryAcquire()) {
            sendQuietly(
                send,
                Frame.FileGetMeta(frame.requestId, false, "too many concurrent transfers (max $MAX_TRANSFERS)", 0, ByteArray(32))
            )
            return
        }
        Thread({
            try {
                val file = resolveInRoot(frame.path)
                if (file == null || !file.isFile) {
                    sendQuietly(
                        send,
                        Frame.FileGetMeta(frame.requestId, false, "not a file inside the file root", 0, ByteArray(32))
                    )
                    return@Thread
                }
                if (file.length() > MAX_FILE_SIZE) {
                    sendQuietly(
                        send,
                        Frame.FileGetMeta(frame.requestId, false, "file too large (max ${MAX_FILE_SIZE / (1024 * 1024)} MiB)", 0, ByteArray(32))
                    )
                    return@Thread
                }
                val digest = MessageDigest.getInstance("SHA-256")
                FileInputStream(file).use { input ->
                    val buf = ByteArray(DATA_CHUNK_SIZE)
                    while (true) {
                        val n = input.read(buf)
                        if (n < 0) break
                        digest.update(buf, 0, n)
                    }
                }
                send(Frame.FileGetMeta(frame.requestId, true, "", file.length(), digest.digest()))
                // Stream chunks; each send blocks on the socket, which
                // pauses the file read (backpressure, no queue).
                FileInputStream(file).use { input ->
                    val buf = ByteArray(DATA_CHUNK_SIZE)
                    while (true) {
                        val n = input.read(buf)
                        if (n < 0) break
                        send(Frame.FileData(frame.requestId, buf.copyOf(n)))
                    }
                }
                send(Frame.FileDataEnd(frame.requestId))
            } catch (e: Exception) {
                listener.onStatus("file download ${frame.requestId} failed: ${e.message}")
            } finally {
                transferPermits.release()
            }
        }, "ys-serve-get-${frame.requestId}").apply { isDaemon = true }.start()
    }

    private fun handleFilePut(frame: Frame.FilePut, send: (Frame) -> Unit) {
        if (!filesEnabled()) {
            refuseFiles(send, frame)
            return
        }
        if (frame.size < 0 || frame.size > MAX_FILE_SIZE) {
            sendQuietly(
                send,
                Frame.FilePutAck(frame.requestId, false, "file too large (max ${MAX_FILE_SIZE / (1024 * 1024)} MiB)")
            )
            return
        }
        val target = resolveInRoot(frame.path)
        if (target == null || target.isDirectory) {
            sendQuietly(send, Frame.FilePutAck(frame.requestId, false, "path escapes the file root"))
            return
        }
        if (!transferPermits.tryAcquire()) {
            sendQuietly(
                send,
                Frame.FilePutAck(frame.requestId, false, "too many concurrent transfers (max $MAX_TRANSFERS)")
            )
            return
        }
        val queue = LinkedBlockingQueue<Frame>(UPLOAD_QUEUE_CAP)
        if (uploads.putIfAbsent(frame.requestId, queue) != null) {
            transferPermits.release()
            sendQuietly(send, Frame.FilePutAck(frame.requestId, false, "duplicate upload request id"))
            return
        }
        sendQuietly(send, Frame.FilePutAck(frame.requestId, true, ""))
        Thread({
            // Write to a temp file in the same directory, verify size +
            // SHA-256, then rename into place. A failed verification
            // deletes the temp file; the target is never half-written.
            val parent = target.parentFile ?: serve.fileRoot!!
            parent.mkdirs()
            val tmp = File(parent, ".ys-upload-${frame.requestId}-${System.nanoTime()}.tmp")
            var ok = false
            var message = ""
            try {
                val digest = MessageDigest.getInstance("SHA-256")
                var received = 0L
                FileOutputStream(tmp).use { fileOut ->
                    val deadlineMs = System.currentTimeMillis() + UPLOAD_IDLE_TIMEOUT_MS
                    while (true) {
                        val remaining = deadlineMs - System.currentTimeMillis()
                        if (remaining <= 0) throw IOException("upload idle timeout")
                        val chunk = queue.poll(remaining, TimeUnit.MILLISECONDS)
                            ?: throw IOException("upload idle timeout")
                        when (chunk) {
                            is Frame.FileData -> {
                                received += chunk.data.size
                                if (received > frame.size) throw IOException("received more than announced size")
                                digest.update(chunk.data)
                                fileOut.write(chunk.data)
                            }
                            is Frame.FileDataEnd -> break
                            else -> { /* ignore */ }
                        }
                    }
                }
                when {
                    received != frame.size ->
                        message = "size mismatch: received $received bytes, expected ${frame.size}"
                    !digest.digest().contentEquals(frame.sha256) ->
                        message = "sha256 mismatch: upload corrupted"
                    else -> {
                        if (target.exists()) target.delete()
                        if (tmp.renameTo(target)) {
                            ok = true
                        } else {
                            message = "cannot move uploaded file into place"
                        }
                    }
                }
            } catch (e: Exception) {
                message = e.message ?: "upload failed"
            } finally {
                uploads.remove(frame.requestId)
                if (!ok) tmp.delete()
                transferPermits.release()
            }
            sendQuietly(send, Frame.FileResult(frame.requestId, ok, message))
        }, "ys-serve-put-${frame.requestId}").apply { isDaemon = true }.start()
    }

    // -- helpers ----------------------------------------------------------

    private fun sendQuietly(send: (Frame) -> Unit, frame: Frame) {
        try {
            send(frame)
        } catch (ignored: IOException) {
            // control connection is going away anyway
        }
    }

    private fun closeQuietly(s: Socket?) {
        try {
            s?.close()
        } catch (ignored: IOException) {
        }
    }

    companion object {
        private const val MAX_FORWARDS = 64
        private const val MAX_STREAMS = 128
        private const val MAX_UDP_SESSIONS = 1024
        private const val UDP_IDLE_TIMEOUT_MS = 60_000L
        private const val MAX_SHELL_RUNS = 2
        private const val MAX_TRANSFERS = 4
        private const val MAX_LIST_ENTRIES = 512
        private const val MAX_FILE_SIZE = 100L * 1024 * 1024
        private const val SHELL_OUTPUT_CAP = 1024L * 1024
        private const val DEFAULT_SHELL_TIMEOUT_SECS = 60L
        private const val MAX_SHELL_TIMEOUT_SECS = 300L
        private const val UPLOAD_QUEUE_CAP = 64
        private const val UPLOAD_IDLE_TIMEOUT_MS = 600_000L
        private const val FRAME_DEADLINE_MS = 45_000
        private const val AUTH_REJECT_DELAY_MS = 60_000L
    }
}
