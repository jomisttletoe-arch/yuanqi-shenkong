// 元启深空 (yuanqi-shenkong) — Android client: tunnel client.
//
// Original code written for this project. Mirrors the Rust core's
// src/client.rs: one persistent control connection to the server,
// authenticate, announce a name, register forwards, dial the local
// service whenever the server opens a stream, answer pings, and
// reconnect with backoff (1s, doubling, max 30s) when the connection
// drops.
//
// This file has no Android dependency: it compiles on a plain JVM.

package dev.yuanqi.core

import java.io.DataInputStream
import java.io.IOException
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

/** One forward: the server listens on [remotePort] and sends the traffic
 *  to [localHost]:[localPort] on this device. */
data class ForwardSpec(val remotePort: Int, val localHost: String, val localPort: Int)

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
    private val listener: Listener
) {
    interface Listener {
        /** Human-readable status line (connected, reconnecting, error...). */
        fun onStatus(text: String)
        /** The server answered a RegisterForward. */
        fun onForwardAck(remotePort: Int, ok: Boolean, message: String)
    }

    private val running = AtomicBoolean(false)
    private val nextStreamId = AtomicInteger(1)

    @Volatile
    private var controlSocket: Socket? = null

    /** Open local sockets, by stream id. */
    private val streams = ConcurrentHashMap<Int, Socket>()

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
    }

    private fun runLoop() {
        var delayMs = 1000L
        val maxDelayMs = 30_000L
        while (running.get()) {
            try {
                runSession()
                listener.onStatus("control connection closed; reconnecting")
            } catch (e: Exception) {
                if (running.get()) {
                    listener.onStatus("session error: ${e.message}; reconnecting in ${delayMs}ms")
                }
            }
            if (!running.get()) break
            try {
                Thread.sleep(delayMs)
            } catch (e: InterruptedException) {
                break
            }
            delayMs = minOf(delayMs * 2, maxDelayMs)
        }
        listener.onStatus("tunnel client stopped")
    }

    /** One control session: connect, auth, register, serve until it breaks. */
    @Throws(IOException::class)
    private fun runSession() {
        val socket = Socket()
        socket.connect(InetSocketAddress(serverHost, serverPort), 10_000)
        controlSocket = socket
        val out = socket.getOutputStream()
        val input = DataInputStream(socket.getInputStream())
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
                    if (!auth.ok) throw IOException("server rejected auth: ${auth.message}")
                }
                null -> throw IOException("server closed connection during auth")
                else -> throw IOException("server sent an unexpected frame during auth")
            }
            socket.soTimeout = 0 // main loop blocks without a timeout
            listener.onStatus("authenticated with $serverHost:$serverPort")

            // Announce ourselves so an operator can pick this client by name.
            send(Frame.ClientHello(clientName))

            // Register all forwards.
            for (fwd in forwards) {
                send(Frame.RegisterForward(fwd.remotePort, fwd.localHost, fwd.localPort))
            }
            if (forwards.isEmpty()) {
                listener.onStatus("no forwards configured; waiting for server instructions")
            } else {
                listener.onStatus("registered ${forwards.size} forward(s)")
            }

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
            try {
                while (running.get()) {
                    val frame = FrameCodec.readFrame(input) ?: throw IOException("server closed control connection")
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
                        is Frame.StreamClose -> closeStream(frame.streamId, null)
                        is Frame.Ping -> send(Frame.Pong)
                        is Frame.Pong -> { /* keepalive answer; nothing to do */ }
                        is Frame.ForwardAck -> listener.onForwardAck(frame.remotePort, frame.ok, frame.message)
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
        }
    }

    private fun handleOpenStream(
        frame: Frame.OpenStream,
        forwardByPort: Map<Int, ForwardSpec>,
        send: (Frame) -> Unit
    ) {
        val fwd = forwardByPort[frame.remotePort]
        if (fwd == null) {
            listener.onStatus("server asked for unknown remote port ${frame.remotePort}; refusing stream ${frame.streamId}")
            try {
                send(Frame.StreamClose(frame.streamId))
            } catch (e: IOException) {
                // control connection is going away anyway
            }
            return
        }
        val streamId = frame.streamId
        val local = Socket()
        try {
            local.connect(InetSocketAddress(fwd.localHost, fwd.localPort), 10_000)
        } catch (e: IOException) {
            listener.onStatus("cannot dial local ${fwd.localHost}:${fwd.localPort} for stream $streamId")
            try {
                send(Frame.StreamClose(streamId))
            } catch (ignored: IOException) {
            }
            closeQuietly(local)
            return
        }
        streams[streamId] = local
        listener.onStatus("stream $streamId opened: public :${frame.remotePort} -> local ${fwd.localHost}:${fwd.localPort}")
        // Pump bytes from the local service into the control channel.
        Thread({
            val buf = ByteArray(DATA_CHUNK_SIZE)
            try {
                val localIn = local.getInputStream()
                while (true) {
                    val n = localIn.read(buf)
                    if (n < 0) break
                    send(Frame.StreamData(streamId, buf.copyOf(n)))
                }
            } catch (e: IOException) {
                // local side closed or control broke; fall through
            } finally {
                closeStream(streamId, send)
            }
        }, "ys-stream-$streamId").apply { isDaemon = true }.start()
    }

    private fun closeStream(streamId: Int, send: ((Frame) -> Unit)?) {
        val local = streams.remove(streamId) ?: return
        closeQuietly(local)
        if (send != null) {
            try {
                send(Frame.StreamClose(streamId))
            } catch (ignored: IOException) {
            }
        }
    }

    private fun closeQuietly(s: Socket?) {
        try {
            s?.close()
        } catch (ignored: IOException) {
        }
    }

    @Suppress("unused")
    private fun nextStreamId(): Int = nextStreamId.getAndIncrement()
}
