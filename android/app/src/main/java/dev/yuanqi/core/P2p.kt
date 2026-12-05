// 元启深空 (yuanqi-shenkong) — Android client: P2P direct link.
//
// Original code written for this project. It mirrors the Rust core's
// src/p2p.rs wire-for-wire: the server coordinates signalling over
// the authenticated TLS control channels (one-time session id +
// punch token, UDP candidates, ephemeral X25519 public keys), both
// ends punch UDP holes towards each other, and the established path
// carries a reliable ordered byte stream of AES-256-GCM sealed
// packets (per-direction keys from X25519 + HKDF bound to the
// token/session, header as AAD, monotonic packet sequence in the
// nonce, replay window). There is no plaintext mode: a packet that
// does not verify is dropped, and any failure falls back to the
// server relay exactly as before. Opt-in on both ends, default off.
//
// X25519 is implemented here in pure Kotlin (BigInteger Montgomery
// ladder) because the platform only exposes it from API 33 and
// minSdk is 26. AES-256-GCM and HKDF use javax.crypto / HmacSHA256,
// available since long before API 26.
//
// This file has no Android dependency: it compiles on a plain JVM.

package dev.yuanqi.core

import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.math.BigInteger
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.security.SecureRandom
import java.util.TreeMap
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/** Which side of a direct link this end is (picks key direction). */
enum class P2pRole(val wire: Int) { OPERATOR(1), CLIENT(2) }

private const val HEADER_LEN = 44
private const val TAG_LEN = 16
private const val MAX_PAYLOAD = 1100
private const val MAX_PACKET = HEADER_LEN + MAX_PAYLOAD + TAG_LEN
private const val SEND_WINDOW = 128
private const val RECV_WINDOW = 256
private const val KEEPALIVE_MS = 5_000L
private const val DEAD_TIMEOUT_MS = 15_000L
private const val HELLO_INTERVAL_MS = 100L
private const val WRITE_QUEUE_BYTES = 1024 * 1024

private const val PKT_HELLO = 1
private const val PKT_HELLO_ACK = 2
private const val PKT_DATA = 3
private const val PKT_ACK = 4
private const val PKT_FIN = 5
private const val PKT_PING = 6

/** Signalling TTL the server gives a pending punch session. */
const val P2P_SIGNAL_TTL_SECS = 30

/** How long both ends keep punching before giving up to relay. */
const val P2P_PUNCH_TIMEOUT_MS = 8_000L

/** Most candidates one end may announce. */
const val P2P_MAX_CANDIDATES = 8

// ---------------------------------------------------------------------------
// X25519 (RFC 7748), pure Kotlin.
// ---------------------------------------------------------------------------

object X25519 {
    private val P: BigInteger =
        BigInteger.ONE.shiftLeft(255).subtract(BigInteger.valueOf(19))
    private val A24: BigInteger = BigInteger.valueOf(121665)

    private fun decodeLittleEndian(bytes: ByteArray): BigInteger {
        val reversed = ByteArray(bytes.size + 1)
        for (i in bytes.indices) reversed[bytes.size - i] = bytes[i]
        return BigInteger(reversed)
    }

    private fun encodeLittleEndian(value: BigInteger): ByteArray {
        val out = ByteArray(32)
        var v = value
        val mask = BigInteger.valueOf(0xFF)
        for (i in 0 until 32) {
            out[i] = v.and(mask).toInt().toByte()
            v = v.shiftRight(8)
        }
        return out
    }

    private fun clamp(scalar: ByteArray): ByteArray {
        val k = scalar.copyOf()
        k[0] = (k[0].toInt() and 248).toByte()
        k[31] = (k[31].toInt() and 127).toByte()
        k[31] = (k[31].toInt() or 64).toByte()
        return k
    }

    /** X25519(scalar, uCoordinate); both 32-byte little-endian. */
    fun multiply(scalar: ByteArray, uCoordinate: ByteArray): ByteArray {
        require(scalar.size == 32 && uCoordinate.size == 32)
        val k = decodeLittleEndian(clamp(scalar))
        val uBytes = uCoordinate.copyOf()
        uBytes[31] = (uBytes[31].toInt() and 127).toByte()
        val x1 = decodeLittleEndian(uBytes).mod(P)
        var x2 = BigInteger.ONE
        var z2 = BigInteger.ZERO
        var x3 = x1
        var z3 = BigInteger.ONE
        var swap = 0
        for (t in 254 downTo 0) {
            val bit = if (k.testBit(t)) 1 else 0
            swap = swap xor bit
            if (swap == 1) {
                x2 = x3.also { x3 = x2 }
                z2 = z3.also { z3 = z2 }
            }
            swap = bit
            val a = x2.add(z2).mod(P)
            val aa = a.multiply(a).mod(P)
            val b = x2.subtract(z2).mod(P)
            val bb = b.multiply(b).mod(P)
            val e = aa.subtract(bb).mod(P)
            val c = x3.add(z3).mod(P)
            val d = x3.subtract(z3).mod(P)
            val da = d.multiply(a).mod(P)
            val cb = c.multiply(b).mod(P)
            x3 = da.add(cb).mod(P).let { it.multiply(it).mod(P) }
            z3 = x1.multiply(da.subtract(cb).mod(P).let { it.multiply(it).mod(P) }).mod(P)
            x2 = aa.multiply(bb).mod(P)
            z2 = e.multiply(aa.add(A24.multiply(e)).mod(P)).mod(P)
        }
        if (swap == 1) {
            x2 = x3.also { x3 = x2 }
            z2 = z3.also { z3 = z2 }
        }
        val result = x2.multiply(z2.modPow(P.subtract(BigInteger.TWO), P)).mod(P)
        return encodeLittleEndian(result)
    }

    /** Public key for a private scalar: X25519(scalar, basepoint 9). */
    fun publicKey(privateKey: ByteArray): ByteArray {
        val base = ByteArray(32)
        base[0] = 9
        return multiply(privateKey, base)
    }
}

/** One ephemeral X25519 key pair for a single punch session. */
class EphemeralKey private constructor(
    private val privateKey: ByteArray,
    val publicKey: ByteArray
) {
    /**
     * Agree with the peer's ephemeral public key and derive the
     * per-direction packet keys, bound to the one-time token and
     * session id. Throws on a small-order peer key (all-zero
     * shared secret), exactly like the Rust core.
     */
    @Throws(IOException::class)
    fun derive(
        peerPublic: ByteArray,
        token: ByteArray,
        sessionId: ByteArray,
        role: P2pRole
    ): LinkKeys {
        val shared = X25519.multiply(privateKey, peerPublic)
        if (shared.all { it == 0.toByte() }) {
            throw IOException("peer sent a small-order X25519 key")
        }
        return LinkKeys.fromShared(shared, token, sessionId, role)
    }

    companion object {
        fun generate(): EphemeralKey {
            val priv = ByteArray(32)
            SecureRandom().nextBytes(priv)
            return EphemeralKey(priv, X25519.publicKey(priv))
        }
    }
}

/** Per-direction AEAD keys + nonce prefixes for one link. */
class LinkKeys private constructor(
    private val sendKey: ByteArray,
    private val recvKey: ByteArray,
    private val sendNoncePrefix: ByteArray,
    private val recvNoncePrefix: ByteArray
) {
    private fun nonce(prefix: ByteArray, pktSeq: Long): ByteArray {
        val n = ByteArray(12)
        System.arraycopy(prefix, 0, n, 0, 4)
        for (i in 0 until 8) n[4 + i] = (pktSeq ushr (56 - 8 * i)).toByte()
        return n
    }

    fun seal(header: ByteArray, pktSeq: Long, plaintext: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(
            Cipher.ENCRYPT_MODE,
            SecretKeySpec(sendKey, "AES"),
            GCMParameterSpec(TAG_LEN * 8, nonce(sendNoncePrefix, pktSeq))
        )
        cipher.updateAAD(header)
        val sealed = cipher.doFinal(plaintext)
        val out = ByteArray(HEADER_LEN + sealed.size)
        System.arraycopy(header, 0, out, 0, HEADER_LEN)
        System.arraycopy(sealed, 0, out, HEADER_LEN, sealed.size)
        return out
    }

    /** Plaintext, or null when the packet does not verify. */
    fun open(header: ByteArray, pktSeq: Long, ciphertext: ByteArray): ByteArray? {
        return try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(
                Cipher.DECRYPT_MODE,
                SecretKeySpec(recvKey, "AES"),
                GCMParameterSpec(TAG_LEN * 8, nonce(recvNoncePrefix, pktSeq))
            )
            cipher.updateAAD(header)
            cipher.doFinal(ciphertext)
        } catch (e: Exception) {
            null
        }
    }

    companion object {
        private fun hkdf(salt: ByteArray, ikm: ByteArray, info: String, outLen: Int): ByteArray {
            val mac = Mac.getInstance("HmacSHA256")
            mac.init(SecretKeySpec(salt, "HmacSHA256"))
            val prk = mac.doFinal(ikm)
            val out = ByteArray(outLen)
            var previous = ByteArray(0)
            var written = 0
            var counter = 1
            while (written < outLen) {
                mac.init(SecretKeySpec(prk, "HmacSHA256"))
                mac.update(previous)
                mac.update(info.toByteArray(Charsets.UTF_8))
                mac.update(counter.toByte())
                previous = mac.doFinal()
                val take = minOf(previous.size, outLen - written)
                System.arraycopy(previous, 0, out, written, take)
                written += take
                counter++
            }
            return out
        }

        fun fromShared(
            shared: ByteArray,
            token: ByteArray,
            sessionId: ByteArray,
            role: P2pRole
        ): LinkKeys {
            val salt = token + sessionId
            val opKey = hkdf(salt, shared, "yuanqi-p2p/1 operator->client key", 32)
            val cliKey = hkdf(salt, shared, "yuanqi-p2p/1 client->operator key", 32)
            val opNonce = hkdf(salt, shared, "yuanqi-p2p/1 operator->client nonce", 4)
            val cliNonce = hkdf(salt, shared, "yuanqi-p2p/1 client->operator nonce", 4)
            return when (role) {
                P2pRole.OPERATOR -> LinkKeys(opKey, cliKey, opNonce, cliNonce)
                P2pRole.CLIENT -> LinkKeys(cliKey, opKey, cliNonce, opNonce)
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Candidates + reflector.
// ---------------------------------------------------------------------------

object P2pCandidates {
    /** Parse and validate a candidate list from signalling. */
    fun parse(raw: List<String>): List<InetSocketAddress> {
        val out = ArrayList<InetSocketAddress>()
        for (s in raw.take(P2P_MAX_CANDIDATES * 2)) {
            val addr = parseOne(s) ?: continue
            if (addr.port != 0 && !addr.address.isAnyLocalAddress &&
                !addr.address.isMulticastAddress && addr !in out
            ) {
                out.add(addr)
            }
            if (out.size >= P2P_MAX_CANDIDATES) break
        }
        return out
    }

    private fun parseOne(s: String): InetSocketAddress? {
        val trimmed = s.trim()
        val host: String
        val port: Int
        if (trimmed.startsWith("[")) {
            val close = trimmed.indexOf(']')
            if (close < 0 || close + 1 >= trimmed.length || trimmed[close + 1] != ':') return null
            host = trimmed.substring(1, close)
            port = trimmed.substring(close + 2).toIntOrNull() ?: return null
        } else {
            val colon = trimmed.lastIndexOf(':')
            if (colon <= 0) return null
            host = trimmed.substring(0, colon)
            port = trimmed.substring(colon + 1).toIntOrNull() ?: return null
        }
        if (port !in 1..65535) return null
        // Numeric literals only: never resolve names from signalling.
        val ip = try {
            val parts = host.split('.')
            if (parts.size == 4 && parts.all { it.toIntOrNull() in 0..255 }) {
                InetAddress.getByAddress(
                    ByteArray(4) { parts[it].toInt().toByte() }
                )
            } else if (host.contains(':')) {
                InetAddress.getByName(host)
            } else {
                return null
            }
        } catch (e: Exception) {
            return null
        }
        return InetSocketAddress(ip, port)
    }

    fun format(addrs: List<InetSocketAddress>): List<String> = addrs.map { a ->
        val host = a.address.hostAddress.substringBefore('%')
        if (host.contains(':')) "[$host]:${a.port}" else "$host:${a.port}"
    }

    /**
     * Reserve a local UDP port and gather candidates for it:
     * server-reflexive (via the server's UDP reflector on its
     * control port, best effort), LAN (route towards the server),
     * loopback. IPv4 only, like the Rust core.
     */
    @Throws(IOException::class)
    fun gather(server: InetSocketAddress?): Pair<Int, List<InetSocketAddress>> {
        val probe = DatagramSocket(null)
        probe.reuseAddress = true
        probe.bind(InetSocketAddress(0))
        val port = probe.localPort
        probe.close()
        val candidates = ArrayList<InetSocketAddress>()
        if (server != null && server.address.address.size == 4) {
            queryReflector(port, server)?.let { candidates.add(it) }
            try {
                DatagramSocket().use { s ->
                    s.connect(server)
                    val local = s.localAddress
                    if (local != null && !local.isAnyLocalAddress) {
                        val lan = InetSocketAddress(local, port)
                        if (lan !in candidates) candidates.add(lan)
                    }
                }
            } catch (ignored: Exception) {
            }
        }
        val loopback = InetSocketAddress(InetAddress.getByName("127.0.0.1"), port)
        if (loopback !in candidates) candidates.add(loopback)
        return port to candidates.take(P2P_MAX_CANDIDATES)
    }

    private fun queryReflector(localPort: Int, server: InetSocketAddress): InetSocketAddress? {
        val socket = DatagramSocket(null)
        try {
            socket.reuseAddress = true
            socket.bind(InetSocketAddress(localPort))
            socket.connect(server)
            socket.soTimeout = 900
            val nonce = ByteArray(16)
            SecureRandom().nextBytes(nonce)
            val probe = ByteArray(64)
            System.arraycopy("YQSR".toByteArray(Charsets.UTF_8), 0, probe, 0, 4)
            System.arraycopy(nonce, 0, probe, 4, 16)
            socket.send(DatagramPacket(probe, probe.size))
            val buf = ByteArray(256)
            while (true) {
                val packet = DatagramPacket(buf, buf.size)
                socket.receive(packet)
                val data = packet.data
                if (packet.length < 20) continue
                if (String(data, 0, 4, Charsets.UTF_8) != "YQSA") continue
                if (!data.copyOfRange(4, 20).contentEquals(nonce)) continue
                val text = String(data, 20, packet.length - 20, Charsets.UTF_8)
                    .trimEnd('\u0000')
                val addr = parseOne(text.trim()) ?: return null
                return if (addr.port != 0) addr else null
            }
        } catch (e: Exception) {
            return null
        } finally {
            socket.close()
        }
    }
}

/**
 * Single-use guard for punch session ids on the answering end:
 * an offer whose session id was already seen is refused.
 */
class SeenSessions {
    private val seen = HashMap<String, Long>()

    @Synchronized
    fun checkAndRecord(sessionId: ByteArray): Boolean {
        val now = System.currentTimeMillis()
        val ttlMs = P2P_SIGNAL_TTL_SECS * 4_000L
        seen.entries.removeIf { now - it.value >= ttlMs }
        val key = sessionId.joinToString("") { "%02x".format(it) }
        if (seen.containsKey(key)) return false
        if (seen.size >= 1024) return false
        seen[key] = now
        return true
    }
}

// ---------------------------------------------------------------------------
// Packet header + link state (mirrors the Rust LinkState).
// ---------------------------------------------------------------------------

internal class Header(
    val ty: Int,
    val sessionId: ByteArray,
    val pktSeq: Long,
    val dataSeq: Int,
    val ack: Int,
    val ackBits: Int,
    val window: Int
) {
    fun encode(): ByteArray {
        val h = ByteArray(HEADER_LEN)
        h[0] = 'Y'.code.toByte()
        h[1] = 'Q'.code.toByte()
        h[2] = 1
        h[3] = ty.toByte()
        System.arraycopy(sessionId, 0, h, 4, 16)
        for (i in 0 until 8) h[20 + i] = (pktSeq ushr (56 - 8 * i)).toByte()
        putU32(h, 28, dataSeq)
        putU32(h, 32, ack)
        putU32(h, 36, ackBits)
        h[40] = (window ushr 8).toByte()
        h[41] = window.toByte()
        return h
    }

    companion object {
        private fun putU32(h: ByteArray, off: Int, v: Int) {
            h[off] = (v ushr 24).toByte()
            h[off + 1] = (v ushr 16).toByte()
            h[off + 2] = (v ushr 8).toByte()
            h[off + 3] = v.toByte()
        }

        private fun getU32(b: ByteArray, off: Int): Int =
            ((b[off].toInt() and 0xFF) shl 24) or
                ((b[off + 1].toInt() and 0xFF) shl 16) or
                ((b[off + 2].toInt() and 0xFF) shl 8) or
                (b[off + 3].toInt() and 0xFF)

        fun decode(bytes: ByteArray, length: Int): Header? {
            if (length < HEADER_LEN + TAG_LEN) return null
            if (bytes[0] != 'Y'.code.toByte() || bytes[1] != 'Q'.code.toByte()) return null
            if (bytes[2].toInt() != 1) return null
            var pktSeq = 0L
            for (i in 0 until 8) {
                pktSeq = (pktSeq shl 8) or (bytes[20 + i].toLong() and 0xFF)
            }
            return Header(
                ty = bytes[3].toInt() and 0xFF,
                sessionId = bytes.copyOfRange(4, 20),
                pktSeq = pktSeq,
                dataSeq = getU32(bytes, 28),
                ack = getU32(bytes, 32),
                ackBits = getU32(bytes, 36),
                window = ((bytes[40].toInt() and 0xFF) shl 8) or
                    (bytes[41].toInt() and 0xFF)
            )
        }
    }
}

/** Replay window over packet sequences (highest + recent set). */
private class ReplayWindow {
    private var highest: Long? = null
    private val seen = HashSet<Long>()

    fun checkAndRecord(seq: Long): Boolean {
        val high = highest
        if (high == null) {
            highest = seq
            seen.add(seq)
            return true
        }
        if (java.lang.Long.compareUnsigned(seq, high) > 0) {
            highest = seq
            seen.add(seq)
            // Everything recorded so far is < seq (unsigned).
            seen.removeIf {
                java.lang.Long.compareUnsigned(seq - it, 128) >= 0
            }
            return true
        }
        val back = high - seq
        if (java.lang.Long.compareUnsigned(back, 128) >= 0) return false
        return seen.add(seq)
    }
}

private fun seqLt(a: Int, b: Int): Boolean = a - b < 0
private fun seqLe(a: Int, b: Int): Boolean = a == b || seqLt(a, b)

internal class Unacked(
    val dataSeq: Int,
    val ty: Int,
    val payload: ByteArray,
    var sentAtMs: Long,
    var retries: Int
)

internal class LinkState(
    private val keys: LinkKeys,
    private val sessionId: ByteArray,
    val role: P2pRole
) {
    private var nextPktSeq = 1L
    private val replay = ReplayWindow()
    var nextDataSeq = 1
    private var sendBase = 1
    val unacked = TreeMap<Int, Unacked>(compareBy { it })
    val pendingWrite = java.io.ByteArrayOutputStream()
    var finQueued = false
    var finSeq: Int? = null
    var finAcked = false
    var peerWindow = SEND_WINDOW
    private var srttMs = 100L
    var recvNext = 1
    val reorder = HashMap<Int, Pair<Int, ByteArray>>()
    var recvEof = false
    val pendingInbound = ArrayDeque<Pair<Header, ByteArray>>()
    var lastRecvMs = System.currentTimeMillis()
    var lastSendMs = System.currentTimeMillis()

    private fun ackFields(): Pair<Int, Int> {
        val ack = recvNext - 1
        var bits = 0
        for (i in 0 until 32) {
            if (reorder.containsKey(recvNext + i)) bits = bits or (1 shl i)
        }
        return ack to bits
    }

    fun buildPacket(ty: Int, dataSeq: Int, payload: ByteArray): ByteArray {
        val (ack, ackBits) = ackFields()
        val window = minOf(RECV_WINDOW - reorder.size, 0xFFFF).coerceAtLeast(0)
        val header = Header(ty, sessionId, nextPktSeq, dataSeq, ack, ackBits, window)
        nextPktSeq += 1
        if (nextPktSeq == 0L) nextPktSeq = 1
        lastSendMs = System.currentTimeMillis()
        return keys.seal(header.encode(), header.pktSeq, payload)
    }

    /** Verify a received packet; null = drop. */
    fun verify(packet: ByteArray, length: Int): Pair<Header, ByteArray>? {
        val header = Header.decode(packet, length) ?: return null
        if (!header.sessionId.contentEquals(sessionId)) return null
        val headerBytes = packet.copyOfRange(0, HEADER_LEN)
        val plain = keys.open(
            headerBytes, header.pktSeq,
            packet.copyOfRange(HEADER_LEN, length)
        ) ?: return null
        if (!replay.checkAndRecord(header.pktSeq)) return null
        lastRecvMs = System.currentTimeMillis()
        return header to plain
    }

    fun rtoMs(): Long = (srttMs * 2).coerceIn(60, 2000)

    fun applyAck(ack: Int, ackBits: Int) {
        val now = System.currentTimeMillis()
        var sample: Long? = null
        val acked = unacked.keys.filter { seq ->
            if (seqLe(seq, ack)) {
                true
            } else {
                val diff = seq - ack
                diff in 1..32 && ackBits and (1 shl (diff - 1)) != 0
            }
        }
        for (seq in acked) {
            val u = unacked.remove(seq) ?: continue
            if (u.retries == 0) sample = now - u.sentAtMs
            if (seq == finSeq) finAcked = true
        }
        while (seqLt(sendBase, ack + 1) && !unacked.containsKey(sendBase)) {
            sendBase += 1
            if (sendBase == nextDataSeq) break
        }
        val rtt = sample
        if (rtt != null && rtt > 0) {
            srttMs = (srttMs * 7 + rtt) / 8
        }
    }
}

// ---------------------------------------------------------------------------
// The live link: reliable ordered byte stream over the punched path.
// ---------------------------------------------------------------------------

/** Bounded byte queue between the writer and the link thread. */
private class WriteQueue {
    private val lock = Object()
    private val queue = ArrayDeque<ByteArray?>() // null = shutdown
    private var bytes = 0
    @Volatile var closed = false
        private set

    @Throws(IOException::class)
    fun push(data: ByteArray) {
        synchronized(lock) {
            while (!closed && bytes > 0 && bytes + data.size > WRITE_QUEUE_BYTES) {
                lock.wait(100)
            }
            if (closed) throw IOException("p2p link closed")
            bytes += data.size
            queue.addLast(data)
            lock.notifyAll()
        }
    }

    fun pushShutdown() {
        synchronized(lock) {
            if (!closed) {
                queue.addLast(null)
                lock.notifyAll()
            }
        }
    }

    /** Drain into [pending] up to [cap]; true when shutdown seen. */
    fun drainInto(pending: java.io.ByteArrayOutputStream, cap: Int): Boolean {
        synchronized(lock) {
            var shutdown = false
            while (pending.size() < cap) {
                if (queue.isEmpty()) break
                val head = queue.first()
                if (head == null) {
                    queue.removeFirst()
                    shutdown = true
                    break
                }
                queue.removeFirst()
                bytes -= head.size
                pending.write(head)
            }
            lock.notifyAll()
            return shutdown
        }
    }

    fun close() {
        synchronized(lock) {
            closed = true
            lock.notifyAll()
        }
    }
}

/**
 * A live direct link. [input]/[output] carry the same length-
 * prefixed frames as the relay connection. [close] winds the link
 * down (FIN, then close); [isClosed] flips when the link thread
 * ends for any reason (dead timeout, peer FIN, local close).
 */
class P2pLink internal constructor(
    val peer: InetSocketAddress,
    private val socket: DatagramSocket,
    private val state: LinkState
) {
    private val readQueue = LinkedBlockingQueue<ByteArray>()
    private val writeQueue = WriteQueue()
    private val closeFlag = AtomicBoolean(false)
    @Volatile private var closedFlag = false

    val isClosed: Boolean get() = closedFlag

    val input: InputStream = object : InputStream() {
        private var current: ByteArray? = null
        private var pos = 0
        private var eof = false

        override fun read(): Int {
            val one = ByteArray(1)
            val n = read(one, 0, 1)
            return if (n < 0) -1 else one[0].toInt() and 0xFF
        }

        override fun read(b: ByteArray, off: Int, len: Int): Int {
            if (len == 0) return 0
            while (true) {
                val cur = current
                if (cur != null && pos < cur.size) {
                    val take = minOf(len, cur.size - pos)
                    System.arraycopy(cur, pos, b, off, take)
                    pos += take
                    if (pos >= cur.size) {
                        current = null
                        pos = 0
                    }
                    return take
                }
                if (eof) return -1
                val chunk = try {
                    readQueue.take()
                } catch (e: InterruptedException) {
                    throw IOException("interrupted")
                }
                if (chunk.isEmpty()) {
                    eof = true
                    return -1
                }
                current = chunk
                pos = 0
            }
        }
    }

    val output: OutputStream = object : OutputStream() {
        @Volatile private var writeClosed = false

        override fun write(b: Int) = write(byteArrayOf(b.toByte()), 0, 1)

        override fun write(b: ByteArray, off: Int, len: Int) {
            if (writeClosed) throw IOException("p2p link closed")
            var done = 0
            while (done < len) {
                val take = minOf(len - done, MAX_PAYLOAD * 16)
                writeQueue.push(b.copyOfRange(off + done, off + done + take))
                done += take
            }
        }

        override fun flush() {
            // Bytes are handed to the link thread synchronously.
        }

        override fun close() {
            if (!writeClosed) {
                writeClosed = true
                writeQueue.pushShutdown()
            }
        }
    }

    /** Graceful close: queue FIN and let the link thread wind down. */
    fun close() {
        closeFlag.set(true)
    }

    /**
     * Immediate close for disconnect cleanup: wake blocked readers
     * (EOF) and writers (closed queue) and close the socket now,
     * instead of leaving them parked until FIN is acked or the
     * dead-timeout fires. Idempotent.
     */
    fun closeNow() {
        closeFlag.set(true)
        writeQueue.close()
        readQueue.clear()
        readQueue.offer(ByteArray(0))
        closedFlag = true
        try {
            socket.close()
        } catch (ignored: Exception) {
        }
    }

    internal fun start() {
        Thread({ linkLoop() }, "ys-p2p-link").apply { isDaemon = true }.start()
    }

    private fun sendRaw(packet: ByteArray) {
        try {
            val datagram = if (socket.isConnected) {
                DatagramPacket(packet, packet.size)
            } else {
                DatagramPacket(packet, packet.size, peer)
            }
            socket.send(datagram)
        } catch (ignored: Exception) {
        }
    }

    private fun linkLoop() {
        val buf = ByteArray(MAX_PACKET)
        // Confirm the path at once (the client side of the punch
        // waits for one verified packet after its HelloAck).
        sendRaw(state.buildPacket(PKT_ACK, 0, ByteArray(0)))
        var writeOpen = true
        var eofSent = false
        val inbound = ArrayDeque<Pair<Header, ByteArray>>()
        inbound.addAll(state.pendingInbound)
        state.pendingInbound.clear()
        try {
            socket.soTimeout = 20
        } catch (ignored: Exception) {
        }
        loop@ while (true) {
            // Deliver in-order received bytes / EOF to the reader.
            while (true) {
                val entry = state.reorder.remove(state.recvNext) ?: break
                state.recvNext += 1
                if (state.recvNext == 0) state.recvNext = 1
                val (ty, payload) = entry
                if (ty == PKT_FIN) {
                    state.recvEof = true
                } else if (payload.isNotEmpty()) {
                    readQueue.offer(payload)
                }
            }
            if (state.recvEof && !eofSent) {
                eofSent = true
                readQueue.offer(ByteArray(0))
            }
            if (writeOpen && state.pendingWrite.size() < 256 * 1024) {
                if (writeQueue.drainInto(state.pendingWrite, 256 * 1024)) {
                    writeOpen = false
                    state.finQueued = true
                }
            }
            // Move queued write bytes into packets within the window.
            while (true) {
                val window = minOf(SEND_WINDOW, maxOf(state.peerWindow, 1))
                if (state.unacked.size >= window) break
                val pending = state.pendingWrite.toByteArray()
                if (pending.isNotEmpty()) {
                    val take = minOf(pending.size, MAX_PAYLOAD)
                    val payload = pending.copyOfRange(0, take)
                    state.pendingWrite.reset()
                    if (pending.size > take) {
                        state.pendingWrite.write(pending, take, pending.size - take)
                    }
                    val seq = state.nextDataSeq
                    state.nextDataSeq += 1
                    if (state.nextDataSeq == 0) state.nextDataSeq = 1
                    sendRaw(state.buildPacket(PKT_DATA, seq, payload))
                    state.unacked[seq] = Unacked(
                        seq, PKT_DATA, payload, System.currentTimeMillis(), 0
                    )
                } else if (state.finQueued && state.finSeq == null) {
                    val seq = state.nextDataSeq
                    state.nextDataSeq += 1
                    if (state.nextDataSeq == 0) state.nextDataSeq = 1
                    state.finSeq = seq
                    sendRaw(state.buildPacket(PKT_FIN, seq, ByteArray(0)))
                    state.unacked[seq] = Unacked(
                        seq, PKT_FIN, ByteArray(0), System.currentTimeMillis(), 0
                    )
                } else {
                    break
                }
            }
            if (state.finAcked && state.unacked.isEmpty() && eofSent) break@loop
            if (closeFlag.get() && !state.finQueued) {
                state.finQueued = true
                writeOpen = false
            }
            // Receive one packet (20ms tick when idle).
            try {
                val packet = DatagramPacket(buf, buf.size)
                socket.receive(packet)
                val verified = state.verify(packet.data, packet.length)
                if (verified != null) inbound.addLast(verified)
            } catch (e: java.net.SocketTimeoutException) {
                // tick
            } catch (e: Exception) {
                break@loop
            }
            val now = System.currentTimeMillis()
            if (now - state.lastRecvMs > DEAD_TIMEOUT_MS) break@loop
            // Retransmit overdue unacked packets (bounded per tick).
            val rto = state.rtoMs()
            val overdue = state.unacked.values
                .filter { now - it.sentAtMs >= rto }
                .take(16)
            for (u in overdue) {
                u.sentAtMs = now
                u.retries += 1
                sendRaw(state.buildPacket(u.ty, u.dataSeq, u.payload))
            }
            if (now - state.lastSendMs >= KEEPALIVE_MS) {
                sendRaw(state.buildPacket(PKT_PING, 0, ByteArray(0)))
            }
            while (inbound.isNotEmpty()) {
                val (header, plain) = inbound.removeFirst()
                state.peerWindow = maxOf(header.window, 1)
                state.applyAck(header.ack, header.ackBits)
                when (header.ty) {
                    PKT_DATA, PKT_FIN -> {
                        val seq = header.dataSeq
                        val ahead = seq - state.recvNext
                        if (seqLt(seq, state.recvNext) || state.reorder.containsKey(seq)) {
                            sendRaw(state.buildPacket(PKT_ACK, 0, ByteArray(0)))
                        } else if (ahead in 0 until RECV_WINDOW) {
                            state.reorder[seq] = header.ty to plain
                            sendRaw(state.buildPacket(PKT_ACK, 0, ByteArray(0)))
                        }
                    }
                    PKT_HELLO -> {
                        // Late punch packet: answer again.
                        sendRaw(state.buildPacket(PKT_HELLO_ACK, 0, ByteArray(0)))
                    }
                    PKT_PING -> {
                        sendRaw(state.buildPacket(PKT_ACK, 0, ByteArray(0)))
                    }
                    else -> { /* ack / hello-ack: fields already applied */ }
                }
            }
        }
        writeQueue.close()
        if (!eofSent) readQueue.offer(ByteArray(0))
        closedFlag = true
        try {
            socket.close()
        } catch (ignored: Exception) {
        }
    }
}

/**
 * Punch towards [candidates] from [localPort] and, once a
 * verified packet path exists, start the reliable-stream link.
 * Throws IOException on timeout / no verified answer; the caller
 * falls back to relay. Blocking: call from a background thread.
 *
 * Like the Rust core, this normally uses one connected UDP socket
 * per candidate, all sharing [localPort] through SO_REUSEADDR:
 * the kernel then filters inbound packets to the exact candidate
 * and the winning socket becomes the link socket. If the platform
 * refuses duplicate binds, it falls back to one unconnected socket
 * and learns the peer address from the first verified packet.
 */
@Throws(IOException::class)
fun p2pEstablish(
    localPort: Int,
    candidates: List<InetSocketAddress>,
    keys: LinkKeys,
    sessionId: ByteArray,
    role: P2pRole,
    timeoutMs: Long = P2P_PUNCH_TIMEOUT_MS
): P2pLink {
    if (candidates.isEmpty()) throw IOException("no p2p candidates to punch towards")
    val unique = candidates.distinct().take(P2P_MAX_CANDIDATES)
    val punchSockets = ArrayList<PunchSocket>()
    var duplicateBindFailed = false
    for (candidate in unique) {
        val socket = DatagramSocket(null)
        try {
            socket.reuseAddress = true
            socket.bind(InetSocketAddress(localPort))
        } catch (e: Exception) {
            socket.close()
            if (punchSockets.isNotEmpty()) {
                duplicateBindFailed = true
                break
            }
            throw IOException(
                "cannot bind p2p udp port $localPort: ${e.message}", e
            )
        }
        try {
            socket.connect(candidate)
            socket.soTimeout = 20
            punchSockets.add(PunchSocket(candidate, socket))
        } catch (ignored: Exception) {
            socket.close()
        }
    }
    if (duplicateBindFailed) {
        punchSockets.forEach { it.socket.close() }
        return p2pEstablishSingle(
            localPort, unique, keys, sessionId, role, timeoutMs
        )
    }
    if (punchSockets.isEmpty()) {
        throw IOException("no usable p2p candidates")
    }
    return p2pEstablishConnected(
        punchSockets, keys, sessionId, role, timeoutMs
    )
}

private class PunchSocket(
    val candidate: InetSocketAddress,
    val socket: DatagramSocket
)

private fun p2pEstablishConnected(
    punchSockets: List<PunchSocket>,
    keys: LinkKeys,
    sessionId: ByteArray,
    role: P2pRole,
    timeoutMs: Long
): P2pLink {
    val state = LinkState(keys, sessionId, role)
    val deadline = System.currentTimeMillis() + timeoutMs
    val inbound = LinkedBlockingQueue<Pair<Int, ByteArray>>(64)
    val stop = AtomicBoolean(false)
    val forwarders = punchSockets.mapIndexed { idx, punch ->
        Thread({
            val buf = ByteArray(MAX_PACKET)
            while (!stop.get()) {
                try {
                    val packet = DatagramPacket(buf, buf.size)
                    punch.socket.receive(packet)
                    inbound.offer(idx to packet.data.copyOf(packet.length))
                } catch (e: java.net.SocketTimeoutException) {
                    // Tick: re-check the stop flag.
                } catch (e: Exception) {
                    // ICMP port-unreachable from a candidate whose
                    // peer has not bound yet is transient while
                    // punching; keep listening until the deadline.
                    if (!stop.get()) {
                        try {
                            Thread.sleep(20)
                        } catch (ignored: InterruptedException) {
                        }
                    }
                }
            }
        }, "ys-p2p-punch-$idx").apply {
            isDaemon = true
            start()
        }
    }
    var winner = -1
    var lastHello = 0L
    try {
        while (winner < 0) {
            val now = System.currentTimeMillis()
            if (now >= deadline) {
                throw IOException("p2p punch timed out after ${timeoutMs}ms")
            }
            if (now - lastHello >= HELLO_INTERVAL_MS) {
                lastHello = now
                val ty = if (role == P2pRole.OPERATOR) PKT_HELLO else PKT_HELLO_ACK
                val packet = state.buildPacket(ty, 0, byteArrayOf(role.wire.toByte()))
                for (punch in punchSockets) {
                    try {
                        punch.socket.send(DatagramPacket(packet, packet.size))
                    } catch (ignored: Exception) {
                    }
                }
            }
            val waitMs = minOf(20L, deadline - now).coerceAtLeast(1)
            val item = inbound.poll(waitMs, TimeUnit.MILLISECONDS) ?: continue
            val (idx, bytes) = item
            val verified = state.verify(bytes, bytes.size) ?: continue
            val (header, plain) = verified
            when {
                role == P2pRole.OPERATOR && header.ty == PKT_HELLO_ACK -> {
                    winner = idx
                }
                role == P2pRole.CLIENT && header.ty == PKT_HELLO -> {
                    // Answer at once, then keep answering on the
                    // hello tick until the operator confirms with
                    // any other verified packet.
                    val ack = state.buildPacket(
                        PKT_HELLO_ACK, 0, byteArrayOf(role.wire.toByte())
                    )
                    try {
                        punchSockets[idx].socket.send(
                            DatagramPacket(ack, ack.size)
                        )
                    } catch (ignored: Exception) {
                    }
                    lastHello = System.currentTimeMillis()
                }
                role == P2pRole.CLIENT -> {
                    // Any other verified packet (the operator's
                    // link ACK, data, ping) proves the operator
                    // received our HelloAck and this path works in
                    // both directions, even if no Hello itself got
                    // through before the operator stopped sending
                    // them. Reprocess it in the stream phase: it
                    // may carry data/ack state.
                    state.pendingInbound.addLast(header to plain)
                    winner = idx
                }
                else -> { /* not the packet we are waiting for */ }
            }
        }
    } catch (e: Exception) {
        stop.set(true)
        punchSockets.forEach { it.socket.close() }
        forwarders.forEach {
            try {
                it.join(250)
            } catch (ignored: InterruptedException) {
            }
        }
        if (e is IOException) throw e
        throw IOException("p2p punch failed: ${e.message}", e)
    }
    stop.set(true)
    punchSockets.forEachIndexed { idx, punch ->
        if (idx != winner) punch.socket.close()
    }
    forwarders.forEach {
        try {
            it.join(250)
        } catch (ignored: InterruptedException) {
        }
    }
    val winning = punchSockets[winner]
    val link = P2pLink(winning.candidate, winning.socket, state)
    link.start()
    return link
}

private fun p2pEstablishSingle(
    localPort: Int,
    candidates: List<InetSocketAddress>,
    keys: LinkKeys,
    sessionId: ByteArray,
    role: P2pRole,
    timeoutMs: Long
): P2pLink {
    val socket = DatagramSocket(null)
    socket.reuseAddress = true
    socket.bind(InetSocketAddress(localPort))
    val state = LinkState(keys, sessionId, role)
    val deadline = System.currentTimeMillis() + timeoutMs
    var lastHello = 0L
    val buf = ByteArray(MAX_PACKET)
    try {
        socket.soTimeout = 20
        while (true) {
            val now = System.currentTimeMillis()
            if (now >= deadline) {
                throw IOException("p2p punch timed out after ${timeoutMs}ms")
            }
            if (now - lastHello >= HELLO_INTERVAL_MS) {
                lastHello = now
                val ty = if (role == P2pRole.OPERATOR) PKT_HELLO else PKT_HELLO_ACK
                val packet = state.buildPacket(ty, 0, byteArrayOf(role.wire.toByte()))
                for (cand in candidates) {
                    try {
                        socket.send(DatagramPacket(packet, packet.size, cand))
                    } catch (ignored: Exception) {
                    }
                }
            }
            val packet = DatagramPacket(buf, buf.size)
            try {
                socket.receive(packet)
            } catch (e: java.net.SocketTimeoutException) {
                continue
            } catch (e: Exception) {
                Thread.sleep(20)
                continue
            }
            val from = InetSocketAddress(packet.address, packet.port)
            val verified = state.verify(packet.data, packet.length) ?: continue
            val (header, plain) = verified
            when {
                role == P2pRole.OPERATOR && header.ty == PKT_HELLO_ACK -> {
                    return finishEstablish(socket, from, state)
                }
                role == P2pRole.CLIENT && header.ty == PKT_HELLO -> {
                    val ack = state.buildPacket(
                        PKT_HELLO_ACK, 0, byteArrayOf(role.wire.toByte())
                    )
                    try {
                        socket.send(DatagramPacket(ack, ack.size, from))
                    } catch (ignored: Exception) {
                    }
                    lastHello = System.currentTimeMillis()
                }
                role == P2pRole.CLIENT -> {
                    state.pendingInbound.addLast(header to plain)
                    return finishEstablish(socket, from, state)
                }
                else -> { /* not the packet we are waiting for */ }
            }
        }
    } catch (e: IOException) {
        socket.close()
        throw e
    }
}

private fun finishEstablish(
    socket: DatagramSocket,
    peer: InetSocketAddress,
    state: LinkState
): P2pLink {
    try {
        socket.connect(peer)
    } catch (ignored: Exception) {
        // Unconnected still works: sendRaw addresses every packet.
    }
    val link = P2pLink(peer, socket, state)
    link.start()
    return link
}
