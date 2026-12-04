// 元启深空 (yuanqi-shenkong) — Android client: traffic counters.
//
// Original code written for this project. Byte counters for the live
// traffic graph: each connection (tunnel client, operator) owns one
// meter and wraps its TLS socket streams, so every application byte —
// frame headers included — is counted exactly once, in bulk, at the
// stream boundary. Because the wrapping sits on the SSLSocket streams,
// the counts are decrypted frame (plaintext) bytes, not TLS ciphertext:
// handshake bytes and per-record TLS overhead are not counted.
// Counting is one atomic add per read/write call (frames are
// up to 32 KiB chunks), never per byte, and the counters are two longs:
// memory use does not grow with traffic.
//
// This file has no Android dependency: it compiles on a plain JVM.

package dev.yuanqi.core

import java.io.FilterInputStream
import java.io.FilterOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.util.concurrent.atomic.AtomicLong

/**
 * Cumulative uploaded/downloaded frame bytes for one connection
 * (decrypted plaintext over the TLS control channel, headers included).
 */
class TrafficMeter {
    private val up = AtomicLong(0)
    private val down = AtomicLong(0)

    fun addUp(n: Int) {
        if (n > 0) up.addAndGet(n.toLong())
    }

    fun addDown(n: Int) {
        if (n > 0) down.addAndGet(n.toLong())
    }

    /** Total bytes sent to the server since this meter was created. */
    fun upBytes(): Long = up.get()

    /** Total bytes received from the server since this meter was created. */
    fun downBytes(): Long = down.get()

    /** Wrap a socket output stream so writes count as upload. */
    fun countingOut(out: OutputStream): OutputStream = CountingOutputStream(out, this)

    /** Wrap a socket input stream so reads count as download. */
    fun countingIn(input: InputStream): InputStream = CountingInputStream(input, this)
}

private class CountingOutputStream(
    out: OutputStream,
    private val meter: TrafficMeter
) : FilterOutputStream(out) {
    override fun write(b: Int) {
        out.write(b)
        meter.addUp(1)
    }

    override fun write(b: ByteArray, off: Int, len: Int) {
        out.write(b, off, len)
        meter.addUp(len)
    }
}

private class CountingInputStream(
    input: InputStream,
    private val meter: TrafficMeter
) : FilterInputStream(input) {
    override fun read(): Int {
        val v = `in`.read()
        if (v >= 0) meter.addDown(1)
        return v
    }

    override fun read(b: ByteArray, off: Int, len: Int): Int {
        val n = `in`.read(b, off, len)
        if (n > 0) meter.addDown(n)
        return n
    }
}
