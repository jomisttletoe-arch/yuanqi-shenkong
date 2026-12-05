// 元启深空 (yuanqi-shenkong) — Android client: diff frame decoder.
//
// Original code written for this project. Mirrors the Rust core's
// src/diff.rs decoder exactly: format-2 desktop frames carry only
// the changed rectangles of the screen (predictor filter + LZ
// tokens, or raw pixels), deltas name the reference frame they
// build on, and every payload carries a CRC-32 of the
// reconstructed RGB24 frame. A delta whose base is not the frame
// held here, or whose CRC does not match, is discarded whole —
// the viewer keeps the last good frame and asks for a keyframe
// (DesktopKeyframeRequest) instead of showing a torn picture.
//
// This file has no Android dependency: it compiles on a plain JVM,
// which is how it is tested (see android/README.md).

package dev.yuanqi.core

import java.util.zip.CRC32

/** Why a diff payload was not applied; the held frame is untouched. */
sealed class DiffError(message: String) : Exception(message) {
    /** Delta does not build on the held frame; request a keyframe. */
    class NeedKeyframe(message: String) : DiffError(message)

    /** Malformed payload or CRC mismatch; request a keyframe. */
    class Corrupt(message: String) : DiffError(message)

    /** Keyframe older than the held frame; discard silently. */
    class Stale : DiffError("stale diff keyframe")
}

/**
 * Stateful diff decoder for one desktop session. [apply] returns
 * whether the frame was a keyframe; [currentRgb] then holds the
 * reconstructed frame, pixel-exact. Mirrors Rust `DiffDecoder`,
 * including the keyframe-request throttle.
 */
class DiffDecoder {
    private var referenceRgb: ByteArray? = null
    private var referenceSeq: Int = 0
    private var referenceWidth: Int = 0
    private var referenceHeight: Int = 0
    private var discardedSinceRequest: Int = 0
    private var requestOutstanding: Boolean = false

    /** Forget the held frame (new session, format switch). */
    fun reset() {
        referenceRgb = null
        discardedSinceRequest = 0
        requestOutstanding = false
    }

    /** Reconstructed RGB24 pixels, once a keyframe has applied. */
    fun currentRgb(): ByteArray? = referenceRgb

    /** Sequence number of the held frame, or null before any keyframe. */
    fun currentSeq(): Int? = if (referenceRgb == null) null else referenceSeq

    /**
     * Throttle for keyframe requests: call after a [DiffError]
     * discard (not [DiffError.Stale]). True for the first discard,
     * then once per 25 further discards. A successfully applied
     * frame re-arms the immediate request.
     */
    fun shouldRequestKeyframe(): Boolean {
        if (!requestOutstanding) {
            requestOutstanding = true
            discardedSinceRequest = 0
            return true
        }
        discardedSinceRequest++
        if (discardedSinceRequest >= KEYFRAME_REQUEST_EVERY) {
            discardedSinceRequest = 0
            return true
        }
        return false
    }

    /**
     * Apply one format-2 payload for frame [seq] at [width]x[height].
     * Throws [DiffError] without touching the held frame when the
     * payload cannot be applied.
     */
    @Throws(DiffError::class)
    fun apply(seq: Int, width: Int, height: Int, payload: ByteArray): Boolean {
        if (width <= 0 || height <= 0) throw DiffError.Corrupt("zero-size diff frame")
        if (width.toLong() * height.toLong() > MAX_DIFF_PIXELS) {
            throw DiffError.Corrupt("diff frame geometry over the pixel cap")
        }
        if (payload.size < 12) throw DiffError.Corrupt("diff payload shorter than its header")
        val version = payload[0].toInt() and 0xFF
        if (version != DIFF_VERSION) {
            throw DiffError.NeedKeyframe("unknown diff payload version $version")
        }
        val flags = payload[1].toInt() and 0xFF
        if (flags and FLAG_KEYFRAME.inv() != 0) {
            throw DiffError.Corrupt("unknown diff payload flags")
        }
        val keyframe = flags and FLAG_KEYFRAME != 0
        val baseSeq = u32(payload, 2)
        val expectedCrc = u32(payload, 6).toLong() and 0xFFFFFFFFL
        val rectCount = u16(payload, 10)

        val frameLen = width * height * 3
        val image: ByteArray
        if (keyframe) {
            if (referenceRgb != null && !seqIsNewer(seq, referenceSeq)) {
                throw DiffError.Stale()
            }
            image = ByteArray(frameLen)
        } else {
            val reference = referenceRgb
                ?: throw DiffError.NeedKeyframe("delta before any keyframe")
            if (referenceWidth != width || referenceHeight != height) {
                throw DiffError.NeedKeyframe("delta after a resolution change")
            }
            if (baseSeq != referenceSeq) {
                throw DiffError.NeedKeyframe(
                    "delta base $baseSeq is not the held frame $referenceSeq"
                )
            }
            if (!seqIsNewer(seq, baseSeq)) {
                throw DiffError.Corrupt("delta seq is not newer than its base")
            }
            image = reference.copyOf()
        }

        val stride = width * 3
        var pos = 12
        repeat(rectCount) {
            if (pos + 13 > payload.size) {
                throw DiffError.Corrupt("rect header overruns diff payload")
            }
            val x = u16(payload, pos)
            val y = u16(payload, pos + 2)
            val w = u16(payload, pos + 4)
            val h = u16(payload, pos + 6)
            val codec = payload[pos + 8].toInt() and 0xFF
            val len = u32(payload, pos + 9)
            pos += 13
            if (w == 0 || h == 0 || x + w > width || y + h > height) {
                throw DiffError.Corrupt("rect outside the frame")
            }
            if (len < 0 || pos + len > payload.size) {
                throw DiffError.Corrupt("rect payload overruns diff payload")
            }
            val rectData = payload.copyOfRange(pos, pos + len)
            pos += len
            val rectLen = w * h * 3
            val packed = when (codec) {
                CODEC_RAW -> {
                    if (rectData.size != rectLen) {
                        throw DiffError.Corrupt("raw rect has the wrong size")
                    }
                    rectData
                }
                CODEC_FILTERED_LZ -> {
                    if (rectData.isEmpty()) {
                        throw DiffError.Corrupt("filtered rect without a filter byte")
                    }
                    val filter = rectData[0].toInt() and 0xFF
                    if (filter > FILTER_AVG) throw DiffError.Corrupt("unknown rect filter")
                    val filtered = lzDecompress(
                        rectData.copyOfRange(1, rectData.size), rectLen
                    )
                    unfilterRect(filtered, w * 3, filter)
                }
                else -> throw DiffError.Corrupt("unknown rect codec")
            }
            val rowBytes = w * 3
            for (row in 0 until h) {
                val dst = (y + row) * stride + x * 3
                System.arraycopy(packed, row * rowBytes, image, dst, rowBytes)
            }
        }
        if (pos != payload.size) throw DiffError.Corrupt("trailing bytes in diff payload")
        val crc = CRC32()
        crc.update(image)
        if (crc.value != expectedCrc) {
            throw DiffError.Corrupt("reconstructed frame CRC mismatch")
        }
        referenceRgb = image
        referenceSeq = seq
        referenceWidth = width
        referenceHeight = height
        requestOutstanding = false
        discardedSinceRequest = 0
        return keyframe
    }

    private fun u16(src: ByteArray, at: Int): Int =
        ((src[at].toInt() and 0xFF) shl 8) or (src[at + 1].toInt() and 0xFF)

    private fun u32(src: ByteArray, at: Int): Int =
        ((src[at].toInt() and 0xFF) shl 24) or
            ((src[at + 1].toInt() and 0xFF) shl 16) or
            ((src[at + 2].toInt() and 0xFF) shl 8) or
            (src[at + 3].toInt() and 0xFF)

    /** Serial-number comparison for wrapping sequence numbers. */
    private fun seqIsNewer(seq: Int, last: Int): Boolean {
        val diff = seq - last // Int overflow wraps, as in Rust u32
        return diff != 0 && diff > 0
    }

    /** Invert the Rust LZ token stream; exact length or error. */
    @Throws(DiffError::class)
    private fun lzDecompress(input: ByteArray, expectedLen: Int): ByteArray {
        val out = ByteArray(expectedLen)
        var outLen = 0
        var pos = 0
        while (pos < input.size) {
            val ctrl = input[pos].toInt() and 0xFF
            pos++
            if (ctrl < 0x80) {
                val n = ctrl + 1
                if (pos + n > input.size) {
                    throw DiffError.Corrupt("literal run overruns rect payload")
                }
                if (outLen + n > expectedLen) {
                    throw DiffError.Corrupt("rect payload decodes past its size")
                }
                System.arraycopy(input, pos, out, outLen, n)
                pos += n
                outLen += n
            } else {
                var n = (ctrl and 0x7F) + 3
                if (ctrl == 0xFF) {
                    if (pos + 2 > input.size) throw DiffError.Corrupt("match token truncated")
                    n += u16(input, pos)
                    pos += 2
                }
                if (pos + 2 > input.size) throw DiffError.Corrupt("match token truncated")
                val offset = u16(input, pos) + 1
                pos += 2
                if (offset > outLen) {
                    throw DiffError.Corrupt("match offset before start of rect")
                }
                if (outLen + n > expectedLen) {
                    throw DiffError.Corrupt("rect payload decodes past its size")
                }
                var start = outLen - offset
                repeat(n) {
                    out[outLen++] = out[start++]
                }
            }
        }
        if (outLen != expectedLen) {
            throw DiffError.Corrupt(
                "rect payload decoded to $outLen bytes, expected $expectedLen"
            )
        }
        return out
    }

    /** Invert the predictor filter (Sub / Up / Avg / none). */
    private fun unfilterRect(filtered: ByteArray, rowBytes: Int, filter: Int): ByteArray {
        val out = ByteArray(filtered.size)
        for (i in filtered.indices) {
            val col = i % rowBytes
            val left = if (col >= 3) out[i - 3].toInt() and 0xFF else 0
            val up = if (i >= rowBytes) out[i - rowBytes].toInt() and 0xFF else 0
            val predictor = when (filter) {
                FILTER_SUB -> left
                FILTER_UP -> up
                FILTER_AVG -> (left + up) / 2
                else -> 0
            }
            out[i] = ((filtered[i].toInt() and 0xFF) + predictor).toByte()
        }
        return out
    }

    companion object {
        const val DIFF_VERSION = 1
        const val MAX_DIFF_PIXELS = 40_000_000L
        private const val KEYFRAME_REQUEST_EVERY = 25
        private const val FLAG_KEYFRAME = 0x01
        private const val CODEC_RAW = 0
        private const val CODEC_FILTERED_LZ = 1
        private const val FILTER_SUB = 1
        private const val FILTER_UP = 2
        private const val FILTER_AVG = 3
    }
}
