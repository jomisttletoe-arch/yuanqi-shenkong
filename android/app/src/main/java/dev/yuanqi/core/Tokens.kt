// 元启深空 (yuanqi-shenkong) — Android client: credential rules.
//
// Original code written for this project. Matching the Rust core:
// single-token mode uses one token for both roles; dual-token
// (advanced) mode splits client/operator tokens, which must then
// differ. Every token is at least 32 characters with no control
// characters (see src/config.rs `validate_token`). The token itself is
// never included in an error message.
//
// This file has no Android dependency: it compiles on a plain JVM.

package dev.yuanqi.core

/** Minimum token length, in characters (mirrors the Rust core). */
const val MIN_TOKEN_CHARS = 32

/** Maximum token length, in characters (mirrors the Rust core). */
const val MAX_TOKEN_CHARS = 4096

/**
 * Validate one token; [what] names it in the error (e.g. "client
 * token"). Throws IllegalArgumentException with a user-facing message.
 */
fun validateToken(token: String, what: String) {
    if (token.any { it.isISOControl() }) {
        throw IllegalArgumentException(
            "$what contains control characters; use a generated random token " +
                "(for example the output of: openssl rand -hex 32)"
        )
    }
    if (token.length > MAX_TOKEN_CHARS) {
        throw IllegalArgumentException("$what is too long (max $MAX_TOKEN_CHARS characters)")
    }
    if (token.length < MIN_TOKEN_CHARS) {
        throw IllegalArgumentException(
            "$what is too short: tokens must be at least $MIN_TOKEN_CHARS characters. " +
                "Use a generated random token (for example the output of: " +
                "openssl rand -hex 32) instead of a human-chosen password"
        )
    }
}

/**
 * Generate a fresh token: 24 bytes (192 bits) from SecureRandom,
 * base64url-encoded to exactly 32 characters — the minimum length,
 * so it is as short to copy as a token may be. Mirrors the Rust
 * core's `generate_token`; users never invent a 32-char password.
 */
fun generateToken(): String {
    val bytes = ByteArray(24)
    java.security.SecureRandom().nextBytes(bytes)
    val alphabet =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    val sb = StringBuilder(32)
    var i = 0
    while (i < bytes.size) {
        val n = ((bytes[i].toInt() and 0xff) shl 16) or
            ((bytes[i + 1].toInt() and 0xff) shl 8) or
            (bytes[i + 2].toInt() and 0xff)
        sb.append(alphabet[(n shr 18) and 63])
        sb.append(alphabet[(n shr 12) and 63])
        sb.append(alphabet[(n shr 6) and 63])
        sb.append(alphabet[n and 63])
        i += 3
    }
    return sb.toString()
}
