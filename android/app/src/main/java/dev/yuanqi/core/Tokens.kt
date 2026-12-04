// 元启深空 (yuanqi-shenkong) — Android client: credential rules.
//
// Original code written for this project. Credentials are split by
// role, matching the Rust core: the client token authenticates tunnel
// clients, the operator token authenticates operators, the two must
// differ, and each must be at least 32 characters with no control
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
