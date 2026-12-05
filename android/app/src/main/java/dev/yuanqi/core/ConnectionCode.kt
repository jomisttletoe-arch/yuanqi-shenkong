// 元启深空 (yuanqi-shenkong) — Android client: connection codes (连接码).
//
// Original code written for this project. Pure Kotlin with no
// Android dependency (MessageDigest is plain Java), mirroring the
// Rust core format in src/conncode.rs byte for byte:
//
//   yq1.<base64url-no-pad(payload || checksum)>
//   payload  = version(1) || role(1) || server_len(u16 BE) || server
//              || fingerprint(32) || token_len(u16 BE) || token
//   checksum = first 4 bytes of
//              SHA256("yuanqi-shenkong connection code v1\0" || payload)
//
// One pasted/scanned string carries the server address, the pinned
// TLS fingerprint, the token and a role hint. The checksum catches
// a truncated paste before any connection is attempted; it is not
// a signature — a connection code contains the token, so it is a
// password: never log it, never put it in an error message.
//
// Role hints: ANY is the single-token code (same token as client
// and operator, the server decides from the hello); CLIENT /
// OPERATOR come from a dual-token server. The hint only stops the
// UI using a code for the wrong role; the server still binds the
// role to the credential it matches.

package dev.yuanqi.core

import java.security.MessageDigest

/** Which role a connection code's token is for. */
enum class CodeRole(val byteValue: Int, val wireName: String) {
    ANY(0, "any"),
    CLIENT(1, "client"),
    OPERATOR(2, "operator");

    fun allowsClient(): Boolean = this == ANY || this == CLIENT
    fun allowsOperator(): Boolean = this == ANY || this == OPERATOR

    companion object {
        fun fromByte(value: Int): CodeRole? = values().firstOrNull { it.byteValue == value }
    }
}

/** A decoded connection code. Holds the token: treat like a password. */
class ConnectionCode(
    val server: String,
    /** Canonical "SHA256:AA:BB:…" fingerprint, pinned exactly. */
    val fingerprint: String,
    val token: String,
    val role: CodeRole
) {
    /** Redacted: the token must never be printable. */
    override fun toString(): String =
        "ConnectionCode(server=$server, role=${role.wireName}, token=<redacted>)"

    companion object {
        const val PREFIX = "yq1."
        private const val VERSION = 1
        private const val CHECKSUM_LEN = 4
        private const val MAX_SERVER_BYTES = 512
        private const val MAX_CODE_CHARS = 8192
        private val CHECKSUM_DOMAIN =
            "yuanqi-shenkong connection code v1\u0000".toByteArray(Charsets.UTF_8)

        /**
         * Decode and strictly validate a pasted/scanned code.
         * Whitespace (line wraps from copying) is ignored;
         * everything else must be exact, checksum included.
         * Throws IllegalArgumentException with a user-facing
         * message that never contains the code or the token.
         */
        fun decode(text: String): ConnectionCode {
            val compact = text.filter { !it.isWhitespace() }
            if (compact.isEmpty()) {
                throw IllegalArgumentException("连接码是空的 connection code is empty")
            }
            if (compact.length > MAX_CODE_CHARS) throw badEncoding()
            if (!compact.startsWith(PREFIX)) {
                val version = Regex("^yq([0-9]+)\\.").find(compact)?.groupValues?.get(1)
                if (version != null) {
                    throw IllegalArgumentException(
                        "连接码版本 yq$version 不受支持，请升级软件 " +
                            "unsupported connection code version yq$version; upgrade the app"
                    )
                }
                throw IllegalArgumentException(
                    "这不是连接码（应以 $PREFIX 开头）" +
                        "not a connection code (must start with $PREFIX)"
                )
            }
            val raw = base64UrlDecode(compact.substring(PREFIX.length))
                ?: throw badEncoding()
            if (raw.size < CHECKSUM_LEN + 1 + 1 + 2 + 1 + 32 + 2 + 1) {
                throw checksumMismatch()
            }
            val payload = raw.copyOfRange(0, raw.size - CHECKSUM_LEN)
            val checksum = raw.copyOfRange(raw.size - CHECKSUM_LEN, raw.size)
            val digest = MessageDigest.getInstance("SHA-256").apply {
                update(CHECKSUM_DOMAIN)
                update(payload)
            }.digest()
            var diff = 0
            for (i in 0 until CHECKSUM_LEN) {
                diff = diff or (digest[i].toInt() xor checksum[i].toInt())
            }
            if (diff != 0) throw checksumMismatch()
            return parsePayload(payload)
        }

        private fun badEncoding() = IllegalArgumentException(
            "连接码格式损坏（含有非法字符或长度不对），请整串重新复制 " +
                "connection code is malformed (bad characters or length); " +
                "copy the whole string again"
        )

        private fun checksumMismatch() = IllegalArgumentException(
            "连接码校验失败：多半是复制时截断了或改动了字符，请整串重新复制 " +
                "connection code checksum failed: it was probably truncated " +
                "or altered while copying; copy the whole string again"
        )

        private fun badPayload(message: String) =
            IllegalArgumentException("连接码内容无效：$message invalid connection code: $message")

        private fun parsePayload(payload: ByteArray): ConnectionCode {
            var pos = 0
            fun take(n: Int): ByteArray {
                if (payload.size - pos < n) {
                    throw badPayload("内容被截断 payload is truncated")
                }
                val slice = payload.copyOfRange(pos, pos + n)
                pos += n
                return slice
            }
            fun takeU16(): Int {
                val b = take(2)
                return ((b[0].toInt() and 0xff) shl 8) or (b[1].toInt() and 0xff)
            }
            val version = take(1)[0].toInt() and 0xff
            if (version != VERSION) {
                throw IllegalArgumentException(
                    "连接码版本 yq$version 不受支持，请升级软件 " +
                        "unsupported connection code version yq$version; upgrade the app"
                )
            }
            val role = CodeRole.fromByte(take(1)[0].toInt() and 0xff)
                ?: throw badPayload("角色标记无效 unknown role marker")
            val serverLen = takeU16()
            if (serverLen == 0 || serverLen > MAX_SERVER_BYTES) {
                throw badPayload("服务器地址长度无效 bad server address length")
            }
            val server = decodeUtf8Strict(take(serverLen))
                ?: throw badPayload("服务器地址不是有效文本 server address is not valid text")
            validateCodeServer(server)
            val fingerprint = formatFingerprint(take(32))
            val tokenLen = takeU16()
            val token = decodeUtf8Strict(take(tokenLen))
                ?: throw badPayload("token 不是有效文本 token is not valid text")
            if (pos != payload.size) {
                throw badPayload("尾部有多余数据 trailing data after payload")
            }
            validateToken(token, "连接码里的 token token in connection code")
            return ConnectionCode(server, fingerprint, token, role)
        }

        /** Strict UTF-8: malformed input is null, never replacement chars. */
        private fun decodeUtf8Strict(bytes: ByteArray): String? = try {
            Charsets.UTF_8.newDecoder()
                .onMalformedInput(java.nio.charset.CodingErrorAction.REPORT)
                .onUnmappableCharacter(java.nio.charset.CodingErrorAction.REPORT)
                .decode(java.nio.ByteBuffer.wrap(bytes)).toString()
        } catch (e: Exception) {
            null
        }

        /**
         * Validate a host:port server address from a code (no DNS
         * lookup). Wildcard addresses are refused: a code pointing
         * at 0.0.0.0 could never connect.
         */
        fun validateCodeServer(server: String) {
            val text = server.trim()
            if (text.isEmpty() || text.toByteArray(Charsets.UTF_8).size > MAX_SERVER_BYTES) {
                throw badPayload("服务器地址为空或太长 server address is empty or too long")
            }
            if (text.any { it.isISOControl() || it.isWhitespace() || it in "/@\\" }) {
                throw badPayload(
                    "服务器地址含有非法字符 server address contains invalid characters"
                )
            }
            val host: String
            val portText: String
            if (text.startsWith("[")) {
                val close = text.indexOf(']')
                if (close < 0) throw badPayload("IPv6 地址缺少 ] IPv6 address is missing ]")
                host = text.substring(1, close)
                val after = text.substring(close + 1)
                if (!after.startsWith(":")) {
                    throw badPayload("服务器地址缺少端口 server address is missing its port")
                }
                portText = after.substring(1)
            } else {
                val colon = text.lastIndexOf(':')
                if (colon < 0) {
                    throw badPayload(
                        "服务器地址缺少端口（应为 host:port）server address must be host:port"
                    )
                }
                host = text.substring(0, colon)
                portText = text.substring(colon + 1)
                if (host.contains(':')) {
                    throw badPayload(
                        "IPv6 地址要用方括号，如 [::1]:7000 " +
                            "bracket IPv6 addresses, e.g. [::1]:7000"
                    )
                }
            }
            if (host.isEmpty()) {
                throw badPayload("服务器地址缺少主机名 server address is missing its host")
            }
            val port = portText.toIntOrNull()
            if (port == null || port !in 1..65535) {
                throw badPayload("服务器端口必须是 1-65535 server port must be 1-65535")
            }
            if (host == "0.0.0.0" || host == "::") {
                throw badPayload(
                    "0.0.0.0 / :: 是监听地址、不是可连接的地址，请填服务器的公网地址或域名 " +
                        "0.0.0.0 / :: is a listen address, not a connectable one; " +
                        "use the server's public address or domain"
                )
            }
        }

        private const val B64_ALPHABET =
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

        /**
         * Strict base64url without padding: rejects padding,
         * foreign characters, impossible lengths, and
         * non-canonical trailing bits.
         */
        private fun base64UrlDecode(text: String): ByteArray? {
            if (text.isEmpty() || text.length % 4 == 1) return null
            val values = IntArray(text.length)
            for ((i, c) in text.withIndex()) {
                values[i] = when (c) {
                    in 'A'..'Z' -> c - 'A'
                    in 'a'..'z' -> c - 'a' + 26
                    in '0'..'9' -> c - '0' + 52
                    '-' -> 62
                    '_' -> 63
                    else -> return null
                }
            }
            val out = ArrayList<Byte>(values.size * 3 / 4)
            var i = 0
            while (i < values.size) {
                val chunkLen = minOf(4, values.size - i)
                var n = 0
                for (j in 0 until chunkLen) {
                    n = n or (values[i + j] shl (18 - 6 * j))
                }
                out.add((n shr 16).toByte())
                if (chunkLen > 2) out.add((n shr 8).toByte())
                if (chunkLen > 3) out.add(n.toByte())
                val unusedBits = when (chunkLen) {
                    2 -> 4
                    3 -> 2
                    else -> 0
                }
                if (unusedBits > 0 &&
                    values[i + chunkLen - 1] and ((1 shl unusedBits) - 1) != 0
                ) {
                    return null
                }
                i += chunkLen
            }
            val bytes = ByteArray(out.size) { out[it] }
            // Belt and braces: re-encoding must reproduce the input.
            if (base64UrlEncode(bytes) != text) return null
            return bytes
        }

        private fun base64UrlEncode(data: ByteArray): String {
            val sb = StringBuilder((data.size * 4 + 2) / 3)
            var i = 0
            while (i < data.size) {
                val chunkLen = minOf(3, data.size - i)
                var n = 0
                for (j in 0 until chunkLen) {
                    n = n or ((data[i + j].toInt() and 0xff) shl (16 - 8 * j))
                }
                sb.append(B64_ALPHABET[(n shr 18) and 63])
                sb.append(B64_ALPHABET[(n shr 12) and 63])
                if (chunkLen > 1) sb.append(B64_ALPHABET[(n shr 6) and 63])
                if (chunkLen > 2) sb.append(B64_ALPHABET[n and 63])
                i += chunkLen
            }
            return sb.toString()
        }
    }
}
