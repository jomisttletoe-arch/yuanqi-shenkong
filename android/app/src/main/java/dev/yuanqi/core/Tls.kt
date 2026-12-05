// 元启深空 (yuanqi-shenkong) — Android client: TLS control channel.
//
// Original code written for this project. The control connection to the
// server is always TLS (1.2 or 1.3, ALPN "yuanqi-shenkong/2" with
// "/1" offered for older servers, where the platform supports ALPN);
// there is no plaintext fallback. Local
// forwarded-service sockets are a different leg (this device to a LAN
// service) and stay plain local TCP in TunnelClient.
//
// Trust model, in order:
//  1. A stored pin for the normalized endpoint, or a user-entered
//     expected fingerprint: the leaf certificate's SHA-256 fingerprint
//     must match exactly. A mismatch hard-fails before any auth frame
//     (so before the token) is sent. An expected fingerprint that
//     differs from the stored pin also hard-fails; nothing is silently
//     updated.
//  2. No pin and no expected fingerprint: the platform default trust
//     manager (system CA store) plus strict hostname/IP verification
//     against the leaf's subjectAltName. If both pass, the connection
//     is CA-verified, no prompt is shown, and no pin is stored.
//  3. If CA or hostname validation fails and there is no pin, a
//     provisional handshake completes only so the leaf fingerprint can
//     be shown to the user (TOFU), then that socket is closed. No auth
//     frame is sent on it. Approval stores the pin and reconnects
//     fresh, verifying the pin before auth; this also means a slow
//     confirmation cannot run into the server's pre-auth deadline.
//     Rejection, dismissal, timeout, or a missing prompt handler fails
//     before auth.
//
// Mutual TLS is optional and off unless a client identity is
// configured: when the server requires a client certificate
// (--tls-client-ca), the identity from TlsOptions.clientIdentity is
// presented during the handshake, and a missing/wrong/expired
// certificate fails the handshake (or, under TLS 1.3, the pre-auth
// ServerReady wait) before any token is sent. On ALPN "/2" the
// server sends a ServerReady frame once its side of the handshake
// (including client-certificate verification) is complete; this
// connector waits for and validates it before returning, so the
// auth token is only ever sent after the server confirmed the
// handshake. The certificate is a second factor: the token is
// still required and still decides the role.
//
// Certificate expiry (leaf notBefore/notAfter) is enforced in every
// mode, including pinned and TOFU: an expired or not-yet-valid leaf
// cannot be approved through. The TLS handshake itself (signature
// verification, key exchange, record protection) is always the
// platform's; the capturing trust manager below only defers the
// chain-trust decision until after the handshake, and no application
// data is sent before that decision is made.
//
// This file has no Android dependency: it compiles on a plain JVM.
// ALPN is set through reflection because SSLParameters.
// setApplicationProtocols exists on Android API 29+ (and desktop
// Java 9+) but not on API 26-28; on those versions the connection
// simply offers no ALPN, which the server accepts.

package dev.yuanqi.core

import java.io.DataInputStream
import java.io.IOException
import java.net.SocketTimeoutException
import java.net.IDN
import java.net.InetSocketAddress
import java.security.KeyStore
import java.security.MessageDigest
import java.security.cert.CertificateException
import java.security.cert.CertificateExpiredException
import java.security.cert.CertificateNotYetValidException
import java.security.cert.X509Certificate
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ExecutionException
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import javax.net.ssl.KeyManager
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLParameters
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager

/** ALPN protocol offered first for the control channel (API 29+). */
const val TLS_ALPN_PROTOCOL = "yuanqi-shenkong/2"

/** ALPN protocol of older servers; still accepted, no ServerReady. */
const val TLS_ALPN_PROTOCOL_V1 = "yuanqi-shenkong/1"

/** How the server certificate came to be trusted for one connection. */
enum class TlsTrustMethod {
    /** Platform CA chain + hostname/IP verification passed. */
    CA,

    /** Leaf fingerprint matched the pin stored for this endpoint. */
    PINNED,

    /** Leaf fingerprint matched the fingerprint the user typed in. */
    EXPECTED_FINGERPRINT,

    /** First use: user confirmed the fingerprint in a dialog. */
    TOFU_APPROVED
}

/** Facts about one established TLS control connection, for the UI. */
data class TlsInfo(
    val endpoint: String,
    val host: String,
    val port: Int,
    /** Canonical "SHA256:AA:BB:..." leaf fingerprint. */
    val fingerprint: String,
    val trustMethod: TlsTrustMethod,
    /** Negotiated protocol, "TLSv1.2" or "TLSv1.3". */
    val protocol: String,
    val cipherSuite: String,
    /** Negotiated ALPN protocol, or null when none was negotiated. */
    val alpnProtocol: String?,
    /** A client certificate identity was configured for this connection. */
    val clientCertConfigured: Boolean = false,
    /**
     * The server confirmed (ServerReady) that it verified our client
     * certificate. False when mTLS is off or the server is too old
     * to report it; never inferred from local configuration alone.
     */
    val clientCertConfirmed: Boolean = false,
    /**
     * Whether the server requires mTLS, as reported in ServerReady;
     * null when the server did not report it (ALPN "/1" or no ALPN).
     */
    val mtlsRequired: Boolean? = null,
    /** Canonical fingerprint of the client leaf, when known. */
    val clientCertFingerprint: String? = null
) {
    /** Short fingerprint for compact status lines. */
    fun shortFingerprint(): String = shortFingerprint(fingerprint)
}

/** Why a first-use confirmation is being asked. */
enum class TlsPromptReason {
    /** Chain does not validate against the platform CA store. */
    NOT_CA_TRUSTED,

    /** CA chain is fine but the certificate is for another name/IP. */
    HOSTNAME_MISMATCH
}

/**
 * One first-use (TOFU) confirmation request. [fingerprint] is the
 * canonical leaf fingerprint the user must compare with the one the
 * server printed; [detail] is the platform validation failure text.
 */
data class TlsPromptRequest(
    val endpoint: String,
    val host: String,
    val port: Int,
    val fingerprint: String,
    val reason: TlsPromptReason,
    val detail: String
)

/**
 * Stored fingerprint pins, keyed by normalized endpoint
 * (see [normalizeEndpoint]). Implemented by the app layer over
 * SharedPreferences; the core only sees this interface.
 */
interface TlsPinStore {
    /** Canonical fingerprint pinned for [endpoint], or null. */
    fun pinFor(endpoint: String): String?

    /** Store [fingerprint] (canonical form) as the pin for [endpoint]. */
    fun storePin(endpoint: String, fingerprint: String)
}

/**
 * First-use confirmation. Called on the connecting background thread
 * and must block it until the user decides; return true only on an
 * explicit approval. Timeout, dismissal, and a disappearing UI must
 * all return false. No auth frame is sent while this is undecided.
 */
interface TlsTrustPrompt {
    fun confirmFirstUse(request: TlsPromptRequest): Boolean
}

/**
 * A client certificate identity for mutual TLS. Implemented by the
 * app layer over the Android KeyStore (the private key never leaves
 * it); the core only asks for key managers at connect time.
 */
interface ClientIdentity {
    /** Key managers presenting the client certificate chain. */
    @Throws(Exception::class)
    fun keyManagers(): Array<KeyManager>

    /** Canonical SHA-256 fingerprint of the client leaf, if known. */
    val fingerprint: String?
}

/** TLS settings for one client (tunnel or operator). */
data class TlsOptions(
    val pinStore: TlsPinStore? = null,
    /** Optional user-entered expected fingerprint (any accepted form). */
    val expectedFingerprint: String? = null,
    val prompt: TlsTrustPrompt? = null,
    /** mTLS client identity; null presents no client certificate. */
    val clientIdentity: ClientIdentity? = null,
    /** Called once per established connection, before auth is sent. */
    val onTlsInfo: ((TlsInfo) -> Unit)? = null,
    val connectTimeoutMs: Int = 10_000,
    val handshakeTimeoutMs: Int = 10_000
)

/**
 * Fatal TLS trust failure: retrying unchanged will not help, so the
 * tunnel client stops instead of reconnecting in a loop.
 */
open class TlsException(message: String) : IOException(message)

/** A fingerprint string that cannot be parsed as SHA-256. */
class TlsInvalidFingerprintException(message: String) : TlsException(message)

/**
 * The leaf fingerprint does not match the stored pin and/or the
 * user-entered expected fingerprint. [expected] is the fingerprint
 * that was required (the entered one when present, else the pin);
 * [storedPin] is set when a stored pin also exists and differs.
 * There is deliberately no "connect anyway" path from this error:
 * the user must verify a certificate rotation out of band, forget the
 * saved fingerprint, and reconnect.
 */
class TlsFingerprintMismatchException(
    val endpoint: String,
    val expected: String,
    val actual: String,
    val storedPin: String?
) : TlsException(
    buildString {
        append("TLS fingerprint mismatch for $endpoint: expected $expected but the server presented $actual.")
        if (storedPin != null && storedPin != expected) {
            append(" The saved fingerprint for this server is $storedPin, which also differs.")
        }
        append(
            " No token was sent. Verify the fingerprint printed by the server; " +
                "only if the server certificate was intentionally rotated, forget the " +
                "saved fingerprint in the app and reconnect."
        )
    }
)

/** The user (or a timeout / missing UI) refused first-use trust. */
class TlsTrustRejectedException(message: String) : TlsException(message)

/** The leaf certificate itself is unusable (expired, missing, ...). */
class TlsCertificateException(message: String) : TlsException(message)

/**
 * The server rejected (or requires) a client certificate: none was
 * presented, or it was issued by the wrong CA, or it expired. Fatal:
 * retrying unchanged will not help, and no token was sent.
 */
class TlsClientCertificateException(message: String) : TlsException(message)

// -- fingerprints ---------------------------------------------------------

/** Canonical form: "SHA256:" + uppercase hex byte pairs joined by ":". */
fun formatFingerprint(bytes: ByteArray): String {
    require(bytes.size == 32) { "SHA-256 fingerprint must be 32 bytes, got ${bytes.size}" }
    val sb = StringBuilder("SHA256:")
    for ((index, b) in bytes.withIndex()) {
        if (index > 0) sb.append(':')
        val v = b.toInt() and 0xFF
        sb.append(HEX_DIGITS[v shr 4]).append(HEX_DIGITS[v and 0x0F])
    }
    return sb.toString()
}

private const val HEX_DIGITS = "0123456789ABCDEF"

/**
 * Parse a SHA-256 fingerprint in any of the forms a user might paste:
 * "SHA256:AA:BB:...", "AA:BB:...", continuous 64 hex digits, any case,
 * with surrounding/internal whitespace. Throws
 * [TlsInvalidFingerprintException] on anything else.
 */
fun parseFingerprint(text: String): ByteArray {
    var body = text.trim()
    if (body.regionMatches(0, "SHA256:", 0, 7, ignoreCase = true)) {
        body = body.substring(7)
    } else if (body.regionMatches(0, "SHA-256:", 0, 8, ignoreCase = true)) {
        body = body.substring(8)
    }
    val hex = body.filter { !it.isWhitespace() && it != ':' && it != '-' }
    if (hex.length != 64 || hex.any { it.digitToIntOrNull(16) == null }) {
        throw TlsInvalidFingerprintException(
            "invalid SHA-256 fingerprint \"$text\": expected 32 hex byte pairs, " +
                "for example SHA256:AA:BB:CC:... (as printed by the server)"
        )
    }
    val out = ByteArray(32)
    for (i in 0 until 32) {
        out[i] = hex.substring(i * 2, i * 2 + 2).toInt(16).toByte()
    }
    return out
}

/** Parse then re-format: the one canonical spelling we store/show. */
fun canonicalFingerprint(text: String): String = formatFingerprint(parseFingerprint(text))

/** SHA-256 fingerprint of a leaf certificate, canonical form. */
fun leafFingerprint(cert: X509Certificate): String =
    formatFingerprint(MessageDigest.getInstance("SHA-256").digest(cert.encoded))

/** Compact display form: first four and last two byte pairs. */
fun shortFingerprint(canonical: String): String {
    val pairs = canonical.removePrefix("SHA256:").split(":")
    if (pairs.size != 32) return canonical
    return "SHA256:" + pairs.take(4).joinToString(":") + ":…:" +
        pairs.takeLast(2).joinToString(":")
}

// -- endpoint normalization -------------------------------------------------

/**
 * Normalize a host for pin storage and comparison: trim, strip IPv6
 * brackets, canonicalize IP literals, lowercase DNS names, drop one
 * trailing dot, and convert international names to punycode when
 * possible. Throws IllegalArgumentException on empty/invalid input.
 */
fun normalizeHost(rawHost: String): String {
    var host = rawHost.trim()
    if (host.startsWith("[") && host.endsWith("]") && host.length > 2) {
        host = host.substring(1, host.length - 1)
    }
    if (host.isEmpty()) throw IllegalArgumentException("server host is empty")
    if (host.any { it.isWhitespace() || it.isISOControl() || it == '/' || it == '@' }) {
        throw IllegalArgumentException("invalid server host \"$rawHost\"")
    }
    if (host.contains(':')) {
        // IPv6 literal (zone ids are not accepted: a pin must name one
        // unambiguous endpoint).
        val bytes = parseIpv6(host)
            ?: throw IllegalArgumentException("invalid IPv6 server host \"$rawHost\"")
        return formatIpv6(bytes)
    }
    if (host.all { it.isDigit() || it == '.' } && host.contains('.')) {
        val bytes = parseIpv4(host)
            ?: throw IllegalArgumentException("invalid IPv4 server host \"$rawHost\"")
        return bytes.joinToString(".") { (it.toInt() and 0xFF).toString() }
    }
    var name = host.lowercase()
    if (name.endsWith(".")) name = name.dropLast(1)
    if (name.isEmpty() || name.startsWith(".") || name.contains("..")) {
        throw IllegalArgumentException("invalid server host \"$rawHost\"")
    }
    return try {
        IDN.toASCII(name).lowercase()
    } catch (e: IllegalArgumentException) {
        // LAN names with characters IDN rejects (e.g. underscores)
        // still work for pinning; SNI is skipped for them later.
        name
    }
}

/** Pin-storage key for one server: "host:port" ("[ipv6]:port"). */
fun normalizeEndpoint(host: String, port: Int): String {
    require(port in 1..65535) { "server port must be in 1..65535, got $port" }
    val normalized = normalizeHost(host)
    return if (normalized.contains(':')) "[$normalized]:$port" else "$normalized:$port"
}

/** True when [host] (already normalized or not) is an IP literal. */
fun isIpLiteral(host: String): Boolean {
    val h = host.trim().removeSurrounding("[", "]")
    return h.contains(':') || (h.all { it.isDigit() || it == '.' } && h.contains('.'))
}

/**
 * Parse an IPv4 or IPv6 literal to address bytes (4 or 16), or null.
 * IPv4-mapped IPv6 ("::ffff:192.0.2.1") canonicalizes to the 4-byte
 * form so the two spellings pin and match identically. Pure string
 * work: no DNS is ever consulted for certificate-supplied values.
 */
fun parseIpLiteral(text: String): ByteArray? {
    val h = text.trim().removeSurrounding("[", "]")
    return if (h.contains(':')) parseIpv6(h) else parseIpv4(h)
}

private fun parseIpv4(text: String): ByteArray? {
    val parts = text.split(".")
    if (parts.size != 4) return null
    val out = ByteArray(4)
    for ((index, part) in parts.withIndex()) {
        if (part.isEmpty() || part.length > 3 || part.any { !it.isDigit() }) return null
        if (part.length > 1 && part[0] == '0') return null // no octal ambiguity
        val value = part.toInt()
        if (value > 255) return null
        out[index] = value.toByte()
    }
    return out
}

private fun parseIpv6(text: String): ByteArray? {
    if (text.contains('%')) return null // zone id: not a stable endpoint
    val halves = text.split("::")
    if (halves.size > 2) return null

    fun groups(part: String): List<Int>? {
        if (part.isEmpty()) return emptyList()
        val pieces = part.split(":")
        val out = ArrayList<Int>(pieces.size + 1)
        for ((index, piece) in pieces.withIndex()) {
            if (piece.contains('.')) {
                if (index != pieces.lastIndex) return null
                val v4 = parseIpv4(piece) ?: return null
                out.add(((v4[0].toInt() and 0xFF) shl 8) or (v4[1].toInt() and 0xFF))
                out.add(((v4[2].toInt() and 0xFF) shl 8) or (v4[3].toInt() and 0xFF))
            } else {
                if (piece.isEmpty() || piece.length > 4) return null
                val value = piece.toIntOrNull(16) ?: return null
                out.add(value)
            }
        }
        return out
    }

    val head = groups(halves[0]) ?: return null
    val all: List<Int> = if (halves.size == 2) {
        val tail = groups(halves[1]) ?: return null
        if (head.size + tail.size > 7) return null // "::" stands for 1+ groups
        head + List(8 - head.size - tail.size) { 0 } + tail
    } else {
        if (head.size != 8) return null
        head
    }
    val out = ByteArray(16)
    for (i in 0 until 8) {
        out[i * 2] = (all[i] shr 8).toByte()
        out[i * 2 + 1] = all[i].toByte()
    }
    // Canonicalize IPv4-mapped addresses to the 4-byte form.
    val mapped = (0 until 10).all { out[it].toInt() == 0 } &&
        out[10].toInt() == -1 && out[11].toInt() == -1
    return if (mapped) out.copyOfRange(12, 16) else out
}

private fun formatIpv6(bytes: ByteArray): String {
    if (bytes.size == 4) {
        return bytes.joinToString(".") { (it.toInt() and 0xFF).toString() }
    }
    val groups = IntArray(8) {
        ((bytes[it * 2].toInt() and 0xFF) shl 8) or (bytes[it * 2 + 1].toInt() and 0xFF)
    }
    // Longest run of zero groups (at least two) becomes "::".
    var bestStart = -1
    var bestLength = 0
    var i = 0
    while (i < 8) {
        if (groups[i] == 0) {
            var j = i
            while (j < 8 && groups[j] == 0) j++
            if (j - i > bestLength) {
                bestStart = i
                bestLength = j - i
            }
            i = j
        } else {
            i++
        }
    }
    if (bestLength < 2) bestStart = -1
    val sb = StringBuilder()
    i = 0
    while (i < 8) {
        if (i == bestStart) {
            if (sb.isEmpty() || sb.last() != ':') sb.append(':')
            sb.append(':')
            i += bestLength
            continue
        }
        if (sb.isNotEmpty() && sb.last() != ':') sb.append(':')
        sb.append(groups[i].toString(16))
        i++
    }
    if (sb.isEmpty()) return "::"
    return sb.toString()
}

// -- hostname verification (CA path only) -----------------------------------

/**
 * Strict hostname/IP verification against the leaf's subjectAltName,
 * used only for the CA path (a matching pin deliberately does not
 * require a SAN for the dialed name). DNS names match an exact
 * dNSName or a single-label wildcard ("*.example.com" matches
 * "a.example.com", never "example.com" or "a.b.example.com"); IP
 * literals match an iPAddress entry byte for byte. There is no CN
 * fallback: public CA certificates carry SANs.
 */
fun hostnameMatchesCertificate(cert: X509Certificate, rawHost: String): Boolean {
    val host = try {
        normalizeHost(rawHost)
    } catch (e: IllegalArgumentException) {
        return false
    }
    val sans = try {
        cert.subjectAlternativeNames
    } catch (e: Exception) {
        return false
    } ?: return false
    if (isIpLiteral(host)) {
        val wanted = parseIpLiteral(host) ?: return false
        return sans.any { entry ->
            entry.size >= 2 && entry[0] == 7 && entry[1] is String &&
                parseIpLiteral(entry[1] as String)?.contentEquals(wanted) == true
        }
    }
    return sans.any { entry ->
        entry.size >= 2 && entry[0] == 2 && entry[1] is String &&
            dnsNameMatches(entry[1] as String, host)
    }
}

private fun dnsNameMatches(patternRaw: String, host: String): Boolean {
    var pattern = patternRaw.trim().lowercase()
    if (pattern.endsWith(".")) pattern = pattern.dropLast(1)
    if (pattern.isEmpty()) return false
    if (pattern.startsWith("*.")) {
        val suffix = pattern.substring(2)
        if (!suffix.contains('.') || suffix.contains('*')) return false
        if (!host.endsWith(".$suffix")) return false
        val label = host.dropLast(suffix.length + 1)
        return label.isNotEmpty() && !label.contains('.')
    }
    if (pattern.contains('*')) return false
    return pattern == host
}

// -- trust decision (pure, socket-free) -------------------------------------

enum class TlsDecisionKind {
    ACCEPT_PINNED,
    ACCEPT_EXPECTED,
    ACCEPT_CA,
    PROMPT_TOFU,
    REJECT_MISMATCH,
    REJECT_EXPECTED_VS_STORED
}

data class TlsDecision(val kind: TlsDecisionKind, val promptReason: TlsPromptReason? = null)

/**
 * The whole trust model as one pure decision, so it can be unit
 * checked without sockets. [caChainOk]/[hostnameOk] are only consulted
 * when neither a pin nor an expected fingerprint exists.
 */
fun decideTrust(
    storedPin: ByteArray?,
    expected: ByteArray?,
    actual: ByteArray,
    caChainOk: Boolean,
    hostnameOk: Boolean
): TlsDecision {
    if (storedPin != null && expected != null &&
        !MessageDigest.isEqual(storedPin, expected)
    ) {
        return TlsDecision(TlsDecisionKind.REJECT_EXPECTED_VS_STORED)
    }
    if (expected != null) {
        return if (MessageDigest.isEqual(expected, actual)) {
            TlsDecision(TlsDecisionKind.ACCEPT_EXPECTED)
        } else {
            TlsDecision(TlsDecisionKind.REJECT_MISMATCH)
        }
    }
    if (storedPin != null) {
        return if (MessageDigest.isEqual(storedPin, actual)) {
            TlsDecision(TlsDecisionKind.ACCEPT_PINNED)
        } else {
            TlsDecision(TlsDecisionKind.REJECT_MISMATCH)
        }
    }
    if (caChainOk && hostnameOk) return TlsDecision(TlsDecisionKind.ACCEPT_CA)
    return TlsDecision(
        TlsDecisionKind.PROMPT_TOFU,
        if (caChainOk) TlsPromptReason.HOSTNAME_MISMATCH else TlsPromptReason.NOT_CA_TRUSTED
    )
}

// -- connection --------------------------------------------------------------

/** An established, trust-decided TLS socket plus its [TlsInfo]. */
class TlsConnection(val socket: SSLSocket, val info: TlsInfo)

/**
 * Records the presented chain during the handshake and enforces leaf
 * expiry, but defers the chain-trust decision to [TlsConnector] after
 * the handshake (see the file header for why, and for the guarantee
 * that no application data moves before that decision).
 */
private class CapturingTrustManager : X509TrustManager {
    @Volatile
    var chain: Array<X509Certificate>? = null
        private set

    @Volatile
    var authType: String? = null
        private set

    @Volatile
    var failure: TlsCertificateException? = null
        private set

    override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {
        this.chain = chain
        this.authType = authType
        if (chain.isEmpty()) {
            val error = TlsCertificateException(
                "the server presented no TLS certificate; connection refused"
            )
            failure = error
            throw CertificateException(error.message)
        }
        checkLeafValidity(chain[0])?.let { error ->
            failure = error
            throw CertificateException(error.message)
        }
    }

    override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) {
        // This manager only ever validates the server side; client
        // certificate presentation is the KeyManager's job.
        throw CertificateException("unexpected client-certificate validation request")
    }

    override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
}

/** Leaf expiry, enforced in every trust mode. Null when valid now. */
private fun checkLeafValidity(leaf: X509Certificate): TlsCertificateException? {
    return try {
        leaf.checkValidity()
        null
    } catch (e: CertificateExpiredException) {
        TlsCertificateException(
            "the server TLS certificate expired on ${leaf.notAfter}; " +
                "renew the server certificate (and check this device's date/time). " +
                "An expired certificate is refused even when its fingerprint is pinned."
        )
    } catch (e: CertificateNotYetValidException) {
        TlsCertificateException(
            "the server TLS certificate is not valid before ${leaf.notBefore}; " +
                "check the server certificate and this device's date/time. " +
                "A not-yet-valid certificate is refused even when its fingerprint is pinned."
        )
    } catch (e: CertificateException) {
        TlsCertificateException("the server TLS certificate is unusable: ${e.message}")
    }
}

object TlsConnector {

    /**
     * Simultaneous first-use prompts for the same endpoint+fingerprint
     * (tunnel and operator connecting at once) share one user decision:
     * the first thread asks, the others wait for the same answer, and
     * the pin is stored before waiters are released so their next
     * connection takes the pinned path. Entries live only while a
     * prompt is in flight.
     */
    private val inFlightPrompts = ConcurrentHashMap<String, CompletableFuture<Boolean>>()

    /**
     * Connect to [host]:[port] over TLS and decide trust. Returns only
     * after trust is established; the caller may then send its auth
     * frame. [onSocket] receives the socket as soon as it exists so a
     * stop/disconnect from another thread can close it mid-handshake.
     *
     * Throws [TlsException] subclasses for fatal trust failures and
     * plain [IOException] for network/handshake failures (retryable).
     */
    @Throws(IOException::class)
    fun connect(
        host: String,
        port: Int,
        options: TlsOptions,
        onSocket: (SSLSocket) -> Unit = {}
    ): TlsConnection = connectInternal(host, port, options, onSocket, null)

    @Throws(IOException::class)
    private fun connectInternal(
        host: String,
        port: Int,
        options: TlsOptions,
        onSocket: (SSLSocket) -> Unit,
        tofuApprovedFingerprint: String?
    ): TlsConnection {
        val normalizedHost = try {
            normalizeHost(host)
        } catch (e: IllegalArgumentException) {
            throw IOException(e.message)
        }
        val endpoint = normalizeEndpoint(normalizedHost, port)

        // Parse the required fingerprints before touching the network:
        // a malformed expected/saved fingerprint fails closed, fast,
        // and never degrades into "no pin".
        val expectedBytes = options.expectedFingerprint
            ?.takeIf { it.isNotBlank() }
            ?.let { parseFingerprint(it) }
        val storedText = options.pinStore?.pinFor(endpoint)
        val storedBytes = storedText?.let {
            try {
                parseFingerprint(it)
            } catch (e: TlsInvalidFingerprintException) {
                throw TlsInvalidFingerprintException(
                    "the saved fingerprint for $endpoint is corrupted; " +
                        "forget the saved fingerprint in the app and reconnect"
                )
            }
        }

        val capture = CapturingTrustManager()
        val keyManagers = options.clientIdentity?.let { identity ->
            try {
                identity.keyManagers()
            } catch (e: Exception) {
                // Never include key material in the message; the
                // cause text from the key store is enough to act on.
                throw TlsClientCertificateException(
                    "the configured client certificate could not be loaded " +
                        "(${e.message ?: e.javaClass.simpleName}); re-import the " +
                        "client certificate in the app. No token was sent."
                )
            }
        }
        val context = SSLContext.getInstance("TLS")
        context.init(keyManagers, arrayOf(capture), null)
        val socket = context.socketFactory.createSocket() as SSLSocket
        onSocket(socket)
        try {
            socket.useClientMode = true
            socket.connect(
                InetSocketAddress(normalizedHost, port),
                options.connectTimeoutMs
            )
            socket.sslParameters = buildParameters(socket, normalizedHost)
            socket.soTimeout = options.handshakeTimeoutMs
            try {
                socket.startHandshake()
            } catch (e: IOException) {
                capture.failure?.let { throw it }
                if (looksLikeClientCertRejection(e, options.clientIdentity != null)) {
                    throw clientCertRejected(endpoint, options, e)
                }
                throw e
            }
            capture.failure?.let { throw it }

            val session = socket.session
            val protocol = session.protocol
            if (protocol != "TLSv1.2" && protocol != "TLSv1.3") {
                throw TlsException(
                    "the server negotiated $protocol; only TLS 1.2/1.3 are accepted"
                )
            }
            val alpn = negotiatedAlpn(socket)
            if (!alpn.isNullOrEmpty() &&
                alpn != TLS_ALPN_PROTOCOL && alpn != TLS_ALPN_PROTOCOL_V1
            ) {
                throw TlsException(
                    "the server negotiated ALPN \"$alpn\" instead of " +
                        "\"$TLS_ALPN_PROTOCOL\"; this does not look like a " +
                        "元启深空 server, connection refused"
                )
            }

            val leaf = leafCertificate(socket, capture)
                ?: throw TlsCertificateException(
                    "the server presented no X.509 leaf certificate; connection refused"
                )
            checkLeafValidity(leaf)?.let { throw it }
            val actualBytes = MessageDigest.getInstance("SHA-256").digest(leaf.encoded)
            val actual = formatFingerprint(actualBytes)

            // CA validation runs only when nothing is pinned/expected;
            // a pin replaces chain+hostname trust entirely.
            var caChainOk = false
            var hostnameOk = false
            var caDetail = ""
            if (storedBytes == null && expectedBytes == null) {
                val chain = capture.chain ?: arrayOf(leaf)
                try {
                    platformTrustManager().checkServerTrusted(
                        chain, capture.authType ?: "UNKNOWN"
                    )
                    caChainOk = true
                } catch (e: CertificateException) {
                    caDetail = e.message ?: "certificate chain is not trusted"
                }
                hostnameOk = hostnameMatchesCertificate(leaf, normalizedHost)
                if (caChainOk && !hostnameOk) {
                    caDetail = "the certificate is CA-issued but not for \"$normalizedHost\""
                }
            }

            val decision = decideTrust(
                storedBytes, expectedBytes, actualBytes, caChainOk, hostnameOk
            )
            if (decision.kind == TlsDecisionKind.PROMPT_TOFU) {
                // On ALPN "/2", consume ServerReady on the provisional
                // socket too: an mTLS rejection then surfaces before
                // the user is asked to confirm a fingerprint for a
                // connection that could never authenticate. The
                // reconnect after approval waits again on its own
                // socket.
                if (alpn == TLS_ALPN_PROTOCOL) {
                    waitServerReady(socket, endpoint, options)
                }
                if (options.pinStore == null) {
                    throw TlsTrustRejectedException(
                        "the server certificate for $endpoint is not CA-verified " +
                            "(fingerprint $actual) and this client has nowhere to " +
                            "store a confirmed fingerprint; no token was sent. " +
                            "Enter the expected fingerprint printed by the server."
                    )
                }
                val request = TlsPromptRequest(
                    endpoint = endpoint,
                    host = normalizedHost,
                    port = port,
                    fingerprint = actual,
                    reason = decision.promptReason ?: TlsPromptReason.NOT_CA_TRUSTED,
                    detail = caDetail
                )
                if (!confirmFirstUse(request, options)) {
                    throw TlsTrustRejectedException(
                        "first-use TLS trust for $endpoint was not confirmed " +
                            "(fingerprint $actual); no token was sent. " +
                            "Reconnect and confirm only if this fingerprint matches " +
                            "the one printed by the server."
                    )
                }
                val storedAfterApproval = options.pinStore.pinFor(endpoint)
                if (storedAfterApproval == null ||
                    canonicalFingerprint(storedAfterApproval) != actual
                ) {
                    throw TlsTrustRejectedException(
                        "the confirmed fingerprint for $endpoint could not be " +
                            "stored; no token was sent. Check app storage and reconnect."
                    )
                }
                // The provisional socket carried no auth frame. Close it
                // and reconnect so the stored pin is verified on the
                // connection that will carry the token, however long the
                // user took to compare fingerprints.
                try {
                    socket.close()
                } catch (ignored: IOException) {
                }
                return connectInternal(
                    host, port, options, onSocket, actual
                )
            }
            val method = when (decision.kind) {
                TlsDecisionKind.ACCEPT_PINNED ->
                    if (tofuApprovedFingerprint == actual) {
                        TlsTrustMethod.TOFU_APPROVED
                    } else {
                        TlsTrustMethod.PINNED
                    }
                TlsDecisionKind.ACCEPT_CA -> TlsTrustMethod.CA
                TlsDecisionKind.ACCEPT_EXPECTED -> {
                    // The user verified this fingerprint out of band;
                    // remember it as the pin for this endpoint.
                    if (storedBytes == null) {
                        options.pinStore?.storePin(endpoint, actual)
                    }
                    TlsTrustMethod.EXPECTED_FINGERPRINT
                }
                TlsDecisionKind.REJECT_MISMATCH,
                TlsDecisionKind.REJECT_EXPECTED_VS_STORED -> throw TlsFingerprintMismatchException(
                    endpoint = endpoint,
                    expected = formatFingerprint(expectedBytes ?: storedBytes!!),
                    actual = actual,
                    storedPin = storedText?.let { canonicalFingerprint(it) }
                )
                TlsDecisionKind.PROMPT_TOFU ->
                    // Handled above by closing the provisional socket,
                    // prompting, storing the pin, and reconnecting.
                    throw IllegalStateException("unreachable TOFU decision")
            }

            // ALPN "/2": wait for the server's pre-auth ServerReady
            // so the token is only sent after the server finished
            // verifying our client certificate (TLS 1.3 lets the
            // client side of the handshake complete first). Older
            // servers ("/1" or no ALPN) send nothing and the caller
            // authenticates immediately, as before.
            var mtlsRequired: Boolean? = null
            var clientCertConfirmed = false
            var clientCertFingerprint = options.clientIdentity?.fingerprint
            if (alpn == TLS_ALPN_PROTOCOL) {
                val ready = waitServerReady(socket, endpoint, options)
                mtlsRequired = ready.mtlsRequired
                val reported = ready.clientCertSha256?.let { formatFingerprint(it) }
                if (ready.mtlsRequired && reported == null) {
                    throw clientCertRejected(endpoint, options, null)
                }
                if (reported != null && options.clientIdentity == null) {
                    throw TlsException(
                        "the server reported a verified client certificate " +
                            "($reported) but none is configured in the app; " +
                            "connection refused, no token was sent"
                    )
                }
                if (reported != null && clientCertFingerprint != null &&
                    canonicalFingerprint(clientCertFingerprint) != reported
                ) {
                    throw TlsClientCertificateException(
                        "the server verified a different client certificate " +
                            "($reported) than the one configured in the app " +
                            "(${canonicalFingerprint(clientCertFingerprint)}); " +
                            "connection refused, no token was sent"
                    )
                }
                if (reported != null) {
                    clientCertConfirmed = true
                    clientCertFingerprint = reported
                }
            }

            val info = TlsInfo(
                endpoint = endpoint,
                host = normalizedHost,
                port = port,
                fingerprint = actual,
                trustMethod = method,
                protocol = protocol,
                cipherSuite = session.cipherSuite,
                alpnProtocol = alpn?.takeIf { it.isNotEmpty() },
                clientCertConfigured = options.clientIdentity != null,
                clientCertConfirmed = clientCertConfirmed,
                mtlsRequired = mtlsRequired,
                clientCertFingerprint = clientCertFingerprint
            )
            try {
                options.onTlsInfo?.invoke(info)
            } catch (ignored: Exception) {
                // A UI bookkeeping callback must not kill a good
                // connection; the socket is already trust-decided.
            }
            return TlsConnection(socket, info)
        } catch (e: Exception) {
            try {
                socket.close()
            } catch (ignored: IOException) {
            }
            throw e
        }
    }

    private fun buildParameters(socket: SSLSocket, normalizedHost: String): SSLParameters {
        val params = socket.sslParameters
        // TLS 1.2/1.3 only: intersect with what this platform offers
        // (API 26-28 have no TLS 1.3; they still get TLS 1.2).
        val wanted = listOf("TLSv1.3", "TLSv1.2")
        val enabled = wanted.filter { it in socket.supportedProtocols }
        if (enabled.isEmpty()) {
            throw TlsException("this device offers neither TLS 1.2 nor TLS 1.3")
        }
        params.protocols = enabled.toTypedArray()
        // Hostname verification is manual (CA path only) so the pinned
        // path is never rejected for a SAN mismatch before the
        // fingerprint is checked. Explicitly disable the platform's
        // endpoint identification during the handshake.
        params.endpointIdentificationAlgorithm = null
        // SNI for DNS names only; IP literals and names SNI cannot
        // encode simply go without (pinning still protects them).
        if (!isIpLiteral(normalizedHost)) {
            try {
                params.serverNames = listOf(SNIHostName(normalizedHost))
            } catch (ignored: IllegalArgumentException) {
            }
        }
        // ALPN on API 29+ / Java 9+ via reflection; absent on API 26-28.
        try {
            val setter = params.javaClass.getMethod(
                "setApplicationProtocols", Array<String>::class.java
            )
            setter.invoke(params, arrayOf(TLS_ALPN_PROTOCOL, TLS_ALPN_PROTOCOL_V1))
        } catch (ignored: Exception) {
            // No ALPN support on this platform: offer none.
        }
        return params
    }

    private fun negotiatedAlpn(socket: SSLSocket): String? {
        return try {
            val getter = socket.javaClass.getMethod("getApplicationProtocol")
            try { getter.isAccessible = true } catch (ignored: Exception) {}
            getter.invoke(socket) as? String
        } catch (ignored: Exception) {
            null
        }
    }

    private fun leafCertificate(
        socket: SSLSocket,
        capture: CapturingTrustManager
    ): X509Certificate? {
        capture.chain?.firstOrNull()?.let { return it }
        return try {
            socket.session.peerCertificates
                .filterIsInstance<X509Certificate>()
                .firstOrNull()
        } catch (e: Exception) {
            null
        }
    }

    /**
     * Read and validate the pre-auth ServerReady frame (ALPN "/2").
     * A clean EOF or a TLS alert here means the server aborted after
     * the handshake — under TLS 1.3 that is how a missing/wrong/
     * expired client certificate surfaces — so it is reported as a
     * fatal client-certificate rejection, not a retryable drop. A
     * timeout stays a plain (retryable) IOException.
     */
    private fun waitServerReady(
        socket: SSLSocket,
        endpoint: String,
        options: TlsOptions
    ): Frame.ServerReady {
        val frame = try {
            FrameCodec.readFrame(DataInputStream(socket.inputStream))
        } catch (e: SocketTimeoutException) {
            throw IOException(
                "timed out waiting for the server to confirm the TLS handshake " +
                    "for $endpoint; no token was sent"
            )
        } catch (e: IOException) {
            throw clientCertRejected(endpoint, options, e)
        }
        return when (frame) {
            is Frame.ServerReady -> frame
            null -> throw clientCertRejected(endpoint, options, null)
            else -> throw TlsException(
                "the server sent an unexpected pre-auth frame " +
                    "(${frame.javaClass.simpleName}) for $endpoint; " +
                    "connection refused, no token was sent"
            )
        }
    }

    /** Fatal, actionable client-certificate rejection. */
    private fun clientCertRejected(
        endpoint: String,
        options: TlsOptions,
        cause: IOException?
    ): TlsClientCertificateException {
        val detail = cause?.message?.takeIf { it.isNotBlank() }
            ?.let { " ($it)" } ?: ""
        val hint = if (options.clientIdentity == null) {
            "This server requires a client certificate (mTLS) and none is " +
                "imported in the app. Import the client certificate issued " +
                "for this device (Connect tab), then reconnect."
        } else {
            "The imported client certificate was rejected: it may be " +
                "expired, or issued by a different CA than the server " +
                "trusts. Re-issue/import the certificate for this device."
        }
        return TlsClientCertificateException(
            "client certificate rejected by $endpoint$detail. $hint " +
                "No token was sent."
        )
    }

    /** Heuristic for certificate alerts in platform handshake errors. */
    private fun looksLikeClientCertRejection(
        e: IOException,
        certConfigured: Boolean
    ): Boolean {
        var current: Throwable? = e
        while (current != null) {
            val text = (current.message ?: "").lowercase()
            if ("certificate required" in text || "certificate_required" in text ||
                "unknown ca" in text || "unknown_ca" in text ||
                "bad certificate" in text || "bad_certificate" in text ||
                "certificate expired" in text || "certificate_expired" in text ||
                "alert number 116" in text || "alert number 48" in text ||
                "alert number 42" in text || "alert number 45" in text ||
                // rustls reports failed client-certificate
                // verification as decrypt_error; only meaningful
                // when we actually presented a certificate.
                (certConfigured &&
                    ("decrypt_error" in text || "decrypt error" in text ||
                        "alert number 51" in text))
            ) {
                return true
            }
            current = current.cause
        }
        return false
    }

    /** The platform default (system CA store) X.509 trust manager. */
    private fun platformTrustManager(): X509TrustManager {
        val factory = TrustManagerFactory.getInstance(
            TrustManagerFactory.getDefaultAlgorithm()
        )
        factory.init(null as KeyStore?)
        return factory.trustManagers
            .filterIsInstance<X509TrustManager>()
            .firstOrNull()
            ?: throw TlsException("no platform X.509 trust manager is available")
    }

    /**
     * Ask the user, deduplicating simultaneous prompts for the same
     * endpoint+fingerprint. The leader stores the pin on approval
     * before releasing waiters; waiters then store the same pin into
     * their own store (a no-op when the store is shared).
     */
    private fun confirmFirstUse(request: TlsPromptRequest, options: TlsOptions): Boolean {
        val prompt = options.prompt ?: throw TlsTrustRejectedException(
            "the server certificate for ${request.endpoint} is not CA-verified " +
                "(fingerprint ${request.fingerprint}) and no confirmation UI is " +
                "available; no token was sent. Enter the expected fingerprint " +
                "printed by the server, or connect from the app to confirm it."
        )
        val key = request.endpoint + "|" + request.fingerprint
        val mine = CompletableFuture<Boolean>()
        val existing = inFlightPrompts.putIfAbsent(key, mine)
        if (existing != null) {
            val approved = try {
                existing.get(PROMPT_WAIT_TIMEOUT_MS, TimeUnit.MILLISECONDS)
            } catch (e: TimeoutException) {
                false
            } catch (e: InterruptedException) {
                Thread.currentThread().interrupt()
                false
            } catch (e: ExecutionException) {
                false
            }
            if (approved) {
                options.pinStore?.storePin(request.endpoint, request.fingerprint)
            }
            return approved
        }
        try {
            val approved = try {
                prompt.confirmFirstUse(request)
            } catch (e: Exception) {
                false
            }
            if (approved) {
                options.pinStore?.storePin(request.endpoint, request.fingerprint)
            }
            mine.complete(approved)
            return approved
        } finally {
            if (!mine.isDone) mine.complete(false)
            inFlightPrompts.remove(key, mine)
        }
    }

    /** Waiters outlast the UI prompt timeout (120s) by a margin. */
    private const val PROMPT_WAIT_TIMEOUT_MS = 150_000L
}
