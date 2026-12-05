// 元启深空 (yuanqi-shenkong) — Android client: shared session state.
//
// Original code written for this project. MainActivity owns one
// TunnelClient and one OperatorClient; the five tabs read and drive them
// through this holder. Settings persist in SharedPreferences; tokens
// are stored only on this device and never written anywhere else.
//
// Credentials are split by role (client token vs operator token, each
// at least 32 characters, must differ), and serving shell/files from
// this phone is opt-in, default off — matching the Rust core.
//
// TLS trust state also lives here: fingerprint pins and the optional
// user-entered expected fingerprint are persisted per normalized
// server endpoint (see core Tls.kt for the trust model), and the last
// connection's TLS facts are kept for the status UI. Tokens are
// unchanged by TLS and are never sent before trust is decided. The
// optional mTLS client identity lives in the Android KeyStore (see
// ClientCertStore); nothing secret about it is kept here.

package dev.yuanqi.app

import android.content.Context
import android.content.SharedPreferences
import dev.yuanqi.core.ClientInfo
import dev.yuanqi.core.CodeRole
import dev.yuanqi.core.ConnectionCode
import dev.yuanqi.core.ConnState
import dev.yuanqi.core.DomainSpec
import dev.yuanqi.core.ForwardKind
import dev.yuanqi.core.ForwardSpec
import dev.yuanqi.core.DEFAULT_PROFILE_NAME
import dev.yuanqi.core.OperatorClient
import dev.yuanqi.core.Profile
import dev.yuanqi.core.ProfileStore
import dev.yuanqi.core.TlsInfo
import dev.yuanqi.core.TlsPinStore
import dev.yuanqi.core.TunnelClient
import dev.yuanqi.core.canonicalFingerprint
import dev.yuanqi.core.normalizeEndpoint
import dev.yuanqi.core.normalizeHost
import org.json.JSONArray
import org.json.JSONObject

/** One traffic sample: upload/download rates in bytes per second. */
data class TrafficSample(val upRate: Long, val downRate: Long)

/** Everything the tabs share: settings, live connections, selection. */
class SessionState(context: Context) : TlsPinStore {

    private val prefs: SharedPreferences =
        context.getSharedPreferences("ys_settings", Context.MODE_PRIVATE)

    init {
        // One-time migration from the old single shared token: it was
        // the credential this phone presented as a client, so it
        // becomes the client token. The operator token starts empty —
        // the two roles must not silently share one secret.
        val legacy = prefs.getString("token", null)
        if (legacy != null) {
            val edit = prefs.edit().remove("token")
            if (prefs.getString("client_token", null) == null) {
                edit.putString("client_token", legacy)
            }
            edit.apply()
        }
    }

    // -- configuration profiles (配置档案) --------------------------------
    //
    // Multiple named setups in the app's private SharedPreferences
    // (MODE_PRIVATE: other apps cannot read them). The old flat
    // single-config keys migrate to one 默认 profile on first load.
    // Every settings property below reads/writes the active
    // profile and persists the whole store. Tokens live only in
    // this private storage: never logged, never exported.

    private val profileStore: ProfileStore = loadProfiles()

    private fun loadProfiles(): ProfileStore {
        val raw = prefs.getString("profiles_json", null)
        if (raw != null) {
            try {
                val array = JSONArray(raw)
                val list = ArrayList<Profile>()
                for (i in 0 until array.length()) {
                    val o = array.getJSONObject(i)
                    list.add(
                        Profile(
                            name = o.optString("name"),
                            connectionCode = o.optString("connection_code"),
                            server = o.optString("server"),
                            clientToken = o.optString("client_token"),
                            operatorToken = o.optString("operator_token"),
                            clientName = o.optString("name_client", "android")
                                .ifEmpty { "android" },
                            forwardsText = o.optString("forwards"),
                            udpForwardsText = o.optString("udp_forwards"),
                            domainsText = o.optString("domains"),
                            enableShell = o.optBoolean("enable_shell"),
                            enableFiles = o.optBoolean("enable_files"),
                            p2pClient = o.optBoolean("p2p_client"),
                            p2pOperator = o.optBoolean("p2p_operator")
                        )
                    )
                }
                ProfileStore.fromLoaded(list, prefs.getString("active_profile", null))
                    ?.let { return it }
            } catch (e: Exception) {
                // Corrupt profile storage: fall through to migrating
                // the flat keys rather than losing the setup.
            }
        }
        // Migration: old single-config flat keys become 默认.
        return ProfileStore.single(
            Profile(
                name = DEFAULT_PROFILE_NAME,
                server = prefs.getString("server", "") ?: "",
                clientToken = prefs.getString("client_token", "") ?: "",
                operatorToken = prefs.getString("operator_token", "") ?: "",
                clientName = prefs.getString("name", "android") ?: "android",
                forwardsText = prefs.getString("forwards", "") ?: "",
                udpForwardsText = prefs.getString("udp_forwards", "") ?: "",
                domainsText = prefs.getString("domains", "") ?: "",
                enableShell = prefs.getBoolean("enable_shell", false),
                enableFiles = prefs.getBoolean("enable_files", false),
                p2pClient = prefs.getBoolean("p2p_client", false),
                p2pOperator = prefs.getBoolean("p2p_operator", false)
            )
        )
    }

    @Synchronized
    private fun persistProfiles() {
        val array = JSONArray()
        for (profile in profileStore.snapshot()) {
            array.put(
                JSONObject()
                    .put("name", profile.name)
                    .put("connection_code", profile.connectionCode)
                    .put("server", profile.server)
                    .put("client_token", profile.clientToken)
                    .put("operator_token", profile.operatorToken)
                    .put("name_client", profile.clientName)
                    .put("forwards", profile.forwardsText)
                    .put("udp_forwards", profile.udpForwardsText)
                    .put("domains", profile.domainsText)
                    .put("enable_shell", profile.enableShell)
                    .put("enable_files", profile.enableFiles)
                    .put("p2p_client", profile.p2pClient)
                    .put("p2p_operator", profile.p2pOperator)
            )
        }
        prefs.edit()
            .putString("profiles_json", array.toString())
            .putString("active_profile", profileStore.activeName())
            .apply()
    }

    @Synchronized
    private fun updateActive(transform: (Profile) -> Profile) {
        profileStore.updateActive(transform(profileStore.active()))
        persistProfiles()
    }

    fun profileNames(): List<String> = profileStore.names()

    fun activeProfileName(): String = profileStore.activeName()

    fun activeProfileIndex(): Int = profileStore.activeIndex

    /** Add a copy of the active profile under [name] and switch to it. */
    @Synchronized
    fun addProfile(name: String) {
        val index = profileStore.add(profileStore.active().copy(name = name))
        profileStore.switch(index)
        persistProfiles()
    }

    @Synchronized
    fun renameActiveProfile(name: String) {
        profileStore.rename(profileStore.activeIndex, name)
        persistProfiles()
    }

    /** Delete the active profile; a neighbour becomes active. */
    @Synchronized
    fun deleteActiveProfile() {
        profileStore.delete(profileStore.activeIndex)
        persistProfiles()
    }

    @Synchronized
    fun switchProfile(index: Int) {
        profileStore.switch(index)
        persistProfiles()
    }

    /** Connection code (yq1.…), or empty for manual fields. */
    var connectionCode: String
        get() = profileStore.active().connectionCode
        set(v) = updateActive { it.copy(connectionCode = v) }

    /** Server address as "host:port". Empty until the user fills it in. */
    var server: String
        get() = profileStore.active().server
        set(v) = updateActive { it.copy(server = v) }

    /** Client token: this phone's credential as a tunnel client. */
    var clientToken: String
        get() = profileStore.active().clientToken
        set(v) = updateActive { it.copy(clientToken = v) }

    /** Operator token: credential for operating other clients. */
    var operatorToken: String
        get() = profileStore.active().operatorToken
        set(v) = updateActive { it.copy(operatorToken = v) }

    /** Operator credential: the operator token, or the client
     *  token in single-token mode (operator token left empty). */
    fun effectiveOperatorToken(): String =
        operatorToken.ifEmpty { clientToken }

    /**
     * Decode the saved connection code (if any) and fill server /
     * expected fingerprint / token fields from it. [wantOperator]
     * checks the role hint for the connection being started; a
     * mismatched code still allows the manual token for that role
     * when one is set separately (dual-token profiles). Returns
     * the role, or null when no code is set. Throws with a
     * user-facing message on an invalid code — never a silent
     * fallback to stale manual fields.
     */
    fun applyConnectionCode(wantOperator: Boolean?): CodeRole? {
        val text = connectionCode.trim()
        if (text.isEmpty()) return null
        val code = ConnectionCode.decode(text)
        if (wantOperator != null) {
            val allowed = if (wantOperator) {
                code.role.allowsOperator()
            } else {
                code.role.allowsClient()
            }
            val manualToken = if (wantOperator) operatorToken else clientToken
            if (!allowed && (manualToken.isEmpty() || manualToken == code.token)) {
                throw IllegalArgumentException(
                    "这是${if (code.role == CodeRole.CLIENT) "客户端" else "操作端"}连接码，" +
                        "不能${if (wantOperator) "当操作端用" else "当客户端用"}。" +
                        "请向服务端要对的连接码，或清空连接码后在高级设置里手动填。"
                )
            }
        }
        server = code.server
        when (code.role) {
            CodeRole.ANY -> {
                clientToken = code.token
                operatorToken = ""
            }
            CodeRole.CLIENT -> {
                clientToken = code.token
                if (operatorToken == code.token) operatorToken = ""
            }
            CodeRole.OPERATOR -> {
                operatorToken = code.token
                if (clientToken == code.token) clientToken = ""
            }
        }
        endpointForText(code.server)?.let { endpoint ->
            setExpectedFingerprint(endpoint, code.fingerprint)
        }
        return code.role
    }

    /** Display name this client announces to operators. */
    var clientName: String
        get() = profileStore.active().clientName
        set(v) = updateActive { it.copy(clientName = v) }

    /**
     * Forwards, one per line: "remote-port:local-host:local-port"
     * (or "remote-port:local-port", local host defaults to 127.0.0.1).
     */
    var forwardsText: String
        get() = profileStore.active().forwardsText
        set(v) = updateActive { it.copy(forwardsText = v) }

    /** UDP forwards, same line format as [forwardsText]. */
    var udpForwardsText: String
        get() = profileStore.active().udpForwardsText
        set(v) = updateActive { it.copy(udpForwardsText = v) }

    /**
     * Domain routes, one per line:
     * "http domain:local-host:local-port" or
     * "https domain:local-host:local-port" (local host may be
     * omitted: "http domain:local-port").
     */
    var domainsText: String
        get() = profileStore.active().domainsText
        set(v) = updateActive { it.copy(domainsText = v) }

    /** Opt-in: let operators run shell commands on this phone. */
    var enableShell: Boolean
        get() = profileStore.active().enableShell
        set(v) = updateActive { it.copy(enableShell = v) }

    /** Opt-in: let operators browse/transfer files on this phone. */
    var enableFiles: Boolean
        get() = profileStore.active().enableFiles
        set(v) = updateActive { it.copy(enableFiles = v) }

    /** Opt-in: P2P direct links from operators to this phone. */
    var p2pClient: Boolean
        get() = profileStore.active().p2pClient
        set(v) = updateActive { it.copy(p2pClient = v) }

    /** Opt-in: P2P direct links from this phone to clients. */
    var p2pOperator: Boolean
        get() = profileStore.active().p2pOperator
        set(v) = updateActive { it.copy(p2pOperator = v) }

    /** Parse [forwardsText] into forward specs; throws on a bad line. */
    fun parseForwards(): List<ForwardSpec> = parseForwardLines(forwardsText)

    /** Parse [udpForwardsText] into UDP forward specs. */
    fun parseUdpForwards(): List<ForwardSpec> = parseForwardLines(udpForwardsText)

    private fun parseForwardLines(text: String): List<ForwardSpec> {
        val out = ArrayList<ForwardSpec>()
        for ((index, raw) in text.lines().withIndex()) {
            val line = raw.trim()
            if (line.isEmpty()) continue
            val parts = line.split(":")
            val spec = when (parts.size) {
                2 -> {
                    val remote = parts[0].toIntOrNull()
                        ?: throw IllegalArgumentException("第 ${index + 1} 行远程端口不对：\"$line\"")
                    val localPort = parts[1].toIntOrNull()
                        ?: throw IllegalArgumentException("第 ${index + 1} 行本机端口不对：\"$line\"")
                    ForwardSpec(remote, "127.0.0.1", localPort)
                }
                3 -> {
                    val remote = parts[0].toIntOrNull()
                        ?: throw IllegalArgumentException("第 ${index + 1} 行远程端口不对：\"$line\"")
                    val localPort = parts[2].toIntOrNull()
                        ?: throw IllegalArgumentException("第 ${index + 1} 行本机端口不对：\"$line\"")
                    ForwardSpec(remote, parts[1], localPort)
                }
                else -> throw IllegalArgumentException("第 ${index + 1} 行格式应为 远程端口:本机地址:本机端口：\"$line\"")
            }
            if (spec.remotePort !in 1..65535 || spec.localPort !in 1..65535) {
                throw IllegalArgumentException("第 ${index + 1} 行端口要在 1-65535 之间：\"$line\"")
            }
            out.add(spec)
        }
        return out
    }

    /** Parse [domainsText] into domain specs; throws on a bad line. */
    fun parseDomains(): List<DomainSpec> {
        val out = ArrayList<DomainSpec>()
        for ((index, raw) in domainsText.lines().withIndex()) {
            val line = raw.trim()
            if (line.isEmpty()) continue
            val space = line.indexOfFirst { it == ' ' || it == '\t' }
            if (space < 0) {
                throw IllegalArgumentException("第 ${index + 1} 行格式应为 http 域名:本机地址:本机端口：\"$line\"")
            }
            val kind = when (line.substring(0, space).lowercase()) {
                "http" -> ForwardKind.HTTP_DOMAIN
                "https" -> ForwardKind.HTTPS_DOMAIN
                else -> throw IllegalArgumentException("第 ${index + 1} 行开头应为 http 或 https：\"$line\"")
            }
            val rest = line.substring(space).trim()
            val parts = rest.split(":")
            val spec = when (parts.size) {
                2 -> {
                    val localPort = parts[1].toIntOrNull()
                        ?: throw IllegalArgumentException("第 ${index + 1} 行本机端口不对：\"$line\"")
                    DomainSpec(kind, parts[0], "127.0.0.1", localPort)
                }
                3 -> {
                    val localPort = parts[2].toIntOrNull()
                        ?: throw IllegalArgumentException("第 ${index + 1} 行本机端口不对：\"$line\"")
                    DomainSpec(kind, parts[0], parts[1], localPort)
                }
                else -> throw IllegalArgumentException("第 ${index + 1} 行格式应为 http 域名:本机地址:本机端口：\"$line\"")
            }
            if (spec.domain.isEmpty() || spec.localPort !in 1..65535) {
                throw IllegalArgumentException("第 ${index + 1} 行域名或端口不对：\"$line\"")
            }
            out.add(spec)
        }
        return out
    }

    /**
     * Split the saved server text into a normalized host and a port;
     * throws on bad input. Accepts "host:port" and "[ipv6]:port".
     */
    fun parseServer(): Pair<String, Int> = parseServerText(server)

    /** Normalized pin-storage endpoint for the saved server, or null. */
    fun currentEndpoint(): String? = try {
        val (host, port) = parseServer()
        normalizeEndpoint(host, port)
    } catch (e: Exception) {
        null
    }

    // -- TLS pins / expected fingerprint (per normalized endpoint) -------

    override fun pinFor(endpoint: String): String? =
        prefs.getString("tls_pin_$endpoint", null)?.takeIf { it.isNotBlank() }

    override fun storePin(endpoint: String, fingerprint: String) {
        prefs.edit()
            .putString("tls_pin_$endpoint", canonicalFingerprint(fingerprint))
            .apply()
    }

    /**
     * Forget the saved pin for [endpoint] (deliberate certificate
     * rotation path). Returns true when a pin existed. The next
     * connection to this endpoint goes through CA verification or the
     * first-use fingerprint confirmation again.
     */
    fun forgetPin(endpoint: String): Boolean {
        val existed = pinFor(endpoint) != null
        prefs.edit().remove("tls_pin_$endpoint").apply()
        return existed
    }

    /** User-entered expected fingerprint for [endpoint], or "". */
    fun expectedFingerprintFor(endpoint: String): String =
        prefs.getString("tls_expected_$endpoint", "") ?: ""

    /** Persist (or, when blank, clear) the expected fingerprint. */
    fun setExpectedFingerprint(endpoint: String, value: String) {
        val trimmed = value.trim()
        val edit = prefs.edit()
        if (trimmed.isEmpty()) {
            edit.remove("tls_expected_$endpoint")
        } else {
            edit.putString("tls_expected_$endpoint", trimmed)
        }
        edit.apply()
    }

    /** Imported mTLS client certificate (Android KeyStore backed). */
    val clientCertStore = ClientCertStore()

    /** The tunnel client (this phone as a client), when started. */
    @Volatile
    var tunnel: TunnelClient? = null

    /** The operator connection (this phone driving a client), when open. */
    @Volatile
    var operator: OperatorClient? = null

    // -- connection generations -------------------------------------------
    //
    // Bumped whenever a role's connection is torn down (disconnect,
    // stop, profile switch). Work that started under an older
    // generation — an in-flight connect, a listener callback, an
    // error-path dropOperator — must not touch state belonging to
    // the newer connection/profile. Operator and tunnel have
    // separate counters so dropping one never invalidates the other.

    @Volatile
    var operatorGeneration: Long = 0
        private set

    @Volatile
    var tunnelGeneration: Long = 0
        private set

    /**
     * Invalidate the operator connection: bump its generation and
     * clear P2P operator state. With [clearSelection] (profile
     * switch) the selected client and client list go too — they
     * belong to the old profile's server. Returns the new generation.
     */
    @Synchronized
    fun invalidateOperator(clearSelection: Boolean): Long {
        operatorGeneration++
        p2pDirectClients = emptySet()
        p2pOperatorStatus = ""
        if (clearSelection) {
            selectedClient = null
            clients = emptyList()
        }
        return operatorGeneration
    }

    /** Invalidate the tunnel connection (stop / profile switch). */
    @Synchronized
    fun invalidateTunnel(): Long {
        tunnelGeneration++
        p2pClientStatus = ""
        connState = ConnState.STOPPED
        return tunnelGeneration
    }

    /**
     * Profile switch: invalidate both roles and every piece of
     * state tied to the old profile's server (selection, clients,
     * P2P, TLS facts, error). Returns (operatorGen, tunnelGen).
     */
    @Synchronized
    fun invalidateAllForProfileSwitch(): Pair<Long, Long> {
        val op = invalidateOperator(clearSelection = true)
        val tun = invalidateTunnel()
        tlsInfo = null
        tlsRole = null
        lastError = null
        return op to tun
    }

    /** The client the Shell / Files / Desktop tabs target, if any. */
    @Volatile
    var selectedClient: ClientInfo? = null

    /** Clients with a live P2P direct link (operator side). */
    @Volatile
    var p2pDirectClients: Set<Int> = emptySet()

    /** Latest P2P status lines for both roles (also in the log). */
    @Volatile
    var p2pOperatorStatus: String = ""

    @Volatile
    var p2pClientStatus: String = ""

    /** Last client list fetched from the server. */
    @Volatile
    var clients: List<ClientInfo> = emptyList()

    /** Coarse tunnel state for the status pill / connect card. */
    @Volatile
    var connState: ConnState = ConnState.STOPPED

    /** Last user-visible error (auth failure, bad settings, ...). */
    @Volatile
    var lastError: String? = null

    /** TLS facts of the most recent control connection, if any. */
    @Volatile
    var tlsInfo: TlsInfo? = null

    /** Which role [tlsInfo] belongs to: "tunnel" or "operator". */
    @Volatile
    var tlsRole: String? = null

    // -- in-memory screen log (ring buffer, never written to disk) -------
    //
    // Connection / auth / fingerprint / error events land here so
    // the user can review and copy them while troubleshooting.
    // Bounded (oldest lines drop first), display-only: nothing is
    // persisted, and callers must never pass tokens, passwords,
    // clipboard text or other secrets — events and reasons only.

    private val logLines = ArrayDeque<String>()

    @Synchronized
    fun appendLog(line: String) {
        val clean = line.filter { it == '\t' || !it.isISOControl() }
            .take(MAX_LOG_LINE_CHARS)
        val stamp = java.text.SimpleDateFormat("HH:mm:ss", java.util.Locale.US)
            .format(java.util.Date())
        logLines.addLast("[$stamp] $clean")
        while (logLines.size > MAX_LOG_LINES) logLines.removeFirst()
    }

    @Synchronized
    fun logText(): String = logLines.joinToString("\n")

    @Synchronized
    fun logLineCount(): Int = logLines.size

    @Synchronized
    fun clearLog() = logLines.clear()

    // -- bounded traffic history (~1 sample/second, 2 minutes) -----------

    private val trafficHistory = ArrayDeque<TrafficSample>()

    @Synchronized
    fun pushTraffic(sample: TrafficSample) {
        trafficHistory.addLast(sample)
        while (trafficHistory.size > MAX_TRAFFIC_SAMPLES) trafficHistory.removeFirst()
    }

    @Synchronized
    fun trafficSnapshot(): List<TrafficSample> = trafficHistory.toList()

    @Synchronized
    fun clearTraffic() = trafficHistory.clear()

    companion object {
        private const val MAX_LOG_LINES = 500
        private const val MAX_LOG_LINE_CHARS = 512
        const val MAX_TRAFFIC_SAMPLES = 120

        /**
         * Split "host:port" (or "[ipv6]:port") into a normalized host
         * and a port; throws IllegalArgumentException with a
         * user-facing Chinese message on bad input.
         */
        fun parseServerText(rawText: String): Pair<String, Int> {
            val raw = rawText.trim()
            val hostText: String
            val portText: String
            if (raw.startsWith("[")) {
                val close = raw.indexOf(']')
                if (close <= 1 || close + 1 >= raw.length || raw[close + 1] != ':') {
                    throw IllegalArgumentException(
                        "服务器地址要写成 host:port，IPv6 要写成 [地址]:port，例如 example.com:7000"
                    )
                }
                hostText = raw.substring(1, close)
                portText = raw.substring(close + 2)
            } else {
                val idx = raw.lastIndexOf(':')
                if (idx <= 0 || idx == raw.length - 1 || raw.indexOf(':') != idx) {
                    throw IllegalArgumentException(
                        "服务器地址要写成 host:port，IPv6 要写成 [地址]:port，例如 example.com:7000"
                    )
                }
                hostText = raw.substring(0, idx)
                portText = raw.substring(idx + 1)
            }
            val port = portText.toIntOrNull()
                ?: throw IllegalArgumentException("服务器端口不对：\"$raw\"")
            if (port !in 1..65535) {
                throw IllegalArgumentException("服务器端口要在 1-65535 之间")
            }
            val host = try {
                normalizeHost(hostText)
            } catch (e: IllegalArgumentException) {
                throw IllegalArgumentException("服务器地址不对：\"$raw\"（${e.message}）")
            }
            return host to port
        }

        /** Normalized endpoint for raw server text, or null if invalid. */
        fun endpointForText(rawText: String): String? = try {
            val (host, port) = parseServerText(rawText)
            normalizeEndpoint(host, port)
        } catch (e: Exception) {
            null
        }
    }
}
