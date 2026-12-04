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

package dev.yuanqi.app

import android.content.Context
import android.content.SharedPreferences
import dev.yuanqi.core.ClientInfo
import dev.yuanqi.core.ConnState
import dev.yuanqi.core.ForwardSpec
import dev.yuanqi.core.OperatorClient
import dev.yuanqi.core.TunnelClient

/** One traffic sample: upload/download rates in bytes per second. */
data class TrafficSample(val upRate: Long, val downRate: Long)

/** Everything the tabs share: settings, live connections, selection. */
class SessionState(context: Context) {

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

    /** Server address as "host:port". Empty until the user fills it in. */
    var server: String
        get() = prefs.getString("server", "") ?: ""
        set(v) = prefs.edit().putString("server", v).apply()

    /** Client token: this phone's credential as a tunnel client. */
    var clientToken: String
        get() = prefs.getString("client_token", "") ?: ""
        set(v) = prefs.edit().putString("client_token", v).apply()

    /** Operator token: credential for operating other clients. */
    var operatorToken: String
        get() = prefs.getString("operator_token", "") ?: ""
        set(v) = prefs.edit().putString("operator_token", v).apply()

    /** Display name this client announces to operators. */
    var clientName: String
        get() = prefs.getString("name", "android") ?: "android"
        set(v) = prefs.edit().putString("name", v).apply()

    /**
     * Forwards, one per line: "remote-port:local-host:local-port"
     * (or "remote-port:local-port", local host defaults to 127.0.0.1).
     */
    var forwardsText: String
        get() = prefs.getString("forwards", "") ?: ""
        set(v) = prefs.edit().putString("forwards", v).apply()

    /** Opt-in: let operators run shell commands on this phone. */
    var enableShell: Boolean
        get() = prefs.getBoolean("enable_shell", false)
        set(v) = prefs.edit().putBoolean("enable_shell", v).apply()

    /** Opt-in: let operators browse/transfer files on this phone. */
    var enableFiles: Boolean
        get() = prefs.getBoolean("enable_files", false)
        set(v) = prefs.edit().putBoolean("enable_files", v).apply()

    /** Parse [forwardsText] into forward specs; throws on a bad line. */
    fun parseForwards(): List<ForwardSpec> {
        val out = ArrayList<ForwardSpec>()
        for ((index, raw) in forwardsText.lines().withIndex()) {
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

    /** Split "host:port" into a host and a port; throws on bad input. */
    fun parseServer(): Pair<String, Int> {
        val raw = server.trim()
        val idx = raw.lastIndexOf(':')
        if (idx <= 0 || idx == raw.length - 1) {
            throw IllegalArgumentException("服务器地址要写成 host:port，例如 example.com:7000")
        }
        val host = raw.substring(0, idx)
        val port = raw.substring(idx + 1).toIntOrNull()
            ?: throw IllegalArgumentException("服务器端口不对：\"$raw\"")
        if (port !in 1..65535) throw IllegalArgumentException("服务器端口要在 1-65535 之间")
        return host to port
    }

    /** The tunnel client (this phone as a client), when started. */
    @Volatile
    var tunnel: TunnelClient? = null

    /** The operator connection (this phone driving a client), when open. */
    @Volatile
    var operator: OperatorClient? = null

    /** The client the Shell / Files / Desktop tabs target, if any. */
    @Volatile
    var selectedClient: ClientInfo? = null

    /** Last client list fetched from the server. */
    @Volatile
    var clients: List<ClientInfo> = emptyList()

    /** Coarse tunnel state for the status pill / connect card. */
    @Volatile
    var connState: ConnState = ConnState.STOPPED

    /** Last user-visible error (auth failure, bad settings, ...). */
    @Volatile
    var lastError: String? = null

    // -- bounded status log (survives tab switches) -----------------------

    private val logLines = ArrayDeque<String>()

    @Synchronized
    fun appendLog(line: String) {
        logLines.addLast(line)
        while (logLines.size > MAX_LOG_LINES) logLines.removeFirst()
    }

    @Synchronized
    fun logText(): String = logLines.joinToString("\n")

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
        private const val MAX_LOG_LINES = 200
        const val MAX_TRAFFIC_SAMPLES = 120
    }
}
