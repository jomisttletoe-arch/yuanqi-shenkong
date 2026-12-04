// 元启深空 (yuanqi-shenkong) — Android client: shared session state.
//
// Original code written for this project. MainActivity owns one
// TunnelClient and one OperatorClient; the five tabs read and drive them
// through this holder. Settings (server, token, client name, forwards)
// persist in SharedPreferences; the token is stored only on this device
// and is never written anywhere else.

package dev.yuanqi.app

import android.content.Context
import android.content.SharedPreferences
import dev.yuanqi.core.ClientInfo
import dev.yuanqi.core.ForwardSpec
import dev.yuanqi.core.OperatorClient
import dev.yuanqi.core.TunnelClient

/** Everything the tabs share: settings, live connections, selection. */
class SessionState(context: Context) {

    private val prefs: SharedPreferences =
        context.getSharedPreferences("ys_settings", Context.MODE_PRIVATE)

    /** Server address as "host:port". Empty until the user fills it in. */
    var server: String
        get() = prefs.getString("server", "") ?: ""
        set(v) = prefs.edit().putString("server", v).apply()

    /** Shared secret token (same token the server was started with). */
    var token: String
        get() = prefs.getString("token", "") ?: ""
        set(v) = prefs.edit().putString("token", v).apply()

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
                        ?: throw IllegalArgumentException("line ${index + 1}: bad remote port in \"$line\"")
                    val localPort = parts[1].toIntOrNull()
                        ?: throw IllegalArgumentException("line ${index + 1}: bad local port in \"$line\"")
                    ForwardSpec(remote, "127.0.0.1", localPort)
                }
                3 -> {
                    val remote = parts[0].toIntOrNull()
                        ?: throw IllegalArgumentException("line ${index + 1}: bad remote port in \"$line\"")
                    val localPort = parts[2].toIntOrNull()
                        ?: throw IllegalArgumentException("line ${index + 1}: bad local port in \"$line\"")
                    ForwardSpec(remote, parts[1], localPort)
                }
                else -> throw IllegalArgumentException("line ${index + 1}: use remote:host:port in \"$line\"")
            }
            if (spec.remotePort !in 1..65535 || spec.localPort !in 1..65535) {
                throw IllegalArgumentException("line ${index + 1}: ports must be 1-65535 in \"$line\"")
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
            throw IllegalArgumentException("server must be host:port, e.g. example.com:7000")
        }
        val host = raw.substring(0, idx)
        val port = raw.substring(idx + 1).toIntOrNull()
            ?: throw IllegalArgumentException("bad port in server \"$raw\"")
        if (port !in 1..65535) throw IllegalArgumentException("port must be 1-65535")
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
}
