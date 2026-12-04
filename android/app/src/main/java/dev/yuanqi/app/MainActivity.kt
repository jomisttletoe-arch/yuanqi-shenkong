// 元启深空 (yuanqi-shenkong) — Android client: main activity.
//
// Original code written for this project. One activity, five tabs:
// Connect (tunnel client), Clients (pick a target), Shell, Files,
// Desktop (remote screen) — each reachable in one tap from the bottom
// bar. The activity chrome keeps the connection state prominent (logo
// + status pill) and, while any connection is up, a live traffic card
// with upload/download rate curves that stays visible on every tab.
//
// The activity owns the [SessionState] and the live connections;
// fragments drive them from background threads and post results back
// to the main thread. Credentials are split: the tunnel client
// presents the client token, the operator presents the operator
// token, and serving shell/files from this phone is opt-in.

package dev.yuanqi.app

import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.view.View
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.fragment.app.Fragment
import dev.yuanqi.app.databinding.ActivityMainBinding
import dev.yuanqi.core.ConnState
import dev.yuanqi.core.MIN_TOKEN_CHARS
import dev.yuanqi.core.OperatorClient
import dev.yuanqi.core.ServeOptions
import dev.yuanqi.core.TunnelClient
import java.io.File
import java.io.IOException
import java.util.Locale

class MainActivity : AppCompatActivity() {

    lateinit var state: SessionState
        private set

    private lateinit var binding: ActivityMainBinding
    private var currentTag: String = TAB_CONNECT

    // -- traffic sampling (1s tick, bounded history in SessionState) -----
    private val tickHandler = Handler(Looper.getMainLooper())
    private var lastSampleAtMs = 0L
    private var lastCombinedUp = 0L
    private var lastCombinedDown = 0L
    private var baseUp = 0L
    private var baseDown = 0L
    private var countedTunnel: TunnelClient? = null
    private var countedOperator: OperatorClient? = null

    private val tick = object : Runnable {
        override fun run() {
            sampleTraffic()
            refreshChrome()
            tickHandler.postDelayed(this, 1000)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        state = SessionState(this)
        binding = ActivityMainBinding.inflate(layoutInflater)
        setContentView(binding.root)
        binding.tabConnect.setOnClickListener { showTab(TAB_CONNECT) }
        binding.tabClients.setOnClickListener { showTab(TAB_CLIENTS) }
        binding.tabShell.setOnClickListener { showTab(TAB_SHELL) }
        binding.tabFiles.setOnClickListener { showTab(TAB_FILES) }
        binding.tabDesktop.setOnClickListener { showTab(TAB_DESKTOP) }
        if (savedInstanceState == null) showTab(TAB_CONNECT)
        refreshChrome()
    }

    override fun onResume() {
        super.onResume()
        lastSampleAtMs = 0L
        tickHandler.removeCallbacks(tick)
        tickHandler.post(tick)
    }

    override fun onPause() {
        tickHandler.removeCallbacks(tick)
        super.onPause()
    }

    override fun onDestroy() {
        state.tunnel?.stop()
        state.tunnel = null
        state.operator?.disconnect()
        state.operator = null
        super.onDestroy()
    }

    /** Switch tabs; also used by one-tap shortcuts inside fragments. */
    fun showTab(tag: String) {
        currentTag = tag
        val fragment: Fragment = when (tag) {
            TAB_CLIENTS -> ClientsFragment()
            TAB_SHELL -> ShellFragment()
            TAB_FILES -> FilesFragment()
            TAB_DESKTOP -> DesktopFragment()
            else -> ConnectFragment()
        }
        supportFragmentManager.beginTransaction()
            .replace(binding.fragmentContainer.id, fragment, tag)
            .commit()
        binding.tabConnect.isSelected = tag == TAB_CONNECT
        binding.tabClients.isSelected = tag == TAB_CLIENTS
        binding.tabShell.isSelected = tag == TAB_SHELL
        binding.tabFiles.isSelected = tag == TAB_FILES
        binding.tabDesktop.isSelected = tag == TAB_DESKTOP
    }

    // -- tunnel client ------------------------------------------------------

    /**
     * Start the tunnel client with the current settings (client token,
     * forwards, opt-in serving switches). Throws with a user-facing
     * message on bad settings; connection progress arrives through the
     * status log and [SessionState.connState].
     */
    fun startTunnel() {
        val (host, port) = state.parseServer()
        checkToken(state.clientToken, "客户端令牌")
        if (state.operatorToken.isNotEmpty() && state.operatorToken == state.clientToken) {
            throw IllegalArgumentException("客户端令牌和操作端令牌不能相同，请分别设置")
        }
        val forwards = state.parseForwards()
        val fileRoot = File(filesDir, "shared").apply { mkdirs() }
        val client = TunnelClient(
            host, port, state.clientToken, state.clientName, forwards,
            ServeOptions(
                enableShell = state.enableShell,
                enableFiles = state.enableFiles,
                fileRoot = fileRoot
            ),
            object : TunnelClient.Listener {
                override fun onStatus(text: String) {
                    state.appendLog(text)
                }

                override fun onForwardAck(remotePort: Int, ok: Boolean, message: String) {
                    state.appendLog("forward :$remotePort ${if (ok) "listening" else "refused: $message"}")
                    if (!ok) state.lastError = "转发端口 $remotePort 被服务器拒绝：$message"
                }

                override fun onState(next: ConnState) {
                    state.connState = next
                    if (next == ConnState.CONNECTED) state.lastError = null
                    if (next == ConnState.AUTH_FAILED) {
                        state.lastError = "服务器拒绝了客户端令牌，请检查客户端令牌和服务器配置"
                    }
                    runOnUiThread { refreshChrome() }
                }
            }
        )
        state.tunnel = client
        state.lastError = null
        client.start()
    }

    /** Stop the tunnel client, if running. */
    fun stopTunnel() {
        state.tunnel?.stop()
        state.tunnel = null
        state.connState = ConnState.STOPPED
        state.appendLog("tunnel stopped")
        refreshChrome()
    }

    // -- operator -----------------------------------------------------------

    /**
     * The operator connection, connecting first if needed. Must be called
     * from a background thread (it does network I/O). Throws on failure.
     */
    @Throws(IOException::class)
    @Synchronized
    fun operator(): OperatorClient {
        val existing = state.operator
        if (existing != null && existing.isConnected()) return existing
        val (host, port) = state.parseServer()
        checkToken(state.operatorToken, "操作端令牌")
        if (state.clientToken.isNotEmpty() && state.clientToken == state.operatorToken) {
            throw IllegalArgumentException("操作端令牌和客户端令牌不能相同，请分别设置")
        }
        val op = OperatorClient(host, port, state.operatorToken)
        op.connect()
        state.operator = op
        runOnUiThread { refreshChrome() }
        return op
    }

    /** Drop the operator connection (it will reconnect on next use). */
    @Synchronized
    fun dropOperator() {
        state.operator?.disconnect()
        state.operator = null
    }

    /** User-facing token check (the core validates again on connect). */
    private fun checkToken(token: String, what: String) {
        if (token.isEmpty()) throw IllegalArgumentException("${what}还没填")
        if (token.any { it.isISOControl() }) {
            throw IllegalArgumentException("${what}里有控制字符，请用随机生成的令牌串")
        }
        if (token.length < MIN_TOKEN_CHARS) {
            throw IllegalArgumentException(
                "${what}太短：至少 $MIN_TOKEN_CHARS 个字符（现在 ${token.length} 个）。" +
                    "建议用随机生成串，例如 openssl rand -hex 32 的输出"
            )
        }
    }

    // -- chrome: status pill + traffic card ---------------------------------

    private fun anyConnected(): Boolean =
        state.tunnel?.isRunning() == true || state.operator?.isConnected() == true

    private fun refreshChrome() {
        val tunnelRunning = state.tunnel?.isRunning() == true
        val operatorUp = state.operator?.isConnected() == true
        val (label, colorRes) = when {
            state.connState == ConnState.AUTH_FAILED && tunnelRunning ->
                "令牌被拒" to R.color.ys_error
            state.connState == ConnState.CONNECTED && operatorUp ->
                "已连接 · 操作端" to R.color.ys_ok
            state.connState == ConnState.CONNECTED ->
                "已连接" to R.color.ys_ok
            state.connState == ConnState.CONNECTING && tunnelRunning ->
                "连接中…" to R.color.ys_warn
            state.connState == ConnState.RECONNECTING && tunnelRunning ->
                "重连中…" to R.color.ys_warn
            operatorUp -> "操作端已连接" to R.color.ys_cyan
            else -> "未连接" to R.color.ys_text_muted
        }
        binding.textStatusPill.text = label
        binding.textStatusPill.setTextColor(ContextCompat.getColor(this, colorRes))
        binding.trafficCard.visibility = if (anyConnected()) View.VISIBLE else View.GONE
    }

    /**
     * Fold the current connections' wire-byte counters into running
     * totals (surviving reconnects and restarts of either connection),
     * derive this second's rates, and push one bounded sample.
     */
    private fun sampleTraffic() {
        val tunnel = state.tunnel
        if (countedTunnel !== tunnel) {
            countedTunnel?.let {
                baseUp += it.traffic.upBytes()
                baseDown += it.traffic.downBytes()
            }
            countedTunnel = tunnel
        }
        val operator = state.operator
        if (countedOperator !== operator) {
            countedOperator?.let {
                baseUp += it.traffic.upBytes()
                baseDown += it.traffic.downBytes()
            }
            countedOperator = operator
        }
        val combinedUp = baseUp + (tunnel?.traffic?.upBytes() ?: 0L) +
            (operator?.traffic?.upBytes() ?: 0L)
        val combinedDown = baseDown + (tunnel?.traffic?.downBytes() ?: 0L) +
            (operator?.traffic?.downBytes() ?: 0L)

        val now = System.currentTimeMillis()
        if (anyConnected()) {
            if (lastSampleAtMs > 0L) {
                val elapsedSec = ((now - lastSampleAtMs) / 1000.0).coerceAtLeast(0.001)
                val upRate = ((combinedUp - lastCombinedUp).coerceAtLeast(0) / elapsedSec).toLong()
                val downRate = ((combinedDown - lastCombinedDown).coerceAtLeast(0) / elapsedSec).toLong()
                state.pushTraffic(TrafficSample(upRate, downRate))
                binding.textRateUp.text = "↑ ${formatRate(upRate)}"
                binding.textRateDown.text = "↓ ${formatRate(downRate)}"
            }
            binding.graphTraffic.setSamples(state.trafficSnapshot())
            binding.textTotalUp.text = "上传总量 ${formatBytes(combinedUp)}"
            binding.textTotalDown.text = "下载总量 ${formatBytes(combinedDown)}"
        }
        lastSampleAtMs = now
        lastCombinedUp = combinedUp
        lastCombinedDown = combinedDown
    }

    companion object {
        const val TAB_CONNECT = "connect"
        const val TAB_CLIENTS = "clients"
        const val TAB_SHELL = "shell"
        const val TAB_FILES = "files"
        const val TAB_DESKTOP = "desktop"

        /** "12.3 KiB/s" style rate text. */
        fun formatRate(bytesPerSec: Long): String = "${formatBytes(bytesPerSec)}/s"

        /** Human byte count: B / KiB / MiB / GiB, one decimal past B. */
        fun formatBytes(bytes: Long): String {
            if (bytes < 1024) return "$bytes B"
            val units = arrayOf("KiB", "MiB", "GiB", "TiB")
            var value = bytes.toDouble()
            var unit = -1
            while (value >= 1024.0 && unit < units.size - 1) {
                value /= 1024.0
                unit++
            }
            return String.format(Locale.US, "%.1f %s", value, units[unit])
        }
    }
}
