// 元启深空 (yuanqi-shenkong) — Android client: main activity.
//
// Original code written for this project. One activity, five tabs:
// Connect (tunnel client), Clients (pick a target), Shell, Files,
// Desktop (remote screen). The activity owns the [SessionState] and the
// live connections; fragments drive them from background threads and
// post results back to the main thread.

package dev.yuanqi.app

import android.os.Bundle
import androidx.appcompat.app.AppCompatActivity
import androidx.fragment.app.Fragment
import dev.yuanqi.app.databinding.ActivityMainBinding
import dev.yuanqi.core.OperatorClient
import dev.yuanqi.core.TunnelClient
import java.io.IOException

class MainActivity : AppCompatActivity() {

    lateinit var state: SessionState
        private set

    private lateinit var binding: ActivityMainBinding
    private var currentTag: String = TAB_CONNECT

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
    }

    override fun onDestroy() {
        state.tunnel?.stop()
        state.tunnel = null
        state.operator?.disconnect()
        state.operator = null
        super.onDestroy()
    }

    private fun showTab(tag: String) {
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

    /** Start the tunnel client with the current settings. */
    fun startTunnel(listener: TunnelClient.Listener) {
        val (host, port) = state.parseServer()
        if (state.token.isBlank()) throw IllegalArgumentException("token is empty")
        val forwards = state.parseForwards()
        val client = TunnelClient(host, port, state.token, state.clientName, forwards, listener)
        state.tunnel = client
        client.start()
    }

    /** Stop the tunnel client, if running. */
    fun stopTunnel() {
        state.tunnel?.stop()
        state.tunnel = null
    }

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
        if (state.token.isBlank()) throw IllegalArgumentException("token is empty")
        val op = OperatorClient(host, port, state.token)
        op.connect()
        state.operator = op
        return op
    }

    /** Drop the operator connection (it will reconnect on next use). */
    @Synchronized
    fun dropOperator() {
        state.operator?.disconnect()
        state.operator = null
    }

    companion object {
        const val TAB_CONNECT = "connect"
        const val TAB_CLIENTS = "clients"
        const val TAB_SHELL = "shell"
        const val TAB_FILES = "files"
        const val TAB_DESKTOP = "desktop"
    }
}
