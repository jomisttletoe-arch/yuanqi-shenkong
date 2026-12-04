// 元启深空 (yuanqi-shenkong) — Android client: Connect tab.
//
// Original code written for this project. Status card first, then the
// server, the two split tokens (client / operator, each at least 32
// characters and different), forwards, and the opt-in serving switches
// for this phone (shell / files default off; desktop sharing is not
// available on Android and is shown as such). One big connect button,
// one-tap shortcuts to the operator tabs, visible errors, and the
// bounded status log owned by SessionState.

package dev.yuanqi.app

import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import androidx.fragment.app.Fragment
import dev.yuanqi.app.databinding.FragmentConnectBinding
import dev.yuanqi.core.ConnState

class ConnectFragment : Fragment() {

    private var _binding: FragmentConnectBinding? = null
    private val binding get() = _binding!!

    private val handler = Handler(Looper.getMainLooper())
    private val refresher = object : Runnable {
        override fun run() {
            refresh()
            handler.postDelayed(this, 1000)
        }
    }

    private fun activity(): MainActivity = requireActivity() as MainActivity

    override fun onCreateView(
        inflater: LayoutInflater,
        container: ViewGroup?,
        savedInstanceState: Bundle?
    ): View {
        _binding = FragmentConnectBinding.inflate(inflater, container, false)
        return binding.root
    }

    override fun onViewCreated(view: View, savedInstanceState: Bundle?) {
        val state = activity().state
        binding.editServer.setText(state.server)
        binding.editClientToken.setText(state.clientToken)
        binding.editOperatorToken.setText(state.operatorToken)
        binding.editName.setText(state.clientName)
        binding.editForwards.setText(state.forwardsText)
        binding.switchShell.isChecked = state.enableShell
        binding.switchFiles.isChecked = state.enableFiles
        binding.switchShell.setOnCheckedChangeListener { _, checked ->
            state.enableShell = checked
            refreshOptIns()
        }
        binding.switchFiles.setOnCheckedChangeListener { _, checked ->
            state.enableFiles = checked
            refreshOptIns()
        }
        binding.buttonConnect.setOnClickListener { onConnectClicked() }
        binding.buttonGoClients.setOnClickListener { activity().showTab(MainActivity.TAB_CLIENTS) }
        binding.buttonGoShell.setOnClickListener { activity().showTab(MainActivity.TAB_SHELL) }
        binding.buttonGoFiles.setOnClickListener { activity().showTab(MainActivity.TAB_FILES) }
        binding.buttonGoDesktop.setOnClickListener { activity().showTab(MainActivity.TAB_DESKTOP) }
        refreshOptIns()
        refresh()
    }

    override fun onResume() {
        super.onResume()
        handler.removeCallbacks(refresher)
        handler.post(refresher)
    }

    override fun onPause() {
        handler.removeCallbacks(refresher)
        // Persist edits (e.g. the operator token) even when the user
        // switches tabs without tapping Connect.
        if (_binding != null) saveFields()
        super.onPause()
    }

    override fun onDestroyView() {
        handler.removeCallbacks(refresher)
        _binding = null
        super.onDestroyView()
    }

    private fun onConnectClicked() {
        val state = activity().state
        saveFields()
        if (state.tunnel?.isRunning() == true) {
            activity().stopTunnel()
            refresh()
            return
        }
        try {
            activity().startTunnel()
            state.appendLog("connecting to ${state.server} ...")
        } catch (e: Exception) {
            state.lastError = e.message ?: "无法开始连接"
            state.appendLog("cannot start: ${e.message}")
        }
        refresh()
    }

    private fun saveFields() {
        val state = activity().state
        state.server = binding.editServer.text.toString().trim()
        state.clientToken = binding.editClientToken.text.toString().trim()
        state.operatorToken = binding.editOperatorToken.text.toString().trim()
        state.clientName = binding.editName.text.toString().trim().ifEmpty { "android" }
        state.forwardsText = binding.editForwards.text.toString()
        state.enableShell = binding.switchShell.isChecked
        state.enableFiles = binding.switchFiles.isChecked
    }

    private fun refreshOptIns() {
        val state = activity().state
        binding.textOptShell.text =
            if (state.enableShell) "已开启：操作端可以在本机运行命令" else "已关闭（默认）"
        binding.textOptFiles.text =
            if (state.enableFiles) "已开启：操作端可以访问本机共享目录" else "已关闭（默认）"
    }

    private fun refresh() {
        val b = _binding ?: return
        val state = activity().state
        val running = state.tunnel?.isRunning() == true
        val (title, detail) = when {
            !running -> "未连接" to "填好服务器和令牌，点下面的连接"
            state.connState == ConnState.CONNECTED ->
                "已连接" to "${state.server} · 本机名称 ${state.clientName}"
            state.connState == ConnState.AUTH_FAILED ->
                "令牌被服务器拒绝" to "检查客户端令牌，改好后重新连接"
            state.connState == ConnState.RECONNECTING ->
                "连接断开，重连中…" to state.server
            else -> "连接中…" to state.server
        }
        b.textConnState.text = title
        b.textConnDetail.text = detail
        b.buttonConnect.text = if (running) "断开连接" else "连接"
        val error = state.lastError
        b.textError.visibility = if (error.isNullOrEmpty()) View.GONE else View.VISIBLE
        if (!error.isNullOrEmpty()) b.textError.text = error
        val log = state.logText()
        if (b.textStatus.text.toString() != log) {
            b.textStatus.text = log
            b.scrollStatus.post { b.scrollStatus.fullScroll(View.FOCUS_DOWN) }
        }
    }
}
