// 元启深空 (yuanqi-shenkong) — Android client: Connect tab.
//
// Original code written for this project. Status card first, then the
// server, the TLS card (encryption status, server fingerprint, the
// optional expected fingerprint, the saved pin, and the deliberate
// forget action — all surfaced right under the server address), the
// two split tokens (client / operator, each at least 32 characters and
// different), forwards, and the opt-in serving switches for this phone
// (shell / files default off; desktop sharing is not available on
// Android and is shown as such). One big connect button, one-tap
// shortcuts to the operator tabs, visible errors, and the bounded
// status log owned by SessionState.

package dev.yuanqi.app

import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import androidx.appcompat.app.AlertDialog
import androidx.fragment.app.Fragment
import dev.yuanqi.app.databinding.FragmentConnectBinding
import dev.yuanqi.core.ConnState

class ConnectFragment : Fragment() {

    private var _binding: FragmentConnectBinding? = null
    private val binding get() = _binding!!

    // Animated logo in the status card; plays only while resumed.
    private var logo: AnimatedLogo? = null

    // Expected fingerprint is stored per endpoint; remember which
    // endpoint the field was loaded for (and its loaded value) so
    // editing the server address never saves one server's expected
    // fingerprint under another server.
    private var loadedExpectedEndpoint: String? = null
    private var loadedExpectedValue: String = ""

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
        logo = AnimatedLogo(binding.imageLogo).also { it.attach() }
        val state = activity().state
        binding.editServer.setText(state.server)
        binding.editClientToken.setText(state.clientToken)
        binding.editOperatorToken.setText(state.operatorToken)
        binding.editName.setText(state.clientName)
        binding.editForwards.setText(state.forwardsText)
        binding.switchShell.isChecked = state.enableShell
        binding.switchFiles.isChecked = state.enableFiles
        loadExpectedFingerprint(SessionState.endpointForText(state.server))
        binding.buttonForgetFingerprint.setOnClickListener { onForgetFingerprintClicked() }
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
        logo?.start()
        handler.removeCallbacks(refresher)
        handler.post(refresher)
    }

    override fun onPause() {
        logo?.stop()
        handler.removeCallbacks(refresher)
        // Persist edits (e.g. the operator token) even when the user
        // switches tabs without tapping Connect.
        if (_binding != null) saveFields()
        super.onPause()
    }

    override fun onDestroyView() {
        logo?.release()
        logo = null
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
        // Expected fingerprint belongs to one endpoint: save it only
        // for the endpoint it was loaded for, or when the user edited
        // the field after changing the server address.
        val endpoint = SessionState.endpointForText(state.server)
        val expectedText = binding.editExpectedFingerprint.text.toString().trim()
        if (endpoint != null &&
            (endpoint == loadedExpectedEndpoint || expectedText != loadedExpectedValue)
        ) {
            state.setExpectedFingerprint(endpoint, expectedText)
            loadedExpectedEndpoint = endpoint
            loadedExpectedValue = expectedText
        }
    }

    /** Load the expected-fingerprint field for [endpoint] (or clear it). */
    private fun loadExpectedFingerprint(endpoint: String?) {
        val value = endpoint?.let { activity().state.expectedFingerprintFor(it) } ?: ""
        loadedExpectedEndpoint = endpoint
        loadedExpectedValue = value
        if (binding.editExpectedFingerprint.text.toString() != value) {
            binding.editExpectedFingerprint.setText(value)
        }
    }

    /**
     * Deliberate forget: clears the saved pin and the expected
     * fingerprint for the server in the address field, after a
     * confirmation that spells out the rotation-only intent. The next
     * connection re-verifies from scratch (CA or first-use dialog).
     */
    private fun onForgetFingerprintClicked() {
        val state = activity().state
        val endpoint = SessionState.endpointForText(binding.editServer.text.toString())
            ?: state.currentEndpoint()
        if (endpoint == null) {
            state.lastError = "先填好服务器地址（host:port），再忘记已保存指纹"
            refresh()
            return
        }
        AlertDialog.Builder(requireContext())
            .setTitle("忘记已保存指纹？")
            .setMessage(
                "服务器：$endpoint\n\n" +
                    "只在确认服务器换了证书（有意轮换）时才忘记。" +
                    "忘记后，已保存指纹和预期指纹都会清空，下次连接会重新核对：" +
                    "CA 证书自动验证，自签名证书会弹窗让你和服务器打印的指纹逐字核对。\n\n" +
                    "如果指纹是对不上才走到这里，先核对服务器打印的指纹，" +
                    "不要为了连上就直接忘记。"
            )
            .setPositiveButton("确认忘记") { _, _ ->
                state.forgetPin(endpoint)
                state.setExpectedFingerprint(endpoint, "")
                loadedExpectedEndpoint = endpoint
                loadedExpectedValue = ""
                binding.editExpectedFingerprint.setText("")
                state.appendLog("forgot saved TLS fingerprint for $endpoint")
                refresh()
            }
            .setNegativeButton("取消", null)
            .show()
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
        val tls = state.tlsInfo
        val (title, detail) = when {
            state.connState == ConnState.TLS_FAILED && !running ->
                "TLS 校验失败，已停止" to "看下面的错误说明，处理好后再点连接（不会自动重试）"
            !running -> "未连接" to "填好服务器和令牌，点下面的连接"
            state.connState == ConnState.CONNECTED ->
                "已连接 · TLS" to buildString {
                    append("${state.server} · 本机名称 ${state.clientName}")
                    if (tls != null) {
                        append(" · ${activity().tlsMethodLabel(tls.trustMethod)}")
                        append(" · ${tls.shortFingerprint()}")
                    }
                }
            state.connState == ConnState.AUTH_FAILED ->
                "令牌被服务器拒绝" to "检查客户端令牌，改好后重新连接"
            state.connState == ConnState.RECONNECTING ->
                "连接断开，重连中…" to state.server
            else -> "TLS 连接中…" to state.server
        }
        b.textConnState.text = title
        b.textConnDetail.text = detail
        b.buttonConnect.text = if (running) "断开连接" else "连接"
        refreshTlsCard()
        val error = state.lastError
        b.textError.visibility = if (error.isNullOrEmpty()) View.GONE else View.VISIBLE
        if (!error.isNullOrEmpty()) b.textError.text = error
        val log = state.logText()
        if (b.textStatus.text.toString() != log) {
            b.textStatus.text = log
            b.scrollStatus.post { b.scrollStatus.fullScroll(View.FOCUS_DOWN) }
        }
    }

    /** TLS card: status, fingerprint, saved pin, forget availability. */
    private fun refreshTlsCard() {
        val b = _binding ?: return
        val state = activity().state
        // Follow the address being typed, so the saved pin shown (and
        // forgotten) is always the one for the server on screen.
        val endpoint = SessionState.endpointForText(b.editServer.text.toString())
        if (endpoint != loadedExpectedEndpoint &&
            !b.editExpectedFingerprint.isFocused &&
            b.editExpectedFingerprint.text.toString().trim() == loadedExpectedValue
        ) {
            loadExpectedFingerprint(endpoint)
        }
        val savedPin = endpoint?.let { state.pinFor(it) }
        val expected = endpoint?.let { state.expectedFingerprintFor(it) } ?: ""
        val tls = state.tlsInfo
        val connected = state.connState == ConnState.CONNECTED ||
            state.operator?.isConnected() == true
        b.textTlsStatus.text = when {
            tls != null && connected ->
                "已加密：${tls.protocol} · ${activity().tlsMethodLabel(tls.trustMethod)}" +
                    (tls.alpnProtocol?.let { " · ALPN $it" } ?: "") +
                    " · ${tls.cipherSuite}"
            state.connState == ConnState.TLS_FAILED ->
                "TLS 校验失败，连接已停止、不会自动重试。处理好指纹问题后再连接。"
            tls != null ->
                "上次连接已加密：${tls.protocol} · " +
                    "${activity().tlsMethodLabel(tls.trustMethod)}（${tls.endpoint}）"
            else ->
                "与服务器的连接始终走 TLS 加密，没有明文模式。" +
                    "CA 证书自动验证；自签名证书首次连接时弹窗核对指纹。"
        }
        b.textTlsFingerprint.text = if (tls != null) {
            "服务器指纹（${tls.endpoint}）：\n${tls.fingerprint}"
        } else {
            "服务器指纹：尚未取得（连接后显示）"
        }
        b.textSavedFingerprint.text = when {
            endpoint == null -> "已保存指纹：先填好服务器地址"
            savedPin != null -> "已保存指纹（$endpoint）：\n$savedPin"
            else -> "已保存指纹（$endpoint）：无（首次确认后保存，CA 证书不保存）"
        }
        b.buttonForgetFingerprint.isEnabled =
            endpoint != null && (savedPin != null || expected.isNotEmpty() ||
                b.editExpectedFingerprint.text.toString().isNotBlank())
    }
}
