// 元启深空 (yuanqi-shenkong) — Android client: Connect tab.
//
// Original code written for this project. Status card first, then
// the one-box connection code (paste and connect; the code carries
// server + TLS fingerprint + token), a scan placeholder (the app
// holds no camera permission), and everything manual — profiles,
// server, the TLS card, the two split tokens (dual-token advanced
// mode; single-token mode needs only one), forwards, and the opt-in
// serving switches for this phone (shell / files default off;
// desktop sharing is not available on Android and is shown as
// such) — folded into the advanced section. One big connect
// button, one-tap shortcuts to the operator tabs, visible errors,
// and the bounded status log owned by SessionState.

package dev.yuanqi.app

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.net.Uri
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.ArrayAdapter
import android.widget.EditText
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AlertDialog
import androidx.fragment.app.Fragment
import dev.yuanqi.app.databinding.FragmentConnectBinding
import dev.yuanqi.core.CodeRole
import dev.yuanqi.core.ConnState
import dev.yuanqi.core.ConnectionCode
import dev.yuanqi.core.generateToken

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

    // Imported mTLS client certificate facts, cached so the 1s
    // refresh does not hit the Android KeyStore every tick.
    private var clientCertInfo: ClientCertInfo? = null
    private var clientCertInfoLoaded = false

    // System file picker for the PKCS#12 client certificate bundle.
    // No storage permission: the picker grants access to the one
    // file the user chooses.
    private val pickClientCert =
        registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
            if (uri != null) askClientCertPassword(uri)
        }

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
        // First run (no code, no token anywhere): generate the
        // 32-char token for the user and save it to the profile,
        // instead of asking them to invent one. Pasting a server
        // connection code replaces it; regenerate/copy buttons
        // are in the advanced section.
        if (state.connectionCode.isBlank() && state.clientToken.isBlank() &&
            state.operatorToken.isBlank()
        ) {
            state.clientToken = generateToken()
        }
        binding.editConnectionCode.setText(state.connectionCode)
        binding.editServer.setText(state.server)
        binding.editClientToken.setText(state.clientToken)
        binding.editOperatorToken.setText(state.operatorToken)
        binding.editName.setText(state.clientName)
        binding.editForwards.setText(state.forwardsText)
        binding.editUdpForwards.setText(state.udpForwardsText)
        binding.editDomains.setText(state.domainsText)
        binding.switchShell.isChecked = state.enableShell
        binding.switchFiles.isChecked = state.enableFiles
        binding.switchP2pClient.isChecked = state.p2pClient
        binding.switchP2pOperator.isChecked = state.p2pOperator
        loadExpectedFingerprint(SessionState.endpointForText(state.server))
        binding.buttonForgetFingerprint.setOnClickListener { onForgetFingerprintClicked() }
        binding.buttonImportClientCert.setOnClickListener {
            pickClientCert.launch(arrayOf("*/*"))
        }
        binding.buttonClearClientCert.setOnClickListener { onClearClientCertClicked() }
        binding.switchShell.setOnCheckedChangeListener { _, checked ->
            state.enableShell = checked
            refreshOptIns()
        }
        binding.switchFiles.setOnCheckedChangeListener { _, checked ->
            state.enableFiles = checked
            refreshOptIns()
        }
        binding.switchP2pClient.setOnCheckedChangeListener { _, checked ->
            state.p2pClient = checked
            refreshOptIns()
        }
        binding.switchP2pOperator.setOnCheckedChangeListener { _, checked ->
            state.p2pOperator = checked
            state.operator?.setP2pEnabled(checked)
            refreshOptIns()
        }
        binding.buttonConnect.setOnClickListener { onConnectClicked() }
        binding.buttonConnectTop.setOnClickListener { onConnectClicked() }
        binding.buttonScanCode.setOnClickListener { onScanCodeClicked() }
        binding.buttonCopyCode.setOnClickListener {
            copyToClipboard("connection code", binding.editConnectionCode.text.toString().trim())
        }
        binding.buttonSaveProfile.setOnClickListener { onSaveProfileClicked() }
        binding.buttonGenClientToken.setOnClickListener { onGenerateToken(operator = false) }
        binding.buttonGenOperatorToken.setOnClickListener { onGenerateToken(operator = true) }
        binding.buttonCopyClientToken.setOnClickListener {
            copyToClipboard("client token", binding.editClientToken.text.toString().trim())
        }
        binding.buttonCopyOperatorToken.setOnClickListener {
            copyToClipboard("operator token", binding.editOperatorToken.text.toString().trim())
        }
        binding.buttonToggleAdvanced.setOnClickListener { onToggleAdvanced() }
        binding.editConnectionCode.addTextChangedListener(
            object : android.text.TextWatcher {
                override fun beforeTextChanged(
                    s: CharSequence?, start: Int, count: Int, after: Int
                ) {}
                override fun onTextChanged(
                    s: CharSequence?, start: Int, before: Int, count: Int
                ) {}
                override fun afterTextChanged(editable: android.text.Editable?) {
                    onConnectionCodeEdited()
                }
            }
        )
        refreshCodeStatus()
        binding.buttonGoClients.setOnClickListener { activity().showTab(MainActivity.TAB_CLIENTS) }
        binding.buttonGoShell.setOnClickListener { activity().showTab(MainActivity.TAB_SHELL) }
        binding.buttonGoFiles.setOnClickListener { activity().showTab(MainActivity.TAB_FILES) }
        binding.buttonGoDesktop.setOnClickListener { activity().showTab(MainActivity.TAB_DESKTOP) }
        binding.buttonCopyLog.setOnClickListener { copyLog() }
        binding.buttonClearLog.setOnClickListener {
            activity().state.clearLog()
            refresh()
        }
        binding.buttonAddProfile.setOnClickListener { onAddProfile() }
        binding.buttonRenameProfile.setOnClickListener { onRenameProfile() }
        binding.buttonDeleteProfile.setOnClickListener { onDeleteProfile() }
        refreshProfilePicker()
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

    /** Copy the whole in-memory log to the system clipboard. */
    private fun copyLog() {
        val text = activity().state.logText()
        if (text.isEmpty()) {
            Toast.makeText(requireContext(), "日志是空的", Toast.LENGTH_SHORT).show()
            return
        }
        val manager = requireContext()
            .getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        manager.setPrimaryClip(ClipData.newPlainText("yuanqi-shenkong log", text))
        Toast.makeText(
            requireContext(),
            "已复制全部日志（${activity().state.logLineCount()} 行）",
            Toast.LENGTH_SHORT
        ).show()
    }

    // -- configuration profiles -------------------------------------------

    /** Reload every settings field from the active profile. */
    private fun loadFieldsFromProfile() {
        val state = activity().state
        binding.editConnectionCode.setText(state.connectionCode)
        binding.editServer.setText(state.server)
        binding.editClientToken.setText(state.clientToken)
        binding.editOperatorToken.setText(state.operatorToken)
        binding.editName.setText(state.clientName)
        binding.editForwards.setText(state.forwardsText)
        binding.editUdpForwards.setText(state.udpForwardsText)
        binding.editDomains.setText(state.domainsText)
        binding.switchShell.isChecked = state.enableShell
        binding.switchFiles.isChecked = state.enableFiles
        binding.switchP2pClient.isChecked = state.p2pClient
        binding.switchP2pOperator.isChecked = state.p2pOperator
        binding.editProfileName.setText(state.activeProfileName())
        loadExpectedFingerprint(SessionState.endpointForText(state.server))
        refreshOptIns()
        refreshCodeStatus()
    }

    private fun refreshProfilePicker() {
        val state = activity().state
        val adapter = ArrayAdapter(
            requireContext(), R.layout.item_profile, state.profileNames()
        )
        binding.listProfile.adapter = adapter
        binding.listProfile.setItemChecked(state.activeProfileIndex(), true)
        binding.editProfileName.setText(state.activeProfileName())
        binding.buttonDeleteProfile.isEnabled = state.profileNames().size > 1
        binding.listProfile.setOnItemClickListener { _, _, position, _ ->
            if (position != activity().state.activeProfileIndex()) {
                switchProfile(position)
            } else {
                binding.listProfile.setItemChecked(position, true)
            }
        }
    }

    /** Switching profiles disconnects both roles (serialized in
     *  MainActivity.transitionProfile), so credentials never mix
     *  across profiles and no stale selection/P2P state survives. */
    private fun switchProfile(index: Int) {
        val state = activity().state
        saveFields()
        try {
            activity().transitionProfile { state.switchProfile(index) }
            state.appendLog("switched to profile ${state.activeProfileName()}")
            binding.textProfileStatus.text =
                "已切换到档案「${state.activeProfileName()}」，点连接即可用这个档案连接"
        } catch (e: Exception) {
            binding.textProfileStatus.text = e.message ?: "切换档案失败"
        }
        loadFieldsFromProfile()
        refreshProfilePicker()
        refresh()
    }

    private fun onAddProfile() {
        val state = activity().state
        saveFields()
        try {
            val name = binding.editProfileName.text.toString()
            activity().transitionProfile { state.addProfile(name) }
            state.appendLog("added profile ${state.activeProfileName()}")
            binding.textProfileStatus.text =
                "已新增档案「${state.activeProfileName()}」（复制当前设置，改完点连接）"
        } catch (e: Exception) {
            binding.textProfileStatus.text = e.message ?: "新增档案失败"
        }
        loadFieldsFromProfile()
        refreshProfilePicker()
        refresh()
    }

    private fun onRenameProfile() {
        val state = activity().state
        try {
            state.renameActiveProfile(binding.editProfileName.text.toString())
            binding.textProfileStatus.text =
                "档案已改名为「${state.activeProfileName()}」"
        } catch (e: Exception) {
            binding.textProfileStatus.text = e.message ?: "重命名失败"
        }
        refreshProfilePicker()
        refresh()
    }

    private fun onDeleteProfile() {
        val state = activity().state
        val name = state.activeProfileName()
        try {
            activity().transitionProfile { state.deleteActiveProfile() }
            state.appendLog("deleted profile $name")
            binding.textProfileStatus.text =
                "已删除档案「$name」，当前档案「${state.activeProfileName()}」"
        } catch (e: Exception) {
            binding.textProfileStatus.text = e.message ?: "删除档案失败"
        }
        loadFieldsFromProfile()
        refreshProfilePicker()
        refresh()
    }

    /** Paste-to-fill: a valid code immediately populates the
     *  advanced fields; status line says what was recognized. */
    private fun onConnectionCodeEdited() {
        val state = activity().state
        state.connectionCode = binding.editConnectionCode.text.toString().trim()
        try {
            if (state.applyConnectionCode(null) != null) {
                binding.editServer.setText(state.server)
                binding.editClientToken.setText(state.clientToken)
                binding.editOperatorToken.setText(state.operatorToken)
                loadExpectedFingerprint(SessionState.endpointForText(state.server))
            }
        } catch (e: Exception) {
            // Invalid/incomplete code: status line explains; fields
            // stay as they were until a valid code arrives.
        }
        refreshCodeStatus()
    }

    private fun refreshCodeStatus() {
        val text = binding.editConnectionCode.text.toString().trim()
        binding.textCodeStatus.text = when {
            text.isEmpty() ->
                "服务器地址、TLS 指纹、token 都在连接码里。连接码含 token，按密码保管，" +
                    "不要公开分享。没有连接码时展开下面的高级设置手动填。"
            else -> try {
                val code = ConnectionCode.decode(text)
                val roleLabel = when (code.role) {
                    CodeRole.ANY -> "单 token（客户端和操作端通用）"
                    CodeRole.CLIENT -> "客户端"
                    CodeRole.OPERATOR -> "操作端"
                }
                "已识别：服务器 ${code.server} · $roleLabel · TLS 指纹已锁定" +
                    "（连接时严格核对，对不上拒绝且不发 token）。点连接即可。"
            } catch (e: Exception) {
                e.message ?: "连接码无效"
            }
        }
    }

    /** Scan entry placeholder: this build deliberately holds no
     *  camera permission, so scanning is not silently faked —
     *  paste the code instead. A future scan feature would need
     *  the CAMERA permission, asked for at scan time. */
    private fun onScanCodeClicked() {
        AlertDialog.Builder(requireContext())
            .setTitle("扫码连接")
            .setMessage(
                "当前版本没有申请相机权限，扫码入口先占位。" +
                    "请把服务端打印的连接码复制过来，粘贴到上面的连接码输入框，点连接即可。" +
                    "\n\n以后若加入扫码，会在点扫码时才申请相机权限，不会默认开启。"
            )
            .setPositiveButton("知道了", null)
            .show()
    }

    private fun copyToClipboard(label: String, text: String) {
        if (text.isEmpty()) {
            activity().state.log("没有可复制的内容（$label 为空）")
            return
        }
        val clipboard = requireContext()
            .getSystemService(android.content.Context.CLIPBOARD_SERVICE)
            as android.content.ClipboardManager
        clipboard.setPrimaryClip(android.content.ClipData.newPlainText(label, text))
        activity().state.log("已复制 $label（含 token，按密码保管，不要公开分享）")
    }

    /** Explicit save: the profile (code/token/server) persists and
     *  is auto-loaded next open. Also saved on edit/connect; this
     *  is the visible confirmation for multi-client setups. */
    private fun onSaveProfileClicked() {
        saveFields()
        val state = activity().state
        state.log(
            "已保存到档案「${state.activeProfileName()}」，下次打开自动载入，不用再找密码。"
        )
        refresh()
    }

    /** Generate/regenerate a 32-char token in place. Clears the
     *  connection code (which would otherwise override it) and
     *  reminds that the server must be given the same token. */
    private fun onGenerateToken(operator: Boolean) {
        val token = generateToken()
        if (operator) {
            binding.editOperatorToken.setText(token)
        } else {
            binding.editClientToken.setText(token)
        }
        binding.editConnectionCode.setText("")
        saveFields()
        activity().state.log(
            "已随机生成新的 ${if (operator) "operator" else "client"} token（32 位，连接码已清空）；" +
                "记得把同一个 token 配到服务端，再点保存到档案。"
        )
        refresh()
    }

    private fun onToggleAdvanced() {
        val advanced = binding.layoutAdvanced
        val show = advanced.visibility != View.VISIBLE
        advanced.visibility = if (show) View.VISIBLE else View.GONE
        binding.buttonToggleAdvanced.text = if (show) {
            "高级设置（手动填服务器 / 双 token / TLS / 转发）▾"
        } else {
            "高级设置（手动填服务器 / 双 token / TLS / 转发）▸"
        }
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
            // Invalid code: clear error here, no connection attempt.
            state.applyConnectionCode(wantOperator = false)
        } catch (e: Exception) {
            state.lastError = e.message ?: "连接码无效"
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
        state.connectionCode = binding.editConnectionCode.text.toString().trim()
        state.server = binding.editServer.text.toString().trim()
        state.clientToken = binding.editClientToken.text.toString().trim()
        state.operatorToken = binding.editOperatorToken.text.toString().trim()
        state.clientName = binding.editName.text.toString().trim().ifEmpty { "android" }
        state.forwardsText = binding.editForwards.text.toString()
        state.udpForwardsText = binding.editUdpForwards.text.toString()
        state.domainsText = binding.editDomains.text.toString()
        state.enableShell = binding.switchShell.isChecked
        state.enableFiles = binding.switchFiles.isChecked
        state.p2pClient = binding.switchP2pClient.isChecked
        state.p2pOperator = binding.switchP2pOperator.isChecked
        // A valid connection code is the source of truth for
        // server/token/fingerprint: apply it over the manual
        // fields just saved, and do not let the (possibly stale)
        // expected-fingerprint field overwrite the code's pin.
        val codeApplied = try {
            state.applyConnectionCode(null) != null
        } catch (e: Exception) {
            false
        }
        if (codeApplied) {
            loadExpectedFingerprint(SessionState.endpointForText(state.server))
            return
        }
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

    /**
     * Ask for the PKCS#12 bundle password, then import on a
     * background thread. The password is used once and wiped; it is
     * never stored or logged.
     */
    private fun askClientCertPassword(uri: Uri) {
        val input = EditText(requireContext()).apply {
            hint = "证书文件（.p12）密码，没有密码就留空"
            inputType = android.text.InputType.TYPE_CLASS_TEXT or
                android.text.InputType.TYPE_TEXT_VARIATION_PASSWORD
            importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO
        }
        AlertDialog.Builder(requireContext())
            .setTitle("导入客户端证书")
            .setMessage(
                "输入这个 .p12 文件的密码。导入后私钥只存在本机系统密钥库里、" +
                    "不可导出，密码不会保存。证书是第二重身份，令牌仍然必填。"
            )
            .setView(input)
            .setPositiveButton("导入") { _, _ ->
                val password = input.text.toString().toCharArray()
                input.text.clear()
                importClientCert(uri, password)
            }
            .setNegativeButton("取消", null)
            .show()
    }

    private fun importClientCert(uri: Uri, password: CharArray) {
        val state = activity().state
        Thread {
            val result = try {
                val stream = requireContext().contentResolver.openInputStream(uri)
                    ?: throw IllegalArgumentException("读不到选中的文件，请重新选择")
                stream.use { state.clientCertStore.importPkcs12(it, password) }
            } catch (e: Exception) {
                e
            } finally {
                password.fill('\u0000')
            }
            activity().runOnUiThread {
                when (result) {
                    is ClientCertInfo -> {
                        clientCertInfo = result
                        clientCertInfoLoaded = true
                        state.lastError = null
                        state.appendLog(
                            "mTLS client certificate imported (${result.subject}, " +
                                "expires ${result.notAfter})"
                        )
                    }
                    is Exception -> {
                        state.lastError = result.message ?: "客户端证书导入失败"
                        state.appendLog("client certificate import failed: ${result.message}")
                    }
                }
                refresh()
            }
        }.start()
    }

    private fun onClearClientCertClicked() {
        val state = activity().state
        AlertDialog.Builder(requireContext())
            .setTitle("清除客户端证书？")
            .setMessage(
                "清除后本机不再出示客户端证书。服务器开启双向认证（mTLS）时，" +
                    "连接会被拒绝，直到重新导入。令牌不受影响。"
            )
            .setPositiveButton("确认清除") { _, _ ->
                if (state.clientCertStore.clear()) {
                    state.appendLog("mTLS client certificate cleared")
                }
                clientCertInfo = null
                clientCertInfoLoaded = true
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
        binding.textOptP2pClient.text = when {
            state.p2pClientStatus.isNotEmpty() -> state.p2pClientStatus
            state.p2pClient -> "已开启：操作端也要开启；失败自动回退中继（重连后生效）"
            else -> "已关闭（默认）"
        }
        binding.textOptP2pOperator.text = when {
            state.p2pOperatorStatus.isNotEmpty() -> state.p2pOperatorStatus
            state.p2pOperator -> "已开启：对方客户端也要开启；对称NAT可能打不通，自动走中继"
            else -> "已关闭（默认）"
        }
    }

    private fun refresh() {
        val b = _binding ?: return
        val state = activity().state
        val running = state.tunnel?.isRunning() == true
        val tls = state.tlsInfo
        val (title, detail) = when {
            state.connState == ConnState.TLS_FAILED && !running ->
                "TLS 校验失败，已停止" to "看下面的错误说明，处理好后再点连接（不会自动重试）"
            !running -> "未连接" to "粘贴连接码，点连接"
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
        b.buttonConnectTop.text = b.buttonConnect.text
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
        // mTLS status: imported identity plus, when connected, what
        // the server actually confirmed. Local configuration alone
        // is never shown as verified.
        if (!clientCertInfoLoaded) {
            clientCertInfo = state.clientCertStore.info()
            clientCertInfoLoaded = true
        }
        val cert = clientCertInfo
        b.textMtlsStatus.text = when {
            tls != null && connected && tls.clientCertConfirmed ->
                "mTLS 双向认证已通过：服务器已验证本机客户端证书" +
                    (tls.clientCertFingerprint?.let { "\n$it" } ?: "")
            cert != null ->
                "已导入客户端证书：${cert.subject}\n指纹 ${cert.fingerprint}" +
                    "\n到期 ${cert.notAfter}。连接时出示，令牌仍然必填。"
            tls != null && connected && tls.mtlsRequired == true ->
                "服务器要求 mTLS 双向认证，但本机未导入客户端证书。"
            else ->
                "未导入客户端证书。服务器开启双向认证（--tls-client-ca）时必须导入，" +
                    "否则连接会被拒绝、令牌不发出。"
        }
        b.buttonClearClientCert.isEnabled = cert != null
    }
}
