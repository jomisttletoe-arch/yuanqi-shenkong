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
//
// Both control connections are TLS-only (core Tls.kt). This activity
// supplies the trust plumbing: pins/expected fingerprint from
// SessionState, the first-use fingerprint confirmation dialog (which
// blocks the connecting background thread until the user decides, with
// a timeout and rejection on destroy), and the fingerprint-mismatch
// dialog (close-only: there is no connect-through button).

package dev.yuanqi.app

import android.graphics.Typeface
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.view.View
import android.widget.TextView
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.core.view.WindowCompat
import androidx.core.view.WindowInsetsCompat
import androidx.core.view.WindowInsetsControllerCompat
import androidx.fragment.app.Fragment
import dev.yuanqi.app.databinding.ActivityMainBinding
import dev.yuanqi.core.ConnState
import dev.yuanqi.core.MIN_TOKEN_CHARS
import dev.yuanqi.core.OperatorClient
import dev.yuanqi.core.ServeOptions
import dev.yuanqi.core.TlsException
import dev.yuanqi.core.TlsFingerprintMismatchException
import dev.yuanqi.core.TlsInvalidFingerprintException
import dev.yuanqi.core.TlsOptions
import dev.yuanqi.core.TlsPromptReason
import dev.yuanqi.core.TlsPromptRequest
import dev.yuanqi.core.TlsTrustMethod
import dev.yuanqi.core.TlsTrustPrompt
import dev.yuanqi.core.TunnelClient
import dev.yuanqi.core.normalizeEndpoint
import dev.yuanqi.core.parseFingerprint
import java.io.File
import java.io.IOException
import java.util.Locale
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.Executors
import java.util.concurrent.locks.ReentrantLock

class MainActivity : AppCompatActivity() {

    lateinit var state: SessionState
        private set

    private lateinit var binding: ActivityMainBinding
    private var currentTag: String = TAB_CONNECT

    // -- connection lifecycle serialization -------------------------------
    // transitionLock guards the synchronous part of profile switches,
    // disconnects and connection snapshots/assignments, so a switch
    // can never interleave with a connect reading the old profile's
    // settings or reusing its operator. Long work (connect, actual
    // socket teardown) happens outside it; generation counters in
    // SessionState invalidate anything that started before a switch.
    // operatorConnectLock serializes operator() connects themselves.
    private val transitionLock = Any()
    private val operatorConnectLock = Any()

    /** Serialized teardown of captured old connections. */
    private val disconnectExecutor = Executors.newSingleThreadExecutor { r ->
        Thread(r, "ys-disconnect").apply { isDaemon = true }
    }

    /** Desktop true-fullscreen: chrome + system bars hidden. */
    @Volatile
    private var chromeFullscreen = false

    // Animated header logo; plays only while the activity is resumed.
    private var headerLogo: AnimatedLogo? = null

    // -- TLS prompt plumbing ----------------------------------------------
    // One confirmation dialog at a time (the core already deduplicates
    // simultaneous prompts for the same endpoint+fingerprint, so tunnel
    // and operator never ask twice at once). The connecting background
    // thread blocks on the latch; timeout, dismissal, and activity
    // destruction all resolve as rejection.
    private val tlsDialogLock = ReentrantLock()

    @Volatile
    private var pendingTlsDecision: AtomicBoolean? = null

    @Volatile
    private var pendingTlsLatch: CountDownLatch? = null

    @Volatile
    private var tlsDialog: AlertDialog? = null

    /** Key of the mismatch dialog currently shown, to avoid stacking. */
    @Volatile
    private var mismatchDialogKey: String? = null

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
        headerLogo = AnimatedLogo(binding.imageLogo).also { it.attach() }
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
        headerLogo?.start()
        lastSampleAtMs = 0L
        tickHandler.removeCallbacks(tick)
        tickHandler.post(tick)
    }

    override fun onPause() {
        headerLogo?.stop()
        tickHandler.removeCallbacks(tick)
        super.onPause()
    }

    override fun onDestroy() {
        // A pending first-use confirmation resolves as rejection, so
        // the blocked connecting thread fails before sending any token.
        rejectPendingTlsPrompt()
        tlsDialog?.dismiss()
        tlsDialog = null
        val (oldTunnel, oldOperator) = synchronized(transitionLock) {
            state.invalidateAllForProfileSwitch()
            val t = state.tunnel
            state.tunnel = null
            val o = state.operator
            state.operator = null
            t to o
        }
        oldTunnel?.stop()
        oldOperator?.disconnect()
        disconnectExecutor.shutdown()
        headerLogo?.release()
        headerLogo = null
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

    // -- TLS trust plumbing ---------------------------------------------------

    /**
     * TLS options for one role ("tunnel" / "operator") against the
     * current server settings: pins and the expected fingerprint come
     * from SessionState (per normalized endpoint), first-use
     * confirmation is this activity's dialog.
     */
    private fun tlsOptions(
        role: String,
        host: String,
        port: Int,
        isCurrent: () -> Boolean = { true }
    ): TlsOptions {
        val endpoint = normalizeEndpoint(host, port)
        val expected = state.expectedFingerprintFor(endpoint).trim()
        if (expected.isNotEmpty()) {
            try {
                parseFingerprint(expected)
            } catch (e: TlsInvalidFingerprintException) {
                throw IllegalArgumentException(
                    "预期指纹格式不对：要填服务器打印的 SHA256:AA:BB:... 形式，" +
                        "或者清空这一栏，首次连接时在弹窗里核对"
                )
            }
        }
        return TlsOptions(
            pinStore = state,
            clientIdentity = state.clientCertStore.identity(),
            expectedFingerprint = expected.ifEmpty { null },
            prompt = object : TlsTrustPrompt {
                override fun confirmFirstUse(request: TlsPromptRequest): Boolean =
                    // A connect superseded by a profile switch must
                    // not prompt (or pin) for the old profile.
                    isCurrent() && confirmTlsFirstUse(request)
            },
            onTlsInfo = { info ->
                if (isCurrent()) {
                state.tlsInfo = info
                state.tlsRole = role
                state.appendLog(
                    "TLS ${info.protocol} to ${info.endpoint} " +
                        "(${tlsMethodLabel(info.trustMethod)}, ${info.shortFingerprint()}" +
                        (if (info.clientCertConfirmed) ", mTLS 已通过" else "") + ")"
                )
                runOnUiThread { refreshChrome() }
                }
            }
        )
    }

    /** Chinese label for a trust method, shared with the Connect tab. */
    fun tlsMethodLabel(method: TlsTrustMethod): String = when (method) {
        TlsTrustMethod.CA -> "CA 证书已验证"
        TlsTrustMethod.PINNED -> "已保存指纹一致"
        TlsTrustMethod.EXPECTED_FINGERPRINT -> "与预期指纹一致"
        TlsTrustMethod.TOFU_APPROVED -> "首次连接已确认指纹"
    }

    /**
     * First-use confirmation, called on a connecting background thread:
     * shows the dialog on the UI thread and blocks until the user
     * decides. Timeout ([TLS_PROMPT_TIMEOUT_MS]), dismissal, a
     * finishing/destroyed activity, or another dialog hogging the lock
     * past the timeout all return false (reject, no token sent).
     */
    private fun confirmTlsFirstUse(request: TlsPromptRequest): Boolean {
        if (isFinishing || isDestroyed) return false
        val locked = try {
            tlsDialogLock.tryLock(TLS_PROMPT_TIMEOUT_MS, TimeUnit.MILLISECONDS)
        } catch (e: InterruptedException) {
            Thread.currentThread().interrupt()
            return false
        }
        if (!locked) return false
        try {
            if (isFinishing || isDestroyed) return false
            val latch = CountDownLatch(1)
            val approved = AtomicBoolean(false)
            val decision = AtomicBoolean(false)
            pendingTlsDecision = decision
            pendingTlsLatch = latch
            runOnUiThread {
                if (isFinishing || isDestroyed) {
                    latch.countDown()
                    return@runOnUiThread
                }
                val reasonText = when (request.reason) {
                    TlsPromptReason.NOT_CA_TRUSTED ->
                        "这个服务器的证书不是由系统信任的 CA 签发的（自签名证书就是这样，" +
                            "不代表不安全，但需要你亲自核对指纹）。"
                    TlsPromptReason.HOSTNAME_MISMATCH ->
                        "这个服务器的证书是 CA 签发的，但证书上的名字和你填的服务器地址对不上，" +
                            "需要你亲自核对指纹。"
                }
                val message = buildString {
                    append("服务器：${request.endpoint}\n\n")
                    append(reasonText).append("\n\n")
                    append("服务器出示的证书指纹：\n${request.fingerprint}\n\n")
                    append(
                        "请把它和服务器启动时打印的指纹逐字对一遍。" +
                            "完全一致才点“指纹一致，信任并连接”；对不上就不要连接，" +
                            "可能有人在冒充你的服务器。\n\n"
                    )
                    append("在你确认之前，令牌不会发出去。确认后指纹会被保存，以后自动核对。")
                }
                val dialog = AlertDialog.Builder(this)
                    .setTitle("首次连接：请核对服务器指纹")
                    .setView(dialogTextView(message))
                    .setCancelable(true)
                    .setPositiveButton("指纹一致，信任并连接") { _, _ ->
                        if (decision.compareAndSet(false, true)) {
                            approved.set(true)
                        }
                        latch.countDown()
                    }
                    .setNegativeButton("不信任，断开") { _, _ ->
                        decision.compareAndSet(false, true)
                        latch.countDown()
                    }
                    .setOnCancelListener {
                        decision.compareAndSet(false, true)
                        latch.countDown()
                    }
                    .setOnDismissListener {
                        decision.compareAndSet(false, true)
                        latch.countDown()
                        if (tlsDialog === it) tlsDialog = null
                    }
                    .create()
                tlsDialog = dialog
                dialog.show()
            }
            val decided = try {
                latch.await(TLS_PROMPT_TIMEOUT_MS, TimeUnit.MILLISECONDS)
            } catch (e: InterruptedException) {
                Thread.currentThread().interrupt()
                false
            }
            if (!decided) {
                // Timed out: close the dialog; the dismiss listener's
                // late countDown is harmless (first decision wins, and
                // approval can no longer be recorded).
                decision.set(true)
                runOnUiThread { tlsDialog?.dismiss() }
                return false
            }
            state.appendLog(
                if (approved.get()) {
                    "TLS fingerprint trusted for ${request.endpoint} (${request.fingerprint})"
                } else {
                    "TLS fingerprint rejected for ${request.endpoint}; no token sent"
                }
            )
            return approved.get()
        } finally {
            pendingTlsLatch = null
            pendingTlsDecision = null
            tlsDialogLock.unlock()
        }
    }

    /** Resolve any pending first-use prompt as rejection (onDestroy). */
    private fun rejectPendingTlsPrompt() {
        pendingTlsDecision?.set(true)
        pendingTlsLatch?.countDown()
    }

    /**
     * Fingerprint-mismatch dialog: explanation and guidance only.
     * There is deliberately no trust/connect-through button — the only
     * way forward is verifying a rotation out of band, forgetting the
     * saved fingerprint on the Connect tab, and reconnecting.
     */
    fun showTlsMismatchDialog(error: TlsFingerprintMismatchException) {
        val key = error.endpoint + "|" + error.expected + "|" + error.actual
        if (mismatchDialogKey == key) return
        mismatchDialogKey = key
        runOnUiThread {
            if (isFinishing || isDestroyed) {
                mismatchDialogKey = null
                return@runOnUiThread
            }
            val message = buildString {
                append("服务器：${error.endpoint}\n\n")
                append("期望的指纹：\n${error.expected}\n\n")
                if (error.storedPin != null && error.storedPin != error.expected) {
                    append("已保存的指纹：\n${error.storedPin}\n\n")
                }
                append("服务器这次出示的指纹：\n${error.actual}\n\n")
                append(
                    "指纹对不上，连接已被拒绝，令牌没有发出去。" +
                        "这可能是服务器换了证书，也可能有人在冒充你的服务器。\n\n"
                )
                append(
                    "请先核对服务器启动时打印的指纹。只有确认是服务器自己换了证书" +
                        "（有意轮换）时，才到“连接”页点“忘记已保存指纹”" +
                        "（预期指纹一栏也要改成新的或清空），然后重新连接核对。"
                )
            }
            val dialog = AlertDialog.Builder(this)
                .setTitle("服务器指纹对不上，已拒绝连接")
                .setView(dialogTextView(message))
                .setCancelable(true)
                .setPositiveButton("关闭", null)
                .setOnDismissListener {
                    if (mismatchDialogKey == key) mismatchDialogKey = null
                    if (tlsDialog === it) tlsDialog = null
                }
                .create()
            tlsDialog = dialog
            dialog.show()
        }
    }

    /** Selectable monospace dialog body, so fingerprints can be copied. */
    private fun dialogTextView(message: String): TextView {
        val density = resources.displayMetrics.density
        return TextView(this).apply {
            text = message
            setTextIsSelectable(true)
            typeface = Typeface.MONOSPACE
            textSize = 14f
            val pad = (20 * density).toInt()
            setPadding(pad, (12 * density).toInt(), pad, (4 * density).toInt())
        }
    }

    /** Record a fatal TLS failure for the banner/log (+ mismatch dialog). */
    private fun onTlsFailure(error: TlsException) {
        state.lastError = when (error) {
            is TlsFingerprintMismatchException ->
                "服务器指纹对不上，已拒绝连接（令牌未发出）。" +
                    "期望 ${error.expected}，实际 ${error.actual}。" +
                    "核对服务器打印的指纹；确认是换证书后，到连接页忘记已保存指纹再重连。"
            else -> "TLS 校验失败，已停止连接：${error.message}"
        }
        state.appendLog("TLS failure: ${error.message}")
        if (error is TlsFingerprintMismatchException) {
            showTlsMismatchDialog(error)
        }
        runOnUiThread { refreshChrome() }
    }

    // -- profile transitions ------------------------------------------------

    /**
     * Run a profile mutation (switch/add/delete) serialized with
     * connection snapshots: the mutation, generation invalidation,
     * clearing of selection/clients/P2P/TLS state, and capture of
     * the old connections happen atomically under [transitionLock];
     * the captured connections are then torn down in order on the
     * disconnect executor, tagged with the new generations so their
     * completion can never clear a newer connection. If [action]
     * throws (bad name, last profile, ...) nothing is disconnected.
     * Call from the UI thread.
     */
    fun transitionProfile(action: () -> Unit) {
        val (generations, oldTunnel, oldOperator) = synchronized(transitionLock) {
            action()
            val gens = state.invalidateAllForProfileSwitch()
            val t = state.tunnel
            state.tunnel = null
            val o = state.operator
            state.operator = null
            Triple(gens, t, o)
        }
        enqueueDisconnect(generations, oldTunnel, oldOperator)
        refreshChrome()
    }

    /**
     * Tear down captured connections on the serial disconnect
     * executor. [generations] are the generations current when the
     * capture happened: shared state is only touched if they are
     * still current and still point at the captured instances, so a
     * slow disconnect can never kill or clear a newer profile's
     * connection.
     */
    private fun enqueueDisconnect(
        generations: Pair<Long, Long>,
        tunnel: TunnelClient?,
        operator: OperatorClient?
    ) {
        if (tunnel == null && operator == null) return
        disconnectExecutor.execute {
            tunnel?.stop()
            operator?.disconnect()
            synchronized(transitionLock) {
                if (state.tunnelGeneration == generations.second &&
                    state.tunnel === tunnel
                ) {
                    state.tunnel = null
                }
                if (state.operatorGeneration == generations.first &&
                    state.operator === operator
                ) {
                    state.operator = null
                }
            }
        }
    }

    // -- tunnel client ------------------------------------------------------

    /**
     * Start the tunnel client with the current settings (client token,
     * forwards, opt-in serving switches). Throws with a user-facing
     * message on bad settings; connection progress arrives through the
     * status log and [SessionState.connState]. Settings are
     * snapshotted under [transitionLock] so a concurrent profile
     * switch cannot mix old and new credentials; listener callbacks
     * from a superseded tunnel are ignored by identity+generation.
     */
    fun startTunnel() {
        val snapshot = synchronized(transitionLock) {
            val (host, port) = state.parseServer()
            checkToken(state.clientToken, "客户端令牌")
            if (state.operatorToken.isNotEmpty() &&
                state.operatorToken == state.clientToken
            ) {
                throw IllegalArgumentException("客户端令牌和操作端令牌不能相同，请分别设置")
            }
            val generation = state.tunnelGeneration
            TunnelSnapshot(
                generation = generation,
                host = host,
                port = port,
                clientToken = state.clientToken,
                clientName = state.clientName,
                forwards = state.parseForwards(),
                udpForwards = state.parseUdpForwards(),
                domains = state.parseDomains(),
                serve = ServeOptions(
                    enableShell = state.enableShell,
                    enableFiles = state.enableFiles,
                    fileRoot = File(filesDir, "shared").apply { mkdirs() },
                    p2p = state.p2pClient
                ),
                tls = tlsOptions("tunnel", host, port) {
                    state.tunnelGeneration == generation
                }
            )
        }
        lateinit var client: TunnelClient
        fun isLive(): Boolean =
            state.tunnel === client &&
                state.tunnelGeneration == snapshot.generation
        client = TunnelClient(
            snapshot.host, snapshot.port, snapshot.clientToken,
            snapshot.clientName, snapshot.forwards,
            snapshot.udpForwards, snapshot.domains,
            snapshot.serve,
            snapshot.tls,
            object : TunnelClient.Listener {
                override fun onStatus(text: String) {
                    if (isLive()) state.appendLog(text)
                }

                override fun onForwardAck(remotePort: Int, ok: Boolean, message: String) {
                    if (!isLive()) return
                    state.appendLog("forward :$remotePort ${if (ok) "listening" else "refused: $message"}")
                    if (!ok) state.lastError = "转发端口 $remotePort 被服务器拒绝：$message"
                }

                override fun onDomainAck(
                    kind: dev.yuanqi.core.ForwardKind,
                    domain: String,
                    ok: Boolean,
                    message: String
                ) {
                    if (!isLive()) return
                    state.appendLog("domain $domain ${if (ok) "claimed" else "refused: $message"}")
                    if (!ok) state.lastError = "域名 $domain 被服务器拒绝：$message"
                }

                override fun onState(next: ConnState) {
                    if (!isLive()) return
                    state.connState = next
                    state.appendLog("tunnel state: $next")
                    if (next == ConnState.CONNECTED) state.lastError = null
                    if (next == ConnState.AUTH_FAILED) {
                        state.lastError = "服务器拒绝了客户端令牌，请检查客户端令牌和服务器配置"
                    }
                    // TLS_FAILED keeps the detailed error onTlsFailure set.
                    runOnUiThread { refreshChrome() }
                }

                override fun onTlsFailure(error: TlsException) {
                    if (isLive()) this@MainActivity.onTlsFailure(error)
                }

                override fun onP2pState(direct: Boolean, peer: String, message: String) {
                    if (!isLive()) return
                    state.p2pClientStatus = if (direct) {
                        "直连 direct: operator via $peer"
                    } else {
                        "中继 relay: $message"
                    }
                    state.appendLog("p2p (client): ${state.p2pClientStatus}")
                    runOnUiThread { refreshChrome() }
                }
            }
        )
        val replaced = synchronized(transitionLock) {
            if (state.tunnelGeneration != snapshot.generation) {
                // Profile switched while building: never start a
                // tunnel with the old profile's credentials.
                return
            }
            val old = state.tunnel
            state.tunnel = client
            state.lastError = null
            old
        }
        replaced?.stop()
        client.start()
    }

    private class TunnelSnapshot(
        val generation: Long,
        val host: String,
        val port: Int,
        val clientToken: String,
        val clientName: String,
        val forwards: List<dev.yuanqi.core.ForwardSpec>,
        val udpForwards: List<dev.yuanqi.core.ForwardSpec>,
        val domains: List<dev.yuanqi.core.DomainSpec>,
        val serve: ServeOptions,
        val tls: TlsOptions
    )

    /** Stop the tunnel client, if running. */
    fun stopTunnel() {
        val old = synchronized(transitionLock) {
            state.invalidateTunnel()
            val t = state.tunnel
            state.tunnel = null
            t
        }
        old?.stop()
        state.appendLog("tunnel stopped")
        refreshChrome()
    }

    // -- operator -----------------------------------------------------------

    /**
     * The operator connection, connecting first if needed. Must be called
     * from a background thread (it does network I/O). Throws on failure.
     * Connects are serialized; settings are snapshotted under
     * [transitionLock], and a profile switch during the connect makes
     * it abort (disconnecting itself) instead of installing the old
     * profile's operator.
     */
    @Throws(IOException::class)
    fun operator(): OperatorClient {
        synchronized(operatorConnectLock) {
            var staleOperator: OperatorClient? = null
            val snapshot = synchronized(transitionLock) {
                val existing = state.operator
                if (existing != null && existing.isConnected()) {
                    return existing
                }
                if (existing != null) {
                    // Dead operator: detach it now so its listener
                    // callbacks cannot touch the new connection.
                    state.operator = null
                    staleOperator = existing
                }
                val (host, port) = state.parseServer()
                checkToken(state.operatorToken, "操作端令牌")
                if (state.clientToken.isNotEmpty() &&
                    state.clientToken == state.operatorToken
                ) {
                    throw IllegalArgumentException("操作端令牌和客户端令牌不能相同，请分别设置")
                }
                val generation = state.operatorGeneration
                OperatorSnapshot(
                    generation = generation,
                    host = host,
                    port = port,
                    operatorToken = state.operatorToken,
                    serverText = state.server,
                    p2pOperator = state.p2pOperator,
                    tls = tlsOptions("operator", host, port) {
                        state.operatorGeneration == generation
                    }
                )
            }
            staleOperator?.disconnect()
            val op = OperatorClient(
                snapshot.host, snapshot.port, snapshot.operatorToken, snapshot.tls
            )
            op.p2pListener = object : OperatorClient.P2pListener {
                override fun onState(clientId: Int, direct: Boolean, peer: String, message: String) {
                    if (state.operator !== op ||
                        state.operatorGeneration != snapshot.generation
                    ) {
                        return // superseded connection; ignore
                    }
                    state.p2pDirectClients = if (direct) {
                        state.p2pDirectClients + clientId
                    } else {
                        state.p2pDirectClients - clientId
                    }
                    state.p2pOperatorStatus = if (direct) {
                        "直连 direct: client $clientId via $peer"
                    } else {
                        "中继 relay: client $clientId — $message"
                    }
                    state.appendLog("p2p: ${state.p2pOperatorStatus}")
                    runOnUiThread { refreshChrome() }
                }
            }
            op.setP2pEnabled(snapshot.p2pOperator)
            try {
                op.connect()
            } catch (e: TlsException) {
                // Clear operator-side TLS error: banner/log plus the
                // close-only mismatch dialog; the caller still sees the
                // exception and shows its own failure text. Only when
                // this attempt is still the current generation.
                if (state.operatorGeneration == snapshot.generation) {
                    onTlsFailure(e)
                }
                throw e
            } catch (e: IOException) {
                if (state.operatorGeneration == snapshot.generation) {
                    state.appendLog("operator connect/auth failed: ${e.message}")
                }
                throw e
            }
            val installed = synchronized(transitionLock) {
                if (state.operatorGeneration == snapshot.generation) {
                    state.operator = op
                    true
                } else {
                    false
                }
            }
            if (!installed) {
                op.disconnect()
                throw IOException(
                    "profile switched while connecting; operator not installed"
                )
            }
            state.appendLog(
                "operator connected to ${snapshot.serverText} (authenticated" +
                    (op.tlsInfo?.let { ", TLS ${it.protocol}, ${it.shortFingerprint()}" }
                        ?: "") + ")"
            )
            runOnUiThread { refreshChrome() }
            return op
        }
    }

    private class OperatorSnapshot(
        val generation: Long,
        val host: String,
        val port: Int,
        val operatorToken: String,
        val serverText: String,
        val p2pOperator: Boolean,
        val tls: TlsOptions
    )

    /**
     * Drop the operator connection (it will reconnect on next use).
     * With [expectedGeneration], only drops when that generation is
     * still current — an error path from before a profile switch
     * must not disconnect the new profile's operator. The captured
     * connection is disconnected on the serial executor; selection
     * and client list are kept (same profile, retry can reuse them),
     * P2P operator state is cleared.
     */
    fun dropOperator(expectedGeneration: Long? = null) {
        val captured = synchronized(transitionLock) {
            if (expectedGeneration != null &&
                expectedGeneration != state.operatorGeneration
            ) {
                return
            }
            val generation = state.invalidateOperator(clearSelection = false)
            val o = state.operator
            state.operator = null
            generation to o
        }
        if (captured.second != null) state.appendLog("operator disconnected")
        enqueueDisconnect(
            captured.first to state.tunnelGeneration, null, captured.second
        )
        runOnUiThread { refreshChrome() }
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
            state.connState == ConnState.TLS_FAILED && !operatorUp ->
                "TLS 校验失败" to R.color.ys_error
            state.connState == ConnState.AUTH_FAILED && tunnelRunning ->
                "令牌被拒" to R.color.ys_error
            state.connState == ConnState.CONNECTED && operatorUp ->
                "已连接 · TLS · 操作端" to R.color.ys_ok
            state.connState == ConnState.CONNECTED ->
                "已连接 · TLS" to R.color.ys_ok
            state.connState == ConnState.CONNECTING && tunnelRunning ->
                "TLS 连接中…" to R.color.ys_warn
            state.connState == ConnState.RECONNECTING && tunnelRunning ->
                "重连中…" to R.color.ys_warn
            operatorUp -> "操作端已连接 · TLS" to R.color.ys_cyan
            else -> "未连接" to R.color.ys_text_muted
        }
        binding.textStatusPill.text = label
        binding.textStatusPill.setTextColor(ContextCompat.getColor(this, colorRes))
        binding.trafficCard.visibility =
            if (anyConnected() && !chromeFullscreen) View.VISIBLE else View.GONE
    }

    /**
     * Desktop true fullscreen: hide/show the app chrome (header,
     * traffic card, bottom tab bar) and the system bars. The
     * desktop toolbar stays reachable (and collapsible) inside the
     * fragment; swiping from an edge transiently reveals the
     * system bars without leaving fullscreen.
     */
    fun setChromeFullscreen(fullscreen: Boolean) {
        chromeFullscreen = fullscreen
        val chromeVisibility = if (fullscreen) View.GONE else View.VISIBLE
        binding.chromeHeader.visibility = chromeVisibility
        binding.chromeTabs.visibility = chromeVisibility
        val controller = WindowCompat.getInsetsController(window, binding.root)
        controller.systemBarsBehavior =
            WindowInsetsControllerCompat.BEHAVIOR_SHOW_TRANSIENT_BARS_BY_SWIPE
        if (fullscreen) {
            controller.hide(WindowInsetsCompat.Type.systemBars())
        } else {
            controller.show(WindowInsetsCompat.Type.systemBars())
        }
        refreshChrome()
    }

    /**
     * Fold the current connections' frame-byte counters (decrypted
     * plaintext over TLS, headers included — see TrafficMeter) into
     * running totals (surviving reconnects and restarts of either
     * connection), derive this second's rates, and push one sample.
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
        /** First-use fingerprint confirmation timeout; then rejection. */
        private const val TLS_PROMPT_TIMEOUT_MS = 120_000L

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
