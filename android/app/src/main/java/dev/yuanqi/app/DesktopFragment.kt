// 元启深空 (yuanqi-shenkong) — Android client: Desktop tab.
//
// Original code written for this project. Watches a connected client's
// screen over the desktop protocol (frame range 0x30-0x3F in
// protocol.rs): DesktopStart, then lossless diff frames by default
// (only changed rectangles; full PNG/JPEG when either end chose
// them) at the requested rate, with mouse and keyboard events
// going back as DesktopInput. Diff reconstruction lives in
// DiffDecoder; a discarded delta keeps the last good frame up.
//
// Touch modes (toolbar switch, like mainstream remote tools):
// touch mode taps where you point; pointer mode slides a virtual
// mouse (drag moves, tap clicks). Long-press / two-finger tap is
// right click, two-finger slide is the wheel, pinch zooms and
// two-finger drag pans while zoomed; fullscreen rotates to
// landscape and hides the panel, app chrome and system bars
// (the toolbar collapses to a floating button). Taps starting
// in the letterbox bars are ignored. Coordinates go through
// DesktopTransform (letterbox + zoom + pan), input events through
// one ordered DesktopInputQueue sender (moves coalesce), and the
// type box sends live (typing and backspace alike, Shift and
// punctuation included — see Keymap.charToKeyEvents; keysyms only,
// the Windows client maps them to VK codes itself). The remote
// cursor is drawn locally from DesktopCursor frames.
//
// Frames are decoded off the UI thread and only the newest frame is
// shown; a frame with an older sequence number than the one on screen
// is skipped by OperatorClient already.
//
// Clipboard text sync (frame range 0x50-0x5F) lives here too, as an
// explicit switch that is off by default: while off, this fragment
// never reads or writes the system clipboard and registers no
// listener. Turning it on baselines the current clip (it is not
// pushed; copy again to send it), then copies on either side travel
// as text up to 64 KiB of UTF-8. Text written from the peer is
// remembered so the change listener does not echo it back. Android
// only lets a foreground app read the clipboard, so sync works
// while this app is in front.

package dev.yuanqi.app

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.os.Bundle
import android.view.LayoutInflater
import android.content.pm.ActivityInfo
import android.os.Handler
import android.os.Looper
import android.text.Editable
import android.text.TextWatcher
import android.view.MotionEvent
import android.view.inputmethod.InputMethodManager
import android.view.View
import android.view.ViewGroup
import android.widget.AdapterView
import android.widget.ArrayAdapter
import androidx.activity.OnBackPressedCallback
import androidx.fragment.app.Fragment
import dev.yuanqi.app.databinding.FragmentDesktopBinding
import dev.yuanqi.core.DESKTOP_FORMAT_DIFF
import dev.yuanqi.core.DESKTOP_FORMAT_JPEG
import dev.yuanqi.core.DESKTOP_FORMAT_PNG
import dev.yuanqi.core.DESKTOP_INPUT_KEY
import dev.yuanqi.core.DESKTOP_INPUT_MOUSE_BUTTON
import dev.yuanqi.core.DESKTOP_INPUT_MOUSE_MOVE
import dev.yuanqi.core.DesktopInputQueue
import dev.yuanqi.core.Keymap
import dev.yuanqi.core.MAX_CLIPBOARD_TEXT
import dev.yuanqi.core.MONITOR_ALL
import dev.yuanqi.core.MonitorInfo
import dev.yuanqi.core.OperatorClient
import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction
import java.nio.charset.StandardCharsets

class DesktopFragment : Fragment() {

    private var _binding: FragmentDesktopBinding? = null
    private val binding get() = _binding!!

    private var sessionId: Int? = null

    // Clipboard sync state. All touched on the UI thread except the
    // listener callbacks, which post back here before touching it.
    private var clipboardSessionId: Int? = null
    private var clipboardOn = false
    /** Last text seen either way; the loop-suppression baseline. */
    private var clipboardLastSeen: String? = null
    private var clipboardManager: ClipboardManager? = null
    private var clipboardListener: ClipboardManager.OnPrimaryClipChangedListener? = null

    // Multi-monitor selector state (UI thread).
    private var monitors: List<MonitorInfo> = emptyList()
    private var monitorsClientId: Int? = null
    private var selectedMonitor: Int = MONITOR_ALL
    private var suppressMonitorSpinner = false

    private var frameWidth = 0
    private var frameHeight = 0
    private var framesShown = 0

    // Touch/input state (UI thread).
    private var pointerMode = false
    private var fullscreen = false
    private var panelVisible = true
    private var toolbarVisible = true
    private var backCallback: OnBackPressedCallback? = null
    private var cursorFrameX = 0
    private var cursorFrameY = 0
    private val inputQueue = DesktopInputQueue()
    @Volatile private var inputSenderRunning = false
    private var stickyCtrl = false
    private var stickyAlt = false
    private var suppressTypeWatcher = false
    // Latest decoded frame waiting for the UI thread; a newer
    // frame replaces it instead of queueing (no replay lag).
    private val pendingBitmap = java.util.concurrent.atomic.AtomicReference<Bitmap?>(null)
    private val bitmapPosted = java.util.concurrent.atomic.AtomicBoolean(false)
    private val mainHandler = Handler(Looper.getMainLooper())

    private fun activity(): MainActivity = requireActivity() as MainActivity

    override fun onCreateView(
        inflater: LayoutInflater,
        container: ViewGroup?,
        savedInstanceState: Bundle?
    ): View {
        _binding = FragmentDesktopBinding.inflate(inflater, container, false)
        return binding.root
    }

    override fun onViewCreated(view: View, savedInstanceState: Bundle?) {
        binding.spinnerFormat.adapter = spinnerAdapter(listOf("Diff (lossless)", "JPEG", "PNG"))
        binding.spinnerMonitor.adapter = spinnerAdapter(listOf("全部拼接"))
        binding.spinnerMonitor.onItemSelectedListener =
            object : AdapterView.OnItemSelectedListener {
                override fun onItemSelected(
                    parent: AdapterView<*>?, view: View?, position: Int, id: Long
                ) {
                    if (suppressMonitorSpinner) return
                    selectedMonitor = if (position == 0) {
                        MONITOR_ALL
                    } else {
                        monitors.getOrNull(position - 1)?.index ?: MONITOR_ALL
                    }
                    applyMonitorSelection()
                }

                override fun onNothingSelected(parent: AdapterView<*>?) {}
            }
        binding.buttonRefreshMonitors.setOnClickListener { refreshMonitors() }
        binding.buttonStart.setOnClickListener { startDesktop() }
        binding.buttonStop.setOnClickListener { stopDesktop("已停止观看") }
        binding.buttonType.setOnClickListener {
            suppressTypeWatcher = true
            binding.editType.setText("")
            suppressTypeWatcher = false
        }
        binding.editType.addTextChangedListener(object : TextWatcher {
            private var before = ""
            override fun beforeTextChanged(s: CharSequence?, a: Int, b: Int, c: Int) {
                before = s?.toString() ?: ""
            }
            override fun onTextChanged(s: CharSequence?, a: Int, b: Int, c: Int) {}
            override fun afterTextChanged(s: Editable?) {
                if (suppressTypeWatcher) return
                val now = s?.toString() ?: ""
                onLiveType(before, now)
            }
        })
        binding.buttonMode.setOnClickListener {
            pointerMode = !pointerMode
            binding.buttonMode.text = if (pointerMode) "指针模式" else "触屏模式"
        }
        binding.buttonKeyboard.setOnClickListener {
            if (fullscreen) toggleFullscreen()
            setPanelVisible(true)
            binding.editType.requestFocus()
            val imm = requireContext()
                .getSystemService(Context.INPUT_METHOD_SERVICE) as InputMethodManager
            imm.showSoftInput(binding.editType, InputMethodManager.SHOW_IMPLICIT)
        }
        binding.buttonRight.setOnClickListener { clickButton(3) }
        binding.buttonFullscreen.setOnClickListener { toggleFullscreen() }
        binding.buttonPanel.setOnClickListener { setPanelVisible(!panelVisible) }
        binding.buttonToolbarHide.setOnClickListener { setToolbarVisible(false) }
        binding.buttonToolbarShow.setOnClickListener { setToolbarVisible(true) }
        // Back leaves fullscreen instead of leaving the tab.
        requireActivity().onBackPressedDispatcher.addCallback(
            viewLifecycleOwner,
            object : OnBackPressedCallback(false) {
                override fun handleOnBackPressed() {
                    if (fullscreen) toggleFullscreen()
                }
            }.also { backCallback = it }
        )
        binding.buttonKeyEsc.setOnClickListener { sendSpecialKey(Keymap.KEYCODE_ESCAPE) }
        binding.buttonKeyTab.setOnClickListener { sendSpecialKey(Keymap.KEYCODE_TAB) }
        binding.buttonKeyBack.setOnClickListener { sendSpecialKey(Keymap.KEYCODE_DEL) }
        binding.buttonKeyEnter.setOnClickListener { sendSpecialKey(Keymap.KEYCODE_ENTER) }
        binding.buttonKeyLeft.setOnClickListener { sendSpecialKey(Keymap.KEYCODE_DPAD_LEFT) }
        binding.buttonKeyUp.setOnClickListener { sendSpecialKey(Keymap.KEYCODE_DPAD_UP) }
        binding.buttonKeyDown.setOnClickListener { sendSpecialKey(Keymap.KEYCODE_DPAD_DOWN) }
        binding.buttonKeyRight.setOnClickListener { sendSpecialKey(Keymap.KEYCODE_DPAD_RIGHT) }
        binding.buttonKeyCtrl.setOnClickListener {
            stickyCtrl = !stickyCtrl
            binding.buttonKeyCtrl.text = if (stickyCtrl) "Ctrl✓" else "Ctrl"
        }
        binding.buttonKeyAlt.setOnClickListener {
            stickyAlt = !stickyAlt
            binding.buttonKeyAlt.text = if (stickyAlt) "Alt✓" else "Alt"
        }
        binding.switchClipboard.setOnCheckedChangeListener { _, checked ->
            if (checked) startClipboardSync() else stopClipboardSync("剪贴板同步已关闭")
        }
        binding.imageScreen.setOnTouchListener { _, event -> onScreenTouch(event) }
        updateTargetLabel()
    }

    override fun onResume() {
        super.onResume()
        updateTargetLabel()
        // Fill the display selector for the newly selected
        // device; switching devices resets to all displays.
        val selectedId = activity().state.selectedClient?.id
        if (selectedId != monitorsClientId) {
            monitors = emptyList()
            monitorsClientId = null
            selectedMonitor = MONITOR_ALL
            setMonitorSpinnerItems()
            if (selectedId != null) refreshMonitors()
        }
    }

    private fun monitorLabel(m: MonitorInfo): String =
        "显示器 ${m.index} ${m.name} ${m.width}x${m.height}" +
            if (m.primary) "（主屏）" else ""

    private fun setMonitorSpinnerItems() {
        if (_binding == null) return
        suppressMonitorSpinner = true
        binding.spinnerMonitor.adapter =
            spinnerAdapter(listOf("全部拼接") + monitors.map { monitorLabel(it) })
        val position = monitors.indexOfFirst { it.index == selectedMonitor }
        binding.spinnerMonitor.setSelection(if (position >= 0) position + 1 else 0)
        suppressMonitorSpinner = false
    }

    /** Ask the selected device for its display list. */
    private fun refreshMonitors() {
        val client = activity().state.selectedClient
        if (client == null) {
            binding.textMonitorStatus.text = "还没选中设备，先去“设备”页点一台。"
            return
        }
        binding.textMonitorStatus.text = "正在读取显示器列表…"
        Thread({
            try {
                val list = activity().operator().listDesktopMonitors(client.id)
                activity().runOnUiThread {
                    if (_binding == null) return@runOnUiThread
                    if (activity().state.selectedClient?.id != client.id) {
                        return@runOnUiThread
                    }
                    monitors = list
                    monitorsClientId = client.id
                    if (selectedMonitor != MONITOR_ALL &&
                        list.none { it.index == selectedMonitor }
                    ) {
                        selectedMonitor = MONITOR_ALL
                    }
                    setMonitorSpinnerItems()
                    binding.textMonitorStatus.text =
                        "共 ${list.size} 台显示器；默认全部拼接，选单屏只看那一块。"
                }
            } catch (e: Exception) {
                activity().runOnUiThread {
                    if (_binding == null) return@runOnUiThread
                    monitors = emptyList()
                    monitorsClientId = client.id
                    selectedMonitor = MONITOR_ALL
                    setMonitorSpinnerItems()
                    binding.textMonitorStatus.text =
                        "读不到显示器列表（对方版本可能不支持多屏），按全部拼接观看：${e.message}"
                }
            }
        }, "ys-desktop-monitors").start()
    }

    /** Send the selector's choice to the running session, if any. */
    private fun applyMonitorSelection() {
        val id = sessionId ?: return
        val monitor = selectedMonitor
        binding.textMonitorStatus.text = "正在切换显示器…"
        Thread({
            try {
                activity().operator().selectDesktopMonitor(id, monitor)
            } catch (e: Exception) {
                activity().runOnUiThread {
                    if (_binding != null) {
                        binding.textMonitorStatus.text = "切换失败：${e.message}"
                    }
                }
            }
        }, "ys-desktop-select-monitor").start()
    }

    private fun spinnerAdapter(items: List<String>): ArrayAdapter<String> {
        val adapter = ArrayAdapter(requireContext(), R.layout.item_spinner, items)
        adapter.setDropDownViewResource(R.layout.item_spinner_dropdown)
        return adapter
    }

    private fun updateTargetLabel() {
        val selected = activity().state.selectedClient
        binding.textTarget.text = if (selected == null) {
            "目标设备：未选中（先去“设备”页点一台）"
        } else {
            "目标设备：${selected.name} (id ${selected.id})"
        }
    }

    private fun showError(message: String?) {
        binding.textError.visibility = if (message.isNullOrEmpty()) View.GONE else View.VISIBLE
        if (!message.isNullOrEmpty()) binding.textError.text = message
    }

    private fun startDesktop() {
        val client = activity().state.selectedClient
        if (client == null) {
            showError("还没选中设备：先去“设备”页点一台在线设备。")
            return
        }
        if (sessionId != null) {
            showError("桌面会话已经在运行了。")
            return
        }
        val fps = binding.editFps.text.toString().toIntOrNull()?.coerceIn(1, 60) ?: 30
        val quality = binding.editQuality.text.toString().toIntOrNull()?.coerceIn(1, 100) ?: 70
        val format = when (binding.spinnerFormat.selectedItem.toString()) {
            "PNG" -> DESKTOP_FORMAT_PNG
            "JPEG" -> DESKTOP_FORMAT_JPEG
            else -> DESKTOP_FORMAT_DIFF
        }
        showError(null)
        binding.textStatus.text = "正在启动桌面会话…"
        val generation = activity().state.operatorGeneration
        Thread({
            try {
                val id = activity().operator().startDesktop(
                    client.id, fps, quality, format,
                    object : OperatorClient.DesktopListener {
                        override fun onAck(ok: Boolean, message: String, width: Int, height: Int) {
                            activity().runOnUiThread {
                                if (_binding == null) return@runOnUiThread
                                if (ok) {
                                    frameWidth = width
                                    frameHeight = height
                                    binding.textStatus.text = "正在观看 ${width}x$height，${fps}fps"
                                } else {
                                    binding.textStatus.text = ""
                                    showError("对方拒绝了桌面分享：$message")
                                    sessionId = null
                                    refreshButtons()
                                }
                            }
                        }

                        override fun onMonitorSelected(
                            ok: Boolean, message: String, monitor: Int,
                            width: Int, height: Int
                        ) {
                            activity().runOnUiThread {
                                if (_binding == null) return@runOnUiThread
                                selectedMonitor = monitor
                                if (width > 0 && height > 0) {
                                    frameWidth = width
                                    frameHeight = height
                                }
                                setMonitorSpinnerItems()
                                binding.textMonitorStatus.text = if (ok) {
                                    "正在显示" + if (monitor == MONITOR_ALL) {
                                        "全部拼接 ${width}x$height"
                                    } else {
                                        "显示器 $monitor ${width}x$height"
                                    }
                                } else {
                                    "显示器切换未生效：$message"
                                }
                            }
                        }

                        override fun onFrame(seq: Int, width: Int, height: Int, format: Int, data: ByteArray) {
                            val bitmap = BitmapFactory.decodeByteArray(data, 0, data.size)
                                ?: return
                            showBitmap(bitmap, width, height)
                        }

                        override fun onRgbFrame(seq: Int, width: Int, height: Int, rgb: ByteArray) {
                            // Reconstructed diff frame: packed
                            // RGB24 -> ARGB bitmap, off the UI
                            // thread like the PNG/JPEG decode.
                            if (rgb.size < width * height * 3) return
                            val pixels = IntArray(width * height)
                            var src = 0
                            for (i in pixels.indices) {
                                val r = rgb[src].toInt() and 0xFF
                                val g = rgb[src + 1].toInt() and 0xFF
                                val b = rgb[src + 2].toInt() and 0xFF
                                pixels[i] = (0xFF shl 24) or (r shl 16) or (g shl 8) or b
                                src += 3
                            }
                            val bitmap = Bitmap.createBitmap(
                                pixels, width, height, Bitmap.Config.ARGB_8888
                            )
                            showBitmap(bitmap, width, height)
                        }

                        override fun onCursor(x: Int, y: Int, visible: Boolean) {
                            mainHandler.post {
                                if (_binding == null) return@post
                                cursorFrameX = x
                                cursorFrameY = y
                                binding.imageScreen.showCursor(x, y, visible)
                            }
                        }

                        private fun showBitmap(bitmap: Bitmap, width: Int, height: Int) {
                            frameWidth = width
                            frameHeight = height
                            // Latest frame only: replace any frame
                            // the UI thread has not drawn yet
                            // instead of queueing stale pictures.
                            pendingBitmap.set(bitmap)
                            if (bitmapPosted.compareAndSet(false, true)) {
                                mainHandler.post {
                                    bitmapPosted.set(false)
                                    val latest = pendingBitmap.getAndSet(null)
                                        ?: return@post
                                    if (_binding == null) return@post
                                    binding.imageScreen.showFrame(latest)
                                    framesShown++
                                    binding.textStatus.text =
                                        "正在观看 ${latest.width}x${latest.height} — 已收到 $framesShown 帧"
                                }
                            }
                        }
                    }
                )
                if (activity().state.operatorGeneration != generation) {
                    // Profile switched while starting: that
                    // operator is being disconnected; do not adopt
                    // its session into the new profile.
                    return@Thread
                }
                sessionId = id
                if (selectedMonitor != MONITOR_ALL) {
                    try {
                        activity().operator().selectDesktopMonitor(id, selectedMonitor)
                    } catch (ignored: Exception) {
                    }
                }
                activity().runOnUiThread { if (_binding != null) refreshButtons() }
            } catch (e: Exception) {
                activity().dropOperator(generation)
                activity().runOnUiThread {
                    if (_binding == null) return@runOnUiThread
                    binding.textStatus.text = ""
                    showError("启动失败：${e.message}")
                    sessionId = null
                    refreshButtons()
                }
            }
        }, "ys-desktop-start").start()
    }

    private fun stopDesktop(note: String?) {
        val id = sessionId ?: return
        sessionId = null
        Thread({
            try {
                activity().operator().stopDesktop(id)
            } catch (ignored: Exception) {
            }
        }, "ys-desktop-stop").start()
        if (note != null) {
            binding.textStatus.text = note
        }
        refreshButtons()
    }

    // -- clipboard sync -----------------------------------------------------

    private fun clipboardStatus(text: String) {
        if (_binding != null) binding.textClipboardStatus.text = text
    }

    /** Current primary clip as text, or null when there is none. */
    private fun currentClipText(): String? {
        val manager = clipboardManager ?: return null
        val clip = manager.primaryClip ?: return null
        if (clip.itemCount == 0) return null
        return clip.getItemAt(0).coerceToText(requireContext())?.toString()
    }

    private fun startClipboardSync() {
        val client = activity().state.selectedClient
        if (client == null) {
            binding.switchClipboard.isChecked = false
            showError("还没选中设备：先去“设备”页点一台在线设备，再开剪贴板同步。")
            return
        }
        if (clipboardOn) return
        val manager = requireContext()
            .getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        clipboardManager = manager
        clipboardOn = true
        // Baseline only: what is already copied is not pushed.
        // Copy it again after switching on to send it.
        clipboardLastSeen = currentClipText()
        val listener = ClipboardManager.OnPrimaryClipChangedListener {
            onLocalClipChanged()
        }
        clipboardListener = listener
        manager.addPrimaryClipChangedListener(listener)
        clipboardStatus("正在等待对方确认…（对方也要开启剪贴板同步）")
        Thread({
            try {
                val id = activity().operator().startClipboardSync(
                    client.id,
                    object : OperatorClient.ClipboardListener {
                        override fun onState(enabled: Boolean, message: String) {
                            activity().runOnUiThread {
                                if (_binding == null) return@runOnUiThread
                                if (enabled) {
                                    clipboardStatus(
                                        if (message.isEmpty() ||
                                            message == "clipboard sync on"
                                        ) {
                                            "剪贴板同步已开启：复制即同步（上限64KiB）"
                                        } else {
                                            message
                                        }
                                    )
                                } else {
                                    stopClipboardSync(
                                        if (message.isEmpty()) {
                                            "对方已关闭剪贴板同步"
                                        } else {
                                            "剪贴板同步未开启：$message"
                                        }
                                    )
                                }
                            }
                        }

                        override fun onText(data: ByteArray) {
                            activity().runOnUiThread {
                                if (_binding == null) return@runOnUiThread
                                applyRemoteClip(data)
                            }
                        }
                    }
                )
                activity().runOnUiThread {
                    if (clipboardOn) {
                        clipboardSessionId = id
                    } else {
                        // Switched off while starting; stop it again.
                        Thread({
                            try {
                                activity().operator().stopClipboardSync(id)
                            } catch (ignored: Exception) {
                            }
                        }, "ys-clipboard-stop").start()
                    }
                }
            } catch (e: Exception) {
                activity().runOnUiThread {
                    if (_binding == null) return@runOnUiThread
                    stopClipboardSync("剪贴板同步启动失败：${e.message}")
                }
            }
        }, "ys-clipboard-start").start()
    }

    private fun stopClipboardSync(note: String?) {
        val wasOn = clipboardOn
        clipboardOn = false
        clipboardLastSeen = null
        val listener = clipboardListener
        if (listener != null) {
            clipboardManager?.removePrimaryClipChangedListener(listener)
            clipboardListener = null
        }
        clipboardManager = null
        val id = clipboardSessionId
        clipboardSessionId = null
        if (id != null) {
            Thread({
                try {
                    activity().operator().stopClipboardSync(id)
                } catch (ignored: Exception) {
                }
            }, "ys-clipboard-stop").start()
        }
        if (_binding != null) {
            if (binding.switchClipboard.isChecked) {
                binding.switchClipboard.isChecked = false
            }
            if (note != null && wasOn) clipboardStatus(note)
        }
    }

    /** The phone clipboard changed while sync is on. UI thread. */
    private fun onLocalClipChanged() {
        if (!clipboardOn) return
        val text = currentClipText()
        if (text == null) {
            // No text (image, cleared): forget the baseline so
            // copying the same text again re-sends it.
            clipboardLastSeen = null
            return
        }
        if (text == clipboardLastSeen) return // peer-written; no echo
        clipboardLastSeen = text
        val bytes = text.toByteArray(StandardCharsets.UTF_8).size
        if (bytes > MAX_CLIPBOARD_TEXT) {
            clipboardStatus("本机文本$bytes 字节，超过64KiB上限，已丢弃未发送")
            return
        }
        val id = clipboardSessionId
        if (id == null) {
            clipboardStatus("对方还没确认，这次复制未发送")
            return
        }
        Thread({
            try {
                activity().operator().sendClipboardText(id, text)
                activity().runOnUiThread {
                    if (_binding != null && clipboardOn) {
                        clipboardStatus("已发送本机文本（$bytes 字节）")
                    }
                }
            } catch (e: Exception) {
                activity().runOnUiThread {
                    if (_binding != null && clipboardOn) {
                        clipboardStatus("发送失败：${e.message}")
                    }
                }
            }
        }, "ys-clipboard-send").start()
    }

    /** Text arrived from the client. UI thread. */
    private fun applyRemoteClip(data: ByteArray) {
        if (!clipboardOn) return
        if (data.size > MAX_CLIPBOARD_TEXT) {
            clipboardStatus("对方文本${data.size} 字节，超过64KiB上限，已丢弃")
            return
        }
        val text = try {
            StandardCharsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .decode(ByteBuffer.wrap(data)).toString()
        } catch (e: Exception) {
            clipboardStatus("对方文本不是有效的UTF-8，已丢弃")
            return
        }
        // Remember before writing: the change listener fires for
        // our own write too, and must not echo it back.
        clipboardLastSeen = text
        clipboardManager?.setPrimaryClip(ClipData.newPlainText("yuanqi-shenkong", text))
        clipboardStatus("已收到对方文本（${data.size} 字节），可直接粘贴")
    }

    private fun refreshButtons() {
        val running = sessionId != null
        binding.buttonStart.isEnabled = !running
        binding.buttonStop.isEnabled = running
    }

    // -- input sending ------------------------------------------------------

    private fun ensureInputSender() {
        if (inputSenderRunning) return
        inputSenderRunning = true
        Thread({
            try {
                while (inputSenderRunning) {
                    val ev = inputQueue.take(500) ?: continue
                    val id = sessionId ?: continue
                    try {
                        activity().operator()
                            .sendDesktopInput(id, ev.kind, ev.x, ev.y, ev.key, ev.pressed)
                    } catch (ignored: Exception) {
                        // Connection dropped; startDesktop error path reports it.
                    }
                }
            } finally {
                inputSenderRunning = false
            }
        }, "ys-desktop-input").start()
    }

    private fun sendInput(kind: Int, x: Int, y: Int, key: Int, pressed: Int) {
        if (sessionId == null) return
        ensureInputSender()
        inputQueue.offer(DesktopInputQueue.Event(kind, x, y, key, pressed))
    }

    private fun clickButton(button: Int) {
        sendInput(DESKTOP_INPUT_MOUSE_BUTTON, cursorFrameX, cursorFrameY, button, 1)
        sendInput(DESKTOP_INPUT_MOUSE_BUTTON, cursorFrameX, cursorFrameY, button, 0)
    }

    private fun sendKeyEvents(events: List<IntArray>) {
        val mods = mutableListOf<Int>()
        if (stickyCtrl) mods.add(Keymap.controlKey())
        if (stickyAlt) mods.add(Keymap.altKey())
        for (m in mods) sendInput(DESKTOP_INPUT_KEY, 0, 0, m, 1)
        for (e in events) sendInput(DESKTOP_INPUT_KEY, 0, 0, e[0], e[1])
        for (m in mods.asReversed()) sendInput(DESKTOP_INPUT_KEY, 0, 0, m, 0)
        if (mods.isNotEmpty()) {
            stickyCtrl = false
            stickyAlt = false
            if (_binding != null) {
                binding.buttonKeyCtrl.text = "Ctrl"
                binding.buttonKeyAlt.text = "Alt"
            }
        }
    }

    private fun sendSpecialKey(androidKey: Int) {
        if (sessionId == null) {
            showError("先点“开始观看”，再发送按键。")
            return
        }
        val key = Keymap.toKeysym(androidKey) ?: return
        sendKeyEvents(listOf(intArrayOf(key, 1), intArrayOf(key, 0)))
    }

    /** Live typing: deletions send Backspace, insertions send the chars. */
    private fun onLiveType(before: String, now: String) {
        if (sessionId == null) return
        var prefix = 0
        while (prefix < before.length && prefix < now.length &&
            before[prefix] == now[prefix]
        ) {
            prefix++
        }
        val deleted = before.length - prefix
        val back = Keymap.toKeysym(Keymap.KEYCODE_DEL)
        if (back != null) {
            repeat(deleted) {
                sendKeyEvents(listOf(intArrayOf(back, 1), intArrayOf(back, 0)))
            }
        }
        for (ch in now.substring(prefix)) {
            sendKeyEvents(Keymap.charToKeyEvents(ch))
        }
    }

    // -- fullscreen / panel ---------------------------------------------------

    private fun setPanelVisible(visible: Boolean) {
        panelVisible = visible
        binding.panelControls.visibility = if (visible) View.VISIBLE else View.GONE
        binding.buttonPanel.text = if (visible) "收起面板" else "展开面板"
    }

    private fun setToolbarVisible(visible: Boolean) {
        toolbarVisible = visible
        binding.toolbar.visibility = if (visible) View.VISIBLE else View.GONE
        binding.buttonToolbarShow.visibility =
            if (visible) View.GONE else View.VISIBLE
    }

    private fun toggleFullscreen() {
        fullscreen = !fullscreen
        val act = activity()
        backCallback?.isEnabled = fullscreen
        if (fullscreen) {
            act.requestedOrientation = ActivityInfo.SCREEN_ORIENTATION_LANDSCAPE
            setPanelVisible(false)
            // True fullscreen: app chrome (header, traffic card,
            // tab bar) and the system bars go away too; the
            // toolbar stays reachable and collapsible.
            act.setChromeFullscreen(true)
            binding.buttonFullscreen.text = "退出全屏"
        } else {
            act.requestedOrientation = ActivityInfo.SCREEN_ORIENTATION_UNSPECIFIED
            act.setChromeFullscreen(false)
            setPanelVisible(true)
            binding.buttonFullscreen.text = "全屏横屏"
        }
    }

    override fun onDestroyView() {
        inputSenderRunning = false
        inputQueue.clear()
        mainHandler.removeCallbacks(longPressRunnable)
        resetTouchState()
        if (fullscreen) {
            activity().requestedOrientation =
                ActivityInfo.SCREEN_ORIENTATION_UNSPECIFIED
            activity().setChromeFullscreen(false)
            fullscreen = false
            backCallback?.isEnabled = false
        }
        if (clipboardOn) stopClipboardSync(null)
        sessionId?.let { stopDesktop(null) }
        _binding = null
        super.onDestroyView()
    }

    // -- touch ----------------------------------------------------------------

    private var downX = 0f
    private var downY = 0f
    private var downTime = 0L
    private var lastX = 0f
    private var lastY = 0f
    private var dragging = false
    private var longPressFired = false
    private var twoFinger = false
    private var twoDownTime = 0L
    private var pinchStartDist = 0f
    private var pinchStartZoom = 1f
    private var lastPinchDist = 0f
    private var lastFocusX = 0f
    private var lastFocusY = 0f
    private var wheelAccum = 0f
    /** Gesture started in the letterbox bars (or before any frame):
     *  single-finger clicks/drags/long-press are ignored outright
     *  instead of landing on the stale cursor position. Two-finger
     *  pinch/pan/wheel still work from the bars. */
    private var downInLetterbox = false
    /** One finger remains after a multi-finger gesture: it must not
     *  turn into a single-finger drag/tap with stale down/last
     *  coordinates. Suppressed until every finger lifts. */
    private var suppressSingle = false
    /** Three or more fingers down: no pinch/wheel/tap interpretation. */
    private var multiFinger = false
    private val longPressRunnable = Runnable {
        if (!dragging && !twoFinger && !downInLetterbox && !suppressSingle &&
            sessionId != null
        ) {
            longPressFired = true
            clickButton(3)
        }
    }

    /** Clear every touch flag (gesture end, cancel, view teardown). */
    private fun resetTouchState() {
        dragging = false
        longPressFired = false
        twoFinger = false
        multiFinger = false
        suppressSingle = false
        downInLetterbox = false
        wheelAccum = 0f
        pinchStartDist = 0f
        lastPinchDist = 0f
    }

    private fun dist(event: MotionEvent): Float = dist(event, 0, 1)

    private fun dist(event: MotionEvent, i: Int, j: Int): Float {
        val dx = event.getX(i) - event.getX(j)
        val dy = event.getY(i) - event.getY(j)
        return kotlin.math.hypot(dx, dy)
    }

    /**
     * Rebase the two-finger tracking onto the pointers that remain
     * after one lifted (3+ -> 2), so pinch/pan/wheel do not jump.
     * Also disarms the two-finger-tap right click for this gesture.
     */
    private fun rebaseTwoFinger(event: MotionEvent) {
        val remaining = (0 until event.pointerCount)
            .filter { it != event.actionIndex }
        if (remaining.size < 2) return
        val (i, j) = remaining[0] to remaining[1]
        pinchStartDist = dist(event, i, j)
        lastPinchDist = pinchStartDist
        pinchStartZoom = binding.imageScreen.transform.zoom
        lastFocusX = (event.getX(i) + event.getX(j)) / 2f
        lastFocusY = (event.getY(i) + event.getY(j)) / 2f
        wheelAccum = 0f
        twoDownTime = event.eventTime - 1000
        multiFinger = remaining.size > 2
    }

    /**
     * Touch on the picture. The parent must not intercept (the
     * old layout put the picture in a ScrollView, which stole
     * every drag to scroll the page — a core reason the old
     * build could not operate the desktop).
     */
    private fun onScreenTouch(event: MotionEvent): Boolean {
        val view = binding.imageScreen
        view.parent?.requestDisallowInterceptTouchEvent(true)
        val t = view.transform
        when (event.actionMasked) {
            MotionEvent.ACTION_DOWN -> {
                resetTouchState()
                downX = event.x; downY = event.y
                lastX = event.x; lastY = event.y
                downTime = event.eventTime
                downInLetterbox = t.viewToFrame(event.x, event.y) == null
                if (!downInLetterbox) {
                    if (!pointerMode) {
                        val p = t.viewToFrame(event.x, event.y)
                        if (p != null) {
                            cursorFrameX = p[0]; cursorFrameY = p[1]
                            sendInput(DESKTOP_INPUT_MOUSE_MOVE, p[0], p[1], 0, 0)
                        }
                    }
                    mainHandler.postDelayed(longPressRunnable, 550)
                }
            }
            MotionEvent.ACTION_POINTER_DOWN -> {
                mainHandler.removeCallbacks(longPressRunnable)
                if (dragging) {
                    // Second finger while dragging: release.
                    sendInput(
                        DESKTOP_INPUT_MOUSE_BUTTON,
                        cursorFrameX, cursorFrameY, 1, 0
                    )
                    dragging = false
                }
                if (event.pointerCount == 2) {
                    twoFinger = true
                    multiFinger = false
                    suppressSingle = false
                    downInLetterbox = false
                    twoDownTime = event.eventTime
                    pinchStartDist = dist(event)
                    lastPinchDist = pinchStartDist
                    pinchStartZoom = t.zoom
                    lastFocusX = (event.getX(0) + event.getX(1)) / 2f
                    lastFocusY = (event.getY(0) + event.getY(1)) / 2f
                    wheelAccum = 0f
                } else if (event.pointerCount > 2) {
                    twoFinger = true
                    multiFinger = true
                    wheelAccum = 0f
                }
            }
            MotionEvent.ACTION_MOVE -> {
                if (twoFinger && event.pointerCount >= 2) {
                    if (multiFinger || event.pointerCount > 2) {
                        // 3+ fingers: track nothing, interpret
                        // nothing; POINTER_UP rebases onto the
                        // two that remain.
                        return true
                    }
                    val d = dist(event)
                    val focusX = (event.getX(0) + event.getX(1)) / 2f
                    val focusY = (event.getY(0) + event.getY(1)) / 2f
                    val pinchRatio = if (pinchStartDist > 0) d / pinchStartDist else 1f
                    if (kotlin.math.abs(pinchRatio - 1f) > 0.08f) {
                        // Pinch zoom around the focus point.
                        val target = pinchStartZoom * pinchRatio
                        t.pinch(focusX, focusY, target / t.zoom)
                        view.invalidate()
                    } else if (t.zoom > 1.01f) {
                        // Zoomed: two-finger drag pans.
                        t.pan(focusX - lastFocusX, focusY - lastFocusY)
                        view.invalidate()
                    } else {
                        // Not zoomed: two-finger slide is the wheel.
                        wheelAccum += focusY - lastFocusY
                        val notchPx = 48f
                        while (wheelAccum <= -notchPx) {
                            sendInput(
                                DESKTOP_INPUT_MOUSE_BUTTON,
                                cursorFrameX, cursorFrameY, 5, 1
                            )
                            wheelAccum += notchPx
                        }
                        while (wheelAccum >= notchPx) {
                            sendInput(
                                DESKTOP_INPUT_MOUSE_BUTTON,
                                cursorFrameX, cursorFrameY, 4, 1
                            )
                            wheelAccum -= notchPx
                        }
                    }
                    lastPinchDist = d
                    lastFocusX = focusX
                    lastFocusY = focusY
                } else if (event.pointerCount == 1) {
                    if (suppressSingle || downInLetterbox) {
                        // Leftover finger after a multi-finger
                        // gesture, or a gesture that started in
                        // the letterbox: track position only.
                        lastX = event.x; lastY = event.y
                        return true
                    }
                    val moved = kotlin.math.hypot(event.x - downX, event.y - downY)
                    if (moved > 24f) mainHandler.removeCallbacks(longPressRunnable)
                    if (pointerMode) {
                        // Trackpad: relative motion, scaled so a
                        // full swipe crosses the screen.
                        val gain = if (frameWidth > 0 && view.width > 0) {
                            frameWidth.toFloat() / view.width * 1.6f
                        } else {
                            1.6f
                        }
                        val nx = (cursorFrameX + (event.x - lastX) * gain).toInt()
                            .coerceIn(0, maxOf(0, frameWidth - 1))
                        val ny = (cursorFrameY + (event.y - lastY) * gain).toInt()
                            .coerceIn(0, maxOf(0, frameHeight - 1))
                        if (nx != cursorFrameX || ny != cursorFrameY) {
                            cursorFrameX = nx; cursorFrameY = ny
                            sendInput(DESKTOP_INPUT_MOUSE_MOVE, nx, ny, 0, 0)
                            view.showCursor(nx, ny, true)
                        }
                        if (!dragging && moved > 24f &&
                            event.eventTime - downTime > 350
                        ) {
                            // Press-and-hold then move = drag.
                            dragging = true
                            sendInput(
                                DESKTOP_INPUT_MOUSE_BUTTON, nx, ny, 1, 1
                            )
                        }
                    } else if (!dragging && t.viewToFrame(event.x, event.y) == null) {
                        // Slid into the letterbox before the drag
                        // threshold: do not move or press at the
                        // clamped edge.
                    } else {
                        val p = t.viewToFrameClamped(event.x, event.y)
                        cursorFrameX = p[0]; cursorFrameY = p[1]
                        if (!dragging && moved > 24f) {
                            dragging = true
                            sendInput(DESKTOP_INPUT_MOUSE_MOVE, p[0], p[1], 0, 0)
                            sendInput(
                                DESKTOP_INPUT_MOUSE_BUTTON, p[0], p[1], 1, 1
                            )
                        } else {
                            sendInput(DESKTOP_INPUT_MOUSE_MOVE, p[0], p[1], 0, 0)
                        }
                    }
                    lastX = event.x; lastY = event.y
                }
            }
            MotionEvent.ACTION_POINTER_UP -> {
                mainHandler.removeCallbacks(longPressRunnable)
                if (event.pointerCount == 2) {
                    // One finger remains: maybe a two-finger tap,
                    // then reset single-finger state onto the
                    // remaining finger and suppress it until it
                    // lifts too (no stale-coordinate drag/tap).
                    if (twoFinger && !multiFinger &&
                        event.eventTime - twoDownTime < 300 &&
                        kotlin.math.abs(lastPinchDist - pinchStartDist) < 40f
                    ) {
                        clickButton(3) // two-finger tap = right click
                    }
                    val remaining = if (event.actionIndex == 0) 1 else 0
                    downX = event.getX(remaining)
                    downY = event.getY(remaining)
                    lastX = downX; lastY = downY
                    downTime = event.eventTime
                    twoFinger = false
                    multiFinger = false
                    dragging = false
                    longPressFired = false
                    downInLetterbox = false
                    suppressSingle = true
                    wheelAccum = 0f
                } else if (event.pointerCount > 2) {
                    rebaseTwoFinger(event)
                }
            }
            MotionEvent.ACTION_UP, MotionEvent.ACTION_CANCEL -> {
                mainHandler.removeCallbacks(longPressRunnable)
                val wasTwo = twoFinger
                if (dragging) {
                    sendInput(
                        DESKTOP_INPUT_MOUSE_BUTTON,
                        cursorFrameX, cursorFrameY, 1, 0
                    )
                } else if (!wasTwo && !suppressSingle && !downInLetterbox &&
                    !longPressFired &&
                    event.actionMasked == MotionEvent.ACTION_UP &&
                    event.eventTime - downTime < 400 &&
                    kotlin.math.hypot(event.x - downX, event.y - downY) <= 24f
                ) {
                    // Tap = left click at the pointer. A tap that
                    // started (or ended) in the letterbox never
                    // reaches here.
                    if (pointerMode) {
                        clickButton(1)
                    } else {
                        val p = t.viewToFrame(event.x, event.y)
                        if (p != null) {
                            cursorFrameX = p[0]; cursorFrameY = p[1]
                            sendInput(DESKTOP_INPUT_MOUSE_MOVE, p[0], p[1], 0, 0)
                            clickButton(1)
                        }
                    }
                }
                resetTouchState()
            }
        }
        return true
    }
}
