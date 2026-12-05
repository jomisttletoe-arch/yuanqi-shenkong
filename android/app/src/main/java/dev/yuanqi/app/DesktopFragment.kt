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
// Touch on the picture is the mouse: tap is a left click, dragging
// moves the pointer. The type box sends key presses; the key-map toggle
// picks which platform's key codes the remote side expects (X11 keysyms
// on Linux, virtual-key codes on Windows — see Keymap).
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
import android.view.MotionEvent
import android.view.View
import android.view.ViewGroup
import android.widget.AdapterView
import android.widget.ArrayAdapter
import androidx.fragment.app.Fragment
import dev.yuanqi.app.databinding.FragmentDesktopBinding
import dev.yuanqi.core.DESKTOP_FORMAT_DIFF
import dev.yuanqi.core.DESKTOP_FORMAT_JPEG
import dev.yuanqi.core.DESKTOP_FORMAT_PNG
import dev.yuanqi.core.DESKTOP_INPUT_KEY
import dev.yuanqi.core.DESKTOP_INPUT_MOUSE_BUTTON
import dev.yuanqi.core.DESKTOP_INPUT_MOUSE_MOVE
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
        binding.spinnerKeymap.adapter = spinnerAdapter(listOf("X11 (Linux)", "Windows"))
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
        binding.buttonType.setOnClickListener { typeText() }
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

    override fun onDestroyView() {
        if (clipboardOn) stopClipboardSync(null)
        sessionId?.let { stopDesktop(null) }
        _binding = null
        super.onDestroyView()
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
        val fps = binding.editFps.text.toString().toIntOrNull()?.coerceIn(1, 60) ?: 5
        val quality = binding.editQuality.text.toString().toIntOrNull()?.coerceIn(1, 100) ?: 70
        val format = when (binding.spinnerFormat.selectedItem.toString()) {
            "PNG" -> DESKTOP_FORMAT_PNG
            "JPEG" -> DESKTOP_FORMAT_JPEG
            else -> DESKTOP_FORMAT_DIFF
        }
        showError(null)
        binding.textStatus.text = "正在启动桌面会话…"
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

                        private fun showBitmap(bitmap: Bitmap, width: Int, height: Int) {
                            frameWidth = width
                            frameHeight = height
                            activity().runOnUiThread {
                                if (_binding == null) return@runOnUiThread
                                binding.imageScreen.setImageBitmap(bitmap)
                                framesShown++
                                binding.textStatus.text =
                                    "正在观看 ${width}x$height — 已收到 $framesShown 帧"
                            }
                        }
                    }
                )
                sessionId = id
                if (selectedMonitor != MONITOR_ALL) {
                    try {
                        activity().operator().selectDesktopMonitor(id, selectedMonitor)
                    } catch (ignored: Exception) {
                    }
                }
                activity().runOnUiThread { if (_binding != null) refreshButtons() }
            } catch (e: Exception) {
                activity().dropOperator()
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

    /** Touch on the picture is the mouse; coordinates scale to the frame. */
    private fun onScreenTouch(event: MotionEvent): Boolean {
        val id = sessionId ?: return false
        if (frameWidth <= 0 || frameHeight <= 0) return false
        val view = binding.imageScreen
        if (view.width <= 0 || view.height <= 0) return false
        val x = (event.x / view.width * frameWidth).toInt().coerceIn(0, frameWidth - 1)
        val y = (event.y / view.height * frameHeight).toInt().coerceIn(0, frameHeight - 1)
        val kind = when (event.action) {
            MotionEvent.ACTION_DOWN, MotionEvent.ACTION_UP -> DESKTOP_INPUT_MOUSE_BUTTON
            MotionEvent.ACTION_MOVE -> DESKTOP_INPUT_MOUSE_MOVE
            else -> return false
        }
        val pressed = if (event.action == MotionEvent.ACTION_UP) 0 else 1
        // Mouse button events carry the button number in `key` (1 = left);
        // move events ignore it.
        val key = if (kind == DESKTOP_INPUT_MOUSE_BUTTON) 1 else 0
        Thread({
            try {
                activity().operator().sendDesktopInput(id, kind, x, y, key, pressed)
            } catch (ignored: Exception) {
            }
        }, "ys-desktop-input").start()
        return true
    }

    /** Send the typed text as key presses (one down+up per character). */
    private fun typeText() {
        val id = sessionId
        if (id == null) {
            showError("先点“开始观看”，再发送按键。")
            return
        }
        val text = binding.editType.text.toString()
        if (text.isEmpty()) return
        val useWindows = binding.spinnerKeymap.selectedItem.toString().startsWith("Windows")
        binding.editType.setText("")
        Thread({
            for (ch in text) {
                val androidKey = charToAndroidKey(ch) ?: continue
                val key = if (useWindows) {
                    Keymap.toVirtualKey(androidKey)
                } else {
                    Keymap.toKeysym(androidKey)
                } ?: continue
                try {
                    val op = activity().operator()
                    op.sendDesktopInput(id, DESKTOP_INPUT_KEY, 0, 0, key, 1)
                    op.sendDesktopInput(id, DESKTOP_INPUT_KEY, 0, 0, key, 0)
                } catch (ignored: Exception) {
                    break
                }
            }
        }, "ys-desktop-type").start()
    }

    /** Map a typed character to an Android key code (letters, digits, space, enter). */
    private fun charToAndroidKey(ch: Char): Int? {
        return when {
            ch in 'a'..'z' -> Keymap.KEYCODE_A + (ch - 'a')
            ch in 'A'..'Z' -> Keymap.KEYCODE_A + (ch - 'A')
            ch in '0'..'9' -> Keymap.KEYCODE_0 + (ch - '0')
            ch == ' ' -> Keymap.KEYCODE_SPACE
            ch == '\n' -> Keymap.KEYCODE_ENTER
            else -> null
        }
    }
}
