// 元启深空 (yuanqi-shenkong) — Android client: Desktop tab.
//
// Original code written for this project. Watches a connected client's
// screen over the phase-3 desktop protocol (frame range 0x30-0x3F in
// protocol.rs): DesktopStart, then full PNG/JPEG frames at the requested
// rate, with mouse and keyboard events going back as DesktopInput.
//
// Touch on the picture is the mouse: tap is a left click, dragging
// moves the pointer. The type box sends key presses; the key-map toggle
// picks which platform's key codes the remote side expects (X11 keysyms
// on Linux, virtual-key codes on Windows — see Keymap).
//
// Frames are decoded off the UI thread and only the newest frame is
// shown; a frame with an older sequence number than the one on screen
// is skipped by OperatorClient already.

package dev.yuanqi.app

import android.graphics.BitmapFactory
import android.os.Bundle
import android.view.LayoutInflater
import android.view.MotionEvent
import android.view.View
import android.view.ViewGroup
import android.widget.ArrayAdapter
import androidx.fragment.app.Fragment
import dev.yuanqi.app.databinding.FragmentDesktopBinding
import dev.yuanqi.core.DESKTOP_FORMAT_JPEG
import dev.yuanqi.core.DESKTOP_FORMAT_PNG
import dev.yuanqi.core.DESKTOP_INPUT_KEY
import dev.yuanqi.core.DESKTOP_INPUT_MOUSE_BUTTON
import dev.yuanqi.core.DESKTOP_INPUT_MOUSE_MOVE
import dev.yuanqi.core.Keymap
import dev.yuanqi.core.OperatorClient

class DesktopFragment : Fragment() {

    private var _binding: FragmentDesktopBinding? = null
    private val binding get() = _binding!!

    private var sessionId: Int? = null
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
        binding.spinnerFormat.adapter = ArrayAdapter(
            requireContext(),
            android.R.layout.simple_spinner_dropdown_item,
            listOf("JPEG", "PNG")
        )
        binding.spinnerKeymap.adapter = ArrayAdapter(
            requireContext(),
            android.R.layout.simple_spinner_dropdown_item,
            listOf("X11 (Linux)", "Windows")
        )
        binding.buttonStart.setOnClickListener { startDesktop() }
        binding.buttonStop.setOnClickListener { stopDesktop("stopped") }
        binding.buttonType.setOnClickListener { typeText() }
        binding.imageScreen.setOnTouchListener { _, event -> onScreenTouch(event) }
        updateTargetLabel()
    }

    override fun onResume() {
        super.onResume()
        updateTargetLabel()
    }

    override fun onDestroyView() {
        sessionId?.let { stopDesktop(null) }
        _binding = null
        super.onDestroyView()
    }

    private fun updateTargetLabel() {
        val selected = activity().state.selectedClient
        binding.textTarget.text = if (selected == null) {
            "target: none — pick a client on the Clients tab"
        } else {
            "target: ${selected.name} (id ${selected.id})"
        }
    }

    private fun startDesktop() {
        val client = activity().state.selectedClient
        if (client == null) {
            binding.textStatus.text = "pick a client on the Clients tab first"
            return
        }
        if (sessionId != null) {
            binding.textStatus.text = "a desktop session is already running"
            return
        }
        val fps = binding.editFps.text.toString().toIntOrNull()?.coerceIn(1, 30) ?: 5
        val quality = binding.editQuality.text.toString().toIntOrNull()?.coerceIn(1, 100) ?: 70
        val format = if (binding.spinnerFormat.selectedItem.toString() == "PNG") {
            DESKTOP_FORMAT_PNG
        } else {
            DESKTOP_FORMAT_JPEG
        }
        binding.textStatus.text = "starting desktop session…"
        Thread({
            try {
                val id = activity().operator().startDesktop(
                    client.id, fps, quality, format,
                    object : OperatorClient.DesktopListener {
                        override fun onAck(ok: Boolean, message: String, width: Int, height: Int) {
                            activity().runOnUiThread {
                                if (ok) {
                                    frameWidth = width
                                    frameHeight = height
                                    binding.textStatus.text = "sharing ${width}x$height at ${fps}fps"
                                } else {
                                    binding.textStatus.text = "desktop refused: $message"
                                    sessionId = null
                                    refreshButtons()
                                }
                            }
                        }

                        override fun onFrame(seq: Int, width: Int, height: Int, format: Int, data: ByteArray) {
                            val bitmap = BitmapFactory.decodeByteArray(data, 0, data.size)
                                ?: return
                            frameWidth = width
                            frameHeight = height
                            activity().runOnUiThread {
                                binding.imageScreen.setImageBitmap(bitmap)
                                framesShown++
                                binding.textStatus.text =
                                    "sharing ${width}x$height — $framesShown frame(s)"
                            }
                        }
                    }
                )
                sessionId = id
                activity().runOnUiThread { refreshButtons() }
            } catch (e: Exception) {
                activity().dropOperator()
                activity().runOnUiThread {
                    binding.textStatus.text = "failed: ${e.message}"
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
            binding.textStatus.text = "start a desktop session first"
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
