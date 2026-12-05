// 元启深空 (yuanqi-shenkong) — Android client: Shell tab.
//
// Original code written for this project. Runs a command on the
// selected client (which must have opted in to shell serving) and
// streams its output back; the exit code is shown when it finishes.
// Errors — no target, empty command, refusal, timeout — are shown in
// a visible banner, not buried in the output.

package dev.yuanqi.app

import android.os.Bundle
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.view.inputmethod.EditorInfo
import android.widget.ArrayAdapter
import androidx.fragment.app.Fragment
import dev.yuanqi.app.databinding.FragmentShellBinding
import dev.yuanqi.core.OperatorClient
import dev.yuanqi.core.SHELL_STREAM_STDERR

class ShellFragment : Fragment() {

    private var _binding: FragmentShellBinding? = null
    private val binding get() = _binding!!

    private fun activity(): MainActivity = requireActivity() as MainActivity

    override fun onCreateView(
        inflater: LayoutInflater,
        container: ViewGroup?,
        savedInstanceState: Bundle?
    ): View {
        _binding = FragmentShellBinding.inflate(inflater, container, false)
        return binding.root
    }

    override fun onViewCreated(view: View, savedInstanceState: Bundle?) {
        val adapter = ArrayAdapter(
            requireContext(),
            R.layout.item_spinner,
            listOf("auto", "sh", "cmd", "powershell")
        )
        adapter.setDropDownViewResource(R.layout.item_spinner_dropdown)
        binding.spinnerShell.adapter = adapter
        binding.buttonRun.setOnClickListener { runCommand() }
        binding.editCommand.setOnEditorActionListener { _, actionId, _ ->
            if (actionId == EditorInfo.IME_ACTION_SEND) {
                runCommand()
                true
            } else {
                false
            }
        }
        updateTargetLabel()
    }

    override fun onResume() {
        super.onResume()
        updateTargetLabel()
    }

    override fun onDestroyView() {
        _binding = null
        super.onDestroyView()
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

    private fun runCommand() {
        val client = activity().state.selectedClient
        if (client == null) {
            showError("还没选中设备：先去“设备”页点一台在线设备。")
            return
        }
        val command = binding.editCommand.text.toString()
        if (command.isBlank()) {
            showError("先输入要运行的命令。")
            return
        }
        showError(null)
        val shell = binding.spinnerShell.selectedItem.toString()
        binding.textOutput.text = ""
        binding.textExit.text = "运行中…"
        binding.buttonRun.isEnabled = false
        val generation = activity().state.operatorGeneration
        Thread({
            try {
                val code = activity().operator().runShell(
                    client.id, shell, command, 60,
                    object : OperatorClient.ShellListener {
                        override fun onOutput(stream: Int, text: String) {
                            activity().runOnUiThread {
                                if (_binding == null) return@runOnUiThread
                                val old = binding.textOutput.text.toString()
                                val tagged = if (stream == SHELL_STREAM_STDERR) "[stderr] $text" else text
                                binding.textOutput.text = (old + tagged).takeLast(20000)
                                binding.scrollOutput.post {
                                    binding.scrollOutput.fullScroll(View.FOCUS_DOWN)
                                }
                            }
                        }

                        override fun onExit(code: Int, message: String) {
                            activity().runOnUiThread {
                                if (_binding == null) return@runOnUiThread
                                binding.textExit.text = "退出码 $code" +
                                    if (message.isNotEmpty()) "（$message）" else ""
                                if (code == -1 && message.isNotEmpty()) showError(message)
                                binding.buttonRun.isEnabled = true
                            }
                        }
                    }
                )
                activity().runOnUiThread {
                    if (_binding == null) return@runOnUiThread
                    if (binding.textExit.text.toString() == "运行中…") {
                        binding.textExit.text = "退出码 $code"
                    }
                    binding.buttonRun.isEnabled = true
                }
            } catch (e: Exception) {
                activity().dropOperator(generation)
                activity().runOnUiThread {
                    if (_binding == null) return@runOnUiThread
                    binding.textExit.text = ""
                    showError("运行失败：${e.message}")
                    binding.buttonRun.isEnabled = true
                }
            }
        }, "ys-shell").start()
    }
}
