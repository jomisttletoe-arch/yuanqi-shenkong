// 元启深空 (yuanqi-shenkong) — Android client: Shell tab.
//
// Original code written for this project. Runs a command on the selected
// client and streams its output back (stdout and stderr are shown in
// order; the exit code is shown when the command finishes).

package dev.yuanqi.app

import android.os.Bundle
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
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
        binding.spinnerShell.adapter = ArrayAdapter(
            requireContext(),
            android.R.layout.simple_spinner_dropdown_item,
            listOf("auto", "sh", "cmd", "powershell")
        )
        binding.buttonRun.setOnClickListener { runCommand() }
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
            "target: none — pick a client on the Clients tab"
        } else {
            "target: ${selected.name} (id ${selected.id})"
        }
    }

    private fun runCommand() {
        val client = activity().state.selectedClient
        if (client == null) {
            binding.textExit.text = "pick a client on the Clients tab first"
            return
        }
        val command = binding.editCommand.text.toString()
        if (command.isBlank()) {
            binding.textExit.text = "type a command first"
            return
        }
        val shell = binding.spinnerShell.selectedItem.toString()
        binding.textOutput.text = ""
        binding.textExit.text = "running…"
        binding.buttonRun.isEnabled = false
        Thread({
            try {
                val code = activity().operator().runShell(
                    client.id, shell, command, 60,
                    object : OperatorClient.ShellListener {
                        override fun onOutput(stream: Int, text: String) {
                            activity().runOnUiThread {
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
                                binding.textExit.text = "exit code $code" +
                                    if (message.isNotEmpty()) " ($message)" else ""
                                binding.buttonRun.isEnabled = true
                            }
                        }
                    }
                )
                activity().runOnUiThread {
                    if (binding.textExit.text.toString() == "running…") {
                        binding.textExit.text = "exit code $code"
                    }
                    binding.buttonRun.isEnabled = true
                }
            } catch (e: Exception) {
                activity().dropOperator()
                activity().runOnUiThread {
                    binding.textExit.text = "failed: ${e.message}"
                    binding.buttonRun.isEnabled = true
                }
            }
        }, "ys-shell").start()
    }
}
