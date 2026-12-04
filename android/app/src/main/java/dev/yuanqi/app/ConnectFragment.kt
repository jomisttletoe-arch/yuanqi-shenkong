// 元启深空 (yuanqi-shenkong) — Android client: Connect tab.
//
// Original code written for this project. Server address, token, client
// name and forwards; Connect starts the tunnel client (this phone as a
// client), Disconnect stops it. Status lines come from the tunnel
// client's listener on its own threads and are posted to the main thread.

package dev.yuanqi.app

import android.os.Bundle
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import androidx.fragment.app.Fragment
import dev.yuanqi.app.databinding.FragmentConnectBinding
import dev.yuanqi.core.TunnelClient

class ConnectFragment : Fragment() {

    private var _binding: FragmentConnectBinding? = null
    private val binding get() = _binding!!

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
        binding.editToken.setText(state.token)
        binding.editName.setText(state.clientName)
        binding.editForwards.setText(state.forwardsText)
        refreshButton()
        binding.buttonConnect.setOnClickListener {
            state.server = binding.editServer.text.toString().trim()
            state.token = binding.editToken.text.toString().trim()
            state.clientName = binding.editName.text.toString().trim().ifEmpty { "android" }
            state.forwardsText = binding.editForwards.text.toString()
            val running = state.tunnel?.isRunning() == true
            if (running) {
                activity().stopTunnel()
                log("tunnel stopped")
                refreshButton()
                return@setOnClickListener
            }
            try {
                activity().startTunnel(object : TunnelClient.Listener {
                    override fun onStatus(text: String) {
                        activity().runOnUiThread { log(text) }
                    }

                    override fun onForwardAck(remotePort: Int, ok: Boolean, message: String) {
                        activity().runOnUiThread {
                            log("forward :$remotePort ${if (ok) "listening" else "refused: $message"}")
                        }
                    }
                })
                log("connecting to ${state.server} ...")
            } catch (e: Exception) {
                log("cannot start: ${e.message}")
            }
            refreshButton()
        }
    }

    override fun onDestroyView() {
        _binding = null
        super.onDestroyView()
    }

    private fun refreshButton() {
        val running = activity().state.tunnel?.isRunning() == true
        binding.buttonConnect.text = if (running) "Disconnect" else "Connect"
    }

    private fun log(line: String) {
        val old = binding.textStatus.text.toString()
        val next = if (old.isEmpty()) line else "$old\n$line"
        // Keep the log bounded so it never grows without limit.
        binding.textStatus.text = next.takeLast(8000)
        binding.scrollStatus.post {
            binding.scrollStatus.fullScroll(View.FOCUS_DOWN)
        }
    }
}
