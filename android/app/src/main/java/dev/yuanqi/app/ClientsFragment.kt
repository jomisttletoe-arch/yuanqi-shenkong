// 元启深空 (yuanqi-shenkong) — Android client: Clients tab.
//
// Original code written for this project. Lists the clients connected
// to the server (via the operator connection); tapping one selects it
// as the target for Shell / Files / Desktop, and the three shortcut
// buttons jump straight there in one tap.

package dev.yuanqi.app

import android.os.Bundle
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.ArrayAdapter
import androidx.fragment.app.Fragment
import dev.yuanqi.app.databinding.FragmentClientsBinding
import dev.yuanqi.core.ClientInfo

class ClientsFragment : Fragment() {

    private var _binding: FragmentClientsBinding? = null
    private val binding get() = _binding!!

    private fun activity(): MainActivity = requireActivity() as MainActivity

    override fun onCreateView(
        inflater: LayoutInflater,
        container: ViewGroup?,
        savedInstanceState: Bundle?
    ): View {
        _binding = FragmentClientsBinding.inflate(inflater, container, false)
        return binding.root
    }

    override fun onViewCreated(view: View, savedInstanceState: Bundle?) {
        binding.buttonRefresh.setOnClickListener { refresh() }
        binding.buttonGoShell.setOnClickListener { activity().showTab(MainActivity.TAB_SHELL) }
        binding.buttonGoFiles.setOnClickListener { activity().showTab(MainActivity.TAB_FILES) }
        binding.buttonGoDesktop.setOnClickListener { activity().showTab(MainActivity.TAB_DESKTOP) }
        binding.listClients.setOnItemClickListener { _, _, position, _ ->
            val client = activity().state.clients.getOrNull(position)
                ?: return@setOnItemClickListener
            activity().state.selectedClient = client
            updateSelectionLabel()
        }
        showClients(activity().state.clients)
        updateSelectionLabel()
        refresh()
    }

    override fun onDestroyView() {
        _binding = null
        super.onDestroyView()
    }

    private fun refresh() {
        binding.textStatus.text = "正在读取在线设备…"
        showError(null)
        val generation = activity().state.operatorGeneration
        Thread({
            try {
                val clients = activity().operator().listClients()
                // A profile switch meanwhile owns the client list now.
                if (activity().state.operatorGeneration == generation) {
                    activity().state.clients = clients
                }
                activity().runOnUiThread {
                    if (_binding == null) return@runOnUiThread
                    showClients(clients)
                    binding.textStatus.text =
                        if (clients.isEmpty()) "现在没有设备在线" else "共 ${clients.size} 台设备在线"
                }
            } catch (e: Exception) {
                activity().dropOperator(generation)
                activity().runOnUiThread {
                    if (_binding == null) return@runOnUiThread
                    binding.textStatus.text = ""
                    showError("读取设备列表失败：${e.message}。请检查服务器地址和操作端令牌（在“连接”页填写）。")
                }
            }
        }, "ys-list-clients").start()
    }

    private fun showClients(clients: List<ClientInfo>) {
        val state = activity().state
        val labels = clients.map {
            val route = when {
                it.id in state.p2pDirectClients -> " [直连 direct]"
                state.p2pOperator -> " [中继 relay]"
                else -> ""
            }
            "${it.name}  (id ${it.id}, ${it.peer})$route"
        }
        binding.listClients.adapter = ArrayAdapter(
            requireContext(),
            R.layout.item_row,
            labels
        )
    }

    private fun updateSelectionLabel() {
        val selected = activity().state.selectedClient
        binding.textSelected.text = if (selected == null) {
            "尚未选中设备（点下面一台）"
        } else {
            "已选中：${selected.name} (id ${selected.id})"
        }
    }

    private fun showError(message: String?) {
        binding.textError.visibility = if (message.isNullOrEmpty()) View.GONE else View.VISIBLE
        if (!message.isNullOrEmpty()) binding.textError.text = message
    }
}
