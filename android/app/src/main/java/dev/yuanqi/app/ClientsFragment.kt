// 元启深空 (yuanqi-shenkong) — Android client: Clients tab.
//
// Original code written for this project. Lists the clients connected
// to the server; tapping one selects it as the target for the Shell,
// Files and Desktop tabs.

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
        binding.listClients.setOnItemClickListener { _, _, position, _ ->
            val client = activity().state.clients.getOrNull(position) ?: return@setOnItemClickListener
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
        binding.textStatus.text = "loading…"
        Thread({
            try {
                val clients = activity().operator().listClients()
                activity().state.clients = clients
                activity().runOnUiThread {
                    showClients(clients)
                    binding.textStatus.text =
                        if (clients.isEmpty()) "no clients connected" else "${clients.size} client(s)"
                }
            } catch (e: Exception) {
                activity().dropOperator()
                activity().runOnUiThread { binding.textStatus.text = "failed: ${e.message}" }
            }
        }, "ys-list-clients").start()
    }

    private fun showClients(clients: List<ClientInfo>) {
        val labels = clients.map { "${it.name}  (id ${it.id}, ${it.peer})" }
        binding.listClients.adapter = ArrayAdapter(
            requireContext(),
            android.R.layout.simple_list_item_1,
            labels
        )
    }

    private fun updateSelectionLabel() {
        val selected = activity().state.selectedClient
        binding.textSelected.text = if (selected == null) {
            "selected: none (tap a client)"
        } else {
            "selected: ${selected.name} (id ${selected.id})"
        }
    }
}
