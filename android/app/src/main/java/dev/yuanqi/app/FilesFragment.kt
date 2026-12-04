// 元启深空 (yuanqi-shenkong) — Android client: Files tab.
//
// Original code written for this project. Lists a directory on the
// selected client (paths are relative to the client's file root),
// downloads files with SHA-256 verification, and uploads files picked
// with the system file picker.

package dev.yuanqi.app

import android.app.Activity
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.ArrayAdapter
import androidx.fragment.app.Fragment
import dev.yuanqi.app.databinding.FragmentFilesBinding
import dev.yuanqi.core.FileEntry
import java.io.File
import java.io.FileOutputStream

class FilesFragment : Fragment() {

    private var _binding: FragmentFilesBinding? = null
    private val binding get() = _binding!!

    private var currentPath = "."
    private var entries: List<FileEntry> = emptyList()

    private fun activity(): MainActivity = requireActivity() as MainActivity

    override fun onCreateView(
        inflater: LayoutInflater,
        container: ViewGroup?,
        savedInstanceState: Bundle?
    ): View {
        _binding = FragmentFilesBinding.inflate(inflater, container, false)
        return binding.root
    }

    override fun onViewCreated(view: View, savedInstanceState: Bundle?) {
        binding.buttonList.setOnClickListener {
            currentPath = binding.editPath.text.toString().trim().ifEmpty { "." }
            listCurrent()
        }
        binding.buttonUp.setOnClickListener {
            if (currentPath != ".") {
                currentPath = currentPath.substringBeforeLast('/', "")
                    .ifEmpty { "." }
                binding.editPath.setText(currentPath)
                listCurrent()
            }
        }
        binding.buttonUpload.setOnClickListener {
            if (activity().state.selectedClient == null) {
                binding.textStatus.text = "pick a client on the Clients tab first"
                return@setOnClickListener
            }
            val intent = Intent(Intent.ACTION_GET_CONTENT).apply { type = "*/*" }
            startActivityForResult(Intent.createChooser(intent, "Pick a file to upload"), REQUEST_PICK_FILE)
        }
        binding.listFiles.setOnItemClickListener { _, _, position, _ ->
            val entry = entries.getOrNull(position) ?: return@setOnItemClickListener
            if (entry.isDir) {
                currentPath = joinPath(currentPath, entry.name)
                binding.editPath.setText(currentPath)
                listCurrent()
            } else {
                download(entry)
            }
        }
        updateTargetLabel()
        listCurrent()
    }

    override fun onResume() {
        super.onResume()
        updateTargetLabel()
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        if (requestCode == REQUEST_PICK_FILE && resultCode == Activity.RESULT_OK) {
            val uri = data?.data ?: return
            upload(uri)
        }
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

    private fun listCurrent() {
        val client = activity().state.selectedClient
        if (client == null) {
            binding.textStatus.text = "pick a client on the Clients tab first"
            return
        }
        binding.textStatus.text = "loading…"
        Thread({
            try {
                val result = activity().operator().listFiles(client.id, currentPath)
                entries = result
                activity().runOnUiThread {
                    val labels = result.map { e ->
                        if (e.isDir) "${e.name}/" else "${e.name}  (${e.size} bytes)"
                    }
                    binding.listFiles.adapter = ArrayAdapter(
                        requireContext(),
                        android.R.layout.simple_list_item_1,
                        labels
                    )
                    binding.textStatus.text = "$currentPath — ${result.size} entr(ies)"
                }
            } catch (e: Exception) {
                activity().dropOperator()
                activity().runOnUiThread { binding.textStatus.text = "failed: ${e.message}" }
            }
        }, "ys-list-files").start()
    }

    private fun download(entry: FileEntry) {
        val client = activity().state.selectedClient ?: return
        val remotePath = joinPath(currentPath, entry.name)
        val dir = activity().getExternalFilesDir("downloads") ?: activity().filesDir
        val localFile = File(dir, entry.name)
        binding.textStatus.text = "downloading ${entry.name}…"
        Thread({
            try {
                activity().operator().downloadFile(client.id, remotePath, localFile) { received, total ->
                    activity().runOnUiThread {
                        binding.textStatus.text = "downloading ${entry.name}: $received / $total bytes"
                    }
                }
                activity().runOnUiThread {
                    binding.textStatus.text = "downloaded ${entry.name} (${entry.size} bytes, sha256 OK) to ${localFile.path}"
                }
            } catch (e: Exception) {
                activity().dropOperator()
                activity().runOnUiThread { binding.textStatus.text = "download failed: ${e.message}" }
            }
        }, "ys-download").start()
    }

    private fun upload(uri: Uri) {
        val client = activity().state.selectedClient ?: return
        binding.textStatus.text = "uploading…"
        Thread({
            try {
                // Copy the picked content into a temp file first so the
                // upload can hash it, then stream it in chunks.
                val name = uri.lastPathSegment?.substringAfterLast('/') ?: "upload.bin"
                val tmp = File(activity().cacheDir, "upload-$name")
                activity().contentResolver.openInputStream(uri)?.use { input ->
                    FileOutputStream(tmp).use { out -> input.copyTo(out) }
                } ?: throw IllegalStateException("cannot read picked file")
                val remotePath = joinPath(currentPath, name)
                activity().operator().uploadFile(client.id, tmp, remotePath)
                tmp.delete()
                activity().runOnUiThread {
                    binding.textStatus.text = "uploaded $name to $remotePath"
                    listCurrent()
                }
            } catch (e: Exception) {
                activity().dropOperator()
                activity().runOnUiThread { binding.textStatus.text = "upload failed: ${e.message}" }
            }
        }, "ys-upload").start()
    }

    private fun joinPath(base: String, name: String): String {
        return if (base == "." || base.isEmpty()) name else "$base/$name"
    }

    companion object {
        private const val REQUEST_PICK_FILE = 1001
    }
}
