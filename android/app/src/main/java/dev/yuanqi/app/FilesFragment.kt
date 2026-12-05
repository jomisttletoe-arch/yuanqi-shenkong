// 元启深空 (yuanqi-shenkong) — Android client: Files tab.
//
// Original code written for this project. Lists a directory on the
// selected client (paths are relative to the client's file root,
// which the client only serves after opting in), downloads files with
// SHA-256 verification, and uploads files picked with the system file
// picker. Errors are shown in a visible banner.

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
        binding.editPath.setText(currentPath)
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
                showError("还没选中设备：先去“设备”页点一台在线设备。")
                return@setOnClickListener
            }
            val intent = Intent(Intent.ACTION_GET_CONTENT).apply { type = "*/*" }
            @Suppress("DEPRECATION")
            startActivityForResult(Intent.createChooser(intent, "选一个文件上传"), REQUEST_PICK_FILE)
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

    @Deprecated("Deprecated in Java")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        @Suppress("DEPRECATION")
        super.onActivityResult(requestCode, resultCode, data)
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
            "目标设备：未选中（先去“设备”页点一台）"
        } else {
            "目标设备：${selected.name} (id ${selected.id})"
        }
    }

    private fun showError(message: String?) {
        binding.textError.visibility = if (message.isNullOrEmpty()) View.GONE else View.VISIBLE
        if (!message.isNullOrEmpty()) binding.textError.text = message
    }

    private fun listCurrent() {
        val client = activity().state.selectedClient
        if (client == null) {
            binding.textStatus.text = ""
            showError("还没选中设备：先去“设备”页点一台在线设备。")
            return
        }
        showError(null)
        binding.textStatus.text = "正在读取目录…"
        val generation = activity().state.operatorGeneration
        Thread({
            try {
                val result = activity().operator().listFiles(client.id, currentPath)
                entries = result
                activity().runOnUiThread {
                    if (_binding == null) return@runOnUiThread
                    val labels = result.map { e ->
                        if (e.isDir) "${e.name}/" else "${e.name}  (${MainActivity.formatBytes(e.size)})"
                    }
                    binding.listFiles.adapter = ArrayAdapter(
                        requireContext(),
                        R.layout.item_row,
                        labels
                    )
                    binding.textStatus.text = "$currentPath — 共 ${result.size} 项"
                }
            } catch (e: Exception) {
                activity().dropOperator(generation)
                activity().runOnUiThread {
                    if (_binding == null) return@runOnUiThread
                    binding.textStatus.text = ""
                    showError("读取目录失败：${e.message}")
                }
            }
        }, "ys-list-files").start()
    }

    private fun download(entry: FileEntry) {
        val client = activity().state.selectedClient ?: return
        // The entry name comes from the remote client: it must be a
        // plain file name. Anything with separators / dot segments
        // could escape the downloads directory (path traversal).
        val safeName = safeLocalName(entry.name)
        if (safeName == null) {
            showError("对方返回的文件名不安全，已拒绝下载：${entry.name}")
            return
        }
        val remotePath = joinPath(currentPath, entry.name)
        val dir = activity().getExternalFilesDir("downloads") ?: activity().filesDir
        dir.mkdirs()
        val localFile = File(dir, safeName)
        if (localFile.canonicalFile.parentFile != dir.canonicalFile) {
            showError("下载路径不安全，已拒绝：${entry.name}")
            return
        }
        showError(null)
        binding.textStatus.text = "正在下载 ${entry.name}…"
        val generation = activity().state.operatorGeneration
        Thread({
            try {
                activity().operator().downloadFile(client.id, remotePath, localFile) { received, total ->
                    activity().runOnUiThread {
                        if (_binding == null) return@runOnUiThread
                        binding.textStatus.text =
                            "正在下载 ${entry.name}：${MainActivity.formatBytes(received)} / ${MainActivity.formatBytes(total)}"
                    }
                }
                activity().runOnUiThread {
                    if (_binding == null) return@runOnUiThread
                    binding.textStatus.text =
                        "已下载 ${entry.name}（${MainActivity.formatBytes(entry.size)}，SHA-256 校验通过）到 ${localFile.path}"
                }
            } catch (e: Exception) {
                activity().dropOperator(generation)
                activity().runOnUiThread {
                    if (_binding == null) return@runOnUiThread
                    binding.textStatus.text = ""
                    showError("下载失败：${e.message}")
                }
            }
        }, "ys-download").start()
    }

    private fun upload(uri: Uri) {
        val client = activity().state.selectedClient ?: return
        showError(null)
        binding.textStatus.text = "正在上传…"
        val generation = activity().state.operatorGeneration
        Thread({
            var tmp: File? = null
            try {
                // Copy the picked content into a temp file first so the
                // upload can hash it, then stream it in chunks.
                val name = safeLocalName(
                    uri.lastPathSegment?.substringAfterLast('/') ?: ""
                ) ?: "upload.bin"
                // Random temp file in the cache dir: the picked
                // name never becomes a path we write to directly.
                tmp = File.createTempFile("upload-", ".tmp", activity().cacheDir)
                activity().contentResolver.openInputStream(uri)?.use { input ->
                    FileOutputStream(tmp!!).use { out -> input.copyTo(out) }
                } ?: throw IllegalStateException("读不到选中的文件")
                val remotePath = joinPath(currentPath, name)
                activity().operator().uploadFile(client.id, tmp!!, remotePath)
                tmp?.delete()
                tmp = null
                activity().runOnUiThread {
                    if (_binding == null) return@runOnUiThread
                    binding.textStatus.text = "已上传 $name 到 $remotePath"
                    listCurrent()
                }
            } catch (e: Exception) {
                tmp?.delete()
                activity().dropOperator(generation)
                activity().runOnUiThread {
                    if (_binding == null) return@runOnUiThread
                    binding.textStatus.text = ""
                    showError("上传失败：${e.message}")
                }
            }
        }, "ys-upload").start()
    }

    private fun joinPath(base: String, name: String): String {
        return if (base == "." || base.isEmpty()) name else "$base/$name"
    }

    /**
     * A plain local file name, or null when [raw] could traverse:
     * empty, "." / "..", any path separator, NUL or control
     * characters. Remote entry names and picker names both go
     * through here before touching the local filesystem.
     */
    private fun safeLocalName(raw: String): String? {
        val name = raw.trim()
        if (name.isEmpty() || name == "." || name == "..") return null
        if (name.any { it == '/' || it == '\\' || it.isISOControl() }) {
            return null
        }
        return name.take(255)
    }

    companion object {
        private const val REQUEST_PICK_FILE = 1001
    }
}
