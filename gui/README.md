# 元启深空桌面 GUI / Desktop GUI

桌面客户端：连接服务器、管理已连接客户端、跑远程命令、传文件、看远程桌面。
纯 Rust（egui/eframe），与命令行工具共用同一份协议代码。

A native desktop app for the tunnel tool: connect as a client, manage
connected clients, run remote shell commands, transfer files, and watch
a remote desktop. Pure Rust (egui/eframe), sharing the exact same
protocol code as the CLI — no second implementation.

## 运行 / Run

```sh
cargo run --release -p yuanqi-gui
```

Windows：

```sh
cargo build --release --target x86_64-pc-windows-gnu -p yuanqi-gui
```

需要 MinGW 链接器（`gcc-mingw-w64-x86-64`）。Windows 版为交叉编译，
未在真实 Windows 上运行测试。

Requires the MinGW linker (`gcc-mingw-w64-x86-64`). The Windows build is
cross-compiled and has not been run-tested on real Windows.

## 用法 / Usage

1. 填 Server（`host:port`）和 Token，点 **Connect as operator** 连接服务器。
   Enter the server address and token, then click **Connect as operator**.
2. 左侧 **Clients** 列出已连接的客户端，点一个选中它。
   Connected clients appear on the left; click one to select it.
3. **Start client** 把本机也作为客户端连上去（按 Forwards 列表转发端口，
   可选分享本机屏幕）。**Start client** also connects this machine as a
   tunnel client, forwarding the listed ports (optionally sharing this
   machine's screen).
4. 标签页：
   - **Shell**：在选中客户端上跑命令，看输出和退出码。
     Run a command on the selected client; shows output and exit code.
   - **Files**：浏览选中客户端的文件（相对它的 file root），下载、上传。
     Browse the selected client's files, download, upload.
   - **Desktop**：看选中客户端的屏幕；点一下画面获得焦点后可点鼠标、打字，
     输入会发给远端。Watch the selected client's screen; click the picture
     to focus it, then mouse clicks and typing are sent to the remote machine.
     远端须用 `--desktop` 启动客户端才分享屏幕。
     The remote client must have been started with `--desktop` to share.

## 设置 / Settings

设置存在 OS 配置目录的 `yuanqi-shenkong/gui.toml`：

- Linux：`~/.config/yuanqi-shenkong/gui.toml`
- Windows：`%APPDATA%\yuanqi-shenkong\gui.toml`

包含 token，文件权限为仅本人可读。`config.example.toml` 是占位示例，
照着填自己的值，别提交真实文件。

Settings live in `yuanqi-shenkong/gui.toml` under the OS config directory
(see above). The file holds your token and is written owner-only.
`config.example.toml` is a placeholder example — fill in your own values
and never commit the real file.

## 注意 / Notes

- 中文字体：程序启动时从系统加载 Noto Sans CJK（Linux 常见路径），
  找不到时中文显示为空白框，但功能不受影响。
  Chinese text: the app loads Noto Sans CJK from the system at startup;
  if none is found, Chinese labels show as boxes but everything still works.
- 远程桌面帧为 JPEG/PNG 全帧，默认 5 fps；大屏幕 PNG 帧可能很大。
  Desktop frames are full-frame JPEG/PNG at 5 fps by default.
- 上传/下载用大小 + SHA-256 全程校验，失败会删掉未完成的文件。
  Uploads and downloads are verified end to end (size + SHA-256);
  a failed transfer deletes the partial file.
