# 元启深空桌面 GUI / Desktop GUI

桌面客户端：连接服务器、管理已连接客户端、跑远程命令、传文件、看远程桌面。
纯 Rust（egui/eframe），与命令行工具共用同一份协议代码。
出自微信公众号「元启深空」。

A native desktop app for the tunnel tool: connect as a client, manage
connected clients, run remote shell commands, transfer files, and watch
a remote desktop. Pure Rust (egui/eframe), sharing the exact same
protocol code as the CLI — no second implementation.
From the WeChat official account 「元启深空」 (Yuanqi Shenkong).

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

1. 填 Server（`host:port`）、Client token 和 Operator token（各至少
   32 个字符，建议用不同的长随机值；Operator token 留空则用
   Client token），点 **Connect as operator** 连接服务器。连接中可点
   **Cancel** 取消；服务器重启断线后直接再点 Connect 即可，不用重启 GUI。
   Enter the server address (`host:port`), the client token and the
   operator token (each at least 32 characters; use different long
   random values, or leave the operator token blank to reuse the
   client token), then click **Connect as operator**. A connect in
   progress can be cancelled, and after a server restart you can
   reconnect without restarting the GUI.
2. 左侧 **Clients** 列出已连接的客户端，点一个选中它。切换选中客户端会
   自动停掉上一个的桌面会话并清掉 shell/文件状态，输入不会打到错机器。
   Connected clients appear on the left; click one to select it.
   Switching the selection stops the previous client's desktop
   session and clears shell/file state, so input never lands on the
   wrong machine.
3. **Start client** 把本机也作为客户端连上去（按 Forwards 列表转发端口）。
   本机开放什么由三个复选框决定，默认全关：**Allow remote shell**
   （远程命令）、**Allow remote file access**（file root 下文件）、
   **Share this screen**（分享屏幕）。file root 的绝对路径会显示在
   输入框下面，确认共享的正是你想共享的目录。
   **Start client** also connects this machine as a tunnel client,
   forwarding the listed ports. What operators may do here is set by
   three checkboxes, all off by default: **Allow remote shell**,
   **Allow remote file access** (under the file root), and
   **Share this screen**. The file root's absolute path is shown
   under its field so you can confirm exactly what is shared.
4. 标签页：
   - **Shell**：在选中客户端上跑命令，看输出和退出码；可设超时，
     运行中可 **Cancel**。Run a command on the selected client;
     shows output and exit code, with a timeout setting and a
     **Cancel** button while running.
   - **Files**：浏览选中客户端的文件（相对它的 file root），下载、
     上传；传输中可取消。Browse the selected client's files
     (relative to its file root), download, upload; a running
     transfer can be cancelled.
   - **Desktop**：看选中客户端的屏幕；点一下画面获得焦点（蓝框）后，
     键盘（含 Ctrl/Alt/Shift、标点、Tab/Escape）、鼠标左右中键、拖动、
     滚轮都会发给远端；点别处或切走窗口会自动释放按住的键。
     fps/quality/format 改动对下一个桌面会话生效。远端须开启屏幕
     分享（GUI 勾选或客户端 `--desktop`）。
     Watch the selected client's screen; click the picture to focus
     it (blue ring), then keyboard (including Ctrl/Alt/Shift,
     punctuation, Tab/Escape), all mouse buttons, dragging and the
     wheel go to the remote machine; clicking away or switching
     windows releases any held keys. fps/quality/format changes
     apply to the next desktop session. The remote client must have
     screen sharing enabled (the GUI checkbox or `--desktop`).

## 设置 / Settings

设置存在 OS 配置目录的 `yuanqi-shenkong/gui.toml`：

- Linux：`~/.config/yuanqi-shenkong/gui.toml`
- Windows：`%APPDATA%\yuanqi-shenkong\gui.toml`

改动会自动保存（状态栏有提示）。Unix 上文件权限强制为仅本人可读写
（0600，目录 0700），原子写入（临时文件 + 改名），已存在的宽松权限
会在加载/保存时收紧。Windows 上文件继承 `%APPDATA%` 的 ACL（通常
仅本人可访问，但 GUI 不强制修改 ACL）。

配置文件写坏了（解析失败）时，GUI 不会覆盖它：原文件会改名成
`gui.toml.bak` 保留，界面顶部给出警告，本次运行用默认设置；
修好或恢复 .bak 后重启即可。不认识的设置键会被原样保留，
不会在保存时被删掉。`config.example.toml` 是占位示例，照着填
自己的值，别提交真实文件。

Settings live in `yuanqi-shenkong/gui.toml` under the OS config
directory (see above) and are saved automatically as you edit
(the status bar confirms). On Unix the file is forced owner-only
(0600, directory 0700) and written atomically (temp file + rename);
a pre-existing loose-permission file is tightened on load/save. On
Windows the file inherits the `%APPDATA%` ACLs — normally
user-only, but the GUI does not enforce or modify ACLs there.

If the settings file cannot be parsed, the GUI never overwrites
it: the original is moved to `gui.toml.bak`, a warning is shown at
the top of the window, and defaults are used for that run; fix or
restore the `.bak` and restart. Unknown settings keys are
preserved across saves instead of being silently dropped.
`config.example.toml` is a placeholder example — fill in your own
values and never commit the real file.

## 注意 / Notes

- 中文字体：程序启动时从系统加载 CJK 字体（Linux 的 Noto Sans CJK、
  Windows 的微软雅黑），找不到时中文显示为空白框，但功能不受影响。
  Chinese text: the app loads a system CJK font at startup (Noto
  Sans CJK on Linux, Microsoft YaHei on Windows); if none is found,
  Chinese labels show as boxes but everything still works.
- 远程桌面帧为 JPEG/PNG 全帧，默认 5 fps；大屏幕 PNG 帧可能很大。
  帧在后台线程解码，只保留最新一帧，慢链路下不会积压。
  Desktop frames are full-frame JPEG/PNG at 5 fps by default.
  Frames are decoded off the UI thread and coalesced latest-only,
  so a slow link cannot build up a backlog.
- 输入法/组合文本：已上屏的文字会逐字发给远端；非 ASCII 字符走
  X11 Unicode keysym，远端键盘布局里没有该 keysym 时可能打不出来
  （Windows 远端不支持）。IME/composed text is sent character by
  character once committed; non-ASCII characters use X11 Unicode
  keysyms and only inject if the remote keymap has them (a Windows
  remote drops them).
- 上传/下载用大小 + SHA-256 全程校验，失败会删掉未完成的文件，
  且不会先截断本地已有的同名文件。
  Uploads and downloads are verified end to end (size + SHA-256);
  a failed transfer deletes the partial file and never truncates
  an existing local file before verification.
