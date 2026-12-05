# 元启深空桌面 GUI / Desktop GUI

桌面客户端：连接服务器、管理已连接客户端、跑远程命令、传文件、看远程桌面、双向同步文本剪贴板。
纯 Rust（egui/eframe），与命令行工具共用同一份协议代码。
由元启深空自研，出自微信公众号「元启深空」。

A native desktop app for the tunnel tool: connect as a client, manage
connected clients, run remote shell commands, transfer files, watch
a remote desktop, and sync text clipboard both ways. Pure Rust (egui/eframe), sharing the exact same
protocol code as the CLI — no second implementation.
Developed in-house by Yuanqi Shenkong, from the WeChat Official
Account 元启深空.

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

1. 粘贴服务端打印的**连接码**（`yq1.…`，服务器/指纹/token 都在里面，
   自动填充），点「保存到档案」后下次打开自动载入、不用再找密码
   （多台客户端各存各的档案；「复制连接码」可转发给下一台），
   再点 **Connect as operator** 连接服务器。手动填时展开
   「高级设置」：Server（`host:port`）、Client token、Operator token
   （单 token 模式 Operator token 留空自动共用；双 token 模式两个
   都填且必须不同，各至少 32 字符；不用自己想密码，token 旁有
   「随机生成/重新随机」和「复制」按钮，首次打开且什么都没填时
   软件自动生成 32 位 token 并保存）。填了连接码时以连接码为准，
   手动改前先清空。连接中可点 **Cancel** 取消；服务器重启断线后
   直接再点 Connect 即可，不用重启 GUI。
   Paste the **connection code** the server printed (`yq1.…` —
   server/fingerprint/token inside, filled in automatically), click
   **Save to profile** so the next open loads it automatically (each
   client keeps its own profile; **Copy code** forwards it to the
   next machine), then click **Connect as operator**. To fill
   manually, expand Advanced
   settings: server address (`host:port`), client token, operator
   token (empty in single-token mode to share the one token; both
   filled and different in dual-token mode; each at least 32
   characters — no password to invent: token fields have
   Generate/Regenerate and Copy buttons, and first open with
   nothing filled auto-generates and saves a 32-character token).
   While a code is present it wins — clear it before
   editing manually. A connect in progress can be cancelled, and
   after a server restart you can reconnect without restarting the GUI.
2. 左侧 **Clients** 列出已连接的客户端，点一个选中它。切换选中客户端会
   自动停掉上一个的桌面会话并清掉 shell/文件状态，输入不会打到错机器。
   Connected clients appear on the left; click one to select it.
   Switching the selection stops the previous client's desktop
   session and clears shell/file state, so input never lands on the
   wrong machine.
3. **Start client** 把本机也作为客户端连上去。Forwards 卡片里四组列表都在明面上：TCP 转发、UDP 转发、HTTP 域名、HTTPS 域名（域名需服务器先开网关端口），外加客户端自限速（字节/秒，空或0不限）。服务器仪表盘在服务器端用 `--dashboard` 开启（默认 http://127.0.0.1:7500，只读）。
   本机开放什么由四个复选框决定，默认全关：**Allow remote shell**
   （远程命令）、**Allow remote file access**（file root 下文件）、
   **Share this screen**（分享屏幕）、**剪贴板文本同步 Clipboard**
   （允许操作端与本机双向同步文本剪贴板，对方也要开启）。file root 的绝对路径会显示在
   输入框下面，确认共享的正是你想共享的目录。
   **Start client** also connects this machine as a tunnel client.
   The Forwards card shows all four lists up front: TCP forwards,
   UDP forwards, HTTP domains, and HTTPS domains (domains need the
   server gateway enabled), plus a client self rate limit in
   bytes/second (empty or 0 = unlimited). The server dashboard is
   enabled server-side with `--dashboard` (default
   http://127.0.0.1:7500, read-only). What operators may do here is set by
   four checkboxes, all off by default: **Allow remote shell**,
   **Allow remote file access** (under the file root),
   **Share this screen**, and **Clipboard** text sync (lets an
   operator sync text clipboard with this machine both ways; the
   operator must also turn it on). The file root's absolute path is shown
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
     分享（GUI 勾选或客户端 `--desktop`）。Desktop 页还有
     **剪贴板同步**开关（默认关，与桌面会话独立）：选中客户端须开启
     剪贴板同步（GUI 勾选或 `--clipboard`），打开后两边复制的文本
     互相同步（上限 64 KiB），开关旁显示状态与字节数；开启时已有
     的剪贴板内容不推送，重新复制一次才同步。剪贴板可能含密码，
     只在信任的两端开启、用完关掉。
     Watch the selected client's screen; click the picture to focus
     it (blue ring), then keyboard (including Ctrl/Alt/Shift,
     punctuation, Tab/Escape), all mouse buttons, dragging and the
     wheel go to the remote machine; clicking away or switching
     windows releases any held keys. fps/quality/format changes
     apply to the next desktop session. The remote client must have
     screen sharing enabled (the GUI checkbox or `--desktop`).
     The Desktop tab also has a **Clipboard sync** switch (off by
     default, independent of the desktop session): the selected
     client must have clipboard sync enabled (the GUI checkbox or
     `--clipboard`); once on, text copied on either side syncs to
     the other (64 KiB cap), with status and byte counts beside
     the switch. Existing clipboard content is not pushed on
     enable; copy it again to sync it. Clipboards hold passwords —
     enable only between ends you trust and turn it off when done.

左侧顶部有配置档案卡：每个档案存一套连接码/服务器/指纹/token/开关，
可新增/重命名/删除/切换；切换断开当前连接，点连接即用新档案。
旧单配置自动迁移为「默认」档案；档案同存 gui.toml（0600）。

The left column top has a Profiles card: each profile holds one
full setup (connection code/server/fingerprint/tokens/switches); add, rename,
delete, switch. Switching disconnects; Connect then uses the new
profile. An old single config migrates to a 默认 profile; all
profiles share gui.toml (0600).

窗口底部有日志栏：内存环形缓冲（上限 64 KiB），只显示、不落盘，
连接/鉴权/指纹/错误事件都进日志（UTC 时间），可一键复制全部或
清除。日志不记录 token、密码或剪贴板文本。

The window bottom has a log column: an in-memory ring buffer
(64 KiB cap), display-only, never written to disk. Connection,
auth, fingerprint, and error events land there (UTC timestamps);
copy-all and clear are one click each. The log never contains
tokens, passwords, or clipboard text.

## TLS 加密与服务器身份 / TLS

所有连接（操作端和本机客户端）都走 TLS 加密，服务端身份用证书指纹
核对。**破坏性变更**：旧版明文服务端连不上，必须升级服务端；没有
明文回退。

All connections (operator and this-machine client) are
TLS-encrypted, and the server identity is checked by certificate
fingerprint. **Breaking change**: old plaintext servers cannot
connect — upgrade the server; there is no plaintext fallback.

- **首次连接**：如果服务器指纹还没有保存过、且自动验证（公共根证书
  或你填的 CA 证书）没有通过，会弹窗显示服务器出示的指纹
  （`SHA256:AA:BB:…`，可选中复制）。到服务器上核对服务端启动时打印
  的指纹，逐字一致才点 **信任并保存 Trust & save**；不一致或不认识
  这台服务器就点 **取消 Cancel**。确认之前不会发送 token。弹窗约
  180 秒无人处理会自动取消（等于点取消）。操作端和本机客户端同时
  连同一台服务器时只弹一次窗，一次确认两边都生效。
  **First connection**: if the server fingerprint is not saved
  yet and automatic verification (public roots, or your CA
  certificate) did not settle it, a dialog shows the fingerprint
  the server presented (`SHA256:AA:BB:...`, selectable). Compare
  it character for character with the fingerprint the server
  prints at startup; only then click **信任并保存 Trust & save**.
  If it differs, or you do not recognize the server, click
  **取消 Cancel**. No token is sent before you decide. An
  unanswered dialog cancels itself after about 180 seconds.
  Connecting as operator and client to the same server at once
  asks once; one decision covers both.
- **已连接状态**：顶栏会出现 `TLS 已加密 SHA256:…` 状态牌；左侧连接
  卡片的 TLS 区显示协议版本、密码套件、信任方式（已保存指纹核对 /
  首次确认并保存 / CA 验证）和完整指纹（可选中复制）。
  **Connected state**: a `TLS 已加密 SHA256:...` pill appears in
  the top bar, and the TLS section of the connection card shows
  the protocol version, cipher suite, trust method (pinned /
  confirmed first use / CA verified) and the full selectable
  fingerprint.
- **TLS 设置**（左侧连接卡片，下次连接/启动时生效，全部可选）：
  - 期望指纹 Expected fingerprint：填了就只认这个指纹，格式不对会
    在连接前直接报错；留空走首次连接弹窗确认。
  - CA 证书文件 CA certificate (PEM)：自建 CA 时填 PEM 文件路径
    （有浏览按钮），验证严格、失败不回退；留空用公共根证书。
  - 服务器名 Server name：证书里的名字与服务器地址主机名不同时填；
    留空用地址里的主机名。
  - 已保存指纹文件 Known-hosts file：留空用默认位置
    （OS 配置目录下 `yuanqi-shenkong/known_hosts.toml`），界面上会
    显示实际使用的路径。
  - mTLS 客户端证书 Client certificate (PEM) 与客户端私钥
    Client key (PEM)：服务端开启双向 TLS（`--tls-client-ca`）时
    两个都要填（有浏览按钮；只填一个会报错），下次连接/启动时
    出示。证书用命令行 `cert` 子命令生成（见 USAGE.md「双向
    TLS」）。TLS 区会显示 mTLS 配置状态；连接成功后顶栏状态牌
    和 TLS 区显示的状态以服务端确认为准（已验证 / 服务端未
    要求 / 未配置），本地配了不等于已通过。证书被拒（没配、
    CA 不对、已过期）是致命错误，不会自动重连，界面会直接
    显示原因。证书是第二重身份，token 仍然必填。
  **TLS settings** (connection card, apply to the next
  connect/start, all optional): expected fingerprint (only that
  fingerprint is accepted; a malformed value is rejected before
  connecting; empty means first-use confirmation), CA certificate
  PEM path (strict verification, no fallback; empty means public
  roots), server name override (empty derives it from the
  address), known-hosts file (empty means the default
  `yuanqi-shenkong/known_hosts.toml` in the OS config directory;
  the effective path is shown), and the mTLS client certificate
  and client key PEM paths (both required when the server has
  mutual TLS on via `--tls-client-ca`; only one set is an error;
  browse buttons included). Generate certificates with the CLI
  `cert` subcommand (see "Mutual TLS" in USAGE.md). The TLS area
  shows the mTLS configuration status, and after connecting, the
  header pill and TLS area show what the server confirmed
  (verified / not required by the server / not configured) —
  local configuration alone never counts as verified. A rejected
  certificate (not configured, wrong CA, expired) is fatal, does
  not auto-reconnect, and the reason is shown in the UI. The
  certificate is a second factor; the token is still required.
- **已保存指纹与忘记**：连接卡片显示当前服务器已保存的指纹。
  **忘记已保存指纹 Forget saved fingerprint** 会先弹窗确认——只有
  确认服务器有意更换了证书/身份（重装、轮换）时才忘记；忘记后下次
  连接会像首次连接一样重新弹窗核对。
  **Saved fingerprint & forget**: the card shows the saved pin
  for the current server. Forgetting asks for confirmation
  first — only do it after verifying an intentional certificate
  rotation; the next connection then asks again like a first
  connection.
- **指纹不一致**：服务器出示的指纹与已保存/填写的对不上时，连接被
  直接拒绝、不发送 token、本机客户端也不会自动重连，弹窗会列出两个
  指纹。没有「仍然连接」按钮。先到服务器核对它打印的指纹；确认是
  有意轮换后，再忘记旧指纹并重新连接核对新指纹；不是你换的就不要
  连接，先排查是否有人冒充服务器。
  **Fingerprint mismatch**: the connection is refused, no token
  is sent, the client does not auto-reconnect, and a dialog lists
  both fingerprints. There is no connect-anyway button. Verify
  the fingerprint on the server first; only after confirming an
  intentional rotation, forget the old pin and reconnect. If you
  did not rotate it, do not connect — investigate a possible
  impostor server.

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

- 顶栏 logo 是透明底动图（行星绕轨道，约 2.88 秒一圈），解码失败时
  自动回退静态 logo；程序/窗口/任务栏图标始终是动图第一帧的静态版。
  The top-bar logo is a transparent animated GIF (planet in
  orbit, ~2.88 s per loop) with a static-logo fallback if decoding
  fails; the program/window/taskbar icon stays the static first frame
  of the animation.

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
