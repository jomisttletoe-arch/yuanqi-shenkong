# 元启深空使用说明 · Yuanqi Shenkong Usage Guide

出自微信公众号「元启深空」。本文档是详细使用说明：从拿到软件、搭服务端、连客户端，到远程 shell、文件传输、远程桌面、桌面端图形界面和安卓应用，每一步都写清楚。没看过这个工具的人，照着本文就能用起来。

From the WeChat Official Account 元启深空. This is the detailed usage guide: getting the software, setting up the server, connecting a client, remote shell, file transfer, remote desktop, the desktop GUI, and the Android app — every step spelled out. If you have never seen this tool, this guide alone is enough to get going.

## 这是什么 · What This Tool Is

元启深空是一个自包含的内网穿透（隧道）与远程控制工具，用 Rust 从零编写。单个二进制文件，不依赖 Cloudflare，不依赖任何第三方隧道服务，不依赖任何已有的穿透程序。一共三个角色：

- **服务端（server）**运行在一台有公网地址的机器上。它监听客户端的控制连接，并对外开放转发端口。
- **客户端（client）**运行在局域网内的机器上（家里电脑、公司内网机器、没有公网 IP 的设备）。它主动向服务端发起一条持久的控制连接，并注册自己要暴露的端口转发。
- **操作端（operator）**是你自己用的命令行或图形界面。它用同一个 token 连上服务端，选中一台已连接的客户端，就能在这台客户端上跑命令、传文件、看屏幕。

所有流量都走客户端与服务端之间那一条控制连接：到达公网转发端口的每个连接，都会以编号流的形式复用在这条连接上，客户端拨通本地服务后双向转发字节。远程控制（shell、文件、桌面）也走同一条连接，服务端只负责把请求路由给选中的客户端、把应答传回。客户端与服务端共享一个密钥 token，token 不对的连接会被服务端直接拒绝。

Yuanqi Shenkong is a self-contained intranet penetration (tunnel) and remote control tool, written from scratch in Rust. One binary, no Cloudflare, no third-party tunnel service, no dependency on any existing tunnel program. There are three roles:

- **Server** runs on a machine with a public address. It listens for client control connections and exposes forwarded ports.
- **Client** runs on a machine inside a LAN (a home computer, an office machine, anything without a public IP). It opens one persistent control connection out to the server and registers its port forwards.
- **Operator** is the command line or GUI you use yourself. It connects to the server with the same token, picks a connected client, and can then run commands, move files, and watch the screen on that client.

Everything rides the one control connection between client and server: every connection that arrives on a public forwarded port is multiplexed over it as a numbered stream, and the client dials the local service and pipes bytes both ways. Remote control (shell, files, desktop) rides the same connection; the server only routes requests to the chosen client and relays answers back. Client and server share a secret token, and the server rejects any connection presenting the wrong token.

## 拿到软件 · Getting the Software

### 安装包 · Packages

发布包有三个，内容如下（三个包都包含 README）：

There are three release packages (all three include the README):

| 包 Package | 内容 Contents | 安装与运行 Install & run |
| ---------- | ------------- | ------------------------ |
| `yuanqi-shenkong-linux-x86_64.tar.gz` | CLI `yuanqi-shenkong` + 桌面端图形界面 `yuanqi-gui` + README / CLI + desktop GUI `yuanqi-gui` + README | 解压后直接运行 / unpack and run: `tar xzf yuanqi-shenkong-linux-x86_64.tar.gz && ./yuanqi-shenkong-linux-x86_64/yuanqi-shenkong server --listen 0.0.0.0:7000 --token YOUR-SECRET-TOKEN` |
| `yuanqi-shenkong_<version>_amd64.deb` | 仅 CLI：`/usr/bin/yuanqi-shenkong` + README / CLI only: `/usr/bin/yuanqi-shenkong` + README | `sudo dpkg -i yuanqi-shenkong_0.1.0_amd64.deb`（或 `sudo apt install ./yuanqi-shenkong_0.1.0_amd64.deb`），然后直接运行 `yuanqi-shenkong` / install, then just run `yuanqi-shenkong` |
| `yuanqi-shenkong-windows-x86_64.zip` | `yuanqi-shenkong.exe` + `yuanqi-gui.exe` + README | 解压后双击 `yuanqi-gui.exe` 打开图形界面，或在命令行运行 `yuanqi-shenkong.exe` / unzip, then double-click `yuanqi-gui.exe` for the GUI, or run `yuanqi-shenkong.exe` from a command prompt |

### 从源码构建 · Building from Source

需要 Rust 工具链。命令行工具和图形界面分别构建：

You need a Rust toolchain. The CLI and the GUI build separately:

```sh
# CLI（服务端 / 客户端 / 操作端都在这一个二进制里）
# CLI (server, client, and operator are all in this one binary)
cargo build --release
# binary: target/release/yuanqi-shenkong

# 桌面端图形界面
# Desktop GUI
cargo build --release -p yuanqi-gui
# binary: target/release/yuanqi-gui
```

Windows 版是交叉编译的，需要 MinGW 链接器（`gcc-mingw-w64-x86-64`）：

The Windows build is cross-compiled and needs the MinGW linker (`gcc-mingw-w64-x86-64`):

```sh
cargo build --release --target x86_64-pc-windows-gnu
cargo build --release --target x86_64-pc-windows-gnu -p yuanqi-gui
```

注意：Windows 二进制只做过交叉编译，尚未在真实 Windows 上运行测试（见文末“已知限制”）。

Note: the Windows binaries are cross-compiled only and have not yet been run-tested on real Windows (see "Known Limitations" at the end).

安卓应用的源代码在仓库的 `android/` 目录里，目前还没有发布的 APK，也还没有在真机上运行过；应用本身怎么用见下文“安卓应用”一节。

The Android app source lives in the repository's `android/` directory. No APK has been published yet and it has not run on a real device yet; how to use the app is covered in the "Android App" section below.

## 服务端搭建 · Server Setup

服务端跑在有公网地址的机器上。最简启动方式：

The server runs on a machine with a public address. The simplest start:

```sh
yuanqi-shenkong server --listen 0.0.0.0:7000 --token YOUR-SECRET-TOKEN
```

三个参数：

The three options:

- `--listen`：控制连接监听地址，客户端和操作端都连这个端口。写 `0.0.0.0:7000` 表示监听所有网卡的 7000 端口；只想监听某块网卡就写那个 IP。
- `--token`：共享密钥。客户端和操作端必须出示同一个 token，否则被拒绝。把 token 当 root 密码对待：够长、随机、不分享（详见“安全说明”）。
- `--bind`（可选）：转发出来的公网端口绑在哪个地址上，默认 `0.0.0.0`。比如只想让转发端口在本机可见，可以写 `--bind 127.0.0.1`。

- `--listen`: the control-connection listen address; clients and operators both connect to this port. `0.0.0.0:7000` listens on port 7000 of every interface; write a specific IP to listen on one interface only.
- `--token`: the shared secret. Clients and operators must present the same token or they are rejected. Treat the token like a root password: long, random, never shared (see "Security Notes").
- `--bind` (optional): the address the forwarded public ports bind on, default `0.0.0.0`. For example, `--bind 127.0.0.1` keeps forwarded ports visible only on the server itself.

配置文件方式（TOML；命令行参数优先于文件）：

Config-file form (TOML; CLI flags always win over the file):

```sh
yuanqi-shenkong --config server.toml server
```

```toml
# server.toml
[server]
listen = "0.0.0.0:7000"
token = "YOUR-SECRET-TOKEN"
bind = "0.0.0.0"          # 转发公网端口绑定的地址 / address forwarded public ports bind on
```

防火墙提醒：控制端口（如 7000）要能被客户端和操作端连上；每个转发出来的公网端口也要放行。控制通道是明文 TCP（还没有 TLS），不要在没有防火墙和访问控制的情况下把控制端口直接暴露到公网——token 是唯一的门。

Firewall note: the control port (e.g. 7000) must be reachable by clients and operators, and so must every forwarded public port. The control channel is plain TCP (no TLS yet), so do not expose the control port to the open internet without a firewall and access controls — the token is the only gate.

服务端日志每行记录一个事件（客户端连接、鉴权结果、转发状态、每次操作请求）。需要更详细的信息可设置环境变量 `RUST_LOG=debug`。

The server logs one line per event (client connections, auth results, forward status, every operator request). Set `RUST_LOG=debug` for more detail.

## 客户端连接 · Client Setup

客户端跑在局域网内的机器上，主动连服务端。把本地 Web 服务（80 端口）暴露到服务端的 8080 端口：

The client runs inside the LAN and connects out to the server. To expose a local web service (port 80) on the server's port 8080:

```sh
yuanqi-shenkong client --server YOUR-SERVER:7000 --token YOUR-SECRET-TOKEN \
  --forward 8080:127.0.0.1:80
```

连上之后，访问 `http://YOUR-SERVER:8080/` 就能到达这台机器的本地 80 端口服务。

Once connected, `http://YOUR-SERVER:8080/` reaches this machine's local port-80 service.

### 转发语法 · Forward Syntax

`--forward` 的格式是 `远程端口:本地主机:本地端口`，也可以简写成 `远程端口:本地端口`（本地主机默认为 `127.0.0.1`）。`--forward` 可以重复使用，一次暴露多个服务：

The `--forward` format is `remote-port:local-host:local-port`, or the shorthand `remote-port:local-port` (local host defaults to `127.0.0.1`). `--forward` is repeatable, so several services can be exposed at once:

```sh
yuanqi-shenkong client --server YOUR-SERVER:7000 --token YOUR-SECRET-TOKEN \
  --forward 8080:127.0.0.1:80 \
  --forward 2222:127.0.0.1:22 \
  --forward 9000:LAN-HOST:9000
```

上面三条分别把服务端的 8080、2222、9000 端口转到本地 80、本地 22、局域网另一台机器（LAN-HOST）的 9000 端口。本地主机可以写局域网里其他机器的地址，不必是客户端自己。也可以不写任何 `--forward`，这时客户端只提供远程控制（shell、文件、桌面），不暴露端口。

The three lines above map the server's ports 8080, 2222, and 9000 to local port 80, local port 22, and port 9000 of another LAN machine (LAN-HOST) respectively. The local host can be another machine on the LAN, not just the client itself. You can also pass no `--forward` at all; the client then offers remote control only (shell, files, desktop) and exposes no ports.

### 名字与文件根目录 · Name and File Root

- `--name`：客户端报给操作端的名字，默认 `client`。多台客户端连同一个服务端时，给每台起个好认的名字，操作端按名字选中。
- `--file-root`：远程文件访问被限定在这个目录内，默认当前工作目录 `.`。操作端列目录、下载、上传都只能碰这个目录里面的文件，`..` 和符号链接都逃不出去（详见“操作端”一节）。

- `--name`: the name this client announces to operators, default `client`. When several clients share one server, give each a recognizable name; operators select by name.
- `--file-root`: remote file access is confined to this directory, default the working directory `.`. Listing, downloading, and uploading can only touch files inside it; `..` and symlinks cannot escape (see the "Operator" section).

### 远程桌面开关 · Desktop Switch

客户端默认不共享屏幕。想让操作端看这台机器的屏幕，启动时加 `--desktop`，可选参数：

The client does not share its screen by default. To let an operator watch this machine's screen, start it with `--desktop`; optional settings:

```sh
yuanqi-shenkong client --server YOUR-SERVER:7000 --token YOUR-SECRET-TOKEN \
  --name my-laptop --desktop
# --desktop-fps N       采集帧率 1-30（默认 5） / capture rate 1-30 fps (default 5)
# --desktop-quality N   JPEG 质量 1-100（默认 70） / JPEG quality 1-100 (default 70)
# --desktop-format F    jpeg（默认）或 png / jpeg (default) or png
```

Linux 上远程桌面需要 X11 与 libXtst（桌面系统一般自带；最小化系统可用 `apt install libxtst6`）。没有显示设备（无 X server、无 Xvfb）的机器上，客户端会拒绝桌面会话并说明原因。

On Linux, remote desktop needs X11 and libXtst (present on most desktop systems; on a minimal system, `apt install libxtst6`). On a machine with no display (no X server, no Xvfb), the client refuses the desktop session with a reason.

### 断线重连 · Auto-Reconnect

控制连接断开后，客户端会自动重连：等待时间从 1 秒起步、每次翻倍、最长 30 秒，连上后重新注册全部转发，不需要人工干预。服务端重启、网络抖动、客户端机器休眠唤醒后，隧道都会自己恢复。

If the control connection drops, the client reconnects automatically: the wait starts at 1 second, doubles each time, and caps at 30 seconds; once reconnected it re-registers all forwards. No manual intervention needed — after a server restart, a network blip, or the client machine waking from sleep, the tunnel recovers on its own.

### 配置文件 · Config File

```sh
yuanqi-shenkong --config client.toml client
```

```toml
# client.toml
[client]
server = "YOUR-SERVER:7000"
token = "YOUR-SECRET-TOKEN"
forward = ["8080:127.0.0.1:80", "2222:127.0.0.1:22"]
name = "my-laptop"        # 报给操作端的名字（默认 "client"） / announced to operators (default "client")
file_root = "/srv/files"  # 文件访问限定目录（默认 "."） / file access confined here (default ".")
desktop = true            # 是否共享屏幕（默认 false） / share the screen (default false)
desktop_fps = 5
desktop_quality = 70
desktop_format = "jpeg"
```

配置文件里有 token，不要提交到任何仓库，也不要发给别人。

The config file holds your token — never commit it to a repository and never send it to anyone.

## 操作端 · Operator Usage

操作端命令都用同一个 token 连服务端，再用 `--client` 选中一台已连接的客户端（按名字、数字 id 或对端地址；不写则默认选中第一台）。服务端地址和 token 也可以写进配置文件的 `[operator]` 段，省得每次都敲：

All operator commands connect to the server with the same token and pick a connected client with `--client` (by name, numeric id, or peer address; default: the first connected client). The server address and token can also live in the config file's `[operator]` section so you do not type them every time:

```toml
# operator.toml
[operator]
server = "YOUR-SERVER:7000"
token = "YOUR-SECRET-TOKEN"
```

```sh
yuanqi-shenkong --config operator.toml clients
yuanqi-shenkong --config operator.toml shell --client my-laptop -- echo hello
```

### 查看已连接客户端 · Listing Clients

```sh
yuanqi-shenkong clients --server YOUR-SERVER:7000 --token YOUR-SECRET-TOKEN
```

输出每台已连接客户端的 id、名字和对端地址。后面所有命令的 `--client` 都从这里挑。

This prints each connected client's id, name, and peer address. Every later `--client` value comes from this list.

### 远程执行命令 · Remote Shell

```sh
yuanqi-shenkong shell --server YOUR-SERVER:7000 --token YOUR-SECRET-TOKEN \
  --client my-laptop -- echo hello from the LAN
```

`--` 后面就是要在客户端上执行的命令。命令的 stdout 和 stderr 原样流式传回，退出码透传：命令以 3 退出，操作端进程也以 3 退出（0-255 范围内原样透传）。命令以客户端自身的权限运行——拿到 token 的人能在每台客户端上执行命令，请按 root 密码的标准保管 token。

Everything after `--` is the command to run on the client. Its stdout and stderr stream back untouched, and the exit code is passed through: if the command exits with 3, the operator process exits with 3 (codes 0-255 pass through as-is). The command runs with the client's own privileges — anyone holding the token can run commands on every client, so guard the token like a root password.

可选参数：

Options:

- `--shell`：在客户端上用哪个 shell，`auto`（默认；Unix 上是 sh，Windows 上是 cmd）、`sh`、`cmd`、`powershell`。比如在 Windows 客户端上跑 PowerShell：`--shell powershell -- Get-Process`。
- `--timeout N`：整个命令的超时秒数，默认 60。超时后命令会被杀掉，操作端收到原因说明并以退出码 1 结束。
- 输出上限：stdout+stderr 合计 10 MiB，超过后命令会被杀掉，同样以退出码 1 结束并说明原因。

- `--shell`: which shell to use on the client — `auto` (default; sh on Unix, cmd on Windows), `sh`, `cmd`, or `powershell`. For example, on a Windows client: `--shell powershell -- Get-Process`.
- `--timeout N`: timeout in seconds for the whole run, default 60. Past it, the command is killed, the operator gets a reason, and exits with code 1.
- Output cap: 10 MiB of combined stdout+stderr; past it, the command is killed, again exiting with code 1 and a reason.

### 列目录 · Listing a Directory

```sh
yuanqi-shenkong ls --server YOUR-SERVER:7000 --token YOUR-SECRET-TOKEN \
  --client my-laptop /some/dir
```

路径相对于客户端的文件根目录（`--file-root`），不写路径则列根目录本身。超出根目录的路径（比如 `../../etc`）会被客户端拒绝。

The path is relative to the client's file root (`--file-root`); omit it to list the root itself. Paths escaping the root (such as `../../etc`) are refused by the client.

### 下载文件 · Downloading a File

```sh
yuanqi-shenkong download --server YOUR-SERVER:7000 --token YOUR-SECRET-TOKEN \
  --client my-laptop remote/path/file.txt [local/path]
```

第一个参数是客户端上的远程路径（相对于文件根目录），第二个可选参数是本地保存路径，不写则用远程文件名。传输按 32 KiB 分块，单个文件上限 100 MiB，全程用大小 + SHA-256 校验；校验不过，下载到的坏文件会被删除，不会留一个看似完整实则损坏的文件。

The first argument is the remote path on the client (relative to the file root); the optional second argument is where to save it locally, defaulting to the remote file name. Transfers move in 32 KiB chunks, cap at 100 MiB per file, and are verified end to end with size + SHA-256; if verification fails, the bad download is deleted rather than left behind looking complete.

### 上传文件 · Uploading a File

```sh
yuanqi-shenkong upload --server YOUR-SERVER:7000 --token YOUR-SECRET-TOKEN \
  --client my-laptop local/file.txt [remote/path]
```

第一个参数是本地文件，第二个可选参数是客户端上的目标路径（相对于文件根目录），不写则用本地文件名。上传先落在客户端的临时文件里，只有大小和 SHA-256 都校验通过才改名落盘；目标的父目录必须已存在（不会自动建目录）；超过 10 分钟没有数据块的上传会被放弃，临时文件会被删除。同样有 100 MiB 单文件上限。

The first argument is the local file; the optional second argument is the target path on the client (relative to the file root), defaulting to the local file name. The upload lands in a temp file on the client first and is only renamed into place after size and SHA-256 check out; the target's parent directory must already exist (directories are not created for you); an upload stalled for 10 minutes without chunks is abandoned and its temp file deleted. The same 100 MiB per-file cap applies.

文件访问的边界再强调一次：列目录、下载、上传都只能碰客户端文件根目录里面的东西，路径会规范化，`..` 和符号链接都逃不出去。每次 shell 执行和文件传输都会记录在客户端日志中，服务端也会记录每次操作请求。

The file-access boundary, once more: listing, downloading, and uploading can only touch what is inside the client's file root. Paths are canonicalized, and neither `..` nor symlinks can escape. Every shell run and file transfer is logged on the client, and the server logs every operator request.

### 远程桌面（命令行）· Remote Desktop (CLI)

前提：目标客户端启动时加了 `--desktop`（没开的客户端会拒绝会话并说明原因）。命令行操作端没有实时查看窗口：每一帧都是完整画面（不做差分），按顺序存成图片文件，供核查与调试；实时查看窗口在桌面端图形界面里。

Prerequisite: the target client was started with `--desktop` (a client without it refuses the session with a reason). The CLI operator has no live viewer window: every frame is a full frame (no diffing), saved in order as image files for verification and debugging; the live viewer is in the desktop GUI.

```sh
yuanqi-shenkong desktop --server YOUR-SERVER:7000 --token YOUR-SECRET-TOKEN \
  --client my-laptop --frames 10 --out-dir ./desktop-frames
# --frames N     存 N 帧后停止（默认 10；0 = 不限帧数）
#                save N frames, then stop (default 10; 0 = no frame limit)
# --duration S   看 S 秒后停止（默认 0 = 不限时）
#                watch S seconds, then stop (default 0 = no time limit)
# --out-dir DIR  帧保存目录（默认 desktop-frames）
#                where frames land (default "desktop-frames")
# --fps N        请求帧率 1-30（默认 5） / requested fps 1-30 (default 5)
# --quality N    JPEG 质量 1-100（默认 70） / JPEG quality 1-100 (default 70)
# --format F     jpeg（默认）或 png / jpeg (default) or png
```

`--frames` 和 `--duration` 至少要有一个非零（两个都为 0 会报错）。帧文件按捕获顺序命名为 `frame-000000.jpg`、`frame-000001.jpg`……（png 格式则为 `.png`）。帧率与质量会被客户端钳制进合理范围（帧率 1-30，质量 1-100）；单帧超过 16 MiB 会被跳过，而不是拆断连接。PNG 是无损的但帧很大，大屏幕建议用 JPEG。

At least one of `--frames` / `--duration` must be non-zero (both zero is an error). Frame files are named `frame-000000.jpg`, `frame-000001.jpg`, ... in capture order (`.png` for PNG). FPS and quality are clamped by the client into sane ranges (fps 1-30, quality 1-100); a frame over 16 MiB is skipped instead of breaking the connection. PNG is lossless but frames are large; prefer JPEG for big screens.

发输入事件用 `--input`（可重复，按顺序执行；第一帧到达后才发送）：

Send input events with `--input` (repeatable, executed in order, sent after the first frame arrives):

```sh
yuanqi-shenkong desktop --server YOUR-SERVER:7000 --token YOUR-SECRET-TOKEN \
  --client my-laptop --frames 10 \
  --input move:100,200 --input click:100,200 --input key:Return
```

- `move:x,y`——把指针移到屏幕坐标 (x, y)。
- `click:x,y`——移动到 (x, y) 并按下、松开左键。
- `key:Name`——按下并松开一个键。键名可用 Return、Escape、Tab、space、BackSpace、Delete、Left/Right/Up/Down、F1-F12、Shift_L、Control_L、Alt_L，或单个字符。Linux 上是 X11 keysym，Windows 上是虚拟键码。

- `move:x,y` — move the pointer to screen coordinates (x, y).
- `click:x,y` — move to (x, y), press and release the left button.
- `key:Name` — press and release a key. Names: Return, Escape, Tab, space, BackSpace, Delete, Left/Right/Up/Down, F1-F12, Shift_L, Control_L, Alt_L, or a single character. Keys are X11 keysyms on Linux and virtual-key codes on Windows.

输入坐标按客户端最后一次采集到的屏幕尺寸校验，超出屏幕的输入会被丢弃（不做钳制，不执行）。

Input coordinates are validated against the screen size the client last captured; out-of-range input is dropped (never clamped, never executed).

## 桌面端图形界面 · Desktop GUI

图形界面程序叫 `yuanqi-gui`，Linux 和 Windows 包里都有（见“拿到软件”）。它提供与命令行相同的能力——隧道客户端、远程 shell、文件浏览、远程桌面查看——不用记命令。双击或在终端运行即可：

The GUI program is `yuanqi-gui`, included in both the Linux and Windows packages (see "Getting the Software"). It offers the same capabilities as the CLI — tunnel client, remote shell, file browsing, remote desktop viewing — without memorizing commands. Double-click it or run it from a terminal:

```sh
./yuanqi-gui
```

### 连接与选中客户端 · Connecting and Selecting a Client

1. 在顶部填 Server（`host:port`，如 `YOUR-SERVER:7000`）和 Token，点 **Connect as operator** 连上服务端。
2. 左侧 **Clients** 列表会显示当前已连接的客户端，点一个选中它，后面的 Shell / Files / Desktop 都作用在选中的这台上。
3. **Start client** 把本机也作为客户端连上去：按 Forwards 列表转发端口（格式与命令行 `--forward` 相同），可选分享本机屏幕。这样同一台机器既能当操作端看别人，也能被别人连。

1. At the top, enter the Server (`host:port`, e.g. `YOUR-SERVER:7000`) and Token, then click **Connect as operator**.
2. The **Clients** list on the left shows the currently connected clients; click one to select it. Shell / Files / Desktop then act on the selected machine.
3. **Start client** also connects this machine as a tunnel client: it forwards the ports in the Forwards list (same format as the CLI `--forward`) and can optionally share this machine's screen. One machine can thus operate others and be operated at the same time.

### 三个标签页 · The Three Tabs

- **Shell**：输入命令，在选中客户端上执行，输出和退出码直接显示在窗口里。
- **Files**：浏览选中客户端的文件（相对它的文件根目录），可以下载到本机、把本机文件上传上去。上传下载同样做大小 + SHA-256 全程校验，失败会删掉未完成的文件。
- **Desktop**：实时看选中客户端的屏幕。点一下画面获得焦点后，鼠标点击和打字会发给远端。远端客户端必须用 `--desktop` 启动才分享屏幕；没开的会拒绝并说明原因。帧为 JPEG/PNG 全帧，默认 5 fps；大屏幕 PNG 帧可能很大，建议 JPEG。

- **Shell**: type a command, run it on the selected client, and see the output and exit code right in the window.
- **Files**: browse the selected client's files (relative to its file root), download them here, or upload local files. Uploads and downloads are verified end to end (size + SHA-256); a failed transfer deletes the partial file.
- **Desktop**: watch the selected client's screen live. Click the picture to focus it, then mouse clicks and typing are sent to the remote machine. The remote client must have been started with `--desktop` to share; one without it refuses with a reason. Frames are full-frame JPEG/PNG at 5 fps by default; PNG frames of a big screen can be large, so prefer JPEG.

### 设置文件 · Settings File

图形界面的设置存在操作系统配置目录的 `yuanqi-shenkong/gui.toml` 里，你改设置时程序会自己写这个文件；文件包含 token，权限为仅本人可读：

GUI settings live in `yuanqi-shenkong/gui.toml` under the OS config directory. The app writes this file itself when you change settings; it holds your token and is written owner-only:

- Linux：`~/.config/yuanqi-shenkong/gui.toml`
- Windows：`%APPDATA%\yuanqi-shenkong\gui.toml`

```toml
server = "YOUR-SERVER:7000"
token = "YOUR-SECRET-TOKEN"
client_name = "gui-client"
file_root = "."
forwards = ["8080:127.0.0.1:80"]
desktop_enabled = false
desktop_fps = 5
desktop_quality = 70
desktop_format = "jpeg"
shell = "auto"
```

仓库里 `gui/config.example.toml` 是占位示例，照着填自己的值；真实文件不要提交到任何仓库。

The repository's `gui/config.example.toml` is a placeholder example — fill in your own values, and never commit the real file.

中文字体说明：程序启动时从系统加载 Noto Sans CJK（Linux 常见路径），找不到时中文标签显示为空白框，但功能不受影响。

Chinese text note: the app loads Noto Sans CJK from the system at startup; if none is found, Chinese labels show as boxes but everything still works.

## 安卓应用 · Android App

安卓应用的源代码在仓库的 `android/` 目录里，目前还没有发布的 APK，也还没有在真机上运行过。这一节写的是应用本身的用法；等 APK 出来后，装上就能照着用。

The Android app source lives in the repository's `android/` directory. No APK has been published yet and it has not run on a real device yet. This section documents how the app itself is used; once an APK exists, install it and follow along.

应用有五个标签页。所有页面共用同一套连接信息：服务端地址（`host:port`）和 token，在 Connect 页填写。

The app has five tabs. All of them share the same connection details — server address (`host:port`) and token — entered on the Connect tab.

- **Connect**：把这台手机作为隧道客户端。填服务端地址、token、客户端名字、转发列表（`远程端口:本地主机:本地端口`，一行一条），点 Connect 连接、Disconnect 断开；下方有实时状态日志。连上后，服务端上的转发端口就能到达转发列表里写的本地服务。
- **Clients**：列出当前连在服务端上的客户端，点一台选中它，作为 Shell / Files / Desktop 的目标。
- **Shell**：在选中客户端上执行命令，可选 shell（`auto` / `sh` / `cmd` / `powershell`），stdout/stderr 流式显示，带退出码。
- **Files**：列选中客户端某个目录（相对它的文件根目录），下载文件（大小 + SHA-256 校验，不对就删掉半成品），用系统文件选择器挑文件上传。
- **Desktop**：看选中客户端的屏幕（对方须用 `--desktop` 启动）。全帧 JPEG/PNG，按请求的帧率和质量传；点一下 = 左键点击，拖动 = 移动指针，输入框打字发送按键。键位映射有开关：Linux 远端用 X11 keysym，Windows 远端用虚拟键码，按远端系统选。

- **Connect**: this phone as a tunnel client. Enter the server address, token, client name, and forwards (`remote-port:local-host:local-port`, one per line); tap Connect / Disconnect; a live status log shows below. Once connected, the server's forwarded ports reach the local services named in the forwards list.
- **Clients**: list the clients currently connected to the server; tap one to select it as the target for Shell / Files / Desktop.
- **Shell**: run a command on the selected client, with shell choice (`auto` / `sh` / `cmd` / `powershell`), streamed stdout/stderr, and the exit code.
- **Files**: list a directory on the selected client (relative to its file root), download files (size + SHA-256 verified, partial file deleted on mismatch), and upload files picked with the system file picker.
- **Desktop**: watch the selected client's screen (it must have been started with `--desktop`). Full JPEG/PNG frames at the requested fps/quality; tap = left click, drag = move pointer, the type box sends key presses. A key-map toggle switches between X11 keysyms (Linux remote) and Windows virtual-key codes — pick the one matching the remote system.

### 安卓权限 · Android Permissions

这个应用**只需要一个权限：网络**（`android.permission.INTERNET`）。这是安卓的普通权限，安装时就自动授予，不会弹框问你，也不用去系统设置里手动打开。它是必需的，因为应用做的所有事——隧道客户端、远程 shell、文件传输、看远程桌面——都是通过一条 TCP 连接连到服务端完成的，没有网络权限就什么都连不上。

除此之外，应用**不申请任何敏感权限**：没有无障碍服务、没有屏幕录制/截图、没有存储/文件访问、没有相机、没有麦克风、没有定位、没有通讯录、没有悬浮窗（在其他应用上层显示）、没有通知、没有前台服务。也就是说，它看不到也控制不了你手机自己的屏幕；它只能连接你填的服务端，去看和操作那台已经同意共享的电脑。

两个实际使用中的提醒：

- 如果手机上装了防火墙、VPN 或省流量工具，并且它能按应用限制联网，要把这个应用放行，允许它访问网络，否则连不上服务端。
- 应用没有前台服务，安卓系统或各家 ROM 的省电策略可能会在后台把它暂停或杀掉，隧道连接就会断开。想让手机作为隧道客户端一直连着，就把应用保持在前台；如果你的系统允许，也可以在系统设置里给这个应用关闭电池优化、允许后台活动。具体设置位置和效果因 ROM 而异。

This app **needs exactly one permission: Internet access** (`android.permission.INTERNET`). It is a normal Android permission, granted automatically at install time — there is no prompt to accept and nothing to switch on manually in Settings. It is required because everything the app does — tunnel client, remote shell, file transfer, desktop viewing — rides one TCP connection to the server; without network access it cannot connect at all.

Beyond that, the app **requests no sensitive permissions at all**: no accessibility service, no screen capture/recording, no storage/files access, no camera, no microphone, no location, no contacts, no overlay (draw over other apps), no notifications, and no foreground service. In other words, it cannot see or control your phone's own screen; it can only connect to the server you enter and view or operate a computer that has agreed to share.

Two practical notes:

- If a firewall, VPN, or data-saver on the phone can restrict networking per app, allow this app network access, or it will not be able to reach the server.
- The app has no foreground service, so Android's or your ROM's battery optimization may pause or kill it in the background, dropping the tunnel connection. To keep the phone connected as a tunnel client, keep the app in the foreground; if your system allows it, you can also exempt the app from battery optimization / allow background activity in system Settings. Where that setting lives and how well it works varies by ROM.

## 安全说明 · Security Notes

- **远程 shell 权限很大：拿到 token 的人可以在每一台已连接的客户端上执行命令、移动文件、（在对方开启共享时）看屏幕。**把 token 当 root 密码对待：够长、随机、不分享、不提交到仓库、泄露就立刻轮换（服务端和所有客户端、操作端一起换新 token 并重启）。
- 控制通道是明文 TCP，还没有 TLS。不要在没有防火墙和访问控制的情况下把控制端口暴露到公网；把服务端放在你自己的访问控制之后。token 是共享密钥，不是加密——能截获流量的人能看到内容。
- 文件访问限定在客户端的文件根目录内，但 shell 以客户端自身的权限运行。只把客户端连接到你信任的服务端，只把 token 交给信任这台机器的人。文件根目录也别指到整个磁盘，够用就行。
- 远程桌面必须由客户端显式开启（`--desktop` 或图形界面里勾选分享）。没开的客户端会拒绝会话，token 持有者看不到没同意共享的屏幕。
- 配置文件里有 token，不要提交、不要发给别人；图形界面的设置文件已设为仅本人可读，命令行配置文件请自己保管好权限。
- 服务端记录每次操作请求，客户端记录每次 shell 执行和文件传输。出了事，先看日志。

- **Remote shell is powerful: anyone holding the token can run commands, move files, and (where sharing is enabled) watch the screen on every connected client.** Treat the token like a root password: long, random, never shared, never committed, and rotated immediately if it leaks (change it on the server and every client/operator, then restart).
- The control channel is plain TCP; there is no TLS yet. Do not expose the control port to the open internet without a firewall and access controls; put the server behind your own access controls. The token is a shared secret, not encryption — anyone who can capture the traffic can read it.
- File access is confined to the client's file root, but the shell runs with the client's own privileges. Only connect a client to a server you trust, and only hand the token to people you trust with that machine. Do not point the file root at a whole disk; keep it as small as the job allows.
- Remote desktop must be explicitly enabled on the client (`--desktop`, or the share option in the GUI). A client without it refuses the session, so a token holder cannot watch a screen the owner never agreed to share.
- Config files hold your token: never commit them, never send them to anyone. The GUI settings file is written owner-only; look after the permissions of CLI config files yourself.
- The server logs every operator request and the client logs every shell run and file transfer. When something looks wrong, read the logs first.

## 故障排查 · Troubleshooting / FAQ

**连接被拒绝 / 鉴权失败。**多半是 token 不一致：服务端、客户端、操作端三处的 token 必须完全相同（注意别多空格）。也检查服务端地址和端口写对没有、控制端口在防火墙里放行没有。

**Connection refused / auth failure.** Usually a token mismatch: server, client, and operator must all carry the exact same token (watch for stray spaces). Also check the server address and port, and that the control port is open in the firewall.

**转发端口起不来。**远程端口在服务端上已被占用（别的程序，或另一台客户端先注册了同一个端口）。换一个远程端口再试；客户端日志里会写明哪条转发失败、为什么。

**A forward will not start.** The remote port is already taken on the server (another program, or another client registered it first). Pick a different remote port; the client log says which forward failed and why.

**`clients` 里看不到某台客户端。**那台客户端没连上：看它的日志——是连不上服务端、token 被拒，还是进程根本没在跑。客户端断线会自动重连（1 秒起步、翻倍、最长 30 秒），网络恢复后会自己回来并重新注册转发。

**A client is missing from `clients`.** That client is not connected: check its log — cannot reach the server, token rejected, or the process is not running at all. The client reconnects automatically (1 second, doubling, 30-second cap) and re-registers its forwards when the network returns.

**文件路径被拒绝。**路径逃出了客户端的文件根目录（`..`、绝对路径、符号链接指向根外都会被拒），或上传目标的父目录不存在。把文件放进文件根目录内再操作；需要更大范围时，在客户端启动时用 `--file-root` 指定目录。

**A file path is refused.** The path escapes the client's file root (`..`, absolute paths, and symlinks pointing outside are all refused), or the upload target's parent directory does not exist. Work inside the file root; for a wider area, start the client with `--file-root` pointing at the directory you mean to share.

**命令跑一半被杀 / 退出码 1。**超过了超时（默认 60 秒，用 `--timeout` 加大）或输出上限（stdout+stderr 合计 10 MiB）。长命令先想清楚要跑多久；输出很多的命令先在远端把结果写进文件，再用 `download` 拿回来。

**A command is killed midway / exit code 1.** It passed the timeout (60 seconds by default; raise it with `--timeout`) or the output cap (10 MiB combined stdout+stderr). Think about how long a long command needs; for chatty commands, write the result to a file on the remote side and fetch it with `download`.

**远程桌面连不上 / 被拒绝。**先确认目标客户端启动时加了 `--desktop`；Linux 客户端还要有 X11 显示和 libXtst，没有显示设备的机器会拒绝并说明原因。帧率、质量超出范围会被钳制，不会报错。

**Remote desktop will not connect / is refused.** First confirm the target client was started with `--desktop`; a Linux client also needs an X11 display and libXtst, and a machine with no display refuses with a reason. Out-of-range fps/quality values are clamped, not errors.

**连接老是断。**先看是网络问题还是进程问题：客户端日志会记录每次断开和重连。服务端重启后客户端会自动重连；如果一直重连不上，检查服务端还在不在、控制端口通不通、token 有没有被改过。

**The connection keeps dropping.** Work out whether it is the network or a process: the client log records every drop and reconnect. After a server restart the client reconnects on its own; if it never gets back, check that the server is still up, the control port is reachable, and the token has not been changed.

## 已知限制 · Known Limitations

以下限制如实说明，不掩盖：

The limitations below are stated plainly:

- **控制通道没有 TLS。**明文 TCP，token 是共享密钥而非加密。TLS 在计划中，尚未实现。
- **Windows 二进制只交叉编译、未实机运行。**CLI 和 GUI 都已编出（PE32+），但没有在真实 Windows 上跑过；Windows 远程桌面路径（GDI 抓屏、SendInput 注入）只编译未执行。
- **macOS 未构建。**交叉编译需要 macOS SDK / osxcross，尚未做。
- **安卓 APK 未发布、未真机验证。**应用源代码在 `android/` 里，界面与协议实现齐全，但还没有打包成 APK，也没有在真机或模拟器上运行过；安卓核心与 Rust 服务端的联调曾出现连接超时，原因未定位。
- **图形界面两处未验证。**Desktop 页的键盘输入修过一个焦点 bug，但复测没有拿到确证；Files 页的上传文件选择框在某些环境下可能不弹出（下载也偶有失败）。上传/下载的后端校验逻辑本身是实现的。
- **远程桌面是全帧传输。**不做差分编码，大屏幕、高帧率时带宽占用明显；帧率默认 5 fps 就是为此。慢速或丢包链路下没有专门优化。
- **命令行桌面没有实时窗口。**帧存成图片文件；实时查看用图形界面。
- **单文件 100 MiB 上限，shell 输出 10 MiB 上限、默认 60 秒超时。**超了会被杀掉并说明原因；大文件、长命令请拆分或调参。
- **嵌套 shell 的退出码有个小坑。**`shell -- sh -c "exit 3"` 这种嵌套写法会报退出码 0（操作端把参数用空格拼起来）；直接写 `shell -- exit 3` 则正确报 3。

- **No TLS on the control channel.** Plain TCP; the token is a shared secret, not encryption. TLS is planned, not implemented.
- **Windows binaries are cross-compiled only, never run on real Windows.** Both CLI and GUI are built (PE32+), but neither has run on a real Windows machine; the Windows desktop path (GDI capture, SendInput injection) is compiled but never executed.
- **macOS is not built.** Cross-building needs a macOS SDK / osxcross; not done yet.
- **No Android APK published, no on-device verification.** The app source is in `android/` with UI and protocol implemented, but it has not been packaged into an APK nor run on a real device or emulator; an earlier Kotlin-to-Rust-server interop test hit a connection timeout whose cause was not located.
- **Two GUI flows are unverified.** Keyboard input into the Desktop tab had a focus bug fixed, but the retest produced no positive evidence; the Files tab upload file-picker may not pop up in some environments (downloads also failed occasionally). The verified-transfer backend itself is implemented.
- **Remote desktop sends full frames.** No diff encoding, so big screens at high fps use noticeable bandwidth; the 5 fps default exists for this reason. Slow or lossy links have no special handling.
- **The CLI desktop has no live window.** Frames are saved as image files; use the GUI for live viewing.
- **100 MiB per-file cap; shell output cap 10 MiB, 60-second default timeout.** Past either, the run is killed with a reason; split big files and long commands, or tune the parameters.
- **A small exit-code quirk with nested shells.** `shell -- sh -c "exit 3"` reports exit code 0 (the operator joins arguments with spaces); the direct form `shell -- exit 3` correctly reports 3.

## 许可证 · License

MIT OR Apache-2.0.
