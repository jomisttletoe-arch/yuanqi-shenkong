# 元启深空 (Yuanqi Shenkong)

一个用 Rust 从零编写的自包含内网穿透（隧道）与远程控制工具。单个二进制文件，不依赖 Cloudflare，不依赖任何第三方隧道服务，不依赖任何已有的穿透程序。

A self-contained intranet penetration (tunnel) and remote control tool, written from scratch in Rust. One binary, no Cloudflare, no third-party tunnel service, no dependency on any existing tunnel program.

> 由元启深空团队自研。第一阶段是穿透；第二阶段是远程控制（远程 shell + 文件访问），已完成；第三阶段是远程桌面。

> Self-developed by the 元启深空 team. The tunnel is phase 1; remote control (remote shell + file access) is phase 2, done; remote desktop is phase 3.

## 工作原理 · How It Works

- **服务端**运行在有公网地址的机器上，监听客户端的控制连接，并对外开放转发端口。
- **客户端**运行在局域网内的机器上，与服务端保持一条持久控制连接，并注册自己的端口转发。
- 到达公网转发端口的每个连接，都会以编号流的形式复用在所属客户端的控制连接上；客户端拨通本地服务，双向转发字节。
- 客户端与服务端共享一个密钥 token，token 不对的客户端会被服务端拒绝。控制连接断开后，客户端会按退避策略重连并重新注册转发。
- **远程控制**走同一条控制连接：操作端（`shell` / `clients` / `ls` / `download` / `upload`）用同一个 token 连接服务端，按名称、id 或对端地址选中一台已连接的客户端，服务端把请求路由给该客户端并把应答传回。见下文。

- **Server** runs on a machine with a public address. It listens for client control connections and exposes forwarded ports.
- **Client** runs on a machine inside a LAN. It opens one persistent control connection to the server and registers its port forwards.
- Every connection that arrives on a public forwarded port is multiplexed over the owning client's control connection as a numbered stream; the client dials the local service and pipes bytes both ways.
- Client and server share a secret token. The server rejects any client with the wrong token. If the control connection drops, the client reconnects with backoff and re-registers its forwards.
- **Remote control** rides the same control connection: an operator (`shell` / `clients` / `ls` / `download` / `upload`) connects to the server with the same token, picks a connected client by name, id, or peer address, and the server routes the request to that client and relays the answer back. See below.

## 快速开始 · Quick Start

构建：

Build:

```sh
cargo build --release
# binary: target/release/yuanqi-shenkong
```

在公网机器上运行服务端：

Run a server (public machine):

```sh
yuanqi-shenkong server --listen 0.0.0.0:7000 --token YOUR-SECRET-TOKEN
```

在局域网内的机器上运行客户端，把本地 Web 服务暴露出去：

Run a client (machine inside the LAN) to expose a local web service:

```sh
yuanqi-shenkong client --server YOUR-SERVER:7000 --token YOUR-SECRET-TOKEN \
  --forward 8080:127.0.0.1:80
```

现在访问 `http://YOUR-SERVER:8080/` 就能到达本地 80 端口的服务。`--forward` 可以重复使用：`remote-port:local-host:local-port`（或 `remote-port:local-port`，本地主机默认为 127.0.0.1）。

Now `http://YOUR-SERVER:8080/` reaches the local service on port 80. `--forward` is repeatable: `remote-port:local-host:local-port` (or `remote-port:local-port`, which forwards to 127.0.0.1).

配置文件（可选，TOML 格式；命令行参数优先）：

Config file (optional, TOML; CLI flags always win):

```sh
yuanqi-shenkong --config server.toml server
yuanqi-shenkong --config client.toml client
yuanqi-shenkong --config operator.toml shell -- echo hello
```

```toml
# server.toml
[server]
listen = "0.0.0.0:7000"
token = "YOUR-SECRET-TOKEN"
bind = "0.0.0.0"          # address forwarded public ports bind on

# client.toml
[client]
server = "YOUR-SERVER:7000"
token = "YOUR-SECRET-TOKEN"
forward = ["8080:127.0.0.1:80", "2222:127.0.0.1:22"]
name = "my-laptop"        # announced to operators (default "client")
file_root = "/srv/files"  # remote file access is confined here (default ".")

# operator.toml
[operator]
server = "YOUR-SERVER:7000"
token = "YOUR-SECRET-TOKEN"
```

日志每行记录一个事件（连接建立/关闭、鉴权、转发状态）。需要更详细的信息可设置 `RUST_LOG=debug`。

Logs are one line per event (connection open/close, auth, forward status). Set `RUST_LOG=debug` for more detail.

## 远程控制（第二阶段）· Remote Control (Phase 2)

所有操作命令都用同一个 token 与服务端通信，并用 `--client` 选中客户端（名称、数字 id 或对端地址；默认选中第一台已连接的客户端）。`clients` 命令可以查看当前已连接的客户端。

All operator commands talk to the server with the same token and pick a client with `--client` (name, numeric id, or peer address; default: the first connected client). `clients` shows who is connected.

```sh
# Who is connected? / 当前连接了哪些客户端？
yuanqi-shenkong clients --server YOUR-SERVER:7000 --token YOUR-SECRET-TOKEN

# Run a command on a client; its stdout/stderr stream back untouched.
# The exit code is passed through (timeout/kill => exit 1).
# 在客户端上执行命令，stdout/stderr 原样传回，退出码透传（超时/被杀 => 退出码 1）。
yuanqi-shenkong shell --server YOUR-SERVER:7000 --token YOUR-SECRET-TOKEN \
  --client my-laptop -- echo hello from the LAN
yuanqi-shenkong shell --server YOUR-SERVER:7000 --token YOUR-SECRET-TOKEN \
  --client my-laptop --shell powershell -- Get-Process | Select-Object -First 5
# --shell: auto (default; sh on Unix, cmd on Windows), sh, cmd, powershell
# --timeout N: kill the command after N seconds (default 60)
# --timeout N：N 秒后杀掉命令（默认 60）

# List a directory on the client (relative to its file root)
# 列出客户端上的目录（相对于其文件根目录）
yuanqi-shenkong ls --server YOUR-SERVER:7000 --token YOUR-SECRET-TOKEN \
  --client my-laptop /some/dir

# Download a file (verified with size + SHA-256; a bad transfer is deleted)
# 下载文件（按大小 + SHA-256 校验，传坏了就删除）
yuanqi-shenkong download --server YOUR-SERVER:7000 --token YOUR-SECRET-TOKEN \
  --client my-laptop remote/path/file.txt [local/path]

# Upload a file (verified on the client before it lands)
# 上传文件（在客户端校验通过后才落盘）
yuanqi-shenkong upload --server YOUR-SERVER:7000 --token YOUR-SECRET-TOKEN \
  --client my-laptop local/file.txt [remote/path]
```

以下限制均由客户端强制执行：

Limits, all enforced on the client:

- Shell 执行：默认 60 秒超时（用 `--timeout` 修改），stdout+stderr 合计上限 10 MiB；超过任一上限，命令会被杀掉，操作端收到退出码 -1 和原因说明。
- 文件传输：单个文件上限 100 MiB，32 KiB 分块，全程 SHA-256 校验。上传先落在临时文件，只有大小和哈希都校验通过才改名落盘；超过 10 分钟没有数据块的上传会被放弃并删除临时文件。
- 文件访问限定在客户端的文件根目录（`--file-root`，默认当前工作目录）。路径会规范化并必须留在根目录内——`..` 和符号链接都逃不出去。上传目标的父目录必须已存在。
- 每次 shell 执行和文件传输都会记录在客户端日志中。

- Shell runs: 60-second timeout by default (`--timeout` to change), 10 MiB combined stdout+stderr cap — past either, the command is killed and the operator gets exit code -1 with a reason.
- File transfers: 100 MiB max per file, 32 KiB chunks, SHA-256 verified end to end. Uploads land in a temp file first and are only renamed into place after size + hash check out; a stalled upload is abandoned after 10 minutes without chunks and its temp file deleted.
- File access is confined to the client's file root (`--file-root`, default the working directory). Paths are canonicalized and must stay inside the root — `..` and symlinks cannot escape it. The parent directory of an upload target must already exist.
- Every shell run and file transfer is logged on the client.

## 跨平台 · Cross-Platform

| 平台 Platform | 状态 Status |
| ------------- | ----------- |
| Linux x86_64 | 已构建并通过端到端测试 / built and end-to-end tested |
| Windows x86_64 | 交叉编译目标（`x86_64-pc-windows-gnu`，MinGW 链接器）/ cross-compile target (`x86_64-pc-windows-gnu`, MinGW linker) |
| macOS | 计划中（交叉编译需要 macOS SDK / osxcross）/ planned (needs macOS SDK / osxcross for cross builds) |
| Android (aarch64) | 计划中（需要 Android NDK）/ planned (needs Android NDK) |

## 协议 · Protocol

控制通道传输长度前缀帧（`u32` 大端长度、`u8` 类型、载荷）。帧类型按区间分配，新消息类型不会冲突；收到不认识的类型时，端点会保留该帧并忽略，而不是断开连接。

The control channel carries length-prefixed frames (`u32 BE length`, `u8 type`, payload). Frame types are allocated in ranges so new message kinds never collide, and an endpoint that receives a type it does not know keeps the frame and ignores it instead of dropping the connection:

| 区间 Range | 用途 Purpose | 阶段 Phase |
| ---------- | ------------ | ---------- |
| `0x01-0x0F` | 隧道 + 鉴权 + hello / tunnel + auth + hello | 1 |
| `0x10-0x1F` | 远程 shell / remote shell | 2 |
| `0x20-0x2F` | 文件访问（列目录 / 上传 / 下载）/ file access (list / upload / download) | 2 |
| `0x30-0x3F` | 远程桌面（屏幕、键盘、鼠标）/ remote desktop (screen, keyboard, mouse) | 3 |
| `0xF0-0xFF` | 保留 / reserved | — |

## 路线图 · Roadmap

- **第一阶段（已完成）：**TCP 端口转发、token 鉴权、自动重连、多转发、并发连接。
- **第二阶段（已完成）：**远程 shell（Windows：cmd / PowerShell；Linux / macOS：sh）与文件访问（列目录 / 下载 / 上传），走同一条控制连接，带超时、输出上限、SHA-256 校验和受限文件根目录。
- **第三阶段（以后再做）：**远程桌面——看屏幕加键盘鼠标。

- **Phase 1 (done):** TCP port forwarding, token auth, auto-reconnect, multiple forwards, concurrent connections.
- **Phase 2 (done):** remote shell (Windows: cmd / PowerShell; Linux / macOS: sh) and file access (list / download / upload) over the same control channel, with timeouts, output caps, SHA-256 verification, and a confined file root.
- **Phase 3 (later):** remote desktop — screen viewing plus keyboard and mouse.

## 安全说明 · Security Notes

- **远程 shell 权限很大：拿到 token 的人可以在每一台已连接的客户端上执行命令、移动文件。**把 token 当 root 密码对待：够长、随机、不分享、不提交、泄露就轮换。服务端会记录每次操作请求。
- 控制通道是明文 TCP。不要在没有防火墙的情况下把控制端口暴露到公网；把服务端放在你自己的访问控制之后，并使用足够长、随机的 token。
- 控制通道的 TLS 还在计划中；在此之前，请把 token 当作共享密钥，而不是加密。
- 绝不要把真实的 token、密钥或服务器地址提交到本仓库。放在本地配置文件中（见 `.gitignore`）或用命令行参数传入。
- 文件访问限定在客户端的文件根目录内，但 shell 以客户端自身的权限运行——只把客户端连接到你信任的服务端，只把 token 交给信任这台机器的人。

- **Remote shell is powerful: anyone holding the token can run commands and move files on every connected client.** Treat the token like a root password: long, random, never shared, never committed, rotated when it leaks. The server logs every operator request.
- The control channel is plain TCP. Do not expose the control port to the open internet without a firewall; put the server behind your own access controls, and use a long random token.
- TLS on the control channel is planned; until then, treat the token as a shared secret, not as encryption.
- Never commit a real token, key, or server address to this repository. Keep them in a local config file (see `.gitignore`) or pass them as CLI flags.
- File access is confined to the client's file root, but the shell runs with the client's own privileges — only connect a client to a server you trust, and only hand the token to people you trust with that machine.

## 许可证 · License

MIT OR Apache-2.0.
