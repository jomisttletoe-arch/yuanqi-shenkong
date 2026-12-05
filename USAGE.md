# 元启深空使用说明 · Yuanqi Shenkong Usage Guide

由元启深空自研，出自微信公众号「元启深空」。本文档是详细使用说明：从拿到软件、搭服务端、连客户端，到远程 shell、文件传输、远程桌面、桌面端图形界面和安卓应用，每一步都写清楚。没看过这个工具的人，照着本文就能用起来。

Developed in-house by Yuanqi Shenkong, from the WeChat Official Account 元启深空. This is the detailed usage guide: getting the software, setting up the server, connecting a client, remote shell, file transfer, remote desktop, the desktop GUI, and the Android app — every step spelled out. If you have never seen this tool, this guide alone is enough to get going.

## 这是什么 · What This Tool Is

元启深空是一个自包含的内网穿透（隧道）与远程控制工具，用 Rust 从零编写。单个二进制文件，不依赖 Cloudflare，不依赖任何第三方隧道服务，不依赖任何已有的穿透程序。一共三个角色：

- **服务端（server）**运行在一台有公网地址的机器上。它监听客户端的控制连接，并对外开放转发端口。
- **客户端（client）**运行在局域网内的机器上（家里电脑、公司内网机器、没有公网 IP 的设备）。它主动向服务端发起一条持久的控制连接，并注册自己要暴露的端口转发。
- **操作端（operator）**是你自己用的命令行或图形界面。它用操作端 token 连上服务端，选中一台已连接的客户端，就能在这台客户端上跑命令、传文件、看屏幕（前提是那台客户端开启了对应功能）。

默认所有流量都走客户端与服务端之间那一条控制连接：到达公网转发端口的每个连接，都会以编号流的形式复用在这条连接上，客户端拨通本地服务后双向转发字节。远程控制（shell、文件、桌面、剪贴板）默认也走同一条连接，服务端只负责把请求路由给选中的客户端、把应答传回。唯一例外是P2P直连：操作端与客户端两端都显式开启时，远程控制帧可以改走加密UDP直连，失败自动回退中继；公网访客触发的TCP/UDP/域名转发始终走中继。

凭证有两种模式，这是用之前先要弄清的一件事：

- **单 token 模式（最省事，默认路径）**：服务端只配 `--token` 一个 token，客户端和操作端通用，角色由连接类型区分。服务端启动时打印一条**连接码**（`yq1.…`），服务器地址、TLS 指纹、token 全在这一串里；客户端、操作端、图形界面、安卓都只填这一串就能连。代价：拿到这条 token/连接码的人同时具备客户端和操作端权限，能操作所有在线客户端（客户端开启的 shell/文件/桌面）。服务端启动时会大声警告。连接码含 token，按密码保管。
- **双 token 高级模式**：再配 `--operator-token`，客户端 token 与操作端 token 分开（必须不同，相同服务端拒绝启动）。角色严格由出示的是哪个 token 决定：拿客户端 token 以操作端身份连接会被拒绝，反之亦然。启动时分别打印客户端连接码和操作端连接码。
- 只做端口转发、谁都不许远程控制：服务端加 `--no-operator`，所有操作端连接一律拒绝（哪怕单 token 模式）。
- 所有 token 都至少 32 个字符；空的或太短的，程序在启动时直接拒绝运行并说明原因。不用自己想密码：服务端不给 `--token` 会自动随机生成 32 位并保存，桌面 GUI/安卓首次打开也会自动生成，高级设置里有「随机生成/重新随机」和「复制」按钮。
- 客户端的远程 shell、文件访问、远程桌面默认全部关闭，分别用 `--enable-shell`、`--enable-files`、`--desktop` 在客户端启动时显式开启。没开启的功能被请求时，客户端立即明确拒绝并说明原因，操作端不会干等。
- **所有控制连接都走 TLS 1.2/1.3**（客户端↔服务端、操作端↔服务端；支持时协商 ALPN `yuanqi-shenkong/2`，旧端用 `/1`），默认开启，没有明文模式、没有明文回退。**这是破坏性变更**：旧版明文端连不上新版服务端，新版端也连不上旧版明文服务端，升级必须所有端一起升。服务端身份靠证书指纹固定（pinning）或 CA 校验确认，token 仍然必填。还可可选开启双向 TLS（mTLS，默认关），让每台客户端/操作端再出示一张客户端证书作为第二重身份。完整流程见下文「TLS 与首次连接」。

Yuanqi Shenkong is a self-contained intranet penetration (tunnel) and remote control tool, written from scratch in Rust. One binary, no Cloudflare, no third-party tunnel service, no dependency on any existing tunnel program. There are three roles:

- **Server** runs on a machine with a public address. It listens for client control connections and exposes forwarded ports.
- **Client** runs on a machine inside a LAN (a home computer, an office machine, anything without a public IP). It opens one persistent control connection out to the server and registers its port forwards.
- **Operator** is the command line or GUI you use yourself. It connects to the server with the operator token, picks a connected client, and can then run commands, move files, and watch the screen on that client (provided that client has the matching feature enabled).

By default everything rides the one control connection between client and server: every connection that arrives on a public forwarded port is multiplexed over it as a numbered stream, and the client dials the local service and pipes bytes both ways. Remote control (shell, files, desktop, clipboard) also rides that connection by default; the server only routes requests to the chosen client and relays answers back. The one exception is a P2P direct link: when both the operator and client ends explicitly enable it, remote-control frames may move to an encrypted UDP direct channel, with automatic relay fallback on failure. Public TCP/UDP/domain forwarding triggered by outside visitors always stays on the relay.

Credentials come in two modes, and this is the first thing to get straight:

- **Single-token mode (the easy path, the default)**: configure only `--token` on the server; the same token works for clients and operators, the role decided by the connection type. At startup the server prints one **connection code** (`yq1.…`) carrying the server address, TLS fingerprint, and token; clients, operators, the GUI, and Android all connect by filling in that one string. The cost: whoever holds the token/code has both client and operator privileges and can operate every connected client (whatever shell/files/desktop each enabled). The server warns loudly at startup. The code contains the token — treat it like a password.
- **Dual-token advanced mode**: also set `--operator-token` to split the client token from the operator token (they must differ; equal values refuse startup). The role is strictly bound to which token matched: connecting as an operator with the client token is rejected, and vice versa. Startup prints a client code and an operator code separately.
- Forward-only, nobody may remote-control: add `--no-operator` on the server and every operator connection is rejected (even in single-token mode).
- Every token must be at least 32 characters; an empty or short one makes the program refuse to start with a clear error. No password to invent: the server auto-generates and saves a random 32-character token when `--token` is omitted, the GUI/Android apps auto-generate one on first open, and Advanced settings have Generate/Regenerate and Copy buttons.
- Remote shell, file access, and remote desktop on the client are all off by default and are opted into at client startup with `--enable-shell`, `--enable-files`, and `--desktop`. A request for a disabled feature is refused immediately with a reason; the operator never hangs waiting.
- **Every control connection uses TLS 1.2/1.3** (client↔server and operator↔server, negotiating ALPN `yuanqi-shenkong/2` where supported, `/1` for older peers), on by default, with no plaintext mode and no plaintext fallback. **This is a breaking change**: old plaintext peers cannot connect to a new server, and new peers cannot connect to an old plaintext server — upgrade every end together. The server's identity is confirmed by certificate-fingerprint pinning or CA verification, and the token is still required. Mutual TLS (mTLS) can optionally be turned on (off by default) so every client/operator also presents a client certificate as a second factor. See "TLS and First Connection" below for the full flow.

## 拿到软件 · Getting the Software

### 安装包 · Packages

发布包有三个，内容如下（三个包都包含 README、USAGE 和 LICENSE）。静态程序图标取自动图 logo 的第一帧、白底，由 `assets/logo.png.b64`（base64 文本）在构建/打包时自动生成（窗口、Linux 应用菜单、Windows `.ico`、安卓启动图标）；软件内 logo 区保持透明底、循环播放 `assets/logo-anim.gif.b64` 动图；`assets/logo.svg` 只是备用矢量版，不作图标源。源码树里没有二进制图片。

There are three release packages (all three include README, USAGE, and LICENSE). Static program icons come from the first frame of the animated logo: white-background icons are generated automatically at build/packaging time from `assets/logo.png.b64` (base64 text) — window, Linux launcher, Windows `.ico`, Android launcher — while in-app logo areas stay transparent and loop `assets/logo-anim.gif.b64`; `assets/logo.svg` is only a spare vector version, not the icon source. The source tree contains no binary images.

| 包 Package | 内容 Contents | 安装与运行 Install & run |
| ---------- | ------------- | ------------------------ |
| `yuanqi-shenkong-linux-x86_64.tar.gz` | CLI + 桌面 GUI + PNG 图标/desktop 文件 + README/USAGE/LICENSE / CLI + desktop GUI + PNG icons/desktop entry + README/USAGE/LICENSE | 解压后直接运行 / unpack and run: `tar xzf yuanqi-shenkong-linux-x86_64.tar.gz && ./yuanqi-shenkong-linux-x86_64/yuanqi-shenkong server --listen 0.0.0.0:7000 --token YOUR-SECRET-TOKEN --operator-token YOUR-OPERATOR-TOKEN` |
| `yuanqi-shenkong_<version>_amd64.deb` | CLI + 桌面 GUI（已构建时）+ 应用菜单与 hicolor 图标 + 文档/许可证 / CLI + desktop GUI when built + launcher/hicolor icons + docs/license | `sudo dpkg -i yuanqi-shenkong_0.1.0_amd64.deb`（或 `sudo apt install ./yuanqi-shenkong_0.1.0_amd64.deb`），然后直接运行 `yuanqi-shenkong` / install, then just run `yuanqi-shenkong` |
| `yuanqi-shenkong-windows-x86_64.zip` | `yuanqi-shenkong.exe` + 带 logo 图标的 `yuanqi-gui.exe` + `.ico` + README/USAGE/LICENSE / CLI + GUI with logo icon + `.ico` + README/USAGE/LICENSE | 解压后双击 `yuanqi-gui.exe` 打开图形界面，或在命令行运行 `yuanqi-shenkong.exe` / unzip, then double-click `yuanqi-gui.exe` for the GUI, or run `yuanqi-shenkong.exe` from a command prompt |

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

服务端跑在有公网地址的机器上。最简启动方式如下（单 token 模式）：**不用自己想密码**，不给 `--token` 时首次启动会自动随机生成 32 位 token 并保存到 token 文件（默认 TLS 身份目录或当前目录下的 `yuanqi-server-token.txt`，仅本人可读），重启自动载入、已发出的连接码一直有效；启动日志打印一条连接码，把这串复制给客户端/操作端粘贴即可。首次启动还会自动生成持久的自签名 TLS 身份，指纹已经包含在连接码里并在连接时严格核对（见「TLS 与首次连接」）：

The server runs on a machine with a public address. The simplest start is below (single-token mode): **no password to invent** — with no `--token`, first start auto-generates a random 32-character token and saves it to the token file (default `yuanqi-server-token.txt` in the TLS identity directory or working directory, owner-only); restarts load it, so handed-out codes keep working. The startup log prints one connection code to copy to clients/operators, and a persistent self-signed TLS identity is generated on first start; its fingerprint is inside the code and checked strictly at connect time (see "TLS and First Connection"):

```sh
yuanqi-shenkong server --listen 0.0.0.0:7000 --public-addr YOUR-SERVER:7000
# startup log prints the connection code:  yq1.…
```

双 token 高级模式再加 `--operator-token YOUR-OPERATOR-TOKEN`，启动时分别打印客户端码和操作端码。只做转发加 `--no-operator`。

For dual-token advanced mode add `--operator-token YOUR-OPERATOR-TOKEN`; startup then prints a client code and an operator code separately. Forward-only: add `--no-operator`.

参数：

The options:

- `--listen`：控制连接监听地址，客户端和操作端都连这个端口。写 `0.0.0.0:7000` 表示监听所有网卡的 7000 端口；只想监听某块网卡就写那个 IP。
- `--token`（可选）：token，至少 32 字符。只配它就是单 token 模式：客户端和操作端通用。**不给则自动生成**：首次启动随机生成 32 位并保存到 token 文件（见 `--token-file`），重启自动载入。把 token 当 root 密码对待：不公开分享（详见“安全说明”）。
- `--token-file`（可选）：自动生成 token 的保存文件，默认 TLS 身份目录（或当前目录）下的 `yuanqi-server-token.txt`（0600）。备份服务端时把它和 TLS 身份一起备份；删掉它并重启即轮换 token，旧连接码随之失效。配置文件对应 `[server] token_file`。
- `--no-auto-token`（可选）：禁止自动生成，没配 token 就拒绝启动（严格部署用）。配置文件对应 `[server] auto_token = false`。
- `--operator-token`（可选，双 token 高级模式）：操作端 token，至少 32 字符，且必须与 `--token` 不同。配了它角色严格分离；不配就是单 token 通用。
- `--public-addr`（可选）：客户端实际要拨的地址（域名或公网 IP:端口），写进启动打印的连接码。`--listen` 是通配地址（`0.0.0.0:7000`）时必须给，否则猜不出可连接地址、连接码不会打印（会明确警告）；监听地址本身可连接时可省略。
- `--print-code` / `--no-print-code`（可选）：启动时打印连接码是默认行为（单 token 一条、双 token 两条）；连接码含 token，不想让它进日志就加 `--no-print-code`，之后用 `code` 子命令生成（见下）。
- `--no-operator`（可选）：纯转发模式，拒绝所有操作端连接。与 `--operator-token` 冲突，二选一。
- `--bind`（可选）：转发出来的公网端口绑在哪个地址上，默认 `0.0.0.0`。比如只想让转发端口在本机可见，可以写 `--bind 127.0.0.1`。
- `--allow-privileged-ports`（可选）：允许客户端注册小于 1024 的远程端口。默认拒绝这类特权端口（远程端口 0 则永远拒绝）。
- TLS 参数（可选，默认自动生成自签名身份）：`--tls-cert` + `--tls-key` 用自己的证书（CA 签发的域名证书或自备自签名证书，两个必须一起给）；`--tls-cert-dir` 指定自动生成身份的存放目录；`--tls-name`（可重复）给生成证书加 SAN 名称；`--tls-client-ca` 开启双向 TLS（mTLS，要求每台客户端/操作端出示该 CA 签发的客户端证书，默认关）。详见「TLS 与首次连接」。

- `--listen`: the control-connection listen address; clients and operators both connect to this port. `0.0.0.0:7000` listens on port 7000 of every interface; write a specific IP to listen on one interface only.
- `--token` (optional): the token, at least 32 characters. On its own this is single-token mode: clients and operators share it. **Omit it and one is auto-generated**: first start creates a random 32-character token, saves it to the token file (see `--token-file`), and restarts load it. Treat the token like a root password: never shared publicly (see "Security Notes").
- `--token-file` (optional): where the auto-generated token is saved; default `yuanqi-server-token.txt` in the TLS identity directory (or working directory), mode 0600. Back it up together with the TLS identity; delete it and restart to rotate the token (old codes then stop working). Config: `[server] token_file`.
- `--no-auto-token` (optional): forbid auto-generation; refuse to start with no token configured (strict deployments). Config: `[server] auto_token = false`.
- `--operator-token` (optional, dual-token advanced mode): the operator token, at least 32 characters, must differ from `--token`. With it, roles are strictly split; without it, the one token serves both.
- `--public-addr` (optional): the address clients actually dial (domain or public IP:port), embedded in the startup connection code. Required when `--listen` is a wildcard (`0.0.0.0:7000`) — otherwise no connectable address can be guessed and no code is printed (with a clear warning); omittable when the listen address itself is connectable.
- `--print-code` / `--no-print-code` (optional): printing connection code(s) at startup is the default (one in single-token mode, two in dual-token mode); the code contains the token, so add `--no-print-code` to keep it out of the log and generate codes later with the `code` subcommand (below).
- `--no-operator` (optional): forward-only mode; rejects every operator connection. Conflicts with `--operator-token`.
- `--bind` (optional): the address the forwarded public ports bind on, default `0.0.0.0`. For example, `--bind 127.0.0.1` keeps forwarded ports visible only on the server itself.
- `--allow-privileged-ports` (optional): allow clients to register remote ports below 1024. Such privileged ports are refused by default (remote port 0 is always refused).
- TLS options (optional; a self-signed identity is generated by default): `--tls-cert` + `--tls-key` to bring your own certificate (CA-issued domain certificate or a supplied self-signed one; both together or neither), `--tls-cert-dir` for where the generated identity lives, repeatable `--tls-name` for extra SAN names on the generated certificate, and `--tls-client-ca` to turn on mutual TLS (mTLS: every client/operator must present a client certificate from that CA; off by default). See "TLS and First Connection".

连接码可以用环境变量 `YUANQI_CODE` 传（等价于 `--code`）。token 也可以用环境变量传，避免出现在命令行里（命令行参数对同机其他用户可能可见）：服务端模式下 `YUANQI_TOKEN` 是（客户端）token，`YUANQI_OPERATOR_TOKEN` 是操作端 token。取值顺序是：命令行参数 > 环境变量 > 配置文件。客户端模式下 `YUANQI_TOKEN` 是客户端 token；操作端模式下 `YUANQI_TOKEN` 是操作端 token，`YUANQI_OPERATOR_TOKEN` 也能覆盖它。

The connection code can come from the `YUANQI_CODE` environment variable (equivalent to `--code`). Tokens can also come from the environment instead of the command line (command-line arguments may be visible to other users on the same machine): in server mode `YUANQI_TOKEN` is the (client) token and `YUANQI_OPERATOR_TOKEN` is the operator token. Resolution order is: CLI flag > environment > config file. In client mode `YUANQI_TOKEN` is the client token; in operator mode `YUANQI_TOKEN` is the operator token, and `YUANQI_OPERATOR_TOKEN` overrides it there too.

配置文件方式（TOML；命令行参数优先于文件）：

Config-file form (TOML; CLI flags always win over the file):

```sh
yuanqi-shenkong --config server.toml server
```

```toml
# server.toml
[server]
listen = "0.0.0.0:7000"
# public_addr = "YOUR-SERVER:7000" # 可选 连接码里写的公网地址 / address embedded in the connection code
# print_code = true               # 可选 启动打印连接码（默认开，含token）/ print code(s) at startup (default; contains token)
# no_operator = false             # 可选 true=纯转发拒绝操作端 / true = forward-only, reject operators
token = "YOUR-SECRET-TOKEN"            # 客户端 token，至少32字符 / client token, 32+ chars
operator_token = "YOUR-OPERATOR-TOKEN" # 操作端 token；不写=操作端连不上 / omit = no operators
bind = "0.0.0.0"          # 转发公网端口绑定的地址 / address forwarded public ports bind on
allow_privileged_ports = false  # true 才允许小于1024的远程端口 / allow remote ports < 1024
# tls_cert = "path/to/cert.pem"  # 可选 CA证书PEM链（叶子在前），须与tls_key同给 / optional CA cert PEM chain (leaf first), needs tls_key
# tls_key = "path/to/key.pem"    # 可选未加密PKCS8/EC/RSA私钥，须与tls_cert同给 / optional unencrypted PKCS8/EC/RSA key, needs tls_cert
# tls_cert_dir = "path/to/dir"   # 可选 生成身份存放目录（默认工作目录） / optional generated-identity dir (default working dir)
# tls_names = ["YOUR-DOMAIN"]    # 可选 生成证书的额外SAN名称 / optional extra SAN names for the generated cert
# tls_client_ca = "path/to/ca.pem" # 可选 mTLS客户端CA，开启双向认证（默认关）/ optional mTLS client CA, turns on mutual TLS (default off)
# http_port = 8080         # 可选 HTTP域名网关端口（默认不开）/ optional HTTP domain gateway port (off by default)
# https_port = 8443        # 可选 HTTPS域名网关端口，SNI透传（默认不开）/ optional HTTPS domain gateway port, SNI passthrough (off by default)
# rate_limit_bps = 0       # 可选 每客户端限速字节/秒，0或不写=不限 / optional per-client rate limit, bytes/sec, 0/unset = unlimited
# tunnel_rate_limit_bps = 0 # 可选 每隧道/域名限速字节/秒 / optional per-tunnel/domain rate limit, bytes/sec
# dashboard = false        # 可选 只读仪表盘（默认关，只听127.0.0.1:7500）/ optional read-only dashboard (off by default, 127.0.0.1:7500)
# dashboard_listen = "127.0.0.1:7500" # 可选 仪表盘监听地址 / optional dashboard listen address
# dashboard_token = "YOUR-DASHBOARD-TOKEN" # 绑非回环地址时必填，至少32字符 / required for non-loopback bind, at least 32 chars

# [server.client_domains]  # 可选 每客户端可声明的域名（条目含子域名）/ optional per-client claimable domains (entry covers subdomains)
# my-laptop = ["example.com"]

# [server.client_rates]    # 可选 每客户端单独限速字节/秒 / optional per-client rate overrides, bytes/sec
# my-laptop = 1048576
```

配置文件里有 token：在 Unix 上，如果配置文件能被组或其他用户读到，程序会大声警告；请把权限收紧到仅本人可读（`chmod 600 server.toml`）。

Config files hold tokens: on Unix the program warns loudly if the config file is group- or world-readable; tighten it to owner-only (`chmod 600 server.toml`).

### 连接码：生成与查看 · Connection Codes: Generate and Inspect

服务端启动时默认打印连接码（`--no-print-code` 可关）。手动生成一条（比如给某台每客户端 token 的机器单独发码）：

The server prints connection code(s) at startup by default (`--no-print-code` suppresses). Generate one by hand (for example, a per-client-token machine's own code):

```sh
yuanqi-shenkong code --server YOUR-SERVER:7000 \
  --tls-fingerprint SHA256:… \
  --token YOUR-TOKEN --role any
# --role any = single-token (both roles); client / operator = dual-token codes
```

查看一条连接码包含什么（只显示服务器、角色、指纹，永不显示 token）：`yuanqi-shenkong code --decode yq1.…`。连接码带校验和：复制时截断或改动字符，粘贴端会明确报校验失败、不会发起连接。格式带版本前缀 `yq1.`，将来格式升级时旧软件会明确提示升级而不是乱连。服务端证书轮换（指纹变化）后旧连接码会因指纹锁定而连不上，重启服务端拿新码重新分发即可；token 轮换同理。连接码不含 mTLS 客户端证书：服务端开启 `--tls-client-ca` 时，光有连接码不够，还必须带客户端证书（`--tls-client-cert`/`--tls-client-key`，图形界面/安卓在高级设置里配）。

Inspect what a code contains (server, role, fingerprint only — never the token): `yuanqi-shenkong code --decode yq1.…`. Codes carry a checksum: a truncated or altered paste fails with a clear checksum error and no connection is attempted. The format is version-prefixed (`yq1.`), so a future format makes old software say "upgrade" instead of misconnecting. After a server certificate rotation (fingerprint change) old codes stop connecting because the pin no longer matches — restart the server and redistribute the new code; same for token rotation. A code does not carry an mTLS client certificate: with `--tls-client-ca` on the server, the code alone is not enough — a client certificate is still required (`--tls-client-cert`/`--tls-client-key`; GUI/Android configure it under Advanced settings).

### 每客户端独立 token 与端口白名单 · Per-Client Tokens and Port Allowlists

客户端不止一台、又不想让它们共用一个客户端 token 时，可以在服务端配置里给每台客户端发独立 token，并限定每台能注册的远程端口：

When you have several clients and do not want them sharing one client token, issue each client its own token in the server config and restrict which remote ports each may register:

```toml
# server.toml
[server]
listen = "0.0.0.0:7000"
operator_token = "YOUR-OPERATOR-TOKEN"

[server.client_tokens]
my-laptop = "YOUR-LAPTOP-TOKEN"   # 每条至少32字符 / at least 32 chars each
office-pc = "YOUR-OFFICE-TOKEN"

[server.client_ports]
my-laptop = [8080, 2222]          # 这台只能注册这两个远程端口 / only these remote ports
office-pc = [9000]
```

- 配了 `[server.client_tokens]` 后，共享的客户端 token（`[server] token`）就不再能让客户端登录。每台客户端必须出示自己那条 token，且启动时的 `--name` 必须与配置里的名字一致（名字与凭证绑定，冒充不了）。这时 `[server] token` 可以不写。
- 配了 `[server.client_ports]` 条目的客户端只能注册列出的远程端口，注册别的端口会被拒绝；没有条目的客户端不受此限制（但特权端口规则照样适用）。
- 某台客户端的 token 泄露时，只换它那一条、重启服务端即可，其他客户端不受影响。

- Once `[server.client_tokens]` is configured, the shared client token (`[server] token`) no longer authenticates clients. Each client must present its own token from the map, and its `--name` must equal that entry's name (the name is bound to the credential and cannot be impersonated). `[server] token` may then be omitted.
- A client with a `[server.client_ports]` entry may register only the listed remote ports; registering any other port is refused. Clients without an entry are not restricted by the allowlist (the privileged-port rule still applies).
- If one client's token leaks, rotate just that entry and restart the server; the other clients are unaffected.

防火墙提醒：控制端口（如 7000）要能被客户端和操作端连上；每个转发出来的公网端口也要放行。控制连接走 TLS 加密、服务端身份靠指纹 pin 或 CA 校验、token 仍然必填，但 TLS 不替代防火墙和访问控制：控制端口仍建议只对需要连接的来源开放。转发出来的公网端口暴露的是本地服务本身，那个服务自己的协议（比如明文 HTTP）不会因为隧道加密而变安全。

Firewall note: the control port (e.g. 7000) must be reachable by clients and operators, and so must every forwarded public port. Control connections are TLS-encrypted, the server identity is confirmed by fingerprint pin or CA verification, and the token is still required — but TLS does not replace a firewall and access controls, so still expose the control port only to sources that need it. A forwarded public port exposes the local service itself; that service's own protocol (plain HTTP, say) does not become secure because the tunnel is encrypted.

服务端日志每行记录一个事件（客户端连接、鉴权结果、转发状态、每次操作请求）。日志不记录 token、shell 命令文本、文件内容、桌面帧内容或剪贴板文本（剪贴板只记字节数）。需要更详细的信息可设置环境变量 `RUST_LOG=debug`。

The server logs one line per event (client connections, auth results, forward status, every operator request). Logs never contain tokens, shell command text, file contents, desktop frame contents, or clipboard text (clipboard activity logs byte counts only). Set `RUST_LOG=debug` for more detail.

### 鉴权限速与连接上限 · Auth Rate Limiting and Connection Caps

- 鉴权失败按来源 IP 限速：失败响应会被延迟（指数退避，最长 30 秒），反复失败会触发该 IP 的临时封禁（10 分钟内失败 10 次，封 10 分钟）。token 写错时连接会越来越慢、然后暂时连不上——先核对 token，别反复重试把自己封了。
- 并发连接上限：服务端全局 1024 条、每个来源 IP 32 条，超出的连接会被拒绝。
- 空闲超时：服务端 60 秒没收到任何帧就断开连接；正常客户端每 20 秒发一次 Ping 保活，不会误断。断电、NAT 状态过期留下的半开连接会被这样清掉，转发端口随之释放。
- 同名客户端重复连接时，新连接会顶掉旧会话，日志里有警告。

- Auth failures are rate-limited per source IP: failure responses are delayed (exponential backoff, up to 30 seconds), and repeated failures trigger a temporary ban of that IP (10 failures within 10 minutes bans it for 10 minutes). With a wrong token, connects get slower and then stop working for a while — check the token instead of retrying yourself into a ban.
- Concurrent connection caps: 1024 globally on the server, 32 per source IP; connections beyond that are refused.
- Idle timeout: the server drops a connection after 60 seconds without any frame; a healthy client pings every 20 seconds and is never dropped. Half-open connections left by a power cut or expired NAT state are cleaned up this way and their forwarded ports freed.
- If a client reconnects under a name that is already connected, the new connection replaces the old session, logged as a warning.

## TLS 与首次连接 · TLS and First Connection

所有控制连接（客户端↔服务端、操作端↔服务端）都走 TLS 1.2/1.3，支持时协商 ALPN `yuanqi-shenkong/2`（旧端协商 `/1`，无 ALPN 的旧安卓也能连）。TLS 默认开启，没有明文模式、没有明文回退：旧版明文客户端/操作端连不上新版服务端，新版端也连不上旧版明文服务端，升级必须所有端一起升。token 仍然必填；TLS 加密流量并确认服务端身份，不替代 token。双向 TLS（mTLS）可选开启、默认关，见本节末尾「双向 TLS」；无论开不开，客户端/操作端角色都由 token 决定。

Every control connection (client↔server and operator↔server) uses TLS 1.2/1.3, negotiating ALPN `yuanqi-shenkong/2` where supported (`/1` for older peers; older Android without ALPN still connects). TLS is on by default with no plaintext mode and no plaintext fallback: old plaintext clients/operators cannot connect to a new server, and new peers cannot connect to an old plaintext server — upgrade every end together. The token is still required; TLS encrypts the traffic and authenticates the server, it does not replace the token. Mutual TLS (mTLS) is optional and off by default — see "Mutual TLS" at the end of this section; either way, the role is bound to the credential in dual-token mode and decided by the hello in single-token mode.

### 服务端身份：自动生成或自备证书 · Server Identity: Generated or Bring Your Own

不配证书时，服务端首次启动会自动生成持久的自签名 ECDSA P-256 身份，两个文件：

With no certificate configured, the server generates a persistent self-signed ECDSA P-256 identity on first start, as two files:

- `yuanqi-server-cert.pem`：证书，权限 0644。
- `yuanqi-server-key.pem`：私钥，权限 0600。

- `yuanqi-server-cert.pem`: the certificate, mode 0644.
- `yuanqi-server-key.pem`: the private key, mode 0600.

文件放在服务端当前工作目录，或 `--tls-cert-dir`（配置 `tls_cert_dir`）指定的目录。之后每次启动都加载同一身份，启动日志打印证书 SHA256 指纹和两个文件路径——首次连接核对就靠这串指纹。生成证书的 SAN 固定包含 `localhost`、`127.0.0.1`、`::1` 和监听 IP；`--tls-name`（可重复，配置 `tls_names` 列表）可以再加名称，比如你打算用域名连服务端时把域名加上。

The files live in the server's working directory, or in the directory given by `--tls-cert-dir` (config `tls_cert_dir`). Later starts load the same identity, and the startup log prints the certificate SHA256 fingerprint and both file paths — first-connection verification compares against that fingerprint. The generated certificate's SANs always include `localhost`, `127.0.0.1`, `::1`, and the listen IP; repeatable `--tls-name` (config `tls_names` list) adds more names, e.g. the domain you plan to connect by.

两个文件只剩一个时，服务端拒绝启动并说明原因。处理办法只有两个：把缺的那个从备份恢复，或把剩下的也删掉、让服务端重新生成一对（指纹会变，所有客户端/操作端都要重新核对确认）。不要只删一个指望它自己补——它不会。私钥绝不分享、不进日志、不提交到任何仓库；想让身份在换机、重装、迁移后保持不变，就把证书和私钥一起安全备份、一起恢复。身份一旦丢失或重新生成，指纹就变了，保存过旧 pin 的客户端会拒绝连接，直到你按下面流程重新核对确认——这是设计如此，不是故障。

If exactly one of the two files is present, the server refuses to start and says why. There are two ways out: restore the missing file from backup, or delete the remaining one too and let the server generate a fresh pair (the fingerprint changes and every client/operator must re-verify and re-confirm). Never delete just one and hope it heals itself — it will not. Never share the private key, log it, or commit it anywhere. If the identity must survive a machine move, reinstall, or migration, back up certificate and key together, securely, and restore them together. Once the identity is lost or regenerated, the fingerprint changes and clients holding the old pin refuse to connect until you re-verify and re-confirm as below — that is by design, not a fault.

想用 CA 签发的域名证书（或自备的自签名证书），服务端启动时两个参数一起给：

To use a CA-issued domain certificate (or a supplied self-signed one), give both options at server startup:

```sh
yuanqi-shenkong server --listen 0.0.0.0:7000   --token YOUR-SECRET-TOKEN --operator-token YOUR-OPERATOR-TOKEN   --tls-cert path/to/cert.pem --tls-key path/to/key.pem
```

- `--tls-cert`（配置 `tls_cert`）：PEM 证书链，叶子证书在最前，后面跟中间证书。
- `--tls-key`（配置 `tls_key`）：未加密的 PKCS8/EC/RSA PEM 私钥。带密码的私钥不支持，先解密再用，并把文件权限收紧到仅本人可读。
- 两个必须一起给，只给一个启动就报错。给了证书就不再自动生成身份，`--tls-cert-dir` / `--tls-name` 也就不起作用。
- 公开 CA 签发且域名对得上的证书，客户端/操作端校验通过后直接连接，不弹窗、不保存 pin。私有 CA 签发的，客户端/操作端要用 `--tls-ca-cert` 指定那个 CA（见下）。

- `--tls-cert` (config `tls_cert`): a PEM certificate chain, leaf first, intermediates after.
- `--tls-key` (config `tls_key`): an unencrypted PKCS8/EC/RSA PEM private key. Password-protected keys are not supported; decrypt first and keep the file owner-only.
- Both must be given together; only one is a startup error. With a certificate supplied, no identity is generated and `--tls-cert-dir` / `--tls-name` have no effect.
- A public-CA certificate whose name matches connects directly after verification on clients/operators — no prompt, no pin stored. For a private-CA certificate, clients/operators name that CA with `--tls-ca-cert` (below).

### 客户端/操作端 TLS 参数 · Client/Operator TLS Options

客户端和操作端（命令行、图形界面、安卓）共用同一套信任逻辑。命令行参数与配置文件键一一对应：

Clients and operators (CLI, GUI, Android) share the same trust logic. The CLI flags and config keys correspond one to one:

- `--tls-fingerprint`（配置 `tls_fingerprint`）：预期的服务端证书 SHA256 指纹。给了就必须精确匹配，否则在发送 token 之前直接失败；如果它和已保存的 pin 不一致，同样直接失败，绝不悄悄改信新指纹。适合脚本、systemd 等非交互场景预先配好。
- `--tls-known-hosts`（配置 `tls_known_hosts`）：保存已确认指纹（pin）的文件。默认在操作系统配置目录的 `yuanqi-shenkong/known_hosts.toml`，按服务端地址 `host:port` 分条，文件权限 0600。同一个服务端换端口连接，算另一个条目，要重新确认。
- `--tls-ca-cert`（配置 `tls_ca_cert`）：自定义 CA 证书（PEM）。给了就严格校验证书链和主机名，校验不过直接失败，不退回首次确认流程。
- `--tls-server-name`（配置 `tls_server_name`）：校验时用的服务器名，必须被证书 SAN 覆盖；不写则用连接地址里的主机名。证书是给域名签的、你用 IP 连接时，用这个参数填域名（pinning 场景一般不需要）。
- `--tls-client-cert` + `--tls-client-key`（配置 `tls_client_cert` / `tls_client_key`）：mTLS 客户端证书链（叶子在前）和私钥（未加密 PKCS8/EC/RSA PEM），必须一起给，只给一个启动就报错。服务端开启 `--tls-client-ca` 时必填。私钥请设为仅本人可读（`chmod 600`），权限过宽时程序会警告；私钥内容绝不进日志。证书过期或未生效时加载会警告，服务端握手时仍会拒绝。

- `--tls-fingerprint` (config `tls_fingerprint`): the expected server certificate SHA256 fingerprint. If given, it must match exactly or the connection fails before any token is sent; if it differs from a stored pin, that also fails hard — trust never silently moves to a new fingerprint. Pre-configure it for scripts, systemd, and other noninteractive use.
- `--tls-known-hosts` (config `tls_known_hosts`): the file storing confirmed fingerprints (pins). Default: `yuanqi-shenkong/known_hosts.toml` in the OS config directory, keyed by endpoint `host:port`, mode 0600. Connecting to the same server on a different port is a different entry and needs its own confirmation.
- `--tls-ca-cert` (config `tls_ca_cert`): a custom CA certificate (PEM). If given, chain and hostname are verified strictly; failure is final, with no fallback to the first-use confirmation flow.
- `--tls-server-name` (config `tls_server_name`): the server name checked against the certificate SANs; defaults to the host in the connect address. Use it when the certificate was issued for a domain but you connect by IP (pinning setups usually do not need it).
- `--tls-client-cert` + `--tls-client-key` (config `tls_client_cert` / `tls_client_key`): the mTLS client certificate chain (leaf first) and private key (unencrypted PKCS8/EC/RSA PEM); both together or neither — only one is a startup error. Required when the server runs with `--tls-client-ca`. Keep the key owner-only (`chmod 600`); the program warns when it is readable by others, and key contents never enter the logs. An expired or not-yet-valid certificate warns at load time and is still rejected by the server handshake.

### 信任流程 · The Trust Flow

按顺序，命中哪条走哪条：

In order; the first rule that applies decides:

1. **配了 `--tls-fingerprint`**：服务端证书指纹与它精确匹配才继续；不匹配在鉴权前直接失败，token 不会发出去。它与已保存 pin 不一致时也直接失败——先想清楚哪个才是对的，别两个都留着打架。
2. **配了 `--tls-ca-cert`**：严格校验证书链+主机名（主机名取 `--tls-server-name` 或连接地址）。不过就失败，没有首次确认兜底，也不会保存 pin。
3. **公开 CA 证书校验通过**：直接连接，不弹窗、不保存 pin。以后服务端换公开 CA 证书，只要链和主机名还对，就无感续连。
4. **自签名/不受信任证书，且本机没保存过这个地址的 pin（首次连接）**：程序先做一次临时握手拿到证书指纹，然后立刻断开这条临时连接，把指纹显示给你。**你拿它和服务端启动日志里的 SHA256 指纹逐字核对**（或通过其他可信渠道拿到指纹核对），完全一致才明确确认：命令行在终端输入 `yes`，图形界面和安卓在弹窗里点确认。确认后指纹按 `host:port` 保存为 pin，程序重新发起一条带 pin 校验的连接，token 只在这条连接上发送——确认之前 token 一个字节都不发。核对不一致就取消，先查服务端是不是被换了、地址是不是填错了。
5. **非交互环境首次连接**（脚本、systemd、管道、没有终端）又没配 `--tls-fingerprint`：直接失败，不会自己替你确认。错误信息里会给出服务端指纹和要加的确切参数，形如 `--tls-fingerprint SHA256:...`；先通过可信渠道核对这串指纹，再把它写进命令或配置文件重跑。
6. **指纹与已保存 pin 不一致**：拒绝连接，**没有「仍然继续」选项**，图形界面/安卓的警告弹窗也只能关闭。先通过带外渠道确认服务端是不是真的换了证书：重装、身份文件丢失后重新生成、换 CA 证书、换机器都会让指纹变。确认是正常轮换后，再手动处理旧 pin：图形界面/安卓点「忘记已保存指纹」，命令行删掉 known-hosts 文件里对应 `host:port` 条目，然后重新连接、重新核对确认；或者把 `--tls-fingerprint` 更新成新指纹。确认不了就不要连——这正是 pinning 要拦的东西。
7. **证书过期**：一律拒绝，哪怕指纹和 pin 完全一致。先检查服务端和本机系统时钟是否准确（时钟漂移是常见假过期），时钟没问题就换新证书。

1. **`--tls-fingerprint` configured**: the server certificate fingerprint must match it exactly to proceed; a mismatch fails before authentication and the token is never sent. If it differs from a stored pin, that also fails hard — decide which one is right instead of leaving them fighting.
2. **`--tls-ca-cert` configured**: strict chain + hostname verification (hostname from `--tls-server-name` or the connect address). Failure is final: no first-use confirmation fallback, no pin stored.
3. **Public-CA certificate verifies**: connects directly, no prompt, no pin stored. Later public-CA renewals are seamless as long as chain and hostname still check out.
4. **Self-signed/untrusted certificate with no pin stored for this endpoint yet (first connection)**: the program makes a provisional handshake to fetch the certificate fingerprint, drops that provisional connection immediately, and shows you the fingerprint. **Compare it character by character with the SHA256 fingerprint in the server's startup log** (or one obtained through another trusted channel), and confirm explicitly only if it matches exactly: type `yes` on a CLI terminal, or confirm in the GUI/Android dialog. The fingerprint is then stored as a pin keyed by `host:port`, and a fresh pinned connection is made — the token is sent only on that connection, never before confirmation. If it does not match, cancel and check whether the server was replaced or the address is wrong.
5. **First connection in a noninteractive context** (script, systemd, pipe, no terminal) without `--tls-fingerprint`: fails immediately; it never confirms on your behalf. The error gives the server fingerprint and the exact flag to add, like `--tls-fingerprint SHA256:...`. Verify that fingerprint through a trusted channel first, then put it in the command or config and re-run.
6. **Fingerprint mismatch against a stored pin**: connection refused, with **no "connect anyway" option**; the GUI/Android warning dialog can only be closed. First verify out of band whether the server really changed certificates: reinstalls, regenerated identity after file loss, CA-certificate swaps, and machine moves all change the fingerprint. Once rotation is confirmed legitimate, deal with the old pin deliberately: tap forget-saved-fingerprint in the GUI/Android, or delete the `host:port` entry from the known-hosts file on the CLI, then reconnect and re-verify; or update `--tls-fingerprint` to the new value. If you cannot confirm it, do not connect — that is exactly what pinning exists to stop.
7. **Expired certificate**: always refused, even if the fingerprint matches the pin exactly. Check that both the server's and this machine's clocks are accurate first (clock drift is a common fake expiry); if the clocks are right, replace the certificate.

图形界面与安卓的 TLS 界面见各自章节：连接卡/TLS 卡显示状态、完整指纹与信任方式，首次连接弹窗确认，指纹不一致只能关闭警告。

The GUI and Android TLS surfaces are covered in their own sections: the connection/TLS card shows status, the full fingerprint, and the trust method; first connection confirms in a dialog; a mismatch warning can only be closed.



### 双向 TLS（mTLS，可选，默认关）· Mutual TLS (mTLS, Optional, Off by Default)

默认只有服务端出示证书，客户端/操作端靠 token 证明身份。双向 TLS 是可选的第二重身份：服务端加上 `--tls-client-ca <ca.pem>`（配置 `[server] tls_client_ca`）后，每台客户端和每个操作端都必须在 TLS 握手时出示一张由该 CA 签发的客户端证书。没有证书、证书不是这个 CA 签的、证书已过期或未生效，连接在握手层就被拒绝——token 不会被服务端处理，新端也不会把 token 发出去（新端协商 ALPN `yuanqi-shenkong/2`，等服务端确认握手完成、包括客户端证书验证通过，才发送 token；旧端协商 `/1` 或无 ALPN 时行为不变，只是被握手拒绝）。证书不替代 token：token 仍然必填，客户端/操作端角色仍由出示的是哪个 token 决定，服务端指纹 pin / CA 校验也照旧，两套互不削弱。不给 `--tls-client-ca` 时 mTLS 关闭，服务端不要求也不检查客户端证书，行为与以前完全一致；这时客户端配了证书也能正常连，连接状态会如实显示「已配置但服务端未要求」，不会冒充已验证。

By default only the server presents a certificate, and clients/operators prove who they are with the token. Mutual TLS is an optional second factor: once the server is given `--tls-client-ca <ca.pem>` (config `[server] tls_client_ca`), every client and operator must present a client certificate issued by that CA during the TLS handshake. No certificate, a certificate from a different CA, or an expired/not-yet-valid certificate is rejected at the handshake layer — the token is never processed by the server, and new peers never send it (new peers negotiate ALPN `yuanqi-shenkong/2` and wait for the server to confirm the handshake, including client-certificate verification, before sending the token; older peers negotiating `/1` or no ALPN behave as before and are simply rejected by the handshake). The certificate does not replace the token: the token is still required, the client/operator role is still decided by which token matched, and server fingerprint pinning / CA verification work exactly as before — neither weakens the other. Without `--tls-client-ca`, mTLS is off: the server neither requests nor checks client certificates and behaviour is exactly as before. A client with a certificate configured still connects then, and its status honestly says "configured but not required by the server" instead of pretending to be verified.

用自带 `cert` 子命令生成 CA 和证书，不需要装别的工具：

Generate the CA and certificates with the built-in `cert` subcommand; nothing else to install:

```sh
# 1) 生成客户端 CA（默认目录 mtls/，默认有效期 3650 天；拒绝覆盖已有文件）
# 1) Generate the client CA (default dir mtls/, default 3650 days; refuses to overwrite)
yuanqi-shenkong cert ca --out-dir mtls

# 2) 每台客户端/操作端各签一张（默认有效期 825 天；名字写机器名方便认）
# 2) Issue one per client/operator (default 825 days; name it after the machine)
yuanqi-shenkong cert client --ca-cert mtls/ca.pem --ca-key mtls/ca-key.pem \
  --name my-laptop --out-dir mtls-my-laptop
yuanqi-shenkong cert client --ca-cert mtls/ca.pem --ca-key mtls/ca-key.pem \
  --name my-operator --out-dir mtls-my-operator
```

- 生成的文件：CA 是 `ca.pem`（0644）+ `ca-key.pem`（0600）；每台机器是 `client-cert.pem`（证书链，0644）+ `client-key.pem`（私钥，0600）。新建的输出目录权限为 0700。已有文件一律拒绝覆盖，要重发就换个空目录。`--days` 改有效期（1–36500 天），`cert ca --name` 改 CA 名称。
- 服务端只需要 `ca.pem`：启动时加 `--tls-client-ca mtls/ca.pem`。`ca-key.pem` 能签出被服务端接受的证书，务必私密保存、最好不要放在服务端上；丢了就重建 CA 并给所有机器重发证书，服务端换上新 `ca.pem`。
- 每台机器把自己的证书+私钥拷过去（私钥走可信渠道，拷完确认权限 0600），连接时加 `--tls-client-cert client-cert.pem --tls-client-key client-key.pem`，或写进配置 `[client]` / `[operator]` 的 `tls_client_cert` / `tls_client_key`。图形界面在连接卡 TLS 区填这两个路径（见图形界面一节）；安卓把 PEM 转成 `.p12` 后在连接页导入（见安卓一节）。
- 每台机器单独一张证书，不要共用：哪台丢了只影响哪台，日志里也能按证书指纹认出是哪台。当前没有吊销列表（CRL）：要吊销某张证书，换一个新 CA、给其余机器重发、服务端换上新 `ca.pem` 并重启；或者等它过期。签发时有效期别贪长。
- 开启 mTLS 后，所有客户端和操作端都必须有证书，包括图形界面、安卓和没升级的旧端——没证书连不上是预期行为。建议顺序：先生成 CA 并给每台机器发好证书、配好客户端参数，再给服务端加上 `--tls-client-ca` 重启。服务端启动日志会写明 mTLS 开/关；连接日志记录已验证的客户端证书指纹（公开信息）。客户端/操作端显示的 mTLS 状态以服务端确认为准。
- 证书被拒是致命错误、不会自动重连空转，错误信息会直接说是客户端证书问题（没配/没导入、CA 不对、已过期）。首次连接确认指纹时如果 mTLS 先被拒，会先报证书错误、不会先弹指纹确认框。

- Files generated: the CA is `ca.pem` (0644) + `ca-key.pem` (0600); each machine gets `client-cert.pem` (chain, 0644) + `client-key.pem` (private key, 0600). A newly created output directory is mode 0700. Existing files are never overwritten — use a fresh empty directory to re-issue. `--days` changes validity (1–36500 days); `cert ca --name` sets the CA name.
- The server needs only `ca.pem`: start it with `--tls-client-ca mtls/ca.pem`. `ca-key.pem` can mint certificates the server accepts, so keep it private and preferably off the server; if it is lost, create a new CA, re-issue every machine, and point the server at the new `ca.pem`.
- Copy each machine its own certificate + key (key over a trusted channel; confirm mode 0600 after copying) and connect with `--tls-client-cert client-cert.pem --tls-client-key client-key.pem`, or set `tls_client_cert` / `tls_client_key` in the `[client]` / `[operator]` config. In the GUI, fill both paths in the connection card's TLS area (see the GUI section); on Android, convert the PEM pair to `.p12` and import it on the Connect tab (see the Android section).
- Issue a separate certificate per machine; never share one, so losing one machine only affects that machine and the logs can tell machines apart by certificate fingerprint. There is no revocation list (CRL) yet: to revoke a certificate, create a new CA, re-issue the remaining machines, point the server at the new `ca.pem`, and restart — or wait for expiry. Do not be greedy with validity periods.
- Once mTLS is on, every client and operator needs a certificate — GUI, Android, and un-upgraded old peers included; failing to connect without one is expected. Suggested order: generate the CA, issue and configure every machine's certificate first, then add `--tls-client-ca` to the server and restart it. The server startup log states whether mTLS is on or off; connection logs record the verified client-certificate fingerprint (public information). The mTLS status clients/operators show is what the server confirmed.
- A rejected certificate is a fatal error with no reconnect loop, and the message says plainly that it is a client-certificate problem (not configured/imported, wrong CA, expired). If mTLS rejects a first connection, the certificate error comes first — no fingerprint confirmation dialog is shown for a connection that could never authenticate.

## 客户端连接 · Client Setup

客户端跑在局域网内的机器上，主动连服务端。最省事：粘贴服务端打印的连接码。把本地 Web 服务（80 端口）暴露到服务端的 8080 端口：

The client runs inside the LAN and connects out to the server. Easiest: paste the connection code the server printed. To expose a local web service (port 80) on the server's port 8080:

```sh
yuanqi-shenkong client --code yq1.… --forward 8080:127.0.0.1:80
# manual equivalent / 手动等价写法:
yuanqi-shenkong client --server YOUR-SERVER:7000 --token YOUR-SECRET-TOKEN \
  --forward 8080:127.0.0.1:80
```

`--code` 内含服务器地址、TLS 指纹（严格锁定核对）和 token；与 `--server`/`--token`/`--tls-fingerprint` 同时给会明确报错。也可以用环境变量 `YUANQI_CODE` 或配置文件 `[client] code = "yq1.…"`。双 token 模式下客户端要用客户端码（或单 token 码），拿操作端码当客户端会明确报错。

`--code` carries the server address, the TLS fingerprint (strictly pinned), and the token; combining it with `--server`/`--token`/`--tls-fingerprint` is an explicit error. It can also come from the `YUANQI_CODE` environment variable or `[client] code = "yq1.…"` in the config file. In dual-token mode a client needs the client code (or a single-token code); an operator code used as a client fails with a clear message.

首次连接自签名服务端时，客户端会显示服务端证书指纹并等你确认：与服务端启动日志里的指纹逐字核对一致后输入 `yes`，指纹保存为 pin，之后自动核对（完整流程见「TLS 与首次连接」；非交互运行请预先配 `--tls-fingerprint`）。连上之后，访问 `http://YOUR-SERVER:8080/` 就能到达这台机器的本地 80 端口服务。这里 `--token` 填的是**客户端 token**（至少 32 字符；服务端配了每客户端 token 时，填这台客户端自己那条）。上面这条命令只做端口转发：远程 shell、文件、桌面都没开。注意转发端口暴露的是本地服务本身：它自己的协议（比如明文 HTTP）在公网访问者到服务端、客户端到本地服务这两段仍是明文，隧道只加密客户端↔服务端这一段。

On first connection to a self-signed server, the client shows the server certificate fingerprint and waits: compare it character by character with the fingerprint in the server's startup log, type `yes` if it matches, and it is stored as a pin and checked automatically from then on (full flow in "TLS and First Connection"; pre-configure `--tls-fingerprint` for noninteractive runs). Once connected, `http://YOUR-SERVER:8080/` reaches this machine's local port-80 service. The `--token` here is the **client token** (at least 32 characters; with per-client tokens on the server, this client's own one). The command above only forwards ports: shell, files, and desktop are all off. Note that a forwarded port exposes the local service itself: its own protocol (plain HTTP, say) stays plaintext on the public-visitor-to-server leg and the client-to-local-service leg; the tunnel encrypts only the client↔server leg.

### 转发语法 · Forward Syntax

`--forward` 的格式是 `远程端口:本地主机:本地端口`，也可以简写成 `远程端口:本地端口`（本地主机默认为 `127.0.0.1`）。`--forward` 可以重复使用，一次暴露多个服务：

The `--forward` format is `remote-port:local-host:local-port`, or the shorthand `remote-port:local-port` (local host defaults to `127.0.0.1`). `--forward` is repeatable, so several services can be exposed at once:

```sh
yuanqi-shenkong client --server YOUR-SERVER:7000 --token YOUR-SECRET-TOKEN \
  --forward 8080:127.0.0.1:80 \
  --forward 2222:127.0.0.1:22 \
  --forward 9000:LAN-HOST:9000
```

上面三条分别把服务端的 8080、2222、9000 端口转到本地 80、本地 22、局域网另一台机器（LAN-HOST）的 9000 端口。本地主机可以写局域网里其他机器的地址，不必是客户端自己。也可以不写任何 `--forward`，这时客户端只提供远程控制（前提是开启了对应开关，见下），不暴露端口。

远程端口的规则：写 0 会被拒绝；小于 1024 的特权端口默认被拒绝，除非服务端启动时加了 `--allow-privileged-ports`；服务端给这台客户端配了 `[server.client_ports]` 白名单时，只能注册白名单里的端口。转发注册失败（端口被占、不在白名单、特权端口等）会被明确报告，客户端会断开并按退避重连，而不是带着一条死转发假装正常——日志里会写明哪条转发失败、为什么。

转发流支持 TCP 半关闭：发送方关掉写端后仍能读到回复（HTTP/1.0 风格、管道式工具都靠这个），流在两个方向都结束后才关闭。

The three lines above map the server's ports 8080, 2222, and 9000 to local port 80, local port 22, and port 9000 of another LAN machine (LAN-HOST) respectively. The local host can be another machine on the LAN, not just the client itself. You can also pass no `--forward` at all; the client then offers remote control only (with the matching switches enabled, see below) and exposes no ports.

Remote-port rules: 0 is always rejected; privileged ports below 1024 are rejected unless the server was started with `--allow-privileged-ports`; and if the server has a `[server.client_ports]` allowlist entry for this client, only those ports may be registered. A failed forward registration (port taken, not allowlisted, privileged, ...) is reported explicitly and the client disconnects and reconnects with backoff instead of pretending a dead forward works — the log says which forward failed and why.

Forwarded streams support TCP half-close: a sender that shuts down its write side can still read the reply (HTTP/1.0-style exchanges and piped tools rely on this); a stream closes only after both directions finish.

### 名字与文件根目录 · Name and File Root

- `--name`：客户端报给操作端的名字，默认 `client`。多台客户端连同一个服务端时，给每台起个好认的名字，操作端按名字选中。
- `--file-root`：远程文件访问被限定在这个目录内，默认当前工作目录 `.`。操作端列目录、下载、上传都只能碰这个目录里面的文件，`..` 和符号链接都逃不出去（详见“操作端”一节）。

- `--name`: the name this client announces to operators, default `client`. When several clients share one server, give each a recognizable name; operators select by name.
- `--file-root`: remote file access is confined to this directory, default the working directory `.`. Listing, downloading, and uploading can only touch files inside it; `..` and symlinks cannot escape (see the "Operator" section).

### 远程控制开关（默认全关）· Remote-Control Switches (All Off by Default)

远程 shell、文件访问、远程桌面、剪贴板同步在客户端默认全部关闭，各自独立开启。只想转发端口就一个都别开，操作端对这台机器就什么远程功能都用不了。

Remote shell, file access, remote desktop, and clipboard sync are all off by default on the client and are enabled independently. If you only want port forwarding, enable none of them and operators get no remote-control surface on this machine at all.

- `--enable-shell`：允许操作端在这台机器上执行命令。没开时 shell 请求被立即拒绝，操作端看到拒绝原因，命令以非零状态退出（退出码 1），不会挂起。
- `--enable-files`：允许操作端列目录、下载、上传（限定在文件根目录内）。没开时这些请求被立即拒绝并说明原因。
- `--desktop`：允许操作端看屏幕、发键盘鼠标（见下）。
- `--clipboard`：允许操作端与这台机器双向同步文本剪贴板（见下「剪贴板同步开关」）。没开时同步请求被立即拒绝，剪贴板不会被读也不会被写。
- `--p2p`：允许操作端与这台机器尝试P2P直连（见下「P2P直连」）。默认关，操作端也要开启；没开时直连请求被明确拒绝，远程控制照常走中继。改这个开关需要重启客户端，配置热重载不接受。

- `--enable-shell`: allow operators to run commands on this machine. Without it, a shell request is refused immediately; the operator sees the reason and the command exits non-zero (exit code 1) and never hangs.
- `--enable-files`: allow operators to list, download, and upload (confined to the file root). Without it, those requests are refused immediately with a reason.
- `--desktop`: allow operators to watch the screen and send keyboard/mouse input (see below).
- `--clipboard`: allow an operator to sync text clipboard both ways with this machine (see "Clipboard Sync Switch" below). Without it, a sync request is refused immediately and the clipboard is neither read nor written.
- `--p2p`: allow an operator to attempt a P2P direct link to this machine (see "P2P Direct Link" below). Off by default, and the operator must enable it too; without it, direct-link requests are refused explicitly and remote control keeps using the relay. Changing this switch needs a client restart; config hot reload rejects it.

```sh
yuanqi-shenkong client --server YOUR-SERVER:7000 --token YOUR-SECRET-TOKEN \
  --name my-laptop --enable-shell --enable-files
```

### 远程桌面开关 · Desktop Switch

客户端默认不共享屏幕。想让操作端看这台机器的屏幕，启动时加 `--desktop`，可选参数：

The client does not share its screen by default. To let an operator watch this machine's screen, start it with `--desktop`; optional settings:

```sh
yuanqi-shenkong client --server YOUR-SERVER:7000 --token YOUR-SECRET-TOKEN \
  --name my-laptop --desktop
# --desktop-fps N       采集帧率 1-60（默认 30） / capture rate 1-60 fps (default 30)
# --desktop-quality N   质量 1-100（默认 70；JPEG 质量，或 diff 压缩级别 1-33 快 / 34-85 均衡 / 86-100 最高） / quality 1-100 (default 70; JPEG quality, or diff compression level 1-33 fast / 34-85 balanced / 86-100 max)
# --desktop-format F    diff（默认，无损差分）、jpeg 或 png / diff (default, lossless), jpeg or png
```

Linux 上远程桌面需要 X11 与 libXtst（桌面系统一般自带；最小化系统可用 `apt install libxtst6`）。没有显示设备（无 X server、无 Xvfb）的机器上，客户端会拒绝桌面会话并说明原因。

On Linux, remote desktop needs X11 and libXtst (present on most desktop systems; on a minimal system, `apt install libxtst6`). On a machine with no display (no X server, no Xvfb), the client refuses the desktop session with a reason.

### 剪贴板同步开关 · Clipboard Sync Switch

文本剪贴板可以双向同步：一台机器上复制，另一台直接粘贴。它是独立会话，不依赖远程桌面——不开 `--desktop` 也能用。两端都要显式开启，默认全关；没开启时程序不读、不写剪贴板，也不发任何剪贴板帧。

Text clipboard can sync both ways: copy on one machine, paste on the other. It is its own session and does not depend on remote desktop — it works without `--desktop`. Both ends must explicitly opt in; everything is off by default, and while off the program never reads or writes the clipboard and sends no clipboard frames.

客户端主人一侧（被同步的那台机器）启动时加 `--clipboard`，或配置文件 `[client]` 里写 `clipboard = true`，或在图形界面「本机客户端」卡里勾选。改这个开关需要重启客户端，配置热重载不接受它。操作端一侧（发起同步的那台）在桌面图形界面 Desktop 页打开「剪贴板同步」开关（先连接操作端、选中目标客户端），或在安卓应用桌面页打开同名开关；开关旁的状态提示会显示等待确认、已开启、已发送/已收到字节数、被拒绝或丢弃的原因。命令行没有剪贴板子命令：同步要常驻盯着本机剪贴板，图形界面和安卓应用才是入口。

On the client-owner side (the machine being synced), start the client with `--clipboard`, set `clipboard = true` under `[client]`, or tick it in the GUI's This machine card. Changing this switch needs a client restart; config hot reload rejects it. On the operator side (the machine starting the sync), turn on the Clipboard sync switch on the GUI's Desktop tab (connect as operator and select the target client first) or the same switch on the Android app's Desktop tab; the status line beside it shows waiting-for-confirmation, on, bytes sent/received, and refusal or drop reasons. There is no CLI clipboard subcommand: sync has to watch the local clipboard continuously, so the GUI and the Android app are the entry points.

```sh
yuanqi-shenkong client --server YOUR-SERVER:7000 --token YOUR-SECRET-TOKEN \
  --name my-laptop --clipboard
```

- **开启时不推送已有内容**：打开开关只是把当前剪贴板记为基准，之后新复制的文本才同步。想发已复制的内容，开启后再复制一次。
- **上限 64 KiB**（UTF-8 字节数，不是字符数）。超限或不是有效 UTF-8 的文本整段丢弃并在状态提示里说明，绝不截断、绝不断连。空文本合法，会清空对方剪贴板；复制图片等非文本内容不同步，也不会清空对方。
- **防回环**：从对方写入的文本不会再回发。
- **平台**：Linux 走 X11 的 CLIPBOARD selection，需要 X server 或 Xvfb；纯 Wayland 会话下开启会被拒绝并说明原因。Windows 走系统剪贴板。安卓走 ClipboardManager，安卓只允许前台应用读剪贴板，所以同步在应用在前台时工作，退到后台就暂停。每台客户端最多同时 4 个剪贴板同步会话。
- **旧版本**：剪贴板帧是新帧类型，旧端忽略不断连；操作端等不到确认会在约 10 秒后提示对方版本可能不支持。服务端也要是新版才能路由剪贴板会话。被拒绝时先核对：目标客户端启动时加了 `--clipboard` 没有，服务端是不是新版。
- **安全**：剪贴板里可能有密码。只在信任的操作端/客户端之间开启，用完关掉。日志与状态提示只记字节数和原因，绝不记录文本内容。

- **Enabling does not push existing content**: turning the switch on only baselines the current clipboard; text copied afterwards is what syncs. To send what you already copied, copy it again after switching on.
- **64 KiB cap** (UTF-8 bytes, not characters). Oversize or invalid-UTF-8 text is dropped whole with the reason in the status line — never truncated, never a disconnect. Empty text is valid and clears the peer's clipboard; copying an image or other non-text syncs nothing and does not clear the peer.
- **Loop suppression**: text written from the peer is never sent back.
- **Platforms**: Linux uses the X11 CLIPBOARD selection and needs an X server or Xvfb; in a pure Wayland session, enabling is refused with a reason. Windows uses the system clipboard. Android uses ClipboardManager, and Android only lets a foreground app read the clipboard, so sync works while the app is in front and pauses in the background. At most 4 clipboard sync sessions per client at once.
- **Old versions**: clipboard frames are a new frame type; an old peer ignores them and stays connected, and the operator reports after about 10 seconds without an acknowledgement that the peer version may not support it. The server must also be a new build to route clipboard sessions. When refused, check first: was the target client started with `--clipboard`, and is the server a new build?
- **Security**: clipboards hold passwords. Enable sync only between operators and clients you trust, and turn it off when done. Logs and status lines record byte counts and reasons only, never the text.

### 断线重连 · Auto-Reconnect

控制连接断开后，客户端会自动重连：等待时间从 1 秒起步、每次翻倍、最长 30 秒，连上后重新注册全部转发，不需要人工干预。服务端重启、网络抖动、客户端机器休眠唤醒后，隧道都会自己恢复。客户端每 20 秒发一次 Ping；45 秒没收到任何帧（包括 Pong）就判定连接已死、结束会话并重连，不会抱着一条半开连接假装在线。token 被服务端拒绝时日志会明确写出鉴权失败——这时先核对 token（是不是填成了操作端 token、长度够不够 32 字符），反复重试只会触发服务端的鉴权限速与临时封禁。

If the control connection drops, the client reconnects automatically: the wait starts at 1 second, doubles each time, and caps at 30 seconds; once reconnected it re-registers all forwards. No manual intervention needed — after a server restart, a network blip, or the client machine waking from sleep, the tunnel recovers on its own. The client pings every 20 seconds; after 45 seconds without any frame (Pong included) it declares the connection dead, ends the session, and reconnects instead of clinging to a half-open connection. If the server rejects the token, the log says so explicitly — check the token first (did you paste the operator token? is it at least 32 characters?); blind retries only trip the server's auth rate limiting and temporary ban.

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
# udp_forward = ["5353:127.0.0.1:53"]        # 可选 UDP转发 / optional UDP forwards
# http_domain = ["app.example.com:127.0.0.1:8080"]  # 可选 HTTP域名（服务端须开http_port）/ optional HTTP domains (server needs http_port)
# https_domain = ["app.example.com:127.0.0.1:8443"] # 可选 HTTPS域名（服务端须开https_port）/ optional HTTPS domains (server needs https_port)
# rate_limit_bps = 0       # 可选 客户端自限速字节/秒，0或不写=不限 / optional client self rate limit, bytes/sec
name = "my-laptop"        # 报给操作端的名字（默认 "client"） / announced to operators (default "client")
file_root = "/srv/files"  # 文件访问限定目录（默认 "."） / file access confined here (default ".")
enable_shell = false      # 远程 shell 开关（默认 false） / remote shell opt-in (default false)
enable_files = false      # 远程文件开关（默认 false） / remote file opt-in (default false)
desktop = true            # 是否共享屏幕（默认 false） / share the screen (default false)
desktop_fps = 5
desktop_quality = 70
desktop_format = "diff"
clipboard = false         # 剪贴板文本同步开关（默认 false，操作端也要开启） / clipboard text sync opt-in (default false; operator must also turn it on)
# tls_fingerprint = "SHA256:..."  # 可选 预期服务端指纹，精确匹配才连 / optional expected server fingerprint, exact match only
# tls_known_hosts = "path/to/known_hosts.toml"  # 可选 pin保存文件 / optional pin store
# tls_ca_cert = "path/to/ca.pem"  # 可选 自定义CA，严格校验不兜底 / optional custom CA, strict, no fallback
# tls_server_name = "YOUR-DOMAIN" # 可选 校验用服务器名 / optional name checked against the certificate
# tls_client_cert = "path/to/client-cert.pem" # 可选 mTLS客户端证书链，须与tls_client_key同给 / optional mTLS client cert chain, needs tls_client_key
# tls_client_key = "path/to/client-key.pem"   # 可选 mTLS客户端私钥（chmod 600），须与tls_client_cert同给 / optional mTLS client key (chmod 600), needs tls_client_cert
```

配置文件里有 token，不要提交到任何仓库，也不要发给别人。在 Unix 上配置文件能被组或其他用户读到时程序会警告，请 `chmod 600 client.toml`。token 也可以用环境变量 `YUANQI_TOKEN` 传（顺序：命令行 > 环境变量 > 配置文件）。

The config file holds your token — never commit it to a repository and never send it to anyone. On Unix the program warns if the config file is group- or world-readable; `chmod 600 client.toml`. The token can also come from the `YUANQI_TOKEN` environment variable (order: CLI > environment > config file).

### 每台客户端的资源上限 · Per-Client Resource Caps

内置上限，超出的请求会被拒绝并说明原因：转发 64 条（TCP+UDP+域名合计）、并发流 512 条、并发 shell 8 个、并发文件传输 8 个、桌面会话 4 个、剪贴板同步会话 4 个。待处理的操作请求 120 秒过期（剪贴板同步会话是长会话，不受此限）。慢消费者不会让内存无限增长：转发/文件/shell 数据在队列满时暂停读取来源；中继路径队列满时关闭那一条流或传输并记日志，控制通道不受影响；桌面只保留最新一帧，旧帧直接丢弃。

Built-in caps; requests beyond them are refused with a reason: 64 forwards (TCP+UDP+domains combined), 512 concurrent streams, 8 concurrent shell runs, 8 concurrent file transfers, 4 desktop sessions, 4 clipboard sync sessions. Pending operator requests expire after 120 seconds (clipboard sync sessions are long-lived and exempt). A slow consumer cannot grow memory without bound: forward/file/shell producers pause reading their source when the queue is full; on relay paths a full queue closes that one stream or transfer and logs it, leaving the control channel unaffected; desktop keeps only the latest frame and drops stale ones.

## 隧道广度：UDP、域名路由、热重载、限速、仪表盘 · Tunnel Breadth: UDP, Domain Routing, Hot Reload, Rate Limits, Dashboard

### UDP 转发 · UDP Forwarding

客户端 `--udp-forward 远程端口:本地主机:本地端口`（可重复，本地主机可省略）把服务端的公网 UDP 端口转到本地 UDP 服务，适合 DNS、游戏、VoIP 这类 UDP 协议：

Client `--udp-forward remote-port:local-host:local-port` (repeatable; local host may be omitted) forwards a public UDP port on the server to a local UDP service — for DNS, games, VoIP, and other UDP protocols:

```sh
yuanqi-shenkong client --server YOUR-SERVER:7000 --token YOUR-SECRET-TOKEN \
  --udp-forward 5353:127.0.0.1:53
```

规则与上限（防放大/滥用，全部内置）：每个发送者地址映射一个会话，回复从公网端口原样发回；会话 60 秒无流量回收；每条转发最多 256 个会话、每台客户端最多 1024 个；单个数据报上限 32 KiB，超了直接丢；每会话每秒最多 1000 个数据报（双向合计），超了丢弃并计数。数据报永不排队：控制通道忙时宁可丢包也不积压。特权远程端口（小于 1024）默认拒绝、`[server.client_ports]` 白名单同样适用，与 TCP 转发完全一致。注意 UDP 没有连接概念：本地服务没开时数据报会被丢弃，发送方只会看到超时，这和直连 UDP 一样。

Rules and caps (anti-amplification/abuse, all built in): each sender address maps to one session and replies leave from the public port; sessions reap after 60 seconds idle; at most 256 sessions per forward and 1024 per client; datagrams cap at 32 KiB (larger ones drop); at most 1000 datagrams per second per session (both directions combined), excess dropped and counted. Datagrams never queue: under load they drop rather than pile up. Privileged remote ports (below 1024) are refused by default and `[server.client_ports]` allowlists apply, exactly as for TCP. Note UDP has no connections: if the local service is down, datagrams simply drop and the sender sees a timeout, same as direct UDP.

### HTTP/HTTPS 域名路由 · HTTP/HTTPS Domain Routing

服务端开网关端口，客户端声明域名，多个域名共用一个公网端口、按域名分发到不同客户端/本地服务：

The server opens gateway ports and clients claim domains, so many domains share one public port and dispatch to different clients/local services by name:

```sh
# 服务端 / server
yuanqi-shenkong server --listen 0.0.0.0:7000 --token YOUR-SECRET-TOKEN \
  --http-port 8080 --https-port 8443
# 客户端甲 / client A
yuanqi-shenkong client --server YOUR-SERVER:7000 --token YOUR-SECRET-TOKEN \
  --http-domain app.example.com:127.0.0.1:8080 \
  --https-domain app.example.com:127.0.0.1:8443
# 客户端乙 / client B
yuanqi-shenkong client --server YOUR-SERVER:7000 --token YOUR-SECRET-TOKEN \
  --http-domain blog.example.com:127.0.0.1:3000
```

- HTTP 网关只读请求头里的 `Host` 来选路，请求字节原样转发给本地服务；`Host` 缺失、重复或格式坏回 `400`，请求头超过 16 KiB 回 `431`，10 秒内没发完请求头断开。未知域名回 `404`。
- HTTPS 网关只读 TLS ClientHello 里的 SNI 选路，之后整条连接原样透传：服务端不解密、不终止 TLS、看不到明文。本地服务必须自己持有该域名证书并终止 TLS。未知 SNI、没有 SNI、ClientHello 格式坏或被拆到多个 TLS 记录里，连接直接断开（服务端没有该域名证书，无从应答）。域名大小写不敏感，末尾的点会被去掉；通配符域名不支持，请逐个声明。
- 域名绑定规则：只有已鉴权的隧道客户端能声明，且对应网关必须已开启（没开网关声明会被明确拒绝）。先到先得：先声明者占用，后来者冲突被拒绝、且不透露占用者是谁；同一客户端重复声明同一域名视为更新本地目标。声明随会话断开自动释放。多租户时用 `[server.client_domains]` 把每台客户端能声明的域名圈死（条目 `example.com` 允许它本身和任意子域名，不允许 `badexample.com`），再配每客户端 token，防抢注。
- 域名规格 `域名:本地主机:本地端口`，本地主机可省略（默认 127.0.0.1），IPv6 本地主机写 `域名:[::1]:端口`。

- The HTTP gateway reads only the `Host` header to route, then forwards the request bytes untouched to the local service. Missing, duplicate, or malformed `Host` gets `400`; a request head over 16 KiB gets `431`; a head not finished within 10 seconds is dropped. Unknown domains get `404`.
- The HTTPS gateway reads only the SNI in the TLS ClientHello to route, then passes the whole connection through untouched: the server never decrypts, never terminates TLS, and sees no plaintext. The local service must hold the domain's certificate and terminate TLS itself. Unknown SNI, missing SNI, a malformed ClientHello, or one fragmented across TLS records closes the connection (the server holds no certificate for that name and cannot answer). Domains are case-insensitive and a trailing dot is stripped; wildcard domains are not supported — claim each name.
- Claim rules: only authenticated tunnel clients may claim, and the matching gateway must be enabled (claiming with the gateway off is refused with a reason). First claimant wins; a conflicting claim is rejected without revealing the owner; re-claiming your own domain updates its local target. Claims release automatically when the session ends. For multi-tenant setups, fence each client with `[server.client_domains]` (entry `example.com` allows itself and any subdomain, not `badexample.com`) plus per-client tokens to prevent squatting.
- Domain spec is `domain:local-host:local-port`; local host may be omitted (default 127.0.0.1); write an IPv6 local host as `domain:[::1]:port`.

### 配置热重载 · Config Hot Reload

服务端和客户端用 `--config` 启动后，程序每秒检查配置文件内容（按内容哈希，不是看修改时间），保存即生效，不用重启、不用断开客户端：

When the server or client runs with `--config`, the file content is polled every second (by content hash, not mtime) and edits take effect on save — no restart, no client disconnect:

- 服务端可热改：`allow_privileged_ports`、`[server.client_ports]`、`[server.client_domains]`、`[server.client_rates]`、`rate_limit_bps`、`tunnel_rate_limit_bps`、`http_port`、`https_port`、`dashboard` / `dashboard_listen` / `dashboard_token`。新网关/仪表盘端口会先试绑，绑不上整单拒绝、旧配置继续跑。规则收紧后不再合规的已有转发/域名会被摘掉并通知客户端（会话不断，日志有记录）；规则放宽不会自动恢复已被摘掉的转发，客户端下次重连或改自己的配置时重新注册。
- 客户端可热改：`forward`、`udp_forward`、`http_domain`、`https_domain`、`rate_limit_bps`。新增/改目标先向服务端注册并等确认，全部成功才切换本地规则；有任何一条被服务端拒绝，整单回滚（新加的注销、改过的恢复旧目标），旧转发照常工作。删除的转发最后注销。
- 不能热改（改了整单拒绝、保留旧配置）：服务端 `listen`、`bind`、token、每客户端 token、TLS 证书相关；客户端 `server`、`token`、`name`、`file_root`、shell/files/desktop 开关、TLS 相关。这些要改请重启进程。文件里没写这些键视为没改（命令行/环境变量给的值不受影响）。
- 全文件语义：热重载按文件当前内容整体生效。删掉 `http_port` 就是关网关，删掉限速键就是不限速，删掉转发列表就是清空转发——和重启后读同一份文件的效果一致。
- 重载失败（TOML 写错、校验不过、端口被占、服务端拒绝）保留旧配置并在日志报错；同一份坏文件不会反复重试，改好保存后自动再试。配置文件被删掉时保持现配置并警告。

- Server-reloadable: `allow_privileged_ports`, `[server.client_ports]`, `[server.client_domains]`, `[server.client_rates]`, `rate_limit_bps`, `tunnel_rate_limit_bps`, `http_port`, `https_port`, `dashboard` / `dashboard_listen` / `dashboard_token`. New gateway/dashboard listeners are pre-bound; if a bind fails the whole reload is rejected and the old configuration keeps running. Existing forwards/domains that no longer comply with tightened rules are removed and the client is notified (session stays up, logged); loosening rules does not resurrect removed forwards — they re-register on the client's next reconnect or its own config edit.
- Client-reloadable: `forward`, `udp_forward`, `http_domain`, `https_domain`, `rate_limit_bps`. Adds and target changes register with the server and wait for confirmation first; local rules switch only when all succeed. If the server refuses any of them, the whole reload rolls back (adds unregistered, changes restored) and old forwards keep working. Removals unregister last.
- Not reloadable (changing them rejects the whole reload, old config kept): server `listen`, `bind`, tokens, per-client tokens, TLS material; client `server`, `token`, `name`, `file_root`, shell/files/desktop switches, TLS settings. Restart the process for those. Omitting these keys from the file counts as unchanged (values from CLI/environment are unaffected).
- Full-file semantics: a reload applies the file as it currently stands. Deleting `http_port` closes the gateway, deleting a rate key unlimits, deleting the forward list clears forwards — exactly what a restart with the same file would do.
- A failed reload (bad TOML, failed validation, port taken, server refusal) keeps the old configuration and logs the error; the same bad file is not retried until it changes again. Deleting the config file keeps the current configuration with a warning.

### 限速 · Rate Limiting

令牌桶限速，单位字节/秒，`0` 或不配就是不限速（默认不限）。突发额度约为四分之一秒的速率（夹在 4 KiB 到 256 KiB 之间），短时小请求不受影响，持续大流量被压到设定速率：

Token-bucket rate limiting in bytes/second; `0` or unset means unlimited (the default). The burst allowance is about a quarter-second of rate (clamped to 4 KiB..256 KiB), so short small requests pass untouched while sustained bulk is held to the configured rate:

- 服务端 `--rate-limit-bps N`：每台客户端一个上限（双向各一个桶）；`--tunnel-rate-limit-bps N`：每条 TCP/UDP 转发、每个域名一个上限；`[server.client_rates]` 给单台客户端单独定额（覆盖 `--rate-limit-bps`）。配置键同名：`rate_limit_bps`、`tunnel_rate_limit_bps`。
- 客户端 `--rate-limit-bps N`（配置键同名）：客户端自限，服务端限速与客户端自限同时生效、取更严的那个效果。
- 只限隧道数据（TCP 转发、UDP 数据报、域名流量）。控制帧、保活 Ping、远程 shell/文件/桌面不限速——限速再狠，控制通道和远程控制都不受影响。
- TCP 超速表现为变慢（背压），数据不丢；UDP 超速数据报直接丢弃并计数（和 UDP 本性一致，应用层自己重传）。热重载改限速对已连接客户端和已有隧道立即生效。

- Server `--rate-limit-bps N` caps each client (one bucket per direction); `--tunnel-rate-limit-bps N` caps each TCP/UDP forward and each domain; `[server.client_rates]` overrides the per-client cap for named clients. Config keys share the names: `rate_limit_bps`, `tunnel_rate_limit_bps`.
- Client `--rate-limit-bps N` (same config key) self-limits; server and client limits compose, the stricter one wins in effect.
- Only tunnel data is limited (TCP forwards, UDP datagrams, domain traffic). Control frames, keepalive pings, and remote shell/file/desktop are never limited — however tight the limit, the control channel and remote control stay responsive.
- Excess TCP slows down (backpressure) without loss; excess UDP datagrams drop and are counted (matching UDP semantics; the application retransmits). Hot-reloading a limit retunes connected clients and live tunnels immediately.

### 仪表盘 · Dashboard

服务端 `--dashboard` 开启只读状态页，默认关、默认只听回环：

Server `--dashboard` enables a read-only status page, off by default and loopback-only by default:

```sh
yuanqi-shenkong server --listen 0.0.0.0:7000 --token YOUR-SECRET-TOKEN --dashboard
# 打开 http://127.0.0.1:7500/ 看页面，/api/status 是 JSON 快照
# Open http://127.0.0.1:7500/ for the page; /api/status is the JSON snapshot
```

- 页面和 JSON 显示：版本、运行时长、控制监听地址、网关端口、是否要求 mTLS、每台客户端的名字/对端地址/转发与域名/活跃流与 UDP 会话数/UDP 丢弃数/限速/流量，以及总流量。5 秒自动刷新。只读：只有 GET，其他方法回 405；改不了任何配置。
- `--dashboard-listen 地址` 改监听地址。绑非回环地址（如 `0.0.0.0:7500`）必须同时设 `--dashboard-token`（至少 32 字符），否则启动/热重载直接拒绝——远程访问默认关，开了必须鉴权。设了 token 后，回环访问也要带请求头 `Authorization: Bearer <token>` 或 `X-Dashboard-Token: <token>`，没带或带错回 401。浏览器直接打开页面时没法带头，远程查看请用能带头的工具（如 `curl -H "Authorization: Bearer <token>"`）或 SSH 端口转发到回环再看。
- 快照里没有 token、私钥、文件路径。仪表盘是明文 HTTP：远程暴露时 token 和拓扑信息在网络上是明文，务必配合防火墙/VPN/SSH 转发，别直接裸奔公网。
- 配置键：`dashboard = true`、`dashboard_listen`、`dashboard_token`，三者都可热重载。

- The page and JSON show: version, uptime, control listen address, gateway ports, whether mTLS is required, each client's name/peer/forwards and domains/active streams and UDP sessions/UDP drop count/rate limit/traffic, and total traffic. Auto-refresh every 5 seconds. Read-only: GET only, other methods get 405; nothing can be changed through it.
- `--dashboard-listen ADDRESS` changes the bind address. Binding a non-loopback address (e.g. `0.0.0.0:7500`) requires `--dashboard-token` (at least 32 characters) or startup/reload refuses outright — remote access is off by default and authenticated when on. Once a token is set, even loopback requests must send `Authorization: Bearer <token>` or `X-Dashboard-Token: <token>`; missing or wrong tokens get 401. A browser cannot attach headers by just opening the page, so for remote viewing use a header-capable tool (e.g. `curl -H "Authorization: Bearer <token>"`) or SSH-forward to loopback first.
- The snapshot contains no tokens, private keys, or filesystem paths. The dashboard is plain HTTP: exposed remotely, the token and topology cross the network in plaintext — put it behind a firewall/VPN/SSH forward, never bare on the public internet.
- Config keys: `dashboard = true`, `dashboard_listen`, `dashboard_token`; all three hot-reload.

## 操作端 · Operator Usage

操作端命令最省事也是粘贴连接码：`yuanqi-shenkong clients --code yq1.…`、`shell --code yq1.… -- echo hello`（单 token 码或操作端码都可以；客户端码会明确报错）。手动写法用**操作端 token** 连服务端：参数是 `--operator-token`（旧写法 `--token` 仍可作已不推荐的别名；双 token 模式下填的必须是操作端 token，客户端 token 会被拒绝；单 token 模式填那条通用 token）。再用 `--client` 选中一台已连接的客户端（按名字、数字 id 或对端地址）：只有一台客户端在线时可以省略，多于一台时必须显式指定，否则命令报错并列出在线客户端，绝不替你猜目标。服务端加了 `--no-operator` 时，操作端一律连不上。目标客户端还必须开启对应功能（`--enable-shell` / `--enable-files` / `--desktop`），没开启会被立即拒绝并说明原因。

操作端和客户端一样走 TLS、同一套信任流程：首次连接自签名服务端时在终端核对指纹并输入 `yes`（非交互脚本请预先配 `--tls-fingerprint`，否则会带着指纹和要加的参数直接报错）；`--tls-fingerprint` / `--tls-known-hosts` / `--tls-ca-cert` / `--tls-server-name` / `--tls-client-cert` / `--tls-client-key` 这些参数操作端命令都能用，含义见「TLS 与首次连接」。服务端开启 mTLS 时，操作端同样必须带客户端证书。

连接码也可以写进配置文件的 `[operator] code = "yq1.…"`，或用环境变量 `YUANQI_CODE` 传。服务端地址和操作端 token 也可以写进 `[operator]` 段，省得每次都敲；也可以用环境变量 `YUANQI_OPERATOR_TOKEN`（或操作端模式下的 `YUANQI_TOKEN`）传。顺序：命令行 > 环境变量 > 配置文件。

Operator commands also take a pasted connection code: `yuanqi-shenkong clients --code yq1.…`, `shell --code yq1.… -- echo hello` (a single-token code or an operator code; a client code fails with a clear message). Manually, they connect with the **operator token**: the flag is `--operator-token` (the old `--token` spelling remains as a deprecated alias; in dual-token mode the value must be the operator token and the client token is rejected, in single-token mode it is the one shared token). Pick a connected client with `--client` (by name, numeric id, or peer address): it may be omitted only when exactly one client is connected; with more than one it is required — the command fails and lists the connected clients rather than guessing a target. With `--no-operator` on the server, operators cannot connect at all. The target client must also have the matching feature enabled (`--enable-shell` / `--enable-files` / `--desktop`); a disabled feature is refused immediately with a reason.

Operators use TLS with the same trust flow as clients: on first connection to a self-signed server, compare the fingerprint in the terminal and type `yes` (pre-configure `--tls-fingerprint` for noninteractive scripts, or the command fails with the fingerprint and the flag to add). All operator commands accept `--tls-fingerprint` / `--tls-known-hosts` / `--tls-ca-cert` / `--tls-server-name` / `--tls-client-cert` / `--tls-client-key`; see "TLS and First Connection" for what they mean. When the server has mTLS on, operators need a client certificate too.

The connection code can live in the config file as `[operator] code = "yq1.…"` or come from the `YUANQI_CODE` environment variable. The server address and operator token can also live in the `[operator]` section so you do not type them every time, or come from the `YUANQI_OPERATOR_TOKEN` environment variable (or `YUANQI_TOKEN` in operator mode). Order: CLI > environment > config file.

```toml
# operator.toml
[operator]
# code = "yq1.…"  # 连接码（代替 server/operator_token/tls_fingerprint）/ connection code instead of the fields below
server = "YOUR-SERVER:7000"
operator_token = "YOUR-OPERATOR-TOKEN"
# 旧键 token = "..." 仍可作回退，但填的必须是操作端 token
# the old token = "..." key remains as a fallback, but must hold the operator token
# p2p = false  # 可选 P2P直连（默认关，客户端也要开启）/ optional P2P direct link (off by default; client must enable it too)
# tls_fingerprint = "SHA256:..."  # 可选 预期服务端指纹 / optional expected server fingerprint
# tls_known_hosts = "path/to/known_hosts.toml"  # 可选 pin保存文件 / optional pin store
# tls_ca_cert = "path/to/ca.pem"  # 可选 自定义CA / optional custom CA
# tls_server_name = "YOUR-DOMAIN" # 可选 校验用服务器名 / optional name checked against the certificate
# tls_client_cert = "path/to/client-cert.pem" # 可选 mTLS客户端证书链，须与tls_client_key同给 / optional mTLS client cert chain, needs tls_client_key
# tls_client_key = "path/to/client-key.pem"   # 可选 mTLS客户端私钥（chmod 600），须与tls_client_cert同给 / optional mTLS client key (chmod 600), needs tls_client_cert
```

```sh
yuanqi-shenkong --config operator.toml clients
yuanqi-shenkong --config operator.toml shell --client my-laptop -- echo hello
```

### 查看已连接客户端 · Listing Clients

```sh
yuanqi-shenkong clients --server YOUR-SERVER:7000 --operator-token YOUR-OPERATOR-TOKEN
```

输出每台已连接客户端的 id、名字和对端地址。后面所有命令的 `--client` 都从这里挑。

This prints each connected client's id, name, and peer address. Every later `--client` value comes from this list.

### 远程执行命令 · Remote Shell

```sh
yuanqi-shenkong shell --server YOUR-SERVER:7000 --operator-token YOUR-OPERATOR-TOKEN \
  --client my-laptop -- echo hello from the LAN
```

前提：目标客户端启动时加了 `--enable-shell`；没开的客户端会立即拒绝，操作端看到拒绝原因，命令以非零状态退出（退出码 1），不会挂起。

`--` 后面就是要在客户端上执行的命令。命令的 stdout 和 stderr 原样流式传回，退出码透传：命令以 3 退出，操作端进程也以 3 退出（0-255 范围内原样透传）；嵌套写法 `shell -- sh -c "exit 3"` 也正确报 3，参数的引号不会被拼坏。命令以客户端自身的权限运行，工作目录是客户端的文件根目录，标准输入是关闭的（读 stdin 的命令立刻读到 EOF，不会卡住）。拿到操作端 token 的人能在每台开启了 shell 的客户端上执行命令，请按 root 密码的标准保管操作端 token。日志只记录会话、客户端和退出码，不记录命令文本。

Prerequisite: the target client was started with `--enable-shell`; a client without it refuses immediately — the operator sees the reason and the command exits non-zero (exit code 1) and never hangs.

Everything after `--` is the command to run on the client. Its stdout and stderr stream back untouched, and the exit code is passed through: if the command exits with 3, the operator process exits with 3 (codes 0-255 pass through as-is); the nested form `shell -- sh -c "exit 3"` also correctly reports 3 — argument quoting is preserved. The command runs with the client's own privileges, with the client's file root as its working directory, and its stdin is closed (a command reading stdin gets EOF immediately instead of hanging). Anyone holding the operator token can run commands on every shell-enabled client, so guard the operator token like a root password. Logs record session, client, and exit code only, never the command text.

可选参数：

Options:

- `--shell`：在客户端上用哪个 shell，`auto`（默认；Unix 上是 sh，Windows 上是 cmd）、`sh`、`cmd`、`powershell`。比如在 Windows 客户端上跑 PowerShell：`--shell powershell -- Get-Process`。
- `--timeout N`：整个命令的超时秒数，默认 60，最长 3600（写得更大会被钳到 3600）。超时后命令连同它启动的整个进程树一起被杀掉，操作端收到原因说明并以退出码 1 结束。
- 输出上限：stdout+stderr 合计 10 MiB，超过后命令同样连进程树一起被杀掉，以退出码 1 结束并说明原因。
- 并发上限：每台客户端最多 8 个 shell 同时运行，超出的请求被拒绝。

- `--shell`: which shell to use on the client — `auto` (default; sh on Unix, cmd on Windows), `sh`, `cmd`, or `powershell`. For example, on a Windows client: `--shell powershell -- Get-Process`.
- `--timeout N`: timeout in seconds for the whole run, default 60, capped at 3600 (larger values are clamped to 3600). Past it, the command and its whole process tree are killed, the operator gets a reason, and exits with code 1.
- Output cap: 10 MiB of combined stdout+stderr; past it, the command and its process tree are killed, again exiting with code 1 and a reason.
- Concurrency cap: at most 8 shell runs per client at once; further requests are refused.

参数与引号：`--` 后面写多个词时，第一个是命令、其余是字面参数，操作端会按目标 shell（sh/cmd/PowerShell）自动给参数加引号，参数里的空格和引号原样保留，比如 Windows 客户端上 `-- echo hello world`、`--shell powershell -- Write-Output "hello world"` 都能正确执行。管道、重定向、`&&` 这类 shell 语法不要拆成多个词，要把整条命令写成一个引号字符串：`-- 'Get-Process | Select-Object -First 5'`。操作端和客户端系统不同、参数又带空格或引号时，请显式写 `--shell` 指定客户端的 shell。cmd 有个天生限制：`%VAR%` 在引号里照样会被展开，没法靠引号阻止。

Arguments and quoting: with several words after `--`, the first is the command and the rest are literal arguments; the operator quotes them for the target shell (sh/cmd/PowerShell), so spaces and quotes inside an argument survive — on a Windows client both `-- echo hello world` and `--shell powershell -- Write-Output "hello world"` run as written. Shell syntax (pipes, redirection, `&&`) must not be split into separate words; put the whole command in one quoted string: `-- 'Get-Process | Select-Object -First 5'`. When the operator and the client run different operating systems and an argument contains spaces or quotes, pass `--shell` explicitly. One cmd limitation is inherent: `%VAR%` expands even inside quotes and no quoting prevents that.

### 列目录 · Listing a Directory

```sh
yuanqi-shenkong ls --server YOUR-SERVER:7000 --operator-token YOUR-OPERATOR-TOKEN \
  --client my-laptop /some/dir
```

前提：目标客户端启动时加了 `--enable-files`；没开的客户端会立即拒绝并说明原因（列目录、下载、上传都是如此）。

路径相对于客户端的文件根目录（`--file-root`），不写路径则列根目录本身。超出根目录的路径（比如 `../../etc`）会被客户端拒绝。目录很大时列表会被截断并注明，不会把整条连接撑爆；单个条目读不了只跳过那一条。

Prerequisite: the target client was started with `--enable-files`; a client without it refuses immediately with a reason (likewise for download and upload).

The path is relative to the client's file root (`--file-root`); omit it to list the root itself. Paths escaping the root (such as `../../etc`) are refused by the client. A huge directory listing is truncated with a note instead of breaking the connection; an unreadable entry is skipped, not fatal to the whole listing.

### 下载文件 · Downloading a File

```sh
yuanqi-shenkong download --server YOUR-SERVER:7000 --operator-token YOUR-OPERATOR-TOKEN \
  --client my-laptop remote/path/file.txt [local/path]
```

第一个参数是客户端上的远程路径（相对于文件根目录），第二个可选参数是本地保存路径，不写则用远程文件名。传输按 32 KiB 分块，单个文件上限 100 MiB，全程用大小 + SHA-256 校验。下载先落在目标目录的临时文件里，校验通过才改名落盘：校验失败、中途断开、或收到的数据超过宣布的大小（会立即中止），都只删临时文件——原有同名文件不会被提前截断或毁掉，也不会留一个看似完整实则损坏的文件。整个下载有 10 分钟总期限。

The first argument is the remote path on the client (relative to the file root); the optional second argument is where to save it locally, defaulting to the remote file name. Transfers move in 32 KiB chunks, cap at 100 MiB per file, and are verified end to end with size + SHA-256. The download lands in a temp file in the target directory first and is renamed into place only after verification: a failed check, a dropped connection, or receiving more bytes than the announced size (which aborts immediately) deletes only the temp file — an existing file of the same name is never truncated or destroyed before verification, and no corrupt file is left behind looking complete. The whole download has a 10-minute total deadline.

### 上传文件 · Uploading a File

```sh
yuanqi-shenkong upload --server YOUR-SERVER:7000 --operator-token YOUR-OPERATOR-TOKEN \
  --client my-laptop local/file.txt [remote/path]
```

第一个参数是本地文件，第二个可选参数是客户端上的目标路径（相对于文件根目录），不写则用本地文件名。上传先落在客户端的临时文件里，只有大小和 SHA-256 都校验通过才改名落盘；目标的父目录必须已存在（不会自动建目录）；超过 10 分钟没有数据块的上传会被放弃，临时文件会被删除。同样有 100 MiB 单文件上限。

The first argument is the local file; the optional second argument is the target path on the client (relative to the file root), defaulting to the local file name. The upload lands in a temp file on the client first and is only renamed into place after size and SHA-256 check out; the target's parent directory must already exist (directories are not created for you); an upload stalled for 10 minutes without chunks is abandoned and its temp file deleted. The same 100 MiB per-file cap applies.

文件访问的边界再强调一次：列目录、下载、上传都只能碰客户端文件根目录里面的东西，路径会规范化，`..` 和符号链接都逃不出去。给操作端的错误信息只含相对路径，不泄漏客户端的绝对路径。文件权限（执行位等）不随传输保留，落盘文件用默认权限。每台客户端最多 8 个文件传输并发。每次 shell 执行和文件传输都会记录在客户端日志中（不记命令文本），服务端也会记录每次操作请求。

The file-access boundary, once more: listing, downloading, and uploading can only touch what is inside the client's file root. Paths are canonicalized, and neither `..` nor symlinks can escape. Error messages to the operator contain relative paths only, never the client's absolute paths. File permissions (such as the executable bit) are not preserved across a transfer; the landed file gets default permissions. At most 8 file transfers run concurrently per client. Every shell run and file transfer is logged on the client (without command text), and the server logs every operator request.

### 远程桌面（命令行）· Remote Desktop (CLI)

前提：目标客户端启动时加了 `--desktop`（没开的客户端会拒绝会话并说明原因）。命令行操作端没有实时查看窗口：帧按顺序存成图片文件，供核查与调试；实时查看窗口在桌面端图形界面里。默认格式是无损差分（`diff`）：只传变化的矩形区域，静态画面一帧只有 12 字节载荷，重建画面与原画面逐像素一致，存盘时重建为 PNG。首帧、重连、分辨率变化是关键帧，最多连续 300 帧增量强制一个关键帧；增量被丢弃或损坏时整帧丢弃、保留上一幅完整画面并请求关键帧，绝不存撕裂的画面。差分只在操作端请求且客户端主人也选了 `diff` 时启用；任一端选了全帧格式、或对端是旧版本，就自动回退全帧（主人选的格式优先），帧头标明实际格式。

Prerequisite: the target client was started with `--desktop` (a client without it refuses the session with a reason). The CLI operator has no live viewer window: frames are saved in order as image files for verification and debugging; the live viewer is in the desktop GUI. The default format is lossless diff (`diff`): only changed rectangles are sent — a static screen is a 12-byte payload per frame — reconstruction is pixel-exact, and saved diff frames land as PNG. The first frame, a reconnect and a resolution change are keyframes, a keyframe is forced after at most 300 deltas, and a dropped or corrupted delta is discarded whole while the last complete picture is kept and a keyframe requested; a torn picture is never saved. Diff is used only when the operator requests it and the client owner also selected `diff`; if either end chose a full-frame format, or the peer is an older build, the session falls back to full frames (the owner's format wins), with the actual format stated in every frame header.

```sh
yuanqi-shenkong desktop --server YOUR-SERVER:7000 --operator-token YOUR-OPERATOR-TOKEN \
  --client my-laptop --frames 10 --out-dir ./desktop-frames
# --frames N     存 N 帧后停止（默认 10；0 = 不限帧数）
#                save N frames, then stop (default 10; 0 = no frame limit)
# --duration S   看 S 秒后停止（默认 0 = 不限时）
#                watch S seconds, then stop (default 0 = no time limit)
# --out-dir DIR  帧保存目录（默认 desktop-frames）
#                where frames land (default "desktop-frames")
# --fps N        请求帧率 1-60（默认 30） / requested fps 1-60 (default 30)
# --quality N    质量 1-100（默认 70；JPEG 质量，或 diff 压缩级别 1-33 快 / 34-85 均衡 / 86-100 最高） / quality 1-100 (default 70; JPEG quality, or diff compression level 1-33 fast / 34-85 balanced / 86-100 max)
# --format F     diff（默认，无损差分）、jpeg 或 png / diff (default, lossless), jpeg or png
```

`--frames` 和 `--duration` 至少要有一个非零（两个都为 0 会报错）。帧文件按捕获顺序命名为 `frame-000000.png`、`frame-000001.png`……（jpeg 格式则为 `.jpg`）。帧率与质量会被客户端钳制进合理范围（帧率 1-60，质量 1-100；diff 时质量是压缩级别，像素始终无损）；单帧超过 16 MiB 会被跳过，而不是拆断连接。`diff` 与 `png` 都是无损的；大面积噪声画面（视频、照片）无损差分可能比 JPEG 全帧更占带宽，这类场景显式选 `jpeg`（有损）。

At least one of `--frames` / `--duration` must be non-zero (both zero is an error). Frame files are named `frame-000000.png`, `frame-000001.png`, ... in capture order (`.jpg` for JPEG). FPS and quality are clamped by the client into sane ranges (fps 1-60, quality 1-100; for diff, quality is the compression-effort level and pixels stay lossless), and the effective value is the smaller of the client owner's setting and the operator's request — the operator cannot raise it past the owner's cap. When the link cannot keep up, capture automatically steps fps, compression level and resolution down (half resolution at most) and recovers gradually; the newest frame wins, stale frames are dropped instead of queued, and keyboard/mouse input rides a priority lane, and the remote cursor position syncs separately for local drawing. A frame over 16 MiB is skipped instead of breaking the connection. `diff` and `png` are lossless; large noisy areas (video, photos) can cost more lossless-diff bandwidth than JPEG full frames, so pick `jpeg` (lossy) explicitly for that workload.

发输入事件用 `--input`（可重复，按顺序执行；第一帧到达后才发送）：

Send input events with `--input` (repeatable, executed in order, sent after the first frame arrives):

```sh
yuanqi-shenkong desktop --server YOUR-SERVER:7000 --operator-token YOUR-OPERATOR-TOKEN \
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

### 多显示器 · Multiple Displays

客户端有多块屏幕时，默认把所有显示器按真实相对位置拼接成一幅画布（单屏机器与以前一样；Windows 以前只显示主屏，现在默认全部拼接）。先看列表，再选屏；观看中途切换也可以，下一帧是新画布尺寸的关键帧，键鼠坐标按所选屏位置自动偏移。所选屏中途被拔掉时会话不断开，自动回退全部拼接并提示。桌面端图形界面 Desktop 页、安卓远程桌面页都有显示器选择器（默认“全部拼接”，点“刷新”重新读列表），命令行这样用：

When the client has more than one screen, all displays are stitched into one canvas at their real relative positions by default (a single-display machine behaves as before; on Windows the default used to be the primary display only and is now the stitched canvas). List first, then pick; switching mid-session works too — the next frame is a keyframe at the new canvas size, and input coordinates are offset by the chosen display's position. If the chosen display is unplugged mid-session, the session stays up, falls back to the stitched canvas, and says so. The desktop GUI's Desktop tab and the Android remote-desktop page both have a display selector (default "all stitched", Refresh re-reads the list); on the CLI:

```sh
# 看这台客户端有几块屏 / list the client's displays
yuanqi-shenkong desktop --server YOUR-SERVER:7000 --operator-token YOUR-OPERATOR-TOKEN \
  --client my-laptop --list-monitors
# 只看 1 号屏 / watch display 1 only
yuanqi-shenkong desktop --server YOUR-SERVER:7000 --operator-token YOUR-OPERATOR-TOKEN \
  --client my-laptop --monitor 1 --frames 10
# --monitor all（默认）全部拼接 / all displays stitched (the default)
```

输入坐标始终是当前画布的坐标：选了单屏，`move:100,200` 就是那块屏上的 (100, 200)，客户端自动加上这块屏在桌面里的位置。对端是旧版本（客户端或服务端任一不支持多屏）时列表请求不会有回应，操作端等几秒后明确提示并继续按默认画面观看，不会断连；选了不存在的屏会被拒绝并说明原因，画面保持不变。Linux 枚举走 XRandR（运行时加载，没有这个库时按单屏处理）；没有显示设备时列表与会话都会被明确拒绝，不会崩溃。

Input coordinates are always in the current canvas: with one display selected, `move:100,200` means (100, 200) on that display, and the client adds the display's desktop position itself. With an older peer (client or server without multi-monitor support) the list request goes unanswered; the operator says so after a few seconds and keeps watching the default view — never a dropped connection. Picking a display that does not exist is refused with a reason and the view is unchanged. Linux enumeration uses XRandR (loaded at runtime; without that library the machine counts as single-display), and with no display at all both the list and the session are refused with a reason instead of crashing.

## P2P直连 · P2P Direct Link

P2P直连是可选的远程控制数据面：操作端与客户端两端都开启时，双方经服务端信令交换候选地址、尝试UDP打洞，成功后远程 shell、文件列目录/下载/上传、远程桌面、显示器列表与剪贴板同步走加密直连；失败、超时、任一端没开或直连中断时自动回退服务端中继。默认关闭，未开启时不发信令、不开UDP打洞，行为与纯中继完全一致。公网访客触发的TCP/UDP/域名转发不走直连，始终经服务端中继；安卓作为客户端仍只提供shell/文件，不提供桌面分享与剪贴板serving，安卓作为操作端则可直连支持这些功能的Rust客户端。

A P2P direct link is an optional remote-control data plane: when both the operator and client ends enable it, the two ends exchange candidate addresses through server signalling and attempt UDP hole punching. On success, remote shell, file list/download/upload, remote desktop, monitor listing, and clipboard sync ride the encrypted direct channel; on failure, timeout, either end having it off, or a mid-session drop, traffic falls back to the server relay automatically. It is off by default, and while off there is no signalling and no UDP punching — behaviour is exactly relay-only. Public TCP/UDP/domain forwarding triggered by outside visitors never goes direct and always relays through the server. Android as a client still serves only shell/files, not desktop sharing or clipboard serving; Android as an operator can go direct to a Rust client that supports those features.

### 开启方式 · Turning It On

```sh
# 客户端 / client
yuanqi-shenkong client --server YOUR-SERVER:7000 --token YOUR-SECRET-TOKEN \
  --name my-laptop --enable-shell --enable-files --p2p

# CLI操作端：每个子命令各自加 --p2p / CLI operator: add --p2p per subcommand
yuanqi-shenkong shell --server YOUR-SERVER:7000 \
  --operator-token YOUR-OPERATOR-TOKEN --client my-laptop --p2p -- echo hello
yuanqi-shenkong ls --server YOUR-SERVER:7000 \
  --operator-token YOUR-OPERATOR-TOKEN --client my-laptop --p2p /
yuanqi-shenkong desktop --server YOUR-SERVER:7000 \
  --operator-token YOUR-OPERATOR-TOKEN --client my-laptop --p2p
```

```toml
[client]
p2p = true

[operator]
p2p = true
```

桌面GUI在连接卡（操作端）与「本机客户端」卡各有一个P2P开关，并显示状态行；安卓应用在连接页有两个开关（本机客户端/操作端），随配置档案保存。客户端一侧改开关需要重启客户端，配置热重载会拒绝；GUI/安卓操作端开关实时生效，关掉会立即断开已有直连并回退中继。客户端列表里`[直连 direct]`表示当前走直连，`[中继 relay]`表示操作端开关已开但当前仍走中继；操作端开关关闭时不显示中继标识。状态行与日志栏会记录直连建立、回退原因与对端地址。

The desktop GUI has one P2P switch in the Connection card (operator) and one in the This machine card, plus a status line. The Android app has two switches on the Connect tab (this-device client / operator), saved per profile. Changing the client-side switch needs a client restart and config hot reload rejects it; the GUI/Android operator switch is live, and turning it off drops existing direct links immediately and falls back to relay. In client lists, `[直连 direct]` means traffic is currently direct and `[中继 relay]` means the operator switch is on but traffic is still relayed; no relay badge is shown while the operator switch is off. Status lines and the log record direct-link establishment, fallback reasons, and the peer address.

### 建链、回退与断链语义 · Establishment, Fallback, and Drop Semantics

GUI、安卓与常驻操作会话在首次向某台客户端发远程控制请求时触发建链；触发的那次请求可能先走中继，后续请求在链建好后走直连。CLI一次性命令在发请求前先尝试建链：成功打印`[p2p] direct link to client …`并走直连；失败打印`[p2p] …; staying on relay`并照常走中继，命令本身不因打洞失败而失败。

直连中途断开时，GUI/常驻会话与安卓操作端会把桌面与剪贴板自动经中继按原会话重启；shell、文件列目录/下载/上传与显示器列表不能无损续传，会明确失败并提示重跑。CLI一次性命令中途断链会报错，需要重跑；它不会把已开始的shell或文件传输悄悄切到中继续传。

The GUI, Android, and long-lived operator sessions start punching on the first remote-control request to a client; that triggering request may still ride the relay, and later requests go direct once the link is up. One-shot CLI commands punch before sending the request: on success they print `[p2p] direct link to client …` and go direct; on failure they print `[p2p] …; staying on relay` and proceed over the relay — the command does not fail just because punching did.

If a direct link drops mid-session, the GUI, long-lived sessions, and the Android operator restart desktop and clipboard automatically over the relay with the same session. Shell, file list/download/upload, and monitor listing cannot resume losslessly, so they fail explicitly and must be run again. A one-shot CLI command whose direct link drops mid-command reports an error and must be re-run; it never silently continues a started shell or file transfer over the relay.

### 安全、服务端UDP与NAT限制 · Security, Server UDP, and NAT Limits

信令走已认证的TLS控制通道。服务端生成一次性会话与打洞令牌，令牌30秒有效、绑定会话、转发应答后立即失效；两端用临时X25519协商，经HKDF-SHA256派生分方向AES-256-GCM密钥，包头参与认证，未验证或重放的UDP包被丢弃。没有明文直连、没有安全降级；服务端只做信令协调，不掌握临时私钥或共享密钥，不能解密直连数据。每台客户端最多4条直连，服务端待处理信令每操作端/每客户端各最多4个。旧端会忽略不认识的P2P信令帧并保持连接，操作端等不到回应后保持中继；要直连，服务端、客户端、操作端都应升级，客户端开关关闭时会明确拒绝。

服务端还会在控制端口的UDP twin上回答地址反射探针，帮助两端发现公网映射地址。部署时放行服务端控制端口的UDP；服务端在NAT后时，同样转发同端口UDP。不放行也能尝试，但只能靠服务端观察到的IP、局域网地址与loopback，打洞成功率下降。开启P2P会把两端候选IP地址经服务端交换给对端，服务端与对端都能看到这些地址；介意地址暴露就不要开启。

锥形NAT、同一局域网、有公网地址的机器较容易打通。对称NAT、严格防火墙、运营商CGNAT、UDP被封，或只有IPv6可达时，大概率打不通并回退中继；候选地址目前只做IPv4。回退是正常结果，不是故障；先确认两端开关都开、服务端UDP端口放行，再看状态行/日志里的回退原因。

Signalling rides the authenticated TLS control channel. The server mints a one-time session and punch token; the token is valid for 30 seconds, bound to the session, and invalidated as soon as the answer is relayed. The ends run ephemeral X25519 agreement and derive per-direction AES-256-GCM keys with HKDF-SHA256; packet headers are authenticated, and unverified or replayed UDP packets are dropped. There is no plaintext direct mode and no security downgrade. The server only coordinates signalling, never holds the ephemeral private keys or shared secret, and cannot decrypt direct traffic. At most 4 direct links per client, and at most 4 pending signalling attempts per operator and per client on the server. An old peer ignores unknown P2P signalling frames and stays connected, and the operator keeps relaying when no answer arrives; for direct links, upgrade server, client, and operator. A client with the switch off refuses explicitly.

The server also answers address-reflection probes on the UDP twin of its control port, helping each end learn its public mapped address. Allow UDP on the server control port when deploying, and forward the same UDP port if the server is behind NAT. Punching is still attempted without it, but only from the server-observed IP, LAN addresses, and loopback, so success rates drop. Enabling P2P exchanges each end's candidate IP addresses through the server to the peer; both the server and the peer can see them. Leave it off if that exposure is unacceptable.

Cone NAT, the same LAN, and machines with public addresses punch through most easily. Symmetric NAT, strict firewalls, carrier-grade NAT, blocked UDP, or IPv6-only reachability will usually fail and fall back to relay; candidates are IPv4-only for now. Fallback is a normal outcome, not a fault: first confirm both switches are on and the server UDP port is allowed, then read the fallback reason in the status line or log.

## 桌面端图形界面 · Desktop GUI

图形界面程序叫 `yuanqi-gui`，Linux 和 Windows 包里都有（见“拿到软件”）。它提供与命令行相同的能力——隧道客户端、远程 shell、文件浏览、远程桌面查看——不用记命令。界面是主流远控/工具软件式的浅色主题（白/浅灰底、深色文字、蓝色主按钮，logo 保留定版）：顶部常驻操作端、本机客户端和当前目标状态；左侧依次是连接、已连接客户端、本机客户端与端口转发；右侧 Shell / Files / Desktop 三个大按钮一键切换。连接建立后，右侧常驻流量卡，显示最近 2 分钟上传/下载曲线、当前速率、本次合计、峰值，以及操作端/本机客户端分角色明细；未连接时流量卡也不会消失。桌面端流量按 TLS 密文在 socket 层计数（安卓按解密后的帧字节计数，两边数字口径不同，见安卓一节）。窗口图标和程序图标使用元启深空 logo。双击或在终端运行即可：

The GUI program is `yuanqi-gui`, included in both the Linux and Windows packages (see "Getting the Software"). It offers the same capabilities as the CLI — tunnel client, remote shell, file browsing, remote desktop viewing — without memorizing commands. The light interface (white/light-grey surfaces, dark text, blue primary buttons; the logo keeps its own colours) is in the plain style of mainstream remote-control tools: operator, this-machine client, and target status stay in the header; connection, connected clients, this machine, and forwards are stacked on the left; large Shell / Files / Desktop buttons on the right switch in one click. Once connected, a traffic card stays visible with two-minute upload/download curves, current rates, session totals, peak rate, and per-role operator/client totals; it remains present while idle. Desktop traffic counts TLS ciphertext at the socket layer (Android counts decrypted frame bytes; the two are not directly comparable — see the Android section). The window and program icons use the Yuanqi Shenkong logo. Double-click it or run it from a terminal:

```sh
./yuanqi-gui
```

### 连接与选中客户端 · Connecting and Selecting a Client

连接卡默认只有一个**连接码**输入框加连接按钮：粘贴服务端打印的 `yq1.…`，服务器、指纹、token 自动填好，下方会显示识别到的服务器和角色。手动字段（Server、Client token、Operator token、TLS、P2P）收在「高级设置」折叠区：单 token 模式只填 Client token、Operator token 留空自动共用；双 token 模式两个都填且必须不同。填了连接码时以连接码为准，手动改高级字段前先清空连接码。

The Connection card defaults to one **connection code** box plus the connect button: paste the server's `yq1.…` and server, fingerprint, and token fill in automatically, with the recognized server and role shown underneath. Manual fields (Server, Client token, Operator token, TLS, P2P) live in the collapsed Advanced section: in single-token mode fill only the Client token and leave the Operator token empty to share it; in dual-token mode fill both, and they must differ. While a code is present it wins — clear it before editing the manual fields.

1. 在左侧“连接”卡粘贴连接码，点连接操作端按钮，顶部状态药丸会显示连接结果。连接码截断/损坏会当场报校验错误、不发起连接；拿客户端码当操作端用会明确报错（除非高级设置里另填了操作端 token）。手动填时展开高级设置填 Server 与 token。
2. 左侧 **Clients** 列表会显示当前已连接的客户端，点一个选中它，后面的 Shell / Files / Desktop 都作用在选中的这台上。目标客户端没开启对应功能（shell / files / desktop）时，请求会被拒绝并在界面上说明原因。
3. **启动本机客户端 Start client** 把本机也作为客户端连上去：用 Client token 登录，按左侧 Forwards 卡转发：卡片里四组列表都在明面上——TCP 转发、UDP 转发（格式与命令行 `--forward` / `--udp-forward` 相同）、HTTP 域名、HTTPS 域名（`域名:本机地址:本机端口`，需服务端先开网关端口），外加客户端自限速输入（字节/秒，空或 0 不限）；改完后重启本机客户端生效。卡片下方有仪表盘提示：仪表盘在服务端用 `--dashboard` 开启，默认 http://127.0.0.1:7500 只读查看。本机是否允许别人远程 shell / 传文件 / 看屏幕 / 同步剪贴板，由“本机客户端”卡里四个默认关闭的开关决定（shell、files、desktop、clipboard，与命令行的 `--enable-shell` / `--enable-files` / `--desktop` / `--clipboard` 对应），开启时会显示提醒。这样同一台机器既能当操作端看别人，也能被别人连。

1. In the Connection card on the left, paste the connection code and click Connect as operator; the header status pills show the result. A truncated/corrupt code fails with a checksum error on the spot and no connection is attempted; a client code used as an operator fails with a clear message (unless an operator token is also filled in under Advanced). To fill manually, expand Advanced settings and enter the Server and tokens.
2. The **Clients** list on the left shows the currently connected clients; click one to select it. Shell / Files / Desktop then act on the selected machine. If the target client has not enabled the matching feature (shell / files / desktop), the request is refused with the reason shown in the UI.
3. **Start client** also connects this machine as a tunnel client: it logs in with the Client token and forwards what the Forwards card on the left lists — all four lists are up front: TCP forwards and UDP forwards (same format as CLI `--forward` / `--udp-forward`), HTTP domains and HTTPS domains (`domain:local-host:local-port`, server gateway must be enabled), plus a client self rate-limit field (bytes/second, empty or 0 = unlimited); restart this-machine client after changing them. A hint under the card notes the dashboard: enabled server-side with `--dashboard`, read-only at http://127.0.0.1:7500 by default. Whether others may run shell commands, transfer files, watch this machine's screen, or sync its clipboard is controlled by four switches in the This machine card — shell, files, desktop, clipboard, matching the CLI's `--enable-shell` / `--enable-files` / `--desktop` / `--clipboard` — all off by default, with a warning shown when enabled. One machine can thus operate others and be operated at the same time.

### TLS 状态与首次连接确认 · TLS Status and First-Connection Confirmation

连接卡的高级设置里有一块 TLS 区域，显示当前连接的 TLS 状态、服务端证书完整指纹和信任方式（指纹 pin 还是 CA 校验）。用连接码连接时指纹已在码内锁定、严格核对，不走首次确认弹窗。设置里可以填：预期指纹（填了就必须精确匹配，不匹配直接连不上）、CA 证书路径（填了就严格校验证书链+主机名，不走首次确认）、服务器名（证书给域名签、你用 IP 连时填域名）、known-hosts 路径（pin 保存文件，留空用默认位置）、mTLS 客户端证书路径和私钥路径（服务端开启双向 TLS 时两个都要填，只填一个会报错；可以用浏览按钮选文件）。TLS 区会显示 mTLS 配置状态；连接成功后显示的状态以服务端确认为准（已验证 / 服务端未要求 / 未配置），本地配了不等于已通过。已保存的指纹会显示出来，旁边有「忘记已保存指纹」按钮——服务端正常轮换证书后，先带外核实，再点它删掉旧 pin 重新确认。

The connection card's Advanced section has a TLS area showing the current connection's TLS status, the server certificate's full fingerprint, and the trust method (fingerprint pin or CA verification). With a connection code the fingerprint is pinned inside the code and checked strictly, with no first-use dialog. Settings take: an expected fingerprint (if set, it must match exactly or the connection fails), a CA certificate path (if set, chain + hostname are verified strictly with no first-use confirmation), a server name (the domain, when the certificate was issued for a domain but you connect by IP), a known-hosts path (the pin store; empty means the default location), and the mTLS client certificate and key paths (both required when the server has mutual TLS on; only one set is an error; use the browse buttons to pick files). The TLS area shows the mTLS configuration status, and after connecting the status shown is what the server confirmed (verified / not required by the server / not configured) — local configuration alone never counts as verified. The saved fingerprint is shown with a forget-saved-fingerprint button next to it — after a legitimate server certificate rotation, verify out of band first, then use it to drop the old pin and re-confirm.

首次连接自签名服务端时，会弹出确认框显示完整指纹：拿它和服务端启动日志里的指纹逐字核对，一致才点确认；确认后保存 pin 并重新发起带 pin 校验的连接，token 只在这条连接上发送。指纹与已保存 pin 不一致时，只弹警告框、只能关闭，没有「仍然连接」——先带外核实服务端是不是真的换了证书，确认正常轮换后用忘记按钮删旧 pin 再重连。CA 校验（公开 CA 或你配的自定义 CA）通过时自动连接，不弹窗。操作端连接和本机客户端连接共用这套 TLS 设置与 pin。

On first connection to a self-signed server, a modal shows the full fingerprint: compare it character by character with the fingerprint in the server's startup log and confirm only if it matches. Confirming stores the pin and reconnects with pin verification; the token is sent only on that connection. If the fingerprint mismatches the saved pin, only a warning is shown and it can only be closed — there is no "connect anyway". Verify out of band that the server really changed certificates; once rotation is confirmed legitimate, forget the old pin and reconnect. When CA verification passes (public CA or your configured custom CA), it connects automatically with no dialog. The operator connection and this-machine client connection share these TLS settings and pins.


### 三个标签页 · The Three Tabs

- **Shell**：输入命令，在选中客户端上执行，输出和退出码直接显示在窗口里。选中客户端没开 `--enable-shell`（或图形界面里没勾 shell）时会显示拒绝原因。
- **Files**：浏览选中客户端的文件（相对它的文件根目录），可以下载到本机、把本机文件上传上去。选中客户端没开 `--enable-files` 时会被拒绝并说明原因。上传下载同样做大小 + SHA-256 全程校验，先落临时文件、校验通过才改名，失败只删临时文件，不毁原有同名文件。
- **Desktop**：实时看选中客户端的屏幕。点一下画面获得焦点后，鼠标点击和打字会发给远端。远端客户端必须用 `--desktop` 启动才分享屏幕；没开的会拒绝并说明原因。帧默认无损差分（diff，只传变化区域），也可切 JPEG/PNG 全帧，默认 30 fps；大面积噪声画面可切 JPEG 省带宽。Desktop 页还有「剪贴板同步」开关（默认关，与桌面会话独立，不看屏幕也能开）：目标客户端须用 `--clipboard` 启动，开启后两边复制的文本互相同步（上限 64 KiB），开关旁显示状态与字节数；开启时已有的剪贴板内容不推送，复制一次新的才同步。

- **Shell**: type a command, run it on the selected client, and see the output and exit code right in the window. If the selected client has not enabled `--enable-shell` (or the shell checkbox in its GUI), the refusal reason is shown.
- **Files**: browse the selected client's files (relative to its file root), download them here, or upload local files. If the selected client has not enabled `--enable-files`, requests are refused with a reason. Uploads and downloads are verified end to end (size + SHA-256) via a temp file renamed only after verification; a failed transfer deletes only the temp file and never destroys an existing file of the same name.
- **Desktop**: watch the selected client's screen live. Click the picture to focus it, then mouse clicks and typing are sent to the remote machine. The remote client must have been started with `--desktop` to share; one without it refuses with a reason. Frames are lossless diff by default (changed rectangles only), switchable to full-frame JPEG/PNG, at 30 fps by default; switch to JPEG to save bandwidth on large noisy areas. The Desktop tab also has a Clipboard sync switch (off by default, independent of the desktop session — it works without watching the screen): the target client must have been started with `--clipboard`; once on, text copied on either side syncs to the other (64 KiB cap), with status and byte counts beside the switch. Existing clipboard content is not pushed on enable; copy something new to sync it.

### 设置文件 · Settings File

图形界面的设置存在操作系统配置目录的 `yuanqi-shenkong/gui.toml` 里，你改设置时程序会自己写这个文件；文件包含两个 token，权限为仅本人可读（0600，所在目录 0700），保存是先写临时文件再改名，写坏了也不会把原文件弄丢：

GUI settings live in `yuanqi-shenkong/gui.toml` under the OS config directory. The app writes this file itself when you change settings; it holds both tokens and is written owner-only (0600, in a 0700 directory), via a temp file renamed into place so a failed save cannot destroy the original:

- Linux：`~/.config/yuanqi-shenkong/gui.toml`
- Windows：`%APPDATA%\yuanqi-shenkong\gui.toml`

```toml
connection_code = ""   # 连接码 yq1.…（填了以它为准）/ connection code; wins when set
server = "YOUR-SERVER:7000"
token = "YOUR-SECRET-TOKEN"            # Client token，至少32字符 / client token, 32+ chars
operator_token = "YOUR-OPERATOR-TOKEN" # Operator token，至少32字符 / operator token, 32+ chars
client_name = "gui-client"
file_root = "."
forwards = ["8080:127.0.0.1:80"]
udp_forwards = []
http_domains = []
https_domains = []
rate_limit_bps = ""
shell_enabled = false
files_enabled = false
desktop_enabled = false
desktop_fps = 5
desktop_quality = 70
desktop_format = "diff"
clipboard_enabled = false
shell = "auto"
# tls_client_cert = "path/to/client-cert.pem" # mTLS客户端证书路径 / mTLS client certificate path
# tls_client_key = "path/to/client-key.pem"   # mTLS客户端私钥路径 / mTLS client key path
```

其中 `connection_code` 是连接码（每个配置档案各存一条），`token` 是 Client token，`operator_token` 是 Operator token（留空时操作端回退用 Client token，即单 token 模式；双 token 服务端会拒绝回退的客户端 token，请补上 `operator_token`）。`shell_enabled` / `files_enabled` / `desktop_enabled` / `clipboard_enabled` 默认都是 `false`（`clipboard_enabled` 是本机作为客户端时是否允许剪贴板同步；操作端一侧的开关在 Desktop 页，每次手动打开、不保存）。

仓库里 `gui/config.example.toml` 是占位示例，照着填自己的值；真实文件不要提交到任何仓库。

Here `connection_code` is the connection code (one per profile), `token` is the Client token, and `operator_token` is the Operator token (empty means the operator falls back to the Client token — single-token mode; a dual-token server rejects that fallback, so fill `operator_token` in). `shell_enabled` / `files_enabled` / `desktop_enabled` / `clipboard_enabled` all default to `false` (`clipboard_enabled` is whether this machine, as a client, allows clipboard sync; the operator-side switch is on the Desktop tab, turned on manually each time and not persisted).

The repository's `gui/config.example.toml` is a placeholder example — fill in your own values, and never commit the real file.

左侧顶部有**配置档案**卡：每个档案存一套连接码、服务器、指纹、两个 token、转发和开关。可以新增（复制当前设置）、重命名、删除、切换；切换档案会断开当前连接，点连接即用新档案（一键切换连接）。旧版单配置自动迁移为「默认」档案。档案都存在同一个设置文件里（0600），token 不进日志、不进仓库。

The left column top has a **Profiles** card: each profile holds one full setup — connection code, server, fingerprint, both tokens, forwards, and switches. Add (copies current settings), rename, delete, and switch; switching disconnects the current connection, and Connect then uses the new profile (one-click switch-and-connect). An old single config migrates to a 默认 (default) profile automatically. All profiles live in the same settings file (0600); tokens never enter logs or the repository.

窗口底部有**日志栏**：内存环形缓冲（上限 64 KiB，旧行自动淘汰），只显示、不写文件，关掉程序就没了。连接、鉴权、指纹确认、断开和错误事件都会进日志（带 UTC 时间），方便排查；「复制全部」一键复制、「清除」一键清空。日志不记录 token、密码或剪贴板文本。

The window bottom has a **log column**: an in-memory ring buffer (64 KiB cap, oldest lines drop first), display-only and never written to disk — it is gone when the app closes. Connection, auth, fingerprint-confirmation, disconnect, and error events land there (UTC timestamps) for troubleshooting; Copy all copies it in one click, Clear empties it. The log never contains tokens, passwords, or clipboard text.

中文字体说明：程序启动时从系统加载 Noto Sans CJK（Linux 常见路径），找不到时中文标签显示为空白框，但功能不受影响。

Chinese text note: the app loads Noto Sans CJK from the system at startup; if none is found, Chinese labels show as boxes but everything still works.

图形界面的P2P开关有两处：连接卡高级设置里的是操作端开关（已连接时改动实时生效，关掉立即断开直连回退中继），「本机客户端」卡里的是本机作为客户端时的开关（改动后重启本机客户端生效）。连接卡下方有P2P状态行，客户端列表每行显示`[直连 direct]`或`[中继 relay]`标识，日志栏也会记录建链与回退；细节与NAT限制见「P2P直连」。

The GUI has two P2P switches: the switch in the Connection card's Advanced section is the operator switch (live while connected; turning it off drops direct links and falls back to relay at once), and the This machine card switch governs this machine as a client (takes effect when the local client restarts). A P2P status line sits under the Connection card, each client-list row shows a `[直连 direct]` or `[中继 relay]` badge, and the log records establishment and fallback; see "P2P Direct Link" for details and NAT limits.

## 安卓应用 · Android App

安卓应用的源代码在仓库的 `android/` 目录里，目前还没有发布的 APK，也还没有在真机上运行过。这一节写的是应用本身的用法；等 APK 出来后，装上就能照着用。

The Android app source lives in the repository's `android/` directory. No APK has been published yet and it has not run on a real device yet. This section documents how the app itself is used; once an APK exists, install it and follow along.

应用顶部常驻 logo、连接状态药丸；底部有“连接 / 设备 / 终端 / 文件 / 桌面”五个入口，任何页面都能一键到达。连接页和设备页还提供常用功能快捷按钮。只要隧道客户端或操作端任一连接建立，顶部下方就常驻流量卡，显示最近 2 分钟上传/下载曲线、当前速率与合计；断开后隐藏。安卓流量按解密后的帧字节计数（桌面端/命令行按 TLS 密文在 socket 层计数，两边口径不同）。启动图标和应用内品牌图使用元启深空 logo。

The app header always shows the logo and a colour-coded connection-status pill. Bottom navigation provides Connect / Devices / Terminal / Files / Desktop, each one tap from anywhere; the Connect and Devices screens also expose common shortcuts. Whenever either the tunnel-client or operator connection is up, a traffic card stays under the header with two-minute upload/download curves, current rates, and totals; it hides when disconnected. Android traffic counts decrypted frame bytes (desktop/CLI count TLS ciphertext at the socket layer; the two are not directly comparable). The launcher icon and in-app branding use the Yuanqi Shenkong logo.

连接页默认只有一个**连接码**输入框加连接按钮：粘贴服务端打印的 `yq1.…`，服务器、指纹、token 自动填好，下方显示识别到的服务器和角色；截断/损坏的连接码当场报校验错误、不发起连接。旁边有**扫码**入口占位：当前版本不申请相机权限，点它会说明请粘贴连接码（以后若加入扫码，会在点扫码时才申请相机权限）。每个配置档案各存一条连接码。手动字段收在「高级设置」折叠区：

- **客户端令牌**：手机作为隧道客户端加入服务端时使用。
- **操作端令牌**：手机查看设备、运行终端、传文件或看远程桌面时使用。单 token 模式留空即可（自动共用客户端令牌）；双 token 模式才填，且必须与客户端令牌不同。两者都至少 32 字符。
- 填了连接码时以连接码为准；手动改高级字段前先清空连接码。
- “远程终端”和“远程文件”开关默认关闭；只有明确开启后，其他操作端才能对这台手机执行受限命令或访问应用私有共享目录。安卓版不支持分享本机屏幕，桌面共享始终关闭。

The Connect screen defaults to one **connection code** box plus the connect button: paste the server's `yq1.…` and server, fingerprint, and token fill in automatically, with the recognized server and role shown underneath; a truncated/corrupt code fails with a checksum error on the spot and no connection is attempted. Beside it is a **scan** entry placeholder: this build requests no camera permission, and tapping it explains to paste the code instead (a future scan feature would ask for the camera permission at scan time). Each profile stores its own code. Manual fields live in the collapsed Advanced section, with separate **client-token** and **operator-token** fields (both at least 32 characters; in single-token mode leave the operator token empty to share the one token, in dual-token mode fill it and it must differ). While a code is present it wins — clear it before editing manual fields:

- **Client token**: used when the phone joins the server as a tunnel client.
- **Operator token**: used to list devices, run terminal commands, transfer files, or view a remote desktop. In single-token mode leave it empty to share the one token; in dual-token mode fill it (must differ from the client token).
- Remote terminal and remote files switches are off by default. Only after explicit opt-in can another operator run bounded commands on the phone or access its app-private shared directory. The Android app cannot share the phone screen; desktop sharing is always off.


连接页高级设置里有一张 TLS 卡，显示 TLS 状态和服务端证书完整指纹，可以填预期指纹（填了必须精确匹配；用连接码时指纹已在码内锁定），已保存的指纹旁有忘记按钮。卡里还有 mTLS 客户端证书：服务端开启双向 TLS 时，点「导入客户端证书（.p12）」用系统文件选择器选证书文件并输入文件密码（没有密码留空）；PEM 证书先在电脑上转成 .p12：`openssl pkcs12 -export -inkey client-key.pem -in client-cert.pem -out client.p12`。导入后私钥只存在本机系统密钥库里、不可导出，文件密码不保存；卡里会显示证书主体、指纹和到期时间，连接成功后显示服务器是否已验证这张证书。「清除客户端证书」可随时移除。证书是第二重身份，令牌仍然必填。导入走系统文件选择器，不需要任何新权限。首次连接自签名服务端时弹确认框：与服务端启动日志里的指纹逐字核对一致才确认，确认后保存 pin 并重新发起带 pin 校验的连接，token 只在这条连接上发送。指纹与已保存 pin 不一致时只弹警告、只能关闭，没有「仍然连接」；确认服务端正常轮换证书后，用忘记按钮删旧 pin 再重连确认。系统 CA 校验和主机名校验都通过（公开 CA 证书）时自动连接、不弹窗；私有 CA 证书则用预期指纹或首次确认 pin。隧道客户端和操作端共用这套 TLS 设置与 pin；旧版明文服务端连不上新版应用，新版应用也连不上旧版服务端，升级要一起升。


- **连接**：粘贴连接码点连接（或在高级设置里填服务端地址、令牌）、客户端名字、TCP 转发列表（`远程端口:本地主机:本地端口`，一行一条）、UDP 转发列表（同格式）和域名路由列表（`http 域名:本地主机:本地端口` 或 `https 域名:本地主机:本地端口`，一行一条，服务端须先开网关端口），设置远程终端/文件开关，点大按钮连接或断开；状态、错误和有界日志都在本页可见。域名被拒（已被占用、不在白名单、网关没开）会在日志和错误提示里写明。
- **设备**：列出当前连在服务端上的客户端，点一台选中它，再一键进入终端、文件或桌面。
- **终端**：在选中客户端上执行命令，可选 shell（`auto` / `sh` / `cmd` / `powershell`），stdout/stderr 流式显示，带退出码；目标未开启 shell 时明确显示拒绝原因。
- **文件**：列选中客户端目录（相对其文件根目录），下载文件（大小 + SHA-256 校验），用系统文件选择器上传；目标未开启文件访问时明确拒绝。
- **桌面**：看选中客户端的屏幕（对方须开启桌面共享）。默认无损差分（Diff），可切 JPEG/PNG 全帧；点按、拖动和输入框按键发送到远端。键位映射可切换 Linux X11 keysym / Windows 虚拟键码。桌面页还有「剪贴板文本同步」开关（默认关，与看屏幕独立）：对方客户端须用 `--clipboard` 启动，开启后手机与对方复制的文本互相同步（上限 64 KiB，超限丢弃并提示），开关下显示状态；开启时已有的剪贴板内容不推送。安卓只允许前台应用读剪贴板，应用退到后台时同步暂停。剪贴板同步不需要任何新权限。

The Connect tab's Advanced section has a TLS card showing TLS status and the server certificate's full fingerprint, with an expected-fingerprint field (if set, it must match exactly; with a connection code the fingerprint is already pinned inside the code) and a forget button next to the saved fingerprint. The card also holds the mTLS client certificate: when the server has mutual TLS on, tap "import client certificate (.p12)", pick the file in the system file picker, and enter its password (leave empty if it has none). Convert a PEM pair to .p12 on a computer first: `openssl pkcs12 -export -inkey client-key.pem -in client-cert.pem -out client.p12`. After import the private key lives only in the device system key store, non-exportable, and the file password is not stored; the card shows the certificate subject, fingerprint, and expiry, and after connecting whether the server verified it. "Clear client certificate" removes it at any time. The certificate is a second factor; the token is still required. Import uses the system file picker and needs no new permission. First connection to a self-signed server pops a confirmation dialog: compare the fingerprint character by character with the server's startup log and confirm only on an exact match; confirming stores the pin and reconnects with pin verification, and the token is sent only on that connection. A mismatch against the saved pin shows a warning that can only be closed — no "connect anyway"; after confirming a legitimate server certificate rotation, forget the old pin and reconnect to re-confirm. When system-CA and hostname verification both pass (a public-CA certificate), it connects automatically with no dialog; for a private-CA certificate, use the expected fingerprint or first-use pin confirmation. The tunnel client and operator share these TLS settings and pins; an old plaintext server cannot talk to the new app, nor the new app to an old server — upgrade together.

- **Connect**: paste a connection code and connect (or fill the server address and tokens under Advanced), client name, TCP forwards (`remote-port:local-host:local-port`, one per line), UDP forwards (same format), and domain routes (`http domain:local-host:local-port` or `https domain:local-host:local-port`, one per line; the server gateway must be enabled); set the remote-terminal/files switches; use the large connect/disconnect button. Status, errors, and a bounded log stay visible on this screen. A refused domain (already claimed, not allowlisted, gateway off) is explained in the log and error line.
- **Devices**: list clients currently connected to the server, tap one to select it, then jump to Terminal, Files, or Desktop in one tap.
- **Terminal**: run a command on the selected client with shell choice (`auto` / `sh` / `cmd` / `powershell`), streamed stdout/stderr, and exit code; a target without shell enabled shows the refusal reason.
- **Files**: list a selected client's directory relative to its file root, download with size + SHA-256 verification, and upload through the system file picker; a target without file access enabled is refused explicitly.
- **Desktop**: watch the selected client's screen (the target must enable desktop sharing). Lossless Diff by default, switchable to full JPEG/PNG frames; tap, drag, and typed keys are sent remotely. The key map can switch between Linux X11 keysyms and Windows virtual-key codes. The Desktop tab also has a clipboard text sync switch (off by default, independent of screen viewing): the target client must have been started with `--clipboard`; once on, text copied on the phone and on the target syncs both ways (64 KiB cap, oversize dropped with a notice), with status under the switch. Existing clipboard content is not pushed on enable. Android only lets a foreground app read the clipboard, so sync pauses while the app is in the background. Clipboard sync needs no new permission.

连接页高级设置里有**配置档案**区：每个档案存一套连接码、服务器、两个令牌、转发和开关，可以新增（复制当前设置）、重命名、删除、切换；切换档案会断开当前连接，点连接即用新档案。旧版单配置自动迁移为「默认」档案。档案存在应用私有存储里，其他应用读不到；令牌不进日志。

The Connect tab's Advanced section has a **Profiles** area: each profile holds one full setup — connection code, server, both tokens, forwards, and switches. Add (copies current settings), rename, delete, and switch; switching disconnects the current connection, and Connect then uses the new profile. An old single config migrates to a 默认 (default) profile automatically. Profiles live in app-private storage other apps cannot read; tokens never enter the log.

连接页底部有**日志栏**：内存环形缓冲（最多 500 行，旧行自动淘汰），只显示、不写文件，应用进程结束就没了。连接、鉴权、指纹确认和错误事件都会进日志（带时间），「复制全部日志」一键复制、「清除日志」一键清空，排查连接问题时把日志复制出来看最方便。日志不记录令牌、密码或剪贴板文本。

The Connect tab bottom has a **log column**: an in-memory ring buffer (500 lines max, oldest drop first), display-only and never written to disk — it is gone when the app process ends. Connection, auth, fingerprint-confirmation, and error events land there (timestamped); Copy all / Clear work in one tap, and copying the log out is the fastest way to diagnose a connection problem. The log never contains tokens, passwords, or clipboard text.

### 安卓权限 · Android Permissions

这个应用**只需要一个权限：网络**（`android.permission.INTERNET`）。这是安卓的普通权限，安装时就自动授予，不会弹框问你，也不用去系统设置里手动打开。它是必需的，因为应用做的所有事——隧道客户端、远程 shell、文件传输、看远程桌面——都是通过一条 TLS 加密连接（底层 TCP）连到服务端完成的，没有网络权限就什么都连不上。

除此之外，应用**不申请任何敏感权限**：没有无障碍服务、没有屏幕录制/截图、没有存储/文件访问、没有相机（扫码入口只是占位，点它只会提示粘贴连接码）、没有麦克风、没有定位、没有通讯录、没有悬浮窗（在其他应用上层显示）、没有通知、没有前台服务。也就是说，它看不到也控制不了你手机自己的屏幕；它只能连接你填的服务端，去看和操作那台已经同意共享的电脑。

两个实际使用中的提醒：

- 如果手机上装了防火墙、VPN 或省流量工具，并且它能按应用限制联网，要把这个应用放行，允许它访问网络，否则连不上服务端。
- 应用没有前台服务，安卓系统或各家 ROM 的省电策略可能会在后台把它暂停或杀掉，隧道连接就会断开。想让手机作为隧道客户端一直连着，就把应用保持在前台；如果你的系统允许，也可以在系统设置里给这个应用关闭电池优化、允许后台活动。具体设置位置和效果因 ROM 而异。

This app **needs exactly one permission: Internet access** (`android.permission.INTERNET`). It is a normal Android permission, granted automatically at install time — there is no prompt to accept and nothing to switch on manually in Settings. It is required because everything the app does — tunnel client, remote shell, file transfer, desktop viewing — rides one TLS-encrypted connection (TCP underneath) to the server; without network access it cannot connect at all.

Beyond that, the app **requests no sensitive permissions at all**: no accessibility service, no screen capture/recording, no storage/files access, no camera (the scan entry is a placeholder that only prompts you to paste the code), no microphone, no location, no contacts, no overlay (draw over other apps), no notifications, and no foreground service. In other words, it cannot see or control your phone's own screen; it can only connect to the server you enter and view or operate a computer that has agreed to share.

Two practical notes:

- If a firewall, VPN, or data-saver on the phone can restrict networking per app, allow this app network access, or it will not be able to reach the server.
- The app has no foreground service, so Android's or your ROM's battery optimization may pause or kill it in the background, dropping the tunnel connection. To keep the phone connected as a tunnel client, keep the app in the foreground; if your system allows it, you can also exempt the app from battery optimization / allow background activity in system Settings. Where that setting lives and how well it works varies by ROM.

安卓应用连接页高级设置里有两个P2P开关：「P2P直连（本机客户端）」决定这台手机作为客户端时是否接受直连（改动后重连生效），「P2P直连（操作端）」决定这台手机操作别的客户端时是否尝试直连（已连接时改动实时生效）。两个开关随配置档案保存；状态行显示直连/中继与回退原因，客户端列表显示`[直连 direct]` / `[中继 relay]`标识。安卓作为客户端仍只提供shell/文件，桌面分享与剪贴板serving不支持；作为操作端可直连支持桌面/剪贴板的Rust客户端。细节见「P2P直连」。

The Android Connect tab's Advanced section has two P2P switches: "P2P直连（本机客户端）" controls whether this phone accepts direct links as a client (takes effect on reconnect), and "P2P直连（操作端）" controls whether this phone attempts direct links when operating other clients (live while connected). Both are saved per profile; the status line shows direct/relay state and fallback reasons, and the client list shows `[直连 direct]` / `[中继 relay]` badges. Android as a client still serves only shell/files — desktop sharing and clipboard serving are unsupported — while Android as an operator can go direct to a Rust client that supports desktop/clipboard. See "P2P Direct Link" for details.

## 单 token 与双 token 怎么选 · Single Token vs Dual Token

单 token 模式（只配 `--token` + 一条连接码）是最省事的默认路径，适合自己一个人用；代价是拿到 token/连接码的人同时具备客户端和操作端权限。把连接码分发给别人、或多台机器共用一个服务端时，建议迁到双 token 把角色分开，步骤：

Single-token mode (only `--token` + one connection code) is the easy default for one person; its cost is that whoever holds the token/code has both client and operator privileges. When you hand the code to other people or share one server across machines, migrate to dual tokens and split the roles:

1. 生成两个不同的、至少 32 字符的随机 token（`openssl rand -hex 24` 各跑一次）。旧 token 不到 32 字符必须换掉；即使够长，也建议两个都换新，因为旧 token 曾经同时具备两种角色的权限。
2. 服务端：`--token` 填客户端 token，再加 `--operator-token` 填操作端 token（或配置里写 `token` / `operator_token`）。两个 token 相同服务端会拒绝启动。之后启动打印客户端码和操作端码两条，旧单 token 连接码失效。只做转发谁都不许控制，则加 `--no-operator`。
3. 每台客户端：`--token` 填客户端 token（配了每客户端 token 的，填自己那条且 `--name` 与配置一致）。需要远程 shell / 文件的客户端，启动时加 `--enable-shell` / `--enable-files`；桌面仍是 `--desktop`。不加开关的功能会被明确拒绝，不会挂起。
4. 操作端：改用 `--operator-token YOUR-OPERATOR-TOKEN`。旧写法 `--token` 在操作端命令上仍可作已不推荐的别名，但填的必须是操作端 token；配置文件 `[operator]` 段改写 `operator_token`（旧 `token` 键仍可作回退）。多台客户端在线时，操作命令必须显式写 `--client`。
5. 图形界面：粘贴对应角色的连接码；手动填时在高级设置里 Client token 填客户端 token、Operator token 填操作端 token，并按需勾选 shell / files / desktop 三个开关。
6. 转发用了小于 1024 的远程端口的，要么换到 1024 以上，要么给服务端加 `--allow-privileged-ports`。
7. 安卓应用粘贴连接码；手动填时在高级设置里分别填客户端令牌和操作端令牌（单 token 模式操作端留空）。远程终端/文件开关默认关闭，按需开启。
8. **TLS 是破坏性变更，必须所有端一起升级**：新版控制连接一律 TLS、没有明文回退，旧版明文客户端/操作端连不上新版服务端，新版端也连不上旧版明文服务端。升级顺序建议：先升服务端（首次启动生成自签名身份，记下启动日志里的指纹；或配好 CA 证书），再逐台升客户端和操作端（图形界面、安卓在内），每台首次连接核对指纹确认，或预先配 `--tls-fingerprint` / CA。非交互的客户端（systemd、脚本）务必预先配好 `--tls-fingerprint`，否则首次连接会直接失败。

1. Generate two different random tokens of at least 32 characters (run `openssl rand -hex 24` twice). If the old token is shorter than 32 characters it must be replaced; even if it is long enough, rotating both is recommended, because the old token once carried both roles' privileges.
2. Server: put the client token in `--token` and add `--operator-token` with the operator token (or `token` / `operator_token` in the config). The server refuses to start if the two are equal. Startup then prints a client code and an operator code, and the old single-token code stops working. Forward-only with nobody allowed to operate: add `--no-operator` instead.
3. Each client: `--token` takes the client token (with per-client tokens, its own one, and `--name` matching the config). Clients that should offer remote shell / files need `--enable-shell` / `--enable-files` at startup; desktop is still `--desktop`. A feature without its switch is refused explicitly, never left hanging.
4. Operators: switch to `--operator-token YOUR-OPERATOR-TOKEN`. The old `--token` spelling still works as a deprecated alias on operator commands, but the value must now be the operator token; in the config file, write `operator_token` in `[operator]` (the old `token` key remains as a fallback). With several clients connected, operator commands must name `--client` explicitly.
5. GUI: paste the connection code for the role; when filling manually, put the client token in Client token and the operator token in Operator token under Advanced settings, and tick the shell / files / desktop checkboxes as needed.
6. If a forward uses a remote port below 1024, either move it to 1024 or above, or start the server with `--allow-privileged-ports`.
7. The Android app takes a pasted connection code; when filling manually under Advanced settings, enter the client and operator tokens separately (operator empty in single-token mode). Remote terminal/files switches are off by default and should be enabled only when needed.
8. **TLS is a breaking change; upgrade every end together**: control connections are always TLS now, with no plaintext fallback — old plaintext clients/operators cannot connect to a new server, and new peers cannot connect to an old plaintext server. Suggested order: upgrade the server first (first start generates the self-signed identity; note the fingerprint in the startup log, or configure a CA certificate), then upgrade each client and operator (GUI and Android included), verifying the fingerprint on each first connection or pre-configuring `--tls-fingerprint` / a CA. Noninteractive clients (systemd, scripts) must have `--tls-fingerprint` pre-configured or their first connection fails outright.

## 安全说明 · Security Notes

- **操作端权限很大：拿到操作端 token（或单 token 模式的那条 token/连接码）的人可以在每一台已连接且开启了对应功能的客户端上执行命令、移动文件、看屏幕。**把 token 和连接码都当 root 密码对待：至少 32 字符、随机生成、不公开分享、不提交到仓库、泄露就立刻轮换（换 token 后旧连接码随之失效）。连接码默认打印在服务端启动日志里，日志文件别外传；不想让它进日志加 `--no-print-code`。双 token 模式下客户端 token 只够让一台机器作为隧道客户端连上来，不能拿来当操作端用；单 token 模式没有这层隔离，这正是它的代价。没开 `--enable-shell` / `--enable-files` / `--desktop` / `--clipboard` 的客户端，操作端对它什么远程功能都用不了。剪贴板同步开启后两边复制的文本互相同步，剪贴板里可能有密码，只在信任的两端之间开启、用完关掉。
- 不需要远程控制就加 `--no-operator`（纯转发，操作端一律拒绝）；要分开角色就配双 token。需要更细的隔离时，用 `[server.client_tokens]` 给每台客户端独立 token（共享客户端 token 随之失效，名字与凭证绑定），用 `[server.client_ports]` 限定每台客户端能注册的远程端口；特权远程端口（小于 1024）默认拒绝，远程端口 0 永远拒绝。
- 鉴权失败按 IP 限速并临时封禁，连接数有上限，空闲连接会超时断开——这些是减速带，不是替代强 token 的理由。
- 控制连接走 TLS 1.2/1.3 加密，服务端身份由指纹 pin 或 CA 校验确认，token 仍然必填——TLS 加密并确认服务端，不替代 token，也不替代防火墙和访问控制，控制端口仍建议只对需要连接的来源开放。首次连接确认指纹时务必与服务端启动日志逐字核对，随手确认等于把信任交给中间人；指纹不一致没有「仍然连接」，先带外核实是不是正常轮换，再手动删旧 pin。服务端私钥（`yuanqi-server-key.pem`，0600）绝不分享、不进日志、不提交仓库；证书和私钥一起安全备份，身份丢失重生成会让所有 pin 失效。证书过期一律拒绝，哪怕 pin 对得上。开启 mTLS 后，CA 私钥（`ca-key.pem`）和每台机器的客户端私钥同样绝不分享、不进日志、不提交，CA 私钥最好不放服务端；客户端证书没有吊销列表，吊销靠换 CA 重发，所以每台单独发证、有效期别贪长。
- 转发出来的公网端口暴露的是本地服务本身：公网访问者到服务端这一段、客户端到本地服务这一段（本地 TCP）走的是服务自己的协议，明文 HTTP 就是明文，隧道只加密客户端↔服务端这一段。本地服务该上 HTTPS、该设密码、该限来源的，照样做，别指望隧道替它兜底。
- 文件访问限定在客户端的文件根目录内，但 shell 以客户端自身的权限运行，工作目录就是文件根目录，标准输入关闭。只把客户端连接到你信任的服务端，只把操作端 token 交给信任这些机器的人。文件根目录也别指到整个磁盘，够用就行。
- 远程 shell、文件、桌面、剪贴板同步都必须由客户端显式开启（`--enable-shell` / `--enable-files` / `--desktop` / `--clipboard`，或桌面 GUI / 安卓应用里的开关）。没开的客户端会拒绝请求并说明原因；安卓桌面共享始终关闭。
- 连接码/token 优先用环境变量（`YUANQI_CODE` / `YUANQI_TOKEN` / `YUANQI_OPERATOR_TOKEN`）或配置文件传，少写在命令行里。配置文件里有连接码/token，不要提交、不要发给别人；Unix 上请设为仅本人可读（`chmod 600`），组/其他用户可读时程序会警告；图形界面的设置文件已设为仅本人可读。
- 除服务端启动时按要求打印的连接码外（`--no-print-code` 可关），日志不记录 token；shell 命令文本、文件内容、桌面帧内容、剪贴板文本永不进日志（剪贴板只记字节数）；客户端名、文件名进日志前会清洗控制字符。服务端记录每次操作请求，客户端记录每次 shell 执行和文件传输（只记元信息）。出了事，先看日志。

- **Operator privilege is powerful: anyone holding the operator token (or, in single-token mode, the one token/connection code) can run commands, move files, and watch the screen on every connected client that has the matching feature enabled.** Treat tokens and connection codes like root passwords: at least 32 characters, randomly generated, never shared publicly, never committed, and rotated immediately if they leak (rotating the token invalidates old codes). The code is printed in the server startup log by default — do not hand out the log file, or use `--no-print-code`. In dual-token mode the client token only lets a machine connect as a tunnel client and cannot be used as an operator credential; single-token mode has no such isolation — that is its cost. A client that never enabled `--enable-shell` / `--enable-files` / `--desktop` / `--clipboard` exposes no remote-control surface to operators at all. With clipboard sync on, text copied on either side syncs to the other — clipboards hold passwords, so enable it only between ends you trust and turn it off when done.
- No remote control needed: add `--no-operator` (forward-only; every operator connection is rejected). To split roles, configure dual tokens. For finer isolation, give each client its own token via `[server.client_tokens]` (the shared client token then stops working, and names are bound to credentials) and restrict registerable remote ports via `[server.client_ports]`; privileged remote ports (below 1024) are refused by default, and remote port 0 is always refused.
- Auth failures are rate-limited per IP with temporary bans, connection counts are capped, and idle connections time out — speed bumps, not a substitute for strong tokens.
- Control connections are encrypted with TLS 1.2/1.3, the server identity is confirmed by fingerprint pin or CA verification, and the token is still required — TLS encrypts and authenticates the server; it replaces neither the token nor a firewall and access controls, so still expose the control port only to sources that need it. On first connection, compare the fingerprint character by character with the server's startup log; confirming blindly hands your trust to a man in the middle. A mismatch has no "connect anyway": verify out of band that it is a legitimate rotation, then delete the old pin deliberately. Never share, log, or commit the server private key (`yuanqi-server-key.pem`, 0600); back up certificate and key together securely — losing the identity and regenerating invalidates every pin. An expired certificate is always refused, even when the pin matches. With mTLS on, the CA private key (`ca-key.pem`) and each machine's client key get the same treatment — never shared, logged, or committed, CA key preferably off the server — and with no revocation list, revoking means rotating the CA and re-issuing, so issue per machine and keep validity periods modest.
- A forwarded public port exposes the local service itself: the public-visitor-to-server leg and the client-to-local-service leg (plain local TCP) carry the service's own protocol — plain HTTP stays plain HTTP. The tunnel encrypts only the client↔server leg. If the local service needs HTTPS, a password, or source restrictions, it still does; do not expect the tunnel to cover for it.
- File access is confined to the client's file root, but the shell runs with the client's own privileges, with the file root as its working directory and stdin closed. Only connect a client to a server you trust, and only hand the operator token to people you trust with those machines. Do not point the file root at a whole disk; keep it as small as the job allows.
- Remote shell, files, desktop, and clipboard sync must each be explicitly enabled on the client (`--enable-shell` / `--enable-files` / `--desktop` / `--clipboard`, or the desktop GUI / Android switches). A client without the switch refuses the request with a reason; Android desktop sharing is always off.
- Prefer passing the code/token via the environment (`YUANQI_CODE` / `YUANQI_TOKEN` / `YUANQI_OPERATOR_TOKEN`) or a config file rather than the command line. Config files hold codes/tokens: never commit them, never send them to anyone; on Unix keep them owner-only (`chmod 600`) — the program warns if they are group- or world-readable — and the GUI settings file is already written owner-only.
- Apart from the connection code printed at server startup on purpose (`--no-print-code` suppresses it), logs never contain tokens; shell command text, file contents, desktop frame contents, and clipboard text are never logged (clipboard activity logs byte counts only); client names and file names are sanitized of control characters before logging. The server logs every operator request and the client logs every shell run and file transfer (metadata only). When something looks wrong, read the logs first.

- P2P直连默认关，操作端与客户端两端都要显式开启。开启后候选IP地址会经服务端交换给对端，服务端与对端都能看到；只在信任对端且接受地址暴露时开启。直连数据用临时X25519协商的AES-256-GCM加密验证，无明文、无降级，服务端不能解密；打洞令牌一次性、30秒有效、绑定会话。部署服务端时放行控制端口UDP有助于打洞，但不要因此放宽控制端口的来源限制。
- P2P direct links are off by default and must be explicitly enabled at both operator and client ends. Once on, candidate IP addresses are exchanged through the server to the peer, so the server and peer can see them; enable it only with trusted peers and acceptable address exposure. Direct data is encrypted and authenticated with AES-256-GCM keys from ephemeral X25519 agreement — no plaintext, no downgrade — and the server cannot decrypt it; punch tokens are one-time, valid for 30 seconds, and session-bound. Allowing UDP on the server control port helps punching, but do not loosen control-port source restrictions for it.

## 故障排查 · Troubleshooting / FAQ

**连接被拒绝 / 鉴权失败。**先看连接码：截断/改动会报校验失败，整串重新复制；拿客户端码当操作端（或反过来）会明确报错，换对角色的码。手动填 token 时分清角色：双 token 模式下客户端出示客户端 token（配了每客户端 token 的，出示自己那条且 `--name` 与配置一致）、操作端出示操作端 token，拿错会被拒绝；单 token 模式两边都是那条通用 token。服务端加了 `--no-operator` 时，操作端一律连不上。token 至少 32 字符，太短的程序启动时就会拒绝运行。注意别多空格。也检查服务端地址和端口写对没有、控制端口在防火墙里放行没有。反复鉴权失败会触发按 IP 限速和临时封禁（10 分钟内失败 10 次封 10 分钟）：连接越来越慢或暂时连不上时，先停下核对 token，别一直重试。

**Connection refused / auth failure.** Check the code first: a truncated/altered code fails its checksum — copy the whole string again; a client code used as an operator (or vice versa) fails with a clear message — use the right role's code. With manual tokens, check the role: in dual-token mode a client must present the client token (with per-client tokens, its own one, and `--name` matching the config) and an operator the operator token; the wrong role's token is rejected. In single-token mode both sides present the one shared token. With `--no-operator` on the server, operators cannot connect at all. Tokens must be at least 32 characters; a shorter one makes the program refuse to start. Watch for stray spaces. Also check the server address and port, and that the control port is open in the firewall. Repeated auth failures trigger per-IP rate limiting and a temporary ban (10 failures within 10 minutes bans the IP for 10 minutes): if connects get slower or stop working, stop and check the token instead of retrying.

**转发端口起不来。**远程端口在服务端上已被占用（别的程序，或另一台客户端先注册了同一个端口）；或者远程端口写了 0（永远拒绝）、小于 1024 但服务端没加 `--allow-privileged-ports`、不在这台客户端的 `[server.client_ports]` 白名单里。换一个远程端口再试，或按需改服务端配置；客户端日志里会写明哪条转发失败、为什么。转发注册失败时客户端会断开并按退避重连，不会带着死转发继续跑。

**A forward will not start.** The remote port is already taken on the server (another program, or another client registered it first); or the remote port is 0 (always refused), below 1024 without `--allow-privileged-ports` on the server, or outside this client's `[server.client_ports]` allowlist. Pick a different remote port, or adjust the server config; the client log says which forward failed and why. On a failed registration the client disconnects and reconnects with backoff rather than running on with a dead forward.

**操作命令报错说要指定客户端。**多于一台客户端在线时，操作命令必须显式写 `--client`（名字、id 或对端地址），程序不会替你猜目标。先跑 `clients` 看在线列表，再带上 `--client` 重跑。只有一台在线时才可以省略。

**An operator command demands a client.** With more than one client connected, operator commands must name `--client` explicitly (name, id, or peer address); the program will not guess a target. Run `clients` to see who is connected, then re-run with `--client`. It may be omitted only when exactly one client is connected.

**shell / 文件被拒绝。**目标客户端没开启对应功能：shell 需要客户端启动时加 `--enable-shell`，列目录/下载/上传需要 `--enable-files`（图形界面里是对应的勾选框）。拒绝信息里会写明原因；到目标机器上改启动参数并重启客户端即可，不需要在操作端改什么。

**Shell / files refused.** The target client has not enabled the feature: shell needs `--enable-shell` at client startup, list/download/upload need `--enable-files` (the matching checkboxes in the GUI). The refusal states the reason; change the startup flags on the target machine and restart its client — nothing to change on the operator side.

**`clients` 里看不到某台客户端。**那台客户端没连上：看它的日志——是连不上服务端、token 被拒，还是进程根本没在跑。客户端断线会自动重连（1 秒起步、翻倍、最长 30 秒），网络恢复后会自己回来并重新注册转发。

**A client is missing from `clients`.** That client is not connected: check its log — cannot reach the server, token rejected, or the process is not running at all. The client reconnects automatically (1 second, doubling, 30-second cap) and re-registers its forwards when the network returns.

**文件路径被拒绝。**路径逃出了客户端的文件根目录（`..`、绝对路径、符号链接指向根外都会被拒），或上传目标的父目录不存在。把文件放进文件根目录内再操作；需要更大范围时，在客户端启动时用 `--file-root` 指定目录。

**A file path is refused.** The path escapes the client's file root (`..`, absolute paths, and symlinks pointing outside are all refused), or the upload target's parent directory does not exist. Work inside the file root; for a wider area, start the client with `--file-root` pointing at the directory you mean to share.

**命令跑一半被杀 / 退出码 1。**超过了超时（默认 60 秒，用 `--timeout` 加大，最长 3600 秒）或输出上限（stdout+stderr 合计 10 MiB），命令连进程树一起被杀。长命令先想清楚要跑多久；输出很多的命令先在远端把结果写进文件，再用 `download` 拿回来。命令读 stdin 会立刻读到 EOF（标准输入是关闭的），工作目录是客户端的文件根目录——路径对不上时先想想这两条。

**A command is killed midway / exit code 1.** It passed the timeout (60 seconds by default; raise it with `--timeout`, up to 3600) or the output cap (10 MiB combined stdout+stderr), and the command was killed with its whole process tree. Think about how long a long command needs; for chatty commands, write the result to a file on the remote side and fetch it with `download`. A command reading stdin gets EOF immediately (stdin is closed), and its working directory is the client's file root — check those two when paths do not line up.

**远程桌面连不上 / 被拒绝。**先确认目标客户端启动时加了 `--desktop`；Linux 客户端还要有 X11 显示和 libXtst，没有显示设备的机器会拒绝并说明原因。帧率、质量超出范围会被钳制，不会报错。

**Remote desktop will not connect / is refused.** First confirm the target client was started with `--desktop`; a Linux client also needs an X11 display and libXtst, and a machine with no display refuses with a reason. Out-of-range fps/quality values are clamped, not errors.

**剪贴板同步开不起来 / 复制了没同步。**先分清两端开关：目标客户端启动时要加 `--clipboard`（或配置 `clipboard = true`、图形界面勾选），操作端要在图形界面 Desktop 页或安卓桌面页打开开关，只开一端会被拒绝并说明原因。等不到确认、提示版本可能不支持时，查服务端和目标客户端是不是新版（旧端忽略剪贴板帧不断连，但不会同步）。开启后已有的剪贴板内容不会自动推送，重新复制一次。文本超过 64 KiB（UTF-8 字节）会被整段丢弃并提示，拆小再复制。Linux 客户端没有 X11 显示（纯 Wayland、无 X server）时开启会被拒绝。安卓应用退到后台时读不到剪贴板，回到前台再复制。

**Clipboard sync will not turn on / copies do not sync.** Check both switches: the target client must have been started with `--clipboard` (or `clipboard = true`, or the GUI checkbox), and the operator must turn on the switch on the GUI Desktop tab or the Android Desktop tab — one end alone is refused with a reason. If it waits and then reports the peer version may not support it, check that the server and target client are new builds (an old peer ignores clipboard frames and stays connected, but never syncs). Existing clipboard content is not pushed on enable; copy it again. Text over 64 KiB (UTF-8 bytes) is dropped whole with a notice — copy something smaller. A Linux client with no X11 display (pure Wayland, no X server) refuses to enable. The Android app cannot read the clipboard in the background; bring it to the front and copy again.

**连接老是断。**先看是网络问题还是进程问题：客户端日志会记录每次断开和重连。服务端 60 秒没收到帧会断开空闲连接，客户端 45 秒没收到帧（包括 Pong）会主动重连——正常连接有 20 秒一次的 Ping，不该触发这两条；频繁触发说明链路在丢包或被中间设备掐了。服务端重启后客户端会自动重连；如果一直重连不上，检查服务端还在不在、控制端口通不通、token 有没有被改过（以及是不是触发了鉴权封禁）。

**The connection keeps dropping.** Work out whether it is the network or a process: the client log records every drop and reconnect. The server drops a connection after 60 seconds without a frame, and the client reconnects after 45 seconds without one (Pong included) — a healthy connection pings every 20 seconds and should never trip either; tripping them often means the link is lossy or being cut by a middlebox. After a server restart the client reconnects on its own; if it never gets back, check that the server is still up, the control port is reachable, and the token has not been changed (and whether an auth ban is in effect).

**指纹不一致 / fingerprint mismatch，连不上。**服务端证书指纹和本机保存的 pin（或你配的 `--tls-fingerprint`）对不上，连接在鉴权前就被拒绝，没有「仍然继续」。常见正常原因：服务端重装、身份文件丢失后重新生成、换了 CA 证书、换了机器、连错了地址/端口。先通过带外渠道（看服务端启动日志、问管理员）确认新指纹确实是服务端的；确认后删旧 pin 再重连确认（图形界面/安卓点忘记已保存指纹；命令行删 known-hosts 里对应 `host:port` 条目），或把 `--tls-fingerprint` 更新成新值。确认不了就不要删 pin 硬连——指纹莫名其妙变了正是中间人攻击的样子。

**Fingerprint mismatch; cannot connect.** The server certificate fingerprint does not match the pin stored on this machine (or your configured `--tls-fingerprint`), so the connection is refused before authentication, with no "connect anyway". Common legitimate causes: server reinstall, identity regenerated after file loss, CA-certificate swap, machine move, or the wrong address/port. First confirm out of band (server startup log, ask the admin) that the new fingerprint really is the server's. Then delete the old pin and reconnect to re-confirm (forget-saved-fingerprint in the GUI/Android; remove the `host:port` entry from known-hosts on the CLI), or update `--tls-fingerprint`. If you cannot confirm it, do not delete the pin and force your way in — an unexplained fingerprint change is exactly what a man-in-the-middle attack looks like.

**脚本/systemd 里首次连接直接失败，报指纹。**非交互环境没有终端可供确认，程序不会替你点头，所以带着服务端指纹和要加的参数直接退出。先通过可信渠道核对错误信息里的指纹与服务端启动日志一致，再把 `--tls-fingerprint SHA256:...` 加进命令（或配置里写 `tls_fingerprint`）重跑。不要把「先在终端手动连一次确认」当长期方案——换机器、清配置后还会再卡，预先配指纹才是正解。

**First connection from a script/systemd fails immediately, showing a fingerprint.** A noninteractive context has no terminal to confirm on, and the program never nods on your behalf, so it exits with the server fingerprint and the flag to add. Verify that fingerprint against the server startup log through a trusted channel, then add `--tls-fingerprint SHA256:...` to the command (or `tls_fingerprint` in the config) and re-run. Do not rely on "connect once manually in a terminal first" as the long-term fix — it breaks again on a new machine or cleared config; pre-configuring the fingerprint is the answer.

**证书过期被拒。**证书过期一律拒绝，哪怕指纹和 pin 完全一致。先查服务端和本机系统时钟：时钟漂移、时区设错、虚拟机挂起后时间没同步，都会造成假过期。时钟没问题就是证书真过期了：CA 证书去续期换新；自动生成的自签名身份过期则删掉证书+私钥两个文件让服务端重新生成（指纹会变，所有端删旧 pin 重新确认），或换成 CA 证书。

**Refused for an expired certificate.** An expired certificate is always refused, even if its fingerprint matches the pin exactly. Check the server's and this machine's clocks first: drift, a wrong timezone, or a VM resumed without time sync all cause fake expiries. If the clocks are right, the certificate really expired: renew a CA certificate, or for a generated self-signed identity delete both certificate and key files so the server regenerates (the fingerprint changes; every end forgets the old pin and re-confirms), or switch to a CA certificate.

**CA 校验失败 / 主机名对不上。**配了 `--tls-ca-cert`（或服务端用公开 CA 证书）时，证书链和主机名严格校验、不过就失败、不退回首次确认。逐项查：CA 证书文件是不是签发这张服务端证书的那个 CA（中间证书链在服务端 `--tls-cert` 里要带全，叶子在最前）；连接用的主机名是不是证书 SAN 覆盖的名字——用 IP 连域名证书就加 `--tls-server-name YOUR-DOMAIN`，或改用域名连接；服务端自动生成的自签名证书 SAN 只有 `localhost`、`127.0.0.1`、`::1`、监听 IP 和 `--tls-name` 加的名字，用别的名字走 CA 校验必然对不上（自签名默认走 pinning，不需要 CA 校验）。

**CA verification fails / hostname mismatch.** With `--tls-ca-cert` configured (or a public-CA server certificate), chain and hostname are verified strictly; failure is final with no first-use-confirmation fallback. Check each piece: is the CA file really the CA that issued this server certificate (the server's `--tls-cert` must carry the full chain, leaf first)? Is the hostname you connect by covered by the certificate SANs — connecting by IP to a domain certificate needs `--tls-server-name YOUR-DOMAIN`, or connect by the domain instead. A generated self-signed certificate's SANs are only `localhost`, `127.0.0.1`, `::1`, the listen IP, and any `--tls-name` values, so CA-verifying it under another name cannot match (self-signed uses pinning by default and needs no CA verification).

**服务端启动报身份文件缺一个。**`yuanqi-server-cert.pem` 和 `yuanqi-server-key.pem` 只剩一个时服务端拒绝启动。把缺的从备份恢复（证书私钥必须是一对，拿别台机器的凑数指纹会对不上）；没有备份就把剩下的也删掉重启，服务端重新生成一对，然后所有客户端/操作端删旧 pin、按新指纹重新确认。想避免再发生：把两个文件一起安全备份，或用 `--tls-cert-dir` 放到会被备份的目录。

**Server refuses to start: one identity file missing.** With only one of `yuanqi-server-cert.pem` / `yuanqi-server-key.pem` present, the server will not start. Restore the missing one from backup (certificate and key must be a pair; borrowing another machine's will not match the pins). With no backup, delete the remaining file too and restart so the server generates a fresh pair, then have every client/operator forget the old pin and re-confirm against the new fingerprint. To avoid a repeat: back up both files together securely, or point `--tls-cert-dir` at a directory that gets backed up.

**升级后旧版连不上 / 新版连不上旧服务端。**这是 TLS 破坏性变更的预期行为：新版控制连接一律 TLS、没有明文回退，旧版明文端和新版端互不兼容。把服务端、每台客户端、每个操作端（含图形界面、安卓）全部升到新版；只升一半必然连不上。升级后首次连接按指纹确认流程走（或预先配 `--tls-fingerprint` / CA）。

**After upgrading, old peers cannot connect / new peers cannot reach the old server.** This is the expected TLS breaking change: new control connections are always TLS with no plaintext fallback, so old plaintext peers and new peers are mutually incompatible. Upgrade the server, every client, and every operator (GUI and Android included) — upgrading only half guarantees failure. After upgrading, first connections go through fingerprint confirmation (or pre-configure `--tls-fingerprint` / a CA).


**客户端证书被拒绝 / client certificate rejected。**服务端开启了 mTLS（`--tls-client-ca`），而这台机器没出示证书、证书不是那个 CA 签的、或证书已过期。错误信息会直接说是客户端证书问题，且不会自动重连。逐项查：客户端/操作端有没有配 `--tls-client-cert` + `--tls-client-key`（图形界面在连接卡 TLS 区填两个路径；安卓在连接页导入 .p12）；证书是不是服务端那个 CA 签的（`cert client` 签发时用的 `--ca-cert` 要和服务端 `--tls-client-ca` 是同一个 CA）；证书有没有过期（看签发时的 `--days` 和系统时钟）。都没问题还被拒，就重新签一张给这台机器。注意 token 没问题也会被拒——证书和 token 是双重要求，缺一不可。

**Client certificate rejected.** The server has mTLS on (`--tls-client-ca`) and this machine presented no certificate, a certificate from a different CA, or an expired one. The error says plainly that it is a client-certificate problem and there is no automatic reconnect. Check each piece: are `--tls-client-cert` + `--tls-client-key` configured on the client/operator (both paths in the GUI connection card's TLS area; import the .p12 on the Android Connect tab)? Was the certificate issued by the server's CA (the `--ca-cert` used with `cert client` must be the same CA as the server's `--tls-client-ca`)? Has it expired (check the `--days` it was issued with and the system clock)? If all of that is right and it is still rejected, issue this machine a fresh certificate. Note that a correct token is still rejected without a valid certificate — certificate and token are both required.

**P2P一直显示中继 / 打洞失败。**先确认操作端与客户端两端P2P开关都开着，且服务端、客户端、操作端都是支持P2P的版本；客户端开关改过要重启客户端。服务端控制端口的UDP要放行（服务端在NAT后还要转发同端口UDP）。对称NAT、严格防火墙、运营商CGNAT、UDP被封或只有IPv6可达时，打不通并回退中继是预期结果，远程控制仍可正常使用；看状态行/日志里的回退原因，不要为直连去关防火墙或降低安全设置。GUI/安卓首次请求可能先走中继，后续请求才走直连；CLI看stderr的`[p2p]`行确认本次走直连还是中继。

**P2P stays on relay / punching fails.** First confirm the P2P switch is on at both the operator and client ends and that server, client, and operator are all P2P-capable builds; a changed client switch needs a client restart. UDP on the server control port must be allowed (and forwarded on the same port if the server is behind NAT). With symmetric NAT, strict firewalls, carrier-grade NAT, blocked UDP, or IPv6-only reachability, failing to punch and falling back to relay is the expected outcome and remote control still works; read the fallback reason in the status line or log, and do not disable firewalls or weaken security settings to chase a direct path. In the GUI/Android the first request may ride the relay and later ones go direct; for the CLI, check the `[p2p]` line on stderr to see which path a run used.

## 已知限制 · Known Limitations

以下限制如实说明，不掩盖：

The limitations below are stated plainly:

- **mTLS 默认关，且没有证书吊销列表。**不开启 `--tls-client-ca` 时，TLS 只加密流量并确认服务端身份（指纹 pin 或 CA 校验），客户端/操作端身份由 token 决定。开启后证书与 token 双重要求；但没有 CRL，吊销一张客户端证书要换 CA 并给其余机器重发（或等过期）。token 泄露的后果不变，照样按 root 密码保管。
- **转发端口不替本地服务加密。**公网访问者到服务端、客户端到本地服务这两段走服务自己的协议；本地服务是明文 HTTP，暴露出去就是明文 HTTP。
- **Windows 二进制只交叉编译、未实机运行。**CLI 和 GUI 都已编出（PE32+），但没有在真实 Windows 上跑过；Windows 远程桌面路径（GDI 抓屏、SendInput 注入）只编译未执行。
- **安卓 APK 未发布、未真机验证。**应用源代码在 `android/` 里，界面与协议实现齐全，但还没有打包成 APK，也没有在真机或模拟器上运行过；安卓核心与 Rust 服务端的联调曾出现连接超时，原因未定位。
- **图形界面两处未验证。**Desktop 页的键盘输入修过一个焦点 bug，但复测没有拿到确证；Files 页的上传文件选择框在某些环境下可能不弹出（下载也偶有失败）。上传/下载的后端校验逻辑本身是实现的。
- **远程桌面差分是无损的。**静态与小变化画面带宽接近零，但大面积噪声画面（视频、照片）无损差分可能比 JPEG 全帧更占带宽；这类场景显式选 `jpeg`。慢速或丢包链路下靠关键帧请求与周期关键帧恢复，没有专门的抗丢包编码。
- **命令行桌面没有实时窗口。**帧存成图片文件；实时查看用图形界面。
- **单文件 100 MiB 上限，shell 输出 10 MiB 上限、默认 60 秒超时（最长 3600 秒）。**超了会被杀掉并说明原因；大文件、长命令请拆分或调参。
- **文件权限不随传输保留。**上传/下载落盘的文件用默认权限，执行位等不保留；需要时在目标机器上自己 `chmod`。
- **剪贴板同步只同步文本。**图片、文件等非文本内容不同步；上限 64 KiB（UTF-8 字节），超限整段丢弃。Linux 需要 X11 显示（纯 Wayland 不可用），安卓只在应用前台时工作；Windows 剪贴板路径只交叉编译、未在真实 Windows 上验证（见下）。
- **安卓端不能分享本机屏幕。**它可以作为隧道客户端、受限终端/文件目标和操作端查看电脑桌面，但不能把手机屏幕共享给别人，也不能接受远程触控。

- **mTLS is off by default, and there is no certificate revocation list.** Without `--tls-client-ca`, TLS only encrypts the traffic and authenticates the server (fingerprint pin or CA verification), and clients/operators are identified by token. With it on, certificate and token are both required; but with no CRL, revoking one client certificate means rotating the CA and re-issuing the rest (or waiting for expiry). A leaked token hurts exactly as before — guard it like a root password.
- **Forwarded ports do not encrypt the local service for you.** The public-visitor-to-server and client-to-local-service legs carry the service's own protocol; a plain-HTTP local service exposed through a forward is plain HTTP.
- **Windows binaries are cross-compiled only, never run on real Windows.** Both CLI and GUI are built (PE32+), but neither has run on a real Windows machine; the Windows desktop path (GDI capture, SendInput injection) is compiled but never executed.
- **No Android APK published, no on-device verification.** The app source is in `android/` with UI and protocol implemented, but it has not been packaged into an APK nor run on a real device or emulator; an earlier Kotlin-to-Rust-server interop test hit a connection timeout whose cause was not located.
- **Two GUI flows are unverified.** Keyboard input into the Desktop tab had a focus bug fixed, but the retest produced no positive evidence; the Files tab upload file-picker may not pop up in some environments (downloads also failed occasionally). The verified-transfer backend itself is implemented.
- **Remote-desktop diff is lossless.** Static and small-change screens cost almost no bandwidth, but large noisy areas (video, photos) can cost more than JPEG full frames; pick `jpeg` explicitly there. Lossy links recover via keyframe requests and periodic keyframes; there is no dedicated loss-resilient coding.
- **The CLI desktop has no live window.** Frames are saved as image files; use the GUI for live viewing.
- **100 MiB per-file cap; shell output cap 10 MiB, 60-second default timeout (3600 maximum).** Past either, the run is killed with a reason; split big files and long commands, or tune the parameters.
- **File permissions are not preserved across transfers.** Uploaded/downloaded files land with default permissions; the executable bit and friends do not travel. `chmod` on the target machine if needed.
- **Clipboard sync is text only.** Images, files, and other non-text content do not sync; the cap is 64 KiB (UTF-8 bytes) and oversize text is dropped whole. Linux needs an X11 display (pure Wayland cannot serve it), Android works only while the app is in the foreground, and the Windows clipboard path is cross-compiled only, never verified on real Windows (see above).
- **Android cannot share its own screen.** It can join as a tunnel client, serve bounded terminal/files when opted in, and operate a computer desktop, but it cannot share the phone screen or accept remote touch input.

- **P2P直连受NAT类型限制，且只覆盖远程控制。**对称NAT、严格防火墙、运营商CGNAT、UDP被封或只有IPv6可达时大概率回退中继；候选地址只做IPv4。公网TCP/UDP/域名转发始终走中继。直连断开时桌面/剪贴板可自动经中继重启，shell/文件/显示器列表需重跑，CLI一次性命令中途断链也需重跑。
- **P2P direct links are NAT-limited and cover remote control only.** Symmetric NAT, strict firewalls, carrier-grade NAT, blocked UDP, or IPv6-only reachability will usually fall back to relay; candidates are IPv4-only. Public TCP/UDP/domain forwarding always relays. On a direct drop, desktop/clipboard restart over the relay automatically, while shell/files/monitor listing must be re-run, as must a one-shot CLI command dropped mid-run.

## 开发与测试 · Development and Testing

测试、基准和依赖审计都可以在本机离线跑（集成测试只用 localhost，不依赖外网）：

Tests, benchmarks, and the dependency audit all run locally (the integration tests use localhost only, no external network):

```sh
# 全部测试：单元测试 + tests/ 下的端到端集成测试（真 server/client/operator 走 TLS）
# Full suite: unit tests + end-to-end integration tests in tests/ (real server/client/operator over TLS)
cargo test --release --workspace

# 格式与静态检查（与 CI 相同）
# Format and lint checks (same as CI)
rustfmt --edition 2021 --check tests/common/mod.rs tests/e2e_*.rs examples/bench.rs
cargo clippy --release --workspace --all-targets -- -D warnings

# 本机基准：隧道延迟/吞吐 + 桌面帧编码帧率/帧大小（方法见 examples/bench.rs，结果记录在 TESTING.md）
# Local benchmark: tunnel latency/throughput + desktop frame encode fps/size (method in examples/bench.rs, results in TESTING.md)
tools/bench.sh

# 依赖安全审计（RUSTSEC 数据库；需先 cargo install cargo-audit）
# Dependency security audit (RUSTSEC database; cargo install cargo-audit first)
cargo audit
```

CI 在 `.github/workflows/ci.yml`：Linux 构建 + 全部测试 + fmt/clippy，Windows GNU（`x86_64-pc-windows-gnu`，MinGW）交叉编译 CLI 与 GUI。安卓只维护 `android/` 源码，不在 CI 里打包 APK。

CI lives in `.github/workflows/ci.yml`: Linux build + full test suite + fmt/clippy, and a Windows GNU (`x86_64-pc-windows-gnu`, MinGW) cross-compile of the CLI and GUI. Android is source-only in `android/`; CI does not package an APK.

## 许可证 · License

本软件按 PolyForm Noncommercial License 1.0.0 授权，仅限非商用；商用须事先取得微信公众号「元启深空」作者的书面同意。完整条款见仓库根目录的 LICENSE 文件。

This software is licensed under the PolyForm Noncommercial License 1.0.0, for noncommercial use only. Commercial use requires prior written consent from the author of the WeChat Official Account 元启深空. See the LICENSE file in the repository root for the full terms.
