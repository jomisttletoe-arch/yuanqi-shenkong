# 元启深空 (Yuanqi Shenkong)

一个用 Rust 从零编写的自包含内网穿透（隧道）与远程控制工具。单个二进制文件，不依赖 Cloudflare，不依赖任何第三方隧道服务，不依赖任何已有的穿透程序。

A self-contained intranet penetration (tunnel) and remote control tool, written from scratch in Rust. One binary, no Cloudflare, no third-party tunnel service, no dependency on any existing tunnel program.

> 出自微信公众号「元启深空」。
> 由元启深空自研。第一阶段是穿透；第二阶段是远程控制（远程 shell + 文件访问）；第三阶段是远程桌面；隧道广度（UDP 转发、HTTP/HTTPS 域名路由、配置热重载、限速、仪表盘）也已完成。剪贴板文本双向同步也已加入（两端显式开启、默认关，见「剪贴板同步」）。P2P直连也已加入（操作端与客户端两端显式开启、默认关，UDP打洞失败自动回退中继，见「P2P直连」）。客户端↔服务端、操作端↔服务端的所有控制连接默认走 TLS 1.2/1.3 加密，没有明文模式。

> From the WeChat Official Account 元启深空.
> Developed in-house by Yuanqi Shenkong. Phase 1 is the tunnel; phase 2 is remote control (remote shell + file access); phase 3 is remote desktop; tunnel breadth (UDP forwarding, HTTP/HTTPS domain routing, config hot reload, rate limiting, dashboard) is done too. Bidirectional clipboard text sync is in as well (explicit opt-in at both ends, off by default; see "Clipboard Sync"). P2P direct links are in too (explicit opt-in at both the operator and client ends, off by default, with automatic relay fallback when UDP hole punching fails; see "P2P Direct Link"). Every client↔server and operator↔server control connection uses TLS 1.2/1.3 by default; there is no plaintext mode.

详细使用说明见 [USAGE.md](USAGE.md)（中英双语）：搭建、客户端、操作端、图形界面、安卓应用、安全说明与故障排查。

For the detailed usage guide, see [USAGE.md](USAGE.md) (Chinese + English): setup, client, operator, GUI, Android app, security notes, and troubleshooting.

## 工作原理 · How It Works

- **服务端**运行在有公网地址的机器上，监听客户端的控制连接，并对外开放转发端口。
- **客户端**运行在局域网内的机器上，与服务端保持一条持久控制连接，并注册自己的端口转发。
- 到达公网转发端口的每个连接，都会以编号流的形式复用在所属客户端的控制连接上；客户端拨通本地服务，双向转发字节。
- 凭证有两种模式。**单 token 模式（最省事）**：服务端只配 `--token`，同一个 token 客户端和操作端通用，角色由连接类型区分；服务端启动时会打印一条**连接码**（`yq1.…`，内含服务器地址+TLS 指纹+token），客户端/操作端/图形界面/安卓粘贴这一串就能连。代价写清楚：拿到这条 token 的人就能操作所有在线客户端，服务端启动时会大声警告。**双 token 高级模式**：再配 `--operator-token`（与 `--token` 必须不同），角色严格由出示的是哪个 token 决定——拿客户端 token 以操作端身份连接会被拒绝，反之亦然；启动时分别打印客户端码和操作端码。只做转发、谁都不许远程控制时加 `--no-operator`。控制连接断开后，客户端会按退避策略重连并重新注册转发。
- **远程控制**走同一条控制连接：操作端（`shell` / `clients` / `ls` / `download` / `upload` / `desktop`）用操作端 token 连接服务端，按名称、id 或对端地址选中一台已连接的客户端，服务端把请求路由给该客户端并把应答传回。只有一台客户端在线时可以省略 `--client`；多于一台时必须显式写 `--client`，否则命令会报错并列出在线客户端。见下文。
- 客户端的远程 shell、文件访问、远程桌面、剪贴板同步默认全部关闭，分别用 `--enable-shell`、`--enable-files`、`--desktop`、`--clipboard` 显式开启。没开启的功能被请求时，客户端会立即明确拒绝并说明原因，操作端不会干等。P2P直连同样默认关，操作端与客户端两端都要显式开启；未开启时不做信令、不开UDP打洞，行为与纯中继完全一致。
- **控制连接一律 TLS**：客户端↔服务端、操作端↔服务端都走 TLS 1.2/1.3（支持时协商 ALPN `yuanqi-shenkong/2`，旧端用 `/1`），默认开启、没有明文模式也没有明文回退。**这是破坏性变更**：旧版明文客户端/操作端连不上新版服务端，新版也连不上旧版明文服务端，升级时所有端一起升。服务端身份靠证书指纹固定（pinning）或 CA 校验确认，token 仍然必填——TLS 负责加密和确认服务端身份，不替代 token。还可可选开启双向 TLS（mTLS，默认关）：服务端要求每台客户端/操作端出示客户端证书，作为 token 之外的第二重身份。细节见下文「TLS 与首次连接」。

- **Server** runs on a machine with a public address. It listens for client control connections and exposes forwarded ports.
- **Client** runs on a machine inside a LAN. It opens one persistent control connection to the server and registers its port forwards.
- Every connection that arrives on a public forwarded port is multiplexed over the owning client's control connection as a numbered stream; the client dials the local service and pipes bytes both ways.
- Credentials come in two modes. **Single-token mode (the easy path)**: configure only `--token` on the server and the same token works for clients and operators, the role decided by the connection type; at startup the server prints one **connection code** (`yq1.…`, carrying the server address + TLS fingerprint + token) and clients/operators/GUI/Android connect by pasting that one string. The cost, stated plainly: anyone holding that token can operate every connected client, and the server warns loudly at startup. **Dual-token advanced mode**: also set `--operator-token` (must differ from `--token`) and the role is strictly bound to which token matched — connecting as an operator with the client token is rejected, and vice versa; startup prints a client code and an operator code separately. Forward-only, nobody may remote-control: add `--no-operator`. If the control connection drops, the client reconnects with backoff and re-registers its forwards.
- **Remote control** rides the same control connection: an operator (`shell` / `clients` / `ls` / `download` / `upload` / `desktop`) connects to the server with the operator token, picks a connected client by name, id, or peer address, and the server routes the request to that client and relays the answer back. `--client` may be omitted only when exactly one client is connected; with more than one, it is required and the command otherwise fails listing the connected clients. See below.
- Remote shell, file access, remote desktop, and clipboard sync on the client are all off by default and are opted into separately with `--enable-shell`, `--enable-files`, `--desktop`, and `--clipboard`. A request for a disabled feature is refused immediately with a reason; the operator never hangs waiting. P2P direct links are likewise off by default and must be explicitly enabled at both the operator and client ends; while off there is no signalling and no UDP hole punching, and behaviour is exactly the relay-only behaviour.
- **Control connections are always TLS**: client↔server and operator↔server both use TLS 1.2/1.3 (negotiating ALPN `yuanqi-shenkong/2` where supported, `/1` for older peers), on by default, with no plaintext mode and no plaintext fallback. **This is a breaking change**: old plaintext clients/operators cannot connect to a new server, and new peers cannot connect to an old plaintext server — upgrade every end together. The server's identity is confirmed by certificate-fingerprint pinning or CA verification, and the token is still required — TLS encrypts and authenticates the server; it does not replace the token. Mutual TLS (mTLS) can optionally be turned on (off by default): the server then requires every client/operator to present a client certificate as a second factor beside the token. See "TLS and First Connection" below.

## 快速开始 · Quick Start

构建：

Build:

```sh
cargo build --release
# binary: target/release/yuanqi-shenkong
```

在公网机器上运行服务端，**不用自己想密码**：不给 `--token` 时，服务端首次启动会自动随机生成一个 32 位 token 并保存（默认 `yuanqi-server-token.txt`，仅本人可读；重启自动载入，连接码一直有效），同时生成持久的自签名 TLS 身份，并在启动日志里打印一条**连接码**——服务器地址、TLS 指纹、token 全在这一串里，客户端和操作端通用（单 token 模式）：

Run a server (public machine) — **no password to invent**: with no `--token`, first start auto-generates a random 32-character token and saves it (default `yuanqi-server-token.txt`, owner-only; restarts load it, so the code keeps working), generates a persistent self-signed TLS identity, and prints one **connection code** in its startup log — server address, TLS fingerprint, and token in a single string, usable by both clients and operators (single-token mode):

```sh
yuanqi-shenkong server --listen 0.0.0.0:7000 --public-addr YOUR-SERVER:7000
# startup log prints:  yq1.…   <- the connection code
```

`--public-addr` 是客户端实际要拨的地址（域名或公网 IP:端口），会写进连接码；监听地址本身不是通配地址时可以省略。连接码含 token，**按密码保管**：不要公开分享，日志文件也别外传（不想让它进日志就加 `--no-print-code`，之后用 `code` 子命令生成）。token 至少 32 个字符，太短程序拒绝启动。单 token 模式启动时会打印明确警告：拿到这条 token 的人就能操作所有在线客户端（客户端开启的 shell/文件/桌面）。只做端口转发、谁都不许远程控制，加 `--no-operator`；要把客户端和操作端凭证分开，见下面的双 token 高级模式。

`--public-addr` is the address clients actually dial (domain or public IP:port) and is embedded in the code; it may be omitted when the listen address is not a wildcard. The code contains the token — **treat it like a password**: never share it publicly, and do not hand out the log file (add `--no-print-code` to keep it out of the log and generate codes later with the `code` subcommand). Tokens must be at least 32 characters or the program refuses to start. Single-token mode prints a clear startup warning: anyone holding the token can operate every connected client (whatever shell/files/desktop each client enabled). Forward-only with no remote control at all: add `--no-operator`. To split client and operator credentials, see dual-token mode below.

在局域网内的机器上粘贴连接码运行客户端，把本地 Web 服务暴露出去。指纹在连接码里锁定，连接时严格核对，对不上直接拒绝且不发送 token，不需要再手动核对首次连接弹窗：

On the LAN machine, paste the connection code to run a client and expose a local web service. The fingerprint is pinned inside the code and checked strictly at connect time — a mismatch refuses the connection before any token is sent, so there is no first-use prompt to compare by hand:

```sh
yuanqi-shenkong client --code yq1.… --forward 8080:127.0.0.1:80
# same code, operator role:
yuanqi-shenkong clients --code yq1.…
yuanqi-shenkong shell --code yq1.… -- echo hello
```

图形界面和安卓应用同样只填这一串：默认界面只有一个连接码输入框加连接按钮，粘贴后自动填充，点「保存到档案」后下次打开自动载入、不用再找密码（多台客户端各存各的档案）；「复制连接码」可转发给下一台。服务器/token/双 token/TLS 等手动字段收在「高级设置」折叠区，token 旁有「随机生成/重新随机」和「复制」按钮，首次打开且什么都没填时软件还会自动生成一个 32 位 token 并保存。安卓有扫码入口占位（当前版本不申请相机权限，请粘贴连接码）。

The GUI and the Android app take the same one string: the default view is a single connection-code box plus a connect button, paste fills everything in, and "Save to profile" makes the next open load it automatically — no password to hunt for (each client keeps its own profile); "Copy code" forwards it to the next machine. The manual server/token/dual-token/TLS fields live in the collapsed Advanced section, token fields have Generate/Regenerate and Copy buttons, and on first open with nothing filled the app auto-generates and saves a 32-character token. Android has a scan entry placeholder (this build requests no camera permission; paste the code).

现在访问 `http://YOUR-SERVER:8080/` 就能到达本地 80 端口的服务。`--forward` 可以重复使用：`remote-port:local-host:local-port`（或 `remote-port:local-port`，本地主机默认为 127.0.0.1）。远程端口写 0 会被拒绝；小于 1024 的特权端口默认也被拒绝，除非服务端启动时加了 `--allow-privileged-ports`。上面这条客户端命令只做转发——远程 shell、文件、桌面都没开，操作端请求这些功能会被明确拒绝；需要时在客户端加 `--enable-shell` / `--enable-files` / `--desktop`。

Now `http://YOUR-SERVER:8080/` reaches the local service on port 80. `--forward` is repeatable: `remote-port:local-host:local-port` (or `remote-port:local-port`, which forwards to 127.0.0.1). A remote port of 0 is always rejected, and privileged remote ports below 1024 are rejected unless the server was started with `--allow-privileged-ports`. The client command above only forwards ports — shell, files, and desktop are all off, and operator requests for them are refused with a reason; add `--enable-shell` / `--enable-files` / `--desktop` on the client when you want them.

### 双 token 高级模式 · Dual-Token Advanced Mode

客户端和操作端凭证分开：服务端同时配 `--token` 和 `--operator-token`（必须不同、各至少 32 字符，相同拒绝启动）。启动时分别打印客户端连接码和操作端连接码，各自只能当对应角色用；手动填 `--server` + `--token`/`--operator-token` + `--tls-fingerprint` 的老路子照常可用。`--code` 与 `--server`/token/`--tls-fingerprint` 同时给会明确报错，不会静默覆盖。手动生成或查看连接码：`yuanqi-shenkong code --server YOUR-SERVER:7000 --tls-fingerprint SHA256:… --token YOUR-TOKEN --role any|client|operator`；`code --decode yq1.…` 只显示服务器/角色/指纹，永不显示 token。

Split client and operator credentials: set both `--token` and `--operator-token` on the server (must differ, each at least 32 characters; equal values refuse startup). Startup prints a client code and an operator code separately, each usable only for its role; the manual `--server` + `--token`/`--operator-token` + `--tls-fingerprint` path keeps working. Combining `--code` with `--server`/a token/`--tls-fingerprint` is an explicit error, never a silent override. Generate or inspect a code by hand: `yuanqi-shenkong code --server YOUR-SERVER:7000 --tls-fingerprint SHA256:… --token YOUR-TOKEN --role any|client|operator`; `code --decode yq1.…` shows server/role/fingerprint and never the token.

```sh
yuanqi-shenkong server --listen 0.0.0.0:7000 --public-addr YOUR-SERVER:7000 \
  --token YOUR-CLIENT-TOKEN --operator-token YOUR-OPERATOR-TOKEN
yuanqi-shenkong client --server YOUR-SERVER:7000 --token YOUR-CLIENT-TOKEN \
  --forward 8080:127.0.0.1:80
```

连接码也可以用环境变量 `YUANQI_CODE` 传（`--code` 的等价物）。token 也可以用环境变量传，避免出现在命令行里：`YUANQI_TOKEN` 是当前模式的 token（服务端/客户端模式下是客户端 token，操作端模式下是操作端 token），`YUANQI_OPERATOR_TOKEN` 是服务端的操作端 token（在操作端模式下它也会覆盖操作端 token）。取值顺序是：命令行参数 > 环境变量 > 配置文件。

The connection code can also come from the `YUANQI_CODE` environment variable (equivalent to `--code`). Tokens can also come from the environment instead of the command line: `YUANQI_TOKEN` is the token for the mode being run (the client token in server/client mode, the operator token in operator mode), and `YUANQI_OPERATOR_TOKEN` is the server's operator token (in operator mode it also overrides the operator token). Resolution order is: CLI flag > environment > config file.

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
# public_addr = "YOUR-SERVER:7000"  # address embedded in the startup connection code
# print_code = true                # print connection code(s) at startup (default)
# no_operator = false              # true = forward-only, reject all operators
token = "YOUR-SECRET-TOKEN"            # client token, at least 32 chars
operator_token = "YOUR-OPERATOR-TOKEN" # operator token; omit = no operators
bind = "0.0.0.0"          # address forwarded public ports bind on
allow_privileged_ports = false  # true allows remote ports below 1024
# tls_cert = "path/to/cert.pem"  # optional CA-issued cert (PEM chain, leaf first); needs tls_key too
# tls_key = "path/to/key.pem"    # optional unencrypted PKCS8/EC/RSA key; needs tls_cert too
# tls_cert_dir = "path/to/dir"   # optional dir for the generated identity (default: working dir)
# tls_names = ["YOUR-DOMAIN"]    # optional extra SAN names for the generated certificate
# tls_client_ca = "path/to/ca.pem"  # optional mTLS: require client certs from this CA (default off)

# client.toml
[client]
# code = "yq1.…"                   # connection code: server+fingerprint+token in one string (instead of server/token/tls_fingerprint)
server = "YOUR-SERVER:7000"
token = "YOUR-SECRET-TOKEN"
forward = ["8080:127.0.0.1:80", "2222:127.0.0.1:22"]
name = "my-laptop"        # announced to operators (default "client")
file_root = "/srv/files"  # remote file access is confined here (default ".")
enable_shell = false      # remote shell opt-in (default off)
enable_files = false      # remote file access opt-in (default off)
# tls_fingerprint = "SHA256:..."  # optional expected server fingerprint (exact match or fail)
# tls_known_hosts = "path/to/known_hosts.toml"  # optional pinned-fingerprint store
# tls_ca_cert = "path/to/ca.pem"  # optional custom CA (strict chain + hostname, no TOFU)
# tls_server_name = "YOUR-DOMAIN" # optional name checked against the certificate
# tls_client_cert = "path/to/client-cert.pem" # optional mTLS client cert chain; needs tls_client_key
# tls_client_key = "path/to/client-key.pem"   # optional mTLS client key (chmod 600); needs tls_client_cert

# operator.toml
[operator]
# code = "yq1.…"                   # connection code, as in [client]
server = "YOUR-SERVER:7000"
operator_token = "YOUR-OPERATOR-TOKEN"
# tls_fingerprint = "SHA256:..."  # optional expected server fingerprint (exact match or fail)
# tls_known_hosts = "path/to/known_hosts.toml"  # optional pinned-fingerprint store
# tls_ca_cert = "path/to/ca.pem"  # optional custom CA (strict chain + hostname, no TOFU)
# tls_server_name = "YOUR-DOMAIN" # optional name checked against the certificate
# tls_client_cert = "path/to/client-cert.pem" # optional mTLS client cert chain; needs tls_client_key
# tls_client_key = "path/to/client-key.pem"   # optional mTLS client key (chmod 600); needs tls_client_cert
```

配置文件里有 token：在 Unix 上，如果配置文件能被组或其他用户读到，程序会大声警告；请把权限收紧到仅本人可读（`chmod 600 server.toml`）。

Config files hold tokens: on Unix the program warns loudly if the config file is group- or world-readable; tighten it to owner-only (`chmod 600 server.toml`).

服务端还可以给每台客户端发独立 token，并限定每台客户端能注册的远程端口：

The server can also issue a separate token per client and restrict which remote ports each client may register:

```toml
# server.toml (optional per-client credentials and port allowlists)
[server]
listen = "0.0.0.0:7000"
operator_token = "YOUR-OPERATOR-TOKEN"

[server.client_tokens]
my-laptop = "YOUR-LAPTOP-TOKEN"   # at least 32 chars each
office-pc = "YOUR-OFFICE-TOKEN"

[server.client_ports]
my-laptop = [8080, 2222]          # this client may register only these
```

配了 `[server.client_tokens]` 后，共享的客户端 token 就不再能让客户端登录：每台客户端必须出示自己那条 token，且 `--name` 必须与配置里的名字一致。配了 `[server.client_ports]` 条目的客户端只能注册列出的远程端口。

Once `[server.client_tokens]` is configured, the shared client token no longer authenticates clients: each client must present its own token from the map, and its `--name` must equal that entry's name. A client with a `[server.client_ports]` entry may register only the listed remote ports.

### 单 token 与双 token 怎么选 · Single Token vs Dual Token

单 token 模式（只配 `--token` + 一条连接码）是最省事的默认路径，适合自己一个人用；它的代价是拿到 token 的人同时具备客户端和操作端权限。把连接码/token 分发给别人、或多台机器共用一个服务端时，建议迁到双 token，把两种角色分开：

Single-token mode (only `--token` + one connection code) is the easy default for one person; its cost is that whoever holds the token has both client and operator privileges. When you hand the code/token to other people or share one server across machines, migrate to dual tokens and split the roles:

1. 生成两个不同的、至少 32 字符的随机 token（见上文 `openssl rand -hex 24`）。旧 token 如果不到 32 字符，必须换掉；即使够长，也建议两个都换新，因为旧 token 曾经同时具备两种角色的权限。
2. 服务端：`--token` 填客户端 token，再加 `--operator-token` 填操作端 token（或在配置里写 `token` / `operator_token`）。两个 token 相同服务端会拒绝启动。之后启动打印的是客户端码和操作端码两条，旧的单 token 连接码随之失效。
3. 每台客户端：`--token` 填客户端 token。需要远程 shell / 文件的客户端，启动时加上 `--enable-shell` / `--enable-files`（默认关；桌面仍是 `--desktop`）。
4. 操作端：改用 `--operator-token YOUR-OPERATOR-TOKEN`。旧写法 `--token` 在操作端命令上仍可作别名使用，但填的必须是操作端 token，且已不推荐；配置文件 `[operator]` 段改写 `operator_token`（旧的 `token` 键仍可作回退）。
5. 图形界面：粘贴对应角色的连接码即可；手动填时在高级设置里 Client token 填客户端 token、Operator token 填操作端 token，并按需勾选 shell / files 两个开关。
6. 如果转发用了小于 1024 的远程端口，要么换到 1024 以上，要么给服务端加 `--allow-privileged-ports`。
7. 安卓应用粘贴连接码即可；手动填时在高级设置里分别填客户端令牌和操作端令牌（单 token 模式操作端令牌留空自动共用）。远程终端和远程文件开关默认关闭。
8. **TLS 是破坏性变更**：新版控制连接一律 TLS、没有明文回退，旧版明文端连不上新版服务端，新版也连不上旧版服务端。服务端、每台客户端、每个操作端（含图形界面与安卓）必须一起升级；升级后每台机器首次连接都要核对并确认服务端指纹（或预先配好 `--tls-fingerprint` / CA 证书）。

1. Generate two different random tokens of at least 32 characters (see `openssl rand -hex 24` above). If the old token is shorter than 32 characters it must be replaced; even if it is long enough, rotating both is recommended, because the old token once carried both roles' privileges.
2. Server: put the client token in `--token` and add `--operator-token` with the operator token (or `token` / `operator_token` in the config). The server refuses to start if the two are equal.
3. Each client: `--token` takes the client token. Clients that should offer remote shell / files need `--enable-shell` / `--enable-files` at startup (off by default; desktop is still `--desktop`).
4. Operators: switch to `--operator-token YOUR-OPERATOR-TOKEN`. The old `--token` spelling still works as a deprecated alias on operator commands, but the value must now be the operator token; in the config file, write `operator_token` in `[operator]` (the old `token` key remains as a fallback).
5. GUI: paste the connection code for the role; when filling manually, put the client token in Client token and the operator token in Operator token under Advanced settings, and tick the shell / files checkboxes as needed.
6. If a forward uses a remote port below 1024, either move it to 1024 or above, or start the server with `--allow-privileged-ports`.
7. The Android app takes a pasted connection code; when filling manually under Advanced settings it has separate client-token and operator-token fields (in single-token mode leave the operator token empty and it reuses the one token). Remote terminal and remote files switches are off by default.
8. **TLS is a breaking change**: control connections are always TLS now, with no plaintext fallback — old plaintext peers cannot connect to a new server, and new peers cannot connect to an old server. Upgrade the server, every client, and every operator (GUI and Android included) together; after upgrading, each machine verifies and confirms the server fingerprint on first connection (or pre-configure `--tls-fingerprint` / a CA certificate).

日志每行记录一个事件（连接建立/关闭、鉴权、转发状态）。除启动时按要求打印的连接码外（`--no-print-code` 可关），日志不记录 token；shell 命令文本、文件内容、桌面帧内容、剪贴板文本永不进日志（剪贴板只记字节数）。需要更详细的信息可设置 `RUST_LOG=debug`。

Logs are one line per event (connection open/close, auth, forward status). Apart from the connection code printed at startup on purpose (`--no-print-code` suppresses it), logs never contain tokens; shell command text, file contents, desktop frame contents, and clipboard text are never logged (clipboard activity logs byte counts only). Set `RUST_LOG=debug` for more detail.

## TLS 与首次连接 · TLS and First Connection

所有控制连接（客户端↔服务端、操作端↔服务端）都走 TLS 1.2/1.3，支持时协商 ALPN `yuanqi-shenkong/2`（旧端协商 `/1`，无 ALPN 的旧安卓也能连）。TLS 默认开启，没有明文模式、没有明文回退：旧版明文端连不上新版服务端，新版端也连不上旧版明文服务端，升级必须所有端一起升。token 仍然必填；TLS 加密流量并确认服务端身份，不替代 token。双向 TLS（mTLS）可选开启、默认关：开启后客户端/操作端还要出示客户端证书，证书是第二重身份，不替代 token，角色仍由 token 决定（见下文「双向 TLS」）。

Every control connection (client↔server and operator↔server) uses TLS 1.2/1.3, negotiating ALPN `yuanqi-shenkong/2` where supported (`/1` for older peers; older Android without ALPN still connects). TLS is on by default with no plaintext mode and no plaintext fallback: old plaintext peers cannot connect to a new server, and new peers cannot connect to an old plaintext server — upgrade every end together. The token is still required; TLS encrypts the traffic and authenticates the server, it does not replace the token. Mutual TLS (mTLS) is optional and off by default: when on, clients/operators must also present a client certificate — a second factor that does not replace the token, and the role is still decided by the token (see "Mutual TLS" below).

### 服务端身份 · Server Identity

不配证书时，服务端首次启动会自动生成持久的自签名 ECDSA P-256 身份：证书 `yuanqi-server-cert.pem`（权限 0644）和私钥 `yuanqi-server-key.pem`（权限 0600），放在当前工作目录，或 `--tls-cert-dir` 指定的目录。之后每次启动都加载同一身份，启动日志会打印证书 SHA256 指纹和两个文件路径。两个文件只剩一个时服务端拒绝启动——把缺的那个从备份恢复，或两个都删掉让它重新生成（指纹会变，所有客户端都要重新确认），不要只删一个蒙混。私钥绝不分享、不进日志、不提交到仓库；想让身份在换机/重装后不变，就把证书和私钥一起安全备份。身份丢失或重新生成后指纹改变，客户端会拒绝连接，直到你重新核对确认。

With no certificate configured, the server generates a persistent self-signed ECDSA P-256 identity on first start: certificate `yuanqi-server-cert.pem` (mode 0644) and private key `yuanqi-server-key.pem` (mode 0600), in the working directory or in the directory given by `--tls-cert-dir`. Later starts load the same identity, and the startup log prints the certificate SHA256 fingerprint and both file paths. If exactly one of the two files is present, the server refuses to start — restore the missing one from backup, or delete both and let it regenerate (the fingerprint changes and every client must re-confirm); never delete just one and hope. Never share the private key, log it, or commit it. Back up certificate and key together, securely, if the identity must survive a machine move or reinstall. If the identity is lost or regenerated, the fingerprint changes and clients refuse to connect until you re-verify and re-confirm.

服务端 TLS 参数（配置文件对应 `tls_cert` / `tls_key` / `tls_cert_dir` / `tls_names`）：

Server TLS options (config keys `tls_cert` / `tls_key` / `tls_cert_dir` / `tls_names`):

- `--tls-cert` + `--tls-key`：用自己的证书，比如 CA 签发的域名证书。证书是 PEM 链（叶子证书在最前），私钥是未加密的 PKCS8/EC/RSA PEM。两个必须一起给，只给一个会报错。也可以给自己生成的自签名证书+私钥。
- `--tls-cert-dir`：自动生成身份的存放目录（默认当前工作目录）。
- `--tls-name`（可重复）：给自动生成的证书加额外的 SAN 名称。生成证书的 SAN 固定包含 `localhost`、`127.0.0.1`、`::1` 和监听 IP，再加上这里给的名字。
- `--tls-client-ca`（配置文件 `tls_client_ca`）：开启双向 TLS。给了这个 CA 文件后，每台客户端和每个操作端都必须在握手时出示该 CA 签发的客户端证书，否则在鉴权前就被拒绝、token 不会被处理。不给则 mTLS 关闭、行为与以前完全一致。生成 CA 和证书见下文「双向 TLS」。

- `--tls-cert` + `--tls-key`: bring your own certificate, e.g. a CA-issued domain certificate. The certificate is a PEM chain (leaf first); the key is an unencrypted PKCS8/EC/RSA PEM. Both must be given together — only one is an error. A supplied self-signed certificate + key works too.
- `--tls-cert-dir`: where the generated identity lives (default: the working directory).
- `--tls-name` (repeatable): extra SAN names for the generated certificate. Its SANs always include `localhost`, `127.0.0.1`, `::1`, and the listen IP, plus any names given here.
- `--tls-client-ca` (config `tls_client_ca`): turn on mutual TLS. With this CA file set, every client and operator must present a client certificate issued by that CA during the handshake, or the connection is rejected before authentication and the token is never processed. Omit it and mTLS stays off, behaviour exactly as before. See "Mutual TLS" below for generating the CA and certificates.

### 客户端/操作端如何信任服务端 · How Clients and Operators Trust the Server

客户端和操作端共用同一套 TLS 参数（配置文件对应 `tls_fingerprint` / `tls_known_hosts` / `tls_ca_cert` / `tls_server_name` / `tls_client_cert` / `tls_client_key`）：

Clients and operators share the same TLS options (config keys `tls_fingerprint` / `tls_known_hosts` / `tls_ca_cert` / `tls_server_name` / `tls_client_cert` / `tls_client_key`):

- `--tls-fingerprint`：预期的服务端证书 SHA256 指纹。给了就必须精确匹配，否则在发送 token 之前直接失败。如果它和已保存的 pin 不一致，同样直接失败——不会悄悄改信新指纹。
- `--tls-known-hosts`：保存已确认指纹（pin）的文件。默认在操作系统配置目录的 `yuanqi-shenkong/known_hosts.toml`，按服务端地址 `host:port` 分条，权限 0600。
- `--tls-ca-cert`：自定义 CA 证书。给了就严格校验证书链和主机名，校验不过直接失败，不会退回首次确认（TOFU）流程。
- `--tls-server-name`：校验时用的服务器名（证书 SAN 要覆盖它）；不写则用连接地址里的主机名。服务端证书是给域名签的、你却用 IP 连接时，用这个参数填域名。
- `--tls-client-cert` + `--tls-client-key`：mTLS 客户端证书链（叶子在前）和私钥（未加密 PKCS8/EC/RSA PEM），必须一起给。服务端开启 `--tls-client-ca` 时必填；私钥请设为仅本人可读（`chmod 600`），权限过宽时程序会警告。私钥内容绝不进日志。

- `--tls-fingerprint`: the expected server certificate SHA256 fingerprint. If given, it must match exactly or the connection fails before any token is sent. If it differs from a stored pin, that also fails hard — trust never silently moves to a new fingerprint.
- `--tls-known-hosts`: the file storing confirmed fingerprints (pins). Default: `yuanqi-shenkong/known_hosts.toml` in the OS config directory, keyed by endpoint `host:port`, mode 0600.
- `--tls-ca-cert`: a custom CA certificate. If given, chain and hostname are verified strictly; failure is final, with no fallback to the first-use confirmation (TOFU) flow.
- `--tls-server-name`: the server name checked against the certificate SANs; defaults to the host in the connect address. Use it when the certificate was issued for a domain but you connect by IP.
- `--tls-client-cert` + `--tls-client-key`: the mTLS client certificate chain (leaf first) and private key (unencrypted PKCS8/EC/RSA PEM); both must be given together. Required when the server runs with `--tls-client-ca`. Keep the key owner-only (`chmod 600`); the program warns when it is readable by others. Key contents never enter the logs.

信任流程，逐条说清：

The trust flow, exactly:

1. 配了 `--tls-fingerprint`：指纹精确匹配才连，不匹配在鉴权前直接失败。
2. 配了 `--tls-ca-cert`：严格校验证书链+主机名，不过就失败，没有首次确认兜底。
3. 服务端用公开 CA 签发的证书且校验通过：直接连，不弹窗、不保存 pin。
4. 服务端是自签名（或证书不被信任）且本机还没保存过它的指纹：先做一次临时握手拿到指纹然后立刻断开，把指纹显示给你；你拿它和服务端启动日志里的指纹逐字核对，确认一致后明确同意（命令行在终端输入 `yes`；图形界面/安卓在弹窗里点确认），指纹保存为 pin，然后重新发起一条带 pin 校验的连接——token 只在这条确认过的连接上发送，确认之前一个字节的 token 都不发。
5. 非交互环境（脚本、systemd、没有终端）里首次连接又没配 pin：直接失败，错误信息里给出服务端指纹和要加的 `--tls-fingerprint` 参数，照着填上再跑即可。
6. 指纹与已保存 pin 不一致：拒绝连接，没有「仍然继续」的选项。先通过带外渠道确认服务端是不是真的换了证书（重装、身份重新生成、换 CA 证书都会变）；确认是正常轮换后，手动删掉旧 pin（图形界面/安卓有「忘记已保存指纹」按钮；命令行删 known-hosts 文件里对应条目），再重新连接确认，或更新 `--tls-fingerprint` 的值。
7. 证书过期一律拒绝，哪怕指纹和 pin 完全一致。先查两边系统时钟，再换证书。

1. With `--tls-fingerprint` configured: exact match or the connection fails before authentication.
2. With `--tls-ca-cert` configured: strict chain + hostname verification; failure is final, no first-use confirmation fallback.
3. A public-CA certificate that verifies: connects directly, no prompt, no pin stored.
4. A self-signed (or otherwise untrusted) server with no pin stored yet: a provisional handshake fetches the fingerprint and is dropped immediately; the fingerprint is shown to you. Compare it character by character with the fingerprint in the server's startup log, then explicitly confirm (type `yes` on a CLI terminal; confirm in the GUI/Android dialog). The fingerprint is stored as a pin, and a fresh pinned connection is made — the token is sent only on that confirmed connection, never before.
5. First connection in a noninteractive context (script, systemd, no terminal) with no pin configured: fails immediately, and the error gives the server fingerprint plus the exact `--tls-fingerprint` flag to add.
6. Fingerprint mismatch against a stored pin: connection refused, with no "connect anyway" option. First verify out of band whether the server really changed certificates (reinstall, regenerated identity, and CA-certificate swaps all change it). Once rotation is confirmed legitimate, deliberately delete the old pin (GUI/Android have a forget-saved-fingerprint button; on the CLI, remove the entry from the known-hosts file), then reconnect and confirm, or update the `--tls-fingerprint` value.
7. An expired certificate is always refused, even if its fingerprint matches the pin exactly. Check both system clocks first, then replace the certificate.

图形界面里，连接卡会显示 TLS 状态、完整指纹和信任方式（pin / CA），设置里有预期指纹、CA 证书路径、服务器名、known-hosts 路径和 mTLS 客户端证书/私钥路径，保存过的指纹旁有忘记按钮；首次连接弹确认框，指纹不一致时只弹警告、只能关闭；连接后还会显示 mTLS 是否已通过服务端验证。安卓连接页同样有 TLS 卡：状态、完整指纹、预期指纹、已保存指纹、忘记按钮和 mTLS 客户端证书导入/清除，首次连接弹窗确认，指纹不一致只能关闭，CA 校验通过则自动连接。

In the GUI, the connection card shows TLS status, the full fingerprint, and the trust method (pin / CA); settings hold the expected fingerprint, CA certificate path, server name, known-hosts path, and the mTLS client certificate/key paths, with a forget button next to the saved fingerprint. First connection pops a confirmation modal; a mismatch shows a close-only warning; once connected it also shows whether mTLS was verified by the server. The Android Connect tab likewise has a TLS card — status, full fingerprint, expected fingerprint, saved fingerprint, a forget button, and mTLS client-certificate import/clear — with a first-connect confirmation dialog, a close-only mismatch warning, and automatic connection when CA verification passes.



### 双向 TLS（mTLS，可选，默认关）· Mutual TLS (mTLS, Optional, Off by Default)

默认情况下只有服务端出示证书，客户端/操作端靠 token 证明身份。给服务端加上 `--tls-client-ca` 后开启双向 TLS：每台客户端和每个操作端还必须在 TLS 握手时出示一张由该 CA 签发的客户端证书。没有证书、证书不是这个 CA 签的、或者证书已过期，连接在握手层就被拒绝，token 不会被处理、也不会发出（新端协商 ALPN `yuanqi-shenkong/2`，等服务端确认握手完成才发 token；旧端协商 `/1` 或无 ALPN 时行为不变，只是会被握手拒绝）。证书是第二重身份，不替代 token：token 仍然必填，客户端/操作端角色仍由出示的是哪个 token 决定，服务端指纹 pin / CA 校验也照旧。mTLS 关闭时（不给 `--tls-client-ca`）行为与以前完全一致，不要求也不检查客户端证书；这时客户端配了证书也能正常连，只是服务端不会验证它。

By default only the server presents a certificate, and clients/operators prove who they are with the token. Adding `--tls-client-ca` to the server turns on mutual TLS: every client and operator must also present a client certificate issued by that CA during the TLS handshake. No certificate, a certificate from a different CA, or an expired certificate is rejected at the handshake layer — the token is never processed and never sent (new peers negotiate ALPN `yuanqi-shenkong/2` and wait for the server to confirm the handshake before sending the token; older peers negotiating `/1` or no ALPN behave as before and are simply rejected by the handshake). The certificate is a second factor, not a token replacement: the token is still required, the client/operator role is still decided by which token matched, and server fingerprint pinning / CA verification work exactly as before. With mTLS off (no `--tls-client-ca`) behaviour is exactly as before — no client certificate is requested or checked; a client that has one configured still connects, the server just does not verify it.

生成 CA 和每台机器的证书（用自带 `cert` 子命令，不用装别的工具）：

Generate the CA and one certificate per machine (built-in `cert` subcommand, nothing else to install):

```sh
# 1) 生成客户端 CA：mtls/ca.pem + mtls/ca-key.pem（拒绝覆盖已有文件）
# 1) Generate the client CA: mtls/ca.pem + mtls/ca-key.pem (refuses to overwrite)
yuanqi-shenkong cert ca --out-dir mtls

# 2) 每台客户端/操作端各签一张（名字写机器名，方便认）
# 2) Issue one certificate per client/operator (name it after the machine)
yuanqi-shenkong cert client --ca-cert mtls/ca.pem --ca-key mtls/ca-key.pem \
  --name my-laptop --out-dir mtls-my-laptop
yuanqi-shenkong cert client --ca-cert mtls/ca.pem --ca-key mtls/ca-key.pem \
  --name my-operator --out-dir mtls-my-operator
```

- 服务端只需要 `ca.pem`：`yuanqi-shenkong server ... --tls-client-ca mtls/ca.pem`（配置文件 `[server] tls_client_ca`）。`ca-key.pem` 是签发钥匙，能签出被服务端接受的证书，务必私密保存、最好不要放在服务端上；丢了就重建 CA 并给所有机器重发证书。
- 每台机器拿到自己的 `client-cert.pem`（证书链）和 `client-key.pem`（私钥，权限 0600），连接时加 `--tls-client-cert client-cert.pem --tls-client-key client-key.pem`（配置文件 `[client]` / `[operator]` 的 `tls_client_cert` / `tls_client_key`）。图形界面在连接卡的 TLS 区填这两个路径；安卓在连接页导入 `.p12` 文件（PEM 先转：`openssl pkcs12 -export -inkey client-key.pem -in client-cert.pem -out client.p12`），私钥进系统密钥库、不可导出，文件密码不保存。
- 每台机器单独一张证书，不要共用：哪台丢了只影响哪台。当前没有吊销列表（CRL）：要吊销某张证书，换一个新 CA、给其余机器重发、服务端换上新 `ca.pem`；或者等它过期。证书有效期默认客户端 825 天（`--days` 可改），签发时想清楚。
- 开启 mTLS 后，所有客户端和操作端都必须有证书，包括图形界面和安卓；没证书的旧端连不上，这是预期行为。服务端启动日志会写明 mTLS 开/关，连接日志会记录已验证的客户端证书指纹（公开信息）；客户端/操作端连接后显示的 mTLS 状态以服务端确认为准，不是本地配了就算通过。
- 证书被拒时错误信息会直接说清是客户端证书问题（没导入、CA 不对或已过期），且是致命错误、不会自动重连空转；处理好证书再连。

- The server needs only `ca.pem`: `yuanqi-shenkong server ... --tls-client-ca mtls/ca.pem` (config `[server] tls_client_ca`). `ca-key.pem` is the issuing key — it can mint certificates the server accepts — so keep it private and preferably off the server; if it is lost, create a new CA and re-issue every machine's certificate.
- Each machine gets its own `client-cert.pem` (chain) and `client-key.pem` (private key, mode 0600) and connects with `--tls-client-cert client-cert.pem --tls-client-key client-key.pem` (config `tls_client_cert` / `tls_client_key` in `[client]` / `[operator]`). In the GUI, fill both paths in the connection card's TLS area; on Android, import a `.p12` file on the Connect tab (convert the PEM pair first: `openssl pkcs12 -export -inkey client-key.pem -in client-cert.pem -out client.p12`) — the key goes into the system key store, non-exportable, and the file password is not stored.
- Issue a separate certificate per machine; never share one, so losing one machine only affects that machine. There is no revocation list (CRL) yet: to revoke a certificate, create a new CA, re-issue the remaining machines, and point the server at the new `ca.pem` — or wait for it to expire. Client certificates default to 825 days (`--days` to change); choose deliberately.
- Once mTLS is on, every client and operator needs a certificate, GUI and Android included; older peers without one cannot connect, and that is expected. The server startup log states whether mTLS is on or off, and connection logs record the verified client-certificate fingerprint (public information). The mTLS status clients/operators show after connecting is what the server confirmed, not merely what is configured locally.
- A rejected certificate produces an error that says so plainly (not imported, wrong CA, or expired) and is fatal — no reconnect loop. Fix the certificate, then connect again.

## 远程控制（第二阶段）· Remote Control (Phase 2)

所有操作命令都用**操作端 token**（`--operator-token`；`--token` 是已不推荐的别名，填的也必须是操作端 token）与服务端通信，并用 `--client` 选中客户端（名称、数字 id 或对端地址）。只有一台客户端在线时可以省略 `--client`；多于一台时必须显式指定，否则命令报错并列出在线客户端，绝不替你猜目标。`clients` 命令可以查看当前已连接的客户端。目标客户端必须已开启对应功能（`--enable-shell` / `--enable-files` / `--desktop`），没开启会被立即拒绝并说明原因。

All operator commands talk to the server with the **operator token** (`--operator-token`; `--token` remains as a deprecated alias and must also carry the operator token) and pick a client with `--client` (name, numeric id, or peer address). `--client` may be omitted only when exactly one client is connected; with more than one it is required — the command fails and lists the connected clients rather than guessing a target. `clients` shows who is connected. The target client must have the matching feature enabled (`--enable-shell` / `--enable-files` / `--desktop`); a disabled feature is refused immediately with a reason.

```sh
# Who is connected? / 当前连接了哪些客户端？
yuanqi-shenkong clients --server YOUR-SERVER:7000 --operator-token YOUR-OPERATOR-TOKEN

# Run a command on a client; its stdout/stderr stream back untouched.
# The exit code is passed through (timeout/kill => exit 1).
# 在客户端上执行命令，stdout/stderr 原样传回，退出码透传（超时/被杀 => 退出码 1）。
yuanqi-shenkong shell --server YOUR-SERVER:7000 --operator-token YOUR-OPERATOR-TOKEN \
  --client my-laptop -- echo hello from the LAN
yuanqi-shenkong shell --server YOUR-SERVER:7000 --operator-token YOUR-OPERATOR-TOKEN \
  --client my-laptop --shell powershell -- 'Get-Process | Select-Object -First 5'
# Words after -- are one command plus literal arguments, quoted per
# shell (spaces/quotes inside an argument survive). Shell syntax
# (pipes, redirection) goes in a single quoted string, as above.
# -- 后面多个词是"命令+字面参数"，按目标 shell 自动加引号，参数里的
# 空格和引号不会被拼坏；管道、重定向等 shell 语法要写成一个引号字符串。
# --shell: auto (default; sh on Unix, cmd on Windows), sh, cmd, powershell
# --timeout N: kill the command after N seconds (default 60, capped at 3600)
# --timeout N：N 秒后杀掉命令（默认 60，最长 3600）

# List a directory on the client (relative to its file root)
# 列出客户端上的目录（相对于其文件根目录）
yuanqi-shenkong ls --server YOUR-SERVER:7000 --operator-token YOUR-OPERATOR-TOKEN \
  --client my-laptop /some/dir

# Download a file (verified with size + SHA-256; a bad transfer is deleted)
# 下载文件（按大小 + SHA-256 校验，传坏了就删除）
yuanqi-shenkong download --server YOUR-SERVER:7000 --operator-token YOUR-OPERATOR-TOKEN \
  --client my-laptop remote/path/file.txt [local/path]

# Upload a file (verified on the client before it lands)
# 上传文件（在客户端校验通过后才落盘）
yuanqi-shenkong upload --server YOUR-SERVER:7000 --operator-token YOUR-OPERATOR-TOKEN \
  --client my-laptop local/file.txt [remote/path]
```

以下限制均由客户端强制执行：

Limits, all enforced on the client:

- Shell 与文件默认关闭：客户端没加 `--enable-shell` 时，shell 请求会被拒绝，操作端看到拒绝原因，命令以非零状态退出（退出码 1）；没加 `--enable-files` 时，列目录/下载/上传会被拒绝并说明原因。两者都不会让操作端挂起等待。
- Shell 执行：默认 60 秒超时（用 `--timeout` 修改，最长 3600 秒，超过会被钳到 3600），stdout+stderr 合计上限 10 MiB；超过任一上限，命令连同它启动的整个进程树一起被杀掉，操作端收到原因说明，命令以非零状态退出（退出码 1）。命令的工作目录是客户端的文件根目录，标准输入是关闭的（读 stdin 的命令会立刻读到 EOF，不会卡住）。
- 文件传输：单个文件上限 100 MiB，32 KiB 分块，全程 SHA-256 校验。上传和下载都先落在目标目录的临时文件里，只有大小和哈希都校验通过才改名落盘——校验失败或中途断开只删临时文件，原有同名文件不会被提前截断或毁掉；收到的数据超过宣布的大小会立即中止。超过 10 分钟没有数据块的上传会被放弃并删除临时文件。
- 文件访问限定在客户端的文件根目录（`--file-root`，默认当前工作目录）。路径会规范化并必须留在根目录内——`..` 和符号链接都逃不出去。上传目标的父目录必须已存在。给操作端的错误信息只含相对路径，不泄漏客户端的绝对路径。
- 每次 shell 执行和文件传输都会记录在客户端日志中（只记会话、客户端和退出码等元信息，不记命令文本）。

- Shell and files are off by default: without `--enable-shell` on the client, a shell request is refused and the operator sees the reason and the command exits non-zero (exit code 1); without `--enable-files`, list/download/upload are refused with a reason. Neither makes the operator hang.
- Shell runs: 60-second timeout by default (`--timeout` to change, capped at 3600 seconds), 10 MiB combined stdout+stderr cap — past either, the command and its whole process tree are killed and the operator gets the reason and the command exits non-zero (exit code 1). The command's working directory is the client's file root and its stdin is closed (a command reading stdin gets EOF immediately instead of hanging).
- File transfers: 100 MiB max per file, 32 KiB chunks, SHA-256 verified end to end. Uploads and downloads both land in a temp file in the target directory first and are only renamed into place after size + hash check out — a failed or interrupted transfer deletes only the temp file, and an existing file of the same name is never truncated or destroyed before verification; receiving more bytes than the announced size aborts immediately. A stalled upload is abandoned after 10 minutes without chunks and its temp file deleted.
- First-claimant-wins domains mean the first authenticated client to claim a name holds it: in multi-tenant setups, fence each client with `[server.client_domains]` and per-client tokens. If the dashboard is reachable remotely, set a strong token and firewall it; it is read-only but reveals client names and forward topology.
- File access is confined to the client's file root (`--file-root`, default the working directory). Paths are canonicalized and must stay inside the root — `..` and symlinks cannot escape it. The parent directory of an upload target must already exist. Error messages to the operator contain relative paths only, never the client's absolute paths.
- Every shell run and file transfer is logged on the client (session, client, and exit code only — never the command text).

## 远程桌面（第三阶段）· Remote Desktop (Phase 3)

客户端默认不共享屏幕，必须显式开启。共享后默认走无损差分传输（`diff`）：只传画面里变化的矩形区域，静态画面一帧只有 12 字节载荷，操作端重建出的画面与原画面逐像素一致；也可以选 `jpeg`（有损全帧）或 `png`（无损全帧）。命令行操作端把帧保存为图片文件（差分帧重建后存 PNG）；操作端也可以发鼠标与键盘事件，客户端校验通过后注入到本地会话。

The client does not share its screen unless explicitly enabled. Once sharing, frames default to lossless differential encoding (`diff`): only the changed rectangles of the screen are sent — a static screen is a 12-byte payload per frame — and the operator reconstructs the picture pixel-exactly. `jpeg` (lossy full frames) and `png` (lossless full frames) remain available. The CLI operator saves frames as image files (diff frames are reconstructed and saved as PNG); the operator can also send mouse and keyboard events, which the client injects into its local session after validating them.

```sh
# Client: opt in to screen sharing (off by default).
# 客户端：显式开启屏幕共享（默认关闭）。
yuanqi-shenkong client --server YOUR-SERVER:7000 --token YOUR-SECRET-TOKEN \
  --name my-laptop --desktop
# --desktop-fps N:      capture rate, 1-60 fps (default 30)
# --desktop-quality N:  quality 1-100 (default 70; JPEG quality, or diff compression level 1-33 fast / 34-85 balanced / 86-100 max)
# --desktop-format F:   diff (default, lossless), jpeg or png
# --desktop-fps N：     采集帧率，1-60（默认 30）
# --desktop-quality N： 质量 1-100（默认 70；JPEG 质量，或 diff 压缩级别 1-33 快 / 34-85 均衡 / 86-100 最高）
# --desktop-format F：  diff（默认，无损差分）、jpeg 或 png

# Operator: watch the screen, save frames as image files.
# 操作端：看屏幕，把帧存成图片文件。
yuanqi-shenkong desktop --server YOUR-SERVER:7000 --operator-token YOUR-OPERATOR-TOKEN \
  --client my-laptop --frames 10 --out-dir ./desktop-frames
# --frames N:     save N frames, then stop (default 10)
# --duration S:   watch S seconds, then stop (0 = no time limit)
# --out-dir DIR:  where frames land (default "desktop-frames")
# --format F:     diff (default, lossless), jpeg or png
# --frames N：    存 N 帧后停止（默认 10）
# --duration S：  看 S 秒后停止（0 = 不限时）
# --out-dir DIR： 帧保存目录（默认 desktop-frames）
# --format F：    diff（默认，无损差分）、jpeg 或 png
# Frames are named frame-000000.png, frame-000001.png, ... in capture
# order (jpeg mode uses .jpg).
# 帧按捕获顺序命名为 frame-000000.png、frame-000001.png……（jpeg 模式为 .jpg）

# Operator: send input after the first frame arrives (repeatable, in order).
# 操作端：第一帧到达后发送输入（可重复，按顺序执行）。
yuanqi-shenkong desktop --server YOUR-SERVER:7000 --operator-token YOUR-OPERATOR-TOKEN \
  --client my-laptop --frames 10 \
  --input move:100,200 --input click:100,200 --input key:Return
# move:x,y — move the pointer; click:x,y — move + press + release button 1;
# key:Name — press + release a key (Return, Escape, Tab, space, BackSpace,
# Delete, Left/Right/Up/Down, F1-F12, Shift_L, Control_L, Alt_L, or one character).
# move:x,y——移动指针；click:x,y——移动 + 按下 + 松开左键；
# key:Name——按下 + 松开一个键（Return、Escape、Tab、space、BackSpace、
# Delete、方向键、F1-F12、Shift_L、Control_L、Alt_L，或单个字符）。
```

以下限制均由客户端强制执行：

Limits, all enforced on the client:

- 桌面共享必须由客户端显式开启（`--desktop`）；没开的客户端会拒绝会话并说明原因，操作端 token 持有者看不到没同意共享的屏幕。
- 帧率与质量会被钳制进合理范围（帧率 1-60，质量 1-100；diff 时质量是压缩级别，像素始终无损），且实际值取客户端主人设置与操作端请求两者中较小的一个，操作端调高也越不过主人的上限。链路跟不上时采集端自动降帧率、压缩级别与分辨率（最低半分辨率），稳定后逐步恢复，最新帧优先、过期帧丢弃不排队，键鼠输入走优先通道，远端光标位置单独同步、操作端本地绘制；帧超过 16 MiB 会被跳过而不是拆断连接。
- 输入坐标按客户端最后一次采集到的屏幕尺寸校验，超出屏幕的输入会被丢弃（不做钳制，不执行）；键盘事件不带坐标。按键在 Linux 上是 X11 keysym，在 Windows 上是虚拟键码。
- 差分模式下，首帧、重连、分辨率变化都是关键帧（整幅画面），之后每帧只传变化区域；最多连续 300 帧增量就强制一个关键帧。增量帧在传输中被丢弃或损坏时，操作端整帧丢弃、保留上一幅完整画面并请求关键帧，绝不显示撕裂的画面。大面积噪声画面（视频、照片）无损差分可能比 JPEG 全帧更占带宽，这类场景可显式选 `jpeg`。
- 新旧端兼容：差分只在操作端请求且客户端主人也选了 `diff` 时才启用；任一端选了全帧格式、或对端是旧版本（不认识差分格式字节），就自动回退全帧（主人选的格式优先），帧头里标明实际格式，不会静默损坏。
- 命令行操作端没有实时查看窗口：帧存成图片文件，供核查与调试；实时查看窗口由桌面端图形界面（`yuanqi-gui`）提供，安卓端同样能看差分画面。

- Desktop sharing must be explicitly enabled on the client (`--desktop`); a client without it refuses the session with a reason, so an operator-token holder cannot watch a screen the owner never agreed to share.
- FPS and quality are clamped into sane ranges (fps 1-60, quality 1-100; for diff, quality is the compression-effort level and pixels stay lossless), and the effective value is the smaller of the client owner's setting and the operator's request — the operator cannot raise it past the owner's cap. When the link cannot keep up, capture automatically steps fps, compression level and resolution down (half resolution at most) and recovers gradually; the newest frame wins, stale frames are dropped instead of queued, and keyboard/mouse input rides a priority lane, and the remote cursor position syncs separately for local drawing. A frame over 16 MiB is skipped instead of breaking the connection.
- Input coordinates are validated against the screen size the client last captured; out-of-range input is dropped (never clamped, never executed); key events carry no coordinates. Keys are X11 keysyms on Linux and virtual-key codes on Windows.
- In diff mode the first frame, a reconnect and a resolution change are keyframes (the whole picture); later frames carry only changed rectangles, and a keyframe is forced after at most 300 delta frames. If a delta is dropped or corrupted in transit, the operator discards it whole, keeps the last complete picture and requests a keyframe — a torn picture is never shown. Large noisy areas (video, photos) can cost more lossless-diff bandwidth than JPEG full frames; pick `jpeg` explicitly for that workload.
- Old/new compatibility: diff is used only when the operator requests it and the client owner also selected `diff`. If either end chose a full-frame format, or the peer is an older build that does not know the diff format byte, the session falls back to full frames (the owner's format wins); every frame header states its actual format, so nothing is silently corrupted.
- The CLI operator has no live viewer window: frames are saved as image files for verification and debugging; the live viewer is in the desktop GUI (`yuanqi-gui`), and the Android app shows diff frames too.

**多显示器。**客户端有多块屏幕时，默认把所有显示器按真实相对位置拼接成一幅画布显示（单屏机器与以前完全一样；Windows 以前只显示主屏，现在默认也是全部拼接）。操作端可以先看显示器列表，再选只看某一块，观看中途也能切换：切换后下一帧是新画布尺寸的关键帧，键鼠坐标按所选屏的位置自动偏移，不会点错屏。所选屏中途被拔掉时会话不断开，自动回退到全部拼接并提示。桌面端图形界面的 Desktop 页与安卓应用的远程桌面页都有显示器选择器；命令行用 `--list-monitors` 看列表、`--monitor all|N` 选屏：

**Multiple displays.** When the client has more than one screen, all displays are stitched into one canvas at their real relative positions by default (a single-display machine behaves exactly as before; on Windows the default used to be the primary display only and is now the stitched canvas). The operator can list the displays first, then watch just one of them, and can switch mid-session: the next frame after a switch is a keyframe at the new canvas size, and mouse/keyboard coordinates are offset by the chosen display's position, so input never lands on the wrong screen. If the chosen display is unplugged mid-session, the session stays up, falls back to the stitched canvas, and says so. The desktop GUI's Desktop tab and the Android app's remote-desktop page both have a display selector; on the CLI, `--list-monitors` lists the displays and `--monitor all|N` picks one:

```sh
yuanqi-shenkong desktop --server YOUR-SERVER:7000 --operator-token YOUR-OPERATOR-TOKEN \
  --client my-laptop --list-monitors
yuanqi-shenkong desktop --server YOUR-SERVER:7000 --operator-token YOUR-OPERATOR-TOKEN \
  --client my-laptop --monitor 1 --frames 10
```

对端是旧版本（客户端或服务端任一不支持多屏）时，显示器列表请求不会有回应，操作端等几秒后明确提示并继续按默认拼接画面观看，不会断连。Linux 上枚举显示器走 XRandR（运行时加载，系统没有这个库时按单屏处理）；没有显示设备时列表请求与会话都会被明确拒绝并说明原因，不会崩溃。

With an older peer (client or server without multi-monitor support), a display-list request simply goes unanswered; the operator says so after a few seconds and keeps watching the default stitched view — the connection is never dropped over it. On Linux, displays are enumerated through XRandR (loaded at runtime; without that library the machine is treated as single-display), and with no display at all both the list request and the session are refused with a reason instead of crashing.

Linux 上远程桌面需要 X11 与 libXtst（桌面系统一般自带；最小化系统可用 `apt install libxtst6`）。没有显示设备（无 X server、无 Xvfb）的机器上，客户端会拒绝会话并说明原因。

On Linux, remote desktop needs X11 and libXtst (present on most desktop systems; on a minimal system, `apt install libxtst6`). On a machine with no display (no X server, no Xvfb), the client refuses the session with a reason.

## 剪贴板同步 · Clipboard Sync

操作端和一台客户端之间可以双向同步**文本**剪贴板：在一台机器上复制，另一台直接粘贴。它是独立会话，不依赖远程桌面，开不开屏幕共享都能用。两端都要显式开启，默认全关；没开启时程序不读、不写剪贴板，也不发任何剪贴板帧。

Text clipboard can sync both ways between an operator and one client: copy on one machine, paste on the other. It is its own session and does not depend on remote desktop — it works with or without screen sharing. Both ends must explicitly opt in; everything is off by default, and while off the program never reads or writes the clipboard and sends no clipboard frames.

- **客户端主人开启**（被同步的那台）：启动时加 `--clipboard`，或配置文件 `[client]` 里写 `clipboard = true`，或在图形界面「本机客户端」卡里勾选剪贴板同步。没开启的客户端会明确拒绝并说明原因，剪贴板不会被碰。改这个开关需要重启客户端（热重载不接受）。
- **操作端开启**（发起同步的那台）：桌面图形界面 Desktop 页打开「剪贴板同步」开关（先连接操作端并选中目标客户端），或安卓应用桌面页打开同名开关。开关旁有状态提示：等待对方确认、已开启、已发送/已收到字节数、被拒绝或丢弃的原因。命令行没有剪贴板子命令——同步要常驻盯着本机剪贴板，图形界面和安卓应用才是入口。
- **开启时不推送已有内容**：打开开关只是把当前剪贴板记为基准，之后新复制的文本才同步。想把已复制的内容发过去，开启后再复制一次。
- **上限 64 KiB**（UTF-8 字节数，不是字符数）。超限或不是有效 UTF-8 的文本整段丢弃并提示，绝不截断、绝不断连。空文本是合法的，会清空对方剪贴板；本机复制了图片等非文本内容不会同步，也不会清空对方。
- **防回环**：从对方写入的文本不会再回发，来回复制不会 ping-pong。
- **平台**：Linux 走 X11 的 CLIPBOARD selection（需要 X server 或 Xvfb；纯 Wayland 会话下不可用，开启会被拒绝并说明），Windows 走系统剪贴板（CF_UNICODETEXT），安卓走 ClipboardManager（安卓只允许前台应用读剪贴板，所以同步在应用在前台时工作）。每台客户端最多同时 4 个剪贴板同步会话。
- **旧版本兼容**：剪贴板帧是新帧类型（`0x50-0x5F`），旧端会忽略、不认识也不断连；操作端等不到确认会在约 10 秒后提示对方版本可能不支持。服务端也要是新版才能路由剪贴板会话。

- **Client owner opt-in** (the machine being synced): start it with `--clipboard`, set `clipboard = true` under `[client]` in the config file, or tick clipboard sync in the GUI's This machine card. A client that has not opted in refuses with a reason and its clipboard is never touched. Changing this switch needs a client restart (hot reload rejects it).
- **Operator opt-in** (the machine starting the sync): turn on the Clipboard sync switch on the GUI's Desktop tab (connect as operator and select the target client first), or the same switch on the Android app's Desktop tab. A status line beside the switch shows waiting-for-confirmation, on, bytes sent/received, and refusal or drop reasons. There is no CLI clipboard subcommand — sync has to watch the local clipboard continuously, so the GUI and the Android app are the entry points.
- **Enabling does not push existing content**: turning the switch on only baselines the current clipboard; text copied afterwards is what syncs. To send what you already copied, copy it again after switching on.
- **64 KiB cap** (UTF-8 bytes, not characters). Oversize or invalid-UTF-8 text is dropped whole with a notice — never truncated, never a disconnect. Empty text is valid and clears the peer's clipboard; copying an image or other non-text locally syncs nothing and does not clear the peer.
- **Loop suppression**: text written from the peer is never sent back, so copies do not ping-pong.
- **Platforms**: Linux uses the X11 CLIPBOARD selection (needs an X server or Xvfb; a pure Wayland session cannot serve it and enabling is refused with a reason), Windows uses the system clipboard (CF_UNICODETEXT), Android uses ClipboardManager (Android only lets a foreground app read the clipboard, so sync works while the app is in front). At most 4 clipboard sync sessions per client at once.
- **Old-peer compatibility**: clipboard frames are a new frame range (`0x50-0x5F`); an old peer ignores them and stays connected, and the operator reports after about 10 seconds without an acknowledgement that the peer version may not support it. The server must also be a new build to route clipboard sessions.

```sh
# Client: allow clipboard text sync (off by default; the operator
# must also turn it on). Works with or without --desktop.
# 客户端：允许剪贴板文本同步（默认关；操作端也要开启）。
# 与 --desktop 无关，开不开屏幕共享都能用。
yuanqi-shenkong client --server YOUR-SERVER:7000 --token YOUR-SECRET-TOKEN \
  --name my-laptop --clipboard
```

剪贴板里可能有密码。只在你信任的操作端/客户端之间开启，用完关掉。日志和状态提示只记字节数与原因，绝不记录剪贴板文本内容。

Clipboards hold passwords. Enable sync only between operators and clients you trust, and turn it off when done. Logs and status lines record byte counts and reasons only, never clipboard text.

## P2P直连 · P2P Direct Link

P2P直连让**操作端与客户端之间**的远程控制帧尽量不绕服务端：远程 shell、文件列目录/下载/上传、远程桌面、显示器列表和剪贴板同步都可以走一条加密的UDP直连通道。两端都要显式开启，默认全关；任一端没开、打洞失败、超时或直连中途中断时，自动回退服务端中继。公网访客触发的TCP/UDP/域名转发始终走服务端中继，因为访客不是已认证的操作端，不能参与信令与身份绑定。安卓作为客户端时仍只提供shell/文件，桌面分享与剪贴板serving仍不支持；安卓作为操作端时，可以经直连访问支持桌面/剪贴板的Rust客户端。

P2P direct links let remote-control frames **between an operator and a client** avoid the server when possible: remote shell, file list/download/upload, remote desktop, monitor listing, and clipboard sync can all ride one encrypted UDP direct channel. Both ends must explicitly opt in; everything is off by default. If either end has it off, hole punching fails or times out, or a direct link drops mid-session, traffic falls back to the server relay automatically. Public TCP/UDP/domain forwarding triggered by outside visitors always stays on the server relay, because a visitor is not an authenticated operator and cannot take part in signalling or identity binding. An Android client still serves only shell/files — desktop sharing and clipboard serving remain unsupported there — while Android as an operator can reach desktop/clipboard on a Rust client over a direct link.

- **开启方式**：CLI客户端加`--p2p`，CLI操作端子命令（`shell` / `ls` / `download` / `upload` / `desktop`）加`--p2p`；配置文件写`[client] p2p = true`或`[operator] p2p = true`；桌面GUI在连接卡与「本机客户端」卡各有一个P2P开关；安卓应用有两个开关（本机客户端/操作端），随配置档案保存。客户端开关改动需要重启客户端，配置热重载不接受。GUI/安卓操作端开关可以实时开关，关掉会立即断开已有直连并回退中继。
- **建链时机**：GUI、安卓与常驻操作会话在首次向某台客户端发远程控制请求时触发建链，触发的那次请求可能先走中继，链建好后的后续请求走直连。CLI一次性命令在发请求前先尝试建链，成功走直连，失败打印`[p2p] …; staying on relay`后照常走中继，不让命令失败。
- **信令与加密**：信令复用已认证的TLS控制通道，服务端只交换候选地址并签发一次性、30秒有效、绑定会话的打洞令牌；两端再用临时X25519密钥协商，经HKDF-SHA256派生分方向的AES-256-GCM密钥。没有明文直连、没有降级，未通过验证的UDP包直接丢弃；服务端不掌握临时私钥或共享密钥，不能解密直连数据。令牌与会话只能用一次，重放会被拒绝。
- **服务端UDP端口**：服务端会在控制端口的UDP twin上提供地址反射，帮助两端发现自己的公网映射地址。部署时请放行服务端控制端口的UDP（服务端在NAT后时也要转发同端口UDP）；不放行时只能靠服务端观察到的IP、局域网地址与loopback猜测，打洞成功率会下降。
- **候选地址隐私**：开启P2P后，两端的候选IP地址会经服务端交换给对方。也就是说，服务端和对端能看到这些候选地址；介意暴露地址时不要开启。
- **NAT限制**：锥形NAT、同一局域网和有公网地址的机器较容易打通；对称NAT、严格防火墙、运营商CGNAT、UDP被封，或只有IPv6可达时，大概率打不通并自动回退中继。候选地址目前只做IPv4。
- **断链回退语义**：GUI/常驻会话与安卓操作端里，桌面与剪贴板会在直连断开后自动经中继按原会话重启；shell、文件列目录/下载/上传、显示器列表会明确失败并提示重跑，因为这些操作不能无损续传。CLI一次性命令建链失败回退中继，中途直连断开则报错重跑。
- **状态标识**：GUI与安卓的客户端列表会显示`[直连 direct]`或`[中继 relay]`（操作端开关关闭时不显示中继标识），状态行与日志栏也会记录直连建立、回退中继与对端地址。
- **旧版本与上限**：旧端会忽略不认识的P2P信令帧并保持连接，操作端等不到回应后保持中继；要直连，服务端、客户端、操作端都应升级。客户端开关关闭时会明确拒绝。每台客户端最多4条直连链路，服务端待处理信令每操作端/每客户端各最多4个。

- **Turning it on**: add `--p2p` to the CLI client and to CLI operator subcommands (`shell` / `ls` / `download` / `upload` / `desktop`); set `p2p = true` under `[client]` or `[operator]` in the config file; use the two P2P switches in the desktop GUI (Connection card and This machine card); or use the two Android switches (this-device client / operator), saved per profile. Changing the client switch needs a client restart; config hot reload rejects it. The GUI/Android operator switch is live: turning it off drops existing direct links at once and falls back to relay.
- **When the link is built**: the GUI, Android, and long-lived operator sessions start punching on the first remote-control request to a client; that triggering request may still ride the relay, and later requests use the direct link once it is up. One-shot CLI commands try to punch before sending the request; on success they go direct, on failure they print `[p2p] …; staying on relay` and proceed over the relay instead of failing the command.
- **Signalling and encryption**: signalling reuses the authenticated TLS control channel. The server only exchanges candidate addresses and issues a one-time, 30-second, session-bound punch token; the two ends then run ephemeral X25519 key agreement and derive per-direction AES-256-GCM keys with HKDF-SHA256. There is no plaintext direct mode and no downgrade; UDP packets that fail verification are dropped. The server never holds the ephemeral private keys or the shared secret and cannot decrypt direct traffic. Tokens and sessions are single-use; replays are refused.
- **Server UDP port**: the server also answers address-reflection probes on the UDP twin of its control port, helping each end learn its public mapped address. Allow UDP on the server control port when deploying (and forward the same UDP port if the server sits behind NAT); without it, punching can only guess from the server-observed IP, LAN addresses, and loopback, so success rates drop.
- **Candidate-address privacy**: with P2P on, each end's candidate IP addresses are exchanged through the server to the other end. The server and the peer can therefore see those candidate addresses; leave P2P off if that exposure matters.
- **NAT limits**: cone NAT, the same LAN, and machines with public addresses punch through most easily. Symmetric NAT, strict firewalls, carrier-grade NAT, blocked UDP, or IPv6-only reachability will usually fail and fall back to relay automatically. Candidates are IPv4-only for now.
- **Drop/fallback semantics**: in the GUI, long-lived sessions, and the Android operator, desktop and clipboard restart automatically over the relay with the same session after a direct drop; shell, file list/download/upload, and monitor listing fail explicitly and must be run again, because they cannot resume losslessly. A one-shot CLI command falls back to relay if punching fails, and reports an error to re-run if the direct link drops mid-command.
- **Status badges**: the GUI and Android client lists show `[直连 direct]` or `[中继 relay]` (no relay badge while the operator switch is off), and status lines and the log record direct-link establishment, relay fallback, and the peer address.
- **Old peers and caps**: an old peer ignores unknown P2P signalling frames and stays connected; the operator keeps using the relay when no answer arrives. For direct links, upgrade server, client, and operator. A client with the switch off refuses explicitly. At most 4 direct links per client, and at most 4 pending signalling attempts per operator and per client on the server.

## 跨平台 · Cross-Platform

| 平台 Platform | 状态 Status |
| ------------- | ----------- |
| Linux x86_64 | 已构建并通过端到端测试（含桌面端图形界面 `yuanqi-gui`）/ built and end-to-end tested (desktop GUI `yuanqi-gui` included) |
| Windows x86_64 | 已交叉编译通过（`x86_64-pc-windows-gnu`，MinGW 链接器；CLI 与 GUI 均已编出），尚未在 Windows 上实测运行 / cross-compiled (`x86_64-pc-windows-gnu`, MinGW linker; CLI and GUI both built), not yet run-tested on Windows |
| Android (aarch64) | 源码在 `android/`，APK 尚未发布、未真机验证；应用分别填写客户端/操作端令牌，带 TLS 指纹确认、实时流量曲线与启动图标（见 USAGE.md）/ source in `android/`, no APK published or device-verified yet; separate client/operator token fields, TLS fingerprint confirmation, live traffic graph, and launcher icon included (see USAGE.md) |

## 安装包 · Packages

从源码构建见上文；发布包由 `packaging/` 下的脚本生成（`pack-linux.sh`、 `pack-deb.sh`、`pack-windows.sh`，均不联网、不依赖第三方服务）。三个包都包含本 README。静态程序图标取自动图 logo 的第一帧、白底，由 `assets/logo.png.b64`（base64 文本）在构建/打包时自动生成（窗口、Linux 应用菜单、Windows `.ico`、安卓启动图标）；软件内 logo 区保持透明底、循环播放 `assets/logo-anim.gif.b64` 动图；`assets/logo.svg` 只是备用矢量版，不作图标源。源码树里没有二进制图片。

Build from source as above; release packages are produced by the scripts in `packaging/` (`pack-linux.sh`, `pack-deb.sh`, `pack-windows.sh`; no network, no third-party service). All three packages include this README. Static program icons come from the first frame of the animated logo: white-background icons are generated automatically at build/packaging time from `assets/logo.png.b64` (base64 text) — window, Linux launcher, Windows `.ico`, Android launcher — while in-app logo areas stay transparent and loop `assets/logo-anim.gif.b64`; `assets/logo.svg` is only a spare vector version, not the icon source. The source tree contains no binary images.

| 包 Package | 内容 Contents | 安装与运行 Install & run |
| ---------- | ------------- | ------------------------ |
| `yuanqi-shenkong-linux-x86_64.tar.gz` | CLI + 桌面 GUI + 图标/desktop 文件 + README/USAGE/LICENSE / CLI + desktop GUI + icons/desktop entry + README/USAGE/LICENSE | 解压后直接运行 / unpack and run: `tar xzf yuanqi-shenkong-linux-x86_64.tar.gz && ./yuanqi-shenkong-linux-x86_64/yuanqi-shenkong server --listen 0.0.0.0:7000 --token YOUR-SECRET-TOKEN --operator-token YOUR-OPERATOR-TOKEN` |
| `yuanqi-shenkong_<version>_amd64.deb` | CLI + 桌面 GUI（已构建时）+ 应用菜单图标 + 文档/许可证 / CLI + desktop GUI when built + launcher icons + docs/license | `sudo dpkg -i yuanqi-shenkong_0.2.0_amd64.deb`（或 `sudo apt install ./yuanqi-shenkong_0.2.0_amd64.deb`），然后直接运行 `yuanqi-shenkong` / install, then just run `yuanqi-shenkong` |
| `yuanqi-shenkong-windows-x86_64.zip` | `yuanqi-shenkong.exe` + 带 logo 图标的 `yuanqi-gui.exe` + `.ico` + README/USAGE/LICENSE / CLI + GUI with logo icon + `.ico` + README/USAGE/LICENSE | 解压后双击 `yuanqi-gui.exe` 打开图形界面，或在命令行运行 `yuanqi-shenkong.exe` / unzip, then double-click `yuanqi-gui.exe` for the GUI, or run `yuanqi-shenkong.exe` from a command prompt |

图形界面 `yuanqi-gui` 提供与命令行相同的能力（隧道客户端、远程 shell、文件浏览、远程桌面查看），无需记命令。浅色界面（白/浅灰底、深色文字、蓝色主按钮）顶部常驻操作端/本机客户端/目标状态，Shell / Files / Desktop 一键切换，连接后常驻显示最近 2 分钟上传/下载实时流量曲线、当前速率与合计。界面上有分开的 **Client token** 与 **Operator token** 两个字段（都至少 32 字符），以及 shell / files / desktop / clipboard 四个默认关闭的开关，与命令行的 `--enable-shell` / `--enable-files` / `--desktop` / `--clipboard` 对应；Desktop 页另有剪贴板同步开关与状态提示（操作端一侧）。连接卡显示 TLS 状态、完整指纹与信任方式，设置里可填预期指纹、CA 证书路径、服务器名与 known-hosts 路径，已保存指纹可一键忘记；首次连接弹确认框，指纹不一致只能关闭警告、连不上。桌面端流量统计按 TLS 密文在 socket 层计数。窗口、Linux 应用菜单和 Windows 程序图标均使用元启深空 logo。Linux 上远程桌面需要 X11 与 libXtst（见上文）。

The GUI `yuanqi-gui` offers the same capabilities as the CLI (tunnel client, remote shell, file browsing, remote desktop viewing) without memorizing commands. Its light header (white/light-grey surfaces, dark text, blue primary buttons) always shows operator / this-machine client / target status; Shell, Files, and Desktop are one click away; while connected it keeps a live two-minute upload/download traffic graph, current rates, and totals on screen. It has separate **Client token** and **Operator token** fields (both at least 32 characters) and shell / files / desktop / clipboard switches, all off by default, matching the CLI's `--enable-shell` / `--enable-files` / `--desktop` / `--clipboard`; the Desktop tab also carries the operator-side clipboard sync switch with its status line. The connection card shows TLS status, the full fingerprint, and the trust method; settings take an expected fingerprint, CA certificate path, server name, and known-hosts path, and a saved fingerprint can be forgotten with one click. First connection pops a confirmation modal; a fingerprint mismatch is a close-only warning and does not connect. Desktop traffic statistics count TLS ciphertext at the socket layer. The window, Linux launcher, and Windows program icons use the Yuanqi Shenkong logo. On Linux, remote desktop needs X11 and libXtst (see above).

## 隧道广度：UDP、域名路由、热重载、限速、仪表盘 · Tunnel Breadth: UDP, Domain Routing, Hot Reload, Rate Limits, Dashboard

- **UDP 转发**：客户端 `--udp-forward 5353:127.0.0.1:53`（可重复），公网 UDP 端口转到本地 UDP 服务。每个发送者地址映射一个会话，60 秒空闲回收；每条转发最多 256 个会话、每台客户端最多 1024 个；单个数据报上限 32 KiB；每会话每秒最多 1000 个数据报（双向合计）。超限的数据报直接丢弃并计数，绝不排队。特权端口与 `[server.client_ports]` 白名单规则与 TCP 转发完全一致。
- **HTTP/HTTPS 域名路由**：服务端 `--http-port 8080` / `--https-port 8443` 开网关（默认不开），客户端 `--http-domain app.example.com:127.0.0.1:8080` / `--https-domain app.example.com:127.0.0.1:8443` 声明域名。HTTP 按 `Host` 头分发，HTTPS 只看 TLS SNI 透传、服务端不解密不终止 TLS（本地服务自己持证书终止 TLS）。域名先到先得：已鉴权客户端先声明者得，后来者冲突被拒绝且不透露占用者；声明在会话断开时释放。可用 `[server.client_domains]` 限定每台客户端能声明的域名（条目本身及其子域名）。未知域名：HTTP 回 404、格式坏回 400、请求头过大回 431；HTTPS 未知 SNI 直接断开（服务端没有该域名的证书，无从应答）。
- **配置热重载**：服务端与客户端都用 `--config` 启动时，程序每秒检查配置文件内容，改完保存即生效、不用重启。服务端可热改：端口/域名白名单、特权端口开关、网关端口、限速、仪表盘；客户端可热改：TCP/UDP 转发、域名、自限速。监听地址、token、TLS 证书等改了必须重启，热重载里改这些会被整单拒绝。重载失败（写错、校验不过、端口绑不上、服务端拒绝新转发）一律保留旧配置并记日志，绝不半生效；服务端收紧规则时，被移除的转发会通知客户端，会话不断。
- **限速**：令牌桶限速，单位字节/秒，`0` 或不配就是不限（默认不限）。服务端 `--rate-limit-bps` 限每台客户端、`--tunnel-rate-limit-bps` 限每条隧道/域名、`[server.client_rates]` 给单台客户端单独定额；客户端 `--rate-limit-bps` 自限。双向各一个桶。控制帧（保活、shell/文件/桌面）不限速，限速不会饿死控制通道；UDP 超速数据报丢弃，TCP 超速则背压变慢。
- **仪表盘**：服务端 `--dashboard` 开启只读状态页，默认只听 `127.0.0.1:7500`（`/` 页面、`/api/status` JSON：连接、转发、域名、流量、版本）。默认不开；绑非回环地址必须同时设 `--dashboard-token`（至少 32 字符），设了 token 后回环访问也要带 `Authorization: Bearer <token>` 或 `X-Dashboard-Token` 头。快照里没有 token、私钥和文件路径。

- **UDP forwarding**: client `--udp-forward 5353:127.0.0.1:53` (repeatable) forwards a public UDP port to a local UDP service. Each sender address maps to one session, reaped after 60s idle; caps are 256 sessions per forward and 1024 per client, 32 KiB per datagram, and 1000 datagrams/second per session (both directions combined). Excess datagrams are dropped and counted, never queued. Privileged-port and `[server.client_ports]` allowlist rules match TCP forwards exactly.
- **HTTP/HTTPS domain routing**: server `--http-port 8080` / `--https-port 8443` enables a gateway (off by default); clients claim domains with `--http-domain app.example.com:127.0.0.1:8080` / `--https-domain app.example.com:127.0.0.1:8443`. HTTP routes by the `Host` header; HTTPS routes by TLS SNI passthrough only — the server never decrypts or terminates TLS (the local service holds the certificate and terminates TLS itself). First authenticated claimant wins a domain; a conflicting claim is rejected without revealing the owner, and claims are released when the session ends. `[server.client_domains]` can restrict which domains each client may claim (an entry covers itself and its subdomains). Unknown domains: HTTP answers 404 (400 for a malformed head, 431 for an oversize one); unknown HTTPS SNI is closed silently, since the server holds no certificate for it.
- **Config hot reload**: when server or client runs with `--config`, the file is polled every second and edits take effect without a restart. Server-reloadable: port/domain allowlists, the privileged-port switch, gateway ports, rate limits, and the dashboard. Client-reloadable: TCP/UDP forwards, domains, and the self rate limit. Listen address, tokens, and TLS material still need a restart; changing them in a reload rejects the whole reload. Any failed reload (bad file, failed validation, unbindable port, server refusing a new forward) keeps the old configuration and logs the error — never half-applied. When the server tightens rules, removed forwards are announced to the client and its session stays up.
- **Rate limiting**: token-bucket limits in bytes/second; `0` or unset means unlimited (the default). Server `--rate-limit-bps` caps each client, `--tunnel-rate-limit-bps` caps each tunnel/domain, `[server.client_rates]` overrides per client; client `--rate-limit-bps` self-limits. Each direction has its own bucket. Control frames (keepalive, shell/file/desktop) are never limited, so limiting cannot starve the control channel; excess UDP datagrams drop, excess TCP backpressures.
- **Dashboard**: server `--dashboard` enables a read-only status page, loopback-only by default at `127.0.0.1:7500` (`/` page, `/api/status` JSON: connections, forwards, domains, traffic, version). It is off by default; binding a non-loopback address requires `--dashboard-token` (at least 32 characters), and once a token is set even loopback requests must send `Authorization: Bearer <token>` or `X-Dashboard-Token`. The snapshot contains no tokens, private keys, or filesystem paths.

## 协议 · Protocol

控制通道在 TLS 连接内传输长度前缀帧（`u32` 大端长度、`u8` 类型、载荷）。帧类型按区间分配，新消息类型不会冲突；收到不认识的类型时，端点会保留该帧并忽略，而不是断开连接。

Inside the TLS connection, the control channel carries length-prefixed frames (`u32 BE length`, `u8 type`, payload). Frame types are allocated in ranges so new message kinds never collide, and an endpoint that receives a type it does not know keeps the frame and ignores it instead of dropping the connection:

| 区间 Range | 用途 Purpose | 阶段 Phase |
| ---------- | ------------ | ---------- |
| `0x01-0x0F` | 隧道 + 鉴权 + hello / tunnel + auth + hello | 1 |
| `0x10-0x1F` | 远程 shell / remote shell | 2 |
| `0x20-0x2F` | 文件访问（列目录 / 上传 / 下载）/ file access (list / upload / download) | 2 |
| `0x30-0x3F` | 远程桌面（屏幕、键盘、鼠标）/ remote desktop (screen, keyboard, mouse) | 3 |
| `0x40-0x4F` | 隧道广度（UDP 转发、域名路由、转发注销）/ tunnel breadth (UDP forwards, domain routing, unregister) | 广度 breadth |
| `0x50-0x5F` | 剪贴板文本同步（两端显式开启、默认关）/ clipboard text sync (opt-in at both ends, off by default) | 迭代 iteration |
| `0x60-0x6F` | P2P直连信令（候选地址与一次性打洞令牌；数据面走加密UDP）/ P2P direct-link signalling (candidate addresses and one-time punch tokens; data rides encrypted UDP) | 迭代 iteration |
| `0xF0-0xFF` | 保留 / reserved | — |

转发流支持 TCP 半关闭：发送方关掉写端后仍能读到回复（HTTP/1.0 风格、管道式工具都靠这个），流在两个方向都结束后才关闭。

Forwarded streams support TCP half-close: a sender that shuts down its write side can still read the reply (HTTP/1.0-style exchanges and piped tools rely on this); a stream closes only after both directions finish.

## 连接与资源上限 · Connection and Resource Limits

这些上限是内置的，用户能感知到的行为如下：

These limits are built in; the behaviour you may notice:

- 鉴权失败按来源 IP 限速：失败响应会被延迟（指数退避，最长 30 秒），反复失败会触发该 IP 的临时封禁（10 分钟内失败 10 次，封 10 分钟）。token 写错时连接会越来越慢、然后暂时连不上——先核对 token，别反复重试。
- 并发连接上限：服务端全局 1024 条、每个来源 IP 32 条，超出的连接会被拒绝。
- 空闲超时：服务端 60 秒没收到任何帧就断开连接；客户端 45 秒没收到任何帧（包括 Pong）就结束会话并自动重连。正常连接有 20 秒一次的 Ping 保活，不会误断。
- 每台客户端的资源上限：转发 64 条（TCP+UDP+域名合计）、并发流 512 条、并发 shell 8 个、并发文件传输 8 个、桌面会话 4 个、剪贴板同步会话 4 个、P2P直连链路 4 条；服务端待处理P2P信令每操作端/每客户端各最多 4 个；超出的请求会被拒绝并说明原因。待处理的操作请求 120 秒过期（剪贴板同步会话是长会话，不受此限，靠显式关闭或断线结束）。UDP 会话每条转发 256 个、每台客户端 1024 个，60 秒空闲回收，数据报上限 32 KiB、每会话每秒 1000 个。
- 背压：慢消费者不会让内存无限增长。转发/文件/shell 数据在队列满时暂停读取来源；中继路径队列满时关闭那一条流或传输并记日志，控制通道本身不受影响；桌面只保留最新一帧，旧帧直接丢弃。
- 同名客户端重复连接时，新连接会顶掉旧会话（日志里有警告）；配了每客户端 token 时，名字与凭证绑定，冒充不了。

- Auth failures are rate-limited per source IP: failure responses are delayed (exponential backoff, up to 30 seconds), and repeated failures trigger a temporary ban of that IP (10 failures within 10 minutes bans it for 10 minutes). With a wrong token, connects get slower and then stop working for a while — check the token instead of retrying.
- Concurrent connection caps: 1024 globally on the server, 32 per source IP; connections beyond that are refused.
- Idle timeouts: the server drops a connection after 60 seconds without any frame; the client ends the session and reconnects after 45 seconds without any frame (Pong included). Healthy connections are kept alive by a Ping every 20 seconds and are not dropped.
- Per-client resource caps: 64 forwards (TCP+UDP+domains combined), 512 concurrent streams, 8 concurrent shell runs, 8 concurrent file transfers, 4 desktop sessions, 4 clipboard sync sessions, 4 P2P direct links; pending P2P signalling is capped at 4 per operator and 4 per client on the server; requests beyond a cap are refused with a reason. Pending operator requests expire after 120 seconds (clipboard sync sessions are long-lived and exempt; they end on explicit stop or disconnect). UDP sessions cap at 256 per forward and 1024 per client, reap after 60s idle, and allow 32 KiB per datagram at 1000 datagrams/second per session.
- Backpressure: a slow consumer cannot grow memory without bound. Forward/file/shell producers pause reading their source when the queue is full; on relay paths a full queue closes that one stream or transfer and logs it, leaving the control channel unaffected; desktop keeps only the latest frame and drops stale ones.
- If a client reconnects under a name that is already connected, the new connection replaces the old session (logged as a warning); with per-client tokens the name is bound to the credential and cannot be impersonated.

## 路线图 · Roadmap

- **第一阶段（已完成）：**TCP 端口转发、token 鉴权、自动重连、多转发、并发连接。
- **第二阶段（已完成）：**远程 shell（Windows：cmd / PowerShell；Linux：sh）与文件访问（列目录 / 下载 / 上传），走同一条控制连接，带超时、输出上限、SHA-256 校验和受限文件根目录；两者在客户端默认关闭，分别用 `--enable-shell` / `--enable-files` 开启。
- **第三阶段（已完成）：**远程桌面——看屏幕加键盘鼠标（见上文）。
- **TLS（已完成）：**所有控制连接 TLS 1.2/1.3，服务端自签名身份自动生成并持久化，客户端/操作端指纹 pinning 首次确认，支持 CA 证书与自定义 CA；无明文模式，旧版明文端不兼容（见「TLS 与首次连接」）。
- **双向 TLS（已完成，可选默认关）：**服务端 `--tls-client-ca` 要求客户端证书，`cert` 子命令生成 CA 与每台机器的证书，证书与 token 双重要求（见「双向 TLS」）。
- **剪贴板同步（已完成）：**文本双向同步，两端显式开启、默认关，64 KiB 上限、防回环，图形界面与安卓有开关（见「剪贴板同步」）。
- **P2P直连（已完成）：**操作端与客户端UDP打洞直连远程控制帧，两端显式开启、默认关，临时X25519 + AES-256-GCM加密，失败自动回退中继；公网转发仍走中继（见「P2P直连」）。
- **隧道广度（已完成）：**UDP 转发、HTTP/HTTPS 域名路由、配置热重载、令牌桶限速、只读仪表盘（见「隧道广度」）。新功能默认关或最小权限：网关与仪表盘默认不开，限速默认不限，域名须已鉴权客户端声明。

- **Phase 1 (done):** TCP port forwarding, token auth, auto-reconnect, multiple forwards, concurrent connections.
- **Phase 2 (done):** remote shell (Windows: cmd / PowerShell; Linux: sh) and file access (list / download / upload) over the same control channel, with timeouts, output caps, SHA-256 verification, and a confined file root; both are off by default on the client and opted into with `--enable-shell` / `--enable-files`.
- **Phase 3 (done):** remote desktop — screen viewing plus keyboard and mouse (see above).
- **TLS (done):** TLS 1.2/1.3 on every control connection, a generated persistent self-signed server identity, fingerprint pinning with first-use confirmation on clients/operators, and support for CA-issued certificates and custom CAs; no plaintext mode, and old plaintext peers are incompatible (see "TLS and First Connection").
- **Mutual TLS (done, optional, off by default):** server `--tls-client-ca` requires client certificates, the `cert` subcommand generates the CA and per-machine certificates, and certificate + token are both required (see "Mutual TLS").
- **Clipboard sync (done):** bidirectional text sync, opt-in at both ends, off by default, 64 KiB cap, loop suppression, switches in the GUI and Android app (see "Clipboard Sync").
- **P2P direct links (done):** UDP hole-punched direct remote-control frames between operator and client, opt-in at both ends, off by default, ephemeral X25519 + AES-256-GCM encryption, automatic relay fallback; public forwarding still relays (see "P2P Direct Link").
- **Tunnel breadth (done):** UDP forwarding, HTTP/HTTPS domain routing, config hot reload, token-bucket rate limiting, and a read-only dashboard (see "Tunnel Breadth"). New surfaces are off or minimum-privilege by default: gateways and dashboard off, rate limits unlimited, domains claimable only by authenticated clients.

## 安全说明 · Security Notes

- **操作端 token 权限很大：拿到它的人可以在每一台已连接且开启了对应功能的客户端上执行命令、移动文件、看屏幕。**把两个 token 都当 root 密码对待：至少 32 字符、随机生成、互不相同、不分享、不提交、泄露就轮换。客户端 token 只够让一台机器作为隧道客户端连上来，不能拿来当操作端用；只转发端口的客户端如果没开 `--enable-shell` / `--enable-files` / `--desktop` / `--clipboard`，操作端对它什么远程功能都用不了。剪贴板同步开启后，操作端复制的文本会写进客户端剪贴板、客户端复制的文本会回到操作端——剪贴板里可能有密码，只在信任的两端之间开启，用完关掉。
- 单 token 模式（只配 `--token`）下拿到 token 的人就能操作所有在线客户端；连接码含 token，按密码保管、不要公开分享，日志别外传（或 `--no-print-code`）。不需要远程控制就加 `--no-operator`（纯转发）；要分开角色就配双 token。需要更细的隔离时，用 `[server.client_tokens]` 给每台客户端独立 token（共享客户端 token 随之失效），用 `[server.client_ports]` 限定每台客户端能注册的远程端口；特权远程端口（小于 1024）默认拒绝。
- 鉴权失败有限速和临时 IP 封禁，连接数有上限，但这只是减速带，不是替代强 token 的理由。
- 控制连接走 TLS 1.2/1.3 加密，服务端身份由指纹 pin 或 CA 校验确认，token 仍然必填。首次连接确认指纹时，务必和服务端启动日志逐字核对——随手点确认等于把信任交给中间人。指纹不一致时没有「仍然连接」，先带外核实是不是正常轮换。服务端私钥（`yuanqi-server-key.pem`）绝不分享、不提交；证书过期会被拒绝，哪怕 pin 对得上。开启 mTLS 后，CA 私钥（`ca-key.pem`）和每台机器的客户端私钥同样绝不分享、不提交，CA 私钥最好不放服务端；客户端证书没有吊销列表，吊销靠换 CA 重发。TLS 不替代防火墙和访问控制：控制端口仍建议只对需要连接的来源开放。
- 转发出来的公网端口暴露的是本地服务本身：那个服务自己的协议（比如明文 HTTP）不会因为隧道加密而变安全，公网访问者到服务端这一段、以及客户端到本地服务这一段本地 TCP，都是服务自身协议的明文或密文，隧道只加密客户端↔服务端这一段。本地服务该上 HTTPS、该设密码的，照样要做。
- token 优先用环境变量（`YUANQI_TOKEN` / `YUANQI_OPERATOR_TOKEN`）或配置文件传，少写在命令行里（命令行参数对同机其他用户可能可见）。配置文件在 Unix 上请设为仅本人可读（`chmod 600`），组/其他用户可读时程序会警告。绝不要把真实的 token、密钥或服务器地址提交到本仓库。
- 日志不记录 token、shell 命令文本、文件内容、桌面帧内容或剪贴板文本（剪贴板只记字节数）；客户端名、文件名进日志前会清洗控制字符。
- 域名先到先得意味着先连上的已鉴权客户端能占用域名：多租户场景请用 `[server.client_domains]` 和每客户端 token 把每台客户端能声明的域名圈死。仪表盘远程访问务必设强 token 并配合防火墙；它只读，但会暴露客户端名与转发拓扑。
- 文件访问限定在客户端的文件根目录内，但 shell 以客户端自身的权限运行，工作目录就是文件根目录——只把客户端连接到你信任的服务端，只把操作端 token 交给信任这些机器的人。

- **The operator token is powerful: anyone holding it can run commands, move files, and watch the screen on every connected client that has the matching feature enabled.** Treat both tokens like root passwords: at least 32 characters, randomly generated, different from each other, never shared, never committed, rotated when they leak. The client token only lets a machine connect as a tunnel client; it cannot be used as an operator credential. A forwarding-only client that never enabled `--enable-shell` / `--enable-files` / `--desktop` / `--clipboard` exposes no remote-control surface to operators at all. With clipboard sync on, text copied on the operator lands in the client's clipboard and text copied on the client comes back — clipboards hold passwords, so enable it only between ends you trust and turn it off when done.
- In single-token mode (only `--token`) whoever holds the token can operate every connected client; the connection code contains the token — treat it like a password, never share it publicly, and do not hand out the log (or use `--no-print-code`). No remote control needed: add `--no-operator` (forward-only). To split roles, configure dual tokens. For finer isolation, give each client its own token via `[server.client_tokens]` (the shared client token then stops working) and restrict registerable remote ports via `[server.client_ports]`; privileged remote ports (below 1024) are refused by default.
- Auth failures are rate-limited with temporary IP bans and connection counts are capped, but that is a speed bump, not a substitute for strong tokens.
- Control connections are encrypted with TLS 1.2/1.3, the server's identity is confirmed by fingerprint pin or CA verification, and the token is still required. When confirming a fingerprint on first connection, compare it character by character with the server's startup log — confirming blindly hands your trust to a man in the middle. A fingerprint mismatch has no "connect anyway"; verify out of band that it is a legitimate rotation first. Never share or commit the server private key (`yuanqi-server-key.pem`); an expired certificate is refused even when the pin matches. With mTLS on, the CA private key (`ca-key.pem`) and each machine's client key get the same treatment — never shared, never committed, CA key preferably off the server — and with no revocation list, revoking means rotating the CA and re-issuing. TLS does not replace a firewall and access controls: still expose the control port only to sources that need it.
- A forwarded public port exposes the local service itself: that service's own protocol (plain HTTP, say) does not become secure because the tunnel is encrypted. The public-visitor-to-server leg and the client-to-local-service leg (plain local TCP) carry whatever the service's own protocol is; the tunnel encrypts only the client↔server leg. If the local service needs HTTPS or a password, it still does.
- Prefer passing tokens via the environment (`YUANQI_TOKEN` / `YUANQI_OPERATOR_TOKEN`) or a config file rather than the command line (command-line arguments may be visible to other users on the same machine). On Unix, keep config files owner-only (`chmod 600`); the program warns if they are group- or world-readable. Never commit a real token, key, or server address to this repository.
- Logs never contain tokens, shell command text, file contents, desktop frame contents, or clipboard text (clipboard activity logs byte counts only); client names and file names are sanitized of control characters before logging.
- File access is confined to the client's file root, but the shell runs with the client's own privileges, with the file root as its working directory — only connect a client to a server you trust, and only hand the operator token to people you trust with those machines.

- P2P直连默认关，两端都要显式开启；开启后候选IP地址会经服务端交换给对端，服务端与对端都能看到。直连数据用临时X25519协商出的AES-256-GCM密钥加密并验证，没有明文模式或降级，服务端不能解密；打洞令牌一次性、30秒有效并绑定会话。只在信任对端且接受地址暴露时开启；对称NAT等环境打不通时会自动回退中继，不会为了直连降低安全。
- P2P direct links are off by default and must be explicitly enabled at both ends; once on, candidate IP addresses are exchanged through the server to the peer, so both the server and the peer can see them. Direct data is encrypted and authenticated with AES-256-GCM keys from ephemeral X25519 agreement, with no plaintext mode or downgrade, and the server cannot decrypt it; punch tokens are one-time, valid for 30 seconds, and bound to the session. Enable it only with peers you trust and when address exposure is acceptable; where symmetric NAT or similar prevents punching, it falls back to relay rather than weakening security for a direct path.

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
