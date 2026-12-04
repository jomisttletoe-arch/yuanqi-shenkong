# 元启深空 (Yuanqi Shenkong)

A self-contained intranet penetration (tunnel) and remote control tool,
written from scratch in Rust. One binary, no Cloudflare, no third-party
tunnel service, no dependency on any existing tunnel program.

> Self-developed by the 元启深空 team. The tunnel is phase 1; remote
> control (remote shell + file access) is phase 2, done; remote desktop
> is phase 3.

## How it works

- **Server** runs on a machine with a public address. It listens for
  client control connections and exposes forwarded ports.
- **Client** runs on a machine inside a LAN. It opens one persistent
  control connection to the server and registers its port forwards.
- Every connection that arrives on a public forwarded port is
  multiplexed over the client's control connection as a numbered stream;
  the client dials the local service and pipes bytes both ways.
- Client and server share a secret token. The server rejects any client
  with the wrong token. If the control connection drops, the client
  reconnects with backoff and re-registers its forwards.
- **Remote control** rides the same control connection: an operator
  (`shell` / `clients` / `ls` / `download` / `upload`) connects to the
  server with the same token, picks a connected client by name, id, or
  peer address, and the server routes the request to that client and
  relays the answer back. See below.

## Quick start

Build:

```sh
cargo build --release
# binary: target/release/yuanqi-shenkong
```

Run a server (public machine):

```sh
yuanqi-shenkong server --listen 0.0.0.0:7000 --token YOUR-SECRET-TOKEN
```

Run a client (machine inside the LAN) to expose a local web service:

```sh
yuanqi-shenkong client --server YOUR-SERVER:7000 --token YOUR-SECRET-TOKEN \
  --forward 8080:127.0.0.1:80
```

Now `http://YOUR-SERVER:8080/` reaches the local service on port 80.
`--forward` is repeatable: `remote-port:local-host:local-port`
(or `remote-port:local-port`, which forwards to 127.0.0.1).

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

Logs are one line per event (connection open/close, auth, forward
status). Set `RUST_LOG=debug` for more detail.

## Remote control (phase 2)

All operator commands talk to the server with the same token and pick
a client with `--client` (name, numeric id, or peer address; default:
the first connected client). `clients` shows who is connected.

```sh
# Who is connected?
yuanqi-shenkong clients --server YOUR-SERVER:7000 --token YOUR-SECRET-TOKEN

# Run a command on a client; its stdout/stderr stream back untouched.
# The exit code is passed through (timeout/kill => exit 1).
yuanqi-shenkong shell --server YOUR-SERVER:7000 --token YOUR-SECRET-TOKEN \
  --client my-laptop -- echo hello from the LAN
yuanqi-shenkong shell --server YOUR-SERVER:7000 --token YOUR-SECRET-TOKEN \
  --client my-laptop --shell powershell -- Get-Process | Select-Object -First 5
# --shell: auto (default; sh on Unix, cmd on Windows), sh, cmd, powershell
# --timeout N: kill the command after N seconds (default 60)

# List a directory on the client (relative to its file root)
yuanqi-shenkong ls --server YOUR-SERVER:7000 --token YOUR-SECRET-TOKEN \
  --client my-laptop /some/dir

# Download a file (verified with size + SHA-256; a bad transfer is deleted)
yuanqi-shenkong download --server YOUR-SERVER:7000 --token YOUR-SECRET-TOKEN \
  --client my-laptop remote/path/file.txt [local/path]

# Upload a file (verified on the client before it lands)
yuanqi-shenkong upload --server YOUR-SERVER:7000 --token YOUR-SECRET-TOKEN \
  --client my-laptop local/file.txt [remote/path]
```

Limits, all enforced on the client:

- Shell runs: 60-second timeout by default (`--timeout` to change),
  10 MiB combined stdout+stderr cap — past either, the command is
  killed and the operator gets exit code -1 with a reason.
- File transfers: 100 MiB max per file, 32 KiB chunks, SHA-256 verified
  end to end. Uploads land in a temp file first and are only renamed
  into place after size + hash check out; a stalled upload is
  abandoned after 10 minutes without chunks and its temp file deleted.
- File access is confined to the client's file root (`--file-root`,
  default the working directory). Paths are canonicalized and must
  stay inside the root — `..` and symlinks cannot escape it. The
  parent directory of an upload target must already exist.
- Every shell run and file transfer is logged on the client.

## Cross-platform

| Platform | Status |
| -------- | ------ |
| Linux x86_64 | built and end-to-end tested |
| Windows x86_64 | cross-compile target (`x86_64-pc-windows-gnu`, MinGW linker) |
| macOS | planned (needs macOS SDK / osxcross for cross builds) |
| Android (aarch64) | planned (needs Android NDK) |

## Protocol

The control channel carries length-prefixed frames (`u32 BE length`,
`u8 type`, payload). Frame types are allocated in ranges so new message
kinds never collide, and an endpoint that receives a type it does not
know keeps the frame and ignores it instead of dropping the connection:

| Range | Purpose | Phase |
| ----- | ------- | ----- |
| `0x01-0x0F` | tunnel + auth + hello | 1 |
| `0x10-0x1F` | remote shell | 2 |
| `0x20-0x2F` | file access (list / upload / download) | 2 |
| `0x30-0x3F` | remote desktop (screen, keyboard, mouse) | 3 |
| `0xF0-0xFF` | reserved | — |

## Roadmap

- **Phase 1 (done):** TCP port forwarding, token auth, auto-reconnect,
  multiple forwards, concurrent connections.
- **Phase 2 (done):** remote shell (Windows: cmd / PowerShell;
  Linux / macOS: sh) and file access (list / download / upload) over
  the same control channel, with timeouts, output caps, SHA-256
  verification, and a confined file root.
- **Phase 3 (later):** remote desktop — screen viewing plus keyboard
  and mouse.

## Security notes

- **Remote shell is powerful: anyone holding the token can run
  commands and move files on every connected client.** Treat the token
  like a root password: long, random, never shared, never committed,
  rotated when it leaks. The server logs every operator request.
- The control channel is plain TCP. Do not expose the control port to
  the open internet without a firewall; put the server behind your
  own access controls, and use a long random token.
- TLS on the control channel is planned; until then, treat the token as
  a shared secret, not as encryption.
- Never commit a real token, key, or server address to this repository.
  Keep them in a local config file (see `.gitignore`) or pass them as
  CLI flags.
- File access is confined to the client's file root, but the shell runs
  with the client's own privileges — only connect a client to a server
  you trust, and only hand the token to people you trust with that
  machine.

## License

MIT OR Apache-2.0.
