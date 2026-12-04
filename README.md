# 元启深空 (Yuanqi Shenkong)

A self-contained intranet penetration (tunnel) and remote control tool,
written from scratch in Rust. One binary, no Cloudflare, no third-party
tunnel service, no dependency on any existing tunnel program.

> Self-developed by the 元启深空 team. The tunnel is phase 1; remote
> control (remote shell + file access) is phase 2; remote desktop is
> phase 3.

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
```

Logs are one line per event (connection open/close, auth, forward
status). Set `RUST_LOG=debug` for more detail.

## Cross-platform

| Platform | Status |
| -------- | ------ |
| Linux x86_64 | built and end-to-end tested |
| Windows x86_64 | cross-compile target (`x86_64-pc-windows-gnu`, MinGW linker) |
| macOS | planned (needs macOS SDK / osxcross for cross builds) |
| Android (aarch64) | planned, phase 2 (needs Android NDK) |

## Protocol

The control channel carries length-prefixed frames (`u32 BE length`,
`u8 type`, payload). Frame types are allocated in ranges so new message
kinds never collide, and an endpoint that receives a type it does not
know keeps the frame and ignores it instead of dropping the connection:

| Range | Purpose | Phase |
| ----- | ------- | ----- |
| `0x01-0x0F` | tunnel + auth | 1 |
| `0x10-0x1F` | remote shell | 2 |
| `0x20-0x2F` | file access (list / upload / download) | 2 |
| `0x30-0x3F` | remote desktop (screen, keyboard, mouse) | 3 |
| `0xF0-0xFF` | reserved | — |

## Roadmap

- **Phase 1 (done):** TCP port forwarding, token auth, auto-reconnect,
  multiple forwards, concurrent connections.
- **Phase 2 (next):** remote shell (Windows: cmd / PowerShell;
  Linux / macOS: sh; Android: shell) and file access over the same
  control channel.
- **Phase 3 (later):** remote desktop — screen viewing plus keyboard
  and mouse.

## Security notes

- The MVP control channel is plain TCP. Do not expose the control port
  to the open internet without a firewall; put the server behind your
  own access controls, and use a long random token.
- TLS on the control channel is planned; until then, treat the token as
  a shared secret, not as encryption.
- Never commit a real token, key, or server address to this repository.
  Keep them in a local config file (see `.gitignore`) or pass them as
  CLI flags.

## License

MIT OR Apache-2.0.
