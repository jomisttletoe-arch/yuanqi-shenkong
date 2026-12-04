# Testing notes — 元启深空 phase 1 (MVP)

Verified 2026-12-04 on Linux x86_64 (this VM). All tests passed.

## Build

```sh
cargo build --release            # Linux, no warnings
cargo build --release --target x86_64-pc-windows-gnu   # Windows, needs MinGW linker
```

## End-to-end test (all on 127.0.0.1)

```sh
# 1. Local web service to expose
python3 -m http.server 18080 --bind 127.0.0.1   # serves "HELLO-FROM-LOCAL-HTTP"

# 2. Server (control port 17070) and client (two forwards)
yuanqi-shenkong server --listen 127.0.0.1:17070 --token test-token-123
yuanqi-shenkong client --server 127.0.0.1:17070 --token test-token-123 \
  --forward 18081:127.0.0.1:18080 --forward 18082:127.0.0.1:18080
```

Results:

| Check | Result |
| ----- | ------ |
| `curl 127.0.0.1:18081/` returns the real page | `HELLO-FROM-LOCAL-HTTP` ✅ |
| Second forward `curl 127.0.0.1:18082/page2.html` | `SECOND-PAGE-OK` ✅ |
| 10 parallel curls through one forward | all 10 returned the page ✅ |
| Wrong token client | server logs `rejected: wrong token`; client logs `server rejected auth: wrong token` and backs off ✅ |
| Kill client → tunnel down; restart client → forwarding resumes | ✅ |
| Kill server → same client process (PID unchanged) reconnects on its own with backoff (1s → 2s) and re-registers; tunnel works again with no manual restart | ✅ |

## Binaries produced

- Linux: `target/release/yuanqi-shenkong`
- Windows: `target/x86_64-pc-windows-gnu/release/yuanqi-shenkong.exe`
  (PE32+ x86-64, built with the MinGW linker; not run-tested on Windows yet)

## Not yet done (out of MVP scope)

- macOS build (needs macOS SDK / osxcross for cross builds)
- Android build (needs Android NDK, phase 2)
- TLS on the control channel (plain TCP for now)
- Phase 2: remote shell + file access; phase 3: remote desktop
