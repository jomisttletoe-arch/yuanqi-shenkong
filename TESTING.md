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
yuanqi-shenkong server --listen 127.0.0.1:17070 --token YOUR-TEST-TOKEN
yuanqi-shenkong client --server 127.0.0.1:17070 --token YOUR-TEST-TOKEN \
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

---

# Testing notes — 元启深空 phase 2 (remote shell + file access)

Verified 2026-12-04 on Linux x86_64 (this VM). All tests passed.
Server on 127.0.0.1:17070, client named `testbox` with
`--file-root /tmp/yq-test2/client-root`, one forward
18081:127.0.0.1:18080 (same HTTP fixture as phase 1).
Test token used was a throwaway localhost-only value, shown here as
the placeholder `YOUR-TEST-TOKEN`; it was never a real credential and
never left /tmp test logs.

## Build

```sh
cargo build --release            # Linux, no warnings
cargo build --release --target x86_64-pc-windows-gnu   # Windows, needs MinGW linker
```

## Operator commands

| Check | Result |
| ----- | ------ |
| `clients` lists the connected client | `1  testbox  127.0.0.1:36698` ✅ |
| `shell -- echo hello-from-remote-shell` | output streamed back, operator exit 0 ✅ |
| `shell -- hostname` | real client hostname `htch-runtime` ✅ |
| `shell -- sh -c '...; exit 3'` (failing command) | stderr streamed, operator exit 3 ✅ |
| `shell -- does-not-exist-xyz` | `sh: 1: does-not-exist-xyz: not found`, exit 127 ✅ |
| `shell -- seq 1 5000` (multi-chunk, ~29 KB) | all 5000 lines received, in order ✅ |
| `shell --timeout 2 -- sleep 5` | killed after ~2.2 s, `command timed out after 2s`, exit -1, operator exit 1 ✅ |
| `ls .` on the client | `big.bin`, `hello.txt`, `subdir/` ✅ |
| `ls subdir` | `nested.txt` ✅ |
| `ls no-such-dir` | clean error, exit 1 ✅ |
| `ls ../../etc` (path escape) | refused: `cannot resolve path "../../etc"`, exit 1 ✅ |
| `download hello.txt` (28 bytes) | sha256 OK, byte-identical (`cmp` clean) ✅ |
| `download big.bin` (200 000 bytes, multi-chunk) | sha256 OK, byte-identical ✅ |
| `upload upload-src.bin` (70 000 bytes) | client-side `cmp` clean ✅ |
| `upload` to `subdir/deep.bin` | client-side `cmp` clean ✅ |
| `upload ... ../../evil.bin` (escape) | refused: `escapes the file root`, exit 1 ✅ |
| `upload no-such-local.bin` | clean error, exit 1 ✅ |
| `clients` with a wrong token | `server rejected auth: wrong token`, exit 1 ✅ |
| `shell --client ghost` (no such client) | error lists the connected clients, exit 1 ✅ |
| Kill client → restart client → `shell` + `curl` work again | ✅ (reconnect + re-register intact) |
| No leftover `.yuanqi-part-*` temp files in the file root | ✅ |

## Phase 1 regression (same run)

| Check | Result |
| ----- | ------ |
| `curl 127.0.0.1:18081/` returns the real page | `HELLO-FROM-LOCAL-HTTP` ✅ |
| `curl 127.0.0.1:18081/page2.html` | `SECOND-PAGE-OK` ✅ |
| Same checks again after the client restart | both pages ✅ |

## Binaries produced

- Linux: `target/release/yuanqi-shenkong`
- Windows: `target/x86_64-pc-windows-gnu/release/yuanqi-shenkong.exe`
  (PE32+ x86-64, built with the MinGW linker; not run-tested on Windows yet)

## Not yet done (out of phase 2 scope)

- macOS build (needs macOS SDK / osxcross for cross builds)
- Android build (needs Android NDK)
- TLS on the control channel (plain TCP for now)
- Phase 3: remote desktop
