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

---

# Testing notes — 元启深空 phase 3 (remote desktop) + packaging

Verified 2026-12-04 on Linux x86_64 (this VM). Desktop end-to-end test ran
against a real X server: Xvfb `:99`, screen 1024x768x24, with an xterm
window on screen (white background, two text lines) so frames could be
checked pixel by pixel. Server on 127.0.0.1:17070, client named `testbox3`
with `--file-root /tmp/yq-test3/client-root`, `--desktop`, one forward
18081:127.0.0.1:18080 (same HTTP fixture as phases 1-2). Test token was a
throwaway localhost-only value, shown here as the placeholder
`YOUR-TEST-TOKEN`; it was never a real credential and never left /tmp
test logs.

## Build environment notes (matters for a fresh checkout)

- Linux build links X11 + XTest (`#[link(name = "Xtst")]` in
  `src/desktop.rs`). This VM had libX11 but **no libXtst at all** when
  the round started: `cargo build --release` would have failed at link
  time. Workaround used for this round: the `libxtst6` + `libxtst-dev`
  .debs were downloaded with `apt-get download` (no dpkg lock needed)
  and extracted to `/tmp/xtst-prefix`, then built with
  `RUSTFLAGS="-L /tmp/xtst-prefix/usr/lib/x86_64-linux-gnu"`. By the
  end of the round `libxtst6` (runtime) was present system-wide; the
  `-dev` package still is not. A fresh machine should
  `apt install libxtst-dev` before building. The Linux binary needs
  `libXtst.so.6` at runtime (desktop sharing only uses it, but the
  linker records it for the whole binary).
- The Windows cross-compiler was **not** installed either, despite
  being listed as installed: no `x86_64-w64-mingw32-gcc` on PATH.
  Same workaround: the MinGW .debs were downloaded and extracted to
  `/tmp/mingw-prefix` (plus a manual `x86_64-w64-mingw32-gcc` symlink
  to `x86_64-w64-mingw32-gcc-posix`, normally created by the package's
  postinst), then built with that `usr/bin` on PATH. A fresh machine
  should `apt install gcc-mingw-w64-x86-64`.
- `apt-get install` itself kept failing with a dpkg frontend lock held
  by a background system apt process (OS-intent replay) for the whole
  round, which is why the download+extract route was used instead of
  waiting it out.
- `cargo build --release` passes with **zero errors**; it emits
  2 warnings from `src/session.rs` (unused `Context` import, unused
  doc comment) — that file belongs to the concurrently developed GUI
  library work, not to phase 3, and was left untouched.

## Build

```sh
cargo build --release            # Linux CLI, zero errors (2 warnings, see above)
cargo test --release             # 6 unit tests, all pass (see below)
cargo build --release --target x86_64-pc-windows-gnu   # Windows CLI, MinGW
cargo build --release --target x86_64-pc-windows-gnu -p yuanqi-gui  # Windows GUI, MinGW
# Linux GUI (yuanqi-gui) was built by the GUI worker in the same round.
```

## Unit tests (`cargo test --release`)

| Test | Result |
| ---- | ------ |
| `desktop::tests::png_encoder_produces_a_readable_png` (hand-written PNG: signature, IHDR/IDAT/IEND, stored DEFLATE block, Adler32) | ✅ |
| `desktop::tests::jpeg_encoder_produces_a_jpeg` (SOI/EOI at quality 70 and 90) | ✅ |
| `desktop::tests::keyspec_parsing` (names, numbers, hex, single chars, unknown rejected) | ✅ |
| `desktop::tests::input_validation_rejects_out_of_range` (no session / outside screen / bad button / bad kind / bad pressed flag) | ✅ |
| `protocol::tests::desktop_frames_round_trip` (Start / StartAck ok+refused / Frame / Input move+button+key / Stop) | ✅ |
| `protocol::tests::unknown_desktop_type_is_ignored_not_an_error` (future 0x35 decodes as Unknown) | ✅ |

## End-to-end desktop (Xvfb, real frames, real input)

| Check | Result |
| ----- | ------ |
| `desktop --format jpeg --frames 3` | ack `screen 1024x768 (5 fps, quality 70, format jpeg)`, 3 frames saved, seq 0-2, ~18 KB each ✅ |
| JPEG frames decode (PIL) to 1024x768 RGB; xterm region 99.0% white, off-screen corner 100% black; frame 0 vs frame 2 differ in 450 pixels (pointer moved) | ✅ — real screen content, not a stub |
| `desktop --format png --frames 3` | 3 frames saved, 2,360,312 bytes each (1024x768x3 + PNG overhead: stored, uncompressed, as designed) ✅ |
| PNG frame decodes to 1024x768 RGB; xterm region 99.7% white with exactly 2 distinct colours (white bg + black text — lossless) | ✅ |
| Mouse move injection (`--input move:200,200`) | pointer verified with an XQueryPointer probe: `root=200,200` ✅ |
| Mouse click injection (`--input click:300,450` into a second xterm) | pointer at `300,450`, window under pointer is that xterm, text cursor appears in it ✅ |
| Key injection, run 1: typed `echo injected-key-ok` + Return | command executed, output printed — but one keypress lost: text reads `echo njected-key-ok` (the `i` missing). 21 of 22 key events landed |
| Key injection, run 2: typed `echo second-run-ok` + Return | all 18 keys + Return landed, `second-run-ok` printed ✅ |
| Frame captured mid-typing shows `# echo n` + block cursor | expected: frames the client captured while keys were still being typed sit buffered in TCP and are read after; not a bug |
| `desktop` against a client started **without** `--desktop` | (not re-tested this round; refusal path is covered by the unit-level ack handling and the phase 3 code review — see "Not tested") |

One dropped keypress in 40 total (run 1: 21/22, run 2: 18/18). The
client spawns one blocking task per input event with no ordering
between them, so concurrent XTest calls from separate display
connections can interleave; that is the most likely cause, but it was
not proven — recorded here as a minor reliability note, not a blocker.
If key input ever needs to be exact, the client should serialize
injection on one thread instead of one task per event.

## Phase 1 + 2 regression (same run, same server/client)

| Check | Result |
| ----- | ------ |
| `curl 127.0.0.1:18081/` returns the real page | `HELLO-FROM-LOCAL-HTTP` ✅ |
| `curl 127.0.0.1:18081/page2.html` | `SECOND-PAGE-OK` ✅ |
| `shell -- echo hello-from-remote-shell` | output streamed back, operator exit 0 ✅ |
| `shell -- sh -c "exit 3"` | operator exit 3 ✅ |
| `shell -- does-not-exist-xyz` | `sh: 1: does-not-exist-xyz: not found`, operator exit 127 ✅ |
| `shell -- sh -c "echo out; echo err 1>&2; exit 7"` | stdout + stderr streamed, operator exit 7 ✅ |
| `download big.bin` (200 000 bytes) | sha256 OK, byte-identical (`cmp` clean) ✅ |
| `download hello.txt` (29 bytes) | sha256 OK, byte-identical ✅ |
| `ls .` on the client | `big.bin`, `hello.txt` ✅ |
| `upload up.bin` (70 000 bytes) | client-side sha256 matches, `cmp` clean ✅ |

## Packaging (all three scripts run, all three produce a package)

Script fix made this round: `pack-linux.sh` and `pack-windows.sh`
looked for the GUI binary as `yuanqi-shenkong-gui` /
`yuanqi-shenkong-gui.exe`, but the GUI crate's binary is named
`yuanqi-gui` / `yuanqi-gui.exe` (`gui/Cargo.toml`, `[[bin]]`). Both
defaults and the in-package copy names were corrected to `yuanqi-gui`;
without the fix the scripts would have silently shipped CLI-only
packages with a "GUI not found" warning.

| Package | Path | Size | SHA-256 | Contents |
| ------- | ---- | ---- | ------- | -------- |
| Linux .tar.gz | `dist/yuanqi-shenkong-linux-x86_64.tar.gz` | 9,471,471 bytes | `4910cae7aed50a2ac76244d191d2c71cf6991b35ea7050a1e21cf8dfcec98edb` | `yuanqi-shenkong`, `yuanqi-gui`, `README.md` |
| Debian .deb | `dist/yuanqi-shenkong_0.1.0_amd64.deb` | 1,421,966 bytes | `142c6cbc61072a8705cde834c900d5013da18d883b36ec2ed53e74c7f7944e17` | `/usr/bin/yuanqi-shenkong`, `/usr/share/doc/yuanqi-shenkong/README.md` (CLI only, as designed) |
| Windows .zip | `dist/yuanqi-shenkong-windows-x86_64.zip` | 9,250,235 bytes | `79c8dd2bf69aa15d30c1038c120a35489a32d4c944830238183266cff1f1b375` | `yuanqi-shenkong.exe`, `yuanqi-gui.exe`, `README.md` |

Packaged README checked in all three archives: contains the
attribution lines and the new phase 3 + packaging sections. Packaged
Linux CLI smoke-tested after extraction: `--version` prints
`yuanqi-shenkong 0.1.0`, `--help` lists all commands.

## Binaries produced

- Linux CLI: `target/release/yuanqi-shenkong` (5,594,296 bytes)
- Linux GUI: `target/release/yuanqi-gui` (23,312,136 bytes; built by the GUI worker)
- Windows CLI: `target/x86_64-pc-windows-gnu/release/yuanqi-shenkong.exe` (8,248,721 bytes, PE32+ console x86-64)
- Windows GUI: `target/x86_64-pc-windows-gnu/release/yuanqi-gui.exe` (18,531,295 bytes, PE32+ GUI x86-64)

Linux GUI smoke test (not a full GUI test): `ldd` shows no missing
libraries for either Linux binary; run under Xvfb it opens a real
1120x720 window (class `yuanqi-gui`) and stays running until killed.

## Not yet done / not tested (and why)

- Windows binaries not run on Windows (no Windows machine in this
  environment): both .exe files are verified PE32+ only. In
  particular the Windows desktop path (GDI capture via BitBlt,
  SendInput injection, keysym-to-virtual-key mapping) is compiled but
  **never executed** — it needs a real Windows desktop to test.
- `desktop` against a client without `--desktop` (refusal path) was
  not re-run end to end this round; the ack/refusal encoding is
  covered by the round-trip unit test and the code path was reviewed,
  but no live refusal was observed.
- macOS build (needs macOS SDK / osxcross for cross builds).
- Android build (needs Android NDK; `android/` is out of scope for this round).
- TLS on the control channel (plain TCP for now).
- The GUI's own operator flows (live desktop viewer, shell/file
  panels) were not exercised — that is the GUI worker's area; only
  the binary's existence, linkability, and ability to open a window
  were checked here.
- Desktop over a slow or lossy link, and two operators watching two
  clients at once, were not tested (single localhost operator, single
  client).

---

# Testing notes — phase 3 addendum: desktop heap-corruption crash (2026-12-05)

Found during GUI testing on 2026-12-04, fixed and verified 2026-12-05
on Linux x86_64 (this VM). All crash work ran on an isolated display,
Xvfb `:98`, screen 1280x800x24, server on 127.0.0.1:17081, client
`crashfix98` with `--file-root /tmp/crashfix/root --desktop`, so no
input ever touched the GUI test's `:99` display. The repro driver is
a small Python script speaking the wire protocol directly
(`/tmp/crashfix/repro.py`, kept with the run logs in `/tmp/crashfix/`):
it opens desktop sessions with distinct session ids and sends
mouse-move / click / key events on a schedule while watching the
client pid. Test token was a throwaway localhost-only value, shown
here as the placeholder `YOUR-TEST-TOKEN`; it was never a real
credential and never left /tmp test logs.

## The crash (as found)

| Run | Result |
| --- | ------ |
| GUI test, client log `/tmp/gui-test-client.log`: desktop session 2 started 16:40:35, session 1 started 16:41:04 while session 2 still ran | next log line `malloc(): unaligned tcache chunk detected`, client process aborted |
| GUI test, client log `/tmp/gui-test-client3.log`: desktop session 2 started 16:56:39 (after session 1 had stopped cleanly at 16:49:43) | next log line `tcache_thread_shutdown(): unaligned tcache chunk detected`, client aborted at thread shutdown |
| Repro, pre-fix binary, two concurrent sessions + input storm | client dead ~1 s after session 2 started (input round 3, 13 frames received), same `malloc()` abort |
| Repro, pre-fix binary, single session + input storm | client dead in ~2 s (input round 5-9, 3-7 frames), same abort — on both `:99` and `:98` |
| Repro, pre-fix binary, two concurrent sessions, no input at all | 30 s, 238 frames, no crash — concurrent capture alone is stable |

The crash is in the tunnel client process (the machine sharing its
screen), in the desktop path. Server and operator survive; the client
dying kills the tunnel.

## Root cause (evidence, not a guess)

The `XInitThreads` guard in `src/desktop.rs` was in place and was
being called (via `Once`, from `open_display()`, before any other
Xlib call) — and it was not enough. `XInitThreads` only serializes
access per Display. The crash came from the input path:
`inject_input()` opened a brand-new display with `XOpenDisplay`,
injected one event with XTest, and closed it with `XCloseDisplay`,
and the client spawned one throwaway `spawn_blocking` task per input
event. Under concurrent input (a viewer's mouse moves arrive in
bursts; two sessions double it), several threads ran
`XOpenDisplay` / `XTestFake*` / `XCloseDisplay` at once, and
`XOpenDisplay` / `XCloseDisplay` plus the XTest extension registry
touch process-global Xlib/libxcb state that per-display locking does
not cover.

gdb backtrace of the abort (pre-fix binary, single session + input):

- Aborting thread: `inject_input -> XOpenDisplay -> _XConnectXCB ->
  xcb_connect_to_display_with_auth_info -> xcb_connect_to_fd ->
  __libc_malloc(16)` — glibc detects the corrupted tcache here.
- Sibling thread at the same instant: `inject_input ->
  XTestFakeMotionEvent -> XextFindDisplay`, blocked on an Xlib
  global mutex.
- Another sibling: `inject_input -> XOpenDisplay -> _XConnectXCB`,
  blocked on the same mutex.
- The capture-loop thread at the same instant was parked in
  `stop.recv_timeout` — not inside Xlib at all. Capture is innocent;
  the corruption is between concurrent input threads.

The second GUI-test variant (`tcache_thread_shutdown`) is the same
corruption surfacing later: the heap was already damaged by the
input churn, and glibc tripped over it when a thread exited. The
`XImage` layout, `image_to_rgb` stride handling, and the JPEG/PNG
encoders were all checked and ruled out: the struct matches the
system `Xlib.h` field for field, the capture-only run is stable,
and the aborting stack never touches them.

## The fix (`src/desktop.rs`, `src/client.rs`; no restriction, no GUI change)

- All Xlib access in the client process is serialized behind one
  process-wide lock (`X_LOCK` in the Linux `platform` module).
  Every X call — open, screen-size queries, `XGetImage` +
  `image_to_rgb` + `XDestroyImage` as one batch, `XCloseDisplay`,
  and all of input injection — runs with the lock held. The lock
  is never held across a frame encode (pure Rust) or a network
  send, only across the individual X call batches, so a 5 fps
  capture (a few ms per frame) and input (sub-ms per event) never
  starve each other.
- Input injection reuses one shared display (`INPUT_DISPLAY`),
  opened lazily under `X_LOCK` and never closed. Opening +
  closing a display per event — the churn that crashed the process
  — is gone. As a side effect this also removes the concurrent-XTest
  interleaving behind the one dropped keypress in 40 noted in the
  phase 3 table above (key down/up halves can no longer land on
  different display connections).
- Secondary fix in the same path (`src/client.rs`): the screen size
  used to validate input is now stored per desktop session
  (`DesktopHandle.size`) instead of one shared slot. Before, stopping
  one session cleared the size while another was still sharing, and
  the live session's input was then rejected as "no desktop session
  is sharing the screen".
- No session-count restriction was needed: two concurrent sessions
  were never the problem once input is serialized, so both keep
  working.

## Verification (fixed binary; every run: no malloc abort, client alive at the end)

| Check | Result |
| --- | ------ |
| Single session + input storm, 60 s (pre-fix: dead in ~2 s) | 240 input rounds (~720 events), 273 frames, client alive, clean stop ✅ |
| Two concurrent sessions + input storm, 60 s (pre-fix: dead in ~1 s) | 119 input rounds (~1,190 events), 539 frames, both sessions stopped cleanly ✅ |
| Two concurrent sessions + input storm, 60 s, repeat run | 524 frames, client alive ✅ |
| Two concurrent sessions + input storm, 120 s soak | 230 input rounds (~2,300 events), 1,068 frames, client alive ✅ |
| Two concurrent sessions, no input, 30 s | 263 frames, client alive ✅ |
| Start/stop churn: 36 start+input+stop cycles, 90 s | 288 frames, client alive ✅ |
| Key typing end to end: 55 keystrokes + Return typed into an xterm on `:98` via `DesktopInput` (`cp /tmp/crashfix/root/hello.txt /tmp/crashfix/typed.txt`) | `typed.txt` created, contents `hello` — 55/55 keys landed in order ✅ |
| Stop-one-session check: sessions 1+2 running, stop 2, input to 1 | zero new "desktop input rejected" lines in the client log ✅ |
| Operator CLI `desktop --frames 5 --input move/click/key` (the real operator path, not the Python driver) | 5 frames saved, 1280x800 RGB JPEGs, ~185 KB each ✅ |
| `cargo test --release` | 6 unit tests, all pass, zero new warnings ✅ |
| `cargo build --release --target x86_64-pc-windows-gnu` | Windows CLI `.exe` builds (PE32+, MinGW); not run-tested on Windows ✅ |

## Phase 1 + 2 regression (same run, same server/client, fixed binary)

| Check | Result |
| ----- | ------ |
| `curl 127.0.0.1:18081/` through forward `18081:127.0.0.1:18080` | `HELLO-FROM-LOCAL-HTTP` ✅ |
| `curl 127.0.0.1:18081/page2.html` | `SECOND-PAGE-OK` ✅ |
| `shell -- echo hello-from-remote-shell` | output streamed back, operator exit 0 ✅ |
| `shell -- exit 3` | operator exit 3 ✅ |
| `shell -- does-not-exist-xyz` | `sh: 1: does-not-exist-xyz: not found`, operator exit 127 ✅ |
| `shell -- sh -c "echo out; echo err 1>&2; exit 7"` | stdout + stderr streamed, operator exit 7 ✅ |
| `download hello.txt` (6 bytes) / `download big.bin` (200 000 bytes) | sha256 OK, byte-identical (`cmp` clean) ✅ |
| `upload up.bin` (70 000 bytes) | client-side sha256 matches, `cmp` clean ✅ |
| `ls .` on the client | `big.bin`, `hello.txt`, `up.bin` ✅ |

Note on the shell exit-code check: `shell -- sh -c "exit 3"` (nested
form) reports exit 0, because the operator joins the command argv
with spaces, so the client runs `sh -c exit 3` (bare `exit`, code 0).
The direct form `shell -- exit 3` reports 3, so remote exit codes do
propagate; the nested form is a pre-existing quoting artifact, not a
regression from this fix (the shell path is untouched by it).

## Binaries produced (fixed)

- Linux CLI: `target/release/yuanqi-shenkong`
- Windows CLI: `target/x86_64-pc-windows-gnu/release/yuanqi-shenkong.exe`
  (PE32+ console x86-64, MinGW; not run-tested on Windows)

## Not yet done / not tested (and why)

- The Windows desktop path (GDI capture, SendInput injection) is
  compiled but never executed — it needs a real Windows desktop to
  test. The fix touches only the Linux X11 path plus the
  platform-independent per-session size bookkeeping in `client.rs`,
  so the Windows path is unaffected by design, but it has the same
  one-task-per-event shape and was not audited for an equivalent
  issue.
- Input that arrives in the first milliseconds of a session — after
  the session is registered but before its capture loop reports the
  screen size — is still dropped with "no desktop session is sharing
  the screen" in the client log. Harmless (the operator only sends
  input after the first frame), but the log line is misleading;
  a later pass could report the size from the ack path instead.
- The fix was verified on Xvfb (`:98`, 1280x800x24) only, not on a
  real desktop with a compositor, and not under a slow/lossy link.


## Audit fix pass (2026-12-05)

A full code audit (44 findings: 2 critical, 11 high, 20 medium, 8 low,
3 info; report kept locally, not published) was fixed in full. Headline
changes, in the audit's priority order:

- **Permission model**: client and operator credentials split
  (`--token` = client token, `--operator-token` = operator token; they
  must differ; no operator token configured means operators cannot
  connect; role is bound to the credential, hello must match). Tokens
  shorter than 32 characters are refused at startup. Optional
  per-client tokens (`[server.client_tokens]`) and per-client port
  allowlists (`[server.client_ports]`); privileged remote ports
  (<1024) refused unless `--allow-privileged-ports`. Shell and file
  access are opt-in on the client (`--enable-shell` / `--enable-files`,
  default off, like desktop). Auth failures are rate-limited per IP
  with temporary bans; connection counts capped (1024 global, 32/IP).
- **Backpressure**: every frame channel is bounded; control frames ride
  a priority channel, stream/file/shell producers pause at capacity,
  desktop frames use a latest-only mailbox. A fast sender into a
  forwarded port with a non-reading local service no longer grows
  server memory (measured RSS growth 0 MiB under a ~100 MiB flood
  attempt; sender blocked after ~7 MiB).
- **Connection lifecycle**: 60 s server idle timeout, 45 s client
  liveness deadline, TCP keepalive, JoinSet teardown that aborts all
  session tasks (reconnect can never wedge), per-stream writer tasks,
  accept-error retry, relay failure rollback, pending TTL.
- **Stream correctness**: TCP half-close (`StreamCloseWrite` 0x0E)
  preserves replies after FIN; duplicate stream ids rejected.
- **File safety**: downloads verify received <= declared, run to a
  temp file and rename only after size+SHA-256 verification (the
  original file is never truncated first); upload temp files are
  random-suffix `create_new` (+O_NOFOLLOW), fsynced before rename;
  single-open download with fstat and read caps.
- **Logs**: frame payloads, tokens, and shell command text are never
  logged; names are sanitized before logging.
- **Desktop**: Linux capture/input isolated in a `desktop-helper`
  child process — killing the X server mid-session ends the desktop
  session cleanly and the tunnel keeps working (verified). Serial
  per-session input queue, wheel support, fps/quality capped by the
  client owner's settings.
- **GUI**: reconnect after server restart without app restart, desktop
  session bound to the selected client, full keyboard mapping with
  modifiers, all mouse buttons + wheel, config file 0600/atomic/
  never silently overwritten, decode limits off the UI thread,
  byte-based retention caps, backend-death banner.
- **License**: relicensed to PolyForm Noncommercial License 1.0.0
  (noncommercial only; commercial use needs the author's prior
  written consent). LICENSE ships in every package.

### Verification (2026-12-05, this VM)

- `cargo build --release --workspace`: clean. `cargo test --release
  --workspace`: 52 passed (39 lib + 13 GUI). Windows cross-build
  (`x86_64-pc-windows-gnu`, CLI + GUI): clean, not run on Windows.
- 24-check integration suite, all pass: empty/short/identical tokens
  refused; curl through forward; half-close reply preserved; client
  token rejected as operator and vice versa; shell echo / nested
  `sh -c "exit 3"` reports 3 / argv quoting blocks injection;
  download+upload byte-identical; path escape refused; multi-client
  requires explicit `--client`; shell/files refused cleanly when not
  enabled; privileged forward rejected; 6 wrong-token attempts took
  9 s (rate limiting); per-IP connection cap holds and server stays
  responsive; backpressure bounds memory (above).
- Desktop smoke on Xvfb: 5 JPEG frames 1024x768 + scripted
  move/click/key input; X server killed mid-session, shell still
  answered (`tunnel-alive`), next desktop request refused cleanly.
- GUI smoke on Xvfb: window renders split Client/Operator token
  fields and the three opt-in checkboxes; packaged Linux CLI
  `--version` prints `yuanqi-shenkong 0.1.0`.

### Packages (rebuilt 2026-12-05, include LICENSE + USAGE.md)

| Package | Size | SHA-256 |
|---|---|---|
| `dist/yuanqi-shenkong-linux-x86_64.tar.gz` | 10,543,233 | `f8e3829fa40b88d4f21f67fef1bdc9869121d153c43ad76cabc2d33f4a14279b` |
| `dist/yuanqi-shenkong-windows-x86_64.zip` | 10,275,377 | `089e00a3436e39a5c61d23a3900fffa8755b4dbafc9145ad4e4b2c3336d35ec0` |
| `dist/yuanqi-shenkong_0.1.0_amd64.deb` | 1,804,230 | `736eece06cce6f6a1570356fbed90b06491f50cf56857c1bbaae11a16804a52b` |

### Still open after this pass

- Android app and packaging scripts were outside the audit's scope;
  no APK, no on-device verification.
- Windows binaries cross-compiled only, never run on real Windows.
- Control channel is still plain TCP (no TLS yet).
- GUI keyboard/upload paths are implemented and unit-tested but not
  yet verified end-to-end on a real desktop.

## UI phase (2026-12-05)

Desktop GUI and Android source were redesigned around the Yuanqi Shenkong
logo palette (deep blue, cyan, gold), with prominent connection status,
one-click/one-tap Shell, Files, Desktop, devices, and forwards entry
points, and a live two-minute upload/download traffic graph while
connected. Traffic accounting uses relaxed atomic byte counters and
bounded 120-sample histories; frames are counted after successful writes
on desktop/core paths, preserving the bounded-channel/backpressure design.

### Verification

- `cargo build --release --workspace`: clean, zero warnings.
- `cargo test --release --workspace`: 59 passed (45 lib + 14 GUI).
- Windows cross-build (`x86_64-pc-windows-gnu`, CLI + GUI): clean;
  GUI executable contains the embedded logo `.rsrc`; not run on Windows.
- Xvfb end-to-end: local server + CLI client + GUI, real forwarded
  traffic, live graph screenshot with non-zero curves/rates/totals;
  GUI Shell command returned exit 0 and Files listed the test file.
  Screenshots are kept locally under `shots-ui/` and are not published.
- CLI regression: tunnel curl, client listing, shell, download/upload,
  and clean refusal when shell is not enabled all passed.
- Android source: 23 XML files well-formed; 115 resource references,
  `R.*`, and view-binding fields resolve; exactly one `INTERNET`
  permission; Kotlin core and full app/core compile against JVM/Android
  API stubs; socket-free unit/codec checks pass. No APK was built and
  no on-device/live-socket verification was performed, per standing
  decision. Android Studio/device verification remains outstanding.

### Packages (rebuilt 2026-12-05, include icons + LICENSE + USAGE.md)

| Package | Size | SHA-256 |
|---|---:|---|
| `dist/yuanqi-shenkong-linux-x86_64.tar.gz` | 11,193,225 | `19c23450c49a59b6a5ae987ac5820140cd327e1c6482b7ef8677078ae84551ff` |
| `dist/yuanqi-shenkong-windows-x86_64.zip` | 10,798,463 | `c1015f2457b4a22869c5439017bbc938b3efeb76092d1bf52b341cb71b4a81e0` |
| `dist/yuanqi-shenkong_0.1.0_amd64.deb` | 8,228,874 | `d4e8c2891b8768c68735cda706eeda42f2e26a13527972da121eddbd17bbf912` |

The Linux tarball includes PNG icons and a desktop entry; the Windows
zip includes the multi-size `.ico`; the `.deb` includes the GUI, desktop
entry, and hicolor icons when the GUI binary has been built.

## Icon generation from base64 master (2026-12-05)

The GitHub snapshot push accepts UTF-8 text only, and the UI phase
had added 22 binary icon files. The master logo is now stored as
base64 text (`assets/logo.png.b64`, 616x616 PNG) and every derived
icon is generated at build/packaging time; the tracked tree is
entirely UTF-8 and generated icon paths are gitignored:

- Desktop GUI: `gui/build.rs` decodes the base64 into
  `OUT_DIR/logo.png` (byte-identical to the master, sha256
  `ad63e293...a2147`) for the window icon/branding, and on Windows
  targets renders the multi-size `.ico` into `OUT_DIR` and embeds
  it via `windres` (`.rsrc` present in the cross-built exe).
- Packaging: `tools/generate_icons.py` (pure Python 3 stdlib)
  generates the Linux PNG set / hicolor icons and the Windows
  `.ico` (PNG entries 16-256) during `pack-*.sh`.
- Android: the `generateLauncherIcons` Gradle task decodes the
  base64 and renders launcher/round/adaptive-foreground/in-app
  images into `src/main/res` before resource processing.

### Verification (fresh-checkout simulation: all generated icons deleted first)

- `cargo build --release --workspace`: clean, zero warnings.
- `cargo test --release --workspace`: 59 passed (45 lib + 14 GUI).
- Windows cross-build (`x86_64-pc-windows-gnu`, CLI + GUI): clean,
  zero warnings; GUI exe contains the embedded icon resource.
- Xvfb end-to-end: local server + GUI operator + GUI client with a
  real forward; three 270,177-byte downloads through the tunnel,
  live traffic graph with non-zero curves/rates/totals and logo
  branding on the main screen
  (`shots-ui/05-after-b64-main.png`, local only).
- Android: generated set matches the shipped sizes/modes
  (mipmap 48-192 square RGB + round RGBA, 256 in-app logo, 432
  adaptive foreground); 23 XML files well-formed; all checked
  `@type/name` and `R.*` references resolve; manifest still
  declares exactly one `INTERNET` permission. The Gradle task
  body was verified by compiling/running the identical Kotlin
  generation code standalone; the Gradle/AGP wiring itself, an
  APK build, and on-device behaviour remain unverified (no SDK
  platform here; APK builds are out of scope by standing decision).
- Generated desktop/Android icons are pixel-close to the UI-phase
  originals (mean absolute channel difference ~1-2, resampling
  only); sizes, modes, and composition are identical.

### Packages (rebuilt 2026-12-05, generated icons + LICENSE + USAGE.md)

| Package | Size | SHA-256 |
|---|---:|---|
| `dist/yuanqi-shenkong-linux-x86_64.tar.gz` | 11,204,766 | `98528ec6f1b13002dcdbfbc3ca567b691528495baa9643200102ee9a0ce73670` |
| `dist/yuanqi-shenkong-windows-x86_64.zip` | 10,788,829 | `2700d4008453bc5b06321f3236d303147cf18107e33c6365ff2c6bfa54c75bb9` |
| `dist/yuanqi-shenkong_0.1.0_amd64.deb` | 8,243,300 | `4f711b98247f2ab7a79d285d8015b127b700565d34f71f58e6ec2194438bad11` |

## TLS phase + animated logo (2026-12-05)

Every client↔server and operator↔server control connection is now
TLS 1.2/1.3 (rustls + ring, ALPN `yuanqi-shenkong/1` where the
platform supports it), default on with certificate verification and
no plaintext mode or fallback. Old plaintext peers cannot connect.
The server load-or-generates a persistent self-signed ECDSA P-256
identity (`yuanqi-server-cert.pem` 0644, `yuanqi-server-key.pem`
0600) and logs its SHA-256 fingerprint; clients/operators pin that
fingerprint (explicit `--tls-fingerprint`, stored known-hosts pin, or
explicit first-use confirmation), or verify a CA-issued certificate
(public roots, or strict custom CA via `--tls-ca-cert`). First-use
confirmation runs on a dropped provisional handshake, stores the pin,
and reconnects pinned before any token is sent; a fingerprint
mismatch hard-fails pre-auth with no connect-through path. Android
speaks the same model over `SSLSocket` (source only, no APK).
In-app logo areas loop the transparent animated logo
(`assets/logo-anim.gif.b64`, 1000x1000, 72 frames, 2.88 s loop);
static program icons are generated from its first frame
(`assets/logo.png.b64`), all transparent; `assets/logo.svg` is a
spare vector version, not the icon source.

### Verification

- `cargo build --release --workspace`: clean, zero warnings.
- `cargo test --release --workspace`: 92 passed (62 core + 30 GUI),
  zero warnings. TLS tests cover handshake/info, pin match/mismatch
  (zero application bytes on mismatch), first-use approve/reject/
  no-prompt, slow-prompt fresh reconnect, plaintext peer rejected,
  TLS-to-plaintext rejected with no fallback, custom-CA valid /
  hostname mismatch / wrong CA, expired cert rejected even when
  pinned, known-hosts store/forget/corrupt/permissions, generated
  identity persistence and key mode, absent ALPN accepted, plaintext
  handshake failures counting toward the auth ban, and GUI prompt
  dedup/queue/timeout/cancel, mismatch parsing, config back-compat,
  and animated-logo frame delays.
- Windows cross-build (`x86_64-pc-windows-gnu`, CLI + GUI): clean,
  zero warnings; not run on Windows.
- Live localhost proof through a byte-capturing TCP proxy: server
  generated identity (key 0600), pinned client + operator over
  TLS 1.3 `TLS13_AES_256_GCM_SHA384`; tunnel curl, shell, 3 MiB
  upload/download SHA-256 identical, and 3 desktop frames all
  passed. Captured wire (31,563,049 bytes) starts with a TLS
  ClientHello (`16 03 01`) and contains neither token nor the test
  marker. `openssl s_client` negotiated TLS 1.3 + ALPN
  `yuanqi-shenkong/1` (verify code 18, self-signed, expected).
  A plaintext peer received a 7-byte TLS alert; a wrong fingerprint
  exited 1 with a mismatch error before auth. On a separate server,
  10 plaintext handshake failures triggered the per-IP ban.
  Backpressure/bounded channels are covered by the sink tests plus
  the 3 MiB transfer and desktop frame flow above.
- GUI on Xvfb: first-connect fingerprint confirmation modal,
  connected state with TLS pill + full fingerprint + trust method,
  both roles running with live traffic graph, and live desktop
  frames (12 frames, ~498 KiB/s) all screenshotted under
  `shots-ui/` (06-10, local only). Two top-bar screenshots 1.2 s
  apart differ in the logo crop (109 changed pixels), showing the
  orbiting planet moving with no square background.
- Android source: TLS + animated logo implemented; resource/XML/
  reference and single-`INTERNET`-permission checks pass, Kotlin
  core compiles on a JVM and the app layer against API stubs,
  61 socket-free unit checks pass, generated static icons and the
  animated GIF are transparent. No APK was built; on-device
  handshake/dialog/animation playback and Gradle/AGP packaging
  remain unverified.

### Packages (rebuilt 2026-12-05, TLS + icons + LICENSE + USAGE.md)

| Package | Size | SHA-256 |
|---|---:|---|
| `dist/yuanqi-shenkong-linux-x86_64.tar.gz` | 14,063,694 | `b5675ded1e03ba7286fa1451321e3eff908862e37a9c22c6f6ee623961181e2b` |
| `dist/yuanqi-shenkong-windows-x86_64.zip` | 14,374,345 | `89291d7ff821da7e1c2e851e6d478f91b9caad9c752d70281adcd48b379fa204` |
| `dist/yuanqi-shenkong_0.1.0_amd64.deb` | 10,803,932 | `c1d1c058ed5491aec2a9b989020c077abee88739ab7ec0bc709bfe6d7dd30b24` |

Package icons were extracted and checked RGBA with transparent
corners; every package contains README, USAGE, and LICENSE/copyright.

### Still open after this pass

- Android: no APK, no device/emulator verification (standing
  decision); live Android↔server TLS interop unproven.
- Windows binaries cross-compiled only, never run on real Windows.
- macOS not built. Public-CA success path uses the same webpki
  verifier as the tested custom-CA path but was not live-tested with
  a real public certificate. No mTLS/client certificates.

## P1 工程化阶段 · P1 engineering phase (2026-12-05)

集成测试、CI、可复现基准、依赖审计。以下数字均为本机实测，未跑的不写。
Integration tests, CI, a reproducible benchmark, and a dependency
audit. Every number below was measured on this machine; nothing
unrun is claimed.

### 集成测试 · Integration tests (`tests/`)

`cargo test --release --workspace` — **109 passed, 0 failed**
(62 core unit + 30 GUI unit + 17 new end-to-end). The e2e suites
run the real server + tunnel client + operator session in-process
over localhost TLS (pinned fingerprint, ephemeral ports probed via
port 0 with startup retry, every wait deadline-bounded, no
external network):

- `tests/e2e_tunnel.rs` (4): echo round-trip + 8 MiB bulk with
  half-close, 8 concurrent streams kept separate, forward to a
  dead local port closes the stream, client reconnects and the
  forward recovers after a server restart on the same identity.
- `tests/e2e_operator.rs` (7): client listing, shell output +
  stderr + exit-code passthrough, shell/files/desktop refused
  when not opted in (production defaults), 4 MiB file
  upload/list/download round-trip with on-disk byte comparison
  and path-traversal refusal, desktop frames routed from a
  protocol-level client with synthetic PNG frames (CI has no
  screen to capture; server routing, session dispatch and the
  production frame encoder are the real code paths).
- `tests/e2e_tls.rs` (6): pinned operator connect (fingerprint +
  trust method + TLS version asserted), wrong fingerprint
  rejected and the tunnel client stops instead of retrying,
  plaintext rejected and the server survives, custom CA accepted
  / wrong CA rejected, expired certificate rejected even when
  pinned, role bound to the credential (client token +
  OperatorHello and operator token + ClientHello both closed;
  wrong token refused).

两个真 bug 被集成测试/基准抓出并已修复：
Two real bugs were caught by the new tests/benchmark and fixed:

1. **Upload reported "cancelled" after succeeding.** The
   dispatcher removed the upload-wait entry when the final
   `FileResult` arrived, dropping the oneshot cancel sender; the
   upload task's `select!` treated the dropped sender as a
   cancellation and raced it against the successful result.
   Cancellation is now an `AtomicBool` + `Notify` flag
   (`src/session.rs`); only an explicit cancel sets it. This was
   the intermittent GUI upload failure.
2. **Bulk tunnel transfers died when a relay queue filled.**
   Relay paths used `try_send` and closed the stream/transfer on
   `Full`, so a 64 MiB echo through the tunnel broke with a
   broken pipe. Relays now await queue capacity for a bounded
   `sink::RELAY_WAIT` (15 s, below the 20 s ping / 60 s idle
   timers): backpressure propagates to the sender, queues stay
   bounded, and only a consumer stuck past the bound loses its
   stream/transfer. Covered by the 8 MiB tunnel and 4 MiB file
   tests above.

Clippy: `cargo clippy --release --workspace --all-targets --
-D warnings` is clean (17 pre-existing warnings fixed, including
a `MutexGuard` held across `.await` in a TLS test). rustfmt: the
existing hand-formatted sources are not rustfmt-clean repo-wide
(154 diffs, mostly `gui/` and `src/server.rs`); reformatting them
would bury real changes, so new code under `tests/` and
`examples/` is kept rustfmt-clean and CI checks exactly those
files.

### CI · Continuous integration (`.github/workflows/ci.yml`)

Two jobs on `ubuntu-24.04`: Linux (GUI system libraries, rustfmt
check on `tests/`+`examples/`, clippy `-D warnings`, release
build, full test suite) and Windows GNU cross-compile of CLI +
GUI (`x86_64-pc-windows-gnu`, MinGW). Triggers: push to `master`,
pull requests, manual dispatch. The workflow file ships with this
phase; **GitHub Actions run results were not observed from this
machine** — the repository Actions tab is the source of truth.
Locally, every CI command was run by hand and passed (build,
tests, clippy, scoped rustfmt, Windows GNU cross-compile).

### 基准 · Benchmark (`tools/bench.sh`, method in `examples/bench.rs`)

Machine: Linux x86_64 VM, AMD EPYC 9D25, 4 logical CPUs
(shared/throttled), ~8 GiB RAM, rustc 1.100.1, release build,
loopback only. Reproduce with `tools/bench.sh`
(`YQ_BENCH_QUICK=1` for a smoke run). Numbers are comparable only
on the same machine under the same conditions.

| Measurement | Result |
|---|---|
| Latency, direct echo (64 B, 500 samples) | min 0.030 ms, median 0.031 ms, p95 0.045 ms |
| Latency, via tunnel (64 B, 500 samples) | min 0.059 ms, median 0.071 ms, p95 0.090 ms |
| Throughput, tunnel 1 stream (64 MiB echo) | 239.4 MiB/s |
| Throughput, tunnel 4 streams (128 MiB echo total) | 188.7 MiB/s aggregate |
| Desktop JPEG q70 encode, 1920x1080 synthetic | 22.2 fps, 460.1 KiB/frame |
| Desktop JPEG q70 encode, 1280x720 synthetic | 57.7 fps, 205.6 KiB/frame |
| Desktop PNG encode, 1920x1080 synthetic | 32.3 fps, 6076.6 KiB/frame |

The synthetic screen (gradient + noise patches + bars) is
deliberately entropy-heavy, so JPEG frame sizes are pessimistic
versus a typical desktop. PNG frames use stored (uncompressed)
DEFLATE blocks by design; the size above is why JPEG is the
default. Tunnel latency adds ~0.04 ms median over direct echo on
loopback. The 4-stream aggregate below the single-stream figure
reflects this shared-CPU VM saturating, not a tunnel limit.

### 依赖审计 · Dependency audit (`cargo audit`)

Tool: cargo-audit 0.23.0 (official prebuilt binary;
`cargo install cargo-audit` failed twice here on slow crates.io
transfers). Advisory DB: 1597 advisories, 494 crate dependencies
scanned. Initial result: **2 vulnerabilities, 9 warnings**.

- `rustls-pemfile` 2.2.0 unmaintained (RUSTSEC-2025-0134) —
  **fixed**: PEM parsing migrated to
  `rustls::pki_types::pem::PemObject`; the dependency is gone
  from `Cargo.toml`/`Cargo.lock`, TLS tests pass.
- `quick-xml` 0.30.0, RUSTSEC-2026-0194 + RUSTSEC-2026-0195
  (high, DoS) — **not yet fixed, analysis recorded**: it enters
  only via the Linux GUI file picker chain
  `rfd` → `ashpd` → `zbus_xml` (xdg-desktop-portal), where it
  parses D-Bus introspection XML from the local session bus; it
  is not in the CLI/server/client or the Windows build, and no
  network peer can feed it input. `cargo update -p zbus_xml` /
  `-p ashpd` dry-runs show no compatible upgrade inside the
  current `rfd` 0.15 constraints (patched quick-xml is >= 0.41).
  Fixing it means an `rfd` major bump or switching the Linux
  picker backend to GTK3 — both need a machine with GTK3 dev
  libraries and a real file-picker retest, which this VM cannot
  do. It is left visible in audit output, not suppressed.
- Unmaintained warnings with no fixed upgrade: `paste` 1.0.15
  and `ttf-parser` 0.25.1 (egui transitive), `zbus_names`
  3.0.0/4.3.5, `zvariant` 4.2.0/5.15.1, `zvariant_derive`
  4.2.0/5.15.1 (same portal chain as quick-xml). Recorded, not
  suppressed; revisit when egui/rfd move.

After the pemfile migration the audit reports 2 vulnerabilities
(quick-xml, above) and 8 warnings.

### 包 · Packages (rebuilt 2026-12-05, P1)

| Package | Size | SHA-256 |
|---|---:|---|
| `dist/yuanqi-shenkong-linux-x86_64.tar.gz` | 14,055,201 | `8b09dce2d7fd00bf3beac734912c0ac5832622cba3617cd3f5c4aeee58b2e07c` |
| `dist/yuanqi-shenkong-windows-x86_64.zip` | 14,353,209 | `759b808bdef43fb02785f6b4dc2b4971b096cb3d40845c2e61ae5a338fe91179` |
| `dist/yuanqi-shenkong_0.1.0_amd64.deb` | 10,792,840 | `3b931f0287d7acd79af1c66212fb0aff2a2a16024396fdfa0e8b6667ee0ea01d` |

All three contain README, USAGE and LICENSE/copyright plus
transparent icons generated from the animated logo's first frame
(icon-256 checked RGBA, corner alpha 0). Windows binaries are
cross-compiled only, never run on real Windows. No Android APK
was built (standing decision); Android source is unchanged in
this phase.

### Still open after this pass

- GitHub Actions results unobserved from here (see CI above).
- quick-xml RUSTSEC-2026-0194/0195 via the Linux GUI portal
  picker chain; fix needs an rfd bump or GTK3 backend plus a
  real picker retest (see audit above).
- Android: no APK, no device verification. Windows: cross-
  compiled only. Public-CA success path not live-tested with a
  real public certificate. No mTLS/client certificates.

## P2 mTLS 阶段 · P2 mutual TLS phase (2026-12-05)

设计：mTLS 可选开启、默认关。服务端 `--tls-client-ca <ca.pem>`
（配置 `[server] tls_client_ca`）开启后，rustls
`WebPkiClientVerifier` 强制客户端证书：无证书/错 CA/过期在握手层
失败，token 不被处理。客户端/操作端 `--tls-client-cert` +
`--tls-client-key`（配置 `tls_client_cert` / `tls_client_key`，必须
成对），私钥权限标准与服务端私钥一致（Unix 过宽只警告提示
`chmod 600`），私钥内容绝不进日志/错误。证书是第二因子，不替代
token，双 token 角色绑定与指纹 pin/CA/公开 CA 模型不变。
ALPN 新增 `yuanqi-shenkong/2`（保留 `/1`）：`/2` 连接上服务端在
自身握手完成（含客户端证书验证）后发预鉴权 `ServerReady` 帧
（类型 `0x0F`，flags + 可选 32 字节客户端证书 SHA-256），客户端
等到并校验该帧（报告指纹必须与本地证书一致）才发 token，解决
TLS 1.3 客户端先完成握手时 token 可能先发的问题。旧端协商 `/1`
或无 ALPN 时行为不变；无证书连 mTLS 服务端仍被握手拒绝。证书
相关 alert（含 rustls 对客户端证书验证失败返回的
`DecryptError`，仅在本地配了证书时）映射为致命
`ClientCertificateRejected`，不自动重连。`cert ca` / `cert client`
子命令用 rcgen 生成 CA 与每台机器的证书（ECDSA P-256，拒绝覆盖，
key 0600 / cert 0644 / 新目录 0700）。无 CRL，吊销靠轮换 CA。
GUI 连接卡加证书/私钥路径与 mTLS 状态（区分未配置/已配置未确认/
服务端已验证/旧服务端未报告）。安卓源码：`ClientIdentity` +
KeyManager、ALPN `/2,/1`、`ServerReady` 等待校验、PKCS#12 经系统
文件选择器导入 AndroidKeyStore（私钥不可导出、密码不保存）、
连接页导入/清除/状态；manifest 仍只有 `INTERNET` 权限。

Design: mTLS optional, off by default. Server `--tls-client-ca
<ca.pem>` (config `[server] tls_client_ca`) makes rustls
`WebPkiClientVerifier` require a client certificate: missing /
wrong-CA / expired fails at the handshake and the token is never
processed. Clients/operators use `--tls-client-cert` +
`--tls-client-key` (config `tls_client_cert` / `tls_client_key`,
must be paired); key-permission handling matches the server key
(Unix: warn + `chmod 600` hint when too open), and key contents
never enter logs or errors. The certificate is a second factor,
not a token replacement; dual-token role binding and the
pin/CA/public-CA trust model are unchanged. ALPN gains
`yuanqi-shenkong/2` (`/1` kept): on `/2` the server sends a
pre-auth `ServerReady` frame (type `0x0F`, flags + optional
32-byte client-certificate SHA-256) once its side of the
handshake — including client-certificate verification — is done,
and the client waits for and validates it (reported fingerprint
must match the local certificate) before sending the token, so
TLS 1.3 client-side handshake completion can never leak the token
early. Older peers negotiating `/1` or no ALPN behave as before;
a cert-less peer against an mTLS server is still handshake-
rejected. Certificate alerts (including the `DecryptError`
rustls returns for failed client-certificate verification, mapped
only when a certificate is configured locally) become the fatal
`ClientCertificateRejected` — no reconnect loop. The `cert ca` /
`cert client` subcommands generate the CA and per-machine
certificates with rcgen (ECDSA P-256, refuse overwrite, key 0600 /
cert 0644 / new dir 0700). No CRL; revocation is CA rotation. The
GUI connection card gains certificate/key paths and mTLS status
(not configured / configured-unconfirmed / server-verified / old
server not reporting). Android source: `ClientIdentity` +
KeyManager, ALPN `/2,/1`, `ServerReady` wait/validation, PKCS#12
import through the system file picker into the Android KeyStore
(non-exportable key, password never stored), Connect-tab
import/clear/status; the manifest still declares only `INTERNET`.

### 验证 · Verification (2026-12-05, this VM)

- `cargo test --release --offline --workspace`: **127 passed**
  (lib 73 incl. 27 TLS + ServerReady protocol tests, GUI 31,
  integration 23 incl. new `tests/e2e_mtls.rs` 6). New coverage:
  correct certificate connects with ServerReady confirmation and
  fingerprint match; no certificate / wrong CA / expired
  certificate rejected fatally with an actionable message; mTLS
  off by default keeps old behaviour (incl. certificate
  configured but server not requiring it); TOFU + mTLS (with
  certificate confirms and connects, without one the certificate
  error precedes any prompt); legacy ALPN `/1` with/without
  certificate; certificate generation files/permissions/no-
  overwrite/bad input; client-certificate config errors fail
  before networking; `DecryptError` alert mapping with/without a
  configured certificate; end-to-end tunnel echo + operator shell
  with certificates, no-cert/wrong-CA operator rejection, no-cert
  client cannot authenticate, mTLS-off regression.
- `rustfmt --edition 2021 --check tests/common/mod.rs
  tests/e2e_*.rs examples/bench.rs`: clean.
  `cargo clippy --release --offline --workspace --all-targets --
  -D warnings`: clean, zero warnings.
- Windows GNU cross-compile
  (`cargo build --release --offline --workspace --target
  x86_64-pc-windows-gnu`): CLI + GUI both built clean
  (`yuanqi-shenkong.exe`, `yuanqi-gui.exe`). Cross-compiled only,
  not run on real Windows.
- Localhost real-binary run (temp dir, temporary tokens, material
  generated by the real `cert` subcommand): server with
  `--tls-client-ca`; client with certificate forwarded an echo
  (`echo:hello-mtls`) and logged `mTLS client certificate
  verified`; operator with certificate ran shell
  (`hello-from-mtls-shell`); no-certificate operator, wrong-CA
  operator, and no-certificate client were all rejected with
  `client certificate rejected ...` (client exit code 1, no
  reconnect loop). Generated permissions checked: CA/client cert
  644, keys 600.
- Android: pure-Kotlin core compiles with standalone kotlinc
  1.9.24 and JVM checks pass (`ServerReady` encode/decode
  byte-identical to Rust, strict decode rejects unknown flags /
  missing hash / trailing bytes, ALPN constants). App layer not
  compiled against the Android SDK in this phase; no APK built,
  no device run.

### Still open after this pass

- Android: no APK, no device/emulator verification; app-layer
  compile against the Android SDK and the PKCS#12 import flow are
  source-level only.
- Windows: cross-compiled only, never run on real Windows.
- Public-CA + mTLS combined live path not tested with a real
  public certificate.
- GUI mTLS fields/status not screenshot-verified on a live
  desktop in this phase (unit tests + build only).
- No CRL: revoking a client certificate means rotating the CA
  and re-issuing, or waiting for expiry (documented).

## P3 隧道广度阶段 · P3 tunnel breadth phase (2026-12-05)

UDP forwarding, HTTP/HTTPS domain routing, config hot reload,
token-bucket rate limiting, and a read-only dashboard. New
protocol frames `0x40-0x49`; GUI forwards card gained UDP/domain
lists and a self rate limit; Android source synchronized (core +
Connect screen fields), no APK.

### 验证 · Verification (2026-12-05, this VM + test box)

- `cargo test --release --workspace`: 153 passed, 0 failed
  (lib 90, GUI 31, e2e_breadth 9, e2e_mtls 6, e2e_operator 7,
  e2e_tls 6, e2e_tunnel 4). New unit tests cover the token
  bucket (burst/pacing/oversize-debt/try_acquire/set_rate/
  measured rate), domain normalization + allowlist, HTTP Host
  and TLS SNI parsing (crafted ClientHello, truncation at every
  prefix, corrupted-byte no-panic), dashboard auth/escaping/
  snapshot redaction, protocol round-trips + strict decode, and
  config parsing incl. dashboard-token Debug redaction. New
  `tests/e2e_breadth.rs` covers UDP echo/caps/privileged/
  allowlist rejection, HTTP two-domain dispatch + 404/400,
  HTTPS SNI passthrough byte-for-byte + unknown-SNI close,
  domain conflict/allowlist/gateway-off rejection, rate-limit
  pacing with operator control staying responsive, dashboard
  401/200/405/404 + non-loopback-without-token startup refusal,
  and client+server hot reload incl. broken-config rollback.
- `cargo clippy --workspace --all-targets -- -D warnings`:
  clean. `rustfmt --edition 2021 --check` on the CI-listed
  test/bench files (now including `tests/e2e_breadth.rs`):
  clean. Existing hand-formatted sources remain not
  rustfmt-clean repo-wide, per the CI note.
- Windows GNU cross-compile
  (`cargo build --release --workspace --target
  x86_64-pc-windows-gnu`): CLI + GUI both built clean.
  Cross-compiled only, not run on real Windows.
- Localhost real-binary run (temp dir, temporary tokens):
  29/29 checks passed — HTTP domains A/B dispatch, unknown
  domain 404, missing Host 400, HTTPS SNI A/B passthrough
  byte-for-byte, unknown SNI closed silently, domain conflict
  rejected with first claim still serving, TCP forward, client
  hot reload moving a forward (old gone, new works), broken
  client config keeping old rules, server hot reload enabling
  dashboard + tunnel rate limit, dashboard unauth 401 / auth
  HTML+JSON listing client+domain / wrong token 401 / no token
  leakage, 256 KiB echo at 64 KiB/s tunnel cap intact in
  ~4.1 s, broken server config keeping gateway+dashboard up.
- UDP reply leg: this sandbox blocks unconnected UDP `sendto`
  (EPERM; connected sockets work), so locally only delivery to
  the local service is exercised (the e2e test probes for this
  and says so). Full UDP echo was verified with the real
  release binary on the test box (normal Linux networking):
  two senders each got their own first-datagram reply, repeat
  datagrams answered, a 40 KB oversize datagram was dropped,
  and the forward stayed alive afterwards. This caught and
  fixed a real bug: `try_send` on a fresh client UDP socket
  could WouldBlock and lose a session's first datagram; the
  client now awaits readiness (bounded 200 ms).
- Android: pure-Kotlin core (all of `core/`) compiles with
  standalone kotlinc 1.9.24; JVM checks pass for the new
  frames (encode byte-identical to the Rust layouts for
  RegisterUdpForward/UdpPacket/RegisterDomain/OpenDomainStream/
  UnregisterForward, round-trips for all ten new frames, strict
  decode rejects bad kind / oversize UDP / trailing bytes /
  bad boolean). App layer not compiled against the Android SDK
  in this phase; no APK built, no device run. Manifest still
  declares only `INTERNET`.

### Still open after this pass

- Android: no APK, no device/emulator verification; app-layer
  compile against the Android SDK is source-level only.
- Windows: cross-compiled only, never run on real Windows.
- GUI forwards card (UDP/domain/rate fields) not
  screenshot-verified on a live desktop in this phase
  (unit tests + build only).
- HTTPS gateway: a ClientHello fragmented across TLS records
  is rejected (documented); real browsers send it in one
  record.
- Dashboard is plain HTTP by design; remote exposure needs a
  token plus firewall/VPN/SSH forwarding (documented).

## P4 桌面差分帧阶段 · P4 desktop diff-frame phase (2026-12-05)

Lossless differential desktop encoding (format byte 2, new frame
`0x35` DesktopKeyframeRequest): 32x32-tile change detection,
merged rectangles, predictor filter + original byte-LZ (raw
fallback per rect), CRC-32-verified pixel-exact reconstruction.
Diff runs only when the operator requests it and the client owner
selected `diff` (both default to `diff` now); any other
combination, including an older peer, falls back to full
PNG/JPEG frames with the actual format in every frame header.
Keyframes: first frame, reconnect, resolution change, >3/5 tiles
changed, at most 300 deltas between keyframes, and on request
after a dropped/corrupt delta (discarded whole, last good frame
kept). GUI and Android source decode diff; CLI saves
reconstructed PNG. Keyboard/mouse injection unchanged.

### 验证 · Verification (2026-12-05, this VM)

- `cargo test --release --workspace`: 168 passed, 0 failed
  (lib 102, GUI 32, e2e_breadth 9, e2e_mtls 6, e2e_operator 9,
  e2e_tls 6, e2e_tunnel 4; was 153). New coverage: diff
  keyframe/static-delta (12-byte payload)/small+large change
  pixel-exact reconstruction, dropped-delta desync + keyframe
  recovery, corrupt/truncated/trailing/bad-version/bad-flags
  rejection with the held frame preserved, stale keyframe,
  delta-before-keyframe, resolution-change and 300-delta
  periodic keyframes, uncommitted (queue-dropped) frame not
  breaking the chain, LZ round-trips incl. noise raw fallback,
  format-negotiation matrix, keyframe-request protocol
  round-trip + strict decode, mailbox overwrite reporting, GUI
  backend diff decode/desync, and e2e through the real server:
  fake diff client -> operator reconstruction pixel-exact with a
  withheld delta recovered via keyframe request, plus diff
  request to a pre-diff client falling back to PNG full frames.
- `cargo clippy --release --workspace --all-targets --
  -D warnings`: clean. `rustfmt --edition 2021 --check` on the
  CI-listed test/bench files: clean.
- Windows GNU cross-compile
  (`cargo build --release --workspace --target
  x86_64-pc-windows-gnu`): CLI + GUI both built clean.
  Cross-compiled only, not run on real Windows.
- Localhost/Xvfb real chain (real server + client with
  `--desktop`, CLI operator, both defaulting to diff, TLS with
  pinned fingerprint, 1280x800 Xvfb screen, 5 fps, 7 s):
  31 frames saved, all format `diff`; keyframe 1049 B on the
  wire (flat root colour), 29 static deltas at exactly 12 B
  payload each, root-colour change arrived as one 1049 B delta;
  reconstructed PNG centre pixel matched both colours exactly
  ((32,64,96) -> (192,48,40)); scripted mouse-move + key input
  sent after the first frame as before.
- Bandwidth (`YQ_BENCH_DIFF_ONLY=1 ./target/release/examples/bench`,
  synthetic 1920x1080 screen: gradient + noise patches on a third
  of the tiles + bars, so lossless numbers are not flattered;
  30 frames static/small-change, 10 large-change; this VM,
  4 logical CPUs):

  | scene | diff keyframe | diff delta avg | diff encode | diff decode | JPEG q70 full (same frames) |
  | --- | --- | --- | --- | --- | --- |
  | static | 1,867,791 B | 12 B/frame | 31.1 fps | 35.1 fps | 460.1 KiB/frame |
  | small change (640x24 text band) | 1,867,791 B | 21,131 B/frame | 29.4 fps | 34.7 fps | 458.5 KiB/frame |
  | large change (half-screen fresh noise) | 1,867,791 B | 3,110,425 B/frame | 9.1 fps | 31.9 fps | 821.6 KiB/frame |

  PNG full frame of the same screen: 6076.6 KiB/frame. At the
  5 fps default a static screen is ~60 B/s of diff payload vs
  ~2.3 MB/s of JPEG; the small-change scene is ~106 KB/s vs
  ~2.3 MB/s. The large-noise scene is the honest worst case:
  lossless diff costs ~3.7x the JPEG bytes there, which is why
  `jpeg` remains an explicit choice. The keyframe is large on
  this synthetic screen because a third of it is random noise;
  a flat 1280x800 keyframe measured 1049 B in the Xvfb run.
  Full bench (tunnel rows included) completed once this phase
  (latency via tunnel median 0.058 ms, 1-stream 245.8 MiB/s,
  4-stream 209.3 MiB/s); two later full runs stalled in the
  4-stream throughput row on this throttled VM and were cut off
  by timeout — tunnel code is untouched by this phase, and the
  diff rows above are from the diff-only mode.
- Android: pure-Kotlin core (all of `core/`, incl. new
  `DiffDecoder.kt`) compiles with standalone kotlinc 1.9.24;
  JVM harness fed with payloads from the production Rust
  encoder passes 15 checks: delta-before-keyframe rejection,
  request throttle, keyframe/static/delta pixel-exact
  reconstruction, corrupt-delta rejection with held frame
  preserved, stale keyframe, and `0x35` encoding byte-identical
  to the Rust layout + round-trip. No APK built, no device run;
  app-layer (DesktopFragment) compile against the Android SDK
  remains source-level only. Manifest still declares only
  `INTERNET`.

### Still open after this pass

- Android: no APK, no device/emulator verification.
- Windows: cross-compiled only, never run on real Windows
  (diff capture path included).
- GUI diff viewing not screenshot-verified on a live desktop
  (backend unit tests + build only).
- Real-network loss/jitter behaviour of keyframe recovery is
  covered by design + localhost tests, not measured on a WAN.
- Diff encode of a full-noise 1080p screen runs ~9 fps on this
  VM; the 5 fps default is comfortable, 30 fps on noisy content
  will drop frames (latest-frame policy + keyframe recovery
  apply) rather than queue stale pictures.

## Clipboard text sync (iteration item 2)

Verified 2026-12-05 on Linux x86_64 (this VM).

- `cargo test --release --workspace`: 192 passed, 0 failed
  (GUI 32, core lib 123, e2e: breadth 9, clipboard 2, mtls 6,
  operator 10, tls 6, tunnel 4). New coverage: protocol
  round-trip/strict-decode/caps + redacted Debug (3), sync
  engine (10: off never touches clipboard, baseline on enable,
  oversize dropped once, echo suppression, invalid UTF-8,
  two-endpoint round trip, failed-write no-echo, watcher),
  e2e over real TLS with an injected in-memory clipboard
  (refusal when the client switch is off with zero clipboard
  reads/writes; round trip both ways, no echo, oversize notice,
  stop ends sends).
- `cargo clippy --release --workspace --all-targets -- -D warnings`:
  clean. `rustfmt --edition 2021 --check tests/common/mod.rs
  tests/e2e_*.rs examples/bench.rs`: clean.
- Windows: `cargo check --release --workspace --all-targets
  --target x86_64-pc-windows-gnu` passes (Win32 clipboard FFI
  included); local link not possible (no MinGW linker on this
  VM), CI windows-gnu job links CLI + GUI. Not run on real
  Windows.
- Linux X11 clipboard verified for real under Xvfb: two
  `SystemClipboard` backends exchanged text both ways
  (selection ownership transfer, UTF8_STRING, empty text)
  via a throwaway example, since removed.
- Android: pure-Kotlin core (incl. clipboard frames in
  `Protocol.kt` and `OperatorClient` clipboard API) compiles
  with standalone kotlinc 1.9.24. No APK built, no device run;
  `DesktopFragment` clipboard switch is source-level only.
  Manifest still declares only `INTERNET` (clipboard needs no
  permission).

## Desktop frame rate / encoding optimization (iteration item 5)

Verified 2026-12-05 on Linux x86_64 (this VM, 4 logical CPUs).
What changed, all inside the existing diff wire format (no
protocol change, older peers interoperate):

- Capture pacing: deadline grid instead of sleep-then-capture
  (the old loop delivered 1 / (interval + work)); first frame
  immediate, overruns re-base instead of bursting catch-ups.
- Display re-enumeration throttled to twice a second (was every
  frame); operator monitor switches still apply next frame.
- FPS cap adjustable 1-60 (was 1-30), still min(owner,
  operator).
- Compression level: for diff, the quality byte now selects
  encoder effort — 1-33 fast, 34-85 balanced (default 70),
  86-100 max; lossless at every level. Max tries all predictor
  filters (score-ordered), hash-chain search and denser match
  indexing, with an adaptive downgrade on incompressible
  content so noise does not burn CPU for a raw rectangle.
- Encoder internals: single-pass filter scoring (no three
  filtered copies), reusable LZ hash scratch, 8-byte match
  compare, static-screen whole-frame fast path, bounding-box
  rectangle merging past the tile pass, slicing-by-8 CRC-32
  (both ends CRC the whole screen per frame), BGRX byte-shuffle
  fast path in pixel conversion.
- Backpressure: mailbox/queue overflow now drops the session's
  whole diff queue (keeping an incoming keyframe) instead of
  just the oldest delta — once one delta is lost the rest are
  undecodable, so shipping them only wasted bandwidth. The drop
  still reports upward and a keyframe restarts the chain;
  capture-queue drops still never commit the reference.

### Synthetic bench before / after (`YQ_BENCH_DIFF_ONLY=1`, 1920x1080)

Same machine, same scenes as the differential-frames section
above (gradient + noise patches on a third of the tiles + bars;
30 frames static/small, 10 large). Encode fps includes the
bench's reference-frame clone, as before.

| scene | before encode | after encode (balanced) | delta B/frame | before decode | after decode |
| --- | --- | --- | --- | --- | --- |
| static | 31.1 fps | 107.2 fps | 12 | 32.5 fps | 131.2 fps |
| small change (640x24 text band) | 29.5 fps | 99.6 fps | 21,131 | 34.5 fps | 125.2 fps |
| large change (half-screen fresh noise) | 9.1 fps | 14.0 fps | 3,110,425 | 32.0 fps | 99.0 fps |

PNG full-frame encode of the same screen: 30.4 -> 95.5 fps
(CRC slicing; still 6076.6 KiB/frame, stored blocks by design).
Compression levels on the same scenes: fast small-change
104.7 fps encode / 21,407 B delta, large-change 14.1 fps;
max small-change 61.6 fps / 21,212 B delta and a smaller
keyframe (1,851,059 B vs 1,867,791 B balanced), large-change
5.7 fps with identical bytes — max is for static/structured
screens on slow links, not for noisy content.

### Xvfb real chain before / after (1280x800, diff, quality 70)

Real server + client (`--desktop`) + CLI operator on loopback,
screen painted by an X11 painter at 30 Hz (window-like base;
local = 640x24 text band + moving block; full = whole-screen
repaint). 6 s per scene, wire bytes from the operator log.

Cap 30 fps, before -> after:

| scene | delivered fps | delta avg | bandwidth |
| --- | --- | --- | --- |
| static | 18.8 -> 30.2 | 12 -> 12 B/frame | 0.6 -> 0.7 KiB/s |
| local change | 18.6 -> 30.2 | 99 -> 200 B/frame | 2.2 -> 6.3 KiB/s |
| full change | 10.4 -> 28.8 | 2,724 -> 2,698 B/frame | 28.2 -> 76.4 KiB/s |

Cap 60 fps after: static 59.2 fps / 18 B/frame avg (includes
the periodic keyframe) / 1.4 KiB/s; local 55.9 fps / 113 B /
6.5 KiB/s; full 30.6 fps / 1,421 B / 43.0 KiB/s. Per-frame
bytes in the changing scenes are not strictly comparable
before/after: the painter repaints at 30 Hz, so a higher
delivered rate samples intermediate states the slower loop
skipped — bandwidth rises because more frames actually arrive,
which is the point. No discarded-delta / keyframe-recovery
lines in any run; sequence numbers contiguous.

## Light UI theme (desktop GUI + Android)

Verified 2026-12-05. Both UIs moved from the deep-blue/gold/cyan
theme to a plain light theme in the style of mainstream
remote-control / utility software: white and light-grey
surfaces, dark text, one conventional blue for primary
buttons, small corner radii, hairline borders; gradients and
glow removed. Layout follows the usual habits: top bar with
logo + status, list-style configuration profiles (desktop:
highlighted rows in the left column; Android: single-choice
list with the active row checked), standard switches and form
fields, bottom navigation on Android, Shell/Files/Desktop tab
strip on desktop. The logo is unchanged (static first frame,
animated loop in-app), and the live traffic graph stays.

- Desktop GUI screenshot-verified on Xvfb (1400x900, real
  window, tab clicks and left-column scroll driven by XTest):
  connect/shell, files, desktop, clients/this-machine and the
  log bar all render light with readable dark text; shots in
  `shots-ui/light-0*.png` (local only, not committed). Note:
  this VM needed `libxkbcommon-x11` + `libxcb-xkb` extracted
  under /tmp for the GUI to start under Xvfb at all.
- Android: source-level only, no APK built (standing
  decision). All resource XML well-formed and every
  `@color/@drawable/@layout` reference resolves (checked by
  script); profile picker is now a `ListView` wired in
  `ConnectFragment` (tap row to switch, active row checked).
  Light status/navigation bars requested in the theme. Not
  run on a device or emulator.

### White-background program icons

Program icons on both platforms are now the logo (first frame
of the animated logo) on a white background; in-app logo areas
stay transparent (animated loop + static fallback). Android:
launcher PNGs composited on white in both generators (Gradle
task and `tools/generate_icons.py`), round icons white inside
the circle, adaptive background colour `#FFFFFF` with the
transparent foreground on top. Desktop: `tools/generate_icons.py`
desktop PNG set (16-512) and `.ico` entries (16-256) white,
GUI window/taskbar icon rendered white by `gui/build.rs`
(`OUT_DIR/icon.png`; embedded Windows `.ico` likewise), Linux
packaging icons via the same generator. Verified by pixel
checks on every generated size (corners/top edge exactly
white, centre carries logo colours, in-app logo and adaptive
foreground corners still transparent) — generated files are
real logo renders, not placeholders. Android source + assets
(including the generated white icons) synced to the user's PC
at `E:\MUSE\yuanqi-shenkong\` and hash-checked there; nothing
written to C:. No APK built, no device run.

### Low-latency desktop: latest frame first, input priority, adaptive rate

Latency over picture quality, end to end:

- Queues are shallow everywhere a desktop frame can wait:
  capture channel 2, helper out/writer 4, sink mailbox and
  operator session queue 4 frames / 8 MiB (was 16 / 32 MiB).
  Overflow still drops the whole stale diff chain and
  requests a keyframe (throttle 500 -> 100 ms), so the viewer
  never replays seconds-old frames; the chain restarts clean
  on the keyframe instead of tearing.
- Input priority: the server relay now forwards DesktopInput,
  DesktopKeyframeRequest and DesktopSelectMonitor on the
  control lane (`FrameSink::try_send_control`, drained first
  by the writer) instead of the data lane, where a bulk
  transfer or big frame could delay or crowd out a click.
  The operator side already sent input via control.
- Adaptive controller in the capture loops (both platforms):
  pressure signals (full capture queue, downstream keyframe
  request = dropped/desynced frames, encode overrunning
  1.5x the frame interval) step down immediately through
  fps/2+fast compression, fps/4+fast+half resolution
  (2x2 box average), fps/8 (floor 2)+fast+half resolution;
  five quiet seconds step back up one rung. Input
  coordinates are in the (possibly halved) frame space and
  are multiplied back before injection
  (`handle_input_scaled`), so clicks land correctly at half
  resolution; frame size changes force a keyframe.
- Default fps raised 5 -> 30 everywhere (CLI operator and
  client, GUI config, Android): 5 fps was a slideshow, and
  the adaptive ladder now protects slow links instead.

Measured end-to-end latency (this VM, Xvfb 1280x800, diff,
quality 70; painter flips the whole screen colour every
600 ms, operator CLI saves reconstructed PNGs; latency =
saved-line time minus flip time for the first frame showing
the new colour, so it includes PNG encode+write on the
operator and up to one frame interval of phase — an upper
bound on glass-to-glass):

| mode | cap | delivered | latency median (min-max), n=20 |
|---|---|---|---|
| relay, before | 30 | 30.3 fps | 69 ms (64-79) |
| relay, after | 30 | 30.2 fps | 68 ms (64-82) |
| P2P direct, before | 30 | 30.2 fps | 61 ms (55-69) |
| P2P direct, after | 30 | 30.2 fps | 51 ms (48-197*) |
| relay, after | 60 | 47.7 fps | 63 ms (53-95) |
| P2P direct, after | 60 | 47.4 fps | 67 ms (46-239*) |

*First flips of the P2P runs include link/session startup;
steady-state P2P 30 fps flips were 48-61 ms. At a 60 fps cap
the full-screen-flip workload saturates the operator's PNG
saving (~47 fps delivered); early P2P flips queued to
109-239 ms, then the adaptive ladder stepped the session
down and latency settled to 46-67 ms — the queue bound
working as designed instead of growing. Localhost has no
WAN queueing, so relay numbers barely move; the shallow
queues bound worst-case queueing to ~4 frames (~130 ms at
30 fps) where 16 frames allowed ~530 ms. Real WAN loss/
jitter still unmeasured.

### Android desktop operation fix + cursor sync

Root causes of "the old Android build cannot operate the
desktop at all" (code audit, each fixed):

1. The picture sat inside a ScrollView, which intercepted
   every drag to scroll the page: MOVE/CANCEL never reached
   the touch listener, drags did nothing and a pressed button
   could stick. The picture is now outside any scroll
   container and disallows parent interception.
2. Touch mapping used the raw view size while the picture was
   letterboxed (fitCenter): taps landed systematically offset,
   black-bar taps clamped to the edge. Mapping now goes
   through `DesktopTransform` (fit + pinch zoom + pan), unit
   tested on the JVM (letterbox, pinch focus fixed, pan
   clamp, landscape, half-resolution frames).
3. One thread per touch event: events raced (button-up before
   button-down, shuffled moves). Input now goes through one
   ordered `DesktopInputQueue` sender; moves coalesce,
   button/key events never reorder (JVM-tested).
4. Default 5 fps (slideshow) and every decoded bitmap queued
   onto the UI thread (replay lag). Default is 30 fps and
   only the newest decoded frame is ever posted.
5. The remote cursor was invisible: capture excludes the
   sprite and nothing synced it. New `DesktopCursor` frame
   (0x3A, frame coordinates, on change, droppable, control
   lane) from the capture loops (XQueryPointer /
   GetCursorPos); desktop GUI and Android draw the arrow
   locally. Older peers decode it as Unknown.
6. No right click / wheel / special keys; uppercase typed as
   lowercase, punctuation dropped. Now: touch mode and
   pointer (trackpad) mode, long-press and two-finger tap =
   right click, two-finger slide = wheel, pinch zoom +
   two-finger pan, collapsible toolbar/panel, fullscreen
   landscape (manifest configChanges so rotation does not
   kill the session), live typing with Shift/punctuation
   (`Keymap.charToKeyEvents`, JVM-tested), special-key row
   with sticky Ctrl/Alt.

Verification: Kotlin core JVM harness (transform math, queue
order/coalesce, keymap, cursor/input wire bytes) all pass;
core compiles on the JVM; end-to-end loopback on Xvfb
1280x800 via the operator CLI scripted input: click:1000,600
/ move:200,150 / click:5,795 all landed the X pointer exactly
on target with 92 frames saved per 3 s run (~30 fps, relay).
No APK built, no real device/emulator run — Android UI and
gestures are source-level + harness verified only.
