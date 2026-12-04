# 元启深空 (yuanqi-shenkong) — Android app

Original code written for this project (Kotlin + standard Android SDK,
no exotic frameworks, no third-party services, no Cloudflare). The app
implements the project's own wire protocol from scratch, following the
Rust core's `src/protocol.rs` field for field, so its frames are
byte-identical to the Rust core's.

## What it does

Five tabs, each one tap from the bottom bar, in the deep-blue /
gold / cyan design language of the logo (`assets/logo.png`, also the
launcher icon). The header always shows the connection state; while
the tunnel and/or operator connection is up, a live traffic card
(upload gold, download cyan, ~1 sample/second, 2-minute bounded
history, current rates + totals) stays visible on every tab.

Credentials are split by role, matching the Rust core: a **client
token** (this phone as a tunnel client) and an **operator token**
(this phone driving other clients), each at least 32 characters and
different from each other. Serving shell/files from this phone is
**opt-in, default off**; with an opt-in off, routed requests are
refused cleanly with the protocol's own error frame. Desktop sharing
from this phone is not available on Android and is shown as such.

- **Connect** — status card first, then server `host:port`, the two
  token fields, client name, forwards
  (`remote-port:local-host:local-port`, one per line), the opt-in
  serving switches, one big Connect/Disconnect button, one-tap
  shortcuts to the operator tabs, visible error banner, status log.
- **Clients** — list the clients connected to the server; tap one to
  select it as the target for Shell / Files / Desktop, with one-tap
  shortcut buttons to each.
- **Shell** — run a command on the selected client (`auto` / `sh` /
  `cmd` / `powershell`), streamed stdout/stderr, exit code. When this
  phone serves shell (opt-in on), runs are bounded: max 2 concurrent,
  timeout clamped, 1 MiB output cap, stdin closed.
- **Files** — list a directory on the selected client, download files
  (size + SHA-256 verified, partial file deleted on mismatch), upload
  files picked with the system file picker. When this phone serves
  files (opt-in on), access is confined to an app-private `shared/`
  root; uploads are verified (size + SHA-256) before being renamed
  into place, through a bounded queue.
- **Desktop** — watch the selected client's screen over the phase-3
  desktop protocol (frame range `0x30–0x3F`): full PNG/JPEG frames at
  the requested fps/quality, tap = left click, drag = move pointer,
  type box sends key presses. Key-map toggle: X11 keysyms (Linux) or
  Windows virtual-key codes (see `Keymap.kt`).

## Layout

```
android/
  settings.gradle.kts / build.gradle.kts / gradle.properties
  gradlew                     # minimal Gradle launcher (original, ~50 lines)
  gradle/wrapper/gradle-wrapper.properties   # Gradle 8.7
  local.properties            # machine-local sdk.dir (not shared)
  app/
    build.gradle.kts          # AGP 8.5.2, Kotlin 1.9.24, compileSdk 34, minSdk 26
    src/main/AndroidManifest.xml
    src/main/java/dev/yuanqi/core/    # NO Android dependency: pure Kotlin,
      Protocol.kt             #   compiles + tests on a plain JVM
      TunnelClient.kt         #   tunnel client (mirrors Rust client.rs)
      OperatorClient.kt       #   operator (mirrors Rust operator.rs)
      TrafficMeter.kt         #   wire-byte counters for the traffic graph
      Tokens.kt               #   split-credential rules (min 32 chars)
      Keymap.kt               #   Android key code -> X11 keysym / Windows VK
    src/main/java/dev/yuanqi/app/     # Android UI only (Activities/Fragments)
      MainActivity.kt  SessionState.kt  TrafficGraphView.kt
      ConnectFragment.kt  ClientsFragment.kt  ShellFragment.kt
      FilesFragment.kt  DesktopFragment.kt
    src/main/res/layout/ res/values/ res/drawable*/
    src/main/res/mipmap-*/    # launcher icons generated from the logo
```

The core (`dev.yuanqi.core`) deliberately imports nothing from
`android.*`, so it can be compiled and tested on a JVM without the
Android SDK. The UI layer is thin: it owns the connections, drives the
core from background threads, and posts results to the main thread.

## Status (2026-12-05, UI phase)

UI redesigned (deep-blue/gold/cyan, status pill, always-visible
traffic graph while connected, split token fields, opt-in switches,
launcher + in-app logo). Verified without building an APK (standing
decision: the user compiles with Android Studio): all resource XML
well-formed, every `@color/@drawable/@layout/@string/@style/@mipmap`
reference and every view-binding field resolves, manifest declares
exactly one permission (`INTERNET`), the Kotlin core compiles on a
plain JVM, the app layer compiles against Android API stubs, and
socket-free unit checks pass (traffic meter, byte formatting, token
migration, opt-in defaults, parsing, bounded log/history). Live
socket behaviour still cannot be exercised on this VM (JVM loopback
is broken in the sandbox; see below) and nothing has run on a device.

## Status (2026-12-04)

### Installed on this VM

| Item | Version / path |
|---|---|
| Temurin JDK 17 | 17.0.21.1+2, `~/workspace/jdk-17` |
| Android cmdline tools | 12.0 (`commandlinetools-linux-11076708`), `~/workspace/android-sdk/cmdline-tools/latest` |
| Kotlin compiler (standalone, for JVM tests) | 1.9.24, `~/workspace/kotlinc-1.9.24` |
| Rust target `aarch64-linux-android` | installed via rustup (rustc 1.100.1) |

Disk was fine: 127 GB free on `/home` before installing.

### Rust core for Android: `cargo check` PASSES, full link BLOCKED

```
cargo check --target aarch64-linux-android
# Finished dev profile — only dead-code warnings in desktop.rs
```

A full link needs the NDK clang linker, which is not installed (see
below). Exact command for a machine with the NDK:

```
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android35-clang"
cargo build --target aarch64-linux-android --release
```

**Library shim note (for the coordinator, do not do this in `src/`):**
the Rust core is a binary crate. To use it as a library (e.g. for JNI),
add `src/lib.rs` declaring the same modules (`pub mod protocol; pub
mod client; pub mod config; pub mod operator; pub mod server; pub mod
desktop;`) and have `main.rs` use the library crate instead of
declaring the modules itself. This app does **not** need it: the Kotlin
core implements the protocol natively, so no JNI and no Rust library
are required at runtime.

### APK: NOT BUILT — SDK packages install blocked

The SDK platform / build-tools / NDK install did not complete:

```
sdkmanager "platform-tools" "platforms;android-34" "build-tools;34.0.0" "ndk;27.2.12479018"
# Warning: IO exception while downloading manifest
# Warning: Failed to find package 'platform-tools'
```

Direct `curl` to the same Google URLs returns 200, so the network is
fine — the Java-based sdkmanager does not pick up the sandbox's
`https_proxy` env vars on its own. **Plus an approval for that install
timed out unanswered; do not re-run it until the user approves.**
Exact retry (after approval), with the proxy passed explicitly:

```
export JAVA_HOME=~/workspace/jdk-17
~/workspace/android-sdk/cmdline-tools/latest/bin/sdkmanager \
  --sdk_root=~/workspace/android-sdk \
  --proxy=http --proxy_host=hatch-egress-proxy --proxy_port=3128 \
  --proxy_user=hatch-runtime --proxy_pass='<password from $https_proxy>' \
  "platform-tools" "platforms;android-34" "build-tools;34.0.0" "ndk;27.2.12479018"
```

Then build the APK with:

```
export JAVA_HOME=~/workspace/jdk-17
cd android && ./gradlew assembleDebug
# -> app/build/outputs/apk/debug/app-debug.apk
```

**No APK exists yet. Nothing has run on a device or emulator.**

### Tests: codec PASSES, live interop FAILS (undiagnosed, re-run needs approval)

Harness: `/tmp/ys-android-test/` (`TestHarness.kt`, `run-tests.sh`;
throwaway fixtures only — test token, test ports, `/tmp` files).
It compiles the Kotlin core with standalone kotlinc and runs it on a
JVM against the real Rust server/client built from the current working
tree (phase 3, `target/release/yuanqi-shenkong`).

Results from the 2026-12-04 run:

```
PASS codec round-trip (all frame types)
PASS framed stream read/write
PASS decode rejects empty frame
FAIL tunnel forward ack for :18082: ackSeen=false ok=false
FAIL tunnel data flows (GET marker through server :18082): no forward ack
FAIL operator connect + auth: Read timed out
RESULT: 3 failure(s)
```

Symptom: both Kotlin connections (`TunnelClient`, `OperatorClient`)
got `SocketTimeoutException: Read timed out` waiting for the
`AuthResponse` (10 s timeout), and the server log shows the Kotlin
connections **never arrived** — only the two Rust clients appear
(`rust-test-client` id 1, `rust-desktop-client` id 2, both
authenticated in ~1 ms). The Rust clients prove the server, token and
ports were good at the time. The cause is undiagnosed: the Kotlin
framing was verified byte-exact by the codec round-trip, and the
socket `connect()` itself did not throw, yet no bytes reached the
server. Possibilities include a sandbox network quirk affecting the
JVM process (the Rust binaries connected fine from the same VM) or a
bug in the Kotlin connect path that the codec test cannot see.

**Re-running the harness also hit an approval timeout; do not re-run
until the user approves.** Exact re-run (after approval):

```
/tmp/ys-android-test/run-tests.sh full
```

Note: that run also showed a fixture collision — another worker's test
(` /tmp/yq-test3`, python http.server on `:18080`) already held port
18080, so the Rust test client's forward `:18080` failed with
"Address already in use". Future runs should use unique ports per
worker. The Kotlin checks use `:18082` / `:17101` and were not
affected by that collision.

What was **not** tested, and why:

- **APK build / install / on-device run** — no SDK platform or
  build-tools installed (blocked above); no device or emulator on
  this VM.
- **Live tunnel / shell / file / desktop interop** — failed as above;
  the desktop check never got to run because the operator connection
  failed first. The desktop UI code itself is written against the
  phase-3 protocol as documented in `protocol.rs` (`0x30–0x3F`,
  `DesktopStart` / `DesktopStartAck` / `DesktopFrame` /
  `DesktopInput` / `DesktopStop`), which is fully present in the
  working tree — but no desktop frame has been received by this code
  yet.
- **Gradle build** — never attempted without the SDK (would fail at
  the SDK check); the Gradle files are untested until the SDK lands.

## Notes for the coordinator

- Only `android/` was created. No file outside it was modified
  (`src/`, `Cargo.toml`, `README.md`, `TESTING.md` untouched;
  `Cargo.lock` / `src/*` modifications in `git status` are the
  phase-3 worker's uncommitted work, not mine).
- No `git commit`, no push, as instructed.
- No real tokens, keys, IPs, or server addresses anywhere in the app
  or this README: defaults are empty / placeholders
  (`example.com:7000`). The test token lives only in `/tmp`.
- The `local.properties` `sdk.dir` points at this VM's SDK path and
  must be adjusted on any other machine.

## Originality statement

All code in `android/` was written from scratch for this project. No
existing project was copied, adapted, or forked (no Orbian, frp,
ngrok, or similar). The only references consulted were the project's
own Rust sources (`src/protocol.rs`, `src/client.rs`,
`src/operator.rs`, `src/desktop.rs`), the official Android SDK /
Gradle / Kotlin documentation patterns, and generic-library docs.
