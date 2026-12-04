#!/usr/bin/env bash
# pack-linux.sh — package the 元启深空 Linux release as a .tar.gz.
#
# Contents: the Linux CLI binary (required), the desktop GUI binary
# (optional — included only if it has been built), and README.md.
# Output: yuanqi-shenkong-linux-x86_64.tar.gz
#
# Run from anywhere; paths default to this repository. The coordinator
# runs this after all builds finish. Override inputs with env vars:
#   CLI_BIN, GUI_BIN, README, OUT_DIR, VERSION
#
# Only needs: tar, sha256sum, du (standard on any Linux box).
# No network, no third-party service, no Cloudflare.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CLI_BIN="${CLI_BIN:-$ROOT/target/release/yuanqi-shenkong}"
GUI_BIN="${GUI_BIN:-$ROOT/target/release/yuanqi-gui}"
README="${README:-$ROOT/README.md}"
OUT_DIR="${OUT_DIR:-$ROOT/dist}"
VERSION="${VERSION:-$(sed -n 's/^version = "\(.*\)"/\1/p' "$ROOT/Cargo.toml" | head -n 1)}"
NAME="yuanqi-shenkong-linux-x86_64"

# --- check inputs -----------------------------------------------------------
command -v tar >/dev/null 2>&1 || { echo "error: tar not found in PATH" >&2; exit 1; }
command -v sha256sum >/dev/null 2>&1 || { echo "error: sha256sum not found in PATH" >&2; exit 1; }

if [ ! -x "$CLI_BIN" ]; then
    echo "error: Linux CLI binary not found or not executable: $CLI_BIN" >&2
    echo "build it first: cargo build --release" >&2
    exit 1
fi
if [ ! -f "$README" ]; then
    echo "error: README.md not found: $README" >&2
    exit 1
fi

mkdir -p "$OUT_DIR"

# --- stage ------------------------------------------------------------------
STAGING="$(mktemp -d)"
trap 'rm -rf "$STAGING"' EXIT
mkdir -p "$STAGING/$NAME"

cp "$CLI_BIN" "$STAGING/$NAME/yuanqi-shenkong"
chmod 755 "$STAGING/$NAME/yuanqi-shenkong"

if [ -x "$GUI_BIN" ]; then
    cp "$GUI_BIN" "$STAGING/$NAME/yuanqi-gui"
    chmod 755 "$STAGING/$NAME/yuanqi-gui"
    echo "including GUI binary: $GUI_BIN"
else
    echo "warning: GUI binary not found at $GUI_BIN — skipping it (not built yet)"
fi

# Icons + desktop entry (derived from assets/logo.png).
if [ -d "$ROOT/assets/icons" ]; then
    mkdir -p "$STAGING/$NAME/icons"
    cp "$ROOT"/assets/icons/icon-*.png "$STAGING/$NAME/icons/"
    cp "$ROOT/packaging/yuanqi-shenkong.desktop" "$STAGING/$NAME/"
    echo "including icons + desktop entry"
fi

cp "$README" "$STAGING/$NAME/README.md"
# License terms must accompany distribution (PolyForm Noncommercial).
cp "$ROOT/LICENSE" "$STAGING/$NAME/LICENSE"
if [ -f "$ROOT/USAGE.md" ]; then
    cp "$ROOT/USAGE.md" "$STAGING/$NAME/USAGE.md"
fi

# --- pack -------------------------------------------------------------------
OUT="$OUT_DIR/$NAME.tar.gz"
tar -czf "$OUT" -C "$STAGING" "$NAME"

echo "version: ${VERSION:-unknown}"
echo "output:  $OUT"
echo "size:    $(du -h "$OUT" | cut -f1) ($(stat -c %s "$OUT") bytes)"
echo "sha256:  $(sha256sum "$OUT" | cut -d' ' -f1)"
echo "contents:"
tar -tzf "$OUT"
