#!/usr/bin/env bash
# pack-windows.sh — package the 元启深空 Windows release as a .zip.
#
# Contents: the Windows CLI .exe (required, MinGW cross-build),
# the desktop GUI .exe (optional — included only if it has been built),
# and README.md.
# Output: yuanqi-shenkong-windows-x86_64.zip
#
# Run on Linux after the cross-build; the .zip is what Windows users
# download and unzip. Override inputs with env vars:
#   CLI_EXE, GUI_EXE, README, OUT_DIR, VERSION
#
# Only needs: zip, sha256sum, python3 (standard library only;
# generates the .ico from assets/logo.png.b64). No network.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CLI_EXE="${CLI_EXE:-$ROOT/target/x86_64-pc-windows-gnu/release/yuanqi-shenkong.exe}"
GUI_EXE="${GUI_EXE:-$ROOT/target/x86_64-pc-windows-gnu/release/yuanqi-gui.exe}"
README="${README:-$ROOT/README.md}"
OUT_DIR="${OUT_DIR:-$ROOT/dist}"
VERSION="${VERSION:-$(sed -n 's/^version = "\(.*\)"/\1/p' "$ROOT/Cargo.toml" | head -n 1)}"
NAME="yuanqi-shenkong-windows-x86_64"

# --- check inputs -----------------------------------------------------------
command -v zip >/dev/null 2>&1 || { echo "error: zip not found in PATH" >&2; exit 1; }
command -v sha256sum >/dev/null 2>&1 || { echo "error: sha256sum not found in PATH" >&2; exit 1; }

if [ ! -f "$CLI_EXE" ]; then
    echo "error: Windows CLI exe not found: $CLI_EXE" >&2
    echo "build it first: cargo build --release --target x86_64-pc-windows-gnu" >&2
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

cp "$CLI_EXE" "$STAGING/$NAME/yuanqi-shenkong.exe"

if [ -f "$GUI_EXE" ]; then
    cp "$GUI_EXE" "$STAGING/$NAME/yuanqi-gui.exe"
    echo "including GUI exe: $GUI_EXE"
else
    echo "warning: GUI exe not found at $GUI_EXE — skipping it (not built yet)"
fi

# Windows icon (multi-size .ico generated from the base64 master
# logo, assets/logo.png.b64; the GUI exe also embeds it).
command -v python3 >/dev/null 2>&1 || { echo "error: python3 not found in PATH (needed to generate the icon)" >&2; exit 1; }
python3 "$ROOT/tools/generate_icons.py" ico "$STAGING/$NAME/yuanqi-shenkong.ico" >/dev/null
echo "including generated yuanqi-shenkong.ico"

cp "$README" "$STAGING/$NAME/README.md"
# License terms must accompany distribution (PolyForm Noncommercial).
cp "$ROOT/LICENSE" "$STAGING/$NAME/LICENSE"
if [ -f "$ROOT/USAGE.md" ]; then
    cp "$ROOT/USAGE.md" "$STAGING/$NAME/USAGE.md"
fi

# --- pack -------------------------------------------------------------------
OUT="$OUT_DIR/$NAME.zip"
rm -f "$OUT"
(cd "$STAGING" && zip -qr "$OUT" "$NAME")

echo "version: ${VERSION:-unknown}"
echo "output:  $OUT"
echo "size:    $(du -h "$OUT" | cut -f1) ($(stat -c %s "$OUT") bytes)"
echo "sha256:  $(sha256sum "$OUT" | cut -d' ' -f1)"
echo "contents:"
unzip -l "$OUT" 2>/dev/null || zipinfo "$OUT"
