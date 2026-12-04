#!/usr/bin/env bash
# pack-deb.sh — package the 元启深空 Linux CLI as a .deb (Debian/Ubuntu).
#
# Installs: /usr/bin/yuanqi-shenkong and
# /usr/share/doc/yuanqi-shenkong/README.md, plus a minimal DEBIAN/control.
# Output: yuanqi-shenkong_<version>_amd64.deb
#
# When the GUI binary has been built it is included too, with a
# desktop entry (/usr/share/applications/yuanqi-shenkong.desktop)
# and hicolor icons generated from assets/logo.png.b64 (the logo
# is stored as base64 text); without a GUI
# binary the package stays CLI-only (small server install).
# Override inputs with env vars: CLI_BIN, GUI_BIN, README, OUT_DIR, VERSION.
#
# Only needs: dpkg-deb, sha256sum, python3 (standard library
# only; generates the icons). No network, no third-party service.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CLI_BIN="${CLI_BIN:-$ROOT/target/release/yuanqi-shenkong}"
GUI_BIN="${GUI_BIN:-$ROOT/target/release/yuanqi-gui}"
README="${README:-$ROOT/README.md}"
OUT_DIR="${OUT_DIR:-$ROOT/dist}"
VERSION="${VERSION:-$(sed -n 's/^version = "\(.*\)"/\1/p' "$ROOT/Cargo.toml" | head -n 1)}"

# --- check inputs -----------------------------------------------------------
command -v dpkg-deb >/dev/null 2>&1 || {
    echo "error: dpkg-deb not found — install dpkg-dev, or use pack-linux.sh for the .tar.gz instead" >&2
    exit 1
}
command -v sha256sum >/dev/null 2>&1 || { echo "error: sha256sum not found in PATH" >&2; exit 1; }

if [ -z "$VERSION" ]; then
    echo "error: could not read version from $ROOT/Cargo.toml (set VERSION=... to override)" >&2
    exit 1
fi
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
# dpkg-deb refuses a staging tree whose top directory is too locked down
# (mktemp makes 0700; dpkg-deb wants 0755-0775), so set modes explicitly.
chmod 755 "$STAGING"
mkdir -p "$STAGING/DEBIAN" "$STAGING/usr/bin" "$STAGING/usr/share/doc/yuanqi-shenkong"
chmod 755 "$STAGING/DEBIAN" "$STAGING/usr" "$STAGING/usr/bin" \
    "$STAGING/usr/share" "$STAGING/usr/share/doc" "$STAGING/usr/share/doc/yuanqi-shenkong"

cat > "$STAGING/DEBIAN/control" <<EOF
Package: yuanqi-shenkong
Version: $VERSION
Section: net
Priority: optional
Architecture: amd64
Maintainer: yuanqi-shenkong
Description: Self-contained intranet tunnel and remote control tool
 Yuanqi Shenkong is a single-binary tunnel (TCP port forwarding) and
 remote control tool (remote shell, file access, remote desktop) written
 in Rust. It runs its own server — no Cloudflare, no third-party service.
 .
 See /usr/share/doc/yuanqi-shenkong/README.md for usage.
EOF

cp "$CLI_BIN" "$STAGING/usr/bin/yuanqi-shenkong"
chmod 755 "$STAGING/usr/bin/yuanqi-shenkong"

if [ -x "$GUI_BIN" ]; then
    cp "$GUI_BIN" "$STAGING/usr/bin/yuanqi-gui"
    chmod 755 "$STAGING/usr/bin/yuanqi-gui"
    mkdir -p "$STAGING/usr/share/applications"
    chmod 755 "$STAGING/usr/share/applications"
    cp "$ROOT/packaging/yuanqi-shenkong.desktop" \
        "$STAGING/usr/share/applications/yuanqi-shenkong.desktop"
    chmod 644 "$STAGING/usr/share/applications/yuanqi-shenkong.desktop"
    command -v python3 >/dev/null 2>&1 || { echo "error: python3 not found in PATH (needed to generate icons)" >&2; exit 1; }
    ICON_TMP="$(mktemp -d)"
    python3 "$ROOT/tools/generate_icons.py" desktop-png "$ICON_TMP" >/dev/null
    for size in 16 24 32 48 64 128 256 512; do
        dir="$STAGING/usr/share/icons/hicolor/${size}x${size}/apps"
        mkdir -p "$dir"
        cp "$ICON_TMP/icon-$size.png" "$dir/yuanqi-shenkong.png"
        chmod 644 "$dir/yuanqi-shenkong.png"
    done
    rm -rf "$ICON_TMP"
    chmod -R a+rX "$STAGING/usr/share/icons" "$STAGING/usr/share/applications"
    echo "including GUI binary + desktop entry + icons"
else
    echo "warning: GUI binary not found at $GUI_BIN — CLI-only package"
fi
cp "$README" "$STAGING/usr/share/doc/yuanqi-shenkong/README.md"
chmod 644 "$STAGING/usr/share/doc/yuanqi-shenkong/README.md"
cp "$ROOT/LICENSE" "$STAGING/usr/share/doc/yuanqi-shenkong/copyright"
chmod 644 "$STAGING/usr/share/doc/yuanqi-shenkong/copyright"
if [ -f "$ROOT/USAGE.md" ]; then
    cp "$ROOT/USAGE.md" "$STAGING/usr/share/doc/yuanqi-shenkong/USAGE.md"
    chmod 644 "$STAGING/usr/share/doc/yuanqi-shenkong/USAGE.md"
fi

# --- pack -------------------------------------------------------------------
OUT="$OUT_DIR/yuanqi-shenkong_${VERSION}_amd64.deb"
dpkg-deb --build "$STAGING" "$OUT" >/dev/null

echo "version: $VERSION"
echo "output:  $OUT"
echo "size:    $(du -h "$OUT" | cut -f1) ($(stat -c %s "$OUT") bytes)"
echo "sha256:  $(sha256sum "$OUT" | cut -d' ' -f1)"
echo "contents:"
dpkg-deb --contents "$OUT"
