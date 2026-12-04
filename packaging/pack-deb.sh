#!/usr/bin/env bash
# pack-deb.sh — package the 元启深空 Linux CLI as a .deb (Debian/Ubuntu).
#
# Installs: /usr/bin/yuanqi-shenkong and
# /usr/share/doc/yuanqi-shenkong/README.md, plus a minimal DEBIAN/control.
# Output: yuanqi-shenkong_<version>_amd64.deb
#
# The GUI is NOT in this package: the .deb ships the CLI only, so a
# server install stays small. The GUI ships in the .tar.gz instead.
# Override inputs with env vars: CLI_BIN, README, OUT_DIR, VERSION.
#
# Only needs: dpkg-deb, sha256sum. No network, no third-party service.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CLI_BIN="${CLI_BIN:-$ROOT/target/release/yuanqi-shenkong}"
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
