#!/usr/bin/env python3
"""Generate every 元启深空 icon from the base64 master logo.

The repository stores the logo as text (`assets/logo.png.b64`, the
1000x1000 first frame of the animated logo, base64-encoded) so the
whole source tree stays UTF-8. Program icons (Android launcher /
round / adaptive, desktop PNG set, Windows .ico) are the logo
composited on a white background; only the in-app logo images
stay transparent. All derived icons are generated at
build/packaging time:

  generate_icons.py desktop <dir>   icon-<size>.png set + .ico
  generate_icons.py ico <path>      multi-size Windows .ico only
  generate_icons.py android <res>   launcher/round/adaptive/in-app PNGs
  generate_icons.py logo <path>     the decoded master PNG itself

Pure Python 3 standard library (zlib/struct/base64): no Pillow, no
network. Original code written for this project.
"""

import base64
import math
import os
import struct
import sys
import zlib

DESKTOP_SIZES = [16, 24, 32, 48, 64, 128, 256, 512]
ICO_SIZES = [16, 24, 32, 48, 64, 128, 256]
ANDROID_MIPMAPS = [
    ("mipmap-mdpi", 48),
    ("mipmap-hdpi", 72),
    ("mipmap-xhdpi", 96),
    ("mipmap-xxhdpi", 144),
    ("mipmap-xxxhdpi", 192),
]


# ---------------------------------------------------------------- PNG codec

def decode_png(data):
    """Decode an 8-bit PNG to (width, height, RGBA bytearray)."""
    if data[:8] != b"\x89PNG\r\n\x1a\n":
        raise ValueError("not a PNG file")
    pos = 8
    width = height = bit_depth = color_type = None
    palette = None
    transparency = None
    idat = bytearray()
    while pos < len(data):
        (length,) = struct.unpack(">I", data[pos:pos + 4])
        kind = data[pos + 4:pos + 8]
        chunk = data[pos + 8:pos + 8 + length]
        pos += 12 + length
        if kind == b"IHDR":
            width, height, bit_depth, color_type = struct.unpack(">IIBB", chunk[:10])
            if chunk[10] != 0 or chunk[11] != 0 or chunk[12] != 0:
                raise ValueError("unsupported PNG compression/filter/interlace")
        elif kind == b"PLTE":
            palette = chunk
        elif kind == b"tRNS":
            transparency = chunk
        elif kind == b"IDAT":
            idat += chunk
        elif kind == b"IEND":
            break
    if bit_depth != 8:
        raise ValueError("only 8-bit PNGs are supported")
    channels = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}[color_type]
    raw = zlib.decompress(bytes(idat))
    stride = width * channels
    rows = []
    prev = bytearray(stride)
    offset = 0
    for _ in range(height):
        ftype = raw[offset]
        offset += 1
        line = bytearray(raw[offset:offset + stride])
        offset += stride
        if ftype == 1:  # Sub
            for i in range(channels, stride):
                line[i] = (line[i] + line[i - channels]) & 0xFF
        elif ftype == 2:  # Up
            for i in range(stride):
                line[i] = (line[i] + prev[i]) & 0xFF
        elif ftype == 3:  # Average
            for i in range(stride):
                left = line[i - channels] if i >= channels else 0
                line[i] = (line[i] + ((left + prev[i]) >> 1)) & 0xFF
        elif ftype == 4:  # Paeth
            for i in range(stride):
                a = line[i - channels] if i >= channels else 0
                b = prev[i]
                c = prev[i - channels] if i >= channels else 0
                p = a + b - c
                pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
                pred = a if (pa <= pb and pa <= pc) else (b if pb <= pc else c)
                line[i] = (line[i] + pred) & 0xFF
        elif ftype != 0:
            raise ValueError("unknown PNG filter %d" % ftype)
        rows.append(line)
        prev = line
    rgba = bytearray(width * height * 4)
    for y, line in enumerate(rows):
        base = y * width * 4
        for x in range(width):
            src = x * channels
            dst = base + x * 4
            if color_type == 6:
                rgba[dst:dst + 4] = line[src:src + 4]
            elif color_type == 2:
                rgba[dst:dst + 3] = line[src:src + 3]
                rgba[dst + 3] = 255
            elif color_type == 4:
                rgba[dst] = rgba[dst + 1] = rgba[dst + 2] = line[src]
                rgba[dst + 3] = line[src + 1]
            elif color_type == 0:
                rgba[dst] = rgba[dst + 1] = rgba[dst + 2] = line[src]
                rgba[dst + 3] = 255
            elif color_type == 3:
                idx = line[src]
                rgba[dst:dst + 3] = palette[idx * 3:idx * 3 + 3]
                rgba[dst + 3] = transparency[idx] if transparency and idx < len(transparency) else 255
    return width, height, rgba


def encode_png(width, height, rgba, with_alpha=True):
    """Encode RGBA pixels as a PNG (RGB when with_alpha is False)."""
    channels = 4 if with_alpha else 3
    color_type = 6 if with_alpha else 2
    raw = bytearray()
    for y in range(height):
        raw.append(0)  # filter: none
        row = rgba[y * width * 4:(y + 1) * width * 4]
        if with_alpha:
            raw += row
        else:
            for x in range(width):
                raw += row[x * 4:x * 4 + 3]

    def chunk(kind, payload):
        out = struct.pack(">I", len(payload)) + kind + payload
        out += struct.pack(">I", zlib.crc32(kind + payload) & 0xFFFFFFFF)
        return out

    ihdr = struct.pack(">IIBBBBB", width, height, 8, color_type, 0, 0, 0)
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr)
            + chunk(b"IDAT", zlib.compress(bytes(raw), 9))
            + chunk(b"IEND", b""))


# ------------------------------------------------------------------ resizing

class Image:
    """RGBA image with a summed-area table for box-average downscaling."""

    def __init__(self, width, height, rgba):
        self.width = width
        self.height = height
        self.rgba = rgba
        self._sat = None

    def _build_sat(self):
        w, h, px = self.width, self.height, self.rgba
        # One summed-area table per channel.
        tables = []
        for ch in range(4):
            table = [0] * ((w + 1) * (h + 1))
            for y in range(h):
                row_sum = 0
                src = y * w * 4 + ch
                dst = (y + 1) * (w + 1)
                up = y * (w + 1)
                for x in range(w):
                    row_sum += px[src + x * 4]
                    table[dst + x + 1] = table[up + x + 1] + row_sum
            tables.append(table)
        self._sat = tables

    def resize(self, size):
        """Return a new square Image of `size`x`size` (box average)."""
        if size == self.width == self.height:
            return Image(size, size, bytearray(self.rgba))
        if self._sat is None:
            self._build_sat()
        w, h = self.width, self.height
        out = bytearray(size * size * 4)
        for dy in range(size):
            y0 = dy * h // size
            y1 = max(y0 + 1, (dy + 1) * h // size)
            for dx in range(size):
                x0 = dx * w // size
                x1 = max(x0 + 1, (dx + 1) * w // size)
                count = (x1 - x0) * (y1 - y0)
                dst = (dy * size + dx) * 4
                for ch in range(4):
                    t = self._sat[ch]
                    total = (t[y1 * (w + 1) + x1] - t[y0 * (w + 1) + x1]
                             - t[y1 * (w + 1) + x0] + t[y0 * (w + 1) + x0])
                    out[dst + ch] = (total + count // 2) // count
        return Image(size, size, out)

    def png_bytes(self, with_alpha=True):
        return encode_png(self.width, self.height, self.rgba, with_alpha)


def on_white(img):
    """Copy of the image alpha-composited over a white background
    (fully opaque), for program icons. Compositing happens on the
    master before resizing so edges blend into white cleanly."""
    out = bytearray(img.rgba)
    for i in range(0, len(out), 4):
        a = out[i + 3]
        if a == 255:
            continue
        inv = 255 - a
        out[i] = (out[i] * a + 255 * inv) // 255
        out[i + 1] = (out[i + 1] * a + 255 * inv) // 255
        out[i + 2] = (out[i + 2] * a + 255 * inv) // 255
        out[i + 3] = 255
    return Image(img.width, img.height, out)


def circle_masked(img):
    """Copy of a square image with alpha clipped to the inscribed
    circle (1px anti-aliased edge), for Android round icons."""
    size = img.width
    out = bytearray(img.rgba)
    center = (size - 1) / 2.0
    radius = size / 2.0
    for y in range(size):
        for x in range(size):
            dist = math.hypot(x - center, y - center)
            cover = radius + 0.5 - dist
            if cover >= 1.0:
                continue
            dst = (y * size + x) * 4 + 3
            if cover <= 0.0:
                out[dst] = 0
            else:
                out[dst] = int(out[dst] * cover)
    return Image(size, size, out)


def adaptive_foreground(logo):
    """432x432 transparent canvas with the logo at 340x340 centred;
    the adaptive-icon background colour is white, so the composed
    icon is logo-on-white while the foreground stays transparent."""
    canvas = 432
    inner = 340
    offset = (canvas - inner) // 2
    scaled = logo.resize(inner)
    out = bytearray(canvas * canvas * 4)
    for y in range(inner):
        src = y * inner * 4
        dst = ((y + offset) * canvas + offset) * 4
        out[dst:dst + inner * 4] = scaled.rgba[src:src + inner * 4]
    return Image(canvas, canvas, out)


def ico_bytes(logo):
    """Multi-size .ico with PNG-compressed white-background entries."""
    white = on_white(logo)
    entries = []
    for size in ICO_SIZES:
        entries.append((size, white.resize(size).png_bytes(with_alpha=True)))
    header = struct.pack("<HHH", 0, 1, len(entries))
    offset = 6 + 16 * len(entries)
    directory = bytearray()
    payload = bytearray()
    for size, png in entries:
        directory += struct.pack(
            "<BBBBHHII",
            0 if size == 256 else size, 0 if size == 256 else size,
            0, 0, 1, 32, len(png), offset)
        payload += png
        offset += len(png)
    return header + bytes(directory) + bytes(payload)


# ---------------------------------------------------------------------- main

def load_logo(source):
    with open(source, "rb") as fh:
        png = base64.b64decode(fh.read())
    width, height, rgba = decode_png(png)
    return png, Image(width, height, rgba)


def write(path, data):
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "wb") as fh:
        fh.write(data)
    print("generated %s (%d bytes)" % (path, len(data)))


def main(argv):
    args = argv[1:]
    source = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                          "..", "assets", "logo.png.b64")
    if args[:1] == ["--source"]:
        source = args[1]
        args = args[2:]
    if len(args) != 2:
        sys.stderr.write(__doc__)
        return 2
    mode, target = args
    png, logo = load_logo(source)
    if mode == "logo":
        write(target, png)
    elif mode == "ico":
        write(target, ico_bytes(logo))
    elif mode == "desktop":
        white = on_white(logo)
        for size in DESKTOP_SIZES:
            write(os.path.join(target, "icon-%d.png" % size),
                  white.resize(size).png_bytes(with_alpha=True))
        write(os.path.join(target, "yuanqi-shenkong.ico"), ico_bytes(logo))
    elif mode == "desktop-png":
        white = on_white(logo)
        for size in DESKTOP_SIZES:
            write(os.path.join(target, "icon-%d.png" % size),
                  white.resize(size).png_bytes(with_alpha=True))
    elif mode == "android":
        white = on_white(logo)
        for folder, size in ANDROID_MIPMAPS:
            scaled = white.resize(size)
            write(os.path.join(target, folder, "ic_launcher.png"),
                  scaled.png_bytes(with_alpha=True))
            write(os.path.join(target, folder, "ic_launcher_round.png"),
                  circle_masked(scaled).png_bytes(with_alpha=True))
        write(os.path.join(target, "drawable-nodpi", "logo.png"),
              logo.resize(256).png_bytes(with_alpha=True))
        write(os.path.join(target, "drawable-nodpi", "ic_launcher_foreground.png"),
              adaptive_foreground(logo).png_bytes(with_alpha=True))
    else:
        sys.stderr.write("unknown mode: %s\n" % mode)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
