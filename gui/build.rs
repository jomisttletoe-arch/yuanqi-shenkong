//! Build script: materialise the logo from its base64 master and,
//! on Windows targets, embed it as the executable icon.
//!
//! The repository stores the logo as text (`assets/logo.png.b64`,
//! the master PNG base64-encoded, and `assets/logo-anim.gif.b64`,
//! the animated transparent logo) so the source tree stays
//! UTF-8. This script decodes them into `OUT_DIR/logo.png`
//! (transparent, in-app fallback), `OUT_DIR/icon.png` (logo on
//! a white background, window/taskbar program icon) and
//! `OUT_DIR/logo-anim.gif` (looping top-bar logo animation),
//! which the GUI embeds with `include_bytes!`. On Windows targets it also builds a multi-size
//! `.ico` (PNG entries) in `OUT_DIR` and compiles a tiny resource
//! script referencing it with `windres`, so Explorer/taskbar show
//! the 元启深空 logo instead of a generic icon. If `windres` is
//! unavailable the build still succeeds, just without an embedded
//! icon (the packaging script ships the .ico in the zip as well).
//! The same icons are generated for packaging/Android by
//! `tools/generate_icons.py` and the Android Gradle task.

use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let out_dir = PathBuf::from(std::env::var("OUT_DIR").unwrap());
    let source = manifest_dir.join("../assets/logo.png.b64");
    println!("cargo:rerun-if-changed={}", source.display());
    println!("cargo:rerun-if-changed=build.rs");

    let encoded = std::fs::read_to_string(&source)
        .unwrap_or_else(|e| panic!("cannot read {}: {}", source.display(), e));
    let png = decode_base64(&encoded)
        .unwrap_or_else(|e| panic!("cannot decode {}: {}", source.display(), e));
    let logo_png = out_dir.join("logo.png");
    std::fs::write(&logo_png, &png)
        .unwrap_or_else(|e| panic!("cannot write {}: {}", logo_png.display(), e));
    // Program icon: the same logo composited on white, matching
    // the Android launcher and packaging icons. The in-app logo
    // above stays transparent.
    let icon_png = out_dir.join("icon.png");
    let icon_bytes = white_background_png(&png)
        .unwrap_or_else(|e| panic!("cannot render white-background icon: {}", e));
    std::fs::write(&icon_png, &icon_bytes)
        .unwrap_or_else(|e| panic!("cannot write {}: {}", icon_png.display(), e));

    let anim_source = manifest_dir.join("../assets/logo-anim.gif.b64");
    println!("cargo:rerun-if-changed={}", anim_source.display());
    let encoded = std::fs::read_to_string(&anim_source)
        .unwrap_or_else(|e| panic!("cannot read {}: {}", anim_source.display(), e));
    let gif = decode_base64(&encoded)
        .unwrap_or_else(|e| panic!("cannot decode {}: {}", anim_source.display(), e));
    let logo_gif = out_dir.join("logo-anim.gif");
    std::fs::write(&logo_gif, &gif)
        .unwrap_or_else(|e| panic!("cannot write {}: {}", logo_gif.display(), e));

    if std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default() != "windows" {
        return;
    }
    embed_windows_icon(&png, &out_dir);
}

/// Build a multi-size .ico from the master PNG and link it in as
/// the executable's icon resource. Best-effort: any failure just
/// leaves the exe with a generic icon.
fn embed_windows_icon(png: &[u8], out_dir: &Path) {
    let ico = out_dir.join("yuanqi-shenkong.ico");
    match build_ico(png) {
        Ok(bytes) => {
            if std::fs::write(&ico, bytes).is_err() {
                println!("cargo:warning=cannot write {}", ico.display());
                return;
            }
        }
        Err(e) => {
            println!("cargo:warning=cannot build icon: {}", e);
            return;
        }
    }
    let rc = out_dir.join("yuanqi-icon.rc");
    let obj = out_dir.join("yuanqi-icon.o");
    // Resource id 1 with the conventional name MAINICON.
    let rc_text = format!(
        "1 ICON \"{}\"\n",
        ico.display().to_string().replace('\\', "/")
    );
    if std::fs::write(&rc, rc_text).is_err() {
        println!("cargo:warning=cannot write icon resource script");
        return;
    }
    // Prefer the target-prefixed windres, fall back to plain.
    let target = std::env::var("TARGET").unwrap_or_default();
    let candidates = [
        format!("{}-windres", target),
        "x86_64-w64-mingw32-windres".to_string(),
        "windres".to_string(),
    ];
    for windres in &candidates {
        let status = Command::new(windres)
            .arg(&rc)
            .arg("-O")
            .arg("coff")
            .arg("-o")
            .arg(&obj)
            .status();
        if let Ok(status) = status {
            if status.success() && obj.exists() {
                println!("cargo:rustc-link-arg={}", obj.display());
                return;
            }
        }
    }
    println!("cargo:warning=windres not found or failed; building without embedded icon");
}

/// The master logo alpha-composited over a white background,
/// encoded as PNG (program-icon form; in-app stays transparent).
fn white_background_png(png: &[u8]) -> Result<Vec<u8>, String> {
    let master = image::load_from_memory(png).map_err(|e| e.to_string())?;
    let (w, h) = (master.width(), master.height());
    let mut canvas = image::RgbaImage::from_pixel(w, h, image::Rgba([255, 255, 255, 255]));
    image::imageops::overlay(&mut canvas, &master.to_rgba8(), 0, 0);
    let mut buf = Cursor::new(Vec::new());
    canvas
        .write_to(&mut buf, image::ImageFormat::Png)
        .map_err(|e| e.to_string())?;
    Ok(buf.into_inner())
}

/// Multi-size .ico with PNG-compressed white-background entries
/// (16..256), the same set `tools/generate_icons.py` produces
/// for packaging.
fn build_ico(png: &[u8]) -> Result<Vec<u8>, String> {
    let white = white_background_png(png)?;
    let master = image::load_from_memory(&white).map_err(|e| e.to_string())?;
    let sizes = [16u32, 24, 32, 48, 64, 128, 256];
    let mut entries: Vec<(u32, Vec<u8>)> = Vec::new();
    for size in sizes {
        let resized = master.resize_exact(size, size, image::imageops::FilterType::Lanczos3);
        let mut buf = Cursor::new(Vec::new());
        resized
            .write_to(&mut buf, image::ImageFormat::Png)
            .map_err(|e| e.to_string())?;
        entries.push((size, buf.into_inner()));
    }
    let mut out = Vec::new();
    out.extend_from_slice(&0u16.to_le_bytes()); // reserved
    out.extend_from_slice(&1u16.to_le_bytes()); // type: icon
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    let mut offset = 6 + 16 * entries.len() as u32;
    for (size, data) in &entries {
        let dim = if *size == 256 { 0u8 } else { *size as u8 };
        out.push(dim); // width
        out.push(dim); // height
        out.push(0); // palette colours
        out.push(0); // reserved
        out.extend_from_slice(&1u16.to_le_bytes()); // colour planes
        out.extend_from_slice(&32u16.to_le_bytes()); // bits per pixel
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&offset.to_le_bytes());
        offset += data.len() as u32;
    }
    for (_, data) in &entries {
        out.extend_from_slice(data);
    }
    Ok(out)
}

/// Minimal standard-alphabet base64 decoder (whitespace ignored),
/// so the build needs no extra crate just to unpack the logo.
fn decode_base64(input: &str) -> Result<Vec<u8>, String> {
    fn value(byte: u8) -> Option<u32> {
        match byte {
            b'A'..=b'Z' => Some((byte - b'A') as u32),
            b'a'..=b'z' => Some((byte - b'a' + 26) as u32),
            b'0'..=b'9' => Some((byte - b'0' + 52) as u32),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let mut out = Vec::new();
    let mut acc: u32 = 0;
    let mut bits = 0u32;
    for byte in input.bytes() {
        if byte == b'=' {
            break;
        }
        let Some(v) = value(byte) else {
            if byte.is_ascii_whitespace() {
                continue;
            }
            return Err(format!("invalid base64 byte {:?}", byte as char));
        };
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Ok(out)
}
