//! Build script: embed the application icon into the Windows
//! executable.
//!
//! On Windows targets this compiles a tiny resource script that
//! references `assets/icons/yuanqi-shenkong.ico` (derived from
//! `assets/logo.png`) with `windres` and links the resulting
//! object in, so Explorer/taskbar show the 元启深空 logo instead of
//! a generic icon. No extra crates: just `std` plus the MinGW
//! resource compiler that the cross-build already needs. If
//! `windres` is unavailable the build still succeeds, just
//! without an embedded icon (the .ico also ships in the zip).
//! Non-Windows targets do nothing.

use std::path::PathBuf;
use std::process::Command;

fn main() {
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    println!("cargo:rerun-if-changed=../assets/icons/yuanqi-shenkong.ico");
    println!("cargo:rerun-if-changed=build.rs");
    if target_os != "windows" {
        return;
    }

    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let ico = manifest_dir.join("../assets/icons/yuanqi-shenkong.ico");
    if !ico.exists() {
        println!(
            "cargo:warning=icon not found at {:?}; building without it",
            ico
        );
        return;
    }
    let out_dir = PathBuf::from(std::env::var("OUT_DIR").unwrap());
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
