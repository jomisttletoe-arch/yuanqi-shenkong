//! 元启深空 (Yuanqi Shenkong) — desktop GUI.
//!
//! A native desktop app (egui/eframe, pure Rust) for the tunnel
//! tool: run this machine as a tunnel client, operate connected
//! clients (remote shell, files, desktop) from one window. All
//! network work runs on a background thread (`backend.rs`) against
//! the same library the CLI uses — no second implementation of the
//! protocol.

#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]

mod app;
mod backend;
mod config;
mod theme;
mod tls_ui;
mod traffic;

fn main() -> eframe::Result<()> {
    // Desktop capture/input helper mode: the client code re-executes
    // this binary as `desktop-helper` so an X11 failure cannot kill
    // the tunnel client (audit H6). No window, no logging to stdout —
    // stdio carries the helper protocol.
    if std::env::args().nth(1).as_deref() == Some("desktop-helper") {
        match yuanqi_shenkong::desktop::run_helper() {
            Ok(()) => std::process::exit(0),
            Err(e) => {
                eprintln!("desktop helper failed: {}", e);
                std::process::exit(1);
            }
        }
    }
    // Load (and, if broken, preserve) the settings file before the
    // window opens; any warning is shown in the UI, not on stderr
    // where a GUI user would never see it.
    let loaded = config::GuiConfig::load();
    let mut viewport = egui::ViewportBuilder::default()
        .with_inner_size([1280.0, 820.0])
        .with_min_inner_size([1024.0, 640.0])
        .with_title("元启深空 Yuanqi Shenkong");
    if let Some(icon) = load_window_icon() {
        viewport = viewport.with_icon(icon);
    }
    let options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };
    eframe::run_native(
        "元启深空 Yuanqi Shenkong",
        options,
        Box::new(move |cc| Ok(Box::new(app::GuiApp::new(cc, loaded)))),
    )
}

/// Window/taskbar program icon: the logo on a white background,
/// downscaled to 256x256. The master logo is stored as text
/// (`assets/logo.png.b64`); `build.rs` renders the white form
/// into `OUT_DIR/icon.png` at build time (the in-app logo stays
/// transparent). Packaging icons (.ico / PNG sizes) are
/// generated from the same source; see `packaging/`.
fn load_window_icon() -> Option<egui::IconData> {
    let bytes = include_bytes!(concat!(env!("OUT_DIR"), "/icon.png"));
    let img = image::load_from_memory(bytes).ok()?;
    let img = img
        .resize(256, 256, image::imageops::FilterType::Lanczos3)
        .to_rgba8();
    let (width, height) = img.dimensions();
    Some(egui::IconData {
        rgba: img.into_raw(),
        width,
        height,
    })
}
