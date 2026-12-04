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
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1120.0, 720.0])
            .with_title("元启深空 Yuanqi Shenkong"),
        ..Default::default()
    };
    eframe::run_native(
        "元启深空 Yuanqi Shenkong",
        options,
        Box::new(move |cc| Ok(Box::new(app::GuiApp::new(cc, loaded)))),
    )
}
