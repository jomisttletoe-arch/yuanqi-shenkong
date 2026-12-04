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
    let cfg = config::GuiConfig::load();
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1120.0, 720.0])
            .with_title("元启深空 Yuanqi Shenkong"),
        ..Default::default()
    };
    eframe::run_native(
        "元启深空 Yuanqi Shenkong",
        options,
        Box::new(move |cc| Ok(Box::new(app::GuiApp::new(cc, cfg)))),
    )
}
