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

/// File logger for the `log` crate: a windows-subsystem binary
/// has no console, so wgpu/eframe diagnostics would vanish.
/// Enabled only with `YUANQI_GUI_LOG=1` (support diagnosis);
/// writes to the same gui.log as [`log_line`].
struct FileLogger;

impl log::Log for FileLogger {
    fn enabled(&self, metadata: &log::Metadata<'_>) -> bool {
        metadata.level() <= log::Level::Info
    }

    fn log(&self, record: &log::Record<'_>) {
        if self.enabled(record.metadata()) {
            log_line(&format!(
                "[{} {}] {}",
                record.level(),
                record.target(),
                record.args()
            ));
        }
    }

    fn flush(&self) {}
}

fn main() -> eframe::Result<()> {
    if std::env::var_os("YUANQI_GUI_LOG").is_some() {
        let _ = log::set_logger(&FileLogger);
        log::set_max_level(log::LevelFilter::Info);
    }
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
    // Renderer choice. On a real Windows 11 machine (Intel
    // Iris Xe, 200% DPI) both eframe renderers produced a
    // window with a correct title and icon but a pure-white
    // content area that never presented, while the same build
    // rendered fine on Linux/Xvfb and the egui frames ran
    // normally (gui.log frame log). Diagnosis on that machine
    // showed wgpu was NOT using DirectX 12: eframe's wgpu
    // dependency enables only the metal/webgpu backends, so
    // the DX12 backend was not compiled in and wgpu silently
    // picked Vulkan, which — like glow/OpenGL there — never
    // presented. Forcing the DX12 backend (enabled via the
    // windows-only wgpu dependency in gui/Cargo.toml, selected
    // in run_gui below) presents correctly. So: Windows
    // defaults to wgpu/DX12, other platforms keep the proven
    // glow, `YUANQI_GUI_RENDERER=glow|wgpu` overrides for
    // diagnosis, and if the chosen renderer fails to start at
    // all the other one is tried once before giving up. Each
    // attempt is logged next to the settings file (gui.log)
    // because a windows-subsystem binary has no console to
    // print to.
    let (first, second) = renderer_order();
    let result = run_gui(first);
    match result {
        Ok(()) => Ok(()),
        Err(e) => {
            log_line(&format!(
                "renderer {} failed to start: {}; retrying with {}",
                renderer_name(first),
                e,
                renderer_name(second)
            ));
            run_gui(second)
        }
    }
}

/// One GUI run with the given renderer. Settings are loaded
/// fresh per attempt so a retry after a failed start sees the
/// same state the first attempt did.
fn run_gui(renderer: eframe::Renderer) -> eframe::Result<()> {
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
    #[cfg_attr(not(windows), allow(unused_mut))]
    let mut options = eframe::NativeOptions {
        viewport,
        renderer,
        ..Default::default()
    };
    // Windows + wgpu must use the DirectX 12 backend: the
    // default backend set (PRIMARY | GL) resolves to Vulkan on
    // Windows, which presented a blank white window on a real
    // machine (see the renderer-choice comment in main), while
    // DX12 presents. An explicit WGPU_BACKEND in the
    // environment still wins, for diagnosis.
    #[cfg(windows)]
    if renderer == eframe::Renderer::Wgpu && std::env::var_os("WGPU_BACKEND").is_none() {
        if let eframe::egui_wgpu::WgpuSetup::CreateNew(create_new) =
            &mut options.wgpu_options.wgpu_setup
        {
            create_new.instance_descriptor.backends = eframe::wgpu::Backends::DX12;
        }
    }
    log_line(&format!(
        "starting GUI with renderer {}",
        renderer_name(renderer)
    ));
    let result = eframe::run_native(
        "元启深空 Yuanqi Shenkong",
        options,
        Box::new(move |cc| {
            log_line("window created, building app state");
            let app = app::GuiApp::new(cc, loaded);
            log_line("app state built, entering event loop");
            Ok(Box::new(app))
        }),
    );
    log_line(&format!(
        "event loop exited: {:?}",
        result.as_ref().map(|_| ())
    ));
    result
}

/// (preferred, fallback) renderers for this platform / env.
fn renderer_order() -> (eframe::Renderer, eframe::Renderer) {
    use eframe::Renderer::{Glow, Wgpu};
    if let Ok(value) = std::env::var("YUANQI_GUI_RENDERER") {
        match value.trim().to_ascii_lowercase().as_str() {
            "glow" | "opengl" | "gl" => return (Glow, Wgpu),
            "wgpu" | "dx12" | "vulkan" => return (Wgpu, Glow),
            _ => {}
        }
    }
    if cfg!(target_os = "windows") {
        (Wgpu, Glow)
    } else {
        (Glow, Wgpu)
    }
}

fn renderer_name(renderer: eframe::Renderer) -> &'static str {
    match renderer {
        eframe::Renderer::Glow => "glow (OpenGL)",
        eframe::Renderer::Wgpu => "wgpu",
    }
}

/// Append one line to gui.log next to the settings file.
/// Best effort only: logging must never block the GUI.
pub(crate) fn log_line(message: &str) {
    use std::io::Write;
    let Some(settings) = config::GuiConfig::path() else {
        return;
    };
    let Some(dir) = settings.parent() else {
        return;
    };
    if std::fs::create_dir_all(dir).is_err() {
        return;
    }
    if let Ok(mut file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join("gui.log"))
    {
        let _ = writeln!(file, "{}", message);
    }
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
