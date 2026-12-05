//! Remote desktop (phase 3): screen capture + input injection.
//!
//! The client captures its own screen and streams encoded frames to the
//! operator over the control channel; the operator sends mouse/keyboard
//! events back, which the client injects into its local session. All of
//! this is original code written for this project: the PNG encoder below
//! is hand-written (stored DEFLATE blocks, no compression library), the
//! JPEG encoder is the small pure-Rust `jpeg-encoder` crate, and screen
//! capture / input injection are raw FFI calls to the platform's own
//! display libraries (X11 + XTest on Linux, GDI + SendInput on
//! Windows).
//!
//! # Process isolation (audit H6)
//!
//! Xlib's default error handler calls `exit()`, and an X *IO* error
//! (X server restart, display connection lost) cannot be recovered
//! from in-process at all: the IO error handler must not return. To
//! keep a dying X server from taking the whole tunnel client with it,
//! capture and input injection run in a child process: the same
//! binary re-executed with the hidden `desktop-helper` subcommand
//! (wired in `main.rs`, entry point [`run_helper`] here). The parent
//! ([`DesktopService`]) talks to the helper over its stdin/stdout
//! using the ordinary wire frames (`DesktopStart` / `DesktopStop` /
//! `DesktopInput` / `DesktopKeyframeRequest` in, `DesktopStartAck` /
//! `DesktopFrame` / `DesktopStop` out). If the helper dies for any reason the parent
//! ends the desktop sessions, tells the operator, and respawns the
//! helper on the next start; the tunnel, shell and file service are
//! unaffected. Inside the helper, an `XSetErrorHandler` that records
//! and returns is also installed, so ordinary X protocol errors
//! (e.g. BadMatch after a resolution change) fail one frame instead
//! of exiting even the helper.
//!
//! NOTE for whoever wires the subcommand: the helper's stdout is the
//! protocol pipe, so logging in helper mode must go to stderr.
//!
//! Design notes for a future Android client (or any new platform):
//!
//! * The wire format is fixed in `protocol.rs` (frame range 0x30-0x3F)
//!   and documented there field by field; a new platform only has to
//!   implement the three platform hooks in this file (`open_capture`,
//!   `grab_frame`, `inject_input`) and reuse everything else.
//! * Frames are RGB24 pixels in one of three formats: PNG full
//!   frames (format 0, lossless), JPEG full frames (format 1,
//!   lossy, `quality` 1-100), or differential frames (format 2,
//!   lossless, only changed rectangles; see `diff.rs`). Diff is
//!   used only when operator and client owner both selected it
//!   (see [`negotiate_format`]); any older end falls back to full
//!   frames, and the frame's format byte always says which.
//! * Input coordinates are absolute screen pixels in the captured
//!   frame's coordinate space, origin top-left. The client validates
//!   every event against the screen size it last captured and drops
//!   out-of-range input instead of clamping it (clamping would move
//!   the pointer somewhere the operator did not ask for).
//! * Multi-monitor: a session starts showing every display stitched
//!   into one canvas (the historical Linux view; on Windows it now
//!   covers the whole virtual desktop instead of only the primary
//!   display). The operator can list displays and switch the
//!   session to a single display or back to all (frame types
//!   0x36-0x39 in `protocol.rs`); a switch forces a keyframe at the
//!   new canvas size, and input coordinates keep addressing the
//!   current canvas — the client adds the canvas origin in the
//!   virtual desktop before injecting, so a click on the second
//!   display lands on the second display. Display enumeration is
//!   XRandR on Linux (loaded at runtime, so no new link or package
//!   dependency; without it the root window is reported as one
//!   display) and EnumDisplayMonitors on Windows. An older peer
//!   ignores the multi-monitor frames and the session simply stays
//!   on the default stitched view.
//! * Mouse buttons: 1 left, 2 middle, 3 right, 4 wheel up, 5 wheel
//!   down. A wheel notch is one event with `pressed = 1`; a
//!   `pressed = 0` wheel event is ignored (there is no such thing as
//!   holding a wheel notch down).
//! * The `key` field of a key event is platform-flavoured on purpose:
//!   an X11 keysym on Linux, a Windows virtual-key code on Windows.
//!   The operator's `--input key:...` parser (see `parse_keyspec`)
//!   produces keysyms; the Windows side maps the common ones to
//!   virtual-key codes, and drops the rest with a log line.

use crate::clipboard::{
    apply_remote, enable_with_baseline, spawn_watcher, ClipboardBackend, ClipboardWatcher,
    RemoteOutcome, SyncEngine, SystemClipboard, CLIPBOARD_POLL_INTERVAL,
};
use crate::protocol::{read_frame, write_frame, Frame, MonitorInfo, MAX_MONITORS, MONITOR_ALL};
use crate::sink::FrameSink;
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, Notify};

/// Image format of a DesktopFrame, as carried in the frame's `format`
/// byte: 0 = PNG full frame, 1 = JPEG full frame, 2 = lossless
/// differential frame (see `diff.rs`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DesktopFormat {
    Png = 0,
    Jpeg = 1,
    Diff = 2,
}

impl DesktopFormat {
    pub fn from_u8(v: u8) -> Option<DesktopFormat> {
        match v {
            0 => Some(DesktopFormat::Png),
            1 => Some(DesktopFormat::Jpeg),
            2 => Some(DesktopFormat::Diff),
            _ => None,
        }
    }

    /// Parse "png" / "jpeg" / "jpg" / "diff" (case-insensitive).
    pub fn parse(s: &str) -> Option<DesktopFormat> {
        match s.to_ascii_lowercase().as_str() {
            "png" => Some(DesktopFormat::Png),
            "jpeg" | "jpg" => Some(DesktopFormat::Jpeg),
            "diff" => Some(DesktopFormat::Diff),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            DesktopFormat::Png => "png",
            DesktopFormat::Jpeg => "jpeg",
            DesktopFormat::Diff => "diff",
        }
    }

    /// File extension for a saved frame. Diff frames are saved
    /// after reconstruction, as PNG.
    pub fn extension(&self) -> &'static str {
        match self {
            DesktopFormat::Png => "png",
            DesktopFormat::Jpeg => "jpg",
            DesktopFormat::Diff => "png",
        }
    }
}

/// Settings for one desktop session. `fps` and `quality` are clamped
/// into their sane ranges; the client never trusts the operator's
/// numbers blindly. The effective session settings are
/// `min(owner, operator)` for fps and quality (see `client.rs`), so
/// the machine owner's bandwidth cap cannot be overridden remotely.
#[derive(Debug, Clone, Copy)]
pub struct DesktopConfig {
    /// Frames per second to capture (1-60, default 5). The cap
    /// is adjustable per session and the effective value is
    /// min(owner, operator), so the owner keeps the final say.
    pub fps: u8,
    /// JPEG quality 1-100 (default 70). Ignored for PNG. For
    /// diff frames it selects the compression-effort level
    /// (1-33 fast, 34-85 balanced, 86-100 max; see
    /// `diff::CompressionLevel`) — pixels stay lossless.
    pub quality: u8,
    pub format: DesktopFormat,
}

impl DesktopConfig {
    pub fn new(fps: u8, quality: u8, format: DesktopFormat) -> DesktopConfig {
        DesktopConfig {
            fps: fps.clamp(1, 60),
            quality: quality.clamp(1, 100),
            format,
        }
    }

    /// Time between capture starts at the configured rate.
    pub fn frame_interval(&self) -> Duration {
        Duration::from_micros(1_000_000 / self.fps.max(1) as u64)
    }
}

/// How often the capture loops re-enumerate displays. Every
/// frame was the audit-H6 behaviour, but enumeration (XRandR /
/// EnumDisplayMonitors) costs real milliseconds and the layout
/// changes rarely; twice a second still catches a resolution
/// change, a hot-plug or a vanished display promptly, and an
/// operator selection switch applies on the very next frame
/// through `SessionView` either way.
pub const MONITOR_ENUM_INTERVAL: Duration = Duration::from_millis(500);

/// Deadline pacer for the capture loops. The first version
/// slept a full frame interval and *then* captured, so the
/// delivered rate was 1 / (interval + capture + encode) — a
/// 30 fps cap delivered ~19 fps on a static 1280x800 screen.
/// The pacer instead schedules capture *starts* on a fixed
/// grid: work time comes out of the wait, the first frame goes
/// immediately, and if work overruns the grid by a whole
/// interval the grid re-bases to now instead of bursting
/// catch-up frames (stale pictures are worthless; the newest
/// frame is the one that matters).
pub struct FramePacer {
    interval: Duration,
    next: std::time::Instant,
}

impl FramePacer {
    pub fn new(interval: Duration) -> FramePacer {
        FramePacer {
            interval,
            next: std::time::Instant::now(),
        }
    }

    /// Change the capture interval (adaptive rate control).
    /// The grid re-bases so the new rate applies from now,
    /// without a catch-up burst or a long first wait.
    pub fn set_interval(&mut self, interval: Duration) {
        self.interval = interval;
        let now = std::time::Instant::now();
        if self.next > now + interval {
            self.next = now + interval;
        }
    }

    /// Wait until the next scheduled capture start. Returns
    /// false when the stop channel fired (or disconnected)
    /// during the wait.
    pub fn wait(&mut self, stop: &std::sync::mpsc::Receiver<()>) -> bool {
        let now = std::time::Instant::now();
        if self.next > now
            && stop.recv_timeout(self.next - now) != Err(std::sync::mpsc::RecvTimeoutError::Timeout)
        {
            return false;
        }
        self.next += self.interval;
        let now = std::time::Instant::now();
        if self.next <= now {
            // Behind the grid: re-base rather than burst.
            self.next = now + self.interval;
        }
        true
    }
}

/// Adaptive rate/quality/resolution control for one capture
/// session: end-to-end latency beats picture quality.
///
/// Pressure signals (a full capture queue, a keyframe request
/// from downstream — meaning frames were dropped or the chain
/// desynchronised — or an encode that overruns the frame
/// interval) step the level up immediately; five quiet seconds
/// step it back down, one rung at a time, so recovery does not
/// oscillate. Rungs, from the session's configured caps:
///
/// * 0: configured fps/quality, full resolution;
/// * 1: half fps, fast compression (diff) / lower JPEG quality;
/// * 2: quarter fps, fast, half resolution (2x2 box average);
/// * 3: eighth fps (floor 2), fast, half resolution.
///
/// Frame dimensions change with the scale; decoders already
/// handle size changes (diff forces a keyframe), and input
/// coordinates stay in frame space via `SessionView::scale`.
pub struct Adaptive {
    level: u8,
    last_pressure: std::time::Instant,
    last_change: std::time::Instant,
}

impl Adaptive {
    pub fn new() -> Adaptive {
        let now = std::time::Instant::now();
        Adaptive {
            level: 0,
            last_pressure: now - Duration::from_secs(60),
            last_change: now,
        }
    }

    pub fn level(&self) -> u8 {
        self.level
    }

    /// Record a pressure signal. Returns true when the level
    /// stepped up (caller reapplies parameters + keyframes).
    pub fn pressure(&mut self) -> bool {
        self.last_pressure = std::time::Instant::now();
        if self.level < 3 {
            self.level += 1;
            self.last_change = self.last_pressure;
            true
        } else {
            false
        }
    }

    /// Periodic recovery check. Returns true when the level
    /// stepped back down.
    pub fn tick(&mut self) -> bool {
        if self.level > 0
            && self.last_pressure.elapsed() >= Duration::from_secs(5)
            && self.last_change.elapsed() >= Duration::from_secs(5)
        {
            self.level -= 1;
            self.last_change = std::time::Instant::now();
            true
        } else {
            false
        }
    }

    /// Effective (fps, quality, scale) at the current level for
    /// a session configured with `cfg` caps. The rung floors
    /// (5/3/2 fps) are themselves capped by `cfg.fps`: `cfg` is
    /// already `min(owner, operator)`, so a degraded rung must
    /// never run *faster* than the owner allowed — with an owner
    /// cap of 2 fps, level 1 used to jump to 5.
    pub fn params(&self, cfg: &DesktopConfig) -> (u8, u8, u8) {
        match self.level {
            0 => (cfg.fps, cfg.quality, 1),
            1 => ((cfg.fps / 2).max(5).min(cfg.fps), cfg.quality.min(20), 1),
            2 => ((cfg.fps / 4).max(3).min(cfg.fps), cfg.quality.min(15), 2),
            _ => ((cfg.fps / 8).max(2).min(cfg.fps), cfg.quality.min(10), 2),
        }
    }
}

impl Default for Adaptive {
    fn default() -> Adaptive {
        Adaptive::new()
    }
}

/// Halve an RGB24 frame by 2x2 box averaging (adaptive
/// half-resolution rung). Odd edges drop the last row/column.
/// Returns (rgb, width, height) at the reduced size.
pub fn downscale_half(rgb: &[u8], width: u16, height: u16) -> (Vec<u8>, u16, u16) {
    let (w, h) = (width as usize, height as usize);
    let (ow, oh) = (w / 2, h / 2);
    let mut out = vec![0u8; ow * oh * 3];
    for y in 0..oh {
        for x in 0..ow {
            let src = ((y * 2) * w + x * 2) * 3;
            let dst = (y * ow + x) * 3;
            for c in 0..3 {
                let sum = rgb[src + c] as u32
                    + rgb[src + 3 + c] as u32
                    + rgb[src + w * 3 + c] as u32
                    + rgb[src + w * 3 + 3 + c] as u32;
                out[dst + c] = (sum / 4) as u8;
            }
        }
    }
    (out, ow as u16, oh as u16)
}

/// Build a DesktopCursor frame from a virtual-desktop pointer
/// position: frame coordinates relative to the canvas origin,
/// divided by the adaptive scale; `visible` false when the
/// pointer is outside the canvas being shown (another display).
pub fn cursor_frame(session_id: u32, geometry: &ViewGeometry, scale: u8, pos: (i32, i32)) -> Frame {
    let scale = scale.max(1) as i32;
    let x = (pos.0 - geometry.origin_x) / scale;
    let y = (pos.1 - geometry.origin_y) / scale;
    let visible =
        x >= 0 && y >= 0 && x < geometry.width as i32 / scale && y < geometry.height as i32 / scale;
    Frame::DesktopCursor {
        session_id,
        x: x.clamp(0, u16::MAX as i32) as u16,
        y: y.clamp(0, u16::MAX as i32) as u16,
        visible,
    }
}

/// Apply the adaptive level's parameters to a capture loop:
/// pacer interval, encoder quality, and the shared view scale
/// (input mapping). Returns the scale now in effect. The
/// caller forces a keyframe on the next frame after a change
/// (frame size may have changed).
pub fn apply_adaptive(
    adaptive: &Adaptive,
    cfg: &DesktopConfig,
    pacer: &mut FramePacer,
    encoder: &mut FrameEncoder,
    view: &std::sync::Arc<std::sync::Mutex<SessionView>>,
    session_id: u32,
) -> u8 {
    let (fps, quality, scale) = adaptive.params(cfg);
    pacer.set_interval(Duration::from_micros(1_000_000 / fps.max(1) as u64));
    encoder.set_quality(quality);
    view.lock().unwrap().scale = scale;
    tracing::info!(
        "desktop session {}: adaptive level {} ({} fps, quality {}, scale {})",
        session_id,
        adaptive.level(),
        fps,
        quality,
        scale
    );
    scale
}

/// Oversize-frame pressure: an encoded frame past the wire cap
/// is skipped by the capture loops, but skipping alone never
/// shrinks the next frame — a large canvas at full quality
/// would skip every frame forever and the session would look
/// frozen. Treat it as an adaptive pressure signal instead:
/// step the level up (lower quality, then half resolution),
/// reapply parameters, and force a keyframe next frame, so
/// the session degrades until frames fit. Returns true when
/// `encoded_len` is oversize (the caller must skip the frame
/// and not commit the diff reference).
#[allow(clippy::too_many_arguments)]
pub fn note_encoded_frame_size(
    adaptive: &mut Adaptive,
    cfg: &DesktopConfig,
    pacer: &mut FramePacer,
    encoder: &mut FrameEncoder,
    view: &Arc<Mutex<SessionView>>,
    session_id: u32,
    encoded_len: usize,
    adapt_scale: &mut u8,
    adapt_keyframe: &mut bool,
) -> bool {
    if encoded_len <= crate::protocol::MAX_FRAME_SIZE {
        return false;
    }
    if adaptive.pressure() {
        *adapt_scale = apply_adaptive(adaptive, cfg, pacer, encoder, view, session_id);
    }
    // Even at the top rung the next frame is a keyframe: the
    // skipped frame may have been the reference the operator
    // was waiting on.
    *adapt_keyframe = true;
    true
}

/// Negotiate the effective desktop format for one session.
///
/// Diff frames need a decoder on the operator side and an encoder
/// on the client side, so format 2 is used only when the operator
/// requested it *and* the client owner selected it. Every other
/// combination falls back to full frames, which every build since
/// phase 3 understands:
///
/// * operator PNG/JPEG: that format (the historical behaviour);
/// * operator diff, owner PNG/JPEG: the owner's format (the
///   owner's bandwidth choice wins, as with fps/quality caps);
/// * operator unknown format byte (a newer operator, or an older
///   client that does not know format 2 and substituted its owner
///   format before this function ever ran): the owner's format.
///
/// The operator learns the outcome from the first frame's format
/// byte; nothing is ever sent in a format the request did not
/// allow. An older operator therefore never receives diff frames,
/// and a newer operator watching an older client simply receives
/// the full frames that client has always sent.
pub fn negotiate_format(requested: u8, owner: DesktopFormat) -> DesktopFormat {
    match DesktopFormat::from_u8(requested) {
        Some(DesktopFormat::Diff) if owner == DesktopFormat::Diff => DesktopFormat::Diff,
        Some(DesktopFormat::Diff) => owner,
        Some(format) => format,
        None => owner,
    }
}

/// Which displays a desktop session shows: every display stitched
/// into one canvas (the default), or one display by its
/// [`MonitorInfo::index`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MonitorSelection {
    All,
    Single(u8),
}

impl MonitorSelection {
    /// Wire byte: `MONITOR_ALL` (0xFF) for all displays, otherwise
    /// the display index.
    pub fn to_wire(self) -> u8 {
        match self {
            MonitorSelection::All => MONITOR_ALL,
            MonitorSelection::Single(index) => index,
        }
    }

    pub fn from_wire(v: u8) -> MonitorSelection {
        if v == MONITOR_ALL {
            MonitorSelection::All
        } else {
            MonitorSelection::Single(v)
        }
    }

    /// Parse the CLI/GUI spelling: "all" or a display index.
    pub fn parse(s: &str) -> Option<MonitorSelection> {
        let s = s.trim();
        if s.eq_ignore_ascii_case("all") {
            return Some(MonitorSelection::All);
        }
        s.parse::<u8>()
            .ok()
            .filter(|i| *i != MONITOR_ALL)
            .map(MonitorSelection::Single)
    }

    pub fn label(self) -> String {
        match self {
            MonitorSelection::All => "all displays".to_string(),
            MonitorSelection::Single(index) => format!("display {}", index),
        }
    }
}

/// The rectangle of the virtual desktop one session currently
/// shows: canvas size plus where its top-left corner sits in
/// virtual-desktop coordinates. Input events address the canvas;
/// adding the origin gives the point to inject.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ViewGeometry {
    pub origin_x: i32,
    pub origin_y: i32,
    pub width: u16,
    pub height: u16,
}

/// Compute the canvas for `selection` over `monitors`.
///
/// All = the bounding box of every display (displays that do not
/// touch leave black gaps, exactly as the OS lays them out).
/// Single = that display's own rectangle. Errors, never panics:
/// no displays, an unknown index, or a canvas too large for the
/// u16 frame geometry.
pub fn view_geometry(
    monitors: &[MonitorInfo],
    selection: MonitorSelection,
) -> Result<ViewGeometry, String> {
    if monitors.is_empty() {
        return Err("no displays found on this machine".to_string());
    }
    let (origin_x, origin_y, width, height): (i64, i64, u64, u64) = match selection {
        MonitorSelection::Single(index) => {
            let m = monitors.iter().find(|m| m.index == index).ok_or_else(|| {
                format!(
                    "display {} does not exist ({} display(s) attached)",
                    index,
                    monitors.len()
                )
            })?;
            (m.x as i64, m.y as i64, m.width as u64, m.height as u64)
        }
        MonitorSelection::All => {
            let mut min_x = i64::MAX;
            let mut min_y = i64::MAX;
            let mut max_x = i64::MIN;
            let mut max_y = i64::MIN;
            for m in monitors {
                min_x = min_x.min(m.x as i64);
                min_y = min_y.min(m.y as i64);
                max_x = max_x.max(m.x as i64 + m.width as i64);
                max_y = max_y.max(m.y as i64 + m.height as i64);
            }
            (min_x, min_y, (max_x - min_x) as u64, (max_y - min_y) as u64)
        }
    };
    if width == 0 || height == 0 || width > u16::MAX as u64 || height > u16::MAX as u64 {
        return Err(format!(
            "display canvas {}x{} does not fit the frame geometry",
            width, height
        ));
    }
    Ok(ViewGeometry {
        origin_x: origin_x as i32,
        origin_y: origin_y as i32,
        width: width as u16,
        height: height as u16,
    })
}

/// Map one canvas point to virtual-desktop coordinates for
/// injection. Out-of-canvas points are an error, never clamped
/// (same rule as [`validate_input`]).
pub fn map_input_coords(view: &ViewGeometry, x: u16, y: u16) -> Result<(i32, i32), String> {
    if x >= view.width || y >= view.height {
        return Err(format!(
            "input at {},{} is outside the {}x{} canvas; ignored",
            x, y, view.width, view.height
        ));
    }
    Ok((view.origin_x + x as i32, view.origin_y + y as i32))
}

/// Clean a raw platform enumeration into the list operators see:
/// drop zero-size or implausibly large displays, cap the count,
/// strip control characters from names and bound their length,
/// and guarantee exactly one primary (the first flagged one, or
/// the first display when the platform flagged none).
pub fn normalize_monitors(raw: Vec<MonitorInfo>) -> Vec<MonitorInfo> {
    let mut out: Vec<MonitorInfo> = Vec::new();
    for mut m in raw {
        if m.width == 0 || m.height == 0 || m.width > u16::MAX as u32 || m.height > u16::MAX as u32
        {
            continue;
        }
        if out.iter().any(|o: &MonitorInfo| o.index == m.index) {
            continue; // duplicate index: keep the first
        }
        m.name = m
            .name
            .chars()
            .filter(|c| !c.is_control())
            .take(64)
            .collect();
        out.push(m);
        if out.len() >= MAX_MONITORS {
            break;
        }
    }
    let mut seen_primary = false;
    for m in &mut out {
        if m.primary && !seen_primary {
            seen_primary = true;
        } else {
            m.primary = false;
        }
    }
    if !seen_primary {
        if let Some(first) = out.first_mut() {
            first.primary = true;
        }
    }
    out
}

/// The one-display list reported when enumeration is unavailable
/// but capture still works (no XRandR, single root window): the
/// whole captured screen as display 0.
pub fn fallback_monitors(width: u32, height: u32) -> Vec<MonitorInfo> {
    normalize_monitors(vec![MonitorInfo {
        index: 0,
        name: "Display 1".to_string(),
        x: 0,
        y: 0,
        width,
        height,
        primary: true,
    }])
}

/// Per-session display state shared by the capture loop and the
/// helper's input/selection dispatch: the last enumeration, the
/// operator's selection, and the canvas currently in effect.
#[derive(Debug, Clone)]
pub struct SessionView {
    pub selection: MonitorSelection,
    pub monitors: Vec<MonitorInfo>,
    pub geometry: Option<ViewGeometry>,
    /// Adaptive downscale factor currently in effect (1 or 2):
    /// frames go out at canvas/scale and operator input
    /// coordinates are in that scaled frame space, so input
    /// mapping multiplies back by this factor.
    pub scale: u8,
}

impl Default for SessionView {
    fn default() -> SessionView {
        SessionView {
            selection: MonitorSelection::All,
            monitors: Vec::new(),
            geometry: None,
            scale: 1,
        }
    }
}

impl SessionView {
    pub fn new() -> SessionView {
        SessionView::default()
    }

    /// Canvas size currently in effect, if known yet.
    pub fn canvas_size(&self) -> Option<(u16, u16)> {
        self.geometry.map(|g| (g.width, g.height))
    }

    /// Record a fresh enumeration and recompute the canvas.
    /// Returns the geometry and whether the selection had to fall
    /// back to all displays (the selected display disappeared).
    pub fn refresh(&mut self, monitors: Vec<MonitorInfo>) -> Result<(ViewGeometry, bool), String> {
        if !monitors.is_empty() {
            self.monitors = monitors;
        }
        match view_geometry(&self.monitors, self.selection) {
            Ok(g) => {
                self.geometry = Some(g);
                Ok((g, false))
            }
            Err(e) => {
                if self.selection == MonitorSelection::All {
                    return Err(e);
                }
                // The selected display is gone: keep the session
                // alive on the stitched view instead of ending it.
                self.selection = MonitorSelection::All;
                let g = view_geometry(&self.monitors, MonitorSelection::All)?;
                self.geometry = Some(g);
                Ok((g, true))
            }
        }
    }

    /// Apply an operator selection against the last enumeration.
    /// On error the previous selection stays in effect.
    pub fn select(&mut self, selection: MonitorSelection) -> Result<ViewGeometry, String> {
        let g = view_geometry(&self.monitors, selection)?;
        self.selection = selection;
        self.geometry = Some(g);
        Ok(g)
    }
}

/// List the displays attached to this machine. Err(String) with a
/// human-readable reason when there is no display or enumeration
/// fails — callers report it, never crash on it.
pub fn enumerate_monitors() -> Result<Vec<MonitorInfo>, String> {
    platform::enumerate_monitors()
}

/// Map a virtual-desktop coordinate to the 0..=65535 absolute
/// range SendInput uses across the virtual desktop (Windows).
/// Kept platform-independent so the mapping is unit-tested
/// everywhere.
#[cfg(any(windows, test))]
pub fn absolute_coord(coord: i32, origin: i32, size: i32) -> i32 {
    let span = (size - 1).max(1) as i64;
    let rel = (coord as i64 - origin as i64).clamp(0, span);
    (rel * 65535 / span) as i32
}

/// Stateful per-session frame encoder used by the capture loops:
/// full-frame formats encode statelessly, diff keeps a reference
/// frame (see `diff.rs`). The caller commits a diff frame only
/// once it was actually queued, so a queue drop does not break
/// the delta chain.
pub struct FrameEncoder {
    cfg: DesktopConfig,
    diff: crate::diff::DiffEncoder,
}

impl FrameEncoder {
    pub fn new(cfg: DesktopConfig) -> FrameEncoder {
        FrameEncoder {
            cfg,
            diff: crate::diff::DiffEncoder::with_level(
                crate::diff::CompressionLevel::from_quality(cfg.quality),
            ),
        }
    }

    /// Encode one captured frame. Returns the payload and, for
    /// diff, the commit token to pass to
    /// [`FrameEncoder::commit`] after queueing.
    pub fn encode(
        &mut self,
        seq: u32,
        width: u16,
        height: u16,
        rgb: &[u8],
        force_keyframe: bool,
    ) -> Result<(Vec<u8>, Option<crate::diff::EncodedDiff>), String> {
        match self.cfg.format {
            DesktopFormat::Diff => {
                let encoded = self.diff.encode(seq, width, height, rgb, force_keyframe)?;
                Ok((encoded.payload.clone(), Some(encoded)))
            }
            format => Ok((
                encode_frame(format, self.cfg.quality, width, height, rgb)?,
                None,
            )),
        }
    }

    /// Change the quality/compression-effort level mid-session
    /// (adaptive control). Diff pixels stay lossless; only the
    /// encoder effort (and JPEG quality) changes.
    pub fn set_quality(&mut self, quality: u8) {
        self.cfg.quality = quality.clamp(1, 100);
        self.diff
            .set_level(crate::diff::CompressionLevel::from_quality(
                self.cfg.quality,
            ));
    }

    /// Mark a diff frame as queued: its pixels become the
    /// reference for the next delta. No-op for full frames.
    pub fn commit(&mut self, token: Option<crate::diff::EncodedDiff>, rgb: Vec<u8>) {
        if let Some(token) = token {
            self.diff.commit(&token, rgb);
        }
    }
}

/// Encode one RGB24 frame (row-major, top row first, 3 bytes per
/// pixel) in the requested format. Rejects a pixel buffer whose
/// length does not match the geometry instead of panicking on a
/// slice (audit L4).
pub fn encode_frame(
    format: DesktopFormat,
    quality: u8,
    width: u16,
    height: u16,
    rgb: &[u8],
) -> Result<Vec<u8>, String> {
    let expected = width as usize * height as usize * 3;
    if rgb.len() != expected {
        return Err(format!(
            "pixel buffer is {} bytes, expected {} for {}x{}",
            rgb.len(),
            expected,
            width,
            height
        ));
    }
    match format {
        DesktopFormat::Png => Ok(encode_png(width, height, rgb)),
        DesktopFormat::Jpeg => encode_jpeg(quality, width, height, rgb),
        // One-shot diff encode is a keyframe (no reference yet).
        // Streaming sessions use FrameEncoder so deltas can build
        // on the previous frame.
        DesktopFormat::Diff => Ok(crate::diff::DiffEncoder::with_level(
            crate::diff::CompressionLevel::from_quality(quality),
        )
        .encode(0, width, height, rgb, true)?
        .payload),
    }
}

fn encode_jpeg(quality: u8, width: u16, height: u16, rgb: &[u8]) -> Result<Vec<u8>, String> {
    let mut buf = Vec::new();
    let enc = jpeg_encoder::Encoder::new(&mut buf, quality);
    enc.encode(rgb, width, height, jpeg_encoder::ColorType::Rgb)
        .map_err(|e| format!("jpeg encode failed: {}", e))?;
    Ok(buf)
}

// ---------------------------------------------------------------------------
// Minimal PNG encoder (hand-written, no dependency).
//
// PNG needs zlib, and zlib needs DEFLATE. Rather than pull in a
// compression library for one frame format, this encoder writes zlib
// streams made of *stored* (uncompressed) DEFLATE blocks: the bytes
// are bigger than a compressed PNG, but the code is short, has no
// failure modes, and is fast. At the default JPEG format this path is
// only used when the operator explicitly asks for PNG.
//
// The scanlines are streamed straight into the output buffer (the
// IDAT length is computed up front and the CRC/Adler checksums are
// updated incrementally), so a 4K frame costs one output allocation
// instead of ~4 full-frame copies (audit L4).
// ---------------------------------------------------------------------------

const fn make_crc_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 {
                0xedb88320 ^ (c >> 1)
            } else {
                c >> 1
            };
            k += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
}

static CRC_TABLE: [u32; 256] = make_crc_table();

/// Slicing-by-8 tables: table k is the CRC contribution of a
/// byte k positions from the end of an 8-byte block. Every diff
/// frame CRCs the whole reconstructed screen on both ends, so
/// at 1080p this runs over ~6 MB per frame; the byte-at-a-time
/// loop was a measurable slice of the frame budget.
const fn make_crc_tables8() -> [[u32; 256]; 8] {
    let base = make_crc_table();
    let mut tables = [[0u32; 256]; 8];
    let mut i = 0;
    while i < 256 {
        tables[0][i] = base[i];
        i += 1;
    }
    let mut k = 1;
    while k < 8 {
        let mut i = 0;
        while i < 256 {
            let c = tables[k - 1][i];
            tables[k][i] = base[(c & 0xff) as usize] ^ (c >> 8);
            i += 1;
        }
        k += 1;
    }
    tables
}

static CRC_TABLES8: [[u32; 256]; 8] = make_crc_tables8();

/// Running CRC-32 state (pre-final-xor), updated over slices.
fn crc32_update(mut c: u32, data: &[u8]) -> u32 {
    let (chunks, remainder) = data.as_chunks::<8>();
    for chunk in chunks {
        let v = (c as u64) ^ u64::from_le_bytes(*chunk);
        c = CRC_TABLES8[7][(v & 0xff) as usize]
            ^ CRC_TABLES8[6][((v >> 8) & 0xff) as usize]
            ^ CRC_TABLES8[5][((v >> 16) & 0xff) as usize]
            ^ CRC_TABLES8[4][((v >> 24) & 0xff) as usize]
            ^ CRC_TABLES8[3][((v >> 32) & 0xff) as usize]
            ^ CRC_TABLES8[2][((v >> 40) & 0xff) as usize]
            ^ CRC_TABLES8[1][((v >> 48) & 0xff) as usize]
            ^ CRC_TABLES8[0][((v >> 56) & 0xff) as usize];
    }
    for &b in remainder {
        c = CRC_TABLE[((c ^ b as u32) & 0xff) as usize] ^ (c >> 8);
    }
    c
}

pub(crate) fn crc32(data: &[u8]) -> u32 {
    crc32_update(0xffff_ffff, data) ^ 0xffff_ffff
}

/// Running Adler-32 state.
#[derive(Clone, Copy)]
struct Adler {
    a: u32,
    b: u32,
}

impl Adler {
    fn new() -> Adler {
        Adler { a: 1, b: 0 }
    }
    fn update(&mut self, data: &[u8]) {
        // Modulo in blocks: a,b stay well inside u32 for 5552-byte
        // runs (the classic zlib bound), so this is exact.
        for chunk in data.chunks(5552) {
            for &x in chunk {
                self.a += x as u32;
                self.b += self.a;
            }
            self.a %= 65521;
            self.b %= 65521;
        }
    }
    fn finish(self) -> u32 {
        (self.b << 16) | self.a
    }
}

#[cfg(test)]
fn adler32(data: &[u8]) -> u32 {
    let mut ad = Adler::new();
    ad.update(data);
    ad.finish()
}

fn png_chunk(out: &mut Vec<u8>, name: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    let crc_start = out.len();
    out.extend_from_slice(name);
    out.extend_from_slice(data);
    let crc = crc32(&out[crc_start..]);
    out.extend_from_slice(&crc.to_be_bytes());
}

/// Encode RGB24 pixels as a PNG (8-bit, colour type 2, no interlace).
/// `rgb` must hold exactly `width * height * 3` bytes; callers go
/// through [`encode_frame`], which checks that.
pub fn encode_png(width: u16, height: u16, rgb: &[u8]) -> Vec<u8> {
    let w = width as usize;
    let h = height as usize;
    let stride = w * 3;
    // Raw scanline data: one filter byte (0 = none) + RGB per row.
    let raw_len = h * (stride + 1);
    // zlib stream: 2 header + stored blocks (5 header bytes each)
    // + raw + 4 Adler. A zero-length raw still gets one empty block.
    let blocks = if raw_len == 0 {
        1
    } else {
        raw_len.div_ceil(65535)
    };
    let idat_len = 2 + raw_len + blocks * 5 + 4;

    let mut out = Vec::with_capacity(8 + 25 + 12 + idat_len + 12);
    out.extend_from_slice(&[137, 80, 78, 71, 13, 10, 26, 10]);
    let mut ihdr = [0u8; 13];
    ihdr[0..4].copy_from_slice(&(w as u32).to_be_bytes());
    ihdr[4..8].copy_from_slice(&(h as u32).to_be_bytes());
    ihdr[8..13].copy_from_slice(&[8, 2, 0, 0, 0]);
    png_chunk(&mut out, b"IHDR", &ihdr);

    // IDAT, streamed: length, name, then the zlib stream written
    // block by block directly from the scanlines, then CRC over
    // name+data (computed over the bytes already in `out`).
    out.extend_from_slice(&(idat_len as u32).to_be_bytes());
    let crc_start = out.len();
    out.extend_from_slice(b"IDAT");
    out.extend_from_slice(&[0x78, 0x01]); // zlib header, no compression
    let mut adler = Adler::new();
    if raw_len == 0 {
        out.extend_from_slice(&[1, 0, 0, 0xff, 0xff]);
    } else {
        // Walk the virtual raw stream (filter byte, row, filter
        // byte, row, ...) emitting stored blocks of <= 65535 bytes.
        // `pos` is the offset in that virtual stream.
        let mut pos = 0usize;
        while pos < raw_len {
            let n = (raw_len - pos).min(65535);
            let last = pos + n >= raw_len;
            out.push(if last { 1 } else { 0 }); // BFINAL, BTYPE=00
            out.extend_from_slice(&(n as u16).to_le_bytes());
            out.extend_from_slice(&(!(n as u16)).to_le_bytes());
            let mut written = 0usize;
            while written < n {
                let p = pos + written;
                let row = p / (stride + 1);
                let col = p % (stride + 1);
                if col == 0 {
                    out.push(0u8);
                    adler.update(&[0u8]);
                    written += 1;
                } else {
                    let take = (stride + 1 - col).min(n - written);
                    let src = row * stride + (col - 1);
                    let slice = &rgb[src..src + take];
                    out.extend_from_slice(slice);
                    adler.update(slice);
                    written += take;
                }
            }
            pos += n;
        }
    }
    out.extend_from_slice(&adler.finish().to_be_bytes());
    let crc = crc32(&out[crc_start..]);
    out.extend_from_slice(&crc.to_be_bytes());

    png_chunk(&mut out, b"IEND", &[]);
    out
}

// ---------------------------------------------------------------------------
// Key names: the operator's `--input key:...` takes a name or a number.
// Names resolve to X11 keysyms (the Linux native code); the Windows
// side maps the common ones to virtual-key codes. Single characters
// resolve to their own codepoint, which is the keysym for Latin-1.
// ---------------------------------------------------------------------------

/// Parse a key spec: a decimal/hex number ("0xff0d", "65293"), a name
/// ("Return", "Escape", "F1", "Left"), or a single character ("a").
/// Returns the X11 keysym.
pub fn parse_keyspec(spec: &str) -> Option<u32> {
    let s = spec.trim();
    if s.is_empty() {
        return None;
    }
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        return u32::from_str_radix(hex, 16).ok();
    }
    if let Ok(n) = s.parse::<u32>() {
        return Some(n);
    }
    let mut chars = s.chars();
    if let (Some(c), None) = (chars.next(), chars.next()) {
        return Some(c as u32);
    }
    let keysym = match s {
        "Return" | "Enter" => 0xff0d,
        "Escape" | "Esc" => 0xff1b,
        "Tab" => 0xff09,
        "space" => 0x0020,
        "BackSpace" => 0xff08,
        "Delete" => 0xffff,
        "Insert" => 0xff63,
        "Home" => 0xff50,
        "End" => 0xff57,
        "Prior" | "Page_Up" => 0xff55,
        "Next" | "Page_Down" => 0xff56,
        "Left" => 0xff51,
        "Up" => 0xff52,
        "Right" => 0xff53,
        "Down" => 0xff54,
        "Shift_L" => 0xffe1,
        "Shift_R" => 0xffe2,
        "Control_L" | "Ctrl" => 0xffe3,
        "Control_R" => 0xffe4,
        "Alt_L" => 0xffe9,
        "Alt_R" => 0xffea,
        "Super_L" => 0xffeb,
        "Super_R" => 0xffec,
        "Caps_Lock" => 0xffe5,
        "F1" => 0xffbe,
        "F2" => 0xffbf,
        "F3" => 0xffc0,
        "F4" => 0xffc1,
        "F5" => 0xffc2,
        "F6" => 0xffc3,
        "F7" => 0xffc4,
        "F8" => 0xffc5,
        "F9" => 0xffc6,
        "F10" => 0xffc7,
        "F11" => 0xffc8,
        "F12" => 0xffc9,
        _ => return None,
    };
    Some(keysym)
}

/// Map an X11 keysym to a Windows virtual-key code. Only the common
/// keys are mapped; anything else returns None and the client drops
/// the event with a log line.
#[cfg(windows)]
pub fn keysym_to_vk(keysym: u32) -> Option<u16> {
    match keysym {
        0x61..=0x7a => Some((keysym as u16) - 0x20), // 'a'..'z' -> 'A'..'Z'
        0x41..=0x5a => Some(keysym as u16),
        0x30..=0x39 => Some(keysym as u16),
        0x0020 => Some(0x20),
        0xff0d => Some(0x0d),
        0xff1b => Some(0x1b),
        0xff09 => Some(0x09),
        0xff08 => Some(0x08),
        0xffff => Some(0x2e),
        0xff63 => Some(0x2d),
        0xff50 => Some(0x24),
        0xff57 => Some(0x23),
        0xff55 => Some(0x21),
        0xff56 => Some(0x22),
        0xff51 => Some(0x25),
        0xff52 => Some(0x26),
        0xff53 => Some(0x27),
        0xff54 => Some(0x28),
        0xffe1 | 0xffe2 => Some(0x10),
        0xffe3 | 0xffe4 => Some(0x11),
        0xffe9 | 0xffea => Some(0x12),
        0xffe5 => Some(0x14),
        0xffbe..=0xffc9 => Some(0x70 + (keysym as u16 - 0xffbe)),
        // Punctuation (US layout OEM keys); shifted variants share the
        // same VK, the sender supplies Shift separately.
        0x2d | 0x5f => Some(0xbd), // - _
        0x3d | 0x2b => Some(0xbb), // = +
        0x5b | 0x7b => Some(0xdb), // [ {
        0x5d | 0x7d => Some(0xdd), // ] }
        0x5c | 0x7c => Some(0xdc), // \ |
        0x3b | 0x3a => Some(0xba), // ; :
        0x27 | 0x22 => Some(0xde), // ' "
        0x2c | 0x3c => Some(0xbc), // , <
        0x2e | 0x3e => Some(0xbe), // . >
        0x2f | 0x3f => Some(0xbf), // / ?
        0x60 | 0x7e => Some(0xc0), // ` ~
        _ => None,
    }
}

/// Validate one input event against the captured screen size without
/// injecting it. Buttons 1-3 are left/middle/right, 4/5 are wheel
/// up/down (audit M4/M13).
pub fn validate_input(
    screen_size: Option<(u16, u16)>,
    kind: u8,
    x: u16,
    y: u16,
    key: u32,
    pressed: u8,
) -> Result<(), String> {
    let (width, height) = match screen_size {
        Some(s) => s,
        None => return Err("desktop session has not reported its screen size yet".to_string()),
    };
    match kind {
        0 | 1 => {
            if x >= width || y >= height {
                return Err(format!(
                    "input at {},{} is outside the {}x{} screen; ignored",
                    x, y, width, height
                ));
            }
        }
        2 => {}
        _ => return Err(format!("unknown input kind {}", kind)),
    }
    if kind == 1 && !(1..=5).contains(&key) {
        return Err(format!("unknown mouse button {}", key));
    }
    if pressed > 1 {
        return Err(format!("bad pressed flag {}", pressed));
    }
    Ok(())
}

/// Validate one input event against the screen size the client last
/// captured, then inject it (in-process; the client normally routes
/// input through the helper process instead — see [`DesktopService`]).
/// Out-of-range coordinates, unknown kinds, and unknown buttons/keys
/// are dropped with an error — never clamped, never executed.
pub fn handle_input(
    screen_size: Option<(u16, u16)>,
    kind: u8,
    x: u16,
    y: u16,
    key: u32,
    pressed: u8,
) -> Result<(), String> {
    let view = screen_size.map(|(width, height)| ViewGeometry {
        origin_x: 0,
        origin_y: 0,
        width,
        height,
    });
    handle_input_view(view, kind, x, y, key, pressed)
}

/// Validate one input event against the session's current canvas,
/// translate it by the canvas origin, then inject it. This is the
/// multi-monitor path: a click at canvas (10, 10) while showing a
/// display whose top-left is (1920, 0) injects at (1930, 10).
pub fn handle_input_view(
    view: Option<ViewGeometry>,
    kind: u8,
    x: u16,
    y: u16,
    key: u32,
    pressed: u8,
) -> Result<(), String> {
    handle_input_scaled(view, 1, kind, x, y, key, pressed)
}

/// Like [`handle_input_view`], but the operator's coordinates
/// are in the adaptively downscaled frame space (canvas /
/// `scale`): validation runs against the scaled size and the
/// point is multiplied back to canvas pixels before the
/// display-origin translation, so a click lands where the
/// operator tapped even at half resolution.
pub fn handle_input_scaled(
    view: Option<ViewGeometry>,
    scale: u8,
    kind: u8,
    x: u16,
    y: u16,
    key: u32,
    pressed: u8,
) -> Result<(), String> {
    let scale = scale.max(1) as u32;
    validate_input(
        view.map(|v| {
            (
                (v.width as u32 / scale) as u16,
                (v.height as u32 / scale) as u16,
            )
        }),
        kind,
        x,
        y,
        key,
        pressed,
    )?;
    let (vx, vy) = match view {
        Some(v) if kind == 0 || kind == 1 => {
            map_input_coords(&v, (x as u32 * scale) as u16, (y as u32 * scale) as u16)?
        }
        _ => (x as i32, y as i32),
    };
    platform::inject_input(kind, vx, vy, key, pressed)
}

// ---------------------------------------------------------------------------
// Linux screen capture + input injection via X11 (raw FFI to libX11)
// and XTest (raw FFI to libXtst).
//
// No X11 wrapper crate is used: the handful of calls needed are
// declared here directly. Input injection uses XTestFakeInput, not
// XSendEvent: XTest events are indistinguishable from real hardware
// input, so applications accept them; synthetic XSendEvent events
// carry the send_event flag and several toolkits (Tk included —
// verified live on this machine) silently ignore the button ones.
// Runtime dependency on Linux: libXtst.so.6 (present on virtually
// every X11 desktop; `apt install libxtst6`).
//
// This code runs inside the `desktop-helper` child process (see the
// module docs), so even an unrecoverable X IO error only ends the
// helper. On top of that, a recording XSetErrorHandler is installed
// so ordinary protocol errors fail one call instead of exiting.
// ---------------------------------------------------------------------------

#[cfg(target_os = "linux")]
mod platform {
    use super::{DesktopConfig, MonitorSelection, SessionView};
    use crate::protocol::{Frame, MonitorInfo};
    use std::os::raw::{c_char, c_int, c_uchar, c_uint, c_ulong, c_void};
    use std::ptr;
    use std::sync::atomic::{AtomicU8, Ordering};
    use std::sync::mpsc::{Receiver, SyncSender};

    type Display = c_void;
    type Window = c_ulong;
    type KeySym = c_ulong;

    const Z_PIXMAP: c_int = 2;
    const ALL_PLANES: c_ulong = !0;

    /// The first fields of XImage (Xlib.h), in order, up to the colour
    /// masks. Only the fields this module reads are named; the rest of
    /// the struct follows in memory but is never touched.
    #[repr(C)]
    struct XImage {
        width: c_int,
        height: c_int,
        xoffset: c_int,
        format: c_int,
        data: *mut c_char,
        byte_order: c_int,
        bitmap_unit: c_int,
        bitmap_bit_order: c_int,
        bitmap_pad: c_int,
        depth: c_int,
        bytes_per_line: c_int,
        bits_per_pixel: c_int,
        red_mask: c_ulong,
        green_mask: c_ulong,
        blue_mask: c_ulong,
    }

    /// XErrorEvent (Xlib.h), only the fields the handler reads.
    #[repr(C)]
    struct XErrorEvent {
        type_: c_int,
        display: *mut Display,
        resource_id: c_ulong,
        serial: c_ulong,
        error_code: c_uchar,
        request_code: c_uchar,
        minor_code: c_uchar,
    }

    type XErrorHandler = extern "C" fn(*mut Display, *mut XErrorEvent) -> c_int;

    #[link(name = "X11")]
    extern "C" {
        fn XInitThreads() -> c_int;
        fn XSetErrorHandler(handler: Option<XErrorHandler>) -> Option<XErrorHandler>;
        fn XOpenDisplay(display_name: *const c_char) -> *mut Display;
        fn XCloseDisplay(display: *mut Display) -> c_int;
        fn XDefaultScreen(display: *mut Display) -> c_int;
        fn XDefaultRootWindow(display: *mut Display) -> Window;
        fn XDisplayWidth(display: *mut Display, screen: c_int) -> c_int;
        fn XDisplayHeight(display: *mut Display, screen: c_int) -> c_int;
        fn XGetImage(
            display: *mut Display,
            d: Window,
            x: c_int,
            y: c_int,
            width: c_uint,
            height: c_uint,
            plane_mask: c_ulong,
            format: c_int,
        ) -> *mut XImage;
        fn XDestroyImage(image: *mut XImage) -> c_int;
        fn XFlush(display: *mut Display) -> c_int;
        fn XSync(display: *mut Display, discard: c_int) -> c_int;
        fn XKeysymToKeycode(display: *mut Display, keysym: KeySym) -> c_uchar;
        fn XGetAtomName(display: *mut Display, atom: c_ulong) -> *mut c_char;
        fn XQueryPointer(
            display: *mut Display,
            window: Window,
            root_return: *mut Window,
            child_return: *mut Window,
            root_x: *mut c_int,
            root_y: *mut c_int,
            win_x: *mut c_int,
            win_y: *mut c_int,
            mask: *mut c_uint,
        ) -> c_int;
        fn XFree(data: *mut c_void) -> c_int;
    }

    // XTest fake input (libXtst): these generate events that are
    // indistinguishable from real hardware input.
    #[link(name = "Xtst")]
    extern "C" {
        fn XTestFakeMotionEvent(
            display: *mut Display,
            screen_number: c_int,
            x: c_int,
            y: c_int,
            delay: c_ulong,
        ) -> c_int;
        fn XTestFakeButtonEvent(
            display: *mut Display,
            button: c_uint,
            is_press: c_int,
            delay: c_ulong,
        ) -> c_int;
        fn XTestFakeKeyEvent(
            display: *mut Display,
            keycode: c_uint,
            is_press: c_int,
            delay: c_ulong,
        ) -> c_int;
    }

    /// Last X protocol error code seen by the error handler (0 =
    /// none since it was last cleared). Xlib's default handler
    /// prints and calls exit(); ours records and returns, so a
    /// BadMatch from a resolution change fails one frame instead of
    /// killing the process (audit H6). The X *IO* error handler is
    /// deliberately left at the default: it must not return, and
    /// this code runs in the helper child process precisely so that
    /// exit is survivable.
    static LAST_X_ERROR: AtomicU8 = AtomicU8::new(0);

    extern "C" fn record_x_error(_display: *mut Display, event: *mut XErrorEvent) -> c_int {
        if !event.is_null() {
            let code = unsafe { (*event).error_code };
            LAST_X_ERROR.store(code, Ordering::SeqCst);
        }
        0
    }

    fn take_x_error() -> u8 {
        LAST_X_ERROR.swap(0, Ordering::SeqCst)
    }

    /// Xlib is not thread-safe unless XInitThreads was called first,
    /// and this process opens displays from several threads at once
    /// (one capture loop per desktop session, plus input injection).
    /// Call once, before any other Xlib call. The return value is
    /// checked (audit L4): if it reports failure, `X_LOCK` below
    /// still serialises every call, which is what actually keeps us
    /// safe; the warning just records that per-display locking is
    /// unavailable.
    ///
    /// XInitThreads alone does NOT save this process. It only
    /// serializes access per Display; XOpenDisplay / XCloseDisplay
    /// and the XTest extension registry touch process-global
    /// Xlib/libxcb state that per-display locking does not cover.
    /// Verified 2026-12-05 (see TESTING.md, phase 3 addendum): with
    /// XInitThreads in place, one capture loop plus concurrent input
    /// injection — each event opening and closing its own display
    /// from a throwaway thread — corrupted the heap within ~2 s and
    /// the process died with `malloc(): unaligned tcache chunk
    /// detected`, the abort firing inside a concurrent XOpenDisplay
    /// (libxcb connect malloc) while sibling threads sat inside
    /// XTestFakeMotionEvent / XOpenDisplay. Two capture loops with
    /// no input ran 30 s / 238 frames without a crash, so the
    /// trigger is the input path's open/close churn, not capture.
    ///
    /// The fix is `X_LOCK` below: at most one thread in this
    /// process is inside Xlib at any moment, and input injection
    /// reuses one shared display (`INPUT_DISPLAY`) instead of
    /// opening + closing one per event. Every Xlib call in this
    /// module runs with the lock held; the lock is never held across
    /// a frame encode, a network send, or the pixel conversion
    /// (only across the X calls and the raw pixel copy), so capture
    /// (a few ms per frame) and input (sub-ms per event) never
    /// starve each other.
    static INIT_THREADS: std::sync::Once = std::sync::Once::new();

    fn ensure_threads_init() {
        INIT_THREADS.call_once(|| unsafe {
            if XInitThreads() == 0 {
                tracing::warn!("XInitThreads failed; relying on the process-wide X lock alone");
            }
            XSetErrorHandler(Some(record_x_error));
        });
    }

    /// Process-wide lock serialising every Xlib call in this
    /// process. See the `INIT_THREADS` comment above for why
    /// XInitThreads is not enough on its own.
    static X_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// Take `X_LOCK`. Poisoning is tolerated: the only way a
    /// holder could panic is inside an X call, and the calls below
    /// do not panic, so a poisoned lock still means the X state is
    /// usable — wedging the desktop forever would be worse.
    pub(crate) fn x_lock() -> std::sync::MutexGuard<'static, ()> {
        ensure_threads_init();
        X_LOCK.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// One display connection shared by every input injection,
    /// opened lazily under `X_LOCK`. Opening + closing a display
    /// per input event is the churn that crashed the process. The
    /// connection is stored as a plain address (`usize`, not a raw
    /// pointer) so the static stays `Sync`; the address is only
    /// ever turned back into a pointer and used while `X_LOCK` is
    /// held. If an injection reports an X error, the display is
    /// closed and forgotten so the next event reopens a fresh
    /// connection instead of reusing a dead one forever (audit H6).
    static INPUT_DISPLAY: std::sync::Mutex<Option<usize>> = std::sync::Mutex::new(None);

    /// Open the display named by $DISPLAY. Caller must hold
    /// `X_LOCK`: opening a display touches the same process-global
    /// Xlib state the lock protects. Err(String) when there is no
    /// display (headless machine without Xvfb / X server).
    fn open_display_locked() -> Result<*mut Display, String> {
        ensure_threads_init();
        let d = unsafe { XOpenDisplay(ptr::null()) };
        if d.is_null() {
            Err("cannot open X display (no $DISPLAY? headless machine?)".to_string())
        } else {
            Ok(d)
        }
    }

    /// The shared input display, opening it on first use. Caller
    /// must hold `X_LOCK` (see `INPUT_DISPLAY`).
    fn input_display() -> Result<*mut Display, String> {
        let mut slot = INPUT_DISPLAY.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(addr) = *slot {
            let d = addr as *mut Display;
            if !d.is_null() {
                return Ok(d);
            }
        }
        let d = open_display_locked()?;
        *slot = Some(d as usize);
        Ok(d)
    }

    /// Forget (and close) the shared input display after an error.
    /// Caller must hold `X_LOCK`.
    fn drop_input_display() {
        let mut slot = INPUT_DISPLAY.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(addr) = slot.take() {
            let d = addr as *mut Display;
            if !d.is_null() {
                unsafe { XCloseDisplay(d) };
            }
        }
    }

    fn mask_shift(mask: c_ulong) -> u32 {
        if mask == 0 {
            return 0;
        }
        mask.trailing_zeros()
    }

    /// One grabbed frame's raw pixels, copied out of Xlib memory
    /// while `X_LOCK` was held. Conversion to RGB24 happens after
    /// the lock is dropped (audit L4).
    struct RawImage {
        width: u32,
        height: u32,
        bits_per_pixel: i32,
        bytes_per_line: usize,
        red_mask: u64,
        green_mask: u64,
        blue_mask: u64,
        data: Vec<u8>,
    }

    /// Convert raw X pixels to RGB24, checking every dimension and
    /// stride before touching the buffer (audit L4: the old version
    /// trusted Xlib's geometry blindly). Handles 32-bit (BGRX/BGRA)
    /// and 24-bit (BGR) ZPixmap images, reading the colour masks
    /// instead of assuming a byte order.
    fn image_to_rgb(img: &RawImage) -> Result<Vec<u8>, String> {
        let w = img.width as usize;
        let h = img.height as usize;
        if w == 0 || h == 0 || w > u16::MAX as usize || h > u16::MAX as usize {
            return Err(format!("implausible screen geometry {}x{}", w, h));
        }
        let bytes_per_pixel = match img.bits_per_pixel {
            32 => 4usize,
            24 => 3usize,
            other => return Err(format!("unsupported pixel depth {}bpp", other)),
        };
        if img.bytes_per_line < w * bytes_per_pixel {
            return Err(format!(
                "bytes_per_line {} too small for width {} at {}bpp",
                img.bytes_per_line, w, img.bits_per_pixel
            ));
        }
        let needed = img
            .bytes_per_line
            .checked_mul(h)
            .ok_or_else(|| "frame size overflow".to_string())?;
        if img.data.len() < needed {
            return Err(format!(
                "pixel buffer {} bytes, need {}",
                img.data.len(),
                needed
            ));
        }
        let rgb_len = w
            .checked_mul(h)
            .and_then(|n| n.checked_mul(3))
            .ok_or_else(|| "frame size overflow".to_string())?;
        let mut rgb = vec![0u8; rgb_len];
        let r_shift = mask_shift(img.red_mask as c_ulong);
        let g_shift = mask_shift(img.green_mask as c_ulong);
        let b_shift = mask_shift(img.blue_mask as c_ulong);
        if img.bits_per_pixel == 32
            && img.red_mask == 0x00ff_0000
            && img.green_mask == 0x0000_ff00
            && img.blue_mask == 0x0000_00ff
        {
            // The overwhelmingly common layout (little-endian
            // BGRX): a straight byte shuffle the compiler can
            // vectorise, no per-pixel mask/shift arithmetic.
            for y in 0..h {
                let row = &img.data[y * img.bytes_per_line..y * img.bytes_per_line + w * 4];
                let out = &mut rgb[y * w * 3..(y + 1) * w * 3];
                for (src, dst) in row
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .zip(out.as_chunks_mut::<3>().0)
                {
                    dst[0] = src[2];
                    dst[1] = src[1];
                    dst[2] = src[0];
                }
            }
        } else if img.bits_per_pixel == 32 {
            for y in 0..h {
                let row = &img.data[y * img.bytes_per_line..];
                for x in 0..w {
                    let px = u32::from_ne_bytes([
                        row[x * 4],
                        row[x * 4 + 1],
                        row[x * 4 + 2],
                        row[x * 4 + 3],
                    ]);
                    let o = (y * w + x) * 3;
                    rgb[o] = ((px & img.red_mask as u32) >> r_shift) as u8;
                    rgb[o + 1] = ((px & img.green_mask as u32) >> g_shift) as u8;
                    rgb[o + 2] = ((px & img.blue_mask as u32) >> b_shift) as u8;
                }
            }
        } else {
            for y in 0..h {
                let row = &img.data[y * img.bytes_per_line..];
                for x in 0..w {
                    // 24-bit X images store B, G, R on little-endian.
                    let o = (y * w + x) * 3;
                    rgb[o] = row[x * 3 + 2];
                    rgb[o + 1] = row[x * 3 + 1];
                    rgb[o + 2] = row[x * 3];
                }
            }
        }
        Ok(rgb)
    }

    // ---------------------------------------------------------------
    // Display enumeration via XRandR 1.5 (XRRGetMonitors).
    //
    // libXrandr is loaded at runtime with dlopen instead of being
    // linked: the runtime library ships with every X11 desktop,
    // but the -dev symlink (libXrandr.so) often does not, and a
    // link-time dependency would add a package requirement to
    // every install for a feature that must degrade gracefully.
    // When the library or the extension is unavailable, the root
    // window is reported as a single display — capture still works
    // exactly as before multi-monitor support.
    // ---------------------------------------------------------------

    /// XRRMonitorInfo (randr.h), field for field. `Bool` is an int
    /// and `Atom`/`RROutput` are unsigned longs in Xlib.
    #[repr(C)]
    struct XRRMonitorInfo {
        name: c_ulong,
        primary: c_int,
        automatic: c_int,
        noutput: c_int,
        x: c_int,
        y: c_int,
        width: c_int,
        height: c_int,
        mwidth: c_int,
        mheight: c_int,
        outputs: *mut c_ulong,
    }

    type XRRGetMonitorsFn =
        unsafe extern "C" fn(*mut Display, Window, c_int, *mut c_int) -> *mut XRRMonitorInfo;
    type XRRFreeMonitorsFn = unsafe extern "C" fn(*mut XRRMonitorInfo);

    /// The two XRandR entry points, resolved once. The dlopen
    /// handle is deliberately never closed: the function pointers
    /// must stay valid for the life of the process.
    fn randr_fns() -> Option<(XRRGetMonitorsFn, XRRFreeMonitorsFn)> {
        static FNS: std::sync::OnceLock<Option<(usize, usize)>> = std::sync::OnceLock::new();
        let addrs = FNS.get_or_init(|| unsafe {
            let lib = std::ffi::CString::new("libXrandr.so.2").ok()?;
            let handle = libc::dlopen(lib.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL);
            if handle.is_null() {
                return None;
            }
            let get_name = std::ffi::CString::new("XRRGetMonitors").ok()?;
            let free_name = std::ffi::CString::new("XRRFreeMonitors").ok()?;
            let get = libc::dlsym(handle, get_name.as_ptr());
            let free = libc::dlsym(handle, free_name.as_ptr());
            if get.is_null() || free.is_null() {
                return None;
            }
            Some((get as usize, free as usize))
        });
        addrs.map(|(get, free)| unsafe {
            (
                std::mem::transmute::<usize, XRRGetMonitorsFn>(get),
                std::mem::transmute::<usize, XRRFreeMonitorsFn>(free),
            )
        })
    }

    /// Enumerate displays on an already-open display connection.
    /// Caller must hold `X_LOCK`. Falls back to one display (the
    /// root window) whenever XRandR cannot answer; Err only when
    /// even the root geometry is implausible (no real display).
    fn enumerate_locked(display: *mut Display) -> Result<Vec<MonitorInfo>, String> {
        let screen = unsafe { XDefaultScreen(display) };
        let root = unsafe { XDefaultRootWindow(display) };
        let root_w = unsafe { XDisplayWidth(display, screen) };
        let root_h = unsafe { XDisplayHeight(display, screen) };
        if root_w <= 0 || root_h <= 0 || root_w > u16::MAX as c_int || root_h > u16::MAX as c_int {
            return Err(format!(
                "display reports an implausible screen size {}x{}",
                root_w, root_h
            ));
        }
        if let Some(monitors) = randr_monitors(display, root, root_w, root_h) {
            if !monitors.is_empty() {
                return Ok(monitors);
            }
        }
        Ok(super::fallback_monitors(root_w as u32, root_h as u32))
    }

    /// XRandR monitor list, or None when the library/extension is
    /// unavailable or reports something unusable. Caller holds
    /// `X_LOCK`.
    fn randr_monitors(
        display: *mut Display,
        root: Window,
        root_w: c_int,
        root_h: c_int,
    ) -> Option<Vec<MonitorInfo>> {
        let (get_monitors, free_monitors) = randr_fns()?;
        let _ = take_x_error();
        let mut count: c_int = 0;
        // get_active = True: only displays currently showing.
        let infos = unsafe { get_monitors(display, root, 1, &mut count) };
        if infos.is_null() || count <= 0 {
            if !infos.is_null() {
                unsafe { free_monitors(infos) };
            }
            let _ = take_x_error();
            return None;
        }
        let mut out = Vec::new();
        for i in 0..count {
            let info = unsafe { &*infos.add(i as usize) };
            if info.width <= 0 || info.height <= 0 {
                continue;
            }
            // A monitor outside the root window cannot be grabbed
            // with XGetImage; treat the whole answer as unusable
            // rather than offering a display that shows nothing.
            if info.x < 0
                || info.y < 0
                || info.x as i64 + info.width as i64 > root_w as i64
                || info.y as i64 + info.height as i64 > root_h as i64
            {
                unsafe { free_monitors(infos) };
                return None;
            }
            let name = if info.name != 0 {
                let ptr = unsafe { XGetAtomName(display, info.name) };
                if ptr.is_null() {
                    format!("Display {}", out.len() + 1)
                } else {
                    let name = unsafe { std::ffi::CStr::from_ptr(ptr) }
                        .to_string_lossy()
                        .into_owned();
                    unsafe { XFree(ptr as *mut c_void) };
                    if name.is_empty() {
                        format!("Display {}", out.len() + 1)
                    } else {
                        name
                    }
                }
            } else {
                format!("Display {}", out.len() + 1)
            };
            out.push(MonitorInfo {
                index: out.len() as u8,
                name,
                x: info.x,
                y: info.y,
                width: info.width as u32,
                height: info.height as u32,
                primary: info.primary != 0,
            });
        }
        unsafe { free_monitors(infos) };
        let _ = take_x_error();
        Some(super::normalize_monitors(out))
    }

    /// List this machine's displays (see `super::enumerate_monitors`).
    pub fn enumerate_monitors() -> Result<Vec<MonitorInfo>, String> {
        let _guard = x_lock();
        let display = open_display_locked()?;
        let result = enumerate_locked(display);
        unsafe { XCloseDisplay(display) };
        result
    }

    /// The capture loop. Runs on a blocking thread inside the
    /// helper process: opens the display, reports the screen size
    /// (ack first, so the operator knows the size before the first
    /// frame), then grabs + encodes + sends frames at the
    /// configured rate until the stop channel fires or the display
    /// goes away. Always ends by sending DesktopStop so the
    /// operator exits cleanly instead of hanging.
    ///
    /// `tx` is a bounded sync channel: frames are `try_send` (a
    /// full queue drops the frame — the newest frame is the one
    /// that matters), ack/stop use a blocking send so they are
    /// never dropped. A panic anywhere in the loop is caught and
    /// turned into the same DesktopStop cleanup (audit L4).
    pub fn capture_loop(
        tx: SyncSender<Frame>,
        session_id: u32,
        cfg: DesktopConfig,
        view: std::sync::Arc<std::sync::Mutex<SessionView>>,
        stop: Receiver<()>,
        keyframe: std::sync::Arc<std::sync::atomic::AtomicBool>,
    ) {
        let tx2 = tx.clone();
        let view2 = view.clone();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            capture_loop_inner(tx, session_id, cfg, view, stop, keyframe)
        }));
        if result.is_err() {
            tracing::error!(
                "desktop session {}: capture loop panicked; stopping",
                session_id
            );
            if let Ok(mut view) = view2.lock() {
                view.geometry = None;
            }
            let _ = tx2.send(Frame::DesktopStop { session_id });
        }
    }

    fn capture_loop_inner(
        tx: SyncSender<Frame>,
        session_id: u32,
        cfg: DesktopConfig,
        view: std::sync::Arc<std::sync::Mutex<SessionView>>,
        stop: Receiver<()>,
        keyframe: std::sync::Arc<std::sync::atomic::AtomicBool>,
    ) {
        let display = {
            let _guard = x_lock();
            match open_display_locked() {
                Ok(d) => d,
                Err(e) => {
                    drop(_guard);
                    let _ = tx.send(Frame::DesktopStartAck {
                        session_id,
                        ok: false,
                        message: e,
                        width: 0,
                        height: 0,
                    });
                    let _ = tx.send(Frame::DesktopStop { session_id });
                    return;
                }
            }
        };
        let root = {
            let _guard = x_lock();
            unsafe { XDefaultRootWindow(display) }
        };
        // Enumerate displays and resolve the starting canvas (all
        // displays stitched unless a selection raced ahead of us).
        // Enumeration failure here is a refusal with a reason, not
        // a crash: no display, no session.
        let start_geometry = {
            let enumerated = {
                let _guard = x_lock();
                enumerate_locked(display)
            };
            match enumerated {
                Ok(monitors) => {
                    let mut view = view.lock().unwrap();
                    match view.refresh(monitors) {
                        Ok((g, _)) => g,
                        Err(e) => {
                            drop(view);
                            refuse_start(&tx, session_id, display, e);
                            return;
                        }
                    }
                }
                Err(e) => {
                    refuse_start(&tx, session_id, display, e);
                    return;
                }
            }
        };
        let display_count = view.lock().unwrap().monitors.len();
        let _ = tx.send(Frame::DesktopStartAck {
            session_id,
            ok: true,
            message: "sharing".to_string(),
            width: start_geometry.width as u32,
            height: start_geometry.height as u32,
        });
        tracing::info!(
            "desktop session {} started: canvas {}x{} at {},{} ({} display(s)), {} fps, {} quality, format {}",
            session_id,
            start_geometry.width,
            start_geometry.height,
            start_geometry.origin_x,
            start_geometry.origin_y,
            display_count,
            cfg.fps,
            cfg.quality,
            cfg.format.as_str()
        );

        let mut pacer = super::FramePacer::new(cfg.frame_interval());
        let mut seq: u32 = 0;
        let mut encoder = super::FrameEncoder::new(cfg);
        let mut adaptive = super::Adaptive::new();
        let mut adapt_scale: u8 = 1;
        let mut adapt_keyframe = false;
        let mut cur_geometry = start_geometry;
        let mut last_cursor: Option<(u16, u16, bool)> = None;
        let mut grab_failures: u32 = 0;
        let mut last_enum = std::time::Instant::now();
        loop {
            // Wait for the next scheduled capture start (the
            // first frame goes immediately), or stop early.
            if !pacer.wait(&stop) {
                break;
            }
            if adaptive.tick() {
                adapt_scale = super::apply_adaptive(
                    &adaptive,
                    &cfg,
                    &mut pacer,
                    &mut encoder,
                    &view,
                    session_id,
                );
                adapt_keyframe = true;
            }
            // Re-enumerate displays at most twice a second
            // (audit H6, throttled): a resolution change or a
            // display plugged/unplugged takes effect within
            // MONITOR_ENUM_INTERVAL, an operator selection
            // switch on the next frame via the shared view, and
            // we never grab a stale rectangle for longer than
            // that. A transient enumeration failure keeps the
            // last known layout.
            let (geometry, fell_back) = if last_enum.elapsed() >= super::MONITOR_ENUM_INTERVAL {
                last_enum = std::time::Instant::now();
                let enumerated = {
                    let _guard = x_lock();
                    enumerate_locked(display)
                };
                let mut view = view.lock().unwrap();
                let monitors = match enumerated {
                    Ok(m) => m,
                    Err(e) => {
                        tracing::info!(
                            "desktop session {}: display enumeration failed ({}); keeping last layout",
                            session_id,
                            e
                        );
                        Vec::new() // refresh keeps the stored list
                    }
                };
                match view.refresh(monitors) {
                    Ok(v) => v,
                    Err(e) => {
                        tracing::info!("desktop session {}: {}; stopping", session_id, e);
                        break;
                    }
                }
            } else {
                let view = view.lock().unwrap();
                (view.geometry.unwrap_or(cur_geometry), false)
            };
            if fell_back {
                tracing::info!(
                    "desktop session {}: selected display disappeared; showing all displays",
                    session_id
                );
                let _ = tx.send(Frame::DesktopSelectMonitorAck {
                    session_id,
                    ok: false,
                    message: "selected display disappeared; showing all displays".to_string(),
                    monitor: MonitorSelection::All.to_wire(),
                    width: geometry.width as u32,
                    height: geometry.height as u32,
                });
            }
            let geometry_changed = geometry != cur_geometry;
            if geometry_changed {
                tracing::info!(
                    "desktop session {}: canvas {}x{} at {},{} -> {}x{} at {},{}",
                    session_id,
                    cur_geometry.width,
                    cur_geometry.height,
                    cur_geometry.origin_x,
                    cur_geometry.origin_y,
                    geometry.width,
                    geometry.height,
                    geometry.origin_x,
                    geometry.origin_y
                );
                cur_geometry = geometry;
            }
            // Grab + copy the raw pixels out under the lock; the
            // conversion and encode run after it is dropped. The
            // grab rectangle is the current canvas: one display,
            // or the stitched bounding box.
            let raw = {
                let _guard = x_lock();
                let _ = take_x_error();
                let img = unsafe {
                    XGetImage(
                        display,
                        root,
                        geometry.origin_x as c_int,
                        geometry.origin_y as c_int,
                        geometry.width as c_uint,
                        geometry.height as c_uint,
                        ALL_PLANES,
                        Z_PIXMAP,
                    )
                };
                if img.is_null() {
                    let code = take_x_error();
                    grab_failures += 1;
                    tracing::info!(
                        "desktop session {}: XGetImage failed (X error {}, {} in a row)",
                        session_id,
                        code,
                        grab_failures
                    );
                    if grab_failures >= 30 {
                        break;
                    }
                    continue;
                }
                grab_failures = 0;
                let (iw, ih, bpp, bpl, rm, gm, bm, data_ptr) = unsafe {
                    (
                        (*img).width,
                        (*img).height,
                        (*img).bits_per_pixel,
                        (*img).bytes_per_line,
                        (*img).red_mask,
                        (*img).green_mask,
                        (*img).blue_mask,
                        (*img).data,
                    )
                };
                let copied = if iw > 0 && ih > 0 && bpl > 0 && !data_ptr.is_null() {
                    let len = (bpl as usize).checked_mul(ih as usize);
                    match len {
                        Some(len) if len <= 512 * 1024 * 1024 => {
                            let slice =
                                unsafe { std::slice::from_raw_parts(data_ptr as *const u8, len) };
                            Some(RawImage {
                                width: iw as u32,
                                height: ih as u32,
                                bits_per_pixel: bpp,
                                bytes_per_line: bpl as usize,
                                red_mask: rm,
                                green_mask: gm,
                                blue_mask: bm,
                                data: slice.to_vec(),
                            })
                        }
                        _ => None,
                    }
                } else {
                    None
                };
                unsafe { XDestroyImage(img) };
                match copied {
                    Some(r) => r,
                    None => {
                        tracing::info!(
                            "desktop session {}: XGetImage returned implausible geometry {}x{} bpp {} bpl {}; skipping frame",
                            session_id, iw, ih, bpp, bpl
                        );
                        continue;
                    }
                }
            };
            let rgb = match image_to_rgb(&raw) {
                Ok(rgb) => rgb,
                Err(e) => {
                    tracing::info!("desktop session {}: {}; skipping frame", session_id, e);
                    continue;
                }
            };
            // A canvas switch (selection change, display gone,
            // resolution change) forces a keyframe: the diff
            // reference describes a different rectangle. The diff
            // encoder also keyframes on size change by itself;
            // this covers same-size switches to another display.
            let kf_requested = keyframe.swap(false, std::sync::atomic::Ordering::SeqCst);
            if kf_requested && !geometry_changed && adaptive.pressure() {
                adapt_scale = super::apply_adaptive(
                    &adaptive,
                    &cfg,
                    &mut pacer,
                    &mut encoder,
                    &view,
                    session_id,
                );
            }
            let force_keyframe = kf_requested || geometry_changed || fell_back || adapt_keyframe;
            adapt_keyframe = false;
            let (rgb, frame_w, frame_h) = if adapt_scale == 2 {
                super::downscale_half(&rgb, raw.width as u16, raw.height as u16)
            } else {
                (rgb, raw.width as u16, raw.height as u16)
            };
            let encode_started = std::time::Instant::now();
            let (encoded, commit) =
                match encoder.encode(seq, frame_w, frame_h, &rgb, force_keyframe) {
                    Ok(v) => v,
                    Err(e) => {
                        tracing::info!(
                            "desktop session {}: encode failed: {}; stopping",
                            session_id,
                            e
                        );
                        break;
                    }
                };
            if super::note_encoded_frame_size(
                &mut adaptive,
                &cfg,
                &mut pacer,
                &mut encoder,
                &view,
                session_id,
                encoded.len(),
                &mut adapt_scale,
                &mut adapt_keyframe,
            ) {
                // A full PNG (or a lossless diff keyframe) of a
                // large canvas can pass the 16 MiB frame cap; skip
                // it rather than breaking the channel. The diff
                // reference is not advanced, so the next delta
                // still builds on the last queued frame — and the
                // oversize frame is an adaptive pressure signal,
                // so quality/resolution step down until frames
                // fit instead of skipping forever.
                tracing::info!(
                    "desktop session {}: frame {} too large ({} bytes); skipped, adaptive level {}",
                    session_id,
                    seq,
                    encoded.len(),
                    adaptive.level()
                );
                seq = seq.wrapping_add(1);
                continue;
            }
            if encode_started.elapsed() > cfg.frame_interval() * 3 / 2 && adaptive.pressure() {
                adapt_scale = super::apply_adaptive(
                    &adaptive,
                    &cfg,
                    &mut pacer,
                    &mut encoder,
                    &view,
                    session_id,
                );
                adapt_keyframe = true;
            }
            let frame = Frame::DesktopFrame {
                session_id,
                seq,
                width: frame_w,
                height: frame_h,
                format: cfg.format as u8,
                data: encoded,
            };
            seq = seq.wrapping_add(1);
            // Latest-frame policy: if the parent is behind, drop
            // this frame instead of queueing stale screen data.
            // A dropped diff frame is not committed, so the delta
            // chain stays intact (see diff.rs). A full queue is
            // also an adaptive pressure signal.
            match tx.try_send(frame) {
                Ok(()) => encoder.commit(commit, rgb),
                Err(std::sync::mpsc::TrySendError::Full(_)) => {
                    if adaptive.pressure() {
                        adapt_scale = super::apply_adaptive(
                            &adaptive,
                            &cfg,
                            &mut pacer,
                            &mut encoder,
                            &view,
                            session_id,
                        );
                        adapt_keyframe = true;
                    }
                }
                Err(std::sync::mpsc::TrySendError::Disconnected(_)) => break,
            }
            // Cursor sync: capture excludes the pointer sprite,
            // so report its position separately when it moves.
            let cursor_pos = {
                let _guard = x_lock();
                let (mut rr, mut cr): (Window, Window) = (0, 0);
                let (mut rx, mut ry, mut wx, mut wy, mut mask) = (0, 0, 0, 0, 0 as c_uint);
                let ok = unsafe {
                    XQueryPointer(
                        display, root, &mut rr, &mut cr, &mut rx, &mut ry, &mut wx, &mut wy,
                        &mut mask,
                    )
                };
                if ok != 0 {
                    Some((rx, ry))
                } else {
                    None
                }
            };
            if let Some(pos) = cursor_pos {
                let frame = super::cursor_frame(session_id, &geometry, adapt_scale, pos);
                if let Frame::DesktopCursor { x, y, visible, .. } = frame {
                    if last_cursor != Some((x, y, visible)) && tx.try_send(frame).is_ok() {
                        last_cursor = Some((x, y, visible));
                    }
                }
            }
        }
        {
            let _guard = x_lock();
            unsafe { XCloseDisplay(display) };
        }
        {
            let mut view = view.lock().unwrap();
            view.geometry = None;
        }
        let _ = tx.send(Frame::DesktopStop { session_id });
        tracing::info!("desktop session {} stopped", session_id);
    }

    /// Refuse a session start: ack with the reason, close the
    /// display, and end with DesktopStop so the operator exits
    /// cleanly instead of hanging.
    fn refuse_start(
        tx: &SyncSender<Frame>,
        session_id: u32,
        display: *mut Display,
        message: String,
    ) {
        let _ = tx.send(Frame::DesktopStartAck {
            session_id,
            ok: false,
            message,
            width: 0,
            height: 0,
        });
        {
            let _guard = x_lock();
            unsafe { XCloseDisplay(display) };
        }
        let _ = tx.send(Frame::DesktopStop { session_id });
    }

    /// Inject one validated input event into the local X session via
    /// XTest, so the event is indistinguishable from real hardware
    /// input. Coordinates were already checked against the screen
    /// size by the caller. Button events move the pointer to (x, y)
    /// first (audit M4: the old code clicked wherever the pointer
    /// happened to be). Buttons 4/5 are wheel up/down: one notch is
    /// a press+release pair, triggered by `pressed = 1` only.
    ///
    /// All X calls here run under `X_LOCK`, on the one shared input
    /// display (`input_display()`): an earlier version opened and
    /// closed a fresh display per event, and concurrent opens from
    /// throwaway threads corrupted the heap and killed the process
    /// (see the `INIT_THREADS` comment and TESTING.md). If the X
    /// server reports an error for the event, the shared display is
    /// dropped so the next event reopens it.
    pub fn inject_input(kind: u8, x: i32, y: i32, key: u32, pressed: u8) -> Result<(), String> {
        // Validate everything that needs no display first, so a bad
        // event never touches X at all.
        match kind {
            0 | 2 => {}
            1 => {
                if !(1..=5).contains(&key) {
                    return Err(format!("unknown mouse button {}", key));
                }
            }
            other => return Err(format!("unknown input kind {}", other)),
        }
        ensure_threads_init();
        let _guard = x_lock();
        let display = input_display()?;
        let screen = unsafe { XDefaultScreen(display) };
        let _ = take_x_error();
        let result = (|| -> Result<(), String> {
            match kind {
                0 => {
                    let ok =
                        unsafe { XTestFakeMotionEvent(display, screen, x as c_int, y as c_int, 0) };
                    if ok == 0 {
                        return Err("XTestFakeMotionEvent failed".to_string());
                    }
                    Ok(())
                }
                1 => {
                    // Move first, then the button: the click must
                    // land at (x, y), not at the pointer's old spot.
                    let ok =
                        unsafe { XTestFakeMotionEvent(display, screen, x as c_int, y as c_int, 0) };
                    if ok == 0 {
                        return Err("XTestFakeMotionEvent failed".to_string());
                    }
                    if key >= 4 {
                        // Wheel: one notch per pressed=1 event.
                        if pressed == 0 {
                            return Ok(());
                        }
                        for is_press in [1, 0] {
                            let ok = unsafe {
                                XTestFakeButtonEvent(display, key as c_uint, is_press, 0)
                            };
                            if ok == 0 {
                                return Err("XTestFakeButtonEvent failed".to_string());
                            }
                        }
                        return Ok(());
                    }
                    let ok = unsafe {
                        XTestFakeButtonEvent(display, key as c_uint, pressed as c_int, 0)
                    };
                    if ok == 0 {
                        return Err("XTestFakeButtonEvent failed".to_string());
                    }
                    Ok(())
                }
                2 => {
                    let keycode = unsafe { XKeysymToKeycode(display, key as KeySym) };
                    if keycode == 0 {
                        return Err(format!("no keycode for keysym {:#x}", key));
                    }
                    let ok = unsafe {
                        XTestFakeKeyEvent(display, keycode as c_uint, pressed as c_int, 0)
                    };
                    if ok == 0 {
                        return Err("XTestFakeKeyEvent failed".to_string());
                    }
                    Ok(())
                }
                _ => Err(format!("unknown input kind {}", kind)),
            }
        })();
        unsafe {
            XFlush(display);
            // XSync forces any pending protocol error to be
            // delivered to the handler now, while we can still
            // attribute it to this event and reopen the display.
            XSync(display, 0);
        }
        let code = take_x_error();
        if code != 0 {
            drop_input_display();
            return Err(format!(
                "X error {} injecting input; input display will be reopened",
                code
            ));
        }
        result
    }
}

// ---------------------------------------------------------------------------
// Windows screen capture + input injection (raw FFI to user32/gdi32).
//
// Same structure as the Linux side: grab the screen with GDI (BitBlt
// into a 24-bit top-down DIB), encode, send; inject input with
// SendInput. This code is cross-compiled on Linux in this repo and
// has NOT been run on Windows yet — see TESTING.md. It runs inside
// the `desktop-helper` child process like the Linux side.
// ---------------------------------------------------------------------------

#[cfg(windows)]
// Win32 type names (HWND, HDC, ...) keep their official spelling.
#[allow(clippy::upper_case_acronyms)]
mod platform {
    use super::{DesktopConfig, MonitorSelection, SessionView, ViewGeometry};
    use crate::protocol::{Frame, MonitorInfo};
    use std::os::raw::{c_int, c_uint, c_void};
    use std::sync::mpsc::{Receiver, SyncSender};

    type HWND = *mut c_void;
    type HMONITOR = *mut c_void;
    type HDC = *mut c_void;
    type HBITMAP = *mut c_void;
    type HGDIOBJ = *mut c_void;
    type BOOL = c_int;

    const SM_CXSCREEN: c_int = 0;
    const SM_CYSCREEN: c_int = 1;
    // Virtual desktop: bounding box of every display. Its origin
    // is negative when a display sits left of / above the primary.
    const SM_XVIRTUALSCREEN: c_int = 76;
    const SM_YVIRTUALSCREEN: c_int = 77;
    const SM_CXVIRTUALSCREEN: c_int = 78;
    const SM_CYVIRTUALSCREEN: c_int = 79;
    const MONITORINFOF_PRIMARY: u32 = 0x0000_0001;
    const SRCCOPY: u32 = 0x00cc_0020;
    const DIB_RGB_COLORS: c_uint = 0;
    const BI_RGB: u32 = 0;

    const INPUT_MOUSE: u32 = 0;
    const INPUT_KEYBOARD: u32 = 1;
    const MOUSEEVENTF_MOVE: u32 = 0x0001;
    const MOUSEEVENTF_ABSOLUTE: u32 = 0x8000;
    // Absolute coordinates span the whole virtual desktop, not
    // just the primary display (multi-monitor injection).
    const MOUSEEVENTF_VIRTUALDESK: u32 = 0x4000;
    const MOUSEEVENTF_LEFTDOWN: u32 = 0x0002;
    const MOUSEEVENTF_LEFTUP: u32 = 0x0004;
    const MOUSEEVENTF_RIGHTDOWN: u32 = 0x0008;
    const MOUSEEVENTF_RIGHTUP: u32 = 0x0010;
    const MOUSEEVENTF_MIDDLEDOWN: u32 = 0x0020;
    const MOUSEEVENTF_MIDDLEUP: u32 = 0x0040;
    const MOUSEEVENTF_WHEEL: u32 = 0x0800;
    const WHEEL_DELTA: i32 = 120;
    const KEYEVENTF_KEYUP: u32 = 0x0002;

    /// RECT (windef.h): right/bottom are exclusive.
    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct Rect {
        left: i32,
        top: i32,
        right: i32,
        bottom: i32,
    }

    #[repr(C)]
    #[derive(Default)]
    struct Point {
        x: i32,
        y: i32,
    }

    /// MONITORINFOEXW (winuser.h): MONITORINFO plus the device
    /// name (e.g. "\\.\DISPLAY1").
    #[repr(C)]
    struct MonitorInfoExW {
        cb_size: u32,
        rc_monitor: Rect,
        rc_work: Rect,
        dw_flags: u32,
        sz_device: [u16; 32],
    }

    #[repr(C)]
    struct BitmapInfoHeader {
        bi_size: u32,
        bi_width: i32,
        bi_height: i32,
        bi_planes: u16,
        bi_bit_count: u16,
        bi_compression: u32,
        bi_size_image: u32,
        bi_x_pels_per_meter: i32,
        bi_y_pels_per_meter: i32,
        bi_clr_used: u32,
        bi_clr_important: u32,
    }

    #[repr(C)]
    struct BitmapInfo {
        header: BitmapInfoHeader,
        colors: [u32; 1],
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct MouseInput {
        dx: i32,
        dy: i32,
        mouse_data: u32,
        dw_flags: u32,
        time: u32,
        dw_extra_info: usize,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct KeybdInput {
        w_vk: u16,
        w_scan: u16,
        dw_flags: u32,
        time: u32,
        dw_extra_info: usize,
    }

    #[repr(C)]
    union InputUnion {
        mouse: MouseInput,
        keyboard: KeybdInput,
    }

    /// INPUT (winuser.h). No explicit padding field: `repr(C)`
    /// inserts the 4-byte pad before the union on 64-bit (where the
    /// union's `usize` forces 8-byte alignment) and none on 32-bit,
    /// which is exactly the C layout on both (audit L4).
    #[repr(C)]
    struct Input {
        type_: u32,
        u: InputUnion,
    }

    fn mouse_input(dx: i32, dy: i32, mouse_data: u32, dw_flags: u32) -> Input {
        Input {
            type_: INPUT_MOUSE,
            u: InputUnion {
                mouse: MouseInput {
                    dx,
                    dy,
                    mouse_data,
                    dw_flags,
                    time: 0,
                    dw_extra_info: 0,
                },
            },
        }
    }

    fn key_input(w_vk: u16, dw_flags: u32) -> Input {
        Input {
            type_: INPUT_KEYBOARD,
            u: InputUnion {
                keyboard: KeybdInput {
                    w_vk,
                    w_scan: 0,
                    dw_flags,
                    time: 0,
                    dw_extra_info: 0,
                },
            },
        }
    }

    #[link(name = "user32")]
    extern "C" {
        fn GetDC(hwnd: HWND) -> HDC;
        fn ReleaseDC(hwnd: HWND, hdc: HDC) -> c_int;
        fn GetSystemMetrics(n_index: c_int) -> c_int;
        fn SendInput(c_inputs: c_uint, p_inputs: *const Input, cb_size: c_int) -> c_uint;
        fn EnumDisplayMonitors(
            hdc: HDC,
            clip: *const Rect,
            callback: MonitorEnumProc,
            data: isize,
        ) -> BOOL;
        fn GetMonitorInfoW(monitor: HMONITOR, info: *mut MonitorInfoExW) -> BOOL;
        fn GetCursorPos(point: *mut Point) -> BOOL;
    }

    type MonitorEnumProc = unsafe extern "system" fn(HMONITOR, HDC, *mut Rect, isize) -> BOOL;

    /// EnumDisplayMonitors callback: collect one display into the
    /// Vec behind `data`. Always returns TRUE (keep enumerating);
    /// a display whose info cannot be read is skipped, and the
    /// caller errors only when nothing usable was collected.
    unsafe extern "system" fn collect_monitor(
        monitor: HMONITOR,
        _hdc: HDC,
        _rect: *mut Rect,
        data: isize,
    ) -> BOOL {
        let out = &mut *(data as *mut Vec<MonitorInfo>);
        let mut info = MonitorInfoExW {
            cb_size: std::mem::size_of::<MonitorInfoExW>() as u32,
            rc_monitor: Rect::default(),
            rc_work: Rect::default(),
            dw_flags: 0,
            sz_device: [0; 32],
        };
        if GetMonitorInfoW(monitor, &mut info) == 0 {
            return 1;
        }
        let width = info.rc_monitor.right - info.rc_monitor.left;
        let height = info.rc_monitor.bottom - info.rc_monitor.top;
        if width <= 0 || height <= 0 {
            return 1;
        }
        let name_len = info
            .sz_device
            .iter()
            .position(|c| *c == 0)
            .unwrap_or(info.sz_device.len());
        let mut name = String::from_utf16_lossy(&info.sz_device[..name_len]);
        // "\\.\DISPLAY1" -> "DISPLAY1" for the operator's list.
        if let Some(short) = name.rsplit('\\').next() {
            if !short.is_empty() {
                name = short.to_string();
            }
        }
        if name.is_empty() {
            name = format!("Display {}", out.len() + 1);
        }
        out.push(MonitorInfo {
            index: out.len() as u8,
            name,
            x: info.rc_monitor.left,
            y: info.rc_monitor.top,
            width: width as u32,
            height: height as u32,
            primary: info.dw_flags & MONITORINFOF_PRIMARY != 0,
        });
        1
    }

    /// List this machine's displays (see
    /// `super::enumerate_monitors`). Err when Windows reports no
    /// usable display — the caller refuses with that reason
    /// instead of crashing.
    pub fn enumerate_monitors() -> Result<Vec<MonitorInfo>, String> {
        let mut out: Vec<MonitorInfo> = Vec::new();
        let ok = unsafe {
            EnumDisplayMonitors(
                std::ptr::null_mut(),
                std::ptr::null(),
                collect_monitor,
                &mut out as *mut Vec<MonitorInfo> as isize,
            )
        };
        let monitors = super::normalize_monitors(out);
        if monitors.is_empty() {
            // Enumeration unavailable but a primary screen exists:
            // report it as the single display, as before
            // multi-monitor support.
            let (w, h) = unsafe { (GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN)) };
            if w > 0 && h > 0 && w <= u16::MAX as c_int && h <= u16::MAX as c_int {
                return Ok(super::fallback_monitors(w as u32, h as u32));
            }
            return Err(format!(
                "no displays found on this machine (EnumDisplayMonitors {})",
                if ok == 0 { "failed" } else { "reported none" }
            ));
        }
        Ok(monitors)
    }

    #[link(name = "gdi32")]
    extern "C" {
        fn CreateCompatibleDC(hdc: HDC) -> HDC;
        fn CreateCompatibleBitmap(hdc: HDC, width: c_int, height: c_int) -> HBITMAP;
        fn SelectObject(hdc: HDC, h: HGDIOBJ) -> HGDIOBJ;
        fn BitBlt(
            hdc_dest: HDC,
            x: c_int,
            y: c_int,
            w: c_int,
            h: c_int,
            hdc_src: HDC,
            x_src: c_int,
            y_src: c_int,
            rop: u32,
        ) -> BOOL;
        fn GetDIBits(
            hdc: HDC,
            hbmp: HBITMAP,
            start_scan: c_uint,
            scan_lines: c_uint,
            bits: *mut c_void,
            info: *mut BitmapInfo,
            usage: c_uint,
        ) -> c_int;
        fn DeleteDC(hdc: HDC) -> BOOL;
        fn DeleteObject(h: HGDIOBJ) -> BOOL;
    }

    /// Grab one canvas rectangle of the virtual desktop as RGB24
    /// (top row first). The screen DC covers every display, so
    /// BitBlt's source origin is the canvas origin in
    /// virtual-desktop coordinates (negative when the canvas
    /// starts left of / above the primary display).
    fn grab_screen(view: &ViewGeometry) -> Result<(u16, u16, Vec<u8>), String> {
        unsafe {
            let width = view.width as c_int;
            let height = view.height as c_int;
            let screen_dc = GetDC(std::ptr::null_mut());
            if screen_dc.is_null() {
                return Err("GetDC failed".to_string());
            }
            let mem_dc = CreateCompatibleDC(screen_dc);
            if mem_dc.is_null() {
                ReleaseDC(std::ptr::null_mut(), screen_dc);
                return Err("CreateCompatibleDC failed".to_string());
            }
            let bitmap = CreateCompatibleBitmap(screen_dc, width, height);
            if bitmap.is_null() {
                DeleteDC(mem_dc);
                ReleaseDC(std::ptr::null_mut(), screen_dc);
                return Err("CreateCompatibleBitmap failed".to_string());
            }
            let old = SelectObject(mem_dc, bitmap as HGDIOBJ);
            let ok = BitBlt(
                mem_dc,
                0,
                0,
                width,
                height,
                screen_dc,
                view.origin_x as c_int,
                view.origin_y as c_int,
                SRCCOPY,
            );
            SelectObject(mem_dc, old);
            if ok == 0 {
                DeleteObject(bitmap as HGDIOBJ);
                DeleteDC(mem_dc);
                ReleaseDC(std::ptr::null_mut(), screen_dc);
                return Err("BitBlt failed".to_string());
            }
            // 24-bit top-down DIB: rows are BGR, padded to 4 bytes.
            let stride = (width as usize * 3).div_ceil(4) * 4;
            let mut bgr = vec![0u8; stride * height as usize];
            let mut info = BitmapInfo {
                header: BitmapInfoHeader {
                    bi_size: std::mem::size_of::<BitmapInfoHeader>() as u32,
                    bi_width: width,
                    bi_height: -height, // top-down: first row is the top
                    bi_planes: 1,
                    bi_bit_count: 24,
                    bi_compression: BI_RGB,
                    bi_size_image: (stride * height as usize) as u32,
                    bi_x_pels_per_meter: 0,
                    bi_y_pels_per_meter: 0,
                    bi_clr_used: 0,
                    bi_clr_important: 0,
                },
                colors: [0],
            };
            let lines = GetDIBits(
                mem_dc,
                bitmap,
                0,
                height as c_uint,
                bgr.as_mut_ptr() as *mut c_void,
                &mut info,
                DIB_RGB_COLORS,
            );
            DeleteObject(bitmap as HGDIOBJ);
            DeleteDC(mem_dc);
            ReleaseDC(std::ptr::null_mut(), screen_dc);
            if lines == 0 {
                return Err("GetDIBits failed".to_string());
            }
            let mut rgb = vec![0u8; width as usize * height as usize * 3];
            for y in 0..height as usize {
                let row = &bgr[y * stride..y * stride + width as usize * 3];
                let out = &mut rgb[y * width as usize * 3..(y + 1) * width as usize * 3];
                for (src, dst) in row
                    .as_chunks::<3>()
                    .0
                    .iter()
                    .zip(out.as_chunks_mut::<3>().0)
                {
                    dst[0] = src[2];
                    dst[1] = src[1];
                    dst[2] = src[0];
                }
            }
            Ok((width as u16, height as u16, rgb))
        }
    }

    pub fn capture_loop(
        tx: SyncSender<Frame>,
        session_id: u32,
        cfg: DesktopConfig,
        view: std::sync::Arc<std::sync::Mutex<SessionView>>,
        stop: Receiver<()>,
        keyframe: std::sync::Arc<std::sync::atomic::AtomicBool>,
    ) {
        let tx2 = tx.clone();
        let view2 = view.clone();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            capture_loop_inner(tx, session_id, cfg, view, stop, keyframe)
        }));
        if result.is_err() {
            tracing::error!(
                "desktop session {}: capture loop panicked; stopping",
                session_id
            );
            if let Ok(mut view) = view2.lock() {
                view.geometry = None;
            }
            let _ = tx2.send(Frame::DesktopStop { session_id });
        }
    }

    fn capture_loop_inner(
        tx: SyncSender<Frame>,
        session_id: u32,
        cfg: DesktopConfig,
        view: std::sync::Arc<std::sync::Mutex<SessionView>>,
        stop: Receiver<()>,
        keyframe: std::sync::Arc<std::sync::atomic::AtomicBool>,
    ) {
        // Enumerate displays and probe the starting canvas once so
        // the ack carries the real size. Enumeration failure is a
        // refusal with a reason, not a crash.
        let start_geometry = match enumerate_monitors() {
            Ok(monitors) => {
                let mut view = view.lock().unwrap();
                match view.refresh(monitors) {
                    Ok((g, _)) => g,
                    Err(e) => {
                        drop(view);
                        refuse_start(&tx, session_id, e);
                        return;
                    }
                }
            }
            Err(e) => {
                refuse_start(&tx, session_id, e);
                return;
            }
        };
        if let Err(e) = grab_screen(&start_geometry) {
            refuse_start(&tx, session_id, e);
            return;
        }
        let display_count = view.lock().unwrap().monitors.len();
        let _ = tx.send(Frame::DesktopStartAck {
            session_id,
            ok: true,
            message: "sharing".to_string(),
            width: start_geometry.width as u32,
            height: start_geometry.height as u32,
        });
        tracing::info!(
            "desktop session {} started: canvas {}x{} at {},{} ({} display(s)), {} fps, {} quality, format {}",
            session_id,
            start_geometry.width,
            start_geometry.height,
            start_geometry.origin_x,
            start_geometry.origin_y,
            display_count,
            cfg.fps,
            cfg.quality,
            cfg.format.as_str()
        );

        let mut pacer = super::FramePacer::new(cfg.frame_interval());
        let mut seq: u32 = 0;
        let mut encoder = super::FrameEncoder::new(cfg);
        let mut adaptive = super::Adaptive::new();
        let mut adapt_scale: u8 = 1;
        let mut adapt_keyframe = false;
        let mut cur_geometry = start_geometry;
        let mut last_cursor: Option<(u16, u16, bool)> = None;
        let mut last_enum = std::time::Instant::now();
        loop {
            if !pacer.wait(&stop) {
                break;
            }
            if adaptive.tick() {
                adapt_scale = super::apply_adaptive(
                    &adaptive,
                    &cfg,
                    &mut pacer,
                    &mut encoder,
                    &view,
                    session_id,
                );
                adapt_keyframe = true;
            }
            // Re-enumerate at most twice a second, like the
            // Linux loop (see there for the reasoning).
            let (geometry, fell_back) = if last_enum.elapsed() >= super::MONITOR_ENUM_INTERVAL {
                last_enum = std::time::Instant::now();
                let mut view = view.lock().unwrap();
                let monitors = match enumerate_monitors() {
                    Ok(m) => m,
                    Err(e) => {
                        tracing::info!(
                            "desktop session {}: display enumeration failed ({}); keeping last layout",
                            session_id,
                            e
                        );
                        Vec::new() // refresh keeps the stored list
                    }
                };
                match view.refresh(monitors) {
                    Ok(v) => v,
                    Err(e) => {
                        tracing::info!("desktop session {}: {}; stopping", session_id, e);
                        break;
                    }
                }
            } else {
                let view = view.lock().unwrap();
                (view.geometry.unwrap_or(cur_geometry), false)
            };
            if fell_back {
                tracing::info!(
                    "desktop session {}: selected display disappeared; showing all displays",
                    session_id
                );
                let _ = tx.send(Frame::DesktopSelectMonitorAck {
                    session_id,
                    ok: false,
                    message: "selected display disappeared; showing all displays".to_string(),
                    monitor: MonitorSelection::All.to_wire(),
                    width: geometry.width as u32,
                    height: geometry.height as u32,
                });
            }
            let geometry_changed = geometry != cur_geometry;
            if geometry_changed {
                tracing::info!(
                    "desktop session {}: canvas {}x{} at {},{} -> {}x{} at {},{}",
                    session_id,
                    cur_geometry.width,
                    cur_geometry.height,
                    cur_geometry.origin_x,
                    cur_geometry.origin_y,
                    geometry.width,
                    geometry.height,
                    geometry.origin_x,
                    geometry.origin_y
                );
                cur_geometry = geometry;
            }
            let (w, h, rgb) = match grab_screen(&geometry) {
                Ok(v) => v,
                Err(e) => {
                    tracing::info!(
                        "desktop session {}: capture failed: {}; stopping",
                        session_id,
                        e
                    );
                    break;
                }
            };
            // A canvas switch forces a keyframe (see Linux loop).
            let kf_requested = keyframe.swap(false, std::sync::atomic::Ordering::SeqCst);
            if kf_requested && !geometry_changed && adaptive.pressure() {
                adapt_scale = super::apply_adaptive(
                    &adaptive,
                    &cfg,
                    &mut pacer,
                    &mut encoder,
                    &view,
                    session_id,
                );
            }
            let force_keyframe = kf_requested || geometry_changed || fell_back || adapt_keyframe;
            adapt_keyframe = false;
            let (rgb, w, h) = if adapt_scale == 2 {
                super::downscale_half(&rgb, w, h)
            } else {
                (rgb, w, h)
            };
            let encode_started = std::time::Instant::now();
            let (encoded, commit) = match encoder.encode(seq, w, h, &rgb, force_keyframe) {
                Ok(v) => v,
                Err(e) => {
                    tracing::info!(
                        "desktop session {}: encode failed: {}; stopping",
                        session_id,
                        e
                    );
                    break;
                }
            };
            if super::note_encoded_frame_size(
                &mut adaptive,
                &cfg,
                &mut pacer,
                &mut encoder,
                &view,
                session_id,
                encoded.len(),
                &mut adapt_scale,
                &mut adapt_keyframe,
            ) {
                // See the Linux loop: skip, do not commit the
                // diff reference, keep the channel alive, and
                // step adaptive quality/resolution down so the
                // next frames fit.
                tracing::info!(
                    "desktop session {}: frame {} too large ({} bytes); skipped, adaptive level {}",
                    session_id,
                    seq,
                    encoded.len(),
                    adaptive.level()
                );
                seq = seq.wrapping_add(1);
                continue;
            }
            let frame = Frame::DesktopFrame {
                session_id,
                seq,
                width: w,
                height: h,
                format: cfg.format as u8,
                data: encoded,
            };
            if encode_started.elapsed() > cfg.frame_interval() * 3 / 2 && adaptive.pressure() {
                adapt_scale = super::apply_adaptive(
                    &adaptive,
                    &cfg,
                    &mut pacer,
                    &mut encoder,
                    &view,
                    session_id,
                );
                adapt_keyframe = true;
            }
            seq = seq.wrapping_add(1);
            match tx.try_send(frame) {
                Ok(()) => encoder.commit(commit, rgb),
                Err(std::sync::mpsc::TrySendError::Full(_)) => {
                    if adaptive.pressure() {
                        adapt_scale = super::apply_adaptive(
                            &adaptive,
                            &cfg,
                            &mut pacer,
                            &mut encoder,
                            &view,
                            session_id,
                        );
                        adapt_keyframe = true;
                    }
                }
                Err(std::sync::mpsc::TrySendError::Disconnected(_)) => break,
            }
            // Cursor sync (see Linux loop).
            let mut point = Point::default();
            if unsafe { GetCursorPos(&mut point) } != 0 {
                let frame =
                    super::cursor_frame(session_id, &geometry, adapt_scale, (point.x, point.y));
                if let Frame::DesktopCursor { x, y, visible, .. } = frame {
                    if last_cursor != Some((x, y, visible)) && tx.try_send(frame).is_ok() {
                        last_cursor = Some((x, y, visible));
                    }
                }
            }
        }
        {
            let mut view = view.lock().unwrap();
            view.geometry = None;
        }
        let _ = tx.send(Frame::DesktopStop { session_id });
        tracing::info!("desktop session {} stopped", session_id);
    }

    /// Refuse a session start with a reason (see Linux loop).
    fn refuse_start(tx: &SyncSender<Frame>, session_id: u32, message: String) {
        let _ = tx.send(Frame::DesktopStartAck {
            session_id,
            ok: false,
            message,
            width: 0,
            height: 0,
        });
        let _ = tx.send(Frame::DesktopStop { session_id });
    }

    pub fn inject_input(kind: u8, x: i32, y: i32, key: u32, pressed: u8) -> Result<(), String> {
        match kind {
            0 => {
                let (dx, dy) = absolute(x, y);
                send_one(&mouse_input(
                    dx,
                    dy,
                    0,
                    MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK,
                ))
            }
            1 => {
                // Move first, then the button/wheel at (x, y).
                let (dx, dy) = absolute(x, y);
                send_one(&mouse_input(
                    dx,
                    dy,
                    0,
                    MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK,
                ))?;
                if key >= 4 {
                    // Wheel: button 4 = up (+120), 5 = down (-120),
                    // one notch per pressed=1 event.
                    if pressed == 0 {
                        return Ok(());
                    }
                    let delta = if key == 4 { WHEEL_DELTA } else { -WHEEL_DELTA };
                    return send_one(&mouse_input(0, 0, delta as u32, MOUSEEVENTF_WHEEL));
                }
                let flag = match (key, pressed != 0) {
                    (1, true) => MOUSEEVENTF_LEFTDOWN,
                    (1, false) => MOUSEEVENTF_LEFTUP,
                    (2, true) => MOUSEEVENTF_MIDDLEDOWN,
                    (2, false) => MOUSEEVENTF_MIDDLEUP,
                    (3, true) => MOUSEEVENTF_RIGHTDOWN,
                    (3, false) => MOUSEEVENTF_RIGHTUP,
                    _ => return Err(format!("unknown mouse button {}", key)),
                };
                send_one(&mouse_input(0, 0, 0, flag))
            }
            2 => {
                let vk = match super::keysym_to_vk(key) {
                    Some(v) => v,
                    None => return Err(format!("no virtual-key code for keysym {:#x}", key)),
                };
                send_one(&key_input(
                    vk,
                    if pressed != 0 { 0 } else { KEYEVENTF_KEYUP },
                ))
            }
            other => Err(format!("unknown input kind {}", other)),
        }
    }

    /// Absolute SendInput coordinates are 0..65535 across the
    /// virtual desktop (with MOUSEEVENTF_VIRTUALDESK), whose
    /// origin can be negative. `x`/`y` arrive in virtual-desktop
    /// coordinates (canvas point + canvas origin).
    fn absolute(x: i32, y: i32) -> (i32, i32) {
        let (ox, oy, w, h) = unsafe {
            (
                GetSystemMetrics(SM_XVIRTUALSCREEN),
                GetSystemMetrics(SM_YVIRTUALSCREEN),
                GetSystemMetrics(SM_CXVIRTUALSCREEN),
                GetSystemMetrics(SM_CYVIRTUALSCREEN),
            )
        };
        if w <= 0 || h <= 0 {
            // No virtual-desktop metrics: fall back to the primary
            // display at the origin, the pre-multi-monitor mapping.
            let (pw, ph) =
                unsafe { (GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN)) };
            return (
                super::absolute_coord(x, 0, pw),
                super::absolute_coord(y, 0, ph),
            );
        }
        (
            super::absolute_coord(x, ox, w),
            super::absolute_coord(y, oy, h),
        )
    }

    fn send_one(input: &Input) -> Result<(), String> {
        let n = unsafe {
            SendInput(
                1,
                input as *const Input,
                std::mem::size_of::<Input>() as c_int,
            )
        };
        if n == 1 {
            Ok(())
        } else {
            Err("SendInput failed".to_string())
        }
    }
}

// ---------------------------------------------------------------------------
// Platforms without a display backend yet: capture
// and input report "unsupported" instead of pretending to work.
// ---------------------------------------------------------------------------

#[cfg(not(any(target_os = "linux", windows)))]
mod platform {
    use super::{DesktopConfig, SessionView};
    use crate::protocol::{Frame, MonitorInfo};
    use std::sync::mpsc::{Receiver, SyncSender};

    pub fn enumerate_monitors() -> Result<Vec<MonitorInfo>, String> {
        Err("display enumeration is not implemented on this platform".to_string())
    }

    pub fn capture_loop(
        tx: SyncSender<Frame>,
        session_id: u32,
        _cfg: DesktopConfig,
        _view: std::sync::Arc<std::sync::Mutex<SessionView>>,
        _stop: Receiver<()>,
        _keyframe: std::sync::Arc<std::sync::atomic::AtomicBool>,
    ) {
        let _ = tx.send(Frame::DesktopStartAck {
            session_id,
            ok: false,
            message: "screen capture is not implemented on this platform".to_string(),
            width: 0,
            height: 0,
        });
        let _ = tx.send(Frame::DesktopStop { session_id });
    }

    pub fn inject_input(
        _kind: u8,
        _x: i32,
        _y: i32,
        _key: u32,
        _pressed: u8,
    ) -> Result<(), String> {
        Err("input injection is not implemented on this platform".to_string())
    }
}

/// The process-wide Xlib lock (Linux only), shared with the
/// clipboard backend in `clipboard.rs`: every Xlib call in the
/// process must run under it (see the `INIT_THREADS` comment in
/// the platform module). Holding it also guarantees
/// `XInitThreads` and the recording error handler are installed.
#[cfg(target_os = "linux")]
pub(crate) fn x11_lock() -> std::sync::MutexGuard<'static, ()> {
    platform::x_lock()
}

/// Start the blocking capture loop for one desktop session. Runs on a
/// blocking thread (X11 / GDI calls block) inside the helper process.
/// Frames go to the bounded `tx` with `try_send` (drop when full);
/// ack/stop are blocking sends and are never dropped. Setting
/// `keyframe` asks the loop to make the next diff frame a keyframe
/// (operator recovery request; ignored for full-frame formats).
pub fn capture_loop(
    tx: std::sync::mpsc::SyncSender<Frame>,
    session_id: u32,
    cfg: DesktopConfig,
    view: std::sync::Arc<std::sync::Mutex<SessionView>>,
    stop: std::sync::mpsc::Receiver<()>,
    keyframe: std::sync::Arc<std::sync::atomic::AtomicBool>,
) {
    platform::capture_loop(tx, session_id, cfg, view, stop, keyframe)
}

// ---------------------------------------------------------------------------
// Parent side: DesktopService owns the helper child process and the
// per-session state the client needs (screen size, serial input
// queue, generation). The client calls start/stop/input; frames from
// the helper are forwarded to the control channel through the
// FrameSink (desktop frames via the latest-frame mailbox, ack/stop
// via the control channel).
// ---------------------------------------------------------------------------

/// Maximum simultaneous desktop sessions on one client (audit M2).
pub const MAX_DESKTOP_SESSIONS: usize = 4;
/// Per-session input queue bound (audit M4).
const INPUT_QUEUE_CAP: usize = 256;
/// How long to wait for the helper's DesktopStartAck before
/// declaring the helper hung and killing it.
const HELPER_ACK_TIMEOUT: Duration = Duration::from_secs(15);
/// A stopping session whose capture loop has not confirmed the stop
/// within this long is forgotten so its id can be reused; the loop
/// normally confirms within one frame interval (audit M4).
const STOP_QUIESCE_TIMEOUT: Duration = Duration::from_secs(10);
/// Early input (before the first ack reports the screen size) is
/// queued this long waiting for the size, then dropped with an
/// accurate log line (audit I3).
const INPUT_SIZE_WAIT: Duration = Duration::from_secs(5);

#[derive(Clone, Copy)]
struct InputEvent {
    kind: u8,
    x: u16,
    y: u16,
    key: u32,
    pressed: u8,
}

/// Bounded serial input queue for one session. When full, incoming
/// mouse-moves are dropped; an incoming button/key event evicts the
/// oldest queued mouse-move if there is one, and is dropped (with a
/// log) only if the queue holds nothing but button/key events.
struct InputQueue {
    inner: Mutex<VecDeque<InputEvent>>,
    notify: Notify,
    closed: AtomicBool,
}

impl InputQueue {
    fn new() -> InputQueue {
        InputQueue {
            inner: Mutex::new(VecDeque::new()),
            notify: Notify::new(),
            closed: AtomicBool::new(false),
        }
    }

    /// Queue one event. Returns false if it was dropped.
    fn push(&self, ev: InputEvent) -> bool {
        if self.closed.load(Ordering::SeqCst) {
            return false;
        }
        let mut q = self.inner.lock().unwrap();
        if q.len() >= INPUT_QUEUE_CAP {
            if ev.kind == 0 {
                return false; // mouse-move: newest position wins later
            }
            match q.iter().position(|e| e.kind == 0) {
                Some(pos) => {
                    q.remove(pos);
                }
                None => return false,
            }
        }
        q.push_back(ev);
        drop(q);
        self.notify.notify_one();
        true
    }

    async fn pop(&self) -> Option<InputEvent> {
        loop {
            {
                let mut q = self.inner.lock().unwrap();
                if let Some(ev) = q.pop_front() {
                    return Some(ev);
                }
                if self.closed.load(Ordering::SeqCst) {
                    return None;
                }
            }
            self.notify.notified().await;
        }
    }

    fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
        self.notify.notify_waiters();
    }
}

struct SessionEntry {
    /// Reply path for this session: the server-relay sink, or a
    /// P2P direct link's sink when the operator came direct.
    sink: FrameSink,
    generation: u64,
    /// Which helper incarnation runs this session. A reader
    /// task from an older, replaced helper must never end (or
    /// feed frames into) sessions belonging to the new helper.
    helper_generation: u64,
    size: Arc<Mutex<Option<(u16, u16)>>>,
    queue: Arc<InputQueue>,
    forwarder: tokio::task::AbortHandle,
    acked: bool,
    stopping_since: Option<Instant>,
    /// Last keyframe request forwarded to the helper (throttle).
    last_keyframe_request: Option<Instant>,
}

struct HelperHandle {
    /// Incarnation number, unique per spawned helper. The
    /// reader task carries its generation and may only clean
    /// up state tagged with it (see `take_helper_generation`).
    generation: u64,
    cmd_tx: mpsc::Sender<Frame>,
    child: Arc<Mutex<Option<tokio::process::Child>>>,
}

struct ServiceInner {
    sessions: HashMap<u32, SessionEntry>,
    helper: Option<HelperHandle>,
    next_helper_generation: u64,
    closing: bool,
    /// Live clipboard sync sessions (wire ids). Independent of
    /// desktop sessions: clipboard sync works with or without
    /// screen sharing, but shares the helper process so X11
    /// clipboard access is isolated the same way (audit H6).
    /// session id -> (helper generation, reply sink); the
    /// generation is 0 for the in-process injected backend,
    /// which no helper reader may ever end.
    clipboard_sessions: HashMap<u32, (u64, FrameSink)>,
    /// Display-list requests waiting on the helper, by request
    /// id: (helper generation, reply sink) for each.
    monitor_requests: HashMap<u32, (u64, FrameSink)>,
}

/// Desktop sessions for one control connection, backed by a helper
/// child process. Cheap to share behind an `Arc`; all methods take
/// `&self`.
pub struct DesktopService {
    sink: FrameSink,
    inner: Arc<Mutex<ServiceInner>>,
    next_generation: AtomicU64,
    /// Injected clipboard backend (tests / embedding). When set,
    /// clipboard sync runs in-process against it; when `None`
    /// (production), it runs in the helper against the system
    /// clipboard.
    clipboard_backend: Option<Arc<dyn ClipboardBackend>>,
    clipboard_engine: Arc<Mutex<SyncEngine>>,
    clipboard_watcher: Mutex<Option<ClipboardWatcher>>,
}

impl DesktopService {
    pub fn new(sink: FrameSink) -> DesktopService {
        DesktopService::with_clipboard_backend(sink, None)
    }

    pub fn with_clipboard_backend(
        sink: FrameSink,
        clipboard_backend: Option<Arc<dyn ClipboardBackend>>,
    ) -> DesktopService {
        DesktopService {
            sink,
            inner: Arc::new(Mutex::new(ServiceInner {
                sessions: HashMap::new(),
                helper: None,
                next_helper_generation: 1,
                closing: false,
                clipboard_sessions: HashMap::new(),
                monitor_requests: HashMap::new(),
            })),
            next_generation: AtomicU64::new(1),
            clipboard_backend,
            clipboard_engine: Arc::new(Mutex::new(SyncEngine::new())),
            clipboard_watcher: Mutex::new(None),
        }
    }

    pub fn active_count(&self) -> usize {
        self.inner.lock().unwrap().sessions.len()
    }

    /// Start a session. `Err(message)` means refuse with that
    /// message in a DesktopStartAck; on `Ok` the helper's ack (or
    /// refusal) is forwarded asynchronously through the sink.
    pub async fn start(&self, session_id: u32, cfg: DesktopConfig) -> Result<(), String> {
        self.start_with_sink(session_id, cfg, self.sink.clone())
            .await
    }

    /// Like [`DesktopService::start`], but the session's frames
    /// and acks go to `sink` (a P2P direct link) instead of the
    /// default relay sink.
    pub async fn start_with_sink(
        &self,
        session_id: u32,
        cfg: DesktopConfig,
        sink: FrameSink,
    ) -> Result<(), String> {
        self.cleanup_stale();
        let generation = self.next_generation.fetch_add(1, Ordering::SeqCst);
        let queue = Arc::new(InputQueue::new());
        let size: Arc<Mutex<Option<(u16, u16)>>> = Arc::new(Mutex::new(None));
        let (cmd_tx, helper_generation) = {
            let mut inner = self.inner.lock().unwrap();
            if inner.closing {
                return Err("desktop service is shutting down".to_string());
            }
            if inner.sessions.contains_key(&session_id) {
                return Err("desktop session id already in use".to_string());
            }
            if inner.sessions.len() >= MAX_DESKTOP_SESSIONS {
                return Err(format!(
                    "too many desktop sessions (max {})",
                    MAX_DESKTOP_SESSIONS
                ));
            }
            let (cmd_tx, helper_generation) = self.ensure_helper(&mut inner)?;
            // Serial input forwarder for this session (audit M4):
            // one task, queue order, generation checked at send.
            let fwd = tokio::spawn(input_forwarder(
                self.inner.clone(),
                session_id,
                generation,
                queue.clone(),
                size.clone(),
            ));
            inner.sessions.insert(
                session_id,
                SessionEntry {
                    sink: sink.clone(),
                    generation,
                    helper_generation,
                    size,
                    queue,
                    forwarder: fwd.abort_handle(),
                    acked: false,
                    stopping_since: None,
                    last_keyframe_request: None,
                },
            );
            (cmd_tx, helper_generation)
        };
        let start = Frame::DesktopStart {
            session_id,
            client_id: 0,
            fps: cfg.fps,
            quality: cfg.quality,
            format: cfg.format as u8,
        };
        match tokio::time::timeout(Duration::from_secs(5), cmd_tx.send(start)).await {
            Ok(Ok(())) => {}
            _ => {
                self.remove_entry(session_id, generation);
                return Err("desktop helper is not responding".to_string());
            }
        }
        tracing::info!(
            "desktop session {} starting ({} fps, quality {}, format {})",
            session_id,
            cfg.fps,
            cfg.quality,
            cfg.format.as_str()
        );
        // Ack watchdog: a helper that never acks (hung X server,
        // wrong binary, ...) must not leave the operator hanging.
        let inner = self.inner.clone();
        tokio::spawn(async move {
            tokio::time::sleep(HELPER_ACK_TIMEOUT).await;
            let hung = {
                let mut inner = inner.lock().unwrap();
                match inner.sessions.get(&session_id) {
                    Some(e) if e.generation == generation && !e.acked => {
                        if let Some(e) = inner.sessions.remove(&session_id) {
                            e.queue.close();
                            e.forwarder.abort();
                        }
                        // Kill the helper this session started on;
                        // its reader task ends the remaining
                        // sessions of that generation cleanly. If
                        // a newer helper has already replaced it,
                        // the new helper is not ours to kill.
                        if matches!(
                            inner.helper.as_ref(),
                            Some(h) if h.generation == helper_generation
                        ) {
                            if let Some(helper) = inner.helper.take() {
                                kill_child(&helper.child);
                            }
                        }
                        true
                    }
                    _ => false,
                }
            };
            if hung {
                tracing::warn!(
                    "desktop session {}: helper did not ack within {:?}; killing it",
                    session_id,
                    HELPER_ACK_TIMEOUT
                );
                let _ = sink
                    .send_control(Frame::DesktopStartAck {
                        session_id,
                        ok: false,
                        message: "desktop helper did not respond".to_string(),
                        width: 0,
                        height: 0,
                    })
                    .await;
                let _ = sink.send_control(Frame::DesktopStop { session_id }).await;
            }
        });
        Ok(())
    }

    /// Stop a session: input is cut immediately; the entry stays
    /// (marked stopping) until the helper confirms the capture loop
    /// ended, so the id cannot be reused while the old loop might
    /// still emit a tail frame (audit M4).
    pub async fn stop(&self, session_id: u32) {
        let cmd_tx = {
            let mut inner = self.inner.lock().unwrap();
            match inner.sessions.get_mut(&session_id) {
                Some(entry) => {
                    if entry.stopping_since.is_none() {
                        entry.stopping_since = Some(Instant::now());
                    }
                    entry.queue.close();
                    entry.forwarder.abort();
                    inner.helper.as_ref().map(|h| h.cmd_tx.clone())
                }
                None => None,
            }
        };
        if let Some(cmd_tx) = cmd_tx {
            let _ = tokio::time::timeout(
                Duration::from_secs(2),
                cmd_tx.send(Frame::DesktopStop { session_id }),
            )
            .await;
            tracing::info!("desktop session {} stop requested", session_id);
        }
    }

    /// Queue one input event for a running session. Never blocks
    /// the caller; drops are logged (mouse-moves silently, they are
    /// superseded by the next position anyway).
    pub fn input(&self, session_id: u32, kind: u8, x: u16, y: u16, key: u32, pressed: u8) {
        let queue = {
            let inner = self.inner.lock().unwrap();
            match inner.sessions.get(&session_id) {
                Some(entry) if entry.stopping_since.is_none() => entry.queue.clone(),
                Some(_) => {
                    tracing::info!("desktop input for stopping session {}; ignored", session_id);
                    return;
                }
                None => {
                    tracing::info!("desktop input for unknown session {}; ignored", session_id);
                    return;
                }
            }
        };
        if !queue.push(InputEvent {
            kind,
            x,
            y,
            key,
            pressed,
        }) && kind != 0
        {
            tracing::warn!(
                "desktop session {}: input queue full; dropped kind {} event",
                session_id,
                kind
            );
        }
    }

    /// Ask the helper to make the next diff frame of this session
    /// a keyframe (operator recovery request, or a mailbox
    /// overwrite here). Throttled per session: under sustained
    /// overload every frame cannot be a keyframe, and the
    /// operator re-requests while desynchronised; the periodic
    /// keyframe bounds recovery regardless. Never blocks.
    pub fn keyframe_request(&self, session_id: u32, last_good_seq: u32) {
        request_keyframe(&self.inner, session_id, last_good_seq);
    }

    /// Ask the helper to list this machine's displays. The answer
    /// (`DesktopMonitors`, ok or a refusal reason) is forwarded
    /// through the sink; `Err` here means the request never
    /// reached the helper and the caller answers the refusal
    /// itself. Enumeration runs in the helper so an X11 failure
    /// cannot take the tunnel client with it (audit H6).
    pub async fn monitors(&self, request_id: u32) -> Result<(), String> {
        self.monitors_with_sink(request_id, self.sink.clone()).await
    }

    /// Like [`DesktopService::monitors`], answering on `sink`.
    pub async fn monitors_with_sink(&self, request_id: u32, sink: FrameSink) -> Result<(), String> {
        let cmd_tx = {
            let mut inner = self.inner.lock().unwrap();
            if inner.closing {
                return Err("desktop service is shutting down".to_string());
            }
            if inner.monitor_requests.len() >= MAX_DESKTOP_SESSIONS {
                return Err("too many display-list requests in flight".to_string());
            }
            let (cmd_tx, helper_generation) = self.ensure_helper(&mut inner)?;
            inner
                .monitor_requests
                .insert(request_id, (helper_generation, sink));
            cmd_tx
        };
        let frame = Frame::DesktopMonitorsRequest {
            request_id,
            client_id: 0,
        };
        match tokio::time::timeout(Duration::from_secs(5), cmd_tx.send(frame)).await {
            Ok(Ok(())) => Ok(()),
            _ => {
                self.inner
                    .lock()
                    .unwrap()
                    .monitor_requests
                    .remove(&request_id);
                Err("desktop helper is not responding".to_string())
            }
        }
    }

    /// Switch a running session to one display or all displays
    /// (`monitor` is the wire byte: MONITOR_ALL or an index). The
    /// helper answers with DesktopSelectMonitorAck through the
    /// sink. Unknown/stopping sessions are ignored with a log;
    /// never blocks.
    pub fn select_monitor(&self, session_id: u32, monitor: u8) {
        let cmd_tx = {
            let inner = self.inner.lock().unwrap();
            match inner.sessions.get(&session_id) {
                Some(entry) if entry.stopping_since.is_none() => {
                    inner.helper.as_ref().map(|h| h.cmd_tx.clone())
                }
                _ => {
                    tracing::info!(
                        "desktop display selection for unknown/stopping session {}; ignored",
                        session_id
                    );
                    return;
                }
            }
        };
        if let Some(cmd_tx) = cmd_tx {
            if cmd_tx
                .try_send(Frame::DesktopSelectMonitor {
                    session_id,
                    monitor,
                })
                .is_err()
            {
                tracing::warn!(
                    "desktop session {}: helper channel full/closed; display selection dropped",
                    session_id
                );
            }
        }
    }

    /// Enable clipboard sync for one session. The caller (client
    /// dispatch) has already checked the owner's opt-in; this
    /// starts the watcher (helper process in production, the
    /// injected backend in-process) and the acknowledgement
    /// `ClipboardSyncState` is sent through the sink. `Err` is a
    /// refusal message for that state frame.
    pub async fn clipboard_enable(&self, session_id: u32) -> Result<(), String> {
        self.clipboard_enable_with_sink(session_id, self.sink.clone())
            .await
    }

    /// Like [`DesktopService::clipboard_enable`], answering and
    /// syncing on `sink` (a P2P direct link).
    pub async fn clipboard_enable_with_sink(
        &self,
        session_id: u32,
        sink: FrameSink,
    ) -> Result<(), String> {
        if let Some(backend) = &self.clipboard_backend {
            let first = {
                let mut inner = self.inner.lock().unwrap();
                if inner.closing {
                    return Err("desktop service is shutting down".to_string());
                }
                let first = inner.clipboard_sessions.is_empty();
                // Generation 0: in-process backend, no helper
                // reader may end this session.
                inner
                    .clipboard_sessions
                    .insert(session_id, (0, sink.clone()));
                first
            };
            if first {
                let engine = self.clipboard_engine.clone();
                let backend2 = backend.clone();
                let baseline = tokio::task::spawn_blocking(move || {
                    enable_with_baseline(&engine, backend2.as_ref())
                })
                .await
                .map_err(|e| format!("clipboard baseline task failed: {}", e))?;
                if let Err(e) = baseline {
                    self.inner
                        .lock()
                        .unwrap()
                        .clipboard_sessions
                        .remove(&session_id);
                    return Err(e);
                }
                self.spawn_clipboard_watcher(backend.clone());
            }
            tracing::info!("clipboard sync session {} enabled", session_id);
            let _ = sink
                .send_control(Frame::ClipboardSyncState {
                    session_id,
                    enabled: true,
                    message: "clipboard sync on".to_string(),
                })
                .await;
            return Ok(());
        }
        let cmd_tx = {
            let mut inner = self.inner.lock().unwrap();
            if inner.closing {
                return Err("desktop service is shutting down".to_string());
            }
            let (cmd_tx, helper_generation) = self.ensure_helper(&mut inner)?;
            inner
                .clipboard_sessions
                .insert(session_id, (helper_generation, sink));
            cmd_tx
        };
        let frame = Frame::ClipboardSyncState {
            session_id,
            enabled: true,
            message: String::new(),
        };
        match tokio::time::timeout(Duration::from_secs(5), cmd_tx.send(frame)).await {
            Ok(Ok(())) => {
                tracing::info!("clipboard sync session {} enabling", session_id);
                Ok(())
            }
            _ => {
                self.inner
                    .lock()
                    .unwrap()
                    .clipboard_sessions
                    .remove(&session_id);
                Err("desktop helper is not responding".to_string())
            }
        }
    }

    /// Disable clipboard sync for one session. No acknowledgement
    /// is sent: the operator asked for the stop and the server
    /// has already dropped the pending entry. When the last
    /// session goes, the watcher stops and the clipboard is no
    /// longer read or written.
    pub async fn clipboard_disable(&self, session_id: u32) {
        let (was_present, now_empty, cmd_tx) = {
            let mut inner = self.inner.lock().unwrap();
            let was_present = inner.clipboard_sessions.remove(&session_id).is_some();
            (
                was_present,
                inner.clipboard_sessions.is_empty(),
                inner.helper.as_ref().map(|h| h.cmd_tx.clone()),
            )
        };
        if !was_present {
            return;
        }
        tracing::info!("clipboard sync session {} disabled", session_id);
        if self.clipboard_backend.is_some() {
            if now_empty {
                self.clipboard_engine.lock().unwrap().disable();
                if let Some(mut watcher) = self.clipboard_watcher.lock().unwrap().take() {
                    watcher.stop();
                }
            }
            return;
        }
        if let Some(cmd_tx) = cmd_tx {
            let frame = Frame::ClipboardSyncState {
                session_id,
                enabled: false,
                message: String::new(),
            };
            let _ = tokio::time::timeout(Duration::from_secs(2), cmd_tx.send(frame)).await;
        }
    }

    /// Apply clipboard text received from the operator. Unknown
    /// or disabled sessions are ignored without touching the
    /// clipboard; oversize/invalid payloads are dropped with a
    /// notice state frame back to the operator.
    pub async fn clipboard_set(&self, session_id: u32, data: Vec<u8>) {
        let session_sink = self
            .inner
            .lock()
            .unwrap()
            .clipboard_sessions
            .get(&session_id)
            .map(|(_, sink)| sink.clone());
        let live = session_sink.is_some();
        if !live {
            tracing::info!(
                "clipboard text for unknown/disabled session {}; ignored",
                session_id
            );
            return;
        }
        if let Some(backend) = &self.clipboard_backend {
            let engine = self.clipboard_engine.clone();
            let backend2 = backend.clone();
            let outcome = tokio::task::spawn_blocking(move || {
                apply_remote(&engine, backend2.as_ref(), &data)
            })
            .await;
            let notice = match outcome {
                Ok(Ok(RemoteOutcome::TooLarge { len })) => {
                    Some(crate::clipboard::ClipboardError::TooLarge { len }.to_string())
                }
                Ok(Ok(RemoteOutcome::InvalidUtf8)) => {
                    Some(crate::clipboard::ClipboardError::InvalidUtf8.to_string())
                }
                Ok(Err(e)) => Some(e),
                Err(e) => Some(format!("clipboard write task failed: {}", e)),
                _ => None,
            };
            if let Some(message) = notice {
                tracing::info!("clipboard session {}: {}", session_id, message);
                let notice_sink = session_sink.unwrap_or_else(|| self.sink.clone());
                let _ = notice_sink
                    .send_control(Frame::ClipboardSyncState {
                        session_id,
                        enabled: true,
                        message,
                    })
                    .await;
            }
            return;
        }
        let cmd_tx = {
            let inner = self.inner.lock().unwrap();
            inner.helper.as_ref().map(|h| h.cmd_tx.clone())
        };
        if let Some(cmd_tx) = cmd_tx {
            let frame = Frame::ClipboardSet { session_id, data };
            // Droppable under pressure rather than blocking the
            // client dispatch loop; the operator's next copy
            // supersedes this one.
            if cmd_tx.try_send(frame).is_err() {
                tracing::warn!(
                    "clipboard session {}: helper channel full/closed; text dropped",
                    session_id
                );
            }
        }
    }

    /// Watcher for the injected-backend path: local changes go
    /// to every live clipboard session through the sink, drops
    /// and read errors as notice state frames.
    fn spawn_clipboard_watcher(&self, backend: Arc<dyn ClipboardBackend>) {
        let inner = self.inner.clone();
        let sessions = move || -> Vec<(u32, FrameSink)> {
            inner
                .lock()
                .unwrap()
                .clipboard_sessions
                .iter()
                .map(|(id, (_, sink))| (*id, sink.clone()))
                .collect()
        };
        let sessions_notice = sessions.clone();
        let handle = tokio::runtime::Handle::try_current().ok();
        let handle_notice = handle.clone();
        let watcher = spawn_watcher(
            backend,
            self.clipboard_engine.clone(),
            CLIPBOARD_POLL_INTERVAL,
            move |text| {
                let Some(handle) = &handle else { return };
                for (session_id, sink) in sessions() {
                    let data = text.clone().into_bytes();
                    handle.spawn(async move {
                        let _ = tokio::time::timeout(
                            Duration::from_secs(5),
                            sink.send_control(Frame::ClipboardSet { session_id, data }),
                        )
                        .await;
                    });
                }
            },
            move |message| {
                let Some(handle) = &handle_notice else { return };
                for (session_id, sink) in sessions_notice() {
                    let message = message.clone();
                    handle.spawn(async move {
                        let _ = tokio::time::timeout(
                            Duration::from_secs(5),
                            sink.send_control(Frame::ClipboardSyncState {
                                session_id,
                                enabled: true,
                                message,
                            }),
                        )
                        .await;
                    });
                }
            },
        );
        *self.clipboard_watcher.lock().unwrap() = Some(watcher);
    }

    /// End every session and the helper process. Bounded: the
    /// helper gets a short grace period to exit on stdin EOF, then
    /// is killed.
    pub async fn shutdown(&self) {
        let helper = {
            let mut inner = self.inner.lock().unwrap();
            inner.closing = true;
            for (_, entry) in inner.sessions.drain() {
                entry.queue.close();
                entry.forwarder.abort();
            }
            inner.clipboard_sessions.clear();
            inner.monitor_requests.clear();
            inner.helper.take()
        };
        self.clipboard_engine.lock().unwrap().disable();
        if let Some(mut watcher) = self.clipboard_watcher.lock().unwrap().take() {
            watcher.stop();
        }
        if let Some(helper) = helper {
            drop(helper.cmd_tx); // writer task closes helper stdin
            let child = {
                let mut slot = helper.child.lock().unwrap();
                slot.take()
            };
            if let Some(mut child) = child {
                match tokio::time::timeout(Duration::from_secs(2), child.wait()).await {
                    Ok(_) => {}
                    Err(_) => {
                        let _ = child.start_kill();
                        let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
                    }
                }
            }
        }
    }

    /// End every desktop/clipboard session owned by `sink_id`
    /// (a P2P direct link that just died). Sessions on other
    /// paths (relay, other links) are untouched.
    pub async fn stop_sessions_for_sink(&self, sink_id: u64) {
        let (desktop_ids, clipboard_ids): (Vec<u32>, Vec<u32>) = {
            let inner = self.inner.lock().unwrap();
            (
                inner
                    .sessions
                    .iter()
                    .filter(|(_, e)| e.sink.id() == sink_id)
                    .map(|(id, _)| *id)
                    .collect(),
                inner
                    .clipboard_sessions
                    .iter()
                    .filter(|(_, (_, sink))| sink.id() == sink_id)
                    .map(|(id, _)| *id)
                    .collect(),
            )
        };
        for session_id in desktop_ids {
            self.stop(session_id).await;
        }
        for session_id in clipboard_ids {
            self.clipboard_disable(session_id).await;
        }
    }

    fn cleanup_stale(&self) {
        let mut inner = self.inner.lock().unwrap();
        let stale: Vec<u32> = inner
            .sessions
            .iter()
            .filter(|(_, e)| {
                e.stopping_since
                    .map(|t| t.elapsed() > STOP_QUIESCE_TIMEOUT)
                    .unwrap_or(false)
            })
            .map(|(id, _)| *id)
            .collect();
        for id in stale {
            if let Some(entry) = inner.sessions.remove(&id) {
                entry.queue.close();
                entry.forwarder.abort();
                tracing::warn!(
                    "desktop session {}: stop not confirmed within {:?}; forgetting it",
                    id,
                    STOP_QUIESCE_TIMEOUT
                );
            }
        }
    }

    fn remove_entry(&self, session_id: u32, generation: u64) {
        let mut inner = self.inner.lock().unwrap();
        if matches!(inner.sessions.get(&session_id), Some(e) if e.generation == generation) {
            if let Some(entry) = inner.sessions.remove(&session_id) {
                entry.queue.close();
                entry.forwarder.abort();
            }
        }
    }

    /// Spawn the helper if it is not running. Caller holds the
    /// inner lock; spawning is quick and does not block on IO.
    /// Returns the command channel and the helper's generation,
    /// which the caller tags its session/request with.
    fn ensure_helper(
        &self,
        inner: &mut ServiceInner,
    ) -> Result<(mpsc::Sender<Frame>, u64), String> {
        if let Some(helper) = &inner.helper {
            return Ok((helper.cmd_tx.clone(), helper.generation));
        }
        let generation = inner.next_helper_generation;
        inner.next_helper_generation = generation.wrapping_add(1).max(1);
        let exe = std::env::current_exe()
            .map_err(|e| format!("cannot find own executable for desktop helper: {}", e))?;
        let mut child = tokio::process::Command::new(&exe)
            .arg("desktop-helper")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::inherit())
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| format!("cannot start desktop helper: {}", e))?;
        let stdin = child.stdin.take().expect("helper stdin piped");
        let stdout = child.stdout.take().expect("helper stdout piped");
        let child = Arc::new(Mutex::new(Some(child)));

        let (cmd_tx, mut cmd_rx) = mpsc::channel::<Frame>(INPUT_QUEUE_CAP);
        tokio::spawn(async move {
            let mut stdin = stdin;
            while let Some(frame) = cmd_rx.recv().await {
                if write_frame(&mut stdin, &frame).await.is_err() {
                    break;
                }
            }
            let _ = tokio::io::AsyncWriteExt::shutdown(&mut stdin).await;
        });

        let inner2 = self.inner.clone();
        let sink = self.sink.clone();
        let child2 = child.clone();
        tokio::spawn(async move {
            helper_reader(stdout, inner2, sink, child2, generation).await;
        });

        tracing::info!("desktop helper started (generation {})", generation);
        inner.helper = Some(HelperHandle {
            generation,
            cmd_tx: cmd_tx.clone(),
            child,
        });
        Ok((cmd_tx, generation))
    }
}

fn kill_child(child: &Arc<Mutex<Option<tokio::process::Child>>>) {
    let mut slot = child.lock().unwrap();
    if let Some(c) = slot.as_mut() {
        let _ = c.start_kill();
    }
}

/// Minimum spacing between keyframe requests forwarded to the
/// helper for one session.
const KEYFRAME_REQUEST_MIN_INTERVAL: Duration = Duration::from_millis(100);

/// Forward one keyframe request to the helper, throttled per
/// session (see [`DesktopService::keyframe_request`]). Unknown or
/// stopping sessions are ignored.
fn request_keyframe(inner: &Arc<Mutex<ServiceInner>>, session_id: u32, last_good_seq: u32) {
    let cmd_tx = {
        let mut inner = inner.lock().unwrap();
        let Some(entry) = inner.sessions.get_mut(&session_id) else {
            return;
        };
        if entry.stopping_since.is_some() {
            return;
        }
        if let Some(last) = entry.last_keyframe_request {
            if last.elapsed() < KEYFRAME_REQUEST_MIN_INTERVAL {
                return;
            }
        }
        entry.last_keyframe_request = Some(Instant::now());
        inner.helper.as_ref().map(|h| h.cmd_tx.clone())
    };
    if let Some(cmd_tx) = cmd_tx {
        // Droppable: a full helper command channel means input is
        // already backing up; recovery retries and the periodic
        // keyframe still apply.
        let _ = cmd_tx.try_send(Frame::DesktopKeyframeRequest {
            session_id,
            last_good_seq,
        });
    }
}

/// End-of-helper cleanup for one helper generation: clear the
/// current-helper slot only if it still holds that generation,
/// and take out exactly the desktop/clipboard/monitor state
/// tagged with it. State belonging to a newer helper (spawned
/// after this one was killed, before its reader noticed EOF)
/// is untouched — the old reader must never kill the new
/// helper's sessions or orphan the new helper by clearing its
/// handle. Returns (closing, ended desktop sessions as
/// (id, acked, sink), ended clipboard sessions, ended monitor
/// requests) for the caller to notify.
#[allow(clippy::type_complexity)]
fn take_helper_generation(
    inner: &mut ServiceInner,
    generation: u64,
) -> (
    bool,
    Vec<(u32, bool, FrameSink)>,
    Vec<(u32, FrameSink)>,
    Vec<(u32, FrameSink)>,
) {
    if matches!(inner.helper.as_ref(), Some(h) if h.generation == generation) {
        inner.helper = None;
    }
    let ended_ids: Vec<u32> = inner
        .sessions
        .iter()
        .filter(|(_, e)| e.helper_generation == generation)
        .map(|(id, _)| *id)
        .collect();
    let mut ended = Vec::new();
    for id in ended_ids {
        if let Some(entry) = inner.sessions.remove(&id) {
            entry.queue.close();
            entry.forwarder.abort();
            ended.push((id, entry.acked, entry.sink.clone()));
        }
    }
    let clipboard_ids: Vec<u32> = inner
        .clipboard_sessions
        .iter()
        .filter(|(_, (gen, _))| *gen == generation)
        .map(|(id, _)| *id)
        .collect();
    let clipboard_ended: Vec<(u32, FrameSink)> = clipboard_ids
        .into_iter()
        .filter_map(|id| inner.clipboard_sessions.remove(&id).map(|(_, s)| (id, s)))
        .collect();
    let monitor_ids: Vec<u32> = inner
        .monitor_requests
        .iter()
        .filter(|(_, (gen, _))| *gen == generation)
        .map(|(id, _)| *id)
        .collect();
    let monitor_ended: Vec<(u32, FrameSink)> = monitor_ids
        .into_iter()
        .filter_map(|id| inner.monitor_requests.remove(&id).map(|(_, s)| (id, s)))
        .collect();
    (inner.closing, ended, clipboard_ended, monitor_ended)
}

/// Forward helper output frames to the control channel; on helper
/// EOF/death, end that helper generation's sessions cleanly
/// (audit H6: the tunnel client survives, only desktop
/// sessions end).
async fn helper_reader(
    mut stdout: tokio::process::ChildStdout,
    inner: Arc<Mutex<ServiceInner>>,
    sink: FrameSink,
    child: Arc<Mutex<Option<tokio::process::Child>>>,
    generation: u64,
) {
    loop {
        let frame = match read_frame(&mut stdout).await {
            Ok(Some(f)) => f,
            Ok(None) => break,
            Err(e) => {
                tracing::warn!("desktop helper output error: {}", e);
                break;
            }
        };
        // Frames from a replaced/killed helper generation are
        // stale: a session id may already belong to a session
        // on the new helper, and the old helper's tail frames
        // must not ack, stop, or feed it. (EOF cleanup below
        // still ends this generation's own sessions.)
        {
            let inner = inner.lock().unwrap();
            if !matches!(inner.helper.as_ref(), Some(h) if h.generation == generation) {
                continue;
            }
        }
        match frame {
            Frame::DesktopFrame { session_id, .. } => {
                let session_sink = {
                    let inner = inner.lock().unwrap();
                    match inner.sessions.get(&session_id) {
                        Some(e) if e.stopping_since.is_none() => Some(e.sink.clone()),
                        _ => None,
                    }
                };
                if let Some(session_sink) = session_sink {
                    // Latest-frame mailbox: never blocks, stale
                    // frames are overwritten in the sink. An
                    // overwritten diff frame may be the base of
                    // the next delta, so ask for a keyframe.
                    if session_sink.send_desktop(frame) {
                        request_keyframe(&inner, session_id, 0);
                    }
                }
            }
            Frame::DesktopStartAck {
                session_id,
                ok,
                width,
                height,
                ..
            } => {
                let session_sink = {
                    let mut inner = inner.lock().unwrap();
                    let session_sink = inner
                        .sessions
                        .get(&session_id)
                        .map(|e| e.sink.clone())
                        .unwrap_or_else(|| sink.clone());
                    if let Some(entry) = inner.sessions.get_mut(&session_id) {
                        entry.acked = true;
                        if ok && width <= u16::MAX as u32 && height <= u16::MAX as u32 {
                            *entry.size.lock().unwrap() = Some((width as u16, height as u16));
                        }
                        if !ok && entry.stopping_since.is_none() {
                            // Keep the entry until the helper's
                            // DesktopStop so the id is not reused
                            // under a tail frame.
                            entry.stopping_since = Some(Instant::now());
                            entry.queue.close();
                            entry.forwarder.abort();
                        }
                    }
                    session_sink
                };
                let _ =
                    tokio::time::timeout(Duration::from_secs(5), session_sink.send_control(frame))
                        .await;
            }
            Frame::DesktopStop { session_id } => {
                let session_sink = {
                    let mut inner = inner.lock().unwrap();
                    match inner.sessions.remove(&session_id) {
                        Some(entry) => {
                            entry.queue.close();
                            entry.forwarder.abort();
                            entry.sink.clone()
                        }
                        None => sink.clone(),
                    }
                };
                let _ =
                    tokio::time::timeout(Duration::from_secs(5), session_sink.send_control(frame))
                        .await;
            }
            Frame::DesktopCursor { session_id, .. } => {
                let session_sink = {
                    let inner = inner.lock().unwrap();
                    inner.sessions.get(&session_id).map(|e| e.sink.clone())
                };
                if let Some(session_sink) = session_sink {
                    let _ = session_sink.try_send_control(frame);
                }
            }
            Frame::DesktopMonitors { request_id, .. } => {
                let pending = {
                    let mut inner = inner.lock().unwrap();
                    inner
                        .monitor_requests
                        .remove(&request_id)
                        .map(|(_, sink)| sink)
                };
                if let Some(request_sink) = pending {
                    let _ = tokio::time::timeout(
                        Duration::from_secs(5),
                        request_sink.send_control(frame),
                    )
                    .await;
                } else {
                    tracing::info!(
                        "desktop helper sent a display list for unknown request {}; dropped",
                        request_id
                    );
                }
            }
            Frame::DesktopSelectMonitorAck {
                session_id,
                width,
                height,
                ..
            } => {
                let session_sink = {
                    let mut inner = inner.lock().unwrap();
                    match inner.sessions.get_mut(&session_id) {
                        Some(entry) => {
                            // The canvas changed (or fell back):
                            // input validation follows the acked
                            // size from here on.
                            if width > 0
                                && height > 0
                                && width <= u16::MAX as u32
                                && height <= u16::MAX as u32
                            {
                                *entry.size.lock().unwrap() = Some((width as u16, height as u16));
                            }
                            Some(entry.sink.clone())
                        }
                        None => None,
                    }
                };
                if let Some(session_sink) = session_sink {
                    let _ = tokio::time::timeout(
                        Duration::from_secs(5),
                        session_sink.send_control(frame),
                    )
                    .await;
                }
            }
            Frame::ClipboardSet { session_id, .. }
            | Frame::ClipboardSyncState { session_id, .. } => {
                // Forward only for live clipboard sessions. A
                // state frame with enabled=false is terminal
                // (refusal / helper-side failure): drop the
                // session so later text for it is ignored.
                let session_sink = {
                    let mut inner = inner.lock().unwrap();
                    let session_sink = inner
                        .clipboard_sessions
                        .get(&session_id)
                        .map(|(_, sink)| sink.clone());
                    if session_sink.is_some()
                        && matches!(frame, Frame::ClipboardSyncState { enabled: false, .. })
                    {
                        inner.clipboard_sessions.remove(&session_id);
                    }
                    session_sink
                };
                if let Some(session_sink) = session_sink {
                    let _ = tokio::time::timeout(
                        Duration::from_secs(5),
                        session_sink.send_control(frame),
                    )
                    .await;
                }
            }
            other => {
                tracing::info!("desktop helper sent unexpected frame: {:?}", other);
            }
        }
    }
    // Helper is gone (X IO error, crash, kill, or our
    // shutdown). End only this generation's sessions: a newer
    // helper may already be running its own.
    kill_child(&child);
    let (closing, ended, clipboard_ended, monitor_ended) = {
        let mut inner = inner.lock().unwrap();
        take_helper_generation(&mut inner, generation)
    };
    if !closing && (!ended.is_empty() || !clipboard_ended.is_empty() || !monitor_ended.is_empty()) {
        if !ended.is_empty() {
            tracing::warn!(
                "desktop helper exited; ending {} desktop session(s)",
                ended.len()
            );
        }
        for (session_id, acked, session_sink) in ended {
            if !acked {
                let _ = session_sink
                    .send_control(Frame::DesktopStartAck {
                        session_id,
                        ok: false,
                        message: "desktop helper exited".to_string(),
                        width: 0,
                        height: 0,
                    })
                    .await;
            }
            let _ = session_sink
                .send_control(Frame::DesktopStop { session_id })
                .await;
        }
        for (session_id, session_sink) in clipboard_ended {
            let _ = session_sink
                .send_control(Frame::ClipboardSyncState {
                    session_id,
                    enabled: false,
                    message: "desktop helper exited".to_string(),
                })
                .await;
        }
        for (request_id, request_sink) in monitor_ended {
            let _ = request_sink
                .send_control(Frame::DesktopMonitors {
                    request_id,
                    ok: false,
                    message: "desktop helper exited".to_string(),
                    monitors: Vec::new(),
                })
                .await;
        }
    }
}

/// One session's serial input forwarder: queue order preserved,
/// generation re-checked immediately before each event is sent to
/// the helper, early events held until the screen size is known.
async fn input_forwarder(
    inner: Arc<Mutex<ServiceInner>>,
    session_id: u32,
    generation: u64,
    queue: Arc<InputQueue>,
    size: Arc<Mutex<Option<(u16, u16)>>>,
) {
    while let Some(ev) = queue.pop().await {
        // Wait for the screen size (first ack) without reordering:
        // this task is the only consumer, so later events stay
        // queued behind this one (audit I3).
        let deadline = Instant::now() + INPUT_SIZE_WAIT;
        let screen = loop {
            if let Some(s) = *size.lock().unwrap() {
                break Some(s);
            }
            let alive = {
                let inner = inner.lock().unwrap();
                matches!(inner.sessions.get(&session_id),
                    Some(e) if e.generation == generation && e.stopping_since.is_none())
            };
            if !alive {
                return;
            }
            if Instant::now() >= deadline {
                break None;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        };
        let Some(screen) = screen else {
            tracing::info!(
                "desktop session {}: dropping input, screen size still unknown after {:?}",
                session_id,
                INPUT_SIZE_WAIT
            );
            continue;
        };
        if let Err(e) = validate_input(Some(screen), ev.kind, ev.x, ev.y, ev.key, ev.pressed) {
            tracing::info!("desktop session {}: input rejected: {}", session_id, e);
            continue;
        }
        // Generation check at inject time (audit M4): if the
        // session was stopped/replaced while this event queued, it
        // must not land in the new session.
        let cmd_tx = {
            let inner = inner.lock().unwrap();
            match inner.sessions.get(&session_id) {
                Some(e) if e.generation == generation && e.stopping_since.is_none() => {
                    inner.helper.as_ref().map(|h| h.cmd_tx.clone())
                }
                _ => return,
            }
        };
        let Some(cmd_tx) = cmd_tx else { return };
        let frame = Frame::DesktopInput {
            session_id,
            kind: ev.kind,
            x: ev.x,
            y: ev.y,
            key: ev.key,
            pressed: ev.pressed,
        };
        match tokio::time::timeout(Duration::from_secs(2), cmd_tx.send(frame)).await {
            Ok(Ok(())) => {}
            _ => {
                if ev.kind != 0 {
                    tracing::warn!(
                        "desktop session {}: helper input channel full/closed; dropped event",
                        session_id
                    );
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Helper process entry point (hidden `desktop-helper` subcommand,
// wired in main.rs). Protocol: wire frames on stdin/stdout.
//   in : DesktopStart / DesktopStop / DesktopInput /
//        DesktopMonitorsRequest / DesktopSelectMonitor /
//        ClipboardSyncState / ClipboardSet
//   out: DesktopStartAck / DesktopFrame / DesktopStop /
//        DesktopMonitors / DesktopSelectMonitorAck /
//        ClipboardSyncState / ClipboardSet
// Logging must go to stderr in this mode (stdout is the pipe).
// ---------------------------------------------------------------------------

/// Run the desktop helper process. Blocks until stdin closes.
/// Runs its own runtime on a dedicated thread, so it works whether
/// the caller is a plain `main` or already inside a Tokio runtime
/// (the CLI's `#[tokio::main]`).
pub fn run_helper() -> anyhow::Result<()> {
    let handle = std::thread::Builder::new()
        .name("desktop-helper".to_string())
        .spawn(|| -> anyhow::Result<()> {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?;
            runtime.block_on(helper_main())
        })?;
    handle
        .join()
        .map_err(|_| anyhow::anyhow!("desktop helper thread panicked"))?
}

struct HelperSession {
    stop_tx: std::sync::mpsc::Sender<()>,
    /// Display list, selection and current canvas, shared with
    /// the capture loop.
    view: Arc<Mutex<SessionView>>,
    /// Set by a keyframe request (or a dropped frame below); the
    /// capture loop consumes it on the next frame.
    keyframe: Arc<AtomicBool>,
}

/// Watcher for the helper's system clipboard: local changes go
/// to every enabled session, drops/read errors as notice state
/// frames. Sends use `blocking_send` from the watcher thread;
/// the writer task drains the channel to the parent.
fn spawn_helper_clipboard_watcher(
    backend: Arc<dyn ClipboardBackend>,
    engine: Arc<Mutex<SyncEngine>>,
    sessions: Arc<Mutex<HashSet<u32>>>,
    wr_tx: mpsc::Sender<Frame>,
) -> ClipboardWatcher {
    let sessions_notice = sessions.clone();
    let wr_tx_notice = wr_tx.clone();
    spawn_watcher(
        backend,
        engine,
        CLIPBOARD_POLL_INTERVAL,
        move |text| {
            let ids: Vec<u32> = sessions.lock().unwrap().iter().copied().collect();
            for session_id in ids {
                let frame = Frame::ClipboardSet {
                    session_id,
                    data: text.clone().into_bytes(),
                };
                if wr_tx.blocking_send(frame).is_err() {
                    break;
                }
            }
        },
        move |message| {
            let ids: Vec<u32> = sessions_notice.lock().unwrap().iter().copied().collect();
            for session_id in ids {
                let frame = Frame::ClipboardSyncState {
                    session_id,
                    enabled: true,
                    message: message.clone(),
                };
                if wr_tx_notice.blocking_send(frame).is_err() {
                    break;
                }
            }
        },
    )
}

async fn helper_main() -> anyhow::Result<()> {
    let mut stdin = tokio::io::stdin();
    let mut stdout = tokio::io::stdout();

    // Capture loops (blocking threads) -> bounded sync channel ->
    // bridge thread -> this dispatch loop.
    let (cap_tx, cap_rx) = std::sync::mpsc::sync_channel::<Frame>(2);
    let (out_tx, mut out_rx) = mpsc::channel::<Frame>(4);
    std::thread::spawn(move || {
        while let Ok(frame) = cap_rx.recv() {
            if out_tx.blocking_send(frame).is_err() {
                break;
            }
        }
    });

    // Writer task: frames to the parent. Desktop frames are
    // try_send (drop when the parent is behind); ack/stop await.
    let (wr_tx, mut wr_rx) = mpsc::channel::<Frame>(4);
    let writer = tokio::spawn(async move {
        while let Some(frame) = wr_rx.recv().await {
            if write_frame(&mut stdout, &frame).await.is_err() {
                break;
            }
        }
    });

    // Stdin reader task -> command channel (None = EOF).
    let (cmd_tx, mut cmd_rx) = mpsc::channel::<Option<Frame>>(256);
    tokio::spawn(async move {
        loop {
            match read_frame(&mut stdin).await {
                Ok(Some(frame)) => {
                    if cmd_tx.send(Some(frame)).await.is_err() {
                        break;
                    }
                }
                _ => {
                    let _ = cmd_tx.send(None).await;
                    break;
                }
            }
        }
    });

    let mut sessions: HashMap<u32, HelperSession> = HashMap::new();
    // Clipboard sync state: one engine + watcher for the whole
    // machine, fanning out to every enabled session. The system
    // clipboard is only touched after the first enable.
    let clipboard_sessions: Arc<Mutex<HashSet<u32>>> = Arc::new(Mutex::new(HashSet::new()));
    let clipboard_engine: Arc<Mutex<SyncEngine>> = Arc::new(Mutex::new(SyncEngine::new()));
    let clipboard_backend: Arc<dyn ClipboardBackend> = Arc::new(SystemClipboard::new());
    let mut clipboard_watcher: Option<ClipboardWatcher> = None;
    loop {
        tokio::select! {
            cmd = cmd_rx.recv() => {
                match cmd {
                    Some(Some(Frame::DesktopStart { session_id, fps, quality, format, .. })) => {
                        if sessions.contains_key(&session_id) {
                            let _ = wr_tx.send(Frame::DesktopStartAck {
                                session_id,
                                ok: false,
                                message: "desktop session id already in use".to_string(),
                                width: 0,
                                height: 0,
                            }).await;
                            continue;
                        }
                        let fmt = DesktopFormat::from_u8(format).unwrap_or(DesktopFormat::Jpeg);
                        let cfg = DesktopConfig::new(fps, quality, fmt);
                        let (stop_tx, stop_rx) = std::sync::mpsc::channel::<()>();
                        let view: Arc<Mutex<SessionView>> =
                            Arc::new(Mutex::new(SessionView::new()));
                        let keyframe = Arc::new(AtomicBool::new(false));
                        sessions.insert(session_id, HelperSession {
                            stop_tx,
                            view: view.clone(),
                            keyframe: keyframe.clone(),
                        });
                        let cap_tx = cap_tx.clone();
                        std::thread::Builder::new()
                            .name(format!("desktop-capture-{}", session_id))
                            .spawn(move || {
                                capture_loop(cap_tx, session_id, cfg, view, stop_rx, keyframe);
                            })
                            .ok();
                    }
                    Some(Some(Frame::DesktopStop { session_id })) => {
                        if let Some(s) = sessions.get(&session_id) {
                            let _ = s.stop_tx.send(());
                        }
                    }
                    Some(Some(Frame::DesktopKeyframeRequest { session_id, .. })) => {
                        if let Some(s) = sessions.get(&session_id) {
                            s.keyframe.store(true, Ordering::SeqCst);
                        }
                    }
                    Some(Some(Frame::DesktopInput { session_id, kind, x, y, key, pressed })) => {
                        // Serial injection: await each event so
                        // move/button/key order is preserved. The
                        // canvas geometry translates the point by
                        // the selected display's origin.
                        let view_state = sessions.get(&session_id).map(|s| {
                            let view = s.view.lock().unwrap();
                            (view.geometry, view.scale)
                        });
                        match view_state {
                            Some((geometry, scale)) => {
                                let result = tokio::task::spawn_blocking(move || {
                                    handle_input_scaled(geometry, scale, kind, x, y, key, pressed)
                                }).await;
                                match result {
                                    Ok(Err(e)) => tracing::info!(
                                        "desktop session {}: input rejected: {}",
                                        session_id, e
                                    ),
                                    Err(e) => tracing::warn!(
                                        "desktop session {}: input task failed: {}",
                                        session_id, e
                                    ),
                                    Ok(Ok(())) => {}
                                }
                            }
                            None => tracing::info!(
                                "desktop input for unknown session {}; ignored",
                                session_id
                            ),
                        }
                    }
                    Some(Some(Frame::DesktopMonitorsRequest { request_id, .. })) => {
                        // Enumeration is a blocking platform call;
                        // run it off the dispatch loop. The answer
                        // always goes back — a failure is ok=false
                        // with the reason, never silence.
                        let result = tokio::task::spawn_blocking(enumerate_monitors).await;
                        let frame = match result {
                            Ok(Ok(monitors)) => Frame::DesktopMonitors {
                                request_id,
                                ok: true,
                                message: String::new(),
                                monitors,
                            },
                            Ok(Err(e)) => Frame::DesktopMonitors {
                                request_id,
                                ok: false,
                                message: e,
                                monitors: Vec::new(),
                            },
                            Err(e) => Frame::DesktopMonitors {
                                request_id,
                                ok: false,
                                message: format!("display enumeration task failed: {}", e),
                                monitors: Vec::new(),
                            },
                        };
                        let _ = wr_tx.send(frame).await;
                    }
                    Some(Some(Frame::DesktopSelectMonitor { session_id, monitor })) => {
                        let selection = MonitorSelection::from_wire(monitor);
                        match sessions.get(&session_id) {
                            Some(session) => {
                                // Make sure the display list is
                                // known (a selection can race the
                                // first captured frame).
                                if session.view.lock().unwrap().monitors.is_empty() {
                                    if let Ok(Ok(monitors)) =
                                        tokio::task::spawn_blocking(enumerate_monitors).await
                                    {
                                        let mut view = session.view.lock().unwrap();
                                        if view.monitors.is_empty() {
                                            let _ = view.refresh(monitors);
                                        }
                                    }
                                }
                                let ack = {
                                    let mut view = session.view.lock().unwrap();
                                    match view.select(selection) {
                                        Ok(g) => {
                                            // Next frame is a
                                            // keyframe at the new
                                            // canvas (the capture
                                            // loop also forces one
                                            // on geometry change).
                                            session
                                                .keyframe
                                                .store(true, Ordering::SeqCst);
                                            tracing::info!(
                                                "desktop session {}: showing {} ({}x{} at {},{})",
                                                session_id,
                                                selection.label(),
                                                g.width,
                                                g.height,
                                                g.origin_x,
                                                g.origin_y
                                            );
                                            Frame::DesktopSelectMonitorAck {
                                                session_id,
                                                ok: true,
                                                message: String::new(),
                                                monitor: selection.to_wire(),
                                                width: g.width as u32,
                                                height: g.height as u32,
                                            }
                                        }
                                        Err(e) => {
                                            let (w, h) = view
                                                .canvas_size()
                                                .map(|(w, h)| (w as u32, h as u32))
                                                .unwrap_or((0, 0));
                                            Frame::DesktopSelectMonitorAck {
                                                session_id,
                                                ok: false,
                                                message: e,
                                                monitor: view.selection.to_wire(),
                                                width: w,
                                                height: h,
                                            }
                                        }
                                    }
                                };
                                let _ = wr_tx.send(ack).await;
                            }
                            None => tracing::info!(
                                "desktop display selection for unknown session {}; ignored",
                                session_id
                            ),
                        }
                    }
                    Some(Some(Frame::ClipboardSyncState { session_id, enabled, .. })) => {
                        if enabled {
                            let first = {
                                let mut set = clipboard_sessions.lock().unwrap();
                                let first = set.is_empty();
                                set.insert(session_id);
                                first
                            };
                            if first {
                                // Baseline read (blocking X11/Win32
                                // call) on a blocking thread; the
                                // dispatch loop waits, so input
                                // events queue briefly on enable.
                                let engine = clipboard_engine.clone();
                                let backend = clipboard_backend.clone();
                                let baseline = tokio::task::spawn_blocking(move || {
                                    enable_with_baseline(&engine, backend.as_ref())
                                }).await;
                                match baseline {
                                    Ok(Ok(())) => {
                                        clipboard_watcher = Some(spawn_helper_clipboard_watcher(
                                            clipboard_backend.clone(),
                                            clipboard_engine.clone(),
                                            clipboard_sessions.clone(),
                                            wr_tx.clone(),
                                        ));
                                    }
                                    Ok(Err(e)) => {
                                        clipboard_sessions.lock().unwrap().remove(&session_id);
                                        let _ = wr_tx.send(Frame::ClipboardSyncState {
                                            session_id,
                                            enabled: false,
                                            message: e,
                                        }).await;
                                        continue;
                                    }
                                    Err(e) => {
                                        clipboard_sessions.lock().unwrap().remove(&session_id);
                                        let _ = wr_tx.send(Frame::ClipboardSyncState {
                                            session_id,
                                            enabled: false,
                                            message: format!("clipboard baseline task failed: {}", e),
                                        }).await;
                                        continue;
                                    }
                                }
                            }
                            tracing::info!("clipboard sync session {} enabled", session_id);
                            let _ = wr_tx.send(Frame::ClipboardSyncState {
                                session_id,
                                enabled: true,
                                message: "clipboard sync on".to_string(),
                            }).await;
                        } else {
                            let now_empty = {
                                let mut set = clipboard_sessions.lock().unwrap();
                                set.remove(&session_id);
                                set.is_empty()
                            };
                            tracing::info!("clipboard sync session {} disabled", session_id);
                            if now_empty {
                                clipboard_engine.lock().unwrap().disable();
                                if let Some(mut watcher) = clipboard_watcher.take() {
                                    watcher.stop();
                                }
                            }
                        }
                    }
                    Some(Some(Frame::ClipboardSet { session_id, data })) => {
                        if !clipboard_sessions.lock().unwrap().contains(&session_id) {
                            tracing::info!(
                                "clipboard text for unknown/disabled session {}; ignored",
                                session_id
                            );
                            continue;
                        }
                        let engine = clipboard_engine.clone();
                        let backend = clipboard_backend.clone();
                        let outcome = tokio::task::spawn_blocking(move || {
                            apply_remote(&engine, backend.as_ref(), &data)
                        }).await;
                        let notice = match outcome {
                            Ok(Ok(RemoteOutcome::TooLarge { len })) => Some(
                                crate::clipboard::ClipboardError::TooLarge { len }.to_string(),
                            ),
                            Ok(Ok(RemoteOutcome::InvalidUtf8)) => Some(
                                crate::clipboard::ClipboardError::InvalidUtf8.to_string(),
                            ),
                            Ok(Err(e)) => Some(e),
                            Err(e) => Some(format!("clipboard write task failed: {}", e)),
                            _ => None,
                        };
                        if let Some(message) = notice {
                            tracing::info!("clipboard session {}: {}", session_id, message);
                            let _ = wr_tx.send(Frame::ClipboardSyncState {
                                session_id,
                                enabled: true,
                                message,
                            }).await;
                        }
                    }
                    Some(Some(other)) => {
                        tracing::info!("desktop helper got unexpected frame: {:?}", other);
                    }
                    Some(None) | None => break, // parent closed stdin
                }
            }
            frame = out_rx.recv() => {
                let Some(frame) = frame else { break };
                if let Frame::DesktopFrame { session_id, .. } = frame {
                    // Latest-frame policy towards the parent. A
                    // dropped diff frame may be the base of the
                    // next delta (the encoder already committed
                    // it), so the next frame must be a keyframe.
                    if wr_tx.try_send(frame).is_err() {
                        if let Some(s) = sessions.get(&session_id) {
                            s.keyframe.store(true, Ordering::SeqCst);
                        }
                    }
                    continue;
                }
                if matches!(frame, Frame::DesktopCursor { .. }) {
                    // Droppable: the next move supersedes it.
                    let _ = wr_tx.try_send(frame);
                    continue;
                }
                if let Frame::DesktopStop { session_id } = frame {
                    sessions.remove(&session_id);
                }
                if wr_tx.send(frame).await.is_err() {
                    break;
                }
            }
        }
    }
    for (_, s) in sessions.drain() {
        let _ = s.stop_tx.send(());
    }
    clipboard_engine.lock().unwrap().disable();
    if let Some(mut watcher) = clipboard_watcher.take() {
        watcher.stop();
    }
    drop(wr_tx);
    let _ = tokio::time::timeout(Duration::from_secs(1), writer).await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32_known_vectors_and_slicing() {
        assert_eq!(crc32(b""), 0);
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
        assert_eq!(
            crc32(b"The quick brown fox jumps over the lazy dog"),
            0x414f_a339
        );
        // Lengths around the 8-byte slicing boundary, checked
        // against a byte-at-a-time reference.
        let mut state = 0x1234_5678u32;
        let mut data = Vec::new();
        for _ in 0..1027 {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            data.push((state >> 24) as u8);
        }
        for len in [0usize, 1, 7, 8, 9, 15, 16, 17, 63, 64, 65, 1027] {
            let mut c = 0xffff_ffffu32;
            for &b in &data[..len] {
                c = CRC_TABLE[((c ^ b as u32) & 0xff) as usize] ^ (c >> 8);
            }
            assert_eq!(crc32(&data[..len]), c ^ 0xffff_ffff, "len {}", len);
        }
    }

    #[test]
    fn desktop_config_clamps_fps_to_60() {
        assert_eq!(DesktopConfig::new(0, 70, DesktopFormat::Diff).fps, 1);
        assert_eq!(DesktopConfig::new(30, 70, DesktopFormat::Diff).fps, 30);
        assert_eq!(DesktopConfig::new(60, 70, DesktopFormat::Diff).fps, 60);
        assert_eq!(DesktopConfig::new(255, 70, DesktopFormat::Diff).fps, 60);
        assert_eq!(
            DesktopConfig::new(30, 70, DesktopFormat::Diff).frame_interval(),
            Duration::from_micros(33_333)
        );
    }

    #[test]
    fn adaptive_steps_down_under_pressure_and_params_shrink() {
        let cfg = DesktopConfig::new(60, 70, DesktopFormat::Diff);
        let mut a = Adaptive::new();
        assert_eq!(a.params(&cfg), (60, 70, 1));
        assert!(a.pressure());
        assert_eq!(a.params(&cfg), (30, 20, 1));
        assert!(a.pressure());
        assert_eq!(a.params(&cfg), (15, 15, 2));
        assert!(a.pressure());
        assert_eq!(a.params(&cfg), (7, 10, 2));
        assert!(!a.pressure(), "level caps at 3");
        assert!(!a.tick(), "no instant recovery after pressure");
        // Low configured caps keep sane floors.
        let low = DesktopConfig::new(5, 70, DesktopFormat::Diff);
        assert_eq!(a.params(&low), (2, 10, 2));
    }

    #[test]
    fn adaptive_fps_never_exceeds_owner_cap() {
        // cfg.fps is min(owner, operator); the rung floors must
        // not push a degraded session above it at any level.
        for cap in [1u8, 2, 3, 4, 5, 9, 30, 60] {
            let cfg = DesktopConfig::new(cap, 70, DesktopFormat::Diff);
            let mut a = Adaptive::new();
            for _ in 0..4 {
                let (fps, _, _) = a.params(&cfg);
                assert!(
                    fps <= cap,
                    "level {} fps {} exceeds owner cap {}",
                    a.level(),
                    fps,
                    cap
                );
                assert!(fps >= 1);
                a.pressure();
            }
        }
        // The concrete regression: owner cap 2, level 1 was 5.
        let cfg = DesktopConfig::new(2, 70, DesktopFormat::Diff);
        let mut a = Adaptive::new();
        assert!(a.pressure());
        assert_eq!(a.params(&cfg).0, 2);
    }

    #[test]
    fn oversize_frame_triggers_adaptive_pressure() {
        let cfg = DesktopConfig::new(30, 70, DesktopFormat::Png);
        let mut adaptive = Adaptive::new();
        let mut pacer = FramePacer::new(cfg.frame_interval());
        let mut encoder = FrameEncoder::new(cfg);
        let view = Arc::new(Mutex::new(SessionView::new()));
        let mut scale = 1u8;
        let mut keyframe = false;
        // A frame that fits: no pressure, no state change.
        assert!(!note_encoded_frame_size(
            &mut adaptive,
            &cfg,
            &mut pacer,
            &mut encoder,
            &view,
            7,
            crate::protocol::MAX_FRAME_SIZE,
            &mut scale,
            &mut keyframe,
        ));
        assert_eq!(adaptive.level(), 0);
        assert!(!keyframe);
        // Oversize frames step the level up each time (quality,
        // then half resolution) and force a keyframe, instead
        // of being skipped at full quality forever.
        for want_level in 1..=3u8 {
            assert!(note_encoded_frame_size(
                &mut adaptive,
                &cfg,
                &mut pacer,
                &mut encoder,
                &view,
                7,
                crate::protocol::MAX_FRAME_SIZE + 1,
                &mut scale,
                &mut keyframe,
            ));
            assert_eq!(adaptive.level(), want_level);
            assert!(keyframe, "oversize forces next keyframe");
            keyframe = false;
        }
        assert_eq!(scale, 2, "top rungs run at half resolution");
        assert_eq!(view.lock().unwrap().scale, 2);
        // At the top rung it still reports oversize + keyframe.
        assert!(note_encoded_frame_size(
            &mut adaptive,
            &cfg,
            &mut pacer,
            &mut encoder,
            &view,
            7,
            crate::protocol::MAX_FRAME_SIZE + 1,
            &mut scale,
            &mut keyframe,
        ));
        assert_eq!(adaptive.level(), 3);
        assert!(keyframe);
    }

    #[test]
    fn downscale_half_box_averages() {
        // 4x2: left block all 40, right block 0/100/200/255 mix.
        let mut rgb = vec![40u8; 4 * 2 * 3];
        rgb[6] = 0;
        rgb[9] = 100;
        rgb[18] = 200;
        rgb[21] = 255;
        let (out, w, h) = downscale_half(&rgb, 4, 2);
        assert_eq!((w, h), (2, 1));
        assert_eq!(out[0], 40);
        assert_eq!(out[3], 138); // (0+100+200+255)/4
                                 // Odd edges drop the last row/column.
        let (_, w, h) = downscale_half(&[0u8; 5 * 3 * 3], 5, 3);
        assert_eq!((w, h), (2, 1));
    }

    #[test]
    fn frame_pacer_first_frame_immediate_and_no_burst() {
        let (_tx, rx) = std::sync::mpsc::channel::<()>();
        let mut pacer = FramePacer::new(Duration::from_millis(50));
        let start = std::time::Instant::now();
        assert!(pacer.wait(&rx), "first frame must not wait");
        assert!(start.elapsed() < Duration::from_millis(25));
        // Simulate work overrunning two intervals: the next wait
        // returns at once (one frame), and the one after waits a
        // full interval again instead of bursting catch-ups.
        std::thread::sleep(Duration::from_millis(130));
        let start = std::time::Instant::now();
        assert!(pacer.wait(&rx));
        assert!(
            start.elapsed() < Duration::from_millis(25),
            "overrun frame immediate"
        );
        let start = std::time::Instant::now();
        assert!(pacer.wait(&rx));
        assert!(
            start.elapsed() >= Duration::from_millis(40),
            "no catch-up burst: waited {:?}",
            start.elapsed()
        );
        // Stop fires during the wait.
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        let mut pacer = FramePacer::new(Duration::from_secs(60));
        assert!(pacer.wait(&rx));
        tx.send(()).unwrap();
        assert!(!pacer.wait(&rx), "stop must end the wait");
    }

    #[test]
    fn png_encoder_produces_a_readable_png() {
        // 2x1 image: red, green. Check the fixed structure by hand:
        // signature, IHDR chunk, one IDAT, IEND; and that the zlib
        // stream decompresses to the two scanlines.
        let rgb = [255u8, 0, 0, 0, 255, 0];
        let png = encode_png(2, 1, &rgb);
        assert_eq!(&png[0..8], &[137, 80, 78, 71, 13, 10, 26, 10]);
        assert_eq!(&png[12..16], b"IHDR");
        let n = png.len();
        assert_eq!(&png[n - 12..n - 8], &[0, 0, 0, 0]);
        assert_eq!(&png[n - 8..n - 4], b"IEND");
        let mut pos = 8;
        let mut idat: Vec<u8> = Vec::new();
        while pos + 8 <= n {
            let len =
                u32::from_be_bytes([png[pos], png[pos + 1], png[pos + 2], png[pos + 3]]) as usize;
            let name = &png[pos + 4..pos + 8];
            let data = &png[pos + 8..pos + 8 + len];
            if name == b"IDAT" {
                idat.extend_from_slice(data);
            }
            pos += 12 + len;
        }
        assert_eq!(&idat[0..2], &[0x78, 0x01]);
        assert_eq!(idat[2], 1); // BFINAL=1, BTYPE=00
        let block_len = u16::from_le_bytes([idat[3], idat[4]]) as usize;
        let block_nlen = u16::from_le_bytes([idat[5], idat[6]]);
        assert_eq!(block_nlen, !block_len as u16);
        let raw = &idat[7..7 + block_len];
        assert_eq!(raw, &[0, 255, 0, 0, 0, 255, 0]);
        let adler = u32::from_be_bytes([
            idat[7 + block_len],
            idat[8 + block_len],
            idat[9 + block_len],
            idat[10 + block_len],
        ]);
        assert_eq!(adler, adler32(raw));
    }

    #[test]
    fn png_encoder_handles_multi_block_images() {
        // 300x100 RGB: raw scanlines = 100 * 901 = 90100 bytes,
        // which needs two stored blocks. Verify total length and
        // that both block headers are well formed.
        let rgb = vec![7u8; 300 * 100 * 3];
        let png = encode_png(300, 100, &rgb);
        // Walk chunks to find IDAT.
        let mut pos = 8;
        let mut idat_len = 0usize;
        while pos + 8 <= png.len() {
            let len =
                u32::from_be_bytes([png[pos], png[pos + 1], png[pos + 2], png[pos + 3]]) as usize;
            if &png[pos + 4..pos + 8] == b"IDAT" {
                idat_len = len;
                let idat = &png[pos + 8..pos + 8 + len];
                // First block: not final, 65535 bytes.
                assert_eq!(idat[2], 0);
                assert_eq!(u16::from_le_bytes([idat[3], idat[4]]), 65535);
                // Second block header right after the first block.
                let second = 2 + 5 + 65535;
                assert_eq!(idat[second], 1);
                let rest = 90100 - 65535;
                assert_eq!(
                    u16::from_le_bytes([idat[second + 1], idat[second + 2]]) as usize,
                    rest
                );
            }
            pos += 12 + len;
        }
        assert_eq!(idat_len, 2 + 90100 + 2 * 5 + 4);
    }

    #[test]
    fn jpeg_encoder_produces_a_jpeg() {
        let rgb = vec![128u8; 8 * 8 * 3];
        let jpg = encode_frame(DesktopFormat::Jpeg, 70, 8, 8, &rgb).expect("encode");
        assert_eq!(&jpg[0..2], &[0xff, 0xd8]);
        assert_eq!(&jpg[jpg.len() - 2..], &[0xff, 0xd9]);
        let jpg90 = encode_frame(DesktopFormat::Jpeg, 90, 8, 8, &rgb).expect("encode");
        assert_eq!(&jpg90[0..2], &[0xff, 0xd8]);
        assert_eq!(&jpg90[jpg90.len() - 2..], &[0xff, 0xd9]);
        assert!(!jpg90.is_empty());
    }

    #[test]
    fn encode_frame_rejects_wrong_buffer_size() {
        assert!(encode_frame(DesktopFormat::Png, 70, 4, 4, &[0u8; 10]).is_err());
        assert!(encode_frame(DesktopFormat::Jpeg, 70, 4, 4, &[0u8; 100]).is_err());
    }

    #[test]
    fn keyspec_parsing() {
        assert_eq!(parse_keyspec("Return"), Some(0xff0d));
        assert_eq!(parse_keyspec("Escape"), Some(0xff1b));
        assert_eq!(parse_keyspec("F1"), Some(0xffbe));
        assert_eq!(parse_keyspec("a"), Some(0x61));
        assert_eq!(parse_keyspec("0xff0d"), Some(0xff0d));
        assert_eq!(parse_keyspec("65293"), Some(65293));
        assert_eq!(parse_keyspec("NoSuchKey"), None);
        assert_eq!(parse_keyspec(""), None);
    }

    #[test]
    fn input_validation_rejects_out_of_range() {
        assert!(handle_input(None, 0, 10, 10, 0, 0).is_err());
        assert!(handle_input(Some((800, 600)), 0, 800, 100, 0, 0).is_err());
        assert!(handle_input(Some((800, 600)), 1, 100, 600, 1, 1).is_err());
        assert!(handle_input(Some((800, 600)), 1, 10, 10, 9, 1).is_err());
        assert!(handle_input(Some((800, 600)), 9, 10, 10, 0, 0).is_err());
        assert!(handle_input(Some((800, 600)), 2, 0, 0, 0xff0d, 2).is_err());
        // Wheel buttons 4/5 validate (injection itself needs a
        // display, so only validate_input is exercised here).
        assert!(validate_input(Some((800, 600)), 1, 10, 10, 4, 1).is_ok());
        assert!(validate_input(Some((800, 600)), 1, 10, 10, 5, 1).is_ok());
        assert!(validate_input(Some((800, 600)), 1, 10, 10, 6, 1).is_err());
    }

    #[test]
    fn format_negotiation_matrix() {
        use DesktopFormat::*;
        // Diff only when both ends selected it.
        assert_eq!(negotiate_format(2, Diff), Diff);
        // Operator asks diff, owner chose a full-frame format:
        // owner's format wins (full-frame fallback).
        assert_eq!(negotiate_format(2, Jpeg), Jpeg);
        assert_eq!(negotiate_format(2, Png), Png);
        // Older operator (PNG/JPEG request): that format, even
        // when the owner prefers diff.
        assert_eq!(negotiate_format(0, Diff), Png);
        assert_eq!(negotiate_format(1, Diff), Jpeg);
        assert_eq!(negotiate_format(0, Jpeg), Png);
        assert_eq!(negotiate_format(1, Png), Jpeg);
        // Unknown format byte: owner's format.
        assert_eq!(negotiate_format(9, Diff), Diff);
        assert_eq!(negotiate_format(9, Jpeg), Jpeg);
        // Parse / names round-trip.
        assert_eq!(DesktopFormat::parse("diff"), Some(Diff));
        assert_eq!(DesktopFormat::parse("DIFF"), Some(Diff));
        assert_eq!(Diff.as_str(), "diff");
        assert_eq!(Diff.extension(), "png");
        assert_eq!(DesktopFormat::from_u8(2), Some(Diff));
    }

    fn two_monitors() -> Vec<MonitorInfo> {
        // Primary 1920x1080 at the origin, second 1280x1024 to
        // its left and lower (negative x, as Windows reports).
        vec![
            MonitorInfo {
                index: 0,
                name: "DP-1".to_string(),
                x: 0,
                y: 0,
                width: 1920,
                height: 1080,
                primary: true,
            },
            MonitorInfo {
                index: 1,
                name: "HDMI-1".to_string(),
                x: -1280,
                y: 120,
                width: 1280,
                height: 1024,
                primary: false,
            },
        ]
    }

    #[test]
    fn monitor_selection_wire_and_parse() {
        assert_eq!(MonitorSelection::All.to_wire(), MONITOR_ALL);
        assert_eq!(MonitorSelection::Single(1).to_wire(), 1);
        assert_eq!(
            MonitorSelection::from_wire(MONITOR_ALL),
            MonitorSelection::All
        );
        assert_eq!(MonitorSelection::from_wire(0), MonitorSelection::Single(0));
        assert_eq!(MonitorSelection::parse("all"), Some(MonitorSelection::All));
        assert_eq!(
            MonitorSelection::parse(" ALL "),
            Some(MonitorSelection::All)
        );
        assert_eq!(
            MonitorSelection::parse("1"),
            Some(MonitorSelection::Single(1))
        );
        assert_eq!(MonitorSelection::parse("255"), None);
        assert_eq!(MonitorSelection::parse("left"), None);
        assert_eq!(MonitorSelection::parse(""), None);
    }

    #[test]
    fn view_geometry_all_stitches_bounding_box() {
        let monitors = two_monitors();
        let all = view_geometry(&monitors, MonitorSelection::All).unwrap();
        assert_eq!(
            all,
            ViewGeometry {
                origin_x: -1280,
                origin_y: 0,
                width: 3200,
                height: 1144,
            }
        );
        let single = view_geometry(&monitors, MonitorSelection::Single(1)).unwrap();
        assert_eq!(
            single,
            ViewGeometry {
                origin_x: -1280,
                origin_y: 120,
                width: 1280,
                height: 1024,
            }
        );
        // Single display: all == that display (historical view).
        let one = fallback_monitors(1920, 1080);
        assert_eq!(
            view_geometry(&one, MonitorSelection::All).unwrap(),
            view_geometry(&one, MonitorSelection::Single(0)).unwrap()
        );
        // Errors, not panics: none attached, unknown index.
        assert!(view_geometry(&[], MonitorSelection::All).is_err());
        assert!(view_geometry(&monitors, MonitorSelection::Single(7)).is_err());
    }

    #[test]
    fn input_coords_map_by_canvas_origin() {
        let monitors = two_monitors();
        let single = view_geometry(&monitors, MonitorSelection::Single(1)).unwrap();
        // Canvas (10, 10) on the left display is virtual
        // (-1270, 130); the last canvas pixel is (-1, 1143).
        assert_eq!(map_input_coords(&single, 10, 10).unwrap(), (-1270, 130));
        assert_eq!(map_input_coords(&single, 1279, 1023).unwrap(), (-1, 1143));
        let all = view_geometry(&monitors, MonitorSelection::All).unwrap();
        // The primary's top-left sits at canvas (1280, 0).
        assert_eq!(map_input_coords(&all, 1280, 0).unwrap(), (0, 0));
        assert_eq!(map_input_coords(&all, 0, 0).unwrap(), (-1280, 0));
        // Out of canvas: rejected, never clamped.
        assert!(map_input_coords(&single, 1280, 0).is_err());
        assert!(map_input_coords(&single, 0, 1024).is_err());
    }

    #[test]
    fn normalize_monitors_cleans_platform_list() {
        let raw = vec![
            MonitorInfo {
                index: 0,
                name: "A\u{7}B".to_string(),
                x: 0,
                y: 0,
                width: 800,
                height: 600,
                primary: false,
            },
            // Zero-size and duplicate-index entries are dropped.
            MonitorInfo {
                index: 1,
                name: "ghost".to_string(),
                x: 0,
                y: 0,
                width: 0,
                height: 600,
                primary: true,
            },
            MonitorInfo {
                index: 0,
                name: "dupe".to_string(),
                x: 800,
                y: 0,
                width: 800,
                height: 600,
                primary: true,
            },
            MonitorInfo {
                index: 2,
                name: "C".to_string(),
                x: 800,
                y: 0,
                width: 800,
                height: 600,
                primary: true,
            },
            MonitorInfo {
                index: 3,
                name: "D".to_string(),
                x: 1600,
                y: 0,
                width: 800,
                height: 600,
                primary: true,
            },
        ];
        let out = normalize_monitors(raw);
        assert_eq!(out.len(), 3);
        assert_eq!(out[0].name, "AB"); // control char stripped
                                       // Exactly one primary: the first flagged survivor.
        assert_eq!(out.iter().filter(|m| m.primary).count(), 1);
        assert!(out[1].primary);
        // No primary flagged at all: first display becomes it.
        let out = normalize_monitors(vec![MonitorInfo {
            index: 0,
            name: String::new(),
            x: 0,
            y: 0,
            width: 10,
            height: 10,
            primary: false,
        }]);
        assert!(out[0].primary);
        assert!(normalize_monitors(Vec::new()).is_empty());
    }

    #[test]
    fn session_view_select_and_fallback() {
        let mut view = SessionView::new();
        assert_eq!(view.selection, MonitorSelection::All);
        let (g, fell_back) = view.refresh(two_monitors()).unwrap();
        assert!(!fell_back);
        assert_eq!((g.width, g.height), (3200, 1144));
        // Switch to the second display, then it disappears: the
        // session falls back to all instead of dying.
        let g = view.select(MonitorSelection::Single(1)).unwrap();
        assert_eq!((g.width, g.height), (1280, 1024));
        let (g, fell_back) = view.refresh(fallback_monitors(1920, 1080)).unwrap();
        assert!(fell_back);
        assert_eq!(view.selection, MonitorSelection::All);
        assert_eq!((g.width, g.height), (1920, 1080));
        // A bad selection errors and keeps the old one.
        assert!(view.select(MonitorSelection::Single(9)).is_err());
        assert_eq!(view.selection, MonitorSelection::All);
        // Empty refresh (transient enumeration failure) keeps the
        // last layout.
        let (g, fell_back) = view.refresh(Vec::new()).unwrap();
        assert!(!fell_back);
        assert_eq!((g.width, g.height), (1920, 1080));
        // No displays at all: explicit error.
        let mut view = SessionView::new();
        assert!(view.refresh(Vec::new()).is_err());
    }

    #[test]
    fn absolute_coord_spans_virtual_desktop() {
        // Virtual desktop from -1280, width 3200: the left edge
        // maps to 0, the primary's origin (0) partway across, the
        // right edge to 65535.
        assert_eq!(absolute_coord(-1280, -1280, 3200), 0);
        assert_eq!(absolute_coord(1919, -1280, 3200), 65535);
        let mid = absolute_coord(0, -1280, 3200);
        assert!((26000..26500).contains(&mid), "mid {}", mid);
        // Single primary display: corners map to the extremes.
        assert_eq!(absolute_coord(0, 0, 1920), 0);
        assert_eq!(absolute_coord(1919, 0, 1920), 65535);
        // Out-of-range clamps into the range SendInput accepts.
        assert_eq!(absolute_coord(-5000, -1280, 3200), 0);
        assert_eq!(absolute_coord(99999, -1280, 3200), 65535);
    }

    #[test]
    fn diff_keyframe_on_canvas_switch() {
        // The capture loops force a keyframe when the canvas
        // changes; the encoder must also keyframe by itself when
        // the size changes, and a same-size switch to another
        // display relies on the forced flag. Payload byte 1 is
        // the diff flags (bit 0 = keyframe; see diff.rs).
        let cfg = DesktopConfig::new(5, 70, DesktopFormat::Diff);
        let mut enc = FrameEncoder::new(cfg);
        let rgb_a = vec![10u8; 64 * 48 * 3];
        let (payload, commit) = enc.encode(0, 64, 48, &rgb_a, false).unwrap();
        assert_eq!(payload[1] & 1, 1, "first frame is a keyframe");
        enc.commit(commit, rgb_a.clone());
        // Unchanged frame: a delta.
        let (payload, commit) = enc.encode(1, 64, 48, &rgb_a, false).unwrap();
        assert_eq!(payload[1] & 1, 0, "unchanged frame is a delta");
        enc.commit(commit, rgb_a.clone());
        // Same size, forced (display switch): keyframe again.
        let (payload, commit) = enc.encode(2, 64, 48, &rgb_a, true).unwrap();
        assert_eq!(payload[1] & 1, 1, "forced switch frame is a keyframe");
        enc.commit(commit, rgb_a);
        // Different size (single display): keyframe even unforced.
        let rgb_b = vec![20u8; 32 * 48 * 3];
        let (payload, _commit) = enc.encode(3, 32, 48, &rgb_b, false).unwrap();
        assert_eq!(payload[1] & 1, 1, "resized canvas is a keyframe");
    }

    #[test]
    fn input_queue_drops_moves_when_full() {
        let q = InputQueue::new();
        let mv = InputEvent {
            kind: 0,
            x: 1,
            y: 1,
            key: 0,
            pressed: 0,
        };
        for _ in 0..INPUT_QUEUE_CAP {
            assert!(q.push(mv));
        }
        // Full of moves: another move is dropped...
        assert!(!q.push(mv));
        // ...but a button event evicts the oldest move.
        let click = InputEvent {
            kind: 1,
            x: 2,
            y: 2,
            key: 1,
            pressed: 1,
        };
        assert!(q.push(click));
        // Fill the rest with keys; then a key has nothing to evict.
        let key = InputEvent {
            kind: 2,
            x: 0,
            y: 0,
            key: 0x61,
            pressed: 1,
        };
        // Evict remaining moves one by one.
        for _ in 0..INPUT_QUEUE_CAP {
            let _ = q.push(key);
        }
        assert!(!q.push(key));
    }

    #[tokio::test]
    async fn old_helper_reader_cleanup_spares_new_helper() {
        // Generation 1 was killed and generation 2 already
        // spawned with its own session/clipboard/monitor state
        // when generation 1's reader finally sees EOF. Its
        // cleanup must end only generation-1 state and leave
        // the new helper handle (and its sessions) alone.
        let (sink, _writer) = crate::sink::spawn_writer(tokio::io::sink());
        let (cmd_tx, _cmd_rx) = mpsc::channel::<Frame>(1);
        let entry = |helper_generation: u64| SessionEntry {
            sink: sink.clone(),
            generation: helper_generation,
            helper_generation,
            size: Arc::new(Mutex::new(None)),
            queue: Arc::new(InputQueue::new()),
            forwarder: tokio::spawn(async {}).abort_handle(),
            acked: true,
            stopping_since: None,
            last_keyframe_request: None,
        };
        let mut inner = ServiceInner {
            sessions: HashMap::from([(1, entry(1)), (2, entry(2))]),
            helper: Some(HelperHandle {
                generation: 2,
                cmd_tx,
                child: Arc::new(Mutex::new(None)),
            }),
            next_helper_generation: 3,
            closing: false,
            clipboard_sessions: HashMap::from([
                (1, (1, sink.clone())),
                (2, (2, sink.clone())),
                (3, (0, sink.clone())),
            ]),
            monitor_requests: HashMap::from([(1, (1, sink.clone())), (2, (2, sink.clone()))]),
        };
        let (closing, ended, clipboard_ended, monitor_ended) =
            take_helper_generation(&mut inner, 1);
        assert!(!closing);
        assert_eq!(ended.len(), 1);
        assert_eq!(ended[0].0, 1);
        assert_eq!(clipboard_ended.len(), 1);
        assert_eq!(monitor_ended.len(), 1);
        // New helper and its state survive; in-process
        // clipboard (generation 0) survives too.
        assert_eq!(inner.helper.as_ref().map(|h| h.generation), Some(2));
        assert!(inner.sessions.contains_key(&2));
        assert!(inner.clipboard_sessions.contains_key(&2));
        assert!(inner.clipboard_sessions.contains_key(&3));
        assert!(inner.monitor_requests.contains_key(&2));
        // The current generation's own cleanup does clear it.
        let (_, ended, _, _) = take_helper_generation(&mut inner, 2);
        assert_eq!(ended.len(), 1);
        assert!(inner.helper.is_none());
        assert!(inner.sessions.is_empty());
    }
}
