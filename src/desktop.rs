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
//! Design notes for a future Android client (or any new platform):
//!
//! * The wire format is fixed in `protocol.rs` (frame range 0x30-0x3F)
//!   and documented there field by field; a new platform only has to
//!   implement the three platform hooks in this file (`open_capture`,
//!   `grab_frame`, `inject_input`) and reuse everything else.
//! * Frames are always full frames: RGB24 pixels, encoded as PNG
//!   (format 0, lossless) or JPEG (format 1, `quality` 1-100). No
//!   diffing in this phase; the operator's viewer just shows the
//!   newest frame it has.
//! * Input coordinates are absolute screen pixels in the captured
//!   frame's coordinate space, origin top-left. The client validates
//!   every event against the screen size it last captured and drops
//!   out-of-range input instead of clamping it (clamping would move
//!   the pointer somewhere the operator did not ask for).
//! * The `key` field of a key event is platform-flavoured on purpose:
//!   an X11 keysym on Linux, a Windows virtual-key code on Windows.
//!   The operator's `--input key:...` parser (see `parse_keyspec`)
//!   produces keysyms; the Windows side maps the common ones to
//!   virtual-key codes, and drops the rest with a log line.

use crate::protocol::Frame;
use std::time::Duration;
use tokio::sync::mpsc;

/// Image format of a DesktopFrame, as carried in the frame's `format`
/// byte: 0 = PNG, 1 = JPEG.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DesktopFormat {
    Png = 0,
    Jpeg = 1,
}

impl DesktopFormat {
    pub fn from_u8(v: u8) -> Option<DesktopFormat> {
        match v {
            0 => Some(DesktopFormat::Png),
            1 => Some(DesktopFormat::Jpeg),
            _ => None,
        }
    }

    /// Parse "png" / "jpeg" / "jpg" (case-insensitive).
    pub fn parse(s: &str) -> Option<DesktopFormat> {
        match s.to_ascii_lowercase().as_str() {
            "png" => Some(DesktopFormat::Png),
            "jpeg" | "jpg" => Some(DesktopFormat::Jpeg),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            DesktopFormat::Png => "png",
            DesktopFormat::Jpeg => "jpeg",
        }
    }

    /// File extension for a saved frame.
    pub fn extension(&self) -> &'static str {
        match self {
            DesktopFormat::Png => "png",
            DesktopFormat::Jpeg => "jpg",
        }
    }
}

/// Settings for one desktop session. `fps` and `quality` are clamped
/// into their sane ranges; the client never trusts the operator's
/// numbers blindly.
#[derive(Debug, Clone, Copy)]
pub struct DesktopConfig {
    /// Frames per second to capture (1-30, default 5).
    pub fps: u8,
    /// JPEG quality 1-100 (default 70). Ignored for PNG.
    pub quality: u8,
    pub format: DesktopFormat,
}

impl DesktopConfig {
    pub fn new(fps: u8, quality: u8, format: DesktopFormat) -> DesktopConfig {
        DesktopConfig {
            fps: fps.clamp(1, 30),
            quality: quality.clamp(1, 100),
            format,
        }
    }

    /// How long to wait between capture starts.
    pub fn frame_interval(&self) -> Duration {
        Duration::from_millis(1000 / self.fps.max(1) as u64)
    }
}

/// Encode one RGB24 frame (row-major, top row first, 3 bytes per
/// pixel) in the requested format.
pub fn encode_frame(
    format: DesktopFormat,
    quality: u8,
    width: u16,
    height: u16,
    rgb: &[u8],
) -> Result<Vec<u8>, String> {
    match format {
        DesktopFormat::Png => Ok(encode_png(width, height, rgb)),
        DesktopFormat::Jpeg => encode_jpeg(quality, width, height, rgb),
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
// are bigger than a compressed PNG, but the code is ~80 lines, has no
// failure modes, and is fast. At the default JPEG format this path is
// only used when the operator explicitly asks for PNG.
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

fn crc32(data: &[u8]) -> u32 {
    let mut c: u32 = 0xffff_ffff;
    for &b in data {
        c = CRC_TABLE[((c ^ b as u32) & 0xff) as usize] ^ (c >> 8);
    }
    c ^ 0xffff_ffff
}

fn adler32(data: &[u8]) -> u32 {
    let mut a: u32 = 1;
    let mut b: u32 = 0;
    for &x in data {
        a = (a + x as u32) % 65521;
        b = (b + a) % 65521;
    }
    (b << 16) | a
}

fn png_chunk(out: &mut Vec<u8>, name: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(name);
    out.extend_from_slice(data);
    let mut crc_data = Vec::with_capacity(4 + data.len());
    crc_data.extend_from_slice(name);
    crc_data.extend_from_slice(data);
    out.extend_from_slice(&crc32(&crc_data).to_be_bytes());
}

/// Encode RGB24 pixels as a PNG (8-bit, colour type 2, no interlace).
/// `rgb` must hold exactly `width * height * 3` bytes.
pub fn encode_png(width: u16, height: u16, rgb: &[u8]) -> Vec<u8> {
    let w = width as usize;
    let h = height as usize;
    debug_assert_eq!(rgb.len(), w * h * 3);

    let mut out = Vec::new();
    // Signature.
    out.extend_from_slice(&[137, 80, 78, 71, 13, 10, 26, 10]);
    // IHDR: width, height, bit depth 8, colour type 2 (RGB),
    // compression 0, filter 0, interlace 0.
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&(w as u32).to_be_bytes());
    ihdr.extend_from_slice(&(h as u32).to_be_bytes());
    ihdr.extend_from_slice(&[8, 2, 0, 0, 0]);
    png_chunk(&mut out, b"IHDR", &ihdr);

    // IDAT: a zlib stream of stored DEFLATE blocks. Each scanline is
    // one filter byte (0 = none) followed by the raw RGB bytes.
    let stride = w * 3;
    let mut raw = Vec::with_capacity(h * (stride + 1));
    for y in 0..h {
        raw.push(0u8);
        raw.extend_from_slice(&rgb[y * stride..(y + 1) * stride]);
    }
    let mut z = Vec::with_capacity(raw.len() + raw.len() / 65535 * 5 + 6);
    z.extend_from_slice(&[0x78, 0x01]); // zlib header, no compression
    let mut off = 0;
    while off < raw.len() {
        let n = (raw.len() - off).min(65535);
        let last = off + n >= raw.len();
        z.push(if last { 1 } else { 0 }); // BFINAL, BTYPE=00 (stored)
        z.extend_from_slice(&(n as u16).to_le_bytes());
        z.extend_from_slice(&(!(n as u16)).to_le_bytes());
        z.extend_from_slice(&raw[off..off + n]);
        off += n;
    }
    if raw.is_empty() {
        // Degenerate 0-height image: one empty final stored block.
        z.extend_from_slice(&[1, 0, 0, 0xff, 0xff]);
    }
    z.extend_from_slice(&adler32(&raw).to_be_bytes());
    png_chunk(&mut out, b"IDAT", &z);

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
        _ => None,
    }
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
// ---------------------------------------------------------------------------

#[cfg(target_os = "linux")]
mod platform {
    use super::DesktopConfig;
    use crate::protocol::Frame;
    use std::os::raw::{c_char, c_int, c_uchar, c_uint, c_ulong, c_void};
    use std::ptr;
    use std::sync::mpsc::Receiver;
    use tokio::sync::mpsc::UnboundedSender;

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

    #[link(name = "X11")]
    extern "C" {
        fn XInitThreads() -> c_int;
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
        fn XKeysymToKeycode(display: *mut Display, keysym: KeySym) -> c_uchar;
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

    /// Xlib is not thread-safe unless XInitThreads was called first,
    /// and this process opens displays from several threads at once
    /// (one capture loop per desktop session, plus input injection).
    /// Call once, before any other Xlib call.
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
    /// module runs with the lock held; the lock is never held
    /// across a frame encode or a network send, only across the
    /// individual X call batches, so capture (a few ms per frame)
    /// and input (sub-ms per event) never starve each other.
    static INIT_THREADS: std::sync::Once = std::sync::Once::new();

    fn ensure_threads_init() {
        INIT_THREADS.call_once(|| unsafe {
            XInitThreads();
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
    fn x_lock() -> std::sync::MutexGuard<'static, ()> {
        X_LOCK.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// One display connection shared by every input injection,
    /// opened lazily under `X_LOCK` and never closed: opening +
    /// closing a display per input event is the churn that crashed
    /// the process. The connection is stored as a plain address
    /// (`usize`, not a raw pointer) so the static stays `Sync`; the
    /// address is only ever turned back into a pointer and used
    /// while `X_LOCK` is held, so injection can never run
    /// concurrently with a capture thread's X calls either. The
    /// process exit reclaims the connection; there is nothing to
    /// close it for.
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

    /// Open the display named by $DISPLAY, taking `X_LOCK` for the
    /// open itself. Err(String) when there is no display.
    fn open_display() -> Result<*mut Display, String> {
        let _guard = x_lock();
        open_display_locked()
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

    fn mask_shift(mask: c_ulong) -> u32 {
        if mask == 0 {
            return 0;
        }
        mask.trailing_zeros()
    }

    /// Convert one XGetImage pixel buffer to RGB24. Handles 32-bit
    /// (BGRX/BGRA) and 24-bit (BGR) ZPixmap images, reading the colour
    /// masks instead of assuming a byte order.
    fn image_to_rgb(img: &XImage) -> Vec<u8> {
        let w = img.width as usize;
        let h = img.height as usize;
        let mut rgb = vec![0u8; w * h * 3];
        if w == 0 || h == 0 || img.data.is_null() {
            return rgb;
        }
        let r_shift = mask_shift(img.red_mask);
        let g_shift = mask_shift(img.green_mask);
        let b_shift = mask_shift(img.blue_mask);
        let bytes_per_line = img.bytes_per_line as usize;
        unsafe {
            if img.bits_per_pixel == 32 {
                let data = img.data as *const u8;
                for y in 0..h {
                    for x in 0..w {
                        let px = ptr::read_unaligned(data.add(y * bytes_per_line + x * 4) as *const u32);
                        let o = (y * w + x) * 3;
                        rgb[o] = ((px & img.red_mask as u32) >> r_shift) as u8;
                        rgb[o + 1] = ((px & img.green_mask as u32) >> g_shift) as u8;
                        rgb[o + 2] = ((px & img.blue_mask as u32) >> b_shift) as u8;
                    }
                }
            } else if img.bits_per_pixel == 24 {
                let data = img.data as *const u8;
                for y in 0..h {
                    for x in 0..w {
                        let p = data.add(y * bytes_per_line + x * 3);
                        // 24-bit X images store B, G, R on little-endian.
                        let b = ptr::read(p);
                        let g = ptr::read(p.add(1));
                        let r = ptr::read(p.add(2));
                        let o = (y * w + x) * 3;
                        rgb[o] = r;
                        rgb[o + 1] = g;
                        rgb[o + 2] = b;
                    }
                }
            }
            // Any other depth: leave the frame black; the loop logs it.
        }
        rgb
    }

    /// The capture loop. Runs on a blocking thread: opens the display,
    /// reports the screen size (ack first, so the operator knows the
    /// size before the first frame), then grabs + encodes + sends
    /// frames at the configured rate until the stop channel fires or
    /// the display goes away. Always ends by sending DesktopStop so
    /// the operator exits cleanly instead of hanging.
    pub fn capture_loop(
        tx: UnboundedSender<Frame>,
        session_id: u32,
        cfg: DesktopConfig,
        screen_size: std::sync::Arc<std::sync::Mutex<Option<(u16, u16)>>>,
        stop: Receiver<()>,
    ) {
        let display = match open_display() {
            Ok(d) => d,
            Err(e) => {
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
        };
        // The screen-size queries are X calls too: run them under
        // the lock, in the same batch as the open.
        let (_screen, root, width, height) = {
            let _guard = x_lock();
            let screen = unsafe { XDefaultScreen(display) };
            let root = unsafe { XDefaultRootWindow(display) };
            let width = unsafe { XDisplayWidth(display, screen) };
            let height = unsafe { XDisplayHeight(display, screen) };
            (screen, root, width, height)
        };
        if width <= 0 || height <= 0 {
            let _ = tx.send(Frame::DesktopStartAck {
                session_id,
                ok: false,
                message: "display reports a zero-size screen".to_string(),
                width: 0,
                height: 0,
            });
            {
                let _guard = x_lock();
                unsafe { XCloseDisplay(display) };
            }
            let _ = tx.send(Frame::DesktopStop { session_id });
            return;
        }
        {
            let mut size = screen_size.lock().unwrap();
            *size = Some((width as u16, height as u16));
        }
        let _ = tx.send(Frame::DesktopStartAck {
            session_id,
            ok: true,
            message: "sharing".to_string(),
            width: width as u32,
            height: height as u32,
        });
        tracing::info!(
            "desktop session {} started: screen {}x{}, {} fps, {} quality, format {}",
            session_id,
            width,
            height,
            cfg.fps,
            cfg.quality,
            cfg.format.as_str()
        );

        let interval = cfg.frame_interval();
        let mut seq: u32 = 0;
        loop {
            // Wait for the next tick, or stop early.
            match stop.recv_timeout(interval) {
                Ok(()) | Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            }
            let img = {
                let _guard = x_lock();
                unsafe {
                    XGetImage(
                        display,
                        root,
                        0,
                        0,
                        width as c_uint,
                        height as c_uint,
                        ALL_PLANES,
                        Z_PIXMAP,
                    )
                }
            };
            if img.is_null() {
                tracing::info!("desktop session {}: XGetImage failed; stopping", session_id);
                break;
            }
            // Convert + destroy under the same lock hold: the pixels
            // live in Xlib-allocated memory until XDestroyImage frees
            // them, so no other thread may be inside Xlib meanwhile.
            // Encoding (pure Rust) happens after the lock is dropped.
            let (w, h, bpp, rgb) = {
                let _guard = x_lock();
                let (w, h, bpp) =
                    unsafe { ((*img).width, (*img).height, (*img).bits_per_pixel) };
                let rgb = image_to_rgb(unsafe { &*img });
                unsafe { XDestroyImage(img) };
                (w, h, bpp, rgb)
            };
            if bpp != 24 && bpp != 32 {
                tracing::info!(
                    "desktop session {}: unsupported pixel depth {}bpp; skipping frame",
                    session_id,
                    bpp
                );
                continue;
            }
            let encoded = match super::encode_frame(cfg.format, cfg.quality, w as u16, h as u16, &rgb) {
                Ok(b) => b,
                Err(e) => {
                    tracing::info!("desktop session {}: encode failed: {}; stopping", session_id, e);
                    break;
                }
            };
            if encoded.len() > crate::protocol::MAX_FRAME_SIZE {
                // A full PNG of a large screen can pass the 16 MiB
                // frame cap; skip it rather than breaking the channel.
                tracing::info!(
                    "desktop session {}: frame {} too large ({} bytes); skipped",
                    session_id,
                    seq,
                    encoded.len()
                );
                seq = seq.wrapping_add(1);
                continue;
            }
            let frame = Frame::DesktopFrame {
                session_id,
                seq,
                width: w as u16,
                height: h as u16,
                format: cfg.format as u8,
                data: encoded,
            };
            seq = seq.wrapping_add(1);
            if tx.send(frame).is_err() {
                break; // Operator / control channel is gone.
            }
        }
        {
            let _guard = x_lock();
            unsafe { XCloseDisplay(display) };
        }
        {
            let mut size = screen_size.lock().unwrap();
            *size = None;
        }
        let _ = tx.send(Frame::DesktopStop { session_id });
        tracing::info!("desktop session {} stopped", session_id);
    }

    /// Inject one validated input event into the local X session via
    /// XTest, so the event is indistinguishable from real hardware
    /// input. Coordinates were already checked against the screen size
    /// by the caller.
    ///
    /// All X calls here run under `X_LOCK`, on the one shared input
    /// display (`input_display()`): an earlier version opened and
    /// closed a fresh display per event, and concurrent opens from
    /// throwaway threads corrupted the heap and killed the process
    /// (see the `INIT_THREADS` comment and TESTING.md). The shared
    /// display is never closed. As a side effect this also fixes the
    /// dropped-keypress flakiness noted in TESTING.md: key down/up
    /// halves can no longer land on different display connections.
    /// (An earlier version used XSendEvent here; it was replaced
    /// because several toolkits — Tk included — silently ignore
    /// synthetic button events. The XSendEvent attempt is
    /// documented in the test record, not kept as a fallback.)
    pub fn inject_input(kind: u8, x: u16, y: u16, key: u32, pressed: u8) -> Result<(), String> {
        // Validate everything that needs no display first, so a bad
        // event never touches X at all.
        match kind {
            0 | 2 => {}
            1 => {
                if !(1..=3).contains(&key) {
                    return Err(format!("unknown mouse button {}", key));
                }
            }
            other => return Err(format!("unknown input kind {}", other)),
        }
        ensure_threads_init();
        let _guard = x_lock();
        let display = input_display()?;
        let screen = unsafe { XDefaultScreen(display) };
        let result = (|| -> Result<(), String> {
            match kind {
                0 => {
                    // Mouse move: fake a pointer motion event.
                    let ok = unsafe {
                        XTestFakeMotionEvent(display, screen, x as c_int, y as c_int, 0)
                    };
                    if ok == 0 {
                        return Err("XTestFakeMotionEvent failed".to_string());
                    }
                    Ok(())
                }
                1 => {
                    // Mouse button: fake a press/release. The server
                    // delivers it to the window under the pointer, as
                    // if the button had really been pressed there.
                    let ok = unsafe {
                        XTestFakeButtonEvent(display, key as c_uint, pressed as c_int, 0)
                    };
                    if ok == 0 {
                        return Err("XTestFakeButtonEvent failed".to_string());
                    }
                    Ok(())
                }
                2 => {
                    // Key: map the keysym to a keycode, then fake a
                    // press/release. The server delivers it to the
                    // window that has the keyboard focus.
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
                // Unreachable: validated above.
                _ => Err(format!("unknown input kind {}", kind)),
            }
        })();
        unsafe {
            XFlush(display);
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
// has NOT been run on Windows yet — see TESTING.md.
// ---------------------------------------------------------------------------

#[cfg(windows)]
mod platform {
    use super::DesktopConfig;
    use crate::protocol::Frame;
    use std::os::raw::{c_int, c_uint, c_void};
    use std::sync::mpsc::Receiver;
    use tokio::sync::mpsc::UnboundedSender;

    type HWND = *mut c_void;
    type HDC = *mut c_void;
    type HBITMAP = *mut c_void;
    type HGDIOBJ = *mut c_void;
    type BOOL = c_int;

    const SM_CXSCREEN: c_int = 0;
    const SM_CYSCREEN: c_int = 1;
    const SRCCOPY: u32 = 0x00cc_0020;
    const DIB_RGB_COLORS: c_uint = 0;
    const BI_RGB: u32 = 0;

    const INPUT_MOUSE: u32 = 0;
    const INPUT_KEYBOARD: u32 = 1;
    const MOUSEEVENTF_MOVE: u32 = 0x0001;
    const MOUSEEVENTF_ABSOLUTE: u32 = 0x8000;
    const MOUSEEVENTF_LEFTDOWN: u32 = 0x0002;
    const MOUSEEVENTF_LEFTUP: u32 = 0x0004;
    const MOUSEEVENTF_RIGHTDOWN: u32 = 0x0008;
    const MOUSEEVENTF_RIGHTUP: u32 = 0x0010;
    const MOUSEEVENTF_MIDDLEDOWN: u32 = 0x0020;
    const MOUSEEVENTF_MIDDLEUP: u32 = 0x0040;
    const KEYEVENTF_KEYUP: u32 = 0x0002;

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

    #[repr(C)]
    struct Input {
        type_: u32,
        _pad: u32,
        u: InputUnion,
    }

    #[link(name = "user32")]
    extern "C" {
        fn GetDC(hwnd: HWND) -> HDC;
        fn ReleaseDC(hwnd: HWND, hdc: HDC) -> c_int;
        fn GetSystemMetrics(n_index: c_int) -> c_int;
        fn SendInput(c_inputs: c_uint, p_inputs: *const Input, cb_size: c_int) -> c_uint;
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

    /// Grab the whole primary screen as RGB24 (top row first).
    fn grab_screen() -> Result<(u16, u16, Vec<u8>), String> {
        unsafe {
            let width = GetSystemMetrics(SM_CXSCREEN);
            let height = GetSystemMetrics(SM_CYSCREEN);
            if width <= 0 || height <= 0 {
                return Err("display reports a zero-size screen".to_string());
            }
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
            let ok = BitBlt(mem_dc, 0, 0, width, height, screen_dc, 0, 0, SRCCOPY);
            SelectObject(mem_dc, old);
            if ok == 0 {
                DeleteObject(bitmap as HGDIOBJ);
                DeleteDC(mem_dc);
                ReleaseDC(std::ptr::null_mut(), screen_dc);
                return Err("BitBlt failed".to_string());
            }
            // 24-bit top-down DIB: rows are BGR, padded to 4 bytes.
            let stride = ((width as usize * 3 + 3) / 4) * 4;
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
                for x in 0..width as usize {
                    let src = y * stride + x * 3;
                    let dst = (y * width as usize + x) * 3;
                    rgb[dst] = bgr[src + 2];
                    rgb[dst + 1] = bgr[src + 1];
                    rgb[dst + 2] = bgr[src];
                }
            }
            Ok((width as u16, height as u16, rgb))
        }
    }

    pub fn capture_loop(
        tx: UnboundedSender<Frame>,
        session_id: u32,
        cfg: DesktopConfig,
        screen_size: std::sync::Arc<std::sync::Mutex<Option<(u16, u16)>>>,
        stop: Receiver<()>,
    ) {
        // Probe the screen once so the ack carries the real size.
        let (width, height, _) = match grab_screen() {
            Ok(v) => v,
            Err(e) => {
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
        };
        {
            let mut size = screen_size.lock().unwrap();
            *size = Some((width, height));
        }
        let _ = tx.send(Frame::DesktopStartAck {
            session_id,
            ok: true,
            message: "sharing".to_string(),
            width: width as u32,
            height: height as u32,
        });
        tracing::info!(
            "desktop session {} started: screen {}x{}, {} fps, {} quality, format {}",
            session_id,
            width,
            height,
            cfg.fps,
            cfg.quality,
            cfg.format.as_str()
        );

        let interval = cfg.frame_interval();
        let mut seq: u32 = 0;
        loop {
            match stop.recv_timeout(interval) {
                Ok(()) | Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            }
            let (w, h, rgb) = match grab_screen() {
                Ok(v) => v,
                Err(e) => {
                    tracing::info!("desktop session {}: capture failed: {}; stopping", session_id, e);
                    break;
                }
            };
            let encoded = match super::encode_frame(cfg.format, cfg.quality, w, h, &rgb) {
                Ok(b) => b,
                Err(e) => {
                    tracing::info!("desktop session {}: encode failed: {}; stopping", session_id, e);
                    break;
                }
            };
            if encoded.len() > crate::protocol::MAX_FRAME_SIZE {
                tracing::info!(
                    "desktop session {}: frame {} too large ({} bytes); skipped",
                    session_id,
                    seq,
                    encoded.len()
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
            seq = seq.wrapping_add(1);
            if tx.send(frame).is_err() {
                break;
            }
        }
        {
            let mut size = screen_size.lock().unwrap();
            *size = None;
        }
        let _ = tx.send(Frame::DesktopStop { session_id });
        tracing::info!("desktop session {} stopped", session_id);
    }

    pub fn inject_input(kind: u8, x: u16, y: u16, key: u32, pressed: u8) -> Result<(), String> {
        match kind {
                0 => {
                    // Mouse move: absolute coordinates, 0..65535.
                    let (w, h) = screen_dims();
                    let dx = (x as i32 * 65535 / w.max(1) as i32) as i32;
                    let dy = (y as i32 * 65535 / h.max(1) as i32) as i32;
                    let input = Input {
                        type_: INPUT_MOUSE,
                        _pad: 0,
                        u: InputUnion {
                            mouse: MouseInput {
                                dx,
                                dy,
                                mouse_data: 0,
                                dw_flags: MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE,
                                time: 0,
                                dw_extra_info: 0,
                            },
                        },
                    };
                    send_one(&input)
                }
                1 => {
                    // Mouse button: move first, then press/release.
                    let (w, h) = screen_dims();
                    let dx = (x as i32 * 65535 / w.max(1) as i32) as i32;
                    let dy = (y as i32 * 65535 / h.max(1) as i32) as i32;
                    let move_input = Input {
                        type_: INPUT_MOUSE,
                        _pad: 0,
                        u: InputUnion {
                            mouse: MouseInput {
                                dx,
                                dy,
                                mouse_data: 0,
                                dw_flags: MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE,
                                time: 0,
                                dw_extra_info: 0,
                            },
                        },
                    };
                    send_one(&move_input)?;
                    let flag = match (key, pressed != 0) {
                        (1, true) => MOUSEEVENTF_LEFTDOWN,
                        (1, false) => MOUSEEVENTF_LEFTUP,
                        (2, true) => MOUSEEVENTF_MIDDLEDOWN,
                        (2, false) => MOUSEEVENTF_MIDDLEUP,
                        (3, true) => MOUSEEVENTF_RIGHTDOWN,
                        (3, false) => MOUSEEVENTF_RIGHTUP,
                        _ => return Err(format!("unknown mouse button {}", key)),
                    };
                    let input = Input {
                        type_: INPUT_MOUSE,
                        _pad: 0,
                        u: InputUnion {
                            mouse: MouseInput {
                                dx: 0,
                                dy: 0,
                                mouse_data: 0,
                                dw_flags: flag,
                                time: 0,
                                dw_extra_info: 0,
                            },
                        },
                    };
                    send_one(&input)
                }
                2 => {
                    // Key: the wire `key` is a keysym; map it to a
                    // virtual-key code first.
                    let vk = match super::keysym_to_vk(key) {
                        Some(v) => v,
                        None => return Err(format!("no virtual-key code for keysym {:#x}", key)),
                    };
                    let input = Input {
                        type_: INPUT_KEYBOARD,
                        _pad: 0,
                        u: InputUnion {
                            keyboard: KeybdInput {
                                w_vk: vk,
                                w_scan: 0,
                                dw_flags: if pressed != 0 { 0 } else { KEYEVENTF_KEYUP },
                                time: 0,
                                dw_extra_info: 0,
                            },
                        },
                    };
                    send_one(&input)
                }
                other => Err(format!("unknown input kind {}", other)),
            }
    }

    fn screen_dims() -> (i32, i32) {
        unsafe {
            (
                GetSystemMetrics(SM_CXSCREEN),
                GetSystemMetrics(SM_CYSCREEN),
            )
        }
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
// Platforms without a display backend yet (macOS, other Unix): capture
// and input report "unsupported" instead of pretending to work.
// ---------------------------------------------------------------------------

#[cfg(not(any(target_os = "linux", windows)))]
mod platform {
    use super::DesktopConfig;
    use crate::protocol::Frame;
    use std::sync::mpsc::Receiver;
    use tokio::sync::mpsc::UnboundedSender;

    pub fn capture_loop(
        tx: UnboundedSender<Frame>,
        session_id: u32,
        _cfg: DesktopConfig,
        _screen_size: std::sync::Arc<std::sync::Mutex<Option<(u16, u16)>>>,
        _stop: Receiver<()>,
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

    pub fn inject_input(_kind: u8, _x: u16, _y: u16, _key: u32, _pressed: u8) -> Result<(), String> {
        Err("input injection is not implemented on this platform".to_string())
    }
}

// ---------------------------------------------------------------------------
// Platform-independent entry points, used by the client.
// ---------------------------------------------------------------------------

/// Start the blocking capture loop for one desktop session. Runs on a
/// blocking thread (X11 / GDI calls block); callers spawn it with
/// `tokio::task::spawn_blocking`.
pub fn capture_loop(
    tx: mpsc::UnboundedSender<Frame>,
    session_id: u32,
    cfg: DesktopConfig,
    screen_size: std::sync::Arc<std::sync::Mutex<Option<(u16, u16)>>>,
    stop: std::sync::mpsc::Receiver<()>,
) {
    platform::capture_loop(tx, session_id, cfg, screen_size, stop)
}

/// Validate one input event against the screen size the client last
/// captured, then inject it. Out-of-range coordinates, unknown kinds,
/// and unknown buttons/keys are dropped with a log line — never
/// clamped, never executed.
pub fn handle_input(
    screen_size: Option<(u16, u16)>,
    kind: u8,
    x: u16,
    y: u16,
    key: u32,
    pressed: u8,
) -> Result<(), String> {
    let (width, height) = match screen_size {
        Some(s) => s,
        None => return Err("no desktop session is sharing the screen".to_string()),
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
        2 => {
            // Key events carry no coordinates; nothing to validate.
        }
        _ => return Err(format!("unknown input kind {}", kind)),
    }
    if kind == 1 && !(1..=3).contains(&key) {
        return Err(format!("unknown mouse button {}", key));
    }
    if pressed > 1 {
        return Err(format!("bad pressed flag {}", pressed));
    }
    platform::inject_input(kind, x, y, key, pressed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn png_encoder_produces_a_readable_png() {
        // 2x1 image: red, green. Check the fixed structure by hand:
        // signature, IHDR chunk, one IDAT, IEND; and that the zlib
        // stream decompresses to the two scanlines.
        let rgb = [255u8, 0, 0, 0, 255, 0];
        let png = encode_png(2, 1, &rgb);
        assert_eq!(&png[0..8], &[137, 80, 78, 71, 13, 10, 26, 10]);
        assert_eq!(&png[12..16], b"IHDR");
        // Last chunk is IEND with length 0.
        let n = png.len();
        assert_eq!(&png[n - 12..n - 8], &[0, 0, 0, 0]);
        assert_eq!(&png[n - 8..n - 4], b"IEND");
        // Walk the chunks and pull out the IDAT payload.
        let mut pos = 8;
        let mut idat: Vec<u8> = Vec::new();
        while pos + 8 <= n {
            let len = u32::from_be_bytes([png[pos], png[pos + 1], png[pos + 2], png[pos + 3]]) as usize;
            let name = &png[pos + 4..pos + 8];
            let data = &png[pos + 8..pos + 8 + len];
            if name == b"IDAT" {
                idat.extend_from_slice(data);
            }
            pos += 12 + len;
        }
        // zlib header 0x78 0x01, then one final stored block.
        assert_eq!(&idat[0..2], &[0x78, 0x01]);
        assert_eq!(idat[2], 1); // BFINAL=1, BTYPE=00
        let block_len = u16::from_le_bytes([idat[3], idat[4]]) as usize;
        let block_nlen = u16::from_le_bytes([idat[5], idat[6]]);
        assert_eq!(block_nlen, !block_len as u16);
        let raw = &idat[7..7 + block_len];
        assert_eq!(raw, &[0, 255, 0, 0, 0, 255, 0]);
        // Adler32 of the raw scanline data is the last 4 bytes.
        let adler = u32::from_be_bytes([idat[7 + block_len], idat[8 + block_len], idat[9 + block_len], idat[10 + block_len]]);
        assert_eq!(adler, adler32(raw));
    }

    #[test]
    fn jpeg_encoder_produces_a_jpeg() {
        // 8x8 mid-grey block: must start with SOI and end with EOI.
        let rgb = vec![128u8; 8 * 8 * 3];
        let jpg = encode_frame(DesktopFormat::Jpeg, 70, 8, 8, &rgb).expect("encode");
        assert_eq!(&jpg[0..2], &[0xff, 0xd8]);
        assert_eq!(&jpg[jpg.len() - 2..], &[0xff, 0xd9]);
        // A higher-quality encode of the same pixels must also be a
        // valid JPEG (flat input compresses to almost nothing at any
        // quality, so no size ordering is asserted here).
        let jpg90 = encode_frame(DesktopFormat::Jpeg, 90, 8, 8, &rgb).expect("encode");
        assert_eq!(&jpg90[0..2], &[0xff, 0xd8]);
        assert_eq!(&jpg90[jpg90.len() - 2..], &[0xff, 0xd9]);
        assert!(!jpg90.is_empty());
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
        // No session: everything is rejected.
        assert!(handle_input(None, 0, 10, 10, 0, 0).is_err());
        // Outside the screen: rejected (on any platform; the check
        // runs before the platform injection).
        assert!(handle_input(Some((800, 600)), 0, 800, 100, 0, 0).is_err());
        assert!(handle_input(Some((800, 600)), 1, 100, 600, 1, 1).is_err());
        // Bad button / bad kind / bad pressed flag: rejected.
        assert!(handle_input(Some((800, 600)), 1, 10, 10, 9, 1).is_err());
        assert!(handle_input(Some((800, 600)), 9, 10, 10, 0, 0).is_err());
        assert!(handle_input(Some((800, 600)), 2, 0, 0, 0xff0d, 2).is_err());
    }
}
