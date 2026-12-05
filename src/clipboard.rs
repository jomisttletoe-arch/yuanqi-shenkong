//! Clipboard text sync: the shared engine plus platform backends.
//!
//! One operator syncs clipboard *text* with one client over the
//! control channel (frame range 0x50-0x5F, see `protocol.rs`).
//! The feature is opt-in on both ends and off by default
//! everywhere: the client owner enables it in the client
//! configuration (`--clipboard`), the operator flips a switch in
//! the GUI / Android app. While either side is off, that side
//! never reads or writes its clipboard and never sends a
//! `ClipboardSet` frame.
//!
//! Rules enforced here, once, for every endpoint (client helper,
//! GUI operator; Android mirrors them in Kotlin):
//!
//! * Text only, UTF-8, at most [`MAX_CLIPBOARD_TEXT`] bytes
//!   (64 KiB). Oversize or invalid UTF-8 is dropped with a
//!   notice, never truncated and never a protocol error.
//! * Enabling sync baselines the current clipboard instead of
//!   pushing it: only changes made after enabling travel, so
//!   turning the switch on cannot overwrite the peer with stale
//!   text (copy again after enabling to send what is already
//!   there).
//! * Loop suppression: text written from the peer is recorded as
//!   last-seen, so the watcher seeing it locally does not echo
//!   it back; a value crosses the channel once.
//!
//! Platform access is raw system API, in the same style as
//! `desktop.rs`: X11 selection ownership/conversion on Linux
//! (CLIPBOARD selection, `UTF8_STRING` with `STRING` fallback),
//! Win32 clipboard (`CF_UNICODETEXT`) on Windows. No new
//! dependency. On Linux the client side runs this in the desktop
//! helper process, so an X IO error there cannot kill the tunnel
//! client (audit H6); every Xlib call is serialised through the
//! same process-wide lock the capture/input code uses.

use crate::protocol::MAX_CLIPBOARD_TEXT;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub use crate::protocol::MAX_CLIPBOARD_TEXT as MAX_TEXT_BYTES;

/// How often a watcher polls the local clipboard for changes.
/// Polling (instead of XFixes / clipboard-format listeners) keeps
/// one code path for X11 and Windows; 400 ms is well under human
/// copy-then-paste time and each poll is one small round trip.
pub const CLIPBOARD_POLL_INTERVAL: Duration = Duration::from_millis(400);

/// Largest local clipboard the backends will read into memory at
/// all. Anything bigger is reported as oversize without copying
/// it; the sync cap itself is [`MAX_CLIPBOARD_TEXT`].
const MAX_READ_BYTES: usize = 1024 * 1024;

/// Why a clipboard payload was dropped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClipboardError {
    /// Text exceeds [`MAX_CLIPBOARD_TEXT`] UTF-8 bytes.
    TooLarge { len: usize },
    /// Payload is not valid UTF-8.
    InvalidUtf8,
}

impl std::fmt::Display for ClipboardError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ClipboardError::TooLarge { len } => write!(
                f,
                "clipboard text is {} bytes (max {}); not synced",
                len, MAX_CLIPBOARD_TEXT
            ),
            ClipboardError::InvalidUtf8 => {
                write!(f, "clipboard payload is not valid UTF-8; not synced")
            }
        }
    }
}

/// Validate a `ClipboardSet` payload: size cap first, then UTF-8.
/// Empty text is valid (it clears the peer clipboard).
pub fn validate_clipboard_bytes(data: &[u8]) -> Result<&str, ClipboardError> {
    if data.len() > MAX_CLIPBOARD_TEXT {
        return Err(ClipboardError::TooLarge { len: data.len() });
    }
    std::str::from_utf8(data).map_err(|_| ClipboardError::InvalidUtf8)
}

/// One machine's clipboard, abstracted so the sync engine can be
/// tested against an in-memory fake and embedded by tests.
pub trait ClipboardBackend: Send + Sync {
    /// Current clipboard text, or `None` when the clipboard holds
    /// no text (empty, or an image/file selection). Oversize text
    /// is returned as-is up to a backend read cap so the engine
    /// can report its size; beyond that, `Err` describes it.
    fn get_text(&self) -> Result<Option<String>, String>;
    /// Replace the clipboard contents with `text` (empty clears).
    fn set_text(&self, text: &str) -> Result<(), String>;
}

/// In-memory [`ClipboardBackend`] for tests and embedding. Counts
/// reads/writes so tests can prove a disabled sync never touches
/// the clipboard; `set_local` simulates the user copying without
/// counting as a sync write.
#[derive(Default)]
pub struct MemoryClipboard {
    inner: Mutex<MemoryInner>,
}

#[derive(Default)]
struct MemoryInner {
    text: Option<String>,
    reads: usize,
    writes: usize,
}

impl MemoryClipboard {
    pub fn new() -> MemoryClipboard {
        MemoryClipboard::default()
    }

    /// Simulate the local user copying `text`.
    pub fn set_local(&self, text: Option<String>) {
        self.inner.lock().unwrap().text = text;
    }

    /// Current contents, without counting as a sync read.
    pub fn text(&self) -> Option<String> {
        self.inner.lock().unwrap().text.clone()
    }

    pub fn read_count(&self) -> usize {
        self.inner.lock().unwrap().reads
    }

    pub fn write_count(&self) -> usize {
        self.inner.lock().unwrap().writes
    }
}

impl ClipboardBackend for MemoryClipboard {
    fn get_text(&self) -> Result<Option<String>, String> {
        let mut inner = self.inner.lock().unwrap();
        inner.reads += 1;
        Ok(inner.text.clone())
    }

    fn set_text(&self, text: &str) -> Result<(), String> {
        let mut inner = self.inner.lock().unwrap();
        inner.writes += 1;
        inner.text = Some(text.to_string());
        Ok(())
    }
}

/// What the engine last saw on the local clipboard. Oversize
/// values are remembered by length + hash only, so a huge local
/// clipboard is neither stored nor re-reported every poll.
#[derive(PartialEq)]
enum Seen {
    Text(String),
    Oversize { len: usize, hash: u64 },
}

fn seen_of(text: &str) -> Seen {
    if text.len() > MAX_CLIPBOARD_TEXT {
        use std::collections::hash_map::DefaultHasher;
        use std::hash::{Hash, Hasher};
        let mut hasher = DefaultHasher::new();
        text.hash(&mut hasher);
        Seen::Oversize {
            len: text.len(),
            hash: hasher.finish(),
        }
    } else {
        Seen::Text(text.to_string())
    }
}

/// Outcome of feeding one local clipboard observation to the
/// engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LocalOutcome {
    /// Send this text to the peer.
    Send(String),
    /// Nothing new (or no text on the clipboard).
    Unchanged,
    /// Sync is off; the clipboard was not read.
    Disabled,
    /// New local text exceeds the cap; dropped, tell the user.
    TooLarge { len: usize },
}

/// Outcome of feeding one peer payload to the engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RemoteOutcome {
    /// Write this text to the local clipboard, then
    /// [`SyncEngine::commit_remote`] it.
    Write(String),
    /// Already the local value; nothing to do (echo suppression).
    Unchanged,
    /// Sync is off; the clipboard was not written.
    Disabled,
    /// Payload exceeds the cap; dropped, tell the user.
    TooLarge { len: usize },
    /// Payload is not UTF-8; dropped, tell the user.
    InvalidUtf8,
}

/// The sync state machine for one endpoint. Pure logic, no IO:
/// callers feed it local observations and peer payloads and act
/// on the outcomes. One engine per machine (the clipboard is
/// global even when several sessions sync it).
pub struct SyncEngine {
    enabled: bool,
    last_seen: Option<Seen>,
}

impl Default for SyncEngine {
    fn default() -> SyncEngine {
        SyncEngine::new()
    }
}

impl SyncEngine {
    /// A disabled engine: no reads, no writes, no sends.
    pub fn new() -> SyncEngine {
        SyncEngine {
            enabled: false,
            last_seen: None,
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// Turn sync on, baselining `current` (what the clipboard
    /// already holds) so it is not pushed to the peer. Only
    /// later changes travel.
    pub fn enable(&mut self, current: Option<String>) {
        self.enabled = true;
        self.last_seen = current.as_deref().map(seen_of);
    }

    /// Turn sync off and forget the baseline. After this the
    /// clipboard is neither read nor written by sync.
    pub fn disable(&mut self) {
        self.enabled = false;
        self.last_seen = None;
    }

    /// Feed one local clipboard observation (`None` = no text).
    /// A `Send` outcome commits the value as last-seen, so the
    /// same value is never sent twice.
    pub fn on_local(&mut self, current: Option<String>) -> LocalOutcome {
        if !self.enabled {
            return LocalOutcome::Disabled;
        }
        let Some(text) = current else {
            // No text (empty, or an image/file was copied). Do
            // not propagate a clear for that; just forget the
            // baseline so copying the same text again re-sends.
            self.last_seen = None;
            return LocalOutcome::Unchanged;
        };
        let seen = seen_of(&text);
        if self.last_seen.as_ref() == Some(&seen) {
            return LocalOutcome::Unchanged;
        }
        let len = text.len();
        self.last_seen = Some(seen);
        if len > MAX_CLIPBOARD_TEXT {
            LocalOutcome::TooLarge { len }
        } else {
            LocalOutcome::Send(text)
        }
    }

    /// Plan one peer payload without committing: validation and
    /// echo suppression only. On `Write`, the caller writes the
    /// clipboard and then calls [`SyncEngine::commit_remote`];
    /// if the write fails it must not commit, or the watcher
    /// would see the old local value as a fresh change and echo
    /// it back to the peer.
    pub fn plan_remote(&self, data: &[u8]) -> RemoteOutcome {
        if !self.enabled {
            return RemoteOutcome::Disabled;
        }
        let text = match validate_clipboard_bytes(data) {
            Ok(text) => text,
            Err(ClipboardError::TooLarge { len }) => {
                return RemoteOutcome::TooLarge { len };
            }
            Err(ClipboardError::InvalidUtf8) => return RemoteOutcome::InvalidUtf8,
        };
        if self.last_seen.as_ref() == Some(&Seen::Text(text.to_string())) {
            return RemoteOutcome::Unchanged;
        }
        RemoteOutcome::Write(text.to_string())
    }

    /// Record text just written from the peer as last-seen, so
    /// the watcher does not echo it back.
    pub fn commit_remote(&mut self, text: &str) {
        self.last_seen = Some(Seen::Text(text.to_string()));
    }
}

/// Enable `engine` against `backend`, baselining the current
/// clipboard. The baseline read happens only because the user
/// just switched sync on; a read failure (no display, clipboard
/// unavailable) leaves the engine disabled and returns the error
/// for display.
pub fn enable_with_baseline(
    engine: &Mutex<SyncEngine>,
    backend: &dyn ClipboardBackend,
) -> Result<(), String> {
    let current = backend.get_text()?;
    engine.lock().unwrap().enable(current);
    Ok(())
}

/// Poll the local clipboard once. A disabled engine returns
/// [`LocalOutcome::Disabled`] without touching the backend.
pub fn poll_local(
    engine: &Mutex<SyncEngine>,
    backend: &dyn ClipboardBackend,
) -> Result<LocalOutcome, String> {
    if !engine.lock().unwrap().is_enabled() {
        return Ok(LocalOutcome::Disabled);
    }
    let current = backend.get_text()?;
    Ok(engine.lock().unwrap().on_local(current))
}

/// Apply one peer payload. A disabled engine returns
/// [`RemoteOutcome::Disabled`] without touching the backend;
/// oversize/invalid payloads are dropped the same way. Only a
/// successful write is committed (see [`SyncEngine::plan_remote`]).
pub fn apply_remote(
    engine: &Mutex<SyncEngine>,
    backend: &dyn ClipboardBackend,
    data: &[u8],
) -> Result<RemoteOutcome, String> {
    let outcome = engine.lock().unwrap().plan_remote(data);
    if let RemoteOutcome::Write(text) = &outcome {
        backend.set_text(text)?;
        engine.lock().unwrap().commit_remote(text);
    }
    Ok(outcome)
}

/// A running clipboard watcher thread. Dropping it (or calling
/// [`ClipboardWatcher::stop`]) ends the thread within one poll
/// slice; it never reads the clipboard while the engine is
/// disabled.
pub struct ClipboardWatcher {
    stop: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl ClipboardWatcher {
    /// Stop the watcher and wait for its thread to finish.
    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for ClipboardWatcher {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        // No join on drop: a caller dropping this inside a lock
        // the watcher might take must not deadlock. The thread
        // observes the flag within one 25 ms slice and exits.
    }
}

/// Spawn a watcher polling `backend` every `interval`. New local
/// text goes to `on_send`; drops and read errors go to
/// `on_notice` (each distinct error once, not every poll).
pub fn spawn_watcher(
    backend: Arc<dyn ClipboardBackend>,
    engine: Arc<Mutex<SyncEngine>>,
    interval: Duration,
    on_send: impl Fn(String) + Send + 'static,
    on_notice: impl Fn(String) + Send + 'static,
) -> ClipboardWatcher {
    let stop = Arc::new(AtomicBool::new(false));
    let stop_thread = stop.clone();
    let handle = std::thread::Builder::new()
        .name("clipboard-watcher".to_string())
        .spawn(move || {
            let mut last_error: Option<String> = None;
            while !stop_thread.load(Ordering::SeqCst) {
                // Sleep in slices so stop() is prompt even with a
                // long poll interval.
                let mut waited = Duration::ZERO;
                while waited < interval && !stop_thread.load(Ordering::SeqCst) {
                    let slice = Duration::from_millis(25).min(interval - waited);
                    std::thread::sleep(slice);
                    waited += slice;
                }
                if stop_thread.load(Ordering::SeqCst) {
                    break;
                }
                match poll_local(&engine, backend.as_ref()) {
                    Ok(LocalOutcome::Send(text)) => {
                        last_error = None;
                        on_send(text);
                    }
                    Ok(LocalOutcome::TooLarge { len }) => {
                        last_error = None;
                        on_notice(ClipboardError::TooLarge { len }.to_string());
                    }
                    Ok(_) => {
                        last_error = None;
                    }
                    Err(e) => {
                        if last_error.as_deref() != Some(e.as_str()) {
                            on_notice(e.clone());
                            last_error = Some(e);
                        }
                    }
                }
            }
        })
        .expect("spawn clipboard watcher thread");
    ClipboardWatcher {
        stop,
        handle: Some(handle),
    }
}

// ---------------------------------------------------------------------------
// System clipboard backends (raw platform API, no new dependency).
// ---------------------------------------------------------------------------

/// The operating system's clipboard. Cheap to share behind an
/// `Arc`. Construction never touches the display/clipboard; the
/// first read/write does, and reports errors as strings for the
/// status line.
pub struct SystemClipboard {
    inner: platform::SystemClipboard,
}

impl SystemClipboard {
    pub fn new() -> SystemClipboard {
        SystemClipboard {
            inner: platform::SystemClipboard::new(),
        }
    }
}

impl Default for SystemClipboard {
    fn default() -> SystemClipboard {
        SystemClipboard::new()
    }
}

impl ClipboardBackend for SystemClipboard {
    fn get_text(&self) -> Result<Option<String>, String> {
        self.inner.get_text()
    }

    fn set_text(&self, text: &str) -> Result<(), String> {
        self.inner.set_text(text)
    }
}

#[cfg(target_os = "linux")]
mod platform {
    //! X11 CLIPBOARD selection, owned by one dedicated thread.
    //!
    //! X11 selections are not stored by the server: the owner
    //! window must stay alive and answer SelectionRequest events
    //! for as long as it owns the selection, and reading means
    //! asking the current owner to convert into a property on
    //! our window. So one thread owns the Display connection and
    //! window, serves requests, and executes get/set commands
    //! from the rest of the process. Every Xlib call runs under
    //! the desktop module's process-wide X lock (the same lock
    //! capture/input use in the helper process), in short
    //! batches; waiting for a conversion reply releases the lock
    //! between polls so capture is never starved.

    use super::MAX_READ_BYTES;
    use std::os::raw::{c_char, c_int, c_uchar, c_ulong, c_void};
    use std::ptr;
    use std::sync::mpsc::{Receiver, Sender};
    use std::time::{Duration, Instant};

    type Display = c_void;
    type Window = c_ulong;
    type Atom = c_ulong;
    type Time = c_ulong;

    const CURRENT_TIME: Time = 0;
    const NONE: Atom = 0;
    const ANY_PROPERTY_TYPE: Atom = 0;
    const PROP_MODE_REPLACE: c_int = 0;
    const SELECTION_REQUEST: c_int = 30;
    const SELECTION_CLEAR: c_int = 29;
    const SELECTION_NOTIFY: c_int = 31;

    /// XSelectionRequestEvent (Xlib.h), fields this module reads.
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct XSelectionRequestEvent {
        type_: c_int,
        serial: c_ulong,
        send_event: c_int,
        display: *mut Display,
        owner: Window,
        requestor: Window,
        selection: Atom,
        target: Atom,
        property: Atom,
        time: Time,
    }

    /// XSelectionEvent (Xlib.h).
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct XSelectionEvent {
        type_: c_int,
        serial: c_ulong,
        send_event: c_int,
        display: *mut Display,
        requestor: Window,
        selection: Atom,
        target: Atom,
        property: Atom,
        time: Time,
    }

    /// XEvent union, sized for the largest event (24 longs on
    /// 64-bit, 24 ints-worth on 32-bit; the array below covers
    /// both). Only the type word and the selection structs above
    /// are ever read.
    #[repr(C)]
    union XEvent {
        type_: c_int,
        selection_request: XSelectionRequestEvent,
        selection: XSelectionEvent,
        pad: [c_ulong; 24],
    }

    #[link(name = "X11")]
    extern "C" {
        fn XOpenDisplay(display_name: *const c_char) -> *mut Display;
        fn XCloseDisplay(display: *mut Display) -> c_int;
        fn XDefaultRootWindow(display: *mut Display) -> Window;
        fn XCreateSimpleWindow(
            display: *mut Display,
            parent: Window,
            x: c_int,
            y: c_int,
            width: c_uint,
            height: c_uint,
            border_width: c_uint,
            border: c_ulong,
            background: c_ulong,
        ) -> Window;
        fn XDestroyWindow(display: *mut Display, w: Window) -> c_int;
        fn XInternAtom(
            display: *mut Display,
            atom_name: *const c_char,
            only_if_exists: c_int,
        ) -> Atom;
        fn XSetSelectionOwner(
            display: *mut Display,
            selection: Atom,
            owner: Window,
            time: Time,
        ) -> c_int;
        fn XGetSelectionOwner(display: *mut Display, selection: Atom) -> Window;
        fn XConvertSelection(
            display: *mut Display,
            selection: Atom,
            target: Atom,
            property: Atom,
            requestor: Window,
            time: Time,
        ) -> c_int;
        fn XChangeProperty(
            display: *mut Display,
            w: Window,
            property: Atom,
            type_: Atom,
            format: c_int,
            mode: c_int,
            data: *const c_uchar,
            nelements: c_int,
        ) -> c_int;
        fn XGetWindowProperty(
            display: *mut Display,
            w: Window,
            property: Atom,
            long_offset: c_ulong,
            long_length: c_ulong,
            delete: c_int,
            req_type: Atom,
            actual_type_return: *mut Atom,
            actual_format_return: *mut c_int,
            nitems_return: *mut c_ulong,
            bytes_after_return: *mut c_ulong,
            prop_return: *mut *mut c_uchar,
        ) -> c_int;
        fn XDeleteProperty(display: *mut Display, w: Window, property: Atom) -> c_int;
        fn XSendEvent(
            display: *mut Display,
            w: Window,
            propagate: c_int,
            event_mask: c_ulong,
            event_send: *mut XEvent,
        ) -> c_int;
        fn XPending(display: *mut Display) -> c_int;
        fn XNextEvent(display: *mut Display, event_return: *mut XEvent) -> c_int;
        fn XFlush(display: *mut Display) -> c_int;
        fn XSync(display: *mut Display, discard: c_int) -> c_int;
        fn XFree(data: *mut c_void) -> c_int;
    }

    use std::os::raw::c_uint;

    enum Cmd {
        Get(Sender<Result<Option<String>, String>>),
        Set(String, Sender<Result<(), String>>),
    }

    pub struct SystemClipboard {
        /// Command channel to the clipboard thread, started lazily
        /// on first use so constructing this on a headless box or
        /// while sync is off touches nothing.
        tx: std::sync::Mutex<Option<Sender<Cmd>>>,
    }

    impl SystemClipboard {
        pub fn new() -> SystemClipboard {
            SystemClipboard {
                tx: std::sync::Mutex::new(None),
            }
        }

        fn sender(&self) -> Result<Sender<Cmd>, String> {
            let mut slot = self.tx.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(tx) = &*slot {
                return Ok(tx.clone());
            }
            let (tx, rx) = std::sync::mpsc::channel::<Cmd>();
            std::thread::Builder::new()
                .name("clipboard-x11".to_string())
                .spawn(move || clipboard_thread(rx))
                .map_err(|e| format!("cannot start clipboard thread: {}", e))?;
            *slot = Some(tx.clone());
            Ok(tx)
        }
    }

    impl super::ClipboardBackend for SystemClipboard {
        fn get_text(&self) -> Result<Option<String>, String> {
            self.call(Cmd::Get)
        }

        fn set_text(&self, text: &str) -> Result<(), String> {
            let text = text.to_string();
            self.call(|reply| Cmd::Set(text, reply))
        }
    }

    impl SystemClipboard {
        fn call<T>(
            &self,
            make: impl FnOnce(Sender<Result<T, String>>) -> Cmd,
        ) -> Result<T, String> {
            let tx = self.sender()?;
            let (reply_tx, reply_rx) = std::sync::mpsc::channel();
            tx.send(make(reply_tx))
                .map_err(|_| "clipboard thread is gone".to_string())?;
            reply_rx
                .recv_timeout(Duration::from_secs(5))
                .map_err(|_| "clipboard operation timed out".to_string())?
        }
    }

    struct Atoms {
        clipboard: Atom,
        utf8_string: Atom,
        string: Atom,
        targets: Atom,
        incr: Atom,
        property: Atom,
    }

    struct XClipboard {
        display: *mut Display,
        window: Window,
        atoms: Atoms,
        /// Text we currently own the selection with, if any.
        owned: Option<String>,
    }

    impl XClipboard {
        fn open() -> Result<XClipboard, String> {
            let _lock = crate::desktop::x11_lock();
            let display = unsafe { XOpenDisplay(ptr::null()) };
            if display.is_null() {
                return Err(
                    "cannot open X display for clipboard (no $DISPLAY? headless machine?)"
                        .to_string(),
                );
            }
            let root = unsafe { XDefaultRootWindow(display) };
            let window = unsafe { XCreateSimpleWindow(display, root, 0, 0, 1, 1, 0, 0, 0) };
            let intern = |name: &str| {
                let cname = std::ffi::CString::new(name).unwrap();
                unsafe { XInternAtom(display, cname.as_ptr(), 0) }
            };
            let atoms = Atoms {
                clipboard: intern("CLIPBOARD"),
                utf8_string: intern("UTF8_STRING"),
                string: intern("STRING"),
                targets: intern("TARGETS"),
                incr: intern("INCR"),
                property: intern("YUANQI_CLIPBOARD"),
            };
            unsafe { XFlush(display) };
            Ok(XClipboard {
                display,
                window,
                atoms,
                owned: None,
            })
        }

        /// Answer one SelectionRequest for our owned text.
        /// Caller holds the X lock.
        fn serve_request(&self, req: &XSelectionRequestEvent) {
            let mut notify = XSelectionEvent {
                type_: SELECTION_NOTIFY,
                serial: 0,
                send_event: 0,
                display: self.display,
                requestor: req.requestor,
                selection: req.selection,
                target: req.target,
                property: NONE,
                time: req.time,
            };
            if req.selection == self.atoms.clipboard {
                if let Some(text) = &self.owned {
                    // Obsolete clients may pass property=None;
                    // the convention is to use the target atom.
                    let property = if req.property == NONE {
                        req.target
                    } else {
                        req.property
                    };
                    let served = if req.target == self.atoms.targets {
                        let targets = [
                            self.atoms.targets,
                            self.atoms.utf8_string,
                            self.atoms.string,
                        ];
                        unsafe {
                            XChangeProperty(
                                self.display,
                                req.requestor,
                                property,
                                self.atoms.targets,
                                32,
                                PROP_MODE_REPLACE,
                                targets.as_ptr() as *const c_uchar,
                                targets.len() as c_int,
                            )
                        };
                        true
                    } else if req.target == self.atoms.utf8_string {
                        unsafe {
                            XChangeProperty(
                                self.display,
                                req.requestor,
                                property,
                                self.atoms.utf8_string,
                                8,
                                PROP_MODE_REPLACE,
                                text.as_ptr(),
                                text.len() as c_int,
                            )
                        };
                        true
                    } else if req.target == self.atoms.string {
                        // STRING is ISO Latin-1; characters outside
                        // it become '?' for those legacy clients.
                        let latin1: Vec<u8> = text
                            .chars()
                            .map(|c| if (c as u32) <= 0xff { c as u8 } else { b'?' })
                            .collect();
                        unsafe {
                            XChangeProperty(
                                self.display,
                                req.requestor,
                                property,
                                self.atoms.string,
                                8,
                                PROP_MODE_REPLACE,
                                latin1.as_ptr(),
                                latin1.len() as c_int,
                            )
                        };
                        true
                    } else {
                        false
                    };
                    if served {
                        notify.property = property;
                    }
                }
            }
            let mut event = XEvent { selection: notify };
            unsafe {
                XSendEvent(self.display, req.requestor, 0, 0, &mut event);
                XFlush(self.display);
            }
        }

        /// Drain pending X events. Caller holds the X lock.
        /// Returns the SelectionNotify property for our window,
        /// if one arrived (`Some(None)` = conversion refused).
        fn drain_events(&mut self) -> Option<Option<Atom>> {
            let mut notify = None;
            while unsafe { XPending(self.display) } > 0 {
                let mut event = XEvent { pad: [0; 24] };
                unsafe { XNextEvent(self.display, &mut event) };
                let type_ = unsafe { event.type_ };
                match type_ {
                    SELECTION_REQUEST => {
                        let req = unsafe { event.selection_request };
                        self.serve_request(&req);
                    }
                    SELECTION_CLEAR => {
                        // Someone else took the selection.
                        self.owned = None;
                    }
                    SELECTION_NOTIFY => {
                        let sel = unsafe { event.selection };
                        if sel.requestor == self.window {
                            notify = Some(if sel.property == NONE {
                                None
                            } else {
                                Some(sel.property)
                            });
                        }
                    }
                    _ => {}
                }
            }
            notify
        }

        fn set_text(&mut self, text: &str) -> Result<(), String> {
            let _lock = crate::desktop::x11_lock();
            self.drain_events();
            self.owned = Some(text.to_string());
            unsafe {
                XSetSelectionOwner(
                    self.display,
                    self.atoms.clipboard,
                    self.window,
                    CURRENT_TIME,
                );
                XSync(self.display, 0);
                if XGetSelectionOwner(self.display, self.atoms.clipboard) != self.window {
                    self.owned = None;
                    return Err("could not take ownership of the X clipboard".to_string());
                }
            }
            Ok(())
        }

        fn get_text(&mut self) -> Result<Option<String>, String> {
            // We own it: the text is ours, no round trip. Still
            // drain events first so SelectionClear (someone else
            // copied) is noticed promptly.
            if self.owned.is_some() {
                let _lock = crate::desktop::x11_lock();
                self.drain_events();
                if let Some(text) = &self.owned {
                    return Ok(Some(text.clone()));
                }
            }
            // UTF8_STRING first, STRING (Latin-1) as fallback for
            // owners that do not offer UTF-8.
            for (target, utf8) in [(self.atoms.utf8_string, true), (self.atoms.string, false)] {
                match self.convert(target)? {
                    Some(bytes) => {
                        if utf8 {
                            return String::from_utf8(bytes).map(Some).map_err(|_| {
                                "clipboard contains invalid UTF-8; not synced".to_string()
                            });
                        }
                        return Ok(Some(bytes.iter().map(|b| *b as char).collect()));
                    }
                    None => continue,
                }
            }
            Ok(None)
        }

        /// Ask the selection owner to convert to `target` and read
        /// the resulting property. `Ok(None)` = no owner, or the
        /// owner refused that target.
        fn convert(&mut self, target: Atom) -> Result<Option<Vec<u8>>, String> {
            {
                let _lock = crate::desktop::x11_lock();
                self.drain_events();
                let owner = unsafe { XGetSelectionOwner(self.display, self.atoms.clipboard) };
                if owner == 0 {
                    return Ok(None);
                }
                if owner == self.window {
                    return Ok(self.owned.clone().map(|t| t.into_bytes()));
                }
                unsafe {
                    XDeleteProperty(self.display, self.window, self.atoms.property);
                    XConvertSelection(
                        self.display,
                        self.atoms.clipboard,
                        target,
                        self.atoms.property,
                        self.window,
                        CURRENT_TIME,
                    );
                    XFlush(self.display);
                }
            }
            // Wait for SelectionNotify, serving our own selection
            // requests meanwhile; the X lock is released between
            // polls so capture/input are never starved.
            let deadline = Instant::now() + Duration::from_millis(800);
            let property = loop {
                {
                    let _lock = crate::desktop::x11_lock();
                    if let Some(notify) = self.drain_events() {
                        break notify;
                    }
                }
                if Instant::now() >= deadline {
                    return Err("clipboard owner did not answer in time".to_string());
                }
                std::thread::sleep(Duration::from_millis(5));
            };
            let Some(property) = property else {
                return Ok(None); // refused this target
            };
            let _lock = crate::desktop::x11_lock();
            // Size probe first: never allocate an unbounded
            // property, and INCR (incremental transfer) means
            // the content is far beyond the sync cap.
            let mut actual_type: Atom = 0;
            let mut actual_format: c_int = 0;
            let mut nitems: c_ulong = 0;
            let mut bytes_after: c_ulong = 0;
            let mut data: *mut c_uchar = ptr::null_mut();
            let status = unsafe {
                XGetWindowProperty(
                    self.display,
                    self.window,
                    property,
                    0,
                    0,
                    0,
                    ANY_PROPERTY_TYPE,
                    &mut actual_type,
                    &mut actual_format,
                    &mut nitems,
                    &mut bytes_after,
                    &mut data,
                )
            };
            if !data.is_null() {
                unsafe { XFree(data as *mut c_void) };
            }
            if status != 0 {
                unsafe { XDeleteProperty(self.display, self.window, property) };
                return Err("could not read clipboard property".to_string());
            }
            if actual_type == self.atoms.incr {
                unsafe { XDeleteProperty(self.display, self.window, property) };
                return Err(format!(
                    "clipboard text is too large to sync (max {} bytes)",
                    super::MAX_CLIPBOARD_TEXT
                ));
            }
            if bytes_after as usize > MAX_READ_BYTES {
                unsafe { XDeleteProperty(self.display, self.window, property) };
                return Err(format!(
                    "clipboard text is {} bytes (max {}); not synced",
                    bytes_after,
                    super::MAX_CLIPBOARD_TEXT
                ));
            }
            let long_length = (bytes_after as usize).div_ceil(4) as c_ulong;
            let mut data: *mut c_uchar = ptr::null_mut();
            let status = unsafe {
                XGetWindowProperty(
                    self.display,
                    self.window,
                    property,
                    0,
                    long_length,
                    1, // delete after reading
                    ANY_PROPERTY_TYPE,
                    &mut actual_type,
                    &mut actual_format,
                    &mut nitems,
                    &mut bytes_after,
                    &mut data,
                )
            };
            if status != 0 || data.is_null() {
                if !data.is_null() {
                    unsafe { XFree(data as *mut c_void) };
                }
                return Err("could not read clipboard property".to_string());
            }
            // Format 8: nitems is the byte count. Other formats
            // are not text we asked for.
            let bytes = if actual_format == 8 {
                unsafe { std::slice::from_raw_parts(data, nitems as usize).to_vec() }
            } else {
                Vec::new()
            };
            unsafe { XFree(data as *mut c_void) };
            if actual_format != 8 {
                return Ok(None);
            }
            Ok(Some(bytes))
        }
    }

    impl Drop for XClipboard {
        fn drop(&mut self) {
            let _lock = crate::desktop::x11_lock();
            unsafe {
                XDestroyWindow(self.display, self.window);
                XCloseDisplay(self.display);
            }
        }
    }

    fn clipboard_thread(rx: Receiver<Cmd>) {
        // Open lazily on the first command so a headless machine
        // reports the error to the caller that enabled sync.
        let mut clip: Option<XClipboard> = None;
        loop {
            // Wake periodically to serve SelectionRequests even
            // when no command is arriving: owning the selection
            // means answering other applications' paste requests.
            match rx.recv_timeout(Duration::from_millis(50)) {
                Ok(Cmd::Get(reply)) => {
                    let result = match ensure_open(&mut clip) {
                        Ok(c) => c.get_text(),
                        Err(e) => Err(e),
                    };
                    let _ = reply.send(result);
                }
                Ok(Cmd::Set(text, reply)) => {
                    let result = match ensure_open(&mut clip) {
                        Ok(c) => c.set_text(&text),
                        Err(e) => Err(e),
                    };
                    let _ = reply.send(result);
                }
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                    if let Some(c) = &mut clip {
                        let _lock = crate::desktop::x11_lock();
                        c.drain_events();
                    }
                }
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }
    }

    fn ensure_open(clip: &mut Option<XClipboard>) -> Result<&mut XClipboard, String> {
        if clip.is_none() {
            *clip = Some(XClipboard::open()?);
        }
        Ok(clip.as_mut().unwrap())
    }
}

#[cfg(windows)]
mod platform {
    //! Win32 clipboard (`CF_UNICODETEXT`), raw user32/kernel32
    //! calls in the same style as the desktop capture code. The
    //! clipboard is opened per operation against a process-wide
    //! message-only owner window: `OpenClipboard(NULL)` makes
    //! `EmptyClipboard` set the owner to NULL, after which
    //! `SetClipboardData` fails — writes silently never landed.
    //! The owner window lives on its own thread with a message
    //! pump for the life of the process (clipboard ownership
    //! notifications go there; destroying the owner would
    //! empty the clipboard we just set).

    use super::MAX_READ_BYTES;
    use std::os::raw::{c_int, c_uint, c_void};
    use std::sync::{Mutex, OnceLock};

    type HWND = *mut c_void;
    type HANDLE = *mut c_void;
    type HGLOBAL = *mut c_void;
    type HINSTANCE = *mut c_void;
    type BOOL = c_int;

    const CF_UNICODETEXT: c_uint = 13;
    const GMEM_MOVEABLE: c_uint = 0x0002;
    /// `HWND_MESSAGE`: parent handle that makes the created
    /// window message-only (never visible, no z-order).
    const HWND_MESSAGE: isize = -3;

    #[link(name = "user32")]
    extern "C" {
        fn OpenClipboard(hwnd: HWND) -> BOOL;
        fn CloseClipboard() -> BOOL;
        fn EmptyClipboard() -> BOOL;
        fn GetClipboardData(format: c_uint) -> HANDLE;
        fn SetClipboardData(format: c_uint, mem: HANDLE) -> HANDLE;
        fn IsClipboardFormatAvailable(format: c_uint) -> BOOL;
        fn CreateWindowExW(
            ex_style: u32,
            class_name: *const u16,
            window_name: *const u16,
            style: u32,
            x: c_int,
            y: c_int,
            width: c_int,
            height: c_int,
            parent: HWND,
            menu: HANDLE,
            instance: HINSTANCE,
            param: *mut c_void,
        ) -> HWND;
        fn GetMessageW(msg: *mut c_void, hwnd: HWND, min: c_uint, max: c_uint) -> BOOL;
        fn TranslateMessage(msg: *const c_void) -> BOOL;
        fn DispatchMessageW(msg: *const c_void) -> isize;
    }

    #[link(name = "kernel32")]
    extern "C" {
        fn GetModuleHandleW(module_name: *const u16) -> HINSTANCE;
    }

    /// The process-wide message-only clipboard owner window,
    /// created lazily on a dedicated thread that pumps its
    /// messages forever. Returns its HWND as an integer so it
    /// can be shared across threads.
    fn owner_hwnd() -> Result<HWND, String> {
        static OWNER: OnceLock<Mutex<Option<usize>>> = OnceLock::new();
        let slot = OWNER.get_or_init(|| Mutex::new(None));
        let mut guard = slot.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(hwnd) = *guard {
            return Ok(hwnd as HWND);
        }
        let (tx, rx) = std::sync::mpsc::channel::<usize>();
        std::thread::Builder::new()
            .name("clipboard-owner".to_string())
            .spawn(move || {
                let class: Vec<u16> = "STATIC\0".encode_utf16().collect();
                let hwnd = unsafe {
                    CreateWindowExW(
                        0,
                        class.as_ptr(),
                        std::ptr::null(),
                        0,
                        0,
                        0,
                        0,
                        0,
                        HWND_MESSAGE as HWND,
                        std::ptr::null_mut(),
                        GetModuleHandleW(std::ptr::null()),
                        std::ptr::null_mut(),
                    )
                };
                if tx.send(hwnd as usize).is_err() || hwnd.is_null() {
                    return;
                }
                // Pump ownership notifications (WM_DESTROYCLIPBOARD
                // and friends) for the life of the process. The
                // MSG layout is opaque here: an oversized buffer
                // is enough for GetMessageW to fill.
                loop {
                    let mut msg = [0usize; 8];
                    let got = unsafe {
                        GetMessageW(msg.as_mut_ptr() as *mut c_void, std::ptr::null_mut(), 0, 0)
                    };
                    if got <= 0 {
                        break;
                    }
                    unsafe {
                        TranslateMessage(msg.as_ptr() as *const c_void);
                        DispatchMessageW(msg.as_ptr() as *const c_void);
                    }
                }
            })
            .map_err(|e| format!("could not start clipboard owner thread: {}", e))?;
        let hwnd = rx
            .recv()
            .map_err(|_| "clipboard owner thread died".to_string())?;
        if hwnd == 0 {
            return Err("could not create clipboard owner window".to_string());
        }
        *guard = Some(hwnd);
        Ok(hwnd as HWND)
    }

    #[link(name = "kernel32")]
    extern "C" {
        fn GlobalAlloc(flags: c_uint, bytes: usize) -> HGLOBAL;
        fn GlobalFree(mem: HGLOBAL) -> HGLOBAL;
        fn GlobalLock(mem: HGLOBAL) -> *mut c_void;
        fn GlobalUnlock(mem: HGLOBAL) -> BOOL;
        fn GlobalSize(mem: HGLOBAL) -> usize;
    }

    pub struct SystemClipboard;

    impl SystemClipboard {
        pub fn new() -> SystemClipboard {
            SystemClipboard
        }
    }

    /// Open the clipboard, retrying briefly: another application
    /// may hold it open for a moment while copying.
    fn open_clipboard() -> Result<(), String> {
        let owner = owner_hwnd()?;
        for _ in 0..10 {
            if unsafe { OpenClipboard(owner) } != 0 {
                return Ok(());
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        Err("could not open the Windows clipboard".to_string())
    }

    impl super::ClipboardBackend for SystemClipboard {
        fn get_text(&self) -> Result<Option<String>, String> {
            open_clipboard()?;
            let result = (|| {
                if unsafe { IsClipboardFormatAvailable(CF_UNICODETEXT) } == 0 {
                    return Ok(None);
                }
                let handle = unsafe { GetClipboardData(CF_UNICODETEXT) };
                if handle.is_null() {
                    return Ok(None);
                }
                let size = unsafe { GlobalSize(handle) };
                if size > MAX_READ_BYTES {
                    return Err(format!(
                        "clipboard text is too large to sync (max {} bytes)",
                        super::MAX_CLIPBOARD_TEXT
                    ));
                }
                let ptr = unsafe { GlobalLock(handle) } as *const u16;
                if ptr.is_null() {
                    return Err("could not lock clipboard data".to_string());
                }
                let units = size / 2;
                let slice = unsafe { std::slice::from_raw_parts(ptr, units) };
                let end = slice.iter().position(|u| *u == 0).unwrap_or(units);
                let text = String::from_utf16_lossy(&slice[..end]).to_string();
                unsafe { GlobalUnlock(handle) };
                Ok(Some(text))
            })();
            unsafe { CloseClipboard() };
            result
        }

        fn set_text(&self, text: &str) -> Result<(), String> {
            let mut wide: Vec<u16> = text.encode_utf16().collect();
            wide.push(0);
            let bytes = wide.len() * 2;
            let mem = unsafe { GlobalAlloc(GMEM_MOVEABLE, bytes) };
            if mem.is_null() {
                return Err("could not allocate clipboard memory".to_string());
            }
            let ptr = unsafe { GlobalLock(mem) } as *mut u16;
            if ptr.is_null() {
                unsafe { GlobalFree(mem) };
                return Err("could not lock clipboard memory".to_string());
            }
            unsafe {
                std::ptr::copy_nonoverlapping(wide.as_ptr(), ptr, wide.len());
                GlobalUnlock(mem);
            }
            if let Err(e) = open_clipboard() {
                unsafe { GlobalFree(mem) };
                return Err(e);
            }
            let ok = unsafe {
                EmptyClipboard() != 0 && !SetClipboardData(CF_UNICODETEXT, mem).is_null()
            };
            unsafe { CloseClipboard() };
            if ok {
                // The system owns `mem` now; do not free it.
                Ok(())
            } else {
                unsafe { GlobalFree(mem) };
                Err("could not set the Windows clipboard".to_string())
            }
        }
    }
}

#[cfg(not(any(target_os = "linux", windows)))]
mod platform {
    pub struct SystemClipboard;

    impl SystemClipboard {
        pub fn new() -> SystemClipboard {
            SystemClipboard
        }
    }

    impl super::ClipboardBackend for SystemClipboard {
        fn get_text(&self) -> Result<Option<String>, String> {
            Err("clipboard sync is not implemented on this platform".to_string())
        }

        fn set_text(&self, _text: &str) -> Result<(), String> {
            Err("clipboard sync is not implemented on this platform".to_string())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Windows only: writing must actually land. With
    /// `OpenClipboard(NULL)` the owner became NULL and
    /// `SetClipboardData` failed, so set-then-get never
    /// round-tripped; the message-only owner window fixes it.
    #[cfg(windows)]
    #[test]
    fn windows_clipboard_set_get_round_trip() {
        let clip = SystemClipboard::new();
        clip.set_text("yuanqi-clipboard-probe").unwrap();
        assert_eq!(
            clip.get_text().unwrap().as_deref(),
            Some("yuanqi-clipboard-probe")
        );
        clip.set_text("").unwrap();
        assert_eq!(clip.get_text().unwrap().as_deref(), Some(""));
    }

    #[test]
    fn validate_size_and_utf8() {
        assert_eq!(validate_clipboard_bytes(b"hello").unwrap(), "hello");
        assert_eq!(validate_clipboard_bytes(b"").unwrap(), "");
        let exact = vec![b'a'; MAX_CLIPBOARD_TEXT];
        assert!(validate_clipboard_bytes(&exact).is_ok());
        let over = vec![b'a'; MAX_CLIPBOARD_TEXT + 1];
        assert_eq!(
            validate_clipboard_bytes(&over),
            Err(ClipboardError::TooLarge {
                len: MAX_CLIPBOARD_TEXT + 1
            })
        );
        assert_eq!(
            validate_clipboard_bytes(&[0xff, 0xfe]),
            Err(ClipboardError::InvalidUtf8)
        );
        // The cap is bytes: 3-byte characters reach it sooner.
        let text = "\u{4e16}".repeat(MAX_CLIPBOARD_TEXT / 3 + 1);
        assert!(text.len() > MAX_CLIPBOARD_TEXT);
        assert!(matches!(
            validate_clipboard_bytes(text.as_bytes()),
            Err(ClipboardError::TooLarge { .. })
        ));
    }

    #[test]
    fn disabled_never_touches_clipboard() {
        let backend = MemoryClipboard::new();
        backend.set_local(Some("secret".to_string()));
        let engine = Mutex::new(SyncEngine::new());
        assert_eq!(
            poll_local(&engine, &backend).unwrap(),
            LocalOutcome::Disabled
        );
        assert_eq!(backend.read_count(), 0, "disabled sync must not read");
        assert_eq!(
            apply_remote(&engine, &backend, b"from peer").unwrap(),
            RemoteOutcome::Disabled
        );
        assert_eq!(backend.write_count(), 0, "disabled sync must not write");
        assert_eq!(backend.text().as_deref(), Some("secret"));
    }

    #[test]
    fn enable_baselines_then_changes_send_once() {
        let backend = MemoryClipboard::new();
        backend.set_local(Some("already there".to_string()));
        let engine = Mutex::new(SyncEngine::new());
        enable_with_baseline(&engine, &backend).unwrap();
        // Pre-existing content is not pushed.
        assert_eq!(
            poll_local(&engine, &backend).unwrap(),
            LocalOutcome::Unchanged
        );
        backend.set_local(Some("new copy".to_string()));
        assert_eq!(
            poll_local(&engine, &backend).unwrap(),
            LocalOutcome::Send("new copy".to_string())
        );
        // Same value again: no re-send.
        assert_eq!(
            poll_local(&engine, &backend).unwrap(),
            LocalOutcome::Unchanged
        );
        // Clearing (empty text) syncs as empty.
        backend.set_local(Some(String::new()));
        assert_eq!(
            poll_local(&engine, &backend).unwrap(),
            LocalOutcome::Send(String::new())
        );
        // No text at all (image copied) sends nothing, and
        // copying the same text again after it re-sends.
        backend.set_local(None);
        assert_eq!(
            poll_local(&engine, &backend).unwrap(),
            LocalOutcome::Unchanged
        );
        backend.set_local(Some(String::new()));
        assert_eq!(
            poll_local(&engine, &backend).unwrap(),
            LocalOutcome::Send(String::new())
        );
    }

    #[test]
    fn oversize_local_dropped_once_not_spammed() {
        let backend = MemoryClipboard::new();
        let engine = Mutex::new(SyncEngine::new());
        enable_with_baseline(&engine, &backend).unwrap();
        backend.set_local(Some("a".repeat(MAX_CLIPBOARD_TEXT + 1)));
        assert_eq!(
            poll_local(&engine, &backend).unwrap(),
            LocalOutcome::TooLarge {
                len: MAX_CLIPBOARD_TEXT + 1
            }
        );
        assert_eq!(
            poll_local(&engine, &backend).unwrap(),
            LocalOutcome::Unchanged,
            "same oversize value must not be re-reported every poll"
        );
        backend.set_local(Some("small again".to_string()));
        assert_eq!(
            poll_local(&engine, &backend).unwrap(),
            LocalOutcome::Send("small again".to_string())
        );
    }

    #[test]
    fn remote_write_suppresses_echo() {
        let backend = MemoryClipboard::new();
        backend.set_local(Some("mine".to_string()));
        let engine = Mutex::new(SyncEngine::new());
        enable_with_baseline(&engine, &backend).unwrap();
        assert_eq!(
            apply_remote(&engine, &backend, b"from peer").unwrap(),
            RemoteOutcome::Write("from peer".to_string())
        );
        assert_eq!(backend.text().as_deref(), Some("from peer"));
        // The watcher now sees the peer's text locally: no echo.
        assert_eq!(
            poll_local(&engine, &backend).unwrap(),
            LocalOutcome::Unchanged
        );
        // Peer re-sending the same value is also a no-op.
        assert_eq!(
            apply_remote(&engine, &backend, b"from peer").unwrap(),
            RemoteOutcome::Unchanged
        );
        assert_eq!(backend.write_count(), 1);
    }

    #[test]
    fn remote_oversize_and_invalid_utf8_dropped() {
        let backend = MemoryClipboard::new();
        backend.set_local(Some("keep me".to_string()));
        let engine = Mutex::new(SyncEngine::new());
        enable_with_baseline(&engine, &backend).unwrap();
        let over = vec![b'a'; MAX_CLIPBOARD_TEXT + 1];
        assert_eq!(
            apply_remote(&engine, &backend, &over).unwrap(),
            RemoteOutcome::TooLarge {
                len: MAX_CLIPBOARD_TEXT + 1
            }
        );
        assert_eq!(
            apply_remote(&engine, &backend, &[0xff, 0x00, 0xfe]).unwrap(),
            RemoteOutcome::InvalidUtf8
        );
        assert_eq!(backend.write_count(), 0);
        assert_eq!(backend.text().as_deref(), Some("keep me"));
    }

    #[test]
    fn two_endpoints_round_trip_without_loops() {
        // Wire two engines/backends directly: whatever A sends is
        // applied to B and vice versa, exactly like the frames.
        let a_backend = Arc::new(MemoryClipboard::new());
        let b_backend = Arc::new(MemoryClipboard::new());
        let a_engine = Mutex::new(SyncEngine::new());
        let b_engine = Mutex::new(SyncEngine::new());
        enable_with_baseline(&a_engine, a_backend.as_ref()).unwrap();
        enable_with_baseline(&b_engine, b_backend.as_ref()).unwrap();

        a_backend.set_local(Some("copy on A".to_string()));
        let LocalOutcome::Send(text) = poll_local(&a_engine, a_backend.as_ref()).unwrap() else {
            panic!("A should send");
        };
        assert_eq!(
            apply_remote(&b_engine, b_backend.as_ref(), text.as_bytes()).unwrap(),
            RemoteOutcome::Write("copy on A".to_string())
        );
        assert_eq!(b_backend.text().as_deref(), Some("copy on A"));
        // B must not echo it back.
        assert_eq!(
            poll_local(&b_engine, b_backend.as_ref()).unwrap(),
            LocalOutcome::Unchanged
        );

        b_backend.set_local(Some("copy on B".to_string()));
        let LocalOutcome::Send(text) = poll_local(&b_engine, b_backend.as_ref()).unwrap() else {
            panic!("B should send");
        };
        assert_eq!(
            apply_remote(&a_engine, a_backend.as_ref(), text.as_bytes()).unwrap(),
            RemoteOutcome::Write("copy on B".to_string())
        );
        assert_eq!(a_backend.text().as_deref(), Some("copy on B"));
        assert_eq!(
            poll_local(&a_engine, a_backend.as_ref()).unwrap(),
            LocalOutcome::Unchanged
        );
    }

    struct FailingWriteBackend {
        inner: MemoryClipboard,
    }

    impl ClipboardBackend for FailingWriteBackend {
        fn get_text(&self) -> Result<Option<String>, String> {
            self.inner.get_text()
        }
        fn set_text(&self, _text: &str) -> Result<(), String> {
            Err("clipboard unavailable".to_string())
        }
    }

    #[test]
    fn failed_remote_write_does_not_echo_old_value() {
        let backend = FailingWriteBackend {
            inner: MemoryClipboard::new(),
        };
        backend.inner.set_local(Some("old local".to_string()));
        let engine = Mutex::new(SyncEngine::new());
        enable_with_baseline(&engine, &backend).unwrap();
        assert!(apply_remote(&engine, &backend, b"from peer").is_err());
        // The old local value is still the baseline: the watcher
        // must not treat it as a fresh copy and send it back.
        assert_eq!(
            poll_local(&engine, &backend).unwrap(),
            LocalOutcome::Unchanged
        );
    }

    #[test]
    fn watcher_sends_changes_and_stops() {
        let backend = Arc::new(MemoryClipboard::new());
        let engine = Arc::new(Mutex::new(SyncEngine::new()));
        enable_with_baseline(&engine, backend.as_ref()).unwrap();
        let (tx, rx) = std::sync::mpsc::channel::<String>();
        let mut watcher = spawn_watcher(
            backend.clone() as Arc<dyn ClipboardBackend>,
            engine.clone(),
            Duration::from_millis(20),
            move |text| {
                let _ = tx.send(text);
            },
            |_| {},
        );
        backend.set_local(Some("watched copy".to_string()));
        assert_eq!(
            rx.recv_timeout(Duration::from_secs(5)).unwrap(),
            "watched copy"
        );
        // Disabling the engine stops sends even though the
        // watcher thread is still running.
        engine.lock().unwrap().disable();
        backend.set_local(Some("while disabled".to_string()));
        assert!(rx.recv_timeout(Duration::from_millis(300)).is_err());
        watcher.stop();
    }

    #[test]
    fn disable_forgets_baseline() {
        let backend = MemoryClipboard::new();
        backend.set_local(Some("value".to_string()));
        let engine = Mutex::new(SyncEngine::new());
        enable_with_baseline(&engine, &backend).unwrap();
        engine.lock().unwrap().disable();
        assert_eq!(
            poll_local(&engine, &backend).unwrap(),
            LocalOutcome::Disabled
        );
        // Re-enabling baselines whatever is there then.
        enable_with_baseline(&engine, &backend).unwrap();
        assert_eq!(
            poll_local(&engine, &backend).unwrap(),
            LocalOutcome::Unchanged
        );
    }
}
