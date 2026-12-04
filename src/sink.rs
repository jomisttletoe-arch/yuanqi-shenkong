//! Bounded frame sink: the backpressure core of the control channel.
//!
//! Every control connection has exactly one writer task owning the
//! socket write half. Producers hand frames to a cloneable
//! [`FrameSink`] instead of writing inline:
//!
//! - **Control channel** (capacity 64): keepalives, acks, requests,
//!   stops. [`FrameSink::send_control`] awaits capacity.
//! - **Data channel** (capacity 64): bulk frames (stream/file/shell
//!   data, plus the terminal frames that must stay ordered behind
//!   them). Originating producers (socket pumps, file readers) await
//!   [`FrameSink::send_data`], which pauses reading their source —
//!   true backpressure. Relay paths use
//!   [`FrameSink::try_send_data`] and close the stream/transfer on
//!   [`SinkError::Full`] instead of blocking a dispatch loop or
//!   growing memory.
//! - **Desktop mailbox**: one slot per desktop session id holding
//!   only the latest frame. [`FrameSink::send_desktop`] never blocks;
//!   a stale frame is overwritten, never queued.
//!
//! The writer drains with biased priority: control first, then data,
//! then the desktop mailbox. Sending `DesktopStop` via
//! `send_control` also clears that session's mailbox entry, so a
//! queued frame cannot be delivered after the stop.
//!
//! One ordering exception: terminal frames that must not overtake
//! the data they terminate (`StreamClose`, `StreamCloseWrite`,
//! `FileDataEnd`, `ShellExit`) are routed into the data channel even
//! when sent via `send_control`. Without this, a half-close reply
//! queued as data would arrive after the close that kills its
//! stream.
//!
//! [`FrameSink::close`] stops new sends and lets the writer flush
//! what is already queued (control first, desktop mailbox dropped)
//! before shutting the socket down. Callers that cannot wait should
//! await the writer handle with a timeout and then abort it.

use crate::protocol::{write_frame_counted, Frame};
use crate::stats::TrafficCounters;
use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use tokio::io::AsyncWriteExt;
use tokio::net::tcp::OwnedWriteHalf;
use tokio::sync::{mpsc, Notify};
use tokio::task::JoinHandle;

/// Capacity of the control channel.
pub const CONTROL_CAPACITY: usize = 64;
/// Capacity of the data channel.
pub const DATA_CAPACITY: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SinkError {
    /// The writer is gone or the sink was closed.
    Closed,
    /// The bounded channel has no room right now.
    Full,
}

impl fmt::Display for SinkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SinkError::Closed => write!(f, "frame sink closed"),
            SinkError::Full => write!(f, "frame sink full"),
        }
    }
}

impl std::error::Error for SinkError {}

/// Latest-frame mailbox for desktop sessions, shared between the
/// sink clones and the writer task.
struct Mailbox {
    frames: Mutex<HashMap<u32, Frame>>,
    notify: Notify,
}

impl Mailbox {
    fn new() -> Self {
        Mailbox {
            frames: Mutex::new(HashMap::new()),
            notify: Notify::new(),
        }
    }

    fn put(&self, session_id: u32, frame: Frame) {
        self.frames
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(session_id, frame);
        // notify_one stores a permit when nobody is waiting yet, so
        // a frame put before the writer parks is not missed.
        self.notify.notify_one();
    }

    fn clear(&self, session_id: u32) {
        self.frames
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&session_id);
    }

    fn clear_all(&self) {
        self.frames.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }

    /// Take one pending frame (lowest session id, for determinism).
    /// If more remain, re-notify so the writer comes back after
    /// re-checking the control/data channels.
    fn take_one(&self) -> Option<Frame> {
        let mut frames = self.frames.lock().unwrap_or_else(|e| e.into_inner());
        let key = frames.keys().min().copied()?;
        let frame = frames.remove(&key);
        if !frames.is_empty() {
            self.notify.notify_one();
        }
        frame
    }

    fn is_empty(&self) -> bool {
        self.frames.lock().unwrap_or_else(|e| e.into_inner()).is_empty()
    }
}

/// Close flag shared between sink clones and the writer.
struct CloseState {
    closed: AtomicBool,
    notify: Notify,
}

impl CloseState {
    fn new() -> Self {
        CloseState {
            closed: AtomicBool::new(false),
            notify: Notify::new(),
        }
    }

    fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
        self.notify.notify_waiters();
    }

    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }
}

/// Cloneable handle for sending frames to one peer. See module docs.
#[derive(Clone)]
pub struct FrameSink {
    control_tx: mpsc::Sender<Frame>,
    data_tx: mpsc::Sender<Frame>,
    mailbox: Arc<Mailbox>,
    close_state: Arc<CloseState>,
}

impl fmt::Debug for FrameSink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "FrameSink {{ closed: {} }}", self.close_state.is_closed())
    }
}

impl FrameSink {
    fn new(
        control_tx: mpsc::Sender<Frame>,
        data_tx: mpsc::Sender<Frame>,
        mailbox: Arc<Mailbox>,
        close_state: Arc<CloseState>,
    ) -> Self {
        FrameSink {
            control_tx,
            data_tx,
            mailbox,
            close_state,
        }
    }

    /// Send a control frame, awaiting channel capacity.
    /// `DesktopStop` also clears that session's desktop mailbox.
    /// Terminal stream/file/shell frames are ordered behind data
    /// (see module docs).
    pub async fn send_control(&self, frame: Frame) -> Result<(), SinkError> {
        if let Frame::DesktopStop { session_id } = frame {
            self.mailbox.clear(session_id);
        }
        match frame {
            Frame::StreamClose { .. }
            | Frame::StreamCloseWrite { .. }
            | Frame::FileDataEnd { .. }
            | Frame::ShellExit { .. } => self.send_await(&self.data_tx, frame).await,
            frame => self.send_await(&self.control_tx, frame).await,
        }
    }

    /// Send a data frame, awaiting channel capacity. Originating
    /// producers use this so a slow peer pauses their source.
    pub async fn send_data(&self, frame: Frame) -> Result<(), SinkError> {
        self.send_await(&self.data_tx, frame).await
    }

    async fn send_await(
        &self,
        tx: &mpsc::Sender<Frame>,
        frame: Frame,
    ) -> Result<(), SinkError> {
        if self.close_state.is_closed() {
            return Err(SinkError::Closed);
        }
        let notified = self.close_state.notify.notified();
        tokio::pin!(notified);
        // Enable before re-checking the flag so a close racing this
        // send cannot be missed.
        notified.as_mut().enable();
        if self.close_state.is_closed() {
            return Err(SinkError::Closed);
        }
        tokio::select! {
            biased;
            _ = &mut notified => Err(SinkError::Closed),
            r = tx.send(frame) => r.map_err(|_| SinkError::Closed),
        }
    }

    /// Try to send a data frame without waiting. Relay paths use
    /// this and close the stream/transfer on `Full`.
    pub fn try_send_data(&self, frame: Frame) -> Result<(), SinkError> {
        if self.close_state.is_closed() {
            return Err(SinkError::Closed);
        }
        self.data_tx.try_send(frame).map_err(|e| match e {
            mpsc::error::TrySendError::Full(_) => SinkError::Full,
            mpsc::error::TrySendError::Closed(_) => SinkError::Closed,
        })
    }

    /// Queue a desktop frame in the latest-only mailbox for its
    /// session. Never blocks; an unsent older frame for the same
    /// session is overwritten. Non-DesktopFrame frames are ignored.
    pub fn send_desktop(&self, frame: Frame) {
        if self.close_state.is_closed() {
            return;
        }
        if let Frame::DesktopFrame { session_id, .. } = frame {
            self.mailbox.put(session_id, frame);
        }
    }

    /// Stop accepting new frames. The writer flushes already-queued
    /// control/data frames, drops the desktop mailbox, then shuts
    /// the socket down.
    pub fn close(&self) {
        self.mailbox.clear_all();
        self.close_state.close();
    }

    /// True after [`FrameSink::close`] or after the writer died.
    pub fn is_closed(&self) -> bool {
        self.close_state.is_closed()
    }
}

/// Spawn the writer task for one control connection and return its
/// sink plus the task handle. Await the handle (with a timeout, then
/// abort) during teardown.
pub fn spawn_writer(w: OwnedWriteHalf) -> (FrameSink, JoinHandle<()>) {
    spawn_writer_with_stats(w, None)
}

/// Like [`spawn_writer`], but every frame the writer puts on the
/// wire is added to `stats` as upload bytes. Counting happens in
/// the writer task after a successful write, so queued-but-unsent
/// frames (including overwritten desktop frames) never count and
/// the bounded-channel backpressure is untouched.
pub fn spawn_writer_with_stats(
    w: OwnedWriteHalf,
    stats: Option<Arc<TrafficCounters>>,
) -> (FrameSink, JoinHandle<()>) {
    let (control_tx, control_rx) = mpsc::channel(CONTROL_CAPACITY);
    let (data_tx, data_rx) = mpsc::channel(DATA_CAPACITY);
    let mailbox = Arc::new(Mailbox::new());
    let close_state = Arc::new(CloseState::new());
    let sink = FrameSink::new(
        control_tx,
        data_tx,
        mailbox.clone(),
        close_state.clone(),
    );
    let handle = tokio::spawn(writer_loop(
        w,
        control_rx,
        data_rx,
        mailbox,
        close_state,
        stats,
    ));
    (sink, handle)
}

/// Write one frame, accounting its wire bytes as upload traffic.
async fn write_counted(
    writer: &mut OwnedWriteHalf,
    frame: &Frame,
    stats: &Option<Arc<TrafficCounters>>,
) -> std::io::Result<()> {
    let bytes = write_frame_counted(writer, frame).await?;
    if let Some(stats) = stats {
        stats.add_up(bytes as u64);
    }
    Ok(())
}

async fn writer_loop(
    mut writer: OwnedWriteHalf,
    mut control_rx: mpsc::Receiver<Frame>,
    mut data_rx: mpsc::Receiver<Frame>,
    mailbox: Arc<Mailbox>,
    close_state: Arc<CloseState>,
    stats: Option<Arc<TrafficCounters>>,
) {
    let mut control_open = true;
    let mut data_open = true;
    'outer: loop {
        // Fast path with strict priority: control, then data, then
        // one desktop frame, without parking.
        match control_rx.try_recv() {
            Ok(frame) => {
                if write_counted(&mut writer, &frame, &stats).await.is_err() {
                    break 'outer;
                }
                continue 'outer;
            }
            Err(mpsc::error::TryRecvError::Disconnected) => control_open = false,
            Err(mpsc::error::TryRecvError::Empty) => {}
        }
        match data_rx.try_recv() {
            Ok(frame) => {
                if write_counted(&mut writer, &frame, &stats).await.is_err() {
                    break 'outer;
                }
                continue 'outer;
            }
            Err(mpsc::error::TryRecvError::Disconnected) => data_open = false,
            Err(mpsc::error::TryRecvError::Empty) => {}
        }
        if close_state.is_closed() {
            // Graceful close: queues are drained (try_recv above
            // found nothing), desktop mailbox was dropped by close().
            break 'outer;
        }
        if !control_open && !data_open {
            // All sink clones dropped: flush one last desktop frame
            // batch, then finish.
            if let Some(frame) = mailbox.take_one() {
                if write_counted(&mut writer, &frame, &stats).await.is_err() {
                    break 'outer;
                }
                continue 'outer;
            }
            break 'outer;
        }
        if !mailbox.is_empty() {
            if let Some(frame) = mailbox.take_one() {
                if write_counted(&mut writer, &frame, &stats).await.is_err() {
                    break 'outer;
                }
                continue 'outer;
            }
        }
        // Park until something arrives or the sink closes.
        let close_notified = close_state.notify.notified();
        tokio::pin!(close_notified);
        close_notified.as_mut().enable();
        if close_state.is_closed() {
            continue 'outer;
        }
        tokio::select! {
            biased;
            frame = control_rx.recv(), if control_open => {
                match frame {
                    Some(frame) => {
                        if write_counted(&mut writer, &frame, &stats).await.is_err() {
                            break 'outer;
                        }
                    }
                    None => control_open = false,
                }
            }
            frame = data_rx.recv(), if data_open => {
                match frame {
                    Some(frame) => {
                        if write_counted(&mut writer, &frame, &stats).await.is_err() {
                            break 'outer;
                        }
                    }
                    None => data_open = false,
                }
            }
            _ = mailbox.notify.notified() => {}
            _ = &mut close_notified => {}
        }
    }
    // Wake any producers still awaiting capacity and make future
    // sends fail fast.
    close_state.close();
    let _ = writer.shutdown().await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::read_frame;
    use tokio::net::{TcpListener, TcpStream};

    fn detached_sink() -> (FrameSink, mpsc::Receiver<Frame>, mpsc::Receiver<Frame>) {
        let (control_tx, control_rx) = mpsc::channel(CONTROL_CAPACITY);
        let (data_tx, data_rx) = mpsc::channel(DATA_CAPACITY);
        let sink = FrameSink::new(
            control_tx,
            data_tx,
            Arc::new(Mailbox::new()),
            Arc::new(CloseState::new()),
        );
        (sink, control_rx, data_rx)
    }

    fn desktop_frame(session_id: u32, seq: u32) -> Frame {
        Frame::DesktopFrame {
            session_id,
            seq,
            width: 2,
            height: 2,
            format: 1,
            data: vec![seq as u8],
        }
    }

    #[test]
    fn desktop_mailbox_keeps_latest_only() {
        let (sink, _c, _d) = detached_sink();
        sink.send_desktop(desktop_frame(7, 1));
        sink.send_desktop(desktop_frame(7, 2));
        sink.send_desktop(desktop_frame(8, 1));
        match sink.mailbox.take_one() {
            Some(Frame::DesktopFrame { session_id, seq, .. }) => {
                assert_eq!((session_id, seq), (7, 2));
            }
            other => panic!("wrong frame: {:?}", other),
        }
        match sink.mailbox.take_one() {
            Some(Frame::DesktopFrame { session_id, seq, .. }) => {
                assert_eq!((session_id, seq), (8, 1));
            }
            other => panic!("wrong frame: {:?}", other),
        }
        assert!(sink.mailbox.take_one().is_none());
    }

    #[tokio::test]
    async fn desktop_stop_clears_mailbox() {
        let (sink, mut control_rx, _d) = detached_sink();
        sink.send_desktop(desktop_frame(7, 1));
        sink.send_control(Frame::DesktopStop { session_id: 7 }).await.unwrap();
        assert!(sink.mailbox.take_one().is_none());
        assert!(matches!(control_rx.recv().await, Some(Frame::DesktopStop { session_id: 7 })));
    }

    #[tokio::test]
    async fn terminal_frames_ordered_behind_data() {
        let (sink, mut control_rx, mut data_rx) = detached_sink();
        sink.send_data(Frame::StreamData { stream_id: 1, data: b"reply".to_vec() })
            .await
            .unwrap();
        sink.send_control(Frame::StreamClose { stream_id: 1 }).await.unwrap();
        sink.send_control(Frame::Ping).await.unwrap();
        // Close lands in the data channel behind the reply; Ping
        // stays on the control channel.
        assert!(matches!(data_rx.recv().await, Some(Frame::StreamData { .. })));
        assert!(matches!(data_rx.recv().await, Some(Frame::StreamClose { stream_id: 1 })));
        assert!(matches!(control_rx.recv().await, Some(Frame::Ping)));
    }

    #[test]
    fn try_send_data_reports_full() {
        let (sink, _c, _d) = detached_sink();
        for i in 0..DATA_CAPACITY {
            sink.try_send_data(Frame::StreamData { stream_id: 1, data: vec![i as u8] })
                .unwrap();
        }
        assert_eq!(
            sink.try_send_data(Frame::StreamData { stream_id: 1, data: vec![] }),
            Err(SinkError::Full)
        );
        sink.close();
        assert_eq!(
            sink.try_send_data(Frame::StreamData { stream_id: 1, data: vec![] }),
            Err(SinkError::Closed)
        );
    }

    #[tokio::test]
    async fn writer_delivers_control_data_desktop_and_flushes_on_close() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr).await.unwrap();
        let (server_side, _) = listener.accept().await.unwrap();
        let (_r, w) = server_side.into_split();
        let (sink, writer_task) = spawn_writer(w);
        let (mut client_r, _client_w) = client.into_split();

        sink.send_data(Frame::StreamData { stream_id: 1, data: b"hello".to_vec() })
            .await
            .unwrap();
        sink.send_desktop(desktop_frame(3, 1));
        sink.send_control(Frame::Ping).await.unwrap();

        // All queued frames arrive (order across channels may vary).
        let mut seen = Vec::new();
        for _ in 0..3 {
            let frame = tokio::time::timeout(
                std::time::Duration::from_secs(5),
                read_frame(&mut client_r),
            )
            .await
            .unwrap()
            .unwrap()
            .expect("frame");
            seen.push(format!("{:?}", frame));
        }
        assert_eq!(seen.len(), 3, "frames: {:?}", seen);

        // A queued control frame is flushed even when close follows
        // immediately; then the socket reaches EOF.
        sink.send_control(Frame::Pong).await.unwrap();
        sink.close();
        assert_eq!(sink.send_control(Frame::Ping).await, Err(SinkError::Closed));
        let frame = read_frame(&mut client_r).await.unwrap().expect("flushed pong");
        assert!(matches!(frame, Frame::Pong));
        assert!(read_frame(&mut client_r).await.unwrap().is_none());
        tokio::time::timeout(std::time::Duration::from_secs(5), writer_task)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn writer_counts_wire_bytes_as_upload() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr).await.unwrap();
        let (server_side, _) = listener.accept().await.unwrap();
        let (_r, w) = server_side.into_split();
        let stats = TrafficCounters::new();
        let (sink, writer_task) = spawn_writer_with_stats(w, Some(stats.clone()));
        let (mut client_r, _client_w) = client.into_split();

        sink.send_data(Frame::StreamData {
            stream_id: 1,
            data: vec![7u8; 100],
        })
        .await
        .unwrap();
        sink.send_control(Frame::Ping).await.unwrap();
        // Read both frames off the wire; each read reports its
        // wire length, and the upload counter must match the sum.
        let mut wire = 0usize;
        for _ in 0..2 {
            let (_frame, bytes) =
                crate::protocol::read_frame_counted(&mut client_r)
                    .await
                    .unwrap()
                    .expect("frame");
            wire += bytes;
        }
        assert!(wire > 100, "wire bytes include framing: {}", wire);
        assert_eq!(stats.snapshot().up_bytes, wire as u64);
        assert_eq!(stats.snapshot().down_bytes, 0);
        sink.close();
        tokio::time::timeout(std::time::Duration::from_secs(5), writer_task)
            .await
            .unwrap()
            .unwrap();
    }
}
