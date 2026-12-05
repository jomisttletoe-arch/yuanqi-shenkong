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
//!   true backpressure. Relay paths (a dispatch loop forwarding
//!   frames to another connection) await capacity for a bounded
//!   [`RELAY_WAIT`] via [`FrameSink::send_data_timeout`]: the wait
//!   propagates backpressure to the sender instead of dropping a
//!   healthy bulk transfer the moment a queue fills, and only a
//!   consumer stuck past the bound loses its stream/transfer
//!   ([`SinkError::Full`]). Memory stays bounded either way.
//! - **Desktop mailbox**: per desktop session id, full frames
//!   (PNG/JPEG) coalesce to the latest only, while diff frames
//!   queue in chain order up to a small cap. On overflow the
//!   whole diff queue for the session is dropped (an incoming
//!   keyframe is kept): once one delta is lost every later delta
//!   is undecodable until a keyframe, so shipping them would
//!   only waste the bandwidth the viewer is already short of.
//!   The drop is reported so the producer requests a keyframe
//!   and the chain restarts clean. [`FrameSink::send_desktop`]
//!   never blocks.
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

use crate::protocol::{write_frame, Frame};
use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, Notify};
use tokio::task::JoinHandle;

/// Capacity of the control channel.
pub const CONTROL_CAPACITY: usize = 64;
/// Capacity of the data channel.
pub const DATA_CAPACITY: usize = 64;
/// How long a relay path waits for data-channel capacity before
/// declaring the consumer stuck and closing the stream/transfer.
/// Below the 20 s ping interval and 60 s idle timeout, so a wedged
/// consumer is cut before keepalives are starved for good; far
/// above the milliseconds a healthy queue needs to drain.
pub const RELAY_WAIT: std::time::Duration = std::time::Duration::from_secs(15);
/// DesktopFrame format byte for the lossless diff payload.
const DESKTOP_FORMAT_DIFF: u8 = 2;
/// Per-session diff queue caps in the desktop mailbox. Kept
/// shallow on purpose (latency over smoothness): four frames at
/// 30 fps is ~130 ms of queueing worst case, and overflow drops
/// the whole stale chain + requests a keyframe instead of
/// letting the viewer fall seconds behind. The capture side
/// also adapts fps/quality/resolution down under pressure
/// (see desktop::Adaptive), so overflow is the last resort,
/// not the steady state.
const DESKTOP_QUEUE_CAP_FRAMES: usize = 4;
const DESKTOP_QUEUE_CAP_BYTES: usize = 8 * 1024 * 1024;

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

/// Desktop mailbox shared between the sink clones and the writer
/// task: one queue per session (see module docs).
struct Mailbox {
    frames: Mutex<HashMap<u32, VecDeque<Frame>>>,
    notify: Notify,
}

/// True when `frame` is a diff keyframe (payload flags bit 0,
/// see diff.rs): self-contained, no reference needed.
fn is_diff_keyframe(frame: &Frame) -> bool {
    matches!(
        frame,
        Frame::DesktopFrame { format, data, .. }
            if *format == DESKTOP_FORMAT_DIFF
                && data.len() >= 2
                && data[1] & 0x01 != 0
    )
}

impl Mailbox {
    fn new() -> Self {
        Mailbox {
            frames: Mutex::new(HashMap::new()),
            notify: Notify::new(),
        }
    }

    /// Returns true when an unsent frame for the session was
    /// dropped. Diff-frame producers use this to request a
    /// keyframe, since the dropped frame may be the base of the
    /// next delta. Full frames coalesce latest-only; diff frames
    /// queue in order up to the caps, and on overflow the whole
    /// diff queue (plus the incoming delta) is dropped instead
    /// of just the oldest — see the module docs.
    fn put(&self, session_id: u32, frame: Frame) -> bool {
        let format = match &frame {
            Frame::DesktopFrame { format, .. } => *format,
            _ => return false,
        };
        let mut frames = self.frames.lock().unwrap_or_else(|e| e.into_inner());
        let queue = frames.entry(session_id).or_default();
        let mut dropped = false;
        if format != DESKTOP_FORMAT_DIFF {
            // A full frame supersedes any unsent full frame; queued
            // diff frames stay (they precede it in seq order).
            let before = queue.len();
            queue.retain(|f| {
                matches!(f, Frame::DesktopFrame { format: fmt, .. }
                    if *fmt == DESKTOP_FORMAT_DIFF)
            });
            dropped = queue.len() != before;
        }
        let incoming_keyframe = is_diff_keyframe(&frame);
        queue.push_back(frame);
        let over_cap = queue.len() > DESKTOP_QUEUE_CAP_FRAMES
            || queue
                .iter()
                .map(|f| match f {
                    Frame::DesktopFrame { data, .. } => data.len(),
                    _ => 0,
                })
                .sum::<usize>()
                > DESKTOP_QUEUE_CAP_BYTES;
        if over_cap {
            dropped = true;
            if format == DESKTOP_FORMAT_DIFF {
                // Chain broken: every queued delta (and the
                // incoming one) is undecodable now. Drop them
                // all; keep only an incoming keyframe, which
                // restarts the chain by itself. Full frames in
                // the queue are self-contained and stay.
                let incoming = queue.pop_back();
                queue.retain(|f| {
                    !matches!(f, Frame::DesktopFrame { format: fmt, .. }
                        if *fmt == DESKTOP_FORMAT_DIFF)
                });
                if incoming_keyframe {
                    if let Some(frame) = incoming {
                        queue.push_back(frame);
                    }
                }
            } else {
                while queue.len() > DESKTOP_QUEUE_CAP_FRAMES {
                    queue.pop_front();
                }
            }
        }
        drop(frames);
        // notify_one stores a permit when nobody is waiting yet, so
        // a frame put before the writer parks is not missed.
        self.notify.notify_one();
        dropped
    }

    fn clear(&self, session_id: u32) {
        self.frames
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&session_id);
    }

    fn clear_all(&self) {
        self.frames
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
    }

    /// Take one pending frame (lowest session id first, queue
    /// order within a session). If more remain, re-notify so the
    /// writer comes back after re-checking the control/data
    /// channels.
    fn take_one(&self) -> Option<Frame> {
        let mut frames = self.frames.lock().unwrap_or_else(|e| e.into_inner());
        let key = frames.keys().min().copied()?;
        let queue = frames.get_mut(&key)?;
        let frame = queue.pop_front();
        if queue.is_empty() {
            frames.remove(&key);
        }
        if !frames.is_empty() {
            self.notify.notify_one();
        }
        frame
    }

    fn is_empty(&self) -> bool {
        self.frames
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_empty()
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
    /// Process-unique sink identity. A client can hold several
    /// sinks at once (server relay + P2P direct links); sessions
    /// remember which sink owns them so replies route back over
    /// the path the request arrived on, and a dead direct link
    /// only tears down its own sessions.
    id: u64,
}

static NEXT_SINK_ID: AtomicU64 = AtomicU64::new(1);

impl fmt::Debug for FrameSink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "FrameSink {{ closed: {} }}",
            self.close_state.is_closed()
        )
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
            id: NEXT_SINK_ID.fetch_add(1, Ordering::Relaxed),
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

    async fn send_await(&self, tx: &mpsc::Sender<Frame>, frame: Frame) -> Result<(), SinkError> {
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

    /// Send a data frame, awaiting capacity for at most `wait`.
    /// Relay paths use this with [`RELAY_WAIT`]: a momentarily full
    /// queue applies backpressure to the sender; only a consumer
    /// stuck past the bound gets [`SinkError::Full`] and loses its
    /// stream/transfer.
    pub async fn send_data_timeout(
        &self,
        frame: Frame,
        wait: std::time::Duration,
    ) -> Result<(), SinkError> {
        match tokio::time::timeout(wait, self.send_data(frame)).await {
            Ok(result) => result,
            Err(_) => Err(SinkError::Full),
        }
    }

    /// Try to send a control frame without waiting: the priority
    /// lane the writer drains first. Desktop input and keyframe
    /// requests relayed by the server go here so a bulk transfer
    /// or a big desktop frame queued as data can never delay or
    /// crowd out a click; a full control channel (64) means the
    /// peer is wedged and dropping is correct.
    pub fn try_send_control(&self, frame: Frame) -> Result<(), SinkError> {
        if self.close_state.is_closed() {
            return Err(SinkError::Closed);
        }
        self.control_tx.try_send(frame).map_err(|e| match e {
            mpsc::error::TrySendError::Full(_) => SinkError::Full,
            mpsc::error::TrySendError::Closed(_) => SinkError::Closed,
        })
    }

    /// Try to send a data frame without waiting. Only for frames
    /// that may be dropped when the channel is full.
    pub fn try_send_data(&self, frame: Frame) -> Result<(), SinkError> {
        if self.close_state.is_closed() {
            return Err(SinkError::Closed);
        }
        self.data_tx.try_send(frame).map_err(|e| match e {
            mpsc::error::TrySendError::Full(_) => SinkError::Full,
            mpsc::error::TrySendError::Closed(_) => SinkError::Closed,
        })
    }

    /// Queue a desktop frame in the mailbox for its session.
    /// Never blocks. Non-DesktopFrame frames are ignored. Returns
    /// true when an unsent frame was dropped, so diff producers
    /// can request a keyframe (the dropped frame may be the base
    /// of the next delta; see diff.rs).
    pub fn send_desktop(&self, frame: Frame) -> bool {
        if self.close_state.is_closed() {
            return false;
        }
        if let Frame::DesktopFrame { session_id, .. } = frame {
            return self.mailbox.put(session_id, frame);
        }
        false
    }

    /// Stop accepting new frames. The writer flushes already-queued
    /// control/data frames, drops the desktop mailbox, then shuts
    /// the socket down.
    pub fn close(&self) {
        self.mailbox.clear_all();
        self.close_state.close();
    }

    /// Process-unique identity of this sink (clones share it).
    pub fn id(&self) -> u64 {
        self.id
    }

    /// True after [`FrameSink::close`] or after the writer died.
    pub fn is_closed(&self) -> bool {
        self.close_state.is_closed()
    }
}

/// Spawn the writer task for one control connection and return its
/// sink plus the task handle. Await the handle (with a timeout, then
/// abort) during teardown.
///
/// The writer is generic over the transport: in production it is the
/// write half of a TLS stream (see [`crate::tls`]). Traffic counting
/// happens below TLS at the socket layer, not here, so ciphertext
/// bytes are counted exactly once.
pub fn spawn_writer<W>(w: W) -> (FrameSink, JoinHandle<()>)
where
    W: AsyncWrite + Unpin + Send + 'static,
{
    let (control_tx, control_rx) = mpsc::channel(CONTROL_CAPACITY);
    let (data_tx, data_rx) = mpsc::channel(DATA_CAPACITY);
    let mailbox = Arc::new(Mailbox::new());
    let close_state = Arc::new(CloseState::new());
    let sink = FrameSink::new(control_tx, data_tx, mailbox.clone(), close_state.clone());
    let handle = tokio::spawn(writer_loop(w, control_rx, data_rx, mailbox, close_state));
    (sink, handle)
}

async fn writer_loop<W>(
    mut writer: W,
    mut control_rx: mpsc::Receiver<Frame>,
    mut data_rx: mpsc::Receiver<Frame>,
    mailbox: Arc<Mailbox>,
    close_state: Arc<CloseState>,
) where
    W: AsyncWrite + Unpin,
{
    let mut control_open = true;
    let mut data_open = true;
    'outer: loop {
        // Fast path with strict priority: control, then data, then
        // one desktop frame, without parking.
        match control_rx.try_recv() {
            Ok(frame) => {
                if write_frame(&mut writer, &frame).await.is_err() {
                    break 'outer;
                }
                continue 'outer;
            }
            Err(mpsc::error::TryRecvError::Disconnected) => control_open = false,
            Err(mpsc::error::TryRecvError::Empty) => {}
        }
        match data_rx.try_recv() {
            Ok(frame) => {
                if write_frame(&mut writer, &frame).await.is_err() {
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
                if write_frame(&mut writer, &frame).await.is_err() {
                    break 'outer;
                }
                continue 'outer;
            }
            break 'outer;
        }
        if !mailbox.is_empty() {
            if let Some(frame) = mailbox.take_one() {
                if write_frame(&mut writer, &frame).await.is_err() {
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
                        if write_frame(&mut writer, &frame).await.is_err() {
                            break 'outer;
                        }
                    }
                    None => control_open = false,
                }
            }
            frame = data_rx.recv(), if data_open => {
                match frame {
                    Some(frame) => {
                        if write_frame(&mut writer, &frame).await.is_err() {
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
        assert!(!sink.send_desktop(desktop_frame(7, 1)));
        assert!(
            sink.send_desktop(desktop_frame(7, 2)),
            "overwriting an unsent frame reports the drop"
        );
        assert!(!sink.send_desktop(desktop_frame(8, 1)));
        match sink.mailbox.take_one() {
            Some(Frame::DesktopFrame {
                session_id, seq, ..
            }) => {
                assert_eq!((session_id, seq), (7, 2));
            }
            other => panic!("wrong frame: {:?}", other),
        }
        match sink.mailbox.take_one() {
            Some(Frame::DesktopFrame {
                session_id, seq, ..
            }) => {
                assert_eq!((session_id, seq), (8, 1));
            }
            other => panic!("wrong frame: {:?}", other),
        }
        assert!(sink.mailbox.take_one().is_none());
    }

    #[test]
    fn desktop_mailbox_queues_diff_chain_in_order() {
        let (sink, _c, _d) = detached_sink();
        let diff = |seq: u32| Frame::DesktopFrame {
            session_id: 7,
            seq,
            width: 2,
            height: 2,
            format: DESKTOP_FORMAT_DIFF,
            data: vec![seq as u8],
        };
        // A writer scheduling hiccup must not coalesce the
        // keyframe away: the whole chain is delivered in order,
        // and nothing reports a drop.
        for seq in 0..4 {
            assert!(!sink.send_desktop(diff(seq)));
        }
        for want in 0..4 {
            match sink.mailbox.take_one() {
                Some(Frame::DesktopFrame { seq, .. }) => assert_eq!(seq, want),
                other => panic!("wrong frame: {:?}", other),
            }
        }
        assert!(sink.mailbox.take_one().is_none());
        // Past the cap the whole diff queue drops (the chain is
        // broken; later deltas would be undecodable), the drop
        // is reported so a keyframe is requested, and the
        // incoming delta goes with it.
        for seq in 0..DESKTOP_QUEUE_CAP_FRAMES as u32 {
            assert!(!sink.send_desktop(diff(seq)));
        }
        assert!(sink.send_desktop(diff(99)), "cap drop must be reported");
        assert!(
            sink.mailbox.take_one().is_none(),
            "no undecodable delta may remain queued"
        );
        // An incoming keyframe on overflow is kept: it restarts
        // the chain by itself.
        for seq in 0..DESKTOP_QUEUE_CAP_FRAMES as u32 {
            assert!(!sink.send_desktop(diff(seq)));
        }
        let keyframe = Frame::DesktopFrame {
            session_id: 7,
            seq: 100,
            width: 2,
            height: 2,
            format: DESKTOP_FORMAT_DIFF,
            data: vec![1, 0x01], // version 1, keyframe flag
        };
        assert!(sink.send_desktop(keyframe), "overflow still reported");
        match sink.mailbox.take_one() {
            Some(Frame::DesktopFrame { seq, .. }) => assert_eq!(seq, 100),
            other => panic!("wrong frame: {:?}", other),
        }
        assert!(sink.mailbox.take_one().is_none());
    }

    #[tokio::test]
    async fn desktop_stop_clears_mailbox() {
        let (sink, mut control_rx, _d) = detached_sink();
        sink.send_desktop(desktop_frame(7, 1));
        sink.send_control(Frame::DesktopStop { session_id: 7 })
            .await
            .unwrap();
        assert!(sink.mailbox.take_one().is_none());
        assert!(matches!(
            control_rx.recv().await,
            Some(Frame::DesktopStop { session_id: 7 })
        ));
    }

    #[tokio::test]
    async fn terminal_frames_ordered_behind_data() {
        let (sink, mut control_rx, mut data_rx) = detached_sink();
        sink.send_data(Frame::StreamData {
            stream_id: 1,
            data: b"reply".to_vec(),
        })
        .await
        .unwrap();
        sink.send_control(Frame::StreamClose { stream_id: 1 })
            .await
            .unwrap();
        sink.send_control(Frame::Ping).await.unwrap();
        // Close lands in the data channel behind the reply; Ping
        // stays on the control channel.
        assert!(matches!(
            data_rx.recv().await,
            Some(Frame::StreamData { .. })
        ));
        assert!(matches!(
            data_rx.recv().await,
            Some(Frame::StreamClose { stream_id: 1 })
        ));
        assert!(matches!(control_rx.recv().await, Some(Frame::Ping)));
    }

    #[test]
    fn try_send_data_reports_full() {
        let (sink, _c, _d) = detached_sink();
        for i in 0..DATA_CAPACITY {
            sink.try_send_data(Frame::StreamData {
                stream_id: 1,
                data: vec![i as u8],
            })
            .unwrap();
        }
        assert_eq!(
            sink.try_send_data(Frame::StreamData {
                stream_id: 1,
                data: vec![]
            }),
            Err(SinkError::Full)
        );
        sink.close();
        assert_eq!(
            sink.try_send_data(Frame::StreamData {
                stream_id: 1,
                data: vec![]
            }),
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

        sink.send_data(Frame::StreamData {
            stream_id: 1,
            data: b"hello".to_vec(),
        })
        .await
        .unwrap();
        sink.send_desktop(desktop_frame(3, 1));
        sink.send_control(Frame::Ping).await.unwrap();

        // All queued frames arrive (order across channels may vary).
        let mut seen = Vec::new();
        for _ in 0..3 {
            let frame =
                tokio::time::timeout(std::time::Duration::from_secs(5), read_frame(&mut client_r))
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
        let frame = read_frame(&mut client_r)
            .await
            .unwrap()
            .expect("flushed pong");
        assert!(matches!(frame, Frame::Pong));
        assert!(read_frame(&mut client_r).await.unwrap().is_none());
        tokio::time::timeout(std::time::Duration::from_secs(5), writer_task)
            .await
            .unwrap()
            .unwrap();
    }
}
