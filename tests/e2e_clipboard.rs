//! End-to-end clipboard text sync: real server + real client +
//! real operator over TLS, with an in-memory clipboard injected
//! into the client so CI needs no screen. Covers the opt-in
//! refusal (switch off: clipboard never read or written), the
//! round trip both ways, loop suppression, the oversize drop
//! notice, and that stopping ends the sends.

mod common;

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::mpsc;
use tokio::time::timeout;

use yuanqi_shenkong::clipboard::MemoryClipboard;
use yuanqi_shenkong::protocol::MAX_CLIPBOARD_TEXT;
use yuanqi_shenkong::session::SessionEvent;

use common::{spawn_client, spawn_operator, wait_client_id, wait_event, ClientSpec, TestServer};

/// Assert no clipboard text arrives within `window` (loop
/// suppression / stopped sync). Other events are ignored, a
/// disconnect fails.
async fn expect_no_clipboard_text(rx: &mut mpsc::Receiver<SessionEvent>, window: Duration) {
    let deadline = tokio::time::Instant::now() + window;
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return;
        }
        match timeout(remaining, rx.recv()).await {
            Ok(Some(SessionEvent::ClipboardText { data, .. })) => {
                panic!(
                    "unexpected clipboard text ({} bytes) — echo or send after stop",
                    data.len()
                );
            }
            Ok(Some(SessionEvent::Disconnected(reason))) => {
                panic!("session disconnected: {}", reason);
            }
            Ok(Some(_)) => continue,
            Ok(None) => panic!("event channel closed"),
            Err(_) => return,
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn clipboard_refused_when_client_switch_off() {
    let server = TestServer::start("clipboard-off").await;
    let memory = Arc::new(MemoryClipboard::new());
    memory.set_local(Some("secret already copied".to_string()));
    let mut spec = ClientSpec::new(server.dir.path());
    spec.clipboard_sync = false;
    spec.clipboard_backend = Some(memory.clone());
    let (_client, _events) = spawn_client(&server, spec).await;
    let (operator, mut rx) = spawn_operator(&server).await;
    let client_id = wait_client_id(&operator, &mut rx, "e2e-client").await;

    operator
        .start_clipboard_sync(client_id)
        .expect("start clipboard sync");
    let ev = wait_event(&mut rx, "clipboard refusal", |e| {
        matches!(e, SessionEvent::ClipboardSyncState { .. })
    })
    .await;
    match ev {
        SessionEvent::ClipboardSyncState {
            enabled, message, ..
        } => {
            assert!(!enabled, "sync must stay off: {}", message);
            assert!(
                message.contains("not enabled"),
                "refusal must say why: {}",
                message
            );
        }
        other => panic!("unexpected event: {:?}", other),
    }
    // The switch was off the whole time: the clipboard was
    // neither read nor written, and nothing was sent.
    expect_no_clipboard_text(&mut rx, Duration::from_millis(900)).await;
    assert_eq!(memory.read_count(), 0, "clipboard read while off");
    assert_eq!(memory.write_count(), 0, "clipboard written while off");
    assert_eq!(memory.text().as_deref(), Some("secret already copied"));
}

#[tokio::test(flavor = "multi_thread")]
async fn clipboard_round_trip_no_echo_oversize_and_stop() {
    let server = TestServer::start("clipboard-on").await;
    let memory = Arc::new(MemoryClipboard::new());
    memory.set_local(Some("copied before enabling".to_string()));
    let mut spec = ClientSpec::new(server.dir.path());
    spec.clipboard_sync = true;
    spec.clipboard_backend = Some(memory.clone());
    let (_client, _events) = spawn_client(&server, spec).await;
    let (operator, mut rx) = spawn_operator(&server).await;
    let client_id = wait_client_id(&operator, &mut rx, "e2e-client").await;

    let session_id = operator
        .start_clipboard_sync(client_id)
        .expect("start clipboard sync");
    let ev = wait_event(&mut rx, "clipboard ack", |e| {
        matches!(e, SessionEvent::ClipboardSyncState { enabled: true, .. })
    })
    .await;
    assert!(matches!(
        ev,
        SessionEvent::ClipboardSyncState {
            session_id: id,
            ..
        } if id == session_id
    ));
    // Enabling baselines: the pre-existing copy is not pushed.
    expect_no_clipboard_text(&mut rx, Duration::from_millis(900)).await;

    // Client -> operator.
    memory.set_local(Some("copy on client 复制".to_string()));
    let ev = wait_event(&mut rx, "client clipboard text", |e| {
        matches!(e, SessionEvent::ClipboardText { .. })
    })
    .await;
    match ev {
        SessionEvent::ClipboardText { data, .. } => {
            assert_eq!(data, "copy on client 复制".as_bytes());
        }
        other => panic!("unexpected event: {:?}", other),
    }
    // No bounce-back of the same text.
    expect_no_clipboard_text(&mut rx, Duration::from_millis(900)).await;

    // Operator -> client, and the write must not echo back.
    operator
        .send_clipboard_text(session_id, "copy on operator")
        .expect("send clipboard text");
    let deadline = std::time::Instant::now() + common::WAIT;
    while memory.text().as_deref() != Some("copy on operator") {
        assert!(
            std::time::Instant::now() < deadline,
            "client clipboard never received operator text"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    expect_no_clipboard_text(&mut rx, Duration::from_millis(1200)).await;

    // Oversize local copy: dropped with a notice, no text frame.
    memory.set_local(Some("x".repeat(MAX_CLIPBOARD_TEXT + 1)));
    let ev = wait_event(&mut rx, "oversize notice", |e| {
        matches!(
            e,
            SessionEvent::ClipboardSyncState { enabled: true, message, .. }
                if message.contains("not synced")
        )
    })
    .await;
    assert!(matches!(ev, SessionEvent::ClipboardSyncState { .. }));
    expect_no_clipboard_text(&mut rx, Duration::from_millis(900)).await;

    // Operator-side oversize is refused before the wire.
    assert!(operator
        .send_clipboard_text(session_id, &"y".repeat(MAX_CLIPBOARD_TEXT + 1))
        .is_err());

    // Stop: further client copies send nothing.
    operator
        .stop_clipboard_sync(session_id)
        .expect("stop clipboard sync");
    tokio::time::sleep(Duration::from_millis(300)).await;
    memory.set_local(Some("after stop".to_string()));
    expect_no_clipboard_text(&mut rx, Duration::from_millis(1200)).await;
}
