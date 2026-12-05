//! End-to-end P2P direct links: real server + real client +
//! real operator on loopback. Both sides opt in, signalling
//! rides the relay, UDP hole punching on loopback establishes
//! the encrypted direct link, and shell/file/clipboard traffic
//! rides it. Also covered: client switch off (refused, relay
//! keeps working), operator switch off (no attempt at all),
//! signalling refusal for an unknown client, and link teardown
//! falling back to relay with clipboard restarting transparently.
//!
//! Real cross-NAT behaviour cannot be tested here; the punch
//! timeout/failure path is covered by the `p2p` unit tests
//! (dead candidate), and symmetric NAT is documented as
//! likely-to-fall-back.

mod common;

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::mpsc;
use tokio::time::timeout;

use yuanqi_shenkong::client::ClientEvent;
use yuanqi_shenkong::clipboard::MemoryClipboard;
use yuanqi_shenkong::session::SessionEvent;

use common::{
    patterned_bytes, spawn_client, spawn_operator, wait_client_id, wait_event, ClientSpec,
    TestServer,
};

/// Run one shell command and collect (stdout, exit code).
async fn run_shell_collect(
    session: &yuanqi_shenkong::session::OperatorSession,
    rx: &mut mpsc::Receiver<SessionEvent>,
    client_id: u32,
    command: &str,
) -> (String, i32) {
    #[cfg(unix)]
    let shell = "sh";
    #[cfg(windows)]
    let shell = "cmd";
    session
        .run_shell(client_id, shell, command, 30)
        .expect("run_shell");
    let mut stdout = String::new();
    loop {
        let ev = wait_event(rx, "shell output/exit", |e| {
            matches!(
                e,
                SessionEvent::ShellOutput { .. } | SessionEvent::ShellExit { .. }
            )
        })
        .await;
        match ev {
            SessionEvent::ShellOutput {
                stderr: is_err,
                text,
                ..
            } => {
                if !is_err {
                    stdout.push_str(&text);
                }
            }
            SessionEvent::ShellExit { code, message, .. } => {
                assert!(
                    message.is_empty() || code == 0,
                    "shell exit message: {}",
                    message
                );
                return (stdout, code);
            }
            _ => unreachable!(),
        }
    }
}

/// Wait for a P2pState event and return (direct, peer, message).
async fn wait_p2p_state(rx: &mut mpsc::Receiver<SessionEvent>) -> (bool, String, String) {
    let ev = wait_event(rx, "p2p state", |e| {
        matches!(e, SessionEvent::P2pState { .. })
    })
    .await;
    match ev {
        SessionEvent::P2pState {
            direct,
            peer,
            message,
            ..
        } => (direct, peer, message),
        _ => unreachable!(),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn direct_link_carries_shell_and_files() {
    let server = TestServer::start("p2p-direct").await;
    let mut spec = ClientSpec::new(server.dir.path());
    spec.enable_shell = true;
    spec.enable_files = true;
    spec.p2p = true;
    let file_root = spec.file_root.clone();
    std::fs::create_dir_all(&file_root).expect("file root");
    let payload = patterned_bytes(300_000, 7);
    std::fs::write(file_root.join("blob.bin"), &payload).expect("write blob");
    let (_client, mut client_events) = spawn_client(&server, spec).await;
    let (operator, mut rx) = spawn_operator(&server).await;
    let client_id = wait_client_id(&operator, &mut rx, "e2e-client").await;

    operator.set_p2p_enabled(true).expect("enable p2p");
    operator.request_p2p(client_id).expect("request p2p");
    let (direct, peer, message) = wait_p2p_state(&mut rx).await;
    assert!(direct, "direct link must establish: {}", message);
    assert!(!peer.is_empty(), "peer address reported");

    // The client side reports the same state.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        match timeout(remaining, client_events.recv()).await {
            Ok(Some(ClientEvent::P2pState { direct, .. })) => {
                assert!(direct, "client must see the direct link");
                break;
            }
            Ok(Some(_)) => continue,
            _ => panic!("client never reported p2p state"),
        }
    }

    // Shell over the direct link.
    let (stdout, code) =
        run_shell_collect(&operator, &mut rx, client_id, "echo via-direct-link").await;
    assert_eq!(code, 0);
    assert!(stdout.contains("via-direct-link"), "stdout: {:?}", stdout);

    // Download over the direct link, byte-exact.
    let local = server.dir.path().join("downloaded.bin");
    operator
        .download(client_id, "blob.bin", local.clone())
        .expect("download");
    let ev = wait_event(&mut rx, "download done", |e| {
        matches!(e, SessionEvent::DownloadDone { .. })
    })
    .await;
    match ev {
        SessionEvent::DownloadDone { ok, message, .. } => {
            assert!(ok, "download failed: {}", message)
        }
        _ => unreachable!(),
    }
    assert_eq!(std::fs::read(&local).expect("read download"), payload);

    // Upload over the direct link, byte-exact.
    let up_payload = patterned_bytes(200_000, 9);
    let up_local = server.dir.path().join("up.bin");
    std::fs::write(&up_local, &up_payload).expect("write upload");
    operator
        .upload(client_id, up_local, "uploaded.bin")
        .expect("upload");
    let ev = wait_event(&mut rx, "upload done", |e| {
        matches!(e, SessionEvent::UploadDone { .. })
    })
    .await;
    match ev {
        SessionEvent::UploadDone { ok, message, .. } => {
            assert!(ok, "upload failed: {}", message)
        }
        _ => unreachable!(),
    }
    assert_eq!(
        std::fs::read(file_root.join("uploaded.bin")).expect("read uploaded"),
        up_payload
    );
    operator.disconnect();
}

#[tokio::test(flavor = "multi_thread")]
async fn client_switch_off_refuses_and_relay_keeps_working() {
    let server = TestServer::start("p2p-client-off").await;
    let mut spec = ClientSpec::new(server.dir.path());
    spec.enable_shell = true;
    spec.p2p = false; // the opt-in that matters
    let (_client, _events) = spawn_client(&server, spec).await;
    let (operator, mut rx) = spawn_operator(&server).await;
    let client_id = wait_client_id(&operator, &mut rx, "e2e-client").await;

    operator.set_p2p_enabled(true).expect("enable p2p");
    operator.request_p2p(client_id).expect("request p2p");
    let (direct, _peer, message) = wait_p2p_state(&mut rx).await;
    assert!(!direct, "must stay on relay");
    assert!(
        message.contains("not enabled"),
        "refusal must say why: {}",
        message
    );

    let (stdout, code) = run_shell_collect(&operator, &mut rx, client_id, "echo via-relay").await;
    assert_eq!(code, 0);
    assert!(stdout.contains("via-relay"), "stdout: {:?}", stdout);
    operator.disconnect();
}

#[tokio::test(flavor = "multi_thread")]
async fn operator_switch_off_makes_no_attempt() {
    let server = TestServer::start("p2p-operator-off").await;
    let mut spec = ClientSpec::new(server.dir.path());
    spec.enable_shell = true;
    spec.p2p = true;
    let (_client, _events) = spawn_client(&server, spec).await;
    let (operator, mut rx) = spawn_operator(&server).await;
    let client_id = wait_client_id(&operator, &mut rx, "e2e-client").await;

    // Never enable P2P: behaviour is exactly the old relay path,
    // and no P2pState event is ever produced.
    let (stdout, code) = run_shell_collect(&operator, &mut rx, client_id, "echo plain-relay").await;
    assert_eq!(code, 0);
    assert!(stdout.contains("plain-relay"), "stdout: {:?}", stdout);
    let deadline = tokio::time::Instant::now() + Duration::from_millis(700);
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        match timeout(remaining, rx.recv()).await {
            Ok(Some(SessionEvent::P2pState { .. })) => {
                panic!("p2p attempt happened with the switch off")
            }
            Ok(Some(_)) => continue,
            _ => break,
        }
    }
    operator.disconnect();
}

#[tokio::test(flavor = "multi_thread")]
async fn unknown_client_signalling_refused() {
    let server = TestServer::start("p2p-unknown").await;
    let mut spec = ClientSpec::new(server.dir.path());
    spec.enable_shell = true;
    spec.p2p = true;
    let (_client, _events) = spawn_client(&server, spec).await;
    let (operator, mut rx) = spawn_operator(&server).await;
    let _client_id = wait_client_id(&operator, &mut rx, "e2e-client").await;

    operator.set_p2p_enabled(true).expect("enable p2p");
    operator.request_p2p(999_999).expect("request p2p");
    let (direct, _peer, message) = wait_p2p_state(&mut rx).await;
    assert!(!direct);
    assert!(
        message.contains("not connected") || message.contains("relay"),
        "message: {}",
        message
    );
    operator.disconnect();
}

#[tokio::test(flavor = "multi_thread")]
async fn link_teardown_falls_back_and_clipboard_restarts() {
    let server = TestServer::start("p2p-teardown").await;
    let memory = Arc::new(MemoryClipboard::new());
    let mut spec = ClientSpec::new(server.dir.path());
    spec.enable_shell = true;
    spec.clipboard_sync = true;
    spec.clipboard_backend = Some(memory.clone());
    spec.p2p = true;
    let (_client, _events) = spawn_client(&server, spec).await;
    let (operator, mut rx) = spawn_operator(&server).await;
    let client_id = wait_client_id(&operator, &mut rx, "e2e-client").await;

    operator.set_p2p_enabled(true).expect("enable p2p");
    operator.request_p2p(client_id).expect("request p2p");
    let (direct, _peer, message) = wait_p2p_state(&mut rx).await;
    assert!(direct, "direct link must establish: {}", message);

    // Clipboard sync rides the direct link.
    let clip_session = operator
        .start_clipboard_sync(client_id)
        .expect("start clipboard");
    let ev = wait_event(&mut rx, "clipboard ack", |e| {
        matches!(e, SessionEvent::ClipboardSyncState { enabled: true, .. })
    })
    .await;
    assert!(matches!(ev, SessionEvent::ClipboardSyncState { .. }));

    // Turning P2P off kills the link; clipboard must restart
    // over relay on its own and report enabled again.
    operator.set_p2p_enabled(false).expect("disable p2p");
    let (direct, _peer, _message) = wait_p2p_state(&mut rx).await;
    assert!(!direct, "link must report relay after teardown");
    let ev = wait_event(&mut rx, "clipboard relay restart ack", |e| {
        matches!(e, SessionEvent::ClipboardSyncState { enabled: true, .. })
    })
    .await;
    assert!(matches!(ev, SessionEvent::ClipboardSyncState { .. }));

    // And ordinary requests work over relay afterwards.
    let (stdout, code) =
        run_shell_collect(&operator, &mut rx, client_id, "echo after-fallback").await;
    assert_eq!(code, 0);
    assert!(stdout.contains("after-fallback"), "stdout: {:?}", stdout);

    operator
        .stop_clipboard_sync(clip_session)
        .expect("stop clipboard");
    operator.disconnect();
}
