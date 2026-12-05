//! End-to-end operator flows: shell, file transfer and desktop
//! frames, routed operator -> server -> client and back. Also the
//! opt-in defaults: with shell/files/desktop off (the production
//! default) every request must be refused.

mod common;

use std::time::Duration;

use tokio::sync::mpsc;
use tokio::time::timeout;

use common::*;
use yuanqi_shenkong::desktop::{encode_frame, DesktopFormat};
use yuanqi_shenkong::protocol::{read_frame, write_frame, Frame};
use yuanqi_shenkong::session::SessionEvent;
use yuanqi_shenkong::tls::connect_tls;

/// Collect shell output until the exit event; return
/// (stdout, stderr, code).
async fn collect_shell(rx: &mut mpsc::Receiver<SessionEvent>) -> (String, String, i32) {
    let mut stdout = String::new();
    let mut stderr = String::new();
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
                if is_err {
                    stderr.push_str(&text);
                } else {
                    stdout.push_str(&text);
                }
            }
            SessionEvent::ShellExit { code, .. } => return (stdout, stderr, code),
            _ => unreachable!(),
        }
    }
}

#[tokio::test]
async fn operator_lists_connected_client() {
    let server = TestServer::start("op-list").await;
    let spec = ClientSpec::new(server.dir.path());
    let (_client, _events) = spawn_client(&server, spec).await;
    let (session, mut rx) = spawn_operator(&server).await;
    let id = wait_client_id(&session, &mut rx, "e2e-client").await;
    assert!(id > 0);
    session.disconnect();
}

#[tokio::test]
async fn shell_command_output_and_exit_code() {
    let server = TestServer::start("op-shell").await;
    let mut spec = ClientSpec::new(server.dir.path());
    spec.enable_shell = true;
    let (_client, _events) = spawn_client(&server, spec).await;
    let (session, mut rx) = spawn_operator(&server).await;
    let id = wait_client_id(&session, &mut rx, "e2e-client").await;

    #[cfg(unix)]
    let (shell, cmd) = ("sh", "echo hello-from-shell; echo oops >&2; exit 3");
    #[cfg(windows)]
    let (shell, cmd) = ("cmd", "echo hello-from-shell & exit 3");
    session.run_shell(id, shell, cmd, 30).unwrap();
    let (stdout, _stderr, code) = collect_shell(&mut rx).await;
    assert!(stdout.contains("hello-from-shell"), "stdout: {:?}", stdout);
    #[cfg(unix)]
    assert!(_stderr.contains("oops"), "stderr: {:?}", _stderr);
    assert_eq!(code, 3, "exit code must pass through");
    session.disconnect();
}

#[tokio::test]
async fn shell_refused_when_not_enabled() {
    let server = TestServer::start("op-shell-off").await;
    let spec = ClientSpec::new(server.dir.path()); // shell off (default)
    let (_client, _events) = spawn_client(&server, spec).await;
    let (session, mut rx) = spawn_operator(&server).await;
    let id = wait_client_id(&session, &mut rx, "e2e-client").await;
    session
        .run_shell(id, "sh", "echo should-not-run", 10)
        .unwrap();
    let (stdout, _stderr, code) = collect_shell(&mut rx).await;
    assert_eq!(code, -1, "disabled shell must fail the run");
    assert!(!stdout.contains("should-not-run"));
    session.disconnect();
}

#[tokio::test]
async fn file_upload_list_download_roundtrip() {
    let server = TestServer::start("op-files").await;
    let mut spec = ClientSpec::new(server.dir.path());
    spec.enable_files = true;
    let file_root = spec.file_root.clone();
    // Uploads require the parent directory to exist inside the root.
    std::fs::create_dir_all(file_root.join("nested")).unwrap();
    let (_client, _events) = spawn_client(&server, spec).await;
    let (session, mut rx) = spawn_operator(&server).await;
    let id = wait_client_id(&session, &mut rx, "e2e-client").await;

    // Upload 4 MiB of patterned bytes (beyond every bounded queue
    // on the relay path, so backpressure carries it).
    let payload = patterned_bytes(4 * 1024 * 1024, 0xf11e);
    let local_up = server.dir.path().join("upload-src.bin");
    std::fs::write(&local_up, &payload).unwrap();
    session.upload(id, local_up, "nested/payload.bin").unwrap();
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
    // The bytes really landed under the client's file root.
    let landed = std::fs::read(file_root.join("nested/payload.bin")).unwrap();
    assert_eq!(landed, payload, "uploaded bytes differ on disk");

    // List the directory.
    session.list_dir(id, "nested").unwrap();
    let ev = wait_event(&mut rx, "file list", |e| {
        matches!(e, SessionEvent::FileList { .. })
    })
    .await;
    match ev {
        SessionEvent::FileList {
            ok,
            entries,
            message,
            ..
        } => {
            assert!(ok, "list failed: {}", message);
            let entry = entries
                .iter()
                .find(|e| e.name == "payload.bin")
                .expect("payload.bin in listing");
            assert_eq!(entry.size, payload.len() as u64);
            assert!(!entry.is_dir);
        }
        _ => unreachable!(),
    }

    // Download it back and compare byte for byte.
    let local_down = server.dir.path().join("download-dst.bin");
    session
        .download(id, "nested/payload.bin", local_down.clone())
        .unwrap();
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
    assert_eq!(std::fs::read(&local_down).unwrap(), payload);

    // Path traversal out of the file root must be refused.
    let escape_dst = server.dir.path().join("escape.bin");
    session
        .download(id, "../known_hosts.toml", escape_dst.clone())
        .unwrap();
    let ev = wait_event(&mut rx, "traversal download done", |e| {
        matches!(e, SessionEvent::DownloadDone { .. })
    })
    .await;
    match ev {
        SessionEvent::DownloadDone { ok, .. } => {
            assert!(!ok, "path traversal download must fail")
        }
        _ => unreachable!(),
    }
    assert!(!escape_dst.exists(), "traversal must not write a file");
    session.disconnect();
}

#[tokio::test]
async fn files_refused_when_not_enabled() {
    let server = TestServer::start("op-files-off").await;
    let spec = ClientSpec::new(server.dir.path()); // files off (default)
    let (_client, _events) = spawn_client(&server, spec).await;
    let (session, mut rx) = spawn_operator(&server).await;
    let id = wait_client_id(&session, &mut rx, "e2e-client").await;
    session.list_dir(id, ".").unwrap();
    let ev = wait_event(&mut rx, "file list refusal", |e| {
        matches!(e, SessionEvent::FileList { .. })
    })
    .await;
    match ev {
        SessionEvent::FileList { ok, .. } => {
            assert!(!ok, "disabled file access must refuse listing")
        }
        _ => unreachable!(),
    }
    session.disconnect();
}

/// A protocol-level client for the desktop test: real TLS, real
/// frames, synthetic screen. CI has no display to capture, so this
/// stands in for the capture loop only; server routing, session
/// dispatch and frame encoding are the production code paths.
async fn spawn_fake_desktop_client(server: &TestServer) {
    let (stream, _peer, _info) = connect_tls(&server.endpoint(), &server.pinned_tls(), None)
        .await
        .expect("fake client TLS");
    let (mut reader, mut writer) = tokio::io::split(stream);
    write_frame(
        &mut writer,
        &Frame::AuthRequest {
            token: CLIENT_TOKEN.to_string(),
        },
    )
    .await
    .unwrap();
    match timeout(WAIT, read_frame(&mut reader)).await {
        Ok(Ok(Some(Frame::AuthResponse { ok: true, .. }))) => {}
        other => panic!(
            "fake client auth failed: {:?}",
            other.map(|r| r.map(|f| f.map(|_| "frame")))
        ),
    }
    write_frame(
        &mut writer,
        &Frame::ClientHello {
            name: "fake-desktop".to_string(),
        },
    )
    .await
    .unwrap();

    tokio::spawn(async move {
        // 64x48 RGB gradient, encoded with the production encoder.
        let (w, h) = (64u16, 48u16);
        let mut rgb = vec![0u8; w as usize * h as usize * 3];
        for y in 0..h as usize {
            for x in 0..w as usize {
                let i = (y * w as usize + x) * 3;
                rgb[i] = (x * 4) as u8;
                rgb[i + 1] = (y * 5) as u8;
                rgb[i + 2] = 128;
            }
        }
        let png = encode_frame(DesktopFormat::Png, 80, w, h, &rgb).unwrap();
        loop {
            match timeout(WAIT, read_frame(&mut reader)).await {
                Ok(Ok(Some(Frame::DesktopStart { session_id, .. }))) => {
                    let _ = write_frame(
                        &mut writer,
                        &Frame::DesktopStartAck {
                            session_id,
                            ok: true,
                            message: String::new(),
                            width: w as u32,
                            height: h as u32,
                        },
                    )
                    .await;
                    for seq in 0..3u32 {
                        let _ = write_frame(
                            &mut writer,
                            &Frame::DesktopFrame {
                                session_id,
                                seq,
                                width: w,
                                height: h,
                                format: 0, // PNG
                                data: png.clone(),
                            },
                        )
                        .await;
                        // Spaced so the session's latest-only frame
                        // coalescing does not legitimately drop one.
                        tokio::time::sleep(Duration::from_millis(120)).await;
                    }
                }
                Ok(Ok(Some(Frame::Ping))) => {
                    let _ = write_frame(&mut writer, &Frame::Pong).await;
                }
                Ok(Ok(Some(Frame::DesktopStop { .. }))) => {}
                Ok(Ok(Some(_))) => {}
                _ => break,
            }
        }
    });
}

#[tokio::test]
async fn desktop_frames_routed_to_operator() {
    let server = TestServer::start("op-desktop").await;
    spawn_fake_desktop_client(&server).await;
    let (session, mut rx) = spawn_operator(&server).await;
    let id = wait_client_id(&session, &mut rx, "fake-desktop").await;

    session
        .start_desktop(id, 10, 80, DesktopFormat::Png)
        .unwrap();
    let ev = wait_event(&mut rx, "desktop started", |e| {
        matches!(e, SessionEvent::DesktopStarted { .. })
    })
    .await;
    let session_id = match ev {
        SessionEvent::DesktopStarted {
            session_id,
            width,
            height,
        } => {
            assert_eq!((width, height), (64, 48));
            session_id
        }
        _ => unreachable!(),
    };

    // Collect frames until the last sequence number arrives.
    // Coalescing may skip a middle frame; order must never regress
    // and every frame must be a real PNG of the announced size.
    let mut last_seq: Option<u32> = None;
    loop {
        let ev = wait_event(&mut rx, "desktop frame", |e| {
            matches!(e, SessionEvent::DesktopFrame { .. })
        })
        .await;
        match ev {
            SessionEvent::DesktopFrame {
                seq,
                width,
                height,
                format,
                data,
                ..
            } => {
                assert_eq!((width, height), (64, 48));
                assert_eq!(format, 0, "PNG format byte");
                assert!(
                    data.starts_with(b"\x89PNG\r\n\x1a\n"),
                    "frame is not a PNG ({} bytes)",
                    data.len()
                );
                if let Some(prev) = last_seq {
                    assert!(seq > prev, "frame seq regressed {} -> {}", prev, seq);
                }
                last_seq = Some(seq);
                if seq == 2 {
                    break;
                }
            }
            _ => unreachable!(),
        }
    }
    session.stop_desktop(session_id).unwrap();
    session.disconnect();
}

#[tokio::test]
async fn desktop_refused_when_not_shared() {
    let server = TestServer::start("op-desktop-off").await;
    let spec = ClientSpec::new(server.dir.path()); // desktop: None (default)
    let (_client, _events) = spawn_client(&server, spec).await;
    let (session, mut rx) = spawn_operator(&server).await;
    let id = wait_client_id(&session, &mut rx, "e2e-client").await;
    session
        .start_desktop(id, 5, 70, DesktopFormat::Jpeg)
        .unwrap();
    let ev = wait_event(&mut rx, "desktop refusal", |e| {
        matches!(
            e,
            SessionEvent::DesktopFailed { .. } | SessionEvent::DesktopStarted { .. }
        )
    })
    .await;
    assert!(
        matches!(ev, SessionEvent::DesktopFailed { .. }),
        "desktop must be refused when the client did not opt in: {:?}",
        ev
    );
    session.disconnect();
}
