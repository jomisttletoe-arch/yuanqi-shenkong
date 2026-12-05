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
use yuanqi_shenkong::diff::{DiffDecoder, DiffEncoder, DiffError};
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

/// Multi-argument commands (the Windows quoting bug): the operator
/// quotes argv per shell and the client must run it as given —
/// builtin/c cmdlet name bare, arguments with spaces and quotes
/// intact. Runs sh on Unix and both cmd and PowerShell on Windows.
#[tokio::test]
async fn shell_multi_arg_quoting() {
    let server = TestServer::start("op-shell-argv").await;
    let mut spec = ClientSpec::new(server.dir.path());
    spec.enable_shell = true;
    let (_client, _events) = spawn_client(&server, spec).await;
    let (session, mut rx) = spawn_operator(&server).await;
    let id = wait_client_id(&session, &mut rx, "e2e-client").await;

    let argv: Vec<String> = ["echo", "hello world", "say \"hi\""]
        .iter()
        .map(|a| a.to_string())
        .collect();
    #[cfg(unix)]
    let cases = ["sh"];
    #[cfg(windows)]
    let cases = ["cmd", "powershell"];
    for shell in cases {
        // PowerShell's echo alias prints one argument per line, so
        // check the pieces instead of one joined line there.
        let command = yuanqi_shenkong::operator::quote_argv(shell, &argv);
        session.run_shell(id, shell, &command, 30).unwrap();
        let (stdout, stderr, code) = collect_shell(&mut rx).await;
        assert_eq!(code, 0, "{shell} argv run failed: {stdout:?} {stderr:?}");
        assert!(stdout.contains("hello world"), "{shell} stdout: {stdout:?}");
        assert!(stdout.contains("say \"hi\""), "{shell} stdout: {stdout:?}");
        assert!(
            !stdout.contains("'hello"),
            "{shell} leaked quoting into output: {stdout:?}"
        );
    }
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

/// The fake diff client's screen model, shared with the test so
/// reconstruction can be asserted pixel-exact.
fn diff_test_screen(step: u32) -> Vec<u8> {
    let (w, h) = (64usize, 48usize);
    let mut rgb = vec![0u8; w * h * 3];
    for y in 0..h {
        for x in 0..w {
            let i = (y * w + x) * 3;
            rgb[i] = (x * 4) as u8;
            rgb[i + 1] = (y * 5) as u8;
            rgb[i + 2] = 128;
        }
    }
    if step >= 2 {
        // Step 2 paints a red block; step 3 a green one.
        for y in 8..16 {
            for x in 8..24 {
                let i = (y * w + x) * 3;
                rgb[i] = 255;
                rgb[i + 1] = 0;
                rgb[i + 2] = 0;
            }
        }
    }
    if step >= 3 {
        for y in 30..38 {
            for x in 40..56 {
                let i = (y * w + x) * 3;
                rgb[i] = 0;
                rgb[i + 1] = 255;
                rgb[i + 2] = 0;
            }
        }
    }
    rgb
}

/// Protocol-level diff client: production DiffEncoder over real
/// TLS. Sends keyframe, a static delta, then deliberately withholds
/// one delta (simulating a latest-frame mailbox drop) and sends
/// the next delta, whose base the operator never saw. A keyframe
/// request must bring a forced keyframe.
async fn spawn_fake_diff_client(server: &TestServer) {
    let (stream, _peer, _info) = connect_tls(&server.endpoint(), &server.pinned_tls(), None)
        .await
        .expect("fake diff client TLS");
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
            "fake diff client auth failed: {:?}",
            other.map(|r| r.map(|f| f.map(|_| "frame")))
        ),
    }
    write_frame(
        &mut writer,
        &Frame::ClientHello {
            name: "fake-diff".to_string(),
        },
    )
    .await
    .unwrap();

    tokio::spawn(async move {
        let (w, h) = (64u16, 48u16);
        let mut encoder = DiffEncoder::new();
        let mut session_id: Option<u32> = None;
        let mut next_seq = 0u32;
        loop {
            match timeout(WAIT, read_frame(&mut reader)).await {
                Ok(Ok(Some(Frame::DesktopStart {
                    session_id: sid,
                    format,
                    ..
                }))) => {
                    assert_eq!(format, 2, "operator must request diff");
                    session_id = Some(sid);
                    let _ = write_frame(
                        &mut writer,
                        &Frame::DesktopStartAck {
                            session_id: sid,
                            ok: true,
                            message: String::new(),
                            width: w as u32,
                            height: h as u32,
                        },
                    )
                    .await;
                    // seq 0 keyframe, seq 1 static delta, seq 2
                    // withheld, seq 3 delta on the withheld base.
                    for step in 0..4u32 {
                        let rgb = diff_test_screen(step.min(3));
                        let encoded = encoder.encode(next_seq, w, h, &rgb, false).unwrap();
                        encoder.commit(&encoded, rgb);
                        let seq = next_seq;
                        next_seq += 1;
                        if step == 2 {
                            continue; // the "dropped" delta
                        }
                        let _ = write_frame(
                            &mut writer,
                            &Frame::DesktopFrame {
                                session_id: sid,
                                seq,
                                width: w,
                                height: h,
                                format: 2, // diff
                                data: encoded.payload,
                            },
                        )
                        .await;
                        tokio::time::sleep(Duration::from_millis(120)).await;
                    }
                }
                Ok(Ok(Some(Frame::DesktopKeyframeRequest {
                    session_id: sid,
                    last_good_seq,
                }))) => {
                    assert_eq!(Some(sid), session_id);
                    assert_eq!(last_good_seq, 1, "operator holds the static frame");
                    let rgb = diff_test_screen(3);
                    let encoded = encoder.encode(next_seq, w, h, &rgb, true).unwrap();
                    assert!(encoded.keyframe);
                    encoder.commit(&encoded, rgb);
                    let seq = next_seq;
                    next_seq += 1;
                    let _ = write_frame(
                        &mut writer,
                        &Frame::DesktopFrame {
                            session_id: sid,
                            seq,
                            width: w,
                            height: h,
                            format: 2,
                            data: encoded.payload,
                        },
                    )
                    .await;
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
async fn desktop_diff_frames_reconstruct_and_recover_via_keyframe() {
    let server = TestServer::start("op-desktop-diff").await;
    spawn_fake_diff_client(&server).await;
    let (session, mut rx) = spawn_operator(&server).await;
    let id = wait_client_id(&session, &mut rx, "fake-diff").await;

    session
        .start_desktop(id, 10, 80, DesktopFormat::Diff)
        .unwrap();
    let ev = wait_event(&mut rx, "desktop started", |e| {
        matches!(e, SessionEvent::DesktopStarted { .. })
    })
    .await;
    let session_id = match ev {
        SessionEvent::DesktopStarted { session_id, .. } => session_id,
        _ => unreachable!(),
    };

    let mut decoder = DiffDecoder::new();
    let mut saw_static_delta = false;
    let mut saw_discard = false;
    loop {
        let ev = wait_event(&mut rx, "diff frame", |e| {
            matches!(e, SessionEvent::DesktopFrame { .. })
        })
        .await;
        let SessionEvent::DesktopFrame {
            seq,
            width,
            height,
            format,
            data,
            ..
        } = ev
        else {
            unreachable!()
        };
        assert_eq!(format, 2, "diff format byte");
        match decoder.apply(seq, width, height, &data) {
            Ok(keyframe) => {
                if seq == 0 {
                    assert!(keyframe, "first frame must be a keyframe");
                    assert_eq!(decoder.current_rgb().unwrap(), diff_test_screen(0));
                }
                if seq == 1 {
                    assert!(!keyframe);
                    assert_eq!(data.len(), 12, "static delta is header-only");
                    saw_static_delta = true;
                }
                if seq == 4 {
                    assert!(keyframe, "recovery frame must be a keyframe");
                    assert_eq!(
                        decoder.current_rgb().unwrap(),
                        diff_test_screen(3),
                        "reconstruction after recovery is pixel-exact"
                    );
                    break;
                }
            }
            Err(DiffError::NeedKeyframe(_)) => {
                assert_eq!(seq, 3, "only the delta on the dropped base discards");
                saw_discard = true;
                // Last good frame is still the static screen.
                assert_eq!(decoder.current_rgb().unwrap(), diff_test_screen(0));
                assert!(decoder.should_request_keyframe());
                session
                    .request_desktop_keyframe(session_id, decoder.current_seq().unwrap_or(0))
                    .unwrap();
            }
            Err(e) => panic!("unexpected diff error: {}", e),
        }
    }
    assert!(saw_static_delta && saw_discard);
    session.stop_desktop(session_id).unwrap();
    session.disconnect();
}

#[tokio::test]
async fn desktop_diff_request_falls_back_to_full_frames_on_old_client() {
    // The existing fake client predates diff: it ignores the
    // requested format byte and answers PNG full frames, exactly
    // like an older client build. A diff request must degrade to
    // full frames, never to garbage.
    let server = TestServer::start("op-desktop-fallback").await;
    spawn_fake_desktop_client(&server).await;
    let (session, mut rx) = spawn_operator(&server).await;
    let id = wait_client_id(&session, &mut rx, "fake-desktop").await;
    session
        .start_desktop(id, 10, 80, DesktopFormat::Diff)
        .unwrap();
    let ev = wait_event(&mut rx, "fallback frame", |e| {
        matches!(e, SessionEvent::DesktopFrame { .. })
    })
    .await;
    match ev {
        SessionEvent::DesktopFrame { format, data, .. } => {
            assert_eq!(format, 0, "old client answers PNG full frames");
            assert!(data.starts_with(b"\x89PNG\r\n\x1a\n"));
        }
        _ => unreachable!(),
    }
    session.disconnect();
}
