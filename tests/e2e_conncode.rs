//! Connection codes + single-token mode, end to end over real TLS.
//!
//! - Single-token server (only the shared token): the same token
//!   connects as client and as operator; one `Any` code drives both.
//! - Dual-token server: role isolation does not regress — the
//!   client token cannot operate, the operator token cannot join
//!   as a client.
//! - Per-client tokens + no operator token: the shared token does
//!   NOT become an operator credential (single-token mode requires
//!   literally one token configured).
//! - The CLI `--code` path: real binary, server prints a code,
//!   `clients --code` and `client --code` connect with it.

mod common;

use std::time::Duration;

use common::{spawn_client, ClientSpec, TestServer, CLIENT_TOKEN, OPERATOR_TOKEN, WAIT};
use tokio::sync::mpsc;
use tokio::time::timeout;
use yuanqi_shenkong::client::{run_client_with_status, ClientEvent, ClientOptions};
use yuanqi_shenkong::conncode::{CodeRole, ConnectionCode};
use yuanqi_shenkong::session::{connect as operator_connect, SessionEvent};
use yuanqi_shenkong::tls::ClientTlsOptions;

fn code_for(server: &TestServer, token: &str, role: CodeRole) -> ConnectionCode {
    ConnectionCode::new(&server.endpoint(), server.fingerprint, token, role).unwrap()
}

fn tls_from_code(server: &TestServer, code: &ConnectionCode) -> ClientTlsOptions {
    ClientTlsOptions {
        fingerprint: Some(code.fingerprint),
        known_hosts: Some(server.dir.path().join("known_hosts.toml")),
        ..Default::default()
    }
}

/// Wait for the Clients event answering list_clients.
async fn await_clients(rx: &mut mpsc::Receiver<SessionEvent>) -> Vec<String> {
    let deadline = tokio::time::Instant::now() + WAIT;
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        match timeout(remaining, rx.recv()).await {
            Ok(Some(SessionEvent::Clients(clients))) => {
                return clients.iter().map(|c| c.name.clone()).collect();
            }
            Ok(Some(_)) => continue,
            Ok(None) => panic!("operator session closed before Clients event"),
            Err(_) => panic!("no Clients event within {:?}", WAIT),
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn single_token_serves_both_roles_via_one_code() {
    let server = TestServer::start_custom("conncode-single", |opts| {
        opts.operator_token = None; // only --token: single-token mode
    })
    .await;
    // One Any code, decoded from its pasteable string form.
    let text = code_for(&server, CLIENT_TOKEN, CodeRole::Any).encode();
    let code = ConnectionCode::decode(&text).unwrap();
    assert_eq!(code.role, CodeRole::Any);

    // Client role with the code's token + pinned fingerprint.
    let (client_task, _rx) = spawn_client(&server, ClientSpec::new(server.dir.path())).await;

    // Operator role with the very same token: must connect and see
    // the client (before single-token mode this was rejected).
    let (session, mut events) =
        operator_connect(&code.server, &code.token, tls_from_code(&server, &code))
            .await
            .expect("single token must authenticate as operator");
    session.list_clients().unwrap();
    let names = await_clients(&mut events).await;
    assert_eq!(names, vec!["e2e-client".to_string()]);
    client_task.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn dual_token_isolation_does_not_regress() {
    // Default harness server: client token + different operator token.
    let server = TestServer::start("conncode-dual").await;
    let (client_task, _rx) = spawn_client(&server, ClientSpec::new(server.dir.path())).await;

    // Client token as operator: the credential authenticates but
    // the role is bound to it, so the OperatorHello is refused and
    // the session dies without ever listing clients.
    let client_code = code_for(&server, CLIENT_TOKEN, CodeRole::Client);
    match operator_connect(
        &client_code.server,
        &client_code.token,
        tls_from_code(&server, &client_code),
    )
    .await
    {
        Err(_) => {} // rejected during connect: also fine
        Ok((session, mut events)) => {
            let _ = session.list_clients();
            let deadline = tokio::time::Instant::now() + WAIT;
            loop {
                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                match timeout(remaining, events.recv()).await {
                    Ok(Some(SessionEvent::Clients(_))) => {
                        panic!("client token operated a dual-token server")
                    }
                    Ok(Some(SessionEvent::Disconnected(_))) | Ok(None) => break,
                    Ok(Some(_)) => continue,
                    Err(_) => panic!("impostor operator session neither died nor listed"),
                }
            }
        }
    }

    // Operator token as client: rejected (AuthRejected event).
    let (tx, mut rx) = mpsc::channel::<ClientEvent>(64);
    let opts = ClientOptions {
        server: server.endpoint(),
        token: OPERATOR_TOKEN.to_string(),
        forwards: Vec::new(),
        udp_forwards: Vec::new(),
        domains: Vec::new(),
        rate_limit_bps: 0,
        config_path: None,
        name: "impostor".to_string(),
        file_root: server.dir.path().to_path_buf(),
        desktop: None,
        enable_shell: false,
        enable_files: false,
        clipboard_sync: false,
        p2p: false,
        clipboard_backend: None,
        stats: None,
        tls: server.pinned_tls(),
    };
    let impostor = tokio::spawn(run_client_with_status(opts, Some(tx)));
    // AuthResponse may say ok (the credential is real); the hello
    // role check then kills the session. It must error/reconnect,
    // and must never register as a client.
    let mut session_died = false;
    let deadline = tokio::time::Instant::now() + WAIT;
    while tokio::time::Instant::now() < deadline && !session_died {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        match timeout(remaining, rx.recv()).await {
            Ok(Some(ClientEvent::AuthRejected { .. }))
            | Ok(Some(ClientEvent::SessionError { .. }))
            | Ok(Some(ClientEvent::Reconnecting { .. })) => session_died = true,
            Ok(Some(_)) => continue,
            Ok(None) => break,
            Err(_) => break,
        }
    }
    assert!(
        session_died,
        "operator-token client session must be torn down"
    );
    // And the real operator sees only the legitimate client.
    let (session, mut events) =
        operator_connect(&server.endpoint(), OPERATOR_TOKEN, server.pinned_tls())
            .await
            .expect("real operator connect");
    session.list_clients().unwrap();
    assert_eq!(
        await_clients(&mut events).await,
        vec!["e2e-client".to_string()]
    );
    impostor.abort();
    client_task.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn per_client_tokens_do_not_enable_single_token_mode() {
    // Per-client tokens + shared token, no operator token: the
    // shared token must not become an operator credential.
    let server = TestServer::start_custom("conncode-perclient", |opts| {
        opts.operator_token = None;
        opts.client_tokens.insert(
            "e2e-client".to_string(),
            "per-client-token-0123456789-abcdefghijklmnop".to_string(),
        );
    })
    .await;
    let err = operator_connect(&server.endpoint(), CLIENT_TOKEN, server.pinned_tls()).await;
    assert!(
        err.is_err(),
        "shared token must not operate when per-client tokens are configured"
    );
}

/// CLI end to end: spawn the real binary as a single-token server,
/// read the connection code it prints, then connect a client and
/// list clients as operator using only `--code`.
#[tokio::test(flavor = "multi_thread")]
async fn cli_code_end_to_end() {
    use std::io::{BufRead, BufReader};
    use std::process::{Command, Stdio};

    let bin = env!("CARGO_BIN_EXE_yuanqi-shenkong");
    let dir = common::TempDir::new("conncode-cli");
    let port = common::free_port();
    let endpoint = format!("127.0.0.1:{}", port);
    let token = "cli-single-token-0123456789-abcdefghijklmnopqr";

    let mut server = Command::new(bin)
        .args([
            "server",
            "--listen",
            &endpoint,
            "--token",
            token,
            "--tls-cert-dir",
            dir.path().to_str().unwrap(),
        ])
        .stderr(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .expect("spawn server binary");
    // Read stderr lines until the connection code appears.
    let stderr = server.stderr.take().unwrap();
    let (tx, rx) = std::sync::mpsc::channel::<String>();
    std::thread::spawn(move || {
        for line in BufReader::new(stderr).lines() {
            match line {
                Ok(line) => {
                    if tx.send(line).is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    });
    let mut code_text = None;
    let mut saw_single_warning = false;
    let deadline = std::time::Instant::now() + WAIT;
    while std::time::Instant::now() < deadline {
        match rx.recv_timeout(Duration::from_millis(200)) {
            Ok(line) => {
                if line.contains("SINGLE-TOKEN MODE") {
                    saw_single_warning = true;
                }
                if let Some(idx) = line.find("yq1.") {
                    code_text = Some(line[idx..].trim().to_string());
                    break;
                }
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    let code_text = code_text.expect("server must print a connection code at startup");
    assert!(
        saw_single_warning,
        "single-token startup warning must print"
    );
    let code = ConnectionCode::decode(&code_text).unwrap();
    assert_eq!(code.server, endpoint);
    assert_eq!(code.role, CodeRole::Any);
    assert_eq!(code.token, token);

    // Client via --code only (plus a forward to a dead local port;
    // registration is what matters).
    let fwd_port = common::free_port();
    let mut client = Command::new(bin)
        .args([
            "client",
            "--code",
            &code_text,
            "--name",
            "cli-client",
            "--forward",
            &format!("{}:127.0.0.1:9", fwd_port),
        ])
        .stderr(Stdio::null())
        .stdout(Stdio::null())
        .spawn()
        .expect("spawn client binary");

    // Operator via the same --code: list clients until cli-client shows.
    let mut listed = false;
    let deadline = std::time::Instant::now() + WAIT;
    while std::time::Instant::now() < deadline {
        let out = Command::new(bin)
            .args(["clients", "--code", &code_text])
            .output()
            .expect("run clients --code");
        if out.status.success() && String::from_utf8_lossy(&out.stdout).contains("cli-client") {
            listed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert!(listed, "clients --code must list the --code client");

    // Conflict: --code plus --server is an explicit error.
    let out = Command::new(bin)
        .args(["clients", "--code", &code_text, "--server", &endpoint])
        .output()
        .expect("run conflicting clients");
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("--code already carries"),
        "conflict error must explain itself: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Truncated code: clear checksum error, no connection attempt.
    let truncated = &code_text[..code_text.len() - 6];
    let out = Command::new(bin)
        .args(["clients", "--code", truncated])
        .output()
        .expect("run truncated clients");
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("checksum")
            || String::from_utf8_lossy(&out.stderr).contains("校验"),
        "truncated code must fail with a checksum message: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let _ = client.kill();
    let _ = server.kill();
    let _ = client.wait();
    let _ = server.wait();
}

#[tokio::test(flavor = "multi_thread")]
async fn no_operator_keeps_forward_only_mode() {
    // --no-operator: single token joins as client, but operator
    // connections are rejected (the old forward-only behaviour).
    let server = TestServer::start_custom("conncode-noop", |opts| {
        opts.operator_token = None;
        opts.operator_disabled = true;
    })
    .await;
    let (client_task, _rx) = spawn_client(&server, ClientSpec::new(server.dir.path())).await;
    match operator_connect(&server.endpoint(), CLIENT_TOKEN, server.pinned_tls()).await {
        Err(_) => {}
        Ok((session, mut events)) => {
            let _ = session.list_clients();
            let deadline = tokio::time::Instant::now() + WAIT;
            loop {
                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                match timeout(remaining, events.recv()).await {
                    Ok(Some(SessionEvent::Clients(_))) => {
                        panic!("operator connected despite --no-operator")
                    }
                    Ok(Some(SessionEvent::Disconnected(_))) | Ok(None) => break,
                    Ok(Some(_)) => continue,
                    Err(_) => panic!("operator session neither died nor listed"),
                }
            }
        }
    }
    client_task.abort();
}

/// CLI: first start with no token at all auto-generates one, saves
/// it owner-only, prints the connection code; a restart loads the
/// same token so the saved code keeps working.
#[tokio::test(flavor = "multi_thread")]
async fn cli_auto_generated_token_persists_across_restart() {
    use std::io::{BufRead, BufReader};
    use std::process::{Command, Stdio};

    let bin = env!("CARGO_BIN_EXE_yuanqi-shenkong");
    let dir = common::TempDir::new("conncode-auto");
    let port = common::free_port();
    let endpoint = format!("127.0.0.1:{}", port);

    let start = |bin: &str, endpoint: &str, dir: &common::TempDir| {
        let mut server = Command::new(bin)
            .args([
                "server",
                "--listen",
                endpoint,
                "--tls-cert-dir",
                dir.path().to_str().unwrap(),
            ])
            .stderr(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .expect("spawn server binary");
        let stderr = server.stderr.take().unwrap();
        let (tx, rx) = std::sync::mpsc::channel::<String>();
        std::thread::spawn(move || {
            for line in BufReader::new(stderr).lines() {
                match line {
                    Ok(line) => {
                        if tx.send(line).is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        });
        let mut code = None;
        let deadline = std::time::Instant::now() + WAIT;
        while std::time::Instant::now() < deadline {
            match rx.recv_timeout(Duration::from_millis(200)) {
                Ok(line) => {
                    if let Some(idx) = line.find("yq1.") {
                        code = Some(line[idx..].trim().to_string());
                        break;
                    }
                }
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }
        (server, code.expect("server must print a connection code"))
    };

    let (mut server, code_text) = start(bin, &endpoint, &dir);
    let code = ConnectionCode::decode(&code_text).unwrap();
    assert_eq!(code.role, CodeRole::Any);
    assert_eq!(
        code.token.chars().count(),
        32,
        "generated token is 32 chars"
    );
    // Saved owner-only next to the TLS identity.
    let token_file = dir.path().join("yuanqi-server-token.txt");
    let saved = std::fs::read_to_string(&token_file).unwrap();
    assert_eq!(saved.trim(), code.token);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&token_file).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
    // The printed code connects as operator right away.
    let out = Command::new(bin)
        .args(["clients", "--code", &code_text])
        .output()
        .expect("clients --code");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let _ = server.kill();
    let _ = server.wait();

    // Restart: same token loaded, same code still valid.
    let (mut server, code_text2) = start(bin, &endpoint, &dir);
    assert_eq!(code_text2, code_text, "restart must reuse the saved token");
    let out = Command::new(bin)
        .args(["clients", "--code", &code_text])
        .output()
        .expect("clients --code after restart");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let _ = server.kill();
    let _ = server.wait();

    // --no-auto-token with no token anywhere: clear refusal.
    let dir2 = common::TempDir::new("conncode-auto-off");
    let out = Command::new(bin)
        .args([
            "server",
            "--listen",
            &endpoint,
            "--no-auto-token",
            "--tls-cert-dir",
            dir2.path().to_str().unwrap(),
        ])
        .output()
        .expect("server --no-auto-token");
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("no client token configured"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}
