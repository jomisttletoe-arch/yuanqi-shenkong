//! End-to-end mutual TLS: a real server requiring client
//! certificates (`--tls-client-ca`), a real tunnel client and a
//! real operator presenting certificates issued by that CA, plus
//! the rejection paths (no certificate, wrong-CA certificate) and
//! the default-off behaviour. The token is still required and
//! still decides the role; the certificate is a second factor.

mod common;

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

use common::*;
use yuanqi_shenkong::config::Forward;
use yuanqi_shenkong::session::SessionEvent;
use yuanqi_shenkong::tls::{
    generate_client_ca, issue_client_certificate, ClientTlsOptions, IssuedClientCertificate,
    ServerTlsOptions,
};

/// CA + client/operator certificates in `dir`, and server TLS
/// options requiring that CA.
struct MtlsMaterial {
    server_tls: ServerTlsOptions,
    client: IssuedClientCertificate,
    operator: IssuedClientCertificate,
}

fn mtls_material(dir: &Path) -> MtlsMaterial {
    let ca = generate_client_ca(&dir.join("ca"), "e2e client CA", 365).unwrap();
    let client = issue_client_certificate(
        &ca.cert_path,
        &ca.key_path,
        &dir.join("client-cert"),
        "e2e-client",
        365,
    )
    .unwrap();
    let operator = issue_client_certificate(
        &ca.cert_path,
        &ca.key_path,
        &dir.join("operator-cert"),
        "e2e-operator",
        365,
    )
    .unwrap();
    MtlsMaterial {
        server_tls: ServerTlsOptions {
            cert_dir: Some(dir.join("server-identity")),
            client_ca: Some(ca.cert_path.clone()),
            ..Default::default()
        },
        client,
        operator,
    }
}

fn with_client_cert(
    mut tls: ClientTlsOptions,
    issued: &IssuedClientCertificate,
) -> ClientTlsOptions {
    tls.client_cert = Some(issued.cert_path.clone());
    tls.client_key = Some(issued.key_path.clone());
    tls
}

async fn connect_forwarded(port: u16) -> TcpStream {
    let deadline = Instant::now() + WAIT;
    loop {
        if let Ok(mut stream) = TcpStream::connect(("127.0.0.1", port)).await {
            if stream.write_all(b"p").await.is_ok() {
                let mut one = [0u8; 1];
                if let Ok(Ok(1)) =
                    timeout(Duration::from_secs(2), stream.read_exact(&mut one)).await
                {
                    assert_eq!(&one, b"p");
                    return stream;
                }
            }
        }
        assert!(
            Instant::now() < deadline,
            "forwarded port {} never became usable",
            port
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test]
async fn mtls_tunnel_and_shell_with_client_certificates() {
    let dir = TempDir::new("mtls-e2e");
    let material = mtls_material(dir.path());
    let server = TestServer::start_with_tls(dir, material.server_tls.clone()).await;

    // Tunnel client with its certificate + a forward + shell on.
    let echo_port = spawn_echo().await;
    let remote_port = free_port();
    let mut spec = ClientSpec::new(server.dir.path());
    spec.enable_shell = true;
    spec.forwards = vec![Forward {
        remote_port,
        local_host: "127.0.0.1".to_string(),
        local_port: echo_port,
    }];
    let client_tls = with_client_cert(server.pinned_tls(), &material.client);
    let (_client, _events) = spawn_client_tls(&server, spec, client_tls).await;

    // Bytes through the forwarded port.
    let mut stream = connect_forwarded(remote_port).await;
    stream.write_all(b"hello mtls tunnel").await.unwrap();
    let mut buf = [0u8; 17];
    timeout(WAIT, stream.read_exact(&mut buf))
        .await
        .expect("tunnel echo timed out")
        .unwrap();
    assert_eq!(&buf, b"hello mtls tunnel");
    drop(stream);

    // Operator with its own certificate: session reports the
    // server-confirmed mTLS status, and shell works.
    let operator_tls = with_client_cert(server.pinned_tls(), &material.operator);
    let (session, mut rx) = try_spawn_operator_tls(&server, operator_tls)
        .await
        .expect("operator with client certificate must connect");
    let info = session.tls_info();
    assert_eq!(info.mtls_required, Some(true));
    assert!(info.client_cert_configured);
    assert!(info.client_cert_confirmed);
    assert_eq!(
        info.client_cert_fingerprint,
        Some(material.operator.fingerprint)
    );
    let id = wait_client_id(&session, &mut rx, "e2e-client").await;
    #[cfg(unix)]
    let (shell, cmd) = ("sh", "echo hello-from-mtls-shell");
    #[cfg(windows)]
    let (shell, cmd) = ("cmd", "echo hello-from-mtls-shell");
    session.run_shell(id, shell, cmd, 30).unwrap();
    let mut stdout = String::new();
    loop {
        let ev = wait_event(&mut rx, "shell output/exit", |e| {
            matches!(
                e,
                SessionEvent::ShellOutput { .. } | SessionEvent::ShellExit { .. }
            )
        })
        .await;
        match ev {
            SessionEvent::ShellOutput {
                stderr: false,
                text,
                ..
            } => stdout.push_str(&text),
            SessionEvent::ShellExit { code, .. } => {
                assert_eq!(code, 0);
                break;
            }
            _ => {}
        }
    }
    assert!(
        stdout.contains("hello-from-mtls-shell"),
        "stdout: {:?}",
        stdout
    );
    session.disconnect();
}

#[tokio::test]
async fn mtls_operator_without_certificate_rejected() {
    let dir = TempDir::new("mtls-e2e-none");
    let material = mtls_material(dir.path());
    let server = TestServer::start_with_tls(dir, material.server_tls.clone()).await;
    // Correct operator token, pinned fingerprint — but no client
    // certificate. The handshake must reject before auth.
    let err = match try_spawn_operator_tls(&server, server.pinned_tls()).await {
        Ok(_) => panic!("operator without a client certificate must be rejected"),
        Err(e) => e,
    };
    let text = format!("{:#}", err);
    assert!(
        text.contains("client certificate"),
        "error should name the client certificate: {}",
        text
    );
}

#[tokio::test]
async fn mtls_operator_with_wrong_ca_certificate_rejected() {
    let dir = TempDir::new("mtls-e2e-wrong");
    let material = mtls_material(dir.path());
    let server = TestServer::start_with_tls(dir, material.server_tls.clone()).await;
    // A valid certificate from a different CA.
    let other_ca =
        generate_client_ca(&server.dir.path().join("other-ca"), "other CA", 365).unwrap();
    let other = issue_client_certificate(
        &other_ca.cert_path,
        &other_ca.key_path,
        &server.dir.path().join("other-client"),
        "e2e-operator",
        365,
    )
    .unwrap();
    let tls = with_client_cert(server.pinned_tls(), &other);
    let err = match try_spawn_operator_tls(&server, tls).await {
        Ok(_) => panic!("wrong-CA client certificate must be rejected"),
        Err(e) => e,
    };
    let text = format!("{:#}", err);
    assert!(
        text.contains("client certificate"),
        "error should name the client certificate: {}",
        text
    );
}

#[tokio::test]
async fn mtls_client_without_certificate_cannot_authenticate() {
    // A tunnel client with the right token but no certificate
    // never authenticates against an mTLS server; the fatal TLS
    // error ends the client instead of a reconnect loop.
    let dir = TempDir::new("mtls-e2e-client-none");
    let material = mtls_material(dir.path());
    let server = TestServer::start_with_tls(dir, material.server_tls.clone()).await;
    let spec = ClientSpec::new(server.dir.path());
    let (tx, mut rx) = tokio::sync::mpsc::channel(64);
    let opts = yuanqi_shenkong::client::ClientOptions {
        server: server.endpoint(),
        token: CLIENT_TOKEN.to_string(),
        forwards: spec.forwards,
        udp_forwards: Vec::new(),
        domains: Vec::new(),
        rate_limit_bps: 0,
        config_path: None,
        name: spec.name,
        file_root: spec.file_root,
        desktop: None,
        enable_shell: false,
        enable_files: false,
        clipboard_sync: false,
        p2p: false,
        clipboard_backend: None,
        stats: None,
        tls: server.pinned_tls(),
    };
    let task = tokio::spawn(yuanqi_shenkong::client::run_client_with_status(
        opts,
        Some(tx),
    ));
    let result = timeout(WAIT, task)
        .await
        .expect("client without a certificate must stop, not loop")
        .expect("client task panicked");
    let err = result.expect_err("client without a certificate must fail");
    let text = format!("{:#}", err);
    assert!(
        text.contains("client certificate"),
        "error should name the client certificate: {}",
        text
    );
    // No Authenticated event was ever reported.
    while let Ok(ev) = rx.try_recv() {
        assert!(
            !matches!(ev, yuanqi_shenkong::client::ClientEvent::Authenticated),
            "client authenticated without a certificate"
        );
    }
}

#[tokio::test]
async fn mtls_off_by_default_old_behaviour_unchanged() {
    // No client CA on the server: client and operator without
    // certificates connect exactly as before mTLS existed, and
    // the reported status says mTLS is not required.
    let server = TestServer::start("mtls-e2e-off").await;
    let spec = ClientSpec::new(server.dir.path());
    let (_client, _events) = spawn_client(&server, spec).await;
    let (session, mut rx) = spawn_operator(&server).await;
    let info = session.tls_info();
    assert_eq!(info.mtls_required, Some(false));
    assert!(!info.client_cert_configured);
    assert!(!info.client_cert_confirmed);
    let id = wait_client_id(&session, &mut rx, "e2e-client").await;
    assert!(id > 0);
    session.disconnect();
}

#[test]
fn mtls_material_paths_are_inside_temp_dir() {
    // Guard rail for the fixture itself: generated material never
    // lands in the repository working tree.
    let dir = TempDir::new("mtls-e2e-paths");
    let material = mtls_material(dir.path());
    let root: PathBuf = dir.path().to_path_buf();
    for path in [
        &material.client.cert_path,
        &material.client.key_path,
        &material.operator.cert_path,
        &material.operator.key_path,
    ] {
        assert!(
            path.starts_with(&root),
            "{} escapes temp dir",
            path.display()
        );
        assert!(path.is_file());
    }
}
