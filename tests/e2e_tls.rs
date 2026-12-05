//! End-to-end TLS trust paths against the real server: correct
//! pin and custom CA succeed; plaintext, wrong fingerprint, wrong
//! CA and expired certificates are refused before any token is
//! accepted. Role binding (client token cannot become operator
//! and vice versa) is covered here too.

mod common;

use std::path::{Path, PathBuf};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

use common::*;
use yuanqi_shenkong::client::{run_client, ClientOptions};
use yuanqi_shenkong::protocol::{read_frame, write_frame, Frame};
use yuanqi_shenkong::session::connect as operator_connect;
use yuanqi_shenkong::tls::{
    connect_tls, ClientTlsOptions, Fingerprint, ServerTlsOptions, TlsError, TrustMethod,
};

#[tokio::test]
async fn pinned_operator_connects_with_expected_fingerprint() {
    let server = TestServer::start("tls-pin-ok").await;
    let (session, _rx) = spawn_operator(&server).await;
    let info = session.tls_info();
    assert_eq!(info.fingerprint, server.fingerprint);
    assert_eq!(info.trust_method, TrustMethod::Pinned);
    assert!(
        info.protocol_version
            .as_deref()
            .map(|v| v.starts_with("TLS 1."))
            .unwrap_or(false),
        "unexpected TLS version: {:?}",
        info.protocol_version
    );
    session.disconnect();
}

#[tokio::test]
async fn wrong_fingerprint_rejected_and_client_stops() {
    let server = TestServer::start("tls-pin-bad").await;
    let mut tls = server.pinned_tls();
    tls.fingerprint = Some(Fingerprint::of_der(b"some other certificate"));

    // Operator path: hard mismatch error, no fallback prompt.
    let err = connect_tls(&server.endpoint(), &tls, None)
        .await
        .expect_err("wrong pin must be rejected");
    assert!(
        matches!(err, TlsError::FingerprintMismatch { .. }),
        "wrong error: {}",
        err
    );
    assert!(err.is_fatal());

    // Tunnel client path: a pin mismatch is fatal, so run_client
    // returns instead of retrying forever.
    let opts = ClientOptions {
        server: server.endpoint(),
        token: CLIENT_TOKEN.to_string(),
        forwards: Vec::new(),
        udp_forwards: Vec::new(),
        domains: Vec::new(),
        rate_limit_bps: 0,
        config_path: None,
        name: "pin-mismatch".to_string(),
        file_root: server.dir.path().join("fr"),
        desktop: None,
        enable_shell: false,
        enable_files: false,
        clipboard_sync: false,
        p2p: false,
        clipboard_backend: None,
        stats: None,
        tls,
    };
    let result = timeout(WAIT, run_client(opts))
        .await
        .expect("client must stop on pin mismatch, not retry");
    assert!(result.is_err(), "pin mismatch client must fail");
}

#[tokio::test]
async fn plaintext_rejected_and_server_survives() {
    let server = TestServer::start("tls-plaintext").await;

    // Speak plaintext HTTP at the TLS port: the connection must be
    // dropped without any application answer.
    let mut raw = TcpStream::connect(server.addr).await.unwrap();
    raw.write_all(b"GET / HTTP/1.0\r\n\r\n").await.unwrap();
    let mut buf = [0u8; 256];
    match timeout(Duration::from_secs(10), raw.read(&mut buf)).await {
        Ok(Ok(0)) | Ok(Err(_)) => {} // closed / reset: rejected
        Ok(Ok(n)) => {
            // A TLS alert record is fine; plaintext application data
            // (anything not starting with a TLS record header) is not.
            assert_eq!(buf[0], 0x15, "server answered plaintext with {} bytes", n);
        }
        Err(_) => panic!("plaintext connection was left hanging"),
    }
    drop(raw);

    // The server is unharmed: a legit pinned operator still gets in.
    let (session, _rx) = spawn_operator(&server).await;
    session.disconnect();
}

/// Build a CA + leaf fixture with rcgen (test-only dependency) and
/// return (ca_pem_path, server TLS options serving the leaf).
fn ca_fixture(dir: &Path, tag: &str) -> (PathBuf, ServerTlsOptions) {
    let ca_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, format!("{} CA", tag));
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::DigitalSignature,
    ];
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();

    let leaf_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut leaf_params =
        rcgen::CertificateParams::new(vec!["localhost".to_string(), "127.0.0.1".to_string()])
            .unwrap();
    leaf_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "localhost");
    leaf_params.is_ca = rcgen::IsCa::ExplicitNoCa;
    leaf_params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
    leaf_params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    let issuer = rcgen::Issuer::from_params(&ca_params, &ca_key);
    let leaf_cert = leaf_params.signed_by(&leaf_key, &issuer).unwrap();

    let ca_path = dir.join(format!("{}-ca.pem", tag));
    std::fs::write(&ca_path, ca_cert.pem()).unwrap();
    let cert_path = dir.join(format!("{}-leaf-cert.pem", tag));
    std::fs::write(&cert_path, format!("{}{}", leaf_cert.pem(), ca_cert.pem())).unwrap();
    let key_path = dir.join(format!("{}-leaf-key.pem", tag));
    std::fs::write(&key_path, leaf_key.serialize_pem()).unwrap();
    (
        ca_path,
        ServerTlsOptions {
            cert_path: Some(cert_path),
            key_path: Some(key_path),
            ..Default::default()
        },
    )
}

#[tokio::test]
async fn custom_ca_accepted_wrong_ca_rejected() {
    let dir = TempDir::new("tls-ca");
    let (ca_path, server_tls) = ca_fixture(dir.path(), "good");
    let (wrong_ca_path, _unused) = ca_fixture(dir.path(), "wrong");
    let server = TestServer::start_with_tls(dir, server_tls).await;

    // Correct CA: chain + IP SAN verify, trust method is CA.
    let tls = ClientTlsOptions {
        ca_cert: Some(ca_path),
        known_hosts: Some(server.dir.path().join("kh.toml")),
        ..Default::default()
    };
    let (session, _rx) = operator_connect(&server.endpoint(), OPERATOR_TOKEN, tls)
        .await
        .expect("custom CA operator connect");
    assert_eq!(session.tls_info().trust_method, TrustMethod::CaVerified);
    session.disconnect();

    // Wrong CA: hard failure, no first-use fallback.
    let tls = ClientTlsOptions {
        ca_cert: Some(wrong_ca_path),
        known_hosts: Some(server.dir.path().join("kh.toml")),
        ..Default::default()
    };
    let err = connect_tls(&server.endpoint(), &tls, None)
        .await
        .expect_err("wrong CA must be rejected");
    assert!(
        matches!(err, TlsError::CertificateInvalid { .. }),
        "wrong error: {}",
        err
    );
}

#[tokio::test]
async fn expired_certificate_rejected_even_when_pinned() {
    let dir = TempDir::new("tls-expired");
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut params = rcgen::CertificateParams::new(vec!["127.0.0.1".to_string()]).unwrap();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "expired");
    params.not_before = rcgen::date_time_ymd(2020, 1, 1);
    params.not_after = rcgen::date_time_ymd(2021, 1, 1);
    params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    let cert = params.self_signed(&key).unwrap();
    let cert_path = dir.path().join("cert.pem");
    let key_path = dir.path().join("key.pem");
    std::fs::write(&cert_path, cert.pem()).unwrap();
    std::fs::write(&key_path, key.serialize_pem()).unwrap();
    let server = TestServer::start_with_tls(
        dir,
        ServerTlsOptions {
            cert_path: Some(cert_path),
            key_path: Some(key_path),
            ..Default::default()
        },
    )
    .await;

    // The pin is exactly right; expiry still wins.
    let err = connect_tls(&server.endpoint(), &server.pinned_tls(), None)
        .await
        .expect_err("expired cert must be rejected");
    match &err {
        TlsError::CertificateInvalid { reason, .. } => {
            assert!(reason.contains("expired"), "reason: {}", reason)
        }
        other => panic!("wrong error: {}", other),
    }
}

#[tokio::test]
async fn role_is_bound_to_the_credential() {
    let server = TestServer::start("tls-role").await;

    // Client token + OperatorHello: connection closed, no client list.
    assert_hello_rejected(&server, CLIENT_TOKEN, Frame::OperatorHello).await;
    // Operator token + ClientHello: connection closed.
    assert_hello_rejected(
        &server,
        OPERATOR_TOKEN,
        Frame::ClientHello {
            name: "sneaky".to_string(),
        },
    )
    .await;
    // Wrong token entirely: auth refused.
    let (stream, _peer, _info) = connect_tls(&server.endpoint(), &server.pinned_tls(), None)
        .await
        .unwrap();
    let (mut reader, mut writer) = tokio::io::split(stream);
    write_frame(
        &mut writer,
        &Frame::AuthRequest {
            token: WRONG_TOKEN.to_string(),
        },
    )
    .await
    .unwrap();
    match timeout(WAIT, read_frame(&mut reader)).await {
        Ok(Ok(Some(Frame::AuthResponse { ok: false, .. }))) => {}
        Ok(Ok(None)) | Ok(Err(_)) => {} // closed outright is also a refusal
        other => panic!(
            "wrong token was not refused: {:?}",
            other.map(|r| r.map(|f| f.map(|_| "frame")))
        ),
    }
}

/// Authenticate with `token`, send a hello for the other role, and
/// require the server to close the connection without serving it.
async fn assert_hello_rejected(server: &TestServer, token: &str, hello: Frame) {
    let (stream, _peer, _info) = connect_tls(&server.endpoint(), &server.pinned_tls(), None)
        .await
        .unwrap();
    let (mut reader, mut writer) = tokio::io::split(stream);
    write_frame(
        &mut writer,
        &Frame::AuthRequest {
            token: token.to_string(),
        },
    )
    .await
    .unwrap();
    match timeout(WAIT, read_frame(&mut reader)).await {
        Ok(Ok(Some(Frame::AuthResponse { ok: true, .. }))) => {}
        other => panic!(
            "auth unexpectedly failed: {:?}",
            other.map(|r| r.map(|f| f.map(|_| "frame")))
        ),
    }
    write_frame(&mut writer, &hello).await.unwrap();
    // Whatever comes next, it must not be a served answer: the
    // connection closes (EOF/error) with no ClientsList/ForwardAck.
    match timeout(WAIT, read_frame(&mut reader)).await {
        Ok(Ok(None)) | Ok(Err(_)) => {}
        Ok(Ok(Some(frame))) => panic!("role-mismatched hello was served: {:?}", frame),
        Err(_) => panic!("role-mismatched hello left the connection hanging"),
    }
}
