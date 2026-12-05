//! End-to-end tunnel data plane: real server + real client +
//! a local echo service, bytes pushed through the forwarded port.

mod common;

use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

use common::*;
use yuanqi_shenkong::config::Forward;

/// Connect to a forwarded port, retrying until the forward is live
/// (registration completes just after client auth).
async fn connect_forwarded(port: u16) -> TcpStream {
    let deadline = Instant::now() + WAIT;
    loop {
        if let Ok(mut stream) = TcpStream::connect(("127.0.0.1", port)).await {
            // A listening socket alone does not prove the stream
            // path works; round-trip one byte. If the forward is
            // not registered yet the connection is refused or
            // dropped, and we retry on a fresh socket.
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
async fn tunnel_echo_roundtrip_bulk_and_half_close() {
    let server = TestServer::start("tunnel-echo").await;
    let echo_port = spawn_echo().await;
    let remote_port = free_port();
    let mut spec = ClientSpec::new(server.dir.path());
    spec.forwards = vec![Forward {
        remote_port,
        local_host: "127.0.0.1".to_string(),
        local_port: echo_port,
    }];
    let (_client, _events) = spawn_client(&server, spec).await;

    let mut stream = connect_forwarded(remote_port).await;

    // Small message.
    stream.write_all(b"hello tunnel").await.unwrap();
    let mut buf = [0u8; 12];
    timeout(WAIT, stream.read_exact(&mut buf))
        .await
        .expect("small echo timed out")
        .unwrap();
    assert_eq!(&buf, b"hello tunnel");

    // 8 MiB bulk — far beyond every bounded queue on the path, so
    // relay backpressure (not close-on-full) is what carries it —
    // written and read concurrently in both directions at once.
    let payload = patterned_bytes(8 * 1024 * 1024, 0x5eed);
    let (mut read_half, mut write_half) = stream.into_split();
    let to_send = payload.clone();
    let writer = tokio::spawn(async move {
        write_half.write_all(&to_send).await.unwrap();
        write_half.shutdown().await.unwrap();
        write_half
    });
    let mut received = Vec::with_capacity(payload.len());
    let mut chunk = [0u8; 64 * 1024];
    loop {
        let n = timeout(WAIT, read_half.read(&mut chunk))
            .await
            .expect("bulk echo timed out")
            .unwrap();
        if n == 0 {
            break; // EOF: our half-close propagated and echo closed.
        }
        received.extend_from_slice(&chunk[..n]);
    }
    let _write_half = writer.await.unwrap();
    assert_eq!(received.len(), payload.len());
    assert_eq!(received, payload, "bulk payload corrupted in transit");
}

#[tokio::test]
async fn tunnel_concurrent_streams_stay_separate() {
    let server = TestServer::start("tunnel-concurrent").await;
    let echo_port = spawn_echo().await;
    let remote_port = free_port();
    let mut spec = ClientSpec::new(server.dir.path());
    spec.forwards = vec![Forward {
        remote_port,
        local_host: "127.0.0.1".to_string(),
        local_port: echo_port,
    }];
    let (_client, _events) = spawn_client(&server, spec).await;
    // Prove the forward is live before fanning out.
    drop(connect_forwarded(remote_port).await);

    let mut tasks = Vec::new();
    for i in 0..8u32 {
        tasks.push(tokio::spawn(async move {
            let stream = TcpStream::connect(("127.0.0.1", remote_port))
                .await
                .unwrap();
            let payload = patterned_bytes(128 * 1024, 0x1000 + i);
            let (mut r, mut w) = stream.into_split();
            let to_send = payload.clone();
            let writer = tokio::spawn(async move {
                w.write_all(&to_send).await.unwrap();
                w.shutdown().await.unwrap();
            });
            let mut received = Vec::with_capacity(payload.len());
            let mut chunk = [0u8; 32 * 1024];
            loop {
                let n = timeout(WAIT, r.read(&mut chunk))
                    .await
                    .expect("concurrent echo timed out")
                    .unwrap();
                if n == 0 {
                    break;
                }
                received.extend_from_slice(&chunk[..n]);
            }
            writer.await.unwrap();
            assert_eq!(received, payload, "stream {} payload mixed up", i);
        }));
    }
    for t in tasks {
        t.await.unwrap();
    }
}

#[tokio::test]
async fn tunnel_to_dead_local_port_closes_stream() {
    let server = TestServer::start("tunnel-dead").await;
    let dead_port = free_port(); // nothing listens here
    let remote_port = free_port();
    let mut spec = ClientSpec::new(server.dir.path());
    spec.forwards = vec![Forward {
        remote_port,
        local_host: "127.0.0.1".to_string(),
        local_port: dead_port,
    }];
    let (_client, _events) = spawn_client(&server, spec).await;

    // The forwarded port listens, but every stream must be closed
    // promptly because the client cannot dial the local service.
    let deadline = Instant::now() + WAIT;
    loop {
        if let Ok(mut stream) = TcpStream::connect(("127.0.0.1", remote_port)).await {
            let _ = stream.write_all(b"anyone there?").await;
            let mut buf = [0u8; 64];
            match timeout(Duration::from_secs(5), stream.read(&mut buf)).await {
                Ok(Ok(0)) | Ok(Err(_)) => return, // closed, as required
                Ok(Ok(n)) => panic!("dead local service echoed {} bytes", n),
                Err(_) => panic!("stream to dead local port hung instead of closing"),
            }
        }
        assert!(Instant::now() < deadline, "forwarded port never listened");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test]
async fn client_reconnects_and_forward_recovers_after_server_restart() {
    let server = TestServer::start("tunnel-reconnect").await;
    let echo_port = spawn_echo().await;
    let remote_port = free_port();
    let mut spec = ClientSpec::new(server.dir.path());
    spec.forwards = vec![Forward {
        remote_port,
        local_host: "127.0.0.1".to_string(),
        local_port: echo_port,
    }];
    let (_client, _events) = spawn_client(&server, spec).await;
    drop(connect_forwarded(remote_port).await);

    // Kill the server and bring it back on the same address with
    // the same identity directory (same fingerprint, so the
    // client's pin still matches). The client must reconnect on
    // its own backoff and re-register the forward.
    let (dir, addr, fingerprint) = server.stop();
    tokio::time::sleep(Duration::from_millis(200)).await;
    let tls = yuanqi_shenkong::tls::ServerTlsOptions {
        cert_dir: Some(dir.path().to_path_buf()),
        ..Default::default()
    };
    let opts = yuanqi_shenkong::server::ServerOptions {
        listen: addr,
        client_token: Some(CLIENT_TOKEN.to_string()),
        operator_token: Some(OPERATOR_TOKEN.to_string()),
        bind_host: std::net::IpAddr::from([127, 0, 0, 1]),
        tls,
        ..Default::default()
    };
    let server_task = tokio::spawn(yuanqi_shenkong::server::run_server(opts));

    // Backoff starts at 1 s; allow a generous bounded window.
    let mut stream = connect_forwarded(remote_port).await;
    stream.write_all(b"back again").await.unwrap();
    let mut buf = [0u8; 10];
    timeout(WAIT, stream.read_exact(&mut buf))
        .await
        .expect("post-reconnect echo timed out")
        .unwrap();
    assert_eq!(&buf, b"back again");
    assert_eq!(
        fingerprint,
        yuanqi_shenkong::tls::load_server_identity(
            &yuanqi_shenkong::tls::ServerTlsOptions {
                cert_dir: Some(dir.path().to_path_buf()),
                ..Default::default()
            },
            addr,
        )
        .unwrap()
        .fingerprint,
        "identity must persist across restarts"
    );
    server_task.abort();
}
