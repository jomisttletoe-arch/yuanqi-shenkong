//! Shared harness for the end-to-end integration tests.
//!
//! Every test runs the real stack in-process on localhost: a real
//! server (`server::run_server`), a real tunnel client
//! (`client::run_client_with_status`) and a real operator session
//! (`session::connect`), all over TLS with a pinned fingerprint.
//! Nothing here mocks the protocol; the only fake is the desktop
//! test's client, which speaks real frames but answers
//! `DesktopStart` with synthetic frames because CI machines have no
//! screen to capture.
//!
//! Ports are never hard-coded: a free ephemeral port is probed by
//! binding port 0, and server startup retries on a fresh port if
//! the probed one was taken in between. Every wait is bounded by a
//! deadline so a regression fails the test instead of hanging CI.

#![allow(dead_code)]

use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::timeout;

use yuanqi_shenkong::client::{run_client_with_status, ClientEvent, ClientOptions};
use yuanqi_shenkong::clipboard::ClipboardBackend;
use yuanqi_shenkong::config::{DomainForward, Forward};
use yuanqi_shenkong::desktop::DesktopConfig;
use yuanqi_shenkong::server::{run_server, ServerOptions};
use yuanqi_shenkong::session::{connect as operator_connect, OperatorSession, SessionEvent};
use yuanqi_shenkong::tls::{load_server_identity, ClientTlsOptions, Fingerprint, ServerTlsOptions};

/// Test-only tokens (the server requires >= 32 chars, all distinct).
pub const CLIENT_TOKEN: &str = "integration-client-token-0123456789abcdef";
pub const OPERATOR_TOKEN: &str = "integration-operator-token-fedcba9876543210";
pub const WRONG_TOKEN: &str = "integration-wrong-token-0000111122223333";

/// Generous per-wait deadline: localhost work finishes in
/// milliseconds, but a loaded CI runner must not flake.
pub const WAIT: Duration = Duration::from_secs(20);

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// A unique temp directory that deletes itself on drop.
pub struct TempDir(PathBuf);

impl TempDir {
    pub fn new(tag: &str) -> TempDir {
        let n = TEMP_COUNTER.fetch_add(1, Ordering::SeqCst);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path = std::env::temp_dir().join(format!(
            "yuanqi-e2e-{}-{}-{}-{:x}",
            tag,
            std::process::id(),
            n,
            nanos & 0xffff_ffff
        ));
        std::fs::create_dir_all(&path).expect("create temp dir");
        TempDir(path)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Probe a free ephemeral TCP port on localhost.
pub fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("probe bind");
    listener.local_addr().expect("probe addr").port()
}

/// A running test server plus everything a test needs to talk to it.
pub struct TestServer {
    pub addr: SocketAddr,
    pub fingerprint: Fingerprint,
    pub dir: TempDir,
    task: JoinHandle<anyhow::Result<()>>,
}

impl TestServer {
    /// Server with a generated self-signed identity in its temp dir.
    pub async fn start(tag: &str) -> TestServer {
        let dir = TempDir::new(tag);
        let tls = ServerTlsOptions {
            cert_dir: Some(dir.path().to_path_buf()),
            ..Default::default()
        };
        Self::start_with_tls(dir, tls).await
    }

    /// Server with caller-supplied TLS options (custom CA leaf,
    /// expired cert, ...). The identity is loaded once here to learn
    /// the fingerprint tests should pin; the server then loads the
    /// same material itself.
    /// Server with caller-tweaked options (gateways, rate limits,
    /// dashboard, allowlists, config path for hot reload...).
    pub async fn start_custom(tag: &str, modify: impl Fn(&mut ServerOptions)) -> TestServer {
        let dir = TempDir::new(tag);
        let tls = ServerTlsOptions {
            cert_dir: Some(dir.path().to_path_buf()),
            ..Default::default()
        };
        Self::start_inner(dir, tls, modify).await
    }

    pub async fn start_with_tls(dir: TempDir, tls: ServerTlsOptions) -> TestServer {
        Self::start_inner(dir, tls, |_| {}).await
    }

    async fn start_inner(
        dir: TempDir,
        tls: ServerTlsOptions,
        modify: impl Fn(&mut ServerOptions),
    ) -> TestServer {
        let mut last_err = String::new();
        for _ in 0..8 {
            let addr = SocketAddr::from(([127, 0, 0, 1], free_port()));
            let fingerprint = load_server_identity(&tls, addr)
                .expect("load test server identity")
                .fingerprint;
            let mut opts = ServerOptions {
                listen: addr,
                client_token: Some(CLIENT_TOKEN.to_string()),
                operator_token: Some(OPERATOR_TOKEN.to_string()),
                bind_host: IpAddr::from([127, 0, 0, 1]),
                tls: tls.clone(),
                ..Default::default()
            };
            modify(&mut opts);
            let mut task = tokio::spawn(run_server(opts));
            // Wait until the listener accepts (or the task dies,
            // e.g. the probed port was taken). The probe connection
            // is one plaintext handshake failure on a fresh server;
            // the ban threshold is far above that.
            let deadline = Instant::now() + WAIT;
            loop {
                if task.is_finished() {
                    match (&mut task).await {
                        Ok(Err(e)) => last_err = e.to_string(),
                        Ok(Ok(())) => last_err = "server exited cleanly".to_string(),
                        Err(e) => last_err = e.to_string(),
                    }
                    break;
                }
                if TcpStream::connect(addr).await.is_ok() {
                    return TestServer {
                        addr,
                        fingerprint,
                        dir,
                        task,
                    };
                }
                assert!(
                    Instant::now() < deadline,
                    "server never listened on {}",
                    addr
                );
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        }
        panic!("could not start test server: {}", last_err);
    }

    pub fn endpoint(&self) -> String {
        self.addr.to_string()
    }

    /// Client/operator TLS options pinning this server's fingerprint,
    /// with known-hosts isolated inside the test's temp dir.
    pub fn pinned_tls(&self) -> ClientTlsOptions {
        ClientTlsOptions {
            fingerprint: Some(self.fingerprint),
            known_hosts: Some(self.dir.path().join("known_hosts.toml")),
            ..Default::default()
        }
    }

    /// Stop the server task (used by the reconnect test).
    pub fn stop(mut self) -> (TempDir, SocketAddr, Fingerprint) {
        self.task.abort();
        // TestServer implements Drop, so move the dir out by
        // swapping in an empty placeholder (its Drop is a no-op).
        let dir = std::mem::replace(&mut self.dir, TempDir(PathBuf::new()));
        (dir, self.addr, self.fingerprint)
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Knobs for one test tunnel client. Shell/files/desktop default
/// off, exactly like production.
pub struct ClientSpec {
    pub name: String,
    pub forwards: Vec<Forward>,
    pub udp_forwards: Vec<Forward>,
    pub domains: Vec<DomainForward>,
    pub rate_limit_bps: u64,
    pub config_path: Option<PathBuf>,
    pub enable_shell: bool,
    pub enable_files: bool,
    pub clipboard_sync: bool,
    pub p2p: bool,
    pub clipboard_backend: Option<std::sync::Arc<dyn ClipboardBackend>>,
    pub desktop: Option<DesktopConfig>,
    pub file_root: PathBuf,
}

impl ClientSpec {
    pub fn new(dir: &Path) -> ClientSpec {
        ClientSpec {
            name: "e2e-client".to_string(),
            forwards: Vec::new(),
            udp_forwards: Vec::new(),
            domains: Vec::new(),
            rate_limit_bps: 0,
            config_path: None,
            enable_shell: false,
            enable_files: false,
            clipboard_sync: false,
            p2p: false,
            clipboard_backend: None,
            desktop: None,
            file_root: dir.join("file-root"),
        }
    }
}

/// Spawn a real tunnel client against `server` and wait until it
/// has authenticated. Forward registration happens right after
/// auth; tunnel tests poll the forwarded port, so no fixed sleep
/// is needed anywhere.
pub async fn spawn_client(
    server: &TestServer,
    spec: ClientSpec,
) -> (JoinHandle<anyhow::Result<()>>, mpsc::Receiver<ClientEvent>) {
    spawn_client_tls(server, spec, server.pinned_tls()).await
}

/// Like [`spawn_client`], with caller-supplied TLS options (mTLS
/// client certificate, custom CA, ...).
pub async fn spawn_client_tls(
    server: &TestServer,
    spec: ClientSpec,
    tls: ClientTlsOptions,
) -> (JoinHandle<anyhow::Result<()>>, mpsc::Receiver<ClientEvent>) {
    let (tx, mut rx) = mpsc::channel::<ClientEvent>(64);
    let opts = ClientOptions {
        server: server.endpoint(),
        token: CLIENT_TOKEN.to_string(),
        forwards: spec.forwards,
        udp_forwards: spec.udp_forwards,
        domains: spec.domains,
        rate_limit_bps: spec.rate_limit_bps,
        config_path: spec.config_path,
        name: spec.name,
        file_root: spec.file_root,
        desktop: spec.desktop,
        enable_shell: spec.enable_shell,
        enable_files: spec.enable_files,
        clipboard_sync: spec.clipboard_sync,
        p2p: spec.p2p,
        clipboard_backend: spec.clipboard_backend,
        stats: None,
        tls,
    };
    let task = tokio::spawn(run_client_with_status(opts, Some(tx)));
    let deadline = Instant::now() + WAIT;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        match timeout(remaining, rx.recv()).await {
            Ok(Some(ClientEvent::Authenticated)) => break,
            Ok(Some(ClientEvent::ForwardFailed { message, .. })) => {
                panic!("forward registration failed: {}", message)
            }
            Ok(Some(ClientEvent::AuthRejected { message })) => {
                panic!("client auth rejected: {}", message)
            }
            Ok(Some(_)) => continue,
            Ok(None) => panic!("client status channel closed before auth"),
            Err(_) => panic!("client did not authenticate within {:?}", WAIT),
        }
    }
    (task, rx)
}

/// Connect a real operator session (pinned TLS + operator token).
pub async fn spawn_operator(
    server: &TestServer,
) -> (OperatorSession, mpsc::Receiver<SessionEvent>) {
    operator_connect(&server.endpoint(), OPERATOR_TOKEN, server.pinned_tls())
        .await
        .expect("operator connect")
}

/// Try to connect an operator session with caller-supplied TLS
/// options; the error is returned for rejection tests.
pub async fn try_spawn_operator_tls(
    server: &TestServer,
    tls: ClientTlsOptions,
) -> anyhow::Result<(OperatorSession, mpsc::Receiver<SessionEvent>)> {
    operator_connect(&server.endpoint(), OPERATOR_TOKEN, tls).await
}

/// Wait for the next session event matching `pred`, skipping the
/// rest. Panics with context on timeout/disconnect.
pub async fn wait_event<F>(
    rx: &mut mpsc::Receiver<SessionEvent>,
    what: &str,
    mut pred: F,
) -> SessionEvent
where
    F: FnMut(&SessionEvent) -> bool,
{
    let deadline = Instant::now() + WAIT;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        match timeout(remaining, rx.recv()).await {
            Ok(Some(ev)) => {
                if pred(&ev) {
                    return ev;
                }
                if let SessionEvent::Disconnected(reason) = &ev {
                    panic!(
                        "session disconnected while waiting for {}: {}",
                        what, reason
                    );
                }
            }
            Ok(None) => panic!("event channel closed while waiting for {}", what),
            Err(_) => panic!("timed out after {:?} waiting for {}", WAIT, what),
        }
    }
}

/// Poll `list_clients` until a client with `name` shows up; return
/// its id. Registration is asynchronous, so this is a bounded poll,
/// never a fixed sleep.
pub async fn wait_client_id(
    session: &OperatorSession,
    rx: &mut mpsc::Receiver<SessionEvent>,
    name: &str,
) -> u32 {
    let deadline = Instant::now() + WAIT;
    loop {
        session.list_clients().expect("list_clients");
        let ev = wait_event(rx, "client list", |e| matches!(e, SessionEvent::Clients(_))).await;
        if let SessionEvent::Clients(clients) = ev {
            if let Some(c) = clients.iter().find(|c| c.name == name) {
                return c.id;
            }
        }
        assert!(
            Instant::now() < deadline,
            "client {:?} never appeared in the client list",
            name
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// A TCP echo service on an ephemeral localhost port: the "local
/// service" a tunnel forward points at.
pub async fn spawn_echo() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("echo bind");
    let port = listener.local_addr().expect("echo addr").port();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 32 * 1024];
                loop {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if stream.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    port
}

/// Deterministic pseudo-random bytes (xorshift) so bulk-transfer
/// tests compare exact content without a rand dependency.
pub fn patterned_bytes(len: usize, seed: u32) -> Vec<u8> {
    let mut state = seed | 1;
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        out.extend_from_slice(&state.to_le_bytes());
    }
    out.truncate(len);
    out
}
