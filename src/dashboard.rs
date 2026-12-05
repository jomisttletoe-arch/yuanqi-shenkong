//! Read-only local status dashboard (HTTP).
//!
//! A tiny hand-rolled HTTP/1.1 responder — no web framework — that
//! serves exactly two routes:
//!
//! - `GET /` — a small HTML status page (auto-refreshes).
//! - `GET /api/status` — the same snapshot as JSON.
//!
//! Safety rules, enforced by the server before this module runs
//! and re-checked here:
//!
//! - The dashboard is off unless configured. The default bind is
//!   `127.0.0.1` (loopback only).
//! - Binding a non-loopback address requires a dashboard token
//!   (>= 32 chars); the server refuses to start otherwise. When a
//!   token is configured (loopback or not), every request must
//!   present it as `Authorization: Bearer <token>` or
//!   `X-Dashboard-Token: <token>`, compared in constant time over
//!   SHA-256 digests.
//! - The snapshot contains no tokens, no key material, and no
//!   filesystem paths: version, uptime, connected clients (id,
//!   name, peer), their forwards/domains, open stream/UDP-session
//!   counts, configured rate limits, and traffic totals.
//! - Requests are capped (16 KiB head, 5 s per-read timeout and
//!   a 10 s total connection deadline, at most 64 concurrent
//!   connections / 16 per source IP), only
//!   GET is served, and responses carry `Cache-Control: no-store`
//!   plus a restrictive CSP for the HTML page.

use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

/// Default dashboard bind when enabled without an explicit address.
pub const DEFAULT_DASHBOARD_ADDR: &str = "127.0.0.1:7500";
/// Request head cap.
const MAX_HEAD_BYTES: usize = 16 * 1024;
/// Per-read/write deadline inside one connection.
const IO_TIMEOUT: Duration = Duration::from_secs(5);
/// Total deadline for one dashboard connection, from accept to
/// response written. Without it a slow-drip client could hold a
/// connection (and a task) almost forever by sending one byte
/// just inside each per-read timeout, and a wedged snapshot
/// provider would hang the connection with no bound at all.
const CONN_DEADLINE: Duration = Duration::from_secs(10);
/// Concurrent dashboard connection caps (total / per source IP).
/// Excess connections are dropped at accept time, before any
/// task or buffer is spent on them.
pub const MAX_DASHBOARD_CONNECTIONS: usize = 64;
pub const MAX_DASHBOARD_CONNECTIONS_PER_IP: usize = 16;

/// Global + per-IP concurrent connection caps for the dashboard.
struct DashLimiter {
    inner: Mutex<(usize, HashMap<IpAddr, usize>)>,
    max_total: usize,
    max_per_ip: usize,
}

struct DashGuard {
    limiter: Arc<DashLimiter>,
    ip: IpAddr,
}

impl DashLimiter {
    fn new(max_total: usize, max_per_ip: usize) -> Arc<DashLimiter> {
        Arc::new(DashLimiter {
            inner: Mutex::new((0, HashMap::new())),
            max_total,
            max_per_ip,
        })
    }

    fn try_acquire(self: &Arc<Self>, ip: IpAddr) -> Option<DashGuard> {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let per_ip = inner.1.get(&ip).copied().unwrap_or(0);
        if inner.0 >= self.max_total || per_ip >= self.max_per_ip {
            return None;
        }
        inner.0 += 1;
        *inner.1.entry(ip).or_insert(0) += 1;
        Some(DashGuard {
            limiter: self.clone(),
            ip,
        })
    }
}

impl Drop for DashGuard {
    fn drop(&mut self) {
        let mut inner = self.limiter.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.0 = inner.0.saturating_sub(1);
        if let Some(count) = inner.1.get_mut(&self.ip) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                inner.1.remove(&self.ip);
            }
        }
    }
}

/// One forward/domain row in the snapshot.
#[derive(Debug, Clone, Default)]
pub struct DashboardForward {
    /// "tcp" | "udp" | "http" | "https"
    pub kind: String,
    /// Public port for tcp/udp; 0 for domains.
    pub remote_port: u16,
    /// Domain for http/https; empty for tcp/udp.
    pub domain: String,
    /// Local target as declared by the client (host:port).
    pub local: String,
    /// Open streams (tcp/http/https) or live UDP sessions.
    pub active: usize,
    /// Datagrams dropped by caps/limits (udp only).
    pub dropped: u64,
}

/// One connected client row.
#[derive(Debug, Clone, Default)]
pub struct DashboardClient {
    pub id: u32,
    pub name: String,
    pub peer: String,
    pub forwards: Vec<DashboardForward>,
    pub open_streams: usize,
    pub udp_sessions: usize,
    /// Configured per-client rate limit, bytes/sec (0 = unlimited).
    pub rate_limit_bps: u64,
    /// Ciphertext bytes written to / read from this client.
    pub traffic_up_bytes: u64,
    pub traffic_down_bytes: u64,
}

/// Everything the dashboard shows. Built by the server on each
/// request; this module only renders it.
#[derive(Debug, Clone, Default)]
pub struct DashboardSnapshot {
    pub version: String,
    pub uptime_secs: u64,
    pub listen: String,
    pub bind_host: String,
    pub http_port: Option<u16>,
    pub https_port: Option<u16>,
    pub mtls_required: bool,
    pub clients: Vec<DashboardClient>,
    pub traffic_up_bytes: u64,
    pub traffic_down_bytes: u64,
}

/// Snapshot provider: called once per authorized request.
pub type SnapshotFn =
    Arc<dyn Fn() -> Pin<Box<dyn Future<Output = DashboardSnapshot> + Send>> + Send + Sync>;

/// Dashboard configuration (server options / config file / CLI).
#[derive(Clone)]
pub struct DashboardOptions {
    pub listen: SocketAddr,
    /// Required for non-loopback binds; when set, always enforced.
    pub token: Option<String>,
}

impl std::fmt::Debug for DashboardOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DashboardOptions")
            .field("listen", &self.listen)
            .field("token", &self.token.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

impl DashboardOptions {
    /// Validate the bind/token combination. Called at startup and
    /// on every config reload, before anything is (re)bound.
    pub fn validate(&self) -> anyhow::Result<()> {
        if let Some(token) = &self.token {
            crate::config::validate_token(token, "dashboard token")?;
        }
        if !self.listen.ip().is_loopback() && self.token.is_none() {
            anyhow::bail!(
                "dashboard listen {} is not loopback: a dashboard token \
                 (--dashboard-token, at least {} characters) is required \
                 for remote dashboard access",
                self.listen,
                crate::config::MIN_TOKEN_CHARS
            );
        }
        Ok(())
    }
}

fn token_digest(token: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(token.as_bytes());
    h.finalize().into()
}

fn digests_match(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// Check the request head's auth headers against the configured
/// token digest. No token configured (loopback-only dashboard)
/// means no auth needed.
fn authorized(head: &str, expected: &Option<[u8; 32]>) -> bool {
    let Some(expected) = expected else {
        return true;
    };
    for line in head.lines().skip(1) {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim();
        let presented = if name.eq_ignore_ascii_case("authorization") {
            value
                .strip_prefix("Bearer ")
                .or_else(|| value.strip_prefix("bearer "))
        } else if name.eq_ignore_ascii_case("x-dashboard-token") {
            Some(value)
        } else {
            None
        };
        if let Some(presented) = presented {
            if digests_match(&token_digest(presented), expected) {
                return true;
            }
        }
    }
    false
}

fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c if c.is_control() => out.push('?'),
            c => out.push(c),
        }
    }
    out
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn render_json(snap: &DashboardSnapshot) -> String {
    let mut out = String::new();
    out.push_str("{\n");
    out.push_str(&format!(
        "  \"version\": \"{}\",\n  \"uptime_secs\": {},\n  \"listen\": \"{}\",\n  \"bind_host\": \"{}\",\n",
        json_escape(&snap.version),
        snap.uptime_secs,
        json_escape(&snap.listen),
        json_escape(&snap.bind_host)
    ));
    out.push_str(&format!(
        "  \"http_port\": {},\n  \"https_port\": {},\n  \"mtls_required\": {},\n",
        snap.http_port
            .map(|p| p.to_string())
            .unwrap_or_else(|| "null".into()),
        snap.https_port
            .map(|p| p.to_string())
            .unwrap_or_else(|| "null".into()),
        snap.mtls_required
    ));
    out.push_str(&format!(
        "  \"traffic_up_bytes\": {},\n  \"traffic_down_bytes\": {},\n  \"clients\": [",
        snap.traffic_up_bytes, snap.traffic_down_bytes
    ));
    for (i, client) in snap.clients.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&format!(
            "\n    {{\"id\": {}, \"name\": \"{}\", \"peer\": \"{}\", \"open_streams\": {}, \
             \"udp_sessions\": {}, \"rate_limit_bps\": {}, \"traffic_up_bytes\": {}, \
             \"traffic_down_bytes\": {}, \"forwards\": [",
            client.id,
            json_escape(&client.name),
            json_escape(&client.peer),
            client.open_streams,
            client.udp_sessions,
            client.rate_limit_bps,
            client.traffic_up_bytes,
            client.traffic_down_bytes
        ));
        for (j, fwd) in client.forwards.iter().enumerate() {
            if j > 0 {
                out.push_str(", ");
            }
            out.push_str(&format!(
                "{{\"kind\": \"{}\", \"remote_port\": {}, \"domain\": \"{}\", \
                 \"local\": \"{}\", \"active\": {}, \"dropped\": {}}}",
                json_escape(&fwd.kind),
                fwd.remote_port,
                json_escape(&fwd.domain),
                json_escape(&fwd.local),
                fwd.active,
                fwd.dropped
            ));
        }
        out.push_str("]}");
    }
    if !snap.clients.is_empty() {
        out.push_str("\n  ");
    }
    out.push_str("]\n}\n");
    out
}

fn render_html(snap: &DashboardSnapshot) -> String {
    let mut rows = String::new();
    if snap.clients.is_empty() {
        rows.push_str("<tr><td colspan=\"6\">No clients connected / 暂无客户端连接</td></tr>");
    }
    for client in &snap.clients {
        let forwards = if client.forwards.is_empty() {
            "-".to_string()
        } else {
            client
                .forwards
                .iter()
                .map(|f| {
                    let public = if f.domain.is_empty() {
                        format!("{}:{}", f.kind, f.remote_port)
                    } else {
                        format!("{}:{}", f.kind, html_escape(&f.domain))
                    };
                    format!(
                        "{} -&gt; {} (active {}, dropped {})",
                        public,
                        html_escape(&f.local),
                        f.active,
                        f.dropped
                    )
                })
                .collect::<Vec<_>>()
                .join("<br>")
        };
        let rate = if client.rate_limit_bps == 0 {
            "unlimited".to_string()
        } else {
            format!("{} B/s", client.rate_limit_bps)
        };
        rows.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{} / {}</td></tr>",
            client.id,
            html_escape(&client.name),
            html_escape(&client.peer),
            forwards,
            rate,
            crate::stats::format_bytes(client.traffic_up_bytes),
            crate::stats::format_bytes(client.traffic_down_bytes),
        ));
    }
    format!(
        "<!DOCTYPE html>\n<html lang=\"zh-CN\"><head><meta charset=\"utf-8\">\
         <meta http-equiv=\"refresh\" content=\"5\">\
         <title>元启深空状态 · Yuanqi Shenkong Status</title>\
         <style>body{{font-family:system-ui,sans-serif;margin:2rem;background:#0b1220;color:#e6edf3}}\
         table{{border-collapse:collapse;width:100%}}th,td{{border:1px solid #2b3a55;padding:.4rem .6rem;text-align:left;vertical-align:top}}\
         th{{background:#16233c}}code{{color:#9ecbff}}</style></head><body>\
         <h1>元启深空状态 · Yuanqi Shenkong Status</h1>\
         <p>Version <code>{}</code> · uptime {}s · control listen <code>{}</code> · \
         forward bind <code>{}</code> · HTTP gateway {} · HTTPS gateway {} · mTLS {}</p>\
         <p>Traffic total: up {} / down {} · clients: {}</p>\
         <table><tr><th>ID</th><th>Name</th><th>Peer</th><th>Forwards</th>\
         <th>Rate limit</th><th>Traffic up/down</th></tr>{}</table>\
         <p>Read-only. JSON: <code>/api/status</code></p></body></html>\n",
        html_escape(&snap.version),
        snap.uptime_secs,
        html_escape(&snap.listen),
        html_escape(&snap.bind_host),
        snap.http_port.map(|p| p.to_string()).unwrap_or_else(|| "off".into()),
        snap.https_port.map(|p| p.to_string()).unwrap_or_else(|| "off".into()),
        if snap.mtls_required { "required" } else { "off" },
        crate::stats::format_bytes(snap.traffic_up_bytes),
        crate::stats::format_bytes(snap.traffic_down_bytes),
        snap.clients.len(),
        rows
    )
}

async fn respond(stream: &mut TcpStream, status: &str, content_type: &str, body: &str) {
    let response = format!(
        "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\n\
         Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n\
         Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'\r\n\
         Connection: close\r\n\r\n{}",
        status,
        content_type,
        body.len(),
        body
    );
    let _ = timeout(IO_TIMEOUT, stream.write_all(response.as_bytes())).await;
    let _ = stream.shutdown().await;
}

async fn handle_conn(
    stream: TcpStream,
    expected: Option<[u8; 32]>,
    snapshot: SnapshotFn,
    deadline: Duration,
) {
    // One total deadline for the whole connection: head read,
    // snapshot and response write together. On expiry the future
    // (and with it the socket) is dropped.
    let _ = timeout(deadline, handle_conn_inner(stream, expected, snapshot)).await;
}

async fn handle_conn_inner(
    mut stream: TcpStream,
    expected: Option<[u8; 32]>,
    snapshot: SnapshotFn,
) {
    // Read the request head (capped). Bodies are never read: this
    // is a read-only GET surface.
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let head_end = loop {
        if let Some(end) = crate::vhost::http_head_end(&buf) {
            break end;
        }
        if buf.len() >= MAX_HEAD_BYTES {
            respond(
                &mut stream,
                "431 Request Header Fields Too Large",
                "text/plain",
                "head too large\n",
            )
            .await;
            return;
        }
        match timeout(IO_TIMEOUT, stream.read(&mut chunk)).await {
            Ok(Ok(0)) => return,
            Ok(Ok(n)) => buf.extend_from_slice(&chunk[..n]),
            _ => return,
        }
    };
    let head = match std::str::from_utf8(&buf[..head_end]) {
        Ok(h) => h.to_string(),
        Err(_) => {
            respond(
                &mut stream,
                "400 Bad Request",
                "text/plain",
                "bad request\n",
            )
            .await;
            return;
        }
    };
    let mut parts = head.lines().next().unwrap_or("").split(' ');
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    if method != "GET" {
        respond(
            &mut stream,
            "405 Method Not Allowed",
            "text/plain",
            "read-only: GET only\n",
        )
        .await;
        return;
    }
    if !authorized(&head, &expected) {
        respond(
            &mut stream,
            "401 Unauthorized",
            "text/plain",
            "unauthorized: present the dashboard token as Authorization: Bearer <token>\n",
        )
        .await;
        return;
    }
    let path = target.split('?').next().unwrap_or("");
    match path {
        "/" => {
            let snap = snapshot().await;
            respond(
                &mut stream,
                "200 OK",
                "text/html; charset=utf-8",
                &render_html(&snap),
            )
            .await;
        }
        "/api/status" => {
            let snap = snapshot().await;
            respond(
                &mut stream,
                "200 OK",
                "application/json",
                &render_json(&snap),
            )
            .await;
        }
        _ => {
            respond(&mut stream, "404 Not Found", "text/plain", "not found\n").await;
        }
    }
}

/// Serve the dashboard on an already-bound listener until the task
/// is aborted (config reload / shutdown). Binding is the caller's
/// job so a reload can pre-bind the new address before swapping.
pub async fn serve_dashboard(listener: TcpListener, token: Option<String>, snapshot: SnapshotFn) {
    serve_dashboard_capped(
        listener,
        token,
        snapshot,
        MAX_DASHBOARD_CONNECTIONS,
        MAX_DASHBOARD_CONNECTIONS_PER_IP,
        CONN_DEADLINE,
    )
    .await
}

async fn serve_dashboard_capped(
    listener: TcpListener,
    token: Option<String>,
    snapshot: SnapshotFn,
    max_total: usize,
    max_per_ip: usize,
    deadline: Duration,
) {
    let expected = token.as_deref().map(token_digest);
    let limiter = DashLimiter::new(max_total, max_per_ip);
    let mut backoff = Duration::from_millis(100);
    loop {
        match listener.accept().await {
            Ok((stream, peer)) => {
                backoff = Duration::from_millis(100);
                let Some(guard) = limiter.try_acquire(peer.ip()) else {
                    tracing::warn!(
                        "dashboard connection from {} refused: connection cap reached",
                        peer
                    );
                    drop(stream);
                    continue;
                };
                let snapshot = snapshot.clone();
                tokio::spawn(async move {
                    let _guard = guard;
                    handle_conn(stream, expected, snapshot, deadline).await;
                });
            }
            Err(e) => {
                tracing::warn!("dashboard accept error: {}; retrying in {:?}", e, backoff);
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(Duration::from_secs(5));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_snapshot() -> DashboardSnapshot {
        DashboardSnapshot {
            version: "0.1.0".to_string(),
            uptime_secs: 42,
            listen: "127.0.0.1:7000".to_string(),
            bind_host: "127.0.0.1".to_string(),
            http_port: Some(8080),
            https_port: None,
            mtls_required: false,
            clients: vec![DashboardClient {
                id: 1,
                name: "<script>alert(1)</script>".to_string(),
                peer: "127.0.0.1:12345".to_string(),
                forwards: vec![DashboardForward {
                    kind: "http".to_string(),
                    remote_port: 0,
                    domain: "app.example.com".to_string(),
                    local: "127.0.0.1:3000".to_string(),
                    active: 2,
                    dropped: 0,
                }],
                open_streams: 2,
                udp_sessions: 0,
                rate_limit_bps: 0,
                traffic_up_bytes: 1024,
                traffic_down_bytes: 2048,
            }],
            traffic_up_bytes: 1024,
            traffic_down_bytes: 2048,
        }
    }

    #[test]
    fn non_loopback_requires_token() {
        let remote = DashboardOptions {
            listen: "0.0.0.0:7500".parse().unwrap(),
            token: None,
        };
        assert!(remote.validate().is_err());
        let remote_with_token = DashboardOptions {
            listen: "0.0.0.0:7500".parse().unwrap(),
            token: Some("x".repeat(32)),
        };
        assert!(remote_with_token.validate().is_ok());
        let short_token = DashboardOptions {
            listen: "127.0.0.1:7500".parse().unwrap(),
            token: Some("short".to_string()),
        };
        assert!(short_token.validate().is_err());
        let loopback = DashboardOptions {
            listen: "127.0.0.1:7500".parse().unwrap(),
            token: None,
        };
        assert!(loopback.validate().is_ok());
    }

    #[test]
    fn auth_header_forms() {
        let expected = Some(token_digest(&"t".repeat(32)));
        let bearer = format!(
            "GET / HTTP/1.1\r\nAuthorization: Bearer {}\r\n\r\n",
            "t".repeat(32)
        );
        assert!(authorized(&bearer, &expected));
        let header = format!(
            "GET / HTTP/1.1\r\nX-Dashboard-Token: {}\r\n\r\n",
            "t".repeat(32)
        );
        assert!(authorized(&header, &expected));
        assert!(!authorized("GET / HTTP/1.1\r\n\r\n", &expected));
        let wrong = format!(
            "GET / HTTP/1.1\r\nAuthorization: Bearer {}\r\n\r\n",
            "u".repeat(32)
        );
        assert!(!authorized(&wrong, &expected));
        assert!(authorized("GET / HTTP/1.1\r\n\r\n", &None));
    }

    #[test]
    fn rendering_escapes_and_hides_secrets() {
        let snap = sample_snapshot();
        let html = render_html(&snap);
        assert!(!html.contains("<script>alert(1)</script>"));
        assert!(html.contains("&lt;script&gt;"));
        assert!(html.contains("app.example.com"));
        let json = render_json(&snap);
        assert!(json.contains("\"app.example.com\""));
        assert!(json.contains("\"http_port\": 8080"));
        assert!(json.contains("\"https_port\": null"));
    }

    fn test_snapshot() -> SnapshotFn {
        Arc::new(|| Box::pin(async { DashboardSnapshot::default() }))
    }

    #[tokio::test]
    async fn connection_cap_refuses_excess_and_recovers() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(serve_dashboard_capped(
            listener,
            None,
            test_snapshot(),
            1,
            10,
            Duration::from_secs(5),
        ));
        // First connection holds the only slot with a partial head.
        let mut first = TcpStream::connect(addr).await.unwrap();
        first.write_all(b"GET / HTTP/1.1\r\n").await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        // Second is refused at accept: closed without a response.
        let mut second = TcpStream::connect(addr).await.unwrap();
        second.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
        let mut buf = [0u8; 64];
        let n = timeout(Duration::from_secs(2), second.read(&mut buf))
            .await
            .expect("refused connection must close promptly")
            .unwrap_or(0);
        assert_eq!(n, 0, "over-cap connection got a response");
        // Once the first goes away the slot frees up.
        drop(first);
        tokio::time::sleep(Duration::from_millis(100)).await;
        let mut third = TcpStream::connect(addr).await.unwrap();
        third.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
        let n = timeout(Duration::from_secs(2), third.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(String::from_utf8_lossy(&buf[..n]).contains("200"));
        server.abort();
    }

    #[tokio::test]
    async fn total_deadline_kills_slow_drip_and_wedged_snapshot() {
        // Slow drip: partial head, then silence. The per-read
        // timeout alone would allow this for a long time; the
        // total deadline must close it.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(serve_dashboard_capped(
            listener,
            None,
            test_snapshot(),
            10,
            10,
            Duration::from_millis(200),
        ));
        let mut conn = TcpStream::connect(addr).await.unwrap();
        conn.write_all(b"G").await.unwrap();
        let mut buf = [0u8; 64];
        let n = timeout(Duration::from_secs(2), conn.read(&mut buf))
            .await
            .expect("slow-drip connection must be closed by the deadline")
            .unwrap_or(0);
        assert_eq!(n, 0);
        server.abort();

        // Wedged snapshot provider: the deadline covers it too.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let wedged: SnapshotFn = Arc::new(|| {
            Box::pin(async {
                tokio::time::sleep(Duration::from_secs(30)).await;
                DashboardSnapshot::default()
            })
        });
        let server = tokio::spawn(serve_dashboard_capped(
            listener,
            None,
            wedged,
            10,
            10,
            Duration::from_millis(200),
        ));
        let mut conn = TcpStream::connect(addr).await.unwrap();
        conn.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
        let n = timeout(Duration::from_secs(2), conn.read(&mut buf))
            .await
            .expect("wedged snapshot must be cut by the deadline")
            .unwrap_or(0);
        assert_eq!(n, 0);
        server.abort();
    }
}
