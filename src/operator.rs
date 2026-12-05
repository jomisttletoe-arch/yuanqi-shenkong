//! Operator side of 元启深空 (CLI commands).
//!
//! An operator connects to the server's TLS control port (see
//! [`crate::tls`] for the trust rules), authenticates
//! with the operator token, announces itself with OperatorHello, and
//! then routes requests to a chosen tunnel client: run a shell
//! command, list a directory, download a file, upload a file, watch
//! the desktop. Downloads and uploads are verified end to end with
//! size + SHA-256; downloads land in a temp file and are renamed
//! into place only after verification, so a failed transfer never
//! truncates the original file (audit H10).
//!
//! Robustness rules (audit M8): every wait has a *total* deadline
//! (never reset per frame), unrelated frames are skipped while
//! waiting, argv is quoted per-shell instead of space-joined, and
//! request/session ids come from a random base (audit M2). With
//! more than one client connected, `--client` is required (audit
//! H8): a command must never silently land on the wrong machine.

use crate::client::{check_download_chunk, random_suffix, IdGen, MAX_FILE_SIZE};
use crate::config::{sanitize_for_log, validate_token};
use crate::desktop::{encode_png, parse_keyspec, DesktopFormat, MonitorSelection};
use crate::diff::{DiffDecoder, DiffError};
use crate::protocol::{read_frame, read_frame_limited, ClientInfo, Frame, DATA_CHUNK_SIZE};
use crate::sink::{spawn_writer, FrameSink};
use crate::stats::TrafficCounters;
use crate::tls::{connect_tls, ClientTlsOptions};
use anyhow::{Context, Result};
use sha2::{Digest, Sha256};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::fs;
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
use tokio::sync::mpsc;
use tokio::time::timeout;

/// Total deadline for one file transfer (audit H10).
const TRANSFER_DEADLINE: Duration = Duration::from_secs(600);
/// Bound on one control-frame send awaiting sink capacity.
/// Every operator send carries a deadline: a wedged writer
/// (full sink queue, dead peer) must fail the command, never
/// hang it past the wait deadline that follows.
const SEND_TIMEOUT: Duration = Duration::from_secs(10);
/// Bound on one bulk data-frame send awaiting sink capacity
/// (upload chunks): generous for a slow-but-draining peer,
/// finite for a wedged one.
const DATA_SEND_TIMEOUT: Duration = Duration::from_secs(30);

/// Send a control frame, giving up at `deadline`.
async fn send_control_by(
    sink: &FrameSink,
    frame: Frame,
    deadline: Instant,
    what: &str,
) -> Result<()> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        anyhow::bail!("timed out sending {}", what);
    }
    match timeout(remaining, sink.send_control(frame)).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(_)) => Err(anyhow::anyhow!("control writer gone")),
        Err(_) => Err(anyhow::anyhow!("timed out sending {}", what)),
    }
}

/// Send a data frame, giving up at `deadline`.
async fn send_data_by(sink: &FrameSink, frame: Frame, deadline: Instant, what: &str) -> Result<()> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        anyhow::bail!("timed out sending {}", what);
    }
    match timeout(remaining, sink.send_data(frame)).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(_)) => Err(anyhow::anyhow!("control writer gone")),
        Err(_) => Err(anyhow::anyhow!("timed out sending {}", what)),
    }
}

/// The earlier of a total deadline and a per-send cap from now.
fn send_deadline(total: Instant, cap: Duration) -> Instant {
    total.min(Instant::now() + cap)
}
/// Desktop frame file caps (audit M8).
const MAX_DESKTOP_FRAME_FILE: usize = 16 * 1024 * 1024;
const MAX_DESKTOP_TOTAL_BYTES: u64 = 512 * 1024 * 1024;

/// A live operator connection. Relay frames arrive on
/// `relay_rx` (a reader task owns the TLS stream, so waiting on
/// relay and direct at once never cancels a half-read frame).
struct OperatorConn {
    relay_rx: mpsc::Receiver<std::result::Result<Option<Frame>, String>>,
    sink: FrameSink,
    ids: IdGen,
    /// TLS ciphertext bytes up/down on this connection.
    stats: Arc<TrafficCounters>,
    /// Established P2P direct link, when `--p2p` was given and
    /// hole punching succeeded. Requests then ride the direct
    /// link; the relay connection stays up for signalling and
    /// heartbeats.
    direct: Option<DirectChan>,
}

struct DirectChan {
    sink: FrameSink,
    rx: mpsc::Receiver<Frame>,
    close: crate::p2p::P2pCloseHandle,
}

impl OperatorConn {
    /// Sink for client requests: direct when a link is live,
    /// relay otherwise.
    fn request_sink(&self) -> FrameSink {
        match &self.direct {
            Some(d) => d.sink.clone(),
            None => self.sink.clone(),
        }
    }
}

impl Drop for OperatorConn {
    fn drop(&mut self) {
        let snap = self.stats.snapshot();
        tracing::debug!(
            "operator connection closed: {} bytes up, {} bytes down (TLS ciphertext)",
            snap.up_bytes,
            snap.down_bytes
        );
    }
}

async fn connect_operator(
    server: &str,
    token: &str,
    tls: &ClientTlsOptions,
) -> Result<OperatorConn> {
    validate_token(token, "operator token")?;
    let stats = TrafficCounters::new();
    // TLS + trust verification complete before the token is sent.
    let (stream, _peer, tls_info) = connect_tls(server, tls, Some(stats.clone())).await?;
    tracing::info!("connected to {} over {}", server, tls_info);
    let (mut reader, writer) = tokio::io::split(stream);
    let (sink, _writer_task) = spawn_writer(writer);
    send_control_by(
        &sink,
        Frame::AuthRequest {
            token: token.to_string(),
        },
        Instant::now() + SEND_TIMEOUT,
        "auth request",
    )
    .await?;
    let auth = timeout(
        Duration::from_secs(10),
        read_frame_limited(&mut reader, 64 * 1024),
    )
    .await
    .context("timed out waiting for auth response")??;
    match auth {
        Some(Frame::AuthResponse { ok: true, .. }) => {}
        Some(Frame::AuthResponse { ok: false, message }) => {
            anyhow::bail!("server rejected auth: {}", sanitize_for_log(&message));
        }
        _ => anyhow::bail!("server sent an unexpected frame during auth"),
    }
    send_control_by(
        &sink,
        Frame::OperatorHello,
        Instant::now() + SEND_TIMEOUT,
        "operator hello",
    )
    .await?;
    let (relay_tx, relay_rx) = mpsc::channel(256);
    tokio::spawn(async move {
        loop {
            let item = read_frame(&mut reader).await.map_err(|e| e.to_string());
            let done = !matches!(item, Ok(Some(_)));
            if relay_tx.send(item).await.is_err() || done {
                break;
            }
        }
    });
    Ok(OperatorConn {
        relay_rx,
        sink,
        ids: IdGen::new(),
        stats,
        direct: None,
    })
}

/// Wait until `deadline` (a total deadline, never extended by
/// arriving frames) for a frame matching `pred`, skipping unrelated
/// frames and answering Ping along the way (audit M8).
async fn wait_for<F>(
    conn: &mut OperatorConn,
    deadline: Instant,
    what: &str,
    mut pred: F,
) -> Result<Frame>
where
    F: FnMut(&Frame) -> bool,
{
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            anyhow::bail!("timed out waiting for {}", what);
        }
        enum Src {
            Relay(Option<std::result::Result<Option<Frame>, String>>),
            Direct(Option<Frame>),
        }
        let src = timeout(remaining, async {
            match &mut conn.direct {
                Some(direct) => {
                    tokio::select! {
                        item = conn.relay_rx.recv() => Src::Relay(item),
                        frame = direct.rx.recv() => Src::Direct(frame),
                    }
                }
                None => Src::Relay(conn.relay_rx.recv().await),
            }
        })
        .await
        .map_err(|_| anyhow::anyhow!("timed out waiting for {}", what))?;
        match src {
            Src::Relay(Some(Ok(Some(Frame::Ping)))) => {
                // Droppable: a Pong must never block the wait
                // past its deadline behind a full sink queue.
                let _ = conn.sink.try_send_control(Frame::Pong);
            }
            Src::Relay(Some(Ok(Some(f)))) if pred(&f) => return Ok(f),
            Src::Relay(Some(Ok(Some(_)))) => continue,
            Src::Relay(Some(Ok(None))) | Src::Relay(None) => {
                anyhow::bail!("server closed the connection")
            }
            Src::Relay(Some(Err(e))) => {
                anyhow::bail!("failed to read {}: {}", what, e)
            }
            Src::Direct(Some(Frame::Ping)) => {
                if let Some(direct) = &conn.direct {
                    let _ = direct.sink.try_send_control(Frame::Pong);
                }
            }
            Src::Direct(Some(f)) if pred(&f) => return Ok(f),
            Src::Direct(Some(_)) => continue,
            Src::Direct(None) => {
                anyhow::bail!(
                    "direct link lost while waiting for {}; re-run the command \
                     (relay is available)",
                    what
                )
            }
        }
    }
}

fn describe_clients(clients: &[ClientInfo]) -> String {
    clients
        .iter()
        .map(|c| {
            format!(
                "{} (id {}, {})",
                sanitize_for_log(&c.name),
                c.id,
                sanitize_for_log(&c.peer)
            )
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// Resolve `--client` to a server-assigned client id.
///
/// The selector matches a client name, a numeric id, or a peer
/// address (e.g. "127.0.0.1:54321"). With no selector, exactly one
/// connected client is used; more than one is an error listing the
/// clients (audit H8). The explicit selector "first" picks the
/// first connected client.
async fn resolve_client(conn: &mut OperatorConn, selector: &Option<String>) -> Result<u32> {
    let deadline = Instant::now() + Duration::from_secs(10);
    send_control_by(
        &conn.sink.clone(),
        Frame::ListClients,
        deadline,
        "client list request",
    )
    .await?;
    let frame = wait_for(conn, deadline, "client list", |f| {
        matches!(f, Frame::ClientsList { .. })
    })
    .await?;
    let clients = match frame {
        Frame::ClientsList { clients } => clients,
        _ => unreachable!(),
    };
    if clients.is_empty() {
        anyhow::bail!("no clients connected to the server");
    }
    let Some(sel) = selector else {
        if clients.len() == 1 {
            return Ok(clients[0].id);
        }
        anyhow::bail!(
            "{} clients connected; pass --client to choose one: {}",
            clients.len(),
            describe_clients(&clients)
        );
    };
    if sel == "first" {
        return Ok(clients[0].id);
    }
    let matches: Vec<&ClientInfo> = clients
        .iter()
        .filter(|c| c.name == *sel || c.id.to_string() == *sel || c.peer == *sel)
        .collect();
    match matches.len() {
        0 => anyhow::bail!(
            "no connected client matches {:?}; connected: {}",
            sel,
            describe_clients(&clients)
        ),
        1 => Ok(matches[0].id),
        _ => anyhow::bail!(
            "{:?} matches {} clients; be more specific: {}",
            sel,
            matches.len(),
            describe_clients(&clients)
        ),
    }
}

// ---------------------------------------------------------------------------
// argv quoting. A single argv element is passed through as a shell
// command string (so `shell -- 'echo hi; ls'` keeps working, pipes
// and all); multiple elements are one command plus literal arguments,
// quoted per shell so each element stays exactly one argument on the
// remote side: `shell -- sh -c "exit 3"` really runs sh -c 'exit 3'
// and reports exit code 3.
//
// The command name itself is never quoted when it is a plain word:
// cmd.exe treats a quoted first token as a program path, so
// `"echo" "xxx"` never reaches the echo builtin, and PowerShell
// treats `"Write-Output" "xxx"` as two string literals, not a call.
// (That was the Windows multi-argument bug: `echo xxx` and
// `Write-Output xxx` failed while a bare `hostname` worked.)
// ---------------------------------------------------------------------------

pub fn quote_argv(shell: &str, args: &[String]) -> String {
    if args.len() <= 1 {
        return args.first().cloned().unwrap_or_default();
    }
    // "auto" does not know the client's OS. Plain tokens need no
    // quoting in sh, cmd or PowerShell alike, so join them bare and
    // the command works on either side; anything fancier falls back
    // to this machine's shell, and cross-OS callers with spaces or
    // quotes in an argument should pass --shell explicitly.
    if shell == "auto" && args.iter().all(|a| is_bare_token(a)) {
        return args.join(" ");
    }
    let shell = if shell == "auto" {
        if cfg!(windows) {
            "cmd"
        } else {
            "sh"
        }
    } else {
        shell
    };
    match shell {
        "cmd" => quote_cmd_argv(args),
        "powershell" => quote_powershell_argv(args),
        _ => args
            .iter()
            .map(|a| quote_posix_arg(a))
            .collect::<Vec<_>>()
            .join(" "),
    }
}

/// A token that needs no quoting in any of the three shells: no
/// whitespace, quotes or shell metacharacters (backslash is an
/// escape in sh, `@` splats in PowerShell, so neither is bare).
/// Unicode letters and digits (e.g. a Chinese argument) are fine
/// bare everywhere.
fn is_bare_token(arg: &str) -> bool {
    !arg.is_empty()
        && arg
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '-' | '_' | '.' | '/' | ':'))
}

/// POSIX sh single-quoting: everything literal except `'` itself,
/// which is closed, escaped, and reopened.
fn quote_posix_arg(arg: &str) -> String {
    format!("'{}'", arg.replace('\'', "'\\''"))
}

/// PowerShell argv: the command name stays bare when it is a plain
/// word or path (a quoted name would be a string literal, not a
/// call); a name with spaces goes through the call operator `&`.
/// Arguments are single-quoted, which PowerShell treats as fully
/// literal (only `'` itself is escaped, by doubling), so spaces,
/// double quotes, `$` and backticks survive untouched. The one
/// exception is a parameter name (`-First`, `-First:5`): quoting it
/// would demote it to a positional string and break parameter
/// binding, so it stays bare.
fn quote_powershell_argv(args: &[String]) -> String {
    let mut parts = Vec::with_capacity(args.len());
    let name = &args[0];
    if is_powershell_command_name(name) {
        parts.push(name.clone());
    } else {
        parts.push(format!("& {}", quote_powershell_arg(name)));
    }
    for arg in &args[1..] {
        if is_powershell_parameter(arg) {
            parts.push(arg.clone());
        } else {
            parts.push(quote_powershell_arg(arg));
        }
    }
    parts.join(" ")
}

fn is_powershell_command_name(name: &str) -> bool {
    let mut chars = name.chars();
    match chars.next() {
        // A leading digit would parse as a number expression, and a
        // leading '-' as a parameter; both need the call operator.
        Some(c) if c.is_alphabetic() || matches!(c, '_' | '.' | '\\' | '/') => {}
        _ => return false,
    }
    name.chars()
        .all(|c| c.is_alphanumeric() || matches!(c, '-' | '_' | '.' | '/' | '\\' | ':'))
}

fn is_powershell_parameter(arg: &str) -> bool {
    let Some(rest) = arg.strip_prefix('-') else {
        return false;
    };
    let (name, value) = match rest.split_once(':') {
        Some((n, v)) => (n, Some(v)),
        None => (rest, None),
    };
    let mut chars = name.chars();
    if !matches!(chars.next(), Some(c) if c.is_alphabetic()) {
        return false;
    }
    if !name.chars().all(|c| c.is_alphanumeric() || c == '-') {
        return false;
    }
    match value {
        None => true,
        Some(v) => {
            !v.is_empty()
                && v.chars()
                    .all(|c| c.is_alphanumeric() || matches!(c, '-' | '_' | '.' | '/' | '\\' | ':'))
        }
    }
}

/// PowerShell single-quoting: literal except `'` (doubled).
fn quote_powershell_arg(arg: &str) -> String {
    format!("'{}'", arg.replace('\'', "''"))
}

/// cmd.exe argv. The command name stays bare when plain (quoting it
/// would hide builtins like echo/dir from cmd); a path with spaces
/// is double-quoted. Arguments stay bare when plain and are
/// double-quoted otherwise, which external programs undo with the
/// usual C-runtime rules and most builtins (dir, type, copy, ...)
/// accept as one path. Two builtins need special handling:
///
/// - `echo` prints the rest of the line verbatim, quotes included,
///   so its arguments are joined raw with cmd metacharacters
///   caret-escaped instead of quoted: `echo hello world` and
///   `echo say "hi"` print exactly that text.
/// - `start` reads a quoted first token as a window title, so a
///   quoted program path gets an explicit empty title in front.
///
/// Note: cmd still expands `%VAR%` inside quotes and there is no
/// quoting that prevents that under `cmd /C`, so `%` is passed
/// through as-is; shell syntax (pipes, redirection, `&&`) belongs
/// in the single-string form, not in separate argv elements.
fn quote_cmd_argv(args: &[String]) -> String {
    if args[0].eq_ignore_ascii_case("echo") {
        return quote_cmd_echo(&args[1..]);
    }
    let mut parts = Vec::with_capacity(args.len() + 1);
    parts.push(quote_cmd_token(&args[0]));
    let mut rest = &args[1..];
    if args[0].eq_ignore_ascii_case("start") {
        // Keep leading /options, then make sure a quoted program
        // path is not mistaken for the window title.
        let mut i = 0;
        while i < rest.len() && rest[i].starts_with('/') && is_bare_token(&rest[i]) {
            i += 1;
        }
        parts.extend(rest[..i].iter().cloned());
        rest = &rest[i..];
        if rest.first().is_some_and(|a| !is_cmd_bare(a)) {
            parts.push("\"\"".to_string());
        }
    }
    parts.extend(rest.iter().map(|a| quote_cmd_token(a)));
    parts.join(" ")
}

/// `echo` with literal arguments (see quote_cmd_argv).
fn quote_cmd_echo(args: &[String]) -> String {
    // A lone empty / on / off / /? argument would be read as echo
    // state or help; the `echo.` form prints it as text instead
    // (and a lone empty argument prints the blank line asked for).
    if args.len() == 1
        && (args[0].is_empty()
            || args[0].eq_ignore_ascii_case("on")
            || args[0].eq_ignore_ascii_case("off")
            || args[0] == "/?")
    {
        return format!("echo.{}", escape_cmd_echo_text(&args[0]));
    }
    let mut out = String::from("echo");
    for arg in args {
        out.push(' ');
        out.push_str(&escape_cmd_echo_text(arg));
    }
    out
}

/// Caret-escape the characters cmd would otherwise act on in an
/// echo line. Quotes are left alone: echo prints them, which is
/// what a literal argument containing quotes asks for.
fn escape_cmd_echo_text(arg: &str) -> String {
    let mut out = String::with_capacity(arg.len());
    for c in arg.chars() {
        if matches!(c, '^' | '&' | '|' | '<' | '>') {
            out.push('^');
        }
        out.push(c);
    }
    out
}

/// True when cmd needs no quotes around this token: no whitespace,
/// quotes, metacharacters or token delimiters (`;`, `,`, `=`).
/// Wildcards stay bare so `dir *.txt` keeps working.
fn is_cmd_bare(arg: &str) -> bool {
    !arg.is_empty()
        && arg.chars().all(|c| {
            c.is_alphanumeric()
                || matches!(
                    c,
                    '-' | '_'
                        | '.'
                        | '/'
                        | '\\'
                        | ':'
                        | '@'
                        | '+'
                        | '*'
                        | '?'
                        | '~'
                        | '#'
                        | '$'
                        | '\''
                )
        })
}

fn quote_cmd_token(arg: &str) -> String {
    if is_cmd_bare(arg) {
        arg.to_string()
    } else {
        quote_cmd_arg(arg)
    }
}

/// cmd.exe double-quoting (C-runtime rules): wrap in quotes, escape
/// embedded quotes with `\"`, and double backslashes that precede a
/// quote or the closing quote.
fn quote_cmd_arg(arg: &str) -> String {
    if arg.is_empty() {
        return "\"\"".to_string();
    }
    let mut out = String::from("\"");
    let mut backslashes = 0usize;
    for c in arg.chars() {
        match c {
            '\\' => backslashes += 1,
            '"' => {
                for _ in 0..backslashes * 2 {
                    out.push('\\');
                }
                backslashes = 0;
                out.push_str("\\\"");
            }
            _ => {
                for _ in 0..backslashes {
                    out.push('\\');
                }
                backslashes = 0;
                out.push(c);
            }
        }
    }
    for _ in 0..backslashes * 2 {
        out.push('\\');
    }
    out.push('"');
    out
}

/// With `--p2p`, try to establish an encrypted UDP direct link
/// to the client before issuing the request. Any failure is
/// reported on stderr and the command proceeds over relay —
/// P2P is an optimization, never a new failure mode for the
/// command itself. The client must also have opted in.
async fn maybe_p2p(conn: &mut OperatorConn, server: &str, client_id: u32, enabled: bool) {
    if !enabled {
        return;
    }
    match establish_p2p(conn, server, client_id).await {
        Ok(peer) => eprintln!("[p2p] direct link to client {} via {}", client_id, peer),
        Err(e) => eprintln!("[p2p] {}; staying on relay", e),
    }
}

async fn establish_p2p(conn: &mut OperatorConn, server: &str, client_id: u32) -> Result<String> {
    let server_addr = crate::client::resolve_server_addr(server).await;
    let (local_port, candidates) = crate::p2p::gather_candidates(server_addr)
        .await
        .map_err(|e| anyhow::anyhow!("candidate gathering failed: {}", e))?;
    let ephemeral = crate::p2p::EphemeralKey::generate()
        .map_err(|e| anyhow::anyhow!("key generation failed: {}", e))?;
    let request_id = conn.ids.next_id();
    let deadline = Instant::now() + Duration::from_secs(15);
    send_control_by(
        &conn.sink.clone(),
        Frame::P2pRequest {
            request_id,
            client_id,
            public_key: ephemeral.public_key(),
            candidates: crate::p2p::format_candidates(&candidates),
        },
        deadline,
        "p2p request",
    )
    .await?;
    let answer = wait_for(
        conn,
        deadline,
        "p2p answer",
        |f| matches!(f, Frame::P2pAnswer { request_id: id, .. } if *id == request_id),
    )
    .await
    .map_err(|_| {
        anyhow::anyhow!(
            "no answer from the client (p2p may not be supported by that \\
             client or server version)"
        )
    })?;
    let Frame::P2pAnswer {
        session_id,
        ok,
        token,
        public_key,
        candidates,
        message,
        ..
    } = answer
    else {
        unreachable!()
    };
    if !ok {
        anyhow::bail!("{}", sanitize_for_log(&message));
    }
    let peer_candidates = crate::p2p::parse_candidates(&candidates);
    if peer_candidates.is_empty() {
        anyhow::bail!("client sent no usable p2p candidates");
    }
    let keys = ephemeral
        .derive(&public_key, &token, &session_id, crate::p2p::Role::Operator)
        .map_err(|e| anyhow::anyhow!("key agreement failed: {}", e))?;
    let link = crate::p2p::establish(
        local_port,
        peer_candidates,
        keys,
        session_id,
        crate::p2p::Role::Operator,
        crate::p2p::PUNCH_TIMEOUT,
    )
    .await?;
    let peer = link.peer.to_string();
    let close = link.close_handle();
    let (mut read_half, write_half) = tokio::io::split(link.stream);
    let (direct_sink, _writer_task) = spawn_writer(write_half);
    let (tx, rx) = mpsc::channel(256);
    tokio::spawn(async move {
        while let Ok(Some(frame)) = read_frame(&mut read_half).await {
            if tx.send(frame).await.is_err() {
                break;
            }
        }
    });
    conn.direct = Some(DirectChan {
        sink: direct_sink,
        rx,
        close,
    });
    Ok(peer)
}

/// Run a command on a connected client and stream its output back.
/// Returns the remote exit code (0-255), or -1 when the run itself
/// failed (timeout, killed, could not start). Stdout/stderr of the
/// remote command go to this process's stdout/stderr untouched, so
/// the output can be piped.
#[allow(clippy::too_many_arguments)]
pub async fn run_shell_cmd(
    server: &str,
    token: &str,
    tls: &ClientTlsOptions,
    selector: &Option<String>,
    shell: &str,
    timeout_secs: u32,
    command: &[String],
    p2p: bool,
) -> Result<i32> {
    if command.is_empty() || command.iter().all(|a| a.trim().is_empty()) {
        anyhow::bail!("no command given (put it after `--`)");
    }
    let command = quote_argv(shell, command);
    let mut conn = connect_operator(server, token, tls).await?;
    let client_id = resolve_client(&mut conn, selector).await?;
    maybe_p2p(&mut conn, server, client_id, p2p).await;
    let session_id = conn.ids.next_id();
    send_control_by(
        &conn.request_sink(),
        Frame::ShellRun {
            session_id,
            client_id,
            shell: shell.to_string(),
            command,
            timeout_secs,
        },
        Instant::now() + SEND_TIMEOUT,
        "shell request",
    )
    .await?;
    let stdout = std::io::stdout();
    let stderr = std::io::stderr();
    let mut out = stdout.lock();
    let mut err = stderr.lock();
    // Total deadline: the remote run's own (clamped) timeout plus
    // 30 s of slack for the answer to travel back. Arriving output
    // never extends it (audit M8).
    let effective = if timeout_secs == 0 {
        60
    } else {
        timeout_secs.min(3600)
    };
    let deadline = Instant::now() + Duration::from_secs(effective as u64 + 30);
    let code = loop {
        let frame = wait_for(&mut conn, deadline, "shell result", |f| {
            matches!(f, Frame::ShellOutput { session_id: id, .. } if *id == session_id)
                || matches!(f, Frame::ShellExit { session_id: id, .. } if *id == session_id)
        })
        .await?;
        match frame {
            Frame::ShellOutput { stream, data, .. } => {
                if stream == 2 {
                    err.write_all(&data)?;
                    err.flush()?;
                } else {
                    out.write_all(&data)?;
                    out.flush()?;
                }
            }
            Frame::ShellExit { code, message, .. } => {
                if !message.is_empty() {
                    eprintln!("[remote shell] {}", sanitize_for_log(&message));
                }
                break code;
            }
            _ => unreachable!(),
        }
    };
    eprintln!("[remote shell] exit code {}", code);
    Ok(code)
}

/// List the clients currently connected to the server.
pub async fn run_list_clients(server: &str, token: &str, tls: &ClientTlsOptions) -> Result<()> {
    let mut conn = connect_operator(server, token, tls).await?;
    let deadline = Instant::now() + Duration::from_secs(10);
    send_control_by(
        &conn.sink.clone(),
        Frame::ListClients,
        deadline,
        "client list request",
    )
    .await?;
    let frame = wait_for(&mut conn, deadline, "client list", |f| {
        matches!(f, Frame::ClientsList { .. })
    })
    .await?;
    let clients = match frame {
        Frame::ClientsList { clients } => clients,
        _ => unreachable!(),
    };
    if clients.is_empty() {
        println!("no clients connected");
    } else {
        println!("{:<6} {:<20} PEER", "ID", "NAME");
        for c in &clients {
            println!(
                "{:<6} {:<20} {}",
                c.id,
                sanitize_for_log(&c.name),
                sanitize_for_log(&c.peer)
            );
        }
    }
    Ok(())
}

/// List a directory on a connected client.
pub async fn run_ls(
    server: &str,
    token: &str,
    tls: &ClientTlsOptions,
    selector: &Option<String>,
    path: &str,
    p2p: bool,
) -> Result<()> {
    let mut conn = connect_operator(server, token, tls).await?;
    let client_id = resolve_client(&mut conn, selector).await?;
    maybe_p2p(&mut conn, server, client_id, p2p).await;
    let request_id = conn.ids.next_id();
    let deadline = Instant::now() + Duration::from_secs(30);
    send_control_by(
        &conn.request_sink(),
        Frame::FileList {
            request_id,
            client_id,
            path: path.to_string(),
        },
        deadline,
        "directory list request",
    )
    .await?;
    let frame = wait_for(
        &mut conn,
        deadline,
        "directory listing",
        |f| matches!(f, Frame::FileListResult { request_id: id, .. } if *id == request_id),
    )
    .await?;
    match frame {
        Frame::FileListResult {
            ok,
            message,
            entries,
            ..
        } => {
            if !ok {
                anyhow::bail!("list failed: {}", sanitize_for_log(&message));
            }
            for e in entries {
                if e.is_dir {
                    println!("{:<10} {}/", "DIR", sanitize_for_log(&e.name));
                } else {
                    println!(
                        "{:<10} {}  ({} bytes, mtime {})",
                        "FILE",
                        sanitize_for_log(&e.name),
                        e.size,
                        e.modified
                    );
                }
            }
            if !message.is_empty() {
                eprintln!("[list] {}", sanitize_for_log(&message));
            }
            Ok(())
        }
        _ => unreachable!(),
    }
}

/// Temp path next to `local` for an in-progress download.
pub(crate) fn temp_path_for(local: &Path) -> PathBuf {
    let name = local
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "download".to_string());
    local.with_file_name(format!("{}.yuanqi-part-{}", name, random_suffix()))
}

/// Create a fresh temp file next to `local` (create_new, retrying
/// with a new random suffix on collision).
pub(crate) async fn create_temp_file(local: &Path) -> Result<(PathBuf, fs::File)> {
    let mut last_err: Option<std::io::Error> = None;
    for _ in 0..8 {
        let temp = temp_path_for(local);
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        match options.open(&temp).await {
            Ok(file) => return Ok((temp, file)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => last_err = Some(e),
            Err(e) => {
                return Err(e)
                    .with_context(|| format!("cannot create temp file next to {:?}", local))
            }
        }
    }
    Err(last_err
        .map(anyhow::Error::from)
        .unwrap_or_else(|| anyhow::anyhow!("cannot create temp file")))
}

/// Rename `temp` onto `local`, replacing an existing file.
/// Only ever called after the temp file's size + hash verify,
/// so the original is never lost to a bad transfer.
///
/// Windows `rename` refuses to overwrite an existing file, so
/// there this uses `MoveFileExW` with
/// `MOVEFILE_REPLACE_EXISTING`. That alone still failed on a
/// real Windows machine when uploading over an existing file:
/// `MoveFileExW` replace is refused with ERROR_ACCESS_DENIED
/// when the destination is read-only, and with sharing/lock
/// violations while another process (antivirus, indexer, sync
/// client, an editor holding the file) has it open — all
/// common for a file that already exists, which is exactly
/// the overwrite case. So on Windows this now, in order:
///
/// 1. tries the atomic replace, retrying briefly on
///    access/sharing/lock errors (transient holders release);
/// 2. clears the destination's read-only attribute and
///    retries the atomic replace;
/// 3. falls back to a backup swap: rename the destination
///    aside to a unique sibling, move the verified temp file
///    in, then delete the backup — restoring the backup if
///    the move in fails, so the original is never lost.
///
/// The client upload path and the session download path share
/// this helper.
pub(crate) async fn rename_replace(temp: &Path, local: &Path) -> Result<()> {
    #[cfg(windows)]
    {
        rename_replace_windows(temp, local).await
    }
    #[cfg(not(windows))]
    {
        fs::rename(temp, local)
            .await
            .with_context(|| format!("cannot move file into place at {:?}", local))
    }
}

/// Windows implementation of [`rename_replace`]; see its docs
/// for why one `MoveFileExW` call is not enough.
#[cfg(windows)]
async fn rename_replace_windows(temp: &Path, local: &Path) -> Result<()> {
    const MOVEFILE_REPLACE_EXISTING: u32 = 0x1;
    const MOVEFILE_WRITE_THROUGH: u32 = 0x8;
    const FILE_ATTRIBUTE_READONLY: u32 = 0x1;
    const INVALID_FILE_ATTRIBUTES: u32 = 0xFFFF_FFFF;
    // ERROR_ACCESS_DENIED / ERROR_SHARING_VIOLATION /
    // ERROR_LOCK_VIOLATION: the destination exists but is
    // read-only or held open by someone else.
    const RETRYABLE: [i32; 3] = [5, 32, 33];

    #[link(name = "kernel32")]
    extern "system" {
        fn MoveFileExW(existing: *const u16, new_name: *const u16, flags: u32) -> i32;
        fn GetFileAttributesW(file_name: *const u16) -> u32;
        fn SetFileAttributesW(file_name: *const u16, attributes: u32) -> i32;
        fn DeleteFileW(file_name: *const u16) -> i32;
    }

    fn wide(path: &Path) -> Vec<u16> {
        use std::os::windows::ffi::OsStrExt;
        path.as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }
    // One MoveFileExW attempt; Ok(()) or the OS error.
    let move_file = |from: &Path, to: &Path, flags: u32| -> std::io::Result<()> {
        let from_w = wide(from);
        let to_w = wide(to);
        let ok = unsafe { MoveFileExW(from_w.as_ptr(), to_w.as_ptr(), flags) };
        if ok != 0 {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error())
        }
    };
    let clear_readonly = |path: &Path| {
        let w = wide(path);
        let attrs = unsafe { GetFileAttributesW(w.as_ptr()) };
        if attrs != INVALID_FILE_ATTRIBUTES && attrs & FILE_ATTRIBUTE_READONLY != 0 {
            unsafe { SetFileAttributesW(w.as_ptr(), attrs & !FILE_ATTRIBUTE_READONLY) };
        }
    };
    let replace_flags = MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH;
    let retryable = |e: &std::io::Error| {
        e.raw_os_error()
            .map(|code| RETRYABLE.contains(&code))
            .unwrap_or(false)
    };

    // 1) Atomic replace, with brief retries for transient
    //    holders (antivirus / indexer / sync client).
    let mut last_err = match move_file(temp, local, replace_flags) {
        Ok(()) => return Ok(()),
        Err(e) => e,
    };
    for delay_ms in [50_u64, 150, 400, 1000] {
        if !retryable(&last_err) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(delay_ms)).await;
        match move_file(temp, local, replace_flags) {
            Ok(()) => return Ok(()),
            Err(e) => last_err = e,
        }
    }
    if !retryable(&last_err) {
        return Err(last_err)
            .with_context(|| format!("cannot move file into place at {:?}", local));
    }

    // 2) A read-only destination refuses replace outright;
    //    clear the attribute and retry the atomic replace.
    clear_readonly(local);
    match move_file(temp, local, replace_flags) {
        Ok(()) => return Ok(()),
        Err(e) => last_err = e,
    }
    if !retryable(&last_err) {
        return Err(last_err)
            .with_context(|| format!("cannot move file into place at {:?}", local));
    }

    // 3) Backup swap. Renaming the destination aside succeeds
    //    in cases replace does not (read-only already cleared
    //    above; some open-file sharing modes allow rename but
    //    not replace). The verified temp file then moves into
    //    the now-free path; on failure the backup is renamed
    //    back so the original survives.
    // Unique sibling name for the backup (temp_path_for's
    // random suffix, re-tagged; appended, not with_extension,
    // which would eat the suffix after the last dot).
    let backup_name = |local: &Path| -> PathBuf {
        let name = local
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "download".to_string());
        local.with_file_name(format!("{}.yuanqi-old-{}", name, random_suffix()))
    };
    let mut backup = backup_name(local);
    for _ in 0..8 {
        if !backup.exists() {
            break;
        }
        backup = backup_name(local);
    }
    move_file(local, &backup, MOVEFILE_WRITE_THROUGH).map_err(|e| {
        anyhow::anyhow!(
            "cannot move file into place at {:?}: replace failed ({}),              and moving the existing file aside also failed ({})",
            local,
            last_err,
            e
        )
    })?;
    match move_file(temp, local, MOVEFILE_WRITE_THROUGH) {
        Ok(()) => {
            // New file is in place; drop the backup. Clearing
            // read-only first (it may have been restored by
            // whoever held the file), and a leftover backup is
            // reported, not silently kept.
            clear_readonly(&backup);
            let w = wide(&backup);
            if unsafe { DeleteFileW(w.as_ptr()) } == 0 {
                let e = std::io::Error::last_os_error();
                tracing::warn!(
                    "replaced {:?} but could not delete backup {:?}: {}",
                    local,
                    backup,
                    e
                );
            }
            Ok(())
        }
        Err(e) => {
            // Restore the original before reporting failure.
            let restored = move_file(&backup, local, MOVEFILE_WRITE_THROUGH);
            Err(anyhow::anyhow!(
                "cannot move file into place at {:?}: {} (existing file {})",
                local,
                e,
                if restored.is_ok() {
                    "restored"
                } else {
                    "left at the .yuanqi-old-* backup path next to it"
                }
            ))
        }
    }
}

/// Download a file from a connected client, verifying size + SHA-256.
/// `local` defaults to the remote file name in the working directory.
/// The bytes land in a temp file; the original is replaced only
/// after verification (audit H10).
pub async fn run_download(
    server: &str,
    token: &str,
    tls: &ClientTlsOptions,
    selector: &Option<String>,
    remote: &str,
    local: Option<&str>,
    p2p: bool,
) -> Result<()> {
    let local_path: PathBuf = match local {
        Some(p) => PathBuf::from(p),
        None => PathBuf::from(
            Path::new(remote)
                .file_name()
                .ok_or_else(|| anyhow::anyhow!("bad remote path {:?}", remote))?,
        ),
    };
    let mut conn = connect_operator(server, token, tls).await?;
    let client_id = resolve_client(&mut conn, selector).await?;
    maybe_p2p(&mut conn, server, client_id, p2p).await;
    let request_id = conn.ids.next_id();
    let (temp_path, temp_file) = create_temp_file(&local_path).await?;
    let result = download_inner(
        &mut conn,
        request_id,
        client_id,
        remote,
        &local_path,
        &temp_path,
        temp_file,
    )
    .await;
    if result.is_err() {
        let _ = fs::remove_file(&temp_path).await;
    }
    result
}

#[allow(clippy::too_many_arguments)]
async fn download_inner(
    conn: &mut OperatorConn,
    request_id: u32,
    client_id: u32,
    remote: &str,
    local_path: &Path,
    temp_path: &Path,
    mut file: fs::File,
) -> Result<()> {
    let deadline = Instant::now() + TRANSFER_DEADLINE;
    send_control_by(
        &conn.request_sink(),
        Frame::FileGet {
            request_id,
            client_id,
            path: remote.to_string(),
        },
        send_deadline(deadline, SEND_TIMEOUT),
        "download request",
    )
    .await?;
    let frame = wait_for(
        conn,
        deadline,
        "download metadata",
        |f| matches!(f, Frame::FileGetMeta { request_id: id, .. } if *id == request_id),
    )
    .await?;
    let (size, expected_hash) = match frame {
        Frame::FileGetMeta {
            ok,
            message,
            size,
            sha256,
            ..
        } => {
            if !ok {
                anyhow::bail!("download failed: {}", sanitize_for_log(&message));
            }
            (size, sha256)
        }
        _ => unreachable!(),
    };
    if size > MAX_FILE_SIZE {
        anyhow::bail!(
            "download refused: announced size {} exceeds max {}",
            size,
            MAX_FILE_SIZE
        );
    }
    let mut hasher = Sha256::new();
    let mut received: u64 = 0;
    loop {
        // A mid-transfer failure on the client (file shrank,
        // read error, disconnect) is reported as a second
        // FileGetMeta with ok=false (or a FileResult) for this
        // request. It must end the download at once with that
        // reason — skipping it as "unrelated" used to hang the
        // operator until the 600 s transfer deadline.
        let frame = wait_for(conn, deadline, "file data", |f| {
            matches!(f, Frame::FileData { request_id: id, .. } if *id == request_id)
                || matches!(f, Frame::FileDataEnd { request_id: id } if *id == request_id)
                || matches!(f, Frame::FileGetMeta { request_id: id, .. } if *id == request_id)
                || matches!(f, Frame::FileResult { request_id: id, .. } if *id == request_id)
        })
        .await?;
        match frame {
            Frame::FileData { data, .. } => {
                received += data.len() as u64;
                check_download_chunk(received, size).map_err(|e| anyhow::anyhow!(e))?;
                hasher.update(&data);
                file.write_all(&data).await?;
            }
            Frame::FileDataEnd { .. } => break,
            Frame::FileGetMeta { message, .. } => {
                anyhow::bail!(
                    "download failed mid-transfer after {} of {} bytes: {}",
                    received,
                    size,
                    sanitize_for_log(&message)
                );
            }
            Frame::FileResult { ok, message, .. } => {
                anyhow::bail!(
                    "download failed mid-transfer after {} of {} bytes: {}",
                    received,
                    size,
                    if ok {
                        "client ended the transfer early".to_string()
                    } else {
                        sanitize_for_log(&message)
                    }
                );
            }
            _ => unreachable!(),
        }
    }
    file.flush().await?;
    file.sync_all().await?;
    drop(file);
    if received != size {
        anyhow::bail!(
            "size mismatch: received {} bytes, expected {}",
            received,
            size
        );
    }
    if hasher.finalize().as_slice() != expected_hash {
        anyhow::bail!("sha256 mismatch: download corrupted");
    }
    rename_replace(temp_path, local_path).await?;
    println!(
        "downloaded {} bytes to {} (sha256 OK)",
        received,
        local_path.display()
    );
    Ok(())
}

/// Upload a local file to a connected client, verifying the result.
/// `remote` defaults to the local file name on the client. The file
/// is opened once: hashed, rewound, streamed with backpressure.
pub async fn run_upload(
    server: &str,
    token: &str,
    tls: &ClientTlsOptions,
    selector: &Option<String>,
    local: &str,
    remote: Option<&str>,
    p2p: bool,
) -> Result<()> {
    let local_path = Path::new(local);
    let remote_path: String = match remote {
        Some(p) => p.to_string(),
        None => local_path
            .file_name()
            .ok_or_else(|| anyhow::anyhow!("bad local path {:?}", local))?
            .to_string_lossy()
            .into_owned(),
    };
    let mut file = fs::File::open(local_path)
        .await
        .with_context(|| format!("cannot open {:?}", local_path))?;
    let size = file.metadata().await?.len();
    if size > MAX_FILE_SIZE {
        anyhow::bail!("file too large: {} bytes (max {})", size, MAX_FILE_SIZE);
    }
    let mut hasher = Sha256::new();
    let mut remaining = size;
    let mut buf = vec![0u8; DATA_CHUNK_SIZE];
    while remaining > 0 {
        let want = remaining.min(buf.len() as u64) as usize;
        let n = file.read(&mut buf[..want]).await?;
        if n == 0 {
            anyhow::bail!("local file shrank during upload");
        }
        hasher.update(&buf[..n]);
        remaining -= n as u64;
    }
    let mut sha256 = [0u8; 32];
    sha256.copy_from_slice(hasher.finalize().as_slice());

    let mut conn = connect_operator(server, token, tls).await?;
    let client_id = resolve_client(&mut conn, selector).await?;
    maybe_p2p(&mut conn, server, client_id, p2p).await;
    let request_id = conn.ids.next_id();
    let deadline = Instant::now() + TRANSFER_DEADLINE;
    send_control_by(
        &conn.request_sink(),
        Frame::FilePut {
            request_id,
            client_id,
            path: remote_path.clone(),
            size,
            sha256,
        },
        send_deadline(deadline, SEND_TIMEOUT),
        "upload request",
    )
    .await?;
    let frame = wait_for(
        &mut conn,
        Instant::now() + Duration::from_secs(30),
        "upload acknowledgement",
        |f| matches!(f, Frame::FilePutAck { request_id: id, .. } if *id == request_id),
    )
    .await?;
    match frame {
        Frame::FilePutAck { ok, message, .. } => {
            if !ok {
                anyhow::bail!("upload refused: {}", sanitize_for_log(&message));
            }
        }
        _ => unreachable!(),
    }
    // Stream the same handle, awaiting sink capacity per chunk.
    file.seek(std::io::SeekFrom::Start(0)).await?;
    let mut remaining = size;
    while remaining > 0 {
        let want = remaining.min(buf.len() as u64) as usize;
        let n = file.read(&mut buf[..want]).await?;
        if n == 0 {
            anyhow::bail!("local file shrank during upload");
        }
        send_data_by(
            &conn.request_sink(),
            Frame::FileData {
                request_id,
                data: buf[..n].to_vec(),
            },
            send_deadline(deadline, DATA_SEND_TIMEOUT),
            "upload data",
        )
        .await?;
        remaining -= n as u64;
    }
    // Via the data channel so the end marker cannot overtake the
    // chunks queued there (the writer drains control first).
    send_data_by(
        &conn.request_sink(),
        Frame::FileDataEnd { request_id },
        send_deadline(deadline, DATA_SEND_TIMEOUT),
        "upload end marker",
    )
    .await?;
    let frame = wait_for(
        &mut conn,
        deadline,
        "upload result",
        |f| matches!(f, Frame::FileResult { request_id: id, .. } if *id == request_id),
    )
    .await?;
    match frame {
        Frame::FileResult { ok, message, .. } => {
            if ok {
                println!("uploaded {} bytes: {}", size, sanitize_for_log(&message));
                Ok(())
            } else {
                anyhow::bail!("upload failed: {}", sanitize_for_log(&message))
            }
        }
        _ => unreachable!(),
    }
}

// ---------------------------------------------------------------------------
// Remote desktop (phase 3).
//
// `desktop` asks a client to share its screen, saves the frames it
// receives as image files (so the stream is verifiably real), and can
// send scripted input events after the first frame arrives. Diff
// frames (format 2, the default request) are reconstructed and
// saved as PNG; a client that falls back to full PNG/JPEG frames
// is saved as-is.
// ---------------------------------------------------------------------------

/// One scripted input event, parsed from a `--input` flag:
/// `move:x,y`, `click:x,y`, `key:Return` (see `parse_keyspec`).
enum ScriptedInput {
    Move { x: u16, y: u16 },
    Click { x: u16, y: u16 },
    Key { keysym: u32 },
}

fn parse_scripted_input(spec: &str) -> Result<ScriptedInput> {
    let (kind, rest) = spec.split_once(':').ok_or_else(|| {
        anyhow::anyhow!(
            "bad --input {:?}: expected move:x,y, click:x,y, or key:Name",
            spec
        )
    })?;
    match kind {
        "move" | "click" => {
            let (x, y) = rest
                .split_once(',')
                .ok_or_else(|| anyhow::anyhow!("bad --input {:?}: expected {}:x,y", spec, kind))?;
            let x: u16 = x
                .trim()
                .parse()
                .with_context(|| format!("bad x in --input {:?}", spec))?;
            let y: u16 = y
                .trim()
                .parse()
                .with_context(|| format!("bad y in --input {:?}", spec))?;
            if kind == "move" {
                Ok(ScriptedInput::Move { x, y })
            } else {
                Ok(ScriptedInput::Click { x, y })
            }
        }
        "key" => {
            let keysym = parse_keyspec(rest)
                .ok_or_else(|| anyhow::anyhow!("bad --input {:?}: unknown key {:?}", spec, rest))?;
            Ok(ScriptedInput::Key { keysym })
        }
        other => anyhow::bail!(
            "bad --input {:?}: unknown kind {:?} (use move, click, or key)",
            spec,
            other
        ),
    }
}

/// Is `seq` newer than `last`, allowing for u32 wrap (audit L5)?
/// Serial-number arithmetic: newer iff the wrapping difference is
/// in 1..2^31.
fn seq_is_newer(seq: u32, last: u32) -> bool {
    let diff = seq.wrapping_sub(last);
    diff != 0 && diff < 0x8000_0000
}

/// List one client's displays (`desktop --list-monitors`).
/// Prints one line per display; an older client/server never
/// answers, which is reported instead of hanging.
async fn list_client_monitors(conn: &mut OperatorConn, client_id: u32) -> Result<u32> {
    let request_id = conn.ids.next_id();
    send_control_by(
        &conn.request_sink(),
        Frame::DesktopMonitorsRequest {
            request_id,
            client_id,
        },
        Instant::now() + Duration::from_secs(5),
        "display list request",
    )
    .await?;
    let frame = wait_for(
        conn,
        Instant::now() + Duration::from_secs(5),
        "display list",
        |f| matches!(f, Frame::DesktopMonitors { request_id: id, .. } if *id == request_id),
    )
    .await
    .map_err(|_| {
        anyhow::anyhow!(
            "no answer from the client (multi-monitor may not be supported \
             by that client or server version)"
        )
    })?;
    match frame {
        Frame::DesktopMonitors {
            ok,
            message,
            monitors,
            ..
        } => {
            if !ok {
                anyhow::bail!("display list refused: {}", sanitize_for_log(&message));
            }
            if monitors.is_empty() {
                println!("client {} reports no displays", client_id);
            }
            for m in &monitors {
                println!(
                    "display {}: {} {}x{} at {},{}{}",
                    m.index,
                    sanitize_for_log(&m.name),
                    m.width,
                    m.height,
                    m.x,
                    m.y,
                    if m.primary { " (primary)" } else { "" }
                );
            }
            println!("use --monitor all (default) or --monitor N to pick one");
            Ok(0)
        }
        _ => unreachable!(),
    }
}

/// Watch a client's screen: save frames as image files and, if any
/// `--input` flags were given, send those events after the first
/// frame arrives.
///
/// `frames`: how many frames to save (0 = no frame limit);
/// `duration_secs`: how many seconds to watch (0 = no time limit).
/// At least one of the two must be non-zero. Returns the number of
/// frames saved. Frame files and total bytes are capped, and the
/// duration is enforced even while no frames arrive (audit M8).
#[allow(clippy::too_many_arguments)]
pub async fn run_desktop(
    server: &str,
    token: &str,
    tls: &ClientTlsOptions,
    selector: &Option<String>,
    fps: u8,
    quality: u8,
    format: DesktopFormat,
    frames: u32,
    duration_secs: u64,
    out_dir: &str,
    inputs: &[String],
    monitor: MonitorSelection,
    list_monitors: bool,
    p2p: bool,
) -> Result<u32> {
    if !list_monitors && frames == 0 && duration_secs == 0 {
        anyhow::bail!("desktop needs a limit: pass --frames N or --duration SECONDS");
    }
    let scripted: Vec<ScriptedInput> = inputs
        .iter()
        .map(|s| parse_scripted_input(s))
        .collect::<Result<Vec<_>>>()?;

    let mut conn = connect_operator(server, token, tls).await?;
    let client_id = resolve_client(&mut conn, selector).await?;
    maybe_p2p(&mut conn, server, client_id, p2p).await;
    if list_monitors {
        return list_client_monitors(&mut conn, client_id).await;
    }
    let session_id = conn.ids.next_id();
    send_control_by(
        &conn.request_sink(),
        Frame::DesktopStart {
            session_id,
            client_id,
            fps,
            quality,
            format: format as u8,
        },
        Instant::now() + SEND_TIMEOUT,
        "desktop start request",
    )
    .await?;

    let frame = wait_for(
        &mut conn,
        Instant::now() + Duration::from_secs(30),
        "desktop ack",
        |f| matches!(f, Frame::DesktopStartAck { session_id: id, .. } if *id == session_id),
    )
    .await?;
    match frame {
        Frame::DesktopStartAck {
            ok,
            message,
            width,
            height,
            ..
        } => {
            if !ok {
                anyhow::bail!("desktop refused: {}", sanitize_for_log(&message));
            }
            println!(
                "desktop session started: client {} screen {}x{} ({} fps, quality {}, format {})",
                client_id,
                width,
                height,
                fps,
                quality,
                format.as_str()
            );
        }
        _ => unreachable!(),
    }

    // Multi-monitor selection: applied right after the start ack.
    // An older client/server ignores the frame; the wait times
    // out and the session continues on the default stitched view
    // (frames arriving meanwhile are skipped by wait_for, and the
    // diff decoder recovers with a keyframe request if needed).
    if monitor != MonitorSelection::All {
        send_control_by(
            &conn.request_sink(),
            Frame::DesktopSelectMonitor {
                session_id,
                monitor: monitor.to_wire(),
            },
            Instant::now() + Duration::from_secs(5),
            "display selection request",
        )
        .await?;
        match wait_for(
            &mut conn,
            Instant::now() + Duration::from_secs(5),
            "display selection ack",
            |f| {
                matches!(f, Frame::DesktopSelectMonitorAck { session_id: id, .. } if *id == session_id)
            },
        )
        .await
        {
            Ok(Frame::DesktopSelectMonitorAck {
                ok,
                message,
                width,
                height,
                ..
            }) => {
                if ok {
                    println!(
                        "showing {}: canvas {}x{}",
                        monitor.label(),
                        width,
                        height
                    );
                } else {
                    println!(
                        "display selection refused ({}); keeping the default view",
                        sanitize_for_log(&message)
                    );
                }
            }
            Ok(_) => unreachable!(),
            Err(_) => {
                println!(
                    "no answer to the display selection (older client or server?); \
                     keeping the default view"
                );
            }
        }
    }

    fs::create_dir_all(out_dir)
        .await
        .with_context(|| format!("cannot create output directory {:?}", out_dir))?;
    let out_dir = PathBuf::from(out_dir);

    let started = Instant::now();
    let duration_end = if duration_secs > 0 {
        Some(started + Duration::from_secs(duration_secs))
    } else {
        None
    };
    let mut saved: u32 = 0;
    let mut total_bytes: u64 = 0;
    let mut last_seq: Option<u32> = None;
    // Diff reconstruction state (format 2). Full frames reset it:
    // a client that fell back to PNG/JPEG (older build, or owner
    // format choice) simply never feeds it.
    let mut diff_decoder = DiffDecoder::new();
    let mut inputs_sent = false;
    let mut stopped_by_client = false;
    let mut failure: Option<anyhow::Error> = None;

    'watch: loop {
        if frames > 0 && saved >= frames {
            break;
        }
        // Per-frame wait: 30 s of silence is an error, but the
        // duration limit cuts the wait short and ends cleanly.
        let mut wait_deadline = Instant::now() + Duration::from_secs(30);
        if let Some(end) = duration_end {
            if Instant::now() >= end {
                break;
            }
            wait_deadline = wait_deadline.min(end);
        }
        let frame = match wait_for(&mut conn, wait_deadline, "desktop frame", |f| {
            matches!(f, Frame::DesktopFrame { session_id: id, .. } if *id == session_id)
                || matches!(f, Frame::DesktopStop { session_id: id } if *id == session_id)
        })
        .await
        {
            Ok(f) => f,
            Err(e) => {
                if duration_end
                    .map(|end| Instant::now() >= end)
                    .unwrap_or(false)
                {
                    break 'watch;
                }
                failure = Some(e);
                break 'watch;
            }
        };
        match frame {
            Frame::DesktopFrame {
                seq,
                width,
                height,
                format: frame_format,
                data,
                ..
            } => {
                if let Some(last) = last_seq {
                    if !seq_is_newer(seq, last) {
                        continue;
                    }
                }
                if data.len() > MAX_DESKTOP_FRAME_FILE {
                    failure = Some(anyhow::anyhow!(
                        "desktop frame too large: {} bytes (max {})",
                        data.len(),
                        MAX_DESKTOP_FRAME_FILE
                    ));
                    break;
                }
                total_bytes += data.len() as u64;
                if total_bytes > MAX_DESKTOP_TOTAL_BYTES {
                    failure = Some(anyhow::anyhow!(
                        "desktop frame total exceeds {} bytes; stopping",
                        MAX_DESKTOP_TOTAL_BYTES
                    ));
                    break;
                }
                let Some(fmt) = DesktopFormat::from_u8(frame_format) else {
                    failure = Some(anyhow::anyhow!(
                        "unknown desktop frame format {}",
                        frame_format
                    ));
                    break;
                };
                // Diff frames are reconstructed pixel-exactly and
                // saved as PNG; a discarded delta (dropped or
                // corrupt upstream) saves nothing and asks the
                // client for a keyframe instead of writing a torn
                // picture.
                let file_bytes: Vec<u8> = if fmt == DesktopFormat::Diff {
                    match diff_decoder.apply(seq, width, height, &data) {
                        Ok(_keyframe) => {
                            let rgb = diff_decoder
                                .current_rgb()
                                .expect("applied frame is current")
                                .to_vec();
                            encode_png(width, height, &rgb)
                        }
                        Err(DiffError::Stale) => continue,
                        Err(e) => {
                            println!("discarded diff frame seq {}: {}", seq, e);
                            if diff_decoder.should_request_keyframe() {
                                // Via request_sink: on a P2P
                                // direct link the session lives
                                // there, and a keyframe request
                                // sent over the relay sink would
                                // never reach it (the diff chain
                                // would stay broken). Bounded and
                                // best-effort: the next discarded
                                // delta retries.
                                let _ = send_control_by(
                                    &conn.request_sink(),
                                    Frame::DesktopKeyframeRequest {
                                        session_id,
                                        last_good_seq: diff_decoder.current_seq().unwrap_or(0),
                                    },
                                    Instant::now() + Duration::from_secs(2),
                                    "keyframe request",
                                )
                                .await;
                            }
                            continue;
                        }
                    }
                } else {
                    diff_decoder.reset();
                    data.clone()
                };
                if file_bytes.len() > MAX_DESKTOP_FRAME_FILE {
                    failure = Some(anyhow::anyhow!(
                        "desktop frame file too large: {} bytes (max {})",
                        file_bytes.len(),
                        MAX_DESKTOP_FRAME_FILE
                    ));
                    break;
                }
                last_seq = Some(seq);
                let name = format!("frame-{:06}.{}", seq, fmt.extension());
                let path = out_dir.join(&name);
                if let Err(e) = fs::write(&path, &file_bytes).await {
                    failure =
                        Some(anyhow::Error::from(e).context(format!("cannot write {:?}", path)));
                    break;
                }
                saved += 1;
                println!(
                    "saved {} ({}x{}, {} bytes on disk, {} on wire, seq {}, format {})",
                    path.display(),
                    width,
                    height,
                    file_bytes.len(),
                    data.len(),
                    seq,
                    fmt.as_str()
                );
                if !inputs_sent {
                    inputs_sent = true;
                    if let Err(e) = send_scripted_inputs(&conn, session_id, &scripted).await {
                        failure = Some(e);
                        break;
                    }
                }
            }
            Frame::DesktopStop { .. } => {
                stopped_by_client = true;
                println!("client ended the desktop session");
                break;
            }
            _ => unreachable!(),
        }
    }

    // Tell the client to stop capturing (a no-op if it already did),
    // then give the writer a moment to flush before exiting.
    let _ = send_control_by(
        &conn.request_sink(),
        Frame::DesktopStop { session_id },
        Instant::now() + Duration::from_secs(2),
        "desktop stop",
    )
    .await;
    conn.sink.close();
    if let Some(direct) = &conn.direct {
        direct.close.close();
        direct.sink.close();
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    if let Some(e) = failure {
        return Err(e);
    }
    if stopped_by_client {
        println!(
            "desktop session ended by the client: {} frame(s) saved to {}",
            saved,
            out_dir.display()
        );
    } else {
        println!(
            "desktop session ended: {} frame(s) saved to {}",
            saved,
            out_dir.display()
        );
    }
    Ok(saved)
}

/// Send the scripted `--input` events, in the order given on the
/// command line. A click is move + button down + button up; a key is
/// press + release. Small sleeps between the down/up halves so the
/// client sees two distinct events.
async fn send_scripted_inputs(
    conn: &OperatorConn,
    session_id: u32,
    scripted: &[ScriptedInput],
) -> Result<()> {
    for ev in scripted {
        match ev {
            ScriptedInput::Move { x, y } => {
                println!("input: mouse move to {},{}", x, y);
                send_control_by(
                    &conn.request_sink(),
                    Frame::DesktopInput {
                        session_id,
                        kind: 0,
                        x: *x,
                        y: *y,
                        key: 0,
                        pressed: 0,
                    },
                    Instant::now() + Duration::from_secs(5),
                    "desktop input",
                )
                .await?;
            }
            ScriptedInput::Click { x, y } => {
                println!("input: click at {},{}", x, y);
                for (kind, key, pressed) in [(0u8, 0u32, 0u8), (1u8, 1u32, 1u8), (1u8, 1u32, 0u8)] {
                    send_control_by(
                        &conn.request_sink(),
                        Frame::DesktopInput {
                            session_id,
                            kind,
                            x: *x,
                            y: *y,
                            key,
                            pressed,
                        },
                        Instant::now() + Duration::from_secs(5),
                        "desktop input",
                    )
                    .await?;
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
            ScriptedInput::Key { keysym } => {
                println!("input: key {:#x}", keysym);
                for pressed in [1u8, 0u8] {
                    send_control_by(
                        &conn.request_sink(),
                        Frame::DesktopInput {
                            session_id,
                            kind: 2,
                            x: 0,
                            y: 0,
                            key: *keysym,
                            pressed,
                        },
                        Instant::now() + Duration::from_secs(5),
                        "desktop input",
                    )
                    .await?;
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn posix_argv_quoting() {
        assert_eq!(
            quote_argv("sh", &args(&["echo", "hello"])),
            "'echo' 'hello'"
        );
        // The audit case: nested sh -c must keep "exit 3" one argument.
        assert_eq!(
            quote_argv("sh", &args(&["sh", "-c", "exit 3"])),
            "'sh' '-c' 'exit 3'"
        );
        // Semicolons and quotes stay inside the argument.
        assert_eq!(
            quote_argv("sh", &args(&["echo", "a; rm x"])),
            "'echo' 'a; rm x'"
        );
        assert_eq!(
            quote_argv("sh", &args(&["echo", "it's"])),
            "'echo' 'it'\\''s'"
        );
        assert_eq!(quote_argv("sh", &args(&["echo", ""])), "'echo' ''");
        // Single element passes through as a command string.
        assert_eq!(quote_argv("sh", &args(&["echo hi; ls"])), "echo hi; ls");
    }

    #[test]
    fn powershell_argv_quoting() {
        // The Windows bug: the command name must stay bare or
        // PowerShell reads it as a string literal, not a call.
        assert_eq!(
            quote_argv("powershell", &args(&["Write-Output", "xxx"])),
            "Write-Output 'xxx'"
        );
        assert_eq!(
            quote_argv("powershell", &args(&["Write-Host", "a b"])),
            "Write-Host 'a b'"
        );
        // Double quotes, $ and backticks are literal in single quotes.
        assert_eq!(
            quote_argv("powershell", &args(&["echo", "say \"hi\" $x `y`"])),
            "echo 'say \"hi\" $x `y`'"
        );
        // A single quote inside the argument is doubled.
        assert_eq!(
            quote_argv("powershell", &args(&["Write-Output", "it's"])),
            "Write-Output 'it''s'"
        );
        assert_eq!(
            quote_argv("powershell", &args(&["Write-Output", ""])),
            "Write-Output ''"
        );
        // Parameter names stay bare so binding still works.
        assert_eq!(
            quote_argv("powershell", &args(&["Select-Object", "-First", "5"])),
            "Select-Object -First '5'"
        );
        assert_eq!(
            quote_argv("powershell", &args(&["Get-ChildItem", "-Path:C:\\"])),
            "Get-ChildItem -Path:C:\\"
        );
        // A command path with spaces goes through the call operator.
        assert_eq!(
            quote_argv("powershell", &args(&["C:\\Program Files\\app.exe", "a b"])),
            "& 'C:\\Program Files\\app.exe' 'a b'"
        );
        // Single element passes through as a command string (pipes).
        assert_eq!(
            quote_argv(
                "powershell",
                &args(&["Get-Process | Select-Object -First 5"])
            ),
            "Get-Process | Select-Object -First 5"
        );
    }

    #[test]
    fn cmd_argv_quoting() {
        // The Windows bug: a quoted first token never reaches the
        // echo builtin, and echo would print the quotes anyway.
        assert_eq!(quote_argv("cmd", &args(&["echo", "xxx"])), "echo xxx");
        assert_eq!(
            quote_argv("cmd", &args(&["echo", "hello world"])),
            "echo hello world"
        );
        assert_eq!(
            quote_argv("cmd", &args(&["echo", "say \"hi\""])),
            "echo say \"hi\""
        );
        // Metacharacters in echo text are caret-escaped, not run.
        assert_eq!(
            quote_argv("cmd", &args(&["echo", "a & b | c > d"])),
            "echo a ^& b ^| c ^> d"
        );
        assert_eq!(quote_argv("cmd", &args(&["echo", ""])), "echo.");
        assert_eq!(quote_argv("cmd", &args(&["echo", "on"])), "echo.on");
        assert_eq!(
            quote_argv("cmd", &args(&["ECHO", "hello", "from", "the", "LAN"])),
            "echo hello from the LAN"
        );
        // Other builtins and external programs: plain tokens bare,
        // spaces/quotes/empty double-quoted as one argument.
        assert_eq!(quote_argv("cmd", &args(&["dir", "C:\\"])), "dir C:\\");
        assert_eq!(
            quote_argv("cmd", &args(&["dir", "C:\\My Documents"])),
            "dir \"C:\\My Documents\""
        );
        assert_eq!(
            quote_argv("cmd", &args(&["prog", "say \"hi\""])),
            "prog \"say \\\"hi\\\"\""
        );
        assert_eq!(quote_argv("cmd", &args(&["prog", ""])), "prog \"\"");
        assert_eq!(quote_argv("cmd", &args(&["prog", "a&b"])), "prog \"a&b\"");
        assert_eq!(quote_argv("cmd", &args(&["dir", "*.txt"])), "dir *.txt");
        // A program path with spaces is quoted as the command.
        assert_eq!(
            quote_argv("cmd", &args(&["C:\\Program Files\\app.exe", "x"])),
            "\"C:\\Program Files\\app.exe\" x"
        );
        // start would read a quoted program as its window title.
        assert_eq!(
            quote_argv("cmd", &args(&["start", "C:\\Program Files\\app.exe"])),
            "start \"\" \"C:\\Program Files\\app.exe\""
        );
        assert_eq!(
            quote_argv("cmd", &args(&["start", "/b", "notepad"])),
            "start /b notepad"
        );
        // Single element passes through as a command string.
        assert_eq!(
            quote_argv("cmd", &args(&["echo hi & dir"])),
            "echo hi & dir"
        );
    }

    #[test]
    fn auto_argv_quoting() {
        // Plain tokens join bare: valid in sh, cmd and PowerShell,
        // whichever OS the client runs.
        assert_eq!(quote_argv("auto", &args(&["echo", "hello"])), "echo hello");
        assert_eq!(
            quote_argv("auto", &args(&["Write-Output", "xxx"])),
            "Write-Output xxx"
        );
        assert_eq!(quote_argv("auto", &args(&["hostname"])), "hostname");
    }

    /// The quoted sh form must really execute as the argv given:
    /// spaces, quotes, $ and ; stay inside their argument.
    #[cfg(unix)]
    #[test]
    fn posix_argv_quoting_executes() {
        let run = |argv: &[&str]| {
            let out = std::process::Command::new("sh")
                .arg("-c")
                .arg(quote_argv("sh", &args(argv)))
                .output()
                .unwrap();
            (
                String::from_utf8(out.stdout).unwrap(),
                out.status.code().unwrap(),
            )
        };
        assert_eq!(run(&["echo", "hello world"]), ("hello world\n".into(), 0));
        assert_eq!(run(&["echo", "say \"hi\""]), ("say \"hi\"\n".into(), 0));
        assert_eq!(
            run(&["echo", "it's $HOME; rm x"]),
            ("it's $HOME; rm x\n".into(), 0)
        );
        assert_eq!(run(&["echo", ""]), ("\n".into(), 0));
        assert_eq!(run(&["sh", "-c", "exit 3"]), (String::new(), 3));
    }

    #[test]
    fn seq_wrap_handling() {
        assert!(seq_is_newer(1, 0));
        assert!(!seq_is_newer(0, 0));
        assert!(!seq_is_newer(0, 1));
        // Wrap: 0 follows u32::MAX.
        assert!(seq_is_newer(0, u32::MAX));
        assert!(seq_is_newer(5, u32::MAX - 2));
        assert!(!seq_is_newer(u32::MAX, 0));
    }

    #[tokio::test]
    async fn rename_replace_overwrites_existing_file() {
        // The Windows upload/download overwrite path: replacing
        // an existing destination must succeed and land the new
        // contents (plain rename refuses this on Windows).
        let dir = std::env::temp_dir().join(format!("yq-rename-{}", random_suffix()));
        fs::create_dir_all(&dir).await.unwrap();
        let local = dir.join("file.bin");
        let temp = dir.join("file.bin.part");
        fs::write(&local, b"old contents").await.unwrap();
        fs::write(&temp, b"new contents").await.unwrap();
        rename_replace(&temp, &local).await.unwrap();
        assert_eq!(fs::read(&local).await.unwrap(), b"new contents");
        assert!(!temp.exists());
        let _ = fs::remove_dir_all(&dir).await;
    }

    #[tokio::test]
    async fn rename_replace_overwrites_readonly_existing_file() {
        // Regression (real Windows machine): uploading over an
        // existing read-only file failed at the final move —
        // MoveFileExW replace refuses a read-only destination
        // with ERROR_ACCESS_DENIED. Overwriting it must
        // succeed and land the new contents.
        let dir = std::env::temp_dir().join(format!("yq-rename-ro-{}", random_suffix()));
        fs::create_dir_all(&dir).await.unwrap();
        let local = dir.join("file.bin");
        let temp = dir.join("file.bin.part");
        fs::write(&local, b"old contents").await.unwrap();
        let mut perms = fs::metadata(&local).await.unwrap().permissions();
        perms.set_readonly(true);
        fs::set_permissions(&local, perms).await.unwrap();
        fs::write(&temp, b"new contents").await.unwrap();
        rename_replace(&temp, &local).await.unwrap();
        assert_eq!(fs::read(&local).await.unwrap(), b"new contents");
        assert!(!temp.exists());
        // No backup left behind by the Windows fallback path.
        let mut entries = fs::read_dir(&dir).await.unwrap();
        let mut names = Vec::new();
        while let Some(entry) = entries.next_entry().await.unwrap() {
            names.push(entry.file_name().to_string_lossy().into_owned());
        }
        assert_eq!(names, vec!["file.bin".to_string()]);
        let _ = fs::remove_dir_all(&dir).await;
    }

    #[tokio::test]
    async fn rename_replace_to_missing_destination() {
        // First-time upload/download: no existing file to
        // replace must also succeed.
        let dir = std::env::temp_dir().join(format!("yq-rename-new-{}", random_suffix()));
        fs::create_dir_all(&dir).await.unwrap();
        let local = dir.join("file.bin");
        let temp = dir.join("file.bin.part");
        fs::write(&temp, b"contents").await.unwrap();
        rename_replace(&temp, &local).await.unwrap();
        assert_eq!(fs::read(&local).await.unwrap(), b"contents");
        assert!(!temp.exists());
        let _ = fs::remove_dir_all(&dir).await;
    }

    #[tokio::test]
    async fn send_control_by_respects_deadline_on_full_sink() {
        // Wedge the writer (every write pends forever) and
        // fill the control queue; a further send must fail at
        // its deadline instead of hanging.
        struct WedgedWriter;
        impl tokio::io::AsyncWrite for WedgedWriter {
            fn poll_write(
                self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
                _buf: &[u8],
            ) -> std::task::Poll<std::io::Result<usize>> {
                std::task::Poll::Pending
            }
            fn poll_flush(
                self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                std::task::Poll::Ready(Ok(()))
            }
            fn poll_shutdown(
                self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                std::task::Poll::Ready(Ok(()))
            }
        }
        let (sink, _writer_task) = spawn_writer(WedgedWriter);
        let big = || Frame::FileList {
            request_id: 1,
            client_id: 1,
            path: "x".repeat(8192),
        };
        // Fill, let the writer take one frame and wedge on it,
        // then refill: now the queue stays full.
        for _ in 0..2 {
            let mut filled = false;
            for _ in 0..256 {
                if sink.try_send_control(big()).is_err() {
                    filled = true;
                    break;
                }
            }
            assert!(filled, "control queue eventually fills");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let started = Instant::now();
        let err = send_control_by(
            &sink,
            Frame::Ping,
            Instant::now() + Duration::from_millis(150),
            "probe",
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("timed out sending probe"));
        assert!(started.elapsed() < Duration::from_secs(3));
        sink.close();
    }

    #[tokio::test]
    async fn download_mid_transfer_failure_errors_immediately() {
        // Client announces 100 bytes, sends 10, then reports a
        // mid-transfer failure as FileGetMeta ok=false. The
        // operator must surface it at once, not hang to the
        // transfer deadline.
        let (relay_tx, relay_rx) = mpsc::channel(16);
        let (sink, _writer_task) = spawn_writer(tokio::io::sink());
        let mut conn = OperatorConn {
            relay_rx,
            sink,
            ids: IdGen::new(),
            stats: TrafficCounters::new(),
            direct: None,
        };
        let request_id = 42;
        relay_tx
            .send(Ok(Some(Frame::FileGetMeta {
                request_id,
                ok: true,
                message: String::new(),
                size: 100,
                sha256: [0u8; 32],
            })))
            .await
            .unwrap();
        relay_tx
            .send(Ok(Some(Frame::FileData {
                request_id,
                data: vec![7u8; 10],
            })))
            .await
            .unwrap();
        relay_tx
            .send(Ok(Some(Frame::FileGetMeta {
                request_id,
                ok: false,
                message: "file shrank during transfer".to_string(),
                size: 0,
                sha256: [0u8; 32],
            })))
            .await
            .unwrap();
        let dir = std::env::temp_dir().join(format!("yq-dl-{}", random_suffix()));
        fs::create_dir_all(&dir).await.unwrap();
        let local = dir.join("out.bin");
        let (temp_path, temp_file) = create_temp_file(&local).await.unwrap();
        let started = Instant::now();
        let err = tokio::time::timeout(
            Duration::from_secs(5),
            download_inner(
                &mut conn,
                request_id,
                1,
                "remote.bin",
                &local,
                &temp_path,
                temp_file,
            ),
        )
        .await
        .expect("download must not hang")
        .unwrap_err();
        assert!(
            err.to_string().contains("mid-transfer") && err.to_string().contains("shrank"),
            "unexpected error: {}",
            err
        );
        assert!(started.elapsed() < Duration::from_secs(5));
        assert!(!local.exists(), "failed download leaves no output");
        let _ = fs::remove_dir_all(&dir).await;
    }
}
