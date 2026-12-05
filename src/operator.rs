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
use crate::desktop::{encode_png, parse_keyspec, DesktopFormat};
use crate::diff::{DiffDecoder, DiffError};
use crate::protocol::{read_frame, read_frame_limited, ClientInfo, Frame, DATA_CHUNK_SIZE};
use crate::sink::{spawn_writer, FrameSink};
use crate::stats::TrafficCounters;
use crate::tls::{connect_tls, ClientReadHalf, ClientTlsOptions};
use std::sync::Arc;
use anyhow::{Context, Result};
use sha2::{Digest, Sha256};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use tokio::fs;
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
use tokio::time::timeout;

/// Total deadline for one file transfer (audit H10).
const TRANSFER_DEADLINE: Duration = Duration::from_secs(600);
/// Desktop frame file caps (audit M8).
const MAX_DESKTOP_FRAME_FILE: usize = 16 * 1024 * 1024;
const MAX_DESKTOP_TOTAL_BYTES: u64 = 512 * 1024 * 1024;

/// A live operator connection.
struct OperatorConn {
    reader: ClientReadHalf,
    sink: FrameSink,
    ids: IdGen,
    /// TLS ciphertext bytes up/down on this connection.
    stats: Arc<TrafficCounters>,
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
    sink.send_control(Frame::AuthRequest {
        token: token.to_string(),
    })
    .await
    .map_err(|_| anyhow::anyhow!("control writer gone"))?;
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
    sink.send_control(Frame::OperatorHello)
        .await
        .map_err(|_| anyhow::anyhow!("control writer gone"))?;
    Ok(OperatorConn {
        reader,
        sink,
        ids: IdGen::new(),
        stats,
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
        let frame = timeout(remaining, read_frame(&mut conn.reader))
            .await
            .map_err(|_| anyhow::anyhow!("timed out waiting for {}", what))?
            .with_context(|| format!("failed to read {}", what))?;
        match frame {
            Some(Frame::Ping) => {
                let _ = conn.sink.send_control(Frame::Pong).await;
            }
            Some(f) if pred(&f) => return Ok(f),
            Some(_) => continue, // unrelated frame; keep waiting
            None => anyhow::bail!("server closed the connection"),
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
    conn.sink
        .send_control(Frame::ListClients)
        .await
        .map_err(|_| anyhow::anyhow!("control writer gone"))?;
    let frame = wait_for(
        conn,
        Instant::now() + Duration::from_secs(10),
        "client list",
        |f| matches!(f, Frame::ClientsList { .. }),
    )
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
// argv quoting (audit M8). A single argv element is passed through as
// a shell command string (so `shell -- 'echo hi; ls'` keeps working);
// multiple elements are quoted one by one so each stays one argument
// on the remote side: `shell -- sh -c "exit 3"` really runs
// sh -c 'exit 3' and reports exit code 3.
// ---------------------------------------------------------------------------

pub(crate) fn quote_argv(shell: &str, args: &[String]) -> String {
    if args.len() == 1 {
        return args[0].clone();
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
        "cmd" => args
            .iter()
            .map(|a| quote_cmd_arg(a))
            .collect::<Vec<_>>()
            .join(" "),
        "powershell" => args
            .iter()
            .map(|a| quote_powershell_arg(a))
            .collect::<Vec<_>>()
            .join(" "),
        _ => args
            .iter()
            .map(|a| quote_posix_arg(a))
            .collect::<Vec<_>>()
            .join(" "),
    }
}

/// POSIX sh single-quoting: everything literal except `'` itself,
/// which is closed, escaped, and reopened.
fn quote_posix_arg(arg: &str) -> String {
    format!("'{}'", arg.replace('\'', "'\\''"))
}

/// PowerShell double-quoting: backtick escapes `` ` ``, `"` and `$`.
fn quote_powershell_arg(arg: &str) -> String {
    let mut out = String::from("\"");
    for c in arg.chars() {
        match c {
            '`' => out.push_str("``"),
            '"' => out.push_str("`\""),
            '$' => out.push_str("`$"),
            _ => out.push(c),
        }
    }
    out.push('"');
    out
}

/// cmd.exe double-quoting (C-runtime rules): wrap in quotes, escape
/// embedded quotes with `\"`, and double backslashes that precede a
/// quote or the closing quote. Note: cmd still expands `%VAR%`
/// inside quotes; there is no quoting that prevents that in an
/// interactive `cmd /C`, so `%` is passed through as-is.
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

/// Run a command on a connected client and stream its output back.
/// Returns the remote exit code (0-255), or -1 when the run itself
/// failed (timeout, killed, could not start). Stdout/stderr of the
/// remote command go to this process's stdout/stderr untouched, so
/// the output can be piped.
pub async fn run_shell_cmd(
    server: &str,
    token: &str,
    tls: &ClientTlsOptions,
    selector: &Option<String>,
    shell: &str,
    timeout_secs: u32,
    command: &[String],
) -> Result<i32> {
    if command.is_empty() || command.iter().all(|a| a.trim().is_empty()) {
        anyhow::bail!("no command given (put it after `--`)");
    }
    let command = quote_argv(shell, command);
    let mut conn = connect_operator(server, token, tls).await?;
    let client_id = resolve_client(&mut conn, selector).await?;
    let session_id = conn.ids.next_id();
    conn.sink
        .send_control(Frame::ShellRun {
            session_id,
            client_id,
            shell: shell.to_string(),
            command,
            timeout_secs,
        })
        .await
        .map_err(|_| anyhow::anyhow!("control writer gone"))?;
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
pub async fn run_list_clients(
    server: &str,
    token: &str,
    tls: &ClientTlsOptions,
) -> Result<()> {
    let mut conn = connect_operator(server, token, tls).await?;
    conn.sink
        .send_control(Frame::ListClients)
        .await
        .map_err(|_| anyhow::anyhow!("control writer gone"))?;
    let frame = wait_for(
        &mut conn,
        Instant::now() + Duration::from_secs(10),
        "client list",
        |f| matches!(f, Frame::ClientsList { .. }),
    )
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
) -> Result<()> {
    let mut conn = connect_operator(server, token, tls).await?;
    let client_id = resolve_client(&mut conn, selector).await?;
    let request_id = conn.ids.next_id();
    conn.sink
        .send_control(Frame::FileList {
            request_id,
            client_id,
            path: path.to_string(),
        })
        .await
        .map_err(|_| anyhow::anyhow!("control writer gone"))?;
    let frame = wait_for(
        &mut conn,
        Instant::now() + Duration::from_secs(30),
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

/// Rename `temp` onto `local`, replacing an existing file. On
/// Windows rename refuses to overwrite, so the (already verified)
/// replacement removes the old file first — only ever called after
/// verification, so the original is never lost to a bad transfer.
pub(crate) async fn rename_replace(temp: &Path, local: &Path) -> Result<()> {
    match fs::rename(temp, local).await {
        Ok(()) => Ok(()),
        Err(e) => {
            #[cfg(windows)]
            {
                if local.exists() {
                    fs::remove_file(local).await?;
                    fs::rename(temp, local).await?;
                    return Ok(());
                }
            }
            Err(e).with_context(|| format!("cannot move download into place at {:?}", local))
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
    conn.sink
        .send_control(Frame::FileGet {
            request_id,
            client_id,
            path: remote.to_string(),
        })
        .await
        .map_err(|_| anyhow::anyhow!("control writer gone"))?;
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
        let frame = wait_for(conn, deadline, "file data", |f| {
            matches!(f, Frame::FileData { request_id: id, .. } if *id == request_id)
                || matches!(f, Frame::FileDataEnd { request_id: id } if *id == request_id)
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
    let request_id = conn.ids.next_id();
    let deadline = Instant::now() + TRANSFER_DEADLINE;
    conn.sink
        .send_control(Frame::FilePut {
            request_id,
            client_id,
            path: remote_path.clone(),
            size,
            sha256,
        })
        .await
        .map_err(|_| anyhow::anyhow!("control writer gone"))?;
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
        conn.sink
            .send_data(Frame::FileData {
                request_id,
                data: buf[..n].to_vec(),
            })
            .await
            .map_err(|_| anyhow::anyhow!("control writer gone"))?;
        remaining -= n as u64;
    }
    // Via the data channel so the end marker cannot overtake the
    // chunks queued there (the writer drains control first).
    conn.sink
        .send_data(Frame::FileDataEnd { request_id })
        .await
        .map_err(|_| anyhow::anyhow!("control writer gone"))?;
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
) -> Result<u32> {
    if frames == 0 && duration_secs == 0 {
        anyhow::bail!("desktop needs a limit: pass --frames N or --duration SECONDS");
    }
    let scripted: Vec<ScriptedInput> = inputs
        .iter()
        .map(|s| parse_scripted_input(s))
        .collect::<Result<Vec<_>>>()?;

    let mut conn = connect_operator(server, token, tls).await?;
    let client_id = resolve_client(&mut conn, selector).await?;
    let session_id = conn.ids.next_id();
    conn.sink
        .send_control(Frame::DesktopStart {
            session_id,
            client_id,
            fps,
            quality,
            format: format as u8,
        })
        .await
        .map_err(|_| anyhow::anyhow!("control writer gone"))?;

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
                                let _ = conn
                                    .sink
                                    .send_control(Frame::DesktopKeyframeRequest {
                                        session_id,
                                        last_good_seq: diff_decoder
                                            .current_seq()
                                            .unwrap_or(0),
                                    })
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
    let _ = conn
        .sink
        .send_control(Frame::DesktopStop { session_id })
        .await;
    conn.sink.close();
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
                conn.sink
                    .send_control(Frame::DesktopInput {
                        session_id,
                        kind: 0,
                        x: *x,
                        y: *y,
                        key: 0,
                        pressed: 0,
                    })
                    .await
                    .map_err(|_| anyhow::anyhow!("control writer gone"))?;
            }
            ScriptedInput::Click { x, y } => {
                println!("input: click at {},{}", x, y);
                for (kind, key, pressed) in [(0u8, 0u32, 0u8), (1u8, 1u32, 1u8), (1u8, 1u32, 0u8)] {
                    conn.sink
                        .send_control(Frame::DesktopInput {
                            session_id,
                            kind,
                            x: *x,
                            y: *y,
                            key,
                            pressed,
                        })
                        .await
                        .map_err(|_| anyhow::anyhow!("control writer gone"))?;
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
            ScriptedInput::Key { keysym } => {
                println!("input: key {:#x}", keysym);
                for pressed in [1u8, 0u8] {
                    conn.sink
                        .send_control(Frame::DesktopInput {
                            session_id,
                            kind: 2,
                            x: 0,
                            y: 0,
                            key: *keysym,
                            pressed,
                        })
                        .await
                        .map_err(|_| anyhow::anyhow!("control writer gone"))?;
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
        assert_eq!(
            quote_argv("powershell", &args(&["Write-Host", "a b"])),
            "\"Write-Host\" \"a b\""
        );
        assert_eq!(
            quote_argv("powershell", &args(&["echo", "say \"hi\" $x `y`"])),
            "\"echo\" \"say `\"hi`\" `$x ``y``\""
        );
    }

    #[test]
    fn cmd_argv_quoting() {
        assert_eq!(
            quote_argv("cmd", &args(&["echo", "hello world"])),
            "\"echo\" \"hello world\""
        );
        assert_eq!(
            quote_argv("cmd", &args(&["echo", "say \"hi\""])),
            "\"echo\" \"say \\\"hi\\\"\""
        );
        assert_eq!(
            quote_argv("cmd", &args(&["dir", "C:\\"])),
            "\"dir\" \"C:\\\\\""
        );
        assert_eq!(quote_argv("cmd", &args(&["echo", ""])), "\"echo\" \"\"");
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
}
