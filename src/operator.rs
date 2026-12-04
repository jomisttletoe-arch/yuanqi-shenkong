//! Operator side of 元启深空.
//!
//! An operator connects to the server's control port, authenticates with
//! the same token, announces itself with OperatorHello, and then routes
//! requests to a chosen tunnel client: run a shell command, list a
//! directory, download a file, upload a file. Downloads and uploads are
//! verified end to end with size + SHA-256, and a failed verification
//! deletes the half-written file instead of leaving it in place.

use crate::protocol::{read_frame, write_frame, ClientInfo, Frame, DATA_CHUNK_SIZE};
use anyhow::{Context, Result};
use sha2::{Digest, Sha256};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::fs;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{lookup_host, TcpStream};
use tokio::sync::mpsc;
use tokio::time::timeout;

/// A live operator connection: read frames from `reader`, send them
/// through `tx`. A detached writer task owns the socket's write half.
struct OperatorConn {
    reader: tokio::net::tcp::OwnedReadHalf,
    tx: mpsc::UnboundedSender<Frame>,
}

/// Read one frame, giving up after `dur`.
async fn read_frame_timeout(
    conn: &mut OperatorConn,
    dur: Duration,
    what: &str,
) -> Result<Option<Frame>> {
    timeout(dur, read_frame(&mut conn.reader))
        .await
        .with_context(|| format!("timed out waiting for {}", what))?
        .with_context(|| format!("failed to read {}", what))
}

async fn connect_operator(server: &str, token: &str) -> Result<OperatorConn> {
    let addr = lookup_host(server)
        .await?
        .next()
        .ok_or_else(|| anyhow::anyhow!("cannot resolve server address {:?}", server))?;
    let stream = timeout(Duration::from_secs(10), TcpStream::connect(addr)).await??;
    let (mut reader, writer) = stream.into_split();
    let (tx, mut rx) = mpsc::unbounded_channel::<Frame>();
    tokio::spawn(async move {
        let mut writer = writer;
        while let Some(frame) = rx.recv().await {
            if write_frame(&mut writer, &frame).await.is_err() {
                break;
            }
        }
        let _ = writer.shutdown().await;
    });
    tx.send(Frame::AuthRequest {
        token: token.to_string(),
    })
    .map_err(|_| anyhow::anyhow!("control writer gone"))?;
    let auth = timeout(Duration::from_secs(10), read_frame(&mut reader)).await??;
    match auth {
        Some(Frame::AuthResponse { ok, .. }) if ok => {}
        Some(Frame::AuthResponse {
            ok: false,
            message,
        }) => {
            anyhow::bail!("server rejected auth: {}", message);
        }
        _ => anyhow::bail!("server sent an unexpected frame during auth"),
    }
    tx.send(Frame::OperatorHello)
        .map_err(|_| anyhow::anyhow!("control writer gone"))?;
    Ok(OperatorConn { reader, tx })
}

fn describe_clients(clients: &[ClientInfo]) -> String {
    clients
        .iter()
        .map(|c| format!("{} (id {}, {})", c.name, c.id, c.peer))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Resolve `--client` to a server-assigned client id.
///
/// The selector matches a client name, a numeric id, or a peer address
/// (e.g. "127.0.0.1:54321"). "first" (or no selector) means the first
/// connected client.
async fn resolve_client(conn: &mut OperatorConn, selector: &Option<String>) -> Result<u32> {
    conn.tx
        .send(Frame::ListClients)
        .map_err(|_| anyhow::anyhow!("control writer gone"))?;
    let clients = match read_frame_timeout(conn, Duration::from_secs(10), "client list").await? {
        Some(Frame::ClientsList { clients }) => clients,
        _ => anyhow::bail!("server sent an unexpected frame"),
    };
    if clients.is_empty() {
        anyhow::bail!("no clients connected to the server");
    }
    let Some(sel) = selector else {
        return Ok(clients[0].id);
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

/// Run a command on a connected client and stream its output back.
/// Returns the remote exit code (0-255), or -1 when the run itself
/// failed (timeout, killed, could not start). Stdout/stderr of the
/// remote command go to this process's stdout/stderr untouched, so the
/// output can be piped.
pub async fn run_shell_cmd(
    server: &str,
    token: &str,
    selector: &Option<String>,
    shell: &str,
    timeout_secs: u32,
    command: &[String],
) -> Result<i32> {
    let command = command.join(" ");
    if command.trim().is_empty() {
        anyhow::bail!("no command given (put it after `--`)");
    }
    let mut conn = connect_operator(server, token).await?;
    let client_id = resolve_client(&mut conn, selector).await?;
    conn.tx
        .send(Frame::ShellRun {
            session_id: 1,
            client_id,
            shell: shell.to_string(),
            command,
            timeout_secs,
        })
        .map_err(|_| anyhow::anyhow!("control writer gone"))?;
    let stdout = std::io::stdout();
    let stderr = std::io::stderr();
    let mut out = stdout.lock();
    let mut err = stderr.lock();
    // The remote run has its own timeout; allow 30s of slack for the
    // answer to travel back.
    let deadline = Duration::from_secs(timeout_secs.max(1) as u64 + 30);
    let code = loop {
        let frame = read_frame_timeout(&mut conn, deadline, "shell result").await?;
        match frame {
            Some(Frame::ShellOutput {
                session_id,
                stream,
                data,
            }) if session_id == 1 => {
                if stream == 2 {
                    err.write_all(&data)?;
                    err.flush()?;
                } else {
                    out.write_all(&data)?;
                    out.flush()?;
                }
            }
            Some(Frame::ShellExit {
                session_id,
                code,
                message,
            }) if session_id == 1 => {
                if !message.is_empty() {
                    eprintln!("[remote shell] {}", message);
                }
                break code;
            }
            Some(_) => {}
            None => anyhow::bail!("server closed the connection"),
        }
    };
    eprintln!("[remote shell] exit code {}", code);
    Ok(code)
}

/// List the clients currently connected to the server.
pub async fn run_list_clients(server: &str, token: &str) -> Result<()> {
    let mut conn = connect_operator(server, token).await?;
    conn.tx
        .send(Frame::ListClients)
        .map_err(|_| anyhow::anyhow!("control writer gone"))?;
    let clients = match read_frame_timeout(&mut conn, Duration::from_secs(10), "client list").await?
    {
        Some(Frame::ClientsList { clients }) => clients,
        _ => anyhow::bail!("server sent an unexpected frame"),
    };
    if clients.is_empty() {
        println!("no clients connected");
    } else {
        println!("{:<6} {:<20} {}", "ID", "NAME", "PEER");
        for c in &clients {
            println!("{:<6} {:<20} {}", c.id, c.name, c.peer);
        }
    }
    Ok(())
}

/// List a directory on a connected client.
pub async fn run_ls(
    server: &str,
    token: &str,
    selector: &Option<String>,
    path: &str,
) -> Result<()> {
    let mut conn = connect_operator(server, token).await?;
    let client_id = resolve_client(&mut conn, selector).await?;
    conn.tx
        .send(Frame::FileList {
            request_id: 1,
            client_id,
            path: path.to_string(),
        })
        .map_err(|_| anyhow::anyhow!("control writer gone"))?;
    match read_frame_timeout(&mut conn, Duration::from_secs(30), "directory listing").await? {
        Some(Frame::FileListResult {
            ok,
            message,
            entries,
            ..
        }) => {
            if !ok {
                anyhow::bail!("list failed: {}", message);
            }
            for e in entries {
                if e.is_dir {
                    println!("{:<10} {}/", "DIR", e.name);
                } else {
                    println!(
                        "{:<10} {}  ({} bytes, mtime {})",
                        "FILE", e.name, e.size, e.modified
                    );
                }
            }
            Ok(())
        }
        _ => anyhow::bail!("server sent an unexpected frame"),
    }
}

/// Download a file from a connected client, verifying size + SHA-256.
/// `local` defaults to the remote file name in the working directory.
pub async fn run_download(
    server: &str,
    token: &str,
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
    let mut conn = connect_operator(server, token).await?;
    let client_id = resolve_client(&mut conn, selector).await?;
    conn.tx
        .send(Frame::FileGet {
            request_id: 1,
            client_id,
            path: remote.to_string(),
        })
        .map_err(|_| anyhow::anyhow!("control writer gone"))?;
    let (size, expected_hash) =
        match read_frame_timeout(&mut conn, Duration::from_secs(30), "download metadata").await? {
            Some(Frame::FileGetMeta {
                ok,
                message,
                size,
                sha256,
                ..
            }) => {
                if !ok {
                    anyhow::bail!("download failed: {}", message);
                }
                (size, sha256)
            }
            _ => anyhow::bail!("server sent an unexpected frame"),
        };
    let mut file = fs::File::create(&local_path)
        .await
        .with_context(|| format!("cannot create local file {:?}", local_path))?;
    let mut hasher = Sha256::new();
    let mut received: u64 = 0;
    let deadline = Duration::from_secs(600);
    loop {
        let frame = read_frame_timeout(&mut conn, deadline, "file data").await?;
        match frame {
            Some(Frame::FileData {
                request_id,
                data,
            }) if request_id == 1 => {
                received += data.len() as u64;
                hasher.update(&data);
                file.write_all(&data).await?;
            }
            Some(Frame::FileDataEnd { request_id }) if request_id == 1 => break,
            Some(_) => {}
            None => anyhow::bail!("server closed the connection"),
        }
    }
    file.flush().await?;
    drop(file);
    if received != size {
        let _ = fs::remove_file(&local_path).await;
        anyhow::bail!(
            "size mismatch: received {} bytes, expected {}",
            received,
            size
        );
    }
    let digest = hasher.finalize();
    if digest.as_slice() != expected_hash {
        let _ = fs::remove_file(&local_path).await;
        anyhow::bail!("sha256 mismatch: download corrupted");
    }
    println!(
        "downloaded {} bytes to {} (sha256 OK)",
        received,
        local_path.display()
    );
    Ok(())
}

/// Upload a local file to a connected client, verifying the result.
/// `remote` defaults to the local file name on the client.
pub async fn run_upload(
    server: &str,
    token: &str,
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
    // Hash the local file first so the client can verify the transfer.
    let md = fs::metadata(local_path)
        .await
        .with_context(|| format!("cannot stat {:?}", local_path))?;
    let size = md.len();
    let mut hasher = Sha256::new();
    let mut f = fs::File::open(local_path).await?;
    let mut buf = vec![0u8; DATA_CHUNK_SIZE];
    loop {
        let n = f.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let mut sha256 = [0u8; 32];
    sha256.copy_from_slice(hasher.finalize().as_slice());

    let mut conn = connect_operator(server, token).await?;
    let client_id = resolve_client(&mut conn, selector).await?;
    conn.tx
        .send(Frame::FilePut {
            request_id: 1,
            client_id,
            path: remote_path.clone(),
            size,
            sha256,
        })
        .map_err(|_| anyhow::anyhow!("control writer gone"))?;
    match read_frame_timeout(&mut conn, Duration::from_secs(30), "upload acknowledgement").await?
    {
        Some(Frame::FilePutAck { ok, message, .. }) => {
            if !ok {
                anyhow::bail!("upload refused: {}", message);
            }
        }
        _ => anyhow::bail!("server sent an unexpected frame"),
    }
    // Stream the file in 32 KiB chunks.
    let mut f = fs::File::open(local_path).await?;
    loop {
        let n = f.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        conn.tx
            .send(Frame::FileData {
                request_id: 1,
                data: buf[..n].to_vec(),
            })
            .map_err(|_| anyhow::anyhow!("control writer gone"))?;
    }
    conn.tx
        .send(Frame::FileDataEnd { request_id: 1 })
        .map_err(|_| anyhow::anyhow!("control writer gone"))?;
    match read_frame_timeout(&mut conn, Duration::from_secs(600), "upload result").await? {
        Some(Frame::FileResult { ok, message, .. }) => {
            if ok {
                println!("uploaded {} bytes: {}", size, message);
                Ok(())
            } else {
                anyhow::bail!("upload failed: {}", message);
            }
        }
        _ => anyhow::bail!("server sent an unexpected frame"),
    }
}
