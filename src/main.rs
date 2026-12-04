//! 元启深空 (yuanqi-shenkong) — a self-contained intranet penetration tool.
//!
//! One binary, two modes:
//!   yuanqi-shenkong server --listen 0.0.0.0:7000 --token SECRET
//!   yuanqi-shenkong client --server host:7000 --token SECRET --forward 8080:127.0.0.1:80
//!
//! The client opens one persistent control connection to the server.
//! The server multiplexes many proxied connections over it, so a machine
//! inside a LAN can expose local services on the server's public ports.
//! No Cloudflare, no third-party service, no other tunnel program.

mod client;
mod config;
mod protocol;
mod server;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use config::{FileConfig, Forward};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;

/// 元启深空 — self-contained intranet penetration (tunnel).
#[derive(Parser)]
#[command(name = "yuanqi-shenkong", version, about)]
struct Cli {
    /// Path to a TOML config file. CLI flags always win over the file.
    #[arg(long, global = true)]
    config: Option<PathBuf>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run as the public server: accept clients and expose their forwards.
    Server {
        /// Address to listen on for client control connections.
        #[arg(long)]
        listen: Option<String>,
        /// Shared secret token; clients must present the same token.
        #[arg(long)]
        token: Option<String>,
        /// Address the forwarded public ports bind on (default 0.0.0.0).
        #[arg(long)]
        bind: Option<String>,
    },
    /// Run as the client inside the LAN: connect out and forward ports.
    Client {
        /// Server address, host:port (e.g. example.com:7000).
        #[arg(long)]
        server: Option<String>,
        /// Shared secret token; must match the server's token.
        #[arg(long)]
        token: Option<String>,
        /// Forward spec, repeatable: remote-port:local-host:local-port
        /// (or remote-port:local-port, local host defaults to 127.0.0.1).
        #[arg(long)]
        forward: Vec<String>,
    },
}

fn init_logging() {
    use tracing_subscriber::{fmt, EnvFilter};
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    fmt().with_env_filter(filter).init();
}

fn missing(what: &str) -> anyhow::Error {
    anyhow::anyhow!(
        "missing required option --{} (pass it on the command line or set it in the config file)",
        what
    )
}

#[tokio::main]
async fn main() -> Result<()> {
    init_logging();
    let cli = Cli::parse();

    // Load the config file if one was given.
    let file_cfg = match &cli.config {
        Some(path) => Some(FileConfig::load(path)?),
        None => None,
    };

    match cli.command {
        Command::Server {
            listen,
            token,
            bind,
        } => {
            let srv = file_cfg.as_ref().and_then(|c| c.server.as_ref());
            let listen = listen
                .or_else(|| srv.and_then(|s| s.listen.clone()))
                .ok_or_else(|| missing("listen"))?;
            let token = token
                .or_else(|| srv.and_then(|s| s.token.clone()))
                .ok_or_else(|| missing("token"))?;
            let bind = bind
                .or_else(|| srv.and_then(|s| s.bind.clone()))
                .unwrap_or_else(|| "0.0.0.0".to_string());
            let listen_addr: SocketAddr = config::parse_socket_addr(&listen)?;
            let bind_host: IpAddr = bind
                .parse()
                .with_context(|| format!("bad bind address {:?}", bind))?;
            tracing::info!("元启深空 server starting");
            server::run_server(listen_addr, token, bind_host).await
        }
        Command::Client {
            server,
            token,
            forward,
        } => {
            let cli_cfg = file_cfg.as_ref().and_then(|c| c.client.as_ref());
            let server = server
                .or_else(|| cli_cfg.and_then(|c| c.server.clone()))
                .ok_or_else(|| missing("server"))?;
            let token = token
                .or_else(|| cli_cfg.and_then(|c| c.token.clone()))
                .ok_or_else(|| missing("token"))?;
            let mut specs = forward;
            if specs.is_empty() {
                if let Some(f) = cli_cfg.and_then(|c| c.forward.clone()) {
                    specs = f;
                }
            }
            let mut forwards = Vec::new();
            for spec in &specs {
                forwards.push(Forward::parse(spec)?);
            }
            tracing::info!("元启深空 client starting");
            client::run_client(server, token, forwards).await
        }
    }
}
