//! Optional TOML config file support.
//!
//! A config file can hold the same options as the CLI flags; CLI flags
//! always win over the file. Example:
//!
//! ```toml
//! [server]
//! listen = "0.0.0.0:7000"
//! token = "change-me"
//! bind = "0.0.0.0"
//!
//! [client]
//! server = "example.com:7000"
//! token = "change-me"
//! forward = ["8080:127.0.0.1:80", "2222:127.0.0.1:22"]
//! ```

use anyhow::{Context, Result};
use serde::Deserialize;
use std::net::SocketAddr;
use std::path::Path;

#[derive(Debug, Deserialize, Default)]
pub struct FileConfig {
    pub server: Option<ServerSection>,
    pub client: Option<ClientSection>,
    pub operator: Option<OperatorSection>,
}

#[derive(Debug, Deserialize, Default)]
pub struct ServerSection {
    pub listen: Option<String>,
    pub token: Option<String>,
    pub bind: Option<String>,
}

#[derive(Debug, Deserialize, Default)]
pub struct ClientSection {
    pub server: Option<String>,
    pub token: Option<String>,
    pub forward: Option<Vec<String>>,
    pub name: Option<String>,
    pub file_root: Option<String>,
    pub desktop: Option<bool>,
    pub desktop_fps: Option<u8>,
    pub desktop_quality: Option<u8>,
    pub desktop_format: Option<String>,
}

/// Shared by the operator subcommands (shell, clients, ls, download,
/// upload): which server to talk to and the token that gates it.
#[derive(Debug, Deserialize, Default)]
pub struct OperatorSection {
    pub server: Option<String>,
    pub token: Option<String>,
}

impl FileConfig {
    pub fn load(path: &Path) -> Result<FileConfig> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("cannot read config file {}", path.display()))?;
        let cfg: FileConfig = toml::from_str(&text)
            .with_context(|| format!("cannot parse config file {}", path.display()))?;
        Ok(cfg)
    }
}

/// A single port forward: remote port on the server -> local host:port.
#[derive(Debug, Clone)]
pub struct Forward {
    pub remote_port: u16,
    pub local_host: String,
    pub local_port: u16,
}

impl Forward {
    /// Parse `remote:local_host:local_port`, or the shorthand
    /// `remote:local_port` (local host defaults to 127.0.0.1).
    pub fn parse(spec: &str) -> Result<Forward> {
        // Split from the right so a hostname containing ':' (IPv6 in
        // brackets aside) still works for the common IPv4/hostname case.
        let mut parts = spec.rsplit(':');
        let local_port: u16 = parts
            .next()
            .and_then(|p| p.parse().ok())
            .with_context(|| format!("bad forward spec {:?}: local port must be a number", spec))?;
        let middle = parts
            .next()
            .with_context(|| format!("bad forward spec {:?}: expected remote:local or remote:host:local", spec))?;
        let (remote_port, local_host) = match parts.next() {
            Some(first) => {
                // Three parts: remote:host:local.
                let remote: u16 = first.parse().with_context(|| {
                    format!("bad forward spec {:?}: remote port must be a number", spec)
                })?;
                (remote, middle.to_string())
            }
            None => {
                // Two parts: remote:local, host defaults to loopback.
                let remote: u16 = middle.parse().with_context(|| {
                    format!("bad forward spec {:?}: remote port must be a number", spec)
                })?;
                (remote, "127.0.0.1".to_string())
            }
        };
        if parts.next().is_some() {
            anyhow::bail!("bad forward spec {:?}: too many ':' separators", spec);
        }
        Ok(Forward {
            remote_port,
            local_host,
            local_port,
        })
    }
}

/// Parse a `host:port` (or `ip:port`) string into a SocketAddr.
/// Hostnames are resolved by the caller where needed; this helper is for
/// plain socket addresses.
pub fn parse_socket_addr(s: &str) -> Result<SocketAddr> {
    s.parse::<SocketAddr>()
        .with_context(|| format!("bad socket address {:?}", s))
}
