//! 元启深空 (yuanqi-shenkong) — a self-contained intranet penetration tool.
//!
//! One binary, several modes. Easiest path (single-token mode):
//!   yuanqi-shenkong server --listen 0.0.0.0:7000 --public-addr YOUR-SERVER:7000 --token ONE-SECRET
//!     (prints one connection code, yq1.…: server + TLS fingerprint + token)
//!   yuanqi-shenkong client --code yq1.… --forward 8080:127.0.0.1:80
//!   yuanqi-shenkong clients --code yq1.…        (same code, operator role)
//! Advanced dual-token mode keeps client/operator credentials apart:
//!   yuanqi-shenkong server --listen 0.0.0.0:7000 --token CLIENT-SECRET --operator-token OPERATOR-SECRET
//!   yuanqi-shenkong client --server host:7000 --token CLIENT-SECRET --forward 8080:127.0.0.1:80
//!   yuanqi-shenkong shell --server host:7000 --operator-token OPERATOR-SECRET -- echo hello
//!   yuanqi-shenkong clients --server host:7000 --operator-token OPERATOR-SECRET
//!   yuanqi-shenkong ls --server host:7000 --operator-token OPERATOR-SECRET /some/dir
//!   yuanqi-shenkong download --server host:7000 --operator-token OPERATOR-SECRET remote.txt
//!   yuanqi-shenkong upload --server host:7000 --operator-token OPERATOR-SECRET local.txt
//!   yuanqi-shenkong desktop --server host:7000 --operator-token OPERATOR-SECRET --frames 10
//!     (client needs --desktop to share its screen; frames land in
//!     ./desktop-frames/ as image files)
//!
//! The client opens one persistent TLS control connection to the
//! server. There is no plaintext mode: the server loads or generates
//! a persistent identity (its fingerprint is logged at startup) and
//! clients verify it by public CA, by a pinned --tls-fingerprint, by
//! a custom --tls-ca-cert, or by confirming it once on first use
//! (stored in the known-hosts file). Optional mutual TLS: the server
//! can require a client certificate (--tls-client-ca) and
//! clients/operators present one (--tls-client-cert/--tls-client-key);
//! `cert ca` / `cert client` generate a CA and client certificates.
//! The certificate is a second factor; the token is still required.
//! The server multiplexes many proxied connections over it, so a machine
//! inside a LAN can expose local services on the server's public ports.
//! The same control connection also carries remote control: an operator
//! (shell / ls / download / upload) authenticates with the separate
//! operator token, picks a connected client, and the server routes the
//! request to it. With only --token configured (single-token mode)
//! the same token serves both roles and the hello decides; the
//! server warns loudly at startup. With --operator-token set, the
//! two tokens must differ and role separation is strict. Tokens
//! are at least 32 characters; shell/file serving is opt-in on the client
//! (--enable-shell / --enable-files). Tokens can also come from the
//! YUANQI_TOKEN / YUANQI_OPERATOR_TOKEN environment variables or the
//! config file (CLI flag > env > config).
//! No Cloudflare, no third-party service, no other tunnel program.

use yuanqi_shenkong::conncode::{CodeRole, ConnectionCode};
use yuanqi_shenkong::{client, config, desktop, operator, server, tls};

use anyhow::{Context, Result};
use clap::{Args, Parser, Subcommand};
use std::collections::HashSet;
use std::io::IsTerminal;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::path::PathBuf;
use yuanqi_shenkong::config::{DomainForward, FileConfig, Forward};
use yuanqi_shenkong::protocol::ForwardKind;

/// TLS trust flags shared by the client and every operator
/// subcommand. With none of them, the server certificate is
/// verified against the public CA roots when possible, and
/// otherwise confirmed once on first use (interactive terminal
/// only) and pinned in the known-hosts file.
#[derive(Args, Debug, Clone, Default)]
struct TlsClientArgs {
    /// Pin the server TLS certificate fingerprint
    /// (SHA256:AA:BB:...; the server logs it at startup). A
    /// mismatch refuses the connection before authentication.
    #[arg(long = "tls-fingerprint")]
    tls_fingerprint: Option<String>,
    /// Known-hosts file holding confirmed-first-use pins
    /// (default: yuanqi-shenkong/known_hosts.toml in the OS
    /// config directory).
    #[arg(long = "tls-known-hosts")]
    tls_known_hosts: Option<PathBuf>,
    /// Custom CA bundle PEM: strict chain + name verification,
    /// no first-use fallback.
    #[arg(long = "tls-ca-cert")]
    tls_ca_cert: Option<PathBuf>,
    /// Name to verify the server certificate against (default:
    /// the host part of --server).
    #[arg(long = "tls-server-name")]
    tls_server_name: Option<String>,
    /// Client certificate chain PEM (leaf first) for mutual TLS,
    /// presented when the server requires one (--tls-client-ca).
    /// Must be given together with --tls-client-key.
    #[arg(long = "tls-client-cert")]
    tls_client_cert: Option<PathBuf>,
    /// Client private key PEM (unencrypted PKCS#8, EC, or RSA)
    /// for mutual TLS. Keep it owner-only (chmod 600).
    #[arg(long = "tls-client-key")]
    tls_client_key: Option<PathBuf>,
}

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
        /// Token; at least 32 characters. Omit it and the server
        /// generates one itself, saves it owner-only (see
        /// --token-file), prints the connection code, and loads
        /// the same token on every restart — no password to invent
        /// or remember. May also be omitted with per-client tokens.
        #[arg(long)]
        token: Option<String>,
        /// File holding the auto-generated token (default:
        /// yuanqi-server-token.txt in --tls-cert-dir or the
        /// working directory). Delete it and restart to rotate.
        #[arg(long = "token-file")]
        token_file: Option<PathBuf>,
        /// Require an explicit --token instead of auto-generating
        /// and saving one on first start.
        #[arg(long = "no-auto-token")]
        no_auto_token: bool,
        /// Operator token; operators must present it. Must differ
        /// from the client token. When unset, operator connections
        /// are rejected.
        #[arg(long)]
        operator_token: Option<String>,
        /// Address the forwarded public ports bind on (default 0.0.0.0).
        #[arg(long)]
        bind: Option<String>,
        /// Allow clients to register remote ports below 1024.
        #[arg(long)]
        allow_privileged_ports: bool,
        /// TLS certificate chain PEM (leaf first, then
        /// intermediates). Must be given together with --tls-key;
        /// omit both to load-or-generate the persistent self-signed
        /// identity in --tls-cert-dir.
        #[arg(long = "tls-cert")]
        tls_cert: Option<PathBuf>,
        /// TLS private key PEM (unencrypted PKCS#8, EC, or RSA).
        #[arg(long = "tls-key")]
        tls_key: Option<PathBuf>,
        /// Directory for the generated TLS identity
        /// (yuanqi-server-cert.pem / yuanqi-server-key.pem,
        /// default: current directory).
        #[arg(long = "tls-cert-dir")]
        tls_cert_dir: Option<PathBuf>,
        /// Extra SAN (DNS name or IP) for a generated identity,
        /// repeatable. localhost and loopback IPs are always
        /// included.
        #[arg(long = "tls-name")]
        tls_name: Vec<String>,
        /// Client CA bundle PEM: require mutual TLS. Every client
        /// and operator must present a client certificate issued
        /// by this CA (--tls-client-cert/--tls-client-key) during
        /// the handshake, or the connection is rejected before
        /// authentication. The token is still required. Generate
        /// a CA and client certificates with the cert subcommand.
        /// Omit to keep mTLS off (no client certificate requested).
        #[arg(long = "tls-client-ca")]
        tls_client_ca: Option<PathBuf>,
        /// HTTP domain gateway port: clients claim domains
        /// (--http-domain) and the gateway routes by Host header.
        /// Off unless set.
        #[arg(long = "http-port")]
        http_port: Option<u16>,
        /// HTTPS domain gateway port: routes by TLS SNI and passes
        /// the connection through untouched (never decrypted; the
        /// local service terminates TLS). Off unless set.
        #[arg(long = "https-port")]
        https_port: Option<u16>,
        /// Per-client bandwidth limit, bytes/second per direction,
        /// tunnel data only (control frames are never limited).
        /// Default unlimited.
        #[arg(long = "rate-limit-bps")]
        rate_limit_bps: Option<u64>,
        /// Per-forward/domain bandwidth limit, bytes/second per
        /// direction. Default unlimited.
        #[arg(long = "tunnel-rate-limit-bps")]
        tunnel_rate_limit_bps: Option<u64>,
        /// Enable the read-only status dashboard (default bind
        /// 127.0.0.1:7500; see --dashboard-listen/--dashboard-token).
        #[arg(long)]
        dashboard: bool,
        /// Dashboard bind address, host:port. A non-loopback bind
        /// requires --dashboard-token.
        #[arg(long = "dashboard-listen")]
        dashboard_listen: Option<String>,
        /// Dashboard access token (at least 32 characters).
        /// Required for non-loopback binds; enforced whenever set.
        #[arg(long = "dashboard-token")]
        dashboard_token: Option<String>,
        /// Public host:port clients/operators dial, embedded in
        /// the connection code printed at startup. Needed when
        /// --listen is a wildcard (0.0.0.0:7000): the code must
        /// carry an address that actually connects.
        #[arg(long = "public-addr")]
        public_addr: Option<String>,
        /// Print connection code(s) at startup (the default).
        /// Single-token mode prints one code for both roles;
        /// dual-token mode prints a client code and an operator
        /// code. Codes contain tokens: treat the log like a
        /// password while this is on.
        #[arg(long = "print-code", conflicts_with = "no_print_code")]
        print_code: bool,
        /// Do not print connection codes at startup (generate
        /// them later with the code subcommand instead).
        #[arg(long = "no-print-code")]
        no_print_code: bool,
        /// Forward-only mode: reject every operator connection,
        /// even in single-token mode. Use when nobody should
        /// remote-control the clients. Conflicts with
        /// --operator-token.
        #[arg(long = "no-operator")]
        no_operator: bool,
    },
    /// Run as the client inside the LAN: connect out and forward ports.
    Client {
        /// Connection code (yq1.…) printed by the server: server
        /// address + TLS fingerprint + token in one string.
        /// Conflicts with --server/--token/--tls-fingerprint.
        /// Also from YUANQI_CODE or [client] code in the config.
        #[arg(long)]
        code: Option<String>,
        /// Server address, host:port (e.g. example.com:7000).
        #[arg(long)]
        server: Option<String>,
        /// Client token; must match the server's client token (or
        /// this client's per-client token). At least 32 characters.
        #[arg(long)]
        token: Option<String>,
        /// Forward spec, repeatable: remote-port:local-host:local-port
        /// (or remote-port:local-port, local host defaults to 127.0.0.1).
        #[arg(long)]
        forward: Vec<String>,
        /// UDP forward spec, repeatable: remote-port:local-host:local-port
        /// (or remote-port:local-port). Same allowlist/privileged
        /// rules as TCP forwards on the server.
        #[arg(long = "udp-forward")]
        udp_forward: Vec<String>,
        /// HTTP domain route, repeatable:
        /// domain:local-host:local-port (or domain:local-port).
        /// Needs --http-port on the server.
        #[arg(long = "http-domain")]
        http_domain: Vec<String>,
        /// HTTPS domain route (SNI passthrough), repeatable:
        /// domain:local-host:local-port. Needs --https-port on
        /// the server; the local service terminates TLS.
        #[arg(long = "https-domain")]
        https_domain: Vec<String>,
        /// Self-imposed bandwidth limit, bytes/second per
        /// direction, tunnel data only. Default unlimited.
        #[arg(long = "rate-limit-bps")]
        rate_limit_bps: Option<u64>,
        /// Display name this client announces to operators (default "client").
        #[arg(long)]
        name: Option<String>,
        /// File root for remote file access (default ".").
        #[arg(long)]
        file_root: Option<String>,
        /// Enable remote desktop sharing: the client captures its
        /// screen and streams frames to an operator that asks for
        /// them. Off by default; a token holder cannot watch a screen
        /// the client never agreed to share.
        #[arg(long)]
        desktop: bool,
        /// Desktop capture rate in frames per second (1-60, default 30).
        #[arg(long)]
        desktop_fps: Option<u8>,
        /// Desktop quality 1-100 (default 70): JPEG quality, or
        /// for diff the compression-effort level (1-33 fast,
        /// 34-85 balanced, 86-100 max; still lossless). Ignored
        /// for png.
        #[arg(long)]
        desktop_quality: Option<u8>,
        /// Desktop frame format: diff (lossless differential,
        /// default), jpeg (lossy full frames) or png (lossless
        /// full frames). Diff is used only when the operator also
        /// requests it; otherwise full frames are sent.
        #[arg(long)]
        desktop_format: Option<String>,
        /// Serve remote shell requests from operators. Off by
        /// default: a forwarding-only client exposes no shell.
        #[arg(long)]
        enable_shell: bool,
        /// Serve remote file list/download/upload requests. Off by
        /// default.
        #[arg(long)]
        enable_files: bool,
        /// Allow clipboard text sync with operators. Off by
        /// default; the operator must also turn it on per
        /// session, and only text changes made after that travel
        /// (64 KiB cap). Works with or without --desktop.
        #[arg(long)]
        clipboard: bool,
        /// Opt in to P2P direct links with operators: shell,
        /// file, desktop and clipboard traffic tries an
        /// encrypted UDP hole-punched link straight to the
        /// operator and falls back to server relay when that
        /// fails. Off by default; the operator must opt in too.
        /// Public forwards always stay on relay.
        #[arg(long)]
        p2p: bool,
        #[command(flatten)]
        tls: TlsClientArgs,
    },
    /// Run a command on a connected client and stream its output back.
    Shell {
        /// Connection code (yq1.…) printed by the server: server
        /// address + TLS fingerprint + token in one string.
        /// Conflicts with --server/--operator-token/--tls-fingerprint.
        /// Also from YUANQI_CODE or [operator] code in the config.
        #[arg(long)]
        code: Option<String>,
        /// Server address, host:port.
        #[arg(long)]
        server: Option<String>,
        /// Operator token (at least 32 characters). --token is a
        /// deprecated alias.
        #[arg(long = "operator-token", alias = "token")]
        operator_token: Option<String>,
        #[command(flatten)]
        tls: TlsClientArgs,
        /// Opt in to a P2P direct link to the client (encrypted
        /// UDP hole punching; the client must opt in too).
        /// Failure falls back to server relay. Off by default.
        #[arg(long)]
        p2p: bool,
        /// Which client to run on: name, id, or peer address (default: first).
        #[arg(long)]
        client: Option<String>,
        /// Shell to use on the client: auto, sh, cmd, powershell (default auto).
        #[arg(long, default_value = "auto")]
        shell: String,
        /// Timeout in seconds for the whole run (default 60).
        #[arg(long, default_value_t = 60)]
        timeout: u32,
        /// The command to run (everything after `--`).
        #[arg(last = true)]
        command: Vec<String>,
    },
    /// List clients currently connected to the server.
    Clients {
        /// Connection code (yq1.…) printed by the server: server
        /// address + TLS fingerprint + token in one string.
        /// Conflicts with --server/--operator-token/--tls-fingerprint.
        /// Also from YUANQI_CODE or [operator] code in the config.
        #[arg(long)]
        code: Option<String>,
        /// Server address, host:port.
        #[arg(long)]
        server: Option<String>,
        /// Operator token (at least 32 characters). --token is a
        /// deprecated alias.
        #[arg(long = "operator-token", alias = "token")]
        operator_token: Option<String>,
        #[command(flatten)]
        tls: TlsClientArgs,
    },
    /// List a directory on a connected client.
    Ls {
        /// Connection code (yq1.…) printed by the server: server
        /// address + TLS fingerprint + token in one string.
        /// Conflicts with --server/--operator-token/--tls-fingerprint.
        /// Also from YUANQI_CODE or [operator] code in the config.
        #[arg(long)]
        code: Option<String>,
        /// Server address, host:port.
        #[arg(long)]
        server: Option<String>,
        /// Operator token (at least 32 characters). --token is a
        /// deprecated alias.
        #[arg(long = "operator-token", alias = "token")]
        operator_token: Option<String>,
        #[command(flatten)]
        tls: TlsClientArgs,
        /// Opt in to a P2P direct link to the client (encrypted
        /// UDP hole punching; the client must opt in too).
        /// Failure falls back to server relay. Off by default.
        #[arg(long)]
        p2p: bool,
        /// Which client: name, id, or peer address (default: first).
        #[arg(long)]
        client: Option<String>,
        /// Remote path, relative to the client's file root (default ".").
        path: Option<String>,
    },
    /// Download a file from a connected client.
    Download {
        /// Connection code (yq1.…) printed by the server: server
        /// address + TLS fingerprint + token in one string.
        /// Conflicts with --server/--operator-token/--tls-fingerprint.
        /// Also from YUANQI_CODE or [operator] code in the config.
        #[arg(long)]
        code: Option<String>,
        /// Server address, host:port.
        #[arg(long)]
        server: Option<String>,
        /// Operator token (at least 32 characters). --token is a
        /// deprecated alias.
        #[arg(long = "operator-token", alias = "token")]
        operator_token: Option<String>,
        #[command(flatten)]
        tls: TlsClientArgs,
        /// Opt in to a P2P direct link to the client (encrypted
        /// UDP hole punching; the client must opt in too).
        /// Failure falls back to server relay. Off by default.
        #[arg(long)]
        p2p: bool,
        /// Which client: name, id, or peer address (default: first).
        #[arg(long)]
        client: Option<String>,
        /// Remote path on the client.
        remote: String,
        /// Local path to write (default: the remote file name).
        local: Option<String>,
    },
    /// Upload a file to a connected client.
    Upload {
        /// Connection code (yq1.…) printed by the server: server
        /// address + TLS fingerprint + token in one string.
        /// Conflicts with --server/--operator-token/--tls-fingerprint.
        /// Also from YUANQI_CODE or [operator] code in the config.
        #[arg(long)]
        code: Option<String>,
        /// Server address, host:port.
        #[arg(long)]
        server: Option<String>,
        /// Operator token (at least 32 characters). --token is a
        /// deprecated alias.
        #[arg(long = "operator-token", alias = "token")]
        operator_token: Option<String>,
        #[command(flatten)]
        tls: TlsClientArgs,
        /// Opt in to a P2P direct link to the client (encrypted
        /// UDP hole punching; the client must opt in too).
        /// Failure falls back to server relay. Off by default.
        #[arg(long)]
        p2p: bool,
        /// Which client: name, id, or peer address (default: first).
        #[arg(long)]
        client: Option<String>,
        /// Local file to send.
        local: String,
        /// Remote path on the client (default: the local file name).
        remote: Option<String>,
    },
    /// Watch a connected client's screen: save its frames as image
    /// files and optionally send scripted input events. No viewer
    /// window in this phase — frames land in the output directory,
    /// one file per frame, so the stream is verifiably real.
    Desktop {
        /// Connection code (yq1.…) printed by the server: server
        /// address + TLS fingerprint + token in one string.
        /// Conflicts with --server/--operator-token/--tls-fingerprint.
        /// Also from YUANQI_CODE or [operator] code in the config.
        #[arg(long)]
        code: Option<String>,
        /// Server address, host:port.
        #[arg(long)]
        server: Option<String>,
        /// Operator token (at least 32 characters). --token is a
        /// deprecated alias.
        #[arg(long = "operator-token", alias = "token")]
        operator_token: Option<String>,
        #[command(flatten)]
        tls: TlsClientArgs,
        /// Opt in to a P2P direct link to the client (encrypted
        /// UDP hole punching; the client must opt in too).
        /// Failure falls back to server relay. Off by default.
        #[arg(long)]
        p2p: bool,
        /// Which client: name, id, or peer address (default: first).
        #[arg(long)]
        client: Option<String>,
        /// Frames per second to request (1-60, default 30).
        #[arg(long, default_value_t = 30)]
        fps: u8,
        /// Quality 1-100 (default 70): JPEG quality, or for
        /// diff the compression-effort level (1-33 fast, 34-85
        /// balanced, 86-100 max; still lossless). Ignored for png.
        #[arg(long, default_value_t = 70)]
        quality: u8,
        /// Frame format to request: diff (lossless differential,
        /// default), jpeg or png. A client whose owner chose a
        /// full-frame format (or an older client) answers with
        /// full frames instead; saved diff frames land as PNG.
        #[arg(long, default_value = "diff")]
        format: String,
        /// How many frames to save, then stop (0 = no frame limit).
        #[arg(long, default_value_t = 10)]
        frames: u32,
        /// How many seconds to watch, then stop (0 = no time limit).
        /// At least one of --frames / --duration must be non-zero.
        #[arg(long, default_value_t = 0)]
        duration: u64,
        /// Directory to save frames into (default "desktop-frames").
        #[arg(long, default_value = "desktop-frames")]
        out_dir: String,
        /// Which display to show: all (default, every display
        /// stitched into one canvas) or a display index from
        /// --list-monitors. An older client/server ignores the
        /// selection and keeps showing the default view.
        #[arg(long, default_value = "all")]
        monitor: String,
        /// List the client's displays and exit (no frames saved).
        #[arg(long = "list-monitors")]
        list_monitors: bool,
        /// Scripted input to send after the first frame arrives,
        /// repeatable, in order: move:x,y — click:x,y — key:Name
        /// (e.g. --input move:100,200 --input click:100,200
        /// --input key:Return). Key names are X11 keysyms: Return,
        /// Escape, Tab, space, BackSpace, Delete, Left/Right/Up/Down,
        /// F1-F12, Shift_L, Control_L, Alt_L, or a single character.
        #[arg(long)]
        input: Vec<String>,
    },
    /// Generate or inspect a connection code (yq1.…): the one
    /// string a client/operator pastes to connect (server +
    /// TLS fingerprint + token + role hint). The server prints
    /// codes at startup; this is for generating one by hand, or
    /// checking what a code contains (token redacted).
    Code {
        /// Server address, host:port (as clients dial it).
        #[arg(long)]
        server: Option<String>,
        /// Server TLS fingerprint, SHA256:AA:BB:… (the server
        /// logs it at startup). Pinned exactly by whoever uses
        /// the code.
        #[arg(long = "tls-fingerprint", alias = "fingerprint")]
        tls_fingerprint: Option<String>,
        /// Token to embed (at least 32 characters; also from
        /// YUANQI_TOKEN). The code is a password: whoever has
        /// it can connect with this token.
        #[arg(long)]
        token: Option<String>,
        /// Role hint: any (single-token, both roles), client,
        /// or operator (dual-token codes). Default any.
        #[arg(long, default_value = "any")]
        role: String,
        /// Inspect a code instead of generating: prints its
        /// server, role and fingerprint, never its token.
        #[arg(long)]
        decode: Option<String>,
    },
    /// Generate mutual-TLS material: a client CA and client
    /// certificates for --tls-client-ca / --tls-client-cert.
    Cert {
        #[command(subcommand)]
        command: CertCommand,
    },
    /// Internal: desktop capture/input helper process (spawned by
    /// the client so an X11 failure cannot kill the tunnel).
    #[command(hide = true)]
    DesktopHelper,
}

#[derive(Subcommand)]
enum CertCommand {
    /// Generate a self-signed client CA: ca.pem + ca-key.pem in
    /// --out-dir (refuses to overwrite). Give ca.pem to the server
    /// (--tls-client-ca); keep ca-key.pem private, preferably off
    /// the server — it can issue accepted client certificates.
    Ca {
        /// Directory to write ca.pem and ca-key.pem into
        /// (created owner-only when missing).
        #[arg(long = "out-dir", default_value = "mtls")]
        out_dir: PathBuf,
        /// CA common name.
        #[arg(long, default_value = "yuanqi-shenkong client CA")]
        name: String,
        /// Validity in days.
        #[arg(long, default_value_t = 3650)]
        days: u32,
    },
    /// Issue one client certificate from a client CA:
    /// client-cert.pem + client-key.pem in --out-dir (refuses to
    /// overwrite). Issue a separate certificate per
    /// client/operator.
    Client {
        /// Client CA certificate PEM (ca.pem from `cert ca`).
        #[arg(long = "ca-cert")]
        ca_cert: PathBuf,
        /// Client CA private key PEM (ca-key.pem from `cert ca`).
        #[arg(long = "ca-key")]
        ca_key: PathBuf,
        /// Directory to write client-cert.pem and client-key.pem
        /// into (created owner-only when missing).
        #[arg(long = "out-dir", default_value = "mtls-client")]
        out_dir: PathBuf,
        /// Certificate common name, e.g. the machine/operator name.
        #[arg(long)]
        name: String,
        /// Validity in days.
        #[arg(long, default_value_t = 825)]
        days: u32,
    },
}

fn init_logging() {
    use tracing_subscriber::{fmt, EnvFilter};
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .init();
}

fn missing(what: &str) -> anyhow::Error {
    anyhow::anyhow!(
        "missing required option --{} (pass it on the command line or set it in the config file)",
        what
    )
}

/// Environment variable token source, if set (even to an invalid
/// value, so validation can report it instead of silently ignoring).
fn env_token(name: &str) -> Option<String> {
    std::env::var(name).ok()
}

/// Interactive first-use prompt: show server, fingerprint and the
/// reason CA verification did not settle it on stderr, and require
/// typing `yes`. Anything else (including EOF) rejects. Installed
/// only when stdin is a terminal; otherwise no prompt is offered
/// and first use fails with the fingerprint + flag to pass.
fn cli_trust_prompt() -> tls::TrustPrompt {
    tls::trust_prompt(|req| async move {
        let answer = tokio::task::spawn_blocking(move || {
            use std::io::Write;
            let stderr = std::io::stderr();
            let mut err = stderr.lock();
            let _ = writeln!(err);
            let _ = writeln!(
                err,
                "The TLS certificate for {} could not be verified automatically.",
                req.server
            );
            if let Some(reason) = &req.ca_error {
                let _ = writeln!(err, "Reason: {}", reason);
            }
            let _ = writeln!(err, "Server fingerprint: {}", req.fingerprint);
            let _ = writeln!(
                err,
                "Compare it with the fingerprint the server logged at startup. If they match, type yes to trust and pin this server; anything else refuses the connection."
            );
            let _ = write!(err, "Trust this server? Type yes: ");
            let _ = err.flush();
            let mut line = String::new();
            match std::io::stdin().read_line(&mut line) {
                Ok(0) | Err(_) => None,
                Ok(_) => Some(line),
            }
        })
        .await
        .ok()
        .flatten();
        match answer {
            Some(line) if line.trim().eq_ignore_ascii_case("yes") => tls::TrustDecision::Trust,
            _ => tls::TrustDecision::Reject,
        }
    })
}

/// Merge TLS flags (CLI) over config-file values (each `Option`
/// from the relevant section) into library options. CLI wins.
fn client_tls_options(
    args: &TlsClientArgs,
    cfg_fingerprint: Option<&String>,
    cfg_known_hosts: Option<&String>,
    cfg_ca_cert: Option<&String>,
    cfg_server_name: Option<&String>,
    cfg_client_cert: Option<&String>,
    cfg_client_key: Option<&String>,
) -> Result<tls::ClientTlsOptions> {
    let fingerprint = match args.tls_fingerprint.as_ref().or(cfg_fingerprint) {
        Some(text) => Some(
            text.parse::<tls::Fingerprint>()
                .map_err(|e| anyhow::anyhow!("--tls-fingerprint: {}", e))?,
        ),
        None => None,
    };
    Ok(tls::ClientTlsOptions {
        fingerprint,
        known_hosts: args
            .tls_known_hosts
            .clone()
            .or_else(|| cfg_known_hosts.map(PathBuf::from)),
        ca_cert: args
            .tls_ca_cert
            .clone()
            .or_else(|| cfg_ca_cert.map(PathBuf::from)),
        server_name: args
            .tls_server_name
            .clone()
            .or_else(|| cfg_server_name.cloned()),
        prompt: if std::io::stdin().is_terminal() {
            Some(cli_trust_prompt())
        } else {
            None
        },
        client_cert: args
            .tls_client_cert
            .clone()
            .or_else(|| cfg_client_cert.map(PathBuf::from)),
        client_key: args
            .tls_client_key
            .clone()
            .or_else(|| cfg_client_key.map(PathBuf::from)),
    })
}

/// Server + operator token for an operator subcommand.
/// Resolution: CLI flag > YUANQI_OPERATOR_TOKEN > YUANQI_TOKEN >
/// config [operator] operator_token > config [operator] token.
/// `--p2p` flag or `[operator] p2p = true` in the config file.
fn operator_p2p(file_cfg: &Option<FileConfig>, flag: bool) -> bool {
    flag || file_cfg
        .as_ref()
        .and_then(|c| c.operator.as_ref())
        .and_then(|o| o.p2p)
        .unwrap_or(false)
}

/// Resolve a connection code from CLI flag > YUANQI_CODE > config
/// `code =`. Rules, kept deliberately unambiguous:
/// - `--code` (or the env var) combined with an explicit CLI
///   --server / token / --tls-fingerprint is an error: one source
///   of truth, never a silent override. It does override config
///   file fields, like every other CLI flag.
/// - A config-file `code =` combined with config server/token/
///   tls_fingerprint in the same section is an error.
/// - The role hint must allow the role being connected as.
///
/// Returns the decoded code, if any source supplied one.
#[allow(clippy::too_many_arguments)]
fn resolve_code(
    cli_code: Option<String>,
    cfg_code: Option<&String>,
    cli_server: &Option<String>,
    cli_token: &Option<String>,
    cli_fingerprint: &Option<String>,
    cfg_has_fields: bool,
    want_operator: bool,
) -> Result<Option<ConnectionCode>> {
    let (text, from_config) = match cli_code.or_else(|| env_token("YUANQI_CODE")) {
        Some(text) => (text, false),
        None => match cfg_code {
            Some(text) => (text.clone(), true),
            None => return Ok(None),
        },
    };
    if cli_server.is_some() || cli_token.is_some() || cli_fingerprint.is_some() {
        anyhow::bail!(
            "--code already carries the server address, token and TLS fingerprint; \
             do not combine it with --server, --token/--operator-token or --tls-fingerprint"
        );
    }
    if from_config && cfg_has_fields {
        anyhow::bail!(
            "config file sets both code and server/token/tls_fingerprint; \
             keep only the code, or remove it and use the separate fields"
        );
    }
    let code = ConnectionCode::decode(&text).map_err(|e| anyhow::anyhow!("{}", e))?;
    let allowed = if want_operator {
        code.role.allows_operator()
    } else {
        code.role.allows_client()
    };
    if !allowed {
        anyhow::bail!(
            "this is a {} connection code; it cannot be used {} — \
             ask the server operator for the right code",
            code.role.as_str(),
            if want_operator {
                "as an operator"
            } else {
                "as a client"
            }
        );
    }
    Ok(Some(code))
}

fn operator_auth(
    file_cfg: &Option<FileConfig>,
    code: Option<String>,
    server: Option<String>,
    operator_token: Option<String>,
    tls_args: &TlsClientArgs,
) -> Result<(String, String, tls::ClientTlsOptions)> {
    let op = file_cfg.as_ref().and_then(|c| c.operator.as_ref());
    let cfg_has_fields = op
        .map(|o| {
            o.server.is_some()
                || o.operator_token.is_some()
                || o.token.is_some()
                || o.tls_fingerprint.is_some()
        })
        .unwrap_or(false);
    let decoded = resolve_code(
        code,
        op.and_then(|o| o.code.as_ref()),
        &server,
        &operator_token,
        &tls_args.tls_fingerprint,
        cfg_has_fields,
        true,
    )?;
    if let Some(code) = decoded {
        let fingerprint = code.fingerprint.to_string();
        let tls = client_tls_options(
            tls_args,
            Some(&fingerprint),
            op.and_then(|o| o.tls_known_hosts.as_ref()),
            op.and_then(|o| o.tls_ca_cert.as_ref()),
            op.and_then(|o| o.tls_server_name.as_ref()),
            op.and_then(|o| o.tls_client_cert.as_ref()),
            op.and_then(|o| o.tls_client_key.as_ref()),
        )?;
        return Ok((code.server, code.token, tls));
    }
    let server = server
        .or_else(|| op.and_then(|o| o.server.clone()))
        .ok_or_else(|| missing("server"))?;
    let token = operator_token
        .or_else(|| env_token("YUANQI_OPERATOR_TOKEN"))
        .or_else(|| env_token("YUANQI_TOKEN"))
        .or_else(|| op.and_then(|o| o.operator_token.clone()))
        .or_else(|| op.and_then(|o| o.token.clone()))
        .ok_or_else(|| missing("operator-token"))?;
    config::validate_token(&token, "operator token")?;
    let tls = client_tls_options(
        tls_args,
        op.and_then(|o| o.tls_fingerprint.as_ref()),
        op.and_then(|o| o.tls_known_hosts.as_ref()),
        op.and_then(|o| o.tls_ca_cert.as_ref()),
        op.and_then(|o| o.tls_server_name.as_ref()),
        op.and_then(|o| o.tls_client_cert.as_ref()),
        op.and_then(|o| o.tls_client_key.as_ref()),
    )?;
    Ok((server, token, tls))
}

/// Map a remote shell exit code to this process's exit code: pass 0-255
/// through, anything else (e.g. -1 = killed/timed out) becomes 1.
fn shell_exit_code(code: i32) -> i32 {
    if (0..=255).contains(&code) {
        code
    } else {
        1
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    if matches!(cli.command, Command::DesktopHelper) {
        // Helper protocol runs over stdin/stdout; no log setup here.
        return desktop::run_helper();
    }
    init_logging();

    // Load the config file if one was given.
    let file_cfg = match &cli.config {
        Some(path) => Some(FileConfig::load(path)?),
        None => None,
    };

    match cli.command {
        Command::Server {
            listen,
            token,
            operator_token,
            bind,
            allow_privileged_ports,
            tls_cert,
            tls_key,
            tls_cert_dir,
            tls_name,
            tls_client_ca,
            http_port,
            https_port,
            rate_limit_bps,
            tunnel_rate_limit_bps,
            dashboard,
            dashboard_listen,
            dashboard_token,
            public_addr,
            print_code,
            no_print_code,
            no_operator,
            token_file,
            no_auto_token,
        } => {
            let srv = file_cfg.as_ref().and_then(|c| c.server.as_ref());
            let listen = listen
                .or_else(|| srv.and_then(|s| s.listen.clone()))
                .ok_or_else(|| missing("listen"))?;
            let client_tokens = srv.map(|s| s.client_tokens.clone()).unwrap_or_default();
            let client_ports = srv.map(|s| s.client_ports.clone()).unwrap_or_default();
            let token = token
                .or_else(|| env_token("YUANQI_TOKEN"))
                .or_else(|| srv.and_then(|s| s.token.clone()));
            // No token is fine: the server auto-generates and
            // saves one (unless --no-auto-token / auto_token=false,
            // in which case run_server reports the missing token).
            if let Some(token) = &token {
                config::validate_token(token, "server client token")?;
            }
            let operator_token = operator_token
                .or_else(|| env_token("YUANQI_OPERATOR_TOKEN"))
                .or_else(|| srv.and_then(|s| s.operator_token.clone()));
            if let Some(token) = &operator_token {
                config::validate_token(token, "server operator token")?;
            }
            let bind = bind
                .or_else(|| srv.and_then(|s| s.bind.clone()))
                .unwrap_or_else(|| "0.0.0.0".to_string());
            let listen_addr: SocketAddr = config::parse_socket_addr(&listen)?;
            let bind_host: IpAddr = match bind.parse() {
                Ok(ip) => ip,
                Err(_) => (bind.as_str(), 0)
                    .to_socket_addrs()
                    .with_context(|| format!("bad bind address {:?}", bind))?
                    .next()
                    .map(|a| a.ip())
                    .with_context(|| format!("cannot resolve bind address {:?}", bind))?,
            };
            let allow_privileged_ports = allow_privileged_ports
                || srv.and_then(|s| s.allow_privileged_ports).unwrap_or(false);
            let tls_options = tls::ServerTlsOptions {
                cert_path: tls_cert
                    .or_else(|| srv.and_then(|s| s.tls_cert.clone()).map(PathBuf::from)),
                key_path: tls_key
                    .or_else(|| srv.and_then(|s| s.tls_key.clone()).map(PathBuf::from)),
                cert_dir: tls_cert_dir
                    .or_else(|| srv.and_then(|s| s.tls_cert_dir.clone()).map(PathBuf::from)),
                names: if !tls_name.is_empty() {
                    tls_name
                } else {
                    srv.and_then(|s| s.tls_names.clone()).unwrap_or_default()
                },
                client_ca: tls_client_ca
                    .or_else(|| srv.and_then(|s| s.tls_client_ca.clone()).map(PathBuf::from)),
            };
            let dashboard_opts = server::dashboard_from_parts(
                if dashboard {
                    Some(true)
                } else {
                    srv.and_then(|s| s.dashboard)
                },
                dashboard_listen
                    .as_deref()
                    .or_else(|| srv.and_then(|s| s.dashboard_listen.as_deref())),
                dashboard_token
                    .clone()
                    .or_else(|| srv.and_then(|s| s.dashboard_token.clone())),
            )?;
            tracing::info!("元启深空 server starting");
            server::run_server(server::ServerOptions {
                listen: listen_addr,
                client_token: token,
                operator_token,
                bind_host,
                allow_privileged_ports,
                client_tokens,
                client_ports,
                tls: tls_options,
                client_domains: srv.map(|s| s.client_domains.clone()).unwrap_or_default(),
                http_port: http_port.or_else(|| srv.and_then(|s| s.http_port)),
                https_port: https_port.or_else(|| srv.and_then(|s| s.https_port)),
                rate_limit_bps: rate_limit_bps
                    .or_else(|| srv.and_then(|s| s.rate_limit_bps))
                    .unwrap_or(0),
                tunnel_rate_limit_bps: tunnel_rate_limit_bps
                    .or_else(|| srv.and_then(|s| s.tunnel_rate_limit_bps))
                    .unwrap_or(0),
                client_rates: srv.map(|s| s.client_rates.clone()).unwrap_or_default(),
                dashboard: dashboard_opts,
                config_path: cli.config.clone(),
                public_addr: public_addr.or_else(|| srv.and_then(|s| s.public_addr.clone())),
                operator_disabled: no_operator || srv.and_then(|s| s.no_operator).unwrap_or(false),
                token_file: token_file
                    .or_else(|| srv.and_then(|s| s.token_file.clone()).map(PathBuf::from)),
                auto_generate_token: if no_auto_token {
                    false
                } else {
                    srv.and_then(|s| s.auto_token).unwrap_or(true)
                },
                print_connection_code: if no_print_code {
                    false
                } else if print_code {
                    true
                } else {
                    srv.and_then(|s| s.print_code).unwrap_or(true)
                },
            })
            .await
        }
        Command::Client {
            code,
            server,
            token,
            forward,
            udp_forward,
            http_domain,
            https_domain,
            rate_limit_bps,
            name,
            file_root,
            desktop,
            desktop_fps,
            desktop_quality,
            desktop_format,
            enable_shell,
            enable_files,
            clipboard,
            p2p,
            tls: tls_args,
        } => {
            let cli_cfg = file_cfg.as_ref().and_then(|c| c.client.as_ref());
            let cfg_has_fields = cli_cfg
                .map(|c| c.server.is_some() || c.token.is_some() || c.tls_fingerprint.is_some())
                .unwrap_or(false);
            let decoded = resolve_code(
                code,
                cli_cfg.and_then(|c| c.code.as_ref()),
                &server,
                &token,
                &tls_args.tls_fingerprint,
                cfg_has_fields,
                false,
            )?;
            let code_fingerprint = decoded.as_ref().map(|c| c.fingerprint.to_string());
            let (server, token) = match decoded {
                Some(code) => (code.server, code.token),
                None => {
                    let server = server
                        .or_else(|| cli_cfg.and_then(|c| c.server.clone()))
                        .ok_or_else(|| missing("server"))?;
                    let token = token
                        .or_else(|| env_token("YUANQI_TOKEN"))
                        .or_else(|| cli_cfg.and_then(|c| c.token.clone()))
                        .ok_or_else(|| missing("token"))?;
                    (server, token)
                }
            };
            config::validate_token(&token, "client token")?;
            let mut specs = forward;
            if specs.is_empty() {
                if let Some(f) = cli_cfg.and_then(|c| c.forward.clone()) {
                    specs = f;
                }
            }
            let mut forwards = Vec::new();
            let mut seen_remote_ports = HashSet::new();
            for spec in &specs {
                let fwd = Forward::parse(spec)?;
                if !seen_remote_ports.insert(fwd.remote_port) {
                    anyhow::bail!("duplicate remote port {} in forward specs", fwd.remote_port);
                }
                forwards.push(fwd);
            }
            let mut udp_specs = udp_forward;
            if udp_specs.is_empty() {
                if let Some(f) = cli_cfg.and_then(|c| c.udp_forward.clone()) {
                    udp_specs = f;
                }
            }
            let mut udp_forwards = Vec::new();
            for spec in &udp_specs {
                udp_forwards.push(Forward::parse(spec)?);
            }
            let mut http_specs = http_domain;
            if http_specs.is_empty() {
                if let Some(f) = cli_cfg.and_then(|c| c.http_domain.clone()) {
                    http_specs = f;
                }
            }
            let mut https_specs = https_domain;
            if https_specs.is_empty() {
                if let Some(f) = cli_cfg.and_then(|c| c.https_domain.clone()) {
                    https_specs = f;
                }
            }
            let mut domains = Vec::new();
            for spec in &http_specs {
                domains.push(DomainForward::parse(spec, ForwardKind::HttpDomain)?);
            }
            for spec in &https_specs {
                domains.push(DomainForward::parse(spec, ForwardKind::HttpsDomain)?);
            }
            let rate_limit_bps = rate_limit_bps
                .or_else(|| cli_cfg.and_then(|c| c.rate_limit_bps))
                .unwrap_or(0);
            let name = name
                .or_else(|| cli_cfg.and_then(|c| c.name.clone()))
                .unwrap_or_else(|| "client".to_string());
            let file_root = file_root
                .or_else(|| cli_cfg.and_then(|c| c.file_root.clone()))
                .unwrap_or_else(|| ".".to_string());
            let desktop_enabled = desktop || cli_cfg.and_then(|c| c.desktop).unwrap_or(false);
            let desktop_cfg = if desktop_enabled {
                let fps = desktop_fps
                    .or_else(|| cli_cfg.and_then(|c| c.desktop_fps))
                    .unwrap_or(30);
                let quality = desktop_quality
                    .or_else(|| cli_cfg.and_then(|c| c.desktop_quality))
                    .unwrap_or(70);
                let fmt = desktop_format
                    .or_else(|| cli_cfg.and_then(|c| c.desktop_format.clone()))
                    .unwrap_or_else(|| "diff".to_string());
                let format = desktop::DesktopFormat::parse(&fmt).ok_or_else(|| {
                    anyhow::anyhow!("bad --desktop-format {:?}: use diff, jpeg or png", fmt)
                })?;
                Some(desktop::DesktopConfig::new(fps, quality, format))
            } else {
                None
            };
            if name.is_empty() || name.chars().count() > 128 || name.chars().any(|c| c.is_control())
            {
                anyhow::bail!("client name must be 1-128 characters without control characters");
            }
            let enable_shell =
                enable_shell || cli_cfg.and_then(|c| c.enable_shell).unwrap_or(false);
            let enable_files =
                enable_files || cli_cfg.and_then(|c| c.enable_files).unwrap_or(false);
            let clipboard_sync = clipboard || cli_cfg.and_then(|c| c.clipboard).unwrap_or(false);
            let p2p = p2p || cli_cfg.and_then(|c| c.p2p).unwrap_or(false);
            let tls_options = client_tls_options(
                &tls_args,
                code_fingerprint
                    .as_ref()
                    .or_else(|| cli_cfg.and_then(|c| c.tls_fingerprint.as_ref())),
                cli_cfg.and_then(|c| c.tls_known_hosts.as_ref()),
                cli_cfg.and_then(|c| c.tls_ca_cert.as_ref()),
                cli_cfg.and_then(|c| c.tls_server_name.as_ref()),
                cli_cfg.and_then(|c| c.tls_client_cert.as_ref()),
                cli_cfg.and_then(|c| c.tls_client_key.as_ref()),
            )?;
            tracing::info!("元启深空 client starting");
            client::run_client(client::ClientOptions {
                server,
                token,
                forwards,
                udp_forwards,
                domains,
                rate_limit_bps,
                config_path: cli.config.clone(),
                name,
                file_root: PathBuf::from(file_root),
                desktop: desktop_cfg,
                enable_shell,
                enable_files,
                clipboard_sync,
                p2p,
                clipboard_backend: None,
                stats: None,
                tls: tls_options,
            })
            .await
        }
        Command::Shell {
            code,
            server,
            operator_token,
            tls: tls_args,
            p2p,
            client,
            shell,
            timeout,
            command,
        } => {
            let (server, token, tls_options) =
                operator_auth(&file_cfg, code, server, operator_token, &tls_args)?;
            let p2p = operator_p2p(&file_cfg, p2p);
            let code = operator::run_shell_cmd(
                &server,
                &token,
                &tls_options,
                &client,
                &shell,
                timeout,
                &command,
                p2p,
            )
            .await?;
            std::process::exit(shell_exit_code(code));
        }
        Command::Clients {
            code,
            server,
            operator_token,
            tls: tls_args,
        } => {
            let (server, token, tls_options) =
                operator_auth(&file_cfg, code, server, operator_token, &tls_args)?;
            operator::run_list_clients(&server, &token, &tls_options).await
        }
        Command::Ls {
            code,
            server,
            operator_token,
            tls: tls_args,
            p2p,
            client,
            path,
        } => {
            let (server, token, tls_options) =
                operator_auth(&file_cfg, code, server, operator_token, &tls_args)?;
            let path = path.as_deref().unwrap_or(".");
            operator::run_ls(
                &server,
                &token,
                &tls_options,
                &client,
                path,
                operator_p2p(&file_cfg, p2p),
            )
            .await
        }
        Command::Download {
            code,
            server,
            operator_token,
            tls: tls_args,
            p2p,
            client,
            remote,
            local,
        } => {
            let (server, token, tls_options) =
                operator_auth(&file_cfg, code, server, operator_token, &tls_args)?;
            operator::run_download(
                &server,
                &token,
                &tls_options,
                &client,
                &remote,
                local.as_deref(),
                operator_p2p(&file_cfg, p2p),
            )
            .await
        }
        Command::Upload {
            code,
            server,
            operator_token,
            tls: tls_args,
            p2p,
            client,
            local,
            remote,
        } => {
            let (server, token, tls_options) =
                operator_auth(&file_cfg, code, server, operator_token, &tls_args)?;
            operator::run_upload(
                &server,
                &token,
                &tls_options,
                &client,
                &local,
                remote.as_deref(),
                operator_p2p(&file_cfg, p2p),
            )
            .await
        }
        Command::Desktop {
            code,
            server,
            operator_token,
            tls: tls_args,
            p2p,
            client,
            fps,
            quality,
            format,
            frames,
            duration,
            out_dir,
            monitor,
            list_monitors,
            input,
        } => {
            let (server, token, tls_options) =
                operator_auth(&file_cfg, code, server, operator_token, &tls_args)?;
            let format = desktop::DesktopFormat::parse(&format).ok_or_else(|| {
                anyhow::anyhow!("bad --format {:?}: use diff, jpeg or png", format)
            })?;
            let monitor = desktop::MonitorSelection::parse(&monitor).ok_or_else(|| {
                anyhow::anyhow!(
                    "bad --monitor {:?}: use all or a display index (see --list-monitors)",
                    monitor
                )
            })?;
            let saved = operator::run_desktop(
                &server,
                &token,
                &tls_options,
                &client,
                fps,
                quality,
                format,
                frames,
                duration,
                &out_dir,
                &input,
                monitor,
                list_monitors,
                operator_p2p(&file_cfg, p2p),
            )
            .await?;
            println!("saved {} frame(s)", saved);
            Ok(())
        }
        Command::Code {
            server,
            tls_fingerprint,
            token,
            role,
            decode,
        } => {
            if let Some(text) = decode {
                let code = ConnectionCode::decode(&text).map_err(|e| anyhow::anyhow!("{}", e))?;
                println!("server: {}", code.server);
                println!("role: {}", code.role.as_str());
                println!("tls fingerprint: {}", code.fingerprint);
                println!("token: <redacted, present>");
                return Ok(());
            }
            let server = server.ok_or_else(|| missing("server"))?;
            let fingerprint_text = tls_fingerprint.ok_or_else(|| missing("tls-fingerprint"))?;
            let fingerprint = fingerprint_text
                .parse::<tls::Fingerprint>()
                .map_err(|e| anyhow::anyhow!("--tls-fingerprint: {}", e))?;
            let token = token
                .or_else(|| env_token("YUANQI_TOKEN"))
                .ok_or_else(|| missing("token"))?;
            let role = CodeRole::parse(&role).ok_or_else(|| {
                anyhow::anyhow!("bad --role {:?}: use any, client or operator", role)
            })?;
            let code = ConnectionCode::new(&server, fingerprint, &token, role)
                .map_err(|e| anyhow::anyhow!("{}", e))?;
            // The code contains the token: stdout is the point of
            // this subcommand, but say what it is on stderr.
            eprintln!("connection code (contains the token — treat it like a password):");
            println!("{}", code.encode());
            Ok(())
        }
        Command::Cert { command } => match command {
            CertCommand::Ca {
                out_dir,
                name,
                days,
            } => {
                let ca = tls::generate_client_ca(&out_dir, &name, days)?;
                println!("client CA certificate: {}", ca.cert_path.display());
                println!(
                    "client CA private key: {} (keep private, chmod 600)",
                    ca.key_path.display()
                );
                println!("client CA fingerprint: {}", ca.fingerprint);
                println!();
                println!("Next steps:");
                println!(
                    "  server:  yuanqi-shenkong server ... --tls-client-ca {}",
                    ca.cert_path.display()
                );
                println!(
                    "  issue:   yuanqi-shenkong cert client --ca-cert {} --ca-key {} --name NAME --out-dir DIR",
                    ca.cert_path.display(),
                    ca.key_path.display()
                );
                Ok(())
            }
            CertCommand::Client {
                ca_cert,
                ca_key,
                out_dir,
                name,
                days,
            } => {
                let issued =
                    tls::issue_client_certificate(&ca_cert, &ca_key, &out_dir, &name, days)?;
                println!("client certificate: {}", issued.cert_path.display());
                println!(
                    "client private key: {} (keep private, chmod 600)",
                    issued.key_path.display()
                );
                println!("client certificate fingerprint: {}", issued.fingerprint);
                println!();
                println!("Use it on a client or operator command:");
                println!(
                    "  --tls-client-cert {} --tls-client-key {}",
                    issued.cert_path.display(),
                    issued.key_path.display()
                );
                Ok(())
            }
        },
        Command::DesktopHelper => desktop::run_helper(),
    }
}
