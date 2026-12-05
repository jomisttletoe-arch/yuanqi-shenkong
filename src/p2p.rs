//! P2P direct link between an operator and a tunnel client
//! (opt-in on both ends, default off everywhere).
//!
//! The server stays the signalling coordinator: over the existing
//! authenticated TLS control channels it hands both ends a
//! one-time session id + punch token, each other's UDP candidates
//! and ephemeral X25519 public keys (see `protocol.rs` frame range
//! 0x60-0x6F). Both ends then punch UDP holes towards each other's
//! candidates at the same time. If a path opens, the operator and
//! the client talk directly; the server only sees signalling. If
//! punching fails or times out (symmetric NAT is the usual cause),
//! nothing was ever sent direct and the caller falls back to the
//! server relay exactly as before.
//!
//! Security is not downgraded for the direct path:
//!
//! - Keys come from an ephemeral X25519 agreement whose public
//!   keys travelled over the two authenticated TLS control
//!   channels, bound to the server-issued one-time token and
//!   session id through HKDF. A third party on the path has
//!   neither the token nor a private key, so it can neither read
//!   nor forge packets; the server itself cannot decrypt the
//!   direct traffic either (it never sees a private key).
//! - Every packet is AES-256-GCM sealed with a per-direction key
//!   and a nonce built from a derived prefix plus a monotonic
//!   packet sequence; the header is additional authenticated
//!   data. There is no plaintext mode and no fallback to one:
//!   a packet that does not verify is dropped, full stop.
//! - The token/session pair is single-use: the client refuses a
//!   second offer with a session id it has already seen, the
//!   server forgets the pending session once the answer is
//!   forwarded (or after a short TTL), and inside a link a
//!   replay window rejects old packet sequences.
//!
//! Transport: a small reliable ordered byte stream over the
//! punched UDP path (cumulative ACK + 32-bit SACK bitmap,
//! retransmission timer with RTT estimation, bounded send and
//! reorder windows), presented as `AsyncRead + AsyncWrite` so the
//! existing frame sink/reader machinery runs over it unchanged.
//! Keepalive pings hold the NAT mapping open; silence past the
//! dead timeout closes the link, and the caller falls back to the
//! relay for new work (see `session.rs` / `client.rs` for the
//! exact in-flight semantics).
//!
//! Candidates: the server-observed address (learned from a small
//! UDP reflector the server runs on its control port), the LAN
//! address of the route towards the server, and loopback (same
//! machine). IPv4 only in this version; two ends that can only
//! reach each other over IPv6 fall back to the relay.

use anyhow::{Context, Result};
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use ring::agreement::{agree_ephemeral, EphemeralPrivateKey, UnparsedPublicKey, X25519};
use ring::hkdf::{Salt, HKDF_SHA256};
use ring::rand::{SecureRandom, SystemRandom};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, watch};

/// Signalling TTL the server gives a pending punch session. The
/// answer must come back inside it; the punch itself is bounded
/// by [`PUNCH_TIMEOUT`] on each end.
pub const SIGNAL_TTL_SECS: u32 = 30;
/// How long both ends keep punching before giving up to relay.
pub const PUNCH_TIMEOUT: Duration = Duration::from_secs(8);
/// Most candidates one end may announce (signalling cap).
pub const MAX_CANDIDATES: usize = 8;

const MAGIC: [u8; 2] = *b"YQ";
const VERSION: u8 = 1;
const HEADER_LEN: usize = 44;
const TAG_LEN: usize = 16;
/// Stream bytes per data packet. Sized to stay under common
/// path MTUs once IP/UDP/header/tag overhead is added.
const MAX_PAYLOAD: usize = 1100;
const MAX_PACKET: usize = HEADER_LEN + MAX_PAYLOAD + TAG_LEN;
/// Unacked data packets allowed in flight.
const SEND_WINDOW: usize = 128;
/// Out-of-order data packets buffered at the receiver.
const RECV_WINDOW: usize = 256;
const READ_QUEUE_CAP: usize = 512;
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(5);
const DEAD_TIMEOUT: Duration = Duration::from_secs(15);
/// Hard deadline after a local `close()`: the link task ends
/// within this bound even if the peer never acks our FIN and
/// never sends its own. Without it a close could linger until
/// the 15 s dead timeout (or longer while the peer keeps
/// pinging), holding the socket and task.
const CLOSE_DEADLINE: Duration = Duration::from_secs(2);
const HELLO_INTERVAL: Duration = Duration::from_millis(100);

const PKT_HELLO: u8 = 1;
const PKT_HELLO_ACK: u8 = 2;
const PKT_DATA: u8 = 3;
const PKT_ACK: u8 = 4;
const PKT_FIN: u8 = 5;
const PKT_PING: u8 = 6;

/// Which side of a direct link this end is. The operator always
/// initiates (it asked for the link); the client responds. The
/// role picks the key/nonce direction, so both ends must agree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Operator,
    Client,
}

impl Role {
    fn as_u8(self) -> u8 {
        match self {
            Role::Operator => 1,
            Role::Client => 2,
        }
    }
}

/// Fill `buf` from the OS CSPRNG (ring). Used for session ids and
/// punch tokens; never for anything logged or persisted.
pub fn random_bytes(buf: &mut [u8]) -> Result<()> {
    SystemRandom::new()
        .fill(buf)
        .map_err(|_| anyhow::anyhow!("system RNG unavailable"))
}

/// One ephemeral X25519 key pair for a single punch session. The
/// private half never leaves this process and is dropped with the
/// session; a fresh pair is generated per attempt.
pub struct EphemeralKey {
    private: EphemeralPrivateKey,
    public: [u8; 32],
}

impl EphemeralKey {
    pub fn generate() -> Result<EphemeralKey> {
        let rng = SystemRandom::new();
        let private = EphemeralPrivateKey::generate(&X25519, &rng)
            .map_err(|_| anyhow::anyhow!("X25519 key generation failed"))?;
        let public = private
            .compute_public_key()
            .map_err(|_| anyhow::anyhow!("X25519 public key failed"))?;
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(public.as_ref());
        Ok(EphemeralKey {
            private,
            public: bytes,
        })
    }

    pub fn public_key(&self) -> [u8; 32] {
        self.public
    }

    /// Agree with the peer's ephemeral public key and derive the
    /// per-direction packet keys, bound to the one-time token and
    /// session id so a key from one session is useless in another
    /// even if an ephemeral key were ever reused.
    pub fn derive(
        self,
        peer_public: &[u8; 32],
        token: &[u8; 32],
        session_id: &[u8; 16],
        role: Role,
    ) -> Result<LinkKeys> {
        let peer = UnparsedPublicKey::new(&X25519, peer_public.as_slice());
        let shared = agree_ephemeral(self.private, &peer, |secret| {
            let mut out = [0u8; 32];
            if secret.len() == 32 && secret.iter().any(|b| *b != 0) {
                out.copy_from_slice(secret);
                Some(out)
            } else {
                // All-zero output means a small-order peer key:
                // refuse rather than derive predictable keys.
                None
            }
        })
        .map_err(|_| anyhow::anyhow!("X25519 agreement failed"))?
        .ok_or_else(|| anyhow::anyhow!("peer sent a small-order X25519 key"))?;
        Ok(LinkKeys::from_shared(&shared, token, session_id, role))
    }
}

/// Per-direction AEAD keys + nonce prefixes for one link.
pub struct LinkKeys {
    send_key: LessSafeKey,
    recv_key: LessSafeKey,
    send_nonce_prefix: [u8; 4],
    recv_nonce_prefix: [u8; 4],
}

fn hkdf_expand(salt: &[u8], ikm: &[u8], info: &[u8], out: &mut [u8]) {
    let prk = Salt::new(HKDF_SHA256, salt).extract(ikm);
    let info = [info];
    let okm = prk.expand(&info, HkdfLen(out.len())).expect("hkdf expand");
    okm.fill(out).expect("hkdf fill");
}

struct HkdfLen(usize);
impl ring::hkdf::KeyType for HkdfLen {
    fn len(&self) -> usize {
        self.0
    }
}

impl LinkKeys {
    fn from_shared(
        shared: &[u8; 32],
        token: &[u8; 32],
        session_id: &[u8; 16],
        role: Role,
    ) -> LinkKeys {
        let mut salt = Vec::with_capacity(48);
        salt.extend_from_slice(token);
        salt.extend_from_slice(session_id);
        let mut op_key = [0u8; 32];
        let mut cli_key = [0u8; 32];
        let mut op_nonce = [0u8; 4];
        let mut cli_nonce = [0u8; 4];
        hkdf_expand(
            &salt,
            shared,
            b"yuanqi-p2p/1 operator->client key",
            &mut op_key,
        );
        hkdf_expand(
            &salt,
            shared,
            b"yuanqi-p2p/1 client->operator key",
            &mut cli_key,
        );
        hkdf_expand(
            &salt,
            shared,
            b"yuanqi-p2p/1 operator->client nonce",
            &mut op_nonce,
        );
        hkdf_expand(
            &salt,
            shared,
            b"yuanqi-p2p/1 client->operator nonce",
            &mut cli_nonce,
        );
        let make = |k: &[u8; 32]| {
            LessSafeKey::new(UnboundKey::new(&AES_256_GCM, k).expect("aes-256-gcm key"))
        };
        match role {
            Role::Operator => LinkKeys {
                send_key: make(&op_key),
                recv_key: make(&cli_key),
                send_nonce_prefix: op_nonce,
                recv_nonce_prefix: cli_nonce,
            },
            Role::Client => LinkKeys {
                send_key: make(&cli_key),
                recv_key: make(&op_key),
                send_nonce_prefix: cli_nonce,
                recv_nonce_prefix: op_nonce,
            },
        }
    }

    fn nonce(prefix: &[u8; 4], pkt_seq: u64) -> Nonce {
        let mut n = [0u8; 12];
        n[..4].copy_from_slice(prefix);
        n[4..].copy_from_slice(&pkt_seq.to_be_bytes());
        Nonce::assume_unique_for_key(n)
    }

    fn seal(&self, header: &[u8; HEADER_LEN], pkt_seq: u64, plaintext: &[u8]) -> Vec<u8> {
        let mut sealed = plaintext.to_vec();
        self.send_key
            .seal_in_place_append_tag(
                Self::nonce(&self.send_nonce_prefix, pkt_seq),
                Aad::from(&header[..]),
                &mut sealed,
            )
            .expect("seal");
        let mut buf = Vec::with_capacity(HEADER_LEN + sealed.len());
        buf.extend_from_slice(header);
        buf.extend_from_slice(&sealed);
        buf
    }

    fn open<'a>(
        &self,
        header: &[u8; HEADER_LEN],
        pkt_seq: u64,
        ciphertext: &'a mut [u8],
    ) -> Option<&'a [u8]> {
        self.recv_key
            .open_in_place(
                Self::nonce(&self.recv_nonce_prefix, pkt_seq),
                Aad::from(&header[..]),
                ciphertext,
            )
            .ok()
            .map(|plain| &*plain)
    }
}

#[derive(Clone, Copy)]
struct Header {
    ty: u8,
    session_id: [u8; 16],
    pkt_seq: u64,
    data_seq: u32,
    ack: u32,
    ack_bits: u32,
    window: u16,
}

impl Header {
    fn encode(&self) -> [u8; HEADER_LEN] {
        let mut h = [0u8; HEADER_LEN];
        h[0..2].copy_from_slice(&MAGIC);
        h[2] = VERSION;
        h[3] = self.ty;
        h[4..20].copy_from_slice(&self.session_id);
        h[20..28].copy_from_slice(&self.pkt_seq.to_be_bytes());
        h[28..32].copy_from_slice(&self.data_seq.to_be_bytes());
        h[32..36].copy_from_slice(&self.ack.to_be_bytes());
        h[36..40].copy_from_slice(&self.ack_bits.to_be_bytes());
        h[40..42].copy_from_slice(&self.window.to_be_bytes());
        h
    }

    fn decode(bytes: &[u8]) -> Option<Header> {
        if bytes.len() < HEADER_LEN + TAG_LEN || bytes[0..2] != MAGIC || bytes[2] != VERSION {
            return None;
        }
        let mut session_id = [0u8; 16];
        session_id.copy_from_slice(&bytes[4..20]);
        Some(Header {
            ty: bytes[3],
            session_id,
            pkt_seq: u64::from_be_bytes(bytes[20..28].try_into().ok()?),
            data_seq: u32::from_be_bytes(bytes[28..32].try_into().ok()?),
            ack: u32::from_be_bytes(bytes[32..36].try_into().ok()?),
            ack_bits: u32::from_be_bytes(bytes[36..40].try_into().ok()?),
            window: u16::from_be_bytes(bytes[40..42].try_into().ok()?),
        })
    }
}

/// Replay window over packet sequences: highest seen plus a
/// 128-bit bitmap behind it. Anything older is a replay (or too
/// reordered to trust) and is dropped.
struct ReplayWindow {
    highest: Option<u64>,
    bits: u128,
}

impl ReplayWindow {
    fn new() -> ReplayWindow {
        ReplayWindow {
            highest: None,
            bits: 0,
        }
    }

    /// True when `seq` is fresh (and records it).
    fn check_and_record(&mut self, seq: u64) -> bool {
        match self.highest {
            None => {
                self.highest = Some(seq);
                self.bits = 1;
                true
            }
            Some(high) if seq > high => {
                let shift = seq - high;
                self.bits = if shift >= 128 {
                    1
                } else {
                    (self.bits << shift) | 1
                };
                self.highest = Some(seq);
                true
            }
            Some(high) => {
                let back = high - seq;
                if back >= 128 {
                    return false;
                }
                let mask = 1u128 << back;
                if self.bits & mask != 0 {
                    false
                } else {
                    self.bits |= mask;
                    true
                }
            }
        }
    }
}

/// Parse and validate a candidate list from signalling. Only
/// concrete unicast socket addresses with a real port survive;
/// anything else is dropped, never dialled.
pub fn parse_candidates(raw: &[String]) -> Vec<SocketAddr> {
    let mut out: Vec<SocketAddr> = Vec::new();
    for s in raw.iter().take(MAX_CANDIDATES * 2) {
        if let Ok(addr) = s.parse::<SocketAddr>() {
            if addr.port() != 0
                && !addr.ip().is_unspecified()
                && !addr.ip().is_multicast()
                && !out.contains(&addr)
            {
                out.push(addr);
            }
        }
        if out.len() >= MAX_CANDIDATES {
            break;
        }
    }
    out
}

pub fn format_candidates(addrs: &[SocketAddr]) -> Vec<String> {
    addrs.iter().map(|a| a.to_string()).collect()
}

/// Add the server-observed form of each candidate (observed IP,
/// candidate port): when the NAT preserves the port this is the
/// reachable address even if the reflector probe was blocked.
pub fn with_observed(candidates: &[SocketAddr], observed_ip: IpAddr) -> Vec<SocketAddr> {
    let mut out = candidates.to_vec();
    for c in candidates {
        let guess = SocketAddr::new(observed_ip, c.port());
        if !out.contains(&guess) && out.len() < MAX_CANDIDATES {
            out.push(guess);
        }
    }
    out
}

/// Bind a UDP socket that may share its local port with sibling
/// sockets (one connected socket per candidate, all announcing
/// the same local port). Reuse-port on Unix, reuse-address
/// elsewhere; connected sockets demultiplex by peer address.
pub fn bind_reuse_udp(port: u16) -> Result<UdpSocket> {
    bind_reuse_udp_addr(SocketAddr::from(([0, 0, 0, 0], port)))
}

/// Like [`bind_reuse_udp`], on a specific local address (the
/// server reflector binds its listen address).
pub fn bind_reuse_udp_addr(addr: SocketAddr) -> Result<UdpSocket> {
    let domain = if addr.is_ipv6() {
        socket2::Domain::IPV6
    } else {
        socket2::Domain::IPV4
    };
    let socket = socket2::Socket::new(domain, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))
        .context("p2p udp socket")?;
    socket.set_reuse_address(true).context("p2p udp reuse")?;
    #[cfg(unix)]
    socket.set_reuse_port(true).context("p2p udp reuse port")?;
    socket.bind(&addr.into()).context("p2p udp bind")?;
    socket
        .set_nonblocking(true)
        .context("p2p udp nonblocking")?;
    UdpSocket::from_std(socket.into()).context("p2p udp tokio")
}

/// Reserve a local UDP port and gather candidates for it:
/// server-reflexive (via the server's UDP reflector on its
/// control port, best effort), LAN (route towards the server),
/// loopback. The reflexive probe already creates the NAT
/// mapping it reports, from the same local port the punch will
/// use, so cone-NAT mappings line up.
pub async fn gather_candidates(server: Option<SocketAddr>) -> Result<(u16, Vec<SocketAddr>)> {
    let probe = bind_reuse_udp(0)?;
    let port = probe.local_addr()?.port();
    drop(probe);
    let mut candidates: Vec<SocketAddr> = Vec::new();
    if let Some(server_addr) = server {
        if server_addr.is_ipv4() {
            if let Ok(Ok(Some(srflx))) = tokio::time::timeout(
                Duration::from_millis(900),
                query_reflector(port, server_addr),
            )
            .await
            {
                candidates.push(srflx);
            }
            // LAN address: a connected UDP socket reveals the
            // source address the OS would use towards the server
            // without sending anything.
            if let Ok(probe) = std::net::UdpSocket::bind(("0.0.0.0", 0)) {
                if probe.connect(server_addr).is_ok() {
                    if let Ok(local) = probe.local_addr() {
                        let lan = SocketAddr::new(local.ip(), port);
                        if !candidates.contains(&lan) {
                            candidates.push(lan);
                        }
                    }
                }
            }
        }
    }
    let loopback = SocketAddr::from(([127, 0, 0, 1], port));
    if !candidates.contains(&loopback) {
        candidates.push(loopback);
    }
    candidates.truncate(MAX_CANDIDATES);
    Ok((port, candidates))
}

const REFLECT_PROBE_MAGIC: &[u8; 4] = b"YQSR";
const REFLECT_REPLY_MAGIC: &[u8; 4] = b"YQSA";
const REFLECT_PACKET_LEN: usize = 64;

/// Ask the server's UDP reflector what address it sees us from.
/// The reply echoes our nonce and carries the observed address
/// as text; the packet is padded to the probe's size so the
/// reflector can never amplify.
async fn query_reflector(local_port: u16, server: SocketAddr) -> Result<Option<SocketAddr>> {
    let socket = bind_reuse_udp(local_port)?;
    socket.connect(server).await?;
    let mut nonce = [0u8; 16];
    random_bytes(&mut nonce)?;
    let mut probe = vec![0u8; REFLECT_PACKET_LEN];
    probe[0..4].copy_from_slice(REFLECT_PROBE_MAGIC);
    probe[4..20].copy_from_slice(&nonce);
    socket.send(&probe).await?;
    let mut buf = [0u8; 256];
    loop {
        let n = socket.recv(&mut buf).await?;
        if n < 20 || &buf[0..4] != REFLECT_REPLY_MAGIC || buf[4..20] != nonce {
            continue;
        }
        let text = std::str::from_utf8(&buf[20..n]).unwrap_or("");
        let addr: Option<SocketAddr> = text.trim_end_matches('\0').parse().ok();
        return Ok(addr.filter(|a| a.port() != 0));
    }
}

/// Server side of the reflector: answer probes on the control
/// port's UDP twin with the observed source address. Replies are
/// never larger than probes and are rate-limited per source IP,
/// so this is not an amplification vector. Runs until the
/// socket errors; the caller logs and carries on without it
/// (candidates then rely on the observed-IP guess).
pub async fn run_reflector(socket: UdpSocket) {
    let local_port = socket.local_addr().map(|a| a.port()).unwrap_or(0);
    let mut buf = [0u8; 512];
    let mut buckets: HashMap<IpAddr, (Instant, u32)> = HashMap::new();
    loop {
        let (n, from) = match socket.recv_from(&mut buf).await {
            Ok(v) => v,
            Err(_) => return,
        };
        if n < REFLECT_PACKET_LEN || &buf[0..4] != REFLECT_PROBE_MAGIC {
            continue;
        }
        let now = Instant::now();
        if buckets.len() > 4096 {
            buckets.retain(|_, (t, _)| now.duration_since(*t) < Duration::from_secs(60));
        }
        let entry = buckets.entry(from.ip()).or_insert((now, 0));
        if now.duration_since(entry.0) >= Duration::from_secs(60) {
            *entry = (now, 0);
        }
        entry.1 += 1;
        if entry.1 > 30 {
            continue;
        }
        let mut reply = vec![0u8; REFLECT_PACKET_LEN];
        reply[0..4].copy_from_slice(REFLECT_REPLY_MAGIC);
        reply[4..20].copy_from_slice(&buf[4..20]);
        let text = from.to_string();
        let take = text.len().min(REFLECT_PACKET_LEN - 20);
        reply[20..20 + take].copy_from_slice(&text.as_bytes()[..take]);
        // Reply from a connected socket sharing the reflector
        // port, so the source address matches what was probed.
        if let Ok(reply_socket) = bind_reuse_udp(local_port) {
            if reply_socket.connect(from).await.is_ok() {
                let _ = reply_socket.send(&reply).await;
            }
        }
    }
}

/// Single-use guard for punch session ids on the answering end:
/// an offer whose session id was already seen (replayed
/// signalling, or a second operator racing the same session) is
/// refused. Entries expire with the signalling TTL plus slack.
pub struct SeenSessions {
    seen: HashMap<[u8; 16], Instant>,
}

impl Default for SeenSessions {
    fn default() -> Self {
        Self::new()
    }
}

impl SeenSessions {
    pub fn new() -> SeenSessions {
        SeenSessions {
            seen: HashMap::new(),
        }
    }

    /// True the first time a session id is presented.
    pub fn check_and_record(&mut self, session_id: &[u8; 16]) -> bool {
        let now = Instant::now();
        self.seen.retain(|_, t| {
            now.duration_since(*t) < Duration::from_secs(SIGNAL_TTL_SECS as u64 * 4)
        });
        if self.seen.contains_key(session_id) {
            return false;
        }
        if self.seen.len() >= 1024 {
            return false;
        }
        self.seen.insert(*session_id, now);
        true
    }
}

/// A live direct link: the byte stream plus the facts the UI and
/// logs report (peer address actually reached, close signal).
pub struct P2pLink {
    pub stream: P2pStream,
    pub peer: SocketAddr,
    /// Flips to `true` when the link task ends (dead timeout,
    /// peer FIN fully acked, or local close).
    pub closed: watch::Receiver<bool>,
    close_flag: Arc<AtomicBool>,
}

/// Cloneable close handle for a link whose stream was split.
#[derive(Clone)]
pub struct P2pCloseHandle {
    close_flag: Arc<AtomicBool>,
}

impl P2pCloseHandle {
    pub fn close(&self) {
        self.close_flag.store(true, Ordering::SeqCst);
    }
}

impl P2pLink {
    /// Ask the link task to wind down (sends FIN, then closes).
    /// Hard bound: the task ends within `CLOSE_DEADLINE` of
    /// noticing the close, even if the peer never acks.
    pub fn close(&self) {
        self.close_flag.store(true, Ordering::SeqCst);
    }

    pub fn close_handle(&self) -> P2pCloseHandle {
        P2pCloseHandle {
            close_flag: self.close_flag.clone(),
        }
    }
}

/// Punch towards `candidates` from `local_port` (the port the
/// candidates were gathered for) and, once a verified packet
/// path exists, start the reliable-stream task. Both ends call
/// this with their role; the operator's Hello and the client's
/// HelloAck cross in flight, opening both NAT mappings.
///
/// One connected socket per candidate, all sharing the local
/// port: each sends from the announced port, and the kernel
/// demultiplexes replies by peer address. The winning socket
/// becomes the link socket.
///
/// Fails (caller falls back to relay) on timeout, on an empty
/// candidate list, or when no candidate answers with a packet
/// that verifies under the session keys — an impostor without
/// the token/private key can never satisfy this.
pub async fn establish(
    local_port: u16,
    candidates: Vec<SocketAddr>,
    keys: LinkKeys,
    session_id: [u8; 16],
    role: Role,
    timeout: Duration,
) -> Result<P2pLink> {
    if candidates.is_empty() {
        anyhow::bail!("no p2p candidates to punch towards");
    }
    // One socket per candidate, fault-tolerant per candidate:
    // a candidate this host cannot even dial (an IPv6 candidate
    // on an IPv4-only socket, a family the OS rejects, a bind
    // race) is skipped, never fatal to the remaining
    // candidates. Only when every candidate fails does the
    // punch give up to relay.
    let mut sockets: Vec<Arc<UdpSocket>> = Vec::new();
    let mut dialled: Vec<SocketAddr> = Vec::new();
    let mut last_err: Option<anyhow::Error> = None;
    for cand in &candidates {
        let attempt = async {
            let socket = bind_reuse_udp(local_port)?;
            socket.connect(cand).await.context("p2p udp connect")?;
            Ok::<_, anyhow::Error>(socket)
        }
        .await;
        match attempt {
            Ok(socket) => {
                sockets.push(Arc::new(socket));
                dialled.push(*cand);
            }
            Err(e) => {
                tracing::info!("p2p candidate {} unusable: {}; skipping", cand, e);
                last_err = Some(e);
            }
        }
    }
    if sockets.is_empty() {
        return Err(last_err
            .unwrap_or_else(|| anyhow::anyhow!("no usable p2p candidates"))
            .context("all p2p candidates unusable"));
    }
    let candidates = dialled;
    // Forward inbound packets from every candidate socket into
    // one channel for the punch loop.
    let (in_tx, mut in_rx) = mpsc::channel::<(usize, Vec<u8>)>(64);
    let mut forwarders = Vec::new();
    for (idx, socket) in sockets.iter().enumerate() {
        let socket = socket.clone();
        let in_tx = in_tx.clone();
        forwarders.push(tokio::spawn(async move {
            let mut buf = vec![0u8; MAX_PACKET];
            loop {
                match socket.recv(&mut buf).await {
                    Ok(n) => {
                        if in_tx.send((idx, buf[..n].to_vec())).await.is_err() {
                            break;
                        }
                    }
                    Err(_) => {
                        // A connected UDP socket surfaces ICMP
                        // port-unreachable as a recv error when
                        // the peer has not bound its punch
                        // sockets yet (or a candidate is stale).
                        // That is transient during punching:
                        // keep listening until the deadline.
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                }
            }
        }));
    }
    drop(in_tx);
    let mut state = LinkState::new(keys, session_id, role);
    let deadline = Instant::now() + timeout;
    let mut last_hello = Instant::now() - HELLO_INTERVAL;
    // Punch phase: Hello (operator) / HelloAck (client) to every
    // candidate until a verified packet comes back. The client
    // answers a Hello with HelloAck and considers the path open
    // once the operator confirms with any other verified packet;
    // that confirmation also counts when no Hello itself got
    // through before the operator stopped sending them (its link
    // ACK proves it received our HelloAck). The operator considers
    // the path open on the HelloAck itself.
    let winner: usize = loop {
        if Instant::now() >= deadline {
            for f in forwarders {
                f.abort();
            }
            anyhow::bail!("p2p punch timed out after {:?}", timeout);
        }
        if last_hello.elapsed() >= HELLO_INTERVAL {
            last_hello = Instant::now();
            let ty = match role {
                Role::Operator => PKT_HELLO,
                Role::Client => PKT_HELLO_ACK,
            };
            let packet = state.build_packet(ty, 0, &[role.as_u8()]);
            for socket in &sockets {
                let _ = socket.send(&packet).await;
            }
        }
        let wait = HELLO_INTERVAL.min(deadline.saturating_duration_since(Instant::now()));
        match tokio::time::timeout(wait, in_rx.recv()).await {
            Ok(Some((idx, mut packet))) => {
                let Some((header, plain)) = state.verify(&mut packet) else {
                    continue;
                };
                match (role, header.ty) {
                    (Role::Operator, PKT_HELLO_ACK) => break idx,
                    (Role::Client, PKT_HELLO) => {
                        // Answer at once, then keep answering on
                        // the hello tick until the operator
                        // confirms (any other verified packet).
                        let packet = state.build_packet(PKT_HELLO_ACK, 0, &[role.as_u8()]);
                        let _ = sockets[idx].send(&packet).await;
                        last_hello = Instant::now();
                    }
                    (Role::Client, _) => {
                        // Reprocess this packet in the stream
                        // phase: it may carry data/ack state.
                        state.pending_inbound.push_back((header, plain));
                        break idx;
                    }
                    _ => {}
                }
            }
            Ok(None) => {
                for f in forwarders {
                    f.abort();
                }
                anyhow::bail!("p2p punch sockets closed");
            }
            Err(_) => {}
        }
    };
    for f in forwarders {
        f.abort();
    }
    let peer = candidates[winner];
    let socket = sockets[winner].clone();
    tracing::info!("p2p direct link established with {} ({:?})", peer, role);
    let (read_tx, read_rx) = mpsc::channel::<Vec<u8>>(READ_QUEUE_CAP);
    let write_queue = Arc::new(WriteQueue::new());
    let (closed_tx, closed_rx) = watch::channel(false);
    let close_flag = Arc::new(AtomicBool::new(false));
    let stream = P2pStream {
        read_rx,
        read_buf: VecDeque::new(),
        read_eof: false,
        write_queue: write_queue.clone(),
        write_closed: false,
    };
    tokio::spawn(link_task(
        socket,
        peer,
        state,
        read_tx,
        write_queue,
        closed_tx,
        close_flag.clone(),
    ));
    Ok(P2pLink {
        stream,
        peer,
        closed: closed_rx,
        close_flag,
    })
}

enum WriteMsg {
    Data(Vec<u8>),
    Shutdown,
}

/// Bounded hand-off from `P2pStream::poll_write` (sync, waker
/// based) to the link task. Byte-capped so a dead link
/// backpressures the writer instead of buffering without limit.
struct WriteQueue {
    inner: std::sync::Mutex<WriteQueueInner>,
    notify: tokio::sync::Notify,
}

struct WriteQueueInner {
    queue: VecDeque<WriteMsg>,
    bytes: usize,
    closed: bool,
    waker: Option<std::task::Waker>,
}

const WRITE_QUEUE_BYTES: usize = 1024 * 1024;

impl WriteQueue {
    fn new() -> WriteQueue {
        WriteQueue {
            inner: std::sync::Mutex::new(WriteQueueInner {
                queue: VecDeque::new(),
                bytes: 0,
                closed: false,
                waker: None,
            }),
            notify: tokio::sync::Notify::new(),
        }
    }

    /// Queue one chunk. `Err(())` = link closed; `Ok(false)` =
    /// full right now (waker registered).
    fn push(&self, msg: WriteMsg, cx: &mut TaskContext<'_>) -> Result<bool, ()> {
        let mut inner = self.inner.lock().unwrap();
        if inner.closed {
            return Err(());
        }
        let len = match &msg {
            WriteMsg::Data(d) => d.len(),
            WriteMsg::Shutdown => 0,
        };
        if len > 0 && inner.bytes + len > WRITE_QUEUE_BYTES && inner.bytes > 0 {
            inner.waker = Some(cx.waker().clone());
            return Ok(false);
        }
        inner.bytes += len;
        inner.queue.push_back(msg);
        drop(inner);
        self.notify.notify_one();
        Ok(true)
    }

    fn push_shutdown(&self) {
        let mut inner = self.inner.lock().unwrap();
        if !inner.closed {
            inner.queue.push_back(WriteMsg::Shutdown);
            drop(inner);
            self.notify.notify_one();
        }
    }

    /// Drain queued messages into `pending` (byte cap), waking a
    /// blocked writer. Returns true when Shutdown was seen.
    fn drain_into(&self, pending: &mut VecDeque<u8>, cap: usize) -> bool {
        let mut shutdown = false;
        let waker = {
            let mut inner = self.inner.lock().unwrap();
            while pending.len() < cap {
                match inner.queue.front() {
                    Some(WriteMsg::Data(d)) => {
                        let len = d.len();
                        if let Some(WriteMsg::Data(d)) = inner.queue.pop_front() {
                            inner.bytes = inner.bytes.saturating_sub(len);
                            pending.extend(d);
                        }
                    }
                    Some(WriteMsg::Shutdown) => {
                        inner.queue.pop_front();
                        shutdown = true;
                        break;
                    }
                    None => break,
                }
            }
            inner.waker.take()
        };
        if let Some(w) = waker {
            w.wake();
        }
        shutdown
    }

    fn close(&self) {
        let waker = {
            let mut inner = self.inner.lock().unwrap();
            inner.closed = true;
            inner.waker.take()
        };
        if let Some(w) = waker {
            w.wake();
        }
        self.notify.notify_one();
    }

    fn is_closed(&self) -> bool {
        self.inner.lock().unwrap().closed
    }
}

/// Byte stream over a direct link. Reads deliver in-order bytes
/// and EOF after the peer's FIN; writes queue into the link task
/// (bounded, so a dead link backpressures then errors instead of
/// buffering without limit).
pub struct P2pStream {
    read_rx: mpsc::Receiver<Vec<u8>>,
    read_buf: VecDeque<u8>,
    read_eof: bool,
    write_queue: Arc<WriteQueue>,
    write_closed: bool,
}

impl AsyncRead for P2pStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if !self.read_buf.is_empty() {
                let take = self.read_buf.len().min(buf.remaining());
                let (a, b) = self.read_buf.as_slices();
                let first = a.len().min(take);
                buf.put_slice(&a[..first]);
                if take > first {
                    buf.put_slice(&b[..take - first]);
                }
                self.read_buf.drain(..take);
                return Poll::Ready(Ok(()));
            }
            if self.read_eof {
                return Poll::Ready(Ok(()));
            }
            match self.read_rx.poll_recv(cx) {
                Poll::Ready(Some(chunk)) => {
                    if chunk.is_empty() {
                        self.read_eof = true;
                    } else {
                        self.read_buf.extend(chunk);
                    }
                }
                Poll::Ready(None) => {
                    self.read_eof = true;
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for P2pStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.write_closed || self.write_queue.is_closed() {
            self.write_closed = true;
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "p2p link closed",
            )));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let take = buf.len().min(MAX_PAYLOAD * 16);
        match self
            .write_queue
            .push(WriteMsg::Data(buf[..take].to_vec()), cx)
        {
            Ok(true) => Poll::Ready(Ok(take)),
            Ok(false) => Poll::Pending,
            Err(()) => {
                self.write_closed = true;
                Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "p2p link closed",
                )))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        // Bytes are handed to the link task synchronously in
        // poll_write; flush has nothing extra to push.
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        if !self.write_closed {
            self.write_closed = true;
            self.write_queue.push_shutdown();
        }
        Poll::Ready(Ok(()))
    }
}

struct Unacked {
    data_seq: u32,
    ty: u8,
    payload: Vec<u8>,
    sent_at: Instant,
    retries: u32,
}

/// Mutable per-link protocol state, owned by the punch phase and
/// then by the link task (never shared).
struct LinkState {
    keys: LinkKeys,
    session_id: [u8; 16],
    #[allow(dead_code)]
    role: Role,
    next_pkt_seq: u64,
    replay: ReplayWindow,
    // Send side.
    next_data_seq: u32,
    /// Highest data_seq actually sent (0 = none yet). Ack
    /// validation is anchored here: a peer acking beyond it
    /// is lying or desynchronised and its ack is ignored.
    last_sent_seq: u32,
    send_base: u32,
    unacked: BTreeMap<u32, Unacked>,
    pending_write: VecDeque<u8>,
    fin_queued: bool,
    fin_seq: Option<u32>,
    fin_acked: bool,
    peer_window: usize,
    srtt: Duration,
    // Receive side.
    recv_next: u32,
    reorder: BTreeMap<u32, (u8, Vec<u8>)>,
    recv_eof: bool,
    /// Verified packets captured during the punch that the stream
    /// phase still has to process (payload already decrypted).
    pending_inbound: VecDeque<(Header, Vec<u8>)>,
    last_recv: Instant,
    last_send: Instant,
}

impl LinkState {
    fn new(keys: LinkKeys, session_id: [u8; 16], role: Role) -> LinkState {
        LinkState {
            keys,
            session_id,
            role,
            next_pkt_seq: 1,
            replay: ReplayWindow::new(),
            next_data_seq: 1,
            last_sent_seq: 0,
            send_base: 1,
            unacked: BTreeMap::new(),
            pending_write: VecDeque::new(),
            fin_queued: false,
            fin_seq: None,
            fin_acked: false,
            peer_window: SEND_WINDOW,
            srtt: Duration::from_millis(100),
            recv_next: 1,
            reorder: BTreeMap::new(),
            recv_eof: false,
            pending_inbound: VecDeque::new(),
            last_recv: Instant::now(),
            last_send: Instant::now(),
        }
    }

    fn ack_fields(&self) -> (u32, u32) {
        // Cumulative ack = highest contiguous data_seq received.
        let ack = self.recv_next.wrapping_sub(1);
        let mut bits = 0u32;
        for i in 0..32u32 {
            let seq = self.recv_next.wrapping_add(i);
            if self.reorder.contains_key(&seq) {
                bits |= 1 << i;
            }
        }
        (ack, bits)
    }

    fn build_packet(&mut self, ty: u8, data_seq: u32, payload: &[u8]) -> Vec<u8> {
        let (ack, ack_bits) = self.ack_fields();
        let window = (RECV_WINDOW.saturating_sub(self.reorder.len())).min(u16::MAX as usize) as u16;
        let header = Header {
            ty,
            session_id: self.session_id,
            pkt_seq: self.next_pkt_seq,
            data_seq,
            ack,
            ack_bits,
            window,
        };
        self.next_pkt_seq = self.next_pkt_seq.wrapping_add(1).max(1);
        self.last_send = Instant::now();
        self.keys.seal(&header.encode(), header.pkt_seq, payload)
    }

    /// Verify a received packet: session id, AEAD tag, replay
    /// window. Returns header + plaintext, or `None` to drop.
    fn verify(&mut self, packet: &mut [u8]) -> Option<(Header, Vec<u8>)> {
        let header = Header::decode(packet)?;
        if header.session_id != self.session_id {
            return None;
        }
        let mut header_bytes = [0u8; HEADER_LEN];
        header_bytes.copy_from_slice(&packet[..HEADER_LEN]);
        let plain = self
            .keys
            .open(&header_bytes, header.pkt_seq, &mut packet[HEADER_LEN..])?
            .to_vec();
        if !self.replay.check_and_record(header.pkt_seq) {
            return None;
        }
        self.last_recv = Instant::now();
        Some((header, plain))
    }

    fn rto(&self) -> Duration {
        (self.srtt * 2).clamp(Duration::from_millis(60), Duration::from_secs(2))
    }

    /// Apply the peer's ack fields: drop acked packets, sample
    /// RTT from the newest newly-acked one.
    ///
    /// An ack beyond the highest sequence actually sent is
    /// invalid (buggy or hostile peer): ignoring it whole
    /// keeps it from retiring unsent data, acking a FIN that
    /// was never sent, or dragging `send_base` past
    /// `next_data_seq`. SACK bits are likewise only honoured
    /// for sequences at or below the highest sent.
    fn apply_ack(&mut self, ack: u32, ack_bits: u32) {
        if seq_lt(self.last_sent_seq, ack) {
            tracing::warn!(
                "p2p ack {} beyond highest sent {}; ignoring",
                ack,
                self.last_sent_seq
            );
            return;
        }
        let now = Instant::now();
        let mut sample: Option<Duration> = None;
        let last_sent = self.last_sent_seq;
        let acked: Vec<u32> = self
            .unacked
            .keys()
            .copied()
            .filter(|seq| {
                if seq_lt(last_sent, *seq) {
                    return false;
                }
                if seq_le(*seq, ack) {
                    return true;
                }
                let ahead = seq.wrapping_sub(ack);
                (1..=32).contains(&ahead) && ack_bits & (1u32 << (ahead - 1)) != 0
            })
            .collect();
        for seq in acked {
            if let Some(u) = self.unacked.remove(&seq) {
                if u.retries == 0 {
                    sample = Some(now.duration_since(u.sent_at));
                }
                if Some(seq) == self.fin_seq {
                    self.fin_acked = true;
                }
            }
        }
        while self.send_base != self.next_data_seq
            && seq_lt(self.send_base, ack.wrapping_add(1))
            && !self.unacked.contains_key(&self.send_base)
        {
            self.send_base = self.send_base.wrapping_add(1).max(1);
        }
        if let Some(rtt) = sample {
            if rtt > Duration::ZERO {
                self.srtt = (self.srtt * 7 + rtt) / 8;
            }
        }
    }
}

/// Serial-number comparisons for wrapping u32 data sequences.
fn seq_lt(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) < 0
}
fn seq_le(a: u32, b: u32) -> bool {
    a == b || seq_lt(a, b)
}

async fn link_task(
    socket: Arc<UdpSocket>,
    peer: SocketAddr,
    mut state: LinkState,
    read_tx: mpsc::Sender<Vec<u8>>,
    write_queue: Arc<WriteQueue>,
    closed_tx: watch::Sender<bool>,
    close_flag: Arc<AtomicBool>,
) {
    let mut buf = vec![0u8; MAX_PACKET];
    let mut tick = tokio::time::interval(Duration::from_millis(20));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    // Confirm the path at once: the client side of the punch
    // waits for one verified packet after its HelloAck, and the
    // ack fields also seed the peer's window estimate.
    {
        let packet = state.build_packet(PKT_ACK, 0, &[]);
        let _ = socket.send(&packet).await;
    }
    let mut write_open = true;
    let mut eof_sent = false;
    // Set when a local close() is first observed; the task
    // ends by this instant regardless of peer behaviour.
    let mut close_deadline: Option<Instant> = None;
    // Process anything captured during the punch first.
    let mut inbound: VecDeque<(Header, Vec<u8>)> = std::mem::take(&mut state.pending_inbound);
    'outer: loop {
        if close_flag.load(Ordering::SeqCst) {
            if close_deadline.is_none() {
                close_deadline = Some(Instant::now() + CLOSE_DEADLINE);
                state.fin_queued = true;
                write_open = false;
            }
            if close_deadline.map(|d| Instant::now() >= d).unwrap_or(false) {
                tracing::info!("p2p direct link to {} close deadline reached; ending", peer);
                break 'outer;
            }
        }
        // Deliver in-order received bytes / EOF to the reader.
        // The reserve is chunked so a reader that stops
        // consuming cannot wedge the task past the close
        // deadline (payload is retained across retries).
        while let Some((ty, payload)) = state.reorder.remove(&state.recv_next) {
            state.recv_next = state.recv_next.wrapping_add(1);
            if ty == PKT_FIN {
                state.recv_eof = true;
            } else if !payload.is_empty() {
                loop {
                    match tokio::time::timeout(Duration::from_millis(100), read_tx.reserve()).await
                    {
                        Ok(Ok(permit)) => {
                            permit.send(payload);
                            break;
                        }
                        Ok(Err(_)) => break 'outer,
                        Err(_) => {
                            if close_flag.load(Ordering::SeqCst) && close_deadline.is_none() {
                                close_deadline = Some(Instant::now() + CLOSE_DEADLINE);
                            }
                            if close_deadline.map(|d| Instant::now() >= d).unwrap_or(false) {
                                break 'outer;
                            }
                        }
                    }
                }
            }
        }
        if state.recv_eof && !eof_sent {
            eof_sent = true;
            let _ = tokio::time::timeout(Duration::from_secs(1), read_tx.send(Vec::new())).await;
        }
        if write_open
            && state.pending_write.len() < 256 * 1024
            && write_queue.drain_into(&mut state.pending_write, 256 * 1024)
        {
            write_open = false;
            state.fin_queued = true;
        }
        // Move queued write bytes into packets within the window.
        loop {
            let inflight = state.unacked.len();
            let window = SEND_WINDOW.min(state.peer_window.max(1));
            if inflight >= window {
                break;
            }
            if !state.pending_write.is_empty() {
                let take = state.pending_write.len().min(MAX_PAYLOAD);
                let payload: Vec<u8> = state.pending_write.drain(..take).collect();
                let seq = state.next_data_seq;
                state.next_data_seq = state.next_data_seq.wrapping_add(1).max(1);
                state.last_sent_seq = seq;
                let packet = state.build_packet(PKT_DATA, seq, &payload);
                let _ = socket.send(&packet).await;
                state.unacked.insert(
                    seq,
                    Unacked {
                        data_seq: seq,
                        ty: PKT_DATA,
                        payload,
                        sent_at: Instant::now(),
                        retries: 0,
                    },
                );
            } else if state.fin_queued && state.fin_seq.is_none() {
                let seq = state.next_data_seq;
                state.next_data_seq = state.next_data_seq.wrapping_add(1).max(1);
                state.last_sent_seq = seq;
                state.fin_seq = Some(seq);
                let packet = state.build_packet(PKT_FIN, seq, &[]);
                let _ = socket.send(&packet).await;
                state.unacked.insert(
                    seq,
                    Unacked {
                        data_seq: seq,
                        ty: PKT_FIN,
                        payload: Vec::new(),
                        sent_at: Instant::now(),
                        retries: 0,
                    },
                );
            } else {
                break;
            }
        }
        if state.fin_acked && state.unacked.is_empty() && eof_sent {
            break 'outer;
        }
        if close_flag.load(Ordering::SeqCst) && close_deadline.is_none() {
            close_deadline = Some(Instant::now() + CLOSE_DEADLINE);
            state.fin_queued = true;
            write_open = false;
        }
        tokio::select! {
            biased;
            _ = write_queue.notify.notified(), if write_open => {}
            recv = socket.recv(&mut buf) => {
                match recv {
                    Ok(n) => {
                        if let Some((header, plain)) = state.verify(&mut buf[..n]) {
                            inbound.push_back((header, plain));
                        }
                    }
                    Err(_) => break 'outer,
                }
            }
            _ = tick.tick() => {
                if close_deadline.map(|d| Instant::now() >= d).unwrap_or(false) {
                    tracing::info!(
                        "p2p direct link to {} close deadline reached; ending",
                        peer
                    );
                    break 'outer;
                }
                if state.last_recv.elapsed() > DEAD_TIMEOUT {
                    tracing::warn!("p2p direct link to {} silent for {:?}; closing (relay fallback)", peer, DEAD_TIMEOUT);
                    break 'outer;
                }
                // Retransmit overdue unacked packets (bounded
                // per tick so a loss burst cannot flood).
                let rto = state.rto();
                let now = Instant::now();
                let overdue: Vec<u32> = state.unacked.values()
                    .filter(|u| now.duration_since(u.sent_at) >= rto)
                    .take(16)
                    .map(|u| u.data_seq)
                    .collect();
                for seq in overdue {
                    let (ty, payload) = {
                        let u = state.unacked.get_mut(&seq).expect("unacked");
                        u.sent_at = now;
                        u.retries += 1;
                        (u.ty, u.payload.clone())
                    };
                    let packet = state.build_packet(ty, seq, &payload);
                    let _ = socket.send(&packet).await;
                }
                if state.last_send.elapsed() >= KEEPALIVE_INTERVAL {
                    let packet = state.build_packet(PKT_PING, 0, &[]);
                    let _ = socket.send(&packet).await;
                }
            }
        }
        while let Some((header, plain)) = inbound.pop_front() {
            state.peer_window = (header.window as usize).max(1);
            state.apply_ack(header.ack, header.ack_bits);
            match header.ty {
                PKT_DATA | PKT_FIN => {
                    let seq = header.data_seq;
                    let ahead = seq.wrapping_sub(state.recv_next);
                    if seq_lt(seq, state.recv_next) || state.reorder.contains_key(&seq) {
                        // Duplicate: re-ack so the sender can stop.
                        let packet = state.build_packet(PKT_ACK, 0, &[]);
                        let _ = socket.send(&packet).await;
                    } else if (ahead as usize) < RECV_WINDOW {
                        state.reorder.insert(seq, (header.ty, plain));
                        let packet = state.build_packet(PKT_ACK, 0, &[]);
                        let _ = socket.send(&packet).await;
                    }
                    // Beyond the reorder window: drop silently;
                    // the sender retransmits into the window.
                }
                PKT_HELLO => {
                    // Late punch packet (our HelloAck was lost):
                    // answer again so the operator can open.
                    let packet = state.build_packet(PKT_HELLO_ACK, 0, &[]);
                    let _ = socket.send(&packet).await;
                }
                PKT_PING => {
                    let packet = state.build_packet(PKT_ACK, 0, &[]);
                    let _ = socket.send(&packet).await;
                }
                _ => {}
            }
        }
    }
    write_queue.close();
    if !eof_sent {
        // Bounded: a reader that never consumes must not hold
        // the task (and the closed signal) hostage; dropping
        // read_tx right after still delivers EOF to it.
        let _ = tokio::time::timeout(Duration::from_secs(1), read_tx.send(Vec::new())).await;
    }
    let _ = closed_tx.send(true);
    tracing::info!("p2p direct link to {} closed", peer);
}

/// Convenience for tests and the CLI: build both ends' keys from
/// one signalling exchange (operator key pair + client key pair).
#[cfg(test)]
fn test_keys(token: &[u8; 32], session: &[u8; 16]) -> (LinkKeys, LinkKeys) {
    let op = EphemeralKey::generate().unwrap();
    let cli = EphemeralKey::generate().unwrap();
    let op_pub = op.public_key();
    let cli_pub = cli.public_key();
    (
        op.derive(&cli_pub, token, session, Role::Operator).unwrap(),
        cli.derive(&op_pub, token, session, Role::Client).unwrap(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn candidates_are_validated() {
        let raw = vec![
            "192.168.1.5:5000".to_string(),
            "0.0.0.0:5000".to_string(),
            "224.0.0.1:5000".to_string(),
            "not-an-addr".to_string(),
            "192.168.1.5:5000".to_string(),
            "10.0.0.2:0".to_string(),
        ];
        assert_eq!(
            parse_candidates(&raw),
            vec!["192.168.1.5:5000".parse::<SocketAddr>().unwrap()]
        );
    }

    #[test]
    fn seen_sessions_reject_replay() {
        let mut seen = SeenSessions::new();
        let id = [7u8; 16];
        assert!(seen.check_and_record(&id));
        assert!(!seen.check_and_record(&id), "replayed session id refused");
        assert!(seen.check_and_record(&[8u8; 16]));
    }

    #[test]
    fn replay_window_rejects_old_packets() {
        let mut w = ReplayWindow::new();
        assert!(w.check_and_record(10));
        assert!(w.check_and_record(12));
        assert!(w.check_and_record(11));
        assert!(!w.check_and_record(11), "exact replay");
        assert!(!w.check_and_record(10), "exact replay");
        assert!(w.check_and_record(200));
        assert!(!w.check_and_record(12), "too old");
    }

    #[test]
    fn wrong_token_cannot_verify() {
        let session = [3u8; 16];
        let (op_keys, _cli_keys) = test_keys(&[1u8; 32], &session);
        let (_op2, cli_wrong) = test_keys(&[2u8; 32], &session);
        let mut sender = LinkState::new(op_keys, session, Role::Operator);
        let mut receiver = LinkState::new(cli_wrong, session, Role::Client);
        let mut packet = sender.build_packet(PKT_DATA, 1, b"secret-payload");
        assert!(receiver.verify(&mut packet).is_none());
        // And the plaintext never appears on the wire.
        let packet = sender.build_packet(PKT_DATA, 2, b"secret-payload");
        assert!(!packet.windows(14).any(|w| w == b"secret-payload"));
    }

    async fn loopback_pair() -> (P2pLink, P2pLink) {
        let token = [9u8; 32];
        let session = [5u8; 16];
        let (op_keys, cli_keys) = test_keys(&token, &session);
        let (op_port, _) = gather_candidates(None).await.unwrap();
        let (cli_port, _) = gather_candidates(None).await.unwrap();
        let op = tokio::spawn(establish(
            op_port,
            vec![SocketAddr::from(([127, 0, 0, 1], cli_port))],
            op_keys,
            session,
            Role::Operator,
            Duration::from_secs(5),
        ));
        let cli = tokio::spawn(establish(
            cli_port,
            vec![SocketAddr::from(([127, 0, 0, 1], op_port))],
            cli_keys,
            session,
            Role::Client,
            Duration::from_secs(5),
        ));
        (
            op.await.unwrap().expect("operator punch"),
            cli.await.unwrap().expect("client punch"),
        )
    }

    #[tokio::test]
    async fn loopback_punch_and_bulk_transfer() {
        let (mut op, mut cli) = loopback_pair().await;
        let payload: Vec<u8> = (0..300_000u32).map(|i| (i * 31 % 251) as u8).collect();
        let expect = payload.clone();
        let writer = tokio::spawn(async move {
            op.stream.write_all(&payload).await.unwrap();
            op.stream.shutdown().await.unwrap();
            op
        });
        let mut got = Vec::new();
        cli.stream.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, expect);
        // Reply direction still works after peer FIN (half-close).
        cli.stream.write_all(b"reply-after-fin").await.unwrap();
        cli.stream.shutdown().await.unwrap();
        let mut op = writer.await.unwrap();
        let mut reply = Vec::new();
        op.stream.read_to_end(&mut reply).await.unwrap();
        assert_eq!(reply, b"reply-after-fin");
    }

    #[test]
    fn ack_beyond_sent_is_ignored() {
        let session = [4u8; 16];
        let (op_keys, _cli_keys) = test_keys(&[1u8; 32], &session);
        let mut state = LinkState::new(op_keys, session, Role::Operator);
        // One FIN sent as seq 1; nothing beyond it exists.
        state.last_sent_seq = 1;
        state.next_data_seq = 2;
        state.fin_seq = Some(1);
        state.unacked.insert(
            1,
            Unacked {
                data_seq: 1,
                ty: PKT_FIN,
                payload: Vec::new(),
                sent_at: Instant::now(),
                retries: 0,
            },
        );
        // A cumulative ack far beyond what was sent (with every
        // SACK bit set) must not retire the FIN or move the base.
        state.apply_ack(100, u32::MAX);
        assert!(state.unacked.contains_key(&1), "future ack retired data");
        assert!(!state.fin_acked);
        assert_eq!(state.send_base, 1);
        // An ack for a sequence never sent, before anything is
        // sent at all, is likewise ignored.
        state.apply_ack(1, 0);
        assert!(state.fin_acked, "valid ack still applies");
        assert!(state.unacked.is_empty());
        assert_eq!(state.send_base, 2);
    }

    #[tokio::test]
    async fn bad_candidate_does_not_block_good_one() {
        // An IPv6 candidate first (undiallable from the IPv4
        // punch socket), then the real loopback candidate:
        // establishing must skip the bad one, not fail whole.
        let token = [9u8; 32];
        let session = [7u8; 16];
        let (op_keys, cli_keys) = test_keys(&token, &session);
        let (op_port, _) = gather_candidates(None).await.unwrap();
        let (cli_port, _) = gather_candidates(None).await.unwrap();
        let op = tokio::spawn(establish(
            op_port,
            vec![
                "[::1]:9".parse::<SocketAddr>().unwrap(),
                SocketAddr::from(([127, 0, 0, 1], cli_port)),
            ],
            op_keys,
            session,
            Role::Operator,
            Duration::from_secs(5),
        ));
        let cli = tokio::spawn(establish(
            cli_port,
            vec![SocketAddr::from(([127, 0, 0, 1], op_port))],
            cli_keys,
            session,
            Role::Client,
            Duration::from_secs(5),
        ));
        let mut op = op.await.unwrap().expect("punch past bad candidate");
        let mut cli = cli.await.unwrap().expect("client punch");
        op.stream.write_all(b"through").await.unwrap();
        let mut got = [0u8; 7];
        cli.stream.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"through");
    }

    #[tokio::test]
    async fn close_has_hard_deadline_without_peer_fin() {
        // The peer acks our FIN but never sends its own (its
        // stream stays open) and keeps the link alive with
        // keepalives. close() must still end the task within
        // the hard deadline, not linger to the dead timeout.
        let (op, _cli) = loopback_pair().await;
        let mut closed = op.closed.clone();
        let started = Instant::now();
        op.close();
        tokio::time::timeout(Duration::from_secs(6), async {
            while !*closed.borrow() {
                closed.changed().await.unwrap();
            }
        })
        .await
        .expect("link task ended after close");
        assert!(
            started.elapsed() < CLOSE_DEADLINE + Duration::from_secs(2),
            "close took {:?}",
            started.elapsed()
        );
    }

    #[tokio::test]
    async fn punch_to_dead_candidate_times_out() {
        let token = [9u8; 32];
        let session = [6u8; 16];
        let (op_keys, _cli_keys) = test_keys(&token, &session);
        let (port, _) = gather_candidates(None).await.unwrap();
        // A port nobody listens on: punching must fail cleanly so
        // the caller can fall back to relay.
        let dead = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = dead.local_addr().unwrap();
        drop(dead);
        let started = Instant::now();
        let result = establish(
            port,
            vec![dead_addr],
            op_keys,
            session,
            Role::Operator,
            Duration::from_millis(600),
        )
        .await;
        assert!(result.is_err());
        assert!(started.elapsed() < Duration::from_secs(3));
    }

    #[tokio::test]
    async fn wire_bytes_carry_no_plaintext_or_token() {
        // Relay every packet through a recording forwarder and
        // inspect the captured bytes: neither the payload nor the
        // punch token may appear. The forwarder is two connected
        // sockets sharing one port, one facing each end.
        let token = [0xABu8; 32];
        let session = [5u8; 16];
        let (op_keys, cli_keys) = test_keys(&token, &session);
        let (op_port, _) = gather_candidates(None).await.unwrap();
        let (cli_port, _) = gather_candidates(None).await.unwrap();
        // Two relay sockets, one facing each end; each forwards
        // what it receives out of the other, recording bytes.
        let relay_op = Arc::new(bind_reuse_udp(0).unwrap());
        let relay_cli = Arc::new(bind_reuse_udp(0).unwrap());
        let relay_op_addr =
            SocketAddr::from(([127, 0, 0, 1], relay_op.local_addr().unwrap().port()));
        let relay_cli_addr =
            SocketAddr::from(([127, 0, 0, 1], relay_cli.local_addr().unwrap().port()));
        relay_op
            .connect(SocketAddr::from(([127, 0, 0, 1], op_port)))
            .await
            .unwrap();
        relay_cli
            .connect(SocketAddr::from(([127, 0, 0, 1], cli_port)))
            .await
            .unwrap();
        let captured = Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
        for (facing, onward) in [
            (relay_op.clone(), relay_cli.clone()),
            (relay_cli.clone(), relay_op.clone()),
        ] {
            let cap = captured.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 65536];
                loop {
                    let Ok(n) = facing.recv(&mut buf).await else {
                        break;
                    };
                    cap.lock().unwrap().extend_from_slice(&buf[..n]);
                    let _ = onward.send(&buf[..n]).await;
                }
            });
        }
        let op = tokio::spawn(establish(
            op_port,
            vec![relay_op_addr],
            op_keys,
            session,
            Role::Operator,
            Duration::from_secs(5),
        ));
        let cli = tokio::spawn(establish(
            cli_port,
            vec![relay_cli_addr],
            cli_keys,
            session,
            Role::Client,
            Duration::from_secs(5),
        ));
        let mut op = op.await.unwrap().unwrap();
        let mut cli = cli.await.unwrap().unwrap();
        let secret = b"TOP-SECRET-PAYLOAD-0123456789";
        op.stream.write_all(secret).await.unwrap();
        let mut got = vec![0u8; secret.len()];
        cli.stream.read_exact(&mut got).await.unwrap();
        assert_eq!(got, secret);
        tokio::time::sleep(Duration::from_millis(200)).await;
        let wire = captured.lock().unwrap().clone();
        assert!(!wire.is_empty());
        assert!(
            !wire.windows(secret.len()).any(|w| w == secret),
            "payload leaked in plaintext"
        );
        assert!(
            !wire.windows(32).any(|w| w == token),
            "punch token leaked on the wire"
        );
    }

    #[tokio::test]
    async fn reflector_reports_observed_address() {
        let server = bind_reuse_udp(0).unwrap();
        let server_addr = SocketAddr::from(([127, 0, 0, 1], server.local_addr().unwrap().port()));
        tokio::spawn(run_reflector(server));
        let (port, candidates) = gather_candidates(Some(server_addr)).await.unwrap();
        assert_eq!(candidates[0].port(), port);
        assert!(candidates[0].ip().is_loopback());
    }
}
