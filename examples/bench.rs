//! Reproducible localhost benchmark for 元启深空 (Yuanqi Shenkong),
//! from the WeChat public account 「元启深空」.
//!
//! Run it with `tools/bench.sh` (or `cargo run --release --example
//! bench`). It measures, on this machine and over loopback only:
//!
//! - tunnel latency: echo round-trip through the forwarded port vs
//!   direct to the echo service (median / p95, 64-byte messages);
//! - tunnel throughput: bulk echo through one stream, then four
//!   concurrent streams (payload MiB/s, one direction);
//! - desktop frame encoding: production `encode_frame` on a
//!   synthetic 1920x1080 / 1280x720 screen (gradient + noise +
//!   bars, so JPEG sizes are not flattered by a flat image):
//!   frames/s and average encoded KiB per frame;
//! - desktop diff encoding (format 2) on the same 1920x1080
//!   screen: keyframe, static screen, a small text-line edit and
//!   a half-screen noise change, bytes/frame + encode/decode fps,
//!   against JPEG full frames of the very same mutated frames.
//!
//! Numbers are only comparable on the same machine under the same
//! conditions; TESTING.md records the reference run with its
//! hardware and method. `YQ_BENCH_QUICK=1` shrinks every workload
//! for a smoke run; `YQ_BENCH_DIFF_ONLY=1` runs only the desktop
//! frame/diff rows (no tunnel stack).

use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use yuanqi_shenkong::client::{run_client_with_status, ClientEvent, ClientOptions};
use yuanqi_shenkong::config::Forward;
use yuanqi_shenkong::desktop::{encode_frame, DesktopFormat};
use yuanqi_shenkong::diff::{CompressionLevel, DiffDecoder, DiffEncoder};
use yuanqi_shenkong::server::{run_server, ServerOptions};
use yuanqi_shenkong::tls::{load_server_identity, ClientTlsOptions, ServerTlsOptions};

const CLIENT_TOKEN: &str = "bench-client-token-0123456789abcdef0123";
const OPERATOR_TOKEN: &str = "bench-operator-token-fedcba9876543210fe";

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn patterned(len: usize, seed: u32) -> Vec<u8> {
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

async fn spawn_echo() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 64 * 1024];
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

/// Start server + client + forward; return the forwarded port.
/// Retries on a fresh port if the probed one was taken.
async fn start_stack(echo_port: u16, dir: &std::path::Path) -> u16 {
    for _ in 0..8 {
        let addr = SocketAddr::from(([127, 0, 0, 1], free_port()));
        let tls = ServerTlsOptions {
            cert_dir: Some(dir.to_path_buf()),
            ..Default::default()
        };
        let fingerprint = load_server_identity(&tls, addr).unwrap().fingerprint;
        let server = tokio::spawn(run_server(ServerOptions {
            listen: addr,
            client_token: Some(CLIENT_TOKEN.to_string()),
            operator_token: Some(OPERATOR_TOKEN.to_string()),
            bind_host: IpAddr::from([127, 0, 0, 1]),
            tls,
            ..Default::default()
        }));
        // Wait for the listener.
        let mut up = false;
        for _ in 0..200 {
            if server.is_finished() {
                break;
            }
            if TcpStream::connect(addr).await.is_ok() {
                up = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        if !up {
            server.abort();
            continue;
        }
        let remote_port = free_port();
        let (tx, mut rx) = tokio::sync::mpsc::channel::<ClientEvent>(64);
        tokio::spawn(run_client_with_status(
            ClientOptions {
                server: addr.to_string(),
                token: CLIENT_TOKEN.to_string(),
                forwards: vec![Forward {
                    remote_port,
                    local_host: "127.0.0.1".to_string(),
                    local_port: echo_port,
                }],
                udp_forwards: Vec::new(),
                domains: Vec::new(),
                rate_limit_bps: 0,
                config_path: None,
                name: "bench-client".to_string(),
                file_root: dir.join("file-root"),
                desktop: None,
                enable_shell: false,
                enable_files: false,
                clipboard_sync: false,
                p2p: false,
                clipboard_backend: None,
                stats: None,
                tls: ClientTlsOptions {
                    fingerprint: Some(fingerprint),
                    known_hosts: Some(dir.join("known_hosts.toml")),
                    ..Default::default()
                },
            },
            Some(tx),
        ));
        // Wait for auth, then for the forward to round-trip a byte.
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            match tokio::time::timeout(Duration::from_secs(20), rx.recv()).await {
                Ok(Some(ClientEvent::Authenticated)) => break,
                Ok(Some(ClientEvent::ForwardFailed { message, .. })) => {
                    panic!("forward failed: {}", message)
                }
                Ok(Some(_)) => continue,
                _ => panic!("client did not authenticate"),
            }
        }
        loop {
            if let Ok(mut s) = TcpStream::connect(("127.0.0.1", remote_port)).await {
                if s.write_all(b"p").await.is_ok() {
                    let mut one = [0u8; 1];
                    if s.read_exact(&mut one).await.is_ok() {
                        return remote_port;
                    }
                }
            }
            assert!(Instant::now() < deadline, "forward never came up");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
    panic!("could not start bench stack");
}

async fn latency(port: u16, samples: usize) -> (f64, f64, f64) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let msg = [7u8; 64];
    let mut buf = [0u8; 64];
    // Warm up (connection setup, first-stream costs).
    for _ in 0..20 {
        stream.write_all(&msg).await.unwrap();
        stream.read_exact(&mut buf).await.unwrap();
    }
    let mut times = Vec::with_capacity(samples);
    for _ in 0..samples {
        let t = Instant::now();
        stream.write_all(&msg).await.unwrap();
        stream.read_exact(&mut buf).await.unwrap();
        times.push(t.elapsed().as_secs_f64() * 1000.0);
    }
    times.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let median = times[times.len() / 2];
    let p95 = times[(times.len() as f64 * 0.95) as usize];
    (times[0], median, p95)
}

/// Push `bytes` through one echo stream; return payload MiB/s.
async fn throughput_one(port: u16, bytes: usize, seed: u32) -> f64 {
    let stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let (mut r, mut w) = stream.into_split();
    let payload = patterned(bytes, seed);
    let start = Instant::now();
    let writer = tokio::spawn(async move {
        w.write_all(&payload).await.unwrap();
        w.shutdown().await.unwrap();
    });
    let mut received = 0usize;
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        let n = r.read(&mut buf).await.unwrap();
        if n == 0 {
            break;
        }
        received += n;
    }
    writer.await.unwrap();
    assert_eq!(received, bytes, "echo lost bytes");
    bytes as f64 / (1024.0 * 1024.0) / start.elapsed().as_secs_f64()
}

/// Synthetic screen: gradient background, noise patches and dark
/// bars (window/text-like edges) so encoders see realistic entropy.
fn synthetic_screen(width: u16, height: u16) -> Vec<u8> {
    let (w, h) = (width as usize, height as usize);
    let mut rgb = vec![0u8; w * h * 3];
    let mut state = 0x1234_5678u32;
    let mut noise = move || {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        (state >> 24) as u8
    };
    for y in 0..h {
        for x in 0..w {
            let i = (y * w + x) * 3;
            let in_noise_patch = (x / 160 + y / 120) % 3 == 0;
            let in_bar = y % 90 < 14;
            if in_bar {
                rgb[i] = 30;
                rgb[i + 1] = 34;
                rgb[i + 2] = 44;
            } else if in_noise_patch {
                rgb[i] = noise();
                rgb[i + 1] = noise();
                rgb[i + 2] = noise();
            } else {
                rgb[i] = (x * 255 / w.max(1)) as u8;
                rgb[i + 1] = (y * 255 / h.max(1)) as u8;
                rgb[i + 2] = 160;
            }
        }
    }
    rgb
}

fn frame_bench(format: DesktopFormat, quality: u8, width: u16, height: u16, frames: usize) {
    let rgb = synthetic_screen(width, height);
    // Warm up once, then time the rest.
    let _ = encode_frame(format, quality, width, height, &rgb).unwrap();
    let start = Instant::now();
    let mut total = 0usize;
    for _ in 0..frames {
        total += encode_frame(format, quality, width, height, &rgb)
            .unwrap()
            .len();
    }
    let secs = start.elapsed().as_secs_f64();
    println!(
        "| desktop {} q{} {}x{} | {:.1} fps encode | {:.1} KiB/frame |",
        format.as_str(),
        quality,
        width,
        height,
        frames as f64 / secs,
        total as f64 / frames as f64 / 1024.0
    );
}

/// One diff scene: start from the synthetic screen, apply `mutate`
/// before each of `frames` frames, and report payload bytes plus
/// encode/decode fps. JPEG full frames of the same mutated frames
/// are measured alongside for a same-scene comparison.
fn diff_bench(
    scene: &str,
    width: u16,
    height: u16,
    frames: usize,
    mutate: fn(&mut [u8], u16, u16, u32),
) {
    diff_bench_level(
        scene,
        width,
        height,
        frames,
        mutate,
        CompressionLevel::Balanced,
    );
}

fn diff_bench_level(
    scene: &str,
    width: u16,
    height: u16,
    frames: usize,
    mutate: fn(&mut [u8], u16, u16, u32),
    level: CompressionLevel,
) {
    let mut rgb = synthetic_screen(width, height);
    let mut encoder = DiffEncoder::with_level(level);
    let mut payloads: Vec<Vec<u8>> = Vec::new();
    let mut jpeg_total = 0usize;
    let start = Instant::now();
    for seq in 0..frames as u32 {
        if seq > 0 {
            mutate(&mut rgb, width, height, seq);
        }
        let encoded = encoder.encode(seq, width, height, &rgb, false).unwrap();
        encoder.commit(&encoded, rgb.clone());
        payloads.push(encoded.payload);
    }
    let encode_secs = start.elapsed().as_secs_f64();
    // Same frames as JPEG full frames (size only; timing above is
    // diff-only, the JPEG encode fps is the frame_bench row).
    let mut rgb = synthetic_screen(width, height);
    for seq in 0..frames as u32 {
        if seq > 0 {
            mutate(&mut rgb, width, height, seq);
        }
        jpeg_total += encode_frame(DesktopFormat::Jpeg, 70, width, height, &rgb)
            .unwrap()
            .len();
    }
    let mut decoder = DiffDecoder::new();
    let start = Instant::now();
    for (seq, payload) in payloads.iter().enumerate() {
        decoder.apply(seq as u32, width, height, payload).unwrap();
    }
    let decode_secs = start.elapsed().as_secs_f64();
    assert_eq!(
        decoder.current_rgb().unwrap(),
        rgb.as_slice(),
        "diff reconstruction must be pixel-exact"
    );
    let total: usize = payloads.iter().map(|p| p.len()).sum();
    let delta_avg = if frames > 1 {
        (total - payloads[0].len()) as f64 / (frames - 1) as f64
    } else {
        0.0
    };
    println!(
        "| desktop diff {} {} {}x{} | {:.1} fps encode | keyframe {} B | delta {:.1} B/frame avg | {:.1} fps decode | jpeg full {:.1} KiB/frame |",
        scene,
        level.as_str(),
        width,
        height,
        frames as f64 / encode_secs,
        payloads[0].len(),
        delta_avg,
        frames as f64 / decode_secs,
        jpeg_total as f64 / frames as f64 / 1024.0
    );
}

fn mutate_none(_rgb: &mut [u8], _w: u16, _h: u16, _seq: u32) {}

/// Small change: one 640x24 text-line band rewrites each frame.
fn mutate_small(rgb: &mut [u8], width: u16, _h: u16, seq: u32) {
    let w = width as usize;
    for y in 400..424usize {
        for x in 300..940usize {
            let i = (y * w + x) * 3;
            let v = if (x / 8 + seq as usize).is_multiple_of(2) {
                235
            } else {
                25
            };
            rgb[i] = v;
            rgb[i + 1] = v;
            rgb[i + 2] = v;
        }
    }
}

/// Large change: the right half of the screen is fresh noise
/// (photo/video-like, the worst case for a lossless codec).
fn mutate_large(rgb: &mut [u8], width: u16, height: u16, seq: u32) {
    let (w, h) = (width as usize, height as usize);
    let mut state = 0x9e37_79b9u32 ^ seq.wrapping_mul(0x85eb_ca6b);
    for y in 0..h {
        for x in w / 2..w {
            let i = (y * w + x) * 3;
            for c in 0..3 {
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                rgb[i + c] = (state >> 24) as u8;
            }
        }
    }
}

#[tokio::main]
async fn main() {
    let quick = std::env::var_os("YQ_BENCH_QUICK").is_some();
    let (samples, bulk, per_stream, jpeg_frames) = if quick {
        (100, 8 * 1024 * 1024, 4 * 1024 * 1024, 5)
    } else {
        (500, 64 * 1024 * 1024, 32 * 1024 * 1024, 30)
    };
    println!(
        "yuanqi-shenkong bench ({} {}, {} logical CPUs, loopback only{})",
        std::env::consts::OS,
        std::env::consts::ARCH,
        std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(0),
        if quick { ", QUICK mode" } else { "" }
    );

    if std::env::var_os("YQ_BENCH_DIFF_ONLY").is_some() {
        frame_bench(DesktopFormat::Jpeg, 70, 1920, 1080, jpeg_frames);
        frame_bench(
            DesktopFormat::Png,
            80,
            1920,
            1080,
            if quick { 2 } else { 5 },
        );
        diff_bench("static", 1920, 1080, jpeg_frames, mutate_none);
        diff_bench("small-change", 1920, 1080, jpeg_frames, mutate_small);
        diff_bench(
            "large-change",
            1920,
            1080,
            if quick { 3 } else { 10 },
            mutate_large,
        );
        // Compression levels on the same scenes (quality byte
        // 1-33 fast / 34-85 balanced / 86-100 max for diff).
        for level in [CompressionLevel::Fast, CompressionLevel::Max] {
            diff_bench_level("small-change", 1920, 1080, jpeg_frames, mutate_small, level);
            diff_bench_level(
                "large-change",
                1920,
                1080,
                if quick { 3 } else { 10 },
                mutate_large,
                level,
            );
        }
        return;
    }

    let dir: PathBuf = std::env::temp_dir().join(format!("yuanqi-bench-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let echo_port = spawn_echo().await;
    let remote_port = start_stack(echo_port, &dir).await;

    let (dmin, dmed, dp95) = latency(echo_port, samples).await;
    println!(
        "| latency direct echo (64 B, {} samples) | min {:.3} ms | median {:.3} ms | p95 {:.3} ms |",
        samples, dmin, dmed, dp95
    );
    let (tmin, tmed, tp95) = latency(remote_port, samples).await;
    println!(
        "| latency via tunnel (64 B, {} samples) | min {:.3} ms | median {:.3} ms | p95 {:.3} ms |",
        samples, tmin, tmed, tp95
    );

    let single = throughput_one(remote_port, bulk, 0xbeef).await;
    println!(
        "| throughput tunnel 1 stream ({} MiB echo) | {:.1} MiB/s |",
        bulk / (1024 * 1024),
        single
    );
    let start = Instant::now();
    let mut tasks = Vec::new();
    for i in 0..4u32 {
        tasks.push(tokio::spawn(throughput_one(
            remote_port,
            per_stream,
            0xf00d + i,
        )));
    }
    for t in tasks {
        t.await.unwrap();
    }
    let aggregate = (per_stream * 4) as f64 / (1024.0 * 1024.0) / start.elapsed().as_secs_f64();
    println!(
        "| throughput tunnel 4 streams ({} MiB echo total) | {:.1} MiB/s aggregate |",
        per_stream * 4 / (1024 * 1024),
        aggregate
    );

    frame_bench(DesktopFormat::Jpeg, 70, 1920, 1080, jpeg_frames);
    frame_bench(DesktopFormat::Jpeg, 70, 1280, 720, jpeg_frames);
    frame_bench(
        DesktopFormat::Png,
        80,
        1920,
        1080,
        if quick { 2 } else { 5 },
    );
    // Diff scenes: first frame is the keyframe, the rest deltas.
    diff_bench("static", 1920, 1080, jpeg_frames, mutate_none);
    diff_bench("small-change", 1920, 1080, jpeg_frames, mutate_small);
    diff_bench(
        "large-change",
        1920,
        1080,
        if quick { 3 } else { 10 },
        mutate_large,
    );

    let _ = std::fs::remove_dir_all(&dir);
}
