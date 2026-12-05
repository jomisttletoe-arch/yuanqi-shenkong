//! Token-bucket bandwidth limiting for tunnel data.
//!
//! One [`RateLimiter`] paces one direction of one tunnel (or of one
//! whole client). A rate of 0 means unlimited and is the default
//! everywhere: limiting is opt-in via configuration.
//!
//! Two ways to spend tokens:
//!
//! - [`RateLimiter::acquire`] (TCP streams): waits until the bucket
//!   can pay for the chunk. The wait happens in the producing pump
//!   task, so it backpressures the source socket instead of growing
//!   a queue. Control frames never pass through a limiter, so
//!   keepalives, acks and stops are never starved by bulk data.
//! - [`RateLimiter::try_acquire`] (UDP datagrams): pays only if the
//!   bucket can afford the datagram right now; otherwise the caller
//!   drops it. Datagrams are never queued for pacing.
//!
//! The bucket starts full, so a fresh tunnel may burst up to the
//! burst size before pacing begins. The default burst is a quarter
//! second of rate, clamped to 4 KiB..=256 KiB: big enough that
//! interactive traffic is not chopped into tiny pieces, small
//! enough that the measured rate over a bulk transfer is close to
//! the configured rate.
//!
//! [`RateLimiter::set_rate`] retunes a live limiter (config hot
//! reload): tokens are clamped to the new burst, and a waiter
//! already sleeping keeps its original wait (at most one chunk's
//! worth), then the new rate applies.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Smallest default burst, in bytes.
const MIN_BURST: u64 = 4 * 1024;
/// Largest default burst, in bytes.
const MAX_BURST: u64 = 256 * 1024;

fn default_burst(rate_bps: u64) -> u64 {
    (rate_bps / 4).clamp(MIN_BURST, MAX_BURST)
}

struct Inner {
    /// Bytes per second; 0 = unlimited.
    rate_bps: u64,
    burst: u64,
    /// Current tokens; may go negative (debt) after `acquire`, the
    /// caller sleeps off the debt before returning.
    tokens: f64,
    last_refill: Instant,
}

impl Inner {
    fn refill(&mut self, now: Instant) {
        if self.rate_bps == 0 {
            self.last_refill = now;
            return;
        }
        let elapsed = now.duration_since(self.last_refill).as_secs_f64();
        if elapsed > 0.0 {
            self.tokens = (self.tokens + elapsed * self.rate_bps as f64).min(self.burst as f64);
            self.last_refill = now;
        }
    }
}

/// A shareable token bucket. Cloning shares the same bucket.
#[derive(Clone)]
pub struct RateLimiter {
    inner: Arc<Mutex<Inner>>,
    /// Serializes `acquire` waiters so debt is slept off in order
    /// instead of every waiter waking at once. Held across the
    /// sleep on purpose: the next chunk of the same direction must
    /// not overtake the one being paced.
    gate: Arc<tokio::sync::Mutex<()>>,
}

impl std::fmt::Debug for RateLimiter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "RateLimiter {{ rate_bps: {} }}", self.rate_bps())
    }
}

impl RateLimiter {
    /// New limiter at `rate_bps` bytes/second (0 = unlimited),
    /// starting with a full bucket.
    pub fn new(rate_bps: u64) -> Arc<RateLimiter> {
        Self::with_burst(rate_bps, default_burst(rate_bps))
    }

    /// New limiter with an explicit burst size (tests, and callers
    /// that want a different burst/rate trade-off).
    pub fn with_burst(rate_bps: u64, burst: u64) -> Arc<RateLimiter> {
        Arc::new(RateLimiter {
            inner: Arc::new(Mutex::new(Inner {
                rate_bps,
                burst: burst.max(1),
                tokens: burst.max(1) as f64,
                last_refill: Instant::now(),
            })),
            gate: Arc::new(tokio::sync::Mutex::new(())),
        })
    }

    /// An unlimited limiter (rate 0). Still retunable via
    /// [`RateLimiter::set_rate`], which is how hot reload turns
    /// limiting on for tunnels that started unlimited.
    pub fn unlimited() -> Arc<RateLimiter> {
        Self::new(0)
    }

    pub fn rate_bps(&self) -> u64 {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .rate_bps
    }

    pub fn is_limited(&self) -> bool {
        self.rate_bps() > 0
    }

    /// Retune the rate (0 disables limiting). Tokens clamp to the
    /// new burst so lowering the rate cannot leave a huge saved-up
    /// burst; raising it does not mint tokens.
    pub fn set_rate(&self, rate_bps: u64) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.refill(Instant::now());
        inner.rate_bps = rate_bps;
        inner.burst = default_burst(rate_bps);
        if inner.tokens > inner.burst as f64 {
            inner.tokens = inner.burst as f64;
        }
    }

    /// Pay for `bytes`, waiting if needed. Returns immediately when
    /// unlimited. A chunk larger than the burst is allowed (the
    /// bucket goes into debt and the caller sleeps it off), so a
    /// 32 KiB stream chunk can never deadlock a small burst.
    pub async fn acquire(&self, bytes: usize) {
        if bytes == 0 || !self.is_limited() {
            return;
        }
        let _gate = self.gate.lock().await;
        let wait = {
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if inner.rate_bps == 0 {
                return;
            }
            inner.refill(Instant::now());
            inner.tokens -= bytes as f64;
            if inner.tokens >= 0.0 {
                Duration::ZERO
            } else {
                Duration::from_secs_f64(-inner.tokens / inner.rate_bps as f64)
            }
        };
        if !wait.is_zero() {
            tokio::time::sleep(wait).await;
        }
    }

    /// Pay for `bytes` only if the bucket can afford it now
    /// (UDP: drop the datagram otherwise). Unlimited always pays.
    /// Note the bucket may be in debt from `acquire`; then nothing
    /// is affordable until it refills past the datagram size.
    pub fn try_acquire(&self, bytes: usize) -> bool {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if inner.rate_bps == 0 {
            return true;
        }
        inner.refill(Instant::now());
        if inner.tokens >= bytes as f64 {
            inner.tokens -= bytes as f64;
            true
        } else {
            false
        }
    }
}

/// The two directions of one tunnel/client, each with its own
/// bucket at the same configured rate. `to_client` is
/// server -> client (public side towards the local service),
/// `from_client` is client -> server (local service towards the
/// public side). From the client's own point of view the same pair
/// is used with the roles swapped by the caller.
#[derive(Clone, Debug)]
pub struct DirectionLimiters {
    pub to_client: Arc<RateLimiter>,
    pub from_client: Arc<RateLimiter>,
}

impl DirectionLimiters {
    pub fn new(rate_bps: u64) -> DirectionLimiters {
        DirectionLimiters {
            to_client: RateLimiter::new(rate_bps),
            from_client: RateLimiter::new(rate_bps),
        }
    }

    pub fn set_rate(&self, rate_bps: u64) {
        self.to_client.set_rate(rate_bps);
        self.from_client.set_rate(rate_bps);
    }

    pub fn rate_bps(&self) -> u64 {
        self.to_client.rate_bps()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn unlimited_never_waits_or_refuses() {
        let limiter = RateLimiter::unlimited();
        let started = Instant::now();
        limiter.acquire(10 * 1024 * 1024).await;
        assert!(started.elapsed() < Duration::from_millis(100));
        assert!(limiter.try_acquire(10 * 1024 * 1024));
        assert!(!limiter.is_limited());
    }

    #[tokio::test]
    async fn burst_is_immediate_then_pacing_applies() {
        // 100_000 B/s, burst 10_000: first 10k free, next 10k
        // costs ~0.1s of debt.
        let limiter = RateLimiter::with_burst(100_000, 10_000);
        let started = Instant::now();
        limiter.acquire(10_000).await;
        assert!(
            started.elapsed() < Duration::from_millis(50),
            "burst must be immediate"
        );
        limiter.acquire(10_000).await;
        let elapsed = started.elapsed();
        assert!(
            elapsed >= Duration::from_millis(80),
            "paced chunk too fast: {:?}",
            elapsed
        );
        assert!(
            elapsed < Duration::from_secs(2),
            "paced chunk too slow: {:?}",
            elapsed
        );
    }

    #[tokio::test]
    async fn chunk_larger_than_burst_does_not_deadlock() {
        let limiter = RateLimiter::with_burst(1_000_000, 1_000);
        let started = Instant::now();
        limiter.acquire(32_768).await;
        // Debt is (32768-1000)/1e6 ~= 32ms.
        assert!(started.elapsed() >= Duration::from_millis(20));
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn try_acquire_drops_when_bucket_empty() {
        let limiter = RateLimiter::with_burst(1_000, 1_000);
        assert!(limiter.try_acquire(600));
        assert!(!limiter.try_acquire(600), "only 400 tokens left");
        assert!(limiter.try_acquire(400));
        assert!(!limiter.try_acquire(1));
    }

    #[tokio::test]
    async fn set_rate_retunes_and_zero_disables() {
        let limiter = RateLimiter::unlimited();
        limiter.set_rate(100_000);
        assert_eq!(limiter.rate_bps(), 100_000);
        assert!(limiter.is_limited());
        limiter.set_rate(0);
        assert!(!limiter.is_limited());
        let started = Instant::now();
        limiter.acquire(1_000_000).await;
        assert!(started.elapsed() < Duration::from_millis(100));
    }

    #[tokio::test]
    async fn measured_rate_tracks_configuration() {
        // 200 KiB through a 100 KiB/s bucket with a 16 KiB burst
        // should take roughly (200-16)/100 = 1.84s. Bounds are
        // wide (loaded CI) but far from both "unlimited" and
        // "half rate".
        let limiter = RateLimiter::with_burst(100 * 1024, 16 * 1024);
        let started = Instant::now();
        let mut sent = 0usize;
        while sent < 200 * 1024 {
            limiter.acquire(16 * 1024).await;
            sent += 16 * 1024;
        }
        let elapsed = started.elapsed().as_secs_f64();
        let measured = sent as f64 / elapsed;
        assert!(
            measured < 140.0 * 1024.0,
            "measured {:.0} B/s, expected near 100 KiB/s",
            measured
        );
        assert!(
            measured > 60.0 * 1024.0,
            "measured {:.0} B/s, far below the configured rate",
            measured
        );
    }
}
