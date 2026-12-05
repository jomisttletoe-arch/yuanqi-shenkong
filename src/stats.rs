//! Traffic counters and bounded rate history.
//!
//! Every control connection can carry an `Arc<TrafficCounters>`.
//! Counting happens at the raw TCP socket, below TLS (see
//! [`crate::tls::CountingStream`]): `up` is ciphertext bytes written
//! to the peer and `down` is ciphertext bytes read, handshake and
//! record overhead included, each byte counted exactly once. It is
//! two relaxed atomic adds per socket read/write — no locks, no
//! allocation, and it never touches the bounded frame channels, so
//! the backpressure design in [`crate::sink`] is unchanged.
//!
//! A counter may have a parent: adds propagate to it. The server
//! uses that for a process-wide total (parent) fed by one counter
//! per connection (child); the GUI keeps one counter per role
//! (operator session, tunnel client) and aggregates snapshots.
//!
//! [`RateHistory`] turns cumulative snapshots sampled about once a
//! second into up/down rates with a fixed-size ring of recent
//! samples, so a live traffic graph never grows memory.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

/// Cumulative byte totals for one connection (or an aggregate).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct TrafficSnapshot {
    /// Ciphertext bytes written to the peer's socket.
    pub up_bytes: u64,
    /// Ciphertext bytes read from the peer's socket.
    pub down_bytes: u64,
}

impl TrafficSnapshot {
    pub fn total_bytes(&self) -> u64 {
        self.up_bytes.saturating_add(self.down_bytes)
    }

    /// Sum of two snapshots (e.g. operator + client in the GUI).
    pub fn combined(&self, other: TrafficSnapshot) -> TrafficSnapshot {
        TrafficSnapshot {
            up_bytes: self.up_bytes.saturating_add(other.up_bytes),
            down_bytes: self.down_bytes.saturating_add(other.down_bytes),
        }
    }
}

/// Shared, lock-free byte counters for one control connection.
#[derive(Debug, Default)]
pub struct TrafficCounters {
    up_bytes: AtomicU64,
    down_bytes: AtomicU64,
    parent: Option<Arc<TrafficCounters>>,
}

impl TrafficCounters {
    pub fn new() -> Arc<Self> {
        Arc::new(TrafficCounters::default())
    }

    /// A counter whose adds also land in `parent` (per-connection
    /// child feeding a process-wide total).
    pub fn child_of(parent: Arc<TrafficCounters>) -> Arc<Self> {
        Arc::new(TrafficCounters {
            up_bytes: AtomicU64::new(0),
            down_bytes: AtomicU64::new(0),
            parent: Some(parent),
        })
    }

    pub fn add_up(&self, bytes: u64) {
        if bytes == 0 {
            return;
        }
        self.up_bytes.fetch_add(bytes, Ordering::Relaxed);
        if let Some(parent) = &self.parent {
            parent.add_up(bytes);
        }
    }

    pub fn add_down(&self, bytes: u64) {
        if bytes == 0 {
            return;
        }
        self.down_bytes.fetch_add(bytes, Ordering::Relaxed);
        if let Some(parent) = &self.parent {
            parent.add_down(bytes);
        }
    }

    pub fn snapshot(&self) -> TrafficSnapshot {
        TrafficSnapshot {
            up_bytes: self.up_bytes.load(Ordering::Relaxed),
            down_bytes: self.down_bytes.load(Ordering::Relaxed),
        }
    }
}

/// One rate sample: bytes per second in each direction.
#[derive(Debug, Default, Clone, Copy, PartialEq)]
pub struct RateSample {
    pub up_bps: f64,
    pub down_bps: f64,
}

/// Default graph window: two minutes at one sample per second.
pub const DEFAULT_HISTORY_CAP: usize = 120;

/// Hard cap on any single rate sample (bytes/sec, per direction).
/// A sampler hiccup — two snapshots microseconds apart with a
/// bulk transfer's worth of bytes between them — would otherwise
/// divide into an astronomic rate that poisons `peak_bps` and the
/// graph scale for the rest of the session. 4 GiB/s (32 Gbit/s)
/// is far above anything this tunnel carries; a sample at the cap
/// still reads as "very fast", just not as a broken axis.
pub const MAX_RATE_BPS: f64 = 4.0 * 1024.0 * 1024.0 * 1024.0;

/// Bounded history of recent rates derived from cumulative
/// snapshots. Feed it [`TrafficSnapshot`]s with the elapsed seconds
/// since the previous sample; it keeps at most `cap` samples.
#[derive(Debug, Clone)]
pub struct RateHistory {
    cap: usize,
    samples: VecDeque<RateSample>,
    last: Option<TrafficSnapshot>,
    current: RateSample,
    peak_bps: f64,
}

impl Default for RateHistory {
    fn default() -> Self {
        RateHistory::new(DEFAULT_HISTORY_CAP)
    }
}

impl RateHistory {
    pub fn new(cap: usize) -> Self {
        RateHistory {
            cap: cap.max(1),
            samples: VecDeque::with_capacity(cap.max(1)),
            last: None,
            current: RateSample::default(),
            peak_bps: 0.0,
        }
    }

    /// Record one cumulative snapshot taken `elapsed_secs` after
    /// the previous one. The first snapshot only sets the baseline
    /// (rate 0). Counter resets (a fresh connection reusing the
    /// history) clamp to 0 instead of going negative, and a
    /// non-positive or non-finite elapsed time is ignored so a
    /// stalled sampler cannot produce a spike.
    pub fn sample(&mut self, snapshot: TrafficSnapshot, elapsed_secs: f64) -> RateSample {
        let rate = match self.last {
            Some(prev) if elapsed_secs > 0.0 && elapsed_secs.is_finite() => RateSample {
                up_bps: (snapshot.up_bytes.saturating_sub(prev.up_bytes) as f64 / elapsed_secs)
                    .min(MAX_RATE_BPS),
                down_bps: (snapshot.down_bytes.saturating_sub(prev.down_bytes) as f64
                    / elapsed_secs)
                    .min(MAX_RATE_BPS),
            },
            _ => RateSample::default(),
        };
        self.last = Some(snapshot);
        self.current = rate;
        self.peak_bps = self.peak_bps.max(rate.up_bps).max(rate.down_bps);
        if self.samples.len() == self.cap {
            self.samples.pop_front();
        }
        self.samples.push_back(rate);
        rate
    }

    /// Most recent sample (zeros before the second snapshot).
    pub fn current(&self) -> RateSample {
        self.current
    }

    /// Samples oldest-first, at most `cap` of them.
    pub fn samples(&self) -> &VecDeque<RateSample> {
        &self.samples
    }

    pub fn cap(&self) -> usize {
        self.cap
    }

    /// Highest rate seen in either direction since creation.
    /// Never above [`MAX_RATE_BPS`]: samples are capped on the
    /// way in, and the cap is re-applied here so the peak can
    /// never report an uncapped value.
    pub fn peak_bps(&self) -> f64 {
        self.peak_bps.min(MAX_RATE_BPS)
    }

    /// Highest rate in the retained window (graph scale).
    pub fn window_peak_bps(&self) -> f64 {
        self.samples
            .iter()
            .fold(0.0_f64, |m, s| m.max(s.up_bps).max(s.down_bps))
    }
}

/// Human-readable byte count: `512 B`, `1.5 KiB`, `23.4 MiB`, …
pub fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 6] = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{} B", bytes)
    } else if value >= 100.0 {
        format!("{:.0} {}", value, UNITS[unit])
    } else {
        format!("{:.1} {}", value, UNITS[unit])
    }
}

/// Human-readable rate: `0 B/s`, `1.5 KiB/s`, …
pub fn format_rate(bps: f64) -> String {
    if !bps.is_finite() || bps <= 0.0 {
        return "0 B/s".to_string();
    }
    format!("{}/s", format_bytes(bps.round() as u64))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counters_accumulate_and_propagate_to_parent() {
        let total = TrafficCounters::new();
        let a = TrafficCounters::child_of(total.clone());
        let b = TrafficCounters::child_of(total.clone());
        a.add_up(100);
        a.add_down(40);
        b.add_up(23);
        b.add_down(0); // no-op
        assert_eq!(
            a.snapshot(),
            TrafficSnapshot {
                up_bytes: 100,
                down_bytes: 40
            }
        );
        assert_eq!(
            total.snapshot(),
            TrafficSnapshot {
                up_bytes: 123,
                down_bytes: 40
            }
        );
        assert_eq!(total.snapshot().total_bytes(), 163);
    }

    #[test]
    fn snapshot_combined_sums_both_directions() {
        let x = TrafficSnapshot {
            up_bytes: 1,
            down_bytes: 2,
        };
        let y = TrafficSnapshot {
            up_bytes: 30,
            down_bytes: 40,
        };
        assert_eq!(
            x.combined(y),
            TrafficSnapshot {
                up_bytes: 31,
                down_bytes: 42
            }
        );
    }

    #[test]
    fn rate_history_computes_rates_and_stays_bounded() {
        let mut h = RateHistory::new(3);
        // Baseline sample: no rate yet.
        let r = h.sample(
            TrafficSnapshot {
                up_bytes: 1000,
                down_bytes: 2000,
            },
            1.0,
        );
        assert_eq!(r, RateSample::default());
        // +3000 up, +500 down over 2 s.
        let r = h.sample(
            TrafficSnapshot {
                up_bytes: 4000,
                down_bytes: 2500,
            },
            2.0,
        );
        assert_eq!(r.up_bps, 1500.0);
        assert_eq!(r.down_bps, 250.0);
        assert_eq!(h.current(), r);
        assert_eq!(h.peak_bps(), 1500.0);
        // Push past the cap: oldest samples fall off.
        for i in 0..10u64 {
            h.sample(
                TrafficSnapshot {
                    up_bytes: 4000 + i * 100,
                    down_bytes: 2500,
                },
                1.0,
            );
        }
        assert_eq!(h.samples().len(), 3);
        assert_eq!(h.cap(), 3);
    }

    #[test]
    fn rate_history_clamps_resets_and_bad_elapsed() {
        let mut h = RateHistory::new(10);
        h.sample(
            TrafficSnapshot {
                up_bytes: 5000,
                down_bytes: 5000,
            },
            1.0,
        );
        // Counter reset (new connection): rates clamp to 0.
        let r = h.sample(
            TrafficSnapshot {
                up_bytes: 10,
                down_bytes: 10,
            },
            1.0,
        );
        assert_eq!(r, RateSample::default());
        // Zero / NaN elapsed: no spike, baseline still advances.
        let r = h.sample(
            TrafficSnapshot {
                up_bytes: 1_000_000,
                down_bytes: 10,
            },
            0.0,
        );
        assert_eq!(r, RateSample::default());
        let r = h.sample(
            TrafficSnapshot {
                up_bytes: 1_000_100,
                down_bytes: 10,
            },
            f64::NAN,
        );
        assert_eq!(r, RateSample::default());
        // Next sane sample measures from the advanced baseline.
        let r = h.sample(
            TrafficSnapshot {
                up_bytes: 1_001_100,
                down_bytes: 10,
            },
            1.0,
        );
        assert_eq!(r.up_bps, 1000.0);
    }

    #[test]
    fn rate_history_caps_peak_against_tiny_elapsed() {
        let mut h = RateHistory::new(10);
        h.sample(TrafficSnapshot::default(), 1.0);
        // A bulk delta over a microsecond-scale elapsed would
        // divide into ~1e15 B/s; the sample, current, window
        // peak and all-time peak must all stay at the cap.
        let r = h.sample(
            TrafficSnapshot {
                up_bytes: 1_000_000_000,
                down_bytes: 500_000_000,
            },
            0.000_001,
        );
        assert_eq!(r.up_bps, MAX_RATE_BPS);
        assert_eq!(r.down_bps, MAX_RATE_BPS);
        assert_eq!(h.current().up_bps, MAX_RATE_BPS);
        assert_eq!(h.peak_bps(), MAX_RATE_BPS);
        assert_eq!(h.window_peak_bps(), MAX_RATE_BPS);
        // A later sane sample does not raise the peak past it.
        h.sample(
            TrafficSnapshot {
                up_bytes: 1_000_001_000,
                down_bytes: 500_000_000,
            },
            1.0,
        );
        assert_eq!(h.peak_bps(), MAX_RATE_BPS);
    }

    #[test]
    fn format_bytes_and_rate_are_readable() {
        assert_eq!(format_bytes(0), "0 B");
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(1536), "1.5 KiB");
        assert_eq!(format_bytes(1024 * 1024), "1.0 MiB");
        assert_eq!(format_bytes(250 * 1024 * 1024), "250 MiB");
        assert_eq!(format_rate(0.0), "0 B/s");
        assert_eq!(format_rate(-5.0), "0 B/s");
        assert_eq!(format_rate(1536.0), "1.5 KiB/s");
    }
}
