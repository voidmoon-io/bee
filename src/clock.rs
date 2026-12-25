//! Shared monotonic + wall-clock seam (inspired by Blood's `needs { std.sys.Clock }` /
//! `provide { std.sys.Clock.Fixed }` pattern).
//!
//! Production state machines default to [`SystemClock`]; tests inject [`ManualClock`] to move
//! monotonic and wall time deterministically with zero wall-clock sleeps.

use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// One paired reading of the monotonic and wall clocks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Moment {
    /// Monotonic clock for durations, deadlines, and sliding windows.
    pub instant: Instant,
    /// Wall clock in whole Unix seconds (clamped to `0` if before the Unix epoch).
    pub unix_secs: i64,
    /// Wall clock in whole Unix milliseconds (clamped to `0` if before the Unix epoch).
    pub unix_ms: u64,
}

/// Time source injected into stateful harness components so tests never depend on wall-clock sleeps.
pub trait Clock: Send + Sync + fmt::Debug {
    /// Sample both monotonic and wall time together.
    fn now(&self) -> Moment;

    /// Sample the monotonic clock.
    fn now_instant(&self) -> Instant {
        self.now().instant
    }

    /// Sample the wall clock in whole Unix seconds.
    fn now_unix_secs(&self) -> i64 {
        self.now().unix_secs
    }

    /// Sample the wall clock in whole Unix milliseconds.
    fn now_unix_ms(&self) -> u64 {
        self.now().unix_ms
    }
}

/// Shared handle to a [`Clock`] implementation.
pub type SharedClock = Arc<dyn Clock>;

/// Real host clock backed by [`Instant::now`] and [`SystemTime::now`].
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl SystemClock {
    /// Return a shared handle to the host system clock.
    pub fn shared() -> SharedClock {
        Arc::new(Self)
    }
}

impl Clock for SystemClock {
    fn now(&self) -> Moment {
        let instant = Instant::now();
        let since_epoch = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let unix_secs = i64::try_from(since_epoch.as_secs()).unwrap_or(i64::MAX);
        let unix_ms = u64::try_from(since_epoch.as_millis()).unwrap_or(u64::MAX);
        Moment {
            instant,
            unix_secs,
            unix_ms,
        }
    }
}

/// Deterministic clock driven explicitly by tests.
///
/// Cloning a [`ManualClock`] shares the underlying instant so advancing one handle moves the
/// clock observed by every component holding a clone or [`SharedClock`] view of it.
#[derive(Debug, Clone)]
pub struct ManualClock {
    state: Arc<Mutex<ManualTime>>,
}

#[derive(Debug)]
struct ManualTime {
    instant: Instant,
    wall: Duration,
}

impl ManualClock {
    /// Construct a manual clock starting at `unix_secs` seconds past the Unix epoch.
    pub fn at_unix_secs(unix_secs: i64) -> Self {
        let unix_ms = u64::try_from(unix_secs.max(0))
            .unwrap_or(0)
            .saturating_mul(1_000);
        Self::at_unix_ms(unix_ms)
    }

    /// Construct a manual clock starting at `unix_ms` milliseconds past the Unix epoch.
    pub fn at_unix_ms(unix_ms: u64) -> Self {
        Self {
            state: Arc::new(Mutex::new(ManualTime {
                instant: Instant::now(),
                wall: Duration::from_millis(unix_ms),
            })),
        }
    }

    /// Wrap this handle as a [`SharedClock`] for injection.
    pub fn shared(&self) -> SharedClock {
        Arc::new(self.clone())
    }

    /// Advance both monotonic and wall time by `delta`.
    pub fn advance(&self, delta: Duration) {
        let mut guard = self.state.lock().expect("manual clock lock poisoned");
        guard.instant += delta;
        guard.wall = guard.wall.saturating_add(delta);
    }

    /// Advance both monotonic and wall time by `secs` whole seconds.
    pub fn advance_secs(&self, secs: u64) {
        self.advance(Duration::from_secs(secs));
    }

    /// Advance both monotonic and wall time by `ms` milliseconds.
    pub fn advance_ms(&self, ms: u64) {
        self.advance(Duration::from_millis(ms));
    }

    /// Jump the wall clock to `unix_ms` without moving the monotonic clock backwards.
    pub fn set_unix_ms(&self, unix_ms: u64) {
        let mut guard = self.state.lock().expect("manual clock lock poisoned");
        guard.wall = Duration::from_millis(unix_ms);
    }
}

impl Clock for ManualClock {
    fn now(&self) -> Moment {
        let guard = self.state.lock().expect("manual clock lock poisoned");
        Moment {
            instant: guard.instant,
            unix_secs: i64::try_from(guard.wall.as_secs()).unwrap_or(i64::MAX),
            unix_ms: u64::try_from(guard.wall.as_millis()).unwrap_or(u64::MAX),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manual_clock_advances_monotonic_and_wall_time_together() {
        let clock = ManualClock::at_unix_secs(1_700_000_000);
        let shared = clock.shared();
        let t0 = shared.now();

        clock.advance_ms(450);
        assert_eq!(shared.now_unix_secs(), 1_700_000_000);
        assert_eq!(shared.now_unix_ms(), 1_700_000_000_450);

        clock.advance_ms(600);
        let t1 = shared.now();
        assert_eq!(t1.unix_secs, 1_700_000_001);
        assert_eq!(t1.unix_ms, 1_700_000_001_050);
        assert_eq!(
            t1.instant.duration_since(t0.instant),
            Duration::from_millis(1_050)
        );
    }

    #[test]
    fn manual_clock_clamps_before_epoch_and_retains_fractional_milliseconds() {
        let clock = ManualClock::at_unix_secs(-1);
        assert_eq!(clock.now_unix_secs(), 0);
        clock.advance(Duration::from_micros(500));
        clock.advance(Duration::from_micros(500));
        assert_eq!(clock.now_unix_ms(), 1);
    }

    #[test]
    fn manual_clock_wall_jump_preserves_monotonic_instant() {
        let clock = ManualClock::at_unix_secs(1_700_000_000);
        let before = clock.now_instant();
        clock.set_unix_ms(1_700_000_123_456);
        assert_eq!(clock.now_instant(), before);
        assert_eq!(clock.now_unix_secs(), 1_700_000_123);
        assert_eq!(clock.now_unix_ms(), 1_700_000_123_456);
    }

    #[test]
    fn system_clock_samples_reasonable_timestamps() {
        let sys = SystemClock::shared();
        let m = sys.now();
        assert!(m.unix_secs > 1_700_000_000);
        assert!(m.unix_ms >= (m.unix_secs as u64) * 1_000);
    }
}
