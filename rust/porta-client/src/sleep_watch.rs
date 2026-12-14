//! Lightweight cross-platform system sleep/wake detector.
//!
//! Comparing wall-clock (`SystemTime`) progress against monotonic (`Instant`)
//! progress on a regular 1-second tick detects laptop suspend/resume across
//! Linux (where `CLOCK_MONOTONIC` pauses during suspend while `CLOCK_REALTIME`
//! advances) and Windows/macOS (where the monotonic timer either pauses or
//! advances across sleep), without privileged D-Bus or OS-specific APIs.

use std::time::{Duration, Instant, SystemTime};

/// Default elapsed jump treated as a system suspend/resume event.
pub const DEFAULT_WAKE_THRESHOLD: Duration = Duration::from_secs(8);

#[derive(Debug, Clone)]
pub struct SleepWakeDetector {
    last_wall: SystemTime,
    last_mono: Instant,
    threshold: Duration,
}

impl Default for SleepWakeDetector {
    fn default() -> Self {
        Self::new(DEFAULT_WAKE_THRESHOLD)
    }
}

impl SleepWakeDetector {
    pub fn new(threshold: Duration) -> Self {
        Self {
            last_wall: SystemTime::now(),
            last_mono: Instant::now(),
            threshold,
        }
    }

    /// Samples current clocks and returns `Some(gap)` when a suspend/resume
    /// jump of at least `threshold` occurred since the previous tick.
    pub fn poll_wake_gap(&mut self) -> Option<Duration> {
        let now_wall = SystemTime::now();
        let now_mono = Instant::now();
        let wall_elapsed = now_wall.duration_since(self.last_wall).unwrap_or_default();
        let mono_elapsed = now_mono.saturating_duration_since(self.last_mono);
        self.last_wall = now_wall;
        self.last_mono = now_mono;
        detect_wake_gap(wall_elapsed, mono_elapsed, self.threshold)
    }
}

/// Pure classifier for sleep/wake clock jumps:
/// - `wall_elapsed - mono_elapsed >= threshold`: catches Linux `CLOCK_MONOTONIC`
///   pausing across S3/s2idle suspend while `SystemTime` jumps forward.
/// - `mono_elapsed >= threshold`: catches Windows/macOS timers that continue
///   counting across sleep (on a 1-second tick loop).
pub fn detect_wake_gap(
    wall_elapsed: Duration,
    mono_elapsed: Duration,
    threshold: Duration,
) -> Option<Duration> {
    let wall_ahead = wall_elapsed.saturating_sub(mono_elapsed);
    if wall_ahead >= threshold {
        Some(wall_elapsed)
    } else if mono_elapsed >= threshold {
        Some(mono_elapsed)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normal_one_second_ticks_do_not_trigger_wake() {
        let threshold = Duration::from_secs(8);
        assert_eq!(
            detect_wake_gap(Duration::from_secs(1), Duration::from_secs(1), threshold),
            None
        );
        assert_eq!(
            detect_wake_gap(
                Duration::from_millis(1200),
                Duration::from_millis(980),
                threshold
            ),
            None
        );
        // Backward NTP wall-clock adjustment yields 0 wall_elapsed, never false-triggering.
        assert_eq!(
            detect_wake_gap(Duration::ZERO, Duration::from_secs(1), threshold),
            None
        );
    }

    #[test]
    fn detects_linux_paused_monotonic_suspend_and_windows_continuous_suspend() {
        let threshold = Duration::from_secs(8);
        // Linux: CLOCK_MONOTONIC paused for 45s while SystemTime jumped 46s.
        assert_eq!(
            detect_wake_gap(Duration::from_secs(46), Duration::from_secs(1), threshold),
            Some(Duration::from_secs(46))
        );
        // Windows / macOS: monotonic timer also advanced across 20s sleep.
        assert_eq!(
            detect_wake_gap(Duration::from_secs(20), Duration::from_secs(20), threshold),
            Some(Duration::from_secs(20))
        );
    }
}
