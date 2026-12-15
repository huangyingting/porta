//! Cross-platform system sleep/wake detector running on an independent
//! 1-second timer task so slow async operations in the main session `select!`
//! loop can never cause false wake detections or reconnect loops.
//!
//! - On Linux, reads `CLOCK_BOOTTIME - CLOCK_MONOTONIC` directly, measuring
//!   actual kernel suspend duration with zero sensitivity to NTP wall-clock steps.
//! - On other OSes (Windows/macOS), tracks elapsed monotonic `Instant` on a
//!   dedicated 1-second timer task (isolated from main-loop backpressure and NTP).

use std::time::{Duration, Instant};

use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

/// Minimum suspend gap treated as a system sleep/wake event.
pub const DEFAULT_WAKE_THRESHOLD: Duration = Duration::from_secs(8);
const POLL_INTERVAL: Duration = Duration::from_secs(1);

/// Spawns a dedicated background sleep/wake watcher that sends the detected
/// suspend duration whenever the host wakes from sleep.
pub fn spawn_wake_watcher(cancellation: CancellationToken) -> mpsc::Receiver<Duration> {
    let (tx, rx) = mpsc::channel(4);
    tokio::spawn(async move {
        let mut detector = SleepWakeDetector::default();
        let mut tick = tokio::time::interval(POLL_INTERVAL);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        tick.tick().await;
        loop {
            tokio::select! {
                _ = cancellation.cancelled() => return,
                _ = tick.tick() => {
                    if let Some(gap) = detector.poll_wake_gap() {
                        let _ = tx.try_send(gap);
                    }
                }
            }
        }
    });
    rx
}

#[derive(Debug, Clone)]
pub struct SleepWakeDetector {
    #[cfg(target_os = "linux")]
    last_suspend_offset: Option<Duration>,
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
            #[cfg(target_os = "linux")]
            last_suspend_offset: linux_suspend_offset(),
            last_mono: Instant::now(),
            threshold,
        }
    }

    pub fn poll_wake_gap(&mut self) -> Option<Duration> {
        let now_mono = Instant::now();
        let mono_elapsed = now_mono.saturating_duration_since(self.last_mono);
        self.last_mono = now_mono;

        #[cfg(target_os = "linux")]
        {
            if let Some(current_offset) = linux_suspend_offset() {
                let prev = self.last_suspend_offset.replace(current_offset);
                return prev.and_then(|before| {
                    detect_linux_suspend_gap(before, current_offset, self.threshold)
                });
            }
        }

        detect_monotonic_gap(mono_elapsed, self.threshold)
    }
}

#[cfg(target_os = "linux")]
fn linux_suspend_offset() -> Option<Duration> {
    let mut boot = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    let mut mono = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: valid pointers to stack `timespec` structs.
    let rc_boot = unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut boot) };
    let rc_mono = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut mono) };
    if rc_boot != 0 || rc_mono != 0 || boot.tv_sec < 0 || mono.tv_sec < 0 {
        return None;
    }
    let boot_dur = Duration::new(
        boot.tv_sec as u64,
        boot.tv_nsec.clamp(0, 999_999_999) as u32,
    );
    let mono_dur = Duration::new(
        mono.tv_sec as u64,
        mono.tv_nsec.clamp(0, 999_999_999) as u32,
    );
    Some(boot_dur.saturating_sub(mono_dur))
}

/// Pure Linux suspend-gap classifier (`CLOCK_BOOTTIME - CLOCK_MONOTONIC` delta).
/// Completely immune to NTP wall-clock jumps and task backpressure.
pub fn detect_linux_suspend_gap(
    previous_offset: Duration,
    current_offset: Duration,
    threshold: Duration,
) -> Option<Duration> {
    let delta = current_offset.saturating_sub(previous_offset);
    (delta >= threshold).then_some(delta)
}

/// Pure monotonic timer-gap classifier used on Windows/macOS dedicated 1s timer tasks.
pub fn detect_monotonic_gap(mono_elapsed: Duration, threshold: Duration) -> Option<Duration> {
    (mono_elapsed >= threshold).then_some(mono_elapsed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normal_ticks_and_small_jitter_do_not_trigger_wake() {
        let threshold = Duration::from_secs(8);
        assert_eq!(
            detect_linux_suspend_gap(Duration::from_secs(10), Duration::from_secs(10), threshold),
            None
        );
        assert_eq!(
            detect_linux_suspend_gap(Duration::from_secs(10), Duration::from_secs(12), threshold),
            None
        );
        assert_eq!(
            detect_monotonic_gap(Duration::from_secs(1), threshold),
            None
        );
        assert_eq!(
            detect_monotonic_gap(Duration::from_secs(3), threshold),
            None
        );
    }

    #[test]
    fn detects_linux_boottime_suspend_and_windows_monotonic_suspend() {
        let threshold = Duration::from_secs(8);
        // Linux: CLOCK_BOOTTIME advanced 45s ahead of CLOCK_MONOTONIC during S3 suspend.
        assert_eq!(
            detect_linux_suspend_gap(Duration::from_secs(10), Duration::from_secs(55), threshold),
            Some(Duration::from_secs(45))
        );
        // Windows / macOS dedicated timer task stalled 20s across system sleep.
        assert_eq!(
            detect_monotonic_gap(Duration::from_secs(20), threshold),
            Some(Duration::from_secs(20))
        );
    }
}
