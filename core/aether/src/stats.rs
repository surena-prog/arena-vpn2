use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

static UP: AtomicU64 = AtomicU64::new(0);
static DOWN: AtomicU64 = AtomicU64::new(0);
static ENABLED: AtomicBool = AtomicBool::new(false);

/// One reporter task per process (`BUG-2026-035`): `run_with` used to spawn an uncancellable
/// reporter loop on every core start, so each reconnect added a task that logged forever.
static REPORTER_CLAIMED: AtomicBool = AtomicBool::new(false);

/// Monotonic origin for uptime. A `OnceLock<Instant>` alone could not be reset, which made
/// `uptime_secs` the age of the process instead of the age of the session (`BUG-2026-036`).
static ORIGIN: OnceLock<Instant> = OnceLock::new();

/// Milliseconds elapsed on the monotonic origin when the current session started.
static SESSION_START_OFFSET_MS: AtomicU64 = AtomicU64::new(0);

const DEFAULT_REPORT_SECS: u64 = 60;

pub struct Counters {
    pub up: u64,
    pub down: u64,
    pub uptime: Duration,
}

fn origin() -> &'static Instant {
    ORIGIN.get_or_init(Instant::now)
}

fn elapsed_ms() -> u64 {
    u64::try_from(origin().elapsed().as_millis()).unwrap_or(u64::MAX)
}

pub fn init() {
    let on = std::env::var("AETHER_STATS")
        .map(|v| {
            matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        })
        .unwrap_or(false);

    ENABLED.store(on, Ordering::Relaxed);
    // Every core start is a new session: byte counters and the uptime origin must restart with
    // it, otherwise the app's snapshot reports the totals of every previous connection.
    reset_session();
}

/// Restarts byte counters and the uptime clock for a new session.
pub fn reset_session() {
    UP.store(0, Ordering::Relaxed);
    DOWN.store(0, Ordering::Relaxed);
    SESSION_START_OFFSET_MS.store(elapsed_ms(), Ordering::Relaxed);
}

/// Marks the active core session as stopped so the periodic `[=] up ... down ... uptime ...`
/// reporter exits cleanly instead of logging phantom ticks while disconnected or running another engine.
pub fn stop_session() {
    ENABLED.store(false, Ordering::Relaxed);
}

pub fn enabled() -> bool {
    ENABLED.load(Ordering::Relaxed)
}

pub fn add_up(bytes: usize) {
    if enabled() {
        UP.fetch_add(bytes as u64, Ordering::Relaxed);
    }
}

pub fn add_down(bytes: usize) {
    if enabled() {
        DOWN.fetch_add(bytes as u64, Ordering::Relaxed);
    }
}

pub fn snapshot() -> Counters {
    let since_start = elapsed_ms().saturating_sub(SESSION_START_OFFSET_MS.load(Ordering::Relaxed));
    Counters {
        up: UP.load(Ordering::Relaxed),
        down: DOWN.load(Ordering::Relaxed),
        uptime: Duration::from_millis(since_start),
    }
}

pub fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

pub fn format_uptime(uptime: Duration) -> String {
    let total = uptime.as_secs();
    let (days, hours, minutes, seconds) = (
        total / 86_400,
        (total % 86_400) / 3600,
        (total % 3600) / 60,
        total % 60,
    );

    if days > 0 {
        format!("{days}d {hours:02}:{minutes:02}:{seconds:02}")
    } else {
        format!("{hours:02}:{minutes:02}:{seconds:02}")
    }
}

fn report_interval() -> Duration {
    let secs = std::env::var("AETHER_STATS_SECS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|&v| v > 0)
        .map(|v| v.min(86_400))
        .unwrap_or(DEFAULT_REPORT_SECS);
    Duration::from_secs(secs)
}

/// Claims the single reporter slot. Returns `true` only for the caller that won the race.
///
/// Split out of [`spawn_reporter`] so the guard can be tested without a Tokio runtime.
pub(crate) fn claim_reporter() -> bool {
    REPORTER_CLAIMED
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_ok()
}

fn release_reporter() {
    REPORTER_CLAIMED.store(false, Ordering::Release);
}

pub fn spawn_reporter() {
    if !enabled() || !claim_reporter() {
        return;
    }

    let every = report_interval();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(every).await;
            if !enabled() {
                release_reporter();
                return;
            }
            let counters = snapshot();
            log::info!(
                "[=] up {} down {} uptime {}",
                format_bytes(counters.up),
                format_bytes(counters.down),
                format_uptime(counters.uptime)
            );
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use parking_lot::Mutex;

    /// The counters are process-wide statics, so tests that touch them must not interleave.
    static TEST_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn small_counts_stay_in_plain_bytes() {
        assert_eq!(format_bytes(0), "0 B");
        assert_eq!(format_bytes(1023), "1023 B");
    }

    #[test]
    fn larger_counts_climb_the_units() {
        assert_eq!(format_bytes(1024), "1.0 KiB");
        assert_eq!(format_bytes(1024 * 1024), "1.0 MiB");
        assert_eq!(format_bytes(5 * 1024 * 1024 * 1024), "5.0 GiB");
    }

    #[test]
    fn uptime_grows_a_day_field_only_when_it_needs_one() {
        assert_eq!(format_uptime(Duration::from_secs(0)), "00:00:00");
        assert_eq!(format_uptime(Duration::from_secs(3661)), "01:01:01");
        assert_eq!(format_uptime(Duration::from_secs(90_061)), "1d 01:01:01");
    }

    #[test]
    fn counting_is_off_until_it_is_asked_for() {
        let _guard = TEST_LOCK.lock();
        ENABLED.store(false, Ordering::Relaxed);
        assert!(!enabled());
        add_up(4096);
        assert_eq!(snapshot().up, 0);
    }

    #[test]
    fn a_new_session_restarts_counters_and_uptime() {
        let _guard = TEST_LOCK.lock();
        ENABLED.store(true, Ordering::Relaxed);
        add_up(4096);
        add_down(2048);
        assert_eq!(snapshot().up, 4096);

        reset_session();

        let after = snapshot();
        assert_eq!(after.up, 0);
        assert_eq!(after.down, 0);
        assert!(after.uptime < Duration::from_secs(5));
        ENABLED.store(false, Ordering::Relaxed);
    }

    #[test]
    fn only_the_first_caller_claims_the_reporter_slot() {
        let _guard = TEST_LOCK.lock();
        release_reporter();
        assert!(claim_reporter());
        assert!(!claim_reporter(), "a second core start must not spawn a reporter");
        release_reporter();
        assert!(claim_reporter());
        release_reporter();
    }

    #[test]
    fn stopping_the_session_disables_the_reporter() {
        let _guard = TEST_LOCK.lock();
        ENABLED.store(true, Ordering::Relaxed);
        assert!(enabled());
        stop_session();
        assert!(!enabled());
    }
}
