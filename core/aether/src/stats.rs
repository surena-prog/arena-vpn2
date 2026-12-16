use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

static UP: AtomicU64 = AtomicU64::new(0);
static DOWN: AtomicU64 = AtomicU64::new(0);
static ENABLED: AtomicBool = AtomicBool::new(false);
static START: Mutex<Option<Instant>> = Mutex::new(None);
static LAST_ACTIVITY_MS: AtomicU64 = AtomicU64::new(0);
static RATE: Mutex<Option<RateSample>> = Mutex::new(None);
static REPORTER_CLAIMED: AtomicBool = AtomicBool::new(false);

const DEFAULT_REPORT_SECS: u64 = 60;

pub struct Counters {
    pub up: u64,
    pub down: u64,
    pub uptime: Duration,
    pub tx_bps: u64,
    pub rx_bps: u64,
    pub idle_secs: u64,
}

#[derive(Debug, Clone, Copy)]
struct RateSample {
    at: Instant,
    up: u64,
    down: u64,
    tx_bps: u64,
    rx_bps: u64,
}

impl RateSample {
    fn new(at: Instant) -> Self {
        Self {
            at,
            up: 0,
            down: 0,
            tx_bps: 0,
            rx_bps: 0,
        }
    }

    fn rates(&mut self, up: u64, down: u64) -> (u64, u64) {
        let dt = self.at.elapsed();
        if dt >= Duration::from_millis(250) {
            let secs = dt.as_secs_f64();
            self.tx_bps = ((up.saturating_sub(self.up)) as f64 / secs) as u64;
            self.rx_bps = ((down.saturating_sub(self.down)) as f64 / secs) as u64;
            self.at = Instant::now();
            self.up = up;
            self.down = down;
        }
        (self.tx_bps, self.rx_bps)
    }
}

pub(crate) struct StatsState {
    up: AtomicU64,
    down: AtomicU64,
    enabled: AtomicBool,
    start: Mutex<Instant>,
    last_activity_ms: AtomicU64,
    rate: Mutex<RateSample>,
}

impl StatsState {
    pub(crate) fn new(enabled: bool) -> Self {
        let now = Instant::now();
        Self {
            up: AtomicU64::new(0),
            down: AtomicU64::new(0),
            enabled: AtomicBool::new(enabled),
            start: Mutex::new(now),
            last_activity_ms: AtomicU64::new(0),
            rate: Mutex::new(RateSample::new(now)),
        }
    }

    pub(crate) fn reset(&self, enabled: bool) {
        let now = Instant::now();
        self.enabled.store(enabled, Ordering::Relaxed);
        self.up.store(0, Ordering::Relaxed);
        self.down.store(0, Ordering::Relaxed);
        self.last_activity_ms.store(0, Ordering::Relaxed);
        *self.start.lock().unwrap_or_else(PoisonError::into_inner) = now;
        *self.rate.lock().unwrap_or_else(PoisonError::into_inner) = RateSample::new(now);
    }

    fn touch_activity(&self) {
        let elapsed_ms = self
            .start
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .elapsed()
            .as_millis() as u64;
        self.last_activity_ms.store(elapsed_ms, Ordering::Relaxed);
    }

    pub(crate) fn add_up(&self, bytes: usize) {
        if bytes > 0 && self.enabled.load(Ordering::Relaxed) {
            self.up.fetch_add(bytes as u64, Ordering::Relaxed);
            self.touch_activity();
        }
    }

    pub(crate) fn add_down(&self, bytes: usize) {
        if bytes > 0 && self.enabled.load(Ordering::Relaxed) {
            self.down.fetch_add(bytes as u64, Ordering::Relaxed);
            self.touch_activity();
        }
    }

    pub(crate) fn idle_duration(&self) -> Duration {
        let uptime_ms = self
            .start
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .elapsed()
            .as_millis() as u64;
        let last = self.last_activity_ms.load(Ordering::Relaxed);
        Duration::from_millis(uptime_ms.saturating_sub(last))
    }

    pub(crate) fn snapshot(&self) -> Counters {
        let up = self.up.load(Ordering::Relaxed);
        let down = self.down.load(Ordering::Relaxed);
        let uptime = self
            .start
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .elapsed();
        let last = self.last_activity_ms.load(Ordering::Relaxed);
        let idle_secs = (uptime.as_millis() as u64).saturating_sub(last) / 1000;

        let (tx_bps, rx_bps) = {
            let mut sample = self.rate.lock().unwrap_or_else(PoisonError::into_inner);
            sample.rates(up, down)
        };

        Counters {
            up,
            down,
            uptime,
            tx_bps,
            rx_bps,
            idle_secs,
        }
    }
}

pub fn init() {
    let on = crate::settings::flag("AETHER_STATS") || crate::control::api_configured();
    if let Some(ctx) = crate::context::current() {
        ctx.stats.reset(true);
        return;
    }

    ENABLED.store(on, Ordering::Relaxed);
    reset_session();
}

/// Restarts counters and uptime for the next embedded legacy session.
pub fn reset_session() {
    if let Some(ctx) = crate::context::current() {
        ctx.stats.reset(true);
        return;
    }
    let now = Instant::now();
    UP.store(0, Ordering::Relaxed);
    DOWN.store(0, Ordering::Relaxed);
    LAST_ACTIVITY_MS.store(0, Ordering::Relaxed);
    *START.lock().unwrap_or_else(PoisonError::into_inner) = Some(now);
    *RATE.lock().unwrap_or_else(PoisonError::into_inner) = Some(RateSample::new(now));
}

/// Stops global legacy reporting when the last embedded core exits.
pub fn stop_session() {
    if let Some(ctx) = crate::context::current() {
        ctx.stats.enabled.store(false, Ordering::Relaxed);
        return;
    }
    ENABLED.store(false, Ordering::Relaxed);
}

pub fn enabled() -> bool {
    if let Some(ctx) = crate::context::current() {
        return ctx.stats.enabled.load(Ordering::Relaxed);
    }
    ENABLED.load(Ordering::Relaxed)
}

pub fn add_up(bytes: usize) {
    if let Some(ctx) = crate::context::current() {
        ctx.stats.add_up(bytes);
        return;
    }
    if enabled() && bytes > 0 {
        UP.fetch_add(bytes as u64, Ordering::Relaxed);
        if let Some(start) = *START.lock().unwrap_or_else(PoisonError::into_inner) {
            LAST_ACTIVITY_MS.store(start.elapsed().as_millis() as u64, Ordering::Relaxed);
        }
    }
}

pub fn add_down(bytes: usize) {
    if let Some(ctx) = crate::context::current() {
        ctx.stats.add_down(bytes);
        return;
    }
    if enabled() && bytes > 0 {
        DOWN.fetch_add(bytes as u64, Ordering::Relaxed);
        if let Some(start) = *START.lock().unwrap_or_else(PoisonError::into_inner) {
            LAST_ACTIVITY_MS.store(start.elapsed().as_millis() as u64, Ordering::Relaxed);
        }
    }
}

pub fn idle_duration() -> Duration {
    if let Some(ctx) = crate::context::current() {
        return ctx.stats.idle_duration();
    }
    let uptime_ms = START
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .map(|s| s.elapsed().as_millis() as u64)
        .unwrap_or(0);
    let last = LAST_ACTIVITY_MS.load(Ordering::Relaxed);
    Duration::from_millis(uptime_ms.saturating_sub(last))
}

pub fn snapshot() -> Counters {
    if let Some(ctx) = crate::context::current() {
        return ctx.stats.snapshot();
    }
    let uptime = START
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .map(|start| start.elapsed())
        .unwrap_or_default();
    let last = LAST_ACTIVITY_MS.load(Ordering::Relaxed);
    let up = UP.load(Ordering::Relaxed);
    let down = DOWN.load(Ordering::Relaxed);
    let (tx_bps, rx_bps) = {
        let mut sample = RATE.lock().unwrap_or_else(PoisonError::into_inner);
        sample
            .get_or_insert_with(|| RateSample::new(Instant::now()))
            .rates(up, down)
    };
    Counters {
        up,
        down,
        uptime,
        tx_bps,
        rx_bps,
        idle_secs: (uptime.as_millis() as u64).saturating_sub(last) / 1000,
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
    let secs = crate::settings::var("AETHER_STATS_SECS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|&v| v > 0)
        .map(|v| v.min(86_400))
        .unwrap_or(DEFAULT_REPORT_SECS);
    Duration::from_secs(secs)
}

struct ReporterClaim(bool);

impl Drop for ReporterClaim {
    fn drop(&mut self) {
        if self.0 {
            REPORTER_CLAIMED.store(false, Ordering::Release);
        }
    }
}

pub fn spawn_reporter() -> Option<tokio::task::AbortHandle> {
    if !crate::settings::flag("AETHER_STATS") {
        return None;
    }
    let legacy = crate::context::current().is_none();
    if legacy
        && REPORTER_CLAIMED
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
    {
        return None;
    }
    let claim = ReporterClaim(legacy);
    let every = report_interval();
    let reporter = crate::context::spawn(async move {
        let _claim = claim;
        loop {
            tokio::time::sleep(every).await;
            if !enabled() {
                return;
            }
            let counters = snapshot();
            let dns = crate::resolver::stats_snapshot();
            if dns.total() > 0 {
                log::info!(
                    "[=] up {} down {} uptime {} | dns hit={} miss={} stale={} fail={} avg={}ms",
                    format_bytes(counters.up),
                    format_bytes(counters.down),
                    format_uptime(counters.uptime),
                    dns.hits,
                    dns.misses,
                    dns.stale_hits,
                    dns.failovers,
                    dns.avg_rtt_ms
                );
            } else {
                log::info!(
                    "[=] up {} down {} uptime {}",
                    format_bytes(counters.up),
                    format_bytes(counters.down),
                    format_uptime(counters.uptime)
                );
            }
        }
    });
    Some(reporter.abort_handle())
}

#[cfg(test)]
mod tests {
    use super::*;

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

    static TEST_LOCK: parking_lot::Mutex<()> = parking_lot::Mutex::new(());

    #[test]
    fn counting_is_off_until_it_is_asked_for() {
        let _guard = TEST_LOCK.lock();
        ENABLED.store(false, Ordering::Relaxed);
        assert!(!enabled());
        add_up(4096);
        assert_eq!(snapshot().up, 0);
    }

    #[test]
    fn embedded_session_restarts_counters_and_uptime() {
        let _guard = TEST_LOCK.lock();
        ENABLED.store(true, Ordering::Relaxed);
        reset_session();
        add_up(4096);
        add_down(2048);
        assert_eq!(snapshot().up, 4096);
        reset_session();
        let after = snapshot();
        assert_eq!(after.up, 0);
        assert_eq!(after.down, 0);
        assert!(after.uptime < Duration::from_secs(5));
        stop_session();
        assert!(!enabled());
    }
}
