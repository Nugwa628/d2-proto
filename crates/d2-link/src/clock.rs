//! Authorization and fence clocks, plus the fence-deadline, startup-hold and hub-offset helpers (spec §5.6, §R4.4, §R5.2).

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

/// How far past `auth_now` the out-of-band auth ceiling is persisted.
pub const AUTH_CEILING_LOOKAHEAD_MS: u64 = 2_000;
/// A wall clock this far behind the anchor counts as regressed.
pub const WALL_REGRESSION_TOLERANCE_MS: u64 = 1_000;

/// `GREATEST(db watermark, file ceiling, wall clock)`: where the authorization clock starts after a restart.
pub fn restart_anchor(db_watermark_ms: u64, file_ceiling_ms: u64, wall_ms: u64) -> u64 {
    db_watermark_ms.max(file_ceiling_ms).max(wall_ms)
}

/// The ceiling to persist before using `auth_now_ms`.
pub fn next_ceiling_ms(auth_now_ms: u64) -> u64 {
    auth_now_ms.saturating_add(AUTH_CEILING_LOOKAHEAD_MS)
}

/// The hub's monotone authorization clock in milliseconds.
pub trait AuthClock: Send + Sync {
    fn now_ms(&self) -> u64;
}

/// Anchored once at startup, then advanced only by the monotonic clock, so wall-clock steps have no effect.
#[derive(Debug)]
pub struct SystemAuthClock {
    anchor_ms: u64,
    started: Instant,
}

impl SystemAuthClock {
    pub fn new(watermark_ms: u64, ceiling_ms: u64, wall_ms: u64) -> Self {
        Self {
            anchor_ms: restart_anchor(watermark_ms, ceiling_ms, wall_ms),
            started: Instant::now(),
        }
    }

    pub fn anchor_ms(&self) -> u64 {
        self.anchor_ms
    }

    /// Whether `wall_ms` is behind the anchor by more than the tolerance.
    pub fn wall_regressed(&self, wall_ms: u64) -> bool {
        wall_ms.saturating_add(WALL_REGRESSION_TOLERANCE_MS) < self.anchor_ms
    }
}

impl AuthClock for SystemAuthClock {
    fn now_ms(&self) -> u64 {
        let elapsed = Instant::now().saturating_duration_since(self.started);
        self.anchor_ms
            .saturating_add(u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX))
    }
}

/// A steppable authorization clock for deterministic tests; clones share one time.
#[derive(Clone, Debug, Default)]
pub struct VirtualAuthClock(Arc<AtomicU64>);

impl VirtualAuthClock {
    pub fn new(start_ms: u64) -> Self {
        Self(Arc::new(AtomicU64::new(start_ms)))
    }

    pub fn advance_ms(&self, delta_ms: u64) -> u64 {
        let prev = self
            .0
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |v| {
                Some(v.saturating_add(delta_ms))
            })
            .unwrap_or_default();
        prev.saturating_add(delta_ms)
    }

    /// Moves the clock to `ms` unless it is already later; returns the resulting time.
    pub fn set_monotonic_ms(&self, ms: u64) -> u64 {
        self.0.fetch_max(ms, Ordering::SeqCst).max(ms)
    }

    /// See [`restart_anchor`].
    pub fn restart_anchor(db_watermark_ms: u64, file_ceiling_ms: u64, new_wall_ms: u64) -> u64 {
        restart_anchor(db_watermark_ms, file_ceiling_ms, new_wall_ms)
    }

    /// Models a hub restart: the clock restarts at the anchor, even when that is earlier than before.
    pub fn restart(&self, db_watermark_ms: u64, file_ceiling_ms: u64, new_wall_ms: u64) -> u64 {
        let anchor = restart_anchor(db_watermark_ms, file_ceiling_ms, new_wall_ms);
        self.0.store(anchor, Ordering::SeqCst);
        anchor
    }
}

impl AuthClock for VirtualAuthClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

/// The node's fence clock in milliseconds; it must not jump with the wall clock.
pub trait FenceClock: Send + Sync {
    fn now_ms(&self) -> u64;
}

/// The OS clock that keeps counting while the machine is suspended; the only `unsafe` in this crate.
#[cfg(any(all(target_os = "linux", target_pointer_width = "64"), windows))]
mod os_boot_clock {
    #[cfg(all(target_os = "linux", target_pointer_width = "64"))]
    mod imp {
        const CLOCK_BOOTTIME: i32 = 7;

        #[repr(C)]
        struct Timespec {
            tv_sec: i64,
            tv_nsec: i64,
        }

        unsafe extern "C" {
            fn clock_gettime(clock_id: i32, tp: *mut Timespec) -> i32;
        }

        pub(crate) fn read_ms(clock_id: i32) -> u64 {
            let mut ts = Timespec {
                tv_sec: 0,
                tv_nsec: 0,
            };
            // SAFETY: `ts` is a live, correctly laid out `struct timespec` that `clock_gettime` fills in.
            let rc = unsafe { clock_gettime(clock_id, &mut ts) };
            assert_eq!(rc, 0, "clock_gettime({clock_id}) failed");
            (ts.tv_sec as u64)
                .saturating_mul(1000)
                .saturating_add(ts.tv_nsec as u64 / 1_000_000)
        }

        pub(crate) fn boot_ms() -> u64 {
            read_ms(CLOCK_BOOTTIME)
        }

        #[cfg(test)]
        pub(crate) fn monotonic_ms() -> u64 {
            const CLOCK_MONOTONIC: i32 = 1;
            read_ms(CLOCK_MONOTONIC)
        }
    }

    #[cfg(windows)]
    mod imp {
        use std::ffi::{c_char, c_void};
        use std::sync::OnceLock;

        type QueryInterruptTimePrecise = unsafe extern "system" fn(*mut u64);

        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn GetModuleHandleA(module_name: *const c_char) -> *mut c_void;
            fn GetProcAddress(module: *mut c_void, proc_name: *const c_char) -> *const c_void;
        }

        fn resolve() -> QueryInterruptTimePrecise {
            // SAFETY: both names are C string literals, and a null result is rejected before use.
            // Win32 GetModuleHandleA appends the default shared-library extension when omitted.
            let function = unsafe {
                let module = GetModuleHandleA(c"kernelbase".as_ptr());
                assert!(!module.is_null(), "kernelbase module is not loaded");
                GetProcAddress(module, c"QueryInterruptTimePrecise".as_ptr())
            };
            assert!(
                !function.is_null(),
                "QueryInterruptTimePrecise is unavailable"
            );
            // SAFETY: the exported symbol has the signature `void QueryInterruptTimePrecise(PULONGLONG)`.
            unsafe { std::mem::transmute::<*const c_void, QueryInterruptTimePrecise>(function) }
        }

        pub(crate) fn boot_ms() -> u64 {
            static FUNCTION: OnceLock<QueryInterruptTimePrecise> = OnceLock::new();
            let query = *FUNCTION.get_or_init(resolve);
            let mut ticks_100ns = 0u64;
            // SAFETY: `query` was resolved above and writes one `u64` through a valid pointer.
            unsafe { query(&mut ticks_100ns) };
            ticks_100ns / 10_000
        }
    }

    pub(super) use imp::boot_ms;
    #[cfg(all(test, target_os = "linux"))]
    pub(super) use imp::{monotonic_ms, read_ms};
}

/// The node's production fence clock: milliseconds of suspend-inclusive OS time (`CLOCK_BOOTTIME`, or
/// `QueryInterruptTimePrecise` on Windows), so a resumed node fences at once. Panics if the OS clock is unusable.
#[cfg(any(all(target_os = "linux", target_pointer_width = "64"), windows))]
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemFenceClock;

#[cfg(any(all(target_os = "linux", target_pointer_width = "64"), windows))]
impl SystemFenceClock {
    /// Reads the clock once, so a missing OS clock fails at startup rather than at the first fence check.
    pub fn new() -> Self {
        let _ = os_boot_clock::boot_ms();
        Self
    }
}

#[cfg(any(all(target_os = "linux", target_pointer_width = "64"), windows))]
impl FenceClock for SystemFenceClock {
    fn now_ms(&self) -> u64 {
        os_boot_clock::boot_ms()
    }
}

/// A fence clock on the process-local monotonic clock, zero at creation; it does not count suspend, so it is for
/// tests and platforms without a [`SystemFenceClock`].
#[derive(Debug)]
pub struct MonotonicFenceClock {
    started: Instant,
}

impl MonotonicFenceClock {
    pub fn new() -> Self {
        Self {
            started: Instant::now(),
        }
    }
}

impl Default for MonotonicFenceClock {
    fn default() -> Self {
        Self::new()
    }
}

impl FenceClock for MonotonicFenceClock {
    fn now_ms(&self) -> u64 {
        u64::try_from(
            Instant::now()
                .saturating_duration_since(self.started)
                .as_millis(),
        )
        .unwrap_or(u64::MAX)
    }
}

/// A steppable fence clock for deterministic tests; clones share one time.
#[derive(Clone, Debug, Default)]
pub struct VirtualFenceClock(Arc<AtomicU64>);

impl VirtualFenceClock {
    pub fn new(start_ms: u64) -> Self {
        Self(Arc::new(AtomicU64::new(start_ms)))
    }

    pub fn advance_ms(&self, delta_ms: u64) -> u64 {
        let prev = self
            .0
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |v| {
                Some(v.saturating_add(delta_ms))
            })
            .unwrap_or_default();
        prev.saturating_add(delta_ms)
    }

    /// Moves the clock to `ms` unless it is already later; returns the resulting time.
    pub fn set_ms(&self, ms: u64) -> u64 {
        self.0.fetch_max(ms, Ordering::SeqCst).max(ms)
    }
}

impl FenceClock for VirtualFenceClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

/// The node's fence deadline: `max(deadline, sent_at + ttl - margin)` over every acknowledged heartbeat.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FenceTracker {
    fence_deadline_ms: Option<u64>,
}

impl FenceTracker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record_heartbeat_ack(&mut self, sent_at_ms: u64, ttl_ms: u32, margin_ms: u32) {
        let candidate =
            sent_at_ms.saturating_add(u64::from(ttl_ms).saturating_sub(u64::from(margin_ms)));
        self.fence_deadline_ms = Some(
            self.fence_deadline_ms
                .map_or(candidate, |d| d.max(candidate)),
        );
    }

    pub fn fence_deadline_ms(&self) -> Option<u64> {
        self.fence_deadline_ms
    }

    /// Fenced until a first ack has been recorded, and from the deadline on.
    pub fn is_fenced(&self, now_ms: u64) -> bool {
        self.fence_deadline_ms
            .is_none_or(|deadline| now_ms >= deadline)
    }

    pub fn remaining_ms(&self, now_ms: u64) -> u64 {
        self.fence_deadline_ms
            .map_or(0, |deadline| deadline.saturating_sub(now_ms))
    }

    pub fn reset(&mut self) {
        self.fence_deadline_ms = None;
    }
}

/// The real-time hold after a hub start: `start + max_ttl + margin` (§R5.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StartupHold {
    hold_end_ms: u64,
}

impl StartupHold {
    pub fn new(start_ms: u64, max_ttl_ms: u32, margin_ms: u32) -> Self {
        Self {
            hold_end_ms: start_ms
                .saturating_add(u64::from(max_ttl_ms))
                .saturating_add(u64::from(margin_ms)),
        }
    }

    /// Starts the hold at the clock's current time.
    pub fn start(clock: &dyn FenceClock, max_ttl_ms: u32, margin_ms: u32) -> Self {
        Self::new(clock.now_ms(), max_ttl_ms, margin_ms)
    }

    pub fn hold_end_ms(&self) -> u64 {
        self.hold_end_ms
    }

    pub fn is_active(&self, now_ms: u64) -> bool {
        now_ms < self.hold_end_ms
    }

    pub fn remaining_ms(&self, now_ms: u64) -> u64 {
        self.hold_end_ms.saturating_sub(now_ms)
    }
}

/// Smoothed hub-minus-local clock offset from `HeartbeatAck`, used only for tickets and offer expiry.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HubOffsetEwma {
    offset_ms: Option<i64>,
    samples: u64,
}

impl HubOffsetEwma {
    /// The smoothing divisor: each sample moves the estimate by 1/8 of its error, at least 1 ms.
    pub const SMOOTHING: i64 = 8;

    pub fn new() -> Self {
        Self::default()
    }

    /// Feeds one ack: the hub's time against the midpoint of the heartbeat's send and ack-receive local times.
    pub fn observe(&mut self, local_sent_unix_ms: u64, local_acked_unix_ms: u64, hub_unix_ms: u64) {
        let midpoint = i128::from(local_sent_unix_ms)
            + (i128::from(local_acked_unix_ms) - i128::from(local_sent_unix_ms)) / 2;
        let sample = (i128::from(hub_unix_ms) - midpoint)
            .clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64;
        self.offset_ms = Some(match self.offset_ms {
            None => sample,
            Some(prev) => {
                let delta = sample.saturating_sub(prev);
                let step = match delta / Self::SMOOTHING {
                    0 => delta.signum(),
                    step => step,
                };
                prev.saturating_add(step)
            }
        });
        self.samples = self.samples.saturating_add(1);
    }

    pub fn offset_ms(&self) -> Option<i64> {
        self.offset_ms
    }

    pub fn samples(&self) -> u64 {
        self.samples
    }

    /// The hub's time for a local unix time, once an offset is known.
    pub fn to_hub_ms(&self, local_unix_ms: u64) -> Option<u64> {
        let offset = self.offset_ms?;
        Some(local_unix_ms.saturating_add_signed(offset))
    }

    /// The local unix time for a hub time, once an offset is known.
    pub fn to_local_ms(&self, hub_unix_ms: u64) -> Option<u64> {
        let offset = self.offset_ms?;
        Some(hub_unix_ms.saturating_add_signed(offset.saturating_neg()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restart_anchor_is_the_greatest_of_the_three_sources() {
        assert_eq!(restart_anchor(10, 20, 30), 30);
        assert_eq!(restart_anchor(40, 20, 30), 40);
        assert_eq!(restart_anchor(10, 50, 30), 50);
        assert_eq!(VirtualAuthClock::restart_anchor(1, 2, 3), 3);
        assert_eq!(next_ceiling_ms(1_000), 3_000);
        assert_eq!(next_ceiling_ms(u64::MAX), u64::MAX);
    }

    #[test]
    fn a_backward_wall_step_at_restart_never_regresses_auth_now() {
        let clock = VirtualAuthClock::new(1_000_000);
        clock.advance_ms(60_000);
        let before = clock.now_ms();
        let ceiling = next_ceiling_ms(before);
        // The database watermark rolled back to an old value and the wall clock is 120 s behind.
        let anchor = clock.restart(900_000, ceiling, before - 120_000);
        assert!(anchor >= before);
        assert!(clock.now_ms() >= before);
    }

    #[test]
    fn the_ceiling_file_prevents_regression_after_a_rolled_back_watermark() {
        let clock = VirtualAuthClock::new(5_000);
        clock.advance_ms(10_000);
        let before = clock.now_ms();
        let without_ceiling = VirtualAuthClock::restart_anchor(0, 0, 2_000);
        assert!(without_ceiling < before);
        let with_ceiling = VirtualAuthClock::restart_anchor(0, next_ceiling_ms(before), 2_000);
        assert!(with_ceiling >= before);
    }

    #[test]
    fn a_forward_wall_step_at_restart_only_advances_the_anchor() {
        let clock = VirtualAuthClock::new(1_000);
        assert_eq!(clock.restart(1_000, 3_000, 123_000), 123_000);
        assert_eq!(clock.now_ms(), 123_000);
    }

    #[test]
    fn virtual_auth_clock_is_monotonic_and_shared() {
        let clock = VirtualAuthClock::new(100);
        let twin = clock.clone();
        assert_eq!(clock.advance_ms(50), 150);
        assert_eq!(twin.now_ms(), 150);
        assert_eq!(twin.set_monotonic_ms(120), 150);
        assert_eq!(clock.now_ms(), 150);
        assert_eq!(twin.set_monotonic_ms(900), 900);
        assert_eq!(clock.now_ms(), 900);
        assert_eq!(clock.advance_ms(u64::MAX), u64::MAX);
    }

    #[test]
    fn system_auth_clock_starts_at_the_anchor_and_ignores_wall_steps() {
        let clock = SystemAuthClock::new(1_000, 5_000, 2_000);
        assert_eq!(clock.anchor_ms(), 5_000);
        assert!(clock.now_ms() >= 5_000);
        assert!(clock.now_ms() < 5_000 + 60_000);
        assert!(clock.wall_regressed(3_999));
        assert!(!clock.wall_regressed(4_000));
        assert!(!clock.wall_regressed(9_000_000));
        let first = clock.now_ms();
        assert!(clock.now_ms() >= first);
    }

    #[test]
    fn fence_clocks_step_and_never_run_backwards() {
        let virtual_clock = VirtualFenceClock::new(10);
        assert_eq!(virtual_clock.advance_ms(5), 15);
        assert_eq!(virtual_clock.set_ms(3), 15);
        assert_eq!(virtual_clock.set_ms(40), 40);
        assert_eq!(FenceClock::now_ms(&virtual_clock), 40);
        let real = MonotonicFenceClock::new();
        let a = real.now_ms();
        assert!(real.now_ms() >= a);
    }

    #[test]
    fn fence_tracker_follows_the_latest_deadline_and_never_moves_it_back() {
        let mut tracker = FenceTracker::new();
        assert!(tracker.is_fenced(0));
        assert_eq!(tracker.remaining_ms(0), 0);
        tracker.record_heartbeat_ack(1_000, 30_000, 5_000);
        assert_eq!(tracker.fence_deadline_ms(), Some(26_000));
        assert!(!tracker.is_fenced(25_999));
        assert_eq!(tracker.remaining_ms(20_000), 6_000);
        assert!(tracker.is_fenced(26_000));
        assert_eq!(tracker.remaining_ms(30_000), 0);
        tracker.record_heartbeat_ack(500, 30_000, 5_000);
        assert_eq!(tracker.fence_deadline_ms(), Some(26_000));
        tracker.record_heartbeat_ack(3_000, 30_000, 5_000);
        assert_eq!(tracker.fence_deadline_ms(), Some(28_000));
        tracker.record_heartbeat_ack(0, 1_000, 5_000);
        assert_eq!(tracker.fence_deadline_ms(), Some(28_000));
        tracker.reset();
        assert!(tracker.is_fenced(0));
        assert_eq!(tracker.fence_deadline_ms(), None);
    }

    #[test]
    fn a_suspend_longer_than_ttl_minus_margin_fences_at_the_first_check_after_resume() {
        let clock = VirtualFenceClock::new(1_000);
        let mut tracker = FenceTracker::new();
        tracker.record_heartbeat_ack(clock.now_ms(), 30_000, 5_000);
        assert!(!tracker.is_fenced(clock.now_ms()));
        // The machine sleeps for 26 s with no tick in between; the boot clock keeps counting.
        clock.advance_ms(26_000);
        assert!(tracker.is_fenced(clock.now_ms()));
        assert_eq!(tracker.remaining_ms(clock.now_ms()), 0);
        clock.advance_ms(600_000);
        assert!(tracker.is_fenced(clock.now_ms()));
    }

    #[cfg(any(all(target_os = "linux", target_pointer_width = "64"), windows))]
    #[test]
    fn the_system_fence_clock_is_monotonic_and_tracks_real_time() {
        let clock = SystemFenceClock::new();
        let a = clock.now_ms();
        std::thread::sleep(std::time::Duration::from_millis(20));
        let b = clock.now_ms();
        assert!(b >= a + 20, "{a} -> {b}");
        assert!(b - a < 5_000, "{a} -> {b}");
        let mut tracker = FenceTracker::new();
        tracker.record_heartbeat_ack(a, 30_000, 5_000);
        assert!(!tracker.is_fenced(b));
    }

    #[cfg(all(target_os = "linux", target_pointer_width = "64"))]
    #[test]
    fn the_system_fence_clock_reads_clock_boottime() {
        let clock = SystemFenceClock::new();
        let before = os_boot_clock::read_ms(7);
        let reading = clock.now_ms();
        let after = os_boot_clock::read_ms(7);
        assert!(
            before <= reading && reading <= after,
            "{before} {reading} {after}"
        );
        // CLOCK_BOOTTIME includes suspend time, so it can never be behind CLOCK_MONOTONIC.
        let monotonic = os_boot_clock::monotonic_ms();
        let boot = os_boot_clock::read_ms(7);
        assert!(boot >= monotonic, "{boot} < {monotonic}");
    }

    #[test]
    fn fence_tracker_with_a_virtual_clock_fences_between_acks() {
        let clock = VirtualFenceClock::new(0);
        let mut tracker = FenceTracker::new();
        tracker.record_heartbeat_ack(clock.now_ms(), 10_000, 2_000);
        clock.advance_ms(7_999);
        assert!(!tracker.is_fenced(clock.now_ms()));
        clock.advance_ms(1);
        assert!(tracker.is_fenced(clock.now_ms()));
    }

    #[test]
    fn startup_hold_lasts_ttl_plus_margin_from_the_start() {
        let clock = VirtualFenceClock::new(500);
        let hold = StartupHold::start(&clock, 120_000, 5_000);
        assert_eq!(hold.hold_end_ms(), 125_500);
        assert!(hold.is_active(500));
        assert!(hold.is_active(125_499));
        assert!(!hold.is_active(125_500));
        assert_eq!(hold.remaining_ms(100_500), 25_000);
        assert_eq!(hold.remaining_ms(200_000), 0);
        assert_eq!(StartupHold::new(u64::MAX, 1, 1).hold_end_ms(), u64::MAX);
    }

    #[test]
    fn hub_offset_ewma_converges_and_converts_both_ways() {
        let mut ewma = HubOffsetEwma::new();
        assert_eq!(ewma.offset_ms(), None);
        assert_eq!(ewma.to_hub_ms(1_000), None);
        ewma.observe(1_000, 1_200, 5_100);
        assert_eq!(ewma.offset_ms(), Some(4_000));
        assert_eq!(ewma.to_hub_ms(2_000), Some(6_000));
        assert_eq!(ewma.to_local_ms(6_000), Some(2_000));
        for i in 0..200u64 {
            let sent = 10_000 + i * 2_000;
            ewma.observe(sent, sent + 100, sent + 50 + 4_800);
        }
        let offset = ewma.offset_ms().unwrap();
        assert_eq!(offset, 4_800);
        assert_eq!(ewma.samples(), 201);
        let mut negative = HubOffsetEwma::new();
        negative.observe(10_000, 10_000, 4_000);
        assert_eq!(negative.offset_ms(), Some(-6_000));
        assert_eq!(negative.to_hub_ms(10_000), Some(4_000));
    }

    #[test]
    fn hub_offset_ewma_clamps_extreme_offsets_instead_of_wrapping() {
        let mut behind = HubOffsetEwma::new();
        behind.observe(u64::MAX, u64::MAX, 0);
        assert_eq!(behind.offset_ms(), Some(i64::MIN));
        assert_eq!(behind.to_hub_ms(u64::MAX), Some(i64::MAX as u64));
        assert_eq!(behind.to_local_ms(0), Some(i64::MAX as u64));
        let mut ahead = HubOffsetEwma::new();
        ahead.observe(0, 0, u64::MAX);
        assert_eq!(ahead.offset_ms(), Some(i64::MAX));
        assert_eq!(ahead.to_hub_ms(5), Some(i64::MAX as u64 + 5));
        assert_eq!(ahead.to_local_ms(10), Some(0));
        ahead.observe(0, 0, 0);
        assert!(ahead.offset_ms().unwrap() < i64::MAX);
    }
}
