// MIT License
//
// Copyright (c) 2026 Nugwa
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.
//
// Ported from D2Gamma (commit 46764a4, MIT), crates/d2-limits: the generic cell rate algorithm limiter with
// bounded keys, the address key and the rate presets. The hierarchical all-or-nothing address gate is new.

//! Token-bucket rate limits keyed by address, connection or account, and the pre-handshake address gate.

use std::collections::{BTreeMap, HashMap};
use std::hash::Hash;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use crate::ConnId;
use crate::udp::canonical_ip;

/// The longest time one token may take to come back; keeps every instant sum far from overflow.
const MAX_INTERVAL: Duration = Duration::from_secs(86_400);

/// A token bucket: `burst` tokens, refilled at `per_second`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Rate {
    pub burst: u32,
    pub per_second: f64,
}

impl Rate {
    /// `count` events per `window`, with up to `burst` at once.
    pub fn per_window(burst: u32, count: u32, window: Duration) -> Self {
        Self { burst, per_second: f64::from(count) / window.as_secs_f64() }
    }

    /// A bucket of `burst` that refills all of it over `secs` seconds.
    pub const fn per_secs(burst: u32, secs: u32) -> Self {
        Self { burst, per_second: burst as f64 / secs as f64 }
    }

    /// The time one token takes to come back, within 1 ns and one day.
    fn interval(self) -> Duration {
        if self.per_second.is_nan() || self.per_second <= 0.0 {
            return MAX_INTERVAL;
        }
        Duration::try_from_secs_f64(self.per_second.recip()).unwrap_or(MAX_INTERVAL).clamp(Duration::from_nanos(1), MAX_INTERVAL)
    }
}

/// `Login` per address, counted once per new connection.
pub const RATE_LOGIN_PER_ADDR: Rate = Rate::per_secs(10, 60);
/// `Login` per connection.
pub const RATE_LOGIN_PER_CONN: Rate = Rate::per_secs(5, 60);
/// `Login` per account; strict, so a shared address is not the only brake.
pub const RATE_LOGIN_PER_ACCOUNT: Rate = Rate::per_secs(10, 60);
/// `Register` per address.
pub const RATE_REGISTER_PER_ADDR: Rate = Rate::per_secs(3, 3600);
/// `CreateGame` per account.
pub const RATE_CREATE_GAME_PER_ACCOUNT: Rate = Rate::per_secs(5, 60);
/// `JoinGame` per account, whatever the answer.
pub const RATE_JOIN_GAME_PER_ACCOUNT: Rate = Rate::per_secs(10, 60);
/// `Chat` lines per account.
pub const RATE_CHAT_PER_ACCOUNT: Rate = Rate::per_secs(5, 10);
/// MCP stream re-opens per connection.
pub const RATE_MCP_REOPEN_PER_CONN: Rate = Rate::per_secs(6, 60);

/// An address bucket key: an IPv4 /32, or an IPv6 /64 (v4-mapped addresses count as IPv4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AddrKey {
    V4(Ipv4Addr),
    V6Prefix64(u64),
}

impl AddrKey {
    pub fn of(ip: IpAddr) -> Self {
        match canonical_ip(ip) {
            IpAddr::V4(v4) => Self::V4(v4),
            IpAddr::V6(v6) => Self::V6Prefix64((v6.to_bits() >> 64) as u64),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ConnKey(pub ConnId);

/// An account name, trimmed and case-folded.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct AccountKey(pub String);

impl AccountKey {
    pub fn new(name: &str) -> Self {
        Self(name.trim().to_ascii_lowercase())
    }
}

#[derive(Clone, Copy, Debug)]
struct Slot {
    full_at: Instant,
    seq: u64,
}

/// Per-key token buckets for at most `max_entries` keys.
///
/// Each key keeps the instant its bucket is full again (generic cell rate algorithm), and a full bucket is the same
/// as a key never seen, so it is forgotten. When the table is full and a new key comes, the key closest to a full
/// bucket is forgotten first: a flood of keys costs a bounded table and at worst hands one key a full bucket early.
#[derive(Debug)]
pub struct Limiter<K: Eq + Hash + Clone> {
    rate: Rate,
    interval: Duration,
    window: Duration,
    max_entries: usize,
    seq: u64,
    slots: HashMap<K, Slot>,
    order: BTreeMap<(Instant, u64), K>,
}

impl<K: Eq + Hash + Clone> Limiter<K> {
    pub fn new(rate: Rate, max_entries: usize) -> Self {
        let interval = rate.interval();
        Self {
            rate,
            interval,
            window: interval.saturating_mul(rate.burst.max(1)),
            max_entries: max_entries.max(1),
            seq: 0,
            slots: HashMap::new(),
            order: BTreeMap::new(),
        }
    }

    pub fn rate(&self) -> Rate {
        self.rate
    }

    /// Takes one token for `key`; false when it has none.
    pub fn check(&mut self, key: K, now: Instant) -> bool {
        self.prune(now);
        let Some(full_at) = self.next_full_at(&key, now) else {
            return false;
        };
        self.set(key, full_at);
        true
    }

    pub fn check_now(&mut self, key: K) -> bool {
        self.check(key, Instant::now())
    }

    /// Whether `key` would get a token at `now`, without taking it.
    pub fn would_admit(&self, key: &K, now: Instant) -> bool {
        self.next_full_at(key, now).is_some()
    }

    /// Forgets every key whose bucket is full at `now`.
    pub fn prune(&mut self, now: Instant) {
        while let Some(entry) = self.order.first_entry() {
            if entry.key().0 > now {
                break;
            }
            let (_, key) = entry.remove_entry();
            self.slots.remove(&key);
        }
    }

    /// How many keys are held (those whose bucket is not yet full).
    pub fn len(&self) -> usize {
        self.slots.len()
    }

    pub fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }

    fn next_full_at(&self, key: &K, now: Instant) -> Option<Instant> {
        let start = self.slots.get(key).map_or(now, |slot| slot.full_at.max(now));
        let after = start + self.interval;
        (after <= now + self.window).then_some(after)
    }

    fn set(&mut self, key: K, full_at: Instant) {
        self.seq += 1;
        let slot = Slot { full_at, seq: self.seq };
        match self.slots.insert(key.clone(), slot) {
            Some(old) => {
                self.order.remove(&(old.full_at, old.seq));
            }
            None => {
                while self.slots.len() > self.max_entries {
                    let Some((_, evicted)) = self.order.pop_first() else {
                        break;
                    };
                    self.slots.remove(&evicted);
                }
            }
        }
        self.order.insert((slot.full_at, slot.seq), key);
    }
}

/// The address gate's rates; every bucket a source falls in must admit it.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct AddrGateConfig {
    pub v4_32: Rate,
    pub v6_64: Rate,
    pub v6_56: Rate,
    pub v6_48: Rate,
    pub global: Rate,
    pub max_entries: usize,
}

impl Default for AddrGateConfig {
    fn default() -> Self {
        Self {
            v4_32: Rate::per_secs(60, 10),
            v6_64: Rate::per_secs(20, 10),
            v6_56: Rate::per_secs(60, 10),
            v6_48: Rate::per_secs(200, 10),
            global: Rate::per_secs(2000, 1),
            max_entries: 65_536,
        }
    }
}

#[derive(Debug)]
struct GateState {
    v4_32: Limiter<Ipv4Addr>,
    v6_64: Limiter<u64>,
    v6_56: Limiter<u64>,
    v6_48: Limiter<u64>,
    global: Limiter<()>,
}

/// Admits validated handshake sources by address; shared across the accept path.
///
/// A source is admitted only when every bucket it falls in has a token, and then all of them are debited together,
/// so a refusal never burns tokens in the finer buckets.
#[derive(Debug)]
pub struct AddrGate {
    state: Mutex<GateState>,
    admitted: AtomicU64,
    refused: AtomicU64,
}

impl AddrGate {
    pub fn new(config: AddrGateConfig) -> Self {
        let n = config.max_entries;
        Self {
            state: Mutex::new(GateState {
                v4_32: Limiter::new(config.v4_32, n),
                v6_64: Limiter::new(config.v6_64, n),
                v6_56: Limiter::new(config.v6_56, n),
                v6_48: Limiter::new(config.v6_48, n),
                global: Limiter::new(config.global, 1),
            }),
            admitted: AtomicU64::new(0),
            refused: AtomicU64::new(0),
        }
    }

    pub fn with_defaults() -> Self {
        Self::new(AddrGateConfig::default())
    }

    pub fn admit(&self, addr: IpAddr, now: Instant) -> bool {
        let mut state = self.state.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let state = &mut *state;
        let admitted = match canonical_ip(addr) {
            IpAddr::V4(v4) => {
                let ok = state.v4_32.would_admit(&v4, now) && state.global.would_admit(&(), now);
                if ok {
                    state.v4_32.check(v4, now);
                    state.global.check((), now);
                }
                ok
            }
            IpAddr::V6(v6) => {
                let p64 = (v6.to_bits() >> 64) as u64;
                let (p56, p48) = (p64 & !0xFF, p64 & !0xFFFF);
                let ok = state.v6_64.would_admit(&p64, now)
                    && state.v6_56.would_admit(&p56, now)
                    && state.v6_48.would_admit(&p48, now)
                    && state.global.would_admit(&(), now);
                if ok {
                    state.v6_64.check(p64, now);
                    state.v6_56.check(p56, now);
                    state.v6_48.check(p48, now);
                    state.global.check((), now);
                }
                ok
            }
        };
        let counter = if admitted { &self.admitted } else { &self.refused };
        counter.fetch_add(1, Ordering::Relaxed);
        admitted
    }

    pub fn admit_now(&self, addr: IpAddr) -> bool {
        self.admit(addr, Instant::now())
    }

    /// Sources admitted so far; a migrated connection must not raise it.
    pub fn admitted_count(&self) -> u64 {
        self.admitted.load(Ordering::Relaxed)
    }

    /// Sources refused so far.
    pub fn refused_count(&self) -> u64 {
        self.refused.load(Ordering::Relaxed)
    }
}

impl Default for AddrGate {
    fn default() -> Self {
        Self::with_defaults()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    fn secs(n: u64) -> Duration {
        Duration::from_secs(n)
    }

    fn admitted_of(gate: &AddrGate, addrs: impl IntoIterator<Item = IpAddr>, now: Instant) -> usize {
        addrs.into_iter().filter(|addr| gate.admit(*addr, now)).count()
    }

    fn v6_in_64s(subnets: std::ops::Range<u16>, per_subnet: usize) -> Vec<IpAddr> {
        subnets.flat_map(|s| (0..per_subnet).map(move |_| ip(&format!("2001:db8:0:{s:x}::1")))).collect()
    }

    #[test]
    fn limiter_bursts_then_refills() {
        let mut limiter = Limiter::new(Rate::per_window(3, 1, secs(1)), 16);
        let t0 = Instant::now();
        assert!((0..3).all(|_| limiter.check("a", t0)));
        assert!(!limiter.check("a", t0));
        assert!(limiter.check("b", t0));
        assert!(limiter.check("a", t0 + secs(1)));
        assert_eq!(limiter.len(), 1, "b was full again and forgotten");
        assert!(limiter.would_admit(&"b", t0 + secs(1)));
    }

    #[test]
    fn limiter_forgets_full_buckets() {
        let mut limiter = Limiter::new(Rate::per_secs(2, 2), 16);
        let t0 = Instant::now();
        assert!(limiter.check(1, t0) && limiter.check(2, t0));
        assert_eq!(limiter.len(), 2);
        assert!(limiter.check(3, t0 + secs(2)));
        assert_eq!(limiter.len(), 1);
        assert!(Limiter::<u8>::new(Rate::per_secs(1, 1), 1).is_empty());
    }

    #[test]
    fn limiter_evicts_the_oldest_under_flood() {
        let mut limiter = Limiter::new(Rate::per_secs(1, 60), 2);
        let t0 = Instant::now();
        assert!(limiter.check(1, t0));
        assert!(limiter.check(2, t0 + Duration::from_millis(1)));
        assert!(limiter.check(3, t0 + Duration::from_millis(2)));
        assert_eq!(limiter.len(), 2);
        assert!(limiter.check(1, t0 + Duration::from_millis(3)), "key 1 was evicted, so it starts full");
        assert!(!limiter.check(3, t0 + Duration::from_millis(4)), "newer keys keep draining");
    }

    #[test]
    fn limiter_stays_bounded_while_flooded() {
        let mut limiter = Limiter::new(Rate::per_secs(1, 60), 64);
        let t0 = Instant::now();
        for key in 0..10_000u32 {
            assert!(limiter.check(key, t0 + Duration::from_micros(u64::from(key))));
            assert!(limiter.len() <= 64);
        }
        assert_eq!(limiter.len(), 64);
        assert_eq!(limiter.slots.len(), limiter.order.len());
    }

    #[test]
    fn limiter_handles_degenerate_rates() {
        let t0 = Instant::now();
        let mut frozen = Limiter::new(Rate { burst: 2, per_second: 0.0 }, 4);
        assert!(frozen.check(1, t0) && frozen.check(1, t0) && !frozen.check(1, t0 + secs(3600)));
        let mut zero_burst = Limiter::new(Rate { burst: 0, per_second: 1.0 }, 4);
        assert!(zero_burst.check(1, t0));
        assert!(!zero_burst.check(1, t0));
    }

    #[test]
    fn rate_presets_match_the_spec() {
        assert_eq!(RATE_LOGIN_PER_CONN, Rate::per_window(5, 5, secs(60)));
        assert_eq!(RATE_LOGIN_PER_ACCOUNT, Rate::per_window(10, 10, secs(60)));
        assert_eq!(RATE_MCP_REOPEN_PER_CONN, Rate::per_window(6, 6, secs(60)));
        assert_eq!(RATE_LOGIN_PER_ADDR, Rate::per_window(10, 10, secs(60)));
        assert_eq!(RATE_REGISTER_PER_ADDR, Rate::per_window(3, 3, secs(3600)));
        assert_eq!(RATE_CREATE_GAME_PER_ACCOUNT, Rate::per_window(5, 5, secs(60)));
        assert_eq!(RATE_JOIN_GAME_PER_ACCOUNT, Rate::per_window(10, 10, secs(60)));
        assert_eq!(RATE_CHAT_PER_ACCOUNT, Rate::per_window(5, 5, secs(10)));
    }

    #[test]
    fn addr_keys_fold() {
        let mapped: IpAddr = ip("::ffff:192.0.2.1");
        assert_eq!(AddrKey::of(mapped), AddrKey::V4(Ipv4Addr::new(192, 0, 2, 1)));
        let a = AddrKey::of(ip("2001:db8:1:2::1"));
        let b = AddrKey::of(ip("2001:db8:1:2:ffff::9"));
        let c = AddrKey::of(ip("2001:db8:1:3::1"));
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_eq!(AccountKey::new(" Some Name "), AccountKey::new("some name"));
    }

    #[test]
    fn gate_defaults_match_the_spec() {
        let config = AddrGateConfig::default();
        assert_eq!(config.v4_32, Rate::per_window(60, 60, secs(10)));
        assert_eq!(config.v6_64, Rate::per_window(20, 20, secs(10)));
        assert_eq!(config.v6_56, Rate::per_window(60, 60, secs(10)));
        assert_eq!(config.v6_48, Rate::per_window(200, 200, secs(10)));
        assert_eq!(config.global, Rate { burst: 2000, per_second: 2000.0 });
    }

    #[test]
    fn gate_v4_cgnat_burst_then_refill() {
        let gate = AddrGate::with_defaults();
        let t0 = Instant::now();
        let v4 = ip("198.51.100.1");
        assert!((0..60).all(|_| gate.admit(v4, t0)));
        assert!(!gate.admit(v4, t0));
        assert!(gate.admit(ip("198.51.100.2"), t0));
        let refilled = (0..60).filter(|_| gate.admit(v4, t0 + secs(1))).count();
        assert!((5..=7).contains(&refilled), "about 6 tokens per second, got {refilled}");
        assert_eq!((0..60).filter(|_| gate.admit(v4, t0 + secs(30))).count(), 60);
    }

    #[test]
    fn gate_v4_mapped_shares_the_v4_bucket() {
        let gate = AddrGate::with_defaults();
        let t0 = Instant::now();
        assert!((0..30).all(|_| gate.admit(ip("192.0.2.9"), t0)));
        assert!((0..30).all(|_| gate.admit(ip("::ffff:192.0.2.9"), t0)));
        assert!(!gate.admit(ip("192.0.2.9"), t0));
        assert!(!gate.admit(ip("::ffff:192.0.2.9"), t0));
        let state = gate.state.lock().unwrap();
        assert_eq!(state.v4_32.len(), 1);
        assert_eq!(state.v6_64.len(), 0);
    }

    #[test]
    fn gate_limits_v6_64() {
        let gate = AddrGate::with_defaults();
        let t0 = Instant::now();
        let v6 = ip("2001:db8::1");
        assert!((0..20).all(|_| gate.admit(v6, t0)));
        assert!(!gate.admit(v6, t0));
        assert!(!gate.admit(ip("2001:db8::ffff:1"), t0), "same /64");
        assert!(gate.admit(ip("2001:db8:0:1::1"), t0), "another /64");
    }

    #[test]
    fn gate_aggregates_v6_slash_56() {
        let gate = AddrGate::with_defaults();
        let t0 = Instant::now();
        assert_eq!(admitted_of(&gate, v6_in_64s(0..10, 20), t0), 60);
        assert!(!gate.admit(ip("2001:db8:0:ff::1"), t0), "same /56, fresh /64");
        assert!(gate.admit(ip("2001:db8:0:100::1"), t0), "next /56 of the same /48");
    }

    #[test]
    fn gate_aggregates_v6_slash_48() {
        let gate = AddrGate::with_defaults();
        let t0 = Instant::now();
        let mut admitted = 0;
        for slash56 in 0..8u16 {
            let subnets = (slash56 << 8)..((slash56 << 8) + 4);
            admitted += admitted_of(&gate, v6_in_64s(subnets, 20), t0);
        }
        assert_eq!(admitted, 200);
        assert!(!gate.admit(ip("2001:db8:0:900::1"), t0), "fresh /56 and /64 of the full /48");
        assert!(gate.admit(ip("2001:db8:1::1"), t0), "another /48");
    }

    #[test]
    fn gate_global_budget_refuses() {
        let config = AddrGateConfig { global: Rate::per_secs(5, 1), ..AddrGateConfig::default() };
        let gate = AddrGate::new(config);
        let t0 = Instant::now();
        let v4s = (1..=8).map(|n| ip(&format!("198.51.100.{n}")));
        assert_eq!(admitted_of(&gate, v4s, t0), 5);
        assert!(!gate.admit(ip("2001:db8::1"), t0));
        assert!(gate.admit(ip("198.51.100.99"), t0 + secs(1)));
    }

    #[test]
    fn gate_upper_refusal_burns_no_fine_tokens() {
        let config = AddrGateConfig {
            v6_64: Rate { burst: 2, per_second: 0.0001 },
            v6_48: Rate::per_secs(1, 10),
            ..AddrGateConfig::default()
        };
        let gate = AddrGate::new(config);
        let t0 = Instant::now();
        assert!(gate.admit(ip("2001:db8:0:1::1"), t0));
        let fresh = ip("2001:db8:0:2::1");
        assert!((0..10).all(|_| !gate.admit(fresh, t0)));
        {
            let state = gate.state.lock().unwrap();
            assert_eq!(state.v6_64.len(), 1, "the refused /64 left no bucket");
            assert_eq!(state.v6_56.len(), 1);
        }
        assert!(gate.admit(fresh, t0 + secs(10)), "full /64 burst survives the refusals");
        assert!(gate.admit(fresh, t0 + secs(20)));
        assert!(!gate.admit(fresh, t0 + secs(30)), "the burst of 2 is spent now");
    }

    #[test]
    fn gate_global_refusal_burns_no_fine_tokens() {
        let config = AddrGateConfig { global: Rate::per_secs(1, 1), ..AddrGateConfig::default() };
        let gate = AddrGate::new(config);
        let t0 = Instant::now();
        assert!(gate.admit(ip("203.0.113.1"), t0));
        assert!((0..30).all(|_| !gate.admit(ip("2001:db8::1"), t0) && !gate.admit(ip("203.0.113.2"), t0)));
        {
            let state = gate.state.lock().unwrap();
            assert_eq!((state.v4_32.len(), state.v6_64.len(), state.v6_56.len(), state.v6_48.len()), (1, 0, 0, 0));
        }
        assert!(gate.admit(ip("2001:db8::1"), t0 + secs(1)));
    }

    #[test]
    fn gate_counts_admitted_and_refused() {
        let gate = AddrGate::with_defaults();
        let t0 = Instant::now();
        let v4 = ip("192.0.2.77");
        for _ in 0..65 {
            gate.admit(v4, t0);
        }
        assert_eq!((gate.admitted_count(), gate.refused_count()), (60, 5));
        assert!(gate.admit_now(ip("2001:db8::5")));
        assert_eq!((gate.admitted_count(), gate.refused_count()), (61, 5));
    }

    #[test]
    fn gate_table_is_bounded_under_flood() {
        let gate = AddrGate::new(AddrGateConfig { max_entries: 32, ..AddrGateConfig::default() });
        let t0 = Instant::now();
        for n in 0..5000u32 {
            let addr = IpAddr::V4(Ipv4Addr::from(0xC633_0000 + n));
            assert!(gate.admit(addr, t0 + Duration::from_millis(u64::from(n))));
        }
        assert_eq!(gate.state.lock().unwrap().v4_32.len(), 32);
        assert_eq!(gate.admitted_count(), 5000);
    }

    #[test]
    fn conn_limiter_isolates_connections() {
        let mut limiter = Limiter::new(RATE_LOGIN_PER_CONN, 16);
        let t0 = Instant::now();
        let (a, b) = (ConnKey(ConnId(1)), ConnKey(ConnId(2)));
        assert!((0..5).all(|_| limiter.check(a, t0)));
        assert!(!limiter.check(a, t0));
        assert!(limiter.check(b, t0));
        assert!(limiter.check(a, t0 + secs(12)), "one token per 12 s");
    }

    #[test]
    fn account_limiter_ignores_case_and_padding() {
        let mut limiter = Limiter::new(RATE_LOGIN_PER_ACCOUNT, 16);
        let t0 = Instant::now();
        let spellings = ["Alice", " alice", "ALICE ", "alice"];
        let admitted = (0..12).filter(|n| limiter.check(AccountKey::new(spellings[n % spellings.len()]), t0)).count();
        assert_eq!(admitted, 10);
        assert!(limiter.check(AccountKey::new("bob"), t0));
        assert_eq!(limiter.len(), 2);
    }
}
