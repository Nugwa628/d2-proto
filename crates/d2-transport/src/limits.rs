//! Token-bucket rate limits keyed by address, connection or account, and the pre-handshake address gate.

use std::collections::HashMap;
use std::hash::Hash;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::ConnId;
use crate::udp::canonical_ip;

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
}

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

/// An account name, case-folded.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct AccountKey(pub String);

impl AccountKey {
    pub fn new(name: &str) -> Self {
        Self(name.trim().to_ascii_lowercase())
    }
}

#[derive(Clone, Copy, Debug)]
struct Bucket {
    tokens: f64,
    last: Instant,
}

impl Bucket {
    fn refill(&mut self, rate: Rate, now: Instant) {
        let elapsed = now.saturating_duration_since(self.last).as_secs_f64();
        self.tokens = (self.tokens + elapsed * rate.per_second).min(f64::from(rate.burst));
        self.last = now;
    }
}

/// Per-key token buckets for at most `max_entries` keys; a new key is refused while all tracked keys are draining.
#[derive(Debug)]
pub struct Limiter<K: Eq + Hash> {
    rate: Rate,
    max_entries: usize,
    buckets: HashMap<K, Bucket>,
}

impl<K: Eq + Hash> Limiter<K> {
    pub fn new(rate: Rate, max_entries: usize) -> Self {
        Self { rate, max_entries, buckets: HashMap::new() }
    }

    /// Takes one token for `key`; false when it has none.
    pub fn check(&mut self, key: K, now: Instant) -> bool {
        let rate = self.rate;
        if !self.buckets.contains_key(&key) && self.buckets.len() >= self.max_entries {
            self.buckets.retain(|_, bucket| {
                bucket.refill(rate, now);
                bucket.tokens < f64::from(rate.burst)
            });
            if self.buckets.len() >= self.max_entries {
                return false;
            }
        }
        let bucket = self.buckets.entry(key).or_insert(Bucket { tokens: f64::from(rate.burst), last: now });
        bucket.refill(rate, now);
        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            true
        } else {
            false
        }
    }

    pub fn check_now(&mut self, key: K) -> bool {
        self.check(key, Instant::now())
    }

    pub fn len(&self) -> usize {
        self.buckets.len()
    }

    pub fn is_empty(&self) -> bool {
        self.buckets.is_empty()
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
        let window = Duration::from_secs(10);
        Self {
            v4_32: Rate::per_window(60, 60, window),
            v6_64: Rate::per_window(20, 20, window),
            v6_56: Rate::per_window(60, 60, window),
            v6_48: Rate::per_window(200, 200, window),
            global: Rate { burst: 2000, per_second: 2000.0 },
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
#[derive(Debug)]
pub struct AddrGate {
    state: Mutex<GateState>,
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
        }
    }

    pub fn with_defaults() -> Self {
        Self::new(AddrGateConfig::default())
    }

    pub fn admit(&self, addr: IpAddr, now: Instant) -> bool {
        let mut state = self.state.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let state = &mut *state;
        let local = match canonical_ip(addr) {
            IpAddr::V4(v4) => state.v4_32.check(v4, now),
            IpAddr::V6(v6) => {
                let bits = (v6.to_bits() >> 64) as u64;
                state.v6_64.check(bits, now)
                    && state.v6_56.check(bits & !0xFF, now)
                    && state.v6_48.check(bits & !0xFFFF, now)
            }
        };
        local && state.global.check((), now)
    }

    pub fn admit_now(&self, addr: IpAddr) -> bool {
        self.admit(addr, Instant::now())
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

    #[test]
    fn limiter_bursts_then_refills() {
        let mut limiter = Limiter::new(Rate::per_window(3, 1, Duration::from_secs(1)), 16);
        let t0 = Instant::now();
        assert!((0..3).all(|_| limiter.check("a", t0)));
        assert!(!limiter.check("a", t0));
        assert!(limiter.check("b", t0));
        assert!(limiter.check("a", t0 + Duration::from_secs(1)));
        assert_eq!(limiter.len(), 2);
    }

    #[test]
    fn limiter_is_bounded() {
        let mut limiter = Limiter::new(Rate::per_window(1, 1, Duration::from_secs(60)), 2);
        let t0 = Instant::now();
        assert!(limiter.check(1, t0) && limiter.check(2, t0));
        assert!(!limiter.check(3, t0));
        assert!(limiter.check(3, t0 + Duration::from_secs(60)));
        assert!(limiter.len() <= 2);
    }

    #[test]
    fn addr_keys_fold() {
        let mapped: IpAddr = "::ffff:192.0.2.1".parse().unwrap();
        assert_eq!(AddrKey::of(mapped), AddrKey::V4(Ipv4Addr::new(192, 0, 2, 1)));
        let a = AddrKey::of("2001:db8:1:2::1".parse().unwrap());
        let b = AddrKey::of("2001:db8:1:2:ffff::9".parse().unwrap());
        let c = AddrKey::of("2001:db8:1:3::1".parse().unwrap());
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_eq!(AccountKey::new(" Some Name "), AccountKey::new("some name"));
    }

    #[test]
    fn gate_limits_v4_and_v6_prefixes() {
        let gate = AddrGate::with_defaults();
        let t0 = Instant::now();
        let v4: IpAddr = "192.0.2.1".parse().unwrap();
        assert!((0..60).all(|_| gate.admit(v4, t0)));
        assert!(!gate.admit(v4, t0));
        let v6: IpAddr = "2001:db8::1".parse().unwrap();
        assert!((0..20).all(|_| gate.admit(v6, t0)));
        assert!(!gate.admit(v6, t0));
        assert!(gate.admit("2001:db8:0:1::1".parse().unwrap(), t0));
    }

    #[test]
    fn gate_aggregates_v6_slash_56() {
        let gate = AddrGate::with_defaults();
        let t0 = Instant::now();
        let mut admitted = 0;
        for subnet in 0..10u16 {
            let ip: IpAddr = format!("2001:db8:0:{subnet:x}::1").parse().unwrap();
            admitted += (0..20).filter(|_| gate.admit(ip, t0)).count();
        }
        assert_eq!(admitted, 60);
    }
}
