//! Counters for the relay's bounds, each held by a guard that gives its place back when dropped — a
//! connection that ends any way at all (an error, a timeout, a panic in its task) cannot leak a
//! place.
//!
//! Addresses are counted by [`ip_key`]: an IPv4 address as itself, an IPv6 address by its /64,
//! since one subscriber commonly holds a whole /64 and would otherwise have limits without end.
//! Addresses live here only while counted; nothing here is logged.

use std::collections::HashMap;
use std::hash::Hash;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::time::Instant;

/// The address a limit counts: IPv4 as is (an IPv4-mapped IPv6 address as its IPv4), IPv6 by /64.
pub fn ip_key(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => {
            let s = v6.segments();
            IpAddr::V6(Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
        }
        v4 => v4,
    }
}

struct Counts<K> {
    total: usize,
    by_key: HashMap<K, usize>,
}

/// Places counted in all and per key.
pub struct Counter<K: Hash + Eq + Clone> {
    total_max: usize,
    per_key_max: usize,
    counts: Mutex<Counts<K>>,
}

/// One place in a [`Counter`], given back on drop.
pub struct Guard<K: Hash + Eq + Clone> {
    counter: Arc<Counter<K>>,
    key: K,
}

impl<K: Hash + Eq + Clone> Counter<K> {
    pub fn new(total_max: usize, per_key_max: usize) -> Arc<Counter<K>> {
        Arc::new(Counter { total_max, per_key_max, counts: Mutex::new(Counts { total: 0, by_key: HashMap::new() }) })
    }

    /// A place for `key`, or `None` when over either bound.
    pub fn acquire(self: &Arc<Self>, key: K) -> Option<Guard<K>> {
        let mut counts = self.counts.lock().unwrap_or_else(|e| e.into_inner());
        if counts.total >= self.total_max {
            return None;
        }
        let n = counts.by_key.entry(key.clone()).or_insert(0);
        if *n >= self.per_key_max {
            return None;
        }
        *n += 1;
        counts.total += 1;
        Some(Guard { counter: Arc::clone(self), key })
    }

    pub fn total(&self) -> usize {
        self.counts.lock().unwrap_or_else(|e| e.into_inner()).total
    }
}

impl<K: Hash + Eq + Clone> Drop for Guard<K> {
    fn drop(&mut self) {
        let mut counts = self.counter.counts.lock().unwrap_or_else(|e| e.into_inner());
        counts.total -= 1;
        if let Some(n) = counts.by_key.get_mut(&self.key) {
            *n -= 1;
            if *n == 0 {
                counts.by_key.remove(&self.key);
            }
        }
    }
}

/// At most `max` events per address in each window (a fixed window per address, which is enough to
/// slow down someone trying keys or codes).
pub struct Rate {
    max: u32,
    window: Duration,
    seen: Mutex<HashMap<IpAddr, (Instant, u32)>>,
}

impl Rate {
    pub fn new(max: u32, window: Duration) -> Rate {
        Rate { max, window, seen: Mutex::new(HashMap::new()) }
    }

    /// Counts one event from `ip`; whether it is within the limit.
    pub fn allow(&self, ip: IpAddr) -> bool {
        let now = Instant::now();
        let mut seen = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        if seen.len() > 4096 {
            seen.retain(|_, (start, _)| now.duration_since(*start) < self.window);
        }
        let entry = seen.entry(ip).or_insert((now, 0));
        if now.duration_since(entry.0) >= self.window {
            *entry = (now, 0);
        }
        entry.1 += 1;
        entry.1 <= self.max
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn places_are_bounded_in_all_and_per_key_and_come_back() {
        let c = Counter::new(3, 2);
        let a1 = c.acquire("a").unwrap();
        let _a2 = c.acquire("a").unwrap();
        assert!(c.acquire("a").is_none(), "per key");
        let _b1 = c.acquire("b").unwrap();
        assert!(c.acquire("c").is_none(), "in all");
        drop(a1);
        assert_eq!(c.total(), 2);
        assert!(c.acquire("a").is_some());
    }

    #[test]
    fn ipv6_counts_by_64_and_mapped_ipv4_as_ipv4() {
        let a: IpAddr = "2001:db8:1:2:aaaa::1".parse().unwrap();
        let b: IpAddr = "2001:db8:1:2:bbbb::9".parse().unwrap();
        assert_eq!(ip_key(a), ip_key(b));
        assert_ne!(ip_key(a), ip_key("2001:db8:1:3::1".parse().unwrap()));
        assert_eq!(ip_key("::ffff:192.0.2.1".parse().unwrap()), "192.0.2.1".parse::<IpAddr>().unwrap());
    }

    #[tokio::test(start_paused = true)]
    async fn a_rate_resets_after_its_window() {
        let r = Rate::new(2, Duration::from_secs(60));
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        assert!(r.allow(ip) && r.allow(ip));
        assert!(!r.allow(ip));
        assert!(r.allow("192.0.2.2".parse().unwrap()));
        tokio::time::advance(Duration::from_secs(61)).await;
        assert!(r.allow(ip));
    }
}
