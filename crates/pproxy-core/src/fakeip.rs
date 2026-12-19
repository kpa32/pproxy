use std::collections::{HashMap, VecDeque};
use std::net::Ipv4Addr;
use std::sync::Mutex;

/// Base of the benchmarking range 198.18.0.0/15 used for fake-IPs.
pub const FAKE_IP_NETWORK: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 0);
const FAKE_IP_MASK: u32 = 0xFFFE_0000;
const FAKE_IP_FIRST: u32 = 0xC612_0001; // 198.18.0.1
const FAKE_IP_LAST: u32 = 0xC613_FFFE; // 198.19.255.254

/// Returns true for addresses inside 198.18.0.0/15.
pub fn is_fake_ip(ip: Ipv4Addr) -> bool {
    (u32::from(ip) & FAKE_IP_MASK) == u32::from(FAKE_IP_NETWORK)
}

#[derive(Debug, Clone)]
struct Entry {
    domain: String,
    generation: u64,
}

struct Inner {
    next: u32,
    generation: u64,
    by_domain: HashMap<String, Ipv4Addr>,
    by_ip: HashMap<Ipv4Addr, Entry>,
    order: VecDeque<(Ipv4Addr, u64)>,
}

/// Deterministic, bounded allocator mapping hostnames to fake IP addresses.
///
/// Hooked `getaddrinfo` calls hand out addresses from this pool; the hooked
/// `connect`/`sendto` translates them back into hostnames which are then sent
/// to the proxy (ATYP=DOMAIN for SOCKS5, `host:port` for HTTP CONNECT). The
/// hostname is therefore resolved by the proxy, never by the local resolver.
pub struct FakeIpPool {
    inner: Mutex<Inner>,
    capacity: usize,
}

impl std::fmt::Debug for FakeIpPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FakeIpPool")
            .field("capacity", &self.capacity)
            .finish()
    }
}

impl FakeIpPool {
    pub fn new(capacity: usize) -> Self {
        let capacity = capacity
            .max(1)
            .min((FAKE_IP_LAST - FAKE_IP_FIRST + 1) as usize);
        Self {
            inner: Mutex::new(Inner {
                next: FAKE_IP_FIRST,
                generation: 0,
                by_domain: HashMap::new(),
                by_ip: HashMap::new(),
                order: VecDeque::new(),
            }),
            capacity,
        }
    }

    pub fn allocate(&self, domain: &str) -> Ipv4Addr {
        let domain = normalize_domain(domain);
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ip) = inner.by_domain.get(&domain) {
            return *ip;
        }
        // Evict the oldest entry when at capacity.
        while inner.by_ip.len() >= self.capacity {
            match inner.order.pop_front() {
                Some((old_ip, generation)) => {
                    if let Some(entry) = inner.by_ip.get(&old_ip)
                        && entry.generation == generation
                    {
                        let old_domain = entry.domain.clone();
                        inner.by_ip.remove(&old_ip);
                        inner.by_domain.remove(&old_domain);
                    }
                }
                None => break,
            }
        }
        // Find a free address, wrapping within the range if needed.
        let mut ip_num = inner.next;
        for _ in 0..=(FAKE_IP_LAST - FAKE_IP_FIRST) {
            let ip = Ipv4Addr::from(ip_num);
            ip_num = if ip_num >= FAKE_IP_LAST {
                FAKE_IP_FIRST
            } else {
                ip_num + 1
            };
            if !inner.by_ip.contains_key(&ip) {
                inner.next = ip_num;
                inner.generation += 1;
                let generation = inner.generation;
                inner.by_domain.insert(domain.clone(), ip);
                inner.by_ip.insert(
                    ip,
                    Entry {
                        domain: domain.clone(),
                        generation,
                    },
                );
                inner.order.push_back((ip, generation));
                return ip;
            }
        }
        // Pool is exhausted (capacity equals range size); reuse the first slot.
        let ip = Ipv4Addr::from(FAKE_IP_FIRST);
        if let Some(old_domain) = inner.by_ip.get(&ip).map(|e| e.domain.clone()) {
            inner.by_domain.remove(&old_domain);
        }
        inner.generation += 1;
        let generation = inner.generation;
        inner.by_domain.insert(domain.clone(), ip);
        inner.by_ip.insert(ip, Entry { domain, generation });
        inner.order.push_back((ip, generation));
        ip
    }

    /// Reverse lookup for a fake IP; returns the original hostname.
    pub fn lookup(&self, ip: Ipv4Addr) -> Option<String> {
        if !is_fake_ip(ip) {
            return None;
        }
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.by_ip.get(&ip).map(|e| e.domain.clone())
    }

    pub fn len(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .by_ip
            .len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Drop all mappings and release their allocations (used before the hook
    /// DLL unloads so repeated inject/unload cycles do not retain memory).
    pub fn clear(&self) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        *inner = Inner {
            next: FAKE_IP_FIRST,
            generation: 0,
            by_domain: HashMap::new(),
            by_ip: HashMap::new(),
            order: VecDeque::new(),
        };
    }
}

fn normalize_domain(domain: &str) -> String {
    domain.trim().trim_end_matches('.').to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fake_range_detection() {
        assert!(is_fake_ip(Ipv4Addr::new(198, 18, 0, 1)));
        assert!(is_fake_ip(Ipv4Addr::new(198, 19, 255, 254)));
        assert!(!is_fake_ip(Ipv4Addr::new(198, 17, 255, 255)));
        assert!(!is_fake_ip(Ipv4Addr::new(198, 20, 0, 0)));
        assert!(!is_fake_ip(Ipv4Addr::new(8, 8, 8, 8)));
    }

    #[test]
    fn allocate_is_stable_and_normalizes_domains() {
        let pool = FakeIpPool::new(16);
        let a = pool.allocate("Example.COM.");
        let b = pool.allocate("example.com");
        assert_eq!(a, b);
        assert!(is_fake_ip(a));
        assert_eq!(pool.lookup(a).as_deref(), Some("example.com"));
        assert_eq!(pool.len(), 1);
        pool.clear();
        assert!(pool.is_empty());
        assert_eq!(pool.lookup(a), None);
    }

    #[test]
    fn distinct_domains_get_distinct_ips() {
        let pool = FakeIpPool::new(16);
        let a = pool.allocate("a.test");
        let b = pool.allocate("b.test");
        assert_ne!(a, b);
        assert_eq!(pool.lookup(a).as_deref(), Some("a.test"));
        assert_eq!(pool.lookup(b).as_deref(), Some("b.test"));
        assert_eq!(pool.len(), 2);
    }

    #[test]
    fn eviction_respects_capacity() {
        let pool = FakeIpPool::new(2);
        let a = pool.allocate("a.test");
        let _b = pool.allocate("b.test");
        let c = pool.allocate("c.test");
        assert_eq!(pool.len(), 2);
        assert_eq!(pool.lookup(a), None, "oldest entry must be evicted");
        assert!(pool.lookup(c).is_some());
    }

    #[test]
    fn lookup_rejects_non_fake_ips() {
        let pool = FakeIpPool::new(4);
        assert_eq!(pool.lookup(Ipv4Addr::new(8, 8, 8, 8)), None);
        assert!(pool.is_empty());
    }

    #[test]
    fn zero_capacity_is_clamped_to_one() {
        let pool = FakeIpPool::new(0);
        let a = pool.allocate("a.test");
        let b = pool.allocate("b.test");
        assert_ne!(a, b);
        assert_eq!(pool.len(), 1);
        assert!(pool.lookup(a).is_none());
        assert!(pool.lookup(b).is_some());
    }
}
