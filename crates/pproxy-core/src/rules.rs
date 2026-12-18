use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Normalize a process name for rule matching: trim, lower-case, and add the
/// `.exe` suffix when no extension is present (Windows executables).
pub fn normalize_process_name(name: &str) -> String {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let mut lower = trimmed.to_ascii_lowercase();
    if !lower.ends_with(".exe") && !lower.contains('.') {
        lower.push_str(".exe");
    }
    lower
}

/// Whether an address must always be reached directly (never proxied).
///
/// Loopback and other special-purpose addresses are always bypassed: proxying
/// them would break local IPC and could loop our own proxy connection back
/// into the hook.
pub fn is_always_direct(ip: IpAddr) -> bool {
    let ip = canonical_ip(ip);
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_unspecified()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4 == Ipv4Addr::new(255, 255, 255, 255)
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || v6.is_unicast_link_local()
        }
    }
}

fn is_private_or_lan_v4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    // 10.0.0.0/8
    o[0] == 10
        // 172.16.0.0/12
        || (o[0] == 172 && (16..=31).contains(&o[1]))
        // 192.168.0.0/16
        || (o[0] == 192 && o[1] == 168)
        // 169.254.0.0/16 link-local
        || (o[0] == 169 && o[1] == 254)
        // 100.64.0.0/10 carrier-grade NAT
        || (o[0] == 100 && (64..=127).contains(&o[1]))
}

fn is_private_or_lan_v6(v6: Ipv6Addr) -> bool {
    let seg = v6.segments();
    // fc00::/7 unique local
    (seg[0] & 0xfe00) == 0xfc00
        // fe80::/10 link local
        || (seg[0] & 0xffc0) == 0xfe80
}

/// Map IPv4-mapped IPv6 addresses (::ffff:a.b.c.d) to plain IPv4 so the same
/// classification rules apply.
pub fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        other => other,
    }
}

/// Decide whether a destination address should bypass the proxy.
///
/// `bypass_lan` additionally skips private/link-local/CGNAT ranges. The
/// fake-IP range (198.18.0.0/15) is deliberately never bypassed.
pub fn should_bypass(ip: IpAddr, bypass_lan: bool) -> bool {
    let ip = canonical_ip(ip);
    if is_always_direct(ip) {
        return true;
    }
    if !bypass_lan {
        return false;
    }
    match ip {
        IpAddr::V4(v4) => is_private_or_lan_v4(v4),
        IpAddr::V6(v6) => is_private_or_lan_v6(v6),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn process_name_normalization() {
        assert_eq!(normalize_process_name("  Chrome.EXE "), "chrome.exe");
        assert_eq!(normalize_process_name("Notepad"), "notepad.exe");
        assert_eq!(normalize_process_name(""), "");
        assert_eq!(normalize_process_name("   "), "");
        assert_eq!(normalize_process_name("my.app"), "my.app");
    }

    #[test]
    fn loopback_and_special_are_always_direct() {
        for addr in [
            "127.0.0.1",
            "127.1.2.3",
            "0.0.0.0",
            "224.0.0.1",
            "255.255.255.255",
            "::1",
            "::",
            "ff02::1",
            "fe80::1",
            "::ffff:127.0.0.1",
        ] {
            assert!(should_bypass(ip(addr), false), "{addr} must bypass");
            assert!(should_bypass(ip(addr), true), "{addr} must bypass");
        }
    }

    #[test]
    fn lan_ranges_respect_switch() {
        for addr in [
            "10.1.2.3",
            "172.16.0.1",
            "172.31.255.254",
            "192.168.1.1",
            "169.254.1.2",
            "100.64.0.1",
            "fc00::1",
            "fd12::1",
        ] {
            assert!(
                should_bypass(ip(addr), true),
                "{addr} should bypass when on"
            );
            assert!(
                !should_bypass(ip(addr), false),
                "{addr} should proxy when bypass_lan off"
            );
        }
    }

    #[test]
    fn public_and_fake_ip_are_proxied() {
        for addr in [
            "8.8.8.8",
            "1.1.1.1",
            "203.0.113.10",
            "198.18.0.1",
            "198.18.123.45",
            "198.19.255.254",
            "2606:4700:4700::1111",
            "::ffff:8.8.8.8",
        ] {
            assert!(
                !should_bypass(ip(addr), true),
                "{addr} should go through proxy"
            );
        }
    }

    #[test]
    fn boundaries_of_lan_ranges() {
        assert!(!should_bypass(ip("172.15.255.255"), true));
        assert!(!should_bypass(ip("172.32.0.1"), true));
        assert!(!should_bypass(ip("100.63.255.255"), true));
        assert!(!should_bypass(ip("100.128.0.1"), true));
        assert!(!should_bypass(ip("192.169.0.1"), true));
    }
}
