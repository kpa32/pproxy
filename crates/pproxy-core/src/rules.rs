use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;
use std::sync::LazyLock;

/// Built-in direct (bypass) networks matching the historical hard-coded LAN
/// ranges: RFC 1918, link-local, CGNAT, IPv6 unique-local and link-local.
pub const DEFAULT_BYPASS_CIDRS: &[&str] = &[
    "10.0.0.0/8",
    "100.64.0.0/10",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "fc00::/7",
    "fe80::/10",
];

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
/// into the hook. Unlike LAN ranges this set is intentionally not configurable.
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

fn is_loopback(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => v6.is_loopback(),
    }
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

/// Error returned when parsing a user-supplied CIDR string fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CidrParseError {
    #[error("invalid IP address")]
    InvalidAddress,
    #[error("invalid prefix length")]
    InvalidPrefix,
}

/// A normalized IPv4 or IPv6 CIDR network (`192.168.1.0/24` or a single IP).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Cidr {
    V4 { network: u32, prefix: u8 },
    V6 { network: u128, prefix: u8 },
}

fn mask_v4(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    }
}

fn mask_v6(prefix: u8) -> u128 {
    if prefix == 0 {
        0
    } else {
        u128::MAX << (128 - prefix)
    }
}

impl Cidr {
    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = canonical_ip(ip);
        match (*self, ip) {
            (Cidr::V4 { network, prefix }, IpAddr::V4(v4)) => {
                (u32::from(v4) & mask_v4(prefix)) == network
            }
            (Cidr::V6 { network, prefix }, IpAddr::V6(v6)) => {
                (u128::from(v6) & mask_v6(prefix)) == network
            }
            _ => false,
        }
    }
}

impl FromStr for Cidr {
    type Err = CidrParseError;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        let trimmed = input.trim();
        let (addr_part, prefix_part) = match trimmed.split_once('/') {
            Some((addr, prefix)) => (addr.trim(), Some(prefix.trim())),
            None => (trimmed, None),
        };
        let addr: IpAddr = addr_part
            .parse()
            .map_err(|_| CidrParseError::InvalidAddress)?;
        match addr {
            IpAddr::V4(v4) => {
                let prefix = match prefix_part {
                    Some(text) => text
                        .parse::<u8>()
                        .map_err(|_| CidrParseError::InvalidPrefix)?,
                    None => 32,
                };
                if prefix > 32 {
                    return Err(CidrParseError::InvalidPrefix);
                }
                Ok(Cidr::V4 {
                    network: u32::from(v4) & mask_v4(prefix),
                    prefix,
                })
            }
            IpAddr::V6(v6) => {
                let raw_prefix = match prefix_part {
                    Some(text) => text
                        .parse::<u8>()
                        .map_err(|_| CidrParseError::InvalidPrefix)?,
                    None => 128,
                };
                if raw_prefix > 128 {
                    return Err(CidrParseError::InvalidPrefix);
                }
                // Normalize IPv4-mapped IPv6 networks (e.g. ::ffff:192.168.1.0/120)
                // into their IPv4 equivalent when the prefix fits.
                if let Some(v4) = v6.to_ipv4_mapped()
                    && raw_prefix >= 96
                {
                    let prefix = raw_prefix - 96;
                    return Ok(Cidr::V4 {
                        network: u32::from(v4) & mask_v4(prefix),
                        prefix,
                    });
                }
                Ok(Cidr::V6 {
                    network: u128::from(v6) & mask_v6(raw_prefix),
                    prefix: raw_prefix,
                })
            }
        }
    }
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Cidr::V4 { network, prefix } => {
                write!(f, "{}/{}", Ipv4Addr::from(*network), prefix)
            }
            Cidr::V6 { network, prefix } => {
                write!(f, "{}/{}", Ipv6Addr::from(*network), prefix)
            }
        }
    }
}

/// Parse a list of CIDR strings, silently skipping invalid entries and
/// duplicate networks. Used on the hook side for hand-edited configs.
pub fn parse_cidrs(list: &[String]) -> Vec<Cidr> {
    let mut parsed = Vec::new();
    for item in list {
        if let Ok(cidr) = item.parse::<Cidr>()
            && !parsed.contains(&cidr)
        {
            parsed.push(cidr);
        }
    }
    parsed
}

/// Default bypass network strings for fresh configs / protocol defaults.
pub fn default_bypass_cidrs_strings() -> Vec<String> {
    DEFAULT_BYPASS_CIDRS.iter().map(|s| s.to_string()).collect()
}

/// Parsed default bypass networks.
pub fn default_bypass_cidrs() -> Vec<Cidr> {
    DEFAULT_BYPASS_CIDRS
        .iter()
        .filter_map(|s| s.parse().ok())
        .collect()
}

/// Why a destination was connected directly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BypassReason {
    Loopback,
    /// Unspecified / multicast / broadcast / IPv6 link-local special addresses.
    Special,
    /// Matched one of the configured bypass CIDR networks.
    Cidr,
}

/// Decide whether a destination address should bypass the proxy and why.
///
/// Fixed loopback/special addresses are always direct. When `bypass_lan` is
/// enabled, addresses matching `cidrs` are direct as well. The fake-IP range
/// (198.18.0.0/15) is deliberately never in the default list.
pub fn bypass_reason(ip: IpAddr, bypass_lan: bool, cidrs: &[Cidr]) -> Option<BypassReason> {
    let ip = canonical_ip(ip);
    if is_loopback(ip) {
        return Some(BypassReason::Loopback);
    }
    if is_always_direct(ip) {
        return Some(BypassReason::Special);
    }
    if !bypass_lan {
        return None;
    }
    if cidrs.iter().any(|cidr| cidr.contains(ip)) {
        return Some(BypassReason::Cidr);
    }
    None
}

/// Decide whether a destination address should bypass the proxy using the
/// built-in default LAN ranges.
pub fn should_bypass(ip: IpAddr, bypass_lan: bool) -> bool {
    static DEFAULT_CIDRS: LazyLock<Vec<Cidr>> = LazyLock::new(default_bypass_cidrs);
    should_bypass_with(ip, bypass_lan, &DEFAULT_CIDRS)
}

/// Decide whether a destination address should bypass the proxy using a
/// caller-supplied CIDR list.
pub fn should_bypass_with(ip: IpAddr, bypass_lan: bool, cidrs: &[Cidr]) -> bool {
    bypass_reason(ip, bypass_lan, cidrs).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn cidrs(list: &[&str]) -> Vec<Cidr> {
        list.iter().map(|s| s.parse().unwrap()).collect()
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

    #[test]
    fn cidr_parsing_normalizes_and_validates() {
        let c: Cidr = "192.168.1.77/24".parse().unwrap();
        assert_eq!(c.to_string(), "192.168.1.0/24");
        assert_eq!(
            "192.168.1.5".parse::<Cidr>().unwrap().to_string(),
            "192.168.1.5/32"
        );
        assert_eq!(
            "10.0.0.0/8".parse::<Cidr>().unwrap().to_string(),
            "10.0.0.0/8"
        );
        assert_eq!(
            "0.0.0.0/0".parse::<Cidr>().unwrap().to_string(),
            "0.0.0.0/0"
        );
        assert_eq!(
            "fd12::1/64".parse::<Cidr>().unwrap().to_string(),
            "fd12::/64"
        );
        assert_eq!(
            "::ffff:192.168.1.9/120"
                .parse::<Cidr>()
                .unwrap()
                .to_string(),
            "192.168.1.0/24"
        );
        assert_eq!(
            "fe80::1".parse::<Cidr>().unwrap().to_string(),
            "fe80::1/128"
        );
        assert_eq!(
            " 192.168.1.0/24 ".parse::<Cidr>().unwrap().to_string(),
            "192.168.1.0/24"
        );

        assert_eq!(
            "not-an-ip".parse::<Cidr>().unwrap_err(),
            CidrParseError::InvalidAddress
        );
        assert_eq!(
            "192.168.1.0/33".parse::<Cidr>().unwrap_err(),
            CidrParseError::InvalidPrefix
        );
        assert_eq!(
            "10.0.0.0/-1".parse::<Cidr>().unwrap_err(),
            CidrParseError::InvalidPrefix
        );
        assert_eq!(
            "10.0.0.0/".parse::<Cidr>().unwrap_err(),
            CidrParseError::InvalidPrefix
        );
        assert_eq!(
            "fd00::/129".parse::<Cidr>().unwrap_err(),
            CidrParseError::InvalidPrefix
        );
        assert_eq!(
            "10.0.0.1/24/8".parse::<Cidr>().unwrap_err(),
            CidrParseError::InvalidPrefix
        );
    }

    #[test]
    fn cidr_matching_handles_ipv4_ipv6_and_mapped() {
        let list = cidrs(&["192.168.1.0/24", "10.8.0.0/16", "fd12::/64"]);
        assert!(should_bypass_with(ip("192.168.1.1"), true, &list));
        assert!(should_bypass_with(ip("192.168.1.255"), true, &list));
        assert!(!should_bypass_with(ip("192.168.2.1"), true, &list));
        assert!(should_bypass_with(ip("10.8.5.4"), true, &list));
        assert!(should_bypass_with(ip("fd12::1234"), true, &list));
        assert!(!should_bypass_with(ip("fd13::1"), true, &list));
        assert!(should_bypass_with(ip("::ffff:192.168.1.10"), true, &list));
        // Switch off disables even matching configured CIDRs.
        assert!(!should_bypass_with(ip("192.168.1.1"), false, &list));
        // Loopback stays direct even with switch off and empty list.
        assert!(should_bypass_with(ip("127.0.0.1"), false, &[]));
    }

    #[test]
    fn custom_cidr_list_replaces_default_lan_ranges() {
        let only_office = cidrs(&["192.168.50.0/24"]);
        assert!(should_bypass_with(ip("192.168.50.9"), true, &only_office));
        // Other private ranges are no longer bypassed once removed from the list.
        assert!(!should_bypass_with(ip("192.168.51.9"), true, &only_office));
        assert!(!should_bypass_with(ip("10.1.2.3"), true, &only_office));
        // Empty list means only fixed loopback/special addresses are direct.
        assert!(!should_bypass_with(ip("192.168.1.1"), true, &[]));
        assert!(should_bypass_with(ip("127.0.0.1"), true, &[]));
        assert!(!should_bypass_with(ip("169.254.1.1"), true, &[]));
    }

    #[test]
    fn bypass_reason_distinguishes_categories() {
        let list = cidrs(&["192.168.1.0/24"]);
        assert_eq!(
            bypass_reason(ip("127.0.0.1"), true, &list),
            Some(BypassReason::Loopback)
        );
        assert_eq!(
            bypass_reason(ip("::ffff:127.0.0.1"), true, &list),
            Some(BypassReason::Loopback)
        );
        assert_eq!(
            bypass_reason(ip("224.0.0.1"), true, &list),
            Some(BypassReason::Special)
        );
        assert_eq!(
            bypass_reason(ip("fe80::1"), true, &list),
            Some(BypassReason::Special)
        );
        assert_eq!(
            bypass_reason(ip("192.168.1.4"), true, &list),
            Some(BypassReason::Cidr)
        );
        assert_eq!(bypass_reason(ip("192.168.2.4"), true, &list), None);
        assert_eq!(bypass_reason(ip("8.8.8.8"), true, &list), None);
    }

    #[test]
    fn parse_cidrs_skips_invalid_and_duplicates() {
        let raw = vec![
            "192.168.1.0/24".to_string(),
            "bad".to_string(),
            "192.168.1.5/24".to_string(),
            "10.0.0.0/8".to_string(),
        ];
        assert_eq!(
            parse_cidrs(&raw),
            vec![
                "192.168.1.0/24".parse::<Cidr>().unwrap(),
                "10.0.0.0/8".parse::<Cidr>().unwrap()
            ]
        );
    }

    #[test]
    fn default_bypass_list_matches_default_helpers() {
        let defaults = default_bypass_cidrs();
        assert_eq!(defaults.len(), DEFAULT_BYPASS_CIDRS.len());
        assert_eq!(
            default_bypass_cidrs_strings().len(),
            DEFAULT_BYPASS_CIDRS.len()
        );
        assert!(defaults.iter().any(|c| c.contains(ip("192.168.1.1"))));
        assert!(defaults.iter().any(|c| c.contains(ip("10.1.2.3"))));
        assert!(defaults.iter().any(|c| c.contains(ip("fd00::1"))));
        assert!(!defaults.iter().any(|c| c.contains(ip("8.8.8.8"))));
    }
}
