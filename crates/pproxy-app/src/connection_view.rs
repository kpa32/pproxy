//! Pure filtering and formatting helpers for the Connections page.

use pproxy_core::ConnectionRoute;
use pproxy_injector::ConnectionInfo;

/// Filter connection rows by free-text query (process name / PID / target /
/// egress), route kind, and active-only toggle. Preserves engine ordering.
pub fn filter_connections(
    connections: &[ConnectionInfo],
    query: &str,
    route_filter: Option<ConnectionRoute>,
    active_only: bool,
) -> Vec<ConnectionInfo> {
    let needle = query.trim().to_ascii_lowercase();
    connections
        .iter()
        .filter(|row| {
            if active_only && !row.active {
                return false;
            }
            if let Some(route) = route_filter
                && row.route != route
            {
                return false;
            }
            if needle.is_empty() {
                return true;
            }
            row.process_name.to_ascii_lowercase().contains(&needle)
                || row.pid.to_string().contains(&needle)
                || row.target.to_ascii_lowercase().contains(&needle)
                || row.egress.to_ascii_lowercase().contains(&needle)
        })
        .cloned()
        .collect()
}

/// Human-readable binary byte size (1 KB = 1024 B).
pub fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let mut value = bytes as f64;
    let mut unit = 0usize;
    while value >= 1024.0 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    if value >= 100.0 {
        format!("{value:.0} {}", UNITS[unit])
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

/// Per-second transfer rate label.
pub fn format_rate(bytes_per_sec: f64) -> String {
    if !bytes_per_sec.is_finite() || bytes_per_sec < 0.5 {
        return "0 B/s".to_string();
    }
    format!("{}/s", format_bytes(bytes_per_sec.round() as u64))
}

/// Compact duration label (`12s`, `3m05s`, `2h10m`).
pub fn format_duration(ms: u64) -> String {
    let total_secs = ms / 1000;
    if total_secs < 60 {
        format!("{total_secs}s")
    } else if total_secs < 3600 {
        format!("{}m{:02}s", total_secs / 60, total_secs % 60)
    } else {
        format!("{}h{:02}m", total_secs / 3600, (total_secs % 3600) / 60)
    }
}

/// Format `target` + `port`, bracketing raw IPv6 literals.
pub fn format_target(target: &str, port: u16) -> String {
    if target.contains(':') && !target.starts_with('[') {
        format!("[{target}]:{port}")
    } else {
        format!("{target}:{port}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pproxy_core::{ConnectionProtocol, ConnectionReason};
    use std::net::SocketAddr;
    use std::str::FromStr;

    #[allow(clippy::too_many_arguments)]
    fn row(
        id: u64,
        pid: u32,
        process: &str,
        target: &str,
        port: u16,
        route: ConnectionRoute,
        egress: &str,
        active: bool,
    ) -> ConnectionInfo {
        ConnectionInfo {
            id,
            pid,
            process_name: process.into(),
            protocol: ConnectionProtocol::Tcp,
            target: target.into(),
            port,
            route,
            egress: egress.into(),
            reason: None,
            detail: String::new(),
            active,
            started_ms: 1000 + id,
            ended_ms: if active { None } else { Some(2000 + id) },
            up_bytes: 0,
            down_bytes: 0,
        }
    }

    fn sample_rows() -> Vec<ConnectionInfo> {
        vec![
            row(
                1,
                100,
                "firefox.exe",
                "example.com",
                443,
                ConnectionRoute::Proxy,
                "clash",
                true,
            ),
            row(
                2,
                101,
                "game.exe",
                "192.168.1.5",
                445,
                ConnectionRoute::Direct,
                "",
                false,
            ),
            row(
                3,
                102,
                "game.exe",
                "10.0.0.8",
                80,
                ConnectionRoute::Blocked,
                "",
                false,
            ),
        ]
    }

    #[test]
    fn filter_by_query_route_and_active() {
        let rows = sample_rows();
        assert_eq!(filter_connections(&rows, "", None, false).len(), 3);
        assert_eq!(filter_connections(&rows, "FIREfox", None, false).len(), 1);
        assert_eq!(filter_connections(&rows, "101", None, false).len(), 1);
        assert_eq!(filter_connections(&rows, "192.168", None, false).len(), 1);
        assert_eq!(filter_connections(&rows, "clash", None, false).len(), 1);
        assert_eq!(
            filter_connections(&rows, "", Some(ConnectionRoute::Direct), false).len(),
            1
        );
        assert_eq!(
            filter_connections(&rows, "", Some(ConnectionRoute::Proxy), true).len(),
            1
        );
        assert_eq!(filter_connections(&rows, "", None, true).len(), 1);
        assert_eq!(filter_connections(&rows, "missing", None, false).len(), 0);
        // Query + route filter are combined.
        assert_eq!(
            filter_connections(&rows, "game", Some(ConnectionRoute::Blocked), false).len(),
            1
        );
    }

    #[test]
    fn byte_and_rate_formatting() {
        assert_eq!(format_bytes(0), "0 B");
        assert_eq!(format_bytes(999), "999 B");
        assert_eq!(format_bytes(1024), "1.0 KB");
        assert_eq!(format_bytes(1536), "1.5 KB");
        assert_eq!(format_bytes(10 * 1024 * 1024), "10.0 MB");
        assert_eq!(format_bytes(1024_u64 * 1024 * 1024), "1.0 GB");
        assert_eq!(format_rate(0.0), "0 B/s");
        assert_eq!(format_rate(f64::NAN), "0 B/s");
        assert_eq!(format_rate(2048.0), "2.0 KB/s");
    }

    #[test]
    fn duration_and_target_formatting() {
        assert_eq!(format_duration(0), "0s");
        assert_eq!(format_duration(12_400), "12s");
        assert_eq!(format_duration(65_000), "1m05s");
        assert_eq!(format_duration(3_750_000), "1h02m");
        assert_eq!(format_target("example.com", 443), "example.com:443");
        assert_eq!(format_target("192.168.1.5", 445), "192.168.1.5:445");
        assert_eq!(format_target("fd00::1", 8443), "[fd00::1]:8443");
        assert_eq!(format_target("[fd00::1]", 8443), "[fd00::1]:8443");
    }

    #[test]
    fn reason_enum_roundtrip_in_row_fields() {
        let mut r = row(9, 5, "app.exe", "x", 1, ConnectionRoute::Failed, "", false);
        r.reason = Some(ConnectionReason::HandshakeFailed);
        r.detail = "auth failed".into();
        assert_eq!(r.reason, Some(ConnectionReason::HandshakeFailed));
        let cloned = filter_connections(&[r], "app", None, false);
        assert_eq!(cloned[0].detail, "auth failed");
        assert!(SocketAddr::from_str("127.0.0.1:80").is_ok());
    }
}
