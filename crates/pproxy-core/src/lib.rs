//! Pure, platform-independent building blocks shared by the injector,
//! the injected hook DLL and the desktop UI.
//!
//! Everything in this crate is deterministic and unit-tested; no Windows API
//! calls live here so the protocol and configuration logic can be verified on
//! any host.

pub mod config;
pub mod fakeip;
pub mod http;
pub mod i18n;
pub mod ipc;
pub mod rules;
pub mod socks5;
pub mod store;

pub use config::{
    CONFIG_SCHEMA_VERSION, Config, ConfigError, Language, ProcessRule, ProxyFailurePolicy,
    ProxyProfile, ProxyProtocol, Settings, ThemePreference, default_config_dir,
    default_config_path,
};
pub use fakeip::{FAKE_IP_NETWORK, FakeIpPool, is_fake_ip};
pub use ipc::{
    ConnectionProtocol, ConnectionReason, ConnectionRoute, EventCategory, HookConfig, HookMessage,
    InjectorMessage, LogLevel, command_pipe_name, decode_frame_bytes, encode_frame,
    event_pipe_name, read_frame, write_frame,
};
pub use rules::{
    BypassReason, Cidr, CidrParseError, DEFAULT_BYPASS_CIDRS, bypass_reason, canonical_ip,
    default_bypass_cidrs, default_bypass_cidrs_strings, is_always_direct, normalize_process_name,
    parse_cidrs, should_bypass, should_bypass_with,
};
pub use socks5::Target;
pub use store::{ConfigStore, StoreError};

/// Current wall-clock time in milliseconds since the Unix epoch.
pub fn now_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or_default()
}
