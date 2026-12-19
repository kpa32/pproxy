use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::rules::normalize_process_name;

/// Current on-disk configuration schema version.
pub const CONFIG_SCHEMA_VERSION: u32 = 1;

/// Proxy protocol spoken to the upstream egress server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ProxyProtocol {
    #[default]
    Socks5,
    Http,
}

impl ProxyProtocol {
    pub fn label(self) -> &'static str {
        match self {
            Self::Socks5 => "SOCKS5",
            Self::Http => "HTTP",
        }
    }

    pub fn supports_udp(self) -> bool {
        matches!(self, Self::Socks5)
    }
}

/// A reusable upstream proxy configuration ("出口" / egress profile).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyProfile {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub protocol: ProxyProtocol,
    pub host: String,
    pub port: u16,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
}

impl ProxyProfile {
    /// Create a new profile with a generated unique id.
    pub fn new(
        name: impl Into<String>,
        protocol: ProxyProtocol,
        host: impl Into<String>,
        port: u16,
        username: impl Into<String>,
        password: impl Into<String>,
    ) -> Self {
        Self {
            id: next_profile_id(),
            name: name.into(),
            protocol,
            host: host.into(),
            port,
            username: username.into(),
            password: password.into(),
        }
    }

    pub fn has_auth(&self) -> bool {
        !self.username.is_empty() || !self.password.is_empty()
    }

    /// `host:port`, bracketing IPv6 literals.
    pub fn host_port(&self) -> String {
        format_host_port(&self.host, self.port)
    }

    /// Validate user-editable fields. Returns a human readable message.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.name.trim().is_empty() {
            return Err(ConfigError::Validation("出口名称不能为空".into()));
        }
        let host = self.host.trim();
        if host.is_empty() {
            return Err(ConfigError::Validation("代理主机不能为空".into()));
        }
        if host.chars().any(|c| c.is_whitespace()) {
            return Err(ConfigError::Validation("代理主机不能包含空白字符".into()));
        }
        if self.port == 0 {
            return Err(ConfigError::Validation("端口必须在 1-65535 之间".into()));
        }
        if self.username.len() > 255 || self.password.len() > 255 {
            return Err(ConfigError::Validation(
                "SOCKS5 用户名/密码长度不能超过 255 字节".into(),
            ));
        }
        Ok(())
    }
}

/// Format a host and port into `host:port`, wrapping IPv6 literals in brackets.
pub fn format_host_port(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// Persistent routing rule binding an executable name to an egress profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessRule {
    /// Lower-case executable file name, e.g. `chrome.exe`.
    pub process_name: String,
    pub profile_id: String,
    #[serde(default = "default_true")]
    pub auto_inject: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThemePreference {
    #[default]
    System,
    Light,
    Dark,
}

/// UI and log language.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Language {
    #[default]
    ZhCn,
    En,
}

impl Language {
    /// BCP-47 style code, also used for `README.<code>.md`.
    pub fn code(self) -> &'static str {
        match self {
            Self::ZhCn => "zh-CN",
            Self::En => "en",
        }
    }
}

/// What the hook does with a proxied connection when the upstream proxy is
/// unreachable (connect error / handshake timeout).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxyFailurePolicy {
    /// Fail closed: return an error / drop traffic; never connect directly.
    #[default]
    Block,
    /// Fail open: fall back to a direct local connection (with a cooldown
    /// before retrying the proxy on a later connection).
    Direct,
}

/// Behaviour switches that control how the hook handles traffic.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub theme: ThemePreference,
    /// Language used by the desktop UI and log messages.
    #[serde(default)]
    pub language: Language,
    /// Behaviour when the upstream proxy is unreachable.
    #[serde(default)]
    pub proxy_failure: ProxyFailurePolicy,
    /// Resolve hostnames through the proxy (fake-IP + SOCKS5 domain / HTTP
    /// CONNECT authority) so DNS queries never leak to the local resolver.
    pub remote_dns: bool,
    /// Relay UDP datagrams through the proxy (SOCKS5 UDP ASSOCIATE).
    pub proxy_udp: bool,
    /// Enable the configurable direct (bypass) network list. Loopback and
    /// special-purpose addresses are always direct regardless of this switch.
    pub bypass_lan: bool,
    /// CIDR networks (e.g. `192.168.1.0/24`) reached directly when
    /// `bypass_lan` is enabled. Defaults to the standard private/LAN ranges.
    #[serde(default = "crate::rules::default_bypass_cidrs_strings")]
    pub bypass_cidrs: Vec<String>,
    /// Automatically inject matching processes as they start.
    pub auto_inject: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            theme: ThemePreference::System,
            language: Language::ZhCn,
            proxy_failure: ProxyFailurePolicy::Block,
            remote_dns: true,
            proxy_udp: true,
            bypass_lan: true,
            bypass_cidrs: crate::rules::default_bypass_cidrs_strings(),
            auto_inject: true,
        }
    }
}

/// Root configuration document persisted as JSON.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub schema_version: u32,
    pub profiles: Vec<ProxyProfile>,
    pub default_profile_id: Option<String>,
    pub rules: Vec<ProcessRule>,
    pub settings: Settings,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            schema_version: CONFIG_SCHEMA_VERSION,
            profiles: Vec::new(),
            default_profile_id: None,
            rules: Vec::new(),
            settings: Settings::default(),
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("配置校验失败: {0}")]
    Validation(String),
    #[error("找不到出口: {0}")]
    ProfileNotFound(String),
}

impl Config {
    pub fn profile(&self, id: &str) -> Option<&ProxyProfile> {
        self.profiles.iter().find(|p| p.id == id)
    }

    pub fn profile_mut(&mut self, id: &str) -> Option<&mut ProxyProfile> {
        self.profiles.iter_mut().find(|p| p.id == id)
    }

    /// Default profile if configured and still present, otherwise the first
    /// profile (so a single-profile setup works without extra clicks).
    pub fn default_profile(&self) -> Option<&ProxyProfile> {
        self.default_profile_id
            .as_deref()
            .and_then(|id| self.profile(id))
            .or_else(|| self.profiles.first())
    }

    pub fn add_profile(&mut self, mut profile: ProxyProfile) -> Result<String, ConfigError> {
        profile.validate()?;
        if profile.id.is_empty() {
            profile.id = next_profile_id();
        }
        // Trim user input fields for consistency.
        profile.name = profile.name.trim().to_string();
        profile.host = profile.host.trim().to_string();
        if self.profiles.iter().any(|p| p.id == profile.id) {
            return Err(ConfigError::Validation("出口 ID 已存在".into()));
        }
        let id = profile.id.clone();
        let first = self.profiles.is_empty();
        self.profiles.push(profile);
        if first || self.default_profile_id.is_none() {
            self.default_profile_id = Some(id.clone());
        }
        Ok(id)
    }

    /// Update an existing profile in place. Keeps `id` unchanged.
    pub fn update_profile(&mut self, profile: ProxyProfile) -> Result<(), ConfigError> {
        profile.validate()?;
        let slot = self
            .profile_mut(&profile.id)
            .ok_or_else(|| ConfigError::ProfileNotFound(profile.id.clone()))?;
        let mut profile = profile;
        profile.name = profile.name.trim().to_string();
        profile.host = profile.host.trim().to_string();
        *slot = profile;
        Ok(())
    }

    /// Remove a profile and any rules/default references to it.
    pub fn remove_profile(&mut self, id: &str) -> bool {
        let before = self.profiles.len();
        self.profiles.retain(|p| p.id != id);
        if self.profiles.len() == before {
            return false;
        }
        if self.default_profile_id.as_deref() == Some(id) {
            self.default_profile_id = self.profiles.first().map(|p| p.id.clone());
        }
        self.rules.retain(|r| r.profile_id != id);
        true
    }

    pub fn set_default_profile(&mut self, id: &str) -> bool {
        if self.profile(id).is_some() {
            self.default_profile_id = Some(id.to_string());
            true
        } else {
            false
        }
    }

    pub fn rule_for(&self, process_name: &str) -> Option<&ProcessRule> {
        let name = normalize_process_name(process_name);
        self.rules.iter().find(|r| r.process_name == name)
    }

    pub fn rule_for_profile(&self, process_name: &str) -> Option<&ProxyProfile> {
        let rule = self.rule_for(process_name)?;
        self.profile(&rule.profile_id)
    }

    /// Insert or replace the rule for `process_name`.
    pub fn upsert_rule(
        &mut self,
        process_name: &str,
        profile_id: &str,
        auto_inject: bool,
    ) -> Result<(), ConfigError> {
        if self.profile(profile_id).is_none() {
            return Err(ConfigError::ProfileNotFound(profile_id.to_string()));
        }
        let name = normalize_process_name(process_name);
        if name.is_empty() {
            return Err(ConfigError::Validation("进程名不能为空".into()));
        }
        if let Some(rule) = self.rules.iter_mut().find(|r| r.process_name == name) {
            rule.profile_id = profile_id.to_string();
            rule.auto_inject = auto_inject;
        } else {
            self.rules.push(ProcessRule {
                process_name: name,
                profile_id: profile_id.to_string(),
                auto_inject,
            });
        }
        Ok(())
    }

    pub fn remove_rule(&mut self, process_name: &str) -> bool {
        let name = normalize_process_name(process_name);
        let before = self.rules.len();
        self.rules.retain(|r| r.process_name != name);
        self.rules.len() != before
    }
}

static ID_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Generate a locally unique profile id (no external uuid dependency needed).
pub fn next_profile_id() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or_default();
    let counter = ID_COUNTER.fetch_add(1, Ordering::Relaxed);
    format!("p-{:x}{:04x}", nanos, counter & 0xffff)
}

/// `~/.pproxy` (using `USERPROFILE` on Windows, then `HOME`), falling back
/// to a relative `.pproxy` directory.
pub fn default_config_dir() -> PathBuf {
    for key in ["USERPROFILE", "HOME"] {
        if let Some(home) = std::env::var_os(key)
            && !home.is_empty()
        {
            return PathBuf::from(home).join(".pproxy");
        }
    }
    PathBuf::from(".pproxy")
}

pub fn default_config_path() -> PathBuf {
    default_config_dir().join("config.json")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn profile(name: &str, port: u16) -> ProxyProfile {
        ProxyProfile::new(name, ProxyProtocol::Socks5, "127.0.0.1", port, "", "")
    }

    #[test]
    fn default_config_is_sane() {
        let cfg = Config::default();
        assert_eq!(cfg.schema_version, CONFIG_SCHEMA_VERSION);
        assert!(cfg.profiles.is_empty());
        assert!(cfg.default_profile().is_none());
        assert!(cfg.settings.remote_dns);
        assert!(cfg.settings.proxy_udp);
        assert!(cfg.settings.bypass_lan);
        assert_eq!(
            cfg.settings.bypass_cidrs,
            crate::rules::default_bypass_cidrs_strings()
        );
        assert_eq!(cfg.settings.proxy_failure, ProxyFailurePolicy::Block);
        assert_eq!(cfg.settings.language, Language::ZhCn);
    }

    #[test]
    fn missing_policy_and_language_fields_default_safely() {
        let cfg: Config = serde_json::from_str(r#"{"schema_version": 1}"#).unwrap();
        assert_eq!(cfg.settings.proxy_failure, ProxyFailurePolicy::Block);
        assert_eq!(cfg.settings.language, Language::ZhCn);
        assert!(cfg.settings.remote_dns);
        assert_eq!(
            cfg.settings.bypass_cidrs,
            crate::rules::default_bypass_cidrs_strings()
        );
    }

    #[test]
    fn bypass_cidrs_roundtrip_and_empty_list_is_preserved() {
        let mut settings = Settings {
            bypass_lan: true,
            bypass_cidrs: vec!["192.168.10.0/24".into(), "10.20.0.0/16".into()],
            ..Default::default()
        };
        let json = serde_json::to_string(&settings).unwrap();
        let back: Settings = serde_json::from_str(&json).unwrap();
        assert_eq!(back.bypass_cidrs, settings.bypass_cidrs);

        settings.bypass_cidrs.clear();
        let json = serde_json::to_string(&settings).unwrap();
        let back: Settings = serde_json::from_str(&json).unwrap();
        assert!(back.bypass_cidrs.is_empty());

        // Legacy config with bypass_lan off keeps the switch but still gets
        // the default list so re-enabling in the UI starts from sane values.
        let legacy: Config =
            serde_json::from_str(r#"{"schema_version":1,"settings":{"bypass_lan":false}}"#)
                .unwrap();
        assert!(!legacy.settings.bypass_lan);
        assert_eq!(
            legacy.settings.bypass_cidrs,
            crate::rules::default_bypass_cidrs_strings()
        );
    }

    #[test]
    fn default_config_dir_is_dot_pproxy() {
        let dir = default_config_dir();
        assert_eq!(
            dir.file_name().and_then(|name| name.to_str()),
            Some(".pproxy"),
            "unexpected config dir: {}",
            dir.display()
        );
        assert_eq!(
            default_config_path()
                .file_name()
                .and_then(|name| name.to_str()),
            Some("config.json")
        );
    }

    #[test]
    fn add_profile_sets_default_and_validates() {
        let mut cfg = Config::default();
        let id = cfg.add_profile(profile("main", 7890)).unwrap();
        assert_eq!(cfg.default_profile_id.as_deref(), Some(id.as_str()));
        assert_eq!(cfg.default_profile().unwrap().name, "main");

        let bad = ProxyProfile::new("", ProxyProtocol::Socks5, "127.0.0.1", 7890, "", "");
        assert!(cfg.add_profile(bad).is_err());
        let bad = ProxyProfile::new("x", ProxyProtocol::Socks5, "127.0.0.1", 0, "", "");
        assert!(cfg.add_profile(bad).is_err());
    }

    #[test]
    fn remove_profile_cleans_default_and_rules() {
        let mut cfg = Config::default();
        let a = cfg.add_profile(profile("a", 1080)).unwrap();
        let b = cfg.add_profile(profile("b", 1081)).unwrap();
        cfg.upsert_rule("Chrome.exe", &a, true).unwrap();
        cfg.remove_profile(&a);
        assert_eq!(cfg.default_profile_id.as_deref(), Some(b.as_str()));
        assert!(cfg.rules.is_empty());
        assert!(cfg.rule_for("chrome.exe").is_none());
    }

    #[test]
    fn rules_match_case_insensitively_and_normalize_exe() {
        let mut cfg = Config::default();
        let id = cfg.add_profile(profile("main", 7890)).unwrap();
        cfg.upsert_rule("Notepad", &id, true).unwrap();
        let rule = cfg.rule_for("notepad.exe").unwrap();
        assert_eq!(rule.process_name, "notepad.exe");
        assert!(rule.auto_inject);
        assert_eq!(cfg.rule_for_profile("NOTEPAD.EXE").unwrap().id, id);

        // Update in place rather than duplicating.
        cfg.upsert_rule("notepad.exe", &id, false).unwrap();
        assert_eq!(cfg.rules.len(), 1);
        assert!(!cfg.rule_for("notepad.exe").unwrap().auto_inject);
        assert!(cfg.remove_rule("NOTEPAD"));
        assert!(cfg.rules.is_empty());
    }

    #[test]
    fn upsert_rule_rejects_unknown_profile() {
        let mut cfg = Config::default();
        assert!(cfg.upsert_rule("a.exe", "missing", true).is_err());
    }

    #[test]
    fn profile_validation_messages() {
        let p = ProxyProfile::new("x", ProxyProtocol::Http, " ", 8080, "", "");
        assert!(p.validate().is_err());
        let p = ProxyProfile::new("x", ProxyProtocol::Http, "a b", 8080, "", "");
        assert!(p.validate().is_err());
        let mut p = ProxyProfile::new("ok", ProxyProtocol::Http, "example.com", 8080, "", "");
        p.username = "u".repeat(256);
        assert!(p.validate().is_err());
    }

    #[test]
    fn profile_ids_are_unique() {
        let a = next_profile_id();
        let b = next_profile_id();
        assert_ne!(a, b);
    }

    #[test]
    fn host_port_formats_ipv6() {
        assert_eq!(format_host_port("127.0.0.1", 7890), "127.0.0.1:7890");
        assert_eq!(format_host_port("::1", 7890), "[::1]:7890");
        assert_eq!(format_host_port("[::1]", 7890), "[::1]:7890");
    }

    #[test]
    fn serde_roundtrip_and_defaults() {
        let mut cfg = Config::default();
        let id = cfg.add_profile(profile("main", 7890)).unwrap();
        cfg.upsert_rule("game.exe", &id, true).unwrap();
        let json = serde_json::to_string(&cfg).unwrap();
        let back: Config = serde_json::from_str(&json).unwrap();
        assert_eq!(cfg, back);

        // Unknown/missing fields fall back to defaults.
        let minimal: Config = serde_json::from_str("{}").unwrap();
        assert_eq!(minimal.schema_version, CONFIG_SCHEMA_VERSION);
        assert_eq!(minimal.settings, Settings::default());
    }
}
