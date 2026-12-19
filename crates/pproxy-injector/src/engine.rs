//! Runtime engine: owns configuration, active hook sessions, the log ring and
//! the background watcher that auto-injects configured processes.

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use pproxy_core::i18n::t;
use pproxy_core::ipc::{
    ConnectionProtocol, ConnectionReason, ConnectionRoute, EventCategory, HookConfig, HookMessage,
    InjectorMessage, LogLevel,
};
use pproxy_core::{Config, ConfigStore, Language, ProxyProfile, Settings, now_unix_ms};

use crate::hook_dll::hook_dll_path;
use crate::inject::{self, InjectError};
use crate::pipe::{self, ConnectedPipe, ReadOutcome};
use crate::process::{self, Arch, ProcessInfo};
use crate::profile_test::{self, TestError, TestOutcome};

pub const LOG_CAPACITY: usize = 20_000;
const SESSION_POLL_INTERVAL: Duration = Duration::from_millis(150);
const STATE_WAIT_TIMEOUT: Duration = Duration::from_secs(2);
const DISCOVERY_LISTEN_WAIT: Duration = Duration::from_millis(300);
const AUTO_RETRY_BACKOFF: Duration = Duration::from_secs(8);
/// Stop automatic retries for a PID after this many failed injections (e.g.
/// sandboxed browser content processes) until it exits or is retried
/// explicitly; prevents endless warning spam every backoff period.
const AUTO_MAX_ATTEMPTS: u32 = 3;
/// Hook-side unload drain timeout is 8s + 2s + 2s; give it margin.
const UNLOAD_TIMEOUT: Duration = Duration::from_secs(15);
/// Maximum connection records (active + recent closed) retained in memory.
pub const CONNECTION_CAPACITY: usize = 2000;

#[derive(Debug, Clone)]
pub struct EngineOptions {
    pub config_path: PathBuf,
    /// How long to wait for the injected hook DLL to connect to the pipe.
    pub handshake_timeout: Duration,
    /// Interval between process scans / auto-inject checks.
    pub watcher_interval: Duration,
    pub enable_watcher: bool,
    pub probe_host: String,
    pub probe_port: u16,
    /// Explicit hook DLL path overrides (default: resolved next to the exe
    /// or through `PPROXY_HOOK_DLL_X64` / `PPROXY_HOOK_DLL_X86`).
    pub hook_dll_x64: Option<PathBuf>,
    pub hook_dll_x86: Option<PathBuf>,
    /// Explicit 32-bit address helper override (default: next to the exe or
    /// `PPROXY_WOW64_HELPER`).
    pub wow64_helper: Option<PathBuf>,
}

impl Default for EngineOptions {
    fn default() -> Self {
        Self {
            config_path: pproxy_core::default_config_path(),
            handshake_timeout: Duration::from_secs(10),
            watcher_interval: Duration::from_millis(1000),
            enable_watcher: true,
            probe_host: profile_test::DEFAULT_PROBE_HOST.to_string(),
            probe_port: profile_test::DEFAULT_PROBE_PORT,
            hook_dll_x64: None,
            hook_dll_x86: None,
            wow64_helper: None,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum EngineError {
    #[error("配置错误: {0}")]
    Config(#[from] pproxy_core::ConfigError),
    #[error("配置读写失败: {0}")]
    Store(#[from] pproxy_core::StoreError),
    #[error("找不到出口: {0}")]
    ProfileNotFound(String),
    #[error("进程不存在: {0}")]
    ProcessNotFound(u32),
    #[error("进程 PID {0} 正在被代理中")]
    AlreadyInjected(u32),
    #[error("进程 PID {0} 尚未被代理")]
    NotInjected(u32),
    #[error("注入失败: {0}")]
    Inject(#[from] InjectError),
    #[error("命名管道错误: {0}")]
    Pipe(String),
    #[error("无法解析代理地址: {0}")]
    Resolve(String),
    #[error("进程 PID {0} 正在卸载 Hook")]
    Unloading(u32),
    #[error("卸载 Hook 超时: PID {0}")]
    UnloadTimeout(u32),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionState {
    Connecting,
    Active,
    /// The hook DLL is resident and connected, but proxying is paused
    /// (`Disable`); it can be re-enabled without injecting again.
    Disabled,
    /// The hook DLL is being safely unloaded (restoring original APIs).
    Unloading,
    Failed(String),
}

impl SessionState {
    pub fn is_live(&self) -> bool {
        matches!(self, Self::Connecting | Self::Active)
    }
}

/// Summary of an unload-all request.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UnloadOutcome {
    pub unloaded: usize,
    pub failed: usize,
}

/// Summary of applying an auto-inject rule to processes that are already
/// running (used right after a rule is created or auto-inject is enabled).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RuleApplyOutcome {
    /// Running processes whose executable name matches the rule.
    pub matched: usize,
    /// Processes newly injected or re-enabled from a paused resident hook.
    pub activated: usize,
    /// Already-live sessions pointed at a different egress profile.
    pub updated: usize,
    /// Processes that could not be injected/updated (sandbox, permissions…).
    pub failed: usize,
}

impl RuleApplyOutcome {
    fn merge(&mut self, other: RuleApplyOutcome) {
        self.matched += other.matched;
        self.activated += other.activated;
        self.updated += other.updated;
        self.failed += other.failed;
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionInfo {
    pub pid: u32,
    pub process_name: String,
    pub profile_id: String,
    pub profile_name: String,
    pub state: SessionState,
    pub started_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogEntry {
    pub id: u64,
    pub timestamp_ms: u64,
    pub level: LogLevel,
    pub category: EventCategory,
    pub pid: Option<u32>,
    pub process_name: Option<String>,
    pub message: String,
}

struct LogRing {
    next_id: u64,
    entries: VecDeque<LogEntry>,
}

#[derive(Debug, Clone)]
struct AutoAttempt {
    profile_id: String,
    at: Instant,
    failures: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InjectionFailure {
    pub process_name: String,
    pub message: String,
}

/// One monitored connection row shown on the Connections page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionInfo {
    /// Engine-local unique row id (monotonic across hook re-injections).
    pub id: u64,
    pub pid: u32,
    pub process_name: String,
    pub protocol: ConnectionProtocol,
    pub target: String,
    pub port: u16,
    pub route: ConnectionRoute,
    pub egress: String,
    /// Structured reason for direct / blocked / failed / forcibly closed rows.
    pub reason: Option<ConnectionReason>,
    /// Additional technical detail (e.g. handshake error description).
    pub detail: String,
    pub active: bool,
    pub started_ms: u64,
    pub ended_ms: Option<u64>,
    pub up_bytes: u64,
    pub down_bytes: u64,
}

/// Immutable snapshot polled by the UI.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ConnectionSnapshot {
    pub connections: Vec<ConnectionInfo>,
    pub active_proxied: usize,
    /// Cumulative proxied application bytes since the engine started.
    pub total_up_bytes: u64,
    pub total_down_bytes: u64,
}

struct ConnectionTable {
    next_id: u64,
    records: HashMap<u64, ConnectionInfo>,
    /// Active connection mapping: (pid, hook connection id) -> row id.
    by_hook_id: HashMap<(u32, u64), u64>,
    /// Closed row ids in insertion order for FIFO pruning.
    closed_order: VecDeque<u64>,
    total_up: u64,
    total_down: u64,
}

impl ConnectionTable {
    fn new() -> Self {
        Self {
            next_id: 1,
            records: HashMap::new(),
            by_hook_id: HashMap::new(),
            closed_order: VecDeque::new(),
            total_up: 0,
            total_down: 0,
        }
    }

    fn alloc_id(&mut self) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        id
    }

    fn prune(&mut self) {
        while self.records.len() > CONNECTION_CAPACITY {
            let Some(row_id) = self.closed_order.pop_front() else {
                break;
            };
            if self
                .records
                .get(&row_id)
                .is_some_and(|record| !record.active)
            {
                self.records.remove(&row_id);
            }
        }
    }

    fn apply_traffic_totals(&mut self, row_id: u64, up_bytes: u64, down_bytes: u64) -> bool {
        let Some(record) = self.records.get_mut(&row_id) else {
            return false;
        };
        let up = up_bytes.max(record.up_bytes);
        let down = down_bytes.max(record.down_bytes);
        let changed = up != record.up_bytes || down != record.down_bytes;
        if changed {
            self.total_up = self.total_up.saturating_add(up - record.up_bytes);
            self.total_down = self.total_down.saturating_add(down - record.down_bytes);
            record.up_bytes = up;
            record.down_bytes = down;
        }
        changed
    }

    /// Apply a hook connection event. Returns true when the visible table or
    /// traffic totals changed.
    fn apply(
        &mut self,
        pid: u32,
        process_name: &str,
        profile_name: &str,
        msg: HookMessage,
    ) -> bool {
        match msg {
            HookMessage::ConnectionOpened {
                id,
                protocol,
                target,
                port,
                route,
                egress,
            } => {
                let row_id = self.alloc_id();
                let display_egress = if profile_name.is_empty() {
                    egress
                } else {
                    profile_name.to_string()
                };
                let record = ConnectionInfo {
                    id: row_id,
                    pid,
                    process_name: process_name.to_string(),
                    protocol,
                    target,
                    port,
                    route,
                    egress: display_egress,
                    reason: None,
                    detail: String::new(),
                    active: true,
                    started_ms: now_unix_ms(),
                    ended_ms: None,
                    up_bytes: 0,
                    down_bytes: 0,
                };
                self.records.insert(row_id, record);
                let replaced_active =
                    self.by_hook_id
                        .insert((pid, id), row_id)
                        .and_then(|old_id| {
                            let old = self.records.get_mut(&old_id)?;
                            if old.active {
                                old.active = false;
                                old.ended_ms = Some(now_unix_ms());
                                Some(old_id)
                            } else {
                                None
                            }
                        });
                if let Some(old_id) = replaced_active {
                    self.closed_order.push_back(old_id);
                }
                self.prune();
                true
            }
            HookMessage::ConnectionTraffic {
                id,
                up_bytes,
                down_bytes,
            } => {
                let Some(&row_id) = self.by_hook_id.get(&(pid, id)) else {
                    return false;
                };
                self.apply_traffic_totals(row_id, up_bytes, down_bytes)
            }
            HookMessage::ConnectionClosed {
                id,
                up_bytes,
                down_bytes,
            } => {
                let Some(row_id) = self.by_hook_id.remove(&(pid, id)) else {
                    return false;
                };
                let changed = self.apply_traffic_totals(row_id, up_bytes, down_bytes);
                if let Some(record) = self.records.get_mut(&row_id)
                    && record.active
                {
                    record.active = false;
                    record.ended_ms = Some(now_unix_ms());
                    self.closed_order.push_back(row_id);
                    return true;
                }
                changed
            }
            HookMessage::ConnectionEvent {
                protocol,
                target,
                port,
                route,
                reason,
                detail,
                ..
            } => {
                let row_id = self.alloc_id();
                let now = now_unix_ms();
                let record = ConnectionInfo {
                    id: row_id,
                    pid,
                    process_name: process_name.to_string(),
                    protocol,
                    target,
                    port,
                    route,
                    egress: String::new(),
                    reason: Some(reason),
                    detail,
                    active: false,
                    started_ms: now,
                    ended_ms: Some(now),
                    up_bytes: 0,
                    down_bytes: 0,
                };
                self.records.insert(row_id, record);
                self.closed_order.push_back(row_id);
                self.prune();
                true
            }
            _ => false,
        }
    }

    fn close_pid(&mut self, pid: u32, reason: ConnectionReason) -> bool {
        let now = now_unix_ms();
        let rows: Vec<u64> = self
            .records
            .values()
            .filter(|record| record.pid == pid && record.active)
            .map(|record| record.id)
            .collect();
        if rows.is_empty() {
            self.by_hook_id.retain(|(p, _), _| *p != pid);
            return false;
        }
        for row_id in rows {
            if let Some(record) = self.records.get_mut(&row_id) {
                record.active = false;
                record.ended_ms = Some(now);
                if record.reason.is_none() {
                    record.reason = Some(reason);
                }
                self.closed_order.push_back(row_id);
            }
        }
        self.by_hook_id.retain(|(p, _), _| *p != pid);
        true
    }

    fn clear_closed(&mut self) -> bool {
        let before = self.records.len();
        self.records.retain(|_, record| record.active);
        self.closed_order.clear();
        before != self.records.len()
    }

    fn snapshot(&self) -> ConnectionSnapshot {
        let mut connections: Vec<ConnectionInfo> = self.records.values().cloned().collect();
        connections.sort_by(|a, b| {
            b.active
                .cmp(&a.active)
                .then_with(|| b.started_ms.cmp(&a.started_ms))
                .then_with(|| b.id.cmp(&a.id))
        });
        let active_proxied = connections
            .iter()
            .filter(|record| record.active && record.route == ConnectionRoute::Proxy)
            .count();
        ConnectionSnapshot {
            connections,
            active_proxied,
            total_up_bytes: self.total_up,
            total_down_bytes: self.total_down,
        }
    }
}

struct Session {
    info: Mutex<SessionInfo>,
    cmd: Mutex<Option<Arc<ConnectedPipe>>>,
    handle: Mutex<Option<JoinHandle<()>>>,
}

impl Session {
    fn state(&self) -> SessionState {
        self.info
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .state
            .clone()
    }

    fn set_state(&self, state: SessionState) {
        self.info.lock().unwrap_or_else(|e| e.into_inner()).state = state;
    }

    fn cmd_pipe(&self) -> Option<Arc<ConnectedPipe>> {
        self.cmd.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

struct EngineInner {
    options: EngineOptions,
    store: ConfigStore,
    config: Mutex<Config>,
    sessions: Mutex<HashMap<u32, Arc<Session>>>,
    logs: Mutex<LogRing>,
    process_cache: Mutex<process::ProcessCache>,
    processes: Mutex<Vec<ProcessInfo>>,
    watcher_stop: AtomicBool,
    shutting_down: AtomicBool,
    auto_attempts: Mutex<HashMap<u32, AutoAttempt>>,
    /// Processes explicitly unloaded by the user while their executable still
    /// matches an auto-inject rule: pid → lower-case executable name. Cleared
    /// when the process exits, the user manually proxies it, or a rule is
    /// explicitly re-applied.
    suppressed: Mutex<HashMap<u32, String>>,
    /// Last injection error per PID for processes that could not be injected
    /// (e.g. sandboxed browser content processes). Cleared on success or when
    /// the process exits.
    inject_failures: Mutex<HashMap<u32, InjectionFailure>>,
    /// Serializes injection/attach attempts so the watcher and explicit UI
    /// actions never inject the same process concurrently.
    inject_lock: Mutex<()>,
    /// Live and recent connection rows plus cumulative proxied traffic.
    connections: Mutex<ConnectionTable>,
    connections_rev: AtomicU64,
}

/// Public handle for the running engine. Dropping it cleanly stops all
/// sessions and the watcher thread.
pub struct Engine {
    inner: Arc<EngineInner>,
    watcher: Mutex<Option<JoinHandle<()>>>,
    clean_config_load: bool,
}

impl Engine {
    pub fn new(options: EngineOptions) -> Self {
        let store = ConfigStore::new(options.config_path.clone());
        let (config, clean_config_load, warning) = match store.load() {
            Ok(Some(cfg)) => (cfg, true, None),
            Ok(None) => (Config::default(), true, None),
            Err(err) => (
                Config::default(),
                false,
                Some(format!("加载配置失败，已使用默认配置: {err}")),
            ),
        };
        let inner = Arc::new(EngineInner {
            store,
            config: Mutex::new(config),
            sessions: Mutex::new(HashMap::new()),
            logs: Mutex::new(LogRing {
                next_id: 1,
                entries: VecDeque::new(),
            }),
            process_cache: Mutex::new(process::ProcessCache::new()),
            processes: Mutex::new(Vec::new()),
            watcher_stop: AtomicBool::new(false),
            shutting_down: AtomicBool::new(false),
            auto_attempts: Mutex::new(HashMap::new()),
            suppressed: Mutex::new(HashMap::new()),
            inject_failures: Mutex::new(HashMap::new()),
            inject_lock: Mutex::new(()),
            connections: Mutex::new(ConnectionTable::new()),
            connections_rev: AtomicU64::new(0),
            options,
        });
        if let Some(warning) = warning {
            inner.push_log_l10n(
                LogLevel::Error,
                EventCategory::System,
                None,
                None,
                || format!("加载配置失败，已使用默认配置: {warning}"),
                || format!("Failed to load config, using defaults: {warning}"),
            );
        }
        let engine = Self {
            inner,
            watcher: Mutex::new(None),
            clean_config_load,
        };
        if engine.inner.options.enable_watcher {
            let weak: Weak<EngineInner> = Arc::downgrade(&engine.inner);
            let interval = engine.inner.options.watcher_interval;
            let handle = thread::Builder::new()
                .name("pproxy-watcher".into())
                .spawn(move || watcher_loop(weak, interval))
                .ok();
            *engine.watcher.lock().unwrap_or_else(|e| e.into_inner()) = handle;
        }
        engine
    }

    /// False when the config file existed but could not be parsed (the UI can
    /// warn the user before the next save overwrites it).
    pub fn config_loaded_cleanly(&self) -> bool {
        self.clean_config_load
    }

    pub fn config(&self) -> Config {
        self.inner
            .config
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Path of the JSON configuration file used by this engine.
    pub fn config_path(&self) -> &std::path::Path {
        &self.inner.options.config_path
    }

    pub fn add_profile(&self, profile: ProxyProfile) -> Result<String, EngineError> {
        self.inner.add_profile(profile)
    }

    pub fn update_profile(&self, profile: ProxyProfile) -> Result<(), EngineError> {
        self.inner.update_profile(profile)
    }

    pub fn remove_profile(&self, id: &str) -> Result<(), EngineError> {
        self.inner.remove_profile(id)
    }

    pub fn set_default_profile(&self, id: &str) -> Result<(), EngineError> {
        self.inner.set_default_profile(id)
    }

    pub fn upsert_rule(
        &self,
        process_name: &str,
        profile_id: &str,
        auto_inject: bool,
    ) -> Result<(), EngineError> {
        self.inner
            .upsert_rule(process_name, profile_id, auto_inject)
    }

    pub fn remove_rule(&self, process_name: &str) -> Result<(), EngineError> {
        self.inner.remove_rule(process_name)
    }

    /// Apply one auto-inject rule to matching processes that are already
    /// running. This also re-enables matching resident hooks that were paused
    /// (`Disabled`), so saving a rule for an already-running app works
    /// immediately.
    pub fn apply_rule_now(&self, process_name: &str) -> RuleApplyOutcome {
        self.inner.apply_rule_now(process_name)
    }

    /// Apply every auto-inject rule to running processes.
    pub fn apply_rules_now(&self) -> RuleApplyOutcome {
        let rules: Vec<String> = self
            .inner
            .config
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .rules
            .iter()
            .filter(|rule| rule.auto_inject)
            .map(|rule| rule.process_name.clone())
            .collect();
        let mut outcome = RuleApplyOutcome::default();
        for name in rules {
            outcome.merge(self.inner.apply_rule_now(&name));
        }
        outcome
    }

    pub fn set_settings(&self, settings: Settings) -> Result<(), EngineError> {
        self.inner.set_settings(settings)
    }

    /// Probe an egress profile by opening a tunnel to the configured probe
    /// target through it.
    pub fn test_profile(&self, profile: &ProxyProfile) -> Result<TestOutcome, TestError> {
        profile_test::test_profile(
            profile,
            &self.inner.options.probe_host,
            self.inner.options.probe_port,
            Duration::from_secs(8),
        )
    }

    pub fn test_profile_with(
        &self,
        profile: &ProxyProfile,
        host: &str,
        port: u16,
        timeout: Duration,
    ) -> Result<TestOutcome, TestError> {
        profile_test::test_profile(profile, host, port, timeout)
    }

    pub fn inject_process(&self, pid: u32, profile_id: &str) -> Result<(), EngineError> {
        self.inner.inject_internal(pid, profile_id, false)
    }

    /// Latest injection failure for each PID that could not be injected.
    /// Used by the UI to mark sandboxed/uninjectable processes explicitly.
    pub fn injection_failures(&self) -> HashMap<u32, String> {
        self.inner
            .inject_failures
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .map(|(pid, failure)| (*pid, failure.message.clone()))
            .collect()
    }

    pub fn stop_process(&self, pid: u32) -> Result<(), EngineError> {
        self.inner.stop_process(pid)
    }

    /// Safely unload the hook DLL from one process, restoring its original
    /// WinSock/DNS behavior. The process is suppressed from background
    /// auto-injection until it exits or the user explicitly proxies it again.
    pub fn unload_process(&self, pid: u32) -> Result<(), EngineError> {
        self.inner.unload_process(pid)
    }

    /// Unload every injected hook DLL currently tracked by the engine.
    pub fn unload_all(&self) -> UnloadOutcome {
        let pids: Vec<u32> = self
            .inner
            .sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .map(|s| s.info.lock().unwrap_or_else(|e| e.into_inner()).pid)
            .collect();
        let mut outcome = UnloadOutcome::default();
        for pid in pids {
            match self.inner.unload_process(pid) {
                Ok(()) => outcome.unloaded += 1,
                Err(EngineError::Unloading(_)) => {}
                Err(_) => outcome.failed += 1,
            }
        }
        outcome
    }

    /// Pause proxying on every live session (hooks remain resident).
    pub fn stop_all(&self) {
        let pids: Vec<u32> = self
            .inner
            .sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .filter(|s| s.state().is_live())
            .map(|s| s.info.lock().unwrap_or_else(|e| e.into_inner()).pid)
            .collect();
        for pid in pids {
            let _ = self.inner.stop_process(pid);
        }
    }

    /// Attach to already-injected resident hooks after PProxy (re)starts.
    pub fn discover_existing_sessions(&self) {
        if self
            .inner
            .processes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_empty()
        {
            self.inner.refresh_processes_cache();
        }
        self.inner.discover_existing_hooks();
    }

    pub fn sessions(&self) -> Vec<SessionInfo> {
        let mut list: Vec<SessionInfo> = self
            .inner
            .sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .map(|s| s.info.lock().unwrap_or_else(|e| e.into_inner()).clone())
            .collect();
        list.sort_by(|a, b| {
            a.process_name
                .to_ascii_lowercase()
                .cmp(&b.process_name.to_ascii_lowercase())
                .then(a.pid.cmp(&b.pid))
        });
        list
    }

    pub fn session(&self, pid: u32) -> Option<SessionInfo> {
        self.inner
            .sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&pid)
            .map(|s| s.info.lock().unwrap_or_else(|e| e.into_inner()).clone())
    }

    /// Processes from the cached watcher scan (call [`Self::refresh_processes`]
    /// first when the watcher is disabled).
    pub fn processes(&self) -> Vec<ProcessInfo> {
        self.inner
            .processes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn refresh_processes(&self) -> Vec<ProcessInfo> {
        self.inner.refresh_processes_cache()
    }

    pub fn logs_since(&self, since_id: u64) -> Vec<LogEntry> {
        self.inner.logs_since(since_id)
    }

    pub fn clear_logs(&self) {
        let mut ring = self.inner.logs.lock().unwrap_or_else(|e| e.into_inner());
        ring.entries.clear();
    }

    /// Monotonic revision bumped whenever connection rows or traffic totals
    /// change; the UI polls this cheaply before cloning a snapshot.
    pub fn connections_revision(&self) -> u64 {
        self.inner.connections_rev.load(Ordering::Acquire)
    }

    pub fn connections_snapshot(&self) -> ConnectionSnapshot {
        self.inner.connections_snapshot()
    }

    /// Remove closed connection rows while keeping active ones and the
    /// cumulative traffic totals.
    pub fn clear_connection_history(&self) {
        self.inner.clear_connection_history();
    }

    pub fn log_message(
        &self,
        level: LogLevel,
        category: EventCategory,
        message: impl Into<String>,
    ) {
        self.inner.push_log(level, category, None, None, message);
    }

    /// Stop the watcher and detach all sessions. Hook DLLs stay resident in
    /// their target processes with their current config, so the next PProxy
    /// instance can reconnect. Idempotent.
    pub fn shutdown(&self) {
        self.inner.shutting_down.store(true, Ordering::SeqCst);
        self.inner.watcher_stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self
            .watcher
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            let _ = handle.join();
        }
        let sessions: Vec<Arc<Session>> = {
            let mut map = self
                .inner
                .sessions
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            map.drain().map(|(_, session)| session).collect()
        };
        let mut handles = Vec::with_capacity(sessions.len());
        for session in &sessions {
            // Close the command pipe; the session thread exits on its next
            // poll and closes the event pipe.
            let _ = session.cmd.lock().unwrap_or_else(|e| e.into_inner()).take();
            if let Some(handle) = session
                .handle
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take()
            {
                handles.push(handle);
            }
        }
        for handle in handles {
            let _ = handle.join();
        }
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn watcher_loop(weak: Weak<EngineInner>, interval: Duration) {
    let sleep_step = Duration::from_millis(50);
    let mut first_scan = true;
    loop {
        let Some(inner) = weak.upgrade() else {
            break;
        };
        if inner.watcher_stop.load(Ordering::SeqCst) {
            break;
        }
        inner.refresh_processes_cache();
        if first_scan {
            first_scan = false;
            // Reattach to hook DLLs that remained resident after a previous
            // PProxy instance exited or crashed.
            inner.discover_existing_hooks();
        }
        inner.auto_inject_scan();
        inner.prune_auto_attempts();
        drop(inner);

        let mut slept = Duration::ZERO;
        while slept < interval {
            if weak.strong_count() == 0 {
                return;
            }
            let Some(inner) = weak.upgrade() else {
                return;
            };
            if inner.watcher_stop.load(Ordering::SeqCst) {
                return;
            }
            drop(inner);
            thread::sleep(sleep_step);
            slept += sleep_step;
        }
    }
}

impl EngineInner {
    fn push_log(
        &self,
        level: LogLevel,
        category: EventCategory,
        pid: Option<u32>,
        process_name: Option<&str>,
        message: impl Into<String>,
    ) {
        let mut ring = self.logs.lock().unwrap_or_else(|e| e.into_inner());
        let id = ring.next_id;
        ring.next_id += 1;
        ring.entries.push_back(LogEntry {
            id,
            timestamp_ms: now_unix_ms(),
            level,
            category,
            pid,
            process_name: process_name.map(|s| s.to_string()),
            message: message.into(),
        });
        while ring.entries.len() > LOG_CAPACITY {
            ring.entries.pop_front();
        }
    }

    fn language(&self) -> Language {
        self.config
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .settings
            .language
    }

    /// Short, non-technical message shown in the UI for an injection failure.
    /// Raw Win32/pipe details stay in the log ring.
    fn friendly_injection_error(&self, err: &EngineError) -> String {
        let lang = self.language();
        let msg = match err {
            EngineError::Inject(inject_err) => match inject_err {
                InjectError::OpenProcess(_, 5) => {
                    if crate::winutil::is_process_elevated() {
                        t(
                            lang,
                            "访问被拒绝（受保护进程，需要更高权限）",
                            "Access denied (protected process)",
                        )
                    } else {
                        t(
                            lang,
                            "权限不足，需要管理员权限",
                            "Permission denied — administrator rights required",
                        )
                    }
                }
                InjectError::OpenProcess(_, _) => {
                    t(lang, "无法打开目标进程", "Could not open target process")
                }
                InjectError::LoadLibraryFailed(_) => t(
                    lang,
                    "目标进程拒绝加载 Hook DLL（通常受沙箱或安全策略保护）",
                    "Target refused to load the hook DLL (usually sandboxed)",
                ),
                InjectError::DllNotFound(_) => t(
                    lang,
                    "缺少 Hook DLL，请重新安装 PProxy",
                    "Hook DLL is missing — reinstall PProxy",
                ),
                InjectError::MissingWow64Helper(_) | InjectError::Wow64Helper(_) => t(
                    lang,
                    "缺少或无法启动 32 位注入组件",
                    "32-bit injection helper is missing or failed",
                ),
                InjectError::Timeout => t(lang, "注入超时，请重试", "Injection timed out — retry"),
                InjectError::ProcessNotFound(_) => t(lang, "进程已退出", "Process has exited"),
                InjectError::SelfInject => t(
                    lang,
                    "不能注入 PProxy 自身",
                    "Cannot inject into PProxy itself",
                ),
                InjectError::Remote(_) | InjectError::Io(_) => t(
                    lang,
                    "注入失败，请重试（详情见日志）",
                    "Injection failed — retry (see Logs)",
                ),
            },
            EngineError::Pipe(_) => t(
                lang,
                "Hook 通信失败，请重试",
                "Hook communication failed — retry",
            ),
            EngineError::Resolve(_) => t(
                lang,
                "出口地址无效，请检查代理配置",
                "Invalid egress address — check the proxy profile",
            ),
            EngineError::ProcessNotFound(_) => t(lang, "进程已退出", "Process has exited"),
            other => return other.to_string(),
        };
        msg.to_string()
    }

    /// Technical failure detail goes to the log ring. Automatic sandbox
    /// refusals are expected: log them once at Info instead of Warn, and the
    /// retry logic stops immediately so they never repeat.
    fn log_injection_error(&self, pid: u32, process_name: &str, auto: bool, err: &EngineError) {
        let sandboxed_skip =
            auto && matches!(err, EngineError::Inject(InjectError::LoadLibraryFailed(_)));
        let level = if sandboxed_skip {
            LogLevel::Info
        } else if auto {
            LogLevel::Warn
        } else {
            LogLevel::Error
        };
        self.push_log_l10n(
            level,
            EventCategory::Lifecycle,
            Some(pid),
            Some(process_name),
            || format!("注入失败: {err}"),
            || format!("Injection failed: {err}"),
        );
    }

    fn push_log_l10n(
        &self,
        level: LogLevel,
        category: EventCategory,
        pid: Option<u32>,
        process_name: Option<&str>,
        zh: impl FnOnce() -> String,
        en: impl FnOnce() -> String,
    ) {
        let message = match self.language() {
            Language::ZhCn => zh(),
            Language::En => en(),
        };
        self.push_log(level, category, pid, process_name, message);
    }

    fn logs_since(&self, since_id: u64) -> Vec<LogEntry> {
        let ring = self.logs.lock().unwrap_or_else(|e| e.into_inner());
        ring.entries
            .iter()
            .filter(|e| e.id > since_id)
            .cloned()
            .collect()
    }

    fn refresh_processes_cache(&self) -> Vec<ProcessInfo> {
        let list = self
            .process_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .refresh();
        *self.processes.lock().unwrap_or_else(|e| e.into_inner()) = list.clone();
        {
            let mut failures = self
                .inject_failures
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            failures.retain(|pid, failure| {
                list.iter().any(|proc_info| {
                    proc_info.pid == *pid
                        && proc_info.name.eq_ignore_ascii_case(&failure.process_name)
                })
            });
        }
        list
    }

    fn persist(&self, cfg: &Config) -> Result<(), EngineError> {
        self.store.save(cfg)?;
        Ok(())
    }

    fn add_profile(&self, profile: ProxyProfile) -> Result<String, EngineError> {
        let mut cfg = self.config.lock().unwrap_or_else(|e| e.into_inner());
        let name = profile.name.clone();
        let id = cfg.add_profile(profile)?;
        let snapshot = cfg.clone();
        drop(cfg);
        self.persist(&snapshot)?;
        self.push_log_l10n(
            LogLevel::Info,
            EventCategory::System,
            None,
            None,
            || format!("已添加出口「{name}」"),
            || format!("Added egress \"{name}\""),
        );
        Ok(id)
    }

    fn update_profile(&self, profile: ProxyProfile) -> Result<(), EngineError> {
        let settings = self
            .config
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .settings
            .clone();
        // Resolve before mutating so an unreachable hostname doesn't break sessions.
        let _ = build_hook_config(&profile, &settings)?;
        let mut cfg = self.config.lock().unwrap_or_else(|e| e.into_inner());
        let name = profile.name.clone();
        let id = profile.id.clone();
        cfg.update_profile(profile)?;
        let snapshot = cfg.clone();
        drop(cfg);
        self.persist(&snapshot)?;
        self.push_updates_for_profile(&id);
        self.push_log_l10n(
            LogLevel::Info,
            EventCategory::System,
            None,
            None,
            || format!("已更新出口「{name}」"),
            || format!("Updated egress \"{name}\""),
        );
        Ok(())
    }

    fn remove_profile(&self, id: &str) -> Result<(), EngineError> {
        let name = {
            let cfg = self.config.lock().unwrap_or_else(|e| e.into_inner());
            let Some(profile) = cfg.profile(id) else {
                return Err(EngineError::ProfileNotFound(id.to_string()));
            };
            profile.name.clone()
        };
        // Stop sessions that rely on this egress before deleting it.
        let affected: Vec<u32> = self
            .sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .filter(|s| s.info.lock().unwrap_or_else(|e| e.into_inner()).profile_id == id)
            .map(|s| s.info.lock().unwrap_or_else(|e| e.into_inner()).pid)
            .collect();
        for pid in affected {
            let _ = self.stop_process(pid);
        }
        let mut cfg = self.config.lock().unwrap_or_else(|e| e.into_inner());
        cfg.remove_profile(id);
        let snapshot = cfg.clone();
        drop(cfg);
        self.persist(&snapshot)?;
        self.push_log_l10n(
            LogLevel::Info,
            EventCategory::System,
            None,
            None,
            || format!("已删除出口「{name}」"),
            || format!("Deleted egress \"{name}\""),
        );
        Ok(())
    }

    fn set_default_profile(&self, id: &str) -> Result<(), EngineError> {
        let mut cfg = self.config.lock().unwrap_or_else(|e| e.into_inner());
        if !cfg.set_default_profile(id) {
            return Err(EngineError::ProfileNotFound(id.to_string()));
        }
        let snapshot = cfg.clone();
        drop(cfg);
        self.persist(&snapshot)
    }

    fn upsert_rule(
        &self,
        process_name: &str,
        profile_id: &str,
        auto_inject: bool,
    ) -> Result<(), EngineError> {
        let mut cfg = self.config.lock().unwrap_or_else(|e| e.into_inner());
        cfg.upsert_rule(process_name, profile_id, auto_inject)?;
        let snapshot = cfg.clone();
        drop(cfg);
        self.persist(&snapshot)
    }

    fn remove_rule(&self, process_name: &str) -> Result<(), EngineError> {
        let mut cfg = self.config.lock().unwrap_or_else(|e| e.into_inner());
        let removed = cfg.remove_rule(process_name);
        let snapshot = cfg.clone();
        drop(cfg);
        if removed {
            let normalized = pproxy_core::normalize_process_name(process_name);
            self.inject_failures
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .retain(|_, failure| !failure.process_name.eq_ignore_ascii_case(&normalized));
            self.persist(&snapshot)?;
        }
        Ok(())
    }

    fn set_settings(&self, settings: Settings) -> Result<(), EngineError> {
        let mut cfg = self.config.lock().unwrap_or_else(|e| e.into_inner());
        let hook_changed = cfg.settings.remote_dns != settings.remote_dns
            || cfg.settings.proxy_udp != settings.proxy_udp
            || cfg.settings.bypass_lan != settings.bypass_lan
            || cfg.settings.bypass_cidrs != settings.bypass_cidrs
            || cfg.settings.proxy_failure != settings.proxy_failure
            || cfg.settings.language != settings.language;
        cfg.settings = settings;
        let snapshot = cfg.clone();
        drop(cfg);
        self.persist(&snapshot)?;
        if hook_changed {
            self.push_updates_to_all();
        }
        Ok(())
    }

    /// Rebuild the hook config for every live session with the current
    /// settings/profile and send an `Update` message. Disabled sessions are
    /// deliberately skipped so changing settings never re-enables a paused
    /// target.
    fn push_updates_to_all(&self) {
        let cfg = self
            .config
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let targets: Vec<(Arc<Session>, Arc<ConnectedPipe>)> = self
            .sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .filter(|s| s.state().is_live())
            .filter_map(|s| s.cmd_pipe().map(|pipe| (s.clone(), pipe)))
            .collect();
        for (session, pipe) in targets {
            let info = session
                .info
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            let Some(profile) = cfg.profile(&info.profile_id) else {
                continue;
            };
            match build_hook_config(profile, &cfg.settings) {
                Ok(hook_cfg) => {
                    if let Err(err) =
                        pipe.write_message(&InjectorMessage::Update { config: hook_cfg })
                    {
                        self.push_log_l10n(
                            LogLevel::Warn,
                            EventCategory::System,
                            Some(info.pid),
                            Some(&info.process_name),
                            || format!("推送配置更新失败: {err}"),
                            || format!("Failed to push config update: {err}"),
                        );
                    }
                }
                Err(err) => {
                    self.push_log_l10n(
                        LogLevel::Warn,
                        EventCategory::System,
                        Some(info.pid),
                        Some(&info.process_name),
                        || format!("重建 hook 配置失败: {err}"),
                        || format!("Failed to rebuild hook config: {err}"),
                    );
                }
            }
        }
    }

    fn push_updates_for_profile(&self, profile_id: &str) {
        let cfg = self
            .config
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let Some(profile) = cfg.profile(profile_id) else {
            return;
        };
        let hook_cfg = match build_hook_config(profile, &cfg.settings) {
            Ok(cfg) => cfg,
            Err(err) => {
                self.push_log_l10n(
                    LogLevel::Warn,
                    EventCategory::System,
                    None,
                    None,
                    || format!("重建 hook 配置失败: {err}"),
                    || format!("Failed to rebuild hook config: {err}"),
                );
                return;
            }
        };
        let targets: Vec<(Arc<Session>, Arc<ConnectedPipe>)> = self
            .sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .filter(|s| {
                let info = s.info.lock().unwrap_or_else(|e| e.into_inner());
                info.profile_id == profile_id && info.state.is_live()
            })
            .filter_map(|s| s.cmd_pipe().map(|pipe| (s.clone(), pipe)))
            .collect();
        for (session, pipe) in targets {
            session
                .info
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .profile_name = profile.name.clone();
            if let Err(err) = pipe.write_message(&InjectorMessage::Update {
                config: hook_cfg.clone(),
            }) {
                let info = session
                    .info
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone();
                self.push_log_l10n(
                    LogLevel::Warn,
                    EventCategory::System,
                    Some(info.pid),
                    Some(&info.process_name),
                    || format!("推送出口更新失败: {err}"),
                    || format!("Failed to push egress update: {err}"),
                );
            }
        }
    }

    /// Attach to hook DLLs that remained resident after a previous PProxy
    /// instance exited or crashed. Probes the hook pipes of running processes
    /// with a resolvable profile.
    fn discover_existing_hooks(self: &Arc<Self>) {
        let cfg = self
            .config
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let processes = self
            .processes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let current_pid = process::current_pid();
        for proc_info in processes {
            if proc_info.pid == current_pid {
                continue;
            }
            if self
                .sessions
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .contains_key(&proc_info.pid)
            {
                continue;
            }
            let Some(profile) = cfg
                .rule_for_profile(&proc_info.name)
                .cloned()
                .or_else(|| cfg.default_profile().cloned())
            else {
                continue;
            };
            let Some(cmd) =
                pipe::try_connect_client(&pproxy_core::command_pipe_name(proc_info.pid))
            else {
                continue;
            };
            let Ok(evt) = pipe::connect_event(proc_info.pid, DISCOVERY_LISTEN_WAIT) else {
                continue;
            };
            let hook_cfg = build_hook_config(&profile, &cfg.settings).ok();
            if self
                .attach_session(&proc_info, &profile, Arc::new(cmd), evt, hook_cfg, true)
                .is_ok()
            {
                self.push_log_l10n(
                    LogLevel::Info,
                    EventCategory::Lifecycle,
                    Some(proc_info.pid),
                    Some(&proc_info.name),
                    || {
                        format!(
                            "重新连接常驻 hook → 「{}」 {}",
                            profile.name,
                            profile.host_port()
                        )
                    },
                    || {
                        format!(
                            "Reattached to resident hook → \"{}\" {}",
                            profile.name,
                            profile.host_port()
                        )
                    },
                );
            }
        }
    }

    fn inject_internal(
        self: &Arc<Self>,
        pid: u32,
        profile_id: &str,
        auto: bool,
    ) -> Result<(), EngineError> {
        let result = self.inject_internal_inner(pid, profile_id, auto);
        match &result {
            Ok(()) | Err(EngineError::AlreadyInjected(_)) => {
                self.inject_failures
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&pid);
                self.auto_attempts
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&pid);
            }
            Err(EngineError::Unloading(_)) => {}
            Err(err @ (EngineError::Inject(_) | EngineError::Pipe(_))) => {
                let process_name = self
                    .processes
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .iter()
                    .find(|proc_info| proc_info.pid == pid)
                    .map(|proc_info| proc_info.name.clone())
                    .or_else(|| resolve_process_info(pid).map(|proc_info| proc_info.name))
                    .unwrap_or_else(|| format!("pid-{pid}.exe"));
                let message = self.friendly_injection_error(err);
                self.inject_failures
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(
                        pid,
                        InjectionFailure {
                            process_name,
                            message,
                        },
                    );
            }
            Err(_) => {}
        }
        result
    }

    fn inject_internal_inner(
        self: &Arc<Self>,
        pid: u32,
        profile_id: &str,
        auto: bool,
    ) -> Result<(), EngineError> {
        let _inject_guard = self.inject_lock.lock().unwrap_or_else(|e| e.into_inner());
        // An explicit/manual injection (or a re-apply) clears any cleanup
        // suppression for this PID.
        self.suppressed
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&pid);
        let cfg = self
            .config
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let profile = cfg
            .profile(profile_id)
            .cloned()
            .ok_or_else(|| EngineError::ProfileNotFound(profile_id.to_string()))?;
        let hook_cfg = build_hook_config(&profile, &cfg.settings)?;

        let info = resolve_process_info(pid).ok_or(EngineError::ProcessNotFound(pid))?;

        // Re-enable (or retry) an existing session over its resident command
        // pipe without injecting again.
        let existing = self
            .sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&pid)
            .cloned();
        if let Some(session) = existing {
            match session.state() {
                SessionState::Active | SessionState::Connecting => {
                    return Err(EngineError::AlreadyInjected(pid));
                }
                SessionState::Unloading => {
                    return Err(EngineError::Unloading(pid));
                }
                SessionState::Disabled | SessionState::Failed(_) => {
                    if let Some(pipe) = session.cmd_pipe() {
                        match pipe.write_message(&InjectorMessage::Init {
                            config: hook_cfg.clone(),
                        }) {
                            Ok(()) => {
                                {
                                    let mut info_guard =
                                        session.info.lock().unwrap_or_else(|e| e.into_inner());
                                    info_guard.profile_id = profile.id.clone();
                                    info_guard.profile_name = profile.name.clone();
                                    info_guard.state = SessionState::Connecting;
                                }
                                let lang = self.language();
                                let prefix = if auto {
                                    t(lang, "自动启用", "Auto-enabled")
                                } else {
                                    t(lang, "已启用", "Enabled")
                                };
                                self.push_log(
                                    LogLevel::Info,
                                    EventCategory::Lifecycle,
                                    Some(pid),
                                    Some(&info.name),
                                    match lang {
                                        Language::ZhCn => format!(
                                            "{prefix}代理 → 「{}」 {}",
                                            profile.name,
                                            profile.host_port()
                                        ),
                                        Language::En => format!(
                                            "{prefix} proxy → \"{}\" {}",
                                            profile.name,
                                            profile.host_port()
                                        ),
                                    },
                                );
                                self.persist_rule_for(&info.name, profile_id);
                                return Ok(());
                            }
                            Err(err) => {
                                self.push_log_l10n(
                                    LogLevel::Warn,
                                    EventCategory::Lifecycle,
                                    Some(pid),
                                    Some(&info.name),
                                    || format!("复用已有 hook 连接失败，将重新连接: {err}"),
                                    || {
                                        format!(
                                            "Failed to reuse existing hook connection, reconnecting: {err}"
                                        )
                                    },
                                );
                                self.remove_session(pid, &session);
                            }
                        }
                    } else {
                        self.remove_session(pid, &session);
                    }
                }
            }
        }

        let override_path = match info.arch {
            Arch::X64 => self.options.hook_dll_x64.as_ref(),
            Arch::X86 => self.options.hook_dll_x86.as_ref(),
        };
        let dll_path = match override_path {
            Some(path) if !path.is_file() => {
                let err: EngineError = InjectError::DllNotFound(path.display().to_string()).into();
                self.log_injection_error(pid, &info.name, auto, &err);
                return Err(err);
            }
            Some(path) => path.clone(),
            None => match hook_dll_path(info.arch) {
                Ok(path) => path,
                Err(err) => {
                    let err: EngineError = err.into();
                    self.log_injection_error(pid, &info.name, auto, &err);
                    return Err(err);
                }
            },
        };

        // Idempotent: if the hook DLL is already resident in the target, this
        // returns immediately without calling LoadLibraryW again.
        let injection = match inject::inject_dll_with_helper(
            pid,
            &dll_path,
            self.options.wow64_helper.as_deref(),
        ) {
            Ok(injection) => injection,
            Err(err) => {
                let err: EngineError = err.into();
                self.log_injection_error(pid, &info.name, auto, &err);
                return Err(err);
            }
        };

        // The resident hook serves the pipes; connect to it.
        let timeout = self.options.handshake_timeout;
        let cmd = match pipe::connect_command(pid, timeout) {
            Ok(pipe) => Arc::new(pipe),
            Err(err) => {
                let level = if auto {
                    LogLevel::Warn
                } else {
                    LogLevel::Error
                };
                self.push_log_l10n(
                    level,
                    EventCategory::Lifecycle,
                    Some(pid),
                    Some(&info.name),
                    || format!("无法连接 hook 命令管道: {err}"),
                    || format!("Failed to connect to hook command pipe: {err}"),
                );
                return Err(EngineError::Pipe(err.to_string()));
            }
        };
        let evt = match pipe::connect_event(pid, timeout) {
            Ok(pipe) => pipe,
            Err(err) => {
                let level = if auto {
                    LogLevel::Warn
                } else {
                    LogLevel::Error
                };
                self.push_log_l10n(
                    level,
                    EventCategory::Lifecycle,
                    Some(pid),
                    Some(&info.name),
                    || format!("无法连接 hook 事件管道: {err}"),
                    || format!("Failed to connect to hook event pipe: {err}"),
                );
                return Err(EngineError::Pipe(err.to_string()));
            }
        };
        if let Err(err) = cmd.write_message(&InjectorMessage::Init {
            config: hook_cfg.clone(),
        }) {
            self.push_log_l10n(
                LogLevel::Error,
                EventCategory::Lifecycle,
                Some(pid),
                Some(&info.name),
                || format!("发送初始化配置失败: {err}"),
                || format!("Failed to send initial configuration: {err}"),
            );
            return Err(EngineError::Pipe(err.to_string()));
        }
        self.attach_session(&info, &profile, cmd, evt, Some(hook_cfg), false)?;

        let lang = self.language();
        let prefix = if injection.already_loaded {
            if auto {
                t(lang, "自动接入", "Auto-attached")
            } else {
                t(lang, "已接入", "Attached")
            }
        } else if auto {
            t(lang, "自动注入", "Auto-injected")
        } else {
            t(lang, "已注入", "Injected")
        };
        self.push_log(
            LogLevel::Info,
            EventCategory::Lifecycle,
            Some(pid),
            Some(&info.name),
            match lang {
                Language::ZhCn => format!(
                    "{prefix} hook ({}) → 「{}」 {}",
                    info.arch.label(),
                    profile.name,
                    profile.host_port()
                ),
                Language::En => format!(
                    "{prefix} hook ({}) → \"{}\" {}",
                    info.arch.label(),
                    profile.name,
                    profile.host_port()
                ),
            },
        );

        self.persist_rule_for(&info.name, profile_id);
        Ok(())
    }

    fn attach_session(
        self: &Arc<Self>,
        info: &ProcessInfo,
        profile: &ProxyProfile,
        cmd: Arc<ConnectedPipe>,
        evt: ConnectedPipe,
        desired_cfg: Option<HookConfig>,
        attach_existing: bool,
    ) -> Result<Arc<Session>, EngineError> {
        let session = Arc::new(Session {
            info: Mutex::new(SessionInfo {
                pid: info.pid,
                process_name: info.name.clone(),
                profile_id: profile.id.clone(),
                profile_name: profile.name.clone(),
                state: SessionState::Connecting,
                started_at_ms: now_unix_ms(),
            }),
            cmd: Mutex::new(Some(cmd.clone())),
            handle: Mutex::new(None),
        });
        self.sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(info.pid, session.clone());

        let inner = Arc::clone(self);
        let thread_session = session.clone();
        let process_name = info.name.clone();
        let pid = info.pid;
        let spawn_result = thread::Builder::new()
            .name(format!("pproxy-session-{pid}"))
            .spawn(move || {
                inner.run_session(
                    pid,
                    thread_session,
                    cmd,
                    evt,
                    desired_cfg,
                    attach_existing,
                    process_name,
                );
            });
        match spawn_result {
            Ok(handle) => {
                *session.handle.lock().unwrap_or_else(|e| e.into_inner()) = Some(handle);
                Ok(session)
            }
            Err(err) => {
                self.remove_session(pid, &session);
                let lang = self.language();
                Err(EngineError::Pipe(match lang {
                    Language::ZhCn => format!("无法创建会话线程: {err}"),
                    Language::En => format!("Failed to spawn session thread: {err}"),
                }))
            }
        }
    }

    fn persist_rule_for(&self, process_name: &str, profile_id: &str) {
        let mut cfg_guard = self.config.lock().unwrap_or_else(|e| e.into_inner());
        let auto_flag = cfg_guard
            .rule_for(process_name)
            .map(|r| r.auto_inject)
            .unwrap_or(cfg_guard.settings.auto_inject);
        let _ = cfg_guard.upsert_rule(process_name, profile_id, auto_flag);
        let snapshot = cfg_guard.clone();
        drop(cfg_guard);
        if let Err(err) = self.store.save(&snapshot) {
            self.push_log_l10n(
                LogLevel::Warn,
                EventCategory::System,
                None,
                None,
                || format!("保存规则失败: {err}"),
                || format!("Failed to save rules: {err}"),
            );
        }
    }

    fn remove_session(&self, pid: u32, session: &Arc<Session>) {
        let mut map = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(current) = map.get(&pid)
            && Arc::ptr_eq(current, session)
        {
            map.remove(&pid);
            drop(map);
            self.close_connections_for_pid(pid, ConnectionReason::SessionEnded);
        }
    }

    fn apply_connection_message(
        &self,
        pid: u32,
        process_name: &str,
        profile_name: &str,
        msg: HookMessage,
    ) -> bool {
        let changed = {
            let mut table = self.connections.lock().unwrap_or_else(|e| e.into_inner());
            table.apply(pid, process_name, profile_name, msg)
        };
        if changed {
            self.connections_rev.fetch_add(1, Ordering::Release);
        }
        changed
    }

    fn close_connections_for_pid(&self, pid: u32, reason: ConnectionReason) {
        let changed = {
            let mut table = self.connections.lock().unwrap_or_else(|e| e.into_inner());
            table.close_pid(pid, reason)
        };
        if changed {
            self.connections_rev.fetch_add(1, Ordering::Release);
        }
    }

    fn connections_snapshot(&self) -> ConnectionSnapshot {
        let table = self.connections.lock().unwrap_or_else(|e| e.into_inner());
        table.snapshot()
    }

    fn clear_connection_history(&self) {
        let changed = {
            let mut table = self.connections.lock().unwrap_or_else(|e| e.into_inner());
            table.clear_closed()
        };
        if changed {
            self.connections_rev.fetch_add(1, Ordering::Release);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn run_session(
        self: Arc<Self>,
        pid: u32,
        session: Arc<Session>,
        cmd: Arc<ConnectedPipe>,
        evt: ConnectedPipe,
        desired_cfg: Option<HookConfig>,
        attach_existing: bool,
        process_name: String,
    ) {
        let mut hello_logged = false;
        loop {
            match evt.read_message_timeout(SESSION_POLL_INTERVAL) {
                Ok(ReadOutcome::Message(HookMessage::Hello {
                    arch,
                    version,
                    enabled,
                    ..
                })) => {
                    if attach_existing
                        && enabled
                        && let Some(cfg) = &desired_cfg
                    {
                        // Keep a reattached hook in sync with the current
                        // profile/settings without re-injecting.
                        let _ = cmd.write_message(&InjectorMessage::Update {
                            config: cfg.clone(),
                        });
                    }
                    if !hello_logged {
                        hello_logged = true;
                        self.push_log(
                            LogLevel::Info,
                            EventCategory::Lifecycle,
                            Some(pid),
                            Some(&process_name),
                            format!("hook 已就绪 ({arch}, v{version})"),
                        );
                    }
                    if attach_existing {
                        session.set_state(if enabled {
                            SessionState::Active
                        } else {
                            SessionState::Disabled
                        });
                    } else if enabled {
                        session.set_state(SessionState::Active);
                    }
                }
                Ok(ReadOutcome::Message(HookMessage::State { enabled, .. })) => {
                    if !enabled {
                        self.close_connections_for_pid(pid, ConnectionReason::Disabled);
                    }
                    session.set_state(if enabled {
                        SessionState::Active
                    } else {
                        SessionState::Disabled
                    });
                }
                Ok(ReadOutcome::Message(HookMessage::Event {
                    level,
                    category,
                    message,
                })) => {
                    self.push_log(level, category, Some(pid), Some(&process_name), message);
                }
                Ok(ReadOutcome::Message(msg)) => {
                    let profile_name = session
                        .info
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .profile_name
                        .clone();
                    self.apply_connection_message(pid, &process_name, &profile_name, msg);
                }
                Ok(ReadOutcome::Timeout) => {
                    if self.shutting_down.load(Ordering::SeqCst) {
                        break;
                    }
                    if !process::is_process_alive(pid) {
                        self.close_connections_for_pid(pid, ConnectionReason::ProcessExited);
                        self.push_log(
                            LogLevel::Info,
                            EventCategory::Lifecycle,
                            Some(pid),
                            Some(&process_name),
                            t(
                                self.language(),
                                "进程已退出，代理会话结束",
                                "Process exited; proxy session ended",
                            ),
                        );
                        break;
                    }
                }
                Ok(ReadOutcome::Eof) => {
                    let alive = process::is_process_alive(pid);
                    self.close_connections_for_pid(
                        pid,
                        if alive {
                            ConnectionReason::SessionEnded
                        } else {
                            ConnectionReason::ProcessExited
                        },
                    );
                    if !self.shutting_down.load(Ordering::SeqCst) {
                        let lang = self.language();
                        let unloading = matches!(session.state(), SessionState::Unloading);
                        self.push_log(
                            if unloading || !alive {
                                LogLevel::Info
                            } else {
                                LogLevel::Warn
                            },
                            EventCategory::Lifecycle,
                            Some(pid),
                            Some(&process_name),
                            if unloading {
                                t(
                                    lang,
                                    "Hook 已卸载，目标恢复原生网络行为",
                                    "Hook unloaded; target restored to native networking",
                                )
                            } else if alive {
                                t(
                                    lang,
                                    "hook 连接意外关闭",
                                    "Hook connection closed unexpectedly",
                                )
                            } else {
                                t(
                                    lang,
                                    "进程已退出，代理会话结束",
                                    "Process exited; proxy session ended",
                                )
                            },
                        );
                    }
                    break;
                }
                Err(err) => {
                    self.close_connections_for_pid(pid, ConnectionReason::SessionEnded);
                    if !self.shutting_down.load(Ordering::SeqCst) {
                        self.push_log_l10n(
                            LogLevel::Warn,
                            EventCategory::Lifecycle,
                            Some(pid),
                            Some(&process_name),
                            || format!("IPC 读取错误: {err}"),
                            || format!("IPC read error: {err}"),
                        );
                    }
                    break;
                }
            }
        }
        self.remove_session(pid, &session);
    }

    fn stop_process(&self, pid: u32) -> Result<(), EngineError> {
        let session = self
            .sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&pid)
            .cloned()
            .ok_or(EngineError::NotInjected(pid))?;
        if matches!(
            session.state(),
            SessionState::Disabled | SessionState::Unloading
        ) {
            return Ok(());
        }
        let pipe = session.cmd_pipe().ok_or_else(|| {
            let lang = self.language();
            EngineError::Pipe(t(lang, "命令管道已关闭", "Command pipe is closed").to_string())
        })?;
        pipe.write_message(&InjectorMessage::Disable)
            .map_err(|err| EngineError::Pipe(err.to_string()))?;
        let deadline = Instant::now() + STATE_WAIT_TIMEOUT;
        while Instant::now() < deadline {
            if matches!(
                session.state(),
                SessionState::Disabled | SessionState::Unloading
            ) {
                return Ok(());
            }
            if !process::is_process_alive(pid) {
                return Ok(());
            }
            thread::sleep(Duration::from_millis(10));
        }
        let info = session
            .info
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        session.set_state(SessionState::Disabled);
        self.push_log(
            LogLevel::Warn,
            EventCategory::Lifecycle,
            Some(pid),
            Some(&info.process_name),
            t(
                self.language(),
                "暂停代理未收到 hook 确认，已按已暂停处理",
                "No confirmation from hook for pause; treated as paused",
            ),
        );
        Ok(())
    }

    fn auto_inject_scan(self: &Arc<Self>) {
        let cfg = self
            .config
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if !cfg.settings.auto_inject || cfg.rules.is_empty() {
            return;
        }
        let processes = self
            .processes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let current_pid = process::current_pid();
        // Forget cleanup suppressions for processes that exited (or whose PID
        // got reused by a different executable).
        {
            let mut suppressed = self.suppressed.lock().unwrap_or_else(|e| e.into_inner());
            suppressed.retain(|pid, name| {
                processes
                    .iter()
                    .any(|p| p.pid == *pid && p.name.eq_ignore_ascii_case(name))
            });
        }
        // Any session (including Disabled) means the hook is already loaded;
        // never inject again and never auto-resume a manually paused target.
        let hooked_sessions: HashSet<u32> = self
            .sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .keys()
            .copied()
            .collect();

        for rule in cfg.rules.iter().filter(|r| r.auto_inject) {
            if cfg.profile(&rule.profile_id).is_none() {
                continue;
            }
            for proc_info in processes
                .iter()
                .filter(|p| p.pid != current_pid && p.name.eq_ignore_ascii_case(&rule.process_name))
            {
                if hooked_sessions.contains(&proc_info.pid) {
                    continue;
                }
                if self.is_suppressed(proc_info.pid, &proc_info.name) {
                    continue;
                }
                if self.in_backoff(proc_info.pid, &rule.profile_id) {
                    continue;
                }
                if let Err(err) = self.inject_internal(proc_info.pid, &rule.profile_id, true) {
                    // A concurrent explicit action may have attached the
                    // process between the snapshot above and this call.
                    if !matches!(
                        err,
                        EngineError::AlreadyInjected(_) | EngineError::Unloading(_)
                    ) {
                        // A sandbox refusal is deterministic: stop retrying that
                        // PID immediately instead of burning all retry slots.
                        let terminal =
                            matches!(err, EngineError::Inject(InjectError::LoadLibraryFailed(_)));
                        let mut attempts =
                            self.auto_attempts.lock().unwrap_or_else(|e| e.into_inner());
                        let failures = if terminal {
                            AUTO_MAX_ATTEMPTS
                        } else {
                            attempts
                                .get(&proc_info.pid)
                                .filter(|attempt| attempt.profile_id == rule.profile_id)
                                .map(|attempt| attempt.failures.saturating_add(1))
                                .unwrap_or(1)
                        };
                        attempts.insert(
                            proc_info.pid,
                            AutoAttempt {
                                profile_id: rule.profile_id.clone(),
                                at: Instant::now(),
                                failures,
                            },
                        );
                    }
                    let _ = err; // already logged by inject_internal
                }
            }
        }
    }

    /// Apply an auto-inject rule to every matching process that is already
    /// running. Unlike the background watcher this explicitly re-enables
    /// matching resident hooks that are currently `Disabled`, so a newly
    /// saved rule takes effect for apps that were started before PProxy.
    fn apply_rule_now(self: &Arc<Self>, process_name: &str) -> RuleApplyOutcome {
        let cfg = self
            .config
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let Some(rule) = cfg.rule_for(process_name).cloned() else {
            return RuleApplyOutcome::default();
        };
        if !cfg.settings.auto_inject || !rule.auto_inject {
            return RuleApplyOutcome::default();
        }
        let Some(profile) = cfg.profile(&rule.profile_id).cloned() else {
            return RuleApplyOutcome::default();
        };
        let hook_cfg = match build_hook_config(&profile, &cfg.settings) {
            Ok(cfg) => cfg,
            Err(err) => {
                self.push_log_l10n(
                    LogLevel::Warn,
                    EventCategory::System,
                    None,
                    None,
                    || format!("重建 hook 配置失败: {err}"),
                    || format!("Failed to rebuild hook config: {err}"),
                );
                return RuleApplyOutcome::default();
            }
        };

        let processes = self.refresh_processes_cache();
        let current_pid = process::current_pid();
        let matching: Vec<ProcessInfo> = processes
            .into_iter()
            .filter(|p| p.pid != current_pid && p.name.eq_ignore_ascii_case(&rule.process_name))
            .collect();
        let mut outcome = RuleApplyOutcome {
            matched: matching.len(),
            ..RuleApplyOutcome::default()
        };
        if matching.is_empty() {
            return outcome;
        }
        // Explicit rule application clears previous cleanup suppression.
        {
            let mut suppressed = self.suppressed.lock().unwrap_or_else(|e| e.into_inner());
            for proc_info in &matching {
                suppressed.remove(&proc_info.pid);
            }
        }

        for proc_info in matching {
            let pid = proc_info.pid;
            let existing = self
                .sessions
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&pid)
                .cloned();
            if let Some(session) = existing.as_ref()
                && matches!(session.state(), SessionState::Unloading)
            {
                continue;
            }
            if let Some(session) = existing.as_ref()
                && session.state().is_live()
            {
                let needs_update = {
                    let info = session.info.lock().unwrap_or_else(|e| e.into_inner());
                    info.profile_id != profile.id || info.profile_name != profile.name
                };
                if needs_update {
                    let Some(pipe) = session.cmd_pipe() else {
                        outcome.failed += 1;
                        continue;
                    };
                    match pipe.write_message(&InjectorMessage::Update {
                        config: hook_cfg.clone(),
                    }) {
                        Ok(()) => {
                            let mut info = session.info.lock().unwrap_or_else(|e| e.into_inner());
                            info.profile_id = profile.id.clone();
                            info.profile_name = profile.name.clone();
                            let process_name = info.process_name.clone();
                            drop(info);
                            outcome.updated += 1;
                            let lang = self.language();
                            self.push_log(
                                LogLevel::Info,
                                EventCategory::Lifecycle,
                                Some(pid),
                                Some(&process_name),
                                match lang {
                                    Language::ZhCn => format!(
                                        "规则已应用，切换出口 → 「{}」 {}",
                                        profile.name,
                                        profile.host_port()
                                    ),
                                    Language::En => format!(
                                        "Rule applied, switched egress → \"{}\" {}",
                                        profile.name,
                                        profile.host_port()
                                    ),
                                },
                            );
                        }
                        Err(err) => {
                            outcome.failed += 1;
                            self.push_log_l10n(
                                LogLevel::Warn,
                                EventCategory::Lifecycle,
                                Some(pid),
                                Some(&proc_info.name),
                                || format!("推送出口更新失败: {err}"),
                                || format!("Failed to push egress update: {err}"),
                            );
                        }
                    }
                }
                continue;
            }

            match self.inject_internal(pid, &rule.profile_id, true) {
                Ok(()) => outcome.activated += 1,
                // Raced with the watcher or another action; already active.
                Err(EngineError::AlreadyInjected(_)) => {}
                Err(_) => outcome.failed += 1,
            }
        }
        outcome
    }

    fn is_suppressed(&self, pid: u32, process_name: &str) -> bool {
        self.suppressed
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&pid)
            .map(|name| name.eq_ignore_ascii_case(process_name))
            .unwrap_or(false)
    }

    /// Safely unload the hook DLL from one target process.
    fn unload_process(&self, pid: u32) -> Result<(), EngineError> {
        let session = self
            .sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&pid)
            .cloned();
        let Some(session) = session else {
            if !process::is_process_alive(pid) || process::hook_module_base(pid).is_none() {
                return Ok(());
            }
            return Err(EngineError::NotInjected(pid));
        };
        let info = session
            .info
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if matches!(session.state(), SessionState::Unloading) {
            return Err(EngineError::Unloading(pid));
        }
        let previous_state = session.state();
        // Suppress background auto-injection for this running PID before the
        // session disappears so the watcher cannot immediately re-inject it.
        self.suppressed
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(pid, info.process_name.to_ascii_lowercase());

        if !process::is_process_alive(pid) || process::hook_module_base(pid).is_none() {
            self.remove_session(pid, &session);
            return Ok(());
        }
        let Some(pipe) = session.cmd_pipe() else {
            self.suppressed
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&pid);
            let lang = self.language();
            return Err(EngineError::Pipe(
                t(lang, "命令管道已关闭", "Command pipe is closed").to_string(),
            ));
        };
        session.set_state(SessionState::Unloading);
        if let Err(err) = pipe.write_message(&InjectorMessage::Unload) {
            if !process::is_process_alive(pid) || process::hook_module_base(pid).is_none() {
                self.remove_session(pid, &session);
                return Ok(());
            }
            session.set_state(previous_state);
            self.suppressed
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&pid);
            return Err(EngineError::Pipe(err.to_string()));
        }

        let deadline = Instant::now() + UNLOAD_TIMEOUT;
        loop {
            if !process::is_process_alive(pid) || process::hook_module_base(pid).is_none() {
                break;
            }
            if !matches!(session.state(), SessionState::Unloading) {
                // The hook aborted the unload and reported `State` (aborted
                // because a call or DNS result was still in flight).
                let lang = self.language();
                self.suppressed
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&pid);
                return Err(EngineError::Pipe(
                    t(
                        lang,
                        "Hook 卸载被中止（仍有活动网络调用或应用持有的 DNS 结果），请稍后重试",
                        "Hook unload was aborted (active network calls or application-held DNS results remain); try again later",
                    )
                    .to_string(),
                ));
            }
            if Instant::now() >= deadline {
                if matches!(session.state(), SessionState::Unloading) {
                    session.set_state(previous_state);
                }
                self.suppressed
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&pid);
                self.push_log_l10n(
                    LogLevel::Warn,
                    EventCategory::Lifecycle,
                    Some(pid),
                    Some(&info.process_name),
                    || format!("卸载 Hook 超时（PID {pid}）"),
                    || format!("Hook unload timed out (PID {pid})"),
                );
                return Err(EngineError::UnloadTimeout(pid));
            }
            thread::sleep(Duration::from_millis(20));
        }

        // Give the session thread a moment to observe the closed event pipe
        // and remove itself, then make sure the map entry is gone.
        let deadline = Instant::now() + Duration::from_secs(1);
        while Instant::now() < deadline
            && self
                .sessions
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .contains_key(&pid)
        {
            thread::sleep(Duration::from_millis(10));
        }
        self.remove_session(pid, &session);
        Ok(())
    }

    fn in_backoff(&self, pid: u32, profile_id: &str) -> bool {
        let attempts = self.auto_attempts.lock().unwrap_or_else(|e| e.into_inner());
        match attempts.get(&pid) {
            Some(attempt) => {
                attempt.profile_id == profile_id
                    && (attempt.failures >= AUTO_MAX_ATTEMPTS
                        || attempt.at.elapsed() < AUTO_RETRY_BACKOFF)
            }
            None => false,
        }
    }

    fn prune_auto_attempts(&self) {
        let mut attempts = self.auto_attempts.lock().unwrap_or_else(|e| e.into_inner());
        attempts.retain(|pid, _| process::is_process_alive(*pid));
    }
}

/// Resolve a process by PID, falling back to snapshot information when the
/// full image path is not readable.
fn resolve_process_info(pid: u32) -> Option<ProcessInfo> {
    if let Some(info) = process::process_info(pid) {
        return Some(info);
    }
    let name = process::name_from_snapshot(pid)?;
    Some(ProcessInfo {
        pid,
        name,
        path: None,
        arch: process::arch_of_pid(pid).unwrap_or_else(Arch::host),
    })
}

/// Build the fully resolved configuration sent to a hook DLL.
pub fn build_hook_config(
    profile: &ProxyProfile,
    settings: &Settings,
) -> Result<HookConfig, EngineError> {
    let addr = profile_test::resolve_preferred(&profile.host, profile.port)
        .map_err(|e| EngineError::Resolve(e.to_string()))?;
    Ok(HookConfig {
        protocol: profile.protocol,
        proxy_addr: addr,
        proxy_label: profile.host_port(),
        username: profile.username.clone(),
        password: profile.password.clone(),
        remote_dns: settings.remote_dns,
        proxy_udp: settings.proxy_udp,
        bypass_lan: settings.bypass_lan,
        bypass_cidrs: settings.bypass_cidrs.clone(),
        language: settings.language,
        proxy_failure: settings.proxy_failure,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use pproxy_core::{ProxyProfile, ProxyProtocol, ThemePreference};

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(tag: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "pproxy-engine-{tag}-{}-{}",
                std::process::id(),
                now_unix_ms()
            ));
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn test_engine(dir: &TempDir) -> Engine {
        Engine::new(EngineOptions {
            config_path: dir.0.join("config.json"),
            enable_watcher: false,
            handshake_timeout: Duration::from_millis(500),
            watcher_interval: Duration::from_millis(100),
            ..Default::default()
        })
    }

    fn local_profile(name: &str) -> ProxyProfile {
        ProxyProfile::new(name, ProxyProtocol::Socks5, "127.0.0.1", 7890, "", "")
    }

    #[test]
    fn connection_table_tracks_traffic_closes_and_prunes() {
        let mut table = ConnectionTable::new();
        assert!(table.apply(
            100,
            "app.exe",
            "clash",
            HookMessage::ConnectionOpened {
                id: 1,
                protocol: ConnectionProtocol::Tcp,
                target: "example.com".into(),
                port: 443,
                route: ConnectionRoute::Proxy,
                egress: "127.0.0.1:7890".into(),
            }
        ));
        let snap = table.snapshot();
        assert_eq!(snap.connections.len(), 1);
        assert_eq!(snap.active_proxied, 1);
        assert_eq!(snap.connections[0].egress, "clash");
        assert!(snap.connections[0].active);

        assert!(table.apply(
            100,
            "app.exe",
            "clash",
            HookMessage::ConnectionTraffic {
                id: 1,
                up_bytes: 120,
                down_bytes: 300,
            }
        ));
        // Out-of-order / lower absolute counters never decrease totals.
        assert!(!table.apply(
            100,
            "app.exe",
            "clash",
            HookMessage::ConnectionTraffic {
                id: 1,
                up_bytes: 100,
                down_bytes: 200,
            }
        ));
        let snap = table.snapshot();
        assert_eq!(snap.total_up_bytes, 120);
        assert_eq!(snap.total_down_bytes, 300);

        // One-shot direct event is closed immediately and does not count as
        // active proxy traffic.
        assert!(table.apply(
            101,
            "other.exe",
            "",
            HookMessage::ConnectionEvent {
                id: 1,
                protocol: ConnectionProtocol::Tcp,
                target: "192.168.1.5".into(),
                port: 445,
                route: ConnectionRoute::Direct,
                reason: ConnectionReason::DirectCidr,
                detail: String::new(),
            }
        ));
        let snap = table.snapshot();
        assert_eq!(snap.connections.len(), 2);
        assert_eq!(snap.active_proxied, 1);
        let direct = snap.connections.iter().find(|row| row.pid == 101).unwrap();
        assert!(!direct.active);
        assert_eq!(direct.reason, Some(ConnectionReason::DirectCidr));

        assert!(table.apply(
            100,
            "app.exe",
            "clash",
            HookMessage::ConnectionClosed {
                id: 1,
                up_bytes: 150,
                down_bytes: 500,
            }
        ));
        let snap = table.snapshot();
        assert_eq!(snap.active_proxied, 0);
        assert_eq!(snap.total_up_bytes, 150);
        assert_eq!(snap.total_down_bytes, 500);
        let closed = snap.connections.iter().find(|row| row.pid == 100).unwrap();
        assert!(!closed.active);
        assert!(closed.ended_ms.is_some());

        // Hook ids restart after re-injection; the engine still allocates a
        // fresh unique row id and maps the new active connection.
        assert!(table.apply(
            100,
            "app.exe",
            "",
            HookMessage::ConnectionOpened {
                id: 1,
                protocol: ConnectionProtocol::Udp,
                target: "1.1.1.1".into(),
                port: 53,
                route: ConnectionRoute::Proxy,
                egress: String::new(),
            }
        ));
        let snap = table.snapshot();
        assert_eq!(snap.active_proxied, 1);
        let active = snap.connections.iter().find(|row| row.active).unwrap();
        assert_ne!(active.id, closed.id);
        // Falling back to hook egress when no profile name is available.
        assert_eq!(active.egress, "");

        assert!(table.apply(
            100,
            "app.exe",
            "clash",
            HookMessage::ConnectionTraffic {
                id: 1,
                up_bytes: 10,
                down_bytes: 20,
            }
        ));
        assert!(table.close_pid(100, ConnectionReason::Disabled));
        let snap = table.snapshot();
        assert_eq!(snap.active_proxied, 0);
        let row = snap
            .connections
            .iter()
            .find(|row| row.id == active.id)
            .unwrap();
        assert!(!row.active);
        assert_eq!(row.reason, Some(ConnectionReason::Disabled));
        assert_eq!(snap.total_up_bytes, 160);
        assert_eq!(snap.total_down_bytes, 520);

        // Clearing removes closed rows but keeps a still-active connection.
        assert!(table.apply(
            102,
            "third.exe",
            "clash",
            HookMessage::ConnectionOpened {
                id: 7,
                protocol: ConnectionProtocol::Tcp,
                target: "example.org".into(),
                port: 80,
                route: ConnectionRoute::Proxy,
                egress: String::new(),
            }
        ));
        assert!(table.clear_closed());
        let snap = table.snapshot();
        assert_eq!(snap.connections.len(), 1);
        assert_eq!(snap.connections[0].pid, 102);
        assert_eq!(snap.total_up_bytes, 160);

        // FIFO pruning bounds retained closed history.
        for index in 0..(CONNECTION_CAPACITY + 25) {
            table.apply(
                200,
                "many.exe",
                "",
                HookMessage::ConnectionEvent {
                    id: index as u64,
                    protocol: ConnectionProtocol::Tcp,
                    target: "10.0.0.1".into(),
                    port: 80,
                    route: ConnectionRoute::Direct,
                    reason: ConnectionReason::DirectCidr,
                    detail: String::new(),
                },
            );
        }
        let snap = table.snapshot();
        assert!(snap.connections.len() <= CONNECTION_CAPACITY);
        assert_eq!(snap.active_proxied, 1);
    }

    #[test]
    fn engine_connection_snapshot_revision_and_clear() {
        let dir = TempDir::new("connections");
        let engine = test_engine(&dir);
        let before = engine.connections_revision();
        assert!(engine.connections_snapshot().connections.is_empty());
        assert!(engine.inner.apply_connection_message(
            42,
            "demo.exe",
            "egress",
            HookMessage::ConnectionOpened {
                id: 1,
                protocol: ConnectionProtocol::Tcp,
                target: "example.com".into(),
                port: 443,
                route: ConnectionRoute::Proxy,
                egress: String::new(),
            }
        ));
        assert!(engine.connections_revision() > before);
        let rev = engine.connections_revision();
        let snap = engine.connections_snapshot();
        assert_eq!(snap.connections.len(), 1);
        assert_eq!(snap.active_proxied, 1);
        // Closing via the engine helper bumps revision and marks the row.
        engine
            .inner
            .close_connections_for_pid(42, ConnectionReason::ProcessExited);
        assert!(engine.connections_revision() > rev);
        let snap = engine.connections_snapshot();
        assert_eq!(snap.active_proxied, 0);
        assert_eq!(
            snap.connections[0].reason,
            Some(ConnectionReason::ProcessExited)
        );
        engine.clear_connection_history();
        assert!(engine.connections_snapshot().connections.is_empty());
    }

    #[test]
    fn profile_and_rule_persistence_across_restarts() {
        let dir = TempDir::new("persist");
        let engine = test_engine(&dir);
        assert!(engine.config_loaded_cleanly());
        let id = engine.add_profile(local_profile("本地代理")).unwrap();
        engine.upsert_rule("notepad.exe", &id, true).unwrap();

        drop(engine);
        let engine = test_engine(&dir);
        let cfg = engine.config();
        assert_eq!(cfg.profiles.len(), 1);
        assert_eq!(cfg.profiles[0].id, id);
        assert_eq!(cfg.default_profile_id.as_deref(), Some(id.as_str()));
        assert_eq!(cfg.rule_for("notepad.exe").unwrap().profile_id, id);
    }

    #[test]
    fn profile_crud_and_default_selection() {
        let dir = TempDir::new("crud");
        let engine = test_engine(&dir);
        let a = engine.add_profile(local_profile("A")).unwrap();
        let b = engine.add_profile(local_profile("B")).unwrap();
        assert_eq!(
            engine.config().default_profile_id.as_deref(),
            Some(a.as_str())
        );
        engine.set_default_profile(&b).unwrap();
        assert_eq!(
            engine.config().default_profile_id.as_deref(),
            Some(b.as_str())
        );
        assert!(engine.set_default_profile("missing").is_err());

        let mut updated = engine.config().profile(&b).unwrap().clone();
        updated.name = "B2".into();
        updated.port = 7891;
        engine.update_profile(updated).unwrap();
        assert_eq!(engine.config().profile(&b).unwrap().name, "B2");

        engine.upsert_rule("app.exe", &b, true).unwrap();
        engine.remove_profile(&b).unwrap();
        let cfg = engine.config();
        assert!(cfg.profile(&b).is_none());
        assert!(cfg.rule_for("app.exe").is_none());
        assert_eq!(cfg.default_profile_id.as_deref(), Some(a.as_str()));
    }

    #[test]
    fn settings_update_persists_theme_without_error() {
        let dir = TempDir::new("settings");
        let engine = test_engine(&dir);
        let mut settings = engine.config().settings;
        settings.theme = ThemePreference::Dark;
        settings.remote_dns = false;
        engine.set_settings(settings.clone()).unwrap();
        assert_eq!(engine.config().settings, settings);
        drop(engine);
        let engine = test_engine(&dir);
        assert!(!engine.config().settings.remote_dns);
        assert_eq!(engine.config().settings.theme, ThemePreference::Dark);
    }

    #[test]
    fn logs_are_monotonic_and_filterable() {
        let dir = TempDir::new("logs");
        let engine = test_engine(&dir);
        engine.log_message(LogLevel::Info, EventCategory::System, "one");
        engine.log_message(LogLevel::Warn, EventCategory::Tcp, "two");
        let all = engine.logs_since(0);
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].message, "one");
        assert!(all[1].id > all[0].id);
        let later = engine.logs_since(all[0].id);
        assert_eq!(later.len(), 1);
        assert_eq!(later[0].message, "two");
        engine.clear_logs();
        assert!(engine.logs_since(0).is_empty());
    }

    #[test]
    fn friendly_failure_messages_hide_technical_details() {
        let dir = TempDir::new("friendly");
        let engine = test_engine(&dir);
        let mut settings = engine.config().settings;
        settings.language = Language::En;
        engine.set_settings(settings.clone()).unwrap();

        let sandbox = engine
            .inner
            .friendly_injection_error(&EngineError::Inject(InjectError::LoadLibraryFailed(5)));
        assert!(sandbox.contains("sandboxed"), "got: {sandbox}");
        assert!(!sandbox.contains("LoadLibraryW") && !sandbox.contains('5'));

        let missing =
            engine
                .inner
                .friendly_injection_error(&EngineError::Inject(InjectError::DllNotFound(
                    "C:\\missing\\pproxy_hook.dll".into(),
                )));
        assert!(missing.contains("Hook DLL"), "got: {missing}");
        assert!(!missing.contains("pproxy_hook.dll"));

        let denied = engine
            .inner
            .friendly_injection_error(&EngineError::Inject(InjectError::OpenProcess(42, 5)));
        assert!(denied.contains("Access denied") || denied.contains("Permission denied"));
        assert!(!denied.contains("42"));

        settings.language = Language::ZhCn;
        engine.set_settings(settings).unwrap();
        let sandbox_zh = engine
            .inner
            .friendly_injection_error(&EngineError::Inject(InjectError::LoadLibraryFailed(5)));
        assert!(sandbox_zh.contains("沙箱"), "got: {sandbox_zh}");
        assert!(!sandbox_zh.contains("错误码"));
    }

    #[test]
    fn inject_unknown_process_fails_cleanly() {
        let dir = TempDir::new("inject-missing");
        let engine = test_engine(&dir);
        let id = engine.add_profile(local_profile("A")).unwrap();
        let bogus = u32::MAX - 11;
        let err = engine.inject_process(bogus, &id).unwrap_err();
        assert!(
            matches!(
                err,
                EngineError::ProcessNotFound(_) | EngineError::Inject(_)
            ),
            "got {err:?}"
        );
        assert!(engine.sessions().is_empty());
    }

    #[test]
    fn inject_with_unknown_profile_fails() {
        let dir = TempDir::new("inject-profile");
        let engine = test_engine(&dir);
        let pid = process::current_pid();
        let err = engine.inject_process(pid, "nope").unwrap_err();
        assert!(matches!(err, EngineError::ProfileNotFound(_)));
    }

    #[test]
    fn stop_unknown_session_fails() {
        let dir = TempDir::new("stop-missing");
        let engine = test_engine(&dir);
        let err = engine.stop_process(424242).unwrap_err();
        assert!(matches!(err, EngineError::NotInjected(_)));
    }

    #[test]
    fn corrupt_config_falls_back_to_default_with_log() {
        let dir = TempDir::new("corrupt");
        std::fs::write(dir.0.join("config.json"), "{ broken").unwrap();
        let engine = test_engine(&dir);
        assert!(!engine.config_loaded_cleanly());
        let logs = engine.logs_since(0);
        assert!(logs.iter().any(|l| l.level == LogLevel::Error));
    }

    #[test]
    fn refresh_processes_finds_current_process() {
        let dir = TempDir::new("procs");
        let engine = test_engine(&dir);
        let list = engine.refresh_processes();
        assert!(list.iter().any(|p| p.pid == process::current_pid()));
        assert_eq!(engine.processes().len(), list.len());
    }

    #[test]
    fn build_hook_config_resolves_ipv4_preferred() {
        let settings = Settings::default();
        let profile = ProxyProfile::new("t", ProxyProtocol::Socks5, "localhost", 7890, "u", "p");
        let cfg = build_hook_config(&profile, &settings).unwrap();
        assert!(cfg.proxy_addr.is_ipv4());
        assert_eq!(cfg.proxy_addr.port(), 7890);
        assert_eq!(cfg.proxy_label, "localhost:7890");
        assert_eq!(cfg.username, "u");

        let bad = ProxyProfile::new(
            "bad",
            ProxyProtocol::Socks5,
            "nonexistent.invalid",
            1,
            "",
            "",
        );
        assert!(matches!(
            build_hook_config(&bad, &settings),
            Err(EngineError::Resolve(_))
        ));
    }
}
