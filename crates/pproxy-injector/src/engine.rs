//! Runtime engine: owns configuration, active hook sessions, the log ring and
//! the background watcher that auto-injects configured processes.

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use pproxy_core::ipc::{EventCategory, HookConfig, HookMessage, InjectorMessage, LogLevel};
use pproxy_core::{Config, ConfigStore, ProxyProfile, Settings, now_unix_ms};

use crate::hook_dll::hook_dll_path;
use crate::inject::{self, InjectError};
use crate::pipe::{ConnectedPipe, PipeServer, ReadOutcome};
use crate::process::{self, Arch, ProcessInfo};
use crate::profile_test::{self, TestError, TestOutcome};

pub const LOG_CAPACITY: usize = 2000;
const SESSION_POLL_INTERVAL: Duration = Duration::from_millis(150);
const STOP_GRACE: Duration = Duration::from_secs(3);
const AUTO_RETRY_BACKOFF: Duration = Duration::from_secs(8);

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
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionState {
    Connecting,
    Active,
    Failed(String),
}

impl SessionState {
    pub fn is_live(&self) -> bool {
        matches!(self, Self::Connecting | Self::Active)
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

struct Session {
    info: Mutex<SessionInfo>,
    pipe: Mutex<Option<Arc<ConnectedPipe>>>,
    stop_requested: AtomicBool,
    arch: Arch,
    dll_name: String,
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
    auto_attempts: Mutex<HashMap<u32, (String, Instant)>>,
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
            auto_attempts: Mutex::new(HashMap::new()),
            options,
        });
        if let Some(warning) = warning {
            inner.push_log(LogLevel::Error, EventCategory::System, None, None, warning);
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

    pub fn stop_process(&self, pid: u32) -> Result<(), EngineError> {
        self.inner.stop_process(pid)
    }

    pub fn stop_all(&self) {
        let pids: Vec<u32> = self
            .inner
            .sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .keys()
            .copied()
            .collect();
        for pid in pids {
            let _ = self.inner.stop_process(pid);
        }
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

    pub fn log_message(
        &self,
        level: LogLevel,
        category: EventCategory,
        message: impl Into<String>,
    ) {
        self.inner.push_log(level, category, None, None, message);
    }

    /// Stop the watcher and all active sessions. Idempotent.
    pub fn shutdown(&self) {
        self.inner.watcher_stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self
            .watcher
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            let _ = handle.join();
        }
        self.stop_all();
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn watcher_loop(weak: Weak<EngineInner>, interval: Duration) {
    let sleep_step = Duration::from_millis(50);
    loop {
        let Some(inner) = weak.upgrade() else {
            break;
        };
        if inner.watcher_stop.load(Ordering::SeqCst) {
            break;
        }
        inner.refresh_processes_cache();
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
        self.push_log(
            LogLevel::Info,
            EventCategory::System,
            None,
            None,
            format!("已添加出口「{name}」"),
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
        self.push_log(
            LogLevel::Info,
            EventCategory::System,
            None,
            None,
            format!("已更新出口「{name}」"),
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
        self.push_log(
            LogLevel::Info,
            EventCategory::System,
            None,
            None,
            format!("已删除出口「{name}」"),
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
            self.persist(&snapshot)?;
        }
        Ok(())
    }

    fn set_settings(&self, settings: Settings) -> Result<(), EngineError> {
        let mut cfg = self.config.lock().unwrap_or_else(|e| e.into_inner());
        let hook_changed = cfg.settings.remote_dns != settings.remote_dns
            || cfg.settings.proxy_udp != settings.proxy_udp
            || cfg.settings.bypass_lan != settings.bypass_lan;
        cfg.settings = settings;
        let snapshot = cfg.clone();
        drop(cfg);
        self.persist(&snapshot)?;
        if hook_changed {
            self.push_updates_to_all();
        }
        Ok(())
    }

    /// Rebuild the hook config for every active session with the current
    /// settings/profile and send an `Update` message.
    fn push_updates_to_all(&self) {
        let cfg = self
            .config
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let targets: Vec<(Arc<Session>, Option<Arc<ConnectedPipe>>)> = self
            .sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .map(|s| {
                (
                    s.clone(),
                    s.pipe.lock().unwrap_or_else(|e| e.into_inner()).clone(),
                )
            })
            .collect();
        for (session, pipe) in targets {
            let Some(pipe) = pipe else { continue };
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
                        self.push_log(
                            LogLevel::Warn,
                            EventCategory::System,
                            Some(info.pid),
                            Some(&info.process_name),
                            format!("推送配置更新失败: {err}"),
                        );
                    }
                }
                Err(err) => {
                    self.push_log(
                        LogLevel::Warn,
                        EventCategory::System,
                        Some(info.pid),
                        Some(&info.process_name),
                        format!("重建 hook 配置失败: {err}"),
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
        let targets: Vec<(Arc<Session>, Option<Arc<ConnectedPipe>>)> = self
            .sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .filter(|s| s.info.lock().unwrap_or_else(|e| e.into_inner()).profile_id == profile_id)
            .map(|s| {
                (
                    s.clone(),
                    s.pipe.lock().unwrap_or_else(|e| e.into_inner()).clone(),
                )
            })
            .collect();
        let mut hook_cfg = match build_hook_config(profile, &cfg.settings) {
            Ok(cfg) => cfg,
            Err(err) => {
                self.push_log(
                    LogLevel::Warn,
                    EventCategory::System,
                    None,
                    None,
                    format!("重建 hook 配置失败: {err}"),
                );
                return;
            }
        };
        for (session, pipe) in targets {
            session
                .info
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .profile_name = profile.name.clone();
            let Some(pipe) = pipe else { continue };
            let _ = pipe.write_message(&InjectorMessage::Update {
                config: hook_cfg.clone(),
            });
            hook_cfg.proxy_label = profile.host_port();
        }
    }

    fn inject_internal(
        self: &Arc<Self>,
        pid: u32,
        profile_id: &str,
        auto: bool,
    ) -> Result<(), EngineError> {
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

        if let Some(existing) = self
            .sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&pid)
            .cloned()
        {
            if existing.state().is_live() {
                return Err(EngineError::AlreadyInjected(pid));
            }
            self.remove_session(pid, &existing);
        }

        let cmd_server =
            PipeServer::for_commands(pid).map_err(|err| EngineError::Pipe(err.to_string()))?;
        let evt_server =
            PipeServer::for_events(pid).map_err(|err| EngineError::Pipe(err.to_string()))?;
        let override_path = match info.arch {
            Arch::X64 => self.options.hook_dll_x64.as_ref(),
            Arch::X86 => self.options.hook_dll_x86.as_ref(),
        };
        let dll_path = match override_path {
            Some(path) => {
                if !path.is_file() {
                    return Err(InjectError::DllNotFound(path.display().to_string()).into());
                }
                path.clone()
            }
            None => hook_dll_path(info.arch)?,
        };

        let injection = match inject::inject_dll_with_helper(
            pid,
            &dll_path,
            self.options.wow64_helper.as_deref(),
        ) {
            Ok(injection) => injection,
            Err(err) => {
                let level = if auto {
                    LogLevel::Warn
                } else {
                    LogLevel::Error
                };
                self.push_log(
                    level,
                    EventCategory::Lifecycle,
                    Some(pid),
                    Some(&info.name),
                    format!("注入失败: {err}"),
                );
                return Err(err.into());
            }
        };

        let session = Arc::new(Session {
            info: Mutex::new(SessionInfo {
                pid,
                process_name: info.name.clone(),
                profile_id: profile.id.clone(),
                profile_name: profile.name.clone(),
                state: SessionState::Connecting,
                started_at_ms: now_unix_ms(),
            }),
            pipe: Mutex::new(None),
            stop_requested: AtomicBool::new(false),
            arch: info.arch,
            dll_name: injection.dll_name.clone(),
        });
        self.sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(pid, session.clone());

        let prefix = if auto { "自动注入" } else { "已注入" };
        self.push_log(
            LogLevel::Info,
            EventCategory::Lifecycle,
            Some(pid),
            Some(&info.name),
            format!(
                "{prefix} hook ({}) → 「{}」 {}",
                info.arch.label(),
                profile.name,
                profile.host_port()
            ),
        );

        let inner = Arc::clone(self);
        let thread_session = session.clone();
        let process_name = info.name.clone();
        let spawn_result = thread::Builder::new()
            .name(format!("pproxy-session-{pid}"))
            .spawn(move || {
                inner.run_session(
                    pid,
                    thread_session,
                    cmd_server,
                    evt_server,
                    hook_cfg,
                    process_name,
                );
            });
        if let Err(err) = spawn_result {
            self.remove_session(pid, &session);
            let _ = inject::eject_dll_with_helper(
                pid,
                info.arch,
                &injection.dll_name,
                self.options.wow64_helper.as_deref(),
            );
            return Err(EngineError::Pipe(format!("无法创建会话线程: {err}")));
        }

        // Persist the binding so the same executable auto-injects next time.
        {
            let mut cfg_guard = self.config.lock().unwrap_or_else(|e| e.into_inner());
            let auto_flag = cfg_guard
                .rule_for(&info.name)
                .map(|r| r.auto_inject)
                .unwrap_or(cfg_guard.settings.auto_inject);
            let _ = cfg_guard.upsert_rule(&info.name, profile_id, auto_flag);
            let snapshot = cfg_guard.clone();
            drop(cfg_guard);
            if let Err(err) = self.store.save(&snapshot) {
                self.push_log(
                    LogLevel::Warn,
                    EventCategory::System,
                    None,
                    None,
                    format!("保存规则失败: {err}"),
                );
            }
        }
        Ok(())
    }

    fn remove_session(&self, pid: u32, session: &Arc<Session>) {
        let mut map = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(current) = map.get(&pid)
            && Arc::ptr_eq(current, session)
        {
            map.remove(&pid);
        }
    }

    fn run_session(
        self: Arc<Self>,
        pid: u32,
        session: Arc<Session>,
        mut cmd_server: PipeServer,
        mut evt_server: PipeServer,
        hook_cfg: HookConfig,
        process_name: String,
    ) {
        let timeout = self.options.handshake_timeout;
        let fail_connect = |err: String| {
            self.remove_session(pid, &session);
            if session.stop_requested.load(Ordering::SeqCst) {
                self.push_log(
                    LogLevel::Info,
                    EventCategory::Lifecycle,
                    Some(pid),
                    Some(&process_name),
                    "已取消注入（hook 未连接）",
                );
            } else {
                session.set_state(SessionState::Failed(err.clone()));
                self.push_log(
                    LogLevel::Error,
                    EventCategory::Lifecycle,
                    Some(pid),
                    Some(&process_name),
                    format!("hook 未能在目标进程中启动: {err}"),
                );
                if process::is_process_alive(pid) {
                    let _ = inject::eject_dll_with_helper(
                        pid,
                        session.arch,
                        &session.dll_name,
                        self.options.wow64_helper.as_deref(),
                    );
                }
            }
        };
        // The hook opens the command pipe first, then the event pipe.
        let cmd_pipe = match cmd_server.wait_for_client(timeout) {
            Ok(pipe) => Arc::new(pipe),
            Err(err) => {
                fail_connect(err.to_string());
                return;
            }
        };
        let evt_pipe = match evt_server.wait_for_client(timeout) {
            Ok(pipe) => Arc::new(pipe),
            Err(err) => {
                fail_connect(err.to_string());
                return;
            }
        };
        *session.pipe.lock().unwrap_or_else(|e| e.into_inner()) = Some(cmd_pipe.clone());
        if let Err(err) = cmd_pipe.write_message(&InjectorMessage::Init { config: hook_cfg }) {
            self.push_log(
                LogLevel::Error,
                EventCategory::Lifecycle,
                Some(pid),
                Some(&process_name),
                format!("发送初始化配置失败: {err}"),
            );
            self.remove_session(pid, &session);
            if process::is_process_alive(pid) {
                let _ = inject::eject_dll_with_helper(
                    pid,
                    session.arch,
                    &session.dll_name,
                    self.options.wow64_helper.as_deref(),
                );
            }
            return;
        }

        let mut stop_deadline: Option<Instant> = None;
        loop {
            match evt_pipe.read_message_timeout(SESSION_POLL_INTERVAL) {
                Ok(ReadOutcome::Message(HookMessage::Hello { arch, version, .. })) => {
                    if session.state() == SessionState::Connecting {
                        session.set_state(SessionState::Active);
                    }
                    self.push_log(
                        LogLevel::Info,
                        EventCategory::Lifecycle,
                        Some(pid),
                        Some(&process_name),
                        format!("hook 已就绪 ({arch}, v{version})"),
                    );
                }
                Ok(ReadOutcome::Message(HookMessage::Event {
                    level,
                    category,
                    message,
                })) => {
                    self.push_log(level, category, Some(pid), Some(&process_name), message);
                }
                Ok(ReadOutcome::Timeout) => {
                    if session.stop_requested.load(Ordering::SeqCst) {
                        let deadline = *stop_deadline
                            .get_or_insert_with(|| Instant::now() + Duration::from_secs(2));
                        if Instant::now() >= deadline {
                            break;
                        }
                    } else if !process::is_process_alive(pid) {
                        self.push_log(
                            LogLevel::Info,
                            EventCategory::Lifecycle,
                            Some(pid),
                            Some(&process_name),
                            "进程已退出，代理会话结束",
                        );
                        break;
                    }
                }
                Ok(ReadOutcome::Eof) => {
                    if !session.stop_requested.load(Ordering::SeqCst) {
                        let alive = process::is_process_alive(pid);
                        self.push_log(
                            LogLevel::Warn,
                            EventCategory::Lifecycle,
                            Some(pid),
                            Some(&process_name),
                            if alive {
                                "hook 连接意外关闭"
                            } else {
                                "进程已退出，代理会话结束"
                            },
                        );
                    }
                    break;
                }
                Err(err) => {
                    self.push_log(
                        LogLevel::Warn,
                        EventCategory::Lifecycle,
                        Some(pid),
                        Some(&process_name),
                        format!("IPC 读取错误: {err}"),
                    );
                    break;
                }
            }
        }

        self.remove_session(pid, &session);
        let stopped_by_user = session.stop_requested.load(Ordering::SeqCst);
        let alive = process::is_process_alive(pid);
        if alive && process::module_base(pid, &session.dll_name).is_some() {
            // Give the hook's self-unload a moment, then force ejection.
            let deadline = Instant::now() + Duration::from_millis(800);
            while Instant::now() < deadline
                && process::module_base(pid, &session.dll_name).is_some()
            {
                thread::sleep(Duration::from_millis(20));
            }
            if process::module_base(pid, &session.dll_name).is_some() {
                let _ = inject::eject_dll_with_helper(
                    pid,
                    session.arch,
                    &session.dll_name,
                    self.options.wow64_helper.as_deref(),
                );
            }
        }
        if stopped_by_user {
            self.push_log(
                LogLevel::Info,
                EventCategory::Lifecycle,
                Some(pid),
                Some(&process_name),
                "已停止代理并卸载 hook",
            );
        }
    }

    fn stop_process(&self, pid: u32) -> Result<(), EngineError> {
        let session = self
            .sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&pid)
            .cloned()
            .ok_or(EngineError::NotInjected(pid))?;
        session.stop_requested.store(true, Ordering::SeqCst);
        let pipe = session
            .pipe
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(pipe) = pipe {
            let _ = pipe.write_message(&InjectorMessage::Shutdown);
        }
        let deadline = Instant::now() + STOP_GRACE;
        while self
            .sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains_key(&pid)
        {
            if Instant::now() >= deadline {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        if self
            .sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains_key(&pid)
        {
            let info = session
                .info
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            if process::is_process_alive(pid) {
                let _ = inject::eject_dll_with_helper(
                    pid,
                    session.arch,
                    &session.dll_name,
                    self.options.wow64_helper.as_deref(),
                );
            }
            self.remove_session(pid, &session);
            self.push_log(
                LogLevel::Warn,
                EventCategory::Lifecycle,
                Some(pid),
                Some(&info.process_name),
                "停止超时，已强制卸载 hook DLL",
            );
        }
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
        let live_sessions: HashSet<u32> = self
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
                if live_sessions.contains(&proc_info.pid) {
                    continue;
                }
                if self.in_backoff(proc_info.pid, &rule.profile_id) {
                    continue;
                }
                if let Err(err) = self.inject_internal(proc_info.pid, &rule.profile_id, true) {
                    self.auto_attempts
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .insert(proc_info.pid, (rule.profile_id.clone(), Instant::now()));
                    let _ = err; // already logged by inject_internal
                }
            }
        }
    }

    fn in_backoff(&self, pid: u32, profile_id: &str) -> bool {
        let attempts = self.auto_attempts.lock().unwrap_or_else(|e| e.into_inner());
        match attempts.get(&pid) {
            Some((id, when)) => id == profile_id && when.elapsed() < AUTO_RETRY_BACKOFF,
            None => false,
        }
    }

    fn prune_auto_attempts(&self) {
        let mut attempts = self.auto_attempts.lock().unwrap_or_else(|e| e.into_inner());
        attempts.retain(|pid, (_, when)| {
            when.elapsed() < AUTO_RETRY_BACKOFF || process::is_process_alive(*pid)
        });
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
