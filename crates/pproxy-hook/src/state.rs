//! Process-wide hook state: runtime configuration, fake-IP pool, event
//! channel and the thread-local reentrancy guard.
//!
//! The DLL stays resident for the lifetime of the target process. Proxying is
//! toggled by sending `Init`/`Update` (enable) or `Disable` (pause) over the
//! command pipe; hooks are installed once at load and never uninstalled.

use std::cell::Cell;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::mpsc::SyncSender;
use std::sync::{Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant};

use pproxy_core::fakeip::FakeIpPool;
use pproxy_core::i18n::t;
use pproxy_core::ipc::{EventCategory, HookConfig, HookMessage, LogLevel};
use pproxy_core::{Language, ProxyFailurePolicy, ProxyProtocol};

#[derive(Debug, Clone)]
pub struct RuntimeConfig {
    pub protocol: ProxyProtocol,
    pub proxy_addr: SocketAddr,
    pub proxy_label: String,
    pub username: String,
    pub password: String,
    pub remote_dns: bool,
    pub proxy_udp: bool,
    pub bypass_lan: bool,
    pub proxy_failure: ProxyFailurePolicy,
}

impl RuntimeConfig {
    pub fn has_credentials(&self) -> bool {
        !self.username.is_empty() || !self.password.is_empty()
    }
}

impl From<HookConfig> for RuntimeConfig {
    fn from(cfg: HookConfig) -> Self {
        Self {
            protocol: cfg.protocol,
            proxy_addr: cfg.proxy_addr,
            proxy_label: cfg.proxy_label,
            username: cfg.username,
            password: cfg.password,
            remote_dns: cfg.remote_dns,
            proxy_udp: cfg.proxy_udp,
            bypass_lan: cfg.bypass_lan,
            proxy_failure: cfg.proxy_failure,
        }
    }
}

pub struct HookState {
    config: RwLock<Option<RuntimeConfig>>,
    enabled: AtomicBool,
    hooks_ready: AtomicBool,
    /// Tracks FIONBIO per socket so connect can restore non-blocking mode.
    pub nbio: Mutex<HashMap<usize, bool>>,
    language: AtomicU8,
    events: OnceLock<SyncSender<HookMessage>>,
}

impl HookState {
    fn new() -> Self {
        Self {
            config: RwLock::new(None),
            enabled: AtomicBool::new(false),
            hooks_ready: AtomicBool::new(false),
            nbio: Mutex::new(HashMap::new()),
            language: AtomicU8::new(0),
            events: OnceLock::new(),
        }
    }

    pub fn language(&self) -> Language {
        if self.language.load(Ordering::SeqCst) == 1 {
            Language::En
        } else {
            Language::ZhCn
        }
    }

    pub fn set_language(&self, language: Language) {
        self.language.store(
            match language {
                Language::ZhCn => 0,
                Language::En => 1,
            },
            Ordering::SeqCst,
        );
    }

    /// Current active configuration, or `None` while disabled.
    pub fn config(&self) -> Option<RuntimeConfig> {
        if !self.enabled.load(Ordering::SeqCst) {
            return None;
        }
        self.config
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::SeqCst)
    }

    pub fn mark_hooks_ready(&self) {
        self.hooks_ready.store(true, Ordering::SeqCst);
    }

    /// Enable (or update) proxying. Returns false if hooks failed to install.
    pub fn enable(&self, cfg: HookConfig) -> bool {
        if !self.hooks_ready.load(Ordering::SeqCst) {
            return false;
        }
        self.set_language(cfg.language);
        let runtime: RuntimeConfig = cfg.into();
        *self.config.write().unwrap_or_else(|e| e.into_inner()) = Some(runtime);
        self.enabled.store(true, Ordering::SeqCst);
        reset_proxy_health();
        true
    }

    /// Pause proxying: every detour falls back to the original WinSock call.
    pub fn disable(&self) {
        self.enabled.store(false, Ordering::SeqCst);
        *self.config.write().unwrap_or_else(|e| e.into_inner()) = None;
        reset_proxy_health();
    }

    pub fn init_event_sender(&self, tx: SyncSender<HookMessage>) -> bool {
        self.events.set(tx).is_ok()
    }

    pub fn send_message(&self, msg: HookMessage) -> bool {
        match self.events.get() {
            Some(tx) => tx.try_send(msg).is_ok(),
            None => false,
        }
    }
}

static STATE: OnceLock<HookState> = OnceLock::new();

pub fn init_state() -> &'static HookState {
    STATE.get_or_init(HookState::new)
}

pub fn state() -> Option<&'static HookState> {
    STATE.get()
}

/// How long to avoid re-attempting a failed proxy before probing it again on
/// the next application connection.
pub const PROXY_FAILURE_COOLDOWN: Duration = Duration::from_secs(5);

/// Decision made before touching the application's socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyAttemptMode {
    TryProxy,
    SkipToDirect,
    SkipToBlock,
}

static PROXY_LAST_FAILURE: Mutex<Option<Instant>> = Mutex::new(None);

/// Decide whether to try the proxy now or apply the failure policy based on
/// the cooldown window.
pub fn proxy_attempt_mode(policy: ProxyFailurePolicy) -> ProxyAttemptMode {
    let guard = PROXY_LAST_FAILURE.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(at) = *guard
        && at.elapsed() < PROXY_FAILURE_COOLDOWN
    {
        return match policy {
            ProxyFailurePolicy::Block => ProxyAttemptMode::SkipToBlock,
            ProxyFailurePolicy::Direct => ProxyAttemptMode::SkipToDirect,
        };
    }
    ProxyAttemptMode::TryProxy
}

/// Record that the proxy was unreachable (connect error / handshake timeout).
/// Returns true when a new failure window started (for throttled logging).
pub fn record_proxy_failure() -> bool {
    let mut guard = PROXY_LAST_FAILURE.lock().unwrap_or_else(|e| e.into_inner());
    let first = match *guard {
        None => true,
        Some(at) => at.elapsed() >= PROXY_FAILURE_COOLDOWN,
    };
    *guard = Some(Instant::now());
    first
}

/// Record a successful proxy connection. Returns true if this is a recovery.
pub fn record_proxy_success() -> bool {
    let mut guard = PROXY_LAST_FAILURE.lock().unwrap_or_else(|e| e.into_inner());
    guard.take().is_some()
}

pub fn reset_proxy_health() {
    *PROXY_LAST_FAILURE.lock().unwrap_or_else(|e| e.into_inner()) = None;
}

static POOL: OnceLock<FakeIpPool> = OnceLock::new();

/// Global fake-IP pool (198.18.0.0/15). Kept alive across config updates so
/// existing name mappings stay valid.
pub fn pool() -> &'static FakeIpPool {
    POOL.get_or_init(|| FakeIpPool::new(16384))
}

/// Current configuration, or `None` when disabled / not yet enabled.
pub fn current_config() -> Option<RuntimeConfig> {
    state()?.config()
}

/// Current UI/log language (updated when a configuration is applied).
pub fn language() -> Language {
    state().map(|st| st.language()).unwrap_or(Language::ZhCn)
}

/// Localized message helper for hook log events.
pub fn tr(zh: &'static str, en: &'static str) -> &'static str {
    t(language(), zh, en)
}

/// Localized formatted message helper.
pub fn tr_format(zh: impl FnOnce() -> String, en: impl FnOnce() -> String) -> String {
    match language() {
        Language::ZhCn => zh(),
        Language::En => en(),
    }
}

/// Push a message to the event pipe writer thread. Non-blocking: logs are
/// dropped when no PProxy client is draining the queue.
pub fn send_message(msg: HookMessage) -> bool {
    state().map(|st| st.send_message(msg)).unwrap_or(false)
}

/// Send a log event to PProxy. Non-blocking and silently ignored when no
/// client is connected (fail-open).
pub fn log_event(level: LogLevel, category: EventCategory, message: impl Into<String>) {
    let _ = send_message(HookMessage::Event {
        level,
        category,
        message: message.into(),
    });
}

thread_local! {
    static IN_HOOK: Cell<bool> = const { Cell::new(false) };
}

/// True while the current thread is executing internal hook logic; every
/// detour immediately forwards to the original function in that case.
pub fn in_hook() -> bool {
    IN_HOOK.with(|c| c.get())
}

/// RAII guard marking the current thread as "inside hook internals".
/// Supports nesting.
pub struct HookGuard(bool);

impl HookGuard {
    pub fn enter() -> Self {
        let prev = IN_HOOK.with(|c| c.replace(true));
        Self(prev)
    }
}

impl Drop for HookGuard {
    fn drop(&mut self) {
        IN_HOOK.with(|c| c.set(self.0));
    }
}

/// Quick check used at the top of every detour: should we bypass?
pub fn passthrough() -> bool {
    in_hook() || state().map(|s| !s.is_enabled()).unwrap_or(true)
}
