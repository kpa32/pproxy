//! Process-wide hook state: runtime configuration, fake-IP pool, log pipe
//! writer and the thread-local reentrancy guard.

use std::cell::Cell;
use std::collections::HashMap;
use std::fs::File;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock, RwLock};

use pproxy_core::ProxyProtocol;
use pproxy_core::fakeip::FakeIpPool;
use pproxy_core::ipc::{EventCategory, HookConfig, HookMessage, LogLevel, write_frame};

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
        }
    }
}

pub struct HookState {
    config: RwLock<Option<RuntimeConfig>>,
    log_writer: Mutex<Option<File>>,
    /// Tracks FIONBIO per socket so connect can restore non-blocking mode.
    pub nbio: Mutex<HashMap<usize, bool>>,
    stopping: AtomicBool,
}

impl HookState {
    fn new() -> Self {
        Self {
            config: RwLock::new(None),
            log_writer: Mutex::new(None),
            nbio: Mutex::new(HashMap::new()),
            stopping: AtomicBool::new(false),
        }
    }

    pub fn config(&self) -> Option<RuntimeConfig> {
        self.config
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn set_config(&self, cfg: HookConfig) {
        *self.config.write().unwrap_or_else(|e| e.into_inner()) = Some(cfg.into());
    }

    pub fn set_log_writer(&self, file: File) {
        *self.log_writer.lock().unwrap_or_else(|e| e.into_inner()) = Some(file);
    }

    /// Send an arbitrary message to the injector (used for `Hello`).
    pub fn send_message(&self, msg: &HookMessage) -> bool {
        let mut guard = self.log_writer.lock().unwrap_or_else(|e| e.into_inner());
        match guard.as_mut() {
            Some(file) => write_frame(file, msg).is_ok(),
            None => false,
        }
    }

    pub fn clear_log_writer(&self) {
        *self.log_writer.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }

    pub fn is_stopping(&self) -> bool {
        self.stopping.load(Ordering::SeqCst)
    }

    pub fn begin_stop(&self) {
        self.stopping.store(true, Ordering::SeqCst);
    }
}

static STATE: OnceLock<HookState> = OnceLock::new();

pub fn init_state() -> &'static HookState {
    STATE.get_or_init(HookState::new)
}

pub fn state() -> Option<&'static HookState> {
    STATE.get()
}

static POOL: OnceLock<FakeIpPool> = OnceLock::new();

/// Global fake-IP pool (198.18.0.0/15). Kept alive across config updates so
/// existing name mappings stay valid.
pub fn pool() -> &'static FakeIpPool {
    POOL.get_or_init(|| FakeIpPool::new(16384))
}

/// Current configuration, or `None` before the handshake or while stopping.
pub fn current_config() -> Option<RuntimeConfig> {
    let st = state()?;
    if st.is_stopping() {
        return None;
    }
    st.config()
}

/// Send a log event to the injector over the IPC pipe. Silently ignored when
/// no pipe is connected (fail-open) or while shutting down.
pub fn log_event(level: LogLevel, category: EventCategory, message: impl Into<String>) {
    let Some(st) = state() else { return };
    if st.is_stopping() {
        return;
    }
    let message = message.into();
    let mut guard = st.log_writer.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(file) = guard.as_mut() {
        let _ = write_frame(
            file,
            &HookMessage::Event {
                level,
                category,
                message,
            },
        );
    }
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
    in_hook() || state().map(|s| s.is_stopping()).unwrap_or(true)
}
