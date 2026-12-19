//! Root application view: state, background polling, actions and layout.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use gpui_kit::assets::IconName;
use gpui_kit::component::Sizable as _;
use gpui_kit::component::TitleBar;
use gpui_kit::component::WindowExt as _;
use gpui_kit::component::input::{InputEvent, InputState};
use gpui_kit::component::notification::Notification;
use gpui_kit::component::{Icon, h_flex, v_flex};
use gpui_kit::prelude::*;
use gpui_kit::*;
use pproxy_core::{
    Cidr, CidrParseError, Config, ConnectionRoute, Language, LogLevel, ProxyProfile, ProxyProtocol,
    Settings, ThemePreference, default_bypass_cidrs_strings,
};
use pproxy_injector::process::Arch;
use pproxy_injector::{
    ConnectionInfo, ConnectionSnapshot, Engine, LogEntry, ProcessInfo, RuleApplyOutcome,
    SessionInfo,
};

use crate::connection_view::filter_connections;
use crate::i18n::{t, tf};
use crate::process_view::{ProcessGroup, build_groups, group_key};
use crate::theme::{Palette, apply_theme, with_alpha};
use crate::tray::TrayHandle;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum NavPage {
    Processes,
    Connections,
    Rules,
    Proxies,
    Logs,
    Settings,
}

impl NavPage {
    pub const ALL: [NavPage; 6] = [
        NavPage::Processes,
        NavPage::Connections,
        NavPage::Rules,
        NavPage::Proxies,
        NavPage::Logs,
        NavPage::Settings,
    ];

    pub fn label(self, lang: Language) -> &'static str {
        match self {
            Self::Processes => t(lang, "进程", "Processes"),
            Self::Connections => t(lang, "连接", "Connections"),
            Self::Rules => t(lang, "规则", "Rules"),
            Self::Proxies => t(lang, "出口", "Proxies"),
            Self::Logs => t(lang, "日志", "Logs"),
            Self::Settings => t(lang, "设置", "Settings"),
        }
    }

    pub fn icon(self) -> IconName {
        match self {
            Self::Processes => IconName::Cpu,
            Self::Connections => IconName::Activity,
            Self::Rules => IconName::ListChecks,
            Self::Proxies => IconName::Globe,
            Self::Logs => IconName::FileText,
            Self::Settings => IconName::Settings,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum BypassInputError {
    Empty,
    InvalidAddress,
    InvalidPrefix,
    Duplicate,
    Limit,
}

#[derive(Clone)]
pub enum ProbeState {
    Testing,
    Ok { latency_ms: u64, probe: String },
    Err(String),
}

pub struct ProfileForm {
    pub editing_id: Option<String>,
    pub name: Entity<InputState>,
    pub host: Entity<InputState>,
    pub port: Entity<InputState>,
    pub username: Entity<InputState>,
    pub password: Entity<InputState>,
    pub protocol: ProxyProtocol,
    pub error: Option<String>,
}

pub struct ProfilePicker {
    pub process_name: String,
}

/// Add-rule modal state. Rules can be created for executables that are not
/// currently running and are matched by executable name when they launch.
pub struct RuleForm {
    pub process_name: Entity<InputState>,
    pub profile_id: Option<String>,
    pub auto_inject: bool,
    pub error: Option<String>,
}

/// Number of newest entries retained by the desktop UI. Matches the engine
/// ring capacity so the UI can show every entry the engine still has.
pub const LOG_UI_CAPACITY: usize = pproxy_injector::LOG_CAPACITY;

/// UI log model. Entries and the filtered view are chronological (oldest
/// first) deques of shared entries; rendering indexes from the end so newest
/// rows come first. Keeping both deques avoids cloning/filtering on each frame
/// and makes push/pop O(1) even at tens of thousands of entries.
pub struct LogsState {
    pub level: Option<LogLevel>,
    pub entries: VecDeque<Arc<LogEntry>>,
    pub filtered: VecDeque<Arc<LogEntry>>,
    pub last_id: u64,
    pub paused: bool,
}

impl LogsState {
    pub fn new(initial: Vec<LogEntry>) -> Self {
        let mut state = Self {
            level: None,
            entries: VecDeque::new(),
            filtered: VecDeque::new(),
            last_id: 0,
            paused: false,
        };
        state.push_batch(initial);
        state
    }

    fn matches(level: Option<LogLevel>, entry: &LogEntry) -> bool {
        level.map(|l| l == entry.level).unwrap_or(true)
    }

    /// Append a batch of new entries, keeping both deques bounded.
    pub fn push_batch(&mut self, batch: impl IntoIterator<Item = LogEntry>) {
        for entry in batch {
            if entry.id > self.last_id {
                self.last_id = entry.id;
            }
            let entry = Arc::new(entry);
            if Self::matches(self.level, &entry) {
                self.filtered.push_back(entry.clone());
            }
            self.entries.push_back(entry);
            while self.entries.len() > LOG_UI_CAPACITY {
                if let Some(old) = self.entries.pop_front()
                    && Self::matches(self.level, &old)
                {
                    self.filtered.pop_front();
                }
            }
        }
    }

    pub fn set_level(&mut self, level: Option<LogLevel>) {
        self.level = level;
        self.filtered.clear();
        for entry in &self.entries {
            if Self::matches(self.level, entry) {
                self.filtered.push_back(entry.clone());
            }
        }
    }

    /// Entry for row `index` where row 0 is the newest entry.
    pub fn visible_entry(&self, index: usize) -> Option<&LogEntry> {
        let len = self.filtered.len();
        if index >= len {
            return None;
        }
        self.filtered.get(len - 1 - index).map(|e| e.as_ref())
    }

    pub fn filtered_len(&self) -> usize {
        self.filtered.len()
    }

    pub fn total_len(&self) -> usize {
        self.entries.len()
    }
}

pub struct PProxyApp {
    pub engine: Arc<Engine>,
    pub nav: NavPage,
    pub config: Config,
    pub processes: Vec<ProcessInfo>,
    /// Cached result of filtering/grouping `processes` by search text and the
    /// proxied-only toggle, rebuilt lazily when its inputs change.
    pub filtered_groups: Vec<ProcessGroup>,
    pub process_view_dirty: bool,
    pub process_scroll: UniformListScrollHandle,
    pub log_scroll: UniformListScrollHandle,
    /// Executable-name key of the group whose instance list is open.
    pub process_group_modal: Option<String>,
    pub sessions: Vec<SessionInfo>,
    /// Latest injection error per PID (e.g. sandboxed browser processes).
    pub injection_failures: HashMap<u32, String>,
    pub injecting: HashSet<u32>,
    /// PIDs with an unload request currently running on a background task.
    pub unloading: HashSet<u32>,
    pub process_search: Entity<InputState>,
    pub filter_proxied: bool,
    pub logs: LogsState,
    /// Latest engine connection snapshot and its revision counter.
    pub connections: ConnectionSnapshot,
    pub connections_rev: u64,
    pub filtered_connections: Vec<ConnectionInfo>,
    pub connections_view_dirty: bool,
    pub connections_scroll: UniformListScrollHandle,
    pub connection_search: Entity<InputState>,
    pub connection_route_filter: Option<ConnectionRoute>,
    pub connection_active_only: bool,
    pub connection_rate_up: f64,
    pub connection_rate_down: f64,
    pub connection_last_sample: Instant,
    /// Editable direct-CIDR list input on the Settings page.
    pub bypass_input: Entity<InputState>,
    pub bypass_error: Option<BypassInputError>,
    pub probe_states: HashMap<String, ProbeState>,
    pub profile_form: Option<ProfileForm>,
    pub rule_form: Option<RuleForm>,
    pub pending_delete: Option<String>,
    pub picker: Option<ProfilePicker>,
    pub tray: Option<Arc<TrayHandle>>,
    pub icon_cache: HashMap<String, Arc<Image>>,
    pub icon_pending: HashSet<String>,
    pub icon_failed: HashSet<String>,
    pub _subscriptions: Vec<Subscription>,
}

impl PProxyApp {
    pub fn lang(&self) -> Language {
        self.config.settings.language
    }

    pub fn new(engine: Arc<Engine>, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let config = engine.config();
        apply_theme(config.settings.theme, Some(window), cx);
        crate::window_chrome::apply_rounded_corners(window);
        // The engine's watcher scans processes in the background immediately;
        // read its current snapshot without blocking window creation on a
        // synchronous Toolhelp scan.
        let processes = engine.processes();
        let sessions = engine.sessions();
        let injection_failures = engine.injection_failures();
        let initial = engine.logs_since(0);
        let logs = LogsState::new(initial);
        let connections_rev = engine.connections_revision();
        let connections = engine.connections_snapshot();
        let lang = config.settings.language;

        let process_search = cx.new(|cx| {
            InputState::new(window, cx).placeholder(t(
                lang,
                "搜索进程名、PID 或路径",
                "Search name, PID or path",
            ))
        });
        let connection_search = cx.new(|cx| {
            InputState::new(window, cx).placeholder(t(
                lang,
                "搜索进程、PID、目标或出口",
                "Search process, PID, target or egress",
            ))
        });
        let bypass_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder(t(
                lang,
                "例如 192.168.1.0/24 或 10.8.0.5",
                "e.g. 192.168.1.0/24 or 10.8.0.5",
            ))
        });
        let mut subscriptions = Vec::new();
        subscriptions.push(cx.subscribe(
            &process_search,
            |this, _input, event: &InputEvent, cx| {
                if matches!(event, InputEvent::Change) {
                    this.process_view_dirty = true;
                    this.process_scroll.scroll_to_item(0, ScrollStrategy::Top);
                    cx.notify();
                }
            },
        ));
        subscriptions.push(cx.subscribe(
            &connection_search,
            |this, _input, event: &InputEvent, cx| {
                if matches!(event, InputEvent::Change) {
                    this.connections_view_dirty = true;
                    this.connections_scroll
                        .scroll_to_item(0, ScrollStrategy::Top);
                    cx.notify();
                }
            },
        ));
        subscriptions.push(
            cx.subscribe(&bypass_input, |this, _input, event: &InputEvent, cx| {
                if matches!(event, InputEvent::Change) && this.bypass_error.is_some() {
                    this.bypass_error = None;
                    cx.notify();
                }
            }),
        );
        subscriptions.push(cx.observe_window_appearance(window, |this, window, cx| {
            if this.config.settings.theme == ThemePreference::System {
                apply_theme(ThemePreference::System, Some(window), cx);
                cx.notify();
            }
        }));

        cx.spawn(async move |this, cx| {
            // Poll quickly while the first process snapshot is being filled in,
            // then settle into a low-frequency refresh.
            let mut delay_ms = 40;
            loop {
                cx.background_executor()
                    .timer(Duration::from_millis(delay_ms))
                    .await;
                match this.update(cx, |app, cx| {
                    app.tick(cx);
                    if app.processes.is_empty() { 80 } else { 350 }
                }) {
                    Ok(next) => delay_ms = next,
                    Err(_) => break,
                }
            }
        })
        .detach();

        // System tray: closing the window hides it to the tray; the tray menu
        // can restore or quit the application.
        let tray = TrayHandle::start(lang);
        if let Some(tray_handle) = &tray {
            let tray_for_close = tray_handle.clone();
            window.on_window_should_close(cx, move |_window, _cx| {
                // Hide silently to the tray; no balloon / system prompt.
                !tray_for_close.hide_main_window()
            });
            let show_flag = tray_handle.show_flag();
            let quit_flag = tray_handle.quit_flag();
            let keepalive = tray_handle.clone();
            cx.spawn_in(window, async move |this, cx| {
                let _keepalive = keepalive;
                loop {
                    cx.background_executor()
                        .timer(Duration::from_millis(120))
                        .await;
                    if quit_flag.swap(false, Ordering::SeqCst) {
                        let _ = this.update_in(cx, |app, window, cx| app.quit_app(window, cx));
                        break;
                    }
                    if show_flag.swap(false, Ordering::SeqCst) {
                        let _ = this.update_in(cx, |_app, window, _cx| {
                            window.activate_window();
                        });
                    }
                }
            })
            .detach();
        }

        let mut app = Self {
            engine,
            nav: NavPage::Processes,
            config,
            processes,
            filtered_groups: Vec::new(),
            process_view_dirty: true,
            process_scroll: UniformListScrollHandle::new(),
            log_scroll: UniformListScrollHandle::new(),
            process_group_modal: None,
            sessions,
            injection_failures,
            injecting: HashSet::new(),
            unloading: HashSet::new(),
            process_search,
            filter_proxied: false,
            logs,
            connections,
            connections_rev,
            filtered_connections: Vec::new(),
            connections_view_dirty: true,
            connections_scroll: UniformListScrollHandle::new(),
            connection_search,
            connection_route_filter: None,
            connection_active_only: false,
            connection_rate_up: 0.0,
            connection_rate_down: 0.0,
            connection_last_sample: Instant::now(),
            bypass_input,
            bypass_error: None,
            probe_states: HashMap::new(),
            profile_form: None,
            rule_form: None,
            pending_delete: None,
            picker: None,
            tray,
            icon_cache: HashMap::new(),
            icon_pending: HashSet::new(),
            icon_failed: HashSet::new(),
            _subscriptions: subscriptions,
        };
        app.queue_icons(cx);
        app
    }

    /// Extract process icons on the background executor in small batches and
    /// cache them by executable path (each unique path is extracted once).
    fn queue_icons(&mut self, cx: &mut Context<Self>) {
        const BATCH: usize = 64;
        let mut batch: Vec<(String, String)> = Vec::new();
        for proc_info in &self.processes {
            if batch.len() >= BATCH {
                break;
            }
            let Some(path) = proc_info.path.as_deref() else {
                continue;
            };
            let key = path.to_ascii_lowercase();
            if self.icon_cache.contains_key(&key)
                || self.icon_pending.contains(&key)
                || self.icon_failed.contains(&key)
            {
                continue;
            }
            self.icon_pending.insert(key.clone());
            batch.push((key, path.to_string()));
        }
        if batch.is_empty() {
            return;
        }
        cx.spawn(async move |this, cx| {
            let (ok, failed) = cx
                .background_spawn(async move {
                    let mut ok = Vec::new();
                    let mut failed = Vec::new();
                    for (key, path) in batch {
                        match crate::icons::extract_icon_png(&path) {
                            Some(bytes) => ok.push((key, bytes)),
                            None => failed.push(key),
                        }
                    }
                    (ok, failed)
                })
                .await;
            let _ = this.update(cx, |app, cx| {
                for (key, bytes) in ok {
                    app.icon_pending.remove(&key);
                    app.icon_cache
                        .insert(key, Arc::new(Image::from_bytes(ImageFormat::Png, bytes)));
                }
                for key in failed {
                    app.icon_pending.remove(&key);
                    app.icon_failed.insert(key);
                }
                cx.notify();
                // Keep extracting the next batch immediately instead of
                // waiting for the next polling tick.
                app.queue_icons(cx);
            });
        })
        .detach();
    }

    /// Shut the engine and tray down, then quit the application.
    pub fn quit_app(&mut self, _window: &mut Window, cx: &mut Context<Self>) {
        self.engine.shutdown();
        if let Some(tray) = self.tray.take() {
            tray.shutdown();
        }
        cx.quit();
    }

    pub fn tick(&mut self, cx: &mut Context<Self>) {
        let mut changed = false;
        let processes = self.engine.processes();
        if processes != self.processes {
            self.processes = processes;
            self.process_view_dirty = true;
            changed = true;
            if let Some(key) = self.process_group_modal.as_deref()
                && !self
                    .processes
                    .iter()
                    .any(|proc_info| group_key(proc_info) == key)
            {
                self.process_group_modal = None;
            }
        }
        let sessions = self.engine.sessions();
        if sessions != self.sessions {
            self.sessions = sessions;
            self.process_view_dirty = true;
            changed = true;
        }
        let config = self.engine.config();
        if config != self.config {
            self.config = config;
            self.process_view_dirty = true;
            changed = true;
        }
        let failures = self.engine.injection_failures();
        if failures != self.injection_failures {
            self.injection_failures = failures;
            changed = true;
        }
        if !self.logs.paused {
            let fresh = self.engine.logs_since(self.logs.last_id);
            if !fresh.is_empty() {
                self.logs.push_batch(fresh);
                changed = true;
            }
        }
        let conn_rev = self.engine.connections_revision();
        if conn_rev != self.connections_rev {
            let snapshot = self.engine.connections_snapshot();
            let now = Instant::now();
            let elapsed = now
                .duration_since(self.connection_last_sample)
                .as_secs_f64();
            if elapsed > 0.05 {
                let up_delta = snapshot
                    .total_up_bytes
                    .saturating_sub(self.connections.total_up_bytes);
                let down_delta = snapshot
                    .total_down_bytes
                    .saturating_sub(self.connections.total_down_bytes);
                if up_delta > 0 || down_delta > 0 {
                    self.connection_rate_up = up_delta as f64 / elapsed;
                    self.connection_rate_down = down_delta as f64 / elapsed;
                    self.connection_last_sample = now;
                }
            }
            self.connections = snapshot;
            self.connections_rev = conn_rev;
            self.connections_view_dirty = true;
            changed = true;
        }
        if (self.connection_rate_up > 0.0 || self.connection_rate_down > 0.0)
            && self.connection_last_sample.elapsed() >= Duration::from_secs(2)
        {
            self.connection_rate_up = 0.0;
            self.connection_rate_down = 0.0;
            changed = true;
        }
        if changed {
            cx.notify();
        }
        self.queue_icons(cx);
    }

    pub fn session_for(&self, pid: u32) -> Option<&SessionInfo> {
        self.sessions.iter().find(|s| s.pid == pid)
    }

    /// Recompute the filtered/grouped process list from the current search
    /// text and proxied-only toggle. The result is cached until one of the
    /// inputs changes so rendering never re-filters on every frame.
    pub fn rebuild_process_view(&mut self, cx: &mut Context<Self>) {
        let query = self.process_search.read(cx).value().to_string();
        self.filtered_groups =
            build_groups(&self.processes, &self.sessions, &query, self.filter_proxied);
        self.process_view_dirty = false;
    }

    /// Reset the process list scroll position (used when the filter changes).
    pub fn scroll_process_list_top(&mut self) {
        self.process_scroll.scroll_to_item(0, ScrollStrategy::Top);
    }

    /// Recompute the filtered connection list from the search text, route
    /// filter and active-only toggle. Cached until one of the inputs changes.
    pub fn rebuild_connection_view(&mut self, cx: &mut Context<Self>) {
        let query = self.connection_search.read(cx).value().to_string();
        self.filtered_connections = filter_connections(
            &self.connections.connections,
            &query,
            self.connection_route_filter,
            self.connection_active_only,
        );
        self.connections_view_dirty = false;
    }

    pub fn scroll_connections_top(&mut self) {
        self.connections_scroll
            .scroll_to_item(0, ScrollStrategy::Top);
    }

    pub fn clear_connection_history(&mut self, cx: &mut Context<Self>) {
        self.engine.clear_connection_history();
        self.tick(cx);
        cx.notify();
    }

    /// Validate and append a CIDR to the configurable bypass list.
    pub fn add_bypass_cidr(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let raw = self.bypass_input.read(cx).value().to_string();
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            self.bypass_error = Some(BypassInputError::Empty);
            cx.notify();
            return;
        }
        let cidr = match trimmed.parse::<Cidr>() {
            Ok(cidr) => cidr,
            Err(CidrParseError::InvalidAddress) => {
                self.bypass_error = Some(BypassInputError::InvalidAddress);
                cx.notify();
                return;
            }
            Err(CidrParseError::InvalidPrefix) => {
                self.bypass_error = Some(BypassInputError::InvalidPrefix);
                cx.notify();
                return;
            }
        };
        let normalized = cidr.to_string();
        let duplicate =
            self.config
                .settings
                .bypass_cidrs
                .iter()
                .any(|item| match item.parse::<Cidr>() {
                    Ok(existing) => existing == cidr,
                    Err(_) => item.eq_ignore_ascii_case(&normalized),
                });
        if duplicate {
            self.bypass_error = Some(BypassInputError::Duplicate);
            cx.notify();
            return;
        }
        if self.config.settings.bypass_cidrs.len() >= 256 {
            self.bypass_error = Some(BypassInputError::Limit);
            cx.notify();
            return;
        }
        self.update_settings(window, cx, |settings| {
            settings.bypass_lan = true;
            settings.bypass_cidrs.push(normalized.clone());
        });
        self.bypass_input
            .update(cx, |input, cx| input.set_value("", window, cx));
        self.bypass_error = None;
        cx.notify();
    }

    pub fn remove_bypass_cidr(
        &mut self,
        index: usize,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if index >= self.config.settings.bypass_cidrs.len() {
            return;
        }
        self.update_settings(window, cx, |settings| {
            if index < settings.bypass_cidrs.len() {
                settings.bypass_cidrs.remove(index);
            }
        });
    }

    pub fn reset_bypass_cidrs(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.update_settings(window, cx, |settings| {
            settings.bypass_lan = true;
            settings.bypass_cidrs = default_bypass_cidrs_strings();
        });
        self.bypass_error = None;
        cx.notify();
    }

    pub fn resolve_profile_for(&self, process_name: &str) -> Option<ProxyProfile> {
        self.config
            .rule_for_profile(process_name)
            .cloned()
            .or_else(|| self.config.default_profile().cloned())
    }

    /// Label shown on the egress pill for an executable name.
    pub fn egress_label(&self, process_name: &str, lang: Language) -> String {
        if let Some(profile) = self.config.rule_for_profile(process_name) {
            return profile.name.clone();
        }
        match self.config.default_profile() {
            Some(default) => match lang {
                Language::ZhCn => format!("默认 · {}", default.name),
                Language::En => format!("Default · {}", default.name),
            },
            None => t(lang, "未配置", "None").to_string(),
        }
    }

    /// Current group of processes sharing the given executable-name key.
    pub fn process_group_for(&self, key: &str) -> Option<ProcessGroup> {
        let mut processes: Vec<ProcessInfo> = self
            .processes
            .iter()
            .filter(|proc_info| group_key(proc_info) == key)
            .cloned()
            .collect();
        if processes.is_empty() {
            return None;
        }
        processes.sort_by_key(|proc_info| proc_info.pid);
        ProcessGroup::from_processes(processes)
    }

    /// Run a blocking task on the background executor, then deliver its result
    /// back on the UI thread with a window available.
    pub fn run_blocking<T, F, D>(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
        task: F,
        on_done: D,
    ) where
        T: Send + 'static,
        F: FnOnce() -> T + Send + 'static,
        D: FnOnce(&mut Self, T, &mut Window, &mut Context<Self>) + 'static,
    {
        cx.spawn_in(window, async move |this, cx| {
            let result = cx.background_spawn(async move { task() }).await;
            let _ = this.update_in(cx, |app, window, cx| {
                on_done(app, result, window, cx);
            });
        })
        .detach();
    }

    pub fn inject_process(
        &mut self,
        pid: u32,
        process_name: String,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.injecting.contains(&pid) {
            return;
        }
        let lang = self.lang();
        let Some(profile) = self.resolve_profile_for(&process_name) else {
            window.push_notification(
                Notification::warning(t(
                    lang,
                    "还没有可用的出口，请在「出口」页添加一个代理配置",
                    "No egress available. Add a proxy on the Proxies page first.",
                )),
                cx,
            );
            self.process_group_modal = None;
            self.nav = NavPage::Proxies;
            cx.notify();
            return;
        };
        self.injecting.insert(pid);
        cx.notify();
        let engine = self.engine.clone();
        let profile_id = profile.id.clone();
        let profile_name = profile.name.clone();
        self.run_blocking(
            window,
            cx,
            move || engine.inject_process(pid, &profile_id),
            move |app, result, window, cx| {
                app.injecting.remove(&pid);
                app.tick(cx);
                let lang = app.lang();
                match result {
                    Ok(()) => window.push_notification(
                        Notification::success(tf(
                            lang,
                            || format!("{process_name} 已接入出口「{profile_name}」"),
                            || format!("{process_name} now uses egress \"{profile_name}\""),
                        )),
                        cx,
                    ),
                    Err(_) => {
                        let reason =
                            app.injection_failures
                                .get(&pid)
                                .cloned()
                                .unwrap_or_else(|| {
                                    t(lang, "注入失败，详情见日志", "Injection failed; see Logs")
                                        .to_string()
                                });
                        window.push_notification(
                            Notification::error(tf(
                                lang,
                                || format!("无法注入 {process_name}: {reason}"),
                                || format!("Could not inject {process_name}: {reason}"),
                            )),
                            cx,
                        );
                    }
                }
            },
        );
    }

    pub fn stop_process(
        &mut self,
        pid: u32,
        process_name: String,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.injecting.contains(&pid) {
            return;
        }
        self.injecting.insert(pid);
        cx.notify();
        let engine = self.engine.clone();
        self.run_blocking(
            window,
            cx,
            move || engine.stop_process(pid),
            move |app, result, window, cx| {
                app.injecting.remove(&pid);
                let lang = app.lang();
                match result {
                    Ok(()) => window.push_notification(
                        Notification::success(tf(
                            lang,
                            || format!("已暂停代理 {process_name}"),
                            || format!("Proxy paused for {process_name}"),
                        )),
                        cx,
                    ),
                    Err(err) => window.push_notification(
                        Notification::error(tf(
                            lang,
                            || format!("停止失败: {err}"),
                            || format!("Failed to pause: {err}"),
                        )),
                        cx,
                    ),
                }
                app.tick(cx);
            },
        );
    }

    /// Inject every listed instance of one executable with a single
    /// background task and one summary notification.
    pub fn inject_group(
        &mut self,
        pids: Vec<u32>,
        process_name: String,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let pids: Vec<u32> = pids
            .into_iter()
            .filter(|pid| !self.injecting.contains(pid))
            .collect();
        if pids.is_empty() {
            return;
        }
        let lang = self.lang();
        let Some(profile) = self.resolve_profile_for(&process_name) else {
            window.push_notification(
                Notification::warning(t(
                    lang,
                    "还没有可用的出口，请在「出口」页添加一个代理配置",
                    "No egress available. Add a proxy on the Proxies page first.",
                )),
                cx,
            );
            self.process_group_modal = None;
            self.nav = NavPage::Proxies;
            cx.notify();
            return;
        };
        for pid in &pids {
            self.injecting.insert(*pid);
        }
        cx.notify();
        let engine = self.engine.clone();
        let profile_id = profile.id.clone();
        let profile_name = profile.name.clone();
        let task_pids = pids.clone();
        let cleanup_pids = pids;
        self.run_blocking(
            window,
            cx,
            move || {
                let mut ok = 0usize;
                let mut failed_pids = Vec::new();
                for pid in task_pids {
                    match engine.inject_process(pid, &profile_id) {
                        Ok(()) => ok += 1,
                        Err(_) => failed_pids.push(pid),
                    }
                }
                (ok, failed_pids)
            },
            move |app, (ok, failed_pids), window, cx| {
                for pid in &cleanup_pids {
                    app.injecting.remove(pid);
                }
                app.tick(cx);
                let lang = app.lang();
                if failed_pids.is_empty() {
                    window.push_notification(
                        Notification::success(tf(
                            lang,
                            || {
                                format!(
                                    "{process_name} 的 {ok} 个进程已接入出口「{profile_name}」"
                                )
                            },
                            || {
                                format!(
                                    "{ok} instance(s) of {process_name} now use egress \"{profile_name}\""
                                )
                            },
                        )),
                        cx,
                    );
                } else if ok == 0 {
                    let reason = failed_pids
                        .iter()
                        .find_map(|pid| app.injection_failures.get(pid).cloned())
                        .unwrap_or_else(|| {
                            t(lang, "注入失败，详情见日志", "Injection failed; see Logs")
                                .to_string()
                        });
                    window.push_notification(
                        Notification::error(tf(
                            lang,
                            || format!("无法注入 {process_name}: {reason}"),
                            || format!("Could not inject {process_name}: {reason}"),
                        )),
                        cx,
                    );
                } else {
                    window.push_notification(
                        Notification::info(tf(
                            lang,
                            || {
                                format!(
                                    "已接入 {ok} 个进程，另有 {} 个受保护辅助进程已跳过",
                                    failed_pids.len()
                                )
                            },
                            || {
                                format!(
                                    "Proxied {ok} instance(s); {} protected helper process(es) skipped",
                                    failed_pids.len()
                                )
                            },
                        )),
                        cx,
                    );
                }
            },
        );
    }

    /// Pause proxying on every listed instance with one summary notification.
    pub fn stop_group(
        &mut self,
        pids: Vec<u32>,
        process_name: String,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let pids: Vec<u32> = pids
            .into_iter()
            .filter(|pid| !self.injecting.contains(pid))
            .collect();
        if pids.is_empty() {
            return;
        }
        for pid in &pids {
            self.injecting.insert(*pid);
        }
        cx.notify();
        let engine = self.engine.clone();
        let task_pids = pids.clone();
        let cleanup_pids = pids;
        self.run_blocking(
            window,
            cx,
            move || {
                let mut ok = 0usize;
                let mut errors = Vec::new();
                for pid in task_pids {
                    match engine.stop_process(pid) {
                        Ok(()) => ok += 1,
                        Err(err) => errors.push(err.to_string()),
                    }
                }
                (ok, errors)
            },
            move |app, (ok, errors), window, cx| {
                for pid in &cleanup_pids {
                    app.injecting.remove(pid);
                }
                let lang = app.lang();
                if errors.is_empty() {
                    window.push_notification(
                        Notification::success(tf(
                            lang,
                            || format!("已暂停 {process_name} 的 {ok} 个进程"),
                            || format!("Paused proxying for {ok} instance(s) of {process_name}"),
                        )),
                        cx,
                    );
                } else if ok == 0 {
                    window.push_notification(
                        Notification::error(tf(
                            lang,
                            || format!("停止失败: {}", errors[0]),
                            || format!("Failed to pause: {}", errors[0]),
                        )),
                        cx,
                    );
                } else {
                    window.push_notification(
                        Notification::warning(tf(
                            lang,
                            || {
                                format!(
                                    "已暂停 {ok} 个进程，另有 {} 个失败: {}",
                                    errors.len(),
                                    errors[0]
                                )
                            },
                            || {
                                format!(
                                    "Paused {ok} instance(s); {} failed: {}",
                                    errors.len(),
                                    errors[0]
                                )
                            },
                        )),
                        cx,
                    );
                }
                app.tick(cx);
            },
        );
    }

    /// Safely unload the hook DLL from one process.
    pub fn unload_process(
        &mut self,
        pid: u32,
        process_name: String,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.unloading.contains(&pid) || self.injecting.contains(&pid) {
            return;
        }
        self.unloading.insert(pid);
        cx.notify();
        let engine = self.engine.clone();
        self.run_blocking(
            window,
            cx,
            move || engine.unload_process(pid),
            move |app, result, window, cx| {
                app.unloading.remove(&pid);
                let lang = app.lang();
                match result {
                    Ok(()) => window.push_notification(
                        Notification::success(tf(
                            lang,
                            || {
                                format!(
                                    "已从 {process_name} (PID {pid}) 卸载 Hook，进程恢复原生网络行为"
                                )
                            },
                            || {
                                format!(
                                    "Hook unloaded from {process_name} (PID {pid}); native networking restored"
                                )
                            },
                        )),
                        cx,
                    ),
                    Err(err) => window.push_notification(
                        Notification::error(tf(
                            lang,
                            || format!("卸载 Hook 失败: {err}"),
                            || format!("Failed to unload hook: {err}"),
                        )),
                        cx,
                    ),
                }
                app.tick(cx);
            },
        );
    }

    /// Unload the hook DLL from every listed instance of one executable.
    pub fn unload_group(
        &mut self,
        pids: Vec<u32>,
        process_name: String,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let pids: Vec<u32> = pids
            .into_iter()
            .filter(|pid| !self.unloading.contains(pid) && !self.injecting.contains(pid))
            .collect();
        if pids.is_empty() {
            return;
        }
        for pid in &pids {
            self.unloading.insert(*pid);
        }
        cx.notify();
        let engine = self.engine.clone();
        let task_pids = pids.clone();
        let cleanup_pids = pids;
        self.run_blocking(
            window,
            cx,
            move || {
                let mut ok = 0usize;
                let mut errors = Vec::new();
                for pid in task_pids {
                    match engine.unload_process(pid) {
                        Ok(()) => ok += 1,
                        Err(err) => errors.push(err.to_string()),
                    }
                }
                (ok, errors)
            },
            move |app, (ok, errors), window, cx| {
                for pid in &cleanup_pids {
                    app.unloading.remove(pid);
                }
                let lang = app.lang();
                if errors.is_empty() {
                    window.push_notification(
                        Notification::success(tf(
                            lang,
                            || {
                                format!(
                                    "已卸载 {process_name} 的 {ok} 个进程 Hook，恢复原生网络行为"
                                )
                            },
                            || {
                                format!(
                                    "Unloaded hook from {ok} {process_name} process(es); native networking restored"
                                )
                            },
                        )),
                        cx,
                    );
                } else if ok == 0 {
                    window.push_notification(
                        Notification::error(tf(
                            lang,
                            || format!("卸载 Hook 失败: {}", errors[0]),
                            || format!("Failed to unload hook: {}", errors[0]),
                        )),
                        cx,
                    );
                } else {
                    window.push_notification(
                        Notification::warning(tf(
                            lang,
                            || {
                                format!(
                                    "已卸载 {ok} 个进程 Hook，另有 {} 个失败: {}",
                                    errors.len(),
                                    errors[0]
                                )
                            },
                            || {
                                format!(
                                    "Unloaded {ok} hook(s); {} failed: {}",
                                    errors.len(),
                                    errors[0]
                                )
                            },
                        )),
                        cx,
                    );
                }
                app.tick(cx);
            },
        );
    }

    /// Safely unload every injected hook DLL tracked by the engine.
    pub fn unload_all_async(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let pids: Vec<u32> = self
            .sessions
            .iter()
            .map(|session| session.pid)
            .filter(|pid| !self.unloading.contains(pid))
            .collect();
        if pids.is_empty() {
            return;
        }
        for pid in &pids {
            self.unloading.insert(*pid);
        }
        cx.notify();
        let engine = self.engine.clone();
        let cleanup_pids = pids;
        self.run_blocking(
            window,
            cx,
            move || engine.unload_all(),
            move |app, outcome, window, cx| {
                for pid in &cleanup_pids {
                    app.unloading.remove(pid);
                }
                let lang = app.lang();
                if outcome.failed == 0 && outcome.unloaded > 0 {
                    window.push_notification(
                        Notification::success(tf(
                            lang,
                            || {
                                format!(
                                    "已卸载 {} 个进程的 Hook，目标恢复原生网络行为",
                                    outcome.unloaded
                                )
                            },
                            || {
                                format!(
                                    "Unloaded hooks from {} process(es); native networking restored",
                                    outcome.unloaded
                                )
                            },
                        )),
                        cx,
                    );
                } else if outcome.unloaded == 0 && outcome.failed > 0 {
                    window.push_notification(
                        Notification::error(tf(
                            lang,
                            || format!("卸载 Hook 失败: {} 个进程未能卸载", outcome.failed),
                            || format!("Failed to unload hooks from {} process(es)", outcome.failed),
                        )),
                        cx,
                    );
                } else if outcome.failed > 0 {
                    window.push_notification(
                        Notification::warning(tf(
                            lang,
                            || {
                                format!(
                                    "已卸载 {} 个进程的 Hook，另有 {} 个失败",
                                    outcome.unloaded, outcome.failed
                                )
                            },
                            || {
                                format!(
                                    "Unloaded {} hook(s); {} failed",
                                    outcome.unloaded, outcome.failed
                                )
                            },
                        )),
                        cx,
                    );
                }
                app.tick(cx);
            },
        );
    }

    pub fn refresh_processes(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let engine = self.engine.clone();
        self.run_blocking(
            window,
            cx,
            move || {
                engine.refresh_processes();
            },
            |app, _, _window, cx| {
                app.tick(cx);
            },
        );
    }

    pub fn open_profile_form(
        &mut self,
        editing: Option<ProxyProfile>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let (editing_id, name_v, host_v, port_v, user_v, pass_v, protocol) = match editing {
            Some(p) => (
                Some(p.id),
                p.name,
                p.host,
                p.port.to_string(),
                p.username,
                p.password,
                p.protocol,
            ),
            None => (
                None,
                String::new(),
                String::new(),
                "7890".to_string(),
                String::new(),
                String::new(),
                ProxyProtocol::Socks5,
            ),
        };
        let lang = self.lang();
        let mk = |window: &mut Window, cx: &mut Context<Self>, placeholder: &str, value: String| {
            let placeholder = placeholder.to_string();
            cx.new(|cx| {
                InputState::new(window, cx)
                    .placeholder(placeholder)
                    .default_value(value)
            })
        };
        let name = mk(
            window,
            cx,
            t(lang, "例如：本地 Clash", "e.g. Local Clash"),
            name_v,
        );
        let host = mk(
            window,
            cx,
            t(
                lang,
                "127.0.0.1 或 proxy.example.com",
                "127.0.0.1 or proxy.example.com",
            ),
            host_v,
        );
        let port = mk(window, cx, "7890", port_v);
        let username = mk(window, cx, t(lang, "可选", "Optional"), user_v);
        let password = mk(window, cx, t(lang, "可选", "Optional"), pass_v);
        self.profile_form = Some(ProfileForm {
            editing_id,
            name,
            host,
            port,
            username,
            password,
            protocol,
            error: None,
        });
        cx.notify();
    }

    pub fn save_profile_form(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(form) = self.profile_form.as_ref() else {
            return;
        };
        let name = form.name.read(cx).value().to_string().trim().to_string();
        let host = form.host.read(cx).value().to_string().trim().to_string();
        let port_text = form.port.read(cx).value().to_string();
        let username = form.username.read(cx).value().to_string();
        let password = form.password.read(cx).value().to_string();
        let protocol = form.protocol;
        let editing_id = form.editing_id.clone();

        let lang = self.lang();
        let port: u16 = match port_text.trim().parse::<u16>() {
            Ok(p) if p > 0 => p,
            _ => {
                if let Some(form) = self.profile_form.as_mut() {
                    form.error = Some(
                        t(
                            lang,
                            "端口必须是 1-65535 之间的数字",
                            "Port must be a number between 1 and 65535",
                        )
                        .to_string(),
                    );
                }
                cx.notify();
                return;
            }
        };

        let validation_error = if name.is_empty() {
            Some(t(lang, "出口名称不能为空", "Proxy name cannot be empty"))
        } else if host.is_empty() {
            Some(t(lang, "代理主机不能为空", "Proxy host cannot be empty"))
        } else if host.chars().any(char::is_whitespace) {
            Some(t(
                lang,
                "代理主机不能包含空白字符",
                "Proxy host cannot contain whitespace",
            ))
        } else if username.len() > 255 || password.len() > 255 {
            Some(t(
                lang,
                "用户名/密码长度不能超过 255 字节",
                "Username/password must not exceed 255 bytes",
            ))
        } else {
            None
        };
        if let Some(message) = validation_error {
            if let Some(form) = self.profile_form.as_mut() {
                form.error = Some(message.to_string());
            }
            cx.notify();
            return;
        }

        let profile = match &editing_id {
            Some(id) => ProxyProfile {
                id: id.clone(),
                name,
                protocol,
                host,
                port,
                username,
                password,
            },
            None => ProxyProfile::new(name, protocol, host, port, username, password),
        };
        let result = match &editing_id {
            Some(_) => self.engine.update_profile(profile.clone()).map(|_| None),
            None => self.engine.add_profile(profile.clone()).map(Some),
        };
        match result {
            Ok(created_id) => {
                let updated = editing_id.is_some();
                self.profile_form = None;
                self.config = self.engine.config();
                if let Some(id) = created_id
                    && let Some(form) = self.rule_form.as_mut()
                    && form.profile_id.is_none()
                {
                    form.profile_id = Some(id);
                }
                let lang = self.lang();
                window.push_notification(
                    Notification::success(tf(
                        lang,
                        || {
                            format!(
                                "{}出口「{}」",
                                if updated { "已更新" } else { "已添加" },
                                profile.name
                            )
                        },
                        || {
                            format!(
                                "{} egress \"{}\"",
                                if updated { "Updated" } else { "Added" },
                                profile.name
                            )
                        },
                    )),
                    cx,
                );
                cx.notify();
            }
            Err(err) => {
                if let Some(form) = self.profile_form.as_mut() {
                    form.error = Some(err.to_string());
                }
                cx.notify();
            }
        }
    }

    pub fn close_profile_form(&mut self, cx: &mut Context<Self>) {
        self.profile_form = None;
        cx.notify();
    }

    pub fn test_profile(
        &mut self,
        profile: ProxyProfile,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let profile_id = profile.id.clone();
        self.probe_states
            .insert(profile_id.clone(), ProbeState::Testing);
        cx.notify();
        let engine = self.engine.clone();
        self.run_blocking(
            window,
            cx,
            move || engine.test_profile(&profile),
            move |app, result, window, cx| {
                let lang = app.lang();
                match result {
                    Ok(outcome) => {
                        let latency = outcome.latency_ms;
                        let probe = outcome.probe.clone();
                        app.probe_states.insert(
                            profile_id.clone(),
                            ProbeState::Ok {
                                latency_ms: latency,
                                probe: probe.clone(),
                            },
                        );
                        window.push_notification(
                            Notification::success(tf(
                                lang,
                                || format!("连接成功 · {latency} ms · 经由 {probe}"),
                                || format!("Connected · {latency} ms · via {probe}"),
                            )),
                            cx,
                        );
                    }
                    Err(err) => {
                        let message = err.to_string();
                        app.probe_states
                            .insert(profile_id.clone(), ProbeState::Err(message.clone()));
                        window.push_notification(
                            Notification::error(tf(
                                lang,
                                || format!("连接测试失败: {message}"),
                                || format!("Connection test failed: {message}"),
                            )),
                            cx,
                        );
                    }
                }
                cx.notify();
            },
        );
    }

    pub fn set_default_profile(&mut self, id: &str, window: &mut Window, cx: &mut Context<Self>) {
        let lang = self.lang();
        match self.engine.set_default_profile(id) {
            Ok(()) => {
                self.config = self.engine.config();
                let name = self
                    .config
                    .profile(id)
                    .map(|p| p.name.clone())
                    .unwrap_or_default();
                window.push_notification(
                    Notification::success(tf(
                        lang,
                        || format!("已将「{name}」设为默认出口"),
                        || format!("Set \"{name}\" as default egress"),
                    )),
                    cx,
                );
            }
            Err(err) => window.push_notification(
                Notification::error(tf(
                    lang,
                    || format!("设置默认出口失败: {err}"),
                    || format!("Failed to set default egress: {err}"),
                )),
                cx,
            ),
        }
        cx.notify();
    }

    pub fn delete_profile(&mut self, id: String, window: &mut Window, cx: &mut Context<Self>) {
        self.pending_delete = None;
        let engine = self.engine.clone();
        let id_for_task = id.clone();
        self.run_blocking(
            window,
            cx,
            move || engine.remove_profile(&id_for_task),
            move |app, result, window, cx| {
                app.probe_states.remove(&id);
                let lang = app.lang();
                match result {
                    Ok(()) => window.push_notification(
                        Notification::success(t(lang, "出口已删除", "Egress deleted")),
                        cx,
                    ),
                    Err(err) => window.push_notification(
                        Notification::error(tf(
                            lang,
                            || format!("删除失败: {err}"),
                            || format!("Delete failed: {err}"),
                        )),
                        cx,
                    ),
                }
                app.config = app.engine.config();
                app.tick(cx);
            },
        );
    }

    pub fn bind_rule(
        &mut self,
        process_name: &str,
        profile_id: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let auto_flag = self
            .config
            .rule_for(process_name)
            .map(|r| r.auto_inject)
            .unwrap_or(self.config.settings.auto_inject);
        let profile_name = self
            .config
            .profile(profile_id)
            .map(|p| p.name.clone())
            .unwrap_or_default();
        let lang = self.lang();
        match self.engine.upsert_rule(process_name, profile_id, auto_flag) {
            Ok(()) => {
                self.config = self.engine.config();
                self.picker = None;
                window.push_notification(
                    Notification::success(tf(
                        lang,
                        || format!("已为 {process_name} 绑定出口「{profile_name}」"),
                        || format!("Bound {process_name} to egress \"{profile_name}\""),
                    )),
                    cx,
                );
                if auto_flag && self.config.settings.auto_inject {
                    self.activate_rule_async(process_name.to_string(), window, cx);
                }
            }
            Err(err) => {
                self.picker = None;
                window.push_notification(
                    Notification::error(tf(
                        lang,
                        || format!("绑定失败: {err}"),
                        || format!("Bind failed: {err}"),
                    )),
                    cx,
                );
            }
        }
        cx.notify();
    }

    pub fn unbind_rule(&mut self, process_name: &str, window: &mut Window, cx: &mut Context<Self>) {
        self.picker = None;
        let lang = self.lang();
        match self.engine.remove_rule(process_name) {
            Ok(()) => {
                self.config = self.engine.config();
                window.push_notification(
                    Notification::info(tf(
                        lang,
                        || format!("已解除 {process_name} 的出口绑定"),
                        || format!("Removed egress binding for {process_name}"),
                    )),
                    cx,
                );
            }
            Err(err) => window.push_notification(
                Notification::error(tf(
                    lang,
                    || format!("解除绑定失败: {err}"),
                    || format!("Failed to remove binding: {err}"),
                )),
                cx,
            ),
        }
        cx.notify();
    }

    pub fn open_rule_form(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let lang = self.lang();
        let process_name = cx.new(|cx| {
            InputState::new(window, cx).placeholder(t(lang, "例如 firefox.exe", "e.g. firefox.exe"))
        });
        self.rule_form = Some(RuleForm {
            process_name,
            profile_id: self.config.default_profile().map(|p| p.id.clone()),
            auto_inject: self.config.settings.auto_inject,
            error: None,
        });
        cx.notify();
    }

    pub fn close_rule_form(&mut self, cx: &mut Context<Self>) {
        self.rule_form = None;
        cx.notify();
    }

    pub fn save_rule_form(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(form) = self.rule_form.as_ref() else {
            return;
        };
        let input = form.process_name.read(cx).value().to_string();
        let profile_id = form.profile_id.clone();
        let auto_inject = form.auto_inject;
        let lang = self.lang();

        let normalized = match parse_rule_name(&input) {
            Ok(name) => name,
            Err(RuleNameError::Empty) => {
                if let Some(form) = self.rule_form.as_mut() {
                    form.error = Some(
                        t(lang, "请输入可执行文件名", "Enter an executable file name").to_string(),
                    );
                }
                cx.notify();
                return;
            }
            Err(RuleNameError::Invalid) => {
                if let Some(form) = self.rule_form.as_mut() {
                    form.error = Some(
                        t(
                            lang,
                            "只填写可执行文件名（如 firefox.exe），不要包含路径或非法字符",
                            "Enter only the executable name (e.g. firefox.exe), without a path or invalid characters",
                        )
                        .to_string(),
                    );
                }
                cx.notify();
                return;
            }
        };

        let Some(profile_id) = profile_id.filter(|id| self.config.profile(id).is_some()) else {
            if let Some(form) = self.rule_form.as_mut() {
                form.error = Some(t(lang, "请选择出口", "Choose an egress").to_string());
            }
            cx.notify();
            return;
        };
        let profile_name = self
            .config
            .profile(&profile_id)
            .map(|profile| profile.name.clone())
            .unwrap_or_default();
        let existed = self.config.rule_for(&normalized).is_some();

        match self
            .engine
            .upsert_rule(&normalized, &profile_id, auto_inject)
        {
            Ok(()) => {
                self.rule_form = None;
                self.config = self.engine.config();
                self.process_view_dirty = true;
                window.push_notification(
                    Notification::success(tf(
                        lang,
                        || {
                            format!(
                                "{}规则 {normalized} → 出口「{profile_name}」",
                                if existed { "已更新" } else { "已添加" }
                            )
                        },
                        || {
                            format!(
                                "{} rule {normalized} → egress \"{profile_name}\"",
                                if existed { "Updated" } else { "Added" }
                            )
                        },
                    )),
                    cx,
                );
                if auto_inject && self.config.settings.auto_inject {
                    self.activate_rule_async(normalized.clone(), window, cx);
                }
                cx.notify();
            }
            Err(err) => {
                if let Some(form) = self.rule_form.as_mut() {
                    form.error = Some(err.to_string());
                }
                cx.notify();
            }
        }
    }

    pub fn update_settings(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
        edit: impl FnOnce(&mut Settings),
    ) {
        let old_auto_inject = self.config.settings.auto_inject;
        let mut settings = self.engine.config().settings;
        edit(&mut settings);
        let theme_changed = settings.theme != self.config.settings.theme;
        let language_changed = settings.language != self.config.settings.language;
        match self.engine.set_settings(settings.clone()) {
            Ok(()) => {
                self.config = self.engine.config();
                if theme_changed {
                    apply_theme(settings.theme, Some(window), cx);
                }
                if language_changed {
                    let lang = settings.language;
                    self.process_search.update(cx, |input, cx| {
                        input.set_placeholder(
                            t(lang, "搜索进程名、PID 或路径", "Search name, PID or path"),
                            window,
                            cx,
                        );
                    });
                    self.connection_search.update(cx, |input, cx| {
                        input.set_placeholder(
                            t(
                                lang,
                                "搜索进程、PID、目标或出口",
                                "Search process, PID, target or egress",
                            ),
                            window,
                            cx,
                        );
                    });
                    self.bypass_input.update(cx, |input, cx| {
                        input.set_placeholder(
                            t(
                                lang,
                                "例如 192.168.1.0/24 或 10.8.0.5",
                                "e.g. 192.168.1.0/24 or 10.8.0.5",
                            ),
                            window,
                            cx,
                        );
                    });
                    if let Some(tray) = &self.tray {
                        tray.set_language(lang);
                    }
                }
                if !old_auto_inject && settings.auto_inject && !self.config.rules.is_empty() {
                    self.activate_all_rules_async(window, cx);
                }
            }
            Err(err) => {
                let lang = self.lang();
                window.push_notification(
                    Notification::error(tf(
                        lang,
                        || format!("保存设置失败: {err}"),
                        || format!("Failed to save settings: {err}"),
                    )),
                    cx,
                )
            }
        }
        cx.notify();
    }

    pub fn toggle_rule_auto(
        &mut self,
        process_name: &str,
        next: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(rule) = self.config.rule_for(process_name).cloned() else {
            return;
        };
        match self
            .engine
            .upsert_rule(&rule.process_name, &rule.profile_id, next)
        {
            Ok(()) => {
                self.config = self.engine.config();
                if next && self.config.settings.auto_inject {
                    self.activate_rule_async(rule.process_name.clone(), window, cx);
                }
            }
            Err(err) => {
                let lang = self.lang();
                window.push_notification(
                    Notification::error(tf(
                        lang,
                        || format!("更新规则失败: {err}"),
                        || format!("Failed to update rule: {err}"),
                    )),
                    cx,
                )
            }
        }
        cx.notify();
    }

    /// Apply a saved rule to matching processes that are already running
    /// (including re-enabling resident paused hooks) on a background task.
    pub fn activate_rule_async(
        &mut self,
        process_name: String,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let engine = self.engine.clone();
        let name_for_task = process_name.clone();
        self.run_blocking(
            window,
            cx,
            move || engine.apply_rule_now(&name_for_task),
            move |app, outcome, window, cx| {
                app.finish_rule_apply(outcome, Some(process_name.clone()), window, cx);
            },
        );
    }

    pub fn activate_all_rules_async(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let engine = self.engine.clone();
        self.run_blocking(
            window,
            cx,
            move || engine.apply_rules_now(),
            |app, outcome, window, cx| {
                app.finish_rule_apply(outcome, None, window, cx);
            },
        );
    }

    fn finish_rule_apply(
        &mut self,
        outcome: RuleApplyOutcome,
        process_name: Option<String>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.config = self.engine.config();
        self.tick(cx);
        if outcome.matched == 0 {
            return;
        }
        let lang = self.lang();
        let changed = outcome.activated + outcome.updated;
        if changed > 0 {
            let notification = if outcome.failed > 0 {
                Notification::success(tf(
                    lang,
                    || match &process_name {
                        Some(name) => format!(
                            "已为 {changed} 个运行中的 {name} 进程开启代理（另有 {} 个辅助进程已跳过）",
                            outcome.failed
                        ),
                        None => format!(
                            "已为 {changed} 个运行中的进程开启代理（另有 {} 个辅助进程已跳过）",
                            outcome.failed
                        ),
                    },
                    || match &process_name {
                        Some(name) => format!(
                            "Proxying {changed} running {name} process(es) ({} helper process(es) skipped)",
                            outcome.failed
                        ),
                        None => format!(
                            "Proxying {changed} running process(es) ({} helper process(es) skipped)",
                            outcome.failed
                        ),
                    },
                ))
            } else {
                Notification::success(tf(
                    lang,
                    || match &process_name {
                        Some(name) => {
                            format!("已为 {changed} 个运行中的 {name} 进程开启代理")
                        }
                        None => format!("已为 {changed} 个运行中的进程开启代理"),
                    },
                    || match &process_name {
                        Some(name) => {
                            format!("Proxying {changed} running {name} process(es)")
                        }
                        None => format!("Proxying {changed} running process(es)"),
                    },
                ))
            };
            window.push_notification(notification, cx);
        } else if outcome.failed > 0 {
            window.push_notification(
                Notification::warning(tf(
                    lang,
                    || match &process_name {
                        Some(name) => format!(
                            "规则已保存，但 {} 个运行中的 {name} 进程无法注入（可能受沙箱或权限限制），详情见日志",
                            outcome.failed
                        ),
                        None => format!(
                            "规则已保存，但 {} 个运行中的进程无法注入（可能受沙箱或权限限制），详情见日志",
                            outcome.failed
                        ),
                    },
                    || match &process_name {
                        Some(name) => format!(
                            "Rule saved, but {} running {name} process(es) could not be injected (sandbox or permissions); see Logs",
                            outcome.failed
                        ),
                        None => format!(
                            "Rule saved, but {} running process(es) could not be injected (sandbox or permissions); see Logs",
                            outcome.failed
                        ),
                    },
                )),
                cx,
            );
        }
    }

    pub fn remove_rule(&mut self, process_name: &str, window: &mut Window, cx: &mut Context<Self>) {
        let lang = self.lang();
        match self.engine.remove_rule(process_name) {
            Ok(()) => {
                self.config = self.engine.config();
                self.process_view_dirty = true;
                window.push_notification(
                    Notification::info(tf(
                        lang,
                        || format!("已删除规则 {process_name}"),
                        || format!("Deleted rule {process_name}"),
                    )),
                    cx,
                );
            }
            Err(err) => window.push_notification(
                Notification::error(tf(
                    lang,
                    || format!("删除规则失败: {err}"),
                    || format!("Failed to delete rule: {err}"),
                )),
                cx,
            ),
        }
        cx.notify();
    }

    pub fn clear_logs(&mut self, cx: &mut Context<Self>) {
        self.engine.clear_logs();
        self.logs.entries.clear();
        self.logs.filtered.clear();
        self.log_scroll.scroll_to_item(0, ScrollStrategy::Top);
        cx.notify();
    }

    pub fn navigate(&mut self, page: NavPage, cx: &mut Context<Self>) {
        self.nav = page;
        cx.notify();
    }

    fn render_sidebar(&self, p: &Palette, cx: &mut Context<Self>) -> Div {
        let lang = self.lang();
        let live_sessions = self.sessions.iter().filter(|s| s.state.is_live()).count();
        let default_profile = self.config.default_profile().map(|p| p.name.clone());

        let mut nav_items = Vec::new();
        for (index, page) in NavPage::ALL.into_iter().enumerate() {
            let active = self.nav == page;
            let icon_color = if active { p.accent_text } else { p.muted_fg };
            let text_color = if active { p.accent_text } else { p.sidebar_fg };
            let item = h_flex()
                .id(ElementId::Name(format!("nav-{index}").into()))
                .w_full()
                .items_center()
                .gap(px(9.))
                .px(px(9.))
                .py(px(7.))
                .rounded(px(7.))
                .cursor_pointer()
                .text_size(px(13.))
                .font_weight(if active {
                    FontWeight::SEMIBOLD
                } else {
                    FontWeight::NORMAL
                })
                .text_color(text_color)
                .when(active, |el| el.bg(p.accent_soft))
                .when(!active, |el| {
                    el.hover(|style| style.bg(with_alpha(p.accent, 0.8)))
                })
                .on_click(cx.listener(move |this, _, _window, cx| {
                    this.navigate(page, cx);
                }))
                .child(
                    Icon::new(page.icon())
                        .with_size(px(15.))
                        .text_color(icon_color),
                )
                .child(page.label(lang));
            nav_items.push(item);
        }

        let status_color = if live_sessions > 0 {
            p.success
        } else {
            p.muted_fg
        };

        v_flex()
            .w(px(208.))
            .h_full()
            .flex_none()
            .bg(p.sidebar)
            .border_r_1()
            .border_color(p.sidebar_border)
            .px(px(12.))
            .py(px(14.))
            .child(
                h_flex()
                    .items_center()
                    .gap(px(9.))
                    .px(px(4.))
                    .child(
                        div()
                            .size(px(30.))
                            .rounded(px(8.))
                            .flex()
                            .items_center()
                            .justify_center()
                            .bg(p.ink)
                            .child(
                                Icon::new(IconName::Network)
                                    .with_size(px(16.))
                                    .text_color(p.ink_fg),
                            ),
                    )
                    .child(
                        v_flex()
                            .gap(px(1.))
                            .child(
                                div()
                                    .text_size(px(15.))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(p.sidebar_fg)
                                    .child("PProxy"),
                            )
                            .child(div().text_size(px(11.)).text_color(p.muted_fg).child(t(
                                lang,
                                "按进程代理",
                                "Per-process proxy",
                            ))),
                    ),
            )
            .child(
                div()
                    .mt(px(18.))
                    .mb(px(5.))
                    .px(px(9.))
                    .text_size(px(11.))
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(p.muted_fg)
                    .child(t(lang, "导航", "Navigation")),
            )
            .child(v_flex().gap(px(2.)).children(nav_items))
            .child(
                v_flex()
                    .mt_auto()
                    .gap(px(7.))
                    .p(px(10.))
                    .rounded(px(9.))
                    .bg(p.muted)
                    .border_1()
                    .border_color(p.border)
                    .child(
                        h_flex()
                            .items_center()
                            .gap(px(7.))
                            .child(
                                div()
                                    .size(px(6.))
                                    .rounded(px(999.))
                                    .bg(status_color)
                                    .flex_none(),
                            )
                            .child(
                                div()
                                    .text_size(px(12.))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(p.fg)
                                    .child(if live_sessions > 0 {
                                        t(lang, "代理运行中", "Proxying")
                                    } else {
                                        t(lang, "待命中", "Idle")
                                    }),
                            )
                            .child(
                                div()
                                    .ml_auto()
                                    .text_size(px(11.))
                                    .text_color(p.muted_fg)
                                    .child(tf(
                                        lang,
                                        || format!("{live_sessions} 个进程"),
                                        || format!("{live_sessions} active"),
                                    )),
                            ),
                    )
                    .child(
                        h_flex()
                            .items_center()
                            .gap(px(6.))
                            .text_size(px(11.))
                            .text_color(p.muted_fg)
                            .child(
                                Icon::new(IconName::Globe)
                                    .with_size(px(12.))
                                    .text_color(p.muted_fg),
                            )
                            .child(div().flex_1().truncate().child(
                                default_profile.unwrap_or_else(|| {
                                    t(lang, "未配置出口", "No egress configured").into()
                                }),
                            )),
                    ),
            )
    }

    fn render_page(&mut self, p: &Palette, cx: &mut Context<Self>) -> AnyElement {
        match self.nav {
            NavPage::Processes => self.render_processes(p, cx).into_any_element(),
            NavPage::Connections => self.render_connections(p, cx).into_any_element(),
            NavPage::Rules => self.render_rules(p, cx).into_any_element(),
            NavPage::Proxies => self.render_proxies(p, cx).into_any_element(),
            NavPage::Logs => self.render_logs(p, cx).into_any_element(),
            NavPage::Settings => self.render_settings(p, cx).into_any_element(),
        }
    }
}

impl Render for PProxyApp {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let p = Palette::new(cx);
        let lang = self.lang();
        let live_sessions = self.sessions.iter().filter(|s| s.state.is_live()).count();
        let status_color = if live_sessions > 0 {
            p.success
        } else {
            p.muted_fg
        };
        let status_text = if live_sessions > 0 {
            tf(
                lang,
                || format!("{live_sessions} 个进程代理中"),
                || format!("{live_sessions} proxying"),
            )
        } else {
            t(lang, "待命中", "Idle").to_string()
        };
        let title_bar = TitleBar::new()
            .bg(p.title_bg)
            .border_b_1()
            .border_color(p.border)
            .child(
                h_flex()
                    .items_center()
                    .gap(px(8.))
                    .child(
                        div()
                            .text_size(px(12.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(p.fg)
                            .child("PProxy"),
                    )
                    .child(div().text_size(px(11.)).text_color(p.muted_fg).child(t(
                        lang,
                        "按进程代理",
                        "Per-process proxy",
                    ))),
            )
            .child(
                h_flex()
                    .items_center()
                    .gap(px(6.))
                    .child(div().size(px(6.)).rounded(px(999.)).bg(status_color))
                    .child(
                        div()
                            .text_size(px(11.))
                            .text_color(p.muted_fg)
                            .child(status_text),
                    ),
            );

        let page = self.render_page(&p, cx);
        let mut root = v_flex()
            .relative()
            .size_full()
            .bg(p.bg)
            .border_1()
            .border_color(p.window_border)
            .text_color(p.fg)
            .child(title_bar)
            .child(
                h_flex()
                    .flex_1()
                    .min_h_0()
                    .w_full()
                    .child(self.render_sidebar(&p, cx))
                    .child(div().flex_1().min_w_0().h_full().child(page)),
            );
        if self.process_group_modal.is_some() {
            root = root.child(self.render_process_group_modal(&p, cx));
        }
        if self.rule_form.is_some() {
            root = root.child(self.render_rule_form_modal(&p, cx));
        }
        if self.profile_form.is_some() {
            root = root.child(self.render_profile_form_modal(&p, cx));
        }
        if self.pending_delete.is_some() {
            root = root.child(self.render_delete_modal(&p, cx));
        }
        if self.picker.is_some() {
            root = root.child(self.render_picker_modal(&p, cx));
        }
        root
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleNameError {
    Empty,
    Invalid,
}

/// Validate and normalize a user-entered executable file name for a rule.
/// Only a bare file name is accepted (paths and wildcard characters are
/// rejected); the `.exe` suffix is appended when missing.
pub fn parse_rule_name(input: &str) -> Result<String, RuleNameError> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(RuleNameError::Empty);
    }
    if trimmed.len() > 260
        || trimmed.chars().any(|c| {
            c.is_control() || matches!(c, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|')
        })
    {
        return Err(RuleNameError::Invalid);
    }
    let normalized = pproxy_core::normalize_process_name(trimmed);
    if normalized.is_empty()
        || normalized
            .chars()
            .all(|c| c == '.' || c == ' ' || c == '\t')
    {
        return Err(RuleNameError::Invalid);
    }
    Ok(normalized)
}

impl Drop for PProxyApp {
    fn drop(&mut self) {
        self.engine.shutdown();
        if let Some(tray) = self.tray.take() {
            tray.shutdown();
        }
    }
}

/// Used by the settings page to show whether the hook DLL is available.
pub fn hook_dll_available(arch: Arch) -> bool {
    pproxy_injector::hook_dll::hook_dll_path(arch).is_ok()
}

#[cfg(test)]
mod log_state_tests {
    use super::{LOG_UI_CAPACITY, LogsState};
    use pproxy_core::{EventCategory, LogLevel};
    use pproxy_injector::LogEntry;

    fn entry(id: u64, level: LogLevel) -> LogEntry {
        LogEntry {
            id,
            timestamp_ms: id,
            level,
            category: EventCategory::System,
            pid: None,
            process_name: None,
            message: format!("msg {id}"),
        }
    }

    #[test]
    fn filtered_view_is_newest_first_and_updated_incrementally() {
        let mut logs = LogsState::new(vec![
            entry(1, LogLevel::Info),
            entry(2, LogLevel::Warn),
            entry(3, LogLevel::Error),
        ]);
        assert_eq!(logs.total_len(), 3);
        assert_eq!(logs.filtered_len(), 3);
        assert_eq!(logs.visible_entry(0).map(|e| e.id), Some(3));
        assert_eq!(logs.visible_entry(2).map(|e| e.id), Some(1));
        assert!(logs.visible_entry(3).is_none());

        logs.set_level(Some(LogLevel::Warn));
        assert_eq!(logs.filtered_len(), 1);
        assert_eq!(logs.visible_entry(0).map(|e| e.id), Some(2));

        logs.push_batch(vec![entry(4, LogLevel::Warn), entry(5, LogLevel::Info)]);
        assert_eq!(logs.total_len(), 5);
        assert_eq!(logs.filtered_len(), 2);
        assert_eq!(logs.visible_entry(0).map(|e| e.id), Some(4));
        assert_eq!(logs.visible_entry(1).map(|e| e.id), Some(2));

        logs.set_level(None);
        assert_eq!(logs.filtered_len(), 5);
        assert_eq!(logs.visible_entry(0).map(|e| e.id), Some(5));
    }

    #[test]
    fn bounded_deques_drop_oldest_entries_and_keep_filter_aligned() {
        let total = LOG_UI_CAPACITY as u64 + 5;
        let mut logs = LogsState::new(
            (1..=total)
                .map(|id| {
                    entry(
                        id,
                        if id % 2 == 0 {
                            LogLevel::Warn
                        } else {
                            LogLevel::Info
                        },
                    )
                })
                .collect(),
        );
        assert_eq!(logs.total_len(), LOG_UI_CAPACITY);
        assert_eq!(logs.filtered_len(), LOG_UI_CAPACITY);
        assert_eq!(logs.visible_entry(0).map(|e| e.id), Some(total));
        assert_eq!(
            logs.entries.front().map(|e| e.id),
            Some(total - LOG_UI_CAPACITY as u64 + 1)
        );

        logs.set_level(Some(LogLevel::Warn));
        let warn_count = logs.filtered_len();
        assert_eq!(warn_count, LOG_UI_CAPACITY / 2);
        assert!(logs.filtered.iter().all(|e| e.level == LogLevel::Warn));

        let next = total + 1;
        logs.push_batch((next..next + 4).map(|id| entry(id, LogLevel::Warn)));
        assert_eq!(logs.total_len(), LOG_UI_CAPACITY);
        // Four oldest entries (two Info, two Warn) are evicted, four Warn added.
        assert_eq!(logs.filtered_len(), warn_count + 2);
        assert_eq!(logs.visible_entry(0).map(|e| e.id), Some(next + 3));
        assert!(
            logs.filtered.iter().all(|e| e.level == LogLevel::Warn),
            "filtered view must stay aligned after bounded pops"
        );
        assert_eq!(logs.entries.back().map(|e| e.id), Some(next + 3));
    }
}

#[cfg(test)]
mod rule_name_tests {
    use super::{RuleNameError, parse_rule_name};

    #[test]
    fn accepts_bare_executable_names_and_adds_exe_suffix() {
        assert_eq!(parse_rule_name("firefox.exe").unwrap(), "firefox.exe");
        assert_eq!(parse_rule_name("  Firefox ").unwrap(), "firefox.exe");
        assert_eq!(parse_rule_name("my app").unwrap(), "my app.exe");
        assert_eq!(parse_rule_name("my.tool").unwrap(), "my.tool");
    }

    #[test]
    fn rejects_empty_paths_and_wildcards() {
        assert_eq!(parse_rule_name("   "), Err(RuleNameError::Empty));
        for bad in [
            "C:\\Program Files\\firefox.exe",
            "folder/app.exe",
            "*.exe",
            "a?.exe",
            "bad:name.exe",
            "..",
            ".",
        ] {
            assert_eq!(parse_rule_name(bad), Err(RuleNameError::Invalid), "{bad}");
        }
    }
}
