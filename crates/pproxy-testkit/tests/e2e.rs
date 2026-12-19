//! End-to-end tests: real DLL injection into the `pproxy-test-target`
//! process, real socket traffic through the in-process mock upstream proxy.
//!
//! Prerequisites: the hook DLL must be built first (`cargo build --workspace`),
//! and for the WOW64 test the 32-bit hook DLL, WOW64 helper and test target
//! must be built as well (see docs/TESTING.md).

use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;

use pproxy_core::{
    ConnectionProtocol, ConnectionReason, ConnectionRoute, ProxyFailurePolicy, ProxyProfile,
    ProxyProtocol,
};
use pproxy_injector::process::{Arch, hook_module_base, module_base, process_info};
use pproxy_injector::{Engine, EngineOptions, SessionState};
use pproxy_testkit::harness::{
    TargetProcess, TempDir, hook_dll_path_for_tests, local_lan_ipv4, wait_until,
    x86_hook_dll_path_for_tests, x86_test_target_path, x86_wow64_helper_path_for_tests,
};
use pproxy_testkit::mock_proxy::{MockConfig, MockProxy, ProxyEvent};

const READY_TIMEOUT: Duration = Duration::from_secs(5);
const RESULT_TIMEOUT: Duration = Duration::from_secs(10);
const ACTIVE_TIMEOUT: Duration = Duration::from_secs(10);
const HOOK_MODULE: &str = "pproxy_hook.dll";

fn target_exe() -> &'static str {
    env!("CARGO_BIN_EXE_pproxy-test-target")
}

fn engine_with(dir: &TempDir, watcher: bool) -> Engine {
    Engine::new(EngineOptions {
        config_path: dir.0.join("config.json"),
        enable_watcher: watcher,
        watcher_interval: Duration::from_millis(150),
        handshake_timeout: Duration::from_secs(10),
        hook_dll_x64: Some(hook_dll_path_for_tests()),
        ..Default::default()
    })
}

fn add_socks5(engine: &Engine, mock: &MockProxy, user: &str, pass: &str) -> String {
    engine
        .add_profile(ProxyProfile::new(
            "mock-socks5",
            ProxyProtocol::Socks5,
            "127.0.0.1",
            mock.addr().port(),
            user,
            pass,
        ))
        .expect("add socks5 profile")
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn add_socks5_at(engine: &Engine, port: u16, user: &str, pass: &str) -> String {
    engine
        .add_profile(ProxyProfile::new(
            "mock-socks5",
            ProxyProtocol::Socks5,
            "127.0.0.1",
            port,
            user,
            pass,
        ))
        .expect("add socks5 profile")
}

fn configure_failure_policy(engine: &Engine, policy: ProxyFailurePolicy) {
    let mut settings = engine.config().settings;
    settings.proxy_failure = policy;
    // Route LAN addresses through the proxy so a local echo server can be
    // used to observe whether the hook fell back to a direct connection.
    settings.bypass_lan = false;
    engine.set_settings(settings).unwrap();
}

fn add_http(engine: &Engine, mock: &MockProxy, user: &str, pass: &str) -> String {
    engine
        .add_profile(ProxyProfile::new(
            "mock-http",
            ProxyProtocol::Http,
            "127.0.0.1",
            mock.addr().port(),
            user,
            pass,
        ))
        .expect("add http profile")
}

fn wait_active(engine: &Engine, pid: u32) -> Result<(), String> {
    if wait_until(ACTIVE_TIMEOUT, || {
        matches!(
            engine.session(pid).map(|s| s.state),
            Some(SessionState::Active)
        )
    }) {
        Ok(())
    } else {
        Err(format!(
            "会话未进入 Active 状态: {:?}\n日志:\n{:#?}",
            engine.session(pid),
            engine.logs_since(0)
        ))
    }
}

fn wait_for_log(engine: &Engine, needle: &str) -> bool {
    wait_until(Duration::from_secs(3), || {
        engine
            .logs_since(0)
            .iter()
            .any(|entry| entry.message.contains(needle))
    })
}

#[test]
fn socks5_tcp_with_auth_and_remote_dns() {
    let dir = TempDir::new("socks5-tcp");
    let mock = MockProxy::start(MockConfig {
        socks5_credentials: Some(("user".into(), "secret".into())),
        ..Default::default()
    })
    .unwrap();
    let engine = engine_with(&dir, false);
    let profile_id = add_socks5(&engine, &mock, "user", "secret");

    let mut target = TargetProcess::spawn(
        Path::new(target_exe()),
        &["one", "tcp", "proxy-e2e.invalid", "9001"],
    )
    .unwrap();
    target.expect_line(READY_TIMEOUT, "READY").unwrap();
    engine.inject_process(target.pid(), &profile_id).unwrap();
    wait_active(&engine, target.pid()).unwrap();

    target.send_line("go").unwrap();
    let result = match target.next_line(RESULT_TIMEOUT) {
        Ok(line) => line,
        Err(err) => panic!("{err}\nlogs:\n{:#?}", engine.logs_since(0)),
    };
    assert!(
        result.starts_with("RESULT OK"),
        "unexpected result: {result}\nlogs:\n{:#?}",
        engine.logs_since(0)
    );
    let status = target.wait_exit(Duration::from_secs(5)).unwrap();
    assert!(status.success());
    assert!(
        wait_until(Duration::from_secs(5), || engine
            .session(target.pid())
            .is_none()),
        "session should be cleaned up after process exit"
    );

    let events = mock.events();
    assert!(
        events.contains(&ProxyEvent::Socks5Auth {
            username: "user".into(),
            accepted: true
        }),
        "events: {events:?}"
    );
    assert!(
        events.contains(&ProxyEvent::Socks5Connect {
            target: "proxy-e2e.invalid:9001".into()
        }),
        "events: {events:?}"
    );
    assert!(
        wait_for_log(&engine, "TCP proxy-e2e.invalid:9001"),
        "logs:\n{:#?}",
        engine.logs_since(0)
    );
}

#[test]
fn http_connect_tcp_with_auth() {
    let dir = TempDir::new("http-connect");
    let mock = MockProxy::start(MockConfig {
        http_credentials: Some(("huser".into(), "hpass".into())),
        ..Default::default()
    })
    .unwrap();
    let engine = engine_with(&dir, false);
    let profile_id = add_http(&engine, &mock, "huser", "hpass");

    let mut target = TargetProcess::spawn(
        Path::new(target_exe()),
        &["one", "tcp", "proxy-http.invalid", "9443"],
    )
    .unwrap();
    target.expect_line(READY_TIMEOUT, "READY").unwrap();
    engine.inject_process(target.pid(), &profile_id).unwrap();
    wait_active(&engine, target.pid()).unwrap();

    target.send_line("go").unwrap();
    let result = target.next_line(RESULT_TIMEOUT).unwrap();
    assert!(
        result.starts_with("RESULT OK"),
        "unexpected result: {result}\nlogs:\n{:#?}",
        engine.logs_since(0)
    );
    let status = target.wait_exit(Duration::from_secs(5)).unwrap();
    assert!(status.success());

    let events = mock.events();
    assert!(
        events.contains(&ProxyEvent::HttpConnect {
            authority: "proxy-http.invalid:9443".into(),
            authorized: true
        }),
        "events: {events:?}"
    );
    assert!(
        wait_for_log(&engine, "TCP proxy-http.invalid:9443"),
        "logs:\n{:#?}",
        engine.logs_since(0)
    );
}

#[test]
fn socks5_udp_connected_ip_literal() {
    let dir = TempDir::new("udp-ip");
    let mock = MockProxy::start(MockConfig::default()).unwrap();
    let engine = engine_with(&dir, false);
    let profile_id = add_socks5(&engine, &mock, "", "");

    let mut target = TargetProcess::spawn(
        Path::new(target_exe()),
        &["one", "udp", "192.0.2.10", "9999"],
    )
    .unwrap();
    target.expect_line(READY_TIMEOUT, "READY").unwrap();
    engine.inject_process(target.pid(), &profile_id).unwrap();
    wait_active(&engine, target.pid()).unwrap();

    target.send_line("go").unwrap();
    let result = target.next_line(RESULT_TIMEOUT).unwrap();
    assert!(
        result.starts_with("RESULT OK"),
        "unexpected result: {result}\nlogs:\n{:#?}",
        engine.logs_since(0)
    );
    let status = target.wait_exit(Duration::from_secs(5)).unwrap();
    assert!(status.success());

    let events = mock.events();
    assert!(
        events.contains(&ProxyEvent::Socks5UdpAssociate),
        "events: {events:?}"
    );
    assert!(
        events.iter().any(|e| matches!(
            e,
            ProxyEvent::Socks5UdpDatagram { target, payload }
                if target == "192.0.2.10:9999" && payload == b"ping"
        )),
        "events: {events:?}"
    );
}

#[test]
fn socks5_udp_with_remote_dns() {
    let dir = TempDir::new("udp-domain");
    let mock = MockProxy::start(MockConfig::default()).unwrap();
    let engine = engine_with(&dir, false);
    let profile_id = add_socks5(&engine, &mock, "", "");

    let mut target = TargetProcess::spawn(
        Path::new(target_exe()),
        &["one", "udp", "udp-e2e.invalid", "5353"],
    )
    .unwrap();
    target.expect_line(READY_TIMEOUT, "READY").unwrap();
    engine.inject_process(target.pid(), &profile_id).unwrap();
    wait_active(&engine, target.pid()).unwrap();

    target.send_line("go").unwrap();
    let result = target.next_line(RESULT_TIMEOUT).unwrap();
    assert!(
        result.starts_with("RESULT OK"),
        "unexpected result: {result}\nlogs:\n{:#?}",
        engine.logs_since(0)
    );
    let status = target.wait_exit(Duration::from_secs(5)).unwrap();
    assert!(status.success());

    let events = mock.events();
    assert!(
        events.iter().any(|e| matches!(
            e,
            ProxyEvent::Socks5UdpDatagram { target, payload }
                if target == "udp-e2e.invalid:5353" && payload == b"ping"
        )),
        "events: {events:?}"
    );
}

#[test]
fn stop_disables_and_enable_resumes_without_reinjecting() {
    let dir = TempDir::new("disable-enable");
    let mock = MockProxy::start(MockConfig::default()).unwrap();
    let engine = engine_with(&dir, false);
    let profile_id = add_socks5(&engine, &mock, "", "");

    let mut target = TargetProcess::spawn(
        Path::new(target_exe()),
        &[
            "multi",
            "tcp",
            "first-e2e.invalid",
            "9001",
            "second-e2e.invalid",
            "9002",
            "third-e2e.invalid",
            "9003",
        ],
    )
    .unwrap();
    target.expect_line(READY_TIMEOUT, "READY").unwrap();
    engine.inject_process(target.pid(), &profile_id).unwrap();
    wait_active(&engine, target.pid()).unwrap();

    // First operation goes through the proxy.
    target.send_line("go").unwrap();
    let result1 = target.next_line(RESULT_TIMEOUT).unwrap();
    assert!(
        result1.starts_with("RESULT1 OK"),
        "unexpected result1: {result1}\nlogs:\n{:#?}",
        engine.logs_since(0)
    );
    target.expect_line(READY_TIMEOUT, "READY").unwrap();
    let base = module_base(target.pid(), HOOK_MODULE).expect("hook DLL loaded while proxying");

    // Stop: pause proxying, but the hook DLL stays resident (inject once).
    engine.stop_process(target.pid()).unwrap();
    assert_eq!(
        engine.session(target.pid()).map(|s| s.state),
        Some(SessionState::Disabled)
    );
    assert_eq!(
        module_base(target.pid(), HOOK_MODULE),
        Some(base),
        "stopping must keep the hook DLL resident"
    );

    // Second operation must bypass the paused hook and fail locally because
    // `second-e2e.invalid` cannot be resolved without remote DNS.
    target.send_line("go").unwrap();
    let result2 = target.next_line(RESULT_TIMEOUT).unwrap();
    assert!(
        result2.starts_with("RESULT2 FAIL"),
        "expected failure after disable, got: {result2}"
    );
    target.expect_line(READY_TIMEOUT, "READY").unwrap();

    // Enable again: reuses the existing resident hook, no second injection.
    engine.inject_process(target.pid(), &profile_id).unwrap();
    wait_active(&engine, target.pid()).unwrap();
    assert_eq!(
        module_base(target.pid(), HOOK_MODULE),
        Some(base),
        "re-enabling must reuse the same loaded module"
    );
    target.send_line("go").unwrap();
    let result3 = target.next_line(RESULT_TIMEOUT).unwrap();
    assert!(
        result3.starts_with("RESULT3 OK"),
        "unexpected result3: {result3}\nlogs:\n{:#?}",
        engine.logs_since(0)
    );
    let status = target.wait_exit(Duration::from_secs(5)).unwrap();
    assert!(status.success());

    let connects: Vec<String> = mock
        .events()
        .into_iter()
        .filter_map(|event| match event {
            ProxyEvent::Socks5Connect { target } => Some(target),
            _ => None,
        })
        .collect();
    assert_eq!(
        connects,
        vec![
            "first-e2e.invalid:9001".to_string(),
            "third-e2e.invalid:9003".to_string()
        ],
        "only enabled operations may reach the proxy"
    );
}

/// A resident hook keeps proxying with its last config when PProxy exits, and
/// a fresh engine attaches to it again without injecting another time.
#[test]
fn engine_reattaches_to_resident_hook_after_restart() {
    let dir = TempDir::new("reattach");
    let mock = MockProxy::start(MockConfig::default()).unwrap();
    let mut target = TargetProcess::spawn(
        Path::new(target_exe()),
        &[
            "multi",
            "tcp",
            "before-restart.invalid",
            "9001",
            "while-detached.invalid",
            "9002",
            "after-reattach.invalid",
            "9003",
        ],
    )
    .unwrap();
    target.expect_line(READY_TIMEOUT, "READY").unwrap();

    let engine1 = engine_with(&dir, false);
    let profile_id = add_socks5(&engine1, &mock, "", "");
    engine1.inject_process(target.pid(), &profile_id).unwrap();
    wait_active(&engine1, target.pid()).unwrap();
    let base = module_base(target.pid(), HOOK_MODULE).expect("hook DLL loaded");

    target.send_line("go").unwrap();
    let result1 = target.next_line(RESULT_TIMEOUT).unwrap();
    assert!(
        result1.starts_with("RESULT1 OK"),
        "unexpected result1: {result1}\nlogs:\n{:#?}",
        engine1.logs_since(0)
    );
    target.expect_line(READY_TIMEOUT, "READY").unwrap();

    // Simulate PProxy exiting / crashing: pipes close, hook stays resident.
    engine1.shutdown();
    drop(engine1);

    // While no PProxy is connected, the resident hook keeps its last config.
    target.send_line("go").unwrap();
    let result2 = target.next_line(RESULT_TIMEOUT).unwrap();
    assert!(
        result2.starts_with("RESULT2 OK"),
        "resident hook should stay active while PProxy is gone: {result2}"
    );
    target.expect_line(READY_TIMEOUT, "READY").unwrap();

    // A new PProxy instance loads the same config and reattaches.
    let engine2 = engine_with(&dir, false);
    engine2.discover_existing_sessions();
    wait_active(&engine2, target.pid()).unwrap();
    assert_eq!(
        module_base(target.pid(), HOOK_MODULE),
        Some(base),
        "reattaching must not reload the hook DLL"
    );

    target.send_line("go").unwrap();
    let result3 = target.next_line(RESULT_TIMEOUT).unwrap();
    assert!(
        result3.starts_with("RESULT3 OK"),
        "unexpected result3: {result3}\nlogs:\n{:#?}",
        engine2.logs_since(0)
    );
    let status = target.wait_exit(Duration::from_secs(5)).unwrap();
    assert!(status.success());
    assert!(
        wait_until(Duration::from_secs(5), || engine2
            .session(target.pid())
            .is_none()),
        "session should be cleaned up after process exit"
    );
    let connects = mock
        .events()
        .into_iter()
        .filter(|e| matches!(e, ProxyEvent::Socks5Connect { .. }))
        .count();
    assert_eq!(connects, 3);
}

/// 32-bit (WOW64) target: resolves the 32-bit kernel32 exports through the
/// helper, injects the x86 hook DLL, proxies traffic, disables/enables via the
/// resident hook without unloading it.
#[test]
fn wow64_x86_target_injects_proxies_toggles_and_unloads() {
    let dir = TempDir::new("wow64");
    let mock = MockProxy::start(MockConfig::default()).unwrap();
    let engine = Engine::new(EngineOptions {
        config_path: dir.0.join("config.json"),
        enable_watcher: false,
        watcher_interval: Duration::from_millis(150),
        handshake_timeout: Duration::from_secs(10),
        hook_dll_x64: Some(hook_dll_path_for_tests()),
        hook_dll_x86: Some(x86_hook_dll_path_for_tests()),
        wow64_helper: Some(x86_wow64_helper_path_for_tests()),
        ..Default::default()
    });
    let profile_id = add_socks5(&engine, &mock, "", "");

    let mut target = TargetProcess::spawn(
        &x86_test_target_path(),
        &[
            "multi",
            "tcp",
            "wow64-first.invalid",
            "9001",
            "wow64-second.invalid",
            "9002",
            "wow64-third.invalid",
            "9003",
            "wow64-fourth.invalid",
            "9004",
        ],
    )
    .unwrap();
    target.expect_line(READY_TIMEOUT, "READY").unwrap();
    let info = process_info(target.pid()).expect("x86 target process info");
    assert_eq!(info.arch, Arch::X86, "test target must be 32-bit");

    engine.inject_process(target.pid(), &profile_id).unwrap();
    wait_active(&engine, target.pid()).unwrap();
    let base = module_base(target.pid(), HOOK_MODULE).expect("x86 hook DLL loaded");

    target.send_line("go").unwrap();
    let result1 = match target.next_line(RESULT_TIMEOUT) {
        Ok(line) => line,
        Err(err) => panic!("{err}\nlogs:\n{:#?}", engine.logs_since(0)),
    };
    assert!(
        result1.starts_with("RESULT1 OK"),
        "unexpected result1: {result1}\nlogs:\n{:#?}",
        engine.logs_since(0)
    );
    target.expect_line(READY_TIMEOUT, "READY").unwrap();

    engine.stop_process(target.pid()).unwrap();
    assert_eq!(
        engine.session(target.pid()).map(|s| s.state),
        Some(SessionState::Disabled)
    );
    assert_eq!(
        module_base(target.pid(), HOOK_MODULE),
        Some(base),
        "x86 hook DLL must stay loaded after stop_process"
    );

    target.send_line("go").unwrap();
    let result2 = target.next_line(RESULT_TIMEOUT).unwrap();
    assert!(
        result2.starts_with("RESULT2 FAIL"),
        "expected failure after disable, got: {result2}"
    );
    target.expect_line(READY_TIMEOUT, "READY").unwrap();

    engine.inject_process(target.pid(), &profile_id).unwrap();
    wait_active(&engine, target.pid()).unwrap();
    assert_eq!(module_base(target.pid(), HOOK_MODULE), Some(base));

    target.send_line("go").unwrap();
    let result3 = target.next_line(RESULT_TIMEOUT).unwrap();
    assert!(
        result3.starts_with("RESULT3 OK"),
        "unexpected result3: {result3}\nlogs:\n{:#?}",
        engine.logs_since(0)
    );
    target.expect_line(READY_TIMEOUT, "READY").unwrap();

    // 32-bit hook DLL must unload safely as well.
    engine.unload_process(target.pid()).unwrap();
    assert!(
        hook_module_base(target.pid()).is_none(),
        "x86 hook DLL must be unmapped after unload"
    );
    assert!(engine.session(target.pid()).is_none());
    target.send_line("go").unwrap();
    let result4 = target.next_line(RESULT_TIMEOUT).unwrap();
    assert!(
        result4.starts_with("RESULT4 FAIL"),
        "expected failure after x86 unload, got: {result4}\nlogs:\n{:#?}",
        engine.logs_since(0)
    );
    let status = target.wait_exit(Duration::from_secs(5)).unwrap();
    assert!(status.success());
    let connects = mock
        .events()
        .into_iter()
        .filter(|e| matches!(e, ProxyEvent::Socks5Connect { .. }))
        .count();
    assert_eq!(connects, 2, "first and third operations reach the proxy");
}

#[test]
fn remote_dns_disabled_leaves_resolution_local() {
    let dir = TempDir::new("local-dns");
    let mock = MockProxy::start(MockConfig::default()).unwrap();
    let engine = engine_with(&dir, false);
    let profile_id = add_socks5(&engine, &mock, "", "");

    let mut settings = engine.config().settings;
    settings.remote_dns = false;
    engine.set_settings(settings).unwrap();

    let mut target = TargetProcess::spawn(
        Path::new(target_exe()),
        &["one", "tcp", "local-dns-e2e.invalid", "9001"],
    )
    .unwrap();
    target.expect_line(READY_TIMEOUT, "READY").unwrap();
    engine.inject_process(target.pid(), &profile_id).unwrap();
    wait_active(&engine, target.pid()).unwrap();

    target.send_line("go").unwrap();
    let result = target.next_line(Duration::from_secs(20)).unwrap();
    assert!(
        result.starts_with("RESULT FAIL"),
        "expected local DNS failure, got: {result}"
    );
    let status = target.wait_exit(Duration::from_secs(5)).unwrap();
    assert!(status.success());
    assert!(
        !mock
            .events()
            .iter()
            .any(|e| matches!(e, ProxyEvent::Socks5Connect { .. })),
        "proxy must not be contacted when remote DNS is disabled: {:?}",
        mock.events()
    );
}

#[test]
fn auto_inject_rule_injects_once_and_does_not_reenable_paused_process() {
    let dir = TempDir::new("auto-inject");
    let mock = MockProxy::start(MockConfig::default()).unwrap();
    let engine = engine_with(&dir, true);
    let profile_id = add_socks5(&engine, &mock, "", "");

    // Use a uniquely named copy of the target so rules can't collide with
    // other tests running in parallel.
    let copied = dir
        .0
        .join(format!("pproxy-watch-{}.exe", std::process::id()));
    std::fs::copy(target_exe(), &copied).unwrap();
    let watch_name = copied.file_name().unwrap().to_string_lossy().to_string();
    engine.upsert_rule(&watch_name, &profile_id, true).unwrap();

    let mut target = TargetProcess::spawn(
        &copied,
        &[
            "multi",
            "tcp",
            "auto-e2e.invalid",
            "9001",
            "auto-e2e-paused.invalid",
            "9002",
        ],
    )
    .unwrap();
    target.expect_line(READY_TIMEOUT, "READY").unwrap();
    // No manual inject call: the watcher should pick up the rule.
    wait_active(&engine, target.pid()).unwrap();

    // Several watcher ticks must not inject the same process again.
    std::thread::sleep(Duration::from_millis(600));
    let inject_logs = |engine: &Engine| {
        engine
            .logs_since(0)
            .into_iter()
            .filter(|entry| entry.message.contains("自动注入 hook"))
            .count()
    };
    assert_eq!(
        inject_logs(&engine),
        1,
        "watcher must inject exactly once: {:#?}",
        engine.logs_since(0)
    );

    target.send_line("go").unwrap();
    let result = target.next_line(RESULT_TIMEOUT).unwrap();
    assert!(
        result.starts_with("RESULT1 OK"),
        "unexpected result: {result}\nlogs:\n{:#?}",
        engine.logs_since(0)
    );
    target.expect_line(READY_TIMEOUT, "READY").unwrap();
    let base = module_base(target.pid(), HOOK_MODULE).expect("hook DLL loaded");

    // Pausing must stick even though the auto-inject rule still matches the
    // running process (the resident session is skipped by the watcher).
    engine.stop_process(target.pid()).unwrap();
    assert_eq!(
        engine.session(target.pid()).map(|s| s.state),
        Some(SessionState::Disabled)
    );
    std::thread::sleep(Duration::from_millis(600));
    assert_eq!(
        engine.session(target.pid()).map(|s| s.state),
        Some(SessionState::Disabled),
        "watcher must not auto-resume a paused process"
    );
    assert_eq!(inject_logs(&engine), 1);
    assert_eq!(module_base(target.pid(), HOOK_MODULE), Some(base));

    target.send_line("go").unwrap();
    let result2 = target.next_line(RESULT_TIMEOUT).unwrap();
    assert!(
        result2.starts_with("RESULT2 FAIL"),
        "paused process should bypass the proxy: {result2}"
    );
    let status = target.wait_exit(Duration::from_secs(5)).unwrap();
    assert!(status.success());
    let connects: Vec<String> = mock
        .events()
        .into_iter()
        .filter_map(|event| match event {
            ProxyEvent::Socks5Connect { target } => Some(target),
            _ => None,
        })
        .collect();
    assert_eq!(connects, vec!["auto-e2e.invalid:9001".to_string()]);
}

#[test]
fn apply_rule_now_reenables_paused_resident_hook_and_switches_egress() {
    let dir = TempDir::new("apply-rule-now");
    let mock_a = MockProxy::start(MockConfig::default()).unwrap();
    let mock_b = MockProxy::start(MockConfig::default()).unwrap();
    let engine = engine_with(&dir, false);
    let profile_a = add_socks5(&engine, &mock_a, "", "");
    let profile_b = engine
        .add_profile(ProxyProfile::new(
            "mock-socks5-b",
            ProxyProtocol::Socks5,
            "127.0.0.1",
            mock_b.addr().port(),
            "",
            "",
        ))
        .unwrap();

    // Unique executable name so the rule matches only this target.
    let copied = dir
        .0
        .join(format!("pproxy-ruleapply-{}.exe", std::process::id()));
    std::fs::copy(target_exe(), &copied).unwrap();
    let rule_name = copied.file_name().unwrap().to_string_lossy().to_string();

    let mut target = TargetProcess::spawn(
        &copied,
        &[
            "multi",
            "tcp",
            "rule-apply-a.invalid",
            "9001",
            "rule-apply-b.invalid",
            "9002",
        ],
    )
    .unwrap();
    target.expect_line(READY_TIMEOUT, "READY").unwrap();

    // Inject, then pause so the hook is resident but Disabled (simulates an
    // already-running app that was paused before the rule was added).
    engine.inject_process(target.pid(), &profile_a).unwrap();
    wait_active(&engine, target.pid()).unwrap();
    let base = module_base(target.pid(), HOOK_MODULE).expect("hook DLL loaded");
    engine.stop_process(target.pid()).unwrap();
    assert_eq!(
        engine.session(target.pid()).map(|s| s.state),
        Some(SessionState::Disabled)
    );

    // Adding a rule for the running app and applying it must re-enable the
    // resident hook without injecting the DLL again.
    engine.upsert_rule(&rule_name, &profile_b, true).unwrap();
    let outcome = engine.apply_rule_now(&rule_name);
    assert_eq!(outcome.matched, 1, "outcome: {outcome:?}");
    assert_eq!(outcome.activated, 1, "outcome: {outcome:?}");
    assert_eq!(outcome.updated, 0, "outcome: {outcome:?}");
    assert_eq!(outcome.failed, 0, "outcome: {outcome:?}");
    wait_active(&engine, target.pid()).unwrap();
    assert_eq!(module_base(target.pid(), HOOK_MODULE), Some(base));
    assert!(
        !engine
            .logs_since(0)
            .iter()
            .any(|entry| entry.message.contains("自动注入 hook")),
        "must reuse the resident hook, logs:\n{:#?}",
        engine.logs_since(0)
    );
    assert_eq!(
        engine.session(target.pid()).map(|s| s.profile_id),
        Some(profile_b.clone())
    );

    target.send_line("go").unwrap();
    let result = target.next_line(RESULT_TIMEOUT).unwrap();
    assert!(
        result.starts_with("RESULT1 OK"),
        "unexpected result: {result}\nlogs:\n{:#?}",
        engine.logs_since(0)
    );
    target.expect_line(READY_TIMEOUT, "READY").unwrap();

    // Changing the rule's egress while the app stays running pushes an
    // Update to the live session without re-enabling or re-injecting.
    engine.upsert_rule(&rule_name, &profile_a, true).unwrap();
    let outcome = engine.apply_rule_now(&rule_name);
    assert_eq!(outcome.matched, 1, "outcome: {outcome:?}");
    assert_eq!(outcome.activated, 0, "outcome: {outcome:?}");
    assert_eq!(outcome.updated, 1, "outcome: {outcome:?}");
    assert_eq!(outcome.failed, 0, "outcome: {outcome:?}");
    assert_eq!(
        engine.session(target.pid()).map(|s| s.profile_id),
        Some(profile_a.clone())
    );
    // Let the hook's command thread apply the Update before the next request.
    std::thread::sleep(Duration::from_millis(150));

    target.send_line("go").unwrap();
    let result2 = target.next_line(RESULT_TIMEOUT).unwrap();
    assert!(
        result2.starts_with("RESULT2 OK"),
        "unexpected result: {result2}\nlogs:\n{:#?}",
        engine.logs_since(0)
    );
    let status = target.wait_exit(Duration::from_secs(5)).unwrap();
    assert!(status.success());

    let connects = |mock: &MockProxy| -> Vec<String> {
        mock.events()
            .into_iter()
            .filter_map(|event| match event {
                ProxyEvent::Socks5Connect { target } => Some(target),
                _ => None,
            })
            .collect()
    };
    assert_eq!(
        connects(&mock_a),
        vec!["rule-apply-b.invalid:9002".to_string()],
        "second step should use egress A after the rule was switched"
    );
    assert_eq!(
        connects(&mock_b),
        vec!["rule-apply-a.invalid:9001".to_string()],
        "first step should use egress B from the newly applied rule"
    );
}

#[test]
fn apply_rule_now_handles_running_instances_with_and_without_resident_hook() {
    let dir = TempDir::new("apply-rule-running");
    let mock = MockProxy::start(MockConfig::default()).unwrap();
    let engine = engine_with(&dir, false);
    let profile_id = add_socks5(&engine, &mock, "", "");

    let copied = dir
        .0
        .join(format!("pproxy-running-{}.exe", std::process::id()));
    std::fs::copy(target_exe(), &copied).unwrap();
    let rule_name = copied.file_name().unwrap().to_string_lossy().to_string();

    // Two instances of the same executable: one already has a resident hook
    // (paused), the other has never been touched.
    let mut paused =
        TargetProcess::spawn(&copied, &["one", "tcp", "running-paused.invalid", "9001"]).unwrap();
    let mut fresh =
        TargetProcess::spawn(&copied, &["one", "tcp", "running-fresh.invalid", "9002"]).unwrap();
    paused.expect_line(READY_TIMEOUT, "READY").unwrap();
    fresh.expect_line(READY_TIMEOUT, "READY").unwrap();

    engine.inject_process(paused.pid(), &profile_id).unwrap();
    wait_active(&engine, paused.pid()).unwrap();
    let paused_base = module_base(paused.pid(), HOOK_MODULE).expect("hook DLL loaded");
    engine.stop_process(paused.pid()).unwrap();
    assert_eq!(
        engine.session(paused.pid()).map(|s| s.state),
        Some(SessionState::Disabled)
    );
    assert!(
        engine.session(fresh.pid()).is_none(),
        "fresh instance must not be injected yet"
    );

    engine.upsert_rule(&rule_name, &profile_id, true).unwrap();
    let outcome = engine.apply_rule_now(&rule_name);
    assert_eq!(outcome.matched, 2, "outcome: {outcome:?}");
    assert_eq!(outcome.activated, 2, "outcome: {outcome:?}");
    assert_eq!(outcome.updated, 0, "outcome: {outcome:?}");
    assert_eq!(outcome.failed, 0, "outcome: {outcome:?}");

    wait_active(&engine, paused.pid()).unwrap();
    wait_active(&engine, fresh.pid()).unwrap();
    assert_eq!(
        module_base(paused.pid(), HOOK_MODULE),
        Some(paused_base),
        "paused instance must reuse its resident hook"
    );
    assert!(
        module_base(fresh.pid(), HOOK_MODULE).is_some(),
        "fresh instance should now have the hook loaded"
    );

    let logs = engine.logs_since(0);
    assert!(
        logs.iter()
            .any(|entry| entry.pid == Some(paused.pid()) && entry.message.contains("自动启用代理")),
        "paused instance should be re-enabled: {logs:#?}"
    );
    assert!(
        !logs.iter().any(|entry| entry.pid == Some(paused.pid())
            && entry.message.contains("自动注入 hook")),
        "paused instance must not be injected again: {logs:#?}"
    );
    assert!(
        logs.iter()
            .any(|entry| entry.pid == Some(fresh.pid()) && entry.message.contains("自动注入 hook")),
        "fresh instance should be injected once: {logs:#?}"
    );

    paused.send_line("go").unwrap();
    let result = paused.next_line(RESULT_TIMEOUT).unwrap();
    assert!(
        result.starts_with("RESULT OK"),
        "unexpected paused result: {result}\nlogs:\n{:#?}",
        engine.logs_since(0)
    );
    fresh.send_line("go").unwrap();
    let result = fresh.next_line(RESULT_TIMEOUT).unwrap();
    assert!(
        result.starts_with("RESULT OK"),
        "unexpected fresh result: {result}\nlogs:\n{:#?}",
        engine.logs_since(0)
    );
    assert!(paused.wait_exit(Duration::from_secs(5)).unwrap().success());
    assert!(fresh.wait_exit(Duration::from_secs(5)).unwrap().success());

    let connects: Vec<String> = mock
        .events()
        .into_iter()
        .filter_map(|event| match event {
            ProxyEvent::Socks5Connect { target } => Some(target),
            _ => None,
        })
        .collect();
    assert!(connects.contains(&"running-paused.invalid:9001".to_string()));
    assert!(connects.contains(&"running-fresh.invalid:9002".to_string()));
}

#[test]
fn apply_rules_now_respects_auto_inject_switches() {
    let dir = TempDir::new("apply-rule-switches");
    let mock = MockProxy::start(MockConfig::default()).unwrap();
    let engine = engine_with(&dir, false);
    let profile_id = add_socks5(&engine, &mock, "", "");

    let copied_a = dir
        .0
        .join(format!("pproxy-switch-a-{}.exe", std::process::id()));
    let copied_b = dir
        .0
        .join(format!("pproxy-switch-b-{}.exe", std::process::id()));
    std::fs::copy(target_exe(), &copied_a).unwrap();
    std::fs::copy(target_exe(), &copied_b).unwrap();
    let name_a = copied_a.file_name().unwrap().to_string_lossy().to_string();
    let name_b = copied_b.file_name().unwrap().to_string_lossy().to_string();

    let mut target_a =
        TargetProcess::spawn(&copied_a, &["one", "tcp", "switch-a.invalid", "9001"]).unwrap();
    let mut target_b =
        TargetProcess::spawn(&copied_b, &["one", "tcp", "switch-b.invalid", "9002"]).unwrap();
    target_a.expect_line(READY_TIMEOUT, "READY").unwrap();
    target_b.expect_line(READY_TIMEOUT, "READY").unwrap();

    // Global auto-inject off: neither rule applies, even if the rule itself
    // has auto_inject enabled.
    let mut settings = engine.config().settings;
    settings.auto_inject = false;
    engine.set_settings(settings).unwrap();
    engine.upsert_rule(&name_a, &profile_id, true).unwrap();
    engine.upsert_rule(&name_b, &profile_id, false).unwrap();

    let outcome = engine.apply_rules_now();
    assert_eq!(outcome.matched, 0, "outcome: {outcome:?}");
    assert_eq!(outcome.activated, 0, "outcome: {outcome:?}");
    assert!(engine.session(target_a.pid()).is_none());
    assert!(engine.session(target_b.pid()).is_none());

    // Global switch on: only the rule with auto_inject enabled is applied.
    let mut settings = engine.config().settings;
    settings.auto_inject = true;
    engine.set_settings(settings).unwrap();
    let outcome = engine.apply_rule_now(&name_b);
    assert_eq!(outcome.matched, 0, "outcome: {outcome:?}");
    assert!(engine.session(target_b.pid()).is_none());

    let outcome = engine.apply_rule_now(&name_a);
    assert_eq!(outcome.matched, 1, "outcome: {outcome:?}");
    assert_eq!(outcome.activated, 1, "outcome: {outcome:?}");
    assert_eq!(outcome.failed, 0, "outcome: {outcome:?}");
    wait_active(&engine, target_a.pid()).unwrap();
    assert!(engine.session(target_b.pid()).is_none());

    // Turning the second rule's auto_inject on and applying all rules must
    // inject B while leaving the already-active A alone.
    engine.upsert_rule(&name_b, &profile_id, true).unwrap();
    let outcome = engine.apply_rules_now();
    assert_eq!(outcome.matched, 2, "outcome: {outcome:?}");
    assert_eq!(outcome.activated, 1, "outcome: {outcome:?}");
    assert_eq!(outcome.updated, 0, "outcome: {outcome:?}");
    assert_eq!(outcome.failed, 0, "outcome: {outcome:?}");
    wait_active(&engine, target_a.pid()).unwrap();
    wait_active(&engine, target_b.pid()).unwrap();

    target_a.send_line("go").unwrap();
    let result = target_a.next_line(RESULT_TIMEOUT).unwrap();
    assert!(
        result.starts_with("RESULT OK"),
        "unexpected result A: {result}\nlogs:\n{:#?}",
        engine.logs_since(0)
    );
    target_b.send_line("go").unwrap();
    let result = target_b.next_line(RESULT_TIMEOUT).unwrap();
    assert!(
        result.starts_with("RESULT OK"),
        "unexpected result B: {result}\nlogs:\n{:#?}",
        engine.logs_since(0)
    );
    assert!(
        target_a
            .wait_exit(Duration::from_secs(5))
            .unwrap()
            .success()
    );
    assert!(
        target_b
            .wait_exit(Duration::from_secs(5))
            .unwrap()
            .success()
    );

    let connects: Vec<String> = mock
        .events()
        .into_iter()
        .filter_map(|event| match event {
            ProxyEvent::Socks5Connect { target } => Some(target),
            _ => None,
        })
        .collect();
    assert!(connects.contains(&"switch-a.invalid:9001".to_string()));
    assert!(connects.contains(&"switch-b.invalid:9002".to_string()));
}

#[test]
fn unload_restores_target_and_supports_repeated_inject_unload_cycles() {
    let dir = TempDir::new("unload-cycle");
    let mock = MockProxy::start(MockConfig::default()).unwrap();
    let engine = engine_with(&dir, false);
    let profile_id = add_socks5(&engine, &mock, "", "");

    let copied = dir
        .0
        .join(format!("pproxy-unload-{}.exe", std::process::id()));
    std::fs::copy(target_exe(), &copied).unwrap();
    let mut target = TargetProcess::spawn(
        &copied,
        &[
            "multi",
            "tcp",
            "cycle-1.invalid",
            "9001",
            "cycle-2.invalid",
            "9002",
            "cycle-3.invalid",
            "9003",
            "cycle-4.invalid",
            "9004",
            "cycle-5.invalid",
            "9005",
            "cycle-6.invalid",
            "9006",
        ],
    )
    .unwrap();
    target.expect_line(READY_TIMEOUT, "READY").unwrap();
    let pid = target.pid();

    // Cycle 1: inject → proxy → unload while active → direct failure.
    engine.inject_process(pid, &profile_id).unwrap();
    wait_active(&engine, pid).unwrap();
    assert!(hook_module_base(pid).is_some());
    target.send_line("go").unwrap();
    let result = target.next_line(RESULT_TIMEOUT).unwrap();
    assert!(result.starts_with("RESULT1 OK"), "result: {result}");
    target.expect_line(READY_TIMEOUT, "READY").unwrap();

    if let Err(err) = engine.unload_process(pid) {
        panic!("unload failed: {err}\nlogs:\n{:#?}", engine.logs_since(0));
    }
    assert!(
        hook_module_base(pid).is_none(),
        "hook DLL must be unmapped after unload"
    );
    assert!(engine.session(pid).is_none(), "session must be removed");
    // Double cleanup must be idempotent.
    engine.unload_process(pid).unwrap();
    assert!(process_info(pid).is_some(), "target must remain alive");
    target.send_line("go").unwrap();
    let result = target.next_line(RESULT_TIMEOUT).unwrap();
    assert!(
        result.starts_with("RESULT2 FAIL"),
        "after unload the request must bypass the hook and fail locally: {result}"
    );
    target.expect_line(READY_TIMEOUT, "READY").unwrap();

    // Cycle 2: re-inject the same process → proxy → pause → unload.
    engine.inject_process(pid, &profile_id).unwrap();
    wait_active(&engine, pid).unwrap();
    assert!(hook_module_base(pid).is_some());
    target.send_line("go").unwrap();
    let result = target.next_line(RESULT_TIMEOUT).unwrap();
    assert!(
        result.starts_with("RESULT3 OK"),
        "re-injected hook should proxy again: {result}\nlogs:\n{:#?}",
        engine.logs_since(0)
    );
    target.expect_line(READY_TIMEOUT, "READY").unwrap();

    engine.stop_process(pid).unwrap();
    assert_eq!(
        engine.session(pid).map(|s| s.state),
        Some(SessionState::Disabled)
    );
    engine.unload_process(pid).unwrap();
    assert!(
        hook_module_base(pid).is_none(),
        "paused hook must unload cleanly too"
    );
    assert!(engine.session(pid).is_none());
    target.send_line("go").unwrap();
    let result = target.next_line(RESULT_TIMEOUT).unwrap();
    assert!(
        result.starts_with("RESULT4 FAIL"),
        "unloaded paused hook must leave target direct: {result}"
    );
    target.expect_line(READY_TIMEOUT, "READY").unwrap();

    // Cycle 3: inject again → proxy → unload while active one more time.
    engine.inject_process(pid, &profile_id).unwrap();
    wait_active(&engine, pid).unwrap();
    target.send_line("go").unwrap();
    let result = target.next_line(RESULT_TIMEOUT).unwrap();
    assert!(
        result.starts_with("RESULT5 OK"),
        "third injection should proxy again: {result}\nlogs:\n{:#?}",
        engine.logs_since(0)
    );
    target.expect_line(READY_TIMEOUT, "READY").unwrap();

    engine.unload_process(pid).unwrap();
    assert!(hook_module_base(pid).is_none());
    target.send_line("go").unwrap();
    let result = target.next_line(RESULT_TIMEOUT).unwrap();
    assert!(
        result.starts_with("RESULT6 FAIL"),
        "final unload must restore direct behavior: {result}"
    );
    assert!(target.wait_exit(Duration::from_secs(5)).unwrap().success());
    assert!(process_info(pid).is_none());

    let connects: Vec<String> = mock
        .events()
        .into_iter()
        .filter_map(|event| match event {
            ProxyEvent::Socks5Connect { target } => Some(target),
            _ => None,
        })
        .collect();
    assert_eq!(
        connects,
        vec![
            "cycle-1.invalid:9001".to_string(),
            "cycle-3.invalid:9003".to_string(),
            "cycle-5.invalid:9005".to_string(),
        ]
    );
}

#[test]
fn unload_under_auto_inject_rule_is_not_reinjected_until_proxy_or_rule_reapplied() {
    let dir = TempDir::new("unload-rule");
    let mock = MockProxy::start(MockConfig::default()).unwrap();
    let engine = engine_with(&dir, true);
    let profile_id = add_socks5(&engine, &mock, "", "");

    let copied = dir
        .0
        .join(format!("pproxy-unload-rule-{}.exe", std::process::id()));
    std::fs::copy(target_exe(), &copied).unwrap();
    let rule_name = copied.file_name().unwrap().to_string_lossy().to_string();
    engine.upsert_rule(&rule_name, &profile_id, true).unwrap();

    let mut target = TargetProcess::spawn(
        &copied,
        &[
            "multi",
            "tcp",
            "unload-rule-1.invalid",
            "9001",
            "unload-rule-2.invalid",
            "9002",
            "unload-rule-3.invalid",
            "9003",
            "unload-rule-4.invalid",
            "9004",
            "unload-rule-5.invalid",
            "9005",
        ],
    )
    .unwrap();
    target.expect_line(READY_TIMEOUT, "READY").unwrap();
    let pid = target.pid();
    wait_active(&engine, pid).unwrap();
    target.send_line("go").unwrap();
    let result = target.next_line(RESULT_TIMEOUT).unwrap();
    assert!(result.starts_with("RESULT1 OK"), "result: {result}");
    target.expect_line(READY_TIMEOUT, "READY").unwrap();

    // Unload while the auto-inject rule still matches: the watcher must not
    // immediately re-inject the same running instance.
    engine.unload_process(pid).unwrap();
    assert!(hook_module_base(pid).is_none());
    assert!(engine.session(pid).is_none());
    std::thread::sleep(Duration::from_millis(700));
    assert!(
        hook_module_base(pid).is_none(),
        "auto-inject watcher must not re-inject an explicitly unloaded PID"
    );
    assert!(engine.session(pid).is_none());
    target.send_line("go").unwrap();
    let result = target.next_line(RESULT_TIMEOUT).unwrap();
    assert!(
        result.starts_with("RESULT2 FAIL"),
        "unloaded target should be direct until re-proxied: {result}"
    );
    target.expect_line(READY_TIMEOUT, "READY").unwrap();

    // Manual Proxy clears the suppression.
    engine.inject_process(pid, &profile_id).unwrap();
    wait_active(&engine, pid).unwrap();
    target.send_line("go").unwrap();
    let result = target.next_line(RESULT_TIMEOUT).unwrap();
    assert!(
        result.starts_with("RESULT3 OK"),
        "manual inject should clear suppression: {result}"
    );
    target.expect_line(READY_TIMEOUT, "READY").unwrap();

    // Unload again; explicit rule re-apply clears suppression and injects.
    engine.unload_process(pid).unwrap();
    assert!(hook_module_base(pid).is_none());
    std::thread::sleep(Duration::from_millis(400));
    assert!(hook_module_base(pid).is_none());
    target.send_line("go").unwrap();
    let result = target.next_line(RESULT_TIMEOUT).unwrap();
    assert!(
        result.starts_with("RESULT4 FAIL"),
        "second unload should be suppressed as well: {result}"
    );
    target.expect_line(READY_TIMEOUT, "READY").unwrap();

    let outcome = engine.apply_rule_now(&rule_name);
    assert_eq!(outcome.matched, 1, "outcome: {outcome:?}");
    assert_eq!(outcome.activated, 1, "outcome: {outcome:?}");
    wait_active(&engine, pid).unwrap();
    target.send_line("go").unwrap();
    let result = target.next_line(RESULT_TIMEOUT).unwrap();
    assert!(
        result.starts_with("RESULT5 OK"),
        "re-applying the rule should proxy again: {result}"
    );
    assert!(target.wait_exit(Duration::from_secs(5)).unwrap().success());
    assert!(wait_until(Duration::from_secs(3), || engine
        .session(pid)
        .is_none()));

    // A *new* process with the same executable name is not suppressed: the
    // rule's auto-inject must apply to the fresh PID.
    let mut relaunch = TargetProcess::spawn(
        &copied,
        &["one", "tcp", "unload-rule-relaunch.invalid", "9006"],
    )
    .unwrap();
    relaunch.expect_line(READY_TIMEOUT, "READY").unwrap();
    let relaunch_pid = relaunch.pid();
    assert_ne!(relaunch_pid, pid);
    wait_active(&engine, relaunch_pid).unwrap();
    relaunch.send_line("go").unwrap();
    let result = relaunch.next_line(RESULT_TIMEOUT).unwrap();
    assert!(
        result.starts_with("RESULT OK"),
        "relaunched process should be auto-injected: {result}\nlogs:\n{:#?}",
        engine.logs_since(0)
    );
    assert!(
        relaunch
            .wait_exit(Duration::from_secs(5))
            .unwrap()
            .success()
    );
    assert!(wait_until(Duration::from_secs(3), || engine
        .session(relaunch_pid)
        .is_none()));

    let connects: Vec<String> = mock
        .events()
        .into_iter()
        .filter_map(|event| match event {
            ProxyEvent::Socks5Connect { target } => Some(target),
            _ => None,
        })
        .collect();
    assert_eq!(
        connects,
        vec![
            "unload-rule-1.invalid:9001".to_string(),
            "unload-rule-3.invalid:9003".to_string(),
            "unload-rule-5.invalid:9005".to_string(),
            "unload-rule-relaunch.invalid:9006".to_string(),
        ]
    );
}

#[test]
fn unload_aborts_while_app_holds_fake_dns_result_then_succeeds_after_free() {
    let dir = TempDir::new("unload-dns-hold");
    let mock = MockProxy::start(MockConfig::default()).unwrap();
    let engine = engine_with(&dir, false);
    let profile_id = add_socks5(&engine, &mock, "", "");

    let mut target =
        TargetProcess::spawn(Path::new(target_exe()), &["dns-hold", "dns-hold.invalid"]).unwrap();
    target.expect_line(READY_TIMEOUT, "READY").unwrap();
    let pid = target.pid();
    engine.inject_process(pid, &profile_id).unwrap();
    wait_active(&engine, pid).unwrap();

    target.send_line("go").unwrap();
    let result = target.next_line(RESULT_TIMEOUT).unwrap();
    assert!(
        result.starts_with("RESULT1 OK"),
        "target should hold a fake getaddrinfo result: {result}\nlogs:\n{:#?}",
        engine.logs_since(0)
    );
    target.expect_line(READY_TIMEOUT, "READY").unwrap();

    // The application still owns a hook-allocated ADDRINFO pointer, so the
    // hook must refuse to unmap itself and restore the previous state.
    let err = engine
        .unload_process(pid)
        .expect_err("unload must abort while a fake DNS result is held");
    assert!(
        err.to_string().contains("中止") || err.to_string().contains("aborted"),
        "unexpected error: {err}"
    );
    assert!(
        hook_module_base(pid).is_some(),
        "aborted unload must leave the hook DLL mapped"
    );
    assert_eq!(
        engine.session(pid).map(|s| s.state),
        Some(SessionState::Active),
        "hook must restore its previous enabled state after abort"
    );

    // The restored hook still handles freeaddrinfo, and can then unload.
    target.send_line("go").unwrap();
    let result = target.next_line(RESULT_TIMEOUT).unwrap();
    assert!(
        result.starts_with("RESULT2 OK"),
        "freeaddrinfo should still work through the restored hook: {result}\nlogs:\n{:#?}",
        engine.logs_since(0)
    );
    assert!(target.wait_exit(Duration::from_secs(5)).unwrap().success());
    assert!(wait_until(Duration::from_secs(3), || engine
        .session(pid)
        .is_none()));

    // Target exited, so unload_process is a clean no-op (process gone).
    engine.unload_process(pid).unwrap();
}

#[test]
fn injection_failure_is_recorded_reported_and_cleared_on_rule_removal() {
    let dir = TempDir::new("inject-failure");
    let mock = MockProxy::start(MockConfig::default()).unwrap();
    let engine = Engine::new(EngineOptions {
        config_path: dir.0.join("config.json"),
        enable_watcher: false,
        watcher_interval: Duration::from_millis(150),
        handshake_timeout: Duration::from_secs(10),
        // Force a deterministic injection failure.
        hook_dll_x64: Some(dir.0.join("missing-hook.dll")),
        ..Default::default()
    });
    let profile_id = add_socks5(&engine, &mock, "", "");

    let copied = dir
        .0
        .join(format!("pproxy-fail-{}.exe", std::process::id()));
    std::fs::copy(target_exe(), &copied).unwrap();
    let rule_name = copied.file_name().unwrap().to_string_lossy().to_string();
    let mut target =
        TargetProcess::spawn(&copied, &["one", "tcp", "fail.invalid", "9001"]).unwrap();
    target.expect_line(READY_TIMEOUT, "READY").unwrap();
    let pid = target.pid();

    let err = engine.inject_process(pid, &profile_id).unwrap_err();
    assert!(
        err.to_string().contains("missing-hook.dll")
            || err.to_string().contains("找不到注入用 DLL"),
        "unexpected error: {err}"
    );
    assert!(engine.session(pid).is_none());
    let failures = engine.injection_failures();
    let message = failures
        .get(&pid)
        .unwrap_or_else(|| panic!("missing failure entry: {failures:?}"));
    assert!(
        message.contains("缺少 Hook DLL"),
        "UI failure message should be concise and non-technical: {message}"
    );
    assert!(
        engine
            .logs_since(0)
            .iter()
            .any(|entry| entry.message.contains("missing-hook.dll")),
        "technical failure detail should remain in logs: {:?}",
        engine.logs_since(0)
    );

    engine.upsert_rule(&rule_name, &profile_id, true).unwrap();
    let outcome = engine.apply_rule_now(&rule_name);
    assert_eq!(outcome.matched, 1, "outcome: {outcome:?}");
    assert_eq!(outcome.activated, 0, "outcome: {outcome:?}");
    assert_eq!(outcome.failed, 1, "outcome: {outcome:?}");
    assert!(engine.injection_failures().contains_key(&pid));

    // Deleting the rule clears its failure marker for that executable.
    engine.remove_rule(&rule_name).unwrap();
    assert!(
        !engine.injection_failures().contains_key(&pid),
        "removing the rule should clear failure state: {:?}",
        engine.injection_failures()
    );
    drop(target);
}

#[test]
fn unload_all_unloads_multiple_processes() {
    let dir = TempDir::new("unload-all");
    let mock = MockProxy::start(MockConfig::default()).unwrap();
    let engine = engine_with(&dir, false);
    let profile_id = add_socks5(&engine, &mock, "", "");

    let copied = dir
        .0
        .join(format!("pproxy-unload-all-{}.exe", std::process::id()));
    std::fs::copy(target_exe(), &copied).unwrap();
    let mut target_a =
        TargetProcess::spawn(&copied, &["one", "tcp", "unload-all-a.invalid", "9001"]).unwrap();
    let mut target_b =
        TargetProcess::spawn(&copied, &["one", "tcp", "unload-all-b.invalid", "9002"]).unwrap();
    target_a.expect_line(READY_TIMEOUT, "READY").unwrap();
    target_b.expect_line(READY_TIMEOUT, "READY").unwrap();

    engine.inject_process(target_a.pid(), &profile_id).unwrap();
    engine.inject_process(target_b.pid(), &profile_id).unwrap();
    wait_active(&engine, target_a.pid()).unwrap();
    wait_active(&engine, target_b.pid()).unwrap();
    assert!(hook_module_base(target_a.pid()).is_some());
    assert!(hook_module_base(target_b.pid()).is_some());

    let outcome = engine.unload_all();
    assert_eq!(outcome.unloaded, 2, "outcome: {outcome:?}");
    assert_eq!(outcome.failed, 0, "outcome: {outcome:?}");
    assert!(hook_module_base(target_a.pid()).is_none());
    assert!(hook_module_base(target_b.pid()).is_none());
    assert!(engine.sessions().is_empty());
    assert!(process_info(target_a.pid()).is_some());
    assert!(process_info(target_b.pid()).is_some());

    target_a.send_line("go").unwrap();
    let result = target_a.next_line(RESULT_TIMEOUT).unwrap();
    assert!(result.starts_with("RESULT FAIL"), "result A: {result}");
    target_b.send_line("go").unwrap();
    let result = target_b.next_line(RESULT_TIMEOUT).unwrap();
    assert!(result.starts_with("RESULT FAIL"), "result B: {result}");
    assert!(
        target_a
            .wait_exit(Duration::from_secs(5))
            .unwrap()
            .success()
    );
    assert!(
        target_b
            .wait_exit(Duration::from_secs(5))
            .unwrap()
            .success()
    );
}

const FAILURE_COOLDOWN_WAIT: Duration = Duration::from_millis(5_300);

#[test]
fn block_policy_blocks_when_proxy_offline_and_recovers_without_reinject() {
    let dir = TempDir::new("policy-block");
    let proxy_port = free_port();
    let lan = local_lan_ipv4().expect("non-loopback LAN IPv4");
    let lan_text = lan.to_string();
    let dest_port = free_port();
    let dest_port_text = dest_port.to_string();
    let dest = format!("{lan}:{dest_port}");
    let engine = engine_with(&dir, false);
    let profile_id = add_socks5_at(&engine, proxy_port, "", "");
    configure_failure_policy(&engine, ProxyFailurePolicy::Block);

    let mut target = TargetProcess::spawn(
        Path::new(target_exe()),
        &[
            "multi",
            "tcp",
            &lan_text,
            &dest_port_text,
            &lan_text,
            &dest_port_text,
            &lan_text,
            &dest_port_text,
        ],
    )
    .unwrap();
    target.expect_line(READY_TIMEOUT, "READY").unwrap();
    engine.inject_process(target.pid(), &profile_id).unwrap();
    wait_active(&engine, target.pid()).unwrap();
    let base = module_base(target.pid(), HOOK_MODULE).expect("hook loaded");

    target.send_line("go").unwrap();
    let result1 = target.next_line(RESULT_TIMEOUT).unwrap();
    assert!(
        result1.starts_with("RESULT1 FAIL"),
        "block policy must fail when proxy is offline: {result1}\nlogs:\n{:#?}",
        engine.logs_since(0)
    );
    target.expect_line(READY_TIMEOUT, "READY").unwrap();
    assert!(
        wait_for_log(&engine, "已阻断连接"),
        "expected block log:\n{:#?}",
        engine.logs_since(0)
    );
    assert!(
        !engine
            .logs_since(0)
            .iter()
            .any(|entry| entry.message.contains("回退直连")),
        "block policy must never log a direct fallback:\n{:#?}",
        engine.logs_since(0)
    );

    // The proxy comes back on the same port. After the failure cooldown the
    // next connection retries it and succeeds without re-injecting.
    let mock = MockProxy::start_on(
        SocketAddr::from(([127, 0, 0, 1], proxy_port)),
        MockConfig::default(),
    )
    .unwrap();
    std::thread::sleep(FAILURE_COOLDOWN_WAIT);
    target.send_line("go").unwrap();
    let result2 = target.next_line(RESULT_TIMEOUT).unwrap();
    assert!(
        result2.starts_with("RESULT2 OK"),
        "unexpected result2: {result2}\nlogs:\n{:#?}",
        engine.logs_since(0)
    );
    target.expect_line(READY_TIMEOUT, "READY").unwrap();
    assert_eq!(
        module_base(target.pid(), HOOK_MODULE),
        Some(base),
        "recovery must not reload the hook"
    );
    target.send_line("go").unwrap();
    let result3 = target.next_line(RESULT_TIMEOUT).unwrap();
    assert!(
        result3.starts_with("RESULT3 OK"),
        "unexpected result3: {result3}"
    );
    let status = target.wait_exit(Duration::from_secs(5)).unwrap();
    assert!(status.success());
    assert_eq!(
        mock.events()
            .iter()
            .filter(|e| matches!(e, ProxyEvent::Socks5Connect { target } if target == &dest))
            .count(),
        2,
        "events: {:?}",
        mock.events()
    );
    assert!(wait_for_log(&engine, "代理已恢复"));
}

#[test]
fn direct_policy_falls_back_then_returns_to_proxy_after_recovery() {
    let dir = TempDir::new("policy-direct");
    let proxy_port = free_port();
    let lan = local_lan_ipv4().expect("non-loopback LAN IPv4");
    let lan_text = lan.to_string();
    let dest_port = free_port();
    let dest_port_text = dest_port.to_string();
    let dest = format!("{lan}:{dest_port}");
    let engine = engine_with(&dir, false);
    let profile_id = add_socks5_at(&engine, proxy_port, "", "");
    configure_failure_policy(&engine, ProxyFailurePolicy::Direct);

    let mut target = TargetProcess::spawn(
        Path::new(target_exe()),
        &[
            "multi",
            "tcp",
            &lan_text,
            &dest_port_text,
            &lan_text,
            &dest_port_text,
            &lan_text,
            &dest_port_text,
        ],
    )
    .unwrap();
    target.expect_line(READY_TIMEOUT, "READY").unwrap();
    engine.inject_process(target.pid(), &profile_id).unwrap();
    wait_active(&engine, target.pid()).unwrap();
    let base = module_base(target.pid(), HOOK_MODULE).expect("hook loaded");

    // 1) Proxy offline -> outage triggers a direct attempt (the closed local
    // port refuses it, but the hook must choose the direct path).
    target.send_line("go").unwrap();
    let result1 = target.next_line(RESULT_TIMEOUT).unwrap();
    assert!(
        result1.starts_with("RESULT1 FAIL"),
        "closed direct port should fail after fallback: {result1}\nlogs:\n{:#?}",
        engine.logs_since(0)
    );
    target.expect_line(READY_TIMEOUT, "READY").unwrap();
    assert!(
        wait_for_log(&engine, "回退直连"),
        "expected fallback log:\n{:#?}",
        engine.logs_since(0)
    );
    assert!(
        !engine
            .logs_since(0)
            .iter()
            .any(|entry| entry.message.contains("已阻断连接")),
        "direct policy must not block:\n{:#?}",
        engine.logs_since(0)
    );

    // 2) Still inside cooldown: goes direct immediately again (no new
    // proxy-failure event/log).
    target.send_line("go").unwrap();
    let result2 = target.next_line(RESULT_TIMEOUT).unwrap();
    assert!(
        result2.starts_with("RESULT2 FAIL"),
        "unexpected result2: {result2}\nlogs:\n{:#?}",
        engine.logs_since(0)
    );
    target.expect_line(READY_TIMEOUT, "READY").unwrap();
    assert_eq!(
        engine
            .logs_since(0)
            .iter()
            .filter(|entry| entry.message.contains("回退直连"))
            .count(),
        1,
        "failure warning should be throttled:\n{:#?}",
        engine.logs_since(0)
    );
    assert_eq!(
        module_base(target.pid(), HOOK_MODULE),
        Some(base),
        "fallback must not reload the hook"
    );

    // 3) Proxy comes back; after the cooldown the next connection goes
    // through the proxy again automatically.
    let mock = MockProxy::start_on(
        SocketAddr::from(([127, 0, 0, 1], proxy_port)),
        MockConfig::default(),
    )
    .unwrap();
    std::thread::sleep(FAILURE_COOLDOWN_WAIT);
    target.send_line("go").unwrap();
    let result3 = target.next_line(RESULT_TIMEOUT).unwrap();
    assert!(
        result3.starts_with("RESULT3 OK"),
        "unexpected result3: {result3}\nlogs:\n{:#?}",
        engine.logs_since(0)
    );
    let status = target.wait_exit(Duration::from_secs(5)).unwrap();
    assert!(status.success());
    assert!(
        mock.events().contains(&ProxyEvent::Socks5Connect {
            target: dest.clone()
        }),
        "events: {:?}",
        mock.events()
    );
    assert!(
        wait_for_log(&engine, "代理已恢复"),
        "expected recovery log:\n{:#?}",
        engine.logs_since(0)
    );
}

#[test]
fn direct_policy_does_not_fallback_on_auth_failure() {
    let dir = TempDir::new("policy-auth");
    let mock = MockProxy::start(MockConfig {
        socks5_credentials: Some(("right".into(), "secret".into())),
        ..Default::default()
    })
    .unwrap();
    let lan = local_lan_ipv4().expect("non-loopback LAN IPv4");
    let lan_text = lan.to_string();
    let dest_port_text = free_port().to_string();
    let engine = engine_with(&dir, false);
    let profile_id = add_socks5(&engine, &mock, "wrong", "creds");
    configure_failure_policy(&engine, ProxyFailurePolicy::Direct);

    let mut target = TargetProcess::spawn(
        Path::new(target_exe()),
        &["one", "tcp", &lan_text, &dest_port_text],
    )
    .unwrap();
    target.expect_line(READY_TIMEOUT, "READY").unwrap();
    engine.inject_process(target.pid(), &profile_id).unwrap();
    wait_active(&engine, target.pid()).unwrap();

    target.send_line("go").unwrap();
    let result = target.next_line(RESULT_TIMEOUT).unwrap();
    assert!(
        result.starts_with("RESULT FAIL"),
        "auth failure must not fall back directly: {result}\nlogs:\n{:#?}",
        engine.logs_since(0)
    );
    let status = target.wait_exit(Duration::from_secs(5)).unwrap();
    assert!(status.success());
    assert!(
        !engine
            .logs_since(0)
            .iter()
            .any(|entry| entry.message.contains("回退直连")),
        "auth rejection must not trigger a direct fallback:\n{:#?}",
        engine.logs_since(0)
    );
    assert!(
        mock.events().contains(&ProxyEvent::Socks5Auth {
            username: "wrong".into(),
            accepted: false
        }),
        "events: {:?}",
        mock.events()
    );
}

#[test]
fn udp_block_policy_blocks_without_direct_fallback() {
    let dir = TempDir::new("udp-policy-block");
    let proxy_port = free_port();
    let lan = local_lan_ipv4().expect("non-loopback LAN IPv4");
    let lan_text = lan.to_string();
    let dest_port_text = free_port().to_string();
    let engine = engine_with(&dir, false);
    let profile_id = add_socks5_at(&engine, proxy_port, "", "");
    configure_failure_policy(&engine, ProxyFailurePolicy::Block);

    let mut target = TargetProcess::spawn(
        Path::new(target_exe()),
        &["one", "udp", &lan_text, &dest_port_text],
    )
    .unwrap();
    target.expect_line(READY_TIMEOUT, "READY").unwrap();
    engine.inject_process(target.pid(), &profile_id).unwrap();
    wait_active(&engine, target.pid()).unwrap();

    target.send_line("go").unwrap();
    let result = target.next_line(RESULT_TIMEOUT).unwrap();
    assert!(
        result.starts_with("RESULT FAIL"),
        "block policy must block UDP when proxy is offline: {result}\nlogs:\n{:#?}",
        engine.logs_since(0)
    );
    let status = target.wait_exit(Duration::from_secs(5)).unwrap();
    assert!(status.success());
    assert!(
        wait_for_log(&engine, "已阻断 UDP"),
        "expected UDP block log:\n{:#?}",
        engine.logs_since(0)
    );
    assert!(
        !engine
            .logs_since(0)
            .iter()
            .any(|entry| entry.message.contains("回退直连")),
        "block policy must not log a UDP direct fallback:\n{:#?}",
        engine.logs_since(0)
    );
}

#[test]
fn udp_direct_policy_attempts_direct_fallback() {
    let dir = TempDir::new("udp-policy-direct");
    let proxy_port = free_port();
    let lan = local_lan_ipv4().expect("non-loopback LAN IPv4");
    let lan_text = lan.to_string();
    let dest_port_text = free_port().to_string();
    let engine = engine_with(&dir, false);
    let profile_id = add_socks5_at(&engine, proxy_port, "", "");
    configure_failure_policy(&engine, ProxyFailurePolicy::Direct);

    let mut target = TargetProcess::spawn(
        Path::new(target_exe()),
        &["one", "udp", &lan_text, &dest_port_text],
    )
    .unwrap();
    target.expect_line(READY_TIMEOUT, "READY").unwrap();
    engine.inject_process(target.pid(), &profile_id).unwrap();
    wait_active(&engine, target.pid()).unwrap();

    target.send_line("go").unwrap();
    let result = target.next_line(RESULT_TIMEOUT).unwrap();
    assert!(
        result.starts_with("RESULT FAIL"),
        "no direct server is listening, so the fallback datagram gets no reply: {result}"
    );
    let status = target.wait_exit(Duration::from_secs(5)).unwrap();
    assert!(status.success());
    assert!(
        wait_for_log(&engine, "回退直连"),
        "expected UDP fallback log:\n{:#?}",
        engine.logs_since(0)
    );
    assert!(
        !engine
            .logs_since(0)
            .iter()
            .any(|entry| entry.message.contains("已阻断 UDP")),
        "direct policy must not block UDP:\n{:#?}",
        engine.logs_since(0)
    );
}

#[test]
fn profile_probe_works_for_socks5_and_http() {
    let dir = TempDir::new("probe");
    let mock_socks = MockProxy::start(MockConfig {
        socks5_credentials: Some(("pu".into(), "pp".into())),
        ..Default::default()
    })
    .unwrap();
    let mock_http = MockProxy::start(MockConfig {
        http_credentials: Some(("hu".into(), "hp".into())),
        ..Default::default()
    })
    .unwrap();
    let engine = engine_with(&dir, false);

    let socks_profile = ProxyProfile::new(
        "s",
        ProxyProtocol::Socks5,
        "127.0.0.1",
        mock_socks.addr().port(),
        "pu",
        "pp",
    );
    let outcome = engine
        .test_profile_with(&socks_profile, "probe.invalid", 80, Duration::from_secs(3))
        .expect("socks5 probe should succeed");
    assert_eq!(outcome.probe, "probe.invalid:80");
    assert!(mock_socks.events().contains(&ProxyEvent::Socks5Connect {
        target: "probe.invalid:80".into()
    }));

    let http_profile = ProxyProfile::new(
        "h",
        ProxyProtocol::Http,
        "127.0.0.1",
        mock_http.addr().port(),
        "hu",
        "hp",
    );
    let outcome = engine
        .test_profile_with(&http_profile, "probe.invalid", 443, Duration::from_secs(3))
        .expect("http probe should succeed");
    assert_eq!(outcome.probe, "probe.invalid:443");
    assert!(mock_http.events().contains(&ProxyEvent::HttpConnect {
        authority: "probe.invalid:443".into(),
        authorized: true
    }));

    // Wrong credentials must be reported as an authentication error.
    let bad = ProxyProfile::new(
        "bad",
        ProxyProtocol::Socks5,
        "127.0.0.1",
        mock_socks.addr().port(),
        "pu",
        "wrong",
    );
    let err = engine
        .test_profile_with(&bad, "probe.invalid", 80, Duration::from_secs(3))
        .unwrap_err();
    assert!(
        matches!(
            err,
            pproxy_injector::TestError::Auth(_) | pproxy_injector::TestError::Rejected(_)
        ),
        "unexpected error: {err:?}"
    );
}

#[test]
fn connection_monitor_tracks_active_tcp_connection_and_bytes() {
    let dir = TempDir::new("conn-monitor-tcp");
    let mock = MockProxy::start(MockConfig::default()).unwrap();
    let engine = engine_with(&dir, false);
    let profile_id = add_socks5(&engine, &mock, "", "");
    let mut target = TargetProcess::spawn(
        Path::new(target_exe()),
        &["hold", "tcp", "conn-monitor.example", "9001"],
    )
    .unwrap();
    target.expect_line(READY_TIMEOUT, "READY").unwrap();
    let pid = target.pid();
    engine.inject_process(pid, &profile_id).unwrap();
    wait_active(&engine, pid).unwrap();

    target.send_line("go").unwrap();
    let result = target.next_line(RESULT_TIMEOUT).unwrap();
    assert!(
        result.starts_with("RESULT OK"),
        "unexpected result: {result}\nlogs:\n{:#?}",
        engine.logs_since(0)
    );
    assert!(
        wait_until(Duration::from_secs(5), || {
            let snap = engine.connections_snapshot();
            let row = snap.connections.iter().find(|row| {
                row.pid == pid
                    && row.protocol == ConnectionProtocol::Tcp
                    && row.target == "conn-monitor.example"
                    && row.port == 9001
            });
            row.is_some_and(|row| {
                row.active
                    && row.route == ConnectionRoute::Proxy
                    && row.egress == "mock-socks5"
                    && row.up_bytes >= 4
                    && row.down_bytes >= 4
            }) && snap.active_proxied >= 1
                && snap.total_up_bytes >= 4
                && snap.total_down_bytes >= 4
        }),
        "active connection snapshot: {:#?}\nlogs:\n{:#?}",
        engine.connections_snapshot(),
        engine.logs_since(0)
    );

    // Closing the application socket must emit a final closed row while the
    // bytes remain visible and active counters drop to zero.
    target.send_line("go").unwrap();
    target
        .expect_line(RESULT_TIMEOUT, "RESULT2 OK closed")
        .unwrap();
    let status = target.wait_exit(Duration::from_secs(5)).unwrap();
    assert!(status.success());
    assert!(
        wait_until(Duration::from_secs(5), || {
            let snap = engine.connections_snapshot();
            let row = snap.connections.iter().find(|row| {
                row.pid == pid
                    && row.protocol == ConnectionProtocol::Tcp
                    && row.target == "conn-monitor.example"
                    && row.port == 9001
            });
            row.is_some_and(|row| !row.active && row.up_bytes >= 4 && row.down_bytes >= 4)
                && snap.active_proxied == 0
        }),
        "closed connection snapshot: {:#?}\nlogs:\n{:#?}",
        engine.connections_snapshot(),
        engine.logs_since(0)
    );
    let totals = engine.connections_snapshot();
    let total_up = totals.total_up_bytes;
    let total_down = totals.total_down_bytes;
    assert!(total_up >= 4 && total_down >= 4);

    // Clearing history removes rows but keeps cumulative traffic totals.
    engine.clear_connection_history();
    let cleared = engine.connections_snapshot();
    assert!(cleared.connections.iter().all(|row| row.pid != pid));
    assert_eq!(cleared.total_up_bytes, total_up);
    assert_eq!(cleared.total_down_bytes, total_down);
}

#[test]
fn connection_monitor_replays_active_connection_after_engine_restart() {
    let dir = TempDir::new("conn-monitor-restart");
    let mock = MockProxy::start(MockConfig::default()).unwrap();
    let engine1 = engine_with(&dir, false);
    let profile_id = add_socks5(&engine1, &mock, "", "");
    let mut target = TargetProcess::spawn(
        Path::new(target_exe()),
        &["hold", "tcp", "conn-replay.example", "9004"],
    )
    .unwrap();
    target.expect_line(READY_TIMEOUT, "READY").unwrap();
    let pid = target.pid();
    engine1.inject_process(pid, &profile_id).unwrap();
    wait_active(&engine1, pid).unwrap();
    target.send_line("go").unwrap();
    let result = target.next_line(RESULT_TIMEOUT).unwrap();
    assert!(
        result.starts_with("RESULT OK"),
        "unexpected result: {result}\nlogs:\n{:#?}",
        engine1.logs_since(0)
    );
    assert!(
        wait_until(Duration::from_secs(5), || {
            engine1
                .connections_snapshot()
                .connections
                .iter()
                .any(|row| {
                    row.pid == pid
                        && row.active
                        && row.target == "conn-replay.example"
                        && row.up_bytes >= 4
                        && row.down_bytes >= 4
                })
        }),
        "initial active snapshot: {:#?}",
        engine1.connections_snapshot()
    );

    // PProxy exits while the target keeps its proxied TCP connection open.
    engine1.shutdown();
    drop(engine1);

    // A restarted engine reattaches and receives the replayed active row.
    let engine2 = engine_with(&dir, false);
    engine2.discover_existing_sessions();
    wait_active(&engine2, pid).unwrap();
    assert!(
        wait_until(Duration::from_secs(5), || {
            engine2
                .connections_snapshot()
                .connections
                .iter()
                .any(|row| {
                    row.pid == pid
                        && row.active
                        && row.route == ConnectionRoute::Proxy
                        && row.egress == "mock-socks5"
                        && row.target == "conn-replay.example"
                        && row.port == 9004
                        && row.up_bytes >= 4
                        && row.down_bytes >= 4
                })
        }),
        "replayed active snapshot: {:#?}\nlogs:\n{:#?}",
        engine2.connections_snapshot(),
        engine2.logs_since(0)
    );

    // Closing the connection after reattach updates the same row.
    target.send_line("go").unwrap();
    target
        .expect_line(RESULT_TIMEOUT, "RESULT2 OK closed")
        .unwrap();
    let status = target.wait_exit(Duration::from_secs(5)).unwrap();
    assert!(status.success());
    assert!(
        wait_until(Duration::from_secs(5), || {
            engine2
                .connections_snapshot()
                .connections
                .iter()
                .any(|row| {
                    row.pid == pid
                        && !row.active
                        && row.target == "conn-replay.example"
                        && row.up_bytes >= 4
                        && row.down_bytes >= 4
                })
                && engine2.connections_snapshot().active_proxied == 0
        }),
        "closed after reattach snapshot: {:#?}\nlogs:\n{:#?}",
        engine2.connections_snapshot(),
        engine2.logs_since(0)
    );
}

#[test]
fn connection_monitor_tracks_proxied_udp_session() {
    let dir = TempDir::new("conn-monitor-udp");
    let mock = MockProxy::start(MockConfig::default()).unwrap();
    let engine = engine_with(&dir, false);
    let profile_id = add_socks5(&engine, &mock, "", "");
    let mut target = TargetProcess::spawn(
        Path::new(target_exe()),
        &["one", "udp", "conn-monitor-udp.example", "9002"],
    )
    .unwrap();
    target.expect_line(READY_TIMEOUT, "READY").unwrap();
    let pid = target.pid();
    engine.inject_process(pid, &profile_id).unwrap();
    wait_active(&engine, pid).unwrap();
    target.send_line("go").unwrap();
    let result = target.next_line(RESULT_TIMEOUT).unwrap();
    assert!(
        result.starts_with("RESULT OK"),
        "unexpected result: {result}\nlogs:\n{:#?}",
        engine.logs_since(0)
    );
    assert!(
        wait_until(Duration::from_secs(5), || {
            let snap = engine.connections_snapshot();
            let row = snap.connections.iter().find(|row| {
                row.pid == pid
                    && row.protocol == ConnectionProtocol::Udp
                    && row.target == "conn-monitor-udp.example"
                    && row.port == 9002
            });
            row.is_some_and(|row| {
                row.route == ConnectionRoute::Proxy
                    && row.egress == "mock-socks5"
                    && row.up_bytes >= 4
                    && row.down_bytes >= 4
            }) && snap.total_up_bytes >= 4
                && snap.total_down_bytes >= 4
        }),
        "UDP connection snapshot: {:#?}\nlogs:\n{:#?}",
        engine.connections_snapshot(),
        engine.logs_since(0)
    );
    let status = target.wait_exit(Duration::from_secs(5)).unwrap();
    assert!(status.success());
}

#[test]
fn custom_bypass_cidrs_apply_live_without_reinjecting() {
    let dir = TempDir::new("bypass-cidr");
    let mock = MockProxy::start(MockConfig::default()).unwrap();
    let engine = engine_with(&dir, false);
    let profile_id = add_socks5(&engine, &mock, "", "");
    let lan = local_lan_ipv4().expect("non-loopback LAN IPv4");
    let lan_text = lan.to_string();
    let dest_port = free_port();
    let dest_port_text = dest_port.to_string();
    let dest = format!("{lan}:{dest_port}");

    // Start with an empty CIDR list: LAN traffic must go through the proxy.
    let mut settings = engine.config().settings;
    settings.bypass_lan = true;
    settings.bypass_cidrs = Vec::new();
    engine.set_settings(settings).unwrap();

    let mut target = TargetProcess::spawn(
        Path::new(target_exe()),
        &[
            "multi",
            "tcp",
            &lan_text,
            &dest_port_text,
            &lan_text,
            &dest_port_text,
        ],
    )
    .unwrap();
    target.expect_line(READY_TIMEOUT, "READY").unwrap();
    let pid = target.pid();
    engine.inject_process(pid, &profile_id).unwrap();
    wait_active(&engine, pid).unwrap();
    let base = module_base(pid, HOOK_MODULE).expect("hook loaded");

    target.send_line("go").unwrap();
    let result1 = target.next_line(RESULT_TIMEOUT).unwrap();
    assert!(
        result1.starts_with("RESULT1 OK"),
        "empty direct list should proxy LAN target: {result1}\nlogs:\n{:#?}",
        engine.logs_since(0)
    );
    target.expect_line(READY_TIMEOUT, "READY").unwrap();
    let proxy_event = |events: &[ProxyEvent]| {
        events
            .iter()
            .filter(
                |event| matches!(event, ProxyEvent::Socks5Connect { target } if target == &dest),
            )
            .count()
    };
    assert!(
        wait_until(Duration::from_secs(3), || proxy_event(&mock.events()) == 1),
        "proxy should have seen the LAN connection: {:?}",
        mock.events()
    );

    // Add the exact LAN address to the editable list; the live session must
    // receive the Update without re-injecting the hook.
    let exact_cidr = format!("{lan}/32");
    let mut settings = engine.config().settings;
    settings.bypass_lan = true;
    settings.bypass_cidrs = vec![exact_cidr.clone()];
    engine.set_settings(settings).unwrap();
    std::thread::sleep(Duration::from_millis(200));

    target.send_line("go").unwrap();
    let result2 = target.next_line(RESULT_TIMEOUT).unwrap();
    assert!(
        result2.starts_with("RESULT2 "),
        "unexpected result2: {result2}\nlogs:\n{:#?}",
        engine.logs_since(0)
    );
    assert_eq!(
        module_base(pid, HOOK_MODULE),
        Some(base),
        "bypass CIDR update must not reload the hook"
    );
    assert_eq!(
        proxy_event(&mock.events()),
        1,
        "direct bypass must not contact the proxy again: {:?}",
        mock.events()
    );
    assert!(
        wait_until(Duration::from_secs(3), || {
            engine.connections_snapshot().connections.iter().any(|row| {
                row.pid == pid
                    && row.route == ConnectionRoute::Direct
                    && row.reason == Some(ConnectionReason::DirectCidr)
                    && row.target == lan_text
                    && row.port == dest_port
            })
        }),
        "direct connection row missing: {:#?}",
        engine.connections_snapshot()
    );
    let status = target.wait_exit(Duration::from_secs(5)).unwrap();
    assert!(status.success());
    assert_eq!(engine.config().settings.bypass_cidrs, vec![exact_cidr]);
}
