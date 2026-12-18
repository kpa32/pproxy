//! End-to-end tests: real DLL injection into the `pproxy-test-target`
//! process, real socket traffic through the in-process mock upstream proxy.
//!
//! Prerequisites: the hook DLL must be built first (`cargo build --workspace`),
//! and for the WOW64 test the 32-bit hook DLL, WOW64 helper and test target
//! must be built as well (see docs/TESTING.md).

use std::path::Path;
use std::time::Duration;

use pproxy_core::{ProxyProfile, ProxyProtocol};
use pproxy_injector::process::{Arch, module_base, process_info};
use pproxy_injector::{Engine, EngineOptions, SessionState};
use pproxy_testkit::harness::{
    TargetProcess, TempDir, hook_dll_path_for_tests, wait_until, x86_hook_dll_path_for_tests,
    x86_test_target_path, x86_wow64_helper_path_for_tests,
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
fn stop_process_unhooks_and_unloads_dll() {
    let dir = TempDir::new("uninject");
    let mock = MockProxy::start(MockConfig::default()).unwrap();
    let engine = engine_with(&dir, false);
    let profile_id = add_socks5(&engine, &mock, "", "");

    let mut target = TargetProcess::spawn(
        Path::new(target_exe()),
        &[
            "two",
            "tcp",
            "first-e2e.invalid",
            "9001",
            "second-e2e.invalid",
            "9002",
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
    target.expect_line(READY_TIMEOUT, "READY2").unwrap();
    assert!(
        module_base(target.pid(), HOOK_MODULE).is_some(),
        "hook DLL should be loaded while proxying"
    );

    // Stop: the hook must unload itself and restore original WinSock.
    engine.stop_process(target.pid()).unwrap();
    assert!(
        module_base(target.pid(), HOOK_MODULE).is_none(),
        "hook DLL should be unloaded after stop_process"
    );
    assert!(wait_for_log(&engine, "已停止代理并卸载 hook"));

    // Second operation must bypass the (now removed) hook and fail locally
    // because `second-e2e.invalid` cannot be resolved without remote DNS.
    target.send_line("go").unwrap();
    let result2 = target.next_line(RESULT_TIMEOUT).unwrap();
    assert!(
        result2.starts_with("RESULT2 FAIL"),
        "expected failure after unhook, got: {result2}"
    );
    let status = target.wait_exit(Duration::from_secs(5)).unwrap();
    assert!(status.success());

    let connects = mock
        .events()
        .into_iter()
        .filter(|e| matches!(e, ProxyEvent::Socks5Connect { .. }))
        .count();
    assert_eq!(connects, 1, "only the first operation may reach the proxy");
}

/// 32-bit (WOW64) target: resolves the 32-bit kernel32 exports through the
/// helper, injects the x86 hook DLL, proxies traffic, then gracefully unloads
/// the DLL on stop via the 32-bit `FreeLibrary` address.
#[test]
fn wow64_x86_target_injects_proxies_and_unloads() {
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
            "two",
            "tcp",
            "wow64-first.invalid",
            "9001",
            "wow64-second.invalid",
            "9002",
        ],
    )
    .unwrap();
    target.expect_line(READY_TIMEOUT, "READY").unwrap();
    let info = process_info(target.pid()).expect("x86 target process info");
    assert_eq!(info.arch, Arch::X86, "test target must be 32-bit");

    engine.inject_process(target.pid(), &profile_id).unwrap();
    wait_active(&engine, target.pid()).unwrap();
    assert!(
        module_base(target.pid(), HOOK_MODULE).is_some(),
        "x86 hook DLL should be loaded into the WOW64 target"
    );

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
    target.expect_line(READY_TIMEOUT, "READY2").unwrap();

    engine.stop_process(target.pid()).unwrap();
    assert!(
        module_base(target.pid(), HOOK_MODULE).is_none(),
        "x86 hook DLL should be unloaded after stop_process"
    );

    target.send_line("go").unwrap();
    let result2 = target.next_line(RESULT_TIMEOUT).unwrap();
    assert!(
        result2.starts_with("RESULT2 FAIL"),
        "expected failure after unhook, got: {result2}"
    );
    let status = target.wait_exit(Duration::from_secs(5)).unwrap();
    assert!(status.success());
    assert!(
        mock.events().iter().any(|e| matches!(
            e,
            ProxyEvent::Socks5Connect { target } if target == "wow64-first.invalid:9001"
        )),
        "events: {:?}",
        mock.events()
    );
    let connects = mock
        .events()
        .into_iter()
        .filter(|e| matches!(e, ProxyEvent::Socks5Connect { .. }))
        .count();
    assert_eq!(connects, 1, "only the first operation may reach the proxy");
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
fn auto_inject_rule_injects_matching_process() {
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

    let mut target =
        TargetProcess::spawn(&copied, &["one", "tcp", "auto-e2e.invalid", "9001"]).unwrap();
    target.expect_line(READY_TIMEOUT, "READY").unwrap();
    // No manual inject call: the watcher should pick up the rule.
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
    assert!(
        mock.events().iter().any(|e| matches!(
            e,
            ProxyEvent::Socks5Connect { target } if target == "auto-e2e.invalid:9001"
        )),
        "events: {:?}",
        mock.events()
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
