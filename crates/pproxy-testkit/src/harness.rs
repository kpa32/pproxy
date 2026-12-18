//! Process and temp-directory helpers for integration tests. Every guard
//! cleans up on drop so tests never leave background processes behind.

use std::io::{BufRead, BufReader, Write};
use std::net::{IpAddr, Ipv4Addr, UdpSocket};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Unique temporary directory removed on drop.
pub struct TempDir(pub PathBuf);

impl TempDir {
    pub fn new(tag: &str) -> Self {
        let unique = format!(
            "pproxy-test-{tag}-{}-{}-{}",
            std::process::id(),
            pproxy_core::now_unix_ms(),
            TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
        );
        let dir = std::env::temp_dir().join(unique);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Locate the hook DLL built by `cargo build -p pproxy-hook`.
///
/// Cargo may run integration test binaries from nested output directories
/// (e.g. `target/debug/build/...`), so walk up from the test executable until
/// the DLL is found; `PPROXY_HOOK_DLL_X64` takes precedence.
pub fn hook_dll_path_for_tests() -> PathBuf {
    if let Some(value) = std::env::var_os("PPROXY_HOOK_DLL_X64") {
        let path = PathBuf::from(value);
        if path.is_file() {
            return path;
        }
    }
    let exe = std::env::current_exe().expect("current exe path");
    let mut dir = exe.parent().map(|p| p.to_path_buf());
    for _ in 0..8 {
        let Some(current) = dir else { break };
        let candidate = current.join("pproxy_hook.dll");
        if candidate.is_file() {
            return candidate;
        }
        dir = current.parent().map(|p| p.to_path_buf());
    }
    panic!(
        "找不到注入用 hook DLL (pproxy_hook.dll)\n请先运行 `cargo build --workspace` 再运行测试"
    );
}

/// Cargo profile output directory (e.g. `<target>/debug`).
///
/// Cargo may place test binaries either in `target/<profile>/deps/` or in
/// nested build-script output directories, so walk ancestors and pick the
/// first `debug` / `release` component.
fn profile_dir_for_tests() -> PathBuf {
    let exe = std::env::current_exe().expect("current exe path");
    for ancestor in exe.ancestors().skip(1) {
        if matches!(
            ancestor.file_name().and_then(|name| name.to_str()),
            Some("debug" | "release")
        ) {
            return ancestor.to_path_buf();
        }
    }
    panic!(
        "无法定位 Cargo profile 输出目录 (当前测试程序: {})",
        exe.display()
    );
}

/// Locate a 32-bit (i686-pc-windows-msvc) test artifact, either from an
/// environment override or from Cargo's cross-target output directory.
fn x86_artifact_for_tests(env_key: &str, file_name: &str, hint: &str) -> PathBuf {
    if let Some(value) = std::env::var_os(env_key) {
        let path = PathBuf::from(value);
        if path.is_file() {
            return path;
        }
    }
    let profile_dir = profile_dir_for_tests();
    let profile_name = profile_dir
        .file_name()
        .expect("profile dir name")
        .to_string_lossy()
        .into_owned();
    let target_dir = profile_dir.parent().expect("target directory");
    let candidate = target_dir
        .join("i686-pc-windows-msvc")
        .join(&profile_name)
        .join(file_name);
    if candidate.is_file() {
        return candidate;
    }
    panic!(
        "找不到 32 位测试组件 {file_name}\n请先运行: {hint}\n期望路径: {} (或设置环境变量 {env_key})",
        candidate.display()
    );
}

pub fn x86_hook_dll_path_for_tests() -> PathBuf {
    x86_artifact_for_tests(
        "PPROXY_HOOK_DLL_X86",
        "pproxy_hook.dll",
        "cargo build -p pproxy-hook --target i686-pc-windows-msvc",
    )
}

pub fn x86_wow64_helper_path_for_tests() -> PathBuf {
    x86_artifact_for_tests(
        "PPROXY_WOW64_HELPER",
        "pproxy-wow64.exe",
        "cargo build -p pproxy-wow64 --target i686-pc-windows-msvc",
    )
}

pub fn x86_test_target_path() -> PathBuf {
    x86_artifact_for_tests(
        "PPROXY_TEST_TARGET_X86",
        "pproxy-test-target.exe",
        "cargo build -p pproxy-testkit --bin pproxy-test-target --target i686-pc-windows-msvc",
    )
}

/// Resolve the machine's non-loopback LAN IPv4 used to exercise proxied routes
/// in tests (127.0.0.0/8 is always bypassed by the hook). UDP connect only
/// performs a route lookup; no packets are sent.
pub fn local_lan_ipv4() -> Option<Ipv4Addr> {
    let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect("8.8.8.8:80").ok()?;
    match socket.local_addr().ok()?.ip() {
        IpAddr::V4(ip) if !ip.is_loopback() && !ip.is_link_local() => Some(ip),
        _ => None,
    }
}

/// Poll `cond` until it returns true or `timeout` elapses.
pub fn wait_until(timeout: Duration, mut cond: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        if cond() {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        thread::sleep(Duration::from_millis(20));
    }
}

/// A running `pproxy-test-target` child process with line-oriented control.
/// The process is killed and reaped on drop.
pub struct TargetProcess {
    child: Child,
    stdin: Option<ChildStdin>,
    lines: Receiver<String>,
    reader: Option<JoinHandle<()>>,
    pid: u32,
}

impl TargetProcess {
    pub fn spawn(exe: &std::path::Path, args: &[&str]) -> std::io::Result<Self> {
        let mut child = Command::new(exe)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        let pid = child.id();
        let stdin = child.stdin.take();
        let stdout = child.stdout.take().expect("stdout piped");
        let (tx, rx) = mpsc::channel();
        let reader = thread::Builder::new()
            .name(format!("target-stdout-{pid}"))
            .spawn(move || {
                for line in BufReader::new(stdout).lines() {
                    match line {
                        Ok(line) => {
                            if tx.send(line).is_err() {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
            })?;
        Ok(Self {
            child,
            stdin,
            lines: rx,
            reader: Some(reader),
            pid,
        })
    }

    pub fn pid(&self) -> u32 {
        self.pid
    }

    pub fn send_line(&mut self, line: &str) -> std::io::Result<()> {
        let stdin = self.stdin.as_mut().ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::BrokenPipe, "stdin already closed")
        })?;
        stdin.write_all(line.as_bytes())?;
        stdin.write_all(b"\n")?;
        stdin.flush()
    }

    pub fn next_line(&mut self, timeout: Duration) -> Result<String, String> {
        match self.lines.recv_timeout(timeout) {
            Ok(line) => Ok(line),
            Err(_) => {
                let status = self.child.try_wait().ok().flatten();
                Err(format!(
                    "等待靶机输出超时 ({timeout:?})，进程状态: {status:?}"
                ))
            }
        }
    }

    pub fn expect_line(&mut self, timeout: Duration, expected: &str) -> Result<(), String> {
        let line = self.next_line(timeout)?;
        if line == expected {
            Ok(())
        } else {
            Err(format!("期望输出 {expected:?}，实际得到 {line:?}"))
        }
    }

    pub fn wait_exit(&mut self, timeout: Duration) -> Result<std::process::ExitStatus, String> {
        let deadline = Instant::now() + timeout;
        loop {
            match self.child.try_wait() {
                Ok(Some(status)) => {
                    if let Some(handle) = self.reader.take() {
                        let _ = handle.join();
                    }
                    return Ok(status);
                }
                Ok(None) => {
                    if Instant::now() >= deadline {
                        return Err("靶机未在超时内退出".into());
                    }
                    thread::sleep(Duration::from_millis(20));
                }
                Err(err) => return Err(format!("try_wait 失败: {err}")),
            }
        }
    }
}

impl Drop for TargetProcess {
    fn drop(&mut self) {
        // Close stdin first so the child can exit gracefully if it is waiting.
        let _ = self.stdin.take();
        if let Ok(None) = self.child.try_wait() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
        if let Some(handle) = self.reader.take() {
            let _ = handle.join();
        }
    }
}
