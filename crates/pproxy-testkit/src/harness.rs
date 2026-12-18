//! Process and temp-directory helpers for integration tests. Every guard
//! cleans up on drop so tests never leave background processes behind.

use std::io::{BufRead, BufReader, Write};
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
