# 参与贡献

感谢你考虑为 PProxy 做贡献！

## 开发环境

- Windows 10/11 x64
- Rust stable（`x86_64-pc-windows-msvc`）与 Visual Studio Build Tools（MSVC、Windows SDK）
- 需要 `i686-pc-windows-msvc` target（`rustup target add i686-pc-windows-msvc`，构建 32 位 Hook DLL、WOW64 辅助程序与 WOW64 端到端测试靶机）
- 推荐使用 `cargo-watch` / `just` 等工具提高效率（非必需）

## 本地验证

提交 PR 前请确保以下命令全部通过：

```powershell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo build --workspace
cargo build -p pproxy-hook --target i686-pc-windows-msvc
cargo build -p pproxy-wow64 --target i686-pc-windows-msvc
cargo build -p pproxy-testkit --bin pproxy-test-target --target i686-pc-windows-msvc
cargo test --workspace
```

涉及窗口或渲染的改动，请使用 `scripts/screenshot.ps1` 更新 `docs/screenshots/processes.png` 并检查浅色 / 深色及中 / 英文界面。涉及界面文案的改动请同时补齐中文与英文（`pproxy-app/src/i18n.rs` 与引擎/Hook 日志的 `pproxy_core::i18n::t`）。

## 代码规范

- 遵循 `cargo fmt` 格式化；Clippy 零告警（CI 使用 `-D warnings`）
- `pproxy-core` 保持平台无关、可独立单元测试；Windows API 调用放在 `pproxy-injector` 与 `pproxy-hook`
- Hook DLL 中的 detour 必须遵守：
  - 入口先检查 `passthrough()`，内部调用使用 `HookGuard` + 原始函数指针
  - 不在 Hook 路径里做阻塞 I/O（日志管道写入有界且由注入器持续消费）
  - 任何失败走 fail-open，不破坏宿主进程
- 新增或修改功能必须附带对应测试（纯逻辑加单元测试，注入/流量行为加端到端用例）
- 提交信息建议使用 Conventional Commits（`feat: ...`、`fix: ...`、`refactor: ...`、`docs: ...`、`test: ...`、`ci: ...`）

## 报告问题

提交 Issue 时请提供：

- Windows 版本与架构（x64 / ARM64）
- 目标进程名称与架构（x64 / x86），是否以管理员运行
- 代理类型（SOCKS5 / HTTP）与出口软件（如 Clash / v2ray）
- 「日志」页的相关记录（可截图）
- 复现步骤

## 提交 PR

1. Fork 仓库并从 `main` 创建分支
2. 保持改动聚焦，更新文档与测试
3. 确认 CI 通过后请求 Review
