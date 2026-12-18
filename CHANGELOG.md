# Changelog

本项目遵循 [Keep a Changelog](https://keepachangelog.com/) 与 [语义化版本](https://semver.org/)。

## [Unreleased]

### Added

- 首个版本：
  - 按进程配置代理出口的 Windows 桌面工具（GPUI + GPUI Kit）
  - 注入轻量 Hook DLL，拦截 TCP / UDP / DNS Winsock API
  - SOCKS5（无认证 / RFC 1929）与 HTTP CONNECT（Basic 认证）出口
  - 假 IP + 远程 DNS 解析（防 DNS 泄露）
  - SOCKS5 UDP ASSOCIATE 转发（含 `select` / `WSAPoll` 就绪事件桥接）
  - 进程规则持久化与后台自动注入
  - 出口连通性探针、运行日志页、浅色 / 深色 / 跟随系统主题
  - 停止注入时优雅摘钩并自卸载 DLL，异常退出自动恢复
  - 完整单元测试与真实注入端到端测试（mock 代理 + 靶机）
  - GitHub Actions CI 与 Release 打包流程
