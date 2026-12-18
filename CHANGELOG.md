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
  - 完整单元测试与真实注入端到端测试（mock 代理 + 靶机），包含 32 位 WOW64 注入 / 卸载用例
  - GitHub Actions CI 与 Release 打包流程（便携版 zip、MSI、EXE 安装包）
  - 便携模式：程序目录存在 `portable.txt` 时配置保存在同目录 `config.json`
  - 可执行文件嵌入多分辨率应用图标与版本信息

### Changed

- 进程列表改为虚拟化渲染（`uniform_list` 仅构建可见行）+ 过滤结果缓存，大幅提升滚动帧率与启动速度
- 进程快照缓存按 PID 复用 exe 路径 / 架构，减少后台扫描开销；路径查询使用栈缓冲
- 窗口启动不再同步阻塞扫描进程，改为后台 watcher 填入快照后快速增量刷新

### Fixed

- 修复启动应用时同时弹出控制台终端窗口：主程序改为 Windows GUI 子系统，WOW64 辅助程序以 `CREATE_NO_WINDOW` 启动
