# PProxy

**按进程配置代理出口的 Windows 桌面工具。** 为任意指定进程注入轻量 Hook DLL，把它的 TCP / UDP / DNS 流量转发到 SOCKS5 或 HTTP 代理出口；无需虚拟网卡、无需修改目标程序、无需全局系统代理。

![进程页](docs/screenshots/processes.png)

## 功能

- **按进程代理**：进程列表实时刷新，选择出口后一键「代理」/「停止」；支持搜索（进程名 / PID / 路径）与「仅已代理」筛选；列表采用虚拟化渲染（仅绘制可见行）并缓存进程快照，进程再多也能流畅滚动
- **出口配置**：多个可复用的出口档案，支持 **SOCKS5**（无认证 / 用户名密码认证）与 **HTTP CONNECT**（Basic 认证），支持在线测试连通性与延迟
- **TCP**：Hook `connect` / `WSAConnect` / `WSAConnectByNameA/W` / `WSAConnectByList` / `ConnectEx`，连接建立时完成代理握手
- **DNS**：Hook `getaddrinfo` / `GetAddrInfoW`（以及对应的 `freeaddrinfo` / `FreeAddrInfoW`），返回 `198.18.0.0/15` 假 IP，由代理解析域名（SOCKS5 域名请求 / HTTP CONNECT），本地不发起 DNS 查询，避免 DNS 泄露；假 IP 在 `connect` / `sendto` 时还原为域名
- **UDP**：Hook `sendto` / `recvfrom` / `send` / `recv` / `WSASend*` / `WSARecv*` / `select` / `WSAPoll` / `closesocket`，通过 SOCKS5 UDP ASSOCIATE 转发（每个应用 UDP 套接字独立中继），并在 `select` / `WSAPoll` 中把中继套接字就绪状态映射回应用套接字
- **自动绕过**：本地回环（127.0.0.0/8、::1）永远直连；可选绕过私有 / 局域网 / CGNAT / 链路本地地址；`.local` 与单标签 LAN 主机名走本地解析
- **规则与自动注入**：按可执行文件名保存出口绑定；进程启动时自动注入匹配规则（watcher 轮询）
- **热更新**：运行中切换 DNS / UDP / 绕过设置，实时推送到已注入进程（`Update` 消息）
- **可观测**：实时日志页（注入生命周期、TCP 连接、DNS 解析、UDP 中继与错误），按级别筛选、暂停、清空
- **安全可控的卸载**：停止代理时 Hook 先摘钩、关闭 UDP 会话、自卸载 DLL（`FreeLibraryAndExitThread`），注入器有超时兜底强卸；注入器异常退出时 Hook 感知管道断开自动恢复原状
- **现代界面**：基于 [GPUI](https://gpui.rs) + [GPUI Kit](https://gpui-kit.com)（gpui-component），16:9 默认窗口、无系统标题栏（自绘标题栏 + 最小化 / 最大化 / 关闭），支持跟随系统 / 浅色 / 深色主题
- **进程图标**：通过 Shell（`SHGetFileInfoW`）按可执行路径提取并缓存真实进程图标，后台批量解码，不阻塞界面；无权限/失败时回退字母头像
- **系统托盘**：常驻托盘图标（运行时矢量绘制），关闭按钮 / Alt+F4 隐藏到托盘而不退出；托盘左键恢复主窗口，右键菜单支持显示主窗口 / 隐藏到托盘 / 退出 PProxy，首次隐藏弹出气泡提示

| 出口配置 | 深色主题 |
| --- | --- |
| ![出口配置](docs/screenshots/proxies-tested.png) | ![深色主题](docs/screenshots/dark.png) |

| 新建出口 | 选择出口 |
| --- | --- |
| ![新建出口](docs/screenshots/modal-profile.png) | ![选择出口](docs/screenshots/modal-picker.png) |

## 工作原理

```
┌──────────────┐   注入 + 双命名管道 IPC    ┌──────────────────────────┐
│  pproxy.exe  │ ─────────────────────────▶ │ 目标进程 (pproxy_hook.dll) │
│  (GPUI 界面) │  Init / Update / Shutdown  │  MinHook 拦截 Winsock/DNS  │
│  引擎/进程监控│ ◀───────────────────────── │  SOCKS5 / HTTP 握手        │
└──────────────┘   Hello / Event 事件日志    └────────────┬─────────────┘
                                                          │ SOCKS5 / HTTP CONNECT
                                                          ▼ UDP ASSOCIATE
                                                    ┌──────────┐
                                                    │ 代理出口  │
                                                    └──────────┘
```

详细设计见 [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)。

### 安全边界与已知限制

- 注入仅支持**同一用户、同权限级别**的进程；代理高完整性级别进程需以管理员身份运行 PProxy。32 位目标需要随包提供的 `pproxy_hook_x86.dll` 与 `pproxy-wow64.exe`
- 代理协议握手与数据转发全部在目标进程内完成，代理配置（含凭据）通过按 PID 命名的本机命名管道传递，不落盘到目标进程可读位置（配置文件本身保存在 `%APPDATA%\PProxy\config.json`，请依赖 Windows 用户目录权限保护）
- 失败开放（fail-open）：Hook 未收到配置、代理不可达、出口不支持 UDP 时不会破坏目标进程原有的直连能力
- HTTP 出口不支持 UDP，自动回退直连；UDP 的重叠 I/O（`lpOverlapped` 非空）与 `WSAEventSelect` 通知不拦截，回退原始 API；`GetAddrInfoExW` 未拦截
- 仅 IPv4 假 IP（IPv6-only 的 `getaddrinfo` 查询回退本地解析）；使用 `IPV6_V6ONLY` 的 IPv6 套接字无法使用 IPv4 代理
- 本工具通过用户态 API Hook 工作，不加载内核驱动；部分反作弊 / EDR 可能对进程内 Hook 敏感，请自行评估合规与使用场景

## 快速开始

### 下载安装

从 [GitHub Releases](https://github.com/kpa32/pproxy/releases) 下载任一版本：

| 产物 | 说明 |
| --- | --- |
| `PProxy-<version>-windows-x64-portable.zip` | **绿色便携版**：解压即用；目录内含 `portable.txt`，配置保存在同目录 `config.json`，不写注册表与 `%APPDATA%` |
| `PProxy-<version>-windows-x64-setup.exe` | **EXE 安装包**（Inno Setup）：按当前用户安装到 `%LOCALAPPDATA%\Programs\PProxy`，创建开始菜单 / 可选桌面快捷方式 |
| `PProxy-<version>-windows-x64.msi` | **MSI 安装包**（WiX Toolset v5）：当前用户安装，支持标准静默部署与卸载 |

MSI / EXE 卸载时不会删除用户配置（`%APPDATA%\PProxy\config.json`），需要彻底清理时手动删除该目录即可。

### 从源码构建

要求：Windows 10/11 x64、Rust stable（MSVC 工具链）、Visual Studio Build Tools（MSVC + Windows SDK）。

```powershell
# 构建全部组件（pproxy.exe、pproxy_hook.dll 等）
cargo build --release --workspace
# 打包便携版（自动交叉编译 32 位 Hook DLL 与 WOW64 地址辅助程序）
powershell -ExecutionPolicy Bypass -File scripts/build-dist.ps1
```

生成安装包（需相应工具）：

```powershell
# MSI（需要 dotnet tool install --global wix --version 5.0.2）
powershell -ExecutionPolicy Bypass -File scripts/build-msi.ps1
# EXE 安装包（需要 Inno Setup 6，ISCC.exe 在 PATH 或默认安装目录）
powershell -ExecutionPolicy Bypass -File scripts/build-installer.ps1
```

全部产物输出到 `dist/`。便携版 zip 解压后目录结构：

```
PProxy-<version>/
├─ pproxy.exe               # 桌面程序
├─ pproxy_hook_x64.dll      # 64 位注入 Hook
├─ pproxy_hook_x86.dll      # 32 位注入 Hook（WOW64 目标）
├─ pproxy-wow64.exe         # 32 位 LoadLibrary/FreeLibrary 地址探测辅助程序
├─ portable.txt             # 便携模式标记（存在时配置存到同目录 config.json）
├─ README.md / LICENSE / CHANGELOG.md
```

开发模式直接运行：

```powershell
cargo run -p pproxy-app
```

配置路径优先级：环境变量 `PPROXY_CONFIG_PATH` > 程序目录存在 `portable.txt` 时的 `config.json` > 默认 `%APPDATA%\PProxy\config.json`。

### 使用步骤

1. 打开「出口」页，点击 **新建出口**，填写 SOCKS5 或 HTTP 代理参数（例如本地 Clash：`SOCKS5` / `127.0.0.1` / `7890`），点击 **测试** 验证连通性，保存
2. 打开「进程」页，搜索目标进程；点击「出口」列的胶囊可为该进程绑定指定出口（不绑定则使用默认出口）
3. 点击该行右侧 **代理**，状态变为「已代理」即生效；点击 **停止** 恢复原状并卸载 Hook DLL
4. 「设置」页可切换远程 DNS、UDP 代理、局域网绕过、自动注入开关，以及管理保存的进程规则

## 项目结构

```
pproxy/
├─ crates/
│  ├─ pproxy-core/       # 纯逻辑：配置模型、SOCKS5/HTTP 编解码、假 IP 池、绕过规则、IPC 协议、配置存储
│  ├─ pproxy-injector/   # 注入引擎：进程枚举、DLL 注入/卸载、命名管道服务端、会话管理、watcher
│  ├─ pproxy-hook/       # 注入目标进程的 cdylib：MinHook 拦截 + 代理握手 + UDP/DNS 处理
│  ├─ pproxy-app/        # GPUI 桌面界面（进程 / 出口 / 日志 / 设置）
│  ├─ pproxy-wow64/      # 32 位辅助程序：回传 LoadLibraryW / FreeLibrary 地址
│  └─ pproxy-testkit/    # 测试支持：mock SOCKS5/HTTP 代理、靶机、进程 & 临时目录守卫
├─ packaging/            # MSI（WiX）与 EXE 安装包（Inno Setup）脚本
├─ docs/                 # 架构说明、测试说明、截图
├─ scripts/              # 便携版 / MSI / EXE 打包脚本、界面截图脚本
└─ .github/workflows/    # CI（fmt / clippy / build / test）与 Release
```

## 测试

首次运行端到端测试前需先构建 64 位与 32 位测试组件：

```powershell
cargo build --workspace
cargo build -p pproxy-hook --target i686-pc-windows-msvc
cargo build -p pproxy-wow64 --target i686-pc-windows-msvc
cargo build -p pproxy-testkit --bin pproxy-test-target --target i686-pc-windows-msvc
cargo test --workspace
```

- **单元测试**：`pproxy-core`（协议编解码、假 IP、绕过规则、配置存储）、`pproxy-injector`（进程枚举与缓存、管道、引擎、探针）、`pproxy-hook`（地址转换、DNS 决策、UDP 解析等）、`pproxy-app`（图标提取与 ICO 生成、托盘、配置路径解析）
- **端到端测试**：`pproxy-testkit/tests/e2e.rs` 真实注入 `pproxy-test-target` 靶机进程，通过内置 mock SOCKS5 / HTTP 代理验证：带认证 TCP + 远程 DNS、HTTP CONNECT、UDP（IP 字面量与域名）、停止后卸载 DLL 恢复直连、关闭远程 DNS 走本地解析、自动注入规则、出口连通性探针，以及 **32 位 WOW64 靶机的注入、代理与卸载**

详见 [docs/TESTING.md](docs/TESTING.md)。测试使用唯一临时目录并注册 Drop 守卫，异常退出也会清理子进程与临时文件。

## 参与贡献

见 [CONTRIBUTING.md](CONTRIBUTING.md)。提交前请运行：

```powershell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo build --workspace
cargo test --workspace
```

## 致谢与参考

- [GPUI](https://gpui.rs) / [GPUI Kit](https://github.com/longbridge/gpui-kit) — 桌面 UI 框架与组件库
- [MinHook](https://github.com/TsudaKageyu/minhook) — Windows API Hook 库
- 设计与实现参考了开源的 [proxinject](https://github.com/HorusGod007/proxinject)、[OpenProxifier](https://github.com/4111y80y/OpenProxifier) 等按进程代理实现

## License

[MIT](LICENSE)
