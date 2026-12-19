# PProxy

**Windows 按进程代理出口配置工具。** 为任意指定进程注入轻量常驻 Hook DLL，把它的 TCP / UDP / DNS 流量转发到 SOCKS5 或 HTTP 代理出口；无需虚拟网卡、无需 TUN 驱动、无需修改目标程序、无需全局系统代理。

[English](README.md) · [架构说明](docs/ARCHITECTURE.md) · [测试说明](docs/TESTING.md) · [Releases](https://github.com/kpa32/pproxy/releases)

![进程页](docs/screenshots/processes.png)

## 功能

- **按进程代理**：进程列表实时刷新，支持搜索（进程名 / PID / 路径）、「仅已代理」筛选与常显滚动条；选择出口后一键「代理」/「停止」。相同可执行文件的进程（例如 17 个 `firefox.exe` 实例）会合并为一行并显示实例数，点击该行弹出实例二级列表，可对单个实例操作，也可「全部代理」/「全部停止」。列表采用虚拟化渲染和过滤缓存，几百个进程也能流畅滚动。
- **出口配置**：可复用的 **SOCKS5**（无认证 / RFC 1929 用户名密码）与 **HTTP CONNECT**（Basic 认证）出口档案，内置连通性探测并显示延迟。
- **TCP**：Hook `connect` / `WSAConnect` / `WSAConnectByNameA/W` / `WSAConnectByList` / `ConnectEx`，在 `connect` 返回应用前完成代理握手。
- **DNS**：Hook `getaddrinfo` / `GetAddrInfoW`（以及 `freeaddrinfo` / `FreeAddrInfoW`），返回 `198.18.0.0/15` 假 IP，在 `connect` / `sendto` 时还原为域名交给代理解析（SOCKS5 域名请求 / HTTP CONNECT），避免本地 DNS 泄露。
- **UDP**：Hook `sendto` / `recvfrom` / `send` / `recv` / `WSASend*` / `WSARecv*` / `select` / `WSAPoll` / `closesocket`；每个应用 UDP 套接字独立 SOCKS5 UDP ASSOCIATE 中继，并把中继就绪事件映射回 `select` / `WSAPoll`。
- **只注入一次，Hook 常驻**：Hook DLL 每个目标进程只加载一次，常驻直到被卸载或目标退出。PProxy 只是控制面：
  - 数据路径：`目标应用 → 进程内 Hook DLL → 上游 SOCKS5/HTTP 代理 → 目标服务器`。
  - PProxy（`pproxy.exe`）只负责注入、下发配置、显示状态/日志、启停控制，不转发业务流量；它可以随时退出、崩溃或重启，不影响已注入进程的数据面。
  - 常驻 Hook 保持最后一次配置并持续提供按 PID 命名的管道（`\\.\pipe\pproxy-<pid>-cmd` / `-evt`），新启动的 PProxy 自动重新连接；**常驻期间无需反复注入**。
  - **停止** 发送 `Disable`：Hook 暂停拦截、恢复原始 WinSock 直通，但 DLL 保持常驻；再点 **代理** 通过同一管道启用，无需重新注入。
- **安全清理 / 卸载 Hook**：界面明确区分每个进程/分组的 **未注入 / 已注入·暂停 / 已代理 / 连接中 / 卸载中 / 异常** 状态，并在底部统计已注入数量。每个已注入实例都有 **卸载** 按钮，分组二级列表提供 **全部卸载**，进程页底部提供 **卸载全部**。卸载是真正的 DLL 卸载流程：停止代理 → 排空在途 Hook 调用 → 等待应用释放所有 Hook 分配的假 DNS `ADDRINFO` 结果 → 还原全部原始 WinSock/DNS 入口 → 校验目标进程所有线程的指令指针都不在 Hook DLL 内 → 停止内部事件线程、释放 Hook 持有的堆和映射 → 最后 `FreeLibraryAndExitThread` 卸载自身；卸载后可再次注入（支持反复注入 / 卸载循环）。若仍有调用或 DNS 结果未释放，卸载会安全中止并保留 Hook 正常工作。卸载匹配自动注入规则的进程后，该 PID 不会被后台 watcher 立刻重新注入（进程退出、手动点「代理」或重新应用规则后恢复）；同一 exe 新启动的进程仍会照常自动注入。
- **代理不可用策略**（默认 **禁止网络**）：
  - **禁止网络（fail-closed）**：上游代理不可达或握手超时时直接阻断连接，绝不回退直连（避免 IP / DNS 泄露）；冷却期（5 秒）后下一条连接自动重试代理。
  - **回退直连（fail-open）**：仅“代理不可达 / 握手超时”才回退本地直连；代理在线但认证失败或明确拒绝目标时不会直连。冷却期内直接直连，冷却后下一条连接重新先试代理，代理恢复后自动回到代理路径。
  - UDP 遵循同一策略（包括 HTTP 出口无法承载 UDP 的情况）。已建立的连接无法在代理与直连之间迁移，仅对之后新建的连接生效。
- **进程规则与自动注入**：在独立的「规则」页管理可执行文件名 → 出口绑定，程序**尚未启动时也可以预先配置**：输入可执行文件名（如 `firefox.exe`）、选择出口并保存，进程启动后自动注入。**保存规则时会立即应用到已在运行的匹配进程**：未注入的直接注入、处于暂停状态的常驻 Hook 自动恢复、已建立会话的出口变更即时下发。只要已有至少一个实例（通常是主进程）成功注入，其余受沙箱/安全策略保护而拒绝注入的辅助进程会在实例列表中折叠为一条中性的 **辅助进程已跳过** 提示——不再显示整屏红色失败行或重试按钮；Firefox 等浏览器由主进程处理联网。只有**所有匹配实例都无法注入**时，才显示可操作的 **注入失败** 状态、简短非技术原因与 **重试** 按钮。后台自动重试最多 3 次（沙箱拒绝加载 `LoadLibraryW` 会立即停止重试），完整 Win32/管道技术细节只写入 **日志**。规则**仅按可执行文件名精确匹配，不自动继承子进程**——子进程需要代理时请单独为它添加规则。手动暂停的进程不会被后台扫描自动恢复，运行中的进程不会重复注入。
- **可配置直连网段（绕过代理）**：回环地址（`127.0.0.0/8`、`::1`、`localhost`、`*.localhost`、`*.local`）及特殊用途地址出于安全考虑始终直连。**设置 → 绕过指定内网 / 直连网段** 提供可编辑的 IPv4 / IPv6 列表，支持单个 IP 或 CIDR（默认预置 RFC1918、CGNAT、链路本地、IPv6 ULA / 链路本地），可添加、移除、恢复默认，带格式校验与去重；保存后热更新到已注入进程，无需重新注入。列表作用于 TCP / UDP 的 IP 目标；通过远程 DNS 假 IP 流程解析的完整域名（例如内网域名 `nas.corp.example`）仍会交给代理，内网主机请使用 IP/CIDR 或单标签主机名。
- **连接监视与流量统计**：独立的「连接」页实时展示活跃与近期经代理的 TCP / UDP 连接：进程名 / PID、目标 `域名或 IP:端口`、路径标记（**代理 / 直连 / 阻断 / 失败**）、出口或原因、开始时间 / 持续时间、上传 / 下载字节数，以及累计流量与实时速率估算。支持按路径、仅活跃、关键字筛选；「清空记录」只移除已结束记录并保留累计流量。记录保存在 2,000 条内存环形缓冲中，使用虚拟化列表 + 常显滚动条；本地直连 / 阻断 / 失败的 TCP 决策显示为一次性记录（回环地址不记录以避免噪音）；新 PProxy 实例重新连接常驻 Hook 时会重放当前活跃连接。不记录任何载荷内容。
- **运行日志**：生命周期、TCP、DNS、UDP 与错误事件，支持按级别筛选、暂停、清空。日志页使用虚拟化固定行高列表 + 常显滚动条，筛选视图增量缓存，环形缓冲最多保留 20,000 条；仅构建可见行，达到上限时滚动与实时刷新依然流畅。
- **自动申请管理员权限**：注入受保护或高权限进程需要管理员令牌，因此 PProxy 始终以管理员身份运行。未提权启动时立即通过标准 Windows UAC 弹窗（`ShellExecuteW("runas")`）重新启动自身并退出未提权实例；取消 UAC 时给出简短说明后退出，避免在降级状态下静默运行。
- **现代桌面界面**：GPUI + GPUI Kit，自绘无边框标题栏使用明显的灰色底面并带 1px 外窗口描边（浅色窗口叠在其他白色窗口上也能清晰分辨边界）、圆角窗口（Windows 11 使用 DWM 圆角，Windows 10 回退圆角窗口区域）、16:9 默认窗口（自动适配显示区域）、柔和炭灰配色 + 翡翠绿强调色、浅色 / 深色 / 跟随系统、**简体中文 / English** 界面与日志语言切换。
- **进程图标与托盘**：按可执行路径后台提取并缓存真实图标；托盘图标支持显示主窗口 / 隐藏到托盘 / 退出，关闭窗口直接静默隐藏到托盘（不弹气泡）。
- **无控制台窗口**：主程序为 Windows GUI 子系统；32 位 WOW64 辅助程序用 `CREATE_NO_WINDOW` 启动。
- **退出行为与失败开放**：PProxy 退出时 Hook 保持最后状态；Hook 安装或连接失败时目标进程行为如同未注入；目标进程退出时 DLL 由系统自然卸载。

## 工作原理

```
┌──────────────────┐   按 PID 命名的命名管道 IPC   ┌──────────────────────────────┐
│    pproxy.exe    │ ───────────────────────────▶ │  目标进程（常驻 pproxy_hook） │
│  GPUI 控制界面    │  Init / Update / Disable      │  MinHook 拦截 Winsock / DNS   │
│  注入器 / 引擎    │ ◀─────────────────────────── │  Hello / State / Event        │
└──────────────────┘                              └───────────────┬──────────────┘
                                                                  │ SOCKS5 / HTTP CONNECT
                                                                  │ UDP ASSOCIATE
                                                                  ▼
                                                         ┌──────────────────┐
                                                         │ 上游代理          │
                                                         │ (Clash/v2ray/…)  │
                                                         └──────────────────┘
```

详细设计见 [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)。

## 安全边界与已知限制

- PProxy 始终以管理员权限运行（标准令牌无法注入更高完整性级别或受保护进程）。未提权启动时会立即弹出标准 UAC 窗口重新以管理员身份启动，并退出原未提权实例；取消 UAC 会显示简短提示后退出。注入仍要求与目标为**同一用户**（或管理员令牌可打开目标）。32 位（WOW64）目标需要随包提供的 `pproxy_hook_x86.dll` 与 `pproxy-wow64.exe`。
- 进程规则只按**可执行文件名**（不区分大小写）匹配，不会自动接管子进程；需要代理子进程时请单独为子进程的可执行文件添加规则。
- 多进程应用（浏览器、Electron/WebView 等）可能有大量同名进程；其中沙箱化的内容/工具进程通常会拒绝 DLL 注入（通常是目标进程内 `LoadLibraryW` 失败）。只要至少一个匹配实例（主进程）成功注入，其余拒绝会被当作正常的 **辅助进程已跳过**，在实例列表中折叠为一条中性说明，而不是红色错误；只有所有实例都无法注入时，才在应用层面显示简短失败原因与 **重试**。Firefox 的网络请求由主进程处理，因此注入主进程即可让代理生效；如果某个应用的网络请求完全位于沙箱化子进程中，则代理可能无法生效。完整技术细节保留在 **日志** 页。
- 代理握手与数据转发全部在目标进程内完成；代理凭据通过本机按 PID 命名的命名管道传递；配置文件保存在 `~/.pproxy/config.json`（便携模式在程序同目录），依赖 Windows 用户目录权限保护，凭据为明文 JSON。
- 默认策略为 **禁止网络**，避免代理不可用时静默直连造成泄露；**回退直连** 需用户显式开启并接受上述取舍。
- HTTP 出口不支持 UDP：`禁止网络` 模式下阻断 UDP，`回退直连` 模式下直连；UDP 重叠 I/O（`lpOverlapped` 非空）与 `WSAEventSelect` 通知不拦截，直接透传；未拦截 `GetAddrInfoExW`。
- 假 IP 仅 IPv4（`198.18.0.0/15`）；IPv6-only 的 `getaddrinfo` 查询回退本地解析；`IPV6_V6ONLY` 套接字无法使用 IPv4 代理。
- 回环地址（`127.0.0.0/8`、`::1`）、未指定、多播、广播及 IPv6 链路本地地址永远直连。其余直连范围来自设置页可编辑的 **绕过指定内网 / 直连网段** CIDR 列表（默认开启并预置标准私有网段）。CIDR 匹配作用于 IP 目标；通过远程 DNS 解析的域名目标会直接交给代理，不会因为本地解析到内网 IP 就自动绕过（内网域名请使用其 IP/CIDR 或单标签主机名）。旧配置缺少 `bypass_cidrs` 时自动继承默认列表；手工修改产生的非法条目会被 Hook 忽略。
- 连接监视记录仅保存在内存中，PProxy 重启后清空（重新连接常驻 Hook 时会重放当前活跃连接）；已结束记录上限 2,000 条。流量字节统计覆盖经代理的应用层同步 `send`/`recv`/`WSASend`/`WSARecv` 调用以及 UDP 数据报；TCP 重叠 / IOCP I/O 不计入，直连/绕过流量也不计量。监视器不采集载荷内容，也不提供强制断开连接功能。
- 由旧版 PProxy 注入的常驻 Hook 在升级后仍可继续工作并重新连接，但已加载的旧 DLL 不包含新的监视协议，也不会识别 `bypass_cidrs`；请重启对应目标程序一次（或在其支持卸载时卸载后重新注入），才能获得连接监视与可配置直连网段功能。
- 本工具通过用户态 API Hook 工作，不加载内核驱动；部分反作弊 / EDR 可能对进程内 Hook 敏感，请自行评估合规与使用场景。
- 安全卸载会还原全部被 Hook 的 API 并移除 DLL，但无法把已建立的 TCP 连接改回直连（它们会继续经上游代理直到关闭）；如果应用尚未释放 Hook 分配的假 DNS 结果，卸载会拒绝继续（中止并提示）。由旧版 PProxy 注入、不支持 `Unload` 协议的进程需重启一次后才能使用新版卸载命令。

## 下载与安装

从 [GitHub Releases](https://github.com/kpa32/pproxy/releases) 下载：

| 产物 | 说明 |
| --- | --- |
| `PProxy-<version>-windows-x64-portable.zip` | **绿色便携版**：解压即用。内含 `portable.txt`，配置保存在程序同目录 `config.json`，不写注册表、不写 `~/.pproxy` |
| `PProxy-<version>-windows-x64-setup.exe` | **EXE 安装包**（Inno Setup）：按当前用户安装到 `%LOCALAPPDATA%\Programs\PProxy`，创建开始菜单与可选桌面快捷方式 |
| `PProxy-<version>-windows-x64.msi` | **MSI 安装包**（WiX Toolset v5）：当前用户安装，支持标准静默部署与卸载 |

卸载不会删除 `~/.pproxy/config.json`；需要彻底清理时手动删除该目录。

### 从源码构建

要求：Windows 10/11 x64、Rust stable（MSVC 工具链）、Visual Studio Build Tools（MSVC + Windows SDK）。

```powershell
# 构建全部 64 位组件
cargo build --release --workspace
# 构建 32 位 Hook DLL 与 WOW64 辅助程序（打包脚本会自动执行）
cargo build --release -p pproxy-hook --target i686-pc-windows-msvc
cargo build --release -p pproxy-wow64 --target i686-pc-windows-msvc

# 便携版 zip（绿色版）
powershell -ExecutionPolicy Bypass -File scripts/build-dist.ps1
# MSI 安装包（需要 dotnet tool install --global wix --version 5.0.2）
powershell -ExecutionPolicy Bypass -File scripts/build-msi.ps1
# EXE 安装包（需要 Inno Setup 6: choco install innosetup）
powershell -ExecutionPolicy Bypass -File scripts/build-installer.ps1
```

产物输出到 `dist/`。便携版解压后目录：

```
pproxy.exe               # 桌面程序（GUI 子系统，无控制台）
pproxy_hook_x64.dll      # 64 位注入 Hook
pproxy_hook_x86.dll      # 32 位注入 Hook（WOW64 目标）
pproxy-wow64.exe         # 32 位 LoadLibrary/FreeLibrary 地址探测辅助程序
portable.txt             # 便携模式标记
README.md / README.zh-CN.md / LICENSE / CHANGELOG.md
```

开发模式运行：`cargo run -p pproxy-app`。

**配置路径优先级**：环境变量 `PPROXY_CONFIG_PATH` → 程序目录存在 `portable.txt` 时的同目录 `config.json` → 默认 `~/.pproxy/config.json`（`%USERPROFILE%\.pproxy\config.json`）。

### 使用步骤

1. 打开「出口」页，点击 **新建出口**，填写 SOCKS5 或 HTTP 代理参数（例如本地 Clash：`SOCKS5 / 127.0.0.1 / 7890`），点击 **测试** 验证连通性，保存。
2. 打开「进程」页，搜索目标进程（合并的同名进程可点开二级列表选择具体实例）；点击「出口」列的胶囊可为该进程绑定指定出口（不绑定则使用默认出口）。
3. 点击该行右侧 **代理**，状态变为「已代理」即生效；点击 **停止** 暂停转发，Hook 保持常驻，再点 **代理** 即可恢复，无需重新注入。
4. 若要在程序**启动前或运行中**配置：打开「规则」页 → **新建规则**，输入可执行文件名（如 `firefox.exe`）并选择出口，保持「启动时自动注入」开启后保存。已在运行的实例会立即接入，之后启动的实例也会自动注入。子进程需单独添加规则，不会自动继承。
5. 「设置」页可切换主题、语言（简体中文 / English）、远程 DNS、UDP 代理、编辑直连网段/IP 列表（绕过代理的内网地址）、自动注入，以及「代理不可用时」策略（默认 **禁止网络**，可选 **回退直连**）。
6. 打开「连接」页可实时查看当前经代理的连接、直连/阻断决策、出口与上传/下载流量统计。

## 项目结构

```
pproxy/
├─ crates/
│  ├─ pproxy-core/       # 纯逻辑：配置、SOCKS5/HTTP 编解码、假 IP 池、绕过规则、IPC、i18n 辅助
│  ├─ pproxy-injector/   # 引擎：进程缓存、单次注入、管道客户端、会话、watcher、探针
│  ├─ pproxy-hook/       # 注入目标进程的常驻 cdylib：MinHook 拦截、代理握手、UDP/DNS
│  ├─ pproxy-app/        # GPUI 桌面界面（进程 / 连接 / 规则 / 出口 / 日志 / 设置）、托盘、图标、多语言
│  ├─ pproxy-wow64/      # 32 位辅助程序：回传 LoadLibraryW / FreeLibrary 地址
│  └─ pproxy-testkit/    # 测试支持：mock SOCKS5/HTTP 代理、靶机、进程/目录守卫、端到端测试
├─ packaging/            # WiX MSI 与 Inno Setup 安装包定义
├─ docs/                 # 架构说明、测试说明、截图
├─ scripts/              # 便携版 / MSI / EXE 打包脚本、界面截图脚本
└─ .github/workflows/    # CI（fmt / clippy / build / x86 / test）与 Release 打包
```

## 测试

先构建 64 位与 32 位测试前置组件，再运行全部测试：

```powershell
cargo build --workspace
cargo build -p pproxy-hook --target i686-pc-windows-msvc
cargo build -p pproxy-wow64 --target i686-pc-windows-msvc
cargo build -p pproxy-testkit --bin pproxy-test-target --target i686-pc-windows-msvc
cargo test --workspace
```

- **单元测试**：`pproxy-core`（协议编解码、假 IP 池、绕过规则、CIDR 解析/匹配与可配置直连列表、配置存储、IPC）、`pproxy-injector`（进程缓存、管道客户端、引擎、连接表与流量统计、探针）、`pproxy-hook`（地址转换、DNS 决策矩阵、UDP 辅助、自定义 CIDR 路由、管道服务端）、`pproxy-app`（图标/ICO、托盘、配置路径、窗口尺寸适配、进程分组与筛选、规则名校验、连接筛选与流量格式化）。
- **端到端测试**（`crates/pproxy-testkit/tests/e2e.rs`）：真实 `CreateRemoteThread + LoadLibraryW` 注入靶机 + 进程内真实 mock SOCKS5/HTTP 代理，覆盖带认证 TCP + 远程 DNS、HTTP CONNECT、UDP（IP/域名）、停止/恢复不重新注入、引擎重启重新连接常驻 Hook、WOW64 32 位注入/切换/卸载、关闭远程 DNS、**在目标进程启动前预先创建规则**后自动注入一次且不恢复已暂停进程、**对已在运行的进程添加规则并立即应用**（复用暂停的常驻 Hook 而不重新注入、注入未注入实例、同 exe 多实例、在线会话切换出口、自动注入开关）、**安全卸载 Hook**（同进程三轮注入/卸载循环、活动/暂停状态卸载、全部卸载、规则下卸载抑制与手动/规则重应用、同名新进程自动注入、持有假 DNS 结果时安全中止）、**连接监视**（活跃 TCP 连接与字节统计及关闭、UDP 会话字节、引擎重启后重放活跃连接）、**热更新自定义直连 CIDR 且不重新注入**，出口探针，以及代理不可用策略（禁止网络阻断与恢复、回退直连与自动回代理、认证失败不直连、UDP 两种策略）。

测试使用唯一临时目录、仅回环监听与 `Drop` 守卫，不残留进程、文件或系统防火墙弹窗。详见 [docs/TESTING.md](docs/TESTING.md)。

## 参与贡献

见 [CONTRIBUTING.md](CONTRIBUTING.md)。提交前请运行：

```powershell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo build --workspace
cargo test --workspace
```

## 致谢

- [GPUI](https://gpui.rs) / [GPUI Kit](https://github.com/longbridge/gpui-kit) — 桌面 UI 框架与组件库
- [MinHook](https://github.com/TsudaKageyu/minhook) — Windows API Hook 库
- 设计参考：[proxinject](https://github.com/HorusGod007/proxinject)、[OpenProxifier](https://github.com/4111y80y/OpenProxifier)

## License

[MIT](LICENSE)
