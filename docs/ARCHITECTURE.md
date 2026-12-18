# PProxy 架构说明

## 1. 总览

PProxy 由 6 个 crate 组成，纯逻辑与 Windows API 隔离，便于单元测试：

| Crate | 类型 | 职责 |
| --- | --- | --- |
| `pproxy-core` | lib | 不依赖 Windows API 的纯逻辑：配置模型与持久化、SOCKS5 / HTTP CONNECT 编解码、假 IP 池、绕过规则、IPC 消息与分帧、i18n 静态翻译辅助 |
| `pproxy-injector` | lib | Windows 侧引擎：进程枚举与快照缓存、DLL 单次注入、命名管道客户端、会话管理、自动注入 watcher、出口探针 |
| `pproxy-hook` | cdylib | 注入目标进程并**常驻**的 DLL：MinHook 拦截 Winsock DNS/TCP/UDP API，直接连接上游代理解析/转发，提供 IPC 管道服务端 |
| `pproxy-app` | bin (`pproxy.exe`) | GPUI + GPUI Kit 桌面界面：进程 / 规则 / 出口 / 日志 / 设置五页、自绘标题栏、圆角窗口、系统托盘、进程图标、多语言 |
| `pproxy-wow64` | bin (32 位) | 极简辅助程序：输出本进程 `kernel32!LoadLibraryW` / `FreeLibrary` 地址，供 64 位注入器注入 32 位 WOW64 进程 |
| `pproxy-testkit` | lib + bin | `pproxy-test-target` 靶机、mock SOCKS5/HTTP 代理、测试守卫，仅用于测试 |

## 2. 角色划分与数据路径

**pproxy.exe 只是控制面（管理端），不转发业务流量。真正的数据面在目标进程内部的 Hook DLL。**

```
目标应用
  │  connect() / sendto() / getaddrinfo()   ← 被进程内 pproxy_hook.dll 拦截
  ▼
pproxy_hook.dll（运行于目标进程）
  │  需要代理：直接 connect 到上游 SOCKS5/HTTP 代理并握手、转发
  │  需要直连：调用原始 Winsock
  ▼
上游代理（Clash 127.0.0.1:7890 / 远程 SOCKS5 / HTTP）
  ▼
目标服务器

pproxy.exe（GPUI 管理端）
  │  通过 \\.\pipe\pproxy-<pid>-cmd / -evt 下发配置、接收状态与日志
  ▼
pproxy_hook.dll
```

这样设计的原因：

- 数据路径不经过 `pproxy.exe`，UI 无需实现高性能 TCP/UDP 中继；
- pproxy.exe 退出、崩溃或重启不影响目标进程的代理数据面；
- Hook 只注入一次并常驻，停止 / 恢复、配置更新、日志查看都通过 IPC 完成，**不会反复加载/卸载 DLL**；
- PProxy 重启后通过探测各进程的 Hook 管道自动重新接入常驻 Hook。

## 3. 注入、IPC 与生命周期

### 3.1 注入（只注入一次）

`inject_dll_with_helper(pid, dll_path, wow64_helper)`：
1. 校验非自身进程；`IsWow64Process2` 判断目标架构；
2. 规范化 DLL 路径并取模块文件名；若目标中已加载同名模块（`module_base` 命中），直接返回 `already_loaded: true`，**不再调用 `LoadLibraryW`**；
3. 解析目标内 `kernel32!LoadLibraryW` / `FreeLibrary` 地址：同架构取本进程导出（KnownDLL 地址一致）；WOW64 目标运行 32 位 `pproxy-wow64.exe` 解析并缓存（子进程以 `CREATE_NO_WINDOW` 启动）；
4. `OpenProcess` → `VirtualAllocEx` + `WriteProcessMemory` 写入 DLL 路径 → `CreateRemoteThread(LoadLibraryW)` → 等待 15s → 校验退出码与模块快照。

### 3.2 IPC：Hook 为管道服务端，PProxy 为客户端

每个已注入进程由 Hook 提供两条字节模式命名管道（Hook 侧同步句柄、每连接独立线程；PProxy 侧重叠 I/O + 超时）：

- `\\.\pipe\pproxy-<pid>-cmd`：PProxy → Hook，`Init { config }` / `Update { config }` / `Disable`
- `\\.\pipe\pproxy-<pid>-evt`：Hook → PProxy，`Hello { pid, arch, version, enabled, proxy_label }` / `State { enabled, proxy_label }` / `Event { level, category, message }`

为什么分成两条管道：Windows 对同步管道句柄的同一文件对象串行化 I/O；单句柄会在工作线程阻塞读命令时卡住事件写入。Hook 侧事件写入通过有界 `sync_channel` 非阻塞投递，目标线程永远不会因管道 I/O 阻塞；断线期间日志被丢弃。

连接与重连：

- Hook 的 cmd / evt 线程各自循环 `CreateNamedPipeW` → `ConnectNamedPipe` → 处理 → 断开后重建监听实例；
- PProxy 退出时仅关闭客户端句柄，Hook 保留当前配置并继续服务数据面，等待下一个 PProxy 实例；
- 新 PProxy 的 watcher 首次扫描会调用 `discover_existing_hooks()`：对运行中进程尝试 `try_connect_client(cmd)` + 短超时连接 evt；成功后根据 `Hello` 中的 `enabled` 恢复会话状态（Active / Disabled），若为启用则发送 `Update` 同步当前配置。

消息格式：每行一个 JSON 对象（`\n` 分隔），单帧上限 1 MiB。`HookConfig` 中代理主机在注入器侧预解析为 `SocketAddr`，Hook 连接代理不需要本地 DNS。

### 3.3 Hook 生命周期

1. `DllMain(PROCESS_ATTACH)` 仅 `DisableThreadLibraryCalls` 并 `CreateThread` 拉起工作线程（不在装载器锁内做重活）；
2. 工作线程创建事件通道 → 启动 evt 管道服务线程；
3. 一次性安装全部 MinHook（`ConnectEx` 通过 `WSAIoctl(SIO_GET_EXTENSION_FUNCTION_POINTER)` 获取，安装前调用 `WSAStartup`），标记 `hooks_ready`；安装失败时记录错误并保持 fail-open；
4. cmd 管道服务循环处理：
   - `Init` / `Update`：应用配置（`enabled=true`、热更新、重置代理健康状态），回复 `State{enabled:true}` 并记录日志；
   - `Disable`：`enabled=false`、清空当前配置、关闭全部 UDP 会话，回复 `State{enabled:false}`；Hook 保持常驻直通；
   - EOF / 错误：关闭当前连接，重建 cmd 管道等待下一个 PProxy；**不卸载、不改配置**。
5. 所有 detour 入口先检查 `passthrough()`（TLS 重入保护 + 未启用则直通）与 `current_config()`；Hook 不再调用 `FreeLibraryAndExitThread`，DLL 随目标进程退出由系统卸载。

### 3.4 注入器会话与关闭

- `SessionInfo.state`：`Connecting` / `Active` / `Disabled` / `Failed`；`Disabled` 表示 Hook 常驻且 IPC 已连接但代理暂停，仍保留在 sessions 中，UI 显示「未代理」，点击「代理」直接通过现有 cmd 管道发送 `Init` 重新启用。
- `Engine::stop_process`：发送 `Disable` 并等待 `State{enabled:false}`（最多 2s）后返回，不卸载 DLL。
- `Engine::shutdown`：停止 watcher、设置 `shutting_down`、关闭所有客户端管道并 join 会话线程；**不发送 `Disable`**，常驻 Hook 保留当前配置，供下次启动的 PProxy 重新连接。
- `Engine::refresh_processes` 使用可复用 `ProcessCache`：每秒扫描只对新增 PID 调用 `OpenProcess` / `QueryFullProcessImageNameW` / `IsWow64Process2`，同名存活 PID 复用 path / arch；路径查询默认使用栈上 2 KiB 缓冲，超长路径才回退 64 KiB 堆缓冲。
- `auto_inject_scan` 跳过所有已有 session 的 PID（包括 `Disabled`），因此不会反复注入，也不会自动恢复被手动暂停的进程。
- 规则按**可执行文件名**保存，可在目标程序未运行时通过「规则」页预先创建；watcher 扫描到匹配进程启动即自动注入。规则只匹配该 exe 本身，**不继承子进程**；子进程需要代理时由用户单独添加规则。
- 显式应用规则（`Engine::apply_rule_now` / `apply_rules_now`，由 UI 在保存规则、重新开启规则自动注入或打开全局自动注入时后台调用）：刷新进程快照后对匹配进程立即生效——无会话的注入、`Disabled`/`Failed` 的常驻 Hook 通过现有管道发送 `Init` 恢复（不重新注入）、在线但出口不同的会话发送 `Update` 并更新会话信息；返回 `matched/activated/updated/failed` 统计（受沙箱/权限限制失败会如实计入并在日志中记录）。`inject_lock` 串行化 watcher 与 UI 的注入/恢复操作，避免并发重复注入；watcher 扫描仍跳过包括 `Disabled` 在内的已有会话，因此手动暂停不会被后台自动恢复。

## 4. Hook 处理细节

### 4.1 DNS（远程解析）

- 拦截 `getaddrinfo` / `GetAddrInfoW` 与 `freeaddrinfo` / `FreeAddrInfoW`（部分 Windows 版本两者同地址，安装时检测别名只挂一次；释放时同时检查两个全局表）；
- `decide_dns()` 在 `remote_dns` 关闭、空主机名、IP 字面量、`AI_NUMERICHOST`、`AI_PASSIVE`、`localhost` / `*.localhost` / `*.local`、IPv6-only 查询以及（开启局域网绕过时的）单标签主机名情况下回退原始解析；
- 假 IP 由 `FakeIpPool` 从 `198.18.0.0/15` 分配，域名 ↔ IP 双向映射，容量 16384，超限 FIFO 淘汰。

### 4.2 TCP

- 拦截 `connect` / `WSAConnect` / `WSAConnectByNameA/W` / `WSAConnectByList` / `ConnectEx`；
- `connect_via_proxy`：`BlockingScope` 记录并临时清除非阻塞标志 → 原 `connect` 到解析后的代理地址（AF_INET6 套接字自动使用 IPv4-mapped 地址）→ 握手（10 秒超时，`select` + 截止时间，不改 `SO_RCVTIMEO`）→ 恢复阻塞模式；失败时 `shutdown` 并返回 WSA 错误码；
- `ConnectEx` 同步完成隧道建立并可发送首包（不投递 IOCP 完成包）。

### 4.3 代理不可用策略（默认 Block）

`RuntimeConfig.proxy_failure` 来自全局设置，经 `Init`/`Update` 热更新：

- `ProxyAttemptMode`：`TryProxy` / `SkipToDirect` / `SkipToBlock`
- 健康状态：`PROXY_LAST_FAILURE: Mutex<Option<Instant>>`，`PROXY_FAILURE_COOLDOWN = 5s`
- **代理不可达** 定义：连接代理 TCP 失败，或握手错误为 `Timeout` / `Io`；**认证失败、协议错误、SOCKS5 REP 拒绝、HTTP 非 407/407 状态** 属于“代理在线但拒绝”，绝不触发直连回退。
- TCP：
  - 冷却期内：`Direct` → 直接连目标；`Block` → 立即返回 `WSAECONNREFUSED`（快速失败，不再每次等超时）；
  - 尝试代理：连接失败且 `Direct` → 在同一 socket 上回退直连（Windows 上 connect 失败后 socket 可复用，有单元测试验证）；`Block` → 返回原错误并记录“已阻断连接”；
  - 代理握手超时/IO 错误：记录失败窗口并进入冷却，当前 socket 返回错误（已连到代理的流不能安全复用为直连），后续新连接按策略处理；
  - 握手成功：清除失败状态，若此前失败过记录“代理已恢复”；
  - 回退直连：`Target::Ip` 直接构造 sockaddr；`Target::Domain`（含假 IP 还原出的域名）用原始 `getaddrinfo` 做本地解析后直连——`Direct` 模式下会产生本地 DNS 查询/泄露，`Block` 模式不会；
  - 首次失败日志做节流（每个冷却窗口只告警一次）。
- UDP：
  - `create_session` 失败分类为 `outage`（连接代理/中继失败、握手超时/IO）与 `rejected`（协议/认证/ASSOCIATE 被拒等）；
  - `resolve_udp_session` 返回 `Session` / `Direct` / `Blocked`：冷却期内直接按策略；outage 时 `Direct` 记录并回退直连、`Block` 阻断；rejected 永不移交直连；
  - `Direct` 回退的 `sendto` / `WSASendTo` / `connect`：对假 IP/域名先本地解析，再用真实 sockaddr 调用原始 API；
  - HTTP 出口（协议不支持 UDP）且开启 UDP 代理时同样按策略：`Block` 阻断 UDP，`Direct` 直连；`proxy_udp=false` 时用户显式关闭 UDP 代理，始终直连；
  - 已建立的 UDP 会话保持原路径直至 socket 关闭；新 socket 按最新健康状态决策。

### 4.4 绕过规则

`should_bypass(ip, bypass_lan)`：
- 永远直连：回环、未指定地址、多播、广播、IPv6 链路本地（IPv4-mapped 归一化后同样规则）；
- `bypass_lan` 开启时直连：`10/8`、`172.16/12`、`192.168/16`、`169.254/16`、`100.64/10`、`fc00::/7`。

## 5. 配置与持久化

- 路径优先级：`PPROXY_CONFIG_PATH` 环境变量 > 程序目录存在 `portable.txt`（绿色便携版标记）时的同目录 `config.json` > 默认 `~/.pproxy/config.json`（`%USERPROFILE%\.pproxy\config.json`）
- JSON 文档：`profiles`、`default_profile_id`、`rules`、`settings`（`theme`、`language`、`proxy_failure`、`remote_dns`、`proxy_udp`、`bypass_lan`、`auto_inject`）
- 写入采用同目录 `.json.new` + `sync_all` + 原子 `rename`；读取容忍 UTF-8 BOM，拒绝高于当前 schema 的版本，损坏文件回退默认配置并在日志页报错
- 规则来源：规则页「新建规则」可预先按 exe 名绑定出口（要求合法 exe 文件名，禁止路径与通配符字符）；手动或自动注入成功后也会自动 upsert 规则（保留已有规则的 `auto_inject` 标志；新规则继承全局 `auto_inject`）
- 设置页修改 `remote_dns` / `proxy_udp` / `bypass_lan` / `proxy_failure` / `language` 会向所有 Active/Connecting 会话推送 `Update`；`Disabled` 会话不会收到更新，避免误启用

## 6. 桌面界面

- 单实体 `PProxyApp`（`crates/pproxy-app/src/app.rs`），页面渲染拆分在 `pages/` 下
- 每 350ms 轮询引擎快照（进程缓存、会话、日志增量、配置），仅在变化时 `cx.notify()`；启动后首次快照期间以 40ms / 80ms 快速轮询
- **进程列表性能与分组**：`uniform_list` 虚拟化，只构建/布局可见行；纯逻辑模块 `process_view`（有单元测试）按搜索 / 仅已代理筛选并缓存 `filtered_groups`；同可执行文件名的进程合并为一个 `ProcessGroup` 行（显示实例数），点击行或「查看」打开实例二级列表（单实例代理/停止 + 全部代理/全部停止）；列表右侧叠加常显 `Scrollbar`（`ScrollbarMode::Always`），滚轮与拖动共用 `UniformListScrollHandle`
- **规则页**：独立「规则」页（`pages/rules.rs`）列出全部 exe→出口规则、运行/已代理统计、自动注入开关与删除；「新建规则」弹窗可输入未运行的 exe 名并选择出口，保存时 `parse_rule_name` 校验为裸文件名；若全局自动注入关闭会显示提示横幅。规则只匹配 exe 本身，不继承子进程
- **窗口**：默认 16:9（1152×648，按主屏工作区等比缩放以适配高 DPI 小屏），最小尺寸 820×460（同样受工作区约束）；GUI 子系统（`#![cfg_attr(not(test), windows_subsystem = "windows")]`），启动无控制台
- **自绘标题栏**：gpui-component `TitleBar`（`TitleBar::window_options()` + `appears_transparent`），最小化/最大化/关闭走 `WindowControlArea` 命中测试；浅色主题标题栏使用灰色底面 `#e8ecef`（深色 `#0f1114`），根容器 1px 外描边 `#c5ced6` / `#3a424c`，使窗口在白底背景上边界清晰
- **圆角窗口**（`window_chrome.rs`）：优先 `DwmSetWindowAttribute(DWMWA_WINDOW_CORNER_PREFERENCE, DWMWCP_ROUND)`（Windows 11）；返回失败（Windows 10）时子类化窗口过程，`WM_SIZE` 时 `CreateRoundRectRgn` + `SetWindowRgn` 更新圆角区域，最大化时恢复方形，DPI 变化按 `GetDpiForWindow` 缩放半径
- **系统托盘**（`tray.rs`）：独立线程 + `HWND_MESSAGE` 窗口持有 `Shell_NotifyIconW`；`window.on_window_should_close` 直接 `ShowWindowAsync(SW_HIDE)` 隐藏到托盘（返回 `false`，无气泡提示）；托盘左键恢复窗口，右键菜单 显示主窗口 / 隐藏到托盘 / 退出 PProxy；菜单与提示随 `language` 更新
- **进程图标**（`icons.rs`）：`SHGetFileInfoW(SHGFI_ICON | SHGFI_LARGEICON)` → RGBA → PNG → `gpui::Image`，按可执行路径小写缓存，后台批量提取；运行时绘制品牌 `HICON`（翡翠绿圆角块 + 白色路由图形）供窗口与托盘使用
- **品牌资源**：`assets/pproxy.ico`（由 `cargo run -p pproxy-app --example gen_icon` 生成，多尺寸 PNG 载荷）与版本信息通过 `build.rs` + `embed-resource` 嵌入 `pproxy.exe`
- **主题**：柔和炭灰/浅灰中性色（非纯黑）+ 翡翠绿强调色：`ink #047857`（亮）/ `#238636`（暗），`accent_text #047857` / `#3fb950`，`accent_soft #ecfdf5` / `#14261b`，正文字色 `#24292f` / `#e6e8eb`，标题栏 `title_bg #e8ecef` / `#0f1114`，外描边 `window_border #c5ced6` / `#3a424c`；`apply_theme` 同时把配色投影到 gpui-component（按钮 `primary`、开关、焦点环、通知等）
- **多语言**：`Settings.language`（`zh_cn` / `en`），UI 文案使用 `i18n::t/tf` 内联双语，引擎与 Hook 日志通过 `pproxy_core::i18n::t` 选择语言；切换语言会更新搜索框占位符、托盘菜单与已启用 Hook 的日志语言；系统/安装包文案（README、Inno Setup 安装向导中/英文）同步提供

## 7. 测试架构

```
pproxy-testkit/tests/e2e.rs
  ├─ MockProxy (127.0.0.1:0)        记录握手事件；TCP 回显；UDP 回复 "pong"；可指定端口重启
  ├─ pproxy-test-target (子进程)      READY → 等待 stdin "go" → 多步操作 → RESULT<n>
  └─ pproxy-injector::Engine         真实 inject_dll → 常驻 Hook 管道 → 策略/重连测试
```

- 所有监听套接字仅绑定回环地址，避免测试触发 Windows 防火墙弹窗；
- 每个测试独立临时配置目录，`TargetProcess` / `TempDir` / `MockProxy` 的 `Drop` 负责清理；靶机收到 EOF 退出；
- 代理不可用策略测试使用本机非回环 LAN IP 的未监听端口作为“直连目标”，通过 Hook 日志区分直连回退 / 阻断，并通过同端口重启 MockProxy + 等待 5.3s 冷却验证自动恢复。详细用例见 [TESTING.md](TESTING.md)。

## 8. 发布产物

`Release` 工作流在推送 `v*` 标签（或手动 `workflow_dispatch`）时构建并上传三种产物：

| 产物 | 脚本 | 工具 |
| --- | --- | --- |
| `PProxy-<version>-windows-x64-portable.zip` | `scripts/build-dist.ps1` | PowerShell `Compress-Archive` |
| `PProxy-<version>-windows-x64-setup.exe` | `scripts/build-installer.ps1` + `packaging/inno/pproxy.iss` | Inno Setup 6（内置仓库自带的 `ChineseSimplified.isl`） |
| `PProxy-<version>-windows-x64.msi` | `scripts/build-msi.ps1` + `packaging/wix/pproxy.wxs` | WiX Toolset v5（`dotnet tool`） |

安装包按当前用户安装到 `%LOCALAPPDATA%\Programs\PProxy`，创建快捷方式；卸载不删除 `~/.pproxy` 配置。便携版 zip 内含 `portable.txt`，使应用使用同目录 `config.json`。
