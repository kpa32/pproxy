# PProxy 架构说明

## 1. 总览

PProxy 由 6 个 crate 组成，纯逻辑与 Windows API 隔离，便于单元测试：

| Crate | 类型 | 职责 |
| --- | --- | --- |
| `pproxy-core` | lib | 不依赖 Windows API 的纯逻辑：配置模型与持久化、SOCKS5 / HTTP CONNECT 编解码、假 IP 池、绕过规则、IPC 消息与分帧、i18n 静态翻译辅助 |
| `pproxy-injector` | lib | Windows 侧引擎：进程枚举与快照缓存、DLL 单次注入、命名管道客户端、会话管理、自动注入 watcher、连接表与流量累计、出口探针 |
| `pproxy-hook` | cdylib | 注入目标进程并**常驻**的 DLL：MinHook 拦截 Winsock DNS/TCP/UDP API，直接连接上游代理解析/转发，连接/流量跟踪，提供 IPC 管道服务端 |
| `pproxy-app` | bin (`pproxy.exe`) | GPUI + GPUI Kit 桌面界面：进程 / 连接 / 规则 / 出口 / 日志 / 设置六页、自绘标题栏、圆角窗口、系统托盘、进程图标、多语言 |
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
- Hook 注入一次后常驻，停止 / 恢复、配置更新、日志查看都通过 IPC 完成，**常驻期间不会反复加载/卸载 DLL**；需要彻底清理时可显式安全卸载，之后仍可重新注入；
- PProxy 重启后通过探测各进程的 Hook 管道自动重新接入常驻 Hook。

## 3. 注入、IPC 与生命周期

### 3.1 注入（常驻期间只注入一次）

`inject_dll_with_helper(pid, dll_path, wow64_helper)`：
1. 校验非自身进程；`IsWow64Process2` 判断目标架构；
2. 规范化 DLL 路径并取模块文件名；若目标中已加载同名模块（`module_base` 命中），直接返回 `already_loaded: true`，**不再调用 `LoadLibraryW`**；
3. 解析目标内 `kernel32!LoadLibraryW` / `FreeLibrary` 地址：同架构取本进程导出（KnownDLL 地址一致）；WOW64 目标运行 32 位 `pproxy-wow64.exe` 解析并缓存（子进程以 `CREATE_NO_WINDOW` 启动）；
4. `OpenProcess` → `VirtualAllocEx` + `WriteProcessMemory` 写入 DLL 路径 → `CreateRemoteThread(LoadLibraryW)` → 等待 15s → 校验退出码与模块快照。

### 3.2 IPC：Hook 为管道服务端，PProxy 为客户端

每个已注入进程由 Hook 提供两条字节模式命名管道（Hook 侧同步句柄、每连接独立线程；PProxy 侧重叠 I/O + 超时）：

- `\\.\pipe\pproxy-<pid>-cmd`：PProxy → Hook，`Init { config }` / `Update { config }` / `Disable` / `Unload`
- `\\.\pipe\pproxy-<pid>-evt`：Hook → PProxy，`Hello { pid, arch, version, enabled, proxy_label }` / `State { enabled, proxy_label }` / `Event { level, category, message }` / `ConnectionOpened { id, protocol, target, port, route, egress }` / `ConnectionTraffic { id, up_bytes, down_bytes }` / `ConnectionClosed { id, up_bytes, down_bytes }` / `ConnectionEvent { id, protocol, target, port, route, reason, detail }`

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
   - `Disable`：`enabled=false`、清空当前配置、关闭全部 UDP 会话、结束并清空连接跟踪（发送关闭事件），回复 `State{enabled:false}`；Hook 保持常驻直通；
   - `Unload`：进入安全卸载流程（见 3.5）；成功后关闭 cmd 管道并 `FreeLibraryAndExitThread` 卸载自身；若条件不满足则恢复原状态并回复 `State`，继续服务；卸载清理阶段释放连接跟踪表；
   - EOF / 错误：关闭当前连接，重建 cmd 管道等待下一个 PProxy；**不卸载、不改配置**。
5. 所有 detour 入口先检查 `passthrough()`（TLS 重入保护 + 未启用/正在卸载则直通）与 `current_config()`；每个 detour 还持有 `DetourGuard` 统计在途调用数。

### 3.5 安全卸载（Unload）

`Engine::unload_process(pid)` 发送 `Unload` 后轮询 `hook_module_base(pid)` 直到模块消失（超时 15s）。Hook 侧的卸载由同一命令线程完成，步骤：

1. `pause_for_unload()`：设置 `UNLOADING` 原子标志（所有新 detour 立即透传、DNS 不再分配假 IP），保留原配置以便中止恢复；关闭全部 UDP 中继会话；
2. 等待所有在途 detour 结束（`ACTIVE_DETOURS == 0`）且应用释放全部假 `ADDRINFO`（`dns::outstanding_allocations() == 0`）；若 8s 内未满足，恢复原启用状态与配置、发送 `State` 并在日志说明原因（中止卸载，Hook 继续可用）；
3. `MinHook::disable_all_hooks()` 还原全部原始 WinSock/DNS 入口（MinHook 内部挂起线程并修正位于被改写区域内的指令指针），随后再次等待在途 detour 归零；
4. 校验目标进程其他线程：挂起除当前线程与事件线程外的线程，读取线程上下文，确认没有线程 IP 落在 Hook DLL 映像范围内；若发现则恢复线程稍后重试（覆盖 detour 入口序言竞态），超时则恢复 hooks 并中止；挂起期间只做系统调用与栈上存储，避免进程堆锁死锁；
5. 停止并 join 内部事件线程（`CancelSynchronousIo` 打断阻塞的管道等待）；
6. `MinHook::uninitialize()` 释放 trampoline；释放 Hook 持有的堆分配（配置、fake-IP 池、DNS/UDP map、事件通道、NBIO map），Drop 所有内部线程句柄；
7. 回到命令循环关闭 cmd 管道句柄并调用 `FreeLibraryAndExitThread` 卸载 DLL。此后目标进程可再次被 `LoadLibraryW` 注入并重新开始完整生命周期（MinHook 与全部静态状态都是新实例）。

已卸载的 PID 会被引擎加入 `suppressed`（pid → exe 名）直到进程退出、用户手动注入（`inject_process`）或规则被显式重新应用（`apply_rule_now`），避免匹配自动注入规则的进程在卸载完成后立刻被 watcher 重新注入；同 exe 新启动的进程不受影响。卸载不迁移已建立的 TCP 连接（仍连向上游代理直至关闭）。

### 3.4 注入器会话与关闭

- `SessionInfo.state`：`Connecting` / `Active` / `Disabled` / `Unloading` / `Failed`；`Disabled` 表示 Hook 常驻且 IPC 已连接但代理暂停，仍保留在 sessions 中，UI 显示「已注入·暂停」，点击「代理」直接通过现有 cmd 管道发送 `Init` 重新启用；`Unloading` 表示正在执行安全卸载，UI 显示「卸载中」并禁用/替换操作按钮。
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

### 4.4 绕过规则与可配置直连网段

- 核心 `pproxy_core::rules`：
  - `canonical_ip` 将 IPv4-mapped IPv6 归一化为 IPv4；
  - `is_always_direct` 固定不可配置：回环、未指定、多播、广播、IPv6 链路本地；
  - `Cidr` 支持单个 IP（自动 `/32` 或 `/128`）与 IPv4/IPv6 CIDR 解析、规格化（主机位清零、`::ffff:` 映射归一化）、`contains`、`Display`；`CidrParseError` 区分地址错误与前缀错误；
  - `DEFAULT_BYPASS_CIDRS` 预置 `10.0.0.0/8`、`100.64.0.0/10`、`169.254.0.0/16`、`172.16.0.0/12`、`192.168.0.0/16`、`fc00::/7`、`fe80::/10`；
  - `bypass_reason(ip, bypass_lan, &[Cidr])` 返回 `Loopback / Special / Cidr`，`should_bypass_with` 与兼容旧接口的 `should_bypass`（使用默认列表）基于它判断；`parse_cidrs` 在 Hook 侧容错解析配置（忽略非法与重复项）。
- 配置：`Settings.bypass_lan` 是总开关，`Settings.bypass_cidrs: Vec<String>` 保存用户列表；旧配置缺省该字段时 serde 默认填入预置列表，空数组表示“仅固定回环/特殊地址直连”。`HookConfig` 新增 `bypass_cidrs`（同时带默认值，兼容旧帧缺少字段）；`RuntimeConfig` 在 Hook 侧解析为 `Vec<Cidr>`。
- 路由：TCP `route_for_target` 对 IP 目标调用 `bypass_reason`，UDP 复用同一路由；`Target::Domain`（含远程 DNS 假 IP 还原出的域名）不参与 CIDR 匹配，始终走代理，因此内网 FQDN 需用其 IP/CIDR 或单标签主机名。（单标签主机名在 `bypass_lan` 开启时仍由本地 DNS 解析；`localhost`/`.local` 始终本地解析。）
- 设置页保存 `bypass_cidrs` / `bypass_lan` 时 `set_settings` 检测到变化会向所有 Active/Connecting 会话推送 `Update` 热生效，无需重新注入；UI 在添加前用 `Cidr::from_str` 校验并规格化、去重，限制 256 条，提供移除与恢复默认。

### 4.5 连接监视与流量统计

- **Hook 侧**（`crates/pproxy-hook/src/connection.rs`）：
  - 每个 Hook 进程维护 `RwLock<HashMap<SOCKET, Arc<Tracked>>>` 与单调连接 id；`Tracked` 保存协议、目标、端口、出口标签及原子 `up/down`、`reported_up/down` 计数器；
  - 代理 TCP 握手成功后在 `connect_via_proxy` 末尾 `track_tcp`；代理 UDP 会话在 `connect_dgram` 与首次 `send_through_session` 时 `track_udp_if_absent`；`closesocket_detour` 调用 `forget` 发出最终 `ConnectionClosed`；`Disable` 时 `close_all`，`Unload` 清理阶段 `clear`；
  - 字节统计：复用/扩展已有 `send`/`recv`/`sendto`/`recvfrom`/`WSASend`/`WSARecv` 等 detour，对非数据报（TCP）同步调用按返回值或 `bytes_sent`/`bytes_recvd` 计数；UDP 在 `send_through_session` 与 `session_read` 按应用载荷长度计数（relay 封装不计）；`ConnectEx` 首包按 `send_data_length` 计入上行。`MSG_PEEK` 不计数；重叠/IOCP 调用直接透传不计数；
  - 流量上报：数据路径与事件线程 `recv_timeout` 调用 `flush_if_due()`，每 500ms 最多一次扫描活跃连接，仅发送变化项的绝对计数（`ConnectionTraffic`）；事件通道仍为有界非阻塞 `try_send`，满时丢弃；
  - 非代理决策：TCP 直连绕过（`record_bypass`，跳过回环避免噪音）、策略回退直连（`FallbackDirect`）、阻断（`ProxyBlocked`）、代理握手/连接失败（`HandshakeFailed` / `ConnectFailed` + 详细描述）以 `ConnectionEvent` 一次性上报；
  - PProxy 重连时事件线程写完 `Hello` 后调用 `replay_active()`，重发所有活跃连接的 `ConnectionOpened` 与当前 `ConnectionTraffic`。
- **Engine 侧**：
  - 会话线程将连接消息交给 `ConnectionTable`；记录按 `(pid, hook_id) -> row_id` 映射，row id 由引擎单调分配，避免 Hook 重载后 id 复用覆盖历史；上限 `CONNECTION_CAPACITY = 2000`，FIFO 淘汰已关闭行，活跃行不淘汰；
  - `ConnectionInfo` 保存 pid/进程名/协议/目标/端口/路由/出口（在线会话优先使用配置出口名，否则 Hook 标签）/原因码 + 详情/活跃状态/起止时间/上下行字节；`ConnectionTraffic` 与 `ConnectionClosed` 更新绝对值并累计 `total_up_bytes` / `total_down_bytes`；离线/暂停/进程退出/会话移除时由引擎将未关闭行标记结束（`SessionEnded` / `Disabled` / `ProcessExited`）；
  - `connections_revision()` 原子版本号随表变化递增，UI 仅版本变化时克隆 `connections_snapshot()`；`clear_connection_history()` 只移除已关闭行并保留累计流量与活跃连接。
- **UI**（`pages/connections.rs` + `connection_view.rs`）：侧边栏「连接」页，顶部四张统计卡（活跃代理连接、已记录连接、上传/下载总量与实时速率）、搜索框、路径筛选（全部/代理/直连/阻断/失败）、仅活跃开关、清空记录；`uniform_list` 虚拟化 50px 行 + 常显滚动条，列显示状态/协议、进程/PID、目标、路径/出口、↑↓字节、时间/持续时间；纯函数 `filter_connections` / `format_bytes` / `format_rate` / `format_duration` / `format_target` 有单元测试。
- **限制**：连接表与累计流量仅在内存，PProxy 重启清空（活跃连接由重放恢复）；不记录载荷；不提供强制断开；TCP 重叠 IOCP I/O 不计入字节；UDP 每个 socket 一行（目标取首次/连接目标），直接/绕过 UDP 流量不逐包记录。

## 5. 配置与持久化

- 路径优先级：`PPROXY_CONFIG_PATH` 环境变量 > 程序目录存在 `portable.txt`（绿色便携版标记）时的同目录 `config.json` > 默认 `~/.pproxy/config.json`（`%USERPROFILE%\.pproxy\config.json`）
- JSON 文档：`profiles`、`default_profile_id`、`rules`、`settings`（`theme`、`language`、`proxy_failure`、`remote_dns`、`proxy_udp`、`bypass_lan`、`bypass_cidrs`、`auto_inject`）；`bypass_cidrs` 缺失时默认填入预置网段列表，显式空数组保留为空
- 写入采用同目录 `.json.new` + `sync_all` + 原子 `rename`；读取容忍 UTF-8 BOM，拒绝高于当前 schema 的版本，损坏文件回退默认配置并在日志页报错
- 规则来源：规则页「新建规则」可预先按 exe 名绑定出口（要求合法 exe 文件名，禁止路径与通配符字符）；手动或自动注入成功后也会自动 upsert 规则（保留已有规则的 `auto_inject` 标志；新规则继承全局 `auto_inject`）
- 设置页修改 `remote_dns` / `proxy_udp` / `bypass_lan` / `bypass_cidrs` / `proxy_failure` / `language` 会向所有 Active/Connecting 会话推送 `Update`；`Disabled` 会话不会收到更新，避免误启用

## 6. 桌面界面

- 单实体 `PProxyApp`（`crates/pproxy-app/src/app.rs`），页面渲染拆分在 `pages/` 下
- 每 350ms 轮询引擎快照（进程缓存、连接版本号、会话、日志增量、配置），仅在变化时 `cx.notify()`；启动后首次快照期间以 40ms / 80ms 快速轮询。日志页：引擎环形缓冲容量 20,000；UI `LogsState` 用 `VecDeque<Arc<LogEntry>>` 维护全量与筛选视图（O(1) 入队/淘汰，Arc 共享避免复制），仅可见行由 `uniform_list` 按固定行高构建，并叠加常显滚动条。连接页只在 `connections_revision` 变化时克隆快照并重建筛选缓存，速率由快照累计字节差 / 时间差估算，2 秒无增长归零
- **侧边栏六页**：进程 0 / 连接 1 / 规则 2 / 出口 3 / 日志 4 / 设置 5
- **连接页**（`pages/connections.rs`）：四张统计卡（活跃代理连接、已记录连接、上传/下载总量与实时速率）、搜索框、路径分段筛选、仅活跃开关、清空记录；虚拟化列表列：状态/协议、进程/PID、目标、路径/出口、流量、时间/持续时间
- **设置页直连网段编辑器**：总开关 + 输入框（单 IP / CIDR）+ 添加/恢复默认 + 校验错误提示（空、地址非法、前缀非法、重复、超过 256 条）+ 网段列表（每行移除）；添加时会自动开启总开关；关闭总开关时提示列表未生效
- **进程列表性能与分组**：`uniform_list` 虚拟化，只构建/布局可见行；纯逻辑模块 `process_view`（有单元测试）按搜索 / 仅已代理筛选并缓存 `filtered_groups`；同可执行文件名的进程合并为一个 `ProcessGroup` 行（显示实例数、已注入/已代理聚合状态），点击行或「查看」打开实例二级列表（单实例代理/停止/卸载 + 全部代理/全部停止/全部卸载）；列表右侧叠加常显 `Scrollbar`（`ScrollbarMode::Always`），滚轮与拖动共用 `UniformListScrollHandle`。进程行明确标记 `未注入 / 已注入·暂停 / 已代理 / 连接中 / 卸载中 / 异常`，底部统计已注入与已代理数量并提供「卸载全部」按钮
- **规则页**：独立「规则」页（`pages/rules.rs`）列出全部 exe→出口规则、运行/已代理统计、自动注入开关与删除；「新建规则」弹窗可输入未运行的 exe 名并选择出口，保存时 `parse_rule_name` 校验为裸文件名；若全局自动注入关闭会显示提示横幅。规则只匹配 exe 本身，不继承子进程
- **窗口**：默认 16:9（1152×648，按主屏工作区等比缩放以适配高 DPI 小屏），最小尺寸 820×460（同样受工作区约束）；GUI 子系统（`#![cfg_attr(not(test), windows_subsystem = "windows")]`），启动无控制台
- **自绘标题栏**：gpui-component `TitleBar`（`TitleBar::window_options()` + `appears_transparent`），最小化/最大化/关闭走 `WindowControlArea` 命中测试；浅色主题标题栏使用灰色底面 `#e8ecef`（深色 `#0f1114`），根容器 1px 外描边 `#c5ced6` / `#3a424c`，使窗口在白底背景上边界清晰
- **圆角窗口**（`window_chrome.rs`）：优先 `DwmSetWindowAttribute(DWMWA_WINDOW_CORNER_PREFERENCE, DWMWCP_ROUND)`（Windows 11）；返回失败（Windows 10）时子类化窗口过程，`WM_SIZE` 时 `CreateRoundRectRgn` + `SetWindowRgn` 更新圆角区域，最大化时恢复方形，DPI 变化按 `GetDpiForWindow` 缩放半径
- **系统托盘**（`tray.rs`）：独立线程 + `HWND_MESSAGE` 窗口持有 `Shell_NotifyIconW`；`window.on_window_should_close` 直接 `ShowWindowAsync(SW_HIDE)` 隐藏到托盘（返回 `false`，无气泡提示）；托盘左键恢复窗口，右键菜单 显示主窗口 / 隐藏到托盘 / 退出 PProxy；菜单与提示随 `language` 更新
- **进程图标**（`icons.rs`）：`SHGetFileInfoW(SHGFI_ICON | SHGFI_LARGEICON)` → RGBA → PNG → `gpui::Image`，按可执行路径小写缓存，后台批量提取；运行时绘制品牌 `HICON`（翡翠绿圆角块 + 白色路由图形）供窗口与托盘使用
- **品牌资源**：`assets/pproxy.ico`（由 `cargo run -p pproxy-app --example gen_icon` 生成，多尺寸 PNG 载荷）与版本信息通过 `build.rs` + `embed-resource` 嵌入 `pproxy.exe`
- **主题**：柔和炭灰/浅灰中性色（非纯黑）+ 翡翠绿强调色：`ink #047857`（亮）/ `#238636`（暗），`accent_text #047857` / `#3fb950`，`accent_soft #ecfdf5` / `#14261b`，正文字色 `#24292f` / `#e6e8eb`，标题栏 `title_bg #e8ecef` / `#0f1114`，外描边 `window_border #c5ced6` / `#3a424c`；`apply_theme` 同时把配色投影到 gpui-component（按钮 `primary`、开关、焦点环、通知等）
- **多语言**：`Settings.language`（`zh_cn` / `en`），UI 文案使用 `i18n::t/tf` 内联双语，引擎与 Hook 日志通过 `pproxy_core::i18n::t` 选择语言；切换语言会更新搜索框占位符、托盘菜单与已启用 Hook 的日志语言；系统/安装包文案（README、Inno Setup 安装向导中/英文）同步提供
- **管理员权限与自动提权**：GPUI 0.3.0 嵌入 `asInvoker` manifest，额外添加 `requireAdministrator` manifest 会导致 CVTRES 资源冲突，因此 `main.rs` 在创建应用前通过 `OpenProcessToken` + `GetTokenInformation(TokenElevation)` 检查当前令牌；未提权时调用 `ShellExecuteW("runas", current_exe)` 触发标准 Windows UAC 弹窗重新启动自身，然后退出未提权实例（成功启动退出码 0；取消/失败弹出简短说明后退出码 1）。`pproxy-injector::winutil::is_process_elevated` 同样用于失败原因分类（权限不足 vs 受保护进程）。注意：直接双击或非管理员终端运行 `pproxy.exe` 会弹出 UAC；`cargo test` 不执行 `main`，不受影响；截图自动化脚本需在已提权终端运行。

### 6.1 注入失败信息层级

- **渲染/引擎分层**：引擎 `inject_internal` 把 `InjectError` 归类为简短用户文案（`EngineInner::friendly_injection_error`，如「目标进程拒绝加载 Hook DLL（通常受沙箱或安全策略保护）」「访问被拒绝（受保护进程）」「缺少 Hook DLL」「注入超时」），原始 Win32/管道错误仅通过 `log_injection_error` 写入日志页；`injection_failures -> {pid, message}` 暴露给 UI。
- **自动重试与日志节流**：后台自动注入对失败 PID 最多尝试 3 次（8s 退避）；`LoadLibraryFailed` 属于确定性沙箱拒绝，首次失败即记满重试上限、不再重试，且只记一条 `Info` 级技术日志（不产生告警刷屏）；手动重试、规则重新应用、新进程启动或删除规则会清除/重置失败状态。
- **UI 信息层级（避免满屏红色）**：
  - 单个进程行：无会话且存在失败记录时显示「注入失败」+ 简短原因 + 「重试」；
  - 分组行/实例弹窗：只要该 exe 已有至少一个实例注入成功（`injected > 0`，通常是浏览器主进程/GPU 进程），其余拒绝注入的实例不算错误——分组行显示正常代理/已注入状态与中性「N 个辅助进程已跳过」说明；实例弹窗不渲染这些红色行，而是在列表底部合并为一条中性信息卡（说明受沙箱保护、不直接联网、不会重试，并列出 PID）；「全部代理」不会重试被跳过的 PID；规则页同样把这类失败显示为中性「辅助进程已跳过」；
  - 仅当 `injected == 0`（没有任何实例被注入，应用实际未代理）时，分组、实例行和规则页才显示红色「注入失败 / 无法注入」及可操作的重试；
  - 规则应用/批量注入提示：只要部分实例成功，用成功/信息通知并注明跳过的辅助进程数量，不再用红色警告刷屏；单进程失败通知也使用简短原因，技术细节引导查看日志。

## 7. 测试架构

```
pproxy-testkit/tests/e2e.rs
  ├─ MockProxy (127.0.0.1:0)        记录握手事件；TCP 回显；UDP 回复 "pong"；可指定端口重启
  ├─ pproxy-test-target (子进程)      READY → 等待 stdin "go" → 多步操作 → RESULT<n>
  └─ pproxy-injector::Engine         真实 inject_dll → 常驻 Hook 管道 → 策略/重连测试
```

- 所有监听套接字仅绑定回环地址，避免测试触发 Windows 防火墙弹窗；
- 每个测试独立临时配置目录，`TargetProcess` / `TempDir` / `MockProxy` 的 `Drop` 负责清理；靶机收到 EOF 退出；
- 代理不可用策略测试使用本机非回环 LAN IP 的未监听端口作为“直连目标”，通过 Hook 日志区分直连回退 / 阻断，并通过同端口重启 MockProxy + 等待 5.3s 冷却验证自动恢复；
- 卸载生命周期端到端用例覆盖：活动/暂停状态卸载后模块消失且目标行为恢复、同进程三轮“注入→代理→卸载→再注入”、规则下卸载抑制 watcher 重注、手动注入/规则重应用解除抑制、新进程重新自动注入、多进程 `unload_all`、应用持有假 `ADDRINFO` 时卸载安全中止并在释放后恢复、32 位 WOW64 DLL 卸载。
- 连接监视与直连网段端到端用例覆盖：活跃 TCP 连接（`hold tcp` 靶机模式）的 Open/周期 Traffic/Close 与字节累计、清空历史保留总量、UDP 会话字节、引擎重启重新连接后活跃连接重放、空直连列表时 LAN 走代理 → 热更新为 `lan/32` 后直连且不重新注入、MockProxy 未再收到连接、引擎生成 `Direct / DirectCidr` 记录并持久化配置。详细用例见 [TESTING.md](TESTING.md)。

## 8. 发布产物

`Release` 工作流在推送 `v*` 标签（或手动 `workflow_dispatch`）时构建并上传三种产物：

| 产物 | 脚本 | 工具 |
| --- | --- | --- |
| `PProxy-<version>-windows-x64-portable.zip` | `scripts/build-dist.ps1` | PowerShell `Compress-Archive` |
| `PProxy-<version>-windows-x64-setup.exe` | `scripts/build-installer.ps1` + `packaging/inno/pproxy.iss` | Inno Setup 6（内置仓库自带的 `ChineseSimplified.isl`） |
| `PProxy-<version>-windows-x64.msi` | `scripts/build-msi.ps1` + `packaging/wix/pproxy.wxs` | WiX Toolset v5（`dotnet tool`） |

安装包按当前用户安装到 `%LOCALAPPDATA%\Programs\PProxy`，创建快捷方式；卸载不删除 `~/.pproxy` 配置。便携版 zip 内含 `portable.txt`，使应用使用同目录 `config.json`。
