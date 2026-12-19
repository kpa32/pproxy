# 测试说明

## 运行方式

```powershell
# 1. 先构建工作区（端到端测试需要 target/<profile>/pproxy_hook.dll）
cargo build --workspace
# 2. 构建 32 位测试组件（WOW64 端到端用例需要）
cargo build -p pproxy-hook --target i686-pc-windows-msvc
cargo build -p pproxy-wow64 --target i686-pc-windows-msvc
cargo build -p pproxy-testkit --bin pproxy-test-target --target i686-pc-windows-msvc
# 3. 运行全部测试（单元 + 端到端）
cargo test --workspace
```

32 位组件路径默认从 Cargo 交叉编译输出目录（`target/i686-pc-windows-msvc/<profile>/`）查找，也可用环境变量 `PPROXY_HOOK_DLL_X86`、`PPROXY_WOW64_HELPER`、`PPROXY_TEST_TARGET_X86` 覆盖。

只跑某个 crate：

```powershell
cargo test -p pproxy-core
cargo test -p pproxy-injector --lib
cargo test -p pproxy-hook
cargo test -p pproxy-testkit --test e2e -- --nocapture
```

## 测试分层

### 1. 单元测试（纯逻辑，无需注入）

| Crate | 覆盖内容 |
| --- | --- |
| `pproxy-core` | 配置增删改 / 规则归一化 / 校验、默认策略 `Block` 与缺省字段反序列化、`bypass_cidrs` 默认值与显式空列表保留、配置存储原子写与 BOM / 损坏 / 版本处理、`~/.pproxy` 默认路径、SOCKS5 客户端编解码与错误分支、HTTP CONNECT 编解码、假 IP 池分配 / 回查 / 淘汰、绕过规则边界、CIDR 解析 / 规格化 / 前缀与地址校验 / IPv4+IPv6+映射地址匹配 / 自定义列表替换默认网段 / 绕过原因分类、IPC 分帧与超限保护（含连接事件与非技术错误文案）、i18n 选择 |
| `pproxy-injector` | 进程枚举与快照缓存（重复刷新复用 path / arch）/ 架构查询 / 存活判断 / 模块基址、DLL 与 WOW64 辅助程序查找、WOW64 地址输出解析、管道客户端连接超时 / 往返 / 多帧合并 / EOF、出口探针与拒绝路径、引擎配置持久化 / 日志环形缓冲 / 错误路径、注入失败用户文案归类（隐藏 Win32/LoadLibraryW 细节、中英文切换）、连接表（Open/Traffic/Close/一次性事件、累计流量单调更新、PID 关闭原因、清空已结束保留活跃与总量、2,000 条 FIFO 淘汰、Hook 重载后行 id 唯一、Engine 版本号与快照） |
| `pproxy-hook` | sockaddr ↔ Target 转换（IPv4/IPv6/IPv4-mapped）、代理 sockaddr 构造、DNS 决策矩阵、服务名解析、伪造 ADDRINFO 链表构造、路由判定（本地 / 局域网 / 公网 / 假 IP）、可配置 CIDR 路由与绕过原因、主机名解析、UDP 最近目的映射、FD_SET / WSABUF 辅助函数、连接跟踪目标格式化、Hook 管道服务端与客户端断开重建、事件线程阻塞连接时的安全停止（CancelSynchronousIo）、Windows connect 失败后 socket 可复用性 |
| `pproxy-app` | 品牌托盘 `HICON` 生成、多分辨率 ICO 生成（PNG 载荷校验）、进程图标提取（当前可执行文件 → 合法 PNG）、缺失路径返回 `None`、托盘消息窗口创建 / 清理、托盘提示文本截断、便携模式配置路径解析、16:9 窗口尺寸适配高 DPI 小屏、圆角半径 DPI 缩放、进程视图按 exe 合并分组 / 同名搜索匹配全部实例 / PID 搜索匹配单实例 / 仅已代理过滤、规则名校验（裸文件名、自动补 `.exe`、拒绝路径与通配符）、日志状态模型（筛选视图增量更新/最新在上、20,000 条容量淘汰与筛选对齐）、连接页筛选（搜索 / 路径 / 仅活跃 / 组合条件）、字节 / 速率 / 时长 / IPv6 目标格式化 |

### 2. 端到端测试（`crates/pproxy-testkit/tests/e2e.rs`）

靶机 `pproxy-test-target` 是一个最小控制台程序：启动后打印 `READY`，读取 stdin 中的 `go` 行后执行指定操作并输出 `RESULT OK ...` / `RESULT FAIL ...`；`multi` 模式支持多步 `READY` / `RESULT<n>` 屏障；`hold tcp <host> <port>` 在完成一次回显后保持连接打开，收到第二个 `go` 才关闭（连接监视用例）；`dns-hold` 持有假 `ADDRINFO` 直到第二个 `go`（卸载中止用例）。所有测试通过真实 `CreateRemoteThread + LoadLibraryW` 把 `pproxy_hook.dll` 注入靶机，并使用测试进程内启动的 `MockProxy`（真实 SOCKS5 / HTTP 协议实现，仅监听 `127.0.0.1`）：

| 用例 | 验证点 |
| --- | --- |
| `socks5_tcp_with_auth_and_remote_dns` | SOCKS5 用户名密码认证；`.invalid` 域名通过 `getaddrinfo` 返回假 IP，由代理远程解析（ATYP=DOMAIN）；TCP 数据经隧道回显；进程退出后会话清理 |
| `http_connect_tcp_with_auth` | HTTP CONNECT Basic 认证；`CONNECT host:port` 权威地址正确；TCP 数据经隧道回显 |
| `socks5_udp_connected_ip_literal` | UDP `connect` + `send/recv` 经 UDP ASSOCIATE 转发；目标为 IP 字面量 |
| `socks5_udp_with_remote_dns` | UDP 目的来自假 IP → 代理端收到域名目标；响应解封装 |
| `stop_disables_and_enable_resumes_without_reinjecting` | 停止仅发送 `Disable`：模块仍加载且地址不变，后续请求绕过代理直连失败；再次「代理」复用同一 DLL/管道恢复，代理只看到启用期间的连接 |
| `engine_reattaches_to_resident_hook_after_restart` | 销毁 Engine 后常驻 Hook 继续按最后配置代理；新 Engine 自动发现并重新连接同一模块（不重新注入）；停止/退出后会话清理 |
| `wow64_x86_target_injects_proxies_toggles_and_unloads` | 32 位 WOW64 靶机：通过 `pproxy-wow64.exe` 解析 32 位 `LoadLibraryW` / `FreeLibrary` 地址，注入 x86 Hook DLL，代理、暂停、恢复均不卸载模块，最后安全卸载 x86 DLL 并验证恢复直连行为 |
| `remote_dns_disabled_leaves_resolution_local` | 关闭远程 DNS 后不拦截解析，不联系代理 |
| `auto_inject_rule_injects_once_and_does_not_reenable_paused_process` | **目标进程启动前**创建规则；watcher 匹配启动的进程自动注入且只注入一次；重复扫描不重复注入；手动暂停后 watcher 不会自动恢复，且模块保持加载 |
| `apply_rule_now_reenables_paused_resident_hook_and_switches_egress` | **目标已在运行**且常驻 Hook 处于暂停（`Disabled`）时添加规则并立即应用：复用原 Hook 重新启用（不重新注入、模块基址不变）；修改规则出口后向在线会话下发 `Update`，后续请求改走新出口 |
| `apply_rule_now_handles_running_instances_with_and_without_resident_hook` | 同一 exe 的多个已在运行实例：暂停的实例复用常驻 Hook 恢复（日志为「自动启用代理」且无重复注入），未注入实例新注入 Hook；两者均成功经代理访问 |
| `apply_rules_now_respects_auto_inject_switches` | 全局自动注入关闭时所有规则不生效；规则级 `auto_inject=false` 不自动应用；逐条/全部应用只处理开启的规则，已在线实例不重复注入 |
| `unload_restores_target_and_supports_repeated_inject_unload_cycles` | 同一靶机进程三轮注入/卸载循环：活动与暂停状态卸载后 DLL 确实消失、会话移除、目标仍存活且后续请求恢复本地直连失败；再次注入后重新经代理成功；重复卸载幂等 |
| `unload_under_auto_inject_rule_is_not_reinjected_until_proxy_or_rule_reapplied` | 规则 auto_inject 开启时卸载运行中进程，等待多个 watcher 周期也不被重注；手动「代理」或 `apply_rule_now` 解除抑制并恢复代理；原进程退出后同名新进程仍正常自动注入 |
| `unload_aborts_while_app_holds_fake_dns_result_then_succeeds_after_free` | 靶机持有 Hook 分配的假 `ADDRINFO` 时卸载必须安全中止、保留 DLL 并恢复原 Active 状态；靶机释放后仍可正常操作并退出 |
| `unload_all_unloads_multiple_processes` | 两个已注入靶机进程一次 `unload_all` 全部安全卸载，DLL 消失、会话清空、进程存活并恢复直连 |
| `injection_failure_is_recorded_reported_and_cleared_on_rule_removal` | 注入失败（缺失 DLL）会向 UI 记录简短非技术原因（「缺少 Hook DLL」），完整路径/DLL 错误细节保留在日志；`apply_rule_now` 统计失败；删除规则清除失败标记 |
| `connection_monitor_tracks_active_tcp_connection_and_bytes` | 靶机 `hold tcp` 保持连接：连接表出现活跃代理行（PID/协议/域名:端口/出口名）、上下行字节 ≥4、活跃代理连接数与累计流量更新；关闭后行变为已结束且保留字节；清空历史移除已结束行但保留累计流量 |
| `connection_monitor_tracks_proxied_udp_session` | UDP 远程域名经 SOCKS5 转发：连接表出现 Udp 协议代理行（域名目标、出口名）且上下行字节 ≥4，累计流量更新 |
| `connection_monitor_replays_active_connection_after_engine_restart` | 保持 TCP 连接的靶机在 Engine 关闭后常驻 Hook 不断线；新 Engine 重新连接后通过 `replay_active` 恢复活跃连接行与既有字节；关闭连接后同一行更新为已结束 |
| `custom_bypass_cidrs_apply_live_without_reinjecting` | 直连网段为空时 LAN 目标走代理（MockProxy 收到握手）；`set_settings` 热更新为 `lan/32` 后同一会话直连且模块基址不变、代理未再收到连接、连接表出现 `Direct / DirectCidr` 行，配置持久化 |
| `profile_probe_works_for_socks5_and_http` | 「测试连接」探针走真实 SOCKS5/HTTP 握手；错误密码返回认证失败 |
| `block_policy_blocks_when_proxy_offline_and_recovers_without_reinject` | 默认 `Block`：代理离线时连接失败、日志记录阻断且无直连回退；同端口重启代理并等待 5s 冷却后下一条连接自动恢复代理，不重新注入 |
| `direct_policy_falls_back_then_returns_to_proxy_after_recovery` | `Direct`：代理离线时记录回退直连（冷却期内不重复告警）；代理恢复并过冷却后下一条连接自动回到代理并记录恢复 |
| `direct_policy_does_not_fallback_on_auth_failure` | 代理在线但认证失败时绝不回退直连，也不产生回退日志 |
| `udp_block_policy_blocks_without_direct_fallback` | `Block` 下 UDP ASSOCIATE 失败时阻断 UDP（无直连、无回退日志） |
| `udp_direct_policy_attempts_direct_fallback` | `Direct` 下 UDP 代理不可用时走直连回退路径（日志记录回退，无阻断） |

说明：为让 Direct/Block 测试在不依赖外部网络、也不触发 Windows 防火墙弹窗的前提下观察直连回退，测试以本机非回环 LAN IPv4 的未监听端口作为直连目标（关闭 `bypass_lan`），通过 Hook 产生的日志区分“回退直连 / 已阻断 / 已阻断 UDP”；MockProxy 仅绑定 `127.0.0.1`。策略测试包含 5 秒冷却等待，全套测试耗时约 10–25 秒（并行执行取决于机器）。规则应用类用例使用唯一的靶机拷贝名隔离并行测试，并通过模块基址、引擎日志与 MockProxy 收到的连接记录验证“未重复注入 / 重新启用 / 切换出口 / 开关生效”。

### 3. 界面视觉与交互验收

`scripts/screenshot.ps1` 用于启动 `pproxy.exe`、模拟点击侧边栏 / 指定控件，并按客户区裁剪截图保存到 `docs/screenshots/`：

```powershell
powershell -ExecutionPolicy Bypass -File scripts/screenshot.ps1 -OutFile docs/screenshots/processes.png
powershell -ExecutionPolicy Bypass -File scripts/screenshot.ps1 -OutFile docs/screenshots/proxies.png -NavIndex 3
```

`pproxy.exe` 启动时会检查管理员令牌并触发 UAC 重新启动，因此运行截图脚本前请先使用**已提权（管理员）终端**，否则非交互式自动化会被 UAC 弹窗打断。可用 `PPROXY_CONFIG_PATH` 指向临时配置来做演示数据，不污染用户真实配置；演示规则请使用本机未运行的 exe 名，避免启动界面时自动注入真实应用。`-NavIndex` 坐标随界面布局更新（六页顺序：进程 0 / 连接 1 / 规则 2 / 出口 3 / 日志 4 / 设置 5；侧边栏 `x=0.093`，`y=0.234+0.054*i`）。截图脚本会把窗口置顶、移开光标并触发一次鼠标移动，避免 hover 样式进入截图。当前 `docs/screenshots/processes.png` 仍为新增「连接」页签名前的截图，更新界面后需在已提权终端重新运行脚本生成。

## 测试纪律

- 测试不留下临时文件：所有临时目录使用 `std::env::temp_dir()` 下唯一名称并在 `Drop` 中删除
- 测试不留下进程：`TargetProcess` 的 `Drop` 关闭 stdin、超时后 `kill()` 并 `wait()`；`MockProxy` 线程在 `Drop` 置停止标记并 join accept 线程
- 测试不触发系统防火墙弹窗：所有监听套接字仅绑定回环地址（`127.0.0.1`），不使用 `0.0.0.0` / LAN 监听
- 端到端测试不依赖外部网络：mock 代理在本地 `127.0.0.1:0`（或测试指定的本机端口）随机端口，TCP 内建回显，UDP 固定回复 `pong`
- 每个测试使用独立配置目录与端口，可并行执行
