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
| `pproxy-core` | 配置增删改 / 规则归一化 / 校验、配置存储原子写与 BOM / 损坏 / 版本处理、SOCKS5 客户端编解码与错误分支、HTTP CONNECT 编解码、假 IP 池分配 / 回查 / 淘汰、绕过规则边界、IPC 分帧与超限保护 |
| `pproxy-injector` | 进程枚举与快照缓存（重复刷新复用 path / arch）/ 架构查询 / 存活判断 / 模块基址、DLL 与 WOW64 辅助程序查找、WOW64 地址输出解析、重叠 I/O 命名管道往返（连接超时、读写、多帧合并、EOF、同名占用）、出口探针地址解析与拒绝路径、引擎配置持久化 / 日志环形缓冲 / 错误路径 |
| `pproxy-hook` | sockaddr ↔ Target 转换（IPv4/IPv6/IPv4-mapped）、代理 sockaddr 构造、DNS 决策矩阵、服务名解析、伪造 ADDRINFO 链表构造、路由判定（本地 / 局域网 / 公网 / 假 IP）、主机名解析、UDP 最近目的映射、FD_SET / WSABUF 辅助函数 |
| `pproxy-app` | 品牌托盘 `HICON` 生成、多分辨率 ICO 生成（PNG 载荷校验）、进程图标提取（当前可执行文件 → 合法 PNG）、缺失路径返回 `None`、托盘消息窗口创建 / 清理、托盘提示文本截断、便携模式配置路径解析 |

### 2. 端到端测试（`crates/pproxy-testkit/tests/e2e.rs`）

靶机 `pproxy-test-target` 是一个最小控制台程序：启动后打印 `READY`，读取 stdin 中的 `go` 行后执行指定操作并输出 `RESULT OK ...` / `RESULT FAIL ...`。所有测试通过真实 `CreateRemoteThread + LoadLibraryW` 把 `pproxy_hook.dll` 注入靶机，并使用测试进程内启动的 `MockProxy`（真实 SOCKS5 / HTTP 协议实现）验证流量确实经过代理：

| 用例 | 验证点 |
| --- | --- |
| `socks5_tcp_with_auth_and_remote_dns` | SOCKS5 用户名密码认证；`.invalid` 域名通过 `getaddrinfo` 返回假 IP，由代理远程解析（ATYP=DOMAIN）；TCP 数据经隧道回显；停止后会话清理 |
| `http_connect_tcp_with_auth` | HTTP CONNECT Basic 认证；`CONNECT host:port` 权威地址正确；TCP 数据经隧道回显 |
| `socks5_udp_connected_ip_literal` | UDP `connect` + `send/recv` 经 UDP ASSOCIATE 转发；目标为 IP 字面量 |
| `socks5_udp_with_remote_dns` | UDP 目的来自 `getaddrinfo` 假 IP → 代理端收到域名目标；响应解封装 |
| `stop_process_unhooks_and_unloads_dll` | 停止代理后 `pproxy_hook.dll` 从目标模块列表消失；后续请求不再经代理（本地解析失败）；代理只收到第一次连接 |
| `remote_dns_disabled_leaves_resolution_local` | 关闭远程 DNS 后不再拦截解析，不联系代理 |
| `auto_inject_rule_injects_matching_process` | 开启 watcher + 规则后，匹配可执行文件启动即自动注入并代理（使用独立复制改名的靶机避免并行测试干扰） |
| `profile_probe_works_for_socks5_and_http` | 「测试连接」探针走真实 SOCKS5/HTTP 握手；错误密码返回认证失败 |
| `wow64_x86_target_injects_proxies_and_unloads` | 32 位（WOW64）靶机：通过 `pproxy-wow64.exe` 解析 32 位 `LoadLibraryW` / `FreeLibrary` 地址，注入 x86 Hook DLL，经代理访问域名；停止后 DLL 从模块列表消失且后续请求恢复直连 |

### 3. 界面视觉与交互验收

`scripts/screenshot.ps1` 用于启动 `pproxy.exe`、模拟点击侧边栏 / 指定控件并把窗口截图保存到 `docs/screenshots/`：

```powershell
powershell -ExecutionPolicy Bypass -File scripts/screenshot.ps1 -OutFile docs/screenshots/processes.png
powershell -ExecutionPolicy Bypass -File scripts/screenshot.ps1 -OutFile docs/screenshots/proxies.png -NavIndex 1
```

可用 `PPROXY_CONFIG_PATH` 指向临时配置来做演示数据，不污染用户真实配置。

## 测试纪律

- 测试不留下临时文件：所有临时目录使用 `std::env::temp_dir()` 下唯一名称并在 `Drop` 中删除
- 测试不留下进程：`TargetProcess` 的 `Drop` 关闭 stdin、超时后 `kill()` 并 `wait()`；`MockProxy` 线程在 `Drop` 置停止标记并 join accept 线程
- 端到端测试不依赖外部网络：mock 代理在本地 `127.0.0.1:0` 随机端口，TCP 内建回显，UDP 固定回复 `pong`
- 每个测试使用独立配置目录与随机端口，可并行执行
