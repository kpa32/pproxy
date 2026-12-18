# PProxy 架构说明

## 1. 总览

PProxy 由 6 个 crate 组成，职责边界清晰，纯逻辑与 Windows API 隔离，便于单元测试：

| Crate | 类型 | 职责 |
| --- | --- | --- |
| `pproxy-core` | lib | 不依赖 Windows API 的纯逻辑：配置模型与持久化、SOCKS5 / HTTP CONNECT 编解码、假 IP 池、绕过规则、IPC 消息与分帧 |
| `pproxy-injector` | lib | Windows 侧引擎：进程枚举、DLL 注入 / 卸载、命名管道服务端、会话管理、自动注入 watcher、出口探针 |
| `pproxy-hook` | cdylib | 注入目标进程的 DLL：MinHook 拦截 Winsock DNS/TCP/UDP API，执行代理握手并转发 |
| `pproxy-app` | bin (`pproxy.exe`) | GPUI + GPUI Kit 桌面界面，进程 / 出口 / 日志 / 设置四个页面 |
| `pproxy-wow64` | bin (32 位) | 极简辅助程序：输出本进程 `kernel32!LoadLibraryW` / `FreeLibrary` 地址，供 64 位注入器注入 32 位 WOW64 进程 |
| `pproxy-testkit` | lib + bin | `pproxy-test-target` 靶机、mock SOCKS5/HTTP 代理、测试守卫，仅用于测试 |

## 2. 进程内数据流

```
应用线程调用 connect()/getaddrinfo()/sendto()
        │
        ▼
  pproxy_hook.dll detour (MinHook)
        │  TLS HookGuard 置位 → 内部调用原函数走 trampoline，避免递归
        ▼
  route_for_target():
    - 本地/局域网/回环 → 直接调用原 API
    - 假 IP (198.18.0.0/15) → 查 FakeIpPool 得到域名 → Target::Domain
    - 普通公网 IP → Target::Ip
        │
        ▼
  TCP: 原 connect 到代理 → SOCKS5(CONNECT/domain) 或 HTTP CONNECT 握手 → 返回 0
  UDP: 首次需要时建立 SOCKS5 UDP ASSOCIATE 会话（1 控制 TCP + 1 中继 UDP / 应用套接字）
  DNS: 返回伪造的 ADDRINFO 链表（注册到全局表，freeaddrinfo/FreeAddrInfoW 时释放）
```

### 2.1 DNS（远程解析）

- 拦截 `getaddrinfo` / `GetAddrInfoW`；同时拦截 `freeaddrinfo` / `FreeAddrInfoW` 释放自建的 `ADDRINFO` 节点（两者在部分 Windows 版本共享同一实现，安装时检测别名只挂一次）
- `decide_dns()` 决定是否使用假 IP：`remote_dns` 关闭、空主机名、IP 字面量、`AI_NUMERICHOST`、`AI_PASSIVE`、`localhost` / `*.localhost` / `*.local`、IPv6-only 查询、以及（开启局域网绕过时的）单标签主机名一律回退原始解析
- 假 IP 由 `FakeIpPool` 从 `198.18.0.0/15` 顺序分配，域名→IP 双向映射，容量 16384，超限按 FIFO 淘汰

### 2.2 TCP

- 拦截 `connect` / `WSAConnect` / `WSAConnectByNameA/W` / `WSAConnectByList` / `ConnectEx`
- `connect_via_proxy`：用 `BlockingScope` 记下并临时清除非阻塞标志 → 原 `connect` 到解析后的代理地址（AF_INET6 套接字自动使用 IPv4-mapped 地址连接 IPv4 代理）→ 握手 → 恢复原阻塞模式
- 握手超时 10 秒（`select` + 截止时间，不修改 `SO_RCVTIMEO`）；失败时 `shutdown` 并返回映射后的 WSA 错误码
- `ConnectEx` 以同步方式完成隧道建立并可选发送首包（不投递 IOCP 完成包）

### 2.3 UDP

- 每个被代理的应用 UDP 套接字拥有一份 `UdpSession`：一条 SOCKS5 控制 TCP（UDP ASSOCIATE）+ 一个连接到代理中继地址的 UDP 套接字
- `sendto` / `WSASendTo` / `send` / `WSASend`：组装 SOCKS5 UDP 头（域名或 IP）经中继发送；记录最近目的以还原 `recvfrom` 的源地址（应用侧看到的是原始假 IP 或真实 IP）
- `recvfrom` / `WSARecvFrom` / `recv` / `WSARecv`：`select` 同时等待应用套接字与中继套接字——应用套接字可读时透传原始 `recvfrom`（处理同一套接字上发往局域网/直连地址的报文），中继可读时解封装；非阻塞与 `SO_RCVTIMEO` 语义保持一致
- `select` / `WSAPoll`：把中继套接字的可读事件映射回应用套接字
- `closesocket`：关闭会话的控制与中继套接字

### 2.4 绕过规则

`should_bypass(ip, bypass_lan)`：
- 永远直连：回环、未指定地址、多播、广播、IPv6 链路本地、IPv4-mapped 归一化后的上述地址
- `bypass_lan` 开启时直连：`10/8`、`172.16/12`、`192.168/16`、`169.254/16`、`100.64/10`、`fc00::/7`

## 3. 注入、IPC 与生命周期

### 3.1 注入

`inject_dll(pid, dll_path)`（以及可显式指定 WOW64 辅助程序路径的 `inject_dll_with_helper`）：
1. 校验非自身进程；`IsWow64Process2` 判断目标架构
2. 解析目标内 `kernel32!LoadLibraryW` / `FreeLibrary` 地址：同架构直接取本进程导出（KnownDLL 在同架构所有进程中映射地址一致）；WOW64 目标运行 32 位 `pproxy-wow64.exe` 解析并缓存（子进程以 `CREATE_NO_WINDOW` 启动，避免控制台闪现）
3. `OpenProcess` → `VirtualAllocEx` + `WriteProcessMemory` 写入 DLL 路径 → `CreateRemoteThread(LoadLibraryW)` → 等待 15s → 检查退出码与模块快照验证加载成功 → 释放远程内存

`eject_dll(pid, arch, dll_name)`：同法在目标内调用 `FreeLibrary`，等待模块从快照消失。

### 3.2 IPC：双命名管道

每个注入会话创建两条字节模式命名管道（服务端重叠 I/O + 超时）：

- `\\.\pipe\pproxy-<pid>-cmd`：注入器 → Hook，`Init` / `Update` / `Shutdown`
- `\\.\pipe\pproxy-<pid>-evt`：Hook → 注入器，`Hello` / `Event{level, category, message}`

**为什么分成两条管道**：Hook 侧使用同步（非重叠）文件句柄。Windows 对同步管道句柄的同一文件对象串行化 I/O——如果读命令和写事件共用一个句柄，工作线程阻塞读下一条命令时，目标进程任意线程写日志都会死锁。分离成两个句柄后读写互不阻塞。

消息格式：每行一个 JSON 对象（`\n` 分隔），单帧上限 1 MiB。`HookConfig` 中代理主机在注入器侧预先解析为 `SocketAddr`，Hook 连接代理时不需要任何本地 DNS。

### 3.3 Hook 生命周期

1. `DllMain(PROCESS_ATTACH)` 仅保存模块句柄并 `CreateThread` 拉起工作线程（不在装载器锁内做任何重活），随后 `DisableThreadLibraryCalls`
2. 工作线程打开 cmd（只读）与 evt（只写）管道（重试 200×10ms）→ 读取 `Init` → 保存配置
3. `MinHook` 以“先创建全部（暂停）→ 写入原始函数表 → `enable_all_hooks`”的顺序安装；`ConnectEx` 通过 `WSAIoctl(SIO_GET_EXTENSION_FUNCTION_POINTER)` 获取指针后挂钩。安装前调用 `WSAStartup`（目标可能是延迟初始化 Winsock 的 Rust 程序）
4. 全部 Hook 就绪后才发送 `Hello`，注入器收到 `Hello` 才把会话标记为 Active（避免测试/用户在安装完成前发请求的竞态）
5. 循环处理 `Update`（热更新配置）与 `Shutdown`/EOF
6. 退出顺序：`begin_stop`（所有 detour 立即直通）→ 关闭 UDP 会话 → `disable_all_hooks` + `uninitialize` → 关闭管道 → `FreeLibraryAndExitThread` 自卸载

**fail-open**：如果管道无法打开、未收到 `Init` 或 Hook 安装失败，DLL 不启用任何 Hook 直接退出工作线程，目标进程保持原样。注入器进程退出时管道断开，Hook 读取到 EOF 也会走完整卸载流程。

### 3.4 注入器会话线程

`EngineInner::run_session` 按「等 cmd 连接 → 等 evt 连接 → 发 Init → 读事件循环（150ms 超时轮询）」运行：
- `Hello` → Active + 日志；`Event` → 写入环形日志（2000 条）
- 超时检查 `stop_requested` 与进程存活；EOF 时区分用户停止 / 进程退出 / 异常断开
- 退出后若目标仍存活且模块仍在，等待 800ms 自卸载后仍存在则调用 `eject_dll` 兜底
- `Engine::stop_process`：写 `Shutdown` → 等待最多 3s 会话自清理 → 超时则强制 `eject_dll` 并记录警告

### 3.5 自动注入 watcher

后台线程按 `watcher_interval`（默认 1s）：刷新进程快照（Toolhelp32 + `QueryFullProcessImageNameW` + `IsWow64Process2`）→ 对每个 `auto_inject=true` 的规则匹配可执行文件名并注入 → 失败进程按 `(pid, profile)` 退避 8s，避免对受保护进程刷屏。`Settings.auto_inject` 关闭时不注入。

## 4. 配置与持久化

- 路径优先级：`PPROXY_CONFIG_PATH` 环境变量 > 程序目录存在 `portable.txt`（绿色便携版标记）时的 `config.json` > 默认 `%APPDATA%\PProxy\config.json`
- JSON 文档：`profiles`（出口档案）、`default_profile_id`、`rules`（进程名 → 出口 + 自动注入）、`settings`（主题、远程 DNS、UDP、局域网绕过、自动注入开关）
- 写入采用同目录 `.json.new` + `sync_all` + 原子 `rename`；读取容忍 UTF-8 BOM，拒绝高于当前 schema 的版本，损坏文件回退默认配置并在日志页报错
- 手动注入或自动注入成功后自动 upsert 规则（保留已有规则的 `auto_inject` 标志；新规则继承全局 `auto_inject` 设置）

## 5. 桌面界面

- 单实体 `PProxyApp`（`crates/pproxy-app/src/app.rs`），页面渲染拆分在 `pages/` 下
- 每 350ms 轮询引擎快照（进程缓存、会话、日志增量、配置），仅在变化时 `cx.notify()`；启动后首次快照期间以 40ms / 80ms 快速轮询
- **进程列表性能**：使用 `uniform_list` 虚拟化，只构建和布局可见行（约 8–15 行），不再为全部进程创建 GPUI 元素；搜索 / 筛选结果缓存在 `filtered_processes`，仅在输入、进程或会话变化时重算；渲染行时复用快照数据，不重复克隆整张列表
- **进程扫描**：`Engine` 持有可复用的 `ProcessCache`，每秒刷新时只对新增 PID 调用 `OpenProcess` / `QueryFullProcessImageNameW` / `IsWow64Process2`，同名存活 PID 直接复用 path / arch；路径查询默认使用栈上 2 KiB 缓冲区，超长路径才回退 64 KiB 堆缓冲
- 可执行文件为 GUI 子系统（`#![cfg_attr(not(test), windows_subsystem = "windows")]`），启动不弹出控制台窗口；应用图标与版本信息由 `build.rs` 通过 `embed-resource` 嵌入（`assets/pproxy.ico` 由 `cargo run -p pproxy-app --example gen_icon` 生成）
- 耗时操作（注入、停止、出口探针、配置写入）通过 `cx.spawn_in` + `cx.background_spawn` 在后台执行，完成后回到 UI 线程更新状态并弹出通知
- 主题：`Palette` 在每个页面渲染前从当前 GPUI 主题拷贝颜色，避免闭包借用冲突；跟随系统时通过 `observe_window_appearance` 自动切换
- 图标使用 `gpui-kit-assets` 默认打包图标集
- **无边框窗口 / 自绘标题栏**：使用 gpui-component `TitleBar`（`TitleBar::window_options()` + `TitlebarOptions { appears_transparent: true }`），标题栏内嵌品牌标识与全局状态；最小化 / 最大化 / 关闭按钮由 `TitleBar` 通过 Windows `WindowControlArea` 命中测试实现
- **窗口尺寸**：默认 1152×648（16:9，可自由缩放），最小 960×600
- **系统托盘**（`crates/pproxy-app/src/tray.rs`）：独立线程 + 消息专用窗口（`HWND_MESSAGE`）持有 `Shell_NotifyIconW` 图标；按 PID 用 `EnumWindows` 定位 GPUI 主窗口句柄；`window.on_window_should_close` 拦截关闭请求并 `ShowWindowAsync(SW_HIDE)` 隐藏到托盘（返回 `false` 阻止默认关闭），托盘线程通过 `show_flag` / `quit_flag` 原子标志与 UI 线程协作；托盘图标 `HICON` 由 `icons::create_brand_icon()` 4× 超采样矢量绘制（32×32），并 `WM_SETICON` 同步到任务栏
- **进程图标**（`crates/pproxy-app/src/icons.rs`）：`SHGetFileInfoW(SHGFI_ICON | SHGFI_LARGEICON)` → `GetIconInfo` → `GetDIBits`（BGRA，含 AND 掩码回退）→ RGBA → PNG（`png` crate）→ `gpui::Image::from_bytes`；按可执行路径小写键缓存，后台每批 64 个提取，失败路径记录避免重复尝试

## 6. 测试架构

```
pproxy-testkit/tests/e2e.rs
  ├─ MockProxy (127.0.0.1:0)        记录握手事件；TCP 回显；UDP 回复 "pong"
  ├─ pproxy-test-target (子进程)      READY → 等待 stdin "go" → resolve/connect/send/recv → RESULT
  └─ pp proxy-injector::Engine       真实 inject_dll → 管道握手 → Hook 工作
```

每个测试独立临时配置目录，`TargetProcess` / `TempDir` / `MockProxy` 的 `Drop` 负责杀进程、删目录、停线程；靶机本身在收到 EOF 时退出。端到端套件同时覆盖 x64 与 32 位 WOW64 靶机（后者需先交叉编译 x86 Hook DLL、WOW64 辅助程序和 x86 靶机）。详细用例见 [TESTING.md](TESTING.md)。

## 7. 发布产物

`Release` 工作流在推送 `v*` 标签（或手动 `workflow_dispatch`）时构建并上传三种产物：

| 产物 | 脚本 | 工具 |
| --- | --- | --- |
| `PProxy-<version>-windows-x64-portable.zip` | `scripts/build-dist.ps1` | 无（PowerShell `Compress-Archive`） |
| `PProxy-<version>-windows-x64-setup.exe` | `scripts/build-installer.ps1` + `packaging/inno/pproxy.iss` | Inno Setup 6 |
| `PProxy-<version>-windows-x64.msi` | `scripts/build-msi.ps1` + `packaging/wix/pproxy.wxs` | WiX Toolset v5（`dotnet tool`） |

安装包按当前用户安装到 `%LOCALAPPDATA%\Programs\PProxy`（Inno Setup 与 MSI 的 `Scope="perUser"` 一致），创建开始菜单快捷方式（EXE 安装包提供可选桌面快捷方式），卸载不会删除 `%APPDATA%\PProxy` 中的用户配置。便携版 zip 内包含 `portable.txt`，使应用使用同目录 `config.json`。
