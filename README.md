# PProxy

**Per-process proxy egress configurator for Windows.** Inject a lightweight resident hook DLL into any chosen process and route its TCP / UDP / DNS traffic through a SOCKS5 or HTTP proxy — no virtual NIC, no TUN driver, no changes to the target application, and no system-wide proxy.

[简体中文](README.zh-CN.md) · [Architecture](docs/ARCHITECTURE.md) · [Testing](docs/TESTING.md) · [Releases](https://github.com/kpa32/pproxy/releases)

![Processes page](docs/screenshots/processes.png)

## Features

- **Per-process proxying** — live process list with search (name / PID / path), a proxied-only filter and an always-visible scrollbar; pick an egress and click **Proxy** / **Stop**. Processes sharing an executable name (e.g. 17 `firefox.exe` instances) are merged into one row with an instance count; clicking the row opens a secondary list with every instance, per-instance controls and **Proxy all** / **Stop all**. The list uses virtualized rendering and cached filtering, so it stays smooth with hundreds of processes.
- **Egress profiles** — reusable **SOCKS5** (no auth / RFC 1929 username-password) and **HTTP CONNECT** (Basic auth) profiles, with a built-in connectivity probe that reports latency.
- **TCP** — hooks `connect`, `WSAConnect`, `WSAConnectByNameA/W`, `WSAConnectByList` and `ConnectEx`; the proxy handshake completes before `connect` returns to the application.
- **DNS** — hooks `getaddrinfo` / `GetAddrInfoW` (and `freeaddrinfo` / `FreeAddrInfoW`), returns fake IPs from `198.18.0.0/15` and resolves the domain at the proxy (SOCKS5 domain request / HTTP CONNECT), preventing local DNS leaks.
- **UDP** — hooks `sendto` / `recvfrom` / `send` / `recv` / `WSASend*` / `WSARecv*` / `select` / `WSAPoll` / `closesocket`; one SOCKS5 UDP ASSOCIATE relay per application UDP socket, with relay readiness bridged into `select` / `WSAPoll`.
- **Inject once, stay resident** — the hook DLL is loaded once per target process and stays resident until unloaded or the target exits. PProxy is a control plane only:
  - Data path: `target application → in-process hook DLL → upstream SOCKS5/HTTP proxy → destination`.
  - PProxy (`pproxy.exe`) injects, pushes configuration, receives logs and exposes controls — it never relays traffic and may exit, crash or restart at any time.
  - A resident hook keeps its last configuration and serves its per-PID pipes (`\\.\pipe\pproxy-<pid>-cmd` / `-evt`); a new PProxy instance automatically reattaches to it. No re-injection is ever needed while resident.
  - **Stop** sends `Disable`: detours pass through to the original WinSock calls while the DLL stays loaded; **Proxy** re-enables it over the same pipe.
- **Safe hook cleanup / unload** — the UI explicitly distinguishes **Not injected**, **Injected · paused**, **Proxying**, **Connecting**, **Unloading** and **Error** per process/group and shows injected totals. Every injected instance has an **Unload** button; grouped instances and the whole process list also provide **Unload all**. Unload is a real DLL unmap: the hook stops proxying, drains in-flight detours, waits until the application has released every hook-allocated fake `ADDRINFO` result, restores all original WinSock/DNS prologues, verifies no target thread's instruction pointer is inside the DLL, stops its internal threads, frees hook-owned heap/maps and then unmaps itself; the process can be injected again later (repeated inject → unload cycles are supported). If a call or DNS result is still in flight the unload aborts safely and leaves the hook working. Unloading a process that matches an auto-inject rule suppresses background re-injection for that PID until it exits, the user clicks **Proxy**, or the rule is re-applied; new processes of that executable still auto-inject.
- **Proxy failure policy** (default **Block**):
  - **Block (fail-closed)** — when the upstream proxy is unreachable or times out, connections fail; traffic never falls back to a direct connection (no IP/DNS leak). After a short cooldown the next connection retries the proxy automatically.
  - **Direct (fail-open)** — only proxy unreachable / handshake timeout falls back to a direct local connection; a reachable proxy rejecting authentication or the request never falls back. A cooldown (5 s) avoids paying the handshake timeout on every connection; after it, the next connection tries the proxy first and automatically returns to proxying once the proxy is back.
  - UDP follows the same policy (including UDP on HTTP profiles, which cannot carry UDP). Existing established connections cannot be migrated between proxy and direct paths; they follow the policy only when newly created.
- **Rules & auto-inject** — manage executable-name → egress rules on the dedicated **Rules** page, including for applications that are **not running yet**: enter an executable name (e.g. `firefox.exe`), choose an egress and save; the watcher injects it automatically when it launches. Saving a rule also applies it to matching processes that are **already running** (injecting untouched ones, re-enabling paused resident hooks, and pushing egress changes to live sessions). Once at least one instance (typically the main process) is injected, remaining sandboxed/protected helper processes that refuse injection are collapsed into a single neutral **helper processes skipped** notice in the instance list — no red rows, no retry buttons; Firefox and similar browsers route networking through the main process. Only when **no** matching instance could be injected is an actionable **Injection failed** chip shown with a short, non-technical reason and a **Retry** button. Background auto-injection retries stop after 3 attempts (sandbox `LoadLibraryW` refusals stop immediately), and technical Win32/pipe details are written only to **Logs**. Rules match the executable file name only — **child processes are never inherited**, add a separate rule for a child executable if needed. Manually paused processes are not silently auto-resumed by background scans, and a running process is never injected twice.
- **Configurable direct networks (bypass)** — loopback (`127.0.0.0/8`, `::1`, `localhost`, `*.localhost`, `*.local`) and special-purpose addresses are always direct for safety. **Settings → Bypass configured networks** controls an editable IPv4/IPv6 list of single IPs or CIDRs (defaults: RFC 1918, CGNAT, link-local, IPv6 ULA/link-local); add, remove or restore defaults, with validation and duplicate detection. Changes are hot-applied to active hooks without re-injection. The list applies to IP destinations for TCP and UDP; full domain names resolved through the remote-DNS fake-IP path (e.g. an internal FQDN like `nas.corp.example`) are still sent to the proxy, so use the IP/CIDR list or single-label names for intranet hosts.
- **Connection monitor & traffic stats** — a dedicated **Connections** page lists active and recent proxied TCP/UDP connections: process/PID, target `host:port`, route badge (**Proxy / Direct / Blocked / Failed**), egress or reason, start time/duration, upload/download bytes, plus cumulative totals and a live rate estimate. Filter by route, active-only or free-text search; **Clear** drops closed rows while keeping cumulative totals. Rows live in a 2,000-entry in-memory ring rendered with a virtualized list and always-visible scrollbar; local bypass/block/fail TCP decisions appear as one-shot rows (loopback is omitted to avoid noise), and active connections are replayed when a new PProxy instance reattaches to a resident hook. No payload contents are recorded.
- **Live logs** — lifecycle, TCP, DNS, UDP and error events, filterable by level, pause/resume, clear. The page uses a virtualized fixed-height list with an always-visible scrollbar and cached/incrementally updated filtered view, retaining up to 20,000 entries in a ring; only visible rows are built, so scrolling and live updates stay smooth even at the cap.
- **Automatic administrator elevation** — injection into protected or elevated targets requires an administrator token, so PProxy always runs elevated. If launched without administrator rights it immediately requests elevation through the standard Windows UAC prompt (`ShellExecuteW("runas")`) and exits the unelevated instance; cancelling UAC exits with a short explanation. This avoids silently running in a degraded mode.
- **Modern desktop UI** — GPUI + GPUI Kit with a custom frameless title bar on a distinct gray surface plus a subtle outer window border (the light window stays clearly separated from other white windows), rounded window corners (Windows 11 DWM corners; Windows 10 rounded window region fallback), 16:9 default window clamped to the display work area, a quiet charcoal/gray theme with an emerald accent, light / dark / system themes, and **English / 简体中文** UI + log language switching.
- **Process icons & tray** — real shell icons per executable (cached, extracted on the background executor); tray icon with show/hide/quit menu, no tray balloon on close.
- **No console window** — GUI subsystem binary; the 32-bit WOW64 helper is spawned with `CREATE_NO_WINDOW`.
- **Clean exit / fail-open** — if PProxy exits, hooks keep their last state; if the hook can't install or connect, the target behaves as if nothing was injected. Target process exit unloads the DLL naturally.

## How it works

```
┌──────────────────┐   named-pipe IPC (per PID)   ┌──────────────────────────────┐
│    pproxy.exe    │ ───────────────────────────▶ │  Target process (resident     │
│  GPUI control UI │  Init / Update / Disable      │  pproxy_hook.dll)             │
│  injector/engine │ ◀─────────────────────────── │  MinHook Winsock / DNS hooks  │
└──────────────────┘   Hello / State / Event       └───────────────┬──────────────┘
                                                                   │ SOCKS5 / HTTP CONNECT
                                                                   │ UDP ASSOCIATE
                                                                   ▼
                                                          ┌──────────────────┐
                                                          │ Upstream proxy   │
                                                          │ (Clash, v2ray, …)│
                                                          └──────────────────┘
```

Detailed design: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Security boundaries and limitations

- PProxy always runs with administrator rights (Windows cannot inject into higher-integrity or protected processes from a standard token). On startup without an elevated token it immediately shows the standard UAC prompt to relaunch itself elevated and exits the unelevated instance; cancelled elevation shows a short message and exits. Injection still requires the **same user** as the target (or an administrator token able to open it). 32-bit (WOW64) targets need the bundled `pproxy_hook_x86.dll` and `pproxy-wow64.exe`.
- Rules match by **bare executable file name** (case-insensitive) only. Child processes are not automatically covered; create a rule for each child executable you want to proxy.
- Multi-process applications (browsers, Electron/WebView apps) may create many processes with the same executable name. Sandboxed content/utility processes generally refuse DLL injection (usually via `LoadLibraryW` failure inside the target); as long as one matching instance (the main process) is injected, the procedural UI treats the remaining refusals as expected **skipped helper processes** in a collapsed neutral notice instead of errors. If no instance can be injected at all, the app-level status shows a concise failure reason and **Retry**. For Firefox, network traffic is handled by the main process, so injecting it is sufficient even though sandboxed tab-content processes remain uninjected; for other applications whose networking lives in a sandboxed helper, proxying may not take effect. Full technical details remain in **Logs**.
- All proxy handshakes and forwarding happen inside the target process. Proxy credentials are passed over per-PID local named pipes; the configuration file is stored at `~/.pproxy/config.json` (or next to the executable in portable mode) and relies on Windows user-profile permissions. Credentials are stored in plain text JSON.
- `Block` is the default failure policy so an unavailable proxy never silently leaks direct traffic; `Direct` is an explicit opt-in with the trade-offs described above.
- HTTP profiles cannot carry UDP; with `Block` their UDP traffic is blocked, with `Direct` it goes direct. UDP calls using overlapped I/O (`lpOverlapped` non-null) and `WSAEventSelect` notifications are not intercepted and pass through. `GetAddrInfoExW` is not hooked.
- Fake IPs are IPv4-only (`198.18.0.0/15`); IPv6-only `getaddrinfo` queries fall back to local resolution; `IPV6_V6ONLY` sockets cannot use an IPv4 proxy.
- Loopback (`127.0.0.0/8`, `::1`), unspecified, multicast, broadcast and IPv6 link-local addresses are always bypassed. All other direct ranges come from the editable **Settings → Bypass configured networks** CIDR list (enabled by default with the standard private ranges). The CIDR matcher applies to IP destinations; remote-DNS domain targets are routed to the proxy regardless of what IP they would resolve to locally, so an internal FQDN that resolves to a LAN address is not automatically bypassed (use its IP/CIDR or a single-label hostname). Existing configs without `bypass_cidrs` inherit the default list; invalid hand-edited entries are ignored by the hook.
- Connection-monitor rows are memory-only and reset when PProxy restarts (active connections are replayed from resident hooks on reattach); closed-row history is capped at 2,000. Byte counters cover proxied application-level synchronous `send`/`recv`/`WSASend`/`WSARecv` calls and UDP datagrams; TCP overlapped/IOCP I/O is not counted, and direct/bypass traffic is not metered. The monitor never captures payloads and does not provide force-close controls.
- Hooks injected by an older PProxy build keep working and can be reattached after upgrading, but their in-memory DLL cannot speak the new monitoring protocol or read `bypass_cidrs`; restart those target applications once (or unload + re-inject when supported) to get connection monitoring and configurable direct networks for them.
- The tool uses user-mode API hooking and loads no kernel driver. Some anti-cheat / EDR products may object to in-process hooks; evaluate compliance and usage scenarios yourself.
- Safe unload restores all hooked APIs and removes the DLL but cannot reroute already-established TCP connections (they remain connected through the upstream proxy until closed) or prevent an application from holding a fake DNS result; in the latter case unload refuses to proceed until the result is freed (or aborts with a message). Processes injected by an older PProxy build without the `Unload` protocol must be restarted once before the new unload command can be used on them.

## Download & install

Download from [GitHub Releases](https://github.com/kpa32/pproxy/releases):

| Artifact | Description |
| --- | --- |
| `PProxy-<version>-windows-x64-portable.zip` | **Portable (green) edition**: extract and run. Contains `portable.txt`; configuration is stored in `config.json` beside the executable (no registry, no `~/.pproxy`). |
| `PProxy-<version>-windows-x64-setup.exe` | **EXE installer** (Inno Setup): per-user install to `%LOCALAPPDATA%\Programs\PProxy`, Start Menu shortcut and optional desktop shortcut. |
| `PProxy-<version>-windows-x64.msi` | **MSI installer** (WiX Toolset v5): per-user install with standard silent deployment and uninstall. |

Uninstalling does not delete `~/.pproxy/config.json`; remove that directory manually for a full cleanup.

### Build from source

Requirements: Windows 10/11 x64, Rust stable (MSVC toolchain), Visual Studio Build Tools (MSVC + Windows SDK).

```powershell
# Build all components
cargo build --release --workspace
# Build the 32-bit hook DLL and WOW64 helper (automatically done by the scripts)
cargo build --release -p pproxy-hook --target i686-pc-windows-msvc
cargo build --release -p pproxy-wow64 --target i686-pc-windows-msvc

# Portable zip (green edition)
powershell -ExecutionPolicy Bypass -File scripts/build-dist.ps1
# MSI installer (requires: dotnet tool install --global wix --version 5.0.2)
powershell -ExecutionPolicy Bypass -File scripts/build-msi.ps1
# EXE installer (requires Inno Setup 6: choco install innosetup)
powershell -ExecutionPolicy Bypass -File scripts/build-installer.ps1
```

Artifacts are written to `dist/`. The portable zip extracts to a `PProxy-<version>/` folder containing:

```
pproxy.exe               # desktop app (GUI subsystem, no console)
pproxy_hook_x64.dll      # 64-bit injected hook
pproxy_hook_x86.dll      # 32-bit injected hook (WOW64 targets)
pproxy-wow64.exe         # 32-bit LoadLibrary/FreeLibrary address helper
portable.txt             # portable-mode marker
README.md / README.zh-CN.md / LICENSE / CHANGELOG.md
```

Development run: `cargo run -p pproxy-app`.

**Configuration path priority**: `PPROXY_CONFIG_PATH` env var → `config.json` beside the exe when `portable.txt` exists → default `~/.pproxy/config.json` (`%USERPROFILE%\.pproxy\config.json`).

### Quick usage

1. Open **Proxies**, click **New Proxy**, enter your SOCKS5 or HTTP proxy (e.g. local Clash `SOCKS5 / 127.0.0.1 / 7890`), click **Test** to verify, then **Save**.
2. Open **Processes**, find the target process (or expand a grouped executable to pick an instance); click the egress pill to bind it to a specific proxy (or use the default).
3. Click **Proxy** — the status becomes **Proxied**. Click **Stop** to pause routing; the hook stays resident and **Proxy** resumes it without re-injecting.
4. To configure an application **before or after it starts**, open **Rules** → **New Rule**, enter its executable name (e.g. `firefox.exe`) and choose an egress; save with **Auto-inject on launch** enabled. Running instances are attached immediately when you save, and future launches are injected automatically. Add separate rules for any child executables — child processes are not inherited.
5. Use **Settings** to change theme, language, remote DNS, UDP proxying, the editable direct-network list (IPs/CIDRs bypassed instead of proxied), auto-inject and the proxy failure policy (**Block network** by default, or **Direct fallback**).
6. Open **Connections** to see active proxied connections, route decisions, egresses and upload/download traffic totals in real time.

## Project layout

```
pproxy/
├─ crates/
│  ├─ pproxy-core/       # pure logic: config, SOCKS5/HTTP codecs, fake IP pool, routing rules, IPC, i18n helper
│  ├─ pproxy-injector/   # engine: process cache, one-shot inject, pipe client, sessions, watcher, probe
│  ├─ pproxy-hook/       # injected resident cdylib: MinHook detours, proxy handshakes, UDP/DNS handling
│  ├─ pproxy-app/        # GPUI desktop UI (processes / connections / rules / proxies / logs / settings), tray, icons, i18n
│  ├─ pproxy-wow64/      # 32-bit helper reporting LoadLibraryW / FreeLibrary addresses
│  └─ pproxy-testkit/    # mock SOCKS5/HTTP proxy, test target, process/temp guards, e2e tests
├─ packaging/            # WiX MSI and Inno Setup installer definitions
├─ docs/                 # architecture, testing, screenshots
├─ scripts/              # dist / MSI / installer / screenshot scripts
└─ .github/workflows/    # CI (fmt / clippy / build / x86 / tests) and Release packaging
```

## Testing

Build the 64-bit and 32-bit test prerequisites first, then run the suite:

```powershell
cargo build --workspace
cargo build -p pproxy-hook --target i686-pc-windows-msvc
cargo build -p pproxy-wow64 --target i686-pc-windows-msvc
cargo build -p pproxy-testkit --bin pproxy-test-target --target i686-pc-windows-msvc
cargo test --workspace
```

- **Unit tests** cover `pproxy-core` (protocol codecs, fake IP pool, routing, CIDR parsing/matching and configurable bypass lists, config/store, IPC), `pproxy-injector` (process cache, pipe client, engine, connection table/traffic accounting, probe), `pproxy-hook` (address conversion, DNS decision matrix, UDP helpers, custom CIDR routing, pipe server), and `pproxy-app` (icons/ICO, tray, config path, window sizing, process grouping/filtering, rule-name validation, connection filtering/formatting and traffic formatting).
- **End-to-end tests** (`crates/pproxy-testkit/tests/e2e.rs`) perform real `CreateRemoteThread + LoadLibraryW` injection into the test target against a real in-process mock SOCKS5/HTTP proxy: authenticated TCP + remote DNS, HTTP CONNECT, UDP (IP and domain), stop/resume without re-injecting, engine restart reattachment, WOW64 32-bit inject/toggle/unload, remote DNS off, a rule created before the target starts injecting once without re-enabling paused processes, applying a newly saved rule to already-running instances (paused resident hook re-enabled without re-injecting, untouched instance injected, multiple same-exe instances, egress switching on live sessions, auto-inject switches), safe hook unload (repeated inject/unload cycles, active vs paused unload, unload-all, auto-inject suppression and re-apply/manual override, relaunch auto-inject, abort while fake DNS results are held), connection monitoring (active TCP connection + byte counters + close, UDP session bytes, active connection replay after engine restart), live custom bypass CIDR updates without re-injection, profile probe, and proxy-failure policy tests (Block blocks and recovers, Direct falls back and returns to proxy, auth failures never fall back, UDP Block/Direct).

Tests use unique temporary directories, loopback-only listeners, and `Drop` guards so no processes, files or firewall prompts are left behind. See [docs/TESTING.md](docs/TESTING.md).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Before submitting:

```powershell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo build --workspace
cargo test --workspace
```

## Acknowledgements

- [GPUI](https://gpui.rs) / [GPUI Kit](https://github.com/longbridge/gpui-kit) — desktop UI framework and component library
- [MinHook](https://github.com/TsudaKageyu/minhook) — Windows API hooking library
- Design references: [proxinject](https://github.com/HorusGod007/proxinject), [OpenProxifier](https://github.com/4111y80y/OpenProxifier)

## License

[MIT](LICENSE)
