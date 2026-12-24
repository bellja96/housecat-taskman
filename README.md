<p align="center">
  <img src="assets/logo.svg" width="128" height="128" alt="TaskCat logo">
</p>

<h1 align="center">TaskCat</h1>

<p align="center">
  💙 💜 🧡<br>
  <em>Built by your favorite Housecat</em>
</p>

<p align="center">
  <a href="https://github.com/bellja96/housecat-taskman/releases/latest"><strong>Download Latest Release (v3.0.0)</strong></a>
</p>

**TaskCat** is a fast, native Windows 10/11 task manager, hardware monitor, resource governor, and real-time Anti-Virus & Security Center written in Rust. Everything ships in one frictionless Windows MSI installer — including the signed **PawnIO** hardware sensor driver, the bundled **Housecat Security Engine** runtime, the elevated background governor service, and a branded borderless auto-updater.

---

## Install

TaskCat supports 64-bit **Windows 10 (1809+)** and **Windows 11**.

1. Download **`HousecatTaskMan-<version>-x64.msi`** (or the portable ZIP) from the [latest GitHub Release](https://github.com/bellja96/housecat-taskman/releases/latest).
2. Run the MSI installer — it installs TaskCat to `C:\Program Files\Housecat TaskMan`, silently installs the bundled signed **PawnIO** sensor driver, bundles the **Housecat Security Engine** runtime, and registers the elevated `HousecatTaskMan` background service.
3. **Seamless Auto-Updates**: TaskCat automatically checks for updates every 5 minutes and prompts you before handing off to our branded, borderless **`hck-updater.exe`**, which verifies the package SHA-256, installs silently, verifies all services are running, and relaunches TaskCat with all settings preserved in `%LOCALAPPDATA%\HousecatTaskMan\ui-state.ron`.

---

## Highlights & Features

### 🛡️ Security Center & Real-Time Anti-Virus (v3.0 Hardened)
- **24/7 `LocalSystem` Service Security Hub**: Real-Time File Shielding, ETW-accelerated Proactive Execution Blocking, Behavioral Threat Heuristics, and Quarantine enforcement now run 24/7 inside `hck-service.exe` (`HousecatTaskMan`) even when the TaskCat window is closed, synchronized to the GUI over revision-gated delta IPC (`Protocol v21`).
- **Real-Time File & Download Shield**: Continuous native `ReadDirectoryChangesW` monitoring across Smart Protection folders (`Downloads`, `Desktop`, `Documents`, `Temp`, `AppData`, `Programs`, `Startup`) plus optional full-drive (`C:\`) or custom folder watching, download-completion debouncing, and Mark-of-the-Web awareness.
- **ETW Sub-Millisecond Proactive Execution Blocker**: Subscribes to `Microsoft-Windows-Kernel-Process` ETW start events to inspect newly launched executables via fast suspend → scan → resume/terminate while verifying path-anchored `InstallDir` trust and OS/Microsoft signatures.
- **Full Pure-Rust YARA Condition Compiler + PID-Verified Resident Engine**:
  - Evaluates standard `.yar` rules with `ascii`, `wide` (UTF-16LE), `nocase`, `fullword`, hex wildcards/jumps/alternations (`{ 4D 5A [2-8] ?? }`), `filesize`, PE integer assertions (`uint16(0) == 0x5A4D`), and full boolean `condition:` ASTs across **6 curated Nextron Signature-Base YARA feeds**.
  - Verifies via `GetExtendedTcpTable` that the resident engine listener on `127.0.0.1:3310` is owned by the canonical `InstallDir` `clamd.exe` binary before trusting any `PONG` or scan verdict.
- **Authenticated AES-256-GCM Quarantine Vault (`HCKQ\x02`) & Exclusions**: Encrypts isolated threats and the vault index at rest with Windows CNG **AES-256-GCM** and a DPAPI-sealed 256-bit master key (`vault.key`), with backwards-compatible `HCKQ\x01` restoration, **Restore**, **Restore & Exclude**, **Delete**, and **Empty Quarantine**.
- **TOCTOU-Locked & Publisher-Verified Auto-Updater (`hck-updater.exe`)**: Holds a write-denying `FILE_SHARE_READ` lock on downloaded MSI packages across mandatory SHA-256 verification, Authenticode `publisher_policy` verification, and silent `msiexec.exe` installation, relaunching strictly from `InstallDir`.
- **Live On-Demand Scanner**: Animated sweeping progress bar, live current-file readout, and instant **Cancel scan** support.
- **Threat Heuristics (LOLBAS / Sigma / Known-Safe)**:
  - Real-time execution-chain and process-tree analysis with a persistent **24-hour rolling detection log**.
  - **HIGH / CRITICAL** detections automatically suspend the target process, its non-system parent, and descendant children in memory until you choose **Allow Once**, **Allow & Add Exception**, or **Block** — directly in the UI or via interactive **Allow / Block** buttons inside Windows 11 Notification Center toasts.
- **Packet Trace & `abuse.ch` Threat Intelligence**: Live TCP/UDP connection tracing matched against Feodo Tracker botnet C2 IPs and URLhaus malicious domains, with one-click Windows Firewall blocking.
- **OS Security Posture Audit & Optional VirusTotal v3**: Local Windows security posture checks and optional hash-only VirusTotal v3 lookups (API key encrypted at rest via Windows DPAPI; disabled when no key is configured).
- **Dedicated Security Updates Page**: One-click and hourly automatic updates for Housecat Security Engine definitions, YARA-X feeds, and `abuse.ch` threat-intel feeds.
- **Overview Security Status Bar**: Dynamic **Green (`Security: All good`)** / **Red (`Security: At risk`)** bar right on Overview with a **Pause all protection (1h)** button that automatically re-enables all modules after 1 hour.

### 📊 Task Manager, Performance & Hardware Monitoring
- **Deep Process Inspection**: List, tree, and app-grouped views with threads, handles, signed modules, memory maps, hosted services, command lines, and wait chains.
- **Overview & Live Telemetry**: Real-time CPU, Memory, GPU, Disk, and Network cards with **CPU Package** and **GPU Core** temperatures right on the Overview page.
- **Sensors & Cooling**: Bundled signed **PawnIO** driver for CPU temperatures, power, clocks, and fan RPM/curves, plus an Intel-only **BD-PROCHOT Control** card with live `MSR_PERF_LIMIT_REASONS` (`0x64F`) PROCHOT throttling telemetry and elevated service startup/wake persistence.
- **Windows Task Manager Replacement**: Opt-in, cleanly revertable replacement for **`Ctrl+Shift+Esc`** and **Taskbar right-click → Task Manager**, plus one-click access to open the stock Windows Task Manager anytime.
- **Resource Governor & Core Placement**: Dry-run-first CPU throttling, per-app budgets, core pinning/isolation, and automatic per-app power plans / keep-awake rules.
- **Windows 11 System Tweaks & Toolkit**: Audited, reversible Windows 11 tweaks, startup manager, services, installed apps/packages, disk usage analyzer, and local Docker container monitoring.
- **CLI & MCP Server (`hck`)**: Scriptable CLI and local stdio MCP server (`hck mcp`), plus optional Telegram reporting and per-user AI diagnostics.

---

## CLI Quick Start

```powershell
hck list --sort mem -n 20
hck av status
hck posture
hck heuristics
hck ports --known
hck sensors --json
hck config show
```

The elevated service reads `%ProgramData%\HousecatTaskMan\config.toml`, and user UI/security preferences are stored under `%LOCALAPPDATA%\HousecatTaskMan\`.

---

## Architecture

| Crate | Purpose |
|---|---|
| `wtm-sys` | Safe Win32 and NT API wrappers (`ReadDirectoryChangesW`, ETW, DPAPI, WinTrust, process/service control) — the workspace's only `unsafe` crate |
| `wtm-core` | Sampling, hardware/PawnIO bridge, Anti-Virus engine, Quarantine Vault, Threat Heuristics, `abuse.ch` threat-intel, VirusTotal client, Windows tweaks, and updater |
| `wtm-policy` | Governor policy decisions, rule evaluation, and historical analysis |
| `wtm-ipc` | Local named-pipe protocol (`\\.\pipe\HousecatTaskMan`) and client |
| `wtm-service` | Always-elevated Windows governor & hardware service (`hck-service.exe`) |
| `wtm-ai` | Per-user AI provider settings and diagnostics adapters |
| `wtm-gui` | Native `egui` desktop application (`housecat-taskman.exe`) |
| `wtm-updater` | Branded, borderless elevated updater (`hck-updater.exe`) |
| `wtm-cli` | CLI and local stdio MCP server (`hck.exe`) |

---

## Building from Source

Requires the pinned Rust toolchain (`rust-toolchain.toml`) and the .NET 8 SDK (for `Wtm.Hardware` and WiX Toolset 5):

```powershell
cargo build --locked --release --workspace
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\build-installer.ps1
```

Outputs `dist\HousecatTaskMan-<version>-x64.msi`, `dist\housecat-taskman-x86_64-pc-windows-msvc.zip`, and their `.sha256` checksum files.

---

## License

[MIT](LICENSE). Based on RustWTM.
