<p align="center">
  <img src="assets/logo.svg" width="128" height="128" alt="TaskCat logo">
</p>

<h1 align="center">TaskCat</h1>

<p align="center">
  💙 💜 🧡<br>
  <em>Built by your favorite Housecat</em>
</p>

<p align="center">
  <a href="https://github.com/housecatkai/housecat-taskman/releases/latest"><strong>Download Latest Release (v4.0.2)</strong></a>
</p>

**TaskCat** is a fast, native Windows 10 & Windows 11 task manager, automated workload performance optimizer, hardware & thermal monitor, and 24/7 real-time Security Center written in Rust. Everything ships in one clean Windows MSI installer — including the signed **PawnIO** hardware sensor driver, the bundled **Housecat Security Engine**, dual tamper-protected background services, and a branded auto-updater.

---

## Install

TaskCat supports 64-bit **Windows 10 (1809+)** and **Windows 11**.

1. Download **`HousecatTaskMan-4.0.2-x64.msi`** (or the portable ZIP) from the [latest GitHub Release](https://github.com/housecatkai/housecat-taskman/releases/latest).
2. Run the MSI installer — it installs TaskCat to `C:\Program Files\Housecat TaskMan`, stages the signed **PawnIO** sensor driver and **Housecat Security Engine**, and starts the elevated `HousecatTaskMan` and `HousecatWatchdog` background services.
3. **Verified Seamless Auto-Updates**: TaskCat checks for new releases automatically and hands off upgrades to **`hck-updater.exe`**, which verifies the package SHA-256 and publisher signature, upgrades silently, confirms both background services have respawned, and relaunches TaskCat automatically with all your settings preserved.

---

## Command Deck Overview (v4.0)

TaskCat `v4.0` organizes everything into a responsive **Obsidian Command Deck** layout (56 px left pillar dock + contextual sub-navigation, **Basic** and **Advanced** views, **Dark**, **True-Black OLED**, and **Light** themes, and smooth 140 ms cubic-eased transitions):

1. **Monitor** — `Overview`, `Processes`, `Resources`, `Disks`, `Hardware specifications`, `Services`, `App history`, `Containers`, and `Temps`.
2. **Security Center** — `Security overview`, `Firewall`, `Anti-Virus`, `Data Defence`, `Threat heuristics`, `Security Updates`, and `Security settings`.
3. **Toolkit & Optimizer** — `Cleanup & Tools` (RAM Cleaner, cache cleanup, Windows 11 tweaks), `Startup apps`, `Installed apps`, `Users`, and Intel `BD-PROCHOT` control.
4. **Performance** — `Focus Modes` (automated `Game`, `Productivity`, `Media`, and `General` profiles) and `Events`.

---

## Key Features

### ⚡ Performance & Automated Focus Modes
- **Default-On Automated Workload Profiles (`Performance → Focus Modes`)**:
  - Automatically detects what you are doing and switches smoothly between **`Game`** (fullscreen, borderless, and **windowed** games backed by Discord's Rich Presence detectable games master catalog plus Steam, Epic, Xbox, Riot, GOG, Ubisoft, Battle.net, and EA libraries), **`Productivity`** (Word, Excel, PowerPoint, Outlook, VS Code, Visual Studio, JetBrains IDEs, Adobe & creative tools), **`Media`** (full-screen video in browsers or dedicated players like VLC, mpv, Plex, Kodi), and **`General`** (everyday browsing and desktop use).
  - **Persistent Game Focus**: Game Focus stays active for the **entire time your game remains open** — even when you `Alt+Tab` to Discord, a browser, or another app to check messages — keeping your open game boosted and never throttled until you close it.
  - **Clickable Mode Cards & 1-Hour Auto-Return**: Click any Focus Mode card directly to switch to that mode for 1 hour (automatically returning to **Auto Mode** after 1 hour, or immediately via the **Turn Auto Mode On** button right next to **Disable Auto-Profiles**).
- **Active Window Boost, Background Calming & Crash-Safe Service Pausing**:
  - Boosts your active foreground application (`AboveNormal`), lowers noisy background CPU hogs (`BelowNormal` + `EcoQoS` Efficiency Mode), engages **High Performance** power during gaming, and keeps your screen awake during full-screen video and presentations.
  - Safely pauses an allowlist of non-essential background Windows services (`WSearch`, `SysMain`, `DiagTrack`, `MapsBroker`, `fhsvc`, `WerSvc`) while keeping search/printing available in `Productivity`, backed by a crash-safe lease journal (`focus-services-lease.json`) that restores paused services automatically on mode exit, service stop, or reboot.
- **Frictionless Screen-Recording, Streaming & Screenshare Protection**:
  - Built-in process, install-path, and child-encoder protection ensures **Medal.TV** (`Medal.exe`, `MedalEncoder.exe`, `\Medal\`), **OBS Studio & Streamlabs**, **Discord** (voice, overlay & Go Live screenshare), **NVIDIA ShadowPlay / NVIDIA App**, **AMD ReLive**, **Xbox Game Bar**, **Steam Game Recording**, **Outplayed / Overwolf**, **SteelSeries Moments**, **ShareX**, **Bandicam**, **Action!**, **XSplit**, **Microsoft Teams**, **Zoom**, **Parsec**, **Sunshine / Moonlight**, and all child encoder worker processes are **never** deprioritized, throttled, or memory-trimmed during Game Mode or high CPU load.

### 🌡️ Dynamic Component Temps, Resources & Deep Process Manager
- **Component Package Temperature Hero Cards (`Monitor → Temps`)**:
  - Instant top-of-page **CPU**, **GPU**, and **Disk / NVMe** package temperature cards in dynamic thermal-colored (`Cool` / `Warm` / `Hot`) boxes with custom vector hardware graphics, Min/Max tracking, and 2-minute sparklines.
  - Includes capability-gated software fan-curve control (with hardware-automatic fallback leases), CPU power/frequency controls, and a collapsible **Show all detailed sensors** drawer for individual core, fan RPM, clock, voltage, and power rails.
- **Deep Process & System Inspection (`Monitor → Processes` & `Resources`)**:
  - **Apps**, **List**, and **Tree** process views with heat-map shading, descriptive app names, live Inspector (threads, handles, signed modules, memory map, environment, wait-chain deadlock detection, hosted services, listening ports), multi-engine GPU graphs, disk space & file-lock analyzer, Docker container telemetry, and 30-day per-app resource & leak history.
- **Optional `Ctrl+Shift+Esc` Task Manager Integration**:
  - Opt-in, one-click revertable Windows Task Manager replacement from `Settings`, with instant access to launch stock Windows Task Manager anytime.

### 🛡️ 24/7 Security Center & Data Defence
- **Data Defence — Infostealer Cookie, Login & Token Isolation (`Security Center → Data Defence`)**:
  - Kernel ETW file-open interdiction (`Microsoft-Windows-Kernel-File`) with thread/process creation-time verification isolates browser cookies, saved logins, and DPAPI `Local State` keys (Chrome, Helium, Firefox, Edge, Brave, Opera/GX, Vivaldi, Zen, LibreWolf) as well as app sessions and developer credentials (Discord, Steam, Epic Games, Battle.net, Ubisoft, EA, `.ssh`, `.aws`, plus custom user folders) to verified signed binaries and owner applications.
  - Immediately suspends unauthorized untrusted readers in memory and surfaces **Allow Once**, **Allow always** (permanent app whitelist), and **Block & Terminate** actions both in-app and in interactive Windows 11 desktop toast notifications.
- **Real-Time File Shield, App Launch Guard & Encrypted Quarantine (`HCKQ\x02`)**:
  - 24/7 `LocalSystem` file & download monitoring (`ReadDirectoryChangesW`), ETW proactive process-launch inspection, fast pattern & script shielding (`HCKY\x01` AES-256-GCM encrypted rule packs on disk — zero plaintext signature false positives), PID-verified resident deep malware scanning, and a Windows CNG **AES-256-GCM** + DPAPI encrypted Quarantine Vault.
  - **Smart Low-Memory AV Coexistence**: Automatically detects third-party antivirus suites (such as Bitdefender, Kaspersky, ESET, Norton) on every boot and update so heavy resident scan daemons stay off unless no other third-party AV is running.
- **Dual-Service Tamper Self-Defense (`HousecatTaskMan` + `HousecatWatchdog`)**:
  - Hardens service & process DACLs against unauthorized termination, withdraws `SERVICE_ACCEPT_STOP` while Self-Defense is active, and runs a paired lightweight watchdog service for mutual sub-second crash/tamper recovery (with clean signed maintenance handshakes during updates and 1-hour user pauses).
- **Firewall, DNS Monitor & Behavioral Threat Heuristics**:
  - Live per-app TCP/UDP connection & DNS domain tracking, automated botnet C2 IP and malicious domain blocklists, one-click Windows Firewall blocking, optional hash-only **VirusTotal v3** checks (files are never uploaded), and 24-hour execution-chain behavioral monitoring.
- **Unified Housecat Security Updates (`Security Center → Security Updates`)**:
  - One clean update section with automatic hourly checks, manual **Check for updates**, live auto-clearing download progress, last update completion status, protection coverage summary, and a prominent **Red Failure Alert Box** with exact diagnostics and a **Try Again** action if an update check ever fails.

### 🔔 Outbound Discord Webhook Alerts & PC Toolkit
- **Discord Webhook Alerts (`Settings → Discord Alerts`)**:
  - Receive real-time security alerts and sustained CPU/memory overload warnings straight in your Discord channel via outbound-only HTTPS webhooks (`discord.com` / `discordapp.com` strict TLS host & path validation, Administrator/SYSTEM-only `discord.toml` ACL protection, rich color-coded embeds, and one-click **Send test message**).
- **Toolkit & PC Optimizer**:
  - One-click **Free memory now** (RAM working-set trimmer), temporary/cache cleaner, **Startup apps** manager, **Installed apps & Store package updates**, **User sessions**, audited reversible Windows 11 system tweaks, and `Ctrl+Shift+K` emergency panic dialog.

---

## CLI Quick Start (`hck`)

```powershell
hck list --sort cpu -n 20
hck status
hck av status
hck av scan C:\Users\Public\Downloads
hck av update
hck posture
hck heuristics
hck ports --known
hck sensors --json
hck config show
```

---

## Data & Security Storage Layout

- **Machine-Wide Service Configuration (`SYSTEM` & Administrators ACL-protected)**:
  - `%ProgramData%\HousecatTaskMan\config.toml` — background CPU protection, insights, and service rules.
  - `%ProgramData%\HousecatTaskMan\focus.json` & `focus-services-lease.json` — Performance Focus Mode settings and crash-safe paused-service lease journal.
  - `%ProgramData%\HousecatTaskMan\discord.toml` — outbound Discord webhook URL and alert filters (`SY`/`BA`-only DACL; webhook URL is redacted over non-admin IPC and in support bundles).
  - `%ProgramData%\HousecatTaskMan\security.json`, `vault-guard.json`, `quarantine\`, and `signatures\` — machine-wide security settings, Data Defence rules/whitelist, AES-256-GCM quarantine vault, and encrypted protection packs.
- **Per-User Preferences**:
  - `%LOCALAPPDATA%\HousecatTaskMan\` — window theme, layout, column preferences, and optional DPAPI-encrypted VirusTotal API key.

---

## Workspace Architecture

| Crate | Binary / Library | Purpose |
|---|---|---|
| `wtm-sys` | Library | Safe Win32 & NT kernel wrappers (ETW, `ReadDirectoryChangesW`, SCM, Job Objects, CPU Sets, Power, WinVerifyTrust, CNG AES-256-GCM, DPAPI, Named Pipes) — the workspace's only `unsafe` crate |
| `wtm-core` | Library | Process/system sampling, PawnIO & `Wtm.Hardware` bridge, Anti-Virus & pattern compiler, Data Defence engine, AES-256-GCM Quarantine Vault, Threat Heuristics, Firewall/DNS monitor, Windows tweaks, and verified updater helpers |
| `wtm-policy` | Library | Automated Performance Focus Modes (`Game`, `Productivity`, `Media`, `General`), screen-recorder protection, background CPU protection, Discord config validation, cooling curves, and historical usage analysis |
| `wtm-ipc` | Library | Versioned named-pipe protocol (`\\.\pipe\HousecatTaskMan`, `Protocol v26`) and client |
| `wtm-service` | `hck-service.exe` | Elevated 24/7 `LocalSystem` performance, hardware, Data Defence, real-time Anti-Virus, Discord alert notifier, and `HousecatWatchdog` service |
| `wtm-gui` | `housecat-taskman.exe` | Native `eframe`/`egui` Obsidian Command Deck desktop interface and system tray monitor |
| `wtm-updater` | `hck-updater.exe` | Branded borderless SHA-256-verified elevated MSI auto-updater with post-install service & app respawn verification |
| `wtm-cli` | `hck.exe` | Scriptable command-line interface for process inspection, security scans, sensors, ports, and service control |

---

## Building from Source

Requires the pinned Rust toolchain (`rust-toolchain.toml`) and the **.NET 8 SDK** (for `Wtm.Hardware` and WiX Toolset 5):

```powershell
cargo test --workspace
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\build-installer.ps1
```

Produces:
- `dist\HousecatTaskMan-4.0.1-x64.msi` (+ `.sha256`)
- `dist\housecat-taskman-x86_64-pc-windows-msvc.zip` (+ `.sha256`)

---

## License

[MIT](LICENSE).
