# Security Policy

TaskCat's (`HousecatTaskMan`) background service runs as `LocalSystem` and can
throttle, suspend, quarantine, or terminate processes, so security boundaries
are treated as first-class engineering requirements.

## Reporting a Vulnerability

Please **do not** open a public issue for security vulnerabilities. Report
privately through
[GitHub Security Advisories](https://github.com/housecatkai/housecat-taskman/security/advisories/new).
Include steps to reproduce and the affected TaskCat version.

## Supported Versions

Only the latest published `3.x` release receives security fixes.

## Architecture & Trust Boundaries (v3.0)

- **Hardened Named-Pipe IPC (`\\.\pipe\HousecatTaskMan`, Protocol v21)**:
  - Control and `SecurityControl` requests are accepted only from elevated
    administrators. Interactive users may query read-only telemetry; requests
    with session or identity constraints (`Inspect`, `StartupImpact`,
    `DiskActivity`, `Foreground`) impersonate or verify the caller's session.
  - The pipe rejects remote clients, uses `FILE_FLAG_FIRST_PIPE_INSTANCE`,
    always keeps an instance open, and clients verify that the server PID is
    the installed `HousecatTaskMan` service before exchanging messages.
- **Unsafe Code Confinement**:
  - `wtm-sys` is the only crate in the workspace permitted to use `unsafe`
    (`unsafe_op_in_unsafe_fn = "deny"`). Every other crate enforces
    `#![forbid(unsafe_code)]`.
- **Protected Directories & Self-Defense (`HousecatTaskMan` + `HousecatWatchdog`)**:
  - `%ProgramData%\HousecatTaskMan` (holding `config.toml`, `history.sqlite`,
    `self-defense.json`, and the system quarantine vault) is secured via
    handle-based symlink-resistant ACL checks (`SYSTEM` and `Administrators`
    write; standard users read-only where appropriate).
  - `SelfDefenseState` is stored exclusively in `%ProgramData%\HousecatTaskMan\self-defense.json`
    (never in `%LOCALAPPDATA%`) and mutated through admin-gated IPC.
  - Self-exclusions in Real-Time Anti-Virus, Threat Heuristics, and Firewall
    guards are strictly anchored to canonical paths inside the verified
    `HKLM\Software\HousecatTaskMan\InstallDir` so impostor filenames in user
    folders (`Downloads\hck.exe`) are never excluded.
- **Real-Time Anti-Virus, YARA & Loopback Daemon Verification**:
  - `wtm-service` supervises 24/7 `LocalSystem` Real-Time File Shielding,
    ETW-accelerated (`Microsoft-Windows-Kernel-Process`) Proactive Execution
    Blocking, and Behavioral Threat Heuristics even when the GUI is closed.
  - Before issuing `zPING`, `zSCAN`, `zRELOAD`, or `zSHUTDOWN` to `127.0.0.1:3310`,
    TaskCat verifies via `GetExtendedTcpTable` that the listening PID's image
    path matches the trusted `clamd.exe` binary inside `InstallDir`, blocking
    local port-squatting or verdict-spoofing attacks.
  - Community YARA and `abuse.ch` threat-intel updates enforce HTTPS, size
    caps, rule-compilation sanity checks, atomic file renames, and strict
    filtering of loopback, RFC1918, link-local, and local-domain indicators.
- **Authenticated AES-256-GCM Quarantine Vault (`HCKQ\x02`)**:
  - Isolated threats and the vault index (`quarantine.idx`) are encrypted at
    rest with Windows CNG **AES-256-GCM** (random 96-bit CSPRNG nonces and
    `id:sha256` AAD) using a random 256-bit master key sealed via Windows DPAPI
    (`vault.key`).
- **TOCTOU-Locked & Publisher-Verified Auto-Updater (`hck-updater.exe`)**:
  - Requires a mandatory 64-hex-character `--sha256` digest, holds a
    write-denying `FILE_SHARE_READ` file lock across SHA-256 verification,
    Authenticode `publisher_policy` verification, and `msiexec.exe` execution,
    and relaunches `housecat-taskman.exe` strictly from the verified
    `InstallDir` (de-elevated via Explorer unless administrator startup is on).
- **Protected OS Processes & Dry-Run Defaults**:
  - Core Windows processes, critical system processes, and TaskCat itself can
    never be throttled, suspended, or terminated.
  - Governor enforcement defaults to dry-run mode on fresh configs, and every
    applied limit is rolled back cleanly when the service stops.
- **Telegram, MCP, and AI Privacy**:
  - Telegram is disabled until configured by an administrator (`telegram.toml`
    is created private from inception).
  - `hck mcp` runs over local stdio (read-only unless `--allow-control` is
    passed with exact `(pid, create_time)` verification).
  - Built-in AI assistance uses DPAPI-sealed per-user API keys, refuses HTTP
    redirects carrying credentials, masks usernames and secrets (`Redactor`),
    and offers only read-only diagnostic tools.

## Windows Security Coexistence

Task Manager replacement and executable blocking write explicit Image File
Execution Options (IFEO) entries. Firewall blocking creates named Windows
Firewall rules (`INetFwPolicy2`). TaskCat automatically detects running
third-party AV suites on launch and enables Low-Memory Mode so persistent
ClamAV does not compete with existing endpoint protection.

## Service Compatibility & Protocol Review

The GUI, CLI, and service negotiate an exact `PROTOCOL_VERSION` (currently
`21`) on handshake. When changing any `wtm-ipc` request, response, or nested
type, preserve existing variant indices for `Borrowed` zero-copy frames, bump
`PROTOCOL_VERSION` on wire changes, and document the change in `CHANGELOG.md`.

See [docs/security-review-scope.md](docs/security-review-scope.md) for the
complete source review matrix.
