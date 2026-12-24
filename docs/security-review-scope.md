# Housecat TaskMan (TaskCat) Security Review Scope

| Boundary | Source entry points | Review focus |
|---|---|---|
| Local user to `LocalSystem` | [Service IPC](../crates/wtm-service/src/ipc_server.rs), [client](../crates/wtm-ipc/src/lib.rs), [pipe primitives](../crates/wtm-sys/src/pipe.rs) | Installed-service PID verification, `PIPE_SDDL`, client impersonation, admin and session checks, frame limits, delta revisions, worker slot accounting |
| `LocalSystem` to processes or services | [Engine](../crates/wtm-service/src/engine.rs), [executor](../crates/wtm-service/src/executor.rs), [process controls](../crates/wtm-core/src/control.rs) | `(pid, create_time)` pairing, protected system targets, rollback ownership, failure seams |
| Real-Time AV, Heuristics & Self-Defense | [SecurityHub](../crates/wtm-service/src/security_hub.rs), [realtime_av](../crates/wtm-core/src/realtime_av.rs), [av](../crates/wtm-core/src/av.rs), [yara](../crates/wtm-core/src/yara.rs), [heuristics](../crates/wtm-core/src/heuristics.rs), [self_defense](../crates/wtm-core/src/self_defense.rs) | Path-anchored `InstallDir` self-exclusions, PID-verified `clamd` loopback `:3310`, ETW process-start tracing, `%ProgramData%`-only `SelfDefenseState`, RFC1918/loopback feed filtering |
| Quarantine Vault & Updater | [quarantine](../crates/wtm-core/src/quarantine.rs), [crypto](../crates/wtm-sys/src/crypto.rs), [update](../crates/wtm-core/src/update.rs), [wtm-updater](../crates/wtm-updater/src/main.rs) | CNG AES-256-GCM + DPAPI vault key sealing, `FILE_SHARE_READ` write-locked MSI verification, mandatory SHA-256 + Authenticode `publisher_policy`, `InstallDir`-only de-elevated relaunch |
| Telegram to `LocalSystem` | [Bot](../crates/wtm-service/src/telegram.rs), [settings](../crates/wtm-policy/src/telegram.rs) | Production build profile, local opt-in, allowlists, private chats, confirmation lifetime, private `telegram.toml` DACL |
| Device helper to hardware | [Service provider](../crates/wtm-service/src/hardware.rs), [helper](../hardware/Wtm.Hardware/), [hardware setup](hardware.md) | Admin-protected provider path, `IncludeNativeLibrariesForSelfExtract=false`, lease expiry and fan restoration |
| Machine-wide settings and installation | [Task Manager](../crates/wtm-core/src/task_manager.rs), [program blocker](../crates/wtm-service/src/blocker.rs), [firewall](../crates/wtm-sys/src/firewall.rs), [installer](../installer/HousecatTaskMan.wxs) | Protected paths, ownership and cleanup of IFEO/firewall entries, upgrades and repair |
| User-session diagnostics and integrations | [CLI MCP](../crates/wtm-cli/src/mcp.rs), [CLI security](../crates/wtm-cli/src/security.rs), [AI adapters](../crates/wtm-ai/), [Docker monitor](docker.md) | Caller rights, `Redactor` secret/username masking, read-only advisor tool allowlist, redirect suppression on credentialed HTTP calls |

Record the exact source revision, Cargo features, Windows build, service
account, and any installed helper or driver. Machine-wide changes and physical
device writes require an isolated test environment. Always use injected seams
for resource-failure paths — never starve the host (see [CLAUDE.md](../CLAUDE.md)).
