<p align="center">
  <img src="assets/logo.svg" width="128" height="128" alt="Housecat TaskMan logo">
</p>

<h1 align="center">Housecat TaskMan</h1>

A Windows task manager and resource governor written in Rust. Inspect what
your PC is doing, diagnose slowdowns, and apply resource policies in the
background. The governor starts in dry-run mode so you can review its
decisions before turning on enforcement.

## Install

Housecat TaskMan supports 64-bit Windows 10 1809 or later and Windows 11.
Build or install the MSI package (`C:\Program Files\Housecat TaskMan`) to run
the background governor service (`HousecatTaskMan`), or run `housecat-taskman.exe`
directly in standalone mode.

## What you can do

- **Inspect processes.** Switch between a list, tree, and app groups. Inspect
  threads, handles, modules, memory maps, hosted services, and wait chains.
- **Diagnose usage.** Follow CPU, memory, GPU, disk, and network activity,
  inspect historical samples, and see which processes own listening ports.
- **Protect responsiveness.** Preview CPU throttling, per-app budgets, rules,
  and optional working-set trimming before enabling enforcement.
- **Place apps on cores.** Keep an app on chosen cores, keep apps apart
  while they run together, or reserve cores for one app.
- **Power while an app runs.** Switch to a power plan and keep the computer
  awake while a render or a call runs; the previous plan comes back after.
- **Manage Windows and local workloads.** Review startup entries, services,
  installed apps and packages, inspect disk usage, and monitor local Docker
  containers.
- **Monitor hardware.** Read temperatures, power, fan RPM, and clocks where the
  provider supports them. Compatible devices can use opt-in fan curves.
- **Use integrations.** Optional Telegram bot reporting, local MCP server
  (`hck mcp`), and per-user AI diagnostics assistant.

## CLI Quick Start

```powershell
hck list --sort mem -n 20
hck ports --known
hck sensors --json
hck config show
```

The service reads `%ProgramData%\HousecatTaskMan\config.toml`. Save changes from
an elevated app or validate and apply them with `hck config check` and
`hck config apply`.

## Architecture

| Crate | Purpose |
|---|---|
| `wtm-sys` | Safe Win32 and NT API wrappers, the workspace's only `unsafe` crate |
| `wtm-core` | Windows sampling, inspection, process controls and inventory |
| `wtm-policy` | Policy decisions, rule evaluation, settings and historical analysis |
| `wtm-ipc` | Local named-pipe protocol (`\\.\pipe\HousecatTaskMan`) and client |
| `wtm-service` | Windows governor service (`hck-service.exe`), history and privileged handlers |
| `wtm-ai` | Per-user AI provider settings, request construction and adapters |
| `wtm-gui` | egui desktop app (`housecat-taskman.exe`) |
| `wtm-cli` | CLI and local stdio MCP server (`hck.exe`) |

## Development

```powershell
cargo build --locked --workspace
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

## License

[MIT](LICENSE). Based on RustWTM.
