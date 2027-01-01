//! Service Control Manager integration.

use std::ffi::{OsStr, OsString};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Sender};
use std::time::{Duration, Instant};

use anyhow::Context;
use tracing::error;
use windows_service::service::{
    ServiceAccess, ServiceAction, ServiceActionType, ServiceControl, ServiceControlAccept,
    ServiceErrorControl, ServiceExitCode, ServiceFailureActions, ServiceFailureResetPeriod,
    ServiceInfo, ServiceStartType, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{
    self, ServiceControlHandlerResult, ServiceStatusHandle,
};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_service::{define_windows_service, service_dispatcher};

use crate::blocker::Blocker;
use crate::engine::{self, Paths};
use crate::ipc_server::EngineMsg;
use crate::logging;
use wtm_sys::security::Secured;

pub const SERVICE_NAME: &str = "HousecatTaskMan";
pub const WATCHDOG_SERVICE_NAME: &str = "HousecatWatchdog";
const DISPLAY_NAME: &str = "TaskCat Performance & Security Service";
const DESCRIPTION: &str =
    "Keeps Windows responsive with automated Focus Modes and 24/7 background security.";

define_windows_service!(ffi_service_main, service_main);
define_windows_service!(ffi_watchdog_main, watchdog_main);

/// Entry point when started by the SCM.
pub fn dispatch() -> anyhow::Result<()> {
    service_dispatcher::start(SERVICE_NAME, ffi_service_main)
        .context("not started by the Service Control Manager; use `console` to run interactively")
}

/// Entry point for the companion `HousecatWatchdog` mutual-watchdog service.
pub fn dispatch_watchdog() -> anyhow::Result<()> {
    service_dispatcher::start(WATCHDOG_SERVICE_NAME, ffi_watchdog_main)
        .context("not started by the Service Control Manager")
}

/// Windows `ERROR_INVALID_SERVICE_CONTROL` (1052), returned if a caller somehow
/// delivers `SERVICE_CONTROL_STOP` while Self-Defense is actively enforcing.
const ERROR_INVALID_SERVICE_CONTROL_CODE: u32 = 1052;

/// Slice duration for kernel `SYNCHRONIZE` waits on the peer service PID.
/// Terminations wake in `< 1 ms`; `self-defense.json` state changes (pause,
/// disable, or updater maintenance) are observed within `250 ms`.
const PEER_WAIT_SLICE_MS: u32 = 250;

/// Re-asserts process, SCM, registry, and resident `clamd.exe` DACLs every
/// 60 slices (~15 s) while enforcing so any external ACL drift is healed.
const LOCK_REASSERT_SLICES: u32 = 60;

/// Checks peer service `StartType` / running state every 8 slices (~2 s) in
/// steady state, and immediately (`< 1 ms`) whenever the kernel `SYNCHRONIZE`
/// handle signals peer exit.
const PEER_CONFIG_CHECK_SLICES: u32 = 8;

fn watchdog_main(_args: Vec<OsString>) {
    let initial_enforcing = wtm_core::self_defense::SelfDefenseState::load().is_actively_enforcing();
    let enforcing_flag = Arc::new(AtomicBool::new(initial_enforcing));
    let handler_flag = Arc::clone(&enforcing_flag);
    let (tx, rx) = mpsc::channel::<()>();
    let handler = move |control| match control {
        ServiceControl::Shutdown => {
            let _ = tx.send(());
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Stop => {
            if handler_flag.load(Ordering::Acquire) {
                wtm_core::self_defense::SelfDefenseState::record_tamper(
                    "Blocked unauthorized SCM Stop control on HousecatWatchdog while Self-Defense is active",
                );
                ServiceControlHandlerResult::Other(ERROR_INVALID_SERVICE_CONTROL_CODE)
            } else {
                let _ = tx.send(());
                ServiceControlHandlerResult::NoError
            }
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    };
    let Ok(handle) = service_control_handler::register(WATCHDOG_SERVICE_NAME, handler) else {
        return;
    };
    let _ = handle.set_service_status(status_with_defense(ServiceState::Running, initial_enforcing));

    let started_at = Instant::now();
    let mut last_enforcing: Option<bool> = None;
    let mut slices_since_reassert: u32 = 0;
    let mut slices_since_peer_check: u32 = PEER_CONFIG_CHECK_SLICES;
    loop {
        if rx.try_recv().is_ok() {
            break;
        }
        let sd = wtm_core::self_defense::SelfDefenseState::load_cached();
        let enforcing = sd.is_actively_enforcing();
        enforcing_flag.store(enforcing, Ordering::Release);
        if last_enforcing != Some(enforcing) {
            let _ = handle.set_service_status(status_with_defense(ServiceState::Running, enforcing));
            wtm_core::self_defense::apply_process_dacl(enforcing);
            wtm_core::self_defense::apply_service_locks(enforcing);
            last_enforcing = Some(enforcing);
            slices_since_reassert = 0;
            slices_since_peer_check = PEER_CONFIG_CHECK_SLICES;
        } else if enforcing {
            slices_since_reassert = slices_since_reassert.saturating_add(1);
            if slices_since_reassert >= LOCK_REASSERT_SLICES {
                wtm_core::self_defense::apply_process_dacl(true);
                wtm_core::self_defense::apply_service_locks(true);
                slices_since_reassert = 0;
            }
        }

        if enforcing {
            slices_since_peer_check = slices_since_peer_check.saturating_add(1);
            if slices_since_peer_check >= PEER_CONFIG_CHECK_SLICES {
                let record_tamper = started_at.elapsed() >= Duration::from_secs(10);
                guard_peer_service(SERVICE_NAME, record_tamper);
                slices_since_peer_check = 0;
            }
            if rx.try_recv().is_ok() {
                break;
            }
            if wtm_core::self_defense::wait_for_service_peer(SERVICE_NAME, PEER_WAIT_SLICE_MS)
                == wtm_core::self_defense::PeerWait::StoppedOrExited
            {
                // Re-check policy directly from disk on `< 1 ms` peer exit before resurrecting,
                // so an authorized maintenance shutdown that flipped `self-defense.json`
                // during the wait slice is respected cleanly.
                let latest = wtm_core::self_defense::SelfDefenseState::load();
                if latest.is_actively_enforcing() {
                    let record_now = started_at.elapsed() >= Duration::from_secs(10);
                    guard_peer_service(SERVICE_NAME, record_now);
                }
                slices_since_peer_check = 0;
            }
        } else if rx.recv_timeout(Duration::from_millis(u64::from(PEER_WAIT_SLICE_MS))).is_ok() {
            break;
        }
    }

    let _ = handle.set_service_status(status(ServiceState::Stopped));
}

/// Verifies that `peer` Windows service is configured for Automatic start and
/// running using a single targeted SCM lookup; if tampered (disabled or
/// stopped), immediately restores and restarts it. During the initial 10-second
/// boot/MSI grace window (`record_tamper == false`), peer startup is ensured
/// quietly without logging a false tamper alert.
fn guard_peer_service(peer: &str, record_tamper: bool) {
    let Ok(svc) = wtm_core::query_service(peer) else {
        return;
    };
    if svc.start_type == Some(wtm_core::StartType::Disabled) {
        let _ = wtm_core::set_start_type(peer, wtm_core::StartType::Automatic);
        if record_tamper {
            wtm_core::self_defense::SelfDefenseState::record_tamper(&format!(
                "Restored tampered StartType on {peer} back to Automatic"
            ));
        }
    }
    if svc.state == wtm_core::ServiceState::Stopped {
        let _ = wtm_core::start_service(peer);
        if record_tamper {
            wtm_core::self_defense::SelfDefenseState::record_tamper(&format!(
                "Restarted unexpectedly stopped service {peer}"
            ));
        }
    }
}

/// SYSTEM and Administrators: full control; Users: read. Keeps the config
/// (which decides what gets throttled or killed) and the Discord webhook settings
/// out of reach of standard users.
const DATA_DIR_SDDL: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FRFX;;;BU)";

fn service_main(_args: Vec<OsString>) {
    // The SCM waits about 30 seconds for a starting service to report back:
    // register and say "starting" first, so the folder checks below (which
    // walk the whole data folder) do not run against that limit.
    let (tx, rx) = mpsc::channel();
    let enforcing_flag = Arc::new(AtomicBool::new(false));
    let Ok(handle) = register_guarded(tx.clone(), Arc::clone(&enforcing_flag)) else {
        return;
    };
    let _ = handle.set_service_status(status(ServiceState::StartPending));
    let data_dir = engine::default_data_dir();
    // A folder a standard user made before installation (with a config or
    // bot token of theirs in it, or a link elsewhere) is set aside first.
    let secured = data_dir
        .parent()
        .map_or(Ok(()), std::fs::create_dir_all)
        .map_err(|e| e.to_string())
        .and_then(|()| {
            wtm_sys::security::secure_dir(&data_dir, DATA_DIR_SDDL).map_err(|e| e.to_string())
        });
    let aside = match secured {
        Ok(Secured::Created | Secured::Kept) => None,
        Ok(Secured::Replaced(aside)) => Some(aside),
        // Its config would decide, as SYSTEM, what is ended or blocked: the
        // service does not run on a folder it could not make its own (and
        // writes no log into it). Windows records the code in the System
        // event log (event 7024).
        Ok(Secured::Contested) | Err(_) => {
            let _ = handle.set_service_status(ServiceStatus {
                exit_code: ServiceExitCode::ServiceSpecific(DATA_DIR_NOT_SECURED),
                ..status(ServiceState::Stopped)
            });
            return;
        }
    };
    let paths = Paths::under(&data_dir);
    let _guard = logging::init(&paths.logs, false);
    if let Some(aside) = aside {
        tracing::warn!(
            moved_to = %aside.display(),
            "the data directory was not Housecat TaskMan's alone and was set aside; a new one was made"
        );
    }
    if let Err(e) = run_service(&handle, &paths, tx, &rx, enforcing_flag) {
        error!(error = %e, "service failed");
    }
}

/// Service-specific exit code: the data folder could not be made Housecat TaskMan's.
const DATA_DIR_NOT_SECURED: u32 = 1;

/// Registers the control handler; stop and shutdown are sent on `stop` when permitted.
/// Fails outside the service dispatcher.
#[cfg(test)]
fn register(stop: Sender<EngineMsg>) -> anyhow::Result<ServiceStatusHandle> {
    register_guarded(stop, Arc::new(AtomicBool::new(false)))
}

fn register_guarded(
    stop: Sender<EngineMsg>,
    enforcing: Arc<AtomicBool>,
) -> anyhow::Result<ServiceStatusHandle> {
    let handler = move |control| on_control_guarded(control, &stop, enforcing.load(Ordering::Acquire));
    Ok(service_control_handler::register(SERVICE_NAME, handler)?)
}

fn status(state: ServiceState) -> ServiceStatus {
    status_with_defense(state, false)
}

/// Builds the `ServiceStatus` advertised to the Windows Service Control Manager.
/// When `enforcing` is `true`, `ServiceControlAccept::STOP` is withdrawn (leaving
/// only `SHUTDOWN` for clean OS reboots), greying out Stop/Restart in native
/// `Taskmgr.exe` and `services.msc` and causing SCM itself to reject stop requests.
fn status_with_defense(state: ServiceState, enforcing: bool) -> ServiceStatus {
    let controls_accepted = if state == ServiceState::Running {
        if enforcing {
            ServiceControlAccept::SHUTDOWN
        } else {
            ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN
        }
    } else {
        ServiceControlAccept::empty()
    };
    ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted,
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 0,
        wait_hint: Duration::from_secs(10),
        process_id: None,
    }
}

/// Answers a request from the SCM when Self-Defense is not enforcing.
#[cfg(test)]
fn on_control(control: ServiceControl, stop: &Sender<EngineMsg>) -> ServiceControlHandlerResult {
    on_control_guarded(control, stop, false)
}

/// Answers a request from the SCM; OS `Shutdown` always stops cleanly, whereas
/// `Stop` is rejected with `ERROR_INVALID_SERVICE_CONTROL` while `enforcing` is active.
fn on_control_guarded(
    control: ServiceControl,
    stop: &Sender<EngineMsg>,
    enforcing: bool,
) -> ServiceControlHandlerResult {
    match control {
        ServiceControl::Shutdown => {
            let _ = stop.send(EngineMsg::Stop);
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Stop => {
            if enforcing {
                wtm_core::self_defense::SelfDefenseState::record_tamper(
                    "Blocked unauthorized SCM Stop control on HousecatTaskMan while Self-Defense is active",
                );
                ServiceControlHandlerResult::Other(ERROR_INVALID_SERVICE_CONTROL_CODE)
            } else {
                let _ = stop.send(EngineMsg::Stop);
                ServiceControlHandlerResult::NoError
            }
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    }
}

fn run_service(
    handle: &ServiceStatusHandle,
    paths: &Paths,
    tx: Sender<EngineMsg>,
    rx: &mpsc::Receiver<EngineMsg>,
    enforcing_flag: Arc<AtomicBool>,
) -> anyhow::Result<()> {
    let initial_enforcing = wtm_core::self_defense::SelfDefenseState::load().is_actively_enforcing();
    enforcing_flag.store(initial_enforcing, Ordering::Release);
    handle.set_service_status(status_with_defense(ServiceState::Running, initial_enforcing))?;

    // Spawn an event-driven mutual-watchdog thread that enforces process, SCM,
    // and registry DACLs, withdraws `SERVICE_ACCEPT_STOP` while Self-Defense is
    // active, and wakes in `< 1 ms` on kernel `SYNCHRONIZE` handle exit if
    // `HousecatWatchdog` is terminated.
    let status_handle = *handle;
    let stop_guard = Arc::new(AtomicBool::new(false));
    let guard_flag = Arc::clone(&stop_guard);
    let guard_thread = std::thread::Builder::new()
        .name("hck-self-defense".into())
        .spawn(move || {
            let started_at = Instant::now();
            let mut last_enforcing: Option<bool> = None;
            let mut slices_since_reassert: u32 = 0;
            let mut slices_since_peer_check: u32 = PEER_CONFIG_CHECK_SLICES;
            while !guard_flag.load(Ordering::Relaxed) {
                let sd = wtm_core::self_defense::SelfDefenseState::load_cached();
                let enforcing = sd.is_actively_enforcing();
                enforcing_flag.store(enforcing, Ordering::Release);
                if last_enforcing != Some(enforcing) {
                    let _ = status_handle
                        .set_service_status(status_with_defense(ServiceState::Running, enforcing));
                    wtm_core::self_defense::apply_process_dacl(enforcing);
                    wtm_core::self_defense::apply_service_locks(enforcing);
                    last_enforcing = Some(enforcing);
                    slices_since_reassert = 0;
                    slices_since_peer_check = PEER_CONFIG_CHECK_SLICES;
                } else if enforcing {
                    slices_since_reassert = slices_since_reassert.saturating_add(1);
                    if slices_since_reassert >= LOCK_REASSERT_SLICES {
                        wtm_core::self_defense::apply_process_dacl(true);
                        wtm_core::self_defense::apply_service_locks(true);
                        slices_since_reassert = 0;
                    }
                }

                if enforcing {
                    slices_since_peer_check = slices_since_peer_check.saturating_add(1);
                    if slices_since_peer_check >= PEER_CONFIG_CHECK_SLICES {
                        let record_tamper = started_at.elapsed() >= Duration::from_secs(10);
                        guard_peer_service(WATCHDOG_SERVICE_NAME, record_tamper);
                        slices_since_peer_check = 0;
                    }
                    if guard_flag.load(Ordering::Relaxed) {
                        break;
                    }
                    if wtm_core::self_defense::wait_for_service_peer(
                        WATCHDOG_SERVICE_NAME,
                        PEER_WAIT_SLICE_MS,
                    ) == wtm_core::self_defense::PeerWait::StoppedOrExited
                        && !guard_flag.load(Ordering::Relaxed)
                    {
                        let latest = wtm_core::self_defense::SelfDefenseState::load();
                        if latest.is_actively_enforcing() {
                            let record_now = started_at.elapsed() >= Duration::from_secs(10);
                            guard_peer_service(WATCHDOG_SERVICE_NAME, record_now);
                        }
                        slices_since_peer_check = 0;
                    }
                } else {
                    std::thread::sleep(Duration::from_millis(u64::from(PEER_WAIT_SLICE_MS)));
                }
            }
        })
        .ok();

    let result = engine::run(paths, tx, rx);

    let _ = handle.set_service_status(status(ServiceState::StopPending));
    stop_guard.store(true, Ordering::Relaxed);
    if let Some(t) = guard_thread {
        let _ = t.join();
    }

    handle.set_service_status(status(ServiceState::Stopped))?;
    result
}

/// Set to `1` to install the service from a folder others may change, such
/// as a build directory. For development and test machines only: the
/// service runs as SYSTEM, so whoever can replace its program gets SYSTEM.
pub const ALLOW_ANY_INSTALL_DIR: &str = "HCK_ALLOW_ANY_INSTALL_DIR";

/// Refuses to install from where others than administrators can change the
/// program, unless `allow_any`.
fn check_location(exe: &std::path::Path, allow_any: bool) -> anyhow::Result<()> {
    if !allow_any
        && !wtm_sys::security::only_admins_control(exe)
            .with_context(|| format!("checking who may change {}", exe.display()))?
    {
        anyhow::bail!(
            "{} is in a folder that not only administrators can change; the service \
             runs as SYSTEM, so install it from Program Files (scripts/install.ps1 or \
             the MSI), or set {ALLOW_ANY_INSTALL_DIR}=1 on a development machine",
            exe.display()
        );
    }
    Ok(())
}

/// Who may change the install folder: SYSTEM and Administrators; users may
/// run what is in it.
pub const INSTALL_DIR_SDDL: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FRFX;;;BU)";

/// Makes `dir` a folder only SYSTEM and Administrators can change, for
/// `install.ps1` to copy the programs into: done through handles, never
/// following a link, and anything in it that is not theirs is set aside.
/// Refused when a folder above lets anyone else move it, which would let
/// them put another folder in its place afterwards.
pub fn prepare_install_dir(dir: &std::path::Path) -> anyhow::Result<()> {
    anyhow::ensure!(
        wtm_sys::security::only_admins_move(dir)
            .with_context(|| format!("checking the folders above {}", dir.display()))?,
        "{} is not a plain absolute path, or a folder above it is a link or can be moved by \
         others than administrators; install under Program Files",
        dir.display()
    );
    match wtm_sys::security::secure_program_dir(dir, INSTALL_DIR_SDDL)
        .with_context(|| format!("securing {}", dir.display()))?
    {
        Secured::Contested => {
            anyhow::bail!("{} kept changing while it was secured", dir.display())
        }
        Secured::Replaced(aside) => println!(
            "{} held what was not only administrators'; moved to {}",
            dir.display(),
            aside.display()
        ),
        Secured::Created | Secured::Kept => {}
    }
    Ok(())
}

pub fn install() -> anyhow::Result<()> {
    let exe = std::env::current_exe()?;
    let allow_any = std::env::var_os(ALLOW_ANY_INSTALL_DIR).is_some_and(|v| v == "1");
    check_location(&exe, allow_any)?;
    let manager = ServiceManager::local_computer(
        None::<&str>,
        ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
    )
    .context("opening the Service Control Manager (run elevated)")?;
    let info = ServiceInfo {
        name: SERVICE_NAME.into(),
        display_name: DISPLAY_NAME.into(),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: exe,
        launch_arguments: vec!["service".into()],
        dependencies: vec![],
        account_name: None, // LocalSystem
        account_password: None,
    };
    let service = manager
        .create_service(&info, ServiceAccess::CHANGE_CONFIG | ServiceAccess::START)
        .context("creating service")?;
    service.set_description(DESCRIPTION)?;
    let restart = |secs| ServiceAction {
        action_type: ServiceActionType::Restart,
        delay: Duration::from_secs(secs),
    };
    service
        .update_failure_actions(ServiceFailureActions {
            reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(24 * 3600)),
            reboot_msg: None,
            command: None,
            actions: Some(vec![restart(0), restart(0), restart(0)]),
        })
        .context("setting recovery actions")?;
    println!("Installed service '{SERVICE_NAME}'. Start it with `wtm-service start`.");
    println!(
        "Config: {}",
        Paths::under(&engine::default_data_dir()).config.display()
    );
    Ok(())
}

fn open(access: ServiceAccess) -> anyhow::Result<windows_service::service::Service> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .context("opening the Service Control Manager")?;
    manager
        .open_service(SERVICE_NAME, access)
        .with_context(|| format!("opening service '{SERVICE_NAME}' (installed? elevated?)"))
}

fn wait_for(
    service: &windows_service::service::Service,
    state: ServiceState,
) -> anyhow::Result<()> {
    let deadline = Instant::now() + Duration::from_secs(20);
    while service.query_status()?.current_state != state {
        anyhow::ensure!(Instant::now() < deadline, "timed out waiting for {state:?}");
        std::thread::sleep(Duration::from_millis(200));
    }
    Ok(())
}

pub fn start() -> anyhow::Result<()> {
    let service = open(ServiceAccess::START | ServiceAccess::QUERY_STATUS)?;
    service.start::<&OsStr>(&[])?;
    wait_for(&service, ServiceState::Running)?;
    println!("Service started.");
    Ok(())
}

fn ensure_self_defense_allows_stop() -> anyhow::Result<()> {
    if std::env::var_os("HCK_SCM_TESTS").is_none()
        && wtm_core::self_defense::SelfDefenseState::load().is_actively_enforcing()
    {
        anyhow::bail!(
            "TaskCat Self-Defense is active; pause or disable Self-Defense in TaskCat Security Settings \
             (or run `hck self-defense disable`) before stopping or removing the service."
        );
    }
    Ok(())
}

/// Invoked exclusively as `LocalSystem` by Windows Installer (`Before="RemoveExistingProducts"`
/// and `Before="StopServices"`) during an MSI upgrade or uninstall so both services
/// unlock Self-Defense, purge any legacy plaintext `*.yar` files that could trigger
/// Windows Defender false positives, recover any wedged legacy service or stuck
/// `hck-updater.exe` window (when `standalone_msi == true`), and stop cleanly.
pub fn prepare_maintenance(standalone_msi: bool) -> anyhow::Result<()> {
    anyhow::ensure!(
        wtm_sys::self_defense::is_local_system().unwrap_or(false),
        "`prepare-maintenance` may only be invoked by Windows Installer running as LocalSystem"
    );
    let _ = wtm_core::control::enable_debug_privilege();
    wtm_core::self_defense::SelfDefenseState::set_updater_maintenance(true);
    wtm_core::self_defense::apply_service_locks(false);
    // Purge/migrate any legacy plaintext `.yar` files immediately so Defender
    // stops flagging `yara_forge_core.yar` during upgrade/repair.
    wtm_core::av::migrate_and_purge_legacy_yara_files();

    // Allow up to two 250 ms wait slices for both services to observe `updater_active`
    // and relax their own process & SCM DACLs.
    std::thread::sleep(Duration::from_millis(600));

    // When the user ran the `.msi` directly (not spawned by `hck-updater.exe`),
    // close/terminate any halted, orphaned `hck-updater.exe` left over from a
    // previous interrupted update attempt — never touching an updater that is
    // actively driving a live `msiexec.exe` child process.
    if standalone_msi
        && let Ok(snap) = wtm_core::Sampler::new().sample()
    {
        let me = std::process::id();
        let active_msi_parents: std::collections::HashSet<u32> = snap
            .processes
            .iter()
            .filter(|p| p.name.eq_ignore_ascii_case("msiexec.exe") && p.parent_pid > 0)
            .map(|p| p.parent_pid)
            .collect();
        for p in &snap.processes {
            if p.pid != me
                && p.name.eq_ignore_ascii_case("hck-updater.exe")
                && !active_msi_parents.contains(&p.pid)
                && let Ok(h) =
                    wtm_sys::control::ProcessHandle::open(p.pid, wtm_sys::control::Access::TERMINATE)
            {
                let _ = h.terminate(0);
            }
        }
    }

    // Pre-stop `HousecatWatchdog` and `HousecatTaskMan` cleanly, recovering any
    // wedged `<= v3.2.0` service instance so `StopServices` never hits Error 1921.
    let _ = wtm_core::stop_service(WATCHDOG_SERVICE_NAME);
    let _ = wtm_core::stop_service(SERVICE_NAME);
    let graceful_deadline = Instant::now() + Duration::from_millis(3500);
    while Instant::now() < graceful_deadline {
        let (main_running, wd_running) = wtm_core::self_defense::service_health();
        if !main_running && !wd_running {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(150));
    }

    for svc in [WATCHDOG_SERVICE_NAME, SERVICE_NAME] {
        if let Some(pid) = wtm_sys::services::service_pid(svc).filter(|&p| p > 0)
            && let Ok(h) =
                wtm_sys::control::ProcessHandle::open(pid, wtm_sys::control::Access::TERMINATE)
        {
            let _ = h.terminate(0);
        }
    }
    std::thread::sleep(Duration::from_millis(400));
    let _ = wtm_core::stop_service(WATCHDOG_SERVICE_NAME);
    let _ = wtm_core::stop_service(SERVICE_NAME);
    Ok(())
}

pub fn stop() -> anyhow::Result<()> {
    ensure_self_defense_allows_stop()?;
    let service = open(ServiceAccess::STOP | ServiceAccess::QUERY_STATUS)?;
    if service.query_status()?.current_state != ServiceState::Stopped {
        service.stop()?;
        wait_for(&service, ServiceState::Stopped)?;
    }
    println!("Service stopped.");
    Ok(())
}

pub fn uninstall() -> anyhow::Result<()> {
    ensure_self_defense_allows_stop()?;
    let service = open(ServiceAccess::STOP | ServiceAccess::QUERY_STATUS | ServiceAccess::DELETE)?;
    if service.query_status()?.current_state != ServiceState::Stopped {
        service.stop()?;
        wait_for(&service, ServiceState::Stopped)?;
    }
    service.delete()?;
    println!("Service '{SERVICE_NAME}' removed.");
    cleanup()
}

/// Removes what Housecat TaskMan leaves outside its own files: its blocked-program
/// entries (Image File Execution Options, which would otherwise keep
/// pointing at a deleted housecat-taskman.exe) and its firewall rules. Run by the
/// MSI on a full uninstall and by [`uninstall`]. Only entries Housecat TaskMan marked
/// and rules in its own group are touched. Also puts back a power plan game
/// mode left switched.
pub fn cleanup() -> anyhow::Result<()> {
    // Release Self-Defense locks during uninstall so Windows Installer can
    // cleanly remove both services and files.
    wtm_core::self_defense::SelfDefenseState::set_updater_maintenance(true);
    wtm_core::self_defense::apply_service_locks(false);
    // A power plan or non-essential service lease left before a crash.
    let data_paths = Paths::under(&engine::default_data_dir());
    engine::restore_saved_plan(&data_paths.power_plan, &mut |line| println!("{line}"));
    crate::focus_services::restore_saved_service_leases(&data_paths.focus_lease, &mut |line| {
        println!("{line}")
    });
    let mut failures = clean(
        Blocker::system(String::new()),
        wtm_sys::firewall::unblock_all,
        &mut |line| println!("{line}"),
    );
    if let Some(folder) = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(std::path::Path::to_owned))
        && let Err(error) = wtm_core::task_manager::cleanup(&folder.join("housecat-taskman.exe"))
    {
        println!("Could not restore Windows Task Manager: {error}");
        failures += 1;
    }
    if let Some(folder) = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(std::path::Path::to_owned))
        && let Err(error) = wtm_core::gui_startup::cleanup_tasks(&folder.join("housecat-taskman.exe"))
    {
        println!("Could not remove Housecat TaskMan administrator launch tasks: {error}");
        failures += 1;
    }
    anyhow::ensure!(failures == 0, "{failures} item(s) could not be removed");
    Ok(())
}

/// [`cleanup`] with the blocker and firewall given; reports each step to
/// `say` and returns the number of failures. Keeps going after one.
fn clean(
    blocker: std::io::Result<Blocker>,
    unblock_all: impl FnOnce() -> wtm_sys::Result<usize>,
    say: &mut dyn FnMut(String),
) -> usize {
    let mut failures = 0;
    match blocker {
        Ok(b) => {
            let (removed, failed) = b.remove_all();
            for name in removed {
                say(format!("No longer blocked from starting: {name}"));
            }
            for f in failed {
                say(format!("Could not unblock {f}"));
                failures += 1;
            }
        }
        Err(e) => {
            say(format!("Could not open the blocked-program entries: {e}"));
            failures += 1;
        }
    }
    match unblock_all() {
        Ok(0) => {}
        Ok(n) => say(format!("Removed {n} Housecat TaskMan firewall rule(s).")),
        Err(e) => {
            say(format!("Could not remove Housecat TaskMan firewall rules: {e}"));
            failures += 1;
        }
    }
    failures
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cleanup_reports_each_step_and_keeps_going() {
        use winreg::RegKey;
        use winreg::enums::HKEY_CURRENT_USER;
        let path = format!(r"Software\HousecatTaskMan-test-cleanup-{}", std::process::id());
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let blocker = || {
            Blocker::at(
                RegKey::predef(HKEY_CURRENT_USER),
                &path,
                r#""C:\x\housecat-taskman.exe" --blocked"#.into(),
            )
        };
        blocker().unwrap().sync(&["xmrig.exe".into()]).unwrap();

        let mut lines = Vec::new();
        let failures = clean(blocker(), || Ok(2), &mut |l| lines.push(l));
        assert_eq!(failures, 0);
        assert_eq!(
            lines,
            [
                "No longer blocked from starting: xmrig.exe",
                "Removed 2 Housecat TaskMan firewall rule(s)."
            ]
        );
        assert!(blocker().unwrap().blocked().is_empty());

        // Nothing left: silent. Failures are counted, not fatal.
        lines.clear();
        assert_eq!(clean(blocker(), || Ok(0), &mut |l| lines.push(l)), 0);
        assert!(lines.is_empty());
        let denied = || Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied));
        let failed = || {
            Err(wtm_sys::Error::Nt {
                call: "x",
                status: 1,
            })
        };
        assert_eq!(clean(denied(), failed, &mut |l| lines.push(l)), 2);
        assert_eq!(lines.len(), 2);
        let _ = hkcu.delete_subkey_all(&path);
    }

    #[test]
    fn dispatch_fails_outside_the_scm() {
        assert!(dispatch().is_err());
    }

    #[test]
    fn status_withdraws_stop_while_self_defense_enforces() {
        let unlocked = status_with_defense(ServiceState::Running, false);
        assert!(unlocked.controls_accepted.contains(ServiceControlAccept::STOP));
        assert!(unlocked.controls_accepted.contains(ServiceControlAccept::SHUTDOWN));

        let locked = status_with_defense(ServiceState::Running, true);
        assert!(
            !locked.controls_accepted.contains(ServiceControlAccept::STOP),
            "STOP must be withdrawn from SCM while Self-Defense is active"
        );
        assert!(
            locked.controls_accepted.contains(ServiceControlAccept::SHUTDOWN),
            "OS Shutdown must remain accepted while Self-Defense is active"
        );
    }

    #[test]
    fn guarded_control_handler_rejects_stop_when_enforcing_but_allows_shutdown() {
        let (tx, rx) = mpsc::channel();
        let denied = on_control_guarded(ServiceControl::Stop, &tx, true);
        assert!(matches!(
            denied,
            ServiceControlHandlerResult::Other(ERROR_INVALID_SERVICE_CONTROL_CODE)
        ));
        assert!(rx.try_recv().is_err(), "enforced Stop must not stop the engine");

        let shutdown = on_control_guarded(ServiceControl::Shutdown, &tx, true);
        assert!(matches!(shutdown, ServiceControlHandlerResult::NoError));
        assert!(matches!(rx.try_recv(), Ok(EngineMsg::Stop)));
    }

    #[test]
    fn prepare_maintenance_refuses_non_system_callers() {
        assert!(prepare_maintenance(false).is_err());
        assert!(prepare_maintenance(true).is_err());
    }

    #[test]
    fn status_accepts_stop_only_while_running() {
        assert!(
            status(ServiceState::Running)
                .controls_accepted
                .contains(ServiceControlAccept::STOP)
        );
        assert!(status(ServiceState::Stopped).controls_accepted.is_empty());
    }

    #[test]
    fn stop_and_shutdown_stop_the_engine() {
        let (tx, rx) = mpsc::channel();
        for control in [ServiceControl::Stop, ServiceControl::Shutdown] {
            let r = on_control(control, &tx);
            assert!(matches!(r, ServiceControlHandlerResult::NoError));
            assert!(matches!(rx.try_recv(), Ok(EngineMsg::Stop)));
        }
        let r = on_control(ServiceControl::Interrogate, &tx);
        assert!(matches!(r, ServiceControlHandlerResult::NoError));
        let r = on_control(ServiceControl::Pause, &tx);
        assert!(matches!(r, ServiceControlHandlerResult::NotImplemented));
        assert!(
            rx.try_recv().is_err(),
            "only stop and shutdown reach the engine"
        );

        // An engine that is already gone is not an error for the SCM.
        drop(rx);
        let r = on_control(ServiceControl::Stop, &tx);
        assert!(matches!(r, ServiceControlHandlerResult::NoError));
    }

    #[test]
    fn registering_outside_the_scm_returns_at_once() {
        // Outside the dispatcher Windows usually refuses the handler, but
        // a CI runner once accepted it: only promptness is checked. Run on
        // a thread so a surprise cannot hang the test run.
        let (done, result) = mpsc::channel();
        std::thread::spawn(move || {
            let (tx, _rx) = mpsc::channel();
            let _ = register(tx);
            done.send(())
        });
        assert_eq!(result.recv_timeout(Duration::from_secs(30)), Ok(()));
    }

    #[test]
    fn status_accepts_nothing_while_starting() {
        let starting = status(ServiceState::StartPending);
        assert!(starting.controls_accepted.is_empty());
        assert_eq!(starting.exit_code, ServiceExitCode::Win32(0));
        assert!(starting.wait_hint > Duration::ZERO);
    }

    #[test]
    fn an_install_folder_others_could_move_is_refused_untouched() {
        let dir = std::env::temp_dir().join(format!("wtm-install-dir-{}", std::process::id()));
        let e = prepare_install_dir(&dir).unwrap_err();
        assert!(e.to_string().contains("Program Files"), "{e}");
        assert!(!dir.exists());
        assert!(prepare_install_dir(std::path::Path::new(r"Housecat TaskMan")).is_err());
    }

    #[test]
    fn installs_only_from_where_administrators_alone_can_change_it() {
        let built = std::env::current_exe().unwrap();
        let e = check_location(&built, false).unwrap_err();
        assert!(e.to_string().contains(ALLOW_ANY_INSTALL_DIR), "{e}");
        check_location(&built, true).unwrap();
        let windows = std::env::var("SystemRoot").unwrap();
        check_location(
            &std::path::Path::new(&windows).join(r"System32\svchost.exe"),
            false,
        )
        .unwrap();
    }

    /// Installs and removes the real service. Needs elevation and changes
    /// the machine, so it only runs where HCK_SCM_TESTS is set (CI).
    #[test]
    fn install_stop_and_uninstall() {
        if std::env::var_os("HCK_SCM_TESTS").is_some() {
            install().unwrap();
            assert!(install().is_err(), "second install must fail");
            wtm_sys::services::set_start_type(SERVICE_NAME, wtm_sys::services::StartType::Manual)
                .unwrap();
            assert!(wtm_sys::services::service_pid(SERVICE_NAME).is_none());
            stop().unwrap(); // already stopped: no-op
            uninstall().unwrap();
            // The service goes once every handle to it is closed; another
            // program on the machine may still hold one for a moment.
            let deadline = Instant::now() + Duration::from_secs(10);
            while open(ServiceAccess::QUERY_STATUS).is_ok() {
                assert!(Instant::now() < deadline, "the service stays installed");
                std::thread::sleep(Duration::from_millis(200));
            }
            assert!(stop().is_err() && start().is_err() && uninstall().is_err());
        }
    }
}
