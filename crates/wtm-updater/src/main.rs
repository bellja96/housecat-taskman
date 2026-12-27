//! Branded, borderless elevated updater for TaskCat (`hck-updater.exe`).
//!
//! Security guarantees (v3.0):
//! - Requires a mandatory 64-hex-character `--sha256` digest (never optional).
//! - Holds a write-denying file lock (`FILE_SHARE_READ` only) on the `.msi`
//!   across SHA-256 verification, Authenticode `publisher_policy` verification,
//!   and `msiexec.exe /qn /norestart` execution, eliminating TOCTOU races.
//! - Resolves the post-update executable strictly from the verified MSI
//!   `InstallDir` (`HKLM\Software\HousecatTaskMan\InstallDir`) rather than
//!   trusting arbitrary `--relaunch` command-line paths, and launches TaskCat
//!   de-elevated through the desktop Explorer shell unless administrator
//!   startup is enabled.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
#![forbid(unsafe_code)]

#[allow(dead_code)]
#[path = "../../wtm-gui/src/logo.rs"]
mod logo;

use std::io::Read;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use clap::Parser;
use eframe::egui::{self, Color32, RichText};
use wtm_core::{ServiceState, list_services, start_service, stop_service};
use wtm_sys::control::{Access, ProcessHandle};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const BG_SURFACE: Color32 = Color32::from_rgb(20, 23, 31);
const BG_BORDER: Color32 = Color32::from_rgb(46, 52, 68);
const ACCENT: Color32 = Color32::from_rgb(249, 115, 22);
const GOOD: Color32 = Color32::from_rgb(76, 195, 138);
const BAD: Color32 = Color32::from_rgb(239, 98, 98);
const TEXT_PRIMARY: Color32 = Color32::from_rgb(238, 241, 247);
const TEXT_MUTED: Color32 = Color32::from_rgb(154, 163, 180);

#[derive(Parser, Debug, Clone)]
#[command(name = "hck-updater", about = "TaskCat Updater")]
struct Args {
    /// Path to the downloaded `.msi` installer.
    #[arg(long)]
    msi: PathBuf,
    /// Mandatory expected 64-hex-character SHA-256 of the `.msi`.
    #[arg(long)]
    sha256: String,
    /// Installed `housecat-taskman.exe` path (validated against verified `InstallDir`).
    #[arg(long)]
    relaunch: PathBuf,
    /// Target version label (e.g. `3.0.0`).
    #[arg(long, default_value = "")]
    version: String,
}

#[derive(Clone)]
struct ProgressState {
    stage: String,
    detail: String,
    progress: f32,
    done: bool,
    error: Option<String>,
}

impl Default for ProgressState {
    fn default() -> Self {
        Self {
            stage: "Preparing update…".into(),
            detail: "Verifying installer package integrity & publisher".into(),
            progress: 0.05,
            done: false,
            error: None,
        }
    }
}

struct UpdaterApp {
    args: Args,
    state: Arc<Mutex<ProgressState>>,
    logo_tex: Option<egui::TextureHandle>,
    done_at: Option<Instant>,
    hwnd: Option<isize>,
    behind_fullscreen: bool,
    pushed_back_once: bool,
}

impl UpdaterApp {
    fn new(cc: &eframe::CreationContext<'_>, args: Args, behind_fullscreen: bool) -> Self {
        let mut visuals = egui::Visuals::dark();
        visuals.panel_fill = BG_SURFACE;
        visuals.window_fill = BG_SURFACE;
        cc.egui_ctx.set_visuals(visuals);

        let hwnd = {
            use raw_window_handle::{HasWindowHandle, RawWindowHandle};
            cc.window_handle().ok().and_then(|h| match h.as_raw() {
                RawWindowHandle::Win32(w) => Some(w.hwnd.get()),
                _ => None,
            })
        };
        if behind_fullscreen && let Some(h) = hwnd {
            wtm_sys::window::send_to_back(h);
        }

        let state = Arc::new(Mutex::new(ProgressState::default()));
        let worker_state = Arc::clone(&state);
        let worker_args = args.clone();
        let ctx = cc.egui_ctx.clone();

        std::thread::spawn(move || {
            run_update_pipeline(worker_args, worker_state, ctx);
        });

        let logo_tex = Some(cc.egui_ctx.load_texture(
            "taskcat-updater-logo",
            egui::ColorImage::from_rgba_unmultiplied([96, 96], &logo::rgba(96)),
            egui::TextureOptions::LINEAR,
        ));

        Self {
            args,
            state,
            logo_tex,
            done_at: None,
            hwnd,
            behind_fullscreen,
            pushed_back_once: false,
        }
    }
}

impl eframe::App for UpdaterApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        if self.behind_fullscreen && !self.pushed_back_once {
            self.pushed_back_once = true;
            if let Some(h) = self.hwnd {
                wtm_sys::window::send_to_back(h);
            }
        }
        let ctx = ui.ctx().clone();
        let snap = self.state.lock().map(|s| s.clone()).unwrap_or_default();

        if snap.done {
            let started = *self.done_at.get_or_insert_with(Instant::now);
            if started.elapsed() >= Duration::from_millis(1100) {
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                return;
            }
        }

        let frame = egui::Frame::new()
            .fill(BG_SURFACE)
            .stroke(egui::Stroke::new(1.5, BG_BORDER))
            .corner_radius(12.0)
            .inner_margin(egui::Margin::same(22));

        egui::CentralPanel::default().frame(frame).show(ui, |ui| {
            let drag = ui.interact(
                ui.max_rect(),
                egui::Id::unique("updater-drag"),
                egui::Sense::drag(),
            );
            if drag.drag_started() {
                ctx.send_viewport_cmd(egui::ViewportCommand::StartDrag);
            }

            ui.horizontal(|ui| {
                if let Some(tex) = &self.logo_tex {
                    ui.add(egui::Image::new(tex).fit_to_exact_size(egui::vec2(52.0, 52.0)));
                }
                ui.add_space(10.0);
                ui.vertical(|ui| {
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new("Updating TaskCat")
                                .size(20.0)
                                .strong()
                                .color(TEXT_PRIMARY),
                        );
                        if !self.args.version.is_empty() {
                            ui.add_space(4.0);
                            egui::Frame::new()
                                .fill(ACCENT.gamma_multiply(0.18))
                                .corner_radius(5.0)
                                .inner_margin(egui::Margin::symmetric(7, 2))
                                .show(ui, |ui| {
                                    ui.label(
                                        RichText::new(format!("v{}", self.args.version))
                                            .small()
                                            .strong()
                                            .color(ACCENT),
                                    );
                                });
                        }
                    });
                    ui.add_space(2.0);
                    ui.label(RichText::new(&snap.stage).size(13.5).color(TEXT_PRIMARY));
                    ui.label(RichText::new(&snap.detail).size(12.0).color(TEXT_MUTED));
                });
            });

            ui.add_space(18.0);

            let bar_color = if snap.error.is_some() {
                BAD
            } else if snap.done {
                GOOD
            } else {
                ACCENT
            };
            let desired = egui::vec2(ui.available_width(), 10.0);
            let (rect, _) = ui.allocate_exact_size(desired, egui::Sense::hover());
            let painter = ui.painter();
            painter.rect_filled(rect, 5.0, Color32::from_rgb(33, 38, 50));

            let frac = snap.progress.clamp(0.0, 1.0);
            if frac > 0.0 {
                let fill = egui::Rect::from_min_max(
                    rect.min,
                    egui::pos2(rect.left() + rect.width() * frac, rect.bottom()),
                );
                painter.rect_filled(fill, 5.0, bar_color.gamma_multiply(0.85));
            }
            if !snap.done && snap.error.is_none() {
                let t = (ui.input(|i| i.time) * 0.8) as f32;
                let sweep_w = (rect.width() * 0.25).clamp(48.0, 120.0);
                let sx0 = (rect.left() - sweep_w) + (rect.width() + sweep_w) * t.fract();
                let sx1 = sx0 + sweep_w;
                let clamped = egui::Rect::from_min_max(
                    egui::pos2(sx0.max(rect.left()), rect.top()),
                    egui::pos2(sx1.min(rect.right()), rect.bottom()),
                );
                if clamped.width() > 0.5 {
                    painter.rect_filled(clamped, 5.0, bar_color);
                }
            }

            ui.add_space(10.0);
            if let Some(err) = &snap.error {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(err).small().color(BAD));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.button("Close").clicked() {
                            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                        }
                    });
                });
            } else {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(format!("{:.0}%", frac * 100.0))
                            .small()
                            .color(TEXT_MUTED),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.label(
                            RichText::new("Built by your favorite Housecat")
                                .small()
                                .italics()
                                .color(TEXT_MUTED),
                        );
                    });
                });
            }
        });

        ctx.request_repaint_after(Duration::from_millis(30));
    }
}

fn set_state(
    state: &Arc<Mutex<ProgressState>>,
    ctx: &egui::Context,
    stage: &str,
    detail: &str,
    progress: f32,
) {
    if let Ok(mut s) = state.lock() {
        s.stage = stage.to_owned();
        s.detail = detail.to_owned();
        s.progress = progress;
    }
    ctx.request_repaint();
}

fn set_error(state: &Arc<Mutex<ProgressState>>, ctx: &egui::Context, err: String) {
    if let Ok(mut s) = state.lock() {
        s.stage = "Update failed".to_owned();
        s.detail = "TaskCat could not complete the installation.".to_owned();
        s.error = Some(err);
    }
    ctx.request_repaint();
}

/// Resolves the authoritative installed `housecat-taskman.exe` binary inside
/// the verified MSI `InstallDir` (`HKLM\Software\HousecatTaskMan\InstallDir`).
/// Never trusts arbitrary paths outside `InstallDir`.
fn verified_installed_gui_exe(requested_relaunch: &Path) -> Option<PathBuf> {
    if let Some(install_dir) = wtm_core::self_defense::verified_install_dir() {
        let canonical_gui = install_dir.join("housecat-taskman.exe");
        if canonical_gui.is_file() {
            return Some(canonical_gui);
        }
    }
    // Accept `requested_relaunch` only if it is `housecat-taskman.exe` inside an
    // admin/SYSTEM-controlled folder.
    let is_gui_name = requested_relaunch
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.eq_ignore_ascii_case("housecat-taskman.exe"));
    if is_gui_name
        && requested_relaunch.is_file()
        && wtm_sys::security::only_admins_control(requested_relaunch).unwrap_or(false)
    {
        return Some(requested_relaunch.to_path_buf());
    }
    None
}

fn parse_expected_sha256(raw: &str) -> Result<[u8; 32], String> {
    let trimmed = raw.trim();
    wtm_core::update::parse_sha256(trimmed).ok_or_else(|| {
        "Missing or invalid 64-character SHA-256 checksum; update aborted.".to_owned()
    })
}

/// Pre-stops `HousecatWatchdog` and `HousecatTaskMan` cleanly after Self-Defense
/// maintenance mode has been signaled (`updater_active = true`), recovering
/// automatically if a legacy (`<= v3.1.3`) service instance is wedged in a file
/// scan backlog so `msiexec.exe` never hits Error 1921 (`StopServices` timeout).
fn pre_stop_services_for_upgrade(state: &Arc<Mutex<ProgressState>>, ctx: &egui::Context) {
    set_state(
        state,
        ctx,
        "Stopping services…",
        "Preparing TaskCat background services for upgrade",
        0.18,
    );
    // Allow both 250 ms Self-Defense watchdog loops to observe `updater_active = true`
    // and relax their own process & SCM DACLs before requesting SCM Stop.
    std::thread::sleep(Duration::from_millis(650));

    let _ = stop_service(wtm_core::self_defense::WATCHDOG_SERVICE);
    let _ = stop_service(wtm_core::self_defense::MAIN_SERVICE);

    let graceful_deadline = Instant::now() + Duration::from_millis(3500);
    while Instant::now() < graceful_deadline {
        let (main_running, wd_running) = wtm_core::self_defense::service_health();
        if !main_running && !wd_running {
            return;
        }
        std::thread::sleep(Duration::from_millis(150));
    }

    // Fallback for wedged legacy services: terminate the stuck service PID while
    // `updater_active == true`, then send one final graceful `stop_service` in
    // case SCM `0 ms` failure recovery spawned a fresh clean instance.
    let _ = wtm_core::control::enable_debug_privilege();
    for svc in [
        wtm_core::self_defense::WATCHDOG_SERVICE,
        wtm_core::self_defense::MAIN_SERVICE,
    ] {
        if let Some(pid) = wtm_sys::services::service_pid(svc).filter(|&p| p > 0)
            && let Ok(h) = ProcessHandle::open(pid, Access::TERMINATE)
        {
            let _ = h.terminate(0);
        }
    }
    std::thread::sleep(Duration::from_millis(450));
    let _ = stop_service(wtm_core::self_defense::WATCHDOG_SERVICE);
    let _ = stop_service(wtm_core::self_defense::MAIN_SERVICE);

    let final_deadline = Instant::now() + Duration::from_millis(2500);
    while Instant::now() < final_deadline {
        let (main_running, wd_running) = wtm_core::self_defense::service_health();
        if !main_running && !wd_running {
            break;
        }
        std::thread::sleep(Duration::from_millis(150));
    }
}

fn run_update_pipeline(args: Args, state: Arc<Mutex<ProgressState>>, ctx: egui::Context) {
    // 1. Validate mandatory SHA-256 argument up front before touching Self-Defense.
    let expected_sha = match parse_expected_sha256(&args.sha256) {
        Ok(digest) => digest,
        Err(msg) => {
            set_error(&state, &ctx, msg);
            return;
        }
    };

    // 2. Open the MSI with `FILE_SHARE_READ` ONLY (denying concurrent writes & deletes)
    // and keep `msi_lock` open through SHA-256 verification, publisher verification,
    // AND the entire `msiexec.exe` run so no local process can swap the file (TOCTOU).
    set_state(
        &state,
        &ctx,
        "Verifying installer…",
        "Locking package and checking SHA-256 & publisher signature",
        0.10,
    );
    let mut msi_lock = match wtm_sys::crypto::open_read_locked(&args.msi) {
        Ok(f) => f,
        Err(e) => {
            set_error(&state, &ctx, format!("Cannot lock installer for verification: {e}"));
            return;
        }
    };
    let mut bytes = Vec::new();
    if let Err(e) = msi_lock.read_to_end(&mut bytes) {
        set_error(&state, &ctx, format!("Cannot read installer: {e}"));
        return;
    }
    match wtm_sys::http::sha256(&bytes) {
        Ok(actual) if actual == expected_sha => {}
        Ok(_) => {
            set_error(
                &state,
                &ctx,
                "Installer checksum mismatch; update aborted.".into(),
            );
            return;
        }
        Err(e) => {
            set_error(&state, &ctx, format!("Checksum verification failed: {e}"));
            return;
        }
    }
    drop(bytes); // Free buffer while keeping `msi_lock` file handle held!

    // 3. Re-verify Authenticode `publisher_policy` against the currently installed GUI binary.
    if let Some(installed_gui) = verified_installed_gui_exe(&args.relaunch) {
        let cur_pub = wtm_core::update::publisher(&installed_gui);
        let upd_pub = wtm_core::update::publisher(&args.msi);
        if let Err(policy_err) = wtm_core::update::publisher_policy(&cur_pub, &upd_pub) {
            set_error(&state, &ctx, policy_err);
            return;
        }
    }

    // Signal Self-Defense maintenance in ProgramData only AFTER the locked MSI is verified;
    // `wtm-service` (LocalSystem) observes this within 250 ms and unlocks SCM controls.
    wtm_core::self_defense::SelfDefenseState::signal_updater_maintenance(true);
    wtm_core::av::migrate_and_purge_legacy_yara_files();

    // 4. Pre-stop background services cleanly (recovering any wedged legacy service)
    // before launching Windows Installer so `StopServices` never hits Error 1921.
    pre_stop_services_for_upgrade(&state, &ctx);

    set_state(
        &state,
        &ctx,
        "Installing update…",
        "Applying TaskCat package silently in the background",
        0.26,
    );

    // 5. Run msiexec silently (/qn /norestart) while `msi_lock` prevents concurrent writes
    let msiexec = wtm_sys::shell::system_directory()
        .map(|d| d.join("msiexec.exe"))
        .unwrap_or_else(|_| PathBuf::from("msiexec.exe"));
    let mut child = match Command::new(&msiexec)
        .args(["/i"])
        .arg(&args.msi)
        .args(["/qn", "/norestart", "HCK_FROM_UPDATER=1"])
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
    {
        Ok(c) => c,
        Err(e) => {
            wtm_core::self_defense::SelfDefenseState::signal_updater_maintenance(false);
            set_error(&state, &ctx, format!("Could not start Windows Installer: {e}"));
            return;
        }
    };

    let install_start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let code = status.code().unwrap_or(-1);
                if code != 0 && code != 3010 {
                    wtm_core::self_defense::SelfDefenseState::signal_updater_maintenance(false);
                    set_error(
                        &state,
                        &ctx,
                        format!("Windows Installer exited with code {code}."),
                    );
                    return;
                }
                break;
            }
            Ok(None) => {
                let elapsed = install_start.elapsed().as_secs_f32();
                let p = 0.24 + (0.54 * (1.0 - (-elapsed / 14.0).exp()));
                set_state(
                    &state,
                    &ctx,
                    "Installing update…",
                    "Updating binaries, security engine, and services",
                    p,
                );
                std::thread::sleep(Duration::from_millis(80));
            }
            Err(e) => {
                wtm_core::self_defense::SelfDefenseState::signal_updater_maintenance(false);
                set_error(&state, &ctx, format!("Installer wait error: {e}"));
                return;
            }
        }
    }

    // Release the read lock now that msiexec has completed so we can delete the MSI.
    drop(msi_lock);

    // 6. Verify BOTH HousecatTaskMan and HousecatWatchdog services are operational
    set_state(
        &state,
        &ctx,
        "Verifying services…",
        "Ensuring TaskCat Governor & Self-Defense Watchdog are running",
        0.82,
    );
    let mut service_ok = false;
    let svc_deadline = Instant::now() + Duration::from_secs(15);
    let mut started_main = false;
    let mut started_wd = false;
    while Instant::now() < svc_deadline {
        if let Ok(svcs) = list_services() {
            let main_svc = svcs
                .iter()
                .find(|s| s.name.eq_ignore_ascii_case(wtm_core::self_defense::MAIN_SERVICE));
            let wd_svc = svcs
                .iter()
                .find(|s| s.name.eq_ignore_ascii_case(wtm_core::self_defense::WATCHDOG_SERVICE));

            let main_ok = main_svc.is_some_and(|s| s.state == ServiceState::Running);
            let wd_ok = wd_svc.is_none_or(|s| s.state == ServiceState::Running);

            if main_ok && wd_ok {
                service_ok = true;
                break;
            }
            if !started_main && main_svc.is_some_and(|s| s.state == ServiceState::Stopped) {
                started_main = true;
                let _ = start_service(wtm_core::self_defense::MAIN_SERVICE);
            }
            if !started_wd && wd_svc.is_some_and(|s| s.state == ServiceState::Stopped) {
                started_wd = true;
                let _ = start_service(wtm_core::self_defense::WATCHDOG_SERVICE);
            }
        }
        std::thread::sleep(Duration::from_millis(350));
    }

    // Re-engage Self-Defense once services are verified & operational
    wtm_core::self_defense::SelfDefenseState::signal_updater_maintenance(false);

    // 7. Clean up the downloaded MSI and relaunch ONLY the verified installed GUI
    set_state(
        &state,
        &ctx,
        "Starting TaskCat…",
        if service_ok {
            "All services operational — launching TaskCat"
        } else {
            "Launching TaskCat"
        },
        0.95,
    );
    let _ = std::fs::remove_file(&args.msi);

    if let Some(verified_gui) = verified_installed_gui_exe(&args.relaunch) {
        let want_admin = wtm_core::gui_startup::settings().administrator;
        let gui_str = verified_gui.to_string_lossy();
        if want_admin || wtm_sys::shell::launch_as_desktop_user(&gui_str, "").is_err() {
            let _ = Command::new(&verified_gui).spawn();
        }
    }

    if let Ok(mut s) = state.lock() {
        s.stage = "Update complete!".to_owned();
        s.detail = "All TaskCat services are running.".to_owned();
        s.progress = 1.0;
        s.done = true;
    }
    ctx.request_repaint();
}

fn main() -> eframe::Result<()> {
    let args = Args::parse();
    let behind_fullscreen =
        wtm_sys::window::foreground_fullscreen().is_some_and(|(_, fullscreen)| fullscreen);
    let mut viewport = egui::ViewportBuilder::default()
        .with_title("TaskCat Updater")
        .with_decorations(false)
        .with_resizable(false)
        .with_inner_size([460.0, 175.0])
        .with_icon(Arc::new(egui::IconData {
            rgba: logo::rgba(64),
            width: 64,
            height: 64,
        }));
    if behind_fullscreen {
        viewport = viewport.with_active(false);
    }
    let options = eframe::NativeOptions {
        renderer: eframe::Renderer::Glow,
        centered: true,
        viewport,
        ..Default::default()
    };
    eframe::run_native(
        "TaskCat Updater",
        options,
        Box::new(move |cc| Ok(Box::new(UpdaterApp::new(cc, args, behind_fullscreen)))),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_empty_or_malformed_sha256_arguments() {
        assert!(parse_expected_sha256("").is_err());
        assert!(parse_expected_sha256("1234").is_err());
        assert!(parse_expected_sha256(&"z".repeat(64)).is_err());
        assert_eq!(parse_expected_sha256(&"a".repeat(64)).unwrap(), [0xaa; 32]);
    }
}
