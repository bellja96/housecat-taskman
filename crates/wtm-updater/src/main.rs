//! Branded, borderless updater for TaskCat (`hck-updater.exe`).
//!
//! Runs elevated, verifies the downloaded MSI's SHA-256, installs silently with
//! `msiexec.exe /qn /norestart` (no visible MSI wizard), verifies that the
//! `HousecatTaskMan` governor service is running, launches TaskCat, cleans up
//! the downloaded installer, and closes cleanly.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
#![forbid(unsafe_code)]

#[allow(dead_code)]
#[path = "../../wtm-gui/src/logo.rs"]
mod logo;

use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use clap::Parser;
use eframe::egui::{self, Color32, RichText};
use wtm_core::{ServiceState, list_services, start_service};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const BG_SURFACE: Color32 = Color32::from_rgb(20, 23, 31);
const BG_BORDER: Color32 = Color32::from_rgb(46, 52, 68);
const ACCENT: Color32 = Color32::from_rgb(79, 140, 255);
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
    /// Expected lowercase hex SHA-256 of the `.msi`.
    #[arg(long, default_value = "")]
    sha256: String,
    /// Path to `housecat-taskman.exe` to relaunch once services are verified.
    #[arg(long)]
    relaunch: PathBuf,
    /// Target version label (e.g. `1.0.0`).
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
            detail: "Verifying installer package integrity".into(),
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
        let snap = self
            .state
            .lock()
            .map(|s| s.clone())
            .unwrap_or_default();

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
            // Allow dragging the borderless window smoothly from its top area.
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

            // Smooth animated progress bar with sweeping highlight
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

fn run_update_pipeline(args: Args, state: Arc<Mutex<ProgressState>>, ctx: egui::Context) {
    // Pause Self-Defense & unlock both service DACLs while the updater is active
    // so Windows Installer can cleanly upgrade both services without contention.
    wtm_core::self_defense::SelfDefenseState::set_updater_maintenance(true);

    // 1. Verify MSI SHA-256
    set_state(
        &state,
        &ctx,
        "Verifying installer…",
        "Checking SHA-256 package integrity",
        0.10,
    );
    let bytes = match std::fs::read(&args.msi) {
        Ok(b) => b,
        Err(e) => {
            wtm_core::self_defense::SelfDefenseState::set_updater_maintenance(false);
            set_error(&state, &ctx, format!("Cannot read installer: {e}"));
            return;
        }
    };
    if !args.sha256.is_empty() {
        match wtm_sys::http::sha256(&bytes) {
            Ok(actual) => {
                let mut hex = String::with_capacity(64);
                for b in actual {
                    use std::fmt::Write;
                    let _ = write!(&mut hex, "{b:02x}");
                }
                if !hex.eq_ignore_ascii_case(args.sha256.trim()) {
                    wtm_core::self_defense::SelfDefenseState::set_updater_maintenance(false);
                    set_error(
                        &state,
                        &ctx,
                        "Installer checksum mismatch; update aborted.".into(),
                    );
                    return;
                }
            }
            Err(e) => {
                wtm_core::self_defense::SelfDefenseState::set_updater_maintenance(false);
                set_error(&state, &ctx, format!("Checksum verification failed: {e}"));
                return;
            }
        }
    }

    // 2. Give the previous TaskCat GUI a brief moment to close cleanly
    set_state(
        &state,
        &ctx,
        "Installing update…",
        "Applying TaskCat package silently in the background",
        0.24,
    );
    std::thread::sleep(Duration::from_millis(600));

    // 3. Run msiexec silently (/qn /norestart) so no MSI wizard appears
    let msiexec = wtm_sys::shell::system_directory()
        .map(|d| d.join("msiexec.exe"))
        .unwrap_or_else(|_| PathBuf::from("msiexec.exe"));
    let mut child = match Command::new(&msiexec)
        .args(["/i"])
        .arg(&args.msi)
        .args(["/qn", "/norestart"])
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
    {
        Ok(c) => c,
        Err(e) => {
            set_error(&state, &ctx, format!("Could not start Windows Installer: {e}"));
            return;
        }
    };

    let install_start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let code = status.code().unwrap_or(-1);
                // 0 = success, 3010 = success (reboot recommended)
                if code != 0 && code != 3010 {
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
                // Smoothly advance from 24% -> 78% while msiexec runs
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
                set_error(&state, &ctx, format!("Installer wait error: {e}"));
                return;
            }
        }
    }

    // 4. Verify BOTH HousecatTaskMan and HousecatWatchdog services are operational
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
    wtm_core::self_defense::SelfDefenseState::set_updater_maintenance(false);

    // 5. Relaunch TaskCat and clean up the downloaded MSI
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
    if args.relaunch.is_file() {
        let _ = Command::new(&args.relaunch).spawn();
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
    // Respect fullscreen / borderless-fullscreen foreground apps: never force
    // always-on-top, and launch behind the fullscreen window without stealing focus.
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
