//! Performance → Focus Modes: automated workload detection (`Game`,
//! `Productivity`, `Media`, `General`), foreground window prioritization,
//! background task calming, and safe non-essential Windows service pausing.

use eframe::egui::{self, Color32, Pos2, Rect, RichText, Stroke, Ui};
use wtm_policy::{
    FocusMode, FocusPolicyConfig, MANUAL_OVERRIDE_SECS, classify_foreground,
    collect_non_game_descendant_keys, is_detectable_game,
};

use crate::backend::{Data, Mode, UiCommand};
use crate::processes::Intent;
use crate::theme::{ACCENT, CPU, GOOD, GPU, NET_RX, WARN};

#[derive(Debug, Default)]
pub struct FocusView {
    /// Local optimistic config while waiting for the next `Status` tick (or in offline tests).
    local_override: Option<(u64, FocusPolicyConfig)>,
}

fn mode_color(mode: FocusMode) -> Color32 {
    match mode {
        FocusMode::Game => ACCENT,
        FocusMode::Productivity => CPU,
        FocusMode::Media => NET_RX,
        FocusMode::General => GOOD,
    }
}

/// Custom vector icon painted with `egui::Painter` for each Focus Mode.
fn paint_mode_icon(ui: &mut Ui, mode: FocusMode, color: Color32, size: f32) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(size, size), egui::Sense::hover());
    let p = ui.painter();
    let c = rect.center();
    let r = size * 0.5;

    p.rect_filled(rect, size * 0.24, color.gamma_multiply(0.16));
    p.rect_stroke(
        rect,
        size * 0.24,
        Stroke::new(1.0, color.gamma_multiply(0.45)),
        egui::StrokeKind::Inside,
    );

    let fg = crate::theme::text_color(ui, color);
    let stroke = Stroke::new((size * 0.055).clamp(1.4, 2.4), fg);

    match mode {
        FocusMode::Game => {
            // Gamepad body + D-pad + action dots
            let body = Rect::from_center_size(
                Pos2::new(c.x, c.y + r * 0.04),
                egui::vec2(size * 0.58, size * 0.34),
            );
            p.rect_stroke(body, size * 0.12, stroke, egui::StrokeKind::Middle);
            // Left & right grips
            p.line_segment(
                [
                    Pos2::new(body.left() + size * 0.05, body.bottom() - size * 0.03),
                    Pos2::new(body.left() - size * 0.03, body.bottom() + size * 0.11),
                ],
                stroke,
            );
            p.line_segment(
                [
                    Pos2::new(body.right() - size * 0.05, body.bottom() - size * 0.03),
                    Pos2::new(body.right() + size * 0.03, body.bottom() + size * 0.11),
                ],
                stroke,
            );
            // D-pad cross on left
            let dx = body.left() + size * 0.15;
            let dy = body.center().y;
            let arm = size * 0.065;
            p.line_segment([Pos2::new(dx - arm, dy), Pos2::new(dx + arm, dy)], stroke);
            p.line_segment([Pos2::new(dx, dy - arm), Pos2::new(dx, dy + arm)], stroke);
            // Action buttons on right
            let bx = body.right() - size * 0.15;
            let dot = (size * 0.032).max(1.3);
            p.circle_filled(Pos2::new(bx + dot * 1.6, dy - dot * 1.1), dot, fg);
            p.circle_filled(Pos2::new(bx - dot * 1.2, dy + dot * 1.1), dot, fg);
        }
        FocusMode::Productivity => {
            // Document / IDE workspace window with header + structured rows
            let win = Rect::from_center_size(c, egui::vec2(size * 0.54, size * 0.46));
            p.rect_stroke(win, size * 0.07, stroke, egui::StrokeKind::Middle);
            let header_y = win.top() + win.height() * 0.28;
            p.line_segment(
                [Pos2::new(win.left(), header_y), Pos2::new(win.right(), header_y)],
                Stroke::new(stroke.width * 0.85, fg),
            );
            for (idx, frac) in [0.75_f32, 0.55, 0.68].into_iter().enumerate() {
                let y = header_y + win.height() * (0.19 + idx as f32 * 0.19);
                let x0 = win.left() + win.width() * 0.14;
                let x1 = x0 + win.width() * 0.72 * frac;
                p.line_segment([Pos2::new(x0, y), Pos2::new(x1, y)], stroke);
            }
        }
        FocusMode::Media => {
            // Widescreen cinema frame + centered play triangle
            let scr = Rect::from_center_size(c, egui::vec2(size * 0.58, size * 0.42));
            p.rect_stroke(scr, size * 0.08, stroke, egui::StrokeKind::Middle);
            let tri = vec![
                Pos2::new(c.x - size * 0.07, c.y - size * 0.10),
                Pos2::new(c.x - size * 0.07, c.y + size * 0.10),
                Pos2::new(c.x + size * 0.11, c.y),
            ];
            p.add(egui::Shape::convex_polygon(tri, fg, Stroke::NONE));
        }
        FocusMode::General => {
            // Clean desktop monitor + stand + calm pulse line
            let mon = Rect::from_center_size(
                Pos2::new(c.x, c.y - size * 0.04),
                egui::vec2(size * 0.54, size * 0.36),
            );
            p.rect_stroke(mon, size * 0.06, stroke, egui::StrokeKind::Middle);
            let base_y = mon.bottom() + size * 0.10;
            p.line_segment(
                [Pos2::new(c.x, mon.bottom()), Pos2::new(c.x, base_y)],
                stroke,
            );
            p.line_segment(
                [
                    Pos2::new(c.x - size * 0.14, base_y),
                    Pos2::new(c.x + size * 0.14, base_y),
                ],
                stroke,
            );
        }
    }
}

fn status_pill(ui: &mut Ui, label: &str, color: Color32) {
    egui::Frame::new()
        .fill(color.gamma_multiply(0.16))
        .stroke(Stroke::new(1.0, color.gamma_multiply(0.40)))
        .corner_radius(6.0)
        .inner_margin(egui::Margin::symmetric(8, 3))
        .show(ui, |ui| {
            ui.label(
                RichText::new(label)
                    .size(11.5)
                    .strong()
                    .color(crate::theme::text_color(ui, color)),
            );
        });
}

/// Renders the revamped `Performance` Focus Modes dashboard.
pub fn focus_tab(
    ui: &mut Ui,
    data: &Data,
    view: &mut FocusView,
    intents: &mut Vec<Intent>,
) -> Vec<UiCommand> {
    let mut commands = Vec::new();
    let admin_service = matches!(data.mode, Mode::Service { admin: true, .. });
    let connected_service = matches!(data.mode, Mode::Service { .. });

    // Resolve live FocusState from `wtm-service` (or preview locally when offline).
    let service_focus = data.status.as_ref().map(|s| &s.focus);
    if let Some(sf) = service_focus
        && let Some((rev, local_cfg)) = &view.local_override
        && (*rev != data.service_session || &sf.config == local_cfg)
    {
        view.local_override = None;
    }

    let mut cfg = view
        .local_override
        .as_ref()
        .map(|(_, c)| c.clone())
        .or_else(|| service_focus.map(|f| f.config.clone()))
        .unwrap_or_default();

    let now_unix = wtm_core::hardware::unix_ms() / 1000;
    let mut cfg_changed = false;

    // Auto-expire manual mode locally after 1 hour when previewing without the service.
    if !connected_service
        && cfg.enabled
        && !cfg.auto_detect
        && cfg.manual_until_unix.is_some_and(|until| now_unix >= until)
    {
        cfg.auto_detect = true;
        cfg.manual_until_unix = None;
        cfg_changed = true;
    }

    let local_open_game = data.snapshot.as_ref().and_then(|snap| {
        let non_game_children = collect_non_game_descendant_keys(&snap.processes);
        snap.processes
            .iter()
            .filter(|p| {
                p.session_id != 0
                    && p.pid > 4
                    && !non_game_children.contains(&(p.pid, p.create_time))
            })
            .find(|p| {
                let path = data
                    .image_paths
                    .get(&(p.pid, p.create_time))
                    .map(String::as_str);
                is_detectable_game(&p.name, path)
            })
            .map(|p| p.name.clone())
    });

    let local_fg_proc = data.foreground_pid.and_then(|pid| {
        data.snapshot
            .as_ref()?
            .processes
            .iter()
            .find(|p| p.pid == pid)
    });
    let local_fg_name = local_fg_proc.map(|p| p.name.clone());
    let local_fg_path = local_fg_proc.and_then(|p| {
        data.image_paths
            .get(&(p.pid, p.create_time))
            .map(String::as_str)
    });

    let detected_mode = service_focus
        .map(|f| f.detected_mode)
        .or_else(|| local_open_game.as_ref().map(|_| FocusMode::Game))
        .or_else(|| {
            local_fg_name
                .as_deref()
                .map(|n| classify_foreground(n, local_fg_path, false))
        })
        .unwrap_or(FocusMode::General);

    let active_mode = if !cfg.enabled {
        FocusMode::General
    } else if !cfg.auto_detect {
        cfg.manual_mode
    } else if let Some(sf) = service_focus {
        sf.active_mode
    } else {
        detected_mode
    };

    let trigger_app = service_focus
        .and_then(|f| f.trigger_app.clone())
        .or(local_open_game)
        .or_else(|| data.status.as_ref().and_then(|s| s.foreground.clone()))
        .or(local_fg_name);

    let hero_col = if cfg.enabled {
        mode_color(active_mode)
    } else {
        WARN
    };

    // Privilege / service banner when not connected with admin rights
    if !connected_service {
        egui::Frame::new()
            .fill(WARN.gamma_multiply(0.12))
            .stroke(Stroke::new(1.0, WARN.gamma_multiply(0.42)))
            .corner_radius(8.0)
            .inner_margin(egui::Margin::symmetric(14, 10))
            .show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.colored_label(
                        crate::theme::text_color(ui, WARN),
                        "TaskCat background service is not running — Focus Modes are shown in preview mode.",
                    );
                    if !data.elevated && ui.small_button("Restart as administrator").clicked() {
                        commands.push(UiCommand::RestartElevated);
                    }
                });
            });
        ui.add_space(8.0);
    } else if !admin_service {
        egui::Frame::new()
            .fill(WARN.gamma_multiply(0.10))
            .stroke(Stroke::new(1.0, WARN.gamma_multiply(0.35)))
            .corner_radius(8.0)
            .inner_margin(egui::Margin::symmetric(14, 8))
            .show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.colored_label(
                        crate::theme::text_color(ui, WARN),
                        "Run TaskCat as administrator to change Focus Mode settings.",
                    );
                    if ui.small_button("Restart as administrator").clicked() {
                        commands.push(UiCommand::RestartElevated);
                    }
                });
            });
        ui.add_space(8.0);
    }

    let can_edit = admin_service || !connected_service;
    let manual_mins_left = (!cfg.auto_detect)
        .then(|| {
            cfg.manual_until_unix
                .map(|until| until.saturating_sub(now_unix).div_ceil(60).max(1))
                .unwrap_or(60)
        });

    // 1. Active Focus Hero Card
    egui::Frame::group(ui.style())
        .fill(if cfg.enabled {
            hero_col.gamma_multiply(if ui.visuals().dark_mode { 0.13 } else { 0.09 })
        } else {
            crate::theme::card_fill(ui)
        })
        .stroke(Stroke::new(
            1.4,
            if cfg.enabled {
                hero_col.gamma_multiply(0.55)
            } else {
                WARN.gamma_multiply(0.45)
            },
        ))
        .corner_radius(12.0)
        .inner_margin(egui::Margin::same(18))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal_top(|ui| {
                paint_mode_icon(ui, active_mode, hero_col, 56.0);
                ui.add_space(12.0);
                ui.vertical(|ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(
                            RichText::new(if cfg.enabled {
                                format!("{} Focus", active_mode.label())
                            } else {
                                "Performance Auto-Profiles Disabled".to_owned()
                            })
                            .size(22.0)
                            .strong()
                            .color(if cfg.enabled {
                                crate::theme::text_color(ui, hero_col)
                            } else {
                                ui.visuals().strong_text_color()
                            }),
                        );
                        if !cfg.enabled {
                            status_pill(ui, "Disabled", WARN);
                        } else if cfg.auto_detect {
                            status_pill(ui, "Auto Mode", GOOD);
                        } else if let Some(mins) = manual_mins_left {
                            status_pill(ui, &format!("Manual · Auto in {mins}m"), ACCENT);
                        } else {
                            status_pill(ui, "Manual Mode", ACCENT);
                        }

                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if cfg.enabled {
                                if ui
                                    .add_enabled(
                                        can_edit,
                                        egui::Button::new("Disable Auto-Profiles"),
                                    )
                                    .on_hover_text(
                                        "Turn off all automatic Performance profile adjustments and restore normal Windows defaults.",
                                    )
                                    .clicked()
                                {
                                    cfg.enabled = false;
                                    cfg_changed = true;
                                }
                                if !cfg.auto_detect
                                    && ui
                                        .add_enabled(
                                            can_edit,
                                            egui::Button::new(
                                                RichText::new("Turn Auto Mode On")
                                                    .strong()
                                                    .color(crate::theme::text_color(ui, GOOD)),
                                            ),
                                        )
                                        .on_hover_text(
                                            "Switch back to automatic workload detection immediately instead of waiting for the 1-hour timer.",
                                        )
                                        .clicked()
                                {
                                    cfg.auto_detect = true;
                                    cfg.manual_until_unix = None;
                                    cfg_changed = true;
                                }
                            } else if ui
                                .add_enabled(
                                    can_edit,
                                    egui::Button::new(
                                        RichText::new("Enable Auto-Profiles").strong(),
                                    ),
                                )
                                .clicked()
                            {
                                cfg.enabled = true;
                                cfg.auto_detect = true;
                                cfg.manual_until_unix = None;
                                cfg_changed = true;
                            }
                        });
                    });

                    ui.label(
                        RichText::new(if cfg.enabled {
                            active_mode.tagline()
                        } else {
                            "Turn on Auto-Profiles to automatically prioritize games, work apps, and full-screen media."
                        })
                        .size(13.5),
                    );
                    ui.add_space(6.0);

                    if cfg.enabled {
                        ui.horizontal_wrapped(|ui| {
                            if let Some(app) = &trigger_app {
                                let label = if active_mode == FocusMode::Game {
                                    format!("Running game: {app}")
                                } else {
                                    format!("Active window: {app}")
                                };
                                status_pill(ui, &label, hero_col);
                            }
                            if let Some(sf) = service_focus {
                                if sf.foreground_boosted {
                                    status_pill(ui, "Foreground Priority: Boosted", GOOD);
                                }
                                if sf.calmed_processes > 0 {
                                    status_pill(
                                        ui,
                                        &format!("Background calmed: {}", sf.calmed_processes),
                                        ACCENT,
                                    );
                                }
                                if !sf.paused_services.is_empty() {
                                    status_pill(
                                        ui,
                                        &format!("Paused services: {}", sf.paused_services.len()),
                                        CPU,
                                    );
                                }
                                if sf.high_perf_plan_active {
                                    status_pill(ui, "Power: High Performance", GPU);
                                } else if sf.keep_display_awake {
                                    status_pill(ui, "Screen Awake: Active", NET_RX);
                                }
                            }
                            if cfg.calm_background_apps {
                                status_pill(ui, "Screen Recorders Protected", GOOD);
                            }
                        });
                    }
                });
            });
        });

    ui.add_space(12.0);

    // 2. 4 Interactive Focus Mode Cards (4 columns on wide windows, 2x2 on narrower windows)
    let width = ui.available_width();
    let cols_per_row = if width >= 1040.0 {
        4
    } else if width >= 540.0 {
        2
    } else {
        1
    };

    for row_modes in FocusMode::ALL.chunks(cols_per_row) {
        ui.columns(row_modes.len(), |cols| {
            for (col_ui, &mode) in cols.iter_mut().zip(row_modes) {
                let is_active = cfg.enabled && active_mode == mode;
                let is_pinned = cfg.enabled && !cfg.auto_detect && cfg.manual_mode == mode;
                let mcol = mode_color(mode);
                let fill = if is_active {
                    mcol.gamma_multiply(if col_ui.visuals().dark_mode { 0.14 } else { 0.10 })
                } else {
                    crate::theme::card_fill(col_ui)
                };
                let border = if is_active {
                    Stroke::new(1.6, mcol)
                } else {
                    Stroke::new(
                        1.0,
                        col_ui
                            .visuals()
                            .widgets
                            .noninteractive
                            .bg_stroke
                            .color
                            .gamma_multiply(0.85),
                    )
                };

                let frame = egui::Frame::new()
                    .fill(fill)
                    .stroke(border)
                    .corner_radius(10.0)
                    .inner_margin(egui::Margin::same(14))
                    .show(col_ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.set_min_height(132.0);
                        ui.horizontal(|ui| {
                            paint_mode_icon(ui, mode, mcol, 38.0);
                            ui.add_space(6.0);
                            ui.vertical(|ui| {
                                ui.horizontal_wrapped(|ui| {
                                    ui.label(
                                        RichText::new(mode.label())
                                            .size(16.0)
                                            .strong()
                                            .color(if is_active {
                                                crate::theme::text_color(ui, mcol)
                                            } else {
                                                ui.visuals().strong_text_color()
                                            }),
                                    );
                                    if is_pinned {
                                        status_pill(ui, "Manual (1h)", mcol);
                                    } else if is_active {
                                        status_pill(ui, "Active", GOOD);
                                    }
                                });
                            });
                        });
                        ui.add_space(6.0);
                        ui.add(
                            egui::Label::new(
                                RichText::new(mode.description()).size(12.2).weak(),
                            )
                            .wrap(),
                        );
                    });
                let card_rect = frame.response.rect;
                let card_id = col_ui.scope_id().with(("focus_mode_card", mode as u8));
                let card_resp = col_ui.interact(
                    card_rect,
                    card_id,
                    if can_edit {
                        egui::Sense::click()
                    } else {
                        egui::Sense::hover()
                    },
                );
                let a11y_label = format!("Switch to {} mode", mode.label());
                card_resp.widget_info(|| {
                    egui::WidgetInfo::selected(
                        egui::Role::Button,
                        can_edit,
                        is_pinned || is_active,
                        &a11y_label,
                    )
                });
                if can_edit && card_resp.hovered() {
                    col_ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                    col_ui.painter().rect_stroke(
                        card_rect,
                        10.0,
                        Stroke::new(1.8, mcol.gamma_multiply(0.90)),
                        egui::StrokeKind::Inside,
                    );
                }
                crate::theme::paint_specular_top_edge(col_ui, card_rect, 10.0);
                if can_edit
                    && card_resp
                        .on_hover_text(format!(
                            "Click to switch to {} Focus (automatically returns to Auto mode after 1 hour)",
                            mode.label()
                        ))
                        .clicked()
                {
                    cfg.enabled = true;
                    cfg.auto_detect = false;
                    cfg.manual_mode = mode;
                    cfg.manual_until_unix = Some(now_unix + MANUAL_OVERRIDE_SECS);
                    cfg_changed = true;
                }
            }
        });
        ui.add_space(8.0);
    }

    ui.add_space(4.0);

    // 3. Automatic Focus Behavior Toggles
    ui.add_enabled_ui(can_edit, |ui| {
        crate::theme::modern_section_card(
            ui,
            "Automatic Focus Controls",
            Some((
                if !cfg.enabled {
                    "Disabled"
                } else if cfg.auto_detect {
                    "Auto-Detect"
                } else {
                    "Pinned Mode"
                },
                if !cfg.enabled {
                    WARN
                } else if cfg.auto_detect {
                    GOOD
                } else {
                    ACCENT
                },
            )),
            |ui| {
                cfg_changed |= crate::theme::ios_toggle_row(
                    ui,
                    "Enable Performance Auto-Profiles",
                    "Enabled by default. Turn off to completely disable automatic Focus Mode priority, background calming, power, and service adjustments.",
                    GOOD,
                    None,
                    &mut cfg.enabled,
                );
                ui.add_enabled_ui(cfg.enabled, |ui| {
                    if crate::theme::ios_toggle_row(
                        ui,
                        "Automatic Workload Detection",
                        "Automatically switches between Game, Productivity, Media, and General (and keeps Game Focus on while any game is open).",
                        GOOD,
                        None,
                        &mut cfg.auto_detect,
                    ) {
                        cfg.manual_until_unix = if cfg.auto_detect {
                            None
                        } else {
                            Some(now_unix + MANUAL_OVERRIDE_SECS)
                        };
                        cfg_changed = true;
                    }
                    cfg_changed |= crate::theme::ios_toggle_row(
                        ui,
                        "Prioritize Foreground Window",
                        "Gives extra CPU scheduling priority to your active game, Office app, IDE, or media player.",
                        ACCENT,
                        None,
                        &mut cfg.boost_foreground,
                    );
                    cfg_changed |= crate::theme::ios_toggle_row(
                        ui,
                        "Calm Background Tasks (Spares Screen Recorders)",
                        "Lowers priority and enables Efficiency Mode on busy background tasks while never touching Medal.TV, OBS Studio, Discord, or streaming tools.",
                        ACCENT,
                        None,
                        &mut cfg.calm_background_apps,
                    );
                    cfg_changed |= crate::theme::ios_toggle_row(
                        ui,
                        "Pause Non-Essential Windows Services",
                        "Temporarily pauses indexing, telemetry, and background maintenance services during focused work or play, restoring them automatically.",
                        CPU,
                        None,
                        &mut cfg.pause_nonessential_services,
                    );
                    cfg_changed |= crate::theme::ios_toggle_row(
                        ui,
                        "Smart Power & Screen Awake",
                        "Engages High Performance power for games and keeps your screen awake during full-screen video and presentations.",
                        GPU,
                        None,
                        &mut cfg.high_perf_power_plan,
                    );
                });
            },
        );
    });

    ui.add_space(10.0);

    // 4. Live Interventions Summary (Paused Services & Managed Background Tasks)
    let paused_services = service_focus
        .map(|f| f.paused_services.as_slice())
        .unwrap_or(&[]);
    let managed = data
        .status
        .as_ref()
        .map(|s| s.managed.as_slice())
        .unwrap_or(&[]);

    if width >= 900.0 {
        ui.columns(2, |cols| {
            render_paused_services_card(&mut cols[0], paused_services, active_mode, &cfg);
            render_managed_tasks_card(&mut cols[1], managed, intents);
        });
    } else {
        render_paused_services_card(ui, paused_services, active_mode, &cfg);
        ui.add_space(8.0);
        render_managed_tasks_card(ui, managed, intents);
    }

    if cfg_changed {
        view.local_override = Some((data.service_session, cfg.clone()));
        if connected_service {
            commands.push(UiCommand::SetFocusConfig(cfg));
        }
    }

    commands
}

fn render_paused_services_card(
    ui: &mut Ui,
    paused_services: &[String],
    active_mode: FocusMode,
    cfg: &FocusPolicyConfig,
) {
    crate::theme::card(ui, "Paused Non-Essential Services", |ui| {
        if paused_services.is_empty() {
            if !cfg.pause_nonessential_services {
                ui.weak("Automatic service pausing is turned off.");
            } else if active_mode == FocusMode::General {
                ui.weak(
                    "All Windows services are running normally in General focus.",
                );
            } else {
                ui.weak(
                    "No non-essential background services needed pausing right now.",
                );
            }
        } else {
            ui.weak("These background services are temporarily paused and will resume automatically:");
            ui.add_space(4.0);
            for svc in paused_services {
                ui.horizontal(|ui| {
                    status_pill(ui, "Paused", CPU);
                    ui.label(svc);
                });
            }
        }
    });
}

fn render_managed_tasks_card(
    ui: &mut Ui,
    managed: &[wtm_ipc::Managed],
    intents: &mut Vec<Intent>,
) {
    crate::theme::card(ui, "Active Priority & Background Adjustments", |ui| {
        if managed.is_empty() {
            ui.weak("No background tasks needed calming right now — your PC is running smoothly.");
        } else {
            for m in managed.iter().take(12) {
                ui.horizontal_wrapped(|ui| {
                    let is_boost = m.summary.contains("AboveNormal");
                    status_pill(
                        ui,
                        if is_boost { "Boosted" } else { "Calmed" },
                        if is_boost { GOOD } else { ACCENT },
                    );
                    if ui
                        .link(format!("{} (PID {})", m.target.name, m.target.pid))
                        .on_hover_text("Show in Processes")
                        .clicked()
                    {
                        intents.push(Intent::Reveal(m.target.clone()));
                    }
                    ui.weak(&m.summary);
                });
            }
        }
    });
}
