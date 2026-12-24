//! Custom borderless titlebar, window glow border, quick navigation, and sidebar rail.

use super::*;

#[derive(Default)]
pub(super) struct QuickNavigation {
    pub(super) open: bool,
    pub(super) query: String,
    pub(super) selected: usize,
    pub(super) focus: bool,
}

impl QuickNavigation {
    pub(super) fn show(&mut self) {
        *self = Self {
            open: true,
            focus: true,
            ..Self::default()
        };
    }
}

pub(super) fn toolkit_section_matching(terms: &[&str]) -> Option<ToolkitSection> {
    if terms.is_empty() {
        return None;
    }
    [
        (ToolkitSection::Startup, "startup boot autostart"),
        (ToolkitSection::InstalledApps, "installed apps programs uninstall"),
        (ToolkitSection::Users, "users sessions accounts"),
        (ToolkitSection::Intel, "intel threat cve"),
    ]
    .into_iter()
    .find_map(|(section, words)| {
        terms
            .iter()
            .all(|t| words.split_whitespace().any(|w| w.starts_with(t)))
            .then_some(section)
    })
}

/// Navigation only: opening a page never executes its controls or discards edits.
pub(super) fn quick_navigation(ctx: &egui::Context, state: &mut UiState) {
    if !state.quick_navigation.open {
        return;
    }
    let nav = &mut state.quick_navigation;
    let mut destination = None;
    let width = (ctx.content_rect().width() - 48.0).clamp(160.0, 580.0);
    let modal = egui::Modal::new(egui::Id::unique("quick_navigation"))
        .frame(crate::theme::dialog_frame(ctx))
        .show(ctx, |ui| {
            ui.set_width(width);
            ui.spacing_mut().item_spacing = crate::theme::SECTION_SPACING;
            ui.horizontal(|ui| {
                ui.heading(crate::i18n::tr("Quick navigation"));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.weak("Ctrl+K");
                });
            });
            let down = ui.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::ArrowDown));
            let up = ui.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::ArrowUp));
            let enter = ui.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::Enter));
            let label = crate::i18n::tr("Find a page");
            let edit = ui.add(
                egui::TextEdit::singleline(&mut nav.query)
                    .char_limit(128)
                    .desired_width(ui.available_width())
                    .hint_text(label),
            );
            edit.widget_info(|| egui::WidgetInfo::labeled(egui::Role::TextInput, true, label));
            if nav.focus {
                edit.request_focus();
                nav.focus = false;
            }
            if edit.changed() {
                nav.selected = 0;
            }
            let query = nav.query.to_lowercase();
            let terms: Vec<_> = query.split_whitespace().collect();
            let matches: Vec<_> = NAV
                .iter()
                .filter(|(tab, _, key)| {
                    let text = format!("{} {} {}", tab.label(), tab.subtitle(), key).to_lowercase();
                    terms.iter().all(|term| text.contains(term))
                        || *tab == Tab::Toolkit
                            && (crate::toolkit_view::View::subtab_matching(&terms).is_some()
                                || toolkit_section_matching(&terms).is_some())
                })
                .collect();
            if matches.is_empty() {
                nav.selected = 0;
            } else {
                nav.selected = nav.selected.min(matches.len() - 1);
                if down {
                    nav.selected = (nav.selected + 1) % matches.len();
                }
                if up {
                    nav.selected = (nav.selected + matches.len() - 1) % matches.len();
                }
            }
            crate::theme::divider(ui);
            let height = (ctx.content_rect().height() * 0.46).clamp(80.0, 360.0);
            egui::ScrollArea::vertical()
                .id_salt("quick_navigation_results")
                .max_height(height)
                .show(ui, |ui| {
                    if matches.is_empty() {
                        ui.strong(crate::i18n::tr("No matching pages"));
                        ui.weak(crate::i18n::tr("Try a page name or a task description."));
                    }
                    for (index, (tab, _, _)) in matches.iter().enumerate() {
                        let selected = nav.selected == index;
                        let mut job = egui::text::LayoutJob::default();
                        job.append(
                            tab.label(),
                            0.0,
                            egui::TextFormat {
                                font_id: egui::FontId::proportional(15.0),
                                color: ui.visuals().strong_text_color(),
                                ..Default::default()
                            },
                        );
                        job.append(
                            &format!("\n{}", tab.subtitle()),
                            0.0,
                            egui::TextFormat {
                                font_id: egui::FontId::proportional(12.0),
                                color: ui.visuals().weak_text_color(),
                                ..Default::default()
                            },
                        );
                        let response = ui.add_sized(
                            [ui.available_width(), 58.0],
                            egui::Button::new("")
                                .left_text(job)
                                .selected(selected)
                                .frame(selected)
                                .wrap(),
                        );
                        response.widget_info(|| {
                            egui::WidgetInfo::selected(
                                egui::Role::Button,
                                true,
                                selected,
                                tab.label(),
                            )
                        });
                        if selected {
                            ui.painter().line_segment(
                                [response.rect.left_top(), response.rect.left_bottom()],
                                egui::Stroke::new(2.0, crate::theme::ACCENT),
                            );
                            if up || down || edit.changed() {
                                response.scroll_to_me(Some(egui::Align::Center));
                            }
                        }
                        if response.clicked() || selected && enter {
                            destination = Some(*tab);
                        }
                    }
                });
            crate::theme::divider(ui);
            ui.weak(crate::i18n::tr("↑ ↓ Choose · Enter Open · Esc Close"));
        });
    if let Some(tab) = destination {
        state.tab = tab;
        // "ram" opens the RAM Cleaner, not the Toolkit's last subtab.
        let query = state.quick_navigation.query.to_lowercase();
        let terms: Vec<_> = query.split_whitespace().collect();
        if tab == Tab::Toolkit && !terms.is_empty() {
            if let Some(section) = toolkit_section_matching(&terms) {
                state.toolkit_section = section;
            } else if let Some(subtab) = crate::toolkit_view::View::subtab_matching(&terms) {
                state.toolkit_section = ToolkitSection::Optimizer;
                state.toolkit.open_subtab(subtab);
            }
        }
    }
    if destination.is_some() || modal.should_close() {
        state.quick_navigation.open = false;
    }
}

/// Narrowest the process inspector can be made: its buttons and facts
/// still read at this width.
pub(super) const INSPECTOR_MIN: f32 = 300.0;
/// Widest the process inspector can be made.
pub(super) const INSPECTOR_MAX: f32 = 640.0;
/// Dragged narrower than this, the inspector closes when released.
pub(super) const INSPECTOR_CLOSE: f32 = INSPECTOR_MIN / 2.0;
/// Width the process table keeps beside the inspector: the name and the
/// first few resource columns.
pub(super) const PROCESS_TABLE_MIN: f32 = 420.0;
/// Width of the icon-only navigation rail.
pub(super) const NAV_RAIL: f32 = 56.0;

/// How a window `window` points wide is shared.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) struct WorkspaceBudget {
    /// The navigation shows only icons.
    pub(super) nav_collapsed: bool,
    /// The width range the process inspector can be resized within.
    pub(super) inspector: egui::Rangef,
}

/// The process table keeps [`PROCESS_TABLE_MIN`] first, then the inspector
/// [`INSPECTOR_MIN`], then the navigation its labels (`nav_labels` wide):
/// `nav_choice` is the user's choice of icons only, if any; `inspector`
/// whether the inspector is shown. The choice itself is left as it is.
pub(super) fn workspace_budget(
    window: f32,
    nav_choice: Option<bool>,
    inspector: bool,
    nav_labels: f32,
) -> WorkspaceBudget {
    let mut nav_collapsed = nav_choice.unwrap_or(window < NAV_AUTO_COLLAPSE);
    if inspector && !nav_collapsed && window - nav_labels - INSPECTOR_MIN < PROCESS_TABLE_MIN {
        nav_collapsed = true;
    }
    let nav = if nav_collapsed { NAV_RAIL } else { nav_labels };
    let widest = (window - nav - PROCESS_TABLE_MIN).clamp(INSPECTOR_MIN, INSPECTOR_MAX);
    WorkspaceBudget {
        nav_collapsed,
        inspector: egui::Rangef::new(INSPECTOR_MIN, widest),
    }
}

pub(super) fn nav_width(ctx: &egui::Context) -> f32 {
    ctx.fonts_mut(|fonts| {
        let brand = fonts
            .layout_no_wrap(
                "TaskCat".to_owned(),
                egui::FontId::proportional(18.0),
                Color32::WHITE,
            )
            .size()
            .x
            // 28 px logo + 24 px collapse toggle + frame margins and spacing.
            + 96.0;
        NAV.iter()
            .map(|(_, _, label)| {
                fonts
                    .layout_no_wrap(
                        crate::i18n::tr(label).to_owned(),
                        egui::FontId::proportional(14.0),
                        Color32::WHITE,
                    )
                    .size()
                    .x
                    // The row's label offset and gap, and the panel's margins.
                    + crate::navigation::LABEL_LEFT
                    + crate::navigation::LABEL_RIGHT_GAP
                    + 28.0
            })
            .fold(brand.max(256.0), f32::max)
            .min(310.0)
    })
}

impl Tab {
    pub(super) fn label(self) -> &'static str {
        crate::i18n::tr(NAV.iter().find(|n| n.0 == self).map_or("TaskCat", |n| n.2))
    }

    pub(super) fn subtitle(self) -> &'static str {
        match self {
            Self::Hardware => crate::i18n::tr("Device models, specifications and firmware details"),
            Self::InstalledApps => {
                crate::i18n::tr("Find registered desktop apps and open their uninstallers")
            }
            Self::Containers => {
                crate::i18n::tr("Docker containers, resource usage and recent logs")
            }
            Self::Overview => crate::i18n::tr("Your machine at a glance"),
            Self::Processes => crate::i18n::tr("Find what is busy. Keep what matters running."),
            Self::Performance => crate::i18n::tr("Live resource usage and recent trends"),
            Self::Disks => crate::i18n::tr("Free space, disk activity and what takes up the space"),
            Self::Sensors => crate::i18n::tr("Temperatures, fan speeds and thermal control"),
            Self::History => crate::i18n::tr("Understand resource usage over time"),
            Self::Governor => crate::i18n::tr("How automatic protection keeps your PC responsive"),
            Self::Limits => crate::i18n::tr("Give each app a predictable resource budget"),
            Self::Cores => crate::i18n::tr("Choose which cores apps run on"),
            Self::AppPower => {
                crate::i18n::tr("Switch the power plan and stay awake while an app runs")
            }
            Self::KillList => crate::i18n::tr("Choose which background tasks may be ended"),
            Self::Events => crate::i18n::tr("A record of decisions and actions"),
            Self::Startup => crate::i18n::tr("Choose what starts when you sign in"),
            Self::Services => crate::i18n::tr("Inspect and manage Windows services"),
            Self::Users => crate::i18n::tr("Sessions and the people using this machine"),
            Self::Network => crate::i18n::tr("Connections and the processes behind them"),
            Self::Ports => crate::i18n::tr("Find listeners, developer tools and available ports"),
            Self::Toolkit => crate::i18n::tr(
                "Scan risks, clean caches, apply reversible tweaks and repair Windows",
            ),
            Self::SecurityOverview => {
                "OS security posture, active AV & threat feeds, VirusTotal, and quiet alerts"
            }
            Self::PacketTrace => {
                "Live kernel ETW TCP/UDP & DNS flow tracing with abuse.ch threat intelligence"
            }
            Self::VirusScanner => {
                "Real-time file shield, proactive execution blocker, on-demand scanner, and Quarantine Vault"
            }
            Self::ThreatHeuristics => {
                "Execution-chain and process-tree behavioral analysis against LOLBAS & Sigma"
            }
            Self::SecurityUpdates => {
                "Housecat Security Engine signatures, YARA-X rules, and abuse.ch threat-intel updates"
            }
            Self::SecuritySettings => {
                "Self-Defense, active engines, quiet alerts, and optional VirusTotal integration"
            }
            Self::Settings => crate::i18n::tr("Make TaskCat work the way you do"),
            Self::About => crate::i18n::tr("Built for a responsive Windows PC"),
        }
    }
}

pub(super) fn nav_toggle(ui: &mut Ui, state: &mut UiState, collapsed: bool) {
    let (arrow, hint) = if collapsed {
        ("»", crate::i18n::tr("Show labels"))
    } else {
        ("«", crate::i18n::tr("Icons only"))
    };
    if ui
        .add_sized([24.0, 24.0], egui::Button::new(arrow).frame(false))
        .on_hover_text(hint)
        .clicked()
    {
        state.nav_collapsed = Some(!collapsed);
    }
}

/// Custom integrated Dark Gray & Orange titlebar with drag, double-click
/// maximize, live telemetry pills, quick jump, and native-style window controls.
pub(super) fn custom_titlebar(ui: &mut Ui, ctx: &egui::Context, data: &Data, state: &mut UiState) {
    let dark = ui.visuals().dark_mode;
    let bar_fill = if dark {
        egui::Color32::from_rgb(30, 30, 33)
    } else {
        egui::Color32::WHITE
    };
    let bar_border = if dark {
        egui::Color32::from_rgb(52, 52, 59)
    } else {
        egui::Color32::from_rgb(218, 222, 230)
    };
    let is_maximized = ctx.input(|i| i.viewport().maximized.unwrap_or(false));

    egui::Panel::top("custom_titlebar")
        .exact_size(38.0)
        .frame(
            egui::Frame::new()
                .fill(bar_fill)
                .inner_margin(egui::Margin {
                    left: 10,
                    right: 0,
                    top: 0,
                    bottom: 0,
                }),
        )
        .show(ui, |ui| {
            let bar_rect = ui.max_rect();
            // Bottom hairline divider
            ui.painter().line_segment(
                [bar_rect.left_bottom(), bar_rect.right_bottom()],
                egui::Stroke::new(1.0, bar_border),
            );

            // Titlebar drag & double-click maximize (excluding the right-side window buttons)
            let drag_rect = egui::Rect::from_min_max(
                bar_rect.min,
                egui::pos2((bar_rect.right() - 130.0).max(bar_rect.left()), bar_rect.bottom()),
            );
            let drag_resp = ui.interact(
                drag_rect,
                egui::Id::unique("custom_titlebar_drag"),
                egui::Sense::click_and_drag(),
            );
            if drag_resp.double_clicked() {
                ctx.send_viewport_cmd(egui::ViewportCommand::Maximized(!is_maximized));
            } else if drag_resp.drag_started_by(egui::PointerButton::Primary) {
                ctx.send_viewport_cmd(egui::ViewportCommand::StartDrag);
            }

            ui.horizontal_centered(|ui| {
                ui.spacing_mut().item_spacing.x = 6.0;

                // Left: TaskCat logo + title + version badge
                let logo_id = egui::Id::unique("titlebar-logo-texture");
                let logo = ui
                    .data(|d| d.get_temp::<egui::TextureHandle>(logo_id))
                    .unwrap_or_else(|| {
                        let texture = ui.ctx().load_texture(
                            "titlebar-logo",
                            egui::ColorImage::from_rgba_unmultiplied(
                                [32, 32],
                                &crate::logo::rgba(32),
                            ),
                            egui::TextureOptions::LINEAR,
                        );
                        ui.data_mut(|d| d.insert_temp(logo_id, texture.clone()));
                        texture
                    });
                ui.add(egui::Image::new(&logo).fit_to_exact_size(egui::vec2(20.0, 20.0)));
                ui.label(RichText::new("TaskCat").size(14.0).strong());
                egui::Frame::new()
                    .fill(crate::theme::ACCENT.gamma_multiply(0.18))
                    .corner_radius(4.0)
                    .inner_margin(egui::Margin::symmetric(6, 1))
                    .show(ui, |ui| {
                        ui.label(
                            RichText::new(concat!("v", env!("CARGO_PKG_VERSION")))
                                .size(11.0)
                                .strong()
                                .color(crate::theme::text_color(ui, crate::theme::ACCENT)),
                        );
                    });

                ui.add_space(6.0);
                // Quick jump pill (Ctrl+K)
                if ui
                    .add(
                        egui::Button::new(RichText::new("⌕ Quick jump (Ctrl+K)").size(11.5).weak())
                            .corner_radius(5.0),
                    )
                    .clicked()
                {
                    state.quick_navigation.show();
                }

                // Right side: window controls + live telemetry mini-pills
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.spacing_mut().item_spacing.x = 0.0;

                    // Close button (hides to tray)
                    let close_btn = |ui: &mut Ui| {
                        let (rect, resp) =
                            ui.allocate_exact_size(egui::vec2(42.0, 38.0), egui::Sense::click());
                        if resp.hovered() {
                            ui.painter().rect_filled(
                                rect,
                                0.0,
                                egui::Color32::from_rgb(232, 17, 35),
                            );
                        }
                        let fg = if resp.hovered() {
                            egui::Color32::WHITE
                        } else {
                            ui.visuals().text_color()
                        };
                        let c = rect.center();
                        let s = egui::Stroke::new(1.3, fg);
                        ui.painter().line_segment(
                            [egui::pos2(c.x - 4.5, c.y - 4.5), egui::pos2(c.x + 4.5, c.y + 4.5)],
                            s,
                        );
                        ui.painter().line_segment(
                            [egui::pos2(c.x + 4.5, c.y - 4.5), egui::pos2(c.x - 4.5, c.y + 4.5)],
                            s,
                        );
                        if resp.on_hover_text("Close to tray").clicked() {
                            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                        }
                    };
                    close_btn(ui);

                    // Maximize / Restore button
                    {
                        let (rect, resp) =
                            ui.allocate_exact_size(egui::vec2(42.0, 38.0), egui::Sense::click());
                        if resp.hovered() {
                            ui.painter().rect_filled(
                                rect,
                                0.0,
                                if dark {
                                    egui::Color32::from_white_alpha(22)
                                } else {
                                    egui::Color32::from_black_alpha(18)
                                },
                            );
                        }
                        let c = rect.center();
                        let stroke = egui::Stroke::new(1.2, ui.visuals().text_color());
                        if is_maximized {
                            let r1 = egui::Rect::from_center_size(
                                egui::pos2(c.x - 1.5, c.y + 1.5),
                                egui::vec2(8.0, 8.0),
                            );
                            let r2 = egui::Rect::from_center_size(
                                egui::pos2(c.x + 1.5, c.y - 1.5),
                                egui::vec2(8.0, 8.0),
                            );
                            ui.painter().rect_stroke(r2, 1.0, stroke, egui::StrokeKind::Middle);
                            ui.painter().rect_filled(r1, 1.0, bar_fill);
                            ui.painter().rect_stroke(r1, 1.0, stroke, egui::StrokeKind::Middle);
                        } else {
                            let r = egui::Rect::from_center_size(c, egui::vec2(9.0, 9.0));
                            ui.painter().rect_stroke(r, 1.0, stroke, egui::StrokeKind::Middle);
                        }
                        if resp
                            .on_hover_text(if is_maximized { "Restore" } else { "Maximize" })
                            .clicked()
                        {
                            ctx.send_viewport_cmd(egui::ViewportCommand::Maximized(!is_maximized));
                        }
                    }

                    // Minimize button
                    {
                        let (rect, resp) =
                            ui.allocate_exact_size(egui::vec2(42.0, 38.0), egui::Sense::click());
                        if resp.hovered() {
                            ui.painter().rect_filled(
                                rect,
                                0.0,
                                if dark {
                                    egui::Color32::from_white_alpha(22)
                                } else {
                                    egui::Color32::from_black_alpha(18)
                                },
                            );
                        }
                        let c = rect.center();
                        ui.painter().line_segment(
                            [egui::pos2(c.x - 5.0, c.y), egui::pos2(c.x + 5.0, c.y)],
                            egui::Stroke::new(1.3, ui.visuals().text_color()),
                        );
                        if resp.on_hover_text("Minimize").clicked() {
                            ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(true));
                        }
                    }

                    // Live telemetry mini-pills (wide windows)
                    if ctx.content_rect().width() >= 920.0 {
                        ui.add_space(10.0);
                        ui.spacing_mut().item_spacing.x = 6.0;

                        let sec = state.security_center.overview_banner();
                        let (sec_label, sec_col) = if sec.at_risk {
                            ("! At risk", crate::theme::BAD)
                        } else if sec.paused {
                            ("⏸ Paused", crate::theme::WARN)
                        } else {
                            ("✔ Protected", crate::theme::GOOD)
                        };
                        let sec_resp = egui::Frame::new()
                            .fill(sec_col.gamma_multiply(0.16))
                            .corner_radius(4.0)
                            .inner_margin(egui::Margin::symmetric(7, 2))
                            .show(ui, |ui| {
                                ui.label(
                                    RichText::new(sec_label)
                                        .size(11.5)
                                        .strong()
                                        .color(crate::theme::text_color(ui, sec_col)),
                                )
                            })
                            .response
                            .interact(egui::Sense::click());
                        if sec_resp.clicked() {
                            state.tab = Tab::SecurityOverview;
                        }

                        if let Some(snap) = &data.snapshot {
                            let s = &snap.system;
                            let ram_pct = if s.memory_total > 0 {
                                (s.memory_used() as f64 / s.memory_total as f64 * 100.0).round()
                                    as u32
                            } else {
                                0
                            };
                            let ram_resp = egui::Frame::new()
                                .fill(crate::theme::MEMORY.gamma_multiply(0.16))
                                .corner_radius(4.0)
                                .inner_margin(egui::Margin::symmetric(7, 2))
                                .show(ui, |ui| {
                                    ui.label(
                                        RichText::new(format!("RAM {ram_pct}%"))
                                            .size(11.5)
                                            .monospace()
                                            .color(crate::theme::text_color(
                                                ui,
                                                crate::theme::MEMORY,
                                            )),
                                    )
                                })
                                .response
                                .interact(egui::Sense::click());
                            if ram_resp.clicked() {
                                state.tab = Tab::Performance;
                            }

                            let cpu_resp = egui::Frame::new()
                                .fill(crate::theme::CPU.gamma_multiply(0.16))
                                .corner_radius(4.0)
                                .inner_margin(egui::Margin::symmetric(7, 2))
                                .show(ui, |ui| {
                                    ui.label(
                                        RichText::new(format!("CPU {:.0}%", s.cpu_percent))
                                            .size(11.5)
                                            .monospace()
                                            .color(crate::theme::text_color(
                                                ui,
                                                crate::theme::CPU,
                                            )),
                                    )
                                })
                                .response
                                .interact(egui::Sense::click());
                            if cpu_resp.clicked() {
                                state.tab = Tab::Performance;
                            }
                        }
                    }
                });
            });
        });
}

/// Paints the Housecat Orange accent glow window border on the foreground layer
/// and handles 8-direction perimeter resize for the borderless window.
pub(super) fn custom_window_chrome_overlay(ctx: &egui::Context) {
    let is_maximized = ctx.input(|i| i.viewport().maximized.unwrap_or(false));
    if is_maximized {
        return;
    }
    let rect = ctx.content_rect();
    let painter = ctx.layer_painter(egui::LayerId::new(
        egui::Order::Foreground,
        egui::Id::unique("taskcat-window-accent-border"),
    ));
    // Soft inner accent glow ring + crisp outer Housecat Orange frame
    painter.rect_stroke(
        rect.shrink(2.0),
        8.0,
        egui::Stroke::new(2.0, crate::theme::ACCENT.gamma_multiply(0.20)),
        egui::StrokeKind::Inside,
    );
    painter.rect_stroke(
        rect.shrink(0.5),
        8.0,
        egui::Stroke::new(1.5, crate::theme::ACCENT.gamma_multiply(0.78)),
        egui::StrokeKind::Inside,
    );

    // 8-direction edge/corner resize handling
    const EDGE: f32 = 5.0;
    let (pos, pressed) = ctx.input(|i| (i.pointer.hover_pos(), i.pointer.primary_pressed()));
    if let Some(p) = pos {
        let left = p.x <= rect.left() + EDGE;
        let right = p.x >= rect.right() - EDGE;
        let top = p.y <= rect.top() + EDGE;
        let bottom = p.y >= rect.bottom() - EDGE;
        let dir = match (left, right, top, bottom) {
            (true, _, true, _) => Some((
                egui::ResizeDirection::NorthWest,
                egui::CursorIcon::ResizeNwSe,
            )),
            (_, true, true, _) => Some((
                egui::ResizeDirection::NorthEast,
                egui::CursorIcon::ResizeNeSw,
            )),
            (true, _, _, true) => Some((
                egui::ResizeDirection::SouthWest,
                egui::CursorIcon::ResizeNeSw,
            )),
            (_, true, _, true) => Some((
                egui::ResizeDirection::SouthEast,
                egui::CursorIcon::ResizeNwSe,
            )),
            (true, _, _, _) => Some((
                egui::ResizeDirection::West,
                egui::CursorIcon::ResizeHorizontal,
            )),
            (_, true, _, _) => Some((
                egui::ResizeDirection::East,
                egui::CursorIcon::ResizeHorizontal,
            )),
            (_, _, true, _) => Some((
                egui::ResizeDirection::North,
                egui::CursorIcon::ResizeVertical,
            )),
            (_, _, _, true) => Some((
                egui::ResizeDirection::South,
                egui::CursorIcon::ResizeVertical,
            )),
            _ => None,
        };
        if let Some((resize_dir, cursor)) = dir {
            ctx.set_cursor_icon(cursor);
            if pressed {
                ctx.send_viewport_cmd(egui::ViewportCommand::BeginResize(resize_dir));
            }
        }
    }
}

pub(super) fn nav(ui: &mut Ui, state: &mut UiState, collapsed: bool) {
    ui.spacing_mut().item_spacing.y = 2.0;
    ui.add_space(0.0);
    egui::Frame::new()
        .inner_margin(egui::Margin::symmetric(10, 8))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                let id = egui::Id::unique("nav-logo-texture");
                let logo = ui
                    .data(|d| d.get_temp::<egui::TextureHandle>(id))
                    .unwrap_or_else(|| {
                        let texture = ui.ctx().load_texture(
                            "nav-logo",
                            egui::ColorImage::from_rgba_unmultiplied(
                                [32, 32],
                                &crate::logo::rgba(32),
                            ),
                            egui::TextureOptions::LINEAR,
                        );
                        ui.data_mut(|d| d.insert_temp(id, texture.clone()));
                        texture
                    });
                ui.add(egui::Image::new(&logo).fit_to_exact_size(egui::vec2(28.0, 28.0)));
                if !collapsed {
                    ui.vertical(|ui| {
                        ui.label(RichText::new("TaskCat").size(18.0).strong());
                        ui.label(
                            RichText::new(crate::i18n::tr("SYSTEM MONITOR"))
                                .size(9.0)
                                .weak(),
                        );
                    });
                    nav_toggle(ui, state, collapsed);
                }
            });
            if collapsed {
                nav_toggle(ui, state, collapsed);
            }
            ui.add_space(6.0);
            if collapsed {
                let is_adv = state.ui_mode == UiMode::Advanced;
                if ui
                    .add_sized(
                        [28.0, 22.0],
                        egui::Button::new(if is_adv { "A" } else { "B" }),
                    )
                    .on_hover_text(if is_adv {
                        "Advanced mode (click for Basic)"
                    } else {
                        "Basic mode (click for Advanced)"
                    })
                    .clicked()
                {
                    state.ui_mode = if is_adv {
                        UiMode::Basic
                    } else {
                        UiMode::Advanced
                    };
                    if state.ui_mode == UiMode::Basic && !state.tab.visible_in_basic() {
                        state.tab = Tab::Overview;
                    }
                }
            } else {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 4.0;
                    if ui
                        .selectable_label(state.ui_mode == UiMode::Basic, "Basic")
                        .on_hover_text("Streamlined sidebar and Overview")
                        .clicked()
                    {
                        state.ui_mode = UiMode::Basic;
                        if !state.tab.visible_in_basic() {
                            state.tab = Tab::Overview;
                        }
                    }
                    if ui
                        .selectable_label(state.ui_mode == UiMode::Advanced, "Advanced")
                        .on_hover_text("Show all sidebar items and Overview cards")
                        .clicked()
                    {
                        state.ui_mode = UiMode::Advanced;
                    }
                });
            }
        });
    if crate::navigation::row(
        ui,
        crate::navigation::Icon::Search,
        crate::i18n::tr("Quick navigation"),
        false,
        collapsed,
    )
    .on_hover_text("Ctrl+K")
    .clicked()
    {
        state.quick_navigation.show();
    }
    let basic = state.ui_mode == UiMode::Basic;
    for (tab, icon, label) in &NAV {
        if basic && !tab.visible_in_basic() {
            continue;
        }
        let group = match tab {
            Tab::Overview => Some("MONITOR"),
            Tab::SecurityOverview => Some("SECURE"),
            Tab::Toolkit => Some("OPTIMIZE"),
            Tab::Settings => Some("HOUSECAT"),
            _ => None,
        };
        if let Some(group) = group {
            ui.add_space(0.0);
            if collapsed {
                crate::theme::divider(ui);
            } else {
                egui::Frame::new()
                    .inner_margin(egui::Margin {
                        left: 12,
                        right: 8,
                        top: 10,
                        bottom: 4,
                    })
                    .show(ui, |ui| {
                        ui.label(RichText::new(group).size(10.0).weak());
                    });
            }
        }
        let row = crate::navigation::row(
            ui,
            *icon,
            crate::i18n::tr(label),
            state.tab == *tab,
            collapsed,
        );
        // In a short window the rail scrolls: bring the current page's entry
        // into view when the page changes (and on first show), but leave the
        // rail where the user scrolled it otherwise.
        if state.tab == *tab {
            let shown = egui::Id::unique("nav_shown_tab");
            if ui.data(|d| d.get_temp::<Tab>(shown)) != Some(*tab) {
                row.scroll_to_me(None);
                ui.data_mut(|d| d.insert_temp(shown, *tab));
            }
        }
        if row.clicked() {
            state.tab = *tab;
        }
    }
}
