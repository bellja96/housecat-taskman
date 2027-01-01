//! About tab: product, project maintainer and official links.

use eframe::egui::{self, Color32, RichText, Ui};

const ACCENT: Color32 = Color32::from_rgb(222, 120, 60);

const HIGHLIGHTS: [(&str, &str); 8] = [
    (
        "Automated Focus Modes",
        "Automatically detects Game, Productivity, Media, and General workloads to prioritize your active window and pause non-essential services.",
    ),
    (
        "Dynamic Component Temps",
        "Instant thermal-colored CPU, GPU, and Disk package temperature cards with custom graphics and cooling controls.",
    ),
    (
        "24/7 Data Defence & Security",
        "File shield, app launch guard, Data Defence cookie and login isolation, and firewall protect your PC around the clock.",
    ),
    (
        "Encrypted Quarantine & Self-Defense",
        "Isolates blocked threats in an encrypted vault while tamper defense keeps protection services running.",
    ),
    (
        "Discord Webhook Alerts",
        "Optional outbound-only Discord webhook notifications deliver security and overload alerts straight to your server.",
    ),
    (
        "Never stuck at 100% CPU",
        "Automatically eases off runaway background tasks and restores full speed once your PC recovers.",
    ),
    (
        "Learns from history",
        "Tracks usage over weeks to spot memory leaks and repeat resource hogs automatically.",
    ),
    (
        "Safe by design",
        "Core Windows processes are never touched, and temporary priority or service changes roll back cleanly.",
    ),
];

/// Returns whether the user asked to check for updates.
/// `diagnostics` makes the text "Copy diagnostic information" copies.
/// What the About page asks of the app.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Asked {
    Nothing,
    CheckForUpdates,
    /// Show again the update bar that Later or Skip hid.
    ShowUpdate,
    /// Open the support bundle window.
    SupportBundle,
}

/// `bar_hidden`: a newer release is out but its bar was put away (Later, or
/// Skip this version), so About must not point at it.
pub fn about(
    ui: &mut Ui,
    update: &crate::backend::UpdateState,
    bar_hidden: bool,
    frames: Option<crate::frames::Summary>,
    diagnostics: &dyn Fn() -> String,
) -> Asked {
    use crate::backend::UpdateState;
    let mut check = false;
    let mut show_update = false;
    let mut bundle = false;
    let mut area = egui::ScrollArea::vertical().id_salt("about");
    if let Some(y) = crate::theme::take_scroll(ui, "about") {
        area = area.vertical_scroll_offset(y);
    }
    let out = area.show(ui, |ui| {
        ui.add_space(0.0);
        crate::theme::panel(ui, |ui| {
            ui.vertical_centered(|ui| {
                ui.spacing_mut().item_spacing = egui::vec2(8.0, 8.0);
                // Drawn and uploaded once, not on every frame.
                let id = egui::Id::unique("about-logo-texture");
                let logo = ui
                    .data(|d| d.get_temp::<egui::TextureHandle>(id))
                    .unwrap_or_else(|| {
                        let texture = ui.ctx().load_texture(
                            "housecat-taskman-logo",
                            egui::ColorImage::from_rgba_unmultiplied(
                                [128, 128],
                                &crate::logo::rgba(128),
                            ),
                            egui::TextureOptions::LINEAR,
                        );
                        ui.data_mut(|d| d.insert_temp(id, texture.clone()));
                        texture
                    });
                let size = if ui.available_width() < 760.0 {
                    64.0
                } else {
                    88.0
                };
                ui.add(egui::Image::new(&logo).fit_to_exact_size(egui::vec2(size, size)));
                ui.label(RichText::new("TaskCat").size(34.0).strong().color(ACCENT));
                let mut hearts = egui::text::LayoutJob::default();
                let font = egui::FontId::proportional(22.0);
                hearts.append(
                    "♥ ",
                    0.0,
                    egui::TextFormat::simple(font.clone(), egui::Color32::from_rgb(56, 152, 255)),
                );
                hearts.append(
                    "♥ ",
                    0.0,
                    egui::TextFormat::simple(font.clone(), egui::Color32::from_rgb(168, 85, 247)),
                );
                hearts.append(
                    "♥",
                    0.0,
                    egui::TextFormat::simple(font, egui::Color32::from_rgb(249, 115, 22)),
                );
                ui.label(hearts);
                ui.label(RichText::new("Built by your favorite Housecat").size(15.0).italics());
                ui.label(
                    RichText::new(crate::i18n::tr(
                        "The Windows task manager that keeps your PC responsive",
                    ))
                    .size(18.0),
                );
                let version = ui.weak(format!("Version {}", env!("CARGO_PKG_VERSION")));
                crate::context_actions::menu(
                    &version.interact(egui::Sense::click()),
                    "about-version",
                    |ui| {
                        crate::context_actions::copy(ui, crate::i18n::tr("Version"), || {
                            env!("CARGO_PKG_VERSION").into()
                        });
                        if !matches!(update, UpdateState::Checking | UpdateState::Installing(_))
                            && crate::context_actions::action(
                                ui,
                                crate::i18n::tr("Check for updates"),
                            )
                        {
                            check = true;
                        }
                    },
                );
                ui.add(egui::Hyperlink::from_label_and_url(
                    RichText::new("GitHub Repository: https://github.com/housecatkai/taskcat")
                        .size(13.5)
                        .color(ACCENT),
                    wtm_core::project::REPOSITORY,
                ));
                ui.vertical_centered(|ui| {
                    let status = match update {
                        UpdateState::Unknown => String::new(),
                        UpdateState::Checking => crate::i18n::tr("Checking for updates…").into(),
                        UpdateState::UpToDate => {
                            crate::i18n::tr("You have the latest version.").into()
                        }
                        UpdateState::Available(r) if bar_hidden => crate::i18n::format(
                            "Version {0} is available.",
                            &[r.version_text()],
                        ),
                        UpdateState::Available(r) => {
                            let __wtm_i18n_0 = &(r.version_text());
                            crate::i18n::format(
                                "Version {0} is available (see the bar at the top).",
                                std::slice::from_ref(__wtm_i18n_0),
                            )
                        }
                        UpdateState::Installing(r) => {
                            let __wtm_i18n_0 = &(r.version_text());
                            crate::i18n::format(
                                "Installing {0}…",
                                std::slice::from_ref(__wtm_i18n_0),
                            )
                        }
                        UpdateState::Failed(e) => {
                            crate::i18n::format("Update check failed: {0}", std::slice::from_ref(e))
                        }
                    };
                    // The button centred, its outcome centred below it: a
                    // fixed guess at their joint width left the button off
                    // centre whenever there was no status yet.
                    if ui
                        .add_enabled(
                            !matches!(update, UpdateState::Checking | UpdateState::Installing(_)),
                            egui::Button::new(crate::i18n::tr("Check for updates")),
                        )
                        .clicked()
                    {
                        check = true;
                    }
                    if !status.is_empty() {
                        ui.weak(status);
                    }
                    if bar_hidden
                        && matches!(update, UpdateState::Available(_))
                        && ui.button(crate::i18n::tr("Show the update")).clicked()
                    {
                        show_update = true;
                    }
                });
                ui.add_space(0.0);
            });
        });
        ui.add_space(0.0);
        crate::release_notes::show(ui);
        ui.add_space(0.0);
        crate::theme::divider(ui);

        let feature = |ui: &mut Ui, title: &str, text: &str| {
            crate::theme::panel(ui, |ui| {
                ui.set_min_height(82.0);
                ui.label(RichText::new(crate::i18n::tr(title)).strong().color(ACCENT));
                ui.add(egui::Label::new(crate::i18n::tr(text)).wrap());
            });
        };
        if ui.available_width() >= 760.0 {
            for pair in HIGHLIGHTS.chunks(2) {
                ui.columns(2, |columns| {
                    for (column, (title, text)) in columns.iter_mut().zip(pair) {
                        feature(column, title, text);
                    }
                });
            }
        } else {
            for (title, text) in HIGHLIGHTS {
                feature(ui, title, text);
            }
        }
        ui.add_space(0.0);
        crate::theme::divider(ui);

        ui.horizontal_wrapped(|ui| {
            if ui
                .link(crate::i18n::tr("Copy diagnostic information"))
                .on_hover_text(crate::i18n::tr(
                    "Version, Windows build, rights and display settings for a problem report. No process names, command lines, account names, paths or addresses.",
                ))
                .clicked()
            {
                ui.ctx().copy_text(diagnostics());
            }
            ui.label("·");
            if ui
                .link(crate::i18n::tr("Export support bundle…"))
                .on_hover_text(crate::i18n::tr(
                    "A text file to send with a problem report: diagnostics, service status and recent warnings and errors. You see all of it before saving.",
                ))
                .clicked()
            {
                bundle = true;
            }
        });
        if let Some(f) = frames {
            ui.add_space(0.0);
            ui.weak(frame_timing(f));
        }
    });
    crate::theme::more_below(ui, "about", &out, ui.visuals().panel_fill);
    if show_update {
        Asked::ShowUpdate
    } else if bundle {
        Asked::SupportBundle
    } else if check {
        Asked::CheckForUpdates
    } else {
        Asked::Nothing
    }
}

/// How quickly the window draws, from the last few hundred frames.
fn frame_timing(f: crate::frames::Summary) -> String {
    let ms =
        |d: std::time::Duration| crate::i18n::decimal(format!("{:.1}", d.as_secs_f64() * 1000.0));
    crate::i18n::format(
        "Window drawing: {0} ms on average, {1} ms for 95% of frames, {2} ms at worst",
        &[ms(f.average), ms(f.p95), ms(f.slowest)],
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use egui_kittest::kittest::Queryable;

    #[test]
    fn about_identifies_the_project_company_and_official_links() {
        let mut h = egui_kittest::Harness::builder()
            .allow_missing_glyphs()
            .with_size([1100.0, 900.0])
            .build_ui(|ui| {
                about(
                    ui,
                    &crate::backend::UpdateState::UpToDate,
                    false,
                    None,
                    &|| "diagnostics".into(),
                );
            });
        h.run();
        assert!(h.query_all_by_label("TaskCat").next().is_some());
        assert!(
            h.query_all_by_label_contains("github.com/housecatkai/taskcat")
                .next()
                .is_some()
        );
        assert!(h.query_by_label_contains("MIT").is_none());
        assert!(h.query_by_label_contains("Ersin").is_none());
        assert!(
            h.query_all_by_label_contains(env!("CARGO_PKG_VERSION"))
                .next()
                .is_some()
        );
        // The running version's release notes are shown when documented, and omitted on silent builds.
        assert_eq!(
            h.query_by_label(&format!("What's new in {}", env!("CARGO_PKG_VERSION")))
                .is_some(),
            crate::release_notes::has_current_notes()
        );
        assert!(h.query_by_label_contains("Automated Focus Modes").is_some());
        assert!(h.query_by_label("You have the latest version.").is_some());
        h.get_by_label("Copy diagnostic information").scroll_to_me();
        h.run();
        h.get_by_label("Copy diagnostic information").click();
        h.step();
        assert!(h.output().platform_output.commands.iter().any(|command| {
            matches!(command, egui::OutputCommand::CopyText(text) if text == "diagnostics")
        }));
    }

    #[test]
    fn about_shows_where_the_update_check_stands() {
        use crate::backend::UpdateState;
        for (state, text) in [
            (
                UpdateState::Failed("offline".into()),
                "Update check failed: offline",
            ),
            (UpdateState::Checking, "Checking for updates…"),
        ] {
            let mut h = egui_kittest::Harness::builder()
                .allow_missing_glyphs()
                .with_size([1100.0, 900.0])
                .build_ui(|ui| {
                    about(ui, &state, false, None, &String::new);
                });
            h.run();
            assert!(h.query_by_label(text).is_some(), "{text}");
        }
        let mut h = egui_kittest::Harness::builder()
            .allow_missing_glyphs()
            .build_ui(|ui| {
                about(ui, &UpdateState::Unknown, false, None, &String::new);
            });
        h.run();
        assert!(h.query_by_label("Check for updates").is_some());
    }
}
