//! Dedicated Data Defence tab inside Security Center.
//!
//! Shows live cookie, credential, token, and game-launcher isolation,
//! interactive Allow Once / Trust App / Allow always / Block & Terminate prompts
//! when an unauthorized process touches a protected folder, custom protected
//! folders, trusted app exceptions, and recent Data Defence activity.

use wtm_core::vault_guard::VaultDecision;

use super::*;

pub fn show_vault_guard(
    ui: &mut Ui,
    data: &Data,
    state: &mut SecurityCenterState,
    cmds: &mut Vec<UiCommand>,
) {
    state.poll_background(ui.ctx());
    service_privilege_banner(ui, data, cmds);
    ui.add_space(6.0);

    let report = state.vault_guard_report();
    let paused = state.protection_paused_until.is_some();
    let active = report.enabled && !paused;
    let hold_count = report.pending_holds.len();

    let (hero_color, hero_title, hero_sub) = if hold_count > 0 {
        (
            BAD,
            format!("Data Defence: {hold_count} Unauthorized Access Blocked"),
            "An unfamiliar app tried to read protected cookies, saved logins, or session tokens and was paused.",
        )
    } else if !active {
        (
            WARN,
            if paused {
                "Data Defence: Paused".to_owned()
            } else {
                "Data Defence: Off".to_owned()
            },
            "Browser cookies, saved logins, and app tokens are not currently isolated.",
        )
    } else {
        (
            GOOD,
            "Data Defence: Active".to_owned(),
            "Only signed owner browsers, messengers, and launchers can read their own cookies and login tokens.",
        )
    };

    egui::ScrollArea::vertical()
        .id_salt("vault_guard_scroll")
        .show(ui, |ui| {
            if let Some((c, msg)) = &state.status_notice {
                ui.colored_label(crate::theme::text_color(ui, *c), msg);
                ui.add_space(6.0);
            }

            // 1. Hero status banner + quick toggle
            egui::Frame::group(ui.style())
                .fill(hero_color.gamma_multiply(0.12))
                .stroke(egui::Stroke::new(1.2, hero_color.gamma_multiply(0.5)))
                .corner_radius(10.0)
                .inner_margin(egui::Margin::same(16))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal_wrapped(|ui| {
                        ui.label(
                            RichText::new(&hero_title)
                                .size(18.0)
                                .strong()
                                .color(crate::theme::text_color(ui, hero_color)),
                        );
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            let toggle_label = if state.settings.vault_guard_enabled {
                                "Turn Off"
                            } else {
                                "Turn On"
                            };
                            if ui.button(toggle_label).clicked() {
                                let next = !state.settings.vault_guard_enabled;
                                state.set_vault_guard_enabled(next);
                            }
                        });
                    });
                    ui.add_space(2.0);
                    ui.label(hero_sub);
                    ui.add_space(8.0);
                    ui.horizontal_wrapped(|ui| {
                        status_badge(
                            ui,
                            &format!("Protected apps: {}", report.protected_vaults.len()),
                            GOOD,
                        );
                        status_badge(
                            ui,
                            if report.kernel_etw_active {
                                "Kernel File Shield: Live"
                            } else if state.is_service_managed() {
                                "Service Shield: Ready"
                            } else {
                                "Cmdline Guard (Run Service for Kernel Trap)"
                            },
                            if report.kernel_etw_active { GOOD } else { ACCENT },
                        );
                        status_badge(
                            ui,
                            &format!("Accesses checked: {}", report.accesses_inspected),
                            ACCENT,
                        );
                        status_badge(
                            ui,
                            &format!("Blocked attempts: {}", report.attacks_blocked),
                            if report.attacks_blocked > 0 { BAD } else { GOOD },
                        );
                    });
                });

            ui.add_space(10.0);

            // 2. Paused Unauthorized App Alerts (when any hold is pending)
            if !report.pending_holds.is_empty() {
                crate::theme::card(ui, "Paused Unauthorized Apps", |ui| {
                    ui.weak(
                        "These apps were paused immediately when they tried to open a protected credential or cookie file.",
                    );
                    ui.add_space(6.0);
                    for hold in &report.pending_holds {
                        egui::Frame::group(ui.style())
                            .fill(BAD.gamma_multiply(0.10))
                            .stroke(egui::Stroke::new(1.0, BAD.gamma_multiply(0.45)))
                            .corner_radius(8.0)
                            .inner_margin(egui::Margin::same(12))
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                ui.horizontal_wrapped(|ui| {
                                    status_badge(ui, "Paused", BAD);
                                    status_badge(ui, &hold.vault_label, ACCENT);
                                    if hold.firewall_blocked {
                                        status_badge(ui, "Network Blocked", WARN);
                                    }
                                    ui.strong(format!("{} (PID {})", hold.process_name, hold.pid));
                                    if let Some(sig) = &hold.signer {
                                        status_badge(ui, &format!("Signed: {sig}"), ACCENT);
                                    } else {
                                        status_badge(ui, "Unsigned", BAD);
                                    }
                                    ui.weak(format_ago(hold.detected_at_unix));
                                });
                                ui.add_space(4.0);
                                ui.label(format!("Target file: {}", hold.target_file));
                                if !hold.process_path.is_empty() {
                                    ui.weak(format!("App path: {}", hold.process_path));
                                }
                                ui.add_space(8.0);
                                ui.horizontal_wrapped(|ui| {
                                    if ui
                                        .button(
                                            RichText::new("Block & Terminate")
                                                .strong()
                                                .color(crate::theme::text_color(ui, BAD)),
                                        )
                                        .clicked()
                                    {
                                        state.resolve_vault_hold(
                                            &hold.id,
                                            VaultDecision::BlockAndTerminate,
                                        );
                                    }
                                    if ui.button("Allow Once").clicked() {
                                        state.resolve_vault_hold(
                                            &hold.id,
                                            VaultDecision::AllowOnce,
                                        );
                                    }
                                    if ui
                                        .button(format!("Trust App for {}", hold.vault_label))
                                        .clicked()
                                    {
                                        state.resolve_vault_hold(
                                            &hold.id,
                                            VaultDecision::TrustForVault,
                                        );
                                    }
                                    if ui
                                        .button(
                                            RichText::new("Allow always")
                                                .strong()
                                                .color(crate::theme::text_color(ui, GOOD)),
                                        )
                                        .on_hover_text(
                                            "Whitelist this application permanently across all Data Defence folders",
                                        )
                                        .clicked()
                                    {
                                        state.resolve_vault_hold(
                                            &hold.id,
                                            VaultDecision::AllowAlways,
                                        );
                                    }
                                });
                            });
                        ui.add_space(6.0);
                    }
                });
                ui.add_space(10.0);
            }

            // 3. Guarded Browsers, Messengers, Game Launchers & Keys
            crate::theme::card(ui, "Protected App Data", |ui| {
                ui.weak(
                    "TaskCat automatically detects installed browsers, chat apps, game launchers, and developer keys on this PC and locks their login files to their signed owner app.",
                );
                ui.add_space(8.0);

                if report.protected_vaults.is_empty() {
                    ui.weak("No browser or app folders detected yet. Add a custom folder below.");
                } else {
                    egui::Grid::new("vault_guard_protected_grid")
                        .num_columns(5)
                        .spacing([14.0, 8.0])
                        .striped(true)
                        .show(ui, |ui| {
                            ui.strong("App / Folder");
                            ui.strong("Type");
                            ui.strong("Allowed Owner");
                            ui.strong("Protected Folder");
                            ui.strong("Status");
                            ui.end_row();

                            for v in &report.protected_vaults {
                                ui.strong(&v.label);
                                status_badge(
                                    ui,
                                    &v.category,
                                    if v.custom { ACCENT } else { GOOD },
                                );
                                ui.label(&v.allowed_apps);
                                ui.add(
                                    egui::Label::new(RichText::new(&v.folder).small().weak())
                                        .truncate(),
                                );
                                ui.horizontal(|ui| {
                                    status_badge(
                                        ui,
                                        if active { "Isolated" } else { "Paused" },
                                        if active { GOOD } else { WARN },
                                    );
                                    if v.custom && ui.small_button("Remove").clicked() {
                                        state.remove_custom_vault(&v.id);
                                    }
                                });
                                ui.end_row();
                            }
                        });
                }

                ui.add_space(12.0);
                ui.separator();
                ui.add_space(8.0);
                ui.strong("Protect a Custom App Folder");
                ui.weak(
                    "Lock any sensitive token, wallet, or config folder so only the executables you list can open it.",
                );
                ui.add_space(6.0);
                ui.horizontal_wrapped(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut state.new_vault_label)
                            .hint_text("Label (e.g. Obsidian Vault)")
                            .desired_width(170.0),
                    );
                    ui.add(
                        egui::TextEdit::singleline(&mut state.new_vault_folder)
                            .hint_text(r"Folder path (e.g. C:\Users\you\AppData\Roaming\MyApp)")
                            .desired_width(300.0),
                    );
                    ui.add(
                        egui::TextEdit::singleline(&mut state.new_vault_exes)
                            .hint_text("Allowed .exe names (comma-separated, e.g. myapp.exe)")
                            .desired_width(250.0),
                    );
                    let can_add = !state.new_vault_folder.trim().is_empty();
                    if ui
                        .add_enabled(can_add, egui::Button::new("Add Protected Folder"))
                        .clicked()
                    {
                        state.add_custom_vault_from_inputs();
                    }
                });
            });

            ui.add_space(10.0);

            // 4. Whitelisted & Trusted App Exceptions (when any exist)
            if !report.trusted_exceptions.is_empty() {
                crate::theme::card(ui, "Whitelisted & Trusted Apps", |ui| {
                    ui.weak("Apps you whitelisted through Data Defence ('Allow always' or per-app trust).");
                    ui.add_space(6.0);
                    for ex in &report.trusted_exceptions {
                        ui.horizontal_wrapped(|ui| {
                            if ex.vault_id == "*" {
                                status_badge(ui, "All Folders (Allow always)", GOOD);
                            } else {
                                status_badge(ui, &ex.vault_id, ACCENT);
                            }
                            ui.label(&ex.exe_path);
                            if ui.small_button("Remove").clicked() {
                                state.remove_vault_exception(&ex.vault_id, &ex.exe_path);
                            }
                        });
                    }
                });
                ui.add_space(10.0);
            }

            // 5. Recent Data Defence Activity
            crate::theme::card(ui, "Recent Data Defence Activity", |ui| {
                if report.recent_events.is_empty() {
                    ui.weak("No unauthorized access attempts recorded.");
                } else {
                    for ev in report.recent_events.iter().take(25) {
                        let target_id = if !ev.process_path.is_empty() {
                            ev.process_path.as_str()
                        } else {
                            ev.process_name.as_str()
                        };
                        let already_whitelisted = report.trusted_exceptions.iter().any(|ex| {
                            ex.vault_id == "*" && ex.exe_path.eq_ignore_ascii_case(target_id)
                        });
                        crate::theme::panel(ui, |ui| {
                            ui.horizontal_wrapped(|ui| {
                                let col = if ev.action.starts_with("Allowed")
                                    || ev.action.starts_with("Trusted")
                                {
                                    GOOD
                                } else {
                                    BAD
                                };
                                status_badge(ui, &ev.action, col);
                                status_badge(ui, &ev.vault_label, ACCENT);
                                ui.strong(format!("{} (PID {})", ev.process_name, ev.pid));
                                ui.weak(format_ago(ev.detected_at_unix));
                                if already_whitelisted {
                                    status_badge(ui, "Whitelisted", GOOD);
                                } else if !target_id.is_empty()
                                    && ui
                                        .small_button(
                                            RichText::new("Allow always")
                                                .color(crate::theme::text_color(ui, GOOD)),
                                        )
                                        .on_hover_text(
                                            "Whitelist this application permanently across all Data Defence folders",
                                        )
                                        .clicked()
                                {
                                    state.whitelist_vault_app_always(target_id);
                                }
                            });
                            ui.add(
                                egui::Label::new(
                                    RichText::new(format!("Target: {}", ev.target_file))
                                        .small()
                                        .weak(),
                                )
                                .truncate(),
                            );
                        });
                        ui.add_space(4.0);
                    }
                }
            });
        });
}
