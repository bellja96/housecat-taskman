//! Security Overview & Security Settings pages.

use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OverviewNav {
    AntiVirus,
    Firewall,
    VaultGuard,
    ThreatHeuristics,
    SecurityUpdates,
    SecuritySettings,
}

fn paint_status_icon(ui: &mut Ui, level: u8, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(76.0, 76.0), egui::Sense::hover());
    let p = ui.painter();
    let c = rect.center();
    match level {
        // 0 = Green Shield + Checkmark
        0 => {
            let pts = vec![
                egui::pos2(c.x, rect.top() + 5.0),
                egui::pos2(rect.right() - 10.0, rect.top() + 16.0),
                egui::pos2(rect.right() - 12.0, c.y + 8.0),
                egui::pos2(c.x, rect.bottom() - 5.0),
                egui::pos2(rect.left() + 12.0, c.y + 8.0),
                egui::pos2(rect.left() + 10.0, rect.top() + 16.0),
            ];
            p.add(egui::Shape::convex_polygon(
                pts,
                color,
                egui::Stroke::new(2.0, color.gamma_multiply(1.2)),
            ));
            let tick = egui::Stroke::new(5.5, Color32::WHITE);
            p.line_segment(
                [egui::pos2(c.x - 14.0, c.y + 1.0), egui::pos2(c.x - 3.0, c.y + 12.0)],
                tick,
            );
            p.line_segment(
                [egui::pos2(c.x - 3.0, c.y + 12.0), egui::pos2(c.x + 16.0, c.y - 11.0)],
                tick,
            );
        }
        // 1 = Yellow Warning Triangle
        1 => {
            let pts = vec![
                egui::pos2(c.x, rect.top() + 6.0),
                egui::pos2(rect.right() - 6.0, rect.bottom() - 8.0),
                egui::pos2(rect.left() + 6.0, rect.bottom() - 8.0),
            ];
            p.add(egui::Shape::convex_polygon(
                pts,
                color,
                egui::Stroke::new(2.0, color.gamma_multiply(1.15)),
            ));
            let dark = Color32::from_rgb(24, 24, 28);
            p.line_segment(
                [egui::pos2(c.x, rect.top() + 26.0), egui::pos2(c.x, c.y + 11.0)],
                egui::Stroke::new(5.5, dark),
            );
            p.circle_filled(egui::pos2(c.x, rect.bottom() - 18.0), 3.6, dark);
        }
        // 2 = Red X
        _ => {
            p.circle_filled(c, 33.0, color);
            let x_stroke = egui::Stroke::new(6.0, Color32::WHITE);
            p.line_segment(
                [egui::pos2(c.x - 14.0, c.y - 14.0), egui::pos2(c.x + 14.0, c.y + 14.0)],
                x_stroke,
            );
            p.line_segment(
                [egui::pos2(c.x + 14.0, c.y - 14.0), egui::pos2(c.x - 14.0, c.y + 14.0)],
                x_stroke,
            );
        }
    }
}

/// Streamlined Security Overview: a single large dynamic-color interactive card
/// showing Green (All Good), Yellow (Warnings), or Red (At Risk). OS Security
/// Posture Audit is intentionally excluded from this overall status.
pub fn show_overview(
    ui: &mut Ui,
    data: &Data,
    state: &mut SecurityCenterState,
    cmds: &mut Vec<UiCommand>,
) -> Option<OverviewNav> {
    state.poll_background(ui.ctx());
    let mut nav: Option<OverviewNav> = None;

    // Count active Firewall/DNS/YARA threats (excluding OS Posture Audit)
    let fw_threats = data
        .connections
        .as_ref()
        .and_then(|r| r.as_ref().ok())
        .map(|conns| {
            if !state.settings.abuse_ch_feed_enabled {
                return 0usize;
            }
            conns
                .iter()
                .filter(|c| {
                    let ip = c.remote.map(|r| r.ip().to_string());
                    let ip_hit = ip
                        .as_deref()
                        .and_then(|s| state.threat_feed.check_ip(s))
                        .is_some();
                    let dom_hit = ip
                        .as_deref()
                        .and_then(|s| state.dns_snapshot.ip_to_domain.get(s))
                        .and_then(|d| state.threat_feed.check_domain(d))
                        .is_some();
                    ip_hit || dom_hit
                })
                .count()
        })
        .unwrap_or(0);
    let dns_threats = if state.settings.abuse_ch_feed_enabled {
        state
            .dns_snapshot
            .domains
            .iter()
            .filter(|d| state.threat_feed.check_domain(d).is_some())
            .count()
    } else {
        0
    };

    let mut risks: Vec<String> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();

    let vault_holds = state.pending_vault_holds_count();
    if vault_holds > 0 {
        risks.push(format!(
            "{vault_holds} unauthorized access attempt(s) paused in Data Defence"
        ));
    }
    if !state.pending_holds.is_empty() {
        risks.push(format!(
            "{} suspicious app(s) paused for your review",
            state.pending_holds.len()
        ));
    }
    if fw_threats > 0 {
        risks.push(format!(
            "{fw_threats} connection(s) matched known harmful servers"
        ));
    }
    if dns_threats > 0 {
        risks.push(format!(
            "{dns_threats} harmful domain(s) spotted in recent DNS traffic"
        ));
    }
    if !state.fw_yara_blocked.is_empty() {
        risks.push(format!(
            "{} app(s) blocked from connecting online",
            state.fw_yara_blocked.len()
        ));
    }
    if !state.self_defense.init_error.is_empty() {
        risks.push(format!(
            "Self-Defense error: {}",
            state.self_defense.init_error
        ));
    }
    if !state.sd_main_running {
        risks.push("Background security service is not running".into());
    }

    if let Some(until) = state.protection_paused_until {
        let mins = until
            .saturating_duration_since(Instant::now())
            .as_secs()
            .div_ceil(60)
            .max(1);
        warnings.push(format!("Protection paused ({mins}m left)"));
    }
    if !state.self_defense.enabled {
        warnings.push("Self-Defense is turned off".into());
    }
    if !state.sd_watchdog_running {
        warnings.push("Watchdog helper service is not running".into());
    }
    if !state.settings.realtime_file_shield || !state.settings.execution_blocker {
        warnings.push("File shield or app launch guard is turned off".into());
    }
    if !state.settings.vault_guard_enabled {
        warnings.push("Data Defence cookie & login protection is turned off".into());
    }
    if !state.settings.yara_enabled && !state.settings.clamav_enabled {
        warnings.push("All malware scanning engines are turned off".into());
    }

    let (level, color, headline, subtitle) = if !risks.is_empty() {
        (
            2u8,
            BAD,
            "Action Needed",
            "Security alerts need your attention.",
        )
    } else if !warnings.is_empty() {
        (
            1u8,
            WARN,
            "Attention",
            "Some protection features are paused or turned off.",
        )
    } else {
        (
            0u8,
            GOOD,
            "Protected",
            "File shield, app guard, firewall, and tamper protection are active.",
        )
    };

    egui::ScrollArea::vertical()
        .id_salt("security_overview_scroll")
        .show(ui, |ui| {
            service_privilege_banner(ui, data, cmds);
            ui.add_space(10.0);

            if let Some((c, msg)) = &state.status_notice {
                ui.colored_label(crate::theme::text_color(ui, *c), msg);
                ui.add_space(6.0);
            }

            // Large dynamic-color interactive Security Status Hero Card
            egui::Frame::group(ui.style())
                .fill(color.gamma_multiply(0.13))
                .stroke(egui::Stroke::new(1.5, color.gamma_multiply(0.55)))
                .corner_radius(12.0)
                .inner_margin(egui::Margin::same(24))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal_top(|ui| {
                        paint_status_icon(ui, level, color);
                        ui.add_space(16.0);
                        ui.vertical(|ui| {
                            ui.label(
                                RichText::new(headline)
                                    .size(28.0)
                                    .strong()
                                    .color(crate::theme::text_color(ui, color)),
                            );
                            ui.add_space(2.0);
                            ui.label(RichText::new(subtitle).size(14.0));
                            ui.add_space(10.0);

                            // Live status pills
                            ui.horizontal_wrapped(|ui| {
                                let av_ok = state.protection_paused_until.is_none()
                                    && state.settings.realtime_file_shield
                                    && (state.settings.yara_enabled || state.settings.clamav_enabled);
                                status_badge(
                                    ui,
                                    if av_ok {
                                        "Anti-Virus: Active"
                                    } else if state.protection_paused_until.is_some() {
                                        "Anti-Virus: Paused"
                                    } else {
                                        "Anti-Virus: Warning"
                                    },
                                    if av_ok { GOOD } else { WARN },
                                );
                                let fw_ok =
                                    fw_threats == 0 && dns_threats == 0 && state.fw_yara_blocked.is_empty();
                                status_badge(
                                    ui,
                                    if fw_ok {
                                        "Firewall & DNS: Safe"
                                    } else {
                                        "Firewall & DNS: Alert"
                                    },
                                    if fw_ok { GOOD } else { BAD },
                                );
                                let vg_ok = state.protection_paused_until.is_none()
                                    && state.settings.vault_guard_enabled
                                    && vault_holds == 0;
                                status_badge(
                                    ui,
                                    if vault_holds > 0 {
                                        "Data Defence: Alert"
                                    } else if vg_ok {
                                        "Data Defence: Active"
                                    } else if state.protection_paused_until.is_some() {
                                        "Data Defence: Paused"
                                    } else {
                                        "Data Defence: Off"
                                    },
                                    if vault_holds > 0 {
                                        BAD
                                    } else if vg_ok {
                                        GOOD
                                    } else {
                                        WARN
                                    },
                                );
                                let sd_ok = state.self_defense.is_actively_enforcing()
                                    && state.sd_main_running;
                                status_badge(
                                    ui,
                                    if sd_ok {
                                        "Self-Defense: Active"
                                    } else if state.protection_paused_until.is_some() {
                                        "Self-Defense: Paused"
                                    } else {
                                        "Self-Defense: Check"
                                    },
                                    if sd_ok { GOOD } else { WARN },
                                );
                                if state.coexistence.has_third_party_av() {
                                    status_badge(
                                        ui,
                                        &format!(
                                            "Shared with {} (Low-Memory)",
                                            state.coexistence.av_summary()
                                        ),
                                        ACCENT,
                                    );
                                }
                            });

                            if !risks.is_empty() || !warnings.is_empty() {
                                ui.add_space(10.0);
                                for r in &risks {
                                    ui.colored_label(
                                        crate::theme::text_color(ui, BAD),
                                        format!("• {r}"),
                                    );
                                }
                                for w in &warnings {
                                    ui.colored_label(
                                        crate::theme::text_color(ui, WARN),
                                        format!("• {w}"),
                                    );
                                }
                            }

                            ui.add_space(14.0);
                            ui.horizontal_wrapped(|ui| {
                                if vault_holds > 0
                                    && ui
                                        .button(
                                            RichText::new("Review Data Defence alert")
                                                .strong()
                                                .color(crate::theme::text_color(ui, BAD)),
                                        )
                                        .clicked()
                                {
                                    nav = Some(OverviewNav::VaultGuard);
                                }
                                if !state.pending_holds.is_empty()
                                    && ui
                                        .button(
                                            RichText::new("Review alerts")
                                                .strong()
                                                .color(crate::theme::text_color(ui, BAD)),
                                        )
                                        .clicked()
                                {
                                    nav = Some(OverviewNav::ThreatHeuristics);
                                }
                                if ui.button("Anti-Virus").clicked() {
                                    nav = Some(OverviewNav::AntiVirus);
                                }
                                if ui.button("Firewall").clicked() {
                                    nav = Some(OverviewNav::Firewall);
                                }
                                if ui.button("Data Defence").clicked() {
                                    nav = Some(OverviewNav::VaultGuard);
                                }
                                if ui.button("Security Updates").clicked() {
                                    nav = Some(OverviewNav::SecurityUpdates);
                                }
                                if ui.button("Settings").clicked() {
                                    nav = Some(OverviewNav::SecuritySettings);
                                }
                                if state.protection_paused_until.is_some() {
                                    if ui
                                        .button(
                                            RichText::new("Resume")
                                                .strong()
                                                .color(crate::theme::text_color(ui, GOOD)),
                                        )
                                        .clicked()
                                    {
                                        state.resume_all_protection();
                                    }
                                } else if ui.button("Pause (1h)").clicked() {
                                    state.pause_all_protection(Duration::from_secs(3600));
                                }
                            });
                        });
                    });
                });
        });

    nav
}


/// Dedicated Security Settings page with modern iPhone-style animated pill
/// toggles for Real-Time Protection Modules, Self-Defense, Active Security
/// Engines, Quiet Alerts, and VirusTotal Integration.
pub fn show_security_settings(
    ui: &mut Ui,
    data: &Data,
    state: &mut SecurityCenterState,
    cmds: &mut Vec<UiCommand>,
) {
    state.poll_background(ui.ctx());

    egui::ScrollArea::vertical()
        .id_salt("security_settings_scroll")
        .show(ui, |ui| {
            service_privilege_banner(ui, data, cmds);
            ui.add_space(8.0);

            if let Some((color, msg)) = &state.status_notice {
                ui.colored_label(crate::theme::text_color(ui, *color), msg);
                ui.add_space(6.0);
            }

            let mut changed = false;

            // 1. Real-Time Protection
            crate::theme::modern_section_card(
                ui,
                "Real-Time Protection",
                Some(("Live", GOOD)),
                |ui| {
                    changed |= crate::theme::ios_toggle_row(
                        ui,
                        "File & Download Shield",
                        "Scans new and downloaded files before they open.",
                        GOOD,
                        None,
                        &mut state.settings.realtime_file_shield,
                    );
                    changed |= crate::theme::ios_toggle_row(
                        ui,
                        "App Launch Guard",
                        "Checks unfamiliar apps when they start and blocks threats.",
                        GOOD,
                        None,
                        &mut state.settings.execution_blocker,
                    );
                    changed |= crate::theme::ios_toggle_row(
                        ui,
                        "Data Defence",
                        "Locks browser cookies, saved logins, and app tokens to their signed owner apps.",
                        GOOD,
                        None,
                        &mut state.settings.vault_guard_enabled,
                    );
                    changed |= crate::theme::ios_toggle_row(
                        ui,
                        "Automatic Quarantine",
                        "Moves blocked files into an encrypted vault so you can restore or delete them.",
                        GOOD,
                        None,
                        &mut state.settings.auto_quarantine,
                    );
                    let coex_badge = if state.coexistence.has_third_party_av()
                        && !state.settings.low_memory_user_override
                    {
                        Some((
                            format!("Auto: {}", state.coexistence.av_summary()),
                            ACCENT,
                        ))
                    } else {
                        None
                    };
                    if crate::theme::ios_toggle_row(
                        ui,
                        "Low-Memory Mode",
                        "Saves RAM by using lightweight background checks alongside other antivirus apps.",
                        ACCENT,
                        coex_badge.as_ref().map(|(s, c)| (s.as_str(), *c)),
                        &mut state.settings.low_memory_mode,
                    ) {
                        state.settings.low_memory_user_override = true;
                        changed = true;
                    }
                    if state.settings.low_memory_user_override {
                        egui::Frame::new()
                            .inner_margin(egui::Margin::symmetric(14, 6))
                            .show(ui, |ui| {
                                if ui
                                    .small_button("Use automatic Low-Memory detection")
                                    .clicked()
                                {
                                    state.settings.low_memory_user_override = false;
                                    state.settings.low_memory_mode =
                                        state.coexistence.has_third_party_av();
                                    changed = true;
                                }
                            });
                    }
                },
            );

            ui.add_space(10.0);

            // 2. Tamper Protection & Engines
            let sd_active = state.self_defense.is_actively_enforcing();
            let sd_note = if !state.self_defense.init_error.is_empty() {
                ("Error", BAD)
            } else if sd_active {
                ("Active", GOOD)
            } else if state.self_defense.updater_active {
                ("Updating", ACCENT)
            } else if state.protection_paused_until.is_some() {
                ("Paused (1h)", WARN)
            } else {
                ("Off", WARN)
            };
            crate::theme::modern_section_card(
                ui,
                "Tamper Protection & Engines",
                Some(sd_note),
                |ui| {
                    let mut sd_enabled = state.self_defense.enabled;
                    if crate::theme::ios_toggle_row(
                        ui,
                        "Self-Defense",
                        "Prevents malware and unauthorized tools from stopping TaskCat's background services.",
                        GOOD,
                        Some((
                            if state.sd_main_running && state.sd_watchdog_running {
                                "Protected"
                            } else {
                                "Service offline"
                            },
                            if state.sd_main_running && state.sd_watchdog_running {
                                GOOD
                            } else {
                                WARN
                            },
                        )),
                        &mut sd_enabled,
                    ) {
                        if state.is_service_managed() && state.service_admin {
                            state.self_defense.enabled = sd_enabled;
                            state
                                .pending_ipc_actions
                                .push(wtm_ipc::SecurityAction::SetSelfDefense {
                                    enabled: sd_enabled,
                                });
                            state.status_notice = Some((
                                GOOD,
                                if sd_enabled {
                                    "Self-Defense enabled via TaskCat service.".into()
                                } else {
                                    "Self-Defense disabled via TaskCat service.".into()
                                },
                            ));
                        } else {
                            match wtm_core::self_defense::SelfDefenseState::set_enabled(sd_enabled)
                            {
                                Ok(updated) => {
                                    state.self_defense = updated;
                                    state.status_notice = Some((
                                        GOOD,
                                        if sd_enabled {
                                            "Self-Defense enabled.".into()
                                        } else {
                                            "Self-Defense disabled.".into()
                                        },
                                    ));
                                }
                                Err(e) => {
                                    state.status_notice = Some((
                                        BAD,
                                        format!(
                                            "Administrator rights required to change Self-Defense ({e})."
                                        ),
                                    ));
                                }
                            }
                        }
                    }
                    if state.self_defense.tamper_events > 0
                        || !state.self_defense.init_error.is_empty()
                        || !state.self_defense.last_tamper_message.is_empty()
                    {
                        egui::Frame::new()
                            .inner_margin(egui::Margin::symmetric(14, 6))
                            .show(ui, |ui| {
                                ui.horizontal_wrapped(|ui| {
                                    if state.self_defense.tamper_events > 0 {
                                        status_badge(
                                            ui,
                                            &format!(
                                                "Tamper attempts blocked: {}",
                                                state.self_defense.tamper_events
                                            ),
                                            BAD,
                                        );
                                        if ui.small_button("Clear").clicked() {
                                            if state.is_service_managed() && state.service_admin {
                                                state.self_defense.tamper_events = 0;
                                                state.self_defense.last_tamper_message.clear();
                                                state
                                                    .pending_ipc_actions
                                                    .push(wtm_ipc::SecurityAction::ClearTamperLog);
                                            } else if let Ok(cleared) =
                                                wtm_core::self_defense::SelfDefenseState::clear_tamper_log()
                                            {
                                                state.self_defense = cleared;
                                            }
                                        }
                                    }
                                    if !state.self_defense.init_error.is_empty() {
                                        ui.colored_label(
                                            crate::theme::text_color(ui, BAD),
                                            format!("Init error: {}", state.self_defense.init_error),
                                        );
                                    }
                                    if !state.self_defense.last_tamper_message.is_empty() {
                                        ui.colored_label(
                                            crate::theme::text_color(ui, WARN),
                                            format!(
                                                "Last remediation: {}",
                                                state.self_defense.last_tamper_message
                                            ),
                                        );
                                    }
                                });
                            });
                    }
                    changed |= crate::theme::ios_toggle_row(
                        ui,
                        "Pattern & Script Shield",
                        "Fast real-time threat detection for downloads, scripts, and app connections.",
                        ACCENT,
                        None,
                        &mut state.settings.yara_enabled,
                    );
                    changed |= crate::theme::ios_toggle_row(
                        ui,
                        "Deep Malware Scanner",
                        "Full signature engine for file and folder scans.",
                        ACCENT,
                        None,
                        &mut state.settings.clamav_enabled,
                    );
                    changed |= crate::theme::ios_toggle_row(
                        ui,
                        "Automatic Updates",
                        "Checks for new virus definitions and blocklists every hour.",
                        ACCENT,
                        None,
                        &mut state.settings.auto_update_signatures_hourly,
                    );
                    changed |= crate::theme::ios_toggle_row(
                        ui,
                        "Network Blocklist",
                        "Blocks connections to known botnet servers and harmful websites.",
                        ACCENT,
                        None,
                        &mut state.settings.abuse_ch_feed_enabled,
                    );
                },
            );

            ui.add_space(10.0);

            // 3. Alerts & Cloud Lookup
            crate::theme::modern_section_card(ui, "Alerts & Cloud Lookup", None, |ui| {
                changed |= crate::theme::ios_toggle_row(
                    ui,
                    "Quiet Alerts",
                    "Shows brief banners without piling up in Windows Notification Center.",
                    ACCENT,
                    None,
                    &mut state.settings.quiet_notifications,
                );
                egui::Frame::new()
                    .inner_margin(egui::Margin::symmetric(14, 10))
                    .show(ui, |ui| {
                        ui.horizontal_wrapped(|ui| {
                            ui.label("Alert level:");
                            egui::ComboBox::from_id_salt("security_alert_severity")
                                .selected_text(state.settings.notification_severity.label())
                                .show_ui(ui, |ui| {
                                    for sev in AlertSeverity::ALL {
                                        if ui
                                            .selectable_value(
                                                &mut state.settings.notification_severity,
                                                sev,
                                                sev.label(),
                                            )
                                            .changed()
                                        {
                                            changed = true;
                                        }
                                    }
                                });
                            if ui.small_button("Test alert").clicked() {
                                cmds.push(UiCommand::TestSecurityNotification {
                                    quiet: state.settings.quiet_notifications,
                                });
                            }
                        });
                        ui.add_space(8.0);
                        ui.separator();
                        ui.add_space(8.0);
                        if state.settings.virustotal_enabled() {
                            ui.horizontal_wrapped(|ui| {
                                ui.strong("VirusTotal Hash Check");
                                status_badge(ui, "Key saved", GOOD);
                                ui.weak("Checks file hashes only — files are never uploaded.");
                                if ui.small_button("Remove key").clicked() {
                                    if let Err(e) = state.settings.set_virustotal_key(None) {
                                        state.status_notice = Some((BAD, e));
                                    } else {
                                        state.vt_key_input.clear();
                                        changed = true;
                                    }
                                }
                            });
                        } else {
                            ui.strong("VirusTotal Hash Check (Optional)");
                            ui.weak("Check suspicious file hashes on VirusTotal without uploading your files.");
                            ui.add_space(4.0);
                            ui.horizontal(|ui| {
                                ui.add(
                                    egui::TextEdit::singleline(&mut state.vt_key_input)
                                        .password(true)
                                        .hint_text("Paste VirusTotal API key…")
                                        .desired_width(300.0),
                                );
                                let can_save = !state.vt_key_input.trim().is_empty();
                                if ui
                                    .add_enabled(can_save, egui::Button::new("Save key"))
                                    .clicked()
                                {
                                    let key = state.vt_key_input.trim().to_owned();
                                    match state.settings.set_virustotal_key(Some(&key)) {
                                        Ok(()) => {
                                            state.vt_key_input.clear();
                                            changed = true;
                                        }
                                        Err(e) => state.status_notice = Some((BAD, e)),
                                    }
                                }
                            });
                        }
                    });
            });

            if changed {
                state.persist_settings();
            }
        });
}

