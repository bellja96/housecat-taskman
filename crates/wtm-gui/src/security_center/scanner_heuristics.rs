//! Anti-Virus scanner, Quarantine Vault, Security Updates, and Threat Heuristics views.

use super::*;

pub fn show_virus_scanner(
    ui: &mut Ui,
    data: &Data,
    state: &mut SecurityCenterState,
    cmds: &mut Vec<UiCommand>,
) {
    state.ensure_posture(ui.ctx());
    state.poll_background(ui.ctx());
    service_privilege_banner(ui, data, cmds);
    ui.add_space(6.0);

    let rt_stats = state.realtime_stats();

    egui::ScrollArea::vertical()
        .id_salt("anti_virus_scroll")
        .show(ui, |ui| {
            // 1. Real-Time Protection
            crate::theme::card(ui, "Real-Time Protection", |ui| {
                ui.horizontal_wrapped(|ui| {
                    status_badge(
                        ui,
                        if rt_stats.file_shield_active {
                            "File Shield: On"
                        } else {
                            "File Shield: Off"
                        },
                        if rt_stats.file_shield_active { GOOD } else { WARN },
                    );
                    status_badge(
                        ui,
                        if rt_stats.execution_blocker_active {
                            "App Guard: On"
                        } else {
                            "App Guard: Off"
                        },
                        if rt_stats.execution_blocker_active {
                            GOOD
                        } else {
                            WARN
                        },
                    );
                    let daemon_color = match rt_stats.daemon_status {
                        DaemonStatus::Running => GOOD,
                        DaemonStatus::LowMemoryMode | DaemonStatus::Starting => ACCENT,
                        _ => WARN,
                    };
                    status_badge(ui, rt_stats.daemon_status.label(), daemon_color);
                    status_badge(
                        ui,
                        &format!("Files checked: {}", rt_stats.files_scanned),
                        ACCENT,
                    );
                    status_badge(
                        ui,
                        &format!("Apps checked: {}", rt_stats.processes_inspected),
                        ACCENT,
                    );
                    status_badge(
                        ui,
                        &format!("Blocked: {}", rt_stats.threats_blocked),
                        if rt_stats.threats_blocked > 0 {
                            BAD
                        } else {
                            GOOD
                        },
                    );
                });

                ui.add_space(8.0);
                ui.columns(2, |cols| {
                    crate::theme::panel(&mut cols[0], |ui| {
                        ui.label(
                            RichText::new("LAST FILE CHECKED")
                                .size(10.5)
                                .strong()
                                .color(crate::theme::text_color(ui, ACCENT)),
                        );
                        ui.add_space(3.0);
                        if let Some(last) = &rt_stats.last_scanned_file {
                            ui.horizontal_wrapped(|ui| {
                                ui.strong(&last.name);
                                let col = if last.verdict == "Clean" { GOOD } else { BAD };
                                status_badge(ui, &last.verdict, col);
                                ui.weak(format_ago(last.unix_secs));
                            });
                            ui.add(egui::Label::new(RichText::new(&last.path).small().weak()).truncate());
                        } else {
                            ui.weak("Waiting for new files in watched folders…");
                        }
                    });
                    crate::theme::panel(&mut cols[1], |ui| {
                        ui.label(
                            RichText::new("LAST APP CHECKED")
                                .size(10.5)
                                .strong()
                                .color(crate::theme::text_color(ui, ACCENT)),
                        );
                        ui.add_space(3.0);
                        if let Some(last) = &rt_stats.last_scanned_process {
                            ui.horizontal_wrapped(|ui| {
                                ui.strong(&last.name);
                                let col = if last.verdict == "Clean" { GOOD } else { BAD };
                                status_badge(ui, &last.verdict, col);
                                ui.weak(format_ago(last.unix_secs));
                            });
                            ui.add(egui::Label::new(RichText::new(&last.path).small().weak()).truncate());
                        } else {
                            ui.weak("Watching new app launches…");
                        }
                    });
                });

                if let Some((color, msg)) = &state.status_notice {
                    ui.add_space(4.0);
                    ui.colored_label(crate::theme::text_color(ui, *color), msg);
                }
            });

            ui.add_space(6.0);

            // 2. On-Demand Scanner
            crate::theme::card(ui, "Scan Files or Folders", |ui| {
                ui.horizontal_wrapped(|ui| {
                    status_badge(
                        ui,
                        if state.settings.clamav_enabled {
                            "Deep Scanner: On"
                        } else {
                            "Deep Scanner: Off"
                        },
                        if state.settings.clamav_enabled { GOOD } else { WARN },
                    );
                    status_badge(
                        ui,
                        &format!("YARA Rules: {}", state.sig_status.yara_rule_count),
                        if state.settings.yara_enabled { GOOD } else { WARN },
                    );
                    status_badge(
                        ui,
                        &format!(
                            "Definitions: {}",
                            state.sig_status.engine_db_files.len()
                        ),
                        if state.sig_status.engine_db_files.is_empty() {
                            WARN
                        } else {
                            GOOD
                        },
                    );
                });
                ui.add_space(6.0);
                ui.horizontal_wrapped(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut state.scan_path)
                            .hint_text("File or folder path to scan…")
                            .desired_width(340.0),
                    );
                    let can_scan = !state.scan_busy && !state.scan_path.trim().is_empty();
                    if ui
                        .add_enabled(
                            can_scan,
                            egui::Button::new(if state.scan_busy {
                                "Scanning…"
                            } else {
                                "Scan now"
                            }),
                        )
                        .clicked()
                    {
                        state.start_scan(PathBuf::from(state.scan_path.trim()), ui.ctx());
                    }
                    if ui
                        .add_enabled(!state.scan_busy, egui::Button::new("Quick scan Downloads"))
                        .clicked()
                        && let Ok(profile) = std::env::var("USERPROFILE")
                    {
                        let dl = PathBuf::from(profile).join("Downloads");
                        state.scan_path = dl.to_string_lossy().into_owned();
                        state.start_scan(dl, ui.ctx());
                    }
                    if ui
                        .add_enabled(!state.scan_busy, egui::Button::new("Quick scan Temp"))
                        .clicked()
                    {
                        let tmp = std::env::temp_dir();
                        state.scan_path = tmp.to_string_lossy().into_owned();
                        state.start_scan(tmp, ui.ctx());
                    }
                    if state.scan_busy
                        && ui
                            .button(
                                RichText::new("Cancel scan")
                                    .strong()
                                    .color(crate::theme::text_color(ui, BAD)),
                            )
                            .clicked()
                    {
                        state.cancel_scan();
                    }
                });

                // Live scan progress panel with sweeping animated bar
                if state.scan_busy {
                    ui.add_space(8.0);
                    crate::theme::panel(ui, |ui| {
                        let prog = state.scan_progress.clone().unwrap_or_default();
                        ui.horizontal_wrapped(|ui| {
                            ui.strong(&prog.stage);
                            if prog.total_files > 0 {
                                status_badge(
                                    ui,
                                    &format!("{} / {} files", prog.files_scanned, prog.total_files),
                                    ACCENT,
                                );
                            } else {
                                status_badge(ui, "Indexing…", ACCENT);
                            }
                            if prog.detections_so_far > 0 {
                                status_badge(
                                    ui,
                                    &format!("{} threat(s) found", prog.detections_so_far),
                                    BAD,
                                );
                            }
                        });
                        ui.add_space(4.0);
                        // Custom sweeping progress bar (determinate fill + animated sweep highlight)
                        let desired = egui::vec2(ui.available_width().max(200.0), 10.0);
                        let (rect, _) = ui.allocate_exact_size(desired, egui::Sense::hover());
                        let painter = ui.painter();
                        let bg = ui.visuals().extreme_bg_color;
                        painter.rect_filled(rect, 5.0, bg);

                        let frac = if prog.total_files > 0 {
                            (prog.files_scanned as f32 / prog.total_files as f32).clamp(0.0, 1.0)
                        } else {
                            0.0
                        };
                        if frac > 0.0 {
                            let fill_rect = egui::Rect::from_min_max(
                                rect.min,
                                egui::pos2(rect.left() + rect.width() * frac, rect.bottom()),
                            );
                            painter.rect_filled(fill_rect, 5.0, ACCENT.gamma_multiply(0.75));
                        }
                        // Continuous sweeping bar highlight across the track
                        let t = (ui.input(|i| i.time) * 0.75) as f32;
                        let sweep_w = (rect.width() * 0.24).clamp(48.0, 140.0);
                        let phase = t.fract();
                        let sx0 = (rect.left() - sweep_w) + (rect.width() + sweep_w) * phase;
                        let sx1 = sx0 + sweep_w;
                        let clamped = egui::Rect::from_min_max(
                            egui::pos2(sx0.max(rect.left()), rect.top()),
                            egui::pos2(sx1.min(rect.right()), rect.bottom()),
                        );
                        if clamped.width() > 0.5 {
                            painter.rect_filled(clamped, 5.0, ACCENT);
                        }
                        ui.ctx().request_repaint();

                        if !prog.current_file.is_empty() {
                            ui.add_space(4.0);
                            ui.horizontal(|ui| {
                                ui.weak("Current:");
                                ui.monospace(&prog.current_file);
                            });
                        }
                    });
                }

                if let Some(report) = &state.scan_report {
                    ui.add_space(8.0);
                    let summary_color = if report.detections.is_empty() { GOOD } else { BAD };
                    status_badge(
                        ui,
                        &format!(
                            "Scanned {} files · {} detections · YARA-X rules: {} · Housecat Security Engine: {}",
                            report.files_scanned,
                            report.detections.len(),
                            report.yara_rules_loaded,
                            if report.engine_used { "Active" } else { "Skipped" }
                        ),
                        summary_color,
                    );
                    for note in &report.notes {
                        ui.weak(note);
                    }
                    if !report.detections.is_empty() {
                        ui.add_space(6.0);
                        let vt_on = state.settings.virustotal_enabled();
                        let mut vt_request: Option<String> = None;
                        let mut quarantine_request: Option<(String, String, String)> = None;
                        egui::Grid::new("av_detections_grid")
                            .num_columns(4)
                            .striped(true)
                            .spacing([10.0, 4.0])
                            .show(ui, |ui| {
                                ui.strong("Engine");
                                ui.strong("Rule / Signature");
                                ui.strong("File Path");
                                ui.strong("Actions");
                                ui.end_row();
                                for det in &report.detections {
                                    status_badge(ui, &det.engine, BAD);
                                    ui.label(&det.rule);
                                    ui.monospace(&det.path);
                                    ui.horizontal(|ui| {
                                        if ui.small_button("Quarantine").clicked() {
                                            quarantine_request = Some((
                                                det.path.clone(),
                                                det.rule.clone(),
                                                det.engine.clone(),
                                            ));
                                        }
                                        if vt_on {
                                            if let Some(res) = state.vt_results.get(&det.path) {
                                                match res {
                                                    Ok(v) => ui.label(v.summary()),
                                                    Err(e) => ui.weak(e),
                                                };
                                            } else if state.vt_pending.contains(&det.path) {
                                                ui.weak("Checking VT…");
                                            } else if ui.small_button("VirusTotal").clicked() {
                                                vt_request = Some(det.path.clone());
                                            }
                                        }
                                    });
                                    ui.end_row();
                                }
                            });
                        if let Some((path, rule, engine)) = quarantine_request {
                            match QuarantineVault::open_default().and_then(|v| {
                                v.quarantine_file(
                                    std::path::Path::new(&path),
                                    &rule,
                                    &engine,
                                    "Quarantined (On-Demand)",
                                )
                            }) {
                                Ok(_) => {
                                    state.refresh_quarantine(ui.ctx());
                                    state.status_notice =
                                        Some((GOOD, format!("Quarantined {path}")));
                                }
                                Err(e) => {
                                    state.status_notice =
                                        Some((BAD, format!("Quarantine failed: {e}")));
                                }
                            }
                        }
                        if let Some(path) = vt_request {
                            state.start_vt_file_lookup(path, ui.ctx());
                        }
                    }
                }
            });

            ui.add_space(6.0);

            // 3. Quarantine
            crate::theme::card(ui, "Quarantine", |ui| {
                ui.horizontal_wrapped(|ui| {
                    status_badge(
                        ui,
                        &format!("Items: {}", state.quarantine_items.len()),
                        if state.quarantine_items.is_empty() {
                            GOOD
                        } else {
                            WARN
                        },
                    );
                    if ui.small_button("Refresh").clicked() {
                        state.refresh_quarantine(ui.ctx());
                    }
                    if !state.quarantine_items.is_empty()
                        && ui.small_button("Empty Quarantine").clicked()
                    {
                        if state.is_service_managed() && state.service_admin {
                            state.quarantine_items.clear();
                            state
                                .pending_ipc_actions
                                .push(wtm_ipc::SecurityAction::QuarantineEmpty);
                            state.status_notice =
                                Some((GOOD, "Emptying quarantine…".into()));
                        } else {
                            match QuarantineVault::open_default().and_then(|v| v.empty()) {
                                Ok(n) => {
                                    state.refresh_quarantine(ui.ctx());
                                    state.status_notice = Some((
                                        GOOD,
                                        format!("Deleted {n} quarantined item(s)."),
                                    ));
                                }
                                Err(e) => {
                                    state.status_notice =
                                        Some((BAD, format!("Could not empty quarantine: {e}")));
                                }
                            }
                        }
                    }
                });
                ui.add_space(4.0);
                if state.quarantine_items.is_empty() {
                    ui.weak("No quarantined files.");
                } else {
                    let mut restore_id: Option<(String, bool, String)> = None;
                    let mut delete_id: Option<String> = None;
                    egui::Grid::new("quarantine_vault_grid")
                        .num_columns(5)
                        .striped(true)
                        .spacing([10.0, 4.0])
                        .show(ui, |ui| {
                            ui.strong("Threat");
                            ui.strong("Engine");
                            ui.strong("Original Path");
                            ui.strong("Size");
                            ui.strong("Actions");
                            ui.end_row();
                            for item in &state.quarantine_items {
                                ui.colored_label(
                                    crate::theme::text_color(ui, BAD),
                                    &item.threat_name,
                                );
                                ui.label(&item.engine);
                                ui.monospace(&item.original_path);
                                ui.label(format_bytes(item.size_bytes as f64));
                                ui.horizontal(|ui| {
                                    if ui.small_button("Restore").clicked() {
                                        restore_id = Some((
                                            item.id.clone(),
                                            false,
                                            item.original_path.clone(),
                                        ));
                                    }
                                    if ui.small_button("Restore & Exclude").clicked() {
                                        restore_id = Some((
                                            item.id.clone(),
                                            true,
                                            item.original_path.clone(),
                                        ));
                                    }
                                    if ui.small_button("Delete").clicked() {
                                        delete_id = Some(item.id.clone());
                                    }
                                });
                                ui.end_row();
                            }
                        });
                    if let Some((id, add_excl, orig_path)) = restore_id {
                        if state.is_service_managed() && state.service_admin {
                            if add_excl {
                                state.exclusions.add_path(&orig_path);
                                let _ = state.exclusions.save();
                            }
                            state.quarantine_items.retain(|i| i.id != id);
                            state.pending_ipc_actions.push(
                                wtm_ipc::SecurityAction::QuarantineRestore {
                                    id,
                                    exclude: add_excl,
                                },
                            );
                        } else {
                            if add_excl {
                                state.exclusions.add_path(&orig_path);
                                let _ = state.exclusions.save();
                                if let Some(rt) = &state.realtime {
                                    rt.reload_exclusions();
                                }
                            }
                            match QuarantineVault::open_default().and_then(|v| v.restore(&id)) {
                                Ok(dest) => {
                                    state.refresh_quarantine(ui.ctx());
                                    state.status_notice = Some((
                                        GOOD,
                                        format!(
                                            "Restored {}{}",
                                            dest.display(),
                                            if add_excl {
                                                " and added to exclusions"
                                            } else {
                                                ""
                                            }
                                        ),
                                    ));
                                }
                                Err(e) => {
                                    state.status_notice =
                                        Some((BAD, format!("Restore failed: {e}")));
                                }
                            }
                        }
                    }
                    if let Some(id) = delete_id {
                        if state.is_service_managed() && state.service_admin {
                            state.quarantine_items.retain(|i| i.id != id);
                            state
                                .pending_ipc_actions
                                .push(wtm_ipc::SecurityAction::QuarantineDelete { id });
                        } else {
                            match QuarantineVault::open_default().and_then(|v| v.delete(&id)) {
                                Ok(()) => {
                                    state.refresh_quarantine(ui.ctx());
                                    state.status_notice = Some((
                                        GOOD,
                                        "Quarantined item permanently deleted.".into(),
                                    ));
                                }
                                Err(e) => {
                                    state.status_notice =
                                        Some((BAD, format!("Delete failed: {e}")));
                                }
                            }
                        }
                    }
                }
            });

            ui.add_space(6.0);

            // 4. Watched Folders & Exclusions
            crate::theme::card(ui, "Watched Folders & Exclusions", |ui| {
                ui.strong("Watched Folders");
                ui.weak(format!(
                    "Watching {} folder(s): {}",
                    rt_stats.watched_folders.len(),
                    if rt_stats.watched_folders.is_empty() {
                        "None (File Shield off)".to_owned()
                    } else {
                        rt_stats.watched_folders.join(" · ")
                    }
                ));
                ui.add_space(4.0);
                ui.horizontal_wrapped(|ui| {
                    let has_c = state
                        .settings
                        .extra_watched_paths
                        .iter()
                        .any(|p| p.eq_ignore_ascii_case(r"C:\"));
                    if ui
                        .button(if has_c {
                            "Remove C:\\ (Full Drive)"
                        } else {
                            "+ Watch C:\\ (Full Drive)"
                        })
                        .clicked()
                    {
                        if has_c {
                            state
                                .settings
                                .extra_watched_paths
                                .retain(|p| !p.eq_ignore_ascii_case(r"C:\"));
                        } else {
                            state.settings.extra_watched_paths.push(r"C:\".into());
                        }
                        state.persist_settings();
                    }
                    ui.add(
                        egui::TextEdit::singleline(&mut state.new_watch_input)
                            .hint_text("Add custom folder to watch…")
                            .desired_width(240.0),
                    );
                    if ui.button("Add folder").clicked() {
                        let p = state.new_watch_input.trim().to_owned();
                        if !p.is_empty()
                            && !state
                                .settings
                                .extra_watched_paths
                                .iter()
                                .any(|x| x.eq_ignore_ascii_case(&p))
                        {
                            state.settings.extra_watched_paths.push(p);
                            state.new_watch_input.clear();
                            state.persist_settings();
                        }
                    }
                });
                if !state.settings.extra_watched_paths.is_empty() {
                    let mut remove_watch: Option<String> = None;
                    ui.horizontal_wrapped(|ui| {
                        ui.weak("Custom watched:");
                        for w in &state.settings.extra_watched_paths {
                            if ui.small_button(format!("✕ {w}")).clicked() {
                                remove_watch = Some(w.clone());
                            }
                        }
                    });
                    if let Some(w) = remove_watch {
                        state
                            .settings
                            .extra_watched_paths
                            .retain(|x| !x.eq_ignore_ascii_case(&w));
                        state.persist_settings();
                    }
                }

                ui.add_space(8.0);
                ui.strong("Exclusions");
                ui.horizontal_wrapped(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut state.new_excl_input)
                            .hint_text("File path, folder, or SHA-256 hash…")
                            .desired_width(320.0),
                    );
                    if ui.button("Add exclusion").clicked() {
                        let raw = state.new_excl_input.trim().to_owned();
                        if !raw.is_empty() {
                            if raw.len() == 64 && raw.chars().all(|c| c.is_ascii_hexdigit()) {
                                state.exclusions.add_sha256(&raw);
                            } else {
                                state.exclusions.add_path(&raw);
                            }
                            let _ = state.exclusions.save();
                            if let Some(rt) = &state.realtime {
                                rt.reload_exclusions();
                            }
                            state.new_excl_input.clear();
                        }
                    }
                });
                if state.exclusions.paths.is_empty() && state.exclusions.sha256s.is_empty() {
                    ui.weak("No exclusions configured.");
                } else {
                    let mut rm_path: Option<String> = None;
                    let mut rm_hash: Option<String> = None;
                    ui.horizontal_wrapped(|ui| {
                        for p in &state.exclusions.paths {
                            if ui.small_button(format!("✕ {p}")).clicked() {
                                rm_path = Some(p.clone());
                            }
                        }
                        for h in &state.exclusions.sha256s {
                            let short = &h[..12.min(h.len())];
                            if ui.small_button(format!("✕ sha256:{short}…")).clicked() {
                                rm_hash = Some(h.clone());
                            }
                        }
                    });
                    if let Some(p) = rm_path {
                        state.exclusions.remove_path(&p);
                        let _ = state.exclusions.save();
                        if let Some(rt) = &state.realtime {
                            rt.reload_exclusions();
                        }
                    }
                    if let Some(h) = rm_hash {
                        state.exclusions.remove_sha256(&h);
                        let _ = state.exclusions.save();
                        if let Some(rt) = &state.realtime {
                            rt.reload_exclusions();
                        }
                    }
                }
            });

            ui.add_space(6.0);

            // 5. Recent Detections
            crate::theme::card(ui, "Recent Detections", |ui| {
                if rt_stats.recent_events.is_empty() {
                    ui.weak("No threats blocked in this session.");
                } else {
                    egui::Grid::new("realtime_activity_grid")
                        .num_columns(5)
                        .striped(true)
                        .spacing([10.0, 4.0])
                        .show(ui, |ui| {
                            ui.strong("Event");
                            ui.strong("Threat");
                            ui.strong("Engine");
                            ui.strong("Action");
                            ui.strong("Path");
                            ui.end_row();
                            for ev in &rt_stats.recent_events {
                                status_badge(ui, &ev.kind, BAD);
                                ui.label(&ev.threat_name);
                                ui.label(&ev.engine);
                                status_badge(ui, &ev.action, WARN);
                                ui.monospace(&ev.path);
                                ui.end_row();
                            }
                        });
                }
            });

            ui.add_space(6.0);

            // 6. OS Security Posture Audit (informational; excluded from overall Security status)
            let score = state.posture.as_ref().map_or(0, |p| p.score_percent);
            let passed = state.posture.as_ref().map_or(0, |p| p.passed);
            let total = state.posture.as_ref().map_or(0, |p| p.total);
            let score_color = if score >= 85 {
                GOOD
            } else if score >= 60 {
                WARN
            } else {
                BAD
            };
            let score_badge = format!("{score}% ({passed}/{total})");
            crate::theme::card_with(
                ui,
                "Windows Security Check",
                &[(&score_badge, score_color)],
                |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.weak("Read-only check of core Windows security settings.");
                        if ui.small_button("Check again").clicked() {
                            state.start_posture_audit(ui.ctx());
                        }
                    });
                    ui.add_space(4.0);
                    if let Some(report) = &state.posture {
                        egui::Grid::new("security_posture_grid")
                            .num_columns(3)
                            .striped(true)
                            .spacing([12.0, 6.0])
                            .show(ui, |ui| {
                                ui.strong("Control");
                                ui.strong("Status");
                                ui.strong("Details");
                                ui.end_row();
                                for check in &report.checks {
                                    ui.label(&check.name);
                                    let c = match check.status {
                                        PostureStatus::Pass => GOOD,
                                        PostureStatus::Warn => WARN,
                                        PostureStatus::Fail => BAD,
                                        PostureStatus::Unknown => Color32::GRAY,
                                    };
                                    status_badge(ui, check.status.label(), c);
                                    ui.weak(&check.detail);
                                    ui.end_row();
                                }
                            });
                    }
                },
            );
        });
}

pub fn show_security_updates(
    ui: &mut Ui,
    data: &Data,
    state: &mut SecurityCenterState,
    cmds: &mut Vec<UiCommand>,
) {
    state.poll_background(ui.ctx());
    service_privilege_banner(ui, data, cmds);
    ui.add_space(6.0);

    let busy = state.sig_busy || state.feed_busy || state.sig_progress.is_some();
    let yara_ready = state.sig_status.yara_community_count > 0;
    let db_ready = !state.settings.clamav_enabled || !state.sig_status.engine_db_files.is_empty();
    let latest_ts = state
        .last_sig_check_unix
        .max(state.sig_status.yara_updated_at_unix)
        .max(state.sig_status.engine_updated_at_unix);

    egui::ScrollArea::vertical()
        .id_salt("security_updates_scroll")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            // 1. Housecat Security Updates — Primary Updater Card
            crate::theme::card(ui, "Housecat Security Updates", |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing = egui::vec2(8.0, 6.0);
                    if ui
                        .add_enabled(
                            !busy,
                            egui::Button::new(
                                RichText::new(if busy {
                                    "Checking for updates…"
                                } else {
                                    "Check for updates"
                                })
                                .strong(),
                            ),
                        )
                        .clicked()
                    {
                        state.start_housecat_security_update(ui.ctx());
                    }

                    let mut auto = state.settings.auto_update_signatures_hourly;
                    if ui
                        .checkbox(&mut auto, "Check automatically every hour")
                        .changed()
                    {
                        state.settings.auto_update_signatures_hourly = auto;
                        state.persist_settings();
                    }

                    if busy {
                        status_badge(ui, "Updating…", ACCENT);
                    } else if yara_ready && db_ready {
                        status_badge(ui, "Up to date", GOOD);
                    } else {
                        status_badge(ui, "Update recommended", WARN);
                    }

                    if latest_ts > 0 {
                        status_badge(
                            ui,
                            &format!("Last checked: {}", format_ago(latest_ts)),
                            ACCENT,
                        );
                    }
                    if let Some(mins) = state.next_hourly_check_mins() {
                        status_badge(ui, &format!("Next auto-check: {mins}m"), GOOD);
                    }
                });

                // Live progress bar — displayed while downloading and automatically cleared when done.
                if busy {
                    ui.add_space(8.0);
                    crate::theme::panel(ui, |ui| {
                        let prog = state.sig_progress.clone().unwrap_or_else(|| {
                            wtm_core::av::SignatureUpdateProgress {
                                stage: "Updating network blocklist…".into(),
                                detail: "Syncing malicious IP and domain feeds…".into(),
                                step: 1,
                                total_steps: 1,
                                fraction: 0.85,
                            }
                        });
                        let frac = prog.fraction.clamp(0.0, 1.0);
                        let pct = (frac * 100.0).round() as u32;

                        ui.horizontal_wrapped(|ui| {
                            ui.strong(&prog.stage);
                            if prog.total_steps > 0 && prog.step > 0 {
                                status_badge(
                                    ui,
                                    &format!("Step {} / {}", prog.step, prog.total_steps),
                                    ACCENT,
                                );
                            }
                            status_badge(ui, &format!("{pct}%"), ACCENT);
                        });
                        ui.add_space(5.0);

                        let desired = egui::vec2(ui.available_width().max(200.0), 10.0);
                        let (rect, _) = ui.allocate_exact_size(desired, egui::Sense::hover());
                        let painter = ui.painter();
                        painter.rect_filled(rect, 5.0, ui.visuals().extreme_bg_color);

                        if frac > 0.0 {
                            let fill_w = (rect.width() * frac).max(8.0).min(rect.width());
                            let fill_rect = egui::Rect::from_min_max(
                                rect.min,
                                egui::pos2(rect.left() + fill_w, rect.bottom()),
                            );
                            painter.rect_filled(fill_rect, 5.0, ACCENT.gamma_multiply(0.8));
                        }
                        // Subtle animated sweep across the bar while downloads are in flight
                        let t = (ui.input(|i| i.time) * 0.8) as f32;
                        let sweep_w = (rect.width() * 0.22).clamp(44.0, 130.0);
                        let sx0 = (rect.left() - sweep_w) + (rect.width() + sweep_w) * t.fract();
                        let sx1 = sx0 + sweep_w;
                        let clamped = egui::Rect::from_min_max(
                            egui::pos2(sx0.max(rect.left()), rect.top()),
                            egui::pos2(sx1.min(rect.right()), rect.bottom()),
                        );
                        if clamped.width() > 0.5 {
                            painter.rect_filled(clamped, 5.0, ACCENT);
                        }
                        ui.ctx().request_repaint();

                        if !prog.detail.is_empty() {
                            ui.add_space(4.0);
                            ui.weak(&prog.detail);
                        }
                    });
                } else {
                    ui.add_space(4.0);
                    if !state.sig_status.last_message.is_empty() {
                        ui.colored_label(
                            crate::theme::text_color(ui, GOOD),
                            &state.sig_status.last_message,
                        );
                    } else {
                        ui.weak(
                            "Downloads the latest malware signature database, YARA rules, and network blocklists.",
                        );
                    }
                }
            });

            ui.add_space(6.0);

            // 2. Signature Database
            crate::theme::card(ui, "Signature Database", |ui| {
                ui.horizontal_wrapped(|ui| {
                    status_badge(
                        ui,
                        if !state.settings.clamav_enabled {
                            "Scanner: Off"
                        } else if state.sig_status.engine_ready {
                            "Scanner: Ready"
                        } else {
                            "Scanner: Missing runtime"
                        },
                        if state.settings.clamav_enabled && state.sig_status.engine_ready {
                            GOOD
                        } else {
                            WARN
                        },
                    );
                    let total_bytes: u64 = state
                        .sig_status
                        .engine_db_files
                        .iter()
                        .map(|f| f.bytes)
                        .sum();
                    status_badge(
                        ui,
                        &format!(
                            "Definitions: {} files ({})",
                            state.sig_status.engine_db_files.len(),
                            format_bytes(total_bytes as f64)
                        ),
                        if state.sig_status.engine_db_files.is_empty() {
                            WARN
                        } else {
                            GOOD
                        },
                    );
                    if state.sig_status.engine_updated_at_unix > 0 {
                        status_badge(
                            ui,
                            &format!(
                                "Updated {}",
                                format_ago(state.sig_status.engine_updated_at_unix)
                            ),
                            GOOD,
                        );
                    }
                });
                ui.add_space(4.0);
                if let Some(db_dir) = wtm_core::av::engine_db_dir() {
                    ui.weak(format!("Folder: {}", db_dir.display()));
                }
                if state.sig_status.engine_db_files.is_empty() {
                    ui.add_space(4.0);
                    ui.weak("No signature database downloaded yet. Click 'Check for updates' above.");
                } else {
                    ui.add_space(4.0);
                    egui::Grid::new("engine_db_files_grid")
                        .num_columns(2)
                        .striped(true)
                        .spacing([16.0, 4.0])
                        .show(ui, |ui| {
                            ui.strong("Database File");
                            ui.strong("Size");
                            ui.end_row();
                            for f in &state.sig_status.engine_db_files {
                                ui.monospace(&f.name);
                                ui.weak(format_bytes(f.bytes as f64));
                                ui.end_row();
                            }
                        });
                }
            });

            ui.add_space(6.0);

            // 3. YARA Rule Updates
            crate::theme::card(ui, "YARA Rule Updates", |ui| {
                ui.horizontal_wrapped(|ui| {
                    status_badge(
                        ui,
                        if state.settings.yara_enabled {
                            "YARA: On"
                        } else {
                            "YARA: Off"
                        },
                        if state.settings.yara_enabled { GOOD } else { WARN },
                    );
                    status_badge(
                        ui,
                        &format!("Active rules: {}", state.sig_status.yara_rule_count),
                        GOOD,
                    );
                    status_badge(
                        ui,
                        &format!("Built-in: {}", state.sig_status.yara_builtin_count),
                        ACCENT,
                    );
                    status_badge(
                        ui,
                        &format!("Downloaded: {}", state.sig_status.yara_community_count),
                        if state.sig_status.yara_community_count > 0 {
                            GOOD
                        } else {
                            WARN
                        },
                    );
                    if state.sig_status.yara_updated_at_unix > 0 {
                        status_badge(
                            ui,
                            &format!(
                                "Updated {}",
                                format_ago(state.sig_status.yara_updated_at_unix)
                            ),
                            GOOD,
                        );
                    }
                });
                ui.add_space(4.0);
                if let Some(dir) = wtm_core::av::signatures_dir().map(|d| d.join("yara")) {
                    ui.weak(format!("Folder: {}", dir.display()));
                }
                if !state.sig_status.yara_feeds.is_empty() {
                    ui.add_space(6.0);
                    egui::Grid::new("yara_feeds_grid")
                        .num_columns(4)
                        .striped(true)
                        .spacing([12.0, 4.0])
                        .show(ui, |ui| {
                            ui.strong("Feed");
                            ui.strong("Category");
                            ui.strong("Rules");
                            ui.strong("Status");
                            ui.end_row();
                            for feed in &state.sig_status.yara_feeds {
                                ui.label(&feed.label);
                                ui.weak(&feed.category);
                                ui.monospace(feed.rule_count.to_string());
                                status_badge(
                                    ui,
                                    if feed.downloaded { "Synced" } else { "Pending" },
                                    if feed.downloaded { GOOD } else { WARN },
                                );
                                ui.end_row();
                            }
                        });
                }
            });

            ui.add_space(6.0);

            // 4. Network Blocklist
            crate::theme::card(ui, "Network Blocklist", |ui| {
                ui.horizontal_wrapped(|ui| {
                    status_badge(
                        ui,
                        &format!("Blocked IPs: {}", state.threat_feed.malicious_ips.len()),
                        if state.threat_feed.malicious_ips.is_empty() {
                            WARN
                        } else {
                            GOOD
                        },
                    );
                    status_badge(
                        ui,
                        &format!(
                            "Blocked domains: {}",
                            state.threat_feed.malicious_domains.len()
                        ),
                        if state.threat_feed.malicious_domains.is_empty() {
                            WARN
                        } else {
                            GOOD
                        },
                    );
                    if ui
                        .add_enabled(
                            !state.feed_busy,
                            egui::Button::new(if state.feed_busy {
                                "Updating…"
                            } else {
                                "Update list"
                            }),
                        )
                        .clicked()
                    {
                        state.start_feed_update(ui.ctx());
                    }
                });
                ui.add_space(4.0);
                ui.weak("Known botnet servers and harmful websites blocked by the firewall.");
            });
        });
}

pub fn show_threat_heuristics(
    ui: &mut Ui,
    data: &Data,
    state: &mut SecurityCenterState,
    cmds: &mut Vec<UiCommand>,
) {
    state.poll_background(ui.ctx());
    state.poll_heuristics(data, ui.ctx());
    service_privilege_banner(ui, data, cmds);
    ui.add_space(6.0);

    let findings: Vec<HeuristicFinding> = state.active_heuristic_findings(data).to_vec();

    egui::ScrollArea::vertical()
        .id_salt("heuristics_page_scroll")
        .show(ui, |ui| {
            // 1. Paused Suspicious Apps
            if !state.pending_holds.is_empty() {
                let mut decision_req: Option<(String, HeuristicDecision)> = None;
                crate::theme::card(ui, "Paused Suspicious Apps", |ui| {
                    ui.colored_label(
                        crate::theme::text_color(ui, BAD),
                        "These apps were paused because of suspicious behavior. Choose whether to allow or stop them:",
                    );
                    ui.add_space(6.0);
                    for hold in &state.pending_holds {
                        let pids_str: Vec<String> =
                            hold.held_pids.iter().map(u32::to_string).collect();
                        crate::theme::panel(ui, |ui| {
                            ui.horizontal_wrapped(|ui| {
                                status_badge(
                                    ui,
                                    hold.finding.severity.label(),
                                    severity_color(hold.finding.severity),
                                );
                                ui.strong(format!(
                                    "{} (PID {})",
                                    hold.finding.name, hold.finding.pid
                                ));
                                ui.weak(format!(
                                    "{} · Suspended PIDs: {}",
                                    hold.finding.rule_id,
                                    pids_str.join(", ")
                                ));
                            });
                            ui.label(&hold.finding.explanation);
                            if !hold.finding.execution_chain.is_empty() {
                                ui.weak(format!(
                                    "Execution chain: {}",
                                    hold.finding.execution_chain.join(" → ")
                                ));
                            }
                            ui.add_space(4.0);
                            ui.horizontal_wrapped(|ui| {
                                if ui.button("Allow Once").clicked() {
                                    decision_req =
                                        Some((hold.id.clone(), HeuristicDecision::AllowOnce));
                                }
                                if ui.button("Allow & Add Exception").clicked() {
                                    decision_req = Some((
                                        hold.id.clone(),
                                        HeuristicDecision::AllowAndExclude,
                                    ));
                                }
                                if ui
                                    .button(
                                        RichText::new("Block (Terminate)")
                                            .color(crate::theme::text_color(ui, BAD)),
                                    )
                                    .clicked()
                                {
                                    decision_req =
                                        Some((hold.id.clone(), HeuristicDecision::Block));
                                }
                            });
                        });
                        ui.add_space(4.0);
                    }
                });
                if let Some((id, dec)) = decision_req {
                    state.resolve_heuristic_hold(&id, dec);
                }
                ui.add_space(6.0);
            }

            // 2. Behavior Monitor
            crate::theme::card(
                ui,
                "Behavior Monitor",
                |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.add(
                            egui::TextEdit::singleline(&mut state.heuristics_filter)
                                .hint_text("Filter by app, rule, or command…")
                                .desired_width(300.0),
                        );
                        status_badge(
                            ui,
                            &format!("{} active alert(s)", findings.len()),
                            if findings.is_empty() { GOOD } else { WARN },
                        );
                        status_badge(
                            ui,
                            &format!("{} paused", state.pending_holds.len()),
                            if state.pending_holds.is_empty() {
                                GOOD
                            } else {
                                BAD
                            },
                        );
                    });
                    if let Some((color, msg)) = &state.status_notice {
                        ui.add_space(4.0);
                        ui.colored_label(crate::theme::text_color(ui, *color), msg);
                    }
                    ui.add_space(6.0);

                    let filter = state.heuristics_filter.trim().to_ascii_lowercase();
                    let vt_on = state.settings.virustotal_enabled();
                    let mut vt_request: Option<String> = None;

                    let mut shown = 0usize;
                    for f in &findings {
                        let chain_text = f.execution_chain.join(" → ");
                        if !filter.is_empty()
                            && !f.name.to_ascii_lowercase().contains(&filter)
                            && !f.rule_id.to_ascii_lowercase().contains(&filter)
                            && !chain_text.to_ascii_lowercase().contains(&filter)
                            && !f.cmdline.to_ascii_lowercase().contains(&filter)
                        {
                            continue;
                        }
                        shown += 1;
                        crate::theme::panel(ui, |ui| {
                            ui.horizontal_wrapped(|ui| {
                                status_badge(ui, f.severity.label(), severity_color(f.severity));
                                status_badge(ui, &f.category, ACCENT);
                                ui.strong(format!("{} (PID {})", f.name, f.pid));
                                ui.weak(&f.rule_id);
                            });
                            ui.label(&f.explanation);
                            if !chain_text.is_empty() {
                                ui.weak(format!("Execution chain: {chain_text}"));
                            }
                            if !f.path.is_empty() {
                                ui.monospace(&f.path);
                            }
                            if !f.cmdline.is_empty() {
                                ui.weak(format!("Command line: {}", f.cmdline));
                            }
                            if vt_on && !f.path.is_empty() {
                                ui.horizontal(|ui| {
                                    if let Some(res) = state.vt_results.get(&f.path) {
                                        match res {
                                            Ok(v) => {
                                                let c = if v.malicious > 0 { BAD } else { GOOD };
                                                status_badge(
                                                    ui,
                                                    &format!("VirusTotal: {}", v.summary()),
                                                    c,
                                                );
                                            }
                                            Err(e) => {
                                                ui.weak(format!("VirusTotal: {e}"));
                                            }
                                        }
                                    } else if state.vt_pending.contains(&f.path) {
                                        ui.weak("Checking VirusTotal hash…");
                                    } else if ui
                                        .small_button("Check SHA-256 on VirusTotal")
                                        .clicked()
                                    {
                                        vt_request = Some(f.path.clone());
                                    }
                                });
                            }
                        });
                        ui.add_space(4.0);
                    }
                    if shown == 0 {
                        ui.weak("No suspicious app behavior right now.");
                    }

                    if let Some(path) = vt_request {
                        state.start_vt_file_lookup(path, ui.ctx());
                    }
                },
            );

            ui.add_space(6.0);

            // 3. 24-Hour History
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs());
            state.heuristic_log.prune_older_than_24h(now);
            crate::theme::card(ui, "24-Hour History", |ui| {
                status_badge(
                    ui,
                    &format!("{} in last 24h", state.heuristic_log.entries.len()),
                    if state.heuristic_log.entries.is_empty() {
                        GOOD
                    } else {
                        WARN
                    },
                );
                ui.add_space(4.0);
                if state.heuristic_log.entries.is_empty() {
                    ui.weak("No detections in the past 24 hours.");
                } else {
                    egui::Grid::new("heuristics_24h_log_grid")
                        .num_columns(6)
                        .striped(true)
                        .spacing([10.0, 4.0])
                        .show(ui, |ui| {
                            ui.strong("Age");
                            ui.strong("Severity");
                            ui.strong("Process");
                            ui.strong("Rule");
                            ui.strong("Status");
                            ui.strong("Detail");
                            ui.end_row();
                            for entry in &state.heuristic_log.entries {
                                let age_secs = now.saturating_sub(entry.detected_at_unix);
                                let age_str = if age_secs < 60 {
                                    format!("{age_secs}s ago")
                                } else if age_secs < 3600 {
                                    format!("{}m ago", age_secs / 60)
                                } else {
                                    format!("{}h ago", age_secs / 3600)
                                };
                                ui.weak(age_str);
                                status_badge(
                                    ui,
                                    entry.severity.label(),
                                    severity_color(entry.severity),
                                );
                                ui.label(format!("{} ({})", entry.name, entry.pid));
                                ui.monospace(&entry.rule_id);
                                ui.label(&entry.status);
                                ui.weak(&entry.explanation);
                                ui.end_row();
                            }
                        });
                }
            });

            if !state.heuristic_exceptions.entries.is_empty() {
                ui.add_space(6.0);
                let mut rm_exc: Option<(String, String)> = None;
                crate::theme::card(ui, "Behavioral Exceptions", |ui| {
                    ui.horizontal_wrapped(|ui| {
                        for (rule, target) in &state.heuristic_exceptions.entries {
                            if ui.small_button(format!("✕ {rule} :: {target}")).clicked() {
                                rm_exc = Some((rule.clone(), target.clone()));
                            }
                        }
                    });
                });
                if let Some((r, t)) = rm_exc {
                    state.remove_heuristic_exception(&r, &t);
                }
            }
        });
}
