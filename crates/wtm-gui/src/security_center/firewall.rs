//! Two-way Firewall, DNS threat analysis, and Listening Ports views.

use super::*;

pub fn show_packet_trace(
    ui: &mut Ui,
    data: &Data,
    state: &mut SecurityCenterState,
    cmds: &mut Vec<UiCommand>,
) {
    state.poll_background(ui.ctx());
    if state.settings.abuse_ch_feed_enabled
        && state.last_feed_sync.is_none()
        && state.threat_feed.malicious_ips.is_empty()
        && !state.feed_busy
    {
        state.start_feed_update(ui.ctx());
    }
    let active_remote_ips: Vec<String> = data
        .connections
        .as_ref()
        .and_then(|r| r.as_ref().ok())
        .map(|conns| {
            let mut ips: Vec<String> = conns
                .iter()
                .filter_map(|c| c.remote.map(|r| r.ip().to_string()))
                .collect();
            ips.sort();
            ips.dedup();
            ips
        })
        .unwrap_or_default();
    if state
        .last_dns_sync
        .is_none_or(|t| t.elapsed() >= Duration::from_secs(6))
    {
        state.start_dns_refresh(active_remote_ips.clone(), ui.ctx());
    }
    if state
        .last_fw_sync
        .is_none_or(|t| t.elapsed() >= Duration::from_secs(15))
    {
        state.start_fw_rules_refresh(ui.ctx());
    }
    state.poll_firewall_guard(data, ui.ctx());

    service_privilege_banner(ui, data, cmds);
    ui.add_space(6.0);

    // Build set of currently blocked executable paths (case-insensitive)
    let blocked_paths: HashSet<String> = data
        .firewall
        .as_ref()
        .and_then(|r| r.as_ref().ok())
        .map(|list| list.iter().map(|p| p.to_ascii_lowercase()).collect())
        .unwrap_or_default();

    // Check cached DNS domains against abuse.ch URLhaus
    let malicious_dns_domains: Vec<String> = if state.settings.abuse_ch_feed_enabled {
        state
            .dns_snapshot
            .domains
            .iter()
            .filter(|d| state.threat_feed.check_domain(d).is_some())
            .cloned()
            .collect()
    } else {
        Vec::new()
    };

    // Dynamic color status bar summarizing active connection, DNS, and YARA firewall security
    {
        let (bar_color, glyph, headline, detail, threat_count) = match &data.connections {
            None => (
                GOOD,
                "✔",
                "Firewall: Checking connections…",
                "Inspecting active apps and recent DNS lookups.".to_owned(),
                0usize,
            ),
            Some(Err(e)) => (
                BAD,
                "!",
                "Firewall: Check needed",
                format!("Could not read live connections ({e})."),
                0usize,
            ),
            Some(Ok(conns)) => {
                let total = conns.len();
                let conn_threats = if state.settings.abuse_ch_feed_enabled {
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
                } else {
                    0
                };
                let dns_hits = malicious_dns_domains.len();
                let yara_hits = state.fw_yara_blocked.len();
                let total_alerts = conn_threats + dns_hits + yara_hits;
                if total_alerts > 0 {
                    (
                        BAD,
                        "!",
                        "Firewall: Threats found",
                        format!(
                            "{conn_threats} flagged connection(s) · {dns_hits} harmful domain(s) · {yara_hits} blocked app(s)"
                        ),
                        total_alerts,
                    )
                } else {
                    let dom_count = state.dns_snapshot.domains.len();
                    (
                        GOOD,
                        "✔",
                        "Firewall: Safe",
                        format!("{total} active connections · {dom_count} domains checked"),
                        0,
                    )
                }
            }
        };

        egui::Frame::group(ui.style())
            .fill(bar_color.gamma_multiply(0.14))
            .stroke(egui::Stroke::new(1.0, bar_color.gamma_multiply(0.55)))
            .corner_radius(6.0)
            .inner_margin(egui::Margin::symmetric(12, 8))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing = egui::vec2(8.0, 6.0);
                    let (rect, _) =
                        ui.allocate_exact_size(egui::vec2(24.0, 24.0), egui::Sense::hover());
                    ui.painter().circle_filled(rect.center(), 11.0, bar_color);
                    ui.painter().text(
                        rect.center(),
                        egui::Align2::CENTER_CENTER,
                        glyph,
                        egui::FontId::proportional(14.0),
                        Color32::WHITE,
                    );
                    ui.label(
                        RichText::new(headline)
                            .size(15.0)
                            .strong()
                            .color(crate::theme::text_color(ui, bar_color)),
                    );
                    ui.weak(detail);

                    let feed_label = format!(
                        "Blocklist: {} IPs · {} domains",
                        state.threat_feed.malicious_ips.len(),
                        state.threat_feed.malicious_domains.len()
                    );
                    status_badge(
                        ui,
                        &feed_label,
                        if state.threat_feed.malicious_ips.is_empty() {
                            WARN
                        } else {
                            GOOD
                        },
                    );
                    if let Some((dom, priv_p, pub_p)) = state.fw_profiles {
                        let any_on = dom || priv_p || pub_p;
                        status_badge(
                            ui,
                            if any_on {
                                "Windows Firewall: On"
                            } else {
                                "Windows Firewall: Off"
                            },
                            if any_on { GOOD } else { WARN },
                        );
                    }
                    if state.coexistence.has_third_party_firewall() {
                        status_badge(
                            ui,
                            &format!("Shared with {}", state.coexistence.firewall_summary()),
                            ACCENT,
                        );
                    }
                    if !malicious_dns_domains.is_empty() {
                        let sample: Vec<&str> = malicious_dns_domains
                            .iter()
                            .take(3)
                            .map(String::as_str)
                            .collect();
                        status_badge(
                            ui,
                            &format!("Harmful DNS seen: {}", sample.join(", ")),
                            BAD,
                        );
                    }
                    if threat_count > 0 && !state.threats_only && ui.button("Show threats only").clicked() {
                        state.threats_only = true;
                    }
                });
            });
    }
    ui.add_space(6.0);

    crate::theme::card(ui, "Network Connections & Rules", |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing = egui::vec2(8.0, 6.0);
            for (tab, label) in [
                (FirewallTab::Apps, "Apps"),
                (FirewallTab::Connections, "All connections"),
                (FirewallTab::Ports, "Listening ports"),
                (FirewallTab::Rules, "Firewall rules"),
            ] {
                if ui
                    .selectable_label(state.firewall_tab == tab, label)
                    .clicked()
                {
                    state.firewall_tab = tab;
                    if tab == FirewallTab::Rules {
                        state.start_fw_rules_refresh(ui.ctx());
                    }
                }
            }
            ui.separator();
            let trailing_w = if state.firewall_tab != FirewallTab::Rules {
                240.0
            } else {
                136.0
            };
            let rem = ui.available_width();
            let filter_w = if rem >= trailing_w + 150.0 {
                (rem - trailing_w).clamp(150.0, 320.0)
            } else {
                (ui.max_rect().width() - trailing_w).clamp(140.0, 300.0)
            };
            ui.add(
                egui::TextEdit::singleline(&mut state.packet_filter)
                    .hint_text("Filter by app, domain, IP, or port…")
                    .desired_width(filter_w),
            );
            if state.firewall_tab != FirewallTab::Rules {
                ui.checkbox(&mut state.threats_only, "Threats only");
            }
            if ui
                .add_enabled(
                    !state.feed_busy,
                    egui::Button::new(if state.feed_busy {
                        "Updating…"
                    } else {
                        "Update blocklist"
                    }),
                )
                .clicked()
            {
                state.start_feed_update(ui.ctx());
                state.start_dns_refresh(active_remote_ips.clone(), ui.ctx());
            }
        });
        ui.add_space(6.0);

        let proc_map: HashMap<u32, (&str, f64, f64, Option<&str>)> = data
            .snapshot
            .as_ref()
            .map(|snap| {
                snap.processes
                    .iter()
                    .map(|p| {
                        let path = data
                            .image_paths
                            .get(&(p.pid, p.create_time))
                            .map(String::as_str);
                        (p.pid, (p.name.as_str(), p.net_rx_rate, p.net_tx_rate, path))
                    })
                    .collect()
            })
            .unwrap_or_default();

        let filter = state.packet_filter.trim().to_ascii_lowercase();

        match state.firewall_tab {
            FirewallTab::Apps => {
                egui::ScrollArea::vertical()
                    .id_salt("firewall_apps_scroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| match &data.connections {
                        None => {
                            ui.weak("Loading live TCP/UDP connections…");
                        }
                        Some(Err(e)) => {
                            ui.colored_label(
                                crate::theme::text_color(ui, BAD),
                                format!("Firewall trace error: {e}"),
                            );
                        }
                        Some(Ok(conns)) => {
                            struct AppGroup<'a> {
                                key: String,
                                name: &'a str,
                                path: Option<&'a str>,
                                pids: HashSet<u32>,
                                rx_rate: f64,
                                tx_rate: f64,
                                conn_count: usize,
                                domains: Vec<String>,
                                threats: Vec<String>,
                                endpoints: Vec<(String, String, Option<String>)>,
                            }
                            let mut groups: HashMap<String, AppGroup<'_>> = HashMap::new();
                            for c in conns {
                                let (pname, rx, tx, path) = proc_map
                                    .get(&c.pid)
                                    .copied()
                                    .unwrap_or(("<exited>", 0.0, 0.0, None));
                                let key = path
                                    .map(|p| p.to_ascii_lowercase())
                                    .unwrap_or_else(|| pname.to_ascii_lowercase());
                                let entry = groups.entry(key.clone()).or_insert_with(|| AppGroup {
                                    key,
                                    name: pname,
                                    path,
                                    pids: HashSet::new(),
                                    rx_rate: 0.0,
                                    tx_rate: 0.0,
                                    conn_count: 0,
                                    domains: Vec::new(),
                                    threats: Vec::new(),
                                    endpoints: Vec::new(),
                                });
                                if entry.pids.insert(c.pid) {
                                    entry.rx_rate += rx;
                                    entry.tx_rate += tx;
                                }
                                entry.conn_count += 1;
                                let remote_ip = c.remote.map(|r| r.ip().to_string());
                                let remote_str = c
                                    .remote
                                    .map_or_else(|| "*:*".into(), |r| r.to_string());
                                let domain = remote_ip
                                    .as_deref()
                                    .and_then(|ip| state.dns_snapshot.ip_to_domain.get(ip))
                                    .cloned();
                                if let Some(d) = &domain
                                    && !entry.domains.contains(d)
                                {
                                    entry.domains.push(d.clone());
                                }
                                if state.settings.abuse_ch_feed_enabled {
                                    if let Some(t) = remote_ip
                                        .as_deref()
                                        .and_then(|ip| state.threat_feed.check_ip(ip))
                                    {
                                        let label = format!("{} ({})", t.category, t.source);
                                        if !entry.threats.contains(&label) {
                                            entry.threats.push(label);
                                        }
                                    }
                                    if let Some(t) = domain
                                        .as_deref()
                                        .and_then(|d| state.threat_feed.check_domain(d))
                                    {
                                        let label = format!("DNS {} ({})", t.category, t.source);
                                        if !entry.threats.contains(&label) {
                                            entry.threats.push(label);
                                        }
                                    }
                                }
                                if entry.endpoints.len() < 16 {
                                    entry.endpoints.push((
                                        format!("{:?}", c.protocol),
                                        remote_str,
                                        domain,
                                    ));
                                }
                            }

                            // Also include any threat-rule-blocked apps even if their sockets closed
                            let mut rows: Vec<AppGroup<'_>> = groups.into_values().collect();
                            for r in &mut rows {
                                if state.fw_yara_blocked.contains_key(&r.key) {
                                    let label = "Blocked: threat protection match".to_owned();
                                    if !r.threats.contains(&label) {
                                        r.threats.push(label);
                                    }
                                }
                            }
                            rows.sort_by(|a, b| {
                                b.threats
                                    .is_empty()
                                    .cmp(&a.threats.is_empty())
                                    .then_with(|| b.conn_count.cmp(&a.conn_count))
                                    .then_with(|| {
                                        a.name
                                            .to_ascii_lowercase()
                                            .cmp(&b.name.to_ascii_lowercase())
                                    })
                            });

                            let mut shown = 0usize;
                            for app in rows {
                                if state.threats_only && app.threats.is_empty() {
                                    continue;
                                }
                                if !filter.is_empty() {
                                    let name_hit = app.name.to_ascii_lowercase().contains(&filter);
                                    let path_hit = app
                                        .path
                                        .is_some_and(|p| p.to_ascii_lowercase().contains(&filter));
                                    let dom_hit = app
                                        .domains
                                        .iter()
                                        .any(|d| d.to_ascii_lowercase().contains(&filter));
                                    let ep_hit = app
                                        .endpoints
                                        .iter()
                                        .any(|(_, r, _)| r.to_ascii_lowercase().contains(&filter));
                                    if !name_hit && !path_hit && !dom_hit && !ep_hit {
                                        continue;
                                    }
                                }
                                shown += 1;
                                let is_blocked = app
                                    .path
                                    .is_some_and(|p| blocked_paths.contains(&p.to_ascii_lowercase()));
                                let expanded = state.fw_expanded_apps.contains(&app.key);

                                crate::theme::panel(ui, |ui| {
                                    ui.horizontal(|ui| {
                                        let left_max = (ui.available_width() - 92.0).max(120.0);
                                        ui.vertical(|ui| {
                                            ui.set_max_width(left_max);
                                            ui.horizontal_wrapped(|ui| {
                                                let arrow = if expanded { "▾" } else { "▸" };
                                                if ui
                                                    .small_button(arrow)
                                                    .on_hover_text(
                                                        "Show active connections & domains",
                                                    )
                                                    .clicked()
                                                {
                                                    if expanded {
                                                        state.fw_expanded_apps.remove(&app.key);
                                                    } else {
                                                        state
                                                            .fw_expanded_apps
                                                            .insert(app.key.clone());
                                                    }
                                                }
                                                draw_app_icon(ui, data, app.path);
                                                ui.strong(app.name);
                                                ui.weak(format!(
                                                    "{} conn · {} PID · ↓{}/s ↑{}/s",
                                                    app.conn_count,
                                                    app.pids.len(),
                                                    format_bytes(app.rx_rate),
                                                    format_bytes(app.tx_rate),
                                                ));
                                                if !app.domains.is_empty() {
                                                    let preview: Vec<&str> = app
                                                        .domains
                                                        .iter()
                                                        .take(2)
                                                        .map(String::as_str)
                                                        .collect();
                                                    let extra = if app.domains.len() > 2 {
                                                        format!(" +{}", app.domains.len() - 2)
                                                    } else {
                                                        String::new()
                                                    };
                                                    ui.weak(format!(
                                                        "DNS: {}{extra}",
                                                        preview.join(", ")
                                                    ));
                                                }
                                                if !app.threats.is_empty() {
                                                    status_badge(
                                                        ui,
                                                        &app.threats.join(" · "),
                                                        BAD,
                                                    );
                                                } else if is_blocked {
                                                    status_badge(ui, "Blocked", WARN);
                                                } else {
                                                    status_badge(ui, "Allowed", GOOD);
                                                }
                                            });
                                        });
                                        ui.with_layout(
                                            egui::Layout::right_to_left(egui::Align::Center),
                                            |ui| {
                                                if let Some(exe_path) = app.path {
                                                    if is_blocked {
                                                        if ui
                                                            .button(
                                                                RichText::new("Allow").color(
                                                                    crate::theme::text_color(
                                                                        ui, GOOD,
                                                                    ),
                                                                ),
                                                            )
                                                            .clicked()
                                                        {
                                                            cmds.push(UiCommand::Firewall {
                                                                path: exe_path.to_owned(),
                                                                block: false,
                                                            });
                                                            state.start_fw_rules_refresh(ui.ctx());
                                                        }
                                                    } else if ui
                                                        .button(
                                                            RichText::new("Block").color(
                                                                crate::theme::text_color(ui, BAD),
                                                            ),
                                                        )
                                                        .clicked()
                                                    {
                                                        cmds.push(UiCommand::Firewall {
                                                            path: exe_path.to_owned(),
                                                            block: true,
                                                        });
                                                        state.start_fw_rules_refresh(ui.ctx());
                                                    }
                                                } else {
                                                    ui.weak("System / exited");
                                                }
                                            },
                                        );
                                    });
                                    if expanded {
                                        ui.add_space(4.0);
                                        if let Some(exe_path) = app.path {
                                            ui.weak(exe_path);
                                        }
                                        for (proto, remote, dom) in &app.endpoints {
                                            ui.horizontal(|ui| {
                                                ui.add_space(20.0);
                                                ui.weak(proto);
                                                ui.monospace(remote);
                                                if let Some(d) = dom {
                                                    ui.label(
                                                        RichText::new(d).color(
                                                            crate::theme::text_color(ui, ACCENT),
                                                        ),
                                                    );
                                                }
                                            });
                                        }
                                    }
                                });
                                ui.add_space(3.0);
                            }

                            if shown == 0 {
                                ui.add_space(6.0);
                                ui.weak(if state.threats_only {
                                    "No apps match active security or blocklist alerts."
                                } else {
                                    "No apps match the current filter."
                                });
                            }
                        }
                    });
            }
            FirewallTab::Connections => {
                egui::ScrollArea::vertical()
                    .id_salt("packet_trace_table_scroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| match &data.connections {
                        None => {
                            ui.weak("Loading live TCP/UDP connections…");
                        }
                        Some(Err(e)) => {
                            ui.colored_label(
                                crate::theme::text_color(ui, BAD),
                                format!("Trace error: {e}"),
                            );
                        }
                        Some(Ok(conns)) => {
                            let mut shown = 0usize;
                            egui::Grid::new("packet_trace_grid")
                                .num_columns(7)
                                .striped(true)
                                .spacing([10.0, 4.0])
                                .show(ui, |ui| {
                                    for h in [
                                        "Process",
                                        "Proto",
                                        "Local",
                                        "Remote / Domain",
                                        "Traffic (In / Out)",
                                        "Threat Intel",
                                        "Action",
                                    ] {
                                        ui.strong(h);
                                    }
                                    ui.end_row();

                                    for c in conns.iter().take(400) {
                                        let (pname, rx_rate, tx_rate, path) = proc_map
                                            .get(&c.pid)
                                            .copied()
                                            .unwrap_or(("<exited>", 0.0, 0.0, None));
                                        let remote_ip = c.remote.map(|r| r.ip().to_string());
                                        let remote_str = c
                                            .remote
                                            .map_or_else(|| "*:*".into(), |r| r.to_string());
                                        let domain = remote_ip
                                            .as_deref()
                                            .and_then(|ip| state.dns_snapshot.ip_to_domain.get(ip))
                                            .map(String::as_str);
                                        let threat = if state.settings.abuse_ch_feed_enabled {
                                            remote_ip
                                                .as_deref()
                                                .and_then(|ip| state.threat_feed.check_ip(ip))
                                                .or_else(|| {
                                                    domain.and_then(|d| {
                                                        state.threat_feed.check_domain(d)
                                                    })
                                                })
                                        } else {
                                            None
                                        };
                                        if state.threats_only && threat.is_none() {
                                            continue;
                                        }
                                        let proto = format!("{:?}", c.protocol);
                                        let local_str = c.local.to_string();
                                        if !filter.is_empty()
                                            && !pname.to_ascii_lowercase().contains(&filter)
                                            && !remote_str.to_ascii_lowercase().contains(&filter)
                                            && !local_str.to_ascii_lowercase().contains(&filter)
                                            && !proto.to_ascii_lowercase().contains(&filter)
                                            && !domain.is_some_and(|d| {
                                                d.to_ascii_lowercase().contains(&filter)
                                            })
                                        {
                                            continue;
                                        }
                                        shown += 1;
                                        ui.horizontal(|ui| {
                                            draw_app_icon(ui, data, path);
                                            ui.label(format!("{pname} ({})", c.pid));
                                        });
                                        ui.weak(proto);
                                        ui.monospace(local_str);
                                        if let Some(d) = domain {
                                            ui.horizontal(|ui| {
                                                ui.monospace(&remote_str);
                                                ui.weak(format!("({d})"));
                                            });
                                        } else {
                                            ui.monospace(&remote_str);
                                        }
                                        ui.weak(format!(
                                            "{}/s · {}/s",
                                            format_bytes(rx_rate),
                                            format_bytes(tx_rate)
                                        ));
                                        if let Some(t) = threat {
                                            status_badge(
                                                ui,
                                                &format!("{} ({})", t.category, t.source),
                                                BAD,
                                            );
                                        } else {
                                            ui.weak("Clean");
                                        }
                                        if let Some(exe_path) = path {
                                            let is_blocked = blocked_paths
                                                .contains(&exe_path.to_ascii_lowercase());
                                            if is_blocked {
                                                if ui.small_button("Allow").clicked() {
                                                    cmds.push(UiCommand::Firewall {
                                                        path: exe_path.to_owned(),
                                                        block: false,
                                                    });
                                                }
                                            } else if ui.small_button("Block").clicked() {
                                                cmds.push(UiCommand::Firewall {
                                                    path: exe_path.to_owned(),
                                                    block: true,
                                                });
                                            }
                                        } else {
                                            ui.weak("—");
                                        }
                                        ui.end_row();
                                    }
                                });
                            if shown == 0 {
                                ui.add_space(6.0);
                                ui.weak(if state.threats_only {
                                    "No connections match abuse.ch threat intelligence indicators."
                                } else {
                                    "No connections match the current filter."
                                });
                            }
                        }
                    });
            }
            FirewallTab::Ports => {
                egui::ScrollArea::vertical()
                    .id_salt("firewall_ports_scroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| match &data.connections {
                        None => {
                            ui.weak("Loading listening ports…");
                        }
                        Some(Err(e)) => {
                            ui.colored_label(
                                crate::theme::text_color(ui, BAD),
                                format!("Port trace error: {e}"),
                            );
                        }
                        Some(Ok(conns)) => {
                            let mut listeners: Vec<_> = conns
                                .iter()
                                .filter(|c| c.remote.is_none())
                                .collect();
                            listeners.sort_by_key(|c| c.local.port());
                            let mut shown = 0usize;
                            egui::Grid::new("firewall_ports_grid")
                                .num_columns(5)
                                .striped(true)
                                .spacing([12.0, 4.0])
                                .show(ui, |ui| {
                                    for h in ["Port", "Proto", "Bind Address", "Process", "Action"] {
                                        ui.strong(h);
                                    }
                                    ui.end_row();
                                    for c in listeners.into_iter().take(400) {
                                        let (pname, _, _, path) = proc_map
                                            .get(&c.pid)
                                            .copied()
                                            .unwrap_or(("<exited>", 0.0, 0.0, None));
                                        let port_str = c.local.port().to_string();
                                        let proto = format!("{:?}", c.protocol);
                                        let addr_str = c.local.to_string();
                                        if !filter.is_empty()
                                            && !port_str.contains(&filter)
                                            && !pname.to_ascii_lowercase().contains(&filter)
                                            && !addr_str.to_ascii_lowercase().contains(&filter)
                                            && !proto.to_ascii_lowercase().contains(&filter)
                                        {
                                            continue;
                                        }
                                        shown += 1;
                                        ui.strong(&port_str);
                                        ui.weak(&proto);
                                        ui.monospace(&addr_str);
                                        ui.horizontal(|ui| {
                                            draw_app_icon(ui, data, path);
                                            ui.label(format!("{pname} ({})", c.pid));
                                        });
                                        if let Some(exe_path) = path {
                                            let is_blocked = blocked_paths
                                                .contains(&exe_path.to_ascii_lowercase());
                                            if is_blocked {
                                                if ui.small_button("Allow").clicked() {
                                                    cmds.push(UiCommand::Firewall {
                                                        path: exe_path.to_owned(),
                                                        block: false,
                                                    });
                                                }
                                            } else if ui.small_button("Block").clicked() {
                                                cmds.push(UiCommand::Firewall {
                                                    path: exe_path.to_owned(),
                                                    block: true,
                                                });
                                            }
                                        } else {
                                            ui.weak("—");
                                        }
                                        ui.end_row();
                                    }
                                });
                            if shown == 0 {
                                ui.add_space(6.0);
                                ui.weak("No listening ports match the current filter.");
                            }
                        }
                    });
            }
            FirewallTab::Rules => {
                ui.horizontal_wrapped(|ui| {
                    if ui
                        .checkbox(
                            &mut state.fw_rules_all,
                            "Include all Windows Firewall rules",
                        )
                        .changed()
                    {
                        state.start_fw_rules_refresh(ui.ctx());
                    }
                    if ui
                        .add_enabled(!state.fw_busy, egui::Button::new("Refresh rules"))
                        .clicked()
                    {
                        state.start_fw_rules_refresh(ui.ctx());
                    }
                    ui.separator();
                    let ip_w = (ui.available_width() - 96.0).clamp(150.0, 260.0);
                    ui.add(
                        egui::TextEdit::singleline(&mut state.fw_custom_ip)
                            .hint_text("Block IP address (e.g. 203.0.113.5)…")
                            .desired_width(ip_w),
                    );
                    if ui.button("Block IP").clicked() {
                        let ip = state.fw_custom_ip.trim().to_owned();
                        if !ip.is_empty() {
                            state.fw_custom_ip.clear();
                            let ip_bg = ip.clone();
                            std::thread::spawn(move || {
                                let _ = wtm_core::firewall::block_ip(
                                    &ip_bg,
                                    "Manual block from TaskCat Firewall",
                                );
                            });
                            state.status_notice =
                                Some((WARN, format!("Blocked IP {ip} in Windows Firewall.")));
                            state.start_fw_rules_refresh(ui.ctx());
                        }
                    }
                });
                ui.add_space(6.0);

                let mut remove_name: Option<String> = None;
                egui::ScrollArea::vertical()
                    .id_salt("firewall_rules_scroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        let filtered: Vec<&wtm_core::firewall::FirewallRuleInfo> = state
                            .fw_rules
                            .iter()
                            .filter(|r| {
                                filter.is_empty()
                                    || r.name.to_ascii_lowercase().contains(&filter)
                                    || r.program.to_ascii_lowercase().contains(&filter)
                                    || r.remote_addresses.to_ascii_lowercase().contains(&filter)
                            })
                            .collect();
                        if filtered.is_empty() {
                            ui.weak(if state.fw_rules_all {
                                "No Windows Firewall rules match the current filter."
                            } else {
                                "No TaskCat Firewall rules yet. Block an app from the Apps tab or add an IP above."
                            });
                            return;
                        }
                        egui::Grid::new("firewall_rules_grid")
                            .num_columns(6)
                            .striped(true)
                            .spacing([10.0, 4.0])
                            .show(ui, |ui| {
                                for h in [
                                    "Rule",
                                    "Direction",
                                    "Action",
                                    "App / Remote IP",
                                    "Source",
                                    "Manage",
                                ] {
                                    ui.strong(h);
                                }
                                ui.end_row();
                                for r in filtered.into_iter().take(250) {
                                    ui.label(&r.name);
                                    ui.weak(&r.direction);
                                    status_badge(
                                        ui,
                                        &r.action,
                                        if r.action == "Block" { BAD } else { GOOD },
                                    );
                                    let target = if !r.program.is_empty() {
                                        r.program.as_str()
                                    } else if !r.remote_addresses.is_empty() {
                                        r.remote_addresses.as_str()
                                    } else {
                                        "Any"
                                    };
                                    ui.weak(target);
                                    ui.weak(if r.owned { "TaskCat" } else { "Windows" });
                                    if r.owned {
                                        if ui.small_button("Remove").clicked() {
                                            remove_name = Some(r.name.clone());
                                        }
                                    } else {
                                        ui.weak("—");
                                    }
                                    ui.end_row();
                                }
                            });
                    });
                if let Some(name) = remove_name {
                    let name_bg = name.clone();
                    std::thread::spawn(move || {
                        let _ = wtm_core::firewall::remove_rule(&name_bg);
                    });
                    state.fw_rules.retain(|r| r.name != name);
                }
            }
        }
    });
}

