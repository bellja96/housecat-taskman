//! Auto-update bar, appearance/window settings helpers, and process details inspector.

use super::*;

/// How often TaskCat asks GitHub for a newer release (every 2 minutes).
pub(super) const UPDATE_CHECK_EVERY: Duration = Duration::from_secs(2 * 60);

/// Automatically starts installing a newly detected release with a Windows
/// Notification Center toast so TaskCat stays up to date without user clicks.
pub(super) fn update_prompt(
    _ctx: &egui::Context,
    data: &Data,
    state: &mut UiState,
    commands: &mut Vec<UiCommand>,
) {
    use crate::backend::UpdateState;
    let release = match &data.update {
        UpdateState::Available(r)
            if state.update_prompt_dismissed_tag.as_deref() != Some(&r.tag) =>
        {
            r
        }
        _ => return,
    };
    if !data.installable || release.msi.is_none() {
        return;
    }
    state.update_prompt_dismissed_tag = Some(release.tag.clone());
    #[cfg(not(test))]
    {
        crate::backend::register_app_id();
        let title = format!("TaskCat Update Starting (v{})", release.version_text());
        let body = "A new version of TaskCat was found and is downloading and installing automatically.";
        crate::backend::show_ephemeral(crate::backend::security_notification(
            &title,
            body,
            state.security_center.settings.quiet_notifications,
        ));
    }
    commands.push(UiCommand::InstallUpdate(release.clone()));
    state.update_started = true;
}

/// A bar above everything when a newer release is out (or being installed).
pub(super) fn update_bar(ui: &mut Ui, data: &Data, state: &mut UiState, commands: &mut Vec<UiCommand>) {
    use crate::backend::UpdateState;
    if let UpdateState::Available(release) | UpdateState::Installing(release) = &data.update {
        state.update_release_page = Some(release.page.clone());
    }
    let release = match &data.update {
        UpdateState::Available(r)
            if !state.update_later && state.skip_version.as_deref() != Some(&r.tag) =>
        {
            r
        }
        UpdateState::Installing(r) => r,
        // Only the failure of an install the user started is worth a bar.
        UpdateState::Failed(e) if state.update_started => {
            egui::Panel::top("update_bar")
                .frame(crate::theme::surface(ui))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        crate::theme::colored(ui, BAD, {
                            crate::i18n::format("The update failed: {0}", std::slice::from_ref(e))
                        });
                        if ui.button(crate::i18n::tr("Dismiss")).clicked() {
                            state.update_started = false;
                        }
                    });
                });
            return;
        }
        _ => return,
    };
    egui::Panel::top("update_bar").frame(crate::theme::surface(ui)).show(ui, |ui| {
        ui.horizontal(|ui| {
            if matches!(data.update, UpdateState::Installing(_)) {
                ui.spinner();
                ui.label({ let __wtm_i18n_0 = &(release.version_text()); crate::i18n::format("Downloading and verifying TaskCat {0}; the installer starts next and TaskCat restarts by itself.", std::slice::from_ref(__wtm_i18n_0)) });
                return;
            }
            ui.label(
                RichText::new({ let __wtm_i18n_0 = &(release.version_text()); let __wtm_i18n_1 = &(env!("CARGO_PKG_VERSION")); crate::i18n::format("⬆ TaskCat {0} is available (you have {1}).", &[__wtm_i18n_0.to_string(), __wtm_i18n_1.to_string()]) })
                .strong()
                .color(crate::theme::text_color(ui, GOOD)),
            );
            if data.installable && release.msi.is_some() {
                if ui
                    .button(RichText::new(crate::i18n::tr("Update now")).strong())
                    .on_hover_text(
                        crate::i18n::tr("Downloads the installer, checks it against its published SHA-256 \
                         and, when this TaskCat is signed, that the same publisher signed it, \
                         installs it (Windows asks for administrator rights) and restarts TaskCat"),
                    )
                    .clicked()
                {
                    commands.push(UiCommand::InstallUpdate(release.clone()));
                    state.update_started = true;
                }
            } else {
                ui.weak("Install via MSI to enable automatic updates");
            }
            if ui.button(crate::i18n::tr("Later")).clicked() {
                state.update_later = true;
            }
            if ui.button(crate::i18n::tr("Skip this version")).clicked() {
                state.skip_version = Some(release.tag.clone());
            }
        });
    });
}

pub(super) fn language_settings(
    ui: &mut Ui,
    state: &mut UiState,
    save: impl Fn(crate::i18n::Language) -> std::io::Result<()>,
) {
    let previous = state.language;
    crate::theme::option_named_by_control(
        ui,
        crate::theme::icon::GLOBE,
        crate::i18n::tr("Language"),
        "",
        |ui| {
            egui::ComboBox::from_id_salt("language")
                .selected_text(state.language.name())
                .width(180.0)
                .show_ui(ui, |ui| {
                    for language in crate::i18n::Language::ALL {
                        crate::theme::choice(ui, &mut state.language, language, language.name());
                    }
                })
                .response
                .widget_info(|| {
                    egui::WidgetInfo::labeled(
                        egui::Role::ComboBox,
                        true,
                        crate::i18n::tr("Language"),
                    )
                });
        },
    );
    if previous != state.language {
        match save(state.language) {
            Ok(()) => {
                state.language_error = None;
                // The frame still runs in the old language's scope.
                let _language = crate::i18n::scope(state.language);
                crate::theme::install_fonts(ui.ctx());
                ui.ctx().request_repaint();
            }
            Err(e) => {
                state.language = previous;
                state.language_error = Some(e.to_string());
            }
        }
    }
    if let Some(error) = &state.language_error {
        crate::theme::colored(
            ui,
            BAD,
            crate::i18n::format("Cannot save language: {0}", std::slice::from_ref(error)),
        );
    }
}

pub(super) fn theme_settings(ui: &mut Ui) {
    crate::theme::option(
        ui,
        crate::theme::icon::COLOR,
        crate::i18n::tr("Theme"),
        "",
        |ui| {
            let mut current = crate::theme::AppTheme::load(ui.ctx());
            for value in [
                crate::theme::AppTheme::System,
                crate::theme::AppTheme::Light,
                crate::theme::AppTheme::Dark,
                crate::theme::AppTheme::Oled,
            ] {
                let label = crate::i18n::tr(value.label_key());
                if crate::theme::choice(ui, &mut current, value, label).changed() {
                    current.apply(ui.ctx());
                }
            }
        },
    );
}

/// Preferences of this window (the service's settings follow below them).
pub(super) fn window_settings(ui: &mut Ui, state: &mut UiState, data: &Data) -> Option<UiCommand> {
    if let Some(status) = data
        .gui_startup
        .as_ref()
        .filter(|s| !s.busy && s.serial != state.startup_serial)
    {
        state.startup_serial = status.serial;
        state.autostart = Some(status.settings.autostart);
        state.prefer_administrator = Some(status.settings.administrator);
        state.startup_error = status.error.clone();
    }
    let mut command = None;
    crate::theme::option_group(ui, crate::i18n::tr("Language and theme"));
    language_settings(ui, state, crate::i18n::save);
    theme_settings(ui);
    crate::theme::option_switch(
        ui,
        crate::theme::icon::MONITOR,
        crate::i18n::tr("Show resource cards above processes"),
        "",
        &mut state.resource_strip,
    );
    crate::theme::option_group(ui, crate::i18n::tr("Window behavior"));
    {
        let a = &mut state.alerts;
        crate::theme::option_named_by_control(
            ui,
            crate::theme::icon::WARNING,
            crate::i18n::tr("Pop up when the CPU stays above"),
            crate::i18n::tr(
                "Shows the busiest apps with one-click fixes before the PC becomes unusable",
            ),
            |ui| {
                ui.add_enabled(
                    a.enabled,
                    egui::Slider::new(&mut a.threshold, 50.0..=100.0)
                        .clamping(egui::SliderClamping::Edits)
                        .percent_affix()
                        .fixed_decimals(0)
                        .text("CPU"),
                );
                ui.label(crate::i18n::tr("for"));
                ui.add_enabled(
                    a.enabled,
                    egui::DragValue::new(&mut a.seconds)
                        .range(1..=120)
                        .suffix(crate::i18n::tr(" s")),
                );
                ui.add_space(8.0);
                ui.label(crate::i18n::tr(if a.enabled { "On" } else { "Off" }));
                crate::theme::switch(
                    ui,
                    &mut a.enabled,
                    crate::i18n::tr("Pop up when the CPU stays above"),
                );
            },
        );
        crate::container_alerts::settings(ui, &mut state.container_alerts);
        state.tray_on_close = true;
        ui.add_enabled_ui(false, |ui| {
            let _ = crate::theme::option_switch(
                ui,
                crate::theme::icon::MINIMIZE,
                crate::i18n::tr("Keep running in the tray when the window is closed (always on)"),
                "",
                &mut state.tray_on_close,
            );
        });
        crate::theme::option_labelled(
            ui,
            crate::theme::icon::VIEW,
            "View mode",
            "Basic shows essential pages and a streamlined Overview; Advanced shows everything.",
            |ui, id| {
                egui::ComboBox::from_id_salt("ui_view_mode")
                    .width(220.0)
                    .selected_text(match state.ui_mode {
                        UiMode::Basic => "Basic",
                        UiMode::Advanced => "Advanced",
                    })
                    .show_ui(ui, |ui| {
                        if ui
                            .selectable_label(state.ui_mode == UiMode::Basic, "Basic")
                            .clicked()
                        {
                            state.ui_mode = UiMode::Basic;
                            if !state.tab.visible_in_basic() {
                                state.tab = Tab::Overview;
                            }
                        }
                        if ui
                            .selectable_label(state.ui_mode == UiMode::Advanced, "Advanced")
                            .clicked()
                        {
                            state.ui_mode = UiMode::Advanced;
                        }
                    })
                    .response
                    .labelled_by(id);
            },
        );
        crate::theme::option_labelled(
            ui,
            crate::theme::icon::VIEW,
            crate::i18n::tr("Default start page"),
            "",
            |ui, id| {
                let name = |tab: Option<Tab>| match tab {
                    None => crate::i18n::tr("Last page used"),
                    Some(t) => NAV
                        .iter()
                        .find(|n| n.0 == t)
                        .map_or("", |n| crate::i18n::tr(n.2)),
                };
                egui::ComboBox::from_id_salt("start_page")
                    .width(220.0)
                    .selected_text(name(state.start_tab))
                    .show_ui(ui, |ui| {
                        for tab in std::iter::once(None).chain(NAV.iter().map(|n| Some(n.0))) {
                            if ui
                                .selectable_label(state.start_tab == tab, name(tab))
                                .clicked()
                            {
                                state.start_tab = tab;
                            }
                        }
                    })
                    .response
                    .labelled_by(id);
            },
        );
        crate::theme::option_switch(
            ui,
            crate::theme::icon::SYNC,
            crate::i18n::tr("Check for updates automatically"),
            "Checks for a newer release at start and every 5 minutes",
            &mut state.check_updates,
        );
        let mut on = true;
        state.autostart = Some(true);
        let mut administrator = true;
        state.prefer_administrator = Some(true);
        let busy = data.gui_startup.as_ref().is_some_and(|s| s.busy);
        ui.add_enabled_ui(!busy, |ui| {
            // Always run elevated and start in tray at sign-in (locked On for security).
            ui.add_enabled_ui(false, |ui| {
                let _ = crate::theme::option_switch(
                    ui,
                    crate::theme::icon::ADMIN,
                    crate::i18n::tr("Always open TaskCat as administrator (always on)"),
                    "",
                    &mut administrator,
                );
                let _ = crate::theme::option_switch(
                    ui,
                    crate::theme::icon::PLAY,
                    crate::i18n::tr("Start TaskCat in the tray when I sign in (always on)"),
                    "",
                    &mut on,
                );
            });
        });
        if busy {
            ui.weak(crate::i18n::tr("Saving startup settings…"));
        }
        if let Some(error) = &state.startup_error {
            crate::theme::colored(
                ui,
                BAD,
                crate::i18n::format(
                    "Startup settings could not be saved: {0}",
                    &[crate::i18n::message_with_detail(error)],
                ),
            );
        }
    }
    use wtm_core::task_manager::State as TaskManager;
    crate::theme::option_group(ui, crate::i18n::tr("Windows Task Manager"));
    let title = crate::i18n::tr("Use TaskCat for Ctrl+Shift+Esc");
    crate::theme::option_named_by_control(
        ui,
        crate::theme::icon::KEYBOARD,
        title,
        crate::i18n::tr("Open TaskCat whenever Windows starts Task Manager. Applies to all users."),
        |ui| {
            let status = data.task_manager.as_ref().and_then(|s| s.as_ref().ok());
            let mut enabled = status == Some(&TaskManager::HousecatTaskMan);
            let allowed = data.elevated
                && !data.task_manager_busy
                && status.is_some_and(|s| *s != TaskManager::Other);
            ui.label(crate::i18n::tr(if enabled { "On" } else { "Off" }));
            if ui
                .add_enabled_ui(allowed, |ui| crate::theme::switch(ui, &mut enabled, title))
                .inner
                .changed()
            {
                command = Some(UiCommand::TaskManager(Some(enabled)));
            }
        },
    );
    // Notes and actions sit under the row, without a box of their own.
    egui::Frame::new()
        .inner_margin(egui::Margin { left: 14, right: 14, top: 2, bottom: 6 })
        .show(ui, |ui| {
            match &data.task_manager {
                Some(Ok(status)) => {
                    if *status == TaskManager::Other {
                        ui.weak(crate::i18n::tr(
                            "Another application currently replaces Task Manager. Restore it there first.",
                        ));
                    }
                    ui.weak(crate::i18n::tr("Requires an administrator-protected installation. Turn this off to restore Windows Task Manager."));
                }
                Some(Err(error)) => {
                    crate::theme::colored(ui, BAD, error);
                }
                None => {
                    ui.weak(crate::i18n::tr("Checking Task Manager integration…"));
                }
            }
            if data.task_manager_busy {
                ui.weak(crate::i18n::tr("Saving Task Manager settings…"));
            }
            if let Some(error) = &data.task_manager_error {
                crate::theme::colored(ui, BAD, crate::i18n::message_with_detail(error));
            }
            ui.horizontal_wrapped(|ui| {
                let failed = matches!(data.task_manager, Some(Err(_)));
                let other = matches!(data.task_manager, Some(Ok(TaskManager::Other)));
                if !data.elevated
                    && data.task_manager.is_some()
                    && !other
                    && ui
                        .button(crate::i18n::tr("Restart as administrator"))
                        .clicked()
                {
                    command = Some(UiCommand::RestartElevated);
                }
                if matches!(data.task_manager, Some(Ok(TaskManager::HousecatTaskMan)))
                    && ui
                        .button(crate::i18n::tr("Open Windows Task Manager once"))
                        .on_hover_text(crate::i18n::tr(
                            "Starts the real Task Manager this time; Ctrl+Shift+Esc still opens TaskCat.",
                        ))
                        .clicked()
                {
                    command = Some(UiCommand::OpenWindowsTaskManager);
                }
                if ui
                    .add_enabled(
                        !data.task_manager_busy,
                        egui::Button::new(crate::i18n::tr(if failed { "Retry" } else { "Refresh" })),
                    )
                    .clicked()
                {
                    command = Some(UiCommand::TaskManager(None));
                }
            });
        });
    {
        let tb_title = crate::i18n::tr("Replace Taskbar right-click → Task Manager");
        let tb_id = egui::Id::unique("taskbar_tm_redirect_cached");
        let tb_err_id = egui::Id::unique("taskbar_tm_redirect_err");
        let mut tb_enabled = ui
            .data(|d| d.get_temp::<bool>(tb_id))
            .unwrap_or_else(wtm_core::task_manager::taskbar_status);
        let status = data.task_manager.as_ref().and_then(|s| s.as_ref().ok());
        let tb_allowed = data.elevated
            && !data.task_manager_busy
            && status.is_some_and(|s| *s != TaskManager::Other);
        crate::theme::option_named_by_control(
            ui,
            crate::theme::icon::PLAY,
            tb_title,
            crate::i18n::tr(
                "Open TaskCat when choosing Task Manager from the taskbar right-click menu. Requires administrator rights and can be reverted at any time.",
            ),
            |ui| {
                ui.label(crate::i18n::tr(if tb_enabled { "On" } else { "Off" }));
                if ui
                    .add_enabled_ui(tb_allowed, |ui| crate::theme::switch(ui, &mut tb_enabled, tb_title))
                    .inner
                    .changed()
                {
                    match wtm_core::task_manager::configure_taskbar_redirect(tb_enabled) {
                        Ok(new_state) => {
                            ui.data_mut(|d| {
                                d.insert_temp(tb_id, new_state);
                                d.remove::<String>(tb_err_id);
                            });
                            command = Some(UiCommand::TaskManager(None));
                        }
                        Err(e) => {
                            ui.data_mut(|d| {
                                d.insert_temp(tb_id, !tb_enabled);
                                d.insert_temp(tb_err_id, e);
                            });
                        }
                    }
                }
            },
        );
        if let Some(err) = ui.data(|d| d.get_temp::<String>(tb_err_id)) {
            crate::theme::colored(ui, BAD, format!("Could not update taskbar redirect: {err}"));
        }
    }
    state.experience.settings(ui);
    command
}

/// How much page content fades while its data is out of date.
pub(super) const STALE_OPACITY: f32 = 0.55;

/// `Some` while the shown data is out of date, with its age when known.
pub(super) fn stale_age(data: &Data, now: Instant) -> Option<Option<Duration>> {
    match data.sample_freshness(now) {
        crate::backend::SampleFreshness::Stale(age) => Some(age),
        _ => None,
    }
}

/// How old the shown data is: secondary text, a warning once out of date.
/// The status bar summary for a narrow window: without the word "Memory"
/// and a unit shared by both amounts, then without the total.
pub(super) fn status_summary_short(cpu: &str, used: &str, total: &str) -> [String; 2] {
    let cpu = format!("CPU {}", crate::i18n::percent(cpu));
    let amount = match (used.rsplit_once(' '), total.rsplit_once(' ')) {
        (Some((number, unit)), Some((_, total_unit))) if unit == total_unit => number,
        _ => used,
    };
    [
        format!("{cpu}   {amount} / {total}"),
        format!("{cpu}   {used}"),
    ]
}

pub(super) fn data_age(ui: &mut Ui, data: &Data, now: Instant) {
    use crate::backend::SampleFreshness;
    let (age, stale) = match data.sample_freshness(now) {
        SampleFreshness::Waiting => {
            ui.weak(crate::i18n::tr("Waiting for monitoring data…"));
            return;
        }
        SampleFreshness::Current(age) => (age, false),
        SampleFreshness::Stale(Some(age)) => (age, true),
        SampleFreshness::Stale(None) => return,
    };
    let text = crate::i18n::format("Data measured {0}s ago", &[age.as_secs().to_string()]);
    if stale {
        crate::theme::colored(ui, WARN, text);
    } else {
        ui.weak(text);
    }
}

/// A full-width warning while the data is out of date, with the reason.
pub(super) fn stale_banner(ui: &mut Ui, data: &Data, now: Instant) {
    if stale_age(data, now).is_none() {
        return;
    }
    ui.add_space(0.0);
    crate::theme::strip(ui, WARN, |ui| {
        ui.horizontal_wrapped(|ui| {
            let color = crate::theme::text_color(ui, WARN);
            ui.label(RichText::new("⚠").size(16.0).color(color));
            ui.label(
                RichText::new(crate::i18n::tr("Monitoring data is out of date"))
                    .size(16.0)
                    .color(color),
            )
            .on_hover_text(crate::i18n::tr("Displayed values remain from the last received sample. They do not indicate current activity."));
        });
        if let Some(error) = &data.sample_error {
            ui.label(crate::i18n::message(error).as_ref());
        }
    });
}

/// Keys that work on every page: Ctrl+Tab and Ctrl+Shift+Tab go through
/// the pages, Esc closes the process details.
pub(super) fn shortcuts(ctx: &egui::Context, state: &mut UiState) {
    let blocked = egui::Popup::is_any_open(ctx) || ctx.memory(|m| m.top_modal_layer().is_some());
    if blocked {
        return;
    }
    // egui's shortcut matching tolerates extra modifiers: preserve Ctrl+Shift+K
    // for the existing panic confirmation instead of consuming it here.
    if ctx.input_mut(|i| {
        !i.modifiers.shift
            && !i.modifiers.alt
            && i.consume_key(egui::Modifiers::COMMAND, egui::Key::K)
    }) {
        state.quick_navigation.show();
        return;
    }
    let step = ctx.input_mut(|i| {
        if i.consume_key(
            egui::Modifiers::COMMAND | egui::Modifiers::SHIFT,
            egui::Key::Tab,
        ) {
            Some(NAV.len() - 1)
        } else if i.consume_key(egui::Modifiers::COMMAND, egui::Key::Tab) {
            Some(1)
        } else {
            None
        }
    });
    if let Some(step) = step
        && let Some(i) = NAV.iter().position(|n| n.0 == state.tab)
    {
        state.tab = NAV[(i + step) % NAV.len()].0;
    }
    if state.tab == Tab::Processes
        && state.processes.selected.is_some()
        && !ctx.text_edit_focused()
        && ctx.input(|i| i.key_pressed(egui::Key::Escape))
    {
        state.processes.selected = None;
    }
}

/// The connection in the status bar; a warning while no data arrives.
/// `problem`: why there is no service connection, for `Mode::Local`.
pub(super) fn mode_badge(
    ui: &mut Ui,
    mode: Mode,
    problem: crate::backend::ServiceProblem,
    stale: Option<Option<Duration>>,
) {
    use crate::backend::ServiceProblem;
    let (text, color, hover) = match mode {
        Mode::Starting => {
            ui.weak(crate::i18n::tr("○ Starting"))
                .on_hover_text(crate::i18n::tr("Collecting data…"));
            return;
        }
        Mode::Service {
            verified: false, ..
        } => (
            crate::i18n::tr("● Console instance"),
            WARN,
            crate::i18n::tr(
                "Connected to a TaskCat engine that is not the installed service (e.g. `wtm-service console`).",
            ),
        ),
        Mode::Service { admin: true, .. } => (
            crate::i18n::tr("● Service"),
            GOOD,
            crate::i18n::tr("Connected to the TaskCat service with full control."),
        ),
        Mode::Service { admin: false, .. } => (
            crate::i18n::tr("● Service (read-only)"),
            WARN,
            crate::i18n::tr(
                "Connected to the service. Run TaskCat as administrator to send commands through it; until then actions use your own rights.",
            ),
        ),
        Mode::Local => (
            crate::i18n::tr("○ Local"),
            WARN,
            match problem {
                ServiceProblem::NotRunning => crate::i18n::tr(
                    "The TaskCat service is not running. Monitoring and actions use this window's own rights.",
                ),
                ServiceProblem::Older => crate::i18n::tr(
                    "The TaskCat service is an older version this window cannot talk to; update it. Monitoring and actions use this window's own rights.",
                ),
                ServiceProblem::Newer => crate::i18n::tr(
                    "The TaskCat service is newer than this window; restart TaskCat to use it. Until then monitoring and actions use this window's own rights.",
                ),
                ServiceProblem::Impostor => crate::i18n::tr(
                    "Another program answers in place of the TaskCat service, so it is not used. Monitoring and actions use this window's own rights.",
                ),
            },
        ),
    };
    let (text, color) = match stale {
        None => (text.to_owned(), crate::theme::text_color(ui, color)),
        Some(age) => (
            match age {
                Some(age) => crate::i18n::format(
                    "{0} · no data for {1} s",
                    &[text.to_owned(), age.as_secs().to_string()],
                ),
                None => crate::i18n::format("{0} · no data", &[text.to_owned()]),
            },
            crate::theme::text_color(ui, WARN),
        ),
    };
    ui.label(RichText::new(text).color(color))
        .on_hover_text(hover);
}

pub(super) fn uptime(start: Option<SystemTime>) -> String {
    let Some(secs) = start
        .and_then(|s| SystemTime::now().duration_since(s).ok())
        .map(|d| d.as_secs())
    else {
        return "n/a".into();
    };
    if crate::i18n::Language::current() != crate::i18n::Language::English {
        return crate::i18n::duration(Duration::from_secs(secs));
    }
    let (d, h, m, s) = (secs / 86_400, secs / 3600 % 24, secs / 60 % 60, secs % 60);
    if d > 0 {
        format!("{d}d {h:02}h {m:02}m")
    } else {
        format!("{h}h {m:02}m {s:02}s")
    }
}

/// Why the program does not respond: its hung window and, on request, what
/// its threads wait for.
pub(super) fn diagnostics(ui: &mut Ui, data: &Data, sel: &ProcessRef, intents: &mut Vec<Intent>) {
    ui.add_space(0.0);
    ui.strong(crate::i18n::tr("Diagnostics"));
    if let Some(title) = data.hung.get(&sel.pid) {
        crate::theme::colored(
            ui,
            BAD,
            crate::i18n::format("Not responding: \"{0}\"", std::slice::from_ref(title)),
        );
    }
    let report = data.wait_report.as_ref().filter(|(r, _)| r == sel);
    let running = report.is_some_and(|(_, r)| r.is_none());
    let ending = data.end_report.as_ref().filter(|(r, _)| r == sel);
    let checking = ending.is_some_and(|(_, r)| r.is_none());
    ui.horizontal_wrapped(|ui| {
        if ui
            .add_enabled(
                !running,
                egui::Button::new(crate::i18n::tr("Analyze wait chain")),
            )
            .on_hover_text(crate::i18n::tr(
                "What the program's blocked threads are waiting for, across processes",
            ))
            .clicked()
        {
            intents.push(Intent::WaitChain(sel.clone()));
        }
        if ui
            .add_enabled(
                !checking,
                egui::Button::new(crate::i18n::tr("Why won't it end?")),
            )
            .on_hover_text(crate::i18n::tr(
                "Protection, drivers that block ending it, and who still holds it open",
            ))
            .clicked()
        {
            intents.push(Intent::WhyAlive(sel.clone()));
        }
        let modules = data.modules.as_ref().filter(|(r, _)| r == sel);
        if ui
            .add_enabled(
                !modules.is_some_and(|(_, m)| m.is_none()),
                egui::Button::new(crate::i18n::tr("Modules")),
            )
            .on_hover_text(crate::i18n::tr(
                "The DLLs it has loaded and who signed each one",
            ))
            .clicked()
        {
            intents.push(Intent::Modules(sel.clone()));
        }
        let security = data.security.as_ref().filter(|(r, _)| r == sel);
        if ui
            .add_enabled(
                !security.is_some_and(|(_, t)| t.is_none()),
                egui::Button::new(crate::i18n::tr("Security")),
            )
            .on_hover_text(crate::i18n::tr(
                "The account, groups and privileges it runs with",
            ))
            .clicked()
        {
            intents.push(Intent::Security(Some(sel.clone())));
        }
        let environment = data.environment.as_ref().filter(|(r, _)| r == sel);
        if ui
            .add_enabled(
                !environment.is_some_and(|(_, v)| v.is_none()),
                egui::Button::new(crate::i18n::tr("Environment")),
            )
            .on_hover_text(crate::i18n::tr(
                "Its environment variables, read with this window's rights",
            ))
            .clicked()
        {
            intents.push(Intent::Environment(Some(sel.clone())));
        }
        let handles = data.handles.as_ref().filter(|(r, _)| r == sel);
        if ui
            .add_enabled(
                !handles.is_some_and(|(_, h)| h.is_none()),
                egui::Button::new(crate::i18n::tr("Handles")),
            )
            .on_hover_text(crate::i18n::tr(
                "The files, registry keys and other objects it has open",
            ))
            .clicked()
        {
            intents.push(Intent::Handles(Some(sel.clone())));
        }
        let windows = data.windows.as_ref().filter(|(r, _)| r == sel);
        if ui
            .add_enabled(
                !windows.is_some_and(|(_, w)| w.is_none()),
                egui::Button::new(crate::i18n::tr("Windows")),
            )
            .on_hover_text(crate::i18n::tr(
                "Its top-level windows on this desktop, and switching to one",
            ))
            .clicked()
        {
            intents.push(Intent::Windows(Some(sel.clone())));
        }
        let memory_map = data.memory_map.as_ref().filter(|(r, _)| r == sel);
        if ui
            .add_enabled(
                !memory_map.is_some_and(|(_, m)| m.is_none()),
                egui::Button::new(crate::i18n::tr("Memory map")),
            )
            .on_hover_text(crate::i18n::tr(
                "Its address space by allocation: programs and DLLs, mapped files and private memory",
            ))
            .clicked()
        {
            intents.push(Intent::MemoryMap(Some(sel.clone())));
        }
        let threads_open = data.threads.as_ref().is_some_and(|p| p.target == *sel);
        if ui
            .add_enabled(!threads_open, egui::Button::new(crate::i18n::tr("Threads")))
            .on_hover_text(crate::i18n::tr(
                "Each thread's CPU, start address, priority and state, updated every second",
            ))
            .clicked()
        {
            intents.push(Intent::Threads(Some(sel.clone())));
        }
        if ui
            .button(crate::i18n::tr("Ask AI about it"))
            .on_hover_text(crate::i18n::tr(
                "What it is, whether it is safe and whether to end it, from your AI provider",
            ))
            .clicked()
        {
            intents.push(Intent::AskAi(sel.clone()));
        }
    });
    match data
        .modules
        .as_ref()
        .filter(|(r, _)| r == sel)
        .map(|(_, m)| m)
    {
        Some(None) => {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(crate::i18n::tr("Reading modules and checking signatures…"));
            });
        }
        Some(Some(Err(e))) => {
            crate::theme::colored(ui, BAD, e);
        }
        Some(Some(Ok(list))) => modules_list(ui, list),
        None => {}
    }
    crate::security_view::show(ui, data, sel, intents);
    crate::environment_view::show(ui, data, sel, intents);
    crate::handles_view::show(ui, data, sel, intents);
    crate::windows_view::show(ui, data, sel, intents);
    crate::memory_map_view::show(ui, data, sel, intents);
    match ending.map(|(_, r)| r) {
        Some(None) => {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(crate::i18n::tr("Checking…"));
            });
        }
        Some(Some(Err(e))) => {
            crate::theme::colored(ui, BAD, e);
        }
        Some(Some(Ok(r))) => end_report(ui, r, data.elevated),
        None => {}
    }
    match report.map(|(_, r)| r) {
        Some(None) => {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(crate::i18n::tr("Analyzing…"));
            });
        }
        Some(Some(Err(e))) => {
            crate::theme::colored(ui, BAD, e);
        }
        Some(Some(Ok(r))) => wait_report(ui, r),
        None => {}
    }
    crate::threads_view::show(ui, data, sel, intents);
}

/// Unsigned and invalid modules first: they are the ones worth a look.
pub(super) fn modules_list(ui: &mut Ui, list: &[(wtm_core::Module, wtm_core::Signature)]) {
    use wtm_core::Signature;
    let rank = |s: &Signature| match s {
        Signature::Invalid(_) => 0,
        Signature::Unsigned => 1,
        Signature::Signed { .. } => 2,
    };
    let mut sorted: Vec<_> = list.iter().collect();
    sorted.sort_by_key(|(m, s)| (rank(s), m.name.to_lowercase()));
    let unsigned = list.iter().filter(|(_, s)| rank(s) == 1).count();
    let invalid = list.iter().filter(|(_, s)| rank(s) == 0).count();
    ui.label(crate::i18n::format(
        "{0} modules: {1} unsigned, {2} with an invalid signature",
        &[
            list.len().to_string(),
            unsigned.to_string(),
            invalid.to_string(),
        ],
    ));
    egui::ScrollArea::vertical()
        .id_salt("modules_list")
        .max_height(260.0)
        .show(ui, |ui| {
            for (m, s) in sorted {
                let (risk_level, risk_reason) =
                    wtm_core::risk::assess_process_risk(&m.name, &m.path, Some(s));
                let (color, state) = match s {
                    Signature::Invalid(e) => (
                        crate::theme::text_color(ui, BAD),
                        crate::i18n::format("invalid signature: {0}", std::slice::from_ref(e)),
                    ),
                    _ if risk_level == wtm_core::risk::RiskLevel::Suspicious => {
                        (crate::theme::text_color(ui, BAD), risk_reason)
                    }
                    Signature::Unsigned => (
                        crate::theme::text_color(ui, WARN),
                        crate::i18n::tr("unsigned").to_owned(),
                    ),
                    Signature::Signed { signer, .. } => (
                        ui.visuals().weak_text_color(),
                        signer
                            .clone()
                            .unwrap_or_else(|| crate::i18n::tr("signed").to_owned()),
                    ),
                };
                ui.horizontal(|ui| {
                    ui.label(RichText::new(&m.name).small().strong())
                        .on_hover_text(&m.path);
                    ui.label(RichText::new(state).small().color(color));
                });
            }
        });
}

/// The reasons a process stays, most decisive first.
pub(crate) fn end_reasons(r: &wtm_core::EndReport, elevated: bool) -> Vec<(bool, String)> {
    let mut out = Vec::new();
    if r.deleting || r.exited {
        let holders: Vec<String> = r
            .holders
            .iter()
            .take(5)
            .map(|h| {
                crate::i18n::format(
                    "{0} (PID {1}, {2} handles)",
                    &[h.name.clone(), h.pid.to_string(), h.handles.to_string()],
                )
            })
            .collect();
        out.push((
            true,
            if holders.is_empty() {
                crate::i18n::format(
                    "Windows is already ending it ({0} threads left) and cannot remove it yet.",
                    &[r.threads.to_string()],
                )
            } else {
                crate::i18n::format(
                    "Windows is already ending it, but these keep it open: {0}. Closing them lets it go.",
                    &[holders.join(", ")],
                )
            },
        ));
    }
    if r.critical {
        out.push((
            true,
            crate::i18n::tr("It is a critical system process: ending it would stop Windows.")
                .into(),
        ));
    }
    if let Some(p) = &r.protection {
        out.push((
            true,
            crate::i18n::format(
                "Windows protects it ({0}); no program may end it.",
                std::slice::from_ref(p),
            ),
        ));
    }
    if r.can_end == Some(false) {
        let guards: Vec<String> = r
            .guards
            .iter()
            .map(|(_, product)| product.clone())
            .collect();
        out.push((
            true,
            if guards.is_empty() {
                crate::i18n::tr(
                    "The right to end it is withheld, usually by a security or anti-cheat driver.",
                )
                .into()
            } else {
                crate::i18n::format(
                    "The right to end it is withheld; loaded drivers known to do this: {0}.",
                    &[guards.join(", ")],
                )
            },
        ));
    }
    if let Some(e) = &r.open_error {
        out.push((
            true,
            if elevated {
                crate::i18n::format("It cannot be opened to end it: {0}", std::slice::from_ref(e))
            } else {
                crate::i18n::format(
                    "It cannot be opened to end it: {0}. Restart TaskCat as administrator and try again.",
                    std::slice::from_ref(e),
                )
            },
        ));
    }
    if out.is_empty() {
        out.push((
            false,
            crate::i18n::tr("Nothing stops it: it can be ended normally.").into(),
        ));
    }
    if !r.holders_known && !elevated {
        out.push((
            false,
            crate::i18n::tr("Run as administrator to also see which programs hold it open.").into(),
        ));
    }
    out
}

pub(super) fn end_report(ui: &mut Ui, r: &wtm_core::EndReport, elevated: bool) {
    for (problem, text) in end_reasons(r, elevated) {
        if problem {
            crate::theme::colored(ui, BAD, text);
        } else {
            ui.label(text);
        }
    }
}

pub(super) fn wait_report(ui: &mut Ui, r: &wtm_core::WaitReport) {
    // Zero counts from an analysis that never ran would read as "nothing
    // is blocked", just when a program hangs.
    if r.busy {
        crate::theme::colored(
            ui,
            WARN,
            crate::i18n::tr(
                "Earlier analyses are still waiting on programs that do not answer. Try again in a minute.",
            ),
        );
        return;
    }
    if r.deadlocked() {
        crate::theme::colored(
            ui,
            BAD,
            crate::i18n::tr("Deadlock: threads wait for each other and will never continue."),
        );
    }
    ui.weak(crate::i18n::format(
        "{0} threads, {1} blocked, {2} with a wait chain",
        &[
            r.threads.to_string(),
            r.analyzed.to_string(),
            r.chains.len().to_string(),
        ],
    ));
    if r.skipped > 0 {
        ui.weak(crate::i18n::format(
            "{0} threads could not be analyzed in time",
            &[r.skipped.to_string()],
        ));
    } else if !r.complete {
        ui.weak(crate::i18n::tr(
            "The analysis stopped before it finished; these counts are partial.",
        ));
    }
    for chain in r.chains.iter().take(12) {
        let text: Vec<String> = chain.links.iter().map(link_text).collect();
        let mut line = RichText::new(text.join("  →  ")).small().monospace();
        if chain.cycle {
            line = line.color(crate::theme::text_color(ui, BAD));
        }
        ui.label(line);
    }
}

pub(super) fn link_text(link: &wtm_core::Link) -> String {
    use wtm_core::{Link, LinkStatus, WaitKind};
    match link {
        Link::Thread { pid, tid, status } => {
            let state = match status {
                LinkStatus::Blocked => crate::i18n::tr("blocked"),
                LinkStatus::Running => crate::i18n::tr("running"),
                LinkStatus::NoAccess => crate::i18n::tr("no access"),
                _ => "",
            };
            crate::i18n::format(
                "thread {0} (PID {1}) {2}",
                &[tid.to_string(), pid.to_string(), state.to_owned()],
            )
            .trim_end()
            .to_owned()
        }
        Link::Object { kind, name, .. } => {
            let kind = match kind {
                WaitKind::CriticalSection => crate::i18n::tr("critical section"),
                WaitKind::SendMessage => crate::i18n::tr("window message"),
                WaitKind::Mutex => crate::i18n::tr("mutex"),
                WaitKind::Alpc => "ALPC",
                WaitKind::Com => "COM",
                WaitKind::Thread => crate::i18n::tr("thread exit"),
                WaitKind::Process => crate::i18n::tr("process exit"),
                WaitKind::ComActivation => crate::i18n::tr("COM activation"),
                WaitKind::Socket => crate::i18n::tr("network socket"),
                WaitKind::Smb => crate::i18n::tr("network share (SMB)"),
                WaitKind::Unknown => crate::i18n::tr("unknown"),
            };
            if name.is_empty() {
                kind.to_owned()
            } else {
                format!("{kind} \"{name}\"")
            }
        }
    }
}

pub(super) fn details_panel(
    ui: &mut Ui,
    data: &Data,
    snap: &Snapshot,
    sel: &ProcessRef,
    intents: &mut Vec<Intent>,
) {
    ui.label(
        RichText::new(crate::i18n::tr("Process inspector"))
            .small()
            .color(crate::theme::text_color(ui, crate::theme::ACCENT)),
    );
    ui.add_space(0.0);
    let heading = ui.heading(&sel.name).interact(egui::Sense::click());
    let Some(p) = snap
        .processes
        .iter()
        .find(|p| p.pid == sel.pid && p.create_time == sel.create_time)
    else {
        crate::theme::colored(ui, WARN, crate::i18n::tr("This process has exited."));
        return;
    };

    crate::context_actions::menu(
        &heading,
        ("process-inspector", sel.pid, sel.create_time),
        |ui| {
            crate::context_actions::copy(ui, "PID", || sel.pid.to_string());
            crate::context_actions::copy(ui, crate::i18n::tr("Name"), || sel.name.clone());
            context_menu(
                ui,
                sel,
                snap.system.logical_cpus,
                data.cpu_topology.as_ref(),
                data.hosted_services
                    .get(&sel.pid)
                    .map_or(&[][..], Vec::as_slice),
                intents,
            );
        },
    );
    ui.horizontal_wrapped(|ui| {
        ui.weak(format!("PID {}", p.pid));
        crate::theme::divider(ui);
        ui.weak(uptime(p.start_time()));
        if data.foreground_pid == Some(p.pid) {
            crate::theme::colored(ui, GOOD, crate::i18n::tr("Foreground app"));
        }
    });
    ui.add_space(0.0);
    ui.horizontal_wrapped(|ui| {
        if ui
            .button(
                RichText::new(crate::i18n::tr("End task")).color(crate::theme::text_color(ui, BAD)),
            )
            .clicked()
        {
            intents.push(Intent::Confirm(sel.clone(), Command::Kill));
        }
        ui.menu_button(crate::i18n::tr("More actions"), |ui| {
            context_menu(
                ui,
                sel,
                snap.system.logical_cpus,
                data.cpu_topology.as_ref(),
                data.hosted_services
                    .get(&sel.pid)
                    .map_or(&[][..], Vec::as_slice),
                intents,
            )
        });
        if ui.button(crate::i18n::tr("Open file location")).clicked() {
            intents.push(Intent::OpenLocation(sel.clone()));
        }
        // An icon: as a word it wrapped onto a row of its own in Turkish.
        if crate::theme::icon_button(
            ui,
            true,
            crate::theme::icon::SYNC,
            crate::i18n::tr("Refresh"),
        )
        .clicked()
        {
            intents.push(Intent::Select(sel.clone()));
        }
    });

    ui.add_space(0.0);
    crate::theme::panel(ui, |ui| {
        ui.columns(2, |cols| {
            cols[0].label(RichText::new("CPU").small().weak());
            cols[0].label(
                RichText::new(crate::i18n::percent(format!("{:.1}", p.cpu_percent)))
                    .size(27.0)
                    .color(crate::theme::text_color(&cols[0], crate::theme::CPU)),
            );
            cols[1].label(RichText::new(crate::i18n::tr("Memory")).small().weak());
            cols[1].label(
                RichText::new(format_bytes(p.private_working_set as f64))
                    .size(22.0)
                    .color(crate::theme::text_color(&cols[1], crate::theme::MEMORY)),
            );
        });
        if let Some(h) = data.process_history.get(&(p.pid, p.create_time))
            && h.cpu.len() > 1
        {
            ui.add_space(0.0);
            process_plot(
                ui,
                "proc_cpu",
                PlotUnit::Percent,
                &h.times,
                &[("CPU", &h.cpu, crate::theme::CPU)],
            );
            process_plot(
                ui,
                "proc_mem",
                PlotUnit::Bytes,
                &h.times,
                &[(crate::i18n::tr("Memory"), &h.memory, crate::theme::MEMORY)],
            );
            // As in System Informer: I/O, network and GPU graphs, each once
            // the process has used it in the window, so an idle process
            // keeps a short panel.
            let used = |series: &[&std::collections::VecDeque<f32>]| {
                series.iter().any(|s| s.iter().any(|v| *v > 0.0))
            };
            if used(&[&h.disk_read, &h.disk_write]) {
                process_plot(
                    ui,
                    "proc_disk",
                    PlotUnit::Rate,
                    &h.times,
                    &[
                        (
                            crate::i18n::tr("Disk read"),
                            &h.disk_read,
                            crate::theme::DISK_READ,
                        ),
                        (
                            crate::i18n::tr("Disk write"),
                            &h.disk_write,
                            crate::theme::DISK_WRITE,
                        ),
                    ],
                );
            }
            if used(&[&h.net_rx, &h.net_tx]) {
                process_plot(
                    ui,
                    "proc_net",
                    PlotUnit::Rate,
                    &h.times,
                    &[
                        (
                            crate::i18n::tr("Network receive"),
                            &h.net_rx,
                            crate::theme::NET_RX,
                        ),
                        (
                            crate::i18n::tr("Network send"),
                            &h.net_tx,
                            crate::theme::NET_TX,
                        ),
                    ],
                );
            }
            if used(&[&h.gpu]) {
                process_plot(
                    ui,
                    "proc_gpu",
                    PlotUnit::Percent,
                    &h.times,
                    &[("GPU", &h.gpu, crate::theme::GPU)],
                );
            }
            ui.weak(crate::i18n::tr("Last two minutes"));
        }
    });
    ui.add_space(0.0);

    if let Some((r, Ok(d))) = &data.details
        && r == sel
    {
        if let Some(user) = &d.user {
            ui.add_space(0.0);
            ui.label(crate::i18n::format("User: {0}", std::slice::from_ref(user)));
        }
        if let Some(path) = &d.path {
            ui.add_space(0.0);
            let response = ui.label(RichText::new(path).small().weak());
            crate::context_actions::copy_text(
                &response,
                ("process-path", sel.pid, sel.create_time),
                crate::i18n::tr("Path"),
                path,
            );
        }
        if let Some(cmd) = d.command_line.as_deref().filter(|c| !c.is_empty()) {
            ui.add_space(0.0);
            let response = ui.label(RichText::new(cmd).small().monospace());
            crate::context_actions::copy_text(
                &response,
                ("process-command", sel.pid, sel.create_time),
                crate::i18n::tr("Command line"),
                cmd,
            );
            if ui
                .small_button(crate::i18n::tr("Copy command line"))
                .clicked()
            {
                ui.ctx().copy_text(cmd.to_owned());
            }
        }
    }

    diagnostics(ui, data, sel, intents);

    egui::Grid::new("details_grid")
        .num_columns(2)
        .striped(true)
        .show(ui, |ui| {
            let mut row = |k: &str, v: String| {
                ui.label(k);
                let response = ui.label(&v);
                crate::context_actions::copy_text(
                    &response,
                    ("process-fact", sel.pid, sel.create_time, k),
                    k,
                    &v,
                );
                crate::theme::end_row(ui);
            };
            row("PID", p.pid.to_string());
            row(crate::i18n::tr("Parent PID"), p.parent_pid.to_string());
            row(crate::i18n::tr("Session"), p.session_id.to_string());
            row(crate::i18n::tr("Uptime"), uptime(p.start_time()));
            row("CPU", crate::i18n::percent(format!("{:.1}", p.cpu_percent)));
            row(
                crate::i18n::tr("CPU time"),
                crate::i18n::decimal(format!("{:.1} s", p.cpu_time.as_secs_f64())),
            );
            row(
                crate::i18n::tr("Private working set"),
                format_bytes(p.private_working_set as f64),
            );
            row(
                crate::i18n::tr("Working set"),
                format_bytes(p.working_set as f64),
            );
            row(
                crate::i18n::tr("Commit"),
                format_bytes(p.private_bytes as f64),
            );
            row(
                crate::i18n::tr("Disk read"),
                format!("{}/s", format_bytes(p.io_read_rate)),
            );
            row(
                crate::i18n::tr("Disk write"),
                format!("{}/s", format_bytes(p.io_write_rate)),
            );
            row(
                crate::i18n::tr("Network receive"),
                format!("{}/s", format_bytes(p.net_rx_rate)),
            );
            row(
                crate::i18n::tr("Network send"),
                format!("{}/s", format_bytes(p.net_tx_rate)),
            );
            row(crate::i18n::tr("Threads"), p.thread_count.to_string());
            row(crate::i18n::tr("Handles"), p.handle_count.to_string());
            if let Some(names) = data.hosted_services.get(&sel.pid)
                && !names.is_empty()
            {
                row(crate::i18n::tr("Services"), names.join(", "));
            }
            if let Some(level) = data
                .facts
                .get(&(sel.pid, sel.create_time))
                .and_then(|f| f.integrity)
            {
                row(
                    crate::i18n::tr("Integrity"),
                    crate::processes::integrity_label(level),
                );
            }

            match &data.details {
                Some((r, Ok(d))) if r == sel => {
                    let na = || "n/a".to_owned();
                    row(
                        crate::i18n::tr("Priority"),
                        d.priority
                            .map_or_else(na, |p| crate::processes::priority_label(p).into()),
                    );
                    row(
                        crate::i18n::tr("Efficiency"),
                        d.eco_qos
                            .map_or_else(na, |e| crate::processes::eco_label(e).into()),
                    );
                    row(
                        crate::i18n::tr("Affinity"),
                        d.affinity.map_or_else(na, |(m, s)| {
                            let __wtm_i18n_0 = &(m.count_ones());
                            let __wtm_i18n_1 = &(s.count_ones());
                            crate::i18n::format(
                                "{0} of {1} CPUs",
                                &[format!("{}", __wtm_i18n_0), format!("{}", __wtm_i18n_1)],
                            )
                        }),
                    );
                    row(
                        crate::i18n::tr("Critical"),
                        d.critical.map_or_else(na, |c| {
                            crate::i18n::tr(if c { "yes" } else { "no" }).into()
                        }),
                    );
                    row(
                        crate::i18n::tr("Protected"),
                        d.protected
                            .clone()
                            .unwrap_or_else(|| crate::i18n::tr("no").into()),
                    );
                }
                Some((r, Err(e))) if r == sel => row(crate::i18n::tr("Details"), e.clone()),
                _ => row(
                    crate::i18n::tr("Details"),
                    crate::i18n::tr("loading…").into(),
                ),
            }
        });
    if let Some((r, Ok(d))) = &data.details
        && r == sel
        && let Some((mask, system)) = d.affinity
        && system != 0
    {
        affinity_editor(ui, sel, mask, system, intents);
    }

    if let Some(Ok(conns)) = &data.connections {
        let uses: Vec<_> = wtm_core::ports::port_uses(conns)
            .into_iter()
            .filter(|u| u.pid == p.pid)
            .collect();
        if !uses.is_empty() {
            ui.add_space(0.0);
            ui.label(RichText::new(crate::i18n::tr("Listening on")).strong());
            for u in &uses {
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        RichText::new(format!(
                            "{} {}",
                            format!("{:?}", u.protocol).to_uppercase(),
                            u.port
                        ))
                        .monospace(),
                    );
                    if let Some(k) = u.known() {
                        ui.weak(k.service);
                    }
                    ui.weak(crate::i18n::tr(u.exposure().label()));
                });
            }
            if ui.small_button(crate::i18n::tr("Show in Ports")).clicked() {
                intents.push(Intent::ShowPorts);
            }
        }
    }
}

