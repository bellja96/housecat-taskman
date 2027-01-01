//! Settings → Discord Alerts: outbound channel webhook URL and alert filters.

use eframe::egui::{self, RichText, Ui};
use wtm_policy::{DiscordConfig, webhook_url_looks_valid};

use crate::backend::{Data, Mode, NO_DISCORD, Panel, ServiceProblem, UiCommand, service_problem};
use crate::theme::{ACCENT, BAD, GOOD, WARN, icon};

const FIELD_WIDTH: f32 = 380.0;

#[derive(Debug, Default)]
pub struct DiscordView {
    form: Option<DiscordConfig>,
    original: Option<DiscordConfig>,
    show_url: bool,
    requested: bool,
    session: u64,
}

impl DiscordView {
    fn edited(&self) -> Option<Result<DiscordConfig, String>> {
        let form = self.form.as_ref()?;
        let cfg = DiscordConfig {
            webhook_url: form.webhook_url.trim().to_owned(),
            ..form.clone()
        };
        Some(cfg.validate().map(|()| cfg))
    }
}

/// Renders the `Settings → Discord Alerts` configuration page.
pub fn discord(ui: &mut Ui, data: &Data, view: &mut DiscordView) -> Vec<UiCommand> {
    if view.session != data.service_session
        || !matches!(data.mode, Mode::Service { admin: true, .. })
    {
        *view = DiscordView {
            session: data.service_session,
            ..DiscordView::default()
        };
    }
    let mut commands = Vec::new();
    crate::theme::option_group(ui, "🔔 Discord Webhook Alerts");
    ui.scope(|ui| {
        ui.weak(
            "Send security detections and system resource alerts straight to a Discord channel using a standard Discord Webhook URL.",
        );
        ui.add_space(4.0);

        match data.mode {
            Mode::Service { admin: true, .. } => {}
            Mode::Service { admin: false, .. } => {
                ui.horizontal(|ui| {
                    ui.colored_label(
                        crate::theme::text_color(ui, WARN),
                        "Configuring Discord webhook alerts requires administrator rights.",
                    );
                    if ui.small_button("Restart as administrator").clicked() {
                        commands.push(UiCommand::RestartElevated);
                    }
                });
                return;
            }
            Mode::Starting | Mode::Local => {
                let error = data.service_error.as_deref();
                let warning = match service_problem(error) {
                    ServiceProblem::NotRunning => {
                        "Discord alerts run in the TaskCat background service, which is not running. Install TaskCat with the MSI to enable 24/7 Discord alerts."
                            .to_owned()
                    }
                    problem => problem.describe(NO_DISCORD, error),
                };
                ui.colored_label(crate::theme::text_color(ui, WARN), warning);
                return;
            }
        }

        match &data.discord {
            None => {
                if !view.requested {
                    view.requested = true;
                    commands.push(UiCommand::Load(Panel::Discord));
                }
                crate::theme::loading(ui, "Loading Discord alert settings…");
                return;
            }
            Some(Err(e)) => {
                ui.colored_label(crate::theme::text_color(ui, BAD), e);
                if ui.button("Retry").clicked() {
                    commands.push(UiCommand::Load(Panel::Discord));
                }
                return;
            }
            Some(Ok(saved)) => {
                if view.original.as_ref() != Some(saved) {
                    view.form = Some(saved.clone());
                    view.original = Some(saved.clone());
                }
            }
        }

        egui::Frame::new()
            .fill(ACCENT.gamma_multiply(0.08))
            .stroke(egui::Stroke::new(1.0, ACCENT.gamma_multiply(0.28)))
            .corner_radius(8.0)
            .inner_margin(egui::Margin::same(12))
            .show(ui, |ui| {
                ui.label(RichText::new("Quick setup").strong());
                ui.weak(
                    "1. In Discord, open Channel Settings → Integrations → Webhooks → New Webhook.\n\
                     2. Click Copy Webhook URL, paste it below, and click Save.",
                );
            });
        ui.add_space(4.0);

        let Some(form) = view.form.as_mut() else {
            return;
        };

        crate::theme::option_switch(
            ui,
            icon::POWER,
            "Enable Discord alerts",
            "Post selected TaskCat alerts to your Discord channel in real time",
            &mut form.enabled,
        );

        let show_url = &mut view.show_url;
        crate::theme::option_labelled(
            ui,
            icon::LINK,
            "Channel Webhook URL",
            "Stored privately so only Windows Administrators and the TaskCat service can read it",
            |ui, id| {
                let eye_width = 58.0;
                let height = ui.spacing().interact_size.y;
                let field_w = (FIELD_WIDTH - eye_width - ui.spacing().item_spacing.x)
                    .min((ui.available_width() - eye_width - 12.0).max(140.0));
                ui.add_sized(
                    [field_w, height],
                    egui::TextEdit::singleline(&mut form.webhook_url)
                        .password(!*show_url)
                        .hint_text("https://discord.com/api/webhooks/ID/TOKEN"),
                )
                .labelled_by(id);
                let eye = if *show_url { "Hide" } else { "Show" };
                if ui
                    .add_sized([eye_width, height], egui::Button::new(eye))
                    .on_hover_text("Show or hide the webhook URL")
                    .clicked()
                {
                    *show_url = !*show_url;
                }
            },
        );

        crate::theme::option_switch(
            ui,
            icon::BELL,
            "Security & Data Defence alerts",
            "Malware detections, paused unauthorized login accesses, and tamper defense alerts",
            &mut form.security_alerts,
        );

        crate::theme::option_switch(
            ui,
            icon::SPEED,
            "High resource spike alerts",
            "Sustained CPU or memory overload warnings and automatic background interventions",
            &mut form.performance_alerts,
        );

        crate::theme::option_switch(
            ui,
            icon::GAME,
            "Focus mode transitions",
            "Optional notice when TaskCat switches between Game, Productivity, Media, and General focus",
            &mut form.focus_transitions,
        );

        let trimmed_url = form.webhook_url.trim();
        if !trimmed_url.is_empty() && !webhook_url_looks_valid(trimmed_url) {
            crate::theme::colored(
                ui,
                WARN,
                "This does not look like a Discord webhook URL (https://discord.com/api/webhooks/ID/TOKEN).",
            );
        }

        let edited = view.edited();
        let dirty = match &edited {
            Some(Ok(cfg)) => view.original.as_ref() != Some(cfg),
            _ => true,
        };
        ui.add_space(6.0);
        ui.horizontal_wrapped(|ui| {
            let valid = matches!(edited, Some(Ok(_)));
            if crate::theme::primary_action(ui, valid && dirty, "Save").clicked()
                && let Some(Ok(cfg)) = edited.clone()
            {
                commands.push(UiCommand::SaveDiscord {
                    config: cfg,
                    session: view.session,
                });
            }
            let saved_valid = view
                .original
                .as_ref()
                .is_some_and(|c| webhook_url_looks_valid(&c.webhook_url));
            if ui
                .add_enabled(saved_valid && !dirty, egui::Button::new("Send test alert"))
                .on_hover_text("Posts a test embed to your saved Discord channel webhook")
                .on_disabled_hover_text("Save a valid Discord webhook URL first")
                .clicked()
            {
                commands.push(UiCommand::TestDiscord {
                    session: view.session,
                });
            }
            if !dirty && saved_valid {
                let active = view.original.as_ref().is_some_and(|c| c.enabled);
                crate::theme::colored(
                    ui,
                    if active { GOOD } else { WARN },
                    if active {
                        "✔ Webhook saved and active"
                    } else {
                        "Webhook saved (alerts currently turned off)"
                    },
                );
            }
        });
    });
    commands
}
