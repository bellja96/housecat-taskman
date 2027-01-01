//! Emergency Panic confirmation dialog (`Ctrl+Shift+K`) for ending processes
//! matching `[[kill]]` entries in `config.toml`.

use eframe::egui::{self, RichText};
use wtm_core::control::ProcessRef;
use wtm_ipc::Command;

use crate::backend::Data;
use crate::processes::Intent;
use crate::theme::{BAD, right};

/// A process the panic button would end.
#[derive(Debug, Clone, PartialEq)]
pub struct Target {
    pub process: ProcessRef,
    pub cpu: f32,
    /// The kill-list entry that matched, as a label.
    pub entry: String,
    /// Started by a matching process.
    pub child: bool,
}

/// What the panic button ends right now.
pub fn targets(data: &Data) -> Vec<Target> {
    let Some(snap) = &data.snapshot else {
        return Vec::new();
    };
    let lines = &data.command_lines;
    wtm_policy::panic_targets(&data.kill_list, &snap.processes, &mut |p| {
        lines.get(&(p.pid, p.create_time)).cloned()
    })
    .into_iter()
    .map(|t| Target {
        process: ProcessRef::from(t.process),
        cpu: if t.process.cpu_percent.is_finite() && t.process.cpu_percent >= 0.0 {
            t.process.cpu_percent
        } else {
            0.0
        },
        entry: data.kill_list[t.entry].label(),
        child: t.child,
    })
    .collect()
}

/// The panic confirmation: lists what will be ended. One click ends it all.
pub fn panic_dialog(ctx: &egui::Context, data: &Data, open: &mut bool, intents: &mut Vec<Intent>) {
    if !*open {
        return;
    }
    let targets = targets(data);
    let modal = egui::Modal::new(egui::Id::unique("panic"))
        .frame(crate::theme::dialog_frame(ctx))
        .show(ctx, |ui| {
            ui.set_width(620.0);
            ui.label(
                RichText::new(crate::i18n::tr("🚨 Panic: end the kill list"))
                    .size(22.0)
                    .color(crate::theme::text_color(ui, BAD)),
            );
            if targets.is_empty() {
                ui.label(crate::i18n::tr(
                    "Nothing on the kill list is running right now.",
                ));
                if ui.button(crate::i18n::tr("Close")).clicked() {
                    *open = false;
                }
                return;
            }
            ui.label({
                let __wtm_i18n_0 = &(targets.len());
                crate::i18n::format(
                    "These {0} processes will be ended immediately. Unsaved work in them is lost.",
                    &[format!("{}", __wtm_i18n_0)],
                )
            });
            ui.add_space(0.0);
            egui::ScrollArea::vertical().max_height(320.0).show(ui, |ui| {
                egui::Grid::new("panic_targets")
                    .num_columns(4)
                    .striped(true)
                    .show(ui, |ui| {
                        ui.strong(crate::i18n::tr("Process"));
                        for h in ["PID", "CPU"] {
                            right(ui, RichText::new(h).strong());
                        }
                        ui.strong(crate::i18n::tr("Kill-list entry"));
                        crate::theme::end_row(ui);
                        for t in &targets {
                            let name = if t.child {
                                format!("  └ {}", t.process.name)
                            } else {
                                t.process.name.clone()
                            };
                            ui.label(name);
                            right(ui, t.process.pid.to_string());
                            let cpu = if t.cpu.is_finite() && t.cpu >= 0.0 {
                                t.cpu
                            } else {
                                0.0
                            };
                            right(ui, crate::i18n::percent(format!("{cpu:.1}")));
                            ui.weak(&t.entry);
                            crate::theme::end_row(ui);
                        }
                    });
            });
            ui.add_space(0.0);
            ui.horizontal(|ui| {
                if ui
                    .button(
                        RichText::new({
                            let __wtm_i18n_0 = &(targets.len());
                            crate::i18n::format(
                                "End {0} processes now",
                                &[format!("{}", __wtm_i18n_0)],
                            )
                        })
                        .strong()
                        .color(crate::theme::text_color(ui, BAD)),
                    )
                    .clicked()
                {
                    intents.extend(
                        targets
                            .iter()
                            .map(|t| Intent::Command(t.process.clone(), Command::Kill)),
                    );
                    *open = false;
                }
                if ui.button(crate::i18n::tr("Cancel")).clicked() {
                    *open = false;
                }
            });
        });
    if modal.should_close() {
        *open = false;
    }
}
