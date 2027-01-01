//! Sensors and capability-based cooling. Hardware writes are explicit service
//! requests; editing a curve, changing tabs or restarting never applies one.
use crate::backend::{Data, Mode, Panel, UiCommand};
use crate::i18n::LocalDecimal;
use crate::i18n::PercentAffix;
use eframe::egui::{self, Color32, Pos2, Rect, RichText, Stroke, Ui};
use std::collections::{BTreeMap, HashMap, VecDeque};
use wtm_core::hardware::{HardwareReport, Sensor, SensorKind, unix_ms};
use wtm_policy::{CoolingMode, CoolingProfile, CurvePoint};

#[derive(Default)]
pub struct SensorsView {
    power: crate::power_controls::PowerView,
    pub profiles: HashMap<String, CoolingProfile>,
    search: String,
    filter: Option<SensorKind>,
    show_detailed_sensors: bool,
    observed_at: u64,
    history: HashMap<String, VecDeque<f32>>,
    extremes: HashMap<String, (f32, f32)>,
    confirm: Option<(String, CoolingProfile)>,
}

impl SensorsView {
    #[cfg(feature = "visual-tests")]
    #[cfg(test)]
    pub(crate) fn review_fixture(report: &HardwareReport) -> Self {
        let mut view = Self::default();
        for i in 0..120 {
            let mut sample = report.clone();
            sample.sampled_at_ms = report.sampled_at_ms.saturating_sub((120 - i) * 2000);
            for sensor in &mut sample.sensors {
                sensor.value = sensor
                    .value
                    .map(|v| v * (1.0 + (i as f32 * 0.12).sin() * 0.08));
            }
            view.observe(&sample);
        }
        view.profiles.insert(
            "fan-control".into(),
            CoolingProfile {
                mode: CoolingMode::Curve(CoolingProfile::preset("Balanced")),
                sensor_id: "temp".into(),
                ..Default::default()
            },
        );
        view
    }

    /// Min and max start again from the current readings; the graphs keep
    /// their samples (observing the same sample again added it twice).
    fn reset_extremes(&mut self, report: &HardwareReport) {
        self.extremes = report
            .sensors
            .iter()
            .filter_map(|s| {
                let v = s.value.filter(|v| v.is_finite())?;
                Some((s.id.clone(), (v, v)))
            })
            .collect();
    }

    fn observe(&mut self, report: &HardwareReport) {
        if self.observed_at == report.sampled_at_ms {
            return;
        }
        self.observed_at = report.sampled_at_ms;
        for s in &report.sensors {
            if let Some(value) = s.value.filter(|v| v.is_finite()) {
                let values = self.history.entry(s.id.clone()).or_default();
                values.push_back(value);
                if values.len() > 120 {
                    values.pop_front();
                }
                let (min, max) = self.extremes.entry(s.id.clone()).or_insert((value, value));
                *min = min.min(value);
                *max = max.max(value);
            }
        }
        self.history
            .retain(|id, _| report.sensors.iter().any(|s| s.id == *id));
        self.extremes
            .retain(|id, _| report.sensors.iter().any(|s| s.id == *id));
    }
}

fn colour(kind: SensorKind) -> egui::Color32 {
    match kind {
        SensorKind::Temperature => crate::theme::ACCENT,
        SensorKind::Fan | SensorKind::Control => crate::theme::CPU,
        SensorKind::Power | SensorKind::Voltage => crate::theme::GOOD,
        SensorKind::Clock => crate::theme::MEMORY,
        SensorKind::Load => crate::theme::NET_RX,
    }
}

/// A reading with its unit: fan speeds and clocks in whole numbers.
fn reading(kind: SensorKind, value: f32) -> String {
    match kind {
        SensorKind::Fan | SensorKind::Clock => format!("{value:.0} {}", kind.unit()),
        _ => crate::i18n::decimal(format!("{value:.1} {}", kind.unit())),
    }
}

/// The lowest and highest reading seen, e.g. `48.0 – 61.5 °C`.
fn range(kind: SensorKind, min: f32, max: f32) -> String {
    let digits = match kind {
        SensorKind::Fan | SensorKind::Clock => 0,
        _ => 1,
    };
    crate::i18n::decimal(format!("{min:.digits$} – {max:.digits$} {}", kind.unit()))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ComponentKind {
    Cpu,
    Gpu,
    Disk,
}

impl ComponentKind {
    fn title(self) -> &'static str {
        match self {
            Self::Cpu => "CPU",
            Self::Gpu => "GPU",
            Self::Disk => "Disk",
        }
    }

    fn fallback_color(self) -> Color32 {
        match self {
            Self::Cpu => crate::theme::CPU,
            Self::Gpu => crate::theme::GPU,
            Self::Disk => crate::theme::ACCENT,
        }
    }

    fn thermal_band(self, celsius: f32) -> (&'static str, Color32) {
        let (warm_at, hot_at) = match self {
            Self::Cpu => (65.0, 82.0),
            Self::Gpu => (65.0, 80.0),
            Self::Disk => (50.0, 60.0),
        };
        if celsius >= hot_at {
            ("Hot", crate::theme::BAD)
        } else if celsius >= warm_at {
            ("Warm", crate::theme::WARN)
        } else {
            ("Cool", crate::theme::GOOD)
        }
    }
}

fn is_gpu_sensor(dev: &str, name: &str, id: &str) -> bool {
    dev.contains("gpu")
        || dev.contains("graphics")
        || dev.contains("geforce")
        || dev.contains("radeon")
        || dev.contains("nvidia")
        || dev.contains("rtx")
        || dev.contains("gtx")
        || dev.contains("rx ")
        || dev.contains("intel arc")
        || name.contains("gpu")
        || id.contains("gpu")
}

fn is_disk_sensor(dev: &str, name: &str, id: &str) -> bool {
    if is_gpu_sensor(dev, name, id)
        || dev.contains("cpu")
        || dev.contains("ryzen")
        || dev.contains("core i")
        || dev.contains("core ultra")
    {
        return false;
    }
    dev.contains("nvme")
        || dev.contains("ssd")
        || dev.contains("hdd")
        || dev.contains("disk")
        || dev.contains("drive")
        || dev.contains("storage")
        || dev.contains("samsung")
        || dev.contains("western digital")
        || dev.contains("wd ")
        || dev.contains("wd_")
        || dev.contains("seagate")
        || dev.contains("crucial")
        || dev.contains("kingston")
        || dev.contains("micron")
        || dev.contains("hynix")
        || dev.contains("sandisk")
        || dev.contains("toshiba")
        || dev.contains("sabrent")
        || id.contains("/nvme")
        || id.contains("/hdd")
        || id.contains("/ssd")
        || id.contains("storage")
        || name.contains("nvme")
        || name.contains("drive")
        || name.contains("composite")
}

fn resolve_component_sensor(report: &HardwareReport, kind: ComponentKind) -> Option<&Sensor> {
    let mut best: Option<(u8, f32, &Sensor)> = None;
    for s in &report.sensors {
        if s.kind != SensorKind::Temperature {
            continue;
        }
        let Some(val) = s.value.filter(|v| v.is_finite() && *v > -40.0 && *v < 150.0) else {
            continue;
        };
        let dev = s.device.to_ascii_lowercase();
        let name = s.name.to_ascii_lowercase();
        let id = s.id.to_ascii_lowercase();

        let rank = match kind {
            ComponentKind::Cpu => {
                if name.contains("distance to tjmax")
                    || name.contains("tjmax")
                    || is_gpu_sensor(&dev, &name, &id)
                    || is_disk_sensor(&dev, &name, &id)
                {
                    continue;
                }
                let cpu_like = dev.contains("cpu")
                    || dev.contains("processor")
                    || dev.contains("intel")
                    || dev.contains("amd")
                    || dev.contains("ryzen")
                    || dev.contains("core")
                    || dev.contains("xeon")
                    || dev.contains("epyc")
                    || id.contains("cpu")
                    || name.contains("cpu")
                    || name.contains("package")
                    || name.contains("tctl")
                    || name.contains("tdie")
                    || name.contains("peci")
                    || name.contains("thermal zone");
                if !cpu_like {
                    continue;
                }
                if name.contains("package") || name.contains("tctl") || name.contains("tdie") {
                    0
                } else if name == "core max" || name == "cpu" || name.contains("ccd") || name.contains("peci") {
                    1
                } else if name.contains("average") || name.contains("thermal zone") {
                    2
                } else {
                    3
                }
            }
            ComponentKind::Gpu => {
                if !is_gpu_sensor(&dev, &name, &id) {
                    continue;
                }
                let discrete_bonus = if dev.contains("nvidia")
                    || dev.contains("geforce")
                    || dev.contains("rtx")
                    || dev.contains("gtx")
                    || dev.contains("radeon rx")
                {
                    0
                } else {
                    2
                };
                let sensor_rank = if name.contains("core")
                    || name.contains("package")
                    || name.contains("edge")
                    || name == "gpu"
                {
                    0
                } else {
                    1
                };
                discrete_bonus + sensor_rank
            }
            ComponentKind::Disk => {
                if !is_disk_sensor(&dev, &name, &id) {
                    continue;
                }
                if name.contains("composite") || name.contains("package") || name.contains("temperature") {
                    0
                } else {
                    1
                }
            }
        };

        let replace = match best {
            None => true,
            Some((best_rank, best_val, _)) => {
                rank < best_rank || (rank == best_rank && val > best_val)
            }
        };
        if replace {
            best = Some((rank, val, s));
        }
    }
    best.map(|(_, _, s)| s)
}

/// Custom vector hardware graphic painted with `egui::Painter` for CPU, GPU, and Disk hero boxes.
fn paint_component_graphic(ui: &mut Ui, kind: ComponentKind, color: Color32, size: f32) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(size, size), egui::Sense::hover());
    let p = ui.painter();
    let c = rect.center();

    p.rect_filled(rect, size * 0.22, color.gamma_multiply(0.18));
    p.rect_stroke(
        rect,
        size * 0.22,
        Stroke::new(1.1, color.gamma_multiply(0.48)),
        egui::StrokeKind::Inside,
    );

    let fg = crate::theme::text_color(ui, color);
    let stroke = Stroke::new((size * 0.048).clamp(1.4, 2.2), fg);
    let thin = Stroke::new((size * 0.032).clamp(1.0, 1.5), fg.gamma_multiply(0.8));

    match kind {
        ComponentKind::Cpu => {
            // Processor IHS package + inner silicon die + 4 contact pins per edge
            let body = Rect::from_center_size(c, egui::vec2(size * 0.48, size * 0.48));
            p.rect_stroke(body, size * 0.07, stroke, egui::StrokeKind::Middle);
            let die = Rect::from_center_size(c, egui::vec2(size * 0.24, size * 0.24));
            p.rect_filled(die, size * 0.03, fg.gamma_multiply(0.22));
            p.rect_stroke(die, size * 0.03, thin, egui::StrokeKind::Middle);
            p.line_segment([Pos2::new(die.left(), c.y), Pos2::new(die.right(), c.y)], thin);
            p.line_segment([Pos2::new(c.x, die.top()), Pos2::new(c.x, die.bottom())], thin);

            let pin_len = size * 0.085;
            for step in [-0.15_f32, -0.05, 0.05, 0.15] {
                let dx = c.x + size * step;
                let dy = c.y + size * step;
                // Top & bottom pins
                p.line_segment(
                    [Pos2::new(dx, body.top() - pin_len), Pos2::new(dx, body.top())],
                    thin,
                );
                p.line_segment(
                    [Pos2::new(dx, body.bottom()), Pos2::new(dx, body.bottom() + pin_len)],
                    thin,
                );
                // Left & right pins
                p.line_segment(
                    [Pos2::new(body.left() - pin_len, dy), Pos2::new(body.left(), dy)],
                    thin,
                );
                p.line_segment(
                    [Pos2::new(body.right(), dy), Pos2::new(body.right() + pin_len, dy)],
                    thin,
                );
            }
        }
        ComponentKind::Gpu => {
            // Dual-fan PCIe graphics card shroud + I/O bracket + PCIe gold finger
            let card = Rect::from_center_size(
                Pos2::new(c.x + size * 0.02, c.y - size * 0.02),
                egui::vec2(size * 0.64, size * 0.38),
            );
            p.rect_stroke(card, size * 0.06, stroke, egui::StrokeKind::Middle);
            // Left PCIe I/O bracket
            p.line_segment(
                [
                    Pos2::new(card.left() - size * 0.05, card.top() - size * 0.04),
                    Pos2::new(card.left() - size * 0.05, card.bottom() + size * 0.07),
                ],
                stroke,
            );
            // Bottom PCIe connector strip
            let pcie = Rect::from_min_max(
                Pos2::new(card.left() + size * 0.10, card.bottom()),
                Pos2::new(card.right() - size * 0.10, card.bottom() + size * 0.055),
            );
            p.rect_filled(pcie, 1.5, fg.gamma_multiply(0.55));
            // Dual cooling fans
            let fan_r = size * 0.115;
            for fx in [card.center().x - size * 0.15, card.center().x + size * 0.15] {
                let fc = Pos2::new(fx, card.center().y);
                p.circle_stroke(fc, fan_r, thin);
                p.circle_filled(fc, size * 0.028, fg);
                for (ux, uy) in [(0.7, 0.7), (-0.7, 0.7), (-0.7, -0.7), (0.7, -0.7)] {
                    p.line_segment(
                        [fc, Pos2::new(fc.x + fan_r * 0.82 * ux, fc.y + fan_r * 0.82 * uy)],
                        thin,
                    );
                }
            }
        }
        ComponentKind::Disk => {
            // M.2 NVMe / SSD storage module with M-key connector, controller & NAND chips
            let drive = Rect::from_center_size(c, egui::vec2(size * 0.66, size * 0.36));
            p.rect_stroke(drive, size * 0.06, stroke, egui::StrokeKind::Middle);
            // Left M-key gold edge contacts
            let tab = Rect::from_min_max(
                Pos2::new(drive.left() - size * 0.045, drive.top() + size * 0.07),
                Pos2::new(drive.left(), drive.bottom() - size * 0.07),
            );
            p.rect_filled(tab, 1.5, fg.gamma_multiply(0.65));
            // Controller IC + 2 NAND flash packages
            let ctrl = Rect::from_center_size(
                Pos2::new(drive.left() + size * 0.15, c.y),
                egui::vec2(size * 0.13, size * 0.18),
            );
            p.rect_filled(ctrl, 2.0, fg.gamma_multiply(0.26));
            p.rect_stroke(ctrl, 2.0, thin, egui::StrokeKind::Middle);
            for nx in [drive.left() + size * 0.34, drive.left() + size * 0.50] {
                let nand = Rect::from_center_size(
                    Pos2::new(nx, c.y),
                    egui::vec2(size * 0.12, size * 0.20),
                );
                p.rect_filled(nand, 2.0, fg.gamma_multiply(0.18));
                p.rect_stroke(nand, 2.0, thin, egui::StrokeKind::Middle);
            }
        }
    }
}

fn thermal_pill(ui: &mut Ui, label: &str, color: Color32) {
    egui::Frame::new()
        .fill(color.gamma_multiply(0.18))
        .stroke(Stroke::new(1.0, color.gamma_multiply(0.45)))
        .corner_radius(6.0)
        .inner_margin(egui::Margin::symmetric(8, 2))
        .show(ui, |ui| {
            ui.label(
                RichText::new(label)
                    .size(11.0)
                    .strong()
                    .color(crate::theme::text_color(ui, color)),
            );
        });
}

fn render_component_hero_box(
    ui: &mut Ui,
    report: &HardwareReport,
    view: &SensorsView,
    kind: ComponentKind,
) {
    let dark = ui.visuals().dark_mode;
    let sensor = resolve_component_sensor(report, kind);
    let val = sensor.and_then(|s| s.value).filter(|v| v.is_finite());

    let (badge_text, tint, fill, border) = if let Some(celsius) = val {
        let (band_label, band_col) = kind.thermal_band(celsius);
        (
            band_label,
            band_col,
            band_col.gamma_multiply(if dark { 0.15 } else { 0.10 }),
            Stroke::new(1.5, band_col.gamma_multiply(0.60)),
        )
    } else {
        let neutral_tint = kind.fallback_color();
        (
            "Not detected",
            neutral_tint,
            crate::theme::card_fill(ui),
            Stroke::new(
                1.0,
                ui.visuals()
                    .widgets
                    .noninteractive
                    .bg_stroke
                    .color
                    .gamma_multiply(0.85),
            ),
        )
    };

    let frame = egui::Frame::new()
        .fill(fill)
        .stroke(border)
        .corner_radius(12.0)
        .inner_margin(egui::Margin::same(16))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.set_min_height(112.0);
            ui.horizontal_top(|ui| {
                paint_component_graphic(ui, kind, tint, 54.0);
                ui.add_space(10.0);
                ui.vertical(|ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new(kind.title()).size(14.5).strong());
                        thermal_pill(ui, badge_text, tint);
                    });
                    ui.add_space(2.0);
                    if let Some(celsius) = val {
                        ui.label(
                            RichText::new(reading(SensorKind::Temperature, celsius))
                                .size(25.0)
                                .strong()
                                .color(crate::theme::text_color(ui, tint)),
                        );
                    } else {
                        ui.label(RichText::new("— °C").size(24.0).strong().weak());
                    }

                    let subtitle = if let Some(s) = sensor {
                        format!("{} · {}", s.device, s.name)
                    } else if kind == ComponentKind::Cpu && report.notice.contains("blocked from loading") {
                        "PawnIO driver blocked (restart or anti-cheat)".into()
                    } else if kind == ComponentKind::Cpu && report.notice.contains("PawnIO") {
                        "Install PawnIO driver for CPU package temp".into()
                    } else {
                        "No package temperature reported".into()
                    };
                    ui.add(
                        egui::Label::new(RichText::new(subtitle).size(11.5).weak()).truncate(),
                    );
                });
            });

            if let Some(s) = sensor {
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if let Some((min, max)) = view.extremes.get(&s.id) {
                        ui.weak(format!(
                            "Min–Max: {}",
                            range(SensorKind::Temperature, *min, *max)
                        ));
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let spark_w = ui.available_width().clamp(48.0, 96.0);
                        let (rect, _) =
                            ui.allocate_exact_size(egui::vec2(spark_w, 18.0), egui::Sense::hover());
                        if let Some(values) = view.history.get(&s.id) {
                            let peak = values.iter().copied().fold(40.0, f32::max) * 1.1;
                            crate::theme::sparkline(ui.painter(), rect, values, peak, 120, tint);
                        }
                    });
                });
            }
        });
    crate::theme::paint_specular_top_edge(ui, frame.response.rect, 12.0);
}

pub fn sensors(ui: &mut Ui, data: &Data, view: &mut SensorsView) -> Vec<UiCommand> {
    let report = &data.hardware;
    view.observe(report);
    let mut commands = Vec::new();
    let fresh = report.fresh(unix_ms());
    ui.horizontal_wrapped(|ui| {
        ui.label(
            RichText::new(if report.provider.is_empty() {
                crate::i18n::tr("Discovering hardware…")
            } else {
                &report.provider
            })
            .strong(),
        );
        if report.sampled_at_ms != 0 {
            let age = unix_ms().saturating_sub(report.sampled_at_ms) / 1000;
            ui.colored_label(
                crate::theme::text_color(
                    ui,
                    if fresh {
                        crate::theme::GOOD
                    } else {
                        crate::theme::BAD
                    },
                ),
                {
                    let __wtm_i18n_0 = &(if fresh {
                        crate::i18n::tr("Live")
                    } else {
                        crate::i18n::tr("Stale")
                    });
                    crate::i18n::format(
                        "{0} · {1}s ago",
                        &[__wtm_i18n_0.to_string(), format!("{}", age)],
                    )
                },
            );
        }
        if ui.button(crate::i18n::tr("Refresh sensors")).clicked() {
            commands.push(UiCommand::Load(Panel::Sensors));
        }
        if ui.button(crate::i18n::tr("Reset min/max")).clicked() {
            view.reset_extremes(report);
        }
    });
    if !report.notice.is_empty() {
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new(crate::i18n::message(&report.notice).as_ref()).weak());
            if report.notice.contains("PawnIO")
                && !report.notice.contains("blocked from loading")
                && ui
                    .button(RichText::new("Install PawnIO driver").strong())
                    .on_hover_text(
                        "Installs the signed PawnIO kernel driver via winget so CPU temperatures, power, and clocks can be read.",
                    )
                    .clicked()
            {
                commands.push(UiCommand::InstallPawnIo);
            }
        });
    }
    if !fresh && !report.sensors.is_empty() {
        ui.colored_label(
            crate::theme::text_color(ui, crate::theme::WARN),
            crate::i18n::tr("Readings are stale. Software fan control cannot be applied."),
        );
    }
    ui.add_space(8.0);

    // 1. Top Component Package Temperature Hero Boxes (CPU, GPU, Disk)
    if ui.available_width() >= 760.0 {
        ui.columns(3, |cols| {
            render_component_hero_box(&mut cols[0], report, view, ComponentKind::Cpu);
            render_component_hero_box(&mut cols[1], report, view, ComponentKind::Gpu);
            render_component_hero_box(&mut cols[2], report, view, ComponentKind::Disk);
        });
    } else {
        for kind in [ComponentKind::Cpu, ComponentKind::Gpu, ComponentKind::Disk] {
            render_component_hero_box(ui, report, view, kind);
            ui.add_space(8.0);
        }
    }

    ui.add_space(10.0);

    if report.sensors.is_empty() {
        crate::theme::card(ui, crate::i18n::tr("Hardware discovery"), |ui| {
            ui.label(crate::i18n::tr("No sensor readings yet"));
            ui.weak(crate::i18n::tr("The optional hardware provider supplies CPU, GPU, motherboard and storage sensors. NVIDIA driver telemetry is used when it is available."));
            if !data.elevated
                && ui
                    .button(crate::i18n::tr("Restart as administrator"))
                    .clicked()
            {
                commands.push(UiCommand::RestartElevated);
            }
        });
    } else {
        // Collapsible Detailed Sensors Drawer (collapsed by default so package temps stand out cleanly)
        let toggle_label = if view.show_detailed_sensors {
            format!("▾ Hide detailed sensors ({})", report.sensors.len())
        } else {
            format!("▸ Show all detailed sensors ({})", report.sensors.len())
        };
        if ui
            .button(RichText::new(toggle_label).strong())
            .on_hover_text("Expand or collapse individual core, fan, clock, and power readings")
            .clicked()
        {
            view.show_detailed_sensors = !view.show_detailed_sensors;
        }

        if view.show_detailed_sensors {
            ui.add_space(8.0);
            ui.horizontal_wrapped(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut view.search)
                        .hint_text(crate::i18n::tr("Find a device or sensor"))
                        .desired_width(220.0),
                );
                crate::theme::choice(ui, &mut view.filter, None, crate::i18n::tr("All sensors"));
                for (kind, label) in [
                    (SensorKind::Temperature, crate::i18n::tr("Temperatures")),
                    (SensorKind::Fan, crate::i18n::tr("Fan RPM")),
                    (SensorKind::Power, crate::i18n::tr("Power")),
                    (SensorKind::Clock, crate::i18n::tr("Clocks")),
                ] {
                    crate::theme::choice(ui, &mut view.filter, Some(kind), label);
                }
            });
            ui.add_space(6.0);
            let query = view.search.trim().to_lowercase();
            let mut devices: BTreeMap<&str, Vec<_>> = BTreeMap::new();
            for sensor in &report.sensors {
                if view.filter.is_none_or(|kind| kind == sensor.kind)
                    && (query.is_empty()
                        || sensor.name.to_lowercase().contains(&query)
                        || sensor.device.to_lowercase().contains(&query))
                {
                    devices.entry(&sensor.device).or_default().push(sensor);
                }
            }
            if devices.is_empty() {
                ui.label(crate::i18n::tr("No matching sensors"));
            }
            for (device, mut readings) in devices {
                readings.sort_by(|a, b| {
                    format!("{:?}", a.kind)
                        .cmp(&format!("{:?}", b.kind))
                        .then(a.name.cmp(&b.name))
                });
                crate::theme::card(ui, device, |ui| {
                    let name_width = (ui.available_width() - 440.0).clamp(170.0, 380.0);
                    egui::Grid::new(("sensors", device))
                        .num_columns(4)
                        .spacing([8.0, 4.0])
                        .striped(true)
                        .show(ui, |ui| {
                            for title in [
                                crate::i18n::tr("Sensor"),
                                crate::i18n::tr("Current"),
                                crate::i18n::tr("Min / max"),
                                crate::i18n::tr("Recent samples"),
                            ] {
                                ui.strong(title);
                            }
                            crate::theme::end_row(ui);
                            for sensor in readings {
                                ui.allocate_ui_with_layout(
                                    egui::vec2(name_width, 22.0),
                                    egui::Layout::left_to_right(egui::Align::Center),
                                    |ui| {
                                        let response = ui
                                            .add(
                                                egui::Label::new(&sensor.name)
                                                    .truncate()
                                                    .show_tooltip_when_elided(false),
                                            )
                                            .on_hover_text(format!(
                                                "{}\n{}",
                                                sensor.name, sensor.id
                                            ))
                                            .interact(egui::Sense::click());
                                        crate::context_actions::menu(
                                            &response,
                                            ("sensor", &sensor.id),
                                            |ui| {
                                                crate::context_actions::copy(
                                                    ui,
                                                    crate::i18n::tr("Name"),
                                                    || sensor.name.clone(),
                                                );
                                                if let Some(value) = sensor.value {
                                                    crate::context_actions::copy(
                                                        ui,
                                                        crate::i18n::tr("Current"),
                                                        || reading(sensor.kind, value),
                                                    );
                                                }
                                                if crate::context_actions::action(
                                                    ui,
                                                    crate::i18n::tr("Reset min/max"),
                                                ) {
                                                    view.extremes.remove(&sensor.id);
                                                }
                                            },
                                        );
                                    },
                                );
                                match sensor.value {
                                    Some(v) => crate::theme::colored(
                                        ui,
                                        colour(sensor.kind),
                                        reading(sensor.kind, v),
                                    ),
                                    None => ui.weak(crate::i18n::tr("Unavailable")),
                                };
                                ui.weak(view.extremes.get(&sensor.id).map_or_else(
                                    || "—".into(),
                                    |(min, max)| range(sensor.kind, *min, *max),
                                ));
                                ui.horizontal(|ui| {
                                    let width = if ui.available_width() > 100.0 {
                                        120.0
                                    } else {
                                        60.0
                                    };
                                    let (rect, _) = ui.allocate_exact_size(
                                        egui::vec2(width, 22.0),
                                        egui::Sense::hover(),
                                    );
                                    if let Some(values) = view.history.get(&sensor.id) {
                                        let max =
                                            values.iter().copied().fold(1.0, f32::max) * 1.1;
                                        crate::theme::sparkline(
                                            ui.painter(),
                                            rect,
                                            values,
                                            max,
                                            120,
                                            colour(sensor.kind),
                                        );
                                    }
                                    crate::theme::fill_row(ui);
                                });
                                crate::theme::end_row(ui);
                            }
                        });
                });
                ui.add_space(0.0);
            }
        }
    }
    ui.add_space(8.0);
    crate::theme::section(ui, crate::i18n::tr("Cooling"));
    ui.weak(crate::i18n::tr("Profiles run in the service. Applying one needs a current temperature, an elevated window and enforcing mode. Startup keeps hardware automatic control."));
    if report.channels.is_empty() {
        ui.label(crate::i18n::tr(
            "No controllable fan channels were reported.",
        ));
    }
    let admin = matches!(data.mode, Mode::Service { admin: true, .. });
    let enforcing = data.status.as_ref().is_some_and(|s| !s.dry_run);
    for channel in &report.channels {
        crate::theme::card(
            ui,
            &format!("{} · {}", channel.device, channel.name),
            |ui| {
                if let Some((_, state)) = report.cooling.iter().find(|(id, _)| id == &channel.id) {
                    ui.label(state);
                } else {
                    ui.weak(crate::i18n::tr(
                        "Hardware automatic / no TaskCat profile applied",
                    ));
                }
                if !channel.writable {
                    ui.label(crate::i18n::message(&channel.reason).as_ref());
                }
                let profile = view.profiles.entry(channel.id.clone()).or_default();
                ui.horizontal_wrapped(|ui| {
                    if ui
                        .selectable_label(
                            profile.mode == CoolingMode::Automatic,
                            crate::i18n::tr("Hardware automatic"),
                        )
                        .clicked()
                    {
                        profile.mode = CoolingMode::Automatic;
                    }
                    if ui
                        .selectable_label(
                            matches!(profile.mode, CoolingMode::Manual(_)),
                            crate::i18n::tr("Manual duty"),
                        )
                        .clicked()
                    {
                        profile.mode = CoolingMode::Manual(50.0);
                    }
                    if ui
                        .selectable_label(
                            matches!(profile.mode, CoolingMode::Curve(_)),
                            crate::i18n::tr("Temperature curve"),
                        )
                        .clicked()
                    {
                        profile.mode = CoolingMode::Curve(CoolingProfile::preset("Balanced"));
                    }
                });
                let temps: Vec<_> = report
                    .sensors
                    .iter()
                    .filter(|s| s.kind == SensorKind::Temperature)
                    .collect();
                if profile.mode != CoolingMode::Automatic {
                    if profile.sensor_id.is_empty()
                        && let Some(s) = temps.iter().find(|s| s.device == channel.device)
                    {
                        profile.sensor_id = s.id.clone();
                    }
                    egui::Grid::new(("cooling_source", &channel.id))
                        .num_columns(2)
                        .spacing([8.0, 4.0])
                        .show(ui, |ui| {
                            let label = ui.label(crate::i18n::tr("Temperature source"));
                            egui::ComboBox::from_id_salt(("cooling_sensor", &channel.id))
                                .selected_text(
                                    temps
                                        .iter()
                                        .find(|s| s.id == profile.sensor_id)
                                        .map_or(crate::i18n::tr("Select temperature"), |s| {
                                            s.name.as_str()
                                        }),
                                )
                                .show_ui(ui, |ui| {
                                    for s in &temps {
                                        crate::theme::choice(
                                            ui,
                                            &mut profile.sensor_id,
                                            s.id.clone(),
                                            format!("{} · {}", s.device, s.name),
                                        );
                                    }
                                })
                                .response
                                .labelled_by(label.id);
                            crate::theme::end_row(ui);
                            let label = ui.label(crate::i18n::tr("Full speed at"));
                            ui.add(
                                egui::DragValue::new(&mut profile.critical_celsius)
                                    .local_decimal()
                                    .range(60.0..=95.0)
                                    .suffix(" °C"),
                            )
                            .labelled_by(label.id);
                            crate::theme::end_row(ui);
                        });
                }
                match &mut profile.mode {
                    CoolingMode::Manual(value) => {
                        ui.add(
                            egui::Slider::new(value, channel.min_percent..=channel.max_percent)
                                .local_decimal()
                                .percent_affix()
                                .text(crate::i18n::tr("Requested duty")),
                        );
                    }
                    CoolingMode::Curve(points) => {
                        ui.horizontal_wrapped(|ui| {
                            for name in ["Quiet", "Balanced", "Performance"] {
                                if ui.small_button(crate::i18n::tr(name)).clicked() {
                                    *points = CoolingProfile::preset(name);
                                }
                            }
                        });
                        ui.weak(crate::i18n::tr("Temperature (°C) → Fan duty (%)"));
                        let plot = egui_plot::Plot::new(("fan_curve", &channel.id))
                            .height(120.0)
                            .show_background(false)
                            .grid_color(ui.visuals().weak_text_color().gamma_multiply(0.20))
                            .include_y(0.0)
                            .include_y(100.0)
                            .allow_drag(false)
                            .allow_zoom(false)
                            .allow_scroll(false);
                        plot.show(ui, |plot| {
                            plot.line(
                                egui_plot::Line::new(
                                    crate::i18n::tr("Duty % / °C"),
                                    egui_plot::PlotPoints::from_iter(
                                        points.iter().map(|p| {
                                            [f64::from(p.temperature), f64::from(p.percent)]
                                        }),
                                    ),
                                )
                                .color(crate::theme::CPU),
                            );
                        });
                        ui.horizontal_wrapped(|ui| {
                            for p in points.iter_mut() {
                                ui.add(
                                    egui::DragValue::new(&mut p.temperature)
                                        .local_decimal()
                                        .range(0.0..=100.0)
                                        .suffix(" °C"),
                                );
                                ui.add(
                                    egui::DragValue::new(&mut p.percent)
                                        .local_decimal()
                                        .range(channel.min_percent..=channel.max_percent)
                                        .percent_affix(),
                                );
                            }
                        });
                        ui.horizontal(|ui| {
                            if points.len() < 12
                                && ui
                                    .small_button(crate::i18n::tr("Add curve point"))
                                    .clicked()
                            {
                                let t = points.last().map_or(80.0, |p| p.temperature + 1.0);
                                points.push(CurvePoint {
                                    temperature: t.min(100.0),
                                    percent: 100.0,
                                });
                            }
                            if points.len() > 2
                                && ui
                                    .small_button(crate::i18n::tr("Remove last point"))
                                    .clicked()
                            {
                                points.pop();
                            }
                        });
                    }
                    CoolingMode::Automatic => {}
                }
                let valid = profile.validate(channel);
                if let Err(e) = &valid {
                    ui.colored_label(crate::theme::text_color(ui, crate::theme::WARN), e);
                }
                let automatic = profile.mode == CoolingMode::Automatic;
                let temperature_ready = profile.duty(report, unix_ms()).is_some();
                let enabled = admin
                    && (automatic
                        || (channel.writable && enforcing && temperature_ready && valid.is_ok()));
                if ui
                    .add_enabled(
                        enabled,
                        egui::Button::new(crate::i18n::tr("Apply cooling profile")),
                    )
                    .clicked()
                {
                    if automatic {
                        commands.push(UiCommand::SetCooling {
                            channel: channel.id.clone(),
                            profile: profile.clone(),
                        });
                    } else {
                        view.confirm = Some((channel.id.clone(), profile.clone()));
                    }
                }
                if !admin {
                    ui.weak(crate::i18n::tr("Connect to the matching service from an elevated TaskCat window to apply controls."));
                } else if !enforcing {
                    ui.weak(crate::i18n::tr(
                        "The service is monitoring only. Fan writes are disabled.",
                    ));
                } else if !automatic && fresh && !temperature_ready {
                    ui.weak(crate::i18n::tr("The selected temperature is unavailable. Choose a sensor with a current reading."));
                }
            },
        );
        ui.add_space(0.0);
    }
    commands.extend(crate::power_controls::power_controls(
        ui,
        data,
        &mut view.power,
    ));
    if let Some((channel, profile)) = view.confirm.clone() {
        // Checked again while the dialog is open: the service may have gone
        // to monitoring only, or the temperature may have gone stale.
        let admin = matches!(data.mode, Mode::Service { admin: true, .. });
        let enforcing = data.status.as_ref().is_some_and(|s| !s.dry_run);
        let still_possible = report
            .channels
            .iter()
            .find(|c| c.id == channel)
            .is_some_and(|c| {
                admin
                    && enforcing
                    && c.writable
                    && profile.validate(c).is_ok()
                    && profile.duty(report, unix_ms()).is_some()
            });
        let modal=egui::Modal::new(egui::Id::unique("confirm_cooling"))
        .frame(crate::theme::dialog_frame(ui.ctx()))
        .show(ui.ctx(),|ui| {
            ui.heading(crate::i18n::tr("Apply software fan control?"));
            let name=report.channels.iter().find(|c|c.id==channel).map_or(channel.as_str(),|c|c.name.as_str());
            ui.label(crate::i18n::format("Channel: {0}. This changes a physical fan's requested speed. Fan duty and measured RPM are different values.", &[name.to_string()]));
            ui.label(crate::i18n::tr("The selected temperature drives thermal protection. Missing/stale temperature requests hardware automatic mode. The provider attempts defaults when its control lease expires."));
            if !still_possible {
                ui.colored_label(crate::theme::text_color(ui, crate::theme::WARN), crate::i18n::tr("The settings changed while this was open; it cannot be applied now."));
            }
            if ui.add_enabled(still_possible, egui::Button::new(crate::i18n::tr("Apply fan control"))).clicked() {commands.push(UiCommand::SetCooling{channel:channel.clone(),profile:profile.clone()});view.confirm=None;}
            if ui.button(crate::i18n::tr("Cancel")).clicked() {view.confirm=None;}
        });
        if modal.should_close() {
            view.confirm = None;
        }
    }
    commands
}

pub fn bd_prochot_card(
    ui: &mut Ui,
    data: &Data,
    bd: &wtm_core::hardware::BdProchotStatus,
) {
    let cfg_id = egui::Id::unique("bd_prochot_cfg_cached");
    let msg_id = egui::Id::unique("bd_prochot_msg");
    let mut auto_disable = ui
        .data(|d| d.get_temp::<bool>(cfg_id))
        .unwrap_or_else(|| wtm_core::hardware::BdProchotConfig::load().auto_disable_at_startup);

    crate::theme::card(ui, "Intel BD-PROCHOT Control (PawnIO)", |ui| {
        ui.horizontal_wrapped(|ui| {
            let (prochot_label, prochot_color) = match (bd.prochot_active, bd.prochot_log) {
                (Some(true), _) => ("PROCHOT Throttling: Active", crate::theme::BAD),
                (Some(false), Some(true)) => ("PROCHOT Throttling: Latched (triggered earlier)", crate::theme::WARN),
                (Some(false), _) => ("PROCHOT Throttling: Clear", crate::theme::GOOD),
                (None, _) => ("PROCHOT Telemetry: Unavailable", crate::theme::WARN),
            };
            ui.colored_label(
                crate::theme::text_color(ui, prochot_color),
                RichText::new(prochot_label).strong(),
            );
            ui.separator();
            let (state_label, state_color) = match bd.disabled {
                Some(true) => ("BD-PROCHOT: Disabled", crate::theme::GOOD),
                Some(false) => ("BD-PROCHOT: Enabled (hardware default)", crate::theme::ACCENT),
                None => ("BD-PROCHOT: Pending PawnIO 0x1FC module", crate::theme::WARN),
            };
            ui.colored_label(
                crate::theme::text_color(ui, state_color),
                RichText::new(state_label).strong(),
            );
        });

        ui.add_space(6.0);
        ui.horizontal_wrapped(|ui| {
            let currently_disabled = bd.disabled == Some(true);
            let btn_label = if currently_disabled {
                "Re-enable BD-PROCHOT"
            } else {
                "Disable BD-PROCHOT"
            };
            let can_write = bd.supported && data.elevated;
            if ui
                .add_enabled(can_write, egui::Button::new(btn_label))
                .on_disabled_hover_text(if !data.elevated {
                    "Run TaskCat as administrator to toggle BD-PROCHOT immediately."
                } else {
                    "Awaiting signed upstream PawnIO MSR_POWER_CTL (0x1FC) module update."
                })
                .clicked()
            {
                let target_disable = !currently_disabled;
                match wtm_core::hardware::BdProchotConfig::apply_now(target_disable) {
                    Ok(_) => {
                        ui.data_mut(|d| {
                            d.insert_temp(
                                msg_id,
                                (
                                    crate::theme::GOOD,
                                    if target_disable {
                                        "BD-PROCHOT disabled via PawnIO (MSR 0x1FC bit 0 cleared)."
                                            .to_owned()
                                    } else {
                                        "BD-PROCHOT re-enabled via PawnIO (MSR 0x1FC bit 0 set)."
                                            .to_owned()
                                    },
                                ),
                            );
                        });
                    }
                    Err(e) => {
                        ui.data_mut(|d| {
                            d.insert_temp(msg_id, (crate::theme::BAD, e));
                        });
                    }
                }
            }

            if ui
                .checkbox(
                    &mut auto_disable,
                    "Automatically disable BD-PROCHOT at startup & wake (via elevated service)",
                )
                .changed()
            {
                let cfg = wtm_core::hardware::BdProchotConfig {
                    auto_disable_at_startup: auto_disable,
                };
                match cfg.save() {
                    Ok(()) => {
                        ui.data_mut(|d| {
                            d.insert_temp(cfg_id, auto_disable);
                            d.insert_temp(
                                msg_id,
                                (
                                    crate::theme::GOOD,
                                    if auto_disable {
                                        "Saved: the elevated TaskCat service will automatically disable BD-PROCHOT at boot and after sleep."
                                            .to_owned()
                                    } else {
                                        "Saved: automatic BD-PROCHOT disable at startup turned off."
                                            .to_owned()
                                    },
                                ),
                            );
                        });
                    }
                    Err(e) => {
                        ui.data_mut(|d| {
                            d.insert_temp(
                                msg_id,
                                (crate::theme::BAD, format!("Could not save startup preference: {e}")),
                            );
                        });
                    }
                }
            }
        });

        if !bd.note.is_empty() {
            ui.add_space(4.0);
            ui.weak(&bd.note);
        }
        if let Some((color, msg)) = ui.data(|d| d.get_temp::<(egui::Color32, String)>(msg_id)) {
            ui.add_space(4.0);
            ui.colored_label(crate::theme::text_color(ui, color), msg);
        }
    });
}

#[cfg(test)]
pub(crate) fn fixture() -> HardwareReport {
    use wtm_core::hardware::{FanChannel, Sensor};
    HardwareReport {
        provider: "Test hardware provider".into(),
        sampled_at_ms: unix_ms(),
        sensors: vec![
            Sensor {
                id: "temp".into(),
                device: "Graphics card".into(),
                name: "GPU core".into(),
                kind: SensorKind::Temperature,
                value: Some(54.0),
            },
            Sensor {
                id: "fan-rpm".into(),
                device: "Graphics card".into(),
                name: "Fan tachometer".into(),
                kind: SensorKind::Fan,
                value: Some(1200.0),
            },
            Sensor {
                id: "power".into(),
                device: "Graphics card".into(),
                name: "Board power".into(),
                kind: SensorKind::Power,
                value: Some(42.5),
            },
            Sensor {
                id: "voltage".into(),
                device: "Graphics card".into(),
                name: "Unavailable rail".into(),
                kind: SensorKind::Voltage,
                value: None,
            },
        ],
        channels: vec![FanChannel {
            id: "fan-control".into(),
            device: "Graphics card".into(),
            name: "GPU Fan 1".into(),
            min_percent: 30.0,
            max_percent: 100.0,
            writable: true,
            reason: String::new(),
        }],
        ..Default::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use egui_kittest::{
        Harness,
        kittest::{NodeT, Queryable},
    };
    struct State {
        data: Data,
        view: SensorsView,
        sent: Vec<(String, CoolingProfile)>,
    }

    #[test]
    fn a_range_uses_the_language_decimal_sign() {
        assert_eq!(range(SensorKind::Power, 39.14, 45.9), "39.1 – 45.9 W");
        let _tr = crate::i18n::scope(crate::i18n::Language::Turkish);
        assert_eq!(range(SensorKind::Power, 39.14, 45.9), "39,1 – 45,9 W");
        assert_eq!(range(SensorKind::Fan, 1104.0, 1296.0), "1104 – 1296 RPM");
    }

    fn harness() -> Harness<'static, State> {
        let mut data = crate::ui_tests::data();
        data.hardware = fixture();
        data.mode = Mode::Service {
            admin: true,
            verified: true,
        };
        data.elevated = true;
        data.status.as_mut().unwrap().dry_run = false;
        Harness::builder()
            .allow_missing_glyphs()
            .with_size([1200.0, 1600.0])
            .build_ui_state(
                |ui, s: &mut State| {
                    for cmd in sensors(ui, &s.data, &mut s.view) {
                        if let UiCommand::SetCooling { channel, profile } = cmd {
                            s.sent.push((channel, profile));
                        }
                    }
                },
                State {
                    data,
                    view: SensorsView::default(),
                    sent: Vec::new(),
                },
            )
    }
    #[test]
    fn resetting_min_max_keeps_each_sample_once() {
        let report = fixture();
        let mut view = SensorsView::default();
        view.observe(&report);
        let before: Vec<usize> = view.history.values().map(|v| v.len()).collect();
        view.reset_extremes(&report);
        let after: Vec<usize> = view.history.values().map(|v| v.len()).collect();
        assert_eq!(before, after, "the graphs do not get the same sample twice");
        assert!(!view.extremes.is_empty());
        assert!(view.extremes.values().all(|(min, max)| min == max));
    }

    #[test]
    fn i5_14400f_cpu_temp_fallbacks_and_tjmax_exclusion_work() {
        // 1. Distance to TjMax must never be chosen when Package is absent on i5-14400F.
        let report_core_only = HardwareReport {
            provider: "LibreHardwareMonitor 0.9.6".into(),
            sampled_at_ms: 1000,
            sensors: vec![
                Sensor {
                    id: "/intelcpu/0/temperature/11".into(),
                    device: "Intel Core i5-14400F".into(),
                    name: "P-Core #1 Distance to TjMax".into(),
                    kind: SensorKind::Temperature,
                    value: Some(59.0),
                },
                Sensor {
                    id: "/intelcpu/0/temperature/0".into(),
                    device: "Intel Core i5-14400F".into(),
                    name: "Core Max".into(),
                    kind: SensorKind::Temperature,
                    value: Some(41.0),
                },
            ],
            ..Default::default()
        };
        assert_eq!(
            resolve_component_sensor(&report_core_only, ComponentKind::Cpu)
                .and_then(|s| s.value),
            Some(41.0)
        );
        assert_eq!(crate::overview::cpu_package_temp(&report_core_only), Some(41.0));

        // 2. Motherboard Super I/O & Windows ACPI Thermal Zone fallbacks work when MSRs are blocked.
        for (id, dev, name, val) in [
            ("/lpc/nct6798d/temperature/0", "Nuvoton NCT6798D", "CPU", 44.5_f32),
            ("/cpu/fallback/acpi", "Intel Core i5-14400F", "CPU Thermal Zone (ACPI)", 46.0_f32),
        ] {
            let rep = HardwareReport {
                provider: "LibreHardwareMonitor 0.9.6".into(),
                sampled_at_ms: 1000,
                sensors: vec![Sensor {
                    id: id.into(),
                    device: dev.into(),
                    name: name.into(),
                    kind: SensorKind::Temperature,
                    value: Some(val),
                }],
                ..Default::default()
            };
            assert_eq!(
                resolve_component_sensor(&rep, ComponentKind::Cpu).and_then(|s| s.value),
                Some(val),
                "{name}"
            );
            assert_eq!(crate::overview::cpu_package_temp(&rep), Some(val), "{name}");
        }
    }

    #[test]
    fn component_hero_boxes_color_and_classify_cpu_gpu_and_disk_temps() {
        let mut h = harness();
        h.state_mut().data.hardware.sensors.push(Sensor {
            id: "/amdcpu/0/temperature/2".into(),
            device: "AMD Ryzen 9 7950X".into(),
            name: "CPU Package (Tctl/Tdie)".into(),
            kind: SensorKind::Temperature,
            value: Some(72.5),
        });
        h.state_mut().data.hardware.sensors.push(Sensor {
            id: "/nvme/0/temperature/0".into(),
            device: "Samsung SSD 990 PRO 2TB".into(),
            name: "Composite".into(),
            kind: SensorKind::Temperature,
            value: Some(63.0),
        });
        h.run();
        assert!(h.query_by_label("CPU").is_some());
        assert!(h.query_by_label("GPU").is_some());
        assert!(h.query_by_label("Disk").is_some());
        assert!(h.query_by_label("72.5 °C").is_some());
        assert!(h.query_by_label("54.0 °C").is_some());
        assert!(h.query_by_label("63.0 °C").is_some());
        assert!(h.query_by_label("Warm").is_some());
        assert!(h.query_by_label("Cool").is_some());
        assert!(h.query_by_label("Hot").is_some());
        assert!(h.query_by_label("1200 RPM").is_none(), "detailed list collapsed by default");
    }

    #[test]
    fn sensor_filters_and_confirmed_cooling_profile_flow() {
        let mut h = harness();
        h.run();
        // Top hero cards show package temps cleanly by default without the long raw table.
        assert!(h.query_by_label("CPU").is_some());
        assert!(h.query_by_label("GPU").is_some());
        assert!(h.query_by_label("Disk").is_some());
        assert!(h.query_by_label("54.0 °C").is_some());
        assert!(h.query_by_label("1200 RPM").is_none());

        // Expanding detailed sensors reveals the full filterable device table.
        h.get_by_label("▸ Show all detailed sensors (4)").click();
        h.run();
        assert!(h.query_all_by_label("54.0 °C").next().is_some());
        assert!(h.query_by_label("1200 RPM").is_some());
        assert!(h.query_by_label("Unavailable").is_some());
        assert!(h.query_by_label("1200 – 1200 RPM").is_some());
        h.get_by_label("Fan RPM").click();
        h.run();
        assert!(h.query_by_label("GPU core").is_none());
        assert!(h.query_by_label("Fan tachometer").is_some());
        h.get_by_label("All sensors").click();
        h.run();
        h.get_by_label("Manual duty").click();
        h.run();
        h.get_by_label("Apply cooling profile").click();
        h.run();
        assert!(
            h.state().sent.is_empty(),
            "editing/apply asks before a physical write"
        );
        h.get_by_label("Cancel").click();
        h.run();
        assert!(h.state().sent.is_empty());
        // The service went to monitoring only while the dialog was open.
        h.get_by_label("Apply cooling profile").click();
        h.run();
        h.state_mut().data.status.as_mut().unwrap().dry_run = true;
        h.run();
        assert!(
            h.get_by_label("Apply fan control")
                .accesskit_node()
                .is_disabled()
        );
        h.state_mut().data.status.as_mut().unwrap().dry_run = false;
        h.run();
        h.get_by_label("Cancel").click();
        h.run();
        assert!(h.query_by_label("Apply fan control").is_none());
        h.get_by_label("Temperature curve").click();
        h.run();
        h.get_by_label("Performance").click();
        h.run();
        h.get_by_label("Apply cooling profile").click();
        h.run();
        h.get_by_label("Apply fan control").click();
        h.run();
        assert_eq!(h.state().sent.len(), 1);
        assert_eq!(h.state().sent[0].0, "fan-control");
        assert!(
            matches!(&h.state().sent[0].1.mode,CoolingMode::Curve(points) if points==&CoolingProfile::preset("Performance"))
        );
        h.get_by_label("Hardware automatic").click();
        h.run();
        h.get_by_label("Apply cooling profile").click();
        h.run();
        assert_eq!(h.state().sent[1].1.mode, CoolingMode::Automatic);
    }
    #[test]
    fn stale_data_monitoring_and_read_only_connections_disable_writes() {
        let mut h = harness();
        h.run();
        h.get_by_label("Manual duty").click();
        h.run();
        h.state_mut().data.hardware.sampled_at_ms = unix_ms() - wtm_core::hardware::STALE_MS - 1;
        h.run();
        assert!(
            h.get_by_label("Apply cooling profile")
                .accesskit_node()
                .is_disabled()
        );
        h.state_mut().data.hardware.sampled_at_ms = unix_ms();
        h.state_mut().data.status.as_mut().unwrap().dry_run = true;
        h.run();
        assert!(
            h.get_by_label("Apply cooling profile")
                .accesskit_node()
                .is_disabled()
        );
        h.state_mut().data.status.as_mut().unwrap().dry_run = false;
        h.state_mut().data.hardware.sensors[0].value = None;
        h.run();
        assert!(
            h.get_by_label("Apply cooling profile")
                .accesskit_node()
                .is_disabled()
        );
        h.state_mut().data.hardware = fixture();
        h.state_mut().data.mode = Mode::Local;
        h.run();
        assert!(
            h.get_by_label("Apply cooling profile")
                .accesskit_node()
                .is_disabled()
        );
        h.state_mut().data.hardware = HardwareReport::default();
        h.run();
        assert!(h.query_by_label("No sensor readings yet").is_some());
    }
}
