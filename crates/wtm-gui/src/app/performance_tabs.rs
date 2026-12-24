//! Performance charts, Governor status, Events log, and service bar views.

use super::*;

/// A small graph in the details panel: CPU in percent or memory in bytes.
/// What a process graph's values are.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PlotUnit {
    Percent,
    Bytes,
    /// Bytes per second.
    Rate,
}

impl PlotUnit {
    pub(super) fn format(self, v: f64) -> String {
        match self {
            Self::Percent => crate::i18n::percent(format!("{v:.0}")),
            Self::Bytes => format_bytes(v.max(0.0)),
            Self::Rate => format!("{}/s", format_bytes(v.max(0.0))),
        }
    }

    /// A round step near `target`: 1, 2 or 5 times a power of ten for
    /// percentages, a power of two times a power of 1024 for bytes, so
    /// marks read as "20%", "4.0 MiB/s" or "1.0 GiB".
    pub(super) fn round_step(self, target: f64) -> f64 {
        let target = target.max(f64::MIN_POSITIVE);
        let (base, multipliers): (f64, &[f64]) = if self == Self::Percent {
            (10.0, &[1.0, 2.0, 5.0, 10.0])
        } else {
            (
                1024.0,
                &[
                    1.0, 2.0, 4.0, 8.0, 16.0, 32.0, 64.0, 128.0, 256.0, 512.0, 1024.0,
                ],
            )
        };
        let scale = base.powf(target.log(base).floor());
        multipliers
            .iter()
            .map(|m| m * scale)
            .find(|step| *step >= target)
            .unwrap_or(base * scale)
    }

    /// About two labelled marks over `bounds`: a graph is 80 points tall,
    /// too short for the default decimal steps, whose labels fade out.
    pub(super) fn grid(self, bounds: (f64, f64)) -> Vec<egui_plot::GridMark> {
        let (low, high) = bounds;
        let step = self.round_step((high - low) / 2.5);
        let mut marks = Vec::new();
        let mut value = (low / step).ceil() * step;
        while value <= high && marks.len() < 8 {
            marks.push(egui_plot::GridMark {
                // Never "-0%": the scale's margin dips just below zero.
                value: if value == 0.0 { 0.0 } else { value },
                step_size: step,
            });
            value += step;
        }
        marks
    }

    /// The least top of the scale, so a near-idle series is not drawn as
    /// a full-height graph.
    pub(super) fn least_top(self) -> f64 {
        match self {
            Self::Percent => 5.0,
            Self::Bytes => 1024.0 * 1024.0,
            Self::Rate => 64.0 * 1024.0,
        }
    }
}

/// The lines of one process graph, each named with its latest value.
pub(super) fn process_plot(
    ui: &mut Ui,
    id: &str,
    unit: PlotUnit,
    times: &std::collections::VecDeque<u64>,
    lines: &[(&str, &std::collections::VecDeque<f32>, Color32)],
) {
    Plot::new(id)
        .height(80.0)
        .show_background(false)
        .grid_color(ui.visuals().weak_text_color().gamma_multiply(0.20))
        .include_y(0.0)
        .include_y(unit.least_top())
        // One axis width for every graph, so their time axes line up.
        .y_axis_min_width(72.0)
        .y_grid_spacer(move |input| unit.grid(input.bounds))
        .include_x(-(crate::backend::PROCESS_HISTORY_LEN as f64))
        .include_x(0.0)
        .allow_drag(false)
        .allow_zoom(false)
        .allow_scroll(false)
        .show_x(false)
        .show_axes([false, true])
        .y_axis_formatter(move |mark, _| unit.format(mark.value))
        .legend(egui_plot::Legend::default())
        .show(ui, |plot| {
            // One line fills to the axis; two are drawn as lines only, so
            // neither hides the other.
            let fill = lines.len() == 1;
            for (label, values, color) in lines {
                let latest = values.back().map_or(0.0, |v| f64::from(*v));
                let line = Line::new(
                    format!("{label} {}", unit.format(latest)),
                    series_points(times, values),
                )
                .color(*color)
                .width(1.8);
                plot.line(if fill { line.fill(0.0) } else { line });
            }
        });
}

/// `values` at the times they were measured (Unix milliseconds), in seconds
/// before the newest, so a slower sampling interval or a delayed sample
/// keeps its real place on the time axis. The newest entries of both pair up.
pub(super) fn series_points(
    times: &std::collections::VecDeque<u64>,
    values: &std::collections::VecDeque<f32>,
) -> PlotPoints<'static> {
    let n = times.len().min(values.len());
    let newest = times.back().copied().unwrap_or_default();
    times
        .iter()
        .skip(times.len() - n)
        .zip(values.iter().skip(values.len() - n))
        .map(|(t, v)| {
            let before = newest.saturating_sub(*t) as f64 / 1000.0;
            [-before, f64::from(*v)]
        })
        .collect()
}

/// A percentage series on the shared, interactive time window.
pub(super) fn history_plot(
    ui: &mut Ui,
    id: &str,
    label: &str,
    times: &std::collections::VecDeque<u64>,
    values: &std::collections::VecDeque<f32>,
    color: Color32,
    view: &mut crate::charts::State,
) {
    view.plot(
        ui,
        id,
        times,
        &[(label, values, color)],
        crate::charts::Unit::Percent,
    );
}

/// Paired byte rates on the same time window as the percentage charts.
pub(super) fn rate_plot(
    ui: &mut Ui,
    id: &str,
    times: &std::collections::VecDeque<u64>,
    series: [(&str, &std::collections::VecDeque<f32>, Color32); 2],
    view: &mut crate::charts::State,
) {
    view.plot(ui, id, times, &series, crate::charts::Unit::Rate);
}
pub(crate) fn rate_label(hover: &egui_plot::HoverPosition<'_>) -> Option<String> {
    match hover {
        egui_plot::HoverPosition::NearDataPoint {
            plot_name,
            position,
            ..
        } => Some(format!(
            "{plot_name}: {}/s",
            format_bytes(position.y.max(0.0))
        )),
        egui_plot::HoverPosition::Elsewhere { .. } => None,
    }
}

/// Rows of name, a slim bar filled to `load` (0..=100) and its caption.
pub(crate) fn load_bars(ui: &mut Ui, id: &str, rows: impl Iterator<Item = (String, f32, String)>) {
    egui::Grid::new(id)
        .num_columns(3)
        .spacing([8.0, 4.0])
        .show(ui, |ui| {
            for (name, load, caption) in rows {
                ui.label(name);
                let (rect, _) =
                    ui.allocate_exact_size(egui::vec2(160.0, 8.0), egui::Sense::hover());
                let painter = ui.painter_at(rect);
                painter.rect_filled(rect, 0.0, crate::theme::track_color(ui));
                let frac = load.clamp(0.0, 100.0) / 100.0;
                if frac > 0.0 {
                    let mut fill = rect;
                    fill.set_width((rect.width() * frac).max(rect.height()));
                    painter.rect_filled(fill, 0.0, crate::theme::load_color(load));
                }
                ui.weak(caption);
                crate::theme::end_row(ui);
            }
        });
}

/// One small history graph per logical processor, as Task Manager shows them.
pub(super) fn core_grid(
    ui: &mut Ui,
    cores: &[f32],
    history: &[std::collections::VecDeque<f32>],
    kernel: Option<&[std::collections::VecDeque<f32>]>,
    topology: Option<&wtm_core::cpu::Topology>,
    class: Option<u8>,
) {
    let columns = (ui.available_width() / 155.0).floor().clamp(1.0, 6.0);
    let cell = egui::vec2(
        (ui.available_width() - (columns - 1.0) * 4.0) / columns,
        88.0,
    );
    let topology = crate::performance_view::matched_topology(topology, cores.len());
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing = egui::vec2(4.0, 4.0);
        for (i, &load) in cores.iter().enumerate() {
            let cpu = topology.and_then(|t| t.cpus.iter().find(|c| usize::from(c.index) == i));
            if class.is_some_and(|class| cpu.is_none_or(|c| c.efficiency_class != class)) {
                continue;
            }
            let label = cpu.zip(topology.filter(|t| t.hybrid())).map_or_else(
                || crate::i18n::format("CPU {0}", &[format!("{}", i)]),
                |(c, t)| {
                    let __wtm_i18n_0 = &(t.tier(c.efficiency_class));
                    crate::i18n::format(
                        "CPU {0} · {1}",
                        &[format!("{}", i), __wtm_i18n_0.to_string()],
                    )
                },
            );
            let (rect, response) = ui.allocate_exact_size(cell, egui::Sense::hover());
            let painter = ui.painter_at(rect);
            let visuals = ui.visuals();
            let color = crate::theme::text_color(ui, crate::theme::load_color(load));
            painter.rect_filled(rect, 0.0, visuals.extreme_bg_color);
            painter.rect_filled(
                rect.shrink(1.0),
                0.0,
                crate::theme::load_color(load)
                    .gamma_multiply(0.035 + 0.07 * load.clamp(0.0, 100.0) / 100.0),
            );
            painter.rect_stroke(
                rect,
                0.0,
                egui::Stroke::new(1.0, crate::theme::CPU.gamma_multiply(0.35)),
                egui::StrokeKind::Inside,
            );
            let graph = rect
                .shrink2(egui::vec2(4.0, 4.0))
                .with_min_y(rect.top() + 18.0);
            if let Some(h) = history.get(i) {
                crate::theme::sparkline(
                    &painter,
                    graph,
                    h,
                    100.0,
                    crate::backend::CORE_HISTORY_LEN,
                    crate::theme::CPU,
                );
            }
            // Kernel time, darker, under the total as Task Manager draws it.
            if let Some(k) = kernel.and_then(|k| k.get(i)) {
                crate::theme::sparkline(
                    &painter,
                    graph,
                    k,
                    100.0,
                    crate::backend::CORE_HISTORY_LEN,
                    {
                        // An opaque, darker shade of the CPU colour in both themes.
                        let c = crate::theme::CPU;
                        let dim = |v: u8| (f32::from(v) * 0.55) as u8;
                        egui::Color32::from_rgb(dim(c.r()), dim(c.g()), dim(c.b()))
                    },
                );
            }
            painter.text(
                rect.left_top() + egui::vec2(6.0, 3.0),
                egui::Align2::LEFT_TOP,
                &label,
                egui::FontId::proportional(11.0),
                visuals.weak_text_color(),
            );
            painter.text(
                rect.right_top() + egui::vec2(-6.0, 3.0),
                egui::Align2::RIGHT_TOP,
                crate::i18n::percent(format!("{load:.0}")),
                egui::FontId::proportional(12.0),
                color,
            );
            let mut text = format!("{label}: {}", crate::i18n::percent(format!("{load:.1}")));
            if let Some(c) = cpu {
                text.push_str(&{
                    let __wtm_i18n_0 = &(c.group);
                    let __wtm_i18n_1 = &(c.core);
                    let __wtm_i18n_2 = &(c.efficiency_class);
                    crate::i18n::format(
                        " · Group {0}, physical core {1}, Windows class {2}",
                        &[
                            format!("{}", __wtm_i18n_0),
                            format!("{}", __wtm_i18n_1),
                            format!("{}", __wtm_i18n_2),
                        ],
                    )
                });
            }
            response
                .widget_info(|| egui::WidgetInfo::labeled(egui::Role::Label, true, text.clone()));
            response.on_hover_text(text);
        }
    });
}

#[cfg(test)]
pub(crate) fn performance(ui: &mut Ui, data: &Data) {
    performance_focused(
        ui,
        data,
        None,
        &mut crate::charts::State::default(),
        &mut crate::performance_view::State::default(),
    );
}

pub(super) fn performance_focused(
    ui: &mut Ui,
    data: &Data,
    focus: Option<crate::overview::Resource>,
    view: &mut crate::charts::State,
    selection: &mut crate::performance_view::State,
) {
    let Some(snap) = &data.snapshot else {
        crate::theme::loading(ui, crate::i18n::tr("Waiting for monitoring data…"));
        return;
    };
    let s = &snap.system;
    let focused = focus.is_some();
    if let Some(resource) = focus {
        selection.page = resource.into();
        selection.device = None;
    }
    let entries = selection.arrange(crate::performance_view::entries(data));
    selection.settle(&entries);
    if selection.summary {
        let changed = selection.summary_view(ui, &entries);
        if !changed {
            return;
        }
    }
    if ui.available_width() >= crate::performance_view::RAIL_FROM {
        ui.horizontal_top(|ui| {
            let changed = selection.rail(ui, &entries) || focused;
            ui.add_space(12.0);
            ui.vertical(|ui| performance_content(ui, data, s, changed, view, selection));
        });
    } else {
        let changed = selection.navigation(ui, &entries) || focused;
        performance_content(ui, data, s, changed, view, selection);
    }
}

pub(super) fn performance_content(
    ui: &mut Ui,
    data: &Data,
    s: &wtm_core::SystemStats,
    changed: bool,
    view: &mut crate::charts::State,
    selection: &mut crate::performance_view::State,
) {
    use crate::performance_view::Page;
    let device = selection.device.clone();
    let device = device.as_deref();
    view.plot_height = match (selection.page, device) {
        (Page::All, _) => 128.0,
        // Two graphs: active time and transfer rate.
        (Page::Disk, Some(_)) => (ui.available_height() * 0.24).clamp(96.0, 220.0),
        (Page::Gpu, Some(_)) => (ui.available_height() * 0.26).clamp(110.0, 240.0),
        (Page::Memory | Page::Network, _) => (ui.available_height() - 240.0).clamp(128.0, 600.0),
        _ => (ui.available_height() * 0.32).clamp(128.0, 280.0),
    };
    let mut area = egui::ScrollArea::vertical().id_salt((
        "performance",
        selection.page,
        device.map(str::to_owned),
    ));
    let requested_scroll = crate::theme::take_scroll(ui, "performance");
    if changed {
        area = area.vertical_scroll_offset(0.0);
    } else if let Some(y) = requested_scroll {
        area = area.vertical_scroll_offset(y);
    }
    let out = area.show(ui, |ui| {
        view.controls(ui, data);
        // The selected GPU's stable key, for its saved engine graphs.
        let gpu_key = selection.device_key().unwrap_or_default();
        let mut show_section = |ui: &mut Ui, page| {
            match page {
                Page::Cpu => perf_cpu(ui, data, s, view, (selection.page == Page::Cpu).then_some(&mut selection.class)),
                Page::Memory => perf_memory(ui, data, s, view, selection.page == Page::Memory),
                Page::Battery => crate::perf_pages::battery(ui, data, view),
                Page::Gpu => match device.and_then(|d| d.strip_prefix("gpu:")).filter(|_| selection.page == Page::Gpu) {
                    Some(luid) => {
                        // Saved only once an engine is chosen.
                        let mut choice = selection.engines.get(&gpu_key).cloned().unwrap_or_default();
                        crate::perf_pages::gpu(ui, data, s, view, luid, &mut selection.engine_search, &mut choice);
                        if !choice.is_empty() {
                            selection.engines.insert(gpu_key.clone(), choice);
                        }
                    }
                    None => perf_gpu(ui, data, s, view, (selection.page == Page::Gpu).then_some(&mut selection.engine_search)),
                },
                Page::Network => match device
                    .and_then(|d| d.strip_prefix("net:"))
                    .and_then(|luid| u64::from_str_radix(luid, 16).ok())
                    .filter(|_| selection.page == Page::Network)
                {
                    Some(luid) => crate::perf_pages::network(ui, data, s, view, luid),
                    None => {
                        if selection.page == Page::Network {
                            ui.weak(crate::i18n::tr("Combined traffic of all adapters."));
                        }
                        perf_network(ui, data, s, view);
                    }
                },
                Page::Disk => match device
                    .and_then(|d| d.strip_prefix("disk:"))
                    .and_then(|n| n.parse::<u32>().ok())
                    .filter(|_| selection.page == Page::Disk)
                {
                    Some(number) => crate::perf_pages::disk(ui, data, s, view, number),
                    None => {
                        if selection.page == Page::Disk {
                            ui.weak(crate::i18n::tr("The chart shows the I/O of all processes together; each disk has its own page with its graphs."));
                        }
                        perf_disk(ui, data, s, view);
                    }
                },
                Page::All => perf_summary(ui, data, s, view),
            }
            ui.add_space(0.0);
        };
        ui.add_space(0.0);
        if selection.page != Page::All {
            show_section(ui, selection.page);
            if let Some(device) = crate::device_history::wanted(selection).map(str::to_owned) {
                crate::device_history::show(ui, data, &device, &mut selection.history);
            }
            match selection.page {
                Page::Disk if !device.is_some_and(|d| d.starts_with("disk:")) => {
                    crate::perf_pages::top_processes(ui, data, false)
                }
                Page::Network => crate::perf_pages::top_processes(ui, data, true),
                _ => {}
            }
        } else if ui.available_width() >= PERF_TWO_COLUMNS {
            ui.columns(2, |cols| {
                for (col, list) in cols.iter_mut().zip([
                    &[Page::Cpu, Page::Disk, Page::All][..],
                    &[Page::Memory, Page::Gpu, Page::Network][..],
                ]) {
                    for &page in list {
                        show_section(col, page);
                    }
                }
            });
        } else {
            for page in [Page::Cpu, Page::Memory, Page::Gpu, Page::Network, Page::Disk, Page::All] {
                show_section(ui, page);
            }
        }
    });
    crate::theme::more_below(ui, "performance", &out, ui.visuals().panel_fill);
}

/// GPU engines listed by load; the rest are summarised in one line.
pub(super) const GPU_ENGINES_SHOWN: usize = 4;

/// Width from which the Performance tab uses two columns.
pub(super) const PERF_TWO_COLUMNS: f32 = 900.0;

/// Each series of a rate graph in its colour with its current value, for
/// the card title.
pub(super) fn rate_legend(series: [(&str, f64, Color32); 2]) -> [(String, Color32); 2] {
    series.map(|(name, rate, color)| (format!("● {name} {}/s", format_bytes(rate)), color))
}

pub(super) fn perf_cpu(
    ui: &mut Ui,
    data: &Data,
    s: &wtm_core::SystemStats,
    view: &mut crate::charts::State,
    mut filter: Option<&mut Option<u8>>,
) {
    crate::theme::card_with(
        ui,
        "CPU",
        &[(
            &crate::i18n::percent(format!("{:.0}", s.cpu_percent)),
            crate::theme::load_color(s.cpu_percent),
        )],
        |ui| {
            // As Process Explorer's graph: who used the CPU at that moment.
            view.plot_noted(
                ui,
                "cpu_plot",
                &data.history.times,
                &[("CPU", &data.history.cpu, crate::theme::CPU)],
                crate::charts::Unit::Percent,
                &|i| {
                    data.history.top_cpu_at(i).map(|top| {
                        format!(
                            "{} {}",
                            top.name,
                            crate::i18n::percent(format!("{:.1}", top.cpu))
                        )
                    })
                },
            );
            if filter.is_some() {
                crate::perf_pages::cpu_details(ui, data, s);
            }
            if !s.core_percent.is_empty() {
                ui.add_space(0.0);
                ui.weak({
                    let __wtm_i18n_0 = &(s.core_percent.len());
                    crate::i18n::format(
                        "Per logical processor ({0})",
                        &[format!("{}", __wtm_i18n_0)],
                    )
                });
                if let Some(t) = data.cpu_topology.as_ref().filter(|t| t.hybrid()) {
                    let summary = t
                        .classes()
                        .iter()
                        .rev()
                        .map(|class| {
                            let __wtm_i18n_0 = &(t.tier(*class));
                            let __wtm_i18n_1 = &(t
                                .cpus
                                .iter()
                                .filter(|c| c.efficiency_class == *class)
                                .count());
                            crate::i18n::format(
                                "{0}: {1} threads",
                                &[__wtm_i18n_0.to_string(), format!("{}", __wtm_i18n_1)],
                            )
                        })
                        .collect::<Vec<_>>()
                        .join(" · ");
                    ui.label(summary).on_hover_text(crate::i18n::tr(
                        "Relative Windows CPU performance tiers; not vendor model identifiers.",
                    ));
                    if t.groups().len() > 1 {
                        ui.weak(crate::i18n::tr("Per-core tier labels are unavailable across multiple processor groups."));
                    }
                }
                if let Some(class) = filter.as_mut() {
                    crate::performance_view::cpu_filter(
                        ui,
                        class,
                        data.cpu_topology.as_ref(),
                        s.core_percent.len(),
                    );
                }
                let kernel = &data.history.core_kernel;
                ui.horizontal_wrapped(|ui| {
                    ui.checkbox(
                        &mut view.options.kernel_time,
                        crate::i18n::tr("Show kernel time"),
                    )
                    .on_hover_text(crate::i18n::tr(
                        "The darker area of each graph is time the processor spent in Windows kernel code, drivers and interrupts.",
                    ));
                });
                core_grid(
                    ui,
                    &s.core_percent,
                    &data.history.cores,
                    (view.options.kernel_time && kernel.len() == s.core_percent.len())
                        .then_some(&kernel[..]),
                    data.cpu_topology.as_ref(),
                    filter.as_deref().copied().flatten(),
                );
            }
        },
    );
}

pub(super) fn perf_memory(
    ui: &mut Ui,
    data: &Data,
    s: &wtm_core::SystemStats,
    view: &mut crate::charts::State,
    focused: bool,
) {
    let mem_pct = if s.memory_total > 0 {
        s.memory_used() as f64 / s.memory_total as f64 * 100.0
    } else {
        0.0
    };
    crate::theme::card_with(
        ui,
        crate::i18n::tr("Memory"),
        &[(
            &format!(
                "{} / {} ({})",
                format_bytes(s.memory_used() as f64),
                format_bytes(s.memory_total as f64),
                crate::i18n::percent(format!("{mem_pct:.0}"))
            ),
            crate::theme::load_color(mem_pct as f32),
        )],
        |ui| {
            history_plot(
                ui,
                "mem_plot",
                crate::i18n::tr("Memory"),
                &data.history.times,
                &data.history.memory,
                crate::theme::MEMORY,
                view,
            );
            ui.add_space(0.0);
            let committed = s.commit_limit.saturating_sub(s.commit_available);
            ui.horizontal_wrapped(|ui| {
                ui.weak({
                    let __wtm_i18n_0 = &(format_bytes(s.memory_used() as f64));
                    crate::i18n::format("In use {0}", std::slice::from_ref(__wtm_i18n_0))
                });
                ui.weak("·");
                ui.weak({
                    let __wtm_i18n_0 = &(format_bytes(s.memory_available as f64));
                    crate::i18n::format("Available {0}", std::slice::from_ref(__wtm_i18n_0))
                });
                ui.weak("·");
                ui.weak({
                    let __wtm_i18n_0 = &(format_bytes(committed as f64));
                    let __wtm_i18n_1 = &(format_bytes(s.commit_limit as f64));
                    crate::i18n::format(
                        "Committed {0} of {1}",
                        &[__wtm_i18n_0.to_string(), __wtm_i18n_1.to_string()],
                    )
                });
            });
            crate::memory_view::show(ui, data.memory_composition.as_ref());
            if focused {
                crate::perf_pages::memory_details(ui, data);
            }
        },
    );
}

pub(super) fn perf_gpu(
    ui: &mut Ui,
    data: &Data,
    s: &wtm_core::SystemStats,
    view: &mut crate::charts::State,
    mut search: Option<&mut String>,
) {
    crate::theme::card_with(
        ui,
        "GPU",
        &[(
            &crate::i18n::format("{0}%  busiest engine", &[format!("{:.0}", s.gpu_percent)]),
            crate::theme::GPU,
        )],
        |ui| {
            history_plot(
                ui,
                "gpu_plot",
                "GPU",
                &data.history.times,
                &data.history.gpu,
                crate::theme::GPU,
                view,
            );
            if let Some(search) = search.as_mut() {
                ui.weak(crate::i18n::tr("Current engine-type totals across GPUs; the chart follows the busiest engine. Per-device history and VRAM are not recorded here."));
                let search_label = ui.label(crate::i18n::tr("Find GPU engine types"));
                ui.add(egui::TextEdit::singleline(*search).desired_width(ui.available_width()))
                    .labelled_by(search_label.id);
                if s.gpu_engines.is_empty() {
                    ui.weak(crate::i18n::tr("GPU engine counters are unavailable."));
                }
            }
            if !s.gpu_engines.is_empty() {
                // The busiest engines; most of the others idle at 0%.
                let mut engines: Vec<&(String, f32)> = s.gpu_engines.iter().collect();
                engines.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
                let limit = if let Some(query) = search.as_deref() {
                    let query = query.trim().to_lowercase();
                    engines.retain(|(name, _)| name.to_lowercase().contains(&query));
                    if engines.is_empty() {
                        ui.weak(crate::i18n::tr("No GPU engine types match this search."));
                    }
                    engines.len()
                } else {
                    GPU_ENGINES_SHOWN
                };
                ui.add_space(0.0);
                load_bars(
                    ui,
                    "gpu_engines",
                    engines.iter().take(limit).map(|(name, load)| {
                        (
                            name.clone(),
                            *load,
                            crate::i18n::percent(format!("{load:.0}")),
                        )
                    }),
                );
                if engines.len() > limit {
                    let rest: Vec<String> = engines[GPU_ENGINES_SHOWN..]
                        .iter()
                        .map(|(name, load)| {
                            format!("{name} {}", crate::i18n::percent(format!("{load:.0}")))
                        })
                        .collect();
                    ui.weak({
                        let __wtm_i18n_0 = &(engines.len() - GPU_ENGINES_SHOWN);
                        crate::i18n::format("+ {0} more engines", &[format!("{}", __wtm_i18n_0)])
                    })
                    .on_hover_text(rest.join("\n"));
                }
            }
        },
    );
}

pub(super) fn perf_network(
    ui: &mut Ui,
    data: &Data,
    s: &wtm_core::SystemStats,
    view: &mut crate::charts::State,
) {
    let legend = rate_legend([
        (
            crate::i18n::tr("Receive"),
            s.net_rx_rate,
            crate::theme::NET_RX,
        ),
        (crate::i18n::tr("Send"), s.net_tx_rate, crate::theme::NET_TX),
    ]);
    crate::theme::card_with(
        ui,
        crate::i18n::tr("Network"),
        &legend.each_ref().map(|(t, c)| (t.as_str(), *c)),
        |ui| {
            rate_plot(
                ui,
                "net_plot",
                &data.history.times,
                [
                    (
                        crate::i18n::tr("Receive"),
                        &data.history.net_rx,
                        crate::theme::NET_RX,
                    ),
                    (
                        crate::i18n::tr("Send"),
                        &data.history.net_tx,
                        crate::theme::NET_TX,
                    ),
                ],
                view,
            );
        },
    );
}

pub(super) fn perf_disk(ui: &mut Ui, data: &Data, s: &wtm_core::SystemStats, view: &mut crate::charts::State) {
    let legend = rate_legend([
        (
            crate::i18n::tr("Read"),
            s.io_read_rate,
            crate::theme::DISK_READ,
        ),
        (
            crate::i18n::tr("Write"),
            s.io_write_rate,
            crate::theme::DISK_WRITE,
        ),
    ]);
    crate::theme::card_with(
        ui,
        crate::i18n::tr("Disk & I/O"),
        &legend.each_ref().map(|(t, c)| (t.as_str(), *c)),
        |ui| {
            rate_plot(
                ui,
                "io_plot",
                &data.history.times,
                [
                    (
                        crate::i18n::tr("Read"),
                        &data.history.io_read,
                        crate::theme::DISK_READ,
                    ),
                    (
                        crate::i18n::tr("Write"),
                        &data.history.io_write,
                        crate::theme::DISK_WRITE,
                    ),
                ],
                view,
            );
            if !s.disks.is_empty() {
                ui.add_space(0.0);
                load_bars(
                    ui,
                    "disks",
                    s.disks.iter().map(|d| {
                        (
                            {
                                let __wtm_i18n_0 = &(d.name);
                                crate::i18n::format("Disk {0}", std::slice::from_ref(__wtm_i18n_0))
                            },
                            d.active_percent,
                            {
                                let __wtm_i18n_0 = &(d.active_percent);
                                let __wtm_i18n_1 = &(format_bytes(d.read_rate));
                                let __wtm_i18n_2 = &(format_bytes(d.write_rate));
                                crate::i18n::format(
                                    "{0}% active   read {1}/s   write {2}/s",
                                    &[
                                        format!("{:.0}", __wtm_i18n_0),
                                        __wtm_i18n_1.to_string(),
                                        __wtm_i18n_2.to_string(),
                                    ],
                                )
                            },
                        )
                    }),
                );
            }
        },
    );
}

pub(super) fn perf_summary(
    ui: &mut Ui,
    data: &Data,
    s: &wtm_core::SystemStats,
    _view: &mut crate::charts::State,
) {
    crate::theme::card(ui, crate::i18n::tr("System"), |ui| {
        // A short list of facts: no stripes that would end mid-card.
        egui::Grid::new("perf_grid")
            .num_columns(2)
            .spacing([8.0, 4.0])
            .show(ui, |ui| {
                let mut row = |k: &str, v: String| {
                    ui.weak(k);
                    ui.strong(v);
                    crate::theme::end_row(ui);
                };
                row(
                    crate::i18n::tr("Logical processors"),
                    s.logical_cpus.to_string(),
                );
                row(crate::i18n::tr("Processes"), s.process_count.to_string());
                row(crate::i18n::tr("Threads"), s.thread_count.to_string());
                row(crate::i18n::tr("Handles"), s.handle_count.to_string());
                row(
                    crate::i18n::tr("Committed"),
                    format!(
                        "{} / {}",
                        format_bytes(s.commit_limit.saturating_sub(s.commit_available) as f64),
                        format_bytes(s.commit_limit as f64)
                    ),
                );
                if let Some(up) = data.perf_facts.uptime {
                    row(crate::i18n::tr("Up time"), crate::perf_pages::uptime(up));
                }
            });
    });
}
pub(super) fn governor(ui: &mut Ui, data: &Data, intents: &mut Vec<Intent>) {
    let Some(status) = &data.status else {
        crate::theme::panel(ui, |ui| {
            crate::theme::empty_state(
                ui,
                crate::i18n::tr("Service not running"),
                crate::i18n::tr(
                    "The governor runs inside the TaskCat service. Install and start it from an elevated prompt:",
                ),
            );
            ui.add_space(0.0);
            ui.code("wtm-service install\nwtm-service start");
        });
        return;
    };
    crate::theme::card(ui, crate::i18n::tr("Status"), |ui| {
        governor_status(ui, status)
    });
    ui.add_space(0.0);
    crate::theme::card(
        ui,
        &crate::i18n::format(
            "Managed processes ({0})",
            &[status.managed.len().to_string()],
        ),
        |ui| managed_table(ui, status, intents),
    );
}

/// The governor's mode and settings, as a list of facts.
pub(super) fn governor_status(ui: &mut Ui, status: &wtm_ipc::Status) {
    egui::Grid::new("gov_grid")
        .num_columns(2)
        .spacing([8.0, 4.0])
        .show(ui, |ui| {
            let mode = if status.dry_run {
                RichText::new(crate::i18n::tr(
                    "Monitoring only (decisions are only logged)",
                ))
                .color(crate::theme::text_color(ui, WARN))
            } else {
                RichText::new(crate::i18n::tr("Enforcing"))
                    .color(crate::theme::text_color(ui, GOOD))
            };
            let mut row = |k: &str, v: RichText| {
                ui.weak(k);
                ui.label(v);
                crate::theme::end_row(ui);
            };
            row(crate::i18n::tr("Mode"), mode);
            row(
                crate::i18n::tr("Governor"),
                RichText::new(if status.governor_enabled {
                    crate::i18n::tr("enabled")
                } else {
                    crate::i18n::tr("disabled")
                }),
            );
            row(
                crate::i18n::tr("Thresholds"),
                RichText::new({
                    let __wtm_i18n_0 = &(status.high_cpu_percent);
                    let __wtm_i18n_1 = &(status.recover_cpu_percent);
                    crate::i18n::format(
                        "act at ≥ {0}% CPU, roll back at ≤ {1}%",
                        &[
                            format!("{:.0}", __wtm_i18n_0),
                            format!("{:.0}", __wtm_i18n_1),
                        ],
                    )
                }),
            );
            row(
                crate::i18n::tr("Rules"),
                RichText::new(status.rules.to_string()),
            );
            row(
                crate::i18n::tr("Config"),
                RichText::new(&status.config_path).monospace(),
            );
        });
}

/// What the service limits right now, sortable.
pub(super) fn managed_table(ui: &mut Ui, status: &wtm_ipc::Status, intents: &mut Vec<Intent>) {
    if status.managed.is_empty() {
        ui.weak(crate::i18n::tr("No process is currently limited."));
        return;
    }
    use crate::sort::{Sort, header, text};
    let sources = |m: &wtm_ipc::Managed| {
        let s: Vec<String> = m.sources.iter().map(crate::i18n::debug).collect();
        s.join(", ")
    };
    let mut rows: Vec<_> = status.managed.iter().collect();
    let mut sort = Sort::load(ui, "managed", Sort::new(1, false));
    sort.apply(&mut rows, |a, b, col| match col {
        0 => a.target.pid.cmp(&b.target.pid),
        1 => text(&a.target.name, &b.target.name),
        2 => text(&sources(a), &sources(b)),
        _ => text(&a.summary, &b.summary),
    });
    let row_height = ui.spacing().interact_size.y;
    crate::theme::sideways(
        ui,
        "managed_columns",
        egui::ScrollArea::horizontal()
            .id_salt("managed_columns")
            .auto_shrink([false, true]),
        crate::theme::card_fill(ui),
        |ui| {
            ui.set_min_width(680.0);
            crate::theme::table(ui)
                .id_salt("managed_table")
                .striped(true)
                .resizable(true)
                .auto_shrink([false, true])
                .min_scrolled_height(0.0)
                .max_scroll_height(320.0)
                .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
                .column(Column::initial(64.0))
                .column(Column::initial(220.0).clip(true))
                .column(Column::initial(160.0).clip(true))
                .column(Column::remainder().at_least(200.0).clip(true))
                .header(row_height, |mut row| {
                    for (col, label) in [
                        "PID",
                        crate::i18n::tr("Name"),
                        crate::i18n::tr("Source"),
                        crate::i18n::tr("Effective limits"),
                    ]
                    .into_iter()
                    .enumerate()
                    {
                        row.col(|ui| {
                            crate::theme::table_cell(ui, |ui| {
                                header(ui, label, col, col == 0, &mut sort)
                            })
                        });
                    }
                })
                .body(|body| {
                    body.rows(row_height, rows.len(), |mut row| {
                        let managed = rows[row.index()];
                        row.col(|ui| {
                            crate::theme::table_cell(ui, |ui| {
                                crate::theme::right(ui, managed.target.pid.to_string())
                            })
                        });
                        row.col(|ui| {
                            crate::theme::table_cell(ui, |ui| {
                                let response = ui
                                    .add(
                                        egui::Label::new(&managed.target.name)
                                            .truncate()
                                            .sense(egui::Sense::click()),
                                    )
                                    .on_hover_text(&managed.target.name);
                                crate::context_actions::menu(
                                    &response,
                                    (
                                        "managed-process",
                                        managed.target.pid,
                                        managed.target.create_time,
                                    ),
                                    |ui| {
                                        crate::context_actions::copy(ui, "PID", || {
                                            managed.target.pid.to_string()
                                        });
                                        if crate::context_actions::action(
                                            ui,
                                            crate::i18n::tr("Show in Processes"),
                                        ) {
                                            intents.push(Intent::Reveal(managed.target.clone()));
                                        }
                                    },
                                );
                            })
                        });
                        row.col(|ui| {
                            crate::theme::table_cell(ui, |ui| {
                                let value = sources(managed);
                                ui.add(egui::Label::new(&value).truncate());
                            })
                        });
                        row.col(|ui| {
                            crate::theme::table_cell(ui, |ui| {
                                let value = crate::i18n::message(&managed.summary);
                                ui.add(egui::Label::new(value.as_ref()).truncate());
                            })
                        });
                    })
                });
        },
    );
    sort.store(ui, "managed");
}

/// Order of event levels when sorting, the most severe last.
pub(super) fn level_rank(level: EventLevel) -> u8 {
    match level {
        EventLevel::Info => 0,
        EventLevel::Warn => 1,
        EventLevel::Error => 2,
    }
}

#[derive(Default)]
pub(super) struct EventsView {
    pub(super) level: Option<EventLevel>,
    pub(super) source: Option<crate::event_rows::Source>,
    pub(super) search: String,
    pub(super) selected: Option<(crate::event_rows::Source, u64, u64)>,
}

/// The process an event names, if it still runs: its PID alone may have
/// been reused since.
pub(super) fn event_process(data: &Data, pid: Option<u32>, name: Option<&str>) -> Option<ProcessRef> {
    let (pid, name) = (pid?, name?);
    let snapshot = data.snapshot.as_ref()?;
    snapshot
        .processes
        .iter()
        .find(|p| p.pid == pid && p.name.eq_ignore_ascii_case(name))
        .map(ProcessRef::from)
}

pub(super) fn events(ui: &mut Ui, data: &Data, view: &mut EventsView) -> Vec<Intent> {
    use crate::event_rows::Source;
    use crate::sort::{Sort, header, text};
    let mut intents = Vec::new();
    let all = crate::event_rows::rows(data);
    if all.is_empty() {
        view.selected = None;
        crate::theme::panel(ui, |ui| {
            crate::theme::empty_state(
                ui,
                crate::i18n::tr("No events yet."),
                crate::i18n::tr(
                    "Decisions of the service, actions taken from this window and container alerts are listed here.",
                ),
            );
        });
        return intents;
    }
    crate::theme::panel(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            for (value, label) in [
                (None, crate::i18n::tr("All events")),
                (Some(EventLevel::Info), crate::i18n::tr("Information")),
                (Some(EventLevel::Warn), crate::i18n::tr("Warnings")),
                (Some(EventLevel::Error), crate::i18n::tr("Errors")),
            ] {
                crate::theme::choice(ui, &mut view.level, value, label);
            }
        });
        ui.horizontal_wrapped(|ui| {
            crate::theme::choice(ui, &mut view.source, None, crate::i18n::tr("All sources"));
            for source in Source::ALL {
                crate::theme::choice(ui, &mut view.source, Some(source), source.label());
            }
        });
        ui.horizontal_wrapped(|ui| {
            let label = ui.label(crate::i18n::tr("Search events"));
            ui.add(
                egui::TextEdit::singleline(&mut view.search)
                    .hint_text(crate::i18n::tr("Process, PID or message"))
                    .desired_width((ui.available_width() - 100.0).clamp(100.0, 320.0)),
            )
            .labelled_by(label.id);
            if !view.search.is_empty() && ui.small_button(crate::i18n::tr("Clear search")).clicked()
            {
                view.search.clear();
            }
        });
    });
    let query = view.search.trim().to_lowercase();
    let mut items: Vec<_> = all
        .iter()
        .rev()
        .filter(|e| view.level.is_none_or(|l| e.level == l))
        .filter(|e| view.source.is_none_or(|s| e.source == s))
        .filter(|e| {
            query.is_empty()
                || e.name.unwrap_or("").to_lowercase().contains(&query)
                || e.raw().to_lowercase().contains(&query)
                || e.text().to_lowercase().contains(&query)
                || e.source.label().to_lowercase().contains(&query)
                || e.pid.is_some_and(|pid| pid.to_string().contains(&query))
        })
        .collect();
    ui.weak(crate::i18n::format_count(
        "{0} of {1} event",
        "{0} of {1} events",
        all.len(),
        &[items.len().to_string(), all.len().to_string()],
    ));
    // Filtering keeps an open detail; eviction from the bounded buffer clears it.
    if let Some(event) = view
        .selected
        .and_then(|key| all.iter().find(|e| e.key == key))
    {
        crate::theme::card(ui, crate::i18n::tr("Event details"), |ui| {
            ui.horizontal_wrapped(|ui| {
                crate::theme::colored(
                    ui,
                    level_color(ui, event.level),
                    crate::i18n::debug(event.level),
                );
                ui.weak(event.source.label());
                if let Some(name) = event.name {
                    ui.strong(name);
                }
                if let Some(pid) = event.pid {
                    ui.monospace(format!("PID {pid}"));
                }
                if ui.small_button(crate::i18n::tr("Copy message")).clicked() {
                    ui.ctx().copy_text(event.text().into_owned());
                }
                if ui.small_button(crate::i18n::tr("Close details")).clicked() {
                    view.selected = None;
                }
            });
            egui::ScrollArea::vertical()
                .id_salt("event_detail")
                .max_height(96.0)
                .show(ui, |ui| {
                    ui.add(
                        egui::Label::new(event.text().as_ref())
                            .wrap()
                            .selectable(true),
                    );
                });
            ui.add(egui::Label::new(RichText::new(event.source.explanation()).weak()).wrap());
            if event.about_sensors() {
                ui.add(
                    egui::Label::new(
                        RichText::new(crate::i18n::tr(
                            "Sensor and cooling changes are logged once they have lasted about six seconds, and only while the sensor helper runs.",
                        ))
                        .weak(),
                    )
                    .wrap(),
                );
            }
            ui.horizontal_wrapped(|ui| {
                if event.source == Source::Docker
                    && ui.button(crate::i18n::tr("Show in Containers")).clicked()
                {
                    intents.push(Intent::ShowContainers);
                }
                if event.about_sensors() && ui.button(crate::i18n::tr("Show sensors")).clicked() {
                    intents.push(Intent::ShowSensors);
                }
                if event.pid.is_some() && event.name.is_some() {
                    match event_process(data, event.pid, event.name) {
                        Some(process) => {
                            if ui.button(crate::i18n::tr("Show process")).clicked() {
                                intents.push(Intent::Reveal(process));
                            }
                        }
                        None => {
                            ui.weak(crate::i18n::tr("The process is no longer running."));
                        }
                    }
                }
            });
        });
    } else {
        view.selected = None;
    }
    ui.add_space(0.0);
    // Newest first, the order they arrive in.
    let mut sort = Sort::load(ui, "event_rows", Sort::new(0, true));
    sort.apply(&mut items, |a, b, col| match col {
        0 => a.unix_ms.cmp(&b.unix_ms),
        1 => level_rank(a.level).cmp(&level_rank(b.level)),
        2 => text(a.source.label(), b.source.label()),
        3 => a.pid.cmp(&b.pid),
        4 => text(a.name.unwrap_or(""), b.name.unwrap_or("")),
        _ => text(a.raw(), b.raw()),
    });
    let row_height = ui.spacing().interact_size.y;
    // Every header fits at first; narrow windows scroll sideways.
    let widths: Vec<f32> = [
        ("Time", 80.0),
        ("Level", 90.0),
        ("Source", 100.0),
        ("PID", 64.0),
        ("Process", 160.0),
    ]
    .iter()
    .map(|(label, width)| crate::sort::width(ui, label, *width))
    .collect();
    let min_width = widths.iter().sum::<f32>() + 200.0;
    crate::theme::table_panel(ui, "events", min_width, |ui| {
        if items.is_empty() {
            crate::theme::empty_state(
                ui,
                crate::i18n::tr("No events of this kind"),
                crate::i18n::tr("Choose another level to see more."),
            );
            return;
        }
        crate::theme::table(ui)
            .striped(true)
            .resizable(true)
            .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
            .column(Column::initial(widths[0]))
            .column(Column::initial(widths[1]))
            .column(Column::initial(widths[2]).clip(true))
            .column(Column::initial(widths[3]))
            .column(Column::initial(widths[4]).clip(true))
            .column(Column::remainder().clip(true))
            .header(row_height, |mut h| {
                for (col, (label, numeric)) in [
                    (crate::i18n::tr("Time"), false),
                    (crate::i18n::tr("Level"), false),
                    (crate::i18n::tr("Source"), false),
                    ("PID", true),
                    (crate::i18n::tr("Process"), false),
                    (crate::i18n::tr("Message"), false),
                ]
                .into_iter()
                .enumerate()
                {
                    h.col(|ui| {
                        crate::theme::table_cell(ui, |ui| {
                            header(ui, label, col, numeric, &mut sort);
                        })
                    });
                }
            })
            .body(|body| {
                body.rows(row_height, items.len(), |mut row| {
                    let e = items[row.index()];
                    row.col(|ui| {
                        crate::theme::table_cell(ui, |ui| {
                            let time = chrono::DateTime::from_timestamp_millis(e.unix_ms as i64)
                                .map(|t| {
                                    t.with_timezone(&chrono::Local)
                                        .format("%H:%M:%S")
                                        .to_string()
                                })
                                .unwrap_or_default();
                            ui.label(RichText::new(time).monospace().size(11.5));
                        })
                    });
                    row.col(|ui| {
                        crate::theme::table_cell(ui, |ui| {
                            let color = level_color(ui, e.level);
                            crate::theme::pill(ui, color, &crate::i18n::debug(e.level));
                        })
                    });
                    row.col(|ui| {
                        crate::theme::table_cell(ui, |ui| {
                            ui.label(e.source.label());
                        })
                    });
                    row.col(|ui| {
                        crate::theme::table_cell(ui, |ui| {
                            crate::theme::right(
                                ui,
                                e.pid.map(|p| p.to_string()).unwrap_or_default(),
                            );
                        })
                    });
                    row.col(|ui| {
                        crate::theme::table_cell(ui, |ui| {
                            ui.label(e.name.unwrap_or_default());
                        })
                    });
                    row.col(|ui| {
                        crate::theme::table_cell(ui, |ui| {
                            let message = e.text();
                            // A label, so the message starts where its header does.
                            let response = crate::theme::table_name(
                                ui,
                                message.as_ref(),
                                view.selected == Some(e.key),
                            );
                            let mut open = response.clicked();
                            crate::context_actions::menu(&response, ("event", e.key), |ui| {
                                if crate::context_actions::action(
                                    ui,
                                    crate::i18n::tr("Copy message"),
                                ) {
                                    ui.ctx().copy_text(message.to_string());
                                }
                                open |=
                                    crate::context_actions::action(ui, crate::i18n::tr("Details"));
                            });
                            if open {
                                view.selected = Some(e.key);
                            }
                        })
                    });
                });
            });
    });
    sort.store(ui, "event_rows");
    intents
}

/// A change asked about before it is made: stopping or disabling a service
/// can break what depends on it, and a blocked program stays offline.
#[derive(Debug, Clone, PartialEq)]
pub(super) enum Change {
    Service {
        name: String,
        display: String,
        op: ServiceOp,
    },
    Block {
        path: String,
        name: String,
    },
}

impl Change {
    pub(super) fn needs_confirming(op: ServiceOp) -> bool {
        matches!(
            op,
            ServiceOp::Stop
                | ServiceOp::Restart
                | ServiceOp::StartType(wtm_core::StartType::Disabled)
        )
    }

    /// The confirming button's label and the question.
    pub(super) fn describe(&self) -> (String, String) {
        match self {
            Change::Service { display, op, .. } => {
                let (title, question) = match op {
                    ServiceOp::Restart => (
                        "Restart",
                        "Restart the service \"{0}\"? It stops for a moment; programs that rely on it may lose their connection to it.",
                    ),
                    ServiceOp::StartType(_) => (
                        "Disable",
                        "Disable the service \"{0}\"? It will no longer start, not even when Windows or a program needs it.",
                    ),
                    _ => (
                        "Stop",
                        "Stop the service \"{0}\"? Programs that rely on it may stop working until it runs again.",
                    ),
                };
                (
                    crate::i18n::tr(title).to_owned(),
                    crate::i18n::format(question, std::slice::from_ref(display)),
                )
            }
            Change::Block { name, .. } => (
                crate::i18n::tr("Block network access").to_owned(),
                crate::i18n::format(
                    "Block network access for {0}? It cannot connect until you unblock it in the Network tab.",
                    std::slice::from_ref(name),
                ),
            ),
        }
    }

    pub(super) fn command(&self) -> UiCommand {
        match self.clone() {
            Change::Service { name, op, .. } => UiCommand::Service { name, op },
            Change::Block { path, .. } => UiCommand::Firewall { path, block: true },
        }
    }
}

/// Actions for the selected service; requires elevation to take effect.
/// Task Manager's Set affinity: the processors the process may run on, out
/// of those of its processor group (`system`, as Windows reports it with the
/// process's own mask).
pub(super) fn affinity_editor(
    ui: &mut Ui,
    sel: &ProcessRef,
    mask: u64,
    system: u64,
    intents: &mut Vec<Intent>,
) {
    let id = egui::Id::unique(("affinity-editor", sel.pid, sel.create_time));
    let mut editing: Option<u64> = ui.data(|d| d.get_temp(id));
    if editing.is_none() && ui.small_button(crate::i18n::tr("Set affinity…")).clicked() {
        editing = Some(mask & system);
    }
    let mut done = false;
    if let Some(chosen) = editing.as_mut() {
        ui.group(|ui| {
            let mut all = *chosen == system;
            if ui
                .checkbox(&mut all, crate::i18n::tr("All processors"))
                .changed()
            {
                *chosen = if all { system } else { 0 };
            }
            ui.horizontal_wrapped(|ui| {
                for bit in (0..64).filter(|b| system >> b & 1 == 1) {
                    let mut on = *chosen >> bit & 1 == 1;
                    if ui
                        .checkbox(&mut on, crate::i18n::format("CPU {0}", &[bit.to_string()]))
                        .changed()
                    {
                        *chosen ^= 1 << bit;
                    }
                }
            });
            ui.horizontal(|ui| {
                if ui
                    .add_enabled(*chosen != 0, egui::Button::new(crate::i18n::tr("Apply")))
                    .on_disabled_hover_text(crate::i18n::tr("Choose at least one processor"))
                    .clicked()
                {
                    intents.push(Intent::Command(sel.clone(), Command::Affinity(*chosen)));
                    done = true;
                }
                if ui.button(crate::i18n::tr("Cancel")).clicked() {
                    done = true;
                }
            });
        });
    }
    ui.data_mut(|d| match editing.filter(|_| !done) {
        Some(chosen) => {
            d.insert_temp(id, chosen);
        }
        None => d.remove::<u64>(id),
    });
}

pub(super) fn service_bar(ui: &mut Ui, data: &Data, selected: Option<&str>) -> Option<UiCommand> {
    let service = selected.and_then(|name| {
        data.services
            .as_ref()?
            .as_ref()
            .ok()?
            .iter()
            .find(|s| s.name == name)
    });
    let mut out = None;
    ui.horizontal(|ui| {
        let Some(s) = service else {
            ui.weak(crate::i18n::tr(
                "Select a service to start, stop or change its startup type.",
            ));
            return;
        };
        ui.strong(&s.display_name);
        out = views::service_operations(ui, s).map(|op| UiCommand::Service {
            name: s.name.clone(),
            op,
        });
    });
    crate::theme::divider(ui);
    out
}

