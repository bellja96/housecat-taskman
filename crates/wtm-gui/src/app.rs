use std::collections::HashMap;
use std::time::{Duration, Instant, SystemTime};

use crate::i18n::PercentAffix;
use eframe::egui::{self, Color32, RichText, Ui};
use egui_extras::Column;
use egui_plot::{Line, Plot, PlotPoints};
use wtm_core::Snapshot;
use wtm_core::control::ProcessRef;
// Shown text: written with the language's decimal sign.
use crate::i18n::bytes as format_bytes;
use wtm_ipc::{Command, EventLevel};

use crate::backend::{Backend, Data, Mode, Panel, ServiceOp, UiCommand, describe};
use crate::processes::{Intent, ManagedMap, ProcessView, context_menu, limit_labels};
use crate::theme::{BAD, GOOD, WARN};
use crate::tray::Tray;
use crate::views;

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
enum Tab {
    Hardware,
    InstalledApps,
    Overview,
    Containers,
    Processes,
    Performance,
    Disks,
    Sensors,
    Governor,
    Events,
    History,
    Startup,
    Users,
    Services,
    Network,
    Ports,
    Limits,
    KillList,
    Settings,
    About,
    Cores,
    AppPower,
    Toolkit,
    SecurityOverview,
    PacketTrace,
    VirusScanner,
    VaultGuard,
    ThreatHeuristics,
    SecurityUpdates,
    SecuritySettings,
}

impl Tab {
    fn visible_in_basic(self) -> bool {
        matches!(
            self,
            Self::Overview
                | Self::Processes
                | Self::Performance
                | Self::Disks
                | Self::Hardware
                | Self::Services
                | Self::Sensors
                | Self::SecurityOverview
                | Self::PacketTrace
                | Self::VirusScanner
                | Self::VaultGuard
                | Self::SecurityUpdates
                | Self::SecuritySettings
                | Self::Toolkit
                | Self::Settings
                | Self::About
        )
    }
}

/// Sub-sections inside Toolkit & PC Optimizer.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum ToolkitSection {
    #[default]
    Optimizer,
    Startup,
    InstalledApps,
    Users,
    Intel,
}

/// Basic mode trims the sidebar and Overview page to essential monitoring, security, and optimization.
/// Advanced mode exposes all pages and full Overview cards.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum UiMode {
    #[default]
    Basic,
    Advanced,
}

/// Navigation follows the 3 pillars: Monitor, Secure, Optimize (+ Housecat).
const NAV: [(Tab, crate::navigation::Icon, &str); 25] = {
    use crate::navigation::Icon as I;
    [
        (Tab::Overview, I::Overview, "Overview"),
        (Tab::Processes, I::Processes, "Processes"),
        (Tab::Performance, I::Performance, "Performance"),
        (Tab::Disks, I::Disk, "Disks"),
        (Tab::Hardware, I::Cpu, "Hardware specifications"),
        (Tab::Services, I::Services, "Services"),
        (Tab::History, I::History, "App history"),
        (Tab::Containers, I::Containers, "Containers"),
        (Tab::Sensors, I::Sensors, "Temps"),
        (Tab::SecurityOverview, I::Shield, "Security overview"),
        (Tab::PacketTrace, I::Network, "Firewall"),
        (Tab::VirusScanner, I::Shield, "Anti-Virus"),
        (Tab::VaultGuard, I::Shield, "Vault Guard"),
        (Tab::ThreatHeuristics, I::Events, "Threat heuristics"),
        (Tab::SecurityUpdates, I::History, "Security Updates"),
        (Tab::SecuritySettings, I::Settings, "Security settings"),
        (Tab::Toolkit, I::Toolkit, "Toolkit & Optimizer"),
        (Tab::Governor, I::Shield, "Governor"),
        (Tab::Limits, I::Limits, "Limits"),
        (Tab::Cores, I::Cpu, "Cores"),
        (Tab::AppPower, I::Power, "App power"),
        (Tab::KillList, I::Stop, "Kill list"),
        (Tab::Events, I::Events, "Events"),
        (Tab::Settings, I::Settings, "Settings"),
        (Tab::About, I::About, "About"),
    ]
};
const NAV_AUTO_COLLAPSE: f32 = 1000.0;
/// Width of a status bar message's start that is kept beside the facts;
/// a message with less room goes to a line of its own.
const STATUS_MESSAGE_MIN_WIDTH: f32 = 240.0;
/// Narrowest the CPU and memory summary is shortened to before it is left out.
const STATUS_SUMMARY_MIN_WIDTH: f32 = 80.0;


mod chrome;
mod inspector;
mod performance_tabs;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod bench;

use chrome::*;
use inspector::*;
pub(crate) use performance_tabs::{load_bars, rate_label};
#[cfg(test)]
pub(crate) use performance_tabs::performance;
use performance_tabs::*;

pub struct App {
    backend: Backend,
    state: UiState,
    tray: Option<Tray>,
    frames: crate::frames::FrameStats,
}

struct UiState {
    /// The page the window opens on; `None` reopens the last one, as
    /// Task Manager's "Default start page".
    start_tab: Option<Tab>,
    onboarding: crate::onboarding::View,
    numeric_tray: crate::numeric_tray::Preferences,
    experience: crate::experience::View,
    rules: crate::rules::View,
    governor_rules: bool,
    incidents: crate::incidents::View,
    history_incidents: bool,
    packages: crate::packages::View,
    toolkit: crate::toolkit_view::View,
    security_center: crate::security_center::SecurityCenterState,
    applications_page: u8,
    file_locks: crate::file_locks::View,
    disks_locks: bool,
    devices: crate::devices::View,
    hardware_devices: bool,
    installed_apps: crate::installed_apps::View,
    quick_navigation: QuickNavigation,
    charts: crate::charts::State,
    performance: crate::performance_view::State,
    resource_strip: bool,
    display: crate::preferences::Display,
    applied_display: Option<crate::preferences::Display>,
    inspector_mode: crate::workspace_inspector::Mode,
    language: crate::i18n::Language,
    language_error: Option<String>,
    tab: Tab,
    performance_focus: Option<crate::overview::Resource>,
    processes: ProcessView,
    sensors: crate::sensors::SensorsView,
    containers: crate::containers::View,
    confirm: Option<(ProcessRef, Command)>,
    /// A session to disconnect or sign out, once confirmed: (id, user, op).
    confirm_session: Option<(u32, String, crate::backend::SessionOp)>,
    /// A message being written to a session: id, user, title, text.
    compose_message: Option<(u32, String, String, String)>,
    /// The tray asked to free memory: its result is also a notification,
    /// as the window may be hidden.
    memory_from_tray: bool,
    /// Asking before the desktop's Explorer restarts.
    confirm_explorer: bool,
    /// A destructive command for every process of an app.
    confirm_many: Option<(Vec<ProcessRef>, Command)>,
    /// A service or firewall change that is easy to make by mistake.
    confirm_change: Option<Change>,
    network_filter: String,
    /// The selected process the Network tab was asked to show everything
    /// for; a new selection narrows it again.
    network_all_for: Option<ProcessRef>,
    services_filter: String,
    /// Transient event filters and the open diagnostic record.
    events: EventsView,
    selected_startup: Option<wtm_core::startup::StartupEntry>,
    startup_filter: String,
    history: views::HistoryView,
    history_dirty: bool,
    /// The connection last observed by the recorded-history views.
    history_session: Option<u64>,
    selected_service: Option<String>,
    config: crate::settings::ConfigView,
    telegram: crate::telegram_settings::TelegramView,
    ai_settings: crate::ai_assistant::AiSettingsView,
    ai: crate::ai_assistant::AiChat,
    limits: crate::limits_tab::LimitsView,
    cores: crate::cores_view::CoresView,
    app_power: crate::app_power_view::AppPowerView,
    kill: crate::kill_tab::KillView,
    ports: crate::ports_tab::PortsView,
    disks: crate::disks_tab::DisksView,
    /// The panic confirmation is open.
    panic: bool,
    /// `None`: collapse automatically on narrow windows.
    nav_collapsed: Option<bool>,
    /// The Run new task dialog: command line and "as administrator".
    run_task: Option<(String, bool)>,
    overview_layout: crate::overview_layout::Layout,
    overview_editor: Option<crate::overview_layout::Editor>,
    /// The support bundle window, while open.
    support_bundle: Option<crate::support_bundle::View>,
    /// When to pop up on CPU overload.
    alerts: crate::alert::AlertSettings,
    container_alerts: crate::container_alerts::Settings,
    /// The close button hides the window; the tray menu exits.
    /// Desktop notifications for notable service events (tray menu).
    notifications: bool,
    /// One-time migration flag for v1.2.4 calm notification defaults.
    notifications_calmed_v124: bool,
    /// One-time migration flag for v1.2.5 Apps default process view.
    process_apps_default_v125: bool,
    /// One-time migration flag for v1.2.6 Overview startup default.
    overview_default_v126: bool,
    /// One-time migration flag for v1.4.0 Dark Gray & Orange theme default.
    theme_dark_orange_v140: bool,
    /// Basic vs Advanced UI view mode.
    ui_mode: UiMode,
    /// Active section inside Toolkit & PC Optimizer.
    toolkit_section: ToolkitSection,
    /// Tracks the last tab switch for smooth page-transition animations.
    tab_anim: Option<(Tab, Instant)>,
    tray_on_close: bool,
    #[cfg(test)]
    tray_available_for_test: bool,
    /// Start in the tray at sign-in; read from the registry when needed.
    autostart: Option<bool>,
    prefer_administrator: Option<bool>,
    startup_serial: u64,
    startup_error: Option<String>,
    /// A background launch has yet to handle its initial visibility.
    background_start: bool,
    check_updates: bool,
    skip_version: Option<String>,
    /// "Later" on the update bar: hidden until the next start.
    update_later: bool,
    /// Tag for which the modal update prompt was already dismissed.
    update_prompt_dismissed_tag: Option<String>,
    /// "Update now" was clicked (its failure is shown).
    update_started: bool,
    /// Preserve the discovered location for manual recovery after an install error.
    update_release_page: Option<String>,
    last_update_check: Option<Instant>,
    last_load: HashMap<Panel, Instant>,
    /// When the Processes tab last asked for the service list (service host
    /// names); apart from `last_load`, so opening Services still loads it.
    hosted_services_loaded: Option<Instant>,
    /// Stops the reload timers in a test that compares the commands sent:
    /// on a slow runner they added reloads to the list.
    #[cfg(test)]
    frozen_now: Option<Instant>,
    /// The Limits column of the process table, for this data revision and
    /// language.
    limit_labels: Option<((u64, crate::i18n::Language), ManagedMap)>,
}

#[cfg(test)]
#[path = "onboarding_tests.rs"]
mod onboarding_tests;

impl App {
    /// `background`: start hidden in the tray.
    pub fn new(
        cc: &eframe::CreationContext<'_>,
        background: bool,
        startup_error: Option<String>,
    ) -> Self {
        // Effective only when started elevated; harmless otherwise.
        wtm_core::control::enable_debug_privilege();
        crate::backend::register_app_id();
        crate::theme::install_fonts(&cc.egui_ctx);
        crate::theme::AppTheme::load(&cc.egui_ctx).apply(&cc.egui_ctx);
        let backend = Backend::start(cc.egui_ctx.clone());
        use raw_window_handle::{HasWindowHandle, RawWindowHandle};
        if let Ok(handle) = cc.window_handle()
            && let RawWindowHandle::Win32(w) = handle.as_raw()
        {
            let hwnd = w.hwnd.get();
            backend
                .window
                .store(hwnd, std::sync::atomic::Ordering::Relaxed);
            wtm_sys::window::apply_custom_frame(hwnd, 249, 115, 22);
        }
        let mut state = UiState::restored(cc.storage);
        if !state.theme_dark_orange_v140 {
            state.theme_dark_orange_v140 = true;
            crate::theme::AppTheme::Dark.apply(&cc.egui_ctx);
        }
        backend
            .notifications
            .store(state.notifications, std::sync::atomic::Ordering::Relaxed);
        let tray = Tray::new(
            &cc.egui_ctx,
            backend.notifications.clone(),
            backend.window.clone(),
        );
        let show_ctx = cc.egui_ctx.clone();
        let show_window = backend.window.clone();
        wtm_core::window::watch_show_event(crate::SHOW_EVENT, move || {
            crate::tray::show_window(&show_ctx, &show_window);
        });
        let first_run = cc.storage.is_none_or(|s| s.get_string(PREFS_KEY).is_none());
        if !cfg!(test) {
            backend.send(UiCommand::ConfigureGuiStartup(
                wtm_core::gui_startup::Change::Initialize { first_run },
            ));
        }
        state.onboarding.schedule(env!("CARGO_PKG_VERSION"));
        // What became of an update the last TaskCat handed to the installer.
        // Tests never read (or remove) the user's.
        if !cfg!(test)
            && let Some((version, outcome)) =
                wtm_core::update::take_outcome(&std::env::temp_dir().join("HousecatTaskMan-update"))
        {
            crate::backend::tell_update(&mut backend.data(), version, outcome);
        }
        if let Some(error) = &startup_error {
            backend.data().message = Some((
                EventLevel::Warn,
                crate::i18n::format(
                    "Cannot restart as administrator: {0}",
                    std::slice::from_ref(error),
                ),
            ));
        }
        state.startup_error = startup_error;
        state.language = crate::i18n::preference();
        state.background_start = background;
        Self {
            backend,
            tray,
            state,
            frames: crate::frames::FrameStats::from_env(),
        }
    }
}

const PREFS_KEY: &str = "prefs";

/// What the window remembers between runs (eframe keeps the window size and
/// the table sorts itself).
#[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
struct Prefs {
    onboarding_version: Option<String>,
    numeric_tray: crate::numeric_tray::Preferences,
    experience: crate::experience::Preferences,
    resource_strip: bool,
    display: crate::preferences::Display,
    inspector_mode: crate::workspace_inspector::Mode,
    performance_page: crate::performance_view::Page,
    /// The disk, adapter or GPU last shown on its Performance page, by
    /// its stable key.
    performance_device: Option<String>,
    /// Devices hidden from the Performance rail, its order and each GPU's
    /// chosen engine graphs, by stable device key.
    performance_hidden: Vec<String>,
    performance_order: Vec<String>,
    performance_engines: std::collections::BTreeMap<String, Vec<String>>,
    language: crate::i18n::Language,
    tab: Tab,
    start_tab: Option<Tab>,
    nav_collapsed: Option<bool>,
    process_mode: crate::processes::ViewMode,
    process_sort: crate::processes::Col,
    process_descending: bool,
    process_columns: std::collections::HashSet<crate::processes::Col>,
    process_column_order: Vec<crate::processes::Col>,
    process_heat: bool,
    process_stripes: bool,
    process_descriptions: bool,
    process_hold_sorting: bool,
    process_hide_system: bool,
    process_system_filter: crate::processes::SystemFilter,
    process_tree_collapsed: bool,
    process_user_grouping: crate::processes::UserGrouping,
    device_layout: crate::devices::Layout,
    chart_range_seconds: u32,
    chart_options: crate::charts::Options,
    cooling_profiles: HashMap<String, wtm_policy::CoolingProfile>,
    alerts: crate::alert::AlertSettings,
    container_alerts: crate::container_alerts::Settings,
    /// The tray menu's Notifications check (off by default; security alerts stay on).
    notifications: bool,
    /// One-time migration flag so upgrades from <= v1.2.3 adopt calm defaults once.
    #[serde(default)]
    notifications_calmed_v124: bool,
    /// One-time migration flag so upgrades from <= v1.2.4 adopt the Apps process view once.
    #[serde(default)]
    process_apps_default_v125: bool,
    /// One-time migration flag so upgrades from <= v1.2.5 open on Overview by default.
    #[serde(default)]
    overview_default_v126: bool,
    /// One-time migration flag so upgrades from <= v1.3.2 adopt the Dark Gray & Orange theme once.
    #[serde(default)]
    theme_dark_orange_v140: bool,
    /// Basic vs Advanced UI view mode.
    #[serde(default)]
    ui_mode: UiMode,
    tray_on_close: bool,
    check_updates: bool,
    /// A release the user chose to skip.
    skip_version: Option<String>,
    /// Ports always listed in the Ports tab.
    watched_ports: Vec<u16>,
    /// The Overview cards shown and their order.
    overview: crate::overview_layout::Layout,
}

impl Default for Prefs {
    fn default() -> Self {
        UiState::default().prefs()
    }
}

impl UiState {
    fn setup_snapshot(&self, ctx: &egui::Context) -> crate::onboarding::Draft {
        crate::onboarding::Draft {
            language: self.language,
            theme: crate::theme::AppTheme::load(ctx),
            display: self.display,
            mode: self.processes.mode,
            inspector: self.inspector_mode,
            resource_strip: self.resource_strip,
            descriptions: self.processes.descriptive_names,
            lines: crate::theme::TableLines::load_context(ctx),
            numeric_tray: self.numeric_tray.clone(),
            tray_on_close: self.tray_on_close,
            check_updates: self.check_updates,
            experience: self.experience.prefs,
        }
    }

    fn apply_setup(
        &mut self,
        ctx: &egui::Context,
        draft: crate::onboarding::Draft,
        save_language: impl FnOnce(crate::i18n::Language) -> std::io::Result<()>,
    ) -> std::io::Result<()> {
        // Language is the only fallible external write. Keep the draft and all
        // previous preferences intact if it fails, so the user can retry.
        if self.language != draft.language {
            save_language(draft.language)?;
        }
        self.language = draft.language;
        self.language_error = None;
        let _language = crate::i18n::scope(self.language);
        crate::theme::install_fonts(ctx);
        draft.theme.apply(ctx);
        draft.lines.store_context(ctx);
        self.display = draft.display;
        self.applied_display = None;
        self.processes.mode = draft.mode;
        self.processes.descriptive_names = draft.descriptions;
        self.inspector_mode = draft.inspector;
        self.resource_strip = draft.resource_strip;
        self.numeric_tray = draft.numeric_tray;
        self.tray_on_close = draft.tray_on_close;
        self.check_updates = draft.check_updates;
        self.experience.prefs = draft.experience;
        self.onboarding.acknowledge();
        Ok(())
    }

    fn prefs(&self) -> Prefs {
        let p = &self.processes;
        Prefs {
            onboarding_version: self.onboarding.seen_version.clone(),
            numeric_tray: self.numeric_tray.clone(),
            experience: self.experience.prefs,
            resource_strip: self.resource_strip,
            display: self.display,
            inspector_mode: self.inspector_mode,
            performance_page: self.performance.page,
            performance_device: self
                .performance
                .device_key()
                .or_else(|| self.performance.restore.as_ref().map(|r| r.0.clone())),
            performance_hidden: self.performance.hidden.clone(),
            performance_order: self.performance.order.clone(),
            performance_engines: self.performance.engines.clone(),
            language: self.language,
            tab: self.tab,
            start_tab: self.start_tab,
            nav_collapsed: self.nav_collapsed,
            process_mode: p.mode,
            process_sort: p.sort,
            process_descending: p.descending,
            process_columns: p.visible.clone(),
            process_column_order: p.column_order.clone(),
            process_heat: p.heat,
            process_stripes: p.stripes,
            process_descriptions: p.descriptive_names,
            process_hold_sorting: p.hold_sorting,
            process_hide_system: p.hide_system,
            process_system_filter: p.system.clone(),
            process_tree_collapsed: p.tree_collapsed,
            process_user_grouping: p.user_grouping,
            device_layout: self.devices.layout.clone(),
            chart_range_seconds: self.charts.range_seconds(),
            chart_options: self.charts.options,
            cooling_profiles: self.sensors.profiles.clone(),
            alerts: self.alerts,
            container_alerts: self.container_alerts,
            notifications: self.notifications,
            notifications_calmed_v124: self.notifications_calmed_v124,
            process_apps_default_v125: self.process_apps_default_v125,
            overview_default_v126: self.overview_default_v126,
            theme_dark_orange_v140: self.theme_dark_orange_v140,
            ui_mode: self.ui_mode,
            tray_on_close: self.tray_on_close,
            check_updates: self.check_updates,
            skip_version: self.skip_version.clone(),
            watched_ports: self.ports.watched.clone(),
            overview: self.overview_layout.clone(),
        }
    }

    /// The default state with the preferences saved by the previous run;
    /// unreadable ones (from an older version) are ignored.
    fn restored(storage: Option<&dyn eframe::Storage>) -> Self {
        let mut state = Self::default();
        if let Some(prefs) = storage.and_then(|s| eframe::get_value::<Prefs>(s, PREFS_KEY)) {
            state.apply(prefs);
        }
        state
    }

    fn apply(&mut self, prefs: Prefs) {
        if prefs.notifications_calmed_v124 {
            self.notifications = prefs.notifications;
            self.alerts = prefs.alerts;
        } else {
            self.notifications = false;
            self.alerts = crate::alert::AlertSettings {
                enabled: false,
                ..prefs.alerts
            };
        }
        self.notifications_calmed_v124 = true;
        self.process_apps_default_v125 = true;
        self.overview_default_v126 = true;
        self.theme_dark_orange_v140 = prefs.theme_dark_orange_v140;
        self.ui_mode = prefs.ui_mode;
        self.onboarding.seen_version = prefs.onboarding_version;
        self.numeric_tray = prefs.numeric_tray;
        self.experience.prefs = prefs.experience;
        self.resource_strip = prefs.resource_strip;
        self.display = prefs.display;
        self.display.scale = self.display.scale.clamp(75, 150);
        self.charts.set_range(prefs.chart_range_seconds);
        self.charts.options = prefs.chart_options;
        self.inspector_mode = prefs.inspector_mode;
        self.performance.page = prefs.performance_page;
        // Selected once the devices are listed, by stable key.
        self.performance.restore = prefs.performance_device.map(|k| (k, None));
        self.performance.hidden = prefs.performance_hidden;
        self.performance.order = prefs.performance_order;
        self.performance.engines = prefs.performance_engines;
        self.language = prefs.language;
        self.start_tab = prefs.start_tab.filter(|t| NAV.iter().any(|n| n.0 == *t));
        self.tab = self.start_tab.unwrap_or(prefs.tab);
        if self.ui_mode == UiMode::Basic && !self.tab.visible_in_basic() {
            self.tab = Tab::Overview;
        }
        self.nav_collapsed = prefs.nav_collapsed;
        let p = &mut self.processes;
        p.mode = if prefs.process_apps_default_v125 {
            prefs.process_mode
        } else {
            crate::processes::ViewMode::Apps
        };
        p.sort = prefs.process_sort;
        p.descending = prefs.process_descending;
        p.visible = prefs.process_columns;
        p.column_order = prefs.process_column_order;
        p.normalize_columns();
        p.heat = prefs.process_heat;
        p.stripes = prefs.process_stripes;
        p.descriptive_names = prefs.process_descriptions;
        p.hold_sorting = prefs.process_hold_sorting;
        p.hide_system = prefs.process_hide_system;
        p.system = prefs.process_system_filter;
        p.tree_collapsed = prefs.process_tree_collapsed;
        p.user_grouping = prefs.process_user_grouping;
        self.devices.layout = prefs.device_layout;
        self.sensors.profiles = prefs.cooling_profiles;
        self.container_alerts = prefs.container_alerts;
        self.tray_on_close = prefs.tray_on_close;
        self.check_updates = prefs.check_updates;
        self.skip_version = prefs.skip_version;
        self.ports.watched = prefs.watched_ports;
        self.overview_layout = prefs.overview;
        self.overview_layout.normalize();
    }
}

impl Default for UiState {
    fn default() -> Self {
        Self {
            onboarding: crate::onboarding::View::default(),
            numeric_tray: crate::numeric_tray::Preferences::default(),
            experience: crate::experience::View::default(),
            file_locks: crate::file_locks::View::default(),
            rules: crate::rules::View::default(),
            governor_rules: false,
            incidents: crate::incidents::View::default(),
            history_incidents: false,
            packages: crate::packages::View::default(),
            toolkit: crate::toolkit_view::View::default(),
            security_center: crate::security_center::SecurityCenterState::default(),
            applications_page: 0,
            disks_locks: false,
            devices: crate::devices::View::default(),
            hardware_devices: false,
            installed_apps: crate::installed_apps::View::default(),
            quick_navigation: QuickNavigation::default(),
            charts: crate::charts::State::default(),
            performance: crate::performance_view::State::default(),
            resource_strip: true,
            display: crate::preferences::Display::default(),
            applied_display: None,
            inspector_mode: crate::workspace_inspector::Mode::default(),
            language: crate::i18n::Language::System,
            language_error: None,
            tab: Tab::Overview,
            start_tab: None,
            performance_focus: None,
            processes: ProcessView::default(),
            sensors: crate::sensors::SensorsView::default(),
            containers: crate::containers::View::default(),
            confirm: None,
            confirm_session: None,
            compose_message: None,
            memory_from_tray: false,
            confirm_explorer: false,
            confirm_many: None,
            confirm_change: None,
            network_filter: String::new(),
            network_all_for: None,
            services_filter: String::new(),
            events: EventsView::default(),
            selected_startup: None,
            startup_filter: String::new(),
            history: views::HistoryView::default(),
            history_dirty: true,
            history_session: None,
            selected_service: None,
            config: crate::settings::ConfigView::default(),
            telegram: crate::telegram_settings::TelegramView::default(),
            ai_settings: Default::default(),
            ai: Default::default(),
            limits: crate::limits_tab::LimitsView::default(),
            cores: crate::cores_view::CoresView::default(),
            app_power: crate::app_power_view::AppPowerView::default(),
            kill: crate::kill_tab::KillView::default(),
            ports: crate::ports_tab::PortsView::default(),
            disks: crate::disks_tab::DisksView::default(),
            panic: false,
            nav_collapsed: None,
            run_task: None,
            overview_layout: Default::default(),
            overview_editor: None,
            support_bundle: None,
            alerts: crate::alert::AlertSettings::default(),
            container_alerts: Default::default(),
            notifications: false,
            notifications_calmed_v124: true,
            process_apps_default_v125: true,
            overview_default_v126: true,
            theme_dark_orange_v140: true,
            ui_mode: UiMode::Basic,
            toolkit_section: ToolkitSection::Optimizer,
            tab_anim: None,
            tray_on_close: true,
            #[cfg(test)]
            tray_available_for_test: false,
            autostart: None,
            prefer_administrator: None,
            startup_serial: 0,
            startup_error: None,
            background_start: false,
            check_updates: true,
            skip_version: None,
            update_later: false,
            update_prompt_dismissed_tag: None,
            update_started: false,
            update_release_page: None,
            last_update_check: None,
            last_load: HashMap::new(),
            hosted_services_loaded: None,
            #[cfg(test)]
            frozen_now: None,
            limit_labels: None,
        }
    }
}

impl UiState {
    /// Now, for the timers that reload a page's data.
    fn reload_now(&self) -> Instant {
        #[cfg(test)]
        if let Some(now) = self.frozen_now {
            return now;
        }
        Instant::now()
    }
}

/// The colour of an event's text: secondary for information.
fn level_color(ui: &Ui, level: EventLevel) -> Color32 {
    match level {
        EventLevel::Info => ui.visuals().weak_text_color(),
        EventLevel::Warn => crate::theme::text_color(ui, WARN),
        EventLevel::Error => crate::theme::text_color(ui, BAD),
    }
}

impl eframe::App for App {
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        // eframe calls logic while hidden, without drawing an egui pass. Tray
        // updates and temperature refreshes must not depend on App::ui running.
        let _language = crate::i18n::scope(self.state.language);
        let tray_available = self.tray_available();
        if self.state.background_start && !tray_available {
            // Keep a background launch accessible if the tray icon failed.
            self.state.background_start = false;
            ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
        }
        // The close button keeps TaskCat watching from the tray. A minimized
        // window gets its close request in a pass that draws nothing, so the
        // request is handled here: in App::ui TaskCat quit instead.
        if ctx.input(|i| i.viewport().close_requested())
            && self.state.tray_on_close
            && tray_available
            && !crate::tray::exit_requested(ctx)
        {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            crate::tray::hide_window(
                ctx,
                self.backend
                    .window
                    .load(std::sync::atomic::Ordering::Relaxed),
            );
        }
        self.state
            .experience
            .apply(ctx, self.backend.window.clone());
        // The screen stays on for an entry that asks, also in the tray.
        let screen = crate::screen_awake::wanted(&self.backend.data());
        crate::screen_awake::update(screen);
        let Some(tray) = self.tray.as_mut() else {
            crate::numeric_tray::publish_interval(
                ctx,
                &crate::numeric_tray::Preferences::default(),
            );
            return;
        };
        crate::numeric_tray::publish_interval(ctx, &self.state.numeric_tray);
        let interval = crate::numeric_tray::background_interval(ctx).unwrap_or_else(|| {
            crate::experience::cadence(
                ctx,
                self.backend
                    .window
                    .load(std::sync::atomic::Ordering::Relaxed),
            )
        });
        ctx.request_repaint_after(Duration::from_secs(interval));
        tray.localize();
        let data = self.backend.data();
        let readings = crate::numeric_tray::readings(
            &data,
            &self.state.numeric_tray,
            Instant::now(),
            wtm_core::hardware::unix_ms(),
        );
        if let (Some(cpu), Some(memory)) = (readings[0].value, readings[1].value) {
            tray.set_tooltip(crate::i18n::format(
                "TaskCat - CPU {0}%, memory {1}%",
                &[cpu.to_string(), memory.to_string()],
            ));
            tray.set_load(f32::from(cpu));
        } else {
            tray.set_tooltip(format!("TaskCat · {}", crate::i18n::tr("Unavailable")));
            tray.clear_load();
        }
        tray.set_numbers(ctx, &self.state.numeric_tray, readings);
        drop(data);
        let now = self.state.reload_now();
        if tray.temperature_active()
            && self
                .state
                .last_load
                .get(&Panel::Sensors)
                .is_none_or(|at| now.saturating_duration_since(*at) >= Duration::from_secs(2))
        {
            self.state.last_load.insert(Panel::Sensors, now);
            self.backend.send(UiCommand::Load(Panel::Sensors));
        }
    }
    fn save(&mut self, storage: &mut dyn eframe::Storage) {
        // Toggled from the tray menu, which writes the backend's flag.
        self.state.notifications = self
            .backend
            .notifications
            .load(std::sync::atomic::Ordering::Relaxed);
        eframe::set_value(storage, PREFS_KEY, &self.state.prefs());
        self.state.onboarding.save_pending = false;
    }

    fn auto_save_interval(&self) -> Duration {
        if self.state.onboarding.save_pending {
            Duration::ZERO
        } else {
            Duration::from_secs(30)
        }
    }

    fn ui(&mut self, ui: &mut Ui, _frame: &mut eframe::Frame) {
        let _language = crate::i18n::scope(self.state.language);
        let ctx = ui.ctx().clone();
        let App {
            backend,
            state,
            tray,
            frames,
        } = self;
        state.display.apply(&ctx, &mut state.applied_display);
        let frame_start = Instant::now();
        let mut data = backend.data();
        let data_ready = Instant::now();
        if let Some(page) = frames.bench_page() {
            state.tab = NAV[page].0;
            ctx.request_repaint();
        }
        // Freshness must age even if the worker is blocked or stops repainting.
        ctx.request_repaint_after(Duration::from_secs(crate::experience::cadence(
            &ctx,
            backend.window.load(std::sync::atomic::Ordering::Relaxed),
        )));
        if let Some(tray) = tray.as_mut() {
            tray.localize();
        }
        let service_mode = matches!(data.mode, Mode::Service { .. });
        let history_session = service_mode.then_some(data.service_session);
        if state.history_session != history_session {
            state.history_session = history_session;
            state.history_dirty = true;
            state.performance.history.reset_request();
        }
        data.alert_watch.settings = state.alerts;
        data.container_alerts.set_settings(state.container_alerts);
        // Freeing memory may start from the status bar on any page, or from
        // the tray while the window is hidden.
        if let Some(result) = state.toolkit.poll_memory() {
            let message = match result {
                Ok((freed, apps)) => (
                    EventLevel::Info,
                    crate::i18n::format(
                        "Freed {0} of memory from {1} apps",
                        &[format_bytes(freed as f64), apps.to_string()],
                    ),
                ),
                Err(error) => (
                    EventLevel::Error,
                    crate::i18n::format("Cannot free memory: {0}", &[error]),
                ),
            };
            if std::mem::take(&mut state.memory_from_tray)
                && backend
                    .notifications
                    .load(std::sync::atomic::Ordering::Relaxed)
            {
                backend.send(UiCommand::Notify(message.0, message.1.clone()));
            }
            data.message = Some(message);
        }
        if crate::tray::take_free_memory_request(&ctx)
            && !state.toolkit.freeing_memory()
            && let Some(snap) = &data.snapshot
        {
            state.toolkit.free_memory(&ctx, &snap.processes);
            state.memory_from_tray = true;
        }
        if std::mem::take(&mut state.background_start) && data.alert_watch.active.is_none() {
            let window = backend.window.load(std::sync::atomic::Ordering::Relaxed);
            // Glow shows the window after the first paint, then applies this
            // command. Preserve a window already raised by a native show.
            if window == 0 || !wtm_core::window::is_visible(window) {
                ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
            }
        }
        // Native creation/minimization can briefly leave no client area.
        // Keep visibility handling above, but defer page layout until there
        // is room for grids to subtract their gutters safely.
        let available = ui.available_size();
        if available.x <= 0.0 || available.y <= 0.0 {
            ctx.request_repaint_after(Duration::from_millis(50));
            return;
        }
        let mut intents = Vec::new();
        let mut service_cmds: Vec<UiCommand> = Vec::new();
        if let Some(path) =
            ctx.input(|i| i.raw.dropped_files.first().map(|f| f.path().to_path_buf()))
        {
            state.tab = Tab::Disks;
            state.disks_locks = true;
            state.file_locks.dropped(&path, &ctx);
        }

        if state.check_updates
            && state
                .last_update_check
                .is_none_or(|t| t.elapsed() >= UPDATE_CHECK_EVERY)
        {
            state.last_update_check = Some(Instant::now());
            service_cmds.push(UiCommand::CheckUpdate);
        }
        // Before the pages: a text field that Esc just left keeps it.
        shortcuts(&ctx, state);
        update_bar(ui, &data, state, &mut service_cmds);
        update_prompt(&ctx, &data, state, &mut service_cmds);

        let window_width = ui.ctx().content_rect().width();
        let inspector = state.tab == Tab::Processes
            && data.snapshot.is_some()
            && state
                .inspector_mode
                .visible(window_width, state.processes.selected.is_some());
        // Concept A ("Obsidian Command Deck"): fixed 56px left icon pillar dock
        // gives the workspace and process table ~200px more horizontal room.
        let budget = workspace_budget(
            window_width,
            Some(true),
            inspector,
            NAV_RAIL,
        );
        custom_titlebar(ui, &ctx, &data, state);
        custom_window_chrome_overlay(&ctx);
        let dock_fill = if crate::theme::is_oled(&ctx) {
            Color32::from_rgb(9, 9, 11)
        } else if ui.visuals().dark_mode {
            Color32::from_rgb(27, 27, 30)
        } else {
            Color32::WHITE
        };
        let dock_border = if crate::theme::is_oled(&ctx) {
            Color32::from_rgb(36, 36, 43)
        } else if ui.visuals().dark_mode {
            Color32::from_rgb(47, 47, 55)
        } else {
            Color32::from_rgb(218, 222, 230)
        };
        egui::Panel::left("nav")
            .frame(egui::Frame::new().fill(dock_fill).inner_margin(0.0))
            .resizable(false)
            .exact_size(NAV_RAIL)
            .show(ui, |ui| {
                let r = ui.max_rect();
                ui.painter().line_segment(
                    [r.right_top(), r.right_bottom()],
                    egui::Stroke::new(1.0, dock_border),
                );
                pillar_dock(ui, &data, state);
            });
        egui::Panel::bottom("status")
            .frame(crate::theme::surface(ui).inner_margin(egui::Margin::symmetric(10, 4)))
            .show(ui, |ui| {
                // One line: the actions keep their size at the right and the
                // facts on the left share what is left, the CPU and memory
                // summary shortened first. A message goes beside them while
                // there is room for it, else on a line of its own.
                ui.spacing_mut().item_spacing = egui::vec2(10.0, 5.0);
                ui.style_mut().override_font_id = Some(egui::FontId::proportional(12.0));
                let message = data.message.as_ref().map(|(level, text)| {
                    (level_color(ui, *level), crate::i18n::message(text).into_owned())
                });
                let mut message_below = false;
                ui.horizontal(|ui| {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        // Right to left: the last action first. Icons on a
                        // narrow window, so the facts keep their room in
                        // every language.
                        let narrow = ui.ctx().content_rect().width() < NAV_AUTO_COLLAPSE;
                        let action = |ui: &mut Ui, glyph: char, label: &str| {
                            if narrow {
                                crate::theme::icon_button(ui, true, glyph, label)
                            } else {
                                ui.small_button(label)
                            }
                        };
                        if !data.elevated
                            && action(
                                ui,
                                crate::theme::icon::ADMIN,
                                crate::i18n::tr("Restart as administrator"),
                            )
                            .on_hover_text(crate::i18n::tr(
                                "Control every process, including those of other users and services",
                            ))
                            .clicked()
                        {
                            service_cmds.push(UiCommand::RestartElevated);
                        }
                        if state.tab == Tab::Processes {
                            state.inspector_mode.menu(ui);
                        }
                        // One click from any page; the RAM Cleaner shows
                        // what it freed.
                        let freeing = state.toolkit.freeing_memory();
                        let label = crate::i18n::tr("Free memory now");
                        let free = if narrow {
                            crate::theme::icon_button(
                                ui,
                                !freeing && data.snapshot.is_some(),
                                crate::theme::icon::MEMORY,
                                label,
                            )
                        } else {
                            ui.add_enabled(
                                !freeing && data.snapshot.is_some(),
                                egui::Button::new(label).small(),
                            )
                        }
                        .on_hover_text(crate::i18n::tr(
                            "Trim the working sets of running apps to free RAM. Right-click to open the RAM Cleaner.",
                        ));
                        if free.clicked()
                            && let Some(snap) = &data.snapshot
                        {
                            state.toolkit.free_memory(ui.ctx(), &snap.processes);
                        }
                        free.context_menu(|ui| {
                            if ui.button(crate::i18n::tr("Open RAM Cleaner")).clicked() {
                                state.toolkit.open_subtab(crate::toolkit_view::RAM_CLEANER);
                                state.tab = Tab::Toolkit;
                                ui.close();
                            }
                        });
                        if freeing {
                            ui.spinner();
                        }
                        if action(ui, crate::theme::icon::RUN, crate::i18n::tr("Run new task"))
                            .on_hover_text(crate::i18n::tr(
                                "Start a program, folder, document or website",
                            ))
                            .clicked()
                        {
                            state.run_task = Some((String::new(), false));
                        }
                        if !data.kill_list.is_empty()
                            && ui
                                .small_button(
                                    RichText::new(crate::i18n::tr("🚨 Panic"))
                                        .strong()
                                        .color(crate::theme::text_color(ui, BAD)),
                                )
                                .on_hover_text(crate::i18n::tr(
                                    "End everything on the kill list (Ctrl+Shift+K)",
                                ))
                                .clicked()
                        {
                            state.panic = true;
                        }
                        ui.separator();
                        ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                            // Facts that still do not fit are cut at the actions.
                            ui.set_clip_rect(ui.clip_rect().intersect(ui.max_rect()));
                            ui.weak(concat!("v", env!("CARGO_PKG_VERSION")));
                            crate::theme::divider(ui);
                            mode_badge(
                                ui,
                                data.mode,
                                crate::backend::service_problem(data.service_error.as_deref()),
                                stale_age(&data, Instant::now()),
                            );
                            // A narrow window leaves the age of current data
                            // to the CPU and memory summary's room; data out
                            // of date still says so.
                            let now = Instant::now();
                            let narrow = ui.ctx().content_rect().width() < NAV_AUTO_COLLAPSE;
                            if !matches!(state.tab, Tab::Hardware | Tab::InstalledApps)
                                && !(narrow
                                    && matches!(
                                        data.sample_freshness(now),
                                        crate::backend::SampleFreshness::Current(_)
                                    ))
                            {
                                data_age(ui, &data, now);
                            }
                            if let Some(game) = data.status.as_ref().and_then(|s| s.game.as_ref())
                            {
                                ui.label(
                                    RichText::new(crate::i18n::tr("▶ Game mode"))
                                        .color(crate::theme::text_color(ui, crate::theme::GPU))
                                        .strong(),
                                )
                                .on_hover_text(crate::overview::game_text(game));
                            }
                            if let Some(rescue) =
                                data.status.as_ref().and_then(|s| s.rescue_core.as_ref())
                            {
                                ui.label(
                                    RichText::new(crate::i18n::tr("⛨ Rescue core"))
                                        .color(crate::theme::text_color(ui, crate::theme::CPU))
                                        .strong(),
                                )
                                .on_hover_text(crate::overview::rescue_text(rescue));
                            }
                            // Room the message wants beside the facts: all of
                            // it, or enough to read its start.
                            let wanted = message.as_ref().map_or(0.0, |(_, text)| {
                                let width = ui
                                    .painter()
                                    .layout_no_wrap(
                                        text.clone(),
                                        egui::FontId::proportional(12.0),
                                        Color32::WHITE,
                                    )
                                    .size()
                                    .x;
                                width.min(STATUS_MESSAGE_MIN_WIDTH) + 10.0
                            });
                            // The message beside the facts when its start
                            // fits, else below; the summary gets the rest.
                            let mut room = ui.available_width();
                            if message.is_some() {
                                if room >= wanted {
                                    room -= wanted;
                                } else {
                                    message_below = true;
                                }
                            }
                            if let Some(s) = &data.snapshot {
                                let cpu = format!("{:.0}", s.system.cpu_percent);
                                let used = format_bytes(s.system.memory_used() as f64);
                                let total = format_bytes(s.system.memory_total as f64);
                                let summary = crate::i18n::format(
                                    "CPU {0}%   Memory {1} / {2}",
                                    &[cpu.clone(), used.clone(), total.clone()],
                                );
                                // Shorter forms when the whole summary does
                                // not fit, so the numbers stay readable.
                                let [short, shortest] = status_summary_short(&cpu, &used, &total);
                                let shown = [summary.clone(), short]
                                    .into_iter()
                                    .find(|text| {
                                        ui.painter()
                                            .layout_no_wrap(
                                                text.clone(),
                                                egui::FontId::proportional(12.0),
                                                Color32::WHITE,
                                            )
                                            .size()
                                            .x
                                            <= room
                                    })
                                    .unwrap_or(shortest);
                                // Shortened, but not to a lone ellipsis.
                                if room >= STATUS_SUMMARY_MIN_WIDTH {
                                    ui.scope(|ui| {
                                        ui.set_max_width(room);
                                        ui.add(egui::Label::new(&shown).truncate())
                                            .on_hover_text(&summary);
                                    });
                                }
                            }
                            if let Some((color, text)) = &message
                                && !message_below
                            {
                                ui.add(
                                    egui::Label::new(RichText::new(text).color(*color)).truncate(),
                                )
                                .on_hover_text(text);
                            }
                        });
                    });
                });
                if message_below && let Some((color, text)) = &message {
                    ui.add(egui::Label::new(RichText::new(text).color(*color)).truncate())
                        .on_hover_text(text);
                }
            });
        sub_tab_bar(ui, &data, state);

        // Only the process table shows them; rebuilt once per data update.
        let labels_key = (data.revision, state.language);
        let (managed, labels_valid): (ManagedMap, bool) = match state.limit_labels.take() {
            Some((key, labels)) if key == labels_key => (labels, true),
            _ if state.tab == Tab::Processes => (limit_labels(data.status.as_ref()), true),
            _ => (ManagedMap::new(), false),
        };

        if state.tab == Tab::Processes && state.resource_strip {
            egui::Panel::top("process_workspace_header")
                .frame(crate::theme::surface(ui))
                .show(ui, |ui| {
                    crate::theme::workspace(ui, |ui| {
                        if stale_age(&data, Instant::now()).is_some() {
                            ui.multiply_opacity(STALE_OPACITY);
                        }
                        if let Some(resource) =
                            crate::resource_strip::show(ui, &data, state.display.band)
                        {
                            state.performance_focus = Some(resource);
                            state.tab = Tab::Performance;
                        }
                    });
                });
        }

        // Dragged far past its narrowest, the inspector closes when the
        // drag ends, and stays at its narrowest until then.
        let resize = ui
            .ctx()
            .read_response(ui.scope_id().with("details").with("__resize"))
            .filter(|r| r.dragged() || r.drag_stopped());
        let edge = ui.available_rect_before_wrap().right();
        let closing = resize
            .as_ref()
            .and_then(egui::Response::interact_pointer_pos)
            .is_some_and(|pointer| edge - pointer.x < INSPECTOR_CLOSE);
        let closed = inspector && closing && resize.as_ref().is_some_and(|r| r.drag_stopped());
        if closed {
            state.inspector_mode = crate::workspace_inspector::Mode::Hidden;
        }

        // Re-checked: a page chosen in the navigation this frame has no
        // inspector.
        if inspector
            && !closed
            && state.tab == Tab::Processes
            && let Some(snap) = &data.snapshot
        {
            let selected = state.processes.selected.clone();
            // Never so narrow that its facts wrap to a word a line, nor so
            // wide that the table beside it loses its last columns.
            let shown = egui::Panel::right("details")
                .frame(crate::theme::surface(ui).inner_margin(crate::theme::CONTENT_PADDING))
                .resizable(true)
                // Room for its actions on one line.
                .default_size(410.0)
                .size_range(budget.inspector)
                .show(ui, |ui| {
                    ui.add_space(0.0);
                    let close_label = crate::i18n::tr(if selected.is_some() {
                        "Close details"
                    } else {
                        "Close system overview"
                    });
                    let close = ui
                        .horizontal(|ui| {
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                let response = ui.add(
                                    egui::Button::new(RichText::new("×").size(18.0))
                                        .frame(false)
                                        .min_size(egui::vec2(24.0, 24.0)),
                                );
                                response.widget_info(|| {
                                    egui::WidgetInfo::labeled(
                                        egui::Role::Button,
                                        response.enabled(),
                                        close_label,
                                    )
                                });
                                response
                                    .on_hover_text(if selected.is_some() {
                                        format!("{close_label} (Esc)")
                                    } else {
                                        close_label.into()
                                    })
                                    .clicked()
                            })
                            .inner
                        })
                        .inner;
                    if close {
                        if selected.is_some() {
                            state.processes.selected = None;
                        } else {
                            state.inspector_mode = crate::workspace_inspector::Mode::Hidden;
                        }
                    }
                    // Text wraps at the panel's width; anything that cannot
                    // (a long path or service list) scrolls inside the panel
                    // instead of widening it past its range over the table.
                    let mut area = egui::ScrollArea::both()
                        .auto_shrink([false, true])
                        .id_salt((
                            "process_details",
                            selected.as_ref().map(|p| (p.pid, p.create_time)),
                        ));
                    if let Some(y) = crate::theme::take_scroll(ui, "process_details") {
                        area = area.vertical_scroll_offset(y);
                    }
                    let out = area.show(ui, |ui| {
                        if let Some(sel) = &selected {
                            details_panel(ui, &data, snap, sel, &mut intents);
                        } else {
                            if crate::workspace_inspector::show(ui, &data) {
                                state.ai.open_system();
                            }
                        }
                    });
                    let fill = ui.visuals().panel_fill;
                    crate::theme::more_below(ui, "process_details", &out, fill);
                });
            if closing {
                let rect = shown.response.rect;
                let painter = ui.painter().with_clip_rect(rect);
                painter.rect_filled(rect, 0.0, ui.visuals().panel_fill.gamma_multiply(0.9));
                painter.text(
                    rect.center(),
                    egui::Align2::CENTER_CENTER,
                    crate::i18n::tr("Release to close"),
                    egui::FontId::proportional(15.0),
                    ui.visuals().strong_text_color(),
                );
            }
        }

        egui::CentralPanel::default()
            .frame(crate::theme::surface(ui))
            .show(ui, |ui| {
                ui.spacing_mut().item_spacing = egui::Vec2::ZERO;
                let now = Instant::now();
                let anim_start = match state.tab_anim {
                    None => {
                        let settled = now - Duration::from_secs(1);
                        state.tab_anim = Some((state.tab, settled));
                        settled
                    }
                    Some((prev, _)) if prev != state.tab => {
                        let next = if cfg!(test) {
                            now - Duration::from_secs(1)
                        } else {
                            now
                        };
                        state.tab_anim = Some((state.tab, next));
                        next
                    }
                    Some((_, started)) => started,
                };
                let anim_t = (now.saturating_duration_since(anim_start).as_secs_f32() / 0.14)
                    .clamp(0.0, 1.0);
                if anim_t < 1.0 {
                    let eased = 1.0 - (1.0 - anim_t).powi(3);
                    ui.add_space((1.0 - eased) * 7.0);
                    ui.multiply_opacity(0.35 + 0.65 * eased);
                    ui.ctx().request_repaint();
                }
                state.security_center.sync_with_service(&data, ui.ctx());
                state.security_center.poll_background(ui.ctx());
                state.security_center.poll_heuristics(&data, ui.ctx());
                state.security_center.poll_firewall_guard(&data, ui.ctx());
                if !matches!(state.tab, Tab::Hardware | Tab::InstalledApps) {
                    stale_banner(ui, &data, now);
                }
                // Values that stopped updating must not pass for live ones.
                if !matches!(state.tab, Tab::Hardware | Tab::InstalledApps)
                    && stale_age(&data, now).is_some()
                {
                    ui.multiply_opacity(STALE_OPACITY);
                }
                if state.tab == Tab::Settings {
                    crate::settings::page_bar(ui, &mut state.config.page);
                }
                let scroll_page = match state.tab {
                    Tab::Settings => state.config.page.scrolls(),
                    Tab::Disks => state.disks_locks || !state.disks.analysis_open(),
                    _ => matches!(
                        state.tab,
                        Tab::Overview
                            | Tab::Sensors
                            | Tab::Governor
                            | Tab::Limits
                            | Tab::Cores
                            | Tab::AppPower
                            | Tab::KillList
                            | Tab::Hardware
                            | Tab::InstalledApps
                    ),
                };
                let page_id = state.tab.label();
                let settings_page = state.config.page;
                let mut content = |ui: &mut Ui| match state.tab {
                    Tab::Hardware => {
                        ui.horizontal_wrapped(|ui| {
                            crate::theme::choice(
                                ui,
                                &mut state.hardware_devices,
                                false,
                                crate::i18n::tr("Specifications"),
                            );
                            crate::theme::choice(
                                ui,
                                &mut state.hardware_devices,
                                true,
                                crate::i18n::tr("Devices and health"),
                            );
                        });
                        if state.hardware_devices {
                            state.devices.show(ui);
                        } else {
                            crate::inventory::specifications(ui);
                        }
                    }
                    Tab::InstalledApps => {
                        ui.horizontal_wrapped(|ui| {
                            crate::theme::choice(
                                ui,
                                &mut state.applications_page,
                                0,
                                crate::i18n::tr("Desktop apps"),
                            );
                            crate::theme::choice(
                                ui,
                                &mut state.applications_page,
                                1,
                                crate::i18n::tr("Store apps"),
                            );
                            crate::theme::choice(
                                ui,
                                &mut state.applications_page,
                                2,
                                crate::i18n::tr("Package updates"),
                            );
                        });
                        let settings = if state.applications_page == 0 {
                            state.installed_apps.show(ui)
                        } else {
                            state.packages.show(ui, state.applications_page == 1)
                        };
                        if settings {
                            service_cmds.push(UiCommand::Run {
                                line: "ms-settings:appsfeatures".into(),
                                elevated: false,
                            });
                        }
                    }
                    Tab::Processes => match &data.snapshot {
                        Some(snap) => {
                            // Numbered as on the Performance page, else by LUID.
                            let gpu_order: Vec<String> = if data.perf_facts.gpus.is_empty() {
                                snap.system.gpus.iter().map(|g| g.luid.clone()).collect()
                            } else {
                                data.perf_facts
                                    .gpus
                                    .iter()
                                    .map(|g| g.luid.clone())
                                    .collect()
                            };
                            let extra = crate::processes::Extra {
                                topology: data.cpu_topology.as_ref(),
                                labels: &managed,
                                command_lines: &data.command_lines,
                                image_paths: &data.image_paths,
                                descriptions: &data.descriptions,
                                icons: &data.icons,
                                hung: &data.hung,
                                facts: &data.facts,
                                versions: &data.versions,
                                services: &data.hosted_services,
                                gpu_order: &gpu_order,
                                gui_objects: &data.gui_objects,
                                publishers: &data.publishers,
                                process_states: &data.process_states,
                            };
                            // GDI and USER objects, I/O priority and
                            // efficiency mode are read only while shown.
                            if state.processes.visible.iter().any(|c| c.live()) {
                                data.gui_objects_wanted_ms.store(
                                    wtm_core::hardware::unix_ms(),
                                    std::sync::atomic::Ordering::Relaxed,
                                );
                            }
                            crate::theme::work_surface(ui, |ui| {
                                intents.extend(state.processes.ui_cached(
                                    ui,
                                    snap,
                                    &extra,
                                    data.revision,
                                ));
                            });
                        }
                        None => crate::theme::loading(ui, crate::i18n::tr("Loading processes…")),
                    },
                    Tab::Performance => performance_focused(
                        ui,
                        &data,
                        state.performance_focus.take(),
                        &mut state.charts,
                        &mut state.performance,
                    ),
                    Tab::Disks => {
                        ui.horizontal_wrapped(|ui| {
                            crate::theme::choice(
                                ui,
                                &mut state.disks_locks,
                                false,
                                crate::i18n::tr("Disk usage"),
                            );
                            crate::theme::choice(
                                ui,
                                &mut state.disks_locks,
                                true,
                                crate::i18n::tr("File owners"),
                            );
                        });
                        if state.disks_locks {
                            if let Some(process) = state.file_locks.show(ui) {
                                intents.push(Intent::Reveal(process));
                            }
                        } else {
                            if let Some(process) =
                                crate::disks_tab::disks_tab(ui, &data, &mut state.disks)
                            {
                                intents.push(Intent::Reveal(process));
                            }
                        }
                    }
                    Tab::Sensors => {
                        service_cmds.extend(crate::sensors::sensors(ui, &data, &mut state.sensors))
                    }
                    Tab::Governor => {
                        ui.horizontal_wrapped(|ui| {
                            crate::theme::choice(
                                ui,
                                &mut state.governor_rules,
                                false,
                                crate::i18n::tr("Protection status"),
                            );
                            crate::theme::choice(
                                ui,
                                &mut state.governor_rules,
                                true,
                                crate::i18n::tr("Rules and profiles"),
                            );
                        });
                        if state.governor_rules {
                            if let Some(cmd) = state.rules.show(ui, &data) {
                                service_cmds.push(cmd);
                            }
                        } else {
                            governor(ui, &data, &mut intents);
                        }
                    }
                    Tab::Containers => {
                        crate::container_alerts::notices(ui, &mut data.container_alerts);
                        let data = &mut *data;
                        crate::containers::show_with(
                            ui,
                            &data.docker,
                            Some(&mut data.container_history),
                            &mut state.containers,
                        )
                    }
                    Tab::Events => intents.extend(events(ui, &data, &mut state.events)),
                    Tab::History => {
                        ui.horizontal_wrapped(|ui| {
                            crate::theme::choice(
                                ui,
                                &mut state.history_incidents,
                                false,
                                crate::i18n::tr("Application trends"),
                            );
                            crate::theme::choice(
                                ui,
                                &mut state.history_incidents,
                                true,
                                crate::i18n::tr("Recorded incidents"),
                            );
                        });
                        if state.history_incidents {
                            if let Some(process) = state.incidents.show(ui, &data) {
                                intents.push(Intent::Reveal(process));
                            }
                        } else {
                            if views::app_history(ui, &data, &mut state.history) {
                                state.history_dirty = true;
                            }
                            if let Some((app, cores)) = state.history.limit_request.take() {
                                state.limits.prefill_cores(&app, cores);
                                state.tab = Tab::Limits;
                            }
                        }
                    }
                    Tab::Startup => {
                        if let Some(cmd) = views::startup(
                            ui,
                            &data,
                            &mut state.selected_startup,
                            &mut state.startup_filter,
                        ) {
                            service_cmds.push(cmd);
                        }
                    }
                    Tab::Users => {
                        if let Some((id, user, op)) = views::users(ui, &data) {
                            if op == crate::backend::SessionOp::Message {
                                let me = std::env::var("USERNAME").unwrap_or_default();
                                let title = crate::i18n::format("Message from {0}", &[me]);
                                state.compose_message = Some((id, user, title, String::new()));
                            } else {
                                state.confirm_session = Some((id, user, op));
                            }
                        }
                    }
                    Tab::Overview => {
                        let sec_banner = state.security_center.overview_banner();
                        let (cmds, more, sec_action) = crate::overview::overview(
                            ui,
                            &data,
                            &state.overview_layout,
                            &sec_banner,
                            state.ui_mode == UiMode::Basic,
                        );
                        match sec_action {
                            crate::overview::SecurityBarAction::PauseAll => {
                                state
                                    .security_center
                                    .pause_all_protection(std::time::Duration::from_secs(3600));
                            }
                            crate::overview::SecurityBarAction::ResumeAll => {
                                state.security_center.resume_all_protection();
                            }
                            crate::overview::SecurityBarAction::None => {}
                        }
                        service_cmds.extend(cmds);
                        intents.extend(more);
                    }
                    Tab::SecurityOverview => {
                        if let Some(target) = crate::security_center::show_overview(
                            ui,
                            &data,
                            &mut state.security_center,
                            &mut service_cmds,
                        ) {
                            state.tab = match target {
                                crate::security_center::OverviewNav::AntiVirus => Tab::VirusScanner,
                                crate::security_center::OverviewNav::Firewall => Tab::PacketTrace,
                                crate::security_center::OverviewNav::VaultGuard => Tab::VaultGuard,
                                crate::security_center::OverviewNav::ThreatHeuristics => {
                                    Tab::ThreatHeuristics
                                }
                                crate::security_center::OverviewNav::SecurityUpdates => {
                                    Tab::SecurityUpdates
                                }
                                crate::security_center::OverviewNav::SecuritySettings => {
                                    Tab::SecuritySettings
                                }
                            };
                        }
                    }
                    Tab::PacketTrace => {
                        crate::security_center::show_packet_trace(
                            ui,
                            &data,
                            &mut state.security_center,
                            &mut service_cmds,
                        );
                    }
                    Tab::VirusScanner => {
                        crate::security_center::show_virus_scanner(
                            ui,
                            &data,
                            &mut state.security_center,
                            &mut service_cmds,
                        );
                    }
                    Tab::VaultGuard => {
                        crate::security_center::show_vault_guard(
                            ui,
                            &data,
                            &mut state.security_center,
                            &mut service_cmds,
                        );
                    }
                    Tab::ThreatHeuristics => {
                        crate::security_center::show_threat_heuristics(
                            ui,
                            &data,
                            &mut state.security_center,
                            &mut service_cmds,
                        );
                    }
                    Tab::SecurityUpdates => {
                        crate::security_center::show_security_updates(
                            ui,
                            &data,
                            &mut state.security_center,
                            &mut service_cmds,
                        );
                    }
                    Tab::SecuritySettings => {
                        crate::security_center::show_security_settings(
                            ui,
                            &data,
                            &mut state.security_center,
                            &mut service_cmds,
                        );
                    }
                    Tab::Toolkit => {
                        let is_intel = data
                            .hardware
                            .bd_prochot
                            .as_ref()
                            .is_some_and(|b| b.intel_cpu);
                        if !is_intel && state.toolkit_section == ToolkitSection::Intel {
                            state.toolkit_section = ToolkitSection::Optimizer;
                        }
                        match state.toolkit_section {
                            ToolkitSection::Optimizer => {
                                let procs = data
                                    .snapshot
                                    .as_ref()
                                    .map(|s| s.processes.as_slice())
                                    .unwrap_or(&[]);
                                state.toolkit.show(ui, procs);
                            }
                            ToolkitSection::Startup => {
                                if let Some(cmd) = views::startup(
                                    ui,
                                    &data,
                                    &mut state.selected_startup,
                                    &mut state.startup_filter,
                                ) {
                                    service_cmds.push(cmd);
                                }
                            }
                            ToolkitSection::InstalledApps => {
                                ui.horizontal_wrapped(|ui| {
                                    crate::theme::choice(
                                        ui,
                                        &mut state.applications_page,
                                        0,
                                        crate::i18n::tr("Desktop apps"),
                                    );
                                    crate::theme::choice(
                                        ui,
                                        &mut state.applications_page,
                                        1,
                                        crate::i18n::tr("Store apps"),
                                    );
                                    crate::theme::choice(
                                        ui,
                                        &mut state.applications_page,
                                        2,
                                        crate::i18n::tr("Package updates"),
                                    );
                                });
                                let settings = if state.applications_page == 0 {
                                    state.installed_apps.show(ui)
                                } else {
                                    state.packages.show(ui, state.applications_page == 1)
                                };
                                if settings {
                                    service_cmds.push(UiCommand::Run {
                                        line: "ms-settings:appsfeatures".into(),
                                        elevated: false,
                                    });
                                }
                            }
                            ToolkitSection::Users => {
                                if let Some((id, user, op)) = views::users(ui, &data) {
                                    if op == crate::backend::SessionOp::Message {
                                        let me = std::env::var("USERNAME").unwrap_or_default();
                                        let title =
                                            crate::i18n::format("Message from {0}", &[me]);
                                        state.compose_message =
                                            Some((id, user, title, String::new()));
                                    } else {
                                        state.confirm_session = Some((id, user, op));
                                    }
                                }
                            }
                            ToolkitSection::Intel => {
                                if let Some(bd) =
                                    data.hardware.bd_prochot.as_ref().filter(|b| b.intel_cpu)
                                {
                                    crate::sensors::bd_prochot_card(ui, &data, bd);
                                } else {
                                    ui.weak("Waiting for Intel CPU hardware telemetry…");
                                }
                            }
                        }
                    }
                    Tab::About => {
                        let ctx = ui.ctx().clone();
                        let diagnostics = || crate::diagnostics::for_window(&data, &ctx);
                        let bar_hidden = matches!(
                            &data.update,
                            crate::backend::UpdateState::Available(r)
                                if state.update_later
                                    || state.skip_version.as_deref() == Some(&r.tag)
                        );
                        match crate::about::about(
                            ui,
                            &data.update,
                            bar_hidden,
                            frames.summary(),
                            &diagnostics,
                        ) {
                            crate::about::Asked::CheckForUpdates => {
                                state.last_update_check = Some(Instant::now());
                                service_cmds.push(UiCommand::CheckUpdate);
                            }
                            crate::about::Asked::ShowUpdate => {
                                state.update_later = false;
                                state.skip_version = None;
                                state.update_prompt_dismissed_tag = None;
                            }
                            crate::about::Asked::SupportBundle => {
                                state.support_bundle = Some(Default::default());
                            }
                            crate::about::Asked::Nothing => {}
                        }
                    }
                    Tab::Limits => {
                        service_cmds.extend(crate::limits_tab::limits_tab(
                            ui,
                            &data,
                            &mut state.limits,
                        ));
                    }
                    Tab::Cores => {
                        service_cmds.extend(crate::cores_view::cores_tab(
                            ui,
                            &data,
                            &mut state.cores,
                        ));
                    }
                    Tab::AppPower => {
                        service_cmds.extend(crate::app_power_view::app_power_tab(
                            ui,
                            &data,
                            &mut state.app_power,
                        ));
                    }
                    Tab::KillList => {
                        service_cmds.extend(crate::kill_tab::kill_tab(
                            ui,
                            &data,
                            &mut state.kill,
                            &mut state.panic,
                        ));
                    }
                    Tab::Settings => match state.config.page {
                        crate::settings::Page::Appearance => {
                            crate::theme::option_group(ui, crate::i18n::tr("Language and theme"));
                            language_settings(ui, state, crate::i18n::save);
                            theme_settings(ui);
                            crate::preferences::appearance(
                                ui,
                                &mut state.display,
                                &mut state.nav_collapsed,
                            );
                            crate::theme::option_group(ui, crate::i18n::tr("Overview"));
                            if ui
                                .button(crate::i18n::tr("Customize Overview…"))
                                .on_hover_text(crate::i18n::tr("Choose the cards and their order"))
                                .clicked()
                            {
                                state.overview_editor = Some(crate::overview_layout::Editor::new(
                                    &state.overview_layout,
                                ));
                            }
                        }
                        crate::settings::Page::Processes => {
                            if crate::preferences::processes(
                                ui,
                                &mut state.display,
                                &mut state.resource_strip,
                                &mut state.inspector_mode,
                                &mut state.processes,
                            ) {
                                state.processes.open_column_editor();
                                state.tab = Tab::Processes;
                            }
                        }
                        crate::settings::Page::Charts => {
                            crate::preferences::charts(ui, &mut state.charts)
                        }
                        crate::settings::Page::Window => {
                            if let Some(command) = window_settings(ui, state, &data) {
                                backend.send(command);
                            }
                            if crate::numeric_tray::settings(ui, &mut state.numeric_tray, &data) {
                                state.tab = Tab::Sensors;
                            }
                        }
                        crate::settings::Page::Telegram => {
                            service_cmds.extend(crate::telegram_settings::telegram(
                                ui,
                                &data,
                                &mut state.telegram,
                            ));
                        }
                        crate::settings::Page::Ai => {
                            crate::ai_assistant::settings(ui, &mut state.ai_settings);
                        }
                        crate::settings::Page::Service | crate::settings::Page::File => {
                            service_cmds.extend(crate::settings::settings(
                                ui,
                                &data,
                                &mut state.config,
                            ));
                        }
                    },
                    Tab::Services => {
                        let mut command = service_bar(ui, &data, state.selected_service.as_deref());
                        if let Some(service) =
                            views::services(ui, &data, &mut state.services_filter, &mut command)
                        {
                            state.selected_service = Some(service.name);
                        }
                        match command {
                            Some(UiCommand::Service { name, op })
                                if Change::needs_confirming(op) =>
                            {
                                let display = data
                                    .services
                                    .as_ref()
                                    .and_then(|r| r.as_ref().ok())
                                    .and_then(|list| list.iter().find(|s| s.name == name))
                                    .map_or_else(|| name.clone(), |s| s.display_name.clone());
                                state.confirm_change = Some(Change::Service { name, display, op });
                            }
                            Some(cmd) => service_cmds.push(cmd),
                            None => {}
                        }
                    }
                    Tab::Network => {
                        let only = state
                            .processes
                            .selected
                            .clone()
                            .filter(|r| state.network_all_for.as_ref() != Some(r));
                        match views::network(ui, &data, &mut state.network_filter, only.as_ref()) {
                            Some(views::NetworkAction::Close(local, remote)) => {
                                service_cmds.push(UiCommand::CloseConnection { local, remote });
                            }
                            Some(views::NetworkAction::Unblock(path)) => {
                                service_cmds.push(UiCommand::Firewall { path, block: false });
                            }
                            Some(views::NetworkAction::Reveal(process)) => {
                                intents.push(Intent::Reveal(process))
                            }
                            Some(views::NetworkAction::ShowAll) => {
                                state.network_all_for = state.processes.selected.clone();
                            }
                            None => {}
                        }
                    }
                    Tab::Ports => {
                        crate::ports_tab::ports_tab(ui, &data, &mut state.ports, &mut intents);
                    }
                };
                let mut page_content = |ui: &mut Ui| {
                    crate::theme::workspace(ui, &mut content);
                };
                if scroll_page {
                    let mut area = egui::ScrollArea::vertical()
                        .id_salt(("page", page_id, settings_page))
                        .auto_shrink([false, false]);
                    if let Some(y) = crate::theme::take_scroll(ui, page_id) {
                        area = area.vertical_scroll_offset(y);
                    }
                    let out = area.show(ui, &mut page_content);
                    crate::theme::more_below(ui, page_id, &out, ui.visuals().panel_fill);
                } else {
                    page_content(ui);
                }
                state.security_center.drain_ipc_actions(&mut service_cmds);
            });
        if labels_valid {
            state.limit_labels = Some((labels_key, managed));
        }

        if ctx.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::F1)) {
            state.experience.help = true;
        }
        if let Some(destination) = state.experience.overlays(&ctx) {
            use crate::experience::Destination;
            match destination {
                Destination::Overview => state.tab = Tab::Overview,
                Destination::Hardware => {
                    state.tab = Tab::Hardware;
                    state.hardware_devices = true;
                }
                Destination::Applications => {
                    state.tab = Tab::InstalledApps;
                }
                Destination::Rules => {
                    state.tab = Tab::Governor;
                    state.governor_rules = true;
                }
                Destination::History => {
                    state.tab = Tab::History;
                    state.history_incidents = true;
                }
            }
        }
        quick_navigation(&ctx, state);
        state.installed_apps.dialog(&ctx);
        if crate::ai_assistant::chat_window(&ctx, &mut state.ai) {
            state.tab = Tab::Settings;
            state.config.page = crate::settings::Page::Ai;
        }
        match crate::find_view::window(&ctx, &mut state.processes.find, &data) {
            Some(crate::find_view::FindAction::Search(query)) => {
                backend.send(UiCommand::Find(Some(query)));
            }
            Some(crate::find_view::FindAction::Stop) => backend.send(UiCommand::Find(None)),
            Some(crate::find_view::FindAction::Select(target)) => {
                // Only the process that was found: its ID may since belong
                // to another.
                if crate::find_view::still_running(&data, &target) {
                    // As any other way of showing a process: its details are
                    // loaded and its row is shown whatever the list filters.
                    intents.push(Intent::Reveal(target));
                    state.processes.find.open = false;
                    state.processes.find.note = None;
                } else {
                    state.processes.find.note = Some("That process has exited.");
                }
            }
            None => {}
        }
        if let Some((target, command)) = state.confirm.clone() {
            let modal = egui::Modal::new(egui::Id::unique("confirm"))
        .frame(crate::theme::dialog_frame(&ctx))
        .show(&ctx, |ui| {
                ui.heading(describe(command));
                let values = [
                    describe(command),
                    target.name.clone(),
                    target.pid.to_string(),
                ];
                ui.label(if command == Command::Suspend {
                    crate::i18n::format(
                        "{0} \"{1}\" (PID {2})? Its windows stop responding and it does no work until it is resumed. Programs waiting for it may also stop responding.",
                        &values,
                    )
                } else if command == Command::Priority(wtm_core::control::PriorityClass::Realtime) {
                    crate::i18n::format(
                        "{0} \"{1}\" (PID {2})? A realtime process runs before Windows itself, so a busy one can make the mouse, keyboard and disk stop responding. Windows gives High instead unless TaskCat runs as administrator or through its service.",
                        &values,
                    )
                } else {
                    crate::i18n::format(
                        "{0} \"{1}\" (PID {2})? Unsaved data in that program will be lost.",
                        &values,
                    )
                });
                ui.add_space(0.0);
                ui.horizontal(|ui| {
                    if ui
                        .button(
                            RichText::new(describe(command))
                                .color(crate::theme::text_color(ui, BAD)),
                        )
                        .clicked()
                    {
                        intents.push(Intent::Command(target.clone(), command));
                        state.confirm = None;
                    }
                    if ui.button(crate::i18n::tr("Cancel")).clicked() {
                        state.confirm = None;
                    }
                });
            });
            if modal.should_close() {
                state.confirm = None;
            }
        }

        if let Some((id, user, op)) = state.confirm_session.clone() {
            use crate::backend::SessionOp;
            let (title, warning) = match op {
                SessionOp::Disconnect => (
                    crate::i18n::tr("Disconnect"),
                    crate::i18n::tr(
                        "Their programs keep running; they can sign in again to continue.",
                    ),
                ),
                SessionOp::SignOff => (
                    crate::i18n::tr("Sign off"),
                    crate::i18n::tr("Their programs close and unsaved work is lost."),
                ),
                // Written in its own dialog below, never confirmed here.
                SessionOp::Message => (crate::i18n::tr("Send message"), ""),
            };
            let modal = egui::Modal::new(egui::Id::unique("confirm_session"))
                .frame(crate::theme::dialog_frame(&ctx))
                .show(&ctx, |ui| {
                    ui.heading(title);
                    ui.label({
                        crate::i18n::format(
                            "{0} {1} (session {2})? {3}",
                            &[
                                title.to_string(),
                                user.to_string(),
                                format!("{}", id),
                                warning.to_string(),
                            ],
                        )
                    });
                    ui.add_space(0.0);
                    ui.horizontal(|ui| {
                        if ui
                            .button(RichText::new(title).color(crate::theme::text_color(ui, BAD)))
                            .clicked()
                        {
                            service_cmds.push(UiCommand::Session { id, op });
                            state.confirm_session = None;
                        }
                        if ui.button(crate::i18n::tr("Cancel")).clicked() {
                            state.confirm_session = None;
                        }
                    });
                });
            if modal.should_close() {
                state.confirm_session = None;
            }
        }

        if let Some((id, user, mut title, mut text)) = state.compose_message.take() {
            let mut keep = true;
            let modal = egui::Modal::new(egui::Id::unique("compose_message"))
                .frame(crate::theme::dialog_frame(&ctx))
                .show(&ctx, |ui| {
                    ui.heading(crate::i18n::tr("Send message"));
                    ui.label(crate::i18n::format(
                        "To {0} (session {1}). It appears on their screen.",
                        &[user.clone(), id.to_string()],
                    ));
                    let title_label = ui.label(crate::i18n::tr("Message title"));
                    ui.add(
                        egui::TextEdit::singleline(&mut title)
                            .char_limit(wtm_sys::sessions::MESSAGE_TITLE_MAX)
                            .desired_width(360.0),
                    )
                    .labelled_by(title_label.id);
                    let text_label = ui.label(crate::i18n::tr("Message"));
                    ui.add(
                        egui::TextEdit::multiline(&mut text)
                            .char_limit(wtm_sys::sessions::MESSAGE_TEXT_MAX)
                            .desired_rows(4)
                            .desired_width(360.0),
                    )
                    .labelled_by(text_label.id);
                    ui.add_space(0.0);
                    ui.horizontal(|ui| {
                        if ui
                            .add_enabled(
                                !text.trim().is_empty(),
                                egui::Button::new(crate::i18n::tr("Send now")),
                            )
                            .clicked()
                        {
                            service_cmds.push(UiCommand::SendMessage {
                                id,
                                title: title.clone(),
                                text: text.clone(),
                            });
                            keep = false;
                        }
                        if ui.button(crate::i18n::tr("Cancel")).clicked() {
                            keep = false;
                        }
                    });
                });
            if keep && !modal.should_close() {
                state.compose_message = Some((id, user, title, text));
            }
        }

        if state.confirm_explorer {
            let modal = egui::Modal::new(egui::Id::unique("confirm_explorer"))
        .frame(crate::theme::dialog_frame(&ctx))
        .show(&ctx, |ui| {
                ui.heading(crate::i18n::tr("Restart Windows Explorer?"));
                ui.label(crate::i18n::tr(
                    "The taskbar, desktop and open folder windows close for a moment and come back. Programs keep running.",
                ));
                ui.add_space(0.0);
                ui.horizontal(|ui| {
                    if ui.button(crate::i18n::tr("Restart")).clicked() {
                        service_cmds.push(UiCommand::RestartExplorer);
                        state.confirm_explorer = false;
                    }
                    if ui.button(crate::i18n::tr("Cancel")).clicked() {
                        state.confirm_explorer = false;
                    }
                });
            });
            if modal.should_close() {
                state.confirm_explorer = false;
            }
        }

        if ctx.input(|i| i.modifiers.command && i.modifiers.shift && i.key_pressed(egui::Key::K)) {
            state.panic = true;
        }
        crate::alert::dialog(
            &ctx,
            &data,
            &mut state.alerts,
            &mut state.panic,
            &mut service_cmds,
            &mut intents,
        );
        crate::kill_tab::panic_dialog(&ctx, &data, &mut state.panic, &mut intents);

        if let Some(layout) = crate::overview_layout::show_editor(&ctx, &mut state.overview_editor)
        {
            state.overview_layout = layout;
        }
        if let Some(view) = &mut state.support_bundle {
            // Made when opened and when the choice changes, not each frame:
            // what is saved is what was shown.
            if view.needs_text() {
                let input = crate::support_bundle::from_window(&data, &ctx);
                view.set_text(crate::support_bundle::build(&input, view.options));
            }
            let owner = backend.window.load(std::sync::atomic::Ordering::Relaxed);
            if !crate::support_bundle::window(&ctx, view, owner) {
                state.support_bundle = None;
            }
        }

        if let Some((line, elevated)) = &mut state.run_task {
            let mut run = false;
            let mut close = false;
            let modal = egui::Modal::new(egui::Id::unique("run_task"))
                .frame(crate::theme::dialog_frame(&ctx))
                .show(&ctx, |ui| {
                    ui.heading(crate::i18n::tr("Run new task"));
                    ui.label(crate::i18n::tr(
                        "Type the name of a program, folder, document or website.",
                    ));
                    ui.add_space(0.0);
                    let edit = ui.add(
                        egui::TextEdit::singleline(line)
                            .hint_text(r"notepad, cmd, C:\Tools\app.exe --flag, https://…")
                            .desired_width(380.0),
                    );
                    // Ready to type as soon as the dialog opens.
                    if ui.memory(|m| m.focused().is_none()) && !edit.lost_focus() {
                        edit.request_focus();
                    }
                    run |= edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                    ui.checkbox(
                        elevated,
                        crate::i18n::tr("Create this task with administrator rights"),
                    );
                    ui.add_space(0.0);
                    ui.horizontal(|ui| {
                        let ready = !line.trim().is_empty();
                        run |= ui
                            .add_enabled(ready, egui::Button::new(crate::i18n::tr("Run")))
                            .clicked();
                        close |= ui.button(crate::i18n::tr("Cancel")).clicked();
                    });
                });
            if run && !line.trim().is_empty() {
                service_cmds.push(UiCommand::Run {
                    line: line.trim().to_owned(),
                    elevated: *elevated,
                });
                close = true;
            }
            if close || modal.should_close() {
                state.run_task = None;
            }
        }

        if let Some(change) = state.confirm_change.clone() {
            let (title, question) = change.describe();
            let modal = egui::Modal::new(egui::Id::unique("confirm_change"))
                .frame(crate::theme::dialog_frame(&ctx))
                .show(&ctx, |ui| {
                    ui.heading(&title);
                    ui.label(question);
                    ui.add_space(0.0);
                    ui.horizontal(|ui| {
                        if ui
                            .button(RichText::new(&title).color(crate::theme::text_color(ui, BAD)))
                            .clicked()
                        {
                            service_cmds.push(change.command());
                            state.confirm_change = None;
                        }
                        if ui.button(crate::i18n::tr("Cancel")).clicked() {
                            state.confirm_change = None;
                        }
                    });
                });
            if modal.should_close() {
                state.confirm_change = None;
            }
        }

        if let Some((targets, command)) = state.confirm_many.clone() {
            let name = targets.first().map_or("", |t| t.name.as_str()).to_owned();
            // One app's instances, or different programs (e.g. on one port).
            let same = targets.iter().all(|t| t.name == name);
            let modal = egui::Modal::new(egui::Id::unique("confirm_many"))
        .frame(crate::theme::dialog_frame(&ctx))
        .show(&ctx, |ui| {
                if same && command == Command::Suspend {
                    ui.heading(format!("{} — {name}", describe(command)));
                    ui.label(crate::i18n::format(
                        "{0} all {1} processes of \"{2}\"? Its windows stop responding and it does no work until it is resumed. Programs waiting for it may also stop responding.",
                        &[describe(command), targets.len().to_string(), name.clone()],
                    ));
                } else if same {
                    ui.heading(format!("{} — {name}", describe(command)));
                    ui.label({ let __wtm_i18n_0 = &(describe(command)); let __wtm_i18n_1 = &(targets.len()); crate::i18n::format("{0} all {1} processes of \"{2}\"? Unsaved data in that program will be lost.", &[__wtm_i18n_0.to_string(), format!("{}", __wtm_i18n_1), name.to_string()]) });
                } else {
                    let list: Vec<String> =
                        targets.iter().map(|t| format!("{} ({})", t.name, t.pid)).collect();
                    ui.heading(describe(command));
                    ui.label({ let __wtm_i18n_0 = &(describe(command)); let __wtm_i18n_1 = &(targets.len()); let __wtm_i18n_2 = &(list.join(", ")); crate::i18n::format("{0} these {1} processes: {2}? Unsaved data in them will be lost.", &[__wtm_i18n_0.to_string(), format!("{}", __wtm_i18n_1), __wtm_i18n_2.to_string()]) });
                }
                ui.add_space(0.0);
                ui.horizontal(|ui| {
                    if ui
                        .button(RichText::new({ let __wtm_i18n_0 = &(describe(command)); crate::i18n::format("{0} all", std::slice::from_ref(__wtm_i18n_0)) }).color(crate::theme::text_color(ui, BAD)))
                        .clicked()
                    {
                        intents.extend(targets.iter().map(|t| Intent::Command(t.clone(), command)));
                        state.confirm_many = None;
                    }
                    if ui.button(crate::i18n::tr("Cancel")).clicked() {
                        state.confirm_many = None;
                    }
                });
            });
            if modal.should_close() {
                state.confirm_many = None;
            }
        }

        drop(data);
        if std::mem::take(&mut state.experience.quick_setup) {
            state.onboarding.request_manual(env!("CARGO_PKG_VERSION"));
        }
        let foreground = ctx.input(|i| i.viewport().focused.unwrap_or(true));
        let other_modal = ctx
            .memory(|m| m.top_modal_layer())
            .is_some_and(|layer| layer.id != crate::onboarding::modal_id());
        if foreground && !other_modal {
            if state.onboarding.needs_draft(true) && !egui::Popup::is_any_open(&ctx) {
                let draft = state.setup_snapshot(&ctx);
                state.onboarding.begin(draft);
            }
            match state.onboarding.show(&ctx) {
                Some(crate::onboarding::Action::Skip) => state.onboarding.acknowledge(),
                Some(crate::onboarding::Action::Apply(draft)) => {
                    #[cfg(not(test))]
                    let save_language = crate::i18n::save;
                    #[cfg(test)]
                    let save_language = |_| Ok(());
                    if let Err(error) = state.apply_setup(&ctx, draft, save_language) {
                        state.onboarding.error = Some(crate::i18n::format(
                            "Cannot save language: {0}",
                            &[error.to_string()],
                        ));
                    }
                }
                None => {}
            }
            if state.onboarding.save_pending {
                ctx.request_repaint();
            }
        }
        if matches!(state.tab, Tab::Overview | Tab::Containers) {
            backend.request_docker(if state.tab == Tab::Containers {
                state.containers.selected.as_deref()
            } else {
                None
            });
        } else if state.container_alerts.enabled {
            backend.watch_containers();
        }
        let now = state.reload_now();
        if state.tab == Tab::Performance {
            let device = crate::device_history::wanted(&state.performance).map(str::to_owned);
            if let Some((device, hours)) = state.performance.history.due(device.as_deref(), now) {
                backend.send(UiCommand::LoadDeviceHistory { device, hours });
            }
        }
        if state.tab == Tab::History {
            let stale = state
                .last_load
                .get(&Panel::History)
                .is_none_or(|t| now.saturating_duration_since(*t) >= Duration::from_secs(60));
            if stale || state.history_dirty {
                state.history_dirty = false;
                state.last_load.insert(Panel::History, now);
                let hours = state.history.hours;
                backend.send(UiCommand::LoadHistory { hours });
                if let Some(app) = state.history.selected.clone() {
                    backend.send(UiCommand::LoadSeries { app, hours });
                }
            }
        }
        for cmd in service_cmds {
            backend.send(cmd);
        }
        let due = match state.tab {
            Tab::Sensors => Some((Panel::Sensors, Duration::from_secs(2))),
            Tab::Users => Some((Panel::Users, Duration::from_secs(5))),
            Tab::Toolkit => match state.toolkit_section {
                ToolkitSection::Startup => Some((Panel::Startup, Duration::from_secs(10))),
                ToolkitSection::Users => Some((Panel::Users, Duration::from_secs(5))),
                ToolkitSection::Intel => Some((Panel::Sensors, Duration::from_secs(2))),
                _ => Some((Panel::Sensors, Duration::from_secs(15))),
            },
            Tab::Network | Tab::Ports | Tab::PacketTrace => {
                Some((Panel::Network, Duration::from_secs(2)))
            }
            // Only the drives overview shows it; asking for it during an
            // analysis or on File owners kept the window's disk trace running.
            Tab::Disks => (!state.disks_locks && !state.disks.analysis_open())
                .then_some((Panel::DiskActivity, Duration::from_secs(2))),
            Tab::Services => Some((Panel::Services, Duration::from_secs(5))),
            Tab::History => None,
            Tab::Startup => Some((Panel::Startup, Duration::from_secs(10))),
            Tab::Settings
            | Tab::Limits
            | Tab::Cores
            | Tab::AppPower
            | Tab::Overview
            | Tab::KillList => Some((Panel::Config, Duration::from_secs(30))),
            // The panic button needs the kill list on every tab.
            _ if service_mode => Some((Panel::Config, Duration::from_secs(30))),
            _ => None,
        };
        if let Some((panel, every)) = due
            && state
                .last_load
                .get(&panel)
                .is_none_or(|t| now.saturating_duration_since(*t) >= every)
        {
            state.last_load.insert(panel, now);
            backend.send(UiCommand::Load(panel));
        }
        if state.tab == Tab::Overview
            && state
                .last_load
                .get(&Panel::Sensors)
                .is_none_or(|t| now.saturating_duration_since(*t) >= Duration::from_secs(2))
        {
            state.last_load.insert(Panel::Sensors, now);
            backend.send(UiCommand::Load(Panel::Sensors));
        }
        // The details panel lists the selected process's ports.
        if state.tab == Tab::Processes
            && state.processes.selected.is_some()
            && state
                .last_load
                .get(&Panel::Network)
                .is_none_or(|t| now.saturating_duration_since(*t) >= Duration::from_secs(5))
        {
            state.last_load.insert(Panel::Network, now);
            backend.send(UiCommand::Load(Panel::Network));
        }
        // Service host rows name the services they run.
        if state.tab == Tab::Processes
            && state
                .hosted_services_loaded
                .is_none_or(|t| now.saturating_duration_since(t) >= Duration::from_secs(15))
        {
            state.hosted_services_loaded = Some(now);
            backend.send(UiCommand::Load(Panel::Services));
        }
        for intent in intents {
            match intent {
                Intent::ShowResource(resource) => {
                    state.tab = Tab::Performance;
                    state.performance_focus = Some(resource);
                }
                Intent::Select(t) => {
                    backend.send(UiCommand::Inspect(t.clone()));
                    state.processes.selected = Some(t);
                }
                Intent::Details(t) => {
                    // A hidden inspector comes back in adaptive mode, which
                    // shows the selected process.
                    if state.inspector_mode == crate::workspace_inspector::Mode::Hidden {
                        state.inspector_mode = crate::workspace_inspector::Mode::Auto;
                    }
                    if state.processes.selected.as_ref() != Some(&t) {
                        backend.send(UiCommand::Inspect(t.clone()));
                        state.processes.selected = Some(t);
                    }
                }
                Intent::Command(target, command) => {
                    backend.send(UiCommand::Control { target, command });
                }
                Intent::Confirm(target, command) => state.confirm = Some((target, command)),
                Intent::ConfirmMany(targets, command) => {
                    state.confirm_many = Some((targets, command));
                }
                Intent::ManageAccounts => backend.send(UiCommand::Run {
                    line: "ms-settings:otherusers".into(),
                    elevated: false,
                }),
                Intent::RestartExplorer => state.confirm_explorer = true,
                Intent::SignOut(session, user) => {
                    state.confirm_session =
                        Some((session, user, crate::backend::SessionOp::SignOff));
                }
                Intent::OpenLocation(target) => backend.send(UiCommand::OpenLocation(target)),
                Intent::DefenderScan(target) => {
                    state.toolkit.scan_process(&ctx, &target);
                    state.tab = Tab::Toolkit;
                }
                Intent::ShowToolkit(subtab) => {
                    state.toolkit.open_subtab(subtab);
                    state.tab = Tab::Toolkit;
                }
                Intent::Reveal(target) => {
                    // Asked for by name, so a hidden inspector comes back.
                    if state.inspector_mode == crate::workspace_inspector::Mode::Hidden {
                        state.inspector_mode = crate::workspace_inspector::Mode::Auto;
                    }
                    backend.send(UiCommand::Inspect(target.clone()));
                    state.processes.reveal(target);
                    state.tab = Tab::Processes;
                }
                Intent::AddToKillList(name) => {
                    state.kill.prefill(&name, "");
                    state.tab = Tab::KillList;
                }
                Intent::LimitApp(name) => {
                    state.limits.prefill(&name);
                    state.tab = Tab::Limits;
                }
                Intent::ShowContainers => state.tab = Tab::Containers,
                Intent::ShowSensors => state.tab = Tab::Sensors,
                Intent::CustomizeOverview => {
                    state.overview_editor =
                        Some(crate::overview_layout::Editor::new(&state.overview_layout));
                }
                Intent::ShowPorts => state.tab = Tab::Ports,
                Intent::ShowServices(pid) => {
                    // A number finds the services of that process.
                    state.services_filter = pid.to_string();
                    crate::views::show_every_service_state(&ctx);
                    state.selected_service = None;
                    state.tab = Tab::Services;
                }
                Intent::Dump(target) => backend.send(UiCommand::CreateDump(target)),
                Intent::WatchExit(target) => backend.send(UiCommand::WatchExit(target)),
                Intent::WaitChain(target) => backend.send(UiCommand::WaitChain(target)),
                Intent::WhyAlive(target) => backend.send(UiCommand::WhyAlive(target)),
                Intent::Modules(target) => backend.send(UiCommand::Modules(target)),
                Intent::Security(target) => backend.send(UiCommand::Security(target)),
                Intent::Environment(target) => backend.send(UiCommand::Environment(target)),
                Intent::Handles(target) => backend.send(UiCommand::Handles(target)),
                Intent::Windows(target) => backend.send(UiCommand::Windows(target)),
                Intent::SwitchToWindow(target, handle) => {
                    backend.send(UiCommand::SwitchToWindow(target, handle))
                }
                Intent::MemoryMap(target) => backend.send(UiCommand::MemoryMap(target)),
                Intent::Threads(target) => backend.send(UiCommand::Threads(target)),
                Intent::AskAi(target) => state.ai.open_process(target),
                Intent::Network(target, block) => {
                    let path = backend
                        .data()
                        .image_paths
                        .get(&(target.pid, target.create_time))
                        .cloned()
                        .unwrap_or_default();
                    if path.is_empty() {
                        backend.data().message = Some((
                            EventLevel::Error,
                            crate::i18n::format(
                                "The program file of {0} is unknown, so it cannot be blocked",
                                std::slice::from_ref(&target.name),
                            ),
                        ));
                    } else if block {
                        state.confirm_change = Some(Change::Block {
                            path,
                            name: target.name,
                        });
                    } else {
                        backend.send(UiCommand::Firewall { path, block });
                    }
                }
            }
        }
        let pages: Vec<&str> = NAV.iter().map(|n| n.2).collect();
        if frames.record(frame_start, data_ready, &pages) {
            // Report mode is a benchmark run; nothing to save.
            std::process::exit(0);
        }
    }
}

impl App {
    fn tray_available(&self) -> bool {
        self.tray.is_some() || {
            #[cfg(test)]
            {
                self.state.tray_available_for_test
            }
            #[cfg(not(test))]
            {
                false
            }
        }
    }
}

