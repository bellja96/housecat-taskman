//! Background worker: reads from the service when it runs, samples locally
//! otherwise. The UI thread only reads [`Data`] and sends [`UiCommand`]s.

use std::collections::VecDeque;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicU32, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use eframe::egui;
use wtm_core::control::{self, ControlResult, Limiter, ProcessDetails, ProcessRef};
use wtm_core::startup::StartupEntry;
use wtm_core::{Connection, ServiceEntry, Session, StartType};
use wtm_core::{Sampler, Snapshot};
use wtm_policy::{AppStats, Finding, MinuteRow};

pub type CommandLines = std::collections::HashMap<(u32, i64), String>;
/// Account, elevation and architecture per process instance.
pub type FactsMap = std::collections::HashMap<(u32, i64), wtm_core::control::ProcessFacts>;
/// A process's modules with who signed each.
pub type ModuleList = Vec<(wtm_core::Module, wtm_core::Signature)>;
/// Environment variables as `(name, value)` pairs. Its `Debug` shows only
/// how many there are, so printing [`Data`] never prints a secret.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct Variables(pub Vec<(String, String)>);

impl std::fmt::Debug for Variables {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Variables({} hidden)", self.0.len())
    }
}
/// Processes with a window Windows marks as not responding, and its title.
pub type HungMap = std::collections::HashMap<u32, String>;
/// Running services by the PID that hosts them.
pub type HostedServices = std::collections::HashMap<u32, Vec<String>>;
/// GDI and USER objects per process instance.
pub type GuiObjects = std::collections::HashMap<(u32, i64), (u32, u32)>;
/// I/O priority and efficiency mode per process, each `None` when it could
/// not be read; read with the GDI and USER objects.
pub type ProcessStates = std::collections::HashMap<
    (u32, i64),
    (
        Option<wtm_core::control::IoPriority>,
        Option<wtm_core::control::EcoQos>,
    ),
>;

/// Groups running services by their host process, names sorted.
pub fn hosted_services(services: &[ServiceEntry]) -> HostedServices {
    let mut hosted = HostedServices::new();
    for s in services.iter().filter(|s| s.pid != 0) {
        let name = if s.display_name.is_empty() {
            &s.name
        } else {
            &s.display_name
        };
        hosted.entry(s.pid).or_default().push(name.clone());
    }
    for names in hosted.values_mut() {
        names.sort_by(|a, b| crate::sort::text(a, b));
    }
    hosted
}

/// Per-app summaries plus the service's current long-term findings.
pub type AppHistory = (Vec<AppStats>, Vec<Finding>);

const NO_SERVICE: &str = "Usage history is recorded by the TaskCat service";
const NO_CONFIG: &str = "The configuration belongs to the TaskCat service";
pub(crate) const NO_DISCORD: &str = "Discord alerts run in the TaskCat service";

/// Why `what` (one of the constants above) is unavailable: the service is not
/// running, or it is another version that this window cannot talk to.
fn without_service(data: &Mutex<Data>, what: &str) -> String {
    let data = data.lock().unwrap_or_else(PoisonError::into_inner);
    let error = data.service_error.as_deref();
    service_problem(error).describe(what, error)
}

/// Why the window works without the service, from the last connection error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceProblem {
    NotRunning,
    /// The service is an older version: update it.
    Older,
    /// The service is newer than this window: restart or update the window.
    Newer,
    /// Another process serves the pipe in place of the installed service.
    Impostor,
}

impl ServiceProblem {
    pub(crate) fn describe(self, what: &str, error: Option<&str>) -> String {
        let what = crate::i18n::tr(what);
        let error = error.unwrap_or_default();
        match self {
            Self::Older => {
                let __wtm_i18n_0 = &(env!("CARGO_PKG_VERSION"));
                crate::i18n::format(
                    "{0}, but the installed service is a different version ({1}). Update it with the installer of version {2}.",
                    &[
                        what.to_string(),
                        error.to_string(),
                        __wtm_i18n_0.to_string(),
                    ],
                )
            }
            Self::Newer => crate::i18n::format(
                "{0}, but the installed service is newer than this window ({1}). Restart TaskCat, or update it with the latest installer.",
                &[what.to_string(), error.to_string()],
            ),
            Self::Impostor => crate::i18n::format(
                "{0}, but another program answers in its place, so TaskCat does not use it.",
                &[what.to_string()],
            ),
            Self::NotRunning => {
                crate::i18n::format("{0}, which is not running.", &[what.to_string()])
            }
        }
    }
}

/// Reads the error of `wtm_ipc::Client::connect`; its handshake reports
/// "service speaks protocol {service}, client {ours}".
pub fn service_problem(error: Option<&str>) -> ServiceProblem {
    let Some(error) = error else {
        return ServiceProblem::NotRunning;
    };
    if error.contains("not served by the Housecat TaskMan service") {
        return ServiceProblem::Impostor;
    }
    if let Some(rest) = error.strip_prefix("service speaks protocol ")
        && let Some((service, client)) = rest.split_once(", client ")
        && let (Ok(service), Ok(client)) = (service.parse::<u32>(), client.parse::<u32>())
    {
        return if service > client {
            ServiceProblem::Newer
        } else {
            ServiceProblem::Older
        };
    }
    if error.contains("protocol") || error.contains("handshake") {
        return ServiceProblem::Older;
    }
    ServiceProblem::NotRunning
}
use wtm_ipc::{Client, Command, Event, EventLevel, Outcome, Request, Response, Status};

const TICK: Duration = Duration::from_secs(1);
/// The window's own disk trace stops when nothing read it for this long.
const LOCAL_DISK_TRACE_IDLE: Duration = Duration::from_secs(30);
/// How long closing the window waits for the worker to finish, so the trace
/// sessions it runs are stopped rather than left to the next sweep.
const WORKER_EXIT_WAIT: Duration = Duration::from_secs(3);
const RECONNECT: Duration = Duration::from_secs(5);
pub const HISTORY_LEN: usize = 300;
/// Seconds of CPU and memory kept for every running process.
pub const PROCESS_HISTORY_LEN: usize = 120;
/// Seconds of history in each logical processor's small graph.
pub const CORE_HISTORY_LEN: usize = 60;
const EVENTS_KEPT: usize = 2000;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Mode {
    #[default]
    Starting,
    /// Connected to the engine; `admin` means it accepts control requests,
    /// `verified` that it is the installed service (not a console instance).
    Service { admin: bool, verified: bool },
    /// No service: sampling and controlling with this process's own rights.
    Local,
}

#[derive(Debug, Default)]
pub struct History {
    /// When each point was measured, in Unix milliseconds: one per entry of
    /// every series below, and of the last entries of `cores`.
    pub times: VecDeque<u64>,
    pub cpu: VecDeque<f32>,
    pub memory: VecDeque<f32>,
    pub gpu: VecDeque<f32>,
    /// Bytes per second.
    pub net_rx: VecDeque<f32>,
    pub net_tx: VecDeque<f32>,
    pub io_read: VecDeque<f32>,
    pub io_write: VecDeque<f32>,
    /// Load of every logical processor, last `CORE_HISTORY_LEN` samples.
    pub cores: Vec<VecDeque<f32>>,
    /// Kernel-mode share of every logical processor, measured by this
    /// window (the service does not send it); same length as `cores`.
    pub core_kernel: Vec<VecDeque<f32>>,
    /// The per-processor times of the previous sample.
    core_times: Vec<wtm_sys::system::CpuTimes>,
    /// Each disk's, network adapter's and GPU's readings, aligned with
    /// `times`.
    pub devices: crate::device_facts::DeviceSeries,
    /// The process that used the most CPU in each sample, aligned with
    /// `times`. None for an idle sample, and for points the service sent
    /// when this window connected: they carry no processes.
    pub top_cpu: VecDeque<Option<TopProcess>>,
}

/// The process that used the most CPU in one sample.
#[derive(Debug, Clone, PartialEq)]
pub struct TopProcess {
    pub name: String,
    /// Share of the whole machine, 0..=100, as the system CPU graph.
    pub cpu: f32,
}

impl History {
    /// The busiest process of the sample at `index` of `times`.
    pub fn top_cpu_at(&self, index: usize) -> Option<&TopProcess> {
        if self.top_cpu.len() != self.times.len() {
            return None;
        }
        self.top_cpu.get(index)?.as_ref()
    }
}

/// The process with the most CPU in `processes`, leaving out the System
/// Idle Process; none when nothing used any.
fn top_cpu(processes: &[wtm_core::ProcessInfo]) -> Option<TopProcess> {
    processes
        .iter()
        .filter(|p| p.pid != 0 && p.cpu_percent > 0.0)
        .max_by(|a, b| a.cpu_percent.total_cmp(&b.cpu_percent))
        .map(|p| TopProcess {
            name: p.name.clone(),
            cpu: p.cpu_percent,
        })
}

/// Percent of each processor's time spent in kernel mode (DPCs and
/// interrupts included) between two samples of the same processors.
pub fn kernel_percent(
    before: &[wtm_sys::system::CpuTimes],
    after: &[wtm_sys::system::CpuTimes],
) -> Option<Vec<f32>> {
    (before.len() == after.len() && !after.is_empty()).then(|| {
        before
            .iter()
            .zip(after)
            .map(|(a, b)| {
                // Kernel time includes idle time.
                let kernel = b.kernel.saturating_sub(a.kernel);
                let idle = b.idle.saturating_sub(a.idle);
                let total = kernel + b.user.saturating_sub(a.user);
                if total == 0 {
                    0.0
                } else {
                    (kernel.saturating_sub(idle) as f64 / total as f64 * 100.0) as f32
                }
            })
            .collect()
    })
}

/// Recent samples of one process, oldest first.
#[derive(Debug, Default)]
pub struct ProcessHistory {
    /// When each sample was measured, in Unix milliseconds.
    pub times: VecDeque<u64>,
    pub cpu: VecDeque<f32>,
    /// Private working set, bytes.
    pub memory: VecDeque<f32>,
    /// Bytes per second read and written (files, devices and network
    /// I/O counted by Windows as process I/O).
    pub disk_read: VecDeque<f32>,
    pub disk_write: VecDeque<f32>,
    /// Network bytes per second; zero while the network trace is off.
    pub net_rx: VecDeque<f32>,
    pub net_tx: VecDeque<f32>,
    /// Busiest GPU engine, percent.
    pub gpu: VecDeque<f32>,
}

impl ProcessHistory {
    /// Every series of the history, for trimming them together.
    fn series_mut(&mut self) -> [&mut VecDeque<f32>; 7] {
        [
            &mut self.cpu,
            &mut self.memory,
            &mut self.disk_read,
            &mut self.disk_write,
            &mut self.net_rx,
            &mut self.net_tx,
            &mut self.gpu,
        ]
    }
}

pub type ProcessHistories = std::collections::HashMap<(u32, i64), ProcessHistory>;

#[derive(Debug, Clone)]
pub struct GuiStartup {
    pub serial: u64,
    pub busy: bool,
    pub settings: wtm_core::gui_startup::Settings,
    pub error: Option<String>,
}

#[derive(Debug, Default)]
pub struct Data {
    pub task_manager: Option<Result<wtm_core::task_manager::State, String>>,
    pub task_manager_busy: bool,
    pub task_manager_error: Option<String>,
    pub gui_startup: Option<GuiStartup>,
    pub docker: Arc<wtm_core::docker::State>,
    /// The process owning the foreground window, as last seen (also without
    /// the service, whose status names its app).
    pub foreground_pid: Option<u32>,
    /// Receipt time in this GUI.
    pub sample_received_at: Option<Instant>,
    /// When the shown sample was measured, on this GUI's clock. A sample
    /// received again from the service's cache keeps its old time.
    pub sample_measured_at: Option<Instant>,
    /// The service session that published the shown sample, or none for local sampling.
    pub(crate) sample_service_session: Option<u64>,
    /// Latest sampling failure; cleared only by a successful snapshot.
    pub sample_error: Option<String>,
    pub frequency: Option<Result<wtm_core::power::FrequencyReport, String>>,
    pub cpu_topology: Option<wtm_core::cpu::Topology>,
    pub hardware: wtm_core::hardware::HardwareReport,
    pub mode: Mode,
    pub snapshot: Option<Arc<Snapshot>>,
    pub status: Option<Status>,
    pub events: VecDeque<Event>,
    pub history: History,
    /// Per process, so a selected process shows its recent past at once.
    pub process_history: ProcessHistories,
    pub details: Option<(ProcessRef, Result<ProcessDetails, String>)>,
    /// Processes whose window does not respond, refreshed every sample.
    pub hung: HungMap,
    /// Display names of the running services each process hosts, from the
    /// last service list (refreshed while Processes or Services is open).
    pub hosted_services: HostedServices,
    /// GDI and USER objects per process, read only while one of those
    /// columns is shown (`gui_objects_wanted_ms`, Unix ms).
    pub gui_objects: GuiObjects,
    pub gui_objects_wanted_ms: AtomicU64,
    /// I/O priority and efficiency mode, read with `gui_objects`: they can
    /// change, so they are read again each time.
    pub process_states: ProcessStates,
    /// Where physical memory goes, measured by this window with each sample.
    pub memory_composition: Option<wtm_sys::memory::Composition>,
    /// What the Performance pages list under each device's graphs.
    pub perf_facts: crate::device_facts::Facts,
    /// When a Wi-Fi adapter's page was last shown (Unix ms): its network
    /// details are read only then, since reading them may ask the user for
    /// location access.
    pub wifi_wanted_ms: AtomicU64,
    /// The disk whose page was last shown (number + 1; 0 for none) and when
    /// (Unix ms): its temperature and wear are read only then, since the
    /// query may wake a sleeping drive.
    pub disk_wanted: AtomicU32,
    pub disk_wanted_ms: AtomicU64,
    /// Counts the updates of the snapshot, status, command lines, image
    /// paths and hung windows, so the window can keep what it derives from
    /// them until the next one instead of redoing it every frame.
    pub revision: u64,
    /// The last wait chain analysis; `None` inside while it runs.
    pub wait_report: Option<(ProcessRef, Option<Result<wtm_core::WaitReport, String>>)>,
    /// The loaded modules of a process with their signatures; `None`
    /// inside while they are read.
    pub modules: Option<(ProcessRef, Option<Result<ModuleList, String>>)>,
    /// The account, groups and privileges of a process's token; `None`
    /// inside while it is read.
    pub security: Option<(
        ProcessRef,
        Option<Result<wtm_core::control::TokenReport, String>>,
    )>,
    /// The environment variables of a process; `None` inside while they
    /// are read. Only shown, never logged or saved: they often hold secrets.
    pub environment: Option<(ProcessRef, Option<Result<Variables, String>>)>,
    /// The handles of a process, sorted and counted; `None` inside while
    /// they are read.
    pub handles: Option<(
        ProcessRef,
        Option<Result<crate::handles_view::HandleList, String>>,
    )>,
    /// The top-level windows of a process; `None` inside while they are
    /// read. Titles are only shown, never logged.
    pub windows: Option<(
        ProcessRef,
        Option<Result<crate::windows_view::WindowList, String>>,
    )>,
    /// The memory map of a process, totalled and sorted; `None` inside
    /// while it is read.
    pub memory_map: Option<(
        ProcessRef,
        Option<Result<crate::memory_map_view::MemoryList, String>>,
    )>,
    /// The last "Find handle or DLL" search, filled in process by process.
    pub find: Option<crate::find_view::FindState>,
    /// The threads of a process, read each tick while the panel is drawn
    /// (`threads_wanted_ms`, Unix ms).
    pub threads: Option<crate::threads_view::ThreadsPanel>,
    pub threads_wanted_ms: AtomicU64,
    /// Programs blocked from the network with Windows Firewall.
    pub firewall: Option<Result<Vec<String>, String>>,
    /// Disk bytes per process and file over a few seconds.
    pub disk_activity: Option<Result<(Vec<wtm_core::FileIo>, f64), String>>,
    /// The last "why won't it end" report; `None` inside while it runs.
    pub end_report: Option<(ProcessRef, Option<Result<wtm_core::EndReport, String>>)>,
    pub services: Option<Result<Vec<ServiceEntry>, String>>,
    pub sessions: Option<Result<Vec<Session>, String>>,
    pub connections: Option<Result<Vec<Connection>, String>>,
    pub startup: Option<Vec<StartupEntry>>,
    /// The publisher of each startup command's program, read once per
    /// command.
    pub startup_publishers: std::collections::HashMap<String, Option<String>>,
    /// CPU and disk per program (lower-case image path) at the last
    /// sign-in, or why they cannot be read.
    pub startup_impact: Option<
        Result<std::collections::HashMap<String, wtm_core::startup_impact::BootUsage>, String>,
    >,
    pub app_history: Option<Result<AppHistory, String>>,
    /// Per-minute rows for the app selected in App history.
    /// The per-minute usage of one app over `hours`, or why it could not be
    /// read: the page tells loading, empty and failed apart.
    pub series: Option<(String, u32, Result<Vec<MinuteRow>, String>)>,
    /// The service's per-minute history of the device a Performance page
    /// shows.
    pub device_history: Option<crate::device_history::Loaded>,
    /// Command lines per process instance, read with this window's own
    /// rights (empty when not readable). The service never sends them.
    pub command_lines: CommandLines,
    /// Image path per process instance (empty when not readable).
    pub image_paths: CommandLines,
    /// Small icon per image path; `None` when the file has none.
    pub icons: std::collections::HashMap<String, Option<Arc<wtm_core::IconImage>>>,
    pub descriptions: std::collections::HashMap<String, Option<String>>,
    /// The company in each image's version resource (Task Manager's
    /// Publisher), read with the description.
    pub publishers: std::collections::HashMap<String, Option<String>>,
    /// File version per image path; `None` when the file has none.
    pub versions: std::collections::HashMap<String, Option<String>>,
    /// Facts per process instance, read once with this window's own rights.
    pub facts: FactsMap,
    /// The service's configuration file: (path, text).
    pub config: Option<Result<(String, String), String>>,
    /// Processes to announce with a notification when they exit, and since
    /// when.
    pub exit_watches: Vec<(ProcessRef, Instant)>,
    /// The service's Discord webhook alert settings (admins only).
    pub discord: Option<Result<wtm_policy::DiscordConfig, String>>,
    pub message: Option<(EventLevel, String)>,
    /// The GUI runs with administrator rights.
    pub elevated: bool,
    /// Pops the window up when the CPU stays overloaded.
    pub alert_watch: crate::alert::AlertWatch,
    /// Notices when a container stays over a CPU or memory limit.
    pub container_alerts: crate::container_alerts::Watch,
    /// Each container's last 24 hours, kept by the Docker reader.
    pub container_history: crate::container_history::History,
    /// The service's kill list, from the last configuration loaded.
    pub kill_list: Vec<wtm_policy::KillEntry>,
    /// When many copies of one program count as a swarm (the service's
    /// setting once its configuration is loaded).
    pub swarm: wtm_policy::SwarmConfig,
    pub update: UpdateState,
    /// This copy was installed by the MSI, so an installer can update it.
    pub installable: bool,
    /// Why the last attempt to reach the service failed.
    pub service_error: Option<String>,
    /// Changes on each accepted main connection, even if no frame drew the gap.
    pub service_session: u64,
    /// Live 24/7 `LocalSystem` Security Center telemetry published by `wtm-service`.
    pub service_security: Option<wtm_ipc::ServiceSecurityReport>,
    /// Monotonic revision of `service_security` so the UI only syncs when changed.
    pub service_security_rev: u64,
}

impl Data {
    fn has_service_session(&self, session: u64) -> bool {
        self.service_session == session && matches!(self.mode, Mode::Service { .. })
    }

    fn clear_service_cache(&mut self) {
        self.config = None;
        self.kill_list.clear();
        self.swarm = wtm_policy::SwarmConfig::default();
        self.discord = None;
        self.app_history = None;
        self.series = None;
        self.device_history = None;
        self.service_security = None;
        self.service_security_rev = 0;
    }

    /// Drops the inspector panels' results that belong to a process other
    /// than `target`.
    pub fn forget_panels_of_others(&mut self, target: &ProcessRef) {
        fn keep<T>(slot: &mut Option<(ProcessRef, T)>, target: &ProcessRef) {
            if slot.as_ref().is_some_and(|(t, _)| t != target) {
                *slot = None;
            }
        }
        keep(&mut self.wait_report, target);
        keep(&mut self.modules, target);
        keep(&mut self.security, target);
        keep(&mut self.environment, target);
        keep(&mut self.handles, target);
        keep(&mut self.windows, target);
        keep(&mut self.memory_map, target);
        keep(&mut self.end_report, target);
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum SampleFreshness {
    Waiting,
    Current(Duration),
    Stale(Option<Duration>),
}

fn sample_freshness_allowance(interval: Duration) -> Duration {
    interval.saturating_mul(3).max(Duration::from_secs(5))
}

impl Data {
    fn sampling_service_session(&self) -> Option<u64> {
        matches!(self.mode, Mode::Service { .. }).then_some(self.service_session)
    }

    pub fn sample_freshness(&self, now: Instant) -> SampleFreshness {
        let age = self
            .sample_measured_at
            .or(self.sample_received_at)
            .map(|at| now.saturating_duration_since(at));
        if self.sample_error.is_some() {
            return SampleFreshness::Stale(age);
        }
        let Some(age) = age else {
            return SampleFreshness::Waiting;
        };
        let interval = self
            .snapshot
            .as_ref()
            .and_then(|s| s.interval)
            .unwrap_or(Duration::from_secs(1));
        if age >= sample_freshness_allowance(interval) {
            SampleFreshness::Stale(Some(age))
        } else {
            SampleFreshness::Current(age)
        }
    }
}

pub enum UiCommand {
    SetFrequency(wtm_core::power::FrequencyRequest),
    RestoreFrequency,
    SetCooling {
        channel: String,
        profile: wtm_policy::CoolingProfile,
    },
    Control {
        target: ProcessRef,
        command: Command,
    },
    Inspect(ProcessRef),
    /// What the threads of a process wait for.
    WaitChain(ProcessRef),
    /// Why a process cannot be ended.
    WhyAlive(ProcessRef),
    /// The modules a process has loaded, with their signatures.
    Modules(ProcessRef),
    /// The account, groups and privileges of a process's token.
    /// With `None`, hides them again.
    Security(Option<ProcessRef>),
    /// The environment variables of a process; with `None`, hides them and
    /// lets go of them.
    Environment(Option<ProcessRef>),
    /// The handles of a process; with `None`, hides them.
    Handles(Option<ProcessRef>),
    Windows(Option<ProcessRef>),
    SwitchToWindow(ProcessRef, isize),
    /// The memory map of a process; with `None`, hides it.
    MemoryMap(Option<ProcessRef>),
    /// Searches every process's handles and DLLs for the text; with `None`,
    /// stops the search.
    Find(Option<String>),
    /// Shows (or with `None` hides) the threads of a process.
    Threads(Option<ProcessRef>),
    /// Blocks (`true`) or unblocks a program's network access.
    Firewall {
        path: String,
        block: bool,
    },
    /// Resets an IPv4 TCP connection.
    CloseConnection {
        local: std::net::SocketAddr,
        remote: std::net::SocketAddr,
    },
    /// Refresh one of the on-demand lists.
    Load(Panel),
    LoadHistory {
        hours: u32,
    },
    SetStartup {
        entry: StartupEntry,
        enabled: bool,
    },
    LoadSeries {
        app: String,
        hours: u32,
    },
    /// A device's per-minute history, by the id it has now (`disk:0`).
    LoadDeviceHistory {
        device: String,
        hours: u32,
    },
    Service {
        name: String,
        op: ServiceOp,
    },
    /// Replace the service's configuration file (admin only). With `base`,
    /// only while the service still has that text: an edit built from an
    /// older text would undo what was saved since.
    SaveConfig {
        toml: String,
        base: Option<String>,
    },
    /// Replace the Discord webhook alert settings (admin only).
    SaveDiscord {
        config: wtm_policy::DiscordConfig,
        session: u64,
    },
    /// Have the service send a test embed to the saved Discord webhook.
    TestDiscord {
        session: u64,
    },
    /// Write a full memory dump of the process to the Temp folder.
    CreateDump(ProcessRef),
    /// Notify when the process exits; again to stop watching.
    WatchExit(ProcessRef),
    /// Close and start again the Explorer that shows the desktop.
    RestartExplorer,
    /// Open the real Windows Task Manager once, past TaskCat's replacement.
    OpenWindowsTaskManager,
    /// Disconnect or sign out a logon session.
    Session {
        id: u32,
        op: SessionOp,
    },
    /// Show a message on a logon session's desktop.
    SendMessage {
        id: u32,
        title: String,
        text: String,
    },
    /// Show the process's executable in Explorer.
    OpenLocation(ProcessRef),
    /// Start a program like the Run dialog, optionally as administrator.
    Run {
        line: String,
        elevated: bool,
    },
    /// Start TaskCat again with administrator rights and close this window.
    RestartElevated,
    /// Show a desktop notification with this already translated text.
    Notify(EventLevel, String),
    ConfigureGuiStartup(wtm_core::gui_startup::Change),
    /// None refreshes status; Some changes the machine-wide replacement.
    TaskManager(Option<bool>),
    /// Dismiss the identified CPU alert and stay quiet for the given duration.
    CloseAlert(Instant, Duration),
    /// Stop the alert's countdown: it stays until closed.
    HoldAlert(Instant),
    /// Ask GitHub for the latest release.
    CheckUpdate,
    /// Download, verify and install this release, then restart.
    InstallUpdate(wtm_core::update::Release),
    /// Launch winget to install the signed PawnIO sensor driver.
    InstallPawnIo,
    /// Send a test security alert to Windows 11 Notification Center.
    TestSecurityNotification { quiet: bool },
    /// Execute an admin-authenticated Security Center action in `wtm-service`.
    SecurityAction(wtm_ipc::SecurityAction),
    /// Save automated Performance Focus Modes settings (`focus.json`, admin only).
    SetFocusConfig(wtm_policy::FocusPolicyConfig),
}

impl UiCommand {
    /// Saves `toml`, made from `base`, unless the service's text has
    /// changed since.
    pub fn save_config(base: &str, toml: String) -> Self {
        Self::SaveConfig {
            toml,
            base: Some(base.to_owned()),
        }
    }
}

/// Where the update check stands.
#[derive(Debug, Clone, Default, PartialEq)]
pub enum UpdateState {
    #[default]
    Unknown,
    Checking,
    UpToDate,
    Available(wtm_core::update::Release),
    /// Downloading and verifying, then the installer takes over.
    Installing(wtm_core::update::Release),
    Failed(String),
}

/// The steps of an update, replaceable in tests.
#[derive(Clone, Copy)]
pub struct Updater {
    pub latest: fn() -> Result<wtm_core::update::Release, String>,
    pub download: fn(
        &wtm_core::update::Release,
        &std::path::Path,
    ) -> Result<wtm_core::update::Download, String>,
    pub install: fn(
        &wtm_core::update::Download,
        &std::path::Path,
        wtm_core::update::Version,
    ) -> Result<(), String>,
}

impl Default for Updater {
    fn default() -> Self {
        Self {
            latest: wtm_core::update::latest,
            download: wtm_core::update::download,
            install: wtm_core::update::install,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Panel {
    Sensors,
    Services,
    Users,
    Network,
    Startup,
    /// Only used for refresh timing; loaded via `LoadHistory`.
    History,
    /// The service's configuration file.
    Config,
    /// The Discord webhook alert settings.
    Discord,
    /// Which files are read and written right now (Disks tab).
    DiskActivity,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionOp {
    Disconnect,
    SignOff,
    /// Write a message to the session's user; the window asks for its text
    /// and sends [`UiCommand::SendMessage`].
    Message,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceOp {
    Start,
    Stop,
    Restart,
    StartType(StartType),
}

pub struct Backend {
    docker: crate::docker_worker::DockerWorker,
    data: Arc<Mutex<Data>>,
    tx: Sender<UiCommand>,
    /// Show desktop notifications for notable service events.
    pub notifications: Arc<AtomicBool>,
    /// Native handle of the main window (0 until known), so it can be shown
    /// while the UI is hidden in the tray.
    pub window: Arc<AtomicIsize>,
    worker: Option<std::thread::JoinHandle<()>>,
}

impl Drop for Backend {
    /// Hangs up on the worker and waits a little for it to end: its trace
    /// sessions are kernel objects that would outlive the window.
    fn drop(&mut self) {
        let (hang_up, _) = mpsc::channel();
        drop(std::mem::replace(&mut self.tx, hang_up));
        if let Some(worker) = self.worker.take() {
            let deadline = Instant::now() + WORKER_EXIT_WAIT;
            while !worker.is_finished() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(10));
            }
            if worker.is_finished() {
                let _ = worker.join();
            }
        }
    }
}

impl Backend {
    pub fn start(ctx: egui::Context) -> Self {
        let data = Arc::new(Mutex::new(Data {
            task_manager: Some(wtm_core::task_manager::status()),
            elevated: wtm_core::launch::is_elevated(),
            installable: std::env::current_exe()
                .is_ok_and(|exe| wtm_core::update::installed_by_msi(&exe)),
            ..Data::default()
        }));
        let (tx, rx) = mpsc::channel();
        let notifications = Arc::new(AtomicBool::new(false));
        let window = Arc::new(AtomicIsize::new(0));
        let docker = crate::docker_worker::DockerWorker::new(
            &data,
            ctx.clone(),
            container_toast(notifications.clone(), notify),
        );
        let mut worker = Worker {
            local_hardware: None,
            startup_impact_at: None,
            firewall_at: None,
            threads: Default::default(),
            data: data.clone(),
            ctx,
            notifications: notifications.clone(),
            window: window.clone(),
            raise: raise_window,
            calm: calm_window,
            last_cpu_observation: None,
            updater: Updater::default(),
            client: None,
            pipe: wtm_ipc::PIPE_NAME.to_owned(),
            next_connect: Instant::now(),
            last_event: 0,
            status_rev: 0,
            security_rev: 0,
            backlog_pending: true,
            notify,
            open: open_location,
            launch: wtm_core::launch::run,
            restart: wtm_core::launch::restart_elevated,
            restart_explorer: wtm_sys::explorer::restart,
            native_task_manager: wtm_core::task_manager::open_windows_task_manager,
            foreground: wtm_core::foreground_fullscreen,
            sampler: local_sampler(),
            disk_trace: None,
            limiter: Limiter::new(),
            controls: None,
            sampler_paused: false,
            facts: crate::device_facts::Collector::default(),
        };
        let worker = std::thread::Builder::new()
            .name("backend".into())
            .spawn(move || worker.run(&rx))
            .expect("spawn backend thread");
        Self {
            data,
            tx,
            notifications,
            window,
            docker,
            worker: Some(worker),
        }
    }

    pub fn request_docker(&self, selected: Option<&str>) {
        self.docker.request(selected);
    }

    /// Keeps Docker read in the background for container alerts.
    pub fn watch_containers(&self) {
        self.docker.watch();
    }

    pub fn data(&self) -> MutexGuard<'_, Data> {
        self.data.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn send(&self, command: UiCommand) {
        let _ = self.tx.send(command);
    }

    /// A backend without a worker: shows `data` and hands sent commands to
    /// the returned receiver.
    #[cfg(test)]
    pub fn offline(data: Data) -> (Self, Receiver<UiCommand>) {
        let (tx, rx) = mpsc::channel();
        let backend = Self {
            data: Arc::new(Mutex::new(data)),
            tx,
            notifications: Arc::new(AtomicBool::new(true)),
            window: Arc::new(AtomicIsize::new(0)),
            docker: crate::docker_worker::DockerWorker::offline(),
            worker: None,
        };
        (backend, rx)
    }
}


mod notifications;
mod worker;
#[cfg(test)]
mod tests;

pub use notifications::*;
pub use worker::describe;
#[allow(unused_imports)]
use worker::*;
