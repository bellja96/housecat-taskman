//! Background IPC and local sampling worker loop.

use super::*;

pub(super) struct CpuObservation {
    pub(super) measured_at: Instant,
    pub(super) interval: Duration,
    pub(super) service_session: Option<u64>,
    pub(super) taken_at_ms: u64,
}

pub(super) struct Worker {
    pub(super) local_hardware: Option<wtm_core::hardware::LocalHardware>,
    /// When startup impact was last read.
    pub(super) startup_impact_at: Option<Instant>,
    /// When the firewall rules TaskCat made were last read.
    pub(super) firewall_at: Option<Instant>,
    /// Reads the threads panel's process while it is shown.
    pub(super) threads: crate::threads_view::ThreadReader,
    pub(super) data: Arc<Mutex<Data>>,
    pub(super) ctx: egui::Context,
    pub(super) notifications: Arc<AtomicBool>,
    pub(super) window: Arc<AtomicIsize>,
    /// Puts the window in front of everything for an alert.
    pub(super) raise: fn(isize),
    /// Undoes `raise` once the alert is closed.
    pub(super) calm: fn(isize),
    pub(super) last_cpu_observation: Option<CpuObservation>,
    pub(super) updater: Updater,
    pub(super) client: Option<Client>,
    /// Pipe of the service to connect to.
    pub(super) pipe: String,
    pub(super) next_connect: Instant,
    pub(super) last_event: u64,
    pub(super) status_rev: u64,
    pub(super) security_rev: u64,
    /// The first successful fetch after connecting, even if it has no events.
    pub(super) backlog_pending: bool,
    /// Shows a desktop notification for an event.
    pub(super) notify: fn(&Event),
    /// Shows a file in Explorer.
    pub(super) open: fn(&str) -> io::Result<()>,
    /// Runs a command line, optionally elevated.
    pub(super) launch: fn(&str, bool) -> Result<(), String>,
    /// Starts TaskCat elevated.
    pub(super) restart: fn() -> Result<(), String>,
    /// Restarts the desktop's Explorer.
    pub(super) restart_explorer: fn() -> Result<wtm_sys::explorer::Restarted, String>,
    /// Opens the real Windows Task Manager.
    pub(super) native_task_manager: fn() -> Result<(), String>,
    /// The process owning the foreground window, and whether that window
    /// covers its monitor (game mode).
    pub(super) foreground: fn() -> Option<(u32, bool)>,
    pub(super) sampler: Sampler,
    /// Per-file disk trace when running elevated without the service, and
    /// when it was last read.
    pub(super) disk_trace: Option<(wtm_core::DiskTracer, Instant)>,
    /// Job handles for limits applied in local mode.
    pub(super) limiter: Limiter,
    /// Control requests for the service, sent one after another over one
    /// connection of their own (see [`Worker::control`]).
    pub(super) controls: Option<Sender<(ProcessRef, Command)>>,
    /// The service measured since `sampler` last did: its next sample must
    /// not average over that time.
    pub(super) sampler_paused: bool,
    /// Reads the device facts of the Performance pages.
    pub(super) facts: crate::device_facts::Collector,
}

pub(super) fn unexpected(r: Response) -> io::Error {
    io::Error::other(match r {
        Response::Error(e) => e,
        other => crate::i18n::format("unexpected response: {0}", &[format!("{:?}", other)]),
    })
}

/// Shown when the service hangs up, which it does every time it restarts
/// (an update, "Restart" in Services).
pub(super) const RECONNECTING: &str = "The TaskCat service went away (it may be restarting); reconnecting…";

/// The warning for a connection that failed during a tick.
pub(super) fn lost_connection(e: &io::Error) -> String {
    // ERROR_BROKEN_PIPE, ERROR_NO_DATA, ERROR_PIPE_NOT_CONNECTED.
    let hung_up = matches!(
        e.kind(),
        io::ErrorKind::BrokenPipe | io::ErrorKind::UnexpectedEof
    ) || matches!(e.raw_os_error(), Some(109 | 232 | 233));
    if hung_up {
        crate::i18n::tr(RECONNECTING).to_owned()
    } else {
        crate::i18n::format("Lost connection to service: {0}", &[format!("{}", e)])
    }
}

/// Adds events fetched from the service. Right after connecting it sends its
/// whole backlog again, which replaces the service events already shown;
/// otherwise only events newer than the newest one shown are added. Local
/// events (id 0) are kept.
pub(super) fn merge_events(events: &mut VecDeque<Event>, fetched: Vec<Event>, backlog: bool) {
    if backlog {
        events.retain(|e| e.id == 0);
    }
    let newest = events.iter().map(|e| e.id).max().unwrap_or(0);
    events.extend(fetched.into_iter().filter(|e| e.id > newest));
    if backlog {
        events.make_contiguous().sort_by_key(|e| e.unix_ms);
    }
    trim(events, EVENTS_KEPT);
}

/// Control errors are written for the command line ("try an elevated
/// prompt"); the window says what to do in the window instead.
pub(super) fn gui_error(error: &str, elevated: bool) -> String {
    let denied = error
        .strip_prefix("access denied to process ")
        .and_then(|rest| rest.strip_suffix(" (try an elevated prompt)"));
    match denied {
        Some(pid) if elevated => crate::i18n::format(
            "access denied to process {0} (Windows protects it even from administrators)",
            &[pid.to_owned()],
        ),
        Some(pid) => crate::i18n::format(
            "access denied to process {0} (restart TaskCat as administrator)",
            &[pid.to_owned()],
        ),
        None => error.to_owned(),
    }
}

impl Worker {
    pub(super) fn data(&self) -> MutexGuard<'_, Data> {
        self.data.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(super) fn run(&mut self, rx: &Receiver<UiCommand>) {
        self.data().cpu_topology = wtm_core::cpu::topology().ok();
        let mut next_tick = Instant::now();
        let mut last_periodic_repaint = Instant::now();
        let mut last_full_tick: Option<Instant> = None;
        let mut last_fg_heartbeat: Option<((u32, bool), Instant)> = None;
        loop {
            match rx.recv_timeout(next_tick.saturating_duration_since(Instant::now())) {
                Ok(cmd) => {
                    self.handle(cmd);
                    self.ctx.request_repaint();
                    continue;
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return,
            }
            next_tick = Instant::now() + TICK;
            self.stop_idle_disk_trace();
            let seconds =
                crate::experience::cadence(&self.ctx, self.window.load(Ordering::Relaxed));
            let seconds = crate::numeric_tray::background_interval(&self.ctx)
                .map_or(seconds, |numbers| numbers.min(seconds));
            let full_due = seconds <= 1
                || self.client.is_none()
                || last_full_tick.is_none_or(|t| t.elapsed() >= Duration::from_secs(seconds));
            if full_due {
                self.tick();
                self.watch_cpu();
                self.check_exits();
                last_full_tick = Some(Instant::now());
            } else if self.background_heartbeat(&mut last_fg_heartbeat) {
                self.ctx.request_repaint();
            }
            if last_periodic_repaint.elapsed() >= Duration::from_secs(seconds) {
                self.ctx.request_repaint();
                last_periodic_repaint = Instant::now();
            }
        }
    }

    /// Lightweight (<0.05 ms) heartbeat used between full snapshot ticks while the
    /// window is minimized or hidden in the tray: keeps `wtm-service`'s 5-second
    /// `FOREGROUND_TTL` alive for Focus Modes / Governor and checks 10-byte
    /// `SecurityIfChanged` delta frames so interactive security toasts surface immediately.
    pub(super) fn background_heartbeat(
        &mut self,
        last_fg: &mut Option<((u32, bool), Instant)>,
    ) -> bool {
        let foreground = (self.foreground)();
        self.data().foreground_pid = foreground.map(|(pid, _)| pid);
        let Some(client) = self.client.as_mut() else {
            return false;
        };
        if let Some(fg) = foreground {
            let need_fg = last_fg
                .is_none_or(|(prev, at)| prev != fg || at.elapsed() >= Duration::from_secs(2));
            if need_fg {
                let _ = client.call(&Request::Foreground {
                    pid: fg.0,
                    fullscreen: fg.1,
                });
                *last_fg = Some((fg, Instant::now()));
            }
        }
        if self.pipe == wtm_ipc::PIPE_NAME {
            match client.call(&Request::SecurityIfChanged {
                since: self.security_rev,
            }) {
                Ok(Response::Unchanged { revision }) => {
                    self.security_rev = revision;
                }
                Ok(Response::SecurityChanged { revision, report }) => {
                    self.security_rev = revision;
                    let mut data = self.data();
                    data.service_security = Some(*report);
                    data.service_security_rev = revision;
                    return true;
                }
                Err(_) => {
                    self.client = None;
                }
                _ => {}
            }
        }
        false
    }

    pub(super) fn tick(&mut self) {
        self.collect_facts();
        if self.client.is_none() && Instant::now() >= self.next_connect {
            match Client::connect_to(&self.pipe) {
                Ok(c) => {
                    self.client = Some(c);
                    self.last_event = 0;
                    self.status_rev = 0;
                    self.security_rev = 0;
                    self.backlog_pending = true;
                    let mut data = self.data();
                    data.service_error = None;
                    data.service_session = data.service_session.wrapping_add(1);
                    data.clear_service_cache();
                    // Back again: "reconnecting…" no longer applies.
                    if data.message.as_ref().map(|(_, m)| m.as_str())
                        == Some(crate::i18n::tr(RECONNECTING))
                    {
                        data.message = None;
                    }
                }
                Err(e) => {
                    self.next_connect = Instant::now() + RECONNECT;
                    self.data().service_error = Some(e.to_string());
                }
            }
        }

        let foreground = (self.foreground)();
        self.data().foreground_pid = foreground.map(|(pid, _)| pid);
        if let Some(client) = self.client.as_mut() {
            let admin = client.is_admin();
            let verified = client.is_verified();
            // Lets the governor spare the app the user is working in; a
            // refusal (e.g. an exited process) is harmless.
            if let Some((pid, fullscreen)) = foreground {
                let _ = client.call(&Request::Foreground { pid, fullscreen });
            }
            // Right after connecting: the service's last minutes, so the
            // graphs start full, and its event backlog.
            let fresh = self.backlog_pending;
            let backfill = fresh
                .then(|| match client.call(&Request::Recent) {
                    Ok(Response::Recent(points)) => Some(points),
                    _ => None,
                })
                .flatten();
            let use_delta = self.pipe == wtm_ipc::PIPE_NAME;
            let polled = if use_delta {
                fetch_delta(
                    client,
                    self.last_event,
                    &mut self.status_rev,
                    &mut self.security_rev,
                )
            } else {
                fetch(client, self.last_event)
                    .map(|(snap, st, ev)| (snap, Some(st), ev, None))
            };
            match polled {
                Ok((snapshot, status_opt, events, security_opt)) => {
                    self.backlog_pending = false;
                    // Skip the backlog fetched right after connecting, never queue bursts,
                    // and only show current events (within 15 seconds).
                    if !fresh && self.notifications.load(Ordering::Relaxed) {
                        let now_ms = SystemTime::now()
                            .duration_since(UNIX_EPOCH)
                            .map_or(0, |d| d.as_millis() as u64);
                        if let Some(latest) = events
                            .iter()
                            .rev()
                            .find(|e| e.notify && is_current_event(e, now_ms) && !is_suppressed_event(e))
                        {
                            (self.notify)(latest);
                        }
                    }
                    if let Some(last) = events.last() {
                        self.last_event = last.id;
                    }
                    let lookups = snapshot
                        .as_ref()
                        .map(|s| Lookups::fetch(&self.data, &s.processes))
                        .unwrap_or_default();
                    let hung = hung_map();
                    let mut data = self.data();
                    lookups.apply(&mut data);
                    data.hung = hung;
                    data.revision = data.revision.wrapping_add(1);
                    let reload_config = fresh && data.mode == Mode::Local;
                    if let Some(points) = backfill
                        && data.history.cpu.len() < points.len()
                    {
                        fill_history(&mut data.history, &points);
                    }
                    data.mode = Mode::Service { admin, verified };
                    if let Some(status) = status_opt {
                        data.status = Some(status);
                    }
                    if let Some(sec) = security_opt {
                        data.service_security = Some(sec);
                        data.service_security_rev = self.security_rev;
                    }
                    merge_events(&mut data.events, events, fresh);
                    if let Some(s) = snapshot {
                        publish(&mut data, s);
                    } else {
                        data.sample_error = Some("The service has not supplied a sample.".into());
                    }
                    drop(data);
                    if reload_config {
                        self.load(Panel::Config);
                    }
                    refresh_icons(&self.data);
                    refresh_gui_objects(&self.data);
                    self.threads.refresh(&self.data);
                    self.sampler_paused = true;
                    return;
                }
                Err(e) => {
                    self.client = None;
                    self.status_rev = 0;
                    self.security_rev = 0;
                    self.next_connect = Instant::now() + RECONNECT;
                    let mut data = self.data();
                    data.mode = Mode::Local;
                    data.status = None;
                    data.clear_service_cache();
                    data.message = Some((EventLevel::Warn, lost_connection(&e)));
                }
            }
        }

        if std::mem::take(&mut self.sampler_paused) {
            self.sampler.restart();
        }
        let sample = self.sampler.sample();
        let lookups = sample
            .as_ref()
            .map(|s| Lookups::fetch(&self.data, &s.processes))
            .unwrap_or_default();
        let hung = hung_map();
        let mut data = self.data();
        lookups.apply(&mut data);
        data.hung = hung;
        data.revision = data.revision.wrapping_add(1);
        publish_local(&mut data, sample);
        drop(data);
        refresh_icons(&self.data);
        refresh_gui_objects(&self.data);
        self.threads.refresh(&self.data);
    }

    /// Refreshes the device facts for the devices of the latest sample.
    pub(super) fn collect_facts(&mut self) {
        use crate::device_facts::Wanted;
        type Disks = Vec<(u32, Vec<String>)>;
        let (disks, gpus, wanted): (Disks, Vec<String>, Wanted) = {
            let data = self.data();
            let now = wtm_core::hardware::unix_ms();
            let recent = |at: &AtomicU64| now.saturating_sub(at.load(Ordering::Relaxed)) < 10_000;
            let wanted = Wanted {
                wifi: recent(&data.wifi_wanted_ms),
                disk: recent(&data.disk_wanted_ms)
                    .then(|| data.disk_wanted.load(Ordering::Relaxed).checked_sub(1))
                    .flatten(),
            };
            data.snapshot
                .as_ref()
                .map(|s| {
                    (
                        s.system
                            .disks
                            .iter()
                            .filter_map(|d| {
                                Some((d.number()?, d.letters().map(str::to_owned).collect()))
                            })
                            .collect(),
                        s.system.gpus.iter().map(|g| g.luid.clone()).collect(),
                        wanted,
                    )
                })
                .unwrap_or_default()
        };
        let facts = self.facts.collect(&disks, &gpus, wanted);
        let mut data = self.data();
        // Measured with the samples, not by the collector.
        let breakdown = data.perf_facts.breakdown;
        data.perf_facts = facts;
        data.perf_facts.breakdown = breakdown;
    }

    /// Notifies about watched processes that are gone from the snapshot.
    pub(super) fn check_exits(&mut self) {
        let gone: Vec<(ProcessRef, Instant)> = {
            let mut data = self.data();
            let Some(snap) = data.snapshot.clone() else {
                return;
            };
            let live: std::collections::HashSet<(u32, i64)> = snap
                .processes
                .iter()
                .map(|p| (p.pid, p.create_time))
                .collect();
            let (gone, kept) = std::mem::take(&mut data.exit_watches)
                .into_iter()
                .partition(|(t, _)| !live.contains(&(t.pid, t.create_time)));
            data.exit_watches = kept;
            gone
        };
        for (t, since) in gone {
            (self.notify)(&Event {
                id: 0,
                unix_ms: 0,
                level: EventLevel::Info,
                pid: Some(t.pid),
                name: Some(t.name.clone()),
                message: {
                    let __wtm_i18n_0 = &(t.name);
                    let __wtm_i18n_1 = &(crate::i18n::duration(since.elapsed()));
                    crate::i18n::format(
                        "{0} has exited (watched for {1}).",
                        &[__wtm_i18n_0.to_string(), __wtm_i18n_1.to_string()],
                    )
                },
                notify: true,
            });
        }
    }

    /// Raises the CPU alert when the load stays too high.
    pub(super) fn watch_cpu(&mut self) {
        self.watch_cpu_at(Instant::now());
    }

    pub(super) fn watch_cpu_at(&mut self, now: Instant) {
        let (fired, closed) = {
            let mut data = self.data.lock().unwrap_or_else(PoisonError::into_inner);
            let sample = data.snapshot.as_ref().and_then(|sample| {
                sample
                    .interval
                    .map(|interval| (sample.system.cpu_percent, interval, sample.taken_at_ms))
            });
            let Some((cpu, interval, taken_at_ms)) = sample
                .filter(|_| matches!(data.sample_freshness(now), SampleFreshness::Current(_)))
            else {
                data.alert_watch.interrupt();
                return;
            };
            let measured = data
                .sample_measured_at
                .or(data.sample_received_at)
                .unwrap_or(now);
            let service_session = data.sampling_service_session();
            if let Some(previous) = &self.last_cpu_observation {
                let source_changed = previous.service_session != service_session;
                // Keep the last identity across failures. A replay cannot restart a streak.
                if !source_changed && taken_at_ms != 0 && previous.taken_at_ms == taken_at_ms {
                    return;
                }
                if source_changed
                    || measured.saturating_duration_since(previous.measured_at)
                        >= sample_freshness_allowance(previous.interval)
                {
                    data.alert_watch.interrupt();
                }
            }
            self.last_cpu_observation = Some(CpuObservation {
                measured_at: measured,
                interval,
                service_session,
                taken_at_ms,
            });
            let was_shown = data.alert_watch.active.is_some();
            let fired = data.alert_watch.update(measured, cpu);
            (fired, was_shown && data.alert_watch.active.is_none())
        };
        if fired {
            (self.raise)(self.window.load(Ordering::Relaxed));
        }
        if closed {
            (self.calm)(self.window.load(Ordering::Relaxed));
        }
    }

    /// Runs `job` on its own thread (it may wait for a UAC prompt) and shows
    /// the message it returns.
    pub(super) fn in_background(&self, job: impl FnOnce() -> Option<(EventLevel, String)> + Send + 'static) {
        let (data, ctx) = (self.data.clone(), self.ctx.clone());
        std::thread::spawn(move || {
            if let Some(message) = job() {
                data.lock().unwrap_or_else(PoisonError::into_inner).message = Some(message);
                ctx.request_repaint();
            }
        });
    }

    /// Runs `job` on its own thread with its own connection to the service,
    /// so a slow request does not hold up the samples of the main one.
    /// Sends a control request to the service. Requests go one after another
    /// over one connection: a burst (the panic button, ending a swarm)
    /// never exceeds the service's client limit and loses requests. Those
    /// that arrive together are reported together, failures first.
    pub(super) fn control(&mut self, target: ProcessRef, command: Command) {
        let (pipe, data, ctx) = (self.pipe.clone(), self.data.clone(), self.ctx.clone());
        let controls = self.controls.get_or_insert_with(|| {
            let (tx, rx) = mpsc::channel::<(ProcessRef, Command)>();
            std::thread::spawn(move || {
                while let Ok(first) = rx.recv() {
                    // One connection per batch, closed after it: no client
                    // slot of the service is held while nothing is sent.
                    let mut client: Option<Client> = None;
                    // A batch lasts while requests keep coming in.
                    let mut pending = std::collections::VecDeque::from([first]);
                    let mut reports: Vec<(Command, Vec<Outcome>)> = Vec::new();
                    while let Some((target, command)) = pending.pop_front() {
                        // The service may wait up to seconds for the process.
                        let outcomes = run_on_service(&mut client, &pipe, &target, command);
                        let details = showing(
                            &data.lock().unwrap_or_else(PoisonError::into_inner),
                            &target,
                        )
                        .then(|| match client.as_mut() {
                            Some(c) => inspect_with(c, &target),
                            None => Err(crate::i18n::tr("The service is not reachable").into()),
                        });
                        if let Some(details) = details {
                            let mut data = data.lock().unwrap_or_else(PoisonError::into_inner);
                            if showing(&data, &target) {
                                data.details = Some((target, details));
                            }
                        }
                        match reports.last_mut() {
                            Some((c, all)) if *c == command => all.extend(outcomes),
                            _ => reports.push((command, outcomes)),
                        }
                        pending.extend(rx.try_iter());
                    }
                    // The last report sets the message: a failing one goes last.
                    reports.sort_by_key(|(_, o)| o.iter().any(|o| o.result.is_err()));
                    let mut data = data.lock().unwrap_or_else(PoisonError::into_inner);
                    for (command, outcomes) in reports {
                        report(&mut data, command, outcomes, false);
                    }
                    drop(data);
                    ctx.request_repaint();
                }
            });
            tx
        });
        let _ = controls.send((target, command));
    }

    pub(super) fn aside(&self, job: impl FnOnce(io::Result<Client>, &Mutex<Data>) + Send + 'static) {
        let (pipe, data, ctx) = (self.pipe.clone(), self.data.clone(), self.ctx.clone());
        std::thread::spawn(move || {
            job(Client::connect_to(&pipe), &data);
            ctx.request_repaint();
        });
    }

    pub(super) fn handle(&mut self, cmd: UiCommand) {
        match cmd {
            UiCommand::SetFrequency(request) => {
                let result = wtm_core::power::set_frequency(&request);
                self.data().message=Some(match result {Ok(())=>(EventLevel::Info,crate::i18n::tr("Shared CPU frequency limit saved; original values are available in Restore").into()),Err(e)=>(EventLevel::Error,e)});
                self.load(Panel::Sensors);
            }
            UiCommand::RestoreFrequency => {
                let result = wtm_core::power::restore_frequency();
                self.data().message = Some(match result {
                    Ok(()) => (
                        EventLevel::Info,
                        crate::i18n::tr("Original CPU frequency settings restored").into(),
                    ),
                    Err(e) => (EventLevel::Error, e),
                });
                self.load(Panel::Sensors);
            }
            UiCommand::SetCooling { channel, profile } => {
                let result = match self.client.as_mut() {
                    Some(client) if client.is_admin() => {
                        match client.call(&Request::SetCooling { channel, profile }) {
                            Ok(Response::Done) => Ok(()),
                            Ok(other) => Err(unexpected(other).to_string()),
                            Err(e) => Err(e.to_string()),
                        }
                    }
                    _ => Err(crate::i18n::tr(
                        "Cooling needs the matching TaskCat service and an elevated window",
                    )
                    .into()),
                };
                self.data().message = Some(match result {
                    Ok(()) => (
                        EventLevel::Info,
                        crate::i18n::tr("Cooling request applied").into(),
                    ),
                    Err(e) => (EventLevel::Error, e),
                });
                self.load(Panel::Sensors);
            }
            UiCommand::Load(panel) => self.load(panel),
            UiCommand::SetStartup { entry, enabled } => {
                let result = wtm_core::startup::set_startup_enabled(&entry, enabled);
                self.data().message = Some(startup_message(&entry.name, enabled, result));
                self.load(Panel::Startup);
            }
            UiCommand::LoadHistory { hours } => {
                let r = match self.client.as_mut() {
                    None => Err(without_service(&self.data, NO_SERVICE)),
                    Some(c) => match c.call(&Request::History { hours }) {
                        Ok(Response::History { stats, findings }) => Ok((stats, findings)),
                        Ok(other) => Err(unexpected(other).to_string()),
                        Err(e) => Err(e.to_string()),
                    },
                };
                self.data().app_history = Some(r);
            }
            UiCommand::LoadSeries { app, hours } => {
                let rows = match self.client.as_mut() {
                    None => Err(without_service(&self.data, NO_SERVICE)),
                    Some(c) => match c.call(&Request::AppSeries {
                        app: app.clone(),
                        hours,
                    }) {
                        Ok(Response::Series(rows)) => Ok(rows),
                        Ok(Response::Error(e)) => Err(e),
                        Ok(other) => Err(unexpected(other).to_string()),
                        Err(e) => Err(e.to_string()),
                    },
                };
                self.data().series = Some((app, hours, rows));
            }
            UiCommand::LoadDeviceHistory { device, hours } => {
                let result = match self.client.as_mut() {
                    None => Err(without_service(&self.data, NO_SERVICE)),
                    Some(c) => match c.call(&Request::DeviceHistory {
                        device: device.clone(),
                        hours,
                    }) {
                        Ok(Response::DeviceHistory(history)) => Ok(history),
                        Ok(Response::Error(e)) => Err(e),
                        Ok(other) => Err(unexpected(other).to_string()),
                        Err(e) => Err(e.to_string()),
                    },
                };
                self.data().device_history = Some(crate::device_history::Loaded {
                    device,
                    hours,
                    result,
                    at: SystemTime::now(),
                });
            }
            UiCommand::Service {
                name,
                op: ServiceOp::Restart,
            } => {
                // Waits for the service to stop: off the worker thread.
                self.in_background(move || {
                    let result = wtm_core::restart_service(&name, Duration::from_secs(30));
                    Some(service_message(ServiceOp::Restart, &name, result))
                });
            }
            UiCommand::Service { name, op } => {
                let result = match op {
                    ServiceOp::Start => wtm_core::start_service(&name),
                    ServiceOp::Stop => wtm_core::stop_service(&name),
                    ServiceOp::Restart => unreachable!("handled above"),
                    ServiceOp::StartType(t) => wtm_core::set_start_type(&name, t),
                };
                self.data().message = Some(service_message(op, &name, result));
                self.load(Panel::Services);
            }
            UiCommand::WatchExit(target) => {
                let mut data = self.data();
                let before = data.exit_watches.len();
                data.exit_watches.retain(|(t, _)| *t != target);
                let text = if data.exit_watches.len() < before {
                    {
                        let __wtm_i18n_0 = &(target.name);
                        crate::i18n::format(
                            "No longer watching {0}",
                            std::slice::from_ref(__wtm_i18n_0),
                        )
                    }
                } else {
                    let text = {
                        let __wtm_i18n_0 = &(target.name);
                        let __wtm_i18n_1 = &(target.pid);
                        crate::i18n::format(
                            "You will be notified when {0} ({1}) exits",
                            &[__wtm_i18n_0.to_string(), format!("{}", __wtm_i18n_1)],
                        )
                    };
                    data.exit_watches.push((target, Instant::now()));
                    text
                };
                data.message = Some((EventLevel::Info, text));
            }
            UiCommand::CreateDump(target) => {
                self.in_background(move || {
                    Some(match control::create_dump(&target, &std::env::temp_dir()) {
                        Ok(path) => (EventLevel::Info, {
                            let __wtm_i18n_0 = &(target.name);
                            let __wtm_i18n_1 = &(path.display());
                            crate::i18n::format(
                                "Memory dump of {0} written to {1}",
                                &[__wtm_i18n_0.to_string(), format!("{}", __wtm_i18n_1)],
                            )
                        }),
                        Err(e) => (EventLevel::Error, {
                            let __wtm_i18n_0 = &(target.name);
                            crate::i18n::format(
                                "Cannot dump {0}: {1}",
                                &[__wtm_i18n_0.to_string(), format!("{}", e)],
                            )
                        }),
                    })
                });
            }
            UiCommand::SendMessage { id, title, text } => {
                self.data().message =
                    Some(match wtm_sys::sessions::send_message(id, &title, &text) {
                        Ok(()) => (
                            EventLevel::Info,
                            crate::i18n::format("Message sent to session {0}", &[id.to_string()]),
                        ),
                        Err(e) if e.is_access_denied() => (
                            EventLevel::Warn,
                            crate::i18n::format(
                                "Session {0}: access denied (run TaskCat as administrator)",
                                &[id.to_string()],
                            ),
                        ),
                        Err(e) => (
                            EventLevel::Warn,
                            crate::i18n::format(
                                "Session {0}: {1}",
                                &[id.to_string(), e.to_string()],
                            ),
                        ),
                    });
            }
            UiCommand::Session { id, op } => {
                let (result, what) = match op {
                    SessionOp::Disconnect => (
                        wtm_core::disconnect_session(id),
                        crate::i18n::tr("Disconnected"),
                    ),
                    SessionOp::SignOff => {
                        (wtm_core::log_off_session(id), crate::i18n::tr("Signed out"))
                    }
                    // The text is written in the window first.
                    SessionOp::Message => return,
                };
                self.data().message = Some(match result {
                    Ok(()) => (EventLevel::Info, {
                        crate::i18n::format(
                            "{0} session {1}",
                            &[what.to_string(), format!("{}", id)],
                        )
                    }),
                    Err(e) if e.is_access_denied() => (EventLevel::Warn, {
                        crate::i18n::format(
                            "Session {0}: access denied (run TaskCat as administrator)",
                            &[format!("{}", id)],
                        )
                    }),
                    Err(e) => (EventLevel::Warn, {
                        crate::i18n::format(
                            "Session {0}: {1}",
                            &[format!("{}", id), format!("{}", e)],
                        )
                    }),
                });
                self.load(Panel::Users);
            }
            UiCommand::OpenLocation(target) => {
                let opened = control::image_path(&target)
                    .map_err(|e| e.to_string())
                    .and_then(|path| (self.open)(&path).map_err(|e| e.to_string()));
                if let Err(e) = opened {
                    self.data().message = Some((EventLevel::Error, {
                        let __wtm_i18n_0 = &(target.name);
                        crate::i18n::format(
                            "Cannot open the location of {0}: {1}",
                            &[__wtm_i18n_0.to_string(), e.to_string()],
                        )
                    }));
                }
            }
            UiCommand::Run { line, elevated } => {
                let launch = self.launch;
                self.in_background(move || match launch(&line, elevated) {
                    Ok(()) => Some((EventLevel::Info, {
                        crate::i18n::format("Started {0}", std::slice::from_ref(&line))
                    })),
                    Err(e) => Some((EventLevel::Error, {
                        crate::i18n::format(
                            "Cannot run {0}: {1}",
                            &[line.to_string(), e.to_string()],
                        )
                    })),
                });
            }
            UiCommand::RestartExplorer => {
                let restart = self.restart_explorer;
                self.in_background(move || {
                    use wtm_sys::explorer::Restarted;
                    Some(match restart() {
                        Ok(Restarted::Closed) => (
                            EventLevel::Info,
                            crate::i18n::tr("Windows Explorer restarted").to_owned(),
                        ),
                        Ok(Restarted::Ended) => (
                            EventLevel::Info,
                            crate::i18n::tr("Windows Explorer did not close when asked; it was ended and started again").to_owned(),
                        ),
                        Ok(Restarted::RestoredByWindows) => (
                            EventLevel::Info,
                            crate::i18n::tr("Windows brought the desktop back by itself").to_owned(),
                        ),
                        Err(e) => (
                            EventLevel::Error,
                            crate::i18n::format(
                                "Cannot restart Windows Explorer: {0}",
                                std::slice::from_ref(&e),
                            ),
                        ),
                    })
                });
            }
            UiCommand::OpenWindowsTaskManager => {
                let open = self.native_task_manager;
                self.in_background(move || {
                    open().err().map(|e| {
                        (
                            EventLevel::Error,
                            crate::i18n::format(
                                "Cannot open Windows Task Manager: {0}",
                                std::slice::from_ref(&e),
                            ),
                        )
                    })
                });
            }
            UiCommand::Notify(level, message) => (self.notify)(&Event {
                id: 0,
                unix_ms: 0,
                level,
                pid: None,
                name: None,
                message,
                notify: true,
            }),
            UiCommand::RestartElevated => {
                let (restart, ctx) = (self.restart, self.ctx.clone());
                self.in_background(move || match restart() {
                    Ok(()) => {
                        crate::tray::request_exit(&ctx);
                        None
                    }
                    Err(e) => Some((EventLevel::Error, {
                        crate::i18n::format(
                            "Cannot restart as administrator: {0}",
                            std::slice::from_ref(&e),
                        )
                    })),
                });
            }
            UiCommand::TaskManager(enabled) => {
                {
                    let mut data = self.data();
                    if data.task_manager_busy {
                        return;
                    }
                    data.task_manager_busy = true;
                    data.task_manager_error = None;
                }
                let (data, ctx) = (self.data.clone(), self.ctx.clone());
                let worker_data = data.clone();
                let result = std::thread::Builder::new()
                    .name("task-manager-settings".into())
                    .spawn(move || {
                        let result = match enabled {
                            Some(value) => wtm_core::task_manager::configure(value),
                            None => wtm_core::task_manager::status(),
                        };
                        let error = result.err();
                        let status = wtm_core::task_manager::status();
                        let mut data = worker_data.lock().unwrap_or_else(PoisonError::into_inner);
                        data.task_manager = Some(status);
                        data.task_manager_error = error;
                        data.task_manager_busy = false;
                        drop(data);
                        ctx.request_repaint();
                    });
                if let Err(error) = result {
                    let mut data = data.lock().unwrap_or_else(PoisonError::into_inner);
                    data.task_manager_busy = false;
                    data.task_manager_error = Some(error.to_string());
                }
            }
            UiCommand::ConfigureGuiStartup(change) => {
                let serial = {
                    let mut data = self.data();
                    if data.gui_startup.as_ref().is_some_and(|s| s.busy) {
                        return;
                    }
                    let serial = data
                        .gui_startup
                        .as_ref()
                        .map_or(1, |s| s.serial.wrapping_add(1));
                    data.gui_startup = Some(GuiStartup {
                        serial,
                        busy: true,
                        settings: wtm_core::gui_startup::settings(),
                        error: None,
                    });
                    serial
                };
                let (data, ctx) = (self.data.clone(), self.ctx.clone());
                let (thread_data, thread_ctx) = (data.clone(), ctx.clone());
                let result = std::thread::Builder::new()
                    .name("gui-startup".into())
                    .spawn(move || {
                        let error = wtm_core::gui_startup::configure(change).err();
                        let settings = wtm_core::gui_startup::settings();
                        thread_data
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .gui_startup = Some(GuiStartup {
                            serial,
                            busy: false,
                            settings,
                            error,
                        });
                        thread_ctx.request_repaint();
                    });
                if let Err(error) = result {
                    let mut data = data.lock().unwrap_or_else(PoisonError::into_inner);
                    if let Some(status) = data.gui_startup.as_mut() {
                        status.busy = false;
                        status.error = Some(error.to_string());
                    }
                    ctx.request_repaint();
                }
            }
            UiCommand::CheckUpdate => {
                let (data, ctx, latest) =
                    (self.data.clone(), self.ctx.clone(), self.updater.latest);
                if updating(&data) {
                    return;
                }
                // A release already found stays offered if this check fails:
                // being offline for the twice-daily recheck must not hide it.
                let known = match &data.lock().unwrap_or_else(PoisonError::into_inner).update {
                    UpdateState::Available(r) => Some(r.clone()),
                    _ => None,
                };
                set_update(&data, UpdateState::Checking);
                std::thread::spawn(move || {
                    let state = match latest() {
                        Ok(r) if r.is_newer_than(wtm_core::update::current()) => {
                            UpdateState::Available(r)
                        }
                        Ok(_) => UpdateState::UpToDate,
                        Err(e) => known.map_or(UpdateState::Failed(e), UpdateState::Available),
                    };
                    finish_check(&data, state);
                    ctx.request_repaint();
                });
            }
            UiCommand::InstallUpdate(release) => {
                let (data, ctx, updater) = (self.data.clone(), self.ctx.clone(), self.updater);
                if matches!(
                    data.lock().unwrap_or_else(PoisonError::into_inner).update,
                    UpdateState::Installing(_)
                ) {
                    return;
                }
                set_update(&data, UpdateState::Installing(release.clone()));
                std::thread::spawn(move || {
                    let dir = std::env::temp_dir().join("HousecatTaskMan-update");
                    let result = (updater.download)(&release, &dir).and_then(|msi| {
                        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
                        (updater.install)(&msi, &exe, release.version)
                    });
                    match result {
                        // The installer replaces our files and starts us again.
                        Ok(()) => crate::tray::request_exit(&ctx),
                        Err(e) => {
                            set_update(&data, UpdateState::Failed(e));
                            ctx.request_repaint();
                        }
                    }
                });
            }
            UiCommand::InstallPawnIo => {
                // Prefer the bundled signed PawnIO_setup.exe next to our binary;
                // fall back to winget if running from a dev checkout without it.
                let bundled = std::env::current_exe()
                    .ok()
                    .and_then(|p| p.parent().map(|d| d.join("hardware").join("PawnIO_setup.exe")))
                    .filter(|p| p.is_file());
                let result = if let Some(setup) = bundled {
                    wtm_sys::shell::launch(&setup.to_string_lossy(), "-install", true)
                } else {
                    wtm_sys::shell::launch(
                        "winget.exe",
                        "install --id namazso.PawnIO --exact --accept-package-agreements --accept-source-agreements",
                        false,
                    )
                };
                self.data().message = Some(match result {
                    Ok(()) => (
                        EventLevel::Info,
                        "PawnIO installer launched. Restart the TaskCat service (or Windows) after installation finishes to enable CPU temperatures.".into(),
                    ),
                    Err(e) => (
                        EventLevel::Error,
                        format!("Could not launch PawnIO installer: {e}"),
                    ),
                });
                self.ctx.request_repaint();
            }
            UiCommand::TestSecurityNotification { quiet } => {
                register_app_id();
                show_ephemeral(security_notification(
                    "TaskCat Security",
                    "Live security alerts are active (ephemeral, not queued in Notification Center).",
                    quiet,
                ));
                self.data().message = Some((
                    EventLevel::Info,
                    if quiet {
                        "Sent a quiet test alert to Windows Notification Center.".into()
                    } else {
                        "Sent a test alert to Windows Notification Center.".into()
                    },
                ));
                self.ctx.request_repaint();
            }
            UiCommand::CloseAlert(started, quiet) => {
                let closed = self
                    .data()
                    .alert_watch
                    .dismiss(started, Instant::now(), quiet);
                if closed {
                    (self.calm)(self.window.load(Ordering::Relaxed));
                }
            }
            UiCommand::HoldAlert(started) => self.data().alert_watch.hold(started),
            UiCommand::SaveConfig { toml, base } => {
                let result = match self.client.as_mut() {
                    None => Err(without_service(&self.data, NO_CONFIG)),
                    Some(c) => {
                        let current = match &base {
                            None => Ok(None),
                            Some(_) => match c.call(&Request::GetConfig) {
                                Ok(Response::Config { toml, .. }) => Ok(Some(toml)),
                                Ok(other) => Err(unexpected(other).to_string()),
                                Err(e) => Err(e.to_string()),
                            },
                        };
                        match current {
                            Err(e) => Err(e),
                            Ok(Some(now)) if base.as_deref() != Some(now.as_str()) => Err(
                                crate::i18n::tr(
                                    "the configuration changed since this page read it; nothing was saved, try again",
                                )
                                .to_owned(),
                            ),
                            Ok(_) => match c.call(&Request::SetConfig { toml }) {
                                Ok(Response::Done) => Ok(()),
                                Ok(other) => Err(unexpected(other).to_string()),
                                Err(e) => Err(e.to_string()),
                            },
                        }
                    }
                };
                self.data().message = Some(match result {
                    Ok(()) => (
                        EventLevel::Info,
                        crate::i18n::tr(
                            "Configuration saved; the service applies it within a second.",
                        )
                        .into(),
                    ),
                    Err(e) => (EventLevel::Error, {
                        crate::i18n::format(
                            "Saving the configuration failed: {0}",
                            std::slice::from_ref(&e),
                        )
                    }),
                });
                self.load(Panel::Config);
            }
            UiCommand::SaveDiscord { config, session } => {
                let current_session = self.data().service_session;
                let result = if session != current_session {
                    Err(crate::i18n::tr(
                        "the configuration changed since this page read it; nothing was saved, try again",
                    )
                    .to_owned())
                } else {
                    match self.client.as_mut() {
                        None => Err(without_service(&self.data, NO_DISCORD)),
                        Some(c) => match c.call(&Request::SetDiscord(config)) {
                            Ok(Response::Done) => Ok(()),
                            Ok(other) => Err(unexpected(other).to_string()),
                            Err(e) => Err(e.to_string()),
                        },
                    }
                };
                self.data().message = Some(match result {
                    Ok(()) => (
                        EventLevel::Info,
                        "Discord alert settings saved; the service applies them within seconds.".into(),
                    ),
                    Err(e) => (
                        EventLevel::Error,
                        format!("Saving Discord alert settings failed: {e}"),
                    ),
                });
                self.load(Panel::Discord);
            }
            UiCommand::TestDiscord { session } => {
                let tested = |result: Result<String, String>| match result {
                    Ok(t) => (EventLevel::Info, t),
                    Err(e) => (
                        EventLevel::Error,
                        format!("Discord webhook test failed: {e}"),
                    ),
                };
                if self.client.is_none() {
                    self.data().message =
                        Some(tested(Err(without_service(&self.data, NO_DISCORD))));
                    return;
                }
                if !self.data().has_service_session(session) {
                    self.data().message = Some(tested(Err(crate::i18n::tr(
                        "The service connection changed. Run the test again.",
                    )
                    .to_owned())));
                    return;
                }
                self.aside(move |client, data| {
                    if !data
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .has_service_session(session)
                    {
                        return;
                    }
                    let result = client.map_err(|e| e.to_string()).and_then(|mut c| {
                        match c.call(&Request::TestDiscord) {
                            Ok(Response::Text(t)) => Ok(t),
                            Ok(other) => Err(unexpected(other).to_string()),
                            Err(e) => Err(e.to_string()),
                        }
                    });
                    let mut data = data.lock().unwrap_or_else(PoisonError::into_inner);
                    if data.has_service_session(session) {
                        data.message = Some(tested(result));
                    }
                });
            }
            UiCommand::WaitChain(target) => {
                self.data().wait_report = Some((target.clone(), None));
                let (data, ctx) = (self.data.clone(), self.ctx.clone());
                std::thread::spawn(move || {
                    let report = wtm_core::wait_chains(target.pid, WAIT_CHAIN_BUDGET)
                        .map_err(|e| e.to_string());
                    let mut d = data.lock().unwrap_or_else(PoisonError::into_inner);
                    // Unless another analysis was asked for meanwhile.
                    if d.wait_report.as_ref().is_some_and(|(t, _)| *t == target) {
                        d.wait_report = Some((target, Some(report)));
                    }
                    drop(d);
                    ctx.request_repaint();
                });
            }
            UiCommand::Firewall { path, block } => {
                let via_service = self.client.as_ref().is_some_and(Client::is_admin);
                let result = if via_service {
                    let client = self.client.as_mut().expect("checked above");
                    match client.call(&Request::Firewall {
                        path: path.clone(),
                        block,
                    }) {
                        Ok(Response::Done) => Ok(()),
                        Ok(other) => Err(unexpected(other).to_string()),
                        Err(e) => Err(e.to_string()),
                    }
                } else if block {
                    wtm_core::firewall::block(&path).map_err(|e| e.to_string())
                } else {
                    wtm_core::firewall::unblock(&path).map_err(|e| e.to_string())
                };
                self.data().message = Some(match (result, block) {
                    (Ok(()), true) => (
                        EventLevel::Info,
                        crate::i18n::format("Network blocked for {0}", std::slice::from_ref(&path)),
                    ),
                    (Ok(()), false) => (
                        EventLevel::Info,
                        crate::i18n::format(
                            "Network unblocked for {0}",
                            std::slice::from_ref(&path),
                        ),
                    ),
                    (Err(e), _) => (
                        EventLevel::Error,
                        crate::i18n::format(
                            "Windows Firewall refused the change for {0}: {1}",
                            &[path.clone(), e],
                        ),
                    ),
                });
                self.data().firewall = Some(firewall_blocked(self.client.as_mut()));
            }
            UiCommand::CloseConnection { local, remote } => {
                let via_service = self.client.as_ref().is_some_and(Client::is_admin);
                let result = if via_service {
                    let client = self.client.as_mut().expect("checked above");
                    match client.call(&Request::CloseConnection { local, remote }) {
                        Ok(Response::Done) => Ok(()),
                        Ok(other) => Err(unexpected(other).to_string()),
                        Err(e) => Err(e.to_string()),
                    }
                } else {
                    wtm_core::close_tcp(local, remote).map_err(|e| e.to_string())
                };
                self.data().message = Some(match result {
                    Ok(()) => (
                        EventLevel::Info,
                        crate::i18n::format(
                            "Connection {0} → {1} closed",
                            &[local.to_string(), remote.to_string()],
                        ),
                    ),
                    Err(e) => (
                        EventLevel::Error,
                        crate::i18n::format(
                            "Cannot close the connection {0} → {1}: {2}",
                            &[local.to_string(), remote.to_string(), e],
                        ),
                    ),
                });
                self.load(Panel::Network);
            }
            UiCommand::Threads(target) => {
                {
                    let mut d = self.data();
                    d.threads = target.map(crate::threads_view::ThreadsPanel::new);
                    d.threads_wanted_ms
                        .store(wtm_core::hardware::unix_ms(), Ordering::Relaxed);
                }
                self.threads.refresh(&self.data);
            }
            UiCommand::Modules(target) => {
                self.data().modules = Some((target.clone(), None));
                let (data, ctx) = (self.data.clone(), self.ctx.clone());
                std::thread::spawn(move || {
                    // Off the critical path: reading files and catalogs.
                    let _ = wtm_core::control::enter_background_mode();
                    let result = wtm_core::process_modules(target.pid, target.create_time)
                        .map(|mods| {
                            mods.into_iter()
                                .map(|m| {
                                    let s = cached_signature(&m.path);
                                    (m, s)
                                })
                                .collect()
                        })
                        .map_err(|e| e.to_string());
                    let mut d = data.lock().unwrap_or_else(PoisonError::into_inner);
                    if d.modules.as_ref().is_some_and(|(t, _)| *t == target) {
                        d.modules = Some((target, Some(result)));
                    }
                    drop(d);
                    ctx.request_repaint();
                });
            }
            UiCommand::Security(None) => self.data().security = None,
            UiCommand::Security(Some(target)) => {
                self.data().security = Some((target.clone(), None));
                let (data, ctx) = (self.data.clone(), self.ctx.clone());
                std::thread::spawn(move || {
                    // Naming a domain group may wait on the network.
                    let result = wtm_core::control::token(&target).map_err(|e| e.to_string());
                    let mut d = data.lock().unwrap_or_else(PoisonError::into_inner);
                    if d.security.as_ref().is_some_and(|(t, _)| *t == target) {
                        d.security = Some((target, Some(result)));
                    }
                    drop(d);
                    ctx.request_repaint();
                });
            }
            UiCommand::Environment(None) => self.data().environment = None,
            UiCommand::Handles(None) => self.data().handles = None,
            UiCommand::Windows(None) => self.data().windows = None,
            UiCommand::Windows(Some(target)) => {
                self.data().windows = Some((target.clone(), None));
                let (data, ctx) = (self.data.clone(), self.ctx.clone());
                std::thread::spawn(move || {
                    let result = wtm_core::control::windows(&target)
                        .map(crate::windows_view::WindowList::from)
                        .map_err(|e| e.to_string());
                    let mut d = data.lock().unwrap_or_else(PoisonError::into_inner);
                    if d.windows.as_ref().is_some_and(|(t, _)| *t == target) {
                        d.windows = Some((target, Some(result)));
                    }
                    drop(d);
                    ctx.request_repaint();
                });
            }
            UiCommand::SwitchToWindow(target, handle) => {
                let (data, ctx) = (self.data.clone(), self.ctx.clone());
                std::thread::spawn(move || {
                    let switched = wtm_core::control::switch_to_window(&target, handle);
                    // Read again: the window may be restored, or gone.
                    let result = switched
                        .and_then(|outcome| {
                            wtm_core::control::windows(&target).map(|w| {
                                let mut list = crate::windows_view::WindowList::from(w);
                                list.switched = Some(outcome);
                                list
                            })
                        })
                        .map_err(|e| e.to_string());
                    let mut d = data.lock().unwrap_or_else(PoisonError::into_inner);
                    if d.windows.as_ref().is_some_and(|(t, _)| *t == target) {
                        d.windows = Some((target, Some(result)));
                    }
                    drop(d);
                    ctx.request_repaint();
                });
            }
            UiCommand::MemoryMap(None) => self.data().memory_map = None,
            UiCommand::Find(None) => {
                if let Some(f) = &self.data().find {
                    f.cancel.store(true, Ordering::Release);
                }
            }
            UiCommand::Find(Some(query)) => {
                let cancel = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
                let generation = {
                    let mut d = self.data();
                    // A new search stops the one before.
                    if let Some(f) = &d.find {
                        f.cancel.store(true, Ordering::Release);
                    }
                    let generation = d.find.as_ref().map_or(1, |f| f.generation + 1);
                    d.find = Some(crate::find_view::FindState {
                        generation,
                        query: query.clone(),
                        cancel: cancel.clone(),
                        ..Default::default()
                    });
                    generation
                };
                let (data, ctx) = (self.data.clone(), self.ctx.clone());
                std::thread::spawn(move || {
                    // Off the critical path: it opens every process in turn.
                    let _ = wtm_core::control::enter_background_mode();
                    wtm_core::find::find(
                        &query,
                        &cancel,
                        wtm_core::find::FindLimits::default(),
                        |hits, progress| {
                            let mut d = data.lock().unwrap_or_else(PoisonError::into_inner);
                            if let Some(f) = d.find.as_mut().filter(|f| f.generation == generation)
                            {
                                f.hits.extend(hits);
                                f.progress = progress.clone();
                            }
                            drop(d);
                            ctx.request_repaint();
                        },
                    );
                });
            }
            UiCommand::MemoryMap(Some(target)) => {
                self.data().memory_map = Some((target.clone(), None));
                let (data, ctx) = (self.data.clone(), self.ctx.clone());
                std::thread::spawn(move || {
                    // Off the critical path: naming mapped files.
                    let _ = wtm_core::control::enter_background_mode();
                    let result = wtm_core::control::memory_map(&target)
                        .map(crate::memory_map_view::MemoryList::from)
                        .map_err(|e| e.to_string());
                    let mut d = data.lock().unwrap_or_else(PoisonError::into_inner);
                    if d.memory_map.as_ref().is_some_and(|(t, _)| *t == target) {
                        d.memory_map = Some((target, Some(result)));
                    }
                    drop(d);
                    ctx.request_repaint();
                });
            }
            UiCommand::Handles(Some(target)) => {
                self.data().handles = Some((target.clone(), None));
                let (data, ctx) = (self.data.clone(), self.ctx.clone());
                std::thread::spawn(move || {
                    // Off the critical path: naming files and keys.
                    let _ = wtm_core::control::enter_background_mode();
                    // With this window's rights only, never the service's.
                    let result = wtm_core::control::handles(&target)
                        .map(crate::handles_view::HandleList::from)
                        .map_err(|e| e.to_string());
                    let mut d = data.lock().unwrap_or_else(PoisonError::into_inner);
                    if d.handles.as_ref().is_some_and(|(t, _)| *t == target) {
                        d.handles = Some((target, Some(result)));
                    }
                    drop(d);
                    ctx.request_repaint();
                });
            }
            UiCommand::Environment(Some(target)) => {
                self.data().environment = Some((target.clone(), None));
                let (data, ctx) = (self.data.clone(), self.ctx.clone());
                std::thread::spawn(move || {
                    // With this window's rights only, never the service's.
                    let result = wtm_core::control::environment(&target)
                        .map(Variables)
                        .map_err(|e| e.to_string());
                    let mut d = data.lock().unwrap_or_else(PoisonError::into_inner);
                    if d.environment.as_ref().is_some_and(|(t, _)| *t == target) {
                        d.environment = Some((target, Some(result)));
                    }
                    drop(d);
                    ctx.request_repaint();
                });
            }
            UiCommand::WhyAlive(target) => {
                self.data().end_report = Some((target.clone(), None));
                let (data, ctx) = (self.data.clone(), self.ctx.clone());
                std::thread::spawn(move || {
                    let report = wtm_core::why_alive(target.pid, target.create_time)
                        .map_err(|e| e.to_string());
                    let mut d = data.lock().unwrap_or_else(PoisonError::into_inner);
                    if d.end_report.as_ref().is_some_and(|(t, _)| *t == target) {
                        d.end_report = Some((target, Some(report)));
                    }
                    drop(d);
                    ctx.request_repaint();
                });
            }
            UiCommand::Inspect(target) => {
                let result = match self.client.as_mut() {
                    Some(c) => inspect_with(c, &target),
                    None => control::inspect(&target).map_err(|e| e.to_string()),
                };
                let mut data = self.data();
                // Another process chosen: the panels read for the previous
                // one go, so coming back reads them again rather than
                // showing an old read as if it were current.
                data.forget_panels_of_others(&target);
                data.details = Some((target, result));
            }
            UiCommand::Control { target, command } => {
                // A limit this window set while it ran without the service is
                // held by its own job handle: only it can change or lift it.
                let ours = matches!(command, Command::Limit(_) | Command::Unlimit)
                    && self.limiter.is_limited(&target);
                if !ours && self.client.as_ref().is_some_and(Client::is_admin) {
                    self.control(target, command);
                } else {
                    let outcomes = self.run_local(&target, command);
                    report(&mut self.data(), command, outcomes, true);
                    // The side panel, if it shows this process, reflects the change.
                    if showing(&self.data(), &target) {
                        self.handle(UiCommand::Inspect(target));
                    }
                }
            }
            UiCommand::SecurityAction(action) => {
                let result = match self.client.as_mut() {
                    Some(client) if client.is_admin() => {
                        match client.call(&Request::SecurityControl(action)) {
                            Ok(Response::Text(msg)) => {
                                if let Ok(Response::SecurityChanged { revision, report }) =
                                    client.call(&Request::SecurityIfChanged { since: 0 })
                                {
                                    self.security_rev = revision;
                                    let mut data = self.data();
                                    data.service_security = Some(*report);
                                    data.service_security_rev = revision;
                                }
                                Ok(msg)
                            }
                            Ok(Response::Error(e)) => Err(e),
                            Ok(other) => Err(unexpected(other).to_string()),
                            Err(e) => Err(e.to_string()),
                        }
                    }
                    _ => Err(
                        "Security service actions require the TaskCat service and administrator rights."
                            .to_owned(),
                    ),
                };
                self.data().message = Some(match result {
                    Ok(msg) => (EventLevel::Info, msg),
                    Err(e) => (EventLevel::Error, e),
                });
            }
            UiCommand::SetFocusConfig(focus_cfg) => {
                let mode_label = if focus_cfg.auto_detect {
                    "Automatic Focus detection".to_owned()
                } else {
                    format!("{} Focus mode", focus_cfg.manual_mode.label())
                };
                let result = match self.client.as_mut() {
                    Some(client) if client.is_admin() => {
                        match client.call(&Request::SetFocusConfig(focus_cfg)) {
                            Ok(Response::Done) => {
                                if let Ok(Response::StatusChanged { revision, status }) =
                                    client.call(&Request::StatusIfChanged { since: 0 })
                                {
                                    self.status_rev = revision;
                                    self.data().status = Some(*status);
                                }
                                Ok(format!("{mode_label} applied."))
                            }
                            Ok(Response::Error(e)) => Err(e),
                            Ok(other) => Err(unexpected(other).to_string()),
                            Err(e) => Err(e.to_string()),
                        }
                    }
                    _ => Err(
                        "Changing Focus Mode settings requires the TaskCat service and administrator rights."
                            .to_owned(),
                    ),
                };
                self.data().message = Some(match result {
                    Ok(msg) => (EventLevel::Info, msg),
                    Err(e) => (EventLevel::Error, e),
                });
            }
        }
    }

    /// Startup impact through the service (which may read Windows' reports)
    /// or, in an elevated window, directly; the reports are this account's.
    pub(super) fn startup_impact(
        &mut self,
    ) -> Result<Vec<(String, wtm_core::startup_impact::BootUsage)>, String> {
        match self.client.as_mut() {
            Some(c) => match c.call(&Request::StartupImpact) {
                Ok(Response::StartupImpact(list)) => Ok(list),
                Ok(other) => Err(unexpected(other).to_string()),
                Err(e) => Err(e.to_string()),
            },
            None if wtm_core::launch::is_elevated() => wtm_sys::security::current_user_sid()
                .map_err(|e| e.to_string())
                .and_then(|sid| {
                    wtm_core::startup_impact::read_for(
                        &wtm_core::startup_impact::default_dir(),
                        &sid,
                    )
                }),
            None => Err(crate::i18n::tr(
                "Startup impact needs the TaskCat service or administrator rights.",
            )
            .to_owned()),
        }
    }

    pub(super) fn load(&mut self, panel: Panel) {
        match panel {
            Panel::Sensors => {
                let frequency = wtm_core::power::frequency_report();
                self.data().frequency = Some(frequency);
                if let Some(client) = self.client.as_mut() {
                    match client.call(&Request::Hardware) {
                        Ok(Response::Hardware(report)) => {
                            self.data().hardware = report;
                            self.local_hardware = None;
                        }
                        Ok(other) => self.data().hardware.notice = unexpected(other).to_string(),
                        Err(e) => self.data().hardware.notice = e.to_string(),
                    }
                } else {
                    let report = self
                        .local_hardware
                        .get_or_insert_with(wtm_core::hardware::LocalHardware::start)
                        .snapshot();
                    self.data().hardware = report;
                }
            }
            Panel::Services => {
                let r = wtm_core::list_services().map_err(|e| e.to_string());
                let mut data = self.data();
                if let Ok(services) = &r {
                    data.hosted_services = hosted_services(services);
                }
                data.services = Some(r);
            }
            Panel::Users => {
                let r = wtm_core::sessions().map_err(|e| e.to_string());
                self.data().sessions = Some(r);
            }
            Panel::History => {}
            Panel::Config => {
                let r = match self.client.as_mut() {
                    None => Err(without_service(&self.data, NO_CONFIG)),
                    Some(c) => match c.call(&Request::GetConfig) {
                        Ok(Response::Config { toml, path }) => Ok((path, toml)),
                        Ok(other) => Err(unexpected(other).to_string()),
                        Err(e) => Err(e.to_string()),
                    },
                };
                let mut data = self.data();
                // Kept parsed for the panic button, which every tab offers.
                let parsed = r
                    .as_ref()
                    .ok()
                    .and_then(|(_, text)| wtm_policy::Config::from_toml(text).ok());
                data.kill_list = parsed.as_ref().map(|c| c.kill.clone()).unwrap_or_default();
                data.swarm = parsed.map(|c| c.swarm).unwrap_or_default();
                data.config = Some(r);
            }
            Panel::Discord => {
                let r = match self.client.as_mut() {
                    None => Err(without_service(&self.data, NO_DISCORD)),
                    Some(c) => match c.call(&Request::GetDiscord) {
                        Ok(Response::Discord(cfg)) => Ok(cfg),
                        Ok(other) => Err(unexpected(other).to_string()),
                        Err(e) => Err(e.to_string()),
                    },
                };
                self.data().discord = Some(r);
            }
            Panel::Startup => {
                let list = wtm_core::startup::list_startup();
                let known = self.data().startup_publishers.clone();
                // Each command once, and only programs on local fixed drives:
                // this thread also carries out commands, and a mapped share
                // or an empty removable drive could hold it.
                let found: Vec<(String, Option<String>)> = list
                    .iter()
                    .filter(|e| !known.contains_key(&e.command))
                    .take(128)
                    .map(|e| {
                        let publisher =
                            wtm_core::startup::executable(&e.command, |v| std::env::var(v).ok())
                                .filter(|path| wtm_sys::volumes::on_fixed_drive(path))
                                .and_then(|path| wtm_sys::image_metadata::company(&path));
                        (e.command.clone(), publisher)
                    })
                    .collect();
                // Written once per sign-in: read at most once a minute.
                let impact = if self
                    .startup_impact_at
                    .is_none_or(|at| at.elapsed() >= Duration::from_secs(60))
                {
                    self.startup_impact_at = Some(Instant::now());
                    Some(self.startup_impact())
                } else {
                    None
                };
                let mut data = self.data();
                data.startup_publishers.extend(found);
                data.startup = Some(list);
                if let Some(impact) = impact {
                    data.startup_impact = Some(impact.map(|l| l.into_iter().collect()));
                }
            }
            Panel::DiskActivity => {
                let result = match self.client.as_mut() {
                    Some(c) => match c.call(&Request::DiskActivity) {
                        Ok(Response::DiskActivity { files, seconds }) => Ok((files, seconds)),
                        Ok(other) => Err(unexpected(other).to_string()),
                        Err(e) => Err(e.to_string()),
                    },
                    None if wtm_core::launch::is_elevated() => self.local_disk_activity(),
                    None => Err(crate::i18n::tr(
                        "Which files are read and written needs the TaskCat service or administrator rights.",
                    )
                    .to_owned()),
                };
                self.data().disk_activity = Some(result);
            }
            Panel::Network => {
                let r = wtm_core::connections().map_err(|e| e.to_string());
                self.data().connections = Some(r);
                // Rules change rarely: read after each change made here, and
                // once a minute for those made elsewhere or a failed read.
                if self
                    .firewall_at
                    .is_none_or(|t| t.elapsed() >= FIREWALL_REREAD)
                    || self.data().firewall.is_none()
                {
                    self.firewall_at = Some(Instant::now());
                    let blocked = firewall_blocked(self.client.as_mut());
                    self.data().firewall = Some(blocked);
                }
            }
        }
    }

    /// Stops the window's own disk trace when nothing reads it any more, or
    /// once the service, which runs its own, answers instead.
    pub(super) fn stop_idle_disk_trace(&mut self) {
        if self.disk_trace.as_ref().is_some_and(|(_, taken)| {
            self.client.is_some() || taken.elapsed() >= LOCAL_DISK_TRACE_IDLE
        }) {
            self.disk_trace = None;
        }
    }

    /// Reads the window's own per-file disk trace, starting it if needed.
    pub(super) fn local_disk_activity(&mut self) -> Result<(Vec<wtm_core::FileIo>, f64), String> {
        if self.disk_trace.is_none() {
            wtm_core::stop_trace_orphans(wtm_core::GUI_DISK_TRACE);
            let name = wtm_core::trace_session_name(wtm_core::GUI_DISK_TRACE);
            let tracer = wtm_core::DiskTracer::start(&name).map_err(|e| e.to_string())?;
            self.disk_trace = Some((tracer, Instant::now()));
        }
        let (tracer, taken) = self.disk_trace.as_mut().expect("started above");
        let seconds = taken.elapsed().as_secs_f64();
        *taken = Instant::now();
        Ok((tracer.take(), seconds))
    }

    pub(super) fn run_local(&mut self, t: &ProcessRef, command: Command) -> Vec<Outcome> {
        let one = |r: ControlResult<()>| {
            vec![Outcome {
                target: t.clone(),
                result: r.map_err(|e| e.to_string()),
            }]
        };
        match command {
            Command::Kill => one(control::kill(t)),
            Command::KillTree => {
                let snapshot = self.data().snapshot.clone();
                let procs = snapshot.as_deref().map_or(&[][..], |s| &s.processes);
                control::kill_tree(t, procs)
                    .into_iter()
                    .map(|(target, r)| Outcome {
                        target,
                        result: r.map_err(|e| e.to_string()),
                    })
                    .collect()
            }
            Command::Suspend => one(control::suspend(t)),
            Command::Resume => one(control::resume(t)),
            Command::Priority(p) => one(control::set_priority(t, p)),
            Command::Affinity(mask) => one(control::set_affinity(t, mask)),
            Command::AffinityTier(selection) => one(control::set_core_affinity(t, selection)),
            Command::EcoQos(mode) => one(control::set_eco_qos(t, mode)),
            Command::Limit(limits) => one(self.limiter.apply(t, limits)),
            Command::Unlimit => one(self.limiter.lift(t)),
            Command::TrimMemory => one(control::trim_memory(t)),
        }
    }
}

/// Shows what a control command did; `local` ones are also logged as events
/// (the service logs its own).
pub(super) fn report(data: &mut Data, command: Command, mut outcomes: Vec<Outcome>, local: bool) {
    // Through the service the request already had administrator rights.
    let privileged = data.elevated || !local;
    for o in &mut outcomes {
        if let Err(e) = &mut o.result {
            *e = gui_error(e, privileged);
        }
    }
    let outcomes = &outcomes[..];
    {
        let failures: Vec<&Outcome> = outcomes.iter().filter(|o| o.result.is_err()).collect();
        data.message = Some(match failures.first() {
            None => (
                EventLevel::Info,
                format!("{} — {}", describe(command), names(outcomes)),
            ),
            Some(o) => (EventLevel::Warn, {
                let __wtm_i18n_0 = &(describe(command));
                let __wtm_i18n_1 = &(o.target.name);
                let __wtm_i18n_2 = &(o.target.pid);
                let __wtm_i18n_3 = &(o.result.as_ref().err().map_or("", String::as_str));
                crate::i18n::format(
                    "{0} failed for {1} ({2}): {3}",
                    &[
                        __wtm_i18n_0.to_string(),
                        __wtm_i18n_1.to_string(),
                        format!("{}", __wtm_i18n_2),
                        __wtm_i18n_3.to_string(),
                    ],
                )
            }),
        });
        if local {
            // The service logs its own events; record local actions ourselves.
            let unix_ms = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_millis() as u64);
            for o in outcomes {
                data.events.push_back(Event {
                    id: 0,
                    unix_ms,
                    level: if o.result.is_ok() {
                        EventLevel::Info
                    } else {
                        EventLevel::Warn
                    },
                    pid: Some(o.target.pid),
                    name: Some(o.target.name.clone()),
                    message: match &o.result {
                        Ok(()) => {
                            let __wtm_i18n_0 = &(describe(command));
                            crate::i18n::format("Local: {0}", std::slice::from_ref(__wtm_i18n_0))
                        }
                        Err(e) => {
                            let __wtm_i18n_0 = &(describe(command));
                            crate::i18n::format(
                                "Local: {0} failed: {1}",
                                &[__wtm_i18n_0.to_string(), e.to_string()],
                            )
                        }
                    },
                    notify: false,
                });
            }
            trim(&mut data.events, EVENTS_KEPT);
        }
    }
}

pub(super) fn startup_message(name: &str, enabled: bool, result: io::Result<()>) -> (EventLevel, String) {
    let verb = if enabled {
        crate::i18n::tr("Enabled")
    } else {
        crate::i18n::tr("Disabled")
    };
    match result {
        Ok(()) => (EventLevel::Info, {
            crate::i18n::format(
                "{0} startup entry {1}",
                &[verb.to_string(), name.to_string()],
            )
        }),
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => (EventLevel::Warn, {
            crate::i18n::format(
                "{0}: access denied (all-users entries need administrator)",
                &[name.to_string()],
            )
        }),
        Err(e) => (EventLevel::Warn, format!("{name}: {e}")),
    }
}

pub(super) fn service_message(
    op: ServiceOp,
    name: &str,
    result: wtm_core::Result<()>,
) -> (EventLevel, String) {
    match result {
        Ok(()) => (EventLevel::Info, format!("{op:?}: {name}")),
        Err(e) if e.is_access_denied() => (EventLevel::Warn, {
            crate::i18n::format(
                "{0} {1}: access denied (run TaskCat as administrator)",
                &[format!("{:?}", op), name.to_string()],
            )
        }),
        Err(e) => (EventLevel::Warn, {
            crate::i18n::format(
                "{0} {1} failed: {2}",
                &[format!("{:?}", op), name.to_string(), format!("{}", e)],
            )
        }),
    }
}

pub(super) fn inspect_with(client: &mut Client, target: &ProcessRef) -> Result<ProcessDetails, String> {
    match client.call(&Request::Inspect(target.clone())) {
        Ok(Response::Details(d)) => Ok(d),
        Ok(other) => Err(unexpected(other).to_string()),
        Err(e) => Err(e.to_string()),
    }
}

/// Whether the side panel shows `target` (its details are loaded or loading).
pub(super) fn showing(data: &Data, target: &ProcessRef) -> bool {
    data.details.as_ref().is_some_and(|(r, _)| r == target)
}

/// One control request over `client`, connecting first (again, after a
/// failure) when there is no connection.
pub(super) fn run_on_service(
    client: &mut Option<Client>,
    pipe: &str,
    target: &ProcessRef,
    command: Command,
) -> Vec<Outcome> {
    if client.is_none() {
        match Client::connect_to(pipe) {
            Ok(c) => *client = Some(c),
            Err(e) => return vec![failed(target, e.to_string())],
        }
    }
    let Some(c) = client.as_mut() else {
        return Vec::new();
    };
    let request = Request::Control {
        target: target.clone(),
        command,
    };
    match c.call(&request) {
        Ok(Response::Control(o)) => o,
        Ok(other) => vec![failed(target, unexpected(other).to_string())],
        Err(e) => {
            *client = None;
            vec![failed(target, e.to_string())]
        }
    }
}

pub(super) fn failed(target: &ProcessRef, error: String) -> Outcome {
    Outcome {
        target: target.clone(),
        result: Err(error),
    }
}

pub(super) fn names(outcomes: &[Outcome]) -> String {
    match outcomes {
        [one] => format!("{} ({})", one.target.name, one.target.pid),
        many => {
            let __wtm_i18n_0 = &(many.len());
            crate::i18n::format("{0} processes", &[format!("{}", __wtm_i18n_0)])
        }
    }
}

pub fn describe(command: Command) -> String {
    match command {
        Command::Kill => crate::i18n::tr("End task").into(),
        Command::KillTree => crate::i18n::tr("End process tree").into(),
        Command::Suspend => crate::i18n::tr("Suspend").into(),
        Command::Resume => crate::i18n::tr("Resume").into(),
        Command::Priority(p) => crate::i18n::format("Priority {0}", &[format!("{:?}", p)]),
        Command::Affinity(mask) => crate::i18n::format("Affinity {0}", &[format!("{:#x}", mask)]),
        Command::AffinityTier(selection) => {
            let __wtm_i18n_0 = &(crate::i18n::tr(selection.label()));
            crate::i18n::format("Run on {0}", &[__wtm_i18n_0.to_string()])
        }
        Command::EcoQos(mode) => {
            crate::i18n::format("Efficiency mode {0}", &[format!("{:?}", mode)])
        }
        Command::Limit(l) => {
            let mut parts = Vec::new();
            if let Some(c) = l.cpu_percent {
                parts.push(crate::i18n::format(
                    "CPU ≤ {0}%",
                    &[crate::i18n::decimal(format!("{:.2}", c))],
                ));
            }
            if let Some(m) = l.memory_bytes {
                parts.push({
                    let __wtm_i18n_0 = &(crate::i18n::bytes(m as f64));
                    crate::i18n::format("memory ≤ {0}", std::slice::from_ref(__wtm_i18n_0))
                });
            }
            {
                let __wtm_i18n_0 = &(parts.join(", "));
                crate::i18n::format("Limit {0}", std::slice::from_ref(__wtm_i18n_0))
            }
        }
        Command::Unlimit => crate::i18n::tr("Remove limits").into(),
        Command::TrimMemory => crate::i18n::tr("Free memory").into(),
    }
}

pub(super) type Fetched = (Option<Snapshot>, Status, Vec<Event>);
pub(super) type DeltaFetched = (
    Option<Snapshot>,
    Option<Status>,
    Vec<Event>,
    Option<wtm_ipc::ServiceSecurityReport>,
);

pub(super) fn fetch(client: &mut Client, after: u64) -> io::Result<Fetched> {
    let snapshot = match client.call(&Request::Snapshot)? {
        Response::Snapshot(s) => Some(s),
        // The service has not sampled yet.
        Response::Error(_) => None,
        other => return Err(unexpected(other)),
    };
    let status = match client.call(&Request::Status)? {
        Response::Status(s) => s,
        other => return Err(unexpected(other)),
    };
    let events = match client.call(&Request::Events { after })? {
        Response::Events(e) => e,
        other => return Err(unexpected(other)),
    };
    Ok((snapshot, status, events))
}

/// Revision-gated delta fetch used on the live service pipe: skips `Status`
/// and `ServiceSecurityReport` serialization/transfer whenever unchanged.
pub(super) fn fetch_delta(
    client: &mut Client,
    after: u64,
    status_rev: &mut u64,
    security_rev: &mut u64,
) -> io::Result<DeltaFetched> {
    let snapshot = match client.call(&Request::Snapshot)? {
        Response::Snapshot(s) => Some(s),
        Response::Error(_) => None,
        other => return Err(unexpected(other)),
    };
    let status = match client.call(&Request::StatusIfChanged { since: *status_rev })? {
        Response::Unchanged { revision } => {
            *status_rev = revision;
            None
        }
        Response::StatusChanged { revision, status } => {
            *status_rev = revision;
            Some(*status)
        }
        other => return Err(unexpected(other)),
    };
    let events = match client.call(&Request::Events { after })? {
        Response::Events(e) => e,
        other => return Err(unexpected(other)),
    };
    let security = match client.call(&Request::SecurityIfChanged {
        since: *security_rev,
    })? {
        Response::Unchanged { revision } => {
            *security_rev = revision;
            None
        }
        Response::SecurityChanged { revision, report } => {
            *security_rev = revision;
            Some(*report)
        }
        other => return Err(unexpected(other)),
    };
    Ok((snapshot, status, events, security))
}

/// Shows a local sample, or why sampling failed.
pub(super) fn publish_local(data: &mut Data, sample: wtm_core::Result<Snapshot>) {
    data.mode = Mode::Local;
    data.status = None;
    match sample {
        Ok(s) => {
            publish(data, s);
        }
        Err(e) => {
            data.sample_error = Some(e.to_string());
        }
    }
}

/// Replaces the history with the service's recent points, oldest first.
pub(super) fn fill_history(h: &mut History, points: &[wtm_ipc::SystemPoint]) {
    let points = &points[points.len().saturating_sub(HISTORY_LEN)..];
    let series = |f: fn(&wtm_ipc::SystemPoint) -> f32| points.iter().map(f).collect();
    h.times = points.iter().map(|p| p.at_ms).collect();
    h.cpu = series(|p| p.cpu);
    h.memory = series(|p| p.memory);
    h.gpu = series(|p| p.gpu);
    h.net_rx = series(|p| p.net_rx);
    h.net_tx = series(|p| p.net_tx);
    h.io_read = series(|p| p.io_read);
    h.io_write = series(|p| p.io_write);
    // The service keeps no device history: those graphs start now.
    h.devices.clear();
    h.top_cpu = points.iter().map(|_| None).collect();
    let recent = &points[points.len().saturating_sub(CORE_HISTORY_LEN)..];
    let cores = recent.last().map_or(0, |p| p.cores.len());
    h.cores = (0..cores)
        .map(|i| {
            recent
                .iter()
                .map(|p| p.cores.get(i).copied().unwrap_or_default())
                .collect()
        })
        .collect();
}

pub(super) fn publish(data: &mut Data, snapshot: Snapshot) {
    publish_at(
        data,
        snapshot,
        Instant::now(),
        wtm_core::hardware::unix_ms(),
    );
}

pub(super) fn publish_at(data: &mut Data, snapshot: Snapshot, now: Instant, unix_now: u64) {
    // The service answers from its latest sample; asked again before it
    // measures anew, it returns the same one, which adds nothing to graphs.
    let service_session = data.sampling_service_session();
    let new = snapshot.taken_at_ms == 0
        || data.sample_service_session != service_session
        || data
            .snapshot
            .as_ref()
            .is_none_or(|s| s.taken_at_ms != snapshot.taken_at_ms);
    data.sample_received_at = Some(now);
    if new || data.sample_measured_at.is_none() {
        data.sample_measured_at = Some(measured_at(now, unix_now, snapshot.taken_at_ms));
    }
    data.sample_service_session = service_session;
    data.sample_error = None;
    let at_ms = match snapshot.taken_at_ms {
        0 => unix_now,
        t => t,
    };
    let s = &snapshot.system;
    let mem = if s.memory_total > 0 {
        s.memory_used() as f32 / s.memory_total as f32 * 100.0
    } else {
        0.0
    };
    // The very first local sample has no interval and reads 0% everywhere.
    if snapshot.interval.is_some() && new {
        let battery = data.perf_facts.battery;
        let h = &mut data.history;
        h.times.push_back(at_ms);
        trim(&mut h.times, HISTORY_LEN);
        h.top_cpu.push_back(top_cpu(&snapshot.processes));
        // Aligned from the newest sample, whatever reset `times` before.
        trim(&mut h.top_cpu, h.times.len());
        while h.top_cpu.len() < h.times.len() {
            h.top_cpu.push_front(None);
        }
        for (series, value) in [
            (&mut h.cpu, s.cpu_percent),
            (&mut h.memory, mem),
            (&mut h.gpu, s.gpu_percent),
            (&mut h.net_rx, s.net_rx_rate as f32),
            (&mut h.net_tx, s.net_tx_rate as f32),
            (&mut h.io_read, s.io_read_rate as f32),
            (&mut h.io_write, s.io_write_rate as f32),
        ] {
            series.push_back(value);
            trim(series, HISTORY_LEN);
        }
        h.cores.resize_with(s.core_percent.len(), VecDeque::new);
        for (series, &load) in h.cores.iter_mut().zip(&s.core_percent) {
            series.push_back(load);
            trim(series, CORE_HISTORY_LEN);
        }
        let mut readings = crate::device_facts::readings(s);
        // In line with the samples: the battery is read by this window.
        if let Some(charge) = battery.and_then(|b| b.percent) {
            readings.push((
                crate::device_facts::BATTERY_CHARGE.to_owned(),
                f32::from(charge),
            ));
        }
        h.devices.record(h.times.len(), readings);
        // Read here, in this window, so it needs no service protocol change.
        let times = wtm_sys::system::per_cpu_times().unwrap_or_default();
        let secs = h
            .times
            .iter()
            .rev()
            .nth(1)
            .map_or(0.0, |before| at_ms.saturating_sub(*before) as f64 / 1000.0);
        data.perf_facts.breakdown = crate::device_facts::breakdown(&h.core_times, &times, secs);
        match kernel_percent(&h.core_times, &times).filter(|k| k.len() == s.core_percent.len()) {
            Some(kernel) => {
                h.core_kernel.resize_with(kernel.len(), VecDeque::new);
                for (series, value) in h.core_kernel.iter_mut().zip(kernel) {
                    series.push_back(value);
                    trim(series, CORE_HISTORY_LEN);
                }
            }
            // Another processor layout (or none yet): start over.
            None => h.core_kernel.clear(),
        }
        h.core_times = times;
        data.memory_composition = wtm_sys::memory::composition().ok();
        update_process_history(&mut data.process_history, &snapshot.processes, at_ms);
    }
    trim(&mut data.events, EVENTS_KEPT);
    update_command_lines(&mut data.command_lines, &snapshot.processes);
    update_image_paths(&mut data.image_paths, &snapshot.processes);
    forget_exited(&mut data.facts, &snapshot.processes);
    data.snapshot = Some(Arc::new(snapshot));
}

/// `taken_at_ms` (Unix milliseconds) on the monotonic clock, given that it
/// is `unix_now` at `now`; `now` when unknown or ahead of this clock.
pub(super) fn measured_at(now: Instant, unix_now: u64, taken_at_ms: u64) -> Instant {
    if taken_at_ms == 0 {
        return now;
    }
    now.checked_sub(Duration::from_millis(unix_now.saturating_sub(taken_at_ms)))
        .unwrap_or(now)
}

pub(super) fn set_update(data: &Mutex<Data>, state: UpdateState) {
    data.lock().unwrap_or_else(PoisonError::into_inner).update = state;
}

/// An update is being checked for or installed.
pub(super) fn updating(data: &Mutex<Data>) -> bool {
    matches!(
        data.lock().unwrap_or_else(PoisonError::into_inner).update,
        UpdateState::Checking | UpdateState::Installing(_)
    )
}

/// Shows the outcome of a check, unless an install began while it ran.
pub(super) fn finish_check(data: &Mutex<Data>, state: UpdateState) {
    let mut data = data.lock().unwrap_or_else(PoisonError::into_inner);
    if data.update == UpdateState::Checking {
        data.update = state;
    }
}

/// Shows the window above everything and keeps TaskCat responsive while
/// the machine is overloaded.
pub(super) fn raise_window(window: isize) {
    let _ = control::set_own_priority(wtm_core::control::PriorityClass::High);
    if window != 0 {
        wtm_core::window::bring_to_front(window);
    }
}

pub(super) fn calm_window(window: isize) {
    // Back to the standing priority set at startup, not below it.
    let _ = control::set_own_priority(wtm_core::control::PriorityClass::AboveNormal);
    if window != 0 {
        wtm_core::window::release_topmost(window);
    }
}

/// Appends the latest sample of every process and forgets exited ones.
pub(super) fn update_process_history(
    histories: &mut ProcessHistories,
    procs: &[wtm_core::ProcessInfo],
    at_ms: u64,
) {
    let live: std::collections::HashSet<(u32, i64)> =
        procs.iter().map(|p| (p.pid, p.create_time)).collect();
    histories.retain(|k, _| live.contains(k));
    for p in procs {
        let h = histories.entry((p.pid, p.create_time)).or_default();
        h.times.push_back(at_ms);
        h.cpu.push_back(p.cpu_percent);
        h.memory.push_back(p.private_working_set as f32);
        h.disk_read.push_back(p.io_read_rate as f32);
        h.disk_write.push_back(p.io_write_rate as f32);
        h.net_rx.push_back(p.net_rx_rate as f32);
        h.net_tx.push_back(p.net_tx_rate as f32);
        h.gpu.push_back(p.gpu_percent);
        trim(&mut h.times, PROCESS_HISTORY_LEN);
        for series in h.series_mut() {
            trim(series, PROCESS_HISTORY_LEN);
        }
    }
}

/// The sampler used without the service. Started as administrator it also
/// counts network bytes per process (an ETW session that needs the rights).
pub(super) fn local_sampler() -> Sampler {
    let mut sampler = Sampler::new();
    if wtm_core::launch::is_elevated() {
        wtm_core::stop_trace_orphans(wtm_core::GUI_NET_TRACE);
        let _ =
            sampler.enable_network_trace(&wtm_core::trace_session_name(wtm_core::GUI_NET_TRACE));
    }
    sampler
}

/// Who signed a file, remembered per path: the same system DLLs appear in
/// nearly every process.
pub(super) fn cached_signature(path: &str) -> wtm_core::Signature {
    static CACHE: std::sync::LazyLock<
        Mutex<std::collections::HashMap<String, wtm_core::Signature>>,
    > = std::sync::LazyLock::new(Mutex::default);
    let key = path.to_lowercase();
    if let Some(s) = CACHE
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get(&key)
    {
        return s.clone();
    }
    let s = wtm_core::signature(path);
    CACHE
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert(key, s.clone());
    s
}

/// How often the Network tab reads the firewall rules again.
pub(super) const FIREWALL_REREAD: Duration = Duration::from_secs(60);

/// Programs blocked from the network, from the service when connected.
pub(super) fn firewall_blocked(client: Option<&mut Client>) -> Result<Vec<String>, String> {
    match client {
        Some(c) => match c.call(&Request::FirewallBlocked) {
            Ok(Response::Blocked(list)) => Ok(list),
            Ok(other) => Err(unexpected(other).to_string()),
            Err(e) => Err(e.to_string()),
        },
        None => wtm_core::firewall::blocked().map_err(|e| e.to_string()),
    }
}

/// A wait chain analysis gives up after this long.
pub(super) const WAIT_CHAIN_BUDGET: Duration = Duration::from_secs(15);

/// Processes with a not-responding window. Reads window state only.
pub(super) fn hung_map() -> HungMap {
    wtm_core::hung_windows()
        .into_iter()
        .map(|w| (w.pid, w.title))
        .collect()
}

/// Command lines and image paths of processes not seen before. Each one is a
/// call into the process, so they are read without holding the data lock the
/// window needs for every frame.
#[derive(Debug, Default)]
pub(super) struct Lookups {
    pub(super) command_lines: Vec<((u32, i64), String)>,
    pub(super) image_paths: Vec<((u32, i64), String)>,
    pub(super) facts: Vec<((u32, i64), wtm_core::control::ProcessFacts)>,
}

impl Lookups {
    pub(super) fn fetch(data: &Mutex<Data>, procs: &[wtm_core::ProcessInfo]) -> Self {
        let (known_lines, known_paths, known_facts): (
            std::collections::HashSet<_>,
            std::collections::HashSet<_>,
            std::collections::HashSet<_>,
        ) = {
            let d = data.lock().unwrap_or_else(PoisonError::into_inner);
            (
                d.command_lines.keys().copied().collect(),
                d.image_paths.keys().copied().collect(),
                d.facts.keys().copied().collect(),
            )
        };
        let mut lookups = Self::default();
        for p in procs {
            let key = (p.pid, p.create_time);
            let target = || ProcessRef::from(p);
            if !known_lines.contains(&key) {
                let line = control::command_line(&target()).unwrap_or_default();
                lookups.command_lines.push((key, line));
            }
            if !known_paths.contains(&key) {
                let path = control::image_path(&target()).unwrap_or_default();
                lookups.image_paths.push((key, path));
            }
            if !known_facts.contains(&key) {
                let facts = control::facts(&target()).unwrap_or_default();
                lookups.facts.push((key, facts));
            }
        }
        lookups
    }

    /// Stores the results; `publish` then finds every live process known.
    pub(super) fn apply(self, data: &mut Data) {
        data.command_lines.extend(self.command_lines);
        data.image_paths.extend(self.image_paths);
        data.facts.extend(self.facts);
    }
}

/// Drops the facts of processes that are gone; new ones come from [`Lookups`].
pub(super) fn forget_exited(cache: &mut FactsMap, procs: &[wtm_core::ProcessInfo]) {
    let live: std::collections::HashSet<(u32, i64)> =
        procs.iter().map(|p| (p.pid, p.create_time)).collect();
    cache.retain(|k, _| live.contains(k));
}

/// Reads the image path of every new process once.
pub(super) fn update_image_paths(cache: &mut CommandLines, procs: &[wtm_core::ProcessInfo]) {
    let live: std::collections::HashSet<(u32, i64)> =
        procs.iter().map(|p| (p.pid, p.create_time)).collect();
    cache.retain(|k, _| live.contains(k));
    for p in procs {
        cache
            .entry((p.pid, p.create_time))
            .or_insert_with(|| control::image_path(&ProcessRef::from(p)).unwrap_or_default());
    }
}

/// Reads the GDI and USER objects of every process while the window shows
/// one of those columns; forgets them otherwise. Each process is opened for
/// a moment with query rights only, without holding the data lock.
pub(super) fn refresh_gui_objects(data: &Mutex<Data>) {
    let keys: Vec<(u32, i64)> = {
        let mut d = data.lock().unwrap_or_else(PoisonError::into_inner);
        let wanted = wtm_core::hardware::unix_ms()
            .saturating_sub(d.gui_objects_wanted_ms.load(Ordering::Relaxed))
            < 5_000;
        let snapshot = d.snapshot.as_ref().filter(|_| wanted);
        let Some(snap) = snapshot else {
            d.gui_objects.clear();
            d.process_states.clear();
            return;
        };
        snap.processes
            .iter()
            .filter(|p| p.pid > 4)
            .take(8192)
            .map(|p| (p.pid, p.create_time))
            .collect()
    };
    let found: Vec<_> = keys
        .into_iter()
        .filter_map(|key| {
            let h = wtm_sys::control::ProcessHandle::open(key.0, wtm_sys::control::Access::QUERY)
                .ok()?;
            let state = (h.io_priority().ok(), h.eco_qos().ok());
            Some((key, h.gui_objects(), state))
        })
        .collect();
    let mut d = data.lock().unwrap_or_else(PoisonError::into_inner);
    d.gui_objects = found.iter().map(|(key, gui, _)| (*key, *gui)).collect();
    d.process_states = found
        .into_iter()
        .map(|(key, _, state)| (key, state))
        .collect();
}

/// Extracts the icons of image paths seen for the first time. Runs without
/// holding the data lock: icon extraction touches the disk.
pub(super) fn refresh_icons(data: &Mutex<Data>) {
    let (missing_icons, missing_descriptions): (Vec<_>, Vec<_>) = {
        let mut d = data.lock().unwrap_or_else(PoisonError::into_inner);
        let Data {
            image_paths,
            descriptions,
            versions,
            publishers,
            icons,
            ..
        } = &mut *d;
        let mut paths: Vec<_> = image_paths.values().filter(|p| !p.is_empty()).collect();
        paths.sort();
        paths.dedup();
        descriptions.retain(|path, _| paths.binary_search(&path).is_ok());
        versions.retain(|path, _| paths.binary_search(&path).is_ok());
        publishers.retain(|path, _| paths.binary_search(&path).is_ok());
        let description_budget = 4096usize.saturating_sub(descriptions.len()).min(32);
        let pending_descriptions = paths
            .iter()
            .copied()
            .filter(|p| !descriptions.contains_key(*p))
            .take(description_budget)
            .cloned()
            .collect();
        let pending_icons = paths
            .into_iter()
            .filter(|p| !icons.contains_key(*p))
            .cloned()
            .collect();
        (pending_icons, pending_descriptions)
    };
    if missing_icons.is_empty() && missing_descriptions.is_empty() {
        return;
    }
    let found: Vec<_> = missing_icons
        .into_iter()
        .map(|p| {
            let icon = wtm_core::small_icon(&p).map(Arc::new);
            (p, icon)
        })
        .collect();
    let mut publishers = Vec::with_capacity(missing_descriptions.len());
    let (descriptions, versions): (Vec<_>, Vec<_>) = missing_descriptions
        .into_iter()
        .map(|path: String| {
            let m = wtm_sys::image_metadata::metadata(&path);
            publishers.push((path.clone(), m.company));
            ((path.clone(), m.description), (path, m.version))
        })
        .unzip();
    let mut data = data.lock().unwrap_or_else(PoisonError::into_inner);
    data.icons.extend(found);
    if descriptions.iter().any(|(_, name)| name.is_some())
        || versions.iter().any(|(_, v)| v.is_some())
    {
        data.revision = data.revision.wrapping_add(1);
    }
    data.descriptions.extend(descriptions);
    data.versions.extend(versions);
    data.publishers.extend(publishers);
}

/// Reads the command line of every new process once; a process's command
/// line never changes. Exited processes are forgotten.
pub(super) fn update_command_lines(cache: &mut CommandLines, procs: &[wtm_core::ProcessInfo]) {
    let live: std::collections::HashSet<(u32, i64)> =
        procs.iter().map(|p| (p.pid, p.create_time)).collect();
    cache.retain(|k, _| live.contains(k));
    for p in procs {
        cache
            .entry((p.pid, p.create_time))
            .or_insert_with(|| control::command_line(&ProcessRef::from(p)).unwrap_or_default());
    }
}

pub(super) fn trim<T>(q: &mut VecDeque<T>, max: usize) {
    while q.len() > max {
        q.pop_front();
    }
}

