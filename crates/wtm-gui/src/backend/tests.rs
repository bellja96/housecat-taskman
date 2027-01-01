    use super::*;

    #[test]
    fn gui_objects_are_read_only_while_their_column_is_shown() {
        let mut snap = crate::ui_tests::snapshot();
        // This test process, which can always be opened.
        snap.processes[2].pid = std::process::id();
        let me = (snap.processes[2].pid, snap.processes[2].create_time);
        let data = Mutex::new(Data {
            snapshot: Some(std::sync::Arc::new(snap)),
            ..Data::default()
        });
        // Not asked for: nothing is read.
        refresh_gui_objects(&data);
        assert!(data.lock().unwrap().gui_objects.is_empty());
        // Asked for: every process that can be opened.
        data.lock()
            .unwrap()
            .gui_objects_wanted_ms
            .store(wtm_core::hardware::unix_ms(), Ordering::Relaxed);
        refresh_gui_objects(&data);
        assert!(data.lock().unwrap().gui_objects.contains_key(&me));
        let state = data.lock().unwrap().process_states.get(&me).copied();
        assert!(matches!(state, Some((Some(_), Some(_)))), "{state:?}");
        // No longer shown: forgotten.
        data.lock()
            .unwrap()
            .gui_objects_wanted_ms
            .store(0, Ordering::Relaxed);
        refresh_gui_objects(&data);
        assert!(data.lock().unwrap().gui_objects.is_empty());
        assert!(data.lock().unwrap().process_states.is_empty());
    }
    use std::os::windows::process::CommandExt;
    use std::process::{Child, Command as Proc, Stdio};

    use wtm_core::control::Limits;
    use wtm_ipc::{PROTOCOL_VERSION, read_frame, write_frame};

    struct Guard(Child);
    impl Drop for Guard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    fn spawn() -> Guard {
        let g = Guard(
            Proc::new("cmd.exe")
                .raw_arg("/d /c ping -n 60 127.0.0.1")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        );
        std::thread::sleep(Duration::from_millis(200));
        g
    }

    #[test]
    fn closing_the_window_ends_its_worker() {
        let (tx, rx) = mpsc::channel::<UiCommand>();
        let ended = Arc::new(AtomicBool::new(false));
        let flag = ended.clone();
        let worker = std::thread::spawn(move || {
            // Like `Worker::run`: serve until the window hangs up.
            while rx.recv().is_ok() {}
            std::thread::sleep(Duration::from_millis(50));
            flag.store(true, Ordering::SeqCst);
        });
        let backend = Backend {
            data: Arc::new(Mutex::new(Data::default())),
            tx,
            notifications: Arc::new(AtomicBool::new(true)),
            window: Arc::new(AtomicIsize::new(0)),
            docker: crate::docker_worker::DockerWorker::offline(),
            worker: Some(worker),
        };
        backend.send(UiCommand::RestoreFrequency);
        drop(backend);
        assert!(ended.load(Ordering::SeqCst), "the worker finished first");
    }

    fn worker() -> Worker {
        Worker {
            local_hardware: None,
            startup_impact_at: None,
            firewall_at: None,
            threads: Default::default(),
            data: Arc::new(Mutex::new(Data::default())),
            ctx: egui::Context::default(),
            notifications: Arc::new(AtomicBool::new(false)),
            window: Arc::new(AtomicIsize::new(0)),
            raise: |_| {},
            calm: |_| {},
            last_cpu_observation: None,
            updater: Updater {
                latest: || Err("offline".into()),
                download: |_, _| Err("offline".into()),
                install: |_, _, _| Err("offline".into()),
            },
            client: None,
            pipe: String::new(),
            // Never try the real service pipe from tests.
            next_connect: Instant::now() + Duration::from_secs(3600),
            last_event: 0,
            status_rev: 0,
            security_rev: 0,
            backlog_pending: true,
            // Not called while `notifications` is off.
            notify,
            open: |_| Ok(()),
            launch: |_, _| Ok(()),
            restart: || Ok(()),
            restart_explorer: || Ok(wtm_sys::explorer::Restarted::Closed),
            native_task_manager: || Ok(()),
            foreground: || None,
            sampler: Sampler::new(),
            disk_trace: None,
            limiter: Limiter::new(),
            controls: None,
            sampler_paused: false,
            facts: crate::device_facts::Collector::default(),
        }
    }

    fn target_of(w: &Worker, pid: u32) -> ProcessRef {
        let data = w.data();
        let snap = data.snapshot.as_ref().unwrap();
        ProcessRef::from(snap.processes.iter().find(|p| p.pid == pid).unwrap())
    }

    fn message(w: &Worker) -> (EventLevel, String) {
        w.data().message.take().unwrap()
    }

    #[test]
    fn process_history_follows_running_processes() {
        let mut h = ProcessHistories::new();
        let mut a = crate::ui_tests::proc(10, 0, "a.exe", 5.0);
        let b = crate::ui_tests::proc(11, 0, "b.exe", 1.0);
        for i in 0..PROCESS_HISTORY_LEN + 5 {
            a.cpu_percent = i as f32;
            update_process_history(&mut h, &[a.clone(), b.clone()], i as u64 * 1000);
        }
        let ha = &h[&(10, a.create_time)];
        assert_eq!(ha.cpu.len(), PROCESS_HISTORY_LEN);
        assert_eq!(ha.times.len(), PROCESS_HISTORY_LEN);
        assert_eq!(
            ha.times.back(),
            Some(&((PROCESS_HISTORY_LEN + 4) as u64 * 1000))
        );
        assert_eq!(ha.cpu.back(), Some(&((PROCESS_HISTORY_LEN + 4) as f32)));
        assert_eq!(ha.memory.len(), PROCESS_HISTORY_LEN);
        for series in [
            &ha.disk_read,
            &ha.disk_write,
            &ha.net_rx,
            &ha.net_tx,
            &ha.gpu,
        ] {
            assert_eq!(series.len(), PROCESS_HISTORY_LEN);
        }
        // b exits.
        update_process_history(&mut h, &[a.clone()], 0);
        assert_eq!(h.len(), 1);
    }

    #[test]
    fn a_sample_received_again_adds_no_point_and_keeps_its_age() {
        let mut d = Data::default();
        let measured = wtm_core::hardware::unix_ms() - 30_000;
        let sample = |taken_at_ms, cpu| Snapshot {
            interval: Some(Duration::from_secs(2)),
            taken_at_ms,
            system: wtm_core::SystemStats {
                cpu_percent: cpu,
                ..Default::default()
            },
            ..crate::ui_tests::snapshot()
        };
        publish(&mut d, sample(measured, 10.0));
        publish(&mut d, sample(measured, 10.0));
        assert_eq!(d.history.cpu, [10.0]);
        assert_eq!(d.history.times, [measured]);
        // Received just now, measured half a minute ago: out of date.
        let now = Instant::now();
        assert!(d.sample_received_at.unwrap() <= now);
        assert!(matches!(
            d.sample_freshness(now),
            SampleFreshness::Stale(Some(age)) if age >= Duration::from_secs(29)
        ));

        publish(&mut d, sample(measured + 2000, 20.0));
        assert_eq!(d.history.cpu, [10.0, 20.0]);
        assert_eq!(d.history.times, [measured, measured + 2000]);
    }

    #[test]
    fn measurement_times_map_onto_the_monotonic_clock() {
        let now = Instant::now();
        assert_eq!(measured_at(now, 10_000, 0), now, "unknown");
        assert_eq!(measured_at(now, 10_000, 12_000), now, "clock behind");
        assert_eq!(
            now.duration_since(measured_at(now, 10_000, 7_500)),
            Duration::from_millis(2500)
        );
    }

    #[test]
    fn running_services_are_grouped_by_their_host_process() {
        let service = |name: &str, display: &str, pid| ServiceEntry {
            name: name.into(),
            display_name: display.into(),
            state: wtm_sys::services::ServiceState::Running,
            pid,
            start_type: None,
            binary_path: None,
            account: None,
        };
        let hosted = hosted_services(&[
            service("RpcSs", "Remote Procedure Call", 900),
            service("DcomLaunch", "DCOM Server", 900),
            service("Spooler", "", 1200),
            service("Stopped", "Stopped one", 0),
        ]);
        assert_eq!(hosted[&900], ["DCOM Server", "Remote Procedure Call"]);
        assert_eq!(
            hosted[&1200],
            ["Spooler"],
            "the key name stands in for a missing display name"
        );
        assert!(!hosted.contains_key(&0));
    }

    #[test]
    fn history_is_filled_from_the_services_recent_points() {
        let point = |i: usize| wtm_ipc::SystemPoint {
            at_ms: i as u64 * 2000,
            cpu: i as f32,
            memory: 1.0,
            gpu: 2.0,
            net_rx: 3.0,
            net_tx: 4.0,
            io_read: 5.0,
            io_write: 6.0,
            cores: vec![i as f32; 2],
        };
        let mut h = History::default();
        fill_history(
            &mut h,
            &(0..HISTORY_LEN + 10).map(point).collect::<Vec<_>>(),
        );
        assert_eq!(h.cpu.len(), HISTORY_LEN);
        assert_eq!(h.cpu.front(), Some(&10.0), "the oldest are dropped");
        assert_eq!(h.times.len(), HISTORY_LEN);
        assert_eq!(h.times.front(), Some(&20_000), "times match the points");
        assert_eq!((h.net_tx[0], h.io_write[0]), (4.0, 6.0));
        assert_eq!(h.cores.len(), 2);
        assert_eq!(h.cores[1].len(), CORE_HISTORY_LEN);
        assert_eq!(h.cores[1].back(), Some(&((HISTORY_LEN + 9) as f32)));
        fill_history(&mut h, &[]);
        assert!(h.cpu.is_empty() && h.cores.is_empty());
    }

    fn top_cpu_sample(at_ms: u64, processes: Vec<wtm_core::ProcessInfo>) -> Snapshot {
        Snapshot {
            taken_at_ms: at_ms,
            processes,
            ..crate::ui_tests::snapshot()
        }
    }

    #[test]
    fn each_sample_records_its_busiest_process() {
        use crate::ui_tests::proc;
        let mut d = Data::default();
        let t = Instant::now();
        let busy = vec![
            proc(0, 0, "System Idle Process", 80.0),
            proc(10, 0, "a.exe", 5.0),
            proc(20, 0, "b.exe", 15.0),
        ];
        publish_at(&mut d, top_cpu_sample(1_000, busy), t, 1_000);
        let idle = vec![
            proc(0, 0, "System Idle Process", 99.0),
            proc(10, 0, "a.exe", 0.0),
        ];
        publish_at(&mut d, top_cpu_sample(2_000, idle.clone()), t, 2_000);
        // The same sample again from the service cache adds no point.
        publish_at(&mut d, top_cpu_sample(2_000, idle), t, 2_500);
        let h = &d.history;
        assert_eq!(h.times.len(), 2);
        assert_eq!(
            h.top_cpu_at(0),
            Some(&TopProcess {
                name: "b.exe".into(),
                cpu: 15.0
            })
        );
        assert_eq!(h.top_cpu_at(1), None, "nothing but idle");

        // Points sent by the service carry no processes.
        let point = |at_ms| wtm_ipc::SystemPoint {
            at_ms,
            cpu: 50.0,
            memory: 0.0,
            gpu: 0.0,
            net_rx: 0.0,
            net_tx: 0.0,
            io_read: 0.0,
            io_write: 0.0,
            cores: Vec::new(),
        };
        let mut d = Data::default();
        fill_history(&mut d.history, &[point(1_000), point(2_000)]);
        assert_eq!(d.history.top_cpu.len(), 2);
        assert_eq!(d.history.top_cpu_at(1), None);
        let busy = vec![proc(30, 0, "c.exe", 40.0)];
        publish_at(&mut d, top_cpu_sample(3_000, busy), t, 3_000);
        assert_eq!(
            d.history.top_cpu_at(2).map(|p| p.name.as_str()),
            Some("c.exe")
        );

        // A history reset elsewhere keeps the newest sample aligned.
        d.history.times.clear();
        publish_at(
            &mut d,
            top_cpu_sample(4_000, vec![proc(40, 0, "d.exe", 9.0)]),
            t,
            4_000,
        );
        assert_eq!(d.history.top_cpu.len(), d.history.times.len());
        assert_eq!(
            d.history.top_cpu_at(0).map(|p| p.name.as_str()),
            Some("d.exe")
        );
    }

    #[test]
    fn a_notify_command_shows_its_text_as_a_notification() {
        static SHOWN: AtomicIsize = AtomicIsize::new(0);
        let mut w = worker();
        w.notify = |e| {
            assert_eq!(e.message, "Freed 1.0 GiB of memory from 12 apps");
            assert_eq!(e.level, EventLevel::Info);
            assert!(e.notify && e.pid.is_none());
            SHOWN.fetch_add(1, Ordering::Relaxed);
        };
        w.handle(UiCommand::Notify(
            EventLevel::Info,
            "Freed 1.0 GiB of memory from 12 apps".into(),
        ));
        assert_eq!(SHOWN.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn watched_processes_are_announced_once_when_they_exit() {
        static EXITED: AtomicIsize = AtomicIsize::new(0);
        let mut w = worker();
        w.notify = |e| {
            assert!(e.message.starts_with("b.exe has exited"), "{}", e.message);
            EXITED.fetch_add(1, Ordering::Relaxed);
        };
        let a = crate::ui_tests::proc(10, 0, "a.exe", 5.0);
        let b = crate::ui_tests::proc(11, 0, "b.exe", 1.0);
        let snapshot = |procs: Vec<wtm_core::ProcessInfo>| {
            Some(Arc::new(Snapshot {
                interval: None,
                system: wtm_core::SystemStats::default(),
                processes: procs,
                net_traced: false,
                taken_at_ms: 0,
            }))
        };
        w.data().snapshot = snapshot(vec![a.clone(), b.clone()]);
        w.handle(UiCommand::WatchExit(ProcessRef::from(&a)));
        w.handle(UiCommand::WatchExit(ProcessRef::from(&b)));
        assert!(message(&w).1.contains("notified when b.exe (11) exits"));
        w.check_exits();
        assert_eq!(EXITED.load(Ordering::Relaxed), 0, "both still run");

        w.data().snapshot = snapshot(vec![a.clone()]);
        w.check_exits();
        w.check_exits();
        assert_eq!(EXITED.load(Ordering::Relaxed), 1);
        assert_eq!(w.data().exit_watches.len(), 1, "a.exe is still watched");
        w.handle(UiCommand::WatchExit(ProcessRef::from(&a)));
        assert!(
            w.data().exit_watches.is_empty(),
            "a second request stops watching"
        );
        assert_eq!(message(&w).1, "No longer watching a.exe");
    }

    fn cached_cpu_watch(second_unix_secs: u64, session_change: u64) -> (Duration, bool) {
        let mut w = worker();
        let t = Instant::now();
        let mut snap = crate::ui_tests::snapshot();
        snap.taken_at_ms = 10_000_000;
        snap.system.cpu_percent = 99.0;
        {
            let mut d = w.data();
            d.mode = Mode::Service {
                admin: false,
                verified: true,
            };
            d.service_session = 1;
            d.alert_watch.settings.seconds = 2;
            publish_at(&mut d, snap.clone(), t, 10_000_000);
        }
        w.watch_cpu_at(t);
        let later = t + Duration::from_secs(2);
        {
            let mut d = w.data();
            d.service_session += session_change;
            publish_at(&mut d, snap, later, second_unix_secs * 1000);
        }
        w.watch_cpu_at(later);
        let data = w.data();
        (
            data.sample_measured_at
                .unwrap()
                .saturating_duration_since(t),
            data.alert_watch.active.is_some(),
        )
    }

    fn observe_test_cpu(w: &mut Worker, at: Instant, cpu: f32) {
        let mut snap = crate::ui_tests::snapshot();
        snap.system.cpu_percent = cpu;
        let mut d = w.data();
        d.snapshot = Some(Arc::new(snap));
        d.sample_measured_at = Some(at);
        drop(d);
        w.watch_cpu_at(at);
    }

    fn discontinuous_cpu_watches(t: Instant) -> (bool, bool) {
        let mut gap = worker();
        gap.data().alert_watch.settings.seconds = 2;
        observe_test_cpu(&mut gap, t, 99.0);
        observe_test_cpu(&mut gap, t + Duration::from_secs(5), 99.0);

        let mut switched = worker();
        switched.data().alert_watch.settings.seconds = 2;
        switched.data().mode = Mode::Local;
        observe_test_cpu(&mut switched, t, 99.0);
        {
            let mut d = switched.data();
            d.mode = Mode::Service {
                admin: false,
                verified: true,
            };
            d.service_session = 1;
        }
        observe_test_cpu(&mut switched, t + Duration::from_secs(2), 99.0);
        let gap_fired = gap.data().alert_watch.active.is_some();
        let switched_fired = switched.data().alert_watch.active.is_some();
        (gap_fired, switched_fired)
    }

    #[test]
    fn cpu_sample_continuity_preserves_cached_measurement_during_clock_adjustment() {
        assert_eq!(cached_cpu_watch(10_000, 0), (Duration::ZERO, false));
    }

    #[test]
    fn cpu_sample_continuity_restarts_after_gaps_and_source_changes() {
        assert_eq!(discontinuous_cpu_watches(Instant::now()), (false, false));
    }

    fn publish_test_cpu(w: &mut Worker, snapshot: Snapshot, received: Instant, wall_ms: u64) {
        publish_at(&mut w.data(), snapshot, received, wall_ms);
        w.watch_cpu_at(received);
    }

    fn cpu_failure_replay(t: Instant, replay: bool) -> Worker {
        let mut w = worker();
        let mut snap = crate::ui_tests::snapshot();
        snap.taken_at_ms = 10_000;
        snap.system.cpu_percent = 99.0;
        {
            let mut d = w.data();
            d.mode = Mode::Service {
                admin: false,
                verified: true,
            };
            d.service_session = 1;
            d.alert_watch.settings.seconds = 3;
        }
        publish_test_cpu(&mut w, snap.clone(), t, 10_000);
        w.data().sample_error = Some("injected sampling failure".into());
        w.watch_cpu_at(t + Duration::from_secs(1));
        if replay {
            publish_test_cpu(&mut w, snap.clone(), t + Duration::from_secs(2), 12_000);
        }
        snap.taken_at_ms = 13_000;
        publish_test_cpu(&mut w, snap, t + Duration::from_secs(3), 13_000);
        w
    }

    #[test]
    fn cpu_sample_replay_does_not_resume_the_overload_streak() {
        let w = cpu_failure_replay(Instant::now(), true);
        assert!(w.data().alert_watch.active.is_none());
    }

    #[test]
    fn repeated_cpu_samples_and_monitoring_gaps_do_not_sustain_an_alert() {
        let mut w = worker();
        let t = Instant::now();
        let mut snap = crate::ui_tests::snapshot();
        snap.system.cpu_percent = 99.0;
        {
            let mut d = w.data();
            d.snapshot = Some(Arc::new(snap));
            d.alert_watch.settings.enabled = true;
            d.alert_watch.settings.seconds = 2;
            d.sample_measured_at = Some(t);
        }
        w.watch_cpu_at(t);
        // Mapping a service timestamp onto our clock can move slightly back
        // after a wall-clock correction; it must not panic or add duration.
        w.data().sample_measured_at = Some(t - Duration::from_secs(1));
        w.watch_cpu_at(t + Duration::from_secs(1));
        w.data().sample_measured_at = Some(t);
        w.watch_cpu_at(t + Duration::from_secs(3));
        assert!(
            w.data().alert_watch.active.is_none(),
            "cached sample does not sustain overload"
        );
        w.data().sample_error = Some("injected sampling failure".into());
        w.watch_cpu_at(t + Duration::from_secs(4));
        {
            let mut d = w.data();
            d.sample_error = None;
            d.sample_measured_at = Some(t + Duration::from_secs(5));
        }
        w.watch_cpu_at(t + Duration::from_secs(5));
        assert!(
            w.data().alert_watch.active.is_none(),
            "recovery starts a new observation"
        );
        w.data().sample_measured_at = Some(t + Duration::from_secs(7));
        w.watch_cpu_at(t + Duration::from_secs(7));
        assert!(
            w.data().alert_watch.active.is_some(),
            "control: new sustained samples raise alert"
        );
    }

    #[test]
    fn stale_cpu_samples_do_not_raise_an_overload_alert() {
        let mut w = worker();
        let now = Instant::now();
        let mut snap = crate::ui_tests::snapshot();
        snap.system.cpu_percent = 99.0;
        {
            let mut d = w.data();
            d.snapshot = Some(Arc::new(snap));
            d.sample_measured_at = Some(now - Duration::from_secs(60));
            d.sample_received_at = Some(now);
            d.alert_watch.settings.enabled = true;
            d.alert_watch.settings.seconds = 0;
        }
        w.watch_cpu();
        assert!(
            w.data().alert_watch.active.is_none(),
            "stale CPU is not current overload"
        );
        // Control: the same load from a current measurement does raise it.
        w.data().sample_measured_at = Some(Instant::now());
        w.watch_cpu();
        assert!(w.data().alert_watch.active.is_some());
    }

    #[test]
    fn container_notifications_follow_the_tray_switch() {
        static SHOWN: AtomicIsize = AtomicIsize::new(0);
        fn count(e: &Event) {
            assert_eq!(e.message, "web: CPU use is back below the limit.");
            SHOWN.fetch_add(1, Ordering::SeqCst);
        }
        let notifications = Arc::new(AtomicBool::new(false));
        let toast = container_toast(notifications.clone(), count);
        let notice = crate::container_alerts::Notice {
            at: std::time::SystemTime::now(),
            name: "web".into(),
            kind: crate::container_alerts::Kind::Back(crate::container_alerts::Resource::Cpu),
        };
        toast(&notice);
        assert_eq!(SHOWN.load(Ordering::SeqCst), 0, "silenced from the tray");
        notifications.store(true, Ordering::Relaxed);
        toast(&notice);
        assert_eq!(SHOWN.load(Ordering::SeqCst), 1);
    }

    #[derive(Clone, Copy)]
    enum AlertTestAction {
        Close,
        Snooze,
        Hold,
    }

    fn alert_test_command(started: Instant, action: AlertTestAction) -> UiCommand {
        match action {
            AlertTestAction::Close => {
                UiCommand::CloseAlert(started, crate::alert::QUIET_AFTER_CLOSE)
            }
            AlertTestAction::Snooze => UiCommand::CloseAlert(started, crate::alert::SNOOZE),
            AlertTestAction::Hold => UiCommand::HoldAlert(started),
        }
    }

    fn run_delayed_alert_action(
        t: Instant,
        action: AlertTestAction,
        replace: bool,
    ) -> (bool, bool) {
        let mut w = worker();
        let (send, receive) = mpsc::channel();
        {
            let mut d = w.data();
            let watch = &mut d.alert_watch;
            watch.settings.enabled = true;
            watch.settings.seconds = 0;
            assert!(watch.update(t, 99.0));
            send.send(alert_test_command(watch.active.unwrap().started, action))
                .unwrap();
            if replace {
                let normal = t + Duration::from_secs(1);
                watch.update(normal, 40.0);
                let auto_close = normal + crate::alert::AUTO_CLOSE;
                watch.update(auto_close, 40.0);
                assert!(watch.active.is_none());
                assert!(watch.update(auto_close + crate::alert::QUIET_AFTER_CLOSE, 99.0));
            }
        }
        w.handle(receive.try_recv().unwrap());
        let d = w.data();
        (d.alert_watch.active.is_none(), d.alert_watch.held)
    }

    #[test]
    fn cpu_alert_commands_do_not_mutate_a_replacement_alert() {
        use AlertTestAction::{Close, Hold, Snooze};
        let t = Instant::now();
        for action in [Close, Snooze, Hold] {
            assert_eq!(run_delayed_alert_action(t, action, true), (false, false));
        }
    }

    #[test]
    fn an_overload_raises_the_window_and_closing_calms_it() {
        static RAISED: AtomicIsize = AtomicIsize::new(0);
        static CALMED: AtomicIsize = AtomicIsize::new(0);
        let mut w = worker();
        w.window.store(42, Ordering::Relaxed);
        w.raise = |h| RAISED.store(h, Ordering::Relaxed);
        w.calm = |h| CALMED.store(h, Ordering::Relaxed);
        w.data().alert_watch.settings.enabled = true;
        w.data().alert_watch.settings.seconds = 0;

        // No snapshot yet, then a first one without an interval: nothing.
        w.watch_cpu();
        let mut snap = crate::ui_tests::snapshot();
        snap.interval = None;
        snap.system.cpu_percent = 99.0;
        w.data().snapshot = Some(Arc::new(snap.clone()));
        w.watch_cpu();
        assert_eq!(RAISED.load(Ordering::Relaxed), 0);

        snap.interval = Some(Duration::from_secs(1));
        w.data().snapshot = Some(Arc::new(snap));
        w.data().sample_received_at = Some(Instant::now());
        w.watch_cpu();
        assert_eq!(RAISED.load(Ordering::Relaxed), 42);
        assert_eq!(w.data().alert_watch.active.map(|a| a.cpu), Some(99.0));

        let started = w.data().alert_watch.active.unwrap().started;
        w.handle(UiCommand::CloseAlert(started, Duration::from_secs(60)));
        assert!(w.data().alert_watch.active.is_none());
        assert_eq!(CALMED.load(Ordering::Relaxed), 42);
        // Quiet now, even though the load is still high.
        RAISED.store(0, Ordering::Relaxed);
        w.watch_cpu();
        assert_eq!(RAISED.load(Ordering::Relaxed), 0);

        // The real helpers: our own priority goes up and back; no window.
        raise_window(0);
        calm_window(0);
    }

    fn release(major: u32) -> wtm_core::update::Release {
        wtm_core::update::Release {
            version: (major, 0, 0),
            tag: format!("v{major}.0.0"),
            page: "https://example.invalid/r".into(),
            msi: Some((
                "https://example.invalid/a.msi".into(),
                "https://example.invalid/a.sha256".into(),
            )),
        }
    }

    /// Waits until the update state leaves `Checking` / `Installing`.
    fn settled(w: &Worker) -> UpdateState {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let s = w.data().update.clone();
            if !matches!(s, UpdateState::Checking | UpdateState::Installing(_)) {
                return s;
            }
            assert!(Instant::now() < deadline, "update never settled");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn a_check_never_disturbs_an_install_under_way() {
        let mut w = worker();
        w.updater.latest = || panic!("no check while installing");
        w.updater.download = |_, _| panic!("no second install");
        set_update(&w.data, UpdateState::Installing(release(99)));
        w.handle(UiCommand::CheckUpdate);
        w.handle(UiCommand::InstallUpdate(release(98)));
        assert_eq!(w.data().update, UpdateState::Installing(release(99)));

        // A check that was already running when the install began.
        finish_check(&w.data, UpdateState::Available(release(99)));
        assert_eq!(w.data().update, UpdateState::Installing(release(99)));
        set_update(&w.data, UpdateState::Checking);
        finish_check(&w.data, UpdateState::UpToDate);
        assert_eq!(w.data().update, UpdateState::UpToDate);
    }

    #[test]
    fn what_became_of_an_update_is_told_in_the_status_bar_and_in_events() {
        use wtm_core::update::Outcome;
        let _language = crate::i18n::scope(crate::i18n::Language::Turkish);
        for (outcome, level, english) in [
            (
                Outcome::Installed,
                EventLevel::Info,
                "The update to 0.36.0 was installed.",
            ),
            (
                Outcome::RestartNeeded,
                EventLevel::Info,
                "The update to 0.36.0 was installed; restart Windows to finish it.",
            ),
            (
                Outcome::Cancelled,
                EventLevel::Warn,
                "The update to 0.36.0 was canceled.",
            ),
            (
                Outcome::ChecksumChanged,
                EventLevel::Error,
                "The update to 0.36.0 was stopped: the installer changed after it was checked. \
                 Nothing was installed.",
            ),
            (
                Outcome::WrongPublisher,
                EventLevel::Error,
                "The update to 0.36.0 was stopped: the installer is not signed by this \
                 TaskCat's publisher. Nothing was installed; download it from the release page \
                 instead.",
            ),
            (
                Outcome::InstallerFailed(1603),
                EventLevel::Error,
                "The installer of 0.36.0 failed with code 1603.",
            ),
            (
                Outcome::NotStarted(2),
                EventLevel::Error,
                "The update to 0.36.0 could not start (Windows error 2).",
            ),
        ] {
            let mut d = Data::default();
            tell_update(&mut d, (0, 36, 0), outcome);
            assert_eq!(d.message, Some((level, english.to_owned())), "{outcome:?}");
            let event = d.events.back().unwrap();
            assert_eq!(
                (event.id, event.level, event.message.as_str()),
                (0, level, english)
            );
            // Kept in English, shown in the window's language.
            let shown = crate::i18n::message(english);
            assert_ne!(shown, english, "{english}");
            assert!(shown.contains("0.36.0"), "{shown}");
        }
    }

    #[test]
    fn checks_for_and_installs_updates_in_the_background() {
        let mut w = worker();
        w.updater.latest = || Ok(release(99));
        w.handle(UiCommand::CheckUpdate);
        assert_eq!(settled(&w), UpdateState::Available(release(99)));
        w.updater.latest = || Ok(release(0));
        w.handle(UiCommand::CheckUpdate);
        assert_eq!(settled(&w), UpdateState::UpToDate);
        w.updater.latest = || Err("offline".into());
        w.handle(UiCommand::CheckUpdate);
        assert_eq!(settled(&w), UpdateState::Failed("offline".into()));
        // A release already found stays offered when a later check fails:
        // the twice-daily recheck must not hide it for being offline.
        w.updater.latest = || Ok(release(99));
        w.handle(UiCommand::CheckUpdate);
        assert_eq!(settled(&w), UpdateState::Available(release(99)));
        w.updater.latest = || Err("offline".into());
        w.handle(UiCommand::CheckUpdate);
        assert_eq!(settled(&w), UpdateState::Available(release(99)));

        // A failed download is shown and nothing is installed.
        w.updater.download = |_, _| Err("checksum mismatch".into());
        w.updater.install = |_, _, _| panic!("must not install");
        w.handle(UiCommand::InstallUpdate(release(99)));
        assert_eq!(settled(&w), UpdateState::Failed("checksum mismatch".into()));

        // Success hands over to the installer and exits.
        let ctx = egui::Context::default();
        w.ctx = ctx.clone();
        w.updater.download = |_, dir| {
            Ok(wtm_core::update::Download {
                path: dir.join("a.msi"),
                sha256: [7; 32],
            })
        };
        w.updater.install = |msi, exe, version| {
            assert!(msi.path.ends_with("HousecatTaskMan-update\\a.msi"));
            assert_eq!(version, (99, 0, 0), "the outcome names the release");
            assert_eq!(msi.sha256, [7; 32]);
            assert_eq!(exe, std::env::current_exe().unwrap());
            Ok(())
        };
        w.handle(UiCommand::InstallUpdate(release(99)));
        let deadline = Instant::now() + Duration::from_secs(5);
        while !crate::tray::exit_requested(&ctx) {
            assert!(Instant::now() < deadline, "did not exit for the installer");
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(Updater::default().latest as usize != 0);
    }

    #[test]
    fn another_process_does_not_inherit_old_panel_results() {
        let mut w = worker();
        let target = |pid| ProcessRef {
            pid,
            create_time: 1,
            name: "x.exe".into(),
        };
        let report = || {
            Some(Ok(wtm_core::WaitReport {
                chains: Vec::new(),
                threads: 3,
                analyzed: 0,
                skipped: 0,
                complete: true,
                busy: false,
            }))
        };
        w.data().wait_report = Some((target(1), report()));
        // Read again for the same process (as after a command): kept.
        w.handle(UiCommand::Inspect(target(1)));
        assert!(w.data().wait_report.is_some());
        // Another process: gone, so going back reads it afresh.
        w.handle(UiCommand::Inspect(target(2)));
        assert!(w.data().wait_report.is_none());
    }

    #[test]
    fn firewall_rules_are_read_again_after_a_minute() {
        let mut w = worker();
        let marker = || Some(Ok(vec!["marker.exe".to_owned()]));
        // Read a moment ago: kept.
        w.firewall_at = Some(Instant::now());
        w.data().firewall = marker();
        w.handle(UiCommand::Load(Panel::Network));
        assert_eq!(w.data().firewall, marker());
        // A minute later, rules made elsewhere (or a failed read) are read
        // again.
        w.firewall_at = Instant::now().checked_sub(FIREWALL_REREAD);
        w.handle(UiCommand::Load(Panel::Network));
        assert_ne!(w.data().firewall, marker());
    }

    fn background_message(w: &Worker) -> (EventLevel, String) {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(m) = w.data().message.take() {
                return m;
            }
            assert!(Instant::now() < deadline, "no message from the job");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn test_discord(w: &mut Worker) {
        let session = w.data().service_session;
        w.handle(UiCommand::TestDiscord { session });
    }

    #[test]
    fn explorer_restarts_and_the_real_task_manager_report_their_outcome() {
        use wtm_sys::explorer::Restarted;
        let mut w = worker();
        w.handle(UiCommand::RestartExplorer);
        assert_eq!(
            background_message(&w),
            (EventLevel::Info, "Windows Explorer restarted".into())
        );
        w.restart_explorer = || Ok(Restarted::RestoredByWindows);
        w.handle(UiCommand::RestartExplorer);
        assert_eq!(
            background_message(&w),
            (
                EventLevel::Info,
                "Windows brought the desktop back by itself".into()
            )
        );
        w.restart_explorer = || Err("No Explorer is showing the desktop".into());
        w.handle(UiCommand::RestartExplorer);
        assert_eq!(background_message(&w).0, EventLevel::Error);

        w.native_task_manager = || Err("Cancelled at the administrator prompt".into());
        w.handle(UiCommand::OpenWindowsTaskManager);
        assert_eq!(
            background_message(&w),
            (
                EventLevel::Error,
                "Cannot open Windows Task Manager: Cancelled at the administrator prompt".into()
            )
        );
    }

    #[test]
    fn runs_tasks_and_restarts_elevated_in_the_background() {
        let mut w = worker();
        w.handle(UiCommand::Run {
            line: "notepad a.txt".into(),
            elevated: true,
        });
        assert_eq!(
            background_message(&w),
            (EventLevel::Info, "Started notepad a.txt".into())
        );
        w.launch = |_, _| Err("cancelled at the administrator prompt".into());
        w.handle(UiCommand::Run {
            line: "regedit".into(),
            elevated: true,
        });
        assert_eq!(
            background_message(&w).1,
            "Cannot run regedit: cancelled at the administrator prompt"
        );

        w.restart = || Err("no".into());
        w.handle(UiCommand::RestartElevated);
        assert_eq!(
            background_message(&w).1,
            "Cannot restart as administrator: no"
        );

        // Success closes the window.
        let ctx = egui::Context::default();
        ctx.run_pass(egui::RawInput::default(), |_| {})
            .textures_delta
            .clear();
        w.ctx = ctx.clone();
        w.restart = || Ok(());
        w.handle(UiCommand::RestartElevated);
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let mut output = ctx.run_pass(egui::RawInput::default(), |_| {});
            output.textures_delta.clear();
            let commands = output
                .viewport_output
                .get(&egui::ViewportId::ROOT)
                .map(|v| v.commands.clone())
                .unwrap_or_default();
            if commands.contains(&egui::ViewportCommand::Close) {
                break;
            }
            assert!(Instant::now() < deadline, "window not closed");
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(w.data().message.is_none());
    }

    #[test]
    fn local_mode_samples_loads_and_runs_commands() {
        let mut w = worker();
        w.tick();
        w.tick();
        {
            let d = w.data();
            assert_eq!(d.mode, Mode::Local);
            assert!(d.snapshot.is_some());
            assert_eq!(d.history.cpu.len(), 1, "first sample has no interval");
        }
        for panel in [
            Panel::Services,
            Panel::Users,
            Panel::Network,
            Panel::Startup,
            Panel::History,
        ] {
            w.handle(UiCommand::Load(panel));
        }
        {
            let d = w.data();
            assert!(matches!(d.services, Some(Ok(_))));
            assert!(matches!(d.sessions, Some(Ok(_))));
            assert!(matches!(d.connections, Some(Ok(_))));
            assert!(d.startup.is_some());
        }
        w.handle(UiCommand::LoadHistory { hours: 1 });
        let no_history = format!("{NO_SERVICE}, which is not running.");
        let no_config = format!("{NO_CONFIG}, which is not running.");
        assert!(matches!(&w.data().app_history, Some(Err(e)) if *e == no_history));
        w.handle(UiCommand::SaveConfig {
            toml: String::new(),
            base: None,
        });
        assert!(message(&w).1.ends_with(&no_config));
        test_discord(&mut w);
        assert!(message(&w).1.contains(NO_DISCORD));
        w.handle(UiCommand::Load(Panel::Discord));
        assert!(matches!(&w.data().discord, Some(Err(e)) if e.starts_with(NO_DISCORD)));
        assert!(matches!(&w.data().config, Some(Err(e)) if *e == no_config));
        // Another version of the service is named as the reason.
        w.data().service_error = Some("service speaks protocol 6, client 7".into());
        w.handle(UiCommand::Load(Panel::Config));
        let text = match &w.data().config {
            Some(Err(e)) => e.clone(),
            other => panic!("{other:?}"),
        };
        assert!(
            text.starts_with(&format!(
                "{NO_CONFIG}, but the installed service is a different version (service speaks \
                 protocol 6, client 7). Update it with the installer of version"
            )),
            "{text}"
        );
        w.data().service_error = None;
        w.handle(UiCommand::LoadSeries {
            app: "x".into(),
            hours: 1,
        });
        // Said, not dropped: a dropped reply left the chart loading forever.
        assert!(matches!(&w.data().series, Some((_, 1, Err(e))) if e.starts_with(NO_SERVICE)));
        w.handle(UiCommand::LoadDeviceHistory {
            device: "disk:0".into(),
            hours: 24,
        });
        assert!(matches!(
            &w.data().device_history,
            Some(crate::device_history::Loaded { device, hours: 24, result: Err(e), .. })
                if device == "disk:0" && e.starts_with(NO_SERVICE)
        ));

        let child = spawn();
        w.tick();
        let t = target_of(&w, child.0.id());
        // Shown in the side panel, so its details follow every command.
        w.handle(UiCommand::Inspect(t.clone()));
        for command in [
            Command::Suspend,
            Command::Resume,
            Command::Priority(wtm_core::control::PriorityClass::BelowNormal),
            Command::Affinity(1),
            Command::AffinityTier(wtm_core::cpu::CoreSelection::All),
            Command::EcoQos(wtm_core::control::EcoQos::On),
            Command::Limit(Limits {
                cpu_percent: Some(50.0),
                memory_bytes: Some(1 << 30),
            }),
            Command::Unlimit,
            Command::TrimMemory,
        ] {
            w.handle(UiCommand::Control {
                target: t.clone(),
                command,
            });
            let (level, text) = message(&w);
            assert_eq!(level, EventLevel::Info, "{command:?}: {text}");
        }
        assert!(matches!(&w.data().details, Some((r, Ok(_))) if *r == t));
        w.handle(UiCommand::Control {
            target: t.clone(),
            command: Command::KillTree,
        });
        assert_eq!(message(&w).0, EventLevel::Info);
        assert!(
            w.data()
                .events
                .iter()
                .any(|e| e.message.starts_with("Local: End process tree"))
        );

        // A protected process is refused with a warning.
        let system = ProcessRef {
            pid: 4,
            create_time: 0,
            name: "System".into(),
        };
        w.handle(UiCommand::Control {
            target: system,
            command: Command::Kill,
        });
        assert_eq!(message(&w).0, EventLevel::Warn);

        // Service operations without rights or on unknown services warn.
        for op in [
            ServiceOp::Start,
            ServiceOp::Stop,
            ServiceOp::StartType(StartType::Manual),
        ] {
            w.handle(UiCommand::Service {
                name: "NoSuchServiceForTaskCatTests".into(),
                op,
            });
            assert_eq!(message(&w).0, EventLevel::Warn, "{op:?}");
        }
    }

    /// Answers every request with `respond` on `connections` connections
    /// (slow requests use one of their own), each until its client
    /// disconnects.
    fn serve(
        pipe: &str,
        connections: usize,
        respond: impl FnMut(Request) -> Response + Send + 'static,
    ) -> std::thread::JoinHandle<()> {
        let mut listener = wtm_sys::pipe::PipeListener::bind(pipe, wtm_ipc::PIPE_SDDL).unwrap();
        let respond = Arc::new(Mutex::new(respond));
        std::thread::spawn(move || {
            let served: Vec<_> = (0..connections)
                .map(|_| {
                    let mut conn = listener.accept().unwrap();
                    let respond = respond.clone();
                    std::thread::spawn(move || {
                        while let Ok(request) = read_frame::<Request>(&mut conn) {
                            let response = respond.lock().unwrap()(request);
                            let _ = write_frame(&mut conn, &response);
                        }
                    })
                })
                .collect();
            for s in served {
                s.join().unwrap();
            }
        })
    }

    fn hello() -> Response {
        Response::Hello {
            version: PROTOCOL_VERSION,
            admin: true,
        }
    }

    /// Connects to a server that hangs up right after the handshake.
    fn hang_up_after_hello(pipe: &str, admin: bool) -> Client {
        let mut listener = wtm_sys::pipe::PipeListener::bind(pipe, wtm_ipc::PIPE_SDDL).unwrap();
        let server = std::thread::spawn(move || {
            let mut conn = listener.accept().unwrap();
            let _ = read_frame::<Request>(&mut conn);
            let _ = write_frame(
                &mut conn,
                &Response::Hello {
                    version: PROTOCOL_VERSION,
                    admin,
                },
            );
        });
        let client = Client::connect_to(pipe).unwrap();
        server.join().unwrap();
        client
    }

    fn test_pipe(name: &str) -> String {
        format!(r"\\.\pipe\wtm-gui-test-{name}-{}", std::process::id())
    }

    /// Answers like the service would, until the client disconnects.
    fn fake_server(
        pipe: String,
        connections: usize,
        snapshot: Snapshot,
    ) -> std::thread::JoinHandle<()> {
        let target = ProcessRef {
            pid: 1,
            create_time: 1,
            name: "x.exe".into(),
        };
        serve(&pipe, connections, move |request| match request {
            Request::Hello { .. } => hello(),
            Request::Snapshot => Response::Snapshot(snapshot.clone()),
            Request::Status => Response::Status(Status::default()),
            Request::Events { .. } => Response::Events(vec![Event {
                id: 7,
                unix_ms: 0,
                level: EventLevel::Info,
                pid: None,
                name: None,
                message: "from service".into(),
                notify: true,
            }]),
            Request::Inspect(_) => Response::Error("denied".into()),
            Request::Control { .. } => Response::Control(vec![Outcome {
                target: target.clone(),
                result: Ok(()),
            }]),
            Request::History { .. } => Response::History {
                stats: Vec::new(),
                findings: Vec::new(),
            },
            Request::AppSeries { .. } => Response::Series(Vec::new()),
            Request::GetConfig => Response::Config {
                toml: "dry_run = true\n".into(),
                path: r"C:\cfg.toml".into(),
            },
            Request::SetConfig { .. } => Response::Done,
            Request::Recent => Response::Recent(
                (0..400)
                    .map(|i| wtm_ipc::SystemPoint {
                        at_ms: 1 + i * 1000,
                        cpu: i as f32 / 4.0,
                        memory: 50.0,
                        gpu: 1.0,
                        net_rx: 10.0,
                        net_tx: 20.0,
                        io_read: 30.0,
                        io_write: 40.0,
                        cores: vec![i as f32 / 4.0; 4],
                    })
                    .collect(),
            ),
            Request::GetDiscord => Response::Discord(wtm_policy::DiscordConfig::default()),
            Request::SetDiscord(_) => Response::Done,
            Request::TestDiscord => Response::Text("sent".into()),
            Request::Hardware => Response::Hardware(wtm_core::hardware::HardwareReport::default()),
            Request::SetCooling { .. } => Response::Done,
            Request::CloseConnection { .. } => Response::Done,
            Request::Incidents { .. } => Response::Incidents(Default::default()),
            Request::StartupImpact => Response::StartupImpact(Vec::new()),
            Request::DeviceHistory { .. } => Response::DeviceHistory(None),
            Request::Firewall { .. } => Response::Done,
            Request::FirewallBlocked => Response::Blocked(Vec::new()),
            Request::DiskActivity => Response::DiskActivity {
                files: Vec::new(),
                seconds: 1.0,
            },
            Request::Foreground { .. } => Response::Done,
            Request::StatusIfChanged { .. } => Response::StatusChanged {
                revision: 1,
                status: Box::new(Status::default()),
            },
            Request::SecurityIfChanged { .. } => Response::SecurityChanged {
                revision: 1,
                report: Box::new(wtm_ipc::ServiceSecurityReport::default()),
            },
            Request::SecurityControl(_) => Response::Text("ok".into()),
            Request::StartSignatureUpdate { .. } | Request::PollSignatureUpdate => {
                Response::SignatureUpdateState {
                    busy: false,
                    progress: None,
                    status: None,
                }
            }
            Request::SetFocusConfig(_) => Response::Done,
        })
    }

    #[test]
    fn a_limit_set_without_the_service_is_lifted_here_once_it_runs() {
        let child = spawn();
        let mut w = worker();
        w.tick();
        let t = target_of(&w, child.0.id());
        let limit = Limits {
            cpu_percent: Some(50.0),
            memory_bytes: Some(1 << 30),
        };
        w.handle(UiCommand::Control {
            target: t.clone(),
            command: Command::Limit(limit),
        });
        assert_eq!(message(&w).0, EventLevel::Info);
        assert!(w.limiter.is_limited(&t));
        // The service is now connected (any request would be refused).
        w.client = Some(hang_up_after_hello(&test_pipe("limit-lift"), true));
        w.handle(UiCommand::Control {
            target: t.clone(),
            command: Command::Unlimit,
        });
        assert_eq!(message(&w).0, EventLevel::Info, "lifted here, not sent");
        assert!(!w.limiter.is_limited(&t));
    }

    #[test]
    fn local_sampling_after_the_service_starts_afresh() {
        let mut w = worker();
        w.tick();
        w.tick();
        let interval = |w: &Worker| w.data().snapshot.as_ref().unwrap().interval;
        assert!(interval(&w).is_some());
        // The service measured for a while; then the connection was lost.
        w.sampler_paused = true;
        w.tick();
        assert!(
            interval(&w).is_none(),
            "no rates averaged over the service's time"
        );
        w.tick();
        assert!(interval(&w).is_some());
    }

    #[test]
    fn a_burst_of_controls_goes_through_one_connection_and_reports_failures() {
        let pipe = test_pipe("burst");
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = seen.clone();
        // The main connection and the one for control requests: more would
        // be refused by a real service once 16 are open.
        let server = serve(&pipe, 2, move |request| match request {
            Request::Hello { .. } => hello(),
            Request::Control { target, .. } => {
                log.lock().unwrap().push(target.pid);
                let result = if target.pid == 13 {
                    Err("access denied".into())
                } else {
                    Ok(())
                };
                Response::Control(vec![Outcome { target, result }])
            }
            Request::Inspect(_) => Response::Error("denied".into()),
            other => panic!("{other:?}"),
        });
        let mut w = worker();
        w.pipe = pipe.clone();
        w.client = Some(Client::connect_to(&pipe).unwrap());
        // Something else is selected: its panel is left alone.
        let selected = ProcessRef {
            pid: 999,
            create_time: 1,
            name: "selected.exe".into(),
        };
        w.data().details = Some((selected.clone(), Err("kept".into())));
        for pid in 1..=40 {
            w.handle(UiCommand::Control {
                target: ProcessRef {
                    pid,
                    create_time: 1,
                    name: format!("node{pid}.exe"),
                },
                command: Command::Kill,
            });
        }
        let deadline = Instant::now() + Duration::from_secs(10);
        while seen.lock().unwrap().len() < 40 {
            assert!(Instant::now() < deadline, "{:?}", seen.lock().unwrap());
            std::thread::sleep(Duration::from_millis(10));
        }
        let (level, text) = background_message(&w);
        assert_eq!(level, EventLevel::Warn, "the failure is not hidden: {text}");
        assert!(text.contains("node13.exe"), "{text}");
        assert_eq!(*seen.lock().unwrap(), (1..=40).collect::<Vec<_>>());
        assert!(matches!(&w.data().details, Some((r, Err(e))) if *r == selected && e == "kept"));
        drop(w);
        server.join().unwrap();
    }

    #[test]
    fn service_mode_fetches_controls_and_falls_back_when_lost() {
        let pipe = test_pipe("service");
        let snapshot = Sampler::new().sample().unwrap();
        // The main connection, then one each for Control and TestDiscord.
        let server = fake_server(pipe.clone(), 3, snapshot);

        let mut w = worker();
        w.pipe = pipe.clone();
        w.client = Some(Client::connect_to(&pipe).unwrap());
        w.foreground = || Some((1, false));
        w.tick();
        {
            let d = w.data();
            assert_eq!(
                d.mode,
                Mode::Service {
                    admin: true,
                    verified: false
                }
            );
            assert!(d.status.is_some());
            assert_eq!(d.events.len(), 1);
            // The graphs start with the service's last minutes.
            assert_eq!(d.history.cpu.len(), HISTORY_LEN);
            assert_eq!(d.history.cpu.back(), Some(&(399.0 / 4.0)));
            assert_eq!(d.history.io_write.front(), Some(&40.0));
            assert_eq!(d.history.cores.len(), 4);
            assert_eq!(d.history.cores[0].len(), CORE_HISTORY_LEN);
        }
        assert_eq!(w.last_event, 7);

        let t = ProcessRef {
            pid: 1,
            create_time: 1,
            name: "x.exe".into(),
        };
        // The side panel shows it.
        w.data().details = Some((t.clone(), Err("loading".into())));
        w.handle(UiCommand::Control {
            target: t.clone(),
            command: Command::Suspend,
        });
        assert_eq!(background_message(&w).0, EventLevel::Info);
        // Inspect after the command went through the service and was refused.
        assert!(matches!(&w.data().details, Some((_, Err(e))) if e == "denied"));
        w.handle(UiCommand::LoadHistory { hours: 24 });
        assert!(matches!(w.data().app_history, Some(Ok(_))));
        w.handle(UiCommand::SaveConfig {
            toml: "dry_run = true\n".into(),
            base: None,
        });
        assert_eq!(message(&w).0, EventLevel::Info);
        assert!(
            matches!(&w.data().config, Some(Ok((path, toml))) if path == r"C:\cfg.toml" && toml.starts_with("dry_run"))
        );
        // An edit made from an older text (a second removal sent before the
        // first one's reload) would undo the first: it is refused.
        w.data().message = None;
        w.handle(UiCommand::save_config(
            "dry_run = false\n",
            "dry_run = false\n[[kill]]\nname = \"a.exe\"\n".into(),
        ));
        let (level, text) = message(&w);
        assert_eq!(level, EventLevel::Error);
        assert!(text.contains("changed since this page read it"), "{text}");
        // Made from what the service has: saved.
        w.handle(UiCommand::save_config(
            "dry_run = true\n",
            "dry_run = false\n".into(),
        ));
        assert_eq!(message(&w).0, EventLevel::Info);
        w.handle(UiCommand::LoadSeries {
            app: "x.exe".into(),
            hours: 24,
        });
        assert!(matches!(&w.data().series, Some((_, 24, Ok(_)))));
        let session = w.data().service_session;
        w.handle(UiCommand::SaveDiscord {
            config: wtm_policy::DiscordConfig::default(),
            session,
        });
        assert_eq!(message(&w).0, EventLevel::Info);
        assert!(matches!(w.data().discord, Some(Ok(_))));
        test_discord(&mut w);
        assert_eq!(
            background_message(&w),
            (EventLevel::Info, "sent".to_owned())
        );

        drop(w.client.take());
        server.join().unwrap();

        // A server that hangs up right after the handshake (as a restarting
        // service does): the next tick falls back to local sampling and
        // says that it reconnects.
        w.client = Some(hang_up_after_hello(&pipe, false));
        w.tick();
        assert_eq!(w.data().mode, Mode::Local);
        assert!(w.client.is_none());
        assert_eq!(message(&w), (EventLevel::Warn, RECONNECTING.to_owned()));
    }

    #[test]
    fn reconnect_scopes_cached_settings_and_saves_to_the_current_service() {
        let pipe = test_pipe("settings-disconnected");
        let server = serve(&pipe, 1, |request| match request {
            Request::Hello { .. } => hello(),
            Request::Snapshot => Response::Error("waiting for fixture sample".into()),
            Request::Status => Response::Status(Status::default()),
            Request::Events { .. } => Response::Events(Vec::new()),
            Request::Recent => Response::Recent(Vec::new()),
            Request::GetConfig => Response::Config {
                toml: "[[kill]]\nname = \"fixture.exe\"\n".into(),
                path: "fixture.toml".into(),
            },
            Request::GetDiscord => Response::Discord(wtm_policy::DiscordConfig::default()),
            other => panic!("unexpected fixture request: {other:?}"),
        });
        let mut w = worker();
        w.pipe = pipe.clone();
        w.next_connect = Instant::now();
        w.tick();
        w.handle(UiCommand::Load(Panel::Config));
        w.handle(UiCommand::Load(Panel::Discord));
        let old_session = {
            let d = w.data();
            assert!(matches!(d.mode, Mode::Service { .. }));
            assert!(matches!(d.config, Some(Ok(_))));
            assert_eq!(d.kill_list.len(), 1);
            assert!(matches!(d.discord, Some(Ok(_))));
            d.service_session
        };
        drop(w.client.take());
        server.join().unwrap();

        w.client = Some(hang_up_after_hello(&pipe, true));
        w.tick();
        {
            let d = w.data();
            assert_eq!(d.mode, Mode::Local);
            assert!(
                d.config.is_none() && d.kill_list.is_empty() && d.discord.is_none(),
                "old configuration retained={}, kill entries={}, Discord settings retained={}",
                d.config.is_some(),
                d.kill_list.len(),
                d.discord.is_some(),
            );
        }

        let saves = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let received = saves.clone();
        let replacement = serve(&pipe, 1, move |request| match request {
            Request::Hello { .. } => hello(),
            Request::Snapshot => Response::Error("waiting for fixture sample".into()),
            Request::Status => Response::Status(Status::default()),
            Request::Events { .. } => Response::Events(Vec::new()),
            Request::Recent => Response::Recent(Vec::new()),
            Request::GetConfig => Response::Config {
                toml: "dry_run = true\n".into(),
                path: "replacement.toml".into(),
            },
            Request::GetDiscord => Response::Discord(wtm_policy::DiscordConfig::default()),
            Request::SetDiscord(_) => {
                received.fetch_add(1, Ordering::Relaxed);
                Response::Done
            }
            other => panic!("unexpected fixture request: {other:?}"),
        });
        w.next_connect = Instant::now();
        w.tick();
        let current_session = {
            let d = w.data();
            assert!(matches!(d.mode, Mode::Service { .. }));
            assert!(matches!(&d.config, Some(Ok((path, _))) if path == "replacement.toml"));
            assert!(d.kill_list.is_empty());
            assert!(d.discord.is_none());
            assert_ne!(d.service_session, old_session);
            d.service_session
        };
        w.handle(UiCommand::SaveDiscord {
            config: Default::default(),
            session: old_session,
        });
        assert_eq!(saves.load(Ordering::Relaxed), 0);
        assert!(message(&w).1.contains("configuration changed"));
        w.handle(UiCommand::SaveDiscord {
            config: Default::default(),
            session: current_session,
        });
        assert_eq!(saves.load(Ordering::Relaxed), 1);
        assert_eq!(message(&w).0, EventLevel::Info);
        drop(w.client.take());
        replacement.join().unwrap();
    }

    #[test]
    fn disconnect_drops_recorded_history_caches() {
        let pipe = test_pipe("history-disconnected");
        let server = serve(&pipe, 1, |request| match request {
            Request::Hello { .. } => hello(),
            Request::Snapshot => Response::Error("waiting for fixture sample".into()),
            Request::Status => Response::Status(Status::default()),
            Request::Events { .. } => Response::Events(Vec::new()),
            Request::Recent => Response::Recent(Vec::new()),
            Request::History { .. } => Response::History {
                stats: Vec::new(),
                findings: Vec::new(),
            },
            Request::AppSeries { .. } => Response::Series(Vec::new()),
            Request::DeviceHistory { .. } => Response::DeviceHistory(None),
            other => panic!("unexpected fixture request: {other:?}"),
        });
        let mut w = worker();
        w.pipe = pipe.clone();
        w.next_connect = Instant::now();
        w.tick();
        w.handle(UiCommand::LoadHistory { hours: 24 });
        w.handle(UiCommand::LoadSeries {
            app: "fixture.exe".into(),
            hours: 24,
        });
        w.handle(UiCommand::LoadDeviceHistory {
            device: "disk:1".into(),
            hours: 24,
        });
        {
            let d = w.data();
            assert!(matches!(d.app_history, Some(Ok(_))));
            assert!(matches!(d.series, Some((_, _, Ok(_)))));
            assert!(matches!(
                d.device_history,
                Some(crate::device_history::Loaded { result: Ok(_), .. })
            ));
        }
        drop(w.client.take());
        server.join().unwrap();
        w.client = Some(hang_up_after_hello(&pipe, true));
        w.tick();
        let d = w.data();
        assert_eq!(d.mode, Mode::Local);
        assert!(
            d.app_history.is_none() && d.series.is_none() && d.device_history.is_none(),
            "old summary retained={}, app series retained={}, device history retained={}",
            d.app_history.is_some(),
            d.series.is_some(),
            d.device_history.is_some(),
        );
    }

    static NOTIFIED: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

    fn count_notification(_: &Event) {
        NOTIFIED.fetch_add(1, Ordering::Relaxed);
    }

    fn x_exe() -> ProcessRef {
        ProcessRef {
            pid: 1,
            create_time: 1,
            name: "x.exe".into(),
        }
    }

    #[test]
    fn an_empty_initial_backlog_does_not_silence_the_first_new_event() {
        static NOTICES: AtomicIsize = AtomicIsize::new(0);
        NOTICES.store(0, Ordering::Relaxed);
        let recent_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let calls = recent_calls.clone();
        let pipe = test_pipe("empty-backlog");
        let mut fetched = 0;
        let server = serve(&pipe, 2, move |request| match request {
            Request::Hello { .. } => hello(),
            Request::Snapshot => Response::Error("no sample yet".into()),
            Request::Status => Response::Status(Status::default()),
            Request::Recent => {
                calls.fetch_add(1, Ordering::Relaxed);
                Response::Recent(Vec::new())
            }
            Request::Events { .. } => {
                fetched += 1;
                let now_ms = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_or(0, |d| d.as_millis() as u64);
                Response::Events(match fetched {
                    1 | 3 => Vec::new(),
                    n => {
                        let mut e = event(n - 1, now_ms.saturating_sub(100) + n);
                        e.notify = n == 2 || n >= 5;
                        vec![e]
                    }
                })
            }
            _ => Response::Done,
        });
        let mut w = worker();
        w.pipe = pipe;
        w.next_connect = Instant::now();
        w.notifications.store(true, Ordering::Relaxed);
        w.notify = |_| {
            NOTICES.fetch_add(1, Ordering::Relaxed);
        };
        w.tick();
        assert_eq!(
            NOTICES.load(Ordering::Relaxed),
            0,
            "control: empty backlog is silent"
        );
        w.tick();
        println!(
            "EXPECTED: 1 notification for first new event; ACTUAL: {}",
            NOTICES.load(Ordering::Relaxed)
        );
        assert_eq!(NOTICES.load(Ordering::Relaxed), 1);
        w.tick();
        w.tick();
        assert_eq!(
            NOTICES.load(Ordering::Relaxed),
            1,
            "empty polls and non-notifying events stay silent"
        );
        assert_eq!(
            recent_calls.load(Ordering::Relaxed),
            1,
            "history backfill happens once per connection"
        );
        assert_eq!(ids(&w.data().events), [1, 3]);
        // Reconnecting starts a new backlog, without replaying its notices.
        w.client = None;
        w.next_connect = Instant::now();
        w.tick();
        assert_eq!(
            NOTICES.load(Ordering::Relaxed),
            1,
            "reconnected backlog stays silent"
        );
        w.tick();
        assert_eq!(
            NOTICES.load(Ordering::Relaxed),
            2,
            "new events after reconnect are announced"
        );
        assert_eq!(recent_calls.load(Ordering::Relaxed), 2);
        assert_eq!(ids(&w.data().events), [4, 5]);
        drop(w);
        server.join().unwrap();
    }

    #[test]
    fn connects_notifies_and_handles_odd_answers() {
        let pipe = test_pipe("odd");
        let mut next_event = 0;
        let server = serve(&pipe, 3, move |request| match request {
            Request::Hello { .. } => hello(),
            // The service has not sampled yet.
            Request::Snapshot => Response::Error("no sample yet".into()),
            Request::Status => Response::Status(Status::default()),
            Request::Events { .. } => {
                next_event += 1;
                Response::Events(vec![Event {
                    id: next_event,
                    unix_ms: 0,
                    level: EventLevel::Warn,
                    pid: Some(1),
                    name: Some("x.exe".into()),
                    message: "limited".into(),
                    notify: true,
                }])
            }
            Request::Inspect(_) => Response::Details(ProcessDetails {
                path: None,
                command_line: None,
                user: None,
                priority: None,
                affinity: None,
                eco_qos: None,
                io_priority: None,
                memory_priority: None,
                critical: None,
                protected: None,
            }),
            Request::Control { .. } => Response::Error("refused".into()),
            Request::History { .. } => Response::Series(Vec::new()),
            Request::AppSeries { .. } => Response::Error("unknown app".into()),
            Request::GetConfig => Response::Done,
            Request::SetConfig { .. } => Response::Error("invalid configuration: x".into()),
            Request::Recent | Request::GetDiscord | Request::SetDiscord(_) => Response::Done,
            Request::TestDiscord => Response::Error("webhook not found".into()),
            Request::Hardware => Response::Hardware(wtm_core::hardware::HardwareReport::default()),
            Request::SetCooling { .. } => Response::Done,
            Request::CloseConnection { .. } => Response::Done,
            Request::Incidents { .. } => Response::Incidents(Default::default()),
            Request::StartupImpact => Response::StartupImpact(Vec::new()),
            Request::DeviceHistory { .. } => Response::DeviceHistory(None),
            Request::Firewall { .. } => Response::Done,
            Request::FirewallBlocked => Response::Blocked(Vec::new()),
            Request::DiskActivity => Response::DiskActivity {
                files: Vec::new(),
                seconds: 1.0,
            },
            Request::Foreground { .. } => Response::Error("not a process of your session".into()),
            Request::StatusIfChanged { .. } => Response::StatusChanged {
                revision: 1,
                status: Box::new(Status::default()),
            },
            Request::SecurityIfChanged { .. } => Response::SecurityChanged {
                revision: 1,
                report: Box::new(wtm_ipc::ServiceSecurityReport::default()),
            },
            Request::SecurityControl(_) => Response::Error("refused".into()),
            Request::StartSignatureUpdate { .. } | Request::PollSignatureUpdate => {
                Response::SignatureUpdateState {
                    busy: false,
                    progress: None,
                    status: None,
                }
            }
            Request::SetFocusConfig(_) => Response::Done,
        });

        let mut w = worker();
        w.pipe = pipe;
        w.next_connect = Instant::now();
        w.notify = count_notification;
        w.foreground = || Some((1, false));
        w.notifications.store(true, Ordering::Relaxed);
        w.tick();
        assert!(w.client.is_some(), "tick connects to the pipe");
        assert!(w.data().snapshot.is_none());
        assert_eq!(
            w.data().sample_freshness(Instant::now()),
            SampleFreshness::Stale(None)
        );
        // The backlog fetched right after connecting is not announced.
        assert_eq!(NOTIFIED.load(Ordering::Relaxed), 0);
        w.tick();
        assert_eq!(NOTIFIED.load(Ordering::Relaxed), 1);
        assert_eq!(w.last_event, 2);

        w.data().details = Some((x_exe(), Err("loading".into())));
        w.handle(UiCommand::Control {
            target: x_exe(),
            command: Command::Resume,
        });
        let (level, text) = background_message(&w);
        assert_eq!(level, EventLevel::Warn);
        assert!(text.ends_with("refused"), "{text}");
        assert!(matches!(&w.data().details, Some((_, Ok(_)))));
        w.handle(UiCommand::LoadHistory { hours: 1 });
        assert!(
            matches!(&w.data().app_history, Some(Err(e)) if e.starts_with("unexpected response"))
        );
        w.handle(UiCommand::LoadSeries {
            app: "x.exe".into(),
            hours: 1,
        });
        assert!(matches!(&w.data().series, Some((_, 1, Err(e))) if e == "unknown app"));
        w.handle(UiCommand::SaveConfig {
            toml: String::new(),
            base: None,
        });
        let (level, text) = message(&w);
        assert_eq!(level, EventLevel::Error);
        assert!(text.ends_with("invalid configuration: x"), "{text}");
        assert!(matches!(&w.data().config, Some(Err(e)) if e.starts_with("unexpected response")));
        test_discord(&mut w);
        assert!(background_message(&w).1.ends_with("webhook not found"));
        w.handle(UiCommand::Load(Panel::Discord));
        assert!(matches!(&w.data().discord, Some(Err(e)) if e.starts_with("unexpected response")));

        drop(w.client.take());
        server.join().unwrap();
    }

    #[test]
    fn requests_on_a_dead_connection_fail_cleanly() {
        let mut w = worker();
        w.pipe = test_pipe("dead");
        w.client = Some(hang_up_after_hello(&w.pipe, true));
        w.handle(UiCommand::LoadHistory { hours: 1 });
        assert!(matches!(w.data().app_history, Some(Err(_))));
        w.handle(UiCommand::SaveConfig {
            toml: String::new(),
            base: None,
        });
        assert_eq!(message(&w).0, EventLevel::Error);
        assert!(matches!(w.data().config, Some(Err(_))));
        // The connection for the request cannot be made either.
        w.data().details = Some((x_exe(), Err("loading".into())));
        w.handle(UiCommand::Control {
            target: x_exe(),
            command: Command::Kill,
        });
        assert_eq!(background_message(&w).0, EventLevel::Warn);
        assert!(matches!(&w.data().details, Some((_, Err(_)))));
    }

    fn event(id: u64, unix_ms: u64) -> Event {
        Event {
            id,
            unix_ms,
            level: EventLevel::Info,
            pid: None,
            name: None,
            message: format!("event {id}"),
            notify: false,
        }
    }

    fn ids(events: &VecDeque<Event>) -> Vec<u64> {
        events.iter().map(|e| e.id).collect()
    }

    #[test]
    fn reconnecting_does_not_repeat_service_events() {
        let mut events = VecDeque::new();
        merge_events(&mut events, vec![event(1, 10), event(2, 20)], true);
        merge_events(&mut events, vec![event(3, 30)], false);
        // A local action between the service's events.
        events.push_back(event(0, 35));
        // Events already shown are not added twice.
        merge_events(&mut events, vec![event(3, 30), event(4, 40)], false);
        assert_eq!(ids(&events), [1, 2, 3, 0, 4]);
        // After reconnecting the backlog replaces the service events and the
        // local one keeps its place in time.
        merge_events(
            &mut events,
            (1..=5).map(|i| event(i, i * 10)).collect(),
            true,
        );
        assert_eq!(ids(&events), [1, 2, 3, 0, 4, 5]);
        // A restarted service may count from 1 again.
        merge_events(&mut events, vec![event(1, 100)], true);
        assert_eq!(ids(&events), [0, 1]);
        // Never more than are kept.
        merge_events(
            &mut events,
            (1..=EVENTS_KEPT as u64 + 10)
                .map(|i| event(i, 100 + i))
                .collect(),
            true,
        );
        assert_eq!(events.len(), EVENTS_KEPT);
        assert_eq!(events.back().map(|e| e.id), Some(EVENTS_KEPT as u64 + 10));
    }

    #[test]
    fn the_service_problem_is_read_from_the_connection_error() {
        use ServiceProblem::*;
        assert_eq!(service_problem(None), NotRunning);
        assert_eq!(
            service_problem(Some(
                "The system cannot find the file specified. (os error 2)"
            )),
            NotRunning
        );
        assert_eq!(
            service_problem(Some("service speaks protocol 12, client 13")),
            Older
        );
        assert_eq!(
            service_problem(Some("service speaks protocol 14, client 13")),
            Newer
        );
        assert_eq!(
            service_problem(Some("unexpected handshake reply: Done")),
            Older
        );
        assert_eq!(
            service_problem(Some("the pipe is not served by the Housecat TaskMan service")),
            Impostor
        );
        let data = Mutex::new(Data {
            service_error: Some("service speaks protocol 14, client 13".into()),
            ..Data::default()
        });
        let text = without_service(&data, NO_CONFIG);
        assert!(text.contains("newer than this window"), "{text}");
        assert!(text.contains("Restart TaskCat"), "{text}");
        data.lock().unwrap().service_error =
            Some("the pipe is not served by the Housecat TaskMan service".into());
        assert!(without_service(&data, NO_CONFIG).contains("another program"));
    }

    #[test]
    fn errors_are_worded_for_the_window() {
        let denied = "access denied to process 42 (try an elevated prompt)";
        assert_eq!(
            gui_error(denied, false),
            "access denied to process 42 (restart TaskCat as administrator)"
        );
        assert_eq!(
            gui_error(denied, true),
            "access denied to process 42 (Windows protects it even from administrators)"
        );
        assert_eq!(
            gui_error("process 42 no longer exists", false),
            "process 42 no longer exists"
        );
        let mut data = Data::default();
        report(
            &mut data,
            Command::Kill,
            vec![failed(&x_exe(), denied.into())],
            true,
        );
        let text = data.message.unwrap().1;
        assert!(
            text.ends_with("(restart TaskCat as administrator)"),
            "{text}"
        );
        assert!(data.events[0].message.ends_with("as administrator)"));

        let broken = io::Error::from_raw_os_error(109);
        assert_eq!(lost_connection(&broken), RECONNECTING);
        let eof = io::Error::from(io::ErrorKind::UnexpectedEof);
        assert_eq!(lost_connection(&eof), RECONNECTING);
        let odd = io::Error::other("unexpected response: Done");
        assert_eq!(
            lost_connection(&odd),
            "Lost connection to service: unexpected response: Done"
        );
    }

    #[test]
    fn slow_requests_do_not_hold_up_the_worker() {
        let pipe = test_pipe("slow");
        let snapshot = Sampler::new().sample().unwrap();
        let (started, entered) = mpsc::channel();
        let (release, resume) = mpsc::channel();
        let wait = Duration::from_secs(10);
        // The Discord reply stays blocked until the command handler returns.
        let server = serve(&pipe, 2, move |request| match request {
            Request::Hello { .. } => hello(),
            Request::Snapshot => Response::Snapshot(snapshot.clone()),
            Request::Status => Response::Status(Status::default()),
            Request::Events { .. } => Response::Events(Vec::new()),
            Request::TestDiscord => {
                started.send(()).unwrap();
                resume.recv_timeout(wait).unwrap();
                Response::Text("sent".into())
            }
            _ => Response::Done,
        });
        let mut w = worker();
        w.pipe = pipe.clone();
        w.next_connect = Instant::now();
        w.tick();
        test_discord(&mut w);
        entered.recv_timeout(wait).unwrap();
        release.send(()).unwrap();
        assert_eq!(background_message(&w).1, "sent");
        drop(w.client.take());
        server.join().unwrap();
    }

    fn discord_test_service_reply(request: Request) -> Response {
        match request {
            Request::Hello { .. } => hello(),
            Request::Snapshot => Response::Error("waiting for fixture sample".into()),
            Request::Status => Response::Status(Status::default()),
            Request::Events { .. } => Response::Events(Vec::new()),
            Request::Recent => Response::Recent(Vec::new()),
            Request::GetConfig => Response::Config {
                toml: "dry_run = true\n".into(),
                path: "fixture.toml".into(),
            },
            other => panic!("unexpected fixture request: {other:?}"),
        }
    }

    #[test]
    fn a_late_discord_reply_preserves_the_connection_message() {
        let wait = Duration::from_secs(10);
        let mut failures = Vec::new();
        for reconnect in [false, true] {
            let pipe = test_pipe(&format!("late-discord-{reconnect}"));
            let (started, entered) = mpsc::channel();
            let (release, resume) = mpsc::channel();
            let server = serve(&pipe, 2, move |request| match request {
                Request::TestDiscord => {
                    started.send(()).unwrap();
                    resume.recv_timeout(wait).unwrap();
                    Response::Text("old test result".into())
                }
                other => discord_test_service_reply(other),
            });
            let mut w = worker();
            w.pipe = pipe;
            w.next_connect = Instant::now();
            w.tick();
            let original = w.data().service_session;
            test_discord(&mut w);
            entered.recv_timeout(wait).unwrap();

            drop(w.client.take());
            let closed = test_pipe(&format!("closed-discord-{reconnect}"));
            w.client = Some(hang_up_after_hello(&closed, true));
            w.tick();
            assert_eq!(w.data().mode, Mode::Local);
            let replacement = reconnect.then(|| {
                w.pipe = test_pipe("replacement-discord");
                let server = serve(&w.pipe, 1, discord_test_service_reply);
                w.next_connect = Instant::now();
                w.tick();
                assert!(matches!(w.data().mode, Mode::Service { .. }));
                assert_ne!(w.data().service_session, original);
                server
            });
            let expected = (EventLevel::Warn, "current connection message".to_owned());
            w.data().message = Some(expected.clone());
            let (repaint, finished) = mpsc::channel();
            w.ctx.set_repaint_observer(move |_| {
                let _ = repaint.send(());
            });
            release.send(()).unwrap();
            finished.recv_timeout(wait).unwrap();
            let actual = message(&w);
            if actual != expected {
                failures.push(format!("reconnect={reconnect}: {actual:?}"));
            }

            drop(w.client.take());
            server.join().unwrap();
            if let Some(server) = replacement {
                server.join().unwrap();
            }
        }
        assert!(
            failures.is_empty(),
            "expected the current connection message, got {failures:?}"
        );
    }

    #[test]
    fn an_old_discord_test_command_is_not_sent_to_a_replacement_service() {
        let mut w = worker();
        w.pipe = test_pipe("queued-discord-old");
        let original = serve(&w.pipe, 1, discord_test_service_reply);
        w.next_connect = Instant::now();
        w.tick();
        let original_session = w.data().service_session;
        let old_click = UiCommand::TestDiscord {
            session: original_session,
        };
        drop(w.client.take());
        original.join().unwrap();

        let closed = test_pipe("queued-discord-closed");
        w.client = Some(hang_up_after_hello(&closed, true));
        w.tick();
        assert_eq!(w.data().mode, Mode::Local);
        w.pipe = test_pipe("queued-discord-new");
        let sends = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen = sends.clone();
        let replacement = serve(&w.pipe, 2, move |request| match request {
            Request::TestDiscord => {
                seen.fetch_add(1, Ordering::Relaxed);
                Response::Text("replacement handled the test".into())
            }
            other => discord_test_service_reply(other),
        });
        w.next_connect = Instant::now();
        w.tick();
        assert!(matches!(w.data().mode, Mode::Service { .. }));
        assert_ne!(w.data().service_session, original_session);
        w.data().message = None;
        w.handle(old_click);
        let denial = background_message(&w);
        let stale_sends = sends.load(Ordering::Relaxed);
        if stale_sends == 0 {
            test_discord(&mut w);
            assert_eq!(
                background_message(&w),
                (EventLevel::Info, "replacement handled the test".into())
            );
            assert_eq!(sends.load(Ordering::Relaxed), 1);
        }
        drop(w.client.take());
        replacement.join().unwrap();
        assert_eq!(
            stale_sends, 0,
            "the old click reached the replacement service: {denial:?}"
        );
        assert_eq!(denial.0, EventLevel::Error);
        assert!(
            denial.1.contains("service connection changed"),
            "{denial:?}"
        );
    }

    #[test]
    fn fetch_rejects_unexpected_answers() {
        for stage in 0..3 {
            let pipe = test_pipe(&format!("fetch{stage}"));
            let server = serve(&pipe, 1, move |request| match (request, stage) {
                (Request::Hello { .. }, _) => hello(),
                (Request::Snapshot, 0) | (Request::Status, 1) | (Request::Events { .. }, 2) => {
                    Response::Series(Vec::new())
                }
                (Request::Snapshot, _) => Response::Error("no sample yet".into()),
                _ => Response::Status(Status::default()),
            });
            let mut w = worker();
            w.client = Some(Client::connect_to(&pipe).unwrap());
            w.tick();
            assert!(w.client.is_none(), "stage {stage}");
            let (_, text) = message(&w);
            assert!(
                text.starts_with("Lost connection to service: unexpected response"),
                "{text}"
            );
            server.join().unwrap();
        }
    }

    #[test]
    fn startup_and_service_messages() {
        let denied = io::Error::from(io::ErrorKind::PermissionDenied);
        let missing = io::Error::from(io::ErrorKind::NotFound);
        assert_eq!(
            startup_message("App", true, Ok(())),
            (EventLevel::Info, "Enabled startup entry App".into())
        );
        assert_eq!(
            startup_message("App", false, Ok(())).1,
            "Disabled startup entry App"
        );
        assert!(
            startup_message("App", false, Err(denied))
                .1
                .contains("access denied")
        );
        assert_eq!(
            startup_message("App", false, Err(missing)).0,
            EventLevel::Warn
        );

        let nt = |status| wtm_core::Error::Nt { call: "x", status };
        assert_eq!(
            service_message(ServiceOp::Stop, "Fax", Ok(())),
            (EventLevel::Info, "Stop: Fax".into())
        );
        let (level, text) = service_message(ServiceOp::Start, "Fax", Err(nt(0xC000_0022)));
        assert_eq!(level, EventLevel::Warn);
        assert!(text.contains("access denied"), "{text}");
        let (_, text) = service_message(ServiceOp::Start, "Fax", Err(nt(0xC000_0001)));
        assert!(text.starts_with("Start Fax failed"), "{text}");
    }

    #[test]
    fn toggling_a_startup_entry_reports_and_reloads() {
        use winreg::RegKey;
        use winreg::enums::{HKEY_CURRENT_USER, KEY_SET_VALUE};
        const APPROVED_RUN: &str =
            r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run";
        // The approval flag is written even without a matching Run value;
        // remove it again whatever happens.
        struct Cleanup(String);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                if let Ok(key) = RegKey::predef(HKEY_CURRENT_USER)
                    .open_subkey_with_flags(APPROVED_RUN, KEY_SET_VALUE)
                {
                    let _ = key.delete_value(&self.0);
                }
            }
        }
        let name = format!("TaskCat-gui-test-{}", std::process::id());
        let _cleanup = Cleanup(name.clone());
        let mut w = worker();
        w.handle(UiCommand::SetStartup {
            entry: StartupEntry {
                name: name.clone(),
                command: "notepad.exe".into(),
                scope: wtm_core::startup::StartupScope::CurrentUser,
                source: wtm_core::startup::StartupSource::Run,
                enabled: true,
            },
            enabled: false,
        });
        assert_eq!(
            message(&w),
            (EventLevel::Info, format!("Disabled startup entry {name}"))
        );
        assert!(w.data().startup.is_some());
    }

    #[test]
    fn sampling_failure_keeps_the_last_sample_and_recovers_on_success() {
        let mut d = Data::default();
        publish_local(&mut d, Ok(crate::ui_tests::snapshot()));
        let received = d.sample_received_at;
        assert!(received.is_some());
        let snapshot = d.snapshot.clone().unwrap();
        let history = d.history.cpu.clone();
        let action_message = Some((EventLevel::Info, "Independent action result".into()));
        d.message = action_message.clone();
        d.mode = Mode::Service {
            admin: true,
            verified: true,
        };
        publish_local(
            &mut d,
            Err(wtm_core::Error::Nt {
                call: "sample",
                status: 1,
            }),
        );
        assert_eq!(d.mode, Mode::Local);
        assert!(d.sample_error.is_some());
        assert_eq!(d.sample_received_at, received);
        assert!(Arc::ptr_eq(d.snapshot.as_ref().unwrap(), &snapshot));
        assert_eq!(d.history.cpu, history);
        assert_eq!(d.message, action_message);
        assert!(matches!(
            d.sample_freshness(received.unwrap()),
            SampleFreshness::Stale(Some(_))
        ));
        publish_local(&mut d, Ok(crate::ui_tests::snapshot()));
        assert!(d.sample_error.is_none());
        assert_eq!(d.message, action_message);
        assert!(matches!(
            d.sample_freshness(d.sample_received_at.unwrap()),
            SampleFreshness::Current(_)
        ));
    }

    #[test]
    fn freshness_uses_elapsed_time_and_allows_slow_sampling() {
        let now = Instant::now();
        let mut d = Data::default();
        assert_eq!(d.sample_freshness(now), SampleFreshness::Waiting);
        d.sample_error = Some("unavailable".into());
        assert_eq!(d.sample_freshness(now), SampleFreshness::Stale(None));
        d.sample_error = None;
        d.sample_received_at = Some(now);
        d.snapshot = Some(Arc::new(crate::ui_tests::snapshot()));
        assert_eq!(
            d.sample_freshness(now + Duration::from_millis(4999)),
            SampleFreshness::Current(Duration::from_millis(4999))
        );
        assert_eq!(
            d.sample_freshness(now + Duration::from_secs(5)),
            SampleFreshness::Stale(Some(Duration::from_secs(5)))
        );
        Arc::make_mut(d.snapshot.as_mut().unwrap()).interval = Some(Duration::from_secs(10));
        assert_eq!(
            d.sample_freshness(now + Duration::from_secs(29)),
            SampleFreshness::Current(Duration::from_secs(29))
        );
        assert_eq!(
            d.sample_freshness(now + Duration::from_secs(30)),
            SampleFreshness::Stale(Some(Duration::from_secs(30)))
        );
    }

    #[test]
    fn local_samples_history_and_notifications() {
        let mut d = Data::default();
        publish_local(
            &mut d,
            Err(wtm_core::Error::Nt {
                call: "x",
                status: 1,
            }),
        );
        assert!(d.sample_error.as_ref().unwrap().contains('x'));

        let mut s = crate::ui_tests::snapshot();
        s.system.memory_total = 0;
        publish_local(&mut d, Ok(s));
        assert_eq!(d.mode, Mode::Local);
        assert_eq!(d.history.memory, [0.0]);
        // One small history per logical processor of the sample.
        assert_eq!(d.history.cores.len(), 4);
        assert_eq!(d.history.cores[0], [95.0]);

        let mut q: VecDeque<u32> = (0..5).collect();
        trim(&mut q, 3);
        assert_eq!(q, [2, 3, 4]);

        assert_eq!(unexpected(Response::Error("e".into())).to_string(), "e");
        let mut e = Event {
            id: 1,
            unix_ms: 0,
            level: EventLevel::Info,
            pid: Some(5),
            name: Some("x.exe".into()),
            message: "body".into(),
            notify: true,
        };
        let n = notification(&e);
        assert_eq!(
            (n.summary.as_str(), n.body.as_str()),
            ("TaskCat: x.exe (5)", "body")
        );
        e.pid = None;
        assert_eq!(notification(&e).summary, "TaskCat");
    }

    static OPENED: Mutex<Vec<String>> = Mutex::new(Vec::new());

    #[test]
    fn open_location_shows_the_image_or_reports_why_not() {
        let mut w = worker();
        w.open = |path| {
            OPENED.lock().unwrap().push(path.to_owned());
            Ok(())
        };
        let me = ProcessRef {
            pid: std::process::id(),
            create_time: wtm_sys::control::ProcessHandle::open(
                std::process::id(),
                wtm_sys::control::Access::QUERY,
            )
            .unwrap()
            .create_time()
            .unwrap(),
            name: "me.exe".into(),
        };
        w.handle(UiCommand::OpenLocation(me.clone()));
        let exe = std::env::current_exe().unwrap();
        assert_eq!(
            OPENED.lock().unwrap().as_slice(),
            [exe.display().to_string()]
        );
        assert!(w.data().message.is_none());

        w.open = |_| Err(io::Error::other("no explorer"));
        w.handle(UiCommand::OpenLocation(me));
        assert!(message(&w).1.ends_with("no explorer"));

        w.handle(UiCommand::OpenLocation(ProcessRef {
            pid: 0xFFFF_FFF0,
            create_time: 1,
            name: "gone.exe".into(),
        }));
        let (level, text) = message(&w);
        assert_eq!(level, EventLevel::Error);
        assert!(
            text.starts_with("Cannot open the location of gone.exe"),
            "{text}"
        );
    }

    #[test]
    fn blocked_notification_names_the_program() {
        let n = blocked_notification("xmrig.exe");
        assert_eq!(n.summary, "Program blocked");
        assert_eq!(n.body, "TaskCat prevented xmrig.exe from starting.");
    }

    #[test]
    fn notifications_follow_language_and_preserve_program_names() {
        use crate::i18n::{Language, scope};
        for (language, title) in [
            (Language::Turkish, "Program engellendi"),
            (Language::German, "Programm blockiert"),
            (Language::French, "Programme bloqué"),
            (Language::Spanish, "Programa bloqueado"),
        ] {
            let _language = scope(language);
            let n = blocked_notification("çğİıöşü-{0}.exe");
            assert_eq!(n.summary, title);
            assert!(n.body.contains("çğİıöşü-{0}.exe"));
            let event = Event {
                id: 1,
                unix_ms: 0,
                level: EventLevel::Info,
                pid: Some(5),
                name: Some("çğİıöşü.exe".into()),
                message: "blocked from starting: çğİıöşü.exe".into(),
                notify: true,
            };
            let n = notification(&event);
            assert!(n.summary.contains("çğİıöşü.exe (5)"));
            assert_ne!(n.body, event.message);
            assert!(n.body.contains("çğİıöşü.exe"));
        }
    }

    #[test]
    fn kernel_share_per_processor_excludes_idle_and_needs_matching_samples() {
        use wtm_sys::system::CpuTimes;
        let t = |idle, kernel, user| CpuTimes {
            idle,
            kernel,
            user,
            ..Default::default()
        };
        let before = [t(100, 200, 100), t(0, 0, 0)];
        // CPU 0: 100 kernel (75 idle) + 100 user -> 25 of 200 in kernel mode.
        // CPU 1: no time passed.
        let after = [t(175, 300, 200), t(0, 0, 0)];
        assert_eq!(kernel_percent(&before, &after), Some(vec![12.5, 0.0]));
        assert_eq!(kernel_percent(&before, &after[..1]), None);
        assert_eq!(kernel_percent(&[], &[]), None);
        // This machine's own counters give sane shares.
        let a = wtm_sys::system::per_cpu_times().unwrap();
        let b = wtm_sys::system::per_cpu_times().unwrap();
        for k in kernel_percent(&a, &b).unwrap() {
            assert!((0.0..=100.0).contains(&k));
        }
    }

    #[test]
    fn command_lines_are_read_once_and_forgotten_on_exit() {
        let snap = Sampler::new().sample().unwrap();
        let mut cache = CommandLines::new();
        update_command_lines(&mut cache, &snap.processes);
        let me = snap
            .processes
            .iter()
            .find(|p| p.pid == std::process::id())
            .unwrap();
        assert!(!cache[&(me.pid, me.create_time)].is_empty());
        // Cached: an entry is not read again.
        cache.insert((me.pid, me.create_time), "cached".into());
        update_command_lines(&mut cache, &snap.processes);
        assert_eq!(cache[&(me.pid, me.create_time)], "cached");
        update_command_lines(&mut cache, &[]);
        assert!(cache.is_empty());
    }

    #[test]
    fn new_processes_are_looked_up_outside_the_lock_once() {
        let snap = Sampler::new().sample().unwrap();
        let data = Mutex::new(Data::default());
        let lookups = Lookups::fetch(&data, &snap.processes);
        assert_eq!(lookups.command_lines.len(), snap.processes.len());
        assert_eq!(lookups.image_paths.len(), snap.processes.len());
        lookups.apply(&mut data.lock().unwrap());
        let me = (std::process::id(), {
            let p = snap.processes.iter().find(|p| p.pid == std::process::id());
            p.unwrap().create_time
        });
        let d = data.lock().unwrap();
        assert!(d.image_paths[&me].to_lowercase().ends_with(".exe"));
        assert!(!d.command_lines[&me].is_empty());
        drop(d);
        let again = Lookups::fetch(&data, &snap.processes);
        assert!(again.command_lines.is_empty() && again.image_paths.is_empty());
    }

    #[test]
    fn image_paths_and_icons_are_loaded_once() {
        let snap = Sampler::new().sample().unwrap();
        let data = Mutex::new(Data::default());
        let me = snap
            .processes
            .iter()
            .find(|p| p.pid == std::process::id())
            .unwrap();
        // Keep this independent of the number of apps competing for each
        // metadata refresh's small read budget on the developer's machine.
        update_image_paths(
            &mut data.lock().unwrap().image_paths,
            std::slice::from_ref(me),
        );
        let path = data.lock().unwrap().image_paths[&(me.pid, me.create_time)].clone();
        assert!(path.to_lowercase().ends_with(".exe"), "{path}");
        refresh_icons(&data);
        assert!(data.lock().unwrap().icons.contains_key(&path));
        assert_eq!(
            data.lock()
                .unwrap()
                .descriptions
                .get(&path)
                .and_then(Option::as_deref),
            Some("TaskCat task manager")
        );
        // Nothing new: no further work.
        let before = data.lock().unwrap().icons.len();
        refresh_icons(&data);
        assert_eq!(data.lock().unwrap().icons.len(), before);
        update_image_paths(&mut data.lock().unwrap().image_paths, &[]);
        assert!(data.lock().unwrap().image_paths.is_empty());
    }
