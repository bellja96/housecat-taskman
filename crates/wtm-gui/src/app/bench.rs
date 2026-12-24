    use super::*;
    use egui_kittest::Harness;

    use crate::backend::Backend;
    use crate::ui_tests::{data, proc};
    use std::sync::Arc;

    /// The fixed process-list sizes measured (see docs/0.13.0-review.md).
    const SIZES: [u32; 2] = [1_000, 10_000];
    const FRAMES: u32 = 100;

    fn busy_data(processes: u32) -> Data {
        let mut d = data();
        let mut snap = d.snapshot.as_deref().unwrap().clone();
        snap.processes = (0..processes)
            .map(|i| {
                let pid = 1000 + i * 4;
                let parent = if i < 50 { 4 } else { 1000 + (i % 50) * 4 };
                let mut p = proc(
                    pid,
                    parent,
                    &format!("app{}.exe", i % 300),
                    (i % 97) as f32 / 10.0,
                );
                p.io_read_rate = f64::from(i % 13) * 4096.0;
                p.session_id = i % 3;
                p
            })
            .collect();
        for p in &snap.processes {
            let key = (p.pid, p.create_time);
            let path = format!(r"C:\Program Files\Vendor {}\{}", p.pid % 40, p.name);
            d.command_lines
                .insert(key, format!("\"{path}\" --instance {} --flag", p.pid));
            d.image_paths.insert(key, path);
        }
        d.connections = Some(Ok((0..600u16)
            .map(|i| wtm_core::Connection {
                protocol: if i % 3 == 0 {
                    wtm_core::Protocol::Udp
                } else {
                    wtm_core::Protocol::Tcp
                },
                local: std::net::SocketAddr::from(([127, 0, 0, 1], 10_000 + i)),
                remote: (i % 2 == 0)
                    .then(|| std::net::SocketAddr::from(([10, 0, 0, (i % 250) as u8], 443))),
                state: (i % 3 != 0).then_some(if i % 2 == 0 {
                    wtm_core::TcpState::Established
                } else {
                    wtm_core::TcpState::Listen
                }),
                pid: 1000 + u32::from(i) * 4,
            })
            .collect()));
        for i in 0..200 {
            d.events.push_back(wtm_ipc::Event {
                id: i + 2,
                unix_ms: 1_700_000_000_000 + i * 1000,
                level: EventLevel::Info,
                pid: Some(1000),
                name: Some("app0.exe".into()),
                message: format!("Custom note number {i} from a rule"),
                notify: i % 2 == 0,
            });
        }
        d.snapshot = Some(Arc::new(snap));
        d
    }

    /// Median frame time, which other load on the machine skews less than
    /// the mean. With `fresh`, every frame sees a new data revision,
    /// as when a sample arrives: nothing cached from the previous frame holds.
    fn per_frame(
        processes: u32,
        fresh: bool,
        language: crate::i18n::Language,
        setup: impl FnOnce(&mut UiState),
    ) -> Duration {
        let (backend, _rx) = Backend::offline(busy_data(processes));
        let mut state = UiState {
            language,
            ..Default::default()
        };
        setup(&mut state);
        let mut h = Harness::builder()
            .allow_missing_glyphs()
            .with_size([1400.0, 900.0])
            .build_eframe(move |_| App {
                backend,
                state,
                tray: None,
                frames: Default::default(),
            });
        for _ in 0..10 {
            h.step();
        }
        let mut frames: Vec<Duration> = (0..FRAMES)
            .map(|_| {
                if fresh {
                    let mut data = h.state_mut().backend.data();
                    data.revision = data.revision.wrapping_add(1);
                }
                let start = Instant::now();
                h.step();
                start.elapsed()
            })
            .collect();
        frames.sort_unstable();
        frames[frames.len() / 2]
    }

    #[test]
    #[ignore = "benchmark"]
    fn frame_cost() {
        use crate::i18n::Language::{English, Turkish};
        use crate::processes::ViewMode;
        type Case = (&'static str, crate::i18n::Language, fn(&mut UiState));
        let cases: [Case; 10] = [
            ("Overview", English, |s| s.tab = Tab::Overview),
            ("Processes list", English, |s| s.tab = Tab::Processes),
            ("Processes list, by name", English, |s| {
                s.tab = Tab::Processes;
                s.processes.sort = crate::processes::Col::Name;
            }),
            ("Processes search", English, |s| {
                s.tab = Tab::Processes;
                s.processes.search = "vendor 1".into();
            }),
            ("Processes tree", English, |s| {
                s.tab = Tab::Processes;
                s.processes.mode = ViewMode::Tree;
            }),
            ("Processes apps", English, |s| {
                s.tab = Tab::Processes;
                s.processes.mode = ViewMode::Apps;
            }),
            ("Network", English, |s| s.tab = Tab::Network),
            ("Ports", English, |s| s.tab = Tab::Ports),
            ("Disks", English, |s| s.tab = Tab::Disks),
            ("Events (Turkish)", Turkish, |s| s.tab = Tab::Events),
        ];
        for processes in SIZES {
            println!("{processes} processes:");
            for (name, language, setup) in cases {
                let still = per_frame(processes, false, language, setup);
                let fresh = per_frame(processes, true, language, setup);
                println!(
                    "  {name:<28} {:>9.1} us/frame, {:>9.1} with new data",
                    still.as_secs_f64() * 1e6,
                    fresh.as_secs_f64() * 1e6
                );
            }
        }
    }
