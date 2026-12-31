    #[test]
    fn failed_update_shows_error_without_external_links() {
        let mut d = data();
        d.update = crate::backend::UpdateState::Available(wtm_core::update::Release {
            version: (0, 28, 0),
            tag: "v0.28.0".into(),
            page: "https://github.com/bellja96/housecat-taskman/releases/tag/v0.28.0".into(),
            msi: None,
        });
        let mut h = Harness::builder()
            .allow_missing_glyphs()
            .with_size([1000.0, 500.0])
            .build_ui_state(
                |ui, s: &mut (Data, UiState)| {
                    update_bar(ui, &s.0, &mut s.1, &mut Vec::new());
                },
                (d, UiState::default()),
            );
        h.run_steps(2);
        h.state_mut().1.update_started = true;
        h.state_mut().0.update = crate::backend::UpdateState::Failed("injected failure".into());
        h.run_steps(2);
        assert!(h.query_by_label("The update failed: injected failure").is_some());
        assert!(h.query_by_label("Release page").is_none());
        assert!(h.query_by_label("Dismiss").is_some());
    }
    #[test]
    fn quick_navigation_localized_results_fit_and_open_by_click() {
        for language in crate::i18n::Language::TRANSLATED {
            let _language = crate::i18n::scope(language);
            for theme in [egui::Theme::Dark, egui::Theme::Light] {
                let mut h = Harness::builder()
                    .allow_missing_glyphs()
                    .with_size([420.0, 500.0])
                    .build_ui_state(
                        |ui, state| quick_navigation(ui.ctx(), state),
                        UiState::default(),
                    );
                h.ctx.set_theme(theme);
                h.state_mut().quick_navigation.show();
                h.run_steps(3);
                let search = h.get_by_label(crate::i18n::tr("Find a page"));
                assert!(search.rect().left() >= 0.0 && search.rect().right() <= 420.0);
                search.type_text(crate::i18n::tr("Settings"));
                h.run_steps(2);
                let result = h.get_by_label(crate::i18n::tr("Settings"));
                assert!(result.rect().left() >= 0.0 && result.rect().right() <= 420.0);
                result.click();
                h.run_steps(2);
                assert_eq!(h.state().tab, Tab::Settings);
                assert!(!h.state().quick_navigation.open);
            }
        }
    }

    #[test]
    fn quick_navigation_does_not_replace_an_existing_confirmation() {
        let (mut h, _rx) = kill_app(Tab::Processes);
        h.state_mut().state.run_task = Some(("draft command".into(), false));
        h.run_steps(3);
        h.key_press_modifiers(egui::Modifiers::COMMAND, egui::Key::K);
        h.run_steps(2);
        assert!(!h.state().state.quick_navigation.open);
        assert_eq!(
            h.state().state.run_task.as_ref().unwrap().0,
            "draft command"
        );
    }

    #[cfg(feature = "visual-tests")]
    #[test]
    fn render_quick_navigation_review() {
        let root = std::env::var_os("WTM_REVIEW_OUTPUT")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| {
                std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("../../target/visual-review/quick-navigation")
            });
        std::fs::create_dir_all(&root).unwrap();
        for (code, language) in [
            ("en", crate::i18n::Language::English),
            ("tr", crate::i18n::Language::Turkish),
        ] {
            let _language = crate::i18n::scope(language);
            for (name, theme) in [("dark", egui::Theme::Dark), ("light", egui::Theme::Light)] {
                for (size, dimensions) in [("compact", [420.0, 500.0]), ("wide", [1440.0, 1000.0])]
                {
                    let (mut h, _rx) = kill_app(Tab::Processes);
                    h.set_size(egui::vec2(dimensions[0], dimensions[1]));
                    crate::theme::install_fonts(&h.ctx);
                    crate::theme::apply(&h.ctx);
                    h.ctx.set_theme(theme);
                    h.state_mut().state.language = language;
                    h.state_mut().state.quick_navigation.show();
                    for (status, query) in [
                        ("open", ""),
                        ("filtered", "disk"),
                        ("empty", "no-such-page"),
                    ] {
                        h.state_mut().state.quick_navigation.query = query.into();
                        h.state_mut().state.quick_navigation.selected = 0;
                        h.state().backend.data().sample_received_at = Some(Instant::now());
                        h.run_steps(3);
                        h.render()
                            .unwrap()
                            .save(root.join(format!("{code}-{name}-{size}-{status}.png")))
                            .unwrap();
                    }
                }
            }
        }
    }

    #[test]
    fn quick_navigation_search_keyboard_and_cancel_preserve_page_state() {
        let (mut h, _rx) = kill_app(Tab::Processes);
        h.state_mut().state.processes.search = "keep this filter".into();
        h.run_steps(2);
        h.key_press_modifiers(egui::Modifiers::COMMAND, egui::Key::K);
        h.run_steps(2);
        h.get_by_label("Find a page").type_text("startup");
        h.run_steps(2);
        h.key_press(egui::Key::Enter);
        h.run_steps(2);
        assert_eq!(h.state().state.tab, Tab::Toolkit);
        assert_eq!(h.state().state.toolkit_section, ToolkitSection::Startup);
        assert_eq!(h.state().state.processes.search, "keep this filter");
        h.key_press_modifiers(egui::Modifiers::COMMAND, egui::Key::K);
        h.run_steps(2);
        h.get_by_label("Find a page").type_text("no-such-page");
        h.run_steps(2);
        assert!(h.query_by_label("No matching pages").is_some());
        h.key_press(egui::Key::Enter);
        h.run_steps(2);
        assert_eq!(h.state().state.tab, Tab::Toolkit);
        h.key_press(egui::Key::Escape);
        h.run_steps(2);
        assert!(h.query_by_label("Find a page").is_none());
        h.key_press_modifiers(egui::Modifiers::COMMAND, egui::Key::K);
        h.run_steps(2);
        h.key_press(egui::Key::ArrowDown);
        h.key_press(egui::Key::Enter);
        h.run_steps(2);
        assert_eq!(h.state().state.tab, Tab::Processes);
    }

    use super::*;
    use egui_kittest::Harness;
    use egui_kittest::kittest::Queryable;

    use crate::backend::Backend;
    use crate::ui_tests::data;

    #[test]
    fn settings_appearance_opens_the_overview_editor() {
        let (mut h, _rx) = kill_app(Tab::Settings);
        h.state_mut().state.config.page = crate::settings::Page::Appearance;
        h.run_steps(3);
        h.get_by_label("Customize Overview…").scroll_to_me();
        h.run_steps(3);
        h.get_by_label("Customize Overview…").click();
        h.run_steps(3);
        assert!(h.state().state.overview_editor.is_some());
        assert!(h.query_by_label("Customize Overview").is_some());
        assert_eq!(h.state().state.tab, Tab::Settings, "stays on Settings");
        h.get_by_label("Cancel").click();
        h.run_steps(3);
        assert!(h.state().state.overview_editor.is_none());
    }

    #[test]
    fn settings_use_the_workspace_width_without_a_page_header() {
        use egui::accesskit::Role;
        let (mut h, _rx) = kill_app(Tab::Settings);
        h.state_mut().state.config.page = crate::settings::Page::Appearance;
        let mut positions = Vec::new();
        for width in [1440.0, 1920.0] {
            h.set_size(egui::vec2(width, 900.0));
            h.run_steps(3);
            let left = h
                .get_by_role_and_label(Role::Label, "Control and row height")
                .rect()
                .left();
            let right = h
                .get_by_role_and_label(Role::Button, "Comfortable")
                .rect()
                .right();
            positions.push((left, right));
        }
        assert!(
            (positions[1].0 - positions[0].0).abs() < 2.0,
            "settings left gutter stays aligned: {positions:?}"
        );
        assert!(
            (positions[1].1 - positions[0].1 - 480.0).abs() < 2.0,
            "settings controls follow the right edge: {positions:?}"
        );
        assert!(h.query_by_label(Tab::Settings.subtitle()).is_none());
    }

    #[test]
    fn application_and_container_rows_follow_the_selected_density() {
        for (tab, first, second) in [
            (Tab::InstalledApps, "Example Editor", "Example Tools"),
            (Tab::Containers, "web-0", "web-1"),
        ] {
            let (mut h, _rx) = kill_app(tab);
            h.state().backend.data().docker = std::sync::Arc::new(crate::containers::fixture());
            h.state_mut().state.installed_apps = crate::installed_apps::fixture();
            for (density, expected) in [
                (crate::preferences::Density::Compact, 22.0),
                (crate::preferences::Density::Comfortable, 34.0),
            ] {
                h.state_mut().state.display.density = density;
                h.run_steps(3);
                let gap = h.get_by_label(second).rect().center().y
                    - h.get_by_label(first).rect().center().y;
                assert!(
                    (gap - expected).abs() < 1.0,
                    "{tab:?} {density:?}: row spacing {gap}, expected {expected}"
                );
            }
        }
    }

    #[test]
    fn compact_process_context_uses_window_height_for_diagnostics() {
        let (mut h, _rx) = kill_app(Tab::Processes);
        h.set_size(egui::vec2(820.0, 620.0));
        crate::theme::apply(&h.ctx);
        {
            let mut data = h.state().backend.data();
            let process = data
                .snapshot
                .as_ref()
                .unwrap()
                .processes
                .iter()
                .find(|process| process.pid == 100)
                .unwrap();
            let key = (process.pid, process.create_time);
            data.image_paths.insert(key, r"C:\Example\alpha.exe".into());
        }
        h.run_steps(3);
        h.get_by_label_contains("alpha.exe").click_secondary();
        h.run_steps(3);
        let point = h.get_by_label("Diagnostics").rect().center();
        assert_eq!(
            h.ctx.layer_id_at(point).map(|layer| layer.order),
            Some(egui::Order::Foreground),
            "last action is inside the visible popup at {point:?}"
        );
        h.get_by_label("Diagnostics").hover();
        h.run_steps(3);
        assert!(h.query_by_label("Create memory dump file").is_some());
    }

    #[test]
    fn go_to_services_finds_the_services_of_a_process_by_pid() {
        let (mut h, rx) = kill_app(Tab::Processes);
        {
            // alpha.exe (100) hosts the Spooler service.
            let mut data = h.state().backend.data();
            data.hosted_services
                .insert(100, vec!["Print Spooler".into()]);
            if let Some(Ok(services)) = data.services.as_mut() {
                services[0].pid = 100;
            }
        }
        // Services was last left showing only stopped services; this one runs.
        h.ctx
            .data_mut(|d| d.insert_temp(egui::Id::unique("service-state-filter"), 2u8));
        h.run_steps(2);
        h.get_by_label_contains("alpha.exe").click_secondary();
        h.run_steps(2);
        h.get_by_label("Go to services").click();
        h.run_steps(3);
        assert_eq!(h.state().state.tab, Tab::Services);
        assert_eq!(h.state().state.services_filter, "100");
        assert!(
            h.query_by_label("Print Spooler").is_some(),
            "shown whatever its state"
        );
        assert!(h.query_by_label("Fax").is_none());
        // Clear search on an empty list clears the state chip too.
        h.state_mut().state.services_filter = "no such service".into();
        h.ctx
            .data_mut(|d| d.insert_temp(egui::Id::unique("service-state-filter"), 1u8));
        h.run_steps(2);
        h.get_by_label("Clear search").click();
        h.run_steps(3);
        assert!(
            h.query_all_by_label("Fax").next().is_some(),
            "a stopped service shows again"
        );
        // Task Manager's "Open Services" link.
        h.get_by_label("Open Services").click();
        h.run_steps(2);
        assert!(
            rx.try_iter()
                .map(describe_command)
                .any(|c| c.contains("services.msc"))
        );
    }

    #[test]
    fn set_affinity_sends_the_chosen_processors() {
        use egui_kittest::kittest::NodeT;
        let (backend, rx) = Backend::offline(data());
        let mut h = Harness::builder()
            .allow_missing_glyphs()
            // Tall enough that the whole details panel shows.
            .with_size([1400.0, 2400.0])
            .build_eframe(|_| App {
                backend,
                state: UiState {
                    tab: Tab::Processes,
                    ui_mode: UiMode::Advanced,
                    processes: {
                        let mut v = ProcessView::default();
                        v.mode = crate::processes::ViewMode::List;
                        v
                    },
                    check_updates: false,
                    ..Default::default()
                },
                tray: None,
                frames: Default::default(),
            });
        h.run_steps(2);
        h.get_by_label("alpha.exe").click();
        h.run_steps(2);
        h.get_by_label("Set affinity…").click();
        h.run_steps(2);
        // The fixture's process may use all 8 processors.
        for cpu in 0..8 {
            assert!(
                h.query_by_label(&format!("CPU {cpu}")).is_some(),
                "CPU {cpu}"
            );
        }
        h.get_by_label("CPU 0").click();
        h.run_steps(2);
        h.get_by_label("Apply").click();
        h.run_steps(2);
        let sent: Vec<String> = rx.try_iter().map(describe_command).collect();
        assert!(
            sent.iter().any(|c| c == "control 100 Affinity(254)"),
            "{sent:?}"
        );
        // Applied: the editor closes.
        assert!(h.query_by_label("Apply").is_none());
        // No processor at all cannot be applied.
        h.get_by_label("Set affinity…").click();
        h.run_steps(2);
        h.get_by_label("All processors").click();
        h.run_steps(2);
        assert!(h.get_by_label("Apply").accesskit_node().is_disabled());
    }

    #[test]
    fn service_context_restart_reviews_the_service_after_rows_change() {
        let (mut h, rx) = kill_app(Tab::Services);
        h.run_steps(2);
        h.get_by_label("Print Spooler").click_secondary();
        h.run_steps(2);
        h.state()
            .backend
            .data()
            .services
            .as_mut()
            .unwrap()
            .as_mut()
            .unwrap()
            .reverse();
        h.run_steps(2);
        h.get_all_by_role_and_label(egui::accesskit::Role::Button, "Restart")
            .last()
            .unwrap()
            .click();
        h.run_steps(2);
        assert!(
            matches!(&h.state().state.confirm_change, Some(Change::Service { name, op: ServiceOp::Restart, .. }) if name == "Spooler")
        );
        assert!(
            !rx.try_iter()
                .any(|command| matches!(command, UiCommand::Service { .. }))
        );
        h.get_by_label("Cancel").click();
        h.run_steps(2);
        assert!(h.state().state.confirm_change.is_none());
        assert!(
            !rx.try_iter()
                .any(|command| matches!(command, UiCommand::Service { .. }))
        );
    }

    #[test]
    fn startup_search_and_filters_fit_compact_windows() {
        use egui::accesskit::Role;
        for width in [420.0, 820.0] {
            let (mut h, _rx) = kill_app(Tab::Startup);
            h.set_size(egui::vec2(width, 620.0));
            h.run_steps(3);
            let search = h.get_by_role(Role::TextInput).rect();
            assert!(
                search.min.x >= 56.0 && search.max.x <= width,
                "search fits {width}: {search:?}"
            );
            for label in ["All apps", "Enabled", "Disabled"] {
                let rect = h.get_by_role_and_label(Role::Button, label).rect();
                assert!(
                    rect.min.x >= 56.0 && rect.max.x <= width && rect.max.y < 620.0,
                    "{label} fits {width}: {rect:?}"
                );
            }
        }
    }

    #[test]
    fn startup_search_and_status_filters_follow_backend_results() {
        use egui::accesskit::Role;
        let (mut h, rx) = kill_app(Tab::Startup);
        h.set_size(egui::vec2(820.0, 620.0));
        {
            let mut data = h.state().backend.data();
            let entries = data.startup.as_mut().unwrap();
            let mut backup = entries[0].clone();
            backup.name = "Backup agent".into();
            backup.command = r"C:\Tools\backup.exe --background".into();
            backup.enabled = false;
            let mut helper = entries[0].clone();
            helper.name = "Hardware helper".into();
            helper.command = r"C:\Tools\hardware.exe /quiet".into();
            helper.scope = wtm_core::startup::StartupScope::AllUsers;
            entries.extend([backup, helper]);
        }
        h.run_steps(3);
        h.key_press_modifiers(egui::Modifiers::COMMAND, egui::Key::F);
        h.run_steps(2);
        h.get_by_role(Role::TextInput).type_text("BACKUP");
        h.run_steps(2);
        assert_eq!(h.state().state.startup_filter, "BACKUP");
        h.get_by_role_and_label(Role::Button, "Disabled").click();
        h.run_steps(2);
        assert!(h.query_by_label("Updater").is_none());
        assert!(h.query_by_label("1 of 3 apps").is_some());
        assert!(
            !rx.try_iter()
                .any(|command| matches!(command, UiCommand::SetStartup { .. }))
        );
        h.get_by_label("Backup agent").click();
        h.run_steps(2);
        h.get_by_label("Backup agent: Disabled").click();
        h.run_steps(2);
        assert!(rx.try_iter().any(|command| matches!(command, UiCommand::SetStartup { entry, enabled: true } if entry.name == "Backup agent")));
        assert!(h.query_by_label("Backup agent: Disabled").is_some());
        h.state()
            .backend
            .data()
            .startup
            .as_mut()
            .unwrap()
            .iter_mut()
            .find(|entry| entry.name == "Backup agent")
            .unwrap()
            .enabled = true;
        h.run_steps(2);
        assert!(h.query_by_label("No matching applications").is_some());
        assert!(h.query_by_role_and_label(Role::Button, "Disable").is_none());
        h.get_by_label("Clear filters").click();
        h.run_steps(2);
        assert!(h.state().state.startup_filter.is_empty());
        assert!(h.query_by_label("3 startup apps, 3 enabled").is_some());
        h.key_press_modifiers(egui::Modifiers::COMMAND, egui::Key::F);
        h.run_steps(2);
        h.get_by_role(Role::TextInput).type_text("/QUIET");
        h.run_steps(2);
        assert!(h.query_by_label("Hardware helper").is_some());
        assert!(h.query_by_label("Updater").is_none());
        h.key_press(egui::Key::Escape);
        h.run_steps(2);
        assert!(h.state().state.startup_filter.is_empty());
    }

    #[test]
    fn startup_context_action_keeps_the_registration_after_rows_change() {
        let (mut h, rx) = kill_app(Tab::Startup);
        h.run_steps(2);
        h.get_by_label("Updater").click_secondary();
        h.run_steps(2);
        let mut new_entry = h.state().backend.data().startup.as_ref().unwrap()[0].clone();
        new_entry.name = "Earlier application".into();
        new_entry.command = r"C:\Example\earlier.exe".into();
        h.state()
            .backend
            .data()
            .startup
            .as_mut()
            .unwrap()
            .insert(0, new_entry);
        h.run_steps(2);
        h.get_by_role_and_label(egui::accesskit::Role::Button, "Disable")
            .click();
        h.run_steps(2);
        let commands: Vec<_> = rx
            .try_iter()
            .filter_map(|command| match command {
                UiCommand::SetStartup { entry, enabled } => Some((entry.name, enabled)),
                _ => None,
            })
            .collect();
        assert_eq!(commands, [("Updater".to_owned(), false)]);
    }

    #[test]
    fn service_startup_menu_and_confirmation_keep_the_selected_service_on_refresh() {
        let (mut h, rx) = kill_app(Tab::Services);
        h.run_steps(2);
        h.get_by_label("Spooler").click();
        h.run_steps(2);
        h.get_by_label("Startup type").click();
        h.run_steps(2);
        h.state()
            .backend
            .data()
            .services
            .as_mut()
            .unwrap()
            .as_mut()
            .unwrap()
            .reverse();
        h.run_steps(2);
        h.get_by_label("Disabled").click();
        h.run_steps(2);
        assert!(matches!(
            &h.state().state.confirm_change,
            Some(Change::Service { name, .. }) if name == "Spooler"
        ));
        // The confirmation also retains its target if a later sample no
        // longer contains the service, rather than using the remaining row.
        h.state()
            .backend
            .data()
            .services
            .as_mut()
            .unwrap()
            .as_mut()
            .unwrap()
            .retain(|s| s.name != "Spooler");
        h.run_steps(2);
        h.get_all_by_role_and_label(egui::accesskit::Role::Button, "Disable")
            .last()
            .unwrap()
            .click();
        h.run_steps(2);
        let commands: Vec<_> = rx
            .try_iter()
            .filter(|c| matches!(c, UiCommand::Service { .. }))
            .collect();
        assert!(matches!(
            commands.as_slice(),
            [UiCommand::Service {
                name,
                op: ServiceOp::StartType(wtm_core::StartType::Disabled)
            }] if name == "Spooler"
        ));
    }

    fn startup_fixture(background: bool, tray_available: bool) -> (App, egui::Context) {
        let (backend, _rx) = Backend::offline(data());
        let state = UiState {
            background_start: background,
            tray_available_for_test: tray_available,
            check_updates: false,
            ..Default::default()
        };
        (
            App {
                backend,
                state,
                tray: None,
                frames: Default::default(),
            },
            egui::Context::default(),
        )
    }

    fn startup_paint(
        app: &mut App,
        ctx: &egui::Context,
        focused: bool,
    ) -> Vec<egui::ViewportCommand> {
        let mut input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(1240.0, 780.0),
            )),
            focused,
            ..Default::default()
        };
        input
            .viewports
            .get_mut(&egui::ViewportId::ROOT)
            .unwrap()
            .focused = Some(focused);
        let mut frame = eframe::Frame::_new_kittest();
        let output = ctx.run_ui(input, |ui| {
            eframe::App::logic(app, ui.ctx(), &mut frame);
            eframe::App::ui(app, ui, &mut frame);
        });
        let commands = output.viewport_output[&egui::ViewportId::ROOT]
            .commands
            .clone();
        output.drop_without_applying_deltas();
        commands
    }

    #[test]
    fn background_start_hides_only_once_and_preserves_the_first_reopen() {
        use egui::ViewportCommand as Cmd;
        let (mut app, ctx) = startup_fixture(true, true);
        assert!(startup_paint(&mut app, &ctx, false).contains(&Cmd::Visible(false)));
        ctx.send_viewport_cmd(Cmd::Visible(true));
        let reopened = startup_paint(&mut app, &ctx, true);
        assert!(reopened.contains(&Cmd::Visible(true)));
        assert!(!reopened.contains(&Cmd::Visible(false)));
    }

    #[test]
    fn background_without_a_tray_reveals_the_window() {
        for alert in [false, true] {
            let mut d = data();
            if alert {
                d.alert_watch.active = Some(crate::alert::Alert {
                    cpu: 97.0,
                    started: Instant::now(),
                });
            }
            let (backend, _rx) = Backend::offline(d);
            let mut h = Harness::builder()
                .allow_missing_glyphs()
                .with_size([1240.0, 780.0])
                .build_eframe(|_| App {
                    backend,
                    state: UiState {
                        check_updates: false,
                        ..Default::default()
                    },
                    tray: None,
                    frames: Default::default(),
                });
            h.state_mut().state.background_start = true;
            h.run_steps(1);
            let commands = &h.output().viewport_output[&egui::ViewportId::ROOT].commands;
            assert!(commands.contains(&egui::ViewportCommand::Visible(true)));
            assert!(!commands.contains(&egui::ViewportCommand::Visible(false)));
            assert!(!h.state().state.background_start);
            for _ in 0..4 {
                h.run_steps(1);
                let commands = &h.output().viewport_output[&egui::ViewportId::ROOT].commands;
                assert!(!commands.contains(&egui::ViewportCommand::Visible(false)));
            }
        }
    }

    /// Closes the window in a pass that draws nothing, as eframe does for a
    /// minimized window, and returns the viewport commands TaskCat sent.
    fn close_without_drawing(tray_available: bool) -> Vec<egui::ViewportCommand> {
        let (backend, _rx) = Backend::offline(data());
        let mut app = App {
            backend,
            state: UiState {
                tray_available_for_test: tray_available,
                check_updates: false,
                ..Default::default()
            },
            tray: None,
            frames: Default::default(),
        };
        let mut input = egui::RawInput::default();
        let viewport = input.viewports.get_mut(&egui::ViewportId::ROOT).unwrap();
        viewport.minimized = Some(true);
        viewport.events.push(egui::ViewportEvent::Close);
        let mut frame = eframe::Frame::_new_kittest();
        egui::Context::default()
            .run_logic(&input, |ctx| eframe::App::logic(&mut app, ctx, &mut frame))
            .viewport_commands
            .remove(&egui::ViewportId::ROOT)
            .unwrap_or_default()
    }

    #[test]
    fn closing_a_minimized_window_keeps_rustwtm_in_the_tray() {
        let commands = close_without_drawing(true);
        assert!(commands.contains(&egui::ViewportCommand::CancelClose));
        assert!(commands.contains(&egui::ViewportCommand::Visible(false)));
    }

    #[test]
    fn closing_without_a_tray_icon_still_quits() {
        let commands = close_without_drawing(false);
        assert!(!commands.contains(&egui::ViewportCommand::CancelClose));
        assert!(!commands.contains(&egui::ViewportCommand::Visible(false)));
    }

    #[test]
    fn compact_disk_analysis_keeps_scrolled_results_when_activity_changes_and_on_reopen() {
        for theme in [egui::Theme::Dark, egui::Theme::Light] {
            let (backend, _rx) = Backend::offline(data());
            let mut h = Harness::builder()
                .allow_missing_glyphs()
                .with_size([820.0, 500.0])
                .with_theme(theme)
                .build_eframe(|cc| {
                    crate::theme::apply(&cc.egui_ctx);
                    App {
                        backend,
                        state: UiState {
                            tab: Tab::Disks,
                            disks: crate::disks_tab::review_fixture(),
                            autostart: Some(false),
                            check_updates: false,
                            ..Default::default()
                        },
                        tray: None,
                        frames: Default::default(),
                    }
                });
            h.run_steps(3);
            h.event(egui::Event::PointerMoved(egui::pos2(350.0, 350.0)));
            h.event(egui::Event::MouseWheel {
                unit: egui::MouseWheelUnit::Point,
                delta: egui::vec2(0.0, -10000.0),
                modifiers: egui::Modifiers::NONE,
                phase: egui::TouchPhase::Move,
                source: egui::MouseWheelSource::Unknown,
            });
            h.run_steps(20);
            let before = h.get_by_label("(files in this folder)").rect();
            assert!(
                before.min.y > 100.0 && before.max.y < 440.0,
                "last folder row must be above the status bar: {before:?}"
            );
            h.state().backend.data().disk_activity = Some(Ok((
                (0..20)
                    .map(|i| wtm_core::FileIo {
                        pid: 100,
                        path: Some(format!("C:/busy/file-{i}")),
                        read: 4096,
                        write: 1024,
                    })
                    .collect(),
                1.0,
            )));
            h.run_steps(3);
            let after = h.get_by_label("(files in this folder)").rect();
            assert!((before.top() - after.top()).abs() < 0.5);
            h.get_by_label("Back to disks").click();
            h.run_steps(3);
            h.get_by_label("Open disk analysis").click();
            h.run_steps(3);
            let reopened = h.get_by_label("(files in this folder)").rect();
            assert!(
                (before.top() - reopened.top()).abs() < 0.5,
                "reopening retains scroll position: {before:?} -> {reopened:?}"
            );
        }
    }

    #[test]
    fn task_manager_settings_handle_enable_restore_conflicts_and_busy_state() {
        use egui_kittest::Harness;
        use egui_kittest::kittest::Queryable;
        use wtm_core::task_manager::State;
        for current in [State::Windows, State::HousecatTaskMan, State::Other] {
            let mut d = data();
            d.elevated = true;
            d.task_manager = Some(Ok(current));
            let mut h = Harness::builder()
                .allow_missing_glyphs()
                .with_size([1000.0, 1100.0])
                .build_ui_state(
                    |ui, s: &mut (UiState, Data, Option<UiCommand>)| {
                        if let Some(command) = window_settings(ui, &mut s.0, &s.1) {
                            s.2 = Some(command);
                        }
                    },
                    (
                        UiState {
                            autostart: Some(false),
                            prefer_administrator: Some(false),
                            ..Default::default()
                        },
                        d,
                        None,
                    ),
                );
            h.run();
            h.get_by_label("Use TaskCat for Ctrl+Shift+Esc").click();
            h.run();
            match current {
                State::Windows => assert!(matches!(
                    h.state().2,
                    Some(UiCommand::TaskManager(Some(true)))
                )),
                State::HousecatTaskMan => assert!(matches!(
                    h.state().2,
                    Some(UiCommand::TaskManager(Some(false)))
                )),
                State::Other => assert!(h.state().2.is_none()),
            }
            h.state_mut().2 = None;
            // While TaskCat replaces it, the real one can still be opened once.
            let once = h.query_by_label("Open Windows Task Manager once");
            assert_eq!(once.is_some(), current == State::HousecatTaskMan, "{current:?}");
            if let Some(once) = once {
                once.click();
                h.run();
                assert!(matches!(
                    h.state().2,
                    Some(UiCommand::OpenWindowsTaskManager)
                ));
                h.state_mut().2 = None;
            }
            h.state_mut().1.task_manager_busy = true;
            h.run();
            h.get_by_label("Use TaskCat for Ctrl+Shift+Esc").click();
            h.run();
            assert!(h.state().2.is_none());
            h.state_mut().1.task_manager_busy = false;
            h.state_mut().1.task_manager_error = Some("Owned setting failure".into());
            h.run();
            assert!(h.query_by_label("Owned setting failure").is_some());
            h.get_by_label("Refresh").click();
            h.run();
            assert!(matches!(h.state().2, Some(UiCommand::TaskManager(None))));
        }
    }

    #[test]
    fn task_manager_changes_need_elevation_and_unreadable_state_can_retry() {
        use egui_kittest::Harness;
        use egui_kittest::kittest::Queryable;
        let mut d = data();
        d.elevated = false;
        d.task_manager = Some(Ok(wtm_core::task_manager::State::Windows));
        let mut h = Harness::builder()
            .allow_missing_glyphs()
            .with_size([1000.0, 1100.0])
            .build_ui_state(
                |ui, s: &mut (UiState, Data, Option<UiCommand>)| {
                    if let Some(command) = window_settings(ui, &mut s.0, &s.1) {
                        s.2 = Some(command);
                    }
                },
                (
                    UiState {
                        autostart: Some(false),
                        prefer_administrator: Some(false),
                        ..Default::default()
                    },
                    d,
                    None,
                ),
            );
        h.run();
        h.get_by_label("Use TaskCat for Ctrl+Shift+Esc").click();
        h.run();
        assert!(h.state().2.is_none());
        h.get_by_label("Restart as administrator").click();
        h.run();
        assert!(matches!(h.state().2, Some(UiCommand::RestartElevated)));
        h.state_mut().2 = None;
        h.state_mut().1.elevated = true;
        h.state_mut().1.task_manager = Some(Err("Read failure".into()));
        h.run();
        assert!(h.query_by_label("Read failure").is_some());
        h.get_by_label("Retry").click();
        h.run();
        assert!(matches!(h.state().2, Some(UiCommand::TaskManager(None))));
    }

    #[test]
    fn startup_preferences_request_elevation_and_reconcile_failed_saves() {
        use egui_kittest::kittest::NodeT;
        for elevated in [false, true] {
            let mut d = data();
            d.elevated = elevated;
            let mut h = Harness::builder()
                .allow_missing_glyphs()
                .with_size([1000.0, 700.0])
                .build_ui_state(
                    |ui, s: &mut (UiState, Data, Option<UiCommand>)| {
                        if let Some(command) = window_settings(ui, &mut s.0, &s.1) {
                            s.2 = Some(command);
                        }
                    },
                    (
                        UiState {
                            autostart: Some(false),
                            prefer_administrator: Some(false),
                            ..Default::default()
                        },
                        d,
                        None,
                    ),
                );
            h.run();
            // Both security startup switches are locked On in v2.0+.
            let admin_switch = h.get_by_label("Always open TaskCat as administrator (always on)");
            assert!(admin_switch.accesskit_node().is_disabled());
            admin_switch.click();
            let tray_switch = h.get_by_label("Start TaskCat in the tray when I sign in (always on)");
            assert!(tray_switch.accesskit_node().is_disabled());
            tray_switch.click();
            h.run();
            assert!(h.state().2.is_none());
            assert_eq!(h.state().0.prefer_administrator, Some(true));
            assert_eq!(h.state().0.autostart, Some(true));

            h.state_mut().0.startup_error = Some("Owned test failure".into());
            h.state_mut().1.gui_startup = Some(crate::backend::GuiStartup {
                serial: 1,
                busy: true,
                settings: wtm_core::gui_startup::Settings {
                    administrator: true,
                    autostart: true,
                },
                error: Some("Owned test failure".into()),
            });
            h.run();
            assert!(h.query_by_label_contains("Owned test failure").is_some());
            assert!(h.query_by_label("Saving startup settings…").is_some());
        }
    }

    #[test]
    fn containers_keep_selected_details_visible_in_a_compact_app_window() {
        for theme in [egui::Theme::Light, egui::Theme::Dark] {
            let mut d = data();
            d.docker = std::sync::Arc::new(crate::containers::fixture());
            let (backend, _rx) = Backend::offline(d);
            let mut h = Harness::builder()
                .allow_missing_glyphs()
                .with_size([820.0, 500.0])
                .build_eframe(|cc| {
                    crate::theme::apply(&cc.egui_ctx);
                    cc.egui_ctx.set_theme(theme);
                    App {
                        backend,
                        state: UiState {
                            tab: Tab::Containers,
                            autostart: Some(false),
                            check_updates: false,
                            ..Default::default()
                        },
                        tray: None,
                        frames: Default::default(),
                    }
                });
            h.run();
            h.get_by_label("web-0").click();
            h.run();
            let rect = h.get_by_label("Close details").rect();
            assert!(
                rect.max.y < 445.0,
                "selected details must be visible above the status bar: {rect:?}"
            );
        }
    }

    #[test]
    fn overview_opens_the_container_monitor_without_affecting_process_controls() {
        let mut d = data();
        d.docker = std::sync::Arc::new(crate::containers::fixture());
        let (mut h, _rx) = overview_app(d);
        h.run_steps(3);
        h.get_by_label("View containers").click();
        h.run_steps(3);
        assert_eq!(h.state().state.tab, Tab::Containers);
        assert!(h.query_by_label("Search containers").is_some());
        h.get_by_label("web-0").click();
        h.run_steps(3);
        assert!(h.state().state.containers.selected.is_some());
    }

    #[test]
    fn overview_details_reveal_a_process_despite_old_filters_and_a_paused_list() {
        let (mut h, _rx) = overview_app(data());
        {
            let view = &mut h.state_mut().state.processes;
            view.search = "does-not-match".into();
            view.filter = crate::processes::QuickFilter::Memory;
            view.more.disk_active = true;
            view.mode = crate::processes::ViewMode::Apps;
            view.paused = Some(std::sync::Arc::new(Snapshot {
                processes: Vec::new(),
                ..crate::ui_tests::snapshot()
            }));
        }
        h.get_all_by_label("Details").next().unwrap().click();
        h.run_steps(20);
        let view = &h.state().state.processes;
        assert_eq!(view.selected.as_ref().unwrap().pid, 100);
        println!(
            "EXPECTED: requested process visible despite old filters; ACTUAL search: {:?}",
            view.search
        );
        assert!(view.search.is_empty());
        assert_eq!(view.filter, crate::processes::QuickFilter::All);
        assert!(view.more.is_empty());
        assert!(view.paused.is_none());
        assert!(view.expanded.contains("alpha.exe"));
        assert!(h.query_by_label("alpha.exe (1)").is_some());
    }

    #[test]
    fn overview_resource_cards_open_their_focused_graph_below_timeline_controls() {
        for theme in [egui::Theme::Dark, egui::Theme::Light] {
            for (name, graph_label, keyboard) in [
                ("CPU", "CPU   ·   42%", false),
                ("Memory", "Memory   ·   8.0 GiB", true),
                ("GPU", "GPU   ·   12%", false),
                ("Disk & I/O", "Disk & I/O   ·   ●", false),
                ("Network", "Network   ·   ●", false),
            ] {
                let (backend, _rx) = Backend::offline(data());
                let mut h = Harness::builder()
                    .allow_missing_glyphs()
                    .with_size([820.0, 600.0])
                    .with_theme(theme)
                    .build_eframe(|cc| {
                        crate::theme::apply(&cc.egui_ctx);
                        App {
                            backend,
                            state: UiState {
                                check_updates: false,
                                ..Default::default()
                            },
                            tray: None,
                            frames: Default::default(),
                        }
                    });
                h.run_steps(3);
                let card_label = format!("{name}:");
                let card = h.get_by_label_contains(&card_label);
                if keyboard {
                    card.focus();
                    h.run_steps(2);
                    h.key_press(egui::Key::Enter);
                } else {
                    card.click();
                }
                h.run_steps(20);
                assert_eq!(h.state().state.tab, Tab::Performance, "{name}");
                assert_ne!(
                    h.state().state.performance.page,
                    crate::performance_view::Page::All
                );
                let graph = h.get_by_label_contains(graph_label);
                let rect = graph.rect();
                assert!(
                    rect.min.y >= 40.0 && rect.max.y < 350.0,
                    "{name} graph must be visible below the resource navigation and timeline controls: {rect:?}"
                );
            }
        }
    }

    fn status_app(d: Data, language: crate::i18n::Language, tab: Tab) -> Harness<'static, App> {
        status_app_with(d, language, tab, false)
    }

    /// `fonts`: Windows' own fonts as the window uses them, for widths.
    fn status_app_with(
        d: Data,
        language: crate::i18n::Language,
        tab: Tab,
        fonts: bool,
    ) -> Harness<'static, App> {
        let (backend, _rx) = Backend::offline(d);
        let mut h = Harness::builder()
            .allow_missing_glyphs()
            .with_size([820.0, 500.0])
            .build_eframe(|cc| {
                if fonts {
                    crate::theme::install_fonts(&cc.egui_ctx);
                }
                crate::theme::apply(&cc.egui_ctx);
                App {
                    backend,
                    state: UiState {
                        language,
                        tab,
                        check_updates: false,
                        ..Default::default()
                    },
                    tray: None,
                    frames: Default::default(),
                }
            });
        h.run_steps(3);
        h
    }

    #[test]
    fn status_actions_stay_inside_a_compact_window_with_a_long_message() {
        for language in crate::i18n::Language::TRANSLATED {
            let _language = crate::i18n::scope(language);
            let mut d = data();
            d.elevated = false;
            let long = "A process could not be controlled. ".repeat(12);
            d.message = Some((EventLevel::Warn, long.clone()));
            let mut h = status_app(d, language, Tab::Overview);
            let version = h
                .get_all_by_label(concat!("v", env!("CARGO_PKG_VERSION")))
                .last()
                .unwrap()
                .rect();
            let mut actions = Vec::new();
            for label in ["Run new task", "Restart as administrator"] {
                let node = h.get_by_role_and_label(egui::Role::Button, crate::i18n::tr(label));
                let rect = node.rect();
                println!("EXPECTED: {label} inside 820x500; ACTUAL: {rect:?}");
                assert!(
                    rect.min.x >= 0.0 && rect.max.x <= 820.0 && rect.max.y <= 500.0,
                    "{language:?} {label}: {rect:?}"
                );
                assert!(
                    (rect.center().y - version.center().y).abs() < 4.0,
                    "{language:?} {label} on the version's line: {rect:?} {version:?}"
                );
                actions.push(rect);
            }
            // Beside the facts when its start fits, before the actions;
            // else on a line of its own. Shortened to the window either way.
            let message = h
                .get_by_label_contains("A process could not be controlled.")
                .rect();
            let inline = (message.center().y - version.center().y).abs() < 4.0;
            let first_action = actions.iter().map(|r| r.min.x).fold(f32::MAX, f32::min);
            assert!(
                if inline {
                    message.max.x <= first_action
                } else {
                    message.min.y >= actions[0].max.y
                } && message.max.x <= 820.0
                    && message.max.y <= 500.0,
                "{language:?} message clear of the actions: {message:?} {actions:?}"
            );
            h.get_by_role_and_label(egui::Role::Button, crate::i18n::tr("Run new task"))
                .click();
            h.run_steps(2);
            assert!(h.state().state.run_task.is_some());
        }
    }

    #[test]
    fn the_status_bar_keeps_to_one_line_on_a_compact_window() {
        use crate::i18n::Language;
        // The Processes page adds the inspector menu; the fixture has the
        // rescue core. Without a message every language fits one line, and
        // so does a short one in the reviewed languages.
        let cases = Language::TRANSLATED
            .into_iter()
            .map(|language| (language, false, None))
            .chain(
                [Language::English, Language::Turkish, Language::German]
                    .map(|language| (language, true, Some("ready"))),
            );
        for (language, elevated, message) in cases {
            let _language = crate::i18n::scope(language);
            let mut d = data();
            d.elevated = elevated;
            d.message = message.map(|m| (EventLevel::Info, m.to_owned()));
            let h = status_app(d, language, Tab::Processes);
            let version = h
                .get_all_by_label(concat!("v", env!("CARGO_PKG_VERSION")))
                .last()
                .unwrap()
                .rect();
            let line = |rect: egui::Rect, what: &str| {
                assert!(
                    (rect.center().y - version.center().y).abs() < 4.0
                        && rect.min.x >= 0.0
                        && rect.max.x <= 820.0,
                    "{language:?} {what} on the version's line: {rect:?} {version:?}"
                );
            };
            let mut actions = vec!["Run new task"];
            if !elevated {
                actions.push("Restart as administrator");
            }
            for label in actions {
                line(
                    h.get_by_role_and_label(egui::Role::Button, crate::i18n::tr(label))
                        .rect(),
                    label,
                );
            }
            line(
                h.get_by_label(crate::i18n::tr("Inspector")).rect(),
                "Inspector",
            );
            if let Some(m) = message {
                line(h.get_by_label(&crate::i18n::message(m)).rect(), "message");
            }
            assert!(
                version.max.y > 500.0 - 30.0,
                "{language:?} one line at the bottom: {version:?}"
            );
        }
    }

    #[test]
    fn the_compact_status_bar_shows_the_memory_numbers_in_every_language() {
        // As the release review renders it (the rescue core on, a page
        // without the inspector menu), and at its fullest: the Processes
        // page's inspector menu and "Restart as administrator". Where the
        // summary does not fit it drops words before numbers, and is cut
        // only in its shortest form.
        assert_eq!(
            status_summary_short("42", "8.0 GiB", "16.0 GiB"),
            ["CPU 42%   8.0 / 16.0 GiB", "CPU 42%   8.0 GiB"]
        );
        assert_eq!(
            status_summary_short("42", "900 MiB", "16.0 GiB")[0],
            "CPU 42%   900 MiB / 16.0 GiB"
        );
        let cases = crate::i18n::Language::TRANSLATED
            .into_iter()
            .flat_map(|language| {
                [
                    (language, Tab::Cores, true),
                    (language, Tab::Processes, false),
                ]
            });
        for (language, tab, elevated) in cases {
            let _language = crate::i18n::scope(language);
            let mut d = data();
            d.elevated = elevated;
            let s = d.snapshot.clone().expect("fixture snapshot");
            let cpu = format!("{:.0}", s.system.cpu_percent);
            let used = format_bytes(s.system.memory_used() as f64);
            let total = format_bytes(s.system.memory_total as f64);
            let full = crate::i18n::format(
                "CPU {0}%   Memory {1} / {2}",
                &[cpu.clone(), used.clone(), total.clone()],
            );
            let [short, shortest] = status_summary_short(&cpu, &used, &total);
            let h = status_app_with(d, language, tab, true);
            let (text, node) = [&full, &short, &shortest]
                .into_iter()
                .find_map(|text| h.query_by_label(text).map(|node| (text, node)))
                .unwrap_or_else(|| panic!("{language:?} {tab:?}: no CPU and memory summary"));
            let shown = node.rect().width();
            let width = |text: &str| {
                h.ctx.fonts_mut(|f| {
                    f.layout_no_wrap(
                        text.to_owned(),
                        egui::FontId::proportional(12.0),
                        Color32::WHITE,
                    )
                    .size()
                    .x
                })
            };
            println!(
                "EXPECTED: {language:?} {tab:?} summary uncut; ACTUAL: {text:?} {shown} px of {}",
                width(text)
            );
            assert!(
                shown + 1.0 >= width(text),
                "{language:?} {tab:?}: {text:?} is cut to {shown} px"
            );
        }
    }

    #[test]
    fn graphs_place_points_at_their_measurement_time() {
        use std::collections::VecDeque;
        // Every 2 s, then a sample that arrived 5 s late.
        let times = VecDeque::from([10_000, 12_000, 14_000, 21_000]);
        let values = VecDeque::from([9.0, 1.0, 2.0, 3.0, 4.0]);
        let xy: Vec<[f64; 2]> = series_points(&times, &values)
            .points()
            .iter()
            .map(|p| [p.x, p.y])
            .collect();
        // The extra oldest value has no time and is left out.
        assert_eq!(xy, [[-11.0, 1.0], [-9.0, 2.0], [-7.0, 3.0], [0.0, 4.0]]);
        assert!(series_points(&VecDeque::new(), &values).points().is_empty());
    }

    #[test]
    fn workspace_system_facts_fit_the_wide_pane_and_unknown_counters_are_explicit() {
        let (mut h, _) = overview_app(data());
        h.state_mut().state.tab = Tab::Processes;
        h.run_steps(3);
        assert!(h.query_by_label("Hardware details").is_none());
        assert!(h.query_by_label("Example processor").is_some());
        let handles = h
            .get_all_by_role_and_label(egui::accesskit::Role::Label, "Handles")
            .max_by(|a, b| a.rect().min.x.total_cmp(&b.rect().min.x))
            .unwrap();
        assert!(handles.rect().min.x > 1100.0);
        assert!(
            handles.rect().max.y < 900.0,
            "core system facts fit above the footer"
        );
        {
            let mut d = h.state().backend.data();
            let s = &mut std::sync::Arc::make_mut(d.snapshot.as_mut().unwrap()).system;
            s.logical_cpus = 0;
            s.memory_total = 0;
            s.gpu_engines.clear();
        }
        h.run_steps(2);
        assert!(h.query_by_label("CPU counters are unavailable.").is_some());
        assert!(
            h.query_by_label("Memory counters are unavailable.")
                .is_some()
        );
        assert!(
            h.query_by_label("GPU engine counters are unavailable.")
                .is_some()
        );
        h.get_by_label("Copy system summary").click();
        h.step();
        assert!(h.output().platform_output.commands.iter().any(|command|
            matches!(command, egui::OutputCommand::CopyText(text) if text.contains("Example processor") && !text.contains("NaN"))));
    }

    #[test]
    fn desktop_contract_copy_contains_hardware_identity() {
        let (mut h, _) = overview_app(data());
        h.state_mut().state.tab = Tab::Processes;
        h.run_steps(3);
        h.get_by_label("Copy system summary").click();
        h.step();
        assert!(h.output().platform_output.commands.iter().any(|command|
            matches!(command, egui::OutputCommand::CopyText(text) if text.contains("Example processor") && !text.contains("42.0%"))), "copy must describe hardware, not current utilization");
    }

    #[test]
    fn resource_cards_start_at_the_workspace_gutter_without_a_page_header() {
        let (mut h, _) = overview_app(data());
        for tab in [Tab::Overview, Tab::Processes] {
            h.state_mut().state.tab = tab;
            h.run_steps(3);
            let card = h.get_by_label_contains("CPU: 42%").rect();
            assert!(
                (card.left() - NAV_RAIL - 16.0).abs() < 2.0,
                "{tab:?}: resource card follows the workspace gutter: {card:?}"
            );
            let max_top = if tab == Tab::Overview { 266.0 } else { 108.0 };
            assert!(
                card.top() < max_top,
                "{tab:?}: resource content starts directly below the titlebar and sub-tab strip: {card:?}"
            );
            assert!(h.query_by_label(tab.subtitle()).is_none());
        }
    }

    #[test]
    fn adaptive_workspace_inspector_returns_to_system_facts_and_copies_them() {
        let (mut h, rx) = overview_app(data());
        h.state_mut().state.tab = Tab::Processes;
        h.run_steps(3);
        assert!(h.query_by_label("System overview").is_some());
        h.get_by_label("Copy system summary").click();
        h.step();
        assert!(h.output().platform_output.commands.iter().any(|command|
            matches!(command, egui::OutputCommand::CopyText(text) if text.contains("Example processor") && !text.contains("CPU: 42.0%"))));
        h.get_by_label("alpha.exe").click();
        h.run_steps(3);
        assert!(h.query_by_label("Process inspector").is_some());
        assert!(h.query_by_label("System overview").is_none());
        h.get_by_label("Close details").click();
        h.run_steps(3);
        assert!(h.query_by_label("System overview").is_some());
        assert!(h.query_by_label("Process inspector").is_none());
        assert!(
            rx.try_iter()
                .all(|c| !matches!(c, UiCommand::Control { .. }))
        );
    }

    #[test]
    fn workspace_inspector_visibility_is_saved_and_supports_compact_windows() {
        let (mut h, _) = overview_app(data());
        h.state_mut().state.tab = Tab::Processes;
        h.run_steps(3);
        h.get_by_label("Inspector").click();
        h.run_steps(2);
        h.get_by_label("Hide inspector").click();
        h.run_steps(2);
        assert!(h.query_by_label("System overview").is_none());
        let encoded = serde_json::to_string(&h.state().state.prefs()).unwrap();
        let mut restored = UiState::default();
        restored.apply(serde_json::from_str(&encoded).unwrap());
        assert_eq!(
            restored.inspector_mode,
            crate::workspace_inspector::Mode::Hidden
        );
        assert_eq!(
            serde_json::from_str::<Prefs>(r#"{"inspector_mode":"FutureMode"}"#)
                .unwrap()
                .inspector_mode,
            crate::workspace_inspector::Mode::Auto
        );
        h.get_by_label("Inspector").click();
        h.run_steps(2);
        h.get_by_label("Always show inspector").click();
        h.run_steps(2);
        assert!(h.query_by_label("System overview").is_some());
        assert!(!crate::workspace_inspector::Mode::Auto.visible(820.0, false));
        assert!(crate::workspace_inspector::Mode::Always.visible(820.0, false));
    }

    #[test]
    fn workspace_budget_keeps_the_table_then_the_inspector_then_nav_labels() {
        // The narrowest window: icons only, and an inspector that still
        // reads, with the table keeping its minimum.
        let compact = workspace_budget(820.0, None, true, 216.0);
        assert!(compact.nav_collapsed);
        assert_eq!(compact.inspector.min, INSPECTOR_MIN);
        assert_eq!(compact.inspector.max, 820.0 - NAV_RAIL - PROCESS_TABLE_MIN);
        // Labels chosen on that window give way to the inspector only while
        // it is shown; the choice itself is untouched by the budget.
        assert!(workspace_budget(820.0, Some(false), true, 216.0).nav_collapsed);
        assert!(!workspace_budget(820.0, Some(false), false, 216.0).nav_collapsed);
        assert!(workspace_budget(1400.0, Some(true), true, 216.0).nav_collapsed);
        // Wide windows: labels stay and the inspector has its widest.
        let wide = workspace_budget(1440.0, None, true, 216.0);
        assert!(!wide.nav_collapsed);
        assert_eq!(wide.inspector.max, INSPECTOR_MAX);
        // Never an empty range, however little room there is.
        for window in [0.0, 300.0, 600.0, 760.0] {
            let budget = workspace_budget(window, None, true, 216.0);
            assert!(budget.inspector.min <= budget.inspector.max, "{window}");
        }
    }

    fn processes_at(width: f32, selected: bool) -> Harness<'static, App> {
        let (backend, _rx) = Backend::offline(data());
        let mut h = Harness::builder()
            .allow_missing_glyphs()
            .with_size([width, 700.0])
            .build_eframe(|cc| {
                crate::theme::apply(&cc.egui_ctx);
                App {
                    backend,
                    state: UiState {
                        tab: Tab::Processes,
                        ui_mode: UiMode::Advanced,
                        processes: {
                            let mut v = ProcessView::default();
                            v.mode = crate::processes::ViewMode::List;
                            v
                        },
                        inspector_mode: crate::workspace_inspector::Mode::Always,
                        autostart: Some(false),
                        check_updates: false,
                        ..Default::default()
                    },
                    tray: None,
                    frames: Default::default(),
                }
            });
        h.run_steps(3);
        if selected {
            h.get_by_label("alpha.exe").click();
            h.run_steps(3);
        }
        h
    }

    /// The inspector's outer width: from its frame's left edge, just
    /// before its title, to the window's right.
    fn inspector_width(h: &Harness<'_, App>) -> f32 {
        let title = h.get_by_label("Process inspector").rect();
        h.ctx.content_rect().right() - title.left() + crate::theme::CONTENT_PADDING.leftf() + 1.0
    }

    fn drag_inspector_edge_to(h: &mut Harness<'_, App>, x: f32) {
        let edge = h.get_by_label("Resize panel").rect().center();
        h.hover_at(edge);
        h.step();
        h.drag_at(edge);
        h.step();
        for step in 1..=8 {
            let t = step as f32 / 8.0;
            h.hover_at(egui::pos2(edge.x + (x - edge.x) * t, edge.y));
            h.step();
        }
        h.drop_at(egui::pos2(x, edge.y));
        h.run_steps(3);
    }

    /// The inspector's actions that reach past the window's right edge.
    fn inspector_overflow(h: &Harness<'_, App>) -> Vec<String> {
        let right = h.ctx.content_rect().right();
        [
            "Close details",
            "End task",
            "More actions",
            "Open file location",
            "Refresh",
        ]
        .into_iter()
        .filter_map(|label| {
            let rect = h.get_by_label(label).rect();
            (rect.right() > right + 1.0).then(|| format!("{label} {rect:?}"))
        })
        .collect()
    }

    #[test]
    fn inspector_cannot_be_dragged_narrower_than_it_reads_or_wider_than_the_table_allows() {
        let mut h = processes_at(1400.0, true);
        assert!(h.query_by_label("Process inspector").is_some());
        // Well under its minimum, short of closing: never narrower.
        drag_inspector_edge_to(&mut h, 1400.0 - (INSPECTOR_CLOSE + 40.0));
        let narrowest = inspector_width(&h);
        assert!(narrowest >= INSPECTOR_MIN - 4.0, "{narrowest}");
        assert!(
            h.state().state.processes.selected.is_some(),
            "a narrowing drag never closes the selection"
        );
        // Wider by a drag, as far as the table keeps its room.
        drag_inspector_edge_to(&mut h, 900.0);
        let wider = inspector_width(&h);
        assert!((wider - 500.0).abs() < 6.0, "{wider}");
        drag_inspector_edge_to(&mut h, 40.0);
        let widest = inspector_width(&h);
        assert!(
            (INSPECTOR_MAX - 6.0..=INSPECTOR_MAX + 6.0).contains(&widest),
            "the inspector leaves the table its room: {widest}"
        );

        // The window shrinks to the narrowest: the labels make room, the
        // table keeps its minimum and the inspector still fits its content.
        h.set_size(egui::vec2(820.0, 700.0));
        h.run_steps(4);
        assert!(
            h.query_by_label("Monitor").is_some(),
            "pillar dock beside the inspector"
        );
        let width = inspector_width(&h);
        let widest = 820.0 - NAV_RAIL - PROCESS_TABLE_MIN;
        assert!(
            (INSPECTOR_MIN - 4.0..=widest + 6.0).contains(&width),
            "{width}"
        );
        assert_inspector_beside_the_table(&h);
        drop(h);
        assert_inspector_beside_the_table(&processes_at(820.0, true));
    }

    #[test]
    fn inspector_dragged_to_the_window_edge_closes_on_release() {
        let mut h = processes_at(1400.0, true);
        let edge = h.get_by_label("Resize panel").rect().center();
        h.hover_at(edge);
        h.step();
        h.drag_at(edge);
        h.step();
        for step in 1..=8 {
            let t = step as f32 / 8.0;
            h.hover_at(egui::pos2(edge.x + (1390.0 - edge.x) * t, edge.y));
            h.step();
        }
        // Held there it still shows, at its narrowest, until let go.
        assert!(h.query_by_label("Process inspector").is_some());
        assert!(inspector_width(&h) >= INSPECTOR_MIN - 4.0);
        // Flung past the window's edge and let go out there.
        h.hover_at(egui::pos2(1430.0, edge.y));
        h.step();
        h.drop_at(egui::pos2(1430.0, edge.y));
        h.run_steps(3);
        assert!(h.query_by_label("Process inspector").is_none(), "closed");
        assert_eq!(
            h.state().state.inspector_mode,
            crate::workspace_inspector::Mode::Hidden
        );
        assert!(
            h.state().state.processes.selected.is_some(),
            "closing the panel keeps the table's selection"
        );
        // Back from the status bar.
        h.get_by_label("Inspector").click();
        h.run_steps(2);
        h.get_by_label("Adaptive inspector").click();
        h.run_steps(3);
        assert!(h.query_by_label("Process inspector").is_some(), "reopened");
    }

    /// The inspector's actions are in the window, the panel reserves the
    /// width it draws, and the table's toolbar stays out from under it.
    fn assert_inspector_beside_the_table(h: &Harness<'_, App>) {
        let overflow = inspector_overflow(h);
        assert!(overflow.is_empty(), "{overflow:?}");
        let right = h.ctx.content_rect().right();
        let drawn = inspector_width(h);
        let reserved = right - h.get_by_label("Resize panel").rect().center().x;
        assert!(
            (drawn - reserved).abs() < 6.0,
            "drawn {drawn} wide but reserves {reserved}"
        );
        let toolbar = h.get_by_label("Columns").rect();
        assert!(
            toolbar.right() <= right - drawn + 1.0,
            "the table's toolbar ends before the inspector: {toolbar:?}, inspector {drawn}"
        );
    }

    #[test]
    fn columns_beyond_the_table_edge_are_named_and_one_click_away() {
        use egui_kittest::kittest::NodeT;
        let mut h = processes_at(820.0, true);
        let more = h.get_by_label_contains("more columns");
        let count: usize = more
            .accesskit_node()
            .label()
            .unwrap_or_default()
            .split_whitespace()
            .next()
            .and_then(|n| n.parse().ok())
            .unwrap_or(0);
        assert!(
            count > 0,
            "the button says how many columns are out of view"
        );
        let name = |h: &Harness<'_, App>| {
            h.query_all_by_role(egui::accesskit::Role::Button)
                .find(|n| {
                    n.accesskit_node()
                        .label()
                        .is_some_and(|l| l.starts_with("Name"))
                })
                .map(|n| n.rect().left())
        };
        let before = name(&h).expect("the Name header is in view");
        more.click();
        h.run_steps(3);
        assert!(
            name(&h).is_none_or(|after| after < before - 50.0),
            "a click scrolls the columns to the right"
        );
        drop(h);

        // A window wide enough for every default column has no button.
        let h = processes_at(2600.0, false);
        assert!(h.query_by_label_contains("more columns").is_none());
    }

    #[test]
    fn memory_can_be_freed_from_the_status_bar_on_any_page() {
        use egui_kittest::kittest::NodeT;
        let (mut h, _rx) = overview_app(data());
        h.run_steps(2);
        assert_eq!(h.state().state.tab, Tab::Overview);
        // Tests never run the real trim: the task answers with a fixture.
        let reply = h.state_mut().state.toolkit.hold_ram_reply();
        h.run_steps(2);
        assert!(
            h.get_by_label("Free memory now")
                .accesskit_node()
                .is_disabled(),
            "one trim at a time"
        );
        reply
            .send(Ok(wtm_core::cleanup::MemoryTrimReport {
                total_bytes: 16 << 30,
                before_used_bytes: 8 << 30,
                after_used_bytes: 7 << 30,
                freed_bytes: 1 << 30,
                trimmed_processes: 12,
                skipped_processes: 3,
                details: Vec::new(),
            }))
            .unwrap();
        h.run_steps(3);
        let message = h.state().backend.data().message.clone();
        assert!(
            matches!(&message, Some((EventLevel::Info, text)) if text.contains("1.0 GiB") && text.contains("12")),
            "{message:?}"
        );
        assert!(
            !h.get_by_label("Free memory now")
                .accesskit_node()
                .is_disabled()
        );
        assert_eq!(
            h.state().state.tab,
            Tab::Overview,
            "freeing stays on the page"
        );

        h.get_by_label("Free memory now").click_secondary();
        h.run_steps(2);
        h.get_by_label("Open RAM Cleaner").click();
        h.run_steps(3);
        assert_eq!(h.state().state.tab, Tab::Toolkit);
        assert!(
            h.query_by_label("System Memory").is_some(),
            "the RAM Cleaner is open"
        );
    }

    #[test]
    fn the_tray_frees_memory_and_says_so_while_the_window_is_hidden() {
        let (mut h, rx) = overview_app(data());
        for notifications in [true, false] {
            h.state()
                .backend
                .notifications
                .store(notifications, std::sync::atomic::Ordering::Relaxed);
            crate::tray::request_free_memory(&h.ctx);
            // Tests never trim: the task answers at once with an error.
            h.run_steps(3);
            assert_eq!(h.state().state.tab, Tab::Overview, "the page stays");
            let message = h.state().backend.data().message.clone();
            assert!(
                matches!(&message, Some((EventLevel::Error, text)) if text.starts_with("Cannot free memory")),
                "{message:?}"
            );
            let notified = rx
                .try_iter()
                .filter(|c| matches!(c, UiCommand::Notify(EventLevel::Error, text) if text.starts_with("Cannot free memory")))
                .count();
            assert_eq!(
                notified,
                usize::from(notifications),
                "notifications {notifications}"
            );
        }
        // A click in the window is seen in the window: no notification.
        h.get_by_label("Free memory now").click();
        h.run_steps(3);
        assert!(!rx.try_iter().any(|c| matches!(c, UiCommand::Notify(..))));
    }

    #[test]
    fn quick_navigation_finds_the_ram_cleaner() {
        let (mut h, _rx) = overview_app(data());
        h.state_mut().state.quick_navigation.open = true;
        h.state_mut().state.quick_navigation.query = "ram".into();
        h.run_steps(2);
        h.key_press(egui::Key::Enter);
        h.run_steps(3);
        assert_eq!(h.state().state.tab, Tab::Toolkit);
        assert!(h.query_by_label("System Memory").is_some());
    }

    #[test]
    fn performance_cpu_tiers_filter_tiles_and_reset_when_topology_changes() {
        let mut d = timeline_fixture(false);
        d.cpu_topology = Some(crate::ui_tests::hybrid_topology());
        std::sync::Arc::make_mut(d.snapshot.as_mut().unwrap())
            .system
            .core_percent = vec![10.0; 8];
        let (mut h, _) = overview_app(d);
        h.state_mut().state.tab = Tab::Performance;
        h.run_steps(3);
        h.get_by_role_and_label(egui::accesskit::Role::Button, "CPU performance view")
            .click();
        h.run_steps(2);
        h.get_by_label("P tier (2)").click();
        h.run_steps(2);
        assert!(h.query_by_label_contains("CPU 0 · P:").is_some());
        assert!(h.query_by_label_contains("CPU 2 · E:").is_none());
        assert!(h.query_by_label_contains("CPU 7 · LP-E:").is_none());
        h.get_by_label("LP-E tier (2)").click();
        h.run_steps(2);
        assert!(h.query_by_label_contains("CPU 0 · P:").is_none());
        assert!(h.query_by_label_contains("CPU 7 · LP-E:").is_some());
        assert!(h.query_by_label("CPU history graph").is_some());
        h.state().backend.data().cpu_topology.as_mut().unwrap().cpus[7].group = 1;
        h.run_steps(2);
        assert!(h.state().state.performance.class.is_none());
        assert!(h.query_by_label_contains("CPU 0:").is_some());
        assert!(h.query_by_label_contains("CPU 7:").is_some());
        assert!(h.query_by_label("P tier (2)").is_none());
        // Duplicate indices are also ambiguous despite matching CPU counts.
        {
            let mut d = h.state().backend.data();
            d.cpu_topology = Some(crate::ui_tests::hybrid_topology());
            d.cpu_topology.as_mut().unwrap().cpus[7].index = 0;
        }
        h.run_steps(2);
        assert!(h.query_by_label("P tier (2)").is_none());
        assert!(h.query_by_label_contains("CPU 7:").is_some());
    }

    #[test]
    fn performance_gives_every_disk_adapter_and_gpu_its_own_page() {
        use egui::accesskit::Role;
        let (mut h, rx) = overview_app(crate::ui_tests::device_data());
        h.state_mut().state.tab = Tab::Performance;
        h.run_steps(3);
        for device in [
            "Disk 0 (C:)",
            "Disk 1 (D: E:)",
            "Wi-Fi",
            "Ethernet",
            "GPU 0",
            "GPU 1",
        ] {
            assert!(
                h.query_by_role_and_label(Role::Button, &format!("{device} performance view"))
                    .is_some(),
                "{device} is listed"
            );
        }
        // Single devices replace the combined entries; process I/O stays.
        assert!(
            h.query_by_role_and_label(Role::Button, "Network performance view")
                .is_none()
        );
        assert!(
            h.query_by_role_and_label(Role::Button, "GPU performance view")
                .is_none()
        );
        assert!(
            h.query_by_role_and_label(Role::Button, "Disk & I/O performance view")
                .is_some()
        );

        h.get_by_role_and_label(Role::Button, "Disk 1 (D: E:) performance view")
            .click();
        h.run_steps(3);
        let perf = &h.state().state.performance;
        assert_eq!(perf.page, crate::performance_view::Page::Disk);
        assert_eq!(perf.device.as_deref(), Some("disk:1"));
        assert!(h.query_by_label("Active time history graph").is_some());
        assert!(h.query_by_label("Read history graph").is_some());
        for text in [
            "12.5 ms",
            "Example Desktop HDD 4TB",
            "HDD (SATA)",
            "3.6 TiB",
        ] {
            assert!(h.query_all_by_label(text).next().is_some(), "{text}");
        }
        assert!(h.query_by_label_contains("Games · NTFS").is_some());
        // The open disk page asks the worker for that disk's temperature.
        let wanted = h
            .state()
            .backend
            .data()
            .disk_wanted
            .load(std::sync::atomic::Ordering::Relaxed);
        assert_eq!(wanted, 2);
        // A spinning drive shows no temperature.
        assert!(h.query_by_label("Temperature").is_none());

        h.get_by_role_and_label(Role::Button, "Disk 0 (C:) performance view")
            .click();
        h.run_steps(3);
        for text in ["38 °C", "60 °C", "70 °C"] {
            assert!(h.query_all_by_label(text).next().is_some(), "{text}");
        }

        h.get_by_role_and_label(Role::Button, "Wi-Fi performance view")
            .click();
        h.run_steps(3);
        for text in [
            "Example Network",
            "802.11be",
            "86%",
            "192.168.1.42",
            "2.9 Gbit/s",
            "Example Wi-Fi 7 BE200 320MHz",
            "00-1A-2B-3C-4D-5E",
        ] {
            assert!(h.query_all_by_label(text).next().is_some(), "{text}");
        }

        h.get_by_role_and_label(Role::Button, "GPU 0 performance view")
            .click();
        h.run_steps(3);
        for graph in [
            "Utilization history graph",
            "3D history graph",
            "VideoDecode history graph",
            "Dedicated GPU memory usage history graph",
            "Shared GPU memory usage history graph",
        ] {
            assert!(h.query_by_label(graph).is_some(), "{graph}");
        }
        for text in [
            "Example discrete graphics",
            "32.0.15.6614",
            "12_2",
            "46 °C",
            "88 °C",
            "1\u{202F}250 RPM",
            "405 MHz",
        ] {
            assert!(h.query_all_by_label(text).next().is_some(), "{text}");
        }
        assert!(h.query_by_label_contains("/ 12.0 GiB").is_some());
        // The rail shows the GPU's temperature with its load, as Task Manager.
        let entries = crate::performance_view::entries(&h.state().backend.data());
        let gpu = entries
            .iter()
            .find(|e| e.label == "GPU 0")
            .expect("GPU 0 entry");
        assert!(gpu.reading.contains("(46 °C)"), "{}", gpu.reading);

        h.get_by_role_and_label(Role::Button, "CPU performance view")
            .click();
        h.run_steps(3);
        for text in [
            "2.40 GHz",
            "4.38 GHz",
            "3:04:05:06",
            "36.0 MiB",
            "Enabled",
            "Example 24-core processor",
        ] {
            assert!(h.query_all_by_label(text).next().is_some(), "{text}");
        }
        h.get_by_role_and_label(Role::Button, "Memory performance view")
            .click();
        h.run_steps(3);
        for text in ["5200 MT/s", "2 of 2", "SODIMM", "DDR5"] {
            assert!(h.query_all_by_label(text).next().is_some(), "{text}");
        }
        assert!(h.query_by_label("Copy details").is_some());
        assert!(
            rx.try_iter()
                .all(|c| !matches!(c, UiCommand::Control { .. })),
            "browsing pages changes nothing on the machine"
        );
    }

    #[test]
    fn recorded_history_refreshes_for_a_replacement_service() {
        use egui::accesskit::Role;
        let mut d = crate::ui_tests::device_data();
        d.mode = Mode::Service {
            admin: true,
            verified: true,
        };
        d.service_session = 1;
        let (mut h, rx) = overview_app(d);
        h.state_mut().state.frozen_now = Some(Instant::now());
        h.state_mut().state.tab = Tab::History;
        h.state_mut().state.history.selected = Some("fixture.exe".into());
        let history_commands = || {
            rx.try_iter()
                .filter(|c| {
                    matches!(
                        c,
                        UiCommand::LoadHistory { .. }
                            | UiCommand::LoadSeries { .. }
                            | UiCommand::LoadDeviceHistory { .. }
                    )
                })
                .map(describe_command)
                .collect::<Vec<_>>()
        };
        h.run_steps(3);
        let before_apps = history_commands();
        assert_eq!(before_apps.len(), 2, "{before_apps:?}");
        h.state_mut().state.tab = Tab::Performance;
        h.run_steps(3);
        h.get_by_role_and_label(Role::Button, "Disk 1 (D: E:) performance view")
            .click();
        h.run_steps(3);
        let before_device = history_commands();
        assert_eq!(before_device.len(), 1, "{before_device:?}");

        h.state().backend.data().service_session = 2;
        h.run_steps(3);
        let after_device = history_commands();
        h.state_mut().state.tab = Tab::History;
        h.run_steps(3);
        let after_apps = history_commands();
        assert_eq!(
            (after_device, after_apps),
            (before_device, before_apps),
            "the replacement service must receive fresh requests before the periodic timer expires"
        );
        h.run_steps(3);
        assert!(
            history_commands().is_empty(),
            "one load per history, not every frame"
        );
    }

    #[test]
    fn a_device_page_asks_the_service_for_its_recorded_history() {
        use egui::accesskit::Role;
        let (mut h, rx) = overview_app(crate::ui_tests::device_data());
        h.state_mut().state.tab = Tab::Performance;
        h.run_steps(3);
        let asked = |rx: &std::sync::mpsc::Receiver<UiCommand>| -> Vec<String> {
            rx.try_iter()
                .filter_map(|c| match c {
                    UiCommand::LoadDeviceHistory { device, hours } => {
                        Some(format!("{device} {hours}"))
                    }
                    _ => None,
                })
                .collect()
        };
        assert!(asked(&rx).is_empty(), "no device page yet");
        h.get_by_role_and_label(Role::Button, "Disk 1 (D: E:) performance view")
            .click();
        h.run_steps(3);
        assert_eq!(asked(&rx), ["disk:1 24"], "once, not every frame");
        let now = std::time::SystemTime::now();
        let minute = now.duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64 / 60;
        h.state().backend.data().device_history = Some(crate::device_history::Loaded {
            device: "disk:1".into(),
            hours: 24,
            result: Ok(Some(wtm_ipc::DeviceHistory {
                label: "Example Desktop HDD 4TB".into(),
                minutes: (minute - 90..minute)
                    .map(|m| wtm_ipc::DeviceMinute {
                        minute: m,
                        values: [Some((5.0, 20.0)), Some((1e6, 4e6)), Some((2e6, 8e6))],
                    })
                    .collect(),
            })),
            at: now,
        });
        h.run_steps(2);
        assert!(h.query_by_label("Recorded history").is_some());
        assert!(
            h.query_by_label_contains("Recorded 1h 30m in this period")
                .is_some()
        );
        // Below the graphs: scrolled to, and the scroll let finish.
        h.get_by_label("7 days").scroll_to_me();
        h.run_steps(10);
        h.get_by_label("7 days").click();
        h.run_steps(2);
        assert_eq!(h.state().state.performance.history.hours, 168);
        assert_eq!(asked(&rx), ["disk:1 168"]);
        // A network adapter's page asks for that adapter.
        h.get_by_role_and_label(Role::Button, "Wi-Fi performance view")
            .click();
        h.run_steps(2);
        let wifi = asked(&rx);
        assert_eq!(wifi.len(), 1);
        assert!(
            wifi[0].starts_with("net:") && wifi[0].ends_with(" 168"),
            "{wifi:?}"
        );
    }

    #[test]
    fn saved_device_choices_survive_a_new_gpu_luid() {
        use crate::performance_view::{Page, gpu_id};
        use egui::accesskit::Role;
        let (mut h, _) = overview_app(crate::ui_tests::device_data());
        h.state_mut().state.tab = Tab::Performance;
        h.run_steps(3);
        h.get_by_role_and_label(Role::Button, "GPU 0 performance view")
            .click();
        h.run_steps(2);
        let key = h.state().state.performance.device_key().unwrap();
        assert_eq!(key, "gpu:Example discrete graphics#0");
        assert!(
            h.state().state.performance.engines.is_empty(),
            "nothing saved until an engine is chosen"
        );
        h.state_mut()
            .state
            .performance
            .engines
            .insert(key, vec!["Copy".into()]);
        let prefs = serde_json::to_string(&h.state().state.prefs()).unwrap();

        // After a restart Windows gives the same GPU another LUID.
        let mut data = crate::ui_tests::device_data();
        let new = "00000000_0000beef";
        let snap = std::sync::Arc::make_mut(data.snapshot.as_mut().unwrap());
        for g in &mut snap.system.gpus {
            if g.luid == crate::ui_tests::GPU0 {
                g.luid = new.into();
            }
        }
        for g in &mut data.perf_facts.gpus {
            if g.luid == crate::ui_tests::GPU0 {
                g.luid = new.into();
            }
        }
        let (mut h, _) = overview_app(data);
        h.state_mut()
            .state
            .apply(serde_json::from_str(&prefs).unwrap());
        h.state_mut().state.tab = Tab::Performance;
        h.run_steps(3);
        assert_eq!(h.state().state.performance.page, Page::Gpu);
        assert_eq!(h.state().state.performance.device, Some(gpu_id(new)));
        // Its chosen engine graph came with it: Copy in the first graph,
        // and Task Manager's second choice (also Copy) after it.
        assert_eq!(h.query_all_by_label("Copy history graph").count(), 2);
    }

    #[test]
    fn rail_devices_can_be_hidden_moved_and_shown_again() {
        use egui::accesskit::Role;
        let (mut h, _) = overview_app(crate::ui_tests::device_data());
        h.state_mut().state.tab = Tab::Performance;
        h.run_steps(3);
        h.get_by_role_and_label(Role::Button, "Disk 1 (D: E:) performance view")
            .click_secondary();
        h.run_steps(2);
        h.get_all_by_label("Hide").last().unwrap().click();
        h.run_steps(3);
        assert!(
            h.query_by_role_and_label(Role::Button, "Disk 1 (D: E:) performance view")
                .is_none()
        );
        // A device hidden earlier and not plugged in now is not counted.
        h.state_mut()
            .state
            .performance
            .hidden
            .push("disk:a-drive-not-plugged-in".into());
        h.run_steps(2);
        h.get_by_label("Show hidden devices (1)").click();
        h.run_steps(3);
        assert!(
            h.query_by_role_and_label(Role::Button, "Disk 1 (D: E:) performance view")
                .is_some()
        );
        // GPU 1 moves above GPU 0, and stays there.
        h.get_by_role_and_label(Role::Button, "GPU 1 performance view")
            .click_secondary();
        h.run_steps(2);
        h.get_by_label("Move up").click();
        h.run_steps(3);
        let labels: Vec<String> = {
            let data = h.state().backend.data();
            let entries = crate::performance_view::entries(&data);
            drop(data);
            h.state_mut()
                .state
                .performance
                .arrange(entries)
                .into_iter()
                .map(|e| e.label)
                .collect()
        };
        let at = |l: &str| labels.iter().position(|x| x == l).unwrap();
        assert!(at("GPU 1") < at("GPU 0"), "{labels:?}");
        // Always-listed resources cannot be hidden.
        h.get_by_role_and_label(Role::Button, "CPU performance view")
            .click_secondary();
        h.run_steps(2);
        assert!(h.query_by_label("Move up").is_none());
    }

    #[test]
    fn battery_page_shows_charge_and_time_left_only_on_pcs_with_a_battery() {
        use egui::accesskit::Role;
        let (mut h, _) = overview_app(crate::ui_tests::device_data());
        h.state_mut().state.tab = Tab::Performance;
        h.run_steps(3);
        assert!(
            h.query_by_role_and_label(Role::Button, "Battery performance view")
                .is_none(),
            "no battery, no page"
        );
        h.state().backend.data().perf_facts.battery = Some(wtm_sys::power::BatteryStatus {
            percent: Some(84),
            on_ac: Some(false),
            charging: false,
            seconds_left: Some(9000),
            saver: true,
        });
        h.run_steps(3);
        h.get_by_role_and_label(Role::Button, "Battery performance view")
            .click();
        h.run_steps(3);
        for text in ["2:30", "On battery"] {
            assert!(h.query_all_by_label(text).next().is_some(), "{text}");
        }
        assert!(h.query_all_by_label_contains("84%").next().is_some());
    }

    #[test]
    fn summary_view_shows_only_the_resources_and_returns_to_a_page() {
        use egui::accesskit::Role;
        let (mut h, _) = overview_app(crate::ui_tests::device_data());
        h.state_mut().state.tab = Tab::Performance;
        h.run_steps(3);
        h.get_by_label("Summary view").click();
        h.run_steps(3);
        assert!(h.state().state.performance.summary);
        assert!(h.query_by_label("Show details").is_some());
        assert!(h.query_by_label("Utilization history graph").is_none());
        h.get_by_role_and_label(Role::Button, "CPU performance view")
            .click();
        h.run_steps(3);
        assert!(!h.state().state.performance.summary);
        assert_eq!(
            h.state().state.performance.page,
            crate::performance_view::Page::Cpu
        );
    }

    #[test]
    fn cpu_page_lists_each_processors_speed_and_disk_page_the_busiest_processes() {
        use egui::accesskit::Role;
        let mut data = crate::ui_tests::device_data();
        data.perf_facts.core_mhz = vec![5364.0, 4210.0];
        let snap = std::sync::Arc::make_mut(data.snapshot.as_mut().unwrap());
        let alpha = snap.processes.iter_mut().find(|p| p.pid == 100).unwrap();
        alpha.io_read_rate = 2.0 * 1024.0 * 1024.0;
        let (mut h, _) = overview_app(data);
        h.state_mut().state.tab = Tab::Performance;
        h.run_steps(3);
        h.get_by_role_and_label(Role::Button, "CPU performance view")
            .click();
        h.run_steps(3);
        assert!(
            h.query_by_label("Speed of each logical processor")
                .is_some()
        );
        assert!(h.query_by_label_contains("5.36 GHz").is_some());
        assert!(h.query_by_label_contains("4.21 GHz").is_some());
        h.get_by_role_and_label(Role::Button, "Disk & I/O performance view")
            .click();
        h.run_steps(3);
        assert!(h.query_by_label("Most I/O (all devices)").is_some());
        assert!(h.query_all_by_label("alpha.exe").next().is_some());
        assert!(h.query_all_by_label("2.0 MiB/s").next().is_some());
        // Not on one disk's page: the list is not that disk's.
        h.get_by_role_and_label(Role::Button, "Disk 0 (C:) performance view")
            .click();
        h.run_steps(3);
        assert!(h.query_by_label("Most I/O (all devices)").is_none());
        // Without tracing, the adapter page says why there is no list.
        h.get_by_role_and_label(Role::Button, "Wi-Fi performance view")
            .click();
        h.run_steps(3);
        assert!(
            h.query_by_label("Most network activity (all adapters)")
                .is_some()
        );
        assert!(
            h.query_by_label(
                "Per-process network needs the TaskCat service or administrator rights"
            )
            .is_some()
        );
    }

    #[test]
    fn adapter_pages_list_the_processes_with_the_most_traffic() {
        use egui::accesskit::Role;
        let mut data = crate::ui_tests::device_data();
        let snap = std::sync::Arc::make_mut(data.snapshot.as_mut().unwrap());
        snap.net_traced = true;
        for p in &mut snap.processes {
            (p.net_rx_rate, p.net_tx_rate) = (0.0, 0.0);
        }
        let beta = snap.processes.iter_mut().find(|p| p.pid == 200).unwrap();
        beta.net_rx_rate = 3.0 * 1024.0 * 1024.0;
        beta.net_tx_rate = 512.0 * 1024.0;
        let (mut h, _) = overview_app(data);
        h.state_mut().state.tab = Tab::Performance;
        h.run_steps(3);
        h.get_by_role_and_label(Role::Button, "Ethernet performance view")
            .click();
        h.run_steps(3);
        assert!(
            h.query_by_label("Most network activity (all adapters)")
                .is_some()
        );
        assert!(h.query_all_by_label("beta.exe").next().is_some());
        assert!(h.query_all_by_label("3.0 MiB/s").next().is_some());
        assert!(h.query_all_by_label("512.0 KiB/s").next().is_some());
        assert!(
            h.query_by_label("alpha.exe").is_none(),
            "idle processes are not listed"
        );
    }

    #[test]
    fn the_default_start_page_wins_over_the_last_page() {
        let mut last = UiState {
            tab: Tab::Services,
            ..UiState::default()
        };
        let mut restored = UiState::default();
        restored.apply(last.prefs());
        assert_eq!(restored.tab, Tab::Services, "last page used");

        last.start_tab = Some(Tab::Processes);
        let mut restored = UiState::default();
        restored.apply(last.prefs());
        assert_eq!(restored.tab, Tab::Processes);
        assert_eq!(restored.start_tab, Some(Tab::Processes));
    }

    #[test]
    fn performance_device_selection_is_saved_and_falls_back_when_a_device_leaves() {
        use crate::performance_view::{Page, net_id};
        use egui::accesskit::Role;
        let (mut h, _) = overview_app(crate::ui_tests::device_data());
        h.state_mut().state.tab = Tab::Performance;
        h.run_steps(3);
        h.get_by_role_and_label(Role::Button, "Ethernet performance view")
            .click();
        h.run_steps(2);
        let encoded = serde_json::to_string(&h.state().state.prefs()).unwrap();
        let mut restored = UiState::default();
        restored.apply(serde_json::from_str(&encoded).unwrap());
        assert_eq!(restored.performance.page, Page::Network);
        // Selected again once the devices are listed.
        let entries = restored
            .performance
            .arrange(crate::performance_view::entries(&h.state().backend.data()));
        restored.performance.settle(&entries);
        assert_eq!(
            restored.performance.device,
            Some(net_id(crate::ui_tests::ETHERNET))
        );
        // Older preferences have no device.
        assert_eq!(
            serde_json::from_str::<Prefs>(r#"{"performance_page":"Disk"}"#)
                .unwrap()
                .performance_device,
            None
        );
        // Ethernet is unplugged: the page moves to the remaining adapter.
        {
            let mut d = h.state().backend.data();
            let snap = std::sync::Arc::make_mut(d.snapshot.as_mut().unwrap());
            snap.system.net_adapters.retain(|a| a.name != "Ethernet");
        }
        h.run_steps(3);
        assert_eq!(
            h.state().state.performance.device,
            Some(net_id(crate::ui_tests::WIFI))
        );
        assert!(h.query_by_label("Example Network").is_some());
        // No adapter reports at all: the combined view comes back.
        {
            let mut d = h.state().backend.data();
            let snap = std::sync::Arc::make_mut(d.snapshot.as_mut().unwrap());
            snap.system.net_adapters.clear();
        }
        h.run_steps(3);
        assert_eq!(h.state().state.performance.device, None);
        assert!(
            h.query_by_role_and_label(Role::Button, "Network performance view")
                .is_some()
        );
        assert!(
            h.query_by_label("Combined traffic of all adapters.")
                .is_some()
        );
        // A disk that leaves falls back to the process I/O view.
        h.get_by_role_and_label(Role::Button, "Disk 1 (D: E:) performance view")
            .click();
        h.run_steps(2);
        {
            let mut d = h.state().backend.data();
            let snap = std::sync::Arc::make_mut(d.snapshot.as_mut().unwrap());
            snap.system.disks.truncate(1);
        }
        h.run_steps(3);
        assert_eq!(h.state().state.performance.page, Page::Disk);
        assert_eq!(h.state().state.performance.device, None);
    }

    #[test]
    fn compact_performance_chips_reach_every_device() {
        use egui::accesskit::Role;
        let (backend, _rx) = Backend::offline(crate::ui_tests::device_data());
        let mut h = Harness::builder()
            .allow_missing_glyphs()
            .with_size([820.0, 500.0])
            .build_eframe(|_| App {
                backend,
                state: UiState {
                    tab: Tab::Performance,
                    ..UiState::default()
                },
                tray: None,
                frames: Default::default(),
            });
        h.run_steps(3);
        h.get_by_role_and_label(Role::Button, "GPU 1 performance view")
            .click();
        h.run_steps(3);
        assert_eq!(
            h.state().state.performance.device.as_deref(),
            Some("gpu:00000000_0000d1a0")
        );
        assert!(h.query_by_label("Example integrated graphics").is_some());
        // The overview's network card opens the first adapter.
        h.state_mut().state.performance_focus = Some(crate::overview::Resource::Network);
        h.run_steps(3);
        assert_eq!(
            h.state().state.performance.device,
            Some(crate::performance_view::net_id(crate::ui_tests::WIFI))
        );
    }

    /// Screenshots of every per-device Performance page from synthetic
    /// devices; nothing is read from the host. Run with
    /// `--features visual-tests render_device_pages_review`;
    /// `WTM_REVIEW_LANGS=en,tr` picks the languages (English by default).
    #[cfg(feature = "visual-tests")]
    #[test]
    fn render_device_pages_review() {
        use egui::accesskit::Role;
        let root = std::env::var_os("WTM_REVIEW_OUTPUT")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| {
                std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("../../target/device-pages-review")
            });
        let only = std::env::var("WTM_REVIEW_LANGS").unwrap_or_else(|_| "en".into());
        for language in crate::i18n::Language::TRANSLATED {
            let code = language.code();
            if !only.split(',').any(|c| c == code) {
                continue;
            }
            let _language = crate::i18n::scope(language);
            let out = root.join(code);
            std::fs::create_dir_all(&out).unwrap();
            for (theme_name, theme) in [("dark", egui::Theme::Dark), ("light", egui::Theme::Light)]
            {
                for (size_name, size) in [("wide", [1440.0, 1000.0]), ("compact", [820.0, 500.0])] {
                    let (backend, _rx) = Backend::offline(crate::ui_tests::device_data());
                    let mut h = Harness::builder()
                        .allow_missing_glyphs()
                        .with_size(size)
                        .with_theme(theme)
                        .build_eframe(|cc| {
                            crate::theme::install_fonts(&cc.egui_ctx);
                            cc.egui_ctx.add_font_provider(std::sync::Arc::new(
                                egui_system_font_provider::SystemFontProvider::new(),
                            ));
                            crate::theme::apply(&cc.egui_ctx);
                            cc.egui_ctx.set_theme(theme);
                            App {
                                backend,
                                state: UiState {
                                    tab: Tab::Performance,
                                    language,
                                    check_updates: false,
                                    ..UiState::default()
                                },
                                tray: None,
                                frames: Default::default(),
                            }
                        });
                    h.run_steps(3);
                    for (entry, name) in [
                        ("CPU".to_owned(), "Cpu"),
                        (crate::i18n::tr("Memory").to_owned(), "Memory"),
                        (
                            crate::i18n::format("Disk {0} ({1})", &["0".into(), "C:".into()]),
                            "Disk0",
                        ),
                        (
                            crate::i18n::format("Disk {0} ({1})", &["1".into(), "D: E:".into()]),
                            "Disk1",
                        ),
                        ("Wi-Fi".to_owned(), "WiFi"),
                        ("Ethernet".to_owned(), "Ethernet"),
                        (crate::i18n::format("GPU {0}", &["0".into()]), "Gpu0"),
                        (crate::i18n::format("GPU {0}", &["1".into()]), "Gpu1"),
                    ] {
                        let label = crate::i18n::format("{0} performance view", &[entry]);
                        h.get_by_role_and_label(Role::Button, &label).click();
                        h.run_steps(3);
                        for (part, scroll) in [("", 0.0), ("Bottom", -100_000.0)] {
                            if scroll != 0.0 {
                                h.event(egui::Event::PointerMoved(egui::pos2(
                                    size[0] * 0.7,
                                    size[1] * 0.6,
                                )));
                                h.event(egui::Event::MouseWheel {
                                    unit: egui::MouseWheelUnit::Point,
                                    delta: egui::vec2(0.0, scroll),
                                    modifiers: egui::Modifiers::NONE,
                                    phase: egui::TouchPhase::Move,
                                    source: egui::MouseWheelSource::Unknown,
                                });
                                h.run_steps(20);
                            }
                            h.state().backend.data().sample_received_at = Some(Instant::now());
                            h.run_steps(2);
                            let path =
                                out.join(format!("{theme_name}-{size_name}-{name}{part}.png"));
                            h.render().expect("GPU render").save(&path).unwrap();
                            println!("Rendered {}", path.display());
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn performance_gpu_search_includes_idle_engines_and_explains_missing_counters() {
        let (mut h, _) = overview_app(timeline_fixture(false));
        h.state_mut().state.tab = Tab::Performance;
        h.run_steps(3);
        h.get_by_role_and_label(egui::accesskit::Role::Button, "GPU performance view")
            .click();
        h.run_steps(2);
        assert!(
            h.query_by_label("OFA_0").is_some(),
            "idle engines remain available"
        );
        let search =
            h.get_by_role_and_label(egui::accesskit::Role::TextInput, "Find GPU engine types");
        search.click();
        search.type_text("vIdEo");
        h.run_steps(2);
        assert!(h.query_by_label("Video Decode").is_some());
        assert!(h.query_by_label("OFA_0").is_none());
        h.state_mut().state.performance.engine_search = "absent-engine".into();
        h.run_steps(2);
        assert!(
            h.query_by_label("No GPU engine types match this search.")
                .is_some()
        );
        {
            let mut d = h.state().backend.data();
            std::sync::Arc::make_mut(d.snapshot.as_mut().unwrap())
                .system
                .gpu_engines
                .clear();
        }
        h.run_steps(2);
        assert!(
            h.query_by_label("GPU engine counters are unavailable.")
                .is_some()
        );
        assert!(h.query_by_label("GPU history graph").is_some());
    }

    #[test]
    fn performance_resource_pages_keep_the_timeline_and_restore_selection() {
        let (mut h, rx) = overview_app(timeline_fixture(false));
        h.state_mut().state.tab = Tab::Performance;
        h.run_steps(3);
        h.get_by_role_and_label(egui::accesskit::Role::Button, "CPU performance view")
            .click();
        h.run_steps(2);
        assert!(h.query_by_label("CPU history graph").is_some());
        assert!(h.query_by_label("Memory history graph").is_none());
        h.get_by_label("Inspect timeline").click();
        h.run_steps(2);
        let window = h.state().state.charts.window;
        h.get_by_role_and_label(egui::accesskit::Role::Button, "Memory performance view")
            .click();
        h.run_steps(2);
        assert!(h.query_by_label("Memory history graph").is_some());
        assert!(h.query_by_label("CPU history graph").is_none());
        assert_eq!(h.state().state.charts.window, window);
        let encoded = serde_json::to_string(&h.state().state.prefs()).unwrap();
        let mut restored = UiState::default();
        restored.apply(serde_json::from_str(&encoded).unwrap());
        assert_eq!(restored.prefs(), h.state().state.prefs());
        assert_eq!(
            restored.performance.page,
            crate::performance_view::Page::Memory
        );
        assert_eq!(
            serde_json::from_str::<Prefs>("{}")
                .unwrap()
                .performance_page,
            crate::performance_view::Page::All
        );
        assert_eq!(
            serde_json::from_str::<Prefs>(r#"{"performance_page":"FutureDevice"}"#)
                .unwrap()
                .performance_page,
            crate::performance_view::Page::All
        );
        h.get_by_label("All resources").click();
        h.run_steps(2);
        assert!(h.query_by_label("CPU history graph").is_some());
        assert!(h.query_by_label("Memory history graph").is_some());
        assert!(
            rx.try_iter()
                .all(|c| !matches!(c, UiCommand::Control { .. }))
        );
    }

    #[test]
    fn performance_has_timeline_inspection_controls() {
        let (mut h, _) = kill_app(Tab::Performance);
        h.run_steps(3);
        assert!(h.query_by_label("Inspect timeline").is_some());
    }

    fn timeline_fixture(gap: bool) -> Data {
        let mut d = data();
        d.history = Default::default();
        d.events.clear();
        for i in 0..300 {
            if gap && (240..=260).contains(&i) {
                continue;
            }
            d.history.times.push_back(1_700_000_000_000 + i * 1000);
            d.history.cpu.push_back(42.0);
            d.history.memory.push_back(50.0);
            d.history.gpu.push_back(12.0);
            d.history.net_rx.push_back(2048.0);
            d.history.net_tx.push_back(512.0);
            d.history.io_read.push_back(1000.0);
            d.history.io_write.push_back(0.0);
        }
        d
    }

    #[test]
    fn inspecting_the_cpu_graph_names_the_busiest_process_of_that_sample() {
        let mut fixture = timeline_fixture(false);
        fixture.history.top_cpu = (0..fixture.history.times.len())
            .map(|i| {
                Some(crate::backend::TopProcess {
                    name: format!("p{i}.exe"),
                    cpu: (i % 40) as f32,
                })
            })
            .collect();
        let (mut h, _) = overview_app(fixture);
        h.state_mut().state.tab = Tab::Performance;
        h.run_steps(3);
        h.get_by_role_and_label(egui::accesskit::Role::Image, "CPU history graph")
            .click();
        h.run_steps(2);
        let selected = h.state().state.charts.cursor.unwrap();
        let nearest = h
            .state()
            .backend
            .data()
            .history
            .times
            .iter()
            .enumerate()
            .min_by_key(|(_, t)| t.abs_diff(selected))
            .map(|(i, _)| i)
            .unwrap();
        let note = format!("p{nearest}.exe {:.1}%", (nearest % 40) as f32);
        assert!(h.query_by_label(&note).is_some(), "{note}");
        // Other graphs have no process to name.
        assert!(h.query_by_label("CPU: 42.0%").is_some());
        assert_eq!(h.query_all_by_label(&note).count(), 1);
    }

    #[test]
    fn performance_cursor_zoom_keyboard_and_live_mode_follow_real_sample_times() {
        let mut fixture = timeline_fixture(false);
        for (i, value) in fixture.history.memory.iter_mut().enumerate() {
            *value = (i % 90) as f32;
        }
        let (mut h, _) = overview_app(fixture);
        h.state_mut().state.tab = Tab::Performance;
        h.run_steps(3);
        h.get_by_label("1 min").click();
        h.run_steps(2);
        let plot_rect = h
            .get_by_role_and_label(egui::accesskit::Role::Image, "CPU history graph")
            .rect();
        h.get_by_role_and_label(egui::accesskit::Role::Image, "CPU history graph")
            .click();
        h.run_steps(2);
        let window = h.state().state.charts.window.unwrap();
        assert_eq!(
            h.get_by_role_and_label(egui::accesskit::Role::Image, "CPU history graph")
                .rect(),
            plot_rect,
            "pinning must not move the chart under the pointer"
        );
        assert_eq!(window.end - window.start, 60_000);
        assert!(h.state().state.charts.cursor.is_some());
        assert!(h.query_by_label("CPU: 42.0%").is_some());
        let selected = h.state().state.charts.cursor.unwrap();
        let nearest = h
            .state()
            .backend
            .data()
            .history
            .times
            .iter()
            .enumerate()
            .min_by_key(|(_, t)| t.abs_diff(selected))
            .map(|(i, _)| i)
            .unwrap();
        let memory = format!("Memory: {:.1}%", (nearest % 90) as f32);
        assert!(
            h.query_by_label(&memory).is_some(),
            "both plots use the selected instant"
        );
        h.get_by_label("Zoom in").click();
        h.run_steps(2);
        let zoom = h.state().state.charts.window.unwrap();
        assert_eq!(zoom.end - zoom.start, 30_000);
        h.get_by_label("Previous sample").click();
        h.run_steps(2);
        let before = h.state().state.charts.cursor.unwrap();
        h.key_press(egui::Key::ArrowLeft);
        h.run_steps(2);
        assert_eq!(h.state().state.charts.cursor, Some(before - 1000));
        let pinned = h.state().state.charts.cursor;
        let mut newer = timeline_fixture(false);
        for (i, t) in newer.history.times.iter_mut().enumerate() {
            *t += 1000;
            newer.history.memory[i] = ((i + 1) % 90) as f32;
        }
        h.state().backend.data().history = newer.history;
        h.run_steps(2);
        assert_eq!(h.state().state.charts.window, Some(zoom));
        assert_eq!(h.state().state.charts.cursor, pinned);
        h.get_by_label("Reset zoom").click();
        h.run_steps(2);
        let reset = h.state().state.charts.window.unwrap();
        assert_eq!(reset.end - reset.start, 60_000);
        h.get_by_label("Back to live").click();
        h.run_steps(2);
        assert!(h.state().state.charts.window.is_none());
        assert!(h.state().state.charts.cursor.is_none());
    }

    #[test]
    fn performance_cpu_hover_uses_the_sample_after_a_clock_restart() {
        let mut fixture = timeline_fixture(false);
        let midpoint = 269;
        fixture.history.times[0] = fixture.history.times[midpoint];
        fixture.history.cpu.iter_mut().for_each(|cpu| *cpu = 50.0);
        fixture
            .history
            .top_cpu
            .resize(fixture.history.times.len(), None);
        fixture.history.top_cpu[0] = Some(crate::backend::TopProcess {
            name: "older.exe".into(),
            cpu: 31.0,
        });
        fixture.history.top_cpu[midpoint] = Some(crate::backend::TopProcess {
            name: "measured.exe".into(),
            cpu: 23.5,
        });

        let (mut h, _) = overview_app(fixture);
        h.state_mut().state.tab = Tab::Performance;
        h.run_steps(3);
        h.get_by_label("1 min").click();
        h.run_steps(2);
        h.get_by_role_and_label(egui::accesskit::Role::Image, "CPU history graph")
            .hover();
        h.run_steps(2);

        assert!(
            h.query_by_label_contains("CPU: 50.0% · measured.exe 23.5%")
                .is_some()
        );
        assert!(h.query_by_label_contains("older.exe").is_none());
    }

    #[test]
    fn performance_event_selection_explains_a_gap_instead_of_showing_zero() {
        let mut d = timeline_fixture(true);
        d.events.push_back(wtm_ipc::Event {
            id: 99,
            unix_ms: 1_700_000_250_000,
            level: EventLevel::Warn,
            pid: None,
            name: None,
            message: "Synthetic timeline event".into(),
            notify: false,
        });
        let (mut h, _) = overview_app(d);
        h.state_mut().state.tab = Tab::Performance;
        h.run_steps(3);
        h.get_by_label("Recent events in view (1)").click();
        h.run_steps(2);
        h.get_by_label_contains("Synthetic timeline event").click();
        h.run_steps(2);
        assert_eq!(h.state().state.charts.cursor, Some(1_700_000_250_000));
        assert!(
            h.query_by_label("No recorded sample at this time.")
                .is_some()
        );
        assert!(h.query_by_label("CPU: —").is_some());
        h.get_by_label("Next sample").click();
        h.run_steps(2);
        assert_eq!(h.state().state.charts.cursor, Some(1_700_000_261_000));
        assert!(h.query_by_label("CPU: 42.0%").is_some());
    }

    #[test]
    fn performance_double_click_returns_to_live_without_moving_the_plot() {
        let (backend, _rx) = Backend::offline(timeline_fixture(false));
        // The standard harness advances 250 ms per frame. Use a bounded
        // 60 Hz input clock to exercise an actual double-click interval.
        let mut h = Harness::builder()
            .allow_missing_glyphs()
            .with_size([1400.0, 1000.0])
            .with_step_dt(1.0 / 60.0)
            .build_eframe(|_| App {
                backend,
                state: UiState {
                    tab: Tab::Performance,
                    check_updates: false,
                    ..Default::default()
                },
                tray: None,
                frames: Default::default(),
            });
        h.run_steps(3);
        let label = "CPU history graph";
        let rect = h
            .get_by_role_and_label(egui::accesskit::Role::Image, label)
            .rect();
        h.get_by_role_and_label(egui::accesskit::Role::Image, label)
            .click();
        h.run_steps(2);
        assert!(h.state().state.charts.window.is_some());
        assert_eq!(
            h.get_by_role_and_label(egui::accesskit::Role::Image, label)
                .rect(),
            rect
        );
        h.get_by_role_and_label(egui::accesskit::Role::Image, label)
            .click();
        h.run_steps(2);
        assert!(h.state().state.charts.window.is_none());
        assert!(h.state().state.charts.cursor.is_none());
    }

    #[test]
    fn full_app_navigates_every_tab() {
        let mut h = Harness::builder()
            .allow_missing_glyphs()
            .with_size([1300.0, 850.0])
            .build_eframe(|cc| {
                let mut app = App::new(cc, false, None);
                app.state.language = crate::i18n::Language::English;
                app.state.ui_mode = UiMode::Advanced;
                app.state.processes.mode = crate::processes::ViewMode::List;
                app
            });
        let me = std::process::id();
        let sampled = (0..100).any(|_| {
            std::thread::sleep(Duration::from_millis(50));
            // An installed service can first return a cached sample from
            // before this test started. Wait for the process we will select.
            h.state()
                .backend
                .data()
                .snapshot
                .as_ref()
                .is_some_and(|s| s.processes.iter().any(|p| p.pid == me))
        });
        assert!(sampled, "no snapshot containing this test process");
        h.step();

        for tab in [
            "Performance",
            "Governor",
            "App history",
            "Toolkit & Optimizer",
            "Firewall",
            "Services",
            "Anti-Virus",
            "Events",
            "Processes",
        ] {
            nav_to(&mut h, tab);
            h.run_steps(2);
            // Let the backend answer the tab's load request.
            std::thread::sleep(Duration::from_millis(200));
            h.run_steps(2);
        }

        // Select our own process, open its details, ask to end it and cancel.
        let name = std::env::current_exe()
            .unwrap()
            .file_name()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        // Metadata arrival is asynchronous. Exercise the descriptive rendering
        // deterministically instead of passing only when the raw name is shown.
        {
            let mut d = h.state().backend.data();
            let created = d
                .snapshot
                .as_ref()
                .unwrap()
                .processes
                .iter()
                .find(|p| p.pid == me)
                .unwrap()
                .create_time;
            let path = std::env::current_exe()
                .unwrap()
                .to_string_lossy()
                .into_owned();
            d.image_paths.insert((me, created), path.clone());
            d.descriptions
                .insert(path, Some("TaskCat task manager".into()));
            d.revision = d.revision.wrapping_add(1);
        }
        h.state_mut().state.processes.search = me.to_string();
        h.run_steps(2);
        let descriptive_name = format!("TaskCat task manager  {name}");
        h.query_by_label(&name)
            .unwrap_or_else(|| h.get_by_label(&descriptive_name))
            .click();
        h.run_steps(2);
        std::thread::sleep(Duration::from_millis(300));
        h.run_steps(2);
        assert_eq!(
            h.state().state.processes.selected.as_ref().map(|r| r.pid),
            Some(me)
        );
        h.key_press(egui::Key::Delete);
        h.run_steps(2);
        assert!(h.state().state.confirm.is_some());
        h.get_by_label("Cancel").click();
        h.run_steps(2);
        assert!(h.state().state.confirm.is_none());
    }

    #[test]
    fn graph_marks_are_round_in_their_unit() {
        assert_eq!(PlotUnit::Percent.round_step(17.0), 20.0);
        assert_eq!(PlotUnit::Percent.round_step(3.0), 5.0);
        assert_eq!(PlotUnit::Rate.round_step(3.0e6), 4.0 * 1024.0 * 1024.0);
        // A process just over 1 GiB gets a "1.0 GiB" mark, not "1000 MiB".
        let gib = 1024.0 * 1024.0 * 1024.0;
        assert_eq!(
            PlotUnit::Bytes.round_step(1.1 * gib / 2.5),
            512.0 * 1024.0 * 1024.0
        );
        assert!(
            PlotUnit::Bytes
                .grid((0.0, 1.1 * gib))
                .iter()
                .any(|m| m.value == gib)
        );
        assert_eq!(PlotUnit::Bytes.round_step(700.0), 1024.0);
        let marks: Vec<f64> = PlotUnit::Percent
            .grid((0.0, 45.0))
            .iter()
            .map(|m| m.value)
            .collect();
        assert_eq!(marks, [0.0, 20.0, 40.0]);
        let rate = PlotUnit::Rate.grid((0.0, 8.0e6));
        assert!(
            (2..=4).contains(&rate.len()),
            "{:?}",
            rate.iter().map(|m| m.value).collect::<Vec<_>>()
        );
        assert!(PlotUnit::Rate.grid((0.0, 0.0)).len() <= 8);
        let zero = PlotUnit::Percent.grid((-0.5, 20.0))[0].value;
        assert!(zero == 0.0 && zero.is_sign_positive());
        assert_eq!(PlotUnit::Percent.format(zero), "0%");
    }

    #[test]
    fn inspector_graphs_io_network_and_gpu_only_once_used() {
        let mut d = data();
        let sel = d.details.as_ref().unwrap().0.clone();
        let snap = d.snapshot.clone().unwrap();
        let history = d
            .process_history
            .entry((sel.pid, sel.create_time))
            .or_default();
        history.times.extend([1_000, 2_000, 3_000]);
        history.cpu.extend([1.0, 30.0, 12.0]);
        history.memory.extend([1e6, 2e6, 3e6]);
        history.disk_read.extend([0.0, 1024.0, 3072.0]);
        history.disk_write.extend([0.0, 0.0, 2048.0]);
        // Idle: no network or GPU use in the window.
        history.net_rx.extend([0.0; 3]);
        history.net_tx.extend([0.0; 3]);
        history.gpu.extend([0.0; 3]);
        let mut h = Harness::builder()
            .allow_missing_glyphs()
            .with_size([900.0, 1600.0])
            .build_ui(|ui| {
                let mut intents = Vec::new();
                details_panel(ui, &d, &snap, &sel, &mut intents);
            });
        h.run_steps(2);
        for text in [
            "CPU 12%",
            "Disk read 3.0 KiB/s",
            "Disk write 2.0 KiB/s",
            "Last two minutes",
        ] {
            assert!(
                h.query_all_by_label_contains(text).next().is_some(),
                "{text}"
            );
        }
        for text in ["Network receive 0 B/s", "GPU 0%"] {
            assert!(
                h.query_all_by_label_contains(text).next().is_none(),
                "{text}"
            );
        }
    }

    #[test]
    fn panels_render_with_synthetic_data() {
        let mut d = data();
        for level in [EventLevel::Info, EventLevel::Error] {
            let mut e = d.events[0].clone();
            e.level = level;
            d.events.push_back(e);
        }
        let sel = d.details.as_ref().unwrap().0.clone();
        let snap = d.snapshot.clone().unwrap();
        let history = d
            .process_history
            .entry((sel.pid, sel.create_time))
            .or_default();
        history.cpu.extend([1.0, 30.0, 12.0]);
        history.memory.extend([1e6, 2e6, 3e6]);
        let mut h = Harness::builder()
            .allow_missing_glyphs()
            .with_size([1400.0, 1600.0])
            .build_ui(|ui| {
                let mut intents = Vec::new();
                ui.columns(2, |cols| {
                    details_panel(&mut cols[0], &d, &snap, &sel, &mut intents);
                    governor(&mut cols[0], &d, &mut Vec::new());
                    let _ = service_bar(&mut cols[0], &d, Some("Spooler"));
                    let _ = service_bar(&mut cols[0], &d, None);
                    for mode in [
                        Mode::Starting,
                        Mode::Local,
                        Mode::Service {
                            admin: true,
                            verified: true,
                        },
                        Mode::Service {
                            admin: false,
                            verified: true,
                        },
                        Mode::Service {
                            admin: true,
                            verified: false,
                        },
                    ] {
                        mode_badge(
                            &mut cols[0],
                            mode,
                            crate::backend::ServiceProblem::NotRunning,
                            None,
                        );
                    }
                    for problem in [
                        crate::backend::ServiceProblem::Older,
                        crate::backend::ServiceProblem::Newer,
                        crate::backend::ServiceProblem::Impostor,
                    ] {
                        mode_badge(&mut cols[0], Mode::Local, problem, None);
                    }
                    mode_badge(
                        &mut cols[0],
                        Mode::Local,
                        crate::backend::ServiceProblem::NotRunning,
                        Some(None),
                    );
                    performance(&mut cols[1], &d);
                    let _ = events(&mut cols[1], &d, &mut EventsView::default());
                });
            });
        h.run_steps(3);
        assert!(
            h.query_by_label("Monitoring only (decisions are only logged)")
                .is_some()
        );
        assert!(h.query_by_label("Last two minutes").is_some());
        assert!(h.query_by_label(r"C:\Apps\alpha.exe").is_some());
        // alpha.exe listens on 127.0.0.1:8080.
        assert!(h.query_by_label("Listening on").is_some());
        assert!(h.query_by_label("TCP 8080").is_some());
        drop(h);

        // Empty states.
        d.status = None;
        d.events.clear();
        d.snapshot = None;
        let mut h = Harness::builder().allow_missing_glyphs().build_ui(|ui| {
            governor(ui, &d, &mut Vec::new());
            let _ = events(ui, &d, &mut EventsView::default());
            performance(ui, &d);
        });
        h.run_steps(2);
        assert!(h.query_by_label("Service not running").is_some());
        assert!(h.query_by_label("No events yet.").is_some());
        drop(h);

        // Enforcing governor without managed processes; no memory figures.
        let mut d = data();
        let status = d.status.as_mut().unwrap();
        status.dry_run = false;
        status.governor_enabled = false;
        status.managed.clear();
        let mut snap = crate::ui_tests::snapshot();
        snap.system.memory_total = 0;
        d.snapshot = Some(std::sync::Arc::new(snap));
        let mut h = Harness::builder()
            .allow_missing_glyphs()
            .with_size([900.0, 1200.0])
            .build_ui(|ui| {
                governor(ui, &d, &mut Vec::new());
                performance(ui, &d);
            });
        h.run_steps(2);
        assert!(h.query_by_label("Enforcing").is_some());
        assert!(h.query_by_label("disabled").is_some());
        assert!(
            h.query_by_label("No process is currently limited.")
                .is_some()
        );
        assert!(h.query_by_label_contains("(0%)").is_some());
    }

    #[derive(Default)]
    struct MemStorage(HashMap<String, String>);

    impl eframe::Storage for MemStorage {
        fn get_string(&self, key: &str) -> Option<String> {
            self.0.get(key).cloned()
        }
        fn set_string(&mut self, key: &str, value: String) {
            self.0.insert(key.to_owned(), value);
        }
        fn remove_string(&mut self, key: &str) {
            self.0.remove(key);
        }
        fn flush(&mut self) {}
    }

    #[test]
    fn compact_settings_keep_page_actions_reachable_at_large_scale() {
        for theme in [egui::Theme::Dark, egui::Theme::Light] {
            for (page, action) in [
                (
                    crate::settings::Page::Appearance,
                    "Reset display preferences",
                ),
                (
                    crate::settings::Page::Processes,
                    "Open process column editor",
                ),
                (crate::settings::Page::Charts, "Reset chart preferences"),
            ] {
                let (backend, _rx) = Backend::offline(data());
                let mut h = Harness::builder()
                    .allow_missing_glyphs()
                    .with_size([820.0, 500.0])
                    .with_theme(theme)
                    .build_eframe(|cc| {
                        crate::theme::apply(&cc.egui_ctx);
                        let mut state = UiState {
                            tab: Tab::Settings,
                            autostart: Some(false),
                            prefer_administrator: Some(false),
                            check_updates: false,
                            ..UiState::default()
                        };
                        state.config.page = page;
                        state.display.scale = 150;
                        App {
                            backend,
                            state,
                            tray: None,
                            frames: Default::default(),
                        }
                    });
                h.run_steps(4);
                let viewport = h.ctx.content_rect();
                h.event(egui::Event::PointerMoved(egui::pos2(
                    viewport.right() - 40.0,
                    viewport.height() * 0.65,
                )));
                h.event(egui::Event::MouseWheel {
                    unit: egui::MouseWheelUnit::Point,
                    delta: egui::vec2(0.0, -3000.0),
                    modifiers: egui::Modifiers::NONE,
                    phase: egui::TouchPhase::Move,
                    source: egui::MouseWheelSource::Unknown,
                });
                h.run_steps(20);
                let rect = h.get_by_label(action).rect();
                assert!(
                    viewport.contains_rect(rect),
                    "{theme:?} {page:?}: {rect:?} outside {viewport:?}"
                );
                h.get_by_label(action).click();
                h.run_steps(4);
                match page {
                    crate::settings::Page::Appearance => assert_eq!(
                        h.state().state.display,
                        crate::preferences::Display::default()
                    ),
                    crate::settings::Page::Processes => {
                        assert_eq!(h.state().state.tab, Tab::Processes);
                        assert!(h.query_by_label("Find a column").is_some());
                    }
                    crate::settings::Page::Charts => assert_eq!(
                        h.state().state.charts.options,
                        crate::charts::Options::default()
                    ),
                    _ => unreachable!(),
                }
            }
        }
    }

    #[test]
    fn compact_rule_lists_keep_edit_and_remove_reachable() {
        for tab in [Tab::Limits, Tab::KillList] {
            let (mut h, _) = kill_app(tab);
            if tab == Tab::Limits {
                h.state().backend.data().config = Some(Ok(("config.toml".into(),
                    "dry_run = true\n[[limit]]\nname = \"alpha.exe\"\ncpu_cores = 2.0\nmemory_gb = 8.0\n".into())));
            }
            h.set_size(egui::vec2(820.0, 500.0));
            h.run_steps(3);
            let row = h.get_all_by_label("Remove").next().unwrap().rect();
            h.event(egui::Event::PointerMoved(egui::pos2(400.0, row.center().y)));
            h.event(egui::Event::MouseWheel {
                unit: egui::MouseWheelUnit::Point,
                delta: egui::vec2(-10_000.0, 0.0),
                modifiers: egui::Modifiers::NONE,
                phase: egui::TouchPhase::Move,
                source: egui::MouseWheelSource::Unknown,
            });
            h.run_steps(20);
            let remove = h.get_all_by_label("Remove").next().unwrap().rect();
            assert!(
                remove.min.x >= 0.0 && remove.max.x <= 820.0,
                "{tab:?}: {remove:?}"
            );
        }
    }

    #[test]
    fn workspace_settings_apply_profiles_and_open_the_existing_column_editor() {
        let (mut h, rx) = overview_app(data());
        h.state_mut().state.autostart = Some(false);
        h.state_mut().state.prefer_administrator = Some(false);
        nav_to(&mut h, "Settings");
        h.run();
        h.get_by_label("Process workspace").click();
        h.run();
        h.get_by_label("Compact").click();
        h.run();
        h.get_by_label("Alternating row backgrounds").click();
        h.run();
        h.get_by_label("Hold live row order during inspection")
            .click();
        h.run();
        h.get_by_label("CPU profile").click();
        h.run();
        assert_eq!(
            h.state().state.display.band,
            crate::preferences::Band::Compact
        );
        assert!(h.state().state.processes.stripes);
        assert!(!h.state().state.processes.hold_sorting);
        assert_eq!(h.state().state.processes.sort, crate::processes::Col::Cpu);
        h.get_by_label("Open process column editor").scroll_to_me();
        h.run_steps(3);
        h.get_by_label("Open process column editor").click();
        h.run_steps(4);
        assert_eq!(h.state().state.tab, Tab::Processes);
        assert!(h.query_by_label("Find a column").is_some());
        assert!(!rx.try_iter().any(|cmd| matches!(
            cmd,
            UiCommand::SaveConfig { .. } | UiCommand::Control { .. }
        )));
    }

    #[test]
    fn table_separator_choices_survive_saved_window_memory() {
        use egui::accesskit::Toggled;
        use egui_kittest::kittest::NodeT;
        let mut storage = MemStorage::default();
        let mut h = Harness::builder()
            .allow_missing_glyphs()
            .build_ui(crate::theme::TableLines::controls);
        h.run_steps(2);
        h.get_by_label("Row separators").click();
        h.run_steps(2);
        h.get_by_label("Column separators").click();
        h.run_steps(2);
        h.ctx
            .memory(|memory| eframe::set_value(&mut storage, "egui", memory));
        let saved: egui::Memory = eframe::get_value(&storage, "egui").unwrap();
        drop(h);
        let mut restored = Harness::builder()
            .allow_missing_glyphs()
            .with_context_setup(move |ctx| ctx.memory_mut(|memory| *memory = saved))
            .build_ui(crate::theme::TableLines::controls);
        restored.run_steps(2);
        // Both were off by default; the choice to turn them on is kept.
        for label in ["Row separators", "Column separators"] {
            assert_eq!(
                restored.get_by_label(label).accesskit_node().toggled(),
                Some(Toggled::True)
            );
        }
    }

    #[test]
    fn preferences_survive_a_restart() {
        use crate::processes::{Col, ViewMode};
        use eframe::Storage as _;
        let mut storage = MemStorage::default();
        assert_eq!(UiState::restored(None).tab, Tab::Overview);
        assert_eq!(UiState::restored(Some(&storage)).tab, Tab::Overview);

        let mut state = UiState {
            tab: Tab::Performance,
            language: crate::i18n::Language::French,
            nav_collapsed: Some(true),
            // Turned off from the tray menu.
            notifications: false,
            ..UiState::default()
        };
        state.processes.mode = ViewMode::Apps;
        state.processes.sort = Col::Memory;
        state.processes.descending = false;
        state.processes.visible.insert(Col::CommandLine);
        state.processes.column_order.swap(2, 3);
        state.processes.heat = false;
        state.processes.stripes = true;
        state.processes.descriptive_names = false;
        state.processes.hold_sorting = false;
        state.display = crate::preferences::Display {
            density: crate::preferences::Density::Compact,
            scale: 125,
            reduced_motion: true,
            band: crate::preferences::Band::Full,
        };
        state.charts.set_range(60);
        state.charts.options = crate::charts::Options {
            grid: false,
            fill: false,
            events: false,
            link_hover: false,
            kernel_time: false,
        };
        eframe::set_value(&mut storage, PREFS_KEY, &state.prefs());

        let restored = UiState::restored(Some(&storage));
        assert_eq!(restored.prefs(), state.prefs());
        assert!(!restored.notifications);
        assert!(
            restored.processes.search.is_empty(),
            "only preferences return"
        );

        // Settings from another version fall back to the defaults.
        storage.set_string(PREFS_KEY, "(tab: Gone)".into());
        assert_eq!(UiState::restored(Some(&storage)).prefs(), Prefs::default());
        // Missing fields keep their defaults.
        storage.set_string(PREFS_KEY, "(tab: About)".into());
        let partial = UiState::restored(Some(&storage)).prefs();
        assert_eq!(partial.tab, Tab::About);
        assert_eq!(partial.process_sort, Prefs::default().process_sort);
        assert!(partial.process_descriptions);
        assert!(!partial.notifications, "calm notifications default to off");
    }

    #[test]
    fn uptime_formats_days_and_hours() {
        assert_eq!(uptime(None), "n/a");
        let start = SystemTime::now() - Duration::from_secs(2 * 86_400 + 3 * 3600 + 4 * 60);
        assert!(uptime(Some(start)).starts_with("2d 03h 04m"));
        let start = SystemTime::now() - Duration::from_secs(3661);
        assert!(uptime(Some(start)).starts_with("1h 01m 0"));
        let _tr = crate::i18n::scope(crate::i18n::Language::Turkish);
        let start = SystemTime::now() - Duration::from_secs(2 * 86_400 + 3 * 3600 + 4 * 60);
        assert_eq!(uptime(Some(start)), "2 gün 3 sa");
    }

    #[test]
    fn overview_cards_are_arranged_by_keyboard_and_kept_after_a_restart() {
        use crate::overview_layout::Card;
        use egui::accesskit::Role;
        let (mut h, _rx) = overview_app(data());
        let open = h.get_by_label("Customize Overview…");
        open.scroll_to_me();
        h.run_steps(10);
        h.get_by_label("Customize Overview…").click();
        h.run_steps(3);
        // Hide Memory, move Network before Disk & I/O by keyboard and the
        // recent actions before the busiest apps by mouse.
        h.get_by_role_and_label(Role::CheckBox, "Memory").click();
        h.run_steps(2);
        h.get_by_label("Move Network up").focus();
        h.run_steps(2);
        h.key_press(egui::Key::Enter);
        h.run_steps(2);
        h.get_by_label("Move Recent automatic actions up").click();
        h.run_steps(2);
        // Nothing changes before Apply.
        assert_eq!(
            h.state().state.overview_layout,
            crate::overview_layout::Layout::default()
        );
        h.get_by_label("Apply").click();
        h.run_steps(5);
        let layout = h.state().state.overview_layout.clone();
        assert!(h.state().state.overview_editor.is_none());
        assert_eq!(layout.hidden, [Card::Memory]);
        assert_eq!(
            layout.resources(),
            [Card::Cpu, Card::Gpu, Card::Network, Card::Disk]
        );
        assert_eq!(
            layout.sections(),
            [
                Card::Containers,
                Card::Protection,
                Card::Recent,
                Card::Busiest,
                Card::Hardware
            ]
        );
        // The Overview follows it.
        assert!(h.query_by_label_contains("Memory:").is_none());
        let network = h.get_by_label_contains("Network:").rect();
        let disk = h.get_by_label_contains("Disk & I/O:").rect();
        assert!(network.max.x <= disk.min.x, "{network:?} {disk:?}");
        let recent = h.get_by_label("Recent automatic actions").rect();
        let busiest = h.get_by_label("Busiest apps right now").rect();
        assert!(recent.max.x <= busiest.min.x, "{recent:?} {busiest:?}");
        // A moved card still opens its own graph from the keyboard.
        h.get_by_label_contains("Network:").focus();
        h.run_steps(2);
        h.key_press(egui::Key::Enter);
        h.run_steps(10);
        assert_eq!(h.state().state.tab, Tab::Performance);
        assert_eq!(
            h.state().state.performance.page,
            crate::performance_view::Page::Network
        );
        // And the layout is remembered.
        let mut storage = MemStorage::default();
        eframe::set_value(&mut storage, PREFS_KEY, &h.state().state.prefs());
        assert_eq!(UiState::restored(Some(&storage)).overview_layout, layout);
    }

    #[test]
    fn a_fully_hidden_overview_offers_the_default_back() {
        use crate::overview_layout::{Card, Layout, RESOURCES, SECTIONS};
        let (mut h, _rx) = overview_app(data());
        h.state_mut().state.overview_layout = Layout {
            hidden: RESOURCES.iter().chain(&SECTIONS).copied().collect(),
            ..Layout::default()
        };
        h.run_steps(3);
        assert!(h.query_by_label("Every Overview card is hidden.").is_some());
        assert!(h.query_by_label_contains("CPU:").is_none());
        // Cancel keeps the hidden layout; Restore default layout then Apply
        // shows every card again.
        for (button, hidden) in [("Cancel", true), ("Apply", false)] {
            h.get_by_label("Customize Overview…").click();
            h.run_steps(3);
            h.get_by_label("Restore default layout").click();
            h.run_steps(2);
            h.get_by_label(button).click();
            h.run_steps(5);
            assert_eq!(
                h.state().state.overview_layout.shows(Card::Cpu),
                !hidden,
                "{button}"
            );
        }
        assert_eq!(h.state().state.overview_layout, Layout::default());
        assert!(h.query_by_label("Every Overview card is hidden.").is_none());
        assert!(h.query_by_label_contains("CPU:").is_some());
    }

    #[test]
    fn the_overview_editor_scrolls_on_a_short_window_and_keeps_its_buttons() {
        use crate::overview_layout::Card;
        let (backend, _rx) = Backend::offline(data());
        let mut h = Harness::builder()
            .allow_missing_glyphs()
            .with_size([820.0, 500.0])
            .build_eframe(|_| App {
                backend,
                state: UiState::default(),
                tray: None,
                frames: Default::default(),
            });
        h.run_steps(2);
        h.state_mut().state.overview_editor = Some(crate::overview_layout::Editor::new(
            &crate::overview_layout::Layout::default(),
        ));
        h.run_steps(3);
        for label in [
            "Customize Overview",
            "Apply",
            "Cancel",
            "Restore default layout",
        ] {
            let rect = h.get_by_label(label).rect();
            assert!(
                rect.min.y >= 0.0 && rect.max.y <= 500.0,
                "{label} in view: {rect:?}"
            );
        }
        let last = h.get_by_label("Move Hardware details up");
        last.scroll_to_me();
        h.run_steps(3);
        h.get_by_label("Move Hardware details up").click();
        h.run_steps(2);
        h.get_by_label("Apply").click();
        h.run_steps(3);
        assert_eq!(
            h.state().state.overview_layout.sections(),
            [
                Card::Containers,
                Card::Protection,
                Card::Busiest,
                Card::Hardware,
                Card::Recent
            ]
        );
    }

    #[test]
    fn container_alert_settings_reach_the_docker_reader_from_any_page() {
        // Offline: no sampler and no Docker reader run on this PC.
        let (backend, _rx) = Backend::offline(data());
        let mut h = Harness::builder()
            .allow_missing_glyphs()
            .build_eframe(|_| App {
                backend,
                state: UiState {
                    tab: Tab::Processes,
                    ..UiState::default()
                },
                tray: None,
                frames: Default::default(),
            });
        h.run_steps(2);
        assert!(!h.state().backend.data().container_alerts.settings.enabled);
        h.state_mut().state.container_alerts.enabled = true;
        h.state_mut().state.container_alerts.cpu = 42.0;
        h.run_steps(2);
        let settings = h.state().backend.data().container_alerts.settings;
        assert!(settings.enabled);
        assert_eq!(settings.cpu, 42.0);
    }

    #[test]
    fn container_alert_settings_are_kept_and_start_off() {
        use eframe::Storage as _;
        let mut storage = MemStorage::default();
        let state = UiState {
            container_alerts: crate::container_alerts::Settings {
                enabled: true,
                cpu: 55.0,
                memory: 70.0,
                seconds: 120,
            },
            ..UiState::default()
        };
        eframe::set_value(&mut storage, PREFS_KEY, &state.prefs());
        assert_eq!(
            UiState::restored(Some(&storage)).container_alerts,
            state.container_alerts
        );
        // Saved before container alerts existed: off.
        storage.set_string(PREFS_KEY, "(tab: About)".into());
        assert!(!UiState::restored(Some(&storage)).container_alerts.enabled);
    }

    #[test]
    fn future_overview_cards_do_not_discard_other_window_preferences() {
        use crate::overview_layout::{Card, Layout};
        use eframe::Storage as _;
        let mut storage = MemStorage::default();
        storage.set_string(
            PREFS_KEY,
            "(tab: About, language: German, overview: (order: [Network, FutureCard, Cpu, Cpu], hidden: [FutureCard, Gpu]))"
                .into(),
        );
        let restored = UiState::restored(Some(&storage));
        assert_eq!(restored.tab, Tab::About);
        assert_eq!(restored.language, crate::i18n::Language::German);
        let layout = &restored.overview_layout;
        assert_eq!(
            layout.resources(),
            [Card::Network, Card::Cpu, Card::Memory, Card::Disk]
        );
        assert_eq!(layout.hidden, [Card::Gpu]);
        // Preferences saved before the Overview could be arranged.
        storage.set_string(PREFS_KEY, "(tab: About)".into());
        assert_eq!(
            UiState::restored(Some(&storage)).overview_layout,
            Layout::default()
        );
    }

    #[test]
    fn future_process_columns_do_not_discard_other_window_preferences() {
        use eframe::Storage as _;
        let mut storage = MemStorage::default();
        storage.set_string(
            PREFS_KEY,
            "(tab: About, language: German, process_columns: [Name, FutureColumn, Cpu])".into(),
        );
        let restored = UiState::restored(Some(&storage));
        assert_eq!(restored.tab, Tab::About);
        assert_eq!(restored.language, crate::i18n::Language::German);
        assert!(
            restored
                .processes
                .visible
                .contains(&crate::processes::Col::Cpu)
        );
    }

    #[test]
    fn saved_column_order_normalizes_future_ids_duplicates_and_missing_columns() {
        use crate::processes::Col;
        use eframe::Storage as _;
        let mut storage = MemStorage::default();
        storage.set_string(PREFS_KEY, "(tab: About, process_sort: FutureColumn, process_columns: [FutureColumn, Cpu], process_column_order: [FutureColumn, Cpu, Cpu, Name])".into());
        let restored = UiState::restored(Some(&storage));
        assert_eq!(restored.tab, Tab::About);
        assert_eq!(restored.processes.sort, Col::Name);
        assert_eq!(
            &restored.processes.column_order[..2],
            &[Col::Name, Col::Cpu]
        );
        assert_eq!(
            restored.processes.column_order.len(),
            crate::processes::COLUMNS.len()
        );
        assert!(restored.processes.visible.contains(&Col::Name));
        assert!(!restored.processes.visible.contains(&Col::Unknown));
        let saved = restored.prefs();
        eframe::set_value(&mut storage, PREFS_KEY, &saved);
        assert_eq!(UiState::restored(Some(&storage)).prefs(), saved);
    }

    /// Navigates via Concept A's 2-tier Command Deck (56px pillar dock + sub-tab strip).
    fn nav_to(h: &mut Harness<'_, App>, label: &str) {
        use egui_kittest::kittest::NodeT;
        let target_tab = NAV
            .iter()
            .find(|(_, _, key)| *key == label || crate::i18n::tr(key) == label)
            .map(|(t, _, _)| *t);

        if let Some(target) = target_tab {
            let pillar = target.pillar();
            if h.state().state.tab.pillar() != pillar || pillar == Pillar::Housecat {
                let pillar_label = match pillar {
                    Pillar::Monitor => "Monitor",
                    Pillar::Security => "Security Center",
                    Pillar::Optimize => "Toolkit & Optimizer",
                    Pillar::Governor => crate::i18n::tr("Governor"),
                    Pillar::Housecat => label,
                };
                h.get_all_by_role(egui::accesskit::Role::Button)
                    .find(|n| {
                        n.accesskit_node()
                            .label()
                            .is_some_and(|l| l.ends_with(pillar_label))
                    })
                    .unwrap_or_else(|| panic!("no pillar dock entry {pillar_label}"))
                    .click();
                h.run_steps(2);
            }
            if h.state().state.tab == target {
                return;
            }
        }

        h.get_all_by_role(egui::accesskit::Role::Button)
            .rfind(|n| {
                n.accesskit_node()
                    .label()
                    .is_some_and(|l| l.ends_with(label))
            })
            .unwrap_or_else(|| panic!("no navigation entry {label}"))
            .scroll_to_me();
        h.run_steps(2);
        h.get_all_by_role(egui::accesskit::Role::Button)
            .rfind(|n| {
                n.accesskit_node()
                    .label()
                    .is_some_and(|l| l.ends_with(label))
            })
            .unwrap_or_else(|| panic!("no navigation entry {label}"))
            .click();
    }

    fn describe_command(c: UiCommand) -> String {
        match c {
            UiCommand::Control { target, command } => format!("control {} {command:?}", target.pid),
            UiCommand::Inspect(t) => format!("inspect {}", t.pid),
            UiCommand::WaitChain(t) => format!("wait chain {}", t.pid),
            UiCommand::WhyAlive(t) => format!("why alive {}", t.pid),
            UiCommand::Modules(t) => format!("modules {}", t.pid),
            UiCommand::Security(t) => format!("security {:?}", t.as_ref().map(|t| t.pid)),
            UiCommand::Environment(t) => format!("environment {:?}", t.as_ref().map(|t| t.pid)),
            UiCommand::Handles(t) => format!("handles {:?}", t.as_ref().map(|t| t.pid)),
            UiCommand::Windows(t) => format!("windows {:?}", t.as_ref().map(|t| t.pid)),
            UiCommand::SwitchToWindow(t, handle) => {
                format!("switch to window {handle:#x} of {}", t.pid)
            }
            UiCommand::MemoryMap(t) => format!("memory map {:?}", t.as_ref().map(|t| t.pid)),
            UiCommand::Find(q) => format!("find {q:?}"),
            UiCommand::Threads(t) => format!("threads {:?}", t.as_ref().map(|t| t.pid)),
            UiCommand::CloseConnection { local, remote } => format!("close {local} {remote}"),
            UiCommand::Firewall { path, block } => format!("firewall {path} {block}"),
            UiCommand::Load(panel) => format!("load {panel:?}"),
            UiCommand::LoadHistory { hours } => format!("history {hours}"),
            UiCommand::SetStartup { entry, enabled } => {
                format!("startup {} {enabled}", entry.name)
            }
            UiCommand::LoadSeries { app, hours } => format!("series {app} {hours}"),
            UiCommand::LoadDeviceHistory { device, hours } => {
                format!("device history {device} {hours}")
            }
            UiCommand::Service { name, op } => format!("service {name} {op:?}"),
            UiCommand::SaveConfig { toml, .. } => format!("save config {}", toml.len()),
            UiCommand::SaveTelegram { config, .. } => format!("save telegram {}", config.enabled),
            UiCommand::TestTelegram { .. } => "test telegram".into(),
            UiCommand::SetCooling { channel, .. } => format!("cooling {channel}"),
            UiCommand::SetFrequency(request) => {
                format!("frequency {} {}", request.class, request.mhz)
            }
            UiCommand::RestoreFrequency => "restore frequency".into(),
            UiCommand::CreateDump(t) => format!("dump {}", t.pid),
            UiCommand::WatchExit(t) => format!("watch exit {}", t.pid),
            UiCommand::Session { id, op } => format!("session {id} {op:?}"),
            UiCommand::SendMessage { id, title, text } => format!("message {id} {title}: {text}"),
            UiCommand::RestartExplorer => "restart explorer".into(),
            UiCommand::OpenWindowsTaskManager => "open windows task manager".into(),
            UiCommand::OpenLocation(t) => format!("open {}", t.pid),
            UiCommand::Run { line, elevated } => format!("run {line} {elevated}"),
            UiCommand::RestartElevated => "restart elevated".into(),
            UiCommand::Notify(level, text) => format!("notify {level:?} {text}"),
            UiCommand::ConfigureGuiStartup(change) => format!("gui startup {change:?}"),
            UiCommand::TaskManager(enabled) => format!("task manager {enabled:?}"),
            UiCommand::CloseAlert(_, quiet) => format!("close alert {}", quiet.as_secs()),
            UiCommand::HoldAlert(_) => "hold alert".into(),
            UiCommand::CheckUpdate => "check update".into(),
            UiCommand::InstallUpdate(r) => format!("install update {}", r.tag),
            UiCommand::InstallPawnIo => "install pawnio".into(),
            UiCommand::TestSecurityNotification { quiet } => {
                format!("test security notification quiet={quiet}")
            }
            UiCommand::SecurityAction(action) => format!("security action {action:?}"),
        }
    }

    const KILL_CONFIG: &str = "dry_run = false\n\
        [[kill]]\nname = \"alpha.exe\"\ncmdline = \"vitest\"\ncpu_above = 50.0\nfor_secs = 60\n\
        [[kill]]\nname = \"beta.exe\"\ncmdline = \"never\"\n";

    #[test]
    fn the_welcome_guide_continues_to_the_overview() {
        // Opened again from Settings, as its button there does.
        let (mut h, _rx) = kill_app(Tab::Settings);
        h.state_mut().state.experience.guide = true;
        h.run_steps(2);
        h.get_by_label("Continue to overview").click();
        h.run_steps(2);
        assert_eq!(h.state().state.tab, Tab::Overview);
        assert!(!h.state().state.experience.guide);
    }

    #[test]
    fn disk_activity_is_asked_for_only_where_it_is_shown() {
        let (mut h, rx) = kill_app(Tab::Disks);
        let asked = |h: &mut Harness<'_, App>| {
            // Past the two-second refresh, so a new request would be due.
            h.state_mut().state.last_load.clear();
            h.run_steps(2);
            // All of them: an earlier frame may have sent it twice.
            let sent: Vec<String> = rx.try_iter().map(describe_command).collect();
            sent.iter().any(|c| c == "load DiskActivity")
        };
        assert!(asked(&mut h), "the drives overview shows it");
        h.state_mut().state.disks_locks = true;
        assert!(!asked(&mut h), "File owners does not");
        h.state_mut().state.disks_locks = false;
        h.state_mut().state.disks.start(
            &egui::Context::default(),
            std::path::Path::new(
                r"Z:
o-such-folder",
            ),
        );
        assert!(h.state().state.disks.analysis_open());
        assert!(!asked(&mut h), "an analysis does not");
    }

    fn kill_app(tab: Tab) -> (Harness<'static, App>, std::sync::mpsc::Receiver<UiCommand>) {
        let mut d = data();
        d.mode = Mode::Service {
            admin: true,
            verified: true,
        };
        d.config = Some(Ok(("config.toml".into(), KILL_CONFIG.into())));
        d.kill_list = wtm_policy::Config::from_toml(KILL_CONFIG).unwrap().kill;
        let snap = d.snapshot.clone().unwrap();
        for p in &snap.processes {
            let line = match p.pid {
                100 => "node node_modules/vitest/vitest.mjs run",
                _ => "something else",
            };
            d.command_lines.insert((p.pid, p.create_time), line.into());
        }
        let (backend, rx) = Backend::offline(d);
        let h = Harness::builder()
            .allow_missing_glyphs()
            .with_size([1400.0, 900.0])
            .build_eframe(move |_| App {
                backend,
                state: UiState {
                    tab,
                    ui_mode: UiMode::Advanced,
                    processes: {
                        let mut v = ProcessView::default();
                        v.mode = crate::processes::ViewMode::List;
                        v
                    },
                    ..Default::default()
                },
                tray: None,
                frames: Default::default(),
            });
        (h, rx)
    }

    #[test]
    fn users_are_signed_off_and_services_restarted_after_asking() {
        use egui_kittest::kittest::NodeT;
        let (mut h, rx) = kill_app(Tab::Users);
        h.state().backend.data().sessions = Some(Ok(vec![wtm_core::Session {
            id: 3,
            station: "RDP-Tcp#1".into(),
            user: "guest".into(),
            domain: "DESK".into(),
            state: wtm_core::SessionState::Active,
        }]));
        let sent = |h: &mut Harness<'_, App>| {
            h.run_steps(2);
            rx.try_iter().map(describe_command).collect::<Vec<_>>()
        };
        sent(&mut h);
        h.get_by_label("Sign off").click();
        h.run_steps(2);
        assert!(
            sent(&mut h).iter().all(|c| !c.starts_with("session")),
            "asks first"
        );
        assert!(h.query_by_label_contains("unsaved work is lost").is_some());
        h.get_all_by_label("Sign off").last().unwrap().click();
        assert!(sent(&mut h).contains(&"session 3 SignOff".to_owned()));

        h.get_by_label("Disconnect").click();
        h.run_steps(2);
        h.get_by_label("Cancel").click();
        assert!(sent(&mut h).iter().all(|c| !c.starts_with("session")));
        assert!(h.state().state.confirm_session.is_none());

        // Task Manager's Send message: written first, sent without waiting.
        h.get_by_label("RDP-Tcp#1").click_secondary();
        h.run_steps(2);
        h.get_by_label("Send message…").click();
        h.run_steps(2);
        assert!(h.state().state.compose_message.is_some());
        assert!(h.query_by_label_contains("To DESK").is_some());
        assert!(
            h.get_by_label("Send now").accesskit_node().is_disabled(),
            "no text yet"
        );
        h.state_mut().state.compose_message.as_mut().unwrap().3 = "Back in 5".into();
        h.run_steps(2);
        h.get_by_label("Send now").click();
        let commands = sent(&mut h);
        assert!(
            commands
                .iter()
                .any(|c| c.starts_with("message 3 ") && c.ends_with(": Back in 5")),
            "{commands:?}"
        );
        assert!(h.state().state.compose_message.is_none());
    }

    #[test]
    fn panic_button_ends_the_kill_list_after_one_confirmation() {
        let (mut h, rx) = kill_app(Tab::Processes);
        let sent = |h: &mut Harness<'_, App>| {
            h.run_steps(2);
            rx.try_iter().map(describe_command).collect::<Vec<_>>()
        };
        sent(&mut h);
        h.get_by_label("🚨 Panic").click();
        h.run_steps(2);
        // alpha.exe runs vitest and alpha-child.exe was started by it.
        assert!(h.query_by_label("  └ alpha-child.exe").is_some());
        h.get_by_label("End 2 processes now").click();
        let s = sent(&mut h);
        assert_eq!(s, ["control 100 Kill", "control 101 Kill"]);
        assert!(!h.state().state.panic);

        // The shortcut opens it too; Cancel ends nothing.
        h.key_press_modifiers(
            egui::Modifiers::COMMAND | egui::Modifiers::SHIFT,
            egui::Key::K,
        );
        h.run_steps(2);
        assert!(h.state().state.panic);
        h.get_by_label("Cancel").click();
        assert!(sent(&mut h).iter().all(|c| !c.contains("Kill")));
        assert!(!h.state().state.panic);

        // Nothing running: it says so.
        h.state().backend.data().command_lines.clear();
        h.state_mut().state.panic = true;
        h.run_steps(2);
        assert!(
            h.query_by_label("Nothing on the kill list is running right now.")
                .is_some()
        );
        h.get_by_label("Close").click();
        h.run_steps(2);
        assert!(!h.state().state.panic);
    }

    #[test]
    fn kill_list_tab_lists_adds_edits_and_removes_entries() {
        let (mut h, rx) = kill_app(Tab::KillList);
        let saved = |h: &mut Harness<'_, App>| {
            h.run_steps(2);
            rx.try_iter().find_map(|c| match c {
                UiCommand::SaveConfig { toml: t, .. } => {
                    Some(wtm_policy::Config::from_toml(&t).unwrap())
                }
                _ => None,
            })
        };
        h.run_steps(2);
        assert!(h.query_by_label("alpha.exe running \"vitest\"").is_some());
        assert!(
            h.query_by_label("automatically after 60 s at 50% CPU or more")
                .is_some()
        );
        assert!(h.query_by_label("only with the panic button").is_some());
        h.get_by_label("🚨 Panic: end 2 processes now").click();
        h.run_steps(2);
        assert!(h.state().state.panic);
        h.get_by_label("Cancel").click();
        h.run_steps(2);

        // A new entry; the preview shows what it matches.
        let inputs =
            |h: &Harness<'_, App>| h.get_all_by_role(egui::accesskit::Role::TextInput).count();
        assert_eq!(inputs(&h), 2);
        h.get_all_by_role(egui::accesskit::Role::TextInput)
            .next()
            .unwrap()
            .click();
        h.run_steps(1);
        h.get_all_by_role(egui::accesskit::Role::TextInput)
            .next()
            .unwrap()
            .type_text("beta.exe");
        h.run_steps(2);
        assert!(
            h.query_by_label("Matches 1 running now: beta.exe (200)")
                .is_some()
        );
        h.get_by_label("only while the PC is above").click();
        h.get_by_label("Also end the processes it started").click();
        h.run_steps(1);
        h.get_by_label("Add entry").click();
        let c = saved(&mut h).expect("saved");
        assert_eq!(c.kill.len(), 3);
        let added = &c.kill[2];
        assert_eq!(added.name, "beta.exe");
        assert_eq!(added.cpu_above, Some(50.0));
        assert_eq!(added.system_cpu_above, Some(85.0));
        assert!(!added.tree && added.cmdline.is_none());

        // Edit the first entry in place.
        h.get_all_by_label("Edit").next().unwrap().click();
        h.run_steps(2);
        assert!(h.query_by_label("Change entry").is_some());
        h.get_by_label("End it automatically at").click();
        h.run_steps(1);
        h.get_by_label("Save entry").click();
        let c = saved(&mut h).expect("saved");
        assert_eq!(c.kill.len(), 2);
        assert_eq!(c.kill[0].name, "alpha.exe");
        assert_eq!(c.kill[0].cpu_above, None, "now panic button only");

        // Cancel an edit, then remove the second entry.
        h.get_all_by_label("Edit").nth(1).unwrap().click();
        h.run_steps(2);
        h.get_by_label("Cancel").click();
        h.run_steps(2);
        assert!(h.query_by_label("Add to the kill list").is_some());
        h.get_all_by_label("Remove").nth(1).unwrap().click();
        let c = saved(&mut h).expect("saved");
        assert_eq!(c.kill.len(), 1);
        assert_eq!(c.kill[0].name, "alpha.exe");

        // Invalid input is explained, not saved.
        h.get_all_by_role(egui::accesskit::Role::TextInput)
            .nth(1)
            .unwrap()
            .click();
        h.run_steps(1);
        h.get_all_by_role(egui::accesskit::Role::TextInput)
            .nth(1)
            .unwrap()
            .type_text("vitest");
        h.run_steps(1);
        h.get_by_label("Add entry").click();
        h.run_steps(2);
        assert!(h.query_by_label("name must not be empty").is_some());
    }

    #[test]
    fn add_to_kill_list_from_a_process_and_states_without_a_config() {
        let (mut h, _rx) = kill_app(Tab::Processes);
        h.run_steps(2);
        h.get_by_label("beta.exe").click_secondary();
        h.run_steps(2);
        h.get_by_label("Add to kill list…").scroll_to_me();
        h.run_steps(3);
        h.get_by_label("Add to kill list…").click();
        h.run_steps(3);
        assert_eq!(h.state().state.tab, Tab::KillList);
        assert!(
            h.query_by_label("Matches 1 running now: beta.exe (200)")
                .is_some()
        );

        // Read-only, loading and broken configuration.
        h.state().backend.data().mode = Mode::Service {
            admin: false,
            verified: true,
        };
        h.run_steps(2);
        assert!(
            h.query_by_label("Run TaskCat as administrator to change the kill list.")
                .is_some()
        );
        h.state().backend.data().config = Some(Err("no service".into()));
        h.run_steps(2);
        assert!(h.query_by_label("no service").is_some());
        h.get_by_label("Retry").click();
        h.run_steps(2);
        h.state().backend.data().config = None;
        h.state().backend.data().kill_list.clear();
        h.run_steps(2);
        assert!(
            h.query_by_label("🚨 Panic").is_none(),
            "no kill list, no button"
        );
    }

    #[test]
    fn without_the_service_calming_spares_the_window_in_front() {
        let mut d = data();
        d.mode = Mode::Local;
        // No service status to name the app in front; the window's PID does.
        d.status = None;
        d.foreground_pid = Some(100);
        d.alert_watch.active = Some(crate::alert::Alert {
            cpu: 97.0,
            started: Instant::now(),
        });
        let (backend, rx) = Backend::offline(d);
        let mut h = Harness::builder()
            .allow_missing_glyphs()
            .with_size([1400.0, 900.0])
            .build_eframe(|_| App {
                backend,
                state: UiState {
                    tab: Tab::Processes,
                    ..Default::default()
                },
                tray: None,
                frames: Default::default(),
            });
        h.run_steps(2);
        rx.try_iter().for_each(drop);
        h.get_by_label("⚡ Calm them all down").click();
        h.run_steps(2);
        let sent: Vec<_> = rx.try_iter().map(describe_command).collect();
        assert_eq!(
            sent,
            [
                "control 101 EcoQos(On)",
                "control 101 Priority(BelowNormal)"
            ]
        );
    }

    #[test]
    fn cpu_alert_offers_quick_fixes_and_closes() {
        let mut d = data();
        d.mode = Mode::Service {
            admin: true,
            verified: true,
        };
        d.config = Some(Ok(("config.toml".into(), "dry_run = true\n".into())));
        d.alert_watch.active = Some(crate::alert::Alert {
            cpu: 97.0,
            started: Instant::now(),
        });
        let (backend, rx) = Backend::offline(d);
        let mut h = Harness::builder()
            .allow_missing_glyphs()
            .with_size([1400.0, 900.0])
            .build_eframe(|_| App {
                backend,
                state: UiState {
                    tab: Tab::Processes,
                    ..Default::default()
                },
                tray: None,
                frames: Default::default(),
            });
        let sent = |h: &mut Harness<'_, App>| {
            h.run_steps(2);
            rx.try_iter().map(describe_command).collect::<Vec<_>>()
        };
        sent(&mut h);
        assert!(
            h.query_by_label("⚠ Your PC is overloaded: CPU 97%")
                .is_some()
        );
        // alpha.exe is in the foreground (see `data`), so only its child is
        // calmed; System is protected and beta.exe is idle.
        h.get_by_label("⚡ Calm them all down").click();
        assert_eq!(
            sent(&mut h),
            [
                "control 101 EcoQos(On)",
                "control 101 Priority(BelowNormal)"
            ]
        );
        h.get_all_by_label("Efficiency mode")
            .next()
            .unwrap()
            .click();
        assert_eq!(
            sent(&mut h),
            [
                "control 100 EcoQos(On)",
                "control 100 Priority(BelowNormal)"
            ]
        );
        h.get_all_by_label("Limit to 1 core")
            .next()
            .unwrap()
            .click();
        let s = sent(&mut h);
        assert_eq!(s.len(), 1);
        assert!(
            s[0].starts_with("control 100 Limit(Limits { cpu_percent: Some(12.5)"),
            "{s:?}"
        );
        h.get_all_by_label("Pause").next().unwrap().click();
        assert_eq!(sent(&mut h), ["control 100 Suspend"]);

        // Automatic protection can be switched on right here.
        h.get_by_label("Turn it on").click();
        let s = sent(&mut h);
        assert!(s.iter().any(|c| c.starts_with("save config")), "{s:?}");
        // Not from an invalid file: the button says why instead of doing
        // nothing.
        let valid = h.state().backend.data().config.clone();
        h.state().backend.data().config =
            Some(Ok(("config.toml".into(), "dry_run = maybe".into())));
        h.run_steps(2);
        {
            use egui_kittest::kittest::NodeT;
            assert!(h.get_by_label("Turn it on").accesskit_node().is_disabled());
        }
        h.state().backend.data().config = valid;
        h.run_steps(2);

        h.get_by_label("Snooze for 1 hour").click();
        assert_eq!(sent(&mut h), ["close alert 3600"]);
        h.get_by_label("Turn off these alerts").click();
        assert_eq!(sent(&mut h), ["close alert 300"]);
        assert!(!h.state().state.alerts.enabled);

        // End asks first.
        h.get_all_by_label("End").next().unwrap().click();
        h.run_steps(2);
        assert!(h.state().state.confirm_many.is_some());

        // Once closed by the backend, the dialog is gone.
        h.state().backend.data().alert_watch.active = None;
        h.state_mut().state.confirm_many = None;
        h.run_steps(2);
        assert!(h.query_by_label("Snooze for 1 hour").is_none());
    }

    #[test]
    fn update_bar_offers_the_new_version() {
        use crate::backend::UpdateState;
        let release = |tag: &str, msi: bool| wtm_core::update::Release {
            version: (99, 1, 0),
            tag: tag.into(),
            page: "https://example.invalid/r".into(),
            msi: msi.then(|| ("https://x/a.msi".into(), "https://x/a.sha256".into())),
        };
        let mut d = data();
        d.update = UpdateState::Available(release("v99.1.0", true));
        d.installable = true;
        let (backend, rx) = Backend::offline(d);
        let mut h = Harness::builder()
            .allow_missing_glyphs()
            .with_size([1400.0, 900.0])
            .build_eframe(|_| App {
                backend,
                state: UiState::default(),
                tray: None,
                frames: Default::default(),
            });
        let sent = |h: &mut Harness<'_, App>| {
            h.run_steps(2);
            rx.try_iter().map(describe_command).collect::<Vec<_>>()
        };
        let s = sent(&mut h);
        assert!(
            s.contains(&"check update".to_owned()),
            "checked at start: {s:?}"
        );
        assert!(
            h.query_by_label_contains("TaskCat 99.1.0 is available (you have")
                .is_some()
        );
        h.get_by_label("Update now").click();
        assert_eq!(sent(&mut h), ["install update v99.1.0"]);
        assert!(h.state().state.update_started);

        // Installing shows progress, a failure says why.
        h.state().backend.data().update = UpdateState::Installing(release("v99.1.0", true));
        h.run_steps(2);
        assert!(
            h.query_by_label_contains("Downloading and verifying TaskCat 99.1.0")
                .is_some()
        );
        h.state().backend.data().update = UpdateState::Failed("checksum mismatch".into());
        h.run_steps(2);
        assert!(
            h.query_by_label("The update failed: checksum mismatch")
                .is_some()
        );
        h.get_by_label("Dismiss").click();
        h.run_steps(2);
        assert!(h.query_by_label_contains("The update failed").is_none());

        // Not installed with the installer: no automatic update button or external link.
        h.state().backend.data().installable = false;
        h.state().backend.data().update = UpdateState::Available(release("v99.1.0", true));
        h.run_steps(2);
        assert!(h.query_by_label("Update now").is_none());
        assert!(h.query_by_label("Download").is_none());
        assert!(h.query_by_label("Install via MSI to enable automatic updates").is_some());
        // Skip remembers the version; Later hides it for this run.
        h.get_by_label("Skip this version").click();
        h.run_steps(2);
        assert_eq!(h.state().state.skip_version.as_deref(), Some("v99.1.0"));
        assert!(h.query_by_label_contains("is available").is_none());
        h.state().backend.data().update = UpdateState::Available(release("v99.2.0", false));
        h.run_steps(2);
        assert!(h.query_by_label_contains("is available").is_some());
        h.get_by_label("Later").click();
        h.run_steps(2);
        assert!(h.query_by_label_contains("is available").is_none());

        // About does not point at a bar that is not there, and brings it
        // back on request.
        h.state_mut().state.tab = Tab::About;
        h.run_steps(2);
        assert!(
            h.query_by_label_contains("see the bar at the top")
                .is_none()
        );
        assert!(h.query_by_label("Version 99.1.0 is available.").is_some());
        h.get_by_label("Show the update").click();
        h.run_steps(2);
        assert!(!h.state().state.update_later);
        assert!(
            h.query_by_label_contains("is available (you have")
                .is_some()
        );

        // About checks on request.
        h.state_mut().state.tab = Tab::About;
        h.run_steps(2);
        sent(&mut h);
        h.get_by_label("Check for updates").click();
        assert_eq!(sent(&mut h), ["check update"]);
        h.state().backend.data().update = UpdateState::Checking;
        h.run_steps(2);
        assert!(h.query_by_label("Checking for updates…").is_some());
    }

    #[test]
    fn update_prompt_checks_every_five_minutes_and_installs_on_confirm() {
        use crate::backend::UpdateState;
        assert_eq!(UPDATE_CHECK_EVERY, Duration::from_secs(2 * 60));
        assert_eq!(
            wtm_core::update::LATEST_URL,
            "https://api.github.com/repos/bellja96/housecat-taskman/releases/latest"
        );
        let release = wtm_core::update::Release {
            version: (99, 2, 0),
            tag: "v99.2.0".into(),
            page: "https://github.com/bellja96/housecat-taskman/releases/tag/v99.2.0".into(),
            msi: Some((
                "https://github.com/bellja96/housecat-taskman/releases/download/v99.2.0/HousecatTaskMan-99.2.0-x64.msi".into(),
                "https://github.com/bellja96/housecat-taskman/releases/download/v99.2.0/HousecatTaskMan-99.2.0-x64.msi.sha256".into(),
            )),
        };
        let mut d = data();
        d.update = UpdateState::Available(release);
        d.installable = true;
        let (backend, rx) = Backend::offline(d);
        let mut h = Harness::builder()
            .allow_missing_glyphs()
            .with_size([1400.0, 900.0])
            .build_eframe(|_| App {
                backend,
                state: UiState::default(),
                tray: None,
                frames: Default::default(),
            });
        h.run_steps(2);
        let cmds: Vec<_> = rx.try_iter().map(describe_command).collect();
        assert!(
            cmds.contains(&"install update v99.2.0".to_owned()),
            "{cmds:?}"
        );
        assert!(h.state().state.update_started);
        assert_eq!(
            h.state().state.update_prompt_dismissed_tag.as_deref(),
            Some("v99.2.0")
        );
        h.run_steps(2);
        let repeat: Vec<_> = rx.try_iter().map(describe_command).collect();
        assert!(
            !repeat.contains(&"install update v99.2.0".to_owned()),
            "must not start duplicate install for the same release: {repeat:?}"
        );
    }

    #[test]
    fn about_opens_the_support_bundle_and_closes_it() {
        let (backend, _rx) = Backend::offline(data());
        let mut h = Harness::builder()
            .allow_missing_glyphs()
            .with_size([1400.0, 900.0])
            .build_eframe(|_| App {
                backend,
                state: UiState {
                    tab: Tab::About,
                    ..Default::default()
                },
                tray: None,
                frames: Default::default(),
            });
        h.run_steps(2);
        // Below the release notes.
        h.get_by_label("Export support bundle…").scroll_to_me();
        h.run_steps(20);
        h.get_by_label("Export support bundle…").click();
        h.run_steps(2);
        let text = h
            .state()
            .state
            .support_bundle
            .as_ref()
            .unwrap()
            .text()
            .to_owned();
        assert!(text.starts_with("TaskCat support bundle"), "{text}");
        assert!(text.contains("TaskCat diagnostic information"), "{text}");
        assert!(text.contains("Engine: "), "{text}");
        // Shown as it will be saved.
        assert!(
            h.query_by_label_contains("== Recent warnings and errors")
                .is_some()
        );
        h.get_by_label("Close").click();
        h.run_steps(2);
        assert!(h.state().state.support_bundle.is_none());
    }

    #[test]
    fn closing_the_window_hides_it_to_the_tray_setting() {
        let (backend, _rx) = Backend::offline(data());
        let mut h = Harness::builder()
            .allow_missing_glyphs()
            .with_size([1400.0, 900.0])
            .build_eframe(|_| App {
                backend,
                state: UiState {
                    tab: Tab::Settings,
                    ..Default::default()
                },
                tray: None,
                frames: Default::default(),
            });
        h.run_steps(2);
        assert!(h.query_by_label("This window").is_some());
        assert!(!h.state().state.alerts.enabled, "calm alerts default to off");
        h.get_by_label("Pop up when the CPU stays above").click();
        h.run_steps(2);
        assert!(h.state().state.alerts.enabled);
        assert!(h.state().backend.data().alert_watch.settings.enabled);
        h.get_by_label("Pop up when the CPU stays above").click();
        h.get_by_label("Keep running in the tray when the window is closed (always on)")
            .click();
        h.run_steps(2);
        let st = &h.state().state;
        assert!(!st.alerts.enabled && st.tray_on_close);
        assert!(
            !h.state().backend.data().alert_watch.settings.enabled,
            "the backend follows the setting"
        );
        assert!(st.autostart.is_some(), "read once from the registry");
    }

    #[test]
    fn run_new_task_and_restart_as_administrator() {
        let (backend, rx) = Backend::offline(data());
        let mut h = Harness::builder()
            .allow_missing_glyphs()
            .with_size([1400.0, 900.0])
            .build_eframe(|_| App {
                backend,
                state: UiState::default(),
                tray: None,
                frames: Default::default(),
            });
        h.run_steps(2);
        let sent = |h: &mut Harness<'_, App>| {
            h.run_steps(3);
            rx.try_iter().map(describe_command).collect::<Vec<_>>()
        };
        // The Overview loads the configuration first.
        sent(&mut h);

        h.get_by_label("Restart as administrator").click();
        assert_eq!(sent(&mut h), ["restart elevated"]);

        // Cancel closes the dialog without running anything.
        h.get_by_role_and_label(egui::accesskit::Role::Button, "Run new task")
            .click();
        h.run_steps(2);
        assert!(h.get_all_by_label("Run new task").count() >= 2);
        h.get_by_label("Cancel").click();
        assert!(sent(&mut h).is_empty());
        assert!(h.state().state.run_task.is_none());

        // Typing and Enter runs it; the checkbox asks for elevation.
        h.get_by_role_and_label(egui::accesskit::Role::Button, "Run new task")
            .click();
        h.run_steps(2);
        h.get_by_label("Create this task with administrator rights")
            .click();
        h.run_steps(2);
        h.get_by_role(egui::accesskit::Role::TextInput).click();
        h.run_steps(2);
        h.get_by_role(egui::accesskit::Role::TextInput)
            .type_text("  notepad a.txt ");
        h.run_steps(2);
        h.key_press(egui::Key::Enter);
        assert_eq!(sent(&mut h), ["run notepad a.txt true"]);
        assert!(h.state().state.run_task.is_none());

        // The Run button works too; elevated GUIs hide the restart button.
        h.state().backend.data().elevated = true;
        // Without the restart button the actions move right.
        h.run_steps(2);
        h.get_by_role_and_label(egui::accesskit::Role::Button, "Run new task")
            .click();
        h.run_steps(2);
        h.get_by_role(egui::accesskit::Role::TextInput)
            .type_text("cmd");
        h.run_steps(2);
        h.get_by_label("Run").click();
        assert_eq!(sent(&mut h), ["run cmd false"]);
        assert!(h.query_by_label("Restart as administrator").is_none());
    }

    #[test]
    fn established_ipv4_connections_can_be_closed_from_the_network_tab() {
        let mut d = data();
        let established = wtm_core::Connection {
            protocol: wtm_core::Protocol::Tcp,
            local: "10.0.0.5:51000".parse().unwrap(),
            remote: Some("93.184.216.34:443".parse().unwrap()),
            state: Some(wtm_core::TcpState::Established),
            pid: 100,
        };
        assert!(views::closable(&established).is_some());
        let listening = wtm_core::Connection {
            remote: None,
            state: Some(wtm_core::TcpState::Listen),
            ..established.clone()
        };
        assert!(views::closable(&listening).is_none());
        let v6 = wtm_core::Connection {
            local: "[::1]:51000".parse().unwrap(),
            remote: Some("[::1]:443".parse().unwrap()),
            ..established.clone()
        };
        assert!(views::closable(&v6).is_none());

        d.connections = Some(Ok(vec![established, listening]));
        let (backend, rx) = Backend::offline(d);
        let mut h = Harness::builder()
            .allow_missing_glyphs()
            .with_size([1400.0, 900.0])
            .build_eframe(|_| App {
                backend,
                state: UiState {
                    tab: Tab::Network,
                    check_updates: false,
                    ..Default::default()
                },
                tray: None,
                frames: Default::default(),
            });
        h.run_steps(2);
        assert_eq!(
            h.get_all_by_label("Close").count(),
            1,
            "only the open IPv4 one"
        );
        h.get_by_label("Close").click();
        h.run_steps(2);
        let sent: Vec<String> = rx.try_iter().map(describe_command).collect();
        assert!(
            sent.contains(&"close 10.0.0.5:51000 93.184.216.34:443".to_owned()),
            "{sent:?}"
        );
    }

    #[test]
    fn threads_panel_lists_busiest_threads_first_and_can_be_hidden() {
        use crate::threads_view::{ThreadRow, ThreadsPanel};
        use egui_kittest::kittest::NodeT;
        let row = |tid: u32, cpu: f32, state: u32, wait: u32, start: Option<&str>| ThreadRow {
            tid,
            create_time: 1,
            cpu_percent: cpu,
            cpu_time: 12_345_000_000,
            context_switches: 1_500,
            switch_delta: 7,
            priority: 10,
            base_priority: 8,
            state,
            wait_reason: wait,
            start: start.map(str::to_owned),
        };
        let mut d = data();
        let alpha = ProcessRef::from(&crate::ui_tests::proc(100, 0, "alpha.exe", 20.0));
        let mut panel = ThreadsPanel::new(alpha.clone());
        panel.read = true;
        panel.rows = vec![
            row(11, 0.0, 5, 15, Some("ntdll.dll+0x2a3c0")),
            row(12, 12.5, 2, 0, Some("alpha.exe+0x1f00")),
            row(13, 0.0, 5, 6, None),
        ];
        d.threads = Some(panel);
        let (backend, rx) = Backend::offline(d);
        let mut h = Harness::builder()
            .allow_missing_glyphs()
            .with_size([1400.0, 900.0])
            .build_eframe(|_| App {
                backend,
                state: UiState {
                    tab: Tab::Processes,
                    check_updates: false,
                    ..Default::default()
                },
                tray: None,
                frames: Default::default(),
            });
        h.state_mut().state.processes.selected = Some(alpha);
        h.run_steps(2);
        assert!(h.query_by_label("Threads (3)").is_some());
        for text in [
            "alpha.exe+0x1f00",
            "ntdll.dll+0x2a3c0",
            "12.50%",
            "Running",
            "Waiting",
            "10 (8)",
            "+7",
        ] {
            assert!(
                h.query_all_by_label_contains(text).next().is_some(),
                "{text}"
            );
        }
        // A waiting thread says what for on hover.
        h.get_all_by_label("Waiting").next().unwrap().hover();
        h.run();
        assert!(h.query_by_label_contains("Wait reason: Wr").is_some());
        // The busiest thread is listed first.
        let y = |l: &str| h.get_by_label(l).rect().min.y;
        assert!(y("12") < y("11"));
        // The panel is drawn for this process, so its button is off.
        // (The table's Threads column header is a button too.)
        assert!(
            h.get_all_by_role_and_label(egui::accesskit::Role::Button, "Threads")
                .any(|n| n.accesskit_node().is_disabled())
        );
        h.get_by_label("Hide threads").click();
        h.run_steps(2);
        assert!(
            rx.try_iter()
                .map(describe_command)
                .any(|c| c == "threads None")
        );
        // Without the panel, the button asks for this process's threads.
        h.state().backend.data().threads = None;
        h.run_steps(2);
        h.get_all_by_role_and_label(egui::accesskit::Role::Button, "Threads")
            .find(|n| !n.rect().is_negative() && n.rect().min.x > 900.0)
            .unwrap()
            .click();
        h.run_steps(2);
        assert!(
            rx.try_iter()
                .map(describe_command)
                .any(|c| c == "threads Some(100)")
        );
    }

    #[test]
    fn inspector_lists_wider_than_the_panel_offer_their_hidden_columns() {
        use crate::threads_view::{ThreadRow, ThreadsPanel};
        let row = |tid: u32| ThreadRow {
            tid,
            create_time: 1,
            cpu_percent: 1.0,
            cpu_time: 12_345_000_000,
            context_switches: 1_500,
            switch_delta: 7,
            priority: 10,
            base_priority: 8,
            state: 5,
            wait_reason: 15,
            start: Some("ntdll.dll+0x2a3c0".into()),
        };
        let mut d = data();
        let alpha = ProcessRef::from(&crate::ui_tests::proc(100, 0, "alpha.exe", 20.0));
        let mut panel = ThreadsPanel::new(alpha.clone());
        panel.read = true;
        panel.rows = (11..15).map(row).collect();
        d.threads = Some(panel);
        let (backend, _rx) = Backend::offline(d);
        // The narrowest window: the inspector at its narrowest beside the
        // table, and tall enough to show the threads.
        let mut h = Harness::builder()
            .allow_missing_glyphs()
            .with_size([820.0, 1600.0])
            .build_eframe(|_| App {
                backend,
                state: UiState {
                    tab: Tab::Processes,
                    check_updates: false,
                    ..Default::default()
                },
                tray: None,
                frames: Default::default(),
            });
        h.state_mut().state.processes.selected = Some(alpha);
        h.run_steps(3);
        let inspector_left = h.get_by_label("Resize panel").rect().center().x;
        let more = h
            .get_all_by_label("More columns")
            .find(|n| n.rect().min.x > inspector_left)
            .expect("the threads list offers its hidden columns");
        let state = |h: &Harness<'_, App>| {
            h.get_all_by_label("Waiting")
                .map(|n| n.rect().min.x)
                .fold(f32::MAX, f32::min)
        };
        let before = state(&h);
        more.click();
        h.run_steps(3);
        assert!(state(&h) < before - 20.0, "{before} -> {}", state(&h));
        assert!(
            h.query_all_by_label("More columns")
                .all(|n| n.rect().min.x <= inspector_left),
            "scrolled to its last column"
        );
    }

    /// How many lists in the inspector, right of its resize handle, offer
    /// columns they hide.
    fn inspector_more_columns(h: &Harness<'_, App>) -> usize {
        let left = h.get_by_label("Resize panel").rect().center().x;
        h.query_all_by_label("More columns")
            .filter(|n| n.rect().min.x > left)
            .count()
    }

    /// The narrowest window, with `alpha` (PID 100) selected so the inspector
    /// sits at its narrowest beside the table, tall enough for its lists.
    fn narrow_inspector(d: Data) -> Harness<'static, App> {
        let alpha = ProcessRef::from(&crate::ui_tests::proc(100, 0, "alpha.exe", 20.0));
        let (backend, _rx) = Backend::offline(d);
        let mut h = Harness::builder()
            .allow_missing_glyphs()
            .with_size([820.0, 1600.0])
            .build_eframe(|_| App {
                backend,
                state: UiState {
                    tab: Tab::Processes,
                    check_updates: false,
                    ..Default::default()
                },
                tray: None,
                frames: Default::default(),
            });
        h.state_mut().state.processes.selected = Some(alpha);
        h.run_steps(3);
        h
    }

    #[test]
    fn inspector_lists_of_a_single_row_still_offer_their_hidden_columns() {
        use crate::threads_view::{ThreadRow, ThreadsPanel};
        use wtm_core::control::{
            Account, Allocation, HandleInfo, HandleReport, MemoryKind, MemoryMap, TokenGroup,
            TokenPrivilege, TokenReport, Usage, WindowInfo,
        };
        // A list of one row is only as tall as the button that shows only its
        // chevron: it still says the row goes on, and scrolls to it.
        fn offers(mut h: Harness<'static, App>, list: &str, first: &str, by: f32) {
            assert_eq!(
                inspector_more_columns(&h),
                1,
                "{list} offers its hidden columns"
            );
            let left = h.get_by_label("Resize panel").rect().center().x;
            let x = |h: &Harness<'_, App>| h.get_by_label(first).rect().min.x;
            let before = x(&h);
            h.get_all_by_label("More columns")
                .find(|n| n.rect().min.x > left)
                .unwrap()
                .click();
            h.run_steps(3);
            assert!(x(&h) < before - by, "{list}: {before} -> {}", x(&h));
        }
        let alpha = ProcessRef::from(&crate::ui_tests::proc(100, 0, "alpha.exe", 20.0));
        let long = r"C:\Program Files\Contoso Analytics\Enterprise Suite\Shared Components\telemetry-pipeline-cache.dat";

        let mut d = data();
        d.handles = Some((
            alpha.clone(),
            Some(Ok(crate::handles_view::HandleList::from(HandleReport {
                total: 1,
                handles: vec![HandleInfo {
                    value: 0x1A4,
                    kind: "File".into(),
                    name: Some(long.into()),
                    access: 0x0012_0089,
                }],
                can_name: true,
                names_incomplete: false,
            }))),
        ));
        offers(narrow_inspector(d), "Handles", "0x1A4", 100.0);

        let mut d = data();
        d.windows = Some((
            alpha.clone(),
            Some(Ok(crate::windows_view::WindowList::from(vec![
                WindowInfo {
                    handle: 0x20,
                    tid: 900,
                    title: long.into(),
                    class: "AlphaMain".into(),
                    visible: true,
                    minimized: false,
                    hung: false,
                },
            ]))),
        ));
        offers(narrow_inspector(d), "Windows", "Switch to", 100.0);

        let group = r"CONTOSO-ENTERPRISE\Contractors of the northern region with read access to shared reports";
        let mut d = data();
        d.security = Some((
            alpha.clone(),
            Some(Ok(TokenReport {
                user: Account {
                    sid: "S-1-5-21-1-2-3-1001".into(),
                    name: Some(r"PC\ada".into()),
                },
                session: 3,
                app_container: false,
                groups: vec![TokenGroup {
                    account: Account {
                        sid: "S-1-5-21-1-2-3-513".into(),
                        name: Some(group.into()),
                    },
                    attributes: 0x7,
                }],
                privileges: Vec::new(),
            })),
        ));
        offers(narrow_inspector(d), "Security groups", group, 100.0);

        // The longest name Windows gives a privilege runs past the inspector
        // on its own; the common ones fit.
        let privileges = |names: &[&str]| {
            let mut d = data();
            d.security = Some((
                alpha.clone(),
                Some(Ok(TokenReport {
                    user: Account {
                        sid: "S-1-5-21-1-2-3-1001".into(),
                        name: Some(r"PC\ada".into()),
                    },
                    session: 3,
                    app_container: false,
                    groups: Vec::new(),
                    privileges: names
                        .iter()
                        .map(|&name| TokenPrivilege {
                            name: name.into(),
                            description: None,
                            attributes: 0,
                        })
                        .collect(),
                })),
            ));
            narrow_inspector(d)
        };
        let h = privileges(&["SeShutdownPrivilege", "SeChangeNotifyPrivilege"]);
        assert!(h.query_by_label("SeShutdownPrivilege").is_some());
        assert_eq!(inspector_more_columns(&h), 0, "common privileges fit");
        let longest = "SeDelegateSessionUserImpersonatePrivilege";
        offers(privileges(&[longest]), "Security privileges", longest, 20.0);

        let mut d = data();
        d.environment = Some((
            alpha.clone(),
            Some(Ok(crate::backend::Variables(vec![(
                "Path".into(),
                r"C:\Windows\system32;".repeat(8),
            )]))),
        ));
        offers(narrow_inspector(d), "Environment", "Path", 100.0);

        let mut d = data();
        let mut panel = ThreadsPanel::new(alpha.clone());
        panel.read = true;
        panel.rows = vec![ThreadRow {
            tid: 11,
            create_time: 1,
            cpu_percent: 1.0,
            cpu_time: 12_345_000_000,
            context_switches: 1_500,
            switch_delta: 7,
            priority: 10,
            base_priority: 8,
            state: 5,
            wait_reason: 15,
            start: Some("ntdll.dll+0x2a3c0".into()),
        }];
        d.threads = Some(panel);
        offers(narrow_inspector(d), "Threads", "ntdll.dll+0x2a3c0", 20.0);

        // A thread's stack high in the address space: its name is cut.
        let mut d = data();
        d.memory_map = Some((
            alpha,
            Some(Ok(crate::memory_map_view::MemoryList::from(MemoryMap {
                allocations: vec![Allocation {
                    base: 0x7FF6_0000_0000,
                    kind: MemoryKind::Private,
                    reserved: 4 << 20,
                    committed: 1 << 20,
                    regions: 2,
                    protection: 0x04,
                    executable: false,
                    name: None,
                    usage: vec![Usage::Stack {
                        tid: 5120,
                        wow64: false,
                    }],
                }],
                ..MemoryMap::default()
            }))),
        ));
        offers(narrow_inspector(d), "Memory map", "RW", 20.0);
    }

    #[test]
    fn memory_map_wider_than_the_inspector_offers_its_hidden_columns() {
        use wtm_core::control::{Allocation, MemoryKind, MemoryMap, Usage};
        let allocation = |base: u64, name: &str| Allocation {
            base,
            kind: MemoryKind::Image,
            reserved: 4 << 20,
            committed: 1 << 20,
            regions: 2,
            protection: 0x20,
            executable: true,
            name: Some(name.into()),
            usage: Vec::new(),
        };
        let mut d = data();
        let alpha = ProcessRef::from(&crate::ui_tests::proc(100, 0, "alpha.exe", 20.0));
        d.memory_map = Some((
            alpha.clone(),
            Some(Ok(crate::memory_map_view::MemoryList::from(MemoryMap {
                allocations: (0..4u64)
                    .map(|i| allocation(0x7FF6_0000_0000 + (i << 24), r"C:\Apps\alphacore.dll"))
                    // A thread's stack is named in words, wider than a file.
                    .chain([Allocation {
                        kind: MemoryKind::Private,
                        protection: 0x04,
                        executable: false,
                        name: None,
                        usage: vec![Usage::Stack {
                            tid: 5120,
                            wow64: false,
                        }],
                        ..allocation(0x3_0000, "")
                    }])
                    .collect(),
                ..MemoryMap::default()
            }))),
        ));
        let (backend, _rx) = Backend::offline(d);
        let mut h = Harness::builder()
            .allow_missing_glyphs()
            .with_size([820.0, 1600.0])
            .build_eframe(|_| App {
                backend,
                state: UiState {
                    tab: Tab::Processes,
                    check_updates: false,
                    ..Default::default()
                },
                tray: None,
                frames: Default::default(),
            });
        h.state_mut().state.processes.selected = Some(alpha);
        h.run_steps(3);
        assert_eq!(
            inspector_more_columns(&h),
            1,
            "the map offers its hidden columns"
        );
        let left = h.get_by_label("Resize panel").rect().center().x;
        let protection = |h: &Harness<'_, App>| {
            h.get_all_by_label("RX")
                .map(|n| n.rect().min.x)
                .fold(f32::MAX, f32::min)
        };
        let before = protection(&h);
        h.get_all_by_label("More columns")
            .find(|n| n.rect().min.x > left)
            .unwrap()
            .click();
        h.run_steps(3);
        assert!(
            protection(&h) < before - 20.0,
            "{before} -> {}",
            protection(&h)
        );
        assert_eq!(inspector_more_columns(&h), 0, "scrolled to its last column");
    }

    #[test]
    fn environment_list_offers_its_hidden_columns_only_when_a_value_runs_past_the_inspector() {
        use crate::backend::Variables;
        // The inspector at its narrowest, with these variables listed.
        let offered = |variables: Vec<(String, String)>| {
            let mut d = data();
            let alpha = ProcessRef::from(&crate::ui_tests::proc(100, 0, "alpha.exe", 20.0));
            d.environment = Some((alpha.clone(), Some(Ok(Variables(variables)))));
            let (backend, _rx) = Backend::offline(d);
            let mut h = Harness::builder()
                .allow_missing_glyphs()
                .with_size([820.0, 1600.0])
                .build_eframe(|_| App {
                    backend,
                    state: UiState {
                        tab: Tab::Processes,
                        check_updates: false,
                        ..Default::default()
                    },
                    tray: None,
                    frames: Default::default(),
                });
            h.state_mut().state.processes.selected = Some(alpha);
            h.run_steps(3);
            assert!(h.query_by_label("windir").is_some());
            inspector_more_columns(&h)
        };
        let short = vec![
            ("windir".into(), r"C:\Windows".into()),
            ("OS".into(), "Windows_NT".into()),
        ];
        assert_eq!(offered(short.clone()), 0, "short values fit");
        let mut long = short;
        long.push(("Path".into(), r"C:\Windows\system32;".repeat(8)));
        assert_eq!(offered(long), 1, "a long Path runs past the inspector");
    }

    #[test]
    fn modules_list_puts_unsigned_and_invalid_first() {
        use wtm_core::{Module, Signature};
        let m = |name: &str| Module {
            name: name.into(),
            path: format!("C:/x/{name}"),
            size: 4096,
            base: 0,
        };
        let mut d = data();
        let alpha = ProcessRef::from(&crate::ui_tests::proc(100, 0, "alpha.exe", 20.0));
        d.modules = Some((
            alpha.clone(),
            Some(Ok(vec![
                (
                    m("kernel32.dll"),
                    Signature::Signed {
                        signer: Some("Microsoft Windows".into()),
                        catalog: true,
                    },
                ),
                (m("hook.dll"), Signature::Unsigned),
                (m("evil.dll"), Signature::Invalid("bad digest".into())),
            ])),
        ));
        let (backend, rx) = Backend::offline(d);
        let mut h = Harness::builder()
            .allow_missing_glyphs()
            .with_size([1400.0, 900.0])
            .build_eframe(|_| App {
                backend,
                state: UiState {
                    tab: Tab::Processes,
                    check_updates: false,
                    ..Default::default()
                },
                tray: None,
                frames: Default::default(),
            });
        h.state_mut().state.processes.selected = Some(alpha);
        h.run_steps(2);
        assert!(
            h.query_by_label("3 modules: 1 unsigned, 1 with an invalid signature")
                .is_some()
        );
        assert!(h.query_by_label("invalid signature: bad digest").is_some());
        assert!(h.query_by_label("Microsoft Windows").is_some());
        let names: Vec<_> = ["evil.dll", "hook.dll", "kernel32.dll"]
            .iter()
            .map(|n| h.get_by_label(n).rect().min.y)
            .collect();
        assert!(
            names.windows(2).all(|w| w[0] < w[1]),
            "invalid, unsigned, signed"
        );
        h.get_by_label("Modules").click();
        h.run_steps(2);
        assert!(
            rx.try_iter()
                .map(describe_command)
                .any(|c| c == "modules 100")
        );
    }

    #[test]
    fn security_panel_lists_groups_and_privileges() {
        use wtm_core::control::{Account, TokenGroup, TokenPrivilege, TokenReport};
        let account = |sid: &str, name: Option<&str>| Account {
            sid: sid.into(),
            name: name.map(Into::into),
        };
        let mut d = data();
        let alpha = ProcessRef::from(&crate::ui_tests::proc(100, 0, "alpha.exe", 20.0));
        d.security = Some((
            alpha.clone(),
            Some(Ok(TokenReport {
                user: account("S-1-5-21-1-2-3-1001", Some(r"PC\ada")),
                session: 3,
                app_container: true,
                groups: vec![
                    TokenGroup {
                        account: account("S-1-5-32-544", Some(r"BUILTIN\Administrators")),
                        attributes: 0x10,
                    },
                    TokenGroup {
                        account: account("S-1-5-5-0-1234", None),
                        attributes: 0xC000_0007,
                    },
                    TokenGroup {
                        account: account("S-1-16-8192", Some("Mandatory Label\\Medium")),
                        attributes: 0x60,
                    },
                ],
                privileges: vec![
                    TokenPrivilege {
                        name: "SeShutdownPrivilege".into(),
                        description: Some("Shut down the system".into()),
                        attributes: 0,
                    },
                    TokenPrivilege {
                        name: "SeChangeNotifyPrivilege".into(),
                        description: None,
                        attributes: 3,
                    },
                ],
            })),
        ));
        let (backend, rx) = Backend::offline(d);
        let mut h = Harness::builder()
            .allow_missing_glyphs()
            .with_size([1400.0, 1400.0])
            .build_eframe(|_| App {
                backend,
                state: UiState {
                    tab: Tab::Processes,
                    check_updates: false,
                    ..Default::default()
                },
                tray: None,
                frames: Default::default(),
            });
        h.state_mut().state.processes.selected = Some(alpha);
        h.run_steps(2);
        for text in [
            "S-1-5-21-1-2-3-1001",
            "Session 3",
            "Runs in an app container",
            "Groups (3)",
            "Privileges (2)",
            "Deny only",
            "Logon session, Mandatory",
            // A SID Windows cannot name is shown as the SID.
            "S-1-5-5-0-1234",
        ] {
            assert!(
                h.query_all_by_label_contains(text).next().is_some(),
                "{text}"
            );
        }
        // The integrity label is not reported as a disabled group.
        assert!(
            h.query_all_by_label_contains("Disabled, Integrity")
                .next()
                .is_none()
        );
        // Enabled privileges first.
        let y = |n: &str| h.get_by_label(n).rect().min.y;
        assert!(y("SeChangeNotifyPrivilege") < y("SeShutdownPrivilege"));
        h.get_by_label("SeShutdownPrivilege").hover();
        h.run();
        assert!(h.query_by_label("Shut down the system").is_some());
        h.get_by_label("S-1-5-21-1-2-3-1001").hover();
        h.run();
        assert!(h.query_by_label(r"PC\ada").is_some());

        h.get_all_by_role_and_label(egui::accesskit::Role::Button, "Security")
            .next()
            .unwrap()
            .click();
        h.run_steps(2);
        assert!(
            rx.try_iter()
                .map(describe_command)
                .any(|c| c == "security Some(100)")
        );
        // Hide lets the panel go.
        h.get_all_by_role_and_label(egui::accesskit::Role::Button, "Hide")
            .next()
            .unwrap()
            .click();
        h.run_steps(2);
        assert!(
            rx.try_iter()
                .map(describe_command)
                .any(|c| c == "security None")
        );
        h.state().backend.data().security = None;
        h.run_steps(2);
        assert!(h.query_by_label("Session 3").is_none());
    }

    #[test]
    fn environment_panel_lists_variables_by_name() {
        use crate::backend::Variables;
        // Printing the data never prints a variable.
        let secret = Variables(vec![("TOKEN".into(), "s3cret".into())]);
        assert_eq!(format!("{secret:?}"), "Variables(1 hidden)");
        let mut d = data();
        let alpha = ProcessRef::from(&crate::ui_tests::proc(100, 0, "alpha.exe", 20.0));
        let path = "C:\\Windows\\system32;".repeat(8);
        d.environment = Some((
            alpha.clone(),
            Some(Ok(Variables(vec![
                ("windir".into(), "C:\\Windows".into()),
                ("Path".into(), path.clone()),
                ("=C:".into(), "C:\\Users".into()),
            ]))),
        ));
        let (backend, rx) = Backend::offline(d);
        let mut h = Harness::builder()
            .allow_missing_glyphs()
            .with_size([1400.0, 900.0])
            .build_eframe(|_| App {
                backend,
                state: UiState {
                    tab: Tab::Processes,
                    check_updates: false,
                    ..Default::default()
                },
                tray: None,
                frames: Default::default(),
            });
        h.state_mut().state.processes.selected = Some(alpha.clone());
        h.run_steps(2);
        assert!(h.query_by_label("3 variables").is_some());
        // Sorted by name, ignoring case.
        let y = |n: &str| h.get_by_label(n).rect().min.y;
        assert!(y("=C:") < y("Path") && y("Path") < y("windir"));
        // A long value is cut, whole on hover.
        assert!(h.query_by_label(&path).is_none());
        h.get_all_by_label_contains("C:\\Windows\\system32;C:")
            .next()
            .unwrap()
            .hover();
        h.run();
        assert!(h.query_by_label(&path).is_some());

        h.get_all_by_role_and_label(egui::accesskit::Role::Button, "Environment")
            .next()
            .unwrap()
            .click();
        h.run_steps(2);
        assert!(
            rx.try_iter()
                .map(describe_command)
                .any(|c| c == "environment Some(100)")
        );
        h.get_all_by_role_and_label(egui::accesskit::Role::Button, "Hide")
            .next()
            .unwrap()
            .click();
        h.run_steps(2);
        assert!(
            rx.try_iter()
                .map(describe_command)
                .any(|c| c == "environment None")
        );

        // A refusal is shown in place of the list.
        h.state().backend.data().environment = Some((
            alpha,
            Some(Err(
                "PID 100 is protected: holds this PC's sign-in secrets".into()
            )),
        ));
        h.run_steps(2);
        assert!(h.query_by_label_contains("sign-in secrets").is_some());
        assert!(h.query_by_label("windir").is_none());
    }

    #[test]
    fn handles_panel_lists_named_handles_and_filters_them() {
        use wtm_core::control::{HandleInfo, HandleReport};
        let handle = |kind: &str, name: Option<&str>, value: u64| HandleInfo {
            value,
            kind: kind.into(),
            name: name.map(Into::into),
            access: 0x0012_0089,
        };
        let mut d = data();
        let alpha = ProcessRef::from(&crate::ui_tests::proc(100, 0, "alpha.exe", 20.0));
        d.handles = Some((
            alpha.clone(),
            Some(Ok(crate::handles_view::HandleList::from(HandleReport {
                total: 4,
                handles: vec![
                    handle("File", Some(r"C:\Users\ada\notes.txt"), 0x1A4),
                    handle("Key", Some(r"HKLM\SOFTWARE\Contoso"), 0x2B0),
                    handle("Event", None, 0x10),
                    handle("Process", Some("beta.exe (200)"), 0x3C),
                ],
                can_name: true,
                names_incomplete: true,
            }))),
        ));
        let (backend, rx) = Backend::offline(d);
        let mut h = Harness::builder()
            .allow_missing_glyphs()
            .with_size([1400.0, 900.0])
            .build_eframe(|_| App {
                backend,
                state: UiState {
                    tab: Tab::Processes,
                    check_updates: false,
                    ..Default::default()
                },
                tray: None,
                frames: Default::default(),
            });
        h.state_mut().state.processes.selected = Some(alpha.clone());
        h.run_steps(2);
        for text in [
            "4 handles",
            r"C:\Users\ada\notes.txt",
            r"HKLM\SOFTWARE\Contoso",
            "beta.exe (200)",
            "0x1A4",
            "Some names were not read",
        ] {
            assert!(
                h.query_all_by_label_contains(text).next().is_some(),
                "{text}"
            );
        }
        // Unnamed handles only on request.
        assert!(h.query_by_label("0x10").is_none());
        h.get_by_label("Show unnamed handles").click();
        h.run_steps(2);
        assert!(h.query_by_label("0x10").is_some());
        // The access mask is on the value's hover.
        h.get_by_label("0x1A4").hover();
        h.run();
        assert!(h.query_by_label("Access: 0x00120089").is_some());

        h.get_all_by_role_and_label(egui::accesskit::Role::Button, "Handles")
            .next()
            .unwrap()
            .click();
        h.run_steps(2);
        assert!(
            rx.try_iter()
                .map(describe_command)
                .any(|c| c == "handles Some(100)")
        );
        h.get_all_by_role_and_label(egui::accesskit::Role::Button, "Hide")
            .next()
            .unwrap()
            .click();
        h.run_steps(2);
        assert!(
            rx.try_iter()
                .map(describe_command)
                .any(|c| c == "handles None")
        );

        // Without the right to name them, every handle is listed.
        h.state().backend.data().handles = Some((
            alpha.clone(),
            Some(Ok(crate::handles_view::HandleList::from(HandleReport {
                total: 2,
                handles: vec![handle("Event", None, 0x18), handle("File", None, 0x1C)],
                can_name: false,
                names_incomplete: false,
            }))),
        ));
        h.run_steps(2);
        assert!(h.query_by_label("0x18").is_some() && h.query_by_label("0x1C").is_some());
        assert!(h.query_by_label("Show unnamed handles").is_none());
        assert!(
            h.query_by_label("Names need administrator rights for this process.")
                .is_some()
        );
        // The filter matches types as well as names.
        h.get_by_label("Filter by type or name").click();
        h.run_steps(2);
        h.get_by_label("Filter by type or name").type_text("event");
        h.run_steps(2);
        assert!(h.query_by_label("0x18").is_some() && h.query_by_label("0x1C").is_none());

        // Too many to list: only the count.
        h.state().backend.data().handles = Some((
            alpha,
            Some(Ok(crate::handles_view::HandleList::from(HandleReport {
                total: 250_000,
                handles: Vec::new(),
                can_name: false,
                names_incomplete: false,
            }))),
        ));
        h.run_steps(2);
        assert!(
            h.query_by_label_contains("250000 handles, too many")
                .is_some()
        );
    }

    /// Presses on the window picker, drags past egui's threshold and
    /// releases outside TaskCat's window, as the captured mouse reports it.
    fn drop_window_picker(h: &mut Harness<'_, App>) {
        let start = h.get_by_label("Find window's process").rect().center();
        h.event(egui::Event::PointerMoved(start));
        h.event(egui::Event::PointerButton {
            pos: start,
            button: egui::PointerButton::Primary,
            pressed: true,
            modifiers: egui::Modifiers::NONE,
        });
        h.run_steps(2);
        for step in 1..=4 {
            h.event(egui::Event::PointerMoved(
                start + egui::vec2(0.0, -60.0 * step as f32),
            ));
            h.run_steps(1);
        }
        let end = start + egui::vec2(0.0, -400.0);
        h.event(egui::Event::PointerButton {
            pos: end,
            button: egui::PointerButton::Primary,
            pressed: false,
            modifiers: egui::Modifiers::NONE,
        });
        h.run_steps(3);
    }

    #[test]
    fn dropping_the_window_picker_selects_the_window_s_process() {
        fn beta() -> Option<u32> {
            Some(200)
        }
        fn desktop() -> Option<u32> {
            None
        }
        fn rustwtm() -> Option<u32> {
            Some(std::process::id())
        }
        let (backend, _rx) = Backend::offline(data());
        let mut h = Harness::builder()
            .allow_missing_glyphs()
            .with_size([1400.0, 900.0])
            .build_eframe(|_| App {
                backend,
                state: UiState {
                    tab: Tab::Processes,
                    check_updates: false,
                    ..Default::default()
                },
                tray: None,
                frames: Default::default(),
            });
        h.run_steps(2);
        // A search that hides beta.exe: revealing it clears the search.
        h.state_mut().state.processes.search = "alpha".into();
        h.state_mut().state.processes.pointer_process = beta;
        h.run_steps(2);
        drop_window_picker(&mut h);
        let processes = &h.state().state.processes;
        assert_eq!(processes.selected.as_ref().map(|r| r.pid), Some(200));
        assert!(processes.search.is_empty());
        assert!(h.query_all_by_label("beta.exe").next().is_some());

        // Over the bare desktop: nothing selected, and it says why.
        h.state_mut().state.processes.selected = None;
        h.state_mut().state.processes.pointer_process = desktop;
        h.run_steps(2);
        drop_window_picker(&mut h);
        assert!(h.state().state.processes.selected.is_none());
        assert!(h.query_by_label("No window there.").is_some());

        // Released over TaskCat itself: a change of mind, nothing happens.
        h.state_mut().state.processes.pointer_process = rustwtm;
        h.run_steps(2);
        drop_window_picker(&mut h);
        assert!(h.state().state.processes.selected.is_none());
        assert!(h.query_by_label("No window there.").is_none());
    }

    #[test]
    fn windows_panel_lists_visible_windows_and_switches_to_one() {
        use wtm_core::control::WindowInfo;
        let window = |handle, title: &str, class: &str, visible, hung| WindowInfo {
            handle,
            tid: 900,
            title: title.into(),
            class: class.into(),
            visible,
            minimized: false,
            hung,
        };
        let mut d = data();
        let alpha = ProcessRef::from(&crate::ui_tests::proc(100, 0, "alpha.exe", 20.0));
        d.windows = Some((
            alpha.clone(),
            Some(Ok(crate::windows_view::WindowList::from(vec![
                // Hidden and hung, as a suspended app's windows are.
                window(0x10, "Helper sink", "AlphaSink", false, true),
                window(0x20, "Quarterly report", "AlphaMain", true, false),
                window(0x30, "Export options", "AlphaDialog", true, true),
            ]))),
        ));
        let (backend, rx) = Backend::offline(d);
        let mut h = Harness::builder()
            .allow_missing_glyphs()
            .with_size([1400.0, 1600.0])
            .build_eframe(|_| App {
                backend,
                state: UiState {
                    tab: Tab::Processes,
                    check_updates: false,
                    ..Default::default()
                },
                tray: None,
                frames: Default::default(),
            });
        h.state_mut().state.processes.selected = Some(alpha.clone());
        h.run_steps(2);
        for text in [
            "3 windows, 2 visible",
            "Quarterly report",
            "Export options",
            "AlphaMain",
        ] {
            assert!(
                h.query_all_by_label_contains(text).next().is_some(),
                "{text}"
            );
        }
        // The toolbar's filter chip and the one visible hung window.
        assert_eq!(h.query_all_by_label("Not responding").count(), 2);
        // Hidden windows only when asked for.
        assert!(h.query_by_label("Helper sink").is_none());
        h.get_by_label("Show hidden windows").click();
        h.run_steps(2);
        assert!(h.query_by_label("Helper sink").is_some());
        assert!(h.query_by_label("Hidden").is_some());
        assert_eq!(h.query_all_by_label("Not responding").count(), 2);

        // The topmost visible window is first.
        h.get_all_by_label("Switch to").next().unwrap().click();
        h.run_steps(2);
        let sent: Vec<String> = rx.try_iter().map(describe_command).collect();
        assert!(
            sent.iter().any(|c| c == "switch to window 0x20 of 100"),
            "{sent:?}"
        );
        // Titles never reach the command log.
        assert!(sent.iter().all(|c| !c.contains("Quarterly")));

        h.get_by_label("Filter by title or class").click();
        h.run_steps(2);
        h.get_by_label("Filter by title or class")
            .type_text("dialog");
        h.run_steps(2);
        assert!(h.query_by_label("Quarterly report").is_none());
        assert!(h.query_by_label("Export options").is_some());
    }

    #[test]
    fn windows_panel_says_what_an_empty_list_means() {
        let mut d = data();
        let alpha = ProcessRef::from(&crate::ui_tests::proc(100, 0, "alpha.exe", 20.0));
        d.windows = Some((
            alpha.clone(),
            Some(Ok(crate::windows_view::WindowList {
                switched: Some(wtm_core::control::SwitchOutcome::Gone),
                ..Default::default()
            })),
        ));
        let (backend, _rx) = Backend::offline(d);
        let mut h = Harness::builder()
            .allow_missing_glyphs()
            .with_size([1400.0, 1600.0])
            .build_eframe(|_| App {
                backend,
                state: UiState {
                    tab: Tab::Processes,
                    check_updates: false,
                    ..Default::default()
                },
                tray: None,
                frames: Default::default(),
            });
        h.state_mut().state.processes.selected = Some(alpha);
        h.run_steps(2);
        assert!(
            h.query_by_label_contains("No windows on this desktop")
                .is_some()
        );
        assert!(h.query_by_label("That window has closed.").is_some());
    }

    #[test]
    fn memory_map_panel_totals_kinds_and_lists_allocations() {
        use wtm_core::control::{Allocation, MemoryKind, MemoryMap, Usage};
        let allocation = |kind, base, committed, executable, name: Option<&str>| Allocation {
            base,
            kind,
            reserved: committed * 4,
            committed,
            regions: 2,
            protection: if executable { 0x20 } else { 0x04 },
            executable,
            name: name.map(Into::into),
            usage: Vec::new(),
        };
        let mut d = data();
        let alpha = ProcessRef::from(&crate::ui_tests::proc(100, 0, "alpha.exe", 20.0));
        d.memory_map = Some((
            alpha.clone(),
            Some(Ok(crate::memory_map_view::MemoryList::from(MemoryMap {
                allocations: vec![
                    allocation(
                        MemoryKind::Image,
                        0x7FF6_0000_0000,
                        3 << 20,
                        true,
                        Some(r"C:\Apps\alphacore.dll"),
                    ),
                    Allocation {
                        usage: vec![Usage::Heap {
                            default: true,
                            wow64: false,
                        }],
                        ..allocation(MemoryKind::Private, 0x1_0000, 8 << 20, false, None)
                    },
                    allocation(MemoryKind::Private, 0x2_0000, 1 << 20, true, None),
                    Allocation {
                        usage: vec![Usage::Stack {
                            tid: 5120,
                            wow64: false,
                        }],
                        ..allocation(MemoryKind::Private, 0x3_0000, 64 << 10, false, None)
                    },
                ],
                ..MemoryMap::default()
            }))),
        ));
        let (backend, rx) = Backend::offline(d);
        let mut h = Harness::builder()
            .allow_missing_glyphs()
            .with_size([1400.0, 1400.0])
            .build_eframe(|_| App {
                backend,
                state: UiState {
                    tab: Tab::Processes,
                    check_updates: false,
                    ..Default::default()
                },
                tray: None,
                frames: Default::default(),
            });
        h.state_mut().state.processes.selected = Some(alpha.clone());
        h.run_steps(2);
        for text in [
            // The file name; the path is on hover.
            "alphacore.dll",
            "0x7FF600000000",
            "9.1 MiB",
            "Private executable memory: 1.0 MiB in 1 allocations",
            "RX",
            // Heaps and stacks by name, and their totals.
            "Default heap",
            "Stack of thread 5120",
            "Heaps: 8.0 MiB · Thread stacks: 64.0 KiB",
        ] {
            assert!(
                h.query_all_by_label_contains(text).next().is_some(),
                "{text}"
            );
        }
        h.get_by_label("alphacore.dll").hover();
        h.run();
        assert!(h.query_by_label(r"Image: C:\Apps\alphacore.dll").is_some());
        // Most committed first.
        let y = |n: &str| h.get_by_label(n).rect().min.y;
        assert!(y("0x10000") < y("0x7FF600000000") && y("0x7FF600000000") < y("0x20000"));
        h.get_by_label("Filter by type or name").click();
        h.run_steps(2);
        h.get_by_label("Filter by type or name").type_text("alpha");
        h.run_steps(2);
        assert!(h.query_by_label("0x10000").is_none());
        assert!(h.query_by_label("0x7FF600000000").is_some());

        h.get_all_by_role_and_label(egui::accesskit::Role::Button, "Memory map")
            .next()
            .unwrap()
            .click();
        h.run_steps(2);
        assert!(
            rx.try_iter()
                .map(describe_command)
                .any(|c| c == "memory map Some(100)")
        );
        h.get_all_by_role_and_label(egui::accesskit::Role::Button, "Hide")
            .next()
            .unwrap()
            .click();
        h.run_steps(2);
        assert!(
            rx.try_iter()
                .map(describe_command)
                .any(|c| c == "memory map None")
        );
    }

    #[test]
    fn find_handle_or_dll_searches_and_shows_only_running_processes() {
        use egui_kittest::kittest::NodeT;
        use wtm_core::find::{FindHit, FindProgress, HitKind};
        let mut d = data();
        let alpha = ProcessRef::from(&crate::ui_tests::proc(100, 0, "alpha.exe", 20.0));
        let gone = ProcessRef {
            pid: 4242,
            create_time: 7,
            name: "gone.exe".into(),
        };
        d.find = Some(crate::find_view::FindState {
            generation: 1,
            query: "contoso".into(),
            hits: vec![
                FindHit {
                    process: alpha.clone(),
                    kind: HitKind::Dll,
                    name: r"C:\Program Files\Contoso\contoso.dll".into(),
                },
                FindHit {
                    process: gone.clone(),
                    kind: HitKind::Handle("File".into()),
                    name: r"C:\Users\ada\contoso-notes.txt".into(),
                },
            ],
            progress: FindProgress {
                searched: 865,
                total: 865,
                unreadable: 231,
                incomplete: 2,
                hits: 2,
                done: true,
                ..FindProgress::default()
            },
            ..Default::default()
        });
        let (backend, rx) = Backend::offline(d);
        let mut h = Harness::builder()
            .allow_missing_glyphs()
            .with_size([1400.0, 900.0])
            .build_eframe(|_| App {
                backend,
                state: UiState {
                    tab: Tab::Processes,
                    check_updates: false,
                    ..Default::default()
                },
                tray: None,
                frames: Default::default(),
            });
        h.run_steps(2);
        h.get_by_label("Find handle or DLL").click();
        h.run_steps(2);
        for text in [
            "Results for \"contoso\"",
            "Searched 865 of 865 processes",
            "231 could not be opened",
            "Names were not fully read in 2 processes.",
            r"C:\Program Files\Contoso\contoso.dll",
            "DLL",
        ] {
            assert!(
                h.query_all_by_label_contains(text).next().is_some(),
                "{text}"
            );
        }

        // Too short a text cannot be searched; three characters can.
        let field = "Text in a file, key, object or DLL name";
        h.get_by_label(field).click();
        h.run_steps(2);
        h.get_by_label(field).type_text("ab");
        h.run_steps(2);
        assert!(h.get_by_label("Search").accesskit_node().is_disabled());
        h.get_by_label(field).type_text("c");
        h.run_steps(2);
        h.get_by_label("Search").click();
        h.run_steps(2);
        assert!(
            rx.try_iter()
                .map(describe_command)
                .any(|c| c == "find Some(\"abc\")")
        );

        // A process that has exited is not selected; a running one is.
        h.get_by_label("gone.exe (4242)").click();
        h.run_steps(2);
        assert!(h.query_by_label("That process has exited.").is_some());
        assert!(h.state().state.processes.selected.is_none());
        // The pointer moves there first, away from the last link's tooltip.
        h.get_by_label("alpha.exe (100)").hover();
        h.run_steps(2);
        let _ = rx.try_iter().count();
        h.get_by_label("alpha.exe (100)").click();
        h.run_steps(2);
        assert_eq!(h.state().state.processes.selected.as_ref(), Some(&alpha));
        assert!(!h.state().state.processes.find.open);
        // Like every other way of choosing a process, it loads its details.
        assert!(
            rx.try_iter()
                .map(describe_command)
                .any(|c| c == "inspect 100"),
            "a Find hit loads the inspector"
        );

        // A search stopped part way never says that nothing matched.
        let none = "No process has a matching handle or DLL.";
        h.state().backend.data().find = Some(crate::find_view::FindState {
            generation: 2,
            query: "zzz".into(),
            progress: FindProgress {
                searched: 50,
                total: 865,
                done: true,
                ..FindProgress::default()
            },
            ..Default::default()
        });
        h.state_mut().state.processes.find.open = true;
        h.run_steps(2);
        assert!(h.query_by_label("Searched 50 of 865 processes").is_some());
        assert!(h.query_by_label(none).is_none());
        h.state()
            .backend
            .data()
            .find
            .as_mut()
            .unwrap()
            .progress
            .searched = 865;
        h.run_steps(2);
        assert!(h.query_by_label(none).is_some());
    }

    #[test]
    fn game_mode_shows_on_the_overview_and_in_the_status_bar() {
        let mut d = data();
        d.status.as_mut().unwrap().game = Some(wtm_ipc::GameStatus {
            name: "game.exe".into(),
            calmed: 3,
        });
        let (backend, _rx) = Backend::offline(d);
        let mut h = Harness::builder()
            .allow_missing_glyphs()
            .with_size([1400.0, 900.0])
            .build_eframe(|_| App {
                backend,
                state: UiState {
                    ui_mode: UiMode::Advanced,
                    check_updates: false,
                    ..Default::default()
                },
                tray: None,
                frames: Default::default(),
            });
        h.run_steps(2);
        assert!(
            h.query_by_label_contains(
                "Game mode: game.exe is in front; 3 background apps calmed until it ends"
            )
            .is_some()
        );
        assert!(h.query_by_label("▶ Game mode").is_some());
    }

    #[test]
    fn restarting_explorer_is_confirmed_first() {
        crate::processes::TEST_DESKTOP.set(Some(4242));
        let mut d = data();
        let mut snap = (**d.snapshot.as_ref().unwrap()).clone();
        snap.processes
            .push(crate::ui_tests::proc(4242, 4, "explorer.exe", 0.0));
        d.snapshot = Some(std::sync::Arc::new(snap));
        let (backend, rx) = Backend::offline(d);
        let mut h = Harness::builder()
            .allow_missing_glyphs()
            .with_size([1400.0, 900.0])
            .build_eframe(|_| App {
                backend,
                state: UiState {
                    tab: Tab::Processes,
                    ui_mode: UiMode::Advanced,
                    processes: {
                        let mut v = ProcessView::default();
                        v.mode = crate::processes::ViewMode::List;
                        v
                    },
                    check_updates: false,
                    ..Default::default()
                },
                tray: None,
                frames: Default::default(),
            });
        h.run_steps(2);
        h.get_by_label("explorer.exe").click_secondary();
        h.run_steps(2);
        h.get_by_label("Restart Windows Explorer").click();
        h.run_steps(2);
        assert!(h.state().state.confirm_explorer, "asked first");
        h.run_steps(2);
        assert!(h.query_by_label("Restart Windows Explorer?").is_some());
        assert!(
            !rx.try_iter()
                .map(describe_command)
                .any(|c| c == "restart explorer")
        );
        h.get_by_label("Cancel").click();
        h.run_steps(2);
        assert!(!h.state().state.confirm_explorer);
        h.state_mut().state.confirm_explorer = true;
        h.run_steps(2);
        h.get_by_label("Restart").click();
        h.run_steps(2);
        assert!(
            rx.try_iter()
                .map(describe_command)
                .any(|c| c == "restart explorer")
        );
    }

    #[test]
    fn programs_are_blocked_from_and_given_back_the_network() {
        let mut d = data();
        let alpha = crate::ui_tests::proc(100, 0, "alpha.exe", 20.0);
        d.image_paths
            .insert((alpha.pid, alpha.create_time), "C:/Apps/alpha.exe".into());
        d.firewall = Some(Ok(vec!["C:/Apps/beta.exe".into()]));
        let (backend, rx) = Backend::offline(d);
        let mut h = Harness::builder()
            .allow_missing_glyphs()
            .with_size([1400.0, 900.0])
            .build_eframe(|_| App {
                backend,
                state: UiState {
                    tab: Tab::Network,
                    ui_mode: UiMode::Advanced,
                    processes: {
                        let mut v = ProcessView::default();
                        v.mode = crate::processes::ViewMode::List;
                        v
                    },
                    check_updates: false,
                    ..Default::default()
                },
                tray: None,
                frames: Default::default(),
            });
        h.run_steps(2);
        assert!(h.query_all_by_label("beta.exe").next().is_some());
        h.get_by_label("Unblock").click();
        h.run_steps(2);
        let sent: Vec<String> = rx.try_iter().map(describe_command).collect();
        assert!(
            sent.contains(&"firewall C:/Apps/beta.exe false".to_owned()),
            "{sent:?}"
        );

        // From the process menu: its known program file is blocked.
        h.state_mut().state.tab = Tab::Processes;
        h.run_steps(2);
        h.get_by_label_contains("alpha.exe").click_secondary();
        h.run_steps(2);
        h.get_by_label("Block network access").scroll_to_me();
        h.run_steps(3);
        h.get_by_label("Block network access").click();
        h.run_steps(3);
        // Asked first: the program stays offline until unblocked. Only data
        // loads (service names for the process list) may be sent meanwhile.
        assert!(rx.try_iter().all(|c| matches!(c, UiCommand::Load(_))));
        assert!(
            h.query_by_label_contains("Block network access for alpha.exe?")
                .is_some()
        );
        h.get_all_by_label("Block network access")
            .last()
            .unwrap()
            .click();
        h.run_steps(2);
        let sent: Vec<String> = rx.try_iter().map(describe_command).collect();
        assert!(
            sent.contains(&"firewall C:/Apps/alpha.exe true".to_owned()),
            "{sent:?}"
        );
    }

    #[test]
    fn end_reasons_explain_why_a_process_stays() {
        let base = wtm_core::EndReport {
            deleting: false,
            exited: false,
            threads: 3,
            protection: None,
            critical: false,
            can_end: Some(true),
            open_error: None,
            holders: vec![],
            holders_known: true,
            guards: vec![],
        };
        let texts = |r: &wtm_core::EndReport, elevated| -> Vec<String> {
            end_reasons(r, elevated)
                .into_iter()
                .map(|(_, t)| t)
                .collect()
        };
        assert_eq!(
            texts(&base, true),
            ["Nothing stops it: it can be ended normally."]
        );
        assert!(!end_reasons(&base, true)[0].0, "not a problem");

        let zombie = wtm_core::EndReport {
            deleting: true,
            threads: 0,
            holders: vec![wtm_core::Holder {
                pid: 42,
                name: "backup.exe".into(),
                handles: 2,
            }],
            ..base.clone()
        };
        assert_eq!(
            texts(&zombie, true),
            [
                "Windows is already ending it, but these keep it open: backup.exe (PID 42, 2 handles). Closing them lets it go."
            ]
        );

        let guarded = wtm_core::EndReport {
            can_end: Some(false),
            protection: Some("light protection, Antimalware".into()),
            guards: vec![("vgk.sys".into(), "Riot Vanguard anti-cheat".into())],
            holders_known: false,
            ..base.clone()
        };
        let t = texts(&guarded, false);
        assert_eq!(
            t[0],
            "Windows protects it (light protection, Antimalware); no program may end it."
        );
        assert_eq!(
            t[1],
            "The right to end it is withheld; loaded drivers known to do this: Riot Vanguard anti-cheat."
        );
        assert_eq!(
            t[2],
            "Run as administrator to also see which programs hold it open."
        );

        let denied = wtm_core::EndReport {
            can_end: None,
            open_error: Some("Access is denied.".into()),
            critical: true,
            ..base
        };
        let t = texts(&denied, false);
        assert!(t[0].contains("critical system process"));
        assert!(t[1].ends_with("Restart TaskCat as administrator and try again."));
    }

    #[test]
    fn hung_programs_are_flagged_and_their_wait_chain_shown() {
        use wtm_core::{Chain, Link, LinkStatus, WaitKind, WaitReport};
        let mut d = data();
        d.hung.insert(100, "Alpha - Document".into());
        let alpha = ProcessRef::from(&crate::ui_tests::proc(100, 0, "alpha.exe", 20.0));
        let (backend, rx) = Backend::offline(d);
        let mut h = Harness::builder()
            .allow_missing_glyphs()
            .with_size([1400.0, 900.0])
            .build_eframe(|_| App {
                backend,
                state: UiState {
                    ui_mode: UiMode::Advanced,
                    processes: {
                        let mut v = ProcessView::default();
                        v.mode = crate::processes::ViewMode::List;
                        v
                    },
                    check_updates: false,
                    ..Default::default()
                },
                tray: None,
                frames: Default::default(),
            });
        h.run_steps(2);
        // The Overview warns and offers to find out why.
        assert!(
            h.query_by_label_contains("alpha.exe is not responding")
                .is_some()
        );
        h.get_by_label("Why?").click();
        h.run_steps(2);
        assert_eq!(h.state().state.tab, Tab::Processes);
        let sent: Vec<String> = rx.try_iter().map(describe_command).collect();
        assert!(sent.contains(&"wait chain 100".to_owned()), "{sent:?}");

        // The details panel shows the result: a deadlock between two threads.
        h.state().backend.data().wait_report = Some((
            alpha.clone(),
            Some(Ok(WaitReport {
                chains: vec![Chain {
                    links: vec![
                        Link::Thread {
                            pid: 100,
                            tid: 7,
                            status: LinkStatus::Blocked,
                        },
                        Link::Object {
                            kind: WaitKind::Mutex,
                            name: "Lock".into(),
                            status: LinkStatus::Owned,
                        },
                        Link::Thread {
                            pid: 100,
                            tid: 8,
                            status: LinkStatus::Blocked,
                        },
                    ],
                    cycle: true,
                }],
                threads: 12,
                analyzed: 2,
                skipped: 1,
                complete: false,
                busy: false,
            })),
        ));
        h.run_steps(2);
        assert!(
            h.query_by_label("Not responding: \"Alpha - Document\"")
                .is_some()
        );
        assert!(h.query_by_label_contains("Deadlock").is_some());
        assert!(
            h.query_by_label("12 threads, 2 blocked, 1 with a wait chain")
                .is_some()
        );
        assert!(
            h.query_by_label("1 threads could not be analyzed in time")
                .is_some()
        );
        assert!(
            h.query_by_label(
                "thread 7 (PID 100) blocked  →  mutex \"Lock\"  →  thread 8 (PID 100) blocked"
            )
            .is_some()
        );
        h.get_by_label("Analyze wait chain").click();
        h.run_steps(2);
        assert!(
            rx.try_iter()
                .map(describe_command)
                .any(|c| c == "wait chain 100")
        );

        // No place was free: that is not "nothing is blocked".
        let busy = "Earlier analyses are still waiting on programs that do not answer. Try again in a minute.";
        let partial = "The analysis stopped before it finished; these counts are partial.";
        let empty = WaitReport {
            chains: Vec::new(),
            threads: 0,
            analyzed: 0,
            skipped: 0,
            complete: false,
            busy: true,
        };
        h.state().backend.data().wait_report = Some((alpha.clone(), Some(Ok(empty.clone()))));
        h.run_steps(2);
        assert!(h.query_by_label(busy).is_some());
        assert!(
            h.query_by_label("0 threads, 0 blocked, 0 with a wait chain")
                .is_none()
        );
        // Cut short before any thread was counted.
        h.state().backend.data().wait_report = Some((
            alpha.clone(),
            Some(Ok(WaitReport {
                busy: false,
                ..empty
            })),
        ));
        h.run_steps(2);
        assert!(h.query_by_label(partial).is_some());
        assert!(h.query_by_label(busy).is_none());

        // While an analysis runs the button waits.
        h.state().backend.data().wait_report = Some((alpha, None));
        h.run_steps(2);
        assert!(h.query_by_label("Analyzing…").is_some());
    }

    #[test]
    fn app_sends_commands_for_clicks_on_synthetic_data() {
        let (backend, rx) = Backend::offline(data());
        let mut h = Harness::builder()
            .allow_missing_glyphs()
            .with_size([1400.0, 900.0])
            .build_eframe(|_| App {
                backend,
                state: UiState {
                    tab: Tab::Processes,
                    ui_mode: UiMode::Advanced,
                    processes: {
                        let mut v = ProcessView::default();
                        v.mode = crate::processes::ViewMode::List;
                        v
                    },
                    // Its command list is compared exactly.
                    check_updates: false,
                    frozen_now: Some(Instant::now()),
                    ..Default::default()
                },
                tray: None,
                frames: Default::default(),
            });
        let mut sent = Vec::new();
        let step = |h: &mut Harness<'_, App>, sent: &mut Vec<String>| {
            h.run_steps(2);
            sent.extend(rx.try_iter().map(describe_command));
            sent.clone()
        };
        step(&mut h, &mut sent);
        // The status bar shows the backend's message.
        assert!(h.query_by_label("ready").is_some());

        // Select a process, then use the buttons of its details panel.
        h.get_by_label("alpha.exe").click();
        step(&mut h, &mut sent);
        h.get_by_label("Refresh").click();
        step(&mut h, &mut sent);
        h.get_by_label("More actions").click();
        step(&mut h, &mut sent);
        h.get_by_label("Suspend").click();
        step(&mut h, &mut sent);
        // Suspending is confirmed in a dialog first.
        h.run();
        h.get_all_by_role_and_label(egui::accesskit::Role::Button, "Suspend")
            .last()
            .unwrap()
            .click();
        let s = step(&mut h, &mut sent);
        // A selection also loads the ports for the details panel; the
        // process list loads the services that service hosts name.
        assert_eq!(
            s,
            [
                "load Services",
                "inspect 100",
                "load Network",
                "inspect 100",
                "control 100 Suspend"
            ]
        );

        // Account, command line and file location.
        assert!(h.query_by_label(r"User: PC\user").is_some());
        h.get_by_label("Copy command line").click();
        step(&mut h, &mut sent);
        h.get_all_by_label("Open file location")
            .next()
            .unwrap()
            .click();
        let s = step(&mut h, &mut sent);
        assert_eq!(s.last().map(String::as_str), Some("open 100"));

        // End task asks first; the dialog's own button sends the command.
        h.get_by_label("End task").click();
        step(&mut h, &mut sent);
        assert!(h.state().state.confirm.is_some());
        // The dialog appears on the frame after the request.
        h.run();
        h.get_all_by_role_and_label(egui::accesskit::Role::Button, "End task")
            .last()
            .unwrap()
            .click();
        let s = step(&mut h, &mut sent);
        assert_eq!(s.last().map(String::as_str), Some("control 100 Kill"));
        assert!(h.state().state.confirm.is_none());
        // Escape dismisses the dialog.
        let alpha = h.state().state.processes.selected.clone().unwrap();
        // Ending every process of an app asks once for all of them.
        h.state_mut().state.confirm_many =
            Some((vec![alpha.clone(), alpha.clone()], Command::Kill));
        h.run();
        h.run();
        h.get_by_label("End task all").click();
        let s = step(&mut h, &mut sent);
        assert_eq!(s.iter().filter(|c| *c == "control 100 Kill").count(), 3);
        h.state_mut().state.confirm_many = Some((vec![alpha.clone()], Command::Kill));
        h.run();
        h.run();
        h.get_by_label("Cancel").click();
        h.run();
        assert!(h.state().state.confirm_many.is_none());
        h.state_mut().state.confirm = Some((alpha.clone(), Command::KillTree));
        step(&mut h, &mut sent);
        h.key_press(egui::Key::Escape);
        step(&mut h, &mut sent);
        assert!(h.state().state.confirm.is_none());

        // Failed details and a process that has gone away.
        h.state().backend.data().details = Some((alpha, Err("access denied".into())));
        step(&mut h, &mut sent);
        assert!(h.query_by_label("access denied").is_some());
        h.state_mut().state.processes.selected = Some(ProcessRef {
            pid: 999,
            create_time: 1,
            name: "gone.exe".into(),
        });
        step(&mut h, &mut sent);
        assert!(h.query_by_label("This process has exited.").is_some());
        // Details of another process are not shown for this one.
        h.state_mut().state.processes.selected = Some(ProcessRef::from(&crate::ui_tests::proc(
            200, 4, "beta.exe", 0.5,
        )));
        step(&mut h, &mut sent);
        assert!(h.query_by_label("loading…").is_some());

        // App history: choosing an app reloads the summary and its series.
        sent.clear();
        nav_to(&mut h, "App history");
        step(&mut h, &mut sent);
        h.get_by_label("alpha.exe").click();
        let s = step(&mut h, &mut sent);
        assert_eq!(s, ["history 24", "history 24", "series alpha.exe 24"]);

        // Startup apps: toggle the selected entry.
        sent.clear();
        h.state_mut().state.tab = Tab::Startup;
        step(&mut h, &mut sent);
        h.get_by_label("Updater").click();
        step(&mut h, &mut sent);
        h.get_by_label("Disable").click();
        let s = step(&mut h, &mut sent);
        assert_eq!(s, ["load Startup", "startup Updater false"]);

        // Services: stop a running one, change its startup type, start a
        // stopped one.
        sent.clear();
        nav_to(&mut h, "Services");
        step(&mut h, &mut sent);
        h.get_by_label("Print Spooler").click();
        step(&mut h, &mut sent);
        h.get_by_label("Stop").click();
        step(&mut h, &mut sent);
        // Stopping, restarting and disabling are asked first.
        assert!(
            h.query_by_label_contains("Stop the service \"Print Spooler\"?")
                .is_some()
        );
        h.get_all_by_label("Stop").last().unwrap().click();
        step(&mut h, &mut sent);
        h.get_by_label("Restart").click();
        step(&mut h, &mut sent);
        h.get_by_label("Cancel").click();
        step(&mut h, &mut sent);
        h.get_by_label("Startup type").click();
        step(&mut h, &mut sent);
        h.get_by_label("Disabled").click();
        step(&mut h, &mut sent);
        h.get_all_by_label("Disable").last().unwrap().click();
        step(&mut h, &mut sent);
        h.get_all_by_label("Fax").next().unwrap().click();
        step(&mut h, &mut sent);
        h.get_by_label("Start").click();
        let s = step(&mut h, &mut sent);
        assert_eq!(
            s,
            [
                "load Config",
                "load Sensors",
                "load Services",
                "service Spooler Stop",
                "service Spooler StartType(Disabled)",
                "service Fax Start",
            ]
        );
    }

    #[test]
    fn page_reloads_follow_the_clock_a_test_can_freeze() {
        let start = Instant::now();
        let (backend, rx) = Backend::offline(data());
        let mut h = Harness::builder()
            .allow_missing_glyphs()
            .with_size([1400.0, 900.0])
            .build_eframe(|_| App {
                backend,
                state: UiState {
                    tab: Tab::Services,
                    check_updates: false,
                    frozen_now: Some(start),
                    ..Default::default()
                },
                tray: None,
                frames: Default::default(),
            });
        let sent = |h: &mut Harness<'_, App>| {
            h.run_steps(2);
            rx.try_iter().map(describe_command).collect::<Vec<_>>()
        };
        assert_eq!(sent(&mut h), ["load Services"]);
        // Held still, however long the runner takes: no reload.
        assert!(sent(&mut h).is_empty());
        // Five seconds on, Services reloads.
        h.state_mut().state.frozen_now = Some(start + Duration::from_secs(6));
        assert_eq!(sent(&mut h), ["load Services"]);
    }

    #[test]
    fn settings_tab_validates_toggles_and_saves() {
        let mut d = data();
        d.mode = Mode::Service {
            admin: true,
            verified: true,
        };
        d.config = Some(Ok((
            r"C:\ProgramData\TaskCat\config.toml".into(),
            wtm_policy::DEFAULT_CONFIG_TOML.into(),
        )));
        let (backend, rx) = Backend::offline(d);
        let mut h = Harness::builder()
            .allow_missing_glyphs()
            .with_size([1400.0, 900.0])
            .build_eframe(|_| App {
                backend,
                state: UiState::default(),
                tray: None,
                frames: Default::default(),
            });
        h.run_steps(2);
        nav_to(&mut h, "Settings");
        h.run_steps(2);
        assert!(
            h.query_by_label("Pop up when the CPU stays above")
                .is_some()
        );
        h.get_by_label("Service settings").click();
        h.run_steps(2);
        assert!(h.query_by_label_contains("Valid configuration").is_some());
        assert!(h.query_by_label_contains("unsaved").is_none());

        h.get_by_label("Enforcing").click();
        h.run_steps(2);
        assert!(h.query_by_label_contains("unsaved").is_some());
        h.get_by_label("Slow down the busiest apps when the CPU is overloaded")
            .click();
        h.run_steps(2);
        h.get_by_label("Keep one core free for TaskCat when the CPU is overloaded")
            .scroll_to_me();
        h.run_steps(5);
        h.get_by_label("Keep one core free for TaskCat when the CPU is overloaded")
            .click();
        h.run_steps(2);
        h.get_by_label("Save").scroll_to_me();
        h.run_steps(5);
        h.get_by_label("Save").click();
        h.run_steps(2);
        let sent: Vec<UiCommand> = rx.try_iter().collect();
        assert!(
            sent.iter()
                .any(|c| matches!(c, UiCommand::Load(Panel::Config)))
        );
        let saved = sent.iter().find_map(|c| match c {
            UiCommand::SaveConfig { toml, .. } => Some(toml.clone()),
            _ => None,
        });
        let saved = saved.expect("Save sends the edited text");
        let parsed = wtm_policy::Config::from_toml(&saved).unwrap();
        assert!(!parsed.dry_run && !parsed.governor.enabled);
        assert!(!parsed.reserve.rescue_core);
        assert!(
            saved.contains("# Log what would be done"),
            "comments are kept"
        );

        // Discarding asks the service for its text again.
        h.get_by_label("Discard changes").click();
        h.run_steps(2);
        assert!(
            rx.try_iter()
                .any(|c| matches!(c, UiCommand::Load(Panel::Config)))
        );
    }

    #[test]
    fn settings_config_file_page_fills_the_window() {
        let mut d = data();
        d.config = Some(Ok((
            "config.toml".into(),
            wtm_policy::DEFAULT_CONFIG_TOML.into(),
        )));
        let (backend, _rx) = Backend::offline(d);
        let state = UiState {
            tab: Tab::Settings,
            ..Default::default()
        };
        let mut h = Harness::builder()
            .allow_missing_glyphs()
            .with_size([1000.0, 640.0])
            .build_eframe(|_| App {
                backend,
                state,
                tray: None,
                frames: Default::default(),
            });
        h.run_steps(2);
        h.get_by_label("config.toml").click();
        h.run_steps(2);
        let editor =
            h.get_by_role_and_label(egui::accesskit::Role::MultilineTextInput, "config.toml");
        let rect = editor.rect();
        assert!(rect.min.y < 300.0, "editor starts near the top: {rect:?}");
        assert!(rect.height() > 300.0, "and fills the page: {rect:?}");
        assert!(
            h.query_by_label("More below").is_some(),
            "the long default config continues below"
        );
    }

    #[test]
    fn settings_tab_shows_errors_and_needs_admin_to_save() {
        let mut d = data();
        d.config = Some(Err("service not running".into()));
        let (backend, rx) = Backend::offline(d);
        let mut state = UiState {
            tab: Tab::Settings,
            ..Default::default()
        };
        state.config.page = crate::settings::Page::Service;
        let mut h = Harness::builder()
            .allow_missing_glyphs()
            .with_size([1400.0, 900.0])
            .build_eframe(|_| App {
                backend,
                state,
                tray: None,
                frames: Default::default(),
            });
        h.run_steps(2);
        assert!(h.query_by_label("service not running").is_some());
        h.get_by_label("Retry").click();
        h.run_steps(2);
        assert!(
            rx.try_iter()
                .any(|c| matches!(c, UiCommand::Load(Panel::Config)))
        );
    }

    #[test]
    fn limits_tab_lists_edits_and_removes_app_limits() {
        let mut d = data();
        d.mode = Mode::Service {
            admin: true,
            verified: true,
        };
        let text =
            "dry_run = true\n[[limit]]\nname = \"beta.exe\"\ncpu_cores = 2.0\nmemory_gb = 8.0\n";
        d.config = Some(Ok(("config.toml".into(), text.into())));
        let (backend, rx) = Backend::offline(d);
        let state = UiState {
            tab: Tab::Limits,
            ..Default::default()
        };
        let mut h = Harness::builder()
            .allow_missing_glyphs()
            .with_size([1400.0, 900.0])
            .build_eframe(|_| App {
                backend,
                state,
                tray: None,
                frames: Default::default(),
            });
        h.run_steps(2);
        assert!(h.query_by_label_contains("2 cores, 8 GiB").is_some());
        assert!(h.query_by_label("1 (1 outside)").is_some());
        // 3.5% of 8 CPUs against a 2-core budget; 1 GiB of 8 GB.
        assert!(h.query_by_label_contains("0.28 cores (14%)").is_some());
        assert!(h.query_by_label_contains("1.0 GiB (12%)").is_some());
        assert!(h.query_by_label_contains("Monitoring only:").is_some());
        // What was saved, loaded back as the service does after saving.
        let saved = |h: &mut Harness<'_, App>, rx: &std::sync::mpsc::Receiver<UiCommand>| {
            let text = rx.try_iter().find_map(|c| match c {
                UiCommand::SaveConfig { toml: t, .. } => Some(t),
                _ => None,
            })?;
            h.state().backend.data().config = Some(Ok(("config.toml".into(), text.clone())));
            h.run_steps(2);
            Some(wtm_policy::Config::from_toml(&text).unwrap())
        };

        h.get_by_label("Edit").click();
        h.run_steps(2);
        assert!(h.query_by_label("Change limit").is_some());
        h.get_by_label("Each instance separately").click();
        h.run_steps(1);
        h.get_by_label("Save limit").click();
        h.run_steps(2);
        let c = saved(&mut h, &rx).expect("saved");
        assert_eq!(c.limits.len(), 1);
        assert_eq!(c.limits[0].scope, wtm_policy::LimitScope::Each);
        // Loaded with the change: the form is done.
        assert!(h.query_by_label("Change limit").is_none());

        h.get_by_label("Remove").click();
        h.run_steps(2);
        assert!(saved(&mut h, &rx).expect("saved").limits.is_empty());

        // A new limit from the form.
        h.get_all_by_role(egui::accesskit::Role::TextInput)
            .next()
            .unwrap()
            .click();
        h.run();
        h.get_all_by_role(egui::accesskit::Role::TextInput)
            .next()
            .unwrap()
            .type_text("node.exe");
        h.run_steps(2);
        h.get_by_label("Save limit").click();
        h.run_steps(2);
        let c = saved(&mut h, &rx).expect("saved");
        assert_eq!(c.limits.len(), 1);
        assert_eq!(c.limits[0].name, "node.exe");

        // Back to the first configuration.
        h.state().backend.data().config = Some(Ok(("config.toml".into(), text.into())));
        h.run_steps(2);

        // Picking a running app fills in its name; the existing entry is replaced.
        h.get_by_role_and_label(egui::accesskit::Role::ComboBox, "or a running app")
            .click();
        h.run_steps(2);
        h.get_by_label_contains("beta.exe  (").click();
        h.run_steps(2);
        h.get_by_label("Save limit").click();
        h.run_steps(2);
        let c = saved(&mut h, &rx).expect("saved");
        assert_eq!(c.limits.len(), 1);
        assert_eq!(c.limits[0].name, "beta.exe");
        assert_eq!(c.limits[0].memory_gb, None);
    }

    #[test]
    fn limits_tab_handles_missing_and_invalid_configuration() {
        for config in [
            None,
            Some(Err("service not running".to_owned())),
            Some(Ok(("c".to_owned(), "dry_run = 3".to_owned()))),
            Some(Ok(("c".to_owned(), String::new()))),
        ] {
            let mut d = data();
            d.config = config;
            let (backend, rx) = Backend::offline(d);
            let state = UiState {
                tab: Tab::Limits,
                ..Default::default()
            };
            let mut h = Harness::builder()
                .allow_missing_glyphs()
                .with_size([1400.0, 900.0])
                .build_eframe(|_| App {
                    backend,
                    state,
                    tray: None,
                    frames: Default::default(),
                });
            h.run_steps(2);
            if let Some(retry) = h.query_by_label("Retry") {
                retry.click();
                h.run_steps(2);
            }
            assert!(
                rx.try_iter()
                    .any(|c| matches!(c, UiCommand::Load(Panel::Config)))
            );
        }
    }

    fn overview_app(d: Data) -> (Harness<'static, App>, std::sync::mpsc::Receiver<UiCommand>) {
        let (backend, rx) = Backend::offline(d);
        let mut h = Harness::builder()
            .allow_missing_glyphs()
            .with_size([1400.0, 1000.0])
            .build_eframe(|_| App {
                backend,
                state: UiState {
                    ui_mode: UiMode::Advanced,
                    processes: {
                        let mut v = ProcessView::default();
                        v.mode = crate::processes::ViewMode::List;
                        v
                    },
                    ..UiState::default()
                },
                tray: None,
                frames: Default::default(),
            });
        h.run_steps(2);
        (h, rx)
    }

    #[test]
    fn overview_recovers_after_a_zero_width_native_startup_layout() {
        let (mut h, rx) = overview_app(data());
        for width in [0.0, 1.0, 3.0, 4.0, 16.0, 72.0, 820.0] {
            h.set_size(egui::vec2(width, 500.0));
            h.run_steps(2);
        }
        h.set_size(egui::vec2(1400.0, 1000.0));
        h.run_steps(3);
        h.get_by_label_contains("CPU:").click();
        h.run_steps(3);
        assert_eq!(h.state().state.tab, Tab::Performance);
        assert!(
            rx.try_iter()
                .all(|command| !matches!(command, UiCommand::Control { .. }))
        );
    }

    #[test]
    fn every_page_survives_a_transient_zero_width_startup_layout() {
        let (mut h, _) = overview_app(data());
        crate::inventory::set_test_inventory(&h.ctx, Some(Ok(b"[]")));
        h.state_mut().state.autostart = Some(false);
        h.state_mut().state.prefer_administrator = Some(false);
        for (tab, _, _) in NAV {
            h.state_mut().state.tab = tab;
            h.set_size(egui::vec2(0.0, 500.0));
            h.run_steps(2);
            h.set_size(egui::vec2(1300.0, 850.0));
            h.run_steps(2);
        }
    }

    fn saved_config(rx: &std::sync::mpsc::Receiver<UiCommand>) -> Option<wtm_policy::Config> {
        rx.try_iter().find_map(|c| match c {
            UiCommand::SaveConfig { toml: t, .. } => {
                Some(wtm_policy::Config::from_toml(&t).unwrap())
            }
            _ => None,
        })
    }

    #[test]
    fn overview_turns_protection_on_and_picks_a_level() {
        let mut d = data();
        d.mode = Mode::Service {
            admin: true,
            verified: true,
        };
        d.config = Some(Ok((
            "config.toml".into(),
            "dry_run = true\nblock = [\"x.exe\"]\n[[limit]]\nname = \"beta.exe\"\ncpu_cores = 1.5\n".into(),
        )));
        let (mut h, rx) = overview_app(d);
        assert_eq!(h.state().state.tab, Tab::Overview);
        assert!(h.query_by_label_contains("Monitoring only").is_some());
        assert!(
            h.query_by_label_contains("alpha.exe is in use and never throttled")
                .is_some()
        );
        assert!(h.query_by_label_contains("1 programs blocked").is_some());
        assert!(
            h.query_by_label_contains("1 app limits covering 1 processes")
                .is_some()
        );
        assert!(
            h.query_by_label_contains("Governor: priority below normal")
                .is_some()
        );

        h.get_by_label("Turn protection on").click();
        h.run_steps(2);
        let enforced = saved_config(&rx).expect("saved");
        assert!(!enforced.dry_run);
        assert!(!enforced.memory_guard.enabled);

        h.get_by_label("Strict").click();
        h.run_steps(2);
        let c = saved_config(&rx).expect("saved");
        assert_eq!(
            wtm_policy::Preset::of(&c.governor),
            Some(wtm_policy::Preset::Strict)
        );
        // The current level does nothing when clicked again.
        h.get_by_label("Balanced").click();
        h.run_steps(2);
        assert!(saved_config(&rx).is_none());

        // Quick actions on the busiest app, behind its "⋯" menu.
        h.get_all_by_label("⋯").next().unwrap().click();
        h.run_steps(2);
        h.get_by_label("Efficiency mode").click();
        h.run_steps(2);
        assert!(rx.try_iter().any(|c| matches!(
            c,
            UiCommand::Control {
                command: Command::EcoQos(wtm_core::control::EcoQos::On),
                ..
            }
        )));
        h.get_all_by_label("⋯").next().unwrap().click();
        h.run_steps(2);
        h.get_by_label("Free memory").click();
        h.run_steps(2);
        assert!(rx.try_iter().any(|c| matches!(
            c,
            UiCommand::Control {
                command: Command::TrimMemory,
                ..
            }
        )));
        assert!(
            h.query_by_label_contains("1 process limited right now")
                .is_some()
        );
        assert!(
            h.query_by_label_contains("memory guard above 90% RAM")
                .is_none()
        );
        h.get_all_by_label("Details").next().unwrap().click();
        h.run_steps(2);
        assert_eq!(h.state().state.tab, Tab::Processes);
        assert!(h.state().state.processes.selected.is_some());
    }

    #[test]
    fn overview_explains_missing_service_and_bad_configs() {
        // Local mode: no service.
        let (h, _rx) = overview_app(data());
        assert!(
            h.query_by_label_contains("service is not running")
                .is_some()
        );
        drop(h);

        let mut d = data();
        d.mode = Mode::Service {
            admin: false,
            verified: true,
        };
        d.config = Some(Ok((
            "c".into(),
            "dry_run = false\n[governor]\nhigh_cpu_percent = 85.0\n".into(),
        )));
        // Already elevated: a restart would change nothing, so none is
        // offered (the status bar's own button hides too).
        d.elevated = true;
        let (mut h, rx) = overview_app(d);
        assert!(h.query_by_label_contains("Protection is on").is_some());
        assert!(h.query_by_label("Custom (edited in Settings)").is_some());
        assert!(
            h.query_by_label("Changing it needs administrator rights.")
                .is_some()
        );
        assert!(h.query_by_label("Restart as administrator").is_none());
        // Not elevated: offered here and in the status bar.
        h.state().backend.data().elevated = false;
        h.run_steps(2);
        rx.try_iter().for_each(drop);
        h.get_all_by_label("Restart as administrator")
            .next()
            .unwrap()
            .click();
        h.run_steps(2);
        assert!(
            rx.try_iter()
                .any(|c| matches!(c, UiCommand::RestartElevated))
        );
        h.get_all_by_label("⋯").next().unwrap().click();
        h.run_steps(2);
        h.get_by_label("Limit…").click();
        h.run_steps(2);
        assert_eq!(h.state().state.tab, Tab::Limits);
        drop(h);

        let mut d = data();
        d.mode = Mode::Service {
            admin: true,
            verified: true,
        };
        d.config = Some(Ok(("c".into(), "dry_run = 3".into())));
        let (h, _rx) = overview_app(d);
        assert!(
            h.query_by_label_contains("configuration is invalid")
                .is_some()
        );
        drop(h);

        // No snapshot and no events yet.
        let mut d = data();
        d.snapshot = None;
        d.events.clear();
        let (h, _rx) = overview_app(d);
        assert!(h.query_by_label_contains("Nothing yet").is_some());
    }

    #[test]
    fn about_tab_is_reachable() {
        let (mut h, _rx) = overview_app(data());
        nav_to(&mut h, "About");
        h.run_steps(2);
        assert!(
            h.query_by_label(&format!("Version {}", env!("CARGO_PKG_VERSION")))
                .is_some()
        );
        assert!(h.query_by_label_contains("github").is_none());
        assert!(h.query_by_label_contains("MIT").is_none());
    }

    #[test]
    fn delete_in_search_does_not_offer_to_end_the_selected_process() {
        let (mut h, _rx) = kill_app(Tab::Processes);
        h.state_mut().state.processes.selected = Some(ProcessRef::from(&crate::ui_tests::proc(
            100,
            4,
            "alpha.exe",
            20.0,
        )));
        h.run_steps(2);
        // Control: Delete from the table still asks before ending anything.
        h.key_press(egui::Key::Delete);
        h.run_steps(2);
        assert!(h.state().state.confirm.is_some());
        h.get_by_label("Cancel").click();
        h.run_steps(2);

        h.key_press_modifiers(egui::Modifiers::COMMAND, egui::Key::F);
        h.run_steps(2);
        h.key_press(egui::Key::Delete);
        h.run_steps(2);
        assert!(
            h.state().state.confirm.is_none(),
            "Delete belongs to the search field while editing"
        );
    }

    #[test]
    fn ctrl_tab_goes_through_the_pages_and_escape_closes_the_details() {
        let (mut h, _rx) = kill_app(Tab::Processes);
        h.run();
        h.get_by_label("alpha.exe").click();
        h.run_steps(2);
        assert!(h.state().state.processes.selected.is_some());
        h.key_press(egui::Key::Escape);
        h.run_steps(2);
        assert!(h.state().state.processes.selected.is_none());
        h.key_press_modifiers(egui::Modifiers::COMMAND, egui::Key::Tab);
        h.run_steps(2);
        assert_eq!(h.state().state.tab, Tab::Performance);
        h.key_press_modifiers(
            egui::Modifiers::COMMAND | egui::Modifiers::SHIFT,
            egui::Key::Tab,
        );
        h.run_steps(2);
        assert_eq!(h.state().state.tab, Tab::Processes);
        // From the first page back to the last.
        h.state_mut().state.tab = Tab::Overview;
        h.key_press_modifiers(
            egui::Modifiers::COMMAND | egui::Modifiers::SHIFT,
            egui::Key::Tab,
        );
        h.run_steps(2);
        assert_eq!(h.state().state.tab, Tab::About);
    }

    #[test]
    fn event_search_and_full_message_details_work_in_compact_and_wide_themes() {
        use crate::event_rows::Source::Service;
        for theme in [egui::Theme::Dark, egui::Theme::Light] {
            for size in [[820.0, 500.0], [1440.0, 1000.0]] {
                let mut d = data();
                d.events[0].message =
                    "A detailed diagnostic with a path C:\\Apps\\alpha.exe and a reason. "
                        .repeat(6);
                let message = d.events[0].message.clone();
                let mut h = Harness::builder()
                    .allow_missing_glyphs()
                    .with_size(size)
                    .build_ui_state(
                        |ui, (d, view): &mut (Data, EventsView)| {
                            crate::theme::apply(ui.ctx());
                            ui.ctx().set_theme(theme);
                            let _ = events(ui, d, view);
                        },
                        (d, EventsView::default()),
                    );
                h.run();
                for query in ["ALPHA.EXE", "100", "detailed diagnostic"] {
                    h.state_mut().1.search = query.into();
                    h.run();
                    assert!(h.query_by_label("1 of 1 event").is_some());
                }
                h.state_mut().1.search = "no-such-event".into();
                h.run();
                assert!(h.query_by_label("0 of 1 event").is_some());
                h.get_by_label("Clear search").click();
                h.run();
                assert!(h.state().1.search.is_empty());
                h.get_by_label(&message).focus();
                h.run();
                h.key_press(egui::Key::Enter);
                h.run();
                assert_eq!(h.state().1.selected, Some((Service, 1, 1_700_000_000_000)));
                assert!(h.query_by_label("Event details").is_some());
                h.get_by_label("Copy message").click();
                h.run_steps(1);
                assert!(h.output().platform_output.commands.iter().any(|command|
                    matches!(command, egui::OutputCommand::CopyText(text) if text == &message)),
                    "copy emits the entire message rather than its clipped table text");
                h.run();
                assert!(h.query_by_label("Event details").is_some());
                h.state_mut().1.search = "no-such-event".into();
                h.run();
                assert!(
                    h.query_by_label("Event details").is_some(),
                    "filtering keeps the open diagnostic"
                );
                h.get_by_label("Clear search").click();
                h.run();
                h.get_by_label("Close details").click();
                h.run();
                assert_eq!(h.state().1.selected, None);
                h.state_mut().1.selected = Some((Service, 1, 1_700_000_000_000));
                h.state_mut().0.events[0].id = 2;
                h.run();
                assert_eq!(
                    h.state().1.selected,
                    None,
                    "eviction also clears details in a nonempty buffer"
                );
                h.state_mut().1.selected = Some((Service, 2, 1_700_000_000_000));
                h.state_mut().0.events[0].unix_ms += 1;
                h.run();
                assert_eq!(
                    h.state().1.selected,
                    None,
                    "reused IDs after a restart cannot replace an open diagnostic"
                );
                h.state_mut().1.selected = Some((Service, 2, 1_700_000_000_001));
                h.state_mut().0.events.clear();
                h.run();
                assert_eq!(
                    h.state().1.selected,
                    None,
                    "evicted events leave no stale detail"
                );
                assert!(h.query_by_label("No events yet.").is_some());
            }
        }
    }

    /// The Events page with the intents it asked for, as text.
    fn events_page(d: Data) -> Harness<'static, (Data, EventsView, Vec<String>)> {
        Harness::builder()
            .allow_missing_glyphs()
            .with_size([1100.0, 700.0])
            .build_ui_state(
                |ui, (d, view, asked): &mut (Data, EventsView, Vec<String>)| {
                    for intent in events(ui, d, view) {
                        asked.push(match intent {
                            Intent::ShowContainers => "containers".into(),
                            Intent::ShowSensors => "sensors".into(),
                            Intent::Reveal(p) => format!("reveal {} {}", p.pid, p.name),
                            _ => "other".into(),
                        });
                    }
                },
                (d, EventsView::default(), Vec::new()),
            )
    }

    #[test]
    fn events_list_container_alerts_and_sensor_changes_with_their_source() {
        use crate::container_alerts::{Kind, Notice, Resource};
        use crate::event_rows::Source;
        let mut d = data();
        d.events.push_back(wtm_ipc::Event {
            id: 2,
            unix_ms: 1_700_000_000_500,
            level: EventLevel::Warn,
            pid: None,
            name: None,
            message: "Cooling CPU Fan: back on hardware automatic, its temperature sensor is missing or stale".into(),
            notify: false,
        });
        d.container_alerts.notices.push_back(Notice {
            at: std::time::UNIX_EPOCH + Duration::from_millis(1_700_000_000_200),
            name: "web-0".into(),
            kind: Kind::Above {
                resource: Resource::Memory,
                share: 95.0,
                docker: None,
                lasted: Duration::from_secs(60),
            },
        });
        let mut h = events_page(d);
        h.run();
        assert!(h.query_by_label("3 of 3 events").is_some());
        h.get_by_role_and_label(egui::accesskit::Role::Button, "Docker")
            .click();
        h.run();
        assert_eq!(h.state().1.source, Some(Source::Docker));
        assert!(h.query_by_label("1 of 3 events").is_some());
        let notice = h.state().0.container_alerts.notices[0].text();
        h.get_by_label(&notice).click();
        h.run();
        assert!(
            h.query_by_label_contains("Noticed by this window's Docker reader")
                .is_some()
        );
        h.get_by_label("Show in Containers").click();
        h.run();
        assert_eq!(h.state().2, ["containers"]);
        assert!(h.query_by_label("Show process").is_none());

        // A cooling change from the service opens Sensors & cooling.
        h.get_by_role_and_label(egui::accesskit::Role::Button, "Service")
            .click();
        h.run();
        assert!(h.query_by_label("2 of 3 events").is_some());
        assert!(
            h.query_by_label("Event details").is_some(),
            "filtering keeps the open detail"
        );
        h.get_by_label_contains("Cooling CPU Fan").click();
        h.run();
        assert!(
            h.query_by_label_contains("lasted about six seconds")
                .is_some()
        );
        assert!(
            h.query_by_label_contains("Logged by the TaskCat service")
                .is_some()
        );
        h.get_by_label("Show sensors").click();
        h.run();
        assert_eq!(h.state().2, ["containers", "sensors"]);

        // A governor decision about a process that still runs.
        h.get_by_label("Governor: priority below normal").click();
        h.run();
        h.get_by_label("Show process").click();
        h.run();
        assert_eq!(h.state().2.last().unwrap(), "reveal 100 alpha.exe");
        assert!(h.query_by_label("Show sensors").is_none());
    }

    #[test]
    fn an_event_about_an_ended_process_does_not_reveal_a_new_one_with_its_pid() {
        let mut d = data();
        d.events[0].name = Some("ended.exe".into());
        let mut h = events_page(d);
        h.run();
        h.get_by_label("Governor: priority below normal").click();
        h.run();
        assert!(h.query_by_label("Show process").is_none());
        assert!(
            h.query_by_label("The process is no longer running.")
                .is_some()
        );
    }

    #[test]
    fn container_alerts_alone_fill_the_events_page_and_the_chart_markers() {
        let mut d = timeline_fixture(true);
        d.container_alerts
            .notices
            .push_back(crate::container_alerts::Notice {
                at: std::time::UNIX_EPOCH + Duration::from_millis(1_700_000_250_000),
                name: "web-0".into(),
                kind: crate::container_alerts::Kind::Stopped,
            });
        let text = d.container_alerts.notices[0].text();
        let (mut h, _) = overview_app(d);
        h.state_mut().state.tab = Tab::Performance;
        h.run_steps(3);
        h.get_by_label("Recent events in view (1)").click();
        h.run_steps(2);
        h.get_by_label_contains(&format!("Docker · {text}")).click();
        h.run_steps(2);
        assert_eq!(h.state().state.charts.cursor, Some(1_700_000_250_000));
        h.state_mut().state.tab = Tab::Events;
        h.run_steps(2);
        assert!(h.query_by_label("No events yet.").is_none());
        assert!(h.query_by_label(&text).is_some());
    }

    #[test]
    fn event_search_matches_the_displayed_translation() {
        let _language = crate::i18n::scope(crate::i18n::Language::Turkish);
        let mut d = data();
        d.events[0].message =
            "Governor: priority BelowNormal (system CPU 98%, process at 40.0% (step 1/3))".into();
        let mut h = Harness::builder()
            .allow_missing_glyphs()
            .with_size([820.0, 500.0])
            .build_ui_state(
                |ui, (d, view): &mut (Data, EventsView)| {
                    let _ = events(ui, d, view);
                },
                (d, EventsView::default()),
            );
        let translated = crate::i18n::message(&h.state().0.events[0].message).into_owned();
        assert_ne!(
            translated,
            h.state().0.events[0].message,
            "fixture must exercise translated text"
        );
        h.state_mut().1.search = translated.to_lowercase();
        h.run();
        assert!(
            h.query_by_label(&crate::i18n::format(
                "{0} of {1} events",
                &["1".into(), "1".into()]
            ))
            .is_some()
        );
        h.state_mut().1.level = Some(EventLevel::Error);
        h.run();
        assert!(
            h.query_by_label(&crate::i18n::format(
                "{0} of {1} events",
                &["0".into(), "1".into()]
            ))
            .is_some()
        );
    }

    #[test]
    fn events_filter_by_level_and_stale_data_is_flagged_in_the_status_bar() {
        let mut h = Harness::builder()
            .allow_missing_glyphs()
            .with_size([1000.0, 600.0])
            .build_ui_state(
                |ui, (d, view): &mut (Data, EventsView)| {
                    events(ui, d, view);
                    mode_badge(
                        ui,
                        Mode::Service {
                            admin: true,
                            verified: true,
                        },
                        crate::backend::ServiceProblem::NotRunning,
                        Some(Some(Duration::from_secs(42))),
                    );
                },
                (data(), EventsView::default()),
            );
        h.run();
        let count = h.state().0.events.len();
        let total = count.to_string();
        let noun = if count == 1 { "event" } else { "events" };
        assert!(
            h.query_by_label(&format!("{total} of {total} {noun}"))
                .is_some()
        );
        assert!(h.query_by_label("● Service · no data for 42 s").is_some());
        h.get_by_label("Errors").click();
        h.run();
        assert_eq!(h.state().1.level, Some(EventLevel::Error));
        assert!(h.query_by_label("No events of this kind").is_some());
        h.get_by_label("All events").click();
        h.run();
        assert!(h.query_by_label("No events of this kind").is_none());
    }

    #[test]
    fn process_details_can_be_closed_and_themes_can_be_changed() {
        let (mut h, _rx) = kill_app(Tab::Processes);
        h.run();
        h.get_by_label("alpha.exe").click();
        h.run_steps(2);
        assert!(h.state().state.processes.selected.is_some());
        h.get_by_label("Close details").click();
        h.run_steps(2);
        assert!(h.state().state.processes.selected.is_none());
        nav_to(&mut h, "Settings");
        h.run_steps(2);
        h.get_by_label("Light").click();
        h.run_steps(2);
        assert_eq!(h.ctx.theme(), egui::Theme::Light);
        h.get_by_label("Dark").click();
        h.run_steps(2);
        assert_eq!(h.ctx.theme(), egui::Theme::Dark);
        h.get_by_label("System").click();
        h.run_steps(2);
        assert_eq!(
            h.ctx.options(|o| o.theme_preference),
            egui::ThemePreference::System
        );
    }

    #[test]
    fn process_resource_cards_navigate_and_the_preference_survives_restart() {
        for (label, resource) in [
            ("CPU: 42%", crate::overview::Resource::Cpu),
            ("Memory: 8.0 GiB", crate::overview::Resource::Memory),
            ("GPU: 12%", crate::overview::Resource::Gpu),
        ] {
            let (mut h, rx) = kill_app(Tab::Processes);
            h.run_steps(2);
            h.get_by_role_and_label(egui::accesskit::Role::Button, label)
                .click();
            h.run_steps(2);
            assert_eq!(h.state().state.tab, Tab::Performance);
            assert!(
                rx.try_iter()
                    .all(|c| !matches!(c, UiCommand::Control { .. }))
            );
            // The navigation focus is consumed by the Performance renderer.
            assert_eq!(h.state().state.performance_focus, None, "{resource:?}");
        }
        let (mut h, _) = kill_app(Tab::Settings);
        h.run_steps(2);
        h.get_by_label("Show resource cards above processes")
            .click();
        h.run_steps(2);
        assert!(!h.state().state.resource_strip);
        let encoded = serde_json::to_string(&h.state().state.prefs()).unwrap();
        let mut restored = UiState::default();
        restored.apply(serde_json::from_str(&encoded).unwrap());
        assert!(!restored.resource_strip);
        let old: Prefs = serde_json::from_str("{}").unwrap();
        assert!(old.resource_strip, "older preferences receive the default");
    }

    #[test]
    fn process_resource_cards_wait_for_a_sample_and_keep_selection_on_navigation() {
        let (mut h, _) = kill_app(Tab::Processes);
        h.state().backend.data().snapshot = None;
        h.run_steps(2);
        assert!(h.query_by_label("Loading processes…").is_some());
        assert!(h.query_by_label("CPU: 42%").is_none());
        h.state().backend.data().snapshot = Some(std::sync::Arc::new(crate::ui_tests::snapshot()));
        h.run_steps(2);
        h.get_by_label("alpha.exe").click();
        h.run_steps(2);
        let selected = h.state().state.processes.selected.clone();
        assert!(h.query_by_label("Process inspector").is_some());
        h.get_by_role_and_label(egui::accesskit::Role::Button, "CPU: 42%")
            .click();
        h.run_steps(2);
        assert_eq!(h.state().state.processes.selected, selected);
    }

    #[test]
    fn compact_process_inspection_keeps_filters_and_actions_reachable() {
        let (backend, rx) = Backend::offline(data());
        let selected = ProcessRef::from(&crate::ui_tests::snapshot().processes[2]);
        let mut state = UiState {
            tab: Tab::Processes,
            check_updates: false,
            ..Default::default()
        };
        state.processes.selected = Some(selected.clone());
        let mut h = Harness::builder()
            .allow_missing_glyphs()
            .with_size([820.0, 500.0])
            .build_eframe(|_| App {
                backend,
                state,
                tray: None,
                frames: Default::default(),
            });
        h.run_steps(3);
        h.get_by_label("All processes").click();
        h.run_steps(2);
        h.get_by_label("High CPU").click();
        h.run_steps(2);
        assert_eq!(
            h.state().state.processes.filter,
            crate::processes::QuickFilter::Cpu
        );
        assert_eq!(h.state().state.processes.selected.as_ref(), Some(&selected));
        let action = h.get_by_label("More actions");
        assert!(action.rect().max.y < 440.0);
        action.click();
        h.run_steps(2);
        h.get_by_label("Suspend").click();
        h.run_steps(2);
        // Suspending freezes the program, so it is confirmed first.
        assert!(!rx.try_iter().any(|c| matches!(
            c,
            UiCommand::Control {
                command: Command::Suspend,
                ..
            }
        )));
        assert_eq!(
            h.state().state.confirm.as_ref().map(|c| c.1),
            Some(Command::Suspend)
        );
        // The dialog appears on the frame after the request.
        h.run();
        h.get_all_by_role_and_label(egui::accesskit::Role::Button, "Suspend")
            .last()
            .unwrap()
            .click();
        h.run_steps(2);
        assert!(rx.try_iter().any(|c| matches!(c, UiCommand::Control { target, command: Command::Suspend } if target == selected)));
    }

    #[test]
    fn navigation_collapses_to_icons_by_choice_or_on_narrow_windows() {
        let (mut h, _rx) = overview_app(data());
        // Command Deck pillar icons carry full accessible names on both wide and narrow windows.
        for pillar in [
            "Monitor",
            "Security Center",
            "Toolkit & Optimizer",
            "Governor",
            "Settings",
            "About",
        ] {
            assert!(h.query_by_label(pillar).is_some(), "missing pillar {pillar}");
        }
        nav_to(&mut h, "Firewall");
        h.run_steps(2);
        assert_eq!(h.state().state.tab, Tab::PacketTrace);
        nav_to(&mut h, "Settings");
        h.run_steps(2);
        assert_eq!(h.state().state.tab, Tab::Settings);
        drop(h);

        let (backend, _rx) = Backend::offline(data());
        let mut h = Harness::builder()
            .allow_missing_glyphs()
            .with_size([900.0, 700.0])
            .build_eframe(|_| App {
                backend,
                state: UiState::default(),
                tray: None,
                frames: Default::default(),
            });
        h.run_steps(2);
        assert!(
            h.query_by_label("Monitor").is_some(),
            "compact pillar dock remains accessible on narrow windows"
        );
    }

    #[test]
    fn language_picker_changes_immediately_and_keeps_the_old_choice_on_save_failure() {
        use crate::i18n::{Language, scope};
        let mut h = Harness::builder().allow_missing_glyphs().build_ui_state(
            |ui, state: &mut UiState| {
                let _language = scope(state.language);
                language_settings(ui, state, |language| {
                    if language == Language::French {
                        Err(std::io::Error::new(
                            std::io::ErrorKind::PermissionDenied,
                            "denied",
                        ))
                    } else {
                        Ok(())
                    }
                });
            },
            UiState {
                language: Language::English,
                ..UiState::default()
            },
        );
        // The list scrolls: bring each choice into view before clicking it.
        let choose = |h: &mut Harness<'_, UiState>, name: &str| {
            h.get_by_role(egui::accesskit::Role::ComboBox).click();
            h.run();
            h.get_by_label(name).scroll_to_me();
            h.run();
            h.get_by_label(name).click();
            h.run();
        };
        choose(&mut h, "Türkçe");
        assert_eq!(h.state().language, Language::Turkish);
        assert!(h.query_by_label("Dil").is_some());
        choose(&mut h, "Français");
        assert_eq!(h.state().language, Language::Turkish);
        assert!(h.query_by_label("Dil kaydedilemedi: denied").is_some());
    }

    #[test]
    fn every_page_renders_in_every_language() {
        use crate::i18n::{Language, scope};
        for language in Language::TRANSLATED {
            let _language = scope(language);
            let mut d = data();
            d.hardware = crate::sensors::fixture();
            let (backend, _rx) = Backend::offline(d);
            let mut h = Harness::builder()
                .allow_missing_glyphs()
                .with_size([1320.0, 900.0])
                .build_eframe(|cc| {
                    crate::theme::install_fonts(&cc.egui_ctx);
                    App {
                        backend,
                        state: UiState {
                            language,
                            autostart: Some(false),
                            check_updates: false,
                            ..UiState::default()
                        },
                        tray: None,
                        frames: Default::default(),
                    }
                });
            for (tab, _, _) in NAV {
                h.state_mut().state.tab = tab;
                h.run_steps(2);
                assert!(
                    h.query_by_label(tab.subtitle()).is_none(),
                    "{language:?} {tab:?}"
                );
                // The field may start the translation; match its longest literal part.
                let received = crate::i18n::tr("Data measured {0}s ago");
                let literal = received.split("{0}").max_by_key(|p| p.len()).unwrap();
                assert_eq!(
                    h.query_by_label_contains(literal).is_some(),
                    !matches!(tab, Tab::Hardware | Tab::InstalledApps),
                    "{language:?} {tab:?}"
                );
            }
            h.state_mut().backend.data().sample_error =
                Some("The service has not supplied a sample.".into());
            h.run_steps(2);
            assert!(
                h.query_by_label(crate::i18n::tr("Monitoring data is out of date"))
                    .is_some()
            );
            assert!((200.0..=280.0).contains(&nav_width(&h.ctx)));
        }
    }

    #[cfg(feature = "visual-tests")]
    #[test]
    #[ignore = "bounded, opt-in native render of the process header menu"]
    fn render_process_context_review() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/process-context-review");
        std::fs::create_dir_all(&root).unwrap();
        for (name, theme, size) in [
            ("light", egui::Theme::Light, [1440.0, 900.0]),
            ("dark-compact", egui::Theme::Dark, [820.0, 620.0]),
        ] {
            let mut d = data();
            let p = d
                .snapshot
                .as_ref()
                .unwrap()
                .processes
                .iter()
                .find(|p| p.pid == 100)
                .unwrap();
            let path = r"C:\Example\alpha.exe".to_owned();
            d.image_paths.insert((p.pid, p.create_time), path.clone());
            d.descriptions.insert(path, Some("Example Editor".into()));
            let (backend, _commands) = Backend::offline(d);
            let mut h = Harness::builder()
                .allow_missing_glyphs()
                .with_size(size)
                .with_theme(theme)
                .build_eframe(|cc| {
                    crate::theme::install_fonts(&cc.egui_ctx);
                    crate::theme::apply(&cc.egui_ctx);
                    cc.egui_ctx.set_theme(theme);
                    App {
                        backend,
                        state: UiState {
                            tab: Tab::Processes,
                            check_updates: false,
                            ..Default::default()
                        },
                        tray: None,
                        frames: Default::default(),
                    }
                });
            crate::inventory::set_test_inventory(&h.ctx, Some(Ok(b"[]")));
            h.run_steps(3);
            assert!(h.query_by_label("Example Editor  alpha.exe").is_some());
            for option in ["Row separators", "Column separators"] {
                egui::Popup::close_all(&h.ctx);
                h.run_steps(2);
                h.get_by_label("Name").click_secondary();
                h.run_steps(2);
                h.get_by_label("Appearance").hover();
                h.run_steps(3);
                h.get_by_label(option).scroll_to_me();
                h.run_steps(2);
                h.get_by_label(option).click();
                h.run_steps(2);
            }
            egui::Popup::close_all(&h.ctx);
            h.run_steps(2);
            h.get_by_label("Name").click_secondary();
            h.run_steps(2);
            assert!(h.query_by_label("Sort ascending").is_some());
            let last = h.get_by_label("Appearance").rect();
            assert!(
                last.min.y >= 0.0 && last.max.y <= size[1],
                "context menu fits {name}: {last:?}"
            );
            let path = root.join(format!("{name}.png"));
            h.render().expect("GPU render").save(&path).unwrap();
            println!("Rendered {}", path.display());
            if name == "light" {
                h.key_press(egui::Key::Escape);
                h.event(egui::Event::PointerMoved(egui::pos2(12.0, 12.0)));
                h.run_steps(3);
                let path = root.join("light-table.png");
                h.render().expect("GPU render").save(&path).unwrap();
                println!("Rendered {}", path.display());
            }
            if name == "dark-compact" {
                egui::Popup::close_all(&h.ctx);
                h.run_steps(2);
                h.get_by_label("Example Editor  alpha.exe")
                    .click_secondary();
                h.run_steps(3);
                for label in ["Details", "Diagnostics"] {
                    let rect = h.get_by_label(label).rect();
                    assert!(
                        rect.min.y >= 0.0 && rect.max.y <= size[1],
                        "process menu fits: {label} {rect:?}"
                    );
                    assert_eq!(
                        h.ctx.layer_id_at(rect.center()).map(|layer| layer.order),
                        Some(egui::Order::Foreground),
                        "process action is inside the popup: {label}"
                    );
                }
                let path = root.join("dark-compact-process.png");
                h.render().expect("GPU render").save(&path).unwrap();
                println!("Rendered {}", path.display());
            }
        }
    }

    #[cfg(feature = "visual-tests")]
    #[test]
    #[ignore = "bounded native review of headerless workspaces and full-width settings"]
    fn render_headerless_workspace_review() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/headerless-workspace-review");
        std::fs::create_dir_all(&root).unwrap();
        for (tab, page, theme, size, name) in [
            (
                Tab::Settings,
                crate::settings::Page::Appearance,
                egui::Theme::Light,
                [1920.0, 1000.0],
                "appearance-wide-light",
            ),
            (
                Tab::Settings,
                crate::settings::Page::Service,
                egui::Theme::Dark,
                [1440.0, 900.0],
                "service-wide-dark",
            ),
            (
                Tab::Settings,
                crate::settings::Page::File,
                egui::Theme::Light,
                [820.0, 620.0],
                "file-compact-light",
            ),
            (
                Tab::Processes,
                crate::settings::Page::Appearance,
                egui::Theme::Dark,
                [1440.0, 900.0],
                "processes-wide-dark",
            ),
        ] {
            let mut data = data();
            data.mode = Mode::Service {
                admin: true,
                verified: true,
            };
            data.elevated = true;
            data.config = Some(Ok((
                "config.toml".into(),
                wtm_policy::DEFAULT_CONFIG_TOML.into(),
            )));
            let (backend, _commands) = Backend::offline(data);
            let mut h = Harness::builder()
                .allow_missing_glyphs()
                .with_size(size)
                .with_theme(theme)
                .build_eframe(|cc| {
                    crate::theme::install_fonts(&cc.egui_ctx);
                    crate::theme::apply(&cc.egui_ctx);
                    cc.egui_ctx.set_theme(theme);
                    let mut state = UiState {
                        tab,
                        autostart: Some(false),
                        prefer_administrator: Some(false),
                        check_updates: false,
                        ..Default::default()
                    };
                    state.config.page = page;
                    App {
                        backend,
                        state,
                        tray: None,
                        frames: Default::default(),
                    }
                });
            crate::inventory::set_test_inventory(&h.ctx, Some(Ok(b"[]")));
            h.run_steps(3);
            assert!(h.query_by_label(tab.subtitle()).is_none());
            if tab == Tab::Processes {
                let rect = h.get_by_label("Inspector").rect();
                assert!(
                    rect.min.y > size[1] * 0.8 && rect.max.y <= size[1],
                    "Inspector is reachable in the footer: {rect:?}"
                );
            }
            let path = root.join(format!("{name}.png"));
            h.render().expect("GPU render").save(&path).unwrap();
            println!("Rendered {}", path.display());
        }
    }

    #[cfg(feature = "visual-tests")]
    #[test]
    #[ignore = "bounded native review of table density and appearance controls"]
    fn render_table_pages_review() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/table-pages-review");
        std::fs::create_dir_all(&root).unwrap();
        for (tab, theme, size, density, name) in [
            (
                Tab::InstalledApps,
                egui::Theme::Light,
                [1440.0, 900.0],
                crate::preferences::Density::Compact,
                "applications-compact-light",
            ),
            (
                Tab::Containers,
                egui::Theme::Dark,
                [1440.0, 900.0],
                crate::preferences::Density::Comfortable,
                "containers-comfortable-dark",
            ),
            (
                Tab::Settings,
                egui::Theme::Light,
                [820.0, 620.0],
                crate::preferences::Density::Standard,
                "appearance-compact-light",
            ),
            (
                Tab::Startup,
                egui::Theme::Dark,
                [820.0, 620.0],
                crate::preferences::Density::Standard,
                "startup-compact-dark",
            ),
        ] {
            let mut data = data();
            data.docker = std::sync::Arc::new(crate::containers::fixture());
            if tab == Tab::Startup {
                let entries = data.startup.as_mut().unwrap();
                let mut backup = entries[0].clone();
                backup.name = "Backup agent".into();
                backup.command = r"C:\Tools\backup.exe --background".into();
                backup.enabled = false;
                let mut helper = entries[0].clone();
                helper.name = "Hardware helper".into();
                helper.command = r"C:\Tools\hardware.exe /quiet".into();
                helper.scope = wtm_core::startup::StartupScope::AllUsers;
                entries.extend([backup, helper]);
            }
            let (backend, _commands) = Backend::offline(data);
            let mut h = Harness::builder()
                .allow_missing_glyphs()
                .with_size(size)
                .with_theme(theme)
                .build_eframe(|cc| {
                    crate::theme::install_fonts(&cc.egui_ctx);
                    crate::theme::apply(&cc.egui_ctx);
                    cc.egui_ctx.set_theme(theme);
                    let mut state = UiState {
                        tab,
                        installed_apps: crate::installed_apps::fixture(),
                        autostart: Some(false),
                        prefer_administrator: Some(false),
                        check_updates: false,
                        ..Default::default()
                    };
                    state.display.density = density;
                    state.config.page = crate::settings::Page::Appearance;
                    App {
                        backend,
                        state,
                        tray: None,
                        frames: Default::default(),
                    }
                });
            crate::inventory::set_test_inventory(&h.ctx, Some(Ok(b"[]")));
            h.state_mut().state.tab = Tab::Settings;
            h.run_steps(3);
            for label in ["Row separators", "Column separators"] {
                h.get_by_label(label).click();
                h.run_steps(2);
            }
            h.state_mut().state.tab = tab;
            h.run_steps(3);
            if tab == Tab::Containers {
                h.get_by_label("12.5%").click();
                h.run_steps(2);
            }
            if tab == Tab::Settings {
                for label in ["Row separators", "Column separators"] {
                    let rect = h.get_by_label(label).rect();
                    assert!(
                        rect.min.y >= 0.0 && rect.max.y <= size[1],
                        "appearance control fits: {label}"
                    );
                }
            }
            h.event(egui::Event::PointerMoved(egui::pos2(0.0, 0.0)));
            h.run_steps(2);
            let path = root.join(format!("{name}.png"));
            h.render().expect("GPU render").save(&path).unwrap();
            println!("Rendered {}", path.display());
            if tab == Tab::Startup {
                h.get_by_role_and_label(egui::accesskit::Role::Button, "Disabled")
                    .click();
                h.run_steps(2);
                assert!(h.query_by_label("Backup agent").is_some());
                assert!(h.query_by_label("Updater").is_none());
                let path = root.join("startup-disabled-compact-dark.png");
                h.render().expect("GPU render").save(&path).unwrap();
                println!("Rendered {}", path.display());
            }
        }
    }

    /// New product workspaces use synthetic data and never start a native query.
    #[test]
    fn render_product_expansion_review() {
        // Headless coverage remains complete. Keep native driver allocations
        // bounded on the developer desktop; full GPU matrices belong in a VM.
        #[cfg(feature = "visual-tests")]
        let capture_limit = if std::env::var("HCK_VISUAL_VM").as_deref() == Ok("1") {
            usize::MAX
        } else {
            4
        };
        #[cfg(feature = "visual-tests")]
        let mut captures = 0;
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/product-expansion-review");
        std::fs::create_dir_all(&root).unwrap();
        let only = std::env::var("WTM_EXPANSION_LANGS").ok();
        let pages = std::env::var("WTM_EXPANSION_PAGES").ok();
        let cases = std::env::var("WTM_EXPANSION_CASES").ok();
        for language in crate::i18n::Language::TRANSLATED {
            let code = language.code();
            let wanted = only
                .as_ref()
                .map_or(["en", "tr", "de", "fr", "es"].contains(&code), |o| {
                    o.split(',').any(|c| c == code)
                });
            if !wanted {
                continue;
            }
            let _language = crate::i18n::scope(language);
            for (tone, theme) in [("light", egui::Theme::Light), ("dark", egui::Theme::Dark)] {
                for (width, size) in [("wide", [1440.0, 1000.0]), ("compact", [820.0, 640.0])] {
                    for page in [
                        "disk",
                        "disk-details",
                        "gpu",
                        "memory",
                        "network",
                        "battery",
                        "store",
                        "updates",
                        "update-review",
                        "incidents",
                        "file-owners",
                        "rules",
                        "welcome",
                        "shortcuts",
                    ] {
                        if pages
                            .as_ref()
                            .is_some_and(|wanted| !wanted.split(',').any(|p| p == page))
                        {
                            continue;
                        }
                        if cases.as_ref().is_some_and(|wanted| {
                            let case = format!("{tone}:{width}:{page}");
                            !wanted.split(',').any(|c| c == case)
                        }) {
                            continue;
                        }
                        #[cfg(feature = "visual-tests")]
                        {
                            if captures >= capture_limit {
                                println!(
                                    "Local GPU review bounded at {capture_limit} captures. Run the complete matrix only in a disposable VM with HCK_VISUAL_VM=1; regular headless tests retain full coverage."
                                );
                                return;
                            }
                            captures += 1;
                        }
                        let mut d = data();
                        d.config = Some(Ok(("synthetic fixture".into(), String::new())));
                        let (backend, _commands) = Backend::offline(d);
                        let mut state = UiState {
                            language,
                            check_updates: false,
                            ..Default::default()
                        };
                        match page {
                            "disk" | "disk-details" | "gpu" | "memory" | "network" | "battery" => {
                                state.tab = Tab::Hardware;
                                state.hardware_devices = true;
                                state.devices = crate::devices::View::fixture_for(match page {
                                    "disk" => "Disk",
                                    "disk-details" => "DiskDetails",
                                    "gpu" => "GPU",
                                    "memory" => "Memory",
                                    "network" => "Network",
                                    _ => "Battery",
                                });
                            }
                            "store" | "updates" | "update-review" => {
                                state.tab = Tab::InstalledApps;
                                state.applications_page = if page == "store" { 1 } else { 2 };
                                state.packages =
                                    crate::packages::View::fixture(page == "update-review");
                            }
                            "incidents" => {
                                state.tab = Tab::History;
                                state.history_incidents = true;
                                state.incidents = crate::incidents::View::fixture();
                            }
                            "file-owners" => {
                                state.tab = Tab::Disks;
                                state.disks_locks = true;
                                state.file_locks = crate::file_locks::View::fixture();
                            }
                            "rules" => {
                                state.tab = Tab::Governor;
                                state.governor_rules = true;
                                state.rules = crate::rules::View::fixture();
                            }
                            "welcome" => state.experience.guide = true,
                            "shortcuts" => state.experience.help = true,
                            _ => unreachable!(),
                        }
                        let mut h = Harness::builder()
                            .allow_missing_glyphs()
                            .with_size(size)
                            .with_theme(theme)
                            .build_eframe(|cc| {
                                crate::theme::install_fonts(&cc.egui_ctx);
                                crate::theme::apply(&cc.egui_ctx);
                                cc.egui_ctx.set_theme(theme);
                                App {
                                    backend,
                                    state,
                                    tray: None,
                                    frames: Default::default(),
                                }
                            });
                        h.run_steps(3);
                        let path = root.join(format!("{code}-{tone}-{width}-{page}.png"));
                        #[cfg(feature = "visual-tests")]
                        {
                            h.render().expect("GPU render").save(&path).unwrap();
                            println!("Rendered {}", path.display());
                        }
                        #[cfg(not(feature = "visual-tests"))]
                        let _ = path;
                    }
                }
            }
        }
    }

    fn reveal_task_manager_control(h: &mut Harness<'_, App>) -> egui::Rect {
        // Later settings may extend the page below this card. Ask the actual
        // accessible control to scroll into view instead of scrolling to the end.
        // The switch and its row carry the name; after a scroll to the end
        // both can be in the tree, and either one locates the card.
        let label = crate::i18n::tr("Use TaskCat for Ctrl+Shift+Esc");
        h.get_all_by_label(label).next().unwrap().scroll_to_me();
        h.run_steps(20);
        h.get_all_by_label(label).next().unwrap().rect()
    }

    #[test]
    fn task_manager_control_is_reachable_in_compact_settings() {
        let mut d = data();
        d.mode = Mode::Service {
            admin: true,
            verified: true,
        };
        d.elevated = true;
        d.task_manager = Some(Ok(wtm_core::task_manager::State::Windows));
        let (backend, _rx) = Backend::offline(d);
        let mut h = Harness::builder()
            .allow_missing_glyphs()
            .with_size([820.0, 500.0])
            .with_theme(egui::Theme::Dark)
            .build_eframe(|cc| {
                crate::theme::install_fonts(&cc.egui_ctx);
                crate::theme::apply(&cc.egui_ctx);
                App {
                    backend,
                    state: UiState {
                        tab: Tab::Settings,
                        autostart: Some(false),
                        prefer_administrator: Some(false),
                        check_updates: false,
                        ..Default::default()
                    },
                    tray: None,
                    frames: Default::default(),
                }
            });
        h.run_steps(3);
        let checkbox = reveal_task_manager_control(&mut h);
        assert!(
            checkbox.min.y >= 0.0 && checkbox.max.y < 500.0,
            "integration setting is reachable: {checkbox:?}"
        );
    }

    /// Reproducible product screenshots, without connecting to or controlling
    /// the host. Run with `--features visual-tests render_release_review`.
    #[cfg(feature = "visual-tests")]
    #[test]
    fn render_release_review() {
        fn capture(h: &mut Harness<'_, App>, path: &std::path::Path) {
            // Each fixture represents a current snapshot. GPU capture duration
            // must not accidentally dim later pages as stale/offline.
            h.state().backend.data().sample_received_at = Some(Instant::now());
            h.run_steps(2);
            h.render().expect("GPU render").save(path).unwrap();
        }
        let root = std::env::var_os("WTM_REVIEW_OUTPUT")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| {
                std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/visual-review")
            });
        let dpi = std::env::var("WTM_REVIEW_DPI")
            .ok()
            .map(|v| v.parse::<f32>().expect("numeric WTM_REVIEW_DPI"))
            .unwrap_or(1.0);
        assert!((1.0..=2.0).contains(&dpi));
        let root = if dpi == 1.0 {
            root
        } else {
            root.join(format!("dpi-{dpi}"))
        };
        // `WTM_REVIEW_LANGS=en,de` renders only those languages.
        let only = std::env::var("WTM_REVIEW_LANGS").ok();
        for language in crate::i18n::Language::TRANSLATED {
            let code = language.code();
            let wanted = only
                .as_ref()
                .map_or(["en", "tr", "de", "fr", "es"].contains(&code), |o| {
                    o.split(',').any(|c| c == code)
                });
            if !wanted {
                continue;
            }
            let _language = crate::i18n::scope(language);
            let out = root.join("locales").join(code);
            std::fs::create_dir_all(&out).unwrap();
            for (theme_name, theme) in [("dark", egui::Theme::Dark), ("light", egui::Theme::Light)]
            {
                for (size_name, size) in [("wide", [1440.0, 1000.0]), ("compact", [820.0, 500.0])] {
                    for tab in [
                        Tab::Overview,
                        Tab::Containers,
                        Tab::Processes,
                        Tab::Performance,
                        Tab::Disks,
                        Tab::Sensors,
                        Tab::Hardware,
                        Tab::InstalledApps,
                        Tab::Settings,
                        Tab::Governor,
                        Tab::Limits,
                        Tab::Cores,
                        Tab::AppPower,
                        Tab::Events,
                        Tab::Services,
                        Tab::Startup,
                        Tab::Users,
                        Tab::Network,
                        Tab::Ports,
                        Tab::Toolkit,
                        Tab::History,
                        Tab::KillList,
                        Tab::About,
                    ] {
                        if std::env::var("WTM_REVIEW_TABS").ok().is_some_and(|only| {
                            !only.split(',').any(|name| name == format!("{tab:?}"))
                        }) {
                            continue;
                        }
                        let mut d = data();
                        d.docker = std::sync::Arc::new(crate::containers::fixture());
                        d.hardware = crate::sensors::fixture();
                        d.cpu_topology = Some(crate::ui_tests::hybrid_topology());
                        let sensors = crate::sensors::SensorsView::review_fixture(&d.hardware);
                        d.mode = Mode::Service {
                            admin: true,
                            verified: true,
                        };
                        d.elevated = true;
                        d.config = Some(Ok((
                            "config.toml".into(),
                            wtm_policy::DEFAULT_CONFIG_TOML.into(),
                        )));
                        if tab == Tab::Cores {
                            d.config = Some(Ok((
                                "config.toml".into(),
                                format!(
                                    "{}{}",
                                    wtm_policy::DEFAULT_CONFIG_TOML,
                                    crate::cores_view::REVIEW_ENTRIES
                                ),
                            )));
                            if let Some(s) = d.status.as_mut() {
                                s.placement = Some(crate::cores_view::fixture());
                            }
                        }
                        if tab == Tab::AppPower {
                            d.config = Some(Ok((
                                "config.toml".into(),
                                format!(
                                    "{}{}",
                                    wtm_policy::DEFAULT_CONFIG_TOML
                                        .replace("dry_run = true", "dry_run = false"),
                                    crate::app_power_view::REVIEW_ENTRIES
                                        .replace("dry_run = false\n", "")
                                ),
                            )));
                            if let Some(s) = d.status.as_mut() {
                                s.dry_run = false;
                                *s.power = crate::app_power_view::fixture();
                            }
                        }
                        d.telegram = Some(Ok(wtm_policy::TelegramConfig::default()));
                        d.task_manager = Some(Ok(wtm_core::task_manager::State::Windows));
                        let mut snap = d.snapshot.as_deref().unwrap().clone();
                        if tab == Tab::Processes {
                            snap.processes = [
                                ("Code.exe", 12.4, 1340),
                                ("msedge.exe", 8.1, 2670),
                                ("housecat-taskman.exe", 0.3, 43),
                                ("explorer.exe", 0.4, 168),
                                ("WindowsTerminal.exe", 0.6, 89),
                                ("node.exe", 16.2, 684),
                                ("rust-analyzer.exe", 2.4, 1010),
                                ("Spotify.exe", 0.8, 312),
                                ("cargo.exe", 1.3, 54),
                                ("SearchHost.exe", 0.2, 121),
                                ("dwm.exe", 0.5, 86),
                                ("RuntimeBroker.exe", 0.1, 32),
                            ]
                            .into_iter()
                            .enumerate()
                            .map(|(i, (name, cpu, mib))| {
                                let mut p = crate::ui_tests::proc(100 + i as u32, 0, name, cpu);
                                p.private_working_set = mib << 20;
                                p.working_set = p.private_working_set + (20 << 20);
                                p.private_bytes = p.private_working_set + (100 << 20);
                                let now = SystemTime::now()
                                    .duration_since(SystemTime::UNIX_EPOCH)
                                    .unwrap()
                                    .as_secs();
                                p.create_time = 116_444_736_000_000_000
                                    + (now - 7200 - i as u64 * 60) as i64 * 10_000_000;
                                p
                            })
                            .collect();
                            snap.system.process_count = snap.processes.len();
                        }
                        snap.system.core_percent =
                            vec![95.0, 70.0, 10.0, 0.0, 45.0, 8.0, 14.0, 4.0];
                        d.history.cores = snap
                            .system
                            .core_percent
                            .iter()
                            .map(|&load| {
                                (0..crate::backend::CORE_HISTORY_LEN)
                                    .map(|i| {
                                        (load + (i as f32 * 0.2).sin() * 5.0).clamp(0.0, 100.0)
                                    })
                                    .collect()
                            })
                            .collect();
                        d.history.core_kernel = d
                            .history
                            .cores
                            .iter()
                            .map(|series| series.iter().map(|load| load * 0.3).collect())
                            .collect();
                        d.snapshot = Some(std::sync::Arc::new(snap));
                        // Give every graph a full, deterministic history for review.
                        d.history.times.clear();
                        d.history.cpu.clear();
                        d.history.memory.clear();
                        d.history.gpu.clear();
                        d.history.io_read.clear();
                        d.history.io_write.clear();
                        d.history.net_rx.clear();
                        d.history.net_tx.clear();
                        for i in 0..crate::backend::HISTORY_LEN {
                            d.history
                                .times
                                .push_back(1_700_000_000_000 + i as u64 * 1000);
                            d.history
                                .cpu
                                .push_back(30.0 + (i as f32 * 0.09).sin() * 18.0);
                            d.history
                                .memory
                                .push_back(50.0 + (i as f32 * 0.02).sin() * 3.0);
                            d.history
                                .gpu
                                .push_back(12.0 + (i as f32 * 0.12).sin() * 8.0);
                            d.history
                                .io_read
                                .push_back(1000.0 + (i as f32 * 0.07).sin() * 800.0);
                            d.history.io_write.push_back(400.0);
                            d.history
                                .net_rx
                                .push_back(2048.0 + (i as f32 * 0.1).sin() * 1800.0);
                            d.history.net_tx.push_back(512.0);
                        }
                        if tab == Tab::Processes {
                            let p = &d.snapshot.as_ref().unwrap().processes[0];
                            let times = d
                                .history
                                .times
                                .iter()
                                .skip(crate::backend::HISTORY_LEN - 120)
                                .copied()
                                .collect();
                            d.process_history.insert(
                                (p.pid, p.create_time),
                                crate::backend::ProcessHistory {
                                    times,
                                    cpu: (0..120)
                                        .map(|i| 12.0 + (i as f32 * 0.16).sin() * 5.0)
                                        .collect(),
                                    memory: (0..120)
                                        .map(|i| {
                                            p.private_working_set as f32
                                                + (i as f32 * 0.03).sin() * 1_000_000.0
                                        })
                                        .collect(),
                                    ..Default::default()
                                },
                            );
                            d.foreground_pid = Some(p.pid);
                        }
                        if tab == Tab::Overview {
                            d.memory_composition = Some(wtm_sys::memory::Composition {
                                total: 16 << 30,
                                available: 8 << 30,
                                installed: Some(16 << 30),
                                paged_pool: 600 << 20,
                                nonpaged_pool: 300 << 20,
                                modified: Some(400 << 20),
                                standby: Some(5 << 30),
                                free: Some((2 << 30) + (600 << 20)),
                            });
                            let snap = std::sync::Arc::make_mut(d.snapshot.as_mut().unwrap());
                            snap.system.net_adapters = vec![wtm_core::NetAdapterUsage {
                                luid: 1,
                                name: "Ethernet".into(),
                                link_speed: 1_000_000,
                                rx_rate: 2048.0,
                                tx_rate: 512.0,
                                ..Default::default()
                            }];
                        }
                        let (backend, _rx) = Backend::offline(d);
                        let mut h = Harness::builder()
                            .allow_missing_glyphs()
                            .with_size(size)
                            .with_pixels_per_point(dpi)
                            .with_theme(theme)
                            .build_eframe(|cc| {
                                crate::theme::install_fonts(&cc.egui_ctx);
                                cc.egui_ctx.add_font_provider(std::sync::Arc::new(
                                    egui_system_font_provider::SystemFontProvider::new(),
                                ));
                                crate::theme::apply(&cc.egui_ctx);
                                cc.egui_ctx.set_theme(theme);
                                App {
                                    backend,
                                    state: UiState {
                                        tab,
                                        language,
                                        sensors,
                                        installed_apps: crate::installed_apps::fixture(),
                                        autostart: Some(false),
                                        prefer_administrator: Some(false),
                                        check_updates: false,
                                        disks: crate::disks_tab::review_fixture(),
                                        app_power: crate::app_power_view::review_view(),
                                        ..UiState::default()
                                    },
                                    tray: None,
                                    frames: Default::default(),
                                }
                            });
                        if tab == Tab::Hardware {
                            crate::inventory::set_test_inventory(&h.ctx, Some(Ok(br#"[
                                {"kind":"System","fields":["Manufacturer: Example Systems","Model: Workstation","SystemType: x64-based PC"]},
                                {"kind":"BIOS","fields":["Manufacturer: Example Firmware","SMBIOSBIOSVersion: 3.10","ReleaseDate: 2026-08-01"]},
                                {"kind":"CPU","fields":["Name: Example 16-core processor","Manufacturer: Example CPU","NumberOfCores: 16","NumberOfLogicalProcessors: 32","MaxClockSpeed: 5200","L2CacheSize: 16384","L3CacheSize: 131072"]},
                                {"kind":"Motherboard","fields":["Manufacturer: Example Boards","Product: Pro Mainboard","Version: Rev 2"]},
                                {"kind":"RAM","fields":["Manufacturer: Example Memory","PartNumber: DDR5-32","Capacity: 34359738368","SMBIOSMemoryType: 34","FormFactor: 8","ConfiguredClockSpeed: 5600","DeviceLocator: DIMM A1"]},
                                {"kind":"RAM","fields":["Manufacturer: Example Memory","PartNumber: DDR5-32","Capacity: 34359738368","SMBIOSMemoryType: 34","FormFactor: 8","ConfiguredClockSpeed: 5600","DeviceLocator: DIMM B1"]},
                                {"kind":"Disk","fields":["Index: 0","Model: Example NVMe SSD","Size: 2199023255552","InterfaceType: SCSI","FirmwareRevision: 2.0"]},
                                {"kind":"Disk","fields":["Index: 1","Model: Example archive HDD","Size: 4398046511104","InterfaceType: IDE","FirmwareRevision: CC43"]},
                                {"kind":"GPU","fields":["Name: Example graphics adapter","AdapterCompatibility: Example GPU","DriverVersion: 32.1"]}
                            ]"#)));
                        }
                        h.run_steps(3);
                        assert_eq!(
                            h.ctx.global_style().visuals.dark_mode,
                            theme == egui::Theme::Dark
                        );
                        assert!(h.query_by_label(tab.subtitle()).is_none());
                        let path = out.join(format!("{theme_name}-{size_name}-{tab:?}.png"));
                        capture(&mut h, &path);
                        println!("Rendered {}", path.display());
                        if tab == Tab::Performance {
                            h.state_mut().state.performance.page =
                                crate::performance_view::Page::Cpu;
                            h.run_steps(3);
                            capture(
                                &mut h,
                                &out.join(format!("{theme_name}-{size_name}-PerformanceCpu.png")),
                            );
                            // A disk's recorded day: a rhythm, and three hours
                            // the service did not run.
                            let disk = h.state().backend.data().snapshot.as_ref().and_then(|s| {
                                s.system.disks.iter().find_map(wtm_core::DiskUsage::number)
                            });
                            if let Some(number) = disk {
                                let device = crate::performance_view::disk_id(number);
                                let now = std::time::SystemTime::now();
                                let minute =
                                    now.duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()
                                        as i64
                                        / 60;
                                let minutes = (minute - 1440..minute)
                                    .filter(|m| !(minute - 600..minute - 420).contains(m))
                                    .map(|m| {
                                        let phase =
                                            (m % 1440) as f32 / 1440.0 * std::f32::consts::TAU;
                                        let busy = 20.0 + 15.0 * phase.sin();
                                        let spike = if m % 45 == 0 { 3.0 } else { 1.4 };
                                        wtm_ipc::DeviceMinute {
                                            minute: m,
                                            values: [
                                                Some((busy, (busy * spike).min(100.0))),
                                                Some((busy * 2e5, busy * 2e5 * spike)),
                                                Some((busy * 1e5, busy * 1e5 * spike)),
                                            ],
                                        }
                                    })
                                    .collect();
                                h.state().backend.data().device_history =
                                    Some(crate::device_history::Loaded {
                                        device: device.clone(),
                                        hours: 24,
                                        result: Ok(Some(wtm_ipc::DeviceHistory {
                                            label: "Example NVMe SSD 2TB".into(),
                                            minutes,
                                        })),
                                        at: now,
                                    });
                                h.state_mut().state.performance.page =
                                    crate::performance_view::Page::Disk;
                                h.state_mut().state.performance.device = Some(device);
                                h.run_steps(3);
                                h.get_by_label(crate::i18n::tr("Recorded history"))
                                    .scroll_to_me();
                                h.run_steps(10);
                                capture(
                                    &mut h,
                                    &out.join(format!(
                                        "{theme_name}-{size_name}-PerformanceDiskHistory.png"
                                    )),
                                );
                                h.state().backend.data().device_history = None;
                                h.state_mut().state.performance.device = None;
                            }
                            h.state_mut().state.performance.page =
                                crate::performance_view::Page::All;
                        }
                        if tab == Tab::InstalledApps {
                            h.get_by_label("Example Editor").click();
                            h.run_steps(3);
                            capture(
                                &mut h,
                                &out.join(format!(
                                    "{theme_name}-{size_name}-InstalledAppsSelected.png"
                                )),
                            );
                            h.get_by_label(crate::i18n::tr("Uninstall…")).click();
                            h.run_steps(3);
                            capture(
                                &mut h,
                                &out.join(format!(
                                    "{theme_name}-{size_name}-InstalledAppsConfirmation.png"
                                )),
                            );
                            h.get_by_label(crate::i18n::tr("Cancel")).click();
                            h.run_steps(2);
                        }
                        if tab == Tab::Containers {
                            use crate::container_alerts::{Kind, Notice, Resource};
                            let at = std::time::SystemTime::now();
                            let notice = |name: &str, kind| Notice {
                                at,
                                name: name.into(),
                                kind,
                            };
                            {
                                let mut data = h.state().backend.data();
                                let watch = &mut data.container_alerts;
                                watch.notices.extend([
                                    notice(
                                        "web-1",
                                        Kind::Above {
                                            resource: Resource::Cpu,
                                            share: 86.0,
                                            docker: Some(344.0),
                                            lasted: Duration::from_secs(75),
                                        },
                                    ),
                                    notice("web-1", Kind::Back(Resource::Cpu)),
                                    notice(
                                        "database-3",
                                        Kind::Above {
                                            resource: Resource::Memory,
                                            share: 93.0,
                                            docker: None,
                                            lasted: Duration::from_secs(60),
                                        },
                                    ),
                                ]);
                            }
                            h.state_mut().state.container_alerts.enabled = true;
                            h.run_steps(3);
                            capture(
                                &mut h,
                                &out.join(format!("{theme_name}-{size_name}-ContainerAlerts.png")),
                            );
                            h.state().backend.data().container_alerts.notices.clear();
                            h.state_mut().state.container_alerts.enabled = false;
                            h.run_steps(2);
                        }
                        if tab == Tab::Containers {
                            h.state().backend.data().container_history =
                                crate::container_history::fixture(std::time::SystemTime::now());
                            h.state_mut().state.containers.selected = Some(format!("{:064x}", 0));
                            h.run_steps(3);
                            h.get_by_label(crate::i18n::tr("Last 24 hours"))
                                .scroll_to_me();
                            h.run_steps(3);
                            capture(
                                &mut h,
                                &out.join(format!("{theme_name}-{size_name}-ContainerHistory.png")),
                            );
                            h.state().backend.data().container_history = Default::default();
                            h.state_mut().state.containers.selected = None;
                            h.run_steps(2);
                        }
                        if tab == Tab::Settings {
                            h.state_mut().state.config.page = crate::settings::Page::Window;
                            h.run_steps(3);
                            h.get_all_by_label(crate::i18n::tr(
                                "Notify when a container stays above",
                            ))
                            .next()
                            .unwrap()
                            .scroll_to_me();
                            h.run_steps(3);
                            capture(
                                &mut h,
                                &out.join(format!("{theme_name}-{size_name}-SettingsWindow.png")),
                            );
                            h.state_mut().state.config.page = Default::default();
                            h.run_steps(2);
                        }
                        if tab == Tab::Overview {
                            let layout = h.state().state.overview_layout.clone();
                            h.state_mut().state.overview_editor =
                                Some(crate::overview_layout::Editor::new(&layout));
                            h.run_steps(3);
                            capture(
                                &mut h,
                                &out.join(format!("{theme_name}-{size_name}-OverviewLayout.png")),
                            );
                            h.state_mut().state.overview_editor = None;
                            h.run_steps(2);
                        }
                        if tab == Tab::About {
                            h.state_mut().state.support_bundle = Some(Default::default());
                            h.run_steps(3);
                            capture(
                                &mut h,
                                &out.join(format!("{theme_name}-{size_name}-SupportBundle.png")),
                            );
                            h.state_mut().state.support_bundle = None;
                            h.run_steps(2);
                        }
                        if std::env::var_os("WTM_REVIEW_BOTTOMS").is_some()
                            && h.query_by_label(crate::i18n::tr("More below")).is_some()
                        {
                            for (delta, suffix) in [(-100_000.0, Some("Bottom")), (100_000.0, None)]
                            {
                                let viewport = h.ctx.content_rect();
                                h.event(egui::Event::PointerMoved(egui::pos2(
                                    viewport.right() - 28.0,
                                    viewport.center().y,
                                )));
                                h.event(egui::Event::MouseWheel {
                                    unit: egui::MouseWheelUnit::Point,
                                    delta: egui::vec2(0.0, delta),
                                    modifiers: egui::Modifiers::NONE,
                                    phase: egui::TouchPhase::Move,
                                    source: egui::MouseWheelSource::Unknown,
                                });
                                h.run_steps(20);
                                if let Some(suffix) = suffix {
                                    let path = out.join(format!(
                                        "{theme_name}-{size_name}-{tab:?}{suffix}.png"
                                    ));
                                    capture(&mut h, &path);
                                    println!("Rendered {}", path.display());
                                }
                            }
                        }
                        if matches!(tab, Tab::Limits | Tab::KillList) {
                            let config = if tab == Tab::Limits {
                                "dry_run = true\n[[limit]]\nname = \"alpha.exe\"\ncpu_cores = 2.0\nmemory_gb = 8.0\n"
                            } else {
                                KILL_CONFIG
                            };
                            {
                                let mut data = h.state().backend.data();
                                data.config = Some(Ok(("config.toml".into(), config.into())));
                                data.kill_list =
                                    wtm_policy::Config::from_toml(config).unwrap().kill;
                            }
                            h.run_steps(3);
                            let path =
                                out.join(format!("{theme_name}-{size_name}-{tab:?}Configured.png"));
                            capture(&mut h, &path);
                            println!("Rendered {}", path.display());
                            let row = h
                                .get_all_by_label(crate::i18n::tr("Remove"))
                                .next()
                                .unwrap()
                                .rect();
                            h.event(egui::Event::PointerMoved(egui::pos2(
                                size[0] * 0.6,
                                row.center().y,
                            )));
                            h.event(egui::Event::MouseWheel {
                                unit: egui::MouseWheelUnit::Point,
                                delta: egui::vec2(-100_000.0, 0.0),
                                modifiers: egui::Modifiers::NONE,
                                phase: egui::TouchPhase::Move,
                                source: egui::MouseWheelSource::Unknown,
                            });
                            h.run_steps(20);
                            let remove = h
                                .get_all_by_label(crate::i18n::tr("Remove"))
                                .next()
                                .unwrap()
                                .rect();
                            assert!(
                                remove.min.x >= 0.0 && remove.max.x <= size[0],
                                "{code}/{tab:?}: {remove:?}"
                            );
                            let path =
                                out.join(format!("{theme_name}-{size_name}-{tab:?}Actions.png"));
                            capture(&mut h, &path);
                            println!("Rendered {}", path.display());
                        }
                        if std::env::var_os("WTM_REVIEW_PRIMARY").is_some() && tab != Tab::Settings
                        {
                            continue;
                        }
                        if tab == Tab::Disks {
                            assert!(h.query_by_label(crate::i18n::tr("Back to disks")).is_some());
                            assert!(
                                h.query_by_label(crate::i18n::tr("Files being read and written"))
                                    .is_none()
                            );
                            for (view, name) in [
                                (crate::disks_tab::ResultView::Largest, "LargestFiles"),
                                (crate::disks_tab::ResultView::Types, "FileTypes"),
                            ] {
                                h.state_mut().state.disks.view = view;
                                h.run_steps(3);
                                let path =
                                    out.join(format!("{theme_name}-{size_name}-Disk{name}.png"));
                                capture(&mut h, &path);
                                println!("Rendered {}", path.display());
                            }
                            h.get_by_label(crate::i18n::tr("Back to disks")).click();
                            h.run_steps(3);
                            assert!(
                                h.query_by_label(crate::i18n::tr("Open disk analysis"))
                                    .is_some()
                            );
                            let path =
                                out.join(format!("{theme_name}-{size_name}-DiskActivity.png"));
                            capture(&mut h, &path);
                            println!("Rendered {}", path.display());
                        }
                        if tab == Tab::Processes {
                            h.get_by_label(crate::i18n::tr("Inspector")).click();
                            h.run();
                            h.get_by_label(crate::i18n::tr("Always show inspector"))
                                .click();
                            h.run_steps(3);
                            assert!(
                                h.query_by_label(crate::i18n::tr("System overview"))
                                    .is_some()
                            );
                            h.state().backend.data().sample_received_at = Some(Instant::now());
                            h.run_steps(2);
                            let path =
                                out.join(format!("{theme_name}-{size_name}-WorkspaceSystem.png"));
                            capture(&mut h, &path);
                            println!("Rendered {}", path.display());
                            h.event(egui::Event::PointerMoved(egui::pos2(
                                size[0] - 80.0,
                                size[1] * 0.6,
                            )));
                            h.event(egui::Event::MouseWheel {
                                unit: egui::MouseWheelUnit::Point,
                                delta: egui::vec2(0.0, -700.0),
                                modifiers: egui::Modifiers::NONE,
                                phase: egui::TouchPhase::Move,
                                source: egui::MouseWheelSource::Unknown,
                            });
                            h.run_steps(20);
                            let handles = h
                                .get_all_by_role_and_label(
                                    egui::accesskit::Role::Label,
                                    crate::i18n::tr("Handles"),
                                )
                                .max_by(|a, b| a.rect().min.x.total_cmp(&b.rect().min.x))
                                .unwrap();
                            assert!(
                                handles.rect().min.x > size[0] * 0.6
                                    && handles.rect().max.y < size[1] - 40.0,
                                "system counters are reachable in {code}/{size_name}"
                            );
                            h.state().backend.data().sample_received_at = Some(Instant::now());
                            h.run_steps(2);
                            let path = out.join(format!(
                                "{theme_name}-{size_name}-WorkspaceSystemBottom.png"
                            ));
                            capture(&mut h, &path);
                            println!("Rendered {}", path.display());
                            h.get_by_label(crate::i18n::tr("Inspector")).click();
                            h.run();
                            h.get_by_label(crate::i18n::tr("Adaptive inspector"))
                                .click();
                            h.run_steps(2);
                            let selected = {
                                let data = h.state().backend.data();
                                ProcessRef::from(&data.snapshot.as_ref().unwrap().processes[0])
                            };
                            h.state_mut().state.processes.selected = Some(selected);
                            h.run_steps(3);
                            let path =
                                out.join(format!("{theme_name}-{size_name}-ProcessInspector.png"));
                            capture(&mut h, &path);
                            println!("Rendered {}", path.display());
                            let target = {
                                // Inspection changes ordering only; its status
                                // must fit without displacing any table row.
                                let node = h
                                    .query_all_by_label("Code.exe")
                                    .min_by(|a, b| a.rect().min.x.total_cmp(&b.rect().min.x))
                                    .unwrap();
                                node.hover();
                                h.run_steps(2);
                                assert!(
                                    h.query_by_label(crate::i18n::tr(
                                        "Order held · values are live"
                                    ))
                                    .is_some()
                                );
                                let path = out.join(format!(
                                    "{theme_name}-{size_name}-ProcessesInspecting.png"
                                ));
                                capture(&mut h, &path);
                                println!("Rendered {}", path.display());
                                h.get_by_label(crate::i18n::tr("Search:")).hover();
                                h.run_steps(2);
                                h.get_by_label(crate::i18n::tr("Columns")).click();
                                h.run_steps(2);
                                // A kittest click queues pointer move, press and
                                // release together. Let the popup process hover
                                // and finish its layout before querying the click
                                // position; GPU fixtures can expose a stale rect.
                                h.get_by_label(crate::i18n::tr("Arrange columns…")).hover();
                                h.run();
                                h.get_by_label(crate::i18n::tr("Arrange columns…")).click();
                                h.run();
                                if h.query_by_label(crate::i18n::tr("Find a column")).is_none() {
                                    let path = out.join(format!(
                                        "{theme_name}-{size_name}-ColumnEditorFailure.png"
                                    ));
                                    capture(&mut h, &path);
                                }
                                assert!(
                                    h.query_by_label(crate::i18n::tr("Find a column")).is_some()
                                );
                                h.state().backend.data().sample_received_at = Some(Instant::now());
                                h.run_steps(2);
                                let path =
                                    out.join(format!("{theme_name}-{size_name}-ColumnEditor.png"));
                                capture(&mut h, &path);
                                println!("Rendered {}", path.display());
                                h.get_by_label(crate::i18n::tr("Cancel")).click();
                                h.run_steps(3);
                                h.get_by_label(crate::i18n::tr("Columns")).click();
                                h.run_steps(2);
                                h.get_by_label(crate::i18n::tr("Column profiles")).hover();
                                h.run_steps(3);
                                h.get_by_label(crate::i18n::tr("Memory profile")).click();
                                h.run_steps(3);
                                assert_eq!(
                                    h.state().state.processes.sort,
                                    crate::processes::Col::Memory
                                );
                                assert!(!egui::Popup::is_any_open(&h.ctx));
                                h.state().backend.data().sample_received_at = Some(Instant::now());
                                h.run_steps(2);
                                let path =
                                    out.join(format!("{theme_name}-{size_name}-MemoryProfile.png"));
                                capture(&mut h, &path);
                                println!("Rendered {}", path.display());
                                h.get_by_label(crate::i18n::tr("Columns")).click();
                                h.run_steps(2);
                                h.get_by_label(crate::i18n::tr("Restore default columns"))
                                    .click();
                                h.run_steps(3);
                                let mut data = h.state().backend.data();
                                let mut snap = data.snapshot.as_deref().unwrap().clone();
                                snap.processes = (0..80)
                                    .map(|i| {
                                        crate::ui_tests::proc(
                                            1000 + i,
                                            0,
                                            &format!("app-{i:03}.exe"),
                                            1.0,
                                        )
                                    })
                                    .collect();
                                snap.system.process_count = snap.processes.len();
                                let target = ProcessRef::from(&snap.processes[60]);
                                data.snapshot = Some(std::sync::Arc::new(snap));
                                data.sample_received_at = Some(Instant::now());
                                data.revision = data.revision.wrapping_add(1);
                                data.details = None;
                                target
                            };
                            let state = &mut h.state_mut().state.processes;
                            state.sort = crate::processes::Col::Pid;
                            state.descending = false;
                            state.selected = Some(target);
                            h.run_steps(20);
                            assert!(
                                h.query_all_by_label("app-060.exe").any(|node| {
                                    let rect = node.rect();
                                    rect.min.x < size[0] * 0.5
                                        && rect.min.y >= 0.0
                                        && rect.max.y < size[1]
                                }),
                                "selected row is visible in the table, beside the details panel"
                            );
                            let path = out
                                .join(format!("{theme_name}-{size_name}-ProcessesSelection.png"));
                            capture(&mut h, &path);
                            println!("Rendered {}", path.display());
                        }
                        if tab == Tab::Containers {
                            h.state_mut().state.containers.selected = Some(format!("{:064x}", 0));
                            h.run_steps(3);
                            let path =
                                out.join(format!("{theme_name}-{size_name}-ContainerDetails.png"));
                            capture(&mut h, &path);
                            println!("Rendered {}", path.display());
                        }
                        if tab == Tab::Events {
                            {
                                let mut data = h.state().backend.data();
                                data.events[0].message = "CPU protection: the application exceeded its configured budget. The service reduced background priority and will restore it after recovery. ".repeat(3);
                            }
                            h.state_mut().state.events.selected =
                                Some((crate::event_rows::Source::Service, 1, 1_700_000_000_000));
                            h.state_mut().state.events.search = "protection".into();
                            h.run_steps(3);
                            assert!(h.query_by_label(crate::i18n::tr("Event details")).is_some());
                            let path =
                                out.join(format!("{theme_name}-{size_name}-EventDetails.png"));
                            capture(&mut h, &path);
                            println!("Rendered {}", path.display());
                            // Every source in one list, a container alert open.
                            let key = {
                                let mut data = h.state().backend.data();
                                data.events.push_back(wtm_ipc::Event {
                                    id: 2,
                                    unix_ms: 1_700_000_030_000,
                                    level: EventLevel::Warn,
                                    pid: None,
                                    name: None,
                                    message: "Cooling CPU Fan: back on hardware automatic, its temperature sensor is missing or stale".into(),
                                    notify: false,
                                });
                                data.container_alerts.notices.push_back(
                                    crate::container_alerts::Notice {
                                        at: std::time::UNIX_EPOCH
                                            + Duration::from_millis(1_700_000_060_000),
                                        name: "web-0".into(),
                                        kind: crate::container_alerts::Kind::Above {
                                            resource: crate::container_alerts::Resource::Memory,
                                            share: 94.0,
                                            docker: None,
                                            lasted: Duration::from_secs(60),
                                        },
                                    },
                                );
                                crate::event_rows::rows(&data)
                                    .iter()
                                    .find(|r| r.source == crate::event_rows::Source::Docker)
                                    .map(|r| r.key)
                            };
                            h.state_mut().state.events.selected = key;
                            h.state_mut().state.events.search.clear();
                            h.run_steps(3);
                            let path =
                                out.join(format!("{theme_name}-{size_name}-EventSources.png"));
                            capture(&mut h, &path);
                            println!("Rendered {}", path.display());
                            {
                                let mut data = h.state().backend.data();
                                data.events.pop_back();
                                data.container_alerts.notices.clear();
                            }
                            h.state_mut().state.events.selected = None;
                        }
                        if tab == Tab::Users {
                            {
                                let mut data = h.state().backend.data();
                                let template =
                                    data.sessions.as_ref().unwrap().as_ref().unwrap()[1].clone();
                                data.sessions = Some(Ok((0..24)
                                    .map(|i| {
                                        let mut session = template.clone();
                                        session.id = 100 + i;
                                        session.user = format!("abcdefghijklmnop{i:04}");
                                        session.domain = "ABCDEFGHIJKLMNO".into();
                                        session.station = format!("rdp-tcp#{i}");
                                        session
                                    })
                                    .collect()));
                            }
                            h.run_steps(3);
                            h.event(egui::Event::PointerMoved(egui::pos2(400.0, 200.0)));
                            h.event(egui::Event::MouseWheel {
                                unit: egui::MouseWheelUnit::Point,
                                delta: egui::vec2(-3000.0, 0.0),
                                modifiers: egui::Modifiers::NONE,
                                phase: egui::TouchPhase::Move,
                                source: egui::MouseWheelSource::Unknown,
                            });
                            h.run_steps(20);
                            h.event(egui::Event::MouseWheel {
                                unit: egui::MouseWheelUnit::Point,
                                delta: egui::vec2(0.0, -3000.0),
                                modifiers: egui::Modifiers::NONE,
                                phase: egui::TouchPhase::Move,
                                source: egui::MouseWheelSource::Unknown,
                            });
                            h.run_steps(20);
                            let path =
                                out.join(format!("{theme_name}-{size_name}-UsersSessions.png"));
                            capture(&mut h, &path);
                            println!("Rendered {}", path.display());
                        }
                        if tab == Tab::Overview {
                            {
                                let mut data = h.state().backend.data();
                                data.elevated = false;
                                data.mode = Mode::Local;
                                data.message = Some((
                                    EventLevel::Warn,
                                    "The requested process could not be controlled. ".repeat(12),
                                ));
                            }
                            h.run_steps(3);
                            let path =
                                out.join(format!("{theme_name}-{size_name}-StatusMessage.png"));
                            capture(&mut h, &path);
                            println!("Rendered {}", path.display());
                        }
                        if tab == Tab::Settings {
                            let checkbox = reveal_task_manager_control(&mut h);
                            assert!(
                                checkbox.min.y >= 0.0 && checkbox.max.y < size[1],
                                "integration setting is reachable in {code}/{size_name}"
                            );
                            let path = out.join(format!(
                                "{theme_name}-{size_name}-TaskManagerIntegration.png"
                            ));
                            capture(&mut h, &path);
                            println!("Rendered {}", path.display());
                            h.state_mut().state.config.page = crate::settings::Page::File;
                            h.run_steps(2);
                            let path =
                                out.join(format!("{theme_name}-{size_name}-SettingsFile.png"));
                            capture(&mut h, &path);
                            for (page, suffix, heading) in [
                                (
                                    crate::settings::Page::Appearance,
                                    "Appearance",
                                    "Language and theme",
                                ),
                                (
                                    crate::settings::Page::Processes,
                                    "Workspace",
                                    "Resource cards and inspector",
                                ),
                                (
                                    crate::settings::Page::Charts,
                                    "Charts",
                                    "Timeline preferences",
                                ),
                                (crate::settings::Page::Service, "Service", "Mode"),
                                (
                                    crate::settings::Page::Telegram,
                                    "Telegram",
                                    "🔔 Telegram bot",
                                ),
                                (crate::settings::Page::Ai, "Ai", "Provider"),
                            ] {
                                h.state_mut().state.config.page = page;
                                h.run_steps(3);
                                assert!(
                                    h.get_by_label(crate::i18n::tr(heading)).rect().max.y < size[1]
                                );
                                let path = out
                                    .join(format!("{theme_name}-{size_name}-Settings{suffix}.png"));
                                capture(&mut h, &path);
                                println!("Rendered {}", path.display());
                                if std::env::var_os("WTM_REVIEW_BOTTOMS").is_some()
                                    && h.query_by_label(crate::i18n::tr("More below")).is_some()
                                {
                                    let viewport = h.ctx.content_rect();
                                    h.event(egui::Event::PointerMoved(egui::pos2(
                                        viewport.right() - 28.0,
                                        viewport.height() * 0.65,
                                    )));
                                    h.event(egui::Event::MouseWheel {
                                        unit: egui::MouseWheelUnit::Point,
                                        delta: egui::vec2(0.0, -100_000.0),
                                        modifiers: egui::Modifiers::NONE,
                                        phase: egui::TouchPhase::Move,
                                        source: egui::MouseWheelSource::Unknown,
                                    });
                                    h.run_steps(20);
                                    let path = out.join(format!(
                                        "{theme_name}-{size_name}-Settings{suffix}Bottom.png"
                                    ));
                                    capture(&mut h, &path);
                                    println!("Rendered {}", path.display());
                                }
                            }
                        }
                        if tab == Tab::Performance {
                            for (page, label, suffix) in [
                                (crate::performance_view::Page::Cpu, "CPU", "PerformanceCpu"),
                                (
                                    crate::performance_view::Page::Memory,
                                    "Memory",
                                    "PerformanceMemory",
                                ),
                                (crate::performance_view::Page::Gpu, "GPU", "PerformanceGpu"),
                                (
                                    crate::performance_view::Page::Network,
                                    "Network",
                                    "PerformanceNetwork",
                                ),
                                (
                                    crate::performance_view::Page::Disk,
                                    "Disk & I/O",
                                    "PerformanceDisk",
                                ),
                            ] {
                                let label = crate::i18n::format(
                                    "{0} performance view",
                                    &[crate::i18n::tr(label).into()],
                                );
                                h.get_by_role_and_label(egui::accesskit::Role::Button, &label)
                                    .click();
                                h.run_steps(3);
                                assert_eq!(h.state().state.performance.page, page);
                                if size_name == "compact" {
                                    h.event(egui::Event::PointerMoved(egui::pos2(
                                        size[0] * 0.7,
                                        size[1] * 0.6,
                                    )));
                                    h.event(egui::Event::MouseWheel {
                                        unit: egui::MouseWheelUnit::Point,
                                        delta: egui::vec2(0.0, -320.0),
                                        modifiers: egui::Modifiers::NONE,
                                        phase: egui::TouchPhase::Move,
                                        source: egui::MouseWheelSource::Unknown,
                                    });
                                    h.run_steps(20);
                                }
                                if page == crate::performance_view::Page::Cpu {
                                    let filter_label = crate::i18n::format(
                                        "{0} tier ({1})",
                                        &["P".into(), "2".into()],
                                    );
                                    let filter = h.get_by_label(&filter_label);
                                    assert!(
                                        filter.rect().min.y >= 0.0
                                            && filter.rect().max.y < size[1] - 40.0
                                    );
                                    filter.click();
                                    h.run_steps(2);
                                    assert!(h.state().state.performance.class.is_some());
                                }
                                if page == crate::performance_view::Page::Gpu {
                                    let label = crate::i18n::tr("Find GPU engine types");
                                    let field = h.get_by_role_and_label(
                                        egui::accesskit::Role::TextInput,
                                        label,
                                    );
                                    assert!(
                                        field.rect().min.y >= 0.0
                                            && field.rect().max.y < size[1] - 40.0
                                    );
                                    field.click();
                                    field.type_text("Video");
                                    h.run_steps(2);
                                    assert_eq!(h.state().state.performance.engine_search, "Video");
                                }
                                h.state().backend.data().sample_received_at = Some(Instant::now());
                                h.run_steps(2);
                                let path =
                                    out.join(format!("{theme_name}-{size_name}-{suffix}.png"));
                                capture(&mut h, &path);
                                println!("Rendered {}", path.display());
                            }
                            h.state_mut().state.performance.class = None;
                            h.state_mut().state.performance.engine_search.clear();
                            h.get_by_label(crate::i18n::tr("All resources")).click();
                            h.run_steps(3);
                            h.get_by_label(crate::i18n::tr("1 min")).click();
                            h.run_steps(2);
                            let graph = crate::i18n::format("{0} history graph", &["CPU".into()]);
                            h.get_by_role_and_label(egui::accesskit::Role::Image, &graph)
                                .click();
                            h.run_steps(2);
                            h.get_by_label(crate::i18n::tr("Zoom in")).click();
                            h.run_steps(2);
                            h.get_by_label(crate::i18n::tr("Previous sample")).click();
                            h.state().backend.data().sample_received_at = Some(Instant::now());
                            h.run_steps(2);
                            let path = out
                                .join(format!("{theme_name}-{size_name}-PerformanceInspect.png"));
                            capture(&mut h, &path);
                            println!("Rendered {}", path.display());
                            h.get_by_label(crate::i18n::tr("Back to live")).click();
                            h.run_steps(2);
                            {
                                let mut data = h.state().backend.data();
                                let mut i = 0;
                                data.history.times.retain(|_| {
                                    let keep = !(145..166).contains(&i);
                                    i += 1;
                                    keep
                                });
                                let hist = &mut data.history;
                                for series in [
                                    &mut hist.cpu,
                                    &mut hist.memory,
                                    &mut hist.gpu,
                                    &mut hist.net_rx,
                                    &mut hist.net_tx,
                                    &mut hist.io_read,
                                    &mut hist.io_write,
                                ] {
                                    let mut i = 0;
                                    series.retain(|_| {
                                        let keep = !(145..166).contains(&i);
                                        i += 1;
                                        keep
                                    });
                                }
                                data.events.clear();
                                data.events.push_back(wtm_ipc::Event {
                                    id: 99,
                                    unix_ms: 1_700_000_155_000,
                                    level: EventLevel::Warn,
                                    pid: None,
                                    name: None,
                                    message: "Recorded event during a sampling gap.".into(),
                                    notify: false,
                                });
                                data.sample_received_at = Some(Instant::now());
                            }
                            h.get_by_label(crate::i18n::tr("5 min")).click();
                            h.run_steps(2);
                            h.get_by_label(&crate::i18n::format(
                                "Recent events in view ({0})",
                                &["1".into()],
                            ))
                            .click();
                            h.run_steps(2);
                            h.get_by_label_contains(crate::i18n::tr(
                                "Recorded event during a sampling gap.",
                            ))
                            .click();
                            h.run_steps(2);
                            assert!(
                                h.query_by_label(crate::i18n::tr(
                                    "No recorded sample at this time."
                                ))
                                .is_some()
                            );
                            h.state().backend.data().sample_received_at = Some(Instant::now());
                            h.run_steps(2);
                            let path =
                                out.join(format!("{theme_name}-{size_name}-PerformanceGap.png"));
                            capture(&mut h, &path);
                            println!("Rendered {}", path.display());
                            h.get_by_label(crate::i18n::tr("Back to live")).click();
                            h.run_steps(2);
                            {
                                let mut data = h.state().backend.data();
                                data.sample_received_at =
                                    Some(Instant::now() - Duration::from_secs(42));
                                data.sample_error =
                                    Some("The service has not supplied a sample.".into());
                            }
                            h.run_steps(2);
                            assert!(
                                h.query_by_label(crate::i18n::tr("Monitoring data is out of date"))
                                    .is_some()
                            );
                            let path =
                                out.join(format!("{theme_name}-{size_name}-MonitoringStale.png"));
                            capture(&mut h, &path);
                        }
                    }
                }
            }
            // Keep native GPU review contexts in one test; parallel review tests
            // exited with a native access violation on the development machine.
            if std::env::var("WTM_REVIEW_SKIP_POWER").as_deref() != Ok("1")
                && std::env::var("WTM_REVIEW_TABS").ok().is_none_or(|only| {
                    only.split(',')
                        .any(|tab| matches!(tab, "Performance" | "Sensors"))
                })
            {
                crate::power_controls::tests::render_power_review(&out);
            }
        }
    }

    #[test]
    fn monitoring_health_shows_waiting_age_failure_and_recovery_in_all_languages() {
        use crate::i18n::{Language, scope};
        for language in Language::TRANSLATED {
            let now = Instant::now();
            let mut h = Harness::builder()
                .allow_missing_glyphs()
                .with_size([760.0, 150.0])
                .build_ui_state(
                    move |ui, state: &mut (Data, Instant)| {
                        let _language = scope(language);
                        data_age(ui, &state.0, state.1);
                        stale_banner(ui, &state.0, state.1);
                    },
                    (Data::default(), now),
                );
            let _language = scope(language);
            assert!(
                h.query_by_label(crate::i18n::tr("Waiting for monitoring data…"))
                    .is_some()
            );
            h.state_mut().0 = data();
            h.state_mut().0.sample_received_at = Some(now);
            h.state_mut().1 = now + Duration::from_secs(2);
            h.run();
            assert!(
                h.query_by_label(&crate::i18n::format(
                    "Data measured {0}s ago",
                    &["2".into()]
                ))
                .is_some()
            );
            assert!(
                h.query_by_label(crate::i18n::tr("Monitoring data is out of date"))
                    .is_none()
            );
            h.state_mut().1 = now + Duration::from_secs(6);
            h.run();
            assert!(
                h.query_by_label(crate::i18n::tr("Monitoring data is out of date"))
                    .is_some()
            );
            h.state_mut().0.sample_received_at = Some(now + Duration::from_secs(6));
            h.state_mut().0.sample_error = Some("native diagnostic".into());
            h.run();
            assert!(h.query_by_label("native diagnostic").is_some());
            assert!(
                h.query_by_label(crate::i18n::tr("Monitoring data is out of date"))
                    .is_some()
            );
            h.state_mut().0.sample_error = None;
            h.run();
            assert!(
                h.query_by_label(crate::i18n::tr("Monitoring data is out of date"))
                    .is_none()
            );
        }
    }

    #[test]
    fn performance_labels_relative_cpu_tiers_and_omits_ambiguous_group_labels() {
        let mut d = data();
        d.cpu_topology = Some(crate::ui_tests::hybrid_topology());
        let mut snap = d.snapshot.as_deref().unwrap().clone();
        snap.system.core_percent = vec![10.0; 8];
        d.snapshot = Some(std::sync::Arc::new(snap));
        let mut h = Harness::builder()
            .allow_missing_glyphs()
            .with_size([1200.0, 1600.0])
            .build_ui_state(|ui, d: &mut Data| performance(ui, d), d);
        h.run();
        assert!(h.query_by_label_contains("CPU 0 · P:").is_some());
        assert!(h.query_by_label_contains("CPU 7 · LP-E:").is_some());
        h.state_mut().cpu_topology.as_mut().unwrap().cpus[7].group = 1;
        h.run();
        assert!(h.query_by_label_contains("CPU 0 · P:").is_none());
        for c in &mut h.state_mut().cpu_topology.as_mut().unwrap().cpus {
            c.group = 0;
            c.efficiency_class = 0;
        }
        h.run();
        assert!(h.query_by_label_contains("CPU 0 ·").is_none());
        assert!(h.query_by_label_contains("CPU 0:").is_some());
    }

    #[test]
    fn v3_0_about_changelog_and_service_security_sync_work() {
        let mut d = data();
        let mut report = wtm_ipc::ServiceSecurityReport {
            active_in_service: true,
            ..Default::default()
        };
        report.realtime.files_scanned = 42;
        d.service_security = Some(report);
        let (mut h, _rx) = overview_app(d);
        h.state_mut().state.tab = Tab::About;
        h.set_size(egui::vec2(1400.0, 1400.0));
        h.run_steps(4);
        assert_eq!(env!("CARGO_PKG_VERSION"), "3.2.9");
        assert!(h.query_by_label("Version 3.2.9").is_some());
        assert!(h.query_by_label("What's new in 3.2.9").is_some());
        assert!(h.query_by_label("24/7 Background Security").is_some());
        assert!(h.query_by_label("Encrypted Quarantine & Self-Defense").is_some());
        assert!(h.state().state.security_center.is_service_managed());
    }

    #[test]
    fn vault_guard_tab_visible_in_basic_and_renders_protected_vaults_and_holds() {
        let mut d = data();
        d.mode = Mode::Service {
            admin: true,
            verified: true,
        };
        let mut rep = wtm_ipc::ServiceSecurityReport {
            active_in_service: true,
            ..Default::default()
        };
        rep.vault_guard = wtm_core::vault_guard::VaultGuardReport {
            enabled: true,
            kernel_etw_active: true,
            protected_vaults: vec![
                wtm_core::vault_guard::ProtectedVaultStatus {
                    id: "helium".into(),
                    label: "Helium Browser".into(),
                    category: "Browser".into(),
                    folder: r"C:\Users\login\AppData\Local\imput\Helium\User Data".into(),
                    allowed_apps: "helium.exe, chrome.exe (Helium)".into(),
                    custom: false,
                },
                wtm_core::vault_guard::ProtectedVaultStatus {
                    id: "discord".into(),
                    label: "Discord".into(),
                    category: "Messenger".into(),
                    folder: r"C:\Users\login\AppData\Roaming\discord".into(),
                    allowed_apps: "Discord.exe (Discord Inc.)".into(),
                    custom: false,
                },
            ],
            custom_rules: Vec::new(),
            trusted_exceptions: Vec::new(),
            pending_holds: vec![wtm_core::vault_guard::VaultHold {
                id: "vault-test-hold-1".into(),
                detected_at_unix: 1_798_320_000,
                vault_id: "helium".into(),
                vault_label: "Helium Browser".into(),
                target_file:
                    r"C:\Users\login\AppData\Local\imput\Helium\User Data\Default\Network\Cookies"
                        .into(),
                pid: 9440,
                process_name: "stealer.exe".into(),
                process_path: r"C:\Users\login\Downloads\stealer.exe".into(),
                signer: None,
                held_pids: vec![9440],
                firewall_blocked: true,
            }],
            recent_events: Vec::new(),
            accesses_inspected: 19,
            attacks_blocked: 1,
        };
        d.service_security = Some(rep);
        d.service_security_rev = 7;

        let (mut h, rx) = overview_app(d);
        h.state_mut().state.ui_mode = UiMode::Basic;
        h.set_size(egui::vec2(1280.0, 960.0));
        h.run_steps(3);

        // Overview hero banner surfaces active Vault Guard hold immediately.
        assert!(
            h.state()
                .state
                .security_center
                .overview_banner()
                .detail
                .contains("vault access attempt(s) blocked"),
        );

        nav_to(&mut h, "Vault Guard");
        h.run_steps(3);
        assert_eq!(h.state().state.tab, Tab::VaultGuard);
        assert!(
            h.query_by_label("Vault Guard: 1 Unauthorized Access Blocked")
                .is_some()
        );
        assert!(h.query_by_label("Paused Unauthorized Apps").is_some());
        assert!(h.query_by_label("stealer.exe (PID 9440)").is_some());
        assert!(h.query_by_label("Network Blocked").is_some());
        assert!(h.query_by_label("Block & Terminate").is_some());
        assert!(h.query_by_label("Allow always").is_some());
        assert!(h.query_by_label("Protected App Vaults").is_some());
        assert!(h.query_by_label("Discord").is_some());

        // Clicking "Allow always" dispatches ResolveVaultHold with VaultDecision::AllowAlways.
        while rx.try_recv().is_ok() {}
        h.get_by_label("Allow always").click();
        h.run_steps(2);
        let mut saw_allow_always = false;
        while let Ok(cmd) = rx.try_recv() {
            if matches!(
                cmd,
                UiCommand::SecurityAction(wtm_ipc::SecurityAction::ResolveVaultHold {
                    ref hold_id,
                    decision: wtm_core::vault_guard::VaultDecision::AllowAlways,
                }) if hold_id == "vault-test-hold-1"
            ) {
                saw_allow_always = true;
            }
        }
        assert!(
            saw_allow_always,
            "clicking 'Allow always' must dispatch ResolveVaultHold(AllowAlways)"
        );
    }

    #[test]
    fn housecat_security_updates_tab_visible_in_basic_and_progress_clears_when_done() {
        let (mut h, _rx) = overview_app(data());
        // Basic mode is the default: navigating to Security Center must show Security Updates.
        h.state_mut().state.ui_mode = UiMode::Basic;
        h.run_steps(2);
        nav_to(&mut h, "Security Updates");
        h.run_steps(3);
        assert_eq!(h.state().state.tab, Tab::SecurityUpdates);
        assert!(h.query_by_label("Housecat Security Updates").is_some());
        assert!(h.query_by_label("Check for updates").is_some());
        assert!(h.query_by_label("Check automatically every hour").is_some());
        assert!(h.query_by_label("Signature Database").is_some());
        assert!(h.query_by_label("YARA Rule Updates").is_some());

        // Stream live progress and verify the progress bar + step counter appear.
        h.state_mut().state.security_center.sig_busy = true;
        h.state()
            .state
            .security_center
            .inject_signature_progress_for_test(wtm_core::av::SignatureUpdateProgress {
                stage: "Downloading YARA rules (3/6)…".into(),
                detail: "Signature-Base: Malware Loaders".into(),
                step: 3,
                total_steps: 8,
                fraction: 0.42,
            });
        h.run_steps(3);
        assert!(h.query_by_label("Downloading YARA rules (3/6)…").is_some());
        assert!(h.query_by_label("Step 3 / 8").is_some());
        assert!(h.query_by_label("42%").is_some());

        // Finish update and verify the progress bar clears automatically.
        let finished = wtm_core::av::SignatureStatus {
            yara_rule_count: 128,
            yara_builtin_count: 4,
            yara_community_count: 124,
            last_message: "YARA rules updated (all 6 feeds) · Signature database up to date"
                .into(),
            ..Default::default()
        };
        h.state()
            .state
            .security_center
            .inject_signatures_updated_for_test(finished);
        h.run_steps(3);
        assert!(!h.state().state.security_center.sig_busy);
        assert!(h.state().state.security_center.sig_progress.is_none());
        assert!(h.query_by_label("Downloading YARA rules (3/6)…").is_none());
        assert!(h.query_by_label("42%").is_none());
        assert!(
            h.query_by_label("YARA rules updated (all 6 feeds) · Signature database up to date")
                .is_some()
        );
    }

    #[test]
    fn firewall_status_badges_stay_single_line_and_keep_connections_visible_across_widths() {
        let mut d = data();
        d.connections = Some(Ok(vec![wtm_core::Connection {
            protocol: wtm_core::Protocol::Tcp,
            local: std::net::SocketAddr::from(([127, 0, 0, 1], 52100)),
            remote: Some(std::net::SocketAddr::from(([93, 184, 216, 34], 443))),
            state: Some(wtm_core::TcpState::Established),
            pid: 100,
        }]));
        let (mut h, _rx) = overview_app(d);
        h.state_mut().state.tab = Tab::PacketTrace;

        for width in [820.0, 960.0, 1120.0, 1240.0, 1600.0] {
            h.set_size(egui::vec2(width, 780.0));
            h.state_mut().state.security_center.fw_profiles = Some((true, true, true));
            h.state_mut().state.security_center.coexistence.third_party_firewall =
                vec!["Bitdefender".into()];
            h.run_steps(3);

            for badge in [
                "Windows Firewall: On",
                "Shared with Bitdefender",
            ] {
                let rect = h.get_by_label(badge).rect();
                assert!(
                    rect.height() <= 28.0 && rect.width() >= 90.0,
                    "width={width}: badge {badge:?} wrapped vertically into {rect:?}"
                );
            }
            let blocklist = h.get_by_label_contains("Blocklist:").rect();
            assert!(
                blocklist.height() <= 28.0 && blocklist.width() >= 90.0,
                "width={width}: blocklist badge wrapped vertically into {blocklist:?}"
            );
            let app_row = h.get_by_label("alpha.exe").rect();
            let max_top = if width >= 1240.0 { 320.0 } else { 410.0 };
            assert!(
                app_row.top() < max_top,
                "width={width}: connection rows pushed down off-screen ({app_row:?})"
            );
        }
    }
