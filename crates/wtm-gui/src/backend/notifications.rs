//! Desktop toast notifications, AppUserModelID registration, and shell helpers.

use super::*;

/// Maximum age of a service event eligible for a live desktop toast.
/// Older events stay in the in-app Events log but are never replayed as toasts.
pub(super) const EVENT_FRESHNESS_MS: u64 = 15_000;

pub(super) fn is_current_event(e: &Event, now_ms: u64) -> bool {
    e.unix_ms == 0 || now_ms.saturating_sub(e.unix_ms) <= EVENT_FRESHNESS_MS
}

pub(super) fn is_suppressed_event(e: &Event) -> bool {
    let msg = e.message.to_ascii_lowercase();
    msg.starts_with("system: handlegrowth")
        || msg.starts_with("cpu overloaded:")
        || msg.contains("high cpu")
        || msg.contains("high gpu")
        || msg.contains("gpu overloaded")
}

/// Shows a live ephemeral toast banner without pushing or queueing it in
/// Windows Notification Center.
pub fn show_ephemeral(notification: notify_rust::Notification) {
    wtm_sys::notifications::clear_action_center(APP_ID);
    if let Ok(handle) = notification.show() {
        std::thread::spawn(move || {
            handle.wait_for_action(|_| {});
            wtm_sys::notifications::clear_action_center(APP_ID);
        });
    }
}

/// Clears any lingering TaskCat entries from Windows Notification Center.
pub fn clear_notification_center() {
    wtm_sys::notifications::clear_action_center(APP_ID);
}

pub(super) fn notification(e: &Event) -> notify_rust::Notification {
    let title = match (&e.name, e.pid) {
        (Some(name), Some(pid)) => format!("TaskCat: {name} ({pid})"),
        _ => "TaskCat".to_owned(),
    };
    notify_rust::Notification::new()
        .app_id(APP_ID)
        .appname("TaskCat")
        .summary(&title)
        .body(&crate::i18n::message(&e.message))
        .timeout(notify_rust::Timeout::Milliseconds(6000))
        .finalize()
}

pub(super) fn notify(e: &Event) {
    if is_suppressed_event(e) {
        return;
    }
    show_ephemeral(notification(e));
}

/// Tells what became of the update the last TaskCat started: in the status
/// bar and, from this window, in Events. The text is English, translated
/// when shown, as the service's events are.
pub fn tell_update(
    data: &mut Data,
    version: wtm_core::update::Version,
    outcome: wtm_core::update::Outcome,
) {
    use wtm_core::update::Outcome;
    let (a, b, c) = version;
    let v = format!("{a}.{b}.{c}");
    let (level, message) = match outcome {
        Outcome::Installed => (
            EventLevel::Info,
            format!("The update to {v} was installed."),
        ),
        Outcome::RestartNeeded => (
            EventLevel::Info,
            format!("The update to {v} was installed; restart Windows to finish it."),
        ),
        Outcome::Cancelled => (EventLevel::Warn, format!("The update to {v} was canceled.")),
        Outcome::ChecksumChanged => (
            EventLevel::Error,
            format!(
                "The update to {v} was stopped: the installer changed after it was checked. \
                 Nothing was installed."
            ),
        ),
        Outcome::WrongPublisher => (
            EventLevel::Error,
            format!(
                "The update to {v} was stopped: the installer is not signed by this TaskCat's \
                 publisher. Nothing was installed; download it from the release page instead."
            ),
        ),
        Outcome::InstallerFailed(code) => (
            EventLevel::Error,
            format!("The installer of {v} failed with code {code}."),
        ),
        Outcome::NotStarted(code) => (
            EventLevel::Error,
            format!("The update to {v} could not start (Windows error {code})."),
        ),
    };
    data.events.push_back(Event {
        id: 0,
        unix_ms: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_millis() as u64),
        level,
        pid: None,
        name: None,
        message: message.clone(),
        notify: false,
    });
    trim(&mut data.events, EVENTS_KEPT);
    data.message = Some((level, message));
}

/// Shows container notices while the tray menu's Notifications is checked.
pub(super) fn container_toast(
    notifications: Arc<AtomicBool>,
    notify: fn(&Event),
) -> impl Fn(&crate::container_alerts::Notice) + Send + Sync + 'static {
    move |notice| {
        if notifications.load(Ordering::Relaxed) {
            notify(&container_event(notice));
        }
    }
}

/// A container notice as a notification; its text is already translated.
pub(super) fn container_event(notice: &crate::container_alerts::Notice) -> Event {
    Event {
        id: 0,
        unix_ms: 0,
        level: notice.level(),
        pid: None,
        name: None,
        message: notice.text(),
        notify: true,
    }
}

/// Builds a Windows 11 Notification Center toast for security alerts.
/// When `quiet` is true, audio is muted so alerts slide silently into
/// Notification Center and respect Windows Focus Assist.
pub fn security_notification(title: &str, body: &str, quiet: bool) -> notify_rust::Notification {
    let mut n = notify_rust::Notification::new();
    n.app_id(APP_ID)
        .appname("TaskCat")
        .summary(title)
        .body(body);
    if quiet {
        n.sound_name("none");
    }
    n.finalize()
}

/// Interactive Windows 11 Notification Center alert with "Allow" and "Block"
/// action buttons for HIGH/CRITICAL halted heuristic detections.
pub fn security_action_notification(
    title: &str,
    body: &str,
    quiet: bool,
) -> notify_rust::Notification {
    let mut n = notify_rust::Notification::new();
    n.app_id(APP_ID)
        .appname("TaskCat")
        .summary(title)
        .body(body)
        .action("allow", "Allow")
        .action("block", "Block")
        .urgency(notify_rust::Urgency::Critical);
    if quiet {
        n.sound_name("none");
    }
    n.finalize()
}

/// Interactive Windows 11 Notification Center alert for Vault Guard holds with
/// "Allow Once", "Allow always", and "Block" action buttons.
pub fn vault_action_notification(
    title: &str,
    body: &str,
    quiet: bool,
) -> notify_rust::Notification {
    let mut n = notify_rust::Notification::new();
    n.app_id(APP_ID)
        .appname("TaskCat")
        .summary(title)
        .body(body)
        .action("allow", "Allow Once")
        .action("allow_always", "Allow always")
        .action("block", "Block")
        .urgency(notify_rust::Urgency::Critical);
    if quiet {
        n.sound_name("none");
    }
    n.finalize()
}

/// The toast shown when Windows starts us instead of a blocked program.
pub fn blocked_notification(name: &str) -> notify_rust::Notification {
    notify_rust::Notification::new()
        .app_id(APP_ID)
        .appname("TaskCat")
        .summary(crate::i18n::tr("Program blocked"))
        .body(&{ crate::i18n::format("TaskCat prevented {0} from starting.", &[name.to_string()]) })
        .finalize()
}

pub fn notify_blocked(name: &str) {
    show_ephemeral(blocked_notification(name));
}

/// Opens Explorer with `path` (a file or a folder) selected.
pub fn reveal(path: &std::path::Path) -> io::Result<()> {
    open_location(&path.display().to_string())
}

/// Opens Explorer with `path` selected.
pub(super) fn open_location(path: &str) -> io::Result<()> {
    use std::os::windows::process::CommandExt;
    // Explorer parses its own command line and needs the path quoted.
    std::process::Command::new("explorer.exe")
        .raw_arg(format!("/select,\"{path}\""))
        .spawn()
        .map(drop)
}

/// AppUserModelID used for toast notifications.
pub(super) const APP_ID: &str = "Housecat TaskMan.TaskManager";

/// Registers the AppUserModelID under HKCU so notifications show "TaskCat"
/// as their source, disables persisting to Windows Notification Center
/// (`ShowInActionCenter = 0`), and flushes any previously queued entries.
pub fn register_app_id() {
    use winreg::RegKey;
    use winreg::enums::HKEY_CURRENT_USER;
    let path = format!(r"Software\Classes\AppUserModelId\{APP_ID}");
    if let Ok((key, _)) = RegKey::predef(HKEY_CURRENT_USER).create_subkey(path) {
        let _ = key.set_value("DisplayName", &"TaskCat");
    }
    let settings_path = format!(
        r"Software\Microsoft\Windows\CurrentVersion\Notifications\Settings\{APP_ID}"
    );
    if let Ok((key, _)) = RegKey::predef(HKEY_CURRENT_USER).create_subkey(settings_path) {
        let _ = key.set_value("ShowInActionCenter", &0u32);
    }
    wtm_sys::notifications::clear_action_center(APP_ID);
}

/// Includes the privileged logon-task preference as well as the ordinary Run entry.
#[allow(dead_code)]
pub fn autostart_enabled() -> bool {
    wtm_core::gui_startup::settings().autostart
}

