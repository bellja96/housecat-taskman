//! Windows Notification Center history management so ephemeral alerts never
//! queue up or persist in Action Center across sessions or startups.

use windows::UI::Notifications::ToastNotificationManager;
use windows::core::HSTRING;

/// Clears any queued or persisted toast notifications for `app_id` from
/// Windows Notification Center (Action Center). Harmless if the WinRT
/// notification host is unavailable (e.g. headless/test sessions).
pub fn clear_action_center(app_id: &str) {
    if let Ok(history) = ToastNotificationManager::History() {
        let _ = history.ClearWithId(&HSTRING::from(app_id));
    }
}
