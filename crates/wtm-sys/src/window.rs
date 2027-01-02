//! The desktop's foreground window, bringing our own window forward, and
//! the top-level windows of another process.

use std::sync::{Mutex, OnceLock, PoisonError};

use windows::Win32::Foundation::{
    CloseHandle, ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, GetLastError, HANDLE, HINSTANCE, HWND,
    LPARAM, LRESULT, WPARAM,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::Threading::CreateMutexW;
use windows::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DispatchMessageW, EnumWindows, GetMessageW, GetWindowTextW,
    MSG, RegisterClassW, TranslateMessage, WINDOW_EX_STYLE, WM_ENDSESSION, WM_QUERYENDSESSION,
    WNDCLASSW, WS_OVERLAPPED,
};
use windows::Win32::UI::WindowsAndMessaging::{
    FLASHW_ALL, FLASHW_TIMERNOFG, FLASHWINFO, FlashWindowEx, GetForegroundWindow,
    GetWindowThreadProcessId, HWND_NOTOPMOST, HWND_TOPMOST, IsIconic, IsWindowVisible, SW_HIDE,
    SW_RESTORE, SW_SHOW, SWP_NOACTIVATE, SWP_NOMOVE, SWP_NOSIZE, SWP_SHOWWINDOW,
    SetForegroundWindow, SetWindowPos, ShowWindow,
};
use windows::Win32::UI::WindowsAndMessaging::{
    GetSystemMetrics, ICON_BIG, ICON_SMALL, IMAGE_ICON, LR_DEFAULTCOLOR, LR_SHARED, LoadImageW,
    SM_CXICON, SM_CXSMICON, SendMessageW, WM_SETICON,
};
use windows::core::{BOOL, PCWSTR, w};

/// The process owning the foreground window of the calling thread's desktop;
/// `None` when there is none (locked screen, service desktop).
pub fn foreground_pid() -> Option<u32> {
    // SAFETY: no arguments; returns a null HWND when there is no window.
    let hwnd = unsafe { GetForegroundWindow() };
    if hwnd.is_invalid() {
        return None;
    }
    let mut pid = 0u32;
    // SAFETY: `hwnd` came from the system; `pid` is a writable u32.
    unsafe { GetWindowThreadProcessId(hwnd, Some(&mut pid)) };
    (pid != 0).then_some(pid)
}

/// The foreground process and whether its window covers its whole monitor
/// (a game, a full-screen video or presentation). The desktop, the taskbar
/// and maximized windows with a title bar never count as full screen.
pub fn foreground_fullscreen() -> Option<(u32, bool)> {
    use windows::Win32::Foundation::RECT;
    use windows::Win32::Graphics::Gdi::{
        GetMonitorInfoW, MONITOR_DEFAULTTONEAREST, MONITORINFO, MonitorFromWindow,
    };
    use windows::Win32::UI::WindowsAndMessaging::{
        GWL_STYLE, GetClassNameW, GetWindowLongPtrW, GetWindowRect, IsZoomed, WS_CAPTION,
    };
    // SAFETY: no arguments; returns a null HWND when there is no window.
    let hwnd = unsafe { GetForegroundWindow() };
    if hwnd.is_invalid() {
        return None;
    }
    let mut pid = 0u32;
    // SAFETY: `hwnd` came from the system; `pid` is a writable u32.
    unsafe { GetWindowThreadProcessId(hwnd, Some(&mut pid)) };
    if pid == 0 {
        return None;
    }
    let mut class = [0u16; 64];
    // SAFETY: `class` is writable for its length.
    let len = unsafe { GetClassNameW(hwnd, &mut class) } as usize;
    let class = String::from_utf16_lossy(&class[..len.min(class.len())]);
    if [
        "Progman",
        "WorkerW",
        "Shell_TrayWnd",
        "Shell_SecondaryTrayWnd",
        "MultitaskingViewFrame",
        "XamlExplorerHostIslandWindow",
        "TopLevelWindowForOverflowXamlIsland",
        "ControlCenterWindow",
        "ForegroundStaging",
    ]
    .contains(&class.as_str())
    {
        return Some((pid, false));
    }
    let mut rect = RECT::default();
    // SAFETY: `rect` is writable.
    if unsafe { GetWindowRect(hwnd, &mut rect) }.is_err() {
        return Some((pid, false));
    }
    // SAFETY: a valid window handle; the monitor handle needs no release.
    let monitor = unsafe { MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST) };
    let mut info = MONITORINFO {
        cbSize: size_of::<MONITORINFO>() as u32,
        ..Default::default()
    };
    // SAFETY: `info` is sized for MONITORINFO.
    if !unsafe { GetMonitorInfoW(monitor, &mut info) }.as_bool() {
        return Some((pid, false));
    }
    // SAFETY: a valid window handle; both calls only read its state.
    let maximized_with_caption = unsafe {
        IsZoomed(hwnd).as_bool()
            && GetWindowLongPtrW(hwnd, GWL_STYLE) as u32 & WS_CAPTION.0 == WS_CAPTION.0
    };
    Some((
        pid,
        full_screen(rect, info.rcMonitor, maximized_with_caption),
    ))
}

/// A window is full screen when it covers its monitor and is not an ordinary
/// maximized window: one with a title bar covers a monitor without a taskbar
/// (or with one that hides itself) too.
fn full_screen(
    window: windows::Win32::Foundation::RECT,
    monitor: windows::Win32::Foundation::RECT,
    maximized_with_caption: bool,
) -> bool {
    !maximized_with_caption && covers(window, monitor)
}

/// A window covers its monitor when it reaches every edge.
fn covers(
    window: windows::Win32::Foundation::RECT,
    monitor: windows::Win32::Foundation::RECT,
) -> bool {
    window.left <= monitor.left
        && window.top <= monitor.top
        && window.right >= monitor.right
        && window.bottom >= monitor.bottom
}

/// A top-level window (shown or hidden) with exactly this title that belongs
/// to another copy of this program (same executable file name): its handle
/// and process id. A folder of that name open in Explorer does not count.
pub fn find_other(title: &str) -> Option<(isize, u32)> {
    let own = std::env::current_exe().ok()?;
    let own = own.file_name()?.to_string_lossy().into_owned();
    let mut search = Search {
        title: title.encode_utf16().collect(),
        found: Vec::new(),
    };
    // SAFETY: `collect_titled` only borrows `search` behind the pointer and
    // runs synchronously for the duration of the call.
    unsafe {
        let _ = EnumWindows(
            Some(collect_titled),
            LPARAM(&mut search as *mut Search as isize),
        );
    }
    let me = std::process::id();
    search.found.into_iter().find(|&(_, pid)| {
        pid != 0
            && pid != me
            && crate::control::ProcessHandle::open(pid, crate::control::Access::QUERY)
                .and_then(|p| p.image_path())
                .is_ok_and(|path| same_file_name(&path, &own))
    })
}

struct Search {
    title: Vec<u16>,
    found: Vec<(isize, u32)>,
}

/// The window enumeration callback of `find_other`: every top-level window
/// with the searched title.
unsafe extern "system" fn collect_titled(hwnd: HWND, lparam: LPARAM) -> BOOL {
    // SAFETY: `lparam` carries the `&mut Search` set up by `find_other`, which
    // outlives the enumeration; the window handle is valid for query here.
    unsafe {
        let search = &mut *(lparam.0 as *mut Search);
        // Room for one unit more than the title (plus the NUL), so a longer
        // title comes back longer instead of cut to a matching prefix.
        let mut text = vec![0u16; search.title.len() + 2];
        let len = GetWindowTextW(hwnd, &mut text).max(0) as usize;
        if text[..len] == search.title[..] {
            let mut pid = 0u32;
            GetWindowThreadProcessId(hwnd, Some(&mut pid));
            search.found.push((hwnd.0 as isize, pid));
        }
    }
    true.into()
}

/// Whether `path` names a file called `name` (Windows file names ignore case).
fn same_file_name(path: &str, name: &str) -> bool {
    std::path::Path::new(path)
        .file_name()
        .is_some_and(|f| f.to_string_lossy().to_lowercase() == name.to_lowercase())
}

/// A named mutex held for the life of the process, so a second copy can tell
/// that one already runs. Unlike a window title, no unrelated window can
/// pretend to be it.
#[derive(Debug)]
pub struct InstanceLock(Option<HANDLE>);

impl Drop for InstanceLock {
    fn drop(&mut self) {
        if let Some(h) = self.0 {
            // SAFETY: created by `single_instance` and closed only here.
            unsafe {
                let _ = CloseHandle(h);
            }
        }
    }
}

/// Takes the mutex `name` (e.g. `Local\App`, one per session). `None` when
/// another process holds it, including one with rights we lack (an elevated
/// copy). Should the mutex not be creatable at all, the caller gets a lock
/// that holds nothing rather than refusing to start.
pub fn single_instance(name: &str) -> Option<InstanceLock> {
    let wide: Vec<u16> = name.encode_utf16().chain([0]).collect();
    // SAFETY: `wide` is NUL-terminated; the handle is owned by the lock.
    match unsafe { CreateMutexW(None, false, PCWSTR(wide.as_ptr())) } {
        Ok(h) => {
            let lock = InstanceLock(Some(h));
            // SAFETY: no arguments; read right after the call that set it.
            (unsafe { GetLastError() } != ERROR_ALREADY_EXISTS).then_some(lock)
        }
        Err(e) if e.code() == ERROR_ACCESS_DENIED.to_hresult() => None,
        Err(_) => Some(InstanceLock(None)),
    }
}

/// Watches a named auto-reset Win32 Event (`Local\...`) and calls `on_show`
/// whenever another process signals it via [`signal_show_event`].
///
/// The event carries a Medium mandatory integrity label and grants
/// `EVENT_MODIFY_STATE` to interactive users so a Medium-integrity launch
/// (such as `Ctrl+Shift+Esc` IFEO redirection) can wake an elevated window
/// across Windows UIPI.
pub fn watch_show_event(name: &str, on_show: impl Fn() + Send + 'static) -> bool {
    use windows::Win32::Foundation::{HLOCAL, LocalFree};
    use windows::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
    use windows::Win32::System::Threading::{CreateEventW, INFINITE, WaitForSingleObject};

    // SYSTEM and Admins: full; Interactive Users: SYNCHRONIZE | EVENT_MODIFY_STATE;
    // Mandatory label: Medium (no-write-up) so Medium-integrity callers can SetEvent.
    const SDDL: &str = "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x00100002;;;IU)S:(ML;;NW;;;ME)";
    let sddl_wide: Vec<u16> = SDDL.encode_utf16().chain([0]).collect();
    let name_wide: Vec<u16> = name.encode_utf16().chain([0]).collect();

    let mut sd = PSECURITY_DESCRIPTOR::default();
    // SAFETY: `sddl_wide` is NUL-terminated; on success `sd` is freed with `LocalFree`.
    let has_sd = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PCWSTR(sddl_wide.as_ptr()),
            SDDL_REVISION_1,
            &mut sd,
            None,
        )
        .is_ok()
    };
    let sa = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.0,
        bInheritHandle: false.into(),
    };
    // SAFETY: `name_wide` is NUL-terminated; `sa` is valid when `has_sd` is true.
    let event = unsafe {
        CreateEventW(
            has_sd.then_some(&raw const sa),
            false,
            false,
            PCWSTR(name_wide.as_ptr()),
        )
    };
    if has_sd && !sd.0.is_null() {
        // SAFETY: allocated by `ConvertStringSecurityDescriptorToSecurityDescriptorW`.
        let _ = unsafe { LocalFree(Some(HLOCAL(sd.0))) };
    }
    let Ok(handle) = event else {
        return false;
    };
    let raw = handle.0 as usize;
    std::thread::Builder::new()
        .name("show-event".into())
        .spawn(move || {
            let h = HANDLE(raw as *mut core::ffi::c_void);
            loop {
                // SAFETY: `h` is a valid event handle owned exclusively by this thread.
                let wait = unsafe { WaitForSingleObject(h, INFINITE) };
                if wait == windows::Win32::Foundation::WAIT_OBJECT_0 {
                    on_show();
                } else {
                    break;
                }
            }
            // SAFETY: owned by this thread.
            let _ = unsafe { CloseHandle(h) };
        })
        .is_ok()
}

/// Signals an event created by [`watch_show_event`], waking the primary
/// instance even if it runs elevated at High integrity.
pub fn signal_show_event(name: &str) -> bool {
    use windows::Win32::System::Threading::{EVENT_MODIFY_STATE, OpenEventW, SetEvent};
    let wide: Vec<u16> = name.encode_utf16().chain([0]).collect();
    // SAFETY: `wide` is NUL-terminated; handle is closed immediately after signaling.
    let Ok(h) = (unsafe { OpenEventW(EVENT_MODIFY_STATE, false, PCWSTR(wide.as_ptr())) }) else {
        return false;
    };
    // SAFETY: `h` is a valid event handle opened with `EVENT_MODIFY_STATE`.
    let signaled = unsafe { SetEvent(h) }.is_ok();
    // SAFETY: owned by this call.
    let _ = unsafe { CloseHandle(h) };
    signaled
}

/// Calls `on_end` once Windows ends the session, or Restart Manager (an
/// installer replacing our files) asks the program to close. Both are
/// announced only to top-level windows with `WM_ENDSESSION`, which the
/// window library ignores; a hidden window on its own thread listens
/// instead. A later call replaces `on_end`. Returns the listening window, or
/// `None` when it could not be created.
pub fn watch_session_end(on_end: impl Fn() + Send + 'static) -> Option<isize> {
    static WINDOW: OnceLock<Option<isize>> = OnceLock::new();
    *SESSION_END.lock().unwrap_or_else(PoisonError::into_inner) = Some(Box::new(on_end));
    *WINDOW.get_or_init(|| {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::Builder::new()
            .name("session-end".into())
            .spawn(move || session_window_loop(&tx))
            .ok()?;
        rx.recv().ok().flatten()
    })
}

type SessionEndHandler = Box<dyn Fn() + Send>;

static SESSION_END: Mutex<Option<SessionEndHandler>> = Mutex::new(None);

/// Creates the hidden window, reports it and pumps its messages forever.
fn session_window_loop(created: &std::sync::mpsc::Sender<Option<isize>>) {
    let class = w!("HousecatTaskMan.SessionEnd");
    // SAFETY: the class and window use static strings and our own module;
    // the loop only dispatches messages of this thread's window.
    unsafe {
        let Ok(module) = GetModuleHandleW(PCWSTR::null()) else {
            let _ = created.send(None);
            return;
        };
        let wc = WNDCLASSW {
            lpfnWndProc: Some(session_proc),
            hInstance: HINSTANCE(module.0),
            lpszClassName: class,
            ..Default::default()
        };
        RegisterClassW(&wc);
        // Top-level and never shown: a message-only window is not told
        // about the end of the session.
        let window = CreateWindowExW(
            WINDOW_EX_STYLE(0),
            class,
            PCWSTR::null(),
            WS_OVERLAPPED,
            0,
            0,
            0,
            0,
            None,
            None,
            Some(HINSTANCE(module.0)),
            None,
        );
        let _ = created.send(window.ok().map(|h| h.0 as isize));
        let mut msg = MSG::default();
        while GetMessageW(&mut msg, None, 0, 0).as_bool() {
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
}

unsafe extern "system" fn session_proc(
    hwnd: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match message {
        // Never object: the program can always close.
        WM_QUERYENDSESSION => LRESULT(1),
        // `wparam` is zero when the end of the session was called off.
        WM_ENDSESSION => {
            if wparam.0 != 0
                && let Some(on_end) = SESSION_END
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .as_ref()
            {
                on_end();
            }
            LRESULT(0)
        }
        // SAFETY: the arguments are the ones Windows passed to us.
        _ => unsafe { DefWindowProcW(hwnd, message, wparam, lparam) },
    }
}

/// A top-level window of a process, as System Informer's Windows tab shows
/// it. The title often names a document, a mail or a web page, so `Debug`
/// leaves it out.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct WindowInfo {
    pub handle: isize,
    /// The thread that created it and runs its messages.
    pub tid: u32,
    pub title: String,
    /// The window class, such as "Chrome_WidgetWin_1" or "Notepad".
    pub class: String,
    pub visible: bool,
    pub minimized: bool,
    /// Its thread has not handled messages for several seconds.
    pub hung: bool,
}

impl std::fmt::Debug for WindowInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WindowInfo")
            .field("handle", &self.handle)
            .field("tid", &self.tid)
            .field(
                "title",
                &format_args!("({} characters)", self.title.chars().count()),
            )
            .field("class", &self.class)
            .field("visible", &self.visible)
            .field("minimized", &self.minimized)
            .field("hung", &self.hung)
            .finish()
    }
}

/// The top-level windows process `pid` has on the calling thread's desktop
/// (windows in other sessions or on other desktops are not seen), in
/// Z order. Nothing is sent to the windows, so a hung one cannot stall
/// this.
pub fn windows_of(pid: u32) -> Vec<WindowInfo> {
    let mut found = Owned {
        pid,
        windows: Vec::new(),
    };
    // SAFETY: `collect_owned` only borrows `found` behind the pointer and
    // runs synchronously for the duration of the call.
    unsafe {
        let _ = EnumWindows(
            Some(collect_owned),
            LPARAM(&mut found as *mut Owned as isize),
        );
    }
    found.windows
}

/// Windows at most per process; Explorer has hundreds of hidden ones.
const MOST_WINDOWS: usize = 5_000;

struct Owned {
    pid: u32,
    windows: Vec<WindowInfo>,
}

/// The window enumeration callback of `windows_of`.
unsafe extern "system" fn collect_owned(hwnd: HWND, lparam: LPARAM) -> BOOL {
    use windows::Win32::UI::WindowsAndMessaging::{
        GetClassNameW, InternalGetWindowText, IsHungAppWindow,
    };
    // SAFETY: `lparam` carries the `&mut Owned` set up by `windows_of`,
    // which outlives the enumeration; the window handle is valid for query
    // here, and none of these calls sends the window a message.
    unsafe {
        let found = &mut *(lparam.0 as *mut Owned);
        let mut pid = 0u32;
        let tid = GetWindowThreadProcessId(hwnd, Some(&mut pid));
        if pid == found.pid && tid != 0 {
            let mut text = vec![0u16; 512];
            let len = InternalGetWindowText(hwnd, &mut text).max(0) as usize;
            let mut class = vec![0u16; 256];
            let class_len = GetClassNameW(hwnd, &mut class).max(0) as usize;
            found.windows.push(WindowInfo {
                handle: hwnd.0 as isize,
                tid,
                title: String::from_utf16_lossy(&text[..len.min(text.len())]),
                class: String::from_utf16_lossy(&class[..class_len.min(class.len())]),
                visible: IsWindowVisible(hwnd).as_bool(),
                minimized: IsIconic(hwnd).as_bool(),
                hung: IsHungAppWindow(hwnd).as_bool(),
            });
        }
        (found.windows.len() < MOST_WINDOWS).into()
    }
}

/// The process owning the window under the mouse pointer: Process
/// Explorer's "Find Window's Process". The innermost window there counts.
/// `None` over the bare desktop or when the pointer cannot be read (a
/// locked screen).
pub fn process_at_pointer() -> Option<u32> {
    use windows::Win32::UI::WindowsAndMessaging::GetCursorPos;
    let mut point = windows::Win32::Foundation::POINT::default();
    // SAFETY: `point` is writable.
    unsafe { GetCursorPos(&mut point) }.ok()?;
    process_at(point.x, point.y)
}

/// The process owning the window at screen point (`x`, `y`).
fn process_at(x: i32, y: i32) -> Option<u32> {
    use windows::Win32::UI::WindowsAndMessaging::WindowFromPoint;
    // SAFETY: plain call; the handle is only queried.
    let window = unsafe { WindowFromPoint(windows::Win32::Foundation::POINT { x, y }) };
    if window.is_invalid() {
        return None;
    }
    window_owner(window.0 as isize)
        .map(|(pid, _)| pid)
        .filter(|&pid| pid != 0)
}

/// The process and thread that own window `raw`; `None` once it is gone.
pub fn window_owner(raw: isize) -> Option<(u32, u32)> {
    let mut pid = 0u32;
    // SAFETY: fails harmlessly (returns 0) on a destroyed window.
    let tid = unsafe { GetWindowThreadProcessId(hwnd(raw), Some(&mut pid)) };
    (tid != 0).then_some((pid, tid))
}

/// Task Manager's "Switch to": restores the window if it is minimized and
/// gives it the focus, without making it stay on top. The restore is
/// asynchronous, so a hung window cannot stall the caller. Returns whether
/// Windows gave it the focus; it may refuse, for instance for a window of
/// a program running as administrator.
pub fn switch_to(raw: isize) -> bool {
    use windows::Win32::UI::WindowsAndMessaging::ShowWindowAsync;
    let h = hwnd(raw);
    // SAFETY: these calls validate the handle and fail harmlessly on a
    // destroyed window.
    unsafe {
        if IsIconic(h).as_bool() {
            let _ = ShowWindowAsync(h, SW_RESTORE);
        }
        SetForegroundWindow(h).as_bool()
    }
}

fn hwnd(raw: isize) -> HWND {
    HWND(raw as *mut core::ffi::c_void)
}

/// Shows the window (restored if minimized or hidden), keeps it above other
/// windows and tries to give it the focus. A window left on a monitor that
/// has since been disconnected is first moved onto the primary monitor.
/// Windows may refuse the focus to a background process; the window then
/// still appears on top and flashes in the taskbar. Returns whether it got
/// the focus.
pub fn bring_to_front(raw: isize) -> bool {
    onto_a_monitor(raw);
    raise(raw)
}

/// `bring_to_front` without the move onto a monitor.
fn raise(raw: isize) -> bool {
    let h = hwnd(raw);
    // SAFETY: these calls validate the handle and fail harmlessly on a
    // destroyed window.
    unsafe {
        let _ = ShowWindow(
            h,
            if IsIconic(h).as_bool() {
                SW_RESTORE
            } else {
                SW_SHOW
            },
        );
        let _ = SetWindowPos(
            h,
            Some(HWND_TOPMOST),
            0,
            0,
            0,
            0,
            SWP_NOMOVE | SWP_NOSIZE | SWP_SHOWWINDOW,
        );
        let focused = SetForegroundWindow(h).as_bool();
        if !focused {
            let info = FLASHWINFO {
                cbSize: size_of::<FLASHWINFO>() as u32,
                hwnd: h,
                dwFlags: FLASHW_ALL | FLASHW_TIMERNOFG,
                uCount: 0,
                dwTimeout: 0,
            };
            let _ = FlashWindowEx(&info);
        }
        focused
    }
}

/// How much of a window's top edge must lie on a monitor's work area for it
/// to count as reachable: enough of the title bar to grab and drag it.
const GRIP_WIDTH: i32 = 64;
const GRIP_HEIGHT: i32 = 32;

/// Moves window `raw` onto the primary monitor when its top edge lies on no
/// connected monitor, as after undocking a laptop: centered, and shrunk to
/// the work area if larger. A maximized or minimized window gets its restored
/// position corrected, so it restores onto a monitor too, and a maximized one
/// still on a gone monitor is maximized again onto the primary one. A normal
/// window is moved without being shown or activated; a maximized or minimized
/// one may be shown, as `bring_to_front` does next anyway. Does nothing when
/// the window is reachable, is gone, or the monitors cannot be read.
fn onto_a_monitor(raw: isize) {
    use windows::Win32::Foundation::RECT;
    use windows::Win32::Graphics::Gdi::{
        GetMonitorInfoW, MONITOR_DEFAULTTOPRIMARY, MONITORINFO, MonitorFromPoint,
    };
    use windows::Win32::UI::WindowsAndMessaging::{
        GWL_EXSTYLE, GetWindowLongPtrW, GetWindowPlacement, GetWindowRect, IsZoomed, SW_MAXIMIZE,
        SW_SHOWMAXIMIZED, SW_SHOWNORMAL, SWP_NOZORDER, SetWindowPlacement, WINDOWPLACEMENT,
        WS_EX_TOOLWINDOW,
    };
    let h = hwnd(raw);
    let areas = work_areas();
    // SAFETY: plain call; the monitor handle needs no release.
    let primary = unsafe {
        MonitorFromPoint(
            windows::Win32::Foundation::POINT { x: 0, y: 0 },
            MONITOR_DEFAULTTOPRIMARY,
        )
    };
    let mut info = MONITORINFO {
        cbSize: size_of::<MONITORINFO>() as u32,
        ..Default::default()
    };
    // SAFETY: `info` is sized for MONITORINFO.
    if areas.is_empty() || !unsafe { GetMonitorInfoW(primary, &mut info) }.as_bool() {
        return;
    }
    // SAFETY: these calls validate the handle and fail harmlessly on a
    // destroyed window; every structure is writable and sized.
    unsafe {
        let zoomed = IsZoomed(h).as_bool();
        if zoomed || IsIconic(h).as_bool() {
            let mut placement = WINDOWPLACEMENT {
                length: size_of::<WINDOWPLACEMENT>() as u32,
                ..Default::default()
            };
            if GetWindowPlacement(h, &mut placement).is_err() {
                return;
            }
            // The restored position is in workspace coordinates (relative to
            // the primary work area), except for a tool window.
            let (dx, dy) = if GetWindowLongPtrW(h, GWL_EXSTYLE) as u32 & WS_EX_TOOLWINDOW.0 != 0 {
                (0, 0)
            } else {
                (
                    info.rcWork.left - info.rcMonitor.left,
                    info.rcWork.top - info.rcMonitor.top,
                )
            };
            let normal = shifted(placement.rcNormalPosition, dx, dy);
            let moved = reachable_place(normal, &areas, info.rcWork);
            let mut current = RECT::default();
            let lost = zoomed
                && GetWindowRect(h, &mut current).is_ok()
                && reachable_place(current, &areas, info.rcWork).is_some();
            if lost {
                // Changing only the restored position leaves the maximized
                // rectangle where it is: restore there, then maximize again
                // onto that position's monitor. The maximized position
                // Windows records is relative to the monitor, except where
                // the maximized window was moved; then it maximizes at the
                // monitor's corner.
                placement.rcNormalPosition = shifted(moved.unwrap_or(normal), -dx, -dy);
                placement.showCmd = SW_SHOWNORMAL.0 as u32;
                let _ = SetWindowPlacement(h, &placement);
                let _ = ShowWindow(h, SW_MAXIMIZE);
                if GetWindowRect(h, &mut current).is_ok()
                    && reachable_place(current, &areas, info.rcWork).is_some()
                {
                    placement.ptMaxPosition = windows::Win32::Foundation::POINT { x: 0, y: 0 };
                    placement.showCmd = SW_SHOWMAXIMIZED.0 as u32;
                    let _ = SetWindowPlacement(h, &placement);
                }
            } else if let Some(to) = moved {
                placement.rcNormalPosition = shifted(to, -dx, -dy);
                let _ = SetWindowPlacement(h, &placement);
            }
        } else {
            let mut rect = RECT::default();
            if GetWindowRect(h, &mut rect).is_err() {
                return;
            }
            if let Some(to) = reachable_place(rect, &areas, info.rcWork) {
                let _ = SetWindowPos(
                    h,
                    None,
                    to.left,
                    to.top,
                    to.right - to.left,
                    to.bottom - to.top,
                    SWP_NOZORDER | SWP_NOACTIVATE,
                );
            }
        }
    }
}

/// The work areas of the connected monitors.
fn work_areas() -> Vec<windows::Win32::Foundation::RECT> {
    use windows::Win32::Foundation::RECT;
    use windows::Win32::Graphics::Gdi::{
        EnumDisplayMonitors, GetMonitorInfoW, HDC, HMONITOR, MONITORINFO,
    };
    unsafe extern "system" fn collect(
        monitor: HMONITOR,
        _: HDC,
        _: *mut RECT,
        areas: LPARAM,
    ) -> BOOL {
        let mut info = MONITORINFO {
            cbSize: size_of::<MONITORINFO>() as u32,
            ..Default::default()
        };
        // SAFETY: `info` is sized for MONITORINFO; `areas` is the vector
        // `work_areas` lends for the duration of the enumeration.
        unsafe {
            if GetMonitorInfoW(monitor, &mut info).as_bool() {
                (*(areas.0 as *mut Vec<RECT>)).push(info.rcWork);
            }
        }
        true.into()
    }
    let mut areas = Vec::new();
    // SAFETY: `collect` only borrows `areas` behind the pointer and runs
    // synchronously for the duration of the call.
    unsafe {
        let _ = EnumDisplayMonitors(None, None, Some(collect), LPARAM(&raw mut areas as isize));
    }
    areas
}

fn shifted(
    rect: windows::Win32::Foundation::RECT,
    dx: i32,
    dy: i32,
) -> windows::Win32::Foundation::RECT {
    windows::Win32::Foundation::RECT {
        left: rect.left + dx,
        top: rect.top + dy,
        right: rect.right + dx,
        bottom: rect.bottom + dy,
    }
}

/// Where a window with rectangle `window` must go to be reachable: `None`
/// when enough of its top edge lies on one of the `work_areas` to grab it;
/// otherwise centered on the `primary` work area and shrunk to fit it.
fn reachable_place(
    window: windows::Win32::Foundation::RECT,
    work_areas: &[windows::Win32::Foundation::RECT],
    primary: windows::Win32::Foundation::RECT,
) -> Option<windows::Win32::Foundation::RECT> {
    let width = (window.right - window.left).max(1);
    let height = (window.bottom - window.top).max(1);
    let grip_bottom = window.top + height.min(GRIP_HEIGHT);
    let reachable = work_areas.iter().any(|area| {
        let across = window.right.min(area.right) - window.left.max(area.left);
        let down = grip_bottom.min(area.bottom) - window.top.max(area.top);
        across >= width.min(GRIP_WIDTH) && down > 0
    });
    if reachable {
        return None;
    }
    let width = width.min(primary.right - primary.left);
    let height = height.min(primary.bottom - primary.top);
    let left = primary.left + (primary.right - primary.left - width) / 2;
    let top = primary.top + (primary.bottom - primary.top - height) / 2;
    Some(windows::Win32::Foundation::RECT {
        left,
        top,
        right: left + width,
        bottom: top + height,
    })
}

/// Whether the window stays above other windows.
pub fn is_topmost(raw: isize) -> bool {
    use windows::Win32::UI::WindowsAndMessaging::{GWL_EXSTYLE, GetWindowLongPtrW, WS_EX_TOPMOST};
    // SAFETY: fails harmlessly (returns 0) on a destroyed window.
    let style = unsafe { GetWindowLongPtrW(hwnd(raw), GWL_EXSTYLE) };
    style as u32 & WS_EX_TOPMOST.0 != 0
}

/// Keeps the window above other windows, or ends that, without moving or
/// activating it: Task Manager's "Always on top".
pub fn set_topmost(raw: isize, on: bool) {
    if !on {
        return release_topmost(raw);
    }
    // SAFETY: see `bring_to_front`.
    unsafe {
        let _ = SetWindowPos(
            hwnd(raw),
            Some(HWND_TOPMOST),
            0,
            0,
            0,
            0,
            SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE,
        );
    }
}

/// Ends "always on top" without moving or activating the window.
pub fn release_topmost(raw: isize) {
    // SAFETY: see `bring_to_front`.
    unsafe {
        let _ = SetWindowPos(
            hwnd(raw),
            Some(HWND_NOTOPMOST),
            0,
            0,
            0,
            0,
            SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE,
        );
    }
}

/// Places `raw` at the bottom of the Z-order without moving, resizing, or
/// activating it (used so background updaters stay behind fullscreen apps).
pub fn send_to_back(raw: isize) {
    use windows::Win32::UI::WindowsAndMessaging::HWND_BOTTOM;
    // SAFETY: see `bring_to_front`.
    unsafe {
        let _ = SetWindowPos(
            hwnd(raw),
            Some(HWND_BOTTOM),
            0,
            0,
            0,
            0,
            SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE,
        );
    }
}

fn is_shell_desktop_window(target: HWND) -> bool {
    use windows::Win32::UI::WindowsAndMessaging::GetClassNameW;
    let mut class = [0u16; 64];
    // SAFETY: `class` is writable for its length.
    let len = unsafe { GetClassNameW(target, &mut class) } as usize;
    let name = String::from_utf16_lossy(&class[..len.min(class.len())]);
    matches!(
        name.as_str(),
        "Progman" | "WorkerW" | "Shell_TrayWnd" | "Shell_SecondaryTrayWnd"
    )
}

/// Returns `true` when another interactive user application (not the desktop
/// wallpaper, taskbar, or our own process) currently owns the foreground window.
pub fn has_active_foreground_app() -> bool {
    // SAFETY: read-only Win32 window queries.
    unsafe {
        let fg = GetForegroundWindow();
        if fg.is_invalid() || !IsWindowVisible(fg).as_bool() || is_shell_desktop_window(fg) {
            return false;
        }
        let mut pid = 0u32;
        GetWindowThreadProcessId(fg, Some(&mut pid));
        pid != 0 && pid != std::process::id()
    }
}

/// Places `raw` behind the user's active foreground window without moving,
/// resizing, or activating `raw`:
/// - If a full-screen window is active, drops `raw` all the way to `HWND_BOTTOM`.
/// - If a normal or maximized desktop window is active, inserts `raw` directly
///   behind that foreground window in Z-order so the active window is never
///   covered or interrupted.
pub fn place_behind_foreground(raw: isize) {
    if foreground_fullscreen().is_some_and(|(_, fullscreen)| fullscreen) {
        send_to_back(raw);
        return;
    }
    let me = hwnd(raw);
    // SAFETY: read-only foreground query and non-activating Z-order adjustment.
    unsafe {
        let fg = GetForegroundWindow();
        if !fg.is_invalid() && fg != me && !is_shell_desktop_window(fg) {
            let _ = SetWindowPos(
                me,
                Some(fg),
                0,
                0,
                0,
                0,
                SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE,
            );
        }
    }
}

/// Applies Windows 11 DWM rounded corners (`DWMWA_WINDOW_CORNER_PREFERENCE`)
/// and a custom accent border color (`DWMWA_BORDER_COLOR`) to a borderless
/// window. Harmless no-op on Windows 10 or where DWM is unavailable.
pub fn apply_custom_frame(raw: isize, r: u8, g: u8, b: u8) {
    use std::ffi::c_void;
    use windows::Win32::Foundation::FreeLibrary;
    use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
    use windows::core::{PCSTR, w};

    type DwmSetWindowAttributeFn =
        unsafe extern "system" fn(HWND, u32, *const c_void, u32) -> i32;

    const DWMWA_WINDOW_CORNER_PREFERENCE: u32 = 33;
    const DWMWA_BORDER_COLOR: u32 = 34;
    const DWMWCP_ROUND: u32 = 2;

    let colorref: u32 = u32::from(r) | (u32::from(g) << 8) | (u32::from(b) << 16);
    // SAFETY: `dwmapi.dll` is a standard Windows system library; `hwnd(raw)` is
    // our own window handle and both attribute values are stack-allocated `u32`s.
    unsafe {
        let Ok(module) = LoadLibraryW(w!("dwmapi.dll")) else {
            return;
        };
        if let Some(proc_fn) = GetProcAddress(module, PCSTR(c"DwmSetWindowAttribute".as_ptr().cast()))
        {
            let set_attr: DwmSetWindowAttributeFn = std::mem::transmute(proc_fn);
            let h = hwnd(raw);
            let corner = DWMWCP_ROUND;
            let _ = set_attr(
                h,
                DWMWA_WINDOW_CORNER_PREFERENCE,
                (&corner as *const u32).cast(),
                size_of::<u32>() as u32,
            );
            let _ = set_attr(
                h,
                DWMWA_BORDER_COLOR,
                (&colorref as *const u32).cast(),
                size_of::<u32>() as u32,
            );
        }
        let _ = FreeLibrary(module);
    }
}

pub fn hide(raw: isize) {
    // SAFETY: see `bring_to_front`.
    unsafe {
        let _ = ShowWindow(hwnd(raw), SW_HIDE);
    }
}

/// Gives the window the executable's own icon (resource 1) in the taskbar,
/// Alt+Tab and the title bar. Returns `false` when the executable has none.
pub fn use_exe_icon(raw: isize) -> bool {
    let h = hwnd(raw);
    // SAFETY: the module handle of our own executable; LoadImageW returns
    // shared icons owned by the system, so nothing needs freeing.
    unsafe {
        let Ok(module) = GetModuleHandleW(PCWSTR::null()) else {
            return false;
        };
        let mut ok = true;
        for (kind, metric) in [(ICON_BIG, SM_CXICON), (ICON_SMALL, SM_CXSMICON)] {
            let size = GetSystemMetrics(metric);
            match LoadImageW(
                Some(HINSTANCE(module.0)),
                // MAKEINTRESOURCE(1): an integer resource id, not a pointer.
                PCWSTR(std::ptr::without_provenance(1)),
                IMAGE_ICON,
                size,
                size,
                LR_DEFAULTCOLOR | LR_SHARED,
            ) {
                Ok(icon) => {
                    SendMessageW(
                        h,
                        WM_SETICON,
                        Some(WPARAM(kind as usize)),
                        Some(LPARAM(icon.0 as isize)),
                    );
                }
                Err(_) => ok = false,
            }
        }
        ok
    }
}

pub fn is_visible(raw: isize) -> bool {
    // SAFETY: see `bring_to_front`.
    unsafe { IsWindowVisible(hwnd(raw)).as_bool() }
}

pub fn is_minimized(raw: isize) -> bool {
    // SAFETY: borrowed window handle, same contract as is_visible.
    unsafe { IsIconic(hwnd(raw)).as_bool() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_a_hidden_window_whose_thread_does_not_answer() {
        // A window on a thread that then waits without handling messages:
        // reading it must not wait on that thread. It is never shown.
        let (made, created) = std::sync::mpsc::channel();
        let (stop, stopped) = std::sync::mpsc::channel::<()>();
        let owner = std::thread::spawn(move || {
            // SAFETY: a plain hidden STATIC window, destroyed below by the
            // thread that created it.
            let window = unsafe {
                CreateWindowExW(
                    WINDOW_EX_STYLE(0),
                    w!("STATIC"),
                    w!("Housecat TaskMan window list test"),
                    WS_OVERLAPPED,
                    0,
                    0,
                    100,
                    100,
                    None,
                    None,
                    None,
                    None,
                )
            }
            .unwrap();
            made.send((window.0 as isize, crate::threads::current_thread_id()))
                .unwrap();
            let _ = stopped.recv();
            // SAFETY: created above on this thread.
            unsafe { DestroyWindow(window).unwrap() };
        });
        let (handle, tid) = created.recv().unwrap();

        let start = std::time::Instant::now();
        let windows = windows_of(std::process::id());
        assert!(start.elapsed() < std::time::Duration::from_secs(2));
        let w = windows.iter().find(|w| w.handle == handle).unwrap();
        assert_eq!(w.title, "Housecat TaskMan window list test");
        assert!(w.class.eq_ignore_ascii_case("static"), "{}", w.class);
        assert_eq!(w.tid, tid);
        assert!(!w.visible && !w.minimized && !w.hung);
        assert_eq!(window_owner(handle), Some((std::process::id(), tid)));
        // Titles stay out of logs.
        let debug = format!("{w:?}");
        assert!(!debug.contains("Housecat TaskMan window list test") && debug.contains("33 characters"));

        stop.send(()).unwrap();
        owner.join().unwrap();
        assert_eq!(window_owner(handle), None);
        assert!(
            windows_of(std::process::id())
                .iter()
                .all(|w| w.handle != handle)
        );
    }

    #[test]
    fn switching_restores_a_minimized_window_without_pinning_it() {
        use windows::Win32::UI::WindowsAndMessaging::{PostThreadMessageW, SW_MINIMIZE, WM_QUIT};
        // Restoring is posted to the window's thread, so this one handles
        // messages. Tiny and far off-screen, like the test above.
        let (made, created) = std::sync::mpsc::channel();
        let owner = std::thread::spawn(move || {
            // SAFETY: a predefined class; destroyed below by this thread,
            // after its message loop ends.
            unsafe {
                let h = CreateWindowExW(
                    WINDOW_EX_STYLE(0),
                    w!("STATIC"),
                    w!("wtm-switch-test"),
                    WS_OVERLAPPEDWINDOW,
                    -32000,
                    -32000,
                    10,
                    10,
                    None,
                    None,
                    None,
                    None,
                )
                .unwrap();
                made.send((h.0 as isize, crate::threads::current_thread_id()))
                    .unwrap();
                let mut msg = MSG::default();
                while GetMessageW(&mut msg, None, 0, 0).as_bool() {
                    let _ = TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
                let _ = DestroyWindow(h);
            }
        });
        let (raw, tid) = created.recv().unwrap();
        // SAFETY: the window is live until its thread is told to quit.
        unsafe {
            let _ = ShowWindow(hwnd(raw), SW_MINIMIZE);
        }
        assert!(is_minimized(raw));
        // The focus may be refused (no interactive desktop on CI); the
        // restore may not.
        let _ = switch_to(raw);
        let until = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while is_minimized(raw) {
            assert!(std::time::Instant::now() < until, "never restored");
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(is_visible(raw) && !is_topmost(raw));
        // SAFETY: plain call; the thread's loop ends on WM_QUIT.
        unsafe { PostThreadMessageW(tid, WM_QUIT, WPARAM(0), LPARAM(0)).unwrap() };
        owner.join().unwrap();
        assert_eq!(window_owner(raw), None);
    }

    #[test]
    fn the_window_at_a_point_names_a_live_process() {
        use windows::Win32::UI::WindowsAndMessaging::WindowFromPoint;
        // What lies under a point on a real desktop is not this test's to
        // arrange (other programs keep windows above any it could show),
        // so it checks the answer against Windows' own for that point.
        let point = windows::Win32::Foundation::POINT { x: 1, y: 1 };
        // SAFETY: plain call; the handle is only queried.
        let window = unsafe { WindowFromPoint(point) };
        let expected = (!window.is_invalid())
            .then(|| window_owner(window.0 as isize).map(|(pid, _)| pid))
            .flatten();
        let found = process_at(point.x, point.y);
        assert_eq!(found, expected.filter(|&pid| pid != 0));
        if let Some(pid) = found {
            let live = crate::process::ProcessSnapshotter::new()
                .snapshot()
                .unwrap()
                .iter()
                .any(|p| p.pid == pid);
            assert!(live, "{pid}");
        }
        // Reading the pointer itself never fails the caller.
        let _ = process_at_pointer();
    }

    #[test]
    fn another_process_s_list_holds_only_its_windows() {
        // PID 4 (System) has no windows on any desktop.
        assert!(windows_of(4).is_empty());
    }

    #[test]
    fn full_screen_means_reaching_every_edge() {
        use windows::Win32::Foundation::RECT;
        let monitor = RECT {
            left: 0,
            top: 0,
            right: 1920,
            bottom: 1080,
        };
        assert!(covers(monitor, monitor));
        // Exclusive full screen often overshoots by the border width.
        assert!(covers(
            RECT {
                left: -8,
                top: -8,
                right: 1928,
                bottom: 1088
            },
            monitor
        ));
        let maximized = RECT {
            left: 0,
            top: 0,
            right: 1920,
            bottom: 1040,
        };
        assert!(
            !covers(maximized, monitor),
            "a maximized window leaves the taskbar"
        );
        // Without a taskbar it covers the monitor like exclusive full screen;
        // its title bar tells it apart.
        let overshoot = RECT {
            left: -8,
            top: -8,
            right: 1928,
            bottom: 1088,
        };
        assert!(full_screen(overshoot, monitor, false));
        assert!(!full_screen(overshoot, monitor, true));
        let _ = foreground_fullscreen();
    }

    use windows::Win32::UI::WindowsAndMessaging::{
        DestroyWindow, ENDSESSION_CLOSEAPP, WS_OVERLAPPEDWINDOW,
    };

    #[test]
    fn other_copies_are_recognized_by_their_executable() {
        assert!(same_file_name(
            r"C:\Program Files\Housecat TaskMan\HOUSECAT-TASKMAN.EXE",
            "housecat-taskman.exe"
        ));
        assert!(!same_file_name(r"C:\Windows\explorer.exe", "housecat-taskman.exe"));
        assert!(!same_file_name("", "housecat-taskman.exe"));
    }

    #[test]
    fn only_one_holder_of_an_instance_lock() {
        let name = format!(r"Local\wtm-sys-test-{}", std::process::id());
        let first = single_instance(&name);
        assert!(first.is_some());
        assert!(single_instance(&name).is_none(), "already held");
        drop(first);
        assert!(single_instance(&name).is_some(), "released on drop");
    }

    #[test]
    fn show_event_signals_and_wakes_listener() {
        let name = format!(r"Local\wtm-show-event-test-{}", std::process::id());
        assert!(!signal_show_event(&name));
        let (tx, rx) = std::sync::mpsc::channel();
        assert!(watch_show_event(&name, move || {
            let _ = tx.send(());
        }));
        assert!(signal_show_event(&name));
        assert!(
            rx.recv_timeout(std::time::Duration::from_secs(2)).is_ok(),
            "listener did not wake on signal"
        );
    }

    #[test]
    fn the_end_of_the_session_is_announced() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static ENDED: AtomicUsize = AtomicUsize::new(0);
        let raw = watch_session_end(|| {}).expect("listening window");
        let again = watch_session_end(|| {
            ENDED.fetch_add(1, Ordering::Relaxed);
        });
        assert_eq!(again, Some(raw), "created once");
        let send = |message, wparam, lparam: u32| {
            // SAFETY: a window of this process; its own thread handles the
            // message while we wait.
            unsafe {
                SendMessageW(
                    hwnd(raw),
                    message,
                    Some(WPARAM(wparam)),
                    Some(LPARAM(lparam as isize)),
                )
            }
        };
        assert_eq!(send(WM_QUERYENDSESSION, 0, ENDSESSION_CLOSEAPP).0, 1);
        // Called off: nothing happens.
        send(WM_ENDSESSION, 0, ENDSESSION_CLOSEAPP);
        assert_eq!(ENDED.load(Ordering::Relaxed), 0);
        send(WM_ENDSESSION, 1, ENDSESSION_CLOSEAPP);
        assert_eq!(ENDED.load(Ordering::Relaxed), 1);
        assert!(!is_visible(raw));
    }

    #[test]
    fn foreground_pid_is_a_real_process_or_none() {
        // CI runs without an interactive desktop, so both are possible.
        if let Some(pid) = super::foreground_pid() {
            assert!(pid != 0);
        }
    }

    #[test]
    fn shows_raises_and_hides_a_window() {
        // A tiny window far off-screen, so nothing appears on the desktop.
        // SAFETY: a predefined class; the window is destroyed below.
        let h = unsafe {
            CreateWindowExW(
                WINDOW_EX_STYLE(0),
                w!("STATIC"),
                w!("wtm-test"),
                WS_OVERLAPPEDWINDOW,
                -32000,
                -32000,
                10,
                10,
                None,
                None,
                None,
                None,
            )
        }
        .unwrap();
        let raw = h.0 as isize;
        assert!(!is_visible(raw));
        // Our own windows are not "another instance".
        assert_eq!(find_other("wtm-test"), None);
        assert_eq!(find_other("no window has this title 0x5f3a"), None);
        // The focus may be refused (no interactive desktop on CI). `raise`
        // leaves the window off-screen, where `bring_to_front` would move it.
        let _ = raise(raw);
        assert!(is_visible(raw));
        release_topmost(raw);
        // Test binaries carry no icon resource.
        assert!(!use_exe_icon(raw));
        hide(raw);
        assert!(!is_visible(raw));
        // SAFETY: created above.
        unsafe { DestroyWindow(h).unwrap() };
        // A destroyed window is ignored.
        assert!(!bring_to_front(raw));
        assert!(!is_visible(raw));
    }

    fn rect(left: i32, top: i32, right: i32, bottom: i32) -> windows::Win32::Foundation::RECT {
        windows::Win32::Foundation::RECT {
            left,
            top,
            right,
            bottom,
        }
    }

    #[test]
    fn a_window_on_a_gone_monitor_moves_onto_the_primary_one() {
        // A laptop screen with a taskbar, and an external monitor to its right.
        let laptop = rect(0, 0, 1920, 1040);
        let external = rect(1920, 0, 4480, 1440);
        let both = [laptop, external];
        // On either monitor, or straddling them: left where it is.
        assert_eq!(
            reachable_place(rect(100, 100, 900, 700), &both, laptop),
            None
        );
        assert_eq!(
            reachable_place(rect(2500, 200, 3500, 900), &both, laptop),
            None
        );
        assert_eq!(
            reachable_place(rect(1800, 100, 2600, 700), &both, laptop),
            None
        );
        // Mostly off-screen with enough of the title bar to grab: left too.
        assert_eq!(
            reachable_place(rect(-700, -10, 100, 590), &both, laptop),
            None
        );
        // The external monitor unplugged: centered on the laptop screen.
        assert_eq!(
            reachable_place(rect(2500, 200, 3500, 900), &[laptop], laptop),
            Some(rect(460, 170, 1460, 870))
        );
        // Only a sliver of the title bar, or only the bottom, on a monitor.
        assert!(reachable_place(rect(-790, 100, 10, 700), &[laptop], laptop).is_some());
        assert!(reachable_place(rect(100, -580, 900, 20), &[laptop], laptop).is_some());
        // Larger than the work area left: shrunk to it.
        assert_eq!(
            reachable_place(rect(1920, 0, 4480, 1440), &[laptop], laptop),
            Some(laptop)
        );
        // A primary monitor that does not start at the origin.
        let left_primary = rect(-1280, 0, 0, 984);
        assert_eq!(
            reachable_place(rect(5000, 5000, 5400, 5300), &[left_primary], left_primary),
            Some(rect(-840, 342, -440, 642))
        );
    }

    #[test]
    fn a_hidden_window_off_every_monitor_is_moved_without_being_shown() {
        // SAFETY: a predefined class; the window is destroyed below.
        let h = unsafe {
            CreateWindowExW(
                WINDOW_EX_STYLE(0),
                w!("STATIC"),
                w!("wtm-monitor-test"),
                WS_OVERLAPPEDWINDOW,
                -32000,
                -32000,
                200,
                150,
                None,
                None,
                None,
                None,
            )
        }
        .unwrap();
        let raw = h.0 as isize;
        onto_a_monitor(raw);
        let mut moved = windows::Win32::Foundation::RECT::default();
        // SAFETY: created above; `moved` is writable.
        unsafe { windows::Win32::UI::WindowsAndMessaging::GetWindowRect(h, &mut moved).unwrap() };
        assert!(!is_visible(raw));
        let areas = work_areas();
        if !areas.is_empty() {
            assert!(
                areas.iter().any(|a| moved.left >= a.left
                    && moved.top >= a.top
                    && moved.right <= a.right
                    && moved.bottom <= a.bottom),
                "{moved:?} on none of {areas:?}"
            );
            // Once reachable, it is left where it is.
            onto_a_monitor(raw);
            let mut again = windows::Win32::Foundation::RECT::default();
            // SAFETY: as above.
            unsafe {
                windows::Win32::UI::WindowsAndMessaging::GetWindowRect(h, &mut again).unwrap()
            };
            assert_eq!(again, moved);
        }
        // SAFETY: created above.
        unsafe { DestroyWindow(h).unwrap() };
        // A destroyed window is ignored.
        onto_a_monitor(raw);
    }

    #[test]
    fn a_minimized_window_restores_onto_a_monitor() {
        use windows::Win32::UI::WindowsAndMessaging::{
            GetWindowPlacement, SW_SHOWMINNOACTIVE, WINDOWPLACEMENT,
        };
        // Minimized without activation: only a taskbar button, like the
        // minimized-window test above.
        // SAFETY: a predefined class; the window is destroyed below.
        let h = unsafe {
            CreateWindowExW(
                WINDOW_EX_STYLE(0),
                w!("STATIC"),
                w!("wtm-monitor-test"),
                WS_OVERLAPPEDWINDOW,
                -32000,
                -32000,
                200,
                150,
                None,
                None,
                None,
                None,
            )
        }
        .unwrap();
        let raw = h.0 as isize;
        // SAFETY: created above.
        unsafe {
            let _ = ShowWindow(h, SW_SHOWMINNOACTIVE);
        }
        assert!(is_minimized(raw));
        onto_a_monitor(raw);
        assert!(is_minimized(raw));
        let mut placement = WINDOWPLACEMENT {
            length: size_of::<WINDOWPLACEMENT>() as u32,
            ..Default::default()
        };
        // SAFETY: created above; `placement` is sized.
        unsafe { GetWindowPlacement(h, &mut placement).unwrap() };
        let areas = work_areas();
        if !areas.is_empty() {
            // Workspace coordinates differ from screen ones by at most the
            // taskbar; the restored position is no longer near -32000.
            let normal = placement.rcNormalPosition;
            assert_eq!(
                (normal.right - normal.left, normal.bottom - normal.top),
                (200, 150)
            );
            assert!(
                areas.iter().any(|a| normal.left >= a.left - 200
                    && normal.top >= a.top - 200
                    && normal.right <= a.right
                    && normal.bottom <= a.bottom),
                "{normal:?} near none of {areas:?}"
            );
        }
        // SAFETY: created above.
        unsafe { DestroyWindow(h).unwrap() };
    }

    #[test]
    fn a_maximized_window_on_a_gone_monitor_is_maximized_onto_a_connected_one() {
        use windows::Win32::UI::WindowsAndMessaging::{
            GetWindowRect, IsZoomed, MINMAXINFO, SW_MAXIMIZE, SWP_NOSIZE, SWP_NOZORDER,
            WM_GETMINMAXINFO, WS_MAXIMIZE,
        };
        // Maximized to 10x10 pixels, so the test fills no screen.
        unsafe extern "system" fn tiny(h: HWND, msg: u32, w: WPARAM, l: LPARAM) -> LRESULT {
            if msg == WM_GETMINMAXINFO {
                // SAFETY: the system passes a writable MINMAXINFO.
                unsafe {
                    let info = &mut *(l.0 as *mut MINMAXINFO);
                    info.ptMaxSize.x = 10;
                    info.ptMaxSize.y = 10;
                    info.ptMaxTrackSize = info.ptMaxSize;
                }
                return LRESULT(0);
            }
            // SAFETY: default handling of a message for our own window.
            unsafe { DefWindowProcW(h, msg, w, l) }
        }
        // SAFETY: a class with a static name and procedure; the window is
        // destroyed below.
        let h = unsafe {
            let class = WNDCLASSW {
                lpfnWndProc: Some(tiny),
                lpszClassName: w!("wtm-tiny-maximized-test"),
                ..Default::default()
            };
            RegisterClassW(&class);
            CreateWindowExW(
                WINDOW_EX_STYLE(0),
                w!("wtm-tiny-maximized-test"),
                w!("wtm-monitor-test"),
                WS_OVERLAPPEDWINDOW | WS_MAXIMIZE,
                -32000,
                -32000,
                200,
                150,
                None,
                None,
                None,
                None,
            )
        }
        .unwrap();
        let raw = h.0 as isize;
        let rect = || {
            let mut r = windows::Win32::Foundation::RECT::default();
            // SAFETY: created above; `r` is writable.
            unsafe { GetWindowRect(h, &mut r).unwrap() };
            r
        };
        // SAFETY: created above. Maximized and hidden as in the tray, then
        // moved off every monitor. Moving a maximized window also makes
        // Windows maximize it there from then on, which restoring and
        // maximizing again alone does not undo.
        unsafe {
            if !IsZoomed(h).as_bool() {
                let _ = ShowWindow(h, SW_MAXIMIZE);
            }
            let _ = ShowWindow(h, SW_HIDE);
            let _ = SetWindowPos(
                h,
                None,
                20000,
                20000,
                0,
                0,
                SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE,
            );
            assert!(IsZoomed(h).as_bool());
        }
        assert_eq!((rect().left, rect().top), (20000, 20000));
        onto_a_monitor(raw);
        let areas = work_areas();
        if !areas.is_empty() {
            let r = rect();
            // SAFETY: created above.
            assert!(unsafe { IsZoomed(h) }.as_bool());
            assert!(
                areas.iter().any(|a| r.left < a.right
                    && r.right > a.left
                    && r.top < a.bottom
                    && r.bottom > a.top),
                "{r:?} on none of {areas:?}"
            );
        }
        // SAFETY: created above.
        unsafe { DestroyWindow(h).unwrap() };
    }
}
