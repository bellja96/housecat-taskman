//! Safe, cancellable real-time directory watcher built on `ReadDirectoryChangesW`.

use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::mpsc::Sender;
use std::thread::{self, JoinHandle};

use windows::Win32::Foundation::{
    CloseHandle, ERROR_IO_PENDING, GetLastError, HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ACTION_ADDED, FILE_ACTION_MODIFIED, FILE_ACTION_RENAMED_NEW_NAME,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OVERLAPPED, FILE_LIST_DIRECTORY,
    FILE_NOTIFY_CHANGE_FILE_NAME, FILE_NOTIFY_CHANGE_LAST_WRITE, FILE_NOTIFY_CHANGE_SIZE,
    FILE_NOTIFY_INFORMATION, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    ReadDirectoryChangesW,
};
use windows::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows::Win32::System::Threading::{
    CreateEventW, INFINITE, ResetEvent, SetEvent, WaitForMultipleObjects,
};
use windows::core::PCWSTR;

use crate::{Error, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FsAction {
    Added,
    Modified,
    RenamedNewName,
}

#[derive(Debug, Clone)]
pub struct FsEvent {
    pub path: PathBuf,
    pub action: FsAction,
}

/// Raw Win32 handle wrapper that can be moved into the watcher thread.
struct SendHandle(HANDLE);
impl SendHandle {
    fn raw(&self) -> HANDLE {
        self.0
    }
}
// SAFETY: Win32 directory and event handles are kernel objects safe to transfer
// between threads; ownership is strictly single-owner or synchronized via SetEvent.
unsafe impl Send for SendHandle {}
// SAFETY: Signaling a Win32 manual-reset event via `SetEvent` is thread-safe.
unsafe impl Sync for SendHandle {}

/// Watches a directory tree recursively for file creations, modifications, and
/// renames (including browser download completions). Dropping `DirWatcher`
/// cancels pending I/O and joins the background thread immediately.
pub struct DirWatcher {
    stop_event: SendHandle,
    thread: Option<JoinHandle<()>>,
}

impl DirWatcher {
    pub fn watch(root: &Path, tx: Sender<FsEvent>) -> Result<Self> {
        let wide: Vec<u16> = OsStr::new(root)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();

        // SAFETY: `wide` is NUL-terminated UTF-16. Opening a directory with
        // FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED is the documented
        // prerequisite for asynchronous ReadDirectoryChangesW.
        let dir_handle = unsafe {
            CreateFileW(
                PCWSTR(wide.as_ptr()),
                FILE_LIST_DIRECTORY.0,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                None,
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED,
                None,
            )
        }?;
        if dir_handle == INVALID_HANDLE_VALUE {
            return Err(Error::from(windows::core::Error::from_thread()));
        }

        // SAFETY: Creating unnamed manual-reset events requires no pointers.
        let stop_event = match unsafe { CreateEventW(None, true, false, None) } {
            Ok(h) => h,
            Err(e) => {
                // SAFETY: `dir_handle` is a valid owned handle.
                unsafe {
                    let _ = CloseHandle(dir_handle);
                }
                return Err(e.into());
            }
        };
        // SAFETY: Creating unnamed manual-reset events requires no pointers.
        let io_event = match unsafe { CreateEventW(None, true, false, None) } {
            Ok(h) => h,
            Err(e) => {
                // SAFETY: Both handles are valid owned handles.
                unsafe {
                    let _ = CloseHandle(stop_event);
                    let _ = CloseHandle(dir_handle);
                }
                return Err(e.into());
            }
        };

        let root_owned = root.to_path_buf();
        let dir_send = SendHandle(dir_handle);
        let io_send = SendHandle(io_event);
        let stop_for_thread = SendHandle(stop_event);
        let stop_for_self = SendHandle(stop_event);

        let thread = thread::Builder::new()
            .name("hck-fs-watch".into())
            .spawn(move || {
                let dir_h = dir_send.raw();
                let io_h = io_send.raw();
                let stop_h = stop_for_thread.raw();
                watch_loop(&root_owned, dir_h, io_h, stop_h, &tx);
                // SAFETY: Thread owns `dir_h` and `io_h`; `stop_event` is
                // closed in `DirWatcher::drop` after joining this thread.
                unsafe {
                    let _ = CloseHandle(io_h);
                    let _ = CloseHandle(dir_h);
                }
            })
            .map_err(|e| {
                // SAFETY: Thread failed to spawn, so we close all three handles here.
                unsafe {
                    let _ = CloseHandle(io_event);
                    let _ = CloseHandle(stop_event);
                    let _ = CloseHandle(dir_handle);
                }
                Error::from(windows::core::Error::from(e))
            })?;

        Ok(Self {
            stop_event: stop_for_self,
            thread: Some(thread),
        })
    }
}

impl Drop for DirWatcher {
    fn drop(&mut self) {
        // SAFETY: `stop_event` is a valid manual-reset event handle until we
        // close it below after joining the watcher thread.
        unsafe {
            let _ = SetEvent(self.stop_event.0);
        }
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
        // SAFETY: Watcher thread has exited; we now uniquely own `stop_event`.
        unsafe {
            let _ = CloseHandle(self.stop_event.0);
        }
    }
}

fn watch_loop(
    root: &Path,
    dir_handle: HANDLE,
    io_event: HANDLE,
    stop_event: HANDLE,
    tx: &Sender<FsEvent>,
) {
    // 64 KiB aligned to u32 so FILE_NOTIFY_INFORMATION reads are properly aligned.
    let mut buffer = vec![0u32; 16 * 1024];
    let buf_bytes = (buffer.len() * std::mem::size_of::<u32>()) as u32;
    let filter =
        FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_LAST_WRITE | FILE_NOTIFY_CHANGE_SIZE;

    loop {
        // SAFETY: `io_event` is a valid manual-reset event.
        unsafe {
            let _ = ResetEvent(io_event);
        }

        let mut overlapped = OVERLAPPED {
            hEvent: io_event,
            ..Default::default()
        };

        // SAFETY: `buffer` stays alive and pinned on this stack frame until
        // either `GetOverlappedResult` completes or `CancelIoEx` finishes.
        let issue_res = unsafe {
            ReadDirectoryChangesW(
                dir_handle,
                buffer.as_mut_ptr().cast(),
                buf_bytes,
                true,
                filter,
                None,
                Some(&mut overlapped),
                None,
            )
        };

        if let Err(err) = issue_res {
            // SAFETY: Reading thread-local Win32 last error requires no invariants.
            let last = unsafe { GetLastError() };
            if last != ERROR_IO_PENDING && err.code() != ERROR_IO_PENDING.to_hresult() {
                break;
            }
        }

        let handles = [stop_event, io_event];
        // SAFETY: Both handles are valid kernel event handles.
        let wait = unsafe { WaitForMultipleObjects(&handles, false, INFINITE) };
        if wait == WAIT_OBJECT_0 {
            // Stop requested: cancel pending overlapped I/O before `buffer` drops.
            // SAFETY: `dir_handle` and `overlapped` are valid; waiting for
            // `GetOverlappedResult(..., true)` ensures the kernel is done with `buffer`.
            unsafe {
                let _ = CancelIoEx(dir_handle, Some(&overlapped));
                let mut dummy = 0u32;
                let _ = GetOverlappedResult(dir_handle, &overlapped, &mut dummy, true);
            }
            break;
        }
        if wait.0 != WAIT_OBJECT_0.0 + 1 {
            break;
        }

        let mut bytes_transferred = 0u32;
        // SAFETY: `io_event` signaled, so `GetOverlappedResult` retrieves the
        // completed byte count written into `buffer`.
        let ok = unsafe { GetOverlappedResult(dir_handle, &overlapped, &mut bytes_transferred, false) };
        if ok.is_err() || bytes_transferred == 0 {
            continue;
        }

        let raw_bytes: &[u8] = {
            let max_len = (bytes_transferred as usize).min(buf_bytes as usize);
            // SAFETY: `buffer` is valid for `buf_bytes` bytes and initialized.
            unsafe { std::slice::from_raw_parts(buffer.as_ptr().cast::<u8>(), max_len) }
        };

        let mut offset = 0usize;
        while offset + std::mem::size_of::<FILE_NOTIFY_INFORMATION>() <= raw_bytes.len() {
            // SAFETY: `offset` is bounded and aligned to 4 bytes per Win32 spec.
            let info = unsafe { &*(raw_bytes.as_ptr().add(offset).cast::<FILE_NOTIFY_INFORMATION>()) };
            let name_bytes = info.FileNameLength as usize;
            let name_start = offset + std::mem::offset_of!(FILE_NOTIFY_INFORMATION, FileName);
            if name_start + name_bytes <= raw_bytes.len() && name_bytes >= 2 {
                let unit_count = name_bytes / 2;
                // SAFETY: `name_start` is 2-byte aligned inside `raw_bytes`.
                let units = unsafe {
                    std::slice::from_raw_parts(
                        raw_bytes.as_ptr().add(name_start).cast::<u16>(),
                        unit_count,
                    )
                };
                let rel = crate::utf16_lossy(units);
                let action = match info.Action {
                    FILE_ACTION_ADDED => Some(FsAction::Added),
                    FILE_ACTION_MODIFIED => Some(FsAction::Modified),
                    FILE_ACTION_RENAMED_NEW_NAME => Some(FsAction::RenamedNewName),
                    _ => None,
                };
                if let Some(action) = action {
                    let event = FsEvent {
                        path: root.join(rel),
                        action,
                    };
                    if tx.send(event).is_err() {
                        return;
                    }
                }
            }
            if info.NextEntryOffset == 0 {
                break;
            }
            offset = offset.saturating_add(info.NextEntryOffset as usize);
        }
    }
}

/// Returns true if `path` carries the Windows Mark of the Web (`:Zone.Identifier`)
/// NTFS Alternate Data Stream, indicating it was downloaded from the internet.
pub fn has_mark_of_the_web(path: &Path) -> bool {
    let mut ads = path.as_os_str().to_os_string();
    ads.push(":Zone.Identifier");
    std::fs::metadata(Path::new(&ads)).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;
    use std::time::Duration;

    #[test]
    fn watches_file_creation_and_drops_cleanly() {
        let dir = std::env::temp_dir().join(format!("hck-fswatch-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let (tx, rx) = mpsc::channel();
        let watcher = DirWatcher::watch(&dir, tx).unwrap();

        let file = dir.join("drop_test.txt");
        std::fs::write(&file, b"hello").unwrap();

        let ev = rx.recv_timeout(Duration::from_secs(3)).expect("expected fs event");
        assert!(ev.path.ends_with("drop_test.txt"));

        drop(watcher);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
