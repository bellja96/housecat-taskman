//! Safe Win32 DACL hardening, kernel process-exit waits, and zero-delay SCM
//! non-crash recovery helpers for TaskCat Self-Defense.

use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;

use windows::Win32::Foundation::{
    CloseHandle, ERROR_INVALID_PARAMETER, HANDLE, HLOCAL, LocalFree, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1, SE_KERNEL_OBJECT,
    SetSecurityInfo,
};
use windows::Win32::Security::{
    ACL, DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, GetTokenInformation, IsWellKnownSid,
    OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
    TOKEN_QUERY, TOKEN_USER, TokenUser, WinLocalSystemSid,
};
use windows::Win32::System::Services::{
    ChangeServiceConfig2W, CloseServiceHandle, OpenSCManagerW, OpenServiceW, SC_ACTION,
    SC_ACTION_RESTART, SC_MANAGER_CONNECT, SERVICE_CHANGE_CONFIG, SERVICE_CONFIG_FAILURE_ACTIONS,
    SERVICE_CONFIG_FAILURE_ACTIONS_FLAG, SERVICE_FAILURE_ACTIONS_FLAG, SERVICE_FAILURE_ACTIONSW,
    SetServiceObjectSecurity,
};
use windows::Win32::System::Threading::{
    GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_SYNCHRONIZE, WaitForSingleObject,
};
use windows::core::{BOOL, PCWSTR, PWSTR};

use crate::handle::OwnedHandle;
use crate::{Error, Result};

const WRITE_DAC: u32 = 0x0004_0000;
const WRITE_OWNER: u32 = 0x0008_0000;

/// Process DACL when Self-Defense is active:
/// - `SY` (LocalSystem): Generic All (so services / MSI / updater can manage it)
/// - `BA` (Administrators): SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION (0x00101000)
///   (strips PROCESS_TERMINATE, PROCESS_SUSPEND_RESUME, PROCESS_VM_WRITE, WRITE_DAC)
/// - `AU` (Authenticated Users): SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION (0x00101000)
const PROCESS_LOCKED_SDDL: &str = "D:P(A;;GA;;;SY)(A;;0x00101000;;;BA)(A;;0x00101000;;;AU)";

/// Normal Process DACL restored when Self-Defense is paused or disabled.
const PROCESS_UNLOCKED_SDDL: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x00101000;;;AU)";

/// Service Security Descriptor when Self-Defense is active:
/// - `O:SY`: Explicit Owner = `NT AUTHORITY\SYSTEM` (prevents implicit owner `WRITE_DAC`)
/// - `D:P`: Protected DACL (blocks inherited SCM rights)
/// - `SY` (LocalSystem): Generic All
/// - `BA` (Administrators) & `AU` (Users): Query config/status & read control only
///   (blocks `sc stop`, `sc delete`, `sc config start=disabled`, `net stop`, `services.msc`)
const SERVICE_LOCKED_SDDL: &str =
    "O:SYD:P(A;;GA;;;SY)(A;;LCRPLORC;;;BA)(A;;LCRPLORC;;;AU)";

/// Normal Service DACL restored when Self-Defense is paused, disabled, or updating.
const SERVICE_UNLOCKED_SDDL: &str =
    "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;LCRPLORC;;;AU)";

/// Result of waiting on a peer security process's kernel `SYNCHRONIZE` handle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessWait {
    /// Target process terminated while we were waiting (`WAIT_OBJECT_0`).
    Exited,
    /// Target process remained alive for the entire `timeout_ms` slice (`WAIT_TIMEOUT`).
    AliveTimeout,
    /// Target process could not be opened for `SYNCHRONIZE` (already exited or invalid PID).
    Unavailable,
}

fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

fn validate_service_name(name: &str) -> Result<()> {
    if name.is_empty() || name.contains(['\\', '/', '\0']) {
        return Err(Error::from(windows::core::Error::from(
            ERROR_INVALID_PARAMETER,
        )));
    }
    Ok(())
}

struct OwnedSd(PSECURITY_DESCRIPTOR);

impl OwnedSd {
    fn from_sddl(sddl: &str) -> Result<Self> {
        let wide = to_wide(sddl);
        let mut sd = PSECURITY_DESCRIPTOR::default();
        // SAFETY: `wide` is NUL-terminated UTF-16; on success Windows allocates
        // `sd` with LocalAlloc and we free it in `Drop`.
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                PCWSTR(wide.as_ptr()),
                SDDL_REVISION_1,
                &mut sd,
                None,
            )?;
        }
        Ok(Self(sd))
    }

    fn dacl(&self) -> Result<*const ACL> {
        let mut present = BOOL(0);
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let mut defaulted = BOOL(0);
        // SAFETY: `self.0` is a valid security descriptor owned by `self`.
        unsafe {
            GetSecurityDescriptorDacl(self.0, &mut present, &mut dacl, &mut defaulted)?;
        }
        if !present.as_bool() || dacl.is_null() {
            return Err(Error::from(windows::core::Error::from_thread()));
        }
        Ok(dacl.cast_const())
    }
}

impl Drop for OwnedSd {
    fn drop(&mut self) {
        if !self.0.0.is_null() {
            // SAFETY: `self.0` was allocated by `ConvertStringSecurityDescriptorToSecurityDescriptorW`.
            unsafe {
                let _ = LocalFree(Some(HLOCAL(self.0.0)));
            }
        }
    }
}

/// Returns `true` when the current process runs as `NT AUTHORITY\SYSTEM` (`S-1-5-18`).
pub fn is_local_system() -> Result<bool> {
    let mut raw = HANDLE::default();
    // SAFETY: `GetCurrentProcess()` returns a valid pseudo-handle; `OwnedHandle` closes `raw`.
    unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw)? };
    let token = OwnedHandle::new(raw);
    let mut len = 0u32;
    // SAFETY: Passing `None`/`0` queries the required buffer size.
    let _ = unsafe { GetTokenInformation(token.raw(), TokenUser, None, 0, &mut len) };
    let mut buf = vec![0u64; (len as usize).div_ceil(8).max(1)];
    // SAFETY: `buf` is 8-byte aligned and sized to `len` bytes.
    unsafe {
        GetTokenInformation(
            token.raw(),
            TokenUser,
            Some(buf.as_mut_ptr().cast()),
            (buf.len() * size_of::<u64>()) as u32,
            &mut len,
        )?;
        let user = &*buf.as_ptr().cast::<TOKEN_USER>();
        Ok(IsWellKnownSid(user.User.Sid, WinLocalSystemSid).as_bool())
    }
}

/// Applies or relaxes the hardened DACL on the current process to prevent
/// non-SYSTEM processes without `SeDebugPrivilege` from terminating, suspending,
/// modifying DACLs, or injecting into it.
pub fn set_current_process_dacl(locked: bool) -> Result<()> {
    let unlocked_with_owner;
    let sddl = if locked {
        PROCESS_LOCKED_SDDL
    } else if !is_local_system().unwrap_or(false)
        && let Ok(uid) = crate::security::current_user_sid()
    {
        unlocked_with_owner =
            format!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;{uid})(A;;0x00101000;;;AU)");
        unlocked_with_owner.as_str()
    } else {
        PROCESS_UNLOCKED_SDDL
    };
    let sd = OwnedSd::from_sddl(sddl)?;
    let dacl = sd.dacl()?;
    // SAFETY: `GetCurrentProcess()` returns the current process pseudo-handle,
    // and `dacl` remains valid for the duration of `SetSecurityInfo`.
    let err = unsafe {
        SetSecurityInfo(
            GetCurrentProcess(),
            SE_KERNEL_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            None,
            None,
            Some(dacl),
            None,
        )
    };
    err.ok().map_err(Error::from)
}

/// Locks or unlocks the Service Control Manager security descriptor for `service_name`.
/// When `locked` is true, sets protected DACL (`D:P`) + `LocalSystem` ownership (`O:SY`,
/// when called from `LocalSystem`) so only `LocalSystem` can stop, reconfigure, or
/// delete the service.
pub fn set_service_dacl(service_name: &str, locked: bool) -> Result<()> {
    validate_service_name(service_name)?;
    let sd = OwnedSd::from_sddl(if locked {
        SERVICE_LOCKED_SDDL
    } else {
        SERVICE_UNLOCKED_SDDL
    })?;
    let as_system = locked && is_local_system().unwrap_or(false);
    let name_w = to_wide(service_name);
    // SAFETY: Opening local SCM and service handle; all handles closed before return.
    unsafe {
        let scm = OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT)?;
        if as_system
            && let Ok(svc) = OpenServiceW(scm, PCWSTR(name_w.as_ptr()), WRITE_DAC | WRITE_OWNER)
        {
            let info = OWNER_SECURITY_INFORMATION
                | DACL_SECURITY_INFORMATION
                | PROTECTED_DACL_SECURITY_INFORMATION;
            let res = SetServiceObjectSecurity(svc, info, sd.0);
            let _ = CloseServiceHandle(svc);
            if res.is_ok() {
                let _ = CloseServiceHandle(scm);
                return Ok(());
            }
        }
        let svc_res = OpenServiceW(scm, PCWSTR(name_w.as_ptr()), WRITE_DAC);
        let svc = match svc_res {
            Ok(h) => h,
            Err(e) => {
                let _ = CloseServiceHandle(scm);
                return Err(e.into());
            }
        };
        let res = SetServiceObjectSecurity(
            svc,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            sd.0,
        );
        let _ = CloseServiceHandle(svc);
        let _ = CloseServiceHandle(scm);
        res.map_err(Error::from)
    }
}

/// Configures zero-delay (`0 ms`) SCM automatic service restart actions AND
/// enables `SERVICE_CONFIG_FAILURE_ACTIONS_FLAG` (`fFailureActionsOnNonCrashFailures`)
/// so `services.exe` immediately resurrects `service_name` on any forced kill
/// (including `Taskmgr.exe` `TerminateProcess` with `SeDebugPrivilege`).
pub fn enable_non_crash_recovery(service_name: &str) -> Result<()> {
    validate_service_name(service_name)?;
    let name_w = to_wide(service_name);
    let mut actions = [
        SC_ACTION {
            Type: SC_ACTION_RESTART,
            Delay: 0,
        },
        SC_ACTION {
            Type: SC_ACTION_RESTART,
            Delay: 0,
        },
        SC_ACTION {
            Type: SC_ACTION_RESTART,
            Delay: 0,
        },
    ];
    let failure_actions = SERVICE_FAILURE_ACTIONSW {
        dwResetPeriod: 86_400,
        lpRebootMsg: PWSTR::null(),
        lpCommand: PWSTR::null(),
        cActions: actions.len() as u32,
        lpsaActions: actions.as_mut_ptr(),
    };
    let flag = SERVICE_FAILURE_ACTIONS_FLAG {
        fFailureActionsOnNonCrashFailures: BOOL(1),
    };
    // SAFETY: Standard SCM `ChangeServiceConfig2W` calls with stack structs valid
    // throughout each call; both SCM and service handles are closed before return.
    unsafe {
        let scm = OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT)?;
        let svc_res = OpenServiceW(scm, PCWSTR(name_w.as_ptr()), SERVICE_CHANGE_CONFIG);
        let svc = match svc_res {
            Ok(h) => h,
            Err(e) => {
                let _ = CloseServiceHandle(scm);
                return Err(e.into());
            }
        };
        let _ = ChangeServiceConfig2W(
            svc,
            SERVICE_CONFIG_FAILURE_ACTIONS,
            Some((&failure_actions as *const SERVICE_FAILURE_ACTIONSW).cast()),
        );
        let res = ChangeServiceConfig2W(
            svc,
            SERVICE_CONFIG_FAILURE_ACTIONS_FLAG,
            Some((&flag as *const SERVICE_FAILURE_ACTIONS_FLAG).cast()),
        );
        let _ = CloseServiceHandle(svc);
        let _ = CloseServiceHandle(scm);
        res.map_err(Error::from)
    }
}

/// Waits up to `timeout_ms` on the kernel process object of `pid` using
/// `PROCESS_SYNCHRONIZE`. Wakes in sub-millisecond time (`< 0.2 ms`) the instant
/// the kernel terminates `pid`.
pub fn wait_for_process_exit(pid: u32, timeout_ms: u32) -> ProcessWait {
    if pid == 0 {
        return ProcessWait::Unavailable;
    }
    // SAFETY: `OpenProcess` with `PROCESS_SYNCHRONIZE` only; handle closed before return.
    let raw = match unsafe { OpenProcess(PROCESS_SYNCHRONIZE, false, pid) } {
        Ok(h) if !h.is_invalid() => h,
        _ => return ProcessWait::Unavailable,
    };
    // SAFETY: `raw` is a valid `SYNCHRONIZE` process handle; closed right after `WaitForSingleObject`.
    let wait = unsafe {
        let r = WaitForSingleObject(raw, timeout_ms);
        let _ = CloseHandle(raw);
        r
    };
    if wait == WAIT_OBJECT_0 {
        ProcessWait::Exited
    } else if wait == WAIT_TIMEOUT {
        ProcessWait::AliveTimeout
    } else {
        ProcessWait::Unavailable
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_self_defense_sddls_parse_with_valid_dacls() {
        for sddl in [
            PROCESS_LOCKED_SDDL,
            PROCESS_UNLOCKED_SDDL,
            SERVICE_LOCKED_SDDL,
            SERVICE_UNLOCKED_SDDL,
        ] {
            let sd = OwnedSd::from_sddl(sddl).expect(sddl);
            assert!(!sd.dacl().expect(sddl).is_null());
        }
    }

    #[test]
    fn rejects_invalid_or_traversal_service_names() {
        for bad in ["", r"Foo\Bar", "Foo/Bar", "Foo\0Bar"] {
            assert!(validate_service_name(bad).is_err(), "{bad:?}");
        }
        assert!(validate_service_name("HousecatTaskMan").is_ok());
        assert!(validate_service_name("HousecatWatchdog").is_ok());
    }

    #[test]
    fn current_process_dacl_round_trips_and_checks_local_system() {
        let sys = is_local_system().unwrap();
        assert!(!sys);
        // Run process-wide DACL mutation in an isolated child test process so
        // concurrent sibling tests (e.g. spawn::tests) never race a locked DACL.
        if std::env::var_os("WTM_SELF_DEFENSE_DACL_CHILD").is_none() {
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "self_defense::tests::current_process_dacl_round_trips_and_checks_local_system",
                    "--nocapture",
                ])
                .env("WTM_SELF_DEFENSE_DACL_CHILD", "1")
                .status()
                .unwrap();
            assert!(status.success());
            return;
        }
        set_current_process_dacl(true).unwrap();
        set_current_process_dacl(false).unwrap();
    }

    #[test]
    fn wait_for_process_exit_detects_live_and_missing_pid() {
        assert_eq!(
            wait_for_process_exit(std::process::id(), 10),
            ProcessWait::AliveTimeout
        );
        assert_eq!(
            wait_for_process_exit(0xFFFF_FFF0, 10),
            ProcessWait::Unavailable
        );
    }
}
