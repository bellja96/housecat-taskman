//! Safe Win32 DACL hardening and SCM non-crash recovery helpers for TaskCat Self-Defense.

use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;

use windows::Win32::Foundation::{HLOCAL, LocalFree};
use windows::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1, SE_KERNEL_OBJECT,
    SetSecurityInfo,
};
use windows::Win32::Security::{
    ACL, DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, PSECURITY_DESCRIPTOR,
    PROTECTED_DACL_SECURITY_INFORMATION,
};
use windows::Win32::System::Services::{
    ChangeServiceConfig2W, CloseServiceHandle, OpenSCManagerW, OpenServiceW,
    SC_MANAGER_CONNECT, SERVICE_CHANGE_CONFIG, SERVICE_CONFIG_FAILURE_ACTIONS_FLAG,
    SERVICE_FAILURE_ACTIONS_FLAG, SetServiceObjectSecurity,
};
use windows::Win32::System::Threading::GetCurrentProcess;
use windows::core::{BOOL, PCWSTR};

use crate::{Error, Result};

const WRITE_DAC: u32 = 0x0004_0000;

/// Process DACL when Self-Defense is active:
/// - `SY` (LocalSystem): Generic All (so services / MSI / updater can manage it)
/// - `BA` (Administrators): SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION (0x00101000)
///   (strips PROCESS_TERMINATE, PROCESS_SUSPEND_RESUME, PROCESS_VM_WRITE)
/// - `AU` (Authenticated Users): SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION (0x00101000)
const PROCESS_LOCKED_SDDL: &str = "D:P(A;;GA;;;SY)(A;;0x00101000;;;BA)(A;;0x00101000;;;AU)";

/// Normal Process DACL restored when Self-Defense is paused or disabled.
const PROCESS_UNLOCKED_SDDL: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x00101000;;;AU)";

/// Service DACL when Self-Defense is active:
/// - `SY` (LocalSystem): Generic All (full control for mutual watchdog, MSI, updater)
/// - `BA` (Administrators) & `AU` (Users): Query config/status & read control only
///   (blocks `sc stop`, `sc delete`, `sc config start=disabled`, `net stop`)
const SERVICE_LOCKED_SDDL: &str =
    "D:(A;;GA;;;SY)(A;;LCRPLORC;;;BA)(A;;LCRPLORC;;;AU)";

/// Normal Service DACL restored when Self-Defense is paused, disabled, or updating.
const SERVICE_UNLOCKED_SDDL: &str =
    "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;LCRPLORC;;;AU)";

fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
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

/// Applies or relaxes the hardened DACL on the current process to prevent
/// non-SYSTEM processes from terminating, suspending, or injecting into it.
pub fn set_current_process_dacl(locked: bool) -> Result<()> {
    let sd = OwnedSd::from_sddl(if locked {
        PROCESS_LOCKED_SDDL
    } else {
        PROCESS_UNLOCKED_SDDL
    })?;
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

/// Locks or unlocks the Service Control Manager DACL for `service_name`.
/// When `locked` is true, only `LocalSystem` can stop, reconfigure, or delete
/// the service; Administrators and Users retain read/query access.
pub fn set_service_dacl(service_name: &str, locked: bool) -> Result<()> {
    let sd = OwnedSd::from_sddl(if locked {
        SERVICE_LOCKED_SDDL
    } else {
        SERVICE_UNLOCKED_SDDL
    })?;
    let name_w = to_wide(service_name);
    // SAFETY: Opening the local SCM with `SC_MANAGER_CONNECT` and opening the
    // service with `WRITE_DAC` are standard Win32 SCM calls; handles are closed before return.
    unsafe {
        let scm = OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT)?;
        let svc_res = OpenServiceW(scm, PCWSTR(name_w.as_ptr()), WRITE_DAC);
        let svc = match svc_res {
            Ok(h) => h,
            Err(e) => {
                let _ = CloseServiceHandle(scm);
                return Err(e.into());
            }
        };
        let res = SetServiceObjectSecurity(svc, DACL_SECURITY_INFORMATION, sd.0);
        let _ = CloseServiceHandle(svc);
        let _ = CloseServiceHandle(scm);
        res.map_err(Error::from)
    }
}

/// Enables `SERVICE_CONFIG_FAILURE_ACTIONS_FLAG` (`fFailureActionsOnNonCrashFailures`)
/// so the SCM immediately triggers restart recovery even if a service exits
/// cleanly after a forced kill.
pub fn enable_non_crash_recovery(service_name: &str) -> Result<()> {
    let name_w = to_wide(service_name);
    let flag = SERVICE_FAILURE_ACTIONS_FLAG {
        fFailureActionsOnNonCrashFailures: BOOL(1),
    };
    // SAFETY: Standard SCM `ChangeServiceConfig2W` with a valid stack struct;
    // both SCM and service handles are closed before returning.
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
