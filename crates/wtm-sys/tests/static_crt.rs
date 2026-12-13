//! Housecat TaskMan's programs must start on a Windows without the Visual C++
//! Redistributable: the service runs before anyone could install it, and
//! a missing `VCRUNTIME140.dll` stops it before `main` (issue #11). This
//! test program is built with the same flags as them.

#![cfg(windows)]

use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::core::w;

#[test]
fn the_visual_cpp_runtime_is_linked_in_not_loaded() {
    // SAFETY: only asks whether the module is loaded; nothing is kept.
    let loaded = unsafe { GetModuleHandleW(w!("vcruntime140.dll")) }.is_ok();
    assert!(
        !loaded,
        "vcruntime140.dll is loaded: build with -C target-feature=+crt-static"
    );
}
