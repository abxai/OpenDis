#![cfg(windows)]

mod hooks;
mod propagate;
mod sockets;
mod version_proxy;

use core::ffi::c_void;
use std::path::PathBuf;
use std::sync::Once;
use windows_sys::Win32::Foundation::{BOOL, HMODULE, TRUE};
use windows_sys::Win32::System::LibraryLoader::{DisableThreadLibraryCalls, GetModuleFileNameW};
use windows_sys::Win32::System::SystemServices::{DLL_PROCESS_ATTACH, DLL_PROCESS_DETACH};

static INIT_ONCE: Once = Once::new();

unsafe fn module_path(hinst: HMODULE) -> Option<PathBuf> {
    let mut buf = [0u16; 1024];
    let len = GetModuleFileNameW(hinst, buf.as_mut_ptr(), buf.len() as u32) as usize;
    if len == 0 || len >= buf.len() {
        return None;
    }
    Some(PathBuf::from(String::from_utf16_lossy(&buf[..len])))
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn DllMain(
    hinst_dll: HMODULE,
    fdw_reason: u32,
    lpv_reserved: *const c_void,
) -> BOOL {
    match fdw_reason {
        DLL_PROCESS_ATTACH => {
            DisableThreadLibraryCalls(hinst_dll);
            INIT_ONCE.call_once(|| {
                if version_proxy::init_real_version_dll() {
                    if let Some(dll_path) = module_path(hinst_dll) {
                        hooks::install(dll_path);
                    }
                }
            });
        }
        DLL_PROCESS_DETACH => {
            if lpv_reserved.is_null() {
                hooks::uninstall();
            }
        }
        _ => {}
    }
    TRUE
}
