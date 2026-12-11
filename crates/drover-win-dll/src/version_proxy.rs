use core::arch::naked_asm;
use std::sync::atomic::{AtomicUsize, Ordering};
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;

macro_rules! define_version_proxies {
    ($(($ptr:ident, $proxy:ident, $name:literal)),* $(,)?) => {
        $(
            static $ptr: AtomicUsize = AtomicUsize::new(0);

            #[unsafe(no_mangle)]
            #[unsafe(naked)]
            pub unsafe extern "system" fn $proxy() {
                naked_asm!(
                    "jmp qword ptr [rip + {target}]",
                    target = sym $ptr,
                );
            }
        )*

        pub unsafe fn init_real_version_dll() -> bool {
            let mut buf = [0u16; 260];
            let len = GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) as usize;
            if len == 0 || len >= buf.len() {
                return false;
            }
            let mut path: Vec<u16> = buf[..len].to_vec();
            if path.last().copied() != Some(b'\\' as u16) {
                path.push(b'\\' as u16);
            }
            path.extend("version.dll\0".encode_utf16());

            let hmod = LoadLibraryW(path.as_ptr());
            if hmod.is_null() {
                return false;
            }

            $(
                if let Some(addr) = GetProcAddress(hmod, concat!($name, "\0").as_ptr()) {
                    $ptr.store(addr as usize, Ordering::Release);
                }
            )*
            true
        }
    };
}

define_version_proxies!(
    (REAL_GET_FILE_VERSION_INFO_A, Proxy_GetFileVersionInfoA, "GetFileVersionInfoA"),
    (REAL_GET_FILE_VERSION_INFO_BY_HANDLE, Proxy_GetFileVersionInfoByHandle, "GetFileVersionInfoByHandle"),
    (REAL_GET_FILE_VERSION_INFO_EX_A, Proxy_GetFileVersionInfoExA, "GetFileVersionInfoExA"),
    (REAL_GET_FILE_VERSION_INFO_EX_W, Proxy_GetFileVersionInfoExW, "GetFileVersionInfoExW"),
    (REAL_GET_FILE_VERSION_INFO_SIZE_A, Proxy_GetFileVersionInfoSizeA, "GetFileVersionInfoSizeA"),
    (REAL_GET_FILE_VERSION_INFO_SIZE_EX_A, Proxy_GetFileVersionInfoSizeExA, "GetFileVersionInfoSizeExA"),
    (REAL_GET_FILE_VERSION_INFO_SIZE_EX_W, Proxy_GetFileVersionInfoSizeExW, "GetFileVersionInfoSizeExW"),
    (REAL_GET_FILE_VERSION_INFO_SIZE_W, Proxy_GetFileVersionInfoSizeW, "GetFileVersionInfoSizeW"),
    (REAL_GET_FILE_VERSION_INFO_W, Proxy_GetFileVersionInfoW, "GetFileVersionInfoW"),
    (REAL_VER_FIND_FILE_A, Proxy_VerFindFileA, "VerFindFileA"),
    (REAL_VER_FIND_FILE_W, Proxy_VerFindFileW, "VerFindFileW"),
    (REAL_VER_INSTALL_FILE_A, Proxy_VerInstallFileA, "VerInstallFileA"),
    (REAL_VER_INSTALL_FILE_W, Proxy_VerInstallFileW, "VerInstallFileW"),
    (REAL_VER_LANGUAGE_NAME_A, Proxy_VerLanguageNameA, "VerLanguageNameA"),
    (REAL_VER_LANGUAGE_NAME_W, Proxy_VerLanguageNameW, "VerLanguageNameW"),
    (REAL_VER_QUERY_VALUE_A, Proxy_VerQueryValueA, "VerQueryValueA"),
    (REAL_VER_QUERY_VALUE_W, Proxy_VerQueryValueW, "VerQueryValueW"),
);
