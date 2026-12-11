use crate::{propagate, sockets};
use core::ffi::c_void;
use retour::GenericDetour;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use windows_sys::core::{PCWSTR, PWSTR};
use windows_sys::Win32::Foundation::{BOOL, HMODULE};
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, LPWSAOVERLAPPED_COMPLETION_ROUTINE, SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6,
    SOCKET, WSABUF, WSAPROTOCOL_INFOA, WSAPROTOCOL_INFOW,
};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::System::IO::OVERLAPPED;
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress, LoadLibraryW};
use windows_sys::Win32::System::Threading::{PROCESS_INFORMATION, STARTUPINFOW};

type FnSocket = unsafe extern "system" fn(i32, i32, i32) -> SOCKET;
type FnWSASocketA =
    unsafe extern "system" fn(i32, i32, i32, *const WSAPROTOCOL_INFOA, u32, u32) -> SOCKET;
type FnWSASocketW =
    unsafe extern "system" fn(i32, i32, i32, *const WSAPROTOCOL_INFOW, u32, u32) -> SOCKET;
type FnSendTo =
    unsafe extern "system" fn(SOCKET, *const u8, i32, i32, *const SOCKADDR, i32) -> i32;
type FnWSASendTo = unsafe extern "system" fn(
    SOCKET,
    *const WSABUF,
    u32,
    *mut u32,
    u32,
    *const SOCKADDR,
    i32,
    *mut OVERLAPPED,
    LPWSAOVERLAPPED_COMPLETION_ROUTINE,
) -> i32;
type FnCreateProcessW = unsafe extern "system" fn(
    PCWSTR,
    PWSTR,
    *const SECURITY_ATTRIBUTES,
    *const SECURITY_ATTRIBUTES,
    BOOL,
    u32,
    *const c_void,
    PCWSTR,
    *const STARTUPINFOW,
    *mut PROCESS_INFORMATION,
) -> BOOL;

static DLL_PATH: OnceLock<PathBuf> = OnceLock::new();
static CUSTOM_PACKET: OnceLock<Option<Vec<u8>>> = OnceLock::new();

static HOOK_SOCKET: OnceLock<GenericDetour<FnSocket>> = OnceLock::new();
static HOOK_WSA_SOCKET_A: OnceLock<GenericDetour<FnWSASocketA>> = OnceLock::new();
static HOOK_WSA_SOCKET_W: OnceLock<GenericDetour<FnWSASocketW>> = OnceLock::new();
static HOOK_SENDTO: OnceLock<GenericDetour<FnSendTo>> = OnceLock::new();
static HOOK_WSA_SENDTO: OnceLock<GenericDetour<FnWSASendTo>> = OnceLock::new();
static HOOK_CREATE_PROCESS_W: OnceLock<GenericDetour<FnCreateProcessW>> = OnceLock::new();

fn custom_override() -> Option<&'static [u8]> {
    CUSTOM_PACKET.get().and_then(|opt| opt.as_deref())
}

fn load_custom_packet(dll_path: &Path) -> Option<Vec<u8>> {
    let dir = dll_path.parent()?;
    let packet_path = dir.join("drover-packet.bin");
    let bytes = std::fs::read(packet_path).ok()?;
    if bytes.is_empty() {
        None
    } else {
        Some(bytes)
    }
}

unsafe fn extract_dst_port(to: *const SOCKADDR, tolen: i32) -> Option<u16> {
    if to.is_null() || tolen < std::mem::size_of::<u16>() as i32 {
        return None;
    }
    let family = (*to).sa_family;
    if family == AF_INET && tolen >= std::mem::size_of::<SOCKADDR_IN>() as i32 {
        let sin = &*(to as *const SOCKADDR_IN);
        return Some(u16::from_be(sin.sin_port));
    }
    if family == AF_INET6 && tolen >= std::mem::size_of::<SOCKADDR_IN6>() as i32 {
        let sin6 = &*(to as *const SOCKADDR_IN6);
        return Some(u16::from_be(sin6.sin6_port));
    }
    None
}

unsafe fn maybe_inject_decoys(sock: SOCKET, payload: &[u8], to: *const SOCKADDR, tolen: i32) {
    let Some(is_udp) = sockets::mark_first_send(sock) else {
        return;
    };
    if !is_udp {
        return;
    }
    let dst_port = extract_dst_port(to, tolen);
    if !drover_core::is_discord_ip_discovery_candidate(payload, dst_port) {
        return;
    }

    if let Some(orig_sendto) = HOOK_SENDTO.get() {
        for decoy in drover_core::decoy_sequence(custom_override()) {
            // Call the original unhooked `sendto` trampoline directly to avoid recursion.
            let _ = orig_sendto.call(sock, decoy.as_ptr(), decoy.len() as i32, 0, to, tolen);
        }
        std::thread::sleep(drover_core::pre_send_delay());
    }
}

unsafe extern "system" fn detour_socket(af: i32, sock_type: i32, protocol: i32) -> SOCKET {
    let Some(hook) = HOOK_SOCKET.get() else {
        return windows_sys::Win32::Networking::WinSock::INVALID_SOCKET;
    };
    let sock = hook.call(af, sock_type, protocol);
    sockets::add_socket(sock, sock_type, protocol);
    sock
}

unsafe extern "system" fn detour_wsa_socket_a(
    af: i32,
    sock_type: i32,
    protocol: i32,
    lp_protocol_info: *const WSAPROTOCOL_INFOA,
    g: u32,
    dw_flags: u32,
) -> SOCKET {
    let Some(hook) = HOOK_WSA_SOCKET_A.get() else {
        return windows_sys::Win32::Networking::WinSock::INVALID_SOCKET;
    };
    let sock = hook.call(af, sock_type, protocol, lp_protocol_info, g, dw_flags);
    sockets::add_socket(sock, sock_type, protocol);
    sock
}

unsafe extern "system" fn detour_wsa_socket_w(
    af: i32,
    sock_type: i32,
    protocol: i32,
    lp_protocol_info: *const WSAPROTOCOL_INFOW,
    g: u32,
    dw_flags: u32,
) -> SOCKET {
    let Some(hook) = HOOK_WSA_SOCKET_W.get() else {
        return windows_sys::Win32::Networking::WinSock::INVALID_SOCKET;
    };
    let sock = hook.call(af, sock_type, protocol, lp_protocol_info, g, dw_flags);
    sockets::add_socket(sock, sock_type, protocol);
    sock
}

unsafe extern "system" fn detour_sendto(
    s: SOCKET,
    buf: *const u8,
    len: i32,
    flags: i32,
    to: *const SOCKADDR,
    tolen: i32,
) -> i32 {
    if !buf.is_null() && len > 0 {
        let payload = std::slice::from_raw_parts(buf, len as usize);
        maybe_inject_decoys(s, payload, to, tolen);
    }
    let Some(hook) = HOOK_SENDTO.get() else {
        return -1;
    };
    hook.call(s, buf, len, flags, to, tolen)
}

unsafe extern "system" fn detour_wsa_sendto(
    s: SOCKET,
    lp_buffers: *const WSABUF,
    dw_buffer_count: u32,
    lp_number_of_bytes_sent: *mut u32,
    dw_flags: u32,
    lp_to: *const SOCKADDR,
    i_tolen: i32,
    lp_overlapped: *mut OVERLAPPED,
    lp_completion_routine: LPWSAOVERLAPPED_COMPLETION_ROUTINE,
) -> i32 {
    if !lp_buffers.is_null() && dw_buffer_count > 0 {
        let first = &*lp_buffers;
        if dw_buffer_count == 1 && !first.buf.is_null() && first.len > 0 {
            let payload = std::slice::from_raw_parts(first.buf, first.len as usize);
            maybe_inject_decoys(s, payload, lp_to, i_tolen);
        } else {
            let bufs = std::slice::from_raw_parts(lp_buffers, dw_buffer_count as usize);
            let total_len: usize = bufs.iter().map(|b| b.len as usize).sum();
            if total_len == drover_core::DISCORD_IP_DISCOVERY_LEN {
                let mut combined = Vec::with_capacity(total_len);
                for b in bufs {
                    if !b.buf.is_null() && b.len > 0 {
                        combined.extend_from_slice(std::slice::from_raw_parts(b.buf, b.len as usize));
                    }
                }
                maybe_inject_decoys(s, &combined, lp_to, i_tolen);
            }
        }
    }

    let Some(hook) = HOOK_WSA_SENDTO.get() else {
        return -1;
    };
    hook.call(
        s,
        lp_buffers,
        dw_buffer_count,
        lp_number_of_bytes_sent,
        dw_flags,
        lp_to,
        i_tolen,
        lp_overlapped,
        lp_completion_routine,
    )
}

unsafe extern "system" fn detour_create_process_w(
    lp_application_name: PCWSTR,
    lp_command_line: PWSTR,
    lp_process_attributes: *const SECURITY_ATTRIBUTES,
    lp_thread_attributes: *const SECURITY_ATTRIBUTES,
    b_inherit_handles: BOOL,
    dw_creation_flags: u32,
    lp_environment: *const c_void,
    lp_current_directory: PCWSTR,
    lp_startup_info: *const STARTUPINFOW,
    lp_process_information: *mut PROCESS_INFORMATION,
) -> BOOL {
    if !lp_application_name.is_null() {
        let mut len = 0usize;
        while *lp_application_name.add(len) != 0 {
            len += 1;
        }
        let app_str = String::from_utf16_lossy(std::slice::from_raw_parts(lp_application_name, len));
        if let Some(file_name) = Path::new(&app_str).file_name().and_then(|s| s.to_str()) {
            if propagate::should_propagate_for_app(file_name) {
                if let Some(dll_path) = DLL_PATH.get() {
                    propagate::copy_to_sibling_discord_dirs(dll_path);
                }
            }
        }
    }

    let Some(hook) = HOOK_CREATE_PROCESS_W.get() else {
        return 0;
    };
    hook.call(
        lp_application_name,
        lp_command_line,
        lp_process_attributes,
        lp_thread_attributes,
        b_inherit_handles,
        dw_creation_flags,
        lp_environment,
        lp_current_directory,
        lp_startup_info,
        lp_process_information,
    )
}

unsafe fn get_or_load_module(name_utf16: &[u16]) -> HMODULE {
    let handle = GetModuleHandleW(name_utf16.as_ptr());
    if !handle.is_null() {
        return handle;
    }
    LoadLibraryW(name_utf16.as_ptr())
}

pub unsafe fn install(dll_path: PathBuf) {
    let _ = CUSTOM_PACKET.set(load_custom_packet(&dll_path));
    let _ = DLL_PATH.set(dll_path);

    let ws2_name: Vec<u16> = "ws2_32.dll\0".encode_utf16().collect();
    let ws2 = get_or_load_module(&ws2_name);
    if !ws2.is_null() {
        if let Some(addr) = GetProcAddress(ws2, b"socket\0".as_ptr()) {
            let target: FnSocket = std::mem::transmute(addr);
            if let Ok(hook) = GenericDetour::new(target, detour_socket) {
                if HOOK_SOCKET.set(hook).is_ok() {
                    if let Some(h) = HOOK_SOCKET.get() {
                        let _ = h.enable();
                    }
                }
            }
        }
        if let Some(addr) = GetProcAddress(ws2, b"WSASocketA\0".as_ptr()) {
            let target: FnWSASocketA = std::mem::transmute(addr);
            if let Ok(hook) = GenericDetour::new(target, detour_wsa_socket_a) {
                if HOOK_WSA_SOCKET_A.set(hook).is_ok() {
                    if let Some(h) = HOOK_WSA_SOCKET_A.get() {
                        let _ = h.enable();
                    }
                }
            }
        }
        if let Some(addr) = GetProcAddress(ws2, b"WSASocketW\0".as_ptr()) {
            let target: FnWSASocketW = std::mem::transmute(addr);
            if let Ok(hook) = GenericDetour::new(target, detour_wsa_socket_w) {
                if HOOK_WSA_SOCKET_W.set(hook).is_ok() {
                    if let Some(h) = HOOK_WSA_SOCKET_W.get() {
                        let _ = h.enable();
                    }
                }
            }
        }
        if let Some(addr) = GetProcAddress(ws2, b"sendto\0".as_ptr()) {
            let target: FnSendTo = std::mem::transmute(addr);
            if let Ok(hook) = GenericDetour::new(target, detour_sendto) {
                if HOOK_SENDTO.set(hook).is_ok() {
                    if let Some(h) = HOOK_SENDTO.get() {
                        let _ = h.enable();
                    }
                }
            }
        }
        if let Some(addr) = GetProcAddress(ws2, b"WSASendTo\0".as_ptr()) {
            let target: FnWSASendTo = std::mem::transmute(addr);
            if let Ok(hook) = GenericDetour::new(target, detour_wsa_sendto) {
                if HOOK_WSA_SENDTO.set(hook).is_ok() {
                    if let Some(h) = HOOK_WSA_SENDTO.get() {
                        let _ = h.enable();
                    }
                }
            }
        }
    }

    let k32_name: Vec<u16> = "kernel32.dll\0".encode_utf16().collect();
    let k32 = get_or_load_module(&k32_name);
    if !k32.is_null() {
        if let Some(addr) = GetProcAddress(k32, b"CreateProcessW\0".as_ptr()) {
            let target: FnCreateProcessW = std::mem::transmute(addr);
            if let Ok(hook) = GenericDetour::new(target, detour_create_process_w) {
                if HOOK_CREATE_PROCESS_W.set(hook).is_ok() {
                    if let Some(h) = HOOK_CREATE_PROCESS_W.get() {
                        let _ = h.enable();
                    }
                }
            }
        }
    }
}

pub unsafe fn uninstall() {
    if let Some(h) = HOOK_CREATE_PROCESS_W.get() {
        let _ = h.disable();
    }
    if let Some(h) = HOOK_WSA_SENDTO.get() {
        let _ = h.disable();
    }
    if let Some(h) = HOOK_SENDTO.get() {
        let _ = h.disable();
    }
    if let Some(h) = HOOK_WSA_SOCKET_W.get() {
        let _ = h.disable();
    }
    if let Some(h) = HOOK_WSA_SOCKET_A.get() {
        let _ = h.disable();
    }
    if let Some(h) = HOOK_SOCKET.get() {
        let _ = h.disable();
    }
}
