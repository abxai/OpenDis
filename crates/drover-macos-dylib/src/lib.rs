//! macOS `DYLD_INSERT_LIBRARIES` hook (`libopendis.dylib`).
//!
//! Same Direct-Mode behaviour as the Linux `LD_PRELOAD` library, adapted to macOS:
//!
//! - Hooks are installed with dyld interposing (`__DATA,__interpose`), not by exporting
//!   same-named symbols: macOS uses two-level namespaces, so symbol overriding does not work.
//!   dyld never applies an image's interpose table to calls made from that image itself, so
//!   inside the hooks `libc::sendto` & co. reach the real implementations directly.
//! - No `SO_DOMAIN` (the socket family comes from `getsockname`), no `MSG_NOSIGNAL`,
//!   no `sendmmsg`.
#![cfg(target_os = "macos")]

use core::ffi::{c_int, c_void};
use libc::{
    msghdr, size_t, sockaddr, sockaddr_in, sockaddr_in6, sockaddr_storage, socklen_t, ssize_t,
    AF_INET, AF_INET6, IPPROTO_UDP, SOCK_DGRAM, SOL_SOCKET, SO_TYPE,
};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::OnceLock;

const MAX_TRACKED_FD: usize = 65536;
const STATE_UNKNOWN: u8 = 0;
const STATE_FRESH_UDP: u8 = 1;
const STATE_DONE: u8 = 2;

#[allow(clippy::declare_interior_mutable_const)]
const ATOMIC_ZERO: AtomicU8 = AtomicU8::new(STATE_UNKNOWN);
static FD_STATE: [AtomicU8; MAX_TRACKED_FD] = [ATOMIC_ZERO; MAX_TRACKED_FD];

static CUSTOM_PACKET: OnceLock<Option<Vec<u8>>> = OnceLock::new();
static DEBUG_ENABLED: OnceLock<bool> = OnceLock::new();

// ---------------------------------------------------------------------------------------------
// dyld interpose table
// ---------------------------------------------------------------------------------------------

extern "C" {
    // libc's `close` links to `close$NOCANCEL` on x86_64; applications call plain `close`.
    #[link_name = "close"]
    fn sys_close(fd: c_int) -> c_int;
}

#[repr(C)]
struct Interpose {
    replacement: *const c_void,
    original: *const c_void,
}

// SAFETY: the table is immutable data read only by dyld.
unsafe impl Sync for Interpose {}

#[used]
#[link_section = "__DATA,__interpose"]
static INTERPOSE_TABLE: [Interpose; 5] = [
    Interpose {
        replacement: opendis_socket as *const c_void,
        original: libc::socket as *const c_void,
    },
    Interpose {
        replacement: opendis_close as *const c_void,
        original: sys_close as *const c_void,
    },
    Interpose {
        replacement: opendis_sendto as *const c_void,
        original: libc::sendto as *const c_void,
    },
    Interpose {
        replacement: opendis_send as *const c_void,
        original: libc::send as *const c_void,
    },
    Interpose {
        replacement: opendis_sendmsg as *const c_void,
        original: libc::sendmsg as *const c_void,
    },
];

/// Runs when the library is loaded; with `OPENDIS_DEBUG=1` it confirms injection worked.
#[used]
#[link_section = "__DATA,__mod_init_func"]
static ON_LOAD: extern "C" fn() = on_load;

extern "C" fn on_load() {
    if debug_enabled() {
        // SAFETY: getpid has no preconditions.
        let pid = unsafe { libc::getpid() };
        debug_log(&format!("[OpenDis] libopendis.dylib loaded into pid {pid}\n"));
    }
}

// ---------------------------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------------------------

struct ErrnoGuard(c_int);

impl ErrnoGuard {
    #[inline]
    unsafe fn save() -> Self {
        Self(*libc::__error())
    }
}

impl Drop for ErrnoGuard {
    #[inline]
    fn drop(&mut self) {
        // SAFETY: __error returns this thread's errno slot.
        unsafe {
            *libc::__error() = self.0;
        }
    }
}

fn debug_enabled() -> bool {
    *DEBUG_ENABLED.get_or_init(|| {
        std::env::var_os("OPENDIS_DEBUG")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false)
    })
}

fn debug_log(msg: &str) {
    if !debug_enabled() {
        return;
    }
    // SAFETY: writing a valid buffer to stderr.
    unsafe {
        let _ = libc::write(2, msg.as_ptr().cast::<c_void>(), msg.len());
    }
}

fn load_custom_packet() -> Option<Vec<u8>> {
    if let Some(path) = std::env::var_os("OPENDIS_PACKET_FILE") {
        if let Ok(bytes) = std::fs::read(path) {
            if !bytes.is_empty() {
                return Some(bytes);
            }
        }
    }
    if let Some(home) = std::env::var_os("HOME") {
        let candidate = PathBuf::from(home)
            .join(".config")
            .join("opendis")
            .join("drover-packet.bin");
        if let Ok(bytes) = std::fs::read(candidate) {
            if !bytes.is_empty() {
                return Some(bytes);
            }
        }
    }
    None
}

fn custom_decoy_override() -> Option<&'static [u8]> {
    CUSTOM_PACKET.get_or_init(load_custom_packet).as_deref()
}

#[inline]
fn is_inet_udp_socket(domain: c_int, sock_type: c_int, protocol: c_int) -> bool {
    (domain == AF_INET || domain == AF_INET6)
        && sock_type == SOCK_DGRAM
        && (protocol == IPPROTO_UDP || protocol == 0)
}

unsafe fn query_fd_is_inet_udp(fd: c_int) -> bool {
    let mut sock_type: c_int = 0;
    let mut len = std::mem::size_of::<c_int>() as socklen_t;
    if libc::getsockopt(
        fd,
        SOL_SOCKET,
        SO_TYPE,
        (&mut sock_type as *mut c_int).cast::<c_void>(),
        &mut len,
    ) != 0
        || sock_type != SOCK_DGRAM
    {
        return false;
    }

    // macOS has no SO_DOMAIN: the family of the local address tells IPv4/IPv6 apart.
    let mut storage: sockaddr_storage = std::mem::zeroed();
    let mut slen = std::mem::size_of::<sockaddr_storage>() as socklen_t;
    if libc::getsockname(fd, (&mut storage as *mut sockaddr_storage).cast(), &mut slen) != 0 {
        return false;
    }
    let family = storage.ss_family as c_int;
    family == AF_INET || family == AF_INET6
}

#[inline]
fn mark_done_if_fresh(fd: c_int) {
    if fd >= 0 && (fd as usize) < MAX_TRACKED_FD {
        let slot = &FD_STATE[fd as usize];
        if slot.load(Ordering::Acquire) == STATE_FRESH_UDP {
            slot.store(STATE_DONE, Ordering::Release);
        }
    }
}

/// Atomically claims the first-send opportunity for a UDP socket fd.
unsafe fn claim_fresh_udp(fd: c_int) -> bool {
    if fd < 0 || (fd as usize) >= MAX_TRACKED_FD {
        return false;
    }
    let slot = &FD_STATE[fd as usize];
    match slot.load(Ordering::Acquire) {
        STATE_DONE => false,
        STATE_FRESH_UDP => slot.swap(STATE_DONE, Ordering::AcqRel) == STATE_FRESH_UDP,
        // Unknown fd (created before injection or via another API): inspect once.
        _ => {
            slot.compare_exchange(STATE_UNKNOWN, STATE_DONE, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
                && query_fd_is_inet_udp(fd)
        }
    }
}

unsafe fn port_from_sockaddr(addr: *const sockaddr, addrlen: socklen_t) -> Option<u16> {
    if addr.is_null() || (addrlen as usize) < 2 {
        return None;
    }
    let family = (*addr).sa_family as c_int;
    if family == AF_INET && (addrlen as usize) >= std::mem::size_of::<sockaddr_in>() {
        let sin = &*(addr.cast::<sockaddr_in>());
        return Some(u16::from_be(sin.sin_port));
    }
    if family == AF_INET6 && (addrlen as usize) >= std::mem::size_of::<sockaddr_in6>() {
        let sin6 = &*(addr.cast::<sockaddr_in6>());
        return Some(u16::from_be(sin6.sin6_port));
    }
    None
}

unsafe fn extract_dst_port(addr: *const sockaddr, addrlen: socklen_t, fd: c_int) -> Option<u16> {
    if let Some(p) = port_from_sockaddr(addr, addrlen) {
        return Some(p);
    }
    let mut storage: sockaddr_storage = std::mem::zeroed();
    let mut slen = std::mem::size_of::<sockaddr_storage>() as socklen_t;
    if libc::getpeername(fd, (&mut storage as *mut sockaddr_storage).cast(), &mut slen) == 0 {
        return port_from_sockaddr((&storage as *const sockaddr_storage).cast(), slen);
    }
    None
}

unsafe fn maybe_inject_decoys(fd: c_int, payload: &[u8], addr: *const sockaddr, addrlen: socklen_t) {
    let _errno = ErrnoGuard::save();
    if !claim_fresh_udp(fd) {
        return;
    }
    let dst_port = extract_dst_port(addr, addrlen, fd);
    if !drover_core::is_discord_ip_discovery_candidate(payload, dst_port) {
        return;
    }

    debug_log("[OpenDis] injecting UDP decoys before 74-byte IP Discovery packet\n");

    for decoy in drover_core::decoy_sequence(custom_decoy_override()) {
        if addr.is_null() {
            let _ = libc::send(fd, decoy.as_ptr().cast::<c_void>(), decoy.len(), 0);
        } else {
            let _ = libc::sendto(fd, decoy.as_ptr().cast::<c_void>(), decoy.len(), 0, addr, addrlen);
        }
    }

    std::thread::sleep(drover_core::pre_send_delay());
}

unsafe fn collect_iov_prefix(msg: &msghdr, out: &mut [u8; 75]) -> usize {
    if msg.msg_iov.is_null() || msg.msg_iovlen <= 0 {
        return 0;
    }
    let iovs = std::slice::from_raw_parts(msg.msg_iov, msg.msg_iovlen as usize);
    let mut total = 0usize;
    for iov in iovs {
        if iov.iov_base.is_null() || iov.iov_len == 0 {
            continue;
        }
        let copy_len = iov.iov_len.min(out.len() - total);
        std::ptr::copy_nonoverlapping(iov.iov_base.cast::<u8>(), out.as_mut_ptr().add(total), copy_len);
        total += copy_len;
        if total >= out.len() {
            break;
        }
    }
    total
}

// ---------------------------------------------------------------------------------------------
// hooks
// ---------------------------------------------------------------------------------------------

unsafe extern "C" fn opendis_socket(domain: c_int, ty: c_int, protocol: c_int) -> c_int {
    let fd = libc::socket(domain, ty, protocol);
    if fd >= 0 && (fd as usize) < MAX_TRACKED_FD {
        let state = if is_inet_udp_socket(domain, ty, protocol) {
            STATE_FRESH_UDP
        } else {
            STATE_DONE
        };
        FD_STATE[fd as usize].store(state, Ordering::Release);
    }
    fd
}

unsafe extern "C" fn opendis_close(fd: c_int) -> c_int {
    if fd >= 0 && (fd as usize) < MAX_TRACKED_FD {
        FD_STATE[fd as usize].store(STATE_UNKNOWN, Ordering::Release);
    }
    sys_close(fd)
}

unsafe extern "C" fn opendis_sendto(
    fd: c_int,
    buf: *const c_void,
    len: size_t,
    flags: c_int,
    addr: *const sockaddr,
    addrlen: socklen_t,
) -> ssize_t {
    if !buf.is_null() && len == drover_core::DISCORD_IP_DISCOVERY_LEN {
        let payload = std::slice::from_raw_parts(buf.cast::<u8>(), len);
        maybe_inject_decoys(fd, payload, addr, addrlen);
    } else {
        mark_done_if_fresh(fd);
    }
    libc::sendto(fd, buf, len, flags, addr, addrlen)
}

unsafe extern "C" fn opendis_send(fd: c_int, buf: *const c_void, len: size_t, flags: c_int) -> ssize_t {
    if !buf.is_null() && len == drover_core::DISCORD_IP_DISCOVERY_LEN {
        let payload = std::slice::from_raw_parts(buf.cast::<u8>(), len);
        maybe_inject_decoys(fd, payload, std::ptr::null(), 0);
    } else {
        mark_done_if_fresh(fd);
    }
    libc::send(fd, buf, len, flags)
}

unsafe extern "C" fn opendis_sendmsg(fd: c_int, msg: *const msghdr, flags: c_int) -> ssize_t {
    if !msg.is_null() {
        let m = &*msg;
        let mut prefix = [0u8; 75];
        let total = collect_iov_prefix(m, &mut prefix);
        if total == drover_core::DISCORD_IP_DISCOVERY_LEN {
            maybe_inject_decoys(fd, &prefix[..total], m.msg_name.cast::<sockaddr>(), m.msg_namelen);
        } else {
            mark_done_if_fresh(fd);
        }
    }
    libc::sendmsg(fd, msg, flags)
}
