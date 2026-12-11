#![cfg(target_os = "linux")]

use core::ffi::{c_char, c_int, c_uint, c_void};
use libc::{
    __errno_location, dlsym, getpeername, getsockopt, mmsghdr, msghdr, size_t, sockaddr,
    sockaddr_in, sockaddr_in6, sockaddr_storage, socklen_t, ssize_t, AF_INET, AF_INET6,
    IPPROTO_UDP, MSG_NOSIGNAL, RTLD_NEXT, SOCK_DGRAM, SOL_SOCKET, SO_DOMAIN, SO_TYPE,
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

type FnSocket = unsafe extern "C" fn(c_int, c_int, c_int) -> c_int;
type FnClose = unsafe extern "C" fn(c_int) -> c_int;
type FnSend = unsafe extern "C" fn(c_int, *const c_void, size_t, c_int) -> ssize_t;
type FnSendTo = unsafe extern "C" fn(
    c_int,
    *const c_void,
    size_t,
    c_int,
    *const sockaddr,
    socklen_t,
) -> ssize_t;
type FnSendMsg = unsafe extern "C" fn(c_int, *const msghdr, c_int) -> ssize_t;
type FnSendMMsg = unsafe extern "C" fn(c_int, *mut mmsghdr, c_uint, c_int) -> c_int;

static REAL_SOCKET: OnceLock<Option<FnSocket>> = OnceLock::new();
static REAL_CLOSE: OnceLock<Option<FnClose>> = OnceLock::new();
static REAL_SEND: OnceLock<Option<FnSend>> = OnceLock::new();
static REAL_SENDTO: OnceLock<Option<FnSendTo>> = OnceLock::new();
static REAL_SENDMSG: OnceLock<Option<FnSendMsg>> = OnceLock::new();
static REAL_SENDMMSG: OnceLock<Option<FnSendMMsg>> = OnceLock::new();
static CUSTOM_PACKET: OnceLock<Option<Vec<u8>>> = OnceLock::new();
static DEBUG_ENABLED: OnceLock<bool> = OnceLock::new();

struct ErrnoGuard(c_int);

impl ErrnoGuard {
    #[inline]
    unsafe fn save() -> Self {
        Self(*__errno_location())
    }
}

impl Drop for ErrnoGuard {
    #[inline]
    fn drop(&mut self) {
        unsafe {
            *__errno_location() = self.0;
        }
    }
}

unsafe fn resolve_sym(name: &'static [u8]) -> Option<*mut c_void> {
    let ptr = dlsym(RTLD_NEXT, name.as_ptr().cast::<c_char>());
    if ptr.is_null() {
        None
    } else {
        Some(ptr)
    }
}

#[inline]
unsafe fn real_socket() -> Option<FnSocket> {
    *REAL_SOCKET.get_or_init(|| resolve_sym(b"socket\0").map(|p| std::mem::transmute(p)))
}

#[inline]
unsafe fn real_close() -> Option<FnClose> {
    *REAL_CLOSE.get_or_init(|| resolve_sym(b"close\0").map(|p| std::mem::transmute(p)))
}

#[inline]
unsafe fn real_send() -> Option<FnSend> {
    *REAL_SEND.get_or_init(|| resolve_sym(b"send\0").map(|p| std::mem::transmute(p)))
}

#[inline]
unsafe fn real_sendto() -> Option<FnSendTo> {
    *REAL_SENDTO.get_or_init(|| resolve_sym(b"sendto\0").map(|p| std::mem::transmute(p)))
}

#[inline]
unsafe fn real_sendmsg() -> Option<FnSendMsg> {
    *REAL_SENDMSG.get_or_init(|| resolve_sym(b"sendmsg\0").map(|p| std::mem::transmute(p)))
}

#[inline]
unsafe fn real_sendmmsg() -> Option<FnSendMMsg> {
    *REAL_SENDMMSG.get_or_init(|| resolve_sym(b"sendmmsg\0").map(|p| std::mem::transmute(p)))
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
    CUSTOM_PACKET
        .get_or_init(load_custom_packet)
        .as_deref()
}

#[inline]
fn is_inet_udp_socket(domain: c_int, sock_type: c_int, protocol: c_int) -> bool {
    let base_type = sock_type & 0xf;
    (domain == AF_INET || domain == AF_INET6)
        && base_type == SOCK_DGRAM
        && (protocol == IPPROTO_UDP || protocol == 0)
}

unsafe fn query_fd_is_inet_udp(fd: c_int) -> bool {
    let mut sock_type: c_int = 0;
    let mut len = std::mem::size_of::<c_int>() as socklen_t;
    if getsockopt(
        fd,
        SOL_SOCKET,
        SO_TYPE,
        (&mut sock_type as *mut c_int).cast::<c_void>(),
        &mut len,
    ) != 0
    {
        return false;
    }
    if (sock_type & 0xf) != SOCK_DGRAM {
        return false;
    }

    let mut domain: c_int = 0;
    let mut dlen = std::mem::size_of::<c_int>() as socklen_t;
    if getsockopt(
        fd,
        SOL_SOCKET,
        SO_DOMAIN,
        (&mut domain as *mut c_int).cast::<c_void>(),
        &mut dlen,
    ) != 0
    {
        return false;
    }
    domain == AF_INET || domain == AF_INET6
}

/// Atomically claims the first-send opportunity for a UDP socket fd.
unsafe fn claim_fresh_udp(fd: c_int) -> bool {
    if fd < 0 {
        return false;
    }
    let idx = fd as usize;
    if idx < MAX_TRACKED_FD {
        let cur = FD_STATE[idx].load(Ordering::Acquire);
        if cur == STATE_DONE {
            return false;
        }
        if cur == STATE_FRESH_UDP {
            return FD_STATE[idx].swap(STATE_DONE, Ordering::AcqRel) == STATE_FRESH_UDP;
        }
        // Unknown fd (e.g. inherited or created before preload): inspect once and mark done.
        if FD_STATE[idx]
            .compare_exchange(STATE_UNKNOWN, STATE_DONE, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            return query_fd_is_inet_udp(fd);
        }
        return false;
    }
    false
}

unsafe fn port_from_sockaddr(addr: *const sockaddr, addrlen: socklen_t) -> Option<u16> {
    if addr.is_null() || (addrlen as usize) < std::mem::size_of::<u16>() {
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
    if getpeername(fd, (&mut storage as *mut sockaddr_storage).cast(), &mut slen) == 0 {
        return port_from_sockaddr((&storage as *const sockaddr_storage).cast(), slen);
    }
    None
}

unsafe fn maybe_inject_decoys(
    fd: c_int,
    payload: &[u8],
    addr: *const sockaddr,
    addrlen: socklen_t,
) {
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
            if let Some(orig_send) = real_send() {
                let _ = orig_send(fd, decoy.as_ptr().cast::<c_void>(), decoy.len(), MSG_NOSIGNAL);
            }
        } else if let Some(orig_sendto) = real_sendto() {
            let _ = orig_sendto(
                fd,
                decoy.as_ptr().cast::<c_void>(),
                decoy.len(),
                MSG_NOSIGNAL,
                addr,
                addrlen,
            );
        }
    }

    std::thread::sleep(drover_core::pre_send_delay());
}

unsafe fn collect_iov_prefix(msg: &msghdr, out: &mut [u8; 75]) -> usize {
    if msg.msg_iov.is_null() || msg.msg_iovlen == 0 {
        return 0;
    }
    let iovs = std::slice::from_raw_parts(msg.msg_iov, msg.msg_iovlen as usize);
    let mut total = 0usize;
    for iov in iovs {
        if iov.iov_base.is_null() || iov.iov_len == 0 {
            continue;
        }
        let avail = out.len() - total;
        let copy_len = iov.iov_len.min(avail);
        if copy_len > 0 {
            std::ptr::copy_nonoverlapping(
                iov.iov_base.cast::<u8>(),
                out.as_mut_ptr().add(total),
                copy_len,
            );
            total += copy_len;
        }
        if total >= out.len() {
            break;
        }
    }
    total
}

#[no_mangle]
pub unsafe extern "C" fn socket(domain: c_int, ty: c_int, protocol: c_int) -> c_int {
    let Some(orig) = real_socket() else {
        *__errno_location() = libc::ENOSYS;
        return -1;
    };
    let fd = orig(domain, ty, protocol);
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

#[no_mangle]
pub unsafe extern "C" fn close(fd: c_int) -> c_int {
    if fd >= 0 && (fd as usize) < MAX_TRACKED_FD {
        FD_STATE[fd as usize].store(STATE_UNKNOWN, Ordering::Release);
    }
    let Some(orig) = real_close() else {
        *__errno_location() = libc::ENOSYS;
        return -1;
    };
    orig(fd)
}

#[no_mangle]
pub unsafe extern "C" fn sendto(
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
    } else if fd >= 0 && (fd as usize) < MAX_TRACKED_FD {
        if FD_STATE[fd as usize].load(Ordering::Acquire) == STATE_FRESH_UDP {
            FD_STATE[fd as usize].store(STATE_DONE, Ordering::Release);
        }
    }
    let Some(orig) = real_sendto() else {
        *__errno_location() = libc::ENOSYS;
        return -1;
    };
    orig(fd, buf, len, flags, addr, addrlen)
}

#[no_mangle]
pub unsafe extern "C" fn send(
    fd: c_int,
    buf: *const c_void,
    len: size_t,
    flags: c_int,
) -> ssize_t {
    if !buf.is_null() && len == drover_core::DISCORD_IP_DISCOVERY_LEN {
        let payload = std::slice::from_raw_parts(buf.cast::<u8>(), len);
        maybe_inject_decoys(fd, payload, std::ptr::null(), 0);
    } else if fd >= 0 && (fd as usize) < MAX_TRACKED_FD {
        if FD_STATE[fd as usize].load(Ordering::Acquire) == STATE_FRESH_UDP {
            FD_STATE[fd as usize].store(STATE_DONE, Ordering::Release);
        }
    }
    let Some(orig) = real_send() else {
        *__errno_location() = libc::ENOSYS;
        return -1;
    };
    orig(fd, buf, len, flags)
}

#[no_mangle]
pub unsafe extern "C" fn sendmsg(fd: c_int, msg: *const msghdr, flags: c_int) -> ssize_t {
    if !msg.is_null() {
        let m = &*msg;
        let mut prefix = [0u8; 75];
        let total = collect_iov_prefix(m, &mut prefix);
        if total == drover_core::DISCORD_IP_DISCOVERY_LEN {
            maybe_inject_decoys(
                fd,
                &prefix[..total],
                m.msg_name.cast::<sockaddr>(),
                m.msg_namelen,
            );
        } else if fd >= 0 && (fd as usize) < MAX_TRACKED_FD {
            if FD_STATE[fd as usize].load(Ordering::Acquire) == STATE_FRESH_UDP {
                FD_STATE[fd as usize].store(STATE_DONE, Ordering::Release);
            }
        }
    }
    let Some(orig) = real_sendmsg() else {
        *__errno_location() = libc::ENOSYS;
        return -1;
    };
    orig(fd, msg, flags)
}

#[no_mangle]
pub unsafe extern "C" fn sendmmsg(
    fd: c_int,
    msgvec: *mut mmsghdr,
    vlen: c_uint,
    flags: c_int,
) -> c_int {
    if !msgvec.is_null() && vlen > 0 {
        let msgs = std::slice::from_raw_parts(msgvec, vlen as usize);
        let mut handled = false;
        for entry in msgs {
            let m = &entry.msg_hdr;
            let mut prefix = [0u8; 75];
            let total = collect_iov_prefix(m, &mut prefix);
            if total == drover_core::DISCORD_IP_DISCOVERY_LEN {
                maybe_inject_decoys(
                    fd,
                    &prefix[..total],
                    m.msg_name.cast::<sockaddr>(),
                    m.msg_namelen,
                );
                handled = true;
                break;
            }
        }
        if !handled && fd >= 0 && (fd as usize) < MAX_TRACKED_FD {
            if FD_STATE[fd as usize].load(Ordering::Acquire) == STATE_FRESH_UDP {
                FD_STATE[fd as usize].store(STATE_DONE, Ordering::Release);
            }
        }
    }
    let Some(orig) = real_sendmmsg() else {
        *__errno_location() = libc::ENOSYS;
        return -1;
    };
    orig(fd, msgvec, vlen, flags)
}
