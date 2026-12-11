use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};
use windows_sys::Win32::Networking::WinSock::{
    getsockopt, IPPROTO_UDP, INVALID_SOCKET, SOCKET, SOCK_DGRAM, SOL_SOCKET, SO_TYPE,
};

const GC_TTL: Duration = Duration::from_secs(30);

struct SocketEntry {
    is_udp: bool,
    has_sent: bool,
    created_at: Instant,
}

static SOCKETS: OnceLock<Mutex<HashMap<SOCKET, SocketEntry>>> = OnceLock::new();

fn map() -> &'static Mutex<HashMap<SOCKET, SocketEntry>> {
    SOCKETS.get_or_init(|| Mutex::new(HashMap::new()))
}

pub fn add_socket(sock: SOCKET, sock_type: i32, protocol: i32) {
    if sock == INVALID_SOCKET {
        return;
    }
    let is_udp = sock_type == SOCK_DGRAM as i32 && (protocol == IPPROTO_UDP || protocol == 0);
    let now = Instant::now();

    if let Ok(mut guard) = map().lock() {
        guard.retain(|_, entry| now.duration_since(entry.created_at) < GC_TTL || !entry.has_sent);
        guard.insert(
            sock,
            SocketEntry {
                is_udp,
                has_sent: false,
                created_at: now,
            },
        );
    }
}

/// Returns `Some(is_udp)` only on the first send observed for `sock`, and `None` afterward.
pub fn mark_first_send(sock: SOCKET) -> Option<bool> {
    if sock == INVALID_SOCKET {
        return None;
    }
    let now = Instant::now();
    let mut guard = map().lock().ok()?;

    if let Some(entry) = guard.get_mut(&sock) {
        if entry.has_sent {
            return None;
        }
        entry.has_sent = true;
        return Some(entry.is_udp);
    }

    // Fallback for sockets created before our hooks attached or via an unhooked path.
    drop(guard);
    let is_udp = query_is_udp(sock);
    if let Ok(mut guard) = map().lock() {
        if let Some(entry) = guard.get_mut(&sock) {
            if entry.has_sent {
                return None;
            }
            entry.has_sent = true;
            return Some(entry.is_udp);
        }
        guard.insert(
            sock,
            SocketEntry {
                is_udp,
                has_sent: true,
                created_at: now,
            },
        );
    }
    Some(is_udp)
}

fn query_is_udp(sock: SOCKET) -> bool {
    let mut sock_type: i32 = 0;
    let mut opt_len: i32 = std::mem::size_of::<i32>() as i32;
    let rc = unsafe {
        getsockopt(
            sock,
            SOL_SOCKET,
            SO_TYPE,
            (&mut sock_type as *mut i32).cast::<u8>(),
            &mut opt_len,
        )
    };
    rc == 0 && sock_type == SOCK_DGRAM as i32
}
