#![cfg(windows)]

use std::net::UdpSocket;
use std::path::PathBuf;
use std::time::{Duration, Instant};
use windows_sys::Win32::Networking::WinSock::{
    WSAStartup, WSASendTo, WSASocketW, closesocket, AF_INET, INVALID_SOCKET, IPPROTO_UDP,
    SOCKADDR, SOCKADDR_IN, SOCK_DGRAM, WSABUF, WSADATA,
};
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};

fn find_version_dll() -> PathBuf {
    let exe = std::env::current_exe().expect("current_exe");
    let deps_dir = exe.parent().expect("deps dir");
    let profile_dir = deps_dir.parent().expect("profile dir");
    let candidate = profile_dir.join("version.dll");
    if candidate.is_file() {
        return candidate;
    }
    let workspace_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();
    for profile in ["release", "debug"] {
        let p = workspace_root.join("target").join(profile).join("version.dll");
        if p.is_file() {
            return p;
        }
    }
    panic!("version.dll not found next to {}", exe.display());
}

#[test]
fn version_proxy_and_udp_decoy_injection_work_end_to_end() {
    let dll_path = find_version_dll();
    let mut wide_dll: Vec<u16> = dll_path.to_string_lossy().encode_utf16().collect();
    wide_dll.push(0);

    let hmod = unsafe { LoadLibraryW(wide_dll.as_ptr()) };
    assert!(!hmod.is_null(), "LoadLibraryW failed for {}", dll_path.display());

    // 1. Verify version.dll export forwarding works against System32\kernel32.dll
    let proc = unsafe { GetProcAddress(hmod, b"GetFileVersionInfoSizeW\0".as_ptr()) }
        .expect("GetFileVersionInfoSizeW export missing");
    let get_ver_size: unsafe extern "system" fn(*const u16, *mut u32) -> u32 =
        unsafe { std::mem::transmute(proc) };
    let mut k32: Vec<u16> = "C:\\Windows\\System32\\kernel32.dll\0".encode_utf16().collect();
    let mut handle: u32 = 0;
    let ver_size = unsafe { get_ver_size(k32.as_mut_ptr(), &mut handle) };
    assert!(ver_size > 0, "forwarded GetFileVersionInfoSizeW returned 0");

    // 2. Verify WSASocketW + WSASendTo intercepts a 74-byte IP Discovery packet
    let mut wsa_data: WSADATA = unsafe { std::mem::zeroed() };
    let wsa_rc = unsafe { WSAStartup(0x0202, &mut wsa_data) };
    assert_eq!(wsa_rc, 0);

    let receiver = UdpSocket::bind("127.0.0.1:0").expect("bind loopback receiver");
    receiver
        .set_read_timeout(Some(Duration::from_secs(2)))
        .expect("set_read_timeout");
    let dst_addr = match receiver.local_addr().unwrap() {
        std::net::SocketAddr::V4(v4) => v4,
        _ => unreachable!(),
    };

    let rx_handle = std::thread::spawn(move || {
        let mut buf = [0u8; 2048];
        let mut packets: Vec<(Vec<u8>, Instant)> = Vec::with_capacity(4);
        for idx in 0..4 {
            match receiver.recv_from(&mut buf) {
                Ok((n, _)) => packets.push((buf[..n].to_vec(), Instant::now())),
                Err(e) => {
                    panic!(
                        "failed receiving packet #{idx} (received {} so far, lengths={:?}): {e}",
                        packets.len(),
                        packets.iter().map(|(p, _)| p.len()).collect::<Vec<_>>()
                    );
                }
            }
        }
        packets
    });

    let sock = unsafe {
        WSASocketW(
            AF_INET as i32,
            SOCK_DGRAM as i32,
            IPPROTO_UDP,
            std::ptr::null(),
            0,
            0,
        )
    };
    assert_ne!(sock, INVALID_SOCKET);

    let mut real_payload = [0u8; 74];
    real_payload[0..4].copy_from_slice(&[0x00, 0x01, 0x00, 0x46]);
    real_payload[4..8].copy_from_slice(&0x12345678u32.to_be_bytes());

    let mut wsa_buf = WSABUF {
        len: real_payload.len() as u32,
        buf: real_payload.as_mut_ptr(),
    };
    let mut sin: SOCKADDR_IN = unsafe { std::mem::zeroed() };
    sin.sin_family = AF_INET;
    sin.sin_port = dst_addr.port().to_be();
    sin.sin_addr.S_un.S_addr = u32::from_ne_bytes(dst_addr.ip().octets());

    let mut bytes_sent: u32 = 0;
    let rc = unsafe {
        WSASendTo(
            sock,
            &mut wsa_buf,
            1,
            &mut bytes_sent,
            0,
            (&sin as *const SOCKADDR_IN).cast::<SOCKADDR>(),
            std::mem::size_of::<SOCKADDR_IN>() as i32,
            std::ptr::null_mut(),
            None,
        )
    };
    assert_eq!(rc, 0, "WSASendTo failed");
    assert_eq!(bytes_sent, 74);

    unsafe {
        closesocket(sock);
    }

    let packets = rx_handle.join().expect("receiver thread panicked");

    assert_eq!(packets[0].0, drover_core::DEFAULT_QUIC_DECOY);
    assert_eq!(packets[1].0, vec![0x00]);
    assert_eq!(packets[2].0, vec![0x01]);
    assert_eq!(packets[3].0, real_payload.to_vec());

    let gap = packets[3].1.duration_since(packets[2].1);
    assert!(
        gap >= Duration::from_millis(40),
        "expected >= 40ms gap before real packet, got {:?}",
        gap
    );
}
