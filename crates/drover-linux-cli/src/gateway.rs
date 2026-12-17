//! `opendis ps5` — Direct-Mode for consoles (PS5, Xbox, …) connected to this PC's Wi-Fi hotspot.
//!
//! The console's traffic is routed (and NATed) by this PC, so the PC can apply the same
//! decoy burst the desktop hooks apply, without anything running on the console:
//!
//! 1. An nftables rule in `postrouting` (after source NAT) sends forwarded UDP packets from the
//!    hotspot whose payload is a Discord IP Discovery request to an NFQUEUE.
//! 2. This process holds that packet, sends the decoy burst with the exact same post-NAT
//!    5-tuple through a raw socket (marked so it skips conntrack / NAT), waits 50 ms and
//!    then lets the real packet go. All other traffic never leaves the kernel.

use crate::nfqueue::{self, Message, Queue};
use drover_core::packet::{build_ipv4_udp_packet, Ipv4PacketView, UdpPacketView, PROTO_UDP};
use std::collections::HashMap;
use std::io::{self, Write};
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

pub const NFT_TABLE: &str = "opendis";
pub const DEFAULT_QUEUE: u16 = 4242;
/// SO_MARK put on injected decoys ("ODIS") so the `notrack` rule can recognise them.
pub const DECOY_MARK: u32 = 0x4f44_4953;
/// Re-burst a flow only after it has been idle this long (Discord retransmits discovery).
const FLOW_TTL: Duration = Duration::from_secs(120);

static STOP: AtomicBool = AtomicBool::new(false);

pub struct Options {
    pub iface: Option<String>,
    pub queue: u16,
    pub packet_file: Option<PathBuf>,
    pub verbose: bool,
}

/// nftables ruleset installed while `opendis ps5` runs.
pub fn nft_ruleset(iface: &str, queue: u16) -> String {
    // UDP length 82 = 8-byte header + 74-byte payload. `@th,64,32` is the first 4 payload
    // bytes: Type 0x0001 (request), Length 0x0046 (70) — Discord's IP Discovery signature.
    format!(
        "table ip {NFT_TABLE}\n\
         delete table ip {NFT_TABLE}\n\
         table ip {NFT_TABLE} {{\n\
         \tchain ps5_discovery {{\n\
         \t\ttype filter hook postrouting priority 300; policy accept;\n\
         \t\tiifname \"{iface}\" oifname != \"{iface}\" udp length 82 @th,64,32 0x00010046 queue num {queue} bypass\n\
         \t}}\n\
         \tchain decoy_notrack {{\n\
         \t\ttype filter hook output priority raw; policy accept;\n\
         \t\tmeta mark {DECOY_MARK:#x} notrack\n\
         \t}}\n\
         }}\n"
    )
}

fn nft_apply(script: &str) -> Result<(), String> {
    let mut child = Command::new("nft")
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .spawn()
        .map_err(|e| format!("could not run 'nft' ({e}). Install it with: sudo pacman -S nftables"))?;
    child
        .stdin
        .take()
        .ok_or("nft stdin unavailable")?
        .write_all(script.as_bytes())
        .map_err(|e| format!("writing to nft failed: {e}"))?;
    let status = child.wait().map_err(|e| format!("nft failed: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err("nft rejected the OpenDis ruleset (see error above)".into())
    }
}

pub fn remove_rules() -> Result<(), String> {
    nft_apply(&format!("table ip {NFT_TABLE}\ndelete table ip {NFT_TABLE}\n"))
}

pub fn rules_installed() -> Option<bool> {
    // Listing nftables needs root; without it the answer would always look like "absent".
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } != 0 {
        return None;
    }
    let out = Command::new("nft")
        .args(["list", "table", "ip", NFT_TABLE])
        .stderr(Stdio::null())
        .output()
        .ok()?;
    Some(out.status.success())
}

/// Parses `iw dev` output and returns the interfaces running in AP (hotspot) mode.
pub fn parse_ap_interfaces(iw_dev: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current: Option<&str> = None;
    for line in iw_dev.lines() {
        let line = line.trim();
        if let Some(name) = line.strip_prefix("Interface ") {
            current = Some(name.trim());
        } else if line == "type AP" {
            if let Some(name) = current {
                out.push(name.to_string());
            }
        }
    }
    out
}

pub fn detect_hotspot() -> Vec<String> {
    Command::new("iw")
        .arg("dev")
        .output()
        .map(|o| parse_ap_interfaces(&String::from_utf8_lossy(&o.stdout)))
        .unwrap_or_default()
}

fn hotspot_help() -> String {
    "No Wi-Fi hotspot found. Start one first, e.g.:\n\
     \n\
     \x20 nmcli device wifi hotspot ifname wlan0 ssid OpenDis password 'choose-a-password'\n\
     \n\
     (or use the Hotspot toggle in your desktop's Wi-Fi settings), connect the PS5 to it,\n\
     then run 'sudo opendis ps5' again. Use --iface <name> if auto-detection fails."
        .into()
}

fn iface_ipv4(iface: &str) -> Option<String> {
    let out = Command::new("ip")
        .args(["-4", "-br", "addr", "show", "dev", iface])
        .output()
        .ok()?;
    String::from_utf8_lossy(&out.stdout)
        .split_whitespace()
        .nth(2)
        .map(str::to_string)
}

extern "C" fn on_signal(_: libc::c_int) {
    STOP.store(true, Ordering::SeqCst);
}

fn install_signal_handlers() {
    // SAFETY: the handler only stores to an atomic. No SA_RESTART, so recv() returns EINTR.
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = on_signal as extern "C" fn(libc::c_int) as libc::sighandler_t;
        libc::sigemptyset(&mut sa.sa_mask);
        for sig in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
            libc::sigaction(sig, &sa, std::ptr::null_mut());
        }
    }
}

/// Raw IPv4 socket (IP_HDRINCL) whose packets carry [`DECOY_MARK`].
struct RawSender {
    fd: libc::c_int,
}

impl RawSender {
    fn open() -> io::Result<Self> {
        // SAFETY: plain libc socket calls on a fresh fd we own.
        unsafe {
            let fd = libc::socket(libc::AF_INET, libc::SOCK_RAW | libc::SOCK_CLOEXEC, libc::IPPROTO_RAW);
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            let s = RawSender { fd };
            let mark = DECOY_MARK;
            if libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_MARK,
                &mark as *const _ as *const libc::c_void,
                std::mem::size_of::<u32>() as libc::socklen_t,
            ) < 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(s)
        }
    }

    fn send(&self, pkt: &[u8], dst: Ipv4Addr) -> io::Result<()> {
        let mut addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        addr.sin_family = libc::AF_INET as libc::sa_family_t;
        addr.sin_addr.s_addr = u32::from_ne_bytes(dst.octets());
        // SAFETY: pkt and addr are valid for the duration of the call.
        let rc = unsafe {
            libc::sendto(
                self.fd,
                pkt.as_ptr() as *const libc::c_void,
                pkt.len(),
                0,
                &addr as *const _ as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            )
        };
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }
}

impl Drop for RawSender {
    fn drop(&mut self) {
        // SAFETY: fd is owned by this struct.
        unsafe {
            libc::close(self.fd);
        }
    }
}

type FlowKey = (Ipv4Addr, u16, Ipv4Addr, u16);

/// Returns the flow 5-tuple when `ip_pkt` is a Discord IP Discovery request.
pub fn discovery_flow(ip_pkt: &[u8]) -> Option<FlowKey> {
    let ip = Ipv4PacketView::parse(ip_pkt)?;
    if ip.protocol != PROTO_UDP {
        return None;
    }
    let udp = UdpPacketView::parse(ip.payload)?;
    if !drover_core::is_strict_discord_ip_discovery(udp.payload) || udp.dst_port == 53 {
        return None;
    }
    Some((ip.src_ip, udp.src_port, ip.dst_ip, udp.dst_port))
}

fn load_custom_packet(explicit: Option<PathBuf>) -> Result<Option<Vec<u8>>, String> {
    let path = explicit.or_else(|| std::env::var_os("OPENDIS_PACKET_FILE").map(PathBuf::from));
    match path {
        None => Ok(None),
        Some(p) => std::fs::read(&p)
            .map(Some)
            .map_err(|e| format!("cannot read decoy packet {}: {e}", p.display())),
    }
}

fn ts() -> String {
    // SAFETY: time/localtime_r only write into the local `tm` we pass.
    unsafe {
        let now = libc::time(std::ptr::null_mut());
        let mut tm: libc::tm = std::mem::zeroed();
        libc::localtime_r(&now, &mut tm);
        format!("{:02}:{:02}:{:02}", tm.tm_hour, tm.tm_min, tm.tm_sec)
    }
}

pub fn cmd_ps5(opts: Options) -> i32 {
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } != 0 {
        eprintln!("'opendis ps5' changes firewall rules and needs root. Run:\n\n  sudo opendis ps5");
        return 1;
    }

    let iface = match opts.iface {
        Some(i) => i,
        None => {
            let aps = detect_hotspot();
            match aps.as_slice() {
                [] => {
                    eprintln!("{}", hotspot_help());
                    return 1;
                }
                [one] => one.clone(),
                many => {
                    eprintln!(
                        "Several hotspot interfaces found ({}). Pick one with --iface <name>.",
                        many.join(", ")
                    );
                    return 1;
                }
            }
        }
    };

    let custom = match load_custom_packet(opts.packet_file) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{e}");
            return 1;
        }
    };

    if std::fs::read_to_string("/proc/sys/net/ipv4/ip_forward")
        .map(|s| s.trim() != "1")
        .unwrap_or(false)
    {
        eprintln!(
            "Warning: IPv4 forwarding is off, so the hotspot has no internet. NetworkManager's\n\
             'shared' hotspot normally turns it on; or run: sudo sysctl net.ipv4.ip_forward=1"
        );
    }

    let raw = match RawSender::open() {
        Ok(r) => r,
        Err(e) => {
            eprintln!("Failed to open raw socket: {e}");
            return 1;
        }
    };

    if let Err(e) = nft_apply(&nft_ruleset(&iface, opts.queue)) {
        eprintln!("{e}");
        return 1;
    }

    let queue = match Queue::open(opts.queue) {
        Ok(q) => q,
        Err(e) => {
            let _ = remove_rules();
            eprintln!("Failed to bind NFQUEUE {}: {e}", opts.queue);
            if e.raw_os_error() == Some(libc::EBUSY) {
                eprintln!("Another program already uses that queue. Try --queue <number>.");
            }
            return 1;
        }
    };

    install_signal_handlers();

    println!("OpenDis PS5 gateway running");
    println!("  Hotspot : {iface} ({})", iface_ipv4(&iface).unwrap_or_else(|| "no IPv4".into()));
    println!("  Decoy   : {} bytes + 2 x 1 byte, 50 ms pause", custom.as_ref().map_or(drover_core::DEFAULT_QUIC_DECOY.len(), Vec::len));
    println!("Connect the PS5 to the hotspot and join a Discord voice call. Ctrl+C to stop.");

    let code = run_loop(&queue, &raw, custom.as_deref(), opts.verbose);

    drop(queue);
    match remove_rules() {
        Ok(()) => println!("Stopped. Firewall rules removed."),
        Err(e) => eprintln!("{e}\nRemove them manually with: sudo opendis ps5 stop"),
    }
    code
}

fn run_loop(queue: &Queue, raw: &RawSender, custom: Option<&[u8]>, verbose: bool) -> i32 {
    let mut buf = vec![0u8; 256 * 1024];
    let mut flows: HashMap<FlowKey, Instant> = HashMap::new();
    let mut bursts: u64 = 0;

    while !STOP.load(Ordering::SeqCst) {
        let n = match queue.recv(&mut buf) {
            Ok(n) => n,
            Err(e) => match e.kind() {
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted => continue,
                _ if e.raw_os_error() == Some(libc::ENOBUFS) => {
                    eprintln!("[{}] warning: queue overrun, some packets passed without a decoy", ts());
                    continue;
                }
                _ => {
                    eprintln!("NFQUEUE receive failed: {e}");
                    return 1;
                }
            },
        };

        for msg in nfqueue::parse_messages(&buf[..n]) {
            let Message::Packet { id, payload } = msg else {
                continue;
            };

            if let Some(flow @ (src, sport, dst, dport)) = discovery_flow(payload) {
                let now = Instant::now();
                flows.retain(|_, t| now.duration_since(*t) < FLOW_TTL);
                let fresh = !flows.contains_key(&flow);
                flows.insert(flow, now);

                if fresh {
                    let mut ok = true;
                    for decoy in drover_core::decoy_sequence(custom) {
                        let pkt = build_ipv4_udp_packet(src, sport, dst, dport, decoy);
                        if let Err(e) = raw.send(&pkt, dst) {
                            eprintln!("[{}] decoy send to {dst}:{dport} failed: {e}", ts());
                            ok = false;
                            break;
                        }
                    }
                    if ok {
                        std::thread::sleep(drover_core::pre_send_delay());
                        bursts += 1;
                        println!(
                            "[{}] Discord voice: decoy burst sent {src}:{sport} -> {dst}:{dport} (total {bursts})",
                            ts()
                        );
                    }
                } else if verbose {
                    println!("[{}] discovery retransmit {src}:{sport} -> {dst}:{dport} (no new burst)", ts());
                }
            }

            if let Err(e) = queue.verdict(id, nfqueue::NF_ACCEPT) {
                eprintln!("[{}] verdict failed: {e}", ts());
            }
        }
    }
    0
}

pub fn cmd_ps5_stop() -> i32 {
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } != 0 {
        eprintln!("Needs root. Run: sudo opendis ps5 stop");
        return 1;
    }
    match remove_rules() {
        Ok(()) => {
            println!("OpenDis PS5 firewall rules removed.");
            0
        }
        Err(e) => {
            eprintln!("{e}");
            1
        }
    }
}

pub fn print_status() {
    let aps = detect_hotspot();
    println!(
        "PS5 hotspot     : {}",
        if aps.is_empty() {
            "no Wi-Fi hotspot running".to_string()
        } else {
            aps.iter()
                .map(|a| format!("{a} ({})", iface_ipv4(a).unwrap_or_else(|| "no IPv4".into())))
                .collect::<Vec<_>>()
                .join(", ")
        }
    );
    println!(
        "PS5 gateway     : {}",
        match rules_installed() {
            Some(true) => "active",
            Some(false) => "not running (start with: sudo opendis ps5)",
            None => "unknown (run 'sudo opendis status' to check)",
        }
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_ap_interface_in_iw_output() {
        let iw = "phy#0\n\tUnnamed/non-netdev interface\n\t\ttype P2P-device\n\
                  \tInterface wlan0\n\t\tifindex 3\n\t\tssid myhotspot\n\t\ttype AP\n\
                  phy#1\n\tInterface wlan1\n\t\ttype managed\n";
        assert_eq!(parse_ap_interfaces(iw), vec!["wlan0".to_string()]);
        assert!(parse_ap_interfaces("phy#0\n\tInterface wlan0\n\t\ttype managed\n").is_empty());
    }

    #[test]
    fn detects_discovery_flow() {
        let mut disc = [0u8; 74];
        disc[0..4].copy_from_slice(&[0x00, 0x01, 0x00, 0x46]);
        let src = Ipv4Addr::new(192, 168, 1, 136);
        let dst = Ipv4Addr::new(66, 22, 196, 10);
        let pkt = build_ipv4_udp_packet(src, 40000, dst, 50005, &disc);
        assert_eq!(discovery_flow(&pkt), Some((src, 40000, dst, 50005)));

        let other = build_ipv4_udp_packet(src, 40000, dst, 50005, &[0u8; 74]);
        assert_eq!(discovery_flow(&other), None);
        let dns = build_ipv4_udp_packet(src, 40000, dst, 53, &disc);
        assert_eq!(discovery_flow(&dns), None);
    }

    #[test]
    fn ruleset_mentions_iface_queue_and_mark() {
        let r = nft_ruleset("wlan0", 4242);
        assert!(r.contains("iifname \"wlan0\" oifname != \"wlan0\""));
        assert!(r.contains("queue num 4242 bypass"));
        assert!(r.contains("meta mark 0x4f444953 notrack"));
        assert!(r.starts_with("table ip opendis\ndelete table ip opendis\n"));
    }
}
