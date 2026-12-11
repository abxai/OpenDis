use crate::{ProtectCallback, STATS};
use drover_core::packet::{build_ipv4_udp_packet, UdpPacketView};
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::os::unix::io::AsRawFd;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, Mutex};

const FLOW_IDLE_TIMEOUT: Duration = Duration::from_secs(90);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FlowKey {
    pub src_ip: Ipv4Addr,
    pub src_port: u16,
    pub dst_ip: Ipv4Addr,
    pub dst_port: u16,
}

struct UdpFlow {
    socket: Arc<UdpSocket>,
    last_active: Instant,
    desync_triggered: bool,
}

pub struct UdpNat {
    flows: Arc<Mutex<HashMap<FlowKey, UdpFlow>>>,
    protect: ProtectCallback,
    tun_tx: mpsc::Sender<Vec<u8>>,
    custom_decoy: Option<Arc<Vec<u8>>>,
}

impl UdpNat {
    pub fn new(
        protect: ProtectCallback,
        tun_tx: mpsc::Sender<Vec<u8>>,
        custom_decoy: Option<Vec<u8>>,
    ) -> Self {
        Self {
            flows: Arc::new(Mutex::new(HashMap::new())),
            protect,
            tun_tx,
            custom_decoy: custom_decoy.map(Arc::new),
        }
    }

    pub async fn handle_outgoing(
        &self,
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        udp: UdpPacketView<'_>,
    ) {
        STATS.udp_packets.fetch_add(1, Ordering::Relaxed);

        let key = FlowKey {
            src_ip,
            src_port: udp.src_port,
            dst_ip,
            dst_port: udp.dst_port,
        };
        let payload = udp.payload.to_vec();
        let remote_addr = SocketAddrV4::new(dst_ip, udp.dst_port);

        let (socket, need_desync) = {
            let mut guard = self.flows.lock().await;
            let now = Instant::now();
            guard.retain(|_, flow| now.duration_since(flow.last_active) < FLOW_IDLE_TIMEOUT);

            if let Some(existing) = guard.get_mut(&key) {
                existing.last_active = now;
                let trigger = !existing.desync_triggered
                    && drover_core::is_discord_ip_discovery_candidate(&payload, Some(udp.dst_port));
                if trigger {
                    existing.desync_triggered = true;
                }
                (existing.socket.clone(), trigger)
            } else {
                drop(guard);
                let sock = match self.create_protected_udp_socket() {
                    Ok(s) => Arc::new(s),
                    Err(e) => {
                        log::warn!("Failed to create protected UDP socket for {remote_addr}: {e}");
                        return;
                    }
                };
                let trigger =
                    drover_core::is_discord_ip_discovery_candidate(&payload, Some(udp.dst_port));

                let mut guard = self.flows.lock().await;
                if let Some(existing) = guard.get_mut(&key) {
                    existing.last_active = now;
                    (existing.socket.clone(), false)
                } else {
                    guard.insert(
                        key,
                        UdpFlow {
                            socket: sock.clone(),
                            last_active: now,
                            desync_triggered: trigger,
                        },
                    );
                    STATS.active_udp_flows.store(guard.len() as u64, Ordering::Relaxed);
                    self.spawn_reader(key, sock.clone());
                    (sock, trigger)
                }
            }
        };

        if need_desync {
            STATS.udp_desyncs.fetch_add(1, Ordering::Relaxed);
            let custom = self.custom_decoy.clone();
            let sock = socket.clone();
            tokio::spawn(async move {
                let custom_slice = custom.as_ref().map(|v| v.as_slice());
                for decoy in drover_core::decoy_sequence(custom_slice) {
                    let _ = sock.send_to(decoy, remote_addr).await;
                }
                tokio::time::sleep(drover_core::pre_send_delay()).await;
                let _ = sock.send_to(&payload, remote_addr).await;
            });
        } else {
            let _ = socket.send_to(&payload, remote_addr).await;
        }
    }

    pub async fn gc_idle(&self) {
        let mut guard = self.flows.lock().await;
        let now = Instant::now();
        guard.retain(|_, flow| now.duration_since(flow.last_active) < FLOW_IDLE_TIMEOUT);
        STATS.active_udp_flows.store(guard.len() as u64, Ordering::Relaxed);
    }

    fn create_protected_udp_socket(&self) -> std::io::Result<UdpSocket> {
        let raw_sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
        let raw_fd = raw_sock.as_raw_fd();
        if !self.protect.protect(raw_fd) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "VpnService.protect failed for UDP socket",
            ));
        }
        raw_sock.bind(&SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0).into())?;
        raw_sock.set_nonblocking(true)?;
        let std_sock: std::net::UdpSocket = raw_sock.into();
        UdpSocket::from_std(std_sock)
    }

    fn spawn_reader(&self, key: FlowKey, socket: Arc<UdpSocket>) {
        let flows = self.flows.clone();
        let tun_tx = self.tun_tx.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            loop {
                match tokio::time::timeout(FLOW_IDLE_TIMEOUT, socket.recv_from(&mut buf)).await {
                    Ok(Ok((n, _from))) => {
                        {
                            let mut guard = flows.lock().await;
                            if let Some(flow) = guard.get_mut(&key) {
                                flow.last_active = Instant::now();
                            }
                        }
                        let ip_pkt = build_ipv4_udp_packet(
                            key.dst_ip,
                            key.dst_port,
                            key.src_ip,
                            key.src_port,
                            &buf[..n],
                        );
                        if tun_tx.send(ip_pkt).await.is_err() {
                            break;
                        }
                    }
                    Ok(Err(_)) | Err(_) => break,
                }
            }
            let mut guard = flows.lock().await;
            guard.remove(&key);
            STATS.active_udp_flows.store(guard.len() as u64, Ordering::Relaxed);
        });
    }
}
