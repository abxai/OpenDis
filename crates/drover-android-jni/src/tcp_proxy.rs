use crate::tcp_smol::{
    create_tun_gateway_interface, is_local_eof, should_close_on_remote_eof, InMemoryIpDevice,
};
use crate::{ProtectCallback, STATS};
use drover_core::packet::{Ipv4PacketView, TcpHeaderPeek};
use smoltcp::iface::{Interface, SocketHandle, SocketSet};
use smoltcp::socket::tcp::{Socket as TcpSocket, SocketBuffer as TcpSocketBuffer, State as TcpState};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{IpAddress, IpListenEndpoint, Ipv4Address};
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::{HashMap, VecDeque};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::os::unix::io::AsRawFd;
use std::sync::atomic::Ordering;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;

const TCP_BUF_SIZE: usize = 65536;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct TcpFlowKey {
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
}

pub(crate) enum RemoteEvent {
    Data(TcpFlowKey, Vec<u8>),
    Closed(TcpFlowKey),
    Aborted(TcpFlowKey),
}

struct TcpFlowState {
    handle: SocketHandle,
    to_remote_tx: Option<mpsc::Sender<Vec<u8>>>,
    pending_from_remote: VecDeque<u8>,
    remote_closed: bool,
    local_closed_sent: bool,
}

pub struct TcpProxy {
    device: InMemoryIpDevice,
    iface: Interface,
    sockets: SocketSet<'static>,
    flows: HashMap<TcpFlowKey, TcpFlowState>,
    protect: ProtectCallback,
    tun_tx: mpsc::Sender<Vec<u8>>,
    remote_tx: mpsc::Sender<RemoteEvent>,
    remote_rx: mpsc::Receiver<RemoteEvent>,
}

impl TcpProxy {
    pub fn new(protect: ProtectCallback, tun_tx: mpsc::Sender<Vec<u8>>) -> Self {
        let mut device = InMemoryIpDevice::new();
        let iface = create_tun_gateway_interface(&mut device);
        let (remote_tx, remote_rx) = mpsc::channel(512);
        Self {
            device,
            iface,
            sockets: SocketSet::new(vec![]),
            flows: HashMap::new(),
            protect,
            tun_tx,
            remote_tx,
            remote_rx,
        }
    }

    pub fn push_incoming_packet(&mut self, raw_ip: Vec<u8>) {
        let Some(ip) = Ipv4PacketView::parse(&raw_ip) else {
            return;
        };
        let Some(tcp) = TcpHeaderPeek::parse(ip.payload) else {
            return;
        };
        let key = TcpFlowKey {
            src_ip: ip.src_ip,
            src_port: tcp.src_port,
            dst_ip: ip.dst_ip,
            dst_port: tcp.dst_port,
        };

        if tcp.is_syn_only() && !self.flows.contains_key(&key) {
            let mut sock = TcpSocket::new(
                TcpSocketBuffer::new(vec![0u8; TCP_BUF_SIZE]),
                TcpSocketBuffer::new(vec![0u8; TCP_BUF_SIZE]),
            );
            let listen_ep = IpListenEndpoint {
                addr: Some(IpAddress::Ipv4(Ipv4Address::from_bytes(&key.dst_ip.octets()))),
                port: key.dst_port,
            };
            if sock.listen(listen_ep).is_err() {
                return;
            }
            let handle = self.sockets.add(sock);
            let (to_remote_tx, to_remote_rx) = mpsc::channel::<Vec<u8>>(128);

            self.flows.insert(
                key,
                TcpFlowState {
                    handle,
                    to_remote_tx: Some(to_remote_tx),
                    pending_from_remote: VecDeque::new(),
                    remote_closed: false,
                    local_closed_sent: false,
                },
            );
            STATS.tcp_connections.fetch_add(1, Ordering::Relaxed);
            self.spawn_remote_relay(key, to_remote_rx);
        }

        self.device.rx_queue.push_back(raw_ip);
        // Poll immediately so a newly added listening socket binds this SYN before any second SYN arrives.
        let _ = self
            .iface
            .poll(SmolInstant::now(), &mut self.device, &mut self.sockets);
    }

    pub async fn step(&mut self) {
        while let Ok(evt) = self.remote_rx.try_recv() {
            self.apply_remote_event(evt);
        }

        let mut to_remove = Vec::new();
        let mut rx_buf = [0u8; 16384];

        for (&key, flow) in &mut self.flows {
            let sock = self.sockets.get_mut::<TcpSocket>(flow.handle);

            // 1. Local TUN -> Remote socket (preserve backpressure: only recv when channel has capacity).
            while sock.can_recv() {
                let Some(tx) = &flow.to_remote_tx else {
                    break;
                };
                if tx.is_closed() {
                    flow.to_remote_tx = None;
                    break;
                }
                if tx.capacity() == 0 {
                    break;
                }
                match sock.recv_slice(&mut rx_buf) {
                    Ok(n) if n > 0 => {
                        if tx.try_send(rx_buf[..n].to_vec()).is_err() {
                            if tx.is_closed() {
                                flow.to_remote_tx = None;
                            }
                            break;
                        }
                    }
                    _ => break,
                }
            }

            if is_local_eof(sock.state(), sock.can_recv()) && !flow.local_closed_sent {
                flow.local_closed_sent = true;
                flow.to_remote_tx = None;
            }

            // 2. Remote socket -> Local TUN (drain full VecDeque across wraparound).
            while !flow.pending_from_remote.is_empty() && sock.can_send() {
                let (first, _) = flow.pending_from_remote.as_slices();
                if first.is_empty() {
                    break;
                }
                match sock.send_slice(first) {
                    Ok(sent) if sent > 0 => {
                        flow.pending_from_remote.drain(..sent);
                    }
                    _ => break,
                }
            }

            if should_close_on_remote_eof(
                sock.state(),
                flow.remote_closed,
                flow.pending_from_remote.is_empty(),
            ) {
                sock.close();
            }

            if sock.state() == TcpState::Closed {
                to_remove.push(key);
            }
        }

        for key in to_remove {
            if let Some(flow) = self.flows.remove(&key) {
                self.sockets.remove(flow.handle);
            }
        }

        let _ = self
            .iface
            .poll(SmolInstant::now(), &mut self.device, &mut self.sockets);

        while let Some(pkt) = self.device.tx_queue.pop_front() {
            if self.tun_tx.send(pkt).await.is_err() {
                break;
            }
        }
    }

    pub fn next_poll_delay(&mut self) -> std::time::Duration {
        if let Some(d) = self.iface.poll_delay(SmolInstant::now(), &self.sockets) {
            let ms = d.total_millis().clamp(1, 50);
            std::time::Duration::from_millis(ms)
        } else {
            std::time::Duration::from_millis(25)
        }
    }

    pub fn remote_rx_mut(&mut self) -> &mut mpsc::Receiver<RemoteEvent> {
        &mut self.remote_rx
    }

    pub async fn handle_remote_event(&mut self, evt: RemoteEvent) {
        self.apply_remote_event(evt);
    }

    fn apply_remote_event(&mut self, evt: RemoteEvent) {
        match evt {
            RemoteEvent::Data(key, data) => {
                if let Some(flow) = self.flows.get_mut(&key) {
                    flow.pending_from_remote.extend(data);
                }
            }
            RemoteEvent::Closed(key) => {
                if let Some(flow) = self.flows.get_mut(&key) {
                    flow.remote_closed = true;
                }
            }
            RemoteEvent::Aborted(key) => {
                if let Some(flow) = self.flows.get_mut(&key) {
                    let sock = self.sockets.get_mut::<TcpSocket>(flow.handle);
                    sock.abort();
                    flow.remote_closed = true;
                    flow.to_remote_tx = None;
                }
            }
        }
    }

    fn spawn_remote_relay(&self, key: TcpFlowKey, mut to_remote_rx: mpsc::Receiver<Vec<u8>>) {
        let protect = self.protect.clone();
        let remote_tx = self.remote_tx.clone();
        tokio::spawn(async move {
            let sock = match Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)) {
                Ok(s) => s,
                Err(e) => {
                    log::warn!("TCP Socket::new failed for {}:{} -> {e}", key.dst_ip, key.dst_port);
                    let _ = remote_tx.send(RemoteEvent::Aborted(key)).await;
                    return;
                }
            };
            if !protect.protect(sock.as_raw_fd()) {
                log::warn!("VpnService.protect failed for TCP {}:{}", key.dst_ip, key.dst_port);
                let _ = remote_tx.send(RemoteEvent::Aborted(key)).await;
                return;
            }
            let _ = sock.set_nodelay(true);
            let _ = sock.set_nonblocking(true);

            let dst = SocketAddrV4::new(key.dst_ip, key.dst_port);
            match sock.connect(&dst.into()) {
                Ok(()) => {}
                Err(e) if e.raw_os_error() == Some(libc::EINPROGRESS) => {}
                Err(e) => {
                    log::warn!("TCP connect failed for {dst}: {e}");
                    let _ = remote_tx.send(RemoteEvent::Aborted(key)).await;
                    return;
                }
            }

            let std_stream: std::net::TcpStream = sock.into();
            let stream = match TcpStream::from_std(std_stream) {
                Ok(s) => s,
                Err(e) => {
                    log::warn!("TcpStream::from_std failed for {dst}: {e}");
                    let _ = remote_tx.send(RemoteEvent::Aborted(key)).await;
                    return;
                }
            };
            if let Err(e) = stream.writable().await {
                log::warn!("TCP writable wait failed for {dst}: {e}");
                let _ = remote_tx.send(RemoteEvent::Aborted(key)).await;
                return;
            }
            if let Ok(Some(e)) = stream.take_error() {
                log::warn!("TCP connect SO_ERROR for {dst}: {e}");
                let _ = remote_tx.send(RemoteEvent::Aborted(key)).await;
                return;
            }

            let (mut reader, mut writer) = stream.into_split();
            let writer_task = tokio::spawn(async move {
                while let Some(chunk) = to_remote_rx.recv().await {
                    if writer.write_all(&chunk).await.is_err() {
                        break;
                    }
                }
                let _ = writer.shutdown().await;
            });

            let mut buf = vec![0u8; 16384];
            loop {
                match reader.read(&mut buf).await {
                    Ok(0) => {
                        let _ = remote_tx.send(RemoteEvent::Closed(key)).await;
                        break;
                    }
                    Err(e) => {
                        log::warn!("TCP read error from {dst}: {e}");
                        let _ = remote_tx.send(RemoteEvent::Closed(key)).await;
                        break;
                    }
                    Ok(n) => {
                        if remote_tx
                            .send(RemoteEvent::Data(key, buf[..n].to_vec()))
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                }
            }
            writer_task.abort();
        });
    }
}
