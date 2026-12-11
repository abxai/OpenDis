#![cfg(any(unix, test))]

use smoltcp::iface::{Config, Interface};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::State as TcpState;
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, Ipv4Address};
use std::collections::VecDeque;

pub struct InMemoryIpDevice {
    pub rx_queue: VecDeque<Vec<u8>>,
    pub tx_queue: VecDeque<Vec<u8>>,
}

impl InMemoryIpDevice {
    pub fn new() -> Self {
        Self {
            rx_queue: VecDeque::new(),
            tx_queue: VecDeque::new(),
        }
    }
}

pub struct MemRxToken(Vec<u8>);
impl RxToken for MemRxToken {
    fn consume<R, F>(mut self, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        f(&mut self.0)
    }
}

pub struct MemTxToken<'a>(&'a mut VecDeque<Vec<u8>>);
impl<'a> TxToken for MemTxToken<'a> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let result = f(&mut buf);
        self.0.push_back(buf);
        result
    }
}

impl Device for InMemoryIpDevice {
    type RxToken<'a> = MemRxToken where Self: 'a;
    type TxToken<'a> = MemTxToken<'a> where Self: 'a;

    fn receive(&mut self, _timestamp: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let pkt = self.rx_queue.pop_front()?;
        Some((MemRxToken(pkt), MemTxToken(&mut self.tx_queue)))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(MemTxToken(&mut self.tx_queue))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = 1500;
        caps
    }
}

/// Builds the userspace IPv4 `any_ip` interface for the Android TUN gateway.
/// Uses `10.120.0.2/30` so it never collides with Android's TUN address (`10.120.0.1`).
pub fn create_tun_gateway_interface(device: &mut InMemoryIpDevice) -> Interface {
    let config = Config::new(HardwareAddress::Ip);
    let mut iface = Interface::new(config, device, SmolInstant::now());
    iface.set_any_ip(true);
    iface.update_ip_addrs(|addrs| {
        let _ = addrs.push(IpCidr::new(IpAddress::v4(10, 120, 0, 2), 30));
    });
    let _ = iface
        .routes_mut()
        .add_default_ipv4_route(Ipv4Address::new(10, 120, 0, 2));
    iface
}

/// Returns `true` only after the peer has actually sent a FIN and all buffered RX bytes
/// have been drained. Crucially returns `false` during `Listen` and `SynReceived`.
#[inline]
pub fn is_local_eof(state: TcpState, can_recv: bool) -> bool {
    matches!(
        state,
        TcpState::CloseWait
            | TcpState::LastAck
            | TcpState::Closing
            | TcpState::TimeWait
            | TcpState::Closed
    ) && !can_recv
}

/// Returns `true` when the remote side has closed and the local `smoltcp` socket
/// should send FIN (only valid in `Established` or `CloseWait`).
#[inline]
pub fn should_close_on_remote_eof(
    state: TcpState,
    remote_closed: bool,
    pending_empty: bool,
) -> bool {
    remote_closed
        && pending_empty
        && matches!(state, TcpState::Established | TcpState::CloseWait)
}

#[cfg(test)]
mod tests {
    use super::*;
    use smoltcp::iface::SocketSet;
    use smoltcp::socket::tcp::{Socket as TcpSocket, SocketBuffer as TcpSocketBuffer};
    use smoltcp::wire::IpListenEndpoint;

    #[test]
    fn transparent_tcp_handshake_data_and_eof() {
        // 1. Gateway side (mirrors Android DroverVpnService TUN proxy)
        let mut gw_dev = InMemoryIpDevice::new();
        let mut gw_iface = create_tun_gateway_interface(&mut gw_dev);
        let mut gw_sockets = SocketSet::new(vec![]);

        let dst_ip = Ipv4Address::new(162, 159, 130, 232);
        let dst_port = 443u16;
        let mut gw_sock = TcpSocket::new(
            TcpSocketBuffer::new(vec![0u8; 65536]),
            TcpSocketBuffer::new(vec![0u8; 65536]),
        );
        gw_sock
            .listen(IpListenEndpoint {
                addr: Some(IpAddress::Ipv4(dst_ip)),
                port: dst_port,
            })
            .unwrap();
        let gw_handle = gw_sockets.add(gw_sock);

        // 2. Virtual Android client side (10.120.0.1/30 -> gateway 10.120.0.2)
        let mut cli_dev = InMemoryIpDevice::new();
        let mut cli_iface = Interface::new(
            Config::new(HardwareAddress::Ip),
            &mut cli_dev,
            SmolInstant::now(),
        );
        cli_iface.update_ip_addrs(|addrs| {
            addrs
                .push(IpCidr::new(IpAddress::v4(10, 120, 0, 1), 30))
                .unwrap();
        });
        cli_iface
            .routes_mut()
            .add_default_ipv4_route(Ipv4Address::new(10, 120, 0, 2))
            .unwrap();
        let mut cli_sockets = SocketSet::new(vec![]);
        let mut cli_sock = TcpSocket::new(
            TcpSocketBuffer::new(vec![0u8; 65536]),
            TcpSocketBuffer::new(vec![0u8; 65536]),
        );
        cli_sock
            .connect(cli_iface.context(), (IpAddress::Ipv4(dst_ip), dst_port), 45000)
            .unwrap();
        let cli_handle = cli_sockets.add(cli_sock);

        // Client emits SYN -> feed to gateway
        let now = SmolInstant::now();
        cli_iface.poll(now, &mut cli_dev, &mut cli_sockets);
        assert_eq!(cli_dev.tx_queue.len(), 1);
        gw_dev.rx_queue.push_back(cli_dev.tx_queue.pop_front().unwrap());
        gw_iface.poll(now, &mut gw_dev, &mut gw_sockets);

        // Regression check: during SynReceived, is_local_eof MUST be false!
        {
            let s = gw_sockets.get::<TcpSocket>(gw_handle);
            assert_eq!(s.state(), TcpState::SynReceived);
            assert!(!is_local_eof(s.state(), s.can_recv()));
            assert!(!should_close_on_remote_eof(s.state(), false, true));
        }

        // Pump handshake + client data -> gateway
        cli_dev.rx_queue.extend(gw_dev.tx_queue.drain(..));
        cli_iface.poll(now, &mut cli_dev, &mut cli_sockets);
        {
            let cs = cli_sockets.get_mut::<TcpSocket>(cli_handle);
            assert_eq!(cs.state(), TcpState::Established);
            cs.send_slice(b"hello discord").unwrap();
        }
        cli_iface.poll(now, &mut cli_dev, &mut cli_sockets);
        gw_dev.rx_queue.extend(cli_dev.tx_queue.drain(..));
        gw_iface.poll(now, &mut gw_dev, &mut gw_sockets);

        // Gateway should now be Established and receive "hello discord"
        let mut rx_buf = [0u8; 64];
        {
            let gs = gw_sockets.get_mut::<TcpSocket>(gw_handle);
            assert_eq!(gs.state(), TcpState::Established);
            assert!(!is_local_eof(gs.state(), gs.can_recv()));
            let n = gs.recv_slice(&mut rx_buf).unwrap();
            assert_eq!(&rx_buf[..n], b"hello discord");
            gs.send_slice(b"hello back").unwrap();
        }
        gw_iface.poll(now, &mut gw_dev, &mut gw_sockets);
        cli_dev.rx_queue.extend(gw_dev.tx_queue.drain(..));
        cli_iface.poll(now, &mut cli_dev, &mut cli_sockets);

        {
            let cs = cli_sockets.get_mut::<TcpSocket>(cli_handle);
            let n = cs.recv_slice(&mut rx_buf).unwrap();
            assert_eq!(&rx_buf[..n], b"hello back");
            cs.close();
        }
        cli_iface.poll(now, &mut cli_dev, &mut cli_sockets);
        gw_dev.rx_queue.extend(cli_dev.tx_queue.drain(..));
        gw_iface.poll(now, &mut gw_dev, &mut gw_sockets);

        let gs = gw_sockets.get::<TcpSocket>(gw_handle);
        assert_eq!(gs.state(), TcpState::CloseWait);
        assert!(is_local_eof(gs.state(), gs.can_recv()));
    }
}
