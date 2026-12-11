use crate::tcp_proxy::TcpProxy;
use crate::udp_nat::UdpNat;
use crate::ProtectCallback;
use drover_core::packet::{Ipv4PacketView, UdpPacketView, PROTO_TCP, PROTO_UDP};
use std::os::unix::io::RawFd;
use std::thread::{self, JoinHandle};
use tokio::sync::mpsc;

pub struct EngineHandle {
    stop_write_fd: RawFd,
    runtime_thread: Option<JoinHandle<()>>,
}

impl EngineHandle {
    pub fn start(
        tun_fd: RawFd,
        protect: ProtectCallback,
        custom_decoy: Option<Vec<u8>>,
    ) -> std::io::Result<Self> {
        let mut pipe_fds = [-1 as RawFd; 2];
        if unsafe { libc::pipe(pipe_fds.as_mut_ptr()) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        let stop_read_fd = pipe_fds[0];
        let stop_write_fd = pipe_fds[1];

        let runtime_thread = thread::Builder::new()
            .name("drover-engine".to_string())
            .spawn(move || {
                run_engine(tun_fd, stop_read_fd, protect, custom_decoy);
            })?;

        Ok(Self {
            stop_write_fd,
            runtime_thread: Some(runtime_thread),
        })
    }

    pub fn stop(mut self) {
        unsafe {
            let b: u8 = 1;
            let _ = libc::write(self.stop_write_fd, (&b as *const u8).cast(), 1);
            libc::close(self.stop_write_fd);
        }
        if let Some(handle) = self.runtime_thread.take() {
            let _ = handle.join();
        }
    }
}

fn run_engine(
    tun_fd: RawFd,
    stop_read_fd: RawFd,
    protect: ProtectCallback,
    custom_decoy: Option<Vec<u8>>,
) {
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            log::error!("Failed to build Tokio runtime: {e}");
            unsafe {
                libc::close(stop_read_fd);
                libc::close(tun_fd);
            }
            return;
        }
    };

    let (tun_in_tx, mut tun_in_rx) = mpsc::channel::<Vec<u8>>(512);
    let (tun_out_tx, mut tun_out_rx) = mpsc::channel::<Vec<u8>>(512);

    let reader_handle = thread::Builder::new()
        .name("drover-tun-rx".to_string())
        .spawn(move || {
            let mut buf = vec![0u8; 4096];
            let mut pfds = [
                libc::pollfd {
                    fd: tun_fd,
                    events: libc::POLLIN,
                    revents: 0,
                },
                libc::pollfd {
                    fd: stop_read_fd,
                    events: libc::POLLIN,
                    revents: 0,
                },
            ];
            loop {
                pfds[0].revents = 0;
                pfds[1].revents = 0;
                let rc = unsafe { libc::poll(pfds.as_mut_ptr(), 2, -1) };
                if rc < 0 {
                    let err = std::io::Error::last_os_error();
                    if err.kind() == std::io::ErrorKind::Interrupted {
                        continue;
                    }
                    break;
                }
                if (pfds[1].revents & (libc::POLLIN | libc::POLLHUP)) != 0 {
                    break;
                }
                if (pfds[0].revents & libc::POLLIN) != 0 {
                    let n = unsafe { libc::read(tun_fd, buf.as_mut_ptr().cast(), buf.len()) };
                    if n > 0 {
                        if tun_in_tx.blocking_send(buf[..n as usize].to_vec()).is_err() {
                            break;
                        }
                    } else if n < 0 {
                        let err = std::io::Error::last_os_error();
                        if err.kind() == std::io::ErrorKind::Interrupted
                            || err.kind() == std::io::ErrorKind::WouldBlock
                        {
                            continue;
                        }
                        break;
                    } else {
                        break;
                    }
                }
            }
        })
        .ok();

    let writer_handle = thread::Builder::new()
        .name("drover-tun-tx".to_string())
        .spawn(move || {
            while let Some(pkt) = tun_out_rx.blocking_recv() {
                let rc = unsafe { libc::write(tun_fd, pkt.as_ptr().cast(), pkt.len()) };
                if rc < 0 {
                    let err = std::io::Error::last_os_error();
                    if err.kind() == std::io::ErrorKind::Interrupted {
                        continue;
                    }
                    break;
                }
            }
        })
        .ok();

    rt.block_on(async move {
        let udp_nat = UdpNat::new(protect.clone(), tun_out_tx.clone(), custom_decoy);
        let mut tcp_proxy = TcpProxy::new(protect, tun_out_tx);
        let mut gc_interval = tokio::time::interval(std::time::Duration::from_secs(15));

        loop {
            let tcp_delay = tcp_proxy.next_poll_delay();
            tokio::select! {
                maybe_pkt = tun_in_rx.recv() => {
                    let Some(raw) = maybe_pkt else {
                        break;
                    };
                    if let Some(ip) = Ipv4PacketView::parse(&raw) {
                        match ip.protocol {
                            PROTO_UDP => {
                                if let Some(udp) = UdpPacketView::parse(ip.payload) {
                                    udp_nat.handle_outgoing(ip.src_ip, ip.dst_ip, udp).await;
                                }
                            }
                            PROTO_TCP => {
                                tcp_proxy.push_incoming_packet(raw);
                                tcp_proxy.step().await;
                            }
                            _ => {}
                        }
                    }
                }
                maybe_evt = tcp_proxy.remote_rx_mut().recv() => {
                    if let Some(evt) = maybe_evt {
                        tcp_proxy.handle_remote_event(evt).await;
                        tcp_proxy.step().await;
                    }
                }
                _ = tokio::time::sleep(tcp_delay) => {
                    tcp_proxy.step().await;
                }
                _ = gc_interval.tick() => {
                    udp_nat.gc_idle().await;
                }
            }
        }
    });

    drop(rt);
    if let Some(h) = reader_handle {
        let _ = h.join();
    }
    if let Some(h) = writer_handle {
        let _ = h.join();
    }
    unsafe {
        libc::close(stop_read_fd);
        libc::close(tun_fd);
    }
}
