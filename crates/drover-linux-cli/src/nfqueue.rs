//! Minimal dependency-free `nfnetlink_queue` client (NETLINK_NETFILTER).
//!
//! Only what the PS5 gateway needs: bind one queue, copy full packets, receive
//! queued packets and send ACCEPT verdicts.

use std::io;

const NFNL_SUBSYS_QUEUE: u16 = 3;
const NFQNL_MSG_PACKET: u16 = 0;
const NFQNL_MSG_VERDICT: u16 = 1;
const NFQNL_MSG_CONFIG: u16 = 2;

const NLM_F_REQUEST: u16 = 0x1;
const NLM_F_ACK: u16 = 0x4;
const NLMSG_ERROR: u16 = 2;

const NFQA_PACKET_HDR: u16 = 1;
const NFQA_VERDICT_HDR: u16 = 2;
const NFQA_PAYLOAD: u16 = 10;

const NFQA_CFG_CMD: u16 = 1;
const NFQA_CFG_PARAMS: u16 = 2;
const NFQA_CFG_MASK: u16 = 4;
const NFQA_CFG_FLAGS: u16 = 5;

const NFQNL_CFG_CMD_BIND: u8 = 1;
const NFQNL_COPY_PACKET: u8 = 2;
const NFQA_CFG_F_FAIL_OPEN: u32 = 1;

pub const NF_ACCEPT: u32 = 1;

const NLMSG_HDR_LEN: usize = 16;
const NFGEN_HDR_LEN: usize = 4;

#[inline]
fn align4(n: usize) -> usize {
    (n + 3) & !3
}

/// Builds one nfnetlink queue message (nlmsghdr + nfgenmsg + attributes).
fn build_msg(msg_type: u16, flags: u16, seq: u32, queue: u16, attrs: &[(u16, &[u8])]) -> Vec<u8> {
    let mut buf = vec![0u8; NLMSG_HDR_LEN + NFGEN_HDR_LEN];
    let full_type = (NFNL_SUBSYS_QUEUE << 8) | msg_type;
    buf[4..6].copy_from_slice(&full_type.to_ne_bytes());
    buf[6..8].copy_from_slice(&flags.to_ne_bytes());
    buf[8..12].copy_from_slice(&seq.to_ne_bytes());
    // nfgenmsg: family = AF_UNSPEC, version = NFNETLINK_V0, res_id (big-endian)
    buf[16] = 0;
    buf[17] = 0;
    buf[18..20].copy_from_slice(&queue.to_be_bytes());

    for (ty, data) in attrs {
        let len = 4 + data.len();
        buf.extend_from_slice(&(len as u16).to_ne_bytes());
        buf.extend_from_slice(&ty.to_ne_bytes());
        buf.extend_from_slice(data);
        buf.resize(align4(buf.len()), 0);
    }
    let total = buf.len() as u32;
    buf[0..4].copy_from_slice(&total.to_ne_bytes());
    buf
}

pub fn build_bind(queue: u16, seq: u32) -> Vec<u8> {
    // struct nfqnl_msg_config_cmd { u8 command; u8 _pad; be16 pf; }
    let cmd = [NFQNL_CFG_CMD_BIND, 0, 0, libc::AF_INET as u8];
    build_msg(NFQNL_MSG_CONFIG, NLM_F_REQUEST | NLM_F_ACK, seq, queue, &[(NFQA_CFG_CMD, &cmd)])
}

pub fn build_params(queue: u16, seq: u32) -> Vec<u8> {
    // struct nfqnl_msg_config_params { be32 copy_range; u8 copy_mode; } (packed, 5 bytes)
    let mut params = [0u8; 5];
    params[0..4].copy_from_slice(&0xffffu32.to_be_bytes());
    params[4] = NFQNL_COPY_PACKET;
    build_msg(NFQNL_MSG_CONFIG, NLM_F_REQUEST | NLM_F_ACK, seq, queue, &[(NFQA_CFG_PARAMS, &params)])
}

pub fn build_fail_open(queue: u16, seq: u32) -> Vec<u8> {
    let v = NFQA_CFG_F_FAIL_OPEN.to_be_bytes();
    build_msg(
        NFQNL_MSG_CONFIG,
        NLM_F_REQUEST | NLM_F_ACK,
        seq,
        queue,
        &[(NFQA_CFG_MASK, &v), (NFQA_CFG_FLAGS, &v)],
    )
}

pub fn build_verdict(queue: u16, packet_id: u32, verdict: u32) -> Vec<u8> {
    let mut hdr = [0u8; 8];
    hdr[0..4].copy_from_slice(&verdict.to_be_bytes());
    hdr[4..8].copy_from_slice(&packet_id.to_be_bytes());
    build_msg(NFQNL_MSG_VERDICT, NLM_F_REQUEST, 0, queue, &[(NFQA_VERDICT_HDR, &hdr)])
}

#[derive(Debug, PartialEq, Eq)]
pub enum Message<'a> {
    Packet { id: u32, payload: &'a [u8] },
    /// Netlink ACK (`errno == 0`) or error (negative errno) for request `seq`.
    Ack { seq: u32, errno: i32 },
    Other,
}

/// Splits a netlink receive buffer into its messages.
pub fn parse_messages(mut buf: &[u8]) -> Vec<Message<'_>> {
    let mut out = Vec::new();
    while buf.len() >= NLMSG_HDR_LEN {
        let len = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
        if len < NLMSG_HDR_LEN || len > buf.len() {
            break;
        }
        let ty = u16::from_ne_bytes([buf[4], buf[5]]);
        let body = &buf[NLMSG_HDR_LEN..len];

        if ty == NLMSG_ERROR && body.len() >= 4 + NLMSG_HDR_LEN {
            let errno = i32::from_ne_bytes([body[0], body[1], body[2], body[3]]);
            let seq = u32::from_ne_bytes([body[12], body[13], body[14], body[15]]);
            out.push(Message::Ack { seq, errno });
        } else if ty == ((NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_PACKET) && body.len() >= NFGEN_HDR_LEN {
            out.push(parse_packet(&body[NFGEN_HDR_LEN..]));
        } else {
            out.push(Message::Other);
        }

        let next = align4(len).min(buf.len());
        buf = &buf[next..];
    }
    out
}

fn parse_packet(mut attrs: &[u8]) -> Message<'_> {
    let mut id = None;
    let mut payload: &[u8] = &[];
    while attrs.len() >= 4 {
        let len = u16::from_ne_bytes([attrs[0], attrs[1]]) as usize;
        let ty = u16::from_ne_bytes([attrs[2], attrs[3]]) & 0x3fff;
        if len < 4 || len > attrs.len() {
            break;
        }
        let data = &attrs[4..len];
        match ty {
            NFQA_PACKET_HDR if data.len() >= 4 => {
                id = Some(u32::from_be_bytes([data[0], data[1], data[2], data[3]]));
            }
            NFQA_PAYLOAD => payload = data,
            _ => {}
        }
        attrs = &attrs[align4(len).min(attrs.len())..];
    }
    match id {
        Some(id) => Message::Packet { id, payload },
        None => Message::Other,
    }
}

/// A bound NFQUEUE netlink socket.
pub struct Queue {
    fd: libc::c_int,
    queue: u16,
}

impl Queue {
    pub fn open(queue: u16) -> io::Result<Self> {
        // SAFETY: plain libc socket calls on a fresh fd we own.
        unsafe {
            let fd = libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC, libc::NETLINK_NETFILTER);
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            let q = Queue { fd, queue };

            let mut addr: libc::sockaddr_nl = std::mem::zeroed();
            addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
            if libc::bind(
                fd,
                &addr as *const _ as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            ) < 0
            {
                return Err(io::Error::last_os_error());
            }

            let rcvbuf: libc::c_int = 4 * 1024 * 1024;
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_RCVBUF,
                &rcvbuf as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
            // Wake up periodically so Ctrl+C / SIGTERM is noticed promptly.
            let tv = libc::timeval { tv_sec: 1, tv_usec: 0 };
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                &tv as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::timeval>() as libc::socklen_t,
            );

            q.request(build_bind(queue, 1), 1)?;
            q.request(build_params(queue, 2), 2)?;
            // Fail-open is a nice-to-have (kernel >= 3.6); ignore if unsupported.
            let _ = q.request(build_fail_open(queue, 3), 3);
            Ok(q)
        }
    }

    fn send(&self, msg: &[u8]) -> io::Result<()> {
        let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        // SAFETY: msg and addr are valid for the duration of the call.
        let rc = unsafe {
            libc::sendto(
                self.fd,
                msg.as_ptr() as *const libc::c_void,
                msg.len(),
                0,
                &addr as *const _ as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    /// Sends a config request and waits for its netlink ACK.
    fn request(&self, msg: Vec<u8>, seq: u32) -> io::Result<()> {
        self.send(&msg)?;
        let mut buf = vec![0u8; 8192];
        for _ in 0..16 {
            let n = self.recv(&mut buf)?;
            for m in parse_messages(&buf[..n]) {
                if let Message::Ack { seq: s, errno } = m {
                    if s == seq {
                        return if errno == 0 {
                            Ok(())
                        } else {
                            Err(io::Error::from_raw_os_error(-errno))
                        };
                    }
                }
            }
        }
        Err(io::Error::new(io::ErrorKind::TimedOut, "no netlink ACK from nfnetlink_queue"))
    }

    /// Receives one datagram. Returns `ErrorKind::WouldBlock`/`Interrupted` on timeout or signal.
    pub fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        // SAFETY: buf is a valid writable slice.
        let n = unsafe { libc::recv(self.fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0) };
        if n < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(n as usize)
        }
    }

    pub fn verdict(&self, packet_id: u32, verdict: u32) -> io::Result<()> {
        self.send(&build_verdict(self.queue, packet_id, verdict))
    }
}

impl Drop for Queue {
    fn drop(&mut self) {
        // SAFETY: fd is owned by this struct.
        unsafe {
            libc::close(self.fd);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verdict_message_layout() {
        let m = build_verdict(4242, 0xdeadbeef, NF_ACCEPT);
        assert_eq!(m.len(), 16 + 4 + 4 + 8);
        assert_eq!(u32::from_ne_bytes(m[0..4].try_into().unwrap()) as usize, m.len());
        assert_eq!(u16::from_ne_bytes([m[4], m[5]]), (3 << 8) | 1);
        assert_eq!(&m[18..20], &4242u16.to_be_bytes());
        assert_eq!(u16::from_ne_bytes([m[22], m[23]]), NFQA_VERDICT_HDR);
        assert_eq!(&m[24..28], &1u32.to_be_bytes());
        assert_eq!(&m[28..32], &0xdeadbeefu32.to_be_bytes());
    }

    #[test]
    fn params_attr_is_padded() {
        let m = build_params(1, 7);
        // 20 header bytes + 4 attr header + 5 data, padded to 32.
        assert_eq!(m.len(), 32);
        assert_eq!(u16::from_ne_bytes([m[20], m[21]]), 9);
        assert_eq!(m[28], NFQNL_COPY_PACKET);
    }

    fn fake_packet_msg(id: u32, payload: &[u8]) -> Vec<u8> {
        let mut hdr = [0u8; 7];
        hdr[0..4].copy_from_slice(&id.to_be_bytes());
        build_msg(NFQNL_MSG_PACKET, 0, 0, 0, &[(NFQA_PACKET_HDR, &hdr), (NFQA_PAYLOAD, payload)])
    }

    #[test]
    fn parses_packets_and_acks() {
        let mut buf = fake_packet_msg(5, b"hello");
        buf.extend(fake_packet_msg(6, &[1, 2, 3, 4, 5, 6, 7, 8]));

        // NLMSG_ERROR ack: errno 0 + echoed nlmsghdr with seq 3
        let mut ack = vec![0u8; 16 + 4 + 16];
        let ack_len = ack.len() as u32;
        ack[0..4].copy_from_slice(&ack_len.to_ne_bytes());
        ack[4..6].copy_from_slice(&NLMSG_ERROR.to_ne_bytes());
        ack[20 + 8..20 + 12].copy_from_slice(&3u32.to_ne_bytes());
        buf.extend(ack);

        let msgs = parse_messages(&buf);
        assert_eq!(
            msgs,
            vec![
                Message::Packet { id: 5, payload: b"hello" },
                Message::Packet { id: 6, payload: &[1, 2, 3, 4, 5, 6, 7, 8] },
                Message::Ack { seq: 3, errno: 0 },
            ]
        );
    }

    #[test]
    fn truncated_buffer_is_ignored() {
        let buf = fake_packet_msg(5, b"hello");
        assert!(parse_messages(&buf[..buf.len() - 9]).is_empty());
    }
}
