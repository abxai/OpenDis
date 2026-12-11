use std::net::Ipv4Addr;

pub const PROTO_TCP: u8 = 6;
pub const PROTO_UDP: u8 = 17;

/// Zero-copy view over a parsed IPv4 packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv4PacketView<'a> {
    pub src_ip: Ipv4Addr,
    pub dst_ip: Ipv4Addr,
    pub protocol: u8,
    pub header_len: usize,
    pub total_len: usize,
    pub payload: &'a [u8],
}

impl<'a> Ipv4PacketView<'a> {
    pub fn parse(buf: &'a [u8]) -> Option<Self> {
        if buf.len() < 20 {
            return None;
        }
        let version = buf[0] >> 4;
        if version != 4 {
            return None;
        }
        let ihl = ((buf[0] & 0x0f) as usize) * 4;
        if ihl < 20 || ihl > buf.len() {
            return None;
        }
        let total_len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
        if total_len < ihl || total_len > buf.len() {
            return None;
        }
        let protocol = buf[9];
        let src_ip = Ipv4Addr::new(buf[12], buf[13], buf[14], buf[15]);
        let dst_ip = Ipv4Addr::new(buf[16], buf[17], buf[18], buf[19]);
        let payload = &buf[ihl..total_len];

        Some(Self {
            src_ip,
            dst_ip,
            protocol,
            header_len: ihl,
            total_len,
            payload,
        })
    }
}

/// Zero-copy view over a parsed UDP datagram.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdpPacketView<'a> {
    pub src_port: u16,
    pub dst_port: u16,
    pub length: u16,
    pub payload: &'a [u8],
}

impl<'a> UdpPacketView<'a> {
    pub fn parse(buf: &'a [u8]) -> Option<Self> {
        if buf.len() < 8 {
            return None;
        }
        let src_port = u16::from_be_bytes([buf[0], buf[1]]);
        let dst_port = u16::from_be_bytes([buf[2], buf[3]]);
        let length = u16::from_be_bytes([buf[4], buf[5]]);
        let len_usize = length as usize;
        if len_usize < 8 || len_usize > buf.len() {
            return None;
        }
        Some(Self {
            src_port,
            dst_port,
            length,
            payload: &buf[8..len_usize],
        })
    }
}

/// Minimal parsed TCP header fields used for SYN flow detection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpHeaderPeek {
    pub src_port: u16,
    pub dst_port: u16,
    pub flags: u8,
}

impl TcpHeaderPeek {
    pub fn parse(buf: &[u8]) -> Option<Self> {
        if buf.len() < 20 {
            return None;
        }
        let src_port = u16::from_be_bytes([buf[0], buf[1]]);
        let dst_port = u16::from_be_bytes([buf[2], buf[3]]);
        let flags = buf[13];
        Some(Self {
            src_port,
            dst_port,
            flags,
        })
    }

    /// Returns `true` when SYN is set and ACK is clear.
    #[inline]
    pub fn is_syn_only(&self) -> bool {
        (self.flags & 0x12) == 0x02
    }
}

/// Computes an RFC 1071 ones'-complement checksum over a byte slice.
pub fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum = checksum_accumulate(0, data);
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn checksum_accumulate(mut sum: u32, data: &[u8]) -> u32 {
    let mut chunks = data.chunks_exact(2);
    for chunk in &mut chunks {
        sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }
    if let Some(&rem) = chunks.remainder().first() {
        sum += ((rem as u16) << 8) as u32;
    }
    sum
}

/// Builds a complete IPv4 + UDP packet with valid IPv4 header and UDP pseudo-header checksums.
pub fn build_ipv4_udp_packet(
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let udp_len = 8 + payload.len();
    let total_len = 20 + udp_len;
    assert!(total_len <= u16::MAX as usize, "UDP packet exceeds IPv4 MTU");

    let mut pkt = vec![0u8; total_len];

    // IPv4 header (20 bytes)
    pkt[0] = 0x45; // Version 4, IHL 5 (20 bytes)
    pkt[1] = 0x00;
    pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    pkt[4..6].copy_from_slice(&0u16.to_be_bytes()); // Identification
    pkt[6..8].copy_from_slice(&0x4000u16.to_be_bytes()); // Don't Fragment
    pkt[8] = 64; // TTL
    pkt[9] = PROTO_UDP;
    pkt[10..12].copy_from_slice(&0u16.to_be_bytes());
    pkt[12..16].copy_from_slice(&src_ip.octets());
    pkt[16..20].copy_from_slice(&dst_ip.octets());

    let ip_csum = internet_checksum(&pkt[0..20]);
    pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    // UDP header (8 bytes) + payload
    pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
    pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
    pkt[24..26].copy_from_slice(&(udp_len as u16).to_be_bytes());
    pkt[26..28].copy_from_slice(&0u16.to_be_bytes());
    pkt[28..].copy_from_slice(payload);

    // UDP pseudo-header checksum
    let mut sum = 0u32;
    sum = checksum_accumulate(sum, &src_ip.octets());
    sum = checksum_accumulate(sum, &dst_ip.octets());
    sum += PROTO_UDP as u32;
    sum += udp_len as u32;
    sum = checksum_accumulate(sum, &pkt[20..]);
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    let udp_csum = !(sum as u16);
    let final_udp_csum = if udp_csum == 0 { 0xffff } else { udp_csum };
    pkt[26..28].copy_from_slice(&final_udp_csum.to_be_bytes());

    pkt
}

#[cfg(test)]
mod tests {
    use super::*;

    fn verify_udp_checksum(raw_ip_pkt: &[u8]) -> bool {
        let ip = Ipv4PacketView::parse(raw_ip_pkt).unwrap();
        let mut sum = 0u32;
        sum = checksum_accumulate(sum, &ip.src_ip.octets());
        sum = checksum_accumulate(sum, &ip.dst_ip.octets());
        sum += ip.protocol as u32;
        sum += ip.payload.len() as u32;
        sum = checksum_accumulate(sum, ip.payload);
        while (sum >> 16) != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        (sum as u16) == 0xffff
    }

    #[test]
    fn round_trip_ipv4_udp_and_checksums() {
        let src = Ipv4Addr::new(162, 159, 130, 232);
        let dst = Ipv4Addr::new(10, 120, 0, 1);
        let payload = b"discord-voice-reply-odd-len";

        let raw = build_ipv4_udp_packet(src, 50001, dst, 54321, payload);
        let ip = Ipv4PacketView::parse(&raw).expect("valid ipv4");
        assert_eq!(ip.src_ip, src);
        assert_eq!(ip.dst_ip, dst);
        assert_eq!(ip.protocol, PROTO_UDP);
        assert_eq!(internet_checksum(&raw[0..20]), 0);
        assert!(verify_udp_checksum(&raw));

        let udp = UdpPacketView::parse(ip.payload).expect("valid udp");
        assert_eq!(udp.src_port, 50001);
        assert_eq!(udp.dst_port, 54321);
        assert_eq!(udp.payload, payload);
    }

    #[test]
    fn tcp_syn_only_detection() {
        let mut hdr = [0u8; 20];
        hdr[0..2].copy_from_slice(&12345u16.to_be_bytes());
        hdr[2..4].copy_from_slice(&443u16.to_be_bytes());
        hdr[13] = 0x02; // SYN
        let syn = TcpHeaderPeek::parse(&hdr).unwrap();
        assert!(syn.is_syn_only());

        hdr[13] = 0x12; // SYN+ACK
        let syn_ack = TcpHeaderPeek::parse(&hdr).unwrap();
        assert!(!syn_ack.is_syn_only());
    }
}
