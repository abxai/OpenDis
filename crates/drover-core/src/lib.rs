pub mod packet;

use std::time::Duration;

/// Exact payload length of Discord's UDP IP Discovery request packet.
pub const DISCORD_IP_DISCOVERY_LEN: usize = 74;

/// Delay between sending the decoy burst and forwarding the real IP Discovery packet.
pub const DEFAULT_PRE_SEND_DELAY_MS: u64 = 50;

/// Default 1200-byte QUIC Initial decoy payload embedded from `assets/drover-packet.bin`.
pub const DEFAULT_QUIC_DECOY: &[u8] = include_bytes!("../../../assets/drover-packet.bin");

/// Trailing 1-byte decoy payloads sent after the QUIC decoy (matching upstream drover).
pub const TRAILING_DECOY_PACKETS: [&[u8]; 2] = [&[0x00], &[0x01]];

/// Returns `true` when an outgoing UDP payload on the first send of a flow looks like
/// Discord's IP Discovery packet (74 bytes, excluding DNS on port 53).
#[inline]
pub fn is_discord_ip_discovery_candidate(payload: &[u8], dst_port: Option<u16>) -> bool {
    payload.len() == DISCORD_IP_DISCOVERY_LEN && dst_port != Some(53)
}

/// Strict signature check for Discord IP Discovery request packets:
/// Type = `0x0001` (Request), Length = `0x0046` (70 bytes following the 4-byte header).
#[inline]
pub fn is_strict_discord_ip_discovery(payload: &[u8]) -> bool {
    payload.len() == DISCORD_IP_DISCOVERY_LEN && payload[0..4] == [0x00, 0x01, 0x00, 0x46]
}

/// Returns the ordered 3-packet decoy burst to transmit before the real IP Discovery packet.
#[inline]
pub fn decoy_sequence<'a>(custom_packet: Option<&'a [u8]>) -> [&'a [u8]; 3] {
    let lead = match custom_packet {
        Some(pkt) if !pkt.is_empty() => pkt,
        _ => DEFAULT_QUIC_DECOY,
    };
    [lead, TRAILING_DECOY_PACKETS[0], TRAILING_DECOY_PACKETS[1]]
}

/// Delay after the decoy burst before transmitting the real IP Discovery packet.
#[inline]
pub fn pre_send_delay() -> Duration {
    Duration::from_millis(DEFAULT_PRE_SEND_DELAY_MS)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_quic_decoy_matches_upstream() {
        assert_eq!(DEFAULT_QUIC_DECOY.len(), 1200);
        assert_eq!(&DEFAULT_QUIC_DECOY[0..5], &[0xc3, 0x00, 0x00, 0x00, 0x01]);
    }

    #[test]
    fn ip_discovery_candidate_checks_length_and_excludes_dns() {
        let mut pkt = [0u8; 74];
        pkt[0..4].copy_from_slice(&[0x00, 0x01, 0x00, 0x46]);

        assert!(is_discord_ip_discovery_candidate(&pkt, Some(50000)));
        assert!(is_discord_ip_discovery_candidate(&pkt, None));
        assert!(!is_discord_ip_discovery_candidate(&pkt, Some(53)));
        assert!(!is_discord_ip_discovery_candidate(&pkt[..73], Some(50000)));
        assert!(!is_discord_ip_discovery_candidate(&[0u8; 75], Some(50000)));
        assert!(is_strict_discord_ip_discovery(&pkt));
    }

    #[test]
    fn decoy_sequence_uses_custom_when_non_empty() {
        let seq_default = decoy_sequence(None);
        assert_eq!(seq_default[0], DEFAULT_QUIC_DECOY);
        assert_eq!(seq_default[1], &[0x00]);
        assert_eq!(seq_default[2], &[0x01]);

        let seq_empty = decoy_sequence(Some(&[]));
        assert_eq!(seq_empty[0], DEFAULT_QUIC_DECOY);

        let custom = [0xaa, 0xbb, 0xcc];
        let seq_custom = decoy_sequence(Some(&custom));
        assert_eq!(seq_custom[0], &custom);
        assert_eq!(seq_custom[1], &[0x00]);
        assert_eq!(seq_custom[2], &[0x01]);
    }
}
