//! Authenticated `D2PN` UDP hole-punch packets and configuration.

use std::net::SocketAddr;
use std::time::Duration;

use sha2::{Digest, Sha256};

/// Magic prefix identifying a `D2PN` hole-punch datagram.
pub const PUNCH_MAGIC: [u8; 4] = *b"D2PN";

/// Wire version of the `D2PN` hole-punch packet.
pub const PUNCH_VERSION: u32 = 1;

/// Fixed byte length of a `D2PN` hole-punch datagram (`4B magic + 4B version + 16B MAC`).
pub const PUNCH_PACKET_LEN: usize = 24;

/// Direction tag mixed into the punch MAC so echoed packets cannot satisfy a waiter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum PunchDirection {
    ClientToNode = 1,
    NodeToClient = 2,
}

impl PunchDirection {
    pub const fn opposite(self) -> Self {
        match self {
            Self::ClientToNode => Self::NodeToClient,
            Self::NodeToClient => Self::ClientToNode,
        }
    }

    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Computes `SHA-256(ticket_nonce || direction)[..16]`; Wave 2 peers pass `SHA-256(ticket.nonce)` so raw nonces stay off nodes before `SeatClaim`.
pub fn compute_punch_mac(ticket_nonce: &[u8], direction: PunchDirection) -> [u8; 16] {
    let mut hasher = Sha256::new();
    hasher.update(ticket_nonce);
    hasher.update([direction.as_u8()]);
    let digest = hasher.finalize();
    let mut mac = [0u8; 16];
    mac.copy_from_slice(&digest[..16]);
    mac
}

/// Encodes a 24-byte `D2PN` hole-punch datagram for `ticket_nonce` and `direction`.
pub fn encode_punch_packet(ticket_nonce: &[u8], direction: PunchDirection) -> [u8; PUNCH_PACKET_LEN] {
    let mut out = [0u8; PUNCH_PACKET_LEN];
    out[..4].copy_from_slice(&PUNCH_MAGIC);
    out[4..8].copy_from_slice(&PUNCH_VERSION.to_le_bytes());
    out[8..24].copy_from_slice(&compute_punch_mac(ticket_nonce, direction));
    out
}

/// Returns true iff `bytes` is a 24-byte `D2PN` v1 header (MAC not yet verified).
pub fn is_punch_header(bytes: &[u8]) -> bool {
    bytes.len() == PUNCH_PACKET_LEN && bytes[..4] == PUNCH_MAGIC && bytes[4..8] == PUNCH_VERSION.to_le_bytes()
}

#[allow(deprecated)]
pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    ring::constant_time::verify_slices_are_equal(a, b).is_ok()
}

/// Verifies `bytes` as a `D2PN` v1 packet for `ticket_nonce` and `expected_direction` in constant time.
pub fn verify_punch_packet(bytes: &[u8], ticket_nonce: &[u8], expected_direction: PunchDirection) -> bool {
    if !is_punch_header(bytes) {
        return false;
    }
    let expected = compute_punch_mac(ticket_nonce, expected_direction);
    ct_eq(&bytes[8..24], &expected)
}

/// Burst timing for [`crate::quic::QuicEndpoint::punch_and_wait`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PunchConfig {
    pub burst_count: usize,
    pub interval: Duration,
    pub initial_delay: Duration,
}

impl Default for PunchConfig {
    fn default() -> Self {
        Self { burst_count: 8, interval: Duration::from_millis(180), initial_delay: Duration::ZERO }
    }
}

/// Result of a `D2PN` hole-punch burst.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PunchOutcome {
    PeerVerified { from: SocketAddr, packets_sent: usize, elapsed: Duration },
    BurstCompleted { packets_sent: usize, elapsed: Duration },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn punch_direction_opposite_and_code() {
        assert_eq!(PunchDirection::ClientToNode.as_u8(), 1);
        assert_eq!(PunchDirection::NodeToClient.as_u8(), 2);
        assert_eq!(PunchDirection::ClientToNode.opposite(), PunchDirection::NodeToClient);
        assert_eq!(PunchDirection::NodeToClient.opposite(), PunchDirection::ClientToNode);
    }

    #[test]
    fn punch_packet_encode_and_verify() {
        let nonce = b"ticket-nonce-hash-32-bytes-00001";
        let packet = encode_punch_packet(nonce, PunchDirection::ClientToNode);
        assert_eq!(packet.len(), PUNCH_PACKET_LEN);
        assert_eq!(&packet[..4], b"D2PN");
        assert_eq!(u32::from_le_bytes(packet[4..8].try_into().unwrap()), 1);
        assert!(is_punch_header(&packet));
        assert!(verify_punch_packet(&packet, nonce, PunchDirection::ClientToNode));

        assert!(!verify_punch_packet(&packet, nonce, PunchDirection::NodeToClient));
        assert!(!verify_punch_packet(&packet, b"different-nonce", PunchDirection::ClientToNode));

        let mut bad_version = packet;
        bad_version[4..8].copy_from_slice(&2u32.to_le_bytes());
        assert!(!is_punch_header(&bad_version));
        assert!(!verify_punch_packet(&bad_version, nonce, PunchDirection::ClientToNode));

        let mut bad_magic = packet;
        bad_magic[0] = b'X';
        assert!(!is_punch_header(&bad_magic));
        assert!(!verify_punch_packet(&bad_magic, nonce, PunchDirection::ClientToNode));

        let mut bad_mac = packet;
        bad_mac[23] ^= 0x01;
        assert!(is_punch_header(&bad_mac));
        assert!(!verify_punch_packet(&bad_mac, nonce, PunchDirection::ClientToNode));

        assert!(!is_punch_header(&packet[..23]));
        assert!(!verify_punch_packet(&packet[..23], nonce, PunchDirection::ClientToNode));
        let mut long = packet.to_vec();
        long.push(0);
        assert!(!is_punch_header(&long));
        assert!(!verify_punch_packet(&long, nonce, PunchDirection::ClientToNode));
    }

    #[test]
    fn punch_config_defaults() {
        let cfg = PunchConfig::default();
        assert_eq!(cfg.burst_count, 8);
        assert_eq!(cfg.interval, Duration::from_millis(180));
        assert_eq!(cfg.initial_delay, Duration::ZERO);
    }
}
