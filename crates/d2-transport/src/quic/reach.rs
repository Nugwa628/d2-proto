//! Authenticated `D2PN` hole-punch and `D2RC` reflexive echo packets and configuration.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use ring::hmac;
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

/// Magic prefix identifying a `D2RC` reflexive echo datagram.
pub const ECHO_MAGIC: [u8; 4] = *b"D2RC";

/// Wire version of the `D2RC` reflexive echo protocol.
pub const ECHO_VERSION: u8 = 1;

/// `D2RC` datagram kind for a reflexive echo request.
pub const ECHO_KIND_REQ: u8 = 0;

/// `D2RC` datagram kind for an HMAC-attested reflexive echo response.
pub const ECHO_KIND_RESP: u8 = 1;

/// Fixed byte length of a `D2RC` echo request (`4B magic + 1B ver + 1B kind + 2B reserved + 12B nonce`).
pub const ECHO_REQ_LEN: usize = 20;

/// Fixed byte length of an IPv4 `D2RC` echo response.
pub const ECHO_RESP_V4_LEN: usize = 51;

/// Fixed byte length of an IPv6 `D2RC` echo response.
pub const ECHO_RESP_V6_LEN: usize = 63;

/// Default maximum age in seconds for accepting a [`ReachEchoAttestation`].
pub const ECHO_DEFAULT_MAX_AGE_SECS: u64 = 120;

/// Default maximum future clock skew in seconds for accepting a [`ReachEchoAttestation`].
pub const ECHO_DEFAULT_MAX_FUTURE_SKEW_SECS: u64 = 10;

const ECHO_HMAC_DOMAIN: &[u8; 16] = b"d2-reach-echo-v1";

/// Stateless HMAC-attested reflexive socket address observed by a `D2RC` responder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReachEchoAttestation {
    pub observed_addr: SocketAddr,
    pub issued_unix_secs: u64,
    pub hmac: [u8; 16],
}

pub(crate) fn is_valid_canonical_echo_addr(addr: SocketAddr) -> bool {
    if addr.port() == 0 {
        return false;
    }
    match addr {
        SocketAddr::V4(v4) => {
            let ip = v4.ip();
            !ip.is_unspecified() && !ip.is_multicast() && !ip.is_broadcast() && !ip.is_link_local()
        }
        SocketAddr::V6(v6) => {
            let ip = v6.ip();
            v6.flowinfo() == 0
                && v6.scope_id() == 0
                && ip.to_ipv4_mapped().is_none()
                && !ip.is_unspecified()
                && !ip.is_multicast()
                && !ip.is_unicast_link_local()
        }
    }
}

/// Encodes a 20-byte `D2RC` v1 echo request with `nonce`.
pub fn encode_echo_request(nonce: [u8; 12]) -> [u8; ECHO_REQ_LEN] {
    let mut out = [0u8; ECHO_REQ_LEN];
    out[..4].copy_from_slice(&ECHO_MAGIC);
    out[4] = ECHO_VERSION;
    out[5] = ECHO_KIND_REQ;
    out[6..8].copy_from_slice(&0u16.to_le_bytes());
    out[8..20].copy_from_slice(&nonce);
    out
}

/// Decodes a 20-byte `D2RC` v1 echo request, returning its 12-byte nonce.
pub fn decode_echo_request(buf: &[u8]) -> Option<[u8; 12]> {
    if buf.len() != ECHO_REQ_LEN
        || buf[..4] != ECHO_MAGIC
        || buf[4] != ECHO_VERSION
        || buf[5] != ECHO_KIND_REQ
        || buf[6..8] != [0, 0]
    {
        return None;
    }
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&buf[8..20]);
    Some(nonce)
}

/// Computes the 16-byte truncated HMAC-SHA256 over canonical `observed_addr` and `issued_unix_secs`.
pub fn compute_echo_hmac(key: &[u8; 32], observed_addr: SocketAddr, issued_unix_secs: u64) -> Option<[u8; 16]> {
    let canonical = crate::udp::canonical_addr(observed_addr);
    if !is_valid_canonical_echo_addr(canonical) {
        return None;
    }
    let mut payload = [0u8; 43];
    payload[..16].copy_from_slice(ECHO_HMAC_DOMAIN);
    let mut pos = 16;
    match canonical {
        SocketAddr::V4(v4) => {
            payload[pos] = 4;
            pos += 1;
            payload[pos..pos + 4].copy_from_slice(&v4.ip().octets());
            pos += 4;
        }
        SocketAddr::V6(v6) => {
            payload[pos] = 6;
            pos += 1;
            payload[pos..pos + 16].copy_from_slice(&v6.ip().octets());
            pos += 16;
        }
    }
    payload[pos..pos + 2].copy_from_slice(&canonical.port().to_le_bytes());
    pos += 2;
    payload[pos..pos + 8].copy_from_slice(&issued_unix_secs.to_le_bytes());
    pos += 8;

    let hmac_key = hmac::Key::new(hmac::HMAC_SHA256, key);
    let tag = hmac::sign(&hmac_key, &payload[..pos]);
    let mut out = [0u8; 16];
    out.copy_from_slice(&tag.as_ref()[..16]);
    Some(out)
}

/// Verifies `att` in constant time against `key`, time bounds, and strict canonical address rules.
pub fn verify_echo_attestation(
    key: &[u8; 32],
    att: &ReachEchoAttestation,
    now_unix_secs: u64,
    max_age_secs: u64,
    max_future_skew_secs: u64,
) -> bool {
    if !is_valid_canonical_echo_addr(att.observed_addr) {
        return false;
    }
    if now_unix_secs.saturating_sub(att.issued_unix_secs) > max_age_secs
        || att.issued_unix_secs > now_unix_secs.saturating_add(max_future_skew_secs)
    {
        return false;
    }
    let Some(expected) = compute_echo_hmac(key, att.observed_addr, att.issued_unix_secs) else {
        return false;
    };
    ct_eq(&att.hmac, &expected)
}

/// Encodes a `D2RC` v1 echo response into a fixed buffer, returning `(buffer, encoded_len)`.
pub fn encode_echo_response(nonce: [u8; 12], att: &ReachEchoAttestation) -> Option<([u8; ECHO_RESP_V6_LEN], usize)> {
    if !is_valid_canonical_echo_addr(att.observed_addr) {
        return None;
    }
    let mut out = [0u8; ECHO_RESP_V6_LEN];
    out[..4].copy_from_slice(&ECHO_MAGIC);
    out[4] = ECHO_VERSION;
    out[5] = ECHO_KIND_RESP;
    out[6..8].copy_from_slice(&0u16.to_le_bytes());
    out[8..20].copy_from_slice(&nonce);
    let mut pos = 20;
    match att.observed_addr {
        SocketAddr::V4(v4) => {
            out[pos] = 4;
            pos += 1;
            out[pos..pos + 4].copy_from_slice(&v4.ip().octets());
            pos += 4;
        }
        SocketAddr::V6(v6) => {
            out[pos] = 6;
            pos += 1;
            out[pos..pos + 16].copy_from_slice(&v6.ip().octets());
            pos += 16;
        }
    }
    out[pos..pos + 2].copy_from_slice(&att.observed_addr.port().to_le_bytes());
    pos += 2;
    out[pos..pos + 8].copy_from_slice(&att.issued_unix_secs.to_le_bytes());
    pos += 8;
    out[pos..pos + 16].copy_from_slice(&att.hmac);
    pos += 16;
    Some((out, pos))
}

/// Decodes a `D2RC` v1 echo response, returning `(nonce, attestation)` when valid and canonical.
pub fn decode_echo_response(buf: &[u8]) -> Option<([u8; 12], ReachEchoAttestation)> {
    if (buf.len() != ECHO_RESP_V4_LEN && buf.len() != ECHO_RESP_V6_LEN)
        || buf[..4] != ECHO_MAGIC
        || buf[4] != ECHO_VERSION
        || buf[5] != ECHO_KIND_RESP
        || buf[6..8] != [0, 0]
    {
        return None;
    }
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&buf[8..20]);
    let (ip, pos): (IpAddr, usize) = match (buf[20], buf.len()) {
        (4, ECHO_RESP_V4_LEN) => {
            let octets: [u8; 4] = buf[21..25].try_into().ok()?;
            (IpAddr::V4(Ipv4Addr::from(octets)), 25)
        }
        (6, ECHO_RESP_V6_LEN) => {
            let octets: [u8; 16] = buf[21..37].try_into().ok()?;
            (IpAddr::V6(Ipv6Addr::from(octets)), 37)
        }
        _ => return None,
    };
    let port = u16::from_le_bytes(buf[pos..pos + 2].try_into().ok()?);
    let issued_unix_secs = u64::from_le_bytes(buf[pos + 2..pos + 10].try_into().ok()?);
    let mut hmac_bytes = [0u8; 16];
    hmac_bytes.copy_from_slice(&buf[pos + 10..pos + 26]);
    let observed_addr = SocketAddr::new(ip, port);
    if !is_valid_canonical_echo_addr(observed_addr) {
        return None;
    }
    Some((nonce, ReachEchoAttestation { observed_addr, issued_unix_secs, hmac: hmac_bytes }))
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

    #[test]
    fn echo_request_round_trip_and_strict_validation() {
        let nonce = *b"0123456789ab";
        let req = encode_echo_request(nonce);
        assert_eq!(req.len(), ECHO_REQ_LEN);
        assert_eq!(&req[..4], b"D2RC");
        assert_eq!(req[4], ECHO_VERSION);
        assert_eq!(req[5], ECHO_KIND_REQ);
        assert_eq!(&req[6..8], &[0, 0]);
        assert_eq!(decode_echo_request(&req), Some(nonce));

        let mut bad_magic = req;
        bad_magic[0] = b'X';
        assert_eq!(decode_echo_request(&bad_magic), None);

        let mut bad_ver = req;
        bad_ver[4] = 2;
        assert_eq!(decode_echo_request(&bad_ver), None);

        let mut bad_kind = req;
        bad_kind[5] = ECHO_KIND_RESP;
        assert_eq!(decode_echo_request(&bad_kind), None);

        let mut bad_res = req;
        bad_res[6] = 1;
        assert_eq!(decode_echo_request(&bad_res), None);

        assert_eq!(decode_echo_request(&req[..19]), None);
        let mut long = req.to_vec();
        long.push(0);
        assert_eq!(decode_echo_request(&long), None);
    }

    #[test]
    fn echo_response_round_trip_and_hmac_verification() {
        let key = [0x42u8; 32];
        let other_key = [0x24u8; 32];
        let nonce = *b"echo-nonce!!";
        let now = 1_700_000_000u64;

        for (addr, expected_len) in [
            ("198.51.100.7:41234".parse::<SocketAddr>().unwrap(), ECHO_RESP_V4_LEN),
            ("[2001:4860::1]:54321".parse::<SocketAddr>().unwrap(), ECHO_RESP_V6_LEN),
        ] {
            let hmac = compute_echo_hmac(&key, addr, now).unwrap();
            let att = ReachEchoAttestation { observed_addr: addr, issued_unix_secs: now, hmac };
            let (buf, len) = encode_echo_response(nonce, &att).unwrap();
            assert_eq!(len, expected_len);
            let (got_nonce, got_att) = decode_echo_response(&buf[..len]).unwrap();
            assert_eq!(got_nonce, nonce);
            assert_eq!(got_att, att);
            assert!(verify_echo_attestation(
                &key,
                &got_att,
                now,
                ECHO_DEFAULT_MAX_AGE_SECS,
                ECHO_DEFAULT_MAX_FUTURE_SKEW_SECS,
            ));
            assert!(!verify_echo_attestation(
                &other_key,
                &got_att,
                now,
                ECHO_DEFAULT_MAX_AGE_SECS,
                ECHO_DEFAULT_MAX_FUTURE_SKEW_SECS,
            ));

            let mut tampered_ip = got_att;
            tampered_ip.observed_addr = match addr {
                SocketAddr::V4(_) => "198.51.100.8:41234".parse().unwrap(),
                SocketAddr::V6(_) => "[2001:4860::2]:54321".parse().unwrap(),
            };
            assert!(!verify_echo_attestation(&key, &tampered_ip, now, 120, 10));

            let mut tampered_port = got_att;
            tampered_port.observed_addr.set_port(addr.port().wrapping_add(1));
            assert!(!verify_echo_attestation(&key, &tampered_port, now, 120, 10));

            let mut tampered_ts = got_att;
            tampered_ts.issued_unix_secs = now + 1;
            assert!(!verify_echo_attestation(&key, &tampered_ts, now, 120, 10));

            assert!(verify_echo_attestation(&key, &got_att, now + 120, 120, 10));
            assert!(!verify_echo_attestation(&key, &got_att, now + 121, 120, 10));
            assert!(verify_echo_attestation(&key, &got_att, now - 10, 120, 10));
            assert!(!verify_echo_attestation(&key, &got_att, now - 11, 120, 10));

            assert_eq!(decode_echo_response(&buf[..len - 1]), None);
            let mut bad_res = buf;
            bad_res[7] = 1;
            assert_eq!(decode_echo_response(&bad_res[..len]), None);
        }

        let mapped: SocketAddr = "[::ffff:198.51.100.7]:41234".parse().unwrap();
        let canonical: SocketAddr = "198.51.100.7:41234".parse().unwrap();
        assert_eq!(compute_echo_hmac(&key, mapped, now), compute_echo_hmac(&key, canonical, now));
        let mapped_att = ReachEchoAttestation {
            observed_addr: mapped,
            issued_unix_secs: now,
            hmac: compute_echo_hmac(&key, canonical, now).unwrap(),
        };
        assert!(!verify_echo_attestation(&key, &mapped_att, now, 120, 10));
        assert!(encode_echo_response(nonce, &mapped_att).is_none());

        for addr in [
            "0.0.0.0:4000".parse().unwrap(),
            "[::]:4000".parse().unwrap(),
            SocketAddr::from(([224, 0, 0, 1], 4000)),
            "[ff02::1]:4000".parse().unwrap(),
            "255.255.255.255:4000".parse().unwrap(),
            "198.51.100.7:0".parse().unwrap(),
            "[2001:4860::1]:0".parse().unwrap(),
            "[::ffff:0.0.0.0]:4000".parse().unwrap(),
            "[::ffff:255.255.255.255]:4000".parse().unwrap(),
        ] {
            assert!(compute_echo_hmac(&key, addr, now).is_none(), "{addr}");
            let att = ReachEchoAttestation { observed_addr: addr, issued_unix_secs: now, hmac: [0; 16] };
            assert!(encode_echo_response(nonce, &att).is_none(), "{addr}");
            assert!(!verify_echo_attestation(&key, &att, now, 120, 10), "{addr}");
        }

        let mut wire_v6_mapped = [0u8; ECHO_RESP_V6_LEN];
        wire_v6_mapped[..4].copy_from_slice(&ECHO_MAGIC);
        wire_v6_mapped[4] = ECHO_VERSION;
        wire_v6_mapped[5] = ECHO_KIND_RESP;
        wire_v6_mapped[8..20].copy_from_slice(&nonce);
        wire_v6_mapped[20] = 6;
        wire_v6_mapped[21..37].copy_from_slice(&Ipv4Addr::new(198, 51, 100, 7).to_ipv6_mapped().octets());
        wire_v6_mapped[37..39].copy_from_slice(&4000u16.to_le_bytes());
        assert_eq!(decode_echo_response(&wire_v6_mapped), None);

        let mut wire_family_mismatch = [0u8; ECHO_RESP_V6_LEN];
        wire_family_mismatch[..4].copy_from_slice(&ECHO_MAGIC);
        wire_family_mismatch[4] = ECHO_VERSION;
        wire_family_mismatch[5] = ECHO_KIND_RESP;
        wire_family_mismatch[20] = 4;
        assert_eq!(decode_echo_response(&wire_family_mismatch), None);
    }
}
