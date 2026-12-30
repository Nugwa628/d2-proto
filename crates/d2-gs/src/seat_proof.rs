// SPDX-License-Identifier: AGPL-3.0-or-later

//! The session-key seat proof: `0xED` actions 4 and 5, for a 1.14d seat, whose signed ticket names a session key.
//!
//! - `SeatChallenge`, server to client, 38 bytes: `ED 04 | version 1 | flags 0 | ttl_secs u16 (1..=300) | nonce [32]`
//! - `SeatProof`, client to server, 68 bytes: `ED 05 | version 1 | flags 0 | signature [64]`
//!
//! The answer is a [`ProofResult`](crate::d2r_proof::ProofResult) (`ED 03`). What is signed is in `d2-tickets`
//! (`SessionKey::sign_seat`). The server chooses this or the realm proof from the ticket alone; neither side accepts the
//! other kind in its place.

use std::fmt;
use std::io::{self, Error, ErrorKind, Read};

use crate::d2r_proof::{MAX_PROOF_TTL_SECS, PROOF_OPCODE};

pub const PROOF_ACTION_SEAT_CHALLENGE: u8 = 4;
pub const PROOF_ACTION_SEAT_PROOF: u8 = 5;
pub const SEAT_PROOF_VERSION: u8 = 1;
pub const SEAT_CHALLENGE_LEN: usize = 38;
pub const SEAT_PROOF_LEN: usize = 68;

fn invalid_data(message: &'static str) -> Error {
    Error::new(ErrorKind::InvalidData, message)
}

fn check_head(head: [u8; 4], action: u8) -> io::Result<()> {
    if head[..2] != [PROOF_OPCODE, action] {
        return Err(invalid_data("not the expected seat proof frame"));
    }
    if head[2] != SEAT_PROOF_VERSION {
        return Err(Error::new(ErrorKind::Unsupported, "unsupported seat proof version"));
    }
    if head[3] != 0 {
        return Err(invalid_data("seat proof flags must be zero"));
    }
    Ok(())
}

/// Reads one frame of `N` bytes and nothing after it; a wrong head is refused before the rest is read.
fn read_frame<const N: usize, R: Read>(stream: &mut R, action: u8) -> io::Result<[u8; N]> {
    let mut head = [0; 4];
    stream.read_exact(&mut head)?;
    check_head(head, action)?;
    let mut frame = [0; N];
    frame[..4].copy_from_slice(&head);
    stream.read_exact(&mut frame[4..])?;
    Ok(frame)
}

fn whole<const N: usize>(data: &[u8]) -> io::Result<[u8; N]> {
    data.try_into().map_err(|_| invalid_data("wrong seat proof frame length"))
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SeatChallenge {
    pub ttl_secs: u16,
    /// Fresh random bytes, never all zero, used for one connection and one attempt.
    pub nonce: [u8; 32],
}

impl fmt::Debug for SeatChallenge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SeatChallenge").field("ttl_secs", &self.ttl_secs).finish_non_exhaustive()
    }
}

impl SeatChallenge {
    pub fn encode(&self) -> io::Result<[u8; SEAT_CHALLENGE_LEN]> {
        if !(1..=MAX_PROOF_TTL_SECS).contains(&self.ttl_secs) {
            return Err(Error::new(ErrorKind::InvalidInput, "seat challenge ttl must be 1..=300"));
        }
        if self.nonce == [0; 32] {
            return Err(Error::new(ErrorKind::InvalidInput, "seat challenge nonce must not be zero"));
        }
        let mut out = [0; SEAT_CHALLENGE_LEN];
        out[..4].copy_from_slice(&[PROOF_OPCODE, PROOF_ACTION_SEAT_CHALLENGE, SEAT_PROOF_VERSION, 0]);
        out[4..6].copy_from_slice(&self.ttl_secs.to_le_bytes());
        out[6..].copy_from_slice(&self.nonce);
        Ok(out)
    }

    pub fn decode(data: &[u8]) -> io::Result<Self> {
        Self::read_from(&mut whole::<SEAT_CHALLENGE_LEN>(data)?.as_slice())
    }

    pub fn read_from<R: Read>(stream: &mut R) -> io::Result<Self> {
        let frame: [u8; SEAT_CHALLENGE_LEN] = read_frame(stream, PROOF_ACTION_SEAT_CHALLENGE)?;
        let ttl_secs = u16::from_le_bytes([frame[4], frame[5]]);
        if !(1..=MAX_PROOF_TTL_SECS).contains(&ttl_secs) {
            return Err(invalid_data("seat challenge ttl must be 1..=300"));
        }
        let mut nonce = [0; 32];
        nonce.copy_from_slice(&frame[6..]);
        if nonce == [0; 32] {
            return Err(invalid_data("seat challenge nonce must not be zero"));
        }
        Ok(Self { ttl_secs, nonce })
    }
}

/// The signature alone. The key is the one in the signed ticket and is never taken from the client.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SeatProof {
    pub signature: [u8; 64],
}

impl fmt::Debug for SeatProof {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SeatProof").finish_non_exhaustive()
    }
}

impl SeatProof {
    pub fn encode(&self) -> [u8; SEAT_PROOF_LEN] {
        let mut out = [0; SEAT_PROOF_LEN];
        out[..4].copy_from_slice(&[PROOF_OPCODE, PROOF_ACTION_SEAT_PROOF, SEAT_PROOF_VERSION, 0]);
        out[4..].copy_from_slice(&self.signature);
        out
    }

    pub fn decode(data: &[u8]) -> io::Result<Self> {
        Self::read_from(&mut whole::<SEAT_PROOF_LEN>(data)?.as_slice())
    }

    pub fn read_from<R: Read>(stream: &mut R) -> io::Result<Self> {
        let frame: [u8; SEAT_PROOF_LEN] = read_frame(stream, PROOF_ACTION_SEAT_PROOF)?;
        let mut signature = [0; 64];
        signature.copy_from_slice(&frame[4..]);
        Ok(Self { signature })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::d2r_proof::{ProofChallenge, ProofPresentation};

    const CHALLENGE: SeatChallenge = SeatChallenge { ttl_secs: 300, nonce: [0xB2; 32] };
    const PROOF: SeatProof = SeatProof { signature: [0xC3; 64] };

    #[test]
    fn frames_have_the_documented_bytes() {
        let challenge = CHALLENGE.encode().unwrap();
        assert_eq!(challenge.to_vec(), [&[0xed, 4, 1, 0, 0x2c, 1][..], &[0xb2; 32]].concat());
        assert_eq!(SeatChallenge::decode(&challenge).unwrap(), CHALLENGE);
        let proof = PROOF.encode();
        assert_eq!(proof.to_vec(), [&[0xed, 5, 1, 0][..], &[0xc3; 64]].concat());
        assert_eq!(SeatProof::decode(&proof).unwrap(), PROOF);
    }

    #[test]
    fn cut_padded_and_changed_heads_are_refused() {
        let challenge = CHALLENGE.encode().unwrap().to_vec();
        let proof = PROOF.encode().to_vec();
        for len in 0..challenge.len() {
            assert!(SeatChallenge::decode(&challenge[..len]).is_err());
            assert!(SeatChallenge::read_from(&mut &challenge[..len]).is_err());
        }
        for len in 0..proof.len() {
            assert!(SeatProof::decode(&proof[..len]).is_err());
            assert!(SeatProof::read_from(&mut &proof[..len]).is_err());
        }
        assert!(SeatChallenge::decode(&[&challenge[..], &[0]].concat()).is_err());
        assert!(SeatProof::decode(&[&proof[..], &[0]].concat()).is_err());
        for at in 0..4 {
            let mut changed = challenge.clone();
            changed[at] ^= 0x80;
            assert!(SeatChallenge::decode(&changed).is_err(), "challenge byte {at}");
            let mut changed = proof.clone();
            changed[at] ^= 0x80;
            assert!(SeatProof::decode(&changed).is_err(), "proof byte {at}");
        }
        for ttl_secs in [0, 301] {
            assert!(SeatChallenge { ttl_secs, ..CHALLENGE }.encode().is_err());
            let mut changed = challenge.clone();
            changed[4..6].copy_from_slice(&u16::to_le_bytes(ttl_secs));
            assert!(SeatChallenge::decode(&changed).is_err());
        }
    }

    #[test]
    fn a_zero_nonce_is_not_encoded() {
        let error = SeatChallenge { nonce: [0; 32], ..CHALLENGE }.encode().unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
    }

    #[test]
    fn a_zero_nonce_is_not_decoded() {
        let mut frame = CHALLENGE.encode().unwrap();
        frame[6..].fill(0);
        assert_eq!(SeatChallenge::decode(&frame).unwrap_err().kind(), ErrorKind::InvalidData);
        assert_eq!(SeatChallenge::read_from(&mut frame.as_slice()).unwrap_err().kind(), ErrorKind::InvalidData);
        frame[37] = 1;
        assert!(SeatChallenge::decode(&frame).is_ok());
    }

    #[test]
    fn a_reader_leaves_what_follows() {
        let joined = [&CHALLENGE.encode().unwrap()[..], b"next"].concat();
        let mut stream = joined.as_slice();
        SeatChallenge::read_from(&mut stream).unwrap();
        assert_eq!(stream, b"next");
    }

    #[test]
    fn the_two_kinds_of_proof_never_read_as_each_other() {
        let realm_challenge = ProofChallenge::new(300, CHALLENGE.nonce).encode().unwrap();
        assert_eq!(realm_challenge.len(), SEAT_CHALLENGE_LEN);
        assert!(SeatChallenge::decode(&realm_challenge).is_err());
        assert!(ProofChallenge::decode(&CHALLENGE.encode().unwrap()).is_err());
        assert!(ProofPresentation::read_from(&mut PROOF.encode().as_slice()).is_err());
        let realm_answer = ProofPresentation::new(vec![1; 4125], vec![2; 8], [3; 20]).encode().unwrap();
        assert!(SeatProof::read_from(&mut realm_answer.as_slice()).is_err());
    }

    #[test]
    fn debug_output_shows_no_nonce_or_signature() {
        let shown = format!("{CHALLENGE:?} {PROOF:?}");
        assert!(!shown.contains("178") && !shown.contains("195"), "{shown}");
    }
}
