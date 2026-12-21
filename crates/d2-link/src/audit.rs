//! Structured D10 audit journal payloads and hash-chain builder/verifier over `D2JR` records.

use std::fmt;

use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::streams::JournalRecord;
use crate::wire::{Reader, Writer, invalid};
use crate::{LinkError, LinkResult};

pub const AUDIT_PAYLOAD_VERSION: u8 = 1;
pub const AUDIT_GENESIS_HASH: [u8; 32] = [0u8; 32];
pub const MAX_AUDIT_CHARACTER_LEN: usize = 32;
pub const MAX_AUDIT_DETAIL_LEN: usize = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum AuditEventKind {
    ItemDrop = 1,
    ItemTrade = 2,
    StashDelta = 3,
    XpGain = 4,
    GoldDelta = 5,
    BossKill = 6,
    SeatJoin = 7,
    SeatLeave = 8,
}

impl AuditEventKind {
    pub const fn code(self) -> u8 {
        self as u8
    }

    pub const fn from_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::ItemDrop),
            2 => Some(Self::ItemTrade),
            3 => Some(Self::StashDelta),
            4 => Some(Self::XpGain),
            5 => Some(Self::GoldDelta),
            6 => Some(Self::BossKill),
            7 => Some(Self::SeatJoin),
            8 => Some(Self::SeatLeave),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ItemDrop => "item_drop",
            Self::ItemTrade => "item_trade",
            Self::StashDelta => "stash_delta",
            Self::XpGain => "xp_gain",
            Self::GoldDelta => "gold_delta",
            Self::BossKill => "boss_kill",
            Self::SeatJoin => "seat_join",
            Self::SeatLeave => "seat_leave",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditEvent {
    pub version: u8,
    pub kind: AuditEventKind,
    pub hub_unix_ms: u64,
    pub game_uid: u64,
    pub lease_id: u64,
    pub account_ref: [u8; 16],
    pub character: String,
    pub item_fingerprint: u64,
    pub amount_delta: i64,
    pub detail: Vec<u8>,
}

impl AuditEvent {
    pub fn new(kind: AuditEventKind, hub_unix_ms: u64, game_uid: u64) -> Self {
        Self {
            version: AUDIT_PAYLOAD_VERSION,
            kind,
            hub_unix_ms,
            game_uid,
            lease_id: 0,
            account_ref: [0u8; 16],
            character: String::new(),
            item_fingerprint: 0,
            amount_delta: 0,
            detail: Vec::new(),
        }
    }

    fn validate(&self) -> LinkResult<()> {
        if self.version != AUDIT_PAYLOAD_VERSION {
            return invalid("unsupported audit payload version");
        }
        if self.character.len() > MAX_AUDIT_CHARACTER_LEN {
            return invalid("audit character exceeds 32 bytes");
        }
        if self.character.chars().any(char::is_control) {
            return invalid("audit character contains control or nul byte");
        }
        if self.detail.len() > MAX_AUDIT_DETAIL_LEN {
            return invalid("audit detail exceeds 4096 bytes");
        }
        Ok(())
    }

    pub fn encode_payload(&self) -> LinkResult<Vec<u8>> {
        self.validate()?;
        let mut w = Writer::new();
        w.u8(self.version);
        w.u8(self.kind.code());
        w.u64(self.hub_unix_ms);
        w.u64(self.game_uid);
        w.u64(self.lease_id);
        w.raw(&self.account_ref);
        let char_len = u8::try_from(self.character.len())
            .or_else(|_| invalid("audit character exceeds 32 bytes"))?;
        w.u8(char_len);
        w.raw(self.character.as_bytes());
        w.u64(self.item_fingerprint);
        w.u64(self.amount_delta as u64);
        let detail_len = u16::try_from(self.detail.len())
            .or_else(|_| invalid("audit detail exceeds 4096 bytes"))?;
        w.u16(detail_len);
        w.raw(&self.detail);
        Ok(w.into_inner())
    }

    pub fn decode_payload(bytes: &[u8]) -> LinkResult<Self> {
        let mut r = Reader::new(bytes);
        let version = r.u8()?;
        if version != AUDIT_PAYLOAD_VERSION {
            return invalid("unsupported audit payload version");
        }
        let Some(kind) = AuditEventKind::from_code(r.u8()?) else {
            return invalid("unknown audit event kind");
        };
        let hub_unix_ms = r.u64()?;
        let game_uid = r.u64()?;
        let lease_id = r.u64()?;
        let account_ref = r.array()?;
        let char_len = usize::from(r.u8()?);
        if char_len > MAX_AUDIT_CHARACTER_LEN {
            return invalid("audit character exceeds 32 bytes");
        }
        let character = match std::str::from_utf8(r.take(char_len)?) {
            Ok(s) => s.to_owned(),
            Err(_) => return invalid("audit character is not utf-8"),
        };
        if character.chars().any(char::is_control) {
            return invalid("audit character contains control or nul byte");
        }
        let item_fingerprint = r.u64()?;
        let amount_delta = r.u64()? as i64;
        let detail_len = usize::from(r.u16()?);
        if detail_len > MAX_AUDIT_DETAIL_LEN {
            return invalid("audit detail exceeds 4096 bytes");
        }
        let detail = r.take(detail_len)?.to_vec();
        r.finish()?;
        Ok(Self {
            version,
            kind,
            hub_unix_ms,
            game_uid,
            lease_id,
            account_ref,
            character,
            item_fingerprint,
            amount_delta,
            detail,
        })
    }

    pub fn event_hash(&self) -> LinkResult<[u8; 32]> {
        let encoded = self.encode_payload()?;
        Ok(Sha256::digest(&encoded).into())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedAuditEntry {
    pub seq: u64,
    pub prev_hash: [u8; 32],
    pub event_hash: [u8; 32],
    pub record_digest: [u8; 32],
    pub event: AuditEvent,
}

#[derive(Debug)]
pub enum AuditChainError {
    Wire(LinkError),
    SeqMismatch { expected: u64, got: u64 },
    PrevHashMismatch { seq: u64 },
    InvalidPayload { seq: u64, error: LinkError },
}

fn link_error_eq(a: &LinkError, b: &LinkError) -> bool {
    match (a, b) {
        (LinkError::Protocol(x), LinkError::Protocol(y)) => x == y,
        (LinkError::Bundle(x), LinkError::Bundle(y)) => x == y,
        (LinkError::Random, LinkError::Random) => true,
        (LinkError::Io(x), LinkError::Io(y)) => {
            x.kind() == y.kind() && x.to_string() == y.to_string()
        }
        _ => false,
    }
}

impl PartialEq for AuditChainError {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Wire(a), Self::Wire(b)) => link_error_eq(a, b),
            (
                Self::SeqMismatch {
                    expected: e1,
                    got: g1,
                },
                Self::SeqMismatch {
                    expected: e2,
                    got: g2,
                },
            ) => e1 == e2 && g1 == g2,
            (Self::PrevHashMismatch { seq: s1 }, Self::PrevHashMismatch { seq: s2 }) => s1 == s2,
            (
                Self::InvalidPayload {
                    seq: s1,
                    error: err1,
                },
                Self::InvalidPayload {
                    seq: s2,
                    error: err2,
                },
            ) => s1 == s2 && link_error_eq(err1, err2),
            _ => false,
        }
    }
}

impl Eq for AuditChainError {}

impl fmt::Display for AuditChainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Wire(err) => write!(f, "audit record wire error: {err}"),
            Self::SeqMismatch { expected, got } => {
                write!(f, "audit sequence mismatch: expected {expected}, got {got}")
            }
            Self::PrevHashMismatch { seq } => {
                write!(f, "audit prev_hash mismatch at seq {seq}")
            }
            Self::InvalidPayload { seq, error } => {
                write!(f, "audit payload invalid at seq {seq}: {error}")
            }
        }
    }
}

impl std::error::Error for AuditChainError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Wire(err) | Self::InvalidPayload { error: err, .. } => Some(err),
            Self::SeqMismatch { .. } | Self::PrevHashMismatch { .. } => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditChainVerifier {
    next_seq: u64,
    expected_prev_hash: [u8; 32],
}

impl Default for AuditChainVerifier {
    fn default() -> Self {
        Self::new()
    }
}

impl AuditChainVerifier {
    pub fn new() -> Self {
        Self {
            next_seq: 0,
            expected_prev_hash: AUDIT_GENESIS_HASH,
        }
    }

    pub fn from_checkpoint(next_seq: u64, expected_prev_hash: [u8; 32]) -> Self {
        Self {
            next_seq,
            expected_prev_hash,
        }
    }

    pub fn next_seq(&self) -> u64 {
        self.next_seq
    }

    pub fn expected_prev_hash(&self) -> [u8; 32] {
        self.expected_prev_hash
    }

    pub fn verify_wire(&mut self, wire_bytes: &[u8]) -> Result<VerifiedAuditEntry, AuditChainError> {
        let (record, digest) =
            JournalRecord::decode_with_digest(wire_bytes).map_err(AuditChainError::Wire)?;
        self.verify_decoded(&record, digest)
    }

    pub fn verify_decoded(
        &mut self,
        record: &JournalRecord,
        record_digest: [u8; 32],
    ) -> Result<VerifiedAuditEntry, AuditChainError> {
        if record.seq != self.next_seq {
            return Err(AuditChainError::SeqMismatch {
                expected: self.next_seq,
                got: record.seq,
            });
        }
        let Some(next_seq) = self.next_seq.checked_add(1) else {
            return Err(AuditChainError::Wire(LinkError::Protocol(
                "audit sequence overflow",
            )));
        };
        if !bool::from(record.prev_hash.ct_eq(&self.expected_prev_hash)) {
            return Err(AuditChainError::PrevHashMismatch { seq: record.seq });
        }
        let event = AuditEvent::decode_payload(&record.payload).map_err(|error| {
            AuditChainError::InvalidPayload {
                seq: record.seq,
                error,
            }
        })?;
        let event_hash: [u8; 32] = Sha256::digest(&record.payload).into();
        self.next_seq = next_seq;
        self.expected_prev_hash = record_digest;
        Ok(VerifiedAuditEntry {
            seq: record.seq,
            prev_hash: record.prev_hash,
            event_hash,
            record_digest,
            event,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditChainBuilder {
    next_seq: u64,
    prev_hash: [u8; 32],
}

impl Default for AuditChainBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl AuditChainBuilder {
    pub fn new() -> Self {
        Self {
            next_seq: 0,
            prev_hash: AUDIT_GENESIS_HASH,
        }
    }

    pub fn from_checkpoint(next_seq: u64, prev_hash: [u8; 32]) -> Self {
        Self {
            next_seq,
            prev_hash,
        }
    }

    pub fn next_seq(&self) -> u64 {
        self.next_seq
    }

    pub fn prev_hash(&self) -> [u8; 32] {
        self.prev_hash
    }

    pub fn push(&mut self, event: &AuditEvent) -> LinkResult<(JournalRecord, Vec<u8>, [u8; 32])> {
        let Some(next_seq) = self.next_seq.checked_add(1) else {
            return invalid("audit sequence overflow");
        };
        let payload = event.encode_payload()?;
        let record = JournalRecord {
            seq: self.next_seq,
            prev_hash: self.prev_hash,
            payload,
        };
        let (wire_bytes, digest) = record.encode_with_digest()?;
        self.next_seq = next_seq;
        self.prev_hash = digest;
        Ok((record, wire_bytes, digest))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL_KINDS: [AuditEventKind; 8] = [
        AuditEventKind::ItemDrop,
        AuditEventKind::ItemTrade,
        AuditEventKind::StashDelta,
        AuditEventKind::XpGain,
        AuditEventKind::GoldDelta,
        AuditEventKind::BossKill,
        AuditEventKind::SeatJoin,
        AuditEventKind::SeatLeave,
    ];

    fn sample_event(kind: AuditEventKind, idx: u64) -> AuditEvent {
        let mut ev = AuditEvent::new(kind, 1_700_000_000_000 + idx, 900 + idx);
        ev.lease_id = 42 + idx;
        ev.account_ref = [idx as u8; 16];
        ev.character = format!("Hero{idx}");
        ev.item_fingerprint = 0xDEAD_BEEF_0000_0000 | idx;
        ev.amount_delta = if idx.is_multiple_of(2) {
            idx as i64 * 100
        } else {
            -(idx as i64 * 50)
        };
        ev.detail = vec![0xA5; (idx as usize) * 3];
        ev
    }

    #[test]
    fn all_event_kinds_round_trip_and_map_codes() {
        for (i, kind) in ALL_KINDS.into_iter().enumerate() {
            let code = (i + 1) as u8;
            assert_eq!(kind.code(), code);
            assert_eq!(AuditEventKind::from_code(code), Some(kind));
            assert!(!kind.as_str().is_empty());

            let ev = sample_event(kind, i as u64);
            let encoded = ev.encode_payload().unwrap();
            assert_eq!(AuditEvent::decode_payload(&encoded).unwrap(), ev);
            assert_eq!(
                ev.event_hash().unwrap(),
                <[u8; 32]>::from(Sha256::digest(&encoded))
            );
        }
        assert_eq!(AuditEventKind::from_code(0), None);
        assert_eq!(AuditEventKind::from_code(9), None);
        assert_eq!(AuditEventKind::from_code(255), None);
    }

    #[test]
    fn multi_record_chain_builds_verifies_and_resumes_from_checkpoint() {
        let mut builder = AuditChainBuilder::new();
        let mut verifier = AuditChainVerifier::new();
        assert_eq!(builder.next_seq(), 0);
        assert_eq!(builder.prev_hash(), AUDIT_GENESIS_HASH);
        assert_eq!(verifier.next_seq(), 0);
        assert_eq!(verifier.expected_prev_hash(), AUDIT_GENESIS_HASH);

        let mut wires = Vec::new();
        let mut digests = Vec::new();
        let mut records = Vec::new();
        for (i, kind) in ALL_KINDS.into_iter().enumerate() {
            let ev = sample_event(kind, i as u64);
            let (rec, wire, digest) = builder.push(&ev).unwrap();
            assert_eq!(rec.seq, i as u64);
            let entry = verifier.verify_wire(&wire).unwrap();
            assert_eq!(entry.seq, i as u64);
            assert_eq!(entry.prev_hash, rec.prev_hash);
            assert_eq!(entry.event_hash, ev.event_hash().unwrap());
            assert_eq!(entry.record_digest, digest);
            assert_eq!(entry.event, ev);
            records.push(rec);
            wires.push(wire);
            digests.push(digest);
        }
        assert_eq!(builder.next_seq(), 8);
        assert_eq!(verifier.next_seq(), 8);
        assert_eq!(builder.prev_hash(), digests[7]);
        assert_eq!(verifier.expected_prev_hash(), digests[7]);

        let mut resumed_verifier = AuditChainVerifier::from_checkpoint(4, digests[3]);
        for i in 4..8 {
            let entry = resumed_verifier
                .verify_decoded(&records[i], digests[i])
                .unwrap();
            assert_eq!(entry.seq, i as u64);
            assert_eq!(entry.record_digest, digests[i]);
        }
        assert_eq!(resumed_verifier.next_seq(), 8);
        assert_eq!(resumed_verifier.expected_prev_hash(), digests[7]);

        let mut resumed_builder = AuditChainBuilder::from_checkpoint(8, digests[7]);
        let ev9 = sample_event(AuditEventKind::BossKill, 99);
        let (_, wire9, digest9) = resumed_builder.push(&ev9).unwrap();
        let entry9 = resumed_verifier.verify_wire(&wire9).unwrap();
        assert_eq!(entry9.seq, 8);
        assert_eq!(entry9.prev_hash, digests[7]);
        assert_eq!(entry9.record_digest, digest9);
        assert_eq!(entry9.event, ev9);
    }

    #[test]
    fn rejects_seq_gaps_replays_broken_prev_hash_and_tamper_without_mutating_state() {
        let mut builder = AuditChainBuilder::new();
        let (_, wire0, digest0) = builder
            .push(&sample_event(AuditEventKind::SeatJoin, 0))
            .unwrap();
        let (_, wire1, digest1) = builder
            .push(&sample_event(AuditEventKind::ItemDrop, 1))
            .unwrap();
        let (_, wire2, _) = builder
            .push(&sample_event(AuditEventKind::SeatLeave, 2))
            .unwrap();

        let mut verifier = AuditChainVerifier::new();
        let err = verifier.verify_wire(&wire1).unwrap_err();
        assert_eq!(
            err,
            AuditChainError::SeqMismatch {
                expected: 0,
                got: 1
            }
        );
        assert_eq!(verifier.next_seq(), 0);
        assert_eq!(verifier.expected_prev_hash(), AUDIT_GENESIS_HASH);

        verifier.verify_wire(&wire0).unwrap();
        assert_eq!(verifier.next_seq(), 1);
        assert_eq!(verifier.expected_prev_hash(), digest0);

        let replay_err = verifier.verify_wire(&wire0).unwrap_err();
        assert_eq!(
            replay_err,
            AuditChainError::SeqMismatch {
                expected: 1,
                got: 0
            }
        );
        assert_eq!(verifier.next_seq(), 1);
        assert_eq!(verifier.expected_prev_hash(), digest0);

        let gap_err = verifier.verify_wire(&wire2).unwrap_err();
        assert_eq!(
            gap_err,
            AuditChainError::SeqMismatch {
                expected: 1,
                got: 2
            }
        );
        assert_eq!(verifier.next_seq(), 1);

        let bad_prev = JournalRecord {
            seq: 1,
            prev_hash: [0xEE; 32],
            payload: sample_event(AuditEventKind::XpGain, 1)
                .encode_payload()
                .unwrap(),
        };
        let bad_prev_wire = bad_prev.encode().unwrap();
        let prev_err = verifier.verify_wire(&bad_prev_wire).unwrap_err();
        assert_eq!(prev_err, AuditChainError::PrevHashMismatch { seq: 1 });
        assert_eq!(verifier.next_seq(), 1);
        assert_eq!(verifier.expected_prev_hash(), digest0);

        let mut tampered_wire = wire1.clone();
        tampered_wire[12] ^= 0x01;
        assert!(matches!(
            verifier.verify_wire(&tampered_wire),
            Err(AuditChainError::Wire(LinkError::Protocol(_)))
        ));
        assert_eq!(verifier.next_seq(), 1);
        assert_eq!(verifier.expected_prev_hash(), digest0);

        let bad_payload_rec = JournalRecord {
            seq: 1,
            prev_hash: digest0,
            payload: vec![99, 1, 0, 0],
        };
        let bad_payload_wire = bad_payload_rec.encode().unwrap();
        assert!(matches!(
            verifier.verify_wire(&bad_payload_wire),
            Err(AuditChainError::InvalidPayload { seq: 1, .. })
        ));
        assert_eq!(verifier.next_seq(), 1);
        assert_eq!(verifier.expected_prev_hash(), digest0);

        let verified1 = verifier.verify_wire(&wire1).unwrap();
        assert_eq!(verified1.record_digest, digest1);
        assert_eq!(verifier.next_seq(), 2);
        assert_eq!(verifier.expected_prev_hash(), digest1);
    }

    #[test]
    fn rejects_invalid_event_fields_and_malformed_payloads() {
        let base = sample_event(AuditEventKind::ItemTrade, 7);

        let mut bad_version = base.clone();
        bad_version.version = 2;
        assert!(matches!(
            bad_version.encode_payload(),
            Err(LinkError::Protocol(_))
        ));

        let mut long_char = base.clone();
        long_char.character = "a".repeat(MAX_AUDIT_CHARACTER_LEN + 1);
        assert!(matches!(
            long_char.encode_payload(),
            Err(LinkError::Protocol(_))
        ));

        let mut max_char = base.clone();
        max_char.character = "a".repeat(MAX_AUDIT_CHARACTER_LEN);
        assert_eq!(
            AuditEvent::decode_payload(&max_char.encode_payload().unwrap()).unwrap(),
            max_char
        );

        for bad_c in ["Hero\0", "Hero\n", "Hero\r", "Hero\t", "Hero\x7f"] {
            let mut ctrl = base.clone();
            ctrl.character = bad_c.into();
            assert!(
                matches!(ctrl.encode_payload(), Err(LinkError::Protocol(_))),
                "char {bad_c:?}"
            );
        }

        let mut long_detail = base.clone();
        long_detail.detail = vec![1; MAX_AUDIT_DETAIL_LEN + 1];
        assert!(matches!(
            long_detail.encode_payload(),
            Err(LinkError::Protocol(_))
        ));

        let mut max_detail = base.clone();
        max_detail.detail = vec![2; MAX_AUDIT_DETAIL_LEN];
        assert_eq!(
            AuditEvent::decode_payload(&max_detail.encode_payload().unwrap()).unwrap(),
            max_detail
        );

        let good = base.encode_payload().unwrap();
        for cut in 0..good.len() {
            assert!(matches!(
                AuditEvent::decode_payload(&good[..cut]),
                Err(LinkError::Protocol(_))
            ));
        }

        let mut trailing = good.clone();
        trailing.push(0);
        assert!(matches!(
            AuditEvent::decode_payload(&trailing),
            Err(LinkError::Protocol(_))
        ));

        let mut raw_bad_ver = good.clone();
        raw_bad_ver[0] = 0;
        assert!(matches!(
            AuditEvent::decode_payload(&raw_bad_ver),
            Err(LinkError::Protocol(_))
        ));

        let mut raw_bad_kind = good.clone();
        raw_bad_kind[1] = 0;
        assert!(matches!(
            AuditEvent::decode_payload(&raw_bad_kind),
            Err(LinkError::Protocol(_))
        ));

        let mut raw_bad_char = good.clone();
        let char_offset = 1 + 1 + 8 + 8 + 8 + 16 + 1;
        raw_bad_char[char_offset] = 0;
        assert!(matches!(
            AuditEvent::decode_payload(&raw_bad_char),
            Err(LinkError::Protocol(_))
        ));
        raw_bad_char[char_offset] = 0xFF;
        assert!(matches!(
            AuditEvent::decode_payload(&raw_bad_char),
            Err(LinkError::Protocol(_))
        ));

        let mut raw_oversize_char = Writer::new();
        raw_oversize_char.u8(AUDIT_PAYLOAD_VERSION);
        raw_oversize_char.u8(AuditEventKind::ItemDrop.code());
        raw_oversize_char.u64(1);
        raw_oversize_char.u64(2);
        raw_oversize_char.u64(3);
        raw_oversize_char.raw(&[0; 16]);
        raw_oversize_char.u8((MAX_AUDIT_CHARACTER_LEN + 1) as u8);
        raw_oversize_char.raw(&[b'x'; MAX_AUDIT_CHARACTER_LEN + 1]);
        raw_oversize_char.u64(0);
        raw_oversize_char.u64(0);
        raw_oversize_char.u16(0);
        assert!(matches!(
            AuditEvent::decode_payload(&raw_oversize_char.into_inner()),
            Err(LinkError::Protocol(_))
        ));

        let mut raw_oversize_detail = Writer::new();
        raw_oversize_detail.u8(AUDIT_PAYLOAD_VERSION);
        raw_oversize_detail.u8(AuditEventKind::ItemDrop.code());
        raw_oversize_detail.u64(1);
        raw_oversize_detail.u64(2);
        raw_oversize_detail.u64(3);
        raw_oversize_detail.raw(&[0; 16]);
        raw_oversize_detail.u8(0);
        raw_oversize_detail.u64(0);
        raw_oversize_detail.u64(0);
        raw_oversize_detail.u16((MAX_AUDIT_DETAIL_LEN + 1) as u16);
        raw_oversize_detail.raw(&[0xAA; MAX_AUDIT_DETAIL_LEN + 1]);
        assert!(matches!(
            AuditEvent::decode_payload(&raw_oversize_detail.into_inner()),
            Err(LinkError::Protocol(_))
        ));
    }

    #[test]
    fn u64_max_sequence_overflow_is_guarded_without_mutating_state() {
        let ev = sample_event(AuditEventKind::GoldDelta, 1);
        let mut builder = AuditChainBuilder::from_checkpoint(u64::MAX - 1, [0x11; 32]);
        let (_, wire_last_ok, digest_last_ok) = builder.push(&ev).unwrap();
        assert_eq!(builder.next_seq(), u64::MAX);
        assert_eq!(builder.prev_hash(), digest_last_ok);

        assert!(matches!(builder.push(&ev), Err(LinkError::Protocol(_))));
        assert_eq!(builder.next_seq(), u64::MAX);
        assert_eq!(builder.prev_hash(), digest_last_ok);

        let mut verifier = AuditChainVerifier::from_checkpoint(u64::MAX - 1, [0x11; 32]);
        let entry = verifier.verify_wire(&wire_last_ok).unwrap();
        assert_eq!(entry.seq, u64::MAX - 1);
        assert_eq!(verifier.next_seq(), u64::MAX);
        assert_eq!(verifier.expected_prev_hash(), digest_last_ok);

        let forged_max = JournalRecord {
            seq: u64::MAX,
            prev_hash: digest_last_ok,
            payload: ev.encode_payload().unwrap(),
        };
        let forged_wire = forged_max.encode().unwrap();
        assert!(matches!(
            verifier.verify_wire(&forged_wire),
            Err(AuditChainError::Wire(LinkError::Protocol(_)))
        ));
        assert_eq!(verifier.next_seq(), u64::MAX);
        assert_eq!(verifier.expected_prev_hash(), digest_last_ok);
    }

    #[test]
    fn builder_does_not_advance_when_event_encoding_fails() {
        let mut builder = AuditChainBuilder::new();
        let mut bad = AuditEvent::new(AuditEventKind::ItemDrop, 10, 20);
        bad.version = 0;
        assert!(matches!(builder.push(&bad), Err(LinkError::Protocol(_))));
        assert_eq!(builder.next_seq(), 0);
        assert_eq!(builder.prev_hash(), AUDIT_GENESIS_HASH);
    }

    #[test]
    fn audit_chain_error_display_and_source() {
        let wire_err = AuditChainError::Wire(LinkError::Protocol("bad"));
        assert!(wire_err.to_string().contains("bad"));
        assert!(std::error::Error::source(&wire_err).is_some());

        let seq_err = AuditChainError::SeqMismatch {
            expected: 2,
            got: 5,
        };
        assert!(seq_err.to_string().contains("expected 2, got 5"));
        assert!(std::error::Error::source(&seq_err).is_none());

        let prev_err = AuditChainError::PrevHashMismatch { seq: 3 };
        assert!(prev_err.to_string().contains("3"));
        assert!(std::error::Error::source(&prev_err).is_none());

        let payload_err = AuditChainError::InvalidPayload {
            seq: 4,
            error: LinkError::Protocol("truncated"),
        };
        assert!(payload_err.to_string().contains("4"));
        assert!(std::error::Error::source(&payload_err).is_some());
    }
}
