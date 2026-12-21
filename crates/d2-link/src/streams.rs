//! Uni-stream records: save groups (`D2SG`), seat records (`D2SR`) and journal records (`D2JR`), spec §3.4, §3.6, §R4.

use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::wire::{Reader, Writer, invalid, wire_enum};
use crate::{
    LinkResult, MAGIC_JOURNAL, MAGIC_SAVE_GROUP, MAGIC_SEAT_RECORD, MAX_IMAGE_LEN, MAX_JOURNAL_LEN,
    MAX_SAVE_GROUP_LEN, MAX_SEAT_RECORD_LEN, ZERO_GROUP_ID,
};

pub const STREAM_RECORD_VERSION: u8 = 1;
pub const DIGEST_LEN: usize = 32;
pub const MAX_SAVE_SEATS: usize = 8;
pub const MAX_GROUND_ANNEX_ENTRIES: usize = 2048;

const TEST_GROUP_FLAG_GROUND_ANNEX: u8 = 0x01;
pub const SEAT_FLAG_FINAL: u8 = 0x01;
pub const SEAT_FLAG_SALE: u8 = 0x02;
const SEAT_FLAGS_KNOWN: u8 = SEAT_FLAG_FINAL | SEAT_FLAG_SALE;
const SEAT_RECORD_FLAG_STASH: u8 = 0x01;
const HEADER_LEN: usize = 8;

fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// Appends `sha256(body)` and returns the sealed record with that digest.
fn seal(body: Writer, max_len: usize) -> LinkResult<(Vec<u8>, [u8; 32])> {
    let mut bytes = body.into_inner();
    if bytes.len() + DIGEST_LEN > max_len {
        return invalid("record exceeds its size limit");
    }
    let digest = sha256(&bytes);
    bytes.extend_from_slice(&digest);
    Ok((bytes, digest))
}

/// Checks size and the trailing digest in constant time; returns the body and the digest.
fn unseal(bytes: &[u8], max_len: usize) -> LinkResult<(&[u8], [u8; 32])> {
    if bytes.len() > max_len {
        return invalid("record exceeds its size limit");
    }
    if bytes.len() < HEADER_LEN + DIGEST_LEN {
        return invalid("record is shorter than its header and digest");
    }
    let (body, trailer) = bytes.split_at(bytes.len() - DIGEST_LEN);
    let digest = sha256(body);
    if !bool::from(digest.ct_eq(trailer)) {
        return invalid("record digest mismatch");
    }
    Ok((body, digest))
}

fn put_header(w: &mut Writer, magic: &[u8; 4], flags: u8) {
    w.raw(magic);
    w.u8(STREAM_RECORD_VERSION);
    w.u8(flags);
    w.u16(0);
}

/// Reads and checks magic, version and reserved bytes; returns the flags byte.
fn get_header(r: &mut Reader<'_>, magic: &[u8; 4]) -> LinkResult<u8> {
    if &r.array::<4>()? != magic {
        return invalid("wrong record magic");
    }
    if r.u8()? != STREAM_RECORD_VERSION {
        return invalid("unsupported record version");
    }
    let flags = r.u8()?;
    if r.u16()? != 0 {
        return invalid("reserved header bytes are not zero");
    }
    Ok(flags)
}

fn check_image(image: &[u8]) -> LinkResult<()> {
    if image.len() > MAX_IMAGE_LEN {
        return invalid("image exceeds 1 MiB");
    }
    Ok(())
}

fn put_image(w: &mut Writer, image: &[u8]) -> LinkResult<()> {
    check_image(image)?;
    w.bytes32(image, MAX_IMAGE_LEN)
}

fn get_image(r: &mut Reader<'_>) -> LinkResult<Vec<u8>> {
    Ok(r.bytes32(MAX_IMAGE_LEN)?.to_vec())
}

wire_enum! {
    /// Why a save group was captured.
    pub enum SaveReason {
        Periodic = 0,
        Leave = 1,
        Close = 2,
        Shutdown = 3,
        Death = 4,
        Trade = 5,
        ItemMove = 6,
        Stash = 7,
        Sale = 8,
        Cleanup = 9,
        Migrate = 10,
    }
}

/// A stash image and the base revision and digest it was derived from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StashImage {
    pub base_rev: u64,
    pub base_sha256: [u8; 32],
    pub image: Vec<u8>,
}

/// A Stone-of-Jordan sale riding on a seat's save.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SaleBlock {
    pub sale_id: [u8; 16],
    pub count: u32,
}

/// One seat's capture inside a group.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeatSave {
    pub lease_id: u64,
    pub lease_epoch: u64,
    pub save_seq: u64,
    /// The membership generation the seat attached at; zero only for a seat that has not attached.
    pub attached_mgen: u64,
    pub is_final: bool,
    pub base_char_rev: u64,
    pub base_char_sha256: [u8; 32],
    pub char_image: Vec<u8>,
    pub stash: Option<StashImage>,
    pub sale: Option<SaleBlock>,
}

impl SeatSave {
    fn flags(&self) -> u8 {
        let mut flags = 0;
        if self.is_final {
            flags |= SEAT_FLAG_FINAL;
        }
        if self.sale.is_some() {
            flags |= SEAT_FLAG_SALE;
        }
        flags
    }
}

/// A test-only ground item listed at the capture barrier (§R4.10).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GroundItemEntry {
    pub serial: u64,
    pub dropped_by_lease: u64,
    pub tick: u64,
}

/// One chained, immutable per-game capture (`D2SG` v1).
///
/// The wire carries a seat's stash block exactly when the lease requires a stash; the decoder is told which.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SaveGroup {
    pub incarnation: [u8; 16],
    pub game_uid: u64,
    pub mgen: u64,
    pub group_seq: u64,
    pub prev_group_id: [u8; 16],
    pub group_id: [u8; 16],
    pub reason: SaveReason,
    pub seats: Vec<SeatSave>,
}

impl SaveGroup {
    /// Every invariant both ends enforce.
    pub fn validate(&self) -> LinkResult<()> {
        if self.group_id == ZERO_GROUP_ID {
            return invalid("group_id is zero");
        }
        if self.group_seq == 0 {
            return invalid("group_seq is zero");
        }
        if (self.group_seq == 1) != (self.prev_group_id == ZERO_GROUP_ID) {
            return invalid("genesis rule: group_seq 1 and a zero prev_group_id must coincide");
        }
        if !(1..=MAX_SAVE_SEATS).contains(&self.seats.len()) {
            return invalid("seat_count outside 1..=8");
        }
        for (i, seat) in self.seats.iter().enumerate() {
            if self.seats[..i]
                .iter()
                .any(|prior| prior.lease_id == seat.lease_id)
            {
                return invalid("duplicate lease in group");
            }
            if seat.save_seq == 0 {
                return invalid("save_seq is zero");
            }
            if seat.is_final && seat.attached_mgen == 0 {
                return invalid("final seat has attached_mgen zero");
            }
            if seat.attached_mgen > self.mgen {
                return invalid("attached_mgen is above the group mgen");
            }
            check_image(&seat.char_image)?;
            if let Some(stash) = &seat.stash {
                check_image(&stash.image)?;
            }
        }
        Ok(())
    }

    fn write_body(&self, annex: Option<&[GroundItemEntry]>) -> LinkResult<Writer> {
        let mut w = Writer::new();
        put_header(
            &mut w,
            &MAGIC_SAVE_GROUP,
            if annex.is_some() {
                TEST_GROUP_FLAG_GROUND_ANNEX
            } else {
                0
            },
        );
        w.raw(&self.incarnation);
        w.u64(self.game_uid);
        w.u64(self.mgen);
        w.u64(self.group_seq);
        w.raw(&self.prev_group_id);
        w.raw(&self.group_id);
        w.u8(self.reason.code());
        w.u8(u8::try_from(self.seats.len()).or_else(|_| invalid("seat_count outside 1..=8"))?);
        for seat in &self.seats {
            w.u64(seat.lease_id);
            w.u64(seat.lease_epoch);
            w.u64(seat.save_seq);
            w.u64(seat.attached_mgen);
            w.u8(seat.flags());
            w.u64(seat.base_char_rev);
            w.raw(&seat.base_char_sha256);
            put_image(&mut w, &seat.char_image)?;
            if let Some(stash) = &seat.stash {
                w.u64(stash.base_rev);
                w.raw(&stash.base_sha256);
                put_image(&mut w, &stash.image)?;
            }
            if let Some(sale) = &seat.sale {
                w.raw(&sale.sale_id);
                w.u32(sale.count);
            }
        }
        if let Some(annex) = annex {
            if annex.len() > MAX_GROUND_ANNEX_ENTRIES {
                return invalid("ground annex is too long");
            }
            w.u32(u32::try_from(annex.len()).or_else(|_| invalid("ground annex is too long"))?);
            for entry in annex {
                w.u64(entry.serial);
                w.u64(entry.dropped_by_lease);
                w.u64(entry.tick);
            }
        }
        Ok(w)
    }

    /// The wire bytes and their trailing `sha256` (the group's `payload_sha256`).
    pub fn encode_with_digest(&self) -> LinkResult<(Vec<u8>, [u8; 32])> {
        self.validate()?;
        seal(self.write_body(None)?, MAX_SAVE_GROUP_LEN)
    }

    pub fn encode(&self) -> LinkResult<Vec<u8>> {
        Ok(self.encode_with_digest()?.0)
    }

    /// Test-only (§R4.10): the group with the ground-item annex and the header bit that announces it.
    pub fn encode_with_test_ground_annex(
        &self,
        ground_annex: &[GroundItemEntry],
    ) -> LinkResult<(Vec<u8>, [u8; 32])> {
        self.validate()?;
        seal(self.write_body(Some(ground_annex))?, MAX_SAVE_GROUP_LEN)
    }

    fn decode_inner<F>(
        bytes: &[u8],
        allow_annex: bool,
        mut requires_stash: F,
    ) -> LinkResult<(Self, Vec<GroundItemEntry>, [u8; 32])>
    where
        F: FnMut(u64) -> LinkResult<bool>,
    {
        let (body, digest) = unseal(bytes, MAX_SAVE_GROUP_LEN)?;
        let mut r = Reader::new(body);
        let flags = get_header(&mut r, &MAGIC_SAVE_GROUP)?;
        let has_annex = match flags {
            0 => false,
            TEST_GROUP_FLAG_GROUND_ANNEX if allow_annex => true,
            _ => return invalid("unknown group flag bits"),
        };
        let incarnation = r.array()?;
        let game_uid = r.u64()?;
        let mgen = r.u64()?;
        let group_seq = r.u64()?;
        let prev_group_id = r.array()?;
        let group_id = r.array()?;
        let reason = SaveReason::from_code(r.u8()?)?;
        let seat_count = usize::from(r.u8()?);
        if !(1..=MAX_SAVE_SEATS).contains(&seat_count) {
            return invalid("seat_count outside 1..=8");
        }
        let seats = r.list(seat_count, |r| {
            let lease_id = r.u64()?;
            let lease_epoch = r.u64()?;
            let save_seq = r.u64()?;
            let attached_mgen = r.u64()?;
            let seat_flags = r.u8()?;
            if seat_flags & !SEAT_FLAGS_KNOWN != 0 {
                return invalid("unknown seat flag bits");
            }
            let base_char_rev = r.u64()?;
            let base_char_sha256 = r.array()?;
            let char_image = get_image(r)?;
            let stash = if requires_stash(lease_id)? {
                Some(StashImage {
                    base_rev: r.u64()?,
                    base_sha256: r.array()?,
                    image: get_image(r)?,
                })
            } else {
                None
            };
            let sale = if seat_flags & SEAT_FLAG_SALE != 0 {
                Some(SaleBlock {
                    sale_id: r.array()?,
                    count: r.u32()?,
                })
            } else {
                None
            };
            Ok(SeatSave {
                lease_id,
                lease_epoch,
                save_seq,
                attached_mgen,
                is_final: seat_flags & SEAT_FLAG_FINAL != 0,
                base_char_rev,
                base_char_sha256,
                char_image,
                stash,
                sale,
            })
        })?;
        let annex = if has_annex {
            let n = usize::try_from(r.u32()?).or_else(|_| invalid("ground annex is too long"))?;
            if n > MAX_GROUND_ANNEX_ENTRIES {
                return invalid("ground annex is too long");
            }
            r.list(n, |r| {
                Ok(GroundItemEntry {
                    serial: r.u64()?,
                    dropped_by_lease: r.u64()?,
                    tick: r.u64()?,
                })
            })?
        } else {
            Vec::new()
        };
        r.finish()?;
        let group = Self {
            incarnation,
            game_uid,
            mgen,
            group_seq,
            prev_group_id,
            group_id,
            reason,
            seats,
        };
        group.validate()?;
        Ok((group, annex, digest))
    }

    /// Decodes and validates `bytes`, returning the group and the verified trailing `sha256`.
    ///
    /// `requires_stash(lease_id)` says whether that seat's stash block is on the wire.
    pub fn decode_with_digest<F>(bytes: &[u8], requires_stash: F) -> LinkResult<(Self, [u8; 32])>
    where
        F: FnMut(u64) -> LinkResult<bool>,
    {
        let (group, _, digest) = Self::decode_inner(bytes, false, requires_stash)?;
        Ok((group, digest))
    }

    pub fn decode<F>(bytes: &[u8], requires_stash: F) -> LinkResult<Self>
    where
        F: FnMut(u64) -> LinkResult<bool>,
    {
        Ok(Self::decode_with_digest(bytes, requires_stash)?.0)
    }

    /// Test-only (§R4.10): like `decode_with_digest`, but also accepts and returns the ground-item annex.
    pub fn decode_with_test_ground_annex<F>(
        bytes: &[u8],
        requires_stash: F,
    ) -> LinkResult<(Self, Vec<GroundItemEntry>, [u8; 32])>
    where
        F: FnMut(u64) -> LinkResult<bool>,
    {
        Self::decode_inner(bytes, true, requires_stash)
    }
}

/// A character (and optional stash) image the hub sends with a seat offer (`D2SR` v1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeatRecord {
    pub lease_id: u64,
    pub lease_epoch: u64,
    pub game_uid: u64,
    pub char_rev: u64,
    pub char_sha256: [u8; 32],
    pub char_image: Vec<u8>,
    /// `(stash_rev, stash_sha256, stash_image)`.
    pub stash: Option<(u64, [u8; 32], Vec<u8>)>,
}

impl SeatRecord {
    pub fn encode_with_digest(&self) -> LinkResult<(Vec<u8>, [u8; 32])> {
        let mut w = Writer::new();
        put_header(
            &mut w,
            &MAGIC_SEAT_RECORD,
            if self.stash.is_some() {
                SEAT_RECORD_FLAG_STASH
            } else {
                0
            },
        );
        w.u64(self.lease_id);
        w.u64(self.lease_epoch);
        w.u64(self.game_uid);
        w.u64(self.char_rev);
        w.raw(&self.char_sha256);
        put_image(&mut w, &self.char_image)?;
        if let Some((rev, sha256, image)) = &self.stash {
            w.u64(*rev);
            w.raw(sha256);
            put_image(&mut w, image)?;
        }
        seal(w, MAX_SEAT_RECORD_LEN)
    }

    pub fn encode(&self) -> LinkResult<Vec<u8>> {
        Ok(self.encode_with_digest()?.0)
    }

    pub fn decode_with_digest(bytes: &[u8]) -> LinkResult<(Self, [u8; 32])> {
        let (body, digest) = unseal(bytes, MAX_SEAT_RECORD_LEN)?;
        let mut r = Reader::new(body);
        let flags = get_header(&mut r, &MAGIC_SEAT_RECORD)?;
        if flags & !SEAT_RECORD_FLAG_STASH != 0 {
            return invalid("unknown seat record flag bits");
        }
        let lease_id = r.u64()?;
        let lease_epoch = r.u64()?;
        let game_uid = r.u64()?;
        let char_rev = r.u64()?;
        let char_sha256 = r.array()?;
        let char_image = get_image(&mut r)?;
        let stash = if flags & SEAT_RECORD_FLAG_STASH != 0 {
            Some((r.u64()?, r.array()?, get_image(&mut r)?))
        } else {
            None
        };
        r.finish()?;
        Ok((
            Self {
                lease_id,
                lease_epoch,
                game_uid,
                char_rev,
                char_sha256,
                char_image,
                stash,
            },
            digest,
        ))
    }

    pub fn decode(bytes: &[u8]) -> LinkResult<Self> {
        Ok(Self::decode_with_digest(bytes)?.0)
    }
}

/// One hash-chained entry of the node's optional journal stream (`D2JR` v1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JournalRecord {
    pub seq: u64,
    pub prev_hash: [u8; 32],
    pub payload: Vec<u8>,
}

impl JournalRecord {
    /// The wire bytes and their trailing `sha256`, which is the next record's `prev_hash`.
    pub fn encode_with_digest(&self) -> LinkResult<(Vec<u8>, [u8; 32])> {
        let mut w = Writer::new();
        put_header(&mut w, &MAGIC_JOURNAL, 0);
        w.u64(self.seq);
        w.raw(&self.prev_hash);
        w.bytes32(&self.payload, MAX_JOURNAL_LEN)?;
        seal(w, MAX_JOURNAL_LEN)
    }

    pub fn encode(&self) -> LinkResult<Vec<u8>> {
        Ok(self.encode_with_digest()?.0)
    }

    pub fn decode_with_digest(bytes: &[u8]) -> LinkResult<(Self, [u8; 32])> {
        let (body, digest) = unseal(bytes, MAX_JOURNAL_LEN)?;
        let mut r = Reader::new(body);
        if get_header(&mut r, &MAGIC_JOURNAL)? != 0 {
            return invalid("journal flags are not zero");
        }
        let seq = r.u64()?;
        let prev_hash = r.array()?;
        let payload = r.bytes32(MAX_JOURNAL_LEN)?.to_vec();
        r.finish()?;
        Ok((
            Self {
                seq,
                prev_hash,
                payload,
            },
            digest,
        ))
    }

    pub fn decode(bytes: &[u8]) -> LinkResult<Self> {
        Ok(Self::decode_with_digest(bytes)?.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::LinkError;

    fn seat(lease: u64) -> SeatSave {
        SeatSave {
            lease_id: lease,
            lease_epoch: 3,
            save_seq: 1,
            attached_mgen: 2,
            is_final: false,
            base_char_rev: 9,
            base_char_sha256: [0x11; 32],
            char_image: vec![0xC0; 300],
            stash: None,
            sale: None,
        }
    }

    fn group() -> SaveGroup {
        SaveGroup {
            incarnation: [5; 16],
            game_uid: 42,
            mgen: 4,
            group_seq: 1,
            prev_group_id: ZERO_GROUP_ID,
            group_id: [7; 16],
            reason: SaveReason::Periodic,
            seats: vec![seat(100)],
        }
    }

    fn full_group() -> SaveGroup {
        let mut g = group();
        g.group_seq = 5;
        g.prev_group_id = [6; 16];
        g.reason = SaveReason::Sale;
        g.seats = vec![seat(1), seat(2), seat(3)];
        g.seats[0].stash = Some(StashImage {
            base_rev: 4,
            base_sha256: [0x22; 32],
            image: vec![0x5A; 77],
        });
        g.seats[1].sale = Some(SaleBlock {
            sale_id: [9; 16],
            count: 3,
        });
        g.seats[1].is_final = true;
        g.seats[2].stash = Some(StashImage {
            base_rev: 8,
            base_sha256: [0x33; 32],
            image: vec![],
        });
        g.seats[2].sale = Some(SaleBlock {
            sale_id: [8; 16],
            count: 1,
        });
        g
    }

    /// The lease-context lookup a hub or node would supply: a stash block exactly for seats that carry one.
    fn needs_stash(g: &SaveGroup) -> impl FnMut(u64) -> LinkResult<bool> + use<> {
        let ids: Vec<u64> = g
            .seats
            .iter()
            .filter(|s| s.stash.is_some())
            .map(|s| s.lease_id)
            .collect();
        move |lease| Ok(ids.contains(&lease))
    }

    fn no_stash(_: u64) -> LinkResult<bool> {
        Ok(false)
    }

    fn is_protocol<T: std::fmt::Debug>(r: LinkResult<T>) -> bool {
        matches!(r, Err(LinkError::Protocol(_)))
    }

    fn raw(g: &SaveGroup) -> Vec<u8> {
        seal(g.write_body(None).unwrap(), MAX_SAVE_GROUP_LEN)
            .unwrap()
            .0
    }

    /// Replaces the body (everything but the trailer) and re-seals it with a valid digest.
    fn resealed(bytes: &[u8], edit: impl Fn(&mut Vec<u8>)) -> Vec<u8> {
        let mut body = bytes[..bytes.len() - 32].to_vec();
        edit(&mut body);
        let digest = sha256(&body);
        body.extend_from_slice(&digest);
        body
    }

    const GROUP_HEADER_AND_IDS_LEN: usize = 8 + 16 + 8 + 8 + 8 + 16 + 16 + 1 + 1;
    const FIRST_SEAT_FLAGS_AT: usize = GROUP_HEADER_AND_IDS_LEN + 8 + 8 + 8 + 8;

    fn golden_prefix() -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(b"D2SG\x01\x00\x00\x00");
        b.extend_from_slice(&[5; 16]);
        b.extend_from_slice(&42u64.to_le_bytes());
        b.extend_from_slice(&4u64.to_le_bytes());
        b.extend_from_slice(&1u64.to_le_bytes());
        b.extend_from_slice(&[0; 16]);
        b.extend_from_slice(&[7; 16]);
        b.extend_from_slice(&[0, 1]);
        b
    }

    fn golden_sealed(mut body: Vec<u8>) -> Vec<u8> {
        let digest = sha256(&body);
        body.extend_from_slice(&digest);
        body
    }

    #[test]
    fn golden_vector_without_stash() {
        let mut expected = golden_prefix();
        expected.extend_from_slice(&100u64.to_le_bytes());
        expected.extend_from_slice(&3u64.to_le_bytes());
        expected.extend_from_slice(&1u64.to_le_bytes());
        expected.extend_from_slice(&2u64.to_le_bytes());
        expected.push(0x00);
        expected.extend_from_slice(&9u64.to_le_bytes());
        expected.extend_from_slice(&[0x11; 32]);
        expected.extend_from_slice(&3u32.to_le_bytes());
        expected.extend_from_slice(&[0xC0, 0x01, 0x02]);
        let expected = golden_sealed(expected);
        assert_eq!(&expected[..8], b"D2SG\x01\x00\x00\x00");
        assert_eq!(expected[FIRST_SEAT_FLAGS_AT], 0x00);
        assert_eq!(expected.len(), 82 + 80 + 32);
        let mut g = group();
        g.seats[0].char_image = vec![0xC0, 0x01, 0x02];
        let (bytes, digest) = g.encode_with_digest().unwrap();
        assert_eq!(bytes, expected);
        assert_eq!(&digest, &expected[expected.len() - 32..]);
        assert_eq!(SaveGroup::decode(&expected, no_stash).unwrap(), g);
        assert!(is_protocol(SaveGroup::decode(&expected, |_| Ok(true))));
    }

    #[test]
    fn golden_vector_with_stash_final_and_sale() {
        let mut expected = golden_prefix();
        expected.extend_from_slice(&100u64.to_le_bytes());
        expected.extend_from_slice(&3u64.to_le_bytes());
        expected.extend_from_slice(&1u64.to_le_bytes());
        expected.extend_from_slice(&2u64.to_le_bytes());
        expected.push(0x03);
        expected.extend_from_slice(&9u64.to_le_bytes());
        expected.extend_from_slice(&[0x11; 32]);
        expected.extend_from_slice(&3u32.to_le_bytes());
        expected.extend_from_slice(&[0xC0, 0x01, 0x02]);
        expected.extend_from_slice(&6u64.to_le_bytes());
        expected.extend_from_slice(&[0x22; 32]);
        expected.extend_from_slice(&2u32.to_le_bytes());
        expected.extend_from_slice(&[0x5A, 0x5B]);
        expected.extend_from_slice(&[0x44; 16]);
        expected.extend_from_slice(&7u32.to_le_bytes());
        let expected = golden_sealed(expected);
        assert_eq!(&expected[..8], b"D2SG\x01\x00\x00\x00");
        assert_eq!(expected[FIRST_SEAT_FLAGS_AT], 0x03);
        let mut g = group();
        g.seats[0].is_final = true;
        g.seats[0].char_image = vec![0xC0, 0x01, 0x02];
        g.seats[0].stash = Some(StashImage {
            base_rev: 6,
            base_sha256: [0x22; 32],
            image: vec![0x5A, 0x5B],
        });
        g.seats[0].sale = Some(SaleBlock {
            sale_id: [0x44; 16],
            count: 7,
        });
        let (bytes, digest) = g.encode_with_digest().unwrap();
        assert_eq!(bytes, expected);
        assert_eq!(&digest, &expected[expected.len() - 32..]);
        assert_eq!(bytes[5], 0);
        assert_eq!(bytes[FIRST_SEAT_FLAGS_AT] & 0x04, 0);
        let (back, back_digest) =
            SaveGroup::decode_with_digest(&expected, |lease| Ok(lease == 100)).unwrap();
        assert_eq!(back, g);
        assert_eq!(back_digest, digest);
        assert!(is_protocol(SaveGroup::decode(&expected, no_stash)));
    }

    #[test]
    fn save_group_round_trips_with_and_without_optional_blocks() {
        for g in [group(), full_group()] {
            let (bytes, digest) = g.encode_with_digest().unwrap();
            assert_eq!(&bytes[..8], b"D2SG\x01\x00\x00\x00");
            assert_eq!(&bytes[bytes.len() - 32..], &digest);
            assert_eq!(digest, sha256(&bytes[..bytes.len() - 32]));
            let (back, back_digest) =
                SaveGroup::decode_with_digest(&bytes, needs_stash(&g)).unwrap();
            assert_eq!(back, g);
            assert_eq!(back_digest, digest);
            assert_eq!(SaveGroup::decode(&bytes, needs_stash(&g)).unwrap(), g);
        }
    }

    #[test]
    fn the_stash_block_follows_the_lease_context_not_a_wire_flag() {
        let g = full_group();
        let bytes = g.encode().unwrap();
        assert!(is_protocol(SaveGroup::decode(&bytes, no_stash)));
        assert!(is_protocol(SaveGroup::decode(&bytes, |_| Ok(true))));
        assert!(is_protocol(SaveGroup::decode(&bytes, |_| Err(
            LinkError::Protocol("unknown lease")
        ))));
        let mut lookups = Vec::new();
        let decoded = SaveGroup::decode(&bytes, |lease| {
            lookups.push(lease);
            Ok(lease != 2)
        });
        assert_eq!(decoded.unwrap(), g);
        assert_eq!(lookups, [1, 2, 3]);
        assert!(is_protocol(SaveGroup::decode(&bytes, |lease| Ok(
            lease == 1
        ))));
    }

    #[test]
    fn every_save_reason_round_trips() {
        for code in 0..=10u8 {
            let mut g = group();
            g.reason = SaveReason::from_code(code).unwrap();
            assert_eq!(
                SaveGroup::decode(&g.encode().unwrap(), no_stash)
                    .unwrap()
                    .reason
                    .code(),
                code
            );
        }
        assert!(SaveReason::from_code(11).is_err());
    }

    #[test]
    fn genesis_rule_ties_group_seq_one_to_a_zero_prev_group() {
        let mut g = group();
        g.prev_group_id = [1; 16];
        assert!(is_protocol(g.encode()));
        assert!(is_protocol(SaveGroup::decode(&raw(&g), no_stash)));
        let mut g = group();
        g.group_seq = 2;
        assert!(is_protocol(g.encode()));
        assert!(is_protocol(SaveGroup::decode(&raw(&g), no_stash)));
        g.prev_group_id = [1; 16];
        assert!(g.encode().is_ok());
        let mut g = group();
        g.group_seq = 0;
        assert!(is_protocol(g.encode()));
        assert!(is_protocol(SaveGroup::decode(&raw(&g), no_stash)));
    }

    #[test]
    fn invalid_groups_are_refused_on_encode_and_decode() {
        type Mutation = Box<dyn Fn(&mut SaveGroup)>;
        let mutations: Vec<Mutation> = vec![
            Box::new(|g| g.group_id = ZERO_GROUP_ID),
            Box::new(|g| g.seats.clear()),
            Box::new(|g| g.seats = (1..=9).map(seat).collect()),
            Box::new(|g| g.seats = vec![seat(1), seat(1)]),
            Box::new(|g| g.seats[0].save_seq = 0),
            Box::new(|g| {
                g.seats[0].is_final = true;
                g.seats[0].attached_mgen = 0;
            }),
            Box::new(|g| g.seats[0].attached_mgen = g.mgen + 1),
            Box::new(|g| g.seats[0].char_image = vec![0; MAX_IMAGE_LEN + 1]),
            Box::new(|g| {
                g.seats[0].stash = Some(StashImage {
                    base_rev: 0,
                    base_sha256: [0; 32],
                    image: vec![0; MAX_IMAGE_LEN + 1],
                });
            }),
            Box::new(|g| g.seats = (1..=8).map(seat).chain([seat(1)]).collect()),
        ];
        for (i, mutate) in mutations.iter().enumerate() {
            let mut g = group();
            mutate(&mut g);
            assert!(is_protocol(g.encode()), "encode case {i}");
            if let Ok(w) = g.write_body(None)
                && let Ok((bytes, _)) = seal(w, MAX_SAVE_GROUP_LEN)
            {
                assert!(
                    is_protocol(SaveGroup::decode(&bytes, needs_stash(&g))),
                    "decode case {i}"
                );
            }
        }
        let mut eight = group();
        eight.seats = (1..=8).map(seat).collect();
        assert!(eight.encode().is_ok());
    }

    #[test]
    fn a_final_seat_and_the_exact_image_cap_are_accepted() {
        let mut g = group();
        g.seats[0].is_final = true;
        g.seats[0].char_image = vec![1; MAX_IMAGE_LEN];
        assert_eq!(
            SaveGroup::decode(&g.encode().unwrap(), no_stash).unwrap(),
            g
        );
        g.seats[0].attached_mgen = 0;
        g.seats[0].is_final = false;
        assert!(g.encode().is_ok());
    }

    #[test]
    fn production_decode_rejects_every_header_and_seat_flag_bit_outside_the_format() {
        let g = full_group();
        let bytes = g.encode().unwrap();
        assert_eq!(bytes[5], 0);
        assert!(SaveGroup::decode(&resealed(&bytes, |_| {}), needs_stash(&g)).is_ok());
        for bit in 0..8u8 {
            let patched = resealed(&bytes, |b| b[5] |= 1 << bit);
            assert!(
                is_protocol(SaveGroup::decode(&patched, needs_stash(&g))),
                "header flag bit {bit}"
            );
            assert!(
                SaveGroup::decode_with_test_ground_annex(&patched, needs_stash(&g)).is_err(),
                "test api, header flag bit {bit} on a group with no annex"
            );
        }
        for bit in 2..8u8 {
            let patched = resealed(&bytes, |b| b[FIRST_SEAT_FLAGS_AT] |= 1 << bit);
            assert!(
                is_protocol(SaveGroup::decode(&patched, needs_stash(&g))),
                "seat flag bit {bit}"
            );
        }
        assert!(is_protocol(SaveGroup::decode(
            &resealed(&bytes, |b| b[6] = 1),
            needs_stash(&g)
        )));
        assert!(is_protocol(SaveGroup::decode(
            &resealed(&bytes, |b| b[7] = 1),
            needs_stash(&g)
        )));
    }

    #[test]
    fn the_ground_annex_exists_only_behind_the_test_api() {
        let g = full_group();
        let annex = vec![
            GroundItemEntry {
                serial: 1,
                dropped_by_lease: 2,
                tick: 3,
            },
            GroundItemEntry {
                serial: 4,
                dropped_by_lease: 5,
                tick: 6,
            },
        ];
        let (bytes, digest) = g.encode_with_test_ground_annex(&annex).unwrap();
        assert_eq!(bytes[5], 1);
        assert_eq!(&bytes[..4], b"D2SG");
        let (back, back_annex, back_digest) =
            SaveGroup::decode_with_test_ground_annex(&bytes, needs_stash(&g)).unwrap();
        assert_eq!((back, back_annex, back_digest), (g.clone(), annex, digest));
        assert!(is_protocol(SaveGroup::decode(&bytes, needs_stash(&g))));
        assert!(is_protocol(SaveGroup::decode_with_digest(
            &bytes,
            needs_stash(&g)
        )));
        let (plain, plain_digest) = g.encode_with_digest().unwrap();
        assert_eq!(plain[5], 0);
        let (_, empty, d) =
            SaveGroup::decode_with_test_ground_annex(&plain, needs_stash(&g)).unwrap();
        assert!(empty.is_empty());
        assert_eq!(d, plain_digest);
        let (with_empty, _) = g.encode_with_test_ground_annex(&[]).unwrap();
        assert_eq!(with_empty[5], 1);
        assert!(is_protocol(SaveGroup::decode(&with_empty, needs_stash(&g))));
        let too_long = vec![
            GroundItemEntry {
                serial: 1,
                dropped_by_lease: 1,
                tick: 1
            };
            MAX_GROUND_ANNEX_ENTRIES + 1
        ];
        assert!(is_protocol(g.encode_with_test_ground_annex(&too_long)));
        let mut forged = bytes.clone();
        let count_at = forged.len() - 32 - 2 * 24 - 4;
        forged[count_at..count_at + 4].copy_from_slice(&u32::MAX.to_le_bytes());
        let forged = resealed(&forged, |_| {});
        assert!(is_protocol(SaveGroup::decode_with_test_ground_annex(
            &forged,
            needs_stash(&g)
        )));
    }

    #[test]
    fn tamper_trailing_truncation_and_oversize_are_refused() {
        let g = full_group();
        let bytes = g.encode().unwrap();
        for i in [
            0,
            4,
            5,
            20,
            bytes.len() / 2,
            bytes.len() - 33,
            bytes.len() - 1,
        ] {
            let mut tampered = bytes.clone();
            tampered[i] ^= 0x01;
            assert!(
                is_protocol(SaveGroup::decode(&tampered, needs_stash(&g))),
                "byte {i}"
            );
        }
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(is_protocol(SaveGroup::decode(&trailing, needs_stash(&g))));
        assert!(is_protocol(SaveGroup::decode(
            &bytes[..bytes.len() - 1],
            needs_stash(&g)
        )));
        assert!(is_protocol(SaveGroup::decode(&[], needs_stash(&g))));
        assert!(is_protocol(SaveGroup::decode(
            &vec![0; MAX_SAVE_GROUP_LEN + 1],
            needs_stash(&g)
        )));
        assert!(is_protocol(SaveGroup::decode(
            &resealed(&bytes, |b| b.push(0)),
            needs_stash(&g)
        )));
        assert!(is_protocol(SaveGroup::decode(
            &resealed(&bytes, |b| b[0] = b'X'),
            needs_stash(&g)
        )));
        assert!(is_protocol(SaveGroup::decode(
            &resealed(&bytes, |b| b[4] = 2),
            needs_stash(&g)
        )));
        assert!(is_protocol(SaveGroup::decode(
            &resealed(&bytes, |b| b[6] = 1),
            needs_stash(&g)
        )));
        assert!(SaveGroup::decode(&resealed(&bytes, |_| {}), needs_stash(&g)).is_ok());
    }

    #[test]
    fn the_largest_valid_group_fits_and_a_larger_one_does_not() {
        let mut g = group();
        g.seats = (1..=8)
            .map(|lease| {
                let mut s = seat(lease);
                s.char_image = vec![0xEE; MAX_IMAGE_LEN];
                s.stash = Some(StashImage {
                    base_rev: 1,
                    base_sha256: [0; 32],
                    image: vec![0xDD; MAX_IMAGE_LEN],
                });
                s
            })
            .collect();
        let bytes = g.encode().unwrap();
        assert!(bytes.len() <= MAX_SAVE_GROUP_LEN);
        assert_eq!(SaveGroup::decode(&bytes, |_| Ok(true)).unwrap(), g);
        let annex = vec![
            GroundItemEntry {
                serial: 1,
                dropped_by_lease: 1,
                tick: 1
            };
            MAX_GROUND_ANNEX_ENTRIES
        ];
        assert!(g.encode_with_test_ground_annex(&annex).unwrap().0.len() <= MAX_SAVE_GROUP_LEN);
    }

    fn seat_record(stash: bool) -> SeatRecord {
        SeatRecord {
            lease_id: 1,
            lease_epoch: 2,
            game_uid: 3,
            char_rev: 4,
            char_sha256: [5; 32],
            char_image: vec![6; 500],
            stash: stash.then(|| (7, [8; 32], vec![9; 40])),
        }
    }

    #[test]
    fn seat_record_round_trips_and_rejects_tamper_trailing_and_oversize() {
        for stash in [false, true] {
            let r = seat_record(stash);
            let (bytes, digest) = r.encode_with_digest().unwrap();
            assert_eq!(&bytes[..4], b"D2SR");
            assert_eq!(bytes[5], u8::from(stash));
            assert_eq!(
                SeatRecord::decode_with_digest(&bytes).unwrap(),
                (r.clone(), digest)
            );
            let mut tampered = bytes.clone();
            tampered[30] ^= 1;
            assert!(is_protocol(SeatRecord::decode(&tampered)));
            let mut trailing = bytes.clone();
            trailing.push(0);
            assert!(is_protocol(SeatRecord::decode(&trailing)));
            assert!(is_protocol(SeatRecord::decode(&bytes[..bytes.len() - 5])));
        }
        let mut big = seat_record(true);
        big.char_image = vec![0; MAX_IMAGE_LEN + 1];
        assert!(is_protocol(big.encode()));
        let mut max = seat_record(true);
        max.char_image = vec![1; MAX_IMAGE_LEN];
        max.stash = Some((1, [0; 32], vec![2; MAX_IMAGE_LEN]));
        let bytes = max.encode().unwrap();
        assert!(bytes.len() <= MAX_SEAT_RECORD_LEN);
        assert_eq!(SeatRecord::decode(&bytes).unwrap(), max);
        assert!(is_protocol(SeatRecord::decode(&vec![
            0;
            MAX_SEAT_RECORD_LEN
                + 1
        ])));
        let rebuilt = |flag: u8| {
            let mut body = seat_record(false).encode().unwrap();
            body.truncate(body.len() - 32);
            body[5] = flag;
            let digest = sha256(&body);
            body.extend_from_slice(&digest);
            body
        };
        assert!(is_protocol(SeatRecord::decode(&rebuilt(0x02))));
        assert!(is_protocol(SeatRecord::decode(&rebuilt(0x01))));
    }

    #[test]
    fn journal_record_round_trips_and_chains() {
        let first = JournalRecord {
            seq: 1,
            prev_hash: [0; 32],
            payload: b"first".to_vec(),
        };
        let (bytes, digest) = first.encode_with_digest().unwrap();
        assert_eq!(&bytes[..4], b"D2JR");
        assert_eq!(
            JournalRecord::decode_with_digest(&bytes).unwrap(),
            (first.clone(), digest)
        );
        let second = JournalRecord {
            seq: 2,
            prev_hash: digest,
            payload: vec![],
        };
        assert_eq!(
            JournalRecord::decode(&second.encode().unwrap()).unwrap(),
            second
        );
        let mut tampered = bytes.clone();
        tampered[10] ^= 1;
        assert!(is_protocol(JournalRecord::decode(&tampered)));
        let mut trailing = bytes.clone();
        trailing.push(1);
        assert!(is_protocol(JournalRecord::decode(&trailing)));
        assert!(is_protocol(JournalRecord::decode(&vec![
            0;
            MAX_JOURNAL_LEN + 1
        ])));
        let too_big = JournalRecord {
            seq: 3,
            prev_hash: [0; 32],
            payload: vec![0; MAX_JOURNAL_LEN],
        };
        assert!(is_protocol(too_big.encode()));
        let fits = JournalRecord {
            seq: 3,
            prev_hash: [0; 32],
            payload: vec![0; MAX_JOURNAL_LEN - 8 - 8 - 32 - 4 - 32],
        };
        let fit_bytes = fits.encode().unwrap();
        assert_eq!(fit_bytes.len(), MAX_JOURNAL_LEN);
        assert_eq!(JournalRecord::decode(&fit_bytes).unwrap(), fits);
    }

    #[test]
    fn records_do_not_decode_as_each_other() {
        let g = group().encode().unwrap();
        let r = seat_record(false).encode().unwrap();
        let j = JournalRecord {
            seq: 1,
            prev_hash: [0; 32],
            payload: vec![],
        }
        .encode()
        .unwrap();
        assert!(SeatRecord::decode(&g).is_err() && JournalRecord::decode(&g).is_err());
        assert!(SaveGroup::decode(&r, no_stash).is_err() && JournalRecord::decode(&r).is_err());
        assert!(SaveGroup::decode(&j, no_stash).is_err() && SeatRecord::decode(&j).is_err());
    }
}
