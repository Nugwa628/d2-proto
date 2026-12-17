//! Wire codec of the `combat-telemetry` builtin: buff, floating-damage and monster-display streams on one `0xEC` channel.
//!
//! Wire sub-protocol (little endian, every server message is at most [`MAX_MESSAGE_BYTES`] bytes):
//! - `0x01` C2S `Subscribe` `[0x01][streams: u8]`: bit 0 buffs, bit 1 damage, bit 2 monster display; replaces the set.
//! - `0x02` C2S `Hover` `[0x02][unit_id: u32]`: asks for a monster's stats and resists.
//! - `0x10` S2C `BuffDiff` `[0x10][unit: u32][added: u8][removed: u8]` then `added` + `removed` state ids as `u16`.
//! - `0x11` S2C `Damage` `[0x11][count: u8]` then records `[victim: u32][hit_flags: u16][mask: u8][u32 per set bit]`.
//! - `0x12` S2C `MonsterInfo` `[0x12][unit: u32][class: u16][rarity: u8][alive: u8][hp: i32][immune: u8][6 x (cur: i16, max: i16)]`.
//! - `0x13` S2C `BuffTimers` `[0x13][unit: u32][count: u8]` then `count` x `[state: u16][remaining_frames: u32]`
//!   (`remaining_frames` `0` = untimed).
//!
//! Element order everywhere (mask bits, resist pairs): physical, magic, fire, cold, lightning, poison.
//!
//! The `*Event` structs are the JSON payloads a client dispatches on the `mod:combat-telemetry.*` hooks for each
//! decoded server message.

use serde::{Deserialize, Serialize};

use crate::net::{StateTimer, UnitResists, WorldUnitSnapshot};

pub const SUB_SUBSCRIBE: u8 = 0x01;
pub const SUB_HOVER: u8 = 0x02;
pub const SUB_BUFF_DIFF: u8 = 0x10;
pub const SUB_DAMAGE: u8 = 0x11;
pub const SUB_MONSTER_INFO: u8 = 0x12;
pub const SUB_BUFF_TIMERS: u8 = 0x13;

pub const STREAM_BUFFS: u8 = 1;
pub const STREAM_DAMAGE: u8 = 2;
pub const STREAM_MONSTER: u8 = 4;
pub const STREAM_ALL: u8 = STREAM_BUFFS | STREAM_DAMAGE | STREAM_MONSTER;

/// Largest payload of any server message.
pub const MAX_MESSAGE_BYTES: usize = 224;
pub const BUFF_HEADER_BYTES: usize = 7;
pub const BUFF_TIMERS_HEADER_BYTES: usize = 6;
pub const BUFF_TIMER_ENTRY_BYTES: usize = 6;
/// Most timers one `BuffTimers` message carries.
pub const MAX_BUFF_TIMERS_PER_MESSAGE: usize = (MAX_MESSAGE_BYTES - BUFF_TIMERS_HEADER_BYTES) / BUFF_TIMER_ENTRY_BYTES;
/// A resistance at or above this many percent counts as an immunity.
pub const IMMUNE_AT: i32 = 100;
const MONSTER_INFO_BYTES: usize = 1 + 4 + 2 + 1 + 1 + 4 + 1 + 6 * 4;
const ELEMENT_MASK: u8 = 0b0011_1111;

/// Client hook dispatched for a decoded `BuffDiff`.
pub const HOOK_BUFF_DIFF: &str = "mod:combat-telemetry.buff_diff";
/// Client hook dispatched for a decoded `BuffTimers`.
pub const HOOK_BUFF_TIMERS: &str = "mod:combat-telemetry.buff_timers";
/// Client hook dispatched for every record of a decoded `Damage`.
pub const HOOK_DAMAGE: &str = "mod:combat-telemetry.damage";
/// Client hook dispatched for a decoded `MonsterInfo`.
pub const HOOK_MONSTER_INFO: &str = "mod:combat-telemetry.monster_info";

/// The `server.combat.hit` hook payload the server batches into `Damage` messages.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HitEvent {
    #[serde(default)]
    pub attacker_guid: u32,
    #[serde(default)]
    pub victim_guid: u32,
    #[serde(default)]
    pub phys: i32,
    #[serde(default)]
    pub mag: i32,
    #[serde(default)]
    pub fire: i32,
    #[serde(default)]
    pub cold: i32,
    #[serde(default)]
    pub light: i32,
    #[serde(default)]
    pub pois: i32,
    #[serde(default)]
    pub hit_flags: u32,
}

impl HitEvent {
    pub fn elements(&self) -> [i32; 6] {
        [self.phys, self.mag, self.fire, self.cold, self.light, self.pois]
    }
}

/// A client request of this channel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClientMessage {
    /// Replaces the subscribed stream set.
    Subscribe(u8),
    Hover { unit: u32 },
}

pub fn encode_subscribe(streams: u8) -> Vec<u8> {
    vec![SUB_SUBSCRIBE, streams]
}

pub fn encode_hover(unit: u32) -> Vec<u8> {
    let mut out = vec![SUB_HOVER];
    out.extend_from_slice(&unit.to_le_bytes());
    out
}

/// Decodes a client frame; a stream bit outside [`STREAM_ALL`] is malformed.
pub fn decode_client_message(payload: &[u8]) -> Option<ClientMessage> {
    match *payload {
        [SUB_SUBSCRIBE, streams] if streams & !STREAM_ALL == 0 => Some(ClientMessage::Subscribe(streams)),
        [SUB_HOVER, a, b, c, d] => Some(ClientMessage::Hover { unit: u32::from_le_bytes([a, b, c, d]) }),
        _ => None,
    }
}

pub fn encode_buff_chunks(unit: u32, added: &[u16], removed: &[u16]) -> Vec<Vec<u8>> {
    let entries: Vec<(u16, bool)> = added
        .iter()
        .map(|&s| (s, true))
        .chain(removed.iter().map(|&s| (s, false)))
        .collect();
    entries
        .chunks((MAX_MESSAGE_BYTES - BUFF_HEADER_BYTES) / 2)
        .map(|chunk| {
            let n_added = chunk.iter().filter(|e| e.1).count() as u8;
            let mut msg = vec![SUB_BUFF_DIFF];
            msg.extend_from_slice(&unit.to_le_bytes());
            msg.extend_from_slice(&[n_added, chunk.len() as u8 - n_added]);
            for (state, _) in chunk {
                msg.extend_from_slice(&state.to_le_bytes());
            }
            msg
        })
        .collect()
}

/// `BuffTimers` messages for `unit`, at most [`MAX_BUFF_TIMERS_PER_MESSAGE`] timers each; no timers still yields one
/// empty message so a client learns that the unit has none.
pub fn encode_buff_timers(unit: u32, timers: &[StateTimer]) -> Vec<Vec<u8>> {
    let encode = |chunk: &[StateTimer]| {
        let mut msg = vec![SUB_BUFF_TIMERS];
        msg.extend_from_slice(&unit.to_le_bytes());
        msg.push(chunk.len() as u8);
        for timer in chunk {
            msg.extend_from_slice(&timer.state.to_le_bytes());
            msg.extend_from_slice(&timer.remaining_frames.to_le_bytes());
        }
        msg
    };
    if timers.is_empty() {
        return vec![encode(&[])];
    }
    timers.chunks(MAX_BUFF_TIMERS_PER_MESSAGE).map(encode).collect()
}

pub fn encode_hit_record(hit: &HitEvent) -> Vec<u8> {
    let mut mask = 0u8;
    let mut values = Vec::new();
    for (bit, value) in hit.elements().into_iter().enumerate() {
        if value > 0 {
            mask |= 1 << bit;
            values.extend_from_slice(&(value as u32).to_le_bytes());
        }
    }
    let mut record = hit.victim_guid.to_le_bytes().to_vec();
    record.extend_from_slice(&(hit.hit_flags as u16).to_le_bytes());
    record.push(mask);
    record.extend(values);
    record
}

pub fn encode_damage_batches(hits: &[&HitEvent]) -> Vec<Vec<u8>> {
    let mut batches: Vec<(u8, Vec<u8>)> = Vec::new();
    for record in hits.iter().map(|hit| encode_hit_record(hit)) {
        match batches.last_mut() {
            Some((count, body)) if 2 + body.len() + record.len() <= MAX_MESSAGE_BYTES && *count < u8::MAX => {
                *count += 1;
                body.extend(record);
            }
            _ => batches.push((1, record)),
        }
    }
    batches
        .into_iter()
        .map(|(count, body)| [&[SUB_DAMAGE, count][..], &body].concat())
        .collect()
}

pub fn encode_monster_info(unit: &WorldUnitSnapshot, resists: &UnitResists) -> Vec<u8> {
    let rows = [
        resists.physical,
        resists.magic,
        resists.fire,
        resists.cold,
        resists.lightning,
        resists.poison,
    ];
    let immune = rows
        .iter()
        .enumerate()
        .filter(|(_, r)| r.current >= IMMUNE_AT)
        .fold(0u8, |mask, (bit, _)| mask | (1 << bit));
    let mut msg = vec![SUB_MONSTER_INFO];
    msg.extend_from_slice(&unit.unit_id.to_le_bytes());
    msg.extend_from_slice(&unit.class_id.to_le_bytes());
    msg.extend_from_slice(&[unit.rarity, u8::from(unit.alive)]);
    msg.extend_from_slice(&unit.hp.to_le_bytes());
    msg.push(immune);
    for row in rows {
        msg.extend_from_slice(&(row.current.clamp(i16::MIN.into(), i16::MAX.into()) as i16).to_le_bytes());
        msg.extend_from_slice(&(row.max.clamp(i16::MIN.into(), i16::MAX.into()) as i16).to_le_bytes());
    }
    msg
}

/// Buff states that appeared and vanished on `unit` since the last diff.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuffDiffEvent {
    pub unit: u32,
    pub added: Vec<u16>,
    pub removed: Vec<u16>,
}

/// Every timed or untimed state currently active on `unit`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuffTimersEvent {
    pub unit: u32,
    pub timers: Vec<StateTimer>,
}

/// One damage record; an element that took no damage is `0`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DamageEvent {
    pub victim: u32,
    pub hit_flags: u16,
    pub physical: u32,
    pub magic: u32,
    pub fire: u32,
    pub cold: u32,
    pub lightning: u32,
    pub poison: u32,
}

/// One resistance with its cap.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResistPair {
    pub current: i16,
    pub max: i16,
}

/// A monster's display stats and resistances.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MonsterInfoEvent {
    pub unit: u32,
    pub class_id: u16,
    pub rarity: u8,
    pub alive: bool,
    pub hp: i32,
    /// Bit mask of immune elements in the order physical, magic, fire, cold, lightning, poison.
    pub immune: u8,
    pub physical: ResistPair,
    pub magic: ResistPair,
    pub fire: ResistPair,
    pub cold: ResistPair,
    pub lightning: ResistPair,
    pub poison: ResistPair,
}

/// A decoded server message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ServerMessage {
    BuffDiff(BuffDiffEvent),
    BuffTimers(BuffTimersEvent),
    Damage(Vec<DamageEvent>),
    MonsterInfo(MonsterInfoEvent),
}

struct Cursor<'a>(&'a [u8]);

impl<'a> Cursor<'a> {
    fn take<const N: usize>(&mut self) -> Option<[u8; N]> {
        let (head, rest) = self.0.split_first_chunk::<N>()?;
        self.0 = rest;
        Some(*head)
    }

    fn u8(&mut self) -> Option<u8> {
        self.take::<1>().map(|[b]| b)
    }

    fn u16(&mut self) -> Option<u16> {
        self.take().map(u16::from_le_bytes)
    }

    fn i16(&mut self) -> Option<i16> {
        self.take().map(i16::from_le_bytes)
    }

    fn u32(&mut self) -> Option<u32> {
        self.take().map(u32::from_le_bytes)
    }

    fn i32(&mut self) -> Option<i32> {
        self.take().map(i32::from_le_bytes)
    }

    fn finish(&self) -> Option<()> {
        self.0.is_empty().then_some(())
    }
}

fn decode_buff_diff(mut c: Cursor) -> Option<BuffDiffEvent> {
    let unit = c.u32()?;
    let (n_added, n_removed) = (c.u8()?, c.u8()?);
    let added = (0..n_added).map(|_| c.u16()).collect::<Option<Vec<_>>>()?;
    let removed = (0..n_removed).map(|_| c.u16()).collect::<Option<Vec<_>>>()?;
    c.finish()?;
    Some(BuffDiffEvent { unit, added, removed })
}

fn decode_buff_timers(mut c: Cursor) -> Option<BuffTimersEvent> {
    let unit = c.u32()?;
    let count = c.u8()?;
    let timers = (0..count)
        .map(|_| Some(StateTimer { state: c.u16()?, remaining_frames: c.u32()? }))
        .collect::<Option<Vec<_>>>()?;
    c.finish()?;
    Some(BuffTimersEvent { unit, timers })
}

fn decode_damage(mut c: Cursor) -> Option<Vec<DamageEvent>> {
    let count = c.u8()?;
    let records = (0..count)
        .map(|_| {
            let (victim, hit_flags, mask) = (c.u32()?, c.u16()?, c.u8()?);
            if mask & !ELEMENT_MASK != 0 {
                return None;
            }
            let mut amounts = [0u32; 6];
            for (bit, amount) in amounts.iter_mut().enumerate() {
                if mask & (1 << bit) != 0 {
                    *amount = c.u32()?;
                }
            }
            let [physical, magic, fire, cold, lightning, poison] = amounts;
            Some(DamageEvent { victim, hit_flags, physical, magic, fire, cold, lightning, poison })
        })
        .collect::<Option<Vec<_>>>()?;
    c.finish()?;
    Some(records)
}

fn decode_monster_info(mut c: Cursor) -> Option<MonsterInfoEvent> {
    let (unit, class_id, rarity) = (c.u32()?, c.u16()?, c.u8()?);
    let alive = match c.u8()? {
        0 => false,
        1 => true,
        _ => return None,
    };
    let (hp, immune) = (c.i32()?, c.u8()?);
    if immune & !ELEMENT_MASK != 0 {
        return None;
    }
    let mut pair = || Some(ResistPair { current: c.i16()?, max: c.i16()? });
    let event = MonsterInfoEvent {
        unit,
        class_id,
        rarity,
        alive,
        hp,
        immune,
        physical: pair()?,
        magic: pair()?,
        fire: pair()?,
        cold: pair()?,
        lightning: pair()?,
        poison: pair()?,
    };
    c.finish()?;
    Some(event)
}

/// Decodes one server message; an unknown opcode, a truncated body or trailing bytes yield `None`.
pub fn decode_server_message(payload: &[u8]) -> Option<ServerMessage> {
    if payload.len() > MAX_MESSAGE_BYTES {
        return None;
    }
    let (&op, body) = payload.split_first()?;
    let c = Cursor(body);
    match op {
        SUB_BUFF_DIFF => decode_buff_diff(c).map(ServerMessage::BuffDiff),
        SUB_BUFF_TIMERS => decode_buff_timers(c).map(ServerMessage::BuffTimers),
        SUB_DAMAGE => decode_damage(c).map(ServerMessage::Damage),
        SUB_MONSTER_INFO if payload.len() == MONSTER_INFO_BYTES => decode_monster_info(c).map(ServerMessage::MonsterInfo),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::ResistValue;

    fn monster(unit_id: u32) -> WorldUnitSnapshot {
        WorldUnitSnapshot { unit_id, class_id: 42, x: 1, y: 2, hp: 900, alive: true, is_corpse: false, airborne: false, rarity: 2 }
    }

    fn resists() -> UnitResists {
        UnitResists {
            physical: ResistValue { current: 0, max: 75 },
            fire: ResistValue { current: 50, max: 75 },
            cold: ResistValue { current: 100, max: 100 },
            ..UnitResists::default()
        }
    }

    #[test]
    fn client_message_golden_bytes_and_round_trip() {
        assert_eq!(encode_subscribe(STREAM_BUFFS | STREAM_MONSTER), [0x01, 5]);
        assert_eq!(encode_hover(0x0001_F4F5), [0x02, 0xF5, 0xF4, 1, 0]);
        assert_eq!(decode_client_message(&[SUB_SUBSCRIBE, STREAM_ALL]), Some(ClientMessage::Subscribe(7)));
        assert_eq!(decode_client_message(&encode_hover(500)), Some(ClientMessage::Hover { unit: 500 }));
        for bad in [&[][..], &[0x7F, 1][..], &[SUB_SUBSCRIBE][..], &[SUB_SUBSCRIBE, 0x80][..], &[SUB_HOVER, 1][..], &[SUB_HOVER, 1, 0, 0, 0, 0][..]] {
            assert_eq!(decode_client_message(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn buff_diff_golden_bytes_and_round_trip() {
        let first = encode_buff_chunks(1, &[3, 5], &[]);
        assert_eq!(first, vec![vec![SUB_BUFF_DIFF, 1, 0, 0, 0, 2, 0, 3, 0, 5, 0]]);
        let second = encode_buff_chunks(1, &[8], &[3]);
        assert_eq!(second, vec![vec![SUB_BUFF_DIFF, 1, 0, 0, 0, 1, 1, 8, 0, 3, 0]]);
        assert_eq!(
            decode_server_message(&second[0]),
            Some(ServerMessage::BuffDiff(BuffDiffEvent { unit: 1, added: vec![8], removed: vec![3] }))
        );
        assert!(encode_buff_chunks(1, &[], &[]).is_empty());
    }

    #[test]
    fn buff_diff_chunks_never_exceed_the_payload_cap() {
        let states: Vec<u16> = (0..300).collect();
        let chunks = encode_buff_chunks(9, &states[..200], &states[200..]);
        assert!(chunks.len() > 1 && chunks.iter().all(|c| c.len() <= MAX_MESSAGE_BYTES));
        let total: usize = chunks.iter().map(|c| usize::from(c[5]) + usize::from(c[6])).sum();
        assert_eq!(total, 300);
        assert!(chunks.iter().all(|c| c.len() == BUFF_HEADER_BYTES + 2 * (usize::from(c[5]) + usize::from(c[6]))));
        let decoded: usize = chunks
            .iter()
            .map(|c| match decode_server_message(c) {
                Some(ServerMessage::BuffDiff(e)) => e.added.len() + e.removed.len(),
                other => panic!("{other:?}"),
            })
            .sum();
        assert_eq!(decoded, 300);
    }

    #[test]
    fn buff_timers_golden_bytes_and_round_trip() {
        let timers = [StateTimer { state: 3, remaining_frames: 250 }, StateTimer { state: 5, remaining_frames: 0 }];
        let frames = encode_buff_timers(1, &timers);
        assert_eq!(frames, vec![vec![0x13, 1, 0, 0, 0, 2, 3, 0, 250, 0, 0, 0, 5, 0, 0, 0, 0, 0]]);
        assert_eq!(
            decode_server_message(&frames[0]),
            Some(ServerMessage::BuffTimers(BuffTimersEvent { unit: 1, timers: timers.to_vec() }))
        );
        let wide = [StateTimer { state: 0x0102, remaining_frames: 0x0A0B_0C0D }];
        assert_eq!(encode_buff_timers(0x0403_0201, &wide)[0], [0x13, 1, 2, 3, 4, 1, 2, 1, 0x0D, 0x0C, 0x0B, 0x0A]);
    }

    #[test]
    fn buff_timers_without_timers_is_one_empty_frame() {
        let frames = encode_buff_timers(7, &[]);
        assert_eq!(frames, vec![vec![0x13, 7, 0, 0, 0, 0]]);
        assert_eq!(decode_server_message(&frames[0]), Some(ServerMessage::BuffTimers(BuffTimersEvent { unit: 7, timers: Vec::new() })));
    }

    #[test]
    fn buff_timers_chunk_within_the_payload_cap() {
        assert_eq!(MAX_BUFF_TIMERS_PER_MESSAGE, 36);
        let timers: Vec<StateTimer> = (0..100).map(|i| StateTimer { state: i, remaining_frames: u32::from(i) * 25 }).collect();
        let frames = encode_buff_timers(9, &timers);
        assert_eq!(frames.len(), 3);
        assert!(frames.iter().all(|f| f.len() <= MAX_MESSAGE_BYTES && f[5] as usize <= MAX_BUFF_TIMERS_PER_MESSAGE));
        assert_eq!(frames[0].len(), BUFF_TIMERS_HEADER_BYTES + 36 * BUFF_TIMER_ENTRY_BYTES);
        let decoded: Vec<StateTimer> = frames
            .iter()
            .flat_map(|f| match decode_server_message(f) {
                Some(ServerMessage::BuffTimers(e)) => e.timers,
                other => panic!("{other:?}"),
            })
            .collect();
        assert_eq!(decoded, timers);
    }

    #[test]
    fn buff_timers_decode_rejects_truncated_and_inconsistent_frames() {
        let timers = [StateTimer { state: 3, remaining_frames: 250 }, StateTimer { state: 5, remaining_frames: 9 }];
        let frame = encode_buff_timers(1, &timers).remove(0);
        for cut in 1..frame.len() {
            assert_eq!(decode_server_message(&frame[..cut]), None, "cut {cut}");
        }
        assert_eq!(decode_server_message(&[&frame[..], &[0][..]].concat()), None);
        let mut too_many = frame.clone();
        too_many[5] = 3;
        assert_eq!(decode_server_message(&too_many), None);
        let mut too_few = frame.clone();
        too_few[5] = 1;
        assert_eq!(decode_server_message(&too_few), None);
        assert_eq!(decode_server_message(&[SUB_BUFF_TIMERS]), None);
        assert_eq!(decode_server_message(&[SUB_BUFF_TIMERS, 1, 0, 0]), None);
    }

    #[test]
    fn damage_golden_bytes_and_round_trip() {
        let big = HitEvent { victim_guid: 900, phys: 40, fire: 7, hit_flags: 0x20, ..HitEvent::default() };
        let none = HitEvent { victim_guid: 1, ..HitEvent::default() };
        let batches = encode_damage_batches(&[&big, &none]);
        assert_eq!(batches.len(), 1);
        let msg = &batches[0];
        assert_eq!(&msg[..2], &[SUB_DAMAGE, 2]);
        assert_eq!(&msg[2..13], &[132, 3, 0, 0, 0x20, 0, 0b101, 40, 0, 0, 0][..]);
        assert_eq!(&msg[13..17], &[7, 0, 0, 0]);
        assert_eq!(&msg[17..], &[1, 0, 0, 0, 0, 0, 0]);
        assert_eq!(msg.len(), 2 + 15 + 7);
        assert_eq!(
            decode_server_message(msg),
            Some(ServerMessage::Damage(vec![
                DamageEvent { victim: 900, hit_flags: 0x20, physical: 40, fire: 7, ..DamageEvent::default() },
                DamageEvent { victim: 1, ..DamageEvent::default() },
            ]))
        );
    }

    #[test]
    fn damage_batches_never_exceed_the_payload_cap() {
        let hit = HitEvent { victim_guid: 5, phys: 10, mag: 1, fire: 2, cold: 3, light: 4, pois: 5, ..HitEvent::default() };
        let refs: Vec<&HitEvent> = std::iter::repeat_n(&hit, 40).collect();
        let batches = encode_damage_batches(&refs);
        assert!(batches.len() > 1 && batches.iter().all(|b| b.len() <= MAX_MESSAGE_BYTES));
        assert_eq!(batches.iter().map(|b| usize::from(b[1])).sum::<usize>(), 40);
        for batch in &batches {
            let Some(ServerMessage::Damage(records)) = decode_server_message(batch) else { panic!("decodes") };
            assert!(records.iter().all(|r| (r.physical, r.magic, r.fire, r.cold, r.lightning, r.poison) == (10, 1, 2, 3, 4, 5)));
        }
    }

    #[test]
    fn damage_decode_rejects_malformed_frames() {
        let hit = HitEvent { victim_guid: 900, phys: 40, ..HitEvent::default() };
        let frame = encode_damage_batches(&[&hit]).remove(0);
        for cut in 1..frame.len() {
            assert_eq!(decode_server_message(&frame[..cut]), None, "cut {cut}");
        }
        assert_eq!(decode_server_message(&[&frame[..], &[0][..]].concat()), None);
        let mut high_mask = frame.clone();
        high_mask[8] |= 0x40;
        assert_eq!(decode_server_message(&high_mask), None);
        let mut wrong_count = frame.clone();
        wrong_count[1] = 2;
        assert_eq!(decode_server_message(&wrong_count), None);
    }

    #[test]
    fn monster_info_golden_bytes_and_round_trip() {
        let msg = encode_monster_info(&monster(0xF4), &resists());
        assert_eq!(msg.len(), 1 + 4 + 2 + 1 + 1 + 4 + 1 + 24);
        assert_eq!(&msg[..9], &[SUB_MONSTER_INFO, 0xF4, 0, 0, 0, 42, 0, 2, 1]);
        assert_eq!(i32::from_le_bytes(msg[9..13].try_into().unwrap()), 900);
        assert_eq!(msg[13], 1 << 3, "only cold is immune");
        assert_eq!(&msg[14..18], &[0, 0, 75, 0], "physical 0/75");
        assert_eq!(i16::from_le_bytes(msg[22..24].try_into().unwrap()), 50, "fire current");
        let Some(ServerMessage::MonsterInfo(event)) = decode_server_message(&msg) else { panic!("decodes") };
        assert_eq!(event.unit, 0xF4);
        assert_eq!((event.class_id, event.rarity, event.alive, event.hp, event.immune), (42, 2, true, 900, 8));
        assert_eq!(event.fire, ResistPair { current: 50, max: 75 });
        assert_eq!(event.cold, ResistPair { current: 100, max: 100 });
        assert_eq!(event.poison, ResistPair::default());
    }

    #[test]
    fn monster_info_clamps_resists_and_rejects_malformed_frames() {
        let huge = UnitResists { fire: ResistValue { current: 100_000, max: -100_000 }, ..UnitResists::default() };
        let msg = encode_monster_info(&monster(1), &huge);
        let Some(ServerMessage::MonsterInfo(event)) = decode_server_message(&msg) else { panic!("decodes") };
        assert_eq!(event.fire, ResistPair { current: i16::MAX, max: i16::MIN });
        assert_eq!(event.immune, 1 << 2);
        assert_eq!(decode_server_message(&msg[..msg.len() - 1]), None);
        assert_eq!(decode_server_message(&[&msg[..], &[0][..]].concat()), None);
        let mut bad_alive = msg.clone();
        bad_alive[8] = 2;
        assert_eq!(decode_server_message(&bad_alive), None);
        let mut bad_immune = msg.clone();
        bad_immune[13] = 0x80;
        assert_eq!(decode_server_message(&bad_immune), None);
    }

    #[test]
    fn unknown_empty_and_oversized_server_messages_are_rejected() {
        assert_eq!(decode_server_message(&[]), None);
        assert_eq!(decode_server_message(&[0x7F, 1, 2, 3]), None);
        assert_eq!(decode_server_message(&[SUB_SUBSCRIBE, 1]), None);
        assert_eq!(decode_server_message(&[SUB_BUFF_DIFF; MAX_MESSAGE_BYTES + 1]), None);
    }

    #[test]
    fn hit_event_ignores_unknown_json_fields() {
        let json = br#"{"attacker_guid":1,"victim_guid":900,"phys":5,"hit_flags":32,"dmg_total":0}"#;
        let hit: HitEvent = serde_json::from_slice(json).unwrap();
        assert_eq!((hit.attacker_guid, hit.victim_guid, hit.phys, hit.hit_flags, hit.fire), (1, 900, 5, 32, 0));
    }

    #[test]
    fn json_events_round_trip_with_named_fields() {
        let diff = BuffDiffEvent { unit: 1, added: vec![8], removed: vec![3] };
        let json = serde_json::to_string(&diff).unwrap();
        assert_eq!(json, r#"{"unit":1,"added":[8],"removed":[3]}"#);
        assert_eq!(serde_json::from_str::<BuffDiffEvent>(&json).unwrap(), diff);

        let timers = BuffTimersEvent { unit: 1, timers: vec![StateTimer { state: 3, remaining_frames: 250 }] };
        let json = serde_json::to_string(&timers).unwrap();
        assert_eq!(json, r#"{"unit":1,"timers":[{"state":3,"remaining_frames":250}]}"#);
        assert_eq!(serde_json::from_str::<BuffTimersEvent>(&json).unwrap(), timers);

        let damage = DamageEvent { victim: 900, hit_flags: 0x20, physical: 40, fire: 7, ..DamageEvent::default() };
        let json = serde_json::to_string(&damage).unwrap();
        assert_eq!(json, r#"{"victim":900,"hit_flags":32,"physical":40,"magic":0,"fire":7,"cold":0,"lightning":0,"poison":0}"#);
        assert_eq!(serde_json::from_str::<DamageEvent>(&json).unwrap(), damage);

        let info = MonsterInfoEvent { unit: 244, class_id: 42, rarity: 2, alive: true, hp: 900, immune: 8, fire: ResistPair { current: 50, max: 75 }, ..MonsterInfoEvent::default() };
        let json = serde_json::to_string(&info).unwrap();
        assert!(json.starts_with(r#"{"unit":244,"class_id":42,"rarity":2,"alive":true,"hp":900,"immune":8,"physical":{"current":0,"max":0}"#), "{json}");
        assert_eq!(serde_json::from_str::<MonsterInfoEvent>(&json).unwrap(), info);
    }

    #[test]
    fn hook_names_share_the_channel_prefix() {
        for hook in [HOOK_BUFF_DIFF, HOOK_BUFF_TIMERS, HOOK_DAMAGE, HOOK_MONSTER_INFO] {
            assert!(hook.starts_with("mod:combat-telemetry."), "{hook}");
        }
    }
}
