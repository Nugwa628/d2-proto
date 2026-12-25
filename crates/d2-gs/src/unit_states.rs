//! Unit state messages: 0xA7 (state on), 0xA8 (state with its stat list), 0xA9 (state off) and 0xAA (every state of a
//! unit, with stat lists). They carry the stats states give a unit (auras, curses, passive skill states, potions), for
//! example the paladin resist auras and the barbarian Natural Resistance state.
//!
//! Messages as the server writes them:
//! - 0xA7 / 0xA9 `[op, unit type, unit id u32, state u8]`, 7 bytes: the state is on without a stat list / is off.
//! - 0xA8 `[op, unit type, unit id u32, size u8, state u8, stream]`, `size` = the whole message (stream bytes + 8).
//!   Sent for a changed state that has a stat list with at least one stat; a changed state without one gets 0xA7.
//!   The stream is one stat list.
//! - 0xAA `[op, unit type, unit id u32, size u8, stream]`, `size` = stream bytes + 7. Sent when a unit is added to a
//!   client (players included). The stream repeats: state id (8 bits), a 1-bit "has stats" flag, then that state's
//!   stat list; it ends with state id 0xFF.
//! - Stat list, least significant bit first: stat id (9 bits), the param (itemstatcost.txt `Send Param Bits`, when not 0)
//!   and the value (`Send Bits`), until stat id 0x1FF. The writer skips stats whose `Send Bits` is 0 and clamps the
//!   value to `Send Bits` (signed range when `Signed`), so a received value is the clamped one.
//! - The `*_for_profile` entry points take a [`DataProfile`]: the extended profile uses 10-bit stat ids closed by
//!   0x3FF. The plain entry points are the vanilla profile (9 bits, 0x1FF).
//! - States from 255 up do not fit that byte. Peers that both name [`WIDE_STATES`](crate::d2r::WIDE_STATES) in the mod
//!   handshake carry them one by one in a 0xEC mod message on [`WIDE_STATES_CHANNEL`](crate::d2r::WIDE_STATES_CHANNEL):
//!   `[0xA7 | 0xA8 | 0xA9, unit type, unit id u32, state u16, stream (0xA8 only)]`. After a 0xAA each wide state of the
//!   unit follows as its own message.
//! - The world schema (`spec/d2gs/server_world.toml`) lists 0xA8 and 0xAA with the length byte after five bytes.
//!
//! Every stat width comes from the installed itemstatcost.txt through the caller ([`SendWidth`]). A stat id without a
//! known width, a stream that ends early or a missing terminator is an error: the list cannot be read past it, so the
//! caller treats that unit's states as unknown.
//!
//! The widths must be the ones the server wrote with: the 1.14d table. A table with other widths misreads the lists
//! from the first stat that differs, and not always with an error: the 1.14d weapon mastery stats (342..=347) carry an
//! 8-bit item type parameter, and read with a 16-bit one, some mastery lists decode to other stats
//! (`tests/unit_state_lists.rs`).

#[cfg(feature = "client")]
use std::collections::BTreeMap;
use std::fmt;

#[cfg(any(feature = "client", feature = "server"))]
use crate::d2gs_messages::{ServerMessage, s2c};

#[cfg(any(feature = "client", feature = "server"))]
const STATE_LIST_END: u8 = 0xFF;
#[cfg(any(feature = "client", feature = "server"))]
const WIDE_HEADER_LEN: usize = 8;
#[cfg(any(feature = "client", feature = "server"))]
use d2_tables::DataProfile;

/// One past the highest state number a game can hold.
pub const STATE_LIMIT: u16 = 512;

/// itemstatcost.txt `Send Bits`, `Send Param Bits` and `Signed` of one stat.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash)]
pub struct SendWidth {
    pub bits: u8,
    pub param_bits: u8,
    pub signed: bool,
}

/// One stat as it appears on the wire.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct StateStat {
    pub stat: u16,
    pub param: u32,
    pub value: i32,
}

/// One decoded unit state message.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum StateMessage {
    /// 0xA7
    On { unit_type: u8, unit_id: u32, state: u16 },
    /// 0xA8
    Set { unit_type: u8, unit_id: u32, state: u16, stats: Vec<StateStat> },
    /// 0xA9
    Off { unit_type: u8, unit_id: u32, state: u16 },
    /// 0xAA: every state, `None` = no stat list.
    All { unit_type: u8, unit_id: u32, states: Vec<(u16, Option<Vec<StateStat>>)> },
}

impl StateMessage {
    pub fn unit(&self) -> (u8, u32) {
        match *self {
            StateMessage::On { unit_type, unit_id, .. }
            | StateMessage::Set { unit_type, unit_id, .. }
            | StateMessage::Off { unit_type, unit_id, .. }
            | StateMessage::All { unit_type, unit_id, .. } => (unit_type, unit_id),
        }
    }

    /// Build a typed packet from wire-ready values and the selected send widths.
    /// The caller applies any gameplay-dependent stat projection before encoding.
    #[cfg(any(feature = "client", feature = "server"))]
    pub fn to_server_message(
        &self,
        width: impl Fn(u16) -> Option<SendWidth>,
    ) -> Result<ServerMessage, StateError> {
        self.to_server_message_for_profile(DataProfile::D2r34Vanilla, width)
    }

    /// [`Self::to_server_message`] with the stat-id width and terminator of `profile`.
    #[cfg(any(feature = "client", feature = "server"))]
    pub fn to_server_message_for_profile(
        &self,
        profile: DataProfile,
        width: impl Fn(u16) -> Option<SendWidth>,
    ) -> Result<ServerMessage, StateError> {
        let (unit_type, unit_id) = self.unit();
        Ok(match self {
            Self::On { state, .. } => ServerMessage::DelayedState(s2c::DelayedState {
                unit_type,
                unit_id,
                state: narrow(*state)?,
            }),
            Self::Off { state, .. } => ServerMessage::EndState(s2c::EndState {
                unit_type,
                unit_id,
                state: narrow(*state)?,
            }),
            Self::Set { state, stats, .. } => {
                let mut out = StateWriter::new(8);
                out.stat_list(stats, profile, &width)?;
                ServerMessage::SetState(s2c::SetState {
                    unit_type,
                    unit_id,
                    state: narrow(*state)?,
                    stats: out.bytes,
                })
            }
            Self::All { states, .. } => {
                let mut out = StateWriter::new(7);
                for (state, stats) in states {
                    out.write(u32::from(narrow(*state)?), 8)?;
                    out.write(u32::from(stats.is_some()), 1)?;
                    if let Some(stats) = stats {
                        out.stat_list(stats, profile, &width)?;
                    }
                }
                out.write(u32::from(STATE_LIST_END), 8)?;
                ServerMessage::AddState(s2c::AddState {
                    unit_type,
                    unit_id,
                    stats: out.bytes,
                })
            }
        })
    }

    /// The bytes to send: the ordinary message, or the wide form for a state its byte cannot name.
    /// The receiver must have accepted [`WIDE_STATES`](crate::d2r::WIDE_STATES) for the wide form.
    #[cfg(any(feature = "client", feature = "server"))]
    pub fn encode_for_profile(
        &self,
        profile: DataProfile,
        width: impl Fn(u16) -> Option<SendWidth>,
    ) -> Result<Vec<u8>, StateError> {
        let (op, state, stats) = match self {
            Self::On { state, .. } => (0xA7, *state, None),
            Self::Set { state, stats, .. } => (0xA8, *state, Some(stats)),
            Self::Off { state, .. } => (0xA9, *state, None),
            Self::All { .. } => return Ok(self.to_server_message_for_profile(profile, width)?.encode()),
        };
        if state < u16::from(STATE_LIST_END) {
            return Ok(self.to_server_message_for_profile(profile, width)?.encode());
        }
        let (unit_type, unit_id) = self.unit();
        let mut payload = vec![op, unit_type];
        payload.extend_from_slice(&unit_id.to_le_bytes());
        payload.extend_from_slice(&state.to_le_bytes());
        if let Some(stats) = stats {
            let mut out = StateWriter::new(WIDE_HEADER_LEN);
            out.stat_list(stats, profile, &width)?;
            payload.extend_from_slice(&out.bytes);
        }
        crate::d2r::encode_mod_message(crate::d2r::WIDE_STATES_CHANNEL, &payload).map_err(|_| StateError::PacketTooLong)
    }
}

/// `state` as the byte of the ordinary messages, which reserve 0xFF.
#[cfg(any(feature = "client", feature = "server"))]
fn narrow(state: u16) -> Result<u8, StateError> {
    u8::try_from(state).ok().filter(|&state| state != STATE_LIST_END).ok_or(StateError::ReservedState)
}

/// The fixed fields of a wide state message (`frame` = the whole 0xEC message).
#[cfg(any(feature = "client", feature = "server"))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WideStateHeader {
    /// 0xA7, 0xA8 or 0xA9.
    pub opcode: u8,
    pub unit_type: u8,
    pub unit_id: u32,
    pub state: u16,
}

/// Splits a wide state message into its header, stat stream and length; `None` for any other bytes.
#[cfg(any(feature = "client", feature = "server"))]
fn split_wide_state(data: &[u8]) -> Option<(WideStateHeader, &[u8], usize)> {
    let head: &[u8; 5] = data.first_chunk()?;
    let (channel, len) = (u16::from_le_bytes([head[1], head[2]]), usize::from(u16::from_le_bytes([head[3], head[4]])));
    if head[0] != crate::d2r::MOD_MESSAGE || channel != crate::d2r::WIDE_STATES_CHANNEL {
        return None;
    }
    let payload = data.get(5..5 + len)?;
    let (h, stream) = payload.split_first_chunk::<WIDE_HEADER_LEN>()?;
    let header = WideStateHeader {
        opcode: h[0],
        unit_type: h[1],
        unit_id: u32::from_le_bytes([h[2], h[3], h[4], h[5]]),
        state: u16::from_le_bytes([h[6], h[7]]),
    };
    (matches!(h[0], 0xA7..=0xA9) && header.state >= u16::from(STATE_LIST_END)).then_some((header, stream, 5 + len))
}

/// The header of a complete wide state message, readable without the stat widths.
#[cfg(any(feature = "client", feature = "server"))]
pub fn wide_state_header(frame: &[u8]) -> Option<WideStateHeader> {
    split_wide_state(frame).filter(|&(_, _, length)| length == frame.len()).map(|(header, ..)| header)
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum StateError {
    /// Fewer bytes than the header or the length byte says.
    Short,
    /// The length byte is smaller than the header.
    BadSize(u8),
    NotAStateMessage(u8),
    /// A stat id whose widths the caller does not know.
    UnknownWidth(u16),
    /// A width above 32 bits for this stat.
    Width(u16),
    /// The stream ended inside a list or before its terminator.
    Truncated,
    ReservedState,
    InvalidStat(u16),
    StatOutOfRange(u16),
    PacketTooLong,
}

impl fmt::Display for StateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StateError::Short => write!(f, "state message shorter than its header or length"),
            StateError::BadSize(n) => write!(f, "state message length {n} below its header"),
            StateError::NotAStateMessage(op) => write!(f, "message 0x{op:02X} is not a unit state message"),
            StateError::UnknownWidth(s) => write!(f, "stat {s} has no known send width"),
            StateError::Width(s) => write!(f, "stat {s} send width above 32 bits"),
            StateError::Truncated => write!(f, "state stat stream ended early"),
            StateError::ReservedState => write!(f, "states from 255 up need the wide state message"),
            StateError::InvalidStat(s) => write!(f, "stat {s} cannot be written as a stat-list id"),
            StateError::StatOutOfRange(s) => {
                write!(f, "stat {s} value or parameter exceeds its send width")
            }
            StateError::PacketTooLong => write!(f, "state packet exceeds its 255-byte length field"),
        }
    }
}

impl std::error::Error for StateError {}

/// Decodes one message starting at `data[0]`; returns it and its length.
#[cfg(any(feature = "client", feature = "server"))]
pub fn decode_state_message(
    data: &[u8],
    width: impl Fn(u16) -> Option<SendWidth>,
) -> Result<(StateMessage, usize), StateError> {
    decode_state_message_for_profile(data, DataProfile::D2r34Vanilla, width)
}

/// [`decode_state_message`] with the stat-id width and terminator of `profile`.
#[cfg(any(feature = "client", feature = "server"))]
pub fn decode_state_message_for_profile(
    data: &[u8],
    profile: DataProfile,
    width: impl Fn(u16) -> Option<SendWidth>,
) -> Result<(StateMessage, usize), StateError> {
    let op = *data.first().ok_or(StateError::Short)?;
    let head = |n: usize| if data.len() < n { Err(StateError::Short) } else { Ok(()) };
    let id = |d: &[u8]| u32::from_le_bytes([d[2], d[3], d[4], d[5]]);
    match op {
        0xA7 | 0xA9 => {
            head(7)?;
            let (unit_type, unit_id, state) = (data[1], id(data), u16::from(data[6]));
            Ok((if op == 0xA7 { StateMessage::On { unit_type, unit_id, state } } else { StateMessage::Off { unit_type, unit_id, state } }, 7))
        }
        0xA8 | 0xAA => {
            head(7)?;
            let size = data[6];
            let start = if op == 0xA8 { 8 } else { 7 };
            if usize::from(size) < start {
                return Err(StateError::BadSize(size));
            }
            head(usize::from(size))?;
            let (unit_type, unit_id) = (data[1], id(data));
            let mut r = Bits { data: &data[start..usize::from(size)], pos: 0 };
            let message = if op == 0xA8 {
                StateMessage::Set { unit_type, unit_id, state: u16::from(data[7]), stats: read_list(&mut r, profile, &width)? }
            } else {
                let mut states = Vec::new();
                loop {
                    let state = r.read(8).ok_or(StateError::Truncated)? as u8;
                    if state == STATE_LIST_END {
                        break;
                    }
                    let stats = if r.read(1).ok_or(StateError::Truncated)? == 1 { Some(read_list(&mut r, profile, &width)?) } else { None };
                    states.push((u16::from(state), stats));
                }
                StateMessage::All { unit_type, unit_id, states }
            };
            Ok((message, usize::from(size)))
        }
        crate::d2r::MOD_MESSAGE => {
            let (WideStateHeader { opcode, unit_type, unit_id, state }, stream, length) =
                split_wide_state(data).ok_or(StateError::NotAStateMessage(op))?;
            let message = match opcode {
                0xA7 => StateMessage::On { unit_type, unit_id, state },
                0xA9 => StateMessage::Off { unit_type, unit_id, state },
                _ => StateMessage::Set { unit_type, unit_id, state, stats: read_list(&mut Bits { data: stream, pos: 0 }, profile, &width)? },
            };
            Ok((message, length))
        }
        _ => Err(StateError::NotAStateMessage(op)),
    }
}

#[cfg(any(feature = "client", feature = "server"))]
fn read_list(
    r: &mut Bits,
    profile: DataProfile,
    width: &impl Fn(u16) -> Option<SendWidth>,
) -> Result<Vec<StateStat>, StateError> {
    let mut stats = Vec::new();
    loop {
        let stat = r.read(profile.stat_id_bits()).ok_or(StateError::Truncated)? as u16;
        if stat == profile.stat_id_terminator() {
            return Ok(stats);
        }
        let w = checked_width(stat, width)?;
        let param = if w.param_bits > 0 { r.read(w.param_bits).ok_or(StateError::Truncated)? } else { 0 };
        let raw = r.read(w.bits).ok_or(StateError::Truncated)?;
        let value = if w.signed && w.bits < 32 && raw >> (w.bits - 1) & 1 == 1 { (raw | !0u32 << w.bits) as i32 } else { raw as i32 };
        stats.push(StateStat { stat, param, value });
    }
}

#[cfg(any(feature = "client", feature = "server"))]
fn checked_width(stat: u16, width: &impl Fn(u16) -> Option<SendWidth>) -> Result<SendWidth, StateError> {
    let width = width(stat)
        .filter(|width| width.bits > 0)
        .ok_or(StateError::UnknownWidth(stat))?;
    if width.bits > 32 || width.param_bits > 32 {
        return Err(StateError::Width(stat));
    }
    Ok(width)
}

#[cfg(any(feature = "client", feature = "server"))]
struct StateWriter {
    bytes: Vec<u8>,
    pos: usize,
    bit_limit: usize,
}

#[cfg(any(feature = "client", feature = "server"))]
impl StateWriter {
    fn new(header_len: usize) -> Self {
        Self {
            bytes: Vec::new(),
            pos: 0,
            bit_limit: (usize::from(u8::MAX) - header_len) * 8,
        }
    }

    fn write(&mut self, value: u32, width: u8) -> Result<(), StateError> {
        let end = self.pos + usize::from(width);
        if end > self.bit_limit {
            return Err(StateError::PacketTooLong);
        }
        self.bytes.resize(end.div_ceil(8), 0);
        for bit in self.pos..end {
            let next = ((value >> (bit - self.pos)) & 1) as u8;
            self.bytes[bit / 8] |= next << (bit % 8);
        }
        self.pos = end;
        Ok(())
    }

    fn stat_list(
        &mut self,
        stats: &[StateStat],
        profile: DataProfile,
        width: &impl Fn(u16) -> Option<SendWidth>,
    ) -> Result<(), StateError> {
        let stat_end = profile.stat_id_terminator();
        for &StateStat { stat, param, value } in stats {
            if stat >= stat_end {
                return Err(StateError::InvalidStat(stat));
            }
            let width = checked_width(stat, width)?;
            let param_fits = u64::from(param) < (1_u64 << width.param_bits);
            let value_fits = if width.bits == 32 {
                true // The decoder keeps all 32 bits in StateStat::value.
            } else if width.signed {
                let bound = 1_i32 << (width.bits - 1);
                (-bound..bound).contains(&value)
            } else {
                i64::from(value) >= 0 && i64::from(value) < (1_i64 << width.bits)
            };
            if !param_fits || !value_fits {
                return Err(StateError::StatOutOfRange(stat));
            }
            self.write(u32::from(stat), profile.stat_id_bits())?;
            self.write(param, width.param_bits)?;
            self.write(value as u32, width.bits)?;
        }
        self.write(u32::from(stat_end), profile.stat_id_bits())
    }
}

#[cfg(any(feature = "client", feature = "server"))]
struct Bits<'a> {
    data: &'a [u8],
    pos: usize,
}

#[cfg(any(feature = "client", feature = "server"))]
impl Bits<'_> {
    fn read(&mut self, bits: u8) -> Option<u32> {
        let mut v = 0u64;
        for i in 0..usize::from(bits) {
            let p = self.pos + i;
            let byte = *self.data.get(p / 8)?;
            v |= u64::from(byte >> (p % 8) & 1) << i;
        }
        self.pos += usize::from(bits);
        Some(v as u32)
    }
}

/// The states of one unit as the messages leave them. Known only after that unit's 0xAA and while every later message
/// for it decoded; a failed message makes it unknown until the next 0xAA.
#[cfg(feature = "client")]
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct UnitStates {
    unit: Option<(u8, u32)>,
    states: BTreeMap<u16, Vec<StateStat>>,
    known: bool,
}

#[cfg(feature = "client")]
impl UnitStates {
    /// Tracks the unit `(unit type, unit id)`; other units' messages are ignored.
    pub fn new(unit_type: u8, unit_id: u32) -> Self {
        UnitStates { unit: Some((unit_type, unit_id)), ..Default::default() }
    }

    pub fn apply(&mut self, message: &StateMessage) {
        if Some(message.unit()) != self.unit {
            return;
        }
        match message {
            StateMessage::On { state, .. } => {
                self.states.insert(*state, Vec::new());
            }
            StateMessage::Set { state, stats, .. } => {
                self.states.insert(*state, stats.clone());
            }
            StateMessage::Off { state, .. } => {
                self.states.remove(state);
            }
            StateMessage::All { states, .. } => {
                self.states = states.iter().map(|(s, stats)| (*s, stats.clone().unwrap_or_default())).collect();
                self.known = true;
            }
        }
    }

    /// A message for this unit could not be decoded (its bytes and unit header are still known to the caller).
    pub fn lost(&mut self) {
        self.known = false;
    }

    /// Every stat of every active state; `None` before the unit's 0xAA or after a lost message.
    pub fn stats(&self) -> Option<Vec<StateStat>> {
        self.known.then(|| self.states.values().flatten().copied().collect())
    }

    /// `None` until the state observation is complete. `Some(None)` confirms absence.
    /// A present state with an empty slice has no reported stat value.
    pub fn observe_state(&self, state: u16) -> Option<Option<&[StateStat]>> {
        self.known.then(|| self.states.get(&state).map(Vec::as_slice))
    }

    /// The tracked unit `(unit type, unit id)`.
    pub fn unit(&self) -> Option<(u8, u32)> {
        self.unit
    }

    pub fn has(&self, state: u16) -> bool {
        self.states.contains_key(&state)
    }
}

#[cfg(all(test, feature = "client", feature = "server"))]
mod tests {
    use super::*;

    /// Hand-written widths (not the installed table): stat 39 signed 9 bits, stat 40 signed 9 bits, stat 97 with a
    /// 9-bit param and 6-bit value.
    fn width(stat: u16) -> Option<SendWidth> {
        match stat {
            39 | 40 => Some(SendWidth { bits: 9, param_bits: 0, signed: true }),
            97 => Some(SendWidth { bits: 6, param_bits: 9, signed: false }),
            _ => None,
        }
    }

    #[derive(Default)]
    struct W {
        bytes: Vec<u8>,
        pos: usize,
    }

    impl W {
        fn put(&mut self, v: u32, bits: usize) -> &mut Self {
            for i in 0..bits {
                if self.pos / 8 == self.bytes.len() {
                    self.bytes.push(0);
                }
                self.bytes[self.pos / 8] |= ((v >> i & 1) as u8) << (self.pos % 8);
                self.pos += 1;
            }
            self
        }
    }

    fn message(op: u8, state: Option<u8>, stream: &[u8]) -> Vec<u8> {
        let mut m = vec![op, 0];
        m.extend(7u32.to_le_bytes());
        let head = if state.is_some() { 8 } else { 7 };
        m.push((head + stream.len()) as u8);
        m.extend(state);
        m.extend(stream);
        m
    }

    #[test]
    fn set_state_reads_signed_values_and_params() {
        let mut w = W::default();
        w.put(39, 9).put(30, 9).put(40, 9).put((-5i32 as u32) & 0x1FF, 9).put(97, 9).put(123, 9).put(4, 6).put(0x1FF, 9);
        let m = message(0xA8, Some(3), &w.bytes);
        let mut next = m.clone();
        next.push(0xEE);
        let (msg, len) = decode_state_message(&next, width).unwrap();
        assert_eq!(len, m.len());
        assert_eq!(msg, StateMessage::Set {
            unit_type: 0,
            unit_id: 7,
            state: 3,
            stats: vec![
                StateStat { stat: 39, param: 0, value: 30 },
                StateStat { stat: 40, param: 0, value: -5 },
                StateStat { stat: 97, param: 123, value: 4 }
            ]
        });
        assert_eq!(msg.to_server_message(width).unwrap().encode(), m);
    }

    #[test]
    fn all_states_and_the_tracker() {
        let mut w = W::default();
        // state 83 with fire resist 20, state 9 without stats, state 181 with an empty list flag 0, then 0xFF
        w.put(83, 8).put(1, 1).put(39, 9).put(20, 9).put(0x1FF, 9).put(9, 8).put(0, 1).put(0xFF, 8);
        let (all, _) = decode_state_message(&message(0xAA, None, &w.bytes), width).unwrap();
        let mut t = UnitStates::new(0, 7);
        assert_eq!(t.stats(), None, "unknown before the unit's 0xAA");
        t.apply(&StateMessage::Set { unit_type: 0, unit_id: 7, state: 3, stats: vec![StateStat { stat: 39, param: 0, value: 1 }] });
        assert_eq!(t.stats(), None);
        t.apply(&all);
        assert_eq!(t.stats(), Some(vec![StateStat { stat: 39, param: 0, value: 20 }]), "0xAA replaces every state");
        assert!(t.has(9));
        t.apply(&StateMessage::Set { unit_type: 0, unit_id: 7, state: 3, stats: vec![StateStat { stat: 40, param: 0, value: 5 }] });
        t.apply(&StateMessage::Off { unit_type: 0, unit_id: 7, state: 83 });
        t.apply(&StateMessage::Off { unit_type: 1, unit_id: 7, state: 3 });
        assert_eq!(t.stats(), Some(vec![StateStat { stat: 40, param: 0, value: 5 }]), "other units ignored");
        t.apply(&StateMessage::On { unit_type: 0, unit_id: 7, state: 3 });
        assert_eq!(t.stats(), Some(vec![]), "0xA7: the state has no stat list now");
        t.lost();
        assert_eq!(t.stats(), None);
    }

    #[test]
    fn unreadable_lists_are_errors() {
        let mut w = W::default();
        w.put(41, 9).put(0, 9).put(0x1FF, 9);
        assert_eq!(decode_state_message(&message(0xA8, Some(5), &w.bytes), width), Err(StateError::UnknownWidth(41)));
        let mut w = W::default();
        w.put(39, 9).put(3, 9);
        assert_eq!(decode_state_message(&message(0xA8, Some(5), &w.bytes), width), Err(StateError::Truncated));
        let m = message(0xA8, Some(5), &[0xFF, 0x01]);
        assert_eq!(decode_state_message(&m[..m.len() - 1], width), Err(StateError::Short));
        assert_eq!(decode_state_message(&[0xA8, 0, 7, 0, 0, 0, 7, 0], width), Err(StateError::BadSize(7)));
        assert_eq!(decode_state_message(&[0xA9, 0, 7, 0, 0, 0, 83], width).unwrap(), (StateMessage::Off { unit_type: 0, unit_id: 7, state: 83 }, 7));
        assert_eq!(decode_state_message(&[0x1D], width), Err(StateError::NotAStateMessage(0x1D)));
    }

    #[test]
    fn encode_reference_player_state_snapshot() {
        let message = StateMessage::All {
            unit_type: 0,
            unit_id: 1,
            states: vec![(105, Some(vec![StateStat { stat: 172, param: 0, value: 2 }]))],
        };
        let width = |stat| (stat == 172).then_some(SendWidth {
            bits: 2,
            param_bits: 0,
            signed: false,
        });
        // A join's first state message, after the player assignment.
        let bytes = [0xAA, 0, 1, 0, 0, 0, 12, 0x69, 0x59, 0xF9, 0xFF, 0x1F];
        assert_eq!(message.to_server_message(width).unwrap().encode(), bytes);
        assert_eq!(decode_state_message(&bytes, width), Ok((message, bytes.len())));
    }

    #[test]
    fn state_encoding_rejects_values_that_would_change_on_the_wire() {
        let encode = |stat| StateMessage::Set {
            unit_type: 0,
            unit_id: 1,
            state: 3,
            stats: vec![stat],
        }.to_server_message(width);
        assert_eq!(
            encode(StateStat { stat: 39, param: 0, value: 256 }),
            Err(StateError::StatOutOfRange(39)),
        );
        assert_eq!(
            encode(StateStat { stat: 97, param: 512, value: 3 }),
            Err(StateError::StatOutOfRange(97)),
        );
        assert_eq!(
            encode(StateStat { stat: 0x1FF, param: 0, value: 0 }),
            Err(StateError::InvalidStat(0x1FF)),
        );
        assert_eq!(
            encode(StateStat { stat: 41, param: 0, value: 0 }),
            Err(StateError::UnknownWidth(41)),
        );
        let reserved_state = StateMessage::All {
            unit_type: 0,
            unit_id: 1,
            states: vec![(u16::from(STATE_LIST_END), None)],
        };
        assert_eq!(
            reserved_state.to_server_message(width),
            Err(StateError::ReservedState),
        );
    }

    /// Stat ids across the vanilla and extended ranges: 0 signed 12 bits, 255 with a 4-bit param, 510 signed 9 bits,
    /// 511 signed with a 3-bit param, 538 unsigned 16 bits with a 5-bit param.
    fn wide_width(stat: u16) -> Option<SendWidth> {
        match stat {
            0 => Some(SendWidth { bits: 12, param_bits: 0, signed: true }),
            255 => Some(SendWidth { bits: 8, param_bits: 4, signed: false }),
            510 => Some(SendWidth { bits: 9, param_bits: 0, signed: true }),
            511 | 0x3FF | 0x400 => Some(SendWidth { bits: 11, param_bits: 3, signed: true }),
            538 => Some(SendWidth { bits: 16, param_bits: 5, signed: false }),
            _ => None,
        }
    }

    fn wide_stats() -> Vec<StateStat> {
        vec![
            StateStat { stat: 0, param: 0, value: -2000 },
            StateStat { stat: 255, param: 9, value: 200 },
            StateStat { stat: 510, param: 0, value: -256 },
            StateStat { stat: 511, param: 5, value: -7 },
            StateStat { stat: 538, param: 31, value: 65535 },
        ]
    }

    const EXTENDED: DataProfile = DataProfile::D2r34Extended;
    const VANILLA: DataProfile = DataProfile::D2r34Vanilla;

    #[test]
    fn extended_set_state_round_trips_wide_stat_ids() {
        let message = StateMessage::Set { unit_type: 0, unit_id: 7, state: 3, stats: wide_stats() };
        let bytes = message.to_server_message_for_profile(EXTENDED, wide_width).unwrap().encode();
        let mut next = bytes.clone();
        next.push(0xEE);
        assert_eq!(
            decode_state_message_for_profile(&next, EXTENDED, wide_width),
            Ok((message, bytes.len()))
        );
    }

    #[test]
    fn states_from_255_travel_in_the_wide_message() {
        let (unit_type, unit_id) = (1, 0x4433_2211);
        let on = StateMessage::On { unit_type, unit_id, state: 255 };
        assert_eq!(
            on.encode_for_profile(EXTENDED, wide_width).unwrap(),
            [0xEC, 0xFF, 0xFF, 8, 0, 0xA7, 1, 0x11, 0x22, 0x33, 0x44, 0xFF, 0]
        );
        for state in [255, 256, 313, 511] {
            for message in [
                StateMessage::On { unit_type, unit_id, state },
                StateMessage::Set { unit_type, unit_id, state, stats: wide_stats() },
                StateMessage::Set { unit_type, unit_id, state, stats: vec![] },
                StateMessage::Off { unit_type, unit_id, state },
            ] {
                assert_eq!(message.to_server_message_for_profile(EXTENDED, wide_width), Err(StateError::ReservedState));
                let bytes = message.encode_for_profile(EXTENDED, wide_width).unwrap();
                assert_eq!(crate::d2r::frame_len(&bytes).unwrap(), Some(bytes.len()));
                let header = wide_state_header(&bytes).unwrap();
                assert_eq!((header.unit_type, header.unit_id, header.state), (unit_type, unit_id, state));
                let mut next = bytes.clone();
                next.push(0xEE);
                assert_eq!(decode_state_message_for_profile(&next, EXTENDED, wide_width), Ok((message, bytes.len())));
                assert_eq!(decode_state_message_for_profile(&bytes[..bytes.len() - 1], EXTENDED, wide_width), Err(StateError::NotAStateMessage(0xEC)));
            }
        }
    }

    #[test]
    fn states_a_byte_can_name_keep_their_ordinary_bytes() {
        for state in [0, 83, 254] {
            let message = StateMessage::Set { unit_type: 0, unit_id: 7, state, stats: wide_stats() };
            let ordinary = message.to_server_message_for_profile(EXTENDED, wide_width).unwrap().encode();
            assert_eq!(message.encode_for_profile(EXTENDED, wide_width), Ok(ordinary));
        }
        let low = crate::d2r::encode_mod_message(crate::d2r::WIDE_STATES_CHANNEL, &[0xA7, 0, 7, 0, 0, 0, 254, 0]).unwrap();
        assert_eq!(wide_state_header(&low), None, "a state with an ordinary message never uses the wide one");
        let other = crate::d2r::encode_mod_message(1, &[0xA7, 0, 7, 0, 0, 0, 44, 1]).unwrap();
        assert_eq!(wide_state_header(&other), None, "another mod's channel");
    }

    #[test]
    fn a_full_list_replaces_the_wide_states_too() {
        let mut t = UnitStates::new(0, 7);
        t.apply(&StateMessage::All { unit_type: 0, unit_id: 7, states: vec![(9, None)] });
        t.apply(&StateMessage::On { unit_type: 0, unit_id: 7, state: 300 });
        assert!(t.has(300) && !t.has(44));
        t.apply(&StateMessage::All { unit_type: 0, unit_id: 7, states: vec![(9, None)] });
        assert!(!t.has(300));
    }

    #[test]
    fn extended_all_states_round_trips_wide_stat_ids() {
        let message = StateMessage::All {
            unit_type: 0,
            unit_id: 7,
            states: vec![(83, Some(wide_stats())), (9, None), (12, Some(vec![]))],
        };
        let bytes = message.to_server_message_for_profile(EXTENDED, wide_width).unwrap().encode();
        assert_eq!(
            decode_state_message_for_profile(&bytes, EXTENDED, wide_width),
            Ok((message, bytes.len()))
        );
    }

    #[test]
    fn extended_stream_ends_at_the_ten_bit_terminator() {
        let mut w = W::default();
        w.put(511, 10).put(5, 3).put(0x7F9, 11).put(0x3FF, 10);
        let (msg, _) = decode_state_message_for_profile(&message(0xA8, Some(3), &w.bytes), EXTENDED, wide_width).unwrap();
        assert_eq!(
            msg,
            StateMessage::Set { unit_type: 0, unit_id: 7, state: 3, stats: vec![StateStat { stat: 511, param: 5, value: -7 }] }
        );
    }

    #[test]
    fn extended_encoding_rejects_the_terminator_and_above() {
        for stat in [0x3FF, 0x400] {
            let message = StateMessage::Set { unit_type: 0, unit_id: 1, state: 3, stats: vec![StateStat { stat, param: 0, value: 0 }] };
            assert_eq!(
                message.to_server_message_for_profile(EXTENDED, wide_width),
                Err(StateError::InvalidStat(stat))
            );
            let all = StateMessage::All { unit_type: 0, unit_id: 1, states: vec![(1, Some(vec![StateStat { stat, param: 0, value: 0 }]))] };
            assert_eq!(all.to_server_message_for_profile(EXTENDED, wide_width), Err(StateError::InvalidStat(stat)));
        }
    }

    #[test]
    fn vanilla_encoding_rejects_stat_ids_past_the_nine_bit_range() {
        for stat in [0x1FF, 538] {
            let message = StateMessage::Set { unit_type: 0, unit_id: 1, state: 3, stats: vec![StateStat { stat, param: 0, value: 0 }] };
            assert_eq!(message.to_server_message(wide_width), Err(StateError::InvalidStat(stat)));
            assert_eq!(
                message.to_server_message_for_profile(VANILLA, wide_width),
                Err(StateError::InvalidStat(stat))
            );
        }
    }

    #[test]
    fn vanilla_state_bytes_are_unchanged() {
        let stat = StateStat { stat: 39, param: 0, value: 20 };
        let set = StateMessage::Set { unit_type: 0, unit_id: 1, state: 3, stats: vec![stat] };
        let a8 = [0xA8, 0, 1, 0, 0, 0, 12, 3, 0x27, 0x28, 0xFC, 0x07];
        assert_eq!(set.to_server_message(width).unwrap().encode(), a8);
        assert_eq!(set.to_server_message_for_profile(VANILLA, width).unwrap().encode(), a8);
        assert_eq!(decode_state_message(&a8, width), Ok((set.clone(), a8.len())));
        let a8_extended = [0xA8, 0, 1, 0, 0, 0, 12, 3, 0x27, 0x50, 0xF8, 0x1F];
        assert_eq!(set.to_server_message_for_profile(EXTENDED, width).unwrap().encode(), a8_extended);

        let all = StateMessage::All { unit_type: 0, unit_id: 1, states: vec![(83, Some(vec![stat])), (9, None)] };
        let aa = [0xAA, 0, 1, 0, 0, 0, 14, 0x53, 0x4F, 0x50, 0xF8, 0x9F, 0xE0, 0x1F];
        assert_eq!(all.to_server_message(width).unwrap().encode(), aa);
        assert_eq!(decode_state_message(&aa, width), Ok((all.clone(), aa.len())));
        let aa_extended = [0xAA, 0, 1, 0, 0, 0, 14, 0x53, 0x4F, 0xA0, 0xF0, 0x7F, 0x82, 0x7F];
        assert_eq!(all.to_server_message_for_profile(EXTENDED, width).unwrap().encode(), aa_extended);
        assert_eq!(decode_state_message_for_profile(&aa_extended, EXTENDED, width), Ok((all, aa_extended.len())));
    }

    #[test]
    fn state_encoding_honors_the_single_byte_packet_length() {
        let encode = |count| StateMessage::All {
            unit_type: 0,
            unit_id: 1,
            states: (0..count).map(|id| (id, None)).collect(),
        }.to_server_message(width);
        let full = encode(219).unwrap().encode();
        assert_eq!(full.len(), 255);
        assert_eq!(full[6], 255);
        assert_eq!(encode(220), Err(StateError::PacketTooLong));
    }
}
