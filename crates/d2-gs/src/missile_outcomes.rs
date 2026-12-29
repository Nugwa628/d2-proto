//! Batched missile outcome messages carried over `0xEC` channel [`MISSILE_OUTCOMES_CHANNEL`].

use std::io::{self, Error, ErrorKind};

use crate::d2r::{MISSILE_OUTCOMES_CHANNEL, MOD_MESSAGE, encode_mod_message};

pub const VERSION: u8 = 1;
/// Leaves room for the 5-byte `0xEC` header within a 512-byte egress frame node.
pub const MAX_BATCH_PAYLOAD: usize = 507;

pub const FLAG_STOPPED: u8 = 0x01;
pub const FLAG_LANDED: u8 = 0x02;
pub const FLAG_PIERCED: u8 = 0x04;
pub const FLAG_EXPLODE: u8 = 0x08;

pub const OWNER_PLAYER: u8 = 0;
pub const OWNER_MONSTER: u8 = 1;

const TAG_LAUNCH: u8 = 0x01;
const TAG_CONTACT: u8 = 0x02;
const TAG_RETIRE_WALL: u8 = 0x03;

const LAUNCH_WIRE_LEN: usize = 23;
const CONTACT_WIRE_LEN: usize = 15;
const RETIRE_WALL_WIRE_LEN: usize = 9;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MissileOutcome {
    Launch {
        guid: u32,
        owner_kind: u8,
        owner_guid: u32,
        skill_id: u16,
        missile_id: u16,
        origin: (u16, u16),
        dir_q12: (i16, i16),
        pierce_budget: u8,
    },
    Contact {
        guid: u32,
        target_kind: u8,
        target_guid: u32,
        cell: (u16, u16),
        flags: u8,
    },
    RetireWall {
        guid: u32,
        cell: (u16, u16),
    },
}

impl MissileOutcome {
    const fn wire_len(self) -> usize {
        match self {
            Self::Launch { .. } => LAUNCH_WIRE_LEN,
            Self::Contact { .. } => CONTACT_WIRE_LEN,
            Self::RetireWall { .. } => RETIRE_WALL_WIRE_LEN,
        }
    }

    fn write_to(self, out: &mut Vec<u8>) {
        match self {
            Self::Launch {
                guid,
                owner_kind,
                owner_guid,
                skill_id,
                missile_id,
                origin: (origin_x, origin_y),
                dir_q12: (dir_x, dir_y),
                pierce_budget,
            } => {
                out.push(TAG_LAUNCH);
                out.extend_from_slice(&guid.to_le_bytes());
                out.push(owner_kind);
                out.extend_from_slice(&owner_guid.to_le_bytes());
                out.extend_from_slice(&skill_id.to_le_bytes());
                out.extend_from_slice(&missile_id.to_le_bytes());
                out.extend_from_slice(&origin_x.to_le_bytes());
                out.extend_from_slice(&origin_y.to_le_bytes());
                out.extend_from_slice(&dir_x.to_le_bytes());
                out.extend_from_slice(&dir_y.to_le_bytes());
                out.push(pierce_budget);
            }
            Self::Contact {
                guid,
                target_kind,
                target_guid,
                cell: (cell_x, cell_y),
                flags,
            } => {
                out.push(TAG_CONTACT);
                out.extend_from_slice(&guid.to_le_bytes());
                out.push(target_kind);
                out.extend_from_slice(&target_guid.to_le_bytes());
                out.extend_from_slice(&cell_x.to_le_bytes());
                out.extend_from_slice(&cell_y.to_le_bytes());
                out.push(flags);
            }
            Self::RetireWall { guid, cell: (cell_x, cell_y) } => {
                out.push(TAG_RETIRE_WALL);
                out.extend_from_slice(&guid.to_le_bytes());
                out.extend_from_slice(&cell_x.to_le_bytes());
                out.extend_from_slice(&cell_y.to_le_bytes());
            }
        }
    }
}

fn invalid_data(msg: impl Into<String>) -> Error {
    Error::new(ErrorKind::InvalidData, msg.into())
}

fn read_u16_le(bytes: &[u8]) -> u16 {
    u16::from_le_bytes([bytes[0], bytes[1]])
}

fn read_i16_le(bytes: &[u8]) -> i16 {
    i16::from_le_bytes([bytes[0], bytes[1]])
}

fn read_u32_le(bytes: &[u8]) -> u32 {
    u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

/// Encodes `events` into `0xEC` frames whose payloads fit within [`MAX_BATCH_PAYLOAD`] (frames `<= 512` bytes).
pub fn encode_batch_frames(events: &[MissileOutcome]) -> Vec<Vec<u8>> {
    if events.is_empty() {
        return Vec::new();
    }
    let mut frames = Vec::new();
    let mut payload = Vec::with_capacity(MAX_BATCH_PAYLOAD);
    payload.push(VERSION);

    for &event in events {
        let len = event.wire_len();
        if payload.len() + len > MAX_BATCH_PAYLOAD {
            frames.push(
                encode_mod_message(MISSILE_OUTCOMES_CHANNEL, &payload)
                    .expect("missile outcomes batch fits within mod message limits"),
            );
            payload.clear();
            payload.push(VERSION);
        }
        event.write_to(&mut payload);
    }

    if payload.len() > 1 {
        frames.push(
            encode_mod_message(MISSILE_OUTCOMES_CHANNEL, &payload)
                .expect("missile outcomes batch fits within mod message limits"),
        );
    }
    frames
}

/// Decodes one versioned missile outcomes batch payload (the body inside a `0xEC` frame).
pub fn decode_batch(payload: &[u8]) -> io::Result<Vec<MissileOutcome>> {
    let Some(&version) = payload.first() else {
        return Err(invalid_data("empty missile outcomes batch payload"));
    };
    if version != VERSION {
        return Err(invalid_data(format!("unsupported missile outcomes version {version}")));
    }

    let mut events = Vec::new();
    let mut pos = 1;
    while pos < payload.len() {
        let tag = payload[pos];
        match tag {
            TAG_LAUNCH => {
                let Some(rec) = payload.get(pos..pos + LAUNCH_WIRE_LEN) else {
                    return Err(invalid_data("truncated missile outcome Launch record"));
                };
                events.push(MissileOutcome::Launch {
                    guid: read_u32_le(&rec[1..5]),
                    owner_kind: rec[5],
                    owner_guid: read_u32_le(&rec[6..10]),
                    skill_id: read_u16_le(&rec[10..12]),
                    missile_id: read_u16_le(&rec[12..14]),
                    origin: (read_u16_le(&rec[14..16]), read_u16_le(&rec[16..18])),
                    dir_q12: (read_i16_le(&rec[18..20]), read_i16_le(&rec[20..22])),
                    pierce_budget: rec[22],
                });
                pos += LAUNCH_WIRE_LEN;
            }
            TAG_CONTACT => {
                let Some(rec) = payload.get(pos..pos + CONTACT_WIRE_LEN) else {
                    return Err(invalid_data("truncated missile outcome Contact record"));
                };
                events.push(MissileOutcome::Contact {
                    guid: read_u32_le(&rec[1..5]),
                    target_kind: rec[5],
                    target_guid: read_u32_le(&rec[6..10]),
                    cell: (read_u16_le(&rec[10..12]), read_u16_le(&rec[12..14])),
                    flags: rec[14],
                });
                pos += CONTACT_WIRE_LEN;
            }
            TAG_RETIRE_WALL => {
                let Some(rec) = payload.get(pos..pos + RETIRE_WALL_WIRE_LEN) else {
                    return Err(invalid_data("truncated missile outcome RetireWall record"));
                };
                events.push(MissileOutcome::RetireWall {
                    guid: read_u32_le(&rec[1..5]),
                    cell: (read_u16_le(&rec[5..7]), read_u16_le(&rec[7..9])),
                });
                pos += RETIRE_WALL_WIRE_LEN;
            }
            other => {
                return Err(invalid_data(format!("unknown missile outcome tag 0x{other:02X}")));
            }
        }
    }
    Ok(events)
}

/// Returns true iff `frame` begins with a `0xEC` header addressed to [`MISSILE_OUTCOMES_CHANNEL`].
pub fn is_missile_outcomes_frame(frame: &[u8]) -> bool {
    frame.len() >= 5
        && frame[0] == MOD_MESSAGE
        && u16::from_le_bytes([frame[1], frame[2]]) == MISSILE_OUTCOMES_CHANNEL
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::d2r::{WIDE_STATES_CHANNEL, decode_mod_message};

    fn sample_launch(guid: u32) -> MissileOutcome {
        MissileOutcome::Launch {
            guid,
            owner_kind: OWNER_PLAYER,
            owner_guid: 0x0102_0304,
            skill_id: 22,
            missile_id: 77,
            origin: (5120, 6240),
            dir_q12: (-2896, 2896),
            pierce_budget: 3,
        }
    }

    fn sample_contact(guid: u32) -> MissileOutcome {
        MissileOutcome::Contact {
            guid,
            target_kind: OWNER_MONSTER,
            target_guid: 0x1122_3344,
            cell: (5130, 6250),
            flags: FLAG_LANDED | FLAG_PIERCED,
        }
    }

    fn sample_retire_wall(guid: u32) -> MissileOutcome {
        MissileOutcome::RetireWall { guid, cell: (5145, 6265) }
    }

    #[test]
    fn empty_input_produces_no_frames() {
        assert!(encode_batch_frames(&[]).is_empty());
        assert_eq!(decode_batch(&[VERSION]).unwrap(), Vec::new());
    }

    #[test]
    fn individual_and_mixed_records_round_trip_with_exact_wire_sizes() {
        let launch = sample_launch(10);
        let contact = sample_contact(11);
        let retire = sample_retire_wall(12);

        for (event, record_len) in [
            (launch, LAUNCH_WIRE_LEN),
            (contact, CONTACT_WIRE_LEN),
            (retire, RETIRE_WALL_WIRE_LEN),
        ] {
            let frames = encode_batch_frames(&[event]);
            assert_eq!(frames.len(), 1);
            assert!(is_missile_outcomes_frame(&frames[0]));
            assert_eq!(frames[0].len(), 5 + 1 + record_len);
            let (channel, payload) = decode_mod_message(&frames[0]).unwrap();
            assert_eq!(channel, MISSILE_OUTCOMES_CHANNEL);
            assert_eq!(payload.len(), 1 + record_len);
            assert_eq!(decode_batch(&payload).unwrap(), vec![event]);
        }

        let mixed = vec![
            launch,
            contact,
            MissileOutcome::Contact {
                guid: 10,
                target_kind: OWNER_MONSTER,
                target_guid: 99,
                cell: (5140, 6260),
                flags: FLAG_STOPPED | FLAG_LANDED | FLAG_EXPLODE,
            },
            retire,
        ];
        let frames = encode_batch_frames(&mixed);
        assert_eq!(frames.len(), 1);
        assert!(frames[0].len() <= 512);
        let (channel, payload) = decode_mod_message(&frames[0]).unwrap();
        assert_eq!(channel, MISSILE_OUTCOMES_CHANNEL);
        assert_eq!(decode_batch(&payload).unwrap(), mixed);
    }

    #[test]
    fn chunking_keeps_every_frame_within_512_bytes_and_preserves_order() {
        let exact_fit: Vec<MissileOutcome> = (0..22).map(sample_launch).collect();
        let exact_frames = encode_batch_frames(&exact_fit);
        assert_eq!(exact_frames.len(), 1);
        assert_eq!(exact_frames[0].len(), 512);

        let one_over: Vec<MissileOutcome> = (0..23).map(sample_launch).collect();
        let over_frames = encode_batch_frames(&one_over);
        assert_eq!(over_frames.len(), 2);
        assert_eq!(over_frames[0].len(), 512);
        assert_eq!(over_frames[1].len(), 5 + 1 + LAUNCH_WIRE_LEN);

        let mut mixed = Vec::new();
        for i in 0..80u32 {
            match i % 3 {
                0 => mixed.push(sample_launch(i)),
                1 => mixed.push(sample_contact(i)),
                _ => mixed.push(sample_retire_wall(i)),
            }
        }
        let frames = encode_batch_frames(&mixed);
        assert!(frames.len() >= 3);
        let mut decoded = Vec::new();
        for frame in &frames {
            assert!(frame.len() <= 512, "frame len {} exceeded 512", frame.len());
            assert!(is_missile_outcomes_frame(frame));
            let (channel, payload) = decode_mod_message(frame).unwrap();
            assert_eq!(channel, MISSILE_OUTCOMES_CHANNEL);
            assert!(payload.len() <= MAX_BATCH_PAYLOAD);
            decoded.extend(decode_batch(&payload).unwrap());
        }
        assert_eq!(decoded, mixed);
    }

    #[test]
    fn decode_batch_rejects_empty_bad_version_truncated_and_unknown_tag() {
        assert_eq!(decode_batch(&[]).unwrap_err().kind(), ErrorKind::InvalidData);
        for bad_version in [0u8, 2, 0xFF] {
            assert_eq!(decode_batch(&[bad_version]).unwrap_err().kind(), ErrorKind::InvalidData);
        }

        for (event, len) in [
            (sample_launch(1), LAUNCH_WIRE_LEN),
            (sample_contact(2), CONTACT_WIRE_LEN),
            (sample_retire_wall(3), RETIRE_WALL_WIRE_LEN),
        ] {
            let frames = encode_batch_frames(&[event]);
            let (_, payload) = decode_mod_message(&frames[0]).unwrap();
            for cut in 2..payload.len() {
                assert_eq!(
                    decode_batch(&payload[..cut]).unwrap_err().kind(),
                    ErrorKind::InvalidData,
                    "expected InvalidData for cut={cut} on record len {len}",
                );
            }
        }

        let frames = encode_batch_frames(&[sample_retire_wall(7)]);
        let (_, mut payload) = decode_mod_message(&frames[0]).unwrap();
        for unknown_tag in [0x00u8, 0x04, 0xFF] {
            assert_eq!(decode_batch(&[VERSION, unknown_tag]).unwrap_err().kind(), ErrorKind::InvalidData);
            payload.push(unknown_tag);
            assert_eq!(decode_batch(&payload).unwrap_err().kind(), ErrorKind::InvalidData);
            payload.pop();
        }
    }

    #[test]
    fn frame_detector_checks_opcode_length_and_channel() {
        let valid = encode_batch_frames(&[sample_retire_wall(1)]).pop().unwrap();
        assert!(is_missile_outcomes_frame(&valid));
        assert!(!is_missile_outcomes_frame(&valid[..4]));
        assert!(!is_missile_outcomes_frame(&[]));

        let wrong_op = [0xEB, 0xFD, 0xFF, 0, 0];
        assert!(!is_missile_outcomes_frame(&wrong_op));

        let wide_states = encode_mod_message(WIDE_STATES_CHANNEL, &[0xA7]).unwrap();
        assert!(!is_missile_outcomes_frame(&wide_states));

        let other_mod = encode_mod_message(1, &[VERSION]).unwrap();
        assert!(!is_missile_outcomes_frame(&other_mod));
    }
}
