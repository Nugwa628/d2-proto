//! Wire codec of the `vendor-refresh` builtin: reroll a vendor's stock on request.
//!
//! ## Wire sub-protocol on the `vendor-refresh` dynamic `0xEC` channel
//! - `0x01` **C2S `RequestReroll`** (`5` bytes): `[0x01][npc_unit_id: u32 LE]`
//! - `0x02` **S2C `RerollReply`** (`13..=213` bytes):
//!   `[0x02][status: u8][npc_unit_id: u32 LE][item_count: u16 LE][generation: u32 LE][msg_len: u8][msg]`
//!   - `status`: `0` ok, `1` unsupported, `2` unknown unit, `3` invalid request, `4` denied, `5` rate limited.
//!   - `msg` is a UTF-8 refusal reason of at most 200 bytes; empty on success.
//!
//! Malformed frames are dropped without a reply.

use crate::net::{BridgeError, VendorRerollOutcome};

pub const SUB_OP_REQUEST_REROLL: u8 = 0x01;
pub const SUB_OP_REROLL_REPLY: u8 = 0x02;
/// Hook dispatched after every successful reroll.
pub const REROLLED_HOOK: &str = "mod:vendor-refresh.rerolled";

pub const STATUS_OK: u8 = 0;
pub const STATUS_UNSUPPORTED: u8 = 1;
pub const STATUS_UNKNOWN_UNIT: u8 = 2;
pub const STATUS_INVALID_REQUEST: u8 = 3;
pub const STATUS_DENIED: u8 = 4;
pub const STATUS_RATE_LIMITED: u8 = 5;

pub const MAX_MESSAGE_BYTES: usize = 200;
/// Replies stay within this many bytes.
pub const MAX_REPLY_BYTES: usize = 224;
/// Length of a reply before its message.
const REPLY_HEADER: usize = 13;

/// Status code a bridge failure is reported with.
pub fn status_of(error: &BridgeError) -> u8 {
    match error {
        BridgeError::Unsupported => STATUS_UNSUPPORTED,
        BridgeError::UnknownUnit(_) => STATUS_UNKNOWN_UNIT,
        BridgeError::InvalidRequest(_) => STATUS_INVALID_REQUEST,
        BridgeError::Denied(_) => STATUS_DENIED,
    }
}

/// Encode a `0x01 RequestReroll`.
pub fn encode_request(npc_unit_id: u32) -> Vec<u8> {
    let mut out = vec![SUB_OP_REQUEST_REROLL];
    out.extend_from_slice(&npc_unit_id.to_le_bytes());
    out
}

/// Decodes a `0x01 RequestReroll` into the vendor unit id.
pub fn decode_request(payload: &[u8]) -> Option<u32> {
    let &[SUB_OP_REQUEST_REROLL, a, b, c, d] = payload else { return None };
    Some(u32::from_le_bytes([a, b, c, d]))
}

/// Encode an `0x02 RerollReply`, cutting the message at a character boundary within the limit.
pub fn encode_reply(status: u8, npc_unit_id: u32, outcome: VendorRerollOutcome, message: &str) -> Vec<u8> {
    let mut end = message.len().min(MAX_MESSAGE_BYTES);
    while !message.is_char_boundary(end) {
        end -= 1;
    }
    let mut out = Vec::with_capacity(REPLY_HEADER + end);
    out.push(SUB_OP_REROLL_REPLY);
    out.push(status);
    out.extend_from_slice(&npc_unit_id.to_le_bytes());
    out.extend_from_slice(&outcome.item_count.to_le_bytes());
    out.extend_from_slice(&outcome.generation.to_le_bytes());
    out.push(end as u8);
    out.extend_from_slice(&message.as_bytes()[..end]);
    out
}

/// A decoded `0x02 RerollReply`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RerollReply {
    pub status: u8,
    pub npc_unit_id: u32,
    pub outcome: VendorRerollOutcome,
    pub message: String,
}

/// Decodes a reply; the message length must match the frame exactly and be UTF-8.
pub fn decode_reply(frame: &[u8]) -> Option<RerollReply> {
    if frame.len() < REPLY_HEADER || frame.len() > MAX_REPLY_BYTES || frame[0] != SUB_OP_REROLL_REPLY {
        return None;
    }
    let message = &frame[REPLY_HEADER..];
    if usize::from(frame[12]) != message.len() || message.len() > MAX_MESSAGE_BYTES {
        return None;
    }
    Some(RerollReply {
        status: frame[1],
        npc_unit_id: u32::from_le_bytes([frame[2], frame[3], frame[4], frame[5]]),
        outcome: VendorRerollOutcome {
            item_count: u16::from_le_bytes([frame[6], frame[7]]),
            generation: u32::from_le_bytes([frame[8], frame[9], frame[10], frame[11]]),
        },
        message: std::str::from_utf8(message).ok()?.to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const NPC: u32 = 55;

    #[test]
    fn request_golden_bytes_and_round_trip() {
        assert_eq!(encode_request(NPC), [1, 55, 0, 0, 0]);
        assert_eq!(encode_request(0x0102_0304), [1, 4, 3, 2, 1]);
        assert_eq!(decode_request(&encode_request(0x0102_0304)), Some(0x0102_0304));
    }

    #[test]
    fn reply_golden_bytes_and_round_trip() {
        let outcome = VendorRerollOutcome { item_count: 12, generation: 3 };
        let ok = encode_reply(STATUS_OK, NPC, outcome, "");
        assert_eq!(ok, [2, 0, 55, 0, 0, 0, 12, 0, 3, 0, 0, 0, 0]);
        assert_eq!(decode_reply(&ok), Some(RerollReply { status: STATUS_OK, npc_unit_id: NPC, outcome, message: String::new() }));
        let refused = encode_reply(STATUS_RATE_LIMITED, NPC, VendorRerollOutcome::default(), "wait");
        assert_eq!(refused, [2, 5, 55, 0, 0, 0, 0, 0, 0, 0, 0, 0, 4, b'w', b'a', b'i', b't']);
        assert_eq!(decode_reply(&refused).unwrap().message, "wait");
    }

    #[test]
    fn bridge_refusals_map_to_status_codes() {
        let cases = [
            (BridgeError::Unsupported, STATUS_UNSUPPORTED),
            (BridgeError::UnknownUnit(NPC), STATUS_UNKNOWN_UNIT),
            (BridgeError::InvalidRequest("bad".to_owned()), STATUS_INVALID_REQUEST),
            (BridgeError::Denied("busy".to_owned()), STATUS_DENIED),
        ];
        for (error, status) in cases {
            assert_eq!(status_of(&error), status);
            let reply = encode_reply(status, NPC, VendorRerollOutcome::default(), &error.to_string());
            assert_eq!((reply[0], reply[1]), (SUB_OP_REROLL_REPLY, status));
            assert_eq!(&reply[13..], error.to_string().as_bytes());
        }
    }

    #[test]
    fn malformed_frames_are_rejected() {
        for payload in [&[][..], &[SUB_OP_REQUEST_REROLL], &[SUB_OP_REQUEST_REROLL, 1, 2, 3], &[SUB_OP_REQUEST_REROLL, 1, 2, 3, 4, 5], &[0x7F, 1, 2, 3, 4], &[SUB_OP_REROLL_REPLY, 1, 2, 3, 4]] {
            assert_eq!(decode_request(payload), None, "{payload:?}");
        }
        let reply = encode_reply(STATUS_DENIED, NPC, VendorRerollOutcome::default(), "no");
        assert_eq!(decode_reply(&reply[..reply.len() - 1]), None);
        assert_eq!(decode_reply(&[&reply[..], &[0][..]].concat()), None);
        assert_eq!(decode_reply(&reply[..12]), None);
        let mut wrong_op = reply.clone();
        wrong_op[0] = SUB_OP_REQUEST_REROLL;
        assert_eq!(decode_reply(&wrong_op), None);
        let mut bad_utf8 = reply.clone();
        *bad_utf8.last_mut().unwrap() = 0xFF;
        assert_eq!(decode_reply(&bad_utf8), None);
    }

    #[test]
    fn replies_stay_within_the_size_limit() {
        let long = "é".repeat(400);
        let reply = encode_reply(STATUS_DENIED, NPC, VendorRerollOutcome::default(), &long);
        assert!(reply.len() <= MAX_REPLY_BYTES);
        assert_eq!(usize::from(reply[12]), reply.len() - 13);
        assert!(std::str::from_utf8(&reply[13..]).is_ok());
        assert!(decode_reply(&reply).is_some());
    }
}
