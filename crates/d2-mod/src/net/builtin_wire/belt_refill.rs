//! Wire codec and column rules of the `belt-refill` builtin.
//!
//! `0xEC` channel protocol (every frame at most 224 bytes, anything else is ignored): the client sends
//! `[OP_SET, 0|1]` to opt in or out and `[OP_QUERY]` to ask; the server answers both with
//! `[OP_STATUS, 0|1]`. Players are opted out until they send `OP_SET 1`.

/// C2S: `[OP_SET, 0|1]` opts the sender out or in.
pub const OP_SET: u8 = 0x01;
/// C2S: `[OP_QUERY]` asks for the sender's current status.
pub const OP_QUERY: u8 = 0x02;
/// S2C: `[OP_STATUS, 0|1]` reports whether the player is opted in.
pub const OP_STATUS: u8 = 0x81;
pub const MAX_FRAME: usize = 224;
pub const COLUMNS: u8 = 4;

/// A client request of this channel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Request {
    /// Opt in (`true`) or out (`false`).
    Set(bool),
    Query,
}

pub fn encode_request(request: Request) -> Vec<u8> {
    match request {
        Request::Set(on) => vec![OP_SET, u8::from(on)],
        Request::Query => vec![OP_QUERY],
    }
}

pub fn decode_request(payload: &[u8]) -> Option<Request> {
    if payload.len() > MAX_FRAME {
        return None;
    }
    match *payload {
        [OP_SET, flag @ (0 | 1)] => Some(Request::Set(flag == 1)),
        [OP_QUERY] => Some(Request::Query),
        _ => None,
    }
}

pub fn encode_status(opted_in: bool) -> Vec<u8> {
    vec![OP_STATUS, u8::from(opted_in)]
}

/// Decodes a status frame into the opt-in flag.
pub fn decode_status(payload: &[u8]) -> Option<bool> {
    match *payload {
        [OP_STATUS, flag @ (0 | 1)] => Some(flag == 1),
        _ => None,
    }
}

pub fn is_never(code: &str, never: &[String]) -> bool {
    never.iter().any(|n| n == code)
}

/// The code a column refills with: its bottom slot's exact code, never its family or a bigger potion.
/// A completely empty column refills nothing; an empty bottom slot under items keeps `last`; a
/// never-refill code at the bottom is not learned.
pub fn matched_code<'a>(first: Option<&'a str>, column_empty: bool, last: Option<&'a str>, never: &[String]) -> Option<&'a str> {
    match first {
        None if column_empty => None,
        None => last,
        Some(code) => (!is_never(code, never)).then_some(code),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_golden_bytes_and_round_trip() {
        assert_eq!(encode_request(Request::Set(true)), [1, 1]);
        assert_eq!(encode_request(Request::Set(false)), [1, 0]);
        assert_eq!(encode_request(Request::Query), [2]);
        for request in [Request::Set(true), Request::Set(false), Request::Query] {
            assert_eq!(decode_request(&encode_request(request)), Some(request));
        }
    }

    #[test]
    fn status_golden_bytes_and_round_trip() {
        assert_eq!(encode_status(true), [0x81, 1]);
        assert_eq!(encode_status(false), [0x81, 0]);
        assert_eq!(decode_status(&[OP_STATUS, 1]), Some(true));
        assert_eq!(decode_status(&[OP_STATUS, 0]), Some(false));
    }

    #[test]
    fn malformed_and_unknown_frames_are_ignored() {
        let oversized = [vec![OP_SET, 1], vec![0; 223]].concat();
        for payload in [&[][..], &[0xFF], &[OP_SET], &[OP_SET, 2], &[OP_SET, 1, 0], &[OP_QUERY, 0], &[OP_STATUS, 1], &oversized] {
            assert_eq!(decode_request(payload), None, "{payload:?}");
        }
        for payload in [&[][..], &[OP_STATUS], &[OP_STATUS, 2], &[OP_STATUS, 1, 0], &[OP_SET, 1]] {
            assert_eq!(decode_status(payload), None, "{payload:?}");
        }
    }

    #[test]
    fn matching_vectors() {
        let never = ["ey2".to_owned(), "b@b".to_owned()];
        assert_eq!(matched_code(Some("hp3"), false, Some("hp5"), &never), Some("hp3"));
        assert_eq!(matched_code(Some("mp1"), false, None, &never), Some("mp1"));
        assert_eq!(matched_code(Some("rvs"), false, Some("rvl"), &never), Some("rvs"));
        assert_eq!(matched_code(None, true, Some("hp4"), &never), None);
        assert_eq!(matched_code(None, true, None, &never), None);
        assert_eq!(matched_code(None, false, Some("hp4"), &never), Some("hp4"));
        assert_eq!(matched_code(Some("ey2"), false, Some("hp5"), &never), None);
        assert_eq!(matched_code(Some("b@b"), false, None, &never), None);
        assert!(is_never("b@b", &never));
        assert!(!is_never("hp5", &never));
        assert!(!is_never("ey2", &[]));
    }
}
