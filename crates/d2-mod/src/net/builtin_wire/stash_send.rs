//! Wire codec of the `stash-send` builtin: moves a backpack item into a shared stash tab over the mod channel.
//!
//! Frames (little endian, at most [`MAX_FRAME`] bytes): request `[1][guid u32][tab u8]`,
//! reply `[2][status u8][guid u32][tab u8][len u8][text]`.

/// Largest accepted or sent mod-channel frame.
pub const MAX_FRAME: usize = 224;
pub const OP_REQUEST: u8 = 1;
pub const OP_REPLY: u8 = 2;
/// A stackable slot holds at most this many items.
pub const STACK_CAP: u32 = 99;
pub const REQUEST_LEN: usize = 6;
/// Length of a reply before its text.
const REPLY_HEADER: usize = 8;

/// Reply status carried in the second byte of a reply frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum SendStatus {
    Sent = 0,
    Unsupported = 1,
    StashClosed = 2,
    BadTab = 3,
    UnknownItem = 4,
    NotInBackpack = 5,
    NotEligible = 6,
    StackFull = 7,
    PageFull = 8,
    Denied = 9,
}

impl SendStatus {
    pub const ALL: [Self; 10] = [
        Self::Sent,
        Self::Unsupported,
        Self::StashClosed,
        Self::BadTab,
        Self::UnknownItem,
        Self::NotInBackpack,
        Self::NotEligible,
        Self::StackFull,
        Self::PageFull,
        Self::Denied,
    ];

    pub const fn from_u8(value: u8) -> Option<Self> {
        if (value as usize) < Self::ALL.len() { Some(Self::ALL[value as usize]) } else { None }
    }

    pub const fn message(self) -> &'static str {
        match self {
            Self::Sent => "Sent.",
            Self::Unsupported => "Send to stash is not supported here.",
            Self::StashClosed => "The stash is not open.",
            Self::BadTab => "That stash tab is not available.",
            Self::UnknownItem => "No such item.",
            Self::NotInBackpack => "The item is not in the backpack.",
            Self::NotEligible => "That item does not go on this tab.",
            Self::StackFull => "Impossible.",
            Self::PageFull => "The tab is full.",
            Self::Denied => "The move was refused.",
        }
    }
}

/// Whether a slot already holding `held` can take `incoming` more without passing [`STACK_CAP`].
pub fn slot_has_room(held: u32, incoming: u32) -> bool {
    held.saturating_add(incoming.max(1)) <= STACK_CAP
}

/// A send request: the item unit id and the shared stash tab.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Request {
    pub guid: u32,
    pub tab: u8,
}

pub fn encode_request(req: Request) -> Vec<u8> {
    let mut out = vec![OP_REQUEST];
    out.extend_from_slice(&req.guid.to_le_bytes());
    out.push(req.tab);
    out
}

pub fn parse_request(frame: &[u8]) -> Option<Request> {
    match frame {
        [OP_REQUEST, g0, g1, g2, g3, tab] if frame.len() == REQUEST_LEN => {
            Some(Request { guid: u32::from_le_bytes([*g0, *g1, *g2, *g3]), tab: *tab })
        }
        _ => None,
    }
}

pub fn encode_reply(status: SendStatus, req: Request) -> Vec<u8> {
    let text = status.message().as_bytes();
    let mut out = vec![OP_REPLY, status as u8];
    out.extend_from_slice(&req.guid.to_le_bytes());
    out.push(req.tab);
    out.push(text.len() as u8);
    out.extend_from_slice(text);
    out
}

/// A decoded reply: the status and the request it answers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reply {
    pub status: SendStatus,
    pub request: Request,
}

/// Decodes a reply; the text must be the status's own message and fill the frame exactly.
pub fn parse_reply(frame: &[u8]) -> Option<Reply> {
    if frame.len() < REPLY_HEADER || frame.len() > MAX_FRAME || frame[0] != OP_REPLY {
        return None;
    }
    let status = SendStatus::from_u8(frame[1])?;
    let guid = u32::from_le_bytes([frame[2], frame[3], frame[4], frame[5]]);
    let text = &frame[REPLY_HEADER..];
    (usize::from(frame[7]) == text.len() && text == status.message().as_bytes())
        .then_some(Reply { status, request: Request { guid, tab: frame[6] } })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_golden_bytes_and_round_trip() {
        let req = Request { guid: 0x0403_0201, tab: 5 };
        assert_eq!(encode_request(req), [1, 1, 2, 3, 4, 5]);
        assert_eq!(parse_request(&[OP_REQUEST, 1, 2, 3, 4, 5]), Some(req));
        assert_eq!(parse_request(&encode_request(req)), Some(req));
    }

    #[test]
    fn reply_golden_bytes_and_round_trip() {
        let req = Request { guid: 1, tab: 2 };
        let reply = encode_reply(SendStatus::StackFull, req);
        assert_eq!(&reply[..8], &[2, 7, 1, 0, 0, 0, 2, 11]);
        assert_eq!(&reply[8..], b"Impossible.");
        assert_eq!(parse_reply(&reply), Some(Reply { status: SendStatus::StackFull, request: req }));
        let sent = encode_reply(SendStatus::Sent, req);
        assert_eq!(sent, [2, 0, 1, 0, 0, 0, 2, 5, b'S', b'e', b'n', b't', b'.']);
        assert_eq!(parse_reply(&sent), Some(Reply { status: SendStatus::Sent, request: req }));
    }

    #[test]
    fn malformed_frames_are_rejected() {
        let good = [OP_REQUEST, 1, 0, 0, 0, 0];
        let frames: [&[u8]; 6] = [&[], &[OP_REQUEST], &good[..5], &[OP_REPLY, 1, 0, 0, 0, 0], &[9, 1, 0, 0, 0, 0], &[OP_REQUEST, 1, 0, 0, 0, 0, 0]];
        for frame in frames {
            assert_eq!(parse_request(frame), None, "{frame:?}");
        }
        let reply = encode_reply(SendStatus::Sent, Request { guid: 1, tab: 0 });
        assert_eq!(parse_reply(&reply[..reply.len() - 1]), None);
        assert_eq!(parse_reply(&[&reply[..], &[0][..]].concat()), None);
        let mut bad_status = reply.clone();
        bad_status[1] = 10;
        assert_eq!(parse_reply(&bad_status), None);
        let mut wrong_text = reply.clone();
        *wrong_text.last_mut().unwrap() = b'?';
        assert_eq!(parse_reply(&wrong_text), None);
        assert_eq!(parse_reply(&[]), None);
        assert_eq!(parse_reply(&[OP_REQUEST, 0, 0, 0, 0, 0, 0, 0]), None);
    }

    #[test]
    fn status_table_matches_the_wire_codes() {
        for (code, status) in SendStatus::ALL.into_iter().enumerate() {
            assert_eq!(status as usize, code);
            assert_eq!(SendStatus::from_u8(code as u8), Some(status));
            assert!(encode_reply(status, Request { guid: u32::MAX, tab: 255 }).len() <= MAX_FRAME);
        }
        assert_eq!(SendStatus::from_u8(10), None);
    }

    #[test]
    fn stack_cap_matches_the_reference_vectors() {
        let vectors = [(97, 0, true), (97, 1, true), (97, 2, false), (98, 0, true), (98, 1, false), (99, 0, false), (0, 0, true), (0, 98, true), (0, 99, false)];
        for (stack, planned, send) in vectors {
            assert_eq!(slot_has_room(stack + planned, 1), send, "stack {stack} planned {planned}");
        }
        assert!(slot_has_room(90, 9) && !slot_has_room(90, 10) && slot_has_room(0, 0));
        assert!(!slot_has_room(u32::MAX, 5));
    }
}
