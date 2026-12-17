//! Wire codec of the `player-pages` builtin: extra personal inventory pages over a dedicated `0xEC` channel.
//!
//! Little endian, every frame `<= 224` bytes, first field is the `u16` message id:
//! `Hello(1){protocol u16, version [16]}`, `Move(2){seq u32, guid u32, page u8, x u8, y u8}` from the client;
//! `Welcome(101){protocol u16, verdict u8, layout_frames u8, version [16]}`,
//! `MoveDone(102){seq u32, guid u32, result u8, page u8, x u8, y u8}` and
//! `Layout(103){index u8, total u8, count u8, entries}` from the server. A layout entry is
//! `{page u8, cols u8, rows u8, name_len u8, name, rect_count u8, rects (x, y, w, h)}`.
//!
//! The sending player is the session's sender id and never a field of a message.

use crate::net::BridgeError;

pub const MAX_PAYLOAD: usize = 224;
pub const PROTOCOL: u16 = 1;
pub const MSG_HELLO: u16 = 1;
pub const MSG_MOVE: u16 = 2;
pub const MSG_WELCOME: u16 = 101;
pub const MSG_MOVE_DONE: u16 = 102;
pub const MSG_LAYOUT: u16 = 103;
pub const VERSION_LEN: usize = 16;
/// Layout frame header: message id, then index, total and entry count.
const LAYOUT_HEADER: usize = 2 + 3;

/// Handshake verdict carried by `Welcome`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Verdict {
    Accepted = 0,
    ProtocolMismatch = 1,
    NoStash = 2,
}

impl Verdict {
    pub const fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::Accepted),
            1 => Some(Self::ProtocolMismatch),
            2 => Some(Self::NoStash),
            _ => None,
        }
    }
}

/// Result byte of `MoveDone` and `SwitchDone`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum MoveResult {
    Moved = 0,
    Swapped = 1,
    NotWelcome = 2,
    UnknownSlot = 3,
    NotFound = 4,
    OutOfBounds = 5,
    Denied = 6,
    RateLimited = 7,
    Unsupported = 9,
}

impl MoveResult {
    pub const fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::Moved),
            1 => Some(Self::Swapped),
            2 => Some(Self::NotWelcome),
            3 => Some(Self::UnknownSlot),
            4 => Some(Self::NotFound),
            5 => Some(Self::OutOfBounds),
            6 => Some(Self::Denied),
            7 => Some(Self::RateLimited),
            9 => Some(Self::Unsupported),
            _ => None,
        }
    }
}

impl From<BridgeError> for MoveResult {
    fn from(error: BridgeError) -> Self {
        match error {
            BridgeError::Unsupported => Self::Unsupported,
            BridgeError::UnknownUnit(_) => Self::NotFound,
            BridgeError::InvalidRequest(_) | BridgeError::Denied(_) => Self::Denied,
        }
    }
}

/// Bounds-checked little-endian reader over one frame body.
pub struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        Self(bytes)
    }

    fn take<const N: usize>(&mut self) -> Option<[u8; N]> {
        let (head, rest) = self.0.split_first_chunk::<N>()?;
        self.0 = rest;
        Some(*head)
    }

    pub fn u8(&mut self) -> Option<u8> {
        self.take::<1>().map(|[b]| b)
    }

    pub fn u16(&mut self) -> Option<u16> {
        self.take().map(u16::from_le_bytes)
    }

    pub fn u32(&mut self) -> Option<u32> {
        self.take().map(u32::from_le_bytes)
    }

    /// The next `len` raw bytes.
    pub fn bytes(&mut self, len: usize) -> Option<&'a [u8]> {
        let (head, rest) = self.0.split_at_checked(len)?;
        self.0 = rest;
        Some(head)
    }

    /// Printable text, NUL terminated inside its 16 byte field.
    pub fn version(&mut self) -> Option<String> {
        let field = self.take::<VERSION_LEN>()?;
        let end = field.iter().position(|&b| b == 0)?;
        let text = &field[..end];
        text.iter().all(|b| (0x20..0x7f).contains(b)).then(|| String::from_utf8_lossy(text).into_owned())
    }

    /// Succeeds only when the whole frame was consumed.
    pub fn done(&self) -> Option<()> {
        self.0.is_empty().then_some(())
    }
}

/// Appends `version` as a 16 byte NUL padded field, keeping printable ASCII only.
pub fn put_version(out: &mut Vec<u8>, version: &str) {
    let mut field = [0u8; VERSION_LEN];
    let text: Vec<u8> = version.bytes().filter(|b| (0x20..0x7f).contains(b)).take(VERSION_LEN - 1).collect();
    field[..text.len()].copy_from_slice(&text);
    out.extend_from_slice(&field);
}

/// A `Hello` frame, id included.
pub fn encode_hello(protocol: u16, version: &str) -> Vec<u8> {
    let mut out = MSG_HELLO.to_le_bytes().to_vec();
    out.extend_from_slice(&protocol.to_le_bytes());
    put_version(&mut out, version);
    out
}

/// A `Welcome` frame, id included; `version` is the server plugin version text.
pub fn encode_welcome(verdict: Verdict, layout_frames: u8, version: &str) -> Vec<u8> {
    let mut out = MSG_WELCOME.to_le_bytes().to_vec();
    out.extend_from_slice(&PROTOCOL.to_le_bytes());
    out.push(verdict as u8);
    out.push(layout_frames);
    put_version(&mut out, version);
    out
}

/// A decoded `Welcome` body (the bytes after the message id).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Welcome {
    pub protocol: u16,
    pub verdict: Verdict,
    pub layout_frames: u8,
    pub version: String,
}

pub fn decode_welcome(mut r: Reader) -> Option<Welcome> {
    let welcome = Welcome {
        protocol: r.u16()?,
        verdict: Verdict::from_u8(r.u8()?)?,
        layout_frames: r.u8()?,
        version: r.version()?,
    };
    r.done()?;
    Some(welcome)
}

/// A decoded `Hello`: protocol version and the client's plugin version text.
pub fn decode_hello(mut r: Reader) -> Option<(u16, String)> {
    let protocol = r.u16().filter(|&p| p != 0)?;
    let version = r.version()?;
    r.done()?;
    Some((protocol, version))
}

/// A `Move` request and the fields `MoveDone` echoes back; `slot` is the page (or tab) id.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MoveMsg {
    pub seq: u32,
    pub guid: u32,
    pub slot: u8,
    pub x: u8,
    pub y: u8,
}

pub fn encode_move(msg: &MoveMsg) -> Vec<u8> {
    let mut out = MSG_MOVE.to_le_bytes().to_vec();
    out.extend_from_slice(&msg.seq.to_le_bytes());
    out.extend_from_slice(&msg.guid.to_le_bytes());
    out.extend_from_slice(&[msg.slot, msg.x, msg.y]);
    out
}

pub fn decode_move(mut r: Reader) -> Option<MoveMsg> {
    let msg = MoveMsg { seq: r.u32()?, guid: r.u32()?, slot: r.u8()?, x: r.u8()?, y: r.u8()? };
    r.done()?;
    Some(msg)
}

pub fn encode_move_done(msg: &MoveMsg, result: MoveResult) -> Vec<u8> {
    let mut out = MSG_MOVE_DONE.to_le_bytes().to_vec();
    out.extend_from_slice(&msg.seq.to_le_bytes());
    out.extend_from_slice(&msg.guid.to_le_bytes());
    out.extend_from_slice(&[result as u8, msg.slot, msg.x, msg.y]);
    out
}

/// A decoded `MoveDone` body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MoveDone {
    pub msg: MoveMsg,
    pub result: MoveResult,
}

pub fn decode_move_done(mut r: Reader) -> Option<MoveDone> {
    let (seq, guid) = (r.u32()?, r.u32()?);
    let result = MoveResult::from_u8(r.u8()?)?;
    let msg = MoveMsg { seq, guid, slot: r.u8()?, x: r.u8()?, y: r.u8()? };
    r.done()?;
    Some(MoveDone { msg, result })
}

/// A client request of this channel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Request {
    Hello(u16),
    Move(MoveMsg),
}

/// What a raw frame is: a known request, a known-size violation, or an id this channel does not define.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decoded {
    Request(Request),
    Malformed,
    Unknown,
}

pub fn decode_request(payload: &[u8]) -> Decoded {
    if payload.len() > MAX_PAYLOAD {
        return Decoded::Malformed;
    }
    let mut r = Reader::new(payload);
    let found = match r.u16() {
        Some(MSG_HELLO) => decode_hello(r).map(|(protocol, _)| Request::Hello(protocol)),
        Some(MSG_MOVE) => decode_move(r).map(Request::Move),
        Some(_) => return Decoded::Unknown,
        None => None,
    };
    found.map_or(Decoded::Malformed, Decoded::Request)
}

/// Packs pre-encoded layout entries into `Layout` frames of at most [`MAX_PAYLOAD`] bytes (one empty frame for none).
pub fn layout_frames(entries: &[Vec<u8>]) -> Vec<Vec<u8>> {
    let mut groups: Vec<Vec<&Vec<u8>>> = vec![Vec::new()];
    let mut used = LAYOUT_HEADER;
    for entry in entries {
        assert!(LAYOUT_HEADER + entry.len() <= MAX_PAYLOAD, "layout entry too large; config validation must cap it");
        if used + entry.len() > MAX_PAYLOAD {
            groups.push(Vec::new());
            used = LAYOUT_HEADER;
        }
        groups.last_mut().expect("one group").push(entry);
        used += entry.len();
    }
    let total = u8::try_from(groups.len()).expect("at most 255 layout frames");
    groups
        .iter()
        .enumerate()
        .map(|(index, group)| {
            let mut frame = MSG_LAYOUT.to_le_bytes().to_vec();
            frame.extend_from_slice(&[index as u8, total, group.len() as u8]);
            group.iter().for_each(|entry| frame.extend_from_slice(entry));
            frame
        })
        .collect()
}

/// One extra page of a `Layout` frame; `rects` are charm rectangles as `[x, y, width, height]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PageEntry {
    pub id: u8,
    pub cols: u8,
    pub rows: u8,
    pub name: String,
    pub rects: Vec<[u8; 4]>,
}

pub fn encode_page(page: &PageEntry) -> Vec<u8> {
    let mut out = vec![page.id, page.cols, page.rows, page.name.len() as u8];
    out.extend_from_slice(page.name.as_bytes());
    out.push(page.rects.len() as u8);
    page.rects.iter().for_each(|rect| out.extend_from_slice(rect));
    out
}

fn decode_page(r: &mut Reader) -> Option<PageEntry> {
    let (id, cols, rows) = (r.u8()?, r.u8()?, r.u8()?);
    let name_len = usize::from(r.u8()?);
    let name = String::from_utf8(r.bytes(name_len)?.to_vec()).ok()?;
    let rect_count = r.u8()?;
    let rects = (0..rect_count).map(|_| Some([r.u8()?, r.u8()?, r.u8()?, r.u8()?])).collect::<Option<Vec<_>>>()?;
    Some(PageEntry { id, cols, rows, name, rects })
}

/// A decoded `Layout` body: this frame's `index` of `total` frames and its page entries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Layout {
    pub index: u8,
    pub total: u8,
    pub pages: Vec<PageEntry>,
}

pub fn decode_layout(mut r: Reader) -> Option<Layout> {
    let (index, total, count) = (r.u8()?, r.u8()?, r.u8()?);
    let pages = (0..count).map(|_| decode_page(&mut r)).collect::<Option<Vec<_>>>()?;
    r.done()?;
    Some(Layout { index, total, pages })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mv(seq: u32, guid: u32, page: u8, x: u8, y: u8) -> Vec<u8> {
        encode_move(&MoveMsg { seq, guid, slot: page, x, y })
    }

    fn id_of(frame: &[u8]) -> u16 {
        u16::from_le_bytes([frame[0], frame[1]])
    }

    #[test]
    fn hello_golden_bytes_and_round_trip() {
        let h = encode_hello(PROTOCOL, "1.0.0");
        assert_eq!(h, [1, 0, 1, 0, b'1', b'.', b'0', b'.', b'0', 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(decode_hello(Reader::new(&h[2..])), Some((PROTOCOL, "1.0.0".into())));
        let long = encode_hello(PROTOCOL, "0123456789abcdefXYZ");
        assert_eq!(decode_hello(Reader::new(&long[2..])).unwrap().1, "0123456789abcde");
    }

    #[test]
    fn move_golden_bytes_and_round_trip() {
        let m = mv(7, 0xABCD_EF01, 5, 2, 3);
        assert_eq!(m, [2, 0, 7, 0, 0, 0, 0x01, 0xEF, 0xCD, 0xAB, 5, 2, 3]);
        assert_eq!(decode_move(Reader::new(&m[2..])), Some(MoveMsg { seq: 7, guid: 0xABCD_EF01, slot: 5, x: 2, y: 3 }));
    }

    #[test]
    fn welcome_golden_bytes_and_round_trip() {
        let w = encode_welcome(Verdict::Accepted, 2, "1.0.0");
        assert_eq!(w.len(), 22);
        assert_eq!(&w[..6], &[101, 0, 1, 0, 0, 2]);
        assert_eq!(&w[6..11], b"1.0.0");
        assert!(w[11..].iter().all(|&b| b == 0));
        let decoded = decode_welcome(Reader::new(&w[2..])).unwrap();
        assert_eq!(decoded, Welcome { protocol: PROTOCOL, verdict: Verdict::Accepted, layout_frames: 2, version: "1.0.0".into() });
        let mismatch = encode_welcome(Verdict::ProtocolMismatch, 0, "9");
        assert_eq!((mismatch[4], mismatch[5]), (1, 0));
        assert_eq!(decode_welcome(Reader::new(&mismatch[2..])).unwrap().verdict, Verdict::ProtocolMismatch);
        assert_eq!(Verdict::from_u8(2), Some(Verdict::NoStash));
        assert_eq!(Verdict::from_u8(3), None);
    }

    #[test]
    fn move_done_golden_bytes_and_round_trip() {
        let msg = MoveMsg { seq: 7, guid: 9, slot: 5, x: 2, y: 3 };
        let d = encode_move_done(&msg, MoveResult::Denied);
        assert_eq!(d, [102, 0, 7, 0, 0, 0, 9, 0, 0, 0, 6, 5, 2, 3]);
        assert_eq!(decode_move_done(Reader::new(&d[2..])), Some(MoveDone { msg, result: MoveResult::Denied }));
        assert_eq!(MoveResult::from_u8(8), None);
        let mut bad = d.clone();
        bad[10] = 8;
        assert!(decode_move_done(Reader::new(&bad[2..])).is_none());
    }

    #[test]
    fn bridge_errors_map_to_move_results() {
        assert_eq!(MoveResult::from(BridgeError::Unsupported), MoveResult::Unsupported);
        assert_eq!(MoveResult::from(BridgeError::UnknownUnit(1)), MoveResult::NotFound);
        assert_eq!(MoveResult::from(BridgeError::InvalidRequest("x".into())), MoveResult::Denied);
        assert_eq!(MoveResult::from(BridgeError::Denied("x".into())), MoveResult::Denied);
    }

    #[test]
    fn decoders_reject_bad_messages() {
        let h = encode_hello(PROTOCOL, "v");
        let body = &h[2..];
        assert!(decode_hello(Reader::new(&body[..body.len() - 1])).is_none());
        assert!(decode_hello(Reader::new(&[body, &[0]].concat())).is_none());
        let mut unterminated = body.to_vec();
        unterminated[2..].fill(b'a');
        assert!(decode_hello(Reader::new(&unterminated)).is_none());
        let mut control = body.to_vec();
        control[2] = 7;
        assert!(decode_hello(Reader::new(&control)).is_none());
        let mut zero = body.to_vec();
        zero[..2].fill(0);
        assert!(decode_hello(Reader::new(&zero)).is_none());
        let m = mv(1, 2, 5, 0, 0);
        assert!(decode_move(Reader::new(&m[2..m.len() - 1])).is_none());
        assert!(decode_move(Reader::new(&[&m[2..], &[0][..]].concat())).is_none());
        assert!(decode_move(Reader::new(&[])).is_none());
    }

    #[test]
    fn request_classification_matches_the_server() {
        let hello = encode_hello(PROTOCOL, "1.0.0");
        assert_eq!(decode_request(&hello), Decoded::Request(Request::Hello(PROTOCOL)));
        let msg = MoveMsg { seq: 1, guid: 2, slot: 5, x: 0, y: 0 };
        assert_eq!(decode_request(&encode_move(&msg)), Decoded::Request(Request::Move(msg)));
        assert_eq!(decode_request(&[]), Decoded::Malformed);
        assert_eq!(decode_request(&[2, 0, 1]), Decoded::Malformed);
        assert_eq!(decode_request(&[0xFF, 0x7F, 0, 0]), Decoded::Unknown);
        assert_eq!(decode_request(&[0; MAX_PAYLOAD + 1]), Decoded::Malformed);
        assert_eq!(decode_request(&[&hello[..], &[0]].concat()), Decoded::Malformed);
    }

    #[test]
    fn page_entry_golden_bytes_and_layout_round_trip() {
        let page = PageEntry { id: 5, cols: 10, rows: 4, name: "Page 5".into(), rects: vec![[0, 0, 4, 2]] };
        let entry = encode_page(&page);
        assert_eq!(entry, [5, 10, 4, 6, b'P', b'a', b'g', b'e', b' ', b'5', 1, 0, 0, 4, 2]);
        let other = PageEntry { id: 6, cols: 6, rows: 6, name: "B".into(), rects: vec![] };
        let frames = layout_frames(&[entry.clone(), encode_page(&other)]);
        assert_eq!(frames.len(), 1);
        assert_eq!(id_of(&frames[0]), MSG_LAYOUT);
        assert_eq!(&frames[0][2..5], &[0, 1, 2]);
        assert_eq!(&frames[0][5..20], &entry[..]);
        let layout = decode_layout(Reader::new(&frames[0][2..])).unwrap();
        assert_eq!(layout, Layout { index: 0, total: 1, pages: vec![page, other] });
        let truncated = &frames[0][2..frames[0].len() - 1];
        assert!(decode_layout(Reader::new(truncated)).is_none());
        assert!(decode_layout(Reader::new(&[&frames[0][2..], &[0][..]].concat())).is_none());
    }

    #[test]
    fn many_pages_chunk_into_frames_of_at_most_224_bytes() {
        let entries: Vec<Vec<u8>> = (0..9).map(|i| vec![i; 90]).collect();
        let frames = layout_frames(&entries);
        assert_eq!(frames.len(), 5);
        assert!(frames.iter().all(|f| f.len() <= MAX_PAYLOAD && f[3] == 5));
        assert_eq!(frames.iter().map(|f| usize::from(f[4])).sum::<usize>(), 9);
        assert_eq!(layout_frames(&[]), vec![vec![103, 0, 0, 1, 0]]);
    }
}
