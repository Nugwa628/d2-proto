//! Wire codec of the `stash-tabs` builtin: named extended shared stash tabs over a dedicated `0xEC` channel.
//!
//! Little endian, every frame `<= 224` bytes, first field is the `u16` message id:
//! `Hello(1){protocol u16, version [16]}`, `Move(2){seq u32, guid u32, tab u8, x u8, y u8}` and `Switch(3){tab u8}` from the
//! client; `Welcome(101){protocol u16, verdict u8, tab_frames u8, version [16]}`,
//! `MoveDone(102){seq u32, guid u32, result u8, tab u8, x u8, y u8}`, `TabList(103){index u8, total u8, count u8, entries}`
//! and `SwitchDone(104){tab u8, result u8}` from the server. A tab entry is
//! `{tab u8, page u8, width u8, height u8, name_len u8, name, allow_len u8, allow, deny_len u8, deny}` where `page` is the
//! shared stash page the host offers for the tab and the filters are comma separated type codes.
//!
//! The handshake, move and welcome frames are shared with the `player-pages` channel and live in [`super::pages`].

use super::pages::{decode_hello, decode_move, MoveMsg, MoveResult, Reader, MAX_PAYLOAD, MSG_HELLO, MSG_MOVE};

pub const MSG_SWITCH: u16 = 3;
pub const MSG_SWITCH_DONE: u16 = 104;
pub const MAX_EDGE: u8 = 16;
pub const MAX_TABS: usize = 255;
pub const MAX_TAB_NAME: usize = 32;
pub const MAX_FILTER_TEXT: usize = 60;

/// One named stash tab as a `TabList` entry carries it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tab {
    pub name: String,
    pub width: u8,
    pub height: u8,
    pub allow: String,
    pub deny: String,
}

/// A client request of this channel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Request {
    Hello(u16),
    Switch(u8),
    Move(MoveMsg),
}

/// `Err(true)` for a message id this channel does not define, `Err(false)` for an oversized or malformed frame.
pub fn decode_request(payload: &[u8]) -> Result<Request, bool> {
    if payload.len() > MAX_PAYLOAD {
        return Err(false);
    }
    let mut r = Reader::new(payload);
    let found = match r.u16() {
        Some(MSG_HELLO) => decode_hello(r).map(|(protocol, _)| Request::Hello(protocol)),
        Some(MSG_MOVE) => decode_move(r).map(Request::Move),
        Some(MSG_SWITCH) => r.u8().filter(|_| r.done().is_some()).map(Request::Switch),
        Some(_) => return Err(true),
        None => None,
    };
    found.ok_or(false)
}

/// A `Switch` request frame, id included.
pub fn encode_switch(tab: u8) -> Vec<u8> {
    let mut out = MSG_SWITCH.to_le_bytes().to_vec();
    out.push(tab);
    out
}

pub fn encode_switch_done(tab: u8, result: MoveResult) -> Vec<u8> {
    let mut out = MSG_SWITCH_DONE.to_le_bytes().to_vec();
    out.extend_from_slice(&[tab, result as u8]);
    out
}

/// A decoded `SwitchDone` body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SwitchDone {
    pub tab: u8,
    pub result: MoveResult,
}

pub fn decode_switch_done(mut r: Reader) -> Option<SwitchDone> {
    let tab = r.u8()?;
    let result = MoveResult::from_u8(r.u8()?)?;
    r.done()?;
    Some(SwitchDone { tab, result })
}

/// A `TabList` entry for tab `index` backed by shared stash `page`.
pub fn encode_tab(index: u8, page: u8, tab: &Tab) -> Vec<u8> {
    let mut out = vec![index, page, tab.width, tab.height];
    for text in [&tab.name, &tab.allow, &tab.deny] {
        out.push(text.len() as u8);
        out.extend_from_slice(text.as_bytes());
    }
    out
}

/// A decoded `TabList` entry: tab index, backing shared stash page and the tab itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TabEntry {
    pub index: u8,
    pub page: u8,
    pub tab: Tab,
}

fn text(r: &mut Reader) -> Option<String> {
    let len = usize::from(r.u8()?);
    String::from_utf8(r.bytes(len)?.to_vec()).ok()
}

fn decode_tab(r: &mut Reader) -> Option<TabEntry> {
    let (index, page, width, height) = (r.u8()?, r.u8()?, r.u8()?, r.u8()?);
    let tab = Tab { name: text(r)?, width, height, allow: text(r)?, deny: text(r)? };
    Some(TabEntry { index, page, tab })
}

/// A decoded `TabList` body: this frame's `index` of `total` frames and its tab entries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TabList {
    pub index: u8,
    pub total: u8,
    pub tabs: Vec<TabEntry>,
}

pub fn decode_tab_list(mut r: Reader) -> Option<TabList> {
    let (index, total, count) = (r.u8()?, r.u8()?, r.u8()?);
    let tabs = (0..count).map(|_| decode_tab(&mut r)).collect::<Option<Vec<_>>>()?;
    r.done()?;
    Some(TabList { index, total, tabs })
}

#[cfg(test)]
mod tests {
    use super::super::pages::{
        encode_hello, encode_move, encode_move_done, encode_welcome, layout_frames, Verdict, MSG_LAYOUT, MSG_MOVE_DONE,
        MSG_WELCOME, PROTOCOL,
    };
    use super::*;

    fn gems() -> Tab {
        Tab { name: "Gems".into(), width: 10, height: 4, allow: "gem,rune".into(), deny: String::new() }
    }

    #[test]
    fn switch_golden_bytes_and_requests() {
        assert_eq!(encode_switch(1), [3, 0, 1]);
        assert_eq!(decode_request(&encode_switch(1)), Ok(Request::Switch(1)));
        assert_eq!(decode_request(&[3, 0, 1, 1]), Err(false));
        assert_eq!(decode_request(&[3, 0]), Err(false));
    }

    #[test]
    fn switch_done_golden_bytes_and_round_trip() {
        let d = encode_switch_done(1, MoveResult::NotWelcome);
        assert_eq!(d, [104, 0, 1, 2]);
        assert_eq!(decode_switch_done(Reader::new(&d[2..])), Some(SwitchDone { tab: 1, result: MoveResult::NotWelcome }));
        assert_eq!(encode_switch_done(0, MoveResult::Moved), [104, 0, 0, 0]);
        assert!(decode_switch_done(Reader::new(&[1])).is_none());
        assert!(decode_switch_done(Reader::new(&[1, 2, 3])).is_none());
        assert!(decode_switch_done(Reader::new(&[1, 8])).is_none());
    }

    #[test]
    fn tab_entry_golden_bytes_and_round_trip() {
        let entry = encode_tab(0, 3, &gems());
        assert_eq!(&entry[..4], &[0, 3, 10, 4]);
        assert!(entry.ends_with(b"\x08gem,rune\x00"));
        assert_eq!(entry, [0, 3, 10, 4, 4, b'G', b'e', b'm', b's', 8, b'g', b'e', b'm', b',', b'r', b'u', b'n', b'e', 0]);
        let frames = layout_frames(&[entry.clone(), encode_tab(1, 4, &Tab { name: "C".into(), width: 6, height: 6, allow: String::new(), deny: "key".into() })]);
        assert_eq!(frames.len(), 1);
        assert_eq!(u16::from_le_bytes([frames[0][0], frames[0][1]]), MSG_LAYOUT);
        assert_eq!(&frames[0][2..5], &[0, 1, 2]);
        let list = decode_tab_list(Reader::new(&frames[0][2..])).unwrap();
        assert_eq!(list.tabs.len(), 2);
        assert_eq!(list.tabs[0], TabEntry { index: 0, page: 3, tab: gems() });
        assert_eq!((list.tabs[1].page, list.tabs[1].tab.deny.as_str()), (4, "key"));
        assert!(decode_tab_list(Reader::new(&frames[0][2..frames[0].len() - 1])).is_none());
        assert!(decode_tab_list(Reader::new(&[&frames[0][2..], &[0][..]].concat())).is_none());
    }

    #[test]
    fn shared_frames_keep_the_pages_channel_bytes() {
        let hello = encode_hello(PROTOCOL, "1.0.0");
        assert_eq!(decode_request(&hello), Ok(Request::Hello(PROTOCOL)));
        let msg = MoveMsg { seq: 1, guid: 10, slot: 1, x: 2, y: 3 };
        assert_eq!(decode_request(&encode_move(&msg)), Ok(Request::Move(msg)));
        let welcome = encode_welcome(Verdict::Accepted, 1, "1.0.0");
        assert_eq!((u16::from_le_bytes([welcome[0], welcome[1]]), welcome[4], welcome[5]), (MSG_WELCOME, 0, 1));
        let done = encode_move_done(&msg, MoveResult::OutOfBounds);
        assert_eq!((u16::from_le_bytes([done[0], done[1]]), done[10]), (MSG_MOVE_DONE, 5));
    }

    #[test]
    fn malformed_unknown_and_oversized_frames_are_classified() {
        assert_eq!(decode_request(&[]), Err(false));
        assert_eq!(decode_request(&[2, 0, 9]), Err(false));
        assert_eq!(decode_request(&[0x55, 0x55, 0]), Err(true));
        assert_eq!(decode_request(&[0u8; MAX_PAYLOAD + 1]), Err(false));
    }

    #[test]
    fn many_tabs_chunk_every_frame_within_the_cap() {
        let entries: Vec<Vec<u8>> = (0..40)
            .map(|i| {
                let tab = Tab {
                    name: format!("Named tab number {i:02}"),
                    width: 16,
                    height: 16,
                    allow: "weap,armo,misc,gem,rune,char".into(),
                    deny: "tpot,key".into(),
                };
                encode_tab(i, 10 + i, &tab)
            })
            .collect();
        let frames = layout_frames(&entries);
        assert!(frames.len() > 1 && frames.iter().all(|f| f.len() <= MAX_PAYLOAD));
        let decoded: usize = frames.iter().map(|f| decode_tab_list(Reader::new(&f[2..])).unwrap().tabs.len()).sum();
        assert_eq!(decoded, 40);
    }
}
