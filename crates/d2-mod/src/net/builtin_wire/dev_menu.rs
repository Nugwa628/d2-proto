//! Wire codec, catalog parser and spawn rules of the `dev-menu` builtin (player-owned session developer tools).
//!
//! `0xEC` channel protocol, little endian, every frame at most [`MAX_PAYLOAD`] bytes:
//! - C2S `OP_SPAWN` `[0x01][kind: u8 (0 item, 1 runeword kit)][index: u16]`
//! - C2S `OP_TRAVEL` `[0x02][level_id: u16]`
//! - C2S `OP_SET_LEVEL` `[0x03][target_level: u8]`
//! - C2S `OP_SET_STAT` `[0x04][stat_id: u16][value: i32]`
//! - C2S `OP_UNLOCK_WAYPOINTS` `[0x05]`
//! - C2S `OP_COMPLETE_QUESTS` `[0x06]`
//! - C2S `OP_TRAVEL_UBER` `[0x07][index: u16]`
//! - S2C `OP_REPLY` `[0x80][request_op][status][msg_len: u8][msg]`

/// Catalog file, relative to the mod package directory.
pub const CATALOG_PATH: &str = "data/devmenu/catalog.tsv";
/// C2S `[0x01][kind: u8 (0 item, 1 runeword kit)][index: u16 LE]`.
pub const OP_SPAWN: u8 = 0x01;
/// C2S `[0x02][level_id: u16 LE]`.
pub const OP_TRAVEL: u8 = 0x02;
/// C2S `[0x03][target_level: u8]`.
pub const OP_SET_LEVEL: u8 = 0x03;
/// C2S `[0x04][stat_id: u16 LE][value: i32 LE]`.
pub const OP_SET_STAT: u8 = 0x04;
/// C2S `[0x05]`.
pub const OP_UNLOCK_WAYPOINTS: u8 = 0x05;
/// C2S `[0x06]`.
pub const OP_COMPLETE_QUESTS: u8 = 0x06;
/// C2S `[0x07][index: u16 LE]`.
pub const OP_TRAVEL_UBER: u8 = 0x07;
/// S2C `[0x80][request_op][status][msg_len: u8][msg]`.
pub const OP_REPLY: u8 = 0x80;

pub const STATUS_OK: u8 = 0;
pub const STATUS_UNSUPPORTED: u8 = 1;
pub const STATUS_REFUSED: u8 = 2;
pub const STATUS_NOT_HOST: u8 = 3;
pub const STATUS_RATE_LIMITED: u8 = 4;
pub const STATUS_MALFORMED: u8 = 5;
pub const STATUS_BAD_TARGET: u8 = 6;
pub const STATUS_NO_CATALOG: u8 = 7;
pub const STATUS_DENIED: u8 = 8;
pub const STATUS_UNKNOWN_OPCODE: u8 = 9;

/// Request payloads and replies stay within this many bytes.
pub const MAX_PAYLOAD: usize = 224;
pub const MAX_MESSAGE_BYTES: usize = 200;
pub const MAX_CATALOG_BYTES: u64 = 8 << 20;
pub const MAX_STAT_ID: u16 = 1023;

pub const CATALOG_FORMAT: i32 = 4;
pub const MAX_LEVEL: usize = 120;
pub const CLASS_COUNT: usize = 8;
pub const MAX_RUNES: usize = 6;
pub const QUALITY_NORMAL: u32 = 2;
pub const QUALITY_SET: u32 = 5;
pub const QUALITY_UNIQUE: u32 = 7;
/// Quest word indices that open act tabs in the waypoint panel (`ActWords`).
pub const ACT_TAB_QUEST_WORDS: [u8; 5] = [7, 15, 23, 26, 28];
/// Quest bits (`rewarded`, `completed before`) set on [`ACT_TAB_QUEST_WORDS`].
pub const ACT_TAB_QUEST_BITS: [u8; 2] = [0, 12];

/// A client request of this channel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Request {
    Spawn { kind: u8, index: u16 },
    Travel { level: u16 },
    SetLevel { target: u8 },
    SetStat { stat: u16, value: i32 },
    UnlockWaypoints,
    CompleteQuests,
    TravelUber { index: u16 },
}

impl Request {
    pub const fn op(self) -> u8 {
        match self {
            Self::Spawn { .. } => OP_SPAWN,
            Self::Travel { .. } => OP_TRAVEL,
            Self::SetLevel { .. } => OP_SET_LEVEL,
            Self::SetStat { .. } => OP_SET_STAT,
            Self::UnlockWaypoints => OP_UNLOCK_WAYPOINTS,
            Self::CompleteQuests => OP_COMPLETE_QUESTS,
            Self::TravelUber { .. } => OP_TRAVEL_UBER,
        }
    }
}

/// Why a request frame was not accepted; each maps to the status the server replies with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RequestError {
    /// A known opcode with the wrong length or an out of range stat id.
    Malformed,
    UnknownOpcode,
}

impl RequestError {
    pub const fn status(self) -> u8 {
        match self {
            Self::Malformed => STATUS_MALFORMED,
            Self::UnknownOpcode => STATUS_UNKNOWN_OPCODE,
        }
    }
}

pub fn encode_request(request: Request) -> Vec<u8> {
    match request {
        Request::Spawn { kind, index } => [&[OP_SPAWN, kind][..], &index.to_le_bytes()].concat(),
        Request::Travel { level } => [&[OP_TRAVEL][..], &level.to_le_bytes()].concat(),
        Request::SetLevel { target } => vec![OP_SET_LEVEL, target],
        Request::SetStat { stat, value } => [&[OP_SET_STAT][..], &stat.to_le_bytes(), &value.to_le_bytes()].concat(),
        Request::UnlockWaypoints => vec![OP_UNLOCK_WAYPOINTS],
        Request::CompleteQuests => vec![OP_COMPLETE_QUESTS],
        Request::TravelUber { index } => [&[OP_TRAVEL_UBER][..], &index.to_le_bytes()].concat(),
    }
}

/// Decodes a non-empty request frame of at most [`MAX_PAYLOAD`] bytes.
pub fn decode_request(payload: &[u8]) -> Result<Request, RequestError> {
    match *payload {
        [OP_SPAWN, kind, a, b] => Ok(Request::Spawn { kind, index: u16::from_le_bytes([a, b]) }),
        [OP_TRAVEL, a, b] => Ok(Request::Travel { level: u16::from_le_bytes([a, b]) }),
        [OP_SET_LEVEL, target] => Ok(Request::SetLevel { target }),
        [OP_SET_STAT, a, b, c, d, e, f] => {
            let stat = u16::from_le_bytes([a, b]);
            if stat > MAX_STAT_ID {
                return Err(RequestError::Malformed);
            }
            Ok(Request::SetStat { stat, value: i32::from_le_bytes([c, d, e, f]) })
        }
        [OP_UNLOCK_WAYPOINTS] => Ok(Request::UnlockWaypoints),
        [OP_COMPLETE_QUESTS] => Ok(Request::CompleteQuests),
        [OP_TRAVEL_UBER, a, b] => Ok(Request::TravelUber { index: u16::from_le_bytes([a, b]) }),
        [OP_SPAWN
        | OP_TRAVEL
        | OP_SET_LEVEL
        | OP_SET_STAT
        | OP_UNLOCK_WAYPOINTS
        | OP_COMPLETE_QUESTS
        | OP_TRAVEL_UBER, ..] => Err(RequestError::Malformed),
        _ => Err(RequestError::UnknownOpcode),
    }
}

/// Encode an `OP_REPLY`, cutting the message at a character boundary within the limit.
pub fn encode_reply(op: u8, status: u8, message: &str) -> Vec<u8> {
    let mut end = message.len().min(MAX_MESSAGE_BYTES);
    while !message.is_char_boundary(end) {
        end -= 1;
    }
    let mut out = vec![OP_REPLY, op, status, end as u8];
    out.extend_from_slice(&message.as_bytes()[..end]);
    out
}

/// A decoded `OP_REPLY`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reply {
    /// The request opcode this answers.
    pub op: u8,
    pub status: u8,
    pub message: String,
}

/// Decodes a reply; the message length must match the frame exactly and be UTF-8.
pub fn decode_reply(frame: &[u8]) -> Option<Reply> {
    let &[OP_REPLY, op, status, len, ref message @ ..] = frame else { return None };
    if frame.len() > MAX_PAYLOAD || usize::from(len) != message.len() {
        return None;
    }
    Some(Reply { op, status, message: std::str::from_utf8(message).ok()?.to_owned() })
}

/// Port of `MakeCode` in `devmenu_logic.h`: up to four bytes, space padded, little endian.
pub fn make_code(s: &[u8]) -> u32 {
    (0..4).fold(0, |v, i| v | u32::from(s.get(i).copied().unwrap_or(b' ')) << (8 * i))
}

/// The padded code as text, without its trailing spaces.
pub fn code_string(code: u32) -> String {
    String::from_utf8_lossy(&code.to_le_bytes()).trim_end().to_owned()
}

/// Port of `panel_logic::ToInt` (`strtol` over the whole field, `fallback` otherwise).
fn to_int(s: &str, fallback: i32) -> i32 {
    if s.is_empty() || s.len() > 11 {
        return fallback;
    }
    s.trim_start_matches([' ', '\t', '\n', '\x0b', '\x0c', '\r']).parse::<i64>().map_or(fallback, |v| v as i32)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Category {
    Unique,
    Set,
    Charm,
    Quest,
    Base,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Item {
    pub cat: Category,
    pub code: u32,
    pub quality: u32,
    pub row: i32,
    pub sockets: i32,
    pub name: String,
    pub tag: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Kit {
    pub base: u32,
    pub sockets: i32,
    pub runes: Vec<u32>,
    pub name: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Level {
    pub id: i32,
    pub act: i32,
    pub note: i32,
    pub waypoint: i32,
    pub name: String,
}

/// An uber level: travel goes to `entry`, the area before it, never into it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Uber {
    pub id: i32,
    pub entry: i32,
    pub how: i32,
    pub name: String,
}

#[derive(Clone, Debug)]
pub struct Catalog {
    pub ok: bool,
    pub hash: String,
    pub sock_property: i32,
    pub items: Vec<Item>,
    pub kits: Vec<Kit>,
    pub levels: Vec<Level>,
    pub ubers: Vec<Uber>,
    pub thresholds: [[i32; MAX_LEVEL]; CLASS_COUNT],
    pub error: String,
}

impl Default for Catalog {
    fn default() -> Self {
        Self {
            ok: false,
            hash: String::new(),
            sock_property: -1,
            items: Vec::new(),
            kits: Vec::new(),
            levels: Vec::new(),
            ubers: Vec::new(),
            thresholds: [[-1; MAX_LEVEL]; CLASS_COUNT],
            error: "no catalog loaded".to_owned(),
        }
    }
}

impl Catalog {
    /// A catalog that refused to load, with the reason in `error`.
    pub fn failed(error: &str) -> Self {
        Self { error: error.to_owned(), ..Self::default() }
    }

    pub fn find_level(&self, id: i32) -> Option<&Level> {
        self.levels.iter().find(|l| l.id == id)
    }

    /// Sorted unique waypoint indices (`0..255`) present in `self.levels`.
    pub fn waypoint_numbers(&self) -> Vec<u8> {
        let mut out: Vec<u8> = self
            .levels
            .iter()
            .filter_map(|l| (0..255).contains(&l.waypoint).then_some(l.waypoint as u8))
            .collect();
        out.sort_unstable();
        out.dedup();
        out
    }

    /// Highest reachable level in `self.thresholds`, falling back to [`MAX_LEVEL`] when empty.
    pub fn max_level(&self) -> u8 {
        self.thresholds
            .iter()
            .filter_map(|row| row.iter().rposition(|&xp| xp >= 0).map(|i| (i + 1) as u8))
            .max()
            .unwrap_or(MAX_LEVEL as u8)
    }

    /// Replaces `self.ubers` from config when non-empty and marks `map_only` areas as `note = 1` without overwriting `note = 2`.
    pub fn apply_uber_config(&mut self, config: &crate::ModConfig) {
        let parsed = parse_uber_levels_config(config);
        if parsed.is_empty() {
            return;
        }
        self.ubers.clear();
        self.ubers.reserve(parsed.len());
        for (uber, map_only) in parsed {
            if map_only {
                for level in &mut self.levels {
                    if level.id == uber.id && level.note != 2 {
                        level.note = 1;
                    }
                }
            }
            self.ubers.push(uber);
        }
    }
}

/// Reads `uber_levels` (or `dev-menu.uber_levels`) entries from `config`, skipping malformed rows.
pub fn parse_uber_levels_config(config: &crate::ModConfig) -> Vec<(Uber, bool)> {
    let Some(rows) = config
        .get("uber_levels")
        .or_else(|| config.get("dev-menu.uber_levels"))
        .and_then(|v| v.as_array())
    else {
        return Vec::new();
    };
    rows.iter()
        .filter_map(|row| {
            let table = row.as_table()?;
            let name = table.get("name")?.as_str()?;
            if name.trim().is_empty() {
                return None;
            }
            let level_id = table
                .get("level_id")?
                .as_integer()
                .and_then(|n| u16::try_from(n).ok())
                .filter(|&id| id > 0)?;
            let entry_level_id = table
                .get("entry_level_id")?
                .as_integer()
                .and_then(|n| u16::try_from(n).ok())
                .filter(|&id| id > 0)?;
            let portal = match table.get("portal") {
                None => false,
                Some(v) => v.as_bool()?,
            };
            let map_only = match table.get("map_only") {
                None => false,
                Some(v) => v.as_bool()?,
            };
            Some((
                Uber {
                    id: i32::from(level_id),
                    entry: i32::from(entry_level_id),
                    how: i32::from(portal),
                    name: name.to_owned(),
                },
                map_only,
            ))
        })
        .collect()
}

/// Port of `ParseCatalog` in `devmenu_logic.h`: a malformed file yields `ok == false` and `error` names the problem.
pub fn parse_catalog(text: &str) -> Catalog {
    const CATS: [(&str, Category); 5] = [
        ("U", Category::Unique),
        ("S", Category::Set),
        ("C", Category::Charm),
        ("Q", Category::Quest),
        ("B", Category::Base),
    ];
    let mut c = Catalog { error: String::new(), ..Catalog::default() };
    let mut header = false;
    for raw in text.split('\n') {
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        if line.is_empty() {
            continue;
        }
        let f: Vec<&str> = line.split('\t').collect();
        match f[0] {
            "#devmenu" => {
                if f.len() < 3 || to_int(f[1], -1) != CATALOG_FORMAT {
                    return Catalog::failed("unknown catalog format");
                }
                c.hash = f[2].to_owned();
                c.sock_property = f.get(3).map_or(-1, |s| to_int(s, -1));
                header = true;
            }
            "I" if f.len() >= 7 && f[2].len() <= 4 => {
                let Some(&(_, cat)) = CATS.iter().find(|(letter, _)| *letter == f[1]) else { continue };
                c.items.push(Item {
                    cat,
                    code: make_code(f[2].as_bytes()),
                    quality: match to_int(f[3], 0) {
                        5 => QUALITY_SET,
                        7 => QUALITY_UNIQUE,
                        _ => QUALITY_NORMAL,
                    },
                    row: to_int(f[4], -1),
                    sockets: to_int(f[5], 0),
                    name: f[6].to_owned(),
                    tag: f.get(7).map_or_else(String::new, |t| (*t).to_owned()),
                });
            }
            "K" if f.len() >= 5 && f[1].len() <= 4 => {
                let mut runes = Vec::new();
                let mut rest = f[3].as_bytes();
                while !rest.is_empty() {
                    let comma = rest.iter().position(|&b| b == b',').unwrap_or(rest.len());
                    runes.push(make_code(&rest[..comma]));
                    rest = &rest[(comma + 1).min(rest.len())..];
                }
                if runes.is_empty() || runes.len() > MAX_RUNES {
                    return Catalog::failed("bad runeword line");
                }
                c.kits.push(Kit { base: make_code(f[1].as_bytes()), sockets: to_int(f[2], 0), runes, name: f[4].to_owned() });
            }
            "L" if f.len() >= 6 => {
                let id = to_int(f[1], -1);
                if id > 0 {
                    c.levels.push(Level {
                        id,
                        act: to_int(f[2], 0),
                        note: to_int(f[3], 0),
                        waypoint: to_int(f[4], 255),
                        name: f[5].to_owned(),
                    });
                }
            }
            "U" if f.len() >= 5 => {
                let (id, entry) = (to_int(f[1], -1), to_int(f[2], -1));
                if id > 0 && entry > 0 {
                    c.ubers.push(Uber { id, entry, how: to_int(f[3], 0), name: f[4].to_owned() });
                }
            }
            "X" if f.len() == MAX_LEVEL + 2 => {
                let cls = to_int(f[1], -1);
                if (0..CLASS_COUNT as i32).contains(&cls) {
                    for (i, cell) in c.thresholds[cls as usize].iter_mut().enumerate() {
                        *cell = to_int(f[i + 2], -1);
                    }
                }
            }
            _ => {}
        }
    }
    if !header {
        return Catalog::failed("no catalog header");
    }
    if c.items.is_empty() || c.levels.is_empty() {
        return Catalog::failed("empty catalog");
    }
    c.ok = true;
    c
}

/// How a spawn asks for sockets: a normal item by count, a set or unique one by the `sock` property (`PlanSockets`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SocketPlan {
    pub socket_count: u32,
    pub property_id: i32,
    pub property_value: i32,
}

pub fn plan_sockets(quality: u32, sockets: u32, sock_property: i32) -> SocketPlan {
    let mut plan = SocketPlan { socket_count: 0, property_id: -1, property_value: 0 };
    if sockets == 0 {
        return plan;
    }
    if quality != QUALITY_NORMAL && sock_property >= 0 {
        plan.property_id = sock_property;
        plan.property_value = sockets as i32;
    } else {
        plan.socket_count = sockets;
    }
    plan
}

/// `SpawnSockets`: the catalog's count, zero for a negative one.
pub fn spawn_sockets(item: &Item) -> u32 {
    u32::try_from(item.sockets).unwrap_or(0)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Raise {
    Ok,
    NotHigher,
    TooHigh,
    NoTable,
}

pub fn check_raise(current: i32, target: i32, max_level: i32, table_ok: bool) -> Raise {
    if !table_ok {
        Raise::NoTable
    } else if target > max_level {
        Raise::TooHigh
    } else if target <= current {
        Raise::NotHigher
    } else {
        Raise::Ok
    }
}

/// `XpToReach`: experience still to award for `target` from `current`, zero when reached or the table has no value.
pub fn xp_to_reach(thresholds: &[i32; MAX_LEVEL], target: i32, current: i64) -> i64 {
    let Some(&at) = usize::try_from(target - 1).ok().and_then(|i| thresholds.get(i)) else { return 0 };
    if at < 0 {
        return 0;
    }
    (i64::from(at) - current).max(0)
}

pub fn class_ok(class: i32) -> bool {
    (0..CLASS_COUNT as i32).contains(&class)
}

/// A level in another act is reached by NPC travel; inside one act by the waypoint move.
pub fn use_npc_travel(act_from: i32, act_to: i32) -> bool {
    act_from != act_to
}

/// A validated spawn the host creates identified, for the player.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SpawnSpec {
    Item { code: u32, quality: u32, row: i32, sockets: SocketPlan },
    Runeword { base: u32, sockets: u32, runes: Vec<u32> },
}

#[cfg(test)]
mod tests {
    use super::*;

    fn xline(class: usize) -> String {
        let cells: Vec<String> = (0..MAX_LEVEL).map(|i| (i * 1000).to_string()).collect();
        format!("X\t{class}\t{}", cells.join("\t"))
    }

    fn sample() -> String {
        let rows = [
            "#devmenu\t4\tabc\t133",
            "I\tU\tvip\t7\t0\t0\tAmulet of the Viper",
            "I\tC\ta56\t7\t180\t0\tSample Charm\tretired row",
            "I\tS\tlrg\t5\t0\t4\tSample Set Shield",
            "I\tQ\tbox\t0\t-1\t0\tHoradric Cube",
            "I\tB\tswd\t0\t-1\t2\tShort Sword",
            "K\tcrs\t2\tr01,r02\tSample Word",
            "I\tU\tjew\t7\t1803\t0\tSample Jewel A",
            "I\tU\tjew\t7\t1804\t0\tSample Jewel B",
            "I\tU\tjew\t7\t1960\t0\tSample Jewel C",
            "I\tB\tlrg\t0\t-1\t4\tLarge Shield",
            "I\tU\tswd\t7\t12\t2\tGull",
            "L\t1\t0\t0\t0\tRogue Encampment",
            "L\t59\t1\t0\t255\tHidden Grove",
            "L\t125\t4\t1\t255\tSunless Isle",
            "L\t55\t1\t0\t255\tTomb Level 1",
            "L\t111\t4\t0\t31\tFrigid Highlands",
            "L\t115\t4\t0\t34\tGlacial Trail",
            "U\t59\t55\t0\tHidden Grove",
            "U\t116\t115\t0\tSunless Isle",
            "U\t125\t111\t1\tSunless Isle",
        ];
        format!("{}\n{}\n{}\n", rows.join("\n"), xline(0), xline(4))
    }

    #[test]
    fn request_golden_bytes_and_round_trip() {
        let cases: [(Request, u8, &[u8]); 7] = [
            (Request::Spawn { kind: 1, index: 0x0102 }, OP_SPAWN, &[0x01, 1, 2, 1]),
            (Request::Travel { level: 111 }, OP_TRAVEL, &[0x02, 111, 0]),
            (Request::SetLevel { target: 50 }, OP_SET_LEVEL, &[0x03, 50]),
            (Request::SetStat { stat: 12, value: -5 }, OP_SET_STAT, &[0x04, 12, 0, 0xFB, 0xFF, 0xFF, 0xFF]),
            (Request::UnlockWaypoints, OP_UNLOCK_WAYPOINTS, &[0x05]),
            (Request::CompleteQuests, OP_COMPLETE_QUESTS, &[0x06]),
            (Request::TravelUber { index: 0x0205 }, OP_TRAVEL_UBER, &[0x07, 5, 2]),
        ];
        for (request, op, bytes) in cases {
            assert_eq!(request.op(), op);
            assert_eq!(encode_request(request), bytes);
            assert_eq!(decode_request(bytes), Ok(request));
        }
    }

    #[test]
    fn malformed_and_unknown_requests_classify_like_the_server() {
        for payload in [
            &[OP_SPAWN, 0, 1][..],
            &[OP_SPAWN, 0, 1, 0, 0],
            &[OP_TRAVEL, 1],
            &[OP_SET_LEVEL],
            &[OP_SET_LEVEL, 1, 2],
            &[OP_UNLOCK_WAYPOINTS, 0],
            &[OP_UNLOCK_WAYPOINTS, 0, 1],
            &[OP_COMPLETE_QUESTS, 0],
            &[OP_TRAVEL_UBER],
            &[OP_TRAVEL_UBER, 1],
            &[OP_TRAVEL_UBER, 1, 0, 0],
        ] {
            assert_eq!(decode_request(payload), Err(RequestError::Malformed), "{payload:?}");
        }
        assert_eq!(decode_request(&encode_request(Request::SetStat { stat: MAX_STAT_ID + 1, value: 0 })), Err(RequestError::Malformed));
        assert_eq!(decode_request(&encode_request(Request::SetStat { stat: MAX_STAT_ID, value: 0 })), Ok(Request::SetStat { stat: MAX_STAT_ID, value: 0 }));
        assert_eq!(decode_request(&[0x7F, 1, 2]), Err(RequestError::UnknownOpcode));
        assert_eq!(decode_request(&[]), Err(RequestError::UnknownOpcode));
        assert_eq!(decode_request(&[OP_REPLY]), Err(RequestError::UnknownOpcode));
        assert_eq!((RequestError::Malformed.status(), RequestError::UnknownOpcode.status()), (STATUS_MALFORMED, STATUS_UNKNOWN_OPCODE));
    }

    #[test]
    fn reply_golden_bytes_and_round_trip() {
        let ok = encode_reply(OP_SPAWN, STATUS_OK, "spawned Large Shield");
        assert_eq!(&ok[..4], &[0x80, 0x01, 0, 20]);
        assert_eq!(&ok[4..], b"spawned Large Shield");
        assert_eq!(decode_reply(&ok), Some(Reply { op: OP_SPAWN, status: STATUS_OK, message: "spawned Large Shield".into() }));
        assert_eq!(encode_reply(OP_TRAVEL, STATUS_NOT_HOST, ""), [0x80, 0x02, 3, 0]);
        assert_eq!(decode_reply(&ok[..ok.len() - 1]), None);
        assert_eq!(decode_reply(&[&ok[..], &[0][..]].concat()), None);
        assert_eq!(decode_reply(&[OP_SPAWN, 0, 0, 0]), None);
        assert_eq!(decode_reply(&[OP_REPLY, 1, 0, 1, 0xFF]), None);
        assert_eq!(decode_reply(&[]), None);
    }

    #[test]
    fn replies_stay_within_the_size_limit() {
        let reply = encode_reply(OP_SPAWN, STATUS_DENIED, &"é".repeat(400));
        assert!(reply.len() <= MAX_PAYLOAD);
        assert_eq!(usize::from(reply[3]), reply.len() - 4);
        assert!(std::str::from_utf8(&reply[4..]).is_ok());
        assert!(decode_reply(&reply).is_some());
    }

    #[test]
    fn the_catalog_parses_to_the_reference_vectors() {
        let c = parse_catalog(&sample());
        assert!(c.ok && c.items.len() == 10 && c.levels.len() == 6 && c.ubers.len() == 3, "{}", c.error);
        assert!(c.kits.len() == 1 && c.kits[0].sockets == 2 && c.kits[0].runes == [make_code(b"r01"), make_code(b"r02")]);
        assert_eq!((c.ubers[0].id, c.ubers[0].entry, c.ubers[2].how), (59, 55, 1));
        assert_eq!(c.items[1].tag, "retired row");
        assert!(c.items[0].quality == QUALITY_UNIQUE && c.items[0].row == 0 && c.items[2].quality == QUALITY_SET);
        assert!(c.items[4].quality == QUALITY_NORMAL && c.items[4].row == -1 && c.levels[2].note == 1);
        assert_eq!((c.thresholds[0][49], c.thresholds[4][1], c.sock_property), (49000, 1000, 133));
        assert!(c.find_level(125).is_some() && c.find_level(999).is_none());
        assert_eq!(code_string(make_code(b"r01")), "r01");
        assert_eq!(make_code(b"r01"), u32::from_le_bytes(*b"r01 "));
        assert_eq!(c.items[0].cat, Category::Unique);
        assert_eq!(c.items[1].cat, Category::Charm);
        assert_eq!(c.items[3].cat, Category::Quest);
    }

    #[test]
    fn malformed_catalogs_are_refused() {
        let item = "I\tU\tvip\t7\t0\t0\tAmulet of the Viper\nL\t1\t0\t0\t0\tx\n";
        for text in [
            "".to_owned(),
            "garbage\n".to_owned(),
            format!("#devmenu\t9\tabc\n{item}"),
            format!("#devmenu\t1\tabc\n{item}"),
            format!("#devmenu\t2\tabc\n{item}"),
            format!("#devmenu\t3\tabc\n{item}"),
            "#devmenu\t4\tabc\nL\t1\t0\t0\t0\tx\n".to_owned(),
            format!("#devmenu\t4\tabc\nK\tcrs\t2\t\tNoRunes\n{item}"),
            format!("#devmenu\t4\tabc\nK\tcrs\t2\ta,b,c,d,e,f,g\tTooMany\n{item}"),
        ] {
            assert!(!parse_catalog(&text).ok, "{text}");
        }
        assert_eq!(parse_catalog(&format!("#devmenu\t4\tabc\n{item}")).sock_property, -1);
        assert_eq!(parse_catalog("#devmenu\t3\tabc\n").error, "unknown catalog format");
        assert_eq!(parse_catalog("").error, "no catalog header");
        assert_eq!(parse_catalog("#devmenu\t4\tabc\n").error, "empty catalog");
        assert_eq!(Catalog::default().error, "no catalog loaded");
    }

    #[test]
    fn socket_and_level_arithmetic_match_the_reference() {
        let c = parse_catalog(&sample());
        let sockets: Vec<u32> = c.items.iter().map(spawn_sockets).collect();
        assert_eq!(sockets, [0, 0, 4, 0, 2, 0, 0, 0, 4, 2]);
        let none = SocketPlan { socket_count: 0, property_id: -1, property_value: 0 };
        assert_eq!(plan_sockets(QUALITY_NORMAL, 4, 133), SocketPlan { socket_count: 4, ..none });
        assert_eq!(plan_sockets(QUALITY_SET, 4, 133), SocketPlan { property_id: 133, property_value: 4, ..none });
        assert_eq!(plan_sockets(QUALITY_UNIQUE, 6, 133), SocketPlan { property_id: 133, property_value: 6, ..none });
        assert_eq!(plan_sockets(QUALITY_UNIQUE, 0, 133), none);
        assert_eq!(plan_sockets(QUALITY_SET, 4, -1), SocketPlan { socket_count: 4, ..none });
        assert_eq!(check_raise(1, 50, 120, true), Raise::Ok);
        assert_eq!((check_raise(50, 50, 120, true), check_raise(60, 50, 120, true)), (Raise::NotHigher, Raise::NotHigher));
        assert_eq!((check_raise(1, 121, 120, true), check_raise(1, 50, 120, false)), (Raise::TooHigh, Raise::NoTable));
        let table: [i32; MAX_LEVEL] = std::array::from_fn(|i| i as i32 * 1000);
        assert_eq!((xp_to_reach(&table, 50, 0), xp_to_reach(&table, 50, 49000), xp_to_reach(&table, 50, 60000)), (49000, 0, 0));
        assert_eq!((xp_to_reach(&table, 121, 0), xp_to_reach(&table, 0, 0)), (0, 0));
        assert!(use_npc_travel(0, 1) && !use_npc_travel(1, 1));
        assert!(class_ok(0) && class_ok(7) && !class_ok(8) && !class_ok(-1));
    }

    #[test]
    fn spawn_specs_carry_the_catalog_entry() {
        let c = parse_catalog(&sample());
        let shield = &c.items[2];
        let spec = SpawnSpec::Item {
            code: shield.code,
            quality: shield.quality,
            row: shield.row,
            sockets: plan_sockets(shield.quality, spawn_sockets(shield), c.sock_property),
        };
        assert_eq!(
            spec,
            SpawnSpec::Item { code: make_code(b"lrg"), quality: 5, row: 0, sockets: SocketPlan { socket_count: 0, property_id: 133, property_value: 4 } }
        );
        let kit = &c.kits[0];
        let runeword = SpawnSpec::Runeword { base: kit.base, sockets: u32::try_from(kit.sockets).unwrap_or(0), runes: kit.runes.clone() };
        assert_eq!(runeword, SpawnSpec::Runeword { base: make_code(b"crs"), sockets: 2, runes: vec![make_code(b"r01"), make_code(b"r02")] });
    }

    #[test]
    fn waypoint_numbers_and_act_tab_constants_match_reference() {
        assert_eq!(ACT_TAB_QUEST_WORDS, [7, 15, 23, 26, 28]);
        assert_eq!(ACT_TAB_QUEST_BITS, [0, 12]);
        let mut c = parse_catalog(&sample());
        c.levels.push(Level { id: 200, act: 0, note: 0, waypoint: 31, name: "Dup".into() });
        c.levels.push(Level { id: 201, act: 0, note: 0, waypoint: -1, name: "Neg".into() });
        c.levels.push(Level { id: 202, act: 0, note: 0, waypoint: 5, name: "Mid".into() });
        c.levels.push(Level { id: 203, act: 0, note: 0, waypoint: 256, name: "High".into() });
        assert_eq!(c.waypoint_numbers(), vec![0, 5, 31, 34]);
        assert!(Catalog::default().waypoint_numbers().is_empty());
    }

    #[test]
    fn catalog_max_level_uses_thresholds_with_fallback() {
        assert_eq!(Catalog::default().max_level(), MAX_LEVEL as u8);
        let c = parse_catalog(&sample());
        assert_eq!(c.max_level(), MAX_LEVEL as u8);
        let mut trimmed = Catalog::default();
        for lvl in 0..99 {
            trimmed.thresholds[2][lvl] = (lvl as i32) * 100;
        }
        assert_eq!(trimmed.max_level(), 99);
        trimmed.thresholds[5][104] = 500_000;
        assert_eq!(trimmed.max_level(), 105);
    }

    #[test]
    fn parse_and_apply_uber_levels_config() {
        let parse_cfg = |body: &str| {
            crate::ModManifest::parse_toml(&format!("id = 'example'\nname = 'Example'\n{body}"))
                .unwrap()
                .config
        };

        assert!(parse_uber_levels_config(&crate::ModConfig::default()).is_empty());

        let cfg = parse_cfg(
            r#"
            [[config.uber_levels]]
            name = 'Hidden Sanctum'
            level_id = 59
            entry_level_id = 55
            map_only = true

            [[config.uber_levels]]
            name = 'Portal Arena'
            level_id = 125
            entry_level_id = 111
            portal = true
            map_only = true

            [[config.uber_levels]]
            name = 'Open Trial'
            level_id = 115
            entry_level_id = 111

            [[config.uber_levels]]
            name = ''
            level_id = 10
            entry_level_id = 1

            [[config.uber_levels]]
            name = 'Zero Id'
            level_id = 0
            entry_level_id = 1

            [[config.uber_levels]]
            name = 'Bad Portal Type'
            level_id = 10
            entry_level_id = 1
            portal = 'yes'
        "#,
        );
        let parsed = parse_uber_levels_config(&cfg);
        assert_eq!(
            parsed,
            vec![
                (Uber { id: 59, entry: 55, how: 0, name: "Hidden Sanctum".into() }, true),
                (Uber { id: 125, entry: 111, how: 1, name: "Portal Arena".into() }, true),
                (Uber { id: 115, entry: 111, how: 0, name: "Open Trial".into() }, false),
            ]
        );

        let nested = parse_cfg(
            r#"
            [[config.dev-menu.uber_levels]]
            name = 'Nested Trial'
            level_id = 59
            entry_level_id = 55
            portal = true
        "#,
        );
        assert_eq!(
            parse_uber_levels_config(&nested),
            vec![(Uber { id: 59, entry: 55, how: 1, name: "Nested Trial".into() }, false)]
        );

        let mut c = parse_catalog(&sample());
        let before = c.ubers.clone();
        c.apply_uber_config(&crate::ModConfig::default());
        assert_eq!(c.ubers, before);

        // Preserve note = 2 on portal areas even when marked map_only.
        c.levels.iter_mut().find(|l| l.id == 125).unwrap().note = 2;
        assert_eq!(c.find_level(59).unwrap().note, 0);
        assert_eq!(c.find_level(115).unwrap().note, 0);

        c.apply_uber_config(&cfg);
        assert_eq!(c.ubers.len(), 3);
        assert_eq!(c.ubers[0].name, "Hidden Sanctum");
        assert_eq!(c.ubers[1].how, 1);
        assert_eq!(c.find_level(59).unwrap().note, 1);
        assert_eq!(c.find_level(125).unwrap().note, 2);
        assert_eq!(c.find_level(115).unwrap().note, 0);
    }
}
