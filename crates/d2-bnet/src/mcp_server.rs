//! MCP messages from the realm character server (layouts: spec/mcp/mcp_server.toml and
//! spec/mcp/mcp_ladder_data.toml).
//!
//! Classic field layouts: BNETDocs MCP packet pages (public protocol documentation) and what realmd
//! apps/realmd/d2cs.zig writes (open-source server implementation).

use std::net::SocketAddr;

use d2_transport::JoinReach;

use super::mcp_client::{
    CharacterActs as CharacterActsRequest, TerrorOp, check_region_id, check_utf8_no_ctrl, read_region_id, read_utf8_u8,
};
pub use super::mcp_client::{
    MAX_REGION_CATALOG_ENTRIES, MAX_REGION_ID_LEN, REALM_REGIONS_ID, REALM_REGIONS_VERSION, is_valid_region_id,
};
use super::wire::{
    Body, CBytes, Field, Ipv4, Reader, Rest, SockAddr, WireError, WireResult, Writer, bytes_text,
    count_u16, count_u32, count_u8, dispatch, get_count, message, put_all,
};

/// Result codes (BNETDocs; realmd uses the subset named in each message's doc).
pub mod result {
    pub const OK: u32 = 0x00;
    /// MCP_STARTUP: realm unavailable (realmd: unknown session).
    pub const STARTUP_REALM_UNAVAILABLE: u32 = 0x0a;
    /// MCP_STARTUP: 0x02 and 0x0A to 0x0D all mean the realm is unavailable.
    pub const fn startup_realm_unavailable(code: u32) -> bool {
        matches!(code, 0x02 | 0x0a..=0x0d)
    }
    pub const STARTUP_KEY_BANNED: u32 = 0x7e;
    pub const STARTUP_IP_BANNED: u32 = 0x7f;
    /// MCP_CHARCREATE: the name exists or the account is full.
    pub const CHAR_EXISTS: u32 = 0x14;
    pub const CHAR_INVALID_NAME: u32 = 0x15;
    pub const GAME_INVALID_NAME: u32 = 0x1e;
    pub const GAME_EXISTS: u32 = 0x1f;
    pub const GAME_SERVERS_DOWN: u32 = 0x20;
    pub const JOIN_WRONG_PASSWORD: u32 = 0x29;
    pub const JOIN_NO_SUCH_GAME: u32 = 0x2a;
    pub const JOIN_GAME_FULL: u32 = 0x2b;
    pub const JOIN_LEVEL: u32 = 0x2c;
    /// MCP_CHARLOGON / MCP_CHARUPGRADE: character not found (realmd: refused).
    pub const CHAR_NOT_FOUND: u32 = 0x46;
    pub const CHAR_DELETE_NOT_FOUND: u32 = 0x49;
    pub const DEAD_HARDCORE: u32 = 0x6e;
    /// MCP_JOINGAME: a Hardcore character and a non-Hardcore game, or the other way round.
    pub const JOIN_WRONG_TYPE: u32 = 0x71;
    /// MCP_JOINGAME: the character cannot join a Nightmare game.
    pub const JOIN_NIGHTMARE: u32 = 0x73;
    /// MCP_JOINGAME: the character cannot join a Hell game.
    pub const JOIN_HELL: u32 = 0x74;
    /// MCP_JOINGAME: a non-expansion character and an expansion game.
    pub const JOIN_CLASSIC_TO_EXPANSION: u32 = 0x78;
    /// MCP_JOINGAME: an expansion character and a non-expansion game.
    pub const JOIN_EXPANSION_TO_CLASSIC: u32 = 0x79;
    /// MCP_JOINGAME: a ladder character and a non-ladder game, or the other way round.
    pub const JOIN_LADDER_MISMATCH: u32 = 0x7d;
    pub const LOGON_FAILED: u32 = 0x7a;
    pub const CHAR_EXPIRED: u32 = 0x7b;
    pub const ALREADY_EXPANSION: u32 = 0x7c;

    #[cfg(test)]
    mod tests {
        #[test]
        fn startup_unavailable_codes() {
            let unavailable: Vec<u32> = (0..0x80).filter(|&c| super::startup_realm_unavailable(c)).collect();
            assert_eq!(unavailable, [0x02, 0x0a, 0x0b, 0x0c, 0x0d]);
        }
    }
}

/// MCP_GAMELIST `status` values that are not game flags.
pub const GAME_LIST_END: u32 = 0xffff_fffe;
/// MCP_GAMEINFO `status` of a game the server has no information on.
pub const GAME_INFO_NONE: u32 = 0xffff_ffff;

message!(
    /// 0x01 MCP_STARTUP.
    Startup { result: u32 }
);
message!(
    /// 0x02 MCP_CHARCREATE.
    CharCreate { result: u32 }
);
message!(
    /// 0x03 MCP_CREATEGAME. Creating does not join: the client sends MCP_JOINGAME next.
    CreateGame { request_id: u16, game_token: u16, unknown: u16, result: u32 }
);
message!(
    /// 0x04 MCP_JOINGAME: the D2GS address and the hash and token for D2GS 0x68.
    JoinGame { request_id: u16, game_token: u16, unknown: u16, game_server_ip: Ipv4, game_hash: u32, result: u32 }
);
message!(
    /// 0x05 MCP_GAMELIST: one message per game. realmd ends the list with a message whose
    /// status is `GAME_LIST_END` and no strings; BNETDocs ends it with an empty name.
    GameList {
        request_id: u16,
        index: u32,
        players: u8,
        status: u32,
        game_name: Option<String>,
        description: Option<String>,
    }
);

impl GameList {
    pub fn is_end(&self) -> bool {
        self.status == GAME_LIST_END || self.game_name.as_deref().is_none_or(str::is_empty)
    }
}

/// The details of a game MCP_GAMEINFO knows.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GameDetails {
    pub uptime: u32,
    pub level: u8,
    pub level_difference: u8,
    pub max_players: u8,
    pub classes: [u8; 16],
    pub levels: [u8; 16],
    pub description: String,
    /// One name per player; the player count is `players.len()`.
    pub players: Vec<String>,
}

/// 0x06 MCP_GAMEINFO. A status of `GAME_INFO_NONE` (or 0xfffffffe) carries padding instead
/// of details; realmd sends eight zero bytes.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GameInfo {
    pub request_id: u16,
    pub status: u32,
    pub details: Option<GameDetails>,
    pub padding: Vec<u8>,
}

impl GameInfo {
    fn has_details(status: u32) -> bool {
        status != GAME_INFO_NONE && status != GAME_LIST_END
    }
}

impl Body for GameInfo {
    fn encode_body(&self, w: &mut Writer) -> WireResult<()> {
        w.u16(self.request_id);
        w.u32(self.status);
        match (&self.details, Self::has_details(self.status)) {
            (Some(d), true) => {
                w.u32(d.uptime);
                w.u8(d.level);
                w.u8(d.level_difference);
                w.u8(d.max_players);
                w.u8(count_u8(d.players.len(), "num_players")?);
                w.bytes(&d.classes);
                w.bytes(&d.levels);
                d.description.put(w, "description")?;
                put_all(w, &d.players, "players")
            }
            (None, false) => {
                w.bytes(&self.padding);
                Ok(())
            }
            _ => Err(WireError::InvalidValue { field: "details" }),
        }
    }
    fn decode_body(r: &mut Reader<'_>) -> WireResult<Self> {
        let request_id = r.u16("request_id")?;
        let status = r.u32("status")?;
        if !Self::has_details(status) {
            return Ok(Self { request_id, status, details: None, padding: r.rest().to_vec() });
        }
        let uptime = r.u32("uptime")?;
        let level = r.u8("level")?;
        let level_difference = r.u8("level_difference")?;
        let max_players = r.u8("max_players")?;
        let count = r.u8("num_players")? as usize;
        let classes = r.array("classes")?;
        let levels = r.array("levels")?;
        let description = String::get(r, "description")?;
        let players = get_count(r, count, "players")?;
        Ok(Self {
            request_id,
            status,
            details: Some(GameDetails { uptime, level, level_difference, max_players, classes, levels, description, players }),
            padding: Vec::new(),
        })
    }
}

message!(
    /// 0x07 MCP_CHARLOGON: 0 ok, 0x46 not found or refused, 0x7a failed, 0x7b expired.
    CharLogon { result: u32 }
);
message!(
    /// 0x0A MCP_CHARDELETE. realmd sends the request id before the result (BNETDocs lists only
    /// the result); 0 = deleted.
    CharDelete { request_id: u16, result: u32 }
);
message!(
    /// 0x11 MCP_REQUESTLADDERDATA: one piece of the ladder buffer (`LadderData` once whole).
    /// realmd's form: the buffer size, this piece's size and its offset. BNETDocs reads the
    /// same words as total size, current size and unreceived size.
    LadderChunk { ladder_type: u8, total_size: u16, chunk_size: u16, offset: u16, data: Rest }
);
message!(
    /// 0x12 MCP_MOTD: one ignored byte, then the text.
    Motd { unknown: u8, text: String }
);
message!(
    /// 0x14 MCP_CREATEQUEUE: the position in the game creation queue.
    CreateQueue { position: u32 }
);
message!(
    /// One MCP_CHARLIST character.
    Character { name: String, statstring: CBytes }
);

/// 0x17 MCP_CHARLIST.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CharList {
    pub requested: u16,
    pub total: u32,
    pub characters: Vec<Character>,
}

impl Body for CharList {
    fn encode_body(&self, w: &mut Writer) -> WireResult<()> {
        w.u16(self.requested);
        w.u32(self.total);
        w.u16(count_u16(self.characters.len(), "num_characters")?);
        put_all(w, &self.characters, "characters")
    }
    fn decode_body(r: &mut Reader<'_>) -> WireResult<Self> {
        let requested = r.u16("requested")?;
        let total = r.u32("total")?;
        let count = r.u16("num_characters")? as usize;
        Ok(Self { requested, total, characters: get_count(r, count, "characters")? })
    }
}

message!(
    /// One MCP_CHARLIST2 character; `expiration` is a Unix time (realmd: 0xffffffff).
    Character2 { expiration: u32, name: String, statstring: CBytes }
);

/// 0x19 MCP_CHARLIST2.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CharList2 {
    pub requested: u16,
    pub total: u32,
    pub characters: Vec<Character2>,
}

impl Body for CharList2 {
    fn encode_body(&self, w: &mut Writer) -> WireResult<()> {
        w.u16(self.requested);
        w.u32(self.total);
        w.u16(count_u16(self.characters.len(), "num_characters")?);
        put_all(w, &self.characters, "characters")
    }
    fn decode_body(r: &mut Reader<'_>) -> WireResult<Self> {
        let requested = r.u16("requested")?;
        let total = r.u32("total")?;
        let count = r.u16("num_characters")? as usize;
        Ok(Self { requested, total, characters: get_count(r, count, "characters")? })
    }
}

pub const MAX_TERROR_CHARACTERS: usize = 64;

/// Eligibility for Normal (1), Nightmare (2) and Hell (4). Zero is a valid mask.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TerrorCharacter {
    pub name: String,
    pub mask: u8,
}

impl TerrorCharacter {
    fn check(name: &[u8], mask: u8, previous: &[Self]) -> WireResult<()> {
        if mask & !7 != 0 {
            return Err(WireError::InvalidValue { field: "mask" });
        }
        check_roster_name(name, previous.iter().map(|c| c.name.as_str()))
    }
}

/// Private 3.4 roster and create results. Echo the request nonce and, for
/// creation, the original game request ID even on refusal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TerrorZones {
    Eligibility { nonce: u32, result: u32, characters: Vec<TerrorCharacter> },
    Create { nonce: u32, game: CreateGame },
}

impl TerrorZones {
    fn check_count(result: u32, count: usize) -> WireResult<()> {
        if count > MAX_TERROR_CHARACTERS || (result != 0 && count != 0) {
            return Err(WireError::InvalidValue { field: "num_characters" });
        }
        Ok(())
    }
}

impl Body for TerrorZones {
    fn encode_body(&self, w: &mut Writer) -> WireResult<()> {
        match self {
            Self::Eligibility { nonce, result, characters } => {
                Self::check_count(*result, characters.len())?;
                TerrorOp::Eligibility.write(w, *nonce);
                w.u32(*result);
                w.u8(characters.len() as u8);
                for (i, c) in characters.iter().enumerate() {
                    let name = c.name.as_bytes();
                    TerrorCharacter::check(name, c.mask, &characters[..i])?;
                    w.cstr(name, "name")?;
                    w.u8(c.mask);
                }
            }
            Self::Create { nonce, game } => {
                TerrorOp::Create.write(w, *nonce);
                game.encode_body(w)?;
            }
        }
        Ok(())
    }

    fn decode_body(r: &mut Reader<'_>) -> WireResult<Self> {
        Ok(match TerrorOp::read(r)? {
            (TerrorOp::Create, nonce) => Self::Create { nonce, game: CreateGame::decode_body(r)? },
            (TerrorOp::Eligibility, nonce) => {
                let result = r.u32("result")?;
                let count = usize::from(r.u8("num_characters")?);
                Self::check_count(result, count)?;
                let mut characters = Vec::with_capacity(count);
                for _ in 0..count {
                    let name = r.cstr("name")?;
                    let mask = r.u8("mask")?;
                    TerrorCharacter::check(name, mask, &characters)?;
                    characters.push(TerrorCharacter { name: bytes_text(name), mask });
                }
                Self::Eligibility { nonce, result, characters }
            }
        })
    }
}

pub const MAX_CHARACTER_ACTS: usize = 64;

/// A character's zero-based saved act (0 through 4), or `None` if unknown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CharacterAct {
    pub name: String,
    pub act: Option<u8>,
}

/// 0xE2. The gateway echoes the request header before the character records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CharacterActs {
    pub version: u8,
    pub nonce: u32,
    pub characters: Vec<CharacterAct>,
}

impl CharacterActs {
    fn check_count(count: usize) -> WireResult<()> {
        if count > MAX_CHARACTER_ACTS {
            return Err(WireError::InvalidValue { field: "num_characters" });
        }
        Ok(())
    }
}

// Validate borrowed bytes before allocating the name. The small roster bound
// lets us check uniqueness without storing another copy of each folded name.
fn check_roster_name<'a>(name: &[u8], mut previous: impl Iterator<Item = &'a str>) -> WireResult<()> {
    if !(1..=15).contains(&name.len())
        || !name.iter().all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        || previous.any(|s| s.as_bytes().eq_ignore_ascii_case(name))
    {
        return Err(WireError::InvalidValue { field: "name" });
    }
    Ok(())
}

impl Body for CharacterActs {
    fn encode_body(&self, w: &mut Writer) -> WireResult<()> {
        Self::check_count(self.characters.len())?;
        CharacterActsRequest { version: self.version, nonce: self.nonce }.encode_body(w)?;
        w.u8(self.characters.len() as u8);
        for (i, character) in self.characters.iter().enumerate() {
            let name = character.name.as_bytes();
            check_roster_name(name, self.characters[..i].iter().map(|c| c.name.as_str()))?;
            w.cstr(name, "name")?;
            w.u8(match character.act {
                Some(act @ 0..=4) => act,
                None => 0xff,
                Some(_) => return Err(WireError::InvalidValue { field: "act" }),
            });
        }
        Ok(())
    }

    fn decode_body(r: &mut Reader<'_>) -> WireResult<Self> {
        let CharacterActsRequest { version, nonce } = CharacterActsRequest::decode_body(r)?;
        let count = usize::from(r.u8("num_characters")?);
        Self::check_count(count)?;
        let mut characters = Vec::with_capacity(count);
        for _ in 0..count {
            let name = r.cstr("name")?;
            check_roster_name(name, characters.iter().map(|c: &CharacterAct| c.name.as_str()))?;
            let act = match r.u8("act")? {
                value @ 0..=4 => Some(value),
                0xff => None,
                _ => return Err(WireError::InvalidValue { field: "act" }),
            };
            characters.push(CharacterAct { name: bytes_text(name), act });
        }
        Ok(Self { version, nonce, characters })
    }
}

pub const JOIN_GAME_ENDPOINT_ID: u8 = 0xe4;
pub const JOIN_GAME_ENDPOINT_VERSION: u8 = 1;
/// The game is hosted by a player, not by the realm's game servers.
pub const JOIN_GAME_ENDPOINT_FLAG_PLAYER_HOSTED: u8 = 0x01;
/// The endpoint replaces one sent earlier for the same game.
pub const JOIN_GAME_ENDPOINT_FLAG_REISSUE: u8 = 0x02;
const JOIN_GAME_ENDPOINT_FLAGS: u8 = JOIN_GAME_ENDPOINT_FLAG_PLAYER_HOSTED | JOIN_GAME_ENDPOINT_FLAG_REISSUE;
pub const MAX_JOIN_ENDPOINT_CANDIDATES: usize = 4;

pub const MAX_REGION_LABEL_LEN: usize = 48;
pub const MAX_HOST_NAME_LEN: usize = 32;
pub const MAX_REGION_PROBE_ADDRS: usize = 4;
pub const MAX_GAME_META_ENTRIES: usize = 64;
pub const MAX_GAME_NAME_LEN: usize = 32;
pub const REALM_REGIONS_SERVER_KIND_CATALOG: u8 = 0;
pub const REALM_REGIONS_SERVER_KIND_GAME_META: u8 = 1;
pub const REGION_FLAG_PLAYER_HOSTED: u8 = 0x01;
pub const REGION_TIER_OFFICIAL: u8 = 1;
pub const REGION_TIER_COMMUNITY: u8 = 2;

/// One region entry in an 0xE5 RegionsCatalog message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegionBucket {
    pub region_id: String,
    pub label: String,
    pub tier: u8,
    pub player_hosted: bool,
    pub host_name: String,
    pub probe_addrs: Vec<SocketAddr>,
    pub active_games: u16,
    pub free_seats: u16,
}

impl RegionBucket {
    fn check(&self) -> WireResult<()> {
        check_region_id(&self.region_id, "region_id")?;
        check_utf8_no_ctrl(&self.label, 1, MAX_REGION_LABEL_LEN, "label")?;
        if !matches!(self.tier, REGION_TIER_OFFICIAL | REGION_TIER_COMMUNITY) {
            return Err(WireError::InvalidValue { field: "tier" });
        }
        check_utf8_no_ctrl(&self.host_name, 0, MAX_HOST_NAME_LEN, "host_name")?;
        let distinct = self.probe_addrs.iter().enumerate().all(|(i, a)| !self.probe_addrs[..i].contains(a));
        if self.probe_addrs.len() > MAX_REGION_PROBE_ADDRS || !distinct {
            return Err(WireError::InvalidValue { field: "probe_addrs" });
        }
        Ok(())
    }

    fn encode(&self, w: &mut Writer) -> WireResult<()> {
        self.check()?;
        w.u8(self.region_id.len() as u8);
        w.bytes(self.region_id.as_bytes());
        w.u8(self.label.len() as u8);
        w.bytes(self.label.as_bytes());
        w.u8(self.tier);
        w.u8(if self.player_hosted { REGION_FLAG_PLAYER_HOSTED } else { 0 });
        w.u8(self.host_name.len() as u8);
        w.bytes(self.host_name.as_bytes());
        w.u8(self.probe_addrs.len() as u8);
        for addr in &self.probe_addrs {
            SockAddr(*addr).encode(w)?;
        }
        w.u16(self.active_games);
        w.u16(self.free_seats);
        Ok(())
    }

    fn decode(r: &mut Reader<'_>) -> WireResult<Self> {
        let region_id = read_region_id(r, false, "region_id_len", "region_id")?;
        let label = read_utf8_u8(r, 1, MAX_REGION_LABEL_LEN, true, "label_len", "label")?;
        let tier = r.u8("tier")?;
        if !matches!(tier, REGION_TIER_OFFICIAL | REGION_TIER_COMMUNITY) {
            return Err(WireError::InvalidValue { field: "tier" });
        }
        let flags = r.u8("flags")?;
        if flags & !REGION_FLAG_PLAYER_HOSTED != 0 {
            return Err(WireError::InvalidValue { field: "flags" });
        }
        let host_name = read_utf8_u8(r, 0, MAX_HOST_NAME_LEN, true, "host_name_len", "host_name")?;
        let num_probe_addrs = usize::from(r.u8("num_probe_addrs")?);
        if num_probe_addrs > MAX_REGION_PROBE_ADDRS {
            return Err(WireError::InvalidValue { field: "num_probe_addrs" });
        }
        let mut probe_addrs = Vec::with_capacity(num_probe_addrs);
        for _ in 0..num_probe_addrs {
            let addr = SockAddr::decode(r)?.0;
            if probe_addrs.contains(&addr) {
                return Err(WireError::InvalidValue { field: "probe_addrs" });
            }
            probe_addrs.push(addr);
        }
        let active_games = r.u16("active_games")?;
        let free_seats = r.u16("free_seats")?;
        Ok(Self {
            region_id,
            label,
            tier,
            player_hosted: flags & REGION_FLAG_PLAYER_HOSTED != 0,
            host_name,
            probe_addrs,
            active_games,
            free_seats,
        })
    }
}

/// One per-game region/host entry in an 0xE5 GameMeta message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GameRegionMeta {
    pub game_name: String,
    pub region_id: String,
    pub player_hosted: bool,
    pub host_name: String,
}

impl GameRegionMeta {
    fn check(&self) -> WireResult<()> {
        check_utf8_no_ctrl(&self.game_name, 1, MAX_GAME_NAME_LEN, "game_name")?;
        if !self.region_id.is_empty() {
            check_region_id(&self.region_id, "region_id")?;
        }
        check_utf8_no_ctrl(&self.host_name, 0, MAX_HOST_NAME_LEN, "host_name")?;
        Ok(())
    }

    fn encode(&self, w: &mut Writer) -> WireResult<()> {
        self.check()?;
        w.u8(self.game_name.len() as u8);
        w.bytes(self.game_name.as_bytes());
        w.u8(self.region_id.len() as u8);
        w.bytes(self.region_id.as_bytes());
        w.u8(if self.player_hosted { REGION_FLAG_PLAYER_HOSTED } else { 0 });
        w.u8(self.host_name.len() as u8);
        w.bytes(self.host_name.as_bytes());
        Ok(())
    }

    fn decode(r: &mut Reader<'_>) -> WireResult<Self> {
        let game_name = read_utf8_u8(r, 1, MAX_GAME_NAME_LEN, true, "game_name_len", "game_name")?;
        let region_id = read_region_id(r, true, "region_id_len", "region_id")?;
        let flags = r.u8("flags")?;
        if flags & !REGION_FLAG_PLAYER_HOSTED != 0 {
            return Err(WireError::InvalidValue { field: "flags" });
        }
        let host_name = read_utf8_u8(r, 0, MAX_HOST_NAME_LEN, true, "host_name_len", "host_name")?;
        Ok(Self {
            game_name,
            region_id,
            player_hosted: flags & REGION_FLAG_PLAYER_HOSTED != 0,
            host_name,
        })
    }
}

/// 0xE5, version 1: region catalog (kind 0) or per-game region metadata (kind 1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RealmRegions {
    RegionsCatalog { regions: Vec<RegionBucket> },
    GameMeta { entries: Vec<GameRegionMeta> },
}

impl Body for RealmRegions {
    fn encode_body(&self, w: &mut Writer) -> WireResult<()> {
        match self {
            Self::RegionsCatalog { regions } => {
                if regions.len() > MAX_REGION_CATALOG_ENTRIES {
                    return Err(WireError::InvalidValue { field: "regions" });
                }
                for bucket in regions {
                    bucket.check()?;
                }
                w.u8(REALM_REGIONS_VERSION);
                w.u8(REALM_REGIONS_SERVER_KIND_CATALOG);
                w.u8(regions.len() as u8);
                for bucket in regions {
                    bucket.encode(w)?;
                }
            }
            Self::GameMeta { entries } => {
                if entries.len() > MAX_GAME_META_ENTRIES {
                    return Err(WireError::InvalidValue { field: "entries" });
                }
                for entry in entries {
                    entry.check()?;
                }
                w.u8(REALM_REGIONS_VERSION);
                w.u8(REALM_REGIONS_SERVER_KIND_GAME_META);
                w.u8(entries.len() as u8);
                for entry in entries {
                    entry.encode(w)?;
                }
            }
        }
        Ok(())
    }

    fn decode_body(r: &mut Reader<'_>) -> WireResult<Self> {
        if r.u8("version")? != REALM_REGIONS_VERSION {
            return Err(WireError::InvalidValue { field: "version" });
        }
        match r.u8("kind")? {
            REALM_REGIONS_SERVER_KIND_CATALOG => {
                let count = usize::from(r.u8("num_regions")?);
                if count > MAX_REGION_CATALOG_ENTRIES {
                    return Err(WireError::InvalidValue { field: "num_regions" });
                }
                let mut regions = Vec::with_capacity(count);
                for _ in 0..count {
                    regions.push(RegionBucket::decode(r)?);
                }
                Ok(Self::RegionsCatalog { regions })
            }
            REALM_REGIONS_SERVER_KIND_GAME_META => {
                let count = usize::from(r.u8("num_entries")?);
                if count > MAX_GAME_META_ENTRIES {
                    return Err(WireError::InvalidValue { field: "num_entries" });
                }
                let mut entries = Vec::with_capacity(count);
                for _ in 0..count {
                    entries.push(GameRegionMeta::decode(r)?);
                }
                Ok(Self::GameMeta { entries })
            }
            _ => Err(WireError::InvalidValue { field: "kind" }),
        }
    }
}

/// 0xE4, version 1: where to dial the game node over QUIC. It precedes the successful MCP_JOINGAME
/// (0x04) with the same `request_id`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JoinGameEndpoint {
    pub version: u8,
    pub player_hosted: bool,
    pub reissue: bool,
    pub request_id: u16,
    /// One to four distinct endpoints in preference order.
    pub candidates: Vec<SocketAddr>,
    /// SHA-256 of the node's leaf certificate.
    pub node_cert_sha256: [u8; 32],
    pub reach: JoinReach,
    pub ticket: Vec<u8>,
}

impl JoinGameEndpoint {
    pub fn new(request_id: u16, candidates: Vec<SocketAddr>, node_cert_sha256: [u8; 32], reach: JoinReach) -> Self {
        Self {
            version: JOIN_GAME_ENDPOINT_VERSION,
            player_hosted: false,
            reissue: false,
            request_id,
            candidates,
            node_cert_sha256,
            reach,
            ticket: Vec::new(),
        }
    }

    pub fn flags(&self) -> u8 {
        let hosted = if self.player_hosted { JOIN_GAME_ENDPOINT_FLAG_PLAYER_HOSTED } else { 0 };
        let reissue = if self.reissue { JOIN_GAME_ENDPOINT_FLAG_REISSUE } else { 0 };
        hosted | reissue
    }

    fn check_candidates(candidates: &[SocketAddr]) -> WireResult<()> {
        let distinct = candidates.iter().enumerate().all(|(i, a)| !candidates[..i].contains(a));
        if !(1..=MAX_JOIN_ENDPOINT_CANDIDATES).contains(&candidates.len()) || !distinct {
            return Err(WireError::InvalidValue { field: "candidates" });
        }
        Ok(())
    }
}

impl Body for JoinGameEndpoint {
    fn encode_body(&self, w: &mut Writer) -> WireResult<()> {
        if self.version != JOIN_GAME_ENDPOINT_VERSION {
            return Err(WireError::InvalidValue { field: "version" });
        }
        Self::check_candidates(&self.candidates)?;
        let ticket_len = count_u16(self.ticket.len(), "ticket")?;
        w.u8(self.version);
        w.u8(self.flags());
        w.u16(self.request_id);
        w.u8(self.candidates.len() as u8);
        for candidate in &self.candidates {
            SockAddr(*candidate).encode(w)?;
        }
        w.bytes(&self.node_cert_sha256);
        w.u8(self.reach.as_u8());
        w.u16(ticket_len);
        w.bytes(&self.ticket);
        Ok(())
    }

    fn decode_body(r: &mut Reader<'_>) -> WireResult<Self> {
        let version = r.u8("version")?;
        if version != JOIN_GAME_ENDPOINT_VERSION {
            return Err(WireError::InvalidValue { field: "version" });
        }
        let flags = r.u8("flags")?;
        if flags & !JOIN_GAME_ENDPOINT_FLAGS != 0 {
            return Err(WireError::InvalidValue { field: "flags" });
        }
        let request_id = r.u16("request_id")?;
        let count = usize::from(r.u8("num_candidates")?);
        if !(1..=MAX_JOIN_ENDPOINT_CANDIDATES).contains(&count) {
            return Err(WireError::InvalidValue { field: "num_candidates" });
        }
        let mut candidates = Vec::with_capacity(count);
        for _ in 0..count {
            candidates.push(SockAddr::decode(r)?.0);
        }
        Self::check_candidates(&candidates)?;
        let node_cert_sha256 = r.array("node_cert_sha256")?;
        let reach = JoinReach::from_u8(r.u8("reach")?).ok_or(WireError::InvalidValue { field: "reach" })?;
        let ticket_len = usize::from(r.u16("ticket_len")?);
        let ticket = r.bytes(ticket_len, "ticket")?.to_vec();
        Ok(Self {
            version,
            player_hosted: flags & JOIN_GAME_ENDPOINT_FLAG_PLAYER_HOSTED != 0,
            reissue: flags & JOIN_GAME_ENDPOINT_FLAG_REISSUE != 0,
            request_id,
            candidates,
            node_cert_sha256,
            reach,
            ticket,
        })
    }
}

message!(
    /// 0x18 MCP_CHARUPGRADE: 0 ok (realmd also for an expansion character), else failed.
    CharUpgrade { result: u32 }
);

// 0x08 to 0x10 have no public name and no open server sends them (BNETDocs, PvPGN d2cs,
// realmd). Each doc says what the client does with it.

message!(
    /// 0x08: a request id, then data handed to a registered callback.
    Unnamed08 { request_id: u16, data: Rest }
);
message!(
    /// 0x09: a request id, one byte the client skips, then callback data.
    Unnamed09 { request_id: u16, skipped: u8, data: Rest }
);
message!(
    /// 0x0B: a result (it ends the game list).
    Unnamed0B { result: u32 }
);
message!(
    /// 0x00: carries nothing the client uses. No server is known to send it,
    /// so any body is kept raw.
    NoOp { body: Rest }
);
message!(
    /// 0x0C: a result (the character-delete-done state).
    Unnamed0C { result: u32 }
);
message!(
    /// 0x0D: a result (the character-upgrade-done state).
    Unnamed0D { result: u32 }
);
message!(
    /// 0x0E: a game name and its password.
    Unnamed0E { game_name: String, password: String }
);
message!(
    /// 0x0F: a result (the character-create-done state).
    Unnamed0F { result: u32 }
);
message!(
    /// 0x10: game token, game hash, the D2GS address and a result. Address 0 with result 0
    /// becomes result 0x28.
    Unnamed10 { game_token: u32, game_hash: u32, address: Ipv4, result: u32 }
);

dispatch!(
    /// Every server-to-client MCP message this codec models.
    McpServer {
        0x00 => NoOp,
        0x01 => Startup,
        0x02 => CharCreate,
        0x03 => CreateGame,
        0x04 => JoinGame,
        0x05 => GameList,
        0x06 => GameInfo,
        0x07 => CharLogon,
        0x08 => Unnamed08,
        0x09 => Unnamed09,
        0x0a => CharDelete,
        0x0b => Unnamed0B,
        0x0c => Unnamed0C,
        0x0d => Unnamed0D,
        0x0e => Unnamed0E,
        0x0f => Unnamed0F,
        0x10 => Unnamed10,
        0x11 => LadderChunk,
        0x12 => Motd,
        0x14 => CreateQueue,
        0x17 => CharList,
        0x18 => CharUpgrade,
        0x19 => CharList2,
        0xe2 => CharacterActs,
        0xe3 => TerrorZones,
        0xe4 => JoinGameEndpoint,
        0xe5 => RealmRegions,
    }
);

/// One ladder entry. `stats` packs class (& 0x0f), died (0x10), hardcore (0x20),
/// expansion (0x40), title progression (bits 8-12) and level (bits 16-23). Clients
/// read it so (hardcore 0x20 and expansion 0x40 choose the title, died rows are coloured),
/// and PvPGN sends it so. realmd packs expansion as 0x20 and hardcore as 0x40
/// (`d2cs.zig`), the other way round.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LadderEntry {
    pub experience: u64,
    pub stats: u32,
    /// The fixed-width name field, NUL padded.
    pub name: Vec<u8>,
}

impl LadderEntry {
    pub fn name(&self) -> String {
        let end = self.name.iter().position(|&b| b == 0).unwrap_or(self.name.len());
        super::wire::bytes_text(&self.name[..end])
    }
    pub fn class(&self) -> u8 {
        (self.stats & 0x0f) as u8
    }
    pub fn level(&self) -> u8 {
        (self.stats >> 16) as u8
    }
    pub fn died(&self) -> bool {
        self.stats & 0x10 != 0
    }
    pub fn hardcore(&self) -> bool {
        self.stats & 0x20 != 0
    }
    pub fn expansion(&self) -> bool {
        self.stats & 0x40 != 0
    }
    /// Acts completed, the input of the title (bits 8-12).
    pub fn title_progress(&self) -> u8 {
        ((self.stats >> 8) & 0x1f) as u8
    }
}

/// One list of the assembled ladder buffer. A buffer holds one or more lists back to back
/// (see [`LadderData::decode_lists`]).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LadderData {
    pub rank_base: u32,
    pub name_size: u32,
    pub entries: Vec<LadderEntry>,
}

impl Body for LadderData {
    fn encode_body(&self, w: &mut Writer) -> WireResult<()> {
        w.u32(self.rank_base);
        w.u32(count_u32(self.entries.len(), "num_entries")?);
        w.u32(self.name_size);
        for entry in &self.entries {
            if entry.name.len() != self.name_size as usize {
                return Err(WireError::InvalidValue { field: "name" });
            }
            w.u64(entry.experience);
            w.u32(entry.stats);
            w.bytes(&entry.name);
        }
        Ok(())
    }
    fn decode_body(r: &mut Reader<'_>) -> WireResult<Self> {
        let rank_base = r.u32("rank_base")?;
        let count = r.u32("num_entries")? as usize;
        let name_size = r.u32("name_size")?;
        let entry_size = 12usize.saturating_add(name_size as usize);
        if count.saturating_mul(entry_size) > r.remaining() {
            return Err(WireError::Truncated { field: "entries", at: r.position() });
        }
        let mut entries = Vec::with_capacity(count);
        for _ in 0..count {
            let experience = r.u64("experience")?;
            let stats = r.u32("stats")?;
            let name = r.bytes(name_size as usize, "name")?.to_vec();
            entries.push(LadderEntry { experience, stats, name });
        }
        Ok(Self { rank_base, name_size, entries })
    }
}

impl LadderData {
    /// Decodes the lists of an assembled ladder buffer as a client walks them
    /// (MCP 0x11): list after list until the buffer ends, stopping without an error at the first list
    /// whose header is out of the client's bounds (more than 256 entries, a name over 16
    /// bytes, a rank base over 2000) or whose entries do not fit the rest of the buffer.
    /// realmd sends one list; PvPGN's two-piece form is in `tests/bnet_wire.rs`.
    pub fn decode_lists(buffer: &[u8]) -> WireResult<Vec<LadderData>> {
        let mut r = Reader::new(buffer);
        let mut lists = Vec::new();
        while r.remaining() >= 12 {
            let at = r.position();
            let header = &buffer[at..at + 12];
            let word = |i: usize| u32::from_le_bytes([header[i], header[i + 1], header[i + 2], header[i + 3]]);
            let (rank_base, count, name_size) = (word(0), word(4), word(8));
            let size = (name_size as usize + 12).saturating_mul(count as usize);
            if count > 0x100 || name_size > 0x10 || rank_base > 2000 || size > r.remaining() - 12 {
                break;
            }
            lists.push(Self::decode_body(&mut r)?);
        }
        Ok(lists)
    }

    /// Encodes several lists into one ladder buffer.
    pub fn encode_lists(lists: &[LadderData]) -> WireResult<Vec<u8>> {
        let mut w = Writer::new();
        for list in lists {
            list.encode_body(&mut w)?;
        }
        Ok(w.into_inner())
    }
}

/// Collects MCP 0x11 pieces into one ladder buffer.
#[derive(Debug, Default)]
pub struct LadderAssembler {
    buffer: Vec<u8>,
    ladder_type: u8,
    started: bool,
}

impl LadderAssembler {
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds one piece at its write offset (the third header word). Returns the ladder type and the lists once a piece ends at the total size, the
    /// client's completion rule; realmd's empty-ladder form (all zero) gives no lists at once.
    pub fn push(&mut self, chunk: &LadderChunk) -> WireResult<Option<(u8, Vec<LadderData>)>> {
        if chunk.total_size == 0 {
            *self = Self::default();
            return Ok(Some((chunk.ladder_type, Vec::new())));
        }
        let total = chunk.total_size as usize;
        // The client refuses a buffer shorter than one list header.
        if total < 12 {
            return Err(WireError::InvalidValue { field: "total_size" });
        }
        if !self.started || self.buffer.len() != total {
            self.buffer = vec![0; total];
            self.started = true;
        }
        self.ladder_type = chunk.ladder_type;
        let start = chunk.offset as usize;
        let size = (chunk.chunk_size as usize).min(chunk.data.0.len());
        let end = start.checked_add(size).filter(|&e| e <= total).ok_or(WireError::InvalidValue { field: "offset" })?;
        self.buffer[start..end].copy_from_slice(&chunk.data.0[..size]);
        if end == total {
            let data = LadderData::decode_lists(&self.buffer)?;
            let ladder_type = self.ladder_type;
            *self = Self::default();
            return Ok(Some((ladder_type, data)));
        }
        Ok(None)
    }
}
