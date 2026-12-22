//! MCP (realm character server) messages from the client (layout: spec/mcp/mcp_client.toml).
//!
//! Classic field layouts: BNETDocs MCP packet pages (public protocol documentation), checked against
//! what realmd apps/realmd/d2cs.zig reads (open-source server implementation).

use super::wire::{Body, Reader, WireError, WireResult, Writer, dispatch, message};

/// Character classes as MCP_CHARCREATE takes them (statstrings hold the class plus one).
pub mod class {
    pub const AMAZON: u32 = 0;
    pub const SORCERESS: u32 = 1;
    pub const NECROMANCER: u32 = 2;
    pub const PALADIN: u32 = 3;
    pub const BARBARIAN: u32 = 4;
    pub const DRUID: u32 = 5;
    pub const ASSASSIN: u32 = 6;
}

/// MCP_CHARCREATE flags (BNETDocs).
pub mod char_flags {
    pub const CLASSIC: u16 = 0x00;
    pub const HARDCORE: u16 = 0x04;
    pub const DEAD: u16 = 0x08;
    pub const EXPANSION: u16 = 0x20;
    pub const LADDER: u16 = 0x40;
}

/// MCP_CREATEGAME difficulty values (bits 12-13).
pub mod difficulty {
    pub const NORMAL: u32 = 0x0000;
    pub const NIGHTMARE: u32 = 0x1000;
    pub const HELL: u32 = 0x2000;
}

message!(
    /// 0x01 MCP_STARTUP: the realm ticket from SID_LOGONREALMEX without its address and port.
    /// BNETDocs ends it with the Battle.net unique name; the C# launcher leaves it out and
    /// realmd reads only the first four dwords, so it is optional.
    Startup {
        mcp_cookie: u32,
        mcp_status: u32,
        chunk1: [u32; 2],
        chunk2: [u32; 12],
        unique_name: Option<String>,
    }
);
message!(
    /// 0x02 MCP_CHARCREATE.
    CharCreate { character_class: u32, flags: u16, name: String }
);
message!(
    /// 0x03 MCP_CREATEGAME. `unknown` is 1 in every client capture BNETDocs lists;
    /// `level_difference` 0xff means unrestricted.
    CreateGame {
        request_id: u16,
        difficulty: u32,
        unknown: u8,
        level_difference: u8,
        max_players: u8,
        game_name: String,
        password: String,
        description: String,
    }
);
message!(
    /// 0x04 MCP_JOINGAME.
    JoinGame { request_id: u16, game_name: String, password: String }
);
message!(
    /// 0x05 MCP_GAMELIST. `filter` is 0 in the classic client; `search` filters names.
    GameList { request_id: u16, filter: u32, search: String }
);
message!(
    /// 0x06 MCP_GAMEINFO.
    GameInfo { request_id: u16, game_name: String }
);
message!(
    /// 0x07 MCP_CHARLOGON.
    CharLogon { name: String }
);
message!(
    /// 0x0A MCP_CHARDELETE. BNETDocs calls the u16 unknown; realmd echoes it as a request id.
    CharDelete { request_id: u16, name: String }
);
message!(
    /// 0x11 MCP_REQUESTLADDERDATA.
    RequestLadderData { ladder_type: u8, starting_position: u16 }
);

/// The MCP_REQUESTLADDERDATA ladder type (BNETDocs): the overall ladder of a realm kind, or with `class` (the MCP
/// class, Amazon 0, Sorceress 1, Necromancer 2, Paladin 3, Barbarian 4, Druid 5, Assassin 6) that class's ladder.
pub const fn ladder_type(expansion: bool, hardcore: bool, class: Option<u8>) -> u8 {
    let overall = match (expansion, hardcore) {
        (false, true) => 0x00,
        (false, false) => 0x09,
        (true, true) => 0x13,
        (true, false) => 0x1b,
    };
    match class {
        Some(class) => overall + class + 1,
        None => overall,
    }
}
message!(
    /// 0x12 MCP_MOTD.
    Motd {}
);
message!(
    /// 0x13 MCP_CANCELGAMECREATE (no reply).
    CancelGameCreate {}
);
message!(
    /// 0x16 MCP_CHARRANK in realmd's order (name, then two dwords). BNETDocs lists the two
    /// dwords (hardcore, expansion) before the name; unresolved. No reply is known;
    /// realmd sends none.
    CharRank { name: String, unknown1: u32, unknown2: u32 }
);
message!(
    /// 0x17 MCP_CHARLIST (pre-1.10 list without expiration; realmd does not answer it).
    CharList { requested: u32 }
);
message!(
    /// 0x18 MCP_CHARUPGRADE: converts a classic character to expansion.
    CharUpgrade { name: String }
);
message!(
    /// 0x19 MCP_CHARLIST2 (up to 8 characters in the classic client).
    CharList2 { requested: u32 }
);

pub const CHARACTER_ACTS_VERSION: u8 = 1;

pub const REALM_REGIONS_ID: u8 = 0xe5;
pub const REALM_REGIONS_VERSION: u8 = 1;
pub const MAX_REGION_ID_LEN: usize = 16;
pub const MAX_REGION_CATALOG_ENTRIES: usize = 32;
pub const REALM_REGIONS_CLIENT_KIND_CREATE_PREF: u8 = 0;
pub const REALM_REGIONS_CLIENT_KIND_REQUEST_CATALOG: u8 = 1;
pub const REALM_REGIONS_CLIENT_KIND_ALT_REACH_ADDR: u8 = 2;
pub const CREATE_PREF_FLAG_ALLOW_COMMUNITY: u8 = 0x01;

/// Returns true when `id` is 1..=16 ASCII lowercase letters, digits, or hyphens.
pub fn is_valid_region_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    (1..=MAX_REGION_ID_LEN).contains(&bytes.len())
        && bytes.iter().all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

pub(crate) fn check_region_id(id: &str, field: &'static str) -> WireResult<()> {
    if !is_valid_region_id(id) {
        return Err(WireError::InvalidValue { field });
    }
    Ok(())
}

pub(crate) fn check_utf8_no_ctrl(value: &str, min: usize, max: usize, field: &'static str) -> WireResult<()> {
    if !(min..=max).contains(&value.len()) || value.chars().any(char::is_control) {
        return Err(WireError::InvalidValue { field });
    }
    Ok(())
}

pub(crate) fn read_region_id(
    r: &mut Reader<'_>,
    allow_empty: bool,
    len_field: &'static str,
    field: &'static str,
) -> WireResult<String> {
    let len = usize::from(r.u8(len_field)?);
    let min = usize::from(!allow_empty);
    if !(min..=MAX_REGION_ID_LEN).contains(&len) {
        return Err(WireError::InvalidValue { field: len_field });
    }
    let bytes = r.bytes(len, field)?;
    let text = std::str::from_utf8(bytes).map_err(|_| WireError::InvalidValue { field })?;
    if !text.is_empty() {
        check_region_id(text, field)?;
    }
    Ok(text.to_owned())
}

pub(crate) fn read_utf8_u8(
    r: &mut Reader<'_>,
    min: usize,
    max: usize,
    no_ctrl: bool,
    len_field: &'static str,
    field: &'static str,
) -> WireResult<String> {
    let len = usize::from(r.u8(len_field)?);
    if !(min..=max).contains(&len) {
        return Err(WireError::InvalidValue { field: len_field });
    }
    let bytes = r.bytes(len, field)?;
    let text = std::str::from_utf8(bytes).map_err(|_| WireError::InvalidValue { field })?;
    if no_ctrl {
        if text.chars().any(char::is_control) {
            return Err(WireError::InvalidValue { field });
        }
    } else if bytes.contains(&0) {
        return Err(WireError::InvalidValue { field });
    }
    Ok(text.to_owned())
}

fn check_alt_reach_addr(addr: crate::wire::SockAddr) -> WireResult<()> {
    let socket = addr.addr();
    let invalid = match socket {
        std::net::SocketAddr::V4(v4) => {
            let ip = v4.ip();
            ip.is_unspecified() || ip.is_multicast() || ip.is_broadcast() || ip.is_link_local()
        }
        std::net::SocketAddr::V6(v6) => {
            let ip = v6.ip();
            v6.flowinfo() != 0
                || v6.scope_id() != 0
                || ip.to_ipv4_mapped().is_some()
                || ip.is_unspecified()
                || ip.is_multicast()
                || ip.is_unicast_link_local()
        }
    };
    if socket.port() == 0 || invalid {
        return Err(WireError::InvalidValue { field: "observed_addr" });
    }
    Ok(())
}

/// 0xE5, version 1: game creation region preference (kind 0), catalog request (kind 1), or attested alternate-family reach address (kind 2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RealmRegions {
    CreateGamePreference {
        request_id: u16,
        preferred_region: Option<String>,
        allow_community: bool,
        client_rtts: Vec<(String, u16)>,
    },
    RequestCatalog,
    AltReachAddr {
        observed_addr: crate::wire::SockAddr,
        issued_unix_secs: u64,
        hmac: [u8; 16],
    },
}

impl Body for RealmRegions {
    fn encode_body(&self, w: &mut Writer) -> WireResult<()> {
        match self {
            Self::CreateGamePreference { request_id, preferred_region, allow_community, client_rtts } => {
                if let Some(region) = preferred_region {
                    check_region_id(region, "preferred_region")?;
                }
                if client_rtts.len() > MAX_REGION_CATALOG_ENTRIES {
                    return Err(WireError::InvalidValue { field: "client_rtts" });
                }
                for (i, (region_id, _)) in client_rtts.iter().enumerate() {
                    check_region_id(region_id, "region_id")?;
                    if client_rtts[..i].iter().any(|(prev, _)| prev == region_id) {
                        return Err(WireError::InvalidValue { field: "client_rtts" });
                    }
                }
                w.u8(REALM_REGIONS_VERSION);
                w.u8(REALM_REGIONS_CLIENT_KIND_CREATE_PREF);
                w.u16(*request_id);
                w.u8(if *allow_community { CREATE_PREF_FLAG_ALLOW_COMMUNITY } else { 0 });
                match preferred_region {
                    Some(region) => {
                        w.u8(region.len() as u8);
                        w.bytes(region.as_bytes());
                    }
                    None => w.u8(0),
                }
                w.u8(client_rtts.len() as u8);
                for (region_id, rtt_ms) in client_rtts {
                    w.u8(region_id.len() as u8);
                    w.bytes(region_id.as_bytes());
                    w.u16(*rtt_ms);
                }
            }
            Self::RequestCatalog => {
                w.u8(REALM_REGIONS_VERSION);
                w.u8(REALM_REGIONS_CLIENT_KIND_REQUEST_CATALOG);
            }
            Self::AltReachAddr { observed_addr, issued_unix_secs, hmac } => {
                check_alt_reach_addr(*observed_addr)?;
                w.u8(REALM_REGIONS_VERSION);
                w.u8(REALM_REGIONS_CLIENT_KIND_ALT_REACH_ADDR);
                observed_addr.encode(w)?;
                w.u64(*issued_unix_secs);
                w.bytes(hmac);
            }
        }
        Ok(())
    }

    fn decode_body(r: &mut Reader<'_>) -> WireResult<Self> {
        if r.u8("version")? != REALM_REGIONS_VERSION {
            return Err(WireError::InvalidValue { field: "version" });
        }
        match r.u8("kind")? {
            REALM_REGIONS_CLIENT_KIND_CREATE_PREF => {
                let request_id = r.u16("request_id")?;
                let flags = r.u8("flags")?;
                if flags & !CREATE_PREF_FLAG_ALLOW_COMMUNITY != 0 {
                    return Err(WireError::InvalidValue { field: "flags" });
                }
                let preferred = read_region_id(r, true, "preferred_region_len", "preferred_region")?;
                let preferred_region = (!preferred.is_empty()).then_some(preferred);
                let num_rtts = usize::from(r.u8("num_rtts")?);
                if num_rtts > MAX_REGION_CATALOG_ENTRIES {
                    return Err(WireError::InvalidValue { field: "num_rtts" });
                }
                let mut client_rtts = Vec::with_capacity(num_rtts);
                for _ in 0..num_rtts {
                    let region_id = read_region_id(r, false, "region_id_len", "region_id")?;
                    if client_rtts.iter().any(|(prev, _)| prev == &region_id) {
                        return Err(WireError::InvalidValue { field: "client_rtts" });
                    }
                    let rtt_ms = r.u16("rtt_ms")?;
                    client_rtts.push((region_id, rtt_ms));
                }
                Ok(Self::CreateGamePreference {
                    request_id,
                    preferred_region,
                    allow_community: flags & CREATE_PREF_FLAG_ALLOW_COMMUNITY != 0,
                    client_rtts,
                })
            }
            REALM_REGIONS_CLIENT_KIND_REQUEST_CATALOG => Ok(Self::RequestCatalog),
            REALM_REGIONS_CLIENT_KIND_ALT_REACH_ADDR => {
                let observed_addr = crate::wire::SockAddr::decode(r)?;
                check_alt_reach_addr(observed_addr)?;
                let issued_unix_secs = r.u64("issued_unix_secs")?;
                let hmac = r.array("hmac")?;
                Ok(Self::AltReachAddr { observed_addr, issued_unix_secs, hmac })
            }
            _ => Err(WireError::InvalidValue { field: "kind" }),
        }
    }
}

/// Explicit private 3.4 realm requests. Only use with a known compatible gateway.
/// The choice is part of the create itself, so a failed poll never calls for an ordinary create.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TerrorZones {
    Eligibility { nonce: u32 },
    Create { nonce: u32, enabled: bool, game: CreateGame },
}

pub const TERROR_ZONES_ID: u8 = 0xe3;
pub const TERROR_ZONES_VERSION: u8 = 1;

#[derive(Clone, Copy)]
pub(super) enum TerrorOp {
    Eligibility = 1,
    Create = 2,
}

impl TerrorOp {
    pub(super) fn write(self, w: &mut Writer, nonce: u32) {
        w.u8(TERROR_ZONES_VERSION);
        w.u8(self as u8);
        w.u32(nonce);
    }

    pub(super) fn read(r: &mut Reader<'_>) -> WireResult<(Self, u32)> {
        if r.u8("version")? != TERROR_ZONES_VERSION {
            return Err(WireError::InvalidValue { field: "version" });
        }
        let op = match r.u8("op")? {
            1 => Self::Eligibility,
            2 => Self::Create,
            _ => return Err(WireError::InvalidValue { field: "op" }),
        };
        Ok((op, r.u32("nonce")?))
    }
}

impl Body for TerrorZones {
    fn encode_body(&self, w: &mut Writer) -> WireResult<()> {
        match self {
            Self::Eligibility { nonce } => TerrorOp::Eligibility.write(w, *nonce),
            Self::Create { nonce, enabled, game } => {
                TerrorOp::Create.write(w, *nonce);
                w.u8(u8::from(*enabled));
                game.encode_body(w)?;
            }
        }
        Ok(())
    }

    fn decode_body(r: &mut Reader<'_>) -> WireResult<Self> {
        Ok(match TerrorOp::read(r)? {
            (TerrorOp::Eligibility, nonce) => Self::Eligibility { nonce },
            (TerrorOp::Create, nonce) => {
                let enabled = match r.u8("enabled")? {
                    0 => false,
                    1 => true,
                    _ => return Err(WireError::InvalidValue { field: "enabled" }),
                };
                Self::Create { nonce, enabled, game: CreateGame::decode_body(r)? }
            }
        })
    }
}

/// 0xE2. Explicit gateway request for saved acts after MCP_CHARLIST2.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CharacterActs {
    pub version: u8,
    pub nonce: u32,
}

impl CharacterActs {
    fn check_version(version: u8) -> WireResult<()> {
        if version != CHARACTER_ACTS_VERSION {
            return Err(WireError::InvalidValue { field: "version" });
        }
        Ok(())
    }
}

impl Body for CharacterActs {
    fn encode_body(&self, w: &mut Writer) -> WireResult<()> {
        Self::check_version(self.version)?;
        w.u8(self.version);
        w.u32(self.nonce);
        Ok(())
    }

    fn decode_body(r: &mut Reader<'_>) -> WireResult<Self> {
        let version = r.u8("version")?;
        Self::check_version(version)?;
        Ok(Self { version, nonce: r.u32("nonce")? })
    }
}

// 0x08 to 0x10 have no public name: BNETDocs lists none, and neither PvPGN d2cs nor realmd
// handles them. When a client sends them is UNRESOLVED.

message!(
    /// 0x08: a request id and one text (the request id becomes the awaited sequence).
    Unnamed08 { request_id: u16, text: String }
);
message!(
    /// 0x09: a request id and one text, as 0x08.
    Unnamed09 { request_id: u16, text: String }
);
message!(
    /// 0x0B: two texts.
    Unnamed0B { text1: String, text2: String }
);
message!(
    /// 0x0C: one text.
    Unnamed0C { text: String }
);
message!(
    /// 0x0D: an empty body.
    Unnamed0D {}
);
message!(
    /// 0x0F: an empty body.
    Unnamed0F {}
);
message!(
    /// 0x10: an empty body.
    Unnamed10 {}
);

dispatch!(
    /// Every client-to-server MCP message this codec models.
    McpClient {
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
        0x0f => Unnamed0F,
        0x10 => Unnamed10,
        0x11 => RequestLadderData,
        0x12 => Motd,
        0x13 => CancelGameCreate,
        0x16 => CharRank,
        0x17 => CharList,
        0x18 => CharUpgrade,
        0x19 => CharList2,
        0xe2 => CharacterActs,
        0xe3 => TerrorZones,
        0xe5 => RealmRegions,
    }
);

#[cfg(test)]
mod ladder_tests {
    use super::ladder_type;

    #[test]
    fn ladder_types_follow_the_realm_kind_and_class() {
        assert_eq!(ladder_type(false, true, None), 0x00);
        assert_eq!(ladder_type(false, false, None), 0x09);
        assert_eq!(ladder_type(true, true, None), 0x13);
        assert_eq!(ladder_type(true, false, None), 0x1b);
        assert_eq!(ladder_type(false, true, Some(4)), 0x05, "classic hardcore Barbarian");
        assert_eq!(ladder_type(false, false, Some(0)), 0x0a, "classic Amazon");
        assert_eq!(ladder_type(true, true, Some(6)), 0x1a, "expansion hardcore Assassin");
        assert_eq!(ladder_type(true, false, Some(5)), 0x21, "expansion Druid");
    }

    #[test]
    fn alt_reach_addr_unit_round_trip() {
        use super::{McpClient, RealmRegions};
        use crate::wire::SockAddr;

        for addr_str in ["198.51.100.7:41234", "[2001:4860::7]:51234"] {
            let msg: McpClient = RealmRegions::AltReachAddr {
                observed_addr: SockAddr(addr_str.parse().unwrap()),
                issued_unix_secs: 1_700_000_111,
                hmac: [0x3C; 16],
            }
            .into();
            let body = msg.encode_body().unwrap();
            assert_eq!(body.len(), 45);
            assert_eq!(McpClient::decode(0xe5, &body).unwrap(), msg);
        }
    }
}
