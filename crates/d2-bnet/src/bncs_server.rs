//! BNCS messages from the server to the client (layout: spec/bncs/bncs_server.toml).
//!
//! Field layouts: BNETDocs packet pages (public protocol documentation) and what realmd
//! apps/realmd/bncs.zig writes (open-source server implementation). Where realmd sends a
//! shorter form, the trailing fields are `Option`s.

use std::fmt;

use super::device_auth::DeviceReply as DeviceAuth;
use super::mcp_client::{check_utf8_no_ctrl, read_utf8_u8};
use super::wire::{
    Body, CBytes, Field, Ipv4, PortBe, Reader, Rest, WireError, WireResult, Writer, count_u8,
    count_u16, count_u32, dispatch, get_count, message, put_all,
};

message!(
    /// 0x00 SID_NULL.
    KeepAlive {}
);
message!(
    /// 0x05 SID_CLIENTID (historic; the server sets every field zero).
    ClientId { registration_version: u32, registration_authority: u32, account_number: u32, registration_token: u32 }
);
message!(
    /// 0x09 SID_GETADVLISTEX. realmd answers with a zero count alone; BNETDocs adds a status
    /// dword for an empty list and a game list otherwise, kept raw in `rest`.
    GetAdvListEx { num_games: u32, rest: super::wire::Rest }
);
message!(
    /// 0x0A SID_ENTERCHAT: the unique name the client now has, its statstring and account.
    EnterChat { unique_name: String, statstring: CBytes, account: String }
);

/// 0x0B SID_GETCHANNELLIST: channel names, ended by an empty name.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ChannelList {
    pub channels: Vec<String>,
}

impl Body for ChannelList {
    fn encode_body(&self, w: &mut Writer) -> WireResult<()> {
        if self.channels.iter().any(String::is_empty) {
            return Err(WireError::InvalidValue { field: "channels" });
        }
        put_all(w, &self.channels, "channels")?;
        w.u8(0);
        Ok(())
    }
    fn decode_body(r: &mut Reader<'_>) -> WireResult<Self> {
        let mut channels = Vec::new();
        loop {
            let name = String::get(r, "channels")?;
            if name.is_empty() {
                return Ok(Self { channels });
            }
            channels.push(name);
        }
    }
}

/// Logon status codes (BNETDocs): SID_LOGONRESPONSE2 (0x3A) and SID_AUTH_ACCOUNTLOGON (0x53) /
/// SID_AUTH_ACCOUNTLOGONPROOF (0x54). The session reports a nonzero code as `RealmError::Refused`.
pub mod logon {
    pub const OK: u32 = 0x00;
    /// 0x3A and 0x53: the account does not exist.
    pub const NO_ACCOUNT: u32 = 0x01;
    /// 0x3A and 0x54: wrong password.
    pub const WRONG_PASSWORD: u32 = 0x02;
    /// 0x53: the account must be upgraded.
    pub const UPGRADE: u32 = 0x05;
    /// 0x3A and 0x54: the account is closed (0x3A carries the reason text).
    pub const CLOSED: u32 = 0x06;
}

/// SID_LOGONREALMEX (0x3E) `mcp_status` values of a refused realm logon (BNETDocs).
pub mod realm_logon {
    pub const UNAVAILABLE: u32 = 0x8000_0001;
    pub const FAILED: u32 = 0x8000_0002;
}

/// Account creation status codes (BNETDocs): SID_CREATEACCOUNT2 (0x3D) and, where they differ, SID_AUTH_ACCOUNTCREATE
/// (0x52, `NLS_*`).
pub mod account_create {
    pub const OK: u32 = 0x00;
    /// 0x3D: the name is too short (realmd also answers 1 for a name that exists).
    pub const NAME_TOO_SHORT: u32 = 0x01;
    pub const INVALID_CHARACTERS: u32 = 0x02;
    pub const BANNED_WORD: u32 = 0x03;
    /// 0x3D and 0x52.
    pub const EXISTS: u32 = 0x04;
    pub const STILL_BEING_CREATED: u32 = 0x05;
    pub const TOO_FEW_ALPHANUMERICS: u32 = 0x06;
    pub const ADJACENT_PUNCTUATION: u32 = 0x07;
    pub const TOO_MUCH_PUNCTUATION: u32 = 0x08;
    /// 0x52: the name is too short or blank.
    pub const NLS_NAME_TOO_SHORT: u32 = 0x07;
    /// 0x52: the name contains invalid characters.
    pub const NLS_INVALID_CHARACTERS: u32 = 0x08;
    /// 0x52: the name contains a banned word.
    pub const NLS_BANNED_WORD: u32 = 0x09;
    /// 0x52: the name has too few alphanumeric characters.
    pub const NLS_TOO_FEW_ALPHANUMERICS: u32 = 0x0a;
    /// 0x52: adjacent punctuation.
    pub const NLS_ADJACENT_PUNCTUATION: u32 = 0x0b;
    /// 0x52: too much punctuation.
    pub const NLS_TOO_MUCH_PUNCTUATION: u32 = 0x0c;
}

/// SID_CHATEVENT event ids (BNETDocs; realmd sends 1, 2, 3, 4, 5, 7, 0x0a, 0x12, 0x13, 0x17).
pub mod chat_event {
    pub const SHOW_USER: u32 = 0x01;
    pub const JOIN: u32 = 0x02;
    pub const LEAVE: u32 = 0x03;
    pub const WHISPER: u32 = 0x04;
    pub const TALK: u32 = 0x05;
    pub const BROADCAST: u32 = 0x06;
    pub const CHANNEL: u32 = 0x07;
    pub const USER_FLAGS: u32 = 0x09;
    pub const WHISPER_SENT: u32 = 0x0a;
    pub const CHANNEL_FULL: u32 = 0x0d;
    pub const CHANNEL_DOES_NOT_EXIST: u32 = 0x0e;
    pub const CHANNEL_RESTRICTED: u32 = 0x0f;
    pub const INFO: u32 = 0x12;
    pub const ERROR: u32 = 0x13;
    pub const EMOTE: u32 = 0x17;
}

message!(
    /// 0x0F SID_CHATEVENT. For D2 the text of SHOW_USER and JOIN events is the statstring.
    ChatEvent {
        event_id: u32,
        flags: u32,
        ping: u32,
        ip_address: u32,
        account_number: u32,
        registration_authority: u32,
        username: String,
        text: CBytes,
    }
);

impl ChatEvent {
    /// The text as Latin-1 characters.
    pub fn text(&self) -> String {
        super::wire::bytes_text(&self.text.0)
    }
}

message!(
    /// 0x13 SID_FLOODDETECTED.
    FloodDetected {}
);
message!(
    /// 0x15 SID_CHECKAD.
    CheckAd { ad_id: u32, file_extension: u32, filetime: u64, filename: String, url: String }
);
message!(
    /// 0x19 SID_MESSAGEBOX.
    MessageBox { style: u32, text: String, caption: String }
);
message!(
    /// 0x1C SID_STARTADVEX3.
    StartAdvEx3 { status: u32 }
);
message!(
    /// 0x25 SID_PING: a cookie the client echoes.
    Ping { cookie: u32 }
);

/// 0x26 SID_READUSERDATA: one value per requested account and key; the server may answer
/// zero accounts and zero keys.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ReadUserData {
    pub num_accounts: u32,
    pub num_keys: u32,
    pub request_id: u32,
    pub values: Vec<String>,
}

impl Body for ReadUserData {
    fn encode_body(&self, w: &mut Writer) -> WireResult<()> {
        if self.values.len() as u64 != u64::from(self.num_accounts) * u64::from(self.num_keys) {
            return Err(WireError::InvalidValue { field: "values" });
        }
        w.u32(self.num_accounts);
        w.u32(self.num_keys);
        w.u32(self.request_id);
        put_all(w, &self.values, "values")
    }
    fn decode_body(r: &mut Reader<'_>) -> WireResult<Self> {
        let num_accounts = r.u32("num_accounts")?;
        let num_keys = r.u32("num_keys")?;
        let request_id = r.u32("request_id")?;
        let total = (num_accounts as usize)
            .checked_mul(num_keys as usize)
            .ok_or(WireError::InvalidValue { field: "values" })?;
        Ok(Self { num_accounts, num_keys, request_id, values: get_count(r, total, "values")? })
    }
}

message!(
    /// 0x31 SID_CHANGEPASSWORD. BNETDocs lists 1 as success; realmd answers 0 for success
    /// (apps/realmd/bncs.zig), and clients take 0 as success.
    ChangePassword { status: u32 }
);
message!(
    /// 0x33 SID_GETFILETIME: zero when the server does not have the file.
    GetFileTime { request_id: u32, unknown: u32, filetime: u64, filename: String }
);
message!(
    /// 0x3A SID_LOGONRESPONSE2: 0 ok, 1 no such account, 2 wrong password, 6 closed (info).
    LogonResponse2 { status: u32, info: Option<String> }
);
message!(
    /// 0x3D SID_CREATEACCOUNT2: 0 created, 1-8 name problems (4 = exists).
    CreateAccount2 { status: u32, suggestion: Option<String> }
);
message!(
    /// The MCP ticket of a successful SID_LOGONREALMEX: chunk 1 (realmd: the session id), the
    /// MCP address, chunk 2 and the Battle.net unique name.
    RealmTicket {
        chunk1: [u32; 2],
        ip_address: Ipv4,
        port: PortBe,
        port_padding: u16,
        chunk2: [u32; 12],
        unique_name: String,
    }
);
message!(
    /// 0x3E SID_LOGONREALMEX. Eight bytes on failure, where the status is 0x80000001
    /// (realm unavailable) or 0x80000002 (realm logon failed).
    LogonRealmEx { mcp_cookie: u32, mcp_status: u32, ticket: Option<RealmTicket> }
);

impl LogonRealmEx {
    /// The MCP_STARTUP body: cookie, status, chunk 1 and chunk 2 (the address and the port
    /// stay out).
    pub fn startup(&self, unique_name: bool) -> Option<super::mcp_client::Startup> {
        let ticket = self.ticket.as_ref()?;
        Some(super::mcp_client::Startup {
            mcp_cookie: self.mcp_cookie,
            mcp_status: self.mcp_status,
            chunk1: ticket.chunk1,
            chunk2: ticket.chunk2,
            unique_name: unique_name.then(|| ticket.unique_name.clone()),
        })
    }
}

message!(
    /// One realm of SID_QUERYREALMS2.
    Realm { unknown: u32, title: String, description: String }
);

/// 0x40 SID_QUERYREALMS2.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct QueryRealms2 {
    pub unknown: u32,
    pub realms: Vec<Realm>,
}

impl Body for QueryRealms2 {
    fn encode_body(&self, w: &mut Writer) -> WireResult<()> {
        w.u32(self.unknown);
        w.u32(count_u32(self.realms.len(), "num_realms")?);
        put_all(w, &self.realms, "realms")
    }
    fn decode_body(r: &mut Reader<'_>) -> WireResult<Self> {
        let unknown = r.u32("unknown")?;
        let count = r.u32("num_realms")? as usize;
        Ok(Self { unknown, realms: get_count(r, count, "realms")? })
    }
}

message!(
    /// 0x41 SID_QUERYADURL.
    QueryAdUrl { ad_id: u32, url: String }
);
message!(
    /// One SID_NEWS_INFO entry; timestamp zero marks the message of the day.
    NewsEntry { timestamp: u32, text: String }
);

/// 0x46 SID_NEWS_INFO.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NewsInfo {
    pub last_logon: u32,
    pub oldest: u32,
    pub newest: u32,
    pub entries: Vec<NewsEntry>,
}

impl Body for NewsInfo {
    fn encode_body(&self, w: &mut Writer) -> WireResult<()> {
        w.u8(count_u8(self.entries.len(), "num_entries")?);
        w.u32(self.last_logon);
        w.u32(self.oldest);
        w.u32(self.newest);
        put_all(w, &self.entries, "entries")
    }
    fn decode_body(r: &mut Reader<'_>) -> WireResult<Self> {
        let count = r.u8("num_entries")? as usize;
        Ok(Self {
            last_logon: r.u32("last_logon")?,
            oldest: r.u32("oldest")?,
            newest: r.u32("newest")?,
            entries: get_count(r, count, "entries")?,
        })
    }
}

message!(
    /// 0x50 SID_AUTH_INFO: the logon type, the server token and the version challenge.
    /// `signature` is the Warcraft III server signature (empty for D2).
    AuthInfo {
        logon_type: u32,
        server_token: u32,
        udp_value: u32,
        mpq_filetime: u64,
        mpq_filename: String,
        value_string: CBytes,
        signature: Rest,
    }
);
message!(
    /// 0x51 SID_AUTH_CHECK: 0 passed; 0x100-0x102 version, 0x200-0x203 key problems.
    AuthCheck { result: u32, info: String }
);
message!(
    /// 0x52 SID_AUTH_ACCOUNTCREATE (NLS): 0 created, 4 exists, 7 empty, 8 invalid characters,
    /// 9 banned word, 0x0A too short, 0x0B/0x0C punctuation (BNETDocs; the codes PvPGN answers).
    AuthAccountCreate { status: u32 }
);
message!(
    /// 0x53 SID_AUTH_ACCOUNTLOGON (NLS): status, then the salt and the server key B
    /// ([`AuthAccountLogon::salt_and_key`]). realmd refuses the NLS logon with status 1 alone.
    AuthAccountLogon { status: u32, rest: Rest }
);

impl AuthAccountLogon {
    /// The salt and the server key B, when the reply carries them.
    pub fn salt_and_key(&self) -> Option<([u8; 32], [u8; 32])> {
        let r = &self.rest.0;
        (r.len() >= 64).then(|| (r[..32].try_into().unwrap_or([0; 32]), r[32..64].try_into().unwrap_or([0; 32])))
    }
}

message!(
    /// 0x54 SID_AUTH_ACCOUNTLOGONPROOF (NLS): 0 accepted, 2 wrong password, 0x0E an e-mail
    /// address is required (then SID_SETEMAIL); the server proof M2. BNETDocs adds an
    /// information string that PvPGN does not send, so it stays raw.
    AuthAccountLogonProof { status: u32, server_proof: [u8; 20], info: Rest }
);
message!(
    /// 0x59 SID_SETEMAIL: the server asks for an e-mail address.
    SetEmail {}
);
message!(
    /// One SID_FRIENDSLIST entry.
    Friend { account: String, status: u8, location: u8, product: u32, location_name: String }
);

/// SID_FRIENDSLIST status bits and locations (BNETDocs SID_FRIENDSLIST; wire format). realmd
/// differs: it sets [`friend::REALMD_DND`] 0x01 and [`friend::REALMD_AWAY`] 0x02, never the
/// mutual bit, and only the locations offline and online. Diablo II clients
/// do not use this message; they get the friends list as `/f list` chat text.
pub mod friend {
    pub const MUTUAL: u8 = 0x01;
    pub const DND: u8 = 0x02;
    pub const AWAY: u8 = 0x04;
    pub const REALMD_DND: u8 = 0x01;
    pub const REALMD_AWAY: u8 = 0x02;
    pub const OFFLINE: u8 = 0x00;
    /// Online, not in a channel.
    pub const ONLINE: u8 = 0x01;
    pub const IN_CHAT: u8 = 0x02;
    pub const PUBLIC_GAME: u8 = 0x03;
    /// BNETDocs: in a private game, the friend not mutual (PvPGN never sends it).
    pub const PRIVATE_GAME_NOT_MUTUAL: u8 = 0x04;
    /// In a private game (PvPGN sends this for every private game).
    pub const PRIVATE_GAME: u8 = 0x05;
}

/// 0x65 SID_FRIENDSLIST.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FriendsList {
    pub friends: Vec<Friend>,
}

impl Body for FriendsList {
    fn encode_body(&self, w: &mut Writer) -> WireResult<()> {
        w.u8(count_u8(self.friends.len(), "num_friends")?);
        put_all(w, &self.friends, "friends")
    }
    fn decode_body(r: &mut Reader<'_>) -> WireResult<Self> {
        let count = r.u8("num_friends")? as usize;
        Ok(Self { friends: get_count(r, count, "friends")? })
    }
}

// The friends list updates (BNETDocs SID_FRIENDSUPDATE, SID_FRIENDSADD, SID_FRIENDSREMOVE,
// SID_FRIENDSPOSITION; wire formats). Diablo II clients do not use them (see
// `friend`). The status bits and location codes are those of SID_FRIENDSLIST ([`friend`]). realmd
// sends none of the four.
message!(
    /// 0x66 SID_FRIENDSUPDATE: one entry's new state, also the answer to the client's 0x66 request
    /// (sample: `FF 66 1A 00 00 01 03 "3RAW" "Arranged Teams"`).
    FriendsUpdate { entry: u8, status: u8, location: u8, product: u32, location_name: String }
);
message!(
    /// 0x67 SID_FRIENDSADD: the added account and its state (after `/f add`: the name, the
    /// status, location and product, then the location name).
    FriendsAdd { account: String, status: u8, location: u8, product: u32, location_name: String }
);
message!(
    /// 0x68 SID_FRIENDSREMOVE: the removed entry's index.
    FriendsRemove { entry: u8 }
);
message!(
    /// 0x69 SID_FRIENDSPOSITION: an entry moved from `old_position` to `new_position`.
    FriendsPosition { old_position: u8, new_position: u8 }
);

// The ids below cover the rest of what a classic client accepts and what PvPGN sends for
// the historic logon (BNETDocs packet pages; wire formats).

/// 0x04 SID_SERVERLIST: a dword, then server names to the end of the body (BNETDocs; the
/// client keeps the strings after the dword as its server list; PvPGN never sends it).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ServerList {
    pub server_version: u32,
    pub servers: Vec<String>,
}

impl Body for ServerList {
    fn encode_body(&self, w: &mut Writer) -> WireResult<()> {
        w.u32(self.server_version);
        put_all(w, &self.servers, "servers")
    }
    fn decode_body(r: &mut Reader<'_>) -> WireResult<Self> {
        let server_version = r.u32("server_version")?;
        let mut servers = Vec::new();
        while r.remaining() > 0 {
            servers.push(String::get(r, "servers")?);
        }
        Ok(Self { server_version, servers })
    }
}

message!(
    /// 0x06 SID_STARTVERSIONING: the version check archive's FILETIME and name, then the
    /// formula. The formula is optional: the client takes it only when bytes follow the name; PvPGN
    /// always sends it.
    StartVersioning { mpq_file_time: u64, mpq_filename: String, formula: Option<CBytes> }
);
message!(
    /// 0x07 SID_REPORTVERSION: 0 bad version, 1 update (then the patch path), 2 accepted,
    /// 3 reinstall (BNETDocs). PvPGN appends a second, empty string, kept in `rest`.
    ReportVersion { result: u32, patch_path: Option<String>, rest: Rest }
);
message!(
    /// 0x1D SID_LOGONCHALLENGEEX: UDP token and server token (the answer to 0x1E).
    LogonChallengeEx { udp_token: u32, server_token: u32 }
);
message!(
    /// 0x20 SID_ANNOUNCEMENT: one text (BNETDocs). The client ignores it.
    Announcement { text: String }
);
message!(
    /// 0x28 SID_LOGONCHALLENGE: the server token (the answer to 0x05).
    LogonChallenge { server_token: u32 }
);
message!(
    /// 0x29 SID_LOGONRESPONSE: 1 accepted, 0 refused (BNETDocs).
    LogonResponse { result: u32 }
);
message!(
    /// 0x2A SID_CREATEACCOUNT: 1 created, 0 refused (BNETDocs).
    CreateAccount { result: u32 }
);
message!(
    /// 0x42 SID_CDKEY3: 0 accepted, 3 invalid, 4 in use (then the user), 5 banned, 6 wrong
    /// product; PvPGN sends 0 and an empty string.
    CdKey3 { result: u32, info: String }
);
message!(
    /// 0x4A SID_OPTIONALWORK: an archive name; the client asks its file time (0x33,
    /// request 0x80000005) when the name is not empty.
    OptionalWork { mpq_filename: String }
);
message!(
    /// 0x4C SID_REQUIREDWORK: an archive name (request 0x80000006). PvPGN sends it only from
    /// its Lua scripting ("IX86ExtraWork.mpq").
    RequiredWork { mpq_filename: String }
);
message!(
    /// 0x55 SID_AUTH_ACCOUNTCHANGE: 0 accepted (then salt and server key B), 1 no account
    /// (the client answers status 0 with 0x56).
    AuthAccountChange { status: u32, salt: [u8; 32], server_key: [u8; 32] }
);
message!(
    /// 0x56 SID_AUTH_ACCOUNTCHANGEPROOF: 0 changed, 2 wrong old password, then the server proof
    /// M2.
    AuthAccountChangeProof { status: u32, server_proof: [u8; 20] }
);
message!(
    /// 0x57 SID_AUTH_ACCOUNTUPGRADE: status and the server token for the OLS proof of 0x58
    /// (BNETDocs).
    AuthAccountUpgrade { status: u32, server_token: u32 }
);
message!(
    /// 0x58 SID_AUTH_ACCOUNTUPGRADEPROOF: status and the server's password proof (BNETDocs).
    AuthAccountUpgradeProof { status: u32, server_proof: [u8; 20] }
);

pub const REALM_IDENTITY_PROOF_ID: u8 = 0xe6;
pub const REALM_IDENTITY_PROOF_VERSION: u8 = 1;
/// Server to client: the challenge the proof must be bound to.
pub const REALM_IDENTITY_KIND_CHALLENGE: u8 = 0;
/// Client to server: the proof (`bncs_client::RealmIdentityProof`).
pub const REALM_IDENTITY_KIND_PROOF: u8 = 1;
/// Server to client: the verdict on the proof.
pub const REALM_IDENTITY_KIND_RESULT: u8 = 2;
/// A challenge is bounded only by the BNCS frame: `u16::MAX` less the 4-byte frame header and the 4-byte 0xE6 prefix.
pub const MAX_IDENTITY_CHALLENGE_LEN: usize = u16::MAX as usize - 4 - 4;

/// The verdict of an 0xE6 identity proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum RealmIdentityResult {
    Ok = 0,
    BadProof = 1,
    BoundToAnotherIdentity = 2,
    Expired = 3,
    NotRequired = 4,
}

impl RealmIdentityResult {
    pub const fn as_u32(self) -> u32 {
        self as u32
    }

    pub const fn from_u32(code: u32) -> Option<Self> {
        Some(match code {
            0 => Self::Ok,
            1 => Self::BadProof,
            2 => Self::BoundToAnotherIdentity,
            3 => Self::Expired,
            4 => Self::NotRequired,
            _ => return None,
        })
    }
}

/// 0xE6, version 1, server to client: the identity challenge (kind 0) the client answers with
/// `bncs_client::RealmIdentityProof`, or the verdict on that proof (kind 2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RealmIdentityProof {
    /// Up to `MAX_IDENTITY_CHALLENGE_LEN` bytes.
    Challenge { challenge: Vec<u8> },
    Result { code: RealmIdentityResult },
}

impl Body for RealmIdentityProof {
    fn encode_body(&self, w: &mut Writer) -> WireResult<()> {
        w.u8(REALM_IDENTITY_PROOF_VERSION);
        match self {
            Self::Challenge { challenge } => {
                if challenge.len() > MAX_IDENTITY_CHALLENGE_LEN {
                    return Err(WireError::InvalidValue { field: "challenge" });
                }
                w.u8(REALM_IDENTITY_KIND_CHALLENGE);
                w.u16(count_u16(challenge.len(), "challenge")?);
                w.bytes(challenge);
            }
            Self::Result { code } => {
                w.u8(REALM_IDENTITY_KIND_RESULT);
                w.u32(code.as_u32());
            }
        }
        Ok(())
    }

    fn decode_body(r: &mut Reader<'_>) -> WireResult<Self> {
        if r.u8("version")? != REALM_IDENTITY_PROOF_VERSION {
            return Err(WireError::InvalidValue { field: "version" });
        }
        match r.u8("kind")? {
            REALM_IDENTITY_KIND_CHALLENGE => {
                let len = usize::from(r.u16("len_challenge")?);
                if len > MAX_IDENTITY_CHALLENGE_LEN {
                    return Err(WireError::InvalidValue { field: "len_challenge" });
                }
                Ok(Self::Challenge { challenge: r.bytes(len, "challenge")?.to_vec() })
            }
            REALM_IDENTITY_KIND_RESULT => {
                let code = RealmIdentityResult::from_u32(r.u32("code")?).ok_or(WireError::InvalidValue { field: "code" })?;
                Ok(Self::Result { code })
            }
            _ => Err(WireError::InvalidValue { field: "kind" }),
        }
    }
}

pub const ENROLL_COMMUNITY_NODE_ID: u8 = 0xe7;
pub const ENROLL_COMMUNITY_NODE_VERSION: u8 = 1;
pub const ENROLL_COMMUNITY_NODE_STATUS_OK: u8 = 0;
pub const ENROLL_COMMUNITY_NODE_STATUS_ERR: u8 = 1;
pub const MAX_ENROLL_NODE_ID_LEN: usize = 64;
pub const MAX_ENROLL_ENDPOINT_LEN: usize = 255;
pub const MAX_ENROLL_BUNDLE_LEN: usize = 4096;
pub const MAX_ENROLL_MESSAGE_LEN: usize = 255;
pub const MAX_ENROLL_SEATS: u16 = 256;

/// Error code for an 0xE7 EnrollCommunityNode refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum EnrollCommunityNodeError {
    IdentityRequired = 1,
    ManifestMismatch = 2,
    RateLimited = 3,
    InvalidRegion = 4,
    InvalidLabel = 5,
    InvalidMaxSeats = 6,
    NodeLimitReached = 7,
    AccountBanned = 8,
    Disabled = 9,
    InternalError = 10,
}

impl EnrollCommunityNodeError {
    pub const fn as_u32(self) -> u32 {
        self as u32
    }

    pub const fn from_u32(code: u32) -> Option<Self> {
        Some(match code {
            1 => Self::IdentityRequired,
            2 => Self::ManifestMismatch,
            3 => Self::RateLimited,
            4 => Self::InvalidRegion,
            5 => Self::InvalidLabel,
            6 => Self::InvalidMaxSeats,
            7 => Self::NodeLimitReached,
            8 => Self::AccountBanned,
            9 => Self::Disabled,
            10 => Self::InternalError,
            _ => return None,
        })
    }
}

/// 0xE7, version 1, server to client: community node enrollment grant or refusal.
#[derive(Clone, PartialEq, Eq)]
pub enum EnrollCommunityNode {
    Ok {
        node_id: String,
        gsid: u16,
        expires_at_unix: u64,
        hub_endpoint: String,
        hub_fp: [u8; 32],
        ticket_verify_key: [u8; 32],
        bundle: String,
    },
    Err {
        code: EnrollCommunityNodeError,
        message: String,
    },
}

impl fmt::Debug for EnrollCommunityNode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ok { node_id, gsid, expires_at_unix, hub_endpoint, hub_fp, ticket_verify_key, bundle } => {
                let redacted_bundle = format!("<redacted {} bytes>", bundle.len());
                f.debug_struct("EnrollCommunityNode::Ok")
                    .field("node_id", node_id)
                    .field("gsid", gsid)
                    .field("expires_at_unix", expires_at_unix)
                    .field("hub_endpoint", hub_endpoint)
                    .field("hub_fp_len", &hub_fp.len())
                    .field("ticket_verify_key_len", &ticket_verify_key.len())
                    .field("bundle", &redacted_bundle)
                    .finish()
            }
            Self::Err { code, message } => {
                f.debug_struct("EnrollCommunityNode::Err").field("code", code).field("message", message).finish()
            }
        }
    }
}

impl Body for EnrollCommunityNode {
    fn encode_body(&self, w: &mut Writer) -> WireResult<()> {
        match self {
            Self::Ok { node_id, gsid, expires_at_unix, hub_endpoint, hub_fp, ticket_verify_key, bundle } => {
                check_utf8_no_ctrl(node_id, 1, MAX_ENROLL_NODE_ID_LEN, "node_id")?;
                if *gsid == 0 {
                    return Err(WireError::InvalidValue { field: "gsid" });
                }
                check_utf8_no_ctrl(hub_endpoint, 1, MAX_ENROLL_ENDPOINT_LEN, "hub_endpoint")?;
                if bundle.len() > MAX_ENROLL_BUNDLE_LEN || bundle.as_bytes().contains(&0) {
                    return Err(WireError::InvalidValue { field: "bundle" });
                }
                let bundle_len = count_u16(bundle.len(), "bundle")?;
                w.u8(ENROLL_COMMUNITY_NODE_VERSION);
                w.u8(ENROLL_COMMUNITY_NODE_STATUS_OK);
                w.u8(node_id.len() as u8);
                w.bytes(node_id.as_bytes());
                w.u16(*gsid);
                w.u64(*expires_at_unix);
                w.u8(hub_endpoint.len() as u8);
                w.bytes(hub_endpoint.as_bytes());
                w.bytes(hub_fp);
                w.bytes(ticket_verify_key);
                w.u16(bundle_len);
                w.bytes(bundle.as_bytes());
            }
            Self::Err { code, message } => {
                if message.len() > MAX_ENROLL_MESSAGE_LEN || message.as_bytes().contains(&0) {
                    return Err(WireError::InvalidValue { field: "message" });
                }
                w.u8(ENROLL_COMMUNITY_NODE_VERSION);
                w.u8(ENROLL_COMMUNITY_NODE_STATUS_ERR);
                w.u32(code.as_u32());
                w.u8(message.len() as u8);
                w.bytes(message.as_bytes());
            }
        }
        Ok(())
    }

    fn decode_body(r: &mut Reader<'_>) -> WireResult<Self> {
        if r.u8("version")? != ENROLL_COMMUNITY_NODE_VERSION {
            return Err(WireError::InvalidValue { field: "version" });
        }
        match r.u8("status")? {
            ENROLL_COMMUNITY_NODE_STATUS_OK => {
                let node_id = read_utf8_u8(r, 1, MAX_ENROLL_NODE_ID_LEN, true, "node_id_len", "node_id")?;
                let gsid = r.u16("gsid")?;
                if gsid == 0 {
                    return Err(WireError::InvalidValue { field: "gsid" });
                }
                let expires_at_unix = r.u64("expires_at_unix")?;
                let hub_endpoint =
                    read_utf8_u8(r, 1, MAX_ENROLL_ENDPOINT_LEN, true, "hub_endpoint_len", "hub_endpoint")?;
                let hub_fp = r.array("hub_fp")?;
                let ticket_verify_key = r.array("ticket_verify_key")?;
                let bundle_len = usize::from(r.u16("bundle_len")?);
                if bundle_len > MAX_ENROLL_BUNDLE_LEN {
                    return Err(WireError::InvalidValue { field: "bundle_len" });
                }
                let bundle_bytes = r.bytes(bundle_len, "bundle")?;
                if bundle_bytes.contains(&0) {
                    return Err(WireError::InvalidValue { field: "bundle" });
                }
                let bundle = std::str::from_utf8(bundle_bytes)
                    .map_err(|_| WireError::InvalidValue { field: "bundle" })?
                    .to_owned();
                Ok(Self::Ok { node_id, gsid, expires_at_unix, hub_endpoint, hub_fp, ticket_verify_key, bundle })
            }
            ENROLL_COMMUNITY_NODE_STATUS_ERR => {
                let code = EnrollCommunityNodeError::from_u32(r.u32("code")?)
                    .ok_or(WireError::InvalidValue { field: "code" })?;
                let message = read_utf8_u8(r, 0, MAX_ENROLL_MESSAGE_LEN, false, "message_len", "message")?;
                Ok(Self::Err { code, message })
            }
            _ => Err(WireError::InvalidValue { field: "status" }),
        }
    }
}

dispatch!(
    /// Every server-to-client BNCS message this codec models.
    BncsServer {
        0x00 => KeepAlive,
        0x04 => ServerList,
        0x05 => ClientId,
        0x06 => StartVersioning,
        0x07 => ReportVersion,
        0x09 => GetAdvListEx,
        0x0a => EnterChat,
        0x0b => ChannelList,
        0x0f => ChatEvent,
        0x13 => FloodDetected,
        0x15 => CheckAd,
        0x19 => MessageBox,
        0x1c => StartAdvEx3,
        0x1d => LogonChallengeEx,
        0x20 => Announcement,
        0x25 => Ping,
        0x26 => ReadUserData,
        0x28 => LogonChallenge,
        0x29 => LogonResponse,
        0x2a => CreateAccount,
        0x31 => ChangePassword,
        0x33 => GetFileTime,
        0x3a => LogonResponse2,
        0x3d => CreateAccount2,
        0x3e => LogonRealmEx,
        0x40 => QueryRealms2,
        0x41 => QueryAdUrl,
        0x42 => CdKey3,
        0x46 => NewsInfo,
        0x4a => OptionalWork,
        0x4c => RequiredWork,
        0x50 => AuthInfo,
        0x51 => AuthCheck,
        0x52 => AuthAccountCreate,
        0x53 => AuthAccountLogon,
        0x54 => AuthAccountLogonProof,
        0x55 => AuthAccountChange,
        0x56 => AuthAccountChangeProof,
        0x57 => AuthAccountUpgrade,
        0x58 => AuthAccountUpgradeProof,
        0x59 => SetEmail,
        0x65 => FriendsList,
        0x66 => FriendsUpdate,
        0x67 => FriendsAdd,
        0x68 => FriendsRemove,
        0x69 => FriendsPosition,
        0xe6 => RealmIdentityProof,
        0xe7 => EnrollCommunityNode,
        0xe8 => DeviceAuth,
    }
);
