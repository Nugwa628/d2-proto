//! Realm-side control channels, decode only (for diagnostics, the client never speaks them).
//!
//! - D2CS <-> D2GS: realm and game server. PvPGN d2cs_d2gs_protocol.h, and the realmd dialect, which carries the
//!   same packets over redis lists (`realmd:gsq:<gsid>`, `realmd:gsreply:<seq>`, `realmd:gsev`) with a few
//!   extensions ([`Dialect::Realmd`]).
//! - D2GS <-> D2DBS: game server and character database (PvPGN dbspacket.h).
//! - D2CS <-> bnetd: realm and Battle.net server (PvPGN d2cs_bnetd_protocol.h).
//! - The realmd redis records: the game server heartbeat (`realmd:gs:<gsid>`) and the join token route
//!   (`realmd:troute:<token>`).
//!
//! Layouts are in `spec/realm_control/*.toml`. Every packet starts with the 8-byte header `size u16` (whole
//! packet), `type u16`, `seqno u32`. A decoder returns the typed variant only when re-encoding it gives the exact
//! frame; otherwise the body is kept as `Other`, so `encode_*(decode_*(frame)) == frame` for every well-framed
//! packet.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::layout::d2cs_bnetd::{self as bnetd_wire, D2csBnetd, D2csBnetdBody as BnetdBody};
use crate::layout::d2cs_d2gs::{self as gs_wire, D2csD2gs, D2csD2gsBody as GsBody};
use crate::layout::d2gs_d2dbs::{self as dbs_wire, D2gsD2dbs, D2gsD2dbsBody as DbsBody};
use crate::layout::realmd_gs_record::RealmdGsRecord;
use crate::layout::realmd_token_route::RealmdTokenRoute;

/// First byte a game server sends on its TCP connection to D2CS (PvPGN `CLIENT_INITCONN_CLASS_D2GS`).
pub const D2GS_TO_D2CS_CLASS: u8 = 0x64;
/// First byte D2CS sends on its TCP connection to bnetd (`CLIENT_INITCONN_CLASS_D2CS_BNETD`).
pub const D2CS_TO_BNETD_CLASS: u8 = 0x65;
/// First byte a game server sends on its TCP connection to D2DBS (`CONNECT_CLASS_D2GS_TO_D2DBS`).
pub const D2GS_TO_D2DBS_CLASS: u8 = 0x65;
/// Size of the common packet header.
pub const HEADER_LEN: usize = 8;

/// The length of the packet at the start of `stream`, once its size field is in (`None` before that).
pub fn frame_length(stream: &[u8]) -> Option<usize> {
    (stream.len() >= 2).then(|| usize::from(u16::from_le_bytes([stream[0], stream[1]])))
}

/// One control packet: the header's type and seqno (the size is derived) and the typed body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ControlPacket<B> {
    pub packet_type: u16,
    pub seqno: u32,
    pub body: B,
}

/// NUL-terminated strings in order. `terminated` is false when the last one runs to the end of the packet.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Strings {
    pub items: Vec<Vec<u8>>,
    pub terminated: bool,
}

impl Strings {
    fn new(tail: &gs_wire::Strings) -> Self {
        Self { items: tail.items.clone(), terminated: !tail.items_unterminated }
    }

    fn encode(&self, out: &mut Vec<u8>) {
        for (i, item) in self.items.iter().enumerate() {
            out.extend_from_slice(item);
            if i + 1 < self.items.len() || self.terminated {
                out.push(0);
            }
        }
    }

    /// The `index`th string, lossy UTF-8, or "" when absent.
    pub fn text(&self, index: usize) -> String {
        self.items.get(index).map(|s| String::from_utf8_lossy(s).into_owned()).unwrap_or_default()
    }
}

/// Which server family wrote a D2CS <-> D2GS packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dialect {
    /// PvPGN d2cs and the classic game servers.
    Pvpgn,
    /// realmd: 0x22 carries the player count, 0x23 a reserved word before the game id, 0x24 the address.
    Realmd,
}

/// The body of a D2CS <-> D2GS packet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GsControl {
    /// 0x10 realm -> gs: session, signature length, then the realm name and key checksum.
    AuthReq { sessionnum: u32, signlen: u32, tail: Strings },
    /// 0x11 realm -> gs: 0 succeed, 1 bad version, 2 bad checksum.
    AuthReplyResult { reply: u32 },
    /// 0x11 gs -> realm.
    AuthReply { version: u32, checksum: u32, randnum: u32, signlen: u32, sign: Vec<u8> },
    /// 0x12, both directions.
    GsInfo { maxgame: u32, gameflag: u32 },
    /// 0x13 echo request (realm) and reply (gs): header only.
    Echo,
    /// 0x14 realm -> gs: 1 restart, 2 shutdown.
    Control { cmd: u32, value: u32 },
    /// 0x15 realm -> gs.
    SetInitInfo { time: u32, gs_id: u32, ac_version: u32, tail: Strings },
    /// 0x16 realm -> gs: the configuration text.
    SetConfFile { conf_size: u32, reserved1: u32, conf: Vec<u8> },
    /// 0x20 realm -> gs: game name, password, description (PvPGN adds account, character, IP).
    CreateGameReq { ladder: u8, expansion: u8, difficulty: u8, hardcore: u8, tail: Strings },
    /// 0x21 realm -> gs: character name, account name, client IP (empty from realmd).
    JoinGameReq { gameid: u32, token: u32, tail: Strings },
    /// 0x20 / 0x21 gs -> realm. Create: 0 ok, 1 failed (realmd: 2 name taken, 3 server full). Join: 0 ok,
    /// 1 failed, 2 full.
    GameReply { result: u32, gameid: u32 },
    /// 0x22 gs -> realm: flag 0 update, 1 enter, 2 leave (realmd: 3 present); then the character name (realmd: and
    /// the account).
    UpdateGameInfo { flag: u32, gameid: u32, players: Option<u32>, charlevel: u32, charclass: u32, tail: Strings },
    /// 0x23 gs -> realm.
    CloseGame { reserved: Option<u32>, gameid: u32 },
    /// 0x24 gs -> realm, realmd only: the address clients dial.
    AddrInfo { maxgame: u32, gsid: u32, ip: [u8; 4], port: u16 },
    /// A type this direction does not have, or a body that does not match its layout.
    Other { body: Vec<u8> },
}

fn invalid(error: impl std::fmt::Debug) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("{error:?}"))
}

fn check_size(frame: &[u8]) -> io::Result<()> {
    match frame_length(frame) {
        Some(size) if size == frame.len() && size >= HEADER_LEN => Ok(()),
        size => Err(invalid(format!("size field {size:?} for a {}-byte packet", frame.len()))),
    }
}

/// A well-framed packet whose body does not parse: header fields and the raw body.
fn untyped<B>(frame: &[u8], other: impl FnOnce(Vec<u8>) -> B) -> ControlPacket<B> {
    ControlPacket {
        packet_type: u16::from_le_bytes([frame[2], frame[3]]),
        seqno: u32::from_le_bytes([frame[4], frame[5], frame[6], frame[7]]),
        body: other(frame[HEADER_LEN..].to_vec()),
    }
}

fn ip4(bytes: &[u8]) -> [u8; 4] {
    bytes.try_into().unwrap_or_default()
}

fn header(packet_type: u16, seqno: u32, body: &[u8]) -> Vec<u8> {
    let size = u16::try_from(HEADER_LEN + body.len()).expect("control packet over 64 KiB");
    let mut out = Vec::with_capacity(usize::from(size));
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&packet_type.to_le_bytes());
    out.extend_from_slice(&seqno.to_le_bytes());
    out.extend_from_slice(body);
    out
}

fn words(values: &[u32]) -> Vec<u8> {
    values.iter().flat_map(|v| v.to_le_bytes()).collect()
}

/// Keep the typed body only if it re-encodes to the frame's body bytes.
fn settle<B: Clone>(typed: B, other: impl FnOnce(Vec<u8>) -> B, encode: impl Fn(&B) -> Vec<u8>, raw: &[u8]) -> B {
    if encode(&typed) == raw { typed } else { other(raw.to_vec()) }
}

fn strings(tail: &gs_wire::Strings) -> Strings {
    Strings::new(tail)
}

/// Decode one D2CS <-> D2GS packet. `from_d2cs` is true for a packet the realm sent.
pub fn decode_gs_control(frame: &[u8], from_d2cs: bool, dialect: Dialect) -> io::Result<ControlPacket<GsControl>> {
    check_size(frame)?;
    let realmd = dialect == Dialect::Realmd;
    let packet = match D2csD2gs::decode(frame, &gs_wire::Params { from_d2cs, realmd }) {
        Ok(packet) => packet,
        Err(_) => return Ok(untyped(frame, |body| GsControl::Other { body })),
    };
    let packet_type = packet.packet_type;
    let raw = &frame[HEADER_LEN..];
    let typed = match (&packet.body, packet_type) {
        (_, 0x13) if raw.is_empty() => GsControl::Echo,
        (_, 0x24) if !realmd => GsControl::Other { body: raw.to_vec() },
        (GsBody::Authreq(x), _) => GsControl::AuthReq {
            sessionnum: x.sessionnum,
            signlen: x.signlen,
            tail: strings(&x.tail),
        },
        (GsBody::AuthreplyResult(x), _) => GsControl::AuthReplyResult { reply: x.reply },
        (GsBody::Authreply(x), _) => GsControl::AuthReply {
            version: x.version,
            checksum: x.checksum,
            randnum: x.randnum,
            signlen: x.signlen,
            sign: x.sign.clone(),
        },
        (GsBody::GsInfo(x), _) => GsControl::GsInfo { maxgame: x.maxgame, gameflag: x.gameflag },
        (GsBody::Control(x), _) => GsControl::Control { cmd: x.cmd, value: x.value },
        (GsBody::Setinitinfo(x), _) => GsControl::SetInitInfo {
            time: x.time,
            gs_id: x.gs_id,
            ac_version: x.ac_version,
            tail: strings(&x.tail),
        },
        (GsBody::Setconffile(x), _) => GsControl::SetConfFile {
            conf_size: x.conf_size,
            reserved1: x.reserved1,
            conf: x.conf.clone(),
        },
        (GsBody::Creategamereq(x), _) => GsControl::CreateGameReq {
            ladder: x.ladder,
            expansion: x.expansion,
            difficulty: x.difficulty,
            hardcore: x.hardcore,
            tail: strings(&x.tail),
        },
        (GsBody::Joingamereq(x), _) => GsControl::JoinGameReq {
            gameid: x.gameid,
            token: x.token,
            tail: strings(&x.tail),
        },
        (GsBody::GameReply(x), _) => GsControl::GameReply { result: x.result, gameid: x.gameid },
        (GsBody::Updategameinfo(x), _) => GsControl::UpdateGameInfo {
            flag: x.flag,
            gameid: x.gameid,
            players: x.players,
            charlevel: x.charlevel,
            charclass: x.charclass,
            tail: strings(&x.tail),
        },
        (GsBody::Closegame(x), _) => {
            GsControl::CloseGame { reserved: x.reserved, gameid: x.gameid }
        }
        (GsBody::Addrinfo(x), _) => GsControl::AddrInfo {
            maxgame: x.maxgame,
            gsid: x.gsid,
            ip: ip4(&x.ip),
            port: x.port,
        },
        _ => GsControl::Other { body: raw.to_vec() },
    };
    let body = settle(typed, |body| GsControl::Other { body }, gs_body, raw);
    Ok(ControlPacket { packet_type, seqno: packet.seqno, body })
}

fn gs_body(body: &GsControl) -> Vec<u8> {
    let mut out = Vec::new();
    match body {
        GsControl::AuthReq { sessionnum, signlen, tail } => {
            out = words(&[*sessionnum, *signlen]);
            tail.encode(&mut out);
        }
        GsControl::AuthReplyResult { reply } => out = words(&[*reply]),
        GsControl::AuthReply { version, checksum, randnum, signlen, sign } => {
            out = words(&[*version, *checksum, *randnum, *signlen]);
            out.extend_from_slice(sign);
        }
        GsControl::GsInfo { maxgame, gameflag } => out = words(&[*maxgame, *gameflag]),
        GsControl::Echo => {}
        GsControl::Control { cmd, value } => out = words(&[*cmd, *value]),
        GsControl::SetInitInfo { time, gs_id, ac_version, tail } => {
            out = words(&[*time, *gs_id, *ac_version]);
            tail.encode(&mut out);
        }
        GsControl::SetConfFile { conf_size, reserved1, conf } => {
            out = words(&[*conf_size, *reserved1]);
            out.extend_from_slice(conf);
        }
        GsControl::CreateGameReq { ladder, expansion, difficulty, hardcore, tail } => {
            out = vec![*ladder, *expansion, *difficulty, *hardcore];
            tail.encode(&mut out);
        }
        GsControl::JoinGameReq { gameid, token, tail } => {
            out = words(&[*gameid, *token]);
            tail.encode(&mut out);
        }
        GsControl::GameReply { result, gameid } => out = words(&[*result, *gameid]),
        GsControl::UpdateGameInfo { flag, gameid, players, charlevel, charclass, tail } => {
            out = words(&[*flag, *gameid]);
            if let Some(players) = players {
                out.extend_from_slice(&players.to_le_bytes());
            }
            out.extend_from_slice(&words(&[*charlevel, *charclass]));
            tail.encode(&mut out);
        }
        GsControl::CloseGame { reserved, gameid } => {
            if let Some(reserved) = reserved {
                out.extend_from_slice(&reserved.to_le_bytes());
            }
            out.extend_from_slice(&gameid.to_le_bytes());
        }
        GsControl::AddrInfo { maxgame, gsid, ip, port } => {
            out = words(&[*maxgame, *gsid]);
            out.extend_from_slice(ip);
            out.extend_from_slice(&port.to_le_bytes());
        }
        GsControl::Other { body } => out = body.clone(),
    }
    out
}

/// Rebuild a D2CS <-> D2GS packet.
pub fn encode_gs_control(packet: &ControlPacket<GsControl>) -> Vec<u8> {
    header(packet.packet_type, packet.seqno, &gs_body(&packet.body))
}

/// The body of a D2GS <-> D2DBS packet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DbsControl {
    /// 0x30 gs -> dbs: datatype 1 character save, 2 portrait.
    SaveDataRequest { datatype: u16, account_name: Vec<u8>, char_name: Vec<u8>, data: Vec<u8> },
    /// 0x31 gs -> dbs.
    GetDataRequest { datatype: u16, account_name: Vec<u8>, char_name: Vec<u8> },
    /// 0x32 gs -> dbs.
    UpdateLadder {
        charlevel: u32,
        charexplow: u32,
        charexphigh: u32,
        charclass: u16,
        charstatus: u16,
        char_name: Vec<u8>,
        realm_name: Vec<u8>,
    },
    /// 0x33 gs -> dbs.
    CharLock { lockstatus: u32, char_name: Vec<u8>, realm_name: Vec<u8> },
    /// 0x30 dbs -> gs: 0 success, 1 failed.
    SaveDataReply { result: u32, datatype: u16, char_name: Vec<u8> },
    /// 0x31 dbs -> gs: 0 success, 1 failed, 2 character locked.
    GetDataReply { result: u32, charcreatetime: u32, allowladder: u32, datatype: u16, char_name: Vec<u8>, data: Vec<u8> },
    /// 0x34 echo request (dbs) and reply (gs): header only.
    Echo,
    Other { body: Vec<u8> },
}

/// Decode one D2GS <-> D2DBS packet. `from_d2gs` is true for a packet the game server sent.
pub fn decode_dbs_control(frame: &[u8], from_d2gs: bool) -> io::Result<ControlPacket<DbsControl>> {
    check_size(frame)?;
    let packet = match D2gsD2dbs::decode(frame, &dbs_wire::Params { from_d2gs }) {
        Ok(packet) => packet,
        Err(_) => return Ok(untyped(frame, |body| DbsControl::Other { body })),
    };
    let packet_type = packet.packet_type;
    let raw = &frame[HEADER_LEN..];
    let typed = match (&packet.body, packet_type) {
        (_, 0x34) if raw.is_empty() => DbsControl::Echo,
        (DbsBody::SaveDataRequest(x), _) => DbsControl::SaveDataRequest {
            datatype: x.datatype,
            account_name: x.account_name.clone(),
            char_name: x.char_name.clone(),
            data: x.data.clone(),
        },
        (DbsBody::GetDataRequest(x), _) => DbsControl::GetDataRequest {
            datatype: x.datatype,
            account_name: x.account_name.clone(),
            char_name: x.char_name.clone(),
        },
        (DbsBody::UpdateLadder(x), _) => DbsControl::UpdateLadder {
            charlevel: x.charlevel,
            charexplow: x.charexplow,
            charexphigh: x.charexphigh,
            charclass: x.charclass,
            charstatus: x.charstatus,
            char_name: x.char_name.clone(),
            realm_name: x.realm_name.clone(),
        },
        (DbsBody::CharLock(x), _) => DbsControl::CharLock {
            lockstatus: x.lockstatus,
            char_name: x.char_name.clone(),
            realm_name: x.realm_name.clone(),
        },
        (DbsBody::SaveDataReply(x), _) => DbsControl::SaveDataReply {
            result: x.result,
            datatype: x.datatype,
            char_name: x.char_name.clone(),
        },
        (DbsBody::GetDataReply(x), _) => DbsControl::GetDataReply {
            result: x.result,
            charcreatetime: x.charcreatetime,
            allowladder: x.allowladder,
            datatype: x.datatype,
            char_name: x.char_name.clone(),
            data: x.data.clone(),
        },
        _ => DbsControl::Other { body: raw.to_vec() },
    };
    let body = settle(typed, |body| DbsControl::Other { body }, dbs_body, raw);
    Ok(ControlPacket { packet_type, seqno: packet.seqno, body })
}

fn cstr(out: &mut Vec<u8>, s: &[u8]) {
    out.extend_from_slice(s);
    out.push(0);
}

fn len16(data: &[u8]) -> [u8; 2] {
    u16::try_from(data.len()).expect("D2DBS data over 64 KiB").to_le_bytes()
}

fn dbs_body(body: &DbsControl) -> Vec<u8> {
    let mut out = Vec::new();
    match body {
        DbsControl::SaveDataRequest { datatype, account_name, char_name, data } => {
            out.extend_from_slice(&datatype.to_le_bytes());
            out.extend_from_slice(&len16(data));
            cstr(&mut out, account_name);
            cstr(&mut out, char_name);
            out.extend_from_slice(data);
        }
        DbsControl::GetDataRequest { datatype, account_name, char_name } => {
            out.extend_from_slice(&datatype.to_le_bytes());
            cstr(&mut out, account_name);
            cstr(&mut out, char_name);
        }
        DbsControl::UpdateLadder { charlevel, charexplow, charexphigh, charclass, charstatus, char_name, realm_name } => {
            out = words(&[*charlevel, *charexplow, *charexphigh]);
            out.extend_from_slice(&charclass.to_le_bytes());
            out.extend_from_slice(&charstatus.to_le_bytes());
            cstr(&mut out, char_name);
            cstr(&mut out, realm_name);
        }
        DbsControl::CharLock { lockstatus, char_name, realm_name } => {
            out = words(&[*lockstatus]);
            cstr(&mut out, char_name);
            cstr(&mut out, realm_name);
        }
        DbsControl::SaveDataReply { result, datatype, char_name } => {
            out = words(&[*result]);
            out.extend_from_slice(&datatype.to_le_bytes());
            cstr(&mut out, char_name);
        }
        DbsControl::GetDataReply { result, charcreatetime, allowladder, datatype, char_name, data } => {
            out = words(&[*result, *charcreatetime, *allowladder]);
            out.extend_from_slice(&datatype.to_le_bytes());
            out.extend_from_slice(&len16(data));
            cstr(&mut out, char_name);
            out.extend_from_slice(data);
        }
        DbsControl::Echo => {}
        DbsControl::Other { body } => out = body.clone(),
    }
    out
}

/// Rebuild a D2GS <-> D2DBS packet.
pub fn encode_dbs_control(packet: &ControlPacket<DbsControl>) -> Vec<u8> {
    header(packet.packet_type, packet.seqno, &dbs_body(&packet.body))
}

/// The body of a D2CS <-> bnetd packet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BnetdControl {
    /// 0x01 bnetd -> realm.
    AuthReq { sessionnum: u32 },
    /// 0x02 / 0x10 / 0x11 bnetd -> realm (auth, account login, character login): 0 succeed.
    Reply { reply: u32 },
    /// 0x12 bnetd -> realm.
    GameInfoReq { game_name: Vec<u8> },
    /// 0x02 realm -> bnetd.
    AuthReply { version: u32, realm_name: Vec<u8> },
    /// 0x10 realm -> bnetd.
    AccountLoginReq { login_seqno: u32, sessionnum: u32, sessionkey: u32, secret_hash: [u8; 20], account_name: Vec<u8> },
    /// 0x11 realm -> bnetd: the portrait (statstring) may end the packet without a terminator.
    CharLoginReq { sessionnum: u32, char_name: Vec<u8>, portrait: Vec<u8>, portrait_terminated: bool },
    /// 0x12 realm -> bnetd.
    GameInfoReply { difficulty: u8, game_name: Vec<u8> },
    Other { body: Vec<u8> },
}

/// Decode one D2CS <-> bnetd packet. `from_d2cs` is true for a packet the realm sent.
pub fn decode_bnetd_control(frame: &[u8], from_d2cs: bool) -> io::Result<ControlPacket<BnetdControl>> {
    check_size(frame)?;
    let packet = match D2csBnetd::decode(frame, &bnetd_wire::Params { from_d2cs }) {
        Ok(packet) => packet,
        Err(_) => return Ok(untyped(frame, |body| BnetdControl::Other { body })),
    };
    let packet_type = packet.packet_type;
    let raw = &frame[HEADER_LEN..];
    let typed = match &packet.body {
        BnetdBody::Authreq(x) => BnetdControl::AuthReq { sessionnum: x.sessionnum },
        BnetdBody::Reply(x) => BnetdControl::Reply { reply: x.reply },
        BnetdBody::Gameinforeq(x) => BnetdControl::GameInfoReq { game_name: x.game_name.clone() },
        BnetdBody::Authreply(x) => {
            BnetdControl::AuthReply { version: x.version, realm_name: x.realm_name.clone() }
        }
        BnetdBody::Accountloginreq(x) => BnetdControl::AccountLoginReq {
            login_seqno: x.login_seqno,
            sessionnum: x.sessionnum,
            sessionkey: x.sessionkey,
            secret_hash: x.secret_hash.as_slice().try_into().unwrap_or_default(),
            account_name: x.account_name.clone(),
        },
        BnetdBody::Charloginreq(x) => BnetdControl::CharLoginReq {
            sessionnum: x.sessionnum,
            char_name: x.char_name.clone(),
            portrait: x.portrait.clone(),
            portrait_terminated: raw.last() == Some(&0),
        },
        BnetdBody::Gameinforeply(x) => {
            BnetdControl::GameInfoReply { difficulty: x.difficulty, game_name: x.game_name.clone() }
        }
        _ => BnetdControl::Other { body: raw.to_vec() },
    };
    let body = settle(typed, |body| BnetdControl::Other { body }, bnetd_body, raw);
    Ok(ControlPacket { packet_type, seqno: packet.seqno, body })
}

fn bnetd_body(body: &BnetdControl) -> Vec<u8> {
    let mut out = Vec::new();
    match body {
        BnetdControl::AuthReq { sessionnum } => out = words(&[*sessionnum]),
        BnetdControl::Reply { reply } => out = words(&[*reply]),
        BnetdControl::GameInfoReq { game_name } => cstr(&mut out, game_name),
        BnetdControl::AuthReply { version, realm_name } => {
            out = words(&[*version]);
            cstr(&mut out, realm_name);
        }
        BnetdControl::AccountLoginReq { login_seqno, sessionnum, sessionkey, secret_hash, account_name } => {
            out = words(&[*login_seqno, *sessionnum, *sessionkey]);
            out.extend_from_slice(secret_hash);
            cstr(&mut out, account_name);
        }
        BnetdControl::CharLoginReq { sessionnum, char_name, portrait, portrait_terminated } => {
            out = words(&[*sessionnum]);
            cstr(&mut out, char_name);
            out.extend_from_slice(portrait);
            if *portrait_terminated {
                out.push(0);
            }
        }
        BnetdControl::GameInfoReply { difficulty, game_name } => {
            out.push(*difficulty);
            cstr(&mut out, game_name);
        }
        BnetdControl::Other { body } => out = body.clone(),
    }
    out
}

/// Rebuild a D2CS <-> bnetd packet.
pub fn encode_bnetd_control(packet: &ControlPacket<BnetdControl>) -> Vec<u8> {
    header(packet.packet_type, packet.seqno, &bnetd_body(&packet.body))
}

/// `realmd:gs:<gsid>`: a game server's heartbeat record in the realmd redis.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GsRecord {
    /// The address clients dial, network order.
    pub ip: [u8; 4],
    pub game_port: u16,
    pub maxgame: u32,
    pub live: u32,
    pub full: u8,
    /// Newline-separated `k=v` pairs, `v=<engine>` first.
    pub labels: Vec<u8>,
}

impl GsRecord {
    /// The value of label `key`, if present.
    pub fn label(&self, key: &str) -> Option<String> {
        String::from_utf8_lossy(&self.labels)
            .split('\n')
            .find_map(|pair| pair.split_once('=').filter(|(k, _)| *k == key).map(|(_, v)| v.to_string()))
    }
}

/// Decode a heartbeat record (at least the 15 fixed bytes).
pub fn decode_gs_record(value: &[u8]) -> io::Result<GsRecord> {
    let record = RealmdGsRecord::decode(value).map_err(invalid)?;
    Ok(GsRecord {
        ip: ip4(&record.ip),
        game_port: record.game_port,
        maxgame: record.maxgame,
        live: record.live,
        full: record.full,
        labels: record.labels,
    })
}

/// Rebuild a heartbeat record.
pub fn encode_gs_record(record: &GsRecord) -> Vec<u8> {
    let mut out = record.ip.to_vec();
    out.extend_from_slice(&record.game_port.to_le_bytes());
    out.extend_from_slice(&words(&[record.maxgame, record.live]));
    out.push(record.full);
    out.extend_from_slice(&record.labels);
    out
}

/// `realmd:troute:<token hex>`: where the realmd game edge sends a join token; it rewrites the 0x68 token to `gameid`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TokenRoute {
    pub ip: [u8; 4],
    pub port: u16,
    pub gameid: u32,
}

/// Decode a token route (exactly 10 bytes).
pub fn decode_token_route(value: &[u8]) -> io::Result<TokenRoute> {
    if value.len() != 10 {
        return Err(invalid(format!("token route of {} bytes, not 10", value.len())));
    }
    let route = RealmdTokenRoute::decode(value).map_err(invalid)?;
    Ok(TokenRoute { ip: ip4(&route.ip), port: route.port, gameid: route.gameid })
}

/// Rebuild a token route.
pub fn encode_token_route(route: &TokenRoute) -> Vec<u8> {
    let mut out = route.ip.to_vec();
    out.extend_from_slice(&route.port.to_le_bytes());
    out.extend_from_slice(&route.gameid.to_le_bytes());
    out
}

/// The record version this codec reads and writes.
pub const GS_ENDPOINT_VERSION: u8 = 1;
/// The hard bound of an endpoint record; the largest version 1 record is 111 bytes.
pub const GS_ENDPOINT_MAX_BYTES: usize = 256;
pub const GS_ENDPOINT_MAX_CANDIDATES: usize = 4;
/// Flag bit 0: the game server runs on a player's machine.
pub const GS_ENDPOINT_FLAG_PLAYER_HOSTED: u8 = 0x01;

const GS_ENDPOINT_HEADER_LEN: usize = 3;
const GS_ENDPOINT_ENTRY_LEN: usize = 19;
const GS_ENDPOINT_FINGERPRINT_LEN: usize = 32;

/// The store key of a game server's endpoint record, beside its `realmd:gs:<gsid>` heartbeat.
pub fn gs_endpoint_key(gsid: u32) -> String {
    format!("gs-endpoint:{gsid}")
}

/// `gs-endpoint:<gsid>`: where clients dial a game server over QUIC. Separate from the heartbeat, which is unchanged.
///
/// `version u8 · flags u8 · count u8 (1..=4) · count × { family u8 (4|6) · addr [u8;16] · port u16 big-endian } ·
/// node_cert_sha256 [u8;32]`. An IPv4 address fills the first 4 bytes of `addr` and zeroes the rest; an IPv6 address
/// is never an IPv4-mapped one (that is the family 4 form).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GsEndpoint {
    pub player_hosted: bool,
    pub candidates: Vec<SocketAddr>,
    pub node_cert_sha256: [u8; 32],
}

fn endpoint_error(kind: io::ErrorKind, message: &str) -> io::Error {
    io::Error::new(kind, format!("gs endpoint: {message}"))
}

fn check_endpoint_candidates(candidates: &[SocketAddr], kind: io::ErrorKind) -> io::Result<()> {
    if !(1..=GS_ENDPOINT_MAX_CANDIDATES).contains(&candidates.len()) {
        return Err(endpoint_error(kind, "candidate count outside 1..=4"));
    }
    for (index, candidate) in candidates.iter().enumerate() {
        if candidate.port() == 0 {
            return Err(endpoint_error(kind, "port 0"));
        }
        if let SocketAddr::V6(v6) = candidate {
            if v6.ip().to_ipv4_mapped().is_some() {
                return Err(endpoint_error(kind, "non-canonical IPv4-mapped IPv6 address"));
            }
            if v6.flowinfo() != 0 || v6.scope_id() != 0 {
                return Err(endpoint_error(kind, "flow info or scope id is not representable"));
            }
        }
        if candidates[..index].iter().any(|earlier| earlier.ip() == candidate.ip() && earlier.port() == candidate.port()) {
            return Err(endpoint_error(kind, "duplicate candidate"));
        }
    }
    Ok(())
}

/// Encode an endpoint record; rejects exactly what [`decode_gs_endpoint`] rejects.
pub fn encode_gs_endpoint(endpoint: &GsEndpoint) -> io::Result<Vec<u8>> {
    check_endpoint_candidates(&endpoint.candidates, io::ErrorKind::InvalidInput)?;
    let mut out = Vec::with_capacity(
        GS_ENDPOINT_HEADER_LEN + endpoint.candidates.len() * GS_ENDPOINT_ENTRY_LEN + GS_ENDPOINT_FINGERPRINT_LEN,
    );
    out.push(GS_ENDPOINT_VERSION);
    out.push(if endpoint.player_hosted { GS_ENDPOINT_FLAG_PLAYER_HOSTED } else { 0 });
    out.push(endpoint.candidates.len() as u8);
    for candidate in &endpoint.candidates {
        let mut addr = [0u8; 16];
        match candidate.ip() {
            IpAddr::V4(ip) => {
                out.push(4);
                addr[..4].copy_from_slice(&ip.octets());
            }
            IpAddr::V6(ip) => {
                out.push(6);
                addr = ip.octets();
            }
        }
        out.extend_from_slice(&addr);
        out.extend_from_slice(&candidate.port().to_be_bytes());
    }
    out.extend_from_slice(&endpoint.node_cert_sha256);
    Ok(out)
}

/// Decode an endpoint record strictly: an unknown version, reserved flag, bad count, duplicate or non-canonical
/// address, zero port, truncation or trailing byte is an error.
pub fn decode_gs_endpoint(value: &[u8]) -> io::Result<GsEndpoint> {
    const INVALID: io::ErrorKind = io::ErrorKind::InvalidData;
    if value.len() > GS_ENDPOINT_MAX_BYTES {
        return Err(endpoint_error(INVALID, "longer than 256 bytes"));
    }
    let [version, flags, count, rest @ ..] = value else {
        return Err(endpoint_error(INVALID, "truncated header"));
    };
    if *version != GS_ENDPOINT_VERSION {
        return Err(endpoint_error(INVALID, "unknown version"));
    }
    if flags & !GS_ENDPOINT_FLAG_PLAYER_HOSTED != 0 {
        return Err(endpoint_error(INVALID, "reserved flag set"));
    }
    let count = usize::from(*count);
    if !(1..=GS_ENDPOINT_MAX_CANDIDATES).contains(&count) {
        return Err(endpoint_error(INVALID, "candidate count outside 1..=4"));
    }
    let expected = count * GS_ENDPOINT_ENTRY_LEN + GS_ENDPOINT_FINGERPRINT_LEN;
    if rest.len() < expected {
        return Err(endpoint_error(INVALID, "truncated"));
    }
    if rest.len() > expected {
        return Err(endpoint_error(INVALID, "trailing bytes"));
    }
    let (entries, fingerprint) = rest.split_at(count * GS_ENDPOINT_ENTRY_LEN);
    let mut candidates = Vec::with_capacity(count);
    for entry in entries.chunks_exact(GS_ENDPOINT_ENTRY_LEN) {
        let addr: [u8; 16] = entry[1..17].try_into().expect("16-byte slice");
        let ip = match entry[0] {
            4 => {
                if addr[4..].iter().any(|&b| b != 0) {
                    return Err(endpoint_error(INVALID, "IPv4 address with non-zero tail"));
                }
                IpAddr::V4(Ipv4Addr::new(addr[0], addr[1], addr[2], addr[3]))
            }
            6 => IpAddr::V6(Ipv6Addr::from(addr)),
            _ => return Err(endpoint_error(INVALID, "unknown address family")),
        };
        candidates.push(SocketAddr::new(ip, u16::from_be_bytes([entry[17], entry[18]])));
    }
    check_endpoint_candidates(&candidates, INVALID)?;
    Ok(GsEndpoint {
        player_hosted: flags & GS_ENDPOINT_FLAG_PLAYER_HOSTED != 0,
        candidates,
        node_cert_sha256: fingerprint.try_into().expect("32-byte slice"),
    })
}

#[cfg(test)]
mod gs_endpoint_tests {
    use super::*;

    fn fingerprint() -> [u8; 32] {
        std::array::from_fn(|i| i as u8 ^ 0xA5)
    }

    fn v4(a: u8, b: u8, c: u8, d: u8, port: u16) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(a, b, c, d)), port)
    }

    fn v6(text: &str, port: u16) -> SocketAddr {
        SocketAddr::new(IpAddr::V6(text.parse().unwrap()), port)
    }

    fn sample() -> Vec<u8> {
        encode_gs_endpoint(&GsEndpoint {
            player_hosted: false,
            candidates: vec![v4(192, 0, 2, 1, 4000), v6("2001:db8::1", 4001)],
            node_cert_sha256: fingerprint(),
        })
        .unwrap()
    }

    fn assert_rejected(bytes: &[u8]) {
        let error = decode_gs_endpoint(bytes).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{error}");
    }

    #[test]
    fn key_and_constants() {
        assert_eq!(gs_endpoint_key(7), "gs-endpoint:7");
        assert_eq!((GS_ENDPOINT_VERSION, GS_ENDPOINT_MAX_BYTES, GS_ENDPOINT_MAX_CANDIDATES), (1, 256, 4));
    }

    #[test]
    fn the_maximal_record_round_trips_in_111_bytes() {
        let endpoint = GsEndpoint {
            player_hosted: true,
            candidates: vec![
                v6("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", 65535),
                v6("2001:db8:ffff:ffff:ffff:ffff:ffff:fffe", 65534),
                v6("fe80::1", 1),
                v6("::1", 2),
            ],
            node_cert_sha256: [0xFF; 32],
        };
        let bytes = encode_gs_endpoint(&endpoint).unwrap();
        assert_eq!(bytes.len(), 3 + 4 * 19 + 32);
        assert_eq!(bytes.len(), 111);
        assert!(bytes.len() <= GS_ENDPOINT_MAX_BYTES);
        assert_eq!(decode_gs_endpoint(&bytes).unwrap(), endpoint);
    }

    #[test]
    fn mixed_families_and_the_player_hosted_flag_round_trip() {
        let endpoint = GsEndpoint {
            player_hosted: true,
            candidates: vec![v4(203, 0, 113, 9, 6112), v6("2001:db8::7", 6112), v4(10, 0, 0, 1, 1)],
            node_cert_sha256: fingerprint(),
        };
        let bytes = encode_gs_endpoint(&endpoint).unwrap();
        assert_eq!(&bytes[..3], &[1, GS_ENDPOINT_FLAG_PLAYER_HOSTED, 3]);
        assert_eq!(bytes[3], 4);
        assert_eq!(&bytes[4..8], &[203, 0, 113, 9]);
        assert!(bytes[8..20].iter().all(|&b| b == 0));
        assert_eq!(&bytes[20..22], &6112u16.to_be_bytes());
        assert_eq!(decode_gs_endpoint(&bytes).unwrap(), endpoint);
        let single = GsEndpoint { player_hosted: false, candidates: vec![v4(1, 2, 3, 4, 5)], node_cert_sha256: [0; 32] };
        assert_eq!(decode_gs_endpoint(&encode_gs_endpoint(&single).unwrap()).unwrap(), single);
    }

    #[test]
    fn malformed_records_are_rejected() {
        let good = sample();
        assert!(decode_gs_endpoint(&good).is_ok());
        assert_rejected(&[]);
        assert_rejected(&good[..2]);

        let mut bad = good.clone();
        bad[0] = 2;
        assert_rejected(&bad);
        bad[0] = 0;
        assert_rejected(&bad);

        for flag in 1..8 {
            let mut bad = good.clone();
            bad[1] |= 1 << flag;
            assert_rejected(&bad);
        }

        let mut bad = good.clone();
        bad[2] = 0;
        assert_rejected(&bad);
        bad[2] = 5;
        assert_rejected(&bad);
        bad[2] = 3;
        assert_rejected(&bad);

        let mut duplicate = good.clone();
        let first: Vec<u8> = duplicate[3..22].to_vec();
        duplicate[22..41].copy_from_slice(&first);
        assert_rejected(&duplicate);

        for family in [0, 1, 5, 7, 255] {
            let mut bad = good.clone();
            bad[3] = family;
            assert_rejected(&bad);
        }

        let mut tail = good.clone();
        tail[3 + 5] = 1;
        assert_rejected(&tail);
        let mut tail = good.clone();
        tail[3 + 16] = 1;
        assert_rejected(&tail);

        let mut mapped = good.clone();
        mapped[22] = 6;
        mapped[23..39].copy_from_slice(&Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0xc000, 0x0201).octets());
        assert_rejected(&mapped);

        let mut zero_port = good.clone();
        zero_port[20..22].copy_from_slice(&[0, 0]);
        assert_rejected(&zero_port);
        let mut zero_port = good.clone();
        zero_port[39..41].copy_from_slice(&[0, 0]);
        assert_rejected(&zero_port);

        assert_rejected(&good[..good.len() - 1]);
        assert_rejected(&good[..good.len() - 32]);

        let mut trailing = good.clone();
        trailing.push(0);
        assert_rejected(&trailing);

        let mut oversize = good.clone();
        oversize.resize(GS_ENDPOINT_MAX_BYTES + 1, 0);
        assert_rejected(&oversize);
    }

    #[test]
    fn ipv6_outside_the_v4_mapped_range_is_kept() {
        let endpoint = GsEndpoint {
            player_hosted: false,
            candidates: vec![v6("64:ff9b::c000:201", 9), v6("::c000:201", 10)],
            node_cert_sha256: [1; 32],
        };
        assert_eq!(decode_gs_endpoint(&encode_gs_endpoint(&endpoint).unwrap()).unwrap(), endpoint);
    }

    #[test]
    fn encoding_rejects_what_decoding_rejects() {
        let fp = [3; 32];
        let make = |candidates: Vec<SocketAddr>| GsEndpoint { player_hosted: false, candidates, node_cert_sha256: fp };
        let five: Vec<_> = (1..=5).map(|n| v4(10, 0, 0, n, 100)).collect();
        for candidates in [
            vec![],
            five,
            vec![v4(1, 1, 1, 1, 9), v4(1, 1, 1, 1, 9)],
            vec![v4(1, 1, 1, 1, 0)],
            vec![v6("2001:db8::1", 0)],
            vec![SocketAddr::new(IpAddr::V6(Ipv4Addr::new(192, 0, 2, 1).to_ipv6_mapped()), 80)],
            vec![SocketAddr::V6(std::net::SocketAddrV6::new("fe80::1".parse().unwrap(), 80, 0, 3))],
        ] {
            let error = encode_gs_endpoint(&make(candidates)).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{error}");
        }
        assert!(encode_gs_endpoint(&make(vec![v4(1, 1, 1, 1, 9), v4(1, 1, 1, 1, 10)])).is_ok());
    }

    #[test]
    fn the_heartbeat_record_is_unchanged() {
        let mut labels = b"v=test".to_vec();
        labels.resize(96, b'x');
        let record = GsRecord { ip: [10, 0, 0, 5], game_port: 4000, maxgame: 20, live: 3, full: 0, labels };
        let bytes = encode_gs_record(&record);
        assert_eq!(bytes.len(), 15 + 96);
        assert!(bytes.len() <= 111);
        assert_eq!(&bytes[..4], &[10, 0, 0, 5]);
        assert_eq!(&bytes[4..6], &4000u16.to_le_bytes());
        assert_eq!(decode_gs_record(&bytes).unwrap(), record);
    }
}
