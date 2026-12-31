//! `d2-node/1` control frames: `u16 type · u32 len (<= 64 KiB) · body`, little-endian, strict decode (spec §3.5, §R4, §R5).

use std::io::{Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

use d2_realm::{GsEndpoint, decode_gs_endpoint, encode_gs_endpoint};
use d2_tickets::{KeyState, PublicKeyEntry, SeatGrant, encode_node_id};

use crate::wire::{Reader, Writer, invalid, wire_enum};
use crate::{LINK_PROTOCOL_VERSION, LinkError, LinkResult, MAX_CONTROL_FRAME_LEN, ZERO_GROUP_ID};

const FRAME_HEADER_LEN: usize = 6;

/// The frame type codes; the high bit marks hub-to-node frames.
pub mod frame_type {
    pub const HELLO: u16 = 0x0001;
    pub const HEARTBEAT: u16 = 0x0002;
    pub const EVENTS: u16 = 0x0003;
    pub const REPLY: u16 = 0x0004;
    pub const SEAT_OFFER_ACK: u16 = 0x0005;
    pub const SEAT_TAKE: u16 = 0x0006;
    pub const GAME_OPEN: u16 = 0x0008;
    pub const GAME_CLOSED: u16 = 0x0009;
    pub const SOJ_ENROLL: u16 = 0x000A;
    pub const SOJ_POLL: u16 = 0x000B;
    pub const ENTITLEMENTS: u16 = 0x000C;
    pub const KEYS_ACK: u16 = 0x000D;
    pub const GOODBYE: u16 = 0x000E;
    pub const GAMES_SNAPSHOT: u16 = 0x000F;
    pub const GAME_ABORT: u16 = 0x0010;
    pub const SEAT_CLAIM: u16 = 0x0011;
    pub const SEAT_ABORT: u16 = 0x0012;
    pub const SEAT_TAKE_DEVICE: u16 = 0x0013;
    pub const WELCOME: u16 = 0x0081;
    pub const REFUSED: u16 = 0x0082;
    pub const HEARTBEAT_ACK: u16 = 0x0083;
    pub const REQUEST: u16 = 0x0084;
    pub const SEAT_OFFER: u16 = 0x0085;
    pub const SEAT_TAKE_ACK: u16 = 0x0086;
    pub const SAVE_RECEIPT: u16 = 0x0087;
    pub const LEASE_REVOKED: u16 = 0x0088;
    pub const SOJ_ANSWER: u16 = 0x0089;
    pub const KEYS_UPDATE: u16 = 0x008A;
    pub const DRAIN: u16 = 0x008B;
    pub const GOODBYE_ACK: u16 = 0x008C;
    pub const GAMES_VERDICT: u16 = 0x008F;
    pub const GAME_OPENED: u16 = 0x0090;
    pub const SEAT_CLAIM_ACK: u16 = 0x0091;
    pub const SEAT_ABORT_ACK: u16 = 0x0092;
    pub const PUNCH_HINT: u16 = 0x0093;
    pub const CLASSIC_SEAT_OFFER: u16 = 0x0094;
    pub const SEAT_END: u16 = 0x0095;
}

/// A bit of [`Hello::edition_mask`] that is no edition: the node takes `ClassicSeatOffer` and sends `SeatTakeDevice`.
/// Older hubs only test the mask against their own editions and so ignore it.
pub const EDITION_MASK_CLASSIC_SEATS: u16 = 0x8000;
/// Set in `Hello.edition_mask` by a node that takes class 7 classic seats; counts only with [`EDITION_MASK_CLASSIC_SEATS`].
pub const EDITION_MASK_CLASSIC_CLASS7: u16 = 0x4000;

/// The `Request.kind` the gateway uses to ask a node to create a game; the payload is a [`CreateGameRequest`].
pub const REQUEST_KIND_CREATE_GAME: u16 = 1;

wire_enum! {
    /// A node's view of one seat (§R4.5).
    pub enum LocalSeatState {
        Offered = 0,
        Admitting = 1,
        Attached = 2,
        PendingFinal = 3,
        Aborting = 4,
        Taking = 5,
    }
}

wire_enum! {
    pub enum WelcomeVerdictKind {
        Kept = 0,
        Lost = 1,
        ReleasedByFinal = 2,
    }
}

wire_enum! {
    pub enum HeartbeatVerdictKind {
        /// Also the `active` answer for a `Taking` seat.
        Renewed = 0,
        Revoked = 1,
        Expired = 2,
        Unknown = 3,
        ReleasedByFinal = 4,
        Admitting = 5,
    }
}

impl HeartbeatVerdictKind {
    /// The verdict a `Taking` seat gets once its take committed.
    pub const ACTIVE: Self = Self::Renewed;
}

wire_enum! {
    pub enum GameVerdictKind {
        Keep = 0,
        Abort = 1,
    }
}

wire_enum! {
    pub enum SeatClaimVerdict {
        Admitting = 0,
        Lost = 1,
    }
}

wire_enum! {
    pub enum SeatTakeVerdict {
        Active = 0,
        Lost = 1,
        IdentityMismatch = 2,
    }
}

wire_enum! {
    pub enum SaveOutcome {
        Committed = 0,
        DuplicateOfCommitted = 1,
        Stale = 2,
        Rejected = 3,
        Busy = 4,
    }
}

wire_enum! {
    pub enum SaveRejectReason {
        None = 0,
        Fenced = 1,
        Membership = 2,
        Order = 3,
        Shape = 4,
        Terminal = 5,
    }
}

fn check_node_id(node_id: &str) -> LinkResult<()> {
    match encode_node_id(node_id) {
        Ok(_) => Ok(()),
        Err(_) => invalid("node_id does not match [a-z0-9-]{1,15}"),
    }
}

fn check_nonzero(id: &[u8; 16], why: &'static str) -> LinkResult<()> {
    if *id == [0u8; 16] {
        invalid(why)
    } else {
        Ok(())
    }
}

fn check_local_id(local_id: u16) -> LinkResult<()> {
    if (1..=u16::MAX - 1).contains(&local_id) {
        Ok(())
    } else {
        invalid("local_id outside 1..=65534")
    }
}

fn check_final_fields(
    local: LocalSeatState,
    attached_mgen: u64,
    final_group_id: &[u8; 16],
) -> LinkResult<()> {
    if local == LocalSeatState::PendingFinal {
        if attached_mgen == 0 {
            return invalid("pending_final seat has attached_mgen zero");
        }
        if *final_group_id == ZERO_GROUP_ID {
            return invalid("pending_final seat has a zero final_group_id");
        }
    } else if *final_group_id != ZERO_GROUP_ID {
        return invalid("final_group_id is set on a seat that is not pending_final");
    }
    Ok(())
}

fn put_endpoint(w: &mut Writer, endpoint: &GsEndpoint) -> LinkResult<()> {
    let Ok(bytes) = encode_gs_endpoint(endpoint) else {
        return invalid("invalid gs endpoint");
    };
    w.u16(u16::try_from(bytes.len()).or_else(|_| invalid("gs endpoint too long"))?);
    w.raw(&bytes);
    Ok(())
}

fn get_endpoint(r: &mut Reader<'_>) -> LinkResult<GsEndpoint> {
    let len = usize::from(r.u16()?);
    match decode_gs_endpoint(r.take(len)?) {
        Ok(endpoint) => Ok(endpoint),
        Err(_) => invalid("invalid gs endpoint"),
    }
}

fn check_sockaddr(addr: SocketAddr) -> LinkResult<()> {
    if addr.port() == 0 {
        return invalid("socket address port is zero");
    }
    if matches!(addr, SocketAddr::V6(v6) if v6.ip().to_ipv4_mapped().is_some()) {
        return invalid("ipv4-mapped ipv6 address");
    }
    if matches!(addr, SocketAddr::V6(v6) if v6.flowinfo() != 0 || v6.scope_id() != 0) {
        return invalid("ipv6 flowinfo or scope_id is non-zero");
    }
    if addr.ip().is_unspecified() {
        return invalid("unspecified socket address");
    }
    if d2_transport::udp::validate_endpoint_ip(addr.ip()).is_err() {
        return invalid("non-unicast socket address");
    }
    Ok(())
}

fn put_sockaddr(w: &mut Writer, addr: SocketAddr) -> LinkResult<()> {
    check_sockaddr(addr)?;
    match addr {
        SocketAddr::V4(v4) => {
            w.u8(4);
            w.raw(&v4.ip().octets());
            w.u16(v4.port());
        }
        SocketAddr::V6(v6) => {
            w.u8(6);
            w.raw(&v6.ip().octets());
            w.u16(v6.port());
        }
    }
    Ok(())
}

fn get_sockaddr(r: &mut Reader<'_>) -> LinkResult<SocketAddr> {
    let addr = match r.u8()? {
        4 => {
            let ip = Ipv4Addr::from(r.array::<4>()?);
            let port = r.u16()?;
            SocketAddr::from((ip, port))
        }
        6 => {
            let ip = Ipv6Addr::from(r.array::<16>()?);
            let port = r.u16()?;
            SocketAddr::from((ip, port))
        }
        _ => return invalid("unknown socket address family"),
    };
    check_sockaddr(addr)?;
    Ok(addr)
}

fn put_keys(w: &mut Writer, keys: &[PublicKeyEntry]) -> LinkResult<()> {
    w.count16(keys.len())?;
    for key in keys {
        w.u8(key.key_id);
        w.raw(&key.verifying_key);
        w.u8(key.state.code());
    }
    Ok(())
}

fn get_keys(r: &mut Reader<'_>) -> LinkResult<Vec<PublicKeyEntry>> {
    let n = usize::from(r.u16()?);
    r.list(n, |r| {
        let key_id = r.u8()?;
        let verifying_key = r.array()?;
        let Some(state) = KeyState::from_code(r.u8()?) else {
            return invalid("unknown key state");
        };
        Ok(PublicKeyEntry {
            key_id,
            verifying_key,
            state,
        })
    })
}

/// A lease the node still holds when it (re)connects.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeldLease {
    pub lease_id: u64,
    pub lease_epoch: u64,
    pub last_acked_seq: u64,
    pub local: LocalSeatState,
    /// Zero means the seat never attached (§R5.5).
    pub attached_mgen: u64,
    /// Zero unless `local` is `PendingFinal`.
    pub final_group_id: [u8; 16],
}

impl HeldLease {
    fn check(&self) -> LinkResult<()> {
        check_final_fields(self.local, self.attached_mgen, &self.final_group_id)
    }

    fn put(&self, w: &mut Writer) -> LinkResult<()> {
        self.check()?;
        w.u64(self.lease_id);
        w.u64(self.lease_epoch);
        w.u64(self.last_acked_seq);
        w.u8(self.local.code());
        w.u64(self.attached_mgen);
        w.raw(&self.final_group_id);
        Ok(())
    }

    fn get(r: &mut Reader<'_>) -> LinkResult<Self> {
        let held = Self {
            lease_id: r.u64()?,
            lease_epoch: r.u64()?,
            last_acked_seq: r.u64()?,
            local: LocalSeatState::from_code(r.u8()?)?,
            attached_mgen: r.u64()?,
            final_group_id: r.array()?,
        };
        held.check()?;
        Ok(held)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hello {
    pub version: u16,
    pub node_id: String,
    pub build: String,
    pub protocol: u32,
    pub data_hash: [u8; 32],
    pub manifest: [u8; 32],
    /// Edition bits, [`EDITION_MASK_CLASSIC_SEATS`] and [`EDITION_MASK_CLASSIC_CLASS7`].
    pub edition_mask: u16,
    pub boot_id: [u8; 16],
    pub hello_nonce: [u8; 16],
    pub attempt_no: u32,
    /// All zero on a fresh boot.
    pub incarnation: [u8; 16],
    pub resume_gen: u64,
    pub max_seats: u16,
    pub endpoint: GsEndpoint,
    pub held: Vec<HeldLease>,
}

impl Hello {
    /// Whether the node announced the classic seat frames; without it the hub sends none.
    pub fn accepts_classic_seats(&self) -> bool {
        self.edition_mask & EDITION_MASK_CLASSIC_SEATS != 0
    }

    /// Whether the node also takes class 7 on its classic seats.
    pub fn accepts_classic_class7(&self) -> bool {
        self.accepts_classic_seats() && self.edition_mask & EDITION_MASK_CLASSIC_CLASS7 != 0
    }

    /// The edition bits alone.
    pub fn editions(&self) -> u16 {
        self.edition_mask & !(EDITION_MASK_CLASSIC_SEATS | EDITION_MASK_CLASSIC_CLASS7)
    }

    fn put(&self, w: &mut Writer) -> LinkResult<()> {
        if self.version != LINK_PROTOCOL_VERSION {
            return invalid("unsupported hello version");
        }
        check_node_id(&self.node_id)?;
        check_nonzero(&self.boot_id, "boot_id is zero")?;
        check_nonzero(&self.hello_nonce, "hello_nonce is zero")?;
        w.u16(self.version);
        w.str8(&self.node_id)?;
        w.str8(&self.build)?;
        w.u32(self.protocol);
        w.raw(&self.data_hash);
        w.raw(&self.manifest);
        w.u16(self.edition_mask);
        w.raw(&self.boot_id);
        w.raw(&self.hello_nonce);
        w.u32(self.attempt_no);
        w.raw(&self.incarnation);
        w.u64(self.resume_gen);
        w.u16(self.max_seats);
        put_endpoint(w, &self.endpoint)?;
        w.count16(self.held.len())?;
        self.held.iter().try_for_each(|held| held.put(w))
    }

    fn get(r: &mut Reader<'_>) -> LinkResult<Self> {
        let version = r.u16()?;
        if version != LINK_PROTOCOL_VERSION {
            return invalid("unsupported hello version");
        }
        let node_id = r.str8()?;
        check_node_id(&node_id)?;
        let build = r.str8()?;
        let protocol = r.u32()?;
        let data_hash = r.array()?;
        let manifest = r.array()?;
        let edition_mask = r.u16()?;
        let boot_id = r.array()?;
        let hello_nonce = r.array()?;
        check_nonzero(&boot_id, "boot_id is zero")?;
        check_nonzero(&hello_nonce, "hello_nonce is zero")?;
        let attempt_no = r.u32()?;
        let incarnation = r.array()?;
        let resume_gen = r.u64()?;
        let max_seats = r.u16()?;
        let endpoint = get_endpoint(r)?;
        let n = usize::from(r.u16()?);
        let held = r.list(n, HeldLease::get)?;
        Ok(Self {
            version,
            node_id,
            build,
            protocol,
            data_hash,
            manifest,
            edition_mask,
            boot_id,
            hello_nonce,
            attempt_no,
            incarnation,
            resume_gen,
            max_seats,
            endpoint,
            held,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WelcomeVerdict {
    pub lease_id: u64,
    pub verdict: WelcomeVerdictKind,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Welcome {
    pub hello_nonce: [u8; 16],
    pub attempt_no: u32,
    pub gen_: u64,
    pub incarnation: [u8; 16],
    pub hub_unix_ms: u64,
    pub heartbeat_ms: u32,
    pub ttl_ms: u32,
    pub margin_ms: u32,
    pub keys: Vec<PublicKeyEntry>,
    pub verdicts: Vec<WelcomeVerdict>,
    pub observed_addr: Option<SocketAddr>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refused {
    pub hello_nonce: [u8; 16],
    pub attempt_no: u32,
    pub code: u32,
    pub reason: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SnapshotSeat {
    pub lease_id: u64,
    pub lease_epoch: u64,
    pub local: LocalSeatState,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotGame {
    pub game_uid: u64,
    pub local_id: u16,
    pub mgen: u64,
    pub name: String,
    /// All zero for no password.
    pub password_digest: [u8; 32],
    pub difficulty: u8,
    pub game_flags: u32,
    pub creator_level: u8,
    pub level_difference: u8,
    pub max_players: u8,
    pub seats: Vec<SnapshotSeat>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GameVerdict {
    pub local_id: u16,
    pub game_uid: u64,
    pub verdict: GameVerdictKind,
}

/// A game the node opened for a gateway-reserved `game_uid`; it carries no password digest (§R4.9).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GameOpen {
    pub game_uid: u64,
    pub local_id: u16,
    pub mgen: u64,
    pub name: String,
    pub difficulty: u8,
    pub game_flags: u32,
    pub creator_level: u8,
    pub level_difference: u8,
    pub max_players: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeartbeatGame {
    pub game_uid: u64,
    pub mgen: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeartbeatSeat {
    pub lease_id: u64,
    pub lease_epoch: u64,
    /// Only `Attached`, `PendingFinal` and `Taking` are listed.
    pub local: LocalSeatState,
    pub attached_mgen: u64,
    pub final_group_id: [u8; 16],
}

impl HeartbeatSeat {
    fn check(&self) -> LinkResult<()> {
        if !matches!(
            self.local,
            LocalSeatState::Attached | LocalSeatState::PendingFinal | LocalSeatState::Taking
        ) {
            return invalid("heartbeat seat is not attached, pending_final or taking");
        }
        check_final_fields(self.local, self.attached_mgen, &self.final_group_id)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Heartbeat {
    pub hb_seq: u64,
    pub flags: u32,
    pub games: Vec<HeartbeatGame>,
    pub seats: Vec<HeartbeatSeat>,
    pub endpoint: GsEndpoint,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeartbeatVerdict {
    pub lease_id: u64,
    pub verdict: HeartbeatVerdictKind,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeartbeatAck {
    pub hb_seq: u64,
    pub hub_unix_ms: u64,
    pub granted_ttl_ms: u32,
    pub verdicts: Vec<HeartbeatVerdict>,
    pub observed_addr: Option<SocketAddr>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkEvent {
    pub kind: u16,
    pub payload: Vec<u8>,
}

/// The body of both `Request` and `Reply`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RpcBody {
    pub request_id: u64,
    pub kind: u16,
    pub payload: Vec<u8>,
}

/// The typed payload of a [`REQUEST_KIND_CREATE_GAME`] request; the password itself never crosses the link.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CreateGameRequest {
    pub game_uid: u64,
    pub name: String,
    pub difficulty: u8,
    pub game_flags: u32,
    pub creator_level: u8,
    pub level_difference: u8,
    pub max_players: u8,
    pub password_present: bool,
}

impl CreateGameRequest {
    pub fn encode_payload(&self) -> LinkResult<Vec<u8>> {
        let mut w = Writer::new();
        w.u64(self.game_uid);
        w.str8(&self.name)?;
        w.u8(self.difficulty);
        w.u32(self.game_flags);
        w.u8(self.creator_level);
        w.u8(self.level_difference);
        w.u8(self.max_players);
        w.bool(self.password_present);
        Ok(w.into_inner())
    }

    pub fn decode_payload(bytes: &[u8]) -> LinkResult<Self> {
        let mut r = Reader::new(bytes);
        let request = Self {
            game_uid: r.u64()?,
            name: r.str8()?,
            difficulty: r.u8()?,
            game_flags: r.u32()?,
            creator_level: r.u8()?,
            level_difference: r.u8()?,
            max_players: r.u8()?,
            password_present: r.bool()?,
        };
        r.finish()?;
        Ok(request)
    }
}

/// A seat the hub offers; the character image follows on a `D2SR` stream.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeatOffer {
    pub lease_id: u64,
    pub lease_epoch: u64,
    pub game_uid: u64,
    pub request_id: u16,
    pub offer_expires_hub_ms: u64,
    pub account_ref: [u8; 16],
    pub identity_ref: [u8; 16],
    pub account: String,
    pub character: String,
    pub edition: u8,
    pub mode_flags: u8,
    pub requires_stash: bool,
    pub ticket_nonce_hash: [u8; 32],
}

impl SeatOffer {
    fn put(&self, w: &mut Writer) -> LinkResult<()> {
        w.u64(self.lease_id);
        w.u64(self.lease_epoch);
        w.u64(self.game_uid);
        w.u16(self.request_id);
        w.u64(self.offer_expires_hub_ms);
        w.raw(&self.account_ref);
        w.raw(&self.identity_ref);
        w.str8(&self.account)?;
        w.str8(&self.character)?;
        w.u8(self.edition);
        w.u8(self.mode_flags);
        w.bool(self.requires_stash);
        w.raw(&self.ticket_nonce_hash);
        Ok(())
    }

    fn get(r: &mut Reader<'_>) -> LinkResult<Self> {
        Ok(Self {
            lease_id: r.u64()?,
            lease_epoch: r.u64()?,
            game_uid: r.u64()?,
            request_id: r.u16()?,
            offer_expires_hub_ms: r.u64()?,
            account_ref: r.array()?,
            identity_ref: r.array()?,
            account: r.str8()?,
            character: r.str8()?,
            edition: r.u8()?,
            mode_flags: r.u8()?,
            requires_stash: r.bool()?,
            ticket_nonce_hash: r.array()?,
        })
    }
}

/// A seat for a 1.14d client, with the same grant as in its v2 ticket. Only for a node that announced
/// [`EDITION_MASK_CLASSIC_SEATS`]; answered by `SeatOfferAck`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClassicSeatOffer {
    pub offer: SeatOffer,
    pub grant: SeatGrant,
}

/// The take of a seat that was proved with the session key of its grant (`device_key`). It carries no entitlements: a
/// classic seat has none.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SeatTakeDevice {
    pub lease_id: u64,
    pub lease_epoch: u64,
    pub attempt_id: [u8; 16],
    pub identity_ref: [u8; 16],
    pub device_key: [u8; 32],
    pub negotiated_manifest: [u8; 32],
}

wire_enum! {
    /// Why the hub wants a player gone ([`SeatEnd`]). Codes 1 and 2 were once other reasons and stay refused.
    pub enum SeatEndReason {
        AccountClosed = 3,
    }
}

/// The hub asks for one player to leave as if their connection had closed: the hero leaves the game, the node sends the
/// final save and that releases the lease. Unlike `LeaseRevoked` it costs no progress and the others play on.
/// Only for a lease that came by [`ClassicSeatOffer`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SeatEnd {
    pub lease_id: u64,
    pub lease_epoch: u64,
    pub reason: SeatEndReason,
}

/// Hub-to-node D7 UDP hole-punch hint keyed by `ticket_nonce_hash` (`SHA-256(ticket.nonce)`).
///
/// `Debug` redacts `ticket_nonce_hash` because it serves as the `D2PN` punch authentication key.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PunchHint {
    pub lease_id: u64,
    pub lease_epoch: u64,
    pub game_uid: u64,
    pub ticket_nonce_hash: [u8; 32],
    pub punch_peer: SocketAddr,
    pub punch_start_hub_ms: u64,
}

impl std::fmt::Debug for PunchHint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PunchHint")
            .field("lease_id", &self.lease_id)
            .field("lease_epoch", &self.lease_epoch)
            .field("game_uid", &self.game_uid)
            .field("ticket_nonce_hash", &"<redacted 32 bytes>")
            .field("punch_peer", &self.punch_peer)
            .field("punch_start_hub_ms", &self.punch_start_hub_ms)
            .finish()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SeatSaveRevision {
    pub lease_id: u64,
    pub save_seq: u64,
    pub char_rev: u64,
    pub stash_rev: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SaveReceipt {
    pub group_id: [u8; 16],
    pub outcome: SaveOutcome,
    pub reject_reason: SaveRejectReason,
    pub revisions: Vec<SeatSaveRevision>,
}

/// Every `d2-node/1` control frame. There is deliberately no `SeatLeft`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ControlFrame {
    Hello(Hello),
    Welcome(Welcome),
    Refused(Refused),
    GamesSnapshot {
        games: Vec<SnapshotGame>,
    },
    GamesVerdict {
        entries: Vec<GameVerdict>,
    },
    GameOpen(GameOpen),
    GameOpened {
        local_id: u16,
        game_uid: u64,
    },
    GameClosed {
        game_uid: u64,
    },
    GameAbort {
        game_uid: u64,
    },
    Heartbeat(Heartbeat),
    HeartbeatAck(HeartbeatAck),
    Events {
        events: Vec<LinkEvent>,
    },
    Request(RpcBody),
    Reply(RpcBody),
    SeatOffer(SeatOffer),
    ClassicSeatOffer(ClassicSeatOffer),
    SeatOfferAck {
        lease_id: u64,
        lease_epoch: u64,
        ok: bool,
    },
    SeatClaim {
        lease_id: u64,
        lease_epoch: u64,
        nonce: [u8; 16],
        attempt_id: [u8; 16],
    },
    SeatClaimAck {
        lease_id: u64,
        lease_epoch: u64,
        attempt_id: [u8; 16],
        verdict: SeatClaimVerdict,
    },
    SeatTake {
        lease_id: u64,
        lease_epoch: u64,
        attempt_id: [u8; 16],
        user_hash: [u8; 32],
        entitlements: u32,
        negotiated_manifest: [u8; 32],
    },
    /// As `SeatTake`, for a seat proved with a session key; answered by `SeatTakeAck`.
    SeatTakeDevice(SeatTakeDevice),
    SeatTakeAck {
        lease_id: u64,
        lease_epoch: u64,
        attempt_id: [u8; 16],
        verdict: SeatTakeVerdict,
    },
    SeatAbort {
        lease_id: u64,
        lease_epoch: u64,
        attempt_id: [u8; 16],
        reason: u8,
    },
    SeatAbortAck {
        lease_id: u64,
        lease_epoch: u64,
        attempt_id: [u8; 16],
        ok: bool,
    },
    PunchHint(PunchHint),
    SaveReceipt(SaveReceipt),
    SeatEnd(SeatEnd),
    LeaseRevoked {
        lease_id: u64,
        lease_epoch: u64,
        reason: u8,
    },
    SojEnroll {
        lease_id: u64,
        lease_epoch: u64,
        game_uid: u64,
        count: u32,
    },
    SojPoll {
        game_uid: u64,
        since_seq: u64,
    },
    SojAnswer {
        game_uid: u64,
        seq: u64,
        sold_total: u64,
        spawned: bool,
    },
    Entitlements {
        lease_id: u64,
        lease_epoch: u64,
        bits: u32,
    },
    KeysUpdate {
        keys: Vec<PublicKeyEntry>,
    },
    KeysAck {
        active_key_id: u8,
    },
    Drain {
        reason: u32,
        message: String,
    },
    Goodbye {
        reason: u8,
    },
    GoodbyeAck,
}

impl ControlFrame {
    pub fn frame_type(&self) -> u16 {
        use frame_type as t;
        match self {
            Self::Hello(_) => t::HELLO,
            Self::Welcome(_) => t::WELCOME,
            Self::Refused(_) => t::REFUSED,
            Self::GamesSnapshot { .. } => t::GAMES_SNAPSHOT,
            Self::GamesVerdict { .. } => t::GAMES_VERDICT,
            Self::GameOpen(_) => t::GAME_OPEN,
            Self::GameOpened { .. } => t::GAME_OPENED,
            Self::GameClosed { .. } => t::GAME_CLOSED,
            Self::GameAbort { .. } => t::GAME_ABORT,
            Self::Heartbeat(_) => t::HEARTBEAT,
            Self::HeartbeatAck(_) => t::HEARTBEAT_ACK,
            Self::Events { .. } => t::EVENTS,
            Self::Request(_) => t::REQUEST,
            Self::Reply(_) => t::REPLY,
            Self::SeatOffer(_) => t::SEAT_OFFER,
            Self::ClassicSeatOffer(_) => t::CLASSIC_SEAT_OFFER,
            Self::SeatOfferAck { .. } => t::SEAT_OFFER_ACK,
            Self::SeatClaim { .. } => t::SEAT_CLAIM,
            Self::SeatClaimAck { .. } => t::SEAT_CLAIM_ACK,
            Self::SeatTake { .. } => t::SEAT_TAKE,
            Self::SeatTakeDevice(_) => t::SEAT_TAKE_DEVICE,
            Self::SeatTakeAck { .. } => t::SEAT_TAKE_ACK,
            Self::SeatAbort { .. } => t::SEAT_ABORT,
            Self::SeatAbortAck { .. } => t::SEAT_ABORT_ACK,
            Self::PunchHint(_) => t::PUNCH_HINT,
            Self::SaveReceipt(_) => t::SAVE_RECEIPT,
            Self::LeaseRevoked { .. } => t::LEASE_REVOKED,
            Self::SeatEnd(_) => t::SEAT_END,
            Self::SojEnroll { .. } => t::SOJ_ENROLL,
            Self::SojPoll { .. } => t::SOJ_POLL,
            Self::SojAnswer { .. } => t::SOJ_ANSWER,
            Self::Entitlements { .. } => t::ENTITLEMENTS,
            Self::KeysUpdate { .. } => t::KEYS_UPDATE,
            Self::KeysAck { .. } => t::KEYS_ACK,
            Self::Drain { .. } => t::DRAIN,
            Self::Goodbye { .. } => t::GOODBYE,
            Self::GoodbyeAck => t::GOODBYE_ACK,
        }
    }

    fn put_body(&self, w: &mut Writer) -> LinkResult<()> {
        match self {
            Self::Hello(hello) => hello.put(w)?,
            Self::Welcome(m) => {
                w.raw(&m.hello_nonce);
                w.u32(m.attempt_no);
                w.u64(m.gen_);
                w.raw(&m.incarnation);
                w.u64(m.hub_unix_ms);
                w.u32(m.heartbeat_ms);
                w.u32(m.ttl_ms);
                w.u32(m.margin_ms);
                put_keys(w, &m.keys)?;
                w.count16(m.verdicts.len())?;
                for v in &m.verdicts {
                    w.u64(v.lease_id);
                    w.u8(v.verdict.code());
                }
                if let Some(addr) = m.observed_addr {
                    put_sockaddr(w, addr)?;
                }
            }
            Self::Refused(m) => {
                w.raw(&m.hello_nonce);
                w.u32(m.attempt_no);
                w.u32(m.code);
                w.str8(&m.reason)?;
            }
            Self::GamesSnapshot { games } => {
                w.count16(games.len())?;
                for g in games {
                    check_local_id(g.local_id)?;
                    w.u64(g.game_uid);
                    w.u16(g.local_id);
                    w.u64(g.mgen);
                    w.str8(&g.name)?;
                    w.raw(&g.password_digest);
                    w.u8(g.difficulty);
                    w.u32(g.game_flags);
                    w.u8(g.creator_level);
                    w.u8(g.level_difference);
                    w.u8(g.max_players);
                    w.count16(g.seats.len())?;
                    for s in &g.seats {
                        w.u64(s.lease_id);
                        w.u64(s.lease_epoch);
                        w.u8(s.local.code());
                    }
                }
            }
            Self::GamesVerdict { entries } => {
                w.count16(entries.len())?;
                for e in entries {
                    check_local_id(e.local_id)?;
                    w.u16(e.local_id);
                    w.u64(e.game_uid);
                    w.u8(e.verdict.code());
                }
            }
            Self::GameOpen(g) => {
                check_local_id(g.local_id)?;
                w.u64(g.game_uid);
                w.u16(g.local_id);
                w.u64(g.mgen);
                w.str8(&g.name)?;
                w.u8(g.difficulty);
                w.u32(g.game_flags);
                w.u8(g.creator_level);
                w.u8(g.level_difference);
                w.u8(g.max_players);
            }
            Self::GameOpened { local_id, game_uid } => {
                check_local_id(*local_id)?;
                w.u16(*local_id);
                w.u64(*game_uid);
            }
            Self::GameClosed { game_uid } | Self::GameAbort { game_uid } => w.u64(*game_uid),
            Self::Heartbeat(m) => {
                w.u64(m.hb_seq);
                w.u32(m.flags);
                w.count16(m.games.len())?;
                for g in &m.games {
                    w.u64(g.game_uid);
                    w.u64(g.mgen);
                }
                w.count16(m.seats.len())?;
                for s in &m.seats {
                    s.check()?;
                    w.u64(s.lease_id);
                    w.u64(s.lease_epoch);
                    w.u8(s.local.code());
                    w.u64(s.attached_mgen);
                    w.raw(&s.final_group_id);
                }
                put_endpoint(w, &m.endpoint)?;
            }
            Self::HeartbeatAck(m) => {
                w.u64(m.hb_seq);
                w.u64(m.hub_unix_ms);
                w.u32(m.granted_ttl_ms);
                w.count16(m.verdicts.len())?;
                for v in &m.verdicts {
                    w.u64(v.lease_id);
                    w.u8(v.verdict.code());
                }
                if let Some(addr) = m.observed_addr {
                    put_sockaddr(w, addr)?;
                }
            }
            Self::Events { events } => {
                w.count16(events.len())?;
                for e in events {
                    w.u16(e.kind);
                    w.bytes32(&e.payload, MAX_CONTROL_FRAME_LEN)?;
                }
            }
            Self::Request(m) | Self::Reply(m) => {
                w.u64(m.request_id);
                w.u16(m.kind);
                w.bytes32(&m.payload, MAX_CONTROL_FRAME_LEN)?;
            }
            Self::SeatOffer(m) => m.put(w)?,
            Self::ClassicSeatOffer(m) => {
                m.offer.put(w)?;
                w.raw(&m.grant.encode().or_else(|_| invalid("bad seat grant"))?);
            }
            Self::SeatOfferAck {
                lease_id,
                lease_epoch,
                ok,
            } => {
                w.u64(*lease_id);
                w.u64(*lease_epoch);
                w.bool(*ok);
            }
            Self::SeatClaim {
                lease_id,
                lease_epoch,
                nonce,
                attempt_id,
            } => {
                w.u64(*lease_id);
                w.u64(*lease_epoch);
                w.raw(nonce);
                w.raw(attempt_id);
            }
            Self::SeatClaimAck {
                lease_id,
                lease_epoch,
                attempt_id,
                verdict,
            } => {
                w.u64(*lease_id);
                w.u64(*lease_epoch);
                w.raw(attempt_id);
                w.u8(verdict.code());
            }
            Self::SeatTake {
                lease_id,
                lease_epoch,
                attempt_id,
                user_hash,
                entitlements,
                negotiated_manifest,
            } => {
                w.u64(*lease_id);
                w.u64(*lease_epoch);
                w.raw(attempt_id);
                w.raw(user_hash);
                w.u32(*entitlements);
                w.raw(negotiated_manifest);
            }
            Self::SeatTakeDevice(m) => {
                w.u64(m.lease_id);
                w.u64(m.lease_epoch);
                w.raw(&m.attempt_id);
                w.raw(&m.identity_ref);
                w.raw(&m.device_key);
                w.raw(&m.negotiated_manifest);
            }
            Self::SeatTakeAck {
                lease_id,
                lease_epoch,
                attempt_id,
                verdict,
            } => {
                w.u64(*lease_id);
                w.u64(*lease_epoch);
                w.raw(attempt_id);
                w.u8(verdict.code());
            }
            Self::SeatAbort {
                lease_id,
                lease_epoch,
                attempt_id,
                reason,
            } => {
                w.u64(*lease_id);
                w.u64(*lease_epoch);
                w.raw(attempt_id);
                w.u8(*reason);
            }
            Self::SeatAbortAck {
                lease_id,
                lease_epoch,
                attempt_id,
                ok,
            } => {
                w.u64(*lease_id);
                w.u64(*lease_epoch);
                w.raw(attempt_id);
                w.bool(*ok);
            }
            Self::PunchHint(m) => {
                w.u64(m.lease_id);
                w.u64(m.lease_epoch);
                w.u64(m.game_uid);
                w.raw(&m.ticket_nonce_hash);
                put_sockaddr(w, m.punch_peer)?;
                w.u64(m.punch_start_hub_ms);
            }
            Self::SaveReceipt(m) => {
                w.raw(&m.group_id);
                w.u8(m.outcome.code());
                w.u8(m.reject_reason.code());
                w.count16(m.revisions.len())?;
                for rev in &m.revisions {
                    w.u64(rev.lease_id);
                    w.u64(rev.save_seq);
                    w.u64(rev.char_rev);
                    match rev.stash_rev {
                        Some(stash_rev) => {
                            w.u8(1);
                            w.u64(stash_rev);
                        }
                        None => w.u8(0),
                    }
                }
            }
            Self::LeaseRevoked {
                lease_id,
                lease_epoch,
                reason,
            } => {
                w.u64(*lease_id);
                w.u64(*lease_epoch);
                w.u8(*reason);
            }
            Self::SeatEnd(m) => {
                w.u64(m.lease_id);
                w.u64(m.lease_epoch);
                w.u8(m.reason.code());
            }
            Self::SojEnroll {
                lease_id,
                lease_epoch,
                game_uid,
                count,
            } => {
                w.u64(*lease_id);
                w.u64(*lease_epoch);
                w.u64(*game_uid);
                w.u32(*count);
            }
            Self::SojPoll {
                game_uid,
                since_seq,
            } => {
                w.u64(*game_uid);
                w.u64(*since_seq);
            }
            Self::SojAnswer {
                game_uid,
                seq,
                sold_total,
                spawned,
            } => {
                w.u64(*game_uid);
                w.u64(*seq);
                w.u64(*sold_total);
                w.bool(*spawned);
            }
            Self::Entitlements {
                lease_id,
                lease_epoch,
                bits,
            } => {
                w.u64(*lease_id);
                w.u64(*lease_epoch);
                w.u32(*bits);
            }
            Self::KeysUpdate { keys } => put_keys(w, keys)?,
            Self::KeysAck { active_key_id } => w.u8(*active_key_id),
            Self::Drain { reason, message } => {
                w.u32(*reason);
                w.str8(message)?;
            }
            Self::Goodbye { reason } => w.u8(*reason),
            Self::GoodbyeAck => {}
        }
        Ok(())
    }

    fn get_body(ty: u16, r: &mut Reader<'_>) -> LinkResult<Self> {
        use frame_type as t;
        Ok(match ty {
            t::HELLO => Self::Hello(Hello::get(r)?),
            t::WELCOME => {
                let hello_nonce = r.array()?;
                let attempt_no = r.u32()?;
                let gen_ = r.u64()?;
                let incarnation = r.array()?;
                let hub_unix_ms = r.u64()?;
                let heartbeat_ms = r.u32()?;
                let ttl_ms = r.u32()?;
                let margin_ms = r.u32()?;
                let keys = get_keys(r)?;
                let n = usize::from(r.u16()?);
                let verdicts = r.list(n, |r| {
                    Ok(WelcomeVerdict {
                        lease_id: r.u64()?,
                        verdict: WelcomeVerdictKind::from_code(r.u8()?)?,
                    })
                })?;
                let observed_addr = if r.remaining() > 0 {
                    Some(get_sockaddr(r)?)
                } else {
                    None
                };
                Self::Welcome(Welcome {
                    hello_nonce,
                    attempt_no,
                    gen_,
                    incarnation,
                    hub_unix_ms,
                    heartbeat_ms,
                    ttl_ms,
                    margin_ms,
                    keys,
                    verdicts,
                    observed_addr,
                })
            }
            t::REFUSED => Self::Refused(Refused {
                hello_nonce: r.array()?,
                attempt_no: r.u32()?,
                code: r.u32()?,
                reason: r.str8()?,
            }),
            t::GAMES_SNAPSHOT => {
                let n = usize::from(r.u16()?);
                let games = r.list(n, |r| {
                    let game_uid = r.u64()?;
                    let local_id = r.u16()?;
                    check_local_id(local_id)?;
                    let mgen = r.u64()?;
                    let name = r.str8()?;
                    let password_digest = r.array()?;
                    let difficulty = r.u8()?;
                    let game_flags = r.u32()?;
                    let creator_level = r.u8()?;
                    let level_difference = r.u8()?;
                    let max_players = r.u8()?;
                    let seat_count = usize::from(r.u16()?);
                    let seats = r.list(seat_count, |r| {
                        Ok(SnapshotSeat {
                            lease_id: r.u64()?,
                            lease_epoch: r.u64()?,
                            local: LocalSeatState::from_code(r.u8()?)?,
                        })
                    })?;
                    Ok(SnapshotGame {
                        game_uid,
                        local_id,
                        mgen,
                        name,
                        password_digest,
                        difficulty,
                        game_flags,
                        creator_level,
                        level_difference,
                        max_players,
                        seats,
                    })
                })?;
                Self::GamesSnapshot { games }
            }
            t::GAMES_VERDICT => {
                let n = usize::from(r.u16()?);
                let entries = r.list(n, |r| {
                    let local_id = r.u16()?;
                    check_local_id(local_id)?;
                    Ok(GameVerdict {
                        local_id,
                        game_uid: r.u64()?,
                        verdict: GameVerdictKind::from_code(r.u8()?)?,
                    })
                })?;
                Self::GamesVerdict { entries }
            }
            t::GAME_OPEN => {
                let game_uid = r.u64()?;
                let local_id = r.u16()?;
                check_local_id(local_id)?;
                Self::GameOpen(GameOpen {
                    game_uid,
                    local_id,
                    mgen: r.u64()?,
                    name: r.str8()?,
                    difficulty: r.u8()?,
                    game_flags: r.u32()?,
                    creator_level: r.u8()?,
                    level_difference: r.u8()?,
                    max_players: r.u8()?,
                })
            }
            t::GAME_OPENED => {
                let local_id = r.u16()?;
                check_local_id(local_id)?;
                Self::GameOpened {
                    local_id,
                    game_uid: r.u64()?,
                }
            }
            t::GAME_CLOSED => Self::GameClosed { game_uid: r.u64()? },
            t::GAME_ABORT => Self::GameAbort { game_uid: r.u64()? },
            t::HEARTBEAT => {
                let hb_seq = r.u64()?;
                let flags = r.u32()?;
                let game_count = usize::from(r.u16()?);
                let games = r.list(game_count, |r| {
                    Ok(HeartbeatGame {
                        game_uid: r.u64()?,
                        mgen: r.u64()?,
                    })
                })?;
                let seat_count = usize::from(r.u16()?);
                let seats = r.list(seat_count, |r| {
                    let seat = HeartbeatSeat {
                        lease_id: r.u64()?,
                        lease_epoch: r.u64()?,
                        local: LocalSeatState::from_code(r.u8()?)?,
                        attached_mgen: r.u64()?,
                        final_group_id: r.array()?,
                    };
                    seat.check()?;
                    Ok(seat)
                })?;
                Self::Heartbeat(Heartbeat {
                    hb_seq,
                    flags,
                    games,
                    seats,
                    endpoint: get_endpoint(r)?,
                })
            }
            t::HEARTBEAT_ACK => {
                let hb_seq = r.u64()?;
                let hub_unix_ms = r.u64()?;
                let granted_ttl_ms = r.u32()?;
                let n = usize::from(r.u16()?);
                let verdicts = r.list(n, |r| {
                    Ok(HeartbeatVerdict {
                        lease_id: r.u64()?,
                        verdict: HeartbeatVerdictKind::from_code(r.u8()?)?,
                    })
                })?;
                let observed_addr = if r.remaining() > 0 {
                    Some(get_sockaddr(r)?)
                } else {
                    None
                };
                Self::HeartbeatAck(HeartbeatAck {
                    hb_seq,
                    hub_unix_ms,
                    granted_ttl_ms,
                    verdicts,
                    observed_addr,
                })
            }
            t::EVENTS => {
                let n = usize::from(r.u16()?);
                let events = r.list(n, |r| {
                    Ok(LinkEvent {
                        kind: r.u16()?,
                        payload: r.bytes32(MAX_CONTROL_FRAME_LEN)?.to_vec(),
                    })
                })?;
                Self::Events { events }
            }
            t::REQUEST | t::REPLY => {
                let body = RpcBody {
                    request_id: r.u64()?,
                    kind: r.u16()?,
                    payload: r.bytes32(MAX_CONTROL_FRAME_LEN)?.to_vec(),
                };
                if ty == t::REQUEST {
                    Self::Request(body)
                } else {
                    Self::Reply(body)
                }
            }
            t::SEAT_OFFER => Self::SeatOffer(SeatOffer::get(r)?),
            t::CLASSIC_SEAT_OFFER => Self::ClassicSeatOffer(ClassicSeatOffer {
                offer: SeatOffer::get(r)?,
                grant: SeatGrant::decode(&r.array()?).or_else(|_| invalid("bad seat grant"))?,
            }),
            t::SEAT_OFFER_ACK => Self::SeatOfferAck {
                lease_id: r.u64()?,
                lease_epoch: r.u64()?,
                ok: r.bool()?,
            },
            t::SEAT_CLAIM => Self::SeatClaim {
                lease_id: r.u64()?,
                lease_epoch: r.u64()?,
                nonce: r.array()?,
                attempt_id: r.array()?,
            },
            t::SEAT_CLAIM_ACK => Self::SeatClaimAck {
                lease_id: r.u64()?,
                lease_epoch: r.u64()?,
                attempt_id: r.array()?,
                verdict: SeatClaimVerdict::from_code(r.u8()?)?,
            },
            t::SEAT_TAKE => Self::SeatTake {
                lease_id: r.u64()?,
                lease_epoch: r.u64()?,
                attempt_id: r.array()?,
                user_hash: r.array()?,
                entitlements: r.u32()?,
                negotiated_manifest: r.array()?,
            },
            t::SEAT_TAKE_DEVICE => Self::SeatTakeDevice(SeatTakeDevice {
                lease_id: r.u64()?,
                lease_epoch: r.u64()?,
                attempt_id: r.array()?,
                identity_ref: r.array()?,
                device_key: r.array()?,
                negotiated_manifest: r.array()?,
            }),
            t::SEAT_TAKE_ACK => Self::SeatTakeAck {
                lease_id: r.u64()?,
                lease_epoch: r.u64()?,
                attempt_id: r.array()?,
                verdict: SeatTakeVerdict::from_code(r.u8()?)?,
            },
            t::SEAT_ABORT => Self::SeatAbort {
                lease_id: r.u64()?,
                lease_epoch: r.u64()?,
                attempt_id: r.array()?,
                reason: r.u8()?,
            },
            t::SEAT_ABORT_ACK => Self::SeatAbortAck {
                lease_id: r.u64()?,
                lease_epoch: r.u64()?,
                attempt_id: r.array()?,
                ok: r.bool()?,
            },
            t::PUNCH_HINT => Self::PunchHint(PunchHint {
                lease_id: r.u64()?,
                lease_epoch: r.u64()?,
                game_uid: r.u64()?,
                ticket_nonce_hash: r.array()?,
                punch_peer: get_sockaddr(r)?,
                punch_start_hub_ms: r.u64()?,
            }),
            t::SAVE_RECEIPT => {
                let group_id = r.array()?;
                let outcome = SaveOutcome::from_code(r.u8()?)?;
                let reject_reason = SaveRejectReason::from_code(r.u8()?)?;
                let n = usize::from(r.u16()?);
                let revisions = r.list(n, |r| {
                    let lease_id = r.u64()?;
                    let save_seq = r.u64()?;
                    let char_rev = r.u64()?;
                    let stash_rev = if r.bool()? { Some(r.u64()?) } else { None };
                    Ok(SeatSaveRevision {
                        lease_id,
                        save_seq,
                        char_rev,
                        stash_rev,
                    })
                })?;
                Self::SaveReceipt(SaveReceipt {
                    group_id,
                    outcome,
                    reject_reason,
                    revisions,
                })
            }
            t::LEASE_REVOKED => Self::LeaseRevoked {
                lease_id: r.u64()?,
                lease_epoch: r.u64()?,
                reason: r.u8()?,
            },
            t::SEAT_END => Self::SeatEnd(SeatEnd {
                lease_id: r.u64()?,
                lease_epoch: r.u64()?,
                reason: SeatEndReason::from_code(r.u8()?)?,
            }),
            t::SOJ_ENROLL => Self::SojEnroll {
                lease_id: r.u64()?,
                lease_epoch: r.u64()?,
                game_uid: r.u64()?,
                count: r.u32()?,
            },
            t::SOJ_POLL => Self::SojPoll {
                game_uid: r.u64()?,
                since_seq: r.u64()?,
            },
            t::SOJ_ANSWER => Self::SojAnswer {
                game_uid: r.u64()?,
                seq: r.u64()?,
                sold_total: r.u64()?,
                spawned: r.bool()?,
            },
            t::ENTITLEMENTS => Self::Entitlements {
                lease_id: r.u64()?,
                lease_epoch: r.u64()?,
                bits: r.u32()?,
            },
            t::KEYS_UPDATE => Self::KeysUpdate { keys: get_keys(r)? },
            t::KEYS_ACK => Self::KeysAck {
                active_key_id: r.u8()?,
            },
            t::DRAIN => Self::Drain {
                reason: r.u32()?,
                message: r.str8()?,
            },
            t::GOODBYE => Self::Goodbye { reason: r.u8()? },
            t::GOODBYE_ACK => Self::GoodbyeAck,
            _ => return invalid("unknown frame type"),
        })
    }

    fn decode_body(ty: u16, body: &[u8]) -> LinkResult<Self> {
        let mut r = Reader::new(body);
        let frame = Self::get_body(ty, &mut r)?;
        r.finish()?;
        Ok(frame)
    }

    /// The whole frame: header and body.
    pub fn encode(&self) -> LinkResult<Vec<u8>> {
        let mut body = Writer::new();
        self.put_body(&mut body)?;
        if body.len() > MAX_CONTROL_FRAME_LEN {
            return invalid("control frame body exceeds 64 KiB");
        }
        let len =
            u32::try_from(body.len()).or_else(|_| invalid("control frame body exceeds 64 KiB"))?;
        let mut out = Vec::with_capacity(FRAME_HEADER_LEN + body.len());
        out.extend_from_slice(&self.frame_type().to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&body.into_inner());
        Ok(out)
    }

    /// Decodes exactly one frame; truncated input and trailing bytes are both violations.
    pub fn decode(bytes: &[u8]) -> LinkResult<Self> {
        if bytes.len() < FRAME_HEADER_LEN {
            return invalid("truncated frame header");
        }
        let frame_type = u16::from_le_bytes([bytes[0], bytes[1]]);
        let len = usize::try_from(u32::from_le_bytes([bytes[2], bytes[3], bytes[4], bytes[5]]))
            .or_else(|_| invalid("control frame body exceeds 64 KiB"))?;
        if len > MAX_CONTROL_FRAME_LEN {
            return invalid("control frame body exceeds 64 KiB");
        }
        let body = &bytes[FRAME_HEADER_LEN..];
        if body.len() < len {
            return invalid("truncated frame body");
        }
        if body.len() > len {
            return invalid("trailing bytes after frame");
        }
        Self::decode_body(frame_type, body)
    }
}

/// Writes one frame. The caller flushes.
pub fn write_control_frame<W: Write>(writer: &mut W, frame: &ControlFrame) -> LinkResult<()> {
    writer.write_all(&frame.encode()?)?;
    Ok(())
}

/// Reads one frame. End of stream before a header is an `Io` error (the peer closed); a cut-off frame is a violation.
pub fn read_control_frame<R: Read>(reader: &mut R) -> LinkResult<ControlFrame> {
    let mut header = [0u8; FRAME_HEADER_LEN];
    reader.read_exact(&mut header)?;
    let frame_type = u16::from_le_bytes([header[0], header[1]]);
    let len = usize::try_from(u32::from_le_bytes([
        header[2], header[3], header[4], header[5],
    ]))
    .or_else(|_| invalid("control frame body exceeds 64 KiB"))?;
    if len > MAX_CONTROL_FRAME_LEN {
        return invalid("control frame body exceeds 64 KiB");
    }
    let mut body = vec![0u8; len];
    if let Err(err) = reader.read_exact(&mut body) {
        return Err(match err.kind() {
            std::io::ErrorKind::UnexpectedEof => LinkError::Protocol("truncated frame body"),
            _ => LinkError::Io(err),
        });
    }
    ControlFrame::decode_body(frame_type, &body)
}

#[cfg(test)]
mod tests {
    use d2_tickets::{Principal, SeatCapabilities, SeatProofKind, SessionKey};
    use sha2::Digest;

    use super::*;

    fn endpoint() -> GsEndpoint {
        GsEndpoint {
            player_hosted: false,
            candidates: vec![
                "203.0.113.7:4000".parse().unwrap(),
                "[2001:db8::7]:4000".parse().unwrap(),
            ],
            node_cert_sha256: [0x77; 32],
        }
    }

    const ALL_LOCAL: [LocalSeatState; 6] = [
        LocalSeatState::Offered,
        LocalSeatState::Admitting,
        LocalSeatState::Attached,
        LocalSeatState::PendingFinal,
        LocalSeatState::Aborting,
        LocalSeatState::Taking,
    ];

    fn held(local: LocalSeatState, n: u64) -> HeldLease {
        let pending = local == LocalSeatState::PendingFinal;
        HeldLease {
            lease_id: 100 + n,
            lease_epoch: 7,
            last_acked_seq: 3,
            local,
            attached_mgen: if matches!(local, LocalSeatState::Offered | LocalSeatState::Admitting) {
                0
            } else {
                4
            },
            final_group_id: if pending { [0xF1; 16] } else { [0; 16] },
        }
    }

    fn hello() -> Hello {
        Hello {
            version: 1,
            node_id: "node-a1".into(),
            build: "0.1.0-test".into(),
            protocol: 9,
            data_hash: [1; 32],
            manifest: [2; 32],
            edition_mask: 0b101,
            boot_id: [3; 16],
            hello_nonce: [4; 16],
            attempt_no: 12,
            incarnation: [5; 16],
            resume_gen: 77,
            max_seats: 16,
            endpoint: endpoint(),
            held: ALL_LOCAL
                .iter()
                .zip(0..)
                .map(|(l, n)| held(*l, n))
                .collect(),
        }
    }

    fn game_open() -> GameOpen {
        GameOpen {
            game_uid: 900,
            local_id: 5,
            mgen: 2,
            name: "game one".into(),
            difficulty: 2,
            game_flags: 0x1234,
            creator_level: 40,
            level_difference: 5,
            max_players: 8,
        }
    }

    fn older_samples() -> Vec<ControlFrame> {
        let keys = vec![
            PublicKeyEntry {
                key_id: 1,
                verifying_key: [9; 32],
                state: KeyState::Active,
            },
            PublicKeyEntry {
                key_id: 2,
                verifying_key: [8; 32],
                state: KeyState::Next,
            },
            PublicKeyEntry {
                key_id: 3,
                verifying_key: [7; 32],
                state: KeyState::Compromised,
            },
        ];
        vec![
            ControlFrame::Hello(hello()),
            ControlFrame::Hello(Hello {
                held: vec![],
                incarnation: [0; 16],
                resume_gen: 0,
                ..hello()
            }),
            ControlFrame::Welcome(Welcome {
                hello_nonce: [4; 16],
                attempt_no: 12,
                gen_: 78,
                incarnation: [5; 16],
                hub_unix_ms: 1_700_000_000_000,
                heartbeat_ms: 2_000,
                ttl_ms: 30_000,
                margin_ms: 5_000,
                keys: keys.clone(),
                verdicts: vec![
                    WelcomeVerdict {
                        lease_id: 1,
                        verdict: WelcomeVerdictKind::Kept,
                    },
                    WelcomeVerdict {
                        lease_id: 2,
                        verdict: WelcomeVerdictKind::Lost,
                    },
                    WelcomeVerdict {
                        lease_id: 3,
                        verdict: WelcomeVerdictKind::ReleasedByFinal,
                    },
                ],
                observed_addr: None,
            }),
            ControlFrame::Refused(Refused {
                hello_nonce: [4; 16],
                attempt_no: 12,
                code: 0x4C53_5550,
                reason: "superseded".into(),
            }),
            ControlFrame::GamesSnapshot {
                games: vec![
                    SnapshotGame {
                        game_uid: 900,
                        local_id: 5,
                        mgen: 2,
                        name: "passworded".into(),
                        password_digest: crate::game_password_digest(900, "secret"),
                        difficulty: 1,
                        game_flags: 3,
                        creator_level: 30,
                        level_difference: 2,
                        max_players: 4,
                        seats: ALL_LOCAL
                            .iter()
                            .zip(0..)
                            .map(|(l, n)| SnapshotSeat {
                                lease_id: n,
                                lease_epoch: 1,
                                local: *l,
                            })
                            .collect(),
                    },
                    SnapshotGame {
                        game_uid: 901,
                        local_id: 65_534,
                        mgen: 0,
                        name: String::new(),
                        password_digest: [0; 32],
                        difficulty: 0,
                        game_flags: 0,
                        creator_level: 1,
                        level_difference: 0,
                        max_players: 8,
                        seats: vec![],
                    },
                ],
            },
            ControlFrame::GamesVerdict {
                entries: vec![
                    GameVerdict {
                        local_id: 5,
                        game_uid: 900,
                        verdict: GameVerdictKind::Keep,
                    },
                    GameVerdict {
                        local_id: 6,
                        game_uid: 901,
                        verdict: GameVerdictKind::Abort,
                    },
                ],
            },
            ControlFrame::GameOpen(game_open()),
            ControlFrame::GameOpened {
                local_id: 5,
                game_uid: 900,
            },
            ControlFrame::GameClosed { game_uid: 900 },
            ControlFrame::GameAbort { game_uid: 900 },
            ControlFrame::Heartbeat(Heartbeat {
                hb_seq: 55,
                flags: 1,
                games: vec![HeartbeatGame {
                    game_uid: 900,
                    mgen: 2,
                }],
                seats: vec![
                    HeartbeatSeat {
                        lease_id: 1,
                        lease_epoch: 7,
                        local: LocalSeatState::Attached,
                        attached_mgen: 2,
                        final_group_id: [0; 16],
                    },
                    HeartbeatSeat {
                        lease_id: 2,
                        lease_epoch: 7,
                        local: LocalSeatState::PendingFinal,
                        attached_mgen: 2,
                        final_group_id: [0xA; 16],
                    },
                    HeartbeatSeat {
                        lease_id: 3,
                        lease_epoch: 7,
                        local: LocalSeatState::Taking,
                        attached_mgen: 0,
                        final_group_id: [0; 16],
                    },
                ],
                endpoint: endpoint(),
            }),
            ControlFrame::HeartbeatAck(HeartbeatAck {
                hb_seq: 55,
                hub_unix_ms: 1_700_000_001_000,
                granted_ttl_ms: 30_000,
                verdicts: [
                    HeartbeatVerdictKind::Renewed,
                    HeartbeatVerdictKind::Revoked,
                    HeartbeatVerdictKind::Expired,
                    HeartbeatVerdictKind::Unknown,
                    HeartbeatVerdictKind::ReleasedByFinal,
                    HeartbeatVerdictKind::Admitting,
                ]
                .into_iter()
                .zip(1..)
                .map(|(verdict, lease_id)| HeartbeatVerdict { lease_id, verdict })
                .collect(),
                observed_addr: None,
            }),
            ControlFrame::Events {
                events: vec![
                    LinkEvent {
                        kind: 3,
                        payload: vec![1, 2, 3],
                    },
                    LinkEvent {
                        kind: 4,
                        payload: vec![],
                    },
                ],
            },
            ControlFrame::Request(RpcBody {
                request_id: 9,
                kind: REQUEST_KIND_CREATE_GAME,
                payload: vec![0xAB; 40],
            }),
            ControlFrame::Reply(RpcBody {
                request_id: 9,
                kind: 1,
                payload: vec![],
            }),
            ControlFrame::SeatOffer(SeatOffer {
                lease_id: 11,
                lease_epoch: 3,
                game_uid: 900,
                request_id: 42,
                offer_expires_hub_ms: 1_700_000_030_000,
                account_ref: [1; 16],
                identity_ref: [2; 16],
                account: "acct".into(),
                character: "Hero".into(),
                edition: 1,
                mode_flags: 0b11,
                requires_stash: true,
                ticket_nonce_hash: [3; 32],
            }),
            ControlFrame::SeatOfferAck {
                lease_id: 11,
                lease_epoch: 3,
                ok: true,
            },
            ControlFrame::SeatOfferAck {
                lease_id: 11,
                lease_epoch: 3,
                ok: false,
            },
            ControlFrame::SeatClaim {
                lease_id: 11,
                lease_epoch: 3,
                nonce: [5; 16],
                attempt_id: [6; 16],
            },
            ControlFrame::SeatClaimAck {
                lease_id: 11,
                lease_epoch: 3,
                attempt_id: [6; 16],
                verdict: SeatClaimVerdict::Admitting,
            },
            ControlFrame::SeatClaimAck {
                lease_id: 11,
                lease_epoch: 3,
                attempt_id: [6; 16],
                verdict: SeatClaimVerdict::Lost,
            },
            ControlFrame::SeatTake {
                lease_id: 11,
                lease_epoch: 3,
                attempt_id: [6; 16],
                user_hash: [7; 32],
                entitlements: 0b1,
                negotiated_manifest: [8; 32],
            },
            ControlFrame::SeatTakeAck {
                lease_id: 11,
                lease_epoch: 3,
                attempt_id: [6; 16],
                verdict: SeatTakeVerdict::Active,
            },
            ControlFrame::SeatTakeAck {
                lease_id: 11,
                lease_epoch: 3,
                attempt_id: [6; 16],
                verdict: SeatTakeVerdict::Lost,
            },
            ControlFrame::SeatTakeAck {
                lease_id: 11,
                lease_epoch: 3,
                attempt_id: [6; 16],
                verdict: SeatTakeVerdict::IdentityMismatch,
            },
            ControlFrame::SeatAbort {
                lease_id: 11,
                lease_epoch: 3,
                attempt_id: [6; 16],
                reason: 2,
            },
            ControlFrame::SeatAbortAck {
                lease_id: 11,
                lease_epoch: 3,
                attempt_id: [6; 16],
                ok: true,
            },
            ControlFrame::LeaseRevoked {
                lease_id: 11,
                lease_epoch: 3,
                reason: 4,
            },
            ControlFrame::SojEnroll {
                lease_id: 11,
                lease_epoch: 3,
                game_uid: 900,
                count: 2,
            },
            ControlFrame::SojPoll {
                game_uid: 900,
                since_seq: 5,
            },
            ControlFrame::SojAnswer {
                game_uid: 900,
                seq: 6,
                sold_total: 12,
                spawned: true,
            },
            ControlFrame::SojAnswer {
                game_uid: 900,
                seq: 6,
                sold_total: 12,
                spawned: false,
            },
            ControlFrame::Entitlements {
                lease_id: 11,
                lease_epoch: 3,
                bits: 0b11,
            },
            ControlFrame::KeysUpdate { keys },
            ControlFrame::KeysAck { active_key_id: 1 },
            ControlFrame::Drain {
                reason: 3,
                message: "restarting".into(),
            },
            ControlFrame::Goodbye { reason: 1 },
            ControlFrame::GoodbyeAck,
            ControlFrame::Welcome(Welcome {
                hello_nonce: [4; 16],
                attempt_no: 12,
                gen_: 78,
                incarnation: [5; 16],
                hub_unix_ms: 1_700_000_000_000,
                heartbeat_ms: 2_000,
                ttl_ms: 30_000,
                margin_ms: 5_000,
                keys: vec![],
                verdicts: vec![],
                observed_addr: Some("203.0.113.9:40123".parse().unwrap()),
            }),
            ControlFrame::HeartbeatAck(HeartbeatAck {
                hb_seq: 56,
                hub_unix_ms: 1_700_000_002_000,
                granted_ttl_ms: 30_000,
                verdicts: vec![],
                observed_addr: Some("[2001:db8::9]:40123".parse().unwrap()),
            }),
            ControlFrame::PunchHint(PunchHint {
                lease_id: 11,
                lease_epoch: 3,
                game_uid: 900,
                ticket_nonce_hash: [0x5A; 32],
                punch_peer: "198.51.100.42:51820".parse().unwrap(),
                punch_start_hub_ms: 1_700_000_005_000,
            }),
            ControlFrame::PunchHint(PunchHint {
                lease_id: 12,
                lease_epoch: 4,
                game_uid: 901,
                ticket_nonce_hash: [0xA5; 32],
                punch_peer: "[2001:db8::42]:51820".parse().unwrap(),
                punch_start_hub_ms: 1_700_000_006_000,
            }),
        ]
        .into_iter()
        .chain(save_receipts())
        .collect()
    }

    fn grant() -> SeatGrant {
        SeatGrant {
            principal: Principal::Classic,
            proof: SeatProofKind::SessionKey(SessionKey::from_seed(&[9; 32]).public()),
            capabilities: SeatCapabilities::classic(0x6e),
            entitlements: 0,
        }
    }

    fn offer() -> SeatOffer {
        older_samples()
            .into_iter()
            .find_map(|frame| match frame {
                ControlFrame::SeatOffer(offer) => Some(offer),
                _ => None,
            })
            .unwrap()
    }

    fn classic_offer() -> ControlFrame {
        ControlFrame::ClassicSeatOffer(ClassicSeatOffer {
            offer: offer(),
            grant: grant(),
        })
    }

    fn device_take() -> SeatTakeDevice {
        SeatTakeDevice {
            lease_id: 11,
            lease_epoch: 3,
            attempt_id: [6; 16],
            identity_ref: [2; 16],
            device_key: SessionKey::from_seed(&[9; 32]).public(),
            negotiated_manifest: [8; 32],
        }
    }

    fn seat_end() -> ControlFrame {
        ControlFrame::SeatEnd(SeatEnd {
            lease_id: 11,
            lease_epoch: 3,
            reason: SeatEndReason::AccountClosed,
        })
    }

    fn samples() -> Vec<ControlFrame> {
        let mut frames = older_samples();
        frames.push(classic_offer());
        frames.push(ControlFrame::SeatTakeDevice(device_take()));
        frames.push(seat_end());
        frames
    }

    fn save_receipts() -> Vec<ControlFrame> {
        let outcomes = [
            (SaveOutcome::Committed, SaveRejectReason::None),
            (SaveOutcome::DuplicateOfCommitted, SaveRejectReason::None),
            (SaveOutcome::Stale, SaveRejectReason::None),
            (SaveOutcome::Rejected, SaveRejectReason::Fenced),
            (SaveOutcome::Rejected, SaveRejectReason::Membership),
            (SaveOutcome::Rejected, SaveRejectReason::Order),
            (SaveOutcome::Rejected, SaveRejectReason::Shape),
            (SaveOutcome::Rejected, SaveRejectReason::Terminal),
            (SaveOutcome::Busy, SaveRejectReason::None),
        ];
        outcomes
            .into_iter()
            .map(|(outcome, reject_reason)| {
                ControlFrame::SaveReceipt(SaveReceipt {
                    group_id: [0xD; 16],
                    outcome,
                    reject_reason,
                    revisions: vec![
                        SeatSaveRevision {
                            lease_id: 1,
                            save_seq: 2,
                            char_rev: 3,
                            stash_rev: None,
                        },
                        SeatSaveRevision {
                            lease_id: 2,
                            save_seq: 5,
                            char_rev: 6,
                            stash_rev: Some(7),
                        },
                    ],
                })
            })
            .collect()
    }

    fn is_protocol<T: std::fmt::Debug>(r: LinkResult<T>) -> bool {
        matches!(r, Err(LinkError::Protocol(_)))
    }

    fn envelope(frame_type: u16, body: &[u8]) -> Vec<u8> {
        let mut out = frame_type.to_le_bytes().to_vec();
        out.extend_from_slice(&u32::try_from(body.len()).unwrap().to_le_bytes());
        out.extend_from_slice(body);
        out
    }

    /// The digest was taken before the classic seat frames existed.
    #[test]
    fn older_frames_keep_their_bytes() {
        let mut digest = sha2::Sha256::new();
        for frame in older_samples() {
            digest.update(frame.encode().unwrap());
        }
        let digest: String = digest
            .finalize()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(
            digest,
            "f761931d1077971fb92f8de04ccfa140190fb0fd3d1e58ff33ac5dfae709fe39"
        );
    }

    #[test]
    fn a_classic_offer_is_a_seat_offer_and_the_grant() {
        let plain = ControlFrame::SeatOffer(offer()).encode().unwrap();
        let classic = classic_offer().encode().unwrap();
        assert_eq!(classic[..2], [0x94, 0]);
        let body = [&plain[FRAME_HEADER_LEN..], &grant().encode().unwrap()].concat();
        assert_eq!(classic, envelope(0x0094, &body));
        // Without its grant it is no classic offer, and with one it is no plain offer.
        assert!(is_protocol(ControlFrame::decode(&envelope(
            0x0094,
            &plain[FRAME_HEADER_LEN..]
        ))));
        assert!(is_protocol(ControlFrame::decode(&envelope(0x0085, &body))));
    }

    #[test]
    fn a_classic_offer_with_a_forged_grant_is_refused() {
        let good = classic_offer().encode().unwrap();
        let at = good.len() - d2_tickets::SEAT_GRANT_LEN;
        // Unknown and old principals and proofs, reserved, no classic seat, unknown channel, entitlements.
        for (offset, value) in [
            (0, 1),
            (0, 3),
            (1, 1),
            (1, 3),
            (2, 1),
            (4, 0),
            (9, 1),
            (12, 1),
        ] {
            let mut bad = good.clone();
            bad[at + offset] = value;
            assert!(
                is_protocol(ControlFrame::decode(&bad)),
                "byte {offset} = {value}"
            );
        }
        let mut no_key = good;
        no_key[at + 16..].fill(0);
        assert!(is_protocol(ControlFrame::decode(&no_key)));
        let frame = ControlFrame::ClassicSeatOffer(ClassicSeatOffer {
            offer: offer(),
            grant: SeatGrant {
                entitlements: 1,
                ..grant()
            },
        });
        assert!(is_protocol(frame.encode()));
    }

    #[test]
    fn a_device_take_has_the_documented_layout() {
        let take = device_take();
        let mut body = 11u64.to_le_bytes().to_vec();
        body.extend_from_slice(&3u64.to_le_bytes());
        body.extend_from_slice(&[6; 16]);
        body.extend_from_slice(&[2; 16]);
        body.extend_from_slice(&take.device_key);
        body.extend_from_slice(&[8; 32]);
        assert_eq!(body.len(), 112);
        assert_eq!(
            ControlFrame::SeatTakeDevice(take).encode().unwrap(),
            envelope(0x0013, &body)
        );
    }

    #[test]
    fn a_seat_end_has_the_documented_layout_and_known_reasons() {
        let mut body = [11u64.to_le_bytes(), 3u64.to_le_bytes()].concat();
        body.push(3);
        assert_eq!(seat_end().encode().unwrap(), envelope(0x0095, &body));
        for reason in [0, 1, 2, 4, 0xFF] {
            body[16] = reason;
            assert!(is_protocol(ControlFrame::decode(&envelope(0x0095, &body))));
        }
    }

    #[test]
    fn the_classic_announcement_is_no_edition() {
        let Some(ControlFrame::Hello(mut hello)) = older_samples()
            .into_iter()
            .find(|frame| matches!(frame, ControlFrame::Hello(_)))
        else {
            panic!("no hello sample");
        };
        assert!(!hello.accepts_classic_seats());
        let editions = hello.edition_mask;
        assert_eq!(hello.editions(), editions);
        hello.edition_mask |= EDITION_MASK_CLASSIC_SEATS;
        assert!(hello.accepts_classic_seats());
        assert_eq!(hello.editions(), editions);
        assert!(!hello.accepts_classic_class7());
        hello.edition_mask = editions | EDITION_MASK_CLASSIC_CLASS7;
        assert!(!hello.accepts_classic_class7());
        assert!(!hello.accepts_classic_seats());
        assert_eq!(hello.editions(), editions);
        hello.edition_mask = editions | 0xC000;
        assert!(hello.accepts_classic_class7());
        assert!(hello.accepts_classic_seats());
        assert_eq!(hello.editions(), editions);
        let bytes = ControlFrame::Hello(hello.clone()).encode().unwrap();
        assert_eq!(
            ControlFrame::decode(&bytes).unwrap(),
            ControlFrame::Hello(hello)
        );
    }

    #[test]
    fn every_frame_round_trips_through_bytes_and_streams() {
        let frames = samples();
        let mut seen = std::collections::BTreeSet::new();
        let mut stream = Vec::new();
        for frame in &frames {
            let bytes = frame.encode().unwrap();
            assert_eq!(u16::from_le_bytes([bytes[0], bytes[1]]), frame.frame_type());
            assert_eq!(&ControlFrame::decode(&bytes).unwrap(), frame, "{frame:?}");
            seen.insert(frame.frame_type());
            write_control_frame(&mut stream, frame).unwrap();
        }
        assert_eq!(seen.len(), 37, "one distinct type per frame");
        let mut cursor = std::io::Cursor::new(stream);
        for frame in &frames {
            assert_eq!(&read_control_frame(&mut cursor).unwrap(), frame);
        }
        assert!(matches!(
            read_control_frame(&mut cursor),
            Err(LinkError::Io(_))
        ));
    }

    #[test]
    fn every_truncation_and_trailing_byte_of_every_frame_is_refused() {
        for frame in samples() {
            let bytes = frame.encode().unwrap();
            for cut in 0..bytes.len() {
                assert!(
                    is_protocol(ControlFrame::decode(&bytes[..cut])),
                    "{frame:?} cut {cut}"
                );
            }
            let mut extra = bytes.clone();
            extra.push(0);
            assert!(
                is_protocol(ControlFrame::decode(&extra)),
                "{frame:?} trailing"
            );
            // The body's declared length covers a stray byte: trailing bytes inside the body.
            let mut padded = bytes[FRAME_HEADER_LEN..].to_vec();
            padded.push(0);
            assert!(
                is_protocol(ControlFrame::decode(&envelope(frame.frame_type(), &padded))),
                "{frame:?} padded"
            );
            // A body one byte short.
            if bytes.len() > FRAME_HEADER_LEN {
                let short = &bytes[FRAME_HEADER_LEN..bytes.len() - 1];
                assert!(
                    is_protocol(ControlFrame::decode(&envelope(frame.frame_type(), short))),
                    "{frame:?} short"
                );
            }
        }
    }

    #[test]
    fn unknown_types_and_oversize_frames_are_refused() {
        for t in [
            0x0000u16, 0x0007, 0x0013, 0x0080, 0x008D, 0x008E, 0x0094, 0x0095, 0x0096, 0xFFFF,
        ] {
            assert!(
                is_protocol(ControlFrame::decode(&envelope(t, &[]))),
                "type {t:#x}"
            );
        }
        let mut oversize = 0x000Eu16.to_le_bytes().to_vec();
        oversize.extend_from_slice(
            &u32::try_from(MAX_CONTROL_FRAME_LEN + 1)
                .unwrap()
                .to_le_bytes(),
        );
        oversize.resize(FRAME_HEADER_LEN + MAX_CONTROL_FRAME_LEN + 1, 0);
        assert!(is_protocol(ControlFrame::decode(&oversize)));
        assert!(is_protocol(read_control_frame(&mut std::io::Cursor::new(
            oversize[..FRAME_HEADER_LEN].to_vec()
        ))));
        let mut huge = 0x000Eu16.to_le_bytes().to_vec();
        huge.extend_from_slice(&u32::MAX.to_le_bytes());
        assert!(is_protocol(ControlFrame::decode(&huge)));
        let too_big = ControlFrame::Request(RpcBody {
            request_id: 1,
            kind: 1,
            payload: vec![0; MAX_CONTROL_FRAME_LEN],
        });
        assert!(is_protocol(too_big.encode()));
        let fits = ControlFrame::Request(RpcBody {
            request_id: 1,
            kind: 1,
            payload: vec![0; MAX_CONTROL_FRAME_LEN - 14],
        });
        let bytes = fits.encode().unwrap();
        assert_eq!(bytes.len(), FRAME_HEADER_LEN + MAX_CONTROL_FRAME_LEN);
        assert_eq!(ControlFrame::decode(&bytes).unwrap(), fits);
        // A cut-off body on a stream is a violation; a clean end of stream is an I/O error.
        let bytes = ControlFrame::GameClosed { game_uid: 1 }.encode().unwrap();
        assert!(is_protocol(read_control_frame(&mut std::io::Cursor::new(
            bytes[..bytes.len() - 1].to_vec()
        ))));
        assert!(matches!(
            read_control_frame(&mut std::io::Cursor::new(Vec::new())),
            Err(LinkError::Io(_))
        ));
    }

    #[test]
    fn bool_bytes_above_one_and_unknown_discriminants_are_refused() {
        let ok = ControlFrame::SeatOfferAck {
            lease_id: 1,
            lease_epoch: 2,
            ok: true,
        }
        .encode()
        .unwrap();
        for bad in [2u8, 0x80, 0xFF] {
            let mut bytes = ok.clone();
            *bytes.last_mut().unwrap() = bad;
            assert!(is_protocol(ControlFrame::decode(&bytes)), "ack bool {bad}");
        }
        let abort_ack = ControlFrame::SeatAbortAck {
            lease_id: 1,
            lease_epoch: 2,
            attempt_id: [1; 16],
            ok: false,
        }
        .encode()
        .unwrap();
        let mut bytes = abort_ack;
        *bytes.last_mut().unwrap() = 2;
        assert!(is_protocol(ControlFrame::decode(&bytes)));
        let soj = ControlFrame::SojAnswer {
            game_uid: 1,
            seq: 2,
            sold_total: 3,
            spawned: true,
        }
        .encode()
        .unwrap();
        let mut bytes = soj;
        *bytes.last_mut().unwrap() = 7;
        assert!(is_protocol(ControlFrame::decode(&bytes)));
        let offer = samples()
            .into_iter()
            .find(|f| matches!(f, ControlFrame::SeatOffer(_)))
            .unwrap()
            .encode()
            .unwrap();
        let requires_stash = offer.len() - 32 - 1;
        let mut bytes = offer;
        bytes[requires_stash] = 2;
        assert!(is_protocol(ControlFrame::decode(&bytes)));
        let create = CreateGameRequest {
            game_uid: 1,
            name: "g".into(),
            difficulty: 0,
            game_flags: 0,
            creator_level: 1,
            level_difference: 0,
            max_players: 8,
            password_present: true,
        };
        let mut payload = create.encode_payload().unwrap();
        assert_eq!(CreateGameRequest::decode_payload(&payload).unwrap(), create);
        *payload.last_mut().unwrap() = 2;
        assert!(is_protocol(CreateGameRequest::decode_payload(&payload)));
        payload.truncate(payload.len() - 1);
        assert!(is_protocol(CreateGameRequest::decode_payload(&payload)));
        let mut trailing = create.encode_payload().unwrap();
        trailing.push(0);
        assert!(is_protocol(CreateGameRequest::decode_payload(&trailing)));
        // Enum discriminants.
        let mut take_ack = ControlFrame::SeatTakeAck {
            lease_id: 1,
            lease_epoch: 2,
            attempt_id: [1; 16],
            verdict: SeatTakeVerdict::Active,
        }
        .encode()
        .unwrap();
        *take_ack.last_mut().unwrap() = 3;
        assert!(is_protocol(ControlFrame::decode(&take_ack)));
        let mut verdict = ControlFrame::HeartbeatAck(HeartbeatAck {
            hb_seq: 1,
            hub_unix_ms: 2,
            granted_ttl_ms: 3,
            verdicts: vec![HeartbeatVerdict {
                lease_id: 1,
                verdict: HeartbeatVerdictKind::Renewed,
            }],
            observed_addr: None,
        })
        .encode()
        .unwrap();
        *verdict.last_mut().unwrap() = 6;
        assert!(is_protocol(ControlFrame::decode(&verdict)));
        assert!(LocalSeatState::from_code(6).is_err());
        assert!(WelcomeVerdictKind::from_code(3).is_err());
        assert!(GameVerdictKind::from_code(2).is_err());
        assert!(SeatClaimVerdict::from_code(2).is_err());
        assert!(SaveOutcome::from_code(5).is_err());
        assert!(SaveRejectReason::from_code(6).is_err());
        assert_eq!(HeartbeatVerdictKind::ACTIVE.code(), 0);
    }

    #[test]
    fn enum_discriminants_match_the_spec() {
        let local: Vec<u8> = ALL_LOCAL.iter().map(|s| s.code()).collect();
        assert_eq!(local, [0, 1, 2, 3, 4, 5]);
        assert_eq!(HeartbeatVerdictKind::Admitting.code(), 5);
        assert_eq!(HeartbeatVerdictKind::ReleasedByFinal.code(), 4);
        assert_eq!(WelcomeVerdictKind::ReleasedByFinal.code(), 2);
        assert_eq!(SeatTakeVerdict::IdentityMismatch.code(), 2);
        assert_eq!(SaveOutcome::Busy.code(), 4);
        assert_eq!(SaveRejectReason::Terminal.code(), 5);
    }

    fn patch_last_held(frame: &ControlFrame, edit: impl Fn(&mut [u8])) -> Vec<u8> {
        let mut bytes = frame.encode().unwrap();
        let n = bytes.len();
        edit(&mut bytes[n - 49..]);
        bytes
    }

    #[test]
    fn hello_held_entries_obey_the_pending_final_rules() {
        let pending = held(LocalSeatState::PendingFinal, 0);
        let frame = ControlFrame::Hello(Hello {
            held: vec![pending],
            ..hello()
        });
        assert!(ControlFrame::decode(&frame.encode().unwrap()).is_ok());
        let zero_mgen = patch_last_held(&frame, |e| e[25..33].fill(0));
        assert!(is_protocol(ControlFrame::decode(&zero_mgen)));
        let zero_final = patch_last_held(&frame, |e| e[33..49].fill(0));
        assert!(is_protocol(ControlFrame::decode(&zero_final)));
        let attached = ControlFrame::Hello(Hello {
            held: vec![held(LocalSeatState::Attached, 0)],
            ..hello()
        });
        let stray_final = patch_last_held(&attached, |e| e[33] = 1);
        assert!(is_protocol(ControlFrame::decode(&stray_final)));
        let bad_state = patch_last_held(&attached, |e| e[24] = 9);
        assert!(is_protocol(ControlFrame::decode(&bad_state)));
        for bad in [
            HeldLease {
                attached_mgen: 0,
                ..pending
            },
            HeldLease {
                final_group_id: [0; 16],
                ..pending
            },
            HeldLease {
                final_group_id: [1; 16],
                ..held(LocalSeatState::Taking, 0)
            },
            HeldLease {
                final_group_id: [1; 16],
                ..held(LocalSeatState::Offered, 0)
            },
        ] {
            assert!(
                is_protocol(
                    ControlFrame::Hello(Hello {
                        held: vec![bad],
                        ..hello()
                    })
                    .encode()
                ),
                "{bad:?}"
            );
        }
        for state in ALL_LOCAL {
            let frame = ControlFrame::Hello(Hello {
                held: vec![held(state, 0)],
                ..hello()
            });
            assert_eq!(
                ControlFrame::decode(&frame.encode().unwrap()).unwrap(),
                frame
            );
        }
    }

    #[test]
    fn hello_identity_fields_are_validated() {
        for bad in [
            Hello {
                version: 2,
                ..hello()
            },
            Hello {
                node_id: "Node".into(),
                ..hello()
            },
            Hello {
                node_id: String::new(),
                ..hello()
            },
            Hello {
                node_id: "a".repeat(16),
                ..hello()
            },
            Hello {
                boot_id: [0; 16],
                ..hello()
            },
            Hello {
                hello_nonce: [0; 16],
                ..hello()
            },
        ] {
            assert!(is_protocol(ControlFrame::Hello(bad).encode()));
        }
        let good = ControlFrame::Hello(hello()).encode().unwrap();
        let find = |needle: &[u8]| {
            good.windows(needle.len())
                .position(|w| w == needle)
                .unwrap()
        };
        let mut bytes = good.clone();
        bytes[find(&[3; 16])..][..16].fill(0);
        assert!(is_protocol(ControlFrame::decode(&bytes)), "zero boot_id");
        let mut bytes = good.clone();
        bytes[find(&[4; 16])..][..16].fill(0);
        assert!(
            is_protocol(ControlFrame::decode(&bytes)),
            "zero hello_nonce"
        );
        let mut bytes = good.clone();
        bytes[FRAME_HEADER_LEN] = 2;
        assert!(is_protocol(ControlFrame::decode(&bytes)), "version 2");
        let mut bytes = good.clone();
        bytes[FRAME_HEADER_LEN + 3] = b'N';
        assert!(
            is_protocol(ControlFrame::decode(&bytes)),
            "uppercase node id"
        );
        let mut bytes = good;
        bytes[FRAME_HEADER_LEN + 3] = 0xFF;
        assert!(
            is_protocol(ControlFrame::decode(&bytes)),
            "non-utf8 node id"
        );
    }

    fn raw_heartbeat(local: u8, attached_mgen: u64, final_group_id: [u8; 16]) -> Vec<u8> {
        let mut w = Writer::new();
        w.u64(1);
        w.u32(0);
        w.u16(0);
        w.u16(1);
        w.u64(10);
        w.u64(2);
        w.u8(local);
        w.u64(attached_mgen);
        w.raw(&final_group_id);
        put_endpoint(&mut w, &endpoint()).unwrap();
        envelope(frame_type::HEARTBEAT, &w.into_inner())
    }

    #[test]
    fn heartbeat_seats_are_limited_to_attached_pending_final_and_taking() {
        assert!(ControlFrame::decode(&raw_heartbeat(2, 3, [0; 16])).is_ok());
        assert!(ControlFrame::decode(&raw_heartbeat(3, 3, [9; 16])).is_ok());
        assert!(ControlFrame::decode(&raw_heartbeat(5, 0, [0; 16])).is_ok());
        for local in [0u8, 1, 4, 6, 255] {
            assert!(
                is_protocol(ControlFrame::decode(&raw_heartbeat(local, 3, [0; 16]))),
                "local {local}"
            );
        }
        assert!(is_protocol(ControlFrame::decode(&raw_heartbeat(
            3, 0, [9; 16]
        ))));
        assert!(is_protocol(ControlFrame::decode(&raw_heartbeat(
            3, 3, [0; 16]
        ))));
        assert!(is_protocol(ControlFrame::decode(&raw_heartbeat(
            2, 3, [9; 16]
        ))));
        assert!(is_protocol(ControlFrame::decode(&raw_heartbeat(
            5, 3, [9; 16]
        ))));
        let seat = |local, attached_mgen, final_group_id| {
            ControlFrame::Heartbeat(Heartbeat {
                hb_seq: 1,
                flags: 0,
                games: vec![],
                seats: vec![HeartbeatSeat {
                    lease_id: 1,
                    lease_epoch: 1,
                    local,
                    attached_mgen,
                    final_group_id,
                }],
                endpoint: endpoint(),
            })
        };
        assert!(is_protocol(
            seat(LocalSeatState::Offered, 1, [0; 16]).encode()
        ));
        assert!(is_protocol(
            seat(LocalSeatState::Admitting, 1, [0; 16]).encode()
        ));
        assert!(is_protocol(
            seat(LocalSeatState::Aborting, 1, [0; 16]).encode()
        ));
        assert!(is_protocol(
            seat(LocalSeatState::PendingFinal, 0, [1; 16]).encode()
        ));
        assert!(is_protocol(
            seat(LocalSeatState::PendingFinal, 1, [0; 16]).encode()
        ));
        assert!(is_protocol(
            seat(LocalSeatState::Attached, 1, [1; 16]).encode()
        ));
        assert!(seat(LocalSeatState::Taking, 0, [0; 16]).encode().is_ok());
    }

    #[test]
    fn game_open_has_no_password_digest_and_snapshots_keep_it() {
        let open = ControlFrame::GameOpen(game_open()).encode().unwrap();
        let name = "game one".len();
        assert_eq!(
            open.len(),
            FRAME_HEADER_LEN + 8 + 2 + 8 + 1 + name + 1 + 4 + 1 + 1 + 1
        );
        let snapshot = samples().into_iter().find_map(|f| match f {
            ControlFrame::GamesSnapshot { games } => Some(games),
            _ => None,
        });
        let games = snapshot.unwrap();
        assert_eq!(
            games[0].password_digest,
            crate::game_password_digest(900, "secret")
        );
        assert_eq!(games[1].password_digest, [0; 32]);
    }

    #[test]
    fn local_ids_stay_inside_the_valid_range() {
        for id in [0u16, u16::MAX] {
            assert!(is_protocol(
                ControlFrame::GameOpen(GameOpen {
                    local_id: id,
                    ..game_open()
                })
                .encode()
            ));
            assert!(is_protocol(
                ControlFrame::GameOpened {
                    local_id: id,
                    game_uid: 1
                }
                .encode()
            ));
            let entry = GameVerdict {
                local_id: id,
                game_uid: 1,
                verdict: GameVerdictKind::Keep,
            };
            assert!(is_protocol(
                ControlFrame::GamesVerdict {
                    entries: vec![entry]
                }
                .encode()
            ));
        }
        let mut w = Writer::new();
        w.u16(0);
        w.u64(1);
        assert!(is_protocol(ControlFrame::decode(&envelope(
            frame_type::GAME_OPENED,
            &w.into_inner()
        ))));
        let ok = ControlFrame::GameOpen(GameOpen {
            local_id: 65_534,
            ..game_open()
        });
        assert_eq!(ControlFrame::decode(&ok.encode().unwrap()).unwrap(), ok);
    }

    #[test]
    fn strings_keys_and_endpoints_are_validated() {
        let long = "x".repeat(256);
        assert!(is_protocol(
            ControlFrame::Drain {
                reason: 0,
                message: long
            }
            .encode()
        ));
        let max = "x".repeat(255);
        let frame = ControlFrame::Drain {
            reason: 0,
            message: max,
        };
        assert_eq!(
            ControlFrame::decode(&frame.encode().unwrap()).unwrap(),
            frame
        );
        let mut drain = ControlFrame::Drain {
            reason: 0,
            message: "ab".into(),
        }
        .encode()
        .unwrap();
        let n = drain.len();
        drain[n - 1] = 0xFF;
        assert!(is_protocol(ControlFrame::decode(&drain)));
        let mut keys = ControlFrame::KeysUpdate {
            keys: vec![PublicKeyEntry {
                key_id: 1,
                verifying_key: [1; 32],
                state: KeyState::Active,
            }],
        }
        .encode()
        .unwrap();
        *keys.last_mut().unwrap() = 0;
        assert!(is_protocol(ControlFrame::decode(&keys)));
        *keys.last_mut().unwrap() = 6;
        assert!(is_protocol(ControlFrame::decode(&keys)));
        let bad_endpoint = Heartbeat {
            endpoint: GsEndpoint {
                candidates: vec![],
                ..endpoint()
            },
            ..match samples().remove(10) {
                ControlFrame::Heartbeat(h) => h,
                other => panic!("{other:?}"),
            }
        };
        assert!(is_protocol(ControlFrame::Heartbeat(bad_endpoint).encode()));
        let mut oversized_count = Writer::new();
        oversized_count.u16(60_000);
        assert!(is_protocol(ControlFrame::decode(&envelope(
            frame_type::GAMES_VERDICT,
            &oversized_count.into_inner()
        ))));
    }

    #[test]
    fn welcome_and_refused_echo_the_attempt_tag() {
        let frames = samples();
        let Some(ControlFrame::Welcome(welcome)) = frames
            .iter()
            .find(|f| matches!(f, ControlFrame::Welcome(_)))
        else {
            panic!("no welcome sample");
        };
        let Some(ControlFrame::Refused(refused)) = frames
            .iter()
            .find(|f| matches!(f, ControlFrame::Refused(_)))
        else {
            panic!("no refused sample");
        };
        let Some(ControlFrame::Hello(hello)) = frames.first() else {
            panic!("no hello sample")
        };
        assert_eq!(
            (welcome.hello_nonce, welcome.attempt_no),
            (hello.hello_nonce, hello.attempt_no)
        );
        assert_eq!(
            (refused.hello_nonce, refused.attempt_no),
            (hello.hello_nonce, hello.attempt_no)
        );
        assert!(
            welcome
                .verdicts
                .iter()
                .any(|v| v.verdict == WelcomeVerdictKind::ReleasedByFinal)
        );
    }

    fn v1_welcome_body(welcome: &Welcome) -> Vec<u8> {
        let mut w = Writer::new();
        w.raw(&welcome.hello_nonce);
        w.u32(welcome.attempt_no);
        w.u64(welcome.gen_);
        w.raw(&welcome.incarnation);
        w.u64(welcome.hub_unix_ms);
        w.u32(welcome.heartbeat_ms);
        w.u32(welcome.ttl_ms);
        w.u32(welcome.margin_ms);
        put_keys(&mut w, &welcome.keys).unwrap();
        w.count16(welcome.verdicts.len()).unwrap();
        for v in &welcome.verdicts {
            w.u64(v.lease_id);
            w.u8(v.verdict.code());
        }
        w.into_inner()
    }

    fn v1_heartbeat_ack_body(ack: &HeartbeatAck) -> Vec<u8> {
        let mut w = Writer::new();
        w.u64(ack.hb_seq);
        w.u64(ack.hub_unix_ms);
        w.u32(ack.granted_ttl_ms);
        w.count16(ack.verdicts.len()).unwrap();
        for v in &ack.verdicts {
            w.u64(v.lease_id);
            w.u8(v.verdict.code());
        }
        w.into_inner()
    }

    fn invalid_sockaddrs() -> Vec<SocketAddr> {
        vec![
            "203.0.113.7:0".parse().unwrap(),
            "[2001:db8::7]:0".parse().unwrap(),
            "0.0.0.0:4000".parse().unwrap(),
            "[::]:4000".parse().unwrap(),
            "[::ffff:203.0.113.7]:4000".parse().unwrap(),
            SocketAddr::from((Ipv4Addr::new(224, 0, 0, 1), 4000)),
            "[ff02::1]:4000".parse().unwrap(),
            "255.255.255.255:4000".parse().unwrap(),
        ]
    }

    fn raw_sockaddr_bytes(addr: SocketAddr) -> Vec<u8> {
        let mut w = Writer::new();
        match addr {
            SocketAddr::V4(v4) => {
                w.u8(4);
                w.raw(&v4.ip().octets());
                w.u16(v4.port());
            }
            SocketAddr::V6(v6) => {
                w.u8(6);
                w.raw(&v6.ip().octets());
                w.u16(v6.port());
            }
        }
        w.into_inner()
    }

    #[test]
    fn observed_addr_preserves_v1_wire_compatibility_and_validates_strictly() {
        let welcome_none = Welcome {
            hello_nonce: [4; 16],
            attempt_no: 12,
            gen_: 78,
            incarnation: [5; 16],
            hub_unix_ms: 1_700_000_000_000,
            heartbeat_ms: 2_000,
            ttl_ms: 30_000,
            margin_ms: 5_000,
            keys: vec![PublicKeyEntry {
                key_id: 1,
                verifying_key: [9; 32],
                state: KeyState::Active,
            }],
            verdicts: vec![WelcomeVerdict {
                lease_id: 1,
                verdict: WelcomeVerdictKind::Kept,
            }],
            observed_addr: None,
        };
        let v1_welcome = envelope(frame_type::WELCOME, &v1_welcome_body(&welcome_none));
        assert_eq!(
            ControlFrame::Welcome(welcome_none.clone())
                .encode()
                .unwrap(),
            v1_welcome
        );
        assert_eq!(
            ControlFrame::decode(&v1_welcome).unwrap(),
            ControlFrame::Welcome(welcome_none.clone())
        );

        let ack_none = HeartbeatAck {
            hb_seq: 55,
            hub_unix_ms: 1_700_000_001_000,
            granted_ttl_ms: 30_000,
            verdicts: vec![HeartbeatVerdict {
                lease_id: 7,
                verdict: HeartbeatVerdictKind::Renewed,
            }],
            observed_addr: None,
        };
        let v1_ack = envelope(frame_type::HEARTBEAT_ACK, &v1_heartbeat_ack_body(&ack_none));
        assert_eq!(
            ControlFrame::HeartbeatAck(ack_none.clone())
                .encode()
                .unwrap(),
            v1_ack
        );
        assert_eq!(
            ControlFrame::decode(&v1_ack).unwrap(),
            ControlFrame::HeartbeatAck(ack_none.clone())
        );

        for addr in [
            "203.0.113.7:4000".parse::<SocketAddr>().unwrap(),
            "[2001:db8::7]:4000".parse::<SocketAddr>().unwrap(),
        ] {
            let w_some = ControlFrame::Welcome(Welcome {
                observed_addr: Some(addr),
                ..welcome_none.clone()
            });
            let w_bytes = w_some.encode().unwrap();
            assert_eq!(ControlFrame::decode(&w_bytes).unwrap(), w_some);
            let mut w_extra = w_bytes[FRAME_HEADER_LEN..].to_vec();
            w_extra.push(0xAA);
            assert!(is_protocol(ControlFrame::decode(&envelope(
                frame_type::WELCOME,
                &w_extra
            ))));
            let w_trunc = &w_bytes[FRAME_HEADER_LEN..w_bytes.len() - 1];
            assert!(is_protocol(ControlFrame::decode(&envelope(
                frame_type::WELCOME,
                w_trunc
            ))));

            let a_some = ControlFrame::HeartbeatAck(HeartbeatAck {
                observed_addr: Some(addr),
                ..ack_none.clone()
            });
            let a_bytes = a_some.encode().unwrap();
            assert_eq!(ControlFrame::decode(&a_bytes).unwrap(), a_some);
            let mut a_extra = a_bytes[FRAME_HEADER_LEN..].to_vec();
            a_extra.push(0xBB);
            assert!(is_protocol(ControlFrame::decode(&envelope(
                frame_type::HEARTBEAT_ACK,
                &a_extra
            ))));
            let a_trunc = &a_bytes[FRAME_HEADER_LEN..a_bytes.len() - 1];
            assert!(is_protocol(ControlFrame::decode(&envelope(
                frame_type::HEARTBEAT_ACK,
                a_trunc
            ))));
        }

        let base_welcome = v1_welcome_body(&welcome_none);
        let base_ack = v1_heartbeat_ack_body(&ack_none);
        for bad in invalid_sockaddrs() {
            assert!(
                is_protocol(
                    ControlFrame::Welcome(Welcome {
                        observed_addr: Some(bad),
                        ..welcome_none.clone()
                    })
                    .encode()
                ),
                "welcome encode {bad}"
            );
            assert!(
                is_protocol(
                    ControlFrame::HeartbeatAck(HeartbeatAck {
                        observed_addr: Some(bad),
                        ..ack_none.clone()
                    })
                    .encode()
                ),
                "ack encode {bad}"
            );
            let raw = raw_sockaddr_bytes(bad);
            let mut wb = base_welcome.clone();
            wb.extend_from_slice(&raw);
            assert!(
                is_protocol(ControlFrame::decode(&envelope(frame_type::WELCOME, &wb))),
                "welcome decode {bad}"
            );
            let mut ab = base_ack.clone();
            ab.extend_from_slice(&raw);
            assert!(
                is_protocol(ControlFrame::decode(&envelope(
                    frame_type::HEARTBEAT_ACK,
                    &ab
                ))),
                "ack decode {bad}"
            );
        }

        for bad_family in [0u8, 1, 5, 7, 0xFF] {
            let mut wb = base_welcome.clone();
            wb.push(bad_family);
            wb.extend_from_slice(&[203, 0, 113, 7, 0xA0, 0x0F]);
            assert!(is_protocol(ControlFrame::decode(&envelope(
                frame_type::WELCOME,
                &wb
            ))));
            let mut ab = base_ack.clone();
            ab.push(bad_family);
            ab.extend_from_slice(&[203, 0, 113, 7, 0xA0, 0x0F]);
            assert!(is_protocol(ControlFrame::decode(&envelope(
                frame_type::HEARTBEAT_ACK,
                &ab
            ))));
        }
    }

    #[test]
    fn punch_hint_round_trips_and_rejects_invalid_peer_truncation_and_trailing_bytes() {
        assert_eq!(frame_type::PUNCH_HINT, 0x0093);
        for peer in [
            "198.51.100.42:51820".parse::<SocketAddr>().unwrap(),
            "[2001:db8::42]:51820".parse::<SocketAddr>().unwrap(),
        ] {
            let hint = PunchHint {
                lease_id: 11,
                lease_epoch: 3,
                game_uid: 900,
                ticket_nonce_hash: [0x5A; 32],
                punch_peer: peer,
                punch_start_hub_ms: 1_700_000_005_000,
            };
            let frame = ControlFrame::PunchHint(hint);
            assert_eq!(frame.frame_type(), frame_type::PUNCH_HINT);
            let bytes = frame.encode().unwrap();
            assert_eq!(ControlFrame::decode(&bytes).unwrap(), frame);
            for cut in 0..bytes.len() {
                assert!(is_protocol(ControlFrame::decode(&bytes[..cut])));
            }
            let mut body_extra = bytes[FRAME_HEADER_LEN..].to_vec();
            body_extra.push(0);
            assert!(is_protocol(ControlFrame::decode(&envelope(
                frame_type::PUNCH_HINT,
                &body_extra
            ))));
        }

        for bad in invalid_sockaddrs() {
            let hint = PunchHint {
                lease_id: 11,
                lease_epoch: 3,
                game_uid: 900,
                ticket_nonce_hash: [0x5A; 32],
                punch_peer: bad,
                punch_start_hub_ms: 1_700_000_005_000,
            };
            assert!(
                is_protocol(ControlFrame::PunchHint(hint).encode()),
                "punch hint encode {bad}"
            );
            let mut w = Writer::new();
            w.u64(hint.lease_id);
            w.u64(hint.lease_epoch);
            w.u64(hint.game_uid);
            w.raw(&hint.ticket_nonce_hash);
            w.raw(&raw_sockaddr_bytes(bad));
            w.u64(hint.punch_start_hub_ms);
            assert!(
                is_protocol(ControlFrame::decode(&envelope(
                    frame_type::PUNCH_HINT,
                    &w.into_inner()
                ))),
                "punch hint decode {bad}"
            );
        }

        let mut bad_family = Writer::new();
        bad_family.u64(11);
        bad_family.u64(3);
        bad_family.u64(900);
        bad_family.raw(&[0x5A; 32]);
        bad_family.u8(5);
        bad_family.raw(&[198, 51, 100, 42]);
        bad_family.u16(51820);
        bad_family.u64(1_700_000_005_000);
        assert!(is_protocol(ControlFrame::decode(&envelope(
            frame_type::PUNCH_HINT,
            &bad_family.into_inner()
        ))));

        // Reject non-zero IPv6 flowinfo or scope_id on encode.
        for bad_v6 in [
            SocketAddr::V6(std::net::SocketAddrV6::new(
                "2001:db8::42".parse().unwrap(),
                51820,
                1,
                0,
            )),
            SocketAddr::V6(std::net::SocketAddrV6::new(
                "2001:db8::42".parse().unwrap(),
                51820,
                0,
                2,
            )),
        ] {
            let hint = PunchHint {
                lease_id: 11,
                lease_epoch: 3,
                game_uid: 900,
                ticket_nonce_hash: [0x5A; 32],
                punch_peer: bad_v6,
                punch_start_hub_ms: 1_700_000_005_000,
            };
            assert!(is_protocol(ControlFrame::PunchHint(hint).encode()));
        }

        // Debug must redact ticket_nonce_hash (both directly and inside ControlFrame::PunchHint).
        let secret_hash = [
            0x13, 0x24, 0x35, 0x46, 0x57, 0x68, 0x79, 0x8A, 0x9B, 0xAC, 0xBD, 0xCE, 0xDF, 0xE0,
            0xF1, 0x12, 0x23, 0x34, 0x45, 0x56, 0x67, 0x78, 0x89, 0x9A, 0xAB, 0xBC, 0xCD, 0xDE,
            0xEF, 0xFA, 0x0B, 0x1C,
        ];
        let hint = PunchHint {
            lease_id: 11,
            lease_epoch: 3,
            game_uid: 900,
            ticket_nonce_hash: secret_hash,
            punch_peer: "198.51.100.42:51820".parse().unwrap(),
            punch_start_hub_ms: 1_700_000_005_000,
        };
        let hash_csv = format!("{secret_hash:?}");
        for text in [
            format!("{hint:?}"),
            format!("{:?}", ControlFrame::PunchHint(hint)),
        ] {
            assert!(
                text.contains("<redacted 32 bytes>"),
                "missing redaction marker: {text}"
            );
            assert!(
                !text.contains(&hash_csv),
                "leaked ticket_nonce_hash: {text}"
            );
            assert!(
                !text.contains("19, 36, 53"),
                "leaked hash prefix bytes: {text}"
            );
        }
    }
}
