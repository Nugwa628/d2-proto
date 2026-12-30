//! Opt-in native session profile. Exchange these blocks on the raw connection,
//! before the normal greeting, compression, login or saved character data.
//! The caller owns the connection deadline and closes on any negotiation failure.

use std::io::{self, Error, ErrorKind, Read, Write};

use d2_tables::DataProfile;

use crate::layout::d2r_profile::D2rProfile;
pub use crate::d2r_events::{
    DIFFICULTY_SCALING, Event, HIRELING_SPEEDS, MONSTER_STATUS, TERROR_ZONE, TerrorLevel, TerrorZone,
    WARLOCK_SKILL_SUCCESS, WARLOCK_STATE, WarlockMinion, WarlockState, decode_difficulty_scaling_request,
    decode_mod_message, encode_difficulty_scaling_request, encode_mod_message, frame_len,
};
pub use crate::d2r_mods::{
    BAG_ROWS, ClientModEntry, MAX_MOD_MANIFEST_ENTRIES, MAX_MOD_MESSAGE_PAYLOAD, MAX_MOD_STRING_LEN,
    MISSILE_OUTCOMES, MISSILE_OUTCOMES_CHANNEL, MISSILE_OUTCOMES_VERSION, MOD_HANDSHAKE,
    MOD_MANIFEST, MOD_MESSAGE, MOD_REJECT, ModHandshake, ModManifest, ModManifestEntry,
    ModNegotiationError, ModReject, ModRejectIssue, ModRejectReason, SemVer, WIDE_STATES,
    WIDE_STATES_CHANNEL, WIDE_STATES_VERSION, compare_semver, is_core_handshake_mod,
    validate_exact_mod_handshake, validate_mod_handshake, version_satisfies_min,
};
pub use crate::d2r_proof::{
    CHALLENGE_LEN, MACHINE_HASH_SIZE, MAX_PROOF_DETAIL_LEN, MAX_PROOF_TTL_SECS, MAX_TOKEN_LEN,
    PRESENTATION_HEADER_LEN, PROOF_ACTION_CHALLENGE, PROOF_ACTION_PRESENTATION,
    PROOF_ACTION_RESULT, PROOF_OPCODE, PROOF_PROTOCOL_VERSION, PROOF_SIZE, ProofChallenge,
    ProofNegotiationError, ProofPresentation, ProofResult, ProofStatus, SESSION_EXPIRED_MESSAGE,
};
use crate::seat_proof::{SeatChallenge, SeatProof};

pub const CAP_NATIVE_TABLES: u32 = 1;
pub const CAP_NATIVE_SAVE: u32 = 1 << 1;
pub const CAP_TERROR_ZONES: u32 = 1 << 2;
pub const CAP_WARLOCK: u32 = 1 << 3;
pub const CAP_MONSTER_STATUS: u32 = 1 << 4;
pub const CAP_HIRELING_SPEEDS: u32 = 1 << 7;
pub const CAP_DIFFICULTY_SCALING: u32 = 1 << 8;
pub const CAP_MOD_PROTOCOL: u32 = 1 << 9;
/// Explicit opt-in TLS channel-bound realm eligibility proof handshake (single `0xED` opcode with
/// a Challenge/Presentation/Result action byte).
/// Deliberately excluded from [`ALL_CAPABILITIES`] and [`STASH_CAPABILITIES`] so stock 1.14d and
/// standard native sessions never negotiate or probe proof extensions unless explicitly opted in.
pub const CAP_REALM_PROOF: u32 = 1 << 10;
pub const REQUIRED_CAPABILITIES: u32 = CAP_NATIVE_TABLES | CAP_NATIVE_SAVE;
pub const ALL_CAPABILITIES: u32 = REQUIRED_CAPABILITIES
    | CAP_TERROR_ZONES
    | CAP_WARLOCK
    | CAP_MONSTER_STATUS
    | CAP_HIRELING_SPEEDS
    | CAP_DIFFICULTY_SCALING
    | CAP_MOD_PROTOCOL;
/// Dedicated edition-three shared storage. Ordinary native games keep their original capabilities.
pub const CAP_SHARED_STASH: u32 = 1 << 6;
pub const STASH_CAPABILITIES: u32 = ALL_CAPABILITIES | CAP_SHARED_STASH;
/// Extended data profile wire encoding (10-bit stat IDs with `0x3FF` terminator, 2-byte attribute stat IDs).
pub const CAP_WIDE_STATS: u32 = 1 << 11;
/// Full native capabilities with extended wide-stat wire encoding enabled.
pub const EXTENDED_CAPABILITIES: u32 = ALL_CAPABILITIES | CAP_WIDE_STATS;
/// Full native capabilities with shared storage and extended wide-stat wire encoding enabled.
pub const EXTENDED_STASH_CAPABILITIES: u32 = STASH_CAPABILITIES | CAP_WIDE_STATS;
pub const PROFILE_LEN: usize = 24;
pub const PROTOCOL_VERSION: u16 = 1;
pub const SAVE_VERSION: u32 = 105;
pub const LAYOUT_VERSION: u32 = 2;
/// Explicit opt-in extended 1.14d profile constants (used exclusively with [`CAP_REALM_PROOF`]).
pub const CLASSIC_114D_BUILD: u32 = 114;
pub const CLASSIC_114D_SAVE_VERSION: u32 = 96;
pub const CLASSIC_114D_LAYOUT_VERSION: u32 = 1;
/// Mandatory TLS 1.3 ALPN identifier for connections negotiating [`CAP_REALM_PROOF`].
pub const REALM_PROOF_ALPN: &[u8] = b"d2-realm-proof/1";
/// RFC 5705 / RFC 8446 TLS exporter label for 32-byte realm-proof channel binding.
pub const REALM_PROOF_EXPORTER_LABEL: &[u8] = b"EXPORTER-Channel-Binding";

impl crate::d2gs_messages::c2s::NewGame {
    /// Set the creator's choice for a game using negotiated native layout 2.
    /// The host checks eligibility separately. Do not apply this to classic games.
    #[must_use]
    pub fn with_d2r_terror_zones(mut self, enabled: bool) -> Self {
        self.unused_2b = i8::from(enabled);
        self
    }

    /// Read the native game option only after profile negotiation. Classic requests
    /// retain both unused bytes verbatim, including values other than zero and one.
    pub fn d2r_terror_zones(&self) -> io::Result<bool> {
        match self.unused_2b {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(invalid("invalid native Terror Zone choice")),
        }
    }
}

const HELLO: u8 = 1;
const SELECT: u8 = 2;
const RESULT: u8 = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Profile {
    pub build: u32,
    pub save_version: u32,
    pub capabilities: u32,
    pub layout: u32,
}

fn invalid(message: impl Into<String>) -> Error {
    Error::new(ErrorKind::InvalidData, message.into())
}

impl Profile {
    /// Construct a local selection. Each endpoint validates it before writing.
    pub const fn new(build: u32, capabilities: u32) -> Self {
        Self { build, save_version: SAVE_VERSION, capabilities, layout: LAYOUT_VERSION }
    }

    /// Explicit opt-in extended 1.14d profile requiring the TLS channel-bound realm eligibility proof.
    /// Keeps 1.14d classic wire layout (`build = 114`, `save_version = 96`, `layout = 1`) after proof acceptance.
    pub const fn extended_114d_proof() -> Self {
        Self {
            build: CLASSIC_114D_BUILD,
            save_version: CLASSIC_114D_SAVE_VERSION,
            capabilities: CAP_REALM_PROOF,
            layout: CLASSIC_114D_LAYOUT_VERSION,
        }
    }

    /// Returns `true` iff this profile is the explicit opt-in extended 1.14d realm-proof profile.
    pub const fn is_extended_114d_proof(self) -> bool {
        self.build == CLASSIC_114D_BUILD
            && self.save_version == CLASSIC_114D_SAVE_VERSION
            && self.layout == CLASSIC_114D_LAYOUT_VERSION
            && self.capabilities == CAP_REALM_PROOF
    }

    /// Opt this profile into the TLS channel-bound realm eligibility proof handshake.
    #[must_use]
    pub const fn with_realm_proof(mut self) -> Self {
        self.capabilities |= CAP_REALM_PROOF;
        self
    }

    pub const fn supports(self, capability: u32) -> bool {
        self.capabilities & capability == capability
    }

    /// Construct a local selection whose wide-stat capability follows `data_profile`.
    pub const fn for_data_profile(build: u32, capabilities: u32, data_profile: DataProfile) -> Self {
        let capabilities = if data_profile.is_extended() {
            capabilities | CAP_WIDE_STATS
        } else {
            capabilities & !CAP_WIDE_STATS
        };
        Self::new(build, capabilities)
    }

    /// Same profile with the wide-stat capability set for `data_profile`.
    pub const fn with_data_profile(self, data_profile: DataProfile) -> Self {
        Self { capabilities: Self::for_data_profile(self.build, self.capabilities, data_profile).capabilities, ..self }
    }

    /// The data profile the negotiated capabilities select.
    pub const fn data_profile(self) -> DataProfile {
        if self.supports(CAP_WIDE_STATS) { DataProfile::D2r34Extended } else { DataProfile::D2r34Vanilla }
    }

    pub const fn stat_id_bits(self) -> u8 {
        self.data_profile().stat_id_bits()
    }

    pub const fn stat_id_terminator(self) -> u16 {
        self.data_profile().stat_id_terminator()
    }

    pub const fn shared_stash(self) -> bool {
        let base_caps = self.capabilities & !CAP_REALM_PROOF;
        self.build == 95032 && self.save_version == SAVE_VERSION && self.layout == LAYOUT_VERSION
            && (base_caps == STASH_CAPABILITIES || base_caps == EXTENDED_STASH_CAPABILITIES)
    }

    pub fn validate(self) -> io::Result<()> {
        if self.is_extended_114d_proof() {
            return Ok(());
        }
        let base_caps = self.capabilities & !CAP_REALM_PROOF;
        let reason = if !matches!(self.build, 93847 | 95032) {
            "unsupported D2R data build"
        } else if self.save_version != SAVE_VERSION {
            "unsupported D2R save version"
        } else if self.layout != LAYOUT_VERSION {
            "unsupported D2R wire layout"
        } else if !self.shared_stash()
            && ((base_caps & REQUIRED_CAPABILITIES != REQUIRED_CAPABILITIES)
                || base_caps & !EXTENDED_CAPABILITIES != 0)
        {
            "unsupported D2R capabilities"
        } else {
            return Ok(());
        };
        Err(Error::new(ErrorKind::InvalidInput, reason))
    }

    fn block(self, kind: u8, status: u8) -> io::Result<[u8; PROFILE_LEN]> {
        self.validate()?;
        D2rProfile {
            kind, status, protocol: PROTOCOL_VERSION, build: self.build,
            save_version: self.save_version, capabilities: self.capabilities, layout: self.layout,
            trailing: Vec::new(),
        }.encode().try_into().map_err(|_| invalid("invalid local profile length"))
    }

    fn check(self, data: &[u8], kind: u8) -> io::Result<u8> {
        self.validate()?;
        if data.len() != PROFILE_LEN {
            return Err(invalid("wrong D2R profile length"));
        }
        let profile = D2rProfile::decode(data).map_err(|e| Error::new(ErrorKind::InvalidData, e))?;
        if profile.kind != kind || !profile.trailing.is_empty() {
            return Err(invalid("out-of-order D2R profile block"));
        }
        if profile.status != 0 {
            if kind != RESULT || profile.status > 5 {
                return Err(invalid("invalid D2R negotiation status"));
            }
            return Err(Error::new(ErrorKind::ConnectionRefused,
                format!("server rejected D2R profile (status {})", profile.status)));
        }
        // There is no common subset fallback. The selected profile is also the
        // contract for all table-dependent fields that follow this exchange.
        Ok(if profile.protocol != PROTOCOL_VERSION { 1 }
            else if profile.build != self.build { 2 }
            else if profile.save_version != self.save_version { 3 }
            else if profile.capabilities != self.capabilities { 4 }
            else if profile.layout != self.layout { 5 }
            else { 0 })
    }

    fn require(self, data: &[u8], kind: u8) -> io::Result<()> {
        match self.check(data, kind)? {
            0 => Ok(()),
            status => Err(invalid(format!("incompatible D2R profile (status {status})"))),
        }
    }

    /// The host writes this first, in place of sending an immediate greeting.
    pub fn hello(self) -> io::Result<[u8; PROFILE_LEN]> {
        self.block(HELLO, 0)
    }

    /// Check the offered profile before selecting it.
    pub fn select(self, hello: &[u8]) -> io::Result<[u8; PROFILE_LEN]> {
        self.require(hello, HELLO)?;
        self.block(SELECT, 0)
    }

    /// Send the returned block even on a well-formed mismatch. Only a true
    /// second value permits the host to send the greeting.
    pub fn answer(self, selection: &[u8]) -> io::Result<([u8; PROFILE_LEN], bool)> {
        let status = self.check(selection, SELECT)?;
        Ok((self.block(RESULT, status)?, status == 0))
    }

    /// The client waits for acceptance before sending the character.
    pub fn accepted(self, result: &[u8]) -> io::Result<()> {
        self.require(result, RESULT)
    }
}

fn receive(stream: &mut impl Read) -> io::Result<[u8; PROFILE_LEN]> {
    let mut block = [0; PROFILE_LEN];
    stream.read_exact(&mut block[..1])?;
    // In particular, never wait on a classic host that already sent 0xAF
    // and is itself waiting for the login request.
    if block[0] != b'D' {
        return Err(invalid("expected a D2R session profile"));
    }
    stream.read_exact(&mut block[1..])?;
    Ok(block)
}

pub fn negotiate_server<S: Read + Write>(stream: &mut S, profile: Profile) -> io::Result<()> {
    negotiate_server_with_mods(stream, profile, &ModManifest::default()).map(|_| ())
}

/// Negotiate the native D2R session profile and, when [`CAP_MOD_PROTOCOL`] is enabled on `profile`,
/// perform the 0xE9 (`ModManifest`) -> 0xEA (`ModHandshake`) -> 0xEB (`ModReject`) mod handshake
/// before the `0xAF` greeting.
pub fn negotiate_server_with_mods<S: Read + Write>(
    stream: &mut S,
    profile: Profile,
    manifest: &ModManifest,
) -> io::Result<ModHandshake> {
    if profile.supports(CAP_REALM_PROOF) {
        return Err(Error::new(
            ErrorKind::InvalidInput,
            "profile requires realm proof negotiation (use negotiate_server_with_proof)",
        ));
    }
    if profile.supports(CAP_MOD_PROTOCOL) {
        manifest.validate()?;
    }
    negotiate_server_profile_blocks(stream, profile)?;
    if !profile.supports(CAP_MOD_PROTOCOL) {
        return Ok(ModHandshake::default());
    }
    negotiate_server_mod_blocks(stream, manifest, validate_mod_handshake)
}

fn negotiate_server_profile_blocks<S: Read + Write>(stream: &mut S, profile: Profile) -> io::Result<()> {
    stream.write_all(&profile.hello()?)?;
    stream.flush()?;
    let (result, accepted) = profile.answer(&receive(stream)?)?;
    stream.write_all(&result)?;
    stream.flush()?;
    if !accepted {
        return Err(invalid("client selected a different D2R profile"));
    }
    Ok(())
}

fn negotiate_server_mod_blocks<S: Read + Write>(
    stream: &mut S,
    manifest: &ModManifest,
    validate: fn(&ModManifest, &ModHandshake) -> ModReject,
) -> io::Result<ModHandshake> {
    stream.write_all(&manifest.encode()?)?;
    stream.flush()?;
    let handshake = ModHandshake::read_from(stream)?;
    let outcome = validate(manifest, &handshake);
    stream.write_all(&outcome.encode()?)?;
    stream.flush()?;
    if outcome.accepted {
        Ok(handshake)
    } else {
        Err(Error::new(ErrorKind::PermissionDenied, outcome.message))
    }
}

/// Negotiate an explicit opt-in profile requiring [`CAP_REALM_PROOF`] (such as
/// [`Profile::extended_114d_proof`]) on the server side, executing `D2RX` followed by
/// the `0xED` Challenge/Presentation/Result exchange and leaving any subsequent protocol frames (`0xE9..0xEB` when
/// [`CAP_MOD_PROTOCOL`] is also set, or `0xAF` otherwise) on `stream`.
pub fn negotiate_server_profile_and_proof<S: Read + Write>(
    stream: &mut S,
    profile: Profile,
    challenge: &ProofChallenge,
    verify: impl FnOnce(&ProofPresentation) -> ProofResult,
) -> io::Result<ProofPresentation> {
    if !profile.supports(CAP_REALM_PROOF) {
        return Err(Error::new(
            ErrorKind::InvalidInput,
            "negotiate_server_profile_and_proof requires CAP_REALM_PROOF",
        ));
    }
    challenge.validate()?;
    negotiate_server_profile_blocks(stream, profile)?;
    negotiate_server_proof_blocks(stream, challenge, verify)
}

/// Negotiate an explicit opt-in profile requiring [`CAP_REALM_PROOF`] without [`CAP_MOD_PROTOCOL`]
/// (such as [`Profile::extended_114d_proof`]) on the server side:
/// 1. `D2RX` `HELLO` / `SELECT` / `RESULT` (exact profile match, zero downgrade/fallback).
/// 2. `0xED` [`ProofChallenge`] -> `0xED` [`ProofPresentation`] -> `0xED` [`ProofResult`] (action byte).
///
/// Fails closed if `CAP_REALM_PROOF` is absent or if verification returns any status other than
/// [`ProofStatus::Accepted`]. Must be invoked over an authenticated TLS 1.3 stream (`ALPN =
/// d2-realm-proof/1`, session tickets disabled) where `verify` binds the live TLS exporter value.
pub fn negotiate_server_with_proof<S: Read + Write>(
    stream: &mut S,
    profile: Profile,
    challenge: &ProofChallenge,
    verify: impl FnOnce(&ProofPresentation) -> ProofResult,
) -> io::Result<ProofPresentation> {
    if profile.supports(CAP_MOD_PROTOCOL) {
        return Err(Error::new(
            ErrorKind::InvalidInput,
            "profile also negotiates CAP_MOD_PROTOCOL (use negotiate_server_with_proof_and_mods)",
        ));
    }
    negotiate_server_profile_and_proof(stream, profile, challenge, verify)
}

/// Like [`negotiate_server_with_proof`], additionally performing the `0xE9..0xEB` mod handshake
/// after proof acceptance when [`CAP_MOD_PROTOCOL`] is also enabled on `profile`.
pub fn negotiate_server_with_proof_and_mods<S: Read + Write>(
    stream: &mut S,
    profile: Profile,
    challenge: &ProofChallenge,
    verify: impl FnOnce(&ProofPresentation) -> ProofResult,
    manifest: &ModManifest,
) -> io::Result<(ProofPresentation, ModHandshake)> {
    proof_and_mods(stream, profile, challenge, verify, manifest, validate_mod_handshake)
}

/// [`negotiate_server_with_proof_and_mods`] for a 1.14d seat with the realm proof: `manifest` holds only the mods this seat
/// may use, and the client must answer with every one of them and no other.
pub fn negotiate_server_with_proof_and_exact_mods<S: Read + Write>(
    stream: &mut S,
    profile: Profile,
    challenge: &ProofChallenge,
    verify: impl FnOnce(&ProofPresentation) -> ProofResult,
    manifest: &ModManifest,
) -> io::Result<(ProofPresentation, ModHandshake)> {
    proof_and_mods(stream, profile, challenge, verify, manifest, validate_exact_mod_handshake)
}

fn proof_and_mods<S: Read + Write>(
    stream: &mut S,
    profile: Profile,
    challenge: &ProofChallenge,
    verify: impl FnOnce(&ProofPresentation) -> ProofResult,
    manifest: &ModManifest,
    validate: fn(&ModManifest, &ModHandshake) -> ModReject,
) -> io::Result<(ProofPresentation, ModHandshake)> {
    if !profile.supports(CAP_REALM_PROOF) {
        return Err(Error::new(
            ErrorKind::InvalidInput,
            "negotiate_server_with_proof_and_mods requires CAP_REALM_PROOF",
        ));
    }
    if profile.supports(CAP_MOD_PROTOCOL) {
        manifest.validate()?;
    }
    challenge.validate()?;
    negotiate_server_profile_blocks(stream, profile)?;
    let presentation = negotiate_server_proof_blocks(stream, challenge, verify)?;
    let handshake = if profile.supports(CAP_MOD_PROTOCOL) {
        negotiate_server_mod_blocks(stream, manifest, validate)?
    } else {
        ModHandshake::default()
    };
    Ok((presentation, handshake))
}

/// As [`negotiate_server_with_proof_and_mods`], for a seat whose signed ticket names a session key: `0xED` actions 4 and
/// 5 stand in the place of 1 and 2. `verify` checks the signature with the ticket's key and this connection's exporter.
/// `manifest` holds only the mods this seat may use; the client must answer with every one of them and no other.
pub fn negotiate_server_with_seat_proof_and_mods<S: Read + Write>(
    stream: &mut S,
    profile: Profile,
    challenge: &SeatChallenge,
    verify: impl FnOnce(&SeatProof) -> ProofResult,
    manifest: &ModManifest,
) -> io::Result<ModHandshake> {
    if !profile.supports(CAP_REALM_PROOF) {
        return Err(Error::new(ErrorKind::InvalidInput, "a seat proof requires CAP_REALM_PROOF"));
    }
    if profile.supports(CAP_MOD_PROTOCOL) {
        manifest.validate()?;
    }
    let challenge = challenge.encode()?;
    negotiate_server_profile_blocks(stream, profile)?;
    exchange_server_proof(stream, &challenge, SeatProof::read_from, verify)?;
    if profile.supports(CAP_MOD_PROTOCOL) {
        negotiate_server_mod_blocks(stream, manifest, validate_exact_mod_handshake)
    } else {
        Ok(ModHandshake::default())
    }
}

fn negotiate_server_proof_blocks<S: Read + Write>(
    stream: &mut S,
    challenge: &ProofChallenge,
    verify: impl FnOnce(&ProofPresentation) -> ProofResult,
) -> io::Result<ProofPresentation> {
    exchange_server_proof(stream, &challenge.encode()?, ProofPresentation::read_from, verify)
}

/// One attempt at either kind of `0xED` proof: the challenge, the client's answer and the result.
fn exchange_server_proof<S: Read + Write, P>(
    stream: &mut S,
    challenge: &[u8],
    read_answer: impl FnOnce(&mut S) -> io::Result<P>,
    verify: impl FnOnce(&P) -> ProofResult,
) -> io::Result<P> {
    stream.write_all(challenge)?;
    stream.flush()?;
    let presentation = match read_answer(stream) {
        Ok(pres) => pres,
        Err(err) => {
            let status = match err.kind() {
                ErrorKind::Unsupported => Some(ProofStatus::VersionMismatch),
                ErrorKind::InvalidData => Some(ProofStatus::Malformed),
                _ => None,
            };
            if let Some(status) = status {
                let rej = ProofResult::rejected(status, err.to_string());
                if let Ok(encoded) = rej.encode() {
                    let _ = stream.write_all(&encoded);
                    let _ = stream.flush();
                }
            }
            return Err(err);
        }
    };
    let outcome = verify(&presentation);
    stream.write_all(&outcome.encode()?)?;
    stream.flush()?;
    if outcome.is_accepted() {
        Ok(presentation)
    } else {
        Err(Error::new(
            ErrorKind::PermissionDenied,
            if outcome.detail.is_empty() {
                format!("realm proof rejected ({:?})", outcome.status)
            } else {
                outcome.detail
            },
        ))
    }
}

pub fn negotiate_client<S: Read + Write>(stream: &mut S, profile: Profile) -> io::Result<()> {
    negotiate_client_with_mods(stream, profile, &[])
        .map(|_| ())
        .map_err(|err| match err {
            ModNegotiationError::Rejected(reject) => {
                Error::new(ErrorKind::ConnectionRefused, reject.message)
            }
            ModNegotiationError::Io(io_err) => io_err,
        })
}

/// Negotiate the native D2R session profile and, when [`CAP_MOD_PROTOCOL`] is enabled, respond
/// to the server's `0xE9` [`ModManifest`] with matching `installed_mods` (`0xEA`) and check the
/// server's `0xEB` [`ModReject`] decision before reading the `0xAF` greeting.
pub fn negotiate_client_with_mods<S: Read + Write>(
    stream: &mut S,
    profile: Profile,
    installed_mods: &[ClientModEntry],
) -> Result<ModManifest, ModNegotiationError> {
    exchange_client_mods(stream, profile, |manifest| {
        let mods = installed_mods
            .iter()
            .filter(|m| manifest.mods.iter().any(|s| s.mod_id == m.mod_id))
            .cloned()
            .collect();
        ModHandshake {
            mods,
            refusal_reason: None,
        }
    })
}

/// Like [`negotiate_client_with_mods`], allowing the caller to inspect the server's [`ModManifest`]
/// and construct a custom [`ModHandshake`] (including an optional `refusal_reason`).
pub fn exchange_client_mods<S: Read + Write>(
    stream: &mut S,
    profile: Profile,
    build_handshake: impl FnOnce(&ModManifest) -> ModHandshake,
) -> Result<ModManifest, ModNegotiationError> {
    if profile.supports(CAP_REALM_PROOF) {
        return Err(ModNegotiationError::Io(Error::new(
            ErrorKind::InvalidInput,
            "profile requires realm proof negotiation (use negotiate_client_with_proof)",
        )));
    }
    negotiate_client_profile_blocks(stream, profile)?;
    if !profile.supports(CAP_MOD_PROTOCOL) {
        return Ok(ModManifest::default());
    }
    negotiate_client_mod_blocks(stream, build_handshake)
}

fn negotiate_client_profile_blocks<S: Read + Write>(stream: &mut S, profile: Profile) -> io::Result<()> {
    profile.validate()?;
    let selection = profile.select(&receive(stream)?)?;
    stream.write_all(&selection)?;
    stream.flush()?;
    profile.accepted(&receive(stream)?)
}

fn negotiate_client_mod_blocks<S: Read + Write>(
    stream: &mut S,
    build_handshake: impl FnOnce(&ModManifest) -> ModHandshake,
) -> Result<ModManifest, ModNegotiationError> {
    let manifest = ModManifest::read_from(stream)?;
    let handshake = build_handshake(&manifest)
        .answering_wide_states(&manifest)
        .answering_missile_outcomes(&manifest);
    stream.write_all(&handshake.encode()?)?;
    stream.flush()?;
    let outcome = ModReject::read_from(stream)?;
    if outcome.accepted {
        Ok(manifest)
    } else {
        Err(ModNegotiationError::Rejected(outcome))
    }
}

/// Negotiate an explicit opt-in profile requiring [`CAP_REALM_PROOF`] (such as
/// [`Profile::extended_114d_proof`]) on the client side:
/// 1. `D2RX` `HELLO` / `SELECT` / `RESULT` (rejects stock servers immediately without probing).
/// 2. `0xED` [`ProofChallenge`] -> `0xED` [`ProofPresentation`] -> `0xED` [`ProofResult`] (action byte).
pub fn negotiate_client_profile_and_proof<S: Read + Write>(
    stream: &mut S,
    profile: Profile,
    build_presentation: impl FnOnce(&ProofChallenge) -> Result<ProofPresentation, ProofNegotiationError>,
) -> Result<ProofChallenge, ProofNegotiationError> {
    if !profile.supports(CAP_REALM_PROOF) {
        return Err(ProofNegotiationError::Io(Error::new(
            ErrorKind::InvalidInput,
            "negotiate_client_profile_and_proof requires CAP_REALM_PROOF",
        )));
    }
    negotiate_client_profile_blocks(stream, profile)?;
    negotiate_client_proof_blocks(stream, build_presentation).map(|(challenge, _)| challenge)
}

fn negotiate_client_proof_blocks<S: Read + Write>(
    stream: &mut S,
    build_presentation: impl FnOnce(&ProofChallenge) -> Result<ProofPresentation, ProofNegotiationError>,
) -> Result<(ProofChallenge, ProofPresentation), ProofNegotiationError> {
    let challenge = ProofChallenge::read_from(stream)?;
    let presentation = build_presentation(&challenge)?;
    stream.write_all(&presentation.encode()?)?;
    stream.flush()?;
    let result = ProofResult::read_from(stream)?;
    if result.is_accepted() {
        Ok((challenge, presentation))
    } else {
        Err(ProofNegotiationError::Rejected(result))
    }
}

/// Negotiate an explicit opt-in profile requiring [`CAP_REALM_PROOF`] without [`CAP_MOD_PROTOCOL`]
/// (such as [`Profile::extended_114d_proof`]) on the client side.
pub fn negotiate_client_with_proof<S: Read + Write>(
    stream: &mut S,
    profile: Profile,
    build_presentation: impl FnOnce(&ProofChallenge) -> Result<ProofPresentation, ProofNegotiationError>,
) -> Result<ProofChallenge, ProofNegotiationError> {
    if profile.supports(CAP_MOD_PROTOCOL) {
        return Err(ProofNegotiationError::Io(Error::new(
            ErrorKind::InvalidInput,
            "profile also negotiates CAP_MOD_PROTOCOL",
        )));
    }
    negotiate_client_profile_and_proof(stream, profile, build_presentation)
}

/// The client side of a combined realm-proof and mod negotiation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProofOutcome {
    /// The negotiated profile without [`CAP_REALM_PROOF`]: the contract for every table-dependent field that follows.
    pub base_profile: Profile,
    /// The server's mod manifest, present when [`CAP_MOD_PROTOCOL`] was negotiated and the server accepted this client's mods.
    pub manifest_accepted: Option<ModManifest>,
    pub challenge: ProofChallenge,
    pub presentation: ProofPresentation,
}

/// Failure of [`negotiate_client_proof_and_mods`]: the proof stage or the mod stage.
#[derive(Debug)]
pub enum ProofAndModsError {
    Proof(ProofNegotiationError),
    Mods(ModNegotiationError),
}

impl std::fmt::Display for ProofAndModsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Proof(err) => err.fmt(f),
            Self::Mods(err) => err.fmt(f),
        }
    }
}

impl std::error::Error for ProofAndModsError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Proof(err) => Some(err),
            Self::Mods(err) => Some(err),
        }
    }
}

impl From<ProofNegotiationError> for ProofAndModsError {
    fn from(err: ProofNegotiationError) -> Self {
        Self::Proof(err)
    }
}

impl From<ModNegotiationError> for ProofAndModsError {
    fn from(err: ModNegotiationError) -> Self {
        Self::Mods(err)
    }
}

impl From<io::Error> for ProofAndModsError {
    fn from(err: io::Error) -> Self {
        Self::Proof(ProofNegotiationError::Io(err))
    }
}

/// Client side of [`negotiate_server_with_proof_and_mods`] on one stream: `D2RX`, the `0xED` proof exchange, then
/// (when [`CAP_MOD_PROTOCOL`] is also set) the `0xE9`–`0xEB` handshake advertising the `installed_mods` the server lists.
/// The stream is left before the `0xAF` greeting; continue with `Session::resume_after_proof`.
pub fn negotiate_client_proof_and_mods<S: Read + Write>(
    stream: &mut S,
    profile: Profile,
    installed_mods: &[ClientModEntry],
    build_presentation: impl FnOnce(&ProofChallenge) -> Result<ProofPresentation, ProofNegotiationError>,
) -> Result<ProofOutcome, ProofAndModsError> {
    if !profile.supports(CAP_REALM_PROOF) {
        return Err(ProofNegotiationError::Io(Error::new(
            ErrorKind::InvalidInput,
            "negotiate_client_proof_and_mods requires CAP_REALM_PROOF",
        ))
        .into());
    }
    negotiate_client_profile_blocks(stream, profile).map_err(ProofNegotiationError::Io)?;
    let (challenge, presentation) = negotiate_client_proof_blocks(stream, build_presentation)?;
    let (base_profile, manifest_accepted) = negotiate_client_after_proof(stream, profile, installed_mods)?;
    Ok(ProofOutcome { base_profile, manifest_accepted, challenge, presentation })
}

/// The base profile and, when [`CAP_MOD_PROTOCOL`] is set, the accepted mod manifest.
fn negotiate_client_after_proof<S: Read + Write>(
    stream: &mut S,
    profile: Profile,
    installed_mods: &[ClientModEntry],
) -> Result<(Profile, Option<ModManifest>), ModNegotiationError> {
    let manifest_accepted = if profile.supports(CAP_MOD_PROTOCOL) {
        Some(negotiate_client_mod_blocks(stream, |manifest| ModHandshake {
            mods: installed_mods
                .iter()
                .filter(|m| manifest.mods.iter().any(|s| s.mod_id == m.mod_id))
                .cloned()
                .collect(),
            refusal_reason: None,
        })?)
    } else {
        None
    };
    Ok((Profile { capabilities: profile.capabilities & !CAP_REALM_PROOF, ..profile }, manifest_accepted))
}

/// The client side of a combined seat-proof and mod negotiation; the fields are those of [`ProofOutcome`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeatProofOutcome {
    pub base_profile: Profile,
    pub manifest_accepted: Option<ModManifest>,
}

/// Client side of [`negotiate_server_with_seat_proof_and_mods`]. `sign` returns the signature over the challenge's nonce,
/// this connection's exporter and the ticket that was sent. A realm proof challenge is refused and `sign` is not called.
pub fn negotiate_client_seat_proof_and_mods<S: Read + Write>(
    stream: &mut S,
    profile: Profile,
    installed_mods: &[ClientModEntry],
    sign: impl FnOnce(&SeatChallenge) -> Result<[u8; 64], ProofNegotiationError>,
) -> Result<SeatProofOutcome, ProofAndModsError> {
    if !profile.supports(CAP_REALM_PROOF) {
        return Err(Error::new(ErrorKind::InvalidInput, "a seat proof requires CAP_REALM_PROOF").into());
    }
    negotiate_client_profile_blocks(stream, profile)?;
    let challenge = SeatChallenge::read_from(stream)?;
    let proof = SeatProof { signature: sign(&challenge)? };
    stream.write_all(&proof.encode())?;
    stream.flush()?;
    let result = ProofResult::read_from(stream)?;
    if !result.is_accepted() {
        return Err(ProofNegotiationError::Rejected(result).into());
    }
    let (base_profile, manifest_accepted) = negotiate_client_after_proof(stream, profile, installed_mods)?;
    Ok(SeatProofOutcome { base_profile, manifest_accepted })
}

#[cfg(test)]
#[path = "d2r_tests.rs"]
mod tests;

#[cfg(test)]
mod proof_and_mods_tests {
    use super::*;
    use d2_transport::PeerStream;
    use std::thread;

    fn proof_profile(mods: bool) -> Profile {
        let caps = if mods { ALL_CAPABILITIES } else { REQUIRED_CAPABILITIES };
        Profile::new(95032, caps).with_realm_proof()
    }

    fn presentation(_challenge: &ProofChallenge) -> ProofPresentation {
        ProofPresentation::new(vec![0xAB; PROOF_SIZE], vec![0xCD; 64], [7; MACHINE_HASH_SIZE])
    }

    #[test]
    fn combined_negotiation_matches_the_server_over_a_peer_stream() {
        let profile = proof_profile(true);
        let challenge = ProofChallenge::new(30, [9; 32]);
        let manifest = ModManifest { mods: vec![] };
        let (mut client, mut server) = PeerStream::test_pair().unwrap();
        let served = {
            let challenge = challenge.clone();
            thread::spawn(move || {
                negotiate_server_with_proof_and_mods(
                    &mut server,
                    profile,
                    &challenge,
                    |_| ProofResult::accepted(),
                    &manifest,
                )
                .unwrap()
            })
        };
        let outcome = negotiate_client_proof_and_mods(&mut client, profile, &[], |c| Ok(presentation(c))).unwrap();
        let (seen, handshake) = served.join().unwrap();
        assert_eq!(outcome.challenge, challenge);
        assert_eq!(outcome.presentation, seen);
        assert_eq!(outcome.base_profile, Profile::new(95032, ALL_CAPABILITIES));
        assert_eq!(outcome.manifest_accepted, Some(ModManifest::default()));
        assert!(handshake.mods.is_empty());
    }

    #[test]
    fn without_the_mod_capability_no_mod_blocks_are_exchanged() {
        let profile = proof_profile(false);
        let challenge = ProofChallenge::new(30, [1; 32]);
        let (mut client, mut server) = PeerStream::test_pair().unwrap();
        let served = {
            let challenge = challenge.clone();
            thread::spawn(move || {
                negotiate_server_with_proof(&mut server, profile, &challenge, |_| ProofResult::accepted()).unwrap()
            })
        };
        let outcome = negotiate_client_proof_and_mods(&mut client, profile, &[], |c| Ok(presentation(c))).unwrap();
        served.join().unwrap();
        assert_eq!(outcome.manifest_accepted, None);
        assert_eq!(outcome.base_profile, Profile::new(95032, REQUIRED_CAPABILITIES));
    }

    #[test]
    fn a_proof_rejection_is_reported_as_a_proof_error() {
        let profile = proof_profile(true);
        let challenge = ProofChallenge::new(30, [2; 32]);
        let (mut client, mut server) = PeerStream::test_pair().unwrap();
        let served = thread::spawn(move || {
            negotiate_server_with_proof_and_mods(
                &mut server,
                profile,
                &challenge,
                |_| ProofResult::rejected(ProofStatus::Malformed, "no"),
                &ModManifest::default(),
            )
        });
        let error = negotiate_client_proof_and_mods(&mut client, profile, &[], |c| Ok(presentation(c))).unwrap_err();
        assert!(matches!(error, ProofAndModsError::Proof(ProofNegotiationError::Rejected(_))), "{error}");
        assert!(served.join().unwrap().is_err());
    }

    #[test]
    fn a_profile_without_the_proof_capability_is_refused_before_any_io() {
        let (mut client, _server) = PeerStream::test_pair().unwrap();
        let error = negotiate_client_proof_and_mods(&mut client, Profile::new(95032, ALL_CAPABILITIES), &[], |c| {
            Ok(presentation(c))
        })
        .unwrap_err();
        assert!(matches!(error, ProofAndModsError::Proof(ProofNegotiationError::Io(_))));
    }

    const SIGNATURE: [u8; 64] = [0xC3; 64];

    fn seat_challenge() -> SeatChallenge {
        SeatChallenge { ttl_secs: 30, nonce: [9; 32] }
    }

    #[test]
    fn a_seat_proof_is_followed_by_the_mods_of_that_seat() {
        let profile = proof_profile(true);
        let (mut client, mut server) = PeerStream::test_pair().unwrap();
        let served = thread::spawn(move || {
            negotiate_server_with_seat_proof_and_mods(
                &mut server,
                profile,
                &seat_challenge(),
                |proof| {
                    assert_eq!(proof.signature, SIGNATURE);
                    ProofResult::accepted()
                },
                &ModManifest::default(),
            )
        });
        let outcome = negotiate_client_seat_proof_and_mods(&mut client, profile, &[], |challenge| {
            assert_eq!(*challenge, seat_challenge());
            Ok(SIGNATURE)
        })
        .unwrap();
        assert!(served.join().unwrap().unwrap().mods.is_empty());
        assert_eq!(outcome.base_profile, Profile::new(95032, ALL_CAPABILITIES));
        assert_eq!(outcome.manifest_accepted, Some(ModManifest::default()));
    }

    /// A mod that a D2R client may leave out must be answered here, and the server does not say yes before it looked.
    #[test]
    fn a_seat_with_limits_must_answer_every_offered_mod() {
        let profile = proof_profile(true);
        let manifest = ModManifest::default().offering_wide_states();
        let join = |answer: fn(&ModManifest) -> ModHandshake| {
            let (mut client, mut server) = PeerStream::test_pair().unwrap();
            let offer = manifest.clone();
            let served = thread::spawn(move || {
                let accept = |_: &SeatProof| ProofResult::accepted();
                negotiate_server_with_seat_proof_and_mods(&mut server, profile, &seat_challenge(), accept, &offer)
            });
            negotiate_client_profile_blocks(&mut client, profile).unwrap();
            SeatChallenge::read_from(&mut client).unwrap();
            client.write_all(&SeatProof { signature: SIGNATURE }.encode()).unwrap();
            assert!(ProofResult::read_from(&mut client).unwrap().is_accepted());
            let offered = ModManifest::read_from(&mut client).unwrap();
            client.write_all(&answer(&offered).encode().unwrap()).unwrap();
            let verdict = ModReject::read_from(&mut client).unwrap();
            assert_eq!(served.join().unwrap().is_ok(), verdict.accepted);
            verdict
        };
        assert!(join(|offer| ModHandshake::default().answering_wide_states(offer)).accepted);
        assert_eq!(join(|_| ModHandshake::default()).issues[0].reason, ModRejectReason::Missing);
        let extra = join(|offer| {
            let mut answer = ModHandshake::default().answering_wide_states(offer);
            answer.mods.push(ClientModEntry { mod_id: "dev".to_owned(), version: "1.0.0".to_owned() });
            answer
        });
        assert_eq!((extra.issues[0].reason, extra.issues[0].mod_id.as_str()), (ModRejectReason::ClientRefused, "dev"));
    }

    /// The owner's own 1.14d client is held to the same rule; a D2R client is not.
    #[test]
    fn only_the_exact_form_of_the_realm_proof_refuses_a_left_out_mod() {
        let profile = proof_profile(true);
        let manifest = ModManifest::default().offering_wide_states();
        for exact in [false, true] {
            let (mut client, mut server) = PeerStream::test_pair().unwrap();
            let offer = manifest.clone();
            let served = thread::spawn(move || {
                let challenge = ProofChallenge::new(30, [9; 32]);
                let accept = |_: &ProofPresentation| ProofResult::accepted();
                if exact {
                    negotiate_server_with_proof_and_exact_mods(&mut server, profile, &challenge, accept, &offer)
                } else {
                    negotiate_server_with_proof_and_mods(&mut server, profile, &challenge, accept, &offer)
                }
            });
            negotiate_client_profile_blocks(&mut client, profile).unwrap();
            let challenge = ProofChallenge::read_from(&mut client).unwrap();
            client.write_all(&presentation(&challenge).encode().unwrap()).unwrap();
            assert!(ProofResult::read_from(&mut client).unwrap().is_accepted());
            ModManifest::read_from(&mut client).unwrap();
            client.write_all(&ModHandshake::default().encode().unwrap()).unwrap();
            assert_eq!(ModReject::read_from(&mut client).unwrap().accepted, !exact);
            assert_eq!(served.join().unwrap().is_err(), exact);
        }
    }

    #[test]
    fn a_refused_seat_proof_ends_before_the_mods() {
        let profile = proof_profile(true);
        let (mut client, mut server) = PeerStream::test_pair().unwrap();
        let served = thread::spawn(move || {
            negotiate_server_with_seat_proof_and_mods(
                &mut server,
                profile,
                &seat_challenge(),
                |_| ProofResult::rejected(ProofStatus::InvalidProof, "no"),
                &ModManifest::default(),
            )
        });
        let error =
            negotiate_client_seat_proof_and_mods(&mut client, profile, &[], |_| Ok(SIGNATURE)).unwrap_err();
        assert!(matches!(error, ProofAndModsError::Proof(ProofNegotiationError::Rejected(_))), "{error}");
        assert_eq!(served.join().unwrap().unwrap_err().kind(), ErrorKind::PermissionDenied);
    }

    /// Neither side takes the other kind of proof, whoever is the one that asks for it.
    #[test]
    fn the_kind_of_proof_can_not_be_changed_on_the_wire() {
        let profile = proof_profile(false);

        let (mut client, mut server) = PeerStream::test_pair().unwrap();
        let served = thread::spawn(move || {
            negotiate_server_with_proof(&mut server, profile, &ProofChallenge::new(30, [9; 32]), |_| {
                panic!("nothing to verify")
            })
        });
        let error = negotiate_client_seat_proof_and_mods(&mut client, profile, &[], |_| {
            panic!("a session key must not sign for a realm challenge")
        })
        .unwrap_err();
        assert!(matches!(error, ProofAndModsError::Proof(ProofNegotiationError::Io(_))), "{error}");
        drop(client);
        assert!(served.join().unwrap().is_err());

        let (mut client, mut server) = PeerStream::test_pair().unwrap();
        let served = thread::spawn(move || {
            negotiate_server_with_seat_proof_and_mods(
                &mut server,
                profile,
                &seat_challenge(),
                |_| panic!("nothing to verify"),
                &ModManifest::default(),
            )
        });
        negotiate_client_profile_blocks(&mut client, profile).unwrap();
        SeatChallenge::read_from(&mut client).unwrap();
        client.write_all(&presentation(&ProofChallenge::new(30, [9; 32])).encode().unwrap()).unwrap();
        client.flush().unwrap();
        assert_eq!(ProofResult::read_from(&mut client).unwrap().status, ProofStatus::Malformed);
        assert!(served.join().unwrap().is_err());
    }
}
