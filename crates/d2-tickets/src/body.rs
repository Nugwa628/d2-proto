use subtle::ConstantTimeEq;

use crate::crypto::{identity_ref_from_user_hash, nonce_hash, ticket_tag};
use crate::{
    FLAG_DEV_MENU, FLAG_HARDCORE, FLAG_LADDER, TICKET_BODY_LEN, TICKET_LEN, TICKET_SIG_LEN,
    TICKET_TTL_MS, TICKET_VERSION, TicketError,
};

const MAX_NAME_LEN: usize = 15;

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.ct_eq(b).into()
}

fn name_len(raw: &[u8; 16]) -> Option<usize> {
    let len = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    let valid = (1..=MAX_NAME_LEN).contains(&len) && raw[len..].iter().all(|&b| b == 0);
    valid.then_some(len)
}

fn pad16(s: &str) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[..s.len()].copy_from_slice(s.as_bytes());
    out
}

/// Validates `^[a-z0-9-]{1,15}$` and zero-pads it to 16 bytes.
pub fn encode_node_id(node_id: &str) -> Result<[u8; 16], TicketError> {
    let ok = (1..=MAX_NAME_LEN).contains(&node_id.len())
        && node_id
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-'));
    if ok {
        Ok(pad16(node_id))
    } else {
        Err(TicketError::BadNodeId)
    }
}

/// Reads a zero-padded node id, rejecting anything `encode_node_id` would not produce.
pub fn decode_node_id(raw: &[u8; 16]) -> Result<&str, TicketError> {
    let len = name_len(raw).ok_or(TicketError::BadNodeId)?;
    let s = std::str::from_utf8(&raw[..len]).map_err(|_| TicketError::BadNodeId)?;
    if s.bytes()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-'))
    {
        Ok(s)
    } else {
        Err(TicketError::BadNodeId)
    }
}

/// Validates a 1-15 byte character name without control characters and zero-pads it.
pub fn encode_character_name(name: &str) -> Result<[u8; 16], TicketError> {
    if (1..=MAX_NAME_LEN).contains(&name.len()) && !name.chars().any(char::is_control) {
        Ok(pad16(name))
    } else {
        Err(TicketError::BadCharacter)
    }
}

/// Reads a zero-padded character name, rejecting anything `encode_character_name` would not produce.
pub fn decode_character_name(raw: &[u8; 16]) -> Result<&str, TicketError> {
    let len = name_len(raw).ok_or(TicketError::BadCharacter)?;
    let s = std::str::from_utf8(&raw[..len]).map_err(|_| TicketError::BadCharacter)?;
    if s.chars().any(char::is_control) {
        Err(TicketError::BadCharacter)
    } else {
        Ok(s)
    }
}

/// The signed part of a ticket (everything but `key_id` and the signature).
/// `Debug` redacts `nonce` so raw ticket nonces are never logged.
#[derive(Clone, PartialEq, Eq)]
pub struct TicketBody {
    pub hardcore: bool,
    pub ladder: bool,
    /// The issuer verified the account may use the server's developer menu; signed with the rest of the body.
    pub dev_menu: bool,
    pub edition: u8,
    pub issued_ms: u64,
    pub ttl_ms: u32,
    pub nonce: [u8; 16],
    pub lease_id: u64,
    pub lease_epoch: u64,
    pub node_id: [u8; 16],
    pub node_cert_sha256: [u8; 32],
    pub gsid: u32,
    pub game_uid: u64,
    pub request_id: u16,
    pub account_ref: [u8; 16],
    pub character: [u8; 16],
    pub mod_manifest_sha256: [u8; 32],
    pub incarnation: [u8; 16],
    pub identity_ref: [u8; 16],
}

impl std::fmt::Debug for TicketBody {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TicketBody")
            .field("hardcore", &self.hardcore)
            .field("ladder", &self.ladder)
            .field("dev_menu", &self.dev_menu)
            .field("edition", &self.edition)
            .field("issued_ms", &self.issued_ms)
            .field("ttl_ms", &self.ttl_ms)
            .field("nonce", &"[redacted]")
            .field("lease_id", &self.lease_id)
            .field("lease_epoch", &self.lease_epoch)
            .field("node_id", &self.node_id)
            .field("node_cert_sha256", &self.node_cert_sha256)
            .field("gsid", &self.gsid)
            .field("game_uid", &self.game_uid)
            .field("request_id", &self.request_id)
            .field("account_ref", &self.account_ref)
            .field("character", &self.character)
            .field("mod_manifest_sha256", &self.mod_manifest_sha256)
            .field("incarnation", &self.incarnation)
            .field("identity_ref", &self.identity_ref)
            .finish()
    }
}

struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl Cursor<'_> {
    fn take<const N: usize>(&mut self) -> [u8; N] {
        let mut out = [0u8; N];
        out.copy_from_slice(&self.bytes[self.pos..self.pos + N]);
        self.pos += N;
        out
    }

    fn u8(&mut self) -> u8 {
        self.take::<1>()[0]
    }
}

impl TicketBody {
    /// The wire flags byte.
    pub fn flags(&self) -> u8 {
        (if self.hardcore { FLAG_HARDCORE } else { 0 })
            | (if self.ladder { FLAG_LADDER } else { 0 })
            | (if self.dev_menu { FLAG_DEV_MENU } else { 0 })
    }

    /// `issued_ms + ttl_ms`, saturating.
    pub fn expires_ms(&self) -> u64 {
        self.issued_ms.saturating_add(u64::from(self.ttl_ms))
    }

    /// `SHA-256(nonce)`, as T-CLAIM stores it.
    pub fn nonce_hash(&self) -> [u8; 32] {
        nonce_hash(&self.nonce)
    }

    pub fn node_id_str(&self) -> Result<&str, TicketError> {
        decode_node_id(&self.node_id)
    }

    pub fn character_name(&self) -> Result<&str, TicketError> {
        decode_character_name(&self.character)
    }

    /// Requires the exact ticket lifetime `TICKET_TTL_MS`.
    pub fn verify_ttl(&self) -> Result<(), TicketError> {
        if self.ttl_ms == TICKET_TTL_MS {
            Ok(())
        } else {
            Err(TicketError::BadTtl)
        }
    }

    fn validate_structure(&self) -> Result<(), TicketError> {
        decode_node_id(&self.node_id)?;
        decode_character_name(&self.character)?;
        Ok(())
    }

    /// Checks everything an issuer must satisfy: node id, character name and the exact ttl.
    pub fn validate(&self) -> Result<(), TicketError> {
        self.validate_structure()?;
        self.verify_ttl()
    }

    /// The 216 signed bytes with the given `key_id`.
    pub fn encode(&self, key_id: u8) -> Result<[u8; TICKET_BODY_LEN], TicketError> {
        self.validate()?;
        let mut out = Vec::with_capacity(TICKET_BODY_LEN);
        out.push(TICKET_VERSION);
        out.push(key_id);
        out.push(self.flags());
        out.push(self.edition);
        out.extend_from_slice(&self.issued_ms.to_le_bytes());
        out.extend_from_slice(&self.ttl_ms.to_le_bytes());
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.lease_id.to_le_bytes());
        out.extend_from_slice(&self.lease_epoch.to_le_bytes());
        out.extend_from_slice(&self.node_id);
        out.extend_from_slice(&self.node_cert_sha256);
        out.extend_from_slice(&self.gsid.to_le_bytes());
        out.extend_from_slice(&self.game_uid.to_le_bytes());
        out.extend_from_slice(&self.request_id.to_le_bytes());
        out.extend_from_slice(&self.account_ref);
        out.extend_from_slice(&self.character);
        out.extend_from_slice(&self.mod_manifest_sha256);
        out.extend_from_slice(&self.incarnation);
        out.extend_from_slice(&self.identity_ref);
        out.extend_from_slice(&[0u8; 10]);
        let mut arr = [0u8; TICKET_BODY_LEN];
        arr.copy_from_slice(&out);
        Ok(arr)
    }

    /// Stage A: the ticket's edition, hardcore and ladder bits against the game.
    pub fn verify_edition_mode(
        &self,
        edition: u8,
        hardcore: bool,
        ladder: bool,
    ) -> Result<(), TicketError> {
        if self.edition != edition {
            return Err(TicketError::WrongEdition);
        }
        if self.hardcore != hardcore {
            return Err(TicketError::WrongHardcore);
        }
        if self.ladder != ladder {
            return Err(TicketError::WrongLadder);
        }
        Ok(())
    }

    pub fn verify_game_uid(&self, game_uid: u64) -> Result<(), TicketError> {
        if self.game_uid == game_uid {
            Ok(())
        } else {
            Err(TicketError::WrongGameUid)
        }
    }

    /// Stage B: the ticket's manifest digest against the negotiated manifest.
    pub fn verify_manifest(&self, manifest_sha256: &[u8; 32]) -> Result<(), TicketError> {
        if ct_eq(&self.mod_manifest_sha256, manifest_sha256) {
            Ok(())
        } else {
            Err(TicketError::WrongManifest)
        }
    }

    pub fn verify_identity_ref(&self, identity_ref: &[u8; 16]) -> Result<(), TicketError> {
        if ct_eq(&self.identity_ref, identity_ref) {
            Ok(())
        } else {
            Err(TicketError::WrongIdentity)
        }
    }

    /// Stage B: `SHA-256(domain || user_hash)[..16]` against the ticket's `identity_ref`.
    pub fn verify_user_hash(&self, user_hash: &[u8; 32]) -> Result<(), TicketError> {
        self.verify_identity_ref(&identity_ref_from_user_hash(user_hash))
    }
}

/// A strictly decoded ticket: key id, body and signature (not yet verified).
/// `Debug` redacts `signature` (and `body.nonce`) so raw secret bytes are never logged.
#[derive(Clone, PartialEq, Eq)]
pub struct DecodedTicket {
    pub key_id: u8,
    pub body: TicketBody,
    pub signature: [u8; TICKET_SIG_LEN],
}

impl std::fmt::Debug for DecodedTicket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DecodedTicket")
            .field("key_id", &self.key_id)
            .field("body", &self.body)
            .field("signature", &"[redacted]")
            .finish()
    }
}

impl DecodedTicket {
    /// Structural decode of exactly 280 bytes; the ttl value is checked later by `verify_ttl`.
    pub fn decode(bytes: &[u8]) -> Result<Self, TicketError> {
        if bytes.len() != TICKET_LEN {
            return Err(TicketError::BadLength);
        }
        let mut c = Cursor { bytes, pos: 0 };
        if c.u8() != TICKET_VERSION {
            return Err(TicketError::BadVersion);
        }
        let key_id = c.u8();
        let flags = c.u8();
        if flags & !(FLAG_HARDCORE | FLAG_LADDER | FLAG_DEV_MENU) != 0 {
            return Err(TicketError::BadFlags);
        }
        let body = TicketBody {
            hardcore: flags & FLAG_HARDCORE != 0,
            ladder: flags & FLAG_LADDER != 0,
            dev_menu: flags & FLAG_DEV_MENU != 0,
            edition: c.u8(),
            issued_ms: u64::from_le_bytes(c.take()),
            ttl_ms: u32::from_le_bytes(c.take()),
            nonce: c.take(),
            lease_id: u64::from_le_bytes(c.take()),
            lease_epoch: u64::from_le_bytes(c.take()),
            node_id: c.take(),
            node_cert_sha256: c.take(),
            gsid: u32::from_le_bytes(c.take()),
            game_uid: u64::from_le_bytes(c.take()),
            request_id: u16::from_le_bytes(c.take()),
            account_ref: c.take(),
            character: c.take(),
            mod_manifest_sha256: c.take(),
            incarnation: c.take(),
            identity_ref: c.take(),
        };
        let reserved: [u8; 10] = c.take();
        if reserved.iter().any(|&b| b != 0) {
            return Err(TicketError::ReservedNotZero);
        }
        let signature = c.take();
        body.validate_structure()?;
        Ok(Self {
            key_id,
            body,
            signature,
        })
    }
}

/// A signed ticket: the 280 wire bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct SignedTicket {
    key_id: u8,
    bytes: [u8; TICKET_LEN],
}

impl SignedTicket {
    pub(crate) fn new(key_id: u8, bytes: [u8; TICKET_LEN]) -> Self {
        Self { key_id, bytes }
    }

    pub fn key_id(&self) -> u8 {
        self.key_id
    }

    pub fn as_bytes(&self) -> &[u8; TICKET_LEN] {
        &self.bytes
    }

    pub fn to_vec(&self) -> Vec<u8> {
        self.bytes.to_vec()
    }

    /// The log-safe tag of this ticket.
    pub fn tag(&self) -> [u8; 8] {
        ticket_tag(&self.bytes)
    }
}

impl AsRef<[u8]> for SignedTicket {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

impl std::fmt::Debug for SignedTicket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SignedTicket")
            .field("key_id", &self.key_id)
            .finish_non_exhaustive()
    }
}
