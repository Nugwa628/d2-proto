// SPDX-License-Identifier: AGPL-3.0-or-later

//! Version 2 tickets: a version 1 body with a [`SeatGrant`], under its own signing domain, for classic seats only.

use ed25519_dalek::Signature;

use crate::body::{DecodedTicket, TicketBody};
use crate::crypto::ticket_tag;
use crate::grant::{SEAT_GRANT_LEN, SeatGrant};
use crate::keys::{SigningKeyPair, VerifierKeys};
use crate::verify::{VerifiedTicket, VerifyContext, check_bindings, verify_ticket};
use crate::{
    SEAT_SIGNING_DOMAIN, SEAT_TICKET_VERSION, TICKET_BODY_LEN, TICKET_LEN, TICKET_SIG_LEN,
    TICKET_VERSION, TicketError,
};

pub const SEAT_TICKET_BODY_LEN: usize = TICKET_BODY_LEN + SEAT_GRANT_LEN;
pub const SEAT_TICKET_LEN: usize = SEAT_TICKET_BODY_LEN + TICKET_SIG_LEN;

/// The signed part of a classic seat's ticket.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeatTicketBody {
    /// `dev_menu` must be false; classic seats authorize dev-menu via grant `mod_channels` bit 7.
    pub ticket: TicketBody,
    pub grant: SeatGrant,
}

impl SeatTicketBody {
    pub fn encode(&self, key_id: u8) -> Result<[u8; SEAT_TICKET_BODY_LEN], TicketError> {
        if self.ticket.dev_menu {
            return Err(TicketError::BadFlags);
        }
        let mut out = [0; SEAT_TICKET_BODY_LEN];
        out[..TICKET_BODY_LEN].copy_from_slice(&self.ticket.encode(key_id)?);
        out[0] = SEAT_TICKET_VERSION;
        out[TICKET_BODY_LEN..].copy_from_slice(&self.grant.encode()?);
        Ok(out)
    }

    /// Reads a v2 ticket without checking its signature, as the client does with its own ticket.
    pub fn decode_unverified(bytes: &[u8]) -> Result<Self, TicketError> {
        decode(bytes).map(|(body, _, _)| body)
    }
}

fn decode(bytes: &[u8]) -> Result<(SeatTicketBody, u8, Signature), TicketError> {
    if bytes.len() != SEAT_TICKET_LEN {
        return Err(TicketError::BadLength);
    }
    if bytes[0] != SEAT_TICKET_VERSION {
        return Err(TicketError::BadVersion);
    }
    // The shared fields are read by the v1 decoder, so both versions keep one layout and one set of rules.
    let mut v1 = [0; TICKET_LEN];
    v1[..TICKET_BODY_LEN].copy_from_slice(&bytes[..TICKET_BODY_LEN]);
    v1[0] = TICKET_VERSION;
    let shared = DecodedTicket::decode(&v1)?;
    if shared.body.dev_menu {
        return Err(TicketError::BadFlags);
    }
    let mut grant = [0; SEAT_GRANT_LEN];
    grant.copy_from_slice(&bytes[TICKET_BODY_LEN..SEAT_TICKET_BODY_LEN]);
    let mut signature = [0; TICKET_SIG_LEN];
    signature.copy_from_slice(&bytes[SEAT_TICKET_BODY_LEN..]);
    let body = SeatTicketBody {
        ticket: shared.body,
        grant: SeatGrant::decode(&grant)?,
    };
    Ok((body, shared.key_id, Signature::from_bytes(&signature)))
}

fn signing_message(body: &[u8]) -> Vec<u8> {
    [SEAT_SIGNING_DOMAIN, body].concat()
}

/// A signed v2 ticket: the 328 wire bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct SignedSeatTicket {
    bytes: [u8; SEAT_TICKET_LEN],
}

impl SignedSeatTicket {
    pub fn as_bytes(&self) -> &[u8; SEAT_TICKET_LEN] {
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

impl std::fmt::Debug for SignedSeatTicket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SignedSeatTicket").finish_non_exhaustive()
    }
}

impl SigningKeyPair {
    /// Encodes `body` under this key's id and signs `SEAT_SIGNING_DOMAIN || body bytes`.
    pub fn sign_seat(&self, body: &SeatTicketBody) -> Result<SignedSeatTicket, TicketError> {
        let body = body.encode(self.key_id())?;
        let mut bytes = [0; SEAT_TICKET_LEN];
        bytes[..SEAT_TICKET_BODY_LEN].copy_from_slice(&body);
        bytes[SEAT_TICKET_BODY_LEN..].copy_from_slice(&self.sign_message(&signing_message(&body)));
        Ok(SignedSeatTicket { bytes })
    }
}

/// A v2 ticket that passed every check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedSeatTicket {
    key_id: u8,
    body: SeatTicketBody,
    valid_until_ms: u64,
}

impl VerifiedSeatTicket {
    pub fn key_id(&self) -> u8 {
        self.key_id
    }

    pub fn body(&self) -> &TicketBody {
        &self.body.ticket
    }

    pub fn grant(&self) -> &SeatGrant {
        &self.body.grant
    }

    /// The last millisecond at which this ticket still verifies (expiry plus skew).
    pub fn valid_until_ms(&self) -> u64 {
        self.valid_until_ms
    }
}

/// A verified ticket of either version. The version alone decides which seat it opens.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AnyTicket {
    /// v1: a native seat of an owner, proved with the realm proof.
    Native(VerifiedTicket),
    /// v2: a classic seat, proved with its grant's session key.
    Classic(VerifiedSeatTicket),
}

impl AnyTicket {
    pub fn body(&self) -> &TicketBody {
        match self {
            Self::Native(ticket) => ticket.body(),
            Self::Classic(ticket) => ticket.body(),
        }
    }

    pub fn grant(&self) -> Option<&SeatGrant> {
        match self {
            Self::Native(_) => None,
            Self::Classic(ticket) => Some(ticket.grant()),
        }
    }

    pub fn valid_until_ms(&self) -> u64 {
        match self {
            Self::Native(ticket) => ticket.valid_until_ms(),
            Self::Classic(ticket) => ticket.valid_until_ms(),
        }
    }
}

/// As [`verify_ticket`], for a verifier that takes v1 and v2; each version has its own length and signing domain.
pub fn verify_any_ticket(
    bytes: &[u8],
    keys: &VerifierKeys,
    ctx: &VerifyContext,
) -> Result<AnyTicket, TicketError> {
    if bytes.first() != Some(&SEAT_TICKET_VERSION) {
        return verify_ticket(bytes, keys, ctx).map(AnyTicket::Native);
    }
    let (body, key_id, signature) = decode(bytes)?;
    keys.verifying_key(key_id)?
        .verify_strict(&signing_message(&bytes[..SEAT_TICKET_BODY_LEN]), &signature)
        .map_err(|_| TicketError::BadSignature)?;
    let valid_until_ms = check_bindings(&body.ticket, ctx)?;
    Ok(AnyTicket::Classic(VerifiedSeatTicket {
        key_id,
        body,
        valid_until_ms,
    }))
}
