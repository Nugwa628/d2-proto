// SPDX-License-Identifier: AGPL-3.0-or-later

//! 0xE8 ClassicAuth, version 1: how a 1.14d client announces itself and binds a session key to its connection before
//! it signs in with its account name and password (layout: spec/bncs, `device_auth`). A gateway takes it only over
//! QUIC.
//!
//! A signature covers [`DeviceRequest::signed_part`]: the body without its last 64 bytes. How it is made and checked is
//! in `d2-tickets` (`SessionKey::sign_classic_bind`, `verify_classic_bind`).

use std::fmt;

use super::wire::{Body, Reader, WireError, WireResult, Writer};

pub const DEVICE_AUTH_ID: u8 = 0xe8;
pub const DEVICE_AUTH_VERSION: u8 = 1;

/// The only value of the announcement's client field.
pub const CLIENT_114D: u8 = 1;
/// `forms`: the side knows version 2 tickets and the seat proofs that belong to them.
pub const FORM_SEAT_TICKETS_V2: u32 = 1;
/// `forms`: the side knows class 7 seats; only valid together with [`FORM_SEAT_TICKETS_V2`].
pub const FORM_CLASS7: u32 = 1 << 1;
const FORMS_KNOWN: u32 = FORM_SEAT_TICKETS_V2 | FORM_CLASS7;

const SIGNATURE_LEN: usize = 64;

const ANNOUNCE: u8 = 0x00;
const CLASSIC_BIND: u8 = 0x01;
const ANNOUNCED: u8 = 0x80;
const BOUND: u8 = 0x81;
const REFUSED: u8 = 0x82;

fn invalid<T>(field: &'static str) -> WireResult<T> {
    Err(WireError::InvalidValue { field })
}

/// Client to server.
#[derive(Clone, PartialEq, Eq)]
pub enum DeviceRequest {
    /// After `SID_AUTH_CHECK` and before any login: this is a 1.14d client. Unknown bits are kept and mean nothing.
    Announce { forms: u32, mod_channels: u32 },
    /// Binds the key that proves this connection's seats.
    ClassicBind { session_key: [u8; 32], signature: [u8; 64] },
}

impl fmt::Debug for DeviceRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Announce { forms, mod_channels } => {
                f.debug_struct("Announce").field("forms", forms).field("mod_channels", mod_channels).finish()
            }
            Self::ClassicBind { .. } => f.debug_struct("ClassicBind").finish_non_exhaustive(),
        }
    }
}

impl DeviceRequest {
    /// The session key and the signature of a request that has them.
    pub fn proof(&self) -> Option<(&[u8; 32], &[u8; 64])> {
        match self {
            Self::ClassicBind { session_key, signature } => Some((session_key, signature)),
            Self::Announce { .. } => None,
        }
    }

    /// The bytes that the signature covers; `None` for a request without one.
    pub fn signed_part(&self) -> WireResult<Option<Vec<u8>>> {
        if self.proof().is_none() {
            return Ok(None);
        }
        let mut body = self.to_body()?;
        body.truncate(body.len() - SIGNATURE_LEN);
        Ok(Some(body))
    }

    /// Fills in the signature that `sign` makes over the signed part.
    pub fn signed(mut self, sign: impl FnOnce(&[u8]) -> [u8; 64]) -> WireResult<Self> {
        let Some(part) = self.signed_part()? else {
            return invalid("kind");
        };
        if let Self::ClassicBind { signature, .. } = &mut self {
            *signature = sign(&part);
        }
        Ok(self)
    }
}

/// The version and then the kind.
fn get_kind(r: &mut Reader<'_>) -> WireResult<u8> {
    if r.u8("version")? != DEVICE_AUTH_VERSION {
        return invalid("version");
    }
    r.u8("kind")
}

fn put_kind(w: &mut Writer, kind: u8) {
    w.u8(DEVICE_AUTH_VERSION);
    w.u8(kind);
}

impl Body for DeviceRequest {
    fn encode_body(&self, w: &mut Writer) -> WireResult<()> {
        match self {
            Self::Announce { forms, mod_channels } => {
                put_kind(w, ANNOUNCE);
                w.u8(CLIENT_114D);
                w.u32(*forms);
                w.u32(*mod_channels);
            }
            Self::ClassicBind { session_key, signature } => {
                put_kind(w, CLASSIC_BIND);
                w.bytes(session_key);
                w.bytes(signature);
            }
        }
        Ok(())
    }

    fn decode_body(r: &mut Reader<'_>) -> WireResult<Self> {
        Ok(match get_kind(r)? {
            ANNOUNCE => {
                if r.u8("client")? != CLIENT_114D {
                    return invalid("client");
                }
                Self::Announce { forms: r.u32("forms")?, mod_channels: r.u32("mod_channels")? }
            }
            CLASSIC_BIND => {
                Self::ClassicBind { session_key: r.array("session_key")?, signature: r.array("signature")? }
            }
            _ => return invalid("kind"),
        })
    }
}

/// Why a request was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum DeviceRefusal {
    /// The realm takes no 1.14d players.
    Disabled = 1,
    BadProof = 2,
    RateLimited = 3,
    NotAllowed = 4,
    Unavailable = 5,
}

impl DeviceRefusal {
    pub const ALL: [Self; 5] =
        [Self::Disabled, Self::BadProof, Self::RateLimited, Self::NotAllowed, Self::Unavailable];

    pub const fn code(self) -> u32 {
        self as u32
    }

    pub fn from_code(code: u32) -> Option<Self> {
        Self::ALL.into_iter().find(|reason| reason.code() == code)
    }
}

/// Server to client.
#[derive(Clone, PartialEq, Eq)]
pub enum DeviceReply {
    /// `forms` holds what both sides know and is never empty; `mod_channels` holds the channels a seat can get, and
    /// unknown bits mean nothing; `nonce` is for the first signed request.
    Announced { forms: u32, mod_channels: u32, nonce: [u8; 32] },
    /// The session key belongs to this connection.
    Bound,
    /// `next_nonce` is for the next signed request; without one the gateway closes the connection.
    Refused { reason: DeviceRefusal, next_nonce: Option<[u8; 32]> },
}

impl fmt::Debug for DeviceReply {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Announced { forms, mod_channels, .. } => f
                .debug_struct("Announced")
                .field("forms", forms)
                .field("mod_channels", mod_channels)
                .finish_non_exhaustive(),
            Self::Bound => f.write_str("Bound"),
            Self::Refused { reason, next_nonce } => {
                f.debug_struct("Refused").field("reason", reason).field("closing", &next_nonce.is_none()).finish()
            }
        }
    }
}

fn check_announced(forms: u32, nonce: &[u8; 32]) -> WireResult<()> {
    if forms & FORM_SEAT_TICKETS_V2 == 0 || forms & !FORMS_KNOWN != 0 {
        return invalid("forms");
    }
    if *nonce == [0; 32] {
        return invalid("nonce");
    }
    Ok(())
}

impl Body for DeviceReply {
    fn encode_body(&self, w: &mut Writer) -> WireResult<()> {
        match self {
            Self::Announced { forms, mod_channels, nonce } => {
                check_announced(*forms, nonce)?;
                put_kind(w, ANNOUNCED);
                w.u32(*forms);
                w.u32(*mod_channels);
                w.bytes(nonce);
            }
            Self::Bound => put_kind(w, BOUND),
            Self::Refused { reason, next_nonce } => {
                if *next_nonce == Some([0; 32]) {
                    return invalid("next_nonce");
                }
                put_kind(w, REFUSED);
                w.u32(reason.code());
                w.bytes(&next_nonce.unwrap_or_default());
            }
        }
        Ok(())
    }

    fn decode_body(r: &mut Reader<'_>) -> WireResult<Self> {
        Ok(match get_kind(r)? {
            ANNOUNCED => {
                let forms = r.u32("forms")?;
                let mod_channels = r.u32("mod_channels")?;
                let nonce = r.array("nonce")?;
                check_announced(forms, &nonce)?;
                Self::Announced { forms, mod_channels, nonce }
            }
            BOUND => Self::Bound,
            REFUSED => {
                let Some(reason) = DeviceRefusal::from_code(r.u32("reason")?) else {
                    return invalid("reason");
                };
                let nonce = r.array("next_nonce")?;
                Self::Refused { reason, next_nonce: (nonce != [0; 32]).then_some(nonce) }
            }
            _ => return invalid("kind"),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NONCE: [u8; 32] = [0xf3; 32];

    fn announced_body(forms: u32) -> Vec<u8> {
        [&[1, 0x80][..], &forms.to_le_bytes(), &[0; 4], &NONCE].concat()
    }

    #[test]
    fn class7_form_round_trips_with_v2() {
        let forms = FORM_SEAT_TICKETS_V2 | FORM_CLASS7;
        let reply = DeviceReply::Announced { forms, mod_channels: 0, nonce: NONCE };
        assert_eq!(reply.to_body().unwrap(), announced_body(3));
        assert_eq!(DeviceReply::from_body(&announced_body(3)).unwrap(), reply);
    }

    #[test]
    fn class7_form_alone_is_refused() {
        let reply = DeviceReply::Announced { forms: FORM_CLASS7, mod_channels: 0, nonce: NONCE };
        assert!(reply.to_body().is_err());
        assert!(DeviceReply::from_body(&announced_body(2)).is_err());
    }

    #[test]
    fn an_announcement_keeps_unknown_forms() {
        let request = DeviceRequest::Announce { forms: 0x8000_0007, mod_channels: 0 };
        let body = request.to_body().unwrap();
        assert_eq!(DeviceRequest::from_body(&body).unwrap(), request);
    }
}
