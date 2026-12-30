// SPDX-License-Identifier: AGPL-3.0-or-later

//! 0xE8 DeviceAuth, version 1: how a 1.14d client announces itself, redeems an invite and signs in with a device key,
//! and how an owner links and revokes devices (layout: spec/bncs). A gateway takes it only over QUIC.
//!
//! A signature covers [`DeviceRequest::signed_part`]: the body without its last 64 bytes. How it is made and checked is
//! in `d2-tickets` (`DeviceKey::sign_login`, `verify_device_login`).

use std::fmt;
use std::str::FromStr;

use super::mcp_client::{check_utf8_no_ctrl, read_utf8_u8};
use super::wire::{Body, Reader, WireError, WireResult, Writer, count_u8};

pub const DEVICE_AUTH_ID: u8 = 0xe8;
pub const DEVICE_AUTH_VERSION: u8 = 1;

/// The only value of the announcement's client field.
pub const CLIENT_114D: u8 = 1;
/// `forms`: the side knows version 2 tickets and the seat proofs that belong to them.
pub const FORM_SEAT_TICKETS_V2: u32 = 1;
const FORMS_KNOWN: u32 = FORM_SEAT_TICKETS_V2;

/// The longest account name that can be chosen with an invite.
pub const MAX_INVITED_ACCOUNT_LEN: usize = 15;
/// The longest account name a reply can hold.
pub const MAX_ACCOUNT_LEN: usize = 31;
pub const MAX_DEVICE_LABEL_LEN: usize = 32;
pub const MAX_DEVICES: usize = 16;
pub const MAX_LINK_CODE_SECS: u16 = 600;
const SIGNATURE_LEN: usize = 64;

const ANNOUNCE: u8 = 0x00;
const REDEEM: u8 = 0x01;
const LOGIN: u8 = 0x02;
const LINK_CLAIM: u8 = 0x03;
const LINK_START: u8 = 0x04;
const LIST_DEVICES: u8 = 0x05;
const REVOKE_DEVICE: u8 = 0x06;
const ANNOUNCED: u8 = 0x80;
const SIGNED_IN: u8 = 0x81;
const REFUSED: u8 = 0x82;
const LINK_CODE: u8 = 0x83;
const DEVICES: u8 = 0x84;
const DEVICE_REVOKED: u8 = 0x85;

fn invalid<T>(field: &'static str) -> WireResult<T> {
    Err(WireError::InvalidValue { field })
}

/// A secret of `N` random bytes that a person types in Crockford base32, in groups of four.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct TypedCode<const N: usize>(pub [u8; N]);

/// `XXXX-XXXX-XXXX-XXXX`, 80 bits.
pub type InviteCode = TypedCode<10>;
/// `XXXX-XXXX`, 40 bits.
pub type LinkCode = TypedCode<5>;

const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// The text is no code of this length.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BadCode;

impl fmt::Display for BadCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("not a valid code")
    }
}

impl std::error::Error for BadCode {}

impl<const N: usize> TypedCode<N> {
    /// The text to show to the person it is for. There is no `Display`, so that no log prints it by accident.
    pub fn text(&self) -> String {
        const { assert!(N % 5 == 0) };
        let mut out = String::with_capacity(N * 2);
        for group in self.0.chunks_exact(5) {
            let bits = group.iter().fold(0u64, |bits, byte| bits << 8 | u64::from(*byte));
            for index in 0..8 {
                if index % 4 == 0 && !out.is_empty() {
                    out.push('-');
                }
                out.push(char::from(ALPHABET[(bits >> (35 - 5 * index)) as usize & 31]));
            }
        }
        out
    }
}

/// Reads what a person typed: any case, spaces and hyphens anywhere, `O` as 0, `I` and `L` as 1.
impl<const N: usize> FromStr for TypedCode<N> {
    type Err = BadCode;

    fn from_str(text: &str) -> Result<Self, BadCode> {
        const { assert!(N % 5 == 0) };
        let digits = text
            .chars()
            .filter(|c| *c != '-' && !c.is_whitespace())
            .map(|c| {
                let c = match c.to_ascii_uppercase() {
                    'O' => '0',
                    'I' | 'L' => '1',
                    c => c,
                };
                ALPHABET.iter().position(|known| char::from(*known) == c).ok_or(BadCode)
            })
            .collect::<Result<Vec<usize>, BadCode>>()?;
        if digits.len() * 5 != N * 8 {
            return Err(BadCode);
        }
        let mut out = [0; N];
        for (group, digits) in out.chunks_exact_mut(5).zip(digits.chunks_exact(8)) {
            let bits = digits.iter().fold(0u64, |bits, digit| bits << 5 | *digit as u64);
            group.copy_from_slice(&bits.to_be_bytes()[3..]);
        }
        Ok(Self(out))
    }
}

impl<const N: usize> fmt::Debug for TypedCode<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TypedCode([redacted])")
    }
}

/// Client to server.
#[derive(Clone, PartialEq, Eq)]
pub enum DeviceRequest {
    /// After `SID_AUTH_CHECK` and before any login: this is a 1.14d client. Unknown bits are kept and mean nothing.
    Announce { forms: u32, mod_channels: u32 },
    /// Makes the invited account and its first device.
    Redeem { code: InviteCode, account: String, device_key: [u8; 32], label: String, signature: [u8; 64] },
    Login { device_key: [u8; 32], signature: [u8; 64] },
    /// Links this device to the account that shows the code.
    LinkClaim { code: LinkCode, device_key: [u8; 32], label: String, signature: [u8; 64] },
    /// The owner asks for a link code.
    LinkStart,
    ListDevices,
    RevokeDevice { device: [u8; 8] },
}

impl fmt::Debug for DeviceRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Announce { forms, mod_channels } => {
                f.debug_struct("Announce").field("forms", forms).field("mod_channels", mod_channels).finish()
            }
            Self::Redeem { account, .. } => f.debug_struct("Redeem").field("account", account).finish_non_exhaustive(),
            Self::Login { .. } => f.debug_struct("Login").finish_non_exhaustive(),
            Self::LinkClaim { .. } => f.debug_struct("LinkClaim").finish_non_exhaustive(),
            Self::LinkStart => f.write_str("LinkStart"),
            Self::ListDevices => f.write_str("ListDevices"),
            Self::RevokeDevice { device } => f.debug_struct("RevokeDevice").field("device", device).finish(),
        }
    }
}

impl DeviceRequest {
    /// The device key and the signature of a request that has them.
    pub fn proof(&self) -> Option<(&[u8; 32], &[u8; 64])> {
        match self {
            Self::Redeem { device_key, signature, .. }
            | Self::Login { device_key, signature }
            | Self::LinkClaim { device_key, signature, .. } => Some((device_key, signature)),
            _ => None,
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
        if let Self::Redeem { signature, .. } | Self::Login { signature, .. } | Self::LinkClaim { signature, .. } =
            &mut self
        {
            *signature = sign(&part);
        }
        Ok(self)
    }
}

fn put_text(w: &mut Writer, text: &str, min: usize, max: usize, field: &'static str) -> WireResult<()> {
    check_utf8_no_ctrl(text, min, max, field)?;
    w.u8(count_u8(text.len(), field)?);
    w.bytes(text.as_bytes());
    Ok(())
}

fn get_text(r: &mut Reader<'_>, min: usize, max: usize, field: &'static str) -> WireResult<String> {
    read_utf8_u8(r, min, max, true, field, field)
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
            Self::Redeem { code, account, device_key, label, signature } => {
                put_kind(w, REDEEM);
                w.bytes(&code.0);
                put_text(w, account, 1, MAX_INVITED_ACCOUNT_LEN, "account")?;
                w.bytes(device_key);
                put_text(w, label, 0, MAX_DEVICE_LABEL_LEN, "label")?;
                w.bytes(signature);
            }
            Self::Login { device_key, signature } => {
                put_kind(w, LOGIN);
                w.bytes(device_key);
                w.bytes(signature);
            }
            Self::LinkClaim { code, device_key, label, signature } => {
                put_kind(w, LINK_CLAIM);
                w.bytes(&code.0);
                w.bytes(device_key);
                put_text(w, label, 0, MAX_DEVICE_LABEL_LEN, "label")?;
                w.bytes(signature);
            }
            Self::LinkStart => put_kind(w, LINK_START),
            Self::ListDevices => put_kind(w, LIST_DEVICES),
            Self::RevokeDevice { device } => {
                put_kind(w, REVOKE_DEVICE);
                w.bytes(device);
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
            REDEEM => Self::Redeem {
                code: TypedCode(r.array("code")?),
                account: get_text(r, 1, MAX_INVITED_ACCOUNT_LEN, "account")?,
                device_key: r.array("device_key")?,
                label: get_text(r, 0, MAX_DEVICE_LABEL_LEN, "label")?,
                signature: r.array("signature")?,
            },
            LOGIN => Self::Login { device_key: r.array("device_key")?, signature: r.array("signature")? },
            LINK_CLAIM => Self::LinkClaim {
                code: TypedCode(r.array("code")?),
                device_key: r.array("device_key")?,
                label: get_text(r, 0, MAX_DEVICE_LABEL_LEN, "label")?,
                signature: r.array("signature")?,
            },
            LINK_START => Self::LinkStart,
            LIST_DEVICES => Self::ListDevices,
            REVOKE_DEVICE => Self::RevokeDevice { device: r.array("device")? },
            _ => return invalid("kind"),
        })
    }
}

/// Who signed in; the codes are those of `d2_tickets::Principal`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum SignedInAs {
    Owner = 1,
    InvitedClassic = 2,
}

/// Why a request was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum DeviceRefusal {
    /// The realm takes no 1.14d players.
    Disabled = 1,
    /// Unknown, used, expired or revoked; the gateway never says which.
    BadCode = 2,
    BadProof = 3,
    UnknownDevice = 4,
    AccountNameTaken = 5,
    InvalidName = 6,
    RateLimited = 7,
    Banned = 8,
    /// The owner of a linked device has to prove the game again on the PC.
    OwnerProofStale = 9,
    AccountInUse = 10,
    NotAllowed = 11,
    TooManyDevices = 12,
    Unavailable = 13,
}

impl DeviceRefusal {
    pub const ALL: [Self; 13] = [
        Self::Disabled,
        Self::BadCode,
        Self::BadProof,
        Self::UnknownDevice,
        Self::AccountNameTaken,
        Self::InvalidName,
        Self::RateLimited,
        Self::Banned,
        Self::OwnerProofStale,
        Self::AccountInUse,
        Self::NotAllowed,
        Self::TooManyDevices,
        Self::Unavailable,
    ];

    pub const fn code(self) -> u32 {
        self as u32
    }

    pub fn from_code(code: u32) -> Option<Self> {
        Self::ALL.into_iter().find(|reason| reason.code() == code)
    }
}

/// One linked device. Times are Unix seconds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceEntry {
    pub device: [u8; 8],
    pub linked_at: u64,
    pub last_used: u64,
    pub label: String,
}

/// Server to client.
#[derive(Clone, PartialEq, Eq)]
pub enum DeviceReply {
    /// `forms` holds what both sides know and is never empty; `nonce` is for the first signed request.
    Announced { forms: u32, nonce: [u8; 32] },
    SignedIn { principal: SignedInAs, account: String },
    /// `next_nonce` is for the next signed request; without one the gateway closes the connection.
    Refused { reason: DeviceRefusal, next_nonce: Option<[u8; 32]> },
    LinkCode { code: LinkCode, seconds_left: u16 },
    Devices { devices: Vec<DeviceEntry> },
    DeviceRevoked { device: [u8; 8] },
}

impl fmt::Debug for DeviceReply {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Announced { forms, .. } => f.debug_struct("Announced").field("forms", forms).finish_non_exhaustive(),
            Self::SignedIn { principal, account } => {
                f.debug_struct("SignedIn").field("principal", principal).field("account", account).finish()
            }
            Self::Refused { reason, next_nonce } => {
                f.debug_struct("Refused").field("reason", reason).field("closing", &next_nonce.is_none()).finish()
            }
            Self::LinkCode { seconds_left, .. } => {
                f.debug_struct("LinkCode").field("seconds_left", seconds_left).finish_non_exhaustive()
            }
            Self::Devices { devices } => f.debug_struct("Devices").field("devices", devices).finish(),
            Self::DeviceRevoked { device } => f.debug_struct("DeviceRevoked").field("device", device).finish(),
        }
    }
}

fn check_forms(forms: u32) -> WireResult<()> {
    if forms == 0 || forms & !FORMS_KNOWN != 0 {
        return invalid("forms");
    }
    Ok(())
}

fn check_seconds(seconds: u16) -> WireResult<()> {
    if !(1..=MAX_LINK_CODE_SECS).contains(&seconds) {
        return invalid("seconds_left");
    }
    Ok(())
}

impl Body for DeviceReply {
    fn encode_body(&self, w: &mut Writer) -> WireResult<()> {
        match self {
            Self::Announced { forms, nonce } => {
                check_forms(*forms)?;
                if *nonce == [0; 32] {
                    return invalid("nonce");
                }
                put_kind(w, ANNOUNCED);
                w.u32(*forms);
                w.bytes(nonce);
            }
            Self::SignedIn { principal, account } => {
                put_kind(w, SIGNED_IN);
                w.u8(*principal as u8);
                put_text(w, account, 1, MAX_ACCOUNT_LEN, "account")?;
            }
            Self::Refused { reason, next_nonce } => {
                if *next_nonce == Some([0; 32]) {
                    return invalid("next_nonce");
                }
                put_kind(w, REFUSED);
                w.u32(reason.code());
                w.bytes(&next_nonce.unwrap_or_default());
            }
            Self::LinkCode { code, seconds_left } => {
                check_seconds(*seconds_left)?;
                put_kind(w, LINK_CODE);
                w.bytes(&code.0);
                w.u16(*seconds_left);
            }
            Self::Devices { devices } => {
                if devices.len() > MAX_DEVICES {
                    return invalid("count");
                }
                put_kind(w, DEVICES);
                w.u8(count_u8(devices.len(), "count")?);
                for entry in devices {
                    w.bytes(&entry.device);
                    w.u64(entry.linked_at);
                    w.u64(entry.last_used);
                    put_text(w, &entry.label, 0, MAX_DEVICE_LABEL_LEN, "label")?;
                }
            }
            Self::DeviceRevoked { device } => {
                put_kind(w, DEVICE_REVOKED);
                w.bytes(device);
            }
        }
        Ok(())
    }

    fn decode_body(r: &mut Reader<'_>) -> WireResult<Self> {
        Ok(match get_kind(r)? {
            ANNOUNCED => {
                let forms = r.u32("forms")?;
                check_forms(forms)?;
                let nonce = r.array("nonce")?;
                if nonce == [0; 32] {
                    return invalid("nonce");
                }
                Self::Announced { forms, nonce }
            }
            SIGNED_IN => Self::SignedIn {
                principal: match r.u8("principal")? {
                    1 => SignedInAs::Owner,
                    2 => SignedInAs::InvitedClassic,
                    _ => return invalid("principal"),
                },
                account: get_text(r, 1, MAX_ACCOUNT_LEN, "account")?,
            },
            REFUSED => {
                let Some(reason) = DeviceRefusal::from_code(r.u32("reason")?) else {
                    return invalid("reason");
                };
                let nonce = r.array("next_nonce")?;
                Self::Refused { reason, next_nonce: (nonce != [0; 32]).then_some(nonce) }
            }
            LINK_CODE => {
                let code = TypedCode(r.array("code")?);
                let seconds_left = r.u16("seconds_left")?;
                check_seconds(seconds_left)?;
                Self::LinkCode { code, seconds_left }
            }
            DEVICES => {
                let count = usize::from(r.u8("count")?);
                if count > MAX_DEVICES {
                    return invalid("count");
                }
                let devices = (0..count)
                    .map(|_| {
                        Ok(DeviceEntry {
                            device: r.array("device")?,
                            linked_at: r.u64("linked_at")?,
                            last_used: r.u64("last_used")?,
                            label: get_text(r, 0, MAX_DEVICE_LABEL_LEN, "label")?,
                        })
                    })
                    .collect::<WireResult<_>>()?;
                Self::Devices { devices }
            }
            DEVICE_REVOKED => Self::DeviceRevoked { device: r.array("device")? },
            _ => return invalid("kind"),
        })
    }
}
