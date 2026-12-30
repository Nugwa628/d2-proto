// SPDX-License-Identifier: AGPL-3.0-or-later

//! What a classic (1.14d) seat is and may do: the signed 48 bytes that a v2 ticket and its seat offer both carry.

use ed25519_dalek::VerifyingKey;

use crate::TicketError;

pub const SEAT_GRANT_LEN: usize = 48;

/// The seat plays with the 1.14d client. Set in every grant: a native seat has no grant.
pub const SEAT_CAP_CLASSIC_114D: u32 = 1;
/// The player may sit in an edition 3 game without the entitlement; never as class 7.
pub const SEAT_CAP_EDITION3_WITHOUT_DLC: u32 = 1 << 1;
const SEAT_CAPS_KNOWN: u32 = SEAT_CAP_CLASSIC_114D | SEAT_CAP_EDITION3_WITHOUT_DLC;

/// Channels a grant can name, bit = index; `dev-menu` (bit 7) is opt-in by policy, not a default.
pub const SEAT_CHANNELS: [&str; 8] = [
    "core-wide-states",
    "player-pages",
    "stash-send",
    "stash-tabs",
    "vendor-refresh",
    "belt-refill",
    "combat-telemetry",
    "dev-menu",
];
pub const SEAT_CHANNELS_KNOWN: u32 = (1 << SEAT_CHANNELS.len()) - 1;

/// The grant bit of the built-in `name`, or `None` when a classic seat can never get that channel.
pub fn seat_channel_bit(name: &str) -> Option<u32> {
    SEAT_CHANNELS
        .iter()
        .position(|known| *known == name)
        .map(|index| 1 << index)
}

/// Who the player is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Principal {
    /// Signed in to a classic account with its name and password. Code 1 was once another kind and stays refused.
    Classic = 2,
}

impl Principal {
    pub const fn code(self) -> u8 {
        self as u8
    }

    pub const fn from_code(code: u8) -> Option<Self> {
        match code {
            2 => Some(Self::Classic),
            _ => None,
        }
    }
}

/// How the seat proves itself to the game server.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum SeatProofKind {
    /// A signature of this Ed25519 key over the connection (`0xED` actions 4 and 5).
    SessionKey([u8; 32]),
}

/// Code 1 was once another kind and stays refused.
const PROOF_SESSION_KEY: u8 = 2;

impl std::fmt::Debug for SeatProofKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SessionKey")
    }
}

/// The signed limits of a classic seat.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SeatCapabilities {
    /// `SEAT_CAP_*` bits.
    pub flags: u32,
    /// Bits of [`SEAT_CHANNELS`].
    pub mod_channels: u32,
}

impl SeatCapabilities {
    pub const fn classic(mod_channels: u32) -> Self {
        Self {
            flags: SEAT_CAP_CLASSIC_114D,
            mod_channels,
        }
    }

    /// Whether the seat may use the built-in `name`; an unknown name is never allowed.
    pub fn allows_channel(self, name: &str) -> bool {
        seat_channel_bit(name).is_some_and(|bit| self.mod_channels & bit != 0)
    }
}

/// Principal, proof and limits of one classic seat. `encode` and `decode` enforce the same rules.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SeatGrant {
    pub principal: Principal,
    pub proof: SeatProofKind,
    pub capabilities: SeatCapabilities,
    /// Always 0: a classic seat has no entitlements.
    pub entitlements: u32,
}

/// An Ed25519 public key that a signature can be checked against: on the curve and not of small order.
pub(crate) fn device_verifying_key(key: &[u8; 32]) -> Result<VerifyingKey, TicketError> {
    match VerifyingKey::from_bytes(key) {
        Ok(key) if !key.is_weak() => Ok(key),
        _ => Err(TicketError::BadDeviceKey),
    }
}

impl SeatGrant {
    pub fn validate(&self) -> Result<(), TicketError> {
        let caps = self.capabilities;
        if caps.flags & !SEAT_CAPS_KNOWN != 0
            || caps.flags & SEAT_CAP_CLASSIC_114D == 0
            || caps.mod_channels & !SEAT_CHANNELS_KNOWN != 0
            || self.entitlements != 0
        {
            return Err(TicketError::BadGrant);
        }
        device_verifying_key(self.session_key()).map(drop)
    }

    pub fn encode(&self) -> Result<[u8; SEAT_GRANT_LEN], TicketError> {
        self.validate()?;
        let mut out = [0; SEAT_GRANT_LEN];
        out[0] = self.principal.code();
        out[1] = PROOF_SESSION_KEY;
        out[4..8].copy_from_slice(&self.capabilities.flags.to_le_bytes());
        out[8..12].copy_from_slice(&self.capabilities.mod_channels.to_le_bytes());
        out[12..16].copy_from_slice(&self.entitlements.to_le_bytes());
        out[16..].copy_from_slice(self.session_key());
        Ok(out)
    }

    pub fn decode(bytes: &[u8; SEAT_GRANT_LEN]) -> Result<Self, TicketError> {
        let u32_at = |at: usize| {
            u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
        };
        if bytes[1] != PROOF_SESSION_KEY || bytes[2..4] != [0, 0] {
            return Err(TicketError::BadGrant);
        }
        let mut key = [0; 32];
        key.copy_from_slice(&bytes[16..]);
        let grant = Self {
            principal: Principal::from_code(bytes[0]).ok_or(TicketError::BadGrant)?,
            proof: SeatProofKind::SessionKey(key),
            capabilities: SeatCapabilities {
                flags: u32_at(4),
                mod_channels: u32_at(8),
            },
            entitlements: u32_at(12),
        };
        grant.validate()?;
        Ok(grant)
    }

    /// The key the seat must sign with.
    pub fn session_key(&self) -> &[u8; 32] {
        let SeatProofKind::SessionKey(key) = &self.proof;
        key
    }
}
