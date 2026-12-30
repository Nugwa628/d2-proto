// SPDX-License-Identifier: AGPL-3.0-or-later

//! What a classic (1.14d) seat is and may do: the signed 48 bytes that a v2 ticket and its seat offer both carry.

use ed25519_dalek::VerifyingKey;

use crate::TicketError;

pub const SEAT_GRANT_LEN: usize = 48;

/// The seat plays with the 1.14d client. Set in every grant: a native seat has no grant.
pub const SEAT_CAP_CLASSIC_114D: u32 = 1;
/// An invited player may sit in an edition 3 game without the entitlement; never as class 7.
pub const SEAT_CAP_EDITION3_WITHOUT_DLC: u32 = 1 << 1;
const SEAT_CAPS_KNOWN: u32 = SEAT_CAP_CLASSIC_114D | SEAT_CAP_EDITION3_WITHOUT_DLC;

/// The mod channels a grant can name, by built-in name; the bit is the index. The developer menu has no bit.
pub const SEAT_CHANNELS: [&str; 7] = [
    "core-wide-states",
    "player-pages",
    "stash-send",
    "stash-tabs",
    "vendor-refresh",
    "belt-refill",
    "combat-telemetry",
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
    /// Proved to own the game with a Battle.net identity.
    Owner = 1,
    /// Let in by an invite, without a Battle.net identity.
    InvitedClassic = 2,
}

impl Principal {
    pub const fn code(self) -> u8 {
        self as u8
    }

    pub const fn from_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::Owner),
            2 => Some(Self::InvitedClassic),
            _ => None,
        }
    }
}

/// How the seat proves itself to the game server.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum SeatProofKind {
    /// The Battle.net identity proof (`0xED` actions 1 to 3).
    RealmProof,
    /// A signature of this Ed25519 key over the connection (`0xED` actions 4 and 5).
    DeviceKey([u8; 32]),
}

impl std::fmt::Debug for SeatProofKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::RealmProof => "RealmProof",
            Self::DeviceKey(_) => "DeviceKey",
        })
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
    /// Entitlements the gateway vouches for; only a linked device of an owner has any.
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
        {
            return Err(TicketError::BadGrant);
        }
        let without_dlc = caps.flags & SEAT_CAP_EDITION3_WITHOUT_DLC != 0;
        match (self.principal, &self.proof) {
            (Principal::Owner, SeatProofKind::RealmProof)
                if self.entitlements == 0 && !without_dlc =>
            {
                Ok(())
            }
            (Principal::Owner, SeatProofKind::DeviceKey(key)) if !without_dlc => {
                device_verifying_key(key).map(drop)
            }
            (Principal::InvitedClassic, SeatProofKind::DeviceKey(key))
                if self.entitlements == 0 =>
            {
                device_verifying_key(key).map(drop)
            }
            _ => Err(TicketError::BadGrant),
        }
    }

    pub fn encode(&self) -> Result<[u8; SEAT_GRANT_LEN], TicketError> {
        self.validate()?;
        let (proof, key) = match self.proof {
            SeatProofKind::RealmProof => (1, [0; 32]),
            SeatProofKind::DeviceKey(key) => (2, key),
        };
        let mut out = [0; SEAT_GRANT_LEN];
        out[0] = self.principal.code();
        out[1] = proof;
        out[4..8].copy_from_slice(&self.capabilities.flags.to_le_bytes());
        out[8..12].copy_from_slice(&self.capabilities.mod_channels.to_le_bytes());
        out[12..16].copy_from_slice(&self.entitlements.to_le_bytes());
        out[16..].copy_from_slice(&key);
        Ok(out)
    }

    pub fn decode(bytes: &[u8; SEAT_GRANT_LEN]) -> Result<Self, TicketError> {
        let u32_at = |at: usize| {
            u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
        };
        if bytes[2..4] != [0, 0] {
            return Err(TicketError::BadGrant);
        }
        let mut key = [0; 32];
        key.copy_from_slice(&bytes[16..]);
        let grant = Self {
            principal: Principal::from_code(bytes[0]).ok_or(TicketError::BadGrant)?,
            proof: match bytes[1] {
                1 if key == [0; 32] => SeatProofKind::RealmProof,
                2 => SeatProofKind::DeviceKey(key),
                _ => return Err(TicketError::BadGrant),
            },
            capabilities: SeatCapabilities {
                flags: u32_at(4),
                mod_channels: u32_at(8),
            },
            entitlements: u32_at(12),
        };
        grant.validate()?;
        Ok(grant)
    }

    /// The key the seat must sign with; `None` when it needs the realm proof.
    pub fn device_key(&self) -> Option<&[u8; 32]> {
        match &self.proof {
            SeatProofKind::DeviceKey(key) => Some(key),
            SeatProofKind::RealmProof => None,
        }
    }
}
