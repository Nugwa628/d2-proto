use std::fmt;

use crate::keys::KeyState;

/// Why a ticket could not be encoded, decoded, signed or verified.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TicketError {
    BadLength,
    BadVersion,
    BadFlags,
    ReservedNotZero,
    BadTtl,
    BadNodeId,
    BadCharacter,
    NoActiveKey,
    Random,
    UnknownKey,
    KeyRetired,
    KeyCompromised,
    BadSignature,
    WrongNode,
    WrongNodeCert,
    WrongGsid,
    WrongIncarnation,
    WrongEdition,
    WrongHardcore,
    WrongLadder,
    WrongGameUid,
    WrongManifest,
    WrongIdentity,
    NotYetValid,
    Expired,
    /// The seat grant breaks a rule of its form.
    BadGrant,
    /// Not a usable Ed25519 public key.
    BadDeviceKey,
}

impl fmt::Display for TicketError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::BadLength => "ticket length does not fit its version",
            Self::BadVersion => "unsupported ticket version",
            Self::BadFlags => "unknown or reserved ticket flag bits",
            Self::ReservedNotZero => "reserved ticket bytes are not zero",
            Self::BadTtl => "ticket ttl is not the fixed ticket lifetime",
            Self::BadNodeId => "invalid node id field",
            Self::BadCharacter => "invalid character name field",
            Self::NoActiveKey => "no active ticket signing key",
            Self::Random => "no random bytes available",
            Self::UnknownKey => "ticket signed with an unknown key id",
            Self::KeyRetired => "ticket signed with a retired key",
            Self::KeyCompromised => "ticket signed with a compromised key",
            Self::BadSignature => "ticket signature does not verify",
            Self::WrongNode => "ticket is for another node",
            Self::WrongNodeCert => "ticket is bound to another node certificate",
            Self::WrongGsid => "ticket is for another game server id",
            Self::WrongIncarnation => "ticket is for another node incarnation",
            Self::WrongEdition => "ticket edition does not match the game",
            Self::WrongHardcore => "ticket hardcore flag does not match the game",
            Self::WrongLadder => "ticket ladder flag does not match the game",
            Self::WrongGameUid => "ticket is for another game",
            Self::WrongManifest => "ticket manifest does not match the negotiated manifest",
            Self::WrongIdentity => "ticket identity does not match the logged-in identity",
            Self::NotYetValid => "ticket is issued in the future",
            Self::Expired => "ticket has expired",
            Self::BadGrant => "invalid seat grant",
            Self::BadDeviceKey => "unusable session key",
        })
    }
}

impl std::error::Error for TicketError {}

/// Why a key could not be made, loaded, saved or rotated.
#[derive(Debug)]
pub enum KeyError {
    Io(std::io::Error),
    Pkcs8,
    Pem,
    Random,
    BadPublicKey(u8),
    DuplicateKeyId(u8),
    NonMonotonicKeyId(u8),
    NextAlreadyStaged,
    UnknownKey(u8),
    WrongState { key_id: u8, state: KeyState },
    InvalidEntries,
}

impl fmt::Display for KeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "key file: {e}"),
            Self::Pkcs8 => f.write_str("not an Ed25519 PKCS#8 private key"),
            Self::Pem => f.write_str("malformed PEM private key"),
            Self::Random => f.write_str("no random bytes available"),
            Self::BadPublicKey(id) => write!(f, "key {id} is not a valid Ed25519 public key"),
            Self::DuplicateKeyId(id) => write!(f, "key id {id} appears twice"),
            Self::NonMonotonicKeyId(id) => write!(f, "key id {id} does not increase"),
            Self::NextAlreadyStaged => f.write_str("a next key is already staged"),
            Self::UnknownKey(id) => write!(f, "no key with id {id}"),
            Self::WrongState { key_id, state } => {
                write!(f, "key {key_id} is {state:?}, which does not allow this")
            }
            Self::InvalidEntries => f.write_str("inconsistent key entries"),
        }
    }
}

impl std::error::Error for KeyError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<std::io::Error> for KeyError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

/// Why a nonce was not admitted to the replay cache.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReplayError {
    Replayed,
    Busy,
}

impl fmt::Display for ReplayError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Replayed => "ticket already used",
            Self::Busy => "replay cache is full of unexpired tickets",
        })
    }
}

impl std::error::Error for ReplayError {}
