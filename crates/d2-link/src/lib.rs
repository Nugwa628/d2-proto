//! Wire codecs, save-group framing, enrollment bundles and virtual clocks for the `d2-node/1` hub-node link.

use std::fmt;
use std::io;

use sha2::{Digest, Sha256};

pub mod audit;
pub mod bundle;
pub mod clock;
pub mod control;
pub mod streams;
mod wire;

pub use audit::{
    AUDIT_GENESIS_HASH, AUDIT_PAYLOAD_VERSION, AuditChainBuilder, AuditChainError,
    AuditChainVerifier, AuditEvent, AuditEventKind, MAX_AUDIT_CHARACTER_LEN, MAX_AUDIT_DETAIL_LEN,
    VerifiedAuditEntry,
};
pub use bundle::LinkBundle;
#[cfg(any(all(target_os = "linux", target_pointer_width = "64"), windows))]
pub use clock::SystemFenceClock;
pub use clock::{
    AuthClock, FenceClock, FenceTracker, HubOffsetEwma, MonotonicFenceClock, StartupHold,
    SystemAuthClock, VirtualAuthClock, VirtualFenceClock,
};
pub use control::{
    ClassicSeatOffer, ControlFrame, EDITION_MASK_CLASSIC_CLASS7, EDITION_MASK_CLASSIC_SEATS,
    HeartbeatAck, PunchHint, SeatEnd, SeatEndReason, SeatOffer, SeatTakeDevice, Welcome,
    read_control_frame, write_control_frame,
};
pub use streams::{JournalRecord, SaveGroup, SeatRecord};

pub const LINK_PROTOCOL_VERSION: u16 = 1;

pub const MAX_CONTROL_FRAME_LEN: usize = 65_536;
pub const CONTROL_CHANNEL_BOUND: usize = 256;

pub const MAGIC_SAVE_GROUP: [u8; 4] = *b"D2SG";
pub const MAX_SAVE_GROUP_LEN: usize = 16 * 1024 * 1024 + 64 * 1024;
pub const MAGIC_JOURNAL: [u8; 4] = *b"D2JR";
pub const MAX_JOURNAL_LEN: usize = 1024 * 1024;
pub const MAGIC_SEAT_RECORD: [u8; 4] = *b"D2SR";
pub const MAX_SEAT_RECORD_LEN: usize = 2 * 1024 * 1024 + 1024;
pub const MAX_IMAGE_LEN: usize = 1024 * 1024;

pub const HEARTBEAT_INTERVAL_MS: u32 = 2_000;
pub const REMOTE_LEASE_TTL_MS: u32 = 30_000;
pub const LOCAL_LEASE_TTL_MS: u32 = 10_000;
pub const REMOTE_FENCE_MARGIN_MS: u32 = 5_000;
pub const LOCAL_FENCE_MARGIN_MS: u32 = 2_000;
pub const REMOTE_DEGRADED_AFTER_MS: u32 = 10_000;
pub const LOCAL_DEGRADED_AFTER_MS: u32 = 4_000;
pub const OFFER_TTL_MS: u32 = 30_000;
pub const ADMITTING_TTL_MS: u32 = 20_000;
pub const TAKE_ACK_DEADLINE_MS: u32 = 6_000;
pub const UNLISTED_REVOKE_GRACE_MS: u32 = 4_000;
pub const REMOTE_RECEIPT_TIMEOUT_MS: u32 = 20_000;
pub const LOCAL_RECEIPT_TIMEOUT_MS: u32 = 10_000;
pub const DIRTY_EXHAUSTION_MS: u32 = 300_000;
pub const FRESH_HELLO_LIFETIME_MS: u32 = 60_000;

pub const EXIT_CODE_SUPERSEDED: i32 = 75;
pub const EXIT_CODE_FRESH_HELLO_EXPIRED: i32 = 76;

pub const ZERO_GROUP_ID: [u8; 16] = [0; 16];
pub const ZERO_INCARNATION: [u8; 16] = [0; 16];

const GAME_PASSWORD_DOMAIN: &[u8] = b"d2link/gpw\0";

/// Why a link frame, stream record, bundle or helper failed.
#[derive(Debug)]
pub enum LinkError {
    /// A malformed, truncated, oversized, trailing-byte or otherwise invalid wire value (`LPRO`).
    Protocol(&'static str),
    /// An invalid or unreadable enrollment bundle.
    Bundle(String),
    /// No random bytes were available.
    Random,
    Io(io::Error),
}

pub type LinkResult<T> = Result<T, LinkError>;

impl LinkError {
    /// The 32-bit ASCII close code for a protocol violation.
    pub const PROTOCOL_CODE: [u8; 4] = *b"LPRO";

    /// The close code to send the peer for this error, if it is a wire violation.
    pub fn close_code(&self) -> Option<[u8; 4]> {
        matches!(self, Self::Protocol(_)).then_some(Self::PROTOCOL_CODE)
    }
}

impl fmt::Display for LinkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Protocol(why) => write!(f, "link protocol violation: {why}"),
            Self::Bundle(why) => write!(f, "link bundle: {why}"),
            Self::Random => f.write_str("no random bytes available"),
            Self::Io(err) => write!(f, "link i/o: {err}"),
        }
    }
}

impl std::error::Error for LinkError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<io::Error> for LinkError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

/// `SHA-256("d2link/gpw\0" || game_uid_le || password)`, or all zero for no password.
pub fn game_password_digest(game_uid: u64, password: &str) -> [u8; 32] {
    if password.is_empty() {
        return [0; 32];
    }
    let mut hasher = Sha256::new();
    hasher.update(GAME_PASSWORD_DOMAIN);
    hasher.update(game_uid.to_le_bytes());
    hasher.update(password.as_bytes());
    hasher.finalize().into()
}

fn random_nonzero_16() -> LinkResult<[u8; 16]> {
    loop {
        let mut out = [0u8; 16];
        getrandom::fill(&mut out).map_err(|_| LinkError::Random)?;
        if out != [0u8; 16] {
            return Ok(out);
        }
    }
}

pub fn random_group_id() -> LinkResult<[u8; 16]> {
    random_nonzero_16()
}

pub fn random_boot_id() -> LinkResult<[u8; 16]> {
    random_nonzero_16()
}

pub fn random_hello_nonce() -> LinkResult<[u8; 16]> {
    random_nonzero_16()
}

pub fn random_attempt_id() -> LinkResult<[u8; 16]> {
    random_nonzero_16()
}

pub fn random_incarnation() -> LinkResult<[u8; 16]> {
    random_nonzero_16()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_digest_is_zero_for_no_password_and_domain_separated() {
        assert_eq!(game_password_digest(7, ""), [0; 32]);
        let a = game_password_digest(7, "pw");
        assert_eq!(a, game_password_digest(7, "pw"));
        assert_ne!(a, [0; 32]);
        assert_ne!(a, game_password_digest(8, "pw"));
        assert_ne!(a, game_password_digest(7, "pw2"));
        let mut hasher = Sha256::new();
        hasher.update(b"d2link/gpw\0");
        hasher.update(7u64.to_le_bytes());
        hasher.update(b"pw");
        assert_eq!(a, <[u8; 32]>::from(hasher.finalize()));
    }

    #[test]
    fn random_ids_are_nonzero_and_distinct() {
        let draws = [
            random_group_id().unwrap(),
            random_boot_id().unwrap(),
            random_hello_nonce().unwrap(),
            random_attempt_id().unwrap(),
            random_incarnation().unwrap(),
        ];
        for (i, a) in draws.iter().enumerate() {
            assert_ne!(*a, ZERO_GROUP_ID);
            assert!(draws[i + 1..].iter().all(|b| a != b));
        }
        assert_eq!(ZERO_GROUP_ID, ZERO_INCARNATION);
    }

    #[test]
    fn protocol_errors_map_to_lpro() {
        assert_eq!(LinkError::Protocol("x").close_code(), Some(*b"LPRO"));
        assert_eq!(LinkError::Random.close_code(), None);
    }

    #[test]
    fn timing_constants_keep_the_fence_margins_inside_the_leases() {
        const {
            assert!(REMOTE_FENCE_MARGIN_MS < REMOTE_LEASE_TTL_MS);
            assert!(LOCAL_FENCE_MARGIN_MS < LOCAL_LEASE_TTL_MS);
            assert!(TAKE_ACK_DEADLINE_MS < UNLISTED_REVOKE_GRACE_MS + 2 * HEARTBEAT_INTERVAL_MS);
        }
    }
}
