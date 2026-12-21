//! Ed25519-signed game-join tickets for multi-node realms: 280-byte wire format, key rotation, verification and replay cache.

mod body;
mod crypto;
mod error;
mod keys;
mod replay;
mod verify;

pub use body::{
    DecodedTicket, SignedTicket, TicketBody, decode_character_name, decode_node_id,
    encode_character_name, encode_node_id,
};
pub use crypto::{
    account_ref_from_key, generate_nonce, identity_ref_from_user_hash, nonce_hash, ticket_tag,
};
pub use error::{KeyError, ReplayError, TicketError};
pub use keys::{KeyRing, KeyState, PublicKeyEntry, SigningKeyPair, VerifierKeys};
pub use replay::ReplayCache;
pub use verify::{VerifiedTicket, VerifyContext, verify_ticket};

pub const TICKET_VERSION: u8 = 1;
pub const TICKET_BODY_LEN: usize = 216;
pub const TICKET_SIG_LEN: usize = 64;
pub const TICKET_LEN: usize = 280;
pub const SIGNING_DOMAIN: &[u8] = b"d2-tickets/v1\0";
pub const IDENTITY_REF_DOMAIN: &[u8] = b"d2-tickets/uh/v1\0";
pub const ACCOUNT_REF_DOMAIN: &[u8] = b"d2-tickets/acct/v1\0";
pub(crate) const TAG_DOMAIN: &[u8] = b"d2-tickets/tag/v1\0";
pub const FLAG_HARDCORE: u8 = 0x01;
pub const FLAG_ASSERTION: u8 = 0x02;
pub const FLAG_LADDER: u8 = 0x04;
/// The issuer verified the account may use the server's developer menu; unset on every other ticket.
pub const FLAG_DEV_MENU: u8 = 0x08;
pub const TICKET_TTL_MS: u32 = 30_000;
pub const DEFAULT_CLOCK_SKEW_MS: u64 = 5_000;
pub const MAX_REPLAY_ENTRIES: usize = 4096;

#[cfg(test)]
mod tests;
