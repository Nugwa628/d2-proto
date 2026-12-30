use sha2::{Digest, Sha256};

use crate::{
    ACCOUNT_REF_DOMAIN, CLASSIC_IDENTITY_REF_DOMAIN, IDENTITY_REF_DOMAIN, TAG_DOMAIN, TicketError,
};

pub(crate) fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

fn truncate16(d: [u8; 32]) -> [u8; 16] {
    let mut out = [0u8; 16];
    out.copy_from_slice(&d[..16]);
    out
}

/// `SHA-256("d2-tickets/uh/v1\0" || user_hash)[..16]`.
pub fn identity_ref_from_user_hash(user_hash: &[u8; 32]) -> [u8; 16] {
    truncate16(sha256(&[IDENTITY_REF_DOMAIN, user_hash]))
}

/// `SHA-256("d2-tickets/classic/v1\0" || account_key)[..16]`, never all zero: the `identity_ref` of a classic account.
pub fn identity_ref_from_classic(account_key: &str) -> [u8; 16] {
    non_zero(truncate16(sha256(&[
        CLASSIC_IDENTITY_REF_DOMAIN,
        account_key.as_bytes(),
    ])))
}

pub(crate) fn non_zero(mut id: [u8; 16]) -> [u8; 16] {
    if id == [0; 16] {
        id[15] = 1;
    }
    id
}

/// `SHA-256(nonce)`, the nonce hash the store keeps instead of the nonce.
pub fn nonce_hash(nonce: &[u8; 16]) -> [u8; 32] {
    sha256(&[nonce])
}

/// `SHA-256("d2-tickets/acct/v1\0" || account_key)[..16]`.
pub fn account_ref_from_key(account_key: &str) -> [u8; 16] {
    truncate16(sha256(&[ACCOUNT_REF_DOMAIN, account_key.as_bytes()]))
}

/// A log-safe 8-byte tag of a whole ticket that reveals neither nonce nor signature.
pub fn ticket_tag(ticket_bytes: &[u8]) -> [u8; 8] {
    let d = sha256(&[TAG_DOMAIN, ticket_bytes]);
    let mut out = [0u8; 8];
    out.copy_from_slice(&d[..8]);
    out
}

/// A fresh random 16-byte ticket nonce.
pub fn generate_nonce() -> Result<[u8; 16], TicketError> {
    let mut n = [0u8; 16];
    getrandom::fill(&mut n).map_err(|_| TicketError::Random)?;
    Ok(n)
}
