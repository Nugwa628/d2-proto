// SPDX-License-Identifier: AGPL-3.0-or-later

//! Session keys: the Ed25519 key a 1.14d client binds to its sign-in and proves its seats with, bound to one TLS
//! connection.
//!
//! Both signatures cover `domain || exporter || nonce || SHA-256(payload)`; the domains keep a classic bind
//! from ever being a seat proof and the reverse.

use ed25519_dalek::{Signature, Signer, SigningKey};
use zeroize::Zeroizing;

use crate::TicketError;
use crate::crypto::sha256;
use crate::grant::device_verifying_key;

pub const SESSION_SIGNATURE_LEN: usize = 64;
pub const DEVICE_SIGNATURE_LEN: usize = SESSION_SIGNATURE_LEN;
const BIND_DOMAIN: &[u8] = b"d2-tickets/classic-bind/v1\0";
const SEAT_DOMAIN: &[u8] = b"d2-tickets/seat-proof/v1\0";

/// The connection a signature is bound to: its TLS exporter and the server's single-use nonce.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ProofBinding {
    pub exporter: [u8; 32],
    pub nonce: [u8; 32],
}

impl std::fmt::Debug for ProofBinding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ProofBinding([redacted])")
    }
}

fn message(domain: &[u8], binding: &ProofBinding, payload: &[u8]) -> Vec<u8> {
    [
        domain,
        &binding.exporter,
        &binding.nonce,
        &sha256(&[payload]),
    ]
    .concat()
}

/// A session's private key; wiped when dropped and never printed.
pub struct SessionKey(SigningKey);

/// The older name of [`SessionKey`].
pub type DeviceKey = SessionKey;

impl zeroize::ZeroizeOnDrop for SessionKey {}

impl std::fmt::Debug for SessionKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SessionKey([redacted])")
    }
}

impl SessionKey {
    pub fn generate() -> Result<Self, TicketError> {
        let mut seed = Zeroizing::new([0; 32]);
        getrandom::fill(&mut *seed).map_err(|_| TicketError::Random)?;
        Ok(Self::from_seed(&seed))
    }

    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Self(SigningKey::from_bytes(seed))
    }

    /// The 32 secret bytes.
    pub fn seed(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.0.to_bytes())
    }

    pub fn public(&self) -> [u8; 32] {
        self.0.verifying_key().to_bytes()
    }

    /// Signs a `0xE8` ClassicBind; `signed_part` is its body without the signature.
    pub fn sign_classic_bind(
        &self,
        binding: &ProofBinding,
        signed_part: &[u8],
    ) -> [u8; SESSION_SIGNATURE_LEN] {
        self.0
            .sign(&message(BIND_DOMAIN, binding, signed_part))
            .to_bytes()
    }

    /// Signs the seat proof for the whole ticket that was sent in this connection's preface.
    pub fn sign_seat(&self, binding: &ProofBinding, ticket: &[u8]) -> [u8; SESSION_SIGNATURE_LEN] {
        self.0
            .sign(&message(SEAT_DOMAIN, binding, ticket))
            .to_bytes()
    }
}

fn verify(
    key: &[u8; 32],
    signature: &[u8; SESSION_SIGNATURE_LEN],
    message: &[u8],
) -> Result<(), TicketError> {
    device_verifying_key(key)?
        .verify_strict(message, &Signature::from_bytes(signature))
        .map_err(|_| TicketError::BadSignature)
}

pub fn verify_classic_bind(
    key: &[u8; 32],
    signature: &[u8; SESSION_SIGNATURE_LEN],
    binding: &ProofBinding,
    signed_part: &[u8],
) -> Result<(), TicketError> {
    verify(key, signature, &message(BIND_DOMAIN, binding, signed_part))
}

/// `key` must come from the verified ticket's grant, never from the client.
pub fn verify_seat_proof(
    key: &[u8; 32],
    signature: &[u8; SESSION_SIGNATURE_LEN],
    binding: &ProofBinding,
    ticket: &[u8],
) -> Result<(), TicketError> {
    verify(key, signature, &message(SEAT_DOMAIN, binding, ticket))
}
