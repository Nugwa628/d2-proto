// SPDX-License-Identifier: AGPL-3.0-or-later

//! TEST ONLY: made-up owner proofs for a local test realm, behind the `rig-proof` feature.
//!
//! They stand in for the Battle.net proof and prove nothing. They are still bound to the connection and its nonce.
//! The identity is a hash of the name in the token, so a rig login can never name a real Battle.net identity.

use subtle::ConstantTimeEq;

use crate::crypto::sha256;

/// What a test build prints with its version and at its start.
pub const NOTICE: &str = "+rig-proof (TEST BUILD, loopback only)";
/// The length of the proof field in the `0xED` presentation.
pub const RIG_PROOF_LEN: usize = 4125;
const TOKEN_MAGIC: &[u8] = b"RIGP\x01";
const PROOF_DOMAIN: &[u8] = b"d2-rig-proof/v1\0";
const USER_DOMAIN: &[u8] = b"d2-rig-proof/user/v1\0";
const MAX_NAME_LEN: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RigLogin {
    pub user_hash: [u8; 32],
    pub entitlements: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RigPresentation {
    pub token: Vec<u8>,
    pub machine_hash: [u8; 20],
    pub proof: Vec<u8>,
}

pub fn user_hash(name: &str) -> [u8; 32] {
    sha256(&[USER_DOMAIN, name.as_bytes()])
}

fn proof(nonce: &[u8], exporter: &[u8; 32], token: &[u8], machine_hash: &[u8]) -> Vec<u8> {
    let digest = sha256(&[
        PROOF_DOMAIN,
        nonce,
        exporter,
        &sha256(&[token]),
        machine_hash,
    ]);
    let mut out = vec![0; RIG_PROOF_LEN];
    out[..32].copy_from_slice(&digest);
    out
}

/// The made-up answer of the player `name` to a challenge; `None` when the name is not 1 to 32 bytes long.
pub fn present(
    name: &str,
    entitlements: u32,
    nonce: &[u8; 32],
    exporter: &[u8; 32],
) -> Option<RigPresentation> {
    if !(1..=MAX_NAME_LEN).contains(&name.len()) {
        return None;
    }
    let machine_hash = [0x52; 20];
    let mut token = TOKEN_MAGIC.to_vec();
    token.extend_from_slice(&entitlements.to_le_bytes());
    token.push(name.len() as u8);
    token.extend_from_slice(name.as_bytes());
    Some(RigPresentation {
        proof: proof(nonce, exporter, &token, &machine_hash),
        token,
        machine_hash,
    })
}

/// Checks a made-up answer against the challenge's nonce and this connection's exporter.
pub fn verify(
    nonce: &[u8; 32],
    exporter: &[u8; 32],
    presented_proof: &[u8],
    token: &[u8],
    machine_hash: &[u8],
) -> Option<RigLogin> {
    if machine_hash.len() != 20 {
        return None;
    }
    let expected = proof(nonce, exporter, token, machine_hash);
    if !bool::from(expected.as_slice().ct_eq(presented_proof)) {
        return None;
    }
    let (entitlements, rest) = token.strip_prefix(TOKEN_MAGIC)?.split_first_chunk::<4>()?;
    let (&len, name) = rest.split_first()?;
    let name = std::str::from_utf8(name).ok()?;
    let valid = usize::from(len) == name.len() && (1..=MAX_NAME_LEN).contains(&name.len());
    valid.then(|| RigLogin {
        user_hash: user_hash(name),
        entitlements: u32::from_le_bytes(*entitlements),
    })
}
