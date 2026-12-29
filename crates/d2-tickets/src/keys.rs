// MIT License
//
// Copyright (c) 2026 Nugwa
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.
//
// Based on D2Gamma (commit 4165cf5, MIT), crates/d2-tickets/src/keys.rs: the key-file handling (owner-only, never replaced) and
// the keyed public-key set. Signing, PKCS#8, rotation states and the key ring are new (ed25519-dalek instead of ring).

use std::io::Write;
use std::path::Path;

use ed25519_dalek::pkcs8::{DecodePrivateKey, EncodePrivateKey};
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use zeroize::Zeroizing;

use crate::body::{SignedTicket, TicketBody};
use crate::seat::{SeatTicketBody, SignedSeatTicket};
use crate::{KeyError, SIGNING_DOMAIN, TICKET_BODY_LEN, TICKET_LEN, TICKET_SIG_LEN, TicketError};

const PEM_BEGIN: &str = concat!("-----BEGIN ", "PRIVATE KEY-----");
const PEM_END: &str = concat!("-----END ", "PRIVATE KEY-----");
const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Lifecycle state of a ticket key; the codes are the wire values for key frames.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyState {
    Next,
    Active,
    Previous,
    Retired,
    Compromised,
}

impl KeyState {
    pub fn code(self) -> u8 {
        match self {
            Self::Next => 1,
            Self::Active => 2,
            Self::Previous => 3,
            Self::Retired => 4,
            Self::Compromised => 5,
        }
    }

    pub fn from_code(code: u8) -> Option<Self> {
        Some(match code {
            1 => Self::Next,
            2 => Self::Active,
            3 => Self::Previous,
            4 => Self::Retired,
            5 => Self::Compromised,
            _ => return None,
        })
    }

    /// Whether tickets signed with a key in this state verify.
    pub fn verifies(self) -> bool {
        matches!(self, Self::Next | Self::Active | Self::Previous)
    }
}

/// A public key, its id and state, as key frames carry it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublicKeyEntry {
    pub key_id: u8,
    pub verifying_key: [u8; 32],
    pub state: KeyState,
}

/// An Ed25519 ticket signing key and its id.
pub struct SigningKeyPair {
    key_id: u8,
    key: SigningKey,
}

impl std::fmt::Debug for SigningKeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SigningKeyPair")
            .field("key_id", &self.key_id)
            .finish_non_exhaustive()
    }
}

impl zeroize::ZeroizeOnDrop for SigningKeyPair {}

impl SigningKeyPair {
    pub fn generate(key_id: u8) -> Result<Self, KeyError> {
        let mut seed = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *seed).map_err(|_| KeyError::Random)?;
        Ok(Self::from_seed(key_id, &seed))
    }

    pub fn from_seed(key_id: u8, seed: &[u8; 32]) -> Self {
        Self {
            key_id,
            key: SigningKey::from_bytes(seed),
        }
    }

    pub fn from_pkcs8_der(key_id: u8, der: &[u8]) -> Result<Self, KeyError> {
        let key = SigningKey::from_pkcs8_der(der).map_err(|_| KeyError::Pkcs8)?;
        Ok(Self { key_id, key })
    }

    pub fn to_pkcs8_der(&self) -> Result<Zeroizing<Vec<u8>>, KeyError> {
        let doc = self.key.to_pkcs8_der().map_err(|_| KeyError::Pkcs8)?;
        Ok(Zeroizing::new(doc.as_bytes().to_vec()))
    }

    pub fn from_pkcs8_pem(key_id: u8, pem: &str) -> Result<Self, KeyError> {
        Self::from_pkcs8_der(key_id, &pem_to_der(pem)?)
    }

    pub fn to_pkcs8_pem(&self) -> Result<Zeroizing<String>, KeyError> {
        Ok(der_to_pem(&self.to_pkcs8_der()?))
    }

    /// Reads a PEM or DER PKCS#8 key file.
    pub fn load_pkcs8_file(key_id: u8, path: &Path) -> Result<Self, KeyError> {
        let bytes = Zeroizing::new(std::fs::read(path)?);
        match std::str::from_utf8(&bytes) {
            Ok(text) if text.trim_start().starts_with(PEM_BEGIN) => {
                Self::from_pkcs8_pem(key_id, text)
            }
            _ => Self::from_pkcs8_der(key_id, &bytes),
        }
    }

    /// Writes the key as PEM to a new owner-only file; never replaces an existing file.
    pub fn save_pkcs8_file(&self, path: &Path) -> Result<(), KeyError> {
        let pem = self.to_pkcs8_pem()?;
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(path)?;
        f.write_all(pem.as_bytes())?;
        f.sync_all()?;
        Ok(())
    }

    pub fn key_id(&self) -> u8 {
        self.key_id
    }

    pub fn verifying_key_bytes(&self) -> [u8; 32] {
        self.key.verifying_key().to_bytes()
    }

    pub fn public_entry(&self, state: KeyState) -> PublicKeyEntry {
        PublicKeyEntry {
            key_id: self.key_id,
            verifying_key: self.verifying_key_bytes(),
            state,
        }
    }

    /// Encodes `body` under this key's id and signs `SIGNING_DOMAIN || body bytes`.
    pub fn sign(&self, body: &TicketBody) -> Result<SignedTicket, TicketError> {
        let body_bytes = body.encode(self.key_id)?;
        let sig = self.sign_message(&signing_message(&body_bytes));
        let mut bytes = [0u8; TICKET_LEN];
        bytes[..TICKET_BODY_LEN].copy_from_slice(&body_bytes);
        bytes[TICKET_BODY_LEN..].copy_from_slice(&sig);
        Ok(SignedTicket::new(self.key_id, bytes))
    }

    /// Signs `message`, which starts with a ticket signing domain.
    pub(crate) fn sign_message(&self, message: &[u8]) -> [u8; TICKET_SIG_LEN] {
        self.key.sign(message).to_bytes()
    }
}

#[cfg(test)]
impl SigningKeyPair {
    pub(crate) fn sign_raw_body(&self, body_bytes: &[u8; TICKET_BODY_LEN]) -> Vec<u8> {
        let sig = self.key.sign(&signing_message(body_bytes));
        let mut out = body_bytes.to_vec();
        out.extend_from_slice(&sig.to_bytes());
        out
    }
}

pub(crate) fn signing_message(body_bytes: &[u8]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(SIGNING_DOMAIN.len() + body_bytes.len());
    msg.extend_from_slice(SIGNING_DOMAIN);
    msg.extend_from_slice(body_bytes);
    msg
}

fn der_to_pem(der: &[u8]) -> Zeroizing<String> {
    let mut b64 = Zeroizing::new(String::with_capacity(der.len().div_ceil(3) * 4));
    for chunk in der.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |acc, (i, &b)| acc | (u32::from(b) << (16 - 8 * i)));
        for i in 0..4 {
            if i <= chunk.len() {
                b64.push(B64[((n >> (18 - 6 * i)) & 63) as usize] as char);
            } else {
                b64.push('=');
            }
        }
    }
    let mut pem = Zeroizing::new(String::new());
    pem.push_str(PEM_BEGIN);
    pem.push('\n');
    for line in b64.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(line).unwrap_or_default());
        pem.push('\n');
    }
    pem.push_str(PEM_END);
    pem.push('\n');
    pem
}

fn pem_to_der(pem: &str) -> Result<Zeroizing<Vec<u8>>, KeyError> {
    let inner = pem
        .trim()
        .strip_prefix(PEM_BEGIN)
        .and_then(|s| s.strip_suffix(PEM_END))
        .ok_or(KeyError::Pem)?;
    let b64: Zeroizing<Vec<u8>> =
        Zeroizing::new(inner.bytes().filter(|b| !b.is_ascii_whitespace()).collect());
    if b64.is_empty() || !b64.len().is_multiple_of(4) {
        return Err(KeyError::Pem);
    }
    let mut out = Zeroizing::new(Vec::with_capacity(b64.len() / 4 * 3));
    let quads = b64.len() / 4;
    for (qi, quad) in b64.chunks(4).enumerate() {
        let pad = quad.iter().rev().take_while(|&&b| b == b'=').count();
        if pad > 2 || (pad > 0 && qi + 1 != quads) {
            return Err(KeyError::Pem);
        }
        let mut n = 0u32;
        for &c in &quad[..4 - pad] {
            let v = B64.iter().position(|&x| x == c).ok_or(KeyError::Pem)?;
            n = (n << 6) | v as u32;
        }
        n <<= 6 * pad as u32;
        let bytes = n.to_be_bytes();
        out.extend_from_slice(&bytes[1..4 - pad]);
    }
    Ok(out)
}

#[derive(Clone, Debug)]
struct VerifierEntry {
    entry: PublicKeyEntry,
    key: VerifyingKey,
}

/// The public keys a verifier accepts tickets from, with their states.
#[derive(Clone, Debug, Default)]
pub struct VerifierKeys {
    entries: Vec<VerifierEntry>,
}

impl VerifierKeys {
    /// Builds a verifier set; ids must be unique, with at most one Active, Next and Previous
    /// key, Next above Active above Previous.
    pub fn from_public_entries(entries: &[PublicKeyEntry]) -> Result<Self, KeyError> {
        let mut out = Vec::with_capacity(entries.len());
        for (i, e) in entries.iter().enumerate() {
            if entries[..i].iter().any(|o| o.key_id == e.key_id) {
                return Err(KeyError::DuplicateKeyId(e.key_id));
            }
            let key = VerifyingKey::from_bytes(&e.verifying_key)
                .map_err(|_| KeyError::BadPublicKey(e.key_id))?;
            out.push(VerifierEntry { entry: *e, key });
        }
        let id_of = |s: KeyState| {
            let mut it = entries.iter().filter(|e| e.state == s).map(|e| e.key_id);
            let first = it.next();
            (first, it.next().is_some())
        };
        let (next, next_dup) = id_of(KeyState::Next);
        let (active, active_dup) = id_of(KeyState::Active);
        let (prev, prev_dup) = id_of(KeyState::Previous);
        let ordered = |hi: Option<u8>, lo: Option<u8>| match (hi, lo) {
            (Some(h), Some(l)) => h > l,
            _ => true,
        };
        if next_dup || active_dup || prev_dup || !ordered(next, active) || !ordered(active, prev) {
            return Err(KeyError::InvalidEntries);
        }
        Ok(Self { entries: out })
    }

    pub fn entries(&self) -> impl Iterator<Item = &PublicKeyEntry> {
        self.entries.iter().map(|e| &e.entry)
    }

    pub fn get(&self, key_id: u8) -> Option<&PublicKeyEntry> {
        self.entries().find(|e| e.key_id == key_id)
    }

    pub fn active(&self) -> Option<&PublicKeyEntry> {
        self.entries().find(|e| e.state == KeyState::Active)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub(crate) fn verifying_key(&self, key_id: u8) -> Result<&VerifyingKey, TicketError> {
        let e = self
            .entries
            .iter()
            .find(|e| e.entry.key_id == key_id)
            .ok_or(TicketError::UnknownKey)?;
        match e.entry.state {
            KeyState::Retired => Err(TicketError::KeyRetired),
            KeyState::Compromised => Err(TicketError::KeyCompromised),
            _ => Ok(&e.key),
        }
    }
}

struct RingKey {
    entry: PublicKeyEntry,
    signer: Option<SigningKeyPair>,
}

/// The issuer's key set: signing keys with rotation (stage, activate, retire, revoke).
#[derive(Default)]
pub struct KeyRing {
    keys: Vec<RingKey>,
}

impl std::fmt::Debug for KeyRing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_list()
            .entries(self.keys.iter().map(|k| &k.entry))
            .finish()
    }
}

impl KeyRing {
    /// A ring whose only key is `active`.
    pub fn new(active: SigningKeyPair) -> Self {
        Self {
            keys: vec![RingKey {
                entry: active.public_entry(KeyState::Active),
                signer: Some(active),
            }],
        }
    }

    fn index(&self, key_id: u8) -> Result<usize, KeyError> {
        self.keys
            .iter()
            .position(|k| k.entry.key_id == key_id)
            .ok_or(KeyError::UnknownKey(key_id))
    }

    fn set_state(&mut self, key_id: u8, state: KeyState) -> Result<(), KeyError> {
        let i = self.index(key_id)?;
        let k = &mut self.keys[i];
        k.entry.state = state;
        if !state.verifies() {
            k.signer = None;
        }
        Ok(())
    }

    fn id_in_state(&self, state: KeyState) -> Option<u8> {
        self.keys
            .iter()
            .find(|k| k.entry.state == state)
            .map(|k| k.entry.key_id)
    }

    /// Stages `pair` as the Next key; its id must exceed every id the ring has seen.
    pub fn stage_next(&mut self, pair: SigningKeyPair) -> Result<(), KeyError> {
        if self.id_in_state(KeyState::Next).is_some() {
            return Err(KeyError::NextAlreadyStaged);
        }
        if self.keys.iter().any(|k| k.entry.key_id >= pair.key_id()) {
            return Err(KeyError::NonMonotonicKeyId(pair.key_id()));
        }
        self.keys.push(RingKey {
            entry: pair.public_entry(KeyState::Next),
            signer: Some(pair),
        });
        Ok(())
    }

    /// Makes the Next key `key_id` Active; the old Active becomes Previous, the old Previous Retired.
    pub fn activate(&mut self, key_id: u8) -> Result<(), KeyError> {
        let i = self.index(key_id)?;
        let state = self.keys[i].entry.state;
        if state != KeyState::Next {
            return Err(KeyError::WrongState { key_id, state });
        }
        if let Some(prev) = self.id_in_state(KeyState::Previous) {
            self.set_state(prev, KeyState::Retired)?;
        }
        if let Some(act) = self.id_in_state(KeyState::Active) {
            self.set_state(act, KeyState::Previous)?;
        }
        self.set_state(key_id, KeyState::Active)
    }

    /// Retires a Previous or Next key; the Active key cannot be retired.
    pub fn retire(&mut self, key_id: u8) -> Result<(), KeyError> {
        let i = self.index(key_id)?;
        let state = self.keys[i].entry.state;
        match state {
            KeyState::Previous | KeyState::Next => self.set_state(key_id, KeyState::Retired),
            _ => Err(KeyError::WrongState { key_id, state }),
        }
    }

    /// Marks a key Compromised and drops its signer; a compromised Active key is replaced by Next if staged.
    pub fn revoke_compromised(&mut self, key_id: u8) -> Result<(), KeyError> {
        let was_active = self.index(key_id).map(|i| self.keys[i].entry.state)? == KeyState::Active;
        self.set_state(key_id, KeyState::Compromised)?;
        if was_active && let Some(next) = self.id_in_state(KeyState::Next) {
            self.set_state(next, KeyState::Active)?;
        }
        Ok(())
    }

    pub fn active_key_id(&self) -> Option<u8> {
        self.id_in_state(KeyState::Active)
    }

    /// Signs with the Active key.
    pub fn sign(&self, body: &TicketBody) -> Result<SignedTicket, TicketError> {
        self.active_signer()?.sign(body)
    }

    /// Signs a classic seat's ticket with the Active key.
    pub fn sign_seat(&self, body: &SeatTicketBody) -> Result<SignedSeatTicket, TicketError> {
        self.active_signer()?.sign_seat(body)
    }

    fn active_signer(&self) -> Result<&SigningKeyPair, TicketError> {
        self.keys
            .iter()
            .find(|k| k.entry.state == KeyState::Active)
            .and_then(|k| k.signer.as_ref())
            .ok_or(TicketError::NoActiveKey)
    }

    pub fn public_entries(&self) -> Vec<PublicKeyEntry> {
        self.keys.iter().map(|k| k.entry).collect()
    }

    /// A snapshot verifier set of the ring's current public keys.
    pub fn verifier(&self) -> Result<VerifierKeys, KeyError> {
        VerifierKeys::from_public_entries(&self.public_entries())
    }
}
