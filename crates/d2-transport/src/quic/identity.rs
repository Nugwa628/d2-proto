//! A server's TLS identity: certificate chain and private key.

use std::fmt;
use std::io;
use std::path::Path;

use sha2::{Digest, Sha256};

use super::pending;

/// A certificate chain (leaf first) and its PKCS#8 private key.
#[derive(Clone)]
pub struct Identity {
    cert_chain_der: Vec<Vec<u8>>,
    key_der: Vec<u8>,
    fingerprint: [u8; 32],
}

impl Identity {
    /// A fresh self-signed leaf naming `san_names`.
    pub fn generate_self_signed(san_names: &[String]) -> io::Result<Self> {
        let certified = rcgen::generate_simple_self_signed(san_names.to_vec()).map_err(io::Error::other)?;
        Self::from_der(vec![certified.cert.der().to_vec()], certified.signing_key.serialize_der())
    }

    /// Loads the PEM pair, or creates a self-signed one with an owner-only key file.
    pub fn load_or_create(_cert_path: &Path, _key_path: &Path) -> io::Result<Self> {
        Err(pending())
    }

    pub fn from_der(cert_chain_der: Vec<Vec<u8>>, key_der: Vec<u8>) -> io::Result<Self> {
        let leaf = cert_chain_der
            .first()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "empty certificate chain"))?;
        if key_der.is_empty() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "empty private key"));
        }
        let fingerprint = Sha256::digest(leaf).into();
        Ok(Self { cert_chain_der, key_der, fingerprint })
    }

    /// SHA-256 of the leaf certificate's DER: what a pinned client checks.
    pub fn fingerprint(&self) -> [u8; 32] {
        self.fingerprint
    }

    pub fn cert_chain_der(&self) -> &[Vec<u8>] {
        &self.cert_chain_der
    }

    pub fn leaf_der(&self) -> &[u8] {
        &self.cert_chain_der[0]
    }

    pub fn key_der(&self) -> &[u8] {
        &self.key_der
    }
}

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Identity")
            .field("fingerprint", &crate::format_fingerprint_hex(&self.fingerprint))
            .field("chain_len", &self.cert_chain_der.len())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn self_signed_identity_fingerprints_its_leaf() {
        let identity = Identity::generate_self_signed(&["node.test".to_owned()]).unwrap();
        assert_eq!(identity.fingerprint(), <[u8; 32]>::from(Sha256::digest(identity.leaf_der())));
        assert_eq!(identity.cert_chain_der().len(), 1);
        assert!(!identity.key_der().is_empty());
        let other = Identity::generate_self_signed(&["node.test".to_owned()]).unwrap();
        assert_ne!(identity.fingerprint(), other.fingerprint());
        assert!(!format!("{identity:?}").contains("key"));
        assert!(Identity::from_der(Vec::new(), vec![1]).is_err());
    }
}
