//! A server's TLS identity: certificate chain and private key.

use std::fmt;
use std::fs;
use std::io::{self, Write};
use std::path::Path;

use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use sha2::{Digest, Sha256};

/// The DNS name in a generated self-signed leaf; pinned clients check the fingerprint, not the name.
pub const SELF_SIGNED_NAME: &str = "node.d2.invalid";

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
    pub fn load_or_create(cert_path: &Path, key_path: &Path) -> io::Result<Self> {
        match (cert_path.try_exists()?, key_path.try_exists()?) {
            (true, true) => Self::from_pem_files(cert_path, key_path),
            (false, false) => {
                let identity = Self::generate_self_signed(&[SELF_SIGNED_NAME.to_owned()])?;
                write_new_file(key_path, pem_encode("PRIVATE KEY", &identity.key_der).as_bytes(), true)?;
                let mut chain = String::new();
                for cert in &identity.cert_chain_der {
                    chain.push_str(&pem_encode("CERTIFICATE", cert));
                }
                write_new_file(cert_path, chain.as_bytes(), false)?;
                Ok(identity)
            }
            (true, false) => Err(missing_half(key_path)),
            (false, true) => Err(missing_half(cert_path)),
        }
    }

    /// Loads a PEM certificate chain (leaf first) and a PEM PKCS#8 private key.
    pub fn from_pem_files(cert_path: &Path, key_path: &Path) -> io::Result<Self> {
        let chain = CertificateDer::pem_file_iter(cert_path)
            .map_err(|error| pem_error(cert_path, error))?
            .map(|cert| cert.map(|cert| cert.to_vec()))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| pem_error(cert_path, error))?;
        let key = match PrivateKeyDer::from_pem_file(key_path).map_err(|error| pem_error(key_path, error))? {
            PrivateKeyDer::Pkcs8(key) => key.secret_pkcs8_der().to_vec(),
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("{}: private key is not PKCS#8", key_path.display()),
                ));
            }
        };
        Self::from_der(chain, key)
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

fn missing_half(path: &Path) -> io::Error {
    io::Error::new(io::ErrorKind::NotFound, format!("{} is missing while its pair exists", path.display()))
}

fn pem_error(path: &Path, error: rustls_pki_types::pem::Error) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("{}: {error}", path.display()))
}

fn write_new_file(path: &Path, contents: &[u8], owner_only: bool) -> io::Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    if owner_only {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    #[cfg(not(unix))]
    let _ = owner_only;
    let mut file = options.open(path)?;
    file.write_all(contents)?;
    file.sync_all()
}

fn pem_encode(label: &str, der: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut base64 = Vec::with_capacity(der.len().div_ceil(3) * 4);
    for chunk in der.chunks(3) {
        let bits = chunk.iter().enumerate().fold(0u32, |acc, (i, &byte)| acc | u32::from(byte) << (16 - 8 * i));
        for i in 0..4 {
            base64.push(if i <= chunk.len() { ALPHABET[(bits >> (18 - 6 * i) & 0x3F) as usize] } else { b'=' });
        }
    }
    let mut out = format!("-----BEGIN {label}-----\n");
    for line in base64.chunks(64) {
        out.push_str(std::str::from_utf8(line).expect("base64 is ASCII"));
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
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

    #[test]
    fn pem_encoding_round_trips_every_padding() {
        for len in [1usize, 2, 3, 47, 48, 49, 100] {
            let der: Vec<u8> = (0..len).map(|i| (i * 37 + 11) as u8).collect();
            let pem = pem_encode("CERTIFICATE", &der);
            let parsed = CertificateDer::from_pem_slice(pem.as_bytes()).unwrap();
            assert_eq!(parsed.as_ref(), der.as_slice(), "len {len}");
        }
    }

    #[test]
    fn load_or_create_persists_and_reloads() {
        let dir = std::env::temp_dir().join(format!("d2-transport-identity-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let (cert, key) = (dir.join("node.crt"), dir.join("node.key"));
        let created = Identity::load_or_create(&cert, &key).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(&key).unwrap().permissions().mode() & 0o777, 0o600);
        }
        let loaded = Identity::load_or_create(&cert, &key).unwrap();
        assert_eq!(loaded.fingerprint(), created.fingerprint());
        assert_eq!(loaded.key_der(), created.key_der());
        fs::remove_file(&key).unwrap();
        assert_eq!(Identity::load_or_create(&cert, &key).unwrap_err().kind(), io::ErrorKind::NotFound);
        fs::remove_dir_all(&dir).unwrap();
    }
}
