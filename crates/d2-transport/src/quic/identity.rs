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
    #[cfg(windows)]
    if owner_only {
        return write_new_file_owner_only_windows(path, contents);
    }
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    if owner_only {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    #[cfg(not(any(unix, windows)))]
    let _ = owner_only;
    let mut file = options.open(path)?;
    file.write_all(contents)?;
    file.sync_all()
}

#[cfg(windows)]
fn write_new_file_owner_only_windows(path: &Path, contents: &[u8]) -> io::Result<()> {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::FromRawHandle;
    use std::ptr;

    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_INSUFFICIENT_BUFFER, ERROR_SUCCESS, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE, LocalFree,
    };
    use windows_sys::Win32::Security::Authorization::{
        EXPLICIT_ACCESS_W, NO_MULTIPLE_TRUSTEE, SET_ACCESS, SetEntriesInAclW, TRUSTEE_IS_SID, TRUSTEE_IS_USER,
        TRUSTEE_W,
    };
    use windows_sys::Win32::Security::{
        ACL, GetTokenInformation, InitializeSecurityDescriptor, NO_INHERITANCE, SE_DACL_PROTECTED, SECURITY_ATTRIBUTES,
        SECURITY_DESCRIPTOR, SetSecurityDescriptorControl, SetSecurityDescriptorDacl, TOKEN_QUERY, TOKEN_USER,
        TokenUser,
    };
    use windows_sys::Win32::Storage::FileSystem::{CREATE_NEW, CreateFileW, FILE_ALL_ACCESS, FILE_ATTRIBUTE_NORMAL};
    use windows_sys::Win32::System::SystemServices::SECURITY_DESCRIPTOR_REVISION;
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    struct HandleGuard(HANDLE);
    impl Drop for HandleGuard {
        fn drop(&mut self) {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }

    struct LocalMemGuard(*mut c_void);
    impl Drop for LocalMemGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    LocalFree(self.0);
                }
            }
        }
    }

    let mut token: HANDLE = ptr::null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let _token_guard = HandleGuard(token);

    let mut needed: u32 = 0;
    let ok = unsafe { GetTokenInformation(token, TokenUser, ptr::null_mut(), 0, &mut needed) };
    if ok != 0 {
        return Err(io::Error::other("GetTokenInformation unexpectedly succeeded with zero-length buffer"));
    }
    let err = io::Error::last_os_error();
    if err.raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER as i32) || needed == 0 {
        return Err(err);
    }

    let words = (needed as usize).div_ceil(std::mem::size_of::<usize>()).max(1);
    let mut token_buf = vec![0usize; words];
    let buf_bytes = u32::try_from(token_buf.len() * std::mem::size_of::<usize>())
        .map_err(|_| io::Error::other("token buffer size overflow"))?;
    if unsafe { GetTokenInformation(token, TokenUser, token_buf.as_mut_ptr().cast(), buf_bytes, &mut needed) } == 0 {
        return Err(io::Error::last_os_error());
    }
    if (needed as usize) < std::mem::size_of::<TOKEN_USER>() {
        return Err(io::Error::other("GetTokenInformation returned truncated TOKEN_USER"));
    }
    let token_user = unsafe { &*(token_buf.as_ptr().cast::<TOKEN_USER>()) };
    let user_sid = token_user.User.Sid;
    if user_sid.is_null() {
        return Err(io::Error::other("process token returned a null user SID"));
    }

    let ea = EXPLICIT_ACCESS_W {
        grfAccessPermissions: FILE_ALL_ACCESS,
        grfAccessMode: SET_ACCESS,
        grfInheritance: NO_INHERITANCE,
        Trustee: TRUSTEE_W {
            pMultipleTrustee: ptr::null_mut(),
            MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
            TrusteeForm: TRUSTEE_IS_SID,
            TrusteeType: TRUSTEE_IS_USER,
            ptstrName: user_sid.cast(),
        },
    };

    let mut dacl: *mut ACL = ptr::null_mut();
    let acl_status = unsafe { SetEntriesInAclW(1, &ea, ptr::null(), &mut dacl) };
    if acl_status != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(acl_status as i32));
    }
    if dacl.is_null() {
        return Err(io::Error::other("SetEntriesInAclW returned a null DACL"));
    }
    let _dacl_guard = LocalMemGuard(dacl.cast());

    let mut sd: SECURITY_DESCRIPTOR = unsafe { std::mem::zeroed() };
    let sd_ptr: *mut c_void = (&raw mut sd).cast();
    if unsafe { InitializeSecurityDescriptor(sd_ptr, SECURITY_DESCRIPTOR_REVISION) } == 0 {
        return Err(io::Error::last_os_error());
    }
    if unsafe { SetSecurityDescriptorDacl(sd_ptr, 1, dacl, 0) } == 0 {
        return Err(io::Error::last_os_error());
    }
    if unsafe { SetSecurityDescriptorControl(sd_ptr, SE_DACL_PROTECTED, SE_DACL_PROTECTED) } == 0 {
        return Err(io::Error::last_os_error());
    }

    let sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd_ptr,
        bInheritHandle: 0,
    };

    let mut wide_path: Vec<u16> = path.as_os_str().encode_wide().collect();
    if wide_path.contains(&0) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "path contains interior NUL"));
    }
    wide_path.push(0);

    let handle = unsafe {
        CreateFileW(
            wide_path.as_ptr(),
            GENERIC_WRITE,
            0,
            &sa,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    let mut file = unsafe { fs::File::from_raw_handle(handle) };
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
