//! rustls configurations for the trust model: a realm CA with optional SPKI pins, or a pinned self-signed leaf.

use std::collections::HashSet;
use std::fmt;
use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};

use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::server::NoServerSessionStorage;
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{CertificateError, DigitallySignedStruct, DistinguishedName, RootCertStore, SignatureScheme};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use sha2::{Digest, Sha256};

use super::{ALPN_NODE, CHANNEL_BINDING_LABEL, Identity};
use crate::ServerTrust;

// The transport is specified on ring; rustls deprecates its ring provider only for lacking post-quantum groups.
#[allow(deprecated)]
fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn tls_error(error: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, format!("TLS config: {error}"))
}

/// A client config verifying the server per `trust`, offering `alpn`; 0-RTT and resumption off.
pub fn build_client_tls_config(trust: &ServerTrust, alpn: &[u8]) -> io::Result<Arc<rustls::ClientConfig>> {
    build_client_tls_config_with_counter(trust, alpn, None)
}

/// [`build_client_tls_config`] counting every full certificate verification in `verifications`.
pub fn build_client_tls_config_with_counter(
    trust: &ServerTrust,
    alpn: &[u8],
    verifications: Option<Arc<AtomicUsize>>,
) -> io::Result<Arc<rustls::ClientConfig>> {
    build_client_tls_config_with_client_auth(trust, alpn, None, verifications)
}

/// [`build_client_tls_config_with_counter`] presenting `client_identity`, for [`ALPN_NODE`] only (else `InvalidInput`).
pub fn build_client_tls_config_with_client_auth(
    trust: &ServerTrust,
    alpn: &[u8],
    client_identity: Option<&Identity>,
    verifications: Option<Arc<AtomicUsize>>,
) -> io::Result<Arc<rustls::ClientConfig>> {
    trust.validate()?;
    if client_identity.is_some() && alpn != ALPN_NODE {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "a client certificate is offered only for d2-node/1"));
    }
    let provider = provider();
    let check = match trust {
        ServerTrust::RealmCa { roots_der, spki_pins, .. } => {
            let mut roots = RootCertStore::empty();
            for root in roots_der {
                roots.add(CertificateDer::from(root.clone())).map_err(tls_error)?;
            }
            let webpki = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
                .build()
                .map_err(tls_error)?;
            TrustCheck::RealmCa { webpki, spki_pins: spki_pins.clone() }
        }
        ServerTrust::Pinned { fingerprint } => TrustCheck::Pinned { fingerprint: *fingerprint },
    };
    let verifier =
        Arc::new(TrustVerifier { check, algorithms: provider.signature_verification_algorithms, verifications });
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(tls_error)?
        .dangerous()
        .with_custom_certificate_verifier(verifier);
    let mut config = match client_identity {
        Some(identity) => builder.with_client_auth_cert(der_chain(identity), der_key(identity)).map_err(tls_error)?,
        None => builder.with_no_client_auth(),
    };
    config.alpn_protocols = vec![alpn.to_vec()];
    config.enable_early_data = false;
    config.resumption = rustls::client::Resumption::disabled();
    Ok(Arc::new(config))
}

fn der_chain(identity: &Identity) -> Vec<CertificateDer<'static>> {
    identity.cert_chain_der().iter().map(|cert| CertificateDer::from(cert.clone())).collect()
}

fn der_key(identity: &Identity) -> PrivateKeyDer<'static> {
    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(identity.key_der().to_vec()))
}

/// A server config presenting `identity` for `alpns`; 0-RTT, tickets and session storage off.
pub fn build_server_tls_config(identity: &Identity, alpns: &[Vec<u8>]) -> io::Result<Arc<rustls::ServerConfig>> {
    let builder = rustls::ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(tls_error)?;
    finish_server_config(builder.with_no_client_auth().with_single_cert(der_chain(identity), der_key(identity)), alpns)
}

/// [`build_server_tls_config`] that also requires every client to present a certificate enrolled in `allowlist`.
pub fn build_server_tls_config_with_client_auth(
    identity: &Identity,
    alpns: &[Vec<u8>],
    allowlist: NodeCertAllowlist,
) -> io::Result<Arc<rustls::ServerConfig>> {
    let provider = provider();
    let verifier = Arc::new(NodeClientVerifier::new(allowlist, provider.signature_verification_algorithms));
    let builder = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(tls_error)?;
    finish_server_config(
        builder.with_client_cert_verifier(verifier).with_single_cert(der_chain(identity), der_key(identity)),
        alpns,
    )
}

fn finish_server_config(
    config: Result<rustls::ServerConfig, rustls::Error>,
    alpns: &[Vec<u8>],
) -> io::Result<Arc<rustls::ServerConfig>> {
    let mut config = config.map_err(tls_error)?;
    config.alpn_protocols = alpns.to_vec();
    config.max_early_data_size = 0;
    config.send_tls13_tickets = 0;
    config.session_storage = Arc::new(NoServerSessionStorage {});
    Ok(Arc::new(config))
}

/// The enrolled node certificates, as SHA-256 fingerprints of their DER; clones share one live set.
#[derive(Clone, Default)]
pub struct NodeCertAllowlist {
    fingerprints: Arc<RwLock<HashSet<[u8; 32]>>>,
}

impl NodeCertAllowlist {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_fingerprints(fingerprints: impl IntoIterator<Item = [u8; 32]>) -> Self {
        Self { fingerprints: Arc::new(RwLock::new(fingerprints.into_iter().collect())) }
    }

    /// Swaps the whole set, for a snapshot reload.
    pub fn replace(&self, fingerprints: impl IntoIterator<Item = [u8; 32]>) {
        let next: HashSet<_> = fingerprints.into_iter().collect();
        *self.write() = next;
    }

    /// Returns false when `fingerprint` was already enrolled.
    pub fn insert(&self, fingerprint: [u8; 32]) -> bool {
        self.write().insert(fingerprint)
    }

    /// Returns false when `fingerprint` was not enrolled.
    pub fn remove(&self, fingerprint: &[u8; 32]) -> bool {
        self.write().remove(fingerprint)
    }

    pub fn contains(&self, fingerprint: &[u8; 32]) -> bool {
        self.read().contains(fingerprint)
    }

    pub fn len(&self) -> usize {
        self.read().len()
    }

    pub fn is_empty(&self) -> bool {
        self.read().is_empty()
    }

    fn read(&self) -> std::sync::RwLockReadGuard<'_, HashSet<[u8; 32]>> {
        self.fingerprints.read().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn write(&self) -> std::sync::RwLockWriteGuard<'_, HashSet<[u8; 32]>> {
        self.fingerprints.write().unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

impl fmt::Debug for NodeCertAllowlist {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NodeCertAllowlist").field("len", &self.len()).finish()
    }
}

impl FromIterator<[u8; 32]> for NodeCertAllowlist {
    fn from_iter<T: IntoIterator<Item = [u8; 32]>>(iter: T) -> Self {
        Self::from_fingerprints(iter)
    }
}

/// Mandatory client auth: a bare end-entity certificate with an enrolled SHA-256; the TLS 1.3 signature proves it.
#[derive(Debug)]
pub struct NodeClientVerifier {
    allowlist: NodeCertAllowlist,
    algorithms: WebPkiSupportedAlgorithms,
}

impl NodeClientVerifier {
    pub fn new(allowlist: NodeCertAllowlist, algorithms: WebPkiSupportedAlgorithms) -> Self {
        Self { allowlist, algorithms }
    }
}

impl ClientCertVerifier for NodeClientVerifier {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        true
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        if !intermediates.is_empty() {
            return Err(rustls::Error::InvalidCertificate(CertificateError::UnknownIssuer));
        }
        webpki::EndEntityCert::try_from(end_entity)
            .map_err(|_| rustls::Error::InvalidCertificate(CertificateError::BadEncoding))?;
        let fingerprint: [u8; 32] = Sha256::digest(end_entity.as_ref()).into();
        if !self.allowlist.contains(&fingerprint) {
            return Err(rustls::Error::InvalidCertificate(CertificateError::ApplicationVerificationFailure));
        }
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::PeerIncompatible(rustls::PeerIncompatible::Tls12NotOffered))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

/// The 32-byte TLS exporter under [`CHANNEL_BINDING_LABEL`] with an empty context.
pub fn export_channel_binding(conn: &quinn::Connection) -> io::Result<[u8; 32]> {
    let mut out = [0; 32];
    conn.export_keying_material(&mut out, CHANNEL_BINDING_LABEL, b"")
        .map_err(|_| io::Error::other("TLS exporter unavailable"))?;
    Ok(out)
}

/// SHA-256 of a certificate's DER SubjectPublicKeyInfo: the value of an SPKI pin.
pub fn compute_spki_sha256(cert_der: &[u8]) -> io::Result<[u8; 32]> {
    Ok(Sha256::digest(spki_der(cert_der)?).into())
}

const TAG_INTEGER: u8 = 0x02;
const TAG_SEQUENCE: u8 = 0x30;
const TAG_VERSION: u8 = 0xA0;

fn der_error(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("certificate DER: {message}"))
}

/// One DER element: `(tag, contents, whole element, rest of input)`.
type Tlv<'a> = (u8, &'a [u8], &'a [u8], &'a [u8]);

fn read_tlv(input: &[u8]) -> io::Result<Tlv<'_>> {
    let (&tag, after_tag) = input.split_first().ok_or_else(|| der_error("truncated tag"))?;
    if tag & 0x1F == 0x1F {
        return Err(der_error("multi-byte tag"));
    }
    let (&first, after_len) = after_tag.split_first().ok_or_else(|| der_error("truncated length"))?;
    let (len, header) = match first {
        0x00..=0x7F => (usize::from(first), 2),
        0x80 => return Err(der_error("indefinite length")),
        0x81..=0x84 => {
            let count = usize::from(first & 0x7F);
            let bytes = after_len.get(..count).ok_or_else(|| der_error("truncated length"))?;
            if bytes[0] == 0 || (count == 1 && bytes[0] < 0x80) {
                return Err(der_error("non-minimal length"));
            }
            (bytes.iter().fold(0usize, |acc, &b| acc << 8 | usize::from(b)), 2 + count)
        }
        _ => return Err(der_error("length too large")),
    };
    let end =
        header.checked_add(len).filter(|&end| end <= input.len()).ok_or_else(|| der_error("truncated element"))?;
    Ok((tag, &input[header..end], &input[..end], &input[end..]))
}

fn expect_tlv<'a>(input: &'a [u8], tag: u8, what: &str) -> io::Result<(&'a [u8], &'a [u8], &'a [u8])> {
    let (found, contents, whole, rest) = read_tlv(input)?;
    if found != tag {
        return Err(der_error(&format!("expected {what}")));
    }
    Ok((contents, whole, rest))
}

/// The whole `tbsCertificate.subjectPublicKeyInfo` element of an X.509 certificate.
fn spki_der(cert_der: &[u8]) -> io::Result<&[u8]> {
    let (certificate, _, trailing) = expect_tlv(cert_der, TAG_SEQUENCE, "Certificate")?;
    if !trailing.is_empty() {
        return Err(der_error("trailing bytes after Certificate"));
    }
    let (mut tbs, _, _) = expect_tlv(certificate, TAG_SEQUENCE, "tbsCertificate")?;
    if tbs.first() == Some(&TAG_VERSION) {
        tbs = expect_tlv(tbs, TAG_VERSION, "version")?.2;
    }
    let rest = expect_tlv(tbs, TAG_INTEGER, "serialNumber")?.2;
    let rest = expect_tlv(rest, TAG_SEQUENCE, "signature")?.2;
    let rest = expect_tlv(rest, TAG_SEQUENCE, "issuer")?.2;
    let rest = expect_tlv(rest, TAG_SEQUENCE, "validity")?.2;
    let rest = expect_tlv(rest, TAG_SEQUENCE, "subject")?.2;
    Ok(expect_tlv(rest, TAG_SEQUENCE, "subjectPublicKeyInfo")?.1)
}

#[derive(Debug)]
enum TrustCheck {
    RealmCa { webpki: Arc<WebPkiServerVerifier>, spki_pins: Vec<[u8; 32]> },
    Pinned { fingerprint: [u8; 32] },
}

#[derive(Debug)]
struct TrustVerifier {
    check: TrustCheck,
    algorithms: WebPkiSupportedAlgorithms,
    verifications: Option<Arc<AtomicUsize>>,
}

impl ServerCertVerifier for TrustVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if let Some(counter) = &self.verifications {
            counter.fetch_add(1, Ordering::Relaxed);
        }
        match &self.check {
            TrustCheck::RealmCa { webpki, spki_pins } => {
                webpki.verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)?;
                if !spki_pins.is_empty() {
                    let spki = compute_spki_sha256(end_entity.as_ref())
                        .map_err(|_| rustls::Error::InvalidCertificate(CertificateError::BadEncoding))?;
                    if !spki_pins.contains(&spki) {
                        return Err(rustls::Error::InvalidCertificate(
                            CertificateError::ApplicationVerificationFailure,
                        ));
                    }
                }
            }
            TrustCheck::Pinned { fingerprint } => {
                if <[u8; 32]>::from(Sha256::digest(end_entity.as_ref())) != *fingerprint {
                    return Err(rustls::Error::InvalidCertificate(CertificateError::ApplicationVerificationFailure));
                }
            }
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::PublicKeyData;

    #[test]
    fn spki_hash_matches_the_key_pair() {
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["spki.test".to_owned()]).unwrap().self_signed(&key).unwrap();
        let expected: [u8; 32] = Sha256::digest(key.subject_public_key_info()).into();
        assert_eq!(compute_spki_sha256(cert.der()).unwrap(), expected);
    }

    #[test]
    fn spki_parser_rejects_malformed_der() {
        let key = rcgen::KeyPair::generate().unwrap();
        let der = rcgen::CertificateParams::new(vec!["spki.test".to_owned()]).unwrap().self_signed(&key).unwrap();
        let der = der.der().to_vec();
        assert!(compute_spki_sha256(&der[..der.len() - 1]).is_err());
        let mut trailing = der.clone();
        trailing.push(0);
        assert!(compute_spki_sha256(&trailing).is_err());
        assert!(compute_spki_sha256(&[0x30, 0x80, 0, 0]).is_err());
        assert!(compute_spki_sha256(&[0x30, 0x81, 0x05, 0, 0, 0, 0, 0]).is_err());
        assert!(compute_spki_sha256(&[]).is_err());
        let mut wrong_tag = der;
        wrong_tag[0] = 0x31;
        assert!(compute_spki_sha256(&wrong_tag).is_err());
    }

    #[test]
    fn server_config_has_no_early_data_or_tickets() {
        let identity = Identity::generate_self_signed(&["node.test".to_owned()]).unwrap();
        let config = build_server_tls_config(&identity, &[b"d2-gs/1".to_vec()]).unwrap();
        assert_eq!(config.max_early_data_size, 0);
        assert_eq!(config.send_tls13_tickets, 0);
        let client =
            build_client_tls_config(&ServerTrust::Pinned { fingerprint: identity.fingerprint() }, b"d2-gs/1").unwrap();
        assert!(!client.enable_early_data);
        assert_eq!(client.alpn_protocols, vec![b"d2-gs/1".to_vec()]);
    }

    fn verifier_for(identities: &[&Identity]) -> (NodeClientVerifier, NodeCertAllowlist) {
        let allowlist = NodeCertAllowlist::from_fingerprints(identities.iter().map(|identity| identity.fingerprint()));
        (NodeClientVerifier::new(allowlist.clone(), provider().signature_verification_algorithms), allowlist)
    }

    fn node_identity() -> Identity {
        Identity::generate_self_signed(&["node.test".to_owned()]).unwrap()
    }

    #[test]
    fn allowlist_is_live_and_shared_between_clones() {
        let list = NodeCertAllowlist::new();
        assert!(list.is_empty());
        let clone = list.clone();
        assert!(list.insert([1; 32]));
        assert!(!list.insert([1; 32]));
        assert!(clone.contains(&[1; 32]) && clone.len() == 1 && !clone.is_empty());
        clone.replace([[2; 32], [3; 32]]);
        assert!(!list.contains(&[1; 32]) && list.contains(&[2; 32]) && list.len() == 2);
        assert!(list.remove(&[2; 32]));
        assert!(!clone.remove(&[2; 32]));
        assert_eq!(clone.len(), 1);
        let collected: NodeCertAllowlist = [[9; 32]].into_iter().collect();
        assert!(collected.contains(&[9; 32]));
        assert_eq!(format!("{list:?}"), "NodeCertAllowlist { len: 1 }");
    }

    #[test]
    fn node_verifier_accepts_only_an_enrolled_bare_end_entity() {
        let node = node_identity();
        let other = node_identity();
        let (verifier, allowlist) = verifier_for(&[&node]);
        let now = UnixTime::now();
        let der = |identity: &Identity| CertificateDer::from(identity.leaf_der().to_vec());

        assert!(verifier.offer_client_auth() && verifier.client_auth_mandatory());
        assert!(verifier.root_hint_subjects().is_empty());
        assert!(verifier.verify_client_cert(&der(&node), &[], now).is_ok());

        let unenrolled = verifier.verify_client_cert(&der(&other), &[], now).unwrap_err();
        assert_eq!(unenrolled, rustls::Error::InvalidCertificate(CertificateError::ApplicationVerificationFailure));

        let intermediates = verifier.verify_client_cert(&der(&node), &[der(&other)], now).unwrap_err();
        assert_eq!(intermediates, rustls::Error::InvalidCertificate(CertificateError::UnknownIssuer));

        // Enrolled by fingerprint, but not a certificate: only the strict parse can refuse it.
        let junk = CertificateDer::from(vec![0x30, 0x03, 0x01, 0x02, 0x03]);
        allowlist.insert(Sha256::digest(junk.as_ref()).into());
        let malformed = verifier.verify_client_cert(&junk, &[], now).unwrap_err();
        assert_eq!(malformed, rustls::Error::InvalidCertificate(CertificateError::BadEncoding));
        let mut truncated = node.leaf_der().to_vec();
        truncated.truncate(truncated.len() - 3);
        allowlist.insert(Sha256::digest(&truncated).into());
        assert!(verifier.verify_client_cert(&CertificateDer::from(truncated), &[], now).is_err());

        // Live revocation: the very next handshake sees it.
        allowlist.remove(&node.fingerprint());
        assert!(verifier.verify_client_cert(&der(&node), &[], now).is_err());
    }

    /// A genuine `(handshake transcript, certificate, signature)` triple: `identity` signing a TLS 1.3 handshake.
    fn captured_signature(identity: &Identity) -> (Vec<u8>, CertificateDer<'static>, DigitallySignedStruct) {
        use std::sync::Mutex;

        #[derive(Debug, Default)]
        struct Capture(Mutex<Option<(Vec<u8>, CertificateDer<'static>, DigitallySignedStruct)>>);

        impl ServerCertVerifier for Capture {
            fn verify_server_cert(
                &self,
                _: &CertificateDer<'_>,
                _: &[CertificateDer<'_>],
                _: &ServerName<'_>,
                _: &[u8],
                _: UnixTime,
            ) -> Result<ServerCertVerified, rustls::Error> {
                Ok(ServerCertVerified::assertion())
            }

            fn verify_tls12_signature(
                &self,
                _: &[u8],
                _: &CertificateDer<'_>,
                _: &DigitallySignedStruct,
            ) -> Result<HandshakeSignatureValid, rustls::Error> {
                Err(rustls::Error::General("TLS 1.2".into()))
            }

            fn verify_tls13_signature(
                &self,
                message: &[u8],
                cert: &CertificateDer<'_>,
                dss: &DigitallySignedStruct,
            ) -> Result<HandshakeSignatureValid, rustls::Error> {
                *self.0.lock().unwrap() = Some((message.to_vec(), cert.clone().into_owned(), dss.clone()));
                Ok(HandshakeSignatureValid::assertion())
            }

            fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
                provider().signature_verification_algorithms.supported_schemes()
            }
        }

        let capture = Arc::new(Capture::default());
        let client_config = rustls::ClientConfig::builder_with_provider(provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(capture.clone())
            .with_no_client_auth();
        let server_config = build_server_tls_config(identity, &[]).unwrap();
        let mut client =
            rustls::ClientConnection::new(Arc::new(client_config), ServerName::try_from("node.test").unwrap()).unwrap();
        let mut server = rustls::ServerConnection::new(server_config).unwrap();
        while capture.0.lock().unwrap().is_none() {
            let mut bytes = Vec::new();
            client.write_tls(&mut bytes).unwrap();
            server.read_tls(&mut &bytes[..]).unwrap();
            server.process_new_packets().unwrap();
            let mut bytes = Vec::new();
            server.write_tls(&mut bytes).unwrap();
            client.read_tls(&mut &bytes[..]).unwrap();
            client.process_new_packets().unwrap();
        }
        let captured = capture.0.lock().unwrap().take();
        captured.unwrap()
    }

    #[test]
    fn node_verifier_checks_the_tls13_signature_and_refuses_tls12() {
        let node = node_identity();
        let (verifier, _) = verifier_for(&[&node]);
        let (message, cert, dss) = captured_signature(&node);
        assert!(verifier.verify_tls13_signature(&message, &cert, &dss).is_ok(), "the proof of possession verifies");
        let mut tampered = message.clone();
        tampered[0] ^= 1;
        assert!(verifier.verify_tls13_signature(&tampered, &cert, &dss).is_err());
        let stranger = node_identity();
        let stranger_cert = CertificateDer::from(stranger.leaf_der().to_vec());
        assert!(
            verifier.verify_tls13_signature(&message, &stranger_cert, &dss).is_err(),
            "another key cannot claim it"
        );
        assert!(verifier.verify_tls12_signature(&message, &cert, &dss).is_err(), "TLS 1.2 is refused outright");
        let schemes = verifier.supported_verify_schemes();
        assert!(
            schemes.contains(&SignatureScheme::ECDSA_NISTP256_SHA256) && schemes.contains(&SignatureScheme::ED25519)
        );
        assert_eq!(schemes, provider().signature_verification_algorithms.supported_schemes());
    }

    #[test]
    fn client_certificate_is_offered_for_the_node_alpn_only() {
        let node = node_identity();
        let trust = ServerTrust::Pinned { fingerprint: [7; 32] };
        let plain = build_client_tls_config(&trust, ALPN_NODE).unwrap();
        assert!(!plain.client_auth_cert_resolver.has_certs());
        let node_config = build_client_tls_config_with_client_auth(&trust, ALPN_NODE, Some(&node), None).unwrap();
        assert!(node_config.client_auth_cert_resolver.has_certs());
        assert_eq!(node_config.alpn_protocols, vec![ALPN_NODE.to_vec()]);
        assert!(!node_config.enable_early_data);
        for alpn in [&b"d2-gs/1"[..], b"d2-gateway/1", b"d2-ping/1", b"h3"] {
            let error = build_client_tls_config_with_client_auth(&trust, alpn, Some(&node), None).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{:?}", String::from_utf8_lossy(alpn));
            assert!(
                !build_client_tls_config_with_client_auth(&trust, alpn, None, None)
                    .unwrap()
                    .client_auth_cert_resolver
                    .has_certs()
            );
        }
    }

    #[test]
    fn server_client_auth_config_keeps_the_hardening() {
        let hub = node_identity();
        let config =
            build_server_tls_config_with_client_auth(&hub, &[ALPN_NODE.to_vec()], NodeCertAllowlist::new()).unwrap();
        assert_eq!(config.max_early_data_size, 0);
        assert_eq!(config.send_tls13_tickets, 0);
        assert_eq!(config.alpn_protocols, vec![ALPN_NODE.to_vec()]);
    }
}
