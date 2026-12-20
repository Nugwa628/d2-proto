//! rustls configurations for the trust model: a realm CA with optional SPKI pins, or a pinned self-signed leaf.

use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::server::NoServerSessionStorage;
use rustls::{CertificateError, DigitallySignedStruct, RootCertStore, SignatureScheme};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use sha2::{Digest, Sha256};

use super::{CHANNEL_BINDING_LABEL, Identity};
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
    trust.validate()?;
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
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(tls_error)?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    config.alpn_protocols = vec![alpn.to_vec()];
    config.enable_early_data = false;
    config.resumption = rustls::client::Resumption::disabled();
    Ok(Arc::new(config))
}

/// A server config presenting `identity` for `alpns`; 0-RTT, tickets and session storage off.
pub fn build_server_tls_config(identity: &Identity, alpns: &[Vec<u8>]) -> io::Result<Arc<rustls::ServerConfig>> {
    let chain = identity.cert_chain_der().iter().map(|cert| CertificateDer::from(cert.clone())).collect();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(identity.key_der().to_vec()));
    let mut config = rustls::ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(tls_error)?
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .map_err(tls_error)?;
    config.alpn_protocols = alpns.to_vec();
    config.max_early_data_size = 0;
    config.send_tls13_tickets = 0;
    config.session_storage = Arc::new(NoServerSessionStorage {});
    Ok(Arc::new(config))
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
}
