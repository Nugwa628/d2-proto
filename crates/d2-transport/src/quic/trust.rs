//! rustls configurations for the trust model: a realm CA with optional SPKI pins, or a pinned self-signed leaf.

use std::io;
use std::sync::Arc;

use super::{Identity, pending};
use crate::ServerTrust;

/// A client config verifying the server per `trust`, offering `alpn`; 0-RTT and resumption off.
pub fn build_client_tls_config(_trust: &ServerTrust, _alpn: &[u8]) -> io::Result<Arc<rustls::ClientConfig>> {
    Err(pending())
}

/// A server config presenting `identity` for `alpns`; 0-RTT, tickets and session storage off.
pub fn build_server_tls_config(_identity: &Identity, _alpns: &[Vec<u8>]) -> io::Result<Arc<rustls::ServerConfig>> {
    Err(pending())
}

/// SHA-256 of a certificate's DER SubjectPublicKeyInfo: the value of an SPKI pin.
pub fn compute_spki_sha256(_cert_der: &[u8]) -> io::Result<[u8; 32]> {
    Err(pending())
}
