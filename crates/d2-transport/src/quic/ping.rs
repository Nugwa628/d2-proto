//! `d2-ping/1`: a handshake-only round trip that measures RTT before a dial.

// Ping design from D2Gamma `crates/d2-quic/src/ping.rs`, Copyright (c) 2026 Nugwa, MIT License.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use super::{ALPN_PING, QuicConn, QuicEndpoint};
use crate::ServerTrust;

/// Pings from a client endpoint, so the measured path is the one the dial will use.
#[derive(Debug)]
pub struct PingClient {
    endpoint: Arc<QuicEndpoint>,
}

impl PingClient {
    pub fn new(endpoint: Arc<QuicEndpoint>) -> io::Result<Self> {
        Ok(Self { endpoint })
    }

    pub fn ping(&self, addr: SocketAddr, trust: &ServerTrust, timeout: Duration) -> io::Result<Duration> {
        self.endpoint.ping(addr, trust, timeout)
    }

    /// Pings every candidate at once; results in candidate order.
    pub fn ping_all(
        &self,
        candidates: &[SocketAddr],
        trust: &ServerTrust,
        timeout: Duration,
    ) -> Vec<io::Result<Duration>> {
        self.endpoint.ping_all(candidates, trust, timeout)
    }
}

/// Answers `d2-ping/1` connections reached outside a server endpoint, which closes its own after the handshake.
#[derive(Debug, Default)]
pub struct PingServer {}

impl PingServer {
    pub fn new() -> io::Result<Self> {
        Ok(Self {})
    }

    pub fn serve(&self, conn: QuicConn) -> io::Result<()> {
        if conn.alpn().as_deref() != Some(ALPN_PING) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "not a d2-ping/1 connection"));
        }
        conn.close(0, b"");
        Ok(())
    }
}
