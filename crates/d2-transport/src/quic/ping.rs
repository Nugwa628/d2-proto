//! `d2-ping/1`: a handshake-only round trip that measures RTT before a dial.

use std::convert::Infallible;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use super::{QuicConn, QuicEndpoint, pending};
use crate::ServerTrust;

/// Pings from a client endpoint, so the measured path is the one the dial will use.
#[derive(Debug)]
pub struct PingClient {
    never: Infallible,
}

impl PingClient {
    pub fn new(_endpoint: Arc<QuicEndpoint>) -> io::Result<Self> {
        Err(pending())
    }

    pub fn ping(&self, _addr: SocketAddr, _trust: &ServerTrust, _timeout: Duration) -> io::Result<Duration> {
        match self.never {}
    }

    /// Pings every candidate at once; results in candidate order.
    pub fn ping_all(
        &self,
        _candidates: &[SocketAddr],
        _trust: &ServerTrust,
        _timeout: Duration,
    ) -> Vec<io::Result<Duration>> {
        match self.never {}
    }
}

/// Answers `d2-ping/1` connections on a server endpoint.
#[derive(Debug)]
pub struct PingServer {
    never: Infallible,
}

impl PingServer {
    pub fn new() -> io::Result<Self> {
        Err(pending())
    }

    pub fn serve(&self, _conn: QuicConn) -> io::Result<()> {
        match self.never {}
    }
}
