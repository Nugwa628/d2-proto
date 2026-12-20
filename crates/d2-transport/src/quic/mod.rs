//! QUIC realm transport over quinn (ring provider), bridged to blocking streams.

use std::convert::Infallible;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use crate::{ConnId, PeerStream, ServerTrust};

pub mod config;
pub mod identity;
pub mod ping;
pub mod preface;
pub mod socket;
pub mod stream;
pub mod trust;

pub use config::{AlpnRole, ClientEndpointConfig, CongestionControl, ServerEndpointConfig};
pub use identity::Identity;
pub use ping::{PingClient, PingServer};
pub use socket::WatchedUdpSocket;
pub use stream::QuicStream;
pub use trust::{build_client_tls_config, build_server_tls_config, compute_spki_sha256};

pub const ALPN_GATEWAY: &[u8] = b"d2-gateway/1";
pub const ALPN_GS: &[u8] = b"d2-gs/1";
pub const ALPN_NODE: &[u8] = b"d2-node/1";
pub const ALPN_PING: &[u8] = b"d2-ping/1";
/// The TLS exporter label of the realm-proof channel binding (empty context, 32 bytes).
pub const CHANNEL_BINDING_LABEL: &[u8] = b"EXPORTER-Channel-Binding";
/// Application error code resetting a second concurrent MCP stream on a gateway connection (`"MCPB"`).
pub const MCP_BUSY_ERROR_CODE: u32 = 0x4D43_5042;

pub(crate) fn pending() -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, "L1 quic implementation pending")
}

/// A client or server QUIC endpoint: one UDP socket shared by all its connections.
#[derive(Debug)]
pub struct QuicEndpoint {
    never: Infallible,
}

impl QuicEndpoint {
    pub fn client(_config: ClientEndpointConfig) -> io::Result<Arc<Self>> {
        Err(pending())
    }

    pub fn client_default() -> io::Result<Arc<Self>> {
        Self::client(ClientEndpointConfig::default())
    }

    pub fn server(_config: ServerEndpointConfig) -> io::Result<(Arc<Self>, QuicListener)> {
        Err(pending())
    }

    /// `initial_rtt` is the client's own ping to that server, when it has one.
    pub fn connect(
        &self,
        _addr: SocketAddr,
        _alpn: &[u8],
        _trust: &ServerTrust,
        _initial_rtt: Option<Duration>,
    ) -> io::Result<QuicConn> {
        match self.never {}
    }

    /// Pings the candidates, then dials them in preference order until one connects.
    pub fn connect_candidates(
        &self,
        _candidates: &[SocketAddr],
        _alpn: &[u8],
        _trust: &ServerTrust,
    ) -> io::Result<QuicConn> {
        match self.never {}
    }

    /// The round-trip time of a `d2-ping/1` handshake.
    pub fn ping(&self, _addr: SocketAddr, _trust: &ServerTrust, _timeout: Duration) -> io::Result<Duration> {
        match self.never {}
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        match self.never {}
    }

    /// Moves the endpoint to a fresh socket (`None`: `[::]:0`); clients migrate their connections.
    pub fn rebind(&self, _addr: Option<SocketAddr>) -> io::Result<SocketAddr> {
        match self.never {}
    }

    pub fn close(&self) {
        match self.never {}
    }
}

/// One QUIC connection; clones share it.
#[derive(Clone, Debug)]
pub struct QuicConn {
    never: Infallible,
}

impl QuicConn {
    pub fn open_bi(&self) -> io::Result<QuicStream> {
        match self.never {}
    }

    pub fn accept_bi(&self) -> io::Result<QuicStream> {
        match self.never {}
    }

    pub fn conn_id(&self) -> ConnId {
        match self.never {}
    }

    /// The TLS exporter under [`CHANNEL_BINDING_LABEL`], equal to the TCP-TLS realm-proof binding.
    pub fn channel_binding(&self) -> io::Result<[u8; 32]> {
        match self.never {}
    }

    pub fn peer_fingerprint(&self) -> Option<[u8; 32]> {
        match self.never {}
    }

    /// The peer's current address; observational only.
    pub fn remote_address(&self) -> SocketAddr {
        match self.never {}
    }

    pub fn alpn(&self) -> Option<Vec<u8>> {
        match self.never {}
    }

    pub fn is_closed(&self) -> bool {
        match self.never {}
    }

    pub fn close(&self, _code: u32, _reason: &[u8]) {
        match self.never {}
    }
}

/// Accepts connections on a server endpoint; `accept` yields each connection's first bidirectional stream.
#[derive(Debug)]
pub struct QuicListener {
    never: Infallible,
}

impl QuicListener {
    pub fn try_clone(&self) -> io::Result<QuicListener> {
        match self.never {}
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        match self.never {}
    }

    pub fn accept(&self) -> io::Result<(PeerStream, SocketAddr)> {
        match self.never {}
    }

    pub fn accept_conn(&self) -> io::Result<QuicConn> {
        match self.never {}
    }

    pub fn set_nonblocking(&self, _nonblocking: bool) -> io::Result<()> {
        match self.never {}
    }
}
