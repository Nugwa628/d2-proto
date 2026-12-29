//! Endpoint configuration.

use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use quinn::congestion::{BbrConfig, CubicConfig};
use quinn::{IdleTimeout, TransportConfig, VarInt};

use super::trust::NodeCertAllowlist;
use super::{ALPN_GATEWAY, ALPN_GS, ALPN_NODE, ALPN_PING, Identity, PRIMARY_CLOSE_TIMEOUT};
use crate::limits::AddrGate;

const KIB: u32 = 1024;
const MIB: u32 = 1024 * KIB;

/// Initial server credit (every ALPN): BNCS plus one MCP stream.
pub const SERVER_MAX_BIDI_STREAMS: u32 = 2;
pub const SERVER_STREAM_RECEIVE_WINDOW: u32 = MIB;
/// Bounds an unauthenticated connection's buffered data.
pub const SERVER_RECEIVE_WINDOW: u32 = 512 * KIB;
pub const SERVER_SEND_WINDOW: u64 = MIB as u64;
pub const SERVER_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
/// `d2-gs/1` narrows to its single game stream after dispatch.
pub const GS_MAX_BIDI_STREAMS: u32 = 1;
/// `d2-node/1` narrows to its single control stream after dispatch.
pub const NODE_MAX_BIDI_STREAMS: u32 = 1;
/// `d2-node/1` credit and windows once the node is authenticated.
pub const NODE_MAX_UNI_STREAMS: u32 = 16;
/// The per-stream receive window a node client advertises.
pub const NODE_STREAM_RECEIVE_WINDOW: u32 = 2 * MIB;
pub const NODE_RECEIVE_WINDOW: u32 = 8 * MIB;
pub const NODE_SEND_WINDOW: u64 = 8 * MIB as u64;
/// The handshake RTT guess when the client has no ping sample.
pub const DEFAULT_INITIAL_RTT: Duration = Duration::from_millis(333);
/// How long a server handshake may run; quinn itself only bounds it by the idle timeout.
pub const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a client dial (one candidate in `connect_candidates`) may take.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// The least time between two watchdog rebinds.
pub const DEFAULT_REBIND_COOLDOWN: Duration = Duration::from_secs(2);

fn idle_timeout(duration: Duration) -> Option<IdleTimeout> {
    Some(IdleTimeout::try_from(duration).expect("idle timeouts fit a VarInt"))
}

fn apply_congestion(transport: &mut TransportConfig, congestion: CongestionControl) {
    match congestion {
        CongestionControl::Cubic => transport.congestion_controller_factory(Arc::new(CubicConfig::default())),
        CongestionControl::Bbr => transport.congestion_controller_factory(Arc::new(BbrConfig::default())),
    };
}

/// The server endpoint's transport, shared by every ALPN until dispatch narrows or widens it.
pub fn server_transport_config(congestion: CongestionControl) -> TransportConfig {
    let mut transport = TransportConfig::default();
    transport
        .max_concurrent_bidi_streams(VarInt::from_u32(SERVER_MAX_BIDI_STREAMS))
        .max_concurrent_uni_streams(VarInt::from_u32(0))
        .stream_receive_window(VarInt::from_u32(SERVER_STREAM_RECEIVE_WINDOW))
        .receive_window(VarInt::from_u32(SERVER_RECEIVE_WINDOW))
        .send_window(SERVER_SEND_WINDOW)
        .datagram_receive_buffer_size(None)
        .max_idle_timeout(idle_timeout(SERVER_IDLE_TIMEOUT));
    apply_congestion(&mut transport, congestion);
    transport
}

/// A client connection's transport: the role's keepalive, idle timeout and initial RTT; datagrams off, node limits.
pub fn client_transport_config(
    role: AlpnRole,
    initial_rtt: Option<Duration>,
    congestion: CongestionControl,
) -> TransportConfig {
    let (keepalive, idle) = role.client_timing();
    let mut transport = TransportConfig::default();
    transport
        .keep_alive_interval(Some(keepalive))
        .max_idle_timeout(idle_timeout(idle))
        .initial_rtt(initial_rtt.unwrap_or(DEFAULT_INITIAL_RTT))
        .datagram_receive_buffer_size(None);
    if role == AlpnRole::Node {
        transport
            .max_concurrent_bidi_streams(VarInt::from_u32(0))
            .max_concurrent_uni_streams(VarInt::from_u32(NODE_MAX_UNI_STREAMS))
            .stream_receive_window(VarInt::from_u32(NODE_STREAM_RECEIVE_WINDOW))
            .receive_window(VarInt::from_u32(NODE_RECEIVE_WINDOW))
            .send_window(NODE_SEND_WINDOW);
    }
    apply_congestion(&mut transport, congestion);
    transport
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum CongestionControl {
    #[default]
    Cubic,
    /// quinn marks BBR experimental; opt-in only.
    Bbr,
}

impl CongestionControl {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Cubic => "cubic",
            Self::Bbr => "bbr",
        }
    }
}

impl fmt::Display for CongestionControl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for CongestionControl {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "cubic" => Ok(Self::Cubic),
            "bbr" => Ok(Self::Bbr),
            other => Err(format!("unknown congestion control {other:?} (expected cubic or bbr)")),
        }
    }
}

/// The protocol a connection carries, chosen by ALPN.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AlpnRole {
    Gateway,
    Gs,
    Node,
    Ping,
}

impl AlpnRole {
    pub const ALL: [AlpnRole; 4] = [Self::Gateway, Self::Gs, Self::Node, Self::Ping];

    pub fn alpn(self) -> &'static [u8] {
        match self {
            Self::Gateway => ALPN_GATEWAY,
            Self::Gs => ALPN_GS,
            Self::Node => ALPN_NODE,
            Self::Ping => ALPN_PING,
        }
    }

    pub fn from_alpn(alpn: &[u8]) -> Option<Self> {
        Self::ALL.into_iter().find(|role| role.alpn() == alpn)
    }

    /// The client's `(keepalive interval, idle timeout)`; the server's 120 s idle bounds it from above.
    pub fn client_timing(self) -> (Duration, Duration) {
        let secs = Duration::from_secs;
        match self {
            Self::Gs | Self::Node => (secs(5), secs(30)),
            Self::Gateway => (secs(15), secs(120)),
            Self::Ping => (secs(2), secs(10)),
        }
    }
}

#[derive(Clone, Debug)]
pub struct ServerEndpointConfig {
    pub bind_addr: SocketAddr,
    pub identity: Identity,
    pub alpns: Vec<Vec<u8>>,
    pub worker_threads: usize,
    pub congestion: CongestionControl,
    /// Checked after address validation, before the handshake.
    pub addr_gate: Arc<AddrGate>,
    pub max_incoming: usize,
    pub max_concurrent_handshakes: usize,
    /// In-flight handshakes per IPv4 address; more are refused before they take a global slot.
    pub max_handshakes_per_v4: usize,
    /// In-flight handshakes per IPv6 /64.
    pub max_handshakes_per_v6_64: usize,
    /// In-flight handshakes per IPv6 /56 (bounds a home delegation across multiple /64s).
    pub max_handshakes_per_v6_56: usize,
    /// In-flight handshakes per IPv6 /48 (bounds a site allocation across multiple /56s).
    pub max_handshakes_per_v6_48: usize,
    /// A handshake still running after this long is dropped.
    pub handshake_timeout: Duration,
    /// Global Retry budget; unvalidated packets over it are ignored.
    pub retry_per_sec: u32,
    /// Gateway stream roles (on by default): bidi 0 is BNCS, then one MCP stream at a time, no uni streams.
    #[doc(hidden)]
    pub enforce_gateway_stream_roles: bool,
    /// How long a primary stream may flush after it ends, and any dropped stream before it is reset.
    pub primary_close_timeout: Duration,
    /// Rebind on OS send errors; otherwise the watchdog only logs.
    pub watchdog_rebind: bool,
    /// Requires every client of this endpoint to present a certificate enrolled here (mandatory mTLS).
    pub node_allowlist: Option<NodeCertAllowlist>,
    /// Authenticated `d2-node/1` connections per client fingerprint that have not been promoted yet.
    pub max_unwelcomed_per_fingerprint: usize,
    /// Authenticated `d2-node/1` connections in total that have not been promoted yet.
    pub max_unwelcomed_total: usize,
}

impl ServerEndpointConfig {
    pub const DEFAULT_WORKER_THREADS: usize = 2;
    pub const DEFAULT_MAX_INCOMING: usize = 1024;
    pub const DEFAULT_MAX_CONCURRENT_HANDSHAKES: usize = 64;
    pub const DEFAULT_MAX_HANDSHAKES_PER_V4: usize = 4;
    pub const DEFAULT_MAX_HANDSHAKES_PER_V6_64: usize = 2;
    pub const DEFAULT_MAX_HANDSHAKES_PER_V6_56: usize = 4;
    pub const DEFAULT_MAX_HANDSHAKES_PER_V6_48: usize = 8;
    pub const DEFAULT_RETRY_PER_SEC: u32 = 20_000;
    pub const DEFAULT_MAX_UNWELCOMED_PER_FINGERPRINT: usize = 1;
    pub const DEFAULT_MAX_UNWELCOMED_TOTAL: usize = 8;
    pub const NODE_MAX_CONCURRENT_HANDSHAKES: usize = 8;

    /// The defaults for everything but the address, identity and ALPNs.
    pub fn new(bind_addr: SocketAddr, identity: Identity, alpns: Vec<Vec<u8>>) -> Self {
        Self {
            bind_addr,
            identity,
            alpns,
            worker_threads: Self::DEFAULT_WORKER_THREADS,
            congestion: CongestionControl::Cubic,
            addr_gate: Arc::new(AddrGate::with_defaults()),
            max_incoming: Self::DEFAULT_MAX_INCOMING,
            max_concurrent_handshakes: Self::DEFAULT_MAX_CONCURRENT_HANDSHAKES,
            max_handshakes_per_v4: Self::DEFAULT_MAX_HANDSHAKES_PER_V4,
            max_handshakes_per_v6_64: Self::DEFAULT_MAX_HANDSHAKES_PER_V6_64,
            max_handshakes_per_v6_56: Self::DEFAULT_MAX_HANDSHAKES_PER_V6_56,
            max_handshakes_per_v6_48: Self::DEFAULT_MAX_HANDSHAKES_PER_V6_48,
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
            retry_per_sec: Self::DEFAULT_RETRY_PER_SEC,
            enforce_gateway_stream_roles: true,
            primary_close_timeout: PRIMARY_CLOSE_TIMEOUT,
            watchdog_rebind: false,
            node_allowlist: None,
            max_unwelcomed_per_fingerprint: Self::DEFAULT_MAX_UNWELCOMED_PER_FINGERPRINT,
            max_unwelcomed_total: Self::DEFAULT_MAX_UNWELCOMED_TOTAL,
        }
    }

    /// A hub endpoint serving `d2-node/1` alone with mandatory mTLS (Rev 6 §3.2: no ping ALPN, nodes use `rtt`).
    pub fn node(bind_addr: SocketAddr, identity: Identity, allowlist: NodeCertAllowlist) -> Self {
        Self {
            max_concurrent_handshakes: Self::NODE_MAX_CONCURRENT_HANDSHAKES,
            node_allowlist: Some(allowlist),
            ..Self::new(bind_addr, identity, vec![ALPN_NODE.to_vec()])
        }
    }

    /// Refuses a config that would serve `d2-node/1` without mandatory mTLS or next to an unauthenticated ALPN.
    pub fn validate(&self) -> io::Result<()> {
        let invalid = |message: &str| Err(io::Error::new(io::ErrorKind::InvalidInput, message.to_owned()));
        let node_only = self.alpns.len() == 1 && self.alpns[0] == ALPN_NODE;
        match &self.node_allowlist {
            None if self.alpns.iter().any(|alpn| alpn == ALPN_NODE) => {
                invalid("d2-node/1 requires a node_allowlist (mandatory client certificates)")
            }
            Some(_) if !node_only => invalid("a node endpoint with an allowlist serves d2-node/1 and nothing else"),
            _ => Ok(()),
        }
    }
}

#[derive(Clone, Debug)]
pub struct ClientEndpointConfig {
    /// `None`: `[::]:0`, dual-stack; `127.0.0.1:0` in a `loopback-only` build.
    pub bind_addr: Option<SocketAddr>,
    pub worker_threads: usize,
    pub congestion: CongestionControl,
    /// Bounds [`connect`](super::QuicEndpoint::connect) and each candidate of `connect_candidates`.
    pub connect_timeout: Duration,
    /// How long a dropped stream may flush before it is reset; a dropped primary stream then closes the connection.
    pub primary_close_timeout: Duration,
}

impl ClientEndpointConfig {
    pub const DEFAULT_WORKER_THREADS: usize = 1;
}

impl Default for ClientEndpointConfig {
    fn default() -> Self {
        Self {
            bind_addr: None,
            worker_threads: Self::DEFAULT_WORKER_THREADS,
            congestion: CongestionControl::Cubic,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            primary_close_timeout: PRIMARY_CLOSE_TIMEOUT,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alpn_roles_round_trip() {
        for role in AlpnRole::ALL {
            assert_eq!(AlpnRole::from_alpn(role.alpn()), Some(role));
        }
        assert_eq!(AlpnRole::from_alpn(b"h3"), None);
        assert_eq!("bbr".parse::<CongestionControl>(), Ok(CongestionControl::Bbr));
        assert!("reno".parse::<CongestionControl>().is_err());
        assert_eq!(AlpnRole::Gs.client_timing(), (Duration::from_secs(5), Duration::from_secs(30)));
        assert_eq!(AlpnRole::Gateway.client_timing(), (Duration::from_secs(15), Duration::from_secs(120)));
        assert_eq!(AlpnRole::Ping.client_timing(), (Duration::from_secs(2), Duration::from_secs(10)));
    }

    #[test]
    fn transport_limits_and_datagrams_follow_the_role() {
        let debug = |transport: &TransportConfig| format!("{transport:?}");
        let server = debug(&server_transport_config(CongestionControl::Cubic));
        assert!(server.contains("datagram_receive_buffer_size: None"), "{server}");
        for role in AlpnRole::ALL {
            let client = debug(&client_transport_config(role, None, CongestionControl::Cubic));
            assert!(client.contains("datagram_receive_buffer_size: None"), "{role:?}: {client}");
        }
        let node = debug(&client_transport_config(AlpnRole::Node, None, CongestionControl::Cubic));
        assert!(node.contains("max_concurrent_bidi_streams: 0"), "{node}");
        assert!(node.contains("max_concurrent_uni_streams: 16"), "{node}");
        assert!(node.contains(&format!("stream_receive_window: {}", 2 * MIB)), "{node}");
        assert!(node.contains(&format!("receive_window: {}", 8 * MIB)), "{node}");
        assert!(node.contains(&format!("send_window: {}", 8 * MIB)), "{node}");
        let gs = debug(&client_transport_config(AlpnRole::Gs, None, CongestionControl::Cubic));
        assert!(!gs.contains("max_concurrent_bidi_streams: 0"), "{gs}");
    }

    #[test]
    fn node_endpoint_config_defaults() {
        let identity = Identity::generate_self_signed(&["node.test".to_owned()]).unwrap();
        let allowlist = NodeCertAllowlist::new();
        let config = ServerEndpointConfig::node("127.0.0.1:0".parse().unwrap(), identity.clone(), allowlist.clone());
        assert_eq!(config.alpns, vec![ALPN_NODE.to_vec()]);
        config.validate().unwrap();
        assert_eq!(config.max_concurrent_handshakes, 8);
        assert_eq!((config.max_unwelcomed_per_fingerprint, config.max_unwelcomed_total), (1, 8));
        allowlist.insert([5; 32]);
        assert!(config.node_allowlist.as_ref().unwrap().contains(&[5; 32]), "the config shares the live allowlist");
        let plain = ServerEndpointConfig::new("127.0.0.1:0".parse().unwrap(), identity, vec![ALPN_GS.to_vec()]);
        assert!(plain.node_allowlist.is_none());
    }

    #[test]
    fn node_alpn_requires_a_node_only_allowlisted_endpoint() {
        let identity = Identity::generate_self_signed(&["node.test".to_owned()]).unwrap();
        let bind = "127.0.0.1:0".parse().unwrap();
        let with = |alpns: &[&[u8]], allowlist: bool| {
            let mut config =
                ServerEndpointConfig::new(bind, identity.clone(), alpns.iter().map(|a| a.to_vec()).collect());
            config.node_allowlist = allowlist.then(NodeCertAllowlist::new);
            config.validate()
        };
        assert!(with(&[ALPN_NODE], true).is_ok());
        assert!(with(&[ALPN_GS, ALPN_PING], false).is_ok());
        for alpns in [&[ALPN_NODE][..], &[ALPN_NODE, ALPN_PING], &[ALPN_GS, ALPN_NODE]] {
            assert_eq!(with(alpns, false).unwrap_err().kind(), io::ErrorKind::InvalidInput);
        }
        for alpns in [&[ALPN_NODE, ALPN_PING][..], &[ALPN_NODE, ALPN_GS], &[ALPN_NODE, ALPN_GATEWAY], &[ALPN_GS], &[]] {
            assert_eq!(with(alpns, true).unwrap_err().kind(), io::ErrorKind::InvalidInput);
        }
    }
}
