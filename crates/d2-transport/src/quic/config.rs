//! Endpoint configuration.

use std::fmt;
use std::net::SocketAddr;
use std::str::FromStr;
use std::sync::Arc;

use super::{ALPN_GATEWAY, ALPN_GS, ALPN_NODE, ALPN_PING, Identity};
use crate::limits::AddrGate;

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
    /// Global Retry budget; unvalidated packets over it are ignored.
    pub retry_per_sec: u32,
    /// Apply the gateway stream roles: bidi 0 is BNCS, then at most one MCP stream at a time, no uni streams.
    pub enforce_gateway_stream_roles: bool,
    /// Rebind on OS send errors; otherwise the watchdog only logs.
    pub watchdog_rebind: bool,
}

impl ServerEndpointConfig {
    pub const DEFAULT_WORKER_THREADS: usize = 2;
    pub const DEFAULT_MAX_INCOMING: usize = 1024;
    pub const DEFAULT_MAX_CONCURRENT_HANDSHAKES: usize = 64;
    pub const DEFAULT_RETRY_PER_SEC: u32 = 2000;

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
            retry_per_sec: Self::DEFAULT_RETRY_PER_SEC,
            enforce_gateway_stream_roles: false,
            watchdog_rebind: false,
        }
    }
}

#[derive(Clone, Debug)]
pub struct ClientEndpointConfig {
    /// `None`: `[::]:0`, dual-stack.
    pub bind_addr: Option<SocketAddr>,
    pub worker_threads: usize,
    pub congestion: CongestionControl,
}

impl ClientEndpointConfig {
    pub const DEFAULT_WORKER_THREADS: usize = 1;
}

impl Default for ClientEndpointConfig {
    fn default() -> Self {
        Self { bind_addr: None, worker_threads: Self::DEFAULT_WORKER_THREADS, congestion: CongestionControl::Cubic }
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
    }
}
