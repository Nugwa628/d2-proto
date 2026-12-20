//! A UDP socket for quinn that surfaces OS send errors to the rebind watchdog.

use std::convert::Infallible;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use super::pending;

/// Sends through `UdpSocketState::try_send`, records OS errors other than `WouldBlock`/`EMSGSIZE`, reports `Ok`.
#[derive(Debug)]
pub struct WatchedUdpSocket {
    never: Infallible,
}

impl WatchedUdpSocket {
    /// Wraps [`crate::udp::bind_dual_udp`].
    pub fn bind_dual(_addr: SocketAddr) -> io::Result<Arc<Self>> {
        Err(pending())
    }

    /// Returns and clears the recorded send error flag.
    pub fn take_send_error(&self) -> bool {
        match self.never {}
    }
}
