//! A QUIC bidirectional stream behind a blocking `Read`/`Write` bridge.

use std::convert::Infallible;
use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr};
use std::time::Duration;

use crate::ConnId;

/// One bidirectional stream; clones share the same stream and cork state.
#[derive(Debug)]
pub struct QuicStream {
    never: Infallible,
}

impl QuicStream {
    pub fn try_clone(&self) -> io::Result<QuicStream> {
        match self.never {}
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        match self.never {}
    }

    pub fn peer_addr(&self) -> io::Result<SocketAddr> {
        match self.never {}
    }

    pub fn read_timeout(&self) -> io::Result<Option<Duration>> {
        match self.never {}
    }

    pub fn set_read_timeout(&self, _timeout: Option<Duration>) -> io::Result<()> {
        match self.never {}
    }

    pub fn set_write_timeout(&self, _timeout: Option<Duration>) -> io::Result<()> {
        match self.never {}
    }

    pub fn set_nonblocking(&self, _nonblocking: bool) -> io::Result<()> {
        match self.never {}
    }

    /// Accepted for parity with TCP; QUIC has no Nagle delay to switch.
    pub fn set_nodelay(&self, _nodelay: bool) -> io::Result<()> {
        match self.never {}
    }

    /// `Write` finishes the send side, `Read` stops receiving, `Both` does both.
    pub fn shutdown(&self, _how: Shutdown) -> io::Result<()> {
        match self.never {}
    }

    pub fn shutdown_write(&self) -> io::Result<()> {
        self.shutdown(Shutdown::Write)
    }

    /// See [`crate::PeerSocket::finish_and_drain`]; waits for the peer to acknowledge or stop the send side.
    pub fn finish_and_drain(&mut self, _deadline: Duration) -> io::Result<()> {
        match self.never {}
    }

    pub fn cork(&self) {
        match self.never {}
    }

    pub fn uncork(&self) {
        match self.never {}
    }

    pub fn conn_id(&self) -> ConnId {
        match self.never {}
    }

    pub fn stream_id(&self) -> u64 {
        match self.never {}
    }

    pub fn channel_binding(&self) -> Option<[u8; 32]> {
        match self.never {}
    }

    pub fn peer_fingerprint(&self) -> Option<[u8; 32]> {
        match self.never {}
    }
}

impl Read for QuicStream {
    fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
        match self.never {}
    }
}

impl Write for QuicStream {
    fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
        match self.never {}
    }

    fn flush(&mut self) -> io::Result<()> {
        match self.never {}
    }
}
