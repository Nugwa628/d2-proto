//! A UDP socket for quinn that surfaces OS send errors to the rebind watchdog.

use std::fmt;
use std::future::Future;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::task::{Context, Poll, ready};

use quinn::udp::{RecvMeta, Transmit, UdpSocketState};
use quinn::{AsyncUdpSocket, UdpPoller};
use tokio::io::Interest;
use tokio::sync::Notify;

#[cfg(windows)]
const EMSGSIZE: i32 = 10040;
#[cfg(any(target_os = "linux", target_os = "android"))]
const EMSGSIZE: i32 = 90;
#[cfg(not(any(windows, target_os = "linux", target_os = "android")))]
const EMSGSIZE: i32 = 40;

/// Sends through `UdpSocketState::try_send`, records OS errors other than `WouldBlock`/`EMSGSIZE`, reports `Ok`.
pub struct WatchedUdpSocket {
    io: tokio::net::UdpSocket,
    state: UdpSocketState,
    send_error: AtomicBool,
    send_errors: AtomicU64,
    inject_error: AtomicBool,
    drop_sends: AtomicBool,
    notify: Arc<Notify>,
}

impl WatchedUdpSocket {
    /// Wraps [`crate::udp::bind_dual_udp`]. Must run inside a Tokio runtime with I/O enabled.
    pub fn bind_dual(addr: SocketAddr) -> io::Result<Arc<Self>> {
        Self::wrap(crate::udp::bind_dual_udp(addr)?)
    }

    /// Like [`bind_dual`](Self::bind_dual) with `SO_REUSEADDR`, so a replacement can take the same port.
    pub fn bind_dual_reuseaddr(addr: SocketAddr) -> io::Result<Arc<Self>> {
        use socket2::{Domain, Protocol, Socket, Type};

        let domain = if addr.is_ipv6() { Domain::IPV6 } else { Domain::IPV4 };
        let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
        if domain == Domain::IPV6 {
            socket.set_only_v6(false)?;
        }
        socket.set_reuse_address(true)?;
        socket.set_nonblocking(true)?;
        socket.bind(&addr.into())?;
        Self::wrap(socket.into())
    }

    fn wrap(socket: std::net::UdpSocket) -> io::Result<Arc<Self>> {
        if tokio::runtime::Handle::try_current().is_err() {
            return Err(io::Error::other("WatchedUdpSocket needs a Tokio runtime context"));
        }
        let state = UdpSocketState::new((&socket).into())?;
        let io = tokio::net::UdpSocket::from_std(socket)?;
        Ok(Arc::new(Self {
            io,
            state,
            send_error: AtomicBool::new(false),
            send_errors: AtomicU64::new(0),
            inject_error: AtomicBool::new(false),
            drop_sends: AtomicBool::new(false),
            notify: Arc::new(Notify::new()),
        }))
    }

    /// Returns and clears the recorded send error flag.
    pub fn take_send_error(&self) -> bool {
        self.send_error.swap(false, Ordering::AcqRel)
    }

    /// OS send errors recorded since the socket was bound.
    pub fn send_error_count(&self) -> u64 {
        self.send_errors.load(Ordering::Relaxed)
    }

    /// Woken on every recorded send error.
    pub fn send_error_notify(&self) -> Arc<Notify> {
        Arc::clone(&self.notify)
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.io.local_addr()
    }

    /// Makes the next send fail as an OS error would: the datagram is not sent and the error is recorded.
    #[doc(hidden)]
    pub fn inject_send_error_for_test(&self) {
        self.inject_error.store(true, Ordering::Release);
    }

    /// Silently discards every outgoing datagram while set, like a black-holed path.
    #[doc(hidden)]
    pub fn set_drop_sends_for_test(&self, drop_sends: bool) {
        self.drop_sends.store(drop_sends, Ordering::Release);
    }

    fn record_send_error(&self) {
        self.send_errors.fetch_add(1, Ordering::Relaxed);
        self.send_error.store(true, Ordering::Release);
        self.notify.notify_one();
    }

    fn passes_through(error: &io::Error) -> bool {
        error.raw_os_error() == Some(EMSGSIZE) || (cfg!(windows) && error.kind() == io::ErrorKind::ConnectionReset)
    }
}

impl fmt::Debug for WatchedUdpSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WatchedUdpSocket")
            .field("local_addr", &self.io.local_addr().ok())
            .field("send_error", &self.send_error.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl AsyncUdpSocket for WatchedUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(WritablePoller { socket: self, pending: None })
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        if self.inject_error.swap(false, Ordering::AcqRel) {
            self.record_send_error();
            return Ok(());
        }
        if self.drop_sends.load(Ordering::Acquire) {
            return Ok(());
        }
        match self.io.try_io(Interest::WRITABLE, || self.state.try_send((&self.io).into(), transmit)) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => Err(error),
            Err(error) if Self::passes_through(&error) => Ok(()),
            Err(_) => {
                self.record_send_error();
                Ok(())
            }
        }
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        loop {
            ready!(self.io.poll_recv_ready(cx))?;
            if let Ok(count) = self.io.try_io(Interest::READABLE, || self.state.recv((&self.io).into(), bufs, meta)) {
                return Poll::Ready(Ok(count));
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.io.local_addr()
    }

    fn may_fragment(&self) -> bool {
        self.state.may_fragment()
    }

    fn max_transmit_segments(&self) -> usize {
        self.state.max_gso_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.state.gro_segments()
    }
}

type WritableFuture = Pin<Box<dyn Future<Output = io::Result<()>> + Send + Sync>>;

struct WritablePoller {
    socket: Arc<WatchedUdpSocket>,
    pending: Option<WritableFuture>,
}

impl fmt::Debug for WritablePoller {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WritablePoller").finish_non_exhaustive()
    }
}

impl UdpPoller for WritablePoller {
    fn poll_writable(mut self: Pin<&mut Self>, cx: &mut Context) -> Poll<io::Result<()>> {
        let this = &mut *self;
        let socket = &this.socket;
        let future = this.pending.get_or_insert_with(|| {
            let socket = Arc::clone(socket);
            Box::pin(async move { socket.io.writable().await })
        });
        let result = future.as_mut().poll(cx);
        if result.is_ready() {
            this.pending = None;
        }
        result
    }
}
