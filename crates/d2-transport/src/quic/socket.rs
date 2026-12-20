//! A UDP socket for quinn that surfaces OS send errors to the rebind watchdog.

use std::fmt;
use std::future::Future;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::task::{Context, Poll, ready};

use quinn::udp::{RecvMeta, Transmit, UdpSocketState};
use quinn::{AsyncUdpSocket, UdpPoller};
use tokio::io::Interest;
use tokio::sync::Notify;

/// `EMSGSIZE`, then the per-destination errors: `EPERM`, `EACCES`, `EAFNOSUPPORT`, `ENETUNREACH`, `EHOSTUNREACH`.
#[cfg(windows)]
const PASS_THROUGH: &[i32] = &[10040, 10013, 10047, 10051, 10065];
#[cfg(any(target_os = "linux", target_os = "android"))]
const PASS_THROUGH: &[i32] = &[90, 1, 13, 97, 101, 113];
#[cfg(not(any(windows, target_os = "linux", target_os = "android")))]
const PASS_THROUGH: &[i32] = &[40, 1, 13, 47, 51, 65];

/// Whether a send error concerns only this datagram or its destination, not the socket.
fn is_per_datagram_send_error(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::NetworkUnreachable | io::ErrorKind::HostUnreachable | io::ErrorKind::PermissionDenied
    ) || error.raw_os_error().is_some_and(|code| PASS_THROUGH.contains(&code))
}

/// Records socket-level OS send errors (reporting `Ok`; `WouldBlock` and per-datagram errors are not recorded) and
/// the receive failure that ends quinn.
pub struct WatchedUdpSocket {
    io: tokio::net::UdpSocket,
    state: UdpSocketState,
    send_error: AtomicBool,
    send_errors: AtomicU64,
    inject_error: AtomicBool,
    drop_sends: AtomicBool,
    send_budget: AtomicU64,
    inject_recv_error: AtomicBool,
    recv_failure: Mutex<Option<String>>,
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
            send_budget: AtomicU64::new(u64::MAX),
            inject_recv_error: AtomicBool::new(false),
            recv_failure: Mutex::new(None),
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

    /// Returns and clears the receive failure that ended quinn's endpoint driver, if one happened.
    pub fn take_recv_failure(&self) -> Option<String> {
        self.recv_failure.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).take()
    }

    /// Whether a fatal receive error has been recorded on this socket without clearing it.
    pub fn has_recv_failure(&self) -> bool {
        self.recv_failure.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).is_some()
    }

    /// Woken on every recorded send error and on a receive failure.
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

    /// Sends only the next `datagrams` datagrams and silently discards every later one.
    #[doc(hidden)]
    pub fn set_send_budget_for_test(&self, datagrams: u64) {
        self.send_budget.store(datagrams, Ordering::Release);
    }

    /// Makes the next receive fail fatally, as a dead socket would, and wakes the receiver with a loopback datagram.
    #[doc(hidden)]
    pub fn inject_recv_failure_for_test(&self) -> io::Result<()> {
        self.inject_recv_error.store(true, Ordering::Release);
        let local = self.io.local_addr()?;
        let (loopback, any): (std::net::IpAddr, std::net::IpAddr) = if local.is_ipv4() {
            (std::net::Ipv4Addr::LOCALHOST.into(), std::net::Ipv4Addr::UNSPECIFIED.into())
        } else {
            (std::net::Ipv6Addr::LOCALHOST.into(), std::net::Ipv6Addr::UNSPECIFIED.into())
        };
        let target = if local.ip().is_unspecified() { SocketAddr::new(loopback, local.port()) } else { local };
        std::net::UdpSocket::bind(SocketAddr::new(any, 0))?.send_to(&[0], target)?;
        Ok(())
    }

    fn record_recv_failure(&self, error: &io::Error) {
        *self.recv_failure.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(error.to_string());
        self.notify.notify_one();
    }

    fn record_send_error(&self) {
        self.send_errors.fetch_add(1, Ordering::Relaxed);
        self.send_error.store(true, Ordering::Release);
        self.notify.notify_one();
    }

    fn within_send_budget(&self) -> bool {
        self.send_budget.try_update(Ordering::AcqRel, Ordering::Acquire, |left| left.checked_sub(1)).is_ok()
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
        if self.drop_sends.load(Ordering::Acquire) || !self.within_send_budget() {
            return Ok(());
        }
        match self.io.try_io(Interest::WRITABLE, || self.state.try_send((&self.io).into(), transmit)) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => Err(error),
            Err(error) if is_per_datagram_send_error(&error) => Ok(()),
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
            let ready = ready!(self.io.poll_recv_ready(cx));
            if let Err(error) = ready {
                // quinn's driver skips ConnectionReset and stops on every other receive error.
                if error.kind() != io::ErrorKind::ConnectionReset {
                    self.record_recv_failure(&error);
                }
                return Poll::Ready(Err(error));
            }
            let result = self.io.try_io(Interest::READABLE, || {
                if self.inject_recv_error.swap(false, Ordering::AcqRel) {
                    return Err(io::Error::other("injected receive failure"));
                }
                self.state.recv((&self.io).into(), bufs, meta)
            });
            match result {
                Ok(count) => return Poll::Ready(Ok(count)),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                Err(error) => {
                    // quinn's driver skips ConnectionReset and stops on every other receive error.
                    if error.kind() != io::ErrorKind::ConnectionReset {
                        self.record_recv_failure(&error);
                    }
                    return Poll::Ready(Err(error));
                }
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

#[cfg(test)]
mod tests {
    use super::*;

    fn transmit(destination: SocketAddr) -> Transmit<'static> {
        Transmit { destination, ecn: None, contents: &[0; 32], segment_size: None, src_ip: None }
    }

    #[test]
    fn per_datagram_send_errors_are_not_recorded() {
        for code in PASS_THROUGH {
            assert!(is_per_datagram_send_error(&io::Error::from_raw_os_error(*code)), "{code}");
        }
        for kind in [io::ErrorKind::NetworkUnreachable, io::ErrorKind::HostUnreachable, io::ErrorKind::PermissionDenied]
        {
            assert!(is_per_datagram_send_error(&io::Error::from(kind)));
        }
        for kind in [io::ErrorKind::AddrNotAvailable, io::ErrorKind::ConnectionReset, io::ErrorKind::Other] {
            assert!(!is_per_datagram_send_error(&io::Error::from(kind)));
        }

        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let _entered = runtime.enter();
        let socket = WatchedUdpSocket::bind_dual("127.0.0.1:0".parse().unwrap()).unwrap();
        // A v6 destination on a v4 socket (EAFNOSUPPORT) and broadcast without SO_BROADCAST (EACCES on Unix).
        for destination in ["[2001:db8::1]:9", "255.255.255.255:9"] {
            let transmit = transmit(destination.parse().unwrap());
            runtime.block_on(socket.io.writable()).unwrap();
            let raw = socket.state.try_send((&socket.io).into(), &transmit).unwrap_err();
            assert!(is_per_datagram_send_error(&raw), "{destination}: {raw:?}");
            socket.try_send(&transmit).unwrap();
        }
        assert_eq!(socket.send_error_count(), 0);
        assert!(!socket.take_send_error());

        socket.set_send_budget_for_test(1);
        let peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let target = peer.local_addr().unwrap();
        socket.try_send(&transmit(target)).unwrap();
        socket.try_send(&transmit(target)).unwrap();
        let mut buf = [0; 64];
        peer.set_read_timeout(Some(std::time::Duration::from_secs(5))).unwrap();
        assert_eq!(peer.recv(&mut buf).unwrap(), 32);
        peer.set_read_timeout(Some(std::time::Duration::from_millis(200))).unwrap();
        assert!(peer.recv(&mut buf).is_err(), "datagrams over the budget are discarded");
    }
}
