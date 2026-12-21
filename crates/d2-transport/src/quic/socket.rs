//! A UDP socket for quinn that surfaces OS send errors to the rebind watchdog.

use std::fmt;
use std::future::Future;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::task::{Context, Poll, ready};
use std::time::Instant;

use quinn::udp::{RecvMeta, Transmit, UdpSocketState};
use quinn::{AsyncUdpSocket, UdpPoller};
use tokio::io::Interest;
use tokio::sync::{Notify, oneshot};

use super::reach::{
    PUNCH_PACKET_LEN, PunchConfig, PunchDirection, PunchOutcome, compute_punch_mac, ct_eq, encode_punch_packet,
    is_punch_header,
};
use super::{Either, race};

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

struct PunchWaiter {
    id: u64,
    expected_mac: [u8; 16],
    sender: Option<oneshot::Sender<SocketAddr>>,
}

/// Removes a registered `D2PN` punch waiter from its [`WatchedUdpSocket`] on drop.
pub struct PunchGuard<'a> {
    socket: &'a WatchedUdpSocket,
    id: u64,
}

impl Drop for PunchGuard<'_> {
    fn drop(&mut self) {
        let mut waiters = self.socket.punch_waiters.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        waiters.retain(|waiter| waiter.id != self.id);
        self.socket.has_punch_waiters.store(!waiters.is_empty(), Ordering::Release);
    }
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
    has_punch_waiters: AtomicBool,
    next_punch_id: AtomicU64,
    punch_waiters: Mutex<Vec<PunchWaiter>>,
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
            has_punch_waiters: AtomicBool::new(false),
            next_punch_id: AtomicU64::new(1),
            punch_waiters: Mutex::new(Vec::new()),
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

    /// Registers a `D2PN` punch waiter matching `expected_mac` in constant time until notified or dropped.
    pub fn register_punch_waiter(&self, expected_mac: [u8; 16]) -> (PunchGuard<'_>, oneshot::Receiver<SocketAddr>) {
        let (tx, rx) = oneshot::channel();
        let id = self.next_punch_id.fetch_add(1, Ordering::Relaxed);
        let mut waiters = self.punch_waiters.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        waiters.push(PunchWaiter { id, expected_mac, sender: Some(tx) });
        self.has_punch_waiters.store(true, Ordering::Release);
        drop(waiters);
        (PunchGuard { socket: self, id }, rx)
    }

    /// Sends one 24-byte `D2PN` datagram directly on the UDP socket without tripping the rebind watchdog.
    pub fn send_punch_datagram(&self, addr: SocketAddr, packet: &[u8; PUNCH_PACKET_LEN]) -> io::Result<()> {
        if self.drop_sends.load(Ordering::Acquire) || !self.within_send_budget() {
            return Ok(());
        }
        let target = self.map_punch_target(addr);
        let transmit = Transmit { destination: target, ecn: None, contents: packet, segment_size: None, src_ip: None };
        match self.state.try_send((&self.io).into(), &transmit) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(()),
            Err(error) if is_per_datagram_send_error(&error) => Ok(()),
            Err(error) => Err(error),
        }
    }

    fn map_punch_target(&self, addr: SocketAddr) -> SocketAddr {
        match self.io.local_addr() {
            Ok(SocketAddr::V6(_)) => crate::udp::ensure_ipv6(addr),
            Ok(SocketAddr::V4(_)) => crate::udp::canonical_addr(addr),
            Err(_) => addr,
        }
    }

    async fn send_punch_datagram_async(&self, addr: SocketAddr, packet: &[u8; PUNCH_PACKET_LEN]) -> io::Result<()> {
        if self.drop_sends.load(Ordering::Acquire) || !self.within_send_budget() {
            return Ok(());
        }
        let target = self.map_punch_target(addr);
        let transmit = Transmit { destination: target, ecn: None, contents: packet, segment_size: None, src_ip: None };
        for attempt in 0..2 {
            match self.state.try_send((&self.io).into(), &transmit) {
                Ok(()) => return Ok(()),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    if attempt == 0 {
                        self.io.writable().await?;
                        continue;
                    }
                    return Ok(());
                }
                Err(error) if is_per_datagram_send_error(&error) => return Ok(()),
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    /// Sends an authenticated `D2PN` burst to `peer` while waiting for a verified reciprocal punch.
    pub async fn punch_and_wait_async(
        &self,
        peer: SocketAddr,
        ticket_nonce: &[u8],
        outbound_dir: PunchDirection,
        config: PunchConfig,
    ) -> io::Result<PunchOutcome> {
        if config.burst_count == 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "punch burst_count must be at least 1"));
        }
        let expected_mac = compute_punch_mac(ticket_nonce, outbound_dir.opposite());
        let (_guard, mut rx) = self.register_punch_waiter(expected_mac);
        let packet = encode_punch_packet(ticket_nonce, outbound_dir);
        let start = Instant::now();
        let mut packets_sent = 0usize;

        if !config.initial_delay.is_zero()
            && let Either::Left(Ok(from)) = race(&mut rx, tokio::time::sleep(config.initial_delay)).await
        {
            let _ = self.send_punch_datagram_async(from, &packet).await;
            packets_sent += 1;
            return Ok(PunchOutcome::PeerVerified { from, packets_sent, elapsed: start.elapsed() });
        }

        for _ in 0..config.burst_count {
            self.send_punch_datagram_async(peer, &packet).await?;
            packets_sent += 1;
            if let Either::Left(Ok(from)) = race(&mut rx, tokio::time::sleep(config.interval)).await {
                // Send one reciprocal punch so a peer that registered after our earlier packet also wakes up.
                let _ = self.send_punch_datagram_async(from, &packet).await;
                packets_sent += 1;
                return Ok(PunchOutcome::PeerVerified { from, packets_sent, elapsed: start.elapsed() });
            }
        }

        Ok(PunchOutcome::BurstCompleted { packets_sent, elapsed: start.elapsed() })
    }

    fn deliver_punch(&self, mac: &[u8], from: SocketAddr) {
        let mut matched = Vec::new();
        {
            let mut waiters = self.punch_waiters.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            for waiter in waiters.iter_mut() {
                if ct_eq(mac, &waiter.expected_mac)
                    && let Some(sender) = waiter.sender.take()
                {
                    matched.push(sender);
                }
            }
            waiters.retain(|waiter| waiter.sender.is_some());
            self.has_punch_waiters.store(!waiters.is_empty(), Ordering::Release);
        }
        for sender in matched {
            let _ = sender.send(from);
        }
    }

    fn filter_punch_datagrams(&self, bufs: &mut [IoSliceMut<'_>], meta: &mut [RecvMeta], count: usize) -> usize {
        let mut dst = 0;
        for src in 0..count {
            let mut entry = meta[src];
            let valid_len = entry.len.min(bufs[src].len());
            if entry.stride > 0 && valid_len > entry.stride {
                // GRO-coalesced buffer: inspect every segment of size `stride` (final segment may be shorter).
                let from = crate::udp::canonical_addr(entry.addr);
                let mut kept_len = 0usize;
                let mut pos = 0usize;
                while pos < valid_len {
                    let seg_end = (pos + entry.stride).min(valid_len);
                    let seg = &bufs[src][pos..seg_end];
                    if seg.len() == PUNCH_PACKET_LEN && is_punch_header(seg) {
                        let mut mac = [0u8; 16];
                        mac.copy_from_slice(&seg[8..PUNCH_PACKET_LEN]);
                        self.deliver_punch(&mac, from);
                    } else {
                        if kept_len != pos {
                            bufs[src].copy_within(pos..seg_end, kept_len);
                        }
                        kept_len += seg_end - pos;
                    }
                    pos = seg_end;
                }
                if kept_len == 0 {
                    continue;
                }
                entry.len = kept_len;
                entry.stride = entry.stride.min(kept_len);
                if dst != src {
                    let (head, tail) = bufs.split_at_mut(src);
                    head[dst][..kept_len].copy_from_slice(&tail[0][..kept_len]);
                }
                meta[dst] = entry;
                dst += 1;
                continue;
            }

            let is_punch = valid_len == PUNCH_PACKET_LEN && is_punch_header(&bufs[src][..PUNCH_PACKET_LEN]);
            if is_punch {
                let mut mac = [0u8; 16];
                mac.copy_from_slice(&bufs[src][8..PUNCH_PACKET_LEN]);
                self.deliver_punch(&mac, crate::udp::canonical_addr(entry.addr));
                continue;
            }
            if dst != src {
                let (head, tail) = bufs.split_at_mut(src);
                head[dst][..valid_len].copy_from_slice(&tail[0][..valid_len]);
                meta[dst] = entry;
            }
            dst += 1;
        }
        dst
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
                Ok(count) => {
                    if count > 0 && self.has_punch_waiters.load(Ordering::Acquire) {
                        let remaining = self.filter_punch_datagrams(bufs, meta, count);
                        if remaining == 0 {
                            continue;
                        }
                        return Poll::Ready(Ok(remaining));
                    }
                    return Poll::Ready(Ok(count));
                }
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

    #[test]
    fn filter_punch_datagrams_handles_gro_coalesced_and_mixed_batches() {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let _entered = runtime.enter();
        let socket = WatchedUdpSocket::bind_dual("127.0.0.1:0".parse().unwrap()).unwrap();
        let peer_addr: SocketAddr = "[::ffff:198.51.100.7]:5000".parse().unwrap();
        let expected_canonical: SocketAddr = "198.51.100.7:5000".parse().unwrap();

        let p1 = encode_punch_packet(b"nonce-1", PunchDirection::NodeToClient);
        let p2 = encode_punch_packet(b"nonce-2", PunchDirection::NodeToClient);

        // Case 1: Pure multi-D2PN GRO buffer (len = 48, stride = 24).
        let (_g1, mut rx1) = socket.register_punch_waiter(compute_punch_mac(b"nonce-1", PunchDirection::NodeToClient));
        let (_g2, mut rx2) = socket.register_punch_waiter(compute_punch_mac(b"nonce-2", PunchDirection::NodeToClient));
        let mut raw0 = [0u8; 128];
        raw0[..24].copy_from_slice(&p1);
        raw0[24..48].copy_from_slice(&p2);
        let mut bufs = [IoSliceMut::new(&mut raw0)];
        let mut meta = [RecvMeta { addr: peer_addr, len: 48, stride: 24, ecn: None, dst_ip: None }];
        let kept = socket.filter_punch_datagrams(&mut bufs, &mut meta, 1);
        assert_eq!(kept, 0);
        assert_eq!(rx1.try_recv().unwrap(), expected_canonical);
        assert_eq!(rx2.try_recv().unwrap(), expected_canonical);

        // Case 2: Mixed GRO buffer (stride = 24): [D2PN_1, non_punch_24, D2PN_2, non_punch_10] + trailing slot.
        let (_g3, mut rx3) = socket.register_punch_waiter(compute_punch_mac(b"nonce-1", PunchDirection::NodeToClient));
        let (_g4, mut rx4) = socket.register_punch_waiter(compute_punch_mac(b"nonce-2", PunchDirection::NodeToClient));
        let mut mixed0 = [0u8; 128];
        let mut slot1 = [0u8; 128];
        let mut slot2 = [0u8; 128];
        mixed0[..24].copy_from_slice(&p1);
        mixed0[24..48].fill(0xAA);
        mixed0[48..72].copy_from_slice(&p2);
        mixed0[72..82].fill(0xBB);
        // Slot 1: stride 40, [non_punch_40, D2PN_1 (trailing 24-byte segment)].
        slot1[..40].fill(0xCC);
        slot1[40..64].copy_from_slice(&p1);
        // Slot 2: pure single D2PN stripped before trailing non-punch? Actually slot 2 is plain non-punch.
        slot2[..12].fill(0xDD);

        let mut bufs = [IoSliceMut::new(&mut mixed0), IoSliceMut::new(&mut slot1), IoSliceMut::new(&mut slot2)];
        let mut meta = [
            RecvMeta { addr: peer_addr, len: 82, stride: 24, ecn: None, dst_ip: None },
            RecvMeta { addr: peer_addr, len: 64, stride: 40, ecn: None, dst_ip: None },
            RecvMeta { addr: peer_addr, len: 12, stride: 12, ecn: None, dst_ip: None },
        ];
        let kept = socket.filter_punch_datagrams(&mut bufs, &mut meta, 3);
        assert_eq!(kept, 3);
        assert_eq!(meta[0].len, 34);
        assert_eq!(meta[0].stride, 24);
        assert_eq!(&bufs[0][..24], &[0xAA; 24]);
        assert_eq!(&bufs[0][24..34], &[0xBB; 10]);
        assert_eq!(meta[1].len, 40);
        assert_eq!(meta[1].stride, 40);
        assert_eq!(&bufs[1][..40], &[0xCC; 40]);
        assert_eq!(meta[2].len, 12);
        assert_eq!(&bufs[2][..12], &[0xDD; 12]);
        assert_eq!(rx3.try_recv().unwrap(), expected_canonical);
        assert_eq!(rx4.try_recv().unwrap(), expected_canonical);
    }

    #[test]
    fn send_punch_datagram_folds_v4_mapped_target_on_v4_socket() {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let _entered = runtime.enter();
        let socket = WatchedUdpSocket::bind_dual("127.0.0.1:0".parse().unwrap()).unwrap();
        let peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let mapped = crate::udp::ensure_ipv6(peer.local_addr().unwrap());
        let packet = encode_punch_packet(b"mapped-test", PunchDirection::ClientToNode);
        socket.send_punch_datagram(mapped, &packet).unwrap();
        let mut buf = [0u8; 64];
        peer.set_read_timeout(Some(std::time::Duration::from_secs(2))).unwrap();
        let n = peer.recv(&mut buf).unwrap();
        assert_eq!(&buf[..n], &packet);
    }
}
