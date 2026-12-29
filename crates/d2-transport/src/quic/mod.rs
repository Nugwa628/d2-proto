//! QUIC realm transport over quinn (ring provider), bridged to blocking streams.

use std::collections::HashMap;
use std::fmt;
use std::future::{Future, poll_fn};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::pin::pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, Weak, mpsc};
use std::task::Poll;
use std::time::{Duration, Instant};

use quinn::crypto::rustls::{HandshakeData, QuicClientConfig, QuicServerConfig};
use quinn::{ConnectionError, EndpointConfig, Incoming, TokenMemoryCache, TokenStore, VarInt};
use rustls_pki_types::CertificateDer;
use sha2::{Digest, Sha256};
use tokio::runtime::{Handle, Runtime};
use tokio::sync::{Notify, Semaphore, mpsc as tokio_mpsc};

use crate::limits::{AddrKey, Limiter, Rate};
use crate::{ConnId, PeerStream, ServerTrust};

pub mod config;
pub mod identity;
pub mod ping;
pub mod preface;
pub mod reach;
pub mod socket;
pub mod stream;
pub mod trust;

pub use crate::udp::{discover_global_ipv6_addrs, is_global_unicast_ipv6};
pub use config::{
    AlpnRole, ClientEndpointConfig, CongestionControl, DEFAULT_CONNECT_TIMEOUT, DEFAULT_HANDSHAKE_TIMEOUT,
    DEFAULT_REBIND_COOLDOWN, ServerEndpointConfig,
};
pub use identity::Identity;
pub use ping::{PingClient, PingServer};
pub use reach::{
    ECHO_DEFAULT_MAX_AGE_SECS, ECHO_DEFAULT_MAX_FUTURE_SKEW_SECS, ECHO_KIND_REQ, ECHO_KIND_RESP, ECHO_MAGIC,
    ECHO_REQ_LEN, ECHO_RESP_V4_LEN, ECHO_RESP_V6_LEN, ECHO_VERSION, PUNCH_MAGIC, PUNCH_PACKET_LEN, PUNCH_VERSION,
    PunchConfig, PunchDirection, PunchOutcome, ReachEchoAttestation, compute_echo_hmac, compute_punch_mac,
    decode_echo_request, decode_echo_response, encode_echo_request, encode_echo_response, encode_punch_packet,
    is_punch_header, verify_echo_attestation, verify_punch_packet,
};
pub use socket::{EchoGuard, PunchGuard, WatchedUdpSocket};
pub use stream::{QuicRecvStream, QuicSendStream, QuicStream};
pub use trust::{
    NodeCertAllowlist, NodeClientVerifier, build_client_tls_config, build_client_tls_config_with_client_auth,
    build_client_tls_config_with_counter, build_server_tls_config, build_server_tls_config_with_client_auth,
    compute_spki_sha256, export_channel_binding,
};

pub const ALPN_GATEWAY: &[u8] = b"d2-gateway/1";
pub const ALPN_GS: &[u8] = b"d2-gs/1";
pub const ALPN_NODE: &[u8] = b"d2-node/1";
pub const ALPN_PING: &[u8] = b"d2-ping/1";
/// The TLS exporter label of the realm-proof channel binding (empty context, 32 bytes).
pub const CHANNEL_BINDING_LABEL: &[u8] = b"EXPORTER-Channel-Binding";
/// Application error code resetting a second concurrent MCP stream on a gateway connection (`"MCPB"`).
pub const MCP_BUSY_ERROR_CODE: u32 = 0x4D43_5042;
/// Application error code closing a connection that broke its stream roles or ALPN (`"ROLE"`).
pub const STREAM_ROLE_ERROR_CODE: u32 = 0x524F_4C45;
/// Application error code closing a connection the listener had no room for (`"BUSY"`).
pub const LISTENER_BUSY_ERROR_CODE: u32 = 0x4255_5359;
/// Application error code closing a node link whose certificate or proof was refused (`"NAUT"`).
pub const LINK_AUTH_ERROR_CODE: u32 = u32::from_be_bytes(*b"NAUT");
/// Application error code closing a node link that broke the link protocol (`"LPRO"`).
pub const LINK_PROTOCOL_ERROR_CODE: u32 = u32::from_be_bytes(*b"LPRO");
/// Application error code closing a node link replaced by a newer session (`"LSUP"`).
pub const LINK_SUPERSEDED_ERROR_CODE: u32 = u32::from_be_bytes(*b"LSUP");
/// Application error code closing a node link whose enrollment was revoked (`"LREV"`).
pub const LINK_REVOKED_ERROR_CODE: u32 = u32::from_be_bytes(*b"LREV");
/// Application error code closing a node link at a clean goodbye (`"LBYE"`).
pub const LINK_BYE_ERROR_CODE: u32 = u32::from_be_bytes(*b"LBYE");
/// Application error code refusing a node link the hub has no room for (`"LREF"`).
pub const LINK_REFUSED_ERROR_CODE: u32 = u32::from_be_bytes(*b"LREF");
/// How long a server connection may take to open its first bidirectional stream.
pub const FIRST_STREAM_DEADLINE: Duration = Duration::from_secs(5);
/// The default flush budget of a primary stream after it ends, and of any stream after its final drop.
pub const PRIMARY_CLOSE_TIMEOUT: Duration = Duration::from_secs(2);
/// How long [`QuicConn::open_bi`] waits for stream credit.
pub const DEFAULT_OPEN_BI_TIMEOUT: Duration = Duration::from_secs(10);
/// `MCP_BUSY` rejections a gateway connection may cause since its last accepted MCP stream; one more closes it.
pub const MAX_REJECTED_STREAMS: u32 = 16;
/// The ping budget per candidate in [`QuicEndpoint::connect_candidates`].
pub const CANDIDATE_PING_TIMEOUT: Duration = Duration::from_secs(1);
/// The watchdog's evaluation interval.
pub const WATCHDOG_TICK: Duration = Duration::from_secs(1);

pub(crate) enum Either<A, B> {
    Left(A),
    Right(B),
}

/// Polls both futures, `a` first; the loser is dropped, so `a` must be cancel-safe when `b` can win.
pub(crate) async fn race<A: Future, B: Future>(a: A, b: B) -> Either<A::Output, B::Output> {
    let mut a = pin!(a);
    let mut b = pin!(b);
    poll_fn(|cx| {
        if let Poll::Ready(value) = a.as_mut().poll(cx) {
            return Poll::Ready(Either::Left(value));
        }
        b.as_mut().poll(cx).map(Either::Right)
    })
    .await
}

pub(crate) fn connection_error(error: &ConnectionError) -> (io::ErrorKind, String) {
    let kind = match error {
        ConnectionError::ApplicationClosed(_) | ConnectionError::ConnectionClosed(_) | ConnectionError::TimedOut => {
            io::ErrorKind::ConnectionAborted
        }
        ConnectionError::Reset => io::ErrorKind::ConnectionReset,
        ConnectionError::LocallyClosed => io::ErrorKind::NotConnected,
        ConnectionError::TransportError(error) if (0x100..0x200).contains(&u64::from(error.code)) => {
            io::ErrorKind::PermissionDenied
        }
        _ => io::ErrorKind::Other,
    };
    (kind, format!("QUIC connection: {error}"))
}

fn io_connection_error(error: &ConnectionError) -> io::Error {
    let (kind, message) = connection_error(error);
    io::Error::new(kind, message)
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn unspecified_v6() -> SocketAddr {
    SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), 0)
}

/// Where a client binds that names no address: the wildcard, or IPv4 loopback in a `loopback-only` build.
fn default_client_bind() -> SocketAddr {
    if cfg!(feature = "loopback-only") { SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 0) } else { unspecified_v6() }
}

/// `0.0.0.0:p` binds as dual-stack `[::]:p`; every other address binds as given.
fn dual_stack_bind_addr(addr: SocketAddr) -> SocketAddr {
    if addr.is_ipv4() && addr.ip().is_unspecified() {
        SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), addr.port())
    } else {
        addr
    }
}

/// Owns the endpoint's runtime; the last owner shuts it down without blocking.
struct RuntimeHolder(Option<Runtime>);

impl Drop for RuntimeHolder {
    fn drop(&mut self) {
        if let Some(runtime) = self.0.take() {
            runtime.shutdown_background();
        }
    }
}

fn build_runtime(worker_threads: usize) -> io::Result<Runtime> {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(worker_threads.max(1))
        .thread_name("d2-quic")
        .enable_all()
        .build()
}

/// Watchdog counters, for diagnostics and tests.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WatchdogStats {
    pub ticks: u64,
    pub rebinds: u64,
    pub rebind_failures: u64,
    pub send_errors: u64,
    /// Client connections tracked at the last tick.
    pub tracked: usize,
    /// Tracked connections without ACK progress for their stall window at the last tick.
    pub stalled: usize,
    /// The first failure that left the endpoint unusable (a failed rebind or a stopped driver); it never clears.
    pub fatal_error: Option<String>,
}

/// Server accept-pipeline counters, for diagnostics and tests.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ServerStats {
    pub retries: u64,
    pub retries_ignored: u64,
    pub gate_admitted: u64,
    pub gate_refused: u64,
    /// Refused because the address already had its share of in-flight handshakes.
    pub prefix_refused: u64,
    pub handshakes_refused: u64,
    pub handshakes_timed_out: u64,
    pub pings: u64,
    /// Authenticated node connections closed with `LREF` because the unwelcomed caps were full.
    pub unwelcomed_refused: u64,
    /// Authenticated node connections not yet promoted, now.
    pub unwelcomed: usize,
}

#[derive(Clone, Copy, Debug)]
struct WatchdogTiming {
    tick: Duration,
    stall_window: Option<Duration>,
    rebind: bool,
    cooldown: Duration,
}

/// Guarded by the rebind lock, which every socket swap holds from bind to `shared.socket` update.
#[derive(Default)]
struct RebindState {
    last: Option<Instant>,
    /// A watchdog rebind deferred by the cooldown; any rebind clears it.
    pending: bool,
}

struct Tracked {
    info: Weak<ConnInfo>,
    last_acks: u64,
    eliciting_at_progress: u64,
    last_progress: Instant,
}

/// Frames that make the peer acknowledge; ACK-only packets never get an answer, so they cannot show a stall.
fn ack_eliciting_frames(frames: &quinn::FrameStats) -> u64 {
    frames.stream
        + frames.ping
        + frames.crypto
        + frames.max_data
        + frames.max_stream_data
        + frames.max_streams_bidi
        + frames.max_streams_uni
        + frames.new_connection_id
        + frames.retire_connection_id
        + frames.path_challenge
        + frames.path_response
        + frames.reset_stream
        + frames.stop_sending
        + frames.new_token
        + frames.datagram
        + frames.data_blocked
        + frames.stream_data_blocked
        + frames.streams_blocked_bidi
        + frames.streams_blocked_uni
        + frames.immediate_ack
        + frames.ack_frequency
        + u64::from(frames.handshake_done)
}

#[derive(Default)]
struct ServerCounters {
    retries: AtomicU64,
    retries_ignored: AtomicU64,
    gate_admitted: AtomicU64,
    gate_refused: AtomicU64,
    prefix_refused: AtomicU64,
    handshakes_refused: AtomicU64,
    handshakes_timed_out: AtomicU64,
    pings: AtomicU64,
    unwelcomed_refused: AtomicU64,
}

/// Authenticated-but-unwelcomed `d2-node/1` connections, in total and per client fingerprint.
struct UnwelcomedSlots {
    per_fingerprint: usize,
    total: usize,
    state: Mutex<UnwelcomedState>,
}

#[derive(Default)]
struct UnwelcomedState {
    total: usize,
    per_fingerprint: HashMap<[u8; 32], usize>,
}

impl UnwelcomedSlots {
    fn new(per_fingerprint: usize, total: usize) -> Self {
        Self { per_fingerprint: per_fingerprint.max(1), total: total.max(1), state: Mutex::new(Default::default()) }
    }

    fn active(&self) -> usize {
        lock(&self.state).total
    }

    fn try_acquire(self: &Arc<Self>, shared: &Arc<EndpointShared>, fingerprint: [u8; 32]) -> Option<UnwelcomedGuard> {
        let mut state = lock(&self.state);
        if state.total >= self.total
            || state.per_fingerprint.get(&fingerprint).copied().unwrap_or(0) >= self.per_fingerprint
        {
            return None;
        }
        state.total += 1;
        *state.per_fingerprint.entry(fingerprint).or_default() += 1;
        drop(state);
        shared.notify_stats();
        Some(UnwelcomedGuard { slots: Arc::clone(self), shared: Arc::clone(shared), fingerprint })
    }
}

/// Holds one unwelcomed slot; released by promotion, by the connection closing, or by the last drop.
struct UnwelcomedGuard {
    slots: Arc<UnwelcomedSlots>,
    shared: Arc<EndpointShared>,
    fingerprint: [u8; 32],
}

impl Drop for UnwelcomedGuard {
    fn drop(&mut self) {
        let mut state = lock(&self.slots.state);
        state.total -= 1;
        release_count(&mut state.per_fingerprint, &self.fingerprint);
        drop(state);
        self.shared.notify_stats();
    }
}

/// State the endpoint's tasks share; never owns the runtime.
pub(crate) struct EndpointShared {
    endpoint: quinn::Endpoint,
    runtime: Handle,
    socket: Mutex<Arc<WatchedUdpSocket>>,
    is_server: bool,
    reuse_port: bool,
    client_bind: Option<SocketAddr>,
    closed: AtomicBool,
    fail_next_rebind: AtomicBool,
    rebind: Mutex<RebindState>,
    wake: Notify,
    timing: Mutex<WatchdogTiming>,
    /// Monotonic generation + watchdog counters; predicates wait on the generation outside the lock.
    stats: Mutex<(u64, WatchdogStats)>,
    stats_changed: Condvar,
    /// Diagnostic detail from a retiring socket so driver loss keeps the OS error even across rebind.
    last_recv_failure: Mutex<Option<String>>,
    tracked: Mutex<Vec<Tracked>>,
    server: ServerCounters,
    /// Set on node endpoints (those with an allowlist).
    unwelcomed: OnceLock<Arc<UnwelcomedSlots>>,
    reach_echo: Mutex<Option<Arc<socket::ReachEchoResponder>>>,
}

impl EndpointShared {
    fn current_socket(&self) -> Arc<WatchedUdpSocket> {
        Arc::clone(&lock(&self.socket))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.current_socket().local_addr()
    }

    /// Preserves a native IPv4 socket on wildcard rebind, and maps specific IPv4 binds onto dual-stack IPv6.
    fn rebind_addr(&self, addr: SocketAddr) -> io::Result<SocketAddr> {
        let current = self.local_addr()?;
        Ok(match (addr, current) {
            (addr, SocketAddr::V4(_)) if addr.ip().is_unspecified() => {
                SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), addr.port())
            }
            (SocketAddr::V4(v4), SocketAddr::V6(_)) if v4.ip().is_unspecified() => {
                SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), v4.port())
            }
            (SocketAddr::V4(v4), SocketAddr::V6(_)) => {
                SocketAddrV6::new(v4.ip().to_ipv6_mapped(), v4.port(), 0, 0).into()
            }
            _ => dual_stack_bind_addr(addr),
        })
    }

    fn rebind_to(&self, addr: SocketAddr) -> io::Result<SocketAddr> {
        let mut state = lock(&self.rebind);
        self.rebind_locked(&mut state, addr)
    }

    fn rebind_locked(&self, state: &mut RebindState, addr: SocketAddr) -> io::Result<SocketAddr> {
        state.last = Some(Instant::now());
        if self.fail_next_rebind.swap(false, Ordering::AcqRel) {
            return Err(io::Error::other("injected rebind failure"));
        }
        let _entered = self.runtime.enter();
        let addr = self.rebind_addr(addr)?;
        let socket = if self.reuse_port {
            WatchedUdpSocket::bind_dual_reuseaddr(addr)?
        } else {
            WatchedUdpSocket::bind_dual(addr)?
        };
        if let Some(responder) = lock(&self.reach_echo).clone() {
            socket.set_reach_echo_responder(Some(responder));
        }
        let local = socket.local_addr()?;
        self.endpoint.rebind_abstract(Arc::clone(&socket) as Arc<dyn quinn::AsyncUdpSocket>)?;
        let prev = std::mem::replace(&mut *lock(&self.socket), socket);
        if let Some(error) = prev.take_recv_failure() {
            lock(&self.last_recv_failure).get_or_insert(error);
        }
        let now = Instant::now();
        *state = RebindState { last: Some(now), pending: false };
        for tracked in lock(&self.tracked).iter_mut() {
            tracked.last_progress = now;
        }
        self.wake.notify_one();
        Ok(local)
    }

    fn record_driver_stopped(&self) {
        let detail = self.current_socket().take_recv_failure().or_else(|| lock(&self.last_recv_failure).take());
        let message = match detail {
            Some(error) => format!("QUIC endpoint driver stopped: {error}"),
            None => "QUIC endpoint driver stopped".to_string(),
        };
        let mut state = lock(&self.stats);
        state.0 += 1;
        state.1.fatal_error.get_or_insert(message);
        drop(state);
        self.stats_changed.notify_all();
        self.wake.notify_one();
    }

    fn watchdog_target(&self) -> io::Result<SocketAddr> {
        if self.is_server {
            return self.local_addr();
        }
        self.client_bind.map_or_else(|| self.any_addr(), |bind| Ok(SocketAddr::new(bind.ip(), 0)))
    }

    /// Where a rebind without an address goes: the wildcard, or the current address when only loopback is allowed.
    fn any_addr(&self) -> io::Result<SocketAddr> {
        if cfg!(feature = "loopback-only") {
            return Ok(SocketAddr::new(self.local_addr()?.ip(), 0));
        }
        Ok(unspecified_v6())
    }

    fn track(&self, info: &Arc<ConnInfo>) {
        let stats = info.conn.stats();
        lock(&self.tracked).push(Tracked {
            info: Arc::downgrade(info),
            last_acks: stats.frame_rx.acks,
            eliciting_at_progress: ack_eliciting_frames(&stats.frame_tx),
            last_progress: Instant::now(),
        });
    }

    fn scan_stalls(&self, timing: WatchdogTiming) -> (usize, usize) {
        let now = Instant::now();
        let mut stalled = 0;
        let mut tracked = lock(&self.tracked);
        tracked.retain_mut(|entry| {
            let Some(info) = entry.info.upgrade() else {
                return false;
            };
            if info.conn.close_reason().is_some() {
                return false;
            }
            let stats = info.conn.stats();
            if stats.frame_rx.acks != entry.last_acks {
                entry.last_acks = stats.frame_rx.acks;
                entry.eliciting_at_progress = ack_eliciting_frames(&stats.frame_tx);
                entry.last_progress = now;
            }
            let window = timing.stall_window.unwrap_or(info.keepalive * 2);
            if ack_eliciting_frames(&stats.frame_tx) > entry.eliciting_at_progress
                && now.duration_since(entry.last_progress) >= window
            {
                stalled += 1;
            }
            true
        });
        (tracked.len(), stalled)
    }

    fn watchdog_pass(&self) {
        let timing = *lock(&self.timing);
        // Held for the whole pass: the flags read below belong to the socket a rebind would replace.
        let mut rebind_state = lock(&self.rebind);
        let socket = self.current_socket();
        let send_error = socket.take_send_error();
        if let Some(error) = socket.take_recv_failure() {
            lock(&self.last_recv_failure).get_or_insert(error);
        }
        drop(socket);
        let (tracked, stalled) = if self.is_server { (0, 0) } else { self.scan_stalls(timing) };
        let all_stalled = tracked > 0 && stalled == tracked;
        rebind_state.pending |= timing.rebind && send_error;
        let wanted = rebind_state.pending || (timing.rebind && all_stalled);
        let cooled = rebind_state.last.is_none_or(|at| at.elapsed() >= timing.cooldown);
        let rebind = (wanted && cooled).then(|| {
            rebind_state.pending = false;
            self.watchdog_target().and_then(|target| self.rebind_locked(&mut rebind_state, target))
        });
        let mut state = lock(&self.stats);
        state.0 += 1;
        state.1.ticks += 1;
        state.1.send_errors += u64::from(send_error);
        state.1.tracked = tracked;
        state.1.stalled = stalled;
        match rebind {
            Some(Ok(_)) => state.1.rebinds += 1,
            Some(Err(error)) => {
                state.1.rebind_failures += 1;
                state.1.fatal_error.get_or_insert(format!("QUIC watchdog rebind failed: {error}"));
            }
            None => {}
        }
        drop(state);
        drop(rebind_state);
        self.stats_changed.notify_all();
    }

    /// Bumps a server counter and wakes [`QuicEndpoint::wait_server_stats`] callers.
    fn count(&self, counter: impl Fn(&ServerCounters) -> &AtomicU64) {
        counter(&self.server).fetch_add(1, Ordering::Release);
        self.notify_stats();
    }

    fn notify_stats(&self) {
        lock(&self.stats).0 += 1;
        self.stats_changed.notify_all();
    }
}

async fn watch_client_driver(shared: Arc<EndpointShared>) {
    // Client endpoints have no server config, so `accept()` resolves to `None` only on `close()` or `driver_lost`.
    let _ = shared.endpoint.accept().await;
    if !shared.closed.load(Ordering::Acquire) {
        shared.record_driver_stopped();
    }
}

async fn watchdog(shared: Arc<EndpointShared>) {
    loop {
        let notify = shared.current_socket().send_error_notify();
        let tick = lock(&shared.timing).tick;
        let _ = race(tokio::time::sleep(tick), race(notify.notified(), shared.wake.notified())).await;
        if shared.closed.load(Ordering::Acquire) {
            return;
        }
        shared.watchdog_pass();
    }
}

/// What every stream of a connection shares.
pub(crate) struct ConnInfo {
    pub(crate) conn: quinn::Connection,
    pub(crate) conn_id: ConnId,
    pub(crate) alpn: Option<Vec<u8>>,
    pub(crate) channel_binding: Option<[u8; 32]>,
    pub(crate) peer_fingerprint: Option<[u8; 32]>,
    pub(crate) runtime: Handle,
    /// How long a dropped stream may flush, and a primary stream after it ends.
    pub(crate) close_timeout: Duration,
    keepalive: Duration,
    endpoint: Arc<EndpointShared>,
    released: Notify,
    /// Set once an authenticated `d2-node/1` peer may open unidirectional streams.
    uni_allowed: AtomicBool,
    /// The unwelcomed slot of an authenticated node connection, until promotion or close.
    unwelcomed: Mutex<Option<UnwelcomedGuard>>,
    _runtime: Arc<RuntimeHolder>,
}

impl ConnInfo {
    fn new(
        conn: quinn::Connection,
        role: AlpnRole,
        close_timeout: Duration,
        endpoint: Arc<EndpointShared>,
        runtime: Arc<RuntimeHolder>,
    ) -> Self {
        let alpn =
            conn.handshake_data().and_then(|data| data.downcast::<HandshakeData>().ok()).and_then(|data| data.protocol);
        let peer_fingerprint = conn
            .peer_identity()
            .and_then(|identity| identity.downcast::<Vec<CertificateDer<'static>>>().ok())
            .and_then(|chain| chain.first().map(|leaf| Sha256::digest(leaf.as_ref()).into()));
        Self {
            channel_binding: export_channel_binding(&conn).ok(),
            conn,
            conn_id: ConnId::next(),
            alpn,
            peer_fingerprint,
            runtime: endpoint.runtime.clone(),
            close_timeout,
            keepalive: role.client_timing().0,
            endpoint,
            released: Notify::new(),
            uni_allowed: AtomicBool::new(false),
            unwelcomed: Mutex::new(None),
            _runtime: runtime,
        }
    }

    pub(crate) fn local_addr(&self) -> io::Result<SocketAddr> {
        self.endpoint.local_addr()
    }
}

struct IncomingStreams {
    first: Option<QuicStream>,
    rest: tokio_mpsc::UnboundedReceiver<QuicStream>,
}

/// The unidirectional streams a server connection's pump forwarded; bounded by the node's uni credit.
type UniStreams = tokio::sync::Mutex<tokio_mpsc::Receiver<quinn::RecvStream>>;

struct ConnHandle {
    info: Arc<ConnInfo>,
    incoming: Option<Mutex<IncomingStreams>>,
    /// `Some` on server connections.
    uni: Option<UniStreams>,
}

impl Drop for ConnHandle {
    fn drop(&mut self) {
        self.info.released.notify_one();
    }
}

/// A client or server QUIC endpoint: one UDP socket shared by all its connections.
pub struct QuicEndpoint {
    shared: Arc<EndpointShared>,
    runtime: Arc<RuntimeHolder>,
    handle: Handle,
    congestion: CongestionControl,
    token_store: Arc<dyn TokenStore>,
    verifications: Arc<AtomicUsize>,
    connect_timeout: Duration,
    close_timeout: Duration,
    /// `Some` on client endpoints, for [`recreate`](Self::recreate).
    client_config: Option<ClientEndpointConfig>,
}

impl fmt::Debug for QuicEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QuicEndpoint")
            .field("server", &self.shared.is_server)
            .field("local_addr", &self.local_addr().ok())
            .finish_non_exhaustive()
    }
}

struct ServerParts {
    runtime: Weak<RuntimeHolder>,
    addr_gate: Arc<crate::limits::AddrGate>,
    retry_budget: Mutex<Limiter<()>>,
    handshakes: Arc<Semaphore>,
    handshake_slots: Arc<HandshakeSlots>,
    handshake_timeout: Duration,
    enforce_gateway_roles: bool,
    primary_close_timeout: Duration,
    listener: mpsc::SyncSender<QuicConn>,
}

#[derive(Default)]
struct HandshakeActive {
    v4: HashMap<Ipv4Addr, usize>,
    v6_64: HashMap<u64, usize>,
    v6_56: HashMap<u64, usize>,
    v6_48: HashMap<u64, usize>,
}

/// In-flight handshakes per IPv4 /32 or IPv6 /64, /56 and /48, taken all-or-nothing.
struct HandshakeSlots {
    per_v4: usize,
    per_v6_64: usize,
    per_v6_56: usize,
    per_v6_48: usize,
    active: Mutex<HandshakeActive>,
}

impl HandshakeSlots {
    fn new(per_v4: usize, per_v6_64: usize, per_v6_56: usize, per_v6_48: usize) -> Self {
        Self {
            per_v4: per_v4.max(1),
            per_v6_64: per_v6_64.max(1),
            per_v6_56: per_v6_56.max(1),
            per_v6_48: per_v6_48.max(1),
            active: Mutex::new(HandshakeActive::default()),
        }
    }

    fn try_acquire(self: &Arc<Self>, ip: IpAddr) -> Option<HandshakeSlot> {
        let mut active = lock(&self.active);
        let key = match AddrKey::of(ip) {
            AddrKey::V4(v4) => {
                if active.v4.get(&v4).copied().unwrap_or(0) >= self.per_v4 {
                    return None;
                }
                *active.v4.entry(v4).or_default() += 1;
                HandshakeSlotKey::V4(v4)
            }
            AddrKey::V6Prefix64(p64) => {
                let (p56, p48) = (p64 & !0xFF, p64 & !0xFFFF);
                if active.v6_64.get(&p64).copied().unwrap_or(0) >= self.per_v6_64
                    || active.v6_56.get(&p56).copied().unwrap_or(0) >= self.per_v6_56
                    || active.v6_48.get(&p48).copied().unwrap_or(0) >= self.per_v6_48
                {
                    return None;
                }
                *active.v6_64.entry(p64).or_default() += 1;
                *active.v6_56.entry(p56).or_default() += 1;
                *active.v6_48.entry(p48).or_default() += 1;
                HandshakeSlotKey::V6 { p64, p56, p48 }
            }
        };
        Some(HandshakeSlot { slots: Arc::clone(self), key })
    }
}

enum HandshakeSlotKey {
    V4(Ipv4Addr),
    V6 { p64: u64, p56: u64, p48: u64 },
}

fn release_count<K: Eq + std::hash::Hash>(map: &mut HashMap<K, usize>, key: &K) {
    if let Some(count) = map.get_mut(key) {
        *count -= 1;
        if *count == 0 {
            map.remove(key);
        }
    }
}

/// Releases its handshake slot on every exit: success, failure, timeout or a dropped task.
struct HandshakeSlot {
    slots: Arc<HandshakeSlots>,
    key: HandshakeSlotKey,
}

impl Drop for HandshakeSlot {
    fn drop(&mut self) {
        let mut active = lock(&self.slots.active);
        match self.key {
            HandshakeSlotKey::V4(v4) => release_count(&mut active.v4, &v4),
            HandshakeSlotKey::V6 { p64, p56, p48 } => {
                release_count(&mut active.v6_64, &p64);
                release_count(&mut active.v6_56, &p56);
                release_count(&mut active.v6_48, &p48);
            }
        }
    }
}

/// Orders candidates with responding pings first (lowest RTT, IPv6 winning ties), then silent ones in input order.
pub fn sort_candidates_by_rtt(
    candidates: &[SocketAddr],
    rtts: &[io::Result<Duration>],
) -> Vec<(SocketAddr, Option<Duration>)> {
    let mut answered = Vec::new();
    let mut silent = Vec::new();
    for (idx, &addr) in candidates.iter().enumerate() {
        match rtts.get(idx) {
            Some(Ok(rtt)) => answered.push((addr, *rtt)),
            _ => silent.push((addr, None)),
        }
    }
    answered.sort_by_key(|&(addr, rtt)| (rtt, !crate::udp::canonical_addr(addr).is_ipv6()));
    answered.into_iter().map(|(addr, rtt)| (addr, Some(rtt))).chain(silent).collect()
}

impl QuicEndpoint {
    fn start(
        runtime: Runtime,
        bind: SocketAddr,
        reuse_port: bool,
        server_config: Option<quinn::ServerConfig>,
        client_bind: Option<SocketAddr>,
        rebind: bool,
        congestion: CongestionControl,
    ) -> io::Result<Self> {
        let handle = runtime.handle().clone();
        let _entered = runtime.enter();
        let bind = dual_stack_bind_addr(bind);
        let socket =
            if reuse_port { WatchedUdpSocket::bind_dual_reuseaddr(bind)? } else { WatchedUdpSocket::bind_dual(bind)? };
        let is_server = server_config.is_some();
        let endpoint = quinn::Endpoint::new_with_abstract_socket(
            EndpointConfig::default(),
            server_config,
            Arc::clone(&socket) as Arc<dyn quinn::AsyncUdpSocket>,
            Arc::new(quinn::TokioRuntime),
        )?;
        let shared = Arc::new(EndpointShared {
            endpoint,
            runtime: handle.clone(),
            socket: Mutex::new(socket),
            is_server,
            reuse_port,
            client_bind,
            closed: AtomicBool::new(false),
            fail_next_rebind: AtomicBool::new(false),
            rebind: Mutex::new(RebindState::default()),
            wake: Notify::new(),
            timing: Mutex::new(WatchdogTiming {
                tick: WATCHDOG_TICK,
                stall_window: None,
                rebind,
                cooldown: DEFAULT_REBIND_COOLDOWN,
            }),
            stats: Mutex::new((0, WatchdogStats::default())),
            stats_changed: Condvar::new(),
            last_recv_failure: Mutex::new(None),
            tracked: Mutex::new(Vec::new()),
            server: ServerCounters::default(),
            unwelcomed: OnceLock::new(),
            reach_echo: Mutex::new(None),
        });
        handle.spawn(watchdog(Arc::clone(&shared)));
        if !is_server {
            handle.spawn(watch_client_driver(Arc::clone(&shared)));
        }
        Ok(Self {
            shared,
            runtime: Arc::new(RuntimeHolder(Some(runtime))),
            handle,
            congestion,
            token_store: Arc::new(TokenMemoryCache::default()),
            verifications: Arc::new(AtomicUsize::new(0)),
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            close_timeout: PRIMARY_CLOSE_TIMEOUT,
            client_config: None,
        })
    }

    pub fn client(config: ClientEndpointConfig) -> io::Result<Arc<Self>> {
        Self::start_client(config).map(Arc::new)
    }

    fn start_client(config: ClientEndpointConfig) -> io::Result<Self> {
        let runtime = build_runtime(config.worker_threads)?;
        let bind = config.bind_addr.unwrap_or_else(default_client_bind);
        let mut endpoint = Self::start(runtime, bind, false, None, config.bind_addr, true, config.congestion)?;
        endpoint.connect_timeout = config.connect_timeout;
        endpoint.close_timeout = config.primary_close_timeout;
        endpoint.client_config = Some(config);
        Ok(endpoint)
    }

    /// A fresh client endpoint from this one's config, sharing its token store; the way back from a fatal error.
    pub fn recreate(&self) -> io::Result<Arc<Self>> {
        let Some(config) = &self.client_config else {
            return Err(io::Error::new(io::ErrorKind::Unsupported, "only client endpoints are recreated"));
        };
        let mut endpoint = Self::start_client(config.clone())?;
        endpoint.token_store = Arc::clone(&self.token_store);
        Ok(Arc::new(endpoint))
    }

    pub fn client_default() -> io::Result<Arc<Self>> {
        Self::client(ClientEndpointConfig::default())
    }

    pub fn server(config: ServerEndpointConfig) -> io::Result<(Arc<Self>, QuicListener)> {
        config.validate()?;
        let tls = match &config.node_allowlist {
            Some(allowlist) => {
                build_server_tls_config_with_client_auth(&config.identity, &config.alpns, allowlist.clone())?
            }
            None => build_server_tls_config(&config.identity, &config.alpns)?,
        };
        let crypto =
            QuicServerConfig::try_from(tls).map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
        server_config
            .transport_config(Arc::new(config::server_transport_config(config.congestion)))
            .migration(true)
            .max_incoming(config.max_incoming);
        let runtime = build_runtime(config.worker_threads)?;
        let mut endpoint = Self::start(
            runtime,
            config.bind_addr,
            config.watchdog_rebind,
            Some(server_config),
            None,
            config.watchdog_rebind,
            config.congestion,
        )?;
        endpoint.close_timeout = config.primary_close_timeout;
        if config.node_allowlist.is_some() {
            let slots = UnwelcomedSlots::new(config.max_unwelcomed_per_fingerprint, config.max_unwelcomed_total);
            let _ = endpoint.shared.unwelcomed.set(Arc::new(slots));
        }
        let (sender, receiver) = mpsc::sync_channel(config.max_incoming.max(1));
        let per_sec = config.retry_per_sec.max(1);
        let parts = Arc::new(ServerParts {
            runtime: Arc::downgrade(&endpoint.runtime),
            addr_gate: Arc::clone(&config.addr_gate),
            retry_budget: Mutex::new(Limiter::new(Rate::per_window(per_sec, per_sec, Duration::from_secs(1)), 1)),
            handshakes: Arc::new(Semaphore::new(config.max_concurrent_handshakes.max(1))),
            handshake_slots: Arc::new(HandshakeSlots::new(
                config.max_handshakes_per_v4,
                config.max_handshakes_per_v6_64,
                config.max_handshakes_per_v6_56,
                config.max_handshakes_per_v6_48,
            )),
            handshake_timeout: config.handshake_timeout,
            enforce_gateway_roles: config.enforce_gateway_stream_roles,
            primary_close_timeout: config.primary_close_timeout,
            listener: sender,
        });
        endpoint.handle.spawn(accept_loop(Arc::clone(&endpoint.shared), parts));
        let listener = QuicListener {
            shared: Arc::new(ListenerShared {
                receiver: Mutex::new(receiver),
                nonblocking: AtomicBool::new(false),
                endpoint: Arc::clone(&endpoint.shared),
            }),
            _runtime: Arc::clone(&endpoint.runtime),
        };
        Ok((Arc::new(endpoint), listener))
    }

    fn client_config(
        &self,
        role: AlpnRole,
        trust: &ServerTrust,
        client_identity: Option<&Identity>,
        initial_rtt: Option<Duration>,
    ) -> io::Result<quinn::ClientConfig> {
        let tls = build_client_tls_config_with_client_auth(
            trust,
            role.alpn(),
            client_identity,
            Some(Arc::clone(&self.verifications)),
        )?;
        let crypto =
            QuicClientConfig::try_from(tls).map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        let mut config = quinn::ClientConfig::new(Arc::new(crypto));
        config
            .transport_config(Arc::new(config::client_transport_config(role, initial_rtt, self.congestion)))
            .token_store(Arc::clone(&self.token_store));
        Ok(config)
    }

    fn start_connect(
        &self,
        addr: SocketAddr,
        role: AlpnRole,
        trust: &ServerTrust,
        client_identity: Option<&Identity>,
        initial_rtt: Option<Duration>,
    ) -> io::Result<quinn::Connecting> {
        let config = self.client_config(role, trust, client_identity, initial_rtt)?;
        let _entered = self.handle.enter();
        self.shared
            .endpoint
            .connect_with(config, addr, &trust.server_name())
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, format!("QUIC connect: {error}")))
    }

    fn role(alpn: &[u8]) -> io::Result<AlpnRole> {
        AlpnRole::from_alpn(alpn).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "unknown ALPN"))
    }

    /// `initial_rtt` is the client's own ping to that server, when it has one; bounded by the connect timeout.
    pub fn connect(
        &self,
        addr: SocketAddr,
        alpn: &[u8],
        trust: &ServerTrust,
        initial_rtt: Option<Duration>,
    ) -> io::Result<QuicConn> {
        self.connect_timeout(addr, alpn, trust, initial_rtt, self.connect_timeout)
    }

    /// [`connect`](Self::connect) giving up with `TimedOut` after `timeout`.
    pub fn connect_timeout(
        &self,
        addr: SocketAddr,
        alpn: &[u8],
        trust: &ServerTrust,
        initial_rtt: Option<Duration>,
        timeout: Duration,
    ) -> io::Result<QuicConn> {
        self.connect_timeout_with_identity(addr, alpn, trust, None, initial_rtt, timeout)
    }

    /// Dials `d2-node/1` presenting `identity` as the TLS client certificate; works on client and server endpoints.
    pub fn connect_node(&self, addr: SocketAddr, trust: &ServerTrust, identity: &Identity) -> io::Result<QuicConn> {
        self.connect_timeout_with_identity(addr, ALPN_NODE, trust, Some(identity), None, self.connect_timeout)
    }

    /// [`connect_timeout`](Self::connect_timeout) presenting `client_identity`, which only `d2-node/1` accepts.
    pub fn connect_timeout_with_identity(
        &self,
        addr: SocketAddr,
        alpn: &[u8],
        trust: &ServerTrust,
        client_identity: Option<&Identity>,
        initial_rtt: Option<Duration>,
        timeout: Duration,
    ) -> io::Result<QuicConn> {
        trust.validate()?;
        let role = Self::role(alpn)?;
        if role == AlpnRole::Ping {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "d2-ping/1 is dialed through ping()"));
        }
        let connecting = self.start_connect(addr, role, trust, client_identity, initial_rtt)?;
        let conn = self
            .handle
            .block_on(async { tokio::time::timeout(timeout, connecting).await })
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, format!("QUIC connect to {addr} timed out")))?
            .map_err(|error| io_connection_error(&error))?;
        let info = Arc::new(ConnInfo::new(
            conn,
            role,
            self.close_timeout,
            Arc::clone(&self.shared),
            Arc::clone(&self.runtime),
        ));
        self.shared.track(&info);
        Ok(QuicConn { inner: Arc::new(ConnHandle { info, incoming: None, uni: None }) })
    }

    /// Pings candidates, then dials responding ones by lowest RTT (IPv6 winning ties) before silent ones in input order.
    pub fn connect_candidates(
        &self,
        candidates: &[SocketAddr],
        alpn: &[u8],
        trust: &ServerTrust,
    ) -> io::Result<QuicConn> {
        if candidates.is_empty() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "no candidate addresses"));
        }
        let rtts = self.ping_all(candidates, trust, CANDIDATE_PING_TIMEOUT);
        let mut last_error = None;
        for (addr, rtt) in sort_candidates_by_rtt(candidates, &rtts) {
            match self.connect_timeout(addr, alpn, trust, rtt, self.connect_timeout) {
                Ok(conn) => return Ok(conn),
                Err(error) => last_error = Some(error),
            }
        }
        Err(last_error.expect("at least one candidate was dialed"))
    }

    /// Runs an authenticated `D2PN` UDP hole-punch burst on the current socket and waits for the peer's punch.
    pub fn punch_and_wait(
        &self,
        peer: SocketAddr,
        ticket_nonce: &[u8],
        outbound_dir: PunchDirection,
        config: PunchConfig,
    ) -> io::Result<PunchOutcome> {
        let socket = self.socket();
        self.handle.block_on(socket.punch_and_wait_async(peer, ticket_nonce, outbound_dir, config))
    }

    /// Enables stateless HMAC-attested `D2RC` reflexive echo responses on this endpoint (preserved across rebinds).
    pub fn enable_reach_echo(&self, key: [u8; 32]) {
        let _rebind = lock(&self.shared.rebind);
        let responder = Arc::new(socket::ReachEchoResponder::new(key));
        *lock(&self.shared.reach_echo) = Some(Arc::clone(&responder));
        self.shared.current_socket().set_reach_echo_responder(Some(responder));
    }

    /// Sends up to three `D2RC` echo requests to `target` within `timeout` and returns the attested reflexive address.
    pub fn probe_reach_echo(&self, target: SocketAddr, timeout: Duration) -> io::Result<ReachEchoAttestation> {
        let socket = self.socket();
        self.handle.block_on(socket.probe_reach_echo_async(target, timeout))
    }

    /// Probes up to two distinct alternate-family peers concurrently and returns the first valid `D2RC` attestation.
    pub fn probe_alt_family_echo(
        &self,
        peers: &[SocketAddr],
        current_is_ipv6: bool,
        timeout: Duration,
    ) -> Option<ReachEchoAttestation> {
        let local = self.local_addr().ok()?;
        let mut targets = Vec::with_capacity(2);
        for &peer in peers {
            let addr = crate::udp::canonical_addr(peer);
            if addr.port() == 0 || addr.is_ipv6() == current_is_ipv6 {
                continue;
            }
            if local.is_ipv4() && addr.is_ipv6() {
                continue;
            }
            if !targets.contains(&addr) {
                targets.push(addr);
                if targets.len() == 2 {
                    break;
                }
            }
        }
        if targets.is_empty() {
            return None;
        }
        let socket = self.socket();
        self.handle.block_on(async {
            match targets.as_slice() {
                [a] => socket.probe_reach_echo_async(*a, timeout).await.ok(),
                [a, b] => {
                    let mut f1 = pin!(socket.probe_reach_echo_async(*a, timeout));
                    let mut f2 = pin!(socket.probe_reach_echo_async(*b, timeout));
                    match race(f1.as_mut(), f2.as_mut()).await {
                        Either::Left(Ok(att)) | Either::Right(Ok(att)) => Some(att),
                        Either::Left(Err(_)) => f2.await.ok(),
                        Either::Right(Err(_)) => f1.await.ok(),
                    }
                }
                _ => None,
            }
        })
    }

    fn ping_future(
        &self,
        addr: SocketAddr,
        trust: &ServerTrust,
        timeout: Duration,
    ) -> impl Future<Output = io::Result<Duration>> + Send + 'static {
        let connecting = self.start_connect(addr, AlpnRole::Ping, trust, None, None);
        async move {
            let deadline = tokio::time::Instant::now() + timeout;
            let connecting = connecting?;
            match tokio::time::timeout_at(deadline, connecting).await {
                Ok(Ok(conn)) => {
                    let rtt = conn.rtt();
                    // The server answers by closing; waiting for it keeps the ping a full exchange.
                    if tokio::time::timeout_at(deadline, conn.closed()).await.is_err() {
                        conn.close(0u32.into(), b"");
                    }
                    Ok(rtt)
                }
                Ok(Err(error)) => Err(io_connection_error(&error)),
                Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, "QUIC ping timed out")),
            }
        }
    }

    /// The round-trip time of a `d2-ping/1` handshake.
    pub fn ping(&self, addr: SocketAddr, trust: &ServerTrust, timeout: Duration) -> io::Result<Duration> {
        self.handle.block_on(self.ping_future(addr, trust, timeout))
    }

    /// Pings every candidate at once; results in candidate order.
    pub fn ping_all(
        &self,
        candidates: &[SocketAddr],
        trust: &ServerTrust,
        timeout: Duration,
    ) -> Vec<io::Result<Duration>> {
        let tasks: Vec<_> =
            candidates.iter().map(|&addr| self.handle.spawn(self.ping_future(addr, trust, timeout))).collect();
        tasks
            .into_iter()
            .map(|task| self.handle.block_on(task).unwrap_or_else(|error| Err(io::Error::other(error))))
            .collect()
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.shared.local_addr()
    }

    /// Moves the endpoint to a fresh socket (`None`: wildcard preserving the current family); clients migrate.
    pub fn rebind(&self, addr: Option<SocketAddr>) -> io::Result<SocketAddr> {
        self.shared.rebind_to(match addr {
            Some(addr) => addr,
            None => self.shared.any_addr()?,
        })
    }

    pub fn close(&self) {
        self.shared.closed.store(true, Ordering::Release);
        self.shared.endpoint.close(0u32.into(), b"endpoint closed");
        self.shared.wake.notify_one();
    }

    /// The current UDP socket.
    pub fn socket(&self) -> Arc<WatchedUdpSocket> {
        self.shared.current_socket()
    }

    pub fn rebind_count(&self) -> u64 {
        self.watchdog_stats().rebinds
    }

    pub fn watchdog_stats(&self) -> WatchdogStats {
        lock(&self.shared.stats).1.clone()
    }

    /// False once a fatal error was recorded; callers then [`recreate`](Self::recreate) the endpoint.
    pub fn is_healthy(&self) -> bool {
        lock(&self.shared.stats).1.fatal_error.is_none()
    }

    pub fn fatal_error(&self) -> Option<String> {
        lock(&self.shared.stats).1.fatal_error.clone()
    }

    /// Blocks until `done` holds for the watchdog counters or `timeout` passes; returns the last counters.
    pub fn wait_watchdog(&self, timeout: Duration, mut done: impl FnMut(&WatchdogStats) -> bool) -> WatchdogStats {
        let deadline = Instant::now() + timeout;
        loop {
            let (generation, snapshot) = {
                let state = lock(&self.shared.stats);
                (state.0, state.1.clone())
            };
            if done(&snapshot) {
                return snapshot;
            }
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                return snapshot;
            };
            let state = lock(&self.shared.stats);
            if state.0 != generation {
                continue;
            }
            let (state, waited) = self
                .shared
                .stats_changed
                .wait_timeout_while(state, remaining, |state| state.0 == generation)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if waited.timed_out() && state.0 == generation {
                return state.1.clone();
            }
        }
    }

    /// Full server-certificate verifications this endpoint's client configs ran.
    pub fn cert_verifications(&self) -> usize {
        self.verifications.load(Ordering::Relaxed)
    }

    pub fn server_stats(&self) -> ServerStats {
        let counters = &self.shared.server;
        let get = |counter: &AtomicU64| counter.load(Ordering::Acquire);
        ServerStats {
            retries: get(&counters.retries),
            retries_ignored: get(&counters.retries_ignored),
            gate_admitted: get(&counters.gate_admitted),
            gate_refused: get(&counters.gate_refused),
            prefix_refused: get(&counters.prefix_refused),
            handshakes_refused: get(&counters.handshakes_refused),
            handshakes_timed_out: get(&counters.handshakes_timed_out),
            pings: get(&counters.pings),
            unwelcomed_refused: get(&counters.unwelcomed_refused),
            unwelcomed: self.shared.unwelcomed.get().map_or(0, |slots| slots.active()),
        }
    }

    /// Blocks until `done` holds for the server counters or `timeout` passes; returns the last counters.
    pub fn wait_server_stats(&self, timeout: Duration, mut done: impl FnMut(&ServerStats) -> bool) -> ServerStats {
        let deadline = Instant::now() + timeout;
        loop {
            let generation = lock(&self.shared.stats).0;
            let snapshot = self.server_stats();
            if done(&snapshot) {
                return snapshot;
            }
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                return snapshot;
            };
            let state = lock(&self.shared.stats);
            if state.0 != generation {
                continue;
            }
            let (state, waited) = self
                .shared
                .stats_changed
                .wait_timeout_while(state, remaining, |state| state.0 == generation)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if waited.timed_out() && state.0 == generation {
                return self.server_stats();
            }
        }
    }

    /// Overrides the watchdog tick, stall window (`None`: twice the keepalive), rebinding and rebind cooldown.
    #[doc(hidden)]
    pub fn set_watchdog_timing_for_test(
        &self,
        tick: Duration,
        stall_window: Option<Duration>,
        rebind: bool,
        cooldown: Duration,
    ) {
        *lock(&self.shared.timing) = WatchdogTiming { tick, stall_window, rebind, cooldown };
        self.shared.wake.notify_one();
    }

    /// Makes the next rebind fail as if no socket could be bound.
    #[doc(hidden)]
    pub fn inject_rebind_failure_for_test(&self) {
        self.shared.fail_next_rebind.store(true, Ordering::Release);
    }

    /// Stops quinn's endpoint driver through a fatal receive error on the current socket.
    #[doc(hidden)]
    pub fn inject_fatal_driver_exit_for_test(&self) -> io::Result<()> {
        self.shared.current_socket().inject_recv_failure_for_test()
    }
}

async fn accept_loop(shared: Arc<EndpointShared>, parts: Arc<ServerParts>) {
    while let Some(incoming) = shared.endpoint.accept().await {
        if !incoming.remote_address_validated() {
            if lock(&parts.retry_budget).check_now(()) {
                shared.count(|counters| &counters.retries);
                if let Err(error) = incoming.retry() {
                    error.into_incoming().ignore();
                }
            } else {
                shared.count(|counters| &counters.retries_ignored);
                incoming.ignore();
            }
            continue;
        }
        let ip = incoming.remote_address().ip();
        // Before the gate, so an address stuck at its cap does not spend the gate's shared budget.
        let Some(slot) = parts.handshake_slots.try_acquire(ip) else {
            shared.count(|counters| &counters.prefix_refused);
            incoming.refuse();
            continue;
        };
        if !parts.addr_gate.admit_now(ip) {
            shared.count(|counters| &counters.gate_refused);
            incoming.refuse();
            continue;
        }
        shared.count(|counters| &counters.gate_admitted);
        let Ok(permit) = Arc::clone(&parts.handshakes).try_acquire_owned() else {
            shared.count(|counters| &counters.handshakes_refused);
            incoming.refuse();
            continue;
        };
        shared.runtime.spawn(handshake(Arc::clone(&shared), Arc::clone(&parts), incoming, (slot, permit)));
    }
    if !shared.closed.load(Ordering::Acquire) {
        shared.record_driver_stopped();
    }
}

async fn handshake(
    shared: Arc<EndpointShared>,
    parts: Arc<ServerParts>,
    incoming: Incoming,
    slots: (HandshakeSlot, tokio::sync::OwnedSemaphorePermit),
) {
    let Ok(connecting) = incoming.accept() else {
        return;
    };
    // Dropping a timed-out `Connecting` closes the connection.
    let conn = match tokio::time::timeout(parts.handshake_timeout, connecting).await {
        Ok(Ok(conn)) => conn,
        Ok(Err(_)) => return,
        Err(_) => {
            shared.count(|counters| &counters.handshakes_timed_out);
            return;
        }
    };
    drop(slots);
    let role = conn
        .handshake_data()
        .and_then(|data| data.downcast::<HandshakeData>().ok())
        .and_then(|data| data.protocol)
        .and_then(|alpn| AlpnRole::from_alpn(&alpn));
    let role = match role {
        Some(AlpnRole::Ping) => {
            shared.count(|counters| &counters.pings);
            conn.close(0u32.into(), b"");
            return;
        }
        Some(role) => role,
        None => {
            conn.close(STREAM_ROLE_ERROR_CODE.into(), b"unsupported ALPN");
            return;
        }
    };
    match role {
        AlpnRole::Gs => conn.set_max_concurrent_bi_streams(VarInt::from_u32(config::GS_MAX_BIDI_STREAMS)),
        AlpnRole::Node => conn.set_max_concurrent_bi_streams(VarInt::from_u32(config::NODE_MAX_BIDI_STREAMS)),
        _ => {}
    }
    let Some(runtime) = parts.runtime.upgrade() else {
        return;
    };
    let info = Arc::new(ConnInfo::new(conn, role, parts.primary_close_timeout, Arc::clone(&shared), runtime));
    if role == AlpnRole::Node && !hold_unwelcomed_slot(&shared, &info) {
        return;
    }
    let (sender, mut receiver) = tokio_mpsc::unbounded_channel();
    let roles = match role {
        AlpnRole::Gateway if parts.enforce_gateway_roles => StreamRoles::Gateway(parts.primary_close_timeout),
        AlpnRole::Gateway => StreamRoles::Open,
        _ => StreamRoles::Single(parts.primary_close_timeout),
    };
    let (uni_sender, uni_receiver) = tokio_mpsc::channel(config::NODE_MAX_UNI_STREAMS as usize);
    if matches!(roles, StreamRoles::Single(_)) {
        shared.runtime.spawn(uni_pump(Arc::clone(&info), uni_sender));
    }
    shared.runtime.spawn(accept_streams(Arc::clone(&info), sender, roles));
    let first = match tokio::time::timeout(FIRST_STREAM_DEADLINE, receiver.recv()).await {
        Ok(Some(first)) => first,
        _ => {
            info.conn.close(STREAM_ROLE_ERROR_CODE.into(), b"no stream opened");
            info.released.notify_one();
            return;
        }
    };
    let incoming = IncomingStreams { first: Some(first), rest: receiver };
    let conn = QuicConn {
        inner: Arc::new(ConnHandle {
            info,
            incoming: Some(Mutex::new(incoming)),
            uni: Some(tokio::sync::Mutex::new(uni_receiver)),
        }),
    };
    if let Err(mpsc::TrySendError::Full(conn) | mpsc::TrySendError::Disconnected(conn)) = parts.listener.try_send(conn)
    {
        conn.close(LISTENER_BUSY_ERROR_CODE, b"listener busy");
    }
}

/// Takes the connection's unwelcomed slot, or closes it with `LREF` (`NAUT` without a certificate).
fn hold_unwelcomed_slot(shared: &Arc<EndpointShared>, info: &Arc<ConnInfo>) -> bool {
    let Some(slots) = shared.unwelcomed.get() else {
        return true;
    };
    let Some(fingerprint) = info.peer_fingerprint else {
        info.conn.close(LINK_AUTH_ERROR_CODE.into(), b"no client certificate");
        return false;
    };
    let Some(guard) = slots.try_acquire(shared, fingerprint) else {
        shared.count(|counters| &counters.unwelcomed_refused);
        info.conn.close(LINK_REFUSED_ERROR_CODE.into(), b"too many unwelcomed connections");
        return false;
    };
    *lock(&info.unwelcomed) = Some(guard);
    let conn = info.conn.clone();
    let info = Arc::downgrade(info);
    shared.runtime.spawn(async move {
        conn.closed().await;
        if let Some(info) = info.upgrade() {
            lock(&info.unwelcomed).take();
        }
    });
    true
}

/// The stream roles a server connection's peer must keep; checked before a stream reaches the application.
#[derive(Clone, Copy, PartialEq, Eq)]
enum StreamRoles {
    /// `d2-gateway/1` with enforcement opted out: every bidirectional stream is forwarded.
    Open,
    /// Bidi 0 is BNCS and ends the connection (flushing at most this long), then one MCP stream at a time; no uni.
    Gateway(Duration),
    /// `d2-gs/1` and `d2-node/1`: bidi 0 only; dropping the final stream 0 handle closes the connection
    /// (flushing at most this long); uni streams only on a promoted node, taken by [`uni_pump`].
    Single(Duration),
}

enum UniGuard {
    Opened,
    Lost,
}

/// Forwards a single-stream server connection's uni streams to `accept_uni`; before promotion they close it.
async fn uni_pump(info: Arc<ConnInfo>, sender: tokio_mpsc::Sender<quinn::RecvStream>) {
    loop {
        let Ok(recv) = info.conn.accept_uni().await else {
            return;
        };
        // Promotion stores the flag before raising the credit, so this read cannot miss a racing promotion.
        if !info.uni_allowed.load(Ordering::Acquire) {
            info.conn.close(STREAM_ROLE_ERROR_CODE.into(), b"unidirectional stream not allowed");
            return;
        }
        if sender.send(recv).await.is_err() {
            return;
        }
    }
}

/// Accepts a server connection's peer-opened streams and enforces its [`StreamRoles`].
async fn accept_streams(info: Arc<ConnInfo>, sender: tokio_mpsc::UnboundedSender<QuicStream>, roles: StreamRoles) {
    let mcp_active = Arc::new(AtomicBool::new(false));
    let mut rejected = 0u32;
    loop {
        let uni = async {
            if !matches!(roles, StreamRoles::Gateway(_)) {
                return std::future::pending().await;
            }
            match info.conn.accept_uni().await {
                Ok(_) => UniGuard::Opened,
                Err(_) => UniGuard::Lost,
            }
        };
        // Single-stream connections (d2-gs/1, d2-node/1) keep the guard alive after `QuicListener::accept()` drops
        // its temporary `QuicConn` handle; dropping the final stream 0 handle closes the connection and stops this task.
        let released = async {
            if matches!(roles, StreamRoles::Single(_)) {
                std::future::pending().await
            } else {
                info.released.notified().await
            }
        };
        let (mut send, mut recv) = match race(info.conn.accept_bi(), race(released, uni)).await {
            Either::Left(Ok(pair)) => pair,
            Either::Left(Err(_)) | Either::Right(Either::Left(())) | Either::Right(Either::Right(UniGuard::Lost)) => {
                return;
            }
            Either::Right(Either::Right(UniGuard::Opened)) => {
                info.conn.close(STREAM_ROLE_ERROR_CODE.into(), b"unidirectional stream not allowed");
                return;
            }
        };
        if matches!(roles, StreamRoles::Single(_)) && u64::from(send.id()) != 0 {
            let _ = recv.stop(STREAM_ROLE_ERROR_CODE.into());
            let _ = send.reset(STREAM_ROLE_ERROR_CODE.into());
            info.conn.close(STREAM_ROLE_ERROR_CODE.into(), b"second stream on a single-stream connection");
            return;
        }
        let is_mcp = matches!(roles, StreamRoles::Gateway(_)) && send.id().index() > 0;
        if is_mcp && mcp_active.swap(true, Ordering::AcqRel) {
            let _ = send.reset(MCP_BUSY_ERROR_CODE.into());
            let _ = recv.stop(MCP_BUSY_ERROR_CODE.into());
            rejected += 1;
            if rejected > MAX_REJECTED_STREAMS {
                info.conn.close(STREAM_ROLE_ERROR_CODE.into(), b"too many rejected MCP streams");
                return;
            }
            continue;
        }
        if is_mcp {
            rejected = 0;
        }
        let stream = QuicStream::spawn(Arc::clone(&info), send, recv);
        match roles {
            StreamRoles::Gateway(timeout) if !is_mcp => stream.close_connection_on_end(timeout),
            StreamRoles::Single(timeout) => stream.close_connection_on_drop(timeout),
            _ => {}
        }
        if is_mcp {
            let active = Arc::clone(&mcp_active);
            stream.set_release_hook(Box::new(move || active.store(false, Ordering::Release)));
        }
        if sender.send(stream).is_err() {
            return;
        }
    }
}

/// One QUIC connection; clones share it.
#[derive(Clone)]
pub struct QuicConn {
    inner: Arc<ConnHandle>,
}

impl fmt::Debug for QuicConn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QuicConn")
            .field("conn_id", &self.conn_id())
            .field("alpn", &self.inner.info.alpn.as_deref().map(String::from_utf8_lossy))
            .finish_non_exhaustive()
    }
}

impl QuicConn {
    fn info(&self) -> &ConnInfo {
        &self.inner.info
    }

    /// [`open_bi_timeout`](Self::open_bi_timeout) with [`DEFAULT_OPEN_BI_TIMEOUT`].
    pub fn open_bi(&self) -> io::Result<QuicStream> {
        self.open_bi_timeout(DEFAULT_OPEN_BI_TIMEOUT)
    }

    /// Opens a bidirectional stream, waiting at most `timeout` for the peer's stream credit.
    pub fn open_bi_timeout(&self, timeout: Duration) -> io::Result<QuicStream> {
        let info = &self.inner.info;
        let (send, recv) = info
            .runtime
            .block_on(async { tokio::time::timeout(timeout, info.conn.open_bi()).await })
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "timed out waiting for QUIC stream credit"))?
            .map_err(|error| io_connection_error(&error))?;
        let stream = QuicStream::spawn(Arc::clone(info), send, recv);
        // A client's stream 0 on d2-gs/1 or d2-gateway/1 is primary: dropping it closes the connection.
        let primary = matches!(info.alpn.as_deref(), Some(ALPN_GS | ALPN_GATEWAY));
        if self.inner.incoming.is_none() && primary && stream.stream_id() == 0 {
            stream.close_connection_on_drop(info.close_timeout);
        }
        Ok(stream)
    }

    /// The next stream the peer opened; on a server connection the first one is ready at accept time.
    pub fn accept_bi(&self) -> io::Result<QuicStream> {
        let info = &self.inner.info;
        let Some(incoming) = &self.inner.incoming else {
            let (send, recv) =
                info.runtime.block_on(info.conn.accept_bi()).map_err(|error| io_connection_error(&error))?;
            return Ok(QuicStream::spawn(Arc::clone(info), send, recv));
        };
        let mut incoming = lock(incoming);
        if let Some(first) = incoming.first.take() {
            return Ok(first);
        }
        incoming.rest.blocking_recv().ok_or_else(|| match info.conn.close_reason() {
            Some(error) => io_connection_error(&error),
            None => io::Error::new(io::ErrorKind::NotConnected, "QUIC connection accepts no more streams"),
        })
    }

    pub fn conn_id(&self) -> ConnId {
        self.info().conn_id
    }

    /// The TLS exporter under [`CHANNEL_BINDING_LABEL`], equal to the TCP-TLS realm-proof binding.
    pub fn channel_binding(&self) -> io::Result<[u8; 32]> {
        export_channel_binding(&self.info().conn)
    }

    /// SHA-256 of the peer's leaf certificate DER: the server's, or on a node endpoint the client's.
    pub fn peer_fingerprint(&self) -> Option<[u8; 32]> {
        self.info().peer_fingerprint
    }

    /// The largest datagram the peer accepts; `None` when it advertised no datagram support.
    pub fn max_datagram_size(&self) -> Option<usize> {
        self.info().conn.max_datagram_size()
    }

    /// The application error code the peer closed the connection with, once it has.
    pub fn close_code(&self) -> Option<u32> {
        match self.info().conn.close_reason()? {
            ConnectionError::ApplicationClosed(close) => u32::try_from(close.error_code.into_inner()).ok(),
            _ => None,
        }
    }

    /// The peer's current address; observational only.
    pub fn remote_address(&self) -> SocketAddr {
        self.info().conn.remote_address()
    }

    pub fn alpn(&self) -> Option<Vec<u8>> {
        self.info().alpn.clone()
    }

    pub fn rtt(&self) -> Duration {
        self.info().conn.rtt()
    }

    pub fn stats(&self) -> quinn::ConnectionStats {
        self.info().conn.stats()
    }

    pub fn is_closed(&self) -> bool {
        self.info().conn.close_reason().is_some()
    }

    pub fn close(&self, code: u32, reason: &[u8]) {
        self.info().conn.close(code.into(), reason);
    }

    fn node_info(&self) -> io::Result<&ConnInfo> {
        let info = self.info();
        if info.alpn.as_deref() != Some(ALPN_NODE) {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "unidirectional streams are for d2-node/1"));
        }
        Ok(info)
    }

    /// Opens a unidirectional stream, waiting at most `timeout` for the peer's stream credit.
    pub fn open_uni(&self, timeout: Duration) -> io::Result<QuicSendStream> {
        let info = self.node_info()?;
        let send = info
            .runtime
            .block_on(async { tokio::time::timeout(timeout, info.conn.open_uni()).await })
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "timed out waiting for QUIC stream credit"))?
            .map_err(|error| io_connection_error(&error))?;
        Ok(QuicSendStream::new(Arc::clone(&self.inner.info), send))
    }

    /// The next uni stream the peer opened; `PermissionDenied` on a server connection before promotion.
    pub fn accept_uni(&self) -> io::Result<QuicRecvStream> {
        self.accept_uni_within(None)
    }

    /// [`accept_uni`](Self::accept_uni) giving up with `TimedOut` after `timeout`.
    pub fn accept_uni_timeout(&self, timeout: Duration) -> io::Result<QuicRecvStream> {
        self.accept_uni_within(Some(timeout))
    }

    fn accept_uni_within(&self, timeout: Option<Duration>) -> io::Result<QuicRecvStream> {
        let info = self.node_info()?;
        let accept = async {
            let received = match &self.inner.uni {
                Some(uni) => {
                    if !info.uni_allowed.load(Ordering::Acquire) {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "unidirectional streams wait for the node to be promoted",
                        ));
                    }
                    uni.lock().await.recv().await.ok_or(())
                }
                None => info.conn.accept_uni().await.map_err(|_| ()),
            };
            received.map_err(|()| match info.conn.close_reason() {
                Some(error) => io_connection_error(&error),
                None => io::Error::new(io::ErrorKind::NotConnected, "QUIC connection accepts no more streams"),
            })
        };
        let recv = match timeout {
            Some(timeout) => info
                .runtime
                .block_on(async { tokio::time::timeout(timeout, accept).await })
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "timed out waiting for a QUIC uni stream"))??,
            None => info.runtime.block_on(accept)?,
        };
        Ok(QuicRecvStream::new(Arc::clone(&self.inner.info), recv))
    }

    /// Welcomes an authenticated node: frees its unwelcomed slot, then grants uni credit and large windows; idempotent.
    pub fn promote_authenticated_node(&self) -> io::Result<()> {
        let info = self.info();
        if info.alpn.as_deref() != Some(ALPN_NODE) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "only d2-node/1 connections are promoted"));
        }
        if self.inner.incoming.is_none() || info.peer_fingerprint.is_none() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "only an authenticated server-side node connection is promoted",
            ));
        }
        if let Some(error) = info.conn.close_reason() {
            return Err(io_connection_error(&error));
        }
        drop(lock(&info.unwelcomed).take());
        // Before the credit: the pump re-reads it for every stream the raised credit lets in.
        info.uni_allowed.store(true, Ordering::Release);
        let conn = &info.conn;
        conn.set_max_concurrent_uni_streams(VarInt::from_u32(config::NODE_MAX_UNI_STREAMS));
        conn.set_receive_window(VarInt::from_u32(config::NODE_RECEIVE_WINDOW));
        conn.set_send_window(config::NODE_SEND_WINDOW);
        Ok(())
    }
}

struct ListenerShared {
    receiver: Mutex<mpsc::Receiver<QuicConn>>,
    nonblocking: AtomicBool,
    endpoint: Arc<EndpointShared>,
}

/// Accepts connections on a server endpoint; `accept` yields each connection's first bidirectional stream.
pub struct QuicListener {
    shared: Arc<ListenerShared>,
    _runtime: Arc<RuntimeHolder>,
}

impl fmt::Debug for QuicListener {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QuicListener").field("local_addr", &self.local_addr().ok()).finish_non_exhaustive()
    }
}

impl QuicListener {
    pub fn try_clone(&self) -> io::Result<QuicListener> {
        Ok(Self { shared: Arc::clone(&self.shared), _runtime: Arc::clone(&self._runtime) })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.shared.endpoint.local_addr()
    }

    /// The next connection's first stream only; multi-stream protocols use [`accept_conn`](Self::accept_conn).
    pub fn accept(&self) -> io::Result<(PeerStream, SocketAddr)> {
        let conn = self.accept_conn()?;
        let stream = conn.accept_bi()?;
        Ok((PeerStream::Quic(stream), conn.remote_address()))
    }

    pub fn accept_conn(&self) -> io::Result<QuicConn> {
        let closed = || io::Error::new(io::ErrorKind::NotConnected, "QUIC endpoint closed");
        if self.shared.nonblocking.load(Ordering::Acquire) {
            let receiver = self.shared.receiver.try_lock().map_err(|_| io::Error::from(io::ErrorKind::WouldBlock))?;
            return receiver.try_recv().map_err(|error| match error {
                mpsc::TryRecvError::Empty => io::ErrorKind::WouldBlock.into(),
                mpsc::TryRecvError::Disconnected => closed(),
            });
        }
        lock(&self.shared.receiver).recv().map_err(|_| closed())
    }

    pub fn set_nonblocking(&self, nonblocking: bool) -> io::Result<()> {
        self.shared.nonblocking.store(nonblocking, Ordering::Release);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handshake_slots_enforce_ipv6_64_56_and_48_caps_atomically() {
        let slots = Arc::new(HandshakeSlots::new(4, 2, 4, 8));
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();

        // /64 cap is 2; a third from the same /64 fails without inflating /56 or /48.
        let g1 = slots.try_acquire(ip("2001:db8:aaaa:0101::1")).unwrap();
        let g2 = slots.try_acquire(ip("2001:db8:aaaa:0101::2")).unwrap();
        assert!(slots.try_acquire(ip("2001:db8:aaaa:0101::3")).is_none());

        // Second /64 inside the same /56 (01xx) fills the /56 cap of 4; a third /64 in 01xx is refused.
        let g3 = slots.try_acquire(ip("2001:db8:aaaa:0102::1")).unwrap();
        let g4 = slots.try_acquire(ip("2001:db8:aaaa:0102::2")).unwrap();
        assert!(slots.try_acquire(ip("2001:db8:aaaa:0103::1")).is_none(), "/56 cap blocks a third /64");

        // Another /56 (02xx) inside the same /48 (2001:db8:aaaa::/48) can still take 4 more up to the /48 cap of 8.
        let g5 = slots.try_acquire(ip("2001:db8:aaaa:0201::1")).unwrap();
        let g6 = slots.try_acquire(ip("2001:db8:aaaa:0201::2")).unwrap();
        let g7 = slots.try_acquire(ip("2001:db8:aaaa:0202::1")).unwrap();
        let g8 = slots.try_acquire(ip("2001:db8:aaaa:0202::2")).unwrap();
        assert!(slots.try_acquire(ip("2001:db8:aaaa:0301::1")).is_none(), "/48 cap blocks a third /56");

        // Verify refusal left /64 and /56 maps untouched (all-or-nothing) and another /48 still succeeds.
        let other = slots.try_acquire(ip("2001:db8:bbbb:0101::1")).unwrap();
        {
            let active = lock(&slots.active);
            assert_eq!(active.v6_64.len(), 5);
            assert_eq!(active.v6_56.len(), 3);
            assert_eq!(active.v6_48.len(), 2);
        }

        // Dropping every guard prunes all zero entries from every map.
        drop((g1, g2, g3, g4, g5, g6, g7, g8, other));
        {
            let active = lock(&slots.active);
            assert!(
                active.v4.is_empty() && active.v6_64.is_empty() && active.v6_56.is_empty() && active.v6_48.is_empty()
            );
        }

        // IPv4-mapped IPv6 folds onto the IPv4 /32 cap.
        let v4_guards: Vec<_> = (0..4)
            .map(|i| {
                let addr = if i % 2 == 0 { ip("203.0.113.10") } else { ip("::ffff:203.0.113.10") };
                slots.try_acquire(addr).unwrap()
            })
            .collect();
        assert!(slots.try_acquire(ip("203.0.113.10")).is_none());
        assert!(slots.try_acquire(ip("::ffff:203.0.113.10")).is_none());
        drop(v4_guards);
        assert!(lock(&slots.active).v4.is_empty());
    }

    #[test]
    fn sort_candidates_by_rtt_orders_by_rtt_ipv6_tiebreak_stability_and_silent_tail() {
        let sa = |s: &str| s.parse::<SocketAddr>().unwrap();
        let ms = Duration::from_millis;
        let timeout = || Err(io::Error::new(io::ErrorKind::TimedOut, "timeout"));

        let candidates = vec![
            sa("192.0.2.1:4000"),
            sa("192.0.2.2:4000"),
            sa("[2001:4860::1]:4000"),
            sa("192.0.2.3:4000"),
            sa("[2001:4860::2]:4000"),
            sa("192.0.2.4:4000"),
            sa("[2001:4860::3]:4000"),
            sa("192.0.2.5:4000"),
        ];
        let rtts = vec![
            timeout(),
            Ok(ms(50)),
            Ok(ms(20)),
            Ok(ms(20)),
            Ok(ms(20)),
            Ok(ms(10)),
            timeout(),
            Ok(ms(20)),
        ];

        let sorted = sort_candidates_by_rtt(&candidates, &rtts);
        assert_eq!(
            sorted,
            vec![
                (sa("192.0.2.4:4000"), Some(ms(10))),
                (sa("[2001:4860::1]:4000"), Some(ms(20))),
                (sa("[2001:4860::2]:4000"), Some(ms(20))),
                (sa("192.0.2.3:4000"), Some(ms(20))),
                (sa("192.0.2.5:4000"), Some(ms(20))),
                (sa("192.0.2.2:4000"), Some(ms(50))),
                (sa("192.0.2.1:4000"), None),
                (sa("[2001:4860::3]:4000"), None),
            ]
        );

        let tie_candidates = vec![sa("192.0.2.10:4000"), sa("[2001:4860::10]:4000")];
        let tie_rtts = vec![Ok(ms(15)), Ok(ms(15))];
        assert_eq!(
            sort_candidates_by_rtt(&tie_candidates, &tie_rtts),
            vec![(sa("[2001:4860::10]:4000"), Some(ms(15))), (sa("192.0.2.10:4000"), Some(ms(15)))]
        );

        let all_silent = sort_candidates_by_rtt(&tie_candidates, &[timeout(), timeout()]);
        assert_eq!(all_silent, vec![(sa("192.0.2.10:4000"), None), (sa("[2001:4860::10]:4000"), None)]);
        assert!(sort_candidates_by_rtt(&[], &[]).is_empty());
    }

    #[test]
    fn simultaneous_punch_and_wait_followed_by_quic_handshake() {
        use std::io::{Read, Write};

        let identity = Identity::generate_self_signed(&["node.test".to_owned()]).unwrap();
        let trust = ServerTrust::Pinned { fingerprint: identity.fingerprint() };
        let (server, listener) = QuicEndpoint::server(ServerEndpointConfig::new(
            "127.0.0.1:0".parse().unwrap(),
            identity,
            vec![ALPN_GS.to_vec()],
        ))
        .unwrap();
        let client = QuicEndpoint::client(ClientEndpointConfig {
            bind_addr: Some("127.0.0.1:0".parse().unwrap()),
            ..ClientEndpointConfig::default()
        })
        .unwrap();

        let server_addr = crate::udp::canonical_addr(server.local_addr().unwrap());
        let client_addr = crate::udp::canonical_addr(client.local_addr().unwrap());
        let nonce = b"shared-ticket-nonce-hash-value!!";
        let cfg = PunchConfig {
            burst_count: 8,
            interval: Duration::from_millis(200),
            initial_delay: Duration::ZERO,
        };

        let server_ep = Arc::clone(&server);
        let server_thread = std::thread::spawn(move || {
            server_ep.punch_and_wait(client_addr, nonce, PunchDirection::NodeToClient, cfg)
        });
        let client_outcome = client.punch_and_wait(server_addr, nonce, PunchDirection::ClientToNode, cfg).unwrap();
        let server_outcome = server_thread.join().unwrap().unwrap();

        match client_outcome {
            PunchOutcome::PeerVerified { from, packets_sent, elapsed } => {
                assert_eq!(from, server_addr);
                assert!(packets_sent >= 1);
                assert!(elapsed < Duration::from_secs(1), "client should wake early: {elapsed:?}");
            }
            other => panic!("expected client PeerVerified, got {other:?}"),
        }
        match server_outcome {
            PunchOutcome::PeerVerified { from, packets_sent, elapsed } => {
                assert_eq!(from, client_addr);
                assert!(packets_sent >= 1);
                assert!(elapsed < Duration::from_secs(1), "server should wake early: {elapsed:?}");
            }
            other => panic!("expected server PeerVerified, got {other:?}"),
        }

        let conn = client.connect(server_addr, ALPN_GS, &trust, None).unwrap();
        let mut client_stream = conn.open_bi().unwrap();
        client_stream.write_all(b"after-punch").unwrap();
        let (mut server_stream, _) = listener.accept().unwrap();
        let mut buf = [0u8; 11];
        server_stream.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"after-punch");
    }

    #[test]
    fn punch_wakes_during_initial_delay_and_rejects_forged_mac() {
        let identity = Identity::generate_self_signed(&["node.test".to_owned()]).unwrap();
        let (server, _listener) = QuicEndpoint::server(ServerEndpointConfig::new(
            "127.0.0.1:0".parse().unwrap(),
            identity,
            vec![ALPN_GS.to_vec()],
        ))
        .unwrap();
        let client = QuicEndpoint::client(ClientEndpointConfig {
            bind_addr: Some("127.0.0.1:0".parse().unwrap()),
            ..ClientEndpointConfig::default()
        })
        .unwrap();

        let server_addr = crate::udp::canonical_addr(server.local_addr().unwrap());
        let client_addr = crate::udp::canonical_addr(client.local_addr().unwrap());

        assert_eq!(
            client
                .punch_and_wait(
                    server_addr,
                    b"nonce",
                    PunchDirection::ClientToNode,
                    PunchConfig { burst_count: 0, ..PunchConfig::default() },
                )
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );

        let forger = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let forged = encode_punch_packet(b"wrong-nonce", PunchDirection::NodeToClient);
        let wrong_dir = encode_punch_packet(b"expected-nonce", PunchDirection::ClientToNode);
        let target = client_addr;
        let forger_thread = std::thread::spawn(move || {
            for _ in 0..3 {
                let _ = forger.send_to(&forged, target);
                let _ = forger.send_to(&wrong_dir, target);
                std::thread::sleep(Duration::from_millis(15));
            }
        });
        let outcome = client
            .punch_and_wait(
                server_addr,
                b"expected-nonce",
                PunchDirection::ClientToNode,
                PunchConfig {
                    burst_count: 2,
                    interval: Duration::from_millis(40),
                    initial_delay: Duration::ZERO,
                },
            )
            .unwrap();
        forger_thread.join().unwrap();
        assert!(matches!(outcome, PunchOutcome::BurstCompleted { packets_sent: 2, .. }), "got {outcome:?}");

        let delay_cfg = PunchConfig {
            burst_count: 4,
            interval: Duration::from_millis(100),
            initial_delay: Duration::from_secs(2),
        };
        let immediate_cfg = PunchConfig {
            burst_count: 6,
            interval: Duration::from_millis(50),
            initial_delay: Duration::ZERO,
        };
        let server_ep = Arc::clone(&server);
        let server_thread = std::thread::spawn(move || {
            server_ep.punch_and_wait(client_addr, b"delay-nonce", PunchDirection::NodeToClient, delay_cfg)
        });
        std::thread::sleep(Duration::from_millis(20));
        let client_res = client.punch_and_wait(server_addr, b"delay-nonce", PunchDirection::ClientToNode, immediate_cfg).unwrap();
        let server_res = server_thread.join().unwrap().unwrap();
        assert!(matches!(client_res, PunchOutcome::PeerVerified { .. }), "got {client_res:?}");
        match server_res {
            PunchOutcome::PeerVerified { from, packets_sent, elapsed } => {
                assert_eq!(from, client_addr);
                assert_eq!(packets_sent, 1);
                assert!(elapsed < Duration::from_secs(1), "server should wake during initial_delay: {elapsed:?}");
            }
            other => panic!("expected server PeerVerified during initial_delay, got {other:?}"),
        }
    }

    #[test]
    fn sort_candidates_by_rtt_treats_v4_mapped_v6_as_ipv4() {
        let v4: SocketAddr = "198.51.100.1:4000".parse().unwrap();
        let v4_mapped: SocketAddr = "[::ffff:198.51.100.2]:4000".parse().unwrap();
        let v6: SocketAddr = "[2001:4860::1]:4000".parse().unwrap();
        let same_rtt = Duration::from_millis(20);
        let ordered = sort_candidates_by_rtt(
            &[v4, v4_mapped, v6],
            &[Ok(same_rtt), Ok(same_rtt), Ok(same_rtt)],
        );
        assert_eq!(ordered, vec![(v6, Some(same_rtt)), (v4, Some(same_rtt)), (v4_mapped, Some(same_rtt))]);
    }

    #[test]
    #[cfg_attr(feature = "loopback-only", ignore = "binds the wildcard address")]
    fn punch_and_wait_works_from_dual_stack_ipv6_socket_to_ipv4_peer() {
        let server_id = Identity::generate_self_signed(&["node.test".to_owned()]).unwrap();
        let (server, _listener) = QuicEndpoint::server(ServerEndpointConfig::new(
            "127.0.0.1:0".parse().unwrap(),
            server_id,
            vec![ALPN_GS.to_vec()],
        ))
        .unwrap();
        let client = QuicEndpoint::client(ClientEndpointConfig {
            bind_addr: Some("[::]:0".parse().unwrap()),
            ..ClientEndpointConfig::default()
        })
        .unwrap();

        let server_addr = crate::udp::canonical_addr(server.local_addr().unwrap());
        let client_port = client.local_addr().unwrap().port();
        let client_v4 = SocketAddr::new(std::net::Ipv4Addr::LOCALHOST.into(), client_port);
        let cfg = PunchConfig {
            burst_count: 8,
            interval: Duration::from_millis(50),
            initial_delay: Duration::ZERO,
        };
        let server_ep = Arc::clone(&server);
        let server_thread = std::thread::spawn(move || {
            server_ep.punch_and_wait(client_v4, b"dual-stack-nonce", PunchDirection::NodeToClient, cfg)
        });
        let client_res =
            client.punch_and_wait(server_addr, b"dual-stack-nonce", PunchDirection::ClientToNode, cfg).unwrap();
        let server_res = server_thread.join().unwrap().unwrap();
        assert!(matches!(client_res, PunchOutcome::PeerVerified { from, .. } if from == server_addr), "{client_res:?}");
        assert!(matches!(server_res, PunchOutcome::PeerVerified { from, .. } if from == client_v4), "{server_res:?}");
    }

    #[test]
    #[cfg_attr(feature = "loopback-only", ignore = "binds the wildcard address")]
    fn simultaneous_ipv6_punch_and_wait_followed_by_quic_handshake() {
        use std::io::{Read, Write};

        let identity = Identity::generate_self_signed(&["node.test".to_owned()]).unwrap();
        let trust = ServerTrust::Pinned { fingerprint: identity.fingerprint() };
        let (server, listener) = QuicEndpoint::server(ServerEndpointConfig::new(
            "[::]:0".parse().unwrap(),
            identity,
            vec![ALPN_GS.to_vec()],
        ))
        .unwrap();
        let client = QuicEndpoint::client(ClientEndpointConfig {
            bind_addr: Some("[::]:0".parse().unwrap()),
            ..ClientEndpointConfig::default()
        })
        .unwrap();

        let server_local = server.local_addr().unwrap();
        let client_local = client.local_addr().unwrap();
        if !server_local.is_ipv6() || !client_local.is_ipv6() {
            return;
        }

        let server_addr = SocketAddr::new(Ipv6Addr::LOCALHOST.into(), server_local.port());
        let client_addr = SocketAddr::new(Ipv6Addr::LOCALHOST.into(), client_local.port());
        let nonce = b"shared-ipv6-punch-ticket-nonce!!";
        let cfg = PunchConfig {
            burst_count: 8,
            interval: Duration::from_millis(200),
            initial_delay: Duration::ZERO,
        };

        let server_ep = Arc::clone(&server);
        let server_thread = std::thread::spawn(move || {
            server_ep.punch_and_wait(client_addr, nonce, PunchDirection::NodeToClient, cfg)
        });
        let client_outcome = client.punch_and_wait(server_addr, nonce, PunchDirection::ClientToNode, cfg).unwrap();
        let server_outcome = server_thread.join().unwrap().unwrap();

        match client_outcome {
            PunchOutcome::PeerVerified { from, packets_sent, elapsed } => {
                assert!(matches!(from, SocketAddr::V6(_)), "expected IPv6 peer, got {from}");
                assert_eq!(from, server_addr);
                assert!(packets_sent >= 1);
                assert!(elapsed < Duration::from_secs(1), "client should wake early: {elapsed:?}");
            }
            other => panic!("expected client PeerVerified, got {other:?}"),
        }
        match server_outcome {
            PunchOutcome::PeerVerified { from, packets_sent, elapsed } => {
                assert!(matches!(from, SocketAddr::V6(_)), "expected IPv6 peer, got {from}");
                assert_eq!(from, client_addr);
                assert!(packets_sent >= 1);
                assert!(elapsed < Duration::from_secs(1), "server should wake early: {elapsed:?}");
            }
            other => panic!("expected server PeerVerified, got {other:?}"),
        }

        let conn = client.connect(server_addr, ALPN_GS, &trust, None).unwrap();
        let mut client_stream = conn.open_bi().unwrap();
        client_stream.write_all(b"after-v6-punch").unwrap();
        let (mut server_stream, peer) = listener.accept().unwrap();
        assert_eq!(crate::udp::canonical_addr(peer), client_addr);
        let mut buf = [0u8; 14];
        server_stream.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"after-v6-punch");
    }

    #[test]
    fn ipv4_endpoint_punch_and_wait_fails_fast_for_ipv6_peer() {
        let client = QuicEndpoint::client(ClientEndpointConfig {
            bind_addr: Some("127.0.0.1:0".parse().unwrap()),
            ..ClientEndpointConfig::default()
        })
        .unwrap();
        let cfg = PunchConfig {
            burst_count: 8,
            interval: Duration::from_millis(200),
            initial_delay: Duration::from_millis(500),
        };
        let start = Instant::now();
        let err = client
            .punch_and_wait("[::1]:9".parse().unwrap(), b"v4-only-nonce", PunchDirection::ClientToNode, cfg)
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AddrNotAvailable);
        assert!(start.elapsed() < Duration::from_millis(200), "must fail fast, took {:?}", start.elapsed());
    }

    #[test]
    #[cfg_attr(feature = "loopback-only", ignore = "binds the wildcard address")]
    fn dual_stack_reach_echo_works_for_ipv4_and_ipv6_alongside_active_quic_connection() {
        use std::io::{Read, Write};

        let key = [0xABu8; 32];
        let identity = Identity::generate_self_signed(&["echo.test".to_owned()]).unwrap();
        let trust = ServerTrust::Pinned { fingerprint: identity.fingerprint() };
        let (server, listener) = QuicEndpoint::server(ServerEndpointConfig::new(
            "[::]:0".parse().unwrap(),
            identity,
            vec![ALPN_GS.to_vec()],
        ))
        .unwrap();
        server.enable_reach_echo(key);

        let client = QuicEndpoint::client(ClientEndpointConfig {
            bind_addr: Some("[::]:0".parse().unwrap()),
            ..ClientEndpointConfig::default()
        })
        .unwrap();

        let server_local = server.local_addr().unwrap();
        let client_local = client.local_addr().unwrap();
        let server_v4 = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), server_local.port());
        let client_v4 = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), client_local.port());

        let conn = client.connect(server_v4, ALPN_GS, &trust, None).unwrap();
        let mut cstream = conn.open_bi().unwrap();
        cstream.write_all(b"ping-before").unwrap();
        let (mut sstream, _) = listener.accept().unwrap();
        let mut buf = [0u8; 11];
        sstream.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"ping-before");

        let att_v4 = client.probe_reach_echo(server_v4, Duration::from_secs(2)).unwrap();
        assert_eq!(att_v4.observed_addr, client_v4);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        assert!(verify_echo_attestation(
            &key,
            &att_v4,
            now,
            ECHO_DEFAULT_MAX_AGE_SECS,
            ECHO_DEFAULT_MAX_FUTURE_SKEW_SECS,
        ));

        if server_local.is_ipv6() && client_local.is_ipv6() {
            let server_v6 = SocketAddr::new(Ipv6Addr::LOCALHOST.into(), server_local.port());
            let client_v6 = SocketAddr::new(Ipv6Addr::LOCALHOST.into(), client_local.port());
            let att_v6 = client.probe_reach_echo(server_v6, Duration::from_secs(2)).unwrap();
            assert_eq!(att_v6.observed_addr, client_v6);
            assert!(verify_echo_attestation(
                &key,
                &att_v6,
                now,
                ECHO_DEFAULT_MAX_AGE_SECS,
                ECHO_DEFAULT_MAX_FUTURE_SKEW_SECS,
            ));

            let alt_from_v4 = client
                .probe_alt_family_echo(&[server_v4, server_v6], false, Duration::from_secs(2))
                .expect("alt IPv6 echo");
            assert_eq!(alt_from_v4.observed_addr, client_v6);

            let alt_from_v6 = client
                .probe_alt_family_echo(&[server_v6, server_v4], true, Duration::from_secs(2))
                .expect("alt IPv4 echo");
            assert_eq!(alt_from_v6.observed_addr, client_v4);
        }

        cstream.write_all(b"ping-after!").unwrap();
        sstream.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"ping-after!");
    }

    #[test]
    fn live_reach_echo_rate_limits_flood_and_v4_endpoint_fails_fast_for_v6() {
        let key = [0xCDu8; 32];
        let identity = Identity::generate_self_signed(&["echo.test".to_owned()]).unwrap();
        let (server, _listener) = QuicEndpoint::server(ServerEndpointConfig::new(
            "127.0.0.1:0".parse().unwrap(),
            identity,
            vec![ALPN_GS.to_vec()],
        ))
        .unwrap();
        server.enable_reach_echo(key);

        let client = QuicEndpoint::client(ClientEndpointConfig {
            bind_addr: Some("127.0.0.1:0".parse().unwrap()),
            ..ClientEndpointConfig::default()
        })
        .unwrap();

        let start = Instant::now();
        let err = client.probe_reach_echo("[::1]:9".parse().unwrap(), Duration::from_secs(2)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AddrNotAvailable);
        assert!(start.elapsed() < Duration::from_millis(200), "must fail fast: {:?}", start.elapsed());
        assert!(client.probe_alt_family_echo(&["[::1]:9".parse().unwrap()], false, Duration::from_secs(1)).is_none());

        let server_addr = crate::udp::canonical_addr(server.local_addr().unwrap());
        let raw_client = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        raw_client.set_read_timeout(Some(Duration::from_millis(120))).unwrap();
        let mut replies = 0usize;
        for i in 0..12u8 {
            let req = encode_echo_request([i; 12]);
            raw_client.send_to(&req, server_addr).unwrap();
            let mut buf = [0u8; 128];
            if let Ok(n) = raw_client.recv(&mut buf)
                && let Some((nonce, _)) = decode_echo_response(&buf[..n])
                && nonce == [i; 12]
            {
                replies += 1;
            }
        }
        assert_eq!(replies, 8, "per-IP rate limit must cap replies at 8 per 10s window");
    }

    #[test]
    fn rebind_preserves_reach_echo_responder_and_rejects_link_local_echo_addrs() {
        assert!(compute_echo_hmac(&[0x11; 32], "[fe80::1]:4000".parse().unwrap(), 1_700_000_000).is_none());
        assert!(compute_echo_hmac(&[0x11; 32], SocketAddr::from(([169, 254, 1, 2], 4000)), 1_700_000_000).is_none());

        let key = [0xEFu8; 32];
        let identity = Identity::generate_self_signed(&["rebind-echo.test".to_owned()]).unwrap();
        let (server, _listener) = QuicEndpoint::server(ServerEndpointConfig::new(
            "127.0.0.1:0".parse().unwrap(),
            identity,
            vec![ALPN_GS.to_vec()],
        ))
        .unwrap();
        server.enable_reach_echo(key);
        server.rebind(None).unwrap();

        let client = QuicEndpoint::client(ClientEndpointConfig {
            bind_addr: Some("127.0.0.1:0".parse().unwrap()),
            ..ClientEndpointConfig::default()
        })
        .unwrap();
        let server_addr = crate::udp::canonical_addr(server.local_addr().unwrap());
        let att = client.probe_reach_echo(server_addr, Duration::from_secs(2)).unwrap();
        assert_eq!(att.observed_addr, crate::udp::canonical_addr(client.local_addr().unwrap()));
        assert!(verify_echo_attestation(
            &key,
            &att,
            att.issued_unix_secs,
            ECHO_DEFAULT_MAX_AGE_SECS,
            ECHO_DEFAULT_MAX_FUTURE_SKEW_SECS,
        ));
    }
}

#[cfg(all(test, feature = "loopback-only"))]
mod loopback_only_tests {
    use super::*;

    #[test]
    fn no_endpoint_leaves_loopback_not_even_on_a_rebind() {
        let public: SocketAddr = "[::]:0".parse().unwrap();
        let server = |bind, watchdog_rebind| {
            let identity = Identity::generate_self_signed(&["localhost".to_owned()]).unwrap();
            let config = ServerEndpointConfig::new(bind, identity, vec![ALPN_GS.to_vec()]);
            QuicEndpoint::server(ServerEndpointConfig { watchdog_rebind, ..config })
        };
        for watchdog_rebind in [false, true] {
            assert_eq!(server(public, watchdog_rebind).err().unwrap().kind(), io::ErrorKind::PermissionDenied);
        }
        let (plain, _listener) = server("[::1]:0".parse().unwrap(), false).unwrap();
        let (reusing, _listener) = server("127.0.0.1:0".parse().unwrap(), true).unwrap();
        for endpoint in [plain, reusing, QuicEndpoint::client(ClientEndpointConfig::default()).unwrap()] {
            assert!(endpoint.local_addr().unwrap().ip().is_loopback());
            assert!(endpoint.rebind(None).unwrap().ip().is_loopback());
            for refused in ["192.0.2.7:0", "0.0.0.0:0", "[::]:0"] {
                let error = endpoint.rebind(Some(refused.parse().unwrap())).unwrap_err();
                assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "{refused}");
            }
            assert!(endpoint.local_addr().unwrap().ip().is_loopback());
        }
        let config = ClientEndpointConfig { bind_addr: Some(public), ..Default::default() };
        assert!(QuicEndpoint::client(config).is_err());
    }
}
