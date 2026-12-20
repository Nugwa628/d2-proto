//! Transport seam for the realm protocols: blocking TCP or QUIC peer streams; `std` only without the `quic` feature.

use std::fmt;
use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::ops::{Deref, DerefMut};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

pub mod limits;
pub mod preface;
#[cfg(feature = "quic")]
pub mod quic;
pub mod udp;

/// Which transports the realm endpoints may use. Single player and LAN ignore it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum TransportPolicy {
    /// TCP only (the classic realm).
    #[default]
    Tcp,
    /// TCP and QUIC side by side.
    Dual,
    /// QUIC only: asking for a realm TCP endpoint is an error, never a fallback.
    QuicOnly,
}

impl TransportPolicy {
    pub fn allows_tcp(self) -> bool {
        matches!(self, Self::Tcp | Self::Dual)
    }

    pub fn allows_quic(self) -> bool {
        matches!(self, Self::Dual | Self::QuicOnly)
    }

    /// True when every realm connection must be QUIC.
    pub fn require_quic(self) -> bool {
        self == Self::QuicOnly
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Dual => "dual",
            Self::QuicOnly => "quic-only",
        }
    }
}

impl fmt::Display for TransportPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The error of parsing a [`TransportPolicy`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsePolicyError(String);

impl fmt::Display for ParsePolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "unknown transport policy {:?} (expected tcp, dual or quic-only)", self.0)
    }
}

impl std::error::Error for ParsePolicyError {}

impl FromStr for TransportPolicy {
    type Err = ParsePolicyError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "tcp" => Ok(Self::Tcp),
            "dual" => Ok(Self::Dual),
            "quic-only" => Ok(Self::QuicOnly),
            other => Err(ParsePolicyError(other.to_owned())),
        }
    }
}

/// A process-unique connection identity; sessions key on it, never on the (migratable) peer address.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ConnId(pub u64);

impl ConnId {
    /// The next identity; monotonic from 1, never 0.
    pub fn next() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        Self(NEXT.fetch_add(1, Ordering::Relaxed))
    }
}

impl fmt::Display for ConnId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "conn#{}", self.0)
    }
}

/// How the client reaches a game node.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum JoinReach {
    /// Dial the node directly.
    Direct = 0,
    /// Coordinated hole punching.
    Punch = 1,
}

impl JoinReach {
    pub fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::Direct),
            1 => Some(Self::Punch),
            _ => None,
        }
    }

    pub fn as_u8(self) -> u8 {
        self as u8
    }
}

/// The suffix of the TLS server name used for a pinned server.
pub const PINNED_SERVER_NAME_SUFFIX: &str = ".d2.invalid";

/// How a client authenticates a QUIC server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ServerTrust {
    /// A chain to one of `roots_der` naming `server_name`; a set `spki_pins` must also match the leaf SPKI SHA-256.
    RealmCa { roots_der: Vec<Vec<u8>>, server_name: String, spki_pins: Vec<[u8; 32]> },
    /// A self-signed leaf whose DER SHA-256 is `fingerprint`.
    Pinned { fingerprint: [u8; 32] },
}

impl ServerTrust {
    /// The TLS server name, which also keys the client's address-validation tokens.
    pub fn server_name(&self) -> String {
        match self {
            Self::RealmCa { server_name, .. } => server_name.clone(),
            Self::Pinned { fingerprint } => format_pinned_server_name(fingerprint),
        }
    }

    /// Refuses a realm CA name inside the pinned namespace, which would share a pinned server's token store key.
    pub fn validate(&self) -> io::Result<()> {
        let Self::RealmCa { server_name, .. } = self else { return Ok(()) };
        let name = server_name.trim().trim_end_matches('.').to_ascii_lowercase();
        if name == PINNED_SERVER_NAME_SUFFIX[1..] || name.ends_with(PINNED_SERVER_NAME_SUFFIX) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("realm server name {server_name:?} is in the reserved {PINNED_SERVER_NAME_SUFFIX} namespace"),
            ));
        }
        Ok(())
    }
}

/// `<first 32 lowercase hex digits>.<last 32 lowercase hex digits>.d2.invalid`.
///
/// Split into two 32-character labels to stay within the 63-octet RFC 1035 DNS label limit enforced by
/// `rustls-pki-types`.
pub fn format_pinned_server_name(fingerprint: &[u8; 32]) -> String {
    let hex = format_fingerprint_hex(fingerprint);
    format!("{}.{}{PINNED_SERVER_NAME_SUFFIX}", &hex[..32], &hex[32..])
}

/// Parses exactly 64 hex digits (either case).
pub fn parse_fingerprint_hex(hex: &str) -> Option<[u8; 32]> {
    let bytes = hex.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let mut out = [0; 32];
    for (slot, pair) in out.iter_mut().zip(bytes.as_chunks::<2>().0) {
        let high = (pair[0] as char).to_digit(16)?;
        let low = (pair[1] as char).to_digit(16)?;
        *slot = (high << 4 | low) as u8;
    }
    Some(out)
}

pub fn format_fingerprint_hex(fingerprint: &[u8; 32]) -> String {
    use fmt::Write as _;
    let mut out = String::with_capacity(64);
    for byte in fingerprint {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// The blocking socket interface both transports provide.
pub trait PeerSocket: Read + Write {
    fn local_addr(&self) -> io::Result<SocketAddr>;
    /// The peer's current address. Observational only: it can change under QUIC migration.
    fn peer_addr(&self) -> io::Result<SocketAddr>;
    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()>;
    fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()>;
    fn set_nonblocking(&self, nonblocking: bool) -> io::Result<()>;
    fn set_nodelay(&self, nodelay: bool) -> io::Result<()>;
    fn shutdown_write(&self) -> io::Result<()>;
    /// Ends the send side and discards input until the peer finishes or `deadline` passes; leaves it blocking.
    fn finish_and_drain(&mut self, deadline: Duration) -> io::Result<()>;
    fn try_clone_socket(&self) -> io::Result<PeerStream>;
    /// The QUIC connection identity; `None` for TCP.
    fn conn_id(&self) -> Option<ConnId>;
    /// The 32-byte TLS exporter channel binding; `None` for TCP.
    fn channel_binding(&self) -> Option<[u8; 32]>;
    /// The SHA-256 of the peer's leaf certificate, when it presented one.
    fn peer_fingerprint(&self) -> Option<[u8; 32]>;
    fn is_quic(&self) -> bool;
    /// Batches writes until [`uncork`](Self::uncork). A no-op on TCP.
    fn cork(&self);
    fn uncork(&self);
}

/// A connected peer: a TCP stream or one QUIC bidirectional stream.
#[derive(Debug)]
pub enum PeerStream {
    Tcp(TcpStream),
    #[cfg(feature = "quic")]
    Quic(quic::QuicStream),
}

impl From<TcpStream> for PeerStream {
    fn from(stream: TcpStream) -> Self {
        Self::Tcp(stream)
    }
}

#[cfg(feature = "quic")]
impl From<quic::QuicStream> for PeerStream {
    fn from(stream: quic::QuicStream) -> Self {
        Self::Quic(stream)
    }
}

impl PeerStream {
    /// A connected loopback TCP pair: (the connecting side, the accepted side).
    pub fn test_pair() -> io::Result<(PeerStream, PeerStream)> {
        let listener = TcpListener::bind(("127.0.0.1", 0))?;
        let client = TcpStream::connect(listener.local_addr()?)?;
        let (server, _) = listener.accept()?;
        Ok((client.into(), server.into()))
    }

    pub fn try_clone(&self) -> io::Result<PeerStream> {
        match self {
            Self::Tcp(stream) => stream.try_clone().map(Self::Tcp),
            #[cfg(feature = "quic")]
            Self::Quic(stream) => stream.try_clone().map(Self::Quic),
        }
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        match self {
            Self::Tcp(stream) => stream.local_addr(),
            #[cfg(feature = "quic")]
            Self::Quic(stream) => stream.local_addr(),
        }
    }

    pub fn peer_addr(&self) -> io::Result<SocketAddr> {
        match self {
            Self::Tcp(stream) => stream.peer_addr(),
            #[cfg(feature = "quic")]
            Self::Quic(stream) => stream.peer_addr(),
        }
    }

    pub fn read_timeout(&self) -> io::Result<Option<Duration>> {
        match self {
            Self::Tcp(stream) => stream.read_timeout(),
            #[cfg(feature = "quic")]
            Self::Quic(stream) => stream.read_timeout(),
        }
    }

    pub fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        match self {
            Self::Tcp(stream) => stream.set_read_timeout(timeout),
            #[cfg(feature = "quic")]
            Self::Quic(stream) => stream.set_read_timeout(timeout),
        }
    }

    pub fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        match self {
            Self::Tcp(stream) => stream.set_write_timeout(timeout),
            #[cfg(feature = "quic")]
            Self::Quic(stream) => stream.set_write_timeout(timeout),
        }
    }

    pub fn set_nonblocking(&self, nonblocking: bool) -> io::Result<()> {
        match self {
            Self::Tcp(stream) => stream.set_nonblocking(nonblocking),
            #[cfg(feature = "quic")]
            Self::Quic(stream) => stream.set_nonblocking(nonblocking),
        }
    }

    pub fn set_nodelay(&self, nodelay: bool) -> io::Result<()> {
        match self {
            Self::Tcp(stream) => stream.set_nodelay(nodelay),
            #[cfg(feature = "quic")]
            Self::Quic(stream) => stream.set_nodelay(nodelay),
        }
    }

    pub fn shutdown(&self, how: Shutdown) -> io::Result<()> {
        match self {
            Self::Tcp(stream) => stream.shutdown(how),
            #[cfg(feature = "quic")]
            Self::Quic(stream) => stream.shutdown(how),
        }
    }

    pub fn shutdown_write(&self) -> io::Result<()> {
        self.shutdown(Shutdown::Write)
    }

    /// See [`PeerSocket::finish_and_drain`].
    pub fn finish_and_drain(&mut self, deadline: Duration) -> io::Result<()> {
        match self {
            Self::Tcp(stream) => tcp_finish_and_drain(stream, deadline),
            #[cfg(feature = "quic")]
            Self::Quic(stream) => stream.finish_and_drain(deadline),
        }
    }

    pub fn cork(&self) {
        #[cfg(feature = "quic")]
        if let Self::Quic(stream) = self {
            stream.cork();
        }
    }

    pub fn uncork(&self) {
        #[cfg(feature = "quic")]
        if let Self::Quic(stream) = self {
            stream.uncork();
        }
    }

    /// Corks until the guard drops, including on `?` and panic unwind. Write through the guard.
    pub fn cork_guard(&mut self) -> CorkGuard<'_> {
        self.cork();
        CorkGuard { stream: self }
    }

    pub fn conn_id(&self) -> Option<ConnId> {
        match self {
            Self::Tcp(_) => None,
            #[cfg(feature = "quic")]
            Self::Quic(stream) => Some(stream.conn_id()),
        }
    }

    pub fn channel_binding(&self) -> Option<[u8; 32]> {
        match self {
            Self::Tcp(_) => None,
            #[cfg(feature = "quic")]
            Self::Quic(stream) => stream.channel_binding(),
        }
    }

    pub fn peer_fingerprint(&self) -> Option<[u8; 32]> {
        match self {
            Self::Tcp(_) => None,
            #[cfg(feature = "quic")]
            Self::Quic(stream) => stream.peer_fingerprint(),
        }
    }

    pub fn is_quic(&self) -> bool {
        !matches!(self, Self::Tcp(_))
    }

    pub fn as_tcp(&self) -> Option<&TcpStream> {
        match self {
            Self::Tcp(stream) => Some(stream),
            #[cfg(feature = "quic")]
            Self::Quic(_) => None,
        }
    }

    /// The TCP stream, or the stream back unchanged when it is QUIC.
    pub fn into_tcp(self) -> Result<TcpStream, PeerStream> {
        match self {
            Self::Tcp(stream) => Ok(stream),
            #[cfg(feature = "quic")]
            other @ Self::Quic(_) => Err(other),
        }
    }

    #[cfg(feature = "quic")]
    pub fn as_quic(&self) -> Option<&quic::QuicStream> {
        match self {
            Self::Quic(stream) => Some(stream),
            Self::Tcp(_) => None,
        }
    }
}

fn tcp_finish_and_drain(stream: &mut TcpStream, deadline: Duration) -> io::Result<()> {
    let end = Instant::now() + deadline;
    match stream.shutdown(Shutdown::Write) {
        Err(error) if error.kind() != io::ErrorKind::NotConnected => return Err(error),
        _ => {}
    }
    stream.set_nonblocking(false)?;
    let previous = stream.read_timeout()?;
    let drained = drain_until(stream, end);
    let restored = stream.set_read_timeout(previous);
    drained.and(restored)
}

fn drain_until(stream: &mut TcpStream, end: Instant) -> io::Result<()> {
    let mut buf = [0; 4096];
    loop {
        let remaining = end.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Ok(());
        }
        stream.set_read_timeout(Some(remaining))?;
        match stream.read(&mut buf) {
            Ok(0) => return Ok(()),
            Ok(_) => {}
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) => {}
            Err(error) => return Err(error),
        }
    }
}

impl Read for PeerStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Tcp(stream) => stream.read(buf),
            #[cfg(feature = "quic")]
            Self::Quic(stream) => stream.read(buf),
        }
    }
}

impl Write for PeerStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Tcp(stream) => stream.write(buf),
            #[cfg(feature = "quic")]
            Self::Quic(stream) => stream.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Tcp(stream) => stream.flush(),
            #[cfg(feature = "quic")]
            Self::Quic(stream) => stream.flush(),
        }
    }
}

impl PeerSocket for PeerStream {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        PeerStream::local_addr(self)
    }

    fn peer_addr(&self) -> io::Result<SocketAddr> {
        PeerStream::peer_addr(self)
    }

    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        PeerStream::set_read_timeout(self, timeout)
    }

    fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        PeerStream::set_write_timeout(self, timeout)
    }

    fn set_nonblocking(&self, nonblocking: bool) -> io::Result<()> {
        PeerStream::set_nonblocking(self, nonblocking)
    }

    fn set_nodelay(&self, nodelay: bool) -> io::Result<()> {
        PeerStream::set_nodelay(self, nodelay)
    }

    fn shutdown_write(&self) -> io::Result<()> {
        PeerStream::shutdown_write(self)
    }

    fn finish_and_drain(&mut self, deadline: Duration) -> io::Result<()> {
        PeerStream::finish_and_drain(self, deadline)
    }

    fn try_clone_socket(&self) -> io::Result<PeerStream> {
        self.try_clone()
    }

    fn conn_id(&self) -> Option<ConnId> {
        PeerStream::conn_id(self)
    }

    fn channel_binding(&self) -> Option<[u8; 32]> {
        PeerStream::channel_binding(self)
    }

    fn peer_fingerprint(&self) -> Option<[u8; 32]> {
        PeerStream::peer_fingerprint(self)
    }

    fn is_quic(&self) -> bool {
        PeerStream::is_quic(self)
    }

    fn cork(&self) {
        PeerStream::cork(self)
    }

    fn uncork(&self) {
        PeerStream::uncork(self)
    }
}

/// Keeps a [`PeerStream`] corked; uncorks on drop.
#[derive(Debug)]
pub struct CorkGuard<'a> {
    stream: &'a mut PeerStream,
}

impl Deref for CorkGuard<'_> {
    type Target = PeerStream;

    fn deref(&self) -> &PeerStream {
        self.stream
    }
}

impl DerefMut for CorkGuard<'_> {
    fn deref_mut(&mut self) -> &mut PeerStream {
        self.stream
    }
}

impl Drop for CorkGuard<'_> {
    fn drop(&mut self) {
        self.stream.uncork();
    }
}

/// A listening endpoint: a TCP listener or a QUIC server endpoint's stream acceptor.
#[derive(Debug)]
pub enum PeerListener {
    Tcp(TcpListener),
    #[cfg(feature = "quic")]
    Quic(quic::QuicListener),
}

impl From<TcpListener> for PeerListener {
    fn from(listener: TcpListener) -> Self {
        Self::Tcp(listener)
    }
}

#[cfg(feature = "quic")]
impl From<quic::QuicListener> for PeerListener {
    fn from(listener: quic::QuicListener) -> Self {
        Self::Quic(listener)
    }
}

impl PeerListener {
    pub fn try_clone(&self) -> io::Result<PeerListener> {
        match self {
            Self::Tcp(listener) => listener.try_clone().map(Self::Tcp),
            #[cfg(feature = "quic")]
            Self::Quic(listener) => listener.try_clone().map(Self::Quic),
        }
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        match self {
            Self::Tcp(listener) => listener.local_addr(),
            #[cfg(feature = "quic")]
            Self::Quic(listener) => listener.local_addr(),
        }
    }

    /// The next peer and its address at accept time.
    pub fn accept(&self) -> io::Result<(PeerStream, SocketAddr)> {
        match self {
            Self::Tcp(listener) => listener.accept().map(|(stream, addr)| (stream.into(), addr)),
            #[cfg(feature = "quic")]
            Self::Quic(listener) => listener.accept(),
        }
    }

    pub fn set_nonblocking(&self, nonblocking: bool) -> io::Result<()> {
        match self {
            Self::Tcp(listener) => listener.set_nonblocking(nonblocking),
            #[cfg(feature = "quic")]
            Self::Quic(listener) => listener.set_nonblocking(nonblocking),
        }
    }

    pub fn is_quic(&self) -> bool {
        !matches!(self, Self::Tcp(_))
    }

    pub fn as_tcp(&self) -> Option<&TcpListener> {
        match self {
            Self::Tcp(listener) => Some(listener),
            #[cfg(feature = "quic")]
            Self::Quic(_) => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_round_trips() {
        for policy in [TransportPolicy::Tcp, TransportPolicy::Dual, TransportPolicy::QuicOnly] {
            assert_eq!(policy.to_string().parse::<TransportPolicy>(), Ok(policy));
        }
        assert_eq!(TransportPolicy::default(), TransportPolicy::Tcp);
        assert!("quic".parse::<TransportPolicy>().is_err());
        assert!(TransportPolicy::Tcp.allows_tcp() && !TransportPolicy::Tcp.allows_quic());
        assert!(TransportPolicy::Dual.allows_tcp() && TransportPolicy::Dual.allows_quic());
        assert!(!TransportPolicy::QuicOnly.allows_tcp() && TransportPolicy::QuicOnly.require_quic());
        assert!(!TransportPolicy::Dual.require_quic());
    }

    #[test]
    fn conn_ids_are_monotonic_and_nonzero() {
        let a = ConnId::next();
        let b = ConnId::next();
        assert!(a.0 >= 1 && b > a);
    }

    #[test]
    fn join_reach_codes() {
        assert_eq!(JoinReach::from_u8(0), Some(JoinReach::Direct));
        assert_eq!(JoinReach::from_u8(1), Some(JoinReach::Punch));
        assert_eq!(JoinReach::from_u8(2), None);
        assert_eq!(JoinReach::Punch.as_u8(), 1);
    }

    #[test]
    fn fingerprint_hex_round_trips() {
        let mut fp = [0u8; 32];
        for (i, byte) in fp.iter_mut().enumerate() {
            *byte = (i as u8).wrapping_mul(37) ^ 0xA5;
        }
        let hex = format_fingerprint_hex(&fp);
        assert_eq!(hex.len(), 64);
        assert_eq!(hex, hex.to_ascii_lowercase());
        assert_eq!(parse_fingerprint_hex(&hex), Some(fp));
        assert_eq!(parse_fingerprint_hex(&hex.to_ascii_uppercase()), Some(fp));
        assert_eq!(parse_fingerprint_hex(&hex[..62]), None);
        assert_eq!(parse_fingerprint_hex(&format!("{}zz", &hex[..62])), None);
        let name = ServerTrust::Pinned { fingerprint: fp }.server_name();
        assert_eq!(name, format!("{}.{}.d2.invalid", &hex[..32], &hex[32..]));
        assert!(name.split('.').all(|label| !label.is_empty() && label.len() <= 63));
    }

    #[test]
    fn realm_ca_names_stay_out_of_the_pinned_namespace() {
        let realm = |name: &str| ServerTrust::RealmCa {
            roots_der: Vec::new(),
            server_name: name.into(),
            spki_pins: Vec::new(),
        };
        for name in ["gateway.realm.test", "d2.invalid.example", "xd2.invalid"] {
            realm(name).validate().unwrap();
        }
        for name in ["d2.invalid", "a.b.d2.invalid", " Gateway.D2.INVALID. ", "x.d2.invalid."] {
            assert_eq!(realm(name).validate().unwrap_err().kind(), io::ErrorKind::InvalidInput, "{name}");
        }
        ServerTrust::Pinned { fingerprint: [7; 32] }.validate().unwrap();
    }

    #[test]
    fn tcp_pair_finish_and_drain() {
        let (mut client, mut server) = PeerStream::test_pair().unwrap();
        assert!(!client.is_quic() && client.conn_id().is_none() && client.channel_binding().is_none());
        client.write_all(b"late bytes").unwrap();
        client.shutdown_write().unwrap();
        server.set_read_timeout(Some(Duration::from_millis(1234))).unwrap();
        server.finish_and_drain(Duration::from_secs(5)).unwrap();
        assert_eq!(server.read_timeout().unwrap(), Some(Duration::from_millis(1234)));
        let mut rest = Vec::new();
        client.read_to_end(&mut rest).unwrap();
        assert!(rest.is_empty());
    }

    #[test]
    fn tcp_drain_stops_at_deadline() {
        let (_client, mut server) = PeerStream::test_pair().unwrap();
        let start = Instant::now();
        server.finish_and_drain(Duration::from_millis(50)).unwrap();
        assert!(start.elapsed() >= Duration::from_millis(50));
        assert_eq!(server.read_timeout().unwrap(), None);
    }

    #[test]
    fn cork_guard_writes_through() {
        let (mut client, mut server) = PeerStream::test_pair().unwrap();
        {
            let mut guard = client.cork_guard();
            guard.write_all(b"abc").unwrap();
        }
        let mut buf = [0; 3];
        server.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"abc");
    }

    #[test]
    fn listener_accepts_tcp() {
        let listener = PeerListener::from(TcpListener::bind(("127.0.0.1", 0)).unwrap());
        let clone = listener.try_clone().unwrap();
        let addr = listener.local_addr().unwrap();
        let _client = TcpStream::connect(addr).unwrap();
        let (stream, peer) = clone.accept().unwrap();
        assert_eq!(stream.local_addr().unwrap(), addr);
        assert_eq!(stream.peer_addr().unwrap(), peer);
        assert!(!listener.is_quic() && listener.as_tcp().is_some());
    }
}
