#![cfg(feature = "quic")]
//! Localhost tests of the QUIC core: bridge, trust, accept pipeline, stream roles, migration and watchdog.

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use d2_transport::preface::{GsPreface, PREFACE_DEADLINE};
use d2_transport::quic::stream::TX_HIGH;
use d2_transport::quic::{
    ALPN_GATEWAY, ALPN_GS, ALPN_NODE, ALPN_PING, CHANNEL_BINDING_LABEL, ClientEndpointConfig, FIRST_STREAM_DEADLINE,
    Identity, MCP_BUSY_ERROR_CODE, PRIMARY_CLOSE_TIMEOUT, PingClient, QuicConn, QuicEndpoint, QuicListener, QuicStream,
    STREAM_ROLE_ERROR_CODE, ServerEndpointConfig, build_client_tls_config, build_client_tls_config_with_counter,
    compute_spki_sha256,
};
use d2_transport::{PeerStream, ServerTrust};
use quinn::crypto::rustls::QuicClientConfig;
use sha2::{Digest, Sha256};

const WAIT: Duration = Duration::from_secs(10);

fn addr(text: &str) -> SocketAddr {
    text.parse().unwrap()
}

fn node_identity() -> Identity {
    Identity::generate_self_signed(&["node.test".to_owned()]).unwrap()
}

fn pinned(identity: &Identity) -> ServerTrust {
    ServerTrust::Pinned { fingerprint: identity.fingerprint() }
}

fn server_with(
    identity: &Identity,
    alpns: &[&[u8]],
    tweak: impl FnOnce(&mut ServerEndpointConfig),
) -> (Arc<QuicEndpoint>, QuicListener, SocketAddr) {
    let mut config =
        ServerEndpointConfig::new(addr("127.0.0.1:0"), identity.clone(), alpns.iter().map(|a| a.to_vec()).collect());
    tweak(&mut config);
    let (endpoint, listener) = QuicEndpoint::server(config).unwrap();
    let local = endpoint.local_addr().unwrap();
    (endpoint, listener, local)
}

fn server(identity: &Identity, alpns: &[&[u8]]) -> (Arc<QuicEndpoint>, QuicListener, SocketAddr) {
    server_with(identity, alpns, |_| {})
}

fn client() -> Arc<QuicEndpoint> {
    QuicEndpoint::client(ClientEndpointConfig { bind_addr: Some(addr("127.0.0.1:0")), ..Default::default() }).unwrap()
}

/// A `d2-gs/1` connection with stream 0 open on both sides.
struct GsPair {
    _server: Arc<QuicEndpoint>,
    client: Arc<QuicEndpoint>,
    client_conn: QuicConn,
    server_conn: QuicConn,
    client_stream: QuicStream,
    server_stream: QuicStream,
}

fn gs_pair() -> GsPair {
    let identity = node_identity();
    let (server, listener, server_addr) = server(&identity, &[ALPN_GS]);
    let client = client();
    let client_conn = client.connect(server_addr, ALPN_GS, &pinned(&identity), None).unwrap();
    let mut client_stream = client_conn.open_bi().unwrap();
    client_stream.write_all(b"hi").unwrap();
    let server_conn = listener.accept_conn().unwrap();
    let mut server_stream = server_conn.accept_bi().unwrap();
    let mut hi = [0; 2];
    server_stream.read_exact(&mut hi).unwrap();
    assert_eq!(&hi, b"hi");
    GsPair { _server: server, client, client_conn, server_conn, client_stream, server_stream }
}

fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

fn read_all(stream: &mut QuicStream) -> Vec<u8> {
    let mut out = Vec::new();
    stream.read_to_end(&mut out).unwrap();
    out
}

/// Runs `f` on a thread and fails the test instead of hanging when it does not finish within `limit`.
fn within<T: Send + 'static>(limit: Duration, f: impl FnOnce() -> T + Send + 'static) -> T {
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        let _ = sender.send(f());
    });
    receiver.recv_timeout(limit).expect("operation deadlocked or took too long")
}

#[test]
fn exporter_parity_with_d2_realm_tls() {
    assert_eq!(CHANNEL_BINDING_LABEL, b"EXPORTER-Channel-Binding");

    let identity = d2_realm_tls::EphemeralServerIdentity::generate("localhost").unwrap();
    let server_config =
        d2_realm_tls::build_tls_server_config(vec![identity.cert_der.clone()], identity.private_key_der()).unwrap();
    let client_config =
        d2_realm_tls::build_tls_client_config(std::slice::from_ref(&identity.cert_der), &[b"d2-realm-proof/1"])
            .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let tcp_addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        let mut conn = rustls::ServerConnection::new(server_config).unwrap();
        let mut tls = rustls::Stream::new(&mut conn, &mut socket);
        let mut ping = [0; 4];
        tls.read_exact(&mut ping).unwrap();
        tls.write_all(b"PONG").unwrap();
        tls.flush().unwrap();
        let none = d2_realm_tls::export_server_channel_binding(&conn).unwrap();
        let empty = conn.export_keying_material([0u8; 32], CHANNEL_BINDING_LABEL, Some(b"")).unwrap();
        (none, empty)
    });
    let mut socket = TcpStream::connect(tcp_addr).unwrap();
    let mut conn =
        rustls::ClientConnection::new(client_config, d2_realm_tls::server_name("localhost").unwrap()).unwrap();
    let mut tls = rustls::Stream::new(&mut conn, &mut socket);
    tls.write_all(b"PING").unwrap();
    tls.flush().unwrap();
    let mut pong = [0; 4];
    tls.read_exact(&mut pong).unwrap();
    let client_none = d2_realm_tls::export_client_channel_binding(&conn).unwrap();
    let client_empty = conn.export_keying_material([0u8; 32], CHANNEL_BINDING_LABEL, Some(b"")).unwrap();
    let (server_none, server_empty) = server.join().unwrap();
    assert_eq!(client_none, client_empty, "None and empty context must agree (RFC 8446 7.5)");
    assert_eq!(server_none, server_empty);
    assert_eq!(client_none, server_none);

    let pair = gs_pair();
    let client_binding = pair.client_conn.channel_binding().unwrap();
    assert_eq!(client_binding, pair.server_conn.channel_binding().unwrap());
    assert_eq!(pair.client_stream.channel_binding(), Some(client_binding));
    assert_eq!(pair.server_stream.channel_binding(), Some(client_binding));
    assert_ne!(client_binding, [0; 32]);
}

#[test]
fn zero_rtt_and_resumption_strictly_off() {
    let identity = node_identity();
    let (_server, listener, server_addr) = server(&identity, &[ALPN_GS]);
    let trust = pinned(&identity);

    let client = client();
    for _ in 0..2 {
        let conn = client.connect(server_addr, ALPN_GS, &trust, None).unwrap();
        assert_eq!(conn.alpn().as_deref(), Some(ALPN_GS));
        conn.open_bi().unwrap().write_all(b"x").unwrap();
        drop(listener.accept_conn().unwrap());
        conn.close(0, b"");
    }
    assert_eq!(client.cert_verifications(), 2, "the second dial must run a full handshake");

    let counter = Arc::new(AtomicUsize::new(0));
    let tls = build_client_tls_config_with_counter(&trust, ALPN_GS, Some(Arc::clone(&counter))).unwrap();
    let config = quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls).unwrap()));
    let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(1).enable_all().build().unwrap();
    runtime.block_on(async {
        let endpoint = quinn::Endpoint::client(addr("127.0.0.1:0")).unwrap();
        let name = trust.server_name();
        for _ in 0..2 {
            let connecting = endpoint.connect_with(config.clone(), server_addr, &name).unwrap();
            let connecting = match connecting.into_0rtt() {
                Ok(_) => panic!("0-RTT must never be available"),
                Err(connecting) => connecting,
            };
            let conn = connecting.await.unwrap();
            let data = conn.handshake_data().unwrap().downcast::<quinn::crypto::rustls::HandshakeData>().unwrap();
            assert_eq!(data.protocol.as_deref(), Some(ALPN_GS));
            conn.close(0u32.into(), b"");
        }
        endpoint.wait_idle().await;
    });
    assert_eq!(counter.load(Ordering::Relaxed), 2);
}

#[test]
fn bridge_read_timeout_and_backpressure() {
    let mut pair = gs_pair();

    pair.server_stream.set_read_timeout(Some(Duration::from_millis(100))).unwrap();
    let start = Instant::now();
    let error = pair.server_stream.read(&mut [0; 8]).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    assert!(start.elapsed() >= Duration::from_millis(100) && start.elapsed() < Duration::from_secs(2));
    pair.server_stream.set_nonblocking(true).unwrap();
    assert_eq!(pair.server_stream.read(&mut [0; 8]).unwrap_err().kind(), io::ErrorKind::WouldBlock);
    pair.server_stream.set_nonblocking(false).unwrap();
    assert_eq!(
        pair.server_stream.set_read_timeout(Some(Duration::ZERO)).unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );

    // Short writes and blocking backpressure while the peer does not read; offsets survive.
    let data = pattern(4 * 1024 * 1024);
    let first = pair.client_stream.write(&data).unwrap();
    assert!(first > 0 && first <= TX_HIGH, "a write accepts at most TX_HIGH bytes, got {first}");
    pair.client_stream.set_write_timeout(Some(Duration::from_millis(300))).unwrap();
    let mut offset = first;
    let timed_out = loop {
        match pair.client_stream.write(&data[offset..]) {
            Ok(n) => offset += n,
            Err(error) => break error,
        }
    };
    assert_eq!(timed_out.kind(), io::ErrorKind::TimedOut);
    assert!(offset < data.len(), "flow control must push back before 4 MiB");
    let mut server_stream = pair.server_stream.try_clone().unwrap();
    let expected = data.clone();
    let reader = thread::spawn(move || {
        let mut got = vec![0; expected.len()];
        server_stream.set_read_timeout(None).unwrap();
        server_stream.read_exact(&mut got).unwrap();
        assert!(got == expected, "bytes must arrive intact and in order");
    });
    pair.client_stream.set_write_timeout(None).unwrap();
    pair.client_stream.write_all(&data[offset..]).unwrap();
    pair.client_stream.flush().unwrap();
    reader.join().unwrap();

    // Corked bytes stay local until uncork or flush.
    pair.client_stream.cork();
    pair.client_stream.write_all(b"corked").unwrap();
    pair.server_stream.set_read_timeout(Some(Duration::from_millis(200))).unwrap();
    assert_eq!(pair.server_stream.read(&mut [0; 6]).unwrap_err().kind(), io::ErrorKind::TimedOut);
    pair.client_stream.uncork();
    pair.server_stream.set_read_timeout(Some(WAIT)).unwrap();
    let mut corked = [0; 6];
    pair.server_stream.read_exact(&mut corked).unwrap();
    assert_eq!(&corked, b"corked");

    // Cork + blocking write past TX_HIGH + blocking flush never deadlocks.
    let big = pattern(512 * 1024);
    let mut server_stream = pair.server_stream.try_clone().unwrap();
    let expected = big.clone();
    let reader = thread::spawn(move || {
        let mut got = vec![0; expected.len() + 5];
        server_stream.read_exact(&mut got).unwrap();
        assert!(got[..expected.len()] == expected[..] && &got[expected.len()..] == b"flush");
    });
    let mut writer = pair.client_stream.try_clone().unwrap();
    within(WAIT, move || {
        writer.cork();
        writer.write_all(&big).unwrap();
        writer.write_all(b"flush").unwrap();
        writer.flush().unwrap();
        assert_eq!(writer.pending_write_bytes(), 0);
        writer.uncork();
    });
    reader.join().unwrap();

    // Uncork runs on panic unwind through the cork guard.
    let mut peer = PeerStream::Quic(pair.client_stream.try_clone().unwrap());
    let unwound = catch_unwind(AssertUnwindSafe(|| {
        let mut guard = peer.cork_guard();
        guard.write_all(b"x").unwrap();
        panic!("job failed mid-write");
    }));
    assert!(unwound.is_err());
    assert!(!pair.client_stream.is_corked());
    let mut x = [0; 1];
    pair.server_stream.read_exact(&mut x).unwrap();

    // finish_and_drain waits for the peer's acknowledgement, then drains to EOF.
    let tail = pattern(200 * 1024);
    pair.client_stream.write_all(&tail).unwrap();
    pair.client_stream.set_read_timeout(Some(Duration::from_millis(1234))).unwrap();
    let mut server_stream = pair.server_stream.try_clone().unwrap();
    let server = thread::spawn(move || {
        let got = read_all(&mut server_stream);
        server_stream.write_all(b"late").unwrap();
        server_stream.shutdown_write().unwrap();
        got.len()
    });
    let start = Instant::now();
    pair.client_stream.finish_and_drain(Duration::from_secs(5)).unwrap();
    assert!(start.elapsed() < Duration::from_secs(5), "drain must end at the peer's FIN, not the deadline");
    assert_eq!(server.join().unwrap(), tail.len());
    assert_eq!(pair.client_stream.pending_write_bytes(), 0);
    assert_eq!(pair.client_stream.read_timeout().unwrap(), Some(Duration::from_millis(1234)));
    assert_eq!(pair.client_stream.read(&mut [0; 4]).unwrap(), 0);

    // Closing the connection wakes every blocked reader and writer.
    let mut pair = gs_pair();
    let mut blocked_reader = pair.client_stream.try_clone().unwrap();
    let read = thread::spawn(move || blocked_reader.read(&mut [0; 4]));
    let mut blocked_writer = pair.client_stream.try_clone().unwrap();
    let write = thread::spawn(move || blocked_writer.write_all(&pattern(8 * 1024 * 1024)));
    pair.server_stream.set_read_timeout(Some(WAIT)).unwrap();
    pair.server_stream.read_exact(&mut [0; 1024]).unwrap();
    pair.client_conn.close(7, b"bye");
    let (read, write) = within(WAIT, move || (read.join().unwrap(), write.join().unwrap()));
    assert!(read.is_err());
    assert!(write.is_err());
    assert!(pair.client_conn.is_closed());
    drop(pair.client);
}

#[test]
fn gs_preface_non_deadlock_and_timeout() {
    let identity = node_identity();
    let (server, listener, server_addr) = server(&identity, &[ALPN_GS]);
    let trust = pinned(&identity);
    let client = client();

    let silent = client.connect(server_addr, ALPN_GS, &trust, None).unwrap();
    let mut silent_stream = silent.open_bi().unwrap();
    let silent_since = Instant::now();

    let good = client.connect(server_addr, ALPN_GS, &trust, None).unwrap();
    let mut good_stream = good.open_bi().unwrap();
    let preface = GsPreface::with_ticket(b"ticket".to_vec());
    preface.write_to(&mut good_stream).unwrap();
    let (mut peer, peer_addr) = within(WAIT, {
        let listener = listener.try_clone().unwrap();
        move || listener.accept().unwrap()
    });
    assert_eq!(peer_addr, client.local_addr().unwrap());
    assert_eq!(GsPreface::read_from_stream(&mut peer, PREFACE_DEADLINE).unwrap(), preface);
    peer.write_all(&[0xAF]).unwrap();
    let mut greeting = [0; 1];
    good_stream.read_exact(&mut greeting).unwrap();
    assert_eq!(greeting, [0xAF]);

    let bad = client.connect(server_addr, ALPN_GS, &trust, None).unwrap();
    let mut bad_stream = bad.open_bi().unwrap();
    bad_stream.write_all(b"XXXX\x01\x00\x02\x00\x00\x00").unwrap();
    let (mut peer, _) = listener.accept().unwrap();
    assert_eq!(
        GsPreface::read_from_stream(&mut peer, PREFACE_DEADLINE).unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );

    let partial = client.connect(server_addr, ALPN_GS, &trust, None).unwrap();
    let mut partial_stream = partial.open_bi().unwrap();
    partial_stream.write_all(&GsPreface::empty().encode().unwrap()[..6]).unwrap();
    let (mut peer, _) = listener.accept().unwrap();
    let start = Instant::now();
    let error = GsPreface::read_from_stream(&mut peer, Duration::from_millis(300)).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    assert!(start.elapsed() >= Duration::from_millis(300));

    // The silent client never reached the listener and is closed at the first-stream deadline.
    silent_stream.set_read_timeout(Some(FIRST_STREAM_DEADLINE * 3)).unwrap();
    let error = silent_stream.read(&mut [0; 1]).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted, "{error}");
    assert!(silent_since.elapsed() >= FIRST_STREAM_DEADLINE - Duration::from_millis(500));
    assert!(silent.is_closed());
    listener.set_nonblocking(true).unwrap();
    assert_eq!(listener.accept().unwrap_err().kind(), io::ErrorKind::WouldBlock);
    drop(server);
}

#[test]
fn gateway_stream_roles_mcp_reopen_and_busy() {
    let identity = node_identity();
    let (_server, listener, server_addr) = server_with(&identity, &[ALPN_GATEWAY], |config| {
        assert!(config.enforce_gateway_stream_roles, "gateway stream roles are enforced by default");
        assert_eq!(config.primary_close_timeout, PRIMARY_CLOSE_TIMEOUT);
    });
    let trust = pinned(&identity);
    let client = client();
    let conn = client.connect(server_addr, ALPN_GATEWAY, &trust, None).unwrap();

    let mut bncs = conn.open_bi().unwrap();
    bncs.write_all(&[0x01]).unwrap();
    let server_conn = listener.accept_conn().unwrap();
    let mut server_bncs = server_conn.accept_bi().unwrap();
    assert_eq!(server_bncs.stream_id(), 0);
    let mut byte = [0; 1];
    server_bncs.read_exact(&mut byte).unwrap();

    let mcp_round = |payload: &[u8], keep: bool| {
        let mut mcp = conn.open_bi().unwrap();
        mcp.write_all(payload).unwrap();
        mcp.shutdown_write().unwrap();
        let mut server_mcp = server_conn.accept_bi().unwrap();
        assert_eq!(read_all(&mut server_mcp), payload);
        server_mcp.write_all(b"reply").unwrap();
        let id = server_mcp.stream_id();
        if keep {
            server_mcp.shutdown_write().unwrap();
        }
        let kept = keep.then_some(server_mcp);
        assert_eq!(read_all(&mut mcp), b"reply");
        (id, kept)
    };

    let (id, _) = mcp_round(b"m4", false);
    assert_eq!(id, 4);
    let (id, held) = mcp_round(b"m8", true);
    assert_eq!(id, 8, "MCP re-opens on the next stream after the previous one closed");

    // A second MCP while stream 8 is still held by the server is reset with MCP_BUSY; nothing else dies.
    let mut busy = conn.open_bi().unwrap();
    busy.write_all(b"m12").unwrap();
    busy.set_read_timeout(Some(WAIT)).unwrap();
    let error = busy.read(&mut [0; 4]).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::ConnectionReset, "{error}");
    assert_eq!(busy.peer_error_code(), Some(u64::from(MCP_BUSY_ERROR_CODE)));
    bncs.write_all(&[0x02]).unwrap();
    server_bncs.read_exact(&mut byte).unwrap();
    assert_eq!(byte, [0x02]);
    assert!(!conn.is_closed());

    drop(held);
    let (id, _) = mcp_round(b"m16", false);
    assert_eq!(id, 16);

    // Gateway connections grant no unidirectional credit, so a uni stream cannot even be opened.
    let tls = build_client_tls_config(&trust, ALPN_GATEWAY).unwrap();
    let config = quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls).unwrap()));
    let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(1).enable_all().build().unwrap();
    runtime.block_on(async {
        let endpoint = quinn::Endpoint::client(addr("127.0.0.1:0")).unwrap();
        let raw = endpoint.connect_with(config, server_addr, &trust.server_name()).unwrap().await.unwrap();
        let open = tokio::time::timeout(Duration::from_millis(300), raw.open_uni()).await;
        assert!(open.is_err(), "uni stream credit must be zero on d2-gateway/1");
        assert!(raw.close_reason().is_none());
        raw.close(0u32.into(), b"");
    });

    // Ending BNCS (stream 0) closes the whole connection.
    drop(server_bncs);
    bncs.set_read_timeout(Some(WAIT)).unwrap();
    assert_eq!(bncs.read(&mut byte).unwrap(), 0);
    let closed = within(WAIT, {
        let conn = conn.clone();
        move || conn.accept_bi().unwrap_err()
    });
    assert_eq!(closed.kind(), io::ErrorKind::ConnectionAborted, "{closed}");
}

#[test]
fn single_stream_roles_reject_second_bidi_stream() {
    let identity = node_identity();
    let (_server, listener, server_addr) = server(&identity, &[ALPN_GS, ALPN_NODE]);
    let trust = pinned(&identity);
    let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(1).enable_all().build().unwrap();
    for alpn in [ALPN_GS, ALPN_NODE] {
        let tls = build_client_tls_config(&trust, alpn).unwrap();
        let config = quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls).unwrap()));
        let (_endpoint, raw, _first) = runtime.block_on(async {
            let endpoint = quinn::Endpoint::client(addr("127.0.0.1:0")).unwrap();
            let raw = endpoint.connect_with(config, server_addr, &trust.server_name()).unwrap().await.unwrap();
            let mut first = raw.open_bi().await.unwrap();
            first.0.write_all(b"first").await.unwrap();
            (endpoint, raw, first)
        });
        let server_conn = listener.accept_conn().unwrap();
        let mut stream = server_conn.accept_bi().unwrap();
        assert_eq!(stream.stream_id(), 0);
        stream.read_exact(&mut [0; 5]).unwrap();

        // The initial credit still allows stream 4; the accept loop rejects it and closes the connection.
        let closed = runtime.block_on(async {
            let (mut send, _recv) = raw.open_bi().await.unwrap();
            assert_eq!(u64::from(send.id()), 4);
            let _ = send.write_all(b"second").await;
            tokio::time::timeout(WAIT, raw.closed()).await.expect("the connection must close")
        });
        match closed {
            quinn::ConnectionError::ApplicationClosed(close) => {
                assert_eq!(close.error_code, quinn::VarInt::from_u32(STREAM_ROLE_ERROR_CODE));
            }
            other => panic!("unexpected close on {}: {other}", String::from_utf8_lossy(alpn)),
        }
        let rejected = within(WAIT, {
            let server_conn = server_conn.clone();
            move || server_conn.accept_bi().map(|stream| stream.stream_id())
        });
        assert!(rejected.is_err(), "stream 4 must never reach the server: {rejected:?}");
        assert!(server_conn.is_closed());
    }

    // Production GS path: `listener.accept()` drops its temporary `QuicConn`, yet stream 4 must still be rejected.
    let tls = build_client_tls_config(&trust, ALPN_GS).unwrap();
    let config = quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls).unwrap()));
    let (_endpoint, raw, _first) = runtime.block_on(async {
        let endpoint = quinn::Endpoint::client(addr("127.0.0.1:0")).unwrap();
        let raw = endpoint.connect_with(config, server_addr, &trust.server_name()).unwrap().await.unwrap();
        let mut first = raw.open_bi().await.unwrap();
        first.0.write_all(b"first").await.unwrap();
        (endpoint, raw, first)
    });
    let (mut accepted_stream, _) = listener.accept().unwrap();
    accepted_stream.read_exact(&mut [0; 5]).unwrap();
    let closed = runtime.block_on(async {
        let (mut send, _recv) = raw.open_bi().await.unwrap();
        assert_eq!(u64::from(send.id()), 4);
        let _ = send.write_all(b"second").await;
        tokio::time::timeout(WAIT, raw.closed()).await.expect("connection must close even after listener.accept()")
    });
    match closed {
        quinn::ConnectionError::ApplicationClosed(close) => {
            assert_eq!(close.error_code, quinn::VarInt::from_u32(STREAM_ROLE_ERROR_CODE));
        }
        other => panic!("unexpected close after listener.accept(): {other}"),
    }

    // Dropping the accepted single-stream handle closes the connection even while the peer stays active.
    let (_ep2, raw2, _first2) = runtime.block_on(async {
        let tls = build_client_tls_config(&trust, ALPN_GS).unwrap();
        let mut transport = quinn::TransportConfig::default();
        transport.keep_alive_interval(Some(Duration::from_millis(50)));
        let mut config = quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls).unwrap()));
        config.transport_config(Arc::new(transport));
        let endpoint = quinn::Endpoint::client(addr("127.0.0.1:0")).unwrap();
        let raw = endpoint.connect_with(config, server_addr, &trust.server_name()).unwrap().await.unwrap();
        let mut first = raw.open_bi().await.unwrap();
        first.0.write_all(b"alive").await.unwrap();
        (endpoint, raw, first)
    });
    let (mut accepted_stream2, _) = listener.accept().unwrap();
    accepted_stream2.read_exact(&mut [0; 5]).unwrap();
    drop(accepted_stream2);
    let closed2 = runtime.block_on(async {
        tokio::time::timeout(WAIT, raw2.closed())
            .await
            .expect("dropping the accepted GS stream must close the connection even while peer sends keepalives")
    });
    assert!(
        matches!(closed2, quinn::ConnectionError::ApplicationClosed(_)),
        "expected clean application close after GS stream drop, got: {closed2}"
    );
}

#[test]
fn gateway_bncs_drop_closes_connection_despite_stalled_flush() {
    let timeout = Duration::from_millis(500);
    let identity = node_identity();
    let (_server, listener, server_addr) =
        server_with(&identity, &[ALPN_GATEWAY], |config| config.primary_close_timeout = timeout);
    let client = client();
    let conn = client.connect(server_addr, ALPN_GATEWAY, &pinned(&identity), None).unwrap();
    let mut bncs = conn.open_bi().unwrap();
    bncs.write_all(&[0x01]).unwrap();
    let server_conn = listener.accept_conn().unwrap();
    let mut server_bncs = server_conn.accept_bi().unwrap();
    server_bncs.read_exact(&mut [0; 1]).unwrap();

    // The client never reads, so its stream credit runs out and the server's writer stalls mid-flush.
    let data = pattern(8 * 1024 * 1024);
    server_bncs.set_write_timeout(Some(Duration::from_millis(300))).unwrap();
    let mut sent = 0;
    let error = loop {
        match server_bncs.write(&data[sent..]) {
            Ok(n) => sent += n,
            Err(error) => break error,
        }
    };
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    assert!(sent < data.len() && server_bncs.pending_write_bytes() > 0, "the flush must be stalled");

    let start = Instant::now();
    drop(server_bncs);
    let closed = within(WAIT, {
        let conn = conn.clone();
        move || conn.accept_bi().unwrap_err()
    });
    let elapsed = start.elapsed();
    assert_eq!(closed.kind(), io::ErrorKind::ConnectionAborted, "{closed}");
    assert!(elapsed >= timeout - Duration::from_millis(100), "a stalled flush cannot end gracefully: {elapsed:?}");
    assert!(elapsed < timeout + Duration::from_secs(3), "teardown must be bounded: {elapsed:?}");
    assert!(server_conn.is_closed());
    drop(bncs);
}

#[test]
fn new_token_shared_store_skips_retry_then_pays_on_ip_change() {
    let identity = node_identity();
    let (server, listener, server_addr) = server(&identity, &[ALPN_GS]);
    let trust = pinned(&identity);
    let client = client();

    let round_trip = || {
        let conn = client.connect(server_addr, ALPN_GS, &trust, None).unwrap();
        let mut stream = conn.open_bi().unwrap();
        stream.write_all(b"ping").unwrap();
        let server_conn = listener.accept_conn().unwrap();
        let mut server_stream = server_conn.accept_bi().unwrap();
        server_stream.read_exact(&mut [0; 4]).unwrap();
        server_stream.write_all(b"pong").unwrap();
        stream.read_exact(&mut [0; 4]).unwrap();
        let tokens = conn.stats().frame_rx.new_token;
        conn.close(0, b"");
        tokens
    };

    assert!(round_trip() >= 1, "the server sends NEW_TOKEN once the path is validated");
    assert_eq!(server.server_stats().retries, 1, "the first dial pays Retry");
    round_trip();
    assert_eq!(server.server_stats().retries, 1, "the shared token store skips Retry");
    if UdpSocket::bind("127.0.0.2:0").is_ok() {
        client.rebind(Some(addr("127.0.0.2:0"))).unwrap();
        round_trip();
        assert_eq!(server.server_stats().retries, 2, "a token from another address does not validate");
    }
}

#[test]
fn trust_realm_ca_spki_pins_and_pinned_node() {
    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, KeyUsagePurpose, PublicKeyData};

    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    ca_params.distinguished_name.push(DnType::CommonName, "Test Realm Root");
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let issuer = Issuer::new(ca_params, ca_key);
    let leaf_key = KeyPair::generate().unwrap();
    let leaf =
        CertificateParams::new(vec!["gateway.realm.test".to_owned()]).unwrap().signed_by(&leaf_key, &issuer).unwrap();
    let gateway_identity =
        Identity::from_der(vec![leaf.der().to_vec(), ca_cert.der().to_vec()], leaf_key.serialize_der()).unwrap();
    let spki = compute_spki_sha256(leaf.der()).unwrap();
    assert_eq!(spki, <[u8; 32]>::from(Sha256::digest(leaf_key.subject_public_key_info())));

    let (_gateway, _gateway_listener, gateway_addr) = server(&gateway_identity, &[ALPN_GATEWAY]);
    let client = client();
    let realm = |name: &str, pins: Vec<[u8; 32]>| ServerTrust::RealmCa {
        roots_der: vec![ca_cert.der().to_vec()],
        server_name: name.to_owned(),
        spki_pins: pins,
    };
    let dial = |trust: ServerTrust| client.connect(gateway_addr, ALPN_GATEWAY, &trust, None);

    let conn = dial(realm("gateway.realm.test", Vec::new())).unwrap();
    assert_eq!(conn.peer_fingerprint(), Some(gateway_identity.fingerprint()));
    assert_eq!(dial(realm("other.realm.test", Vec::new())).unwrap_err().kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(dial(realm("gateway.realm.test", vec![[7; 32]])).unwrap_err().kind(), io::ErrorKind::PermissionDenied);
    dial(realm("gateway.realm.test", vec![[7; 32], spki])).unwrap();

    let node = node_identity();
    let (_node, _node_listener, node_addr) = server(&node, &[ALPN_GS]);
    let conn = client.connect(node_addr, ALPN_GS, &pinned(&node), None).unwrap();
    assert_eq!(conn.peer_fingerprint(), Some(node.fingerprint()));
    let mut wrong = node.fingerprint();
    wrong[0] ^= 1;
    let error = client.connect(node_addr, ALPN_GS, &ServerTrust::Pinned { fingerprint: wrong }, None).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    assert_ne!(node.fingerprint(), gateway_identity.fingerprint());
}

#[test]
fn same_family_migration_port_and_addr_and_cross_family_drop() {
    let identity = node_identity();
    let (server, listener, server_addr) = server(&identity, &[ALPN_GS]);
    let trust = pinned(&identity);
    let client = client();
    let conn = client.connect(server_addr, ALPN_GS, &trust, None).unwrap();
    let mut stream = conn.open_bi().unwrap();
    stream.write_all(b"one").unwrap();
    let server_conn = listener.accept_conn().unwrap();
    let mut server_stream = server_conn.accept_bi().unwrap();
    server_stream.set_read_timeout(Some(WAIT)).unwrap();
    server_stream.read_exact(&mut [0; 3]).unwrap();
    let (client_id, server_id) = (stream.conn_id(), server_stream.conn_id());
    let admitted = server.server_stats().gate_admitted;
    let before = server_conn.remote_address();

    let mut migrate = |target: &str| {
        let data = pattern(300 * 1024);
        stream.write_all(&data).unwrap();
        let local = client.rebind(Some(addr(target))).unwrap();
        stream.write_all(b"after").unwrap();
        let mut got = vec![0; data.len() + 5];
        server_stream.read_exact(&mut got).unwrap();
        assert!(got[..data.len()] == data[..] && &got[data.len()..] == b"after");
        server_stream.write_all(b"ack").unwrap();
        stream.read_exact(&mut [0; 3]).unwrap();
        assert_eq!(server_conn.remote_address(), local, "the server follows the migrated client");
        assert_eq!((stream.conn_id(), server_stream.conn_id()), (client_id, server_id));
    };
    migrate("127.0.0.1:0");
    assert_ne!(server_conn.remote_address(), before);
    if UdpSocket::bind("127.0.0.2:0").is_ok() {
        migrate("127.0.0.2:0");
    }
    assert_eq!(server.server_stats().gate_admitted, admitted, "migration never re-enters the address gate");
    assert!(!conn.is_closed() && !server_conn.is_closed());

    if UdpSocket::bind("[::1]:0").is_ok() {
        client.set_watchdog_timing_for_test(Duration::from_secs(1), None, false);
        client.rebind(Some(addr("[::1]:0"))).unwrap();
        stream.write_all(b"lost").unwrap();
        server_stream.set_read_timeout(Some(Duration::from_millis(700))).unwrap();
        assert_eq!(server_stream.read(&mut [0; 4]).unwrap_err().kind(), io::ErrorKind::TimedOut);
        conn.close(0, b"no path");
        stream.set_read_timeout(Some(WAIT)).unwrap();
        assert!(stream.read(&mut [0; 4]).is_err(), "the dropped connection fails fast, never hangs");
        client.rebind(Some(addr("127.0.0.1:0"))).unwrap();
        let rejoined = client.connect(server_addr, ALPN_GS, &trust, None).unwrap();
        assert_ne!(rejoined.conn_id(), conn.conn_id());
    }
}

#[test]
fn watchdog_injected_send_error_and_single_stall_isolation() {
    let pair = gs_pair();
    let GsPair { client, client_conn, mut client_stream, mut server_stream, .. } = pair;
    client.set_watchdog_timing_for_test(Duration::from_millis(100), None, true);
    let port = client.local_addr().unwrap().port();
    client.socket().inject_send_error_for_test();
    client_stream.write_all(b"after").unwrap();
    let stats = client.wait_watchdog(WAIT, |stats| stats.rebinds >= 1);
    assert_eq!(stats.rebinds, 1);
    assert!(stats.send_errors >= 1);
    assert_ne!(client.local_addr().unwrap().port(), port);
    server_stream.set_read_timeout(Some(WAIT)).unwrap();
    let mut after = [0; 5];
    server_stream.read_exact(&mut after).unwrap();
    assert_eq!(&after, b"after");
    assert!(!client_conn.is_closed());

    let (id_a, id_b) = (node_identity(), node_identity());
    let (server_a, listener_a, addr_a) = server(&id_a, &[ALPN_GS]);
    let (server_b, listener_b, addr_b) = server(&id_b, &[ALPN_GS]);
    let client = self::client();
    client.set_watchdog_timing_for_test(Duration::from_millis(50), Some(Duration::from_millis(300)), true);
    let open = |server_addr, identity: &Identity, listener: &QuicListener| {
        let conn = client.connect(server_addr, ALPN_GS, &pinned(identity), None).unwrap();
        let mut stream = conn.open_bi().unwrap();
        stream.write_all(b"x").unwrap();
        let (mut peer, _) = listener.accept().unwrap();
        peer.read_exact(&mut [0; 1]).unwrap();
        (conn, stream, peer)
    };
    let (_conn_a, mut stream_a, _peer_a) = open(addr_a, &id_a, &listener_a);
    let (_conn_b, mut stream_b, _peer_b) = open(addr_b, &id_b, &listener_b);
    let settled = client.wait_watchdog(WAIT, |stats| stats.tracked == 2 && stats.stalled == 0);
    assert_eq!((settled.tracked, settled.stalled), (2, 0));

    server_b.socket().set_drop_sends_for_test(true);
    stream_b.write_all(b"unanswered").unwrap();
    let stats = client.wait_watchdog(WAIT, |stats| stats.stalled >= 1);
    assert_eq!((stats.tracked, stats.stalled, stats.rebinds), (2, 1, 0));
    let ticks = stats.ticks;
    let stats = client.wait_watchdog(WAIT, |stats| stats.ticks >= ticks + 10);
    assert_eq!(stats.rebinds, 0, "one stalled connection among two never rebinds");

    server_a.socket().set_drop_sends_for_test(true);
    stream_a.write_all(b"unanswered").unwrap();
    let stats = client.wait_watchdog(WAIT, |stats| stats.rebinds >= 1);
    assert!(stats.rebinds >= 1, "every tracked connection stalled: rebind");
    assert!(client.is_healthy() && stats.fatal_error.is_none());
}

#[test]
fn watchdog_failed_rebind_and_driver_exit_are_fatal_until_recreate() {
    let identity = node_identity();
    let (_server, listener, server_addr) = server(&identity, &[ALPN_GS]);
    let trust = pinned(&identity);
    let dial = |endpoint: &QuicEndpoint| -> io::Result<(QuicConn, QuicStream)> {
        let conn = endpoint.connect(server_addr, ALPN_GS, &trust, None)?;
        let mut stream = conn.open_bi()?;
        stream.write_all(b"fresh")?;
        let (mut peer, _) = listener.accept()?;
        let mut got = [0; 5];
        peer.read_exact(&mut got)?;
        assert_eq!(&got, b"fresh");
        Ok((conn, stream))
    };

    let client = client();
    let (_conn, mut stream) = dial(&client).unwrap();
    assert!(client.is_healthy());
    client.set_watchdog_timing_for_test(Duration::from_millis(100), None, true);
    client.inject_rebind_failure_for_test();
    client.socket().inject_send_error_for_test();
    stream.write_all(b"x").unwrap();
    let stats = client.wait_watchdog(WAIT, |stats| stats.fatal_error.is_some());
    assert_eq!((stats.rebinds, stats.rebind_failures), (0, 1));
    assert!(stats.fatal_error.as_deref().is_some_and(|error| error.contains("rebind failed")), "{stats:?}");
    assert!(!client.is_healthy());
    assert_eq!(client.fatal_error(), stats.fatal_error);
    let fresh = client.recreate().unwrap();
    assert!(fresh.is_healthy());
    dial(&fresh).unwrap();
    assert!(!client.is_healthy(), "the fatal error stays on the old endpoint");

    let client = self::client();
    let (_conn, _stream) = dial(&client).unwrap();
    client.inject_fatal_driver_exit_for_test().unwrap();
    let stats = client.wait_watchdog(WAIT, |stats| stats.fatal_error.is_some());
    assert!(stats.fatal_error.as_deref().is_some_and(|error| error.contains("driver stopped")), "{stats:?}");
    assert_eq!(stats.rebind_failures, 0);
    assert!(!client.is_healthy());
    assert!(client.ping(server_addr, &trust, Duration::from_millis(500)).is_err(), "a stopped driver reaches nothing");
    let fresh = client.recreate().unwrap();
    dial(&fresh).unwrap();
}

#[test]
fn ping_rtt_and_node_window_promotion() {
    let identity = node_identity();
    let (server, listener, server_addr) = server(&identity, &[ALPN_GS, ALPN_NODE, ALPN_PING]);
    let trust = pinned(&identity);
    let client = client();

    let rtt = client.ping(server_addr, &trust, Duration::from_secs(2)).unwrap();
    assert!(rtt > Duration::ZERO && rtt < Duration::from_secs(1), "{rtt:?}");
    assert_eq!(server.server_stats().pings, 1);

    let silent = UdpSocket::bind("127.0.0.1:0").unwrap();
    let silent_addr = silent.local_addr().unwrap();
    let results = PingClient::new(Arc::clone(&client)).unwrap().ping_all(
        &[server_addr, silent_addr],
        &trust,
        Duration::from_millis(500),
    );
    assert!(results[0].is_ok());
    assert_eq!(results[1].as_ref().unwrap_err().kind(), io::ErrorKind::TimedOut);
    assert_eq!(server.server_stats().pings, 2);

    let conn = client.connect_candidates(&[silent_addr, server_addr], ALPN_GS, &trust).unwrap();
    assert_eq!(conn.remote_address(), server_addr);
    assert_eq!(server.server_stats().pings, 3, "candidates are pinged before the dial");
    conn.open_bi().unwrap().write_all(b"g").unwrap();
    let gs_conn = listener.accept_conn().unwrap();
    assert_eq!(gs_conn.promote_authenticated_node().unwrap_err().kind(), io::ErrorKind::InvalidInput);

    let node = client.connect(server_addr, ALPN_NODE, &trust, None).unwrap();
    let mut stream = node.open_bi().unwrap();
    stream.write_all(b"n").unwrap();
    let node_conn = listener.accept_conn().unwrap();
    assert_eq!(node_conn.alpn().as_deref(), Some(ALPN_NODE));
    let mut server_stream = node_conn.accept_bi().unwrap();
    server_stream.read_exact(&mut [0; 1]).unwrap();

    let data = pattern(4 * 1024 * 1024);
    let mut sent = 0;
    let mut fill = |timeout: Duration| {
        stream.set_write_timeout(Some(timeout)).unwrap();
        loop {
            match stream.write(&data[sent..]) {
                Ok(n) => sent += n,
                Err(error) => {
                    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
                    return sent;
                }
            }
        }
    };
    let before = fill(Duration::from_millis(400));
    assert!(before < 1024 * 1024, "an unauthenticated node is held to the 512 KiB window, sent {before}");
    node_conn.promote_authenticated_node().unwrap();
    let after = fill(Duration::from_millis(800));
    assert!(after > before + 256 * 1024, "promotion widens the window: {before} -> {after}");
}
