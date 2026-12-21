#![cfg(feature = "quic")]
//! Localhost tests of the `d2-node/1` link transport: mutual TLS, the unwelcomed caps, promotion and the uni API.

use std::io::{self, Read, Write};
use std::net::SocketAddr;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use d2_transport::ServerTrust;
use d2_transport::limits::{AddrGate, AddrGateConfig, Rate};
use d2_transport::quic::{
    ALPN_GATEWAY, ALPN_GS, ALPN_NODE, ALPN_PING, ClientEndpointConfig, Identity, LINK_AUTH_ERROR_CODE,
    LINK_BYE_ERROR_CODE, LINK_PROTOCOL_ERROR_CODE, LINK_REFUSED_ERROR_CODE, LINK_REVOKED_ERROR_CODE,
    LINK_SUPERSEDED_ERROR_CODE, NodeCertAllowlist, QuicConn, QuicEndpoint, QuicListener, QuicStream,
    ServerEndpointConfig,
};
use sha2::{Digest, Sha256};

const WAIT: Duration = Duration::from_secs(10);
const SHORT: Duration = Duration::from_millis(300);

fn addr(text: &str) -> SocketAddr {
    text.parse().unwrap()
}

fn identity() -> Identity {
    Identity::generate_self_signed(&["node.test".to_owned()]).unwrap()
}

fn pinned(identity: &Identity) -> ServerTrust {
    ServerTrust::Pinned { fingerprint: identity.fingerprint() }
}

fn client() -> Arc<QuicEndpoint> {
    QuicEndpoint::client(ClientEndpointConfig { bind_addr: Some(addr("127.0.0.1:0")), ..Default::default() }).unwrap()
}

/// A node hub whose allowlist holds `enrolled`.
struct Hub {
    endpoint: Arc<QuicEndpoint>,
    listener: QuicListener,
    addr: SocketAddr,
    identity: Identity,
    allowlist: NodeCertAllowlist,
}

fn hub_with(enrolled: &[&Identity], tweak: impl FnOnce(&mut ServerEndpointConfig)) -> Hub {
    let identity = identity();
    let allowlist = NodeCertAllowlist::from_fingerprints(enrolled.iter().map(|node| node.fingerprint()));
    let mut config = ServerEndpointConfig::node(addr("127.0.0.1:0"), identity.clone(), allowlist.clone());
    tweak(&mut config);
    let (endpoint, listener) = QuicEndpoint::server(config).unwrap();
    let addr = endpoint.local_addr().unwrap();
    Hub { endpoint, listener, addr, identity, allowlist }
}

fn hub(enrolled: &[&Identity]) -> Hub {
    hub_with(enrolled, |_| {})
}

impl Hub {
    fn trust(&self) -> ServerTrust {
        pinned(&self.identity)
    }
}

/// An established, unpromoted link; the stream-0 handles stay open because dropping one closes the connection.
struct Link {
    node: QuicConn,
    hub: QuicConn,
    _node_stream: QuicStream,
    _hub_stream: QuicStream,
}

fn link_via(dialer: &QuicEndpoint, hub: &Hub, node: &Identity) -> Link {
    let node_conn = dialer.connect_node(hub.addr, &hub.trust(), node).unwrap();
    let mut node_stream = node_conn.open_bi().unwrap();
    node_stream.write_all(b"n").unwrap();
    let hub_conn = hub.listener.accept_conn().unwrap();
    let mut hub_stream = hub_conn.accept_bi().unwrap();
    hub_stream.read_exact(&mut [0; 1]).unwrap();
    Link { node: node_conn, hub: hub_conn, _node_stream: node_stream, _hub_stream: hub_stream }
}

fn link(client: &QuicEndpoint, hub: &Hub, node: &Identity) -> Link {
    link_via(client, hub, node)
}

/// What a dial that the hub refuses looks like to the node: the connect, or the first read, fails.
fn refusal_of(dial: io::Result<QuicConn>) -> io::Error {
    let conn = match dial {
        Ok(conn) => conn,
        Err(error) => return error,
    };
    let mut stream = conn.open_bi().expect("stream credit comes with the transport parameters");
    stream.set_read_timeout(Some(WAIT)).unwrap();
    let _ = stream.write_all(b"n");
    stream.read(&mut [0; 1]).expect_err("a refused link must not carry data")
}

/// The peer's TLS alert, which quinn reports as a closed handshake.
fn assert_tls_refused(error: &io::Error, why: &str) {
    assert!(
        error.kind() == io::ErrorKind::ConnectionAborted
            && error.to_string().contains("cryptographic handshake failed"),
        "{why}: {error:?}"
    );
}

fn assert_no_connection(hub: &Hub) {
    hub.listener.set_nonblocking(true).unwrap();
    assert_eq!(hub.listener.accept_conn().unwrap_err().kind(), io::ErrorKind::WouldBlock);
    hub.listener.set_nonblocking(false).unwrap();
}

/// A node dial the hub closes with `LREF`: connected, then closed by the application.
fn assert_link_refused(dial: io::Result<QuicConn>) {
    let conn = dial.expect("the cap refuses after the handshake");
    let mut stream = conn.open_bi().unwrap();
    stream.set_read_timeout(Some(WAIT)).unwrap();
    let _ = stream.write_all(b"n");
    stream.read(&mut [0; 1]).expect_err("a refused link must not carry data");
    assert_eq!(conn.close_code(), Some(LINK_REFUSED_ERROR_CODE));
}

fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

#[test]
fn link_error_codes_are_ascii_tags() {
    assert_eq!(LINK_AUTH_ERROR_CODE.to_be_bytes(), *b"NAUT");
    assert_eq!(LINK_PROTOCOL_ERROR_CODE.to_be_bytes(), *b"LPRO");
    assert_eq!(LINK_SUPERSEDED_ERROR_CODE.to_be_bytes(), *b"LSUP");
    assert_eq!(LINK_REVOKED_ERROR_CODE.to_be_bytes(), *b"LREV");
    assert_eq!(LINK_BYE_ERROR_CODE.to_be_bytes(), *b"LBYE");
    assert_eq!(LINK_REFUSED_ERROR_CODE.to_be_bytes(), *b"LREF");
}

#[test]
fn v_auth_1_mutual_tls_reports_the_peer_fingerprint_both_ways() {
    let node = identity();
    let hub = hub(&[&node]);
    let hub_fingerprint: [u8; 32] = Sha256::digest(hub.identity.leaf_der()).into();
    let node_fingerprint: [u8; 32] = Sha256::digest(node.leaf_der()).into();

    let dialer = client();
    let link = link(&dialer, &hub, &node);
    assert_eq!(link.hub.peer_fingerprint(), Some(node_fingerprint), "the hub sees the node's client certificate");
    assert_eq!(link.node.peer_fingerprint(), Some(hub_fingerprint), "the node sees the hub's server certificate");
    assert_eq!(link.hub.alpn().as_deref(), Some(ALPN_NODE));

    // A node that is itself a server endpoint dials from its own UDP socket with its own identity.
    let server_node = identity();
    hub.allowlist.insert(server_node.fingerprint());
    let (node_endpoint, _listener) = QuicEndpoint::server(ServerEndpointConfig::new(
        addr("127.0.0.1:0"),
        server_node.clone(),
        vec![ALPN_GS.to_vec()],
    ))
    .unwrap();
    let from_server = link_via(&node_endpoint, &hub, &server_node);
    assert_eq!(from_server.hub.peer_fingerprint(), Some(server_node.fingerprint()));
    assert_eq!(from_server.node.peer_fingerprint(), Some(hub_fingerprint));
    assert_eq!(from_server.hub.remote_address().port(), node_endpoint.local_addr().unwrap().port());
}

#[test]
fn v_auth_2_unenrolled_missing_intermediate_and_non_node_dials_are_refused() {
    let enrolled = identity();
    let hub = hub(&[&enrolled]);
    let dialer = client();
    let trust = hub.trust();

    let stranger = identity();
    let error = refusal_of(dialer.connect_node(hub.addr, &trust, &stranger));
    assert_tls_refused(&error, "unenrolled certificate");

    let error = refusal_of(dialer.connect_timeout_with_identity(hub.addr, ALPN_NODE, &trust, None, None, WAIT));
    assert_tls_refused(&error, "no client certificate");

    let extra = identity();
    let chained =
        Identity::from_der(vec![enrolled.leaf_der().to_vec(), extra.leaf_der().to_vec()], enrolled.key_der().to_vec())
            .unwrap();
    assert!(hub.allowlist.contains(&chained.fingerprint()), "only the extra intermediate is wrong");
    let error = refusal_of(dialer.connect_node(hub.addr, &trust, &chained));
    assert_tls_refused(&error, "certificate with an intermediate");

    // The node port serves d2-node/1 alone: a gs dial or a ping finds no ALPN to speak, with or without a certificate.
    let error = refusal_of(dialer.connect(hub.addr, ALPN_GS, &trust, None));
    assert_tls_refused(&error, "d2-gs/1 on the node endpoint");
    assert!(dialer.ping(hub.addr, &trust, Duration::from_secs(2)).is_err(), "d2-ping/1 is not served on the node port");

    assert_no_connection(&hub);

    // The enrolled node still gets through the same endpoint.
    let _link = link(&dialer, &hub, &enrolled);
}

#[test]
fn client_certificate_is_never_sent_on_non_node_alpns() {
    let node = identity();
    let hub = hub(&[&node]);
    let dialer = client();
    for alpn in [ALPN_GS, b"d2-gateway/1", b"d2-ping/1"] {
        let error = dialer
            .connect_timeout_with_identity(hub.addr, alpn, &hub.trust(), Some(&node), None, WAIT)
            .expect_err("an identity is refused before any packet leaves");
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{}", String::from_utf8_lossy(alpn));
    }
    assert_no_connection(&hub);
}

#[test]
fn v_auth_4_rekey_changes_apply_to_the_next_handshake() {
    let old = identity();
    let new = identity();
    let hub = hub(&[&old]);
    let dialer = client();
    let trust = hub.trust();

    let first = link(&dialer, &hub, &old);
    assert_tls_refused(&refusal_of(dialer.connect_node(hub.addr, &trust, &new)), "new fingerprint not enrolled yet");

    // `node rekey` enrolls the new fingerprint next to the old one.
    hub.allowlist.insert(new.fingerprint());
    first.hub.promote_authenticated_node().unwrap();
    let second = link(&dialer, &hub, &new);
    assert_eq!(second.hub.peer_fingerprint(), Some(new.fingerprint()));

    // `rekey --finish` removes the old one: the live link is the hub's to displace, the next dial is refused.
    hub.allowlist.remove(&old.fingerprint());
    assert!(!first.hub.is_closed(), "the transport leaves displacement of a live session to the hub");
    assert_tls_refused(&refusal_of(dialer.connect_node(hub.addr, &trust, &old)), "old fingerprint removed");

    hub.allowlist.replace([old.fingerprint()]);
    second.hub.promote_authenticated_node().unwrap();
    let _again = link(&dialer, &hub, &old);
    assert_tls_refused(&refusal_of(dialer.connect_node(hub.addr, &trust, &new)), "replaced snapshot dropped new");
}

#[test]
fn v_auth_3_promotion_opens_uni_streams_in_both_directions() {
    let node = identity();
    let hub = hub(&[&node]);
    let dialer = client();
    let link = link(&dialer, &hub, &node);

    // The node waits for credit that only promotion grants; the stream must reach the hub, not close the link.
    let node_conn = link.node.clone();
    let opener = thread::spawn(move || {
        let mut stream = node_conn.open_uni(WAIT).unwrap();
        stream.write_all(b"from the node").unwrap();
        stream.finish_and_drain(WAIT).unwrap();
    });
    assert_eq!(link.hub.accept_uni_timeout(SHORT).unwrap_err().kind(), io::ErrorKind::PermissionDenied);
    link.hub.promote_authenticated_node().unwrap();
    link.hub.promote_authenticated_node().expect("promotion is idempotent");
    let mut received = link.hub.accept_uni_timeout(WAIT).unwrap();
    assert_eq!(received.read_to_end(1024, WAIT).unwrap(), b"from the node");
    opener.join().unwrap();

    let mut to_node = link.hub.open_uni(WAIT).unwrap();
    to_node.write_all(b"from the hub").unwrap();
    to_node.finish_and_drain(WAIT).unwrap();
    let mut at_node = link.node.accept_uni_timeout(WAIT).unwrap();
    assert_eq!(at_node.read_to_end(1024, WAIT).unwrap(), b"from the hub");
    assert!(!link.hub.is_closed() && !link.node.is_closed());
}

#[test]
fn v_auth_3_promotion_race_10k_iterations_never_closes_the_link() {
    const ITERATIONS: usize = 10_000;
    const THREADS: usize = 8;
    let everyone = Rate::per_secs(1_000_000, 1);
    let gate = AddrGateConfig {
        v4_32: everyone,
        v6_64: everyone,
        v6_56: everyone,
        v6_48: everyone,
        global: everyone,
        max_entries: 1024,
    };
    let nodes: Vec<Identity> = (0..THREADS).map(|_| identity()).collect();
    let hub = Arc::new(hub_with(&nodes.iter().collect::<Vec<_>>(), |config| {
        config.addr_gate = Arc::new(AddrGate::new(gate));
        config.max_concurrent_handshakes = 64;
        config.max_handshakes_per_v4 = 64;
        config.max_unwelcomed_per_fingerprint = 64;
        config.max_unwelcomed_total = 1024;
    }));
    // Each worker owns one fingerprint, so the acceptor can hand every hub connection to the worker that dialed it.
    let (routes, inboxes): (Vec<_>, Vec<_>) = nodes
        .iter()
        .map(|node| {
            let (sender, receiver) = std::sync::mpsc::channel::<QuicConn>();
            ((node.fingerprint(), sender), receiver)
        })
        .unzip();
    let acceptor_hub = Arc::clone(&hub);
    thread::spawn(move || {
        while let Ok(conn) = acceptor_hub.listener.accept_conn() {
            let fingerprint = conn.peer_fingerprint().expect("mutual TLS");
            if let Some((_, sender)) = routes.iter().find(|(known, _)| *known == fingerprint) {
                let _ = sender.send(conn);
            }
        }
    });

    let workers: Vec<_> = nodes
        .into_iter()
        .zip(inboxes)
        .enumerate()
        .map(|(index, (node, inbox))| {
            let hub = Arc::clone(&hub);
            thread::spawn(move || {
                let dialer = client();
                let trust = hub.trust();
                for round in 0..ITERATIONS / THREADS {
                    let node_conn = dialer.connect_node(hub.addr, &trust, &node).unwrap();
                    let mut node_stream = node_conn.open_bi().unwrap();
                    node_stream.write_all(b"n").unwrap();
                    let hub_conn = inbox.recv_timeout(WAIT).expect("the hub accepted the connection");
                    let mut hub_stream = hub_conn.accept_bi().unwrap();
                    hub_stream.read_exact(&mut [0; 1]).unwrap();

                    let opener_conn = node_conn.clone();
                    let opener = thread::spawn(move || {
                        let mut stream = opener_conn.open_uni(WAIT).unwrap();
                        stream.write_all(b"u").unwrap();
                        stream.finish_and_drain(WAIT).unwrap();
                    });
                    for _ in 0..(round + index) % 48 {
                        thread::yield_now();
                    }
                    hub_conn.promote_authenticated_node().unwrap();
                    let mut received = hub_conn
                        .accept_uni_timeout(WAIT)
                        .unwrap_or_else(|error| panic!("round {round} of worker {index}: {error}"));
                    assert_eq!(received.read_to_end(8, WAIT).unwrap(), b"u");
                    assert!(!hub_conn.is_closed(), "round {round} of worker {index}: promotion closed the link");
                    opener.join().unwrap();
                }
            })
        })
        .collect();
    for worker in workers {
        worker.join().unwrap();
    }
}

#[test]
fn v_auth_5_unwelcomed_connections_are_capped_per_fingerprint() {
    let node = identity();
    let hub = hub(&[&node]);
    let dialer = client();
    let first = link(&dialer, &hub, &node);
    assert_eq!(hub.endpoint.server_stats().unwelcomed, 1);

    assert_link_refused(dialer.connect_node(hub.addr, &hub.trust(), &node));
    let stats = hub.endpoint.wait_server_stats(WAIT, |stats| stats.unwelcomed_refused == 1);
    assert_eq!((stats.unwelcomed_refused, stats.unwelcomed), (1, 1));
    assert_no_connection(&hub);

    first.hub.promote_authenticated_node().unwrap();
    assert_eq!(hub.endpoint.wait_server_stats(WAIT, |stats| stats.unwelcomed == 0).unwelcomed, 0);
    let second = link(&dialer, &hub, &node);
    assert_eq!(hub.endpoint.server_stats().unwelcomed, 1, "a promoted link no longer holds the slot");

    // A closed connection frees its slot without any promotion.
    second.hub.close(LINK_BYE_ERROR_CODE, b"bye");
    assert_eq!(hub.endpoint.wait_server_stats(WAIT, |stats| stats.unwelcomed == 0).unwelcomed, 0);
    let _third = link(&dialer, &hub, &node);
}

#[test]
fn v_auth_5_unwelcomed_connections_are_capped_in_total() {
    let nodes: Vec<Identity> = (0..9).map(|_| identity()).collect();
    let hub = hub(&nodes.iter().collect::<Vec<_>>());
    let dialer = client();
    let links: Vec<Link> = nodes[..8].iter().map(|node| link(&dialer, &hub, node)).collect();
    assert_eq!(hub.endpoint.server_stats().unwelcomed, 8);

    assert_link_refused(dialer.connect_node(hub.addr, &hub.trust(), &nodes[8]));
    assert_eq!(hub.endpoint.server_stats().unwelcomed_refused, 1);

    links[0].hub.promote_authenticated_node().unwrap();
    hub.endpoint.wait_server_stats(WAIT, |stats| stats.unwelcomed == 7);
    let _ninth = link(&dialer, &hub, &nodes[8]);
    assert_eq!(hub.endpoint.server_stats().unwelcomed, 8);
}

#[test]
fn v_auth_5_an_unwelcomed_peer_has_no_uni_credit_and_a_512_kib_window() {
    let node = identity();
    let hub = hub(&[&node]);
    let dialer = client();
    let link = link(&dialer, &hub, &node);

    assert_eq!(link.hub.accept_uni().unwrap_err().kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(link.hub.accept_uni_timeout(SHORT).unwrap_err().kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(
        link.node.open_uni(SHORT).unwrap_err().kind(),
        io::ErrorKind::TimedOut,
        "uni credit is 0 until promotion"
    );
    assert_eq!(
        link.node.accept_uni_timeout(SHORT).unwrap_err().kind(),
        io::ErrorKind::TimedOut,
        "the node side may accept from connect"
    );

    let mut stream = dialer_stream(&link);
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
    let before = fill(Duration::from_millis(500));
    assert!(before < 1024 * 1024, "an unwelcomed node is held to the 512 KiB window, sent {before}");
    link.hub.promote_authenticated_node().unwrap();
    let after = fill(Duration::from_millis(1000));
    assert!(after > before + 256 * 1024, "promotion widens the window: {before} -> {after}");
}

/// The node's stream 0 as a separate handle, so the link's own handle keeps the connection open.
fn dialer_stream(link: &Link) -> QuicStream {
    link._node_stream.try_clone().expect("stream handles clone")
}

#[test]
fn v_auth_6_datagrams_are_disabled_on_node_and_gs_connections() {
    let node = identity();
    let hub = hub(&[&node]);
    let dialer = client();
    let link = link(&dialer, &hub, &node);
    assert_eq!(link.node.max_datagram_size(), None, "the hub advertises no datagram support");
    assert_eq!(link.hub.max_datagram_size(), None, "the node client advertises no datagram support");

    let plain_identity = identity();
    let (plain, listener) = QuicEndpoint::server(ServerEndpointConfig::new(
        addr("127.0.0.1:0"),
        plain_identity.clone(),
        vec![ALPN_GS.to_vec()],
    ))
    .unwrap();
    let gs_conn = dialer.connect(plain.local_addr().unwrap(), ALPN_GS, &pinned(&plain_identity), None).unwrap();
    let mut gs_stream = gs_conn.open_bi().unwrap();
    gs_stream.write_all(b"g").unwrap();
    let server_conn = listener.accept_conn().unwrap();
    let _server_stream = server_conn.accept_bi().unwrap();
    assert_eq!(gs_conn.max_datagram_size(), None);
    assert_eq!(server_conn.max_datagram_size(), None);
}

#[test]
fn uni_streams_are_for_node_connections_only() {
    let plain_identity = identity();
    let (plain, listener) = QuicEndpoint::server(ServerEndpointConfig::new(
        addr("127.0.0.1:0"),
        plain_identity.clone(),
        vec![ALPN_GS.to_vec()],
    ))
    .unwrap();
    let dialer = client();
    let gs_conn = dialer.connect(plain.local_addr().unwrap(), ALPN_GS, &pinned(&plain_identity), None).unwrap();
    let mut stream = gs_conn.open_bi().unwrap();
    stream.write_all(b"g").unwrap();
    let server_conn = listener.accept_conn().unwrap();
    let _server_stream = server_conn.accept_bi().unwrap();
    for conn in [&gs_conn, &server_conn] {
        assert_eq!(conn.open_uni(SHORT).unwrap_err().kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(conn.accept_uni_timeout(SHORT).unwrap_err().kind(), io::ErrorKind::PermissionDenied);
    }
}

fn promoted_link() -> (Hub, Arc<QuicEndpoint>, Link) {
    let node = identity();
    let hub = hub(&[&node]);
    let dialer = client();
    let link = link(&dialer, &hub, &node);
    link.hub.promote_authenticated_node().unwrap();
    (hub, dialer, link)
}

#[test]
fn recv_stream_read_to_end_enforces_max_bytes_and_deadline() {
    let (_hub, _dialer, link) = promoted_link();

    let mut sender = link.node.open_uni(WAIT).unwrap();
    sender.write_all(&pattern(1000)).unwrap();
    sender.finish_and_drain(WAIT).unwrap();
    let mut exact = link.hub.accept_uni_timeout(WAIT).unwrap();
    assert_eq!(exact.read_to_end(1000, WAIT).unwrap(), pattern(1000), "exactly max_bytes is allowed");

    let mut sender = link.node.open_uni(WAIT).unwrap();
    sender.write_all(&pattern(1001)).unwrap();
    let _ = sender.finish_and_drain(WAIT);
    let mut over = link.hub.accept_uni_timeout(WAIT).unwrap();
    let error = over.read_to_end(1000, WAIT).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{error}");
    assert!(!link.hub.is_closed(), "an oversized stream is stopped, not the link");

    let mut huge = link.node.open_uni(WAIT).unwrap();
    huge.set_write_timeout(Some(WAIT));
    let writer = thread::spawn(move || {
        let _ = huge.write_all(&pattern(6 * 1024 * 1024));
    });
    let mut capped = link.hub.accept_uni_timeout(WAIT).unwrap();
    let error = capped.read_to_end(64 * 1024, WAIT).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData, "a flood stops at the cap: {error}");
    writer.join().unwrap();

    let mut slow = link.node.open_uni(WAIT).unwrap();
    slow.write_all(b"partial").unwrap();
    let mut waiting = link.hub.accept_uni_timeout(WAIT).unwrap();
    let error = waiting.read_to_end(1024, Duration::from_millis(300)).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut, "{error}");
    assert_eq!(
        slow.write_all(b"more").and_then(|()| slow.finish_and_drain(SHORT)).unwrap_err().kind(),
        io::ErrorKind::ConnectionReset
    );
}

#[test]
fn recv_stream_implements_read_with_a_timeout() {
    let (_hub, _dialer, link) = promoted_link();
    let mut sender = link.node.open_uni(WAIT).unwrap();
    sender.write_all(b"abc").unwrap();
    let mut receiver = link.hub.accept_uni_timeout(WAIT).unwrap();
    receiver.set_read_timeout(Some(SHORT));
    let mut buf = [0; 8];
    assert_eq!(receiver.read(&mut buf).unwrap(), 3);
    assert_eq!(&buf[..3], b"abc");
    assert_eq!(receiver.read(&mut buf).unwrap_err().kind(), io::ErrorKind::TimedOut);
    sender.finish_and_drain(WAIT).unwrap();
    assert_eq!(receiver.read(&mut buf).unwrap(), 0, "end of stream");
}

#[test]
fn send_stream_finish_and_drain_waits_for_the_ack_and_resets_on_drop() {
    let (_hub, _dialer, link) = promoted_link();

    let mut sender = link.node.open_uni(WAIT).unwrap();
    sender.write_all(&pattern(100_000)).unwrap();
    sender.finish_and_drain(WAIT).unwrap();
    assert_eq!(sender.write_all(b"late").unwrap_err().kind(), io::ErrorKind::BrokenPipe);
    assert_eq!(sender.finish_and_drain(SHORT).unwrap_err().kind(), io::ErrorKind::BrokenPipe);
    let mut received = link.hub.accept_uni_timeout(WAIT).unwrap();
    assert_eq!(received.read_to_end(1 << 20, WAIT).unwrap(), pattern(100_000));

    // The peer stops the stream: the drain reports it rather than success.
    let mut stopped = link.node.open_uni(WAIT).unwrap();
    stopped.write_all(b"x").unwrap();
    let mut refuser = link.hub.accept_uni_timeout(WAIT).unwrap();
    refuser.stop(LINK_PROTOCOL_ERROR_CODE);
    let error = loop {
        if let Err(error) = stopped.write_all(&pattern(64 * 1024)) {
            break error;
        }
    };
    assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);

    // Dropped unfinished, the stream is reset instead of delivered as complete.
    let mut abandoned = link.node.open_uni(WAIT).unwrap();
    abandoned.write_all(b"half a message").unwrap();
    let mut witness = link.hub.accept_uni_timeout(WAIT).unwrap();
    drop(abandoned);
    let error = witness.read_to_end(1024, WAIT).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::ConnectionReset, "{error}");
    assert!(!link.hub.is_closed());
}

#[test]
fn close_code_reports_the_peers_application_error() {
    for code in [
        LINK_AUTH_ERROR_CODE,
        LINK_PROTOCOL_ERROR_CODE,
        LINK_SUPERSEDED_ERROR_CODE,
        LINK_REVOKED_ERROR_CODE,
        LINK_BYE_ERROR_CODE,
        LINK_REFUSED_ERROR_CODE,
    ] {
        let node = identity();
        let hub = hub(&[&node]);
        let dialer = client();
        let link = link(&dialer, &hub, &node);
        assert_eq!(link.node.close_code(), None, "an open connection has no close code");
        link.hub.close(code, b"test");
        let mut stream = link._node_stream.try_clone().unwrap();
        stream.set_read_timeout(Some(WAIT)).unwrap();
        stream.read(&mut [0; 1]).expect_err("closed");
        assert_eq!(link.node.close_code(), Some(code));
        assert!(link.node.is_closed());
        assert_eq!(link.hub.close_code(), None, "a local close is not the peer's code");
    }
}

#[test]
fn promotion_refuses_dead_connections() {
    let node = identity();
    let hub = hub(&[&node]);
    let dialer = client();
    let link = link(&dialer, &hub, &node);
    link.hub.close(LINK_BYE_ERROR_CODE, b"bye");
    assert!(link.hub.promote_authenticated_node().is_err());
    assert_eq!(hub.endpoint.wait_server_stats(WAIT, |stats| stats.unwelcomed == 0).unwelcomed, 0);
}

// Rev 6 §3.2: the node port serves `d2-node/1` alone; players ping udp/6112 and udp/4000, nodes use `QuicConn::rtt`.
#[test]
fn server_refuses_node_alpn_without_mandatory_mtls_or_beside_other_alpns() {
    let hub_identity = identity();
    let bind = addr("127.0.0.1:0");
    let refused = |config: ServerEndpointConfig| {
        let error = QuicEndpoint::server(config).expect_err("the config must be refused");
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{error}");
    };
    let unauthenticated = |alpns: &[&[u8]]| {
        ServerEndpointConfig::new(bind, hub_identity.clone(), alpns.iter().map(|alpn| alpn.to_vec()).collect())
    };
    refused(unauthenticated(&[ALPN_NODE]));
    refused(unauthenticated(&[ALPN_NODE, ALPN_PING]));
    refused(unauthenticated(&[ALPN_GS, ALPN_NODE]));

    for other in [ALPN_PING, ALPN_GS, ALPN_GATEWAY] {
        let mut config = ServerEndpointConfig::node(bind, hub_identity.clone(), NodeCertAllowlist::new());
        config.alpns.push(other.to_vec());
        refused(config);
        let mut config = ServerEndpointConfig::node(bind, hub_identity.clone(), NodeCertAllowlist::new());
        config.alpns = vec![other.to_vec()];
        refused(config);
    }
    assert_eq!(ServerEndpointConfig::node(bind, hub_identity.clone(), NodeCertAllowlist::new()).alpns, [ALPN_NODE]);
    QuicEndpoint::server(ServerEndpointConfig::node(bind, hub_identity, NodeCertAllowlist::new())).unwrap();
}

#[test]
fn promotion_is_for_authenticated_server_side_node_connections_only() {
    let node = identity();
    let hub = hub(&[&node]);
    let dialer = client();
    let link = link(&dialer, &hub, &node);
    let error = link.node.promote_authenticated_node().unwrap_err();
    assert_eq!(
        error.kind(),
        io::ErrorKind::PermissionDenied,
        "a client-side node connection is never promoted: {error}"
    );
    assert_eq!(link.node.open_uni(SHORT).unwrap_err().kind(), io::ErrorKind::TimedOut, "no credit leaked");
    link.hub.promote_authenticated_node().unwrap();
    assert!(link.node.open_uni(WAIT).is_ok());

    let plain_identity = identity();
    let (plain, listener) = QuicEndpoint::server(ServerEndpointConfig::new(
        addr("127.0.0.1:0"),
        plain_identity.clone(),
        vec![ALPN_GS.to_vec()],
    ))
    .unwrap();
    let gs_conn = dialer.connect(plain.local_addr().unwrap(), ALPN_GS, &pinned(&plain_identity), None).unwrap();
    let mut stream = gs_conn.open_bi().unwrap();
    stream.write_all(b"g").unwrap();
    let server_conn = listener.accept_conn().unwrap();
    let _server_stream = server_conn.accept_bi().unwrap();
    for conn in [&gs_conn, &server_conn] {
        assert_eq!(conn.promote_authenticated_node().unwrap_err().kind(), io::ErrorKind::InvalidInput);
    }
}
