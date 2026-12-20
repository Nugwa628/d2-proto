//! The realm session's transport seam: address resolution, the transport policy and the 0xE4 join endpoint
//! correlation, against a scripted realm on a loopback peer stream.

#![cfg(all(feature = "client", feature = "server"))]

use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use d2_bnet::frame::{mcp_frame, split_mcp};
use d2_bnet::mcp_client::{self as mc, McpClient};
use d2_bnet::mcp_server::{self as ms, McpServer};
use d2_bnet::session::{
    BncsSession, Config, GameTicket, JoinEndpoint, McpSession, McpState, RealmError, RealmResult, RealmTicket,
};
use d2_bnet::wire::Ipv4;
use d2_transport::{JoinReach, PeerStream, TransportPolicy};

const HASH: u32 = 0x0bad_cafe;

fn sock(text: &str) -> SocketAddr {
    text.parse().unwrap()
}

/// The realm's end of a stream: reads the client's MCP frames and writes server messages.
struct Realm {
    stream: PeerStream,
    buffer: Vec<u8>,
}

impl Realm {
    fn next(&mut self) -> Option<McpClient> {
        loop {
            if let Some(frame) = split_mcp(&self.buffer).unwrap() {
                let message = McpClient::decode(frame.id, frame.body).unwrap();
                let size = frame.size;
                self.buffer.drain(..size);
                return Some(message);
            }
            let mut chunk = [0u8; 4096];
            match self.stream.read(&mut chunk) {
                Ok(0) | Err(_) => return None,
                Ok(n) => self.buffer.extend_from_slice(&chunk[..n]),
            }
        }
    }

    fn send(&mut self, message: impl Into<McpServer>) {
        let message = message.into();
        let bytes = mcp_frame(message.id(), &message.encode_body().unwrap()).unwrap();
        self.stream.write_all(&bytes).unwrap();
    }

    fn join_request(&mut self) -> (u16, String) {
        let Some(McpClient::JoinGame(join)) = self.next() else { panic!("expected MCP_JOINGAME") };
        (join.request_id, join.game_name)
    }

    fn join_reply(&mut self, request_id: u16, result: u32) {
        self.send(ms::JoinGame { request_id, game_token: 33, unknown: 0, game_server_ip: Ipv4([10, 0, 0, 9]), game_hash: HASH, result });
    }

    fn endpoint(&mut self, request_id: u16, fingerprint: u8, candidates: &[&str]) {
        let candidates = candidates.iter().map(|c| sock(c)).collect();
        self.send(ms::JoinGameEndpoint::new(request_id, candidates, [fingerprint; 32], JoinReach::Direct));
    }
}

/// An MCP session on a loopback stream with a character chosen, and the scripted realm thread.
fn session<T: Send + 'static>(
    policy: TransportPolicy,
    script: impl FnOnce(&mut Realm) -> T + Send + 'static,
) -> (McpSession, JoinHandle<T>) {
    let (client, server) = PeerStream::test_pair().unwrap();
    let handle = thread::spawn(move || {
        let mut stream = server;
        stream.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        let mut selector = [0u8; 1];
        stream.read_exact(&mut selector).unwrap();
        assert_eq!(selector[0], 0x01);
        let mut realm = Realm { stream, buffer: Vec::new() };
        assert!(matches!(realm.next(), Some(McpClient::Startup(_))));
        realm.send(ms::Startup { result: 0 });
        assert!(matches!(realm.next(), Some(McpClient::CharLogon(_))));
        realm.send(ms::CharLogon { result: 0 });
        script(&mut realm)
    });
    let mut config = Config::new(sock("127.0.0.1:1")).with_policy(policy);
    config.timeout = Duration::from_secs(5);
    let ticket = RealmTicket { address: config.server, startup: mc::Startup::default(), unique_name: String::new() };
    let mut mcp = McpSession::connect_stream(client, &ticket, &config).unwrap();
    mcp.char_logon("Hero").unwrap();
    assert_eq!(mcp.state(), McpState::CharacterChosen);
    (mcp, handle)
}

fn protocol_error(result: RealmResult<impl std::fmt::Debug>) -> String {
    match result {
        Err(RealmError::Protocol(why)) => why,
        other => panic!("expected a protocol error, got {other:?}"),
    }
}

#[test]
fn resolve_takes_literals_brackets_names_and_ports() {
    let first = |host: &str| Config::resolve(host).unwrap().server;
    assert_eq!(first("127.0.0.1"), sock("127.0.0.1:6112"));
    assert_eq!(first("127.0.0.1:7000"), sock("127.0.0.1:7000"));
    assert_eq!(first("::1"), sock("[::1]:6112"));
    assert_eq!(first("2001:db8::1"), sock("[2001:db8::1]:6112"));
    assert_eq!(first("[::1]"), sock("[::1]:6112"));
    assert_eq!(first("[::1]:6112"), sock("[::1]:6112"));
    assert_eq!(first("[2001:db8::1]:7000"), sock("[2001:db8::1]:7000"));
    assert_eq!(first("  [::1]:7000 "), sock("[::1]:7000"));
    assert_eq!(first("::ffff:192.0.2.7"), sock("192.0.2.7:6112"));

    let config = Config::resolve("localhost:7000").unwrap();
    assert!(config.candidates().iter().all(|a| a.port() == 7000 && a.ip().is_loopback()));
    assert_eq!(config.candidates()[0], config.server);
    assert_eq!(Config::resolve("localhost").unwrap().server.port(), 6112);
    let literal = Config::resolve("::1").unwrap();
    assert_eq!(literal.candidates(), [sock("[::1]:6112")]);

    for bad in ["", "   ", "[::1", "[::1]x", "[::1]:", "[example.org]:1", "host:0", "host:70000", "host:port", "1:2:3:x", ":6112", "a b:1"] {
        assert!(Config::resolve(bad).is_err(), "{bad:?} must not resolve");
    }
}

#[test]
fn config_defaults_to_tcp_and_takes_the_transport_builders() {
    let config = Config::new(sock("192.0.2.1:6112"));
    assert_eq!(config.policy, TransportPolicy::Tcp);
    assert!(config.trust.is_none() && config.server_candidates.is_empty());
    assert_eq!(config.candidates(), [config.server]);
    let trust = d2_transport::ServerTrust::Pinned { fingerprint: [7; 32] };
    let config = config.with_policy(TransportPolicy::Dual).with_trust(trust.clone());
    assert_eq!((config.policy, config.trust), (TransportPolicy::Dual, Some(trust)));
}

#[test]
fn quic_only_never_opens_a_realm_tcp_socket() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let address = listener.local_addr().unwrap();
    let config = Config::new(address).with_policy(TransportPolicy::QuicOnly);

    let why = protocol_error(BncsSession::connect(config.clone()).map(|_| ()));
    assert!(why.contains("quic-only"), "{why}");
    assert!(BncsSession::connect_historic(config.clone(), d2_bnet::session::HistoricId::ClientId2).is_err());
    let ticket = RealmTicket { address, startup: mc::Startup::default(), unique_name: String::new() };
    let why = protocol_error(McpSession::connect(&ticket, &config).map(|_| ()));
    assert!(why.contains("quic-only"), "{why}");
    assert!(matches!(listener.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock));
}

#[test]
fn matching_endpoint_is_returned_with_the_unchanged_ticket() {
    let (mut mcp, realm) = session(TransportPolicy::QuicOnly, |realm| {
        let (request_id, game) = realm.join_request();
        assert_eq!(game, "alpha");
        realm.send(ms::JoinGameEndpoint {
            version: ms::JOIN_GAME_ENDPOINT_VERSION,
            player_hosted: true,
            reissue: false,
            request_id,
            candidates: vec![sock("[2001:db8::1]:4000"), sock("203.0.113.9:4000")],
            node_cert_sha256: [0x5a; 32],
            reach: JoinReach::Punch,
            ticket: vec![9, 8, 7],
        });
        realm.join_reply(request_id, 0);
    });
    let (ticket, endpoint) = mcp.join_game_with_endpoint("alpha", "").unwrap();
    assert_eq!(
        endpoint,
        Some(JoinEndpoint {
            candidates: vec![sock("[2001:db8::1]:4000"), sock("203.0.113.9:4000")],
            node_fp: [0x5a; 32],
            reach: JoinReach::Punch,
            ticket: Some(vec![9, 8, 7]),
            player_hosted: true,
        })
    );
    let GameTicket { address, port, game_hash, game_token, game_name, character } = ticket;
    assert_eq!((address, port, game_hash, game_token, game_name.as_str(), character), (Ipv4Addr::new(10, 0, 0, 9), 4000, HASH, 33, "alpha", None));
    assert_eq!(mcp.state(), McpState::Joined);
    realm.join().unwrap();
}

#[test]
fn an_endpoint_without_a_ticket_has_none() {
    let (mut mcp, realm) = session(TransportPolicy::Dual, |realm| {
        let (request_id, _) = realm.join_request();
        realm.endpoint(request_id, 1, &["192.0.2.7:4000"]);
        realm.join_reply(request_id, 0);
    });
    let (_, endpoint) = mcp.join_game_with_endpoint("alpha", "").unwrap();
    assert_eq!(endpoint.unwrap().ticket, None);
    realm.join().unwrap();
}

#[test]
fn stale_endpoints_are_dropped_and_never_reach_a_later_join() {
    let (mut mcp, realm) = session(TransportPolicy::Dual, |realm| {
        let (first, _) = realm.join_request();
        realm.endpoint(first.wrapping_add(100), 0x11, &["192.0.2.1:4000"]);
        realm.endpoint(first.wrapping_add(200), 0x22, &["192.0.2.2:4000"]);
        realm.join_reply(first, 0);
        let (second, _) = realm.join_request();
        realm.endpoint(second.wrapping_sub(2), 0x33, &["192.0.2.3:4000"]);
        realm.endpoint(second, 0x44, &["192.0.2.4:4000"]);
        realm.endpoint(second.wrapping_add(1), 0x55, &["192.0.2.5:4000"]);
        realm.join_reply(second, 0);
    });
    let (_, endpoint) = mcp.join_game_with_endpoint("one", "").unwrap();
    assert_eq!(endpoint, None);
    mcp.left_game();
    let (_, endpoint) = mcp.join_game_with_endpoint("two", "").unwrap();
    let endpoint = endpoint.unwrap();
    assert_eq!((endpoint.node_fp, endpoint.candidates), ([0x44; 32], vec![sock("192.0.2.4:4000")]));
    realm.join().unwrap();
}

#[test]
fn a_missing_endpoint_is_an_error_only_under_quic_only() {
    for (policy, joined) in [(TransportPolicy::Tcp, true), (TransportPolicy::Dual, true), (TransportPolicy::QuicOnly, false)] {
        let (mut mcp, realm) = session(policy, |realm| {
            let (request_id, _) = realm.join_request();
            realm.join_reply(request_id, 0);
        });
        let result = mcp.join_game_with_endpoint("alpha", "");
        if joined {
            let (ticket, endpoint) = result.unwrap();
            assert_eq!((endpoint, ticket.address), (None, Ipv4Addr::new(10, 0, 0, 9)), "{policy}");
            assert_eq!(mcp.state(), McpState::Joined);
        } else {
            let why = protocol_error(result);
            assert!(why.contains("0xE4"), "{why}");
            assert_eq!(mcp.state(), McpState::CharacterChosen);
        }
        realm.join().unwrap();
    }
}

#[test]
fn an_endpoint_with_a_refused_join_does_not_leak_to_the_next_join() {
    let (mut mcp, realm) = session(TransportPolicy::QuicOnly, |realm| {
        let (first, _) = realm.join_request();
        realm.endpoint(first, 0x66, &["192.0.2.6:4000"]);
        realm.join_reply(first, ms::result::JOIN_NO_SUCH_GAME);
        let (second, _) = realm.join_request();
        realm.join_reply(second, 0);
        let (third, _) = realm.join_request();
        realm.endpoint(third, 0x77, &["192.0.2.7:4000"]);
        realm.join_reply(third, 0);
    });
    assert!(matches!(
        mcp.join_game_with_endpoint("gone", ""),
        Err(RealmError::Refused { step: "game join", code: ms::result::JOIN_NO_SUCH_GAME, .. })
    ));
    assert_eq!(mcp.state(), McpState::CharacterChosen);
    protocol_error(mcp.join_game_with_endpoint("alpha", ""));
    let (_, endpoint) = mcp.join_game_with_endpoint("beta", "").unwrap();
    assert_eq!(endpoint.unwrap().node_fp, [0x77; 32]);
    realm.join().unwrap();
}

#[test]
fn a_delayed_answer_of_an_earlier_join_cannot_supply_the_endpoint() {
    let (mut mcp, realm) = session(TransportPolicy::Dual, |realm| {
        let (first, _) = realm.join_request();
        let (second, _) = {
            // The first join times out on the client; its endpoint and answer arrive during the second.
            let next = realm.join_request();
            realm.endpoint(first, 0x88, &["192.0.2.8:4000"]);
            realm.join_reply(first, 0);
            next
        };
        realm.endpoint(second, 0x99, &["192.0.2.9:4000"]);
        realm.join_reply(second, 0);
    });
    mcp.set_timeout(Duration::from_millis(100));
    assert!(matches!(mcp.join_game_with_endpoint("slow", ""), Err(RealmError::Timeout { step: "game join" })));
    mcp.set_timeout(Duration::from_secs(5));
    let (_, endpoint) = mcp.join_game_with_endpoint("fast", "").unwrap();
    assert_eq!(endpoint.unwrap().node_fp, [0x99; 32]);
    realm.join().unwrap();
}

#[test]
fn the_classic_join_keeps_its_signature_and_is_refused_under_quic_only() {
    let _: fn(&mut McpSession, &str, &str) -> RealmResult<GameTicket> = McpSession::join_game;
    let (mut mcp, realm) = session(TransportPolicy::QuicOnly, |realm| realm.next().map(|m| m.id()));
    let why = protocol_error(mcp.join_game("alpha", ""));
    assert!(why.contains("quic-only"), "{why}");
    assert_eq!(mcp.state(), McpState::CharacterChosen);
    drop(mcp);
    assert_eq!(realm.join().unwrap(), None, "the refused join must send nothing");

    let (mut mcp, realm) = session(TransportPolicy::Dual, |realm| {
        let (request_id, _) = realm.join_request();
        realm.endpoint(request_id, 1, &["192.0.2.7:4000"]);
        realm.join_reply(request_id, 0);
    });
    assert_eq!(mcp.join_game("alpha", "").unwrap().port, 4000);
    realm.join().unwrap();
}

#[cfg(feature = "quic")]
#[test]
fn quic_join_target_carries_the_shared_endpoint_beside_the_ticket() {
    use d2_bnet::QuicJoinTarget;
    use d2_transport::quic::QuicEndpoint;
    use std::sync::Arc;

    let _: fn(&mut McpSession, &str, &str) -> RealmResult<(GameTicket, Option<QuicJoinTarget>)> = McpSession::join_game_ex;
    let _: fn(Config, Arc<QuicEndpoint>) -> Config = Config::with_quic_endpoint;
    let endpoint = QuicEndpoint::client_default().unwrap();
    drop(endpoint);
    let (mut mcp, realm) = session(TransportPolicy::QuicOnly, |realm| {
        let (request_id, _) = realm.join_request();
        realm.endpoint(request_id, 0x42, &["[2001:db8::1]:4000", "192.0.2.7:4000"]);
        realm.join_reply(request_id, 0);
    });
    let (ticket, target) = mcp.join_game_ex("alpha", "").unwrap();
    let target = target.unwrap();
    assert_eq!((ticket.game_hash, target.node_fp, target.reach), (HASH, [0x42; 32], JoinReach::Direct));
    assert_eq!(target.candidates, [sock("[2001:db8::1]:4000"), sock("192.0.2.7:4000")]);
    realm.join().unwrap();
}

fn cat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

fn endpoint_candidate(family: u8, address: &[u8], port: u16) -> Vec<u8> {
    let mut bytes = vec![family];
    bytes.extend_from_slice(address);
    bytes.resize(17, 0);
    bytes.extend_from_slice(&port.to_be_bytes());
    bytes
}

fn check_mcp_server_0xe4(message: McpServer, expected: &[u8]) -> d2_bnet::layout::mcp_server::McpServer {
    let id = message.id();
    let body = message.encode_body().unwrap();
    assert_eq!(body, expected);
    assert_eq!(McpServer::decode(id, expected).unwrap(), message);
    let framed = mcp_frame(id, expected).unwrap();
    d2_bnet::layout::mcp_server::McpServer::decode(&framed).unwrap()
}

#[test]
fn sock_addr_is_nineteen_bytes_and_strict() {
    use d2_bnet::wire::{Reader, SockAddr, WireError, Writer};
    let encode = |addr: &str| {
        let mut w = Writer::new();
        SockAddr(sock(addr)).encode(&mut w).map(|()| w.into_inner())
    };
    let decode = |bytes: &[u8]| {
        let mut r = Reader::new(bytes);
        let value = SockAddr::decode(&mut r)?;
        r.finish().map(|()| value.addr())
    };
    let v4 = encode("192.0.2.7:4000").unwrap();
    assert_eq!(v4, endpoint_candidate(4, &[192, 0, 2, 7], 4000));
    assert_eq!(v4.len(), SockAddr::LEN);
    assert_eq!(decode(&v4), Ok(sock("192.0.2.7:4000")));
    let v6 = encode("[2001:db8::1]:65535").unwrap();
    assert_eq!(v6[0], 6);
    assert_eq!(&v6[1..17], &"2001:db8::1".parse::<std::net::Ipv6Addr>().unwrap().octets());
    assert_eq!(&v6[17..], &[0xff, 0xff]);
    assert_eq!(decode(&v6), Ok(sock("[2001:db8::1]:65535")));
    assert_eq!(decode(&encode("[::1]:1").unwrap()), Ok(sock("[::1]:1")));

    assert!(encode("192.0.2.7:0").is_err() && encode("[::1]:0").is_err());
    assert!(encode("[::ffff:192.0.2.7]:4000").is_err());
    let invalid = Err(WireError::InvalidValue { field: "endpoint" });
    assert_eq!(decode(&endpoint_candidate(4, &[192, 0, 2, 7], 0)), invalid);
    assert_eq!(decode(&endpoint_candidate(5, &[192, 0, 2, 7], 4000)), invalid);
    assert_eq!(decode(&endpoint_candidate(0, &[], 4000)), invalid);
    let mut dirty = endpoint_candidate(4, &[192, 0, 2, 7], 4000);
    dirty[16] = 1;
    assert_eq!(decode(&dirty), invalid);
    let mapped = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 0, 2, 7];
    assert_eq!(decode(&endpoint_candidate(6, &mapped, 4000)), invalid);
    assert!(matches!(decode(&v4[..18]), Err(WireError::Truncated { .. })));
    assert_eq!(decode(&[v4.clone(), vec![0]].concat()), Err(WireError::Trailing { extra: 1 }));
}

fn join_endpoint_msg(request_id: u16) -> ms::JoinGameEndpoint {
    ms::JoinGameEndpoint::new(request_id, vec![sock("192.0.2.7:4000")], [0xab; 32], JoinReach::Direct)
}

#[test]
fn mcp_join_game_endpoint_is_byte_exact() {
    use d2_bnet::layout::mcp_server as kms;
    use d2_bnet::wire::{Body, SockAddr, Writer};

    let minimal = check_mcp_server_0xe4(
        join_endpoint_msg(0x0102).into(),
        &cat(&[b"\x01\x00\x02\x01\x01", &endpoint_candidate(4, &[192, 0, 2, 7], 4000), &[0xab; 32], b"\x00\x00\x00"]),
    );
    assert_eq!(minimal.opcode, 0xe4);
    let kms::McpServerBody::JoinGameEndpoint(body) = minimal.body else { panic!("JoinGameEndpoint layout") };
    assert_eq!((body.version, body.flags, body.request_id, body.num_candidates), (1, 0, 0x0102, 1));
    assert_eq!((body.candidates[0].family, body.candidates[0].port, body.reach, body.ticket_len), (4, 4000, 0, 0));

    let candidates = vec![
        sock("[2001:db8::1]:4000"),
        sock("[2001:db8:1:2:3:4:5:6]:65535"),
        sock("[fe80::1]:1"),
        sock("203.0.113.9:4000"),
    ];
    let ticket: Vec<u8> = (0..=255u8).cycle().take(700).collect();
    let maximal = ms::JoinGameEndpoint {
        version: 1,
        player_hosted: true,
        reissue: true,
        request_id: 0xfffe,
        candidates: candidates.clone(),
        node_cert_sha256: [0x5a; 32],
        reach: JoinReach::Punch,
        ticket: ticket.clone(),
    };
    let mut expected = vec![1, 3, 0xfe, 0xff, 4];
    for candidate in &candidates {
        let mut w = Writer::new();
        SockAddr(*candidate).encode(&mut w).unwrap();
        expected.extend(w.into_inner());
    }
    expected.extend([0x5a; 32]);
    expected.extend([1, 0xbc, 0x02]);
    expected.extend(&ticket);
    let parsed = check_mcp_server_0xe4(maximal.clone().into(), &expected);
    let kms::McpServerBody::JoinGameEndpoint(body) = parsed.body else { panic!("JoinGameEndpoint layout") };
    assert_eq!((body.flags, body.num_candidates, body.reach, body.ticket_len), (3, 4, 1, 700));
    assert_eq!(body.ticket, ticket);
    let ms::McpServer::JoinGameEndpoint(decoded) = McpServer::decode(0xe4, &expected).unwrap() else { panic!("0xe4") };
    assert_eq!(decoded, maximal);
    assert_eq!((decoded.flags(), ms::JOIN_GAME_ENDPOINT_ID, ms::JOIN_GAME_ENDPOINT_VERSION), (3, 0xe4, 1));
    assert_eq!(ms::JOIN_GAME_ENDPOINT_FLAG_PLAYER_HOSTED | ms::JOIN_GAME_ENDPOINT_FLAG_REISSUE, 3);

    let one_flag = ms::JoinGameEndpoint { player_hosted: true, ..join_endpoint_msg(1) };
    assert_eq!(one_flag.to_body().unwrap()[1], 1);
    let one_flag = ms::JoinGameEndpoint { reissue: true, ..join_endpoint_msg(1) };
    assert_eq!(one_flag.to_body().unwrap()[1], 2);
}

#[test]
fn mcp_join_game_endpoint_rejects_malformed_bodies() {
    use d2_bnet::layout::mcp_server as kms;
    use d2_bnet::wire::{Body, WireError};

    let good = join_endpoint_msg(7).to_body().unwrap();
    assert!(McpServer::decode(0xe4, &good).is_ok());
    let candidate = endpoint_candidate(4, &[192, 0, 2, 7], 4000);
    let second = endpoint_candidate(4, &[192, 0, 2, 8], 4000);
    let tail = |ticket: &[u8]| cat(&[&[0xab; 32], &[0, ticket.len() as u8, 0], ticket]);
    let body = |version: u8, flags: u8, count: u8, candidates: &[&[u8]], tail: &[u8]| {
        cat(&[&[version, flags, 7, 0, count], &candidates.concat(), tail])
    };
    let empty = tail(&[]);
    assert!(McpServer::decode(0xe4, &body(1, 0, 1, &[&candidate], &empty)).is_ok());

    let mut cases: Vec<(&str, Vec<u8>)> = vec![
        ("version 0", body(0, 0, 1, &[&candidate], &empty)),
        ("version 2", body(2, 0, 1, &[&candidate], &empty)),
        ("reserved flag bit 2", body(1, 4, 1, &[&candidate], &empty)),
        ("reserved flag bit 7", body(1, 0x80, 1, &[&candidate], &empty)),
        ("zero candidates", body(1, 0, 0, &[], &empty)),
        ("five candidates", body(1, 0, 5, &[&candidate, &second, &endpoint_candidate(4, &[192, 0, 2, 9], 4000), &endpoint_candidate(4, &[192, 0, 2, 10], 4000), &endpoint_candidate(4, &[192, 0, 2, 11], 4000)], &empty)),
        ("duplicate candidate", body(1, 0, 2, &[&candidate, &candidate], &empty)),
        ("unknown family", body(1, 0, 1, &[&endpoint_candidate(5, &[192, 0, 2, 7], 4000)], &empty)),
        ("dirty v4 padding", body(1, 0, 1, &[&{ let mut c = candidate.clone(); c[16] = 1; c }], &empty)),
        ("zero port", body(1, 0, 1, &[&endpoint_candidate(4, &[192, 0, 2, 7], 0)], &empty)),
        ("mapped v6", body(1, 0, 1, &[&endpoint_candidate(6, &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 0, 2, 7], 4000)], &empty)),
        ("candidate count past the body", body(1, 0, 4, &[&candidate], &empty)),
        ("unknown reach", body(1, 0, 1, &[&candidate], &cat(&[&[0xab; 32], &[2, 0, 0]]))),
        ("ticket longer than the body", body(1, 0, 1, &[&candidate], &cat(&[&[0xab; 32], &[0, 5, 0], b"abc"]))),
        ("trailing byte", cat(&[&good, &[0]])),
        ("truncated fingerprint", good[..good.len() - 4].to_vec()),
        ("empty", Vec::new()),
    ];
    cases.push(("only the header", good[..5].to_vec()));
    let codec_only = ["unknown family", "dirty v4 padding", "zero port", "mapped v6", "duplicate candidate", "trailing byte"];
    for (name, bytes) in &cases {
        assert!(McpServer::decode(0xe4, bytes).is_err(), "{name} must not decode");
        if !codec_only.contains(name) {
            assert!(kms::McpServer::decode(&mcp_frame(0xe4, bytes).unwrap()).is_err(), "{name} must not parse in the layout");
        }
    }
    assert_eq!(McpServer::decode(0xe4, &cat(&[&good, &[0]])), Err(WireError::Trailing { extra: 1 }));

    let invalid = [
        ms::JoinGameEndpoint { version: 2, ..join_endpoint_msg(1) },
        ms::JoinGameEndpoint { candidates: vec![], ..join_endpoint_msg(1) },
        ms::JoinGameEndpoint { candidates: vec![sock("192.0.2.7:4000"), sock("192.0.2.7:4000")], ..join_endpoint_msg(1) },
        ms::JoinGameEndpoint { candidates: (1..=5).map(|i| sock(&format!("192.0.2.{i}:4000"))).collect(), ..join_endpoint_msg(1) },
        ms::JoinGameEndpoint { candidates: vec![sock("192.0.2.7:0")], ..join_endpoint_msg(1) },
        ms::JoinGameEndpoint { candidates: vec![sock("[::ffff:192.0.2.7]:4000")], ..join_endpoint_msg(1) },
        ms::JoinGameEndpoint { ticket: vec![0; 0x1_0000], ..join_endpoint_msg(1) },
    ];
    for message in invalid {
        assert!(message.to_body().is_err(), "{message:?} must not encode");
    }
}

#[test]
fn flood_of_stale_endpoints_cannot_evict_the_matching_one() {
    let (mut mcp, realm) = session(TransportPolicy::QuicOnly, |realm| {
        let (request_id, _) = realm.join_request();
        realm.endpoint(request_id, 0xaa, &["[2001:db8::42]:4000"]);
        // Twenty stale 0xE4 packets with unrelated request IDs arrive before the 0x04 answer.
        for offset in 1..=20u16 {
            realm.endpoint(request_id.wrapping_add(offset), 0x11, &["192.0.2.99:4000"]);
        }
        realm.join_reply(request_id, 0);
    });
    let (_, endpoint) = mcp.join_game_with_endpoint("alpha", "").unwrap();
    let endpoint = endpoint.unwrap();
    assert_eq!(endpoint.node_fp, [0xaa; 32]);
    assert_eq!(endpoint.candidates, [sock("[2001:db8::42]:4000")]);
    realm.join().unwrap();
}

#[test]
fn orphan_endpoint_without_join_answer_is_a_protocol_error() {
    let (mut mcp, realm) = session(TransportPolicy::QuicOnly, |realm| {
        let (request_id, _) = realm.join_request();
        realm.endpoint(request_id, 0xbb, &["192.0.2.7:4000"]);
        // Never send 0x04; hold the stream open until the client times out.
        thread::sleep(Duration::from_millis(250));
    });
    mcp.set_timeout(Duration::from_millis(80));
    let why = protocol_error(mcp.join_game_with_endpoint("orphan", ""));
    assert!(why.contains("0xE4"), "{why}");
    realm.join().unwrap();
}
