//! The client session over an existing peer stream: the `*_over` joins, and the join that resumes after a combined
//! realm-proof and mod negotiation.
#![cfg(all(feature = "client", feature = "server"))]

use std::io::{ErrorKind, Read, Write};
use std::thread;
use std::time::Duration;

use d2_gs::d2gs::{GameLogon, Session, WorldEvent, write_gs_preface};
use d2_gs::d2gs_compression::Codebook;
use d2_gs::d2gs_messages::{ServerMessage, s2c};
use d2_gs::d2r::{self, ModManifest, ProofChallenge, ProofPresentation, ProofResult, Profile};
use d2_gs::open_game;
use d2_transport::PeerStream;

const TIMEOUT: Duration = Duration::from_secs(5);

fn logon() -> GameLogon<'static> {
    GameLogon { game_hash: 0x1234_5678, game_token: 0x1234, character_class: 3, locale: 0, character_name: "OverHero" }
}

fn read_frame(stream: &mut PeerStream, len: usize) -> Vec<u8> {
    let mut frame = vec![0; len];
    stream.read_exact(&mut frame).unwrap();
    frame
}

/// Flags, loading and load success, then the client's act request.
fn finish_join(stream: &mut PeerStream) {
    let flags = ServerMessage::GameFlags(s2c::GameFlags { difficulty: 1, arena_flags: 4, expansion: 1, ladder: 0 });
    let bootstrap = [flags.encode(), vec![0x00, 0x02]].concat();
    stream.write_all(&Codebook::default().deflate_frame(&bootstrap).unwrap()).unwrap();
    assert_eq!(read_frame(stream, 1), [0x6B]);
}

#[test]
fn connect_over_a_tcp_peer_stream_is_byte_identical_to_connect() {
    let (client, mut server) = PeerStream::test_pair().unwrap();
    let served = thread::spawn(move || {
        server.write_all(&open_game::GREETING).unwrap();
        // The first client bytes are the login itself: no preface precedes it on TCP.
        let login = read_frame(&mut server, 37);
        assert_eq!(login, logon().encode().unwrap());
        finish_join(&mut server);
        server
    });
    let session = Session::connect_over(client, &logon(), TIMEOUT).unwrap();
    assert!(session.is_compressed());
    assert_eq!((session.flags.difficulty, session.flags.expansion), (1, true));
    assert_eq!(session.d2r_profile(), None);
    served.join().unwrap();
}

#[test]
fn connect_realm_d2r_over_negotiates_profile_and_mods_before_the_login() {
    let profile = Profile::new(95032, d2r::ALL_CAPABILITIES);
    let (client, mut server) = PeerStream::test_pair().unwrap();
    let served = thread::spawn(move || {
        d2r::negotiate_server_with_mods(&mut server, profile, &ModManifest::default()).unwrap();
        server.write_all(&open_game::GREETING).unwrap();
        let login = read_frame(&mut server, 37);
        assert_eq!(login[0], 0x68);
        finish_join(&mut server);
    });
    let session = Session::connect_realm_d2r_over(client, &logon(), TIMEOUT, profile).unwrap();
    assert_eq!(session.d2r_profile(), Some(profile));
    assert_eq!(session.mod_manifest(), Some(&ModManifest::default()));
    served.join().unwrap();
}

#[test]
fn connect_realm_d2r_over_refuses_a_partial_profile_before_any_io() {
    for rejected in [
        Profile::new(95032, d2r::REQUIRED_CAPABILITIES),
        Profile::new(95032, d2r::STASH_CAPABILITIES),
        Profile::new(95032, d2r::EXTENDED_STASH_CAPABILITIES),
        Profile::new(95032, d2r::EXTENDED_CAPABILITIES | 0x20),
        Profile::new(95032, d2r::ALL_CAPABILITIES).with_realm_proof(),
    ] {
        let (client, _server) = PeerStream::test_pair().unwrap();
        let error = Session::connect_realm_d2r_over(client, &logon(), TIMEOUT, rejected).err().unwrap();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput, "{rejected:?}");
    }
}

#[test]
fn connect_realm_d2r_over_accepts_extended_profile_before_the_login() {
    let profile = Profile::new(95032, d2r::EXTENDED_CAPABILITIES);
    let (client, mut server) = PeerStream::test_pair().unwrap();
    let served = thread::spawn(move || {
        d2r::negotiate_server_with_mods(&mut server, profile, &ModManifest::default()).unwrap();
        server.write_all(&open_game::GREETING).unwrap();
        let login = read_frame(&mut server, 37);
        assert_eq!(login[0], 0x68);
        finish_join(&mut server);
    });
    let session = Session::connect_realm_d2r_with_mods_over(client, &logon(), TIMEOUT, profile, &[]).unwrap();
    assert_eq!(session.d2r_profile(), Some(profile));
    assert_eq!(session.mod_manifest(), Some(&ModManifest::default()));
    served.join().unwrap();
}

#[test]
fn resume_after_proof_continues_a_combined_negotiation_into_the_game() {
    let profile = Profile::new(95032, d2r::ALL_CAPABILITIES).with_realm_proof();
    let challenge = ProofChallenge::new(30, [5; 32]);
    let (mut client, mut server) = PeerStream::test_pair().unwrap();
    let served = {
        let challenge = challenge.clone();
        thread::spawn(move || {
            d2r::negotiate_server_with_proof_and_mods(
                &mut server,
                profile,
                &challenge,
                |_| ProofResult::accepted(),
                &ModManifest::default(),
            )
            .unwrap();
            server.write_all(&open_game::GREETING).unwrap();
            assert_eq!(read_frame(&mut server, 37)[0], 0x68);
            finish_join(&mut server);
            let event = d2r::Event::TerrorZone(d2r::TerrorZone { enabled: false, zone_id: 0, expires_at: 0, levels: vec![] });
            server.write_all(&Codebook::default().deflate_frame(&event.encode().unwrap()).unwrap()).unwrap();
            server
        })
    };
    write_gs_preface(&mut client, None).unwrap();
    let outcome = d2r::negotiate_client_proof_and_mods(&mut client, profile, &[], |_| {
        Ok(ProofPresentation::new(vec![0xAB; d2r::PROOF_SIZE], vec![0xCD; 64], [7; d2r::MACHINE_HASH_SIZE]))
    })
    .unwrap();
    assert_eq!(outcome.challenge, challenge);
    let base = outcome.base_profile;
    let mut session = Session::resume_after_proof(client, &logon(), outcome).unwrap();
    assert_eq!(session.d2r_profile(), Some(base));
    let mut frame = Vec::new();
    assert_eq!(session.next_world_frame(&mut frame).unwrap(), Some(WorldEvent::Other(0xe0)));
    served.join().unwrap();
}

#[test]
fn session_socket_controls_work_through_a_peer_stream_wire() {
    let (client, mut server) = PeerStream::test_pair().unwrap();
    let served = thread::spawn(move || {
        server.write_all(&open_game::GREETING).unwrap();
        read_frame(&mut server, 37);
        finish_join(&mut server);
        thread::sleep(Duration::from_millis(100));
        server
    });
    let mut session = Session::connect_over(client, &logon(), TIMEOUT).unwrap();
    session.set_read_timeout(Duration::from_millis(20)).unwrap();
    let mut frame = Vec::new();
    // Nothing is pending: the non-blocking poll reports a timeout-class error and leaves the stream usable.
    let error = session.try_next_world_frame(&mut frame).unwrap_err();
    assert!(matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut), "{error}");
    served.join().unwrap();
}

#[cfg(feature = "quic")]
#[test]
fn connect_over_quic_sends_preface_before_greeting_without_deadlock() {
    use d2_transport::ServerTrust;
    use d2_transport::preface::{GsPreface, PREFACE_DEADLINE};
    use d2_transport::quic::{ALPN_GS, Identity, QuicEndpoint, ServerEndpointConfig};

    let identity = Identity::generate_self_signed(&["localhost".to_owned()]).unwrap();
    let fp = identity.fingerprint();
    let cfg = ServerEndpointConfig::new("127.0.0.1:0".parse().unwrap(), identity, vec![ALPN_GS.to_vec()]);
    let (_server_ep, listener) = QuicEndpoint::server(cfg).unwrap();
    let addr = listener.local_addr().unwrap();

    let served = thread::spawn(move || {
        let (mut server, _peer) = listener.accept().unwrap();
        assert!(server.is_quic());
        let preface = GsPreface::read_from_stream(&mut server, PREFACE_DEADLINE).unwrap();
        assert!(preface.ticket.is_empty());
        server.write_all(&open_game::GREETING).unwrap();
        let login = read_frame(&mut server, 37);
        assert_eq!(login, logon().encode().unwrap());
        finish_join(&mut server);
        server
    });

    let client_ep = QuicEndpoint::client_default().unwrap();
    let conn = client_ep.connect(addr, ALPN_GS, &ServerTrust::Pinned { fingerprint: fp }, None).unwrap();
    let stream = PeerStream::from(conn.open_bi().unwrap());
    let mut session = Session::connect_over(stream, &logon(), TIMEOUT).unwrap();
    assert!(session.is_quic());
    assert!(session.is_compressed());
    assert_eq!((session.flags.difficulty, session.flags.expansion), (1, true));
    session.send(d2_gs::d2gs::Command::Leave).unwrap();
    let mut server = served.join().unwrap();
    let leave = thread::spawn(move || {
        let mut buf = Vec::new();
        server.read_to_end(&mut buf).unwrap();
        let _ = server.finish_and_drain(TIMEOUT);
        buf
    });
    session.finish_and_drain(TIMEOUT).unwrap();
    assert_eq!(leave.join().unwrap(), vec![0x69]);
}
