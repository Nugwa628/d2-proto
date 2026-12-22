#![cfg(all(feature = "client", feature = "server"))]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::thread;
use std::time::Duration;

use d2_bnet::bncs_client::{self as bc, BncsClient};
use d2_bnet::bncs_server::{self as bs, BncsServer};
use d2_bnet::frame::{PROTOCOL_BNCS, bncs_frame, mcp_frame, split_bncs, split_mcp};
use d2_bnet::layout::{bncs_client as kbc, bncs_server as kbs, mcp_client as kmc, mcp_server as kms};
use d2_bnet::mcp_client::{self as mc, McpClient};
use d2_bnet::mcp_server::{self as ms, McpServer};
use d2_bnet::session::{Config, JoinEndpoint, JoinReach, McpSession, RealmTicket};
use d2_bnet::wire::{Body, Ipv4, SockAddr, WireError, Writer};

fn cat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

fn le16(v: u16) -> [u8; 2] {
    v.to_le_bytes()
}

fn le32(v: u32) -> [u8; 4] {
    v.to_le_bytes()
}

fn le64(v: u64) -> [u8; 8] {
    v.to_le_bytes()
}

fn sock(s: &str) -> SocketAddr {
    s.parse().expect("valid socket address")
}

fn sock_bytes(addr: SocketAddr) -> Vec<u8> {
    let mut w = Writer::new();
    SockAddr(addr).encode(&mut w).expect("valid SockAddr");
    w.into_inner()
}

macro_rules! layout_check {
    ($name:expr, $framed:expr, $id:expr, $parsed:expr) => {{
        let parsed = $parsed.unwrap_or_else(|e| panic!("{} layout: {e}", $name));
        assert_eq!(i64::from(parsed.opcode), i64::from($id), "{} opcode", $name);
        assert!(parsed.trailing.is_empty(), "{} frame not consumed", $name);
        assert!(parsed.body_rest.is_empty(), "{} layout body not consumed", $name);
        assert_eq!(parsed.encode(), $framed, "{} layout re-encode", $name);
        parsed
    }};
}

fn check_mcp_client(message: McpClient, body: &[u8]) -> kmc::McpClient {
    let name = message.name();
    assert_eq!(message.encode_body().unwrap(), body, "{name} encode");
    assert_eq!(McpClient::decode(message.id(), body).unwrap(), message, "{name} decode");
    let framed = mcp_frame(message.id(), body).unwrap();
    let frame = split_mcp(&framed).unwrap().unwrap();
    assert_eq!((frame.id, frame.body, frame.size), (message.id(), body, framed.len()));
    layout_check!(name, framed, message.id(), kmc::McpClient::decode(&framed))
}

fn check_mcp_server(message: McpServer, body: &[u8]) -> kms::McpServer {
    let name = message.name();
    assert_eq!(message.encode_body().unwrap(), body, "{name} encode");
    assert_eq!(McpServer::decode(message.id(), body).unwrap(), message, "{name} decode");
    let framed = mcp_frame(message.id(), body).unwrap();
    let frame = split_mcp(&framed).unwrap().unwrap();
    assert_eq!((frame.id, frame.body, frame.size), (message.id(), body, framed.len()));
    layout_check!(name, framed, message.id(), kms::McpServer::decode(&framed))
}

fn check_bncs_client(message: BncsClient, body: &[u8]) -> kbc::BncsClient {
    let name = message.name();
    assert_eq!(message.encode_body().unwrap(), body, "{name} encode");
    assert_eq!(BncsClient::decode(message.id(), body).unwrap(), message, "{name} decode");
    let framed = bncs_frame(message.id(), body).unwrap();
    let frame = split_bncs(&framed).unwrap().unwrap();
    assert_eq!((frame.id, frame.body, frame.size), (message.id(), body, framed.len()));
    layout_check!(name, framed, message.id(), kbc::BncsClient::decode(&framed))
}

fn check_bncs_server(message: BncsServer, body: &[u8]) -> kbs::BncsServer {
    let name = message.name();
    assert_eq!(message.encode_body().unwrap(), body, "{name} encode");
    assert_eq!(BncsServer::decode(message.id(), body).unwrap(), message, "{name} decode");
    let framed = bncs_frame(message.id(), body).unwrap();
    let frame = split_bncs(&framed).unwrap().unwrap();
    assert_eq!((frame.id, frame.body, frame.size), (message.id(), body, framed.len()));
    layout_check!(name, framed, message.id(), kbs::BncsServer::decode(&framed))
}

#[test]
fn region_id_validator_enforces_ascii_slug_bounds() {
    for good in ["a", "0", "-", "us-east-1", "eu-central-01234"] {
        assert!(mc::is_valid_region_id(good), "{good} should be valid");
        assert!(ms::is_valid_region_id(good), "{good} should be valid");
    }
    for bad in ["", "US-EAST", "us_east", "us east", "us.east", "us\0east", "a-123456789012345", "ü"] {
        assert!(!mc::is_valid_region_id(bad), "{bad:?} should be invalid");
    }
}

#[test]
fn mcp_0xe5_client_round_trip_and_bounds() {
    assert_eq!(
        (
            mc::REALM_REGIONS_ID,
            mc::REALM_REGIONS_VERSION,
            mc::MAX_REGION_ID_LEN,
            mc::MAX_REGION_CATALOG_ENTRIES,
            mc::REALM_REGIONS_CLIENT_KIND_CREATE_PREF,
            mc::REALM_REGIONS_CLIENT_KIND_REQUEST_CATALOG,
            mc::REALM_REGIONS_CLIENT_KIND_ALT_REACH_ADDR,
            mc::CREATE_PREF_FLAG_ALLOW_COMMUNITY,
        ),
        (0xe5, 1, 16, 32, 0, 1, 2, 0x01)
    );
    assert!(McpClient::IDS.contains(&0xe5));

    let req_cat = check_mcp_client(mc::RealmRegions::RequestCatalog.into(), &[1, 1]);
    let kmc::McpClientBody::RealmRegions(body) = req_cat.body else { panic!("RealmRegions layout") };
    assert_eq!((body.version, body.kind, body.create_pref.is_some(), body.alt_reach_addr.is_some()), (1, 1, false, false));

    let empty_pref = mc::RealmRegions::CreateGamePreference {
        request_id: 4,
        preferred_region: None,
        allow_community: false,
        client_rtts: vec![],
    };
    check_mcp_client(empty_pref.into(), &[1, 0, 4, 0, 0, 0, 0]);

    let pref = mc::RealmRegions::CreateGamePreference {
        request_id: 0x1234,
        preferred_region: Some("us-east".into()),
        allow_community: true,
        client_rtts: vec![("us-east".into(), 22), ("eu-west".into(), 110)],
    };
    let expected = cat(&[
        &[1, 0],
        &le16(0x1234),
        &[0x01, 7],
        b"us-east",
        &[2, 7],
        b"us-east",
        &le16(22),
        &[7],
        b"eu-west",
        &le16(110),
    ]);
    let parsed = check_mcp_client(pref.into(), &expected);
    let kmc::McpClientBody::RealmRegions(body) = parsed.body else { panic!("RealmRegions layout") };
    let cp = body.create_pref.expect("create_pref");
    assert_eq!((cp.request_id, cp.flags, cp.num_rtts), (0x1234, 1, 2));

    let max_rtts: Vec<(String, u16)> = (0..32).map(|i| (format!("region-bucket-{i:02}"), i as u16 * 5)).collect();
    let max_pref = mc::RealmRegions::CreateGamePreference {
        request_id: u16::MAX,
        preferred_region: Some("region-bucket-00".into()),
        allow_community: true,
        client_rtts: max_rtts,
    };
    let bytes = max_pref.to_body().unwrap();
    check_mcp_client(max_pref.into(), &bytes);

    let alt_v4_addr = sock("198.51.100.42:51234");
    let alt_v4_ts = 1_700_000_555u64;
    let alt_v4_hmac = [0xABu8; 16];
    let alt_v4 = mc::RealmRegions::AltReachAddr {
        observed_addr: SockAddr(alt_v4_addr),
        issued_unix_secs: alt_v4_ts,
        hmac: alt_v4_hmac,
    };
    let expected_v4 = cat(&[&[1, 2], &sock_bytes(alt_v4_addr), &le64(alt_v4_ts), &alt_v4_hmac]);
    assert_eq!(expected_v4.len(), 45);
    let parsed_v4 = check_mcp_client(alt_v4.into(), &expected_v4);
    let kmc::McpClientBody::RealmRegions(body_v4) = parsed_v4.body else { panic!("RealmRegions layout") };
    let layout_v4 = body_v4.alt_reach_addr.expect("alt_reach_addr v4");
    assert_eq!((layout_v4.family, layout_v4.port, layout_v4.issued_unix_secs), (4, 51234, alt_v4_ts));
    assert_eq!(layout_v4.hmac, alt_v4_hmac);

    let alt_v6_addr = sock("[2001:4860::42]:61234");
    let alt_v6_ts = 1_700_000_999u64;
    let alt_v6_hmac = [0xCDu8; 16];
    let alt_v6 = mc::RealmRegions::AltReachAddr {
        observed_addr: SockAddr(alt_v6_addr),
        issued_unix_secs: alt_v6_ts,
        hmac: alt_v6_hmac,
    };
    let expected_v6 = cat(&[&[1, 2], &sock_bytes(alt_v6_addr), &le64(alt_v6_ts), &alt_v6_hmac]);
    assert_eq!(expected_v6.len(), 45);
    let parsed_v6 = check_mcp_client(alt_v6.into(), &expected_v6);
    let kmc::McpClientBody::RealmRegions(body_v6) = parsed_v6.body else { panic!("RealmRegions layout") };
    let layout_v6 = body_v6.alt_reach_addr.expect("alt_reach_addr v6");
    assert_eq!((layout_v6.family, layout_v6.port, layout_v6.issued_unix_secs), (6, 61234, alt_v6_ts));
    assert_eq!(layout_v6.hmac, alt_v6_hmac);
}

#[test]
fn mcp_0xe5_client_rejects_malformed_inputs() {
    let good = mc::RealmRegions::CreateGamePreference {
        request_id: 2,
        preferred_region: Some("us-east".into()),
        allow_community: true,
        client_rtts: vec![("us-east".into(), 15)],
    }
    .to_body()
    .unwrap();
    assert!(McpClient::decode(0xe5, &good).is_ok());

    let invalid_bodies: Vec<(&str, Vec<u8>, bool)> = vec![
        ("bad version 0", vec![0, 1], true),
        ("bad version 2", vec![2, 1], true),
        ("truncated kind 2", vec![1, 2], true),
        ("bad kind 3", vec![1, 3], true),
        ("alt_reach_addr bad family 5", cat(&[&[1, 2, 5], &[0; 16], &[0x10, 0x00], &le64(1), &[0; 16]]), true),
        ("alt_reach_addr v4 unspecified", cat(&[&[1, 2, 4], &[0; 16], &[0x10, 0x00], &le64(1), &[0; 16]]), false),
        ("alt_reach_addr v4 broadcast", cat(&[&[1, 2, 4, 255, 255, 255, 255], &[0; 12], &[0x10, 0x00], &le64(1), &[0; 16]]), false),
        ("alt_reach_addr v4 multicast", cat(&[&[1, 2, 4, 224, 0, 0, 1], &[0; 12], &[0x10, 0x00], &le64(1), &[0; 16]]), false),
        ("alt_reach_addr v6 unspecified", cat(&[&[1, 2, 6], &[0; 16], &[0x10, 0x00], &le64(1), &[0; 16]]), false),
        ("alt_reach_addr v6 mapped", cat(&[&[1, 2, 6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 198, 51, 100, 1], &[0x10, 0x00], &le64(1), &[0; 16]]), false),
        ("alt_reach_addr port 0", cat(&[&[1, 2, 4, 198, 51, 100, 1], &[0; 12], &[0, 0], &le64(1), &[0; 16]]), false),
        ("unknown flag bit", vec![1, 0, 2, 0, 0x02, 0, 0], true),
        ("preferred_region_len 17", cat(&[&[1, 0, 2, 0, 0, 17], &[b'a'; 17], &[0]]), true),
        ("preferred_region uppercase", cat(&[&[1, 0, 2, 0, 0, 2], b"US", &[0]]), false),
        ("preferred_region non-utf8", vec![1, 0, 2, 0, 0, 1, 0xff, 0], false),
        ("num_rtts 33", cat(&[&[1, 0, 2, 0, 0, 0, 33], &vec![1, b'a', 1, 0].repeat(33)]), true),
        ("rtt region_id_len 0", vec![1, 0, 2, 0, 0, 0, 1, 0, 10, 0], true),
        ("rtt region_id_len 17", cat(&[&[1, 0, 2, 0, 0, 0, 1, 17], &[b'a'; 17], &[10, 0]]), true),
        ("rtt region_id bad char", cat(&[&[1, 0, 2, 0, 0, 0, 1, 3], b"a_b", &[10, 0]]), false),
        ("duplicate rtt region_id", cat(&[&[1, 0, 2, 0, 0, 0, 2, 2], b"us", &[10, 0, 2], b"us", &[20, 0]]), false),
    ];
    for (name, bytes, layout_rejects) in invalid_bodies {
        assert!(McpClient::decode(0xe5, &bytes).is_err(), "{name} must fail decode");
        if layout_rejects {
            assert!(kmc::McpClient::decode(&mcp_frame(0xe5, &bytes).unwrap()).is_err(), "{name} must fail layout");
        }
    }
    for cut in 0..good.len() {
        assert!(McpClient::decode(0xe5, &good[..cut]).is_err(), "truncated at {cut}");
    }
    assert_eq!(McpClient::decode(0xe5, &cat(&[&good, &[0]])), Err(WireError::Trailing { extra: 1 }));
    assert_eq!(McpClient::decode(0xe5, &[1, 1, 0]), Err(WireError::Trailing { extra: 1 }));

    for bad in [
        mc::RealmRegions::CreateGamePreference {
            request_id: 1,
            preferred_region: Some(String::new()),
            allow_community: false,
            client_rtts: vec![],
        },
        mc::RealmRegions::CreateGamePreference {
            request_id: 1,
            preferred_region: Some("BAD".into()),
            allow_community: false,
            client_rtts: vec![],
        },
        mc::RealmRegions::CreateGamePreference {
            request_id: 1,
            preferred_region: None,
            allow_community: false,
            client_rtts: vec![("us-east".into(), 10), ("us-east".into(), 20)],
        },
        mc::RealmRegions::CreateGamePreference {
            request_id: 1,
            preferred_region: None,
            allow_community: false,
            client_rtts: (0..33).map(|i| (format!("r-{i}"), i as u16)).collect(),
        },
        mc::RealmRegions::AltReachAddr {
            observed_addr: SockAddr(sock("0.0.0.0:4000")),
            issued_unix_secs: 1,
            hmac: [0; 16],
        },
        mc::RealmRegions::AltReachAddr {
            observed_addr: SockAddr(sock("255.255.255.255:4000")),
            issued_unix_secs: 1,
            hmac: [0; 16],
        },
        mc::RealmRegions::AltReachAddr {
            observed_addr: SockAddr(SocketAddr::from(([224, 0, 0, 1], 4000))),
            issued_unix_secs: 1,
            hmac: [0; 16],
        },
        mc::RealmRegions::AltReachAddr {
            observed_addr: SockAddr(sock("[::ffff:198.51.100.1]:4000")),
            issued_unix_secs: 1,
            hmac: [0; 16],
        },
        mc::RealmRegions::AltReachAddr {
            observed_addr: SockAddr(sock("198.51.100.1:0")),
            issued_unix_secs: 1,
            hmac: [0; 16],
        },
    ] {
        assert!(matches!(bad.to_body(), Err(WireError::InvalidValue { .. })), "{bad:?} must not encode");
    }

    let good_alt = mc::RealmRegions::AltReachAddr {
        observed_addr: SockAddr(sock("198.51.100.1:4000")),
        issued_unix_secs: 100,
        hmac: [7; 16],
    }
    .to_body()
    .unwrap();
    for cut in 0..good_alt.len() {
        assert!(McpClient::decode(0xe5, &good_alt[..cut]).is_err(), "alt truncated at {cut}");
    }
    assert_eq!(McpClient::decode(0xe5, &cat(&[&good_alt, &[0]])), Err(WireError::Trailing { extra: 1 }));
}

#[test]
fn mcp_0xe5_server_round_trip_and_bounds() {
    assert_eq!(
        (
            ms::REALM_REGIONS_ID,
            ms::REALM_REGIONS_VERSION,
            ms::MAX_REGION_ID_LEN,
            ms::MAX_REGION_LABEL_LEN,
            ms::MAX_HOST_NAME_LEN,
            ms::MAX_REGION_PROBE_ADDRS,
            ms::MAX_REGION_CATALOG_ENTRIES,
            ms::MAX_GAME_META_ENTRIES,
            ms::MAX_GAME_NAME_LEN,
        ),
        (0xe5, 1, 16, 48, 32, 4, 32, 64, 32)
    );
    assert_eq!(
        (
            ms::REALM_REGIONS_SERVER_KIND_CATALOG,
            ms::REALM_REGIONS_SERVER_KIND_GAME_META,
            ms::REGION_FLAG_PLAYER_HOSTED,
            ms::REGION_TIER_OFFICIAL,
            ms::REGION_TIER_COMMUNITY,
        ),
        (0, 1, 0x01, 1, 2)
    );
    assert!(McpServer::IDS.contains(&0xe5));

    check_mcp_server(ms::RealmRegions::RegionsCatalog { regions: vec![] }.into(), &[1, 0, 0]);
    check_mcp_server(ms::RealmRegions::GameMeta { entries: vec![] }.into(), &[1, 1, 0]);

    let a1 = sock("192.0.2.10:4000");
    let a2 = sock("[2001:db8::2]:4001");
    let catalog = ms::RealmRegions::RegionsCatalog {
        regions: vec![
            ms::RegionBucket {
                region_id: "us-east".into(),
                label: "US East".into(),
                tier: ms::REGION_TIER_OFFICIAL,
                player_hosted: false,
                host_name: String::new(),
                probe_addrs: vec![],
                active_games: 12,
                free_seats: 120,
            },
            ms::RegionBucket {
                region_id: "eu-west-1".into(),
                label: "EU West Café".into(),
                tier: ms::REGION_TIER_COMMUNITY,
                player_hosted: true,
                host_name: "HostAlpha".into(),
                probe_addrs: vec![a1, a2],
                active_games: 3,
                free_seats: 21,
            },
        ],
    };
    let expected_catalog = cat(&[
        &[1, 0, 2],
        &[7],
        b"us-east",
        &[7],
        b"US East",
        &[1, 0, 0, 0],
        &le16(12),
        &le16(120),
        &[9],
        b"eu-west-1",
        &["EU West Café".len() as u8],
        "EU West Café".as_bytes(),
        &[2, 1, 9],
        b"HostAlpha",
        &[2],
        &sock_bytes(a1),
        &sock_bytes(a2),
        &le16(3),
        &le16(21),
    ]);
    let parsed_cat = check_mcp_server(catalog.into(), &expected_catalog);
    let kms::McpServerBody::RealmRegions(body) = parsed_cat.body else { panic!("RealmRegions layout") };
    let kms::RealmRegionsPayload::RegionsCatalog(cat_layout) = body.payload else { panic!("RegionsCatalog layout") };
    assert_eq!(cat_layout.regions.len(), 2);

    let meta = ms::RealmRegions::GameMeta {
        entries: vec![
            ms::GameRegionMeta {
                game_name: "BaalRun-01".into(),
                region_id: "us-east".into(),
                player_hosted: true,
                host_name: "HostAlpha".into(),
            },
            ms::GameRegionMeta {
                game_name: "Trade".into(),
                region_id: String::new(),
                player_hosted: false,
                host_name: String::new(),
            },
        ],
    };
    let expected_meta = cat(&[
        &[1, 1, 2],
        &[10],
        b"BaalRun-01",
        &[7],
        b"us-east",
        &[1, 9],
        b"HostAlpha",
        &[5],
        b"Trade",
        &[0, 0, 0],
    ]);
    check_mcp_server(meta.into(), &expected_meta);

    let max_buckets = (0..32)
        .map(|i| ms::RegionBucket {
            region_id: format!("reg-id-max-{i:05}"),
            label: "L".repeat(48),
            tier: ms::REGION_TIER_COMMUNITY,
            player_hosted: true,
            host_name: "H".repeat(32),
            probe_addrs: (1..=4).map(|p| sock(&format!("192.0.2.{p}:{}", 4000 + p))).collect(),
            active_games: i as u16,
            free_seats: 100,
        })
        .collect();
    let max_cat = ms::RealmRegions::RegionsCatalog { regions: max_buckets };
    let max_cat_bytes = max_cat.to_body().unwrap();
    check_mcp_server(max_cat.into(), &max_cat_bytes);

    let max_meta = ms::RealmRegions::GameMeta {
        entries: (0..64)
            .map(|i| ms::GameRegionMeta {
                game_name: format!("game-entry-max-length-name-{i:05}"),
                region_id: "region-123456789".into(),
                player_hosted: i % 2 == 0,
                host_name: "H".repeat(32),
            })
            .collect(),
    };
    let max_meta_bytes = max_meta.to_body().unwrap();
    check_mcp_server(max_meta.into(), &max_meta_bytes);
}

#[test]
fn mcp_0xe5_server_rejects_malformed_inputs() {
    let bucket = || ms::RegionBucket {
        region_id: "us-east".into(),
        label: "US East".into(),
        tier: ms::REGION_TIER_OFFICIAL,
        player_hosted: false,
        host_name: String::new(),
        probe_addrs: vec![sock("192.0.2.1:4000")],
        active_games: 1,
        free_seats: 7,
    };
    let good_cat = ms::RealmRegions::RegionsCatalog { regions: vec![bucket()] }.to_body().unwrap();
    let good_meta = ms::RealmRegions::GameMeta {
        entries: vec![ms::GameRegionMeta {
            game_name: "Alpha".into(),
            region_id: "us-east".into(),
            player_hosted: true,
            host_name: "Host".into(),
        }],
    }
    .to_body()
    .unwrap();

    for body in [&good_cat[..], &good_meta[..]] {
        assert!(McpServer::decode(0xe5, body).is_ok());
        for cut in 0..body.len() {
            assert!(McpServer::decode(0xe5, &body[..cut]).is_err(), "truncated at {cut}");
        }
        assert_eq!(McpServer::decode(0xe5, &cat(&[body, &[0]])), Err(WireError::Trailing { extra: 1 }));
    }

    let dup_probe = cat(&[
        &[1, 0, 1, 2],
        b"us",
        &[2],
        b"US",
        &[1, 0, 0, 2],
        &sock_bytes(sock("192.0.2.1:4000")),
        &sock_bytes(sock("192.0.2.1:4000")),
        &[0, 0, 0, 0],
    ]);
    let bad_tier = cat(&[&[1, 0, 1, 2], b"us", &[2], b"US", &[3, 0, 0, 0, 0, 0, 0, 0]]);
    let bad_flags_cat = cat(&[&[1, 0, 1, 2], b"us", &[2], b"US", &[1, 2, 0, 0, 0, 0, 0, 0]]);
    let bad_ctrl_label = cat(&[&[1, 0, 1, 2], b"us", &[3], b"a\nb", &[1, 0, 0, 0, 0, 0, 0, 0]]);
    let bad_ctrl_host = cat(&[&[1, 0, 1, 2], b"us", &[2], b"US", &[1, 0, 2], b"a\0", &[0, 0, 0, 0, 0]]);
    let bad_flags_meta = cat(&[&[1, 1, 1, 1], b"g", &[0, 2, 0]]);
    let bad_region_meta = cat(&[&[1, 1, 1, 1], b"g", &[2], b"US", &[0, 0]]);
    let bad_utf8_game = vec![1, 1, 1, 1, 0xff, 0, 0, 0];

    for (name, bytes, layout_rejects) in [
        ("bad version", vec![2, 0, 0], true),
        ("bad kind", vec![1, 2, 0], true),
        ("catalog count 33", vec![1, 0, 33], true),
        ("meta count 65", vec![1, 1, 65], true),
        ("duplicate probe addr", dup_probe, false),
        ("bad tier 3", bad_tier, true),
        ("bad catalog flags", bad_flags_cat, true),
        ("ctrl in label", bad_ctrl_label, false),
        ("nul in host_name", bad_ctrl_host, false),
        ("bad meta flags", bad_flags_meta, true),
        ("uppercase meta region_id", bad_region_meta, false),
        ("non-utf8 game_name", bad_utf8_game, false),
    ] {
        assert!(McpServer::decode(0xe5, &bytes).is_err(), "{name} must fail decode");
        if layout_rejects {
            assert!(kms::McpServer::decode(&mcp_frame(0xe5, &bytes).unwrap()).is_err(), "{name} must fail layout");
        }
    }

    for bad in [
        ms::RealmRegions::RegionsCatalog { regions: vec![bucket(); 33] },
        ms::RealmRegions::RegionsCatalog { regions: vec![ms::RegionBucket { tier: 0, ..bucket() }] },
        ms::RealmRegions::RegionsCatalog { regions: vec![ms::RegionBucket { label: String::new(), ..bucket() }] },
        ms::RealmRegions::RegionsCatalog { regions: vec![ms::RegionBucket { label: "a".repeat(49), ..bucket() }] },
        ms::RealmRegions::RegionsCatalog { regions: vec![ms::RegionBucket { host_name: "a\tb".into(), ..bucket() }] },
        ms::RealmRegions::RegionsCatalog {
            regions: vec![ms::RegionBucket {
                probe_addrs: vec![sock("192.0.2.1:4000"), sock("192.0.2.1:4000")],
                ..bucket()
            }],
        },
        ms::RealmRegions::RegionsCatalog {
            regions: vec![ms::RegionBucket {
                probe_addrs: (1..=5).map(|p| sock(&format!("192.0.2.{p}:4000"))).collect(),
                ..bucket()
            }],
        },
        ms::RealmRegions::GameMeta {
            entries: vec![ms::GameRegionMeta {
                game_name: String::new(),
                region_id: String::new(),
                player_hosted: false,
                host_name: String::new(),
            }],
        },
        ms::RealmRegions::GameMeta {
            entries: vec![ms::GameRegionMeta {
                game_name: "ok".into(),
                region_id: "BAD".into(),
                player_hosted: false,
                host_name: String::new(),
            }],
        },
    ] {
        assert!(matches!(bad.to_body(), Err(WireError::InvalidValue { .. })), "{bad:?} must not encode");
    }
}

#[test]
fn bncs_0xe7_enroll_round_trip_bounds_and_errors() {
    assert_eq!(
        (
            bc::ENROLL_COMMUNITY_NODE_ID,
            bc::ENROLL_COMMUNITY_NODE_VERSION,
            bc::MAX_ENROLL_SEATS,
            bs::ENROLL_COMMUNITY_NODE_ID,
            bs::ENROLL_COMMUNITY_NODE_VERSION,
            bs::MAX_ENROLL_NODE_ID_LEN,
            bs::MAX_ENROLL_ENDPOINT_LEN,
            bs::MAX_ENROLL_BUNDLE_LEN,
            bs::MAX_ENROLL_MESSAGE_LEN,
            bs::MAX_ENROLL_SEATS,
        ),
        (0xe7, 1, 256, 0xe7, 1, 64, 255, 4096, 255, 256)
    );
    assert!(BncsClient::IDS.contains(&0xe7) && BncsServer::IDS.contains(&0xe7));

    let req = bc::EnrollCommunityNode {
        node_fp: [0x11; 32],
        region: "us-west-2".into(),
        label: "West Community Node".into(),
        max_seats: 64,
        mod_manifest_sha256: [0x22; 32],
    };
    let req_expected = cat(&[
        &[1],
        &[0x11; 32],
        &[9],
        b"us-west-2",
        &[19],
        b"West Community Node",
        &le16(64),
        &[0x22; 32],
    ]);
    let parsed_req = check_bncs_client(req.clone().into(), &req_expected);
    assert_eq!(parsed_req.opcode, 0xe7);

    let max_req = bc::EnrollCommunityNode {
        node_fp: [0xaa; 32],
        region: "a".repeat(16),
        label: "L".repeat(48),
        max_seats: 256,
        mod_manifest_sha256: [0xbb; 32],
    };
    let max_req_bytes = max_req.to_body().unwrap();
    check_bncs_client(max_req.into(), &max_req_bytes);

    let ok_reply = bs::EnrollCommunityNode::Ok {
        node_id: "node-west-01".into(),
        gsid: 42,
        expires_at_unix: 1_800_000_000,
        hub_endpoint: "hub.example.net:6112".into(),
        hub_fp: [0x33; 32],
        ticket_verify_key: [0x44; 32],
        bundle: "line1=secret\nline2=token\tvalue".into(),
    };
    let ok_expected = cat(&[
        &[1, 0, 12],
        b"node-west-01",
        &le16(42),
        &le64(1_800_000_000),
        &[20],
        b"hub.example.net:6112",
        &[0x33; 32],
        &[0x44; 32],
        &le16(30),
        b"line1=secret\nline2=token\tvalue",
    ]);
    let parsed_ok = check_bncs_server(ok_reply.into(), &ok_expected);
    assert_eq!(parsed_ok.opcode, 0xe7);

    let max_ok = bs::EnrollCommunityNode::Ok {
        node_id: "n".repeat(64),
        gsid: u16::MAX,
        expires_at_unix: u64::MAX,
        hub_endpoint: "e".repeat(255),
        hub_fp: [0x55; 32],
        ticket_verify_key: [0x66; 32],
        bundle: "b".repeat(4096),
    };
    let max_ok_bytes = max_ok.to_body().unwrap();
    check_bncs_server(max_ok.into(), &max_ok_bytes);

    let errors = [
        (bs::EnrollCommunityNodeError::IdentityRequired, 1u32),
        (bs::EnrollCommunityNodeError::ManifestMismatch, 2),
        (bs::EnrollCommunityNodeError::RateLimited, 3),
        (bs::EnrollCommunityNodeError::InvalidRegion, 4),
        (bs::EnrollCommunityNodeError::InvalidLabel, 5),
        (bs::EnrollCommunityNodeError::InvalidMaxSeats, 6),
        (bs::EnrollCommunityNodeError::NodeLimitReached, 7),
        (bs::EnrollCommunityNodeError::AccountBanned, 8),
        (bs::EnrollCommunityNodeError::Disabled, 9),
        (bs::EnrollCommunityNodeError::InternalError, 10),
    ];
    for (code, raw) in errors {
        assert_eq!((code.as_u32(), bs::EnrollCommunityNodeError::from_u32(raw)), (raw, Some(code)));
        let msg = format!("reason-{raw}");
        let expected = cat(&[&[1, 1], &le32(raw), &[msg.len() as u8], msg.as_bytes()]);
        check_bncs_server(bs::EnrollCommunityNode::Err { code, message: msg }.into(), &expected);
    }
    assert_eq!(bs::EnrollCommunityNodeError::from_u32(0), None);
    assert_eq!(bs::EnrollCommunityNodeError::from_u32(11), None);
    check_bncs_server(
        bs::EnrollCommunityNode::Err { code: bs::EnrollCommunityNodeError::Disabled, message: String::new() }.into(),
        &cat(&[&[1, 1], &le32(9), &[0]]),
    );
    let max_err = bs::EnrollCommunityNode::Err {
        code: bs::EnrollCommunityNodeError::InternalError,
        message: "m".repeat(255),
    };
    let max_err_bytes = max_err.to_body().unwrap();
    check_bncs_server(max_err.into(), &max_err_bytes);
}

#[test]
fn bncs_0xe7_enroll_rejects_malformed_and_redacts_debug() {
    let req = bc::EnrollCommunityNode {
        node_fp: [0x11; 32],
        region: "us-east".into(),
        label: "East Node".into(),
        max_seats: 16,
        mod_manifest_sha256: [0x22; 32],
    };
    let req_bytes = req.to_body().unwrap();
    for cut in 0..req_bytes.len() {
        assert!(BncsClient::decode(0xe7, &req_bytes[..cut]).is_err(), "client truncated at {cut}");
    }
    assert_eq!(BncsClient::decode(0xe7, &cat(&[&req_bytes, &[0]])), Err(WireError::Trailing { extra: 1 }));
    for bad in [
        bc::EnrollCommunityNode { region: String::new(), ..req.clone() },
        bc::EnrollCommunityNode { region: "BAD".into(), ..req.clone() },
        bc::EnrollCommunityNode { label: String::new(), ..req.clone() },
        bc::EnrollCommunityNode { label: "bad\nlabel".into(), ..req.clone() },
        bc::EnrollCommunityNode { max_seats: 0, ..req.clone() },
        bc::EnrollCommunityNode { max_seats: 257, ..req.clone() },
    ] {
        assert!(matches!(bad.to_body(), Err(WireError::InvalidValue { .. })), "{bad:?} must not encode");
    }

    let ok_msg = bs::EnrollCommunityNode::Ok {
        node_id: "node-7".into(),
        gsid: 7,
        expires_at_unix: 12345,
        hub_endpoint: "127.0.0.1:6112".into(),
        hub_fp: [0xde; 32],
        ticket_verify_key: [0xad; 32],
        bundle: "SECRET_BUNDLE_PAYLOAD_987654".into(),
    };
    let ok_bytes = ok_msg.to_body().unwrap();
    for cut in 0..ok_bytes.len() {
        assert!(BncsServer::decode(0xe7, &ok_bytes[..cut]).is_err(), "server ok truncated at {cut}");
    }
    assert_eq!(BncsServer::decode(0xe7, &cat(&[&ok_bytes, &[0]])), Err(WireError::Trailing { extra: 1 }));

    let err_bytes = bs::EnrollCommunityNode::Err {
        code: bs::EnrollCommunityNodeError::RateLimited,
        message: "slow down".into(),
    }
    .to_body()
    .unwrap();
    for cut in 0..err_bytes.len() {
        assert!(BncsServer::decode(0xe7, &err_bytes[..cut]).is_err(), "server err truncated at {cut}");
    }
    assert_eq!(BncsServer::decode(0xe7, &cat(&[&err_bytes, &[0]])), Err(WireError::Trailing { extra: 1 }));

    for (name, bytes) in [
        ("bad version", vec![2, 1, 1, 0, 0, 0, 0]),
        ("bad status 2", vec![1, 2, 0]),
        ("err code 0", cat(&[&[1, 1], &le32(0), &[0]])),
        ("err code 11", cat(&[&[1, 1], &le32(11), &[0]])),
        ("err message with nul", cat(&[&[1, 1], &le32(1), &[3], b"a\0b"])),
        (
            "ok gsid 0",
            cat(&[&[1, 0, 1], b"n", &le16(0), &le64(1), &[1], b"h", &[0; 32], &[0; 32], &le16(0)]),
        ),
        (
            "ok bundle 4097",
            cat(&[&[1, 0, 1], b"n", &le16(1), &le64(1), &[1], b"h", &[0; 32], &[0; 32], &le16(4097), &vec![b'x'; 4097]]),
        ),
        (
            "ok bundle nul",
            cat(&[&[1, 0, 1], b"n", &le16(1), &le64(1), &[1], b"h", &[0; 32], &[0; 32], &le16(3), b"a\0b"]),
        ),
    ] {
        assert!(BncsServer::decode(0xe7, &bytes).is_err(), "{name} must fail decode");
    }

    for bad in [
        bs::EnrollCommunityNode::Ok {
            node_id: String::new(),
            gsid: 1,
            expires_at_unix: 1,
            hub_endpoint: "h".into(),
            hub_fp: [0; 32],
            ticket_verify_key: [0; 32],
            bundle: String::new(),
        },
        bs::EnrollCommunityNode::Ok {
            node_id: "n".into(),
            gsid: 0,
            expires_at_unix: 1,
            hub_endpoint: "h".into(),
            hub_fp: [0; 32],
            ticket_verify_key: [0; 32],
            bundle: String::new(),
        },
        bs::EnrollCommunityNode::Ok {
            node_id: "n".into(),
            gsid: 1,
            expires_at_unix: 1,
            hub_endpoint: "h".into(),
            hub_fp: [0; 32],
            ticket_verify_key: [0; 32],
            bundle: "x".repeat(4097),
        },
        bs::EnrollCommunityNode::Ok {
            node_id: "n".into(),
            gsid: 1,
            expires_at_unix: 1,
            hub_endpoint: "h".into(),
            hub_fp: [0; 32],
            ticket_verify_key: [0; 32],
            bundle: "a\0b".into(),
        },
        bs::EnrollCommunityNode::Err { code: bs::EnrollCommunityNodeError::Disabled, message: "m".repeat(256) },
    ] {
        assert!(matches!(bad.to_body(), Err(WireError::InvalidValue { .. })), "{bad:?} must not encode");
    }

    let framed = bncs_frame(0xe7, &ok_bytes).unwrap();
    let layout_frame = kbs::BncsServer::decode(&framed).unwrap();
    let wrapped: BncsServer = ok_msg.clone().into();
    for text in [format!("{ok_msg:?}"), format!("{ok_msg:#?}"), format!("{wrapped:?}"), format!("{layout_frame:?}")] {
        for secret in ["SECRET_BUNDLE_PAYLOAD_987654", "SECRET_BUNDLE", "222, 222", "173, 173"] {
            assert!(!text.contains(secret), "{text} leaks {secret}");
        }
    }
    let debug_text = format!("{ok_msg:?}");
    assert!(
        debug_text.contains("<redacted 28 bytes>")
            && debug_text.contains("node-7")
            && debug_text.contains("hub_fp_len: 32")
            && debug_text.contains("ticket_verify_key_len: 32"),
        "unexpected debug output: {debug_text}"
    );
    assert!(format!("{layout_frame:?}").contains("bundle_len: 28"));
}

struct ScriptedRealm {
    stream: TcpStream,
    buf: Vec<u8>,
}

impl ScriptedRealm {
    fn accept(listener: TcpListener) -> Self {
        let (mut stream, _) = listener.accept().unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut proto = [0u8; 1];
        stream.read_exact(&mut proto).unwrap();
        assert_eq!(proto[0], PROTOCOL_BNCS);
        let mut realm = Self { stream, buf: Vec::new() };
        let startup = realm.recv();
        assert!(matches!(startup, McpClient::Startup(_)));
        realm.send(ms::Startup { result: 0 });
        realm
    }

    fn recv(&mut self) -> McpClient {
        loop {
            if let Some(frame) = split_mcp(&self.buf).unwrap() {
                let msg = McpClient::decode(frame.id, frame.body).unwrap();
                self.buf.drain(..frame.size);
                return msg;
            }
            let mut chunk = [0u8; 1024];
            let n = self.stream.read(&mut chunk).unwrap();
            assert!(n > 0, "unexpected EOF from MCP client");
            self.buf.extend_from_slice(&chunk[..n]);
        }
    }

    fn send(&mut self, msg: impl Into<McpServer>) {
        let msg = msg.into();
        let bytes = mcp_frame(msg.id(), &msg.encode_body().unwrap()).unwrap();
        self.stream.write_all(&bytes).unwrap();
    }
}

#[test]
fn session_caches_0xe5_and_propagates_region_and_host_metadata() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let mut realm = ScriptedRealm::accept(listener);

        // Client logs on character while server pushes unsolicited catalog + game meta.
        let McpClient::CharLogon(_) = realm.recv() else { panic!("expected CharLogon") };
        realm.send(ms::RealmRegions::RegionsCatalog {
            regions: vec![ms::RegionBucket {
                region_id: "us-east".into(),
                label: "US East".into(),
                tier: ms::REGION_TIER_OFFICIAL,
                player_hosted: false,
                host_name: String::new(),
                probe_addrs: vec![sock("192.0.2.1:4000")],
                active_games: 2,
                free_seats: 14,
            }],
        });
        realm.send(ms::CharLogon { result: 0 });

        // Client requests catalog; server sends GameMeta first, then RegionsCatalog.
        assert_eq!(realm.recv(), McpClient::RealmRegions(mc::RealmRegions::RequestCatalog));
        realm.send(ms::RealmRegions::GameMeta {
            entries: vec![ms::GameRegionMeta {
                game_name: "AlphaRun".into(),
                region_id: "eu-west".into(),
                player_hosted: true,
                host_name: "CommunityHost".into(),
            }],
        });
        realm.send(ms::RealmRegions::RegionsCatalog {
            regions: vec![ms::RegionBucket {
                region_id: "eu-west".into(),
                label: "EU West".into(),
                tier: ms::REGION_TIER_COMMUNITY,
                player_hosted: true,
                host_name: "CommunityHost".into(),
                probe_addrs: vec![sock("192.0.2.2:4000")],
                active_games: 1,
                free_seats: 7,
            }],
        });

        // Client sends CreateGamePreference.
        let McpClient::RealmRegions(mc::RealmRegions::CreateGamePreference {
            request_id,
            preferred_region,
            allow_community,
            client_rtts,
        }) = realm.recv()
        else {
            panic!("expected CreateGamePreference");
        };
        assert_eq!(request_id, 2);
        assert_eq!(preferred_region.as_deref(), Some("eu-west"));
        assert!(allow_community);
        assert_eq!(client_rtts, vec![("eu-west".to_string(), 19)]);

        // Client registers attested alternate-family reach address.
        let McpClient::RealmRegions(mc::RealmRegions::AltReachAddr { observed_addr, issued_unix_secs, hmac }) =
            realm.recv()
        else {
            panic!("expected AltReachAddr");
        };
        assert_eq!(observed_addr.addr(), sock("[2001:4860::7]:55555"));
        assert_eq!(issued_unix_secs, 1_700_000_777);
        assert_eq!(hmac, [0x5A; 16]);

        // Client joins "alpharun" (different ASCII case) and receives 0xE4 + 0x04.
        let McpClient::JoinGame(join) = realm.recv() else { panic!("expected JoinGame") };
        realm.send(ms::JoinGameEndpoint {
            version: ms::JOIN_GAME_ENDPOINT_VERSION,
            player_hosted: true,
            reissue: false,
            request_id: join.request_id,
            candidates: vec![sock("192.0.2.2:4000")],
            node_cert_sha256: [0x77; 32],
            reach: JoinReach::Punch,
            ticket: vec![1, 2, 3, 4],
        });
        realm.send(ms::JoinGame {
            request_id: join.request_id,
            game_token: 9,
            unknown: 0,
            game_server_ip: Ipv4([192, 0, 2, 2]),
            game_hash: 0x1234,
            result: 0,
        });
    });

    let ticket = RealmTicket { address: addr, startup: mc::Startup::default(), unique_name: "Hero".into() };
    let mut mcp = McpSession::connect(&ticket, &Config::new(addr)).unwrap();
    assert!(!mcp.supports_regions());
    assert_eq!(mcp.peer_addr(), Some(addr));
    mcp.char_logon("Hero").unwrap();
    assert!(mcp.supports_regions());
    assert_eq!(mcp.regions_catalog().len(), 1);
    assert_eq!(mcp.regions_catalog()[0].region_id, "us-east");
    assert!(mcp.take_unsolicited().is_empty());

    let catalog = mcp.request_regions_catalog().unwrap();
    assert_eq!(catalog.len(), 1);
    assert_eq!(catalog[0].region_id, "eu-west");
    assert_eq!(mcp.game_meta().len(), 1);
    assert_eq!(mcp.game_meta()[0].host_name, "CommunityHost");

    let req_id = mcp.next_request_id();
    mcp.send_create_game_preference(req_id, Some("eu-west".into()), true, vec![("eu-west".into(), 19)])
        .unwrap();
    mcp.register_alt_reach_addr(sock("[2001:4860::7]:55555"), 1_700_000_777, [0x5A; 16]).unwrap();

    let (_ticket, endpoint) = mcp.join_game_with_endpoint("alpharun", "").unwrap();
    assert_eq!(
        endpoint,
        Some(JoinEndpoint {
            candidates: vec![sock("192.0.2.2:4000")],
            node_fp: [0x77; 32],
            reach: JoinReach::Punch,
            ticket: Some(vec![1, 2, 3, 4]),
            player_hosted: true,
            region_id: Some("eu-west".into()),
            host_name: Some("CommunityHost".into()),
        })
    );
    assert!(mcp.take_unsolicited().is_empty());
    server.join().unwrap();
}

#[cfg(feature = "quic")]
#[test]
fn quic_join_target_preserves_host_metadata_and_redacts_ticket() {
    use d2_bnet::QuicJoinTarget;
    use d2_transport::quic::QuicEndpoint;

    let endpoint = QuicEndpoint::client_default().unwrap();
    let join = JoinEndpoint {
        candidates: vec![sock("192.0.2.5:4000")],
        node_fp: [0x99; 32],
        reach: JoinReach::Punch,
        ticket: Some(b"SECRET_JOIN_TICKET".to_vec()),
        player_hosted: true,
        region_id: Some("ap-northeast".into()),
        host_name: Some("TokyoHost".into()),
    };
    let target = QuicJoinTarget::new(endpoint, join);
    assert!(target.player_hosted);
    assert_eq!(target.region_id.as_deref(), Some("ap-northeast"));
    assert_eq!(target.host_name.as_deref(), Some("TokyoHost"));
    let debug = format!("{target:?}");
    assert!(
        debug.contains("ticket: Some(\"<redacted 18 bytes>\")")
            && debug.contains("player_hosted: true")
            && debug.contains("region_id: Some(\"ap-northeast\")")
            && debug.contains("host_name: Some(\"TokyoHost\")"),
        "unexpected QuicJoinTarget debug: {debug}"
    );
    assert!(!debug.contains("SECRET_JOIN_TICKET") && !debug.contains("83, 69, 67"), "leaked ticket: {debug}");
}
