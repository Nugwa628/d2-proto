use super::*;
use std::io::Cursor;

const PROFILE: Profile = Profile::new(95032, ALL_CAPABILITIES);

#[derive(Default)]
struct Duplex {
    input: Cursor<Vec<u8>>,
    output: Vec<u8>,
}

impl Read for Duplex {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = buf.len().min(1);
        self.input.read(&mut buf[..n])
    }
}

impl Write for Duplex {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = buf.len().min(2);
        self.output.extend_from_slice(&buf[..n]);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn wire(bytes: impl Into<Vec<u8>>) -> Duplex {
    Duplex { input: Cursor::new(bytes.into()), ..Default::default() }
}

#[test]
fn raw_profile_blocks_work_with_short_reads_before_the_greeting() {
    for build in [93847, 95032] {
        for caps in [
            REQUIRED_CAPABILITIES,
            15,
            31,
            REQUIRED_CAPABILITIES | CAP_MONSTER_STATUS,
            REQUIRED_CAPABILITIES | CAP_HIRELING_SPEEDS,
            REQUIRED_CAPABILITIES | CAP_DIFFICULTY_SCALING,
            REQUIRED_CAPABILITIES | CAP_MOD_PROTOCOL,
            ALL_CAPABILITIES,
        ] {
            let p = Profile::new(build, caps);
            let hello = p.hello().unwrap();
            assert_eq!(&hello[..8], b"D2RX\x01\0\x01\0");
            assert_eq!(&hello[8..12], &build.to_le_bytes());
            assert_eq!(&hello[12..16], &105u32.to_le_bytes());
            assert_eq!(&hello[16..20], &caps.to_le_bytes());
            assert_eq!(&hello[20..24], &2u32.to_le_bytes());
            let mut select = hello;
            select[4] = 2;
            let mut result = hello;
            result[4] = 3;
            let mut server_input = select.to_vec();
            let mut expected_server_output = [hello, result].concat();
            if p.supports(CAP_MOD_PROTOCOL) {
                server_input.extend(ModHandshake::default().encode().unwrap());
                expected_server_output.extend(ModManifest::default().encode().unwrap());
                expected_server_output.extend(ModReject::accepted().encode().unwrap());
            }
            let mut server = wire(server_input.clone());
            negotiate_server(&mut server, p).unwrap();
            assert_eq!(server.output, expected_server_output);
            let negotiated_len = server.output.len() as u64;
            server.output.extend_from_slice(&[0xAF, 1]);
            let mut client = wire(server.output);
            negotiate_client(&mut client, p).unwrap();
            assert_eq!(client.input.position(), negotiated_len);
            assert_eq!(client.output, server_input);
        }
    }
}

#[test]
fn existing_layout_cannot_silently_discard_the_zone_choice() {
    let mut old = PROFILE.hello().unwrap();
    old[20..24].copy_from_slice(&1u32.to_le_bytes());
    assert!(PROFILE.select(&old).is_err());
    old[4] = SELECT;
    let (answer, accepted) = PROFILE.answer(&old).unwrap();
    assert!(!accepted);
    assert_eq!(answer[5], 5);
}

#[cfg(all(feature = "client", feature = "server"))]
#[test]
fn native_create_sets_only_the_zone_byte_and_keeps_legacy_values_opaque() {
    use crate::d2gs_messages::{ClientMessage, c2s};

    let request = c2s::NewGame {
        game_name: b"NativeGame".to_vec(),
        client_name: b"FirstCharacter".to_vec(),
        game_flags: 0x0010_1004,
        difficulty: 1,
        unused_2b: 41,
        unused_2c: -67,
        locale: 7,
        ..Default::default()
    };
    let legacy = ClientMessage::NewGame(request.clone()).encode();
    assert_eq!(legacy.len(), 46);
    assert_eq!(&legacy[43..], &[41, 189, 7]);
    for value in i8::MIN..=i8::MAX {
        let mut bytes = legacy.clone();
        bytes[43] = value as u8;
        let decoded = ClientMessage::decode(&bytes).unwrap();
        assert_eq!(decoded.encode(), bytes);
        let ClientMessage::NewGame(game) = decoded else { panic!("expected game creation") };
        if matches!(value, 0 | 1) {
            let enabled = value == 1;
            assert_eq!(game.d2r_terror_zones().unwrap(), enabled);
            assert_eq!(ClientMessage::NewGame(request.clone().with_d2r_terror_zones(enabled)).encode(), bytes);
        } else {
            assert_eq!(game.d2r_terror_zones().unwrap_err().kind(), ErrorKind::InvalidData);
        }
    }
}

#[test]
fn monster_status_and_hireling_speeds_require_an_exact_profile_match() {
    assert_eq!(CAP_MONSTER_STATUS, 16);
    assert_eq!(CAP_HIRELING_SPEEDS, 128);
    assert_eq!(CAP_DIFFICULTY_SCALING, 256);
    assert_eq!(CAP_MOD_PROTOCOL, 512);
    assert_eq!(ALL_CAPABILITIES, 927);
    for without_caps in [
        15,
        31,
        ALL_CAPABILITIES & !CAP_MONSTER_STATUS,
        ALL_CAPABILITIES & !CAP_HIRELING_SPEEDS,
        ALL_CAPABILITIES & !CAP_DIFFICULTY_SCALING,
        ALL_CAPABILITIES & !CAP_MOD_PROTOCOL,
    ] {
        let without = Profile::new(PROFILE.build, without_caps);
        for (host, client) in [(PROFILE, without), (without, PROFILE)] {
            assert!(client.select(&host.hello().unwrap()).is_err());
            let selection = client.select(&client.hello().unwrap()).unwrap();
            let (result, accepted) = host.answer(&selection).unwrap();
            assert!(!accepted);
            assert_eq!(result[5], 4);
            assert_eq!(client.accepted(&result).unwrap_err().kind(), ErrorKind::ConnectionRefused);
        }
    }
}

#[test]
fn every_mismatch_stops_before_character_bytes() {
    let hello = PROFILE.hello().unwrap();
    let select = PROFILE.select(&hello).unwrap();
    for (offset, status) in [(6, 1), (8, 2), (12, 3), (16, 4), (20, 5)] {
        let mut bad = select;
        bad[offset] ^= 1;
        let mut host = wire(bad);
        assert!(negotiate_server(&mut host, PROFILE).is_err());
        assert_eq!(&host.output[..24], &hello);
        assert_eq!(host.output.len(), 48);
        assert_eq!(host.output[29], status);
        let mut client = wire(host.output);
        assert_eq!(negotiate_client(&mut client, PROFILE).unwrap_err().kind(), ErrorKind::ConnectionRefused);
        assert_eq!(client.output, select);
        bad[4] = HELLO;
        let mut client = wire(bad);
        assert!(negotiate_client(&mut client, PROFILE).is_err());
        assert!(client.output.is_empty());
    }
}

#[test]
fn malformed_and_classic_profiles_never_negotiate() {
    let hello = PROFILE.hello().unwrap();
    let select = PROFILE.select(&hello).unwrap();
    for i in 0..PROFILE_LEN {
        assert!(PROFILE.select(&hello[..i]).is_err());
        assert!(PROFILE.answer(&select[..i]).is_err());
    }
    assert!(PROFILE.select(&[&hello[..], &[1]].concat()).is_err());
    for off in [0, 3, 4, 5] {
        let mut bad = hello;
        bad[off] ^= 1;
        assert!(PROFILE.select(&bad).is_err());
    }
    assert!(PROFILE.accepted(&select).is_err());
    assert!(PROFILE.answer(&hello).is_err());
    for invalid in [Profile::new(95031, ALL_CAPABILITIES), Profile::new(95032, 1), Profile::new(95032, 63),
        Profile { layout: 1, ..PROFILE }, Profile { save_version: 104, ..PROFILE }] {
        let mut conn = wire([]);
        assert!(negotiate_server(&mut conn, invalid).is_err());
        assert!(conn.output.is_empty());
    }
    let mut conn = wire([0xAF, 1]);
    assert_eq!(negotiate_client(&mut conn, PROFILE).unwrap_err().kind(), ErrorKind::InvalidData);
    assert_eq!(conn.input.position(), 1);
    assert!(conn.output.is_empty());
}

/// An older client answers from its installed mods only; an older host has no wide entry in its manifest.
#[test]
fn wide_states_need_an_offer_and_an_answer() {
    let plain = ModManifest::default();
    let offer = ModManifest::default().offering_wide_states();
    offer.validate().unwrap();
    let old_client = ModHandshake::default();
    for (manifest, updated_client, wide) in [(&offer, true, true), (&offer, false, false), (&plain, true, false), (&plain, false, false)] {
        let handshake = if updated_client { old_client.clone().answering_wide_states(manifest) } else { old_client.clone() };
        assert!(validate_mod_handshake(manifest, &handshake).accepted);
        assert_eq!(handshake.accepts_wide_states(), wide);
        if !wide {
            assert_eq!(handshake.encode().unwrap(), old_client.encode().unwrap(), "the answer is byte for byte the old one");
        }
    }
    let answered = old_client.answering_wide_states(&offer);
    assert_eq!(answered.clone().answering_wide_states(&offer), answered, "answered once");
}

/// The offer needs no answer, so a client that does not know it still joins.
#[test]
fn bag_rows_are_an_offer_without_an_answer() {
    assert!(!ModManifest::default().offering_wide_states().offers_bag_rows());
    let offer = ModManifest::default().offering_wide_states().offering_bag_rows();
    offer.validate().unwrap();
    let read = ModManifest::decode(&offer.encode().unwrap()).unwrap();
    assert!(read.offers_bag_rows() && read.offers_wide_states());
    let handshake = ModHandshake::default().answering_wide_states(&read);
    assert_eq!(handshake.mods.len(), 1);
    assert!(validate_mod_handshake(&offer, &handshake).accepted);
    assert!(validate_mod_handshake(&offer, &ModHandshake::default()).accepted);
}

#[test]
fn missile_outcomes_compatibility_matrix_and_core_filter() {
    assert_eq!(MISSILE_OUTCOMES, "core-missile-outcomes");
    assert_eq!(MISSILE_OUTCOMES_VERSION, "1.0.0");
    assert_eq!(MISSILE_OUTCOMES_CHANNEL, 0xFFFD);
    assert!(is_core_handshake_mod(WIDE_STATES));
    assert!(is_core_handshake_mod(MISSILE_OUTCOMES));
    assert!(!is_core_handshake_mod(BAG_ROWS));
    assert!(!is_core_handshake_mod("example-mod"));

    let old_server = ModManifest::default();
    let new_server = ModManifest::default().offering_missile_outcomes();
    new_server.validate().unwrap();
    assert!(!old_server.offers_missile_outcomes());
    assert!(new_server.offers_missile_outcomes());
    assert_eq!(new_server.clone().offering_missile_outcomes(), new_server);

    let old_client = ModHandshake::default();
    for (manifest, new_client, expected_accept) in [
        (&new_server, false, false),
        (&old_server, true, false),
        (&new_server, true, true),
        (&old_server, false, false),
    ] {
        let handshake = if new_client {
            old_client.clone().answering_missile_outcomes(manifest)
        } else {
            old_client.clone()
        };
        assert!(validate_mod_handshake(manifest, &handshake).accepted);
        assert_eq!(handshake.accepts_missile_outcomes(), expected_accept);
        if !expected_accept {
            assert_eq!(handshake.encode().unwrap(), old_client.encode().unwrap());
        }
    }

    let answered = old_client.answering_missile_outcomes(&new_server);
    assert_eq!(answered.clone().answering_missile_outcomes(&new_server), answered);

    let full_offer = ModManifest::default()
        .offering_wide_states()
        .offering_bag_rows()
        .offering_missile_outcomes();
    full_offer.validate().unwrap();
    let hello = PROFILE.hello().unwrap();
    let select = PROFILE.select(&hello).unwrap();
    let expected_handshake = ModHandshake::default()
        .answering_wide_states(&full_offer)
        .answering_missile_outcomes(&full_offer);
    let mut server = wire([select.as_slice(), &expected_handshake.encode().unwrap()].concat());
    let received = negotiate_server_with_mods(&mut server, PROFILE, &full_offer).unwrap();
    assert!(received.accepts_wide_states());
    assert!(received.accepts_missile_outcomes());
    let mut client = wire(server.output);
    let got_manifest = negotiate_client_with_mods(&mut client, PROFILE, &[]).unwrap();
    assert!(got_manifest.offers_wide_states());
    assert!(got_manifest.offers_bag_rows());
    assert!(got_manifest.offers_missile_outcomes());
    assert_eq!(client.output, [select.as_slice(), &expected_handshake.encode().unwrap()].concat());
}

#[test]
fn mod_handshake_accepts_valid_mods_and_rejects_missing_or_outdated() {
    let manifest = ModManifest {
        mods: vec![
            ModManifestEntry {
                channel_id: 1,
                mod_id: "better-axes".into(),
                min_version: "1.2.0".into(),
                required: true,
            },
            ModManifestEntry {
                channel_id: 2,
                mod_id: "optional-fx".into(),
                min_version: "0.5.0".into(),
                required: false,
            },
        ],
    };

    // Accepted flow: client has required mod >= min_version, omits optional mod.
    let hello = PROFILE.hello().unwrap();
    let select = PROFILE.select(&hello).unwrap();
    let ok_handshake = ModHandshake {
        mods: vec![ClientModEntry { mod_id: "better-axes".into(), version: "1.3.1".into() }],
        refusal_reason: None,
    };
    let mut server = wire([select.as_slice(), &ok_handshake.encode().unwrap()].concat());
    let received = negotiate_server_with_mods(&mut server, PROFILE, &manifest).unwrap();
    assert_eq!(received, ok_handshake);
    server.output.extend_from_slice(&[0xAF, 1]);
    let mut client = wire(server.output);
    let got_manifest = negotiate_client_with_mods(
        &mut client,
        PROFILE,
        &[
            ClientModEntry { mod_id: "better-axes".into(), version: "1.3.1".into() },
            ClientModEntry { mod_id: "client-only-ragdoll".into(), version: "1.0.0".into() },
        ],
    )
    .unwrap();
    assert_eq!(got_manifest, manifest);
    let mut greeting = [0u8; 2];
    client.input.read_exact(&mut greeting).unwrap();
    assert_eq!(greeting, [0xAF, 1]);

    // Rejected flow: client missing required mod.
    let bad_handshake = ModHandshake::default();
    let mut server_bad = wire([select.as_slice(), &bad_handshake.encode().unwrap()].concat());
    let err = negotiate_server_with_mods(&mut server_bad, PROFILE, &manifest).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::PermissionDenied);
    let mut client_bad = wire(server_bad.output);
    let client_err = negotiate_client_with_mods(&mut client_bad, PROFILE, &[]).unwrap_err();
    match client_err {
        ModNegotiationError::Rejected(reject) => {
            assert!(!reject.accepted);
            assert_eq!(reject.issues.len(), 1);
            assert_eq!(reject.issues[0].reason, ModRejectReason::Missing);
            assert_eq!(reject.issues[0].mod_id, "better-axes");
            assert_eq!(reject.issues[0].min_version, "1.2.0");
        }
        other => panic!("expected ModNegotiationError::Rejected, got {other:?}"),
    }
}

#[test]
fn realm_proof_v2_handshake_and_v1_rejection() {
    let proof_profile = Profile::extended_114d_proof();
    let hello = proof_profile.hello().unwrap();
    let select = proof_profile.select(&hello).unwrap();
    let challenge = ProofChallenge::new(60, [0x44; 32]);
    let pres = ProofPresentation::new(vec![0xAB; PROOF_SIZE], vec![0xCD; 64], [0xEF; 20]);

    // 1. Valid v2 handshake succeeds and stops cleanly right before 0xAF greeting.
    let mut server = wire([select.as_slice(), &pres.encode().unwrap()].concat());
    let received = negotiate_server_with_proof(&mut server, proof_profile, &challenge, |got| {
        assert_eq!(got, &pres);
        ProofResult::accepted()
    })
    .unwrap();
    assert_eq!(received, pres);
    let handshake_len = server.output.len() as u64;
    server.output.extend_from_slice(&[0xAF, 1]);
    let mut client = wire(server.output);
    let got_challenge = negotiate_client_with_proof(&mut client, proof_profile, |ch| {
        assert_eq!(ch, &challenge);
        Ok(pres.clone())
    })
    .unwrap();
    assert_eq!(got_challenge, challenge);
    assert_eq!(client.input.position(), handshake_len);

    // 2. Version 1 presentation is refused by server with ProofStatus::VersionMismatch (no fallback).
    let v1_pres_bytes = [PROOF_OPCODE, PROOF_ACTION_PRESENTATION, 1, 0, 0x1D, 0x10];
    let mut server_v1 = wire([select.as_slice(), &v1_pres_bytes].concat());
    let err = negotiate_server_with_proof(&mut server_v1, proof_profile, &challenge, |_| {
        panic!("v1 presentation must fail before verify callback")
    })
    .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Unsupported);
    // Server wrote: HELLO (24) + RESULT (24) + Challenge (38) + ProofResult(VersionMismatch).
    let res = ProofResult::decode(&server_v1.output[24 + 24 + CHALLENGE_LEN..]).unwrap();
    assert_eq!(res.status, ProofStatus::VersionMismatch);
}

#[test]
fn wide_stats_capability_constants_extend_without_changing_the_native_masks() {
    assert_eq!(CAP_WIDE_STATS, 2048);
    assert_eq!(CAP_WIDE_STATS & CAP_REALM_PROOF, 0);
    assert_eq!(ALL_CAPABILITIES, 927);
    assert_eq!(EXTENDED_CAPABILITIES, ALL_CAPABILITIES | CAP_WIDE_STATS);
    assert_eq!(EXTENDED_STASH_CAPABILITIES, STASH_CAPABILITIES | CAP_WIDE_STATS);
    assert_eq!(ALL_CAPABILITIES & CAP_WIDE_STATS, 0);
    assert_eq!(STASH_CAPABILITIES & CAP_WIDE_STATS, 0);
}

#[test]
fn data_profile_follows_the_wide_stats_capability() {
    use d2_tables::DataProfile;

    for (caps, profile, bits, terminator) in [
        (ALL_CAPABILITIES, DataProfile::D2r34Vanilla, 9, 0x1FF),
        (STASH_CAPABILITIES, DataProfile::D2r34Vanilla, 9, 0x1FF),
        (EXTENDED_CAPABILITIES, DataProfile::D2r34Extended, 10, 0x3FF),
        (EXTENDED_STASH_CAPABILITIES, DataProfile::D2r34Extended, 10, 0x3FF),
    ] {
        let p = Profile::new(95032, caps);
        assert_eq!(p.data_profile(), profile);
        assert_eq!(p.stat_id_bits(), bits);
        assert_eq!(p.stat_id_terminator(), terminator);
        assert_eq!(p.stat_id_bits(), profile.stat_id_bits());
        assert_eq!(p.stat_id_terminator(), profile.stat_id_terminator());
    }

    for base in [REQUIRED_CAPABILITIES, ALL_CAPABILITIES, STASH_CAPABILITIES] {
        for build in [93847, 95032] {
            let extended = Profile::for_data_profile(build, base, DataProfile::D2r34Extended);
            assert_eq!(extended, Profile::new(build, base | CAP_WIDE_STATS));
            assert!(extended.supports(CAP_WIDE_STATS));
            let vanilla = Profile::for_data_profile(build, base | CAP_WIDE_STATS, DataProfile::D2r34Vanilla);
            assert_eq!(vanilla, Profile::new(build, base));
            assert!(!vanilla.supports(CAP_WIDE_STATS));
            let legacy = Profile::for_data_profile(build, base, DataProfile::Legacy114d);
            assert_eq!(legacy, vanilla);
        }
    }

    let stash = Profile::new(95032, STASH_CAPABILITIES);
    assert_eq!(stash.with_data_profile(DataProfile::D2r34Extended), Profile::new(95032, EXTENDED_STASH_CAPABILITIES));
    assert_eq!(stash.with_data_profile(DataProfile::D2r34Extended).with_data_profile(DataProfile::D2r34Vanilla), stash);
    let custom = Profile { save_version: 104, layout: 1, ..PROFILE };
    let widened = custom.with_data_profile(DataProfile::D2r34Extended);
    assert_eq!((widened.save_version, widened.layout, widened.build), (104, 1, 95032));
    assert_eq!(widened.capabilities, EXTENDED_CAPABILITIES);
}

#[test]
fn extended_profiles_validate_and_keep_shared_stash_detection() {
    assert!(Profile::new(95032, EXTENDED_CAPABILITIES).validate().is_ok());
    assert!(Profile::new(93847, EXTENDED_CAPABILITIES).validate().is_ok());
    assert!(Profile::new(95032, EXTENDED_STASH_CAPABILITIES).validate().is_ok());
    assert!(Profile::new(95032, REQUIRED_CAPABILITIES | CAP_WIDE_STATS).validate().is_ok());
    assert!(!Profile::new(95032, CAP_WIDE_STATS).validate().is_ok());

    assert!(!Profile::new(95032, ALL_CAPABILITIES).shared_stash());
    assert!(!Profile::new(95032, EXTENDED_CAPABILITIES).shared_stash());
    assert!(Profile::new(95032, STASH_CAPABILITIES).shared_stash());
    assert!(Profile::new(95032, EXTENDED_STASH_CAPABILITIES).shared_stash());
    assert!(!Profile::new(93847, EXTENDED_STASH_CAPABILITIES).shared_stash());
    assert!(!Profile { layout: 1, ..Profile::new(95032, EXTENDED_STASH_CAPABILITIES) }.shared_stash());
    assert!(!Profile { save_version: 104, ..Profile::new(95032, EXTENDED_STASH_CAPABILITIES) }.shared_stash());
}

#[test]
fn unknown_capability_bits_are_still_rejected_beside_wide_stats() {
    for caps in [
        ALL_CAPABILITIES | 0x20,
        EXTENDED_CAPABILITIES | 0x20,
        STASH_CAPABILITIES | 0x20,
        EXTENDED_STASH_CAPABILITIES | 0x20,
        EXTENDED_CAPABILITIES | (1 << 12),
        EXTENDED_STASH_CAPABILITIES | (1 << 31),
    ] {
        let p = Profile::new(95032, caps);
        assert_eq!(p.validate().unwrap_err().kind(), ErrorKind::InvalidInput);
        assert!(p.hello().is_err());
        let mut conn = wire([]);
        assert!(negotiate_server(&mut conn, p).is_err());
        assert!(conn.output.is_empty());
    }
}

#[test]
fn extended_profiles_negotiate_end_to_end_with_the_mod_protocol() {
    for caps in [EXTENDED_CAPABILITIES, EXTENDED_STASH_CAPABILITIES] {
        let p = Profile::new(95032, caps);
        assert!(p.supports(CAP_MOD_PROTOCOL));
        assert_eq!(p.shared_stash(), caps == EXTENDED_STASH_CAPABILITIES);
        let hello = p.hello().unwrap();
        assert_eq!(&hello[16..20], &caps.to_le_bytes());
        let select = p.select(&hello).unwrap();
        let mut server_input = select.to_vec();
        server_input.extend(ModHandshake::default().encode().unwrap());
        let mut server = wire(server_input.clone());
        negotiate_server(&mut server, p).unwrap();
        let mut result = hello;
        result[4] = 3;
        let mut expected = [hello, result].concat();
        expected.extend(ModManifest::default().encode().unwrap());
        expected.extend(ModReject::accepted().encode().unwrap());
        assert_eq!(server.output, expected);
        let negotiated_len = server.output.len() as u64;
        server.output.extend_from_slice(&[0xAF, 1]);
        let mut client = wire(server.output);
        negotiate_client(&mut client, p).unwrap();
        assert_eq!(client.input.position(), negotiated_len);
        assert_eq!(client.output, server_input);
        assert!(p.accepted(&result).is_ok());
    }
}

#[test]
fn vanilla_and_extended_endpoints_fail_fast_with_a_capability_mismatch() {
    for (vanilla_caps, extended_caps) in [
        (ALL_CAPABILITIES, EXTENDED_CAPABILITIES),
        (STASH_CAPABILITIES, EXTENDED_STASH_CAPABILITIES),
    ] {
        let vanilla = Profile::new(95032, vanilla_caps);
        let extended = Profile::new(95032, extended_caps);
        for (host, client) in [(extended, vanilla), (vanilla, extended)] {
            assert!(client.select(&host.hello().unwrap()).is_err());
            let selection = client.select(&client.hello().unwrap()).unwrap();
            let (result, accepted) = host.answer(&selection).unwrap();
            assert!(!accepted);
            assert_eq!(result[5], 4);
            assert_eq!(client.accepted(&result).unwrap_err().kind(), ErrorKind::ConnectionRefused);

            let mut server = wire(selection);
            assert!(negotiate_server(&mut server, host).is_err());
            assert_eq!(server.output.len(), 48);
            assert_eq!(server.output[29], 4);
            let mut conn = wire(server.output);
            // The mismatched client already rejects the host hello and writes nothing.
            assert_eq!(negotiate_client(&mut conn, client).unwrap_err().kind(), ErrorKind::InvalidData);
            assert!(conn.output.is_empty());
        }
    }
}
