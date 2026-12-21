//! Byte-exact wire tests for the 0xE6 RealmIdentityProof BNCS extension, cross-checked against the generated
//! `spec/bncs` layout readers.

use d2_bnet::bncs_client::{self as bc, BncsClient};
use d2_bnet::bncs_server::{self as bs, BncsServer};
use d2_bnet::frame::{bncs_frame, split_bncs};
use d2_bnet::layout::{bncs_client as kbc, bncs_server as kbs};
use d2_bnet::wire::{Body, WireError};

fn cat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

fn le(v: u32) -> [u8; 4] {
    v.to_le_bytes()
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
    layout_check!(name, framed, message.id(), kbs::BncsServer::decode(&framed))
}

fn identity_proof_body(token: &[u8], machine_hash: [u8; 20], proof: &[u8]) -> Vec<u8> {
    cat(&[&[1, 1], &(token.len() as u16).to_le_bytes(), token, &machine_hash, &(proof.len() as u16).to_le_bytes(), proof])
}

fn identity_proof(token: Vec<u8>, proof: Vec<u8>) -> bc::RealmIdentityProof {
    bc::RealmIdentityProof { token, machine_hash: [0x5a; 20], proof }
}

#[test]
fn realm_identity_proof_challenge_and_result_round_trip() {
    assert_eq!(
        (bs::REALM_IDENTITY_PROOF_ID, bs::REALM_IDENTITY_PROOF_VERSION, bs::MAX_IDENTITY_CHALLENGE_LEN),
        (0xe6, 1, 65_527)
    );
    assert_eq!(
        (bs::REALM_IDENTITY_KIND_CHALLENGE, bs::REALM_IDENTITY_KIND_PROOF, bs::REALM_IDENTITY_KIND_RESULT),
        (0, 1, 2)
    );
    assert!(BncsServer::IDS.contains(&0xe6) && BncsClient::IDS.contains(&0xe6));

    let challenge = bs::RealmIdentityProof::Challenge { challenge: vec![0xaa, 0xbb, 0xcc] };
    let parsed = check_bncs_server(challenge.clone().into(), &[1, 0, 3, 0, 0xaa, 0xbb, 0xcc]);
    assert_eq!((parsed.opcode, parsed.length), (0xe6, 11));
    let framed = bncs_frame(0xe6, &challenge.to_body().unwrap()).unwrap();
    assert_eq!(framed, [0xff, 0xe6, 11, 0, 1, 0, 3, 0, 0xaa, 0xbb, 0xcc]);

    let challenge_32 = bs::RealmIdentityProof::Challenge { challenge: vec![0x33; 32] };
    let challenge_32_body = cat(&[&[1, 0, 32, 0], &[0x33; 32]]);
    let parsed_32 = check_bncs_server(challenge_32.into(), &challenge_32_body);
    assert_eq!((parsed_32.opcode, parsed_32.length), (0xe6, 40));

    let results = [
        (bs::RealmIdentityResult::Ok, 0u32),
        (bs::RealmIdentityResult::BadProof, 1),
        (bs::RealmIdentityResult::BoundToAnotherIdentity, 2),
        (bs::RealmIdentityResult::Expired, 3),
        (bs::RealmIdentityResult::NotRequired, 4),
    ];
    for (code, value) in results {
        assert_eq!((code.as_u32(), bs::RealmIdentityResult::from_u32(value)), (value, Some(code)));
        let body = cat(&[&[1, 2], &le(value)]);
        check_bncs_server(bs::RealmIdentityProof::Result { code }.into(), &body);
        assert_eq!(bncs_frame(0xe6, &body).unwrap(), cat(&[&[0xff, 0xe6, 10, 0], &body]));
    }
    assert_eq!(bs::RealmIdentityResult::from_u32(5), None);
}

#[test]
fn realm_identity_proof_client_round_trip_and_bounds() {
    assert_eq!((bc::MAX_IDENTITY_TOKEN_LEN, bc::MAX_IDENTITY_PROOF_LEN), (4096, 8192));
    assert_eq!((bc::REALM_IDENTITY_PROOF_ID, bc::REALM_IDENTITY_PROOF_VERSION, bc::REALM_IDENTITY_KIND_PROOF), (0xe6, 1, 1));

    let msg = identity_proof(vec![1, 2, 3], vec![9, 8]);
    let body = cat(&[&[1, 1, 3, 0, 1, 2, 3], &[0x5a; 20], &[2, 0, 9, 8]]);
    let parsed = check_bncs_client(msg.clone().into(), &body);
    assert_eq!((parsed.opcode, parsed.length), (0xe6, 4 + body.len() as u16));
    let framed = bncs_frame(0xe6, &body).unwrap();
    assert_eq!(framed[..4], [0xff, 0xe6, (4 + body.len()) as u8, 0]);

    // Realistic bnet-crypt-vm presentation: 32-byte challenge, 20-byte machine_hash, 4125-byte proof.
    let vm_proof = identity_proof(vec![0x77; 256], vec![0x44; 4125]);
    check_bncs_client(vm_proof.clone().into(), &identity_proof_body(&vm_proof.token, [0x5a; 20], &vm_proof.proof));

    let max = identity_proof(vec![0x11; 4096], vec![0x22; 8192]);
    check_bncs_client(max.clone().into(), &identity_proof_body(&max.token, [0x5a; 20], &max.proof));

    let empty = identity_proof(vec![], vec![]);
    check_bncs_client(empty.clone().into(), &identity_proof_body(&[], [0x5a; 20], &[]));
    check_bncs_client(identity_proof(vec![], vec![1]).into(), &identity_proof_body(&[], [0x5a; 20], &[1]));
    for bad in [identity_proof(vec![0; 4097], vec![1]), identity_proof(vec![1], vec![0; 8193])] {
        assert!(matches!(bad.to_body(), Err(WireError::InvalidValue { .. })), "{bad:?} must not encode");
    }
}

#[test]
fn realm_identity_proof_rejects_malformed_bodies() {
    let good = identity_proof_body(&[1, 2, 3], [0x5a; 20], &[9, 8]);
    assert!(BncsClient::decode(0xe6, &good).is_ok());
    let with = |at: usize, value: u8| {
        let mut bytes = good.clone();
        bytes[at] = value;
        bytes
    };
    let invalid = |r: Result<BncsClient, WireError>| matches!(r, Err(WireError::InvalidValue { .. }));
    assert!(invalid(BncsClient::decode(0xe6, &with(0, 2))), "bad version");
    assert!(invalid(BncsClient::decode(0xe6, &with(1, 0))), "challenge kind from a client");
    assert!(invalid(BncsClient::decode(0xe6, &with(1, 2))), "result kind from a client");
    assert!(BncsClient::decode(0xe6, &identity_proof_body(&[], [0; 20], &[1])).is_ok(), "empty token");
    assert!(BncsClient::decode(0xe6, &identity_proof_body(&[1], [0; 20], &[])).is_ok(), "empty proof");
    assert!(invalid(BncsClient::decode(0xe6, &identity_proof_body(&vec![0; 4097], [0; 20], &[1]))), "token 4097");
    assert!(invalid(BncsClient::decode(0xe6, &identity_proof_body(&[1], [0; 20], &vec![0; 8193]))), "proof 8193");
    for cut in 0..good.len() {
        assert!(BncsClient::decode(0xe6, &good[..cut]).is_err(), "truncated at {cut}");
    }
    assert_eq!(BncsClient::decode(0xe6, &cat(&[&good, &[0]])), Err(WireError::Trailing { extra: 1 }));

    let challenge = [1, 0, 3, 0, 0xaa, 0xbb, 0xcc];
    let result = cat(&[&[1, 2], &le(0)]);
    assert!(BncsServer::decode(0xe6, &challenge).is_ok() && BncsServer::decode(0xe6, &result).is_ok());
    let invalid = |r: Result<BncsServer, WireError>| matches!(r, Err(WireError::InvalidValue { .. }));
    assert!(invalid(BncsServer::decode(0xe6, &[2, 0, 3, 0, 1, 2, 3])), "bad version");
    assert!(invalid(BncsServer::decode(0xe6, &cat(&[&[1, 1], &le(0)]))), "proof kind from a server");
    assert!(invalid(BncsServer::decode(0xe6, &cat(&[&[1, 3], &le(0)]))), "kind 3");
    assert!(invalid(BncsServer::decode(0xe6, &cat(&[&[1, 2], &le(5)]))), "unknown result code");
    check_bncs_server(bs::RealmIdentityProof::Challenge { challenge: vec![] }.into(), &[1, 0, 0, 0]);
    let challenge_body = |n: usize| cat(&[&[1, 0], &(n as u16).to_le_bytes(), &vec![7; n]]);
    for n in [4096, 4097, bs::MAX_IDENTITY_CHALLENGE_LEN] {
        let parsed = check_bncs_server(bs::RealmIdentityProof::Challenge { challenge: vec![7; n] }.into(), &challenge_body(n));
        assert_eq!(parsed.length as usize, n + 8);
    }
    assert_eq!(bncs_frame(0xe6, &challenge_body(bs::MAX_IDENTITY_CHALLENGE_LEN)).unwrap().len(), usize::from(u16::MAX));
    assert!(invalid(BncsServer::decode(0xe6, &challenge_body(bs::MAX_IDENTITY_CHALLENGE_LEN + 1))), "challenge 65528");
    for body in [&challenge[..], &result[..]] {
        for cut in 0..body.len() {
            assert!(BncsServer::decode(0xe6, &body[..cut]).is_err(), "truncated at {cut}");
        }
        assert_eq!(BncsServer::decode(0xe6, &cat(&[body, &[0]])), Err(WireError::Trailing { extra: 1 }));
    }
    assert!(matches!(
        bs::RealmIdentityProof::Challenge { challenge: vec![0; bs::MAX_IDENTITY_CHALLENGE_LEN + 1] }.to_body(),
        Err(WireError::InvalidValue { .. })
    ));
}

#[test]
fn realm_identity_proof_debug_redacts_secrets() {
    let proof_msg = bc::RealmIdentityProof {
        token: vec![0xde, 0xad, 0xbe, 0xef, 0x77],
        machine_hash: [0x5a; 20],
        proof: vec![0xca, 0xfe, 0x42],
    };
    let framed = bncs_frame(0xe6, &proof_msg.to_body().unwrap()).unwrap();
    let layout_frame = kbc::BncsClient::decode(&framed).unwrap();
    let kbc::BncsClientBody::RealmIdentityProof(ref layout_proof) = layout_frame.body else {
        panic!("expected layout RealmIdentityProof");
    };
    let msg: BncsClient = proof_msg.into();
    for text in [
        format!("{msg:?}"),
        format!("{msg:#?}"),
        format!("{:?}", bc::RealmIdentityProof { token: vec![0xde, 0xad], machine_hash: [0x5a; 20], proof: vec![0xca, 0xfe] }),
        format!("{layout_proof:?}"),
        format!("{layout_proof:#?}"),
        format!("{layout_frame:?}"),
        format!("{layout_frame:#?}"),
    ] {
        for secret in ["222", "173", "190", "239", "119", "202", "254", "66", "0xde", "dead", "cafe", "90"] {
            assert!(!text.contains(secret), "{text} leaks {secret}");
        }
        assert!(text.contains("RealmIdentityProof") && text.contains("token_len"), "{text}");
    }
    assert!(format!("{msg:?}").contains("token_len: 5") && format!("{msg:?}").contains("proof_len: 3"));
    assert!(
        format!("{layout_proof:?}").contains("token_len: 5")
            && format!("{layout_proof:?}").contains("machine_hash_len: 20")
            && format!("{layout_proof:?}").contains("proof_len: 3")
    );
}
