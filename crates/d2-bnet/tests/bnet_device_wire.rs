// SPDX-License-Identifier: AGPL-3.0-or-later

//! Byte-exact wire tests for the 0xE8 ClassicAuth BNCS extension, cross-checked against the generated `spec/bncs`
//! layout readers.

use d2_bnet::bncs_client::BncsClient;
use d2_bnet::bncs_server::BncsServer;
use d2_bnet::device_auth::*;
use d2_bnet::frame::bncs_frame;
use d2_bnet::layout::{bncs_client as kbc, bncs_server as kbs};
use d2_bnet::wire::{Body, WireError};

const KEY: [u8; 32] = [0xd1; 32];
const SIGNATURE: [u8; 64] = [0xe2; 64];
const NONCE: [u8; 32] = [0xf3; 32];

fn cat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

fn requests() -> Vec<(DeviceRequest, Vec<u8>)> {
    vec![
        (
            DeviceRequest::Announce { forms: 0x8000_0001, mod_channels: 0x7f },
            cat(&[&[1, 0x00, 1], &[1, 0, 0, 0x80], &[0x7f, 0, 0, 0]]),
        ),
        (
            DeviceRequest::ClassicBind { session_key: KEY, signature: SIGNATURE },
            cat(&[&[1, 0x01], &KEY, &SIGNATURE]),
        ),
    ]
}

fn replies() -> Vec<(DeviceReply, Vec<u8>)> {
    let mut replies = vec![
        (
            DeviceReply::Announced { forms: 1, mod_channels: 0x7f, nonce: NONCE },
            cat(&[&[1, 0x80], &[1, 0, 0, 0], &[0x7f, 0, 0, 0], &NONCE]),
        ),
        (
            DeviceReply::Announced { forms: 1, mod_channels: 0, nonce: NONCE },
            cat(&[&[1, 0x80], &[1, 0, 0, 0], &[0; 4], &NONCE]),
        ),
        (
            DeviceReply::Announced { forms: 1, mod_channels: 0x8000_0001, nonce: NONCE },
            cat(&[&[1, 0x80], &[1, 0, 0, 0], &[1, 0, 0, 0x80], &NONCE]),
        ),
        (
            DeviceReply::Announced { forms: 3, mod_channels: 0, nonce: NONCE },
            cat(&[&[1, 0x80], &[3, 0, 0, 0], &[0; 4], &NONCE]),
        ),
        (DeviceReply::Bound, vec![1, 0x81]),
        (
            DeviceReply::Refused { reason: DeviceRefusal::Disabled, next_nonce: None },
            cat(&[&[1, 0x82, 1, 0, 0, 0], &[0; 32]]),
        ),
    ];
    for (code, reason) in (1..).zip(DeviceRefusal::ALL) {
        let bytes = cat(&[&[1, 0x82, code, 0, 0, 0], &NONCE]);
        replies.push((DeviceReply::Refused { reason, next_nonce: Some(NONCE) }, bytes));
    }
    replies
}

macro_rules! check_layout {
    ($layout:expr, $framed:expr) => {{
        let parsed = $layout.unwrap();
        assert_eq!(parsed.opcode, 0xe8);
        assert!(parsed.trailing.is_empty() && parsed.body_rest.is_empty());
        assert_eq!(parsed.encode(), $framed);
    }};
}

#[test]
fn requests_and_replies_have_the_documented_bytes() {
    assert!(BncsClient::IDS.contains(&DEVICE_AUTH_ID) && BncsServer::IDS.contains(&DEVICE_AUTH_ID));
    for (request, bytes) in requests() {
        let message = BncsClient::from(request);
        assert_eq!((message.id(), message.encode_body().unwrap()), (0xe8, bytes.clone()), "{message:?}");
        assert_eq!(BncsClient::decode(0xe8, &bytes).unwrap(), message);
        let framed = bncs_frame(0xe8, &bytes).unwrap();
        check_layout!(kbc::BncsClient::decode(&framed), framed);
    }
    for (reply, bytes) in replies() {
        let message = BncsServer::from(reply);
        assert_eq!((message.id(), message.encode_body().unwrap()), (0xe8, bytes.clone()), "{message:?}");
        assert_eq!(BncsServer::decode(0xe8, &bytes).unwrap(), message);
        let framed = bncs_frame(0xe8, &bytes).unwrap();
        check_layout!(kbs::BncsServer::decode(&framed), framed);
    }
}

#[test]
fn cut_padded_and_foreign_forms_are_refused() {
    for (request, bytes) in requests() {
        for cut in 0..bytes.len() {
            assert!(DeviceRequest::from_body(&bytes[..cut]).is_err(), "{request:?} cut at {cut}");
        }
        assert_eq!(DeviceRequest::from_body(&cat(&[&bytes, &[0]])), Err(WireError::Trailing { extra: 1 }));
        assert!(DeviceReply::from_body(&bytes).is_err(), "{request:?} read as a reply");
        for version in [0, 2] {
            assert!(DeviceRequest::from_body(&cat(&[&[version], &bytes[1..]])).is_err());
        }
    }
    for (reply, bytes) in replies() {
        for cut in 0..bytes.len() {
            assert!(DeviceReply::from_body(&bytes[..cut]).is_err(), "{reply:?} cut at {cut}");
        }
        assert_eq!(DeviceReply::from_body(&cat(&[&bytes, &[0]])), Err(WireError::Trailing { extra: 1 }));
        assert!(DeviceRequest::from_body(&bytes).is_err(), "{reply:?} read as a request");
        for version in [0, 2] {
            assert!(DeviceReply::from_body(&cat(&[&[version], &bytes[1..]])).is_err());
        }
    }
    for kind in (0x02..=0x7f).chain(0x83..=0xff) {
        assert!(DeviceRequest::from_body(&[1, kind]).is_err());
        assert!(DeviceReply::from_body(&[1, kind]).is_err());
    }
}

#[test]
fn values_outside_the_rules_are_refused_in_both_directions() {
    for client in [0, 2, 0xff] {
        let body = cat(&[&[1, 0x00, client], &[1, 0, 0, 0], &[0; 4]]);
        assert!(DeviceRequest::from_body(&body).is_err(), "client {client}");
        assert!(kbc::BncsClient::decode(&bncs_frame(0xe8, &body).unwrap()).is_err(), "client {client}");
    }

    for bad in [
        DeviceReply::Announced { forms: 0, mod_channels: 0, nonce: NONCE },
        DeviceReply::Announced { forms: 7, mod_channels: 0, nonce: NONCE },
        DeviceReply::Announced { forms: 2, mod_channels: 0, nonce: NONCE },
        DeviceReply::Announced { forms: 1, mod_channels: 0, nonce: [0; 32] },
        DeviceReply::Refused { reason: DeviceRefusal::BadProof, next_nonce: Some([0; 32]) },
    ] {
        assert!(bad.to_body().is_err(), "{bad:?}");
    }
    assert!(DeviceReply::from_body(&cat(&[&[1, 0x80, 1, 0, 0, 0], &[0; 4], &[0; 32]])).is_err(), "zero nonce");
    // The layout can only bound the range, so class 7 alone is refused by the codec only.
    assert!(DeviceReply::from_body(&cat(&[&[1, 0x80, 2, 0, 0, 0], &[0; 4], &NONCE])).is_err(), "class 7 alone");
    let bodies: [Vec<u8>; 5] = [
        cat(&[&[1, 0x80, 0, 0, 0, 0], &[0; 4], &NONCE]),
        cat(&[&[1, 0x80, 7, 0, 0, 0], &[0; 4], &NONCE]),
        cat(&[&[1, 0x82, 0, 0, 0, 0], &NONCE]),
        cat(&[&[1, 0x82, 6, 0, 0, 0], &NONCE]),
        cat(&[&[1, 0x82, 13, 0, 0, 0], &NONCE]),
    ];
    for bytes in bodies {
        assert!(DeviceReply::from_body(&bytes).is_err(), "{bytes:?}");
        assert!(kbs::BncsServer::decode(&bncs_frame(0xe8, &bytes).unwrap()).is_err(), "{bytes:?}");
    }
}

#[test]
fn the_layouts_know_the_same_kinds_as_the_codecs() {
    for kind in 0..=u8::MAX {
        assert_eq!(kbc::device_auth_kind::name(kind.into()).is_some(), matches!(kind, 0x00 | 0x01), "{kind:#x}");
        assert_eq!(kbs::device_auth_kind::name(kind.into()).is_some(), matches!(kind, 0x80..=0x82), "{kind:#x}");
    }
}

#[test]
fn a_signature_covers_everything_before_it() {
    for (request, bytes) in requests() {
        let part = request.signed_part().unwrap();
        match request.proof() {
            Some((key, signature)) => {
                assert_eq!((key, signature), (&KEY, &SIGNATURE));
                assert_eq!(part.as_deref(), Some(&bytes[..bytes.len() - 64]));
                let again = request
                    .clone()
                    .signed(|signed| {
                        assert_eq!(signed, &bytes[..bytes.len() - 64]);
                        [5; 64]
                    })
                    .unwrap();
                assert_eq!(again.proof(), Some((&KEY, &[5; 64])));
                assert_eq!(again.signed_part().unwrap(), part, "the signature is not part of it");
            }
            None => {
                assert_eq!(part, None);
                assert!(request.signed(|_| panic!("nothing to sign")).is_err());
            }
        }
    }
}

#[test]
fn refusal_codes_are_fixed() {
    assert_eq!(DeviceRefusal::ALL.len(), 5);
    assert_eq!((DeviceRefusal::BadProof.code(), DeviceRefusal::NotAllowed.code()), (2, 4));
    for (index, reason) in DeviceRefusal::ALL.into_iter().enumerate() {
        assert_eq!(reason.code(), index as u32 + 1);
        assert_eq!(DeviceRefusal::from_code(reason.code()), Some(reason));
    }
    assert_eq!((DeviceRefusal::from_code(0), DeviceRefusal::from_code(6)), (None, None));
}

#[test]
fn debug_output_hides_keys_nonces_and_signatures() {
    for shown in requests()
        .iter()
        .map(|(request, _)| format!("{request:?}"))
        .chain(replies().iter().map(|(reply, _)| format!("{reply:?}")))
    {
        for secret in ["209", "226", "243"] {
            assert!(!shown.contains(secret), "{shown}");
        }
    }
}
