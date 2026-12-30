// SPDX-License-Identifier: AGPL-3.0-or-later

//! Byte-exact wire tests for the 0xE8 DeviceAuth BNCS extension, cross-checked against the generated `spec/bncs`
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
    let label = "a phone".to_string();
    vec![
        (
            DeviceRequest::Announce { forms: 0x8000_0001, mod_channels: 0x7f },
            cat(&[&[1, 0x00, 1], &[1, 0, 0, 0x80], &[0x7f, 0, 0, 0]]),
        ),
        (
            DeviceRequest::Redeem {
                code: TypedCode([1, 2, 3, 4, 5, 6, 7, 8, 9, 10]),
                account: "guest".into(),
                device_key: KEY,
                label: label.clone(),
                signature: SIGNATURE,
            },
            cat(&[
                &[1, 0x01],
                &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10],
                b"\x05guest",
                &KEY,
                b"\x07a phone",
                &SIGNATURE,
            ]),
        ),
        (DeviceRequest::Login { device_key: KEY, signature: SIGNATURE }, cat(&[&[1, 0x02], &KEY, &SIGNATURE])),
        (
            DeviceRequest::LinkClaim { code: TypedCode([1, 2, 3, 4, 5]), device_key: KEY, label, signature: SIGNATURE },
            cat(&[&[1, 0x03], &[1, 2, 3, 4, 5], &KEY, b"\x07a phone", &SIGNATURE]),
        ),
        (DeviceRequest::LinkStart, vec![1, 0x04]),
        (DeviceRequest::ListDevices, vec![1, 0x05]),
        (DeviceRequest::RevokeDevice { device: [7; 8] }, cat(&[&[1, 0x06], &[7; 8]])),
    ]
}

fn replies() -> Vec<(DeviceReply, Vec<u8>)> {
    let entry = |label: &str| DeviceEntry { device: [7; 8], linked_at: 1, last_used: 2, label: label.into() };
    let times = cat(&[&1u64.to_le_bytes(), &2u64.to_le_bytes()]);
    vec![
        (DeviceReply::Announced { forms: 1, nonce: NONCE }, cat(&[&[1, 0x80, 1, 0, 0, 0], &NONCE])),
        (
            DeviceReply::SignedIn { principal: SignedInAs::Owner, account: "owner".into() },
            cat(&[&[1, 0x81, 1], b"\x05owner"]),
        ),
        (
            DeviceReply::SignedIn { principal: SignedInAs::InvitedClassic, account: "g".repeat(31) },
            cat(&[&[1, 0x81, 2, 31], &[b'g'; 31]]),
        ),
        (
            DeviceReply::Refused { reason: DeviceRefusal::AccountNameTaken, next_nonce: Some(NONCE) },
            cat(&[&[1, 0x82, 5, 0, 0, 0], &NONCE]),
        ),
        (
            DeviceReply::Refused { reason: DeviceRefusal::Disabled, next_nonce: None },
            cat(&[&[1, 0x82, 1, 0, 0, 0], &[0; 32]]),
        ),
        (
            DeviceReply::LinkCode { code: TypedCode([1, 2, 3, 4, 5]), seconds_left: 600 },
            vec![1, 0x83, 1, 2, 3, 4, 5, 0x58, 2],
        ),
        (DeviceReply::Devices { devices: vec![] }, vec![1, 0x84, 0]),
        (
            DeviceReply::Devices { devices: vec![entry("one"), entry("")] },
            cat(&[&[1, 0x84, 2], &[7; 8], &times, b"\x03one", &[7; 8], &times, &[0]]),
        ),
        (DeviceReply::DeviceRevoked { device: [7; 8] }, cat(&[&[1, 0x85], &[7; 8]])),
    ]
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
    for kind in [0x07, 0x7f, 0x86, 0xff] {
        assert!(DeviceRequest::from_body(&[1, kind]).is_err());
        assert!(DeviceReply::from_body(&[1, kind]).is_err());
    }
}

#[test]
fn values_outside_the_rules_are_refused_in_both_directions() {
    let redeem = |account: &str, label: &str| DeviceRequest::Redeem {
        code: TypedCode([0; 10]),
        account: account.into(),
        device_key: KEY,
        label: label.into(),
        signature: SIGNATURE,
    };
    assert!(redeem(&"a".repeat(15), &"l".repeat(32)).to_body().is_ok());
    for bad in [redeem("", ""), redeem(&"a".repeat(16), ""), redeem("a\nb", ""), redeem("a", &"l".repeat(33))] {
        assert!(bad.to_body().is_err(), "{bad:?}");
    }
    let good = redeem("guest", "").to_body().unwrap();
    for (at, value) in [(12, 0), (12, 16), (13, 0), (13, 0xff)] {
        let mut bytes = good.clone();
        bytes[at] = value;
        assert!(DeviceRequest::from_body(&bytes).is_err(), "byte {at} = {value}");
    }
    assert!(DeviceRequest::from_body(&[1, 0, 2, 1, 0, 0, 0, 0, 0, 0, 0]).is_err(), "another client kind");

    let entry = DeviceEntry { device: [7; 8], linked_at: 1, last_used: 2, label: String::new() };
    for bad in [
        DeviceReply::Announced { forms: 0, nonce: NONCE },
        DeviceReply::Announced { forms: 3, nonce: NONCE },
        DeviceReply::Announced { forms: 1, nonce: [0; 32] },
        DeviceReply::SignedIn { principal: SignedInAs::Owner, account: String::new() },
        DeviceReply::SignedIn { principal: SignedInAs::Owner, account: "a".repeat(32) },
        DeviceReply::Refused { reason: DeviceRefusal::BadCode, next_nonce: Some([0; 32]) },
        DeviceReply::LinkCode { code: TypedCode([0; 5]), seconds_left: 0 },
        DeviceReply::LinkCode { code: TypedCode([0; 5]), seconds_left: 601 },
        DeviceReply::Devices { devices: vec![entry; 17] },
    ] {
        assert!(bad.to_body().is_err(), "{bad:?}");
    }
    let bodies: [Vec<u8>; 8] = [
        cat(&[&[1, 0x80, 0, 0, 0, 0], &NONCE]),
        cat(&[&[1, 0x80, 3, 0, 0, 0], &NONCE]),
        cat(&[&[1, 0x80, 1, 0, 0, 0], &[0; 32]]),
        vec![1, 0x81, 0, 1, b'a'],
        vec![1, 0x81, 3, 1, b'a'],
        cat(&[&[1, 0x82, 0, 0, 0, 0], &NONCE]),
        cat(&[&[1, 0x82, 14, 0, 0, 0], &NONCE]),
        cat(&[&[1, 0x84, 17], &[0; 25 * 17]]),
    ];
    for bytes in bodies {
        assert!(DeviceReply::from_body(&bytes).is_err(), "{bytes:?}");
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
    for (index, reason) in DeviceRefusal::ALL.into_iter().enumerate() {
        assert_eq!(reason.code(), index as u32 + 1);
        assert_eq!(DeviceRefusal::from_code(reason.code()), Some(reason));
    }
    assert_eq!((DeviceRefusal::from_code(0), DeviceRefusal::from_code(14)), (None, None));
}

#[test]
fn typed_codes_read_back_however_they_are_written() {
    let invite: InviteCode = TypedCode([0x00, 0x44, 0x32, 0x14, 0xc7, 0x42, 0x54, 0xb6, 0x35, 0xcf]);
    assert_eq!(invite.text(), "0123-4567-89AB-CDEF");
    assert_eq!(TypedCode([0xff; 5]).text(), "ZZZZ-ZZZZ");
    for typed in ["0123-4567-89AB-CDEF", "o123456789abcdef", " OI23 4567-89ab  cdef ", "0L23-4567-89AB-CDEF"] {
        assert_eq!(typed.parse(), Ok(invite), "{typed}");
    }
    for typed in ["", "0123-4567-89AB-CDE", "0123-4567-89AB-CDEF-0", "0123-4567-89AB-CDEU", "0123-4567-89AB-CDE\u{e9}"] {
        assert_eq!(typed.parse::<InviteCode>(), Err(BadCode), "{typed}");
    }
    assert!("0123-4567".parse::<LinkCode>().is_ok());
    assert!("0123-4567".parse::<InviteCode>().is_err());
    for seed in 0..=255u8 {
        let code = TypedCode([seed, seed.wrapping_mul(7), !seed, seed.rotate_left(3), 0x5a]);
        assert_eq!(code.text().parse(), Ok(code));
    }
}

#[test]
fn debug_output_hides_codes_keys_nonces_and_signatures() {
    for shown in requests()
        .iter()
        .map(|(request, _)| format!("{request:?}"))
        .chain(replies().iter().map(|(reply, _)| format!("{reply:?}")))
    {
        for secret in ["209", "226", "243", "1, 2, 3"] {
            assert!(!shown.contains(secret), "{shown}");
        }
    }
    assert_eq!(format!("{:?}", TypedCode([1; 5])), "TypedCode([redacted])");
}
