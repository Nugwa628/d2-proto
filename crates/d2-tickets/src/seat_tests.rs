// SPDX-License-Identifier: AGPL-3.0-or-later

use crate::crypto::sha256;
use crate::*;

const NOW: u64 = 1_700_000_000_000;
const PRINCIPAL_ID: [u8; 16] = [0x66; 16];

fn ticket() -> TicketBody {
    TicketBody {
        hardcore: true,
        ladder: false,
        dev_menu: false,
        edition: 3,
        issued_ms: NOW,
        ttl_ms: TICKET_TTL_MS,
        nonce: [0x11; 16],
        lease_id: 42,
        lease_epoch: 7,
        node_id: encode_node_id("node-a").unwrap(),
        node_cert_sha256: [0x22; 32],
        gsid: 9,
        game_uid: 0xAABB_CCDD_0011_2233,
        request_id: 5,
        account_ref: account_ref_from_key("acct-one"),
        character: encode_character_name("Hero_One").unwrap(),
        mod_manifest_sha256: [0x33; 32],
        incarnation: [0x44; 16],
        identity_ref: identity_ref_from_invited(&PRINCIPAL_ID),
    }
}

fn ctx() -> VerifyContext {
    let b = ticket();
    VerifyContext::new(
        b.node_id,
        b.node_cert_sha256,
        b.gsid,
        b.incarnation,
        NOW + 1_000,
    )
}

fn device() -> DeviceKey {
    DeviceKey::from_seed(&[9; 32])
}

fn invited() -> SeatGrant {
    SeatGrant {
        principal: Principal::InvitedClassic,
        proof: SeatProofKind::DeviceKey(device().public()),
        capabilities: SeatCapabilities {
            flags: SEAT_CAP_CLASSIC_114D | SEAT_CAP_EDITION3_WITHOUT_DLC,
            mod_channels: 0x6e,
        },
        entitlements: 0,
    }
}

fn linked() -> SeatGrant {
    SeatGrant {
        principal: Principal::Owner,
        capabilities: SeatCapabilities::classic(SEAT_CHANNELS_KNOWN),
        entitlements: 0x0102_0304,
        ..invited()
    }
}

fn owner_file() -> SeatGrant {
    SeatGrant {
        proof: SeatProofKind::RealmProof,
        entitlements: 0,
        ..linked()
    }
}

fn body(grant: SeatGrant) -> SeatTicketBody {
    SeatTicketBody {
        ticket: ticket(),
        grant,
    }
}

fn signer() -> SigningKeyPair {
    SigningKeyPair::from_seed(1, &[7; 32])
}

fn keys() -> VerifierKeys {
    VerifierKeys::from_public_entries(&[signer().public_entry(KeyState::Active)]).unwrap()
}

fn seat_bytes(grant: SeatGrant) -> Vec<u8> {
    signer().sign_seat(&body(grant)).unwrap().to_vec()
}

fn verify(bytes: &[u8]) -> Result<AnyTicket, TicketError> {
    verify_any_ticket(bytes, &keys(), &ctx())
}

fn binding() -> ProofBinding {
    ProofBinding {
        exporter: [0xA1; 32],
        nonce: [0xB2; 32],
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The digests come from a Python construction of the documented layout, not from this crate.
#[test]
fn independent_vectors_for_both_versions_and_both_signatures() {
    let v1 = signer()
        .sign(&TicketBody {
            identity_ref: identity_ref_from_user_hash(&[0x55; 32]),
            ..ticket()
        })
        .unwrap();
    assert_eq!(
        hex(&sha256(&[v1.as_bytes()])),
        "7f841161b12024020ef38bd0134ac0b463b18be7cec356da2311ffb6703e1b8b"
    );
    let v2 = seat_bytes(invited());
    assert_eq!(v2.len(), 328);
    assert_eq!(
        hex(&sha256(&[&v2])),
        "fc2e4c797cfb951ff6a1f37c71770636ad31cb87484b93bb24488801f263ce34"
    );
    assert_eq!(
        hex(&sha256(&[&device().sign_seat(&binding(), &v2)])),
        "104cc11565d19999ca53af865306d09dfcb4a1d996d456398f6da59a106032c5"
    );
    assert_eq!(
        hex(&sha256(&[
            &device().sign_login(&binding(), b"made-up request")
        ])),
        "c357bbdf384bac6526268974b276af57e62cc12c0b0a4f7a188ed510477b3a6d"
    );
}

#[test]
fn every_kind_of_grant_round_trips_through_grant_and_ticket() {
    for grant in [invited(), linked(), owner_file()] {
        let bytes = grant.encode().unwrap();
        assert_eq!(SeatGrant::decode(&bytes).unwrap(), grant);
        let wire = seat_bytes(grant);
        let read = SeatTicketBody::decode_unverified(&wire).unwrap();
        assert_eq!(read, body(grant));
        assert_eq!(read.encode(1).unwrap()[..], wire[..SEAT_TICKET_BODY_LEN]);
        assert!(wire.len() <= 1014, "fits the join preface");
        let verified = verify(&wire).unwrap();
        assert_eq!(verified.grant(), Some(&grant));
        assert_eq!(verified.body(), &ticket());
        assert_eq!(verified.valid_until_ms(), NOW + 35_000);
    }
    assert_eq!(owner_file().device_key(), None);
    assert_eq!(invited().device_key(), Some(&device().public()));
}

#[test]
fn grants_outside_the_rules_are_refused_by_both_directions() {
    let good = invited().encode().unwrap();
    let edits: &[(&str, &dyn Fn(&mut [u8; SEAT_GRANT_LEN]))] = &[
        ("principal 0", &|b| b[0] = 0),
        ("principal 3", &|b| b[0] = 3),
        ("proof 0", &|b| b[1] = 0),
        ("proof 3", &|b| b[1] = 3),
        ("invited with the realm proof", &|b| {
            b[1] = 1;
            b[16..].fill(0);
        }),
        ("realm proof that keeps a key", &|b| {
            *b = owner_file().encode().unwrap();
            b[16..].copy_from_slice(&device().public());
        }),
        ("reserved", &|b| b[2] = 1),
        ("reserved high", &|b| b[3] = 1),
        ("not classic", &|b| b[4] &= !1),
        ("unknown capability", &|b| b[4] |= 4),
        ("unknown capability high", &|b| b[7] |= 0x80),
        ("unknown channel", &|b| b[8] |= 0x80),
        ("unknown channel high", &|b| b[11] |= 0x80),
        ("invited with entitlements", &|b| b[12] = 1),
        ("owner without the entitlement", &|b| b[0] = 1),
    ];
    for (name, edit) in edits {
        let mut bytes = good;
        edit(&mut bytes);
        assert_eq!(
            SeatGrant::decode(&bytes),
            Err(TicketError::BadGrant),
            "{name}"
        );
    }
    // The identity point, another point of small order, and bytes that are no point at all.
    let mut identity = [0; 32];
    identity[0] = 1;
    let mut no_point = [0; 32];
    no_point[0] = 2;
    for key in [[0; 32], identity, no_point] {
        let mut bytes = good;
        bytes[16..].copy_from_slice(&key);
        assert_eq!(SeatGrant::decode(&bytes), Err(TicketError::BadDeviceKey));
        let grant = SeatGrant {
            proof: SeatProofKind::DeviceKey(key),
            ..invited()
        };
        assert_eq!(grant.encode(), Err(TicketError::BadDeviceKey));
    }

    let bad = [
        SeatGrant {
            proof: SeatProofKind::RealmProof,
            ..invited()
        },
        SeatGrant {
            entitlements: 1,
            ..invited()
        },
        SeatGrant {
            entitlements: 1,
            ..owner_file()
        },
        SeatGrant {
            capabilities: invited().capabilities,
            ..linked()
        },
        SeatGrant {
            capabilities: SeatCapabilities {
                flags: 0,
                mod_channels: 0,
            },
            ..invited()
        },
        SeatGrant {
            capabilities: SeatCapabilities::classic(1 << 7),
            ..invited()
        },
    ];
    for grant in bad {
        assert_eq!(grant.encode(), Err(TicketError::BadGrant), "{grant:?}");
        assert!(signer().sign_seat(&body(grant)).is_err());
    }
}

#[test]
fn a_ticket_is_refused_when_any_byte_changes_or_is_missing() {
    let wire = seat_bytes(invited());
    for at in 0..wire.len() {
        let mut changed = wire.clone();
        changed[at] ^= 1 << (at % 8);
        assert!(verify(&changed).is_err(), "byte {at}");
        assert!(verify(&wire[..at]).is_err(), "cut at {at}");
    }
    let mut longer = wire;
    longer.push(0);
    assert_eq!(verify(&longer), Err(TicketError::BadLength));
}

#[test]
fn versions_can_not_be_exchanged() {
    let wire = seat_bytes(invited());
    // A verifier with the switch off.
    assert_eq!(
        verify_ticket(&wire, &keys(), &ctx()),
        Err(TicketError::BadLength)
    );

    // v2 cut down to v1, with the v2 signature.
    let mut down = wire[..TICKET_BODY_LEN].to_vec();
    down[0] = TICKET_VERSION;
    down.extend_from_slice(&wire[SEAT_TICKET_BODY_LEN..]);
    assert_eq!(verify(&down), Err(TicketError::BadSignature));

    // v1 with a grant put in, with the v1 signature.
    let v1 = signer().sign(&ticket()).unwrap().to_vec();
    assert!(matches!(verify(&v1), Ok(AnyTicket::Native(_))));
    assert_eq!(verify(&v1).unwrap().grant(), None);
    let mut up = v1[..TICKET_BODY_LEN].to_vec();
    up[0] = SEAT_TICKET_VERSION;
    up.extend_from_slice(&invited().encode().unwrap());
    up.extend_from_slice(&v1[TICKET_BODY_LEN..]);
    assert_eq!(verify(&up), Err(TicketError::BadSignature));

    // Same version byte swaps without a new length.
    let mut renamed = v1;
    renamed[0] = SEAT_TICKET_VERSION;
    assert_eq!(verify(&renamed), Err(TicketError::BadLength));
    let mut renamed = wire;
    renamed[0] = TICKET_VERSION;
    assert_eq!(verify(&renamed), Err(TicketError::BadLength));

    // The right key in the other version's signing domain.
    let unsigned = body(invited()).encode(1).unwrap();
    let mut wrong_domain = unsigned.to_vec();
    wrong_domain
        .extend_from_slice(&signer().sign_message(&[SIGNING_DOMAIN, &unsigned[..]].concat()));
    assert_eq!(verify(&wrong_domain), Err(TicketError::BadSignature));
}

#[test]
fn the_developer_menu_is_no_seat_right() {
    let mut asked = body(owner_file());
    asked.ticket.dev_menu = true;
    assert_eq!(asked.encode(1), Err(TicketError::BadFlags));
    let mut unsigned = body(owner_file()).encode(1).unwrap();
    unsigned[2] |= FLAG_DEV_MENU;
    let mut wire = unsigned.to_vec();
    wire.extend_from_slice(&signer().sign_message(&[SEAT_SIGNING_DOMAIN, &unsigned[..]].concat()));
    assert_eq!(verify(&wire), Err(TicketError::BadFlags));
    assert_eq!(seat_channel_bit("dev-menu"), None);
    assert!(!SeatCapabilities::classic(SEAT_CHANNELS_KNOWN).allows_channel("dev-menu"));
}

#[test]
fn v2_goes_through_the_same_bindings_as_v1() {
    let wire = seat_bytes(linked());
    let check = |edit: &dyn Fn(&mut VerifyContext)| {
        let mut c = ctx();
        edit(&mut c);
        verify_any_ticket(&wire, &keys(), &c).map(drop)
    };
    assert_eq!(check(&|_| {}), Ok(()));
    assert_eq!(check(&|c| c.node_id[0] ^= 1), Err(TicketError::WrongNode));
    assert_eq!(
        check(&|c| c.node_cert_sha256[0] ^= 1),
        Err(TicketError::WrongNodeCert)
    );
    assert_eq!(check(&|c| c.gsid ^= 1), Err(TicketError::WrongGsid));
    assert_eq!(
        check(&|c| c.incarnation[0] ^= 1),
        Err(TicketError::WrongIncarnation)
    );
    assert_eq!(
        check(&|c| c.now_ms = NOW + 35_001),
        Err(TicketError::Expired)
    );
    assert_eq!(
        check(&|c| c.now_ms = NOW - 5_001),
        Err(TicketError::NotYetValid)
    );
    assert_eq!(
        check(&|c| c.expected_edition = Some(2)),
        Err(TicketError::WrongEdition)
    );
    let other = VerifierKeys::from_public_entries(&[
        SigningKeyPair::from_seed(1, &[8; 32]).public_entry(KeyState::Active)
    ])
    .unwrap();
    assert_eq!(
        verify_any_ticket(&wire, &other, &ctx()),
        Err(TicketError::BadSignature)
    );
}

#[test]
fn both_versions_share_one_replay_cache() {
    let v1 = verify_ticket(
        signer().sign(&ticket()).unwrap().as_bytes(),
        &keys(),
        &ctx(),
    )
    .unwrap();
    let v2 = verify(&seat_bytes(invited())).unwrap();
    let mut cache = ReplayCache::new(8);
    cache.admit_any(&v2, NOW).unwrap();
    assert_eq!(cache.admit_any(&v2, NOW), Err(ReplayError::Replayed));
    assert_eq!(cache.admit(&v1, NOW), Err(ReplayError::Replayed));
}

#[test]
fn a_seat_proof_holds_for_one_key_connection_nonce_and_ticket() {
    let key = device();
    let wire = seat_bytes(invited());
    let proof = key.sign_seat(&binding(), &wire);
    let public = key.public();
    verify_seat_proof(&public, &proof, &binding(), &wire).unwrap();

    let refused = Err(TicketError::BadSignature);
    let other_connection = ProofBinding {
        exporter: [0xA2; 32],
        ..binding()
    };
    let other_nonce = ProofBinding {
        nonce: [0xB3; 32],
        ..binding()
    };
    assert_eq!(
        verify_seat_proof(&public, &proof, &other_connection, &wire),
        refused
    );
    assert_eq!(
        verify_seat_proof(&public, &proof, &other_nonce, &wire),
        refused
    );
    assert_eq!(
        verify_seat_proof(&public, &proof, &binding(), &seat_bytes(linked())),
        refused
    );
    // Someone who has the ticket but not the key.
    let thief = DeviceKey::from_seed(&[10; 32]);
    assert_eq!(
        verify_seat_proof(
            &public,
            &thief.sign_seat(&binding(), &wire),
            &binding(),
            &wire
        ),
        refused
    );
    // A gateway request can't stand in for a seat proof, and the reverse.
    assert_eq!(
        verify_seat_proof(
            &public,
            &key.sign_login(&binding(), &wire),
            &binding(),
            &wire
        ),
        refused
    );
    assert_eq!(
        verify_device_login(&public, &proof, &binding(), &wire),
        refused
    );
    let login = key.sign_login(&binding(), b"body");
    verify_device_login(&public, &login, &binding(), b"body").unwrap();
    assert_eq!(
        verify_device_login(&public, &login, &binding(), b"bodz"),
        refused
    );
}

/// With a small-order key and a zero scalar the plain Ed25519 equation holds for every message.
#[test]
fn a_small_order_key_can_not_sign_for_everyone() {
    let mut identity = [0; 32];
    identity[0] = 1;
    let mut forged = [0; 64];
    forged[0] = 1;
    assert_eq!(
        verify_seat_proof(&identity, &forged, &binding(), b"any"),
        Err(TicketError::BadDeviceKey)
    );
    assert_eq!(
        verify_device_login(&identity, &forged, &binding(), b"any"),
        Err(TicketError::BadDeviceKey)
    );
}

#[test]
fn an_invited_reference_is_never_an_owners() {
    let same_bytes = [0x66; 32];
    assert_ne!(
        identity_ref_from_invited(&PRINCIPAL_ID),
        identity_ref_from_user_hash(&same_bytes)
    );
    assert_ne!(
        identity_ref_from_invited(&PRINCIPAL_ID),
        identity_ref_from_invited(&[0x67; 16])
    );
    assert_ne!(device_ref(&[1; 32]), device_ref(&[2; 32]));
}

#[test]
fn channel_bits_are_fixed() {
    for (index, name) in SEAT_CHANNELS.iter().enumerate() {
        assert_eq!(seat_channel_bit(name), Some(1 << index));
    }
    assert_eq!(seat_channel_bit("vendor-refresh"), Some(0x10));
    let caps = SeatCapabilities::classic(0x10);
    assert!(caps.allows_channel("vendor-refresh"));
    assert!(!caps.allows_channel("stash-send"));
}

#[test]
fn the_key_ring_signs_seats_with_its_active_key() {
    let ring = KeyRing::new(signer());
    let signed = ring.sign_seat(&body(invited())).unwrap();
    assert_eq!(signed.as_bytes()[..], seat_bytes(invited())[..]);
}

#[test]
fn debug_output_names_no_key_nonce_or_signature() {
    let key = DeviceKey::generate().unwrap();
    assert_ne!(key.public(), DeviceKey::generate().unwrap().public());
    assert_eq!(DeviceKey::from_seed(&key.seed()).public(), key.public());
    assert_eq!(format!("{key:?}"), "DeviceKey([redacted])");
    assert_eq!(format!("{:?}", binding()), "ProofBinding([redacted])");
    let shown = format!(
        "{:?} {:?}",
        body(invited()),
        signer().sign_seat(&body(invited())).unwrap()
    );
    assert!(!shown.contains(&format!("{:?}", device().public())));
    assert!(!shown.contains("17, 17, 17"), "{shown}");
    let signed = signer().sign_seat(&body(invited())).unwrap();
    assert_eq!(format!("{signed:?}"), "SignedSeatTicket { .. }");
}

#[cfg(feature = "rig-proof")]
#[test]
fn made_up_owner_proofs_are_bound_and_never_name_a_real_identity() {
    let (nonce, exporter) = ([1; 32], [2; 32]);
    let made = rig::present("rig-one", 3, &nonce, &exporter).unwrap();
    let check = |nonce, exporter, proof: &[u8], token: &[u8], machine: &[u8]| {
        rig::verify(nonce, exporter, proof, token, machine)
    };
    let login = check(
        &nonce,
        &exporter,
        &made.proof,
        &made.token,
        &made.machine_hash,
    )
    .unwrap();
    assert_eq!(login.entitlements, 3);
    assert_eq!(login.user_hash, rig::user_hash("rig-one"));
    assert_ne!(login.user_hash, rig::user_hash("rig-two"));
    assert_ne!(login.user_hash, sha256(&[b"rig-one"]));
    assert_eq!(made.proof.len(), rig::RIG_PROOF_LEN);

    assert!(
        check(
            &[9; 32],
            &exporter,
            &made.proof,
            &made.token,
            &made.machine_hash
        )
        .is_none()
    );
    assert!(
        check(
            &nonce,
            &[9; 32],
            &made.proof,
            &made.token,
            &made.machine_hash
        )
        .is_none()
    );
    assert!(check(&nonce, &exporter, &made.proof, &made.token, &[0; 20]).is_none());
    let mut proof = made.proof.clone();
    proof[RIG_LAST] ^= 1;
    assert!(check(&nonce, &exporter, &proof, &made.token, &made.machine_hash).is_none());
    let mut token = made.token.clone();
    token[5] ^= 1;
    assert!(check(&nonce, &exporter, &made.proof, &token, &made.machine_hash).is_none());
    assert!(rig::present("", 0, &nonce, &exporter).is_none());
    assert!(rig::present(&"x".repeat(33), 0, &nonce, &exporter).is_none());
}

#[cfg(feature = "rig-proof")]
const RIG_LAST: usize = rig::RIG_PROOF_LEN - 1;
