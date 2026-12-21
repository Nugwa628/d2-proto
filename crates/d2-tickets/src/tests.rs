use crate::*;

const NOW: u64 = 1_700_000_000_000;

fn body() -> TicketBody {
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
        identity_ref: identity_ref_from_user_hash(&[0x55; 32]),
    }
}

fn ctx() -> VerifyContext {
    let b = body();
    VerifyContext::new(
        b.node_id,
        b.node_cert_sha256,
        b.gsid,
        b.incarnation,
        NOW + 1_000,
    )
}

fn signer() -> SigningKeyPair {
    SigningKeyPair::from_seed(1, &[7u8; 32])
}

fn keys_for(s: &SigningKeyPair) -> VerifierKeys {
    VerifierKeys::from_public_entries(&[s.public_entry(KeyState::Active)]).unwrap()
}

fn signed() -> (SigningKeyPair, VerifierKeys, Vec<u8>) {
    let s = signer();
    let k = keys_for(&s);
    let t = s.sign(&body()).unwrap().to_vec();
    (s, k, t)
}

fn verify(t: &[u8], k: &VerifierKeys, c: &VerifyContext) -> Result<VerifiedTicket, TicketError> {
    verify_ticket(t, k, c)
}

fn temp_path(name: &str) -> std::path::PathBuf {
    let mut n = [0u8; 8];
    getrandom::fill(&mut n).unwrap();
    let hex: String = n.iter().map(|b| format!("{b:02x}")).collect();
    std::env::temp_dir().join(format!("d2-tickets-{name}-{hex}"))
}

// V-TKT-1: layout, determinism, round trip

#[test]
fn layout_is_280_bytes_and_fits_preface() {
    const { assert!(TICKET_LEN <= 1014) };
    assert_eq!(TICKET_LEN, TICKET_BODY_LEN + TICKET_SIG_LEN);
    let t = signer().sign(&body()).unwrap();
    let b = t.as_bytes();
    assert_eq!(b.len(), 280);
    assert_eq!(b[0], 1);
    assert_eq!(b[1], 1);
    assert_eq!(b[2], FLAG_HARDCORE);
    assert_eq!(b[3], 3);
    assert_eq!(u64::from_le_bytes(b[4..12].try_into().unwrap()), NOW);
    assert_eq!(u32::from_le_bytes(b[12..16].try_into().unwrap()), 30_000);
    assert_eq!(&b[16..32], &[0x11; 16]);
    assert_eq!(u64::from_le_bytes(b[32..40].try_into().unwrap()), 42);
    assert_eq!(u64::from_le_bytes(b[40..48].try_into().unwrap()), 7);
    assert_eq!(&b[48..54], b"node-a");
    assert!(b[54..64].iter().all(|&x| x == 0));
    assert_eq!(&b[64..96], &[0x22; 32]);
    assert_eq!(u32::from_le_bytes(b[96..100].try_into().unwrap()), 9);
    assert_eq!(
        u64::from_le_bytes(b[100..108].try_into().unwrap()),
        0xAABB_CCDD_0011_2233
    );
    assert_eq!(u16::from_le_bytes(b[108..110].try_into().unwrap()), 5);
    assert_eq!(&b[110..126], &account_ref_from_key("acct-one"));
    assert_eq!(&b[126..134], b"Hero_One");
    assert_eq!(&b[142..174], &[0x33; 32]);
    assert_eq!(&b[174..190], &[0x44; 16]);
    assert_eq!(&b[190..206], &identity_ref_from_user_hash(&[0x55; 32]));
    assert_eq!(&b[206..216], &[0u8; 10]);
}

#[test]
fn encoding_is_deterministic_and_round_trips() {
    let s = signer();
    let a = s.sign(&body()).unwrap();
    let b = s.sign(&body()).unwrap();
    assert_eq!(a.as_bytes(), b.as_bytes());
    let d = DecodedTicket::decode(a.as_bytes()).unwrap();
    assert_eq!(d.key_id, 1);
    assert_eq!(d.body, body());
    assert_eq!(
        d.body.encode(1).unwrap()[..],
        a.as_bytes()[..TICKET_BODY_LEN]
    );
}

#[test]
fn valid_ticket_verifies() {
    let (_, k, t) = signed();
    let v = verify(&t, &k, &ctx()).unwrap();
    assert_eq!(v.key_id(), 1);
    assert_eq!(v.body(), &body());
    assert_eq!(v.expires_ms(), NOW + 30_000);
    assert_eq!(v.valid_until_ms(), NOW + 35_000);
    assert_eq!(v.nonce_hash(), nonce_hash(&[0x11; 16]));
    assert_eq!(v.node_id_str().unwrap(), "node-a");
    assert_eq!(v.character_name().unwrap(), "Hero_One");
}

// V-TKT-2: tampering and keys

#[test]
fn tampered_body_or_signature_is_refused() {
    let (_, k, t) = signed();
    for i in [3usize, 4, 16, 33, 100, 150, 195, 205] {
        let mut x = t.clone();
        x[i] ^= 0x01;
        assert_eq!(
            verify(&x, &k, &ctx()),
            Err(TicketError::BadSignature),
            "byte {i}"
        );
    }
    for i in [216usize, 250, 279] {
        let mut x = t.clone();
        x[i] ^= 0x80;
        assert_eq!(
            verify(&x, &k, &ctx()),
            Err(TicketError::BadSignature),
            "byte {i}"
        );
    }
}

#[test]
fn signature_from_another_key_is_refused() {
    let (_, k, _) = signed();
    let other = SigningKeyPair::from_seed(1, &[8u8; 32]);
    let t = other.sign(&body()).unwrap();
    assert_eq!(
        verify(t.as_ref(), &k, &ctx()),
        Err(TicketError::BadSignature)
    );
}

#[test]
fn unknown_retired_and_compromised_keys_are_refused() {
    let s = signer();
    let t = s.sign(&body()).unwrap().to_vec();
    let other = SigningKeyPair::from_seed(2, &[9u8; 32]);
    let unknown =
        VerifierKeys::from_public_entries(&[other.public_entry(KeyState::Active)]).unwrap();
    assert_eq!(verify(&t, &unknown, &ctx()), Err(TicketError::UnknownKey));
    let retired = VerifierKeys::from_public_entries(&[s.public_entry(KeyState::Retired)]).unwrap();
    assert_eq!(verify(&t, &retired, &ctx()), Err(TicketError::KeyRetired));
    let bad = VerifierKeys::from_public_entries(&[s.public_entry(KeyState::Compromised)]).unwrap();
    assert_eq!(verify(&t, &bad, &ctx()), Err(TicketError::KeyCompromised));
    let empty = VerifierKeys::default();
    assert_eq!(verify(&t, &empty, &ctx()), Err(TicketError::UnknownKey));
    for st in [KeyState::Next, KeyState::Previous] {
        let ok = VerifierKeys::from_public_entries(&[s.public_entry(st)]).unwrap();
        assert!(verify(&t, &ok, &ctx()).is_ok(), "{st:?}");
    }
}

// V-TKT-3: time window

#[test]
fn time_window_with_skew() {
    let (_, k, t) = signed();
    let at = |now: u64| {
        let mut c = ctx();
        c.now_ms = now;
        verify(&t, &k, &c)
    };
    assert!(at(NOW - 5_000).is_ok());
    assert_eq!(at(NOW - 5_001), Err(TicketError::NotYetValid));
    assert!(at(NOW + 30_000).is_ok());
    assert!(at(NOW + 35_000).is_ok());
    assert_eq!(at(NOW + 35_001), Err(TicketError::Expired));
    let mut c = ctx();
    c.now_ms = u64::MAX;
    c.skew_ms = u64::MAX;
    assert!(verify(&t, &k, &c).is_ok());
}

const BAD_TTLS: [u32; 6] = [0, 1, 29_999, 30_001, 60_000, 120_000];

fn with_ttl(ttl_ms: u32) -> [u8; TICKET_BODY_LEN] {
    let mut raw = [0u8; TICKET_BODY_LEN];
    raw.copy_from_slice(&signer().sign(&body()).unwrap().as_bytes()[..TICKET_BODY_LEN]);
    raw[12..16].copy_from_slice(&ttl_ms.to_le_bytes());
    raw
}

#[test]
fn issuance_requires_the_exact_ttl() {
    assert_eq!(TICKET_TTL_MS, 30_000);
    let s = signer();
    for ttl in BAD_TTLS {
        let mut b = body();
        b.ttl_ms = ttl;
        assert_eq!(s.sign(&b), Err(TicketError::BadTtl), "ttl {ttl}");
    }
    assert!(s.sign(&body()).is_ok());
}

#[test]
fn structural_decode_leaves_ttl_to_verification() {
    for ttl in BAD_TTLS {
        let mut raw = signer().sign(&body()).unwrap().to_vec();
        raw[12..16].copy_from_slice(&ttl.to_le_bytes());
        assert_eq!(DecodedTicket::decode(&raw).unwrap().body.ttl_ms, ttl);
    }
}

#[test]
fn verification_requires_the_exact_ttl() {
    let s = signer();
    let k = keys_for(&s);
    for ttl in BAD_TTLS {
        let t = s.sign_raw_body(&with_ttl(ttl));
        assert_eq!(
            verify(&t, &k, &ctx()),
            Err(TicketError::BadTtl),
            "ttl {ttl}"
        );
    }
    assert!(verify(&s.sign_raw_body(&with_ttl(TICKET_TTL_MS)), &k, &ctx()).is_ok());
}

#[test]
fn check_order_for_a_malformed_ttl() {
    let s = signer();
    let k = keys_for(&s);
    let signed_bad = s.sign_raw_body(&with_ttl(60_000));
    let other = SigningKeyPair::from_seed(2, &[9u8; 32]);
    let unknown =
        VerifierKeys::from_public_entries(&[other.public_entry(KeyState::Active)]).unwrap();
    assert_eq!(
        verify(&signed_bad, &unknown, &ctx()),
        Err(TicketError::UnknownKey)
    );
    let mut tampered = signed_bad.clone();
    tampered[215 - 10] ^= 1;
    assert_eq!(
        verify(&tampered, &k, &ctx()),
        Err(TicketError::BadSignature)
    );
    let mut c = ctx();
    c.incarnation[0] ^= 1;
    assert_eq!(
        verify(&signed_bad, &k, &c),
        Err(TicketError::WrongIncarnation)
    );
    let mut c = ctx();
    c.now_ms = u64::MAX;
    assert_eq!(verify(&signed_bad, &k, &c), Err(TicketError::BadTtl));
    let mut c = ctx();
    c.expected_edition = Some(99);
    assert_eq!(verify(&signed_bad, &k, &c), Err(TicketError::BadTtl));
}

#[test]
fn check_order_bindings_before_time_before_stage_a() {
    let (_, k, t) = signed();
    let mut c = ctx();
    c.now_ms = u64::MAX;
    c.gsid += 1;
    c.expected_edition = Some(99);
    assert_eq!(verify(&t, &k, &c), Err(TicketError::WrongGsid));
    let mut c = ctx();
    c.now_ms = u64::MAX;
    c.expected_edition = Some(99);
    assert_eq!(verify(&t, &k, &c), Err(TicketError::Expired));
}

#[test]
fn signing_keys_zeroize_on_drop() {
    fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
    assert_zeroize_on_drop::<ed25519_dalek::SigningKey>();
    assert_zeroize_on_drop::<SigningKeyPair>();
}

#[test]
fn expiry_saturates_instead_of_overflowing() {
    let mut b = body();
    b.issued_ms = u64::MAX - 10;
    assert_eq!(b.expires_ms(), u64::MAX);
    let s = signer();
    let k = keys_for(&s);
    let t = s.sign(&b).unwrap();
    let mut c = ctx();
    c.now_ms = u64::MAX;
    assert!(verify(t.as_ref(), &k, &c).is_ok());
}

// V-TKT-4: strict decode

#[test]
fn strict_decode_rejects_malformed() {
    let t = signer().sign(&body()).unwrap().to_vec();
    assert_eq!(
        DecodedTicket::decode(&t[..279]),
        Err(TicketError::BadLength)
    );
    assert_eq!(DecodedTicket::decode(&[]), Err(TicketError::BadLength));
    let mut long = t.clone();
    long.push(0);
    assert_eq!(DecodedTicket::decode(&long), Err(TicketError::BadLength));
    let mut x = t.clone();
    x[0] = 2;
    assert_eq!(DecodedTicket::decode(&x), Err(TicketError::BadVersion));
    for bit in [0x02u8, 0x10, 0x20, 0x40, 0x80] {
        let mut x = t.clone();
        x[2] |= bit;
        assert_eq!(
            DecodedTicket::decode(&x),
            Err(TicketError::BadFlags),
            "bit {bit:#x}"
        );
    }
    for i in 206..216 {
        let mut x = t.clone();
        x[i] = 1;
        assert_eq!(
            DecodedTicket::decode(&x),
            Err(TicketError::ReservedNotZero),
            "byte {i}"
        );
    }
}

#[test]
fn flags_round_trip_and_assertion_bit_is_never_emitted() {
    for (hc, ld, dm) in [false, true].into_iter().flat_map(|hc| {
        [false, true]
            .into_iter()
            .flat_map(move |ld| [(hc, ld, false), (hc, ld, true)])
    }) {
        let mut b = body();
        b.hardcore = hc;
        b.ladder = ld;
        b.dev_menu = dm;
        let t = signer().sign(&b).unwrap();
        let f = t.as_bytes()[2];
        assert_eq!(f & FLAG_ASSERTION, 0);
        assert_eq!(f & FLAG_DEV_MENU != 0, dm);
        let d = DecodedTicket::decode(t.as_bytes()).unwrap();
        assert_eq!(
            (d.body.hardcore, d.body.ladder, d.body.dev_menu),
            (hc, ld, dm)
        );
    }
}

#[test]
fn dev_menu_flag_round_trips_and_is_signed() {
    let s = signer();
    let k = keys_for(&s);
    let c = ctx();

    let mut b = body();
    b.dev_menu = true;
    let t = s.sign(&b).unwrap().to_vec();
    assert_eq!(t.len(), TICKET_LEN);
    assert_eq!(t[2], FLAG_HARDCORE | FLAG_DEV_MENU);
    assert!(DecodedTicket::decode(&t).unwrap().body.dev_menu);
    assert!(verify(&t, &k, &c).unwrap().body().dev_menu);

    let plain = s.sign(&body()).unwrap().to_vec();
    assert_eq!(plain[2] & FLAG_DEV_MENU, 0);
    assert!(!DecodedTicket::decode(&plain).unwrap().body.dev_menu);
    assert!(!verify(&plain, &k, &c).unwrap().body().dev_menu);

    let mut forged = plain.clone();
    forged[2] ^= FLAG_DEV_MENU;
    assert!(DecodedTicket::decode(&forged).unwrap().body.dev_menu);
    assert_eq!(
        verify(&forged, &k, &c).unwrap_err(),
        TicketError::BadSignature
    );
}

#[test]
fn name_fields_are_validated() {
    assert!(encode_node_id("a").is_ok());
    assert!(encode_node_id("abcdefghijklmno").is_ok());
    for bad in ["", "abcdefghijklmnop", "Node", "no_de", "no de", "nöde"] {
        assert_eq!(encode_node_id(bad), Err(TicketError::BadNodeId), "{bad:?}");
    }
    assert_eq!(
        decode_node_id(&encode_node_id("n-1").unwrap()).unwrap(),
        "n-1"
    );
    let mut raw = encode_node_id("abc").unwrap();
    raw[8] = b'x';
    assert_eq!(decode_node_id(&raw), Err(TicketError::BadNodeId));
    assert_eq!(decode_node_id(&[0u8; 16]), Err(TicketError::BadNodeId));
    assert_eq!(decode_node_id(&[b'a'; 16]), Err(TicketError::BadNodeId));
    assert_eq!(encode_character_name(""), Err(TicketError::BadCharacter));
    assert_eq!(
        encode_character_name("abcdefghijklmnop"),
        Err(TicketError::BadCharacter)
    );
    assert_eq!(
        encode_character_name("a\nb"),
        Err(TicketError::BadCharacter)
    );
    let mut raw = encode_character_name("Hero").unwrap();
    raw[10] = b'x';
    assert_eq!(decode_character_name(&raw), Err(TicketError::BadCharacter));
    let mut raw = [0u8; 16];
    raw[0] = 0xFF;
    assert_eq!(decode_character_name(&raw), Err(TicketError::BadCharacter));
    let mut raw = encode_node_id("node-a").unwrap();
    raw[0] = b'N';
    let mut b = body();
    b.node_id = raw;
    assert_eq!(signer().sign(&b), Err(TicketError::BadNodeId));
    let mut wire = signer().sign(&body()).unwrap().to_vec();
    wire[48] = 0;
    wire[49] = b'x';
    assert_eq!(DecodedTicket::decode(&wire), Err(TicketError::BadNodeId));
}

// V-TKT-5: bindings

#[test]
fn binding_mismatches_are_refused() {
    let (_, k, t) = signed();
    let mut c = ctx();
    c.node_id = encode_node_id("node-b").unwrap();
    assert_eq!(verify(&t, &k, &c), Err(TicketError::WrongNode));
    let mut c = ctx();
    c.node_cert_sha256[31] ^= 1;
    assert_eq!(verify(&t, &k, &c), Err(TicketError::WrongNodeCert));
    let mut c = ctx();
    c.gsid += 1;
    assert_eq!(verify(&t, &k, &c), Err(TicketError::WrongGsid));
    let mut c = ctx();
    c.incarnation[0] ^= 1;
    assert_eq!(verify(&t, &k, &c), Err(TicketError::WrongIncarnation));
}

#[test]
fn stage_a_game_checks() {
    let (_, k, t) = signed();
    let mut c = ctx();
    c.expected_edition = Some(3);
    c.expected_hardcore = Some(true);
    c.expected_ladder = Some(false);
    c.expected_game_uid = Some(0xAABB_CCDD_0011_2233);
    assert!(verify(&t, &k, &c).is_ok());
    let mut w = c.clone();
    w.expected_edition = Some(2);
    assert_eq!(verify(&t, &k, &w), Err(TicketError::WrongEdition));
    let mut w = c.clone();
    w.expected_hardcore = Some(false);
    assert_eq!(verify(&t, &k, &w), Err(TicketError::WrongHardcore));
    let mut w = c.clone();
    w.expected_ladder = Some(true);
    assert_eq!(verify(&t, &k, &w), Err(TicketError::WrongLadder));
    let mut w = c;
    w.expected_game_uid = Some(1);
    assert_eq!(verify(&t, &k, &w), Err(TicketError::WrongGameUid));
}

#[test]
fn stage_b_manifest_and_identity_checks() {
    let (_, k, t) = signed();
    let v = verify(&t, &k, &ctx()).unwrap();
    assert!(v.verify_edition_mode(3, true, false).is_ok());
    assert_eq!(
        v.verify_edition_mode(4, true, false),
        Err(TicketError::WrongEdition)
    );
    assert_eq!(
        v.verify_edition_mode(3, false, false),
        Err(TicketError::WrongHardcore)
    );
    assert_eq!(
        v.verify_edition_mode(3, true, true),
        Err(TicketError::WrongLadder)
    );
    assert!(v.verify_manifest(&[0x33; 32]).is_ok());
    assert_eq!(
        v.verify_manifest(&[0x34; 32]),
        Err(TicketError::WrongManifest)
    );
    assert!(v.verify_user_hash(&[0x55; 32]).is_ok());
    assert_eq!(
        v.verify_user_hash(&[0x56; 32]),
        Err(TicketError::WrongIdentity)
    );
    assert!(
        v.verify_identity_ref(&identity_ref_from_user_hash(&[0x55; 32]))
            .is_ok()
    );
    assert_eq!(
        v.verify_identity_ref(&[0; 16]),
        Err(TicketError::WrongIdentity)
    );
}

#[test]
fn derived_values_use_their_domains() {
    use sha2::{Digest, Sha256};
    let uh = [9u8; 32];
    let mut h = Sha256::new();
    h.update(b"d2-tickets/uh/v1\0");
    h.update(uh);
    assert_eq!(identity_ref_from_user_hash(&uh)[..], h.finalize()[..16]);
    assert_eq!(nonce_hash(&[1; 16])[..], Sha256::digest([1u8; 16])[..]);
    assert_ne!(account_ref_from_key("a"), account_ref_from_key("b"));
    assert_eq!(account_ref_from_key("a"), account_ref_from_key("a"));
    let t = signer().sign(&body()).unwrap();
    assert_eq!(ticket_tag(t.as_ref()), t.tag());
    assert_ne!(ticket_tag(t.as_ref()), ticket_tag(&t.as_ref()[1..]));
    let nonce = body().nonce;
    assert!(!t.tag().windows(4).any(|w| nonce.windows(4).any(|n| n == w)));
    assert_ne!(generate_nonce().unwrap(), generate_nonce().unwrap());
}

// V-TKT-6: keys

#[test]
fn pkcs8_der_and_pem_round_trip() {
    let s = SigningKeyPair::generate(4).unwrap();
    let der = s.to_pkcs8_der().unwrap();
    let a = SigningKeyPair::from_pkcs8_der(4, &der).unwrap();
    assert_eq!(a.verifying_key_bytes(), s.verifying_key_bytes());
    let pem = s.to_pkcs8_pem().unwrap();
    let pem_begin = concat!("-----BEGIN ", "PRIVATE KEY-----");
    let pem_end = concat!("-----END ", "PRIVATE KEY-----");
    assert!(pem.starts_with(&format!("{pem_begin}\n")));
    assert!(pem.ends_with(&format!("{pem_end}\n")));
    let b = SigningKeyPair::from_pkcs8_pem(4, &pem).unwrap();
    assert_eq!(b.verifying_key_bytes(), s.verifying_key_bytes());
    assert_eq!(
        s.sign(&body()).unwrap().as_bytes(),
        b.sign(&body()).unwrap().as_bytes()
    );
    assert!(SigningKeyPair::from_pkcs8_der(4, &der[..der.len() - 1]).is_err());
    let bad_pem = format!("{pem_begin}\n!!!!\n{pem_end}");
    assert!(SigningKeyPair::from_pkcs8_pem(4, &bad_pem).is_err());
    assert!(SigningKeyPair::from_pkcs8_pem(4, "garbage").is_err());
    let trunc = pem.replace(&format!("{pem_end}\n"), "");
    assert!(SigningKeyPair::from_pkcs8_pem(4, &trunc).is_err());
}

#[test]
fn pkcs8_files_save_load_and_are_owner_only() {
    let s = SigningKeyPair::generate(2).unwrap();
    let path = temp_path("signer-pem");
    s.save_pkcs8_file(&path).unwrap();
    assert!(matches!(s.save_pkcs8_file(&path), Err(KeyError::Io(_))));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    let l = SigningKeyPair::load_pkcs8_file(2, &path).unwrap();
    assert_eq!(l.key_id(), 2);
    assert_eq!(l.verifying_key_bytes(), s.verifying_key_bytes());
    let der_path = temp_path("signer-der");
    std::fs::write(&der_path, &*s.to_pkcs8_der().unwrap()).unwrap();
    let d = SigningKeyPair::load_pkcs8_file(2, &der_path).unwrap();
    assert_eq!(d.verifying_key_bytes(), s.verifying_key_bytes());
    std::fs::remove_file(&path).unwrap();
    std::fs::remove_file(&der_path).unwrap();
    assert!(matches!(
        SigningKeyPair::load_pkcs8_file(2, &path),
        Err(KeyError::Io(_))
    ));
}

#[test]
fn debug_output_hides_key_material() {
    let mut ring = KeyRing::new(SigningKeyPair::from_seed(1, &[0xAB; 32]));
    ring.stage_next(SigningKeyPair::from_seed(2, &[0xCD; 32]))
        .unwrap();
    let out = format!("{:?}{:?}", SigningKeyPair::from_seed(1, &[0xAB; 32]), ring);
    assert!(!out.to_lowercase().contains("abab"));
    assert!(!out.contains("171, 171"));
}

#[test]
fn key_state_codes_round_trip() {
    for s in [
        KeyState::Next,
        KeyState::Active,
        KeyState::Previous,
        KeyState::Retired,
        KeyState::Compromised,
    ] {
        assert_eq!(KeyState::from_code(s.code()), Some(s));
    }
    assert_eq!(KeyState::from_code(0), None);
    assert_eq!(KeyState::from_code(6), None);
}

#[test]
fn rotation_stage_activate_retire() {
    let mut ring = KeyRing::new(SigningKeyPair::from_seed(1, &[1; 32]));
    let t1 = ring.sign(&body()).unwrap();
    assert_eq!(t1.key_id(), 1);
    assert!(matches!(
        ring.stage_next(SigningKeyPair::from_seed(1, &[2; 32])),
        Err(KeyError::NonMonotonicKeyId(1))
    ));
    ring.stage_next(SigningKeyPair::from_seed(2, &[2; 32]))
        .unwrap();
    assert!(matches!(
        ring.stage_next(SigningKeyPair::from_seed(3, &[3; 32])),
        Err(KeyError::NextAlreadyStaged)
    ));
    assert_eq!(ring.sign(&body()).unwrap().key_id(), 1);
    let staged = ring.verifier().unwrap();
    assert_eq!(staged.get(2).unwrap().state, KeyState::Next);

    ring.activate(2).unwrap();
    assert_eq!(ring.active_key_id(), Some(2));
    let t2 = ring.sign(&body()).unwrap();
    assert_eq!(t2.key_id(), 2);
    let v = ring.verifier().unwrap();
    assert_eq!(v.get(1).unwrap().state, KeyState::Previous);
    assert_eq!(v.active().unwrap().key_id, 2);
    assert!(verify(t1.as_ref(), &v, &ctx()).is_ok());
    assert!(verify(t2.as_ref(), &v, &ctx()).is_ok());

    assert!(matches!(
        ring.retire(2),
        Err(KeyError::WrongState { key_id: 2, .. })
    ));
    assert!(matches!(
        ring.activate(1),
        Err(KeyError::WrongState { key_id: 1, .. })
    ));
    ring.retire(1).unwrap();
    let v = ring.verifier().unwrap();
    assert_eq!(
        verify(t1.as_ref(), &v, &ctx()),
        Err(TicketError::KeyRetired)
    );
    assert!(verify(t2.as_ref(), &v, &ctx()).is_ok());
    assert!(matches!(
        ring.stage_next(SigningKeyPair::from_seed(1, &[9; 32])),
        Err(KeyError::NonMonotonicKeyId(1))
    ));
    assert!(matches!(ring.retire(99), Err(KeyError::UnknownKey(99))));

    ring.stage_next(SigningKeyPair::from_seed(3, &[3; 32]))
        .unwrap();
    ring.activate(3).unwrap();
    let v = ring.verifier().unwrap();
    assert_eq!(v.get(2).unwrap().state, KeyState::Previous);
    assert_eq!(v.get(1).unwrap().state, KeyState::Retired);
}

#[test]
fn activating_again_retires_the_old_previous() {
    let mut ring = KeyRing::new(SigningKeyPair::from_seed(1, &[1; 32]));
    ring.stage_next(SigningKeyPair::from_seed(2, &[2; 32]))
        .unwrap();
    ring.activate(2).unwrap();
    ring.stage_next(SigningKeyPair::from_seed(3, &[3; 32]))
        .unwrap();
    ring.retire(3).unwrap();
    assert_eq!(
        ring.verifier().unwrap().get(3).unwrap().state,
        KeyState::Retired
    );
    ring.stage_next(SigningKeyPair::from_seed(4, &[4; 32]))
        .unwrap();
    ring.activate(4).unwrap();
    let v = ring.verifier().unwrap();
    assert_eq!(v.get(1).unwrap().state, KeyState::Retired);
    assert_eq!(v.get(2).unwrap().state, KeyState::Previous);
    assert_eq!(v.get(4).unwrap().state, KeyState::Active);
}

#[test]
fn compromised_keys_are_refused_and_next_takes_over() {
    let mut ring = KeyRing::new(SigningKeyPair::from_seed(1, &[1; 32]));
    let t1 = ring.sign(&body()).unwrap();
    ring.stage_next(SigningKeyPair::from_seed(2, &[2; 32]))
        .unwrap();
    ring.revoke_compromised(1).unwrap();
    assert_eq!(ring.active_key_id(), Some(2));
    let v = ring.verifier().unwrap();
    assert_eq!(
        verify(t1.as_ref(), &v, &ctx()),
        Err(TicketError::KeyCompromised)
    );
    assert_eq!(ring.sign(&body()).unwrap().key_id(), 2);

    let mut solo = KeyRing::new(SigningKeyPair::from_seed(1, &[1; 32]));
    solo.revoke_compromised(1).unwrap();
    assert_eq!(solo.sign(&body()), Err(TicketError::NoActiveKey));
    assert!(matches!(
        solo.revoke_compromised(7),
        Err(KeyError::UnknownKey(7))
    ));
}

#[test]
fn verifier_keys_validate_entries() {
    let a = SigningKeyPair::from_seed(1, &[1; 32]);
    let b = SigningKeyPair::from_seed(2, &[2; 32]);
    let c = SigningKeyPair::from_seed(3, &[3; 32]);
    let ok = VerifierKeys::from_public_entries(&[
        c.public_entry(KeyState::Next),
        b.public_entry(KeyState::Active),
        a.public_entry(KeyState::Previous),
    ])
    .unwrap();
    assert_eq!(ok.len(), 3);
    assert!(matches!(
        VerifierKeys::from_public_entries(&[
            a.public_entry(KeyState::Active),
            a.public_entry(KeyState::Previous)
        ]),
        Err(KeyError::DuplicateKeyId(1))
    ));
    assert!(matches!(
        VerifierKeys::from_public_entries(&[
            a.public_entry(KeyState::Active),
            b.public_entry(KeyState::Active)
        ]),
        Err(KeyError::InvalidEntries)
    ));
    assert!(matches!(
        VerifierKeys::from_public_entries(&[
            b.public_entry(KeyState::Previous),
            a.public_entry(KeyState::Active)
        ]),
        Err(KeyError::InvalidEntries)
    ));
    let mut junk = a.public_entry(KeyState::Active);
    junk.verifying_key = (2u8..=255)
        .map(|n| {
            let mut k = [0u8; 32];
            k[0] = n;
            k
        })
        .find(|k| ed25519_dalek::VerifyingKey::from_bytes(k).is_err())
        .unwrap();
    assert!(matches!(
        VerifierKeys::from_public_entries(&[junk]),
        Err(KeyError::BadPublicKey(1))
    ));
}

// V-TKT-7: replay cache

#[test]
fn replay_duplicate_is_refused() {
    let mut c = ReplayCache::default();
    assert_eq!(c.max_entries(), MAX_REPLAY_ENTRIES);
    assert_eq!(c.check_and_insert([1; 16], 1_000, 0), Ok(()));
    assert_eq!(
        c.check_and_insert([1; 16], 1_000, 10),
        Err(ReplayError::Replayed)
    );
    assert!(c.contains(&[1; 16]));
    assert_eq!(c.check_and_insert([2; 16], 1_000, 10), Ok(()));
    assert_eq!(c.len(), 2);
}

#[test]
fn replay_expired_entries_are_cleaned() {
    let mut c = ReplayCache::new(4);
    c.check_and_insert([1; 16], 100, 0).unwrap();
    c.check_and_insert([2; 16], 200, 0).unwrap();
    assert_eq!(
        c.check_and_insert([1; 16], 100, 100),
        Err(ReplayError::Replayed)
    );
    c.check_and_insert([3; 16], 300, 101).unwrap();
    assert!(!c.contains(&[1; 16]));
    assert!(c.contains(&[2; 16]));
    c.check_and_insert([4; 16], 400, 250).unwrap();
    assert!(!c.contains(&[2; 16]));
    assert_eq!(c.len(), 2);
    c.prune(10_000);
    assert!(c.is_empty());
}

#[test]
fn replay_full_cache_is_busy_and_never_evicts_unexpired() {
    let nonce = |i: usize| {
        let mut n = [0u8; 16];
        n[..8].copy_from_slice(&(i as u64).to_le_bytes());
        n
    };
    let mut c = ReplayCache::default();
    for i in 0..MAX_REPLAY_ENTRIES {
        c.check_and_insert(nonce(i), 10_000 + i as u64, 0).unwrap();
    }
    assert_eq!(c.len(), MAX_REPLAY_ENTRIES);
    assert_eq!(
        c.check_and_insert([0xEE; 16], 20_000, 5_000),
        Err(ReplayError::Busy)
    );
    assert_eq!(c.len(), MAX_REPLAY_ENTRIES);
    for i in 0..MAX_REPLAY_ENTRIES {
        assert_eq!(
            c.check_and_insert(nonce(i), 99_999, 5_000),
            Err(ReplayError::Replayed),
            "entry {i}"
        );
    }
    assert_eq!(c.check_and_insert([0xEE; 16], 20_000, 10_000 + 100), Ok(()));
    assert!(c.contains(&[0xEE; 16]));
}

#[test]
fn admit_keeps_nonce_through_the_skew_window() {
    let (_, k, t) = signed();
    let mut c = ReplayCache::default();
    let v = verify(&t, &k, &ctx()).unwrap();
    c.admit(&v, NOW + 1_000).unwrap();
    assert_eq!(c.admit(&v, NOW + 2_000), Err(ReplayError::Replayed));
    let mut late = ctx();
    late.now_ms = NOW + 35_000;
    let v2 = verify(&t, &k, &late).unwrap();
    assert_eq!(c.admit(&v2, NOW + 35_000), Err(ReplayError::Replayed));
    let mut over = ctx();
    over.now_ms = NOW + 35_001;
    assert_eq!(verify(&t, &k, &over), Err(TicketError::Expired));
}

#[test]
fn replay_capacity_is_clamped_to_the_ceiling() {
    assert_eq!(ReplayCache::new(4097).max_entries(), MAX_REPLAY_ENTRIES);
    assert_eq!(
        ReplayCache::new(usize::MAX).max_entries(),
        MAX_REPLAY_ENTRIES
    );
    assert_eq!(ReplayCache::new(0).max_entries(), 1);
    assert_eq!(ReplayCache::new(8).max_entries(), 8);
    let mut c = ReplayCache::new(4097);
    for i in 0..MAX_REPLAY_ENTRIES {
        let mut n = [0u8; 16];
        n[..8].copy_from_slice(&(i as u64).to_le_bytes());
        c.check_and_insert(n, 10_000, 0).unwrap();
    }
    assert_eq!(
        c.check_and_insert([0xEE; 16], 10_000, 0),
        Err(ReplayError::Busy)
    );
    assert_eq!(c.len(), MAX_REPLAY_ENTRIES);
}

#[test]
fn ticket_debug_redacts_nonce_and_signature() {
    let mut b = body();
    b.account_ref = [0x11; 16];
    b.identity_ref = [0x22; 16];
    b.nonce = [
        211, 213, 217, 219, 221, 223, 227, 229, 231, 233, 237, 239, 241, 243, 247, 249,
    ];
    let s = SigningKeyPair::from_seed(1, &[0x42; 32]);
    let k = VerifierKeys::from_public_entries(&[s.public_entry(KeyState::Active)]).unwrap();
    let signed_ticket = s.sign(&b).unwrap();
    let decoded = DecodedTicket::decode(signed_ticket.as_bytes()).unwrap();
    let verified = verify(signed_ticket.as_bytes(), &k, &ctx()).unwrap();

    let nonce_csv = format!("{:?}", b.nonce);
    let sig_csv = format!("{:?}", decoded.signature);
    let sig_prefix = format!("{}, {}, {}, {}", decoded.signature[0], decoded.signature[1], decoded.signature[2], decoded.signature[3]);
    for text in [
        format!("{b:?}"),
        format!("{b:#?}"),
        format!("{decoded:?}"),
        format!("{decoded:#?}"),
        format!("{verified:?}"),
        format!("{verified:#?}"),
        format!("{signed_ticket:?}"),
        format!("{signed_ticket:#?}"),
    ] {
        assert!(!text.contains(&nonce_csv), "leaked nonce array: {text}");
        assert!(!text.contains(&sig_csv), "leaked signature array: {text}");
        assert!(!text.contains(&sig_prefix), "leaked signature prefix: {text}");
        for byte in ["211", "213", "217", "219", "241", "243", "247", "249"] {
            assert!(!text.contains(byte), "leaked nonce byte {byte}: {text}");
        }
    }
    assert!(format!("{b:?}").contains("nonce: \"[redacted]\""));
    assert!(format!("{decoded:?}").contains("signature: \"[redacted]\""));
    assert!(format!("{verified:?}").contains("nonce: \"[redacted]\""));
}
