//! Extended item code prefix codes (`Reader::item_code_huffman_extended`, `Writer::item_code_huffman_extended`).

use d2_bits::{
    ErrorKind, ITEM_CODE_HUFFMAN, ITEM_CODE_HUFFMAN_ESCAPE, ITEM_CODE_HUFFMAN_EXTENDED,
    ITEM_CODE_HUFFMAN_EXTENDED_MAX_LEN, Reader, Writer,
};

fn code(s: &[u8; 4]) -> u64 {
    u64::from(u32::from_le_bytes(*s))
}

#[test]
fn extended_table_is_prefix_free_and_disjoint_from_vanilla() {
    let vanilla: Vec<u8> = ITEM_CODE_HUFFMAN.iter().map(|&(c, _, _)| c).collect();
    let mut ext: Vec<u8> = ITEM_CODE_HUFFMAN_EXTENDED.iter().map(|&(c, _, _)| c).collect();
    for &c in &ext {
        assert!(!vanilla.contains(&c), "extended character {} overlaps vanilla", c as char);
    }
    let mut want = b"!$&+-@^ABCDEFGHIJKLMNOPQRST".to_vec();
    want.sort_unstable();
    ext.sort_unstable();
    assert_eq!(ext, want);
    for (i, &(a, bits_a, len_a)) in ITEM_CODE_HUFFMAN_EXTENDED.iter().enumerate() {
        assert!((1..=ITEM_CODE_HUFFMAN_EXTENDED_MAX_LEN).contains(&len_a), "{}", a as char);
        assert_eq!(u32::from(bits_a) >> len_a, 0, "{} has bits above its length", a as char);
        for &(b, bits_b, len_b) in &ITEM_CODE_HUFFMAN_EXTENDED[i + 1..] {
            let n = len_a.min(len_b);
            assert_ne!(
                bits_a >> (len_a - n),
                bits_b >> (len_b - n),
                "{} and {} share an extended prefix",
                a as char,
                b as char
            );
        }
    }
    let (esc_bits, esc_len) = ITEM_CODE_HUFFMAN_ESCAPE;
    for &(c, bits, len) in &ITEM_CODE_HUFFMAN {
        let n = esc_len.min(len);
        assert_ne!(esc_bits >> (esc_len - n), bits >> (len - n), "escape conflicts with {}", c as char);
    }
}

#[test]
fn every_vanilla_and_extended_character_round_trips() {
    for &(c, _, _) in ITEM_CODE_HUFFMAN.iter().chain(&ITEM_CODE_HUFFMAN_EXTENDED) {
        for pos in 0..4 {
            let mut s = *b"r01 ";
            s[pos] = c;
            let mut w = Writer::default();
            w.bits(5, 3);
            w.item_code_huffman_extended(code(&s), "code").unwrap();
            w.bits(1, 1);
            let bytes = w.finish();
            let mut r = Reader::new(&bytes);
            assert_eq!(r.bits(3).unwrap(), 5);
            assert_eq!(r.item_code_huffman_extended("code").unwrap(), code(&s), "{:?}", s);
            assert_eq!(r.bits(1).unwrap(), 1);
        }
    }
    for sample in [b"&01 ", b"A0+ ", b"b@b ", b"!@B ", b"0o^ ", b"56! ", b"5$a ", b"01- "] {
        let mut w = Writer::default();
        w.item_code_huffman_extended(code(sample), "code").unwrap();
        let bytes = w.finish();
        let mut r = Reader::new(&bytes);
        assert_eq!(r.item_code_huffman_extended("code").unwrap(), code(sample));
    }
}

#[test]
fn vanilla_codes_are_bit_identical_and_unknown_extended_chars_fail() {
    let mut w_vanilla = Writer::default();
    let mut w_ext = Writer::default();
    w_vanilla.item_code_huffman(code(b"7sb "), "code").unwrap();
    w_ext.item_code_huffman_extended(code(b"7sb "), "code").unwrap();
    assert_eq!(w_vanilla.finish(), w_ext.finish());

    // '-' encodes as the 9-bit escape 000101111 followed by 11110010.
    let mut w = Writer::default();
    w.item_code_huffman_extended(code(b"-   "), "code").unwrap();
    let bytes = w.finish();
    let mut r = Reader::new(&bytes);
    let mut stream = String::new();
    for _ in 0..17 {
        stream.push(if r.bits(1).unwrap() == 1 { '1' } else { '0' });
    }
    assert_eq!(stream, "00010111111110010");

    assert_eq!(Writer::default().item_code_huffman_extended(code(b"~   "), "code").unwrap_err().kind, ErrorKind::Invalid);
    assert_eq!(Writer::default().item_code_huffman_extended(code(b"Z   "), "code").unwrap_err().kind, ErrorKind::Invalid);
    // Vanilla reader still rejects extended codes.
    let mut w = Writer::default();
    w.item_code_huffman_extended(code(b"&01 "), "code").unwrap();
    let bytes = w.finish();
    assert_eq!(Reader::new(&bytes).item_code_huffman("code").unwrap_err().kind, ErrorKind::Invalid);
}

#[test]
fn malformed_secondary_prefix_and_truncated_escape_bitstreams_fail() {
    // 9-bit escape 000101111 followed by 00000000 (not in ITEM_CODE_HUFFMAN_EXTENDED) -> Invalid.
    let mut w = Writer::default();
    for b in "00010111100000000".bytes() {
        w.bits(u64::from(b - b'0'), 1);
    }
    let bad_secondary = w.finish();
    assert_eq!(
        Reader::new(&bad_secondary).item_code_huffman_extended("code").unwrap_err().kind,
        ErrorKind::Invalid
    );

    // Truncated escape sequence (only 7 of 9 escape bits, 1 byte) -> Eof on missing trailing bits.
    let mut w = Writer::default();
    for b in "0001011".bytes() {
        w.bits(u64::from(b - b'0'), 1);
    }
    let trunc_escape = w.finish();
    assert_eq!(Reader::new(&trunc_escape).item_code_huffman_extended("code").unwrap_err().kind, ErrorKind::Eof);

    // Complete 9-bit escape followed by only 4 bits of secondary code (2 bytes total) -> Eof or Invalid.
    let mut w = Writer::default();
    for b in "0001011111111".bytes() {
        w.bits(u64::from(b - b'0'), 1);
    }
    let trunc_secondary = w.finish();
    let kind = Reader::new(&trunc_secondary).item_code_huffman_extended("code").unwrap_err().kind;
    assert!(matches!(kind, ErrorKind::Eof | ErrorKind::Invalid), "unexpected error kind {kind:?}");

    // Empty stream -> Eof.
    assert_eq!(Reader::new(&[]).item_code_huffman_extended("code").unwrap_err().kind, ErrorKind::Eof);

    // Valid char 0 (' ') + complete 9-bit escape + truncated secondary (2 bytes, 16 bits total: 2 + 9 + 5 bits) -> Eof.
    let mut w = Writer::default();
    for b in "1000010111101011".bytes() {
        w.bits(u64::from(b - b'0'), 1);
    }
    let trunc_after_char = w.finish();
    assert_eq!(trunc_after_char.len(), 2);
    assert_eq!(Reader::new(&trunc_after_char).item_code_huffman_extended("code").unwrap_err().kind, ErrorKind::Eof);
}

