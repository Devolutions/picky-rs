use picky_asn1_der::{Asn1DerError, from_bytes, to_vec};
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Debug, Eq, PartialEq)]
struct TestStruct {
    number: u8,
    #[serde(with = "serde_bytes")]
    vec: Vec<u8>,
    tuple: (usize, ()),
}

#[test]
fn test() {
    // Nested tuple
    let plain = (7u8, "Testolope".to_string(), (4usize, ()));
    let der = b"\x30\x15\x02\x01\x07\x0c\x09\x54\x65\x73\x74\x6f\x6c\x6f\x70\x65\x30\x05\x02\x01\x04\x05\x00";

    let encoded = to_vec(&plain).unwrap();
    assert_eq!(encoded, der.as_ref());

    let decoded: (u8, String, (usize, ())) = from_bytes(&encoded).unwrap();
    assert_eq!(decoded, plain);

    // Test struct
    let plain = TestStruct {
        number: 7,
        vec: b"Testolope".to_vec(),
        tuple: (4, ()),
    };
    let der = b"\x30\x15\x02\x01\x07\x04\x09\x54\x65\x73\x74\x6f\x6c\x6f\x70\x65\x30\x05\x02\x01\x04\x05\x00";

    let encoded = to_vec(&plain).unwrap();
    assert_eq!(encoded, der.as_ref());

    let decoded: TestStruct = from_bytes(&encoded).unwrap();
    assert_eq!(decoded, plain);
}

#[test]
fn test_err() {
    // Invalid tag
    let der = b"\x1F\x15\x02\x01\x07\x04\x09\x54\x65\x73\x74\x6f\x6c\x6f\x70\x65\x30\x05\x02\x01\x04\x05\x00";
    match from_bytes::<TestStruct>(der) {
        Err(Asn1DerError::InvalidData) => (),
        result => panic!("invalid tag => invalid result: {result:?}"),
    }

    // Truncated data
    let der = b"\x30\x15\x02\x01\x07\x04\x09\x54\x65\x73\x74\x6f\x6c\x6f\x70\x65\x30\x05\x02\x01\x04\x05";
    match from_bytes::<TestStruct>(der) {
        Err(Asn1DerError::TruncatedData) => (),
        result => panic!("truncated data => invalid result: {result:?}"),
    }
}

// oracle: spec ITU-T X.690 §8.1.3
#[test]
fn ignored_any_rejects_oversized_truncated_length() {
    let der = b"\xA0\x84\xFF\xFF\xFF\xFF";
    match from_bytes::<serde::de::IgnoredAny>(der) {
        Err(Asn1DerError::TruncatedData) => (),
        result => panic!("oversized ignored element => invalid result: {result:?}"),
    }
}

// oracle: spec ITU-T X.690 §8.1.3
#[test]
fn ignored_any_respects_configured_max_len_on_complete_input() {
    let at_limit = [0xA0, 0x04, 0x11, 0x22, 0x33, 0x44];
    picky_asn1_der::from_reader_with_max_len::<serde::de::IgnoredAny>(&at_limit[..], 4)
        .expect("complete ignored payload at max_len should succeed");

    let above_limit = [0xA0, 0x05, 0x11, 0x22, 0x33, 0x44, 0x55];
    match picky_asn1_der::from_reader_with_max_len::<serde::de::IgnoredAny>(&above_limit[..], 4) {
        Err(Asn1DerError::TruncatedData) => (),
        result => panic!("complete ignored payload above max_len => invalid result: {result:?}"),
    }
}

// oracle: spec ITU-T X.690 §8.1.3
#[test]
fn ignored_any_does_not_read_past_enclosing_sequence_into_next_message() {
    let mut stream = Vec::new();
    stream.extend_from_slice(&[
        0x30, 0x04, // SEQUENCE (4 bytes)
        0xA0, 0x82, 0x20, 0x00, // [0] declaring 8192 bytes at the end of the SEQUENCE
    ]);
    // Following message on the same stream must remain unread.
    let next_message = [0x02, 0x01, 0x2A, 0x05, 0x00];
    stream.extend_from_slice(&next_message);

    let mut cursor = std::io::Cursor::new(&stream);
    match picky_asn1_der::from_reader::<(serde::de::IgnoredAny,)>(&mut cursor) {
        Err(Asn1DerError::TruncatedData) => (),
        result => panic!("overlong ignored element in sequence => invalid result: {result:?}"),
    }
    assert_eq!(
        cursor.position(),
        6,
        "reader must stop at the enclosing SEQUENCE boundary without consuming the next message"
    );
}

// oracle: spec ITU-T X.690 §8.1.3
#[test]
fn ignored_any_skips_multi_chunk_element_in_sequence() {
    let mut der = vec![
        0x30, 0x82, 0x01, 0x33, // SEQUENCE (307 bytes: 304-byte [0] + 3-byte INTEGER)
        0xA0, 0x82, 0x01, 0x2C, // [0] (300 bytes > 256-byte discard chunk)
    ];
    der.extend(std::iter::repeat_n(0xAA, 300));
    der.extend_from_slice(&[0x02, 0x01, 0x2A]); // INTEGER 42

    let (_ignored, trailing): (serde::de::IgnoredAny, u8) =
        from_bytes(&der).expect("sequence with multi-chunk ignored element");
    assert_eq!(trailing, 42);
}
