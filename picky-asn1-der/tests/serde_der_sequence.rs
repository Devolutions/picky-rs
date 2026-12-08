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

// oracle: mutant configured max_len enforcement on complete ignored payloads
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
    // oracle: spec ITU-T X.690 §8.1.3
    match picky_asn1_der::from_reader::<(serde::de::IgnoredAny,)>(&mut cursor) {
        Err(Asn1DerError::TruncatedData) => (),
        result => panic!("overlong ignored element in sequence => invalid result: {result:?}"),
    }
    // oracle: mutant stream reader stops at enclosing SEQUENCE boundary
    assert_eq!(
        cursor.position(),
        6,
        "reader must stop at the enclosing SEQUENCE boundary without consuming the next message"
    );
}

#[test]
fn ignored_any_header_crossing_sequence_boundary_does_not_consume_next_message() {
    let mut stream = Vec::new();
    stream.extend_from_slice(&[
        0x30, 0x03, // SEQUENCE (3 bytes)
        0xA0, 0x82, 0x20, // [0] with 2-byte length truncated at the SEQUENCE boundary
    ]);
    // Following message on the same stream must remain unread.
    let next_message = [0x02, 0x01, 0x2A, 0x05, 0x00];
    stream.extend_from_slice(&next_message);

    let mut cursor = std::io::Cursor::new(&stream);
    // oracle: spec ITU-T X.690 §8.1.3
    match picky_asn1_der::from_reader::<(serde::de::IgnoredAny,)>(&mut cursor) {
        Err(Asn1DerError::TruncatedData) => (),
        result => panic!("header crossing sequence boundary => invalid result: {result:?}"),
    }
    // oracle: mutant bounded header read stops at enclosing SEQUENCE boundary
    assert_eq!(
        cursor.position(),
        5,
        "header read must stop at the enclosing SEQUENCE boundary without consuming the next message"
    );
}

#[test]
fn short_implicit_tag_lookahead_does_not_consume_next_message_on_stream() {
    let mut stream = Vec::new();
    stream.extend_from_slice(&[
        0x30, 0x03, // SEQUENCE (3 bytes)
        0x81, 0x01, 0x00, // [1] IMPLICIT empty BIT STRING
    ]);
    // Following message on the same stream must remain unread.
    stream.extend_from_slice(&[0x02, 0x01, 0x2A]);

    let mut cursor = std::io::Cursor::new(&stream);
    // oracle: spec ITU-T X.690 §8.6
    let (decoded,): (picky_asn1::wrapper::ImplicitContextTag1<picky_asn1::wrapper::BitStringAsn1>,) =
        picky_asn1_der::from_reader(&mut cursor).expect("short implicit element in sequence");
    assert_eq!(decoded.0.0.payload_view(), &[]);
    // oracle: mutant bounded lookahead stops at enclosing SEQUENCE boundary
    assert_eq!(
        cursor.position(),
        5,
        "lookahead must stop at the enclosing SEQUENCE boundary without consuming the next message"
    );
    let next_value: u8 = picky_asn1_der::from_reader(&mut cursor).expect("next message on stream");
    assert_eq!(next_value, 42);
}

#[test]
fn truncated_implicit_tag_payload_does_not_consume_next_message_on_stream() {
    let mut stream = Vec::new();
    stream.extend_from_slice(&[
        0x30, 0x02, // SEQUENCE (2 bytes)
        0x81, 0x20, // [1] IMPLICIT declaring 32 bytes at the end of the SEQUENCE
    ]);
    // Following message on the same stream must remain unread.
    stream.extend_from_slice(&[0x02, 0x01, 0x2A, 0x05, 0x00]);

    let mut cursor = std::io::Cursor::new(&stream);
    // oracle: spec ITU-T X.690 §8.1.3
    match picky_asn1_der::from_reader::<(picky_asn1::wrapper::ImplicitContextTag1<picky_asn1::wrapper::BitStringAsn1>,)>(
        &mut cursor,
    ) {
        Err(Asn1DerError::TruncatedData) => (),
        result => panic!("truncated implicit element in sequence => invalid result: {result:?}"),
    }
    // oracle: mutant bounded payload read stops at enclosing SEQUENCE boundary
    assert_eq!(
        cursor.position(),
        4,
        "payload read must stop at the enclosing SEQUENCE boundary without consuming the next message"
    );
}

#[test]
fn recovered_element_error_does_not_extend_sequence_boundary_into_next_message() {
    struct RecoveringSeq(Option<u8>);

    impl<'de> serde::Deserialize<'de> for RecoveringSeq {
        fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
        where
            D: serde::Deserializer<'de>,
        {
            struct Visitor;

            impl<'de> serde::de::Visitor<'de> for Visitor {
                type Value = RecoveringSeq;

                fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    formatter.write_str("sequence that recovers from a failed first element")
                }

                fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
                where
                    A: serde::de::SeqAccess<'de>,
                {
                    let _ = seq.next_element::<bool>();
                    let trailing = seq.next_element::<u8>()?;
                    Ok(RecoveringSeq(trailing))
                }
            }

            deserializer.deserialize_seq(Visitor)
        }
    }

    let mut stream = Vec::new();
    stream.extend_from_slice(&[
        0x30, 0x02, // SEQUENCE (2 bytes)
        0x01, 0x01, // truncated BOOLEAN header consuming both sequence bytes before failing
    ]);
    // Following message on the same stream must remain unread.
    stream.extend_from_slice(&[0x02, 0x01, 0x2A]);

    let mut cursor = std::io::Cursor::new(&stream);
    let decoded: RecoveringSeq =
        picky_asn1_der::from_reader(&mut cursor).expect("recovering visitor should stop at sequence boundary");
    // oracle: mutant sequence length accounts for bytes consumed before element error
    assert_eq!(decoded.0, None);
    assert_eq!(
        cursor.position(),
        4,
        "recovered element error must not extend the SEQUENCE boundary into the next message"
    );
    let next_value: u8 = picky_asn1_der::from_reader(&mut cursor).expect("next message on stream");
    assert_eq!(next_value, 42);
}

#[test]
fn raw_der_lookahead_does_not_consume_next_message_on_stream() {
    let mut stream = Vec::new();
    stream.extend_from_slice(&[
        0x30, 0x02, // SEQUENCE (2 bytes)
        0x05, 0x00, // NULL
    ]);
    stream.extend_from_slice(&[0x02, 0x01, 0x2A]);

    let mut cursor = std::io::Cursor::new(&stream);
    let (raw,): (picky_asn1_der::Asn1RawDer,) =
        picky_asn1_der::from_reader(&mut cursor).expect("raw DER element in sequence");
    assert_eq!(raw.0, vec![0x05, 0x00]);
    // oracle: mutant raw DER lookahead stops at enclosing SEQUENCE boundary
    assert_eq!(
        cursor.position(),
        4,
        "raw DER lookahead must stop at the enclosing SEQUENCE boundary without consuming the next message"
    );
    let next_value: u8 = picky_asn1_der::from_reader(&mut cursor).expect("next message on stream");
    assert_eq!(next_value, 42);
}

#[test]
fn application_tag_lookahead_does_not_consume_next_message_on_stream() {
    let mut stream = Vec::new();
    stream.extend_from_slice(&[
        0x30, 0x05, // SEQUENCE (5 bytes)
        0x60, 0x03, 0x02, 0x01, 0x07, // [APPLICATION 0] INTEGER 7
    ]);
    stream.extend_from_slice(&[0x02, 0x01, 0x2A]);

    let mut cursor = std::io::Cursor::new(&stream);
    let (decoded,): (picky_asn1_der::application_tag::ApplicationTag<u8, 0>,) =
        picky_asn1_der::from_reader(&mut cursor).expect("application tag element in sequence");
    assert_eq!(decoded.0, 7);
    // oracle: mutant deserialize_enum lookahead stops at enclosing SEQUENCE boundary
    assert_eq!(
        cursor.position(),
        7,
        "application tag lookahead must stop at the enclosing SEQUENCE boundary without consuming the next message"
    );
    let next_value: u8 = picky_asn1_der::from_reader(&mut cursor).expect("next message on stream");
    assert_eq!(next_value, 42);
}

#[test]
fn header_only_truncated_at_sequence_boundary_does_not_consume_next_message() {
    let mut stream = Vec::new();
    stream.extend_from_slice(&[
        0x30, 0x01, // SEQUENCE (1 byte)
        0x30, // truncated SEQUENCE header missing its length byte
    ]);
    stream.extend_from_slice(&[0x02, 0x01, 0x2A]);

    let mut cursor = std::io::Cursor::new(&stream);
    // oracle: spec ITU-T X.690 §8.1.3
    match picky_asn1_der::from_reader::<(picky_asn1::wrapper::HeaderOnly<picky_asn1::wrapper::Asn1SequenceOf<()>>,)>(
        &mut cursor,
    ) {
        Err(Asn1DerError::TruncatedData) => (),
        result => panic!("truncated header-only element in sequence => invalid result: {result:?}"),
    }
    // oracle: mutant header-only read stops at enclosing SEQUENCE boundary
    assert_eq!(
        cursor.position(),
        3,
        "header-only read must stop at the enclosing SEQUENCE boundary without consuming the next message"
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

#[test]
fn raw_der_consumes_exact_non_minimal_length_header_in_sequence() {
    let der = [
        0x30, 0x06, // SEQUENCE (6 bytes)
        0x05, 0x81, 0x00, // NULL with non-minimal 2-byte length encoding
        0x02, 0x01, 0x2A, // INTEGER 42
    ];

    // oracle: spec ITU-T X.690 §8.1.3.5
    let (raw, trailing): (picky_asn1_der::Asn1RawDer, u8) =
        from_bytes(&der).expect("sequence with non-minimal length raw DER element");
    assert_eq!(raw.0, vec![0x05, 0x81, 0x00]);
    assert_eq!(trailing, 42);
}

#[test]
fn raw_der_does_not_read_past_tlv_from_reader() {
    let mut cursor = std::io::Cursor::new([0x30u8, 0x00, 0x04, 0x22, 0x04, 0x20, 0xAA, 0xBB, 0xCC, 0xDD]);

    // oracle: spec ITU-T X.690 §8.1.3
    let raw: picky_asn1_der::Asn1RawDer = picky_asn1_der::from_reader(&mut cursor).expect("empty SEQUENCE raw DER");
    assert_eq!(raw.0, vec![0x30, 0x00]);
    // oracle: mutant raw DER read stops at the TLV boundary without reading subsequent bytes
    assert_eq!(
        cursor.position(),
        2,
        "raw DER read must stop at the TLV boundary without reading subsequent bytes from the reader"
    );
}

#[test]
fn wrapped_raw_der_does_not_read_past_tlv_from_reader() {
    let mut cursor = std::io::Cursor::new([0xA0u8, 0x02, 0x30, 0x00, 0x02, 0x01, 0x2A]);

    // oracle: spec ITU-T X.690 §8.1.3
    let wrapped: picky_asn1::wrapper::ExplicitContextTag0<picky_asn1_der::Asn1RawDer> =
        picky_asn1_der::from_reader(&mut cursor).expect("explicitly wrapped empty SEQUENCE raw DER");
    assert_eq!(wrapped.0.0, vec![0x30, 0x00]);
    // oracle: mutant wrapped raw DER read stops at the TLV boundary without consuming the following message
    assert_eq!(
        cursor.position(),
        4,
        "wrapped raw DER read must stop at the TLV boundary without reading subsequent bytes from the reader"
    );
    let next_value: u8 = picky_asn1_der::from_reader(&mut cursor).expect("following INTEGER on reader");
    assert_eq!(next_value, 42);
}
