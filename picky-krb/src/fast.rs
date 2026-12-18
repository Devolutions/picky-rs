//! [RFC 6113, Definition of Kerberos FAST Padata].
//!
//! Use [`PaFxFastRequest`] and [`PaFxFastReply`] for the DER payload of PA-FX-FAST.
//! The encrypted fields carry [`KrbFastReq`] and [`KrbFastResponse`], respectively.
//!
//! [RFC 6113, Definition of Kerberos FAST Padata]: https://www.rfc-editor.org/rfc/rfc6113.html#section-5.4

use crate::data_types::{
    Checksum, EncryptedData, EncryptionKey, KerberosFlags, KerberosTime, Microseconds, PaData, PrincipalName, Realm,
};
use crate::messages::KdcReqBody;
use picky_asn1::wrapper::{
    Asn1SequenceOf, ExplicitContextTag0, ExplicitContextTag1, ExplicitContextTag2, ExplicitContextTag3,
    ExplicitContextTag4, IntegerAsn1, OctetStringAsn1, Optional,
};
use picky_asn1_der::Asn1RawDer;
use serde::de::Error as _;
use serde::{Deserialize, Serialize, de};

/// [FAST Armors] identify the armor key.
/// For ticket-based armor, `armor_value` holds a DER-encoded [`ApReq`](crate::messages::ApReq).
///
/// [FAST Armors]: https://www.rfc-editor.org/rfc/rfc6113.html#section-5.4.1
#[derive(Debug, Serialize, PartialEq, Eq, Clone)]
pub struct KrbFastArmor {
    pub armor_type: ExplicitContextTag0<IntegerAsn1>,
    pub armor_value: ExplicitContextTag1<OctetStringAsn1>,
}

impl<'de> Deserialize<'de> for KrbFastArmor {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: de::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        struct KrbFastArmorFields {
            armor_type: ExplicitContextTag0<IntegerAsn1>,
            armor_value: ExplicitContextTag1<OctetStringAsn1>,
        }

        let Asn1RawDer(raw) = Asn1RawDer::deserialize(deserializer)?;
        let KrbFastArmorFields {
            armor_type,
            armor_value,
        } = picky_asn1_der::from_bytes(&raw)
            .map_err(|error| D::Error::custom(format!("Cannot deserialize KrbFastArmor: {error:?}")))?;

        Ok(Self {
            armor_type,
            armor_value,
        })
    }
}

/// The `armored-data [0]` choice of PA-FX-FAST-REQUEST in [FAST Request].
///
/// [FAST Request]: https://www.rfc-editor.org/rfc/rfc6113.html#section-5.4.2
pub type PaFxFastRequest = ExplicitContextTag0<KrbFastArmoredReq>;

/// The outer [FAST Request] requires explicit armor for AS requests.
///
/// [FAST Request]: https://www.rfc-editor.org/rfc/rfc6113.html#section-5.4.2
#[derive(Debug, Serialize, Deserialize, PartialEq, Eq, Clone)]
pub struct KrbFastArmoredReq {
    pub armor: Optional<Option<ExplicitContextTag0<KrbFastArmor>>>,
    /// Covers the outer KDC-REQ-BODY for AS or the PA-TGS-REQ's AP-REQ for TGS.
    pub req_checksum: ExplicitContextTag1<Checksum>,
    pub enc_fast_req: ExplicitContextTag2<EncryptedData>,
}

/// The plaintext of [`KrbFastArmoredReq::enc_fast_req`] in [FAST Request].
///
/// [FAST Request]: https://www.rfc-editor.org/rfc/rfc6113.html#section-5.4.2
#[derive(Debug, Serialize, Deserialize, PartialEq, Eq, Clone)]
pub struct KrbFastReq {
    pub fast_options: ExplicitContextTag0<FastOptions>,
    pub padata: ExplicitContextTag1<Asn1SequenceOf<PaData>>,
    pub req_body: ExplicitContextTag2<KdcReqBody>,
}

/// See [`fast_options`](crate::constants::fast_options) for the bit indices.
pub type FastOptions = KerberosFlags;

/// The `armored-data [0]` choice of PA-FX-FAST-REPLY in [FAST Response].
///
/// [FAST Response]: https://www.rfc-editor.org/rfc/rfc6113.html#section-5.4.3
pub type PaFxFastReply = ExplicitContextTag0<KrbFastArmoredRep>;

/// The outer [FAST Response] carries the encrypted reply.
///
/// [FAST Response]: https://www.rfc-editor.org/rfc/rfc6113.html#section-5.4.3
#[derive(Debug, Serialize, Deserialize, PartialEq, Eq, Clone)]
pub struct KrbFastArmoredRep {
    pub enc_fast_rep: ExplicitContextTag0<EncryptedData>,
}

/// The plaintext of [`KrbFastArmoredRep::enc_fast_rep`] in [FAST Response].
/// The client must check the nonce against the request.
///
/// [FAST Response]: https://www.rfc-editor.org/rfc/rfc6113.html#section-5.4.3
#[derive(Debug, Serialize, Deserialize, PartialEq, Eq, Clone)]
pub struct KrbFastResponse {
    pub padata: ExplicitContextTag0<Asn1SequenceOf<PaData>>,
    pub strengthen_key: Optional<Option<ExplicitContextTag1<EncryptionKey>>>,
    pub finished: Optional<Option<ExplicitContextTag2<KrbFastFinished>>>,
    pub nonce: ExplicitContextTag3<IntegerAsn1>,
}

/// The final [FAST Response] binds the returned ticket to the authenticated client.
///
/// [FAST Response]: https://www.rfc-editor.org/rfc/rfc6113.html#section-5.4.3
#[derive(Debug, Serialize, PartialEq, Eq, Clone)]
pub struct KrbFastFinished {
    pub timestamp: ExplicitContextTag0<KerberosTime>,
    pub usec: ExplicitContextTag1<Microseconds>,
    pub crealm: ExplicitContextTag2<Realm>,
    pub cname: ExplicitContextTag3<PrincipalName>,
    pub ticket_checksum: ExplicitContextTag4<Checksum>,
}

impl<'de> Deserialize<'de> for KrbFastFinished {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: de::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        struct KrbFastFinishedFields {
            timestamp: ExplicitContextTag0<KerberosTime>,
            usec: ExplicitContextTag1<Microseconds>,
            crealm: ExplicitContextTag2<Realm>,
            cname: ExplicitContextTag3<PrincipalName>,
            ticket_checksum: ExplicitContextTag4<Checksum>,
        }

        let Asn1RawDer(raw) = Asn1RawDer::deserialize(deserializer)?;
        let KrbFastFinishedFields {
            timestamp,
            usec,
            crealm,
            cname,
            ticket_checksum,
        } = picky_asn1_der::from_bytes(&raw)
            .map_err(|error| D::Error::custom(format!("Cannot deserialize KrbFastFinished: {error:?}")))?;

        Ok(Self {
            timestamp,
            usec,
            crealm,
            cname,
            ticket_checksum,
        })
    }
}

/// [The Encrypted Challenge FAST Factor] encrypts a [`PaEncTsEnc`](crate::data_types::PaEncTsEnc).
///
/// [The Encrypted Challenge FAST Factor]: https://www.rfc-editor.org/rfc/rfc6113.html#section-5.4.6
pub type EncryptedChallenge = EncryptedData;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::constants::{fast_options, types};
    use picky_asn1_der::{from_bytes, to_vec};
    use serde::{Serialize, de::DeserializeOwned};

    // oracle: property round-trip
    fn round_trip<T: DeserializeOwned + Serialize>(der: &[u8]) -> T {
        let value = from_bytes(der).unwrap();
        assert_eq!(to_vec(&value).unwrap(), der);
        value
    }

    // oracle: spec RFC 6113 §5.4.2
    // The [0] CHOICE wraps a SEQUENCE of three 14-byte explicit fields.
    // The OCTET STRING payloads stand in for opaque armor, checksum and ciphertext bytes.
    #[test]
    fn request_with_explicit_armor() {
        let der = [
            0xa0, 44, 0x30, 42, // armored-data
            0xa0, 12, 0x30, 10, 0xa0, 3, 2, 1, 1, 0xa1, 3, 4, 1, 0x6e, // armor
            0xa1, 12, 0x30, 10, 0xa0, 3, 2, 1, 15, 0xa1, 3, 4, 1, 0xcc, // req-checksum
            0xa2, 12, 0x30, 10, 0xa0, 3, 2, 1, 17, 0xa2, 3, 4, 1, 0xee, // enc-fast-req
        ];
        let request: PaFxFastRequest = round_trip(&der);
        let armor = request.armor.as_ref().unwrap();
        assert_eq!(armor.armor_type.as_signed_bytes_be(), types::FX_FAST_ARMOR_AP_REQUEST);
        assert_eq!(armor.armor_value.as_slice(), [0x6e]);
        assert_eq!(request.req_checksum.checksum.as_slice(), [0xcc]);
        assert_eq!(request.enc_fast_req.cipher.as_slice(), [0xee]);
    }

    // oracle: spec RFC 6113 §5.4.1
    // The extension addition in KrbFastArmor must not consume the following checksum.
    #[test]
    fn armor_skips_unknown_extension_before_request_checksum() {
        let der = [
            0xa0, 49, 0x30, 47, // armored-data
            0xa0, 17, 0x30, 15, 0xa0, 3, 2, 1, 1, 0xa1, 3, 4, 1, 0x6e, 0xa2, 3, 2, 1, 0, // armor + extension [2]
            0xa1, 12, 0x30, 10, 0xa0, 3, 2, 1, 15, 0xa1, 3, 4, 1, 0xcc, // req-checksum
            0xa2, 12, 0x30, 10, 0xa0, 3, 2, 1, 17, 0xa2, 3, 4, 1, 0xee, // enc-fast-req
        ];
        let request: PaFxFastRequest = from_bytes(&der).unwrap();
        assert!(request.armor.is_some());
        assert_eq!(request.req_checksum.checksum.as_slice(), [0xcc]);
        assert_eq!(request.enc_fast_req.cipher.as_slice(), [0xee]);
    }

    // oracle: spec RFC 6113 §5.4.2
    #[test]
    fn request_with_implicit_tgs_armor() {
        let der = [
            0xa0, 30, 0x30, 28, // armored-data
            0xa1, 12, 0x30, 10, 0xa0, 3, 2, 1, 15, 0xa1, 3, 4, 1, 0xcc, // req-checksum
            0xa2, 12, 0x30, 10, 0xa0, 3, 2, 1, 17, 0xa2, 3, 4, 1, 0xee, // enc-fast-req
        ];
        let request: PaFxFastRequest = round_trip(&der);
        assert!(request.armor.is_none());
    }

    // oracle: spec RFC 6113 §5.4.2
    // RFC 4120 §5.4.1 requires only options, realm, till, nonce and etype in this KDC-REQ-BODY.
    // RFC 6113 §5.4.6 wraps the 12-byte EncryptedData in the PA-DATA value's OCTET STRING.
    #[test]
    fn inner_request_with_challenge() {
        let der = [
            0x30, 86, // KrbFastReq
            0xa0, 7, 3, 5, 0, 0x40, 0, 0, 0, // fast-options: 32 bits, bit 1 set
            0xa1, 26, 0x30, 24, 0x30, 22, // padata: one PA-DATA
            0xa1, 4, 2, 2, 0, 138, 0xa2, 14, 4, 12, // positive INTEGER and OCTET STRING
            0x30, 10, 0xa0, 3, 2, 1, 17, 0xa2, 3, 4, 1, 0xab, // EncryptedChallenge
            0xa2, 47, 0x30, 45, // req-body
            0xa0, 7, 3, 5, 0, 0, 0, 0, 0, // kdc-options
            0xa2, 3, 0x1b, 1, b'R', // realm
            0xa5, 17, 0x18, 15, // till
            b'2', b'0', b'2', b'6', b'0', b'1', b'0', b'1', b'0', b'0', b'0', b'0', b'0', b'0', b'Z', // UTC
            0xa7, 3, 2, 1, 7, // nonce
            0xa8, 5, 0x30, 3, 2, 1, 17, // etype
        ];
        let inner: KrbFastReq = round_trip(&der);
        assert!(inner.fast_options.is_set(fast_options::HIDE_CLIENT_NAMES));
        assert_eq!(
            inner.padata[0].padata_type.as_signed_bytes_be(),
            types::PA_ENCRYPTED_CHALLENGE
        );
        let challenge: EncryptedChallenge = round_trip(&inner.padata[0].padata_data);
        assert_eq!(challenge.cipher.as_slice(), [0xab]);
        assert_eq!(inner.req_body.nonce.as_unsigned_bytes_be(), [7]);
    }

    // oracle: spec RFC 6113 §5.4.3
    #[test]
    fn reply_has_two_distinct_explicit_zero_tags() {
        let mut der = [
            0xa0, 16, 0x30, 14, // armored-data
            0xa0, 12, 0x30, 10, 0xa0, 3, 2, 1, 18, 0xa2, 3, 4, 1, 0xee, // enc-fast-rep
        ];
        let reply: PaFxFastReply = round_trip(&der);
        assert_eq!(reply.enc_fast_rep.cipher.as_slice(), [0xee]);

        der[0] = 0xa1;
        assert!(from_bytes::<PaFxFastReply>(&der).is_err());
    }

    // oracle: spec RFC 6113 §5.4.3
    #[test]
    fn final_response_with_strengthening_and_finished() {
        let der = [
            0x30, 90, 0xa0, 2, 0x30, 0, // empty padata
            0xa1, 12, 0x30, 10, 0xa0, 3, 2, 1, 18, 0xa1, 3, 4, 1, 0xbb, // strengthen-key
            0xa2, 61, 0x30, 59, // finished
            0xa0, 17, 0x18, 15, // timestamp
            b'2', b'0', b'2', b'6', b'0', b'1', b'0', b'1', b'0', b'0', b'0', b'0', b'0', b'0', b'Z', // UTC
            0xa1, 3, 2, 1, 42, // usec
            0xa2, 3, 0x1b, 1, b'R', // crealm
            0xa3, 14, 0x30, 12, 0xa0, 3, 2, 1, 1, 0xa1, 5, 0x30, 3, 0x1b, 1, b'A', // cname
            0xa4, 12, 0x30, 10, 0xa0, 3, 2, 1, 16, 0xa1, 3, 4, 1, 0xcc, // ticket-checksum
            0xa3, 7, 2, 5, 0, 0x80, 0, 0, 0, // nonce: UInt32 needs a leading sign octet
        ];
        let response: KrbFastResponse = round_trip(&der);
        assert_eq!(response.strengthen_key.as_ref().unwrap().key_value.as_slice(), [0xbb]);
        let finished = response.finished.as_ref().unwrap();
        assert_eq!(finished.usec.as_unsigned_bytes_be(), [42]);
        assert_eq!(finished.ticket_checksum.checksum.as_slice(), [0xcc]);
        assert_eq!(response.nonce.as_unsigned_bytes_be(), [0x80, 0, 0, 0]);

        // An AS reply may omit the 14-byte strengthen-key without losing finished.
        let without_key = [&[0x30, 76], &der[2..6], &der[20..]].concat();
        let unstrengthened: KrbFastResponse = round_trip(&without_key);
        assert!(unstrengthened.strengthen_key.is_none());
        assert_eq!(unstrengthened.finished, response.finished);
    }

    // oracle: spec RFC 6113 §5.4.4
    #[test]
    fn error_response_omits_both_optional_fields() {
        let der = [
            0x30, 22, 0xa0, 15, 0x30, 13, 0x30, 11, // one PA-DATA
            0xa1, 4, 2, 2, 0, 137, 0xa2, 3, 4, 1, 0x7e, // PA-FX-ERROR
            0xa3, 3, 2, 1, 7, // nonce
        ];
        let response: KrbFastResponse = round_trip(&der);
        assert_eq!(response.padata[0].padata_type.as_signed_bytes_be(), types::PA_FX_ERROR);
        assert!(response.strengthen_key.is_none());
        assert!(response.finished.is_none());
        assert_eq!(response.nonce.as_unsigned_bytes_be(), [7]);
    }

    // oracle: spec RFC 6113 §5.4.3
    // The extension addition in KrbFastFinished must not consume the following nonce.
    #[test]
    fn finished_skips_unknown_extension_before_nonce() {
        let der = [
            0x30, 77, 0xa0, 2, 0x30, 0, // padata
            0xa2, 66, 0x30, 64, // finished + sequence
            0xa0, 17, 0x18, 15, // timestamp
            b'2', b'0', b'2', b'6', b'0', b'1', b'0', b'1', b'0', b'0', b'0', b'0', b'0', b'0', b'Z', 0xa1, 3, 2, 1,
            42, // usec
            0xa2, 3, 0x1b, 1, b'R', // crealm
            0xa3, 14, 0x30, 12, 0xa0, 3, 2, 1, 1, 0xa1, 5, 0x30, 3, 0x1b, 1, b'A', // cname
            0xa4, 12, 0x30, 10, 0xa0, 3, 2, 1, 16, 0xa1, 3, 4, 1, 0xcc, // ticket-checksum
            0xa5, 3, 2, 1, 0, // extension addition [5]
            0xa3, 3, 2, 1, 7, // nonce
        ];
        let response: KrbFastResponse = from_bytes(&der).unwrap();
        assert_eq!(response.nonce.as_unsigned_bytes_be(), [7]);
        assert_eq!(
            response.finished.as_ref().unwrap().ticket_checksum.checksum.as_slice(),
            [0xcc]
        );
    }
}
