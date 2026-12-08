use crate::{AlgorithmIdentifier, AlgorithmIdentifierParameters, EcParameters, EncapsulatedEcPoint, oids};

use picky_asn1::tag::{Tag, TagPeeker};
use picky_asn1::wrapper::{
    BitStringAsn1, ExplicitContextTag0, ExplicitContextTag1, ImplicitContextTag1, IntegerAsn1, ObjectIdentifierAsn1,
    OctetStringAsn1, OctetStringAsn1Container, Optional,
};
use serde::{Serialize, de, ser};
#[cfg(feature = "zeroize")]
use zeroize::Zeroize;

use oid::ObjectIdentifier;
use picky_asn1::Asn1Type;
use picky_asn1::bit_string::BitString;
use picky_asn1_der::Asn1RawDer;
use std::fmt;

/// When `PrivateKeyInfo` have this version specified, it should not have `public_key` field set.
/// This version of `PrivateKeyInfo` mostly used to represent RSA and EC private keys.
pub const PRIVATE_KEY_INFO_VERSION_1: u8 = 0;
/// When `PrivateKeyInfo` have this version specified, it should have `public_key` field set.
/// This version of `PrivateKeyInfo` mostly used to represent Ed25519 and Ed448 private keys and
/// defined as `OneAsymmetricKey` in [RFC5958](https://tools.ietf.org/html/rfc5958#section-2).
pub const PRIVATE_KEY_INFO_VERSION_2: u8 = 1;

pub type EncapsulatedEcSecret = OctetStringAsn1;

/// [Public-Key Cryptography Standards (PKCS) #8][rfc5208] "Private-Key Information Syntax" and [Asymmetric Key Packages][rfc5958] "Asymmetric Key Package CMS Content Type".
///
/// Private-key information shall have ASN.1 type `OneAsymmetricKey` (backwards-compatible with `PrivateKeyInfo` from RFC 5208):
///
/// ```not_rust
/// OneAsymmetricKey ::= SEQUENCE {
///      version                   Version,
///      privateKeyAlgorithm       PrivateKeyAlgorithmIdentifier,
///      privateKey                PrivateKey,
///      attributes           [0]  IMPLICIT Attributes OPTIONAL,
///      ...,
///      [[2: publicKey       [1]  IMPLICIT PublicKey OPTIONAL ]],
///      ...
/// }
///
///   Version ::= INTEGER { v1(0), v2(1) } (v1, ..., v2)
///
///   PrivateKeyAlgorithmIdentifier ::= AlgorithmIdentifier
///
///   PrivateKey ::= OCTET STRING
///
///   PublicKey ::= BIT STRING
///
///   Attributes ::= SET OF Attribute { { OneAsymmetricKeyAttributes } }
/// ```
///
/// The fields of type `OneAsymmetricKey` have the following meanings:
///
/// `version` identifies the version of `OneAsymmetricKey`.
/// If `publicKey` is present, then `version` is set to `v2(1)`, else `version` is set to `v1(0)`.
///
/// `privateKeyAlgorithm` identifies the private-key algorithm.
/// One example of a private-key algorithm is PKCS #1's `rsaEncryption`.
///
/// `privateKey` is an octet string whose contents are the value of the private key.
/// The interpretation of the contents is defined in the registration of the private-key algorithm.
/// For an RSA private key, for example, the contents are a BER encoding of a value of type `RSAPrivateKey`.
///
/// `publicKey` is OPTIONAL.
/// When present, it contains the public key encoded in a `BIT STRING` tagged `[1] IMPLICIT` (`0x81`), as specified by [RFC 5958][rfc5958] and [RFC 8410][rfc8410] "Private Key Format".
/// The structure within the `BIT STRING`, if any, depends on the `privateKeyAlgorithm`.
///
/// `attributes` is a set of attributes.
/// These are the extended information that is encrypted along with the private-key information.
///
/// [rfc5208]: https://datatracker.ietf.org/doc/html/rfc5208#section-5
/// [rfc5958]: https://datatracker.ietf.org/doc/html/rfc5958#section-2
/// [rfc8410]: https://datatracker.ietf.org/doc/html/rfc8410#section-7
#[derive(Serialize, Debug, Clone, PartialEq, Eq)]
pub struct PrivateKeyInfo {
    pub version: u8,
    pub private_key_algorithm: AlgorithmIdentifier,
    pub private_key: PrivateKeyValue,
    // -- attributes (not supported)
    /// Optional public key bit string.
    ///
    /// Keeps the `ExplicitContextTag1` wrapper type for backwards API compatibility.
    /// Serialization emits `[1] IMPLICIT` (`0x81`) per RFC 5958 and RFC 8410, and deserialization accepts both `[1] IMPLICIT` (`0x81`) and legacy `[1] EXPLICIT` (`0xA1`).
    #[serde(serialize_with = "serialize_implicit_public_key")]
    pub public_key: Option<ExplicitContextTag1<Optional<BitStringAsn1>>>,
}

fn serialize_implicit_public_key<S>(
    public_key: &Option<ExplicitContextTag1<Optional<BitStringAsn1>>>,
    serializer: S,
) -> Result<S::Ok, S::Error>
where
    S: ser::Serializer,
{
    // RFC 5958 §2 and RFC 8410 §7 tag OneAsymmetricKey.publicKey as [1] IMPLICIT (0x81).
    // `serde::Serializer` has no DER-specific hook, so passing `ImplicitContextTag1` here is required for `picky_asn1_der::to_vec` to emit `0x81` while keeping the public field type unchanged.
    //
    // UNTESTED: Non-DER Serde formats (such as JSON or binary formats) observe the derived `PrivateKeyInfo` struct fields and `Option` discriminant rather than a bare sequence, because `picky-asn1-x509` has no non-DER Serde dev-dependency.
    // Keep `#[derive(Serialize)]` on `PrivateKeyInfo` and serialize `public_key` through `Option` when editing this code.
    public_key
        .as_ref()
        .map(|public_key| ImplicitContextTag1(&public_key.0))
        .serialize(serializer)
}

/// Validates DER `BIT STRING` contents per [ITU-T X.690][x690] §8.6 ("Encoding of a bitstring value") and §11.2 ("Unused bits").
///
/// [x690]: https://www.itu.int/rec/T-REC-X.690
fn is_valid_der_bit_string(bytes: &[u8]) -> bool {
    let Some((&unused_bits, payload)) = bytes.split_first() else {
        return false;
    };

    unused_bits < 8
        && match payload.last() {
            None => unused_bits == 0,
            Some(&last) => (last & ((1u8 << unused_bits) - 1)) == 0,
        }
}

impl PrivateKeyInfo {
    pub fn new_rsa_encryption(
        modulus: IntegerAsn1,
        public_exponent: IntegerAsn1,
        private_exponent: IntegerAsn1,
        primes: (IntegerAsn1, IntegerAsn1),
        exponents: (IntegerAsn1, IntegerAsn1),
        coefficient: IntegerAsn1,
    ) -> Self {
        let private_key = PrivateKeyValue::Rsa(
            RsaPrivateKey {
                version: vec![0].into(),
                modulus,
                public_exponent,
                private_exponent,
                prime_1: primes.0,
                prime_2: primes.1,
                exponent_1: exponents.0,
                exponent_2: exponents.1,
                coefficient,
            }
            .into(),
        );

        Self {
            version: PRIVATE_KEY_INFO_VERSION_1,
            private_key_algorithm: AlgorithmIdentifier::new_rsa_encryption(),
            private_key,
            public_key: None,
        }
    }

    /// Creates a new `PrivateKeyInfo` with the given `curve_oid` and `secret`.
    ///
    /// If `skip_optional_params` is `true`, the `parameters` field will be omitted from internal
    /// `ECPrivateKey` ASN.1 structure, reducing duplication. This information is still present in
    /// the `private_key_algorithm` field.
    pub fn new_ec_encryption(
        curve_oid: ObjectIdentifier,
        secret: impl Into<OctetStringAsn1>,
        public_point: Option<BitString>,
        skip_optional_params: bool,
    ) -> Self {
        let curve_oid: ObjectIdentifierAsn1 = curve_oid.into();
        let secret: OctetStringAsn1 = secret.into();
        let point: Option<BitStringAsn1> = public_point.map(Into::into);

        let parameters: ExplicitContextTag0<Option<EcParameters>> =
            (!skip_optional_params).then(|| curve_oid.clone().into()).into();
        let public_point: ExplicitContextTag1<Option<BitStringAsn1>> = point.into();

        let private_key = PrivateKeyValue::EC(
            ECPrivateKey {
                version: vec![1].into(),
                private_key: secret,
                parameters: parameters.into(),
                public_key: public_point.into(),
            }
            .into(),
        );

        Self {
            version: PRIVATE_KEY_INFO_VERSION_1,
            private_key_algorithm: AlgorithmIdentifier::new_elliptic_curve(curve_oid.into()),
            private_key,
            public_key: None,
        }
    }

    pub fn new_ed_encryption(
        algorithm: ObjectIdentifier,
        secret: impl Into<OctetStringAsn1>,
        public_key: Option<BitString>,
    ) -> Self {
        let secret: OctetStringAsn1 = secret.into();

        let (version, public_key) = if let Some(public_key) = public_key {
            // If the public key is present, the version MUST be set to v2(1)
            (
                PRIVATE_KEY_INFO_VERSION_2,
                Some(ExplicitContextTag1(Optional(public_key.into()))),
            )
        } else {
            (PRIVATE_KEY_INFO_VERSION_1, None)
        };

        Self {
            version,
            private_key_algorithm: AlgorithmIdentifier::new_unchecked(algorithm, AlgorithmIdentifierParameters::None),
            private_key: PrivateKeyValue::ED(secret.into()),
            public_key,
        }
    }
}

impl<'de> de::Deserialize<'de> for PrivateKeyInfo {
    fn deserialize<D>(deserializer: D) -> Result<Self, <D as de::Deserializer<'de>>::Error>
    where
        D: de::Deserializer<'de>,
    {
        struct Visitor;

        impl<'de> de::Visitor<'de> for Visitor {
            type Value = PrivateKeyInfo;

            fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
                formatter.write_str("a valid DER-encoded PrivateKeyInfo (pkcs8)")
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: de::SeqAccess<'de>,
            {
                let version = seq_next_element!(seq, PrivateKeyInfo, "version");
                if version != 0 && version != 1 {
                    return Err(serde_invalid_value!(
                        PrivateKeyInfo,
                        "unsupported version (valid versions: [v1(0), v2(1)])",
                        "a supported PrivateKeyInfo"
                    ));
                }

                // Decode the outer AlgorithmIdentifier TLV first so unread bytes inside its SEQUENCE cannot spill into privateKey or outer fields.
                let raw_algorithm: Asn1RawDer = seq_next_element!(seq, PrivateKeyInfo, "private key algorithm");
                #[cfg(feature = "zeroize")]
                let raw_algorithm = zeroize::Zeroizing::new(raw_algorithm.0);
                #[cfg(not(feature = "zeroize"))]
                let raw_algorithm = raw_algorithm.0;
                let private_key_algorithm: AlgorithmIdentifier =
                    deserialize_exact_der(&raw_algorithm, Tag::SEQUENCE, "expected AlgorithmIdentifier SEQUENCE")?;

                enum PrivateKeyKind {
                    Rsa,
                    Ec,
                    Ed,
                }

                let private_key_kind = if private_key_algorithm.is_a(oids::rsa_encryption()) {
                    PrivateKeyKind::Rsa
                } else if matches!(private_key_algorithm.parameters(), AlgorithmIdentifierParameters::Ec(_)) {
                    PrivateKeyKind::Ec
                } else if private_key_algorithm.is_one_of([
                    oids::ed25519(),
                    oids::x25519(),
                    oids::ed448(),
                    oids::x448(),
                ]) {
                    PrivateKeyKind::Ed
                } else {
                    return Err(serde_invalid_value!(
                        PrivateKeyInfo,
                        "unsupported algorithm",
                        "a supported algorithm"
                    ));
                };

                let Some(private_key_tag) = seq.next_element::<TagPeeker>()? else {
                    return Err(serde_invalid_value!(
                        PrivateKeyInfo,
                        "missing privateKey field",
                        "an OCTET STRING privateKey"
                    ));
                };
                if private_key_tag.next_tag != Tag::OCTET_STRING {
                    return Err(serde_invalid_value!(
                        PrivateKeyInfo,
                        "unexpected tag for privateKey field",
                        "an OCTET STRING privateKey"
                    ));
                }

                // Decode the outer OCTET STRING first so the nested private-key value cannot cross the OCTET STRING boundary or leave unread bytes for outer fields to misinterpret.
                let raw_private_key: OctetStringAsn1 = seq_next_element!(seq, PrivateKeyInfo, "private key");
                #[cfg(feature = "zeroize")]
                let raw_private_key = zeroize::Zeroizing::new(raw_private_key.0);
                #[cfg(not(feature = "zeroize"))]
                let raw_private_key = raw_private_key.0;

                let private_key = match private_key_kind {
                    PrivateKeyKind::Rsa => PrivateKeyValue::Rsa(OctetStringAsn1Container(deserialize_exact_der(
                        &raw_private_key,
                        Tag::SEQUENCE,
                        "expected RSAPrivateKey SEQUENCE inside privateKey",
                    )?)),
                    PrivateKeyKind::Ec => PrivateKeyValue::EC(OctetStringAsn1Container(deserialize_exact_der(
                        &raw_private_key,
                        Tag::SEQUENCE,
                        "expected ECPrivateKey SEQUENCE inside privateKey",
                    )?)),
                    PrivateKeyKind::Ed => PrivateKeyValue::ED(OctetStringAsn1Container(deserialize_exact_der(
                        &raw_private_key,
                        Tag::OCTET_STRING,
                        "expected CurvePrivateKey OCTET STRING inside privateKey",
                    )?)),
                };

                let mut last_tag = seq.next_element::<TagPeeker>()?;

                if let Some(tag) = &last_tag {
                    if tag.next_tag == ExplicitContextTag0::<()>::TAG {
                        // Attributes are not supported yet, so skip them before checking for publicKey.
                        let _ = seq.next_element::<de::IgnoredAny>()?;
                        last_tag = seq.next_element::<TagPeeker>()?;
                    }
                }

                // OneAsymmetricKey has an optional publicKey field tagged [1] IMPLICIT (0x81) per RFC 5958.
                // Legacy [1] EXPLICIT (0xA1) is also accepted for backwards compatibility.
                let public_key = match last_tag {
                    Some(tag) if tag.next_tag == ImplicitContextTag1::<BitStringAsn1>::TAG => {
                        let public_key =
                            seq_next_element!(seq, ImplicitContextTag1<BitStringAsn1>, PrivateKeyInfo, "BitStringAsn1");

                        Some(public_key.0)
                    }
                    Some(tag) if tag.next_tag == ExplicitContextTag1::<BitStringAsn1>::TAG => {
                        let public_key = seq_next_element!(seq, ExplicitPublicKey, PrivateKeyInfo, "BitStringAsn1");

                        Some(public_key.0)
                    }
                    Some(_) => {
                        return Err(serde_invalid_value!(
                            PrivateKeyInfo,
                            "unexpected field in PrivateKeyInfo",
                            "an optional [0] attributes or [1] publicKey field"
                        ));
                    }
                    None => None,
                };

                if public_key.is_some() && seq.next_element::<TagPeeker>()?.is_some() {
                    return Err(serde_invalid_value!(
                        PrivateKeyInfo,
                        "unexpected trailing field in PrivateKeyInfo",
                        "end of PrivateKeyInfo sequence"
                    ));
                }

                let public_key = match public_key {
                    Some(public_key) => {
                        if version != PRIVATE_KEY_INFO_VERSION_2 {
                            return Err(serde_invalid_value!(
                                PrivateKeyInfo,
                                "public key requires version v2(1)",
                                "a PrivateKeyInfo with version v2(1)"
                            ));
                        }
                        if !is_valid_der_bit_string(public_key.0.as_bytes()) {
                            return Err(serde_invalid_value!(
                                PrivateKeyInfo,
                                "invalid DER BIT STRING for public key",
                                "a valid DER BIT STRING"
                            ));
                        }
                        Some(ExplicitContextTag1(Optional(public_key)))
                    }
                    None => None,
                };

                Ok(PrivateKeyInfo {
                    version,
                    private_key_algorithm,
                    private_key,
                    public_key,
                })
            }
        }

        deserializer.deserialize_seq(Visitor)
    }
}

/// Deserializes a single DER value spanning all of `bytes`, verifying its outer tag, declared TLV length, and complete consumption.
fn deserialize_exact_der<T, E>(bytes: &[u8], expected_tag: Tag, unexpected_tag_msg: &str) -> Result<T, E>
where
    T: for<'de> de::Deserialize<'de>,
    E: de::Error,
{
    let Some(&first_byte) = bytes.first() else {
        return Err(de::Error::custom(picky_asn1_der::Asn1DerError::TruncatedData));
    };
    if Tag::from(first_byte) != expected_tag {
        return Err(de::Error::invalid_value(
            de::Unexpected::Other(unexpected_tag_msg),
            &"a valid nested DER value",
        ));
    }
    if bytes.get(1) == Some(&0x80) {
        return Err(de::Error::custom(picky_asn1_der::Asn1DerError::InvalidData));
    }

    let mut header_cursor = std::io::Cursor::new(&bytes[1..]);
    let content_len = picky_asn1_der::Length::deserialized(&mut header_cursor).map_err(de::Error::custom)?;
    let len_bytes = usize::try_from(header_cursor.position())
        .map_err(|_| de::Error::custom(picky_asn1_der::Asn1DerError::UnsupportedValue))?;
    let header_len = len_bytes
        .checked_add(1)
        .ok_or_else(|| de::Error::custom(picky_asn1_der::Asn1DerError::TruncatedData))?;
    let total_len = header_len
        .checked_add(content_len)
        .ok_or_else(|| de::Error::custom(picky_asn1_der::Asn1DerError::TruncatedData))?;
    match total_len.cmp(&bytes.len()) {
        std::cmp::Ordering::Greater => {
            return Err(de::Error::custom(picky_asn1_der::Asn1DerError::TruncatedData));
        }
        std::cmp::Ordering::Less => {
            return Err(serde_invalid_value!(
                PrivateKeyInfo,
                "trailing bytes inside DER field",
                "a single DER value filling the field"
            ));
        }
        std::cmp::Ordering::Equal => {}
    }

    let mut inner = picky_asn1_der::Deserializer::new_from_bytes(bytes);
    let value = T::deserialize(&mut inner).map_err(de::Error::custom)?;

    match <TagPeeker as de::Deserialize>::deserialize(&mut inner) {
        Err(picky_asn1_der::Asn1DerError::TruncatedData) => Ok(value),
        Ok(_) => Err(serde_invalid_value!(
            PrivateKeyInfo,
            "trailing bytes inside DER field",
            "a single DER value filling the field"
        )),
        Err(err) => Err(de::Error::custom(err)),
    }
}

/// Deserializes a legacy `[1] EXPLICIT` (`0xA1`) `publicKey` field while enforcing that the constructed wrapper contains exactly one bounded `BIT STRING`.
struct ExplicitPublicKey(BitStringAsn1);

impl<'de> de::Deserialize<'de> for ExplicitPublicKey {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: de::Deserializer<'de>,
    {
        struct Visitor;

        impl<'de> de::Visitor<'de> for Visitor {
            type Value = ExplicitPublicKey;

            fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
                formatter.write_str("a [1] EXPLICIT BIT STRING publicKey")
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: de::SeqAccess<'de>,
            {
                let Some(tag) = seq.next_element::<TagPeeker>()? else {
                    return Err(serde_invalid_value!(
                        PrivateKeyInfo,
                        "empty explicit publicKey wrapper",
                        "a BIT STRING inside [1] EXPLICIT publicKey"
                    ));
                };
                if tag.next_tag != Tag::BIT_STRING {
                    return Err(serde_invalid_value!(
                        PrivateKeyInfo,
                        "unexpected tag inside explicit publicKey wrapper",
                        "a BIT STRING inside [1] EXPLICIT publicKey"
                    ));
                }

                let public_key = seq_next_element!(seq, BitStringAsn1, PrivateKeyInfo, "BitStringAsn1");

                if seq.next_element::<TagPeeker>()?.is_some() {
                    return Err(serde_invalid_value!(
                        PrivateKeyInfo,
                        "unexpected trailing field inside explicit publicKey wrapper",
                        "a single BIT STRING inside [1] EXPLICIT publicKey"
                    ));
                }

                Ok(ExplicitPublicKey(public_key))
            }
        }

        deserializer.deserialize_seq(Visitor)
    }
}

#[derive(Debug, PartialEq, Eq, Clone)]
pub enum PrivateKeyValue {
    Rsa(OctetStringAsn1Container<RsaPrivateKey>),
    EC(OctetStringAsn1Container<ECPrivateKey>),
    // Used by Ed25519, Ed448, X25519, and X448 keys
    ED(OctetStringAsn1Container<OctetStringAsn1>),
}

impl ser::Serialize for PrivateKeyValue {
    fn serialize<S>(&self, serializer: S) -> Result<<S as ser::Serializer>::Ok, <S as ser::Serializer>::Error>
    where
        S: ser::Serializer,
    {
        match self {
            PrivateKeyValue::Rsa(rsa) => rsa.serialize(serializer),
            PrivateKeyValue::EC(ec) => ec.serialize(serializer),
            PrivateKeyValue::ED(ed) => ed.serialize(serializer),
        }
    }
}

#[cfg(feature = "zeroize")]
impl Drop for PrivateKeyValue {
    fn drop(&mut self) {
        if let PrivateKeyValue::ED(ed) = self {
            ed.0.0.zeroize()
        }
    }
}

/// [PKCS #1: RSA Cryptography Specifications Version 2.2](https://tools.ietf.org/html/rfc8017.html#appendix-A.1.2)
///
/// # Section A.1.2
///
/// An RSA private key should be represented with the ASN.1 type RSAPrivateKey:
///
/// ```not_rust
///      RSAPrivateKey ::= SEQUENCE {
///          version           Version,
///          modulus           INTEGER,  -- n
///          publicExponent    INTEGER,  -- e
///          privateExponent   INTEGER,  -- d
///          prime1            INTEGER,  -- p
///          prime2            INTEGER,  -- q
///          exponent1         INTEGER,  -- d mod (p-1)
///          exponent2         INTEGER,  -- d mod (q-1)
///          coefficient       INTEGER,  -- (inverse of q) mod p
///          otherPrimeInfos   OtherPrimeInfos OPTIONAL
///      }
/// ```
#[derive(Serialize, Debug, Clone, PartialEq, Eq)]
pub struct RsaPrivateKey {
    pub version: IntegerAsn1,
    pub modulus: IntegerAsn1,
    pub public_exponent: IntegerAsn1,
    pub private_exponent: IntegerAsn1,
    pub prime_1: IntegerAsn1,
    pub prime_2: IntegerAsn1,
    pub exponent_1: IntegerAsn1,
    pub exponent_2: IntegerAsn1,
    pub coefficient: IntegerAsn1,
}

#[cfg(feature = "zeroize")]
impl Drop for RsaPrivateKey {
    fn drop(&mut self) {
        self.modulus.zeroize();
        self.private_exponent.zeroize();
        self.prime_1.zeroize();
        self.prime_2.zeroize();
        self.exponent_1.zeroize();
        self.exponent_2.zeroize();
        self.coefficient.zeroize();
    }
}

#[cfg(feature = "legacy")]
fn derive_legacy_rsa_crt_params<E: de::Error>(
    private_exponent: &IntegerAsn1,
    prime_1: &IntegerAsn1,
    prime_2: &IntegerAsn1,
) -> Result<(IntegerAsn1, IntegerAsn1, IntegerAsn1), E> {
    use crypto_bigint::{BoxedUint, NonZero, Uint};
    use std::ops::Sub;

    // Convert private key integers into `BoxedUint` to derive omitted CRT parameters.
    let private_exponent = BoxedUint::from_be_slice_vartime(private_exponent.as_unsigned_bytes_be());
    let prime_1 = BoxedUint::from_be_slice_vartime(prime_1.as_unsigned_bytes_be());
    let prime_1 = NonZero::new(prime_1).into_option().ok_or_else(|| {
        de::Error::invalid_value(
            de::Unexpected::Other("[RSAPrivateKey] prime 1 is zero"),
            &"a non zero prime 1",
        )
    })?;

    let prime_2 = BoxedUint::from_be_slice_vartime(prime_2.as_unsigned_bytes_be());

    let one = Uint::<1>::from_u8(1);
    let prime_1_minus_one = NonZero::new(prime_1.as_ref().sub(&one)).into_option().ok_or_else(|| {
        de::Error::invalid_value(
            de::Unexpected::Other("[RSAPrivateKey] prime 1 minus one results in zero"),
            &"a prime 1 larger than 1",
        )
    })?;
    let prime_2_minus_one = NonZero::new((&prime_2).sub(&one)).into_option().ok_or_else(|| {
        de::Error::invalid_value(
            de::Unexpected::Other("[RSAPrivateKey] prime 2 minus one results in zero"),
            &"a prime 2 larger than 1",
        )
    })?;

    let exponent_1 = private_exponent.rem(&prime_1_minus_one);
    let exponent_2 = private_exponent.rem(&prime_2_minus_one);

    let coefficient = prime_2.invert_mod(&prime_1).into_option().ok_or_else(|| {
        de::Error::invalid_value(
            de::Unexpected::Other("[RSAPrivateKey] no modular inverse for prime 1"),
            &"an invertible prime 1 value",
        )
    })?;

    let exponent_1 = IntegerAsn1::from_bytes_be_unsigned(exponent_1.to_be_bytes_trimmed_vartime().into_vec());
    let exponent_2 = IntegerAsn1::from_bytes_be_unsigned(exponent_2.to_be_bytes_trimmed_vartime().into_vec());
    let coefficient = IntegerAsn1::from_bytes_be_unsigned(coefficient.to_be_bytes_trimmed_vartime().into_vec());

    Ok((exponent_1, exponent_2, coefficient))
}

impl<'de> de::Deserialize<'de> for RsaPrivateKey {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: de::Deserializer<'de>,
    {
        const FIELDS: &[&str] = &[
            "version",
            "modulus",
            "public_exponent",
            "private_exponent",
            "prime_1",
            "prime_2",
            "exponent_1",
            "exponent_2",
            "coefficient",
        ];

        #[derive(serde::Deserialize)]
        #[serde(field_identifier)]
        enum Field {
            #[serde(rename = "version")]
            Version,
            #[serde(rename = "modulus")]
            Modulus,
            #[serde(rename = "public_exponent")]
            PublicExponent,
            #[serde(rename = "private_exponent")]
            PrivateExponent,
            #[serde(rename = "prime_1")]
            Prime1,
            #[serde(rename = "prime_2")]
            Prime2,
            #[serde(rename = "exponent_1")]
            Exponent1,
            #[serde(rename = "exponent_2")]
            Exponent2,
            #[serde(rename = "coefficient")]
            Coefficient,
            #[serde(other)]
            Ignore,
        }

        struct PartialRsaPrivateKey {
            version: Option<IntegerAsn1>,
            modulus: Option<IntegerAsn1>,
            public_exponent: Option<IntegerAsn1>,
            private_exponent: Option<IntegerAsn1>,
            prime_1: Option<IntegerAsn1>,
            prime_2: Option<IntegerAsn1>,
            exponent_1: Option<IntegerAsn1>,
            exponent_2: Option<IntegerAsn1>,
            coefficient: Option<IntegerAsn1>,
        }

        #[cfg(feature = "zeroize")]
        impl Drop for PartialRsaPrivateKey {
            fn drop(&mut self) {
                // UNTESTED: wipe any already-decoded secret fields if deserialization fails before constructing `RsaPrivateKey`.
                // No test can observe freed heap memory after drop; keep every field wiped by `RsaPrivateKey::drop` listed here.
                for value in [
                    &mut self.modulus,
                    &mut self.private_exponent,
                    &mut self.prime_1,
                    &mut self.prime_2,
                    &mut self.exponent_1,
                    &mut self.exponent_2,
                    &mut self.coefficient,
                ]
                .into_iter()
                .flatten()
                {
                    value.zeroize();
                }
            }
        }

        impl PartialRsaPrivateKey {
            const fn empty() -> Self {
                Self {
                    version: None,
                    modulus: None,
                    public_exponent: None,
                    private_exponent: None,
                    prime_1: None,
                    prime_2: None,
                    exponent_1: None,
                    exponent_2: None,
                    coefficient: None,
                }
            }

            fn finish<E: de::Error>(mut self) -> Result<RsaPrivateKey, E> {
                if self.version.is_none() {
                    return Err(de::Error::missing_field("version"));
                }
                if self.modulus.is_none() {
                    return Err(de::Error::missing_field("modulus"));
                }
                if self.public_exponent.is_none() {
                    return Err(de::Error::missing_field("public_exponent"));
                }
                if self.private_exponent.is_none() {
                    return Err(de::Error::missing_field("private_exponent"));
                }
                if self.prime_1.is_none() {
                    return Err(de::Error::missing_field("prime_1"));
                }
                if self.prime_2.is_none() {
                    return Err(de::Error::missing_field("prime_2"));
                }

                #[cfg(feature = "legacy")]
                if let (Some(private_exponent), Some(prime_1), Some(prime_2), None, None, None) = (
                    self.private_exponent.as_ref(),
                    self.prime_1.as_ref(),
                    self.prime_2.as_ref(),
                    self.exponent_1.as_ref(),
                    self.exponent_2.as_ref(),
                    self.coefficient.as_ref(),
                ) {
                    let (exponent_1, exponent_2, coefficient) =
                        derive_legacy_rsa_crt_params(private_exponent, prime_1, prime_2)?;
                    self.exponent_1 = Some(exponent_1);
                    self.exponent_2 = Some(exponent_2);
                    self.coefficient = Some(coefficient);
                }

                if self.exponent_1.is_none() {
                    return Err(de::Error::missing_field("exponent_1"));
                }
                if self.exponent_2.is_none() {
                    return Err(de::Error::missing_field("exponent_2"));
                }
                if self.coefficient.is_none() {
                    return Err(de::Error::missing_field("coefficient"));
                }

                // Every field was verified present above, so transferring ownership cannot fail mid-move.
                if let (
                    Some(version),
                    Some(modulus),
                    Some(public_exponent),
                    Some(private_exponent),
                    Some(prime_1),
                    Some(prime_2),
                    Some(exponent_1),
                    Some(exponent_2),
                    Some(coefficient),
                ) = (
                    self.version.take(),
                    self.modulus.take(),
                    self.public_exponent.take(),
                    self.private_exponent.take(),
                    self.prime_1.take(),
                    self.prime_2.take(),
                    self.exponent_1.take(),
                    self.exponent_2.take(),
                    self.coefficient.take(),
                ) {
                    Ok(RsaPrivateKey {
                        version,
                        modulus,
                        public_exponent,
                        private_exponent,
                        prime_1,
                        prime_2,
                        exponent_1,
                        exponent_2,
                        coefficient,
                    })
                } else {
                    unreachable!("all nine fields were verified present before taking them")
                }
            }
        }

        struct Visitor;

        impl<'de> de::Visitor<'de> for Visitor {
            type Value = RsaPrivateKey;

            fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
                #[cfg(feature = "legacy")]
                {
                    formatter.write_str("struct RsaPrivateKey with 6 or 9 elements")
                }
                #[cfg(not(feature = "legacy"))]
                {
                    formatter.write_str("struct RsaPrivateKey with 9 elements")
                }
            }

            fn visit_seq<V>(self, mut seq: V) -> Result<Self::Value, V::Error>
            where
                V: de::SeqAccess<'de>,
            {
                let mut partial = PartialRsaPrivateKey::empty();
                partial.version = Some(seq.next_element()?.ok_or_else(|| de::Error::invalid_length(0, &self))?);
                partial.modulus = Some(seq.next_element()?.ok_or_else(|| de::Error::invalid_length(1, &self))?);
                partial.public_exponent = Some(seq.next_element()?.ok_or_else(|| de::Error::invalid_length(2, &self))?);
                partial.private_exponent =
                    Some(seq.next_element()?.ok_or_else(|| de::Error::invalid_length(3, &self))?);
                partial.prime_1 = Some(seq.next_element()?.ok_or_else(|| de::Error::invalid_length(4, &self))?);
                partial.prime_2 = Some(seq.next_element()?.ok_or_else(|| de::Error::invalid_length(5, &self))?);

                let has_crt_fields = if let Some(exponent_1) = seq.next_element()? {
                    partial.exponent_1 = Some(exponent_1);
                    partial.exponent_2 = Some(seq.next_element()?.ok_or_else(|| de::Error::invalid_length(7, &self))?);
                    partial.coefficient = Some(seq.next_element()?.ok_or_else(|| de::Error::invalid_length(8, &self))?);
                    true
                } else {
                    #[cfg(feature = "legacy")]
                    {
                        false
                    }
                    #[cfg(not(feature = "legacy"))]
                    {
                        return Err(de::Error::invalid_length(6, &self));
                    }
                };

                // Construct the key before reading any optional tail so its `Drop` wipes secret fields if the tail fails.
                let key = partial.finish()?;

                // RFC 8017 Appendix A.1.2 allows multi-prime RSA keys (`version == multi(1)`) to carry a trailing `otherPrimeInfos` SEQUENCE.
                // Consume and discard it here so it does not spill into an enclosing `PrivateKeyInfo` sequence.
                // Re-encoding a deserialized multi-prime `RsaPrivateKey` omits `otherPrimeInfos` because `RsaPrivateKey` does not store additional primes.
                if has_crt_fields && key.version.0 == [1] {
                    if let Some(tag) = seq.next_element::<TagPeeker>()? {
                        if tag.next_tag == Tag::SEQUENCE {
                            let _ = seq.next_element::<de::IgnoredAny>()?;
                        }
                    }
                }

                Ok(key)
            }

            fn visit_map<V>(self, mut map: V) -> Result<Self::Value, V::Error>
            where
                V: de::MapAccess<'de>,
            {
                let mut partial = PartialRsaPrivateKey::empty();

                while let Some(key) = map.next_key()? {
                    match key {
                        Field::Version => {
                            if partial.version.is_some() {
                                return Err(de::Error::duplicate_field("version"));
                            }
                            partial.version = Some(map.next_value()?);
                        }
                        Field::Modulus => {
                            if partial.modulus.is_some() {
                                return Err(de::Error::duplicate_field("modulus"));
                            }
                            partial.modulus = Some(map.next_value()?);
                        }
                        Field::PublicExponent => {
                            if partial.public_exponent.is_some() {
                                return Err(de::Error::duplicate_field("public_exponent"));
                            }
                            partial.public_exponent = Some(map.next_value()?);
                        }
                        Field::PrivateExponent => {
                            if partial.private_exponent.is_some() {
                                return Err(de::Error::duplicate_field("private_exponent"));
                            }
                            partial.private_exponent = Some(map.next_value()?);
                        }
                        Field::Prime1 => {
                            if partial.prime_1.is_some() {
                                return Err(de::Error::duplicate_field("prime_1"));
                            }
                            partial.prime_1 = Some(map.next_value()?);
                        }
                        Field::Prime2 => {
                            if partial.prime_2.is_some() {
                                return Err(de::Error::duplicate_field("prime_2"));
                            }
                            partial.prime_2 = Some(map.next_value()?);
                        }
                        Field::Exponent1 => {
                            if partial.exponent_1.is_some() {
                                return Err(de::Error::duplicate_field("exponent_1"));
                            }
                            partial.exponent_1 = Some(map.next_value()?);
                        }
                        Field::Exponent2 => {
                            if partial.exponent_2.is_some() {
                                return Err(de::Error::duplicate_field("exponent_2"));
                            }
                            partial.exponent_2 = Some(map.next_value()?);
                        }
                        Field::Coefficient => {
                            if partial.coefficient.is_some() {
                                return Err(de::Error::duplicate_field("coefficient"));
                            }
                            partial.coefficient = Some(map.next_value()?);
                        }
                        Field::Ignore => {
                            let _ = map.next_value::<de::IgnoredAny>()?;
                        }
                    }
                }

                partial.finish()
            }
        }

        deserializer.deserialize_struct("RsaPrivateKey", FIELDS, Visitor)
    }
}

impl RsaPrivateKey {
    #[deprecated(note = "field is now public")]
    pub fn modulus(&self) -> &IntegerAsn1 {
        &self.modulus
    }

    #[deprecated(note = "field is now public")]
    pub fn public_exponent(&self) -> &IntegerAsn1 {
        &self.public_exponent
    }

    #[deprecated(note = "field is now public")]
    pub fn private_exponent(&self) -> &IntegerAsn1 {
        &self.private_exponent
    }

    #[deprecated(note = "field is now public")]
    pub fn prime_1(&self) -> &IntegerAsn1 {
        &self.prime_1
    }

    #[deprecated(note = "field is now public")]
    pub fn prime_2(&self) -> &IntegerAsn1 {
        &self.prime_2
    }

    #[deprecated(note = "field is now public")]
    pub fn primes(&self) -> (&IntegerAsn1, &IntegerAsn1) {
        (&self.prime_1, &self.prime_2)
    }

    #[deprecated(note = "field is now public")]
    pub fn exponent_1(&self) -> &IntegerAsn1 {
        &self.exponent_1
    }

    #[deprecated(note = "field is now public")]
    pub fn exponent_2(&self) -> &IntegerAsn1 {
        &self.exponent_2
    }

    #[deprecated(note = "field is now public")]
    pub fn exponents(&self) -> (&IntegerAsn1, &IntegerAsn1) {
        (&self.exponent_1, &self.exponent_2)
    }

    #[deprecated(note = "field is now public")]
    pub fn coefficient(&self) -> &IntegerAsn1 {
        &self.coefficient
    }

    #[deprecated(note = "field is now public")]
    pub fn into_public_components(mut self) -> (IntegerAsn1, IntegerAsn1) {
        (
            std::mem::take(&mut self.modulus),
            std::mem::take(&mut self.public_exponent),
        )
    }
}

/// [Elliptic Curve Private Key Structure](https://datatracker.ietf.org/doc/html/rfc5915#section-3)
///
/// EC private key information SHALL have ASN.1 type ECPrivateKey:
///
/// ```not_rust
/// ECPrivateKey ::= SEQUENCE {
///      version        INTEGER { ecPrivkeyVer1(1) } (ecPrivkeyVer1),
///      privateKey     OCTET STRING,
///      parameters [0] ECParameters {{ NamedCurve }} OPTIONAL,
///      publicKey  [1] BIT STRING OPTIONAL
///    }
/// ```
#[derive(Serialize, Debug, Clone, PartialEq, Eq)]
pub struct ECPrivateKey {
    pub version: IntegerAsn1,
    pub private_key: EncapsulatedEcSecret,
    #[serde(skip_serializing_if = "Optional::is_default")]
    pub parameters: Optional<ExplicitContextTag0<Option<EcParameters>>>,
    #[serde(skip_serializing_if = "Optional::is_default")]
    pub public_key: Optional<ExplicitContextTag1<Option<EncapsulatedEcPoint>>>,
}

impl<'de> serde::Deserialize<'de> for ECPrivateKey {
    fn deserialize<D>(deserializer: D) -> Result<Self, <D as de::Deserializer<'de>>::Error>
    where
        D: de::Deserializer<'de>,
    {
        struct Visitor;

        impl<'de> de::Visitor<'de> for Visitor {
            type Value = ECPrivateKey;

            fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
                formatter.write_str("a valid DER-encoded PrivateKeyInfo (pkcs8)")
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: de::SeqAccess<'de>,
            {
                let version: IntegerAsn1 = seq_next_element!(seq, IntegerAsn1, "IntegerAsn1");
                if version.0 != [1] {
                    return Err(serde_invalid_value!(
                        ECPrivateKey,
                        "ECPrivateKey's version is not 1",
                        "ECPrivateKey's version equals to 1"
                    ));
                }

                let private_key = seq_next_element!(seq, OctetStringAsn1, "OctetStringAsn1");

                let mut ec_private_key = ECPrivateKey {
                    version,
                    private_key,
                    parameters: Optional::default(),
                    public_key: Optional::default(),
                };

                let mut last_tag = seq.next_element::<TagPeeker>()?;

                if let Some(tag) = &last_tag {
                    if tag.next_tag == ExplicitContextTag0::<EcParameters>::TAG {
                        let parameters =
                            seq_next_element!(seq, ExplicitContextTag0<EcParameters>, ECPrivateKey, "EcParameters");

                        ec_private_key.parameters = Optional(ExplicitContextTag0(Some(parameters.0)));

                        // Query next tag, as we still could encounter public key tag
                        last_tag = seq.next_element::<TagPeeker>()?;
                    }
                }

                if let Some(tag) = last_tag {
                    if tag.next_tag == ExplicitContextTag1::<BitStringAsn1>::TAG {
                        let public_key =
                            seq_next_element!(seq, ExplicitContextTag1<BitStringAsn1>, ECPrivateKey, "BitStringAsn1");

                        ec_private_key.public_key = Optional(ExplicitContextTag1(Some(public_key.0)));
                    }
                }

                Ok(ec_private_key)
            }
        }

        deserializer.deserialize_seq(Visitor)
    }
}

#[cfg(feature = "zeroize")]
impl Drop for ECPrivateKey {
    fn drop(&mut self) {
        self.private_key.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;
    use base64::engine::general_purpose;
    use picky_asn1::bit_string::BitString;

    #[test]
    fn pkcs_8_private_key() {
        let encoded = general_purpose::STANDARD
            .decode(
                "MIIBVgIBADANBgkqhkiG9w0BAQEFAASCAUAwggE8AgEAAkEAq7BFUpkGp3+LQmlQ\
             Yx2eqzDV+xeG8kx/sQFV18S5JhzGeIJNA72wSeukEPojtqUyX2J0CciPBh7eqclQ\
             2zpAswIDAQABAkAgisq4+zRdrzkwH1ITV1vpytnkO/NiHcnePQiOW0VUybPyHoGM\
             /jf75C5xET7ZQpBe5kx5VHsPZj0CBb3b+wSRAiEA2mPWCBytosIU/ODRfq6EiV04\
             lt6waE7I2uSPqIC20LcCIQDJQYIHQII+3YaPqyhGgqMexuuuGx+lDKD6/Fu/JwPb\
             5QIhAKthiYcYKlL9h8bjDsQhZDUACPasjzdsDEdq8inDyLOFAiEAmCr/tZwA3qeA\
             ZoBzI10DGPIuoKXBd3nk/eBxPkaxlEECIQCNymjsoI7GldtujVnr1qT+3yedLfHK\
             srDVjIT3LsvTqw==",
            )
            .expect("invalid base64");

        let modulus = IntegerAsn1::from(encoded[35..100].to_vec());
        let public_exponent = IntegerAsn1::from(encoded[102..105].to_vec());
        let private_exponent = IntegerAsn1::from(encoded[107..171].to_vec());
        let prime_1 = IntegerAsn1::from(encoded[173..206].to_vec());
        let prime_2 = IntegerAsn1::from(encoded[208..241].to_vec());
        let exponent_1 = IntegerAsn1::from(encoded[243..276].to_vec());
        let exponent_2 = IntegerAsn1::from(encoded[278..311].to_vec());
        let coefficient = IntegerAsn1::from(encoded[313..346].to_vec());

        let private_key = PrivateKeyInfo::new_rsa_encryption(
            modulus,
            public_exponent,
            private_exponent,
            (prime_1, prime_2),
            (exponent_1, exponent_2),
            coefficient,
        );
        check_serde!(private_key: PrivateKeyInfo in encoded);
    }

    #[test]
    #[cfg(feature = "legacy")]
    fn old_broken_key_legacy_support() {
        // Version previous to picky-asn1-x509 6.0.0 could generate weird keys with negative values
        // https://github.com/Devolutions/picky-rs/issues/53
        // We want to support these for now.

        let encoded = general_purpose::STANDARD
            .decode(
                "MIIDMAIBADANBgkqhkiG9w0BAQEFAASCAxowggMWAgEAAoIBAOB9jOJvCkMHOc98Q\
             GPFikxAvBKANkme5f/nNuNnEnbefoKDFkS6ElfqASAAkIHxUREnRvBTTa6b+qba/0\
             DhBuXsYGCl8VF0pUE4JGujv1HIi5aRCar0WmY66s7DJ4uR3Nk9Jy0WeRiH4yyzEIG\
             8+6QDu4d/U6slWTmE8eZtQEE7rz4FGpQU9OhrGM3xJOIIbLX/xU2SFt83Xs3JREEt\
             bfrXQpSxAHmtwvlBKpeZacrcobm6eQKsoI2MIg3LFvoHs0+40dadm14ngpgwx4qqk\
             bG34jvWH13OhHRweFGNkQpcg99rlzZYkCM13e9EcmirQ9XYHuB5pHS31eznolZKbx\
             cCAwEAAQKCAQCrPFlopxaGxk48jCR5dkbln0NWQWInigMazf06PHcDIPgTCXbE+cH\
             gOWieRo/z7mTN1s3vpztMA0KQX9/wVzVx0Ho7fpiyb21WcEKnsIHRGk4PjZZ4Rmdm\
             L27IRGg3uA1jz5fAdrHsGksY34Wp0MOJ+ibjViY2GAkVLOlvwMoQds6eNIGO88T5O\
             fcmvutjK43ObU1vgx2ptTaLNAVczEE5VHqcLx4GZPv6k71afOQfIDQerIpsGb4gvr\
             1JdwYKb4z02z2SaNIA3Vly0q5s4r8uU36eg9z65utu93M7zI7f8/MX2byZ2Jz4b3T\
             nH10FURmbPoNQH/O2T0TbtT4M1y0xAoGA72JW0IcFxze7j7PPaP6cQN1IXvFDZUFF\
             dZHqFI8+4VPcv3EKTs+iQflM7pqtRuEWtwonIn3f7CGOx317uKwpVsZvfnDhXCUPJ\
             Q3pns7KgaROGXyruFFQ9gl6XsXGK02Wop9nX0/iRK3ruwZ4uJwDioEYcvGw+ocqAc\
             yOdodNnpUCgYDwEo/sPJNaPOzc7fpaQr2PUUJ3ksL0ncGRO2h1JGYgDtWe5u1srSI\
             DlpM2NdYSZyT04ebOF2SqNUBwY3LB1tPOFnjYwCutp4c75OYhOor7TodZHlzt3GeQ\
             ntUw6XbHX0ohTgs4u2NXwOTq5yKeW4VYzuevN5ksF8GoW2noalpn+w==",
            )
            .unwrap();

        picky_asn1_der::from_bytes::<PrivateKeyInfo>(&encoded).unwrap();
    }

    #[test]
    fn decode_ec_key() {
        let decoded = general_purpose::STANDARD
            .decode(
                "\
        MIHcAgEBBEIBhqphIGu2PmlcEb6xADhhSCpgPUulB0s4L2qOgolRgaBx4fNgINFE\
        mBsSyHJncsWG8WFEuUzAYy/YKz2lP0Qx6Z2gBwYFK4EEACOhgYkDgYYABABwBevJ\
        w/+Xh6I98ruzoTX3MNTsbgnc+glenJRCbEJkjbJrObFhbfgqP52r1lAy2RxuShGi\
        NYJJzNPT6vR1abS32QFtvTH7YbYa6OWk9dtGNY/cYxgx1nQyhUuofdW7qbbfu/Ww\
        TP2oFsPXRAavZCh4AbWUn8bAHmzNRyuJonQBKlQlVQ==",
            )
            .unwrap();

        let ec_key = ECPrivateKey {
            version: IntegerAsn1([1].into()),
            private_key: OctetStringAsn1::from(decoded[8..74].to_vec()),
            parameters: ExplicitContextTag0(Some(EcParameters::NamedCurve(oids::secp521r1().into()))).into(),
            public_key: Optional(ExplicitContextTag1(Some(
                BitString::with_bytes(decoded[90..].to_vec()).into(),
            ))),
        };

        check_serde!(ec_key: ECPrivateKey in decoded);
    }

    #[test]
    fn decode_pkcs8_ec_key() {
        let decoded = general_purpose::STANDARD.decode("MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgKZqrmOg/cDZ4tPCn\
                                                            4LROs145nxx+ssufvflL8cROxFmhRANCAARmU90fCSTsncefY7hVeKw1WIg/YQmT\
                                                            4DGJ7nJPZ+WXAd/xxp4c0bHGlIOju/U95ITPN9dAmro7OUTDJpz+rzGW").unwrap();
        let expected_pkcs8_ec_key = PrivateKeyInfo {
            version: 0,
            private_key_algorithm: AlgorithmIdentifier::new_elliptic_curve(EcParameters::NamedCurve(
                oids::secp256r1().into(),
            )),
            private_key: PrivateKeyValue::EC(OctetStringAsn1Container(ECPrivateKey {
                version: IntegerAsn1([1].into()),
                private_key: OctetStringAsn1(decoded[36..68].to_vec()),
                parameters: Optional(Default::default()),
                public_key: Optional(ExplicitContextTag1(Some(
                    BitString::with_bytes(decoded[73..].to_vec()).into(),
                ))),
            })),
            public_key: None,
        };

        check_serde!(expected_pkcs8_ec_key: PrivateKeyInfo in decoded);
    }

    // RFC 8410 §10.3 Ed25519 v2 key material (with [0] attributes and [1] IMPLICIT publicKey).
    const RFC8410_ED25519_V2_WITH_ATTRS_B64: &str = "\
        MHICAQEwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC\
        oB8wHQYKKoZIhvcNAQkJFDEPDA1DdXJkbGUgQ2hhaXJzgSEAGb9ECWmEzf6FQbrB\
        Z9w7lshQhqowtrbLDFw4rXAxZuE=";
    const RFC8410_ED25519_SEED: [u8; 32] = [
        0xd4, 0xee, 0x72, 0xdb, 0xf9, 0x13, 0x58, 0x4a, 0xd5, 0xb6, 0xd8, 0xf1, 0xf7, 0x69, 0xf8, 0xad, 0x3a, 0xfe,
        0x7c, 0x28, 0xcb, 0xf1, 0xd4, 0xfb, 0xe0, 0x97, 0xa8, 0x8f, 0x44, 0x75, 0x58, 0x42,
    ];
    const RFC8410_ED25519_PUBLIC_KEY: [u8; 32] = [
        0x19, 0xbf, 0x44, 0x09, 0x69, 0x84, 0xcd, 0xfe, 0x85, 0x41, 0xba, 0xc1, 0x67, 0xdc, 0x3b, 0x96, 0xc8, 0x50,
        0x86, 0xaa, 0x30, 0xb6, 0xb6, 0xcb, 0x0c, 0x5c, 0x38, 0xad, 0x70, 0x31, 0x66, 0xe1,
    ];

    fn rfc8410_ed25519_v2_implicit_der() -> Vec<u8> {
        let mut der = Vec::with_capacity(83);
        der.extend_from_slice(&[
            0x30, 0x51, // SEQUENCE (81 bytes)
            0x02, 0x01, 0x01, // version: v2(1)
            0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, // privateKeyAlgorithm: id-Ed25519
            0x04, 0x22, 0x04, 0x20, // privateKey: OCTET STRING wrapping CurvePrivateKey OCTET STRING
        ]);
        der.extend_from_slice(&RFC8410_ED25519_SEED);
        der.extend_from_slice(&[
            0x81, 0x21, 0x00, // publicKey: [1] IMPLICIT BIT STRING (0 unused bits)
        ]);
        der.extend_from_slice(&RFC8410_ED25519_PUBLIC_KEY);
        der
    }

    // oracle: spec RFC 5958 §2
    // oracle: spec RFC 8410 §7
    // oracle: spec RFC 8410 §10.3
    #[test]
    fn ed25519_v2_public_key_uses_implicit_tag_1() {
        let key = PrivateKeyInfo::new_ed_encryption(
            oids::ed25519(),
            RFC8410_ED25519_SEED.to_vec(),
            Some(BitString::with_bytes(RFC8410_ED25519_PUBLIC_KEY.to_vec())),
        );
        let expected_der = rfc8410_ed25519_v2_implicit_der();

        check_serde!(key: PrivateKeyInfo in expected_der);
    }

    // oracle: spec RFC 8410 §10.3
    #[test]
    fn rfc8410_ed25519_v2_with_attributes_decodes_implicit_public_key() {
        let encoded = general_purpose::STANDARD
            .decode(RFC8410_ED25519_V2_WITH_ATTRS_B64)
            .expect("invalid base64");

        let decoded: PrivateKeyInfo = picky_asn1_der::from_bytes(&encoded).expect("valid RFC 8410 v2 key");
        let expected = PrivateKeyInfo::new_ed_encryption(
            oids::ed25519(),
            RFC8410_ED25519_SEED.to_vec(),
            Some(BitString::with_bytes(RFC8410_ED25519_PUBLIC_KEY.to_vec())),
        );

        assert_eq!(decoded, expected);
    }

    // oracle: regression #614
    // oracle: spec RFC 5958 §2
    #[test]
    fn legacy_explicit_tag_1_public_key_decodes_and_reencodes_as_implicit() {
        let mut legacy_der = Vec::with_capacity(85);
        legacy_der.extend_from_slice(&[
            0x30, 0x53, // SEQUENCE (83 bytes)
            0x02, 0x01, 0x01, // version: v2(1)
            0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, // privateKeyAlgorithm: id-Ed25519
            0x04, 0x22, 0x04, 0x20, // privateKey: OCTET STRING wrapping CurvePrivateKey OCTET STRING
        ]);
        legacy_der.extend_from_slice(&RFC8410_ED25519_SEED);
        legacy_der.extend_from_slice(&[
            0xa1, 0x23, // legacy [1] EXPLICIT wrapper (35 bytes)
            0x03, 0x21, 0x00, // BIT STRING (0 unused bits)
        ]);
        legacy_der.extend_from_slice(&RFC8410_ED25519_PUBLIC_KEY);

        let decoded: PrivateKeyInfo = picky_asn1_der::from_bytes(&legacy_der).expect("legacy explicit [1] key");
        let expected = PrivateKeyInfo::new_ed_encryption(
            oids::ed25519(),
            RFC8410_ED25519_SEED.to_vec(),
            Some(BitString::with_bytes(RFC8410_ED25519_PUBLIC_KEY.to_vec())),
        );
        assert_eq!(decoded, expected);

        let reencoded = picky_asn1_der::to_vec(&decoded).expect("re-encode key");
        assert_eq!(reencoded, rfc8410_ed25519_v2_implicit_der());
    }

    // oracle: spec RFC 5958 §2
    // oracle: spec RFC 8410 §10.3
    #[test]
    fn attributes_without_public_key_decodes_none() {
        let rfc8410_v2 = general_purpose::STANDARD
            .decode(RFC8410_ED25519_V2_WITH_ATTRS_B64)
            .expect("invalid base64");

        // Strip the trailing 35-byte [1] publicKey (offset 81..116), adjust outer SEQUENCE length (114 - 35 = 79 = 0x4f),
        // and set version to v1(0) per RFC 5958 §2 when publicKey is absent.
        let mut without_pub = rfc8410_v2[..81].to_vec();
        without_pub[1] = 0x4f;
        without_pub[4] = PRIVATE_KEY_INFO_VERSION_1;

        let decoded: PrivateKeyInfo = picky_asn1_der::from_bytes(&without_pub).expect("key with attributes only");
        assert_eq!(decoded.version, PRIVATE_KEY_INFO_VERSION_1);
        assert_eq!(decoded.public_key, None);
    }

    fn ed25519_key_der(version: u8, suffix: &[u8]) -> Vec<u8> {
        let body_len = 3 /* version */
            + 7 /* privateKeyAlgorithm */
            + 36 /* privateKey */
            + suffix.len();
        let mut der = Vec::with_capacity(2 /* SEQUENCE tag + length */ + body_len);
        der.extend_from_slice(&[
            0x30,
            body_len as u8, // SEQUENCE
            0x02,
            0x01,
            version, // version
            0x30,
            0x05,
            0x06,
            0x03,
            0x2b,
            0x65,
            0x70, // privateKeyAlgorithm: id-Ed25519
            0x04,
            0x22,
            0x04,
            0x20, // privateKey: OCTET STRING wrapping CurvePrivateKey OCTET STRING
        ]);
        der.extend_from_slice(&RFC8410_ED25519_SEED);
        der.extend_from_slice(suffix);
        der
    }

    // oracle: spec ITU-T X.690 §8.1.3
    #[test]
    fn oversized_truncated_attributes_returns_truncated_data() {
        let der = ed25519_key_der(
            PRIVATE_KEY_INFO_VERSION_1,
            &[0xa0, 0x84, 0xff, 0xff, 0xff, 0xff], // malformed [0] attributes claiming 4 GiB payload
        );

        assert!(matches!(
            picky_asn1_der::from_bytes::<PrivateKeyInfo>(&der),
            Err(picky_asn1_der::Asn1DerError::TruncatedData)
        ));
    }

    // oracle: mutant configured max_len enforcement on skipped PrivateKeyInfo attributes
    #[test]
    fn attributes_respect_configured_max_len_on_complete_input() {
        // Use a 40-byte [0] attribute payload (larger than the 34-byte privateKey OCTET STRING) so max_len exercises the skipped attribute rather than an earlier field.
        let attr_payload = [0x05u8; 40];
        let mut suffix = Vec::with_capacity(2 /* [0] tag + length */ + attr_payload.len());
        suffix.extend_from_slice(&[0xa0, attr_payload.len() as u8]);
        suffix.extend_from_slice(&attr_payload);
        let der = ed25519_key_der(PRIVATE_KEY_INFO_VERSION_1, &suffix);

        let decoded = picky_asn1_der::from_reader_with_max_len::<PrivateKeyInfo>(&der[..], attr_payload.len())
            .expect("complete attributes at max_len should succeed");
        assert_eq!(decoded.public_key, None);

        assert!(matches!(
            picky_asn1_der::from_reader_with_max_len::<PrivateKeyInfo>(&der[..], attr_payload.len() - 1),
            Err(picky_asn1_der::Asn1DerError::TruncatedData)
        ));
    }

    #[test]
    fn overlong_attributes_do_not_consume_next_message_on_stream() {
        let mut stream = ed25519_key_der(
            PRIVATE_KEY_INFO_VERSION_1,
            &[0xa0, 0x82, 0x20, 0x00], // [0] declaring 8192 bytes
        );
        let key_end = stream.len() as u64;
        // Trailing bytes representing the next message on the same stream.
        stream.extend_from_slice(&[0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02]);

        let mut cursor = std::io::Cursor::new(&stream);
        // oracle: spec ITU-T X.690 §8.1.3
        assert!(matches!(
            picky_asn1_der::from_reader::<PrivateKeyInfo>(&mut cursor),
            Err(picky_asn1_der::Asn1DerError::TruncatedData)
        ));
        // oracle: mutant stream reader stops at enclosing SEQUENCE boundary
        assert_eq!(
            cursor.position(),
            key_end,
            "reader must stop at the enclosing SEQUENCE boundary without consuming the next message"
        );
    }

    #[test]
    fn short_implicit_public_key_does_not_consume_next_message_on_stream() {
        let mut stream = ed25519_key_der(
            PRIVATE_KEY_INFO_VERSION_2,
            &[0x81, 0x01, 0x00], // [1] IMPLICIT empty BIT STRING
        );
        let key_end = stream.len() as u64;
        // Trailing bytes representing the next message on the same stream.
        stream.extend_from_slice(&[0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02]);

        let mut cursor = std::io::Cursor::new(&stream);
        // oracle: spec RFC 5958 §2
        let decoded = picky_asn1_der::from_reader::<PrivateKeyInfo>(&mut cursor)
            .expect("v2 key with short implicit publicKey should succeed");
        let bit_string = &decoded.public_key.expect("publicKey should be present").0.0.0;
        assert_eq!(bit_string.payload_view(), &[]);
        // oracle: mutant bounded lookahead stops at enclosing SEQUENCE boundary
        assert_eq!(
            cursor.position(),
            key_end,
            "lookahead must stop at the enclosing SEQUENCE boundary without consuming the next message"
        );
    }

    #[test]
    fn truncated_implicit_public_key_does_not_consume_next_message_on_stream() {
        let mut stream = ed25519_key_der(
            PRIVATE_KEY_INFO_VERSION_2,
            &[0x81, 0x20], // [1] IMPLICIT declaring 32 bytes at the end of the SEQUENCE
        );
        let key_end = stream.len() as u64;
        // Trailing bytes representing the next message on the same stream.
        stream.extend_from_slice(&[0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02]);

        let mut cursor = std::io::Cursor::new(&stream);
        // oracle: spec ITU-T X.690 §8.1.3
        assert!(matches!(
            picky_asn1_der::from_reader::<PrivateKeyInfo>(&mut cursor),
            Err(picky_asn1_der::Asn1DerError::TruncatedData)
        ));
        // oracle: mutant bounded payload read stops at enclosing SEQUENCE boundary
        assert_eq!(
            cursor.position(),
            key_end,
            "payload read must stop at the enclosing SEQUENCE boundary without consuming the next message"
        );
    }

    // oracle: spec RFC 5958 §2
    #[test]
    fn v1_with_public_key_is_rejected() {
        let mut der = general_purpose::STANDARD
            .decode(RFC8410_ED25519_V2_WITH_ATTRS_B64)
            .expect("invalid base64");
        // Set version from v2(1) to v1(0) while keeping publicKey present.
        der[4] = PRIVATE_KEY_INFO_VERSION_1;

        let err = picky_asn1_der::from_bytes::<PrivateKeyInfo>(&der)
            .expect_err("version v1 with publicKey present must be rejected");
        assert!(
            err.to_string().contains("public key requires version v2(1)"),
            "unexpected error: {err}"
        );
    }

    fn assert_invalid_public_key_bit_string(suffix: &[u8]) {
        let der = ed25519_key_der(PRIVATE_KEY_INFO_VERSION_2, suffix);

        let err = picky_asn1_der::from_bytes::<PrivateKeyInfo>(&der)
            .expect_err("invalid publicKey BIT STRING must be rejected");
        assert!(
            err.to_string().contains("invalid DER BIT STRING for public key"),
            "unexpected error: {err}"
        );
    }

    // oracle: spec ITU-T X.690 §8.6
    #[test]
    fn rejects_implicit_empty_bit_string() {
        assert_invalid_public_key_bit_string(&[0x81, 0x00]);
    }

    // oracle: spec ITU-T X.690 §8.6
    #[test]
    fn rejects_implicit_unused_bits_above_7() {
        assert_invalid_public_key_bit_string(&[0x81, 0x02, 0x08, 0x00]);
    }

    // oracle: spec ITU-T X.690 §8.6
    #[test]
    fn rejects_implicit_nonzero_unused_bits_with_empty_payload() {
        assert_invalid_public_key_bit_string(&[0x81, 0x01, 0x01]);
    }

    // oracle: spec ITU-T X.690 §11.2
    #[test]
    fn rejects_implicit_nonzero_padding_bits() {
        assert_invalid_public_key_bit_string(&[0x81, 0x02, 0x01, 0x01]);
    }

    // oracle: spec ITU-T X.690 §8.6
    #[test]
    fn rejects_explicit_empty_bit_string() {
        assert_invalid_public_key_bit_string(&[0xa1, 0x02, 0x03, 0x00]);
    }

    // oracle: spec ITU-T X.690 §8.6
    #[test]
    fn rejects_explicit_unused_bits_above_7() {
        assert_invalid_public_key_bit_string(&[0xa1, 0x04, 0x03, 0x02, 0x08, 0x00]);
    }

    // oracle: spec ITU-T X.690 §8.6
    #[test]
    fn rejects_explicit_nonzero_unused_bits_with_empty_payload() {
        assert_invalid_public_key_bit_string(&[0xa1, 0x03, 0x03, 0x01, 0x01]);
    }

    // oracle: spec ITU-T X.690 §11.2
    #[test]
    fn rejects_explicit_nonzero_padding_bits() {
        assert_invalid_public_key_bit_string(&[0xa1, 0x04, 0x03, 0x02, 0x01, 0x01]);
    }

    // oracle: spec RFC 5958 §2
    #[test]
    fn rejects_unrecognized_field_before_public_key() {
        let mut suffix = vec![0x82, 0x00, 0x81, 0x21, 0x00];
        suffix.extend_from_slice(&RFC8410_ED25519_PUBLIC_KEY);
        let der = ed25519_key_der(PRIVATE_KEY_INFO_VERSION_2, &suffix);

        let err = picky_asn1_der::from_bytes::<PrivateKeyInfo>(&der)
            .expect_err("unrecognized field before publicKey must be rejected");
        assert!(
            err.to_string().contains("unexpected field in PrivateKeyInfo"),
            "unexpected error: {err}"
        );
    }

    // oracle: mutant unconsumed trailing field after publicKey in PrivateKeyInfo
    #[test]
    fn rejects_trailing_field_after_public_key() {
        let mut suffix = vec![0x81, 0x21, 0x00];
        suffix.extend_from_slice(&RFC8410_ED25519_PUBLIC_KEY);
        suffix.extend_from_slice(&[0x82, 0x00]);
        let der = ed25519_key_der(PRIVATE_KEY_INFO_VERSION_2, &suffix);

        let err = picky_asn1_der::from_bytes::<PrivateKeyInfo>(&der)
            .expect_err("trailing field after publicKey must be rejected");
        assert!(
            err.to_string().contains("unexpected trailing field in PrivateKeyInfo"),
            "unexpected error: {err}"
        );
    }

    // oracle: spec ITU-T X.690 §8.14
    #[test]
    fn rejects_explicit_public_key_with_non_bit_string_inner_tag() {
        let mut suffix = vec![0xa1, 0x23, 0x04, 0x21, 0x00];
        suffix.extend_from_slice(&RFC8410_ED25519_PUBLIC_KEY);
        let der = ed25519_key_der(PRIVATE_KEY_INFO_VERSION_2, &suffix);

        let err = picky_asn1_der::from_bytes::<PrivateKeyInfo>(&der)
            .expect_err("explicit [1] wrapper containing OCTET STRING must be rejected");
        assert!(
            err.to_string()
                .contains("unexpected tag inside explicit publicKey wrapper"),
            "unexpected error: {err}"
        );
    }

    // oracle: spec ITU-T X.690 §8.14
    #[test]
    fn rejects_empty_explicit_public_key_wrapper() {
        let mut suffix = vec![0xa1, 0x00, 0x03, 0x21, 0x00];
        suffix.extend_from_slice(&RFC8410_ED25519_PUBLIC_KEY);
        let der = ed25519_key_der(PRIVATE_KEY_INFO_VERSION_2, &suffix);

        let err = picky_asn1_der::from_bytes::<PrivateKeyInfo>(&der)
            .expect_err("empty explicit [1] wrapper must be rejected");
        assert!(
            err.to_string().contains("empty explicit publicKey wrapper"),
            "unexpected error: {err}"
        );
    }

    // oracle: spec ITU-T X.690 §8.14
    #[test]
    fn rejects_truncated_explicit_public_key_wrapper() {
        let mut suffix = vec![0xa1, 0x22, 0x03, 0x21, 0x00];
        suffix.extend_from_slice(&RFC8410_ED25519_PUBLIC_KEY);
        let der = ed25519_key_der(PRIVATE_KEY_INFO_VERSION_2, &suffix);

        picky_asn1_der::from_bytes::<PrivateKeyInfo>(&der)
            .expect_err("explicit [1] wrapper shorter than inner BIT STRING must be rejected");
    }

    // oracle: spec ITU-T X.690 §8.14
    #[test]
    fn rejects_trailing_field_inside_explicit_public_key_wrapper() {
        let mut suffix = vec![0xa1, 0x25, 0x03, 0x21, 0x00];
        suffix.extend_from_slice(&RFC8410_ED25519_PUBLIC_KEY);
        suffix.extend_from_slice(&[0x05, 0x00]);
        let der = ed25519_key_der(PRIVATE_KEY_INFO_VERSION_2, &suffix);

        let err = picky_asn1_der::from_bytes::<PrivateKeyInfo>(&der)
            .expect_err("trailing field inside explicit [1] wrapper must be rejected");
        assert!(
            err.to_string()
                .contains("unexpected trailing field inside explicit publicKey wrapper"),
            "unexpected error: {err}"
        );
    }

    // oracle: spec RFC 8017 Appendix A.1.2
    #[test]
    fn accepts_multi_prime_rsa_pkcs8_private_key() {
        // Minimal structurally valid multi-prime RSAPrivateKey (version = 1) with one OtherPrimeInfo.
        let other_prime_info = [
            0x30, 0x09, // OtherPrimeInfo SEQUENCE
            0x02, 0x01, 0x07, // prime r3 = 7
            0x02, 0x01, 0x01, // exponent d3 = 1
            0x02, 0x01, 0x01, // coefficient t3 = 1
        ];
        let mut other_prime_infos = vec![0x30, other_prime_info.len() as u8];
        other_prime_infos.extend_from_slice(&other_prime_info);

        let mut rsa_body = vec![
            0x02, 0x01, 0x01, // version = multi(1)
            0x02, 0x01, 0x69, // modulus n = 3 * 5 * 7 = 105
            0x02, 0x01, 0x03, // publicExponent e = 3
            0x02, 0x01, 0x0b, // privateExponent d = 11
            0x02, 0x01, 0x03, // prime1 p = 3
            0x02, 0x01, 0x05, // prime2 q = 5
            0x02, 0x01, 0x01, // exponent1 d mod (p-1) = 1
            0x02, 0x01, 0x03, // exponent2 d mod (q-1) = 3
            0x02, 0x01, 0x02, // coefficient q^-1 mod p = 2
        ];
        rsa_body.extend_from_slice(&other_prime_infos);

        let mut rsa_seq = vec![0x30, rsa_body.len() as u8];
        rsa_seq.extend_from_slice(&rsa_body);

        // rsaEncryption AlgorithmIdentifier: SEQUENCE { OID 1.2.840.113549.1.1.1, NULL }
        let rsa_alg_id = [
            0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00,
        ];

        let mut pki_body = vec![0x02, 0x01, PRIVATE_KEY_INFO_VERSION_1];
        pki_body.extend_from_slice(&rsa_alg_id);
        pki_body.push(0x04);
        pki_body.push(rsa_seq.len() as u8);
        pki_body.extend_from_slice(&rsa_seq);

        let mut der = vec![0x30, pki_body.len() as u8];
        der.extend_from_slice(&pki_body);

        let pki = picky_asn1_der::from_bytes::<PrivateKeyInfo>(&der).expect("multi-prime RSA PKCS#8 key must decode");
        match &pki.private_key {
            PrivateKeyValue::Rsa(OctetStringAsn1Container(rsa)) => {
                assert_eq!(rsa.version.0, [1]);
                assert_eq!(rsa.modulus.0, [0x69]);
                assert_eq!(rsa.public_exponent.0, [0x03]);
            }
            other => panic!("expected RSA private key, got {other:?}"),
        }
    }

    #[test]
    fn rsa_private_key_deserializes_from_named_field_map() {
        // oracle: mutant sequence-only RsaPrivateKey deserializer rejects named-field map formats
        use serde::Deserialize as _;
        use serde::de::value::{BytesDeserializer, Error as ValueError, MapDeserializer};
        use serde::de::{IntoDeserializer, Visitor};

        struct NewtypeBytes(&'static [u8]);

        impl<'de> de::Deserializer<'de> for NewtypeBytes {
            type Error = ValueError;

            fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
                BytesDeserializer::new(self.0).deserialize_any(visitor)
            }

            fn deserialize_newtype_struct<V: Visitor<'de>>(
                self,
                _name: &'static str,
                visitor: V,
            ) -> Result<V::Value, Self::Error> {
                visitor.visit_newtype_struct(BytesDeserializer::new(self.0))
            }

            serde::forward_to_deserialize_any! {
                bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
                bytes byte_buf option unit unit_struct seq tuple tuple_struct map
                struct enum identifier ignored_any
            }
        }

        impl<'de> IntoDeserializer<'de, ValueError> for NewtypeBytes {
            type Deserializer = Self;

            fn into_deserializer(self) -> Self::Deserializer {
                self
            }
        }

        let entries = vec![
            ("coefficient", NewtypeBytes(&[0x02])),
            ("unknown_extra_field", NewtypeBytes(&[0xff])),
            ("exponent_2", NewtypeBytes(&[0x03])),
            ("exponent_1", NewtypeBytes(&[0x01])),
            ("prime_2", NewtypeBytes(&[0x05])),
            ("prime_1", NewtypeBytes(&[0x03])),
            ("private_exponent", NewtypeBytes(&[0x0b])),
            ("public_exponent", NewtypeBytes(&[0x03])),
            ("modulus", NewtypeBytes(&[0x0f])),
            ("version", NewtypeBytes(&[0x00])),
        ];

        let rsa = RsaPrivateKey::deserialize(MapDeserializer::new(entries.into_iter()))
            .expect("RsaPrivateKey must deserialize from named-field map");
        assert_eq!(rsa.version.0, [0x00]);
        assert_eq!(rsa.modulus.0, [0x0f]);
        assert_eq!(rsa.public_exponent.0, [0x03]);
        assert_eq!(rsa.private_exponent.0, [0x0b]);
        assert_eq!(rsa.prime_1.0, [0x03]);
        assert_eq!(rsa.prime_2.0, [0x05]);
        assert_eq!(rsa.exponent_1.0, [0x01]);
        assert_eq!(rsa.exponent_2.0, [0x03]);
        assert_eq!(rsa.coefficient.0, [0x02]);
    }

    #[test]
    fn rejects_trailing_bytes_inside_ed_private_key_octet_string() {
        // oracle: mutant unenforced OCTET STRING boundary lets trailing `a0 23` swallow an outer [1] publicKey
        let mut inner = vec![0x04, 0x20];
        inner.extend_from_slice(&[0x11; 32]);
        // Smuggled [0] attributes header whose length covers the 35-byte [1] publicKey below.
        inner.extend_from_slice(&[0xa0, 0x23]);

        let mut body = vec![
            0x02,
            0x01,
            PRIVATE_KEY_INFO_VERSION_2, // version = v2(1)
            0x30,
            0x05,
            0x06,
            0x03,
            0x2b,
            0x65,
            0x70, // AlgorithmIdentifier: Ed25519
            0x04,
            inner.len() as u8, // privateKey OCTET STRING (36 bytes)
        ];
        body.extend_from_slice(&inner);
        body.extend_from_slice(&[0x81, 0x21, 0x00]);
        body.extend_from_slice(&[0x22; 32]);

        let mut der = vec![0x30, body.len() as u8];
        der.extend_from_slice(&body);

        picky_asn1_der::from_bytes::<PrivateKeyInfo>(&der)
            .expect_err("trailing bytes inside Ed privateKey OCTET STRING must be rejected");
    }

    #[test]
    fn rejects_non_octet_string_inner_tag_in_ed_private_key() {
        // oracle: spec RFC 8410 §7
        let mut inner = vec![0x03, 0x21, 0x00]; // BIT STRING instead of CurvePrivateKey OCTET STRING
        inner.extend_from_slice(&[0x11; 32]);

        let mut body = vec![
            0x02,
            0x01,
            PRIVATE_KEY_INFO_VERSION_1, // version = v1(0)
            0x30,
            0x05,
            0x06,
            0x03,
            0x2b,
            0x65,
            0x70, // AlgorithmIdentifier: Ed25519
            0x04,
            inner.len() as u8, // privateKey OCTET STRING
        ];
        body.extend_from_slice(&inner);

        let mut der = vec![0x30, body.len() as u8];
        der.extend_from_slice(&body);

        picky_asn1_der::from_bytes::<PrivateKeyInfo>(&der)
            .expect_err("non-OCTET STRING inner CurvePrivateKey must be rejected");
    }

    #[test]
    fn rejects_trailing_bytes_inside_ed_algorithm_identifier() {
        // oracle: mutant incomplete AlgorithmIdentifier consumption lets trailing `04 22 ... a0 47` skip real privateKey and [1] publicKey
        let mut alg_body = vec![0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20];
        alg_body.extend_from_slice(&[0x33; 32]);
        // Smuggled [0] attributes header whose length covers the real 36-byte privateKey and 35-byte [1] publicKey below.
        alg_body.extend_from_slice(&[0xa0, 0x47]);

        let mut body = vec![0x02, 0x01, PRIVATE_KEY_INFO_VERSION_2, 0x30, alg_body.len() as u8];
        body.extend_from_slice(&alg_body);
        body.extend_from_slice(&[0x04, 0x22, 0x04, 0x20]);
        body.extend_from_slice(&[0x11; 32]);
        body.extend_from_slice(&[0x81, 0x21, 0x00]);
        body.extend_from_slice(&[0x22; 32]);

        let mut der = vec![0x30, body.len() as u8];
        der.extend_from_slice(&body);

        picky_asn1_der::from_bytes::<PrivateKeyInfo>(&der)
            .expect_err("trailing bytes inside Ed AlgorithmIdentifier must be rejected");
    }

    #[test]
    fn rejects_truncated_rsa_private_key_sequence_inside_octet_string() {
        // oracle: spec ITU-T X.690 §8.1.3
        let mut truncated_rsa = vec![
            0x30, 0x1c, // declares 28 bytes, but only 27 bytes (nine 3-byte INTEGERs) follow
            0x02, 0x01, 0x00, // version = two-prime(0)
        ];
        for _ in 0..8 {
            truncated_rsa.extend_from_slice(&[0x02, 0x01, 0x01]);
        }

        let mut body = vec![
            0x02,
            0x01,
            PRIVATE_KEY_INFO_VERSION_1,
            0x30,
            0x0d,
            0x06,
            0x09,
            0x2a,
            0x86,
            0x48,
            0x86,
            0xf7,
            0x0d,
            0x01,
            0x01,
            0x01,
            0x05,
            0x00, // AlgorithmIdentifier: rsaEncryption + NULL
            0x04,
            truncated_rsa.len() as u8,
        ];
        body.extend_from_slice(&truncated_rsa);

        let mut der = vec![0x30, body.len() as u8];
        der.extend_from_slice(&body);

        picky_asn1_der::from_bytes::<PrivateKeyInfo>(&der)
            .expect_err("truncated RSAPrivateKey SEQUENCE inside privateKey OCTET STRING must be rejected");
    }

    #[test]
    fn rejects_truncated_rsa_algorithm_identifier_parameters() {
        // oracle: spec ITU-T X.690 §8.1.3
        let mut rsa_key = vec![
            0x30, 0x1b, // SEQUENCE (27 bytes: nine 3-byte INTEGERs)
            0x02, 0x01, 0x00, // version = two-prime(0)
        ];
        for _ in 0..8 {
            rsa_key.extend_from_slice(&[0x02, 0x01, 0x01]);
        }

        let mut body = vec![
            0x02,
            0x01,
            PRIVATE_KEY_INFO_VERSION_1,
            0x30,
            0x0d,
            0x06,
            0x09,
            0x2a,
            0x86,
            0x48,
            0x86,
            0xf7,
            0x0d,
            0x01,
            0x01,
            0x01,
            0x05,
            0x01, // truncated NULL parameter declaring 1 content byte with none present
            0x04,
            rsa_key.len() as u8,
        ];
        body.extend_from_slice(&rsa_key);

        let mut der = vec![0x30, body.len() as u8];
        der.extend_from_slice(&body);

        picky_asn1_der::from_bytes::<PrivateKeyInfo>(&der)
            .expect_err("truncated NULL parameter in RSA AlgorithmIdentifier must be rejected");
    }
}
