//! Hybrid post-quantum `ssh-mldsa44-ed25519` keys, as OpenSSH 10.6 writes them.
//!
//! The key pairs an ML-DSA-44 key ([FIPS 204]) with an Ed25519 key, following
//! [draft-miller-sshm-mldsa44-ed25519-composite-sigs-00]. Its encodings match the composite
//! `id-MLDSA44-Ed25519-SHA512` key of [RFC 10073 §5]:
//!
//! - public key: the ML-DSA-44 public key (1312 bytes) followed by the Ed25519 public key (32 bytes);
//! - private key: the ML-DSA-44 seed ξ (32 bytes) followed by the Ed25519 seed (32 bytes).
//!
//! [FIPS 204]: https://csrc.nist.gov/pubs/fips/204/final
//! [draft-miller-sshm-mldsa44-ed25519-composite-sigs-00]: https://datatracker.ietf.org/doc/draft-miller-sshm-mldsa44-ed25519-composite-sigs/
//! [RFC 10073 §5]: https://www.rfc-editor.org/rfc/rfc10073#section-5

use crate::key::{KeyError, PublicKey};

use ml_dsa::signature::Keypair as _;
use picky_asn1::bit_string::BitString;
use picky_asn1_x509::{SubjectPublicKeyInfo, oids};
use rand::rngs::{StdRng, SysRng};
use rand_core::{Rng as _, SeedableRng as _};
use std::fmt;
use zeroize::Zeroizing;

/// Length of an encoded ML-DSA-44 public key.
pub const MLDSA44_PUBLIC_KEY_LENGTH: usize = 1312;

/// Length of the encoded hybrid public key: the ML-DSA-44 public key then the Ed25519 public key.
pub const PUBLIC_KEY_LENGTH: usize = MLDSA44_PUBLIC_KEY_LENGTH + ed25519_dalek::PUBLIC_KEY_LENGTH;

/// Length of an ML-DSA-44 seed ξ.
pub const MLDSA44_SEED_LENGTH: usize = 32;

/// Length of the hybrid private key: the ML-DSA-44 seed then the Ed25519 seed.
pub const SEED_LENGTH: usize = MLDSA44_SEED_LENGTH + ed25519_dalek::SECRET_KEY_LENGTH;

/// Private half of an `ssh-mldsa44-ed25519` key: the ML-DSA-44 seed ξ followed by the Ed25519 seed.
///
/// Both key pairs derive from these 64 bytes, which is all OpenSSH stores.
/// The bytes are wiped on drop and never printed by `Debug`.
// UNTESTED: the seed bytes, and the copies `public_key` makes of each half, are wiped when dropped.
// Leaking them gives away the private key; keep every buffer holding seed bytes in `Zeroizing`.
#[derive(Clone, PartialEq, Eq)]
pub struct MlDsa44Ed25519Seed(Zeroizing<[u8; SEED_LENGTH]>);

impl MlDsa44Ed25519Seed {
    /// Draws a new seed from the operating system's random number generator.
    pub fn generate() -> Result<Self, KeyError> {
        let mut seed = Zeroizing::new([0u8; SEED_LENGTH]);
        StdRng::try_from_rng(&mut SysRng)?.fill_bytes(seed.as_mut_slice());
        Ok(Self(seed))
    }

    pub fn from_bytes(bytes: &[u8; SEED_LENGTH]) -> Self {
        Self(Zeroizing::new(*bytes))
    }

    pub fn as_bytes(&self) -> &[u8; SEED_LENGTH] {
        &self.0
    }

    /// Derives the public key from the seed.
    ///
    /// The ML-DSA-44 half comes from `ML-DSA.KeyGen_internal` ([FIPS 204 §6.1 "ML-DSA Key Generation"][fips204])
    /// on the first seed, and the Ed25519 half from the second seed ([RFC 8032 §5.1.5 "Key Generation"][rfc8032]).
    ///
    /// [fips204]: https://csrc.nist.gov/pubs/fips/204/final
    /// [rfc8032]: https://www.rfc-editor.org/rfc/rfc8032#section-5.1.5
    pub fn public_key(&self) -> PublicKey {
        let mut mldsa_seed = Zeroizing::new(ml_dsa::Seed::default());
        mldsa_seed.copy_from_slice(&self.0[..MLDSA44_SEED_LENGTH]);
        let mldsa_key = ml_dsa::SigningKey::<ml_dsa::MlDsa44>::from_seed(&mldsa_seed);

        let mut ed25519_seed = Zeroizing::new([0u8; ed25519_dalek::SECRET_KEY_LENGTH]);
        ed25519_seed.copy_from_slice(&self.0[MLDSA44_SEED_LENGTH..]);
        let ed25519_key = ed25519_dalek::SigningKey::from_bytes(&ed25519_seed);

        let mut encoded = Vec::with_capacity(PUBLIC_KEY_LENGTH);
        encoded.extend_from_slice(&mldsa_key.verifying_key().encode());
        encoded.extend_from_slice(ed25519_key.verifying_key().as_bytes());

        composite_public_key(&encoded)
    }
}

impl fmt::Debug for MlDsa44Ed25519Seed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MlDsa44Ed25519Seed(..)")
    }
}

/// Builds the `id-MLDSA44-Ed25519-SHA512` public key holding `encoded`, the 1344-byte hybrid public key.
pub fn public_key_from_encoded(encoded: &[u8]) -> Result<PublicKey, KeyError> {
    if encoded.len() != PUBLIC_KEY_LENGTH {
        return Err(KeyError::MlDsa {
            context: format!(
                "ML-DSA-44 + Ed25519 public key is {} bytes, expected {PUBLIC_KEY_LENGTH}",
                encoded.len()
            ),
        });
    }

    Ok(composite_public_key(encoded))
}

fn composite_public_key(encoded: &[u8]) -> PublicKey {
    PublicKey::from(SubjectPublicKeyInfo::new_mldsa_key(
        oids::id_mldsa44_ed25519_sha512(),
        BitString::with_bytes(encoded),
    ))
}

/// Returns the 1344-byte hybrid public key held by `key`, or an error if `key` is not an
/// `id-MLDSA44-Ed25519-SHA512` key.
pub fn encoded_public_key(key: &PublicKey) -> Result<&[u8], KeyError> {
    let spki: &SubjectPublicKeyInfo = key.as_ref();

    let is_mldsa44_ed25519 = spki.algorithm.is_a(oids::id_mldsa44_ed25519_sha512());

    match &spki.subject_public_key {
        picky_asn1_x509::PublicKey::Mldsa(bits) if is_mldsa44_ed25519 => {
            // The BIT STRING contents start with the count of unused bits in its last octet (ITU-T X.690 §8.6.2.2).
            // The key is whole octets, so that count must be 0.
            // Reading the raw contents also keeps an empty BIT STRING from panicking in `payload_view`.
            match bits.0.as_bytes().split_first() {
                Some((0, encoded)) if encoded.len() == PUBLIC_KEY_LENGTH => Ok(encoded),
                Some((0, encoded)) => Err(KeyError::MlDsa {
                    context: format!(
                        "ML-DSA-44 + Ed25519 public key is {} bytes, expected {PUBLIC_KEY_LENGTH}",
                        encoded.len()
                    ),
                }),
                Some((unused_bits, _)) => Err(KeyError::MlDsa {
                    context: format!("ML-DSA-44 + Ed25519 public key has {unused_bits} unused bits, expected 0"),
                }),
                None => Err(KeyError::MlDsa {
                    context: "ML-DSA-44 + Ed25519 public key BIT STRING has no contents".to_owned(),
                }),
            }
        }
        _ => Err(KeyError::MlDsa {
            context: "not an ML-DSA-44 + Ed25519 public key".to_owned(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    /// DER `SubjectPublicKeyInfo` for `id-MLDSA44-Ed25519-SHA512` whose BIT STRING holds `bit_string_contents`.
    fn mldsa44_ed25519_spki_der(bit_string_contents: &[u8]) -> Vec<u8> {
        fn der_length(length: usize) -> Vec<u8> {
            match length {
                0..0x80 => vec![length as u8],
                0x80..0x100 => vec![0x81, length as u8],
                _ => vec![0x82, (length >> 8) as u8, length as u8],
            }
        }

        // SEQUENCE { OBJECT IDENTIFIER 1.3.6.1.5.5.7.6.39 }
        let algorithm = [0x30, 0x0a, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x27];

        let mut bit_string = vec![0x03];
        bit_string.extend(der_length(bit_string_contents.len()));
        bit_string.extend_from_slice(bit_string_contents);

        let mut der = vec![0x30];
        der.extend(der_length(algorithm.len() + bit_string.len()));
        der.extend_from_slice(&algorithm);
        der.extend(bit_string);
        der
    }

    fn bit_string_contents(unused_bits: u8, key_length: usize) -> Vec<u8> {
        let mut contents = vec![unused_bits];
        contents.resize(1 + key_length, 0xa5);
        contents
    }

    #[test]
    fn encoded_public_key_of_well_formed_spki_is_the_bit_string_payload() {
        // oracle: spec ITU-T X.690 §8.6.2 and draft-miller-sshm-mldsa44-ed25519-composite-sigs-00 §4.1.1
        let key = PublicKey::from_der(&mldsa44_ed25519_spki_der(&bit_string_contents(0, PUBLIC_KEY_LENGTH))).unwrap();

        assert_eq!(encoded_public_key(&key).unwrap(), [0xa5; PUBLIC_KEY_LENGTH]);
    }

    #[rstest]
    // oracle: spec ITU-T X.690 §8.6.2 (the contents always start with the unused-bits octet)
    #[case::no_contents(Vec::new())]
    // oracle: spec ITU-T X.690 §11.2.1 (DER requires zero-valued unused bits)
    #[case::nonzero_padding(bit_string_contents(3, PUBLIC_KEY_LENGTH))]
    fn public_key_from_der_rejects_malformed_bit_strings(#[case] contents: Vec<u8>) {
        assert!(matches!(
            PublicKey::from_der(&mldsa44_ed25519_spki_der(&contents)),
            Err(KeyError::Asn1Deserialization { .. })
        ));
    }

    #[test]
    fn encoded_public_key_requires_octet_alignment() {
        // oracle: spec draft-miller-sshm-mldsa44-ed25519-composite-sigs-00 §4.1.1 (1312 + 32 octets)
        let mut contents = bit_string_contents(3, PUBLIC_KEY_LENGTH);
        *contents.last_mut().unwrap() = 0xa0;
        let key = PublicKey::from_der(&mldsa44_ed25519_spki_der(&contents)).unwrap();

        assert!(matches!(encoded_public_key(&key), Err(KeyError::MlDsa { .. })));
    }

    #[rstest]
    // oracle: spec draft-miller-sshm-mldsa44-ed25519-composite-sigs-00 §4.1.1 (1312 + 32 bytes)
    #[case::one_byte_short(bit_string_contents(0, PUBLIC_KEY_LENGTH - 1))]
    #[case::one_byte_long(bit_string_contents(0, PUBLIC_KEY_LENGTH + 1))]
    fn encoded_public_key_rejects_the_wrong_length(#[case] contents: Vec<u8>) {
        let key = PublicKey::from_der(&mldsa44_ed25519_spki_der(&contents)).unwrap();

        assert!(matches!(encoded_public_key(&key), Err(KeyError::MlDsa { .. })));
    }
}
