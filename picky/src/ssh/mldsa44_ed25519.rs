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
            let encoded = bits.0.payload_view();
            if encoded.len() == PUBLIC_KEY_LENGTH {
                Ok(encoded)
            } else {
                Err(KeyError::MlDsa {
                    context: format!(
                        "ML-DSA-44 + Ed25519 public key is {} bytes, expected {PUBLIC_KEY_LENGTH}",
                        encoded.len()
                    ),
                })
            }
        }
        _ => Err(KeyError::MlDsa {
            context: "not an ML-DSA-44 + Ed25519 public key".to_owned(),
        }),
    }
}
