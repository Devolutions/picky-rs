use super::encrypt::encrypt_one_block_with_ecb_mode;
use super::{AES_BLOCK_SIZE, Aes};
use crate::crypto::KERBEROS;
use crate::crypto::nfold::n_fold;
use crate::crypto::utils::{usage_kc, usage_ke, usage_ki};
use aes::cipher::{Block, Key};
use hmac::Hmac;
use pbkdf2::pbkdf2_hmac;
use sha1::Sha1;
use std::num::NonZeroU32;

/// [Kerberos Algorithm Profile Parameters](https://www.rfc-editor.org/rfc/rfc3962.html#section-6)
/// Default iteration count (rounds) for pbkdf2 function:
/// default string-to-key parameters        00 00 10 00
const AES_ITERATION_COUNT: u32 = 0x1000;

fn extend_key_for_hmac_sha1<C: Aes>(key: Key<C>) -> Key<Hmac<Sha1>> {
    // HMAC SHA1 requires a key to be 64 bytes long.
    let mut extended_key = Key::<Hmac<Sha1>>::default();
    extended_key[..C::key_size()].copy_from_slice(&key);
    extended_key
}

/// Derives the encryption key `Ke`.
pub fn derive_ke_key<C: Aes>(key: &Key<C>, key_usage: NonZeroU32) -> Key<C> {
    derive_key::<C>(key, &usage_ke(key_usage.get()))
}

/// Derives the integrity key `Ki`, used for the checksum of encrypted data.
pub fn derive_ki_key<C: Aes>(key: &Key<C>, key_usage: NonZeroU32) -> Key<Hmac<Sha1>> {
    extend_key_for_hmac_sha1::<C>(derive_key::<C>(key, &usage_ki(key_usage.get())))
}

/// Derives the checksum key `Kc`, used for the checksum of unencrypted data.
pub fn derive_kc_key<C: Aes>(key: &Key<C>, key_usage: NonZeroU32) -> Key<Hmac<Sha1>> {
    extend_key_for_hmac_sha1::<C>(derive_key::<C>(key, &usage_kc(key_usage.get())))
}

mod sealed {
    pub trait Sealed {}
}

/// Selects which RFC 3961 key a checksum derives from the base key.
///
/// Implemented only by [`Kc`] and [`Ki`].
pub trait ChecksumKey: sealed::Sealed {
    fn derive<C: Aes>(key: &Key<C>, key_usage: NonZeroU32) -> Key<Hmac<Sha1>>;
}

/// Checksum key `Kc`, for checksums of unencrypted data.
#[derive(Debug, Clone, Copy)]
pub enum Kc {}

/// Integrity key `Ki`, the key of the checksum of encrypted data.
#[derive(Debug, Clone, Copy)]
pub enum Ki {}

impl sealed::Sealed for Kc {}
impl sealed::Sealed for Ki {}

impl ChecksumKey for Kc {
    fn derive<C: Aes>(key: &Key<C>, key_usage: NonZeroU32) -> Key<Hmac<Sha1>> {
        derive_kc_key::<C>(key, key_usage)
    }
}

impl ChecksumKey for Ki {
    fn derive<C: Aes>(key: &Key<C>, key_usage: NonZeroU32) -> Key<Hmac<Sha1>> {
        derive_ki_key::<C>(key, key_usage)
    }
}

/// [Encryption Algorithm Profile](https://www.rfc-editor.org/rfc/rfc3961.html#section-3)
/// For AES, random-to-key is the identity function.
pub fn random_to_key<C: Aes>(data: Key<C>) -> Key<C> {
    data
}

/// [A Key Derivation Function](https://www.rfc-editor.org/rfc/rfc3961.html#section-5.1)
/// Derive a specific key from a base key and a well-known constant.
pub fn derive_key<C: Aes>(key: &Key<C>, well_known: &[u8]) -> Key<C> {
    // n-fold to the block size in bits yields exactly one block.
    let mut n_fold_usage = Block::<C>::default();
    for (dst, src) in n_fold_usage.iter_mut().zip(n_fold(well_known, AES_BLOCK_SIZE * 8)) {
        *dst = src;
    }

    let mut out = Key::<C>::default();
    let mut out_len = 0;

    // The key length is a multiple of the block size for Kerberos AES ciphers (128 or 256 bits),
    // so the output is extended one block at a time and truncated to the key length.
    while out_len < C::key_size() {
        // A single block is encrypted with AES in ECB mode.
        // https://www.rfc-editor.org/rfc/rfc3962#section-5
        encrypt_one_block_with_ecb_mode::<C>(key, &mut n_fold_usage);
        out[out_len..][..AES_BLOCK_SIZE].copy_from_slice(&n_fold_usage);
        out_len += AES_BLOCK_SIZE;
    }

    out
}

/// [Key Generation from Pass Phrases or Random Data](https://www.rfc-editor.org/rfc/rfc3962.html#section-4)
/// Derive a key from a pass phrase and a salt string.
pub fn derive_key_from_password<C: Aes, P: AsRef<[u8]>, S: AsRef<[u8]>>(password: P, salt: S) -> Key<C> {
    let mut tmp = Key::<C>::default();

    pbkdf2_hmac::<Sha1>(password.as_ref(), salt.as_ref(), AES_ITERATION_COUNT, &mut tmp);

    let temp_key = random_to_key::<C>(tmp);

    derive_key::<C>(&temp_key, KERBEROS)
}

#[cfg(test)]
mod tests {
    use super::derive_key_from_password;
    use aes::{Aes128, Aes256};

    #[test]
    fn aes256_derive_key_from_password() {
        let password = "5hYYSAfFJp";
        let salt = "EXAMPLE.COMtest1";

        let key = derive_key_from_password::<Aes256, &str, &str>(password, salt);

        assert_eq!(
            &[
                218, 222, 209, 204, 21, 174, 23, 222, 170, 99, 164, 144, 247, 103, 137, 68, 117, 143, 59, 37, 90, 84,
                37, 105, 203, 32, 235, 167, 97, 238, 171, 172
            ],
            key.as_slice()
        );
    }

    #[test]
    fn aes128_derive_key_from_password() {
        let password = "5hYYSAfFJp";
        let salt = "EXAMPLE.COMtest1";

        let key = derive_key_from_password::<Aes128, &str, &str>(password, salt);

        assert_eq!(
            &[187, 67, 208, 2, 227, 119, 67, 22, 18, 86, 174, 201, 6, 129, 207, 220],
            key.as_slice()
        );
    }
}
