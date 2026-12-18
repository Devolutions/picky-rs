use super::aes::{AES_BLOCK_SIZE, Aes, derive_key};
use super::cipher::key_array;
use super::{CipherSuite, KerberosCryptoError, KerberosCryptoResult};
use aes::cipher::{Block, consts::U16};
use aes::{Aes128, Aes256};
use sha1::{Digest, Sha1};
use zeroize::{Zeroize, Zeroizing};

impl CipherSuite {
    /// Computes the AES pseudo-random function from [Cryptosystem Profile Based on Simplified Profile].
    /// `key` must be exactly the suite's key size.
    ///
    /// [Cryptosystem Profile Based on Simplified Profile]: https://www.rfc-editor.org/rfc/rfc3961.html#section-5.3
    pub fn prf(&self, key: &[u8], input: &[u8]) -> KerberosCryptoResult<[u8; AES_BLOCK_SIZE]> {
        Ok(match self {
            Self::Aes128CtsHmacSha196 => AesPrf::<Aes128>::new(key)?.block(None, input),
            Self::Aes256CtsHmacSha196 => AesPrf::<Aes256>::new(key)?.block(None, input),
        })
    }

    /// Expands `key` to `len` bytes with PRF+ from [RFC 6113, Combining Keys].
    /// The one-octet counter limits the output to 255 blocks (4080 bytes).
    ///
    /// [RFC 6113, Combining Keys]: https://www.rfc-editor.org/rfc/rfc6113.html#section-5.1
    pub fn prf_plus(&self, key: &[u8], shared_info: &[u8], len: usize) -> KerberosCryptoResult<Vec<u8>> {
        if usize::from(u8::MAX) * AES_BLOCK_SIZE < len {
            return Err(KerberosCryptoError::CipherError(
                "PRF+ output exceeds 255 blocks".into(),
            ));
        }
        Ok(match self {
            Self::Aes128CtsHmacSha196 => AesPrf::<Aes128>::new(key)?.expand(shared_info, len),
            Self::Aes256CtsHmacSha196 => AesPrf::<Aes256>::new(key)?.expand(shared_info, len),
        })
    }

    /// Combines two keys with KRB-FX-CF2 from [RFC 6113, Combining Keys].
    /// `self` selects the enctype of `key1` and the result, while `suite2` selects the enctype of `key2`.
    /// The peppers must be distinct, for example `b"subkeyarmor"` and `b"ticketarmor"` for ticket armor.
    ///
    /// [RFC 6113, Combining Keys]: https://www.rfc-editor.org/rfc/rfc6113.html#section-5.1
    pub fn cf2(
        &self,
        key1: &[u8],
        suite2: &CipherSuite,
        key2: &[u8],
        pepper1: &[u8],
        pepper2: &[u8],
    ) -> KerberosCryptoResult<Vec<u8>> {
        if pepper1 == pepper2 {
            return Err(KerberosCryptoError::CipherError("CF2 peppers must be distinct".into()));
        }

        let generator = self.key_generator();
        let len = generator.seed_bit_len() / 8;
        // UNTESTED: Keep the second key stream in Zeroizing so it is wiped even if the first key is invalid.
        let other = Zeroizing::new(suite2.prf_plus(key2, pepper2, len)?);
        let mut seed = self.prf_plus(key1, pepper1, len)?;
        for (byte, mask) in seed.iter_mut().zip(other.iter()) {
            *byte ^= mask;
        }
        Ok(generator.random_to_key(seed))
    }
}

// Derive the PRF key once, even when PRF+ needs multiple blocks.
struct AesPrf<C>(C);

impl<C: Aes<BlockSize = U16>> AesPrf<C> {
    fn new(key: &[u8]) -> KerberosCryptoResult<Self> {
        let mut base = key_array::<C>(key)?;
        let mut derived = derive_key::<C>(&base, b"prf");
        let cipher = C::new(&derived);
        // UNTESTED: Wipe both temporary key buffers after initializing the cipher to limit key material on the stack.
        base.as_mut_slice().zeroize();
        derived.as_mut_slice().zeroize();
        Ok(Self(cipher))
    }

    fn block(&self, counter: Option<u8>, input: &[u8]) -> [u8; AES_BLOCK_SIZE] {
        let hash = Sha1::new()
            .chain_update(counter.as_slice())
            .chain_update(input)
            .finalize();
        // RFC 6113 Appendix A truncates SHA-1 to one block before AES encryption.
        let mut block = Block::<C>::default();
        block.copy_from_slice(&hash[..AES_BLOCK_SIZE]);
        self.0.encrypt_block(&mut block);
        block.into()
    }

    fn expand(&self, shared_info: &[u8], len: usize) -> Vec<u8> {
        let mut output = vec![0; len];
        for (chunk, counter) in output.chunks_mut(AES_BLOCK_SIZE).zip(1..=u8::MAX) {
            let block = Zeroizing::new(self.block(Some(counter), shared_info));
            chunk.copy_from_slice(&block[..chunk.len()]);
        }
        output
    }
}

#[cfg(test)]
mod tests {
    use crate::crypto::CipherSuite::{Aes128CtsHmacSha196 as AES128, Aes256CtsHmacSha196 as AES256};
    use crate::crypto::KerberosCryptoError;

    // oracle: reference krb5/krb5@682cf70ff518:src/lib/crypto/crypto_tests/t_prf.c
    // These are the raw keys for the RFC 6113 Appendix A string-to-key inputs.
    const KEY1_128: &[u8] = b"\xae\x27\x2e\x7c\xde\xc8\x6a\xc5\x13\x8c\xdb\x19\x6d\x8e\x29\x7d";
    const KEY2_128: &[u8] = b"\x67\xab\x1c\xfe\xf3\x5e\x4c\x27\xff\xde\xac\x60\x38\x5a\x3e\x9c";
    const KEY1_256: &[u8] = b"\xc0\x1f\x15\x72\x11\xf7\xb7\x7e\xaa\xf4\x57\xc3\xe1\x56\x69\x01\
                             \x27\xee\x12\x7d\x81\x0b\xa6\x39\x2e\x97\xba\xa2\x43\xeb\x06\x16";
    const KEY2_256: &[u8] = b"\x9d\x52\x0d\x2d\x98\x0a\xa7\xcb\x6b\x69\x36\x82\xb6\x2d\xa2\x58\
                             \xb3\x33\x86\x79\x51\x64\x2c\xe6\x47\xae\x62\xb1\xe5\xe0\xb5\xe9";

    // oracle: reference krb5/krb5@682cf70ff518:src/lib/crypto/crypto_tests/t_prf.c
    #[test]
    fn aes128_prf() {
        let expected = b"\x77\xb3\x9a\x37\xa8\x68\x92\x0f\x2a\x51\xf9\xdd\x15\x0c\x57\x17";
        assert_eq!(&AES128.prf(KEY1_128, b"\x01a").unwrap(), expected);
    }

    // oracle: reference krb5/krb5@682cf70ff518:src/lib/crypto/crypto_tests/t_prf.c
    #[test]
    fn aes256_prf() {
        let expected = b"\xff\x0e\x28\x9e\xa7\x56\xc0\x55\x9a\x0e\x91\x18\x56\x96\x1a\x49";
        assert_eq!(&AES256.prf(KEY2_256, b"\x01b").unwrap(), expected);
    }

    // oracle: reference krb5/krb5@682cf70ff518:src/lib/crypto/crypto_tests/t_prf.c
    // RFC 6113 §5.1 takes all of PRF(01 61) and the first three bytes of PRF(02 61).
    #[test]
    fn prf_plus_truncates_the_last_block() {
        let expected = b"\xb2\x62\x8c\x78\x8e\x2e\x9c\x4a\x9b\xb4\x64\x46\x78\xc2\x9f\x2f\xb4\x06\x37";
        assert_eq!(AES256.prf_plus(KEY1_256, b"a", 19).unwrap(), expected);
    }

    // oracle: spec RFC 6113 §5.1
    #[test]
    fn prf_plus_counter_does_not_wrap() {
        let output = AES128.prf_plus(KEY1_128, b"a", 4080).unwrap();
        assert_eq!(output.len(), 4080);
        // RFC 6113 §5.1 defines block 255 as PRF(key, 0xff || shared-info).
        assert_eq!(&output[4064..], &AES128.prf(KEY1_128, b"\xffa").unwrap());
        assert!(AES128.prf_plus(KEY1_128, b"a", 4081).is_err());
    }

    // oracle: spec RFC 6113 §Appendix A
    #[test]
    fn aes128_cf2() {
        let expected = b"\x97\xdf\x97\xe4\xb7\x98\xb2\x9e\xb3\x1e\xd7\x28\x02\x87\xa9\x2a";
        assert_eq!(AES128.cf2(KEY1_128, &AES128, KEY2_128, b"a", b"b").unwrap(), expected);
    }

    // oracle: spec RFC 6113 §Appendix A
    #[test]
    fn aes256_cf2() {
        let expected = b"\x4d\x6c\xa4\xe6\x29\x78\x5c\x1f\x01\xba\xf5\x5e\x2e\x54\x85\x66\
                         \xb9\x61\x7a\xe3\xa9\x68\x68\xc3\x37\xcb\x93\xb5\xe7\x2b\x1c\x7b";
        assert_eq!(AES256.cf2(KEY1_256, &AES256, KEY2_256, b"a", b"b").unwrap(), expected);
    }

    // oracle: reference krb5/krb5@682cf70ff518:src/lib/crypto/crypto_tests/t_prf.c
    // RFC 6113 §5.1 requires one block from each suite for a 128-bit output.
    #[test]
    fn mixed_cf2_uses_the_first_key_enctype() {
        let block1 = 0x77b39a37a868920f2a51f9dd150c5717_u128;
        let block2 = 0xff0e289ea756c0559a0e911856961a49_u128;
        let key = AES128.cf2(KEY1_128, &AES256, KEY2_256, b"a", b"b").unwrap();
        assert_eq!(key, (block1 ^ block2).to_be_bytes());
    }

    // oracle: spec RFC 3962 §6
    #[test]
    fn each_key_must_match_its_enctype() {
        assert!(matches!(
            AES128.prf(KEY1_256, b"a"),
            Err(KerberosCryptoError::KeyLength(32))
        ));
        assert!(matches!(
            AES128.cf2(KEY1_128, &AES256, KEY2_128, b"a", b"b"),
            Err(KerberosCryptoError::KeyLength(16))
        ));
    }

    // oracle: spec RFC 6113 §5.1
    #[test]
    fn cf2_requires_distinct_peppers() {
        assert!(AES128.cf2(KEY1_128, &AES128, KEY2_128, b"a", b"a").is_err());
    }
}
