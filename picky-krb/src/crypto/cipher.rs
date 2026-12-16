use super::aes::{Aes128CtsHmacSha196Dec, Aes128CtsHmacSha196Enc, Aes256CtsHmacSha196Dec, Aes256CtsHmacSha196Enc, Ki};
use super::{
    AesCtsHmacSha196Dec, AesCtsHmacSha196Enc, AesKeyGen, ChecksumSuite, HmacSha196Aes, KerberosCryptoError,
    KerberosCryptoResult,
};
use crate::constants::etypes::{AES128_CTS_HMAC_SHA1_96, AES256_CTS_HMAC_SHA1_96};
use aes::cipher::{Key, KeySizeUser};
use aes::{Aes128, Aes256};
use std::num::NonZeroU32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CipherSuite {
    Aes128CtsHmacSha196,
    Aes256CtsHmacSha196,
}

impl CipherSuite {
    pub fn key_generator(&self) -> AesKeyGen {
        match self {
            CipherSuite::Aes128CtsHmacSha196 => AesKeyGen::Aes128,
            CipherSuite::Aes256CtsHmacSha196 => AesKeyGen::Aes256,
        }
    }

    /// Creates an encryptor for a single message. `key` must be exactly the suite's key size.
    pub fn encryptor(&self, key: &[u8], key_usage: NonZeroU32) -> KerberosCryptoResult<AesCtsHmacSha196Enc> {
        Ok(match self {
            CipherSuite::Aes128CtsHmacSha196 => {
                AesCtsHmacSha196Enc::Aes128(Aes128CtsHmacSha196Enc::new(&key_array::<Aes128>(key)?, key_usage)?)
            }
            CipherSuite::Aes256CtsHmacSha196 => {
                AesCtsHmacSha196Enc::Aes256(Aes256CtsHmacSha196Enc::new(&key_array::<Aes256>(key)?, key_usage)?)
            }
        })
    }

    /// Creates a decryptor for a single message. `key` must be exactly the suite's key size.
    pub fn decryptor(&self, key: &[u8], key_usage: NonZeroU32) -> KerberosCryptoResult<AesCtsHmacSha196Dec> {
        Ok(match self {
            CipherSuite::Aes128CtsHmacSha196 => {
                AesCtsHmacSha196Dec::Aes128(Aes128CtsHmacSha196Dec::new(&key_array::<Aes128>(key)?, key_usage))
            }
            CipherSuite::Aes256CtsHmacSha196 => {
                AesCtsHmacSha196Dec::Aes256(Aes256CtsHmacSha196Dec::new(&key_array::<Aes256>(key)?, key_usage))
            }
        })
    }

    /// Creates a hasher for checksums of unencrypted data. `key` must be exactly the suite's key size.
    pub fn hasher(&self, key: &[u8], key_usage: NonZeroU32) -> KerberosCryptoResult<HmacSha196Aes> {
        self.checksum_type().hasher(key, key_usage)
    }

    /// Creates a hasher keyed with the integrity key `Ki`, the key of the checksum of encrypted data.
    ///
    /// Unlike an encryptor, it does not include a confounder in the checksum.
    /// `key` must be exactly the suite's key size.
    pub fn integrity_hasher(&self, key: &[u8], key_usage: NonZeroU32) -> KerberosCryptoResult<HmacSha196Aes<Ki>> {
        self.checksum_type().keyed_hasher::<Ki>(key, key_usage)
    }

    pub fn checksum_type(&self) -> ChecksumSuite {
        match self {
            CipherSuite::Aes128CtsHmacSha196 => ChecksumSuite::HmacSha196Aes128,
            CipherSuite::Aes256CtsHmacSha196 => ChecksumSuite::HmacSha196Aes256,
        }
    }
}

/// Converts `key` to the cipher's key type, rejecting a key of the wrong length.
pub(super) fn key_array<C: KeySizeUser>(key: &[u8]) -> KerberosCryptoResult<Key<C>> {
    Key::<C>::try_from(key).map_err(|_| KerberosCryptoError::KeyLength(key.len()))
}

impl TryFrom<&[u8]> for CipherSuite {
    type Error = KerberosCryptoError;

    fn try_from(identifier: &[u8]) -> Result<Self, Self::Error> {
        if identifier.len() != 1 {
            return Err(KerberosCryptoError::AlgorithmIdentifierData(identifier.into()));
        }

        match u8::from_be_bytes(identifier.try_into().unwrap()) as usize {
            AES256_CTS_HMAC_SHA1_96 => Ok(Self::Aes256CtsHmacSha196),
            AES128_CTS_HMAC_SHA1_96 => Ok(Self::Aes128CtsHmacSha196),
            _ => Err(KerberosCryptoError::AlgorithmIdentifierData(identifier.into())),
        }
    }
}

impl TryFrom<usize> for CipherSuite {
    type Error = KerberosCryptoError;

    fn try_from(identifier: usize) -> Result<Self, Self::Error> {
        match identifier {
            AES256_CTS_HMAC_SHA1_96 => Ok(Self::Aes256CtsHmacSha196),
            AES128_CTS_HMAC_SHA1_96 => Ok(Self::Aes128CtsHmacSha196),
            _ => Err(KerberosCryptoError::AlgorithmIdentifier(identifier)),
        }
    }
}

impl From<CipherSuite> for usize {
    fn from(cipher: CipherSuite) -> Self {
        match cipher {
            CipherSuite::Aes256CtsHmacSha196 => AES256_CTS_HMAC_SHA1_96,
            CipherSuite::Aes128CtsHmacSha196 => AES128_CTS_HMAC_SHA1_96,
        }
    }
}

impl From<&CipherSuite> for u32 {
    fn from(cipher: &CipherSuite) -> Self {
        match cipher {
            CipherSuite::Aes256CtsHmacSha196 => AES256_CTS_HMAC_SHA1_96 as u32,
            CipherSuite::Aes128CtsHmacSha196 => AES128_CTS_HMAC_SHA1_96 as u32,
        }
    }
}

impl From<CipherSuite> for u8 {
    fn from(cipher: CipherSuite) -> Self {
        match cipher {
            CipherSuite::Aes256CtsHmacSha196 => AES256_CTS_HMAC_SHA1_96 as u8,
            CipherSuite::Aes128CtsHmacSha196 => AES128_CTS_HMAC_SHA1_96 as u8,
        }
    }
}

impl From<&CipherSuite> for u8 {
    fn from(cipher: &CipherSuite) -> Self {
        match cipher {
            CipherSuite::Aes256CtsHmacSha196 => AES256_CTS_HMAC_SHA1_96 as u8,
            CipherSuite::Aes128CtsHmacSha196 => AES128_CTS_HMAC_SHA1_96 as u8,
        }
    }
}
