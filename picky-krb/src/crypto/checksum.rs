use super::aes::{ChecksumKey, Hasher, Kc};
use super::cipher::key_array;
use super::{HmacSha196Aes, KerberosCryptoError, KerberosCryptoResult};
use crate::constants::cksum_types::{HMAC_SHA1_96_AES128, HMAC_SHA1_96_AES256};
use aes::{Aes128, Aes256};
use std::num::NonZeroU32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChecksumSuite {
    HmacSha196Aes256,
    HmacSha196Aes128,
}

impl ChecksumSuite {
    /// Creates a hasher for checksums of unencrypted data. `key` must be exactly the suite's key size.
    pub fn hasher(&self, key: &[u8], key_usage: NonZeroU32) -> KerberosCryptoResult<HmacSha196Aes> {
        self.keyed_hasher::<Kc>(key, key_usage)
    }

    pub(super) fn keyed_hasher<K: ChecksumKey>(
        &self,
        key: &[u8],
        key_usage: NonZeroU32,
    ) -> KerberosCryptoResult<HmacSha196Aes<K>> {
        Ok(match self {
            ChecksumSuite::HmacSha196Aes256 => {
                HmacSha196Aes::Aes256(Hasher::new(&key_array::<Aes256>(key)?, key_usage))
            }
            ChecksumSuite::HmacSha196Aes128 => {
                HmacSha196Aes::Aes128(Hasher::new(&key_array::<Aes128>(key)?, key_usage))
            }
        })
    }
}

impl TryFrom<usize> for ChecksumSuite {
    type Error = KerberosCryptoError;

    fn try_from(identifier: usize) -> Result<Self, Self::Error> {
        match identifier {
            HMAC_SHA1_96_AES256 => Ok(Self::HmacSha196Aes256),
            HMAC_SHA1_96_AES128 => Ok(Self::HmacSha196Aes128),
            _ => Err(KerberosCryptoError::AlgorithmIdentifier(identifier)),
        }
    }
}

impl From<&ChecksumSuite> for u32 {
    fn from(checksum_suite: &ChecksumSuite) -> Self {
        match checksum_suite {
            ChecksumSuite::HmacSha196Aes256 => HMAC_SHA1_96_AES256 as u32,
            ChecksumSuite::HmacSha196Aes128 => HMAC_SHA1_96_AES128 as u32,
        }
    }
}

impl From<ChecksumSuite> for u32 {
    fn from(checksum_suite: ChecksumSuite) -> Self {
        match checksum_suite {
            ChecksumSuite::HmacSha196Aes256 => HMAC_SHA1_96_AES256 as u32,
            ChecksumSuite::HmacSha196Aes128 => HMAC_SHA1_96_AES128 as u32,
        }
    }
}

impl From<ChecksumSuite> for usize {
    fn from(checksum_suite: ChecksumSuite) -> Self {
        match checksum_suite {
            ChecksumSuite::HmacSha196Aes256 => HMAC_SHA1_96_AES256,
            ChecksumSuite::HmacSha196Aes128 => HMAC_SHA1_96_AES128,
        }
    }
}

impl From<ChecksumSuite> for u8 {
    fn from(checksum_suite: ChecksumSuite) -> Self {
        match checksum_suite {
            ChecksumSuite::HmacSha196Aes256 => HMAC_SHA1_96_AES256 as u8,
            ChecksumSuite::HmacSha196Aes128 => HMAC_SHA1_96_AES128 as u8,
        }
    }
}

impl From<&ChecksumSuite> for u8 {
    fn from(checksum_suite: &ChecksumSuite) -> Self {
        match checksum_suite {
            ChecksumSuite::HmacSha196Aes256 => HMAC_SHA1_96_AES256 as u8,
            ChecksumSuite::HmacSha196Aes128 => HMAC_SHA1_96_AES128 as u8,
        }
    }
}
