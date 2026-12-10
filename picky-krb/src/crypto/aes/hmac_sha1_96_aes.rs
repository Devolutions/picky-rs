use super::key_derivation::{ChecksumKey, Kc, Ki};
use super::{AES_MAC_SIZE, Aes};
use crate::crypto::ChecksumSuite;
use aes::cipher::Key;
use aes::{Aes128, Aes256};
use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;
use std::marker::PhantomData;
use std::num::NonZeroU32;

pub type HmacSha196Aes256 = Hasher<Aes256>;
pub type HmacSha196Aes128 = Hasher<Aes128>;
pub type HmacSha196Aes256Ki = Hasher<Aes256, Ki>;
pub type HmacSha196Aes128Ki = Hasher<Aes128, Ki>;

/// Computes HMAC-SHA1-96 with the key `K` derived from the base key.
///
/// With [`Kc`], this is the Kerberos checksum of unencrypted data.
/// With [`Ki`], this is the checksum of an encrypted message without its confounder.
#[derive(Clone)]
pub struct Hasher<C: Aes, K: ChecksumKey = Kc> {
    key: Key<Hmac<Sha1>>,
    _marker: PhantomData<(C, K)>,
}

impl<C: Aes, K: ChecksumKey> Hasher<C, K> {
    pub fn new(key: &Key<C>, key_usage: NonZeroU32) -> Self {
        Self {
            key: K::derive::<C>(key, key_usage),
            _marker: PhantomData,
        }
    }

    pub fn checksum_type(&self) -> ChecksumSuite {
        C::CHECKSUM_SUITE
    }

    pub fn checksum(&self, payload: &[u8]) -> [u8; AES_MAC_SIZE] {
        aes_hmac_sha1(&self.key, payload)
    }
}

/// [Checksum Profiles Based on Simplified Profile](https://datatracker.ietf.org/doc/html/rfc3961#section-5.4)
/// HMAC-SHA1 over `payload`, truncated to [`AES_MAC_SIZE`] octets.
pub fn aes_hmac_sha1(key: &Key<Hmac<Sha1>>, payload: &[u8]) -> [u8; AES_MAC_SIZE] {
    let mut hmacker = <Hmac<Sha1> as KeyInit>::new(key);
    hmacker.update(payload);
    truncate_mac(hmacker)
}

/// Finalizes `hmac` and truncates it to [`AES_MAC_SIZE`] octets.
pub fn truncate_mac(hmac: Hmac<Sha1>) -> [u8; AES_MAC_SIZE] {
    let hmac = hmac.finalize().into_bytes();
    let mut mac = [0; AES_MAC_SIZE];
    mac.copy_from_slice(&hmac[..AES_MAC_SIZE]);
    mac
}
