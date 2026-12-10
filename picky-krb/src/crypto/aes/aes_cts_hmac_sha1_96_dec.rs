use super::decrypt::{decrypt_message, decrypt_message_no_checksum};
use super::hmac_sha1_96_aes::truncate_mac;
use super::key_derivation::{derive_ke_key, derive_ki_key};
use super::{AES_MAC_SIZE, Aes};
use crate::crypto::{ChecksumSuite, CipherSuite, DecryptWithoutChecksum, KerberosCryptoResult};
use aes::cipher::Key;
use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;
use std::num::NonZeroU32;

pub type Aes256CtsHmacSha196Dec = Decryptor<aes::Aes256>;
pub type Aes128CtsHmacSha196Dec = Decryptor<aes::Aes128>;

/// Decrypts one message.
#[derive(Clone)]
pub struct Decryptor<C: Aes> {
    ke_key: Key<C>,
    hmac: Hmac<Sha1>,
}

impl<C: Aes> Decryptor<C> {
    pub fn new(key: &Key<C>, key_usage: NonZeroU32) -> Self {
        Self {
            ke_key: derive_ke_key::<C>(key, key_usage),
            hmac: <Hmac<Sha1> as KeyInit>::new(&derive_ki_key::<C>(key, key_usage)),
        }
    }

    pub fn cipher_type(&self) -> CipherSuite {
        C::CIPHER_SUITE
    }

    pub fn checksum_type(&self) -> ChecksumSuite {
        C::CHECKSUM_SUITE
    }

    pub fn checksum_update(&mut self, payload: &[u8]) {
        self.hmac.update(payload);
    }

    /// Decrypts `payload`, verifies `HMAC(Ki, confounder | plaintext)` and returns the plaintext.
    pub fn decrypt(self, payload: &[u8]) -> KerberosCryptoResult<Vec<u8>> {
        decrypt_message::<C>(&self.ke_key, self.hmac, payload)
    }

    /// Decrypts `payload` in place without verifying the checksum.
    ///
    /// The confounder is fed into the checksum; feed the data the checksum covers with
    /// [`Decryptor::checksum_update`] and compare [`Decryptor::checksum_finalize`] with the returned checksum
    /// in constant time.
    pub fn decrypt_no_checksum<'a>(
        &mut self,
        payload: &'a mut [u8],
    ) -> KerberosCryptoResult<DecryptWithoutChecksum<'a>> {
        let (decrypted, confounder) = decrypt_message_no_checksum::<C>(&self.ke_key, payload)?;
        self.hmac.update(&confounder);

        Ok(decrypted)
    }

    pub fn checksum_finalize(self) -> [u8; AES_MAC_SIZE] {
        truncate_mac(self.hmac)
    }
}
