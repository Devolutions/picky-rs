use super::encrypt::encrypt_cts;
use super::hmac_sha1_96_aes::truncate_mac;
use super::key_derivation::{derive_ke_key, derive_ki_key};
use super::{AES_BLOCK_SIZE, Aes, Confounder};
use crate::crypto::{ChecksumSuite, CipherSuite, EncryptedMessage, KerberosCryptoResult};
use aes::cipher::Key;
use hmac::{Hmac, KeyInit, Mac};
use rand::rngs::SysRng;
use rand_core::TryRng as _;
use sha1::Sha1;
use std::num::NonZeroU32;
use zeroize::Zeroizing;

pub type Aes256CtsHmacSha196Enc = Encryptor<aes::Aes256>;
pub type Aes128CtsHmacSha196Enc = Encryptor<aes::Aes128>;

/// Encrypts one message.
///
/// The message is built from parts fed in order: [`Encryptor::encrypt_update`] adds a part that is
/// encrypted and covered by the checksum, [`Encryptor::checksum_update`] adds a part that is only
/// covered by the checksum. [`Encryptor::finalize`] returns `E(Ke, confounder | encrypted parts)`
/// and `HMAC(Ki, confounder | all parts)`.
///
/// CTS encrypts the last two blocks only once the whole plaintext is known, so the encrypted parts
/// are buffered until [`Encryptor::finalize`]. The buffer is zeroized when it is no longer needed.
#[derive(Clone)]
pub struct Encryptor<C: Aes> {
    ke_key: Key<C>,
    hmac: Hmac<Sha1>,
    /// `confounder | encrypted parts`.
    plaintext: Zeroizing<Vec<u8>>,
}

impl<C: Aes> Encryptor<C> {
    /// Creates an encryptor with a random confounder from the system random source.
    pub fn new(key: &Key<C>, key_usage: NonZeroU32) -> KerberosCryptoResult<Self> {
        let mut confounder = [0; AES_BLOCK_SIZE];
        SysRng.try_fill_bytes(&mut confounder)?;

        Ok(Self::with_confounder(key, key_usage, confounder))
    }

    pub(crate) fn with_confounder(key: &Key<C>, key_usage: NonZeroU32, confounder: Confounder) -> Self {
        let mut hmac = <Hmac<Sha1> as KeyInit>::new(&derive_ki_key::<C>(key, key_usage));
        hmac.update(&confounder);

        let mut plaintext = Zeroizing::new(Vec::new());
        append_zeroizing(&mut plaintext, &confounder);

        Self {
            ke_key: derive_ke_key::<C>(key, key_usage),
            hmac,
            plaintext,
        }
    }

    pub fn cipher_type(&self) -> CipherSuite {
        C::CIPHER_SUITE
    }

    pub fn checksum_type(&self) -> ChecksumSuite {
        C::CHECKSUM_SUITE
    }

    /// Adds a part that is covered by the checksum but not encrypted.
    pub fn checksum_update(&mut self, data: &[u8]) {
        self.hmac.update(data);
    }

    /// Adds a part that is encrypted and covered by the checksum.
    pub fn encrypt_update(&mut self, data: &[u8]) {
        self.hmac.update(data);
        append_zeroizing(&mut self.plaintext, data);
    }

    /// Encrypts `confounder | encrypted parts` and returns it with `HMAC(Ki, confounder | all parts)`.
    pub fn finalize(mut self) -> KerberosCryptoResult<EncryptedMessage> {
        // (C1, newIV) = E(Ke, conf | plaintext, oldstate.ivec)
        encrypt_cts::<C>(&self.ke_key, &mut self.plaintext)?;

        Ok(EncryptedMessage {
            // The buffer now holds the ciphertext, which needs no zeroizing.
            ciphertext: std::mem::take(&mut *self.plaintext),
            checksum: truncate_mac(self.hmac),
        })
    }

    /// Encrypts `payload` as the last part and returns `ciphertext | checksum`.
    pub fn encrypt(mut self, payload: &[u8]) -> KerberosCryptoResult<Vec<u8>> {
        self.encrypt_update(payload);
        let EncryptedMessage {
            mut ciphertext,
            checksum,
        } = self.finalize()?;

        // ciphertext = C1 | H1[1..h]
        ciphertext.extend_from_slice(&checksum);

        Ok(ciphertext)
    }
}

/// Appends `data` to `buffer`, zeroizing the old allocation when the buffer grows.
///
/// UNTESTED: plaintext must not stay in freed memory. `Vec::extend_from_slice` would reallocate
/// and free the old allocation without zeroizing it, so growth goes through a new `Zeroizing`
/// buffer instead. When changing this, check that every growth path drops the old buffer as
/// `Zeroizing`.
fn append_zeroizing(buffer: &mut Zeroizing<Vec<u8>>, data: &[u8]) {
    if buffer.capacity() - buffer.len() < data.len() {
        let capacity = (buffer.len() + data.len()).max(buffer.capacity() * 2);
        let mut grown = Zeroizing::new(Vec::with_capacity(capacity));
        grown.extend_from_slice(buffer);
        // The old buffer is zeroized when it is dropped here.
        *buffer = grown;
    }

    buffer.extend_from_slice(data);
}
