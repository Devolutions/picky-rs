pub mod aes;
mod checksum;
mod cipher;
pub mod diffie_hellman;
pub(crate) mod nfold;
mod prf;
pub(crate) mod utils;

use crate::crypto::aes::{
    AES_MAC_SIZE, Aes128CtsHmacSha196Dec, Aes128CtsHmacSha196Enc, Aes256CtsHmacSha196Dec, Aes256CtsHmacSha196Enc,
    ChecksumKey, Hasher, Kc, derive_key_from_password,
};
use ::aes::{Aes128, Aes256};
pub use checksum::ChecksumSuite;
pub use cipher::CipherSuite;
use thiserror::Error;

pub type KerberosCryptoResult<T> = Result<T, KerberosCryptoError>;

/// <https://www.rfc-editor.org/rfc/rfc3962.html#section-4>
/// the 8-octet ASCII string "kerberos"
pub const KERBEROS: &[u8; 8] = b"kerberos";

#[derive(Error, Debug)]
pub enum KerberosCryptoError {
    #[error("invalid cipher length: {0}. Expected at least: {1}")]
    CipherLength(usize, usize),
    #[error("invalid algorithm identifier: {0}")]
    AlgorithmIdentifier(usize),
    #[error("invalid algorithm identifier: {0:?}")]
    AlgorithmIdentifierData(Vec<u8>),
    #[error("bad integrity: calculated hmac is different than provided")]
    IntegrityCheck,
    #[error("invalid key length: {0}")]
    KeyLength(usize),
    #[error("cipher error: {0}")]
    CipherError(String),
    #[error("message is smaller than cipher's block size")]
    MessageSmallerThanCipherBlock,
    #[error("invalid seed bit len: {0}")]
    SeedBitLen(String),
    #[error(transparent)]
    RandError(#[from] rand::rngs::SysError),
}

impl From<cts::Error> for KerberosCryptoError {
    fn from(_: cts::Error) -> Self {
        Self::MessageSmallerThanCipherBlock
    }
}

/// An encrypted message with its checksum.
#[derive(Debug, Clone)]
pub struct EncryptedMessage {
    /// `E(Ke, confounder | encrypted parts)`, as long as the confounder and the encrypted parts.
    pub ciphertext: Vec<u8>,
    pub checksum: [u8; AES_MAC_SIZE],
}

/// A message decrypted in place whose checksum is not verified yet.
#[derive(Debug)]
pub struct DecryptWithoutChecksum<'a> {
    pub plaintext: &'a [u8],
    pub checksum: [u8; AES_MAC_SIZE],
}

/// Key generation for an AES cipher suite.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AesKeyGen {
    Aes128,
    Aes256,
}

impl AesKeyGen {
    pub fn key_size(&self) -> usize {
        match self {
            Self::Aes128 => 16,
            Self::Aes256 => 32,
        }
    }

    pub fn seed_bit_len(&self) -> usize {
        match self {
            Self::Aes128 => 128,
            Self::Aes256 => 256,
        }
    }

    pub fn generate_key_from_password(&self, password: &[u8], salt: &[u8]) -> Vec<u8> {
        match self {
            Self::Aes128 => derive_key_from_password::<Aes128, _, _>(password, salt).to_vec(),
            Self::Aes256 => derive_key_from_password::<Aes256, _, _>(password, salt).to_vec(),
        }
    }

    /// For AES, random-to-key is the identity function.
    pub fn random_to_key(&self, key: Vec<u8>) -> Vec<u8> {
        key
    }
}

#[derive(Clone)]
pub enum AesCtsHmacSha196Enc {
    Aes128(Aes128CtsHmacSha196Enc),
    Aes256(Aes256CtsHmacSha196Enc),
}

impl AesCtsHmacSha196Enc {
    pub fn cipher_type(&self) -> CipherSuite {
        match self {
            Self::Aes128(encryptor) => encryptor.cipher_type(),
            Self::Aes256(encryptor) => encryptor.cipher_type(),
        }
    }

    pub fn checksum_type(&self) -> ChecksumSuite {
        match self {
            Self::Aes128(encryptor) => encryptor.checksum_type(),
            Self::Aes256(encryptor) => encryptor.checksum_type(),
        }
    }

    /// Adds a part that is covered by the checksum but not encrypted.
    pub fn checksum_update(&mut self, data: &[u8]) {
        match self {
            Self::Aes128(encryptor) => encryptor.checksum_update(data),
            Self::Aes256(encryptor) => encryptor.checksum_update(data),
        }
    }

    /// Adds a part that is encrypted and covered by the checksum.
    pub fn encrypt_update(&mut self, data: &[u8]) {
        match self {
            Self::Aes128(encryptor) => encryptor.encrypt_update(data),
            Self::Aes256(encryptor) => encryptor.encrypt_update(data),
        }
    }

    /// Encrypts `confounder | encrypted parts` and returns it with `HMAC(Ki, confounder | all parts)`.
    pub fn finalize(self) -> KerberosCryptoResult<EncryptedMessage> {
        match self {
            Self::Aes128(encryptor) => encryptor.finalize(),
            Self::Aes256(encryptor) => encryptor.finalize(),
        }
    }

    /// Encrypts `payload` as the last part and returns `ciphertext | checksum`.
    pub fn encrypt(self, payload: &[u8]) -> KerberosCryptoResult<Vec<u8>> {
        match self {
            Self::Aes128(encryptor) => encryptor.encrypt(payload),
            Self::Aes256(encryptor) => encryptor.encrypt(payload),
        }
    }
}

#[derive(Clone)]
pub enum AesCtsHmacSha196Dec {
    Aes128(Aes128CtsHmacSha196Dec),
    Aes256(Aes256CtsHmacSha196Dec),
}

impl AesCtsHmacSha196Dec {
    pub fn cipher_type(&self) -> CipherSuite {
        match self {
            Self::Aes128(decryptor) => decryptor.cipher_type(),
            Self::Aes256(decryptor) => decryptor.cipher_type(),
        }
    }

    pub fn checksum_type(&self) -> ChecksumSuite {
        match self {
            Self::Aes128(decryptor) => decryptor.checksum_type(),
            Self::Aes256(decryptor) => decryptor.checksum_type(),
        }
    }

    pub fn checksum_update(&mut self, payload: &[u8]) {
        match self {
            Self::Aes128(decryptor) => decryptor.checksum_update(payload),
            Self::Aes256(decryptor) => decryptor.checksum_update(payload),
        }
    }

    pub fn checksum_finalize(self) -> [u8; AES_MAC_SIZE] {
        match self {
            Self::Aes128(decryptor) => decryptor.checksum_finalize(),
            Self::Aes256(decryptor) => decryptor.checksum_finalize(),
        }
    }

    /// Decrypts `payload`, verifies its checksum and returns the plaintext.
    pub fn decrypt(self, payload: &[u8]) -> KerberosCryptoResult<Vec<u8>> {
        match self {
            Self::Aes128(decryptor) => decryptor.decrypt(payload),
            Self::Aes256(decryptor) => decryptor.decrypt(payload),
        }
    }

    /// Decrypts `payload` in place without verifying its checksum.
    pub fn decrypt_no_checksum<'a>(
        &mut self,
        payload: &'a mut [u8],
    ) -> KerberosCryptoResult<DecryptWithoutChecksum<'a>> {
        match self {
            Self::Aes128(decryptor) => decryptor.decrypt_no_checksum(payload),
            Self::Aes256(decryptor) => decryptor.decrypt_no_checksum(payload),
        }
    }
}

/// Computes HMAC-SHA1-96 with the key `K`; see [`Hasher`].
#[derive(Clone)]
pub enum HmacSha196Aes<K: ChecksumKey = Kc> {
    Aes128(Hasher<Aes128, K>),
    Aes256(Hasher<Aes256, K>),
}

impl<K: ChecksumKey> HmacSha196Aes<K> {
    pub fn checksum_type(&self) -> ChecksumSuite {
        match self {
            Self::Aes128(hasher) => hasher.checksum_type(),
            Self::Aes256(hasher) => hasher.checksum_type(),
        }
    }

    pub fn checksum(&self, payload: &[u8]) -> [u8; AES_MAC_SIZE] {
        match self {
            Self::Aes128(hasher) => hasher.checksum(payload),
            Self::Aes256(hasher) => hasher.checksum(payload),
        }
    }
}
