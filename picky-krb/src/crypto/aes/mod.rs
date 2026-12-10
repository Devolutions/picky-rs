pub(crate) mod aes_cts_hmac_sha1_96_dec;
pub(crate) mod aes_cts_hmac_sha1_96_enc;
pub(crate) mod decrypt;
pub(crate) mod encrypt;
pub(crate) mod hmac_sha1_96_aes;
pub(crate) mod key_derivation;

use crate::crypto::{ChecksumSuite, CipherSuite};
use aes::cipher::{BlockCipherDecrypt, BlockCipherEncrypt, BlockSizeUser, KeyInit};
use aes::{Aes128, Aes256};

pub use aes_cts_hmac_sha1_96_dec::{Aes128CtsHmacSha196Dec, Aes256CtsHmacSha196Dec};
pub use aes_cts_hmac_sha1_96_enc::{Aes128CtsHmacSha196Enc, Aes256CtsHmacSha196Enc};
pub use hmac_sha1_96_aes::{
    Hasher, HmacSha196Aes128, HmacSha196Aes128Ki, HmacSha196Aes256, HmacSha196Aes256Ki, aes_hmac_sha1,
};
pub use key_derivation::{ChecksumKey, Kc, Ki, derive_key, derive_key_from_password};

/// [Kerberos Algorithm Profile Parameters](https://www.rfc-editor.org/rfc/rfc3962.html#section-6)
/// cipher block size 16 octets
pub const AES_BLOCK_SIZE: usize = 16;
/// [Kerberos Algorithm Profile Parameters](https://www.rfc-editor.org/rfc/rfc3962.html#section-6)
/// HMAC output size = 12 octets
pub const AES_MAC_SIZE: usize = 12;

pub type Confounder = [u8; AES_BLOCK_SIZE];

pub trait Aes: BlockCipherEncrypt + BlockCipherDecrypt + KeyInit + BlockSizeUser {
    const CIPHER_SUITE: CipherSuite;
    const CHECKSUM_SUITE: ChecksumSuite;
}

impl Aes for Aes128 {
    const CIPHER_SUITE: CipherSuite = CipherSuite::Aes128CtsHmacSha196;
    const CHECKSUM_SUITE: ChecksumSuite = ChecksumSuite::HmacSha196Aes128;
}

impl Aes for Aes256 {
    const CIPHER_SUITE: CipherSuite = CipherSuite::Aes256CtsHmacSha196;
    const CHECKSUM_SUITE: ChecksumSuite = ChecksumSuite::HmacSha196Aes256;
}

#[cfg(test)]
mod tests;
