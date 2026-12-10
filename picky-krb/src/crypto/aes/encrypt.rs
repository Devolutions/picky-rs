use super::Aes;
use crate::crypto::KerberosCryptoResult;
use aes::cipher::{Block, BlockModeEncrypt, Key, KeyInit, KeyIvInit};
use cts::{CbcCs3, Encrypt};

/// Encrypt data in-place using CBC-CS3 with a zero IV.
///
/// `cts` 0.7 does not handle an input of exactly one block, so that case uses ECB,
/// which is equivalent to CBC with a zero IV for one block.
/// [RFC 3962 section 5](https://www.rfc-editor.org/rfc/rfc3962.html#section-5)
pub fn encrypt_cts<C: Aes>(key: &Key<C>, payload: &mut [u8]) -> KerberosCryptoResult<()> {
    if let Ok(block) = <&mut Block<C>>::try_from(&mut *payload) {
        encrypt_one_block_with_ecb_mode::<C>(key, block);
        return Ok(());
    }

    CbcCs3::<C>::new(key, &Block::<C>::default()).encrypt(payload)?;

    Ok(())
}

/// Encrypt a single block in-place using AES in ECB mode.
pub fn encrypt_one_block_with_ecb_mode<C: Aes>(key: &Key<C>, block: &mut Block<C>) {
    ecb::Encryptor::<C>::new(key).encrypt_block(block);
}
