use super::{AES_BLOCK_SIZE, AES_MAC_SIZE, Aes, Confounder};
use crate::crypto::{DecryptWithoutChecksum, KerberosCryptoError, KerberosCryptoResult};
use aes::cipher::{Block, BlockModeDecrypt, Key, KeyInit, KeyIvInit};
use cts::{CbcCs3, Decrypt};
use hmac::{Hmac, Mac};
use sha1::Sha1;

/// The error for a message too short to hold a confounder and a checksum.
fn too_short(len: usize) -> KerberosCryptoError {
    KerberosCryptoError::CipherLength(len, AES_BLOCK_SIZE + AES_MAC_SIZE)
}

/// Splits `payload` into the ciphertext and the trailing checksum.
fn split_checksum(payload: &mut [u8]) -> KerberosCryptoResult<(&mut [u8], [u8; AES_MAC_SIZE])> {
    let len = payload.len();
    if len < AES_BLOCK_SIZE + AES_MAC_SIZE {
        return Err(too_short(len));
    }

    // (C1,H1) = ciphertext
    let (ciphertext, checksum) = payload
        .split_last_chunk_mut::<AES_MAC_SIZE>()
        .ok_or_else(|| too_short(len))?;

    Ok((ciphertext, *checksum))
}

/// [Ciphertext Stealing](https://www.rfc-editor.org/rfc/rfc3962.html#section-5)
/// Decrypt message using Kerberos 5 ciphertext stealing mode and verify message integrity.
///
/// `hasher` is an HMAC-SHA1 keyed with `Ki`; the decrypted confounder and plaintext are appended to
/// whatever it already holds before the checksum is compared.
pub fn decrypt_message<C: Aes>(
    ke_key: &Key<C>,
    mut hasher: Hmac<Sha1>,
    payload: &[u8],
) -> KerberosCryptoResult<Vec<u8>> {
    let mut payload = payload.to_vec();
    let (ciphertext, checksum) = split_checksum(&mut payload)?;

    // (P1, newIV) = D(Ke, C1, oldstate.ivec)
    decrypt_cts::<C>(ke_key, ciphertext)?;

    hasher.update(ciphertext);

    // if (H1 != HMAC(Ki, P1)[1..h])
    //
    // UNTESTED: the comparison must take constant time, because its timing would otherwise help an attacker forge
    // a checksum.
    // When changing this, check that the checksum is not compared with `==` or `!=`.
    hasher
        .verify_truncated_left(&checksum)
        .map_err(|_| KerberosCryptoError::IntegrityCheck)?;

    // [0..AES_BLOCK_SIZE] = the first block is a random confounder bytes.
    let (_, plaintext) = ciphertext
        .split_first_chunk::<AES_BLOCK_SIZE>()
        .ok_or_else(|| too_short(ciphertext.len() + AES_MAC_SIZE))?;

    Ok(plaintext.to_vec())
}

/// [Ciphertext Stealing](https://www.rfc-editor.org/rfc/rfc3962.html#section-5)
/// Decrypt message in place using Kerberos 5 ciphertext stealing mode without verifying the message integrity.
/// Additionally, returns the extracted confounder.
pub fn decrypt_message_no_checksum<'a, C: Aes>(
    key: &Key<C>,
    payload: &'a mut [u8],
) -> KerberosCryptoResult<(DecryptWithoutChecksum<'a>, Confounder)> {
    let (ciphertext, checksum) = split_checksum(payload)?;

    // (P1, newIV) = D(Ke, C1, oldstate.ivec)
    decrypt_cts::<C>(key, ciphertext)?;

    // [0..AES_BLOCK_SIZE] = the first block is a random confounder bytes.
    let ciphertext: &'a [u8] = ciphertext;
    let (confounder, plaintext) = ciphertext
        .split_first_chunk::<AES_BLOCK_SIZE>()
        .ok_or_else(|| too_short(ciphertext.len() + AES_MAC_SIZE))?;

    Ok((DecryptWithoutChecksum { plaintext, checksum }, *confounder))
}

/// Decrypt data in-place using CBC-CS3 with a zero IV.
///
/// A single block uses ECB; see [`super::encrypt::encrypt_cts`].
fn decrypt_cts<C: Aes>(key: &Key<C>, payload: &mut [u8]) -> KerberosCryptoResult<()> {
    if let Ok(block) = <&mut Block<C>>::try_from(&mut *payload) {
        ecb::Decryptor::<C>::new(key).decrypt_block(block);
        return Ok(());
    }

    CbcCs3::<C>::new(key, &Block::<C>::default()).decrypt(payload)?;

    Ok(())
}
