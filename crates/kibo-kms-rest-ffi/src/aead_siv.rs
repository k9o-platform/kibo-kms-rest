//! Raw RFC 8452 AES-256-GCM-SIV for the audit change journal v2 opener in the JS
//! SDK (exported to WASM as `aead_siv_seal` / `aead_siv_open`).
//!
//! Caller-supplied nonce, AAD unchanged, no key commitment; the sealed form is
//! `ciphertext || 16-byte tag`. A thin shim over
//! `kibo_crypto_core::aead::siv_seal_raw` / `siv_open_raw` (pinned
//! `aes-gcm-siv =0.11.1`), the same cipher `kibo-core-ffi` exports to the gateway,
//! with the same fixed error strings. Errors never carry key or value bytes.

use kibo_crypto_core::aead::{self, AES_256_KEY_SIZE, GCM_NONCE_SIZE};
use zeroize::Zeroizing;

/// Seal. Returns `ciphertext || tag`.
///
/// # Errors
/// `aead_siv: key must be 32 bytes`, `aead_siv: nonce must be 12 bytes`,
/// `aead_siv: seal failed`.
pub fn aead_siv_seal(
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, &'static str> {
    let (key, nonce) = key_and_nonce(key, nonce)?;
    aead::siv_seal_raw(key, nonce, aad, plaintext).map_err(|_| "aead_siv: seal failed")
}

/// Open. The plaintext comes back in a [`Zeroizing`] buffer.
///
/// # Errors
/// `aead_siv: key must be 32 bytes`, `aead_siv: nonce must be 12 bytes`,
/// `aead_siv: open failed` (wrong key, nonce or AAD, tampered, short, or
/// oversized; never distinguished).
pub fn aead_siv_open(
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    let (key, nonce) = key_and_nonce(key, nonce)?;
    aead::siv_open_raw(key, nonce, aad, ciphertext)
        .map(Zeroizing::new)
        .map_err(|_| "aead_siv: open failed")
}

/// Borrow the key and nonce as fixed-size arrays without copying the key.
fn key_and_nonce<'a>(
    key: &'a [u8],
    nonce: &'a [u8],
) -> Result<(&'a [u8; AES_256_KEY_SIZE], &'a [u8; GCM_NONCE_SIZE]), &'static str> {
    let key =
        <&[u8; AES_256_KEY_SIZE]>::try_from(key).map_err(|_| "aead_siv: key must be 32 bytes")?;
    let nonce =
        <&[u8; GCM_NONCE_SIZE]>::try_from(nonce).map_err(|_| "aead_siv: nonce must be 12 bytes")?;
    Ok((key, nonce))
}
