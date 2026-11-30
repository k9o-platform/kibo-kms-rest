//! `@k9o/kibo`'s `aead_siv_seal` / `aead_siv_open` exports against every RFC 8452
//! AES-256-GCM-SIV vector (Appendix C.2, plus the C.3 counter-wrap vectors), from
//! the fixture shared with `kibo-crypto-core` and `kibo-core-ffi`.
#![allow(missing_docs)]
#![allow(clippy::unwrap_used)]

use kibo_kms_rest_ffi::{aead_siv_open, aead_siv_seal};
use serde_json::Value;

const VECTORS: &str =
    include_str!("../../kibo-crypto-core/tests/vectors/rfc8452-aes256-gcm-siv.json");

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// (key, nonce, aad, plaintext, result) for all 26 vectors.
fn vectors() -> Vec<[Vec<u8>; 5]> {
    let v: Value = serde_json::from_str(VECTORS).unwrap();
    ["c2", "c3"]
        .iter()
        .flat_map(|s| v[*s].as_array().unwrap().clone())
        .map(|e| {
            let f = |k: &str| unhex(e[k].as_str().unwrap());
            [f("key"), f("nonce"), f("aad"), f("plaintext"), f("result")]
        })
        .collect()
}

#[test]
fn seal_and_open_reproduce_all_26_vectors() {
    let all = vectors();
    assert_eq!(all.len(), 26);
    for (i, [key, nonce, aad, pt, result]) in all.iter().enumerate() {
        assert_eq!(
            &aead_siv_seal(key, nonce, aad, pt).unwrap(),
            result,
            "seal {i}"
        );
        assert_eq!(
            &*aead_siv_open(key, nonce, aad, result).unwrap(),
            pt,
            "open {i}"
        );
    }
}

#[test]
fn errors_are_fixed_strings() {
    let [key, nonce, aad, _, result] = &vectors()[7];
    assert_eq!(
        aead_siv_seal(&key[..31], nonce, aad, b"x"),
        Err("aead_siv: key must be 32 bytes")
    );
    assert_eq!(
        aead_siv_seal(&[key.as_slice(), &[0]].concat(), nonce, aad, b"x"),
        Err("aead_siv: key must be 32 bytes")
    );
    assert_eq!(
        aead_siv_seal(key, &nonce[..11], aad, b"x"),
        Err("aead_siv: nonce must be 12 bytes")
    );
    assert_eq!(
        aead_siv_open(&key[..31], nonce, aad, result).err(),
        Some("aead_siv: key must be 32 bytes")
    );
    assert_eq!(
        aead_siv_open(key, &[nonce.as_slice(), &[0]].concat(), aad, result).err(),
        Some("aead_siv: nonce must be 12 bytes")
    );

    let mut tampered = result.clone();
    tampered[0] ^= 1;
    assert_eq!(
        aead_siv_open(key, nonce, aad, &tampered).err(),
        Some("aead_siv: open failed")
    );
    assert_eq!(
        aead_siv_open(key, nonce, b"other", result).err(),
        Some("aead_siv: open failed")
    );
    assert_eq!(
        aead_siv_open(key, nonce, aad, &result[..15]).err(),
        Some("aead_siv: open failed")
    );
}
