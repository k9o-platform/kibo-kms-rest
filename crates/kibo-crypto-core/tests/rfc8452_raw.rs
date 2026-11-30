//! RFC 8452 known answers for the raw AES-256-GCM-SIV entry points
//! (`aead::siv_seal_raw` / `aead::siv_open_raw`), which the gateway WASM
//! (`kibo-core-ffi`) and the `@k9o/kibo` WASM (`kibo-kms-rest-ffi`) export as
//! `aead_siv_seal` / `aead_siv_open`.
//!
//! `tests/vectors/rfc8452-aes256-gcm-siv.json` holds every AEAD_AES_256_GCM_SIV
//! vector in RFC 8452 Appendix C.2 (24) and the AES-256 counter-wrap vectors in
//! C.3 (2), parsed from the RFC text with each byte count checked against the
//! RFC's own "(N bytes)" label. The same file pins the two WASM exports.
#![allow(missing_docs)]
#![allow(clippy::unwrap_used)]
#![allow(clippy::expect_used)]

use kibo_crypto_core::aead::{AeadError, siv_open_raw, siv_seal_raw};
use serde_json::Value;

/// `assert_eq!` against an error pattern (`AeadError` has no `PartialEq`).
macro_rules! assert_err {
    ($e:expr, $p:pat $(, $($m:tt)+)?) => {
        assert!(matches!($e, $p) $(, $($m)+)?)
    };
}

const VECTORS: &str = include_str!("vectors/rfc8452-aes256-gcm-siv.json");

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

struct Vector {
    key: [u8; 32],
    nonce: [u8; 12],
    aad: Vec<u8>,
    plaintext: Vec<u8>,
    result: Vec<u8>,
}

fn vectors() -> Vec<Vector> {
    let v: Value = serde_json::from_str(VECTORS).unwrap();
    let mut out = Vec::new();
    for section in ["c2", "c3"] {
        for e in v[section].as_array().unwrap() {
            let field = |k: &str| unhex(e[k].as_str().unwrap());
            out.push(Vector {
                key: field("key").try_into().unwrap(),
                nonce: field("nonce").try_into().unwrap(),
                aad: field("aad"),
                plaintext: field("plaintext"),
                result: field("result"),
            });
        }
    }
    out
}

#[test]
fn the_fixture_holds_all_26_aes256_vectors() {
    let v: Value = serde_json::from_str(VECTORS).unwrap();
    assert_eq!(v["c2"].as_array().unwrap().len(), 24);
    assert_eq!(v["c3"].as_array().unwrap().len(), 2);
    // C.2's first vector, read off the RFC text by hand.
    let first = &vectors()[0];
    assert!(first.plaintext.is_empty() && first.aad.is_empty());
    assert_eq!(first.result, unhex("07f5f4169bbf55a8400cd47ea6fd400f"));
}

#[test]
fn seal_reproduces_every_rfc8452_aes256_vector() {
    for (i, v) in vectors().iter().enumerate() {
        let got = siv_seal_raw(&v.key, &v.nonce, &v.aad, &v.plaintext).unwrap();
        assert_eq!(got, v.result, "vector {i}");
    }
}

#[test]
fn open_recovers_every_rfc8452_aes256_plaintext() {
    for (i, v) in vectors().iter().enumerate() {
        let got = siv_open_raw(&v.key, &v.nonce, &v.aad, &v.result).unwrap();
        assert_eq!(got, v.plaintext, "vector {i}");
    }
}

#[test]
fn open_refuses_any_change_to_tag_aad_nonce_or_key() {
    for (i, v) in vectors().iter().enumerate() {
        let mut tag = v.result.clone();
        *tag.last_mut().unwrap() ^= 0x01;
        assert_err!(
            siv_open_raw(&v.key, &v.nonce, &v.aad, &tag),
            Err(AeadError::OpenFailed),
            "tag {i}"
        );

        let mut aad = v.aad.clone();
        aad.push(0x00);
        assert_err!(
            siv_open_raw(&v.key, &v.nonce, &aad, &v.result),
            Err(AeadError::OpenFailed),
            "aad {i}"
        );

        let mut nonce = v.nonce;
        nonce[11] ^= 0x80;
        assert_err!(
            siv_open_raw(&v.key, &nonce, &v.aad, &v.result),
            Err(AeadError::OpenFailed),
            "nonce {i}"
        );

        let mut key = v.key;
        key[31] ^= 0x80;
        assert_err!(
            siv_open_raw(&key, &v.nonce, &v.aad, &v.result),
            Err(AeadError::OpenFailed),
            "key {i}"
        );
    }
}

#[test]
fn open_refuses_input_shorter_than_the_tag_without_panicking() {
    let v = &vectors()[0];
    for len in 0..16 {
        assert_err!(
            siv_open_raw(&v.key, &v.nonce, &v.aad, &v.result[..len]),
            Err(AeadError::OpenFailed),
            "len {len}"
        );
    }
}

#[test]
fn raw_entries_refuse_inputs_over_the_envelope_ceiling() {
    let key = [0u8; 32];
    let nonce = [0u8; 12];
    let big = vec![0u8; kibo_crypto_core::aead::MAX_ENVELOPE_SIZE + 1];
    assert_err!(
        siv_seal_raw(&key, &nonce, b"", &big),
        Err(AeadError::SealFailed)
    );
    assert_err!(
        siv_seal_raw(&key, &nonce, &big, b""),
        Err(AeadError::SealFailed)
    );
    assert_err!(
        siv_open_raw(&key, &nonce, b"", &big),
        Err(AeadError::OpenFailed)
    );
    assert_err!(
        siv_open_raw(&key, &nonce, &big, &[0u8; 16]),
        Err(AeadError::OpenFailed)
    );
}
