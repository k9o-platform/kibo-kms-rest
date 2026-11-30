# Changelog

Starts at 0.3.0. Earlier versions aren't listed.

## 0.3.1 (2026-11-30)

- Added: `aead::siv_seal_raw` and `aead::siv_open_raw`, raw RFC 8452 AES-256-GCM-SIV with a caller-supplied nonce, the AAD as given, and no key commitment. They are behind the new non-default `raw-siv` feature. They are not `seal` and `open`, which pick their own nonce and commit the key to the AAD; use them only where a format fixes the nonce and the key is single-use.
- Changed: the expanded AES key schedule inside the GCM-SIV cipher is now wiped on drop (`aes` with its `zeroize` feature).

## 0.3.0 (2026-11-03)

- Changed: a keyring is now called a crypt. `valid_keyring` is now `valid_crypt`.
