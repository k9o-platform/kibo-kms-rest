# Changelog

Starts at 2.15.0. Earlier versions aren't listed.

## 2.16.7 (2026-11-30)

- Changed: builds on kibo-crypto-core 0.3.1. Nothing else in this crate changed.

## 2.16.6 (2026-11-27)

- Changed: a KMS or Transit provider whose address is configurable (`VaultTransitRest`, `AzureKeyVaultRest`, `AzureRsaWrapRest`) refuses a plain `http` address unless its host is loopback (`localhost`, 127.0.0.0/8 or `::1`, read from the parsed URL). The refusal comes at the first call, before any credential is attached; the constructors are unchanged. AWS and Cloud KMS endpoints are fixed `https` hosts.
- Changed: KMS and Transit calls follow at most 3 redirects, and never one to plain `http` unless the target host is loopback. A redirect to another `https` host is still followed with its headers and body, so a Vault standby's 307 to the active node keeps working. 301 and 302 turn a POST into a GET, and 303 into a GET without the body, as before.
- Changed: in wasm, KMS and Transit calls go through the host's `fetch` with `redirect: "manual"`, and the crate follows each redirect itself under the same rules. A browser hides a redirect's target from `manual`, so in a browser a KMS redirect is now refused. React Native's `fetch` follows redirects itself whatever is asked; there, a reply that ended on plain `http` off loopback is refused unread.
- Changed: no federation exchange follows a redirect, on any target. In wasm each exchange is sent with the host's `fetch` and `redirect: "error"`. A reply that shows a redirect is refused and its credential never used, whatever client the caller passes.

## 2.16.5 (2026-11-05)

No code changes. Released alongside `kibo-kms-rest-ffi` 0.4.5.

## 2.16.4 (2026-11-05)

No code changes. Released alongside `kibo-kms-rest-ffi` 0.4.4.

## 2.16.3 (2026-11-04)

- Fixed: signing an AWS KMS request panicked on `wasm32-unknown-unknown`, because it read `SystemTime::now`. It now reads JavaScript's clock on that target.
- Changed: HashiCorp Vault can use the platform's federated token. For that token, a Vault token lease over 900 seconds or of 0 is refused, and the login goes over https only.

## 2.16.2 (2026-11-03)

- Fixed: every Cloud KMS open failed to parse the response, because the provider required `verifiedCiphertextCrc32c`, which a real Decrypt response doesn't carry. The returned plaintext is still checked against its CRC32C.

## 2.16.1 (2026-11-03)

- Fixed: Cloud KMS seals failed on real responses. Requests now send padded standard base64, and responses are read in either base64 alphabet, with or without padding. The CRC32C check still runs on the decoded bytes.

## 2.16.0 (2026-11-03)

- Changed: on Azure, the key's host now chooses the path, before any token or call. `*.vault.azure.net` wraps by RSA-OAEP-256 through Key Vault, and `*.managedhsm.azure.net` uses AES. Any other host is refused.
- Removed: the Azure key host suffix setting.

## 2.15.0 (2026-11-03)

- Changed: a keyring is now called a crypt.
- Added: the credential exchange is reachable from the language bindings.
