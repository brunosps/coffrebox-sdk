# Changelog

## 0.4.0

- New `exportar` module behind the new `export` feature (off by default): the vault export of `coffre export`
  (age with a passphrase, the `coffrebox-export` v1 JSON inside, and the RFC 4180 CSV) moved here from the CLI,
  so the web vault (through the WASM) and the CLI produce the same file. `documento` (export time in Unix
  seconds, written as RFC 3339 with seconds), `cifrar` (passphrase of at least 12 characters; scrypt work
  factor fixed at 18, so any age implementation opens the file), `conferir` (up to 256 MiB, header checks
  before the passphrase), `abrir` (work factor capped at 21), `csv` and the non-exhaustive `ErroExport`. The
  format does not change (`docs/CRYPTO.md` §7 in the repository).

## 0.3.1

- New `pin` module for the browser extension's PIN (`docs/CRYPTO.md` §5.7 in the repository):
  `pin_is_valid` (6 to 12 ASCII digits), `seal_with_pin(pin, user_id, plaintext)` and
  `open_with_pin(pin, user_id, envelope)`. The envelope is `cfb1.pin.`, with `Argon2id` (64 MiB,
  `t = 3`, `p = 1`, the master-password defaults) and `XChaCha20-Poly1305`, the `user_id` bound in
  the AAD. A wrong PIN, another `user_id` and a tampered envelope give the same `DecryptionFailed`.
- `kdf::derive_account_keys` now zeroes Argon2id's working memory (64 MiB) after each derivation;
  the `argon2` dependency gains its `zeroize` feature. Output is unchanged.

## 0.3.0

Trust anchor for people's clients (CLI, web vault, browser extension): a shared vault opens only after
the person types the owner's whole fingerprint. See `docs/CRYPTO.md` §5.6 in the repository.

- `trust::verify_vault_for_user` no longer trusts on first use. Without a `VaultPin` for a shared
  vault it returns the new `CoreError::TrustRequired { owner_user_id }` before opening the vault key;
  passing the owner's whole fingerprint as `accept_owner_fingerprint` opens it and pins the key
  (`AnchorSource::Reconfirmed`). Own vaults are unchanged.
- `AnchorSource::FirstUse` was removed.
- `CoreError::OwnerKeyChanged` now carries only `pinned`; the presented fingerprint never leaves the
  core.
- `keys::fingerprints_match` (also re-exported as `trust::fingerprints_match`) now requires the whole
  fingerprint (32 hexadecimal characters) on both sides, ignoring whitespace, hyphens and dashes,
  zero-width characters and case. `keys::verify_fingerprint_last4` was removed.

Pins created by earlier clients through silent first use stay valid.

## 0.2.0

- File items: `item::ItemPayload::new_file`, `bytes_do_arquivo` and `MAX_FILE_BYTES` (64 KiB), with
  `CoreError::FileTooLarge` and `CoreError::InvalidFileItem`.
