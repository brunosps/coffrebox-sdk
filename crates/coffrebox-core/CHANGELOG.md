# Changelog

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
