# Changelog

## 0.5.0

- New errors `Error::PlanInactive` (`COFFREBOX_PLAN_INACTIVE`) and `Error::PlanLimit`
  (`COFFREBOX_PLAN_LIMIT`), read from the body of a `403`: the plan of the vault's owner is not active
  (`read_only`), or it reached its limit (`plan_limit`, which the server does not send to applications
  today). Both wipe the disk cache and the secrets in memory, as a revocation does. Until 0.4.0 these
  answers came as `Error::Revoked`. When the owner subscribes again, the next `get` or `refresh` reads
  the vault with the same credential.
- Every `401`, and any other `403`, is still `Error::Revoked`.
- Moves to `coffrebox-core` 0.4.0. The public `impl From<coffrebox_core::error::CoreError> for Error`
  now takes the 0.4 `CoreError`, so code that converts a 0.3 `CoreError` into `coffrebox::Error` must
  move to `coffrebox-core` 0.4 too.

## 0.4.0

- `Client::vault().await` (and `blocking::Client::vault()`) returns the `VaultInfo` of the vault
  this credential opens: `id` (lowercase hyphenated UUID) and `name`, decrypted from the vault
  itself, so the server never sees it. It refreshes like `get`, and works from the encrypted disk
  cache when the server is down. `coffre` 0.9.0 uses it to refuse `--vault` with another vault's
  name or ID when `COFFREBOX_TOKEN` is set. Nothing else changes.

## 0.3.1

- `Client::credential_validity().await` returns the `CredentialValidity` the server reported at
  the last token exchange: `expires_at` (when the application credential expires) and
  `retires_at` (set while a `coffre app rotate` window is open: the old credential stops working
  then), as RFC 3339 UTC strings. It is `None` before the first exchange and after the server
  refused the credential; both fields are `None` against a server older than this release, and
  `expires_at` is `None` for credentials created before expiry existed. The blocking client does
  not expose it.
- An expired credential, or a replaced one after its rotation window, is refused by the server
  (`401 app_expired` / `app_replaced`) and surfaces as `Error::Revoked` (`COFFREBOX_REVOKED`), like a
  revoked one. Nothing else changes; the token format is the same.

## 0.3.0

- Moves to `coffrebox-core` 0.3.0 (the whole-fingerprint check for people's clients). The public
  `impl From<coffrebox_core::error::CoreError> for Error` now takes the 0.3 `CoreError`, so code that
  converts a 0.2 `CoreError` into `coffrebox::Error` must move to `coffrebox-core` 0.3 too. Nothing
  else changes: `load`, `Client`, `get`, `all`, `file` and the error codes behave as in 0.2.0, and
  application credentials already carry the verified owner key.

## 0.2.0

- File items (certificates, keys, keystores saved with `coffre set --file`, up to 64 KiB):
  `Client::file(name)` returns their bytes as a `SecretSlice<u8>`, and `Client::file_names()` lists
  them. The same pair exists on `blocking::Client`. `get` and `all` are unchanged: a file item still
  comes as the standard base64 of its content, as in 0.1.0.
- New errors `Error::NotAFile` (`COFFREBOX_NOT_A_FILE`) and `Error::InvalidFile`
  (`COFFREBOX_INVALID_FILE`). These codes exist only in the Rust SDK for now.
- `SecretSlice` is re-exported next to `SecretString`.

## 0.1.0 (beta)

First public release.

- `coffrebox::load()` / `load_with(config)`: fill the process environment, fail closed, return the
  client. `ClientConfig::with_override_env` (default `false`).
- `coffrebox::blocking`: `load`, `load_with`, `connect` and `blocking::Client` for programs
  without tokio.
- `Watch`: background polling with `If-None-Match` (default off; `Watch::default_interval()` is 5
  minutes; minimum 30 seconds). Changes are reported by `on_change` and `subscribe()`; the
  environment is not rewritten after startup.
- `ClientConfig::new(url, token)` and `with_*` builders; the struct is `#[non_exhaustive]`.
- English error messages and `Error::code()` with the same codes as the npm SDK.
- Same encrypted on-disk cache format as `@brunosps00/coffrebox`.
