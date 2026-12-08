# Changelog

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
