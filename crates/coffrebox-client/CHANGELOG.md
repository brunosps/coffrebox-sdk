# Changelog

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
