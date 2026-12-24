# Changelog

## 0.2.0

- New errors `PlanInactiveError` (`COFFREBOX_PLAN_INACTIVE`) and `PlanLimitError`
  (`COFFREBOX_PLAN_LIMIT`), read from the body of a `403`: the plan of the vault's owner is not active
  (`read_only`), or it reached its limit (`plan_limit`, which the server does not send to applications
  today). Both wipe the disk cache and the secrets in memory, as a revocation does. Until 0.1.0 these
  answers came as `RevokedError`. When the owner subscribes again, the next `get()` or `refresh()`
  reads the vault with the same credential.
- Every `401`, and any other `403`, is still `RevokedError`.

## 0.1.0 (beta)

First public release.

- `Coffrebox.load()`: explicit call that fills `process.env`, fails closed, and returns the client.
  Options `override` (default `false`) and `watch` (default off).
- `watch`: polling with `If-None-Match` (a `304` costs almost nothing). Default interval 5 minutes,
  minimum 30 seconds. Changes update the variables the SDK owns and call `onChange(names)`.
- `connect()` no longer polls in the background unless `watch` is set; `get()` still refreshes on
  demand after `ttlMs`.
- Errors carry a stable `code` (`COFFREBOX_*`) and English messages; new `ConfigError`.
- `offline` accepts `"use-cache"` and `"fail"`.
- The bundled WebAssembly only contains the application surface of the core.
