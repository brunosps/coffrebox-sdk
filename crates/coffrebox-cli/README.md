# coffrebox-cli

`coffre`, the command-line client for [Coffrebox](https://coffrebox.net/docs/en), a zero-knowledge
secrets vault: the server stores your secrets but can never read them.

- **`coffre run -- <command>`** runs any program (Python, Go, PHP, Java, Ruby, .NET, shell, CI
  steps) with your vault's secrets in its environment. No SDK and no `.env` file on disk.
- Manage vaults, secrets, application accesses and shared-vault members from the terminal. Your
  master password is typed here and never leaves your computer: only a key derived from it goes to
  the server.

> **Beta (0.x).** Not externally audited yet. The CLI supports English and Brazilian Portuguese.

## Install

```sh
curl -fsSL https://coffrebox.net/install.sh | sh
```

On Windows: `powershell -ExecutionPolicy Bypass -c "irm https://coffrebox.net/install.ps1 | iex"`.
The installer downloads the binary for your system from the latest
[GitHub release](https://github.com/brunosps/coffrebox-sdk/releases), checks the release owner's
SSH signature over `SHA256SUMS` and the checksum, and installs it to `~/.local/bin` without `sudo`.
Prebuilt binaries cover Linux (static, any distribution), macOS and Windows. Or build from source
(Rust 1.89+):

```sh
cargo install coffrebox-cli --locked
```

## Use

```sh
# On your computer, with your own account
coffre login                  # email, master password and authenticator app code
coffre init                   # pick a vault and the items this project uses: writes .coffrebox.toml
coffre run -- npm run dev     # the program gets those items as environment variables

# On a server or in CI: COFFREBOX_URL and COFFREBOX_TOKEN are in the environment
coffre run -- node server.js
```

`.coffrebox.toml` only holds names (`DATABASE_URL = "vault/item"`), never values, so it can be
committed. With `COFFREBOX_TOKEN` set, the CLI reads that access's vault and the token is **not** passed to
the program, which only receives the secrets. A `--vault` that is not the credential's vault stops
with exit code 3 before anything runs. On Linux and macOS the program replaces the CLI in
the same process, so it gets signals directly and its exit code is the CLI's exit code.

Full guide: <https://coffrebox.net/docs/en/cli>.

## Language and command names

Use `coffre --lang en --help` or `coffre --lang pt-BR --help`. Without `--lang`, the CLI reads
`LC_ALL`, then `LC_MESSAGES`, then `LANG`, skipping empty variables. Portuguese locales use pt-BR;
other locales, `C`, `POSIX`, and an environment with no nonempty locale use English.

```sh
coffre logout --all
coffre vault create "Payments API" --type personal
coffre account codes
coffre account check-codes
coffre account new-codes
coffre account change-authenticator --recovery-code CODE
coffre account rotate-secret
coffre account change-password
coffre vault trust "Payments API"
coffre member invite "Payments API" person@example.com --role viewer
coffre env --vault "Payments API" --format json --reveal
```

Every command accepts `--json`: stdout carries a single JSON document and errors come out as JSON on
stderr (`code`, `message`, `hint`, `docs`). Exit codes are stable and documented in the
[CLI guide](https://coffrebox.net/docs/en/cli#errors-and-exit-codes): 4 means no session, 7 not found,
9 server unavailable, 10 trust refused, 11 plan limit, 12 read-only vault, and so on. `coffre completions bash|zsh|fish|powershell`
prints a completion script.

Since 0.3.0 the old Portuguese names from 0.2.x are gone; see the [changelog](CHANGELOG.md).

`get` and `env` refuse plaintext output outside a terminal with exit code **77** unless you pass
`--reveal`. This includes `$(coffre get …)` and `eval "$(coffre env)"`. To give secrets to a program,
use `coffre run --vault <vault> -- <command>`. JSON and dotenv output keep their existing formats.

## License

MIT
