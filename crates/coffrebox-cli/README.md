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

Prebuilt binaries for Linux (static, any distribution), macOS and Windows, with a `SHA256SUMS`
file, are attached to each [GitHub release](https://github.com/brunosps/coffrebox-sdk/releases).
Or build from source (Rust 1.89+):

```sh
cargo install coffrebox-cli --locked
```

## Use

```sh
# On a server or in CI: COFFREBOX_URL and COFFREBOX_TOKEN are in the environment
coffre run -- node server.js

# On your computer, with your own account
coffre login --server https://coffrebox.net --email you@example.com
coffre run --vault "Payments API" -- npm run dev
```

With `COFFREBOX_TOKEN` set, the CLI reads that access's vault and the token is **not** passed to
the program, which only receives the secrets. On Linux and macOS the program replaces the CLI in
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

Version 0.2.x accepts the old Portuguese names as hidden aliases and warns on stderr. See the
[0.2.0 changelog](CHANGELOG.md) for the full rename table.

`get` and `env` refuse plaintext output outside a terminal with exit code **77** unless you pass
`--reveal`. This includes `$(coffre get …)` and `eval "$(coffre env)"`. To give secrets to a program,
use `coffre run --vault <vault> -- <command>`. JSON and dotenv output keep their existing formats.

## License

MIT
