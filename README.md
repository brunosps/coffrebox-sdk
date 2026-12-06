# Coffrebox SDKs and CLI

Open-source part of [Coffrebox](https://coffrebox.net/docs/en), a zero-knowledge secrets vault:
the server stores your secrets but can never read them. Applications read their vault with an
access token; everything is verified and decrypted locally.

**Integration guide:** <https://coffrebox.net/docs/en> (Portuguese: <https://coffrebox.net/docs>).

> **Beta (0.x).** Not externally audited yet. The API and the on-disk formats may still change
> before 1.0.

| Package | Where | What |
|---|---|---|
| [`@brunosps00/coffrebox`](packages/sdk-ts) | [release tarball](packages/sdk-ts#install) (`npm install <url>`; not on the npm registry) | Node.js 20+ SDK: `await Coffrebox.load()` fills `process.env`. |
| [`coffrebox`](crates/coffrebox-client) | crates.io | Rust SDK (async and blocking). |
| [`coffrebox-cli`](crates/coffrebox-cli) | [one-line installer](#install-the-cli), [releases](https://github.com/brunosps/coffrebox-sdk/releases), crates.io | The `coffre` CLI: `coffre run -- <command>` for any language, and vault management. |
| [`coffrebox-core`](crates/coffrebox-core) | crates.io | Cryptography and formats shared by the SDKs and the CLI. |
| [`coffrebox-wasm`](crates/coffrebox-wasm) | — | WebAssembly bindings bundled inside the npm package. |

Both SDKs read and write the same encrypted cache format, verify the same signatures and refuse
rollbacks the same way: the crypto exists once, in Rust, and the npm package runs it as
WebAssembly.

## Install the CLI

```sh
# Linux and macOS
curl -fsSL https://coffrebox.net/install.sh | sh
```

```powershell
# Windows (PowerShell)
powershell -ExecutionPolicy Bypass -c "irm https://coffrebox.net/install.ps1 | iex"
```

The installer ([install.sh](install.sh), [install.ps1](install.ps1)) downloads the `coffre` binary
for your system from the [releases](https://github.com/brunosps/coffrebox-sdk/releases), checks the
release owner's SSH signature over `SHA256SUMS` and then the checksum, and installs it in
`~/.local/bin` (Windows: `%LOCALAPPDATA%\Programs\coffrebox`) without `sudo`. If any check fails,
nothing is installed. It needs OpenSSH 8.1 or newer (`ssh-keygen -Y`), which Windows 10 does not
ship; there, check by hand (below) or build from source:

```sh
cargo install coffrebox-cli --locked
```

### Verify a release by hand

Releases are signed with an SSH key that never touches GitHub, so a stolen GitHub account alone
cannot publish a file that passes this check. Save this line as `allowed_signers`:

```text
releases@coffrebox.net namespaces="coffrebox-release" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICxfBIYFs5PDtqMqD4oaoRkz11ZN8yND8Z/S50i+3uYn
```

Its fingerprint is `SHA256:Q9Q2pDGoMY0UGxCI6wh6OtR4RhVhBuXhhkZ8HvVxAJY`. The same line is published
outside GitHub, at <https://coffrebox.net/docs/en/security#signed-releases>: check that both match.
Then, in the folder with the files downloaded from the release:

```sh
ssh-keygen -Y verify -f allowed_signers -I releases@coffrebox.net -n coffrebox-release \
  -s SHA256SUMS.sig < SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS        # macOS: shasum -a 256 -c --ignore-missing SHA256SUMS
gh attestation verify <file> -R brunosps/coffrebox-sdk \
  --signer-workflow brunosps/coffrebox-sdk/.github/workflows/release.yml
```

The first prints `Good "coffrebox-release" signature for releases@coffrebox.net`. Releases before
`cli-v0.4.0` are not signed: check them with `SHA256SUMS` and the attestation only.

## Quickstart

```js
// Node.js: npm install https://github.com/brunosps/coffrebox-sdk/releases/download/sdk-ts-v0.1.0/brunosps00-coffrebox-0.1.0.tgz
import { Coffrebox } from "@brunosps00/coffrebox";
const vault = await Coffrebox.load(); // COFFREBOX_URL + COFFREBOX_TOKEN
```

```rust
// Rust
let vault = coffrebox::blocking::load()?; // first thing in main
```

```sh
# Any language
coffre run -- python app.py
```

## Building from source

```sh
cargo test --workspace
cargo build --release -p coffrebox-cli   # target/release/coffre

# npm package (needs wasm-pack)
cd packages/sdk-ts
npm ci
npm run build:wasm
npm run build
npm test
```

## Security

The cryptographic design and the threat model — what Coffrebox protects against and what it
does not — are specified in [docs/CRYPTO.md](docs/CRYPTO.md).

Please report vulnerabilities privately through GitHub security advisories on this repository
rather than in public issues.

## License

MIT
