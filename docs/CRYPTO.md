# Cryptographic Specification and Threat Model (`CRYPTO.md`)

> **Status:** normative contract (v1). Every implementation — `coffrebox-core`, `coffrebox-wasm`,
> the Rust SDK (`coffrebox`), the npm SDK (`@brunosps00/coffrebox`), and the Coffrebox server and
> person-facing clients (CLI and web vault) — **must** follow exactly the formats, derivation
> domains and invariants described here.
>
> The server and the person-facing clients are not part of this repository. They are described
> here because the SDKs verify what they produce.

---

## 1. Non-negotiable rules

1. **No home-made cryptography.** Only standard primitives from maintained crates:
   - `hpke` (RFC 9180)
   - `chacha20poly1305` (`XChaCha20Poly1305` for symmetric AEAD; `ChaCha20Poly1305` inside the
     HPKE suite)
   - `ed25519-dalek` (Ed25519 signatures, verified with `verify_strict`)
   - `x25519-dalek` (Diffie-Hellman key agreement over Curve25519)
   - `argon2` (`Argon2id`, version `0x13`)
   - `hkdf` and `sha2` (`Hkdf<Sha256>`, `Sha256`)
   - `getrandom` (the operating system CSPRNG, and `crypto.getRandomValues` on `wasm32`)
   - `zeroize` (`Zeroize` and `ZeroizeOnDrop` on every key, seed, password and decrypted buffer)
   - `subtle` (`ConstantTimeEq` for constant-time comparison)
2. **The cryptography exists once, in Rust (`coffrebox-core`).** The browser and the TypeScript
   SDK run the same code compiled to WebAssembly (`coffrebox-wasm`). TypeScript never
   reimplements primitives or envelope parsers.
3. **Explicit versioning everywhere.** Every text envelope starts with the prefix `cfb1.` (or
   `cfb1_app_` / `cfb1_at_` / `cfb1_ust_` for credentials), and every encrypted or signed JSON
   structure carries `"v": 1`.
4. **Secrets stay out of logs, errors and `Debug`.** No type that holds a master password, account
   secret, authenticator secret or code, recovery code, private key, vault key, token or item
   value may implement `Display` with the real content, and its `Debug` must print
   `"[REDACTED]"`.

---

## 2. Threat model

Coffrebox is a **zero-knowledge** vault. This section states plainly what the system guarantees
and where its guarantees end.

The language preference (`users.locale` and, in the browser, the `coffrebox_lang` cookie) is plaintext account data, visible to the server. It is not a secret and is not part of vault encryption.

### 2.1 What Coffrebox PROTECTS against

| Attack | How Coffrebox protects |
|---|---|
| **Compromised server (disk, memory or internal traffic read)** | The server never receives the master password, the private keys of people or applications, vault keys (VK) in clear, vault names, item names or secret values. Everything arrives and stays end-to-end encrypted. What the server keeps that helps an attacker is each account's secret, used to check the password (§4.1); see the "whole server compromised" limit in §2.2. |
| **Database stolen without the server keys (`pg_dump`, leaked backup, disk snapshot, SQL injection)** | An attacker with the full dump **cannot test password guesses offline**: the verifier is `Argon2id(HMAC(account_secret, auth_key))`, and the keyset sits inside an envelope keyed by the same secret, which only opens with the server's account key (kept outside the database and its backups). Authenticator secrets are sealed with a separate server key, and recovery codes only exist as HMACs. See §4.1 and §4.5. |
| **Leaked master password (phishing, reuse, shoulder surfing)** | The authenticator app is mandatory: without its code (or a single-use recovery code) the right password neither opens a session nor returns the keyset. |
| **Malicious server moving items between places or versions** | Every XChaCha20-Poly1305 ciphertext binds `vault_id`, `item_id`, `item_version` and `key_version` in the **AAD**. Moving a ciphertext to another item, vault or version breaks the Poly1305 tag. |
| **Malicious server injecting, hiding or rolling back items (CLI and SDKs)** | Every write produces a **canonical manifest** with a monotonic `revision`, the `key_version` and the `SHA-256` of each encrypted item, signed with Ed25519 by an authorized member. The SDKs, the CLI and the web vault refuse any item outside the signed manifest. The SDKs refuse a `revision` lower than the one already stored in the local cache; the CLI and the web vault keep, per vault, the highest `revision`, `roster_version` and `key_version` seen (including their own writes) and refuse lower values (*rollback* protection, §5.6). |
| **Malicious server swapping the VK envelope for one keyed by the attacker** | The HPKE envelope of the VK comes with an Ed25519 signature from whoever granted the access, checked against an anchor that **never comes from the server**: the `owner_sign_pk` embedded in the application token, the person's own key (own vault) or the owner's key pinned after the person typed the owner's whole fingerprint (shared vault). See §5.6. |
| **Malicious server presenting another owner or swapping a vault owner's key** | On a device without state, a shared vault stays locked until the person types the owner's **whole** fingerprint, received through another channel. The CLI, the web vault and the extension keep, per `vault_id`, the verified key and refuse any change until the person types the new whole fingerprint. See §5.6. |
| **Authorization bug in the API between applications** | Isolation between applications is **cryptographic**, not only logical: the VK of vault B is sealed with HPKE only to the public keys of that vault's members and applications. Even if a server bug handed vault B's snapshot to application A, application A has no X25519 private key able to open the envelope. |

### 2.2 What Coffrebox does NOT protect against

| Explicit limit | Real consequence and operational mitigation |
|---|---|
| **Compromised server against people using the web vault in a browser** | An attacker who controls the server can tamper with the HTML, JavaScript or WASM delivered to the browser and capture the master password (and the authenticator code) the moment the person signs in to the web vault. Strict CSP and SRI headers protect against ordinary XSS, but **not** against a hostile server that controls its own HTML. For operations that must not trust the server operator, use the locally installed CLI and SDKs. |
| **Compromised application host** | If the machine running a consuming application is compromised, the attacker reads that application's `COFFREBOX_TOKEN` (and its running memory) and gets read access **to that application's vault only** — no other vault and no person's account. **Mandatory operational rule:** never host the Coffrebox server on the same machine as the applications that consume secrets, and always use one vault per application. |
| **Compromised person device while unlocked** | Local malware with access to the process memory, the terminal or the unlocked operating-system keychain can read the secrets accessed on that machine. |
| **Metadata visible to the server** | The server knows: account and invite e-mails, which accounts and `app_id`s belong to each `vault_id` and with which role (`owner`, `admin`, `editor`, `viewer`), the number and approximate size of encrypted items, access frequency and times, and the IPs recorded in the audit log. *(Vault names and item names are **not** visible metadata: they are always encrypted.)* |
| **Whole server compromised (database and server keys together)** | With the database and the server's account key together, the attacker opens each account's secret and can try to guess **weak** master passwords offline, against the client-side Argon2id (64 MiB, t=3). Until 2026-11-18 a 128-bit Secret Key prevented this even in that scenario; it was removed for usability (people no longer keep any code). Mitigation: a strong master-password policy in the client (§4.4), heavy Argon2id, and the server key stored outside the database and its backups. |
| **Lost master password** | There is no recovery through the server. Without the master password, the account's private keysets are unrecoverable; that person's individual vaults are lost for good, and shared vaults can only be recovered if another member with access shares them again with a new account. |
| **Lost phone with the authenticator app** | The person signs in with a printed recovery code (single use). Without them, the server administrator removes the authenticator with a host-only admin command and the person enrolls another one on the next sign-in. Whoever administers the host can therefore turn off the second factor of any account; the master password is still required. |

---

## 3. Encoding conventions and primitives

- **Base64url (`b64url`):** RFC 4648 §5, URL-safe alphabet (`A-Za-z0-9-_`), **no padding
  (`=`)**. Decoding rejects characters outside the alphabet, superfluous padding and non-zero
  trailing bits (canonical encoding).
- **UUID in binary concatenations (`uuid_16B`):** the raw 16 big-endian bytes of the RFC 9562 UUID
  (not the 36 ASCII characters).
- **Integers in binary concatenations (`u32_be`):** 4 unsigned big-endian bytes
  (`u32::to_be_bytes()`).
- **Canonical JSON (JCS — RFC 8785):**
  - UTF-8 without BOM;
  - no whitespace or line breaks between structural tokens;
  - keys of every object sorted lexicographically by Unicode code unit (equivalent to ASCII order
    for our keys);
  - deterministic lists (`items`, `members`) sorted ascending by their identifier field (`id` /
    `user_id` as a lowercase hyphenated UUID), without duplicates.

---

## 4. Person account (master password, account secret and authenticator app)

### 4.1 Account secret kept by the server

Until 2026-11-18 the account used a two-part derivation (master password + a 128-bit **Secret
Key** that only existed on the person's devices and in a printed Emergency Kit). For usability the
Secret Key was removed: the person only has to remember the master password, and the server now
keeps an **account secret** that plays part of the same role. Accounts in the old format do not
work with the new server (nothing had been released, so there is no migration).

- At sign-up the **server** generates `account_secret`: 32 random bytes per account.
- The database only holds the seal:
  `users.account_secret = "cfb1.acct." || kid || "." || b64url(nonce_24B || XChaCha20-Poly1305(K_account, account_secret, AAD))`,
  with
  - `K_account = HKDF-SHA256(salt = "coffrebox/v1", ikm = server_account_key, info = "coffrebox/v1/account-secret-at-rest")`;
  - `kid` = 4 bytes of `HKDF(…, info = "coffrebox/v1/account-key-id")` in hexadecimal, so the
    server knows which of its keys opens each row;
  - `AAD = "coffrebox/v1/account-secret" || user_id_16B`.
- `server_account_key` is kept outside the database and the database backups (an environment
  variable; mandatory outside development mode, the server does not start without it).
- **Password verifier:**
  `password_hash = Argon2id(b64url(HMAC-SHA256(account_secret, "coffrebox/v1/password-verifier" || auth_key_wire)))`.
  The plain `auth_key` is never stored.
- **Keyset envelope:** the `encrypted_keyset` that the client encrypted with the `kek` (§4.3) is
  encrypted again by the server:
  `users.encrypted_keyset = "cfb1.kswrap." || b64url(nonce_24B || XChaCha20-Poly1305(K_wrap, encrypted_keyset, "coffrebox/v1/keyset-wrap" || user_id_16B))`,
  with `K_wrap = HKDF-SHA256(salt = "coffrebox/v1", ikm = account_secret, info = "coffrebox/v1/keyset-wrap")`.
  The server only removes the envelope and returns the keyset after the password **and** the
  second factor check out (§4.5).
- **Per-account rotation:** `POST /api/v1/auth/account-secret/rotate` (full session, `auth_key`
  again and an authenticator code, §4.5) generates a new `account_secret` and rebuilds the
  verifier and the envelope in one transaction. The old verifier stops working.
- **Server key rotation:** the current value moves to a "previous key" variable, the new key takes
  its place, and a host-only admin command reseals every row (the previous key only opens; new
  seals always use the current key). Afterwards the "previous key" variable is removed.

**What this protects and what it does not:** whoever takes **only the database** (dump, leaked
backup, SQL injection) cannot test password guesses or open keysets, because the
`account_secret` is missing. Whoever takes **the database and the server account key together**
opens each account's secret and can try to guess weak master passwords offline, against the
client-side Argon2id (§4.2). The Secret Key prevented that even in this case; the compensation now
is the client-side master-password policy (§4.4) and heavy Argon2id.

### 4.2 Deriving `pw`, `root`, `auth_key` and `kek`

1. **Master password normalization:**
   ```text
   pw_utf8 = Unicode_NFKC(master_password).as_utf8_bytes()
   ```
   No `trim()` is applied: leading, inner and trailing spaces are part of the passphrase.

2. **Slow derivation with Argon2id (`pw`):**
   ```text
   pw = Argon2id_v19(
       password = pw_utf8,
       salt     = account_salt,   // 16 random bytes generated at sign-up
       m_cost   = 65536,          // 64 MiB (in KiB)
       t_cost   = 3,              // 3 iterations
       p_cost   = 1,              // 1 lane (works on single-threaded WebAssembly)
       output   = 32 bytes
   )
   ```
   - The parameters `(kdf_salt, kdf_m_kib, kdf_t_cost, kdf_p_cost)` are stored per account so they
     can be hardened later without breaking existing accounts.
   - **Client-side floor (anti-downgrade):** the client **refuses** to derive at sign-in if the
     server returns `kdf_m_kib < 65536`, `kdf_t_cost < 3`, `kdf_p_cost < 1`,
     `kdf_m_kib > 1048576` (1 GiB anti-DoS ceiling) or `len(kdf_salt) < 16`.

3. **Root key (`root`), v2 derivation (master password only):**
   ```text
   root = HKDF-SHA256(
       salt = user_id_16B,                             // account UUID as 16 BE bytes
       ikm  = pw,                                      // 32 bytes from Argon2id
       info = b"coffrebox/v2/root",
       L    = 32
   )
   ```
   The labels moved from `v1` to `v2` when the Secret Key left the `ikm`.

4. **Authentication key (`auth_key`) and key-encryption key (`kek`):**
   ```text
   auth_key_raw = HKDF-SHA256(salt = b"", ikm = root, info = b"coffrebox/v2/auth", L = 32)
   kek          = HKDF-SHA256(salt = b"", ikm = root, info = b"coffrebox/v2/kek",  L = 32)
   ```
   - The client encodes `auth_key_wire = "cfb1.auth." + b64url(auth_key_raw)` and sends it to the
     server as the authentication credential.
   - The server mixes `auth_key_wire` with the account secret before Argon2id (§4.1): the stored
     password hash never holds anything that checks the password without the server key.
   - `pw` and `root` are zeroized right after deriving `auth_key` and `kek`.

5. **Pre-login without e-mail enumeration:**
   - To get `(user_id, kdf_salt, kdf_params)` before signing in, the client calls
     `POST /api/v1/auth/prelogin { "email": "..." }`.
   - If the e-mail does not exist, the server deterministically synthesizes `pseudo_user_id` (a
     UUID v4 formatted from `HMAC-SHA256(PRELOGIN_SECRET, "uid:" || email_lower)[0..16]`) and
     `pseudo_salt` (`HMAC-SHA256(PRELOGIN_SECRET, "salt:" || email_lower)[0..16]`) with the
     default parameters `(65536, 3, 1)`. The following sign-in fails indistinguishably.
     `PRELOGIN_SECRET` is a server secret, mandatory outside development mode: the server does not
     start without it, and no known default value is used in production.

### 4.3 Person key pair and fingerprint

- At sign-up the client generates:
  - **Encryption (X25519):** `enc_sk` (32 random bytes) and `enc_pub = X25519_Basepoint(enc_sk)`
    (32 bytes).
  - **Signing (Ed25519):** `sign_seed` (32 random bytes) and `sign_pub = Ed25519_Public(sign_seed)`
    (32 bytes).
- **Encrypted private keyset (`encrypted_keyset`):**
  - Canonical JSON before encryption:
    ```json
    {"enc_sk":"<b64url_32B>","sign_seed":"<b64url_32B>","v":1}
    ```
  - Encrypted with **XChaCha20-Poly1305** under `kek`:
    - `nonce`: 24 random bytes (`getrandom`)
    - `aad`: `b"coffrebox/v1/keyset" || user_id_16B` (19 + 16 = 35 bytes)
  - Envelope format:
    ```text
    cfb1.keyset.<b64url(nonce_24B || ciphertext || tag_16B)>
    ```
- **Public keys stored in the clear on the server:**
  - `enc_pub`: `cfb1.xpk.<b64url(enc_pub_32B)>`
  - `sign_pub`: `cfb1.epk.<b64url(sign_pub_32B)>`
- **Fingerprint:**
  ```text
  fp_bytes = SHA-256(enc_pub_32B || sign_pub_32B)[0..16]   // first 128 bits
  ```
  Shown as lowercase hexadecimal in 8 groups of 4 characters separated by spaces:
  ```text
  a1b2 c3d4 e5f6 0718 293a 4b5c 6d7e 8f90
  ```
  Used to confirm identities out of band: the owner of a shared vault (§5.6) and a new member
  (§5.4). The check always takes the **whole** fingerprint (`coffrebox_core::keys::fingerprints_match`):
  32 hexadecimal characters, ignoring spaces, hyphens and case, compared in constant time. A part
  of it is never enough: a compromised server generates in seconds a key whose fingerprint ends
  with the same 4 characters (about 65 thousand attempts).

### 4.4 Master-password policy (client side)

Without the Secret Key, the strength of the master password is the last barrier against someone
holding the database and the server keys together. The server never sees the password, so the
policy runs in the client (`coffrebox_core::password_policy`, used by the CLI and, through WASM,
by the web vault) and refuses sign-up with:

- fewer than **12 characters** (after NFKC);
- a common password (short list: `senha`, `password`, `qwerty`, `123456`…), alone or only
  surrounded by digits and symbols;
- the e-mail (local part) or the person's name inside the password;
- three or fewer distinct characters.

The suggestion shown is a phrase of four random words.

### 4.5 Mandatory authenticator app and recovery codes

- **Mandatory for people.** Sign-up creates the account without the authenticator and returns only
  a **restricted token** (`scope = 'totp_setup'`, 30 minutes), valid exclusively for
  `POST /auth/totp/setup` and `POST /auth/totp/enable`. No vault, member, session or account
  route accepts it, and no web session is opened before the authenticator. Signing in with the
  right password to an account without an authenticator (interrupted sign-up or administrator
  reset) again returns only the restricted token.
- **Full session** = a token with `scope = 'full'` (or a web session) **and** an enabled
  authenticator. The check runs for both the API and the server-rendered pages.
- **Authenticator code:** TOTP RFC 6238 (SHA-1, 6 digits, 30 s, ±1 step window). The accepted step
  is recorded and only later steps are valid afterwards, including the code used to turn the
  authenticator on. The secret is sealed at rest (`cfb1.totp.`, with a key derived from a
  dedicated server key).
- **Activation:** `totp/setup` stores the new secret as pending; `totp/enable` checks a code from
  it and only then makes it the active secret. For someone holding the restricted token, activation
  revokes that token and returns the full session with the keyset.
- **Re-authentication for sensitive actions:** changing devices, generating recovery codes,
  rotating the account secret and changing the master password (§4.6) do not accept just the open
  session (which may have been stolen).
  Each one asks for the `auth_key` again, checked against the verifier as at sign-in, and a fresh
  second factor: an authenticator code from a step later than the last accepted one (the step is
  then spent) or, only when changing devices, a recovery code (also spent). Limits: 20 attempts
  per minute per IP and 10 per account; every refusal goes to the audit log
  (`user.reauth.fail`).
- **Changing devices:** `totp/setup` with a full session and re-authentication stores the new
  secret as pending; it only replaces the old one at `totp/enable`, so the current device keeps
  working until the confirmation. The person is notified by e-mail. There is no "disable".
- **Recovery codes:** generated at the first activation (and again with
  `POST /auth/recovery-codes`, with re-authentication by an authenticator code, which invalidates
  the previous ones and sends an e-mail notice). There are 10 per account, 60 bits each, in the
  format `XXXX-XXXX-XXXX` in Crockford Base32 (input tolerates lowercase, `O/0`, `I/L/1`, spaces
  and hyphens). The database only keeps
  `HMAC-SHA256(K_rec, "coffrebox/v1/recovery-code" || user_id_16B || code)`, with
  `K_rec = HKDF(server_totp_key, info = "coffrebox/v1/recovery-codes")`. Each code can replace the
  authenticator code once (`recovery_code` at sign-in); the use goes to the audit log
  (`user.recovery_code.use`) and triggers an e-mail notice.
- **Reset by the server administrator:** a host-only admin command (there is no administrator role
  on the web) removes the authenticator and the codes, ends every session, records
  `user.totp.admin_reset` and sends an e-mail notice. The master password is still required and
  the vaults do not change: the second factor controls access to the server, not the encryption.

### 4.6 Changing the master password

The person's key pairs **do not change**: `user_id`, public keys, fingerprint and vault access stay
the same. Only what derives from the password changes: the verifier, the Argon2id parameters and
the keyset envelope.

- **In the client** (`coffrebox_core::password_change::prepare_password_change`, used by the CLI
  and, through the WASM `prepare_password_change`, by the web vault):
  1. refuses a new password equal to the current one (after NFKC) or one that fails the policy in
     §4.4;
  2. generates new Argon2id parameters with a **fresh salt** (16 random bytes, never the current
     one);
  3. derives `new_auth_key` and the new `kek` (§4.2) and seals the same keyset again (§4.3);
  4. before sending, opens the new envelope with the new `kek` and checks that it gives back
     exactly the same keys. A broken envelope would lock the account for good.
- **Request:** `POST /api/v1/auth/password/change` with a full session, the re-authentication of
  §4.5 (the current password's `auth_key` and a fresh `totp_code`; a recovery code is not
  accepted) and `new_auth_key`, `new_kdf`, `new_encrypted_keyset`.
- **On the server:**
  - before the re-authentication (so a format error does not spend the authenticator code), it
    checks `new_auth_key` (32 bytes), `new_kdf` (the same floors and ceilings as §4.2) and
    `new_encrypted_keyset` (prefix, canonical base64url and the exact length of a v1 envelope, 160
    bytes);
  - then, in one transaction with the account row locked: refuses a salt equal to the current one,
    rebuilds the verifier
    `Argon2id(b64url(HMAC-SHA256(account_secret, "coffrebox/v1/password-verifier" || new_auth_key_wire)))`,
    wraps the new keyset with `K_wrap` (§4.1) and stores the new parameters. It only writes if the
    verifier and the account secret checked during re-authentication are still the current ones;
    otherwise `409`. The account secret does not change;
  - ends the account's other sessions (API and CLI tokens, web sessions); the one that asked for
    the change stays. Records `user.password.change` and sends an e-mail notice.
- **Limit:** the change does not undo a leak. Since the private keys are the same, whoever already
  signed in with the old password (or holds an old database backup together with the server key
  and the old password) still has them. The change protects from now on; against leaked private
  keys, the way out is a new account and rotating the vaults' VK (§5.5).

---

## 5. Vault, vault key (VK), items and manifest

### 5.1 Vault key (VK) and vault metadata

- Each vault has:
  - `vault_id`: a UUID v4 generated at creation;
  - `vk`: 32 random bytes (`[u8; 32]`, 256 bits) generated in the client;
  - `key_version`: a `u32` starting at `1` and incremented by 1 at each key rotation.
- **Encrypted vault name (`encrypted_meta`):**
  - Canonical JSON plaintext (the field names are part of the wire format and stay as they are):
    ```json
    {"nome":" Production — Payments ","v":1}
    ```
  - Encrypted with **XChaCha20-Poly1305** under `vk`:
    - `nonce`: 24 random bytes
    - `aad`: `b"coffrebox/v1/vault-meta" || vault_id_16B || key_version_u32_be` (23 + 16 + 4 = 43
      bytes)
  - Envelope:
    ```text
    cfb1.vmeta.<b64url(nonce_24B || ciphertext || tag_16B)>
    ```

### 5.2 Sealing the VK with HPKE (RFC 9180) and signature

The VK is sealed individually to each member (`recipient_id = user_id`) and each application
(`recipient_id = app_id`) with their X25519 public key:

- **HPKE suite (RFC 9180):**
  - Mode: `Base` (`0x00`)
  - KEM: `DHKEM(X25519, HKDF-SHA256)` (`0x0020`)
  - KDF: `HKDF-SHA256` (`0x0001`)
  - AEAD: `ChaCha20Poly1305` (`0x0003`)
- **Sealing parameters (`seal`):**
  - `plaintext`: `vk` (32 raw bytes)
  - `info`: `b"coffrebox/v1/vault-key"` (22 bytes)
  - `aad`: `b"coffrebox/v1/vk-aad" || recipient_kind_1B || vault_id_16B || recipient_id_16B || key_version_u32_be`
    - where `recipient_kind_1B` is `0x01` for a person (`user`) and `0x02` for an application
      (`app`), so a user UUID and an application UUID can never collide; total = 19 + 1 + 16 + 16
      + 4 = 56 bytes.
- **Serialized envelope (`sealed_vk`):**
  ```text
  cfb1.vk.<b64url(encapped_key_32B || aead_ciphertext_32B || aead_tag_16B)>
  ```
  *(Fixed binary length of 80 bytes.)*
- **Ed25519 signature of the grantor (`vk_sig`):**
  Whoever grants the access (`granted_by_user_id`) signs:
  ```text
  vk_grant_msg = b"coffrebox/v1/vk-grant"
              || recipient_kind_1B
              || vault_id_16B
              || recipient_id_16B
              || key_version_u32_be
              || SHA-256(encapped_key_32B || aead_ciphertext_32B || aead_tag_16B)
  ```
  *(21 + 1 + 16 + 16 + 4 + 32 = 90 bytes.)*
  Signature envelope:
  ```text
  cfb1.sig.<b64url(ed25519_sig_64B)>
  ```

### 5.3 Item format and encryption

- **JSON plaintext (`"v": 1`)** — the field names and the `tipo` values are Portuguese and are part
  of the encrypted wire format, so they stay as they are:
  ```json
  {
    "nome": "DATABASE_URL",
    "nota": "Primary database",
    "tipo": "segredo",
    "totp": null,
    "url": null,
    "usuario": null,
    "v": 1,
    "valor": "postgres://app_fictitious:fictitious_password@db.internal:5432/app"
  }
  ```
  - `nome` = name, `valor` = value, `nota` = note, `usuario` = username, `tipo` = kind.
  - `tipo` is `"segredo"` (secret), `"login"` or `"nota"` (note).
  - In application vaults and in the SDKs, `nome` is the secret's name (e.g. `DATABASE_URL`) and
    `valor` is its content.
  - **Everything is encrypted in a single AEAD payload**, including `nome` and `tipo`. The server
    never learns any item name.
- **File item (core 0.2.0, CLI 0.5.0):** binary content (certificate, key, keystore) is stored as a
  marked `segredo`. There is no new `tipo` and no new `v`, because either would make the whole vault
  unreadable for older clients.
  ```json
  {"arquivo":{"tamanho":4},"nome":"certs/tls.pem","nota":null,"tipo":"segredo","totp":null,"url":null,"usuario":null,"v":1,"valor":"YWJjZA=="}
  ```
  - **Mark:** the optional `arquivo` field (= file), with `tamanho` (= size) equal to the number of
    bytes of the content, written as a JSON integer (no dot, no exponent). Keys stay in lexicographic
    order, so `arquivo` comes first. A `tamanho` written as `4.0` is an unreadable mark for the core;
    JavaScript cannot see the difference after `JSON.parse` and accepts it (only a writer outside
    these rules writes it that way).
  - **`valor`:** standard base64 of the bytes (RFC 4648 §4, alphabet `A-Za-z0-9+/`, with `=`),
    canonical: no whitespace and no non-zero trailing bits. It is not the `b64url` of §3.
  - **At most 65,536 bytes (64 KiB) of content.** In base64 that is 87,384 characters, below the
    Linux 128 KiB limit for a single environment variable (`MAX_ARG_STRLEN`).
  - **Writing:** new clients refuse to write a file item above the limit or whose mark does not match
    its content. Key rotation (§5.5) re-encrypts items as they are, without that check, so a broken
    item never blocks rotating the vault.
  - **Text items carry no `arquivo`:** the field is omitted, not written as `null`, so a text item is
    byte for byte the same as before.
  - **Reading in new clients:** the vault opens whole. The content is decoded only when asked for,
    and then the mark requires `tipo` `"segredo"`, `tamanho` up to 64 KiB, strict base64 and a length
    that matches `tamanho`. Any mismatch is an error **of that item only**, never of the vault.
  - **Unreadable mark:** a mark that is not an object with a non-negative integer `tamanho` (for
    example `"x"`, `{}` or `{"tamanho":-1}`) does not invalidate the item. It is read as an invalid
    mark: the vault opens and only that item's content fails. A new client that rewrites such an item
    writes the mark with `tamanho` 2^64−1, which stays invalid. Extra fields inside the mark are
    ignored. A repeated key in the item JSON still invalidates the item, as for any other field.
  - **What older clients see** (core 0.1.x: CLI up to 0.4.x, Rust and TypeScript SDKs 0.1.0,
    browser extension 0.1.6 and the previous web vault). All of them ignore `arquivo`, because the
    payload does not reject unknown fields.
    - **CLI and SDKs:** a text secret whose value is the base64. The old `get` and `run` deliver that
      text, and the old `env` lists it as `name=value`. A name with `/` (such as `certs/tls.pem`) may
      not be accepted by whatever reads the generated `.env`. The SDKs' `get`/`all` (including Rust
      0.2.0) also return the base64; Rust SDK 0.2.0 gives the bytes with `Client::file`.
    - **Environment of the old `run`:** without `.coffrebox.toml`, the old `run` puts every item of
      the vault in the environment.
      - **Linux:** a file item fits in one variable. The total environment (`ARG_MAX`) is usually a
        quarter of the stack limit, about 2 MiB, or roughly 20 times the largest item. Above that the
        `run` fails with `E2BIG`.
      - **macOS:** the total `ARG_MAX` is 1 MiB, roughly 11 times the largest item.
      - **Windows:** the documented limit is 32,767 characters per variable. A file above 24,575 bytes
        exceeds it in base64 and may make the old `run` fail on Windows.
    - **Extension 0.1.6:** lists the item as a secret, and Show and Copy give the base64. From 0.2.0
      on, the extension leaves file items out.
    - **Previous web vault:** a text secret.
    - **Rewriting:** an older client that rewrites the item loses the mark but not the content: the
      item becomes text with the same base64. That happens when it is edited in an old web tab and on
      a key rotation (§5.5) done by a CLI up to 0.4.x, which rewrites every item. To restore the mark,
      write the file again with a new client.
- **XChaCha20-Poly1305 encryption:**
  - Key: the `vk` for `key_version`
  - `nonce`: 24 random bytes (`getrandom`)
  - `aad`:
    ```text
    b"coffrebox/v1/item" || vault_id_16B || item_id_16B || item_version_u32_be || key_version_u32_be
    ```
    *(17 + 16 + 16 + 4 + 4 = 57 fixed bytes.)*
  - Envelope:
    ```text
    cfb1.item.<b64url(nonce_24B || ciphertext || tag_16B)>
    ```
- **Hash of the encrypted item:**
  `hex_lower(SHA-256(nonce_24B || ciphertext || tag_16B))` (64 lowercase hex characters over the
  binary bytes of the decoded envelope).

### 5.4 Vault manifest and chain of trust

- **Manifest structure (canonical JSON, RFC 8785):**
  ```json
  {
    "items": [
      {
        "id": "018f3a10-1111-7000-8000-000000000001",
        "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "version": 1
      }
    ],
    "key_version": 1,
    "revision": 1,
    "signed_by": "018f3a00-0000-7000-8000-000000000001",
    "v": 1,
    "vault_id": "018f3a05-0000-7000-8000-000000000001",
    "vault_meta_sha256": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
  }
  ```
  - `revision` (`u64 >= 1`): strictly increasing on every vault mutation (item creation, edit or
    removal, vault rename or key rotation).
  - `vault_meta_sha256`: `hex_lower(SHA-256(binary_bytes_of_vmeta))`, which also protects the
    encrypted vault name from being swapped by the server.
- **Manifest signature:**
  ```text
  manifest_msg = b"coffrebox/v1/manifest\x00" || canonical_manifest_utf8_bytes
  manifest_sig = Ed25519.Sign(writer_sign_sk, manifest_msg)
  ```
  Envelope: `cfb1.sig.<b64url(manifest_sig_64B)>`.
- **Chain-of-trust verification:**
  - **Owner-only vaults:** `manifest.signed_by` must be the `owner_user_id`, and `manifest_sig` and
    `vk_sig` must verify directly with `owner_sign_pk` (`verify_strict`).
  - **Shared vaults:** the owner signs a canonical `MemberRoster`
    (`{"apps":[{"app_id":"...","enc_pub":"...","sign_pub":"..."}],"members":[{"enc_pub":"...","role":"owner|admin|editor|viewer","sign_pub":"...","user_id":"..."}],"roster_version":1,"v":1,"vault_id":"..."}`)
    under the domain `b"coffrebox/v1/member-roster\x00"`. The `apps` field only appears when there
    are applications, so older rosters keep the same canonical form and signature.
    **Compatibility:** SDKs and WASM builds from before `apps` existed refuse rosters that contain
    it (the canonical form does not match); update SDKs, WASM and CLI together before creating
    applications in a vault. Clients and SDKs first verify the `MemberRoster` with
    `owner_sign_pk`, then confirm that:
    1. the signer of `vk_sig` has the `owner` or `admin` role in the `MemberRoster`;
    2. `manifest.signed_by` has the `owner`, `admin` or `editor` role in the `MemberRoster`.
  - **Who changes the roster:** only the owner, because the signature is theirs. The server, the
    CLI and the web vault refuse to confirm or remove members and to create or revoke applications
    when the caller is not the owner.
  - **New member:** the owner types the **whole** fingerprint the member sent through another
    channel, and it must match the one computed in the client from the keys that are about to be
    sealed to and listed in the roster (§4.3). The computed fingerprint is not shown before the
    check (§5.6), and the one sent by the server takes no part in it. The role comes from the local record made at
    invite time, never from the server's invite list.
  - **`roster_version`** only grows: the server refuses to store an equal or lower version, and
    clients keep the highest version seen (§5.6).

### 5.5 Vault key rotation (`key_version + 1`)

When a member is removed or an application is revoked, the client of the person doing it
performs, atomically:

1. Decrypts the vault name and every active item with the current `vk`;
2. Generates a new random 256-bit `vk_new` and sets `new_key_version = key_version + 1`;
3. Re-encrypts the vault name and every active item with fresh 24-byte nonces and
   `new_key_version` in the AAD (incrementing each re-encrypted item's `item_version`);
4. Seals `vk_new` with HPKE only to the members and applications of the **verified signed roster**
   (minus whoever is leaving), using the public keys in it, and signs each `vk_sig` envelope. The
   server's `/members` and `/apps` lists never add recipients or swap keys; `/apps` can only take
   applications out of the rotation (at worst it denies access to an application, but never
   receives the VK). An application that is active on the server but missing from the signed
   roster does not receive the new key and triggers a warning. An expired or replaced application
   (§6.2) is left out too: the client does not seal the new VK to it, and the server would not
   store it;
5. Builds and signs the new manifest (`revision + 1`, `key_version + 1`) and the new
   `MemberRoster` (`roster_version + 1`, without whoever left) and sends everything to the server
   in a single transaction with optimistic concurrency control (`expected_revision`).

Only the owner performs the rotation, since it always produces a new signed roster.

### 5.6 Trust anchor of the person-facing clients (CLI, web vault and browser extension)

The snapshot delivered by the server includes `owner_user_id` and `owner_sign_public_key`. These
fields are **not** an anchor: a compromised server can swap them together with the
`MemberRoster`, the manifest and the VK envelope, signing everything with its own key. The anchor
used to verify the snapshot always comes from the client
(`coffrebox_core::trust::verify_vault_for_user`):

1. **Own vault** (`owner_user_id` is the person's own account): the anchor is the person's own
   Ed25519 key, derived locally from the session keyset. A snapshot that says "this vault is
   yours" but is signed by another key is refused immediately. An own vault needs no check.
2. **Shared vault** (`owner_user_id` is another account): the owner's whole fingerprint is checked
   before the first use.
   - **Locked:** without a `VaultPin` for the vault (new device or cleared state),
     `verify_vault_for_user` returns `TrustRequired { owner_user_id }` before opening the VK, and
     no item is decrypted or written (only the vault name, for the list; see below). In the WASM the error arrives as
     `[TRUST_REQUIRED] {"owner_user_id":"…"}`.
   - **Check:** the person types or pastes the whole fingerprint the owner sent through another
     channel, and the client passes it as `accept_owner_fingerprint`. The core compares it (§4.3)
     with the presented fingerprint, computed from the owner's entry in the `MemberRoster` signed
     by the presented key. If it matches, the client pins a `VaultPin` with `owner_user_id`,
     `owner_sign_public_key` and the owner's fingerprint. If it does not match, the vault stays
     locked (`TrustRequired`).
   - **Once pinned:** a different key or a different `owner_user_id` for the same `vault_id` raises
     `OwnerKeyChanged { pinned }`, with the fingerprint already pinned, and nothing is read or
     written (in the WASM, `[OWNER_CHANGED] {"pinned":"…"}`). The change is only accepted when the
     person types the new **whole** fingerprint, received from the owner through another channel
     (an explicit trust command in the CLI; a seal-colored alert in the web vault).
   - **Nothing to copy from the screen:** the fingerprint to be checked (the one the server
     presents, the owner's new key or a pending member's) never leaves the core. The errors do not
     carry it and the WASM does not export it, so no client shows it before the check. The client
     asks for the one that came through the other channel; once verified, the pinned fingerprint
     may be shown.
   - **Name of a locked vault:** the vault list decrypts names with the key of whoever granted
     access, which the server points to, before the check. The name is shown marked as not verified
     ("Owner not verified yet") and only helps the person recognize it. The mark does not use the
     role the server reports: a vault is the person's own when its key was granted by the account's
     own key (signature checked in the list), and verified when the local `TrustStore` pins it
     (`pinned_vault_ids` in the WASM). A compromised server can put any text in a
     forged vault's name, including a fake fingerprint, as it can in the owner's e-mail; that is
     why the check uses only the fingerprint received from the owner.
3. **Roster consistent with the anchor:** the `MemberRoster` must have exactly one `owner`, who
   must be the snapshot's `owner_user_id`, whose `sign_pub` must equal the anchor, and it must
   include the person's own account. A shared vault without a signed `MemberRoster` is refused.
4. **Application token:** creating an application writes into the token the `owner_sign_pk`
   **verified** by the steps above, never the value received from the server.

**Where the state lives:**
- **CLI:** a per-account trust file next to the session file, written with mode `0600` and an
  atomic `rename`. It survives sign-out.
- **Web vault:** `localStorage["cfb_trust_<user_id>"]` holds the encrypted `TrustStore`
  (`cfb1.trust.<b64url(nonce_24B || ct)>`, `XChaCha20-Poly1305` with key
  `HKDF-SHA256(salt = user_id, ikm = sign_seed || enc_sk, info = "coffrebox/v1/local-trust-state")`
  and AAD `"coffrebox/v1/local-trust-state" || user_id`). If the browser clears that storage,
  every shared vault is locked again until it is checked.
- **Browser extension:** `storage.local["cfb_trust_<user_id>"]` holds the same encrypted
  `TrustStore` (`cfb1.trust.`), produced by the same WASM. From 0.2.0 on, a vault not verified yet shows
  up in the popup with **Verify**, which opens the same whole-fingerprint check. The extension does not accept an
  owner key change: a vault whose owner key changed (`[OWNER_CHANGED]`), that was rolled back
  (`[ROLLBACK]`) or that does not verify is neither shown nor used, and the popup asks the person
  to check it in the web vault. Removing the extension deletes the state, and shared vaults are
  locked again.

**Check rule (CLI 0.6.0, extension 0.2.0 and the web vault of the same release).** Before it, the
first access to a shared vault on a new device trusted whatever the server presented, and an owner
key change or a member confirmation asked only for the last 4 characters. Now:
- **Server presenting another owner on first use:** the fingerprint the person got from the real
  owner does not match the presented key's, and the vault stays locked. That also holds for a key
  forged with the same last 4 characters.
- **Reading and writing before the check:** refused. Verification stops at `TrustRequired` before
  opening the VK, and every write path goes through the same verification.
- **Wrong fingerprint typed:** refused, on first use (`TrustRequired`), on an owner key change
  (`OwnerKeyChanged`) and on a member confirmation. A part of the fingerprint, such as its last 4
  characters, never matches.

The check only protects when the fingerprint comes from the owner through a channel the server
does not control (in person, by phone or through a messenger), and when the owner takes it from a
trusted client: the CLI (`coffre vault trust` on their own vault) or the unlocked web vault, within
the limit in §2.2. Pins made before this rule (silent first use by the CLI up to 0.5.x, the
extension up to 0.1.x and the previous web vault) remain valid; to check one, compare the pinned
fingerprint, shown by `coffre vault trust` and the vault Settings, with the owner's. Older clients (CLI up to 0.5.x and
extension up to 0.1.x) still trust on first use silently and accept the 4 characters; update
them.

### 5.7 Browser extension: session, autofill and saved logins

The extension (Chrome and Firefox, Manifest V3) is a person-facing client like the CLI. The WASM
(`coffrebox-wasm`, the same functions as the web vault) and the JavaScript ship inside the
package; the extension pages' CSP is `script-src 'self' 'wasm-unsafe-eval'; object-src 'none'`
and nothing is downloaded from the server. The "compromised server tampers with the web vault's
JavaScript" limit (§2.2) therefore does not apply to it; instead, whoever can change the files of
the installed folder controls the extension (installation is manual, with no store).

1. **Sign-in:** the CLI flow. `POST /auth/prelogin` → `auth_key` and `kek` derived in WASM (with
   the anti-downgrade floor of §4.2) → `POST /auth/login` with `totp_code` or `recovery_code` and
   `web_session: false` → `cfb1_ust_` Bearer token and keyset, opened in WASM. Requests leave the
   background page with `credentials: "omit"` (no cookies) and `redirect: "error"` (the token never
   follows to another origin), only to the chosen server origin: the default,
   `https://coffrebox.net`, already allowed in the manifest (`host_permissions`), or another one the
   person typed and authorized (`optional_host_permissions`).
2. **Where the secrets live:** the X25519 private key, the Ed25519 seed and the token stay in the
   background page's memory. So that Chrome can stop the idle service worker without locking the
   vault, a copy goes to `storage.session` encrypted with AES-256-GCM (random 12-byte IV, AAD
   `"coffrebox/extensao/sessao/" || name`) under a WebCrypto key created with
   `extractable: false` and kept in the extension's IndexedDB. The key id lives in
   `storage.session` itself; each browser session creates a new key and deletes the previous one.

   | Where | What |
   |---|---|
   | background page memory | opened keyset, token, decrypted snapshots |
   | `storage.session` (browser memory; gone when the browser closes) | key id, encrypted session, encrypted pending sign-in (`auth_key` + `kek` between password and code, up to 5 min), encrypted pending saves (logins submitted on sites awaiting a decision, up to 5 min), tab ids with a pending save (plaintext ids only), `cfb_cifrado_pin` (the PIN-locked copy, see (8)), `cfb_pin_pulado` ("Not now" for the PIN in this session, plaintext) |
   | extension IndexedDB (disk) | the non-extractable AES-GCM key |
   | `storage.local` (disk) | server address, last e-mail used, `cfb_trust_<user_id>` (`cfb1.trust.`), `cfb_pin_ligado` (only `true`: the PIN is turned on in Settings) |

   Nothing reaches the disk in plaintext: `storage.session` is not written to disk and the
   IndexedDB key alone opens nothing. Reading the browser's memory while the vault is open is the
   "compromised device while unlocked" case (§2.2).
3. **Locking:** closing the browser (`storage.session` is gone) or the popup's lock button.
   Locking clears memory, `storage.session` and the IndexedDB key and revokes the token
   (`POST /auth/logout`). An expired or revoked token (`401`) also locks. Without a PIN there is no
   inactivity lock (the project owner's decision). With the PIN in effect (8), the lock button,
   inactivity and a locked screen lock to the PIN, without revoking the token.
4. **Autofill:** only after a click in the popup (`activeTab` + `scripting`), only in the top
   frame (`frameIds: [0]`, never iframes) and only when the tab address, read from the browser
   API, belongs to the item's site: same registrable domain per the Public Suffix List (including
   its private section, so `alice.github.io` and `bob.github.io` are different sites), same port
   when either side has an explicit one, https (http only on `localhost`/`127.0.0.1`) and no
   downgrade from an https item to an http tab. The injected function checks `location.origin`
   again before writing and never submits the form. The in-field shortcut (7) follows the same
   rules, with the click on a row of its card instead of the click in the popup.
5. **Saving a login:** a content script (isolated world, top frame, https and local http only)
   notices the submission of a form with a password and sends `{username, password}` to the
   background page, which takes the origin and tab from the sender reported by the browser.
   Submissions on the server origin and on the web vault screens never become a save request (the
   master password is never offered for saving). The request lasts up to 5 minutes, encrypted as
   in (2), even while the vault is locked; the tab gets a "1" badge and the popup asks. Saving or
   updating the password uses `prepare_item_upsert` (the same signed mutation as the web vault's
   item form), only in people vaults where the role in the signed roster allows writing.
6. **Clipboard:** the popup copies and, 30 s later, the extension replaces the content with an
   empty string: in Chrome through an `offscreen` document (reason `CLIPBOARD`), in Firefox through
   the background page itself.
7. **In-field shortcut:** the content script of (5) also draws a discreet mark on the username or
   password field that a click would fill (closed shadow root, styling only through CSSOM), and
   only while the vault is unlocked and some vault has a login for the site. The background page
   decides, from the address the browser reported for the top frame (`sender.url`), never from
   what the page says, and the answer is only "show or not". A click on the mark (`isTrusted`
   events only) asks for a single-use code (128 random bits, one per tab, 10 minutes, kept only
   in the background page's memory) and opens the card: `atalho.html`, the only file in
   `web_accessible_resources`, in a frame of the extension's origin that the page cannot read.
   The frame asks for the list with the code; the background page checks code and tab and returns
   only the logins that would pass the rules of (4) for that address. A click on a row, or
   ↑ ↓ Enter from `isTrusted` keys (relayed by the background page through a port the frame opens
   with the code), asks for the fill: the background page checks the rules of (4) again and sends
   username and password through `tabs.sendMessage` only to the document that opened the card
   (`documentId` in Chrome, top frame in Firefox), which checks the code and `location.origin`
   before writing and never submits the form. The master password and the authenticator code are
   never asked for inside the page. Limits: the page can tell the mark exists (it learns the
   person uses Coffrebox and has a login saved for that site) and, as with any manager that fills
   from the page, a script of the page itself (XSS) that lures a click on a row receives that
   site's logins.
8. **PIN (extension 0.3.0, optional in Settings):** unlocks the extension again within the same
   browser session, after the full sign-in. Turning it on stores only `cfb_pin_ligado: true` in
   `storage.local`; the PIN, a hash of it or a verifier never reach the disk. With the PIN typed
   (when turning it on, when changing it or, in a new browser session, right after the full
   sign-in), the background page calls `pin_seal` (the core's `pin` module, rule 2 of §1) on
   `{"v": 1, "session": opened_keys, "token": token}`: `"cfb1.pin." || b64url(salt_16 || nonce_24
   || XChaCha20-Poly1305(key, nonce, plaintext, AAD "coffrebox/v1/extension-pin" || user_id_16))`,
   with `key = Argon2id v0x13(PIN, salt, m = 64 MiB, t = 3, p = 1)`, the master-password defaults.
   The PIN has 6 to 12 ASCII digits. A wrong PIN, another person and a tampered envelope give the
   same error (`[PIN_WRONG]`).
   - **Where it lives:** `cfb_cifrado_pin` in `storage.session`, under the session key of (2):
     `{ v: 1, cofre: "cfb1.pin.…", tentativas, expiraEm, servidor, email, userId, renovavel }`. The
     keys and the token are under the PIN; `expiraEm`, the server, the e-mail and whether the session
     is renewable stay outside so an expired session is erased without asking for the PIN and the
     PIN screen can show the account.
   - **Locking to the PIN:** with the PIN in effect, the lock button, inactivity and a locked screen
     clear the background page's memory and `storage.session`, except `cfb_cifrado_pin` and the
     session key, without `POST /auth/logout`. Inactivity and a locked screen count when the system
     reports them to the extension (`idle` after 15 minutes, and `locked`). Firefox does not emit
     `locked`, so there only inactivity counts; on some Linux setups the system may not report
     inactivity at all. The server session lasts until it expires. While locked to the PIN, the
     token is not in memory and the session is not renewed: it expires 24 h after the last use (see
     "Session renewed while in use" below). Without a PIN in effect, none of this happens and (3)
     applies as before.
   - **Unlocking:** every attempt stores `tentativas + 1` before deriving, in a single queue, so two
     popups or a service worker restart do not reset the count. With the right PIN the keys and the
     token go back to memory, the count resets and the token is swapped (below). On the 5th error or
     "Sign in with the master password", the extension erases everything (memory, `storage.session`
     and the IndexedDB key). Since the token is under the PIN, it cannot revoke it: the server
     session expires by itself 24 h after the last use, and nobody holds the token except whoever
     cracks the PIN from a copy made earlier. Closing the browser erases `storage.session`, and the
     PIN is gone until the next full sign-in.
   - **Session renewed while in use (extension 0.3.3):** the extension's sign-in asks for a
     renewable session (`renewable: true`; `access_tokens.renewable` and `login_at`). While the
     extension is unlocked, opening the popup, copying, filling and any API call renew the session
     (`POST /auth/session/renew`) at most every 15 min: it becomes valid for 24 h after the request,
     never past **7 days from the full sign-in** (master password and second factor), a cap the
     server keeps and the extension cannot move. The PIN entry's expiry follows. **Unlocking with
     the PIN swaps the token** (`rotate: true`). The extension draws the new token (32 bytes) and
     sends it; the server stores it with the same `login_at`, revokes the old one in the same
     transaction and records the swap in the audit trail (`user.session.rotate`, with the IP, no
     token). The background page locks the copy again with the PIN that was just typed
     (`pin_seal`), only if the copy is still the one that was opened: if the extension locked to
     the PIN meanwhile, the leftover copy takes the new token; when fully locked, the new token is
     revoked. If the swap's response is lost, the extension renews with the new token to learn
     whether it happened. The swap tries up to 3 times, starting no attempt after 30 s, and the PIN
     stays in memory until it ends: in the worst case (a server that does not answer, with another
     renewal queued before it), up to about 1 min.
     Without a confirmed swap, the extension keeps the current token and the PIN copy (the project
     owner's decision) and tries again at the next unlock. The swap locks the account on the
     server, like "end all sessions", the master-password change and the authenticator reset, so a
     mass revocation during the swap also catches the new token; ending one session follows
     `replaced_by` and ends the same session's current token. The web vault and the CLI do not
     renew: their sessions keep a fixed 24 h from sign-in.
   - **What renewal changes for a stolen copy:** before, whoever cracked the PIN of a copy got a
     token valid for at most 24 h from sign-in. Now the token is valid until the owner unlocks with
     the PIN again, because the swap kills the old one, or until 24 h without use; if the owner's
     swap does not happen (no network or the server is down), it stays valid until the next swap.
     Whoever holds the token can also renew it, and swap it before the owner does, up to the 7-day
     cap. In that case the owner's next unlock gets `401` and asks for the master password, which
     signals that something is wrong, and the attacker's swap is in the audit trail. Renewing and
     swapping have separate limits (30 and 10 per minute), and only swaps that happened count
     toward the swap limit, so neither endless renewing nor invalid swap requests block the
     owner's swap. Against this, "End all sessions" in the web vault and changing the master
     password revoke every token at once.
   - **WebAssembly memory:** the extension's (and the web vault's) WASM zeroes all heap memory it
     frees (the `zeroizing-alloc` allocator, pinned version), the core zeroes Argon2id's 64 MiB
     working memory for the master password and the PIN, and keys in the core's types and in
     `chacha20poly1305` are zeroed when they go out of scope. The WASM stack does not go through the
     allocator: what stays there is overwritten by later calls, with no guarantee of when. Without that, the copies of the keys and the token
     that pass through the WASM in every call, and Argon2id's last block (which yields the PIN key
     without guessing), would stay readable after locking. JavaScript strings cannot be zeroed: the
     background page drops its references when locking, and what remains until garbage collection
     is the case of someone reading the process memory (§2.2).
   - **Why only within the same session:** the 5-attempt limit belongs to the extension, not to the
     cryptography. With a copy of `cfb1.pin.` one can try PINs offline without a limit. Each guess
     costs a 64 MiB Argon2id; a 6-digit PIN (one million combinations) falls within a few hours on
     an ordinary computer and within minutes on many machines, and each extra digit multiplies the
     time by 10. That is why the extension never writes the copy to disk and it is gone with the
     browser: a PIN that survived a restart would be crackable offline from the disk.
   - **What the PIN does not protect:** the PIN protects against someone opening the popup on a
     computer left unlocked. It does not protect against someone left alone at the computer who
     opens the extension's developer tools (in Chrome and Edge the manual install already turns
     developer mode on): they can read `storage.session` and use the IndexedDB session key to take
     the `cfb1.pin.` copy and attack it offline as above, or leave code in the background page that
     captures the PIN and the keys at the next unlock (the same holds, without a PIN, for the master
     password at the next sign-in). The system may also move `storage.session` to swap or to the
     hibernation image, next to the IndexedDB key ("non-extractable" is an API rule, not protection
     on disk): without disk encryption, the copy can be attacked from there. Against that: lock the
     computer screen when leaving, use disk encryption, a PIN with more digits, no dates or
     sequences, and lock for good ("Sign in with the master password") or close the browser when
     leaving the computer for longer.

---

## 6. Application credential, authentication and cache

### 6.1 Application token (`COFFREBOX_TOKEN`)

Creating an application generates `x25519_sk` (32B) and `ed25519_seed` (32B) in the client, sends
only the public keys to the server to register `app_id` (UUID, 16B) and builds locally the token,
which is shown **only once**:

```text
body_112B = app_id_16B || x25519_sk_32B || ed25519_seed_32B || owner_sign_pk_32B
crc_4B    = CRC32_IEEE_BE(b"cfb1_app_" || body_112B)
token     = "cfb1_app_" + b64url(body_112B || crc_4B)
```

- Binary length: `112 + 4 = 116` bytes (`155` `b64url` characters, `164` characters in total with
  `cfb1_app_`).
- The CRC32 exists **only** to detect truncation or copy errors in environment variables before
  any network call.
- The `owner_sign_pk` inside the token is an **immutable trust anchor (*pinned root*)**: even a
  fully compromised server cannot sign manifests or VK envelopes the application accepts without
  the vault owner's Ed25519 private key. The CLI writes there the owner key it verified locally
  (§5.6), never the one that comes in the snapshot.
- **Expiry and rotation live on the server, not in the token:** `expires_at` (90 days by default,
  1 to 365, no "never"; credentials created before this have no expiry) and, on a rotation
  (`coffre app rotate`), `retires_at` (a window of 0 to 168 h, 24 h by default) and the link to
  the replaced application. The format above does not change. Expiry is access control, not
  cryptography: a compromised server can extend it, but never opened anything without the
  application's key. A rotation does not rotate the VK and does not give a leaked key a new
  lease, because the server refuses to repeat the `app_id` or the keys of another application of
  the vault; a leaked credential is still revoked (§5.5).

### 6.2 Ed25519 challenge-response and access token

1. `POST /api/v1/apps/auth/challenge { "app_id": "<uuid>" }`
   - The server generates a 32-byte random `nonce` with `getrandom`, stores it with
     `expires_at = now() + 60s` and `used_at = NULL`, and returns the `nonce` as `b64url`.
2. The SDK signs in the client:
   ```text
   challenge_msg = b"coffrebox/v1/app-auth" || app_id_16B || nonce_32B   // 21 + 16 + 32 = 69 bytes
   sig           = Ed25519.Sign(app_ed25519_sk, challenge_msg)
   ```
3. `POST /api/v1/apps/auth/token { "app_id": "<uuid>", "nonce": "<b64url_32B>", "signature": "cfb1.sig.<b64url_64B>" }`
   - The server consumes the challenge atomically (only an unused, unexpired challenge for that
     `app_id` and nonce hash is accepted, and it is marked used in the same statement), refuses a
     revoked, expired (`401 app_expired`) or replaced application past its rotation window
     (`401 app_replaced`) — a refusal that also applies to the challenge (recorded as
     `app.auth.refused` in the vault's audit trail, at most once every 10 minutes per application
     and reason) and to every request with an already issued access token — verifies `sig` with `verify_strict` against the application's
     registered signing key and issues an opaque access token `cfb1_at_<b64url_32B>` valid for
     **15 minutes (900 s)**, bound only to the application's `vault_id`.
   - The server stores **only `SHA-256(access_token_utf8)`**, never the token itself.

### 6.3 Full snapshot verification in the SDK and on-disk cache format

On `200 OK` from `GET /api/v1/vaults/{id}/snapshot`, the SDK (Rust, or TypeScript through WASM)
always runs, in this order:

1. Confirms `snapshot.manifest.vault_id == expected_vault_id` and
   `snapshot.manifest.revision >= cached_revision` (refuses a *rollback* with a `Tampered` error).
2. Verifies the Ed25519 signature of the canonical manifest against `owner_sign_pk` (or a
   `MemberRoster` signed by `owner_sign_pk`).
3. Verifies the Ed25519 `vk_sig` over the `sealed_vk` envelope addressed to `app_id` and
   `snapshot.manifest.key_version`.
4. Opens `sealed_vk` with HPKE using the application's `x25519_sk` and the application AAD
   (`recipient_kind = 0x02`).
5. Checks that the delivered `items` have exactly the IDs, versions and `SHA-256` listed in the
   signed manifest (any extra, missing or mismatched item aborts everything with a `Tampered`
   error).
6. Decrypts each item with `XChaCha20-Poly1305`, checking its full AAD, and fills the in-memory
   cache for `ttlMs`.

**On-disk cache (shared by the TypeScript and Rust SDKs):**
- Path: `<cacheDir>/<app_id>/<vault_id>.snapshot` (directory mode `0700`, file `0600`, written to
  `<vault_id>.snapshot.tmp.<pid>` with `fsync` followed by an atomic `rename`).
- JSON content (`"v": 1`): **only the encrypted snapshot exactly as validated**, plus the local
  validation time:
  ```json
  {
    "fetched_at_ms": 1794969600000,
    "snapshot": { "... original encrypted envelopes and signatures ..." },
    "v": 1
  }
  ```
- **No plaintext value is ever written to disk.** When starting offline from the disk cache, the
  SDK reruns verification steps 1–6 with the `COFFREBOX_TOKEN` in memory and checks
  `now_ms - fetched_at_ms <= maxStaleMs`.
- On `401 Unauthorized` or `403 Forbidden` (revoked application), the SDK **immediately deletes**
  the `.snapshot` file, clears the in-memory cache and returns a typed `Revoked` error. When the
  `403` body has the `error.code` `read_only` or `plan_limit` (the plan of the vault's owner), it
  wipes the same way and the error is `PlanInactive` or `PlanLimit` (Rust SDK 0.5.0 and TS SDK 0.2.0).

## 7. Export (`coffre export`)

The CLI (since 0.8.0) and the web vault export a whole vault to an **age** file (`age-encryption.org/v1`)
encrypted with an **export passphrase**. Both the format and the tool are standard: the file opens with `coffre export open` or with any age
implementation (`age -d`), without the server and without the account.

**Exception to rules 1, 2 and 3 of §1.**
- The export's encryption is the age format's, through the `age` 0.13 crate, in `coffrebox-core` (the `exportar`
  module, behind the `export` feature, since core 0.4.0). The CLI and the web vault (through the WASM) call the same
  function and produce the same file; the core still does no I/O, and the caller reads and writes.
- The envelope is age's, with the `age-encryption.org/v1` header, not a `cfb1.` one. The document inside is
  versioned by `format` and `version`.
- No primitive was invented: age is a public specification (C2SP) with independent implementations. For the
  export only, the maintained `age`, `age-core`, `scrypt`, `hmac` and `hkdf` crates join rule 1's list. age's
  ChaCha20-Poly1305 is also used outside HPKE, safely: the content key is unique per file (HKDF from a random
  16-byte key and a random 16-byte nonce), and the chunks use a counter nonce (STREAM).

**Passphrase.**
- It is chosen on the spot, asked twice without echo, and needs at least 12 characters.
- It is not the master password and is derived from nothing in the account.
- `--passphrase-stdin` reads it from the first line of standard input, for scripts. Without the flag and without a
  terminal, the CLI refuses: it does not read the passphrase from just any stdin.

**Encryption** (`age::scrypt::Recipient` and `age::Encryptor::with_recipients`):
- one `scrypt` stanza, with a 16-byte salt and a work factor fixed at **18** (2^18, about 256 MiB), in the CLI and
  on the web: about 1 s in the browser, and below the `typage` cap of 20, so the file opens with any age tool. Up
  to CLI 0.9.0, the factor was the one age calibrated to about 1 s on the exporting machine, up to 21;
- the 16-byte file key is encrypted in the stanza with ChaCha20-Poly1305;
- the content follows in 64 KiB chunks with ChaCha20-Poly1305 (STREAM), and the header carries HMAC-SHA-256.

**On the web** (Phase 8):
- the page's WASM verifies the snapshot again against the local trust state, as when opening the vault, and builds
  the document through the core (`exportar_documento`);
- a *worker* encrypts with `exportar_cofre(document, passphrase)` in a WASM instance of its own. The 256 MiB scrypt
  stays out of the instance that holds the session's keys: if memory runs out, only the worker stops, and the memory
  comes back when it ends;
- the spreadsheet comes from `exportar_csv(document)`, only after the risk confirmation, which includes the formula
  risk;
- the server receives neither the passphrase nor the content. Before the download, the page records `vault.export`
  in the vault's audit trail, with the format only (`age` or `csv`). Without that record, the page downloads
  nothing. It is a page rule, not a barrier: whoever reads the vault has the same data without a record (through
  the browser console or by reading the items). The server accepts up to 30 records per hour per person and vault
  and answers 429 above that, so a loop cannot flood the vault's activity;
- the WASM does not expose opening exports: on wasm32, the factor-21 cap (2 GiB) does not fit in memory.

**Opening.** The CLI reads the whole file into memory (up to 256 MiB; the ciphertext is not secret), which also
works for a pipe, and checks it before asking for the passphrase:
- the age header must end (the `--- <mac>` line) within the first 4 KiB, because a huge header would keep the reader
  working endlessly;
- the scrypt work factor cannot exceed 21, which means 2 GiB of memory. A file made by another tool with factor 22
  or more only opens with `age -d`;
- the file must be passphrase-encrypted (`is_scrypt`).

age's own limit (up to 4 above the factor calibrated on the opening device) is replaced by the cap of 21, since
core 0.4.0: otherwise the factor-18 file from the web would not open on a slow or busy machine.

**Document** (UTF-8 JSON, inside age). Field names are a contract:

```json
{ "format": "coffrebox-export", "version": 1, "exported_at": "2026-12-09T12:00:00Z",
  "vault": { "id": "<uuid>", "name": "Payments API" },
  "items": [
    { "name": "DATABASE_URL", "kind": "segredo", "value": "…",
      "username": null, "url": null, "note": null, "totp": null },
    { "name": "certs/tls.pem", "kind": "arquivo", "value_base64": "…", "size": 1234,
      "username": null, "url": null, "note": null, "totp": null } ] }
```

- `kind` is `segredo`, `login` or `nota`, with the text in `value`; or `arquivo`, with the standard base64 of the
  bytes in `value_base64`, which is the same as the file item's (§5.3), and the size in `size`.
- `username`, `url`, `note` and `totp` appear in every item, `null` when empty.
- Items are sorted by name. Version history is not included.

**File rules.**
- The file is created `0600` and never replaces another one. After writing, the CLI checks whether the permission
  held (FAT/exFAT flash drives, network shares and some external volumes ignore it). If it did not, the CSV is
  deleted and the command exits with 3; the age file stays, with a warning on stderr, because it is still protected
  by the passphrase.
- The plaintext JSON only exists in memory, in buffers zeroed on the way out, and never touches the disk.
- An export only comes from an opened and verified vault (§5.6). A damaged file item stops the whole export, with
  instructions to save it again.

**`coffre export open`.**
- It runs without network and without a session, and lists the names.
- `NAME` shows one item with the rules of `get`: outside a terminal, only with `--reveal` (otherwise it exits with
  77), and raw bytes never on a terminal.
- A wrong passphrase, or a file encrypted with another one, exits with 5.
- A file that is not an export, is damaged, has an unknown version or is larger than 256 MiB exits with 3.

**CSV** (`export VAULT --csv --out F` and `export open FILE --csv --out F`):
- columns `name,kind,value,username,url,note,totp,encoding`, RFC 4180 with CRLF;
- file items in base64, with `encoding=base64`;
- values are not changed: a field, in any column, starting with `=`, `+`, `-`, `@`, tab or carriage return may be
  run as a formula by a spreadsheet. That goes in the warning, because changing the value would break the secret;
- the file is only written after the confirmation that states the risk, answered on a terminal. Without a terminal,
  only with `--yes`, and the warning goes to stderr;
- the file is created `0600` and never replaces another one.

**What it does not cover.**
- **The passphrase is the file's only protection.** Whoever takes the file can attack the passphrase offline,
  without a limit on attempts, paying the scrypt cost on each one. Hence the 12-character minimum; a long phrase is
  better.
  - The minimum only counts length (characters, the same count in the core, the CLI and the web): it does not
    measure strength.
  - With the fixed factor 18, each guess costs up to 8 times less than with a CLI 0.9.0 export made on a fast
    machine (which calibrated up to 21), and 2 to 4 times less on an ordinary machine. On a long passphrase the
    difference is small; on a weak one, not even 21 would help.
- **The file is not signed.** Whoever knows the passphrase can build another file with the same format. `open` does
  not prove origin: an export is a copy and a way out, not a trusted channel between people.
- **An exported copy stays valid forever.** Revoking access, removing a member or rotating the vault key later does
  not reach the file. Treat it as the vault itself.
- **The server only knows about exports made on the web.** Through the CLI, it is a vault read like any other: the
  audit trail records the read, not that a copy left. On the web, the page records `vault.export` before the
  download; a tampered browser can skip that record, so it shows normal use and does not prove no copy left.
- **What shows without the passphrase:** the scrypt work factor, in the header, and the file size, which hints at
  the volume of secrets.
- **Memory.** The plaintext document and the copies the CLI builds sit in buffers zeroed on the way out. Left out:
  - the internal standard-input buffer, which keeps the passphrase line with `--passphrase-stdin`;
  - the buffer the JSON reader uses for escaped strings (`\n`, `\"`) when opening;
  - the copies of the value that `export open NAME` builds to show it (text and JSON);
  - a passphrase over 1 KiB read from stdin, which reallocates the line;
  - whatever the system moves to swap or a core dump.
- **Permissions on Windows.** `0600` holds on Linux and macOS. On Windows, the file follows the folder's
  permissions.
