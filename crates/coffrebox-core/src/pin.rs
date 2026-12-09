//! PIN that unlocks the browser extension again within the same browser session (`docs/CRYPTO.md`
//! §5.7).
//!
//! The extension seals the person's key pairs and session token under a key derived from the PIN
//! and keeps the envelope only in the browser's memory (`storage.session`). The extension enforces
//! the limit of five attempts; it only holds because the envelope never reaches disk. Anyone who
//! copies the envelope can try PINs offline, so the derivation is the master password's Argon2id
//! cost, to make each guess expensive.
//!
//! Envelope: `"cfb1.pin." || b64url(salt_16 || nonce_24 || XChaCha20-Poly1305(key, nonce, plaintext,
//! aad = "coffrebox/v1/extension-pin" || user_id_16))`, with `key = Argon2id_v0x13(pin, salt,
//! m = 64 MiB, t = 3, p = 1, 32 bytes)`. Changing any parameter needs a new prefix (`cfb1.pin2.`).

use argon2::Params;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::encoding::{b64url_decode, b64url_encode, fill_random};
use crate::error::{CoreError, Result};
use crate::kdf::argon2id_zeroized;

/// Prefix of the PIN envelope.
pub const PIN_ENVELOPE_PREFIX: &str = "cfb1.pin.";
/// Fewest digits a PIN may have.
pub const PIN_MIN_DIGITS: usize = 6;
/// Most digits a PIN may have.
pub const PIN_MAX_DIGITS: usize = 12;
/// Argon2id memory, in KiB (the master-password default, `kdf::DEFAULT_ARGON2_M_KIB`).
pub const PIN_ARGON2_M_KIB: u32 = 65_536;
/// Argon2id passes (the master-password default).
pub const PIN_ARGON2_T_COST: u32 = 3;
/// Argon2id lanes (the master-password default).
pub const PIN_ARGON2_P_COST: u32 = 1;

const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;
const AAD_LABEL: &[u8] = b"coffrebox/v1/extension-pin";

/// A PIN is 6 to 12 ASCII digits, nothing else (no spaces, no other scripts' digits).
pub fn pin_is_valid(pin: &str) -> bool {
    (PIN_MIN_DIGITS..=PIN_MAX_DIGITS).contains(&pin.len())
        && pin.bytes().all(|b| b.is_ascii_digit())
}

fn check_pin(pin: &str) -> Result<()> {
    if pin_is_valid(pin) {
        Ok(())
    } else {
        Err(CoreError::InvalidFormat("PIN must be 6 to 12 digits"))
    }
}

fn aad(user_id: Uuid) -> [u8; AAD_LABEL.len() + 16] {
    let mut aad = [0u8; AAD_LABEL.len() + 16];
    aad[..AAD_LABEL.len()].copy_from_slice(AAD_LABEL);
    aad[AAD_LABEL.len()..].copy_from_slice(user_id.as_bytes());
    aad
}

fn cipher(pin: &str, salt: &[u8; SALT_LEN]) -> Result<XChaCha20Poly1305> {
    let params = Params::new(
        PIN_ARGON2_M_KIB,
        PIN_ARGON2_T_COST,
        PIN_ARGON2_P_COST,
        Some(32),
    )
    .map_err(|_| CoreError::WeakKdfParams)?;
    let mut key = Zeroizing::new([0u8; 32]);
    argon2id_zeroized(params, pin.as_bytes(), salt, &mut key[..])?;
    Ok(XChaCha20Poly1305::new((&*key).into()))
}

fn seal_with_parts(
    pin: &str,
    user_id: Uuid,
    plaintext: &[u8],
    salt: [u8; SALT_LEN],
    nonce: [u8; NONCE_LEN],
) -> Result<String> {
    let ciphertext = cipher(pin, &salt)?
        .encrypt(
            &XNonce::from(nonce),
            Payload {
                msg: plaintext,
                aad: &aad(user_id),
            },
        )
        .map_err(|_| CoreError::DecryptionFailed)?;
    let mut wire = Vec::with_capacity(SALT_LEN + NONCE_LEN + ciphertext.len());
    wire.extend_from_slice(&salt);
    wire.extend_from_slice(&nonce);
    wire.extend_from_slice(&ciphertext);
    Ok(format!("{PIN_ENVELOPE_PREFIX}{}", b64url_encode(&wire)))
}

/// Encrypts `plaintext` for `user_id` under a key derived from `pin`, with a fresh salt and nonce
/// each time.
pub fn seal_with_pin(pin: &str, user_id: Uuid, plaintext: &[u8]) -> Result<String> {
    check_pin(pin)?;
    let mut salt = [0u8; SALT_LEN];
    fill_random(&mut salt)?;
    let mut nonce = [0u8; NONCE_LEN];
    fill_random(&mut nonce)?;
    seal_with_parts(pin, user_id, plaintext, salt, nonce)
}

/// Opens a PIN envelope sealed for `user_id`. A wrong PIN, another `user_id` and a tampered salt,
/// nonce or ciphertext give the same `DecryptionFailed`; only a malformed PIN or envelope gives
/// `InvalidFormat`, before any derivation.
pub fn open_with_pin(pin: &str, user_id: Uuid, envelope: &str) -> Result<Zeroizing<Vec<u8>>> {
    check_pin(pin)?;
    let raw = envelope
        .strip_prefix(PIN_ENVELOPE_PREFIX)
        .ok_or(CoreError::InvalidFormat("missing cfb1.pin. prefix"))?;
    let wire = b64url_decode(raw)?;
    if wire.len() < SALT_LEN + NONCE_LEN + TAG_LEN {
        return Err(CoreError::InvalidFormat("truncated PIN envelope"));
    }
    let (salt, rest) = wire.split_at(SALT_LEN);
    let (nonce, ciphertext) = rest.split_at(NONCE_LEN);
    let salt: [u8; SALT_LEN] = salt
        .try_into()
        .map_err(|_| CoreError::InvalidFormat("invalid salt"))?;
    let nonce: [u8; NONCE_LEN] = nonce
        .try_into()
        .map_err(|_| CoreError::InvalidFormat("invalid nonce"))?;
    cipher(pin, &salt)?
        .decrypt(
            &XNonce::from(nonce),
            Payload {
                msg: ciphertext,
                aad: &aad(user_id),
            },
        )
        .map(Zeroizing::new)
        .map_err(|_| CoreError::DecryptionFailed)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PIN: &str = "482193";
    const CLARO: &[u8] = br#"{"chaves":"ficticias"}"#;
    const PESSOA: Uuid = Uuid::from_u128(0x018f_3a00_0000_7000_8000_0000_0000_0001);

    fn adulterar(envelope: &str, posicao: usize) -> String {
        let mut wire = b64url_decode(envelope.strip_prefix(PIN_ENVELOPE_PREFIX).unwrap()).unwrap();
        wire[posicao] ^= 0x01;
        format!("{PIN_ENVELOPE_PREFIX}{}", b64url_encode(&wire))
    }

    #[test]
    fn same_cost_as_the_master_password() {
        assert_eq!(PIN_ARGON2_M_KIB, crate::kdf::DEFAULT_ARGON2_M_KIB);
        assert_eq!(PIN_ARGON2_T_COST, crate::kdf::DEFAULT_ARGON2_T_COST);
        assert_eq!(PIN_ARGON2_P_COST, crate::kdf::DEFAULT_ARGON2_P_COST);
    }

    #[test]
    fn pin_format() {
        for ok in ["123456", "000000", "123456789012"] {
            assert!(pin_is_valid(ok), "{ok}");
        }
        for ruim in [
            "",
            "12345",
            "1234567890123",
            "12345a",
            "123 456",
            " 123456",
            "123456\n",
            "١٢٣٤٥٦",
            "１２３４５６",
            "12345٦",
        ] {
            assert!(!pin_is_valid(ruim), "{ruim:?}");
            assert_eq!(
                seal_with_pin(ruim, PESSOA, CLARO).unwrap_err(),
                CoreError::InvalidFormat("PIN must be 6 to 12 digits")
            );
        }
    }

    #[test]
    fn right_pin_opens_and_every_other_failure_looks_the_same() {
        let envelope = seal_with_pin(PIN, PESSOA, CLARO).unwrap();
        assert!(envelope.starts_with(PIN_ENVELOPE_PREFIX));
        assert_eq!(
            open_with_pin(PIN, PESSOA, &envelope).unwrap().as_slice(),
            CLARO
        );

        // Wrong PIN, another person, and one bit changed in the salt, the nonce and the ciphertext.
        assert_eq!(
            open_with_pin("482194", PESSOA, &envelope).unwrap_err(),
            CoreError::DecryptionFailed
        );
        assert_eq!(
            open_with_pin(PIN, Uuid::from_u128(2), &envelope).unwrap_err(),
            CoreError::DecryptionFailed
        );
        let tamanho = b64url_decode(&envelope[PIN_ENVELOPE_PREFIX.len()..])
            .unwrap()
            .len();
        for posicao in [0, SALT_LEN, tamanho - 1] {
            assert_eq!(
                open_with_pin(PIN, PESSOA, &adulterar(&envelope, posicao)).unwrap_err(),
                CoreError::DecryptionFailed,
                "byte {posicao}"
            );
        }
    }

    #[test]
    fn malformed_pin_or_envelope_is_a_format_error() {
        let envelope = seal_with_parts(PIN, PESSOA, CLARO, [1; SALT_LEN], [2; NONCE_LEN]).unwrap();
        let corpo = &envelope[PIN_ENVELOPE_PREFIX.len()..];
        let curto = b64url_encode(&[0u8; SALT_LEN + NONCE_LEN + TAG_LEN - 1]);
        for ruim in [
            format!("cfb1.keyset.{corpo}"),
            PIN_ENVELOPE_PREFIX.to_owned(),
            format!("{PIN_ENVELOPE_PREFIX}!!"),
            format!("{PIN_ENVELOPE_PREFIX}AA=="),
            format!("{PIN_ENVELOPE_PREFIX}{curto}"),
        ] {
            assert!(
                matches!(
                    open_with_pin(PIN, PESSOA, &ruim).unwrap_err(),
                    CoreError::InvalidFormat(_)
                ),
                "{ruim}"
            );
        }
        assert!(matches!(
            open_with_pin("12345", PESSOA, &envelope).unwrap_err(),
            CoreError::InvalidFormat(_)
        ));
        // Exactly salt, nonce and tag, with an empty ciphertext: well formed, does not open.
        let minimo = b64url_encode(&[0u8; SALT_LEN + NONCE_LEN + TAG_LEN]);
        assert_eq!(
            open_with_pin(PIN, PESSOA, &format!("{PIN_ENVELOPE_PREFIX}{minimo}")).unwrap_err(),
            CoreError::DecryptionFailed
        );
    }

    #[test]
    fn every_seal_uses_a_new_salt_and_nonce() {
        let a = seal_with_pin(PIN, PESSOA, CLARO).unwrap();
        let b = seal_with_pin(PIN, PESSOA, CLARO).unwrap();
        assert_ne!(a, b);
        let bytes = |e: &str| b64url_decode(&e[PIN_ENVELOPE_PREFIX.len()..]).unwrap();
        let (a, b) = (bytes(&a), bytes(&b));
        assert_ne!(a[..SALT_LEN], b[..SALT_LEN]);
        assert_ne!(
            a[SALT_LEN..SALT_LEN + NONCE_LEN],
            b[SALT_LEN..SALT_LEN + NONCE_LEN]
        );
    }

    /// Fixed vector: a change in the parameters, the AAD or the layout breaks it and needs a new
    /// prefix.
    #[test]
    fn known_answer() {
        let envelope = seal_with_parts(PIN, PESSOA, CLARO, [1; SALT_LEN], [2; NONCE_LEN]).unwrap();
        assert_eq!(envelope, KNOWN_ENVELOPE);
        assert_eq!(
            open_with_pin(PIN, PESSOA, KNOWN_ENVELOPE)
                .unwrap()
                .as_slice(),
            CLARO
        );
    }

    /// Cross-checked with libsodium (PyNaCl 1.5.0: `pwhash.argon2id.kdf(32, pin, salt, opslimit=3,
    /// memlimit=64 MiB)` and `crypto_aead_xchacha20poly1305_ietf_encrypt`), an implementation
    /// independent of the `argon2` and `chacha20poly1305` crates.
    const KNOWN_ENVELOPE: &str = "cfb1.pin.AQEBAQEBAQEBAQEBAQEBAQICAgICAgICAgICAgICAgICAgICAgICAt4NcFi6Er7N_zXwf0yg6PXAanLq7oMrRXUWSvt1ov93IvM_si6M";
}
