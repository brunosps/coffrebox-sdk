use core::fmt;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use serde::{Deserialize, Deserializer, Serialize};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::encoding::{b64url_decode, b64url_encode, fill_random, sha256_hex};
use crate::error::{CoreError, Result};
use crate::vault::VaultKey;

pub const ITEM_ENVELOPE_PREFIX: &str = "cfb1.item.";

/// Largest content of a file item, in bytes (64 KiB). In standard base64 it takes 87,384
/// characters, below the 128 KiB Linux limit for one environment variable (`MAX_ARG_STRLEN`), so
/// an old CLI that puts every item in the environment keeps working (`docs/CRYPTO.md` §5.3).
pub const MAX_FILE_BYTES: usize = 64 * 1024;

/// Standard base64 length (with `=`) of `n` bytes.
const fn base64_len(n: usize) -> usize {
    n.div_ceil(3) * 4
}

/// `tamanho` given to a mark that cannot be read (not an object with a non-negative integer
/// `tamanho`). The vault still opens, and only this item fails in [`ItemPayload::bytes_do_arquivo`].
const UNREADABLE_MARK_SIZE: u64 = u64::MAX;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ItemKind {
    Segredo,
    Login,
    Nota,
}

/// Mark of a file item (`docs/CRYPTO.md` §5.3): a `segredo` whose `valor` is the standard base64
/// of the file bytes. Old clients ignore the field and see a text secret with the base64.
///
/// Field names are part of the encrypted wire format and stay as they are.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[non_exhaustive]
pub struct ArquivoMeta {
    /// Size of the decoded content, in bytes.
    pub tamanho: u64,
}

/// Full content of an item before encryption (including its `nome`, the item name).
///
/// Field names are part of the encrypted wire format (`docs/CRYPTO.md`) and stay as they are. They
/// are declared in lexicographic order, so the JSON keys come out sorted. `arquivo` is left out
/// when absent, so text items stay byte for byte as before.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ItemPayload {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "tolerant_mark"
    )]
    pub arquivo: Option<ArquivoMeta>,
    pub nome: String,
    pub nota: Option<String>,
    pub tipo: ItemKind,
    pub totp: Option<String>,
    pub url: Option<String>,
    pub usuario: Option<String>,
    pub v: u32,
    pub valor: String,
}

/// Reads the `arquivo` mark without failing the item: a mark of the wrong shape becomes a mark
/// whose bytes cannot be read, so it never takes the whole vault down (`docs/CRYPTO.md` §5.3).
fn tolerant_mark<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> core::result::Result<Option<ArquivoMeta>, D::Error> {
    let raw = Option::<serde_json::Value>::deserialize(deserializer)?;
    Ok(raw.map(|valor| {
        serde_json::from_value(valor).unwrap_or(ArquivoMeta {
            tamanho: UNREADABLE_MARK_SIZE,
        })
    }))
}

impl Zeroize for ItemPayload {
    fn zeroize(&mut self) {
        self.nome.zeroize();
        self.valor.zeroize();
        if let Some(ref mut s) = self.nota {
            s.zeroize();
        }
        if let Some(ref mut s) = self.totp {
            s.zeroize();
        }
        if let Some(ref mut s) = self.url {
            s.zeroize();
        }
        if let Some(ref mut s) = self.usuario {
            s.zeroize();
        }
    }
}

impl Drop for ItemPayload {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for ItemPayload {}

impl fmt::Debug for ItemPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ItemPayload")
            .field("v", &self.v)
            .field("tipo", &self.tipo)
            .field("arquivo", &self.arquivo.is_some())
            .field("nome", &"[REDACTED]")
            .field("valor", &"[REDACTED]")
            .finish()
    }
}

impl ItemPayload {
    pub fn new_secret(nome: impl Into<String>, valor: impl Into<String>) -> Self {
        Self {
            arquivo: None,
            nome: nome.into(),
            nota: None,
            tipo: ItemKind::Segredo,
            totp: None,
            url: None,
            usuario: None,
            v: crate::FORMAT_VERSION,
            valor: valor.into(),
        }
    }

    /// File item: a `segredo` with the [`ArquivoMeta`] mark and the standard base64 of `bytes`
    /// (RFC 4648 §4, with `=`). Refuses content above [`MAX_FILE_BYTES`].
    pub fn new_file(nome: impl Into<String>, bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_FILE_BYTES {
            return Err(CoreError::FileTooLarge {
                size: bytes.len(),
                max: MAX_FILE_BYTES,
            });
        }
        let mut item = Self::new_secret(nome, STANDARD.encode(bytes));
        item.arquivo = Some(ArquivoMeta {
            tamanho: bytes.len() as u64,
        });
        Ok(item)
    }

    /// Bytes of a file item. Checks the mark, the strict base64 and the declared size; any
    /// mismatch is an error of this item only (the snapshot still opens). Write paths that take a
    /// payload from outside call it before encrypting a file item.
    pub fn bytes_do_arquivo(&self) -> Result<Zeroizing<Vec<u8>>> {
        let meta = self
            .arquivo
            .ok_or(CoreError::InvalidFileItem("the item is not a file"))?;
        if self.tipo != ItemKind::Segredo {
            return Err(CoreError::InvalidFileItem("a file item must be a segredo"));
        }
        let tamanho = usize::try_from(meta.tamanho)
            .ok()
            .filter(|t| *t <= MAX_FILE_BYTES)
            .ok_or(CoreError::InvalidFileItem(
                "declared size above the maximum",
            ))?;
        if self.valor.len() != base64_len(tamanho) {
            return Err(CoreError::InvalidFileItem(
                "content length differs from the declared size",
            ));
        }
        // The decoder works on a buffer of 3 bytes per 4 characters. Reserving it up front means
        // it never reallocates, so no copy of the content is left behind unzeroized.
        let mut bytes = Zeroizing::new(Vec::with_capacity(self.valor.len() / 4 * 3));
        STANDARD
            .decode_vec(self.valor.as_bytes(), &mut bytes)
            .map_err(|_| CoreError::InvalidFileItem("invalid base64 content"))?;
        if bytes.len() != tamanho {
            return Err(CoreError::InvalidFileItem(
                "content size differs from the declared size",
            ));
        }
        Ok(bytes)
    }
}

fn item_aad(vault_id: Uuid, item_id: Uuid, item_version: u32, key_version: u32) -> [u8; 57] {
    let mut aad = [0u8; 57];
    aad[..17].copy_from_slice(b"coffrebox/v1/item");
    aad[17..33].copy_from_slice(vault_id.as_bytes());
    aad[33..49].copy_from_slice(item_id.as_bytes());
    aad[49..53].copy_from_slice(&item_version.to_be_bytes());
    aad[53..57].copy_from_slice(&key_version.to_be_bytes());
    aad
}

/// Counts the bytes a serializer writes, without storing them.
struct ByteCount(usize);

impl std::io::Write for ByteCount {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0 += buf.len();
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Plaintext JSON of an item in a buffer of the exact size: a growing buffer would leave freed,
/// unzeroized copies of the content behind (a file item reaches about 87 KB of JSON).
fn payload_json(payload: &ItemPayload) -> Result<Zeroizing<Vec<u8>>> {
    let mut count = ByteCount(0);
    serde_json::to_writer(&mut count, payload)
        .map_err(|_| CoreError::InvalidFormat("json item"))?;
    let mut json = Zeroizing::new(Vec::with_capacity(count.0));
    serde_json::to_writer(&mut *json, payload)
        .map_err(|_| CoreError::InvalidFormat("json item"))?;
    Ok(json)
}

/// Encrypts an item with `XChaCha20-Poly1305` under the VK and returns `(envelope, sha256_hex_64)`.
pub fn encrypt_item(
    vk: &VaultKey,
    vault_id: Uuid,
    item_id: Uuid,
    item_version: u32,
    key_version: u32,
    payload: &ItemPayload,
) -> Result<(String, String)> {
    let json_bytes = payload_json(payload)?;
    let mut nonce = [0u8; 24];
    fill_random(&mut nonce)?;
    let aad = item_aad(vault_id, item_id, item_version, key_version);

    let cipher = XChaCha20Poly1305::new(&Key::from(*vk.as_bytes()));
    let ct = cipher
        .encrypt(
            &XNonce::from(nonce),
            Payload {
                msg: &json_bytes,
                aad: &aad,
            },
        )
        .map_err(|_| CoreError::DecryptionFailed)?;

    let mut wire = Vec::with_capacity(24 + ct.len());
    wire.extend_from_slice(&nonce);
    wire.extend_from_slice(&ct);
    let sha = sha256_hex(&wire);
    let env = format!("{ITEM_ENVELOPE_PREFIX}{}", b64url_encode(&wire));
    Ok((env, sha))
}

/// Computes the SHA-256 hex (64 chars) of the binary bytes of the `cfb1.item.<b64url>` envelope.
pub fn item_ciphertext_sha256(envelope: &str) -> Result<String> {
    let raw_b64 = envelope
        .strip_prefix(ITEM_ENVELOPE_PREFIX)
        .ok_or(CoreError::InvalidFormat("missing cfb1.item. prefix"))?;
    let wire = b64url_decode(raw_b64)?;
    if wire.len() < 24 + 16 {
        return Err(CoreError::InvalidFormat("truncated item envelope"));
    }
    Ok(sha256_hex(&wire))
}

/// Decrypts an item, checking the whole AAD (`vault_id`, `item_id`, `item_version`, `key_version`).
pub fn decrypt_item(
    vk: &VaultKey,
    vault_id: Uuid,
    item_id: Uuid,
    item_version: u32,
    key_version: u32,
    envelope: &str,
) -> Result<ItemPayload> {
    let raw_b64 = envelope
        .strip_prefix(ITEM_ENVELOPE_PREFIX)
        .ok_or(CoreError::InvalidFormat("missing cfb1.item. prefix"))?;
    let wire = b64url_decode(raw_b64)?;
    if wire.len() < 24 + 16 {
        return Err(CoreError::InvalidFormat("truncated item envelope"));
    }
    let (nonce, ct) = wire.split_at(24);
    let aad = item_aad(vault_id, item_id, item_version, key_version);

    let nonce_arr: [u8; 24] = nonce
        .try_into()
        .map_err(|_| CoreError::InvalidFormat("invalid nonce"))?;
    let cipher = XChaCha20Poly1305::new(&Key::from(*vk.as_bytes()));
    let plain = Zeroizing::new(
        cipher
            .decrypt(&XNonce::from(nonce_arr), Payload { msg: ct, aad: &aad })
            .map_err(|_| CoreError::DecryptionFailed)?,
    );

    let parsed: ItemPayload =
        serde_json::from_slice(&plain).map_err(|_| CoreError::InvalidFormat("item json"))?;
    if parsed.v != crate::FORMAT_VERSION {
        return Err(CoreError::InvalidFormat("unsupported item version"));
    }
    Ok(parsed)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn arquivo_ficticio(n: usize) -> Vec<u8> {
        (0..n).map(|i| (i * 31 + 7) as u8).collect()
    }

    /// Byte-for-byte JSON of a text item as written by core 0.1.x (CLI 0.2.x to 0.4.x).
    #[test]
    fn text_item_json_is_unchanged() {
        let mut item = ItemPayload::new_secret("DATABASE_URL", "postgres://app_ficticio@db/app");
        item.nota = Some("Banco fictício".into());
        assert_eq!(
            serde_json::to_string(&item).unwrap(),
            concat!(
                r#"{"nome":"DATABASE_URL","nota":"Banco fictício","tipo":"segredo","totp":null,"#,
                r#""url":null,"usuario":null,"v":1,"valor":"postgres://app_ficticio@db/app"}"#
            )
        );
        let lido: ItemPayload =
            serde_json::from_str(&serde_json::to_string(&item).unwrap()).unwrap();
        assert_eq!(lido.arquivo, None);
        assert!(lido == item);
    }

    #[test]
    fn file_item_json_has_the_mark_first_and_padded_base64() {
        let item = ItemPayload::new_file("certs/tls.pem", b"abcd").unwrap();
        assert_eq!(
            serde_json::to_string(&item).unwrap(),
            concat!(
                r#"{"arquivo":{"tamanho":4},"nome":"certs/tls.pem","nota":null,"tipo":"segredo","#,
                r#""totp":null,"url":null,"usuario":null,"v":1,"valor":"YWJjZA=="}"#
            )
        );
    }

    #[test]
    fn file_item_round_trip_at_the_edges() {
        for n in [0, 1, 2, 3, 4, 1000, MAX_FILE_BYTES - 1, MAX_FILE_BYTES] {
            let bytes = arquivo_ficticio(n);
            let item = ItemPayload::new_file("chave.p12", &bytes).unwrap();
            assert_eq!(item.tipo, ItemKind::Segredo);
            assert_eq!(item.arquivo, Some(ArquivoMeta { tamanho: n as u64 }));
            assert_eq!(item.valor.len(), base64_len(n));
            let lidos = item.bytes_do_arquivo().unwrap();
            assert_eq!(lidos.as_slice(), bytes.as_slice());
            // The decoder filled the reserved buffer without reallocating.
            assert_eq!(lidos.capacity(), item.valor.len() / 4 * 3);
            let json = payload_json(&item).unwrap();
            assert_eq!(json.capacity(), json.len());

            let vk = VaultKey::generate().unwrap();
            let (vault, id) = (Uuid::from_u128(1), Uuid::from_u128(2));
            let (env, _) = encrypt_item(&vk, vault, id, 1, 1, &item).unwrap();
            let lido = decrypt_item(&vk, vault, id, 1, 1, &env).unwrap();
            assert!(lido == item);
            assert_eq!(
                lido.bytes_do_arquivo().unwrap().as_slice(),
                bytes.as_slice()
            );
        }
    }

    #[test]
    fn content_above_64_kib_is_refused() {
        assert_eq!(
            ItemPayload::new_file("grande.bin", &arquivo_ficticio(MAX_FILE_BYTES + 1)).unwrap_err(),
            CoreError::FileTooLarge {
                size: MAX_FILE_BYTES + 1,
                max: MAX_FILE_BYTES
            }
        );
        // In base64 the largest content still fits one Linux environment variable (128 KiB).
        assert!(base64_len(MAX_FILE_BYTES) + "NOME_DE_VARIAVEL=".len() < 128 * 1024);
    }

    #[test]
    fn broken_file_items_fail_with_the_check_that_caught_them() {
        const COMPRIMENTO: &str = "content length differs from the declared size";
        const BASE64: &str = "invalid base64 content";
        let base = ItemPayload::new_file("certs/tls.pem", b"abcdef").unwrap();
        let erro = |f: &dyn Fn(&mut ItemPayload)| {
            let mut item = base.clone();
            f(&mut item);
            item.bytes_do_arquivo().unwrap_err()
        };
        let motivo = |m: &'static str| CoreError::InvalidFileItem(m);

        // Declared size differs from the content: same base64 length, then a different one.
        assert_eq!(
            erro(&|i| i.arquivo = Some(ArquivoMeta { tamanho: 5 })),
            motivo("content size differs from the declared size")
        );
        assert_eq!(
            erro(&|i| i.arquivo = Some(ArquivoMeta { tamanho: 7 })),
            motivo(COMPRIMENTO)
        );
        assert_eq!(
            erro(&|i| i.arquivo = Some(ArquivoMeta { tamanho: u64::MAX })),
            motivo("declared size above the maximum")
        );
        // Base64 that is not standard and canonical, at the right length, so the decoder decides.
        assert_eq!(erro(&|i| i.valor = "Y-JjZGVm".into()), motivo(BASE64));
        assert_eq!(erro(&|i| i.valor = "YWJ ZGVm".into()), motivo(BASE64));
        assert_eq!(erro(&|i| i.valor = "YWJjZGV=".into()), motivo(BASE64));
        let um = ItemPayload::new_file("um.bin", b"a").unwrap();
        let com_um = |valor: &str| {
            let mut item = um.clone();
            item.valor = valor.into();
            item.bytes_do_arquivo().unwrap_err()
        };
        assert_eq!(com_um("YR=="), motivo(BASE64), "non-zero trailing bits");
        assert_eq!(com_um("YQ"), motivo(COMPRIMENTO), "padding left out");
        // Mark on another kind, and a text item asked for bytes.
        assert_eq!(
            erro(&|i| i.tipo = ItemKind::Login),
            motivo("a file item must be a segredo")
        );
        assert_eq!(
            ItemPayload::new_secret("API_KEY", "ficticia")
                .bytes_do_arquivo()
                .unwrap_err(),
            motivo("the item is not a file")
        );
    }

    /// A mark of the wrong shape does not fail the item: only its bytes do.
    #[test]
    fn unreadable_marks_fail_only_the_bytes() {
        let item_com = |marca: &str| -> ItemPayload {
            serde_json::from_str(&format!(
                concat!(
                    r#"{{"arquivo":{},"nome":"certs/tls.pem","nota":null,"tipo":"segredo","#,
                    r#""totp":null,"url":null,"usuario":null,"v":1,"valor":"YWJjZA=="}}"#
                ),
                marca
            ))
            .unwrap()
        };
        for marca in [
            r#""x""#,
            "{}",
            r#"{"tamanho":-1}"#,
            r#"{"tamanho":"4"}"#,
            "1e3",
        ] {
            let item = item_com(marca);
            assert_eq!(item.valor, "YWJjZA==");
            assert_eq!(
                item.bytes_do_arquivo().unwrap_err(),
                CoreError::InvalidFileItem("declared size above the maximum"),
                "{marca}"
            );
        }
        // An explicit `null` is no mark, and an extra field in the mark is ignored.
        assert_eq!(item_com("null").arquivo, None);
        let extra = item_com(r#"{"tamanho":4,"futuro":true}"#);
        assert_eq!(extra.bytes_do_arquivo().unwrap().as_slice(), b"abcd");
    }

    /// Frozen copy of `ItemPayload` from core 0.1.x (CLI 0.2.1, SDKs 0.1.0): same fields and
    /// derives, no `arquivo`. Do not update it with the real struct.
    #[derive(Serialize, Deserialize)]
    struct ItemPayloadAntigo {
        nome: String,
        nota: Option<String>,
        tipo: ItemKind,
        totp: Option<String>,
        url: Option<String>,
        usuario: Option<String>,
        v: u32,
        valor: String,
    }

    #[test]
    fn old_clients_read_a_file_item_as_a_text_secret_and_keep_its_content() {
        let bytes = arquivo_ficticio(3000);
        let novo = ItemPayload::new_file("kube/config", &bytes).unwrap();
        let json = serde_json::to_string(&novo).unwrap();

        let antigo: ItemPayloadAntigo = serde_json::from_str(&json).unwrap();
        assert_eq!(antigo.v, 1);
        assert_eq!(antigo.tipo, ItemKind::Segredo);
        assert_eq!(antigo.nome, "kube/config");
        assert_eq!(antigo.valor, STANDARD.encode(&bytes));

        // An old client that writes the item back drops the mark but keeps the base64.
        let regravado = serde_json::to_string(&antigo).unwrap();
        let lido: ItemPayload = serde_json::from_str(&regravado).unwrap();
        assert_eq!(lido.arquivo, None);
        assert_eq!(STANDARD.decode(&lido.valor).unwrap(), bytes);
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]

        #[test]
        fn prop_file_item_round_trip(bytes in proptest::collection::vec(any::<u8>(), 0..4096)) {
            let item = ItemPayload::new_file("arquivo.bin", &bytes).unwrap();
            let json = serde_json::to_vec(&item).unwrap();
            let lido: ItemPayload = serde_json::from_slice(&json).unwrap();
            let lidos = lido.bytes_do_arquivo().unwrap();
            prop_assert_eq!(lidos.as_slice(), bytes.as_slice());
        }
    }
}
