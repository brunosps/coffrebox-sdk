//! Export from the web vault (Phase 8, RF-7): the document built by the core from the verified
//! snapshot, the age file with the export passphrase and the CSV.

mod common;

use coffrebox_core::encoding::random_uuid_v4;
use coffrebox_core::exportar::{FATOR, abrir, conferir, fator_do_scrypt};
use coffrebox_core::manifest::VaultRole;
use coffrebox_core::vault::VaultKey;
use coffrebox_wasm::{exportar_cofre, exportar_csv, exportar_documento};
use common::*;

const PASSPHRASE: &str = "senha de exportação fictícia";
/// 2026-12-13T12:00:00Z
const AT: f64 = 1_797_163_200.0;

#[test]
fn owner_exports_a_file_that_the_core_opens() {
    let owner = Persona::new();
    let vk = VaultKey::generate().unwrap();
    let vault_id = random_uuid_v4().unwrap();
    let snap = own_vault(
        &owner,
        &vk,
        vault_id,
        3,
        vec![
            (
                random_uuid_v4().unwrap(),
                1,
                "DATABASE_URL",
                "postgres://ficticio",
            ),
            (
                random_uuid_v4().unwrap(),
                1,
                "API_KEY",
                "chave, com \"aspas\"",
            ),
        ],
    )
    .json();

    let doc = exportar_documento(&owner.session_json(), &snap, "", AT).unwrap();
    let v: serde_json::Value = serde_json::from_str(&doc).unwrap();
    assert_eq!(v["format"], "coffrebox-export");
    assert_eq!(v["version"], 1);
    assert_eq!(v["exported_at"], "2026-12-13T12:00:00Z");
    assert_eq!(v["vault"]["id"], vault_id.to_string());
    assert_eq!(v["items"][0]["name"], "API_KEY");
    assert_eq!(v["items"][1]["value"], "postgres://ficticio");

    let file = exportar_cofre(&doc, PASSPHRASE).unwrap();
    assert!(file.starts_with(b"age-encryption.org/v1\n"));
    assert_eq!(fator_do_scrypt(&file), Some(FATOR));
    let opened = abrir(conferir(file).unwrap(), PASSPHRASE).unwrap();
    assert_eq!(opened.items.len(), 2);
    assert_eq!(
        opened.items[0].value.as_deref(),
        Some("chave, com \"aspas\"")
    );

    let csv = exportar_csv(&doc).unwrap();
    assert!(csv.starts_with("name,kind,value,username,url,note,totp,encoding\r\n"));
    assert!(csv.contains("API_KEY,segredo,\"chave, com \"\"aspas\"\"\",,,,,\r\n"));
}

#[test]
fn short_passphrase_and_foreign_document_are_refused() {
    let owner = Persona::new();
    let vk = VaultKey::generate().unwrap();
    let snap = own_vault(&owner, &vk, random_uuid_v4().unwrap(), 1, vec![]).json();
    let doc = exportar_documento(&owner.session_json(), &snap, "", AT).unwrap();

    let short = exportar_cofre(&doc, "curta-demai").unwrap_err();
    assert!(
        short.message().starts_with("[EXPORT_SHORT_PASSPHRASE]"),
        "{}",
        short.message()
    );
    let other = doc.replace("coffrebox-export", "outro-formato");
    assert!(
        exportar_cofre(&other, PASSPHRASE)
            .unwrap_err()
            .message()
            .starts_with("[FORMAT]")
    );
    assert!(
        exportar_csv("{}")
            .unwrap_err()
            .message()
            .starts_with("[FORMAT]")
    );
    assert!(
        exportar_documento(&owner.session_json(), &snap, "", f64::NAN)
            .unwrap_err()
            .message()
            .starts_with("[FORMAT]")
    );
}

#[test]
fn a_reader_exports_only_after_verifying_the_owner() {
    let owner = Persona::new();
    let reader = Persona::new();
    let vk = VaultKey::generate().unwrap();
    let vault_id = random_uuid_v4().unwrap();
    let snap = Spec {
        vault_id,
        owner_user_id: owner.id,
        owner_signer: &owner.keys,
        roster: Some((
            2,
            vec![
                entry(&owner, VaultRole::Owner),
                entry(&reader, VaultRole::Viewer),
            ],
        )),
        writer: (owner.id, &owner.keys),
        grantor: (owner.id, &owner.keys),
        recipient: (reader.id, &reader.keys),
        vk: &vk,
        key_version: 1,
        revision: 2,
        items: vec![(random_uuid_v4().unwrap(), 1, "TOKEN", "ficticio")],
    }
    .json();

    // Without the owner verified in this browser, nothing is decrypted or exported.
    let refused = exportar_documento(&reader.session_json(), &snap, "", AT).unwrap_err();
    assert!(
        refused.message().starts_with("[TRUST_REQUIRED]"),
        "{}",
        refused.message()
    );

    let state = verified_state(&reader, &snap, &owner);
    let doc = exportar_documento(&reader.session_json(), &snap, &state, AT).unwrap();
    let v: serde_json::Value = serde_json::from_str(&doc).unwrap();
    assert_eq!(v["items"][0]["value"], "ficticio");
}
