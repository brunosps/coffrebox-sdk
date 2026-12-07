//! Several items in one mutation (the web `.env` import): one revision, new items and replaced ones
//! together, and the limits the browser relies on.

mod common;

use coffrebox_core::encoding::random_uuid_v4;
use coffrebox_core::item::{ItemPayload, MAX_FILE_BYTES, decrypt_item};
use coffrebox_core::manifest::VaultManifest;
use coffrebox_core::vault::VaultKey;
use coffrebox_wasm::{MAX_ITEMS_PER_MUTATION, prepare_item_upsert, prepare_items_upsert};
use common::*;
use uuid::Uuid;

struct Cofre {
    owner: Persona,
    vk: VaultKey,
    vault_id: Uuid,
    existente: Uuid,
    outro: Uuid,
    snap: String,
}

fn cofre() -> Cofre {
    let owner = Persona::new();
    let vk = VaultKey::generate().unwrap();
    let vault_id = random_uuid_v4().unwrap();
    let existente = random_uuid_v4().unwrap();
    let outro = random_uuid_v4().unwrap();
    let snap = own_vault(
        &owner,
        &vk,
        vault_id,
        4,
        vec![
            (existente, 3, "DATABASE_URL", "postgres://antigo-ficticio"),
            (outro, 1, "REDIS_URL", "redis://ficticio"),
        ],
    )
    .json();
    Cofre {
        owner,
        vk,
        vault_id,
        existente,
        outro,
        snap,
    }
}

fn lista(itens: &[(Option<Uuid>, &str, &str)]) -> String {
    serde_json::to_string(
        &itens
            .iter()
            .map(|(id, nome, valor)| {
                serde_json::json!({ "id": id, "payload": ItemPayload::new_secret(*nome, *valor) })
            })
            .collect::<Vec<_>>(),
    )
    .unwrap()
}

#[test]
fn new_and_replaced_items_go_in_one_revision() {
    let c = cofre();
    let itens = lista(&[
        (None, "SENTRY_DSN", "https://ficticio@sentry.exemplo/1"),
        (
            Some(c.existente),
            "DATABASE_URL",
            "postgres://novo-ficticio",
        ),
        (None, "SMTP_PASSWORD", "senha-ficticia"),
    ]);
    let out = prepare_items_upsert(&c.owner.session_json(), &c.snap, "", &itens).unwrap();
    let body: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(body["expected_revision"], 4);
    assert!(body["deletes"].as_array().unwrap().is_empty());
    let ups = body["upserts"].as_array().unwrap();
    assert_eq!(ups.len(), 3);

    let mut nomes = Vec::new();
    for up in ups {
        let id: Uuid = serde_json::from_value(up["id"].clone()).unwrap();
        let versao = up["version"].as_u64().unwrap() as u32;
        if id == c.existente {
            assert_eq!(versao, 4, "substituir sobe a versão do item existente");
        } else {
            assert_eq!(versao, 1);
            assert_ne!(id, c.outro);
        }
        let p = decrypt_item(
            &c.vk,
            c.vault_id,
            id,
            versao,
            1,
            up["ciphertext"].as_str().unwrap(),
        )
        .unwrap();
        nomes.push((p.nome.clone(), p.valor.clone()));
    }
    assert!(nomes.contains(&("DATABASE_URL".into(), "postgres://novo-ficticio".into())));
    assert!(nomes.contains(&(
        "SENTRY_DSN".into(),
        "https://ficticio@sentry.exemplo/1".into()
    )));

    // O manifesto assinado lista o item que ficou de fora (REDIS_URL) e os três gravados, sem repetir.
    let m = VaultManifest::parse_canonical(body["manifest"].as_str().unwrap()).unwrap();
    assert_eq!(m.revision, 5);
    assert_eq!(m.items.len(), 4);
    assert!(m.items.iter().any(|e| e.id == c.outro && e.version == 1));
    assert_eq!(m.items.iter().filter(|e| e.id == c.existente).count(), 1);
    for up in ups {
        let id: Uuid = serde_json::from_value(up["id"].clone()).unwrap();
        let e = m.items.iter().find(|e| e.id == id).unwrap();
        assert_eq!(e.sha256, up["sha256"].as_str().unwrap());
    }
}

#[test]
fn one_item_still_goes_through_the_same_path() {
    let c = cofre();
    let out = prepare_item_upsert(
        &c.owner.session_json(),
        &c.snap,
        "",
        Some(c.outro.to_string()),
        &serde_json::to_string(&ItemPayload::new_secret(
            "REDIS_URL",
            "redis://novo-ficticio",
        ))
        .unwrap(),
    )
    .unwrap();
    let body: serde_json::Value = serde_json::from_str(&out).unwrap();
    let ups = body["upserts"].as_array().unwrap();
    assert_eq!(ups.len(), 1);
    assert_eq!(ups[0]["version"], 2);
    let m = VaultManifest::parse_canonical(body["manifest"].as_str().unwrap()).unwrap();
    assert_eq!(m.items.len(), 2);
}

#[test]
fn refuses_empty_too_many_repeated_or_malformed_lists() {
    let c = cofre();
    let sessao = c.owner.session_json();
    let erro = |itens: &str| prepare_items_upsert(&sessao, &c.snap, "", itens).unwrap_err();

    assert!(erro("[]").message().starts_with("[FORMAT]"));
    assert!(erro("{\"id\": null}").message().starts_with("[FORMAT]"));
    assert!(
        erro("[{\"id\": null}]").message().starts_with("[FORMAT]"),
        "sem payload"
    );

    let repetido = lista(&[
        (Some(c.existente), "DATABASE_URL", "a"),
        (Some(c.existente), "DATABASE_URL", "b"),
    ]);
    assert!(erro(&repetido).message().contains("twice"));

    let nomes: Vec<String> = (0..=MAX_ITEMS_PER_MUTATION)
        .map(|i| format!("VAR_{i}"))
        .collect();
    let muitos: Vec<(Option<Uuid>, &str, &str)> =
        nomes.iter().map(|n| (None, n.as_str(), "x")).collect();
    assert!(erro(&lista(&muitos)).message().starts_with("[FORMAT]"));
    assert!(
        prepare_items_upsert(
            &sessao,
            &c.snap,
            "",
            &lista(&muitos[..MAX_ITEMS_PER_MUTATION])
        )
        .is_ok()
    );
}

/// The browser writes items from the JSON it got from the snapshot. A file item keeps its `arquivo`
/// mark and its bytes through both write paths (RF-11.1, RF-11.5).
#[test]
fn file_items_keep_their_mark_when_written_by_the_browser() {
    let c = cofre();
    let certificado: Vec<u8> = (0..1500u32).map(|i| (i % 253) as u8).collect();
    let arquivo = ItemPayload::new_file("certs/tls.pem", &certificado).unwrap();

    let lote = serde_json::to_string(&[
        serde_json::json!({ "id": null, "payload": arquivo }),
        serde_json::json!({
            "id": c.outro,
            "payload": ItemPayload::new_secret("REDIS_URL", "redis://novo-ficticio"),
        }),
    ])
    .unwrap();
    let um = serde_json::to_string(&arquivo).unwrap();
    assert!(um.starts_with(r#"{"arquivo":{"tamanho":1500},"#));

    let saidas = [
        prepare_items_upsert(&c.owner.session_json(), &c.snap, "", &lote).unwrap(),
        prepare_item_upsert(
            &c.owner.session_json(),
            &c.snap,
            "",
            Some(c.existente.to_string()),
            &um,
        )
        .unwrap(),
    ];
    for out in saidas {
        let body: serde_json::Value = serde_json::from_str(&out).unwrap();
        let mut achou = false;
        for up in body["upserts"].as_array().unwrap() {
            let id: Uuid = serde_json::from_value(up["id"].clone()).unwrap();
            let p = decrypt_item(
                &c.vk,
                c.vault_id,
                id,
                up["version"].as_u64().unwrap() as u32,
                1,
                up["ciphertext"].as_str().unwrap(),
            )
            .unwrap();
            if p.nome == "certs/tls.pem" {
                achou = true;
                assert_eq!(p.arquivo, arquivo.arquivo);
                assert_eq!(
                    p.bytes_do_arquivo().unwrap().as_slice(),
                    certificado.as_slice()
                );
            } else {
                assert_eq!(p.arquivo, None);
            }
        }
        assert!(achou);
    }
}

/// The browser cannot write a file item whose mark does not match its content, nor one above the
/// 64 KiB limit that keeps old clients working.
#[test]
fn refuses_file_items_that_do_not_match_or_are_too_large() {
    let c = cofre();
    let sessao = c.owner.session_json();
    let com = |ajuste: &dyn Fn(&mut serde_json::Value)| {
        let mut payload =
            serde_json::to_value(ItemPayload::new_file("certs/tls.pem", b"abcdef").unwrap())
                .unwrap();
        ajuste(&mut payload);
        let lote = serde_json::json!([{ "id": null, "payload": payload }]).to_string();
        prepare_items_upsert(&sessao, &c.snap, "", &lote)
    };

    assert!(com(&|_| {}).is_ok());
    let erros = [
        com(&|p| p["arquivo"]["tamanho"] = 5.into()).unwrap_err(),
        com(&|p| p["valor"] = "Y-JjZGVm".into()).unwrap_err(),
        com(&|p| p["tipo"] = "login".into()).unwrap_err(),
        com(&|p| {
            // Valid base64 of MAX_FILE_BYTES + 3 bytes, with the matching size.
            let maximo = vec![b'x'; MAX_FILE_BYTES];
            let base = ItemPayload::new_file("grande.bin", &maximo).unwrap();
            p["valor"] = format!("{}AAAA", base.valor).into();
            p["arquivo"]["tamanho"] = (MAX_FILE_BYTES + 3).into();
        })
        .unwrap_err(),
    ];
    for erro in erros {
        assert!(
            erro.message().starts_with("[FORMAT] invalid file item"),
            "{}",
            erro.message()
        );
    }
}
