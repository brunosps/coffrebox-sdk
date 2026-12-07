//! File items (`coffre set --file`): `file` gives the bytes, `file_names` lists them, and `get`/`all`
//! keep returning the base64 text as SDK 0.1 did.

mod common;

use std::collections::BTreeSet;

use coffrebox::{ClientConfig, Error, ExposeSecret};
use coffrebox_core::encoding::random_uuid_v4;
use coffrebox_core::item::ItemPayload;
use common::*;

#[tokio::test]
async fn file_items_give_their_bytes_and_text_stays_text() {
    let srv = FakeServer::start().await;
    let s = Scenario::new();
    let certificado: Vec<u8> = (0..3000u32).map(|i| (i % 251) as u8).collect();
    let arquivo = ItemPayload::new_file("certs/tls.pem", &certificado).unwrap();
    let base64 = arquivo.valor.clone();
    let mut quebrado = ItemPayload::new_file("certs/velho.pem", b"abcdef").unwrap();
    quebrado.valor = "Y-JjZGVm".into();
    let id = || random_uuid_v4().unwrap();
    srv.serve(
        &s,
        s.snapshot_with(
            2,
            &[
                (
                    id(),
                    1,
                    ItemPayload::new_secret("DATABASE_URL", "postgres://ficticio"),
                ),
                (id(), 1, arquivo),
                (id(), 1, quebrado),
            ],
        ),
    );
    let client = coffrebox::Client::connect(
        ClientConfig::new(&srv.url, s.token()).with_cache_dir(temp_cache_dir("files")),
    )
    .await
    .unwrap();

    assert_eq!(
        client.file_names().await.unwrap(),
        BTreeSet::from(["certs/tls.pem".to_string(), "certs/velho.pem".to_string()])
    );
    assert_eq!(
        client.file("certs/tls.pem").await.unwrap().expose_secret(),
        certificado.as_slice()
    );
    assert_eq!(
        client.get("certs/tls.pem").await.unwrap().expose_secret(),
        base64
    );
    assert_eq!(client.all().await.unwrap().len(), 3);

    let erro = client.file("DATABASE_URL").await.unwrap_err();
    assert_eq!(
        erro,
        Error::NotAFile {
            key: "DATABASE_URL".to_string()
        }
    );
    assert_eq!(erro.code(), "COFFREBOX_NOT_A_FILE");
    let erro = client.file("certs/velho.pem").await.unwrap_err();
    assert_eq!(erro.code(), "COFFREBOX_INVALID_FILE");
    assert!(!erro.to_string().contains("Y-Jj"));
    assert_eq!(
        client.file("NAO_EXISTE").await.unwrap_err().code(),
        "COFFREBOX_NOT_FOUND"
    );

    client.close().await;
}
