//! `Client::vault`: the ID and the decrypted name of the vault the credential opens, from the server
//! and from the encrypted disk cache when the server is down.

mod common;

use coffrebox::{Client, ClientConfig, blocking};
use common::*;

#[tokio::test]
async fn vault_gives_the_id_and_the_decrypted_name() {
    let srv = FakeServer::start().await;
    let s = Scenario::new();
    srv.serve(&s, s.rev(2));
    let cache = temp_cache_dir("vinfo");
    let client = Client::connect(ClientConfig::new(&srv.url, s.token()).with_cache_dir(&cache))
        .await
        .unwrap();
    let info = client.vault().await.unwrap();
    assert_eq!(info.id, s.vault_id.hyphenated().to_string());
    assert_eq!(info.name, "fictitious-api");
    let debug = format!("{info:?}");
    assert!(
        debug.contains(&info.id) && !debug.contains("fictitious-api"),
        "{debug}"
    );
    client.close().await;
    assert!(
        client.vault().await.is_err(),
        "a closed client has no vault"
    );

    // A second client with the same cache gets 304 and reuses the stored snapshot.
    let again = Client::connect(ClientConfig::new(&srv.url, s.token()).with_cache_dir(&cache))
        .await
        .unwrap();
    assert!(srv.not_modified() >= 1, "expected a 304");
    assert_eq!(again.vault().await.unwrap(), info);
    again.close().await;

    // Server down: the name comes from the encrypted disk cache.
    srv.set_down(true);
    let offline = Client::connect(ClientConfig::new(&srv.url, s.token()).with_cache_dir(&cache))
        .await
        .unwrap();
    assert_eq!(offline.vault().await.unwrap(), info);
}

#[test]
fn blocking_vault_matches_the_async_one() {
    let srv = FakeServer::start_in_thread();
    let s = Scenario::new();
    srv.serve(&s, s.rev(4));
    let client = blocking::connect(
        ClientConfig::new(&srv.url, s.token()).with_cache_dir(temp_cache_dir("vblk")),
    )
    .unwrap();
    let info = client.vault().unwrap();
    assert_eq!(info.id, s.vault_id.to_string());
    assert_eq!(info.name, "fictitious-api");
}
