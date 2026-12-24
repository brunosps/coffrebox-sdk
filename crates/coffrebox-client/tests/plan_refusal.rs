//! A `403` whose body says the owner's plan is the reason: its own error, with the same cache wipe as a
//! revocation. Any other `401` or `403` is still a revocation.

mod common;

use coffrebox::{Client, ClientConfig, Error, ExposeSecret};
use common::*;

const READ_ONLY: &str = r#"{"error":{"code":"read_only","message":"fictitious server message"}}"#;
const PLAN_LIMIT: &str = r#"{"error":{"code":"plan_limit","message":"fictitious server message"}}"#;
const FORBIDDEN: &str = r#"{"error":{"code":"forbidden","message":"fictitious server message"}}"#;

#[tokio::test]
async fn a_refusal_wipes_the_cache_and_reads_come_back_when_it_is_over() {
    for (status, body, expected) in [
        (403, READ_ONLY, Error::PlanInactive),
        (403, PLAN_LIMIT, Error::PlanLimit),
        (403, FORBIDDEN, Error::Revoked),
        (403, "", Error::Revoked),
        (401, READ_ONLY, Error::Revoked),
    ] {
        let case = format!("{status} {body}");
        let srv = FakeServer::start().await;
        let s = Scenario::new();
        srv.serve(&s, s.rev(2));
        let cache = temp_cache_dir("plan");
        let app_cache = cache.join(s.app_id().to_string());
        let client = Client::connect(ClientConfig::new(&srv.url, s.token()).with_cache_dir(&cache))
            .await
            .unwrap();
        assert!(app_cache.exists(), "{case}");

        srv.refuse_snapshot(Some((status, body)));
        assert_eq!(client.refresh().await, Err(expected.clone()), "{case}");
        assert!(!app_cache.exists(), "{case}: the disk cache is still there");
        assert!(client.credential_validity().await.is_none(), "{case}");
        // Nothing is left in memory: the next read asks the server again.
        assert_eq!(
            client.get("DATABASE_URL").await.err(),
            Some(expected),
            "{case}"
        );

        srv.refuse_snapshot(None);
        let value = client.get("DATABASE_URL").await.unwrap();
        assert_eq!(value.expose_secret(), DB_V1, "{case}");
        assert!(app_cache.exists(), "{case}");
    }
}

#[tokio::test]
async fn after_the_refusal_there_is_no_cache_to_fall_back_to() {
    let srv = FakeServer::start().await;
    let s = Scenario::new();
    srv.serve(&s, s.rev(2));
    let cache = temp_cache_dir("plan-down");
    let client = Client::connect(ClientConfig::new(&srv.url, s.token()).with_cache_dir(&cache))
        .await
        .unwrap();
    srv.refuse_snapshot(Some((403, READ_ONLY)));
    assert_eq!(client.refresh().await, Err(Error::PlanInactive));
    srv.set_down(true);
    assert!(matches!(
        client.get("DATABASE_URL").await,
        Err(Error::Offline { .. })
    ));
}
