//! `db_session_middleware` as an *external consumer* reaches it: through the
//! crate's public API and re-exports only. Compiled as a separate crate, so
//! the compilation is the test (the analogue of the in-crate
//! `store_from_the_crate_reexport_satisfies_the_bound`).

use actix_web_oidc_bff as bff;
use async_trait::async_trait;
use bff::{
    db_session_middleware, DbSessionStore, OidcBffConfig, RepoError, SessionRecord,
    SessionRepository,
};
use chrono::{DateTime, Utc};

/// The smallest possible repository: the wiring is under test, not storage.
struct NoopRepo;

#[async_trait]
impl SessionRepository for NoopRepo {
    async fn get(&self, _: &str) -> Result<Option<SessionRecord>, RepoError> {
        Ok(None)
    }
    async fn insert(&self, _: &SessionRecord) -> Result<(), RepoError> {
        Ok(())
    }
    async fn update(&self, _: &str, _: &str, _: DateTime<Utc>) -> Result<bool, RepoError> {
        Ok(false)
    }
    async fn touch(&self, _: &str, _: DateTime<Utc>) -> Result<(), RepoError> {
        Ok(())
    }
    async fn delete(&self, _: &str) -> Result<(), RepoError> {
        Ok(())
    }
}

fn config() -> OidcBffConfig {
    match OidcBffConfig::builder()
        .issuer_url("https://idp.example.com")
        .client_id("client")
        .client_secret("secret")
        .redirect_url("https://app.example.com/auth/callback")
        .generate_ephemeral_session_key()
        .build()
    {
        Ok(cfg) => cfg,
        Err(e) => panic!("test config must build: {e}"),
    }
}

#[test]
fn db_store_from_the_public_api_satisfies_db_session_middleware() {
    let cfg = config();
    let store = DbSessionStore::from_config(NoopRepo, &cfg);
    let _middleware: bff::actix_session::SessionMiddleware<DbSessionStore<NoopRepo>> =
        db_session_middleware(store, &cfg);
}
