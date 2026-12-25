//! Shared test doubles and helpers (`#[cfg(test)]` only).
//!
//! - [`InMemoryRepo`] / [`FailingDeleteRepo`]: [`SessionRepository`] doubles
//!   with per-method call counters.
//! - [`captured_logs`]: a process-global capturing `log::Log`. Tests run in
//!   parallel, so filter by a substring unique to the test (e.g. its session
//!   key prefix).
//! - [`mock_idp`]: a signing key, provider metadata and a local token
//!   endpoint for exercising a full callback.

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};
use std::thread::ThreadId;

use async_trait::async_trait;
use chrono::{DateTime, Utc};

use crate::store::{encode_state, RepoError, SessionRecord, SessionRepository, State};

// ---------------------------------------------------------------------------
// InMemoryRepo
// ---------------------------------------------------------------------------

/// In-memory [`SessionRepository`] that counts every call and records the keys
/// passed to `delete`, `touch` and `insert`.
///
/// `update()` returns `Ok(true)` when the key exists and `Ok(false)` when it
/// does not; `touch()` only updates an existing row and never inserts — both
/// per the [`SessionRepository`] contract.
#[derive(Default)]
pub(crate) struct InMemoryRepo {
    rows: Mutex<HashMap<String, SessionRecord>>,
    deletes: Mutex<Vec<String>>,
    touches: Mutex<Vec<String>>,
    inserts: Mutex<Vec<String>>,
    gets: AtomicUsize,
    updates: AtomicUsize,
    /// When set, `get()` returns this error instead of consulting `rows`.
    get_error: Mutex<Option<String>>,
}

impl InMemoryRepo {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Insert `record` verbatim, bypassing the counters.
    pub(crate) fn seed(&self, record: SessionRecord) {
        self.rows
            .lock()
            .unwrap()
            .insert(record.session_key.clone(), record);
    }

    /// Insert a row for `key` whose `state` is `state` written through the
    /// store's own encoder, bypassing the counters. Use raw [`Self::seed`]
    /// only for format-rejection tests.
    pub(crate) fn seed_state(&self, key: &str, state: &State, expires_at: DateTime<Utc>) {
        self.seed(SessionRecord {
            session_key: key.to_owned(),
            state: encode_state(state).expect("test state must encode"),
            expires_at,
        });
    }

    pub(crate) fn deleted_keys(&self) -> Vec<String> {
        self.deletes.lock().unwrap().clone()
    }

    pub(crate) fn get_count(&self) -> usize {
        self.gets.load(Ordering::SeqCst)
    }

    pub(crate) fn update_count(&self) -> usize {
        self.updates.load(Ordering::SeqCst)
    }

    pub(crate) fn touch_count(&self) -> usize {
        self.touches.lock().unwrap().len()
    }

    pub(crate) fn insert_count(&self) -> usize {
        self.inserts.lock().unwrap().len()
    }

    pub(crate) fn delete_count(&self) -> usize {
        self.deletes.lock().unwrap().len()
    }

    pub(crate) fn row_count(&self) -> usize {
        self.rows.lock().unwrap().len()
    }

    pub(crate) fn get_row(&self, key: &str) -> Option<SessionRecord> {
        self.rows.lock().unwrap().get(key).cloned()
    }

    pub(crate) fn fail_get_with(&self, msg: &str) {
        *self.get_error.lock().unwrap() = Some(msg.to_string());
    }
}

#[async_trait]
impl SessionRepository for InMemoryRepo {
    async fn get(&self, session_key: &str) -> Result<Option<SessionRecord>, RepoError> {
        self.gets.fetch_add(1, Ordering::SeqCst);
        if let Some(msg) = self.get_error.lock().unwrap().clone() {
            return Err(msg.into());
        }
        Ok(self.rows.lock().unwrap().get(session_key).cloned())
    }

    async fn insert(&self, record: &SessionRecord) -> Result<(), RepoError> {
        self.inserts
            .lock()
            .unwrap()
            .push(record.session_key.clone());
        self.rows
            .lock()
            .unwrap()
            .insert(record.session_key.clone(), record.clone());
        Ok(())
    }

    async fn update(
        &self,
        session_key: &str,
        state: &str,
        expires_at: DateTime<Utc>,
    ) -> Result<bool, RepoError> {
        self.updates.fetch_add(1, Ordering::SeqCst);
        let mut rows = self.rows.lock().unwrap();
        if let Some(rec) = rows.get_mut(session_key) {
            rec.state = state.to_owned();
            rec.expires_at = expires_at;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    async fn touch(&self, session_key: &str, expires_at: DateTime<Utc>) -> Result<(), RepoError> {
        self.touches.lock().unwrap().push(session_key.to_owned());
        let mut rows = self.rows.lock().unwrap();
        if let Some(rec) = rows.get_mut(session_key) {
            rec.expires_at = expires_at;
        }
        Ok(())
    }

    async fn delete(&self, session_key: &str) -> Result<(), RepoError> {
        self.rows.lock().unwrap().remove(session_key);
        self.deletes.lock().unwrap().push(session_key.to_owned());
        Ok(())
    }
}

/// Variant whose `delete()` always fails — verifies that a failing
/// best-effort delete does not propagate as an error. Every other method
/// delegates to an inner [`InMemoryRepo`] (exposed as `inner` for counters).
#[derive(Default)]
pub(crate) struct FailingDeleteRepo {
    pub(crate) inner: InMemoryRepo,
}

impl FailingDeleteRepo {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn seed_state(&self, key: &str, state: &State, expires_at: DateTime<Utc>) {
        self.inner.seed_state(key, state, expires_at);
    }
}

#[async_trait]
impl SessionRepository for FailingDeleteRepo {
    async fn get(&self, session_key: &str) -> Result<Option<SessionRecord>, RepoError> {
        self.inner.get(session_key).await
    }

    async fn insert(&self, record: &SessionRecord) -> Result<(), RepoError> {
        self.inner.insert(record).await
    }

    async fn update(
        &self,
        session_key: &str,
        state: &str,
        expires_at: DateTime<Utc>,
    ) -> Result<bool, RepoError> {
        self.inner.update(session_key, state, expires_at).await
    }

    async fn touch(&self, session_key: &str, expires_at: DateTime<Utc>) -> Result<(), RepoError> {
        self.inner.touch(session_key, expires_at).await
    }

    async fn delete(&self, _session_key: &str) -> Result<(), RepoError> {
        Err("simulated delete failure".into())
    }
}

// ---------------------------------------------------------------------------
// Capturing logger
// ---------------------------------------------------------------------------

struct CaptureLogger {
    lines: Mutex<Vec<(ThreadId, String)>>,
}

impl log::Log for CaptureLogger {
    fn enabled(&self, _: &log::Metadata<'_>) -> bool {
        true
    }

    fn log(&self, record: &log::Record<'_>) {
        if let Ok(mut lines) = self.lines.lock() {
            lines.push((
                std::thread::current().id(),
                format!("{} {}", record.level(), record.args()),
            ));
        }
    }

    fn flush(&self) {}
}

fn capture_logger() -> &'static CaptureLogger {
    static LOGGER: OnceLock<&'static CaptureLogger> = OnceLock::new();
    LOGGER.get_or_init(|| {
        let logger: &'static CaptureLogger = Box::leak(Box::new(CaptureLogger {
            lines: Mutex::new(Vec::new()),
        }));
        // Only this module installs a logger in tests; if something else got
        // there first, captured_logs() simply returns nothing and the
        // asserting test fails loudly rather than passing vacuously.
        let _ = log::set_logger(logger);
        log::set_max_level(log::LevelFilter::Trace);
        logger
    })
}

/// Install the capturing logger (idempotent). Call before the code under test.
pub(crate) fn init_log_capture() {
    capture_logger();
}

/// Every captured log line (formatted as `"LEVEL message"`) that contains
/// `needle`. Pick a needle unique to the calling test.
pub(crate) fn captured_logs(needle: &str) -> Vec<String> {
    captured(|_, line| line.contains(needle))
}

/// Like [`captured_logs`], limited to lines logged on the calling test's own
/// thread. For fixed-text lines that parallel tests also emit; mock servers
/// log on other threads, so never use this to prove something was *not* logged.
pub(crate) fn captured_logs_on_this_thread(needle: &str) -> Vec<String> {
    let current = std::thread::current().id();
    captured(|thread, line| thread == current && line.contains(needle))
}

fn captured(keep: impl Fn(ThreadId, &str) -> bool) -> Vec<String> {
    capture_logger()
        .lines
        .lock()
        .map(|lines| {
            lines
                .iter()
                .filter(|(thread, line)| keep(*thread, line))
                .map(|(_, line)| line.clone())
                .collect()
        })
        .unwrap_or_default()
}

// ---------------------------------------------------------------------------
// Mock IdP
// ---------------------------------------------------------------------------

/// A local mock IdP for full-callback tests.
///
/// A throwaway actix-web server on a random local port plays the token
/// endpoint, and ID tokens are signed with a test-only RSA key. Two flavours:
///
/// - [`metadata_for_mock_idp`](mock_idp::metadata_for_mock_idp): issuer
///   `https://idp.example.com`, key set embedded — no discovery, no JWKS fetch.
/// - [`start_mock_idp`](mock_idp::start_mock_idp) +
///   [`metadata_for_local_idp`](mock_idp::metadata_for_local_idp): the server
///   is its own issuer and serves discovery and JWKS, so a forced metadata
///   refresh succeeds.
pub(crate) mod mock_idp {
    use actix_web::{http::StatusCode, web, HttpResponse};
    use openidconnect::core::{
        CoreGenderClaim, CoreJsonWebKeySet, CoreJweContentEncryptionAlgorithm,
        CoreJwsSigningAlgorithm, CoreRsaPrivateSigningKey,
    };
    use openidconnect::{
        Audience, IdToken, IdTokenClaims, IssuerUrl, JsonWebKeyId, Nonce, PrivateSigningKey,
        StandardClaims, SubjectIdentifier,
    };
    use serde_json::json;

    use crate::oidc::{BffAdditionalClaims, BffProviderMetadata};

    /// Test-only RSA private key (PKCS#1 PEM), generated solely for signing
    /// mock ID tokens. Never used outside `#[cfg(test)]`.
    const TEST_RSA_PRIV_KEY_PEM: &str = "-----BEGIN RSA PRIVATE KEY-----
MIIEpAIBAAKCAQEAsz4+Sdz8g9PKOq0EVcEdOcJsrera0dwKK+Bijsp5TkSH9BtO
2r8MvovVUlKhmS4zLqI/J2Ls4F0hs2YIQczOG/YhOBTTi9aSewtTmmpFgTjzKnT5
guDyS32YBAiawUB0pFDmCk6TcQGtGORqafj0e2rkHO0iyjCIreFvMO2mNmom0NcR
j4XqGaX8Vah75J0edLyAFC+McJNiehYm/wh4DZ4ekAcicblbWHxZlDazNyXoELlI
/tVQvEvecygJo2wmHZ7vE5UAoIXLFzYKj6jtSk13LtJOX1Z2KqKJxKapFWLfy+NV
wM1d2IAcytNj3dFuKpnPSdPlYNQ1AhAmmR3lPQIDAQABAoIBAA7mdbceL7+ls4H9
MAcQ7qUGjJJIm7gmWpIbLRZBrqPa/pJEUuHMT/rnFOyrAdQCCy8tPaLAjoB4PXz0
Vmth4yBf7ZMD6DIPvE2OO3zyqKR9X3mAD93ZZUrxPdnX/UVjXk7qirUAozEZupH/
Kvl0QJ6h3CSrceDs9++8dcnTd6W+OX8BwG/0+jhwzLf3PVaCcvHOXGWHBMkcBRCw
Axy6a2yb4FNEsU1PIBWRQ4e5COPkuK6sJSWoL54HiTunLnGbFq8PAkbFt/YilAVD
+7/71jJKJx4olcRDjo6SRHFYUIg5YA5KN0tSpZLsyRw7PX5Z9Rl9AyFjQu/TlZ9G
XMIwqQECgYEA7TbN563DGhzEGqlskPupWf7dBkZOJnuR0lWqZ5JW8/ZCd/19uFGd
XfaBQXfumdk+k+NoLWyty9cP6sjY/wOdLu0jXBWf1/uRNLBsrLtBd+sUvp7agypg
fsWjE1L6whXJRtRpUdiITlskrRk1dExZXD2lM5PFaL0XL+Dp0YH29XUCgYEAwXAo
A9V6KHMnj0+SgWIB++V1jStS0RZsyQ+Bv5PnpBcD1Hl9i90tB0/fmcF4kE0ZfJ3d
hX67YgTZ3zdCKWmaswwgihMCYBle3vYC1Y+hb3IARGOfpQLmzBBgrwmx1C1fUS6h
OWc9H8SrsW5/yAWnRgQpxYNiHQLqQAOkE0dkD6kCgYEA1mdZllTM6jYj3cFSunxs
pkYgugIjss6vj4AUZEa1xw3HKDL7RfSmmv4p9+WRyIa98+dwCtaXA43f+iMNVvmK
QZbfBeUZs5rStN/dagZadywIdP6ZnEJaM1spOVcgBPqyEQ3+H5bqJIBm1vnZAcPc
ZO3m+oZOwItggMr2K4Ifl90CgYAh1ABbc0jSrBi9+jdvwvj/2UfucSYhhJ9vpfOV
0kLPMmssDDcFb5+BSNmcpPX1nlYXse/ceaZBZQHJBHvgjCROrY8/NkXTEnzB1xn1
yRF9UN11GEsB63j7NN4Dnlln9qtVoib1x/UrihRQijd0fnCbUP0RGoHc+vaGTVyz
NmfsSQKBgQCh6J8neOGXDyQlOQpw/EOJr98IsQgXoFAuKsxGcdFLb4QRJDMgqPL1
xIT9GuH/OOSm+Ic7emF7/ZxN5kMlbZAHMBzlbHxImfVeJeXJwx++AvJUM5obtU2l
bE8H4uDeKnYSVMjktEb+/QCQ0Q0hS5Qkv916Ur9vaLCzFZllE/e49w==
-----END RSA PRIVATE KEY-----";

    fn test_signing_key() -> CoreRsaPrivateSigningKey {
        CoreRsaPrivateSigningKey::from_pem(
            TEST_RSA_PRIV_KEY_PEM,
            Some(JsonWebKeyId::new("test-key".to_string())),
        )
        .expect("test RSA key must parse")
    }

    /// The key set holding the test signing key's public half.
    pub(crate) fn test_jwks() -> CoreJsonWebKeySet {
        CoreJsonWebKeySet::new(vec![test_signing_key().as_verification_key()])
    }

    /// The discovery document [`start_mock_idp`] serves for `issuer`.
    fn local_discovery_document(issuer: &str) -> serde_json::Value {
        json!({
            "issuer": issuer,
            "authorization_endpoint": format!("{issuer}/authorize"),
            "token_endpoint": format!("{issuer}/token"),
            "jwks_uri": format!("{issuer}/jwks"),
            "response_types_supported": ["code"],
            "subject_types_supported": ["public"],
            "id_token_signing_alg_values_supported": ["RS256"],
        })
    }

    /// Provider metadata for a server started with [`start_mock_idp`], with an
    /// **empty** cached key set: the first ID-token validation always fails,
    /// and only a successful metadata refresh brings in the signing key.
    pub(crate) fn metadata_for_local_idp(issuer: &str) -> BffProviderMetadata {
        serde_json::from_value(local_discovery_document(issuer))
            .expect("local IdP metadata must be valid")
    }

    /// Provider metadata pointing at a local mock token endpoint, with the
    /// test signing key's public half embedded directly.
    pub(crate) fn metadata_for_mock_idp(token_endpoint: &str) -> BffProviderMetadata {
        let raw = json!({
            "issuer": "https://idp.example.com",
            "authorization_endpoint": "https://idp.example.com/oauth2/authorize",
            "token_endpoint": token_endpoint,
            "jwks_uri": "https://idp.example.com/oauth2/jwks",
            "response_types_supported": ["code"],
            "subject_types_supported": ["public"],
            "id_token_signing_alg_values_supported": ["RS256"],
        });
        let metadata: BffProviderMetadata =
            serde_json::from_value(raw).expect("mock IdP metadata must be valid");
        metadata.set_jwks(test_jwks())
    }

    /// Sign a minimal, valid ID token matching `OidcRp::for_tests`' client
    /// ("test-client") and the mock IdP's issuer, carrying `nonce` and,
    /// optionally, `auth_time`.
    pub(crate) fn sign_id_token_with_auth_time(
        nonce: &str,
        auth_time: Option<chrono::DateTime<chrono::Utc>>,
    ) -> String {
        sign_id_token_for_issuer("https://idp.example.com", nonce, auth_time)
    }

    /// [`sign_id_token_with_auth_time`] with an explicit `iss`, for tokens
    /// issued by a [`start_mock_idp`] server.
    pub(crate) fn sign_id_token_for_issuer(
        issuer: &str,
        nonce: &str,
        auth_time: Option<chrono::DateTime<chrono::Utc>>,
    ) -> String {
        let now = chrono::Utc::now();
        let mut claims = IdTokenClaims::<BffAdditionalClaims, CoreGenderClaim>::new(
            IssuerUrl::new(issuer.to_string()).unwrap(),
            vec![Audience::new("test-client".to_string())],
            now + chrono::Duration::hours(1),
            now,
            StandardClaims::new(SubjectIdentifier::new("test-user".to_string())),
            BffAdditionalClaims::default(),
        )
        .set_nonce(Some(Nonce::new(nonce.to_string())));
        if let Some(auth_time) = auth_time {
            claims = claims.set_auth_time(Some(auth_time));
        }

        let id_token: IdToken<
            BffAdditionalClaims,
            CoreGenderClaim,
            CoreJweContentEncryptionAlgorithm,
            CoreJwsSigningAlgorithm,
        > = IdToken::new(
            claims,
            &test_signing_key(),
            CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha256,
            None,
            None,
        )
        .expect("id token must sign");
        id_token.to_string()
    }

    /// [`sign_id_token_with_auth_time`] without an `auth_time` claim.
    pub(crate) fn sign_id_token(nonce: &str) -> String {
        sign_id_token_with_auth_time(nonce, None)
    }

    /// Start a throwaway HTTP server on a random local port that always
    /// answers `POST /token` with a fixed token response. Returns its base URL.
    pub(crate) async fn start_mock_token_endpoint(id_token_jwt: String) -> String {
        start_mock_idp(|_| {
            let body = json!({
                "access_token": "test-access-token",
                "token_type": "bearer",
                "id_token": id_token_jwt,
            });
            (200, body.to_string())
        })
        .await
    }

    /// Start a throwaway IdP on a random local port and return its base URL,
    /// which is also its issuer.
    ///
    /// It serves a discovery document and the test key set, and answers every
    /// `POST /token` with the `(status, raw JSON body)` that `token_response`
    /// returns. The closure receives the issuer, so it can sign a matching ID
    /// token; the body is raw so a test can return one that does not parse.
    pub(crate) async fn start_mock_idp(
        token_response: impl FnOnce(&str) -> (u16, String),
    ) -> String {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind must succeed");
        let addr = listener.local_addr().expect("local_addr must succeed");
        let issuer = format!("http://{addr}");
        let (status, body) = token_response(&issuer);
        let status = StatusCode::from_u16(status).expect("status must be valid");
        let discovery = local_discovery_document(&issuer);

        let server = actix_web::HttpServer::new(move || {
            let body = body.clone();
            let discovery = discovery.clone();
            actix_web::App::new()
                .route(
                    "/.well-known/openid-configuration",
                    web::get().to(move || {
                        let discovery = discovery.clone();
                        async move { HttpResponse::Ok().json(discovery) }
                    }),
                )
                .route(
                    "/jwks",
                    web::get().to(|| async { HttpResponse::Ok().json(test_jwks()) }),
                )
                .route(
                    "/token",
                    web::post().to(move || {
                        let body = body.clone();
                        async move {
                            HttpResponse::build(status)
                                .content_type("application/json")
                                .body(body)
                        }
                    }),
                )
        })
        .workers(1)
        .listen(listener)
        .expect("listen must succeed")
        .run();
        actix_web::rt::spawn(server);
        issuer
    }
}

mod tests {
    use super::*;

    #[test]
    fn capture_logger_records_and_filters_lines() {
        init_log_capture();
        let needle = "capture-self-test-7f3a";
        log::warn!("hello {needle}");
        let lines = captured_logs(needle);
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].starts_with("WARN "), "{lines:?}");
        assert!(captured_logs("capture-self-test-absent-9b1c").is_empty());
    }
}
