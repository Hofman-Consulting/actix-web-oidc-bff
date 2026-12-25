use actix_web::web;
use std::sync::Arc;

use crate::config::OidcBffConfig;
use crate::handlers;
use crate::oidc::OidcRp;

/// Register the four `/auth/*` routes:
///   - `GET  /auth/login`    — begin the OIDC authorization-code + PKCE flow
///   - `GET  /auth/callback` — exchange the code, validate the id_token, set session
///   - `POST /auth/logout`   — purge the session
///   - `GET  /auth/me`       — return the current session's identity claims
///
/// Call [`configure_app_data`] as well to register the shared [`OidcRp`] and
/// [`OidcBffConfig`].
pub fn configure(cfg: &mut web::ServiceConfig) {
    cfg.service(web::resource("/auth/login").route(web::get().to(handlers::login::login)));
    cfg.service(web::resource("/auth/callback").route(web::get().to(handlers::callback::callback)));
    cfg.service(web::resource("/auth/logout").route(web::post().to(handlers::logout::logout)));
    cfg.service(web::resource("/auth/me").route(web::get().to(handlers::me::me)));
}

/// Register the [`OidcRp`] and [`OidcBffConfig`] as shared `app_data` so the
/// route handlers can extract them via `web::Data`.
pub fn configure_app_data(
    cfg: &mut web::ServiceConfig,
    oidc_rp: Arc<OidcRp>,
    bff_cfg: Arc<OidcBffConfig>,
) {
    cfg.app_data(web::Data::from(oidc_rp));
    cfg.app_data(web::Data::from(bff_cfg));
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    //! `Cache-Control: no-store` on every crate-built response, asserted
    //! through real routes so a handler that builds its response differently
    //! cannot drift.

    use super::*;
    use crate::extractor::Auth;
    use crate::handlers::login::{login_route, ExtraAuthParams};
    use crate::oidc::BffExtraProviderMetadata;
    use crate::session_state::{PreAuthEntry, LOGIN_AT, PRE_AUTH, SUB};
    use crate::test_support::mock_idp;
    use actix_session::storage::CookieSessionStore;
    use actix_session::Session;
    use actix_web::cookie::Cookie;
    use actix_web::dev::ServiceResponse;
    use actix_web::http::{header, StatusCode};
    use actix_web::test::{call_service, init_service, TestRequest};
    use actix_web::{App, HttpResponse};
    use serde_json::{json, Map, Value};

    /// The full app: the crate's routes, a login variant, a consumer route
    /// guarded by `Auth`, and `/seed` to put arbitrary state in the session.
    macro_rules! app {
        ($rp:expr) => {{
            let cfg = Arc::new(crate::config::test_config());
            let rp = Arc::new($rp);
            init_service(
                App::new()
                    .wrap(crate::middleware::session_middleware(
                        CookieSessionStore::default(),
                        &cfg,
                    ))
                    .configure(|sc| configure_app_data(sc, rp, cfg.clone()))
                    .configure(configure)
                    .route(
                        "/auth/variant",
                        login_route(ExtraAuthParams::new([("prompt", "login")]).unwrap()),
                    )
                    .route(
                        "/consumer",
                        web::get().to(|_: Auth| async { HttpResponse::Ok().finish() }),
                    )
                    .route("/seed", web::post().to(seed)),
            )
            .await
        }};
    }

    async fn seed(session: Session, state: web::Json<Map<String, Value>>) -> HttpResponse {
        for (key, value) in state.into_inner() {
            session.insert(key, value).unwrap();
        }
        HttpResponse::Ok().finish()
    }

    /// Seed the session with `$state` and return the session cookie.
    macro_rules! seeded {
        ($app:expr, $state:expr) => {{
            let req = TestRequest::post().uri("/seed").set_json($state);
            let resp = call_service(&$app, req.to_request()).await;
            assert_eq!(resp.status(), StatusCode::OK);
            let cookie: Cookie<'static> = resp
                .response()
                .cookies()
                .next()
                .expect("seeding must issue a session cookie")
                .into_owned();
            cookie
        }};
    }

    fn rp(extra: BffExtraProviderMetadata) -> OidcRp {
        OidcRp::for_tests(OidcRp::test_metadata(extra))
    }

    fn authenticated() -> Value {
        json!({ SUB: "user-42", LOGIN_AT: chrono::Utc::now().timestamp() })
    }

    /// Exactly one `Cache-Control` header, with value `no-store`.
    #[track_caller]
    fn assert_no_store(resp: &ServiceResponse, expected: StatusCode) {
        assert_eq!(resp.status(), expected);
        let values: Vec<_> = resp.headers().get_all(header::CACHE_CONTROL).collect();
        assert_eq!(values, ["no-store"], "Cache-Control on a {expected}");
    }

    #[actix_web::test]
    async fn me_success_is_no_store() {
        let app = app!(rp(BffExtraProviderMetadata::default()));
        let cookie = seeded!(app, authenticated());
        let req = TestRequest::get().uri("/auth/me").cookie(cookie);
        let resp = call_service(&app, req.to_request()).await;
        assert_no_store(&resp, StatusCode::OK);
    }

    #[actix_web::test]
    async fn login_redirects_are_no_store() {
        let app = app!(rp(BffExtraProviderMetadata::default()));
        for uri in ["/auth/login", "/auth/variant"] {
            let resp = call_service(&app, TestRequest::get().uri(uri).to_request()).await;
            assert_no_store(&resp, StatusCode::FOUND);
            assert!(resp.headers().contains_key(header::LOCATION), "{uri}");
        }
    }

    #[actix_web::test]
    async fn callback_redirect_is_no_store() {
        let nonce = "no-store-nonce";
        let base_url = mock_idp::start_mock_token_endpoint(mock_idp::sign_id_token(nonce)).await;
        let app = app!(OidcRp::for_tests(mock_idp::metadata_for_mock_idp(
            &format!("{base_url}/token")
        )));
        let entry = PreAuthEntry {
            state: "state-1".to_owned(),
            pkce_verifier: "verifier".to_owned(),
            nonce: nonce.to_owned(),
            return_to: "/".to_owned(),
            started_at: chrono::Utc::now().timestamp(),
            max_age_secs: None,
        };
        let cookie = seeded!(app, json!({ PRE_AUTH: [entry] }));
        let req = TestRequest::get()
            .uri("/auth/callback?code=test-code&state=state-1")
            .cookie(cookie);
        let resp = call_service(&app, req.to_request()).await;
        assert_no_store(&resp, StatusCode::FOUND);
        assert_eq!(resp.headers().get(header::LOCATION).unwrap(), "/");
    }

    #[actix_web::test]
    async fn logout_is_no_store_with_and_without_idp_logout_url() {
        for (end_session_endpoint, expected) in [
            (Some("https://idp.example.com/logout"), StatusCode::OK),
            (None, StatusCode::NO_CONTENT),
        ] {
            let app = app!(rp(BffExtraProviderMetadata {
                end_session_endpoint: end_session_endpoint.map(str::to_owned),
                revocation_endpoint: None,
            }));
            let cookie = seeded!(app, authenticated());
            let req = TestRequest::post()
                .uri("/auth/logout")
                .insert_header(("Sec-Fetch-Site", "same-origin"))
                .cookie(cookie);
            let resp = call_service(&app, req.to_request()).await;
            assert_no_store(&resp, expected);
        }
    }

    /// Failure paths, including the `Auth` extractor on a consumer's route.
    #[actix_web::test]
    async fn rejected_requests_are_no_store_problem_json() {
        let app = app!(rp(BffExtraProviderMetadata::default()));
        for (req, expected) in [
            (TestRequest::get().uri("/auth/me"), StatusCode::UNAUTHORIZED),
            (
                TestRequest::get().uri("/consumer"),
                StatusCode::UNAUTHORIZED,
            ),
            (
                TestRequest::get().uri("/auth/callback?code=c&state=unknown"),
                StatusCode::BAD_REQUEST,
            ),
            (
                TestRequest::get().uri("/auth/login?return_to=//evil.example"),
                StatusCode::BAD_REQUEST,
            ),
            (
                TestRequest::post()
                    .uri("/auth/logout")
                    .insert_header(("Sec-Fetch-Site", "cross-site")),
                StatusCode::BAD_REQUEST,
            ),
        ] {
            let resp = call_service(&app, req.to_request()).await;
            assert_no_store(&resp, expected);
            assert_eq!(
                resp.headers().get(header::CONTENT_TYPE).unwrap(),
                "application/problem+json"
            );
        }
    }
}
