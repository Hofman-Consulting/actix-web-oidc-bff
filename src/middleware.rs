//! Hardened `SessionMiddleware` construction from [`OidcBffConfig`].

use actix_session::{
    config::{CookieContentSecurity, PersistentSession},
    storage::SessionStore,
    SessionMiddleware,
};
use actix_web::cookie::{time::Duration, Key, SameSite};
use hkdf::Hkdf;
use sha2::Sha256;

use crate::config::OidcBffConfig;
use crate::store::{DbSessionStore, SessionRepository};

/// Build a `SessionMiddleware` wired to the config's security settings:
///
/// - cookie name from [`OidcBffConfig::cookie_name()`] (`__Host-`-prefixed when
///   the app runs on https)
/// - `Secure` from [`OidcBffConfig::cookie_secure()`]
/// - `HttpOnly`, `SameSite=Lax`, `Path=/` (Lax still sends the cookie on the
///   top-level GET navigation back from the IdP, so the callback works)
/// - persistent session TTL from `OidcBffConfig::post_auth_ttl_secs()`
///   (`pub(crate)`, not linkable from here)
/// - TTL extension policy from [`OidcBffConfig::session_expiry()`]
/// - cookie **encrypted** (`CookieContentSecurity::Private`) with
///   [`OidcBffConfig::session_key()`]
///
/// This is the constructor for `actix_session::storage::CookieSessionStore`
/// (whose cookie carries the whole session state, tokens included) and any
/// third-party store. For [`crate::DbSessionStore`] use
/// [`db_session_middleware`] instead: its cookie carries only an opaque id, so
/// it is signed rather than encrypted. Pairing this function with
/// `DbSessionStore` still compiles and works, but keeps the cookie on the
/// AES-GCM path behind RUSTSEC-2026-0594 — migrate.
///
/// ## TTL split between middleware and store
///
/// This middleware TTL (`post_auth_ttl_secs`) applies to **authenticated**
/// sessions — it is the TTL passed to the store's `save()`/`update()` on every
/// request. [`crate::DbSessionStore`] independently caps anonymous / pre-auth
/// rows (those without a `sub` key) to a shorter TTL (default 600 s,
/// configurable via `DbSessionStore::with_pre_auth_ttl_secs`) to limit
/// exposure from unauthenticated `/auth/login` flooding. Rate-limiting
/// `/auth/login` at the deployment level (reverse proxy / WAF) is still
/// recommended as a complementary measure.
///
/// ## Session expiry — fixed vs. sliding
///
/// [`OidcBffConfig::session_expiry()`] decides *when* `post_auth_ttl_secs` is
/// reset, and the two modes have materially different cost and availability
/// profiles. `actix-session`'s `load()` runs unconditionally for every request
/// carrying a session cookie regardless of policy (it is what makes the
/// session available at all), so the numbers below are the *additional* cost
/// each mode adds on top of that baseline read (verified against the
/// actix-session 0.12.0 `SessionMiddleware` implementation):
///
/// - **[`crate::config::SessionExpiry::Fixed`] (the default)**: the TTL is an
///   **absolute expiry from login**. It is only reset when the session state
///   itself changes (or the session key is renewed) — normal request
///   activity does **not** extend it. A user who is actively browsing gets
///   logged out the moment `post_auth_ttl_secs` elapses from login, with no
///   warning. Cost: 1 session-store read per request, no write for an
///   unchanged request.
/// - **[`crate::config::SessionExpiry::Sliding`]**: the TTL becomes a **sliding expiry** —
///   every authenticated request pushes the expiry forward, so an active user
///   is never logged out mid-session. Cost: 2 reads per request (the initial
///   `load`, plus a further `get` inside `update_ttl`) and a `Set-Cookie`
///   header on *every* response — which defeats shared HTTP caching of
///   otherwise-cacheable responses.
///
///   Renewal *writes* are not per-request: [`crate::DbSessionStore`] coalesces
///   them, issuing [`crate::SessionRepository::touch`] only once the expiry
///   would move forward by at least `touch_coalesce_secs` (default 60 s,
///   configurable via [`crate::DbSessionStore::with_touch_coalesce_secs`], or
///   `0` to write on every request). Budget for roughly **1 write per 60 s of
///   active use per session**, not 1 write per request. `touch` is still the
///   hottest method on a `SessionRepository` under `Sliding`, and the session
///   table the highest-churn table in the schema.
///
///   **Availability**: `actix-session` maps an `update_ttl` failure to a 500
///   response. Under `Sliding`, the session store's availability and latency
///   therefore gate *every* authenticated request — a session-store blip
///   turns into a 500 storm across all authenticated traffic. Under `Fixed`,
///   an unchanged request never calls `update_ttl` and so never depends on it.
///
///   **Sliding alone gives an unbounded session lifetime** — an
///   uninterrupted stream of requests keeps pushing the expiry forward
///   forever. [`OidcBffConfig::max_session_lifetime()`] is what bounds it:
///   enforcement lives in [`crate::DbSessionStore`] and, store-agnostically,
///   in the [`crate::Auth`] extractor.
///
/// ```rust,ignore
/// use actix_web_oidc_bff::actix_session::storage::CookieSessionStore;
///
/// App::new()
///     .wrap(session_middleware(CookieSessionStore::default(), &cfg))
///     .configure(actix_web_oidc_bff::configure)
/// ```
pub fn session_middleware<S: SessionStore>(store: S, cfg: &OidcBffConfig) -> SessionMiddleware<S> {
    build(
        store,
        cfg,
        CookieContentSecurity::Private,
        cfg.session_key().clone(),
    )
}

/// Build a `SessionMiddleware` for [`DbSessionStore`] with the same hardening
/// as [`session_middleware`] (name, `Secure`, `HttpOnly`, `SameSite=Lax`,
/// `Path=/`, TTL, expiry policy) — the two differ only in how the cookie's
/// content is protected.
///
/// The cookie carries nothing but the opaque 64-character session id, so it is
/// **signed** (HMAC-SHA256, `CookieContentSecurity::Signed`) rather than
/// encrypted: encryption would hide nothing, and it is the AES-GCM path behind
/// RUSTSEC-2026-0594. The value is readable in the browser; it is a bearer
/// credential either way, and forging one requires the signing key.
///
/// ## Signing key
///
/// The cookie is signed with a subkey derived from
/// [`OidcBffConfig::session_key()`] (HKDF-SHA256 with a crate-specific,
/// versioned context), never with the session key itself. Signed cookies do
/// not bind the cookie name, so without the separation any value the
/// application signs with the same key for another cookie would be accepted as
/// a session cookie. Consequences:
///
/// - A `SessionMiddleware` built by hand through the re-exported
///   [`crate::actix_session`] with the raw session key does not accept these
///   cookies (and vice versa).
/// - Reusing the session key for other cookies is still discouraged.
///
/// ## Only for `DbSessionStore`
///
/// The parameter type is the concrete [`DbSessionStore`], so this crate's
/// constructors can never sign a `CookieSessionStore` cookie, which would put
/// the tokens in the browser as readable base64:
///
/// ```rust,compile_fail,E0308
/// use actix_web_oidc_bff::actix_session::storage::CookieSessionStore;
/// use actix_web_oidc_bff::{db_session_middleware, OidcBffConfig};
///
/// fn wire(store: CookieSessionStore, cfg: &OidcBffConfig) {
///     let _ = db_session_middleware(store, cfg);
/// }
/// ```
///
/// The same function with the store type changed compiles. (Stable rustdoc
/// does not check the `E0308` code, so this twin is what proves the snippet
/// above fails for the store type and nothing else.)
///
/// ```rust
/// use actix_web_oidc_bff::{db_session_middleware, DbSessionStore, OidcBffConfig, SessionRepository};
///
/// fn wire<R: SessionRepository>(store: DbSessionStore<R>, cfg: &OidcBffConfig) {
///     let _ = db_session_middleware(store, cfg);
/// }
/// ```
///
/// Building `SessionMiddleware` directly through the re-exported
/// [`crate::actix_session`] bypasses this guarantee and is out of scope.
///
/// ## Wiring
///
/// `DbSessionStore` is not `Clone`; build one per worker over a shared
/// repository, with the config's TTLs:
///
/// ```rust,ignore
/// let repo = Arc::new(MyRepo::new(pool));
/// HttpServer::new(move || {
///     let store = DbSessionStore::from_arc_with_config(repo.clone(), &cfg);
///     App::new()
///         .wrap(db_session_middleware(store, &cfg))
///         .configure(actix_web_oidc_bff::configure)
/// })
/// ```
pub fn db_session_middleware<R: SessionRepository>(
    store: DbSessionStore<R>,
    cfg: &OidcBffConfig,
) -> SessionMiddleware<DbSessionStore<R>> {
    build(
        store,
        cfg,
        CookieContentSecurity::Signed,
        db_cookie_key(cfg.session_key()),
    )
}

/// HKDF `info` for the key that signs [`db_session_middleware`] cookies.
///
/// Versioned: changing it invalidates every database-backed session cookie.
const DB_COOKIE_KEY_INFO: &[u8] = b"actix-web-oidc-bff/db-session-cookie/v1";

/// Derive the [`db_session_middleware`] signing key from the session key:
/// HKDF-SHA256 (extract + expand) over its 64-byte master, expanded to a full
/// 64-byte `Key`. Not `Key::derive_from`, whose context string is fixed by the
/// `cookie` crate and so separates nothing.
fn db_cookie_key(session_key: &Key) -> Key {
    let mut okm = [0u8; 64];
    Hkdf::<Sha256>::new(None, session_key.master())
        .expand(DB_COOKIE_KEY_INFO, &mut okm)
        .expect("64 bytes is a valid HKDF-SHA256 output length");
    Key::from(&okm)
}

/// The single place the cookie hardening lives, so the two public
/// constructors cannot drift apart.
fn build<S: SessionStore>(
    store: S,
    cfg: &OidcBffConfig,
    content_security: CookieContentSecurity,
    key: Key,
) -> SessionMiddleware<S> {
    SessionMiddleware::builder(store, key)
        .cookie_content_security(content_security)
        .cookie_name(cfg.cookie_name().to_string())
        .cookie_secure(cfg.cookie_secure())
        .cookie_http_only(true)
        .cookie_same_site(SameSite::Lax)
        .cookie_path("/".to_string())
        .session_lifecycle(
            PersistentSession::default()
                .session_ttl(Duration::seconds(cfg.post_auth_ttl_secs()))
                .session_ttl_extension_policy(cfg.session_expiry().into()),
        )
        .build()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{self, SessionExpiry};
    use actix_session::storage::CookieSessionStore;

    /// `session_middleware` must build successfully regardless of which
    /// `SessionExpiry` variant is configured.
    ///
    /// NOTE: `actix_session::SessionMiddleware` and its internal
    /// `Configuration` (including `ttl_extension_policy`) are entirely
    /// private — the crate exposes no accessor to inspect the policy a
    /// built `SessionMiddleware` was configured with, from inside or
    /// outside `actix-session`. This is therefore only a build smoke check;
    /// the `SessionExpiry -> TtlExtensionPolicy` mapping itself is asserted
    /// in `config.rs`, next to the `impl From` that performs it.
    #[test]
    fn builds_with_either_session_expiry() {
        let cfg = config::test_config_builder()
            .session_expiry(SessionExpiry::Sliding)
            .build()
            .unwrap();
        let _ = session_middleware(CookieSessionStore::default(), &cfg);

        let cfg = config::test_config_builder()
            .session_expiry(SessionExpiry::Fixed)
            .build()
            .unwrap();
        let _ = session_middleware(CookieSessionStore::default(), &cfg);
    }

    /// A store reached through the crate's `actix_session` re-export must
    /// satisfy `session_middleware`'s `SessionStore` bound.
    ///
    /// This is the property the re-export exists to guarantee: consumers who
    /// go through `actix_web_oidc_bff::actix_session` cannot end up with a
    /// second, incompatible copy of `actix-session` in their graph. The
    /// assertion is entirely compile-time — if the re-exported path ever
    /// stopped resolving to the same crate the signatures are built from,
    /// this stops compiling rather than failing at runtime.
    #[test]
    fn store_from_the_crate_reexport_satisfies_the_bound() {
        let cfg = config::test_config_builder().build().unwrap();
        let store = crate::actix_session::storage::CookieSessionStore::default();
        let _ = session_middleware(store, &cfg);
    }

    // -----------------------------------------------------------------------
    // Signed vs. encrypted session cookies
    // -----------------------------------------------------------------------

    use crate::session_state::{ACCESS_TOKEN, LOGIN_AT, PRE_AUTH, SUB};
    use crate::test_support::InMemoryRepo;
    use actix_session::Session;
    use actix_web::cookie::{Cookie, CookieJar, Key};
    use actix_web::dev::ServiceResponse;
    use actix_web::http::header::{HeaderValue, COOKIE};
    use actix_web::{test as atest, web, App, HttpResponse};
    use std::sync::Arc;

    /// Length of a `SignedJar` signature: base64 of a 32-byte HMAC-SHA256.
    const SIGNATURE_LEN: usize = 44;
    const TOKEN: &str = "at-secret-7d1f9c";

    async fn set_session(session: Session) -> HttpResponse {
        session.insert(SUB, "user-42").unwrap();
        session
            .insert(LOGIN_AT, chrono::Utc::now().timestamp())
            .unwrap();
        session.insert(ACCESS_TOKEN, TOKEN).unwrap();
        HttpResponse::Ok().finish()
    }

    async fn get_session(session: Session) -> HttpResponse {
        let sub: Option<String> = session.get(SUB).unwrap_or(None);
        HttpResponse::Ok().body(sub.unwrap_or_else(|| "none".to_owned()))
    }

    macro_rules! app {
        ($middleware:expr) => {
            atest::init_service(
                App::new()
                    .wrap($middleware)
                    .route("/set", web::post().to(set_session))
                    .route("/get", web::get().to(get_session)),
            )
            .await
        };
    }

    fn db_store(repo: &Arc<InMemoryRepo>, cfg: &OidcBffConfig) -> DbSessionStore<InMemoryRepo> {
        DbSessionStore::from_arc_with_config(repo.clone(), cfg)
    }

    fn session_cookie(resp: &ServiceResponse, cfg: &OidcBffConfig) -> Option<Cookie<'static>> {
        resp.response()
            .cookies()
            .find(|c| c.name() == cfg.cookie_name())
            .map(|c| c.into_owned())
    }

    fn signed_cookie(name: &str, value: &str, key: &Key) -> Cookie<'static> {
        let mut jar = CookieJar::new();
        jar.signed_mut(key)
            .add(Cookie::new(name.to_owned(), value.to_owned()));
        jar.get(name).unwrap().clone()
    }

    fn encrypted_cookie(name: &str, value: &str, key: &Key) -> Cookie<'static> {
        let mut jar = CookieJar::new();
        jar.private_mut(key)
            .add(Cookie::new(name.to_owned(), value.to_owned()));
        jar.get(name).unwrap().clone()
    }

    /// Verify `cookie` under `key`, returning the session id it carries.
    fn verified_id(cookie: &Cookie<'static>, key: &Key) -> Option<String> {
        let mut jar = CookieJar::new();
        jar.add_original(cookie.clone());
        jar.signed(key)
            .get(cookie.name())
            .map(|c| c.value().to_owned())
    }

    /// `GET /get` with `cookie`; asserts no server error and returns the body.
    macro_rules! get_with {
        ($app:expr, $cookie:expr) => {{
            let resp = atest::call_service(
                $app,
                atest::TestRequest::get()
                    .uri("/get")
                    .cookie($cookie)
                    .to_request(),
            )
            .await;
            assert!(!resp.status().is_server_error(), "{}", resp.status());
            String::from_utf8(atest::read_body(resp).await.to_vec()).unwrap()
        }};
    }

    /// Establish a session through `app` and return its cookie.
    macro_rules! establish {
        ($app:expr, $cfg:expr) => {{
            let resp =
                atest::call_service($app, atest::TestRequest::post().uri("/set").to_request())
                    .await;
            assert!(resp.status().is_success());
            session_cookie(&resp, $cfg).expect("a session cookie must be issued")
        }};
    }

    #[test]
    fn db_cookie_key_is_deterministic_and_separated_from_the_session_key() {
        let master = Key::generate();
        let a = db_cookie_key(&master);
        let b = db_cookie_key(&master);
        assert_eq!(a.master(), b.master(), "derivation must be deterministic");
        assert_ne!(
            a.master(),
            master.master(),
            "subkey must differ from the session key"
        );
        assert_ne!(
            db_cookie_key(&Key::generate()).master(),
            a.master(),
            "different session keys must give different subkeys"
        );
    }

    #[actix_web::test]
    async fn db_cookie_carries_only_a_subkey_signed_session_id() {
        let cfg = config::test_config();
        let repo = Arc::new(InMemoryRepo::new());
        let app = app!(db_session_middleware(db_store(&repo, &cfg), &cfg));

        let cookie = establish!(&app, &cfg);
        let value = cookie.value();

        assert_eq!(value.len(), SIGNATURE_LEN + 64, "{value}");
        let id = &value[SIGNATURE_LEN..];
        assert!(id.chars().all(|c| c.is_ascii_alphanumeric()), "{id}");
        assert!(
            repo.get_row(id).is_some(),
            "cookie id must be the stored record key"
        );
        assert_eq!(repo.row_count(), 1);
        assert!(!value.contains(TOKEN) && !value.contains("user-42"));

        let subkey = db_cookie_key(cfg.session_key());
        assert_eq!(verified_id(&cookie, &subkey).as_deref(), Some(id));
        assert_eq!(
            verified_id(&cookie, cfg.session_key()),
            None,
            "the cookie must not verify under the raw session key"
        );
    }

    #[actix_web::test]
    async fn db_cookie_rejects_tampered_foreign_and_malformed_values() {
        let cfg = config::test_config();
        let repo = Arc::new(InMemoryRepo::new());
        let app = app!(db_session_middleware(db_store(&repo, &cfg), &cfg));
        let cookie = establish!(&app, &cfg);
        assert_eq!(
            get_with!(&app, cookie.clone()),
            "user-42",
            "positive control"
        );

        let name = cfg.cookie_name();
        let value = cookie.value();
        let id = &value[SIGNATURE_LEN..];
        let flip = |s: &str, at: usize| {
            let mut b = s.as_bytes().to_vec();
            b[at] = if b[at] == b'A' { b'B' } else { b'A' };
            String::from_utf8(b).unwrap()
        };

        let cases = [
            (
                "tampered id",
                Cookie::new(name.to_owned(), flip(value, SIGNATURE_LEN + 5)),
            ),
            (
                "tampered signature",
                Cookie::new(name.to_owned(), flip(value, 3)),
            ),
            (
                "signed with another key",
                signed_cookie(name, id, &Key::generate()),
            ),
            (
                "signed with the raw session key",
                signed_cookie(name, id, cfg.session_key()),
            ),
            (
                "shorter than a signature",
                Cookie::new(name.to_owned(), "abc".to_owned()),
            ),
        ];
        for (what, bad) in cases {
            assert_eq!(get_with!(&app, bad), "none", "{what}");
        }

        // Non-ASCII bytes cannot be expressed through `Cookie`; send them raw.
        let raw = format!("{name}=\u{e9}{value}");
        let resp = atest::call_service(
            &app,
            atest::TestRequest::get()
                .uri("/get")
                .insert_header((COOKIE, HeaderValue::from_bytes(raw.as_bytes()).unwrap()))
                .to_request(),
        )
        .await;
        assert!(!resp.status().is_server_error(), "{}", resp.status());
        assert_eq!(atest::read_body(resp).await, "none");

        assert!(
            repo.get_row(id).is_some(),
            "rejected cookies must not touch the record"
        );
    }

    #[actix_web::test]
    async fn encrypted_cookie_is_not_accepted_by_the_signed_middleware() {
        let cfg = config::test_config();
        let repo = Arc::new(InMemoryRepo::new());
        let app = app!(db_session_middleware(db_store(&repo, &cfg), &cfg));
        let cookie = establish!(&app, &cfg);
        let id = cookie.value()[SIGNATURE_LEN..].to_owned();
        let row_before = repo.get_row(&id).unwrap();

        let encrypted = encrypted_cookie(cfg.cookie_name(), &id, cfg.session_key());
        assert_eq!(get_with!(&app, encrypted), "none");

        let row_after = repo.get_row(&id).expect("record must survive");
        assert_eq!(row_after.state, row_before.state);
        assert_eq!(row_after.expires_at, row_before.expires_at);
        assert_eq!((repo.update_count(), repo.delete_count()), (0, 0));
    }

    #[actix_web::test]
    async fn signed_cookie_is_not_accepted_by_the_encrypted_middleware() {
        let cfg = config::test_config();
        let repo = Arc::new(InMemoryRepo::new());
        let signed_app = app!(db_session_middleware(db_store(&repo, &cfg), &cfg));
        let encrypted_app = app!(session_middleware(db_store(&repo, &cfg), &cfg));

        let signed = establish!(&signed_app, &cfg);
        assert_eq!(get_with!(&encrypted_app, signed), "none");

        // Positive control: the encrypted middleware works with its own cookie.
        let encrypted = establish!(&encrypted_app, &cfg);
        assert_eq!(get_with!(&encrypted_app, encrypted), "user-42");
    }

    #[actix_web::test]
    async fn cookie_store_via_session_middleware_stays_encrypted() {
        let cfg = config::test_config();
        let app = app!(session_middleware(CookieSessionStore::default(), &cfg));
        let cookie = establish!(&app, &cfg);

        for needle in [TOKEN, "user-42", SUB, ACCESS_TOKEN] {
            assert!(
                !cookie.value().contains(needle),
                "{needle} readable in cookie"
            );
        }
        assert_eq!(get_with!(&app, cookie), "user-42");
    }

    #[actix_web::test]
    async fn both_constructors_apply_identical_cookie_hardening() {
        let cfg = config::test_config();
        let repo = Arc::new(InMemoryRepo::new());
        let signed_app = app!(db_session_middleware(db_store(&repo, &cfg), &cfg));
        let encrypted_app = app!(session_middleware(db_store(&repo, &cfg), &cfg));
        let signed = establish!(&signed_app, &cfg);
        let encrypted = establish!(&encrypted_app, &cfg);

        assert_eq!(signed.name(), encrypted.name());
        assert_eq!(signed.secure(), encrypted.secure());
        assert_eq!(signed.http_only(), encrypted.http_only());
        assert_eq!(signed.same_site(), encrypted.same_site());
        assert_eq!(signed.path(), encrypted.path());
        assert_eq!(signed.max_age(), encrypted.max_age());
        // And they are the hardened values, not merely equal defaults.
        assert_eq!(signed.secure(), Some(true));
        assert_eq!(signed.http_only(), Some(true));
        assert_eq!(signed.same_site(), Some(SameSite::Lax));
        assert_eq!(signed.path(), Some("/"));
        assert_eq!(
            signed.max_age(),
            Some(Duration::seconds(cfg.post_auth_ttl_secs()))
        );
    }

    #[actix_web::test]
    async fn sliding_expiry_renews_the_signed_cookie() {
        let cfg = config::test_config_builder()
            .session_expiry(SessionExpiry::Sliding)
            .build()
            .unwrap();
        let repo = Arc::new(InMemoryRepo::new());
        let app = app!(db_session_middleware(db_store(&repo, &cfg), &cfg));
        let cookie = establish!(&app, &cfg);

        let resp = atest::call_service(
            &app,
            atest::TestRequest::get()
                .uri("/get")
                .cookie(cookie.clone())
                .to_request(),
        )
        .await;
        let renewed = session_cookie(&resp, &cfg).expect("sliding expiry must re-issue the cookie");
        assert_eq!(
            renewed.value(),
            cookie.value(),
            "renewal keeps the session id"
        );

        // Control: fixed expiry does not re-issue for an unchanged session.
        let cfg = config::test_config();
        let app = app!(db_session_middleware(db_store(&repo, &cfg), &cfg));
        let cookie = establish!(&app, &cfg);
        let resp = atest::call_service(
            &app,
            atest::TestRequest::get()
                .uri("/get")
                .cookie(cookie)
                .to_request(),
        )
        .await;
        assert!(session_cookie(&resp, &cfg).is_none());
    }

    // -----------------------------------------------------------------------
    // End to end through `db_session_middleware`
    // -----------------------------------------------------------------------

    /// A validly signed cookie for an id with no live record never gets that
    /// id back: the next write lands under a freshly generated one.
    #[actix_web::test]
    async fn signed_cookie_without_a_live_record_gets_a_fresh_id() {
        let cfg = config::test_config();
        let repo = Arc::new(InMemoryRepo::new());
        let app = app!(db_session_middleware(db_store(&repo, &cfg), &cfg));
        let presented: String = "Z".repeat(64);
        let cookie = signed_cookie(
            cfg.cookie_name(),
            &presented,
            &db_cookie_key(cfg.session_key()),
        );

        let resp = atest::call_service(
            &app,
            atest::TestRequest::post()
                .uri("/set")
                .cookie(cookie)
                .to_request(),
        )
        .await;
        let issued = session_cookie(&resp, &cfg).expect("a cookie must be issued");
        let id = &issued.value()[SIGNATURE_LEN..];

        assert_ne!(id, presented);
        assert!(
            repo.get_row(&presented).is_none(),
            "presented id must never be stored"
        );
        assert!(repo.get_row(id).is_some());
    }

    /// The login callback rotates the session id, and the pre-auth record is gone.
    #[actix_web::test]
    async fn login_callback_rotates_the_signed_session_id() {
        use crate::oidc::OidcRp;
        use crate::session_state::PreAuthEntry;
        use crate::test_support::mock_idp;

        let nonce = "e2e-nonce";
        let base_url = mock_idp::start_mock_token_endpoint(mock_idp::sign_id_token(nonce)).await;
        let rp = Arc::new(OidcRp::for_tests(mock_idp::metadata_for_mock_idp(
            &format!("{base_url}/token"),
        )));
        let cfg = Arc::new(config::test_config());
        let repo = Arc::new(InMemoryRepo::new());

        let app = atest::init_service(
            App::new()
                .wrap(db_session_middleware(db_store(&repo, &cfg), &cfg))
                .configure(|sc| crate::configure_app_data(sc, rp.clone(), cfg.clone()))
                .configure(crate::configure)
                .route(
                    "/seed",
                    web::post().to(move |session: Session| async move {
                        session
                            .insert(
                                PRE_AUTH,
                                vec![PreAuthEntry {
                                    state: "state-1".to_owned(),
                                    pkce_verifier: "verifier".to_owned(),
                                    nonce: nonce.to_owned(),
                                    return_to: "/".to_owned(),
                                    started_at: chrono::Utc::now().timestamp(),
                                    max_age_secs: None,
                                }],
                            )
                            .unwrap();
                        HttpResponse::Ok().finish()
                    }),
                ),
        )
        .await;

        let resp =
            atest::call_service(&app, atest::TestRequest::post().uri("/seed").to_request()).await;
        let pre_auth = session_cookie(&resp, &cfg).expect("pre-auth cookie");
        let pre_auth_id = pre_auth.value()[SIGNATURE_LEN..].to_owned();
        assert!(repo.get_row(&pre_auth_id).is_some());

        let resp = atest::call_service(
            &app,
            atest::TestRequest::get()
                .uri("/auth/callback?code=test-code&state=state-1")
                .cookie(pre_auth)
                .to_request(),
        )
        .await;
        assert!(resp.status().is_redirection(), "{}", resp.status());
        let renewed = session_cookie(&resp, &cfg).expect("login must issue a new cookie");
        let new_id = &renewed.value()[SIGNATURE_LEN..];

        assert_ne!(new_id, pre_auth_id, "login must rotate the session id");
        assert!(
            repo.get_row(&pre_auth_id).is_none(),
            "pre-auth record must be gone"
        );
        assert!(repo.get_row(new_id).is_some());
    }

    /// A `LOGIN_AT` (a JSON number) past the absolute lifetime is rejected by
    /// the store and, independently, by the `Auth` extractor.
    #[actix_web::test]
    async fn login_at_past_absolute_lifetime_is_rejected_by_store_and_extractor() {
        let cfg = Arc::new(
            config::test_config_builder()
                .post_auth_ttl(std::time::Duration::from_secs(1800))
                .max_session_lifetime(std::time::Duration::from_secs(3600))
                .build()
                .unwrap(),
        );
        let now = chrono::Utc::now().timestamp();
        let subkey = db_cookie_key(cfg.session_key());

        // `dead == false` is the positive control: same fixture, fresh login.
        for (store_enforces, dead) in [(true, true), (false, true), (true, false), (false, false)] {
            let case = format!("store_enforces={store_enforces} dead={dead}");
            let repo = Arc::new(InMemoryRepo::new());
            // `from_arc` keeps the 7-day store default, so only the extractor
            // can reject; `from_arc_with_config` makes the store reject first.
            let store = if store_enforces {
                db_store(&repo, &cfg)
            } else {
                DbSessionStore::from_arc(repo.clone())
            };
            let mut state = serde_json::Map::new();
            state.insert(SUB.to_owned(), "user-42".into());
            let login_at = if dead { now - 7200 } else { now };
            state.insert(LOGIN_AT.to_owned(), login_at.into());
            let id = "Q".repeat(64);
            repo.seed_state(&id, &state, chrono::Utc::now() + chrono::Duration::hours(1));

            let app = atest::init_service(
                App::new()
                    .wrap(db_session_middleware(store, &cfg))
                    .app_data(web::Data::from(cfg.clone()))
                    .configure(crate::configure),
            )
            .await;
            let resp = atest::call_service(
                &app,
                atest::TestRequest::get()
                    .uri("/auth/me")
                    .cookie(signed_cookie(cfg.cookie_name(), &id, &subkey))
                    .to_request(),
            )
            .await;
            assert_eq!(resp.status(), if dead { 401 } else { 200 }, "{case}");
            assert_eq!(repo.get_row(&id).is_some(), !dead, "{case}");
            // Which layer rejected: the extractor purges the session it loaded
            // (a removal `Set-Cookie`); a store rejection means no session was
            // loaded at all, so nothing is purged and no cookie is sent.
            let removal = session_cookie(&resp, &cfg);
            assert_eq!(
                removal.is_some(),
                dead && !store_enforces,
                "{case}: {removal:?}"
            );
        }
    }
}
