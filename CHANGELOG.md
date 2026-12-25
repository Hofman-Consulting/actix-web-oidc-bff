# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

> **Breaking** for https deployments whose identity provider uses plain http
> anywhere. Before upgrading, check that your issuer URL is https and look at
> the endpoints in `curl <issuer>/.well-known/openid-configuration`.

### Added

- **`OidcBffConfigBuilder::allow_insecure_idp_backchannel()`**: accept plain
  http for the provider's token, key-set and revocation endpoints on an https
  deployment, for providers reached over a trusted hop (internal service URL,
  mesh sidecar). Off by default; logs a warning on every start while set. That
  hop is then trusted for the provider's signing keys. It does not cover the
  issuer, discovery, or the authorization and end-session endpoints.
- `ConfigError::InvalidIssuerUrl` and `DiscoveryError::InsecureEndpoint`.

### Changed

- **Breaking: `build()` validates `issuer_url`.** It must be an http(s) URL,
  and https when `redirect_url` is https. There is no opt-out: use the
  provider's public https issuer URL. `issuer_url()` now returns the value with
  surrounding whitespace trimmed.
- **Breaking: provider endpoints must be https on an https deployment.**
  Discovery fails when `authorization_endpoint`, `token_endpoint` or `jwks_uri`
  is plain http; a later metadata refresh that returns one is refused and the
  previous metadata stays in use. `allow_insecure_idp_backchannel()` permits
  http for the token and key-set endpoints.
- **Breaking: `DiscoveryError` is `#[non_exhaustive]`.**
- `DiscoveryError::Discovery` now names the URL and the cause of a failed
  request instead of only "Request failed".

### Fixed

- Logout no longer returns an `end_session_endpoint` that is not http(s) (such
  as `javascript:`), or one that is plain http on an https deployment. It
  responds 204 with a warning, as it already did for a malformed endpoint.
- Token revocation at an http endpoint now works on an http deployment. It was
  documented as allowed there, but the OAuth library refused the URL and the
  token was never revoked.

## [0.6.0] - 2026-12-11

> **Breaking.** Every `DbSessionStore` user is logged out once. Deploy with a
> drain (not a rolling deploy) and delete all session rows at the drain; see
> the README's "Upgrading to 0.6".

### Added

- **`db_session_middleware(store, &cfg)`** for `DbSessionStore`: the same
  cookie hardening as `session_middleware`, but the cookie (which carries only
  the opaque session id) is **signed** (HMAC-SHA256) instead of encrypted, so
  it no longer goes through the AES-GCM code path behind RUSTSEC-2026-0594. It
  signs with an HKDF-SHA256 subkey of the session key, never the key itself, so
  a value the application signs with the same key for another cookie is not a
  valid session cookie. The parameter type only accepts `DbSessionStore`, so
  the crate's constructors never sign a `CookieSessionStore` cookie.
  `session_middleware` is unchanged (encrypted) and remains the constructor for
  every other store.

### Changed

- **Breaking: `actix-session` 0.11 → 0.12** (re-exported as
  `actix_web_oidc_bff::actix_session`). `SessionStore` now works on
  `serde_json::Map<String, Value>` instead of `HashMap<String, String>`;
  custom `SessionStore` implementations must be updated. `Session`'s
  `FromRequest` error type is now `Infallible`. MSRV unchanged (1.89).
- **Breaking: `DbSessionStore` row format.** `SessionRecord::state` is now
  `{"v":1,"state":{...}}` with values stored as JSON (no double encoding). Any
  other row — every row written by 0.5.x and earlier among them — is treated
  as dead: `load()` returns no session and deletes it, and `update_ttl()`
  deletes it instead of renewing it. Such a delete drops the row's refresh
  token without revoking it at the IdP. Repository queries that read inside
  `state` change path: `state->>'sub'` becomes `state->'state'->>'sub'`.
  `SessionRepository` and `SessionRecord` are unchanged.
- **Breaking (operational): mixed 0.5.x / 0.6 fleets are unsafe.** With
  `db_session_middleware`, neither version accepts the other's cookie, so
  users are logged out back and forth and a login split across versions
  fails. With `session_middleware` + `DbSessionStore`, a 0.5.x instance reads
  a 0.6 row as an empty session and overwrites it on its next write (losing
  the tokens without revocation). 0.5.x also does not verify step-up
  `max_age`. Switching to `db_session_middleware` also invalidates every
  existing cookie, and pre-0.6 rows are then never loaded again but still hold
  refresh tokens. Drain-deploy and delete all session rows at the drain
  (optionally revoking their refresh tokens first). Expect a burst of
  `actix-session` "failed cryptographic checks" warnings and of re-logins right
  after the deploy.
- `DbSessionStore` log lines identify a session by an eight-character id
  prefix instead of the full id (a full id plus the session key is enough to
  mint a cookie).
- New direct dependencies `hkdf` 0.12 and `sha2` 0.10, both already in the
  dependency tree via `cookie`.
- Lockfile: `serde` / `serde_core` / `serde_derive` 1.0.229 (yanked) →
  1.0.230, and `ecdsa` 0.17.0 (yanked) → 0.17.1.

## [0.5.2] - 2026-12-04

### Security

- **`actix-web` requirement raised `"4.19"` → `"4.20"`.** The lockfile moves
  `actix-web` 4.19.0 → 4.20.0, `actix-http` 3.21.0 → 3.22.2 (RUSTSEC-2026-0552,
  -0553, -0554), `url` 2.5.8 → 2.5.9 (RUSTSEC-2026-0592) and
  `curve25519-dalek` 5.0.0 → 5.1.0 (RUSTSEC-2026-0620). actix-web 4.20 still
  accepts `actix-http` 3.21.0, so run `cargo update -p actix-http` if your
  lockfile pins it. MSRV unchanged (1.89).
- **RUSTSEC-2026-0594 (`cookie` 0.16, private-cookie nonce reuse across
  `fork()`) is ignored**, not fixed: no `actix-web` 4.x release uses a patched
  `cookie`. Not exploitable under a standard `HttpServer` deployment; see the
  new "Don't serve requests on a thread that called `fork()`" item in the
  README's Security notes. RUSTSEC-2026-0543 (`chrono` unmaintained, no
  vulnerability) is ignored too.

## [0.5.1] - 2026-11-10

### Security

- **`actix-web` requirement raised `"4"` → `"4.19"`**, which transitively
  requires `actix-http` ^3.21, so consumers can no longer resolve a version
  affected by RUSTSEC-2026-0446, -0447, -0448 or -0455. The lockfile moves
  `actix-web` 4.18.1 → 4.19.0 and `actix-http` 3.20.0 → 3.21.0. MSRV
  unchanged (1.89).
- **`openidconnect` requirement raised `"4"` → `"4.1"`**, which moves the
  RustCrypto EC stack to `elliptic-curve` 0.14 and the `crypto-bigint` 0.7
  line, where RUSTSEC-2026-0387 is fixed (>= 0.7.6). The lockfile moves
  `crypto-bigint` 0.5.5 → 0.7.11 and the `deny.toml` ignore is removed. The
  floor makes a fixed version reachable for consumers but does not force it:
  `elliptic-curve` 0.14 accepts `crypto-bigint` 0.7.5, so run
  `cargo update -p crypto-bigint` if your lockfile pins it. The `rsa`
  (RUSTSEC-2023-0071) and `h2` (RUSTSEC-2026-0258) ignores remain.

## [0.5.0] - 2026-10-31

> **Breaking only for consumers building on Rust 1.88**; see Changed. No API
> of this crate changed.

### Changed

- **MSRV 1.88 → 1.89**, required by `actix-web` 4.18 / `actix-http` 3.20. The
  lockfile moves `actix-web` 4.17.0 → 4.18.1, `actix-http` 3.19.0 → 3.20.0,
  `actix-server` 2.9.8 → 2.10.0 and `actix-web-codegen` 4.4.0 → 4.5.0; the
  declared requirement stays `actix-web = "4"`. 0.4.x remains usable on 1.88
  but, per `SECURITY.md`, does not receive fixes.

## [0.4.1] - 2026-10-31

### Security

- **Lockfile refresh clearing RustSec advisories.** `rustls` 0.23.45 → 0.23.46
  (RUSTSEC-2026-0346, -0347, -0348, -0349), `rustls-webpki` 0.103.15 →
  0.103.16 (-0382), `webpki-roots` 1.0.7 → 1.0.11 (-0381), `tokio` 1.53.1 →
  1.54.1 (-0386), and `zstd` 0.13.3 → 0.14.3 / `zstd-safe` 7.2.4 → 8.2.0 /
  `zstd-sys` 2.0.16 → 2.1.2 (-0391, -0398, -0403, -0410). The
  semver-incompatible `zstd` jump arrives via `actix-http` 3.13.3 → 3.19.0
  (`actix-web` 4.15.0 → 4.17.0); this crate's declared requirements are
  unchanged. Consumers resolve their own graph and should run `cargo update`
  themselves.
- **RUSTSEC-2026-0387 (`crypto-bigint` 0.5.5) is a documented ignore** in
  `deny.toml`: it arrives via `openidconnect` → `p256`/`p384` with no reachable
  fix, and is only reached for ES256/ES384 ID-token signature verification on
  public inputs.

### Changed

- **`resolver = "3"` in `Cargo.toml`** so `cargo update` honours
  `rust-version` (1.88); no effect on consumers. `actix-web` 4.18 /
  `actix-http` 3.20 need rustc 1.89 and are therefore not picked up; as of
  2026-10-31 they contain no security fixes.

## [0.4.0] - 2026-08-29

> **Breaking for every consumer that declares `actix-session` itself**; see
> Changed. No API of this crate changed shape — the break is the dependency
> version, and the fix is a one-line `Cargo.toml` edit (or dropping the entry
> in favour of the new re-export).

### Added

- **`actix-session` is re-exported as `actix_web_oidc_bff::actix_session`.**
  Its `SessionStore`, `SessionMiddleware` and `TtlExtensionPolicy` appear in
  this crate's own signatures (`session_middleware`, `DbSessionStore`,
  `SessionExpiry`), which makes it a *public dependency*: a consumer declaring
  a semver-incompatible version of it ends up with two copies of those types in
  the graph, and passing a store built from one into an API expecting the other
  fails to compile with the opaque `expected SessionStore, found SessionStore`.
  Reaching for the re-export instead of a direct dependency makes that
  impossible. Declaring `actix-session` directly is still supported; pin it to
  `0.11` to match. The same caveat applies to `actix-web`, which is public for
  the same reason (`configure`, `login_route`, `session_key`) — pin it to `4`.

### Changed

- **`actix-session` 0.10 → 0.11** (breaking, see above). The upgrade itself is
  additive upstream: the `SessionStore` trait is byte-for-byte unchanged, and
  0.11 only adds `Session::contains_key` and `Session::update[_or]()`. No code
  in this crate changed to accommodate it, and no behaviour changed. Consumers
  who take the re-export will not have to touch anything on future bumps of
  this kind.
- **`rand` 0.8 → 0.10** (internal only; `rand` does not appear in the public
  API). 0.10 renames `distributions` to `distr` and `thread_rng()` to `rng()`,
  and moves `sample_iter` from `Rng` onto the new `RngExt` trait. Session-key
  generation is otherwise untouched — `rand::rng()` is the same ChaCha12
  CSPRNG that `thread_rng()` was.

### Fixed

- **Yanked `chacha20` 0.10.0 pinned in `Cargo.lock`.** Both 0.10.0 and 0.10.1
  were yanked upstream; the lockfile now pins 0.10.2, which restores a
  reproducible build and a green `cargo deny check`. This is a lockfile-only
  change with no effect on consumers, who resolve their own graph and — since
  the bad versions are yanked — already pick up 0.10.2 on their own.

## [0.3.0] - 2026-08-24

> **Breaking (source-level) only for callers that invoke the callback handler
> directly**; see Changed. Applications registering the routes with
> `configure()` upgrade without a code change.

### Added

- **Extra authorization-request parameters.** `ExtraAuthParams` +
  `login_route(params)` register additional login routes that run the same
  authorization-code + PKCE flow while sending a fixed set of extra parameters
  to the provider — `prompt=create` for a sign-up route, a provider-specific
  Application-Initiated Action for a "change password" route, and so on.
  `GET /auth/login` is completely unchanged when no variant is registered.
  Parameters are added through `openidconnect`'s typed `add_extra_param`, so
  they are correctly URL-encoded. `ExtraAuthParams::new` validates at
  construction time and fails with `AuthParamError`: at most
  `MAX_EXTRA_AUTH_PARAMS` (8) entries, values at most
  `MAX_EXTRA_AUTH_VALUE_LEN` (512) bytes and free of control characters, no
  duplicate names, and a deny-list covering every name the crate sets itself (`client_id`,
  `redirect_uri`, `response_type`, `scope`, `state`, `nonce`,
  `code_challenge`, `code_challenge_method`), `response_mode` (it would move
  the response off the query string and break the `GET` callback),
  `request`/`request_uri` (a JAR blob replaces the whole request), and
  credentials (`client_secret`, `client_assertion*`, `code_verifier`).
  Parameter values are meant to be application constants supplied at startup —
  deriving one from the incoming request turns the login endpoint into an
  authorization-request injection point. That rule is documentation-enforced,
  not type-enforced. See the README's "Login variants" section and
  `examples/login_variants.rs`.
- **Verified re-authentication.** `ExtraAuthParams::require_auth_within(max_age)`
  (with an `auth_max_age()` getter) makes a login variant demand a fresh
  authentication *and* proves it happened. It sends `max_age` on the
  authorization request through `openidconnect`'s typed setter — the provider is
  where the re-prompt is enforced — records the requirement in the pre-auth slot,
  and then verifies the returned ID token's `auth_time` claim in the callback,
  rejecting the login with `400` and **no session established** when the claim is
  stale or absent. An absent claim fails closed: OIDC Core makes `auth_time`
  REQUIRED when the request carried `max_age`, so its absence means the provider
  did not honour the request, which is exactly the silent downgrade this catches.
  The age is measured from the **authorization request**, not from callback
  arrival — that is what the provider evaluated, so time the user spends at the
  provider afterwards (consent, or the very action the variant asked for) is not
  charged against the budget; total flow duration stays bounded by
  `pre_auth_ttl`. `AUTH_TIME_SKEW_SECS` (60) absorbs clock drift between the two
  machines in both directions, so the effective window is `max_age + 60s`;
  `Duration::ZERO` is legal and meaningful. When a requirement is set and the
  session already holds a subject, a callback returning a **different** subject
  is rejected rather than silently switching accounts — plain login routes are
  unaffected, since logging in as someone else is what they are for. Note the
  check gates the *login*, not the session: it is a precondition on completing
  that login, not a lasting "stepped up" marker, so a handler that needs to make
  a decision on freshness should `persist_claims(["auth_time"])` and check it. A sub-second `Duration` (rejected, not truncated — matching the
  crate's TTL handling) or one above `MAX_AUTH_AGE_SECS` (365 days) is the new
  `AuthParamError::InvalidMaxAge`. Correspondingly, **`max_age` is deny-listed as
  a raw parameter**: `ExtraAuthParams::new([("max_age", "300")])` now fails with
  `AuthParamError::ReservedName`. That entry is not about danger — a hand-rolled
  `max_age` sends the request and verifies nothing, leaving a provider that
  ignored it indistinguishable from one that honoured it, so denying the raw name
  makes the verified path the only path. `acr_values` and a bare `prompt=login`
  remain transmitted-but-unverified; there is no machine-checkable postcondition
  for "the user was prompted" the way `auth_time` is one for `max_age`, so
  `persist_claims(["acr"])` plus an application-side check is still the answer
  there.
- **Callback parameter passthrough.** `callback_passthrough_params(..)` on the
  builder (with a `callback_passthrough_params()` getter) allowlists
  query-parameter names that, when the IdP sends them on the callback request,
  are appended percent-encoded to the post-login redirect URL — the way a
  provider reports the outcome of an Application-Initiated Action to the page
  the user lands on. Default is empty, which is exactly the previous behaviour.
  Success path only: an IdP `error=` response returns 400 and never redirects.
  A value is dropped, with a warning naming the parameter and never the value,
  when it exceeds `MAX_PASSTHROUGH_VALUE_LEN` (256) bytes, contains control
  characters, or contains `U+FFFD` (percent-decoding is lossy, so invalid UTF-8
  arrives as the replacement character rather than as an error). Only the first
  occurrence of a repeated name is considered and the drop decision is final; a
  name already present in the `return_to` query is skipped; the appended
  parameters are bounded in aggregate by `MAX_PASSTHROUGH_TOTAL_LEN` (1024)
  encoded bytes, skipping a pair that does not fit rather than stopping. `build()` rejects more than `MAX_PASSTHROUGH_PARAMS` (8) names,
  names outside `[A-Za-z0-9_.-]`, duplicates, and the deny-listed `code`,
  `state`, `error`/`error_description`/`error_uri`, `iss`, `session_state`,
  token names, and client credentials — forwarding any of those would expose
  them in browser history, the `Referer` header, and access logs. Failures are
  the new `ConfigError::InvalidPassthroughParam`. Forwarded values are
  untrusted input: display data only, never a redirect target or an
  authorization input.

### Changed

> **Breaking (source-level) for callers that invoke the callback handler
> directly.** `handlers::callback::callback` gains an `HttpRequest` as its
> first argument, so it can read the IdP's callback query string for the
> passthrough allowlist. Applications that register the routes with
> `configure()` — the documented path — are unaffected and need no change;
> only code that names the handler itself (a hand-rolled
> `web::resource("/auth/callback").route(web::get().to(callback))`) has to be
> updated.

## [0.2.0] - 2026-08-18

> **Breaking release.** Configuration moves from `OIDC_*` environment variables
> to `OidcBffConfig::builder()`.

> **Upgrading logs every user out, once.** Sessions created before this version
> carry no login timestamp and are treated as expired by the new absolute
> session lifetime. On deploy, every existing session is invalidated and every
> user must log in again.

> **A post-auth TTL above 7 days now refuses to boot.** A `post_auth_ttl`
> greater than `max_session_lifetime` (default 7 days) is a `build()` error.
> Values up to 365 days were accepted before, so such a deployment will fail to
> start until it either raises `max_session_lifetime` or lowers the post-auth
> TTL.

### Added

- `DbSessionStore::from_config(repo, &cfg)`: wires the pre-auth TTL and the
  absolute session lifetime from the config in one call. `DbSessionStore::new`
  silently keeps the crate's own defaults no matter what the config says;
  `from_config` is the way to avoid that.
- `impl FromStr for SessionExpiry`, parsing `"fixed"` / `"sliding"`
  case-insensitively (after trimming), so a consumer reading their own
  environment variable can still get a `SessionExpiry` without hand-rolling
  the match. Failure is a standalone `SessionExpiryParseError`, not a
  `ConfigError` — the crate itself never parses a `SessionExpiry` from a
  string, the builder takes the enum.
- `max_session_lifetime` (default 7 days): an absolute session lifetime. A
  login timestamp is stored in the session and the session dies at
  `login_at + max_lifetime` regardless of activity. Enforced in
  `DbSessionStore` (`load`, `save`, `update`, `update_ttl`) and — store
  agnostically — in the `Auth` extractor. Note that `DbSessionStore` must be
  told the configured value: use `DbSessionStore::from_config`, otherwise the
  store keeps its own 7-day default. With `CookieSessionStore` only the
  extractor check applies, so the bound holds solely for handlers that take the
  `Auth` extractor.
- `session_expiry` (`SessionExpiry::Fixed` | `SessionExpiry::Sliding`, default
  `Fixed`), with the enum re-exported from the crate root. `Fixed` keeps the
  post-auth TTL an absolute expiry from login; `Sliding` refreshes it on
  activity. `session_middleware` applies the policy to the underlying
  `actix-session` `PersistentSession`, which makes `SessionRepository::touch`
  reachable — it was previously documented as never invoked. Sliding expiry
  costs an extra session-store read per authenticated request and a
  `Set-Cookie` on every response; renewal writes are coalesced by
  `DbSessionStore` (default one write per 60 s of active use, configurable via
  `DbSessionStore::with_touch_coalesce_secs`). See the README security notes
  before enabling it.
- `pre_auth_ttl` and `post_auth_ttl` to configure session TTLs, previously
  hardcoded.

### Changed

- **BREAKING**: configuration is code-first. `OidcBffConfig::from_env()` and
  every `OIDC_*` environment variable are removed; `OidcBffConfig::builder()`
  is now the only construction path. Consumers that want environment variables
  read them themselves and hand the values to the builder.
  - Config fields are now private with public getters (`cfg.redirect_url()`,
    `cfg.scopes()`, `cfg.post_auth_ttl()`, …). `client_secret` has no getter.
  - TTL setters take `std::time::Duration` instead of `u64` seconds:
    `pre_auth_ttl`, `post_auth_ttl`, `max_session_lifetime`. Each must be a
    whole number of seconds and at least one second — a sub-second or
    fractional `Duration` is a `ConfigError::InvalidTtl`, not a silent
    truncation to `0`.
  - A required field set to an empty or whitespace-only value is reported as
    missing. `std::env::var` yielded `Ok("")` for `FOO=`, so `from_env()`
    could not tell the two apart; an empty `client_secret` only surfaced as
    an opaque token-endpoint rejection at first login.
  - The session key has no default. Pass `.session_key(key)` (an
    `actix_web::cookie::Key`, not raw bytes),
    `.session_key_base64(s)`, or opt in explicitly with
    `.generate_ephemeral_session_key()`. Previously a missing
    `OIDC_SESSION_KEY` was silently replaced by a random key with only a log
    warning — which logs every user out on restart and cannot work across
    replicas. That failure mode is now either impossible or explicit.
  - `ConfigError::MissingEnv` is replaced by
    `ConfigError::MissingFields(Vec<&'static str>)`, which reports every
    missing builder field at once; `ConfigError::InvalidSessionExpiry` is
    removed, because `session_expiry(..)` now takes the `SessionExpiry` enum
    directly — there is no string for `build()` to reject. String parsing did
    not disappear, it moved out of the config error space: `impl FromStr for
    SessionExpiry` (see Added) is a standalone helper for consumers reading
    their own configuration input, and reports failure as its own
    `SessionExpiryParseError`.
  - `jwks_ttl` is deliberately not settable and stays at 900 s. A long JWKS
    cache keeps revoked IdP signing keys trusted.
  - Setters are infallible; all validation — including every cross-field check
    — happens in `build()`.

  Migration, reproducing the old environment-variable behaviour by hand:

  ```rust,ignore
  // Before
  let cfg = OidcBffConfig::from_env()?;

  // After
  use std::{env, str::FromStr, time::Duration};

  let secs = |k: &str, d: u64| -> Duration {
      Duration::from_secs(env::var(k).ok().and_then(|v| v.parse().ok()).unwrap_or(d))
  };

  let mut b = OidcBffConfig::builder()
      .issuer_url(env::var("OIDC_ISSUER_URL")?)
      .client_id(env::var("OIDC_CLIENT_ID")?)
      .client_secret(env::var("OIDC_CLIENT_SECRET")?)
      .redirect_url(env::var("OIDC_REDIRECT_URL")?)
      .session_key_base64(&env::var("OIDC_SESSION_KEY")?)   // no longer optional
      .return_to_prefix(env::var("OIDC_RETURN_TO_PREFIX").unwrap_or_else(|_| "/".into()))
      .pre_auth_ttl(secs("OIDC_PRE_AUTH_TTL_SECS", 600))
      .post_auth_ttl(secs("OIDC_POST_AUTH_TTL_SECS", 28_800))
      .max_session_lifetime(secs("OIDC_MAX_SESSION_LIFETIME_SECS", 604_800));

  if let Ok(s) = env::var("OIDC_SCOPES") {
      b = b.scopes(s.split(',').map(str::trim).filter(|s| !s.is_empty()));
  }
  if let Ok(s) = env::var("OIDC_PERSIST_CLAIMS") {
      b = b.persist_claims(s.split(',').map(str::trim).filter(|s| !s.is_empty()));
  }
  if let Ok(u) = env::var("OIDC_POST_LOGOUT_REDIRECT_URL") {
      b = b.post_logout_redirect_url(u);
  }
  if let Ok(e) = env::var("OIDC_SESSION_EXPIRY") {
      b = b.session_expiry(SessionExpiry::from_str(&e)?);  // "fixed" / "sliding"
  }

  let cfg = b.build()?;
  ```

  The motivation is not only ergonomics. `OidcBffConfig`'s fields were `pub`,
  so every check `from_env()` performed could be trivially undone the line
  after it returned: `cfg.persist_claims.push("access_token".into())` makes the
  `Auth` extractor hand raw tokens to downstream handlers, and
  `cfg.cookie_secure = false` disables the https guard on logout token
  revocation. Validation that a caller can reverse is documentation, not
  enforcement. Closing the fields and funnelling construction through `build()`
  turns those documented invariants into type-system invariants.
- **BREAKING**: a `post_auth_ttl` greater than `max_session_lifetime` is
  rejected by `build()` (see the upgrade note above).
- **BREAKING**: the default `post_auth_ttl` is 8 hours; earlier builds
  defaulted to 12 hours.
- **BREAKING**: `ConfigError` is now `#[non_exhaustive]` — an exhaustive
  `match` on it needs a wildcard arm. It also gains an `InvalidTtl` variant
  (see the TTL validation notes above).
- `OidcBffConfig`'s fields are private, which is what closes external
  construction and destructuring — the struct is deliberately *not*
  `#[non_exhaustive]`, since private fields already provide that guarantee.
  `builder()` + `build()` is the only way to obtain one.

### Fixed

- `session_key_base64(..)` strips ASCII whitespace before decoding, so the
  output of `openssl rand -base64 64` — which wraps at column 64 — is accepted
  verbatim. A caller's `.trim()` removed only the trailing newline, so the
  documented happy path previously failed at startup with "not valid base64".
- `DbSessionStore::update_ttl` applied the full post-auth TTL to anonymous
  rows, bypassing the pre-auth TTL cap. It now reads the row first, applies the
  cap, and skips renewal entirely for anonymous sessions.

### Security

- The pre-auth TTL cap holds under sliding expiry. Because `update_ttl` runs
  for any unchanged session, an unauthenticated flood of `/auth/login` (rows
  correctly capped at `pre_auth_ttl`) followed by a request to any
  endpoint could previously extend every such row to the full post-auth TTL,
  voiding the documented session-store DoS mitigation.

## [0.1.0] - 2026-07-24

Initial release: a Backend-for-Frontend (BFF) OIDC relying party for actix-web.
The OAuth 2.0 authorization-code flow runs entirely server-side; tokens never
reach the browser.

### Added

- OIDC authorization-code flow with **PKCE S256** (unconditional), single-use
  `state`, and nonce verification.
- ID-token validation restricted to asymmetric signing algorithms
  (RS*/PS*/ES*); `none` and `HS*` are rejected.
- Routes mounted via `configure`:
  - `GET /auth/login` — starts the flow and redirects to the IdP; optional
    validated `?return_to=/path`.
  - `GET /auth/callback` — code exchange, ID-token validation, and session
    establishment (with `session.renew()` against fixation).
  - `POST /auth/logout` — same-origin check, session purge, RP-initiated logout
    URL, and best-effort token revocation.
  - `GET /auth/me` — identity claims (`sub`, `iss`, `email`, `name`); never
    tokens.
- `Auth` request extractor for protecting downstream handlers, with support for
  extra persisted claims.
- Hardened session cookie middleware (`session_middleware`): `__Host-`-prefixed,
  `Secure`, `HttpOnly`, `SameSite=Lax`, configurable TTL.
- Bring-your-own session storage via the `SessionRepository` trait and
  `DbSessionStore` adapter, making sessions revocable server-side (no database
  dependency in the crate).
- Open-redirect defenses (`return_to` validation) and logout CSRF defenses
  (`Sec-Fetch-Site` with `Origin`/`Referer` origin comparison).
- Configuration from `OIDC_*` environment variables via
  `OidcBffConfig::from_env`.

[Unreleased]: https://github.com/Hofman-Consulting/actix-web-oidc-bff/compare/v0.6.0...HEAD
[0.6.0]: https://github.com/Hofman-Consulting/actix-web-oidc-bff/compare/v0.5.2...v0.6.0
[0.5.2]: https://github.com/Hofman-Consulting/actix-web-oidc-bff/compare/v0.5.1...v0.5.2
[0.5.1]: https://github.com/Hofman-Consulting/actix-web-oidc-bff/compare/v0.5.0...v0.5.1
[0.5.0]: https://github.com/Hofman-Consulting/actix-web-oidc-bff/compare/v0.4.1...v0.5.0
[0.4.1]: https://github.com/Hofman-Consulting/actix-web-oidc-bff/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/Hofman-Consulting/actix-web-oidc-bff/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/Hofman-Consulting/actix-web-oidc-bff/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/Hofman-Consulting/actix-web-oidc-bff/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/Hofman-Consulting/actix-web-oidc-bff/releases/tag/v0.1.0
