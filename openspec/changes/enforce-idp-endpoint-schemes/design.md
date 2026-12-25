## Context

See proposal.md — Why. `cookie_secure` (derived from `redirect_url` in `build()`) is the crate's existing "https deployment" signal; `post_logout_redirect_url` and `revoke_best_effort` already key off it. The shared reqwest client is built in `OidcRp::discover` with redirects disabled and timeouts set. Discovery already verifies that the returned `issuer` equals the configured one.

`discover_async` fetches the key set from `jwks_uri` inside the call (openidconnect `discovery/mod.rs:333`), before the crate sees the metadata, so the crate cannot inspect `jwks_uri` ahead of that request.

## Goals / Non-Goals

**Goals:**
- On an https deployment no request carrying the client secret, an authorization code or a token leaves over plain http unless the operator said so.
- The discovery document is always fetched over https on an https deployment, so the endpoint URLs in it are trustworthy.
- The browser is never handed a non-http(s) URL.

**Non-Goals:**
- Host or origin pinning of provider endpoints to the issuer (providers legitimately use several hosts).
- SSRF protection against private address ranges.
- Certificate pinning.

## Decisions

**D1 — Validate the issuer in `build()`, with no opt-out.** Parse, require http/https, require https when `cookie_secure`. Store the trimmed value, as `redirect_url` does — `issuer_url()` then returns the trimmed string. New `ConfigError::InvalidIssuerUrl(String)` (the enum is already `#[non_exhaustive]`); `DiscoveryError::InvalidIssuerUrl` stays for the case where `IssuerUrl::new` still rejects a value `build()` accepted. The setter stays infallible.

**D2 — Two layers for provider endpoints.** A private function validates a `BffProviderMetadata` and is called from `discover()` and `refresh_metadata()` before the metadata is installed; it names the offending field for the authorization and token endpoints. `.https_only(..)` on the client is the second layer and the only one that can cover `jwks_uri` (see Context): an http key-set location fails inside discovery with the generic `DiscoveryError::Discovery`. Alternative: fetch the discovery document and key set separately to name the field — rejected, it reimplements part of the library for one error message.

**D3 — Required endpoints fail discovery; optional ones degrade at the point of use.** Authorization and token are required for login, so an unacceptable value is a startup failure. End-session and revocation are optional and logout already degrades for them (204 / skipped revocation).

**D4 — Refresh rejects and keeps the cached metadata.** `refresh_metadata()` returns `DiscoveryError::InsecureEndpoint`; the existing callers already log a warning and continue. The check runs before the write lock is taken, so the "no lock across an await" constraint is unaffected.

**D5 — Opt-out: `allow_insecure_idp_backchannel()` on the builder, default off, covering token, key set and revocation only.** Real deployments reach those over a trusted plain-http hop (a provider with separate internal URLs, a mesh sidecar). The issuer and discovery stay https, so the endpoint URLs themselves cannot be swapped on that hop. What the opt-out does accept is stated in rustdoc, README and the `build()` warning: **the hop is trusted for the signing keys**, so whoever controls it can forge ID tokens. It is a builder flag with a `pub(crate)` getter, not a settable field. Alternatives considered: no opt-out (affected deployments cannot upgrade); also covering the issuer (then every URL in the document, including browser-facing ones, is only as trustworthy as that hop).

**D6 — One `pub(crate)` predicate decides "must this back-channel call be https".** `cookie_secure && !opt_out`, exposed from the config and used by the client builder, the metadata check and logout's revocation guard. Today's guard reads `cookie_secure` directly (`logout.rs:161`) and would silently skip revocation in exactly the deployments that set the opt-out.

**D7 — `DiscoveryError::InsecureEndpoint` naming the field, and `#[non_exhaustive]` on `DiscoveryError`.** Adding a variant is breaking for exhaustive matchers regardless; marking the enum now means the next addition is not.

**D8 — End-session check lives in `build_end_session_url`.** `http`/`https` is required always (blocks `javascript:`, `data:` in dev too); https when `cookie_secure`, with no opt-out. The function returns `url::ParseError` today, so it gets a small private error enum (unparseable / unacceptable scheme) and the caller's "Malformed end_session_endpoint" log text is split accordingly.

**D9 — `OidcRp::for_tests` stays permissive.** It builds a client without `https_only` and skips the metadata check. The in-crate mock provider is `http://127.0.0.1` while `test_config()` uses an https redirect; mirroring the production rule there would break every existing mock-provider test and the ones other changes add. The rules in this change are tested through the validation function, `build()`, and `discover()` in `tests/login_variants.rs`.

**D10 — Revocation over http bypasses the library's own https check (found during implementation).** `oauth2` 5.0 returns `ConfigurationError::InsecureUrl` for every non-https revocation URL (`revocation.rs:64`, citing RFC 7009) and offers no switch, so changing the guard's predicate (D6) alone would leave the opt-out without effect on revocation. Once the guard has allowed http, the request is built for the https twin of the URL and the advertised URI is restored when it is sent through the shared client. This reuses the library's client authentication and body encoding; losing the second half fails a TLS handshake instead of leaking. It also makes revocation work on http deployments, where it was documented but never happened. Alternative: build the request by hand — rejected, it duplicates client authentication.

**D11 — `DiscoveryError::Discovery` carries the cause chain of a failed request (found during implementation).** The library's text is only "Request failed", so D2's "message from the HTTP client" never reached the operator. The chain names the refused URL and the reason.

## Risks / Trade-offs

- [https app + http issuer breaks at startup, with no way around it] → intended; the fix is the provider's public https issuer URL.
- [https app + http token/key-set endpoints breaks at startup] → the error or CHANGELOG points to the opt-out.
- [Opt-out is set and forgotten] → build-time warning on every start; documented as a risk acceptance.
- [An http key-set location produces a generic discovery error] → the message from the HTTP client names the scheme; documented under D2.
- [A provider returns http for endpoints the crate never calls (userinfo, introspection)] → not validated; `https_only` covers them if that ever changes.

## Migration Plan

Breaking. Before upgrading, operators check their issuer URL and discovery document (`curl <issuer>/.well-known/openid-configuration`). Rollback is reverting the release; no data migration.
