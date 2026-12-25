## Why

The crate derives "this is an https deployment" from `redirect_url` and uses it to harden the cookie and the revocation call, but applies it nowhere else toward the identity provider. `issuer_url` is only checked for non-blank (`src/config.rs:761`), the shared HTTP client accepts plain http (`src/oidc.rs:231`), and the discovery-supplied `end_session_endpoint` is returned to the browser — with the ID token in its query — after nothing more than `Url::parse` (`src/handlers/logout.rs:88`), which also accepts `javascript:`. An https app can therefore send its client secret and authorization code in cleartext, or hand its frontend a non-http logout URL.

## What Changes

- **BREAKING**: `build()` rejects an `issuer_url` that is not a valid http(s) URL, and one that is plain http when `redirect_url` is https. There is no opt-out for this: discovery always runs over https on an https deployment.
- **BREAKING**: on an https deployment, discovery (startup and refresh) rejects provider metadata whose authorization or token endpoint is not https, and the shared HTTP client refuses non-https requests.
- The authorization endpoint must be http(s) on every deployment, and https on an https one.
- `end_session_endpoint` must be http(s), and https on an https deployment; otherwise logout degrades to 204 exactly as it does today for a malformed endpoint.
- New builder opt-out for deployments that reach the provider's token, key-set and revocation endpoints over a trusted plain-http hop (internal service URL, mesh sidecar). It does not cover the issuer, discovery, or anything the browser is sent to. Default is strict.
- The existing revocation https guard on logout honours the opt-out.
- New error variants `ConfigError::InvalidIssuerUrl` and `DiscoveryError::InsecureEndpoint`; **BREAKING**: `DiscoveryError` becomes `#[non_exhaustive]`.

## Capabilities

### New Capabilities
- `idp-endpoint-transport`: which URL schemes the crate accepts for the issuer and for provider-supplied endpoints, and what happens when one is refused.

### Modified Capabilities

None.

## Impact

- `src/config.rs` (issuer validation, opt-out setter and getter, new `ConfigError` variant; `issuer_url()` now returns the trimmed value).
- `src/oidc.rs` (client `https_only`, metadata validation on discover and refresh, new `DiscoveryError` variant, `#[non_exhaustive]`).
- `src/handlers/logout.rs` (end-session scheme check; revocation guard honours the opt-out).
- `tests/login_variants.rs` (uses an https redirect with an http issuer today and must move to an http redirect).
- Deployments with an https app and an http issuer fail at startup; those with http token, key-set or revocation endpoints fail until they set the opt-out.
- README, CHANGELOG (Breaking), CLAUDE.md. No new dependency.
