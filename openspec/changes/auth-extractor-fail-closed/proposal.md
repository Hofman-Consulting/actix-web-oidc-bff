## Why

When `OidcBffConfig` is not registered in `app_data`, the `Auth` extractor skips the absolute session-lifetime check and logs one warning per process (`src/extractor.rs:134`). With `CookieSessionStore` the extractor is the only place `max_session_lifetime` is enforced, so a wiring mistake silently turns a bounded session into one limited only by the cookie TTL. A security check that disappears on misconfiguration should fail the request instead.

## What Changes

- **BREAKING**: the `Auth` extractor returns a 500 (`BffError::Internal`) when `OidcBffConfig` is absent from `app_data`, instead of authenticating without the lifetime check.
- The misconfiguration is logged at `error` level, still once per process.
- No change when the config is registered (every `configure_app_data()` user).

## Capabilities

### New Capabilities
- `session-lifetime-enforcement`: how the authentication extractor enforces the absolute session lifetime, including when it cannot.

### Modified Capabilities

None.

## Impact

- `src/extractor.rs`.
- Consumers who use `Auth` (or `/auth/me`) without `configure_app_data()` — in production wiring or in their own handler tests — now get a 500 until they register the config.
- In-crate tests that extract `Auth` from a bare `TestRequest`.
- README and CHANGELOG (Breaking).
