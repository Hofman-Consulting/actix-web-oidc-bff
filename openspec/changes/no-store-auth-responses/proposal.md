## Why

None of the crate's responses carries a `Cache-Control` header. `GET /auth/me` is a 200 with the user's subject, email and name (`src/handlers/me.rs:18`), which browsers and intermediaries may cache heuristically; the logout response body contains the ID token inside `idp_logout_url` (`src/handlers/logout.rs:81`); the login and callback redirects carry `state`, the PKCE challenge and the authorization code in URLs. Authentication responses should never be stored.

This does not keep the ID token out of browser history or provider logs once the frontend navigates to `idp_logout_url`; that exposure is inherent to RP-initiated logout and is not addressed here.

## What Changes

- Every response built by the crate's four handlers (login and login variants, callback, logout, me) carries `Cache-Control: no-store`.
- Responses the framework builds itself (a malformed query string, missing application data, a wrong HTTP method, a session-store failure before or after the handler) are not covered.
- Every `BffError` response carries it too, which also covers the 401 the `Auth` extractor produces on consumer routes.
- No change to status codes, bodies or other headers.

## Capabilities

### New Capabilities
- `auth-response-caching`: the caching directive on responses produced by the crate.

### Modified Capabilities

None.

## Impact

- `src/handlers/{login,callback,logout,me}.rs`, `src/error.rs`.
- Consumers who set their own `Cache-Control` on these responses through a wrapping middleware are unaffected unless that middleware appends rather than replaces.
- No public API, dependency or session-format change.
