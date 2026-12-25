## Context

See proposal.md — Why. Responses are built in five places: the four handlers and `BffError::error_response`. Consumers can call the handlers directly and mount `login_route(..)` at paths of their choosing, so `configure()` does not see every route.

## Goals / Non-Goals

**Goals:**
- The header is present no matter how the handlers are mounted.

**Non-Goals:**
- `Pragma: no-cache` / `Expires` for HTTP/1.0 caches.
- Other response-hardening headers (`Referrer-Policy`, `X-Content-Type-Options`) — worth a separate look, not this change.
- Controlling caching of the consumer's own authenticated responses.
- Responses the framework builds itself: actix-web's 400 for an unparseable query (for example a duplicated `code`), its 500 for missing `web::Data`, its empty 405 for a wrong method, and actix-session's 500 on a store error (a load failure before the handler, or a write failure after it, which replaces the handler's response). None of these carries identity data or tokens. A `QueryConfig` error handler in `configure()` would cover the first, but not consumer-mounted login variants.

## Decisions

**D1 — Set the header where each response is built, not in a middleware.** A scope-level middleware in `configure()` would miss consumer-mounted login variants and direct handler use, and `SessionMiddleware`-style wrapping is the consumer's to arrange. Alternative: export a middleware — rejected, more API for the same header.

**D2 — `BffError::error_response` sets it once for every error.** That covers the handlers' failure paths and the extractor's 401/500 without touching each `Err(..)` site.

**D3 — `insert_header((header::CACHE_CONTROL, HeaderValue::from_static("no-store")))`.** `insert` replaces rather than appends, so a response never carries two conflicting values from this crate, and the static value costs no allocation per response (the typed `CacheControl(vec![..])` form allocates and formats each time). No helper function unless the five call sites turn out to share more than one line.

**D4 — `no-store` alone.** It already forbids storage by private and shared caches; adding `no-cache`, `private` or `max-age=0` says nothing more.

## Risks / Trade-offs

- [A future handler or early-return forgets the header] → the tests iterate over every route and both outcomes; CLAUDE.md records the rule.
- [Back/forward cache: `no-store` makes pages ineligible for bfcache in some browsers] → applies only to these auth endpoints, which are not pages.
