## Context

See proposal.md — Why. `Auth::extract` reads `sub` first (401 if absent), then looks up `req.app_data::<Data<OidcBffConfig>>()` (`src/extractor.rs:93`); the `else` branch at `src/extractor.rs:133` is the fail-open path. `DbSessionStore` enforces the lifetime independently in `load()`; `CookieSessionStore` and third-party stores do not.

## Goals / Non-Goals

**Goals:**
- No request is authenticated through `Auth` without the lifetime check.
- A wiring mistake is loud and unambiguous.

**Non-Goals:**
- Handlers that read the session directly (for example to fetch the access token) never run the extractor and get no lifetime check from it. The README already says so; moving the check into the session middleware would be a different change.
- Finding the config some other way (middleware-injected extension, global).
- Changing the lifetime rules themselves; the second requirement in the spec records today's behaviour so it is covered by a spec at all.

## Decisions

**D1 — 500, not 401.** The request is not unauthenticated; the server is misconfigured. A 401 would send SPAs into a login loop that never resolves. `BffError::Internal` already produces a detail-free problem body.

**D2 — Keep the 401 for a missing `sub` ahead of the config lookup.** Order stays `sub` → config → lifetime. An anonymous request does not need the config, and reordering would turn every anonymous request on a misconfigured app into a 500.

**D3 — Do not purge on the misconfiguration path.** Purging would log every user out for an operator error that a redeploy fixes.

**D4 — Log at `error` through a small helper that takes the `Once` as a parameter.** Production passes the existing process-global static; tests pass a local `Once`, because the global one is already fired by other tests in the same process and would make a "logged once" assertion pass with zero lines.

**D5 — No opt-out.** Alternative: a flag to keep the old behaviour — rejected, the only use is running without the check, which is the thing being removed. Tests register a config with `OidcBffConfig::builder()`.

**D6 — Document the exact registration type.** The lookup matches only `web::Data<OidcBffConfig>`, which is what `configure_app_data()` registers. A bare `app_data(cfg)` or `Data<Arc<OidcBffConfig>>` used to skip the check silently and now yields a 500; rustdoc and CHANGELOG name the type.

**D7 — `Option<Auth>` is left as actix-web defines it.** actix-web turns an extractor error into `None`, so such a handler sees "anonymous" instead of a 500. That is still fail-closed; it is documented, not changed.

## Risks / Trade-offs

- [Consumer handler tests that build `Auth` from a bare request start failing with 500] → documented in the CHANGELOG with the one-line fix (`.app_data(Data::new(cfg))`). `Auth`'s fields are public, so tests can also construct it directly.
- [An app that mounts `Auth`-using routes in a scope without the config] → same 500; this is the case the change exists to surface.

## Migration Plan

Breaking. Consumers who already call `configure_app_data()` need no change. Rollback is reverting the commit; no data migration.
