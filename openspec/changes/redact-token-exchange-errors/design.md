## Context

See proposal.md — Why. `RequestTokenError<RE, T>` (oauth2 5.0.0, `src/error.rs:112`) has four variants: `ServerResponse(T)`, `Request(RE)`, `Parse(serde_path_to_error::Error<serde_json::Error>, Vec<u8>)` and `Other(String)`. Only `Parse` carries the body; it is built with the body for an unparseable 2xx (`endpoint.rs:171`) and an unparseable non-200 (`endpoint.rs:202`). The finding comes from reading the dependency source; it has not been reproduced yet — task 1.3 does that first.

The same error type is logged on logout (`src/handlers/logout.rs:193`) with `Display`, which prints the provider's `error_description` unescaped.

## Goals / Non-Goals

**Goals:**
- No variant of the token-endpoint error can put response-body bytes in the log, on login or on logout.
- Provider-supplied text in these lines cannot forge log lines.
- Keep enough detail to diagnose a misbehaving provider.

**Non-Goals:**
- Truncating the IdP-supplied `error` / `error_description` on the callback's error branch (`callback.rs:355`).
- Changing the HTTP response or the retry behaviour.

## Decisions

**D1 — Match on the variant; never format the error with `{:?}` or bare `{}`.** One `pub(crate)` helper turns the error into a log-safe description:

| Variant | Logged |
|---|---|
| `ServerResponse` | provider error code, Debug-escaped |
| `Request` | the inner HTTP client error (kind and URL), not the wrapper's fixed "client error" text |
| `Parse` | `path()` Debug-escaped, and `inner().classify()` |
| `Other` | the message, Debug-escaped (see D3) |

Alternative: keep `{e:?}` and strip the body with a wrapper type — rejected, a wrapper around a derived `Debug` is one upstream field away from leaking again.

**D2 — For `Parse`, drop serde's message.** `serde_json` messages quote the offending value (`invalid type: string "eyJ…"`). `store.rs` already discards serde text for the same reason. The path is escaped because its segments are JSON keys taken from the provider's body.

**D3 — `Other` is logged only after task 2.3 confirms it is safe.** The plan review read every construction site in oauth2 5.0.0 and found fixed strings, a request-preparation error and the `Content-Type` header value — no body bytes. Task 2.3 re-checks that against the locked version; if anything differs, log the variant name only.

**D4 — Pin ID-token validation logging with a test instead of rewriting it.** `ClaimsVerificationError`'s `Debug` is not known to contain the token. A captured-log test decides, on the first attempt and on the retry after a key refresh; the format only changes if the test fails. The retry path needs a mock provider that serves discovery and keys (task 1.1).

**D5 — The revocation failure line on logout uses the same helper.** It cannot leak a token today, but it prints provider text unescaped.

**D6 — `PreAuthEntry` gets a hand-written `Debug` that prints only `started_at` and whether a freshness requirement is set.** It derives `Debug` today and holds the PKCE verifier, nonce and `state`. Nothing formats it yet; this follows the `ExtraAuthParams` precedent so a later `{:?}` cannot leak them.

## Risks / Trade-offs

- [Less detail when a provider returns garbage] → the JSON path plus error category locates the problem; the body can be reproduced with `curl` against the provider.
- [A future oauth2 release adds a body-carrying variant] → the helper matches exhaustively (no `_` arm), so a new variant is a compile error, not a silent leak.
