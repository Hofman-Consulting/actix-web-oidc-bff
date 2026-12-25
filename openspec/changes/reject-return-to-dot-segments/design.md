## Context

See proposal.md — Why. The finding comes from reading `validate_return_to`; it has not been executed yet — task 1.1 does that first. The WHATWG URL parser treats `..`, `.%2e`, `%2e.`, `%2e%2e` (case-insensitive) as double-dot segments and `.`, `%2e` as single-dot segments, and removes them when a browser resolves a `Location` header. Proxies and application servers go further: some decode `%2f` / `%5c` before routing, some decode twice, and Tomcat-style servers strip `;…` path parameters, so `/app/..;/admin` becomes `/app/../admin` one hop later.

`return_to` reaches `validate_return_to` already percent-decoded once by `web::Query`, so a request for `?return_to=/app/%2e%2e/admin` arrives as `/app/../admin`. The encoded spellings are reachable only when the client double-encodes.

## Goals / Non-Goals

**Goals:**
- A `return_to` that passes validation resolves to a path under `return_to_prefix`, in a browser and behind the common proxy normalisations above.
- One rule set, shared by login, config build and the callback's final guard.

**Non-Goals:**
- Normalising the path and redirecting to the normalised form.
- Guaranteeing anything about a proxy that applies some other rewrite.

## Decisions

**D1 — Reject, do not normalise.** Matches the function's existing style (`//`, `\`, `:/` are rejected outright) and leaves no second code path that has to agree with the browser. Alternative: normalise then re-check the prefix — rejected, more code and a parser-differential risk.

**D2 — Dot-segments: segment-based check on the path only.** Split the part before the first `?` or `#` on `/`; a segment is a dot-segment if, after reading each `%2e`/`%2E` as `.`, it equals `.` or `..`. No allocation: compare against the fixed spellings. Alternative: reject any `/.` substring — simpler, but rejects `/app/.well-known/x`.

Trailing spaces are trimmed from the whole value before splitting: `validate_return_to` accepts spaces, and browsers strip trailing whitespace from a `Location` value, so `"/app/.. "` would otherwise pass and resolve to `/`. Found during implementation.

**D3 — Proxy separators: reject `%2f`, `%5c`, `%25`, `%3b` (any case) and `;` anywhere in the path part.** `%3b` was added after the implementation review: a proxy that decodes `/app/..%3b/admin` hands `/app/..;/admin` to the server behind it. `%25` closes the double-decoding route (`%252e` → `%2e` → `.`). A `%` not followed by two hex digits is rejected for the same reason (also found in review): a lenient decoder keeps it, so `%%32%65` → `%2e` → `.`. The query and fragment are left alone: callback passthrough appends percent-encoded values there, and those must keep working. The maintainer chose to reject `;` outright, accepting that a `return_to` using path parameters is refused.

**D4 — One `pub(crate)` helper in `src/handlers/login.rs`, called from `validate_return_to` and from `is_safe_composed_redirect` in `callback.rs`.** The two functions already duplicate the `//`, `\`, `:/` checks; this change does not merge them, but does not add a third copy of the new rules.

**D5 — No new error type.** Login keeps `400 invalid return_to`; config keeps `ConfigError::InvalidReturnToPrefix`.

## Risks / Trade-offs

- [A consumer generates `return_to` values containing `./`, `;` or an encoded slash in the path] → now a 400 at login. Called out in the CHANGELOG as a behaviour change.
- [Pending logins created before the upgrade carry a now-invalid `return_to`] → the callback's final guard re-checks and falls back to the prefix.
- [A browser or proxy normalises some other spelling] → the tests enumerate every spelling in D2 and D3 so a regression is visible; anything beyond is a stated non-goal.
