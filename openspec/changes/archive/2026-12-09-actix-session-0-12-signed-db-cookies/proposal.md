## Why

`actix-session` 0.12 is out and the crate is pinned to 0.11; staying behind
means the re-exported `actix_session` (and every consumer's store impl) drifts
from upstream. Separately, `DbSessionStore` sessions are sealed with
`PrivateJar` (AES-GCM, random nonce) even though the cookie carries only an
opaque random session id — encryption hides nothing there, and it is exactly
the code path behind RUSTSEC-2026-0594 (nonce reuse across `fork()`). Both
changes are breaking for consumers and both cost every `DbSessionStore` user
one logout, so they ship together in one breaking release (0.6.0) instead of
forcing two logouts.

## What Changes

- **BREAKING** Upgrade `actix-session` 0.11 → 0.12. `SessionStore` now works
  on `serde_json::Map<String, Value>` instead of `HashMap<String, String>`;
  consumers implementing their own `SessionStore` (via the crate's
  `actix_session` re-export) must update. `Session`'s `FromRequest` error type
  becomes `Infallible`.
- **BREAKING** `DbSessionStore` persists `SessionRecord::state` in
  actix-session's versioned format `{"v":1,"state":{...}}` (values stored as
  JSON, no double encoding). Any other row — every row written by ≤ 0.5.x, an
  unversioned object, any other version, malformed JSON — is treated as
  **dead**: `load()` returns no session and best-effort deletes the row. No
  migration code (decided: the logout is accepted). Consumers whose repository
  queries inside `state` (e.g. Postgres `state->>'sub'` for "revoke all of a
  user's sessions") must change the path to `state->'state'->>'sub'`.
- New `db_session_middleware(store: DbSessionStore<R>, cfg: &OidcBffConfig)`:
  same hardening as `session_middleware`, but with
  `CookieContentSecurity::Signed` (HMAC, no nonce), keyed with an
  HKDF-derived subkey of the session key so that cookies a consumer signs
  with the session key are not valid session cookies. Its parameter type only
  accepts `DbSessionStore`, so the crate's constructors can never produce a
  signed-only `CookieSessionStore` cookie (which would put tokens in the
  browser as readable base64). The re-exported `actix_session` builder remains
  a documented, out-of-scope bypass.
- `session_middleware` is unchanged (still `Private`) and remains correct for
  `CookieSessionStore` and any other store.
- Session ids in `DbSessionStore` log lines are shortened to a prefix (existing
  lines and the new one): a full id plus the session key is enough to mint a
  valid cookie.
- **BREAKING (operational)** Switching to `db_session_middleware` invalidates
  every existing session cookie, and the new row format invalidates every
  existing row: every `DbSessionStore` user is logged out once. Documented
  upgrade path: drain deploy (not rolling), and delete all session rows at the
  drain — old rows still hold refresh tokens and are otherwise never reached
  again. Neither step revokes tokens at the IdP.
- Docs: README, rustdoc, examples, CHANGELOG, CLAUDE.md, `deny.toml`
  RUSTSEC-2026-0594 entry.

## Capabilities

### New Capabilities
- `session-cookie-security`: which cookie content security (signed vs.
  encrypted) each session-middleware constructor applies, and the guarantee
  that the crate's constructors never sign `CookieSessionStore` state.
- `db-session-state-format`: the format `DbSessionStore` writes to
  `SessionRecord::state`, how it treats rows in any other format, and how
  session ids appear in its logs.

### Modified Capabilities
<!-- none: openspec/specs/ is empty -->

## Impact

- **Code**: `Cargo.toml` (`actix-session = "0.12"`), `src/store.rs`
  (`SessionStore` impl, state helpers, log lines, ~70 `HashMap<String, String>`
  sites and ~16 test fixtures), `src/middleware.rs` (new constructor, shared
  private builder), `src/lib.rs` (re-export, module docs),
  `src/session_state.rs` (doc on `login_at_from_json`), a shared
  `#[cfg(test)]` in-memory `SessionRepository`.
- **Public API**: new `db_session_middleware`; changed `actix_session`
  re-export (0.12 types); `SessionRecord::state` content format (field type
  unchanged). `SessionRepository` trait unchanged.
- **Deployments**: one forced logout for `DbSessionStore` users; mixed
  0.5.x/0.6.0 fleets must be avoided (drain deploy); expect a burst of
  actix-session "failed cryptographic checks" warnings and of re-logins
  (IdP + repository insert load) right after the deploy.
- **MSRV**: unchanged (actix-session 0.12 requires 1.89 = ours).
- **Supply chain**: `deny.toml` RUSTSEC-2026-0594 entry still needed
  (cargo-deny matches the crate version), with updated impact text.
