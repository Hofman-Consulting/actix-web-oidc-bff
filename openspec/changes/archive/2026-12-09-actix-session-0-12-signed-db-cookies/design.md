## Context

See proposal.md for motivation. Relevant current state:

- `src/middleware.rs:84` — `session_middleware<S: SessionStore>(store, cfg)`
  builds `SessionMiddleware` with actix-session's default
  `CookieContentSecurity::Private`.
- `src/store.rs` — `DbSessionStore<R: SessionRepository>` implements
  `SessionStore`. State is handled as `HashMap<String, String>` in ~70 places
  (load/save/update/update_ttl, `compute_effective_expiry`, `hard_cap_expiry`,
  `parse_login_at`, `state_has_tokens`, `inject_login_at_if_missing`, test
  helpers). `SessionRecord::state` is an opaque `String` the repository stores
  verbatim. ~16 test fixtures seed rows with `serde_json::to_string(&state)`.
  The in-memory `SessionRepository` test double (`store.rs:899`) is private to
  `store::tests`.
- actix-session 0.12: `SessionState = serde_json::Map<String, Value>`. Its
  versioned serializer (`storage/format.rs`) is `pub(crate)`. Verified by a
  trial bump: only `src/store.rs` (impl + its tests) fails to compile;
  `callback.rs`, `extractor.rs`, integration tests and doctests pass
  unchanged. 0.12's middleware handles a cookie that fails verification
  (signed or private) as "no session" and `LoadError::Deserialization` as
  "empty session, same key" — same as 0.11 (`middleware.rs:328-405`).
- `cookie` 0.16 `Key` is two independent 32-byte halves: `SignedJar` uses
  only the signing half (HMAC-SHA256), `PrivateJar` only the encryption half.
  Signed cookies authenticate the value only; private cookies also bind the
  cookie name as AAD.

## Goals / Non-Goals

**Goals:**
- One breaking release: 0.12 upgrade + signed DB cookies + new row format.
- Make signing a `CookieSessionStore` impossible through the crate's own
  constructors.
- Keep every existing `DbSessionStore` invariant, verified against
  new-format rows.

**Non-Goals:**
- Migrating pre-0.6 rows or cookies (decided: one logout).
- Supporting mixed 0.5.x / 0.6.0 fleets.
- Changing `SessionRepository` or `SessionRecord`'s fields/types.
- Closing the re-exported `actix_session` builder bypass (would mean dropping
  the re-export).
- Revoking tokens held in orphaned pre-0.6 rows (documented operator step).
- Avoiding `update_ttl`'s second read/parse under `Sliding` (pre-existing;
  optional follow-up, see Risks).

## Decisions

### D1. `db_session_middleware(store: DbSessionStore<R>, cfg) -> SessionMiddleware<DbSessionStore<R>>`
Takes a constructed store, like actix's own `SessionMiddleware::new(store,
key)` and the existing `session_middleware(store, cfg)` — the idiomatic,
composable shape, and it keeps `with_touch_coalesce_secs` etc. available. The
concrete parameter type makes "the crate never signs `CookieSessionStore`" a
compile-time property. Both public constructors delegate to one private
`fn build<S: SessionStore>(store, cfg, CookieContentSecurity)`, so the
hardening list cannot drift — that is also how "expiry policy is identical"
holds, since `SessionMiddleware`'s config is not inspectable.
- *Alternatives*: trait auto-selection in `session_middleware` (breaks every
  Redis/custom store); wrapper/builder type (more surface, same guarantee);
  `db_session_middleware(repo, cfg)` calling `from_config` internally (closes
  the `new()` footgun but loses per-store tuning and diverges from actix's
  shape). The `new()` footgun stays documented; docs and examples use
  `from_config`/`from_arc_with_config`.
- Pinned by a `compile_fail,E0308` doctest plus a compiling twin that
  differs **only** in the store type and uses only public re-exports. Stable
  rustdoc does not check the error code (verified: a `compile_fail,E0308`
  snippet failing with E0425 passes), so the `E0308` is documentation; the
  twin is the real guard — it proves the failing snippet fails for the store
  type and nothing else.

### D2. Row format: actix-session's versioned envelope, reimplemented locally
Write `{"v":1,"state":{...}}` — same shape as actix-session's own stores,
with a version field for future changes. actix's (de)serializer is
`pub(crate)`, so `encode_state`/`decode_state` live in `store.rs`:
- `encode_state(&Map) -> Result<String>` serializes a borrowed two-field
  struct (`serialize_map(Some(2))`, as actix does) — no clone of the state,
  which holds the tokens.
- `decode_state(&str) -> Option<Map<String, Value>>` parses the root as a
  plain JSON object (not a derived `Envelope` struct: serde's derive also
  accepts the sequence form `[1, {...}]`), requires `"v"` to be the integer
  `1` via `as_u64` (rejecting `"1"`, `1.0`, `true`), and moves the `"state"`
  object out of the root (no copy). Anything else → `None`; the serde error
  is discarded because its text can echo the offending value.
- No legacy branch. This is a scope decision, not a correctness one:
  actix-session's own decoder migrates the legacy all-strings format
  correctly, and for this crate such a branch would be unambiguous. It is
  omitted because the logout is accepted and it removes code; the cost is
  that consumers who stay on `session_middleware` + `DbSessionStore` are also
  logged out once.
- Newer versions are treated like every other undecodable row (deleted). One
  branch instead of two; a future format bump will need its own rollout plan
  (drain deploy, or a read-both release first).

### D3. Undecodable rows → `Ok(None)` + best-effort delete
In `load()` and `update_ttl()`, a `None` from `decode_state` follows the
expired-row path: best-effort `repo.delete`, `warn` log, no session. This
replaces today's `LoadError::Deserialization`, which makes actix keep the
presented key and later write over that row; returning `Ok(None)` makes actix
discard the key and mint a new one on the next write (better fixation
resistance). Only reachable with a validly signed/sealed cookie for a
server-generated id, so it cannot be used to delete other users' rows.

Note: with `db_session_middleware`, pre-0.6 cookies fail verification in the
middleware, so `load()` never sees pre-0.6 rows — they are orphaned, not
deleted (see Migration Plan). Delete-on-load matters for
`session_middleware` + `DbSessionStore` consumers.

### D4. State helpers operate on `Map<String, Value>`
- `parse_login_at` passes the `Value` straight to
  `session_state::login_at_from_json` (drops a `from_str` per call); the
  accept-number-or-numeric-string contract is unchanged.
- `inject_login_at_if_missing` inserts `Value::from(ts)`.
- `update()` serializes state only after the dead-session (`expiry`) check.
- The `login_at_from_json` doc (`src/session_state.rs:45`) is updated: both
  sides now see `Value`s.

### D5. Session ids in logs
A private `fn key_prefix(&str) -> &str` (first 8 *characters*, cut at a char
boundary — `s.get(..8).unwrap_or(s)` would return the whole id when byte 8 falls
inside a multi-byte character) is used in every
`DbSessionStore` log line, existing (`store.rs:591, 609, 699, 724, 783, 794,
826`) and new. 8 of 62-alphabet chars is enough to correlate log lines and
far too little to use: the remaining 56 chars are still ~333 bits.

### D6. Test structure
- A `#[cfg(test)] pub(crate) mod test_support` holds the in-memory
  `SessionRepository` (moved out of `store::tests`, with get/insert/update/
  touch/delete call counters) and a `seed(key, &Map, expires_at)` helper that
  writes through `encode_state`. Raw `state:` strings are allowed only in the
  dedicated format-rejection tests.
- Every "returns None" invariant test gets a positive control with the same
  fixture inside its limits.
- Repository call counts per simulated request are asserted (guards against
  an accidental third read).
- One `#[ignore]` timing test of `encode_state`/`decode_state` on a realistic
  authenticated state (3 tokens of 1–2 KB) for a manual pre-release check.

### D7. Version and docs
0.6.0 (pre-1.0 breaking minor). README "Wiring the session store" and the
variant example switch to `db_session_middleware`, building one store per
worker via `from_arc_with_config(repo.clone(), &cfg)` (`DbSessionStore` is
not `Clone`). Quickstart and examples keep `session_middleware` +
`CookieSessionStore`. CLAUDE.md §6/§7 and the security invariants gain the
new format, constructor, the re-export bypass, and "do not reuse the session
key for other signed cookies".

### D8. Signed DB cookies use a derived subkey, never the raw session key
`db_session_middleware` signs with `db_cookie_key(cfg.session_key())`: HKDF-SHA256
(extract + expand) over `Key::master()` with info
`b"actix-web-oidc-bff/db-session-cookie/v1"`, expanded to 64 bytes and passed to
`Key::from`. `session_middleware` keeps the raw key.
- *Why*: 0.5.x `Private` used only the encryption half of the key. `Signed`
  starts using the signing half — the half a consumer's own signed cookies
  (flash messages, preferences) would use if they reuse the session key. Signed
  cookies do not bind the cookie name, so without separation any value the
  consumer signs is a valid session cookie and reaches `repo.get`/`repo.delete`
  as an attacker-chosen session id. The subkey restores the 0.5.x separation;
  0.6.0 already forces a logout, so it costs nothing extra.
- *Not* `Key::derive_from`: its HKDF info string is fixed by `cookie`, so anyone
  deriving from the same master gets the same key — no crate-specific separation.
- New direct deps `hkdf = "0.12"`, `sha2 = "0.10"`: both already in `Cargo.lock`
  via `cookie` 0.16, so the dependency tree gains no crates.
- The info string is versioned; changing it invalidates every DB session cookie.
- Consequence: a consumer hand-building `SessionMiddleware` through the re-export
  with the raw key will not interoperate with `db_session_middleware` cookies.
  That path is already the documented bypass.

## Risks / Trade-offs

- [Every `DbSessionStore` user is logged out once] → accepted; CHANGELOG
  Breaking section, drain deploy.
- [Orphaned pre-0.6 rows keep refresh tokens indefinitely] → the repository
  contract only requires filtering, not sweeping, and these rows are never
  loaded again under signed cookies; `max_session_lifetime` bounds the row's
  `expires_at`, not its existence, and never the IdP grant. → README/CHANGELOG
  make "delete all session rows at the drain" the recommended step, state that
  it does not revoke at the IdP, and sketch an optional operator revocation
  sweep over pre-0.6 rows (`refresh_token` → the IdP revocation endpoint).
- [Mixed 0.5.x/0.6 fleet with `session_middleware` + `DbSessionStore`: 0.5.x
  reads a 0.6 row as an empty session with the same key and its next write
  overwrites the token-bearing row without revocation; 0.5.x also does not
  verify step-up `max_age`] → drain deploy, rationale documented.
- [Rollback to 0.5.x is a second forced logout and orphans the 0.6 rows the
  same way] → same delete-at-drain step.
- [Signed cookies do not bind the cookie name] → mitigated by D8: the DB
  cookie is signed with a crate-specific subkey, so a cookie the consumer signs
  with the session key is not a valid session cookie. Reusing the session key
  for other cookies is still discouraged in the docs.
- [Session id visible in the cookie] → it is the bearer credential in both
  modes; forging still needs the 32-byte signing half of the key.
- [Post-deploy noise] → every stale encrypted cookie logs actix-session's
  "failed cryptographic checks" warning per request until replaced; plus a
  re-login surge against the IdP and repository inserts. Documented.
- [Consumers querying inside `state`] → JSON path changes; CHANGELOG names it.
- [`update_ttl` still reads and fully parses the row a second time under
  `Sliding`] → pre-existing; if the timing test shows it matters, a follow-up
  can decode only `sub`/`__bff_login_at` with `serde::de::IgnoredAny`.

## Migration Plan

1. Release 0.6.0.
2. Consumer: bump the dependency; replace `session_middleware(DbSessionStore…)`
   with `db_session_middleware(…)`; update custom `SessionStore` impls to
   `Map<String, Value>`; update any query that reads inside `state`.
3. Deploy with drain (no 0.5.x instance serves traffic once 0.6.0 does), and
   delete all session rows at that point. Optionally revoke the refresh tokens
   in those rows at the IdP first.
4. Rollback: redeploy 0.5.x, again drained with all rows deleted. Sessions
   created by 0.6.0 are lost (second forced logout).
