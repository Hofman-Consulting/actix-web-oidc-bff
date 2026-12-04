## 1. Bump and mechanical port (green before any behaviour change)

- [ ] 1.1 Set `actix-session = { version = "0.12", features = ["cookie-session"] }` in `Cargo.toml` and run `cargo update -p actix-session`; verify `cargo tree -i actix-session` shows 0.12.x and `cargo check --all-targets` fails only in `src/store.rs`
- [ ] 1.2 Move the in-memory `SessionRepository` test double out of `store::tests` into a `#[cfg(test)] pub(crate) mod test_support`, adding per-method call counters (design D6); verify `cargo test` still compiles that module
- [ ] 1.3 Port `DbSessionStore`'s `SessionStore` impl and state helpers to `Map<String, Value>` **while still reading/writing the legacy string-per-value encoding** at the `SessionRecord::state` boundary; port the test helpers (`pre_auth_state`, `authenticated_state`) and fixtures; verify the full existing `cargo test` suite is green with unchanged intent

## 2. Row format — tests first (TDD)

- [ ] 2.1 Add `seed(key, &Map, expires_at)` to `test_support`, writing through a not-yet-implemented `encode_state`, and route every existing fixture that seeds `state:` through it; keep raw `state:` strings only for format-rejection tests; verify each existing "returns None" test (e.g. `load_deletes_and_returns_none_past_absolute_lifetime`, `load_rejects_sub_with_no_login_at`, `update_ttl_skips_touch_entirely_for_anonymous_row`, `update_ttl_deletes_session_past_hard_cap`) has a positive control with the same fixture inside its limits
- [ ] 2.2 Rewrite the assertions that inspect raw rows or legacy encodings, keeping their intent: `save_injects_login_at_when_missing` and `injected_login_at_parses_through_the_extractor_json_path` (parse the envelope; `LOGIN_AT` is a JSON number), `effective_expiry_accepts_both_login_at_encodings` (`Value::Number` and `Value::String(digits)`), `effective_expiry_unparsable_login_at_is_none` (a non-number, non-digit `Value`), `update_ttl_deletes_on_undeserializable_state` (now: non-envelope row is deleted, not touched)
- [ ] 2.3 Write failing unit tests for `encode_state`/`decode_state`: round-trip of string/number/array/object values; single encoding; extra top-level members ignored; `None` for legacy `{"sub":"\"abc\""}`, unversioned object, `"v":2`, `"v":"1"`, `"v":1.0`, `"v":true`, missing `v`, `"state":null`, non-object root, invalid JSON; verify they fail
- [ ] 2.4 Write failing `DbSessionStore` tests: `load()` of a non-envelope row returns `Ok(None)` and deletes it; with a failing `delete` it still returns `Ok(None)`; `update_ttl()` of a non-envelope row deletes and does not touch; `save()` persists the envelope; repository call counts per simulated request (load, save, update, update_ttl under `Sliding`); captured `warn` output for the dead-row path contains no state, token text, or full session id; verify they fail

## 3. Row format — implementation

- [ ] 3.1 Implement `encode_state` (borrowed two-field serializer, no state clone) and `decode_state` (typed `Envelope`, `v == 1`) per design D2; verify the 2.3 tests pass
- [ ] 3.2 Switch the `SessionRecord::state` boundary to the envelope; route undecodable rows in `load()`/`update_ttl()` through the expired-row path (design D3); in `update()` serialize only after the expiry check; `inject_login_at_if_missing` inserts `Value::from(ts)` (D4); verify the 2.1/2.2/2.4 tests and the full suite pass
- [ ] 3.3 Add `key_prefix` and use it in every `DbSessionStore` log line, existing and new (design D5); verify the 2.4 log-capture test passes and `grep -n 'session {key:?}' src/store.rs` finds nothing
- [ ] 3.4 Add the `#[ignore]` encode/decode timing test (design D6) and run it once with `cargo test -- --ignored`; record the numbers in the change's final report
- [ ] 3.5 Update rustdoc: `SessionRecord`/`state` (format, JSON path change), module docs (`store.rs:3-6`, `:114` "actix-session 0.10", `:214` `SessionMiddleware::new`), `login_at_from_json` (`session_state.rs:45`); verify `cargo doc --no-deps` is warning-free

## 4. Signed middleware — tests first (TDD)

- [ ] 4.1 Write failing tests in `src/middleware.rs` (actix test app over `test_support`'s repository): signed `Set-Cookie` value is 44-char signature + 64-char alphanumeric id equal to the stored record key, with no state/token text; tampered, wrong-key, shorter-than-signature and non-ASCII cookies yield no session and no 5xx; encrypted cookie → signed middleware yields no session, no 5xx, and the record is untouched; signed cookie → `session_middleware` yields no session, no 5xx; `session_middleware` + `CookieSessionStore` exposes no token value; both constructors give identical name/`Secure`/`HttpOnly`/`SameSite`/`Path`/`Max-Age`; `Sliding` renews the signed cookie on an unchanged authenticated request; verify they fail
- [ ] 4.2 Write failing end-to-end tests through `db_session_middleware`: login callback rotates the session id and the previous record is gone; a validly signed cookie for an id with no live record gets a newly generated id on the next write; a `LOGIN_AT` past the absolute lifetime is rejected by both the store and the `Auth` extractor; verify they fail
- [ ] 4.3 Add a ` ```compile_fail,E0308 ` doctest on `db_session_middleware` passing `CookieSessionStore` (no config construction in the snippet), plus a compiling twin with `DbSessionStore` that differs only in the store type and uses only public paths; verify the twin fails to compile before 5.1 exists

## 5. Signed middleware — implementation

- [ ] 5.1 Extract a private builder taking `CookieContentSecurity`; `session_middleware` passes `Private`; add `pub fn db_session_middleware<R: SessionRepository>(store: DbSessionStore<R>, cfg: &OidcBffConfig)` passing `Signed` (design D1); re-export from `src/lib.rs`; verify the 4.1–4.3 tests and doctests pass
- [ ] 5.2 Add a `tests/` integration test using only the public API: a `DbSessionStore` built via the crate's re-exports satisfies `db_session_middleware` (analogue of `store_from_the_crate_reexport_satisfies_the_bound`); verify it passes
- [ ] 5.3 Update rustdoc: `session_middleware` points `DbSessionStore` users to `db_session_middleware`; fix the stale example at `middleware.rs:80-83` and the actix-session version note at `:39-40`; `lib.rs:13-14, :34` list both constructors; document the re-export bypass and "do not reuse the session key for other signed cookies"; verify `cargo doc --no-deps` is warning-free

## 6. Docs and supply chain

- [ ] 6.1 README: version pins (`:73`, `:82`); "Wiring the session store" and the variant example (`:211`) use `db_session_middleware` with one store per worker via `from_arc_with_config(repo.clone(), &cfg)`; update the fork/RUSTSEC-2026-0594 security note; add an upgrade section (drain deploy, delete all session rows at the drain, no IdP revocation, optional revocation sweep, post-deploy warning/re-login burst); verify `cargo test --doc` passes
- [ ] 6.2 `examples/login_variants.rs:71-77` wiring prose mentions `db_session_middleware`; verify `cargo build --examples`
- [ ] 6.3 CHANGELOG `[Unreleased]`: Breaking (actix-session 0.12 types, custom `SessionStore` impls, new row format and JSON path `state->'state'->>…`, one forced logout, drain deploy + delete rows, mixed-fleet token loss and step-up bypass) and Added (`db_session_middleware`); verify it follows the 0.5.x entry style
- [ ] 6.4 `deny.toml` RUSTSEC-2026-0594 entry: `db_session_middleware` no longer seals with `PrivateJar`; advisory still relevant for `CookieSessionStore` and `session_middleware` + `DbSessionStore`; verify `cargo deny check` passes
- [ ] 6.5 CLAUDE.md: §6 (envelope format, undecodable rows dead, `key_prefix` logging), §7 (both constructors, shared private builder, why signed is DB-only), security invariants ("crate constructors never sign `CookieSessionStore`; re-export is the known bypass", "do not reuse the session key for other signed cookies"); verify by reading the diff

## 7. Verification

- [ ] 7.1 Run `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test`, `cargo test --doc`, `cargo deny check`, and `cargo +1.89 test --locked`; all green
- [ ] 7.2 Run the code-review and security-auditor agents on the full diff and address findings; report results
