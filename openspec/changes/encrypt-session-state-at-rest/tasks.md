## 1. Dependency and key derivation — tests first (TDD)

- [ ] 1.1 Add `aes-gcm = "0.10"` to `Cargo.toml`; verify `cargo tree -d` shows no second `aes-gcm` version and `cargo deny check` passes
- [ ] 1.2 Confirm `rand::rngs::SysRng` is reachable with the features already enabled on `rand` 0.10 and adds no crate to `Cargo.lock`; record the result in the change notes
- [ ] 1.3 Write failing unit tests for key derivation (design D4, D7): the per-session key is deterministic for the same session key and session id and differs between two session ids; the state key material, the subject-index key and `db_cookie_key`'s output all differ from one another and from the session key; a session id that is not 64 ASCII alphanumerics yields no key; verify they fail

## 2. Seal / open and subject index — tests first (TDD)

- [ ] 2.1 Write failing unit tests for seal/open: round-trip; two seals of the same input differ; open fails for a flipped byte, a truncated payload, invalid base64, a different session id and a different session key; verify they fail
- [ ] 2.2 Write failing unit tests for the subject index: same `sub` and key → same 43-character base64url value; different `sub` → different value; different session key → different value; for a long random `sub`, the value does not contain it; verify they fail
- [ ] 2.3 Implement the derivations (`expand_multi_info`, both `Hkdf` instances built once), in-place seal/open (D4–D6) and the subject index (D7) as private functions in `src/store.rs`, plus the public `session_subject_index(cfg, sub)` re-exported from `src/lib.rs` (D8); verify 1.3, 2.1 and 2.2 pass

## 3. Constructors and repository contract

- [ ] 3.1 Remove `DbSessionStore::new` and `from_arc`; make `from_config` / `from_arc_with_config` hold the two `Hkdf` instances behind the store's `Arc` (D1, D4); migrate every in-crate caller (`src/store.rs` tests, `src/middleware.rs`, `src/test_support.rs`, `tests/`, `examples/quickstart.rs`). `login_at_past_absolute_lifetime_is_rejected_by_store_and_extractor` in `src/middleware.rs` relies on `from_arc` keeping the 7-day default so that only the extractor rejects: give it `from_arc_with_config(..).with_max_lifetime_secs(DEFAULT_MAX_SESSION_LIFETIME_SECS)` so that case survives; verify `cargo test` and `cargo build --examples` are green with behaviour otherwise unchanged
- [ ] 3.2 Add `subject_index: Option<String>` to `SessionRecord` and `subject_index: Option<&str>` to `SessionRepository::update` (D8); update `InMemoryRepo`, `FailingDeleteRepo`, the repository impls in `tests/db_session_middleware.rs` and `tests/config_builder.rs`, and every fixture, passing `None` for now; verify `cargo test` is green
- [ ] 3.3 Write a failing test that `format!("{:?}", record)` contains the 8-character id prefix and neither the full session id nor the payload, then replace the derived `Debug` on `SessionRecord` (D11); verify it passes

## 4. Record format — tests first (TDD)

- [ ] 4.1 Change `test_support`'s `seed_state` helpers (both repos) to take the store's key material and write through the new encoder for the given session id, and expose the raw records handed to `insert` / `update`; keep raw `state:` strings only for format-rejection tests; verify the tree compiles
- [ ] 4.2 Write failing tests for `specs/db-session-state-format/spec.md`: a saved row is exactly `{"v":2,"ct":<string>}`; values round-trip single-encoded; `v: 1` rows, the oldest format, `v` of `3` / `"2"` / `2.0` / `true` / missing, a non-string `ct`, the sequence form `[2,"…"]`, and invalid JSON each give `Ok(None)` + delete; a failing delete still gives `Ok(None)`; verify they fail
- [ ] 4.3 Write failing tests for the encryption requirements in `specs/session-state-encryption/spec.md`, using long random sentinel values (a short value such as `abc` can occur in base64 by chance): no token, subject, email, name, claim value, PKCE verifier, nonce or login `state` appears in any record handed to the repository on `save()` and `update()`; tampered, truncated, cross-session-copied and wrong-key payloads give `Ok(None)` + delete with no 5xx; captured logs carry only the 8-character id prefix; verify they fail
- [ ] 4.4 Write failing tests for the subject index on records: authenticated save and update carry the index equal to `session_subject_index(&cfg, sub)`; pre-auth save carries `None`; two sessions of one subject share it; a repository returning `None` on `get` still loads the session; `touch` is never passed an index; verify they fail
- [ ] 4.5 Write failing `update_ttl()` tests (D10): a row whose expiry is within the coalesce window of `now + ttl` is neither decoded nor touched, including when its payload is undecryptable (and a later `load()` deletes it); a row beyond the window with an undecryptable payload is deleted and not touched; positive control: a valid row beyond the window is touched; verify they fail
- [ ] 4.6 Re-point the existing invariant tests at encrypted rows and confirm each still has a positive control: expiry on load, absolute lifetime, pre-auth TTL cap, login-timestamp injection, do-not-resurrect for token-bearing state, touch coalescing, and the clamp-before-write-skip ordering; add a failing test that the token-free missing-row fallback inserts a row a later `load()` under the *new* id returns (D9); verify which fail

## 5. Record format — implementation

- [ ] 5.1 Replace `encode_state` / `decode_state` with the version-2 pair taking the store's key material and the session id (D3, D6); verify 4.2 passes
- [ ] 5.2 Wire `save()`, `update()`, the fallback insert (re-encoding for the new id, D9) and `load()` to the new pair, routing every failure through `delete_undecodable_row`; verify 4.3 and 4.6 pass
- [ ] 5.3 Add the `expires_at` pre-check to `update_ttl()` ahead of the decode (D10); verify 4.5 passes
- [ ] 5.4 Compute the subject index from the in-memory state on every insert/update path and pass it through; verify 4.4 passes
- [ ] 5.5 Extend the mock provider for an end-to-end logout test: a `refresh_token` in the token response, a recording revocation endpoint, and `revocation_endpoint` in `metadata_for_mock_idp`; verify existing tests still pass
- [ ] 5.6 Add an end-to-end test through `db_session_middleware` and the mock provider on an `http://` redirect config (revocation against the http mock is skipped on an https one): after login the stored row contains none of the issued tokens nor the subject and carries the expected subject index, and logout sends the refresh token to the revocation endpoint; verify it passes
- [ ] 5.7 Add the `#[ignore]` measurement test per D13 (delta against the current decode, encode cost, both `update_ttl` paths, allocation counts via a counting allocator, 1 KB / 4 KB / 20 KB, p50 and p99); run it with `cargo test --release -- --ignored`, once more with `RUSTFLAGS="--cfg aes_force_soft"`, and record all numbers in the final report; stop and report if a 4 KB load adds more than ~25 µs or the allocation count exceeds the D6 target

## 6. Docs

- [ ] 6.1 Rustdoc: `DbSessionStore` (always encrypted, constructors), `SessionRecord` (`state` is opaque, `subject_index` meaning and that it may be dropped), `SessionRepository::update` and `touch` (must not write the index), `session_subject_index`, module docs; also fix the `rust,ignore` examples and comments that still call `DbSessionStore::new` (`with_pre_auth_ttl_secs` / `with_max_lifetime_secs` rustdoc, `examples/quickstart.rs`, `tests/config_builder.rs`), which the compiler will not flag; verify `cargo doc --no-deps` is warning-free and `rg "DbSessionStore::new|DbSessionStore::from_arc\("` finds nothing
- [ ] 6.2 README: replace the "Encrypt the session store at rest" note with what is protected and what a table reader still sees; update "Wiring the session store" and the row-format paragraph (remove the `state->'state'->>'sub'` advice, show delete-by-user with the subject index); add an "Upgrading" section following the design's migration plan with the column DDL, partial index and `text` / no-compression advice; README code blocks are `rust,ignore`, so check every touched snippet by reading it
- [ ] 6.3 CHANGELOG `[Unreleased]` → Breaking (encrypted `v: 2` rows, forced logout, drain deploy and delete rows, `new`/`from_arc` removed, `SessionRecord` field, `update` parameter, `sub` no longer queryable, `SessionRecord` debug output) and Added (`session_subject_index`, `aes-gcm` direct dependency); verify it follows the 0.6.0 entry style
- [ ] 6.4 CLAUDE.md §6 and Security invariants: version-2 encrypted format, no unencrypted constructor, undecryptable rows are dead, both info strings are versioned (changing either logs everyone out or orphans the index), nonces come from the OS generator while session ids need not and why, the fallback insert must re-encode for the new id, `update_ttl` pre-check and that it defers dead-row deletion to `load()`; remove the `DbSessionStore::new` footgun paragraph; verify by reading the diff
- [ ] 6.5 Verify `openspec validate encrypt-session-state-at-rest --strict` passes

## 7. Verification

- [ ] 7.1 Run `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test`, `cargo build --examples`, `cargo doc --no-deps`, `cargo deny check`, `cargo publish --dry-run --locked` and `cargo +1.89 check --all-targets --locked`; all green
- [ ] 7.2 Run the code-review, security-auditor, performance-engineer and unit-testing-expert agents on the full diff and address findings; report results
