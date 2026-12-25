## 1. Tests first (TDD)

- [x] 1.1 List every in-crate test that extracts `Auth` (or calls `/auth/me`) without `OidcBffConfig` in `app_data` (`rg "Auth::extract|from_request|get_session" src tests`); known today: `from_request_rehydrates_value_claims`, `from_request_populates_standard_fields` and `missing_config_skips_lifetime_check` in `src/extractor.rs`; record the full list in the change notes (result: those three are the full list; every other `Auth` test already registers a config)
- [x] 1.2 Write failing tests in `src/extractor.rs`: authenticated session + no config → `BffError::Internal`, and the session still contains `sub` afterwards; no session + no config → `BffError::Unauthorized`; verify the first fails on the current code
- [x] 1.3 Write a failing unit test for the logging helper (design D4) with a local `Once` and a unique needle: three calls produce exactly one captured line, at `ERROR` level; verify it fails (the helper does not exist yet)
- [x] 1.4 Write a test that a handler taking `Option<Auth>` without a registered config runs and receives `None`; verify it passes once 2.1 is in
- [x] 1.5 Confirm tests exist (add any that are missing) for the second requirement in `specs/session-lifetime-enforcement/spec.md`: within lifetime → ok; past lifetime → 401 + purged; missing login timestamp → 401 + purged; verify they pass on the current code

## 2. Implementation

- [x] 2.1 Replace the `else` branch in `Auth::extract` with an early `Err(BffError::Internal)` per design D1–D4 (helper taking `&Once`, error level, no purge, `sub` check stays first); verify 1.2, 1.3 and 1.4 pass
- [x] 2.2 Update the tests listed in 1.1: register a config built with the existing test-config helper **and** seed a login timestamp (they have a subject but none today, so a registered config alone turns them into 401s); replace `missing_config_skips_lifetime_check` with its inverse; verify `cargo test` is green
- [x] 2.3 Update rustdoc on `Auth`: requires `configure_app_data()` (the lookup type is exactly `web::Data<OidcBffConfig>`), 500 otherwise, `Option<Auth>` yields `None`; verify `cargo doc --no-deps` is warning-free

## 3. Docs

- [x] 3.1 README: note in the `Auth` extractor section that the config must be registered and that handlers reading the session directly are not covered; README code blocks are `rust,ignore`, so check any touched snippet by reading it
- [x] 3.2 CHANGELOG `[Unreleased]` → Breaking: `Auth` returns 500 without `configure_app_data()`, naming the exact registration type and the fix for handler tests; verify it follows the existing entry style
- [x] 3.3 CLAUDE.md §5 and Security invariants: the extractor fails closed without config; do not reintroduce a skip path; verify by reading the diff

## 4. Verification

- [x] 4.1 Run `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test`, `cargo build --examples`, `cargo doc --no-deps`; all green
- [x] 4.2 Run the code-review, security-auditor and unit-testing-expert agents on the full diff and address findings; report results (result: those named agents were not available; done as a code review, a security review and four mutation checks on the new tests, no findings)
