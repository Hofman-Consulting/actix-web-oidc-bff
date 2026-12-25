## 1. Tests first (TDD)

- [ ] 1.1 Write a failing test in `src/error.rs`: each `BffError` variant's response carries `Cache-Control: no-store` and keeps `application/problem+json`; verify it fails
- [ ] 1.2 Write failing handler tests (every test app registers the config through `configure_app_data()`, so the tests keep passing once the extractor fails closed without it) asserting the header on: `/auth/me` 200; login 302 on the default route and on a `login_route(..)` variant; callback 302 (mock IdP); logout 200 (metadata with an `end_session_endpoint`) and logout 204; verify they fail
- [ ] 1.3 Write failing tests for failure paths through real routes: `/auth/me` without a session (401), callback with an unknown `state` (400), login with an invalid `return_to` (400); verify they fail
- [ ] 1.4 Add an assertion that no response carries more than one `Cache-Control` header; verify it passes once the header exists

## 2. Implementation

- [ ] 2.1 Set the header in `BffError::error_response` per design D2/D3; verify 1.1 and 1.3 pass
- [ ] 2.2 Set the header on the success responses in `login.rs`, `callback.rs`, `logout.rs` (both branches) and `me.rs`; verify 1.2 and 1.4 pass

## 3. Docs

- [ ] 3.1 README "Security notes": responses built by the crate's handlers are `no-store`, and what that does not cover; README code blocks are `rust,ignore`, so check any touched snippet by reading it
- [ ] 3.2 CHANGELOG `[Unreleased]` → Security / Changed; verify it follows the existing entry style
- [ ] 3.3 CLAUDE.md §4 and Error conventions: every crate-built response is `no-store`; new handlers and early returns must keep it; verify by reading the diff

## 4. Verification

- [ ] 4.1 Run `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test`, `cargo build --examples`, `cargo doc --no-deps`; all green
- [ ] 4.2 Run the code-review, security-auditor and unit-testing-expert agents on the full diff and address findings; report results
