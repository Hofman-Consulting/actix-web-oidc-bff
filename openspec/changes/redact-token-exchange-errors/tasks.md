## 1. Reproduce — tests first (TDD)

- [x] 1.1 Extend the mock provider in `src/test_support.rs` to serve a discovery document and key set under its own `http://127.0.0.1` issuer (matching the `iss` of the tokens it signs), so a forced metadata refresh succeeds in tests; verify existing tests still pass
- [x] 1.2 Add a mock token endpoint variant that returns a 2xx body containing long random sentinel `access_token` / `refresh_token` values and an undeserializable `id_token`; verify it compiles
- [x] 1.3 Write a failing callback test using the captured logger: after the callback returns 400, no captured line contains a sentinel as text, and none contains the sentinel in `Vec<u8>` Debug form (`[97, 98, …]`, bytes joined by `", "`); verify it fails on the current code (this is the reproduction — if it passes, stop and report, the finding is wrong)
- [x] 1.4 Write tests for the remaining scenarios in `specs/auth-log-redaction/spec.md`: parse failure names the JSON path; a well-formed OAuth error response logs the error code; an unreachable endpoint produces a line that names the failure kind (connect or timeout) and contains no client secret; verify which fail
- [x] 1.5 Write a captured-log test for a bad-signature ID token asserting none of the three token values appear, covering the first attempt and — using 1.1 — the retry after a key refresh; record whether it passes on the current code
- [x] 1.6 Write a failing logout test: a revocation endpoint that answers with an OAuth error whose description contains CR/LF produces no captured line containing a raw line break (use an `http://` redirect config, since revocation against the http mock is skipped on an https one); verify it fails
  - As built: `oauth2` refuses to build a revocation request for any non-https endpoint, so the http mock cannot reach this line. The request is sent by `send_revocation`, and the test substitutes its transport.
- [x] 1.7 Write a failing unit test that `format!("{:?}", PreAuthEntry { .. })` contains neither the PKCE verifier, the nonce nor the `state` value; verify it fails

## 2. Implementation

- [x] 2.1 Add the `pub(crate)` helper that maps a token-endpoint error to a log-safe description per design D1/D2, matching exhaustively with no wildcard arm; use it at `callback.rs:415`; verify 1.3 and 1.4 pass
- [x] 2.2 Use the same helper for the revocation failure line in `src/handlers/logout.rs` (design D5); verify 1.6 passes
- [x] 2.3 Read every construction site of `RequestTokenError::Other` in the locked oauth2 version and record in the final report whether any can include response bytes; if any can, log the variant name only (design D3)
- [x] 2.4 (not needed: 1.5 passed on the original code) Only if 1.5 failed: replace the `{e:?}` formatting of the ID-token validation errors with a log-safe description; verify 1.5 passes
- [x] 2.5 Replace the derived `Debug` on `PreAuthEntry` with the hand-written one (design D6); verify 1.7 passes

## 3. Docs

- [x] 3.1 CHANGELOG `[Unreleased]` → Security: token-endpoint response body no longer logged on a parse failure; verify it follows the existing entry style
- [x] 3.2 CLAUDE.md: extend the logging invariant ("never format `RequestTokenError` with `{:?}` or bare `{}`; `Parse` carries the body") in §4 callback step (6), logout step (4) and Security invariants; note the redacting `Debug` on `PreAuthEntry`; verify by reading the diff

## 4. Verification

- [x] 4.1 Run `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test`, `cargo doc --no-deps`, `cargo deny check`; all green
- [x] 4.2 Run the code-review, security-auditor and unit-testing-expert agents on the full diff and address findings; report results
