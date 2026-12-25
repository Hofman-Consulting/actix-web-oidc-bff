## 1. Tests first (TDD)

- [x] 1.1 Add a failing unit test in `src/handlers/login.rs` asserting `validate_return_to("/app/../admin", "/app")` is `false`; verify it fails on the current code (this is the reproduction — if it passes, stop and report)
- [x] 1.2 Add table-driven failing unit tests for every rejected dot-segment spelling in `specs/return-to-validation/spec.md` (`..`, `.`, `%2e%2e`, `.%2E`, `%2E.`, `%2e`, trailing and mid-path) and passing controls (`/app/file.txt`, `/app/v1..2/x`, `/app/.well-known/x`, `/app/page?next=../x`, `/app/x#../y`); verify the rejected cases fail and the controls pass
- [x] 1.3 Add table-driven failing unit tests for the separator rule: `/app/..%2fadmin`, `/app/..%2Fadmin`, `/app/..%5cadmin`, `/app/%252e%252e/admin`, `/app/..;/admin`, `/app/..%3b/admin`, `/app/%%32%65%%32%65/admin`, `/app/page;v=1` rejected; `/app/page?a=b;c=d&next=%2Fx` and `/app/page#a;b` accepted; verify the rejected cases fail
- [x] 1.4 Add failing handler-level tests through `GET /auth/login`: `return_to=/app/../admin` returns 400 and leaves no pre-auth entry; one encoded spelling sent double-encoded in the query (`%252e%252e`, since `web::Query` decodes once) returns 400; verify they fail
- [x] 1.5 Add failing config tests: `return_to_prefix("/app/../x")` and `return_to_prefix("/app;x")` make `build()` return `ConfigError::InvalidReturnToPrefix`; verify they fail
- [x] 1.6 Add failing tests that `is_safe_composed_redirect` rejects `/app/../admin?x=1` and `/app/..;/x`, and a passing control that it accepts `/app/page?kc_action_status=a%2Fb%3Bc`; verify the first two fail

## 2. Implementation

- [x] 2.1 Add the `pub(crate)` helper in `src/handlers/login.rs` implementing design D2 and D3 on the path part only, with no allocation, and call it from `validate_return_to`; verify 1.1–1.5 pass
- [x] 2.2 Call the same helper from `is_safe_composed_redirect`; verify 1.6 passes and the existing passthrough tests are unchanged
- [x] 2.3 Update the rustdoc on `validate_return_to` to list the new rules; verify `cargo doc --no-deps` is warning-free

## 3. Docs

- [x] 3.1 README "Security notes" `return_to` bullet lists dot-segments and the rejected separators; README code blocks are `rust,ignore`, so check any touched snippet by reading it
- [x] 3.2 CHANGELOG `[Unreleased]` → Security / Changed: dot-segments, `%2f`, `%5c`, `%25`, `%3b`, `;` and malformed escapes rejected in the path of `return_to` and `return_to_prefix`; verify it follows the existing entry style
- [x] 3.3 CLAUDE.md: update the `validate_return_to` and `is_safe_composed_redirect` descriptions (§4 and Security invariants), including that the rules apply to the once-decoded value and to the path part only; verify by reading the diff

## 4. Verification

- [x] 4.1 Run `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test`, `cargo doc --no-deps`; all green
- [x] 4.2 Run the code-review, security-auditor and unit-testing-expert agents on the full diff and address findings; report results (those agents are not defined in this repository; the code-review and security-review skills were used instead, and found the `%3b` and malformed-escape gaps)
