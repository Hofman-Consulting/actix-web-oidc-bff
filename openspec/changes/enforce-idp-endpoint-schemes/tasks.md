## 1. Test infrastructure first

- [x] 1.1 Move `tests/login_variants.rs` to an `http://` redirect URL (it uses an https redirect with an `http://127.0.0.1` issuer and http authorization endpoint today) and update its `redirect_uri` assertion; verify it passes on the current code, so it keeps passing once the rules land
- [x] 1.2 Record in a comment on `OidcRp::for_tests` that it is deliberately permissive (design D9): no `https_only`, no metadata check; verify no behaviour change and `cargo test` is green

## 2. Issuer validation — tests first (TDD)

- [x] 2.1 Write failing config tests: https redirect + http issuer → `ConfigError::InvalidIssuerUrl`, in both setter orders and also with the opt-out set; `ftp://` and a non-URL issuer → same error; http redirect + http issuer → ok; https + https → ok; an issuer with surrounding whitespace is returned trimmed by `issuer_url()`; verify they fail (add the variant as the first compile step)
- [x] 2.2 Write failing tests for the opt-out flag: defaults to off; setting it on an https config builds and a warning is captured; the `pub(crate)` "back-channel must be https" predicate (design D6) is `true` for https without the opt-out and `false` for https with it and for http; verify they fail

## 3. Issuer validation — implementation

- [x] 3.1 Add `ConfigError::InvalidIssuerUrl(String)`, the builder flag `allow_insecure_idp_backchannel()`, the `pub(crate)` predicate, and the issuer check in `build()` per design D1, D5, D6 (setter stays infallible); verify 2.1 and 2.2 pass and `tests/config_builder.rs` is green

## 4. Provider metadata — tests first (TDD)

- [x] 4.1 Write failing unit tests for the metadata validation function (design D2) on `test_metadata`-style fixtures: https deployment with http `token_endpoint` → error naming it; with http `authorization_endpoint` → error naming it, also with the opt-out; `authorization_endpoint` with a non-http(s) scheme → error on an http deployment too; all https → ok; http deployment with http endpoints → ok; opt-out with http token endpoint → ok; verify they fail
- [x] 4.2 Write a failing unit test for "validate before install": feeding the refresh path a document with a downgraded authorization endpoint returns `DiscoveryError::InsecureEndpoint` and `client()` still serves the previous metadata (factor the install step so it can be exercised without a network fetch); verify it fails
- [x] 4.3 Write a failing test that a client built for an https deployment refuses an `http://` request and one built with the opt-out does not (extract the client construction into a function taking the predicate); verify it fails
- [x] 4.4 Confirm `tests/login_variants.rs` (on an http deployment since 1.1) still exercises `discover()` end to end against its http mock; verify it passes once section 5 is in

## 5. Provider metadata — implementation

- [x] 5.1 Add `DiscoveryError::InsecureEndpoint` and mark `DiscoveryError` `#[non_exhaustive]`; implement the validation function and call it in `discover()` and in `refresh_metadata()` before the write lock (design D2–D4, D7); verify 4.1 and 4.2 pass
- [x] 5.2 Build the production client with `.https_only(..)` from the predicate; leave `for_tests` permissive; verify 4.3 passes and every existing mock-provider test still passes unchanged

## 6. Logout

- [x] 6.1 Write failing logout tests: end-session `javascript:alert(1)` → 204, session purged, warning captured; `http://…` on an https deployment → 204 and the ID token (a long random sentinel) appears in no response body; `http://…` on an http deployment → 200 with URL; `https://…` → 200 with URL; revocation is still attempted in the 204 cases; verify the first two fail
- [x] 6.2 Write failing revocation-guard tests: https deployment + opt-out + http revocation endpoint → a request reaches a recording mock; https deployment without the opt-out → no request and a warning; verify the first fails
- [x] 6.3 Add the scheme rule and the private error enum to `build_end_session_url`, splitting the caller's log text (design D8); switch the revocation guard to the predicate (design D6); verify 6.1 and 6.2 pass

## 7. Docs

- [x] 7.1 Rustdoc for the new setter (stating that the hop is then trusted for signing keys), both new error variants, which `InvalidIssuerUrl` fires when, and `OidcRp::discover`; verify `cargo doc --no-deps` is warning-free
- [x] 7.2 README: configuration section (issuer rule, opt-out, what it does and does not cover) and "Security notes"; README code blocks are `rust,ignore`, so check any touched snippet by reading it
- [x] 7.3 CHANGELOG `[Unreleased]` → Breaking (issuer validation with no opt-out, endpoint https requirement, `issuer_url()` trimmed, `DiscoveryError` non-exhaustive) and Added (opt-out, error variants), with the pre-upgrade check from the design's migration plan; verify it follows the existing entry style
- [x] 7.4 CLAUDE.md: §2 (`build()` rejects, new `ConfigError` variant, opt-out is a builder flag and never covers issuer, discovery or browser-facing endpoints), §3 (metadata validation on discover and refresh, `https_only`, permissive `for_tests`), §4 logout steps (3) and (4), Error conventions table, Security invariants (every https decision goes through the one predicate); verify by reading the diff

## 8. Verification

- [x] 8.1 Run `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test`, `cargo build --examples`, `cargo doc --no-deps`, `cargo deny check`; all green
- [x] 8.2 Run the code-review, security-auditor and unit-testing-expert agents on the full diff and address findings; report results
