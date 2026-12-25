## Why

The callback logs a failed token exchange with `{e:?}` (`src/handlers/callback.rs:415`). `oauth2::RequestTokenError::Parse` carries the raw token-endpoint response body as a `Vec<u8>`, so a 2xx response that fails to deserialize (for example a malformed `id_token` next to a valid `access_token` and `refresh_token`) is written to the log as a decimal byte array. That contradicts the crate's "token values are never logged" invariant.

## What Changes

- The token-exchange failure log line reports the failure kind and, for parse failures, only the location of the failure — never the response body and never serde's error text (which can echo the offending value).
- The two ID-token validation failure log lines are audited against the same rule and pinned by a test.
- The revocation failure log line on logout goes through the same redaction, so provider-supplied text is escaped.
- The pending-login record no longer exposes its PKCE verifier, nonce or `state` through debug formatting.
- No change to HTTP responses: the client still receives `400 Token exchange failed`.

## Capabilities

### New Capabilities
- `auth-log-redaction`: what the login flow's log output may and may not contain when the identity provider's token response is rejected.

### Modified Capabilities

None.

## Impact

- `src/handlers/callback.rs` (token-exchange and ID-token validation log lines), `src/handlers/logout.rs` (revocation log line), `src/session_state.rs` (`PreAuthEntry` debug output).
- `src/test_support.rs` (mock provider gains discovery, a key set and an undeserializable-2xx token endpoint).
- Operators lose the raw body in logs; the failure kind and JSON path remain for diagnosis.
- No public API, dependency or session-format change.
