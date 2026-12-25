## Purpose

Defines what the login flow may write to the log when the identity provider's
token response is rejected, so that token values never reach log output.

## ADDED Requirements

### Requirement: Token-exchange failures are logged without the response body
When the token exchange fails, the crate SHALL log the kind of failure and
SHALL NOT log the token endpoint's response body in any encoding (text, byte
array, base64 or hex), nor any deserializer message that can quote a value
from it. For a response that could not be parsed, the log line SHALL identify
where parsing failed (the JSON path and error category) and nothing else from
the body.

#### Scenario: Unparseable success response containing tokens
- **WHEN** the token endpoint returns a 2xx response whose body contains an access token and a refresh token but cannot be deserialized
- **THEN** the callback responds 400, and no log line contains either token value as text or as a sequence of byte values

#### Scenario: Parse failure remains diagnosable
- **WHEN** the token endpoint returns a 2xx response that cannot be deserialized
- **THEN** a log line states that the response could not be parsed and names the JSON path at which parsing failed

#### Scenario: Provider error response
- **WHEN** the token endpoint returns a well-formed OAuth error response
- **THEN** a log line contains the provider's error code

#### Scenario: Transport failure
- **WHEN** the token endpoint cannot be reached
- **THEN** a log line states that the request failed and contains no request body or client secret

### Requirement: ID-token validation failures are logged without the token
When ID-token validation fails, on the first attempt or on the retry after a
key refresh, the crate SHALL NOT log the ID token, the access token or the
refresh token.

#### Scenario: Signature validation fails
- **WHEN** the token endpoint returns an ID token whose signature does not verify
- **THEN** the callback responds 400 and no log line contains the ID token, access token or refresh token value

### Requirement: Provider-supplied text cannot forge log lines
Text taken from a token-endpoint or revocation-endpoint response SHALL be
written to the log in escaped form, so that it cannot introduce a line break.

#### Scenario: Revocation error with line breaks
- **WHEN** logout's revocation request is answered with an OAuth error whose description contains a carriage return or line feed
- **THEN** logout still completes, and the log line reporting the failure contains no raw line break

### Requirement: Pending-login secrets are not exposed by debug formatting
The debug representation of a pending login attempt SHALL NOT contain its
PKCE verifier, its nonce or its `state` value.

#### Scenario: Debug output of a pending login
- **WHEN** a pending login attempt is formatted for debugging
- **THEN** the output contains none of the verifier, nonce or `state` values
