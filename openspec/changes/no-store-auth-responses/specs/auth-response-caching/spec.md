## Purpose

Defines the caching directive on responses the crate produces, so that
identity data, tokens embedded in URLs and login-flow parameters are never
stored by a browser or an intermediary cache.

## ADDED Requirements

### Requirement: Responses from the crate's routes are not cacheable
Every response built by the crate's login handler (including
consumer-registered login variants), callback handler, logout handler and
identity handler SHALL carry the header `Cache-Control: no-store`, on success
and on failure. Responses produced by the web framework itself — a
query string that cannot be parsed, missing application data, a wrong HTTP
method, a session-store failure before or after the handler — are outside this
requirement.

#### Scenario: Identity response
- **WHEN** an authenticated user requests the identity route
- **THEN** the 200 response carries `Cache-Control: no-store`

#### Scenario: Login redirect
- **WHEN** a login is started on the default login route or on a login variant
- **THEN** the 302 response carries `Cache-Control: no-store`

#### Scenario: Callback redirect
- **WHEN** a callback completes successfully
- **THEN** the 302 response carries `Cache-Control: no-store`

#### Scenario: Logout with a provider logout URL
- **WHEN** a logout returns 200 with a provider logout URL
- **THEN** the response carries `Cache-Control: no-store`

#### Scenario: Logout without a provider logout URL
- **WHEN** a logout returns 204
- **THEN** the response carries `Cache-Control: no-store`

### Requirement: Error responses from the crate are not cacheable
Every error response the crate produces, from its own routes or from the
authentication extractor on a consumer route, SHALL carry
`Cache-Control: no-store` in addition to its problem-details content type.

#### Scenario: Unauthenticated request to a consumer route
- **WHEN** the authentication extractor rejects a request with 401
- **THEN** the response carries exactly one `Cache-Control` header, with value `no-store`, and content type `application/problem+json`

#### Scenario: Rejected callback
- **WHEN** the callback rejects a request with 400
- **THEN** the response carries `Cache-Control: no-store`

#### Scenario: Internal error
- **WHEN** the crate responds with 500
- **THEN** the response carries `Cache-Control: no-store`
