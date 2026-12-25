## Purpose

Defines how the authentication extractor enforces the absolute session
lifetime, so that a request authenticated through the extractor can never
rely on a session older than the configured maximum.

Handlers that read the session directly, without the extractor, are outside
this capability.

## ADDED Requirements

### Requirement: The extractor refuses to authenticate without its configuration
The authentication extractor SHALL NOT authenticate a request when the
crate's configuration is not available to it. In that case it SHALL fail the
extraction with a server error whose response body carries no detail, SHALL
leave the session untouched, and SHALL log the misconfiguration at error
level.

#### Scenario: Configuration not registered, session present
- **WHEN** a request with an otherwise valid authenticated session reaches a handler that requires the extractor, and the configuration is not registered with the application
- **THEN** the response is 500 with the generic problem body, the handler does not run, and the session is not purged

#### Scenario: Configuration not registered, no session
- **WHEN** a request with no authenticated session reaches the extractor and the configuration is not registered
- **THEN** the response is 401, as it is with the configuration registered

#### Scenario: Optional extraction
- **WHEN** a handler takes the extractor as optional and the configuration is not registered
- **THEN** the handler runs without an authenticated identity

#### Scenario: Misconfiguration is logged without flooding
- **WHEN** the extractor fails for a missing configuration several times in one process
- **THEN** every extraction fails, and the misconfiguration is logged at error level exactly once

### Requirement: The absolute lifetime is enforced on every extraction
With the configuration available, the extractor SHALL reject and purge a
session whose login timestamp is missing, unparseable, further in the future
than the clock-skew allowance, or older than the configured maximum session
lifetime.

#### Scenario: Session within its lifetime
- **WHEN** a request carries a session whose login timestamp is within the maximum session lifetime
- **THEN** the extractor authenticates the request

#### Scenario: Session past its lifetime
- **WHEN** a request carries a session whose login timestamp is older than the maximum session lifetime
- **THEN** the response is 401 and the session is purged

#### Scenario: Session without a login timestamp
- **WHEN** a request carries a session with a subject but no login timestamp
- **THEN** the response is 401 and the session is purged
