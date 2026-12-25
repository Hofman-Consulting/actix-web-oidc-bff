## Purpose

Defines how a post-login redirect target is confined to the configured
prefix, so that neither the browser nor a proxy in front of the application
resolves it to a same-origin path outside that prefix.

The rules apply to the `return_to` value as the application receives it,
that is, after the query string has been percent-decoded once.

## ADDED Requirements

### Requirement: Redirect targets must not contain dot-segments
The crate SHALL reject a `return_to` value whose path component (the part
before the first `?` or `#`) contains a segment that a browser resolves as a
dot-segment: `.` or `..`, with each dot written literally or as `%2e` in
either letter case. A rejected value SHALL be handled exactly like any other
invalid `return_to`. Dots elsewhere — inside a longer segment, in the query
or in the fragment — SHALL NOT cause rejection.

#### Scenario: Parent-directory segment escapes the prefix
- **WHEN** login is requested with a `return_to` value of `/app/../admin` and the prefix is `/app`
- **THEN** the response is 400 and no login attempt is recorded in the session

#### Scenario: Trailing parent-directory segment
- **WHEN** login is requested with a `return_to` value of `/app/..` and the prefix is `/app`
- **THEN** the response is 400

#### Scenario: Current-directory segment
- **WHEN** login is requested with a `return_to` value of `/app/./page` and the prefix is `/app`
- **THEN** the response is 400

#### Scenario: Percent-encoded dot-segments
- **WHEN** the received `return_to` value is `/app/%2e%2e/admin`, `/app/.%2E/admin`, `/app/%2E./admin` or `/app/%2e/page`
- **THEN** each is rejected

#### Scenario: Trailing dot-segment followed by spaces
- **WHEN** the received `return_to` value is `/app/..` followed by a space, which browsers strip from a redirect target
- **THEN** it is rejected

#### Scenario: Dots that are not segments are accepted
- **WHEN** login is requested with a `return_to` value of `/app/file.txt`, `/app/v1..2/x`, `/app/.well-known/x` or `/app/page?next=../x`
- **THEN** each value is accepted and the login redirect is issued

### Requirement: Redirect targets must not contain separators a proxy may reinterpret
The crate SHALL reject a `return_to` value whose path component contains a
percent-encoded slash (`%2f`), a percent-encoded backslash (`%5c`), a
percent-encoded percent sign (`%25`), a percent-encoded semicolon (`%3b`),
each in either letter case, a literal semicolon, or a percent
sign not followed by two hexadecimal digits. These SHALL remain
acceptable in the query and fragment.

#### Scenario: Encoded slash hides a parent segment
- **WHEN** the received `return_to` value is `/app/..%2fadmin` or `/app/..%2Fadmin`
- **THEN** each is rejected

#### Scenario: Encoded backslash
- **WHEN** the received `return_to` value is `/app/..%5cadmin`
- **THEN** it is rejected

#### Scenario: Double encoding
- **WHEN** the received `return_to` value is `/app/%252e%252e/admin`
- **THEN** it is rejected

#### Scenario: Malformed escape hides a double encoding
- **WHEN** the received `return_to` value is `/app/%%32%65%%32%65/admin` or `/app/100%`
- **THEN** each is rejected

#### Scenario: Path parameter
- **WHEN** the received `return_to` value is `/app/..;/admin`, `/app/..%3b/admin` or `/app/page;v=1`
- **THEN** each is rejected

#### Scenario: Same characters in the query are accepted
- **WHEN** login is requested with a `return_to` value of `/app/page?a=b;c=d&next=%2Fx`
- **THEN** the value is accepted

### Requirement: The configured prefix obeys the same rules
Configuration SHALL be rejected at build time when `return_to_prefix`
violates either rule above.

#### Scenario: Prefix with a dot-segment
- **WHEN** a configuration is built with `return_to_prefix` set to `/app/../x`
- **THEN** the build fails with the invalid-prefix error

#### Scenario: Prefix with a semicolon
- **WHEN** a configuration is built with `return_to_prefix` set to `/app;x`
- **THEN** the build fails with the invalid-prefix error

### Requirement: The composed callback redirect obeys the same rules
The callback's final check on the composed `Location` value SHALL apply both
rules, and on failure SHALL fall back to the configured prefix as it does for
its other checks.

#### Scenario: Composed redirect containing a dot-segment
- **WHEN** the final redirect check is given `/app/../admin?x=1`
- **THEN** the check fails and the redirect target is the configured prefix

#### Scenario: Passthrough parameters do not trip the rules
- **WHEN** the final redirect check is given `/app/page?kc_action_status=a%2Fb%3Bc`
- **THEN** the check passes
