## Purpose

Defines which URL schemes the crate accepts for the identity provider's
issuer and endpoints, so that an https deployment never exchanges
credentials with the provider in cleartext unless explicitly told to, and
never hands the browser a non-http URL.

An "https deployment" is one whose configured redirect URL is https.

## ADDED Requirements

### Requirement: The issuer URL is validated at configuration build
Configuration SHALL be rejected at build time when the issuer URL is not a
valid URL with scheme `http` or `https`, or when it is `http` on an https
deployment. No configuration option SHALL permit an `http` issuer on an
https deployment. The rejection SHALL NOT depend on the order in which the
issuer and redirect URLs were set.

#### Scenario: Plain-http issuer on an https deployment
- **WHEN** a configuration is built with an https redirect URL and an `http://` issuer URL
- **THEN** the build fails with an invalid-issuer error

#### Scenario: Order of setters does not matter
- **WHEN** the issuer URL is set to `http://…` before the redirect URL is set to `https://…`
- **THEN** the build fails with an invalid-issuer error

#### Scenario: Opt-out does not cover the issuer
- **WHEN** a configuration is built with an https redirect URL, an `http://` issuer URL and the back-channel opt-out set
- **THEN** the build fails with an invalid-issuer error

#### Scenario: Non-http scheme
- **WHEN** a configuration is built with issuer URL `ftp://idp.example.com` or a string that is not a URL
- **THEN** the build fails with an invalid-issuer error

#### Scenario: Plain-http issuer on an http deployment
- **WHEN** a configuration is built with an http redirect URL and an http issuer URL
- **THEN** the build succeeds

### Requirement: The authorization endpoint is http(s), and https on an https deployment
The crate SHALL refuse provider metadata whose authorization endpoint has a
scheme other than `http` or `https` on any deployment, and one that is not
`https` on an https deployment. At startup the refusal SHALL fail discovery
with an error naming the authorization endpoint. No configuration option
SHALL relax this.

#### Scenario: Plain-http authorization endpoint on an https deployment
- **WHEN** an https deployment discovers metadata whose authorization endpoint is `http://…`
- **THEN** discovery fails with an error that names the authorization endpoint

#### Scenario: Opt-out does not cover the authorization endpoint
- **WHEN** an https deployment with the back-channel opt-out set discovers metadata with an http authorization endpoint
- **THEN** discovery fails with an error that names the authorization endpoint

#### Scenario: http deployment with an http authorization endpoint
- **WHEN** an http deployment discovers metadata with an http authorization endpoint
- **THEN** discovery succeeds

### Requirement: Back-channel endpoints must be https on an https deployment
On an https deployment without the opt-out, the crate SHALL refuse provider
metadata whose token endpoint is not https, with a startup error naming the
token endpoint, and SHALL NOT send any request to the provider over plain
http — so a key-set location that is not https fails discovery as well. On a
later metadata refresh a refusal SHALL leave the previously accepted
metadata in use.

#### Scenario: Plain-http token endpoint at startup
- **WHEN** an https deployment discovers metadata whose token endpoint is `http://…`
- **THEN** discovery fails with an error that names the token endpoint

#### Scenario: Plain-http key-set location at startup
- **WHEN** an https deployment discovers metadata whose key-set location is `http://…`
- **THEN** discovery fails and no key set is fetched over http

#### Scenario: Refresh returns unacceptable metadata
- **WHEN** a metadata refresh returns a document that this capability refuses
- **THEN** the refresh fails, a warning is logged, and logins continue to use the previously accepted metadata

#### Scenario: http deployment is unrestricted
- **WHEN** an http deployment discovers metadata with http token and key-set endpoints
- **THEN** discovery succeeds

### Requirement: Plain-http back-channel endpoints require an explicit opt-out
The configuration SHALL offer an explicit opt-out, off by default, that on an
https deployment permits plain http for exactly three provider endpoints the
server itself calls: token, key set and revocation. It SHALL NOT relax the
rules for the issuer, discovery, the authorization endpoint or the
end-session endpoint. Building a configuration with the opt-out set SHALL
log a warning.

#### Scenario: Opt-out permits an internal token endpoint
- **WHEN** an https deployment with the opt-out set discovers metadata with http token and key-set endpoints and an https authorization endpoint
- **THEN** discovery succeeds and a code exchange against the http token endpoint is attempted

#### Scenario: Opt-out permits an internal revocation endpoint
- **WHEN** a user logs out on an https deployment with the opt-out set and the provider's revocation endpoint is `http://…`
- **THEN** the revocation request is sent

#### Scenario: Without the opt-out revocation over http is skipped
- **WHEN** a user logs out on an https deployment without the opt-out and the provider's revocation endpoint is `http://…`
- **THEN** no revocation request is sent, a warning is logged, and logout still completes

#### Scenario: Opt-out is announced
- **WHEN** a configuration is built with the opt-out set
- **THEN** the build succeeds and logs a warning

### Requirement: The logout URL handed to the browser is http(s) only
The crate SHALL return a provider logout URL only when the provider's
end-session endpoint has scheme `http` or `https`, and `https` on an https
deployment. Otherwise logout SHALL complete as it does when the provider
advertises no usable end-session endpoint: the session is purged, token
revocation still runs, the response carries no logout URL, and a warning is
logged.

#### Scenario: Script-scheme end-session endpoint
- **WHEN** the provider's end-session endpoint is `javascript:alert(1)` and a user logs out
- **THEN** the response is 204 with no logout URL, and the session is purged

#### Scenario: Plain-http end-session endpoint on an https deployment
- **WHEN** the provider's end-session endpoint is `http://…` on an https deployment and a user logs out
- **THEN** the response is 204 with no logout URL, and the ID token appears in no response

#### Scenario: https end-session endpoint
- **WHEN** the provider's end-session endpoint is `https://…` and a user logs out
- **THEN** the response is 200 with a logout URL on that endpoint
