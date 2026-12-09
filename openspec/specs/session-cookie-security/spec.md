# session-cookie-security Specification

## Purpose

Defines how the session cookie's content is protected (signed or encrypted)
for each supported session store, so that the cookie never exposes session
state while avoiding encryption where it protects nothing.

## Requirements

### Requirement: Database-backed sessions use a signed session cookie
The crate SHALL provide a session-middleware constructor that accepts only the
crate's database-backed session store and protects the session cookie with a
keyed signature (integrity only, no encryption). Its cookie hardening (name,
`Secure`, `HttpOnly`, `SameSite=Lax`, `Path=/`, persistent TTL, expiry policy,
key) SHALL be identical to the existing session-middleware constructor; the
two constructors differ only in cookie content security.

#### Scenario: Cookie carries a signed opaque session id
- **WHEN** a request through the database-backed middleware establishes a session
- **THEN** the `Set-Cookie` value is a 44-character base64 signature followed by a 64-character alphanumeric session id equal to the key of the stored session record, and contains no session state or token value

#### Scenario: Tampered cookie is rejected
- **WHEN** a request presents a database-backed session cookie whose session id or signature has been altered
- **THEN** the request is treated as having no session

#### Scenario: Cookie signed with a different key is rejected
- **WHEN** a request presents a database-backed session cookie signed with a key other than the configured session key
- **THEN** the request is treated as having no session

#### Scenario: Cookie signed with the raw session key is rejected
- **WHEN** a request presents a database-backed session cookie whose value was signed with the configured session key itself rather than the derived subkey
- **THEN** the request is treated as having no session and does not return a server error

#### Scenario: Malformed cookie values never cause a server error
- **WHEN** a request presents a session cookie that is shorter than a signature, or contains non-ASCII bytes
- **THEN** the request proceeds with no session and does not return a server error

#### Scenario: Hardening attributes match the existing constructor
- **WHEN** both constructors are built from the same configuration and each issues a session cookie
- **THEN** the cookie name, `Secure`, `HttpOnly`, `SameSite`, `Path` and `Max-Age` are identical

#### Scenario: Sliding expiry applies to the signed constructor
- **WHEN** the configuration uses sliding expiry and an authenticated request with an unchanged session passes through the database-backed middleware
- **THEN** the response renews the session cookie

### Requirement: Database-backed session cookies are signed with a derived subkey
The database-backed constructor SHALL sign its cookie with a key derived from
the configured session key using HKDF-SHA256 and a crate-specific, versioned
context string, never with the session key itself, so that values the
consumer signs with the session key for other purposes are not valid session
cookies.

#### Scenario: Derivation is deterministic and separated
- **WHEN** the subkey is derived twice from the same session key
- **THEN** both derivations are identical and differ from the session key

### Requirement: Encrypted cookie remains the default for every other store
The existing session-middleware constructor SHALL continue to encrypt the
session cookie for any store, including cookie-backed and third-party stores.

#### Scenario: Cookie-backed store stays encrypted
- **WHEN** the existing constructor is used with the cookie-backed store and a session containing tokens is saved
- **THEN** the cookie value is encrypted and no token or claim value is readable from it

#### Scenario: Database store via the existing constructor still works
- **WHEN** a consumer keeps using the existing constructor with the database-backed store
- **THEN** new sessions work, with an encrypted cookie

### Requirement: The crate's constructors never sign cookie-backed session state
It SHALL NOT be possible to configure the cookie-backed store (whose cookie
carries the full session state, including tokens) with signed-only cookie
protection through the crate's session-middleware constructors. Building
actix-session's middleware directly via the re-exported `actix_session` crate
is outside this guarantee and SHALL be documented as such.

#### Scenario: Signed constructor rejects the cookie-backed store at compile time
- **WHEN** a consumer passes the cookie-backed store to the signed (database-backed) constructor
- **THEN** the program does not compile, with a type-mismatch error

#### Scenario: Signed constructor accepts the database-backed store via the public re-exports
- **WHEN** a consumer passes the database-backed store to the signed constructor using only the crate's public API
- **THEN** the program compiles

### Requirement: Encrypted and signed cookies are not interchangeable
A session cookie issued by one constructor SHALL NOT be accepted by the other;
the request is treated as having no session (the user is logged out), never
as an error.

#### Scenario: Encrypted cookie on the signed middleware
- **WHEN** a request presents an encrypted session cookie to the database-backed (signed) middleware
- **THEN** the request proceeds with no session, does not return a server error, and the stored record for that cookie is not modified

#### Scenario: Signed cookie on the encrypted middleware
- **WHEN** a request presents a signed session cookie to the existing (encrypted) middleware
- **THEN** the request proceeds with no session and does not return a server error

### Requirement: Login rotates the session id under signed cookies
Completing a login through the database-backed middleware SHALL issue a new
session id and remove the record stored under the previous one.

#### Scenario: Session id changes at login
- **WHEN** a client holding a signed pre-auth session cookie completes the login callback
- **THEN** the new cookie carries a different session id and the record under the previous id no longer exists

#### Scenario: A cookie with no live record gets a fresh id
- **WHEN** a validly signed cookie refers to a session id that has no live record and the request writes session state
- **THEN** the state is stored under a newly generated session id, never under the presented one
