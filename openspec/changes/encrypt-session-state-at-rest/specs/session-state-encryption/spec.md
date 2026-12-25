## Purpose

Defines how the database-backed session store keeps persisted session state
confidential, and how sessions stay findable by user without the stored
records revealing who the users are.

## ADDED Requirements

### Requirement: Session state is encrypted before it reaches the repository
The database-backed store SHALL encrypt the entire session state with
authenticated encryption in every record it writes, on every write path, for
authenticated and unauthenticated sessions alike, and SHALL return the
original state on load. There SHALL be no way to construct a database-backed
store that writes unencrypted state.

#### Scenario: State round-trips
- **WHEN** a session containing tokens, identity fields and persisted claims is saved and then loaded
- **THEN** every loaded value equals the saved one

#### Scenario: Repository never sees session content
- **WHEN** an authenticated session is saved and then updated
- **THEN** no record passed to the repository's insert or update contains any token value, the subject, the email, the name or a claim value as text

#### Scenario: Pre-login secrets are covered
- **WHEN** a session holding only a pending login attempt is saved
- **THEN** the record passed to the repository contains neither the PKCE verifier, the nonce nor the login `state` value as text

#### Scenario: Same state encrypted twice
- **WHEN** the same session state is written twice
- **THEN** the stored payload differs between the two writes

#### Scenario: Store requires the configuration
- **WHEN** an application constructs a database-backed store
- **THEN** it must supply the crate's configuration, and no constructor exists that omits it

### Requirement: Ciphertext is bound to its session and key
A record's encrypted payload SHALL decrypt only under the session key that
produced it and only in the record of the session id it was written for.

#### Scenario: Payload copied to another session
- **WHEN** the encrypted payload of one session's record is copied into another session's record and that record is loaded
- **THEN** the load returns no session and the record is deleted

#### Scenario: Different session key
- **WHEN** a record written under one session key is loaded by a store configured with a different session key
- **THEN** the load returns no session and the record is deleted

### Requirement: Undecryptable records are dead
A record whose payload cannot be decrypted and parsed SHALL be treated as no
session on load, and SHALL never have its expiry extended by TTL renewal; the
store SHALL make a best-effort attempt to delete it when it encounters the
failure. TTL renewal MAY leave a record unread when the record's stored
expiry alone shows that no extension is due. The failure SHALL NOT produce a server error, and the
log SHALL identify the session only by its id prefix and SHALL contain no
session content, payload or key material.

#### Scenario: Tampered payload
- **WHEN** one byte of a stored payload is changed and the record is loaded
- **THEN** the load returns no session, the record is deleted, and the request does not fail with a server error

#### Scenario: Truncated or malformed payload
- **WHEN** a record whose payload is truncated or is not valid encoded ciphertext is loaded
- **THEN** the load returns no session and the record is deleted

#### Scenario: TTL renewal on an undecryptable record
- **WHEN** TTL renewal runs for a record whose payload cannot be decrypted and whose stored expiry is due for extension
- **THEN** the record's expiry is not extended and the record is deleted

#### Scenario: TTL renewal that is not due
- **WHEN** TTL renewal runs for a record whose stored expiry is not yet due for extension
- **THEN** the record is neither extended nor decrypted, whatever its payload

#### Scenario: Log content
- **WHEN** an undecryptable record is loaded
- **THEN** the log line contains at most the first eight characters of the session id and no payload or session content

### Requirement: Records carry a keyed subject index
For every record it writes, the store SHALL supply the repository with a
subject index: absent when the session has no subject, and otherwise a value
derived from the subject with a key that depends on the configured session
key. The index SHALL be the same for every session of the same subject under
the same session key, SHALL differ between subjects, and SHALL NOT reveal the
subject to a party without the session key. The store SHALL NOT depend on
the repository returning the index.

#### Scenario: Authenticated session
- **WHEN** a session with subject `alice` is saved
- **THEN** the record passed to the repository has a subject index that is not `alice` and does not contain it

#### Scenario: Unauthenticated session
- **WHEN** a session without a subject is saved
- **THEN** the record passed to the repository has no subject index

#### Scenario: Two sessions of one user
- **WHEN** two sessions with the same subject are saved
- **THEN** both records carry the same subject index

#### Scenario: Different users, different keys
- **WHEN** sessions for two different subjects are saved, or the same subject is saved under two different session keys
- **THEN** the subject indexes differ

#### Scenario: Repository omits the index on read
- **WHEN** a repository returns a record without a subject index for a session that has a subject
- **THEN** the load returns the session unchanged

### Requirement: Applications can compute the subject index
The crate SHALL expose a function that, given the configuration and a
subject, returns the subject index the store writes for that subject, so an
application can select or delete all of a user's session records.

#### Scenario: Lookup value matches stored value
- **WHEN** an application computes the subject index for `alice` and a session for `alice` has been saved with the same configuration
- **THEN** the computed value equals the subject index on that session's record

### Requirement: Record debug output does not expose the session id
The debug representation of a session record SHALL show the session id only
as a short prefix and SHALL NOT contain the payload.

#### Scenario: Debug output of a record
- **WHEN** a session record is formatted for debugging
- **THEN** the output contains at most the first eight characters of the session id and does not contain the payload

### Requirement: Storage keys are separate from the cookie keys
State encryption and the subject index SHALL each use key material derived
from the configured session key for that purpose only; neither SHALL use the
session key directly, the key used to sign or encrypt session cookies, or
the other's key.

#### Scenario: Key separation
- **WHEN** the encryption key material, the subject-index key and the cookie-signing key are derived from the same session key
- **THEN** all three differ from one another and from the session key
