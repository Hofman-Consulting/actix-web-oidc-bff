# db-session-state-format Specification

## Purpose

Defines the format in which the database-backed session store persists
session state in a session record, how it treats records in any other
format, and how session ids appear in its logs, so stored values round-trip
exactly and legacy records can never be misread.

## Requirements

### Requirement: Session state is persisted in a versioned format
The database-backed store SHALL write a session record's `state` as a JSON
object with exactly two members: `"v"`, the integer `1`, and `"state"`, an
object mapping each session key to its value stored as JSON directly (not as
a JSON-encoded string). The repository contract (record fields and their
types) SHALL NOT change.

#### Scenario: Saved state is versioned and single-encoded
- **WHEN** a session containing `sub = "abc"` and a numeric login timestamp is saved
- **THEN** the persisted `state` is a JSON object with `"v": 1` and a `"state"` object in which `sub` is the JSON string `"abc"` and the login timestamp is a JSON number

#### Scenario: State round-trips through save and load
- **WHEN** a session is saved and then loaded by its session key
- **THEN** every session value read back equals the value that was written, including strings, numbers, arrays and objects

### Requirement: Records in any other format are treated as dead
When loading, the database-backed store SHALL accept only a record whose
`state` is a JSON object with `"v"` equal to the integer `1` and `"state"` an
object; additional top-level members SHALL be ignored. Every other record —
the pre-upgrade format in which each value is a JSON-encoded string, an
unversioned object, any other version (including a newer one), a `"v"` that is
not the integer `1` (`"1"`, `1.0`, `true`), a missing `"v"`, a `"state"` that
is not an object (including `null`), or invalid JSON — SHALL be treated as no
session, and the store SHALL make a best-effort attempt to delete it. A
failure of that delete SHALL be logged and SHALL NOT turn the load into an
error.

#### Scenario: Pre-upgrade record is rejected, not misread
- **WHEN** a record written in the pre-upgrade format (e.g. `{"sub":"\"abc\""}`) is loaded
- **THEN** the load returns no session, no session value is exposed, and the record is deleted

#### Scenario: Other versions and non-integer versions are rejected
- **WHEN** a record with `"v"` set to `2`, `"1"`, `1.0` or `true`, or with no `"v"`, is loaded
- **THEN** the load returns no session and the record is deleted

#### Scenario: Non-object state is rejected
- **WHEN** a record with `"v": 1` and `"state": null` is loaded
- **THEN** the load returns no session and the record is deleted

#### Scenario: Malformed state is rejected without a server error
- **WHEN** a record whose `state` is not valid JSON is loaded
- **THEN** the load returns no session and the request does not fail with a server error

#### Scenario: Delete failure does not fail the request
- **WHEN** a non-versioned record is loaded and the repository's delete fails
- **THEN** the failure is logged and the load still returns no session

### Requirement: TTL renewal applies the same format rule
Sliding-expiry TTL renewal SHALL apply the same acceptance rule as loading: a
record that is not in the versioned format SHALL be deleted rather than
renewed.

#### Scenario: TTL renewal on a pre-upgrade record
- **WHEN** TTL renewal runs for a session key whose record is in the pre-upgrade format
- **THEN** the record's expiry is not extended and the record is deleted

### Requirement: Existing store invariants are preserved
The format change SHALL NOT alter the store's existing behaviour: expiry
enforcement on load, the absolute session lifetime, the pre-auth TTL cap for
unauthenticated state, the login-timestamp injection on first save, the
missing-row do-not-resurrect guard for token-bearing state, and the TTL
renewal write-coalescing. Each SHALL be verified against records in the
versioned format, so that a rejection for format reasons cannot satisfy the
check.

#### Scenario: Absolute lifetime still enforced
- **WHEN** a versioned record for an authenticated session is loaded after its absolute lifetime has passed
- **THEN** the load returns no session and the record is deleted

#### Scenario: Absolute lifetime positive control
- **WHEN** the same versioned record is loaded within its absolute lifetime
- **THEN** the load returns the session

#### Scenario: Login timestamp is enforced end to end
- **WHEN** a login timestamp written as a JSON number is past the absolute lifetime
- **THEN** both the store and the request-level authentication check treat the session as dead

#### Scenario: Token-bearing state is not resurrected after logout
- **WHEN** an update targets a session key whose record no longer exists and the state contains a token
- **THEN** no record is created

### Requirement: Session ids are not logged in full
Log output from the database-backed store SHALL NOT contain a full session id,
any session state, or any token value; a session id SHALL appear at most as a
short prefix.

#### Scenario: Dead-record log line
- **WHEN** a non-versioned record is loaded and deleted
- **THEN** the emitted log line contains at most a short prefix of the session id and no state or token text
