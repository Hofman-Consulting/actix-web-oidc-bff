## MODIFIED Requirements

### Requirement: Session state is persisted in a versioned format
The database-backed store SHALL write a session record's `state` as a JSON
object with exactly two members: `"v"`, the integer `2`, and `"ct"`, a string
holding the encrypted session state. The encrypted content SHALL be the
session state as an object mapping each session key to its value stored as
JSON directly (not as a JSON-encoded string). The repository contract SHALL
change in exactly one respect: a record, and the repository's update
operation, additionally carry an optional subject index.

#### Scenario: Saved state is versioned and single-encoded
- **WHEN** a session containing `sub = "abc"` and a numeric login timestamp is saved
- **THEN** the persisted `state` is a JSON object whose only members are `"v": 2` and a string `"ct"`, and it does not contain `abc`

#### Scenario: State round-trips through save and load
- **WHEN** a session is saved and then loaded by its session key
- **THEN** every session value read back equals the value that was written, including strings, numbers, arrays and objects

#### Scenario: Values are single-encoded inside the payload
- **WHEN** a session containing `sub = "abc"` and a numeric login timestamp is saved and loaded
- **THEN** the loaded `sub` is the string `abc` and the login timestamp is a number

### Requirement: Records in any other format are treated as dead
When loading, the database-backed store SHALL accept only a record whose
`state` is a JSON object with `"v"` equal to the integer `2` and `"ct"` a
string; additional top-level members SHALL be ignored. Every other record —
the version-`1` format with readable state, the older format in which each
value is a JSON-encoded string, an unversioned object, any other version
(including a newer one), a `"v"` that is not the integer `2` (`"2"`, `2.0`,
`true`), a missing `"v"`, a `"ct"` that is missing or not a string, or
invalid JSON — SHALL be treated as no session, and the store SHALL make a
best-effort attempt to delete it. A failure of that delete SHALL be logged
and SHALL NOT turn the load into an error.

#### Scenario: Version 1 record is rejected, not read
- **WHEN** a record written as `{"v":1,"state":{"sub":"abc","access_token":"t"}}` is loaded
- **THEN** the load returns no session, no session value is exposed, and the record is deleted

#### Scenario: Pre-upgrade record is rejected, not misread
- **WHEN** a record written in the oldest format (e.g. `{"sub":"\"abc\""}`) is loaded
- **THEN** the load returns no session, no session value is exposed, and the record is deleted

#### Scenario: Other versions and non-integer versions are rejected
- **WHEN** a record with `"v"` set to `3`, `"2"`, `2.0` or `true`, or with no `"v"`, is loaded
- **THEN** the load returns no session and the record is deleted

#### Scenario: Non-object state is rejected
- **WHEN** a record with `"v": 2` and `"ct"` set to `null`, an object or a number is loaded
- **THEN** the load returns no session and the record is deleted

#### Scenario: Malformed state is rejected without a server error
- **WHEN** a record whose `state` is not valid JSON is loaded
- **THEN** the load returns no session and the request does not fail with a server error

#### Scenario: Delete failure does not fail the request
- **WHEN** a record in an unsupported format is loaded and the repository's delete fails
- **THEN** the failure is logged and the load still returns no session

### Requirement: TTL renewal applies the same format rule
Sliding-expiry TTL renewal SHALL apply the same acceptance rule as loading
whenever it reads a record's state: a record that is not in the versioned
format SHALL be deleted rather than renewed. Renewal MAY skip a record
without reading its state when the record's stored expiry alone shows that
no extension is due; such a record SHALL NOT be extended, and the format
rule is then applied by the next load.

#### Scenario: TTL renewal on a pre-upgrade record
- **WHEN** TTL renewal runs for a session key whose record is in a pre-upgrade format and whose stored expiry is due for extension
- **THEN** the record's expiry is not extended and the record is deleted

#### Scenario: TTL renewal that is not due leaves the record to the next load
- **WHEN** TTL renewal runs for a record in a pre-upgrade format whose stored expiry is not yet due for extension
- **THEN** the record's expiry is not extended, and the next load of that session key returns no session and deletes the record
