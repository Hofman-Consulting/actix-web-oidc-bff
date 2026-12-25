## Why

`DbSessionStore` persists the whole session state — access, refresh and ID tokens, email, name, persisted claims, and the pre-login PKCE verifier, nonce and `state` — as plain JSON in the consumer's repository; the README delegates protecting it to the consumer ("Encrypt the session store at rest"). Anyone who can read the table (a backup, a read replica, a SQL-injection read elsewhere in the application, a DBA) obtains live refresh tokens and personal data. The crate already holds a 64-byte secret and already derives purpose-bound subkeys from it, so it can close this itself.

## What Changes

- **BREAKING**: `DbSessionStore` always encrypts the session state before handing the record to the repository. The record's `state` becomes `{"v":2,"ct":"…"}`; nothing inside it is readable or queryable.
- **BREAKING**: every existing record is dead on upgrade — one forced logout, and a drain deploy with all rows deleted, as with 0.6.0.
- **BREAKING**: `DbSessionStore::new` and `DbSessionStore::from_arc` are removed. `from_config` and `from_arc_with_config` are the only constructors, because the store needs the session key.
- **BREAKING**: the repository contract gains a subject index. `SessionRecord` gets `subject_index: Option<String>` and `SessionRepository::update` gets the same parameter. It holds a keyed hash of the user's `sub` (absent before login), so consumers can still find and delete all of a user's sessions without the table revealing who they are.
- New public function to compute the subject index for a given `sub`, for consumers implementing delete-by-user.
- A record that cannot be decrypted (wrong key, tampering, copied from another session) is treated as dead.
- Sliding-expiry renewal decides from the stored expiry whether anything is due before it reads the state, so it decodes a row at most once per coalescing window instead of on every request.
- `SessionRecord`'s debug output shows the session id by prefix only.
- New direct dependency `aes-gcm` 0.10 — already in the lockfile through `cookie`.

## Capabilities

### New Capabilities
- `session-state-encryption`: confidentiality of database-backed session records, and the subject index that keeps sessions findable by user.

### Modified Capabilities
- `db-session-state-format`: the persisted format becomes version `2` (an encrypted payload) and the repository record gains the subject index.

## Impact

- `src/store.rs` (format, constructors, repository trait and record, dead-row handling), `src/test_support.rs`, `src/middleware.rs` tests, `tests/`, `examples/quickstart.rs`.
- `Cargo.toml` (`aes-gcm`).
- Every `DbSessionStore` consumer: schema change (one nullable, indexed column), repository code change (`SessionRecord` construction, `update` signature), constructor change if they used `new`/`from_arc`, queries on `state->'state'->>'sub'` replaced by the subject index, forced logout, drain deploy.
- `CookieSessionStore` users are unaffected.
- README (new upgrade section, wiring, security notes), CHANGELOG (Breaking), CLAUDE.md.
