## Context

See proposal.md — Why. `DbSessionStore` serializes state through `encode_state` / `decode_state` (`src/store.rs`) into `{"v":1,"state":{…}}`; any other shape is a dead row and there is deliberately no tolerant decode path. `db_cookie_key` (`src/middleware.rs`) already derives a purpose-bound subkey from `session_key().master()` with HKDF-SHA256 (no salt) and a versioned info string. `aes-gcm` 0.10.3 is in `Cargo.lock` via `cookie` 0.16, with hardware acceleration selected at runtime by default. The crate has no delete-by-user feature; the README only tells consumers they can query `state->'state'->>'sub'` themselves.

Per request today: `load()` does one repository read and one JSON parse; under sliding expiry `update_ttl()` does a second read and a second full parse of the same row.

The maintainer decided on 2026-12-20: always on, whole-state encryption, a hashed subject column, strict version 2, `new`/`from_arc` removed, AES-256-GCM via `aes-gcm`.

## Goals / Non-Goals

**Goals:**
- Read access to the session table (backup, replica, SQL-injection read, DBA) yields no token, no identity field, no claim and no pre-login secret.
- Consumers can still select or delete all sessions of one user, without the table naming users.
- One format, one way to construct the store.
- No more per-request work under sliding expiry than today.

**Non-Goals:**
- Protection against an attacker with *write* access to the table. They can delete rows, corrupt the subject index, and put back an earlier payload under its own id — which also means restoring a database backup revives sessions that were logged out since. They cannot read or forge state, and cannot mint the signed cookie.
- Hiding metadata. A reader still sees every session id, `expires_at` (activity timing under sliding expiry), which rows belong to the same user and how many, and the payload length.
- Old plaintext rows that survive outside the table (backups, replicas, logs) after the upgrade.
- A crate-level "log out everywhere" API or a `delete_by_subject` trait method. A consumer deleting rows by subject index cannot revoke those sessions' refresh tokens at the provider.
- `CookieSessionStore` (already encrypted in the cookie) and third-party stores.
- External key management and key rotation without logout.
- Post-quantum algorithms: there is no public-key step here, and a 256-bit symmetric key is the accepted quantum-resistant choice.

## Decisions

**D1 — Always on; `from_config` and `from_arc_with_config` are the only constructors.** `new` and `from_arc` take no config and therefore have no key; keeping them would keep an unencrypted path that is also the shortest to type. Removing them also closes the "`new()` silently ignores your config" footgun.

**D2 — Encrypt the whole state as one payload.** Hides tokens, identity fields, claims and the pre-login PKCE verifier, nonce and `state`. Alternative: encrypt only the three tokens — keeps `sub` queryable in place but leaves personal data and pre-login secrets readable.

**D3 — Record format `{"v":2,"ct":"<payload>"}`, strict.** `decode` parses the root as a plain object (as today, so the sequence form is still rejected), accepts only integer `2` and a string `ct`; `v: 1` rows are dead like every other foreign format. No lazy migration: it would be the tolerant decode path CLAUDE.md forbids. The JSON envelope is kept so the consumer's column and repository code need no change beyond the new field; the column can be plain `text`.

**D4 — AES-256-GCM with one key per session.** The store holds, behind its `Arc`, an `Hkdf<Sha256>` built once from `session_key().master()` with no salt — the same extract `db_cookie_key` uses, so separation rests on the info strings. Per record it expands a 32-byte key with `expand_multi_info(&[b"actix-web-oidc-bff/db-session-state/v1", session_id])`. The session id must be exactly 64 ASCII alphanumerics (what `generate_session_key` produces) before a key is derived; anything else is a dead row, which also keeps `prefix || id` unambiguous. Binding the key to the session id makes a payload copied into another row undecryptable and confines random-nonce use to one session's handful of writes. Associated data is the format version. Per-session keys are **not** cached: the saving is under a couple of microseconds and it would keep live key material in a shared map. Alternative: one global key with the session id as associated data — every write in the fleet would draw a nonce under one key.

**D5 — Nonce: 96 random bits from the operating system's generator (`rand::rngs::SysRng`), fresh per write.** Not the thread-local generator: RUSTSEC-2026-0594 is thread-local RNG state surviving `fork()` and repeating AES-GCM nonces. Session ids keep using `rand::rng()`: a repeated id is a repository key collision, not a cryptographic failure, and the nonce under that id's key is still fresh. Writes happen at login and on state change, so a syscall per write is immaterial.

**D6 — Payload is base64 of `nonce || ciphertext || tag`, built and opened in place.** Write: serialize the borrowed state with `serde_json::to_writer` into one `Vec` after the nonce, `encrypt_in_place_detached`, append the tag, then base64 straight into a pre-sized envelope `String` (the base64 alphabet needs no JSON escaping). Read: parse the envelope, base64-decode into one `Vec`, `decrypt_in_place_detached`, `serde_json::from_slice`. Target: about two allocations per operation and no clone of the state. Any failure — bad base64, short payload, failed tag, plaintext that is not a JSON object — routes through the existing `delete_undecodable_row` path, logged by `key_prefix` only; the serde and AEAD errors are discarded, as today.

**D7 — Subject index: a keyed PRF over `sub`, 32 bytes, base64url without padding (43 characters).** A second `Hkdf<Sha256>`, keyed once with an index key expanded from the first under info `b"actix-web-oidc-bff/db-session-subject-index/v1"`, is held next to it; the index is its expand with `sub` as info, which is an HMAC-SHA256 PRF and needs no new dependency. Only `sub` is hashed, not the issuer: a deployment has one issuer and the key is deployment-specific. Alternative: plaintext `sub` column — simpler, but the table then lists who has a session.

**D8 — Repository contract.** `SessionRecord` gains `pub subject_index: Option<String>`; `SessionRepository::update` gains `subject_index: Option<&str>`; `touch` and `delete` are unchanged, and `touch` must not write the index. The store computes the index from the in-memory state on every `insert`/`update` and never reads it back, so a repository that does not want the feature can drop the value. A free function `session_subject_index(cfg: &OidcBffConfig, sub: &str) -> String`, re-exported at the crate root, gives consumers the lookup value.

**D9 — Every write path encrypts under the id the row is stored under.** `save()` generates the id before encoding. `update()` has it. The token-free missing-row fallback in `update()` inserts under a *new* id, so it must encode again for that id — today it reuses the already-encoded string. `session.renew()` reaches the store as delete + `save()`.

**D10 — `update_ttl()` decides from `expires_at` before it decrypts.** The new expiry can never exceed `now + ttl`, so if `now + ttl <= expires_at`, or is ahead of it by less than the coalesce window, nothing would be written whatever the state says; return before decoding. `expires_at`, the TTL and the window are all unencrypted. Only the first renewal per window per session decodes — with the default 60 s window that also removes a full parse this path does on every request today. Consequence: a dead row (undecryptable, past its lifetime) is no longer deleted by a renewal that the pre-check skips; the next `load()` deletes it, and `load()` runs first on every request. The existing rule that the lifetime clamp is applied before the write-skip guards still holds for renewals that pass the pre-check.

**D11 — `SessionRecord` gets a hand-written `Debug`** showing the session id by its 8-character prefix, the payload length and `expires_at`. It derives `Debug` today and would print the full id, which together with the session key mints a cookie.

**D12 — Direct dependency `aes-gcm = "0.10"`,** pinned to the major already in the tree, as was done for `hkdf` and `sha2`. Alternative: `cookie`'s `PrivateJar` — rejected, it is the RUSTSEC-2026-0594 code path and offers no control over key or nonce.

**D13 — Cost is measured as a difference, not against an absolute number.** An `#[ignore]` test (plain `Instant` loop, `--release`, warm-up, ≥10k iterations, `black_box`, p50 and p99) reports, for ~1 KB, ~4 KB and ~20 KB states: version-2 `load()` decode minus the current `decode_state` on the same state; `save()`/`update()` encode; `update_ttl()` on the skip path and on the decode path. A counting allocator inside the test asserts the allocation count per decode and per encode, which is deterministic where wall-clock is not. One run with `RUSTFLAGS="--cfg aes_force_soft"` records the no-hardware-AES case. Stop and report if a 4 KB load adds more than ~25 µs or the allocation count exceeds the D6 target. The plan review's estimate is 8–12 µs added per 4 KB load; that figure is unmeasured.

## Risks / Trade-offs

- [Second forced logout for every `DbSessionStore` user shortly after 0.6.0] → accepted by the maintainer.
- [Mixed fleet in a rolling deploy: each version deletes the other's rows] → drain deploy is mandatory; stated in README and CHANGELOG.
- [Every consumer must change schema and repository code] → the upgrade section gives the column DDL and the code edits; the compiler flags the signature changes.
- [Session-key rotation makes every row undecryptable and every subject index stale] → already true for the cookie signature; rows are cleaned up on first load.
- [Consumers' existing `state->'state'->>'sub'` queries silently match nothing] → called out as breaking with the replacement query.
- [Rows grow by about a third and no longer compress] → README recommends a `text` column without compression.
- [Operators lose the ability to inspect a session row when debugging] → intended; log lines keep the id prefix.
- [`aes-gcm` major drifts from `cookie`'s after an actix-web upgrade] → a duplicate version (a `cargo deny` warning, not a failure); revisit then.

## Migration Plan

1. Add a nullable `subject_index` text column, with a partial index that skips rows where it is null (pre-login rows are the bulk under a login flood). The `state` column can be `text`; on Postgres, `STORAGE EXTERNAL` avoids pointless compression attempts.
2. Update the repository: populate `SessionRecord::subject_index` on insert, accept it in `update`, leave `touch` alone, replace `new`/`from_arc` with the config-taking constructors, replace queries on `sub` with `session_subject_index(&cfg, sub)`.
3. Stop all instances, deploy, delete all session rows, start. Users log in again.
4. Rollback: the same drain-and-delete with the previous release; the extra column can stay.

## Open Questions

- Should a later change add a crate-level "log out all sessions of this user", including provider-side revocation? Deferrable; this change only makes the lookup possible.
