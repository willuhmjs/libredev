# Credential lock-wait freshness (gate 175)

## Status

WRITE ONLY implementation and focused regression coverage for the independent
D3 API-key and devcontainer-bootstrap lock-wait TTL defects. OAuth (gate 174),
population expansion/reference unions, and initialization-race logic (gate 176)
are untouched.

**No cargo/rustc/pnpm invocation, test, build, compilation, generator,
formatter, migration, network operation, live-system operation, commit, push,
deploy, or OpenAPI-SDK generation was performed.** Tests below are written but
NOT run. The only validation command run for this lane was `git diff --check`
on the owned tracked Rust files; it reported no errors. Pre-existing/concurrent
work in the shared worktree was preserved.

## Exact freshness and retry contract

### API-key issuance (`authn/pg_store.rs`)

1. User lookup, canonical hash decoding, the rotation advisory lock, and the
   guarded durable-signing check retain their existing order and behavior.
2. `created_at` is now read **after** the rotation-lock wait and signing
   validation, then rounded to PostgreSQL's microsecond precision as before.
   Relative and absolute expiries are computed from that same post-wait base,
   preserving their exact configured lifetimes and echoed/stored equality.
3. Both expiries must be strictly later than a fresh `Utc::now()` validity
   check. Equality is expired. A zero/negative relative lifetime or absolute
   ceiling now returns `StoreError::Conflict` and rolls back instead of
   returning an already-dead success record. Positive lifetime semantics are
   unchanged.
4. A stale signing hash still returns the existing retryable `Conflict` and
   inserts nothing. The store does not hide a retry loop: the caller makes a
   new attempt with a freshly computed hash. No success record/plaintext path
   is taken on either stale-hash or validity rejection.

The intentional compatibility consequence is that direct PostgreSQL fixtures
can no longer use `create_token` to manufacture an already-expired row; they
must use an explicit expired-row fixture. The separately owned in-memory store
was not changed.

### Devcontainer bootstrap (`devcontainers/store.rs`, `executor.rs`)

1. The devcontainer row is still locked first, followed by the rotation lock
   for durable rings. The existing strict signing-hash validation is unchanged.
2. After all those waits, the store reads `clock_timestamp()` and requires
   `expires_at > checked_at`. `clock_timestamp()` is essential: PostgreSQL
   `now()` is pinned to transaction start and would predate the lock waits.
   The final `UPDATE` independently repeats `$3 > clock_timestamp()` so the
   write revalidates at statement execution rather than relying only on the
   earlier check.
3. Missing rows, stale hashes, an expiry at/before the actual database clock,
   and a zero-row freshness-guarded update all return `Ok(false)` with rollback.
   A rejected replacement therefore leaves any predecessor hash/expiry pair
   intact and consumable. Lookup and consume-first SQL were not changed.
4. The executor makes at most **three** attempts per injection. Every attempt
   independently generates a new `AgentToken`, hash, and absolute expiry.
   `Ok(false)` drops that attempt's plaintext and retries; an error stops the
   loop immediately; three rejections return no plaintext and leave the existing
   supervision backoff to try later. This bound applies to every `false`
   result, including a missing row, rather than distinguishing rejection causes.
5. Minting now occurs after the dial-URL probe and container inspection, so
   those waits cannot consume the TTL before injection. A final strict local
   expiry check immediately before constructing the exec environment drops
   expired material rather than injecting it. Only a guarded committed mint
   whose expiry remains live reaches the plaintext exec environment.

## Edits

- `crates/libredev-server/src/authn/pg_store.rs`
  - Added the shared strict-validity predicate and boundary unit coverage.
  - Moved API issuance timestamps below the rotation/signing guard.
  - Added rollback on a non-live relative or absolute validity window.
- `crates/libredev-server/src/devcontainers/store.rs`
  - Added the strict bootstrap expiry predicate and boundary unit coverage.
  - Added actual-post-wait database-clock checks before commit/write.
  - Made every rejected freshness result roll back and return `false`.
- `crates/libredev-server/src/devcontainers/executor.rs`
  - Added bounded fresh-material retry and plaintext-withholding helpers.
  - Moved minting after preparation waits and added the pre-injection check.
  - Added retry exhaustion, fresh-success, and first-attempt unit coverage.
- `crates/libredev-server/tests/pg_auth_store.rs`
  - Added real-PostgreSQL rotation-lock rendezvous, exact-boundary, stale-hash
    rollback, one-fresh-retry, and normal issuance assertions.
- `crates/libredev-server/tests/devcontainers_pg.rs`
  - Added row-lock and rotation-lock waits longer than the supplied TTL,
    durable stale-hash rollback, predecessor preservation/consumption, and
    normal mint/consume regression assertions.
- `crates/libredev-server/tests/devcontainers_exec.rs`
  - Updated expired re-mint expectations to rejection with predecessor
    preservation; retained normal bootstrap hello/consume coverage.
- `reports/credential-lockwait-freshness.md`
  - This contract and validation handoff.

## Tests written (NOT run)

### Strict boundaries and retry behavior

- `authn/pg_store.rs::tests::token_validity_uses_a_strict_future_boundary_for_both_expiries`
- `devcontainers/store.rs::tests::bootstrap_expiry_boundary_is_strictly_in_the_future`
- `devcontainers/executor.rs::tests::bootstrap_retry_bound_drops_every_rejected_plaintext`
- `devcontainers/executor.rs::tests::bootstrap_retry_returns_only_the_fresh_successful_attempt`
- `devcontainers/executor.rs::tests::bootstrap_retry_normal_first_attempt_does_not_regenerate`

The retry tests pin exactly three attempts on exhaustion, no value/plaintext
on exhaustion, success only from the fresh third attempt when the first two
reject, and no regeneration after a normal first-attempt success.

### Real-PostgreSQL lock rendezvous and issuance regressions

- `pg_auth_store.rs::pg_mint_stamps_the_full_ttl_after_a_rotation_lock_wait`
  - Holds the production advisory lock, waits until `pg_stat_activity` shows
    the writer blocked, keeps it blocked for 1.2s against a 1s relative TTL,
    then requires a post-wait `created_at`, exact 1s/2s expiry windows, a live
    stored row, and successful plaintext verification.
- `pg_auth_store.rs::pg_mint_rejects_the_exact_expiry_boundary_without_inserting`
  - Covers zero relative and zero absolute lifetimes and requires no row.
- `pg_auth_store.rs::pg_stale_hash_rolls_back_and_one_fresh_retry_succeeds`
  - Adds a higher durable signing row after hashing while retaining sequence 1,
    requires stale rejection/no row, then makes exactly one caller-driven
    fresh-hash retry and verifies the same plaintext against the new stored hash.
- `devcontainers_pg.rs::bootstrap_lock_wait_longer_than_ttl_rolls_back_and_preserves_predecessor`
  - Rendezvous with a real `FOR UPDATE` wait, holds it for 250ms against a
    100ms TTL, and requires `false`, byte-for-byte pair rollback, no rejected
    live hash, and a still-live predecessor.
- `devcontainers_pg.rs::bootstrap_rotation_lock_wait_longer_than_ttl_preserves_predecessor`
  - Repeats the controlled over-TTL wait at the rotation advisory lock with a
    durable signing hash, specifically guarding against transaction-start
    `now()` semantics.
- `devcontainers_pg.rs::bootstrap_stale_hash_rolls_back_without_replacing_predecessor`
  - Requires stale durable-hash rejection, no stale live hash, and successful
    consumption of the preserved predecessor.
- `devcontainers_pg.rs::bootstrap_mint_consume_is_single_use_and_agent_bound`
  - Extended for expired replacement rejection and normal live re-mint while
    retaining wrong-hash/wrong-agent/single-use/replay assertions.
- `devcontainers_exec.rs::bootstrap_is_hello_scoped_and_expiry_is_enforced`
  - Now requires expired replacement rollback, 401 for its plaintext, and the
    original live pair's survival. Existing `bootstrap_hello_upgrades_and_consumes`
    remains the normal upgrade/consume regression.

All PostgreSQL lock polls have 30s bounds. Their real-time waits were not
executed in this lane.

## Gate 176 and validation handoffs

- No reference-union predicate, retirement/reference population, ring-sync, or
  initialization-race code was edited. Gate 176 should apply its separate
  population-expansion and initialization-race changes on top of this patch and
  run those focused tests plus the credential suites here.
- Fixture-only `INSERT ... SELECT` statements add a higher signing sequence
  while retaining sequence 1, creating a deterministic stale-hash starting
  point without deleting the old reference population. They are not production
  reference or initialization logic.
- Gate 173/174 files, `agents/handlers.rs`, boot/config, generated files,
  Cargo files, and migrations were not edited.
- Validation still required from the integrating session: format/compile the
  crate, run the unit tests above, run all named PostgreSQL integration tests
  with a real test database and multiple available connections, then run the
  full authn/token-rotation and devcontainer exec/PG regression suites. In
  particular, validate the intentional PostgreSQL expired-row fixture change
  and the three-attempt missing-row/stale-hash/expiry retry contract.
