# Gate 130: concurrent default-schedule merge serialization

## Status

Server-side fix and focused PostgreSQL concurrency tests are written. **No tests, builds, compilation, formatters, code generators, migrations, network operations, or live-system operations were run.** No shared DTO, generated file, migration, or lockfile was changed.

## Root cause

`put_user_default_schedule` performed a plain `SELECT` of `user_configs`, merged the sparse request into that snapshot, and upserted the result in one transaction. The transaction atomicity did not make the read/merge/write sequence serializable with another PUT for the same user. Two overlapping requests could therefore read the same original document and overwrite disjoint changes. Locking only an existing `user_configs` row would not close the equivalent race between two first writes.

## Lock and transaction protocol

- Added `lock_user_default_schedule_tx` in `crates/libredev-server/src/workspaces/schedule_policy.rs`.
- The helper uses the existing PostgreSQL pattern:
  `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`.
- Its deterministic, namespaced key is
  `libredev-user-default-workspace-schedule:{user_id}`. The namespace separates this protocol from unrelated advisory-lock users; a rare hash collision can only cause extra serialization, not a stale merge.
- `put_user_default_schedule` in `crates/libredev-server/src/workspaces/scheduling.rs` acquires this lock immediately after beginning its transaction and **before** reading the stored document. It retains the lock through exclusion validation, sparse merge/normalization, upsert, and the existing bulk application, until commit or rollback.
- Because the lock exists independently of the document row, it covers both existing documents and absent/first-write documents. PostgreSQL releases the transaction-scoped lock on every commit, rollback, or transaction-ending error. The handler's existing explicit error rollback remains in place.
- GET and workspace-create readers were intentionally left unchanged; they do not need to participate in the PUT write serialization and do not gain a new lock-order edge.

The merge and wire code were not changed. Omitted fields still preserve the latest stored values; explicit `false`, `[]`, empty cron, and `ttl_ms: null` still clear their respective values. Exclusion syntax parsing still happens before the transaction, ownership validation still occurs before the write, and any validation/bulk error still rolls back the default and all workspace updates. The single atomic PUT and its complete post-merge response are unchanged, as are legacy DTOs and bulk application behavior.

## Lock ordering and deadlock analysis

The new order is:

1. per-user default-schedule advisory lock;
2. plain exclusion-ownership reads (no row locks);
3. the `user_configs` upsert;
4. included workspace row locks in the existing `ORDER BY id` bulk order.

Concurrent PUTs for one user serialize at step 1, so the second read occurs only after the first commit or rollback. PUTs for different users normally touch disjoint owned workspace sets, and the existing workspace ID ordering remains deterministic. Direct workspace scheduling paths can hold a workspace row lock but never acquire this new user advisory lock, so they introduce no inverse workspace-to-user-lock edge. No other server writer of this `user_configs` key exists.

User resolution and exclusion UUID syntax parsing remain outside the lock. The lock is held only for the related database transaction and its existing authorization/policy/bulk work; no unrelated network call or client fan-out was added. Authorization and template lookups already used by the atomic bulk pass remain inside that pass, as required to preserve its all-or-nothing behavior.

## Exact edits

- `crates/libredev-server/src/workspaces/schedule_policy.rs`
  - Added the namespaced per-user transaction advisory-lock helper next to the default-schedule get/put helpers.
  - Left the plain stored-document read in place; its caller now establishes serialization before invoking it.
- `crates/libredev-server/src/workspaces/scheduling.rs`
  - Added one lock-helper call at the start of the PUT transaction, before `get_user_default_schedule_tx`.
  - Updated the protocol comment; no merge, validation, upsert, bulk, rollback, or response logic was replaced.
- `crates/libredev-server/tests/workspaces_pg.rs`
  - Added real-PostgreSQL request helpers that rendezvous on observed `pg_stat_activity` lock waits instead of unreliable sleeps.
  - Added four focused concurrency tests (five requested scenarios; the last test covers both rollback and lock release).
  - The absent-row test creates a test-only trigger in its fresh database to pause an insert after the absent read. This is test DDL only, not a migration or production hook.
- `reports/default-schedule-concurrent-merge.md`
  - Added this report.

## Tests written but not run

1. `concurrent_disjoint_default_schedule_puts_merge_the_latest_document`
   - Holds the original document row, verifies the first cron-only PUT reaches its upsert, then starts a disjoint TTL-only PUT and verifies it waits on the user lock.
   - Releasing the row must allow both requests to succeed with one final document containing both changes.
2. `concurrent_default_schedule_clears_beat_a_stale_omitting_put`
   - Runs an explicit `apply_to_existing_workspaces: false` plus `ttl_ms: null` clear before an overlapping cron-only PUT that omits both fields.
   - Verifies the omitting request reads the latest document and cannot reintroduce stale `true` or the old TTL.
3. `overlapping_first_default_schedule_writes_both_survive`
   - Starts with no `user_configs` row and overlaps two first writes using the test-only insert gate.
   - Verifies the second writer waits for the per-user lock, both disjoint fields survive, and exactly one document row exists.
4. `invalid_exclusion_rolls_back_and_releases_lock_to_a_waiter`
   - Pauses an invalid exclusion request during ownership validation while a valid sparse PUT waits for the same user lock.
   - Verifies the invalid request returns its field validation error without saving its cron change, and rollback releases the lock so the waiter succeeds and merges into the original document.

Existing sequential coverage for sparse legacy bodies, explicit null TTL, exclusion validation, bulk exclusions, authorization/policy rollback, and database-fault rollback remains unchanged.

## Remaining validation

When execution is permitted by the owning lane:

- Run the four new tests in `libredev-server --test workspaces_pg`, including the exact `invalid_exclusion_rolls_back_and_releases_lock_to_a_waiter` filter.
- Run the existing `workspaces_pg` default-schedule tests and all `workspace_authz_pg` `bulk_default_schedule` tests to revalidate bulk application, exclusions, legacy responses, and rollback.
- Run the server scheduling/schedule-policy unit tests, then the normal compile/lint/format checks.
- Exercise the focused concurrency suite against multiple server replicas sharing one PostgreSQL database to confirm deployment-wide behavior; the advisory lock is database-scoped, not process-local.

No shared DTO or schema correction is needed for this fix, so there is no surface handoff.
