# Account-activity (dormancy) / expired-API-key retention lane

## Owned surface and invariants

- **Activity tracking.** `AuthStore::mark_user_seen` (durable:
  `users.last_seen_at = GREATEST(last_seen_at, $2)` in
  `authn/pg_store.rs::MARK_USER_SEEN_SQL`) keeps `last_seen_at` a
  monotonic high-water mark — replica clock skew can never rewind the
  dormancy cutoff. Soft-deleted rows are never touched and the write
  fails closed for unknown principals.
- **Call sites.** Successful session issuance
  (`authn/service.rs::issue_session`, pending-MFA included) marks
  activity inline and fails as any other write on that path. The hourly
  authenticated credential touch in
  `authn/middleware.rs::require_session` rides the existing
  once-per-hour `last_used_at` throttle and is detached/best-effort:
  activity tracking never blocks or fails an authenticated request.
- **Sign-in reactivation.** `AuthStore::reactivate_user` is one
  statement (`REACTIVATE_USER_SQL`) that flips `dormant → active` and
  refreshes `last_seen_at` in the same write, so a signed-in account can
  never look stale to the sweeper between two statements. All existing
  sign-in call sites (`authn`, `mfa`, `oidc`, `github_auth` handlers)
  keep their single `reactivate_user` call; none were edited.
- **Dormancy sweeper** (`scheduler/dormancy.rs`, new). Every replica
  ticks; `libredev_db::coord` elects one worker per pass behind
  `LockSection::UserDormancy`. The mark is one statement: a bounded
  (`LIMIT $2`), `FOR UPDATE SKIP LOCKED` candidate scan plus a
  conditional `active → dormant` flip whose outer predicates re-check
  status and cutoff, so a racing sign-in can never be demoted.
  - Candidates are humans only: `status = 'active'`, `deleted_at IS
    NULL`, `NOT is_system`, `NOT is_service_account`. Suspensions are an
    operator action and are never overwritten.
  - Cutoff compares `COALESCE(last_seen_at, created_at)` strictly (`<`):
    accounts predating activity tracking are judged by creation date,
    and an account seen exactly at the boundary stays active.
  - Each transition writes the status flip, a `user_status_changes`
    trail row, and a `dormancy`-tagged audit record
    (`additional_fields.trigger = "dormancy"`, actor-less
    `AuditEvent::background`) in the **same transaction** as the
    election lock: a rollback leaves a transition visible nowhere, and a
    crash retries cleanly next tick.
  - Dormancy **never** touches `api_keys`/sessions. Dormant users' live
    sessions keep authenticating; reactivation happens through sign-in.
  - Off until `activity.inactive_after` is set; passes are
    batch-bounded (`DEFAULT_DORMANCY_BATCH_LIMIT = 200`) like the other
    retention sweeps.
- **Expired-API-key purge** (`audit/retention.rs::ExpiredKeyPurger` +
  `authn/pg_store.rs::purge_expired_keys_tx`). Hard-deletes a key only
  once `expires_at < now - retention.expired_api_keys_grace`; a zero
  grace disables the sweep entirely and is never implied by log
  retention. Soft-revoked rows are excluded forever (they are the
  revoke audit trail). The delete is the bounded, deterministic
  id-set-first statement (`ORDER BY expires_at, token_id LIMIT $n`),
  executed in the same transaction as the `LockSection::ApiKeyPurge`
  election; the `revoked_at IS NULL AND expires_at < cutoff` shape
  matches the existing partial index `api_keys_expiry_sweep`
  (migration 0008), so no new index or migration was needed.

## Configuration (safe surface only)

- `activity.inactive_after` (flag `user-inactivity-threshold`,
  `LIBREDEV_USER_INACTIVITY_THRESHOLD`, TOML `[activity]`) — zero
  default (disabled); when set must be ≥ `MIN_INACTIVITY_THRESHOLD_SECS`
  (1 day) so a typo cannot sweep daily users dormant.
- `activity.sweep_interval` (flag `user-inactivity-sweep-interval`) —
  default 6 h (`DEFAULT_INACTIVITY_SWEEP_INTERVAL_HOURS`); floor 60 s
  (`MIN_INACTIVITY_SWEEP_INTERVAL_SECS`) while enabled.
- `retention.expired_api_keys_grace` (flag `expired-api-keys-grace`) —
  zero default (disabled); when set must be ≥
  `MIN_EXPIRED_API_KEY_GRACE_SECS` (1 h) to preserve the helpful
  expired-credential window before any deletion.
- All three are plain duration bindings (non-secret), so they appear in
  the standard config inventory/provenance and redaction tests; the
  sweeper's only outward projection is `ActivityConfig` (threshold and
  cadence) and `DormancyReport`/`KeyPurgeReport` counts — no user
  content.

## Boot registration

`boot.rs` sweeper set (all handles go to `sweeper_tasks` for drain):

- `ExpiredKeyPurger` spawns only when
  `retention.expired_api_keys_enabled()`, cadence
  `KEY_PURGE_SWEEP_INTERVAL` (1 h), beside the existing
  `AuditPurger`/`AUDIT_RETENTION_SWEEP_INTERVAL` block.
- `scheduler::DormancySweeper` spawns only when `activity.enabled()`,
  cadence `activity.sweep_interval` (validated ≥ 60 s). HA election
  inside each sweeper keeps them singletons across replicas.

## Schema

No new migration. The lane rides existing columns/objects:
`users.last_seen_at`, `user_status` enum with `dormant`, and
`user_status_changes` (0001 baseline); `api_keys_expiry_sweep` partial
index (0008). `LockSection::UserDormancy` / `ApiKeyPurge` key pins live
in `libredev-db/src/coord.rs` tests.

## Tests written (NOT executed — validation still required)

- `crates/libredev-server/tests/authn_activity.rs` (offline, in-memory
  store + router): session issuance marks activity; authenticated
  bearer touch marks activity; sign-in reactivates and refreshes;
  high-water never rewinds.
- `crates/libredev-server/tests/dormancy_pg.rs` (pg, fixture-gated):
  threshold boundary (strict `<`, `COALESCE`), machine/suspended/
  deleted exclusions, trail + `dormancy` audit counts, credential
  intact (no revocation), idempotent second pass, rollback leaves no
  trace, HA election single-worker, sign-in reactivation through the
  pg store, `mark_user_seen` fails closed; expired-key purge honors
  the grace boundary, batching order, and revoked-row exclusion, and
  respects both the election and the grace gate.
- `authn/store.rs` unit tests: in-memory mirror monotonic/reactivation
  refresh; `scheduler/dormancy.rs` unit tests: SQL safety predicates,
  cutoff math, disabled short-circuit, audit tag;
  `audit/retention.rs::key_purge_tests`: cutoff math.
- `crates/libredev-config/src/tests.rs`: this session added
  `expired_api_key_grace_defaults_off_and_parses_all_layers`,
  `activity_dormancy_defaults_off_and_parses_all_layers`, and
  `identity_lifecycle_sweeps_enforce_their_safety_floors` (defaults,
  env/flag/TOML layers, enablement independence from log retention, and
  the validation floors including exact-floor acceptance and
  disabled-state inertness).

## Validation handoff

Nothing in this lane has been compiled or run by this session. Please
run, at minimum:

1. `cargo test -p libredev-config` (new config tests + inventory).
2. `cargo test -p libredev-server --test authn_activity` and the unit
   suites touched by the store trait (`--lib`).
3. `cargo test -p libredev-server --test dormancy_pg` and
   `--test audit`/`firewall_retention_pg` against a migrated database
   (fixture-gated: they no-op without `LIBREDEV_TEST_DATABASE_URL`).
4. `cargo clippy -p libredev-server -p libredev-config` (the config
   tests follow the file's existing `Duration::from_hours` style, which
   pins against the 1.100.1 toolchain result).
5. Confirm the boot sweeper registration compiles into the real
   assembly (`cargo test -p libredev-server --test boot_assembly`).

## Notes for shared owners

- `authn/store.rs` was touched only for the `mark_user_seen` trait
  method, the in-memory `last_seen_at` mirror beside the credential
  projection, and its unit tests; the catalog projection and
  `authn/handlers.rs` were not modified.
- `coord.rs` gained the `UserDormancy` and `ApiKeyPurge` sections with
  pinned key tests (HA lane file, shared with other sweepers — keys are
  FNV-derived from the section names and asserted stable).
- The middleware activity write `tokio::spawn`s per hourly touch; a
  later shutdown-drain lane may want these joins on the graceful-stop
  set if detached writes prove noisy during drain.
