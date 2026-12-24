# Provisioner daemon-row retention — bounded, HA-elected offline reclaimer

Closes the inventory-rot gap in the provisioner daemon plane. The staleness
sweep and the crash/timeout reapers terminalize **jobs**, but the
`provisioners` rows they leave behind are immortal: a decommissioned host
keeps its inventory row (and its (organization, name) name binding) forever,
so the daemon list accumulates ghosts and a replacement daemon on a new key
cannot reuse the retired name ("daemon name is already bound to another
key"). The reaper now runs a final retention pass that reclaims daemon
*rows*: offline past a configurable window (seven days by default), bounded
per pass, HA-elected, and rechecking everything it depends on inside the
delete itself. Queue history is never touched — `provisioner_jobs` rows
outlive the daemon row (the schema carries no foreign key on `worker_id`),
and `worker_id` stays as the historical attribution.

## Retention semantics (`DbStore::prune_offline_daemons`)

One pass takes an explicit `now` plus [`DaemonRetention`]
(`crates/libredev-provisionerd/src/store.rs`):

- `window` (default 7 days, `DEFAULT_DAEMON_RETENTION`): minimum age of a
  row's **liveness clock** before it may be reclaimed. The clock is
  `last_seen_at` falling back to `created_at` for a row whose daemon never
  connected (the column is nullable in the schema even though registration
  always stamps contact — legacy/hand-seeded rows can carry NULL). A row
  with no readable clock is spared (fail closed, never deleted on a guess).
- `batch_limit` (default 64, `DEFAULT_DAEMON_RETENTION_BATCH_LIMIT`):
  upper bound on rows one pass deletes. A non-positive window or limit
  disables the pass; `DaemonRetention::DISABLED` turns it off entirely.

Candidates are offline rows only (`status = 'offline'`) whose clock aged
past `now - window`, oldest-clock first, `LIMIT batch_limit`, row-locked
with `FOR UPDATE SKIP LOCKED` (a concurrently touched row is skipped this
tick, never blocked on). The `DELETE` then **re-checks in its own `WHERE`**:
still offline, clock still aged, and `NOT EXISTS` an incomplete job
(`provisioner_jobs.completed_at IS NULL` with `worker_id =` the row id). A
daemon that reconnected between candidate selection and the delete (its
registration upsert flipped the row back to idle) or a job that landed
concurrently keeps its row, never forced. Ordering matters at the loop
level too: the retention pass runs **last** on every reaper tick, after the
staleness sweep, the crash reaper, and the timeout detector have
terminalized anything open the row could still own.

Reclaiming a row frees its (organization, name) pair, so a replacement
daemon — under a different key too — can bind the name as a fresh row.

Supporting fix: `mark_stale_daemons_offline` now ages on
`COALESCE(last_seen_at, created_at)`. The pre-fix predicate
`last_seen_at <= $1` could never catch a NULL-clock row, which meant such a
row stayed online forever and also never satisfied the retention pass's
`status = 'offline'` gate. Both passes now read the same clock the
inventory display uses.

## HA election (Postgres)

`PgStore::prune_offline_daemons` opens with the transaction-scoped advisory
election from `libredev_db::coord`:
`coord::acquire(pool, LockSection::Leader(DaemonRetention::ELECTION_DAEMONS))`
with `ELECTION_DAEMONS = "provisioner-daemon-retention"` (rendered registry
key `leader:provisioner-daemon-retention`; spec 21 section 2.6 "every
replica ticks, exactly one works"). Losing replicas clean-skip with a zeroed
`DaemonRetentionReport` and retry next tick; the lock is transaction-scoped,
so a crashed winner strands nothing. The section is deliberately distinct
from the timeout detector's `Leader("provisioner-job-timeout-reaper")` —
the detector and the reclaimer may run on different replicas in the same
tick. Registry note per `coord.rs` convention: new deployment-wide sweep,
section `Leader("provisioner-daemon-retention")`. `libredev-db/src/coord.rs`
is unmodified (the `Leader(&'static str)` variant already parameterizes the
registry name). The in-memory store is single-process; its global mutex is
the row lock the rechecks run under.

## Metrics and log discipline

The pass is count-only end to end. `DaemonRetentionReport { scanned, purged }`
carries no daemon name, organization id, key material, or timestamp, so the
reaper's single INFO line (`scanned`/`purged` fields) and the metric names
below stay content-free:

- `libredev_provisioner_daemon_rows_purged_total`
  (`reaper::METRIC_DAEMON_ROWS_PURGED`)
- `libredev_provisioner_daemon_retention_candidates_total`
  (`reaper::METRIC_DAEMON_RETENTION_CANDIDATES`)

**Handoff (metrics registry attachment)**: `libredev-provisionerd` has no
metrics dependency and the registry lives in `libredev-server`, so the
counters are exposed as name constants only. The metrics lane should attach
two counters under these exact names at the `provisionerd_host` spawn site,
feeding the report the daemon plane's reaper emits (pattern: the `METRIC_*`
constants and gauge wiring in `crates/libredev-server/src/agents/log_retention.rs`).

## Worker liveness integration

- `spawn_reaper` (reaper.rs) takes a `DaemonRetention` and, after the
  staleness sweep, the legacy lease reap, and the timeout detector, runs
  the retention pass on every tick when `enabled()`. Store errors are
  logged, never fatal to the loop.
- `DaemonService` carries `daemon_retention` (default: **enabled**, seven
  days, batch 64) and exposes `with_daemon_retention(DaemonRetention)`;
  `start_background` threads it through. Hosts that must never reclaim
  rows (e.g. forensic retention requirements) pass `DaemonRetention::DISABLED`.

## Operator visibility

- Rust client (`libredev-client`): the `provisioners()` doc now pins the
  row lifecycle callers must assume — absent row means "never registered
  or reclaimed", `last_seen_at: null` means "never connected" (age reads
  from `created_at`), reclaimed names are reusable, and job history keeps
  referencing reclaimed row ids. No wire change: `types::Provisioner`
  already carried `last_seen_at`/`created_at`, and the server inventory
  projection already selects both (no OpenAPI surface change, no new route;
  the list endpoint remains unpaginated, so no cursor work applied).
- Site inventory (`site/src/routes/(app)/provisioners/+page.svelte`): new
  **Last seen** and **Registered** columns (relative labels with the full
  ISO timestamp in the hover title, "never" for a NULL clock — never a
  fabricated time), and a per-row retention explanation under the status
  cell from the new `daemonRetentionNotice` helper
  (`site/src/lib/provisioner-state.ts`):
  - live rows: nothing;
  - offline inside the window: muted "rows are reclaimed after 7 days
    without contact";
  - offline past the window: danger "reclaimed shortly unless it
    reconnects";
  - never connected: explained on its registration time, same two severities;
  - unknown status or unreadable clock: muted, explicitly *not* presented
    as reclaimable (the server prunes only `status = 'offline'` with a
    readable clock, and the UI never claims more than the server does).
  The window is a server-side default the inventory API does not report, so
  the label says "seven days by default" and the helper takes a tuned
  `windowDays` for deployments that wire a different value. A replacement
  daemon that re-registers a purged name arrives as a fresh idle row and is
  presented as exactly that — nothing on the wire distinguishes it.
- The footer note under the table states the retention rule, the name
  release, and that job history outlives the row.

## Deployment-config wiring and server boot (explicit handoff — not in this lane)

Deliberately **not** changed here (`libredev-config/src/lib.rs` and
`boot.rs` are owned elsewhere):

- `libredev-config`: add `provisioner.daemon_retention_window` (duration,
  default 7 d, zero = disabled, whole-second grammar like the timeout keys)
  and `provisioner.daemon_retention_batch_limit` (default 64, zero =
  disabled).
- `boot.rs`: pure `daemon_retention_from_config(&ProvisionerConfig) ->
  DaemonRetention` mapping values verbatim (config defaults equal the
  `DEFAULT_DAEMON_RETENTION*` constants so an unconfigured deployment boots
  byte-identically; oversized durations clamp to `TimeDelta::MAX`).
- `provisionerd_host`: extend the existing
  `spawn_*_with_external_auth_and_job_timeouts` family to also thread
  `DaemonService::with_daemon_retention` (mirroring how `job_timeouts`
  rides today). Until that lands, the server daemon plane runs the pass
  with the built-in defaults (7 d / 64) because `DaemonService::new` seeds
  `DaemonRetention::default()` — enabled by default, bounded, elected.

## Tests (written, NOT executed)

- `store.rs` `maintenance_tests`: aged-offline reclaim with recent-offline
  and online rows spared; incomplete-job protection (row survives, then is
  reclaimed after the job terminalizes); batch bound converging oldest
  first across passes; every disable shape (`DISABLED`, zero/negative
  window, zero/negative batch) never deleting; name freed for a
  replacement under another key (conflict asserted before the purge);
  completed-job history intact with attribution after the purge.
- `reaper.rs`: the spawned loop reclaims only ancient offline rows and
  never mutates survivors; a disabled retention never runs however ancient
  the row; metric-name stability; default = seven days and enabled; the
  report's Debug surface is counts-only.
- `tests/daemon_retention_pg.rs` (real Postgres, skips when unavailable):
  the same guarantees against real rows plus the schema-specific ones —
  NULL `last_seen_at` rows age offline via `created_at` (staleness fix) and
  are reclaimed on the fallback clock while a fresh NULL-clock row is
  spared; ancient vs recent offline protection; replica exclusion via a
  peer-held `coord::acquire(LockSection::Leader(ELECTION_DAEMONS))` guard
  (clean skip, rows untouched, next pass after the guard drops reaps);
  batch bound oldest-first; every disable shape; name reuse after purge
  under a different key; `worker_id`/`completed_at` history preserved after
  the purge.
- Site `provisioner-state.test.ts`: live rows silent; replacement rows
  presented as fresh; recent-offline muted vs ancient-offline danger;
  never-connected aging on registration time (both severities); unknown
  status never claimed reclaimable; unreadable clock never fabricates an
  age; tuned window honored.
- e2e `provisioners.spec.ts`: one new case rendering recent-offline,
  ancient-offline, and never-connected fixtures and asserting the three
  distinct explanations plus the honest "never" Last seen cell.

## Changed files

- `crates/libredev-provisionerd/src/store.rs` — `DaemonRetention`
  (+ `DEFAULT_DAEMON_RETENTION` / `DEFAULT_DAEMON_RETENTION_BATCH_LIMIT` /
  `DISABLED` / `ELECTION_DAEMONS` / `enabled()`), `DaemonRetentionReport`,
  the `DbStore::prune_offline_daemons` trait method, the `InMemoryStore`
  implementation, the `#[cfg(test)] age_daemon` helper, and unit tests.
- `crates/libredev-provisionerd/src/store/pg.rs` — `PgStore` election +
  `prune_offline_daemon_rows` (candidate `FOR UPDATE SKIP LOCKED` + delete
  recheck), and the `mark_stale_daemons_offline` NULL-clock `COALESCE` fix.
- `crates/libredev-provisionerd/src/reaper.rs` — retention tick after the
  detector, `spawn_reaper` gains the `DaemonRetention` parameter, `METRIC_*`
  constants, and unit tests.
- `crates/libredev-provisionerd/src/service.rs` — `DaemonService::
  daemon_retention` (default enabled, 7 d) + `with_daemon_retention`,
  threaded into `start_background`.
- `crates/libredev-provisionerd/src/lib.rs` — crate-root re-exports for
  `DaemonRetention` and `DaemonRetentionReport` (parity with the
  `JobTimeouts` family).
- `crates/libredev-provisionerd/tests/daemon_retention_pg.rs` — new
  real-Postgres integration suite.
- `crates/libredev-client/src/endpoints.rs` — provisioner-inventory row-
  lifecycle documentation (no wire change).
- `site/src/lib/provisioner-state.ts` (+ `.test.ts`) — `daemonRetentionNotice`
  and `DAEMON_RETENTION_WINDOW_DAYS`.
- `site/src/routes/(app)/provisioners/+page.svelte` — Last seen /
  Registered columns, per-row retention notice, footer explanation.
- `e2e/tests/provisioners.spec.ts` — retention-explanation contract case.

Not touched (by design): generated files and the OpenAPI surface, the
inventory route and authorization core, migrations (no schema change was
needed), `libredev-config`/`boot.rs` (handoffs above), and the metrics
registry (handoff above).

## Validation status

Per this lane's constraints no build, test, clippy, or fmt run was
performed (writes only). **Validation is still required** before merge:

- `cargo check` / `clippy` / `fmt` for `libredev-provisionerd` and
  `libredev-client`; the `spawn_reaper` arity change is confined to
  `service.rs` (single call site) and the crate's own tests.
- `cargo test -p libredev-provisionerd` (store.rs / reaper.rs in-memory
  suites), and `--test daemon_retention_pg` plus `--test pg_store` against
  a real Postgres to exercise the election, `COALESCE` clock, `FOR UPDATE
  SKIP LOCKED` rechecks, and name-release behavior.
- `pnpm -C site test` for the `provisioner-state` additions, and the
  provisioners Playwright suite (new retention case) via the site e2e
  project.
