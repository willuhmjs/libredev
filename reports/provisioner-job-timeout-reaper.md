# Provisioner job timeout reaper — bounded, HA-elected hung/daemonless job detector

Closes the spec 06 "Job queue semantics" gap the crash reaper cannot see.
The legacy `DbStore::reap_expired_leases` only fails a job when its lease
expired *and* its owning daemon row is offline, so two classes of job
persisted forever: an **online-but-hung worker** (daemon connection alive
and heartbeating, job progress dead — a wedged `terraform` child, a stuck
planner) and a **daemonless pending job** (queued with no online daemon
that could ever claim it, e.g. fleet scaled to zero or tag-mismatched).
Both now terminalize on a bounded, configurable timeout while preserving
the FAIL-never-requeue rule (applies are not idempotent; a user
re-triggers).

## Detector semantics (`DbStore::reap_timed_out_jobs`)

One pass takes an explicit `now` plus [`JobTimeouts`]
(`crates/libredev-provisionerd/src/store.rs`):

- `hung_after` (default 30 min, `DEFAULT_HUNG_AFTER`): a started job
  fails once `now - last_progress > hung_after`, where last progress is
  the **lease renewal clock** — `lease_expires_at - lease_ttl` — falling
  back to `started_at` when no renewal ever landed. `UpdateJob`
  (`append_logs`/`update_schema`/...) is the only daemon progress signal;
  daemon heartbeats are liveness, not progress, so an online-stuck worker
  still times out. A live (unexpired) lease is live progress by
  definition and is never terminalized, which is why `hung_after` must
  exceed the lease TTL plus reconnect backoff.
- `pending_after` (default 10 min, `DEFAULT_PENDING_AFTER`): a queued job
  fails once it is at least this old *and* no online daemon matching its
  claim domain (same organization, provisioner membership, and the same
  reserved-`scope`/`owner` + tagset-containment rules the claim path
  applies — including the "untagged organization jobs need an ordinary-
  tagless daemon" clause) was seen inside the window. A busy-but-online
  fleet never loses queued work: eligibility means the queue can still
  drain.
- `batch_limit` (default 64, `DEFAULT_TIMEOUT_BATCH_LIMIT`): upper bound
  on jobs terminalized by one pass, shared by both arms. A non-positive
  threshold disables only that arm; `JobTimeouts::DISABLED` (or a
  non-positive batch limit) turns the detector off.

Each candidate is requeued-then-locked: Postgres selects candidates
snapshot-style (`LIMIT batch`), then re-checks status, lease renewal time,
and `updated_at` under `FOR UPDATE SKIP LOCKED` before the terminal
`UPDATE` (whose own `WHERE` re-check is a second guard). A job a daemon
renewed, claimed, or completed concurrently is skipped, never forced.
Terminal effects, both stores: `completed_at` + terminal `Failed`
(or `Canceled`, preserving a prior cancel verdict like the crash reaper),
a terminal error on the row, one ERROR-level line in the job's own log
stream (`stage "Timing out"`), and a projection wake (in-memory store wake
channel / Postgres NOTIFY on `provisioner_job_log` with
`end_of_logs: true`). Offline-owner overlaps resolve to the legacy
precise wording (`provisioner daemon <name> died while running this
job`); the online-stuck case gets `hung_daemon_error`. The legacy
`reap_expired_leases` is untouched and still runs first on every tick.

## HA election (Postgres)

`PgStore::reap_timed_out_jobs` opens with the transaction-scoped advisory
election from `libredev_db::coord`:
`coord::acquire(pool, LockSection::Leader(JobTimeouts::ELECTION_JOB))`
with `ELECTION_JOB = "provisioner-job-timeout-reaper"` (rendered registry
key `leader:provisioner-job-timeout-reaper`; spec 21 section 2.6 "every
replica ticks, exactly one works"). Losing replicas clean-skip with
`Ok(vec![])` and retry on the next tick; the lock is transaction-scoped,
so a crashed winner strands nothing. This mirrors
`libredev-notify`'s retention purger and reuses the existing
`Leader(&'static str)` registry variant, so `libredev-db/src/coord.rs`
is unmodified. As a registry note per that file's convention: the new
deployment-wide sweep is the provisioner-job timeout detector, section
`Leader("provisioner-job-timeout-reaper")`. This is why `libredev-db` moved from
a dev-dependency to a regular dependency of `libredev-provisionerd`
(no cycle: `libredev-db` depends only on `chrono`/`hex`/`sha2`/`sqlx`/
`testcontainers`/`thiserror`/`tracing`).

## Worker liveness integration

- `spawn_reaper` (reaper.rs) now takes a `JobTimeouts` and, after the
  daemon staleness sweep and the legacy lease reap, runs the detector on
  every tick when `JobTimeouts::enabled()`; each terminalized job is
  logged at WARN with its `TimeoutReason` (`HungWorker` /
  `DaemonlessPending`). Store errors are logged, never fatal to the loop.
- `DaemonService` carries `job_timeouts` (default: enabled with the
  defaults above) and exposes `with_job_timeouts(JobTimeouts)`;
  `start_background` passes it through. Hosts that do not want the
  detector (or want operator-tuned thresholds) pass
  `JobTimeouts::DISABLED` or a tuned value.

## Deployment-config wiring and server boot (explicit handoff — not in this lane)

Deliberately **not** changed here:

- `libredev-config/src/lib.rs`: no `provisioner.*` timeout keys yet. A
  follow-up should add `hung_after`/`pending_after`/`batch_limit`
  (0 = disabled) under the provisioner section.
- `libredev-server/src/boot.rs`: builds `ServiceConfig` with an exact
  struct literal (adding a field there would force a boot.rs edit, which
  this lane's constraints forbid), so the thresholds are attached via
  `DaemonService::with_job_timeouts`. Boot should map its config onto
  `JobTimeouts` and hand it to `provisionerd_host`'s spawn path. Until
  that lands, the daemon plane runs the detector with the built-in
  defaults (30 min / 10 min / 64), chosen conservative relative to the
  90 s default lease TTL.

## Tests

- `store.rs` `maintenance_tests`: hung threshold boundary (29 s spared /
  30 s failed), renewal resets the clock, live lease never fails,
  offline-owner overlap keeps the crash wording, daemonless pending
  boundary + never-requeue, ineligible-fleet (wrong org / tag mismatch)
  fails while a covering busy fleet queues, stale daemon contact stops
  rescuing, batch limit bounds each pass (FIFO oldest-first), disabled
  detector and per-arm disables.
- `tests/pg_store.rs` (real-Postgres, skip when unavailable): the same
  arms against real rows — online-but-hung (with the ERROR log line
  asserted in `provisioner_job_logs`), live-lease protection via an aged
  renewal clock, daemonless pending + never-requeue, eligible-fleet
  protection then stale-contact relapse, batch bound across passes, and
  replica exclusion: a peer-held `coord::acquire(LockSection::Leader(
  JobTimeouts::ELECTION_JOB))` guard forces a clean skip with the queue
  untouched, and the next pass after the guard drops reaps.

## Changed files

- `crates/libredev-provisionerd/Cargo.toml` — `libredev-db` moved from
  dev-dependencies to dependencies.
- `crates/libredev-provisionerd/src/store.rs` — `JobTimeouts`
  (+ `DEFAULT_HUNG_AFTER`/`DEFAULT_PENDING_AFTER`/
  `DEFAULT_TIMEOUT_BATCH_LIMIT`/`DISABLED`/`ELECTION_JOB`),
  `TimeoutReason`, `TimeoutFailure`, `hung_daemon_error`,
  `daemonless_pending_error`, the `DbStore::reap_timed_out_jobs` trait
  method, the `InMemoryStore` implementation, `terminalize_timed_out`,
  and unit tests.
- `crates/libredev-provisionerd/src/store/pg.rs` — `PgStore` election +
  `reap_hung_jobs` / `reap_daemonless_pending` /
  `terminalize_timed_out_job` and their recheck row types.
- `crates/libredev-provisionerd/src/reaper.rs` — detector tick after the
  legacy reap; `spawn_reaper` gains the `JobTimeouts` parameter.
- `crates/libredev-provisionerd/src/service.rs` — `DaemonService::
  job_timeouts` + `with_job_timeouts`, threaded into `start_background`.
- `crates/libredev-provisionerd/src/lib.rs` — crate-root re-exports for
  `JobTimeouts`, `TimeoutFailure`, `TimeoutReason`.
- `crates/libredev-provisionerd/tests/pg_store.rs` — the six
  real-Postgres integration tests.

## Validation status

Per this lane's constraints no build, test, or clippy run was performed
(writes only). **Validation is still required** before merge: `cargo
check`/`clippy` for `libredev-provisionerd` (and the unchanged dependents
whose `ServiceConfig` literals must still compile), the in-memory
`store.rs` unit tests, and `cargo test -p libredev-provisionerd
--test pg_store` against a real Postgres to exercise the election,
`FOR UPDATE SKIP LOCKED` rechecks, and NOTIFY wake.

## Addendum — config/boot mapping landed (deployment-policy config-root lane)

Status: **mapping completed** (writes only; validation handed off below).
The `boot.rs` handoff above is resolved; the reaper is now operator-
configurable end to end without touching this crate.

- **Config keys** (`libredev-config`, existing `[provisioner]` section; one
  independent flag/env/TOML binding each, so the inventory, provenance, and
  CLI flag surface pick them up automatically):
  - `provisioner.hung_after` — `--provisioner-hung-after` /
    `LIBREDEV_PROVISIONER_HUNG_AFTER`, default 30 m (1800 whole seconds,
    numerically `DEFAULT_HUNG_AFTER`).
  - `provisioner.pending_after` — `--provisioner-pending-after` /
    `LIBREDEV_PROVISIONER_PENDING_AFTER`, default 10 m, numerically
    `DEFAULT_PENDING_AFTER`.
  - `provisioner.batch_limit` — `--provisioner-timeout-batch-limit` /
    `LIBREDEV_PROVISIONER_TIMEOUT_BATCH_LIMIT`, default 64
    (`DEFAULT_TIMEOUT_BATCH_LIMIT`).
  Durations use the crate-wide whole-second grammar (bare integer or
  `ms`/`s`/`m`/`h`/`d` suffix, unsigned). Zero is the documented disable and
  parses everywhere: a zeroed duration disables that arm only, a zero batch
  limit turns the detector off. Validation rejects only a negative
  `batch_limit` (a typo; 0 is the off switch); negative durations are
  parse-time-impossible at every layer.
- **Boot mapping** (`libredev-server/src/boot.rs`): pure
  `job_timeouts_from_config(&ProvisionerConfig) -> JobTimeouts` maps the
  values verbatim — the config defaults equal the detector's `DEFAULT_*`
  constants, so an unconfigured deployment boots the built-in behavior
  byte-identically; zeroed arms pass through untouched so
  `JobTimeouts::enabled()` remains the detector's own arbiter; whole-second
  durations beyond chrono's range clamp to `TimeDelta::MAX` (a window no job
  ages out of) instead of failing boot.
- **Wiring** (`libredev-server/src/provisionerd_host`, server-side glue
  only; this crate untouched): new
  `spawn_daemon_plane_with_external_auth_and_job_timeouts` /
  `spawn_psk_plane_with_external_auth_and_job_timeouts` chain
  `DaemonService::with_job_timeouts`; boot's daemon-plane spawn site passes
  `job_timeouts_from_config(&state.config.provisioner)`. All pre-existing
  spawn entry points keep their signatures and delegate with
  `JobTimeouts::default()`, so existing embedders and tests are unchanged.
- **Tests (written, not executed)**: config layer — defaults equal the
  detector constants, every layer per knob (suffixes, flags, TOML seconds),
  per-option provenance/precedence, TOML render roundtrip, zero/disabled
  arms per layer, fully-disabled config validates, boundary values (1 s /
  batch 1), negative batch rejected by validation, negative and garbage
  durations rejected at parse by key name. Boot mapping — unconfigured
  equals `JobTimeouts::default()` and `enabled()`, custom values map
  verbatim, zeroed arms equal `JobTimeouts::DISABLED` / per-arm semantics /
  batch-off semantics, oversized windows clamp.
- **Validation handoff**: still required before merge — `cargo check` /
  `clippy` / `fmt` plus `cargo test -p libredev-config -p libredev-server`
  (all new tests are DB-free unit tests). The reaper's own store/pg suites
  are unchanged and their validation status stands as above.


## Addendum (2026-12-23 20:50): config/boot mapping handoff — CODE-COMPLETE, validation pending

The two handoffs assigned to the deployment-policy config-root owner are
now complete **in source**: `libredev-config/src/lib.rs` binds
`provisioner.hung_after` (`--provisioner-hung-after`,
`LIBREDEV_PROVISIONER_HUNG_AFTER`, default 30 min, zero disables the
arm), `provisioner.pending_after` (`--provisioner-pending-after`,
`LIBREDEV_PROVISIONER_PENDING_AFTER`, default 10 min, zero disables the
arm) and `provisioner.batch_limit` (`--provisioner-timeout-batch-limit`,
`LIBREDEV_PROVISIONER_TIMEOUT_BATCH_LIMIT`, default 64, zero disables the
detector), with whole-second parsing and negative-batch refusal;
`boot.rs`'s pure `job_timeouts_from_config` passes the values verbatim to
the daemon-plane spawn (oversized durations clamp to `TimeDelta::MAX`)
and `provisionerd_host/mod.rs` adds external-auth-and-job-timeouts spawn
variants while every existing entry point delegates
`JobTimeouts::default()`. Four config + four boot tests were written but
NOT executed (no build/clippy/fmt). Gate 30 in
`reports/openapi-surface-integration.md` stays OPEN until cargo
test/clippy/fmt and the operator-docs / generated-usage-text
regeneration land.
