# Notification-message & firewall-decision retention lane

Date: 2026-12-23

Bounded, HA-coordinated retention sweeps for two unbounded-growth tables,
each fed by its OWN independent duration knob (mirroring the audit-log
retention lane, `libredev_server::audit::retention`):

1. **Terminal notification messages** (`notification_messages`): rows in a
   terminal status (`sent`, `permanent_failure`, `inhibited`) are hard-deleted
   only after their retention window, while rows that carry the lane's
   relational memory — a `dedupe_key` or a live inbox link — are preserved.
2. **Firewall decision trail** (`agent_network_decisions` +
   `agent_network_sessions`): expired decisions are deleted FIRST and
   childless sessions strictly AFTER, inside the same election transaction,
   so a commit can never expose a decision whose session row is gone.

Both sweeps default to **disabled** (zero duration: no election, no lock, no
delete) and are batch-bounded per pass so a backlog converges over ticks
without stalling the database.

## Files owned by this lane (new)

- `crates/libredev-notify/src/retention.rs` — `NotificationRetention`
  (window knob), `NotificationPurger` + `NotificationPurgeReport`/
  `NotificationPurgeOutcome`, election via
  `LockSection::NotificationRetention`, `spawn_sweeper` periodic task.
  Zero window short-circuits before acquiring anything.
- `crates/libredev-server/src/firewall/retention.rs` — `FirewallRetention`
  (decisions-window knob), `FirewallPurger` + `FirewallPurgeReport`/
  `FirewallPurgeOutcome`, election via `LockSection::FirewallRetention`,
  `spawn_sweeper`. The ordered two-stage pass is the crate-public
  `purge_expired_tx` so tests (and future schedulers) can drive it inside a
  caller-owned transaction.
- `crates/libredev-notify/tests/retention_pg.rs` — 8 real-Postgres tests
  (see matrix below; skips cleanly when Docker/Postgres is unavailable).
- `crates/libredev-server/tests/firewall_retention_pg.rs` — 7 real-Postgres
  tests (see matrix below; same skip behavior).

## Files owned by this lane (modified)

- `crates/libredev-notify/src/store.rs` — added `TERMINAL_STATUSES`
  (`sent`, `permanent_failure`, `inhibited` — the spec 16 terminal half of
  the status CHECK) and `Store::purge_expired_terminal_tx`: one bounded
  statement (candidate `SELECT … ORDER BY COALESCE(updated_at, created_at),
  id LIMIT $n` feeding a `DELETE … USING`), refusing a non-positive window
  or batch before any delete. Predicates, all in the one statement:
  terminal status only (`pending`/`leased`/`temporary_failure` survive at
  any age); strict cutoff (`< now - window`, so a row exactly at the cutoff
  survives); `dedupe_key IS NULL` (the row IS the unique-constraint dedupe
  memory enqueue-time `ON CONFLICT DO NOTHING` relies on — deleting it would
  silently re-arm duplicate delivery); and no live `inbox_notifications`
  row referencing the message (`deleted_at IS NULL`), so the inbox keeps
  its deep-link. A soft-DELETED inbox row is not a live relationship and
  does not pin the message.
- `crates/libredev-notify/src/dispatcher.rs` — `Dispatcher::with_retention`:
  every `tick` runs one bounded purge pass BEFORE the pause gate and before
  claiming. Outcomes are logged, never propagated (a retention outage must
  not stall delivery); a paused deployment still converges its terminal
  backlog; a disabled purger is a no-op.
- `crates/libredev-notify/src/lib.rs` — `pub mod retention;` + re-exports
  (`NotificationRetention`, `NotificationPurger`, report/outcome,
  `DEFAULT_PURGE_BATCH_LIMIT`) and `TERMINAL_STATUSES` from `store`.
- `crates/libredev-server/src/firewall/store.rs` — two stage statements:
  - `purge_expired_decisions_tx`: bounded delete of decisions whose
    server-arrival `created_at` predates the cutoff, oldest arrival first
    by walking the `sequence_number` bigserial PK — no new index, and
    arrival time (never the agent-supplied `captured_at`) is the retention
    clock so replayed batches with skewed capture clocks cannot age out
    freshly stored rows.
  - `purge_childless_sessions_tx`: bounded delete of sessions started before
    the cutoff that currently have NO decision rows ("childless" is
    evaluated against the post-decision-delete state within the same
    transaction). A session with any surviving in-window decision keeps its
    parent row, preserving every read path that joins decisions to
    sessions.
- `crates/libredev-server/src/firewall/mod.rs` — `pub mod retention;` +
  re-exports.

## Ordering and durability contract (firewall)

`purge_expired_tx` runs, inside the single election transaction:

1. `purge_expired_decisions_tx` (children first), then
2. `purge_childless_sessions_tx` (parents, only once childless).

Consequences, each pinned by a test: decisions are never observable without
their session at any commit point (no orphan probe ever returns > 0, even
mid-transaction); a session dies only after its whole trail is gone; with a
batch limit smaller than one session's trail, the session stage deliberately
deletes 0 that pass and follows on the pass that removes the last decision.
`agent_network_decisions.session_id` carries no DB FK (it predates
retention), so this statement order IS the referential guarantee — do not
reorder the stages.

## HA coordination

Both purgers run their deletes on the transaction of a
`libredev_db::coord` election guard (`pg_try_advisory_xact_lock`, one
transaction-scoped lock per sweep): exactly one replica per section per
pass; losers cleanly skip (`Locked`) and delete nothing; a crashed holder's
uncommitted pass rolls back through connection cleanup so a restarted pass
re-runs the full batch (no half-deletes); an explicit guard rollback frees
the section and restores every row. The commit of the election transaction
is the single durability point for the sweep.

## Shared files already touched (coordinate before editing)

- `crates/libredev-db/src/coord.rs` — `LockSection::NotificationRetention`
  ("notification-retention") and `LockSection::FirewallRetention`
  ("firewall-retention") plus their pinned key literals in
  `keys_are_stable` (durable coordination material — never re-derive).
- No migration: inspection of `0002`/`0004`/`0007` (notifications: `status`
  CHECK incl. all six statuses, `updated_at`, `dedupe_key text UNIQUE`,
  `inbox_notifications.message_id`/`deleted_at`, no FK to
  `notification_messages`) and `0032` (firewall: `created_at` arrival
  default, bigserial PK, `started_at`) proves every predicate uses an
  existing column. Index dependence is intentionally avoided beyond the PK
  walk: the notification candidate scan reuses `status` (already leading in
  `notification_messages_due_idx`) and is batch-bounded either way.
- Nothing else: no OpenAPI surface, generated file, health file,
  `authn/pg_store.rs`, or `libredev-config`/`boot.rs` edit (see handoff).

## Test matrix (written, NOT executed — see Validation)

`crates/libredev-notify/tests/retention_pg.rs`:

| Required area | Test |
| --- | --- |
| terminal vs pending/leased | `purge_removes_only_terminal_rows_past_the_window` (+ `dispatcher_tick…` for leased-adjacent pending) |
| retention boundary (strict `<`) | `retention_boundary_is_strict` |
| dedupe/inbox preservation | `dedupe_keyed_and_inbox_linked_messages_are_preserved` (live vs soft-deleted inbox row, both terminal statuses with keys) |
| batch bounds | `batch_limit_bounds_each_pass` (backlog converges over ticks) |
| disabled window takes no lock | `zero_window_disables_the_sweep_without_locking` |
| HA peer lock + crash restart | `peer_holder_locks_the_sweep_and_restart_reopens_it` |
| rollback (plain tx + guard) + argument refusal | `failed_pass_rolls_back_everything` |
| dispatcher retention integration | `dispatcher_tick_runs_the_purge_and_never_stalls_delivery` (purge before pause gate; pending never purged; disabled purger no-op) |
| config/redaction | `purge_projection_carries_no_message_content_or_identity` (payload/dedupe/user/template/id canaries) |

`crates/libredev-server/tests/firewall_retention_pg.rs`:

| Required area | Test |
| --- | --- |
| decision-before-session ordering | `decisions_purge_first_and_only_childless_sessions_follow` (+ in-tx orphan probe in the rollback test) |
| childless vs session-linked records | same test (mixed trail, fully drained, born-childless, young childless) |
| retention boundary for both stages | `retention_boundary_is_strict_for_both_stages` |
| batch bounds + ordering across passes | `batch_bounds_converge_the_session_only_after_its_trail_clears` |
| disabled window takes no lock | `zero_window_disables_the_sweep_without_locking` |
| HA peer lock + crash restart | `peer_holder_locks_the_sweep_and_restart_reopens_it` |
| rollback (plain tx + guard) + argument refusal | `rollback_restores_everything_and_rejects_unbounded_arguments` |
| redaction | `purge_projection_carries_no_trail_content_or_identity` (destination/organization/session canaries; knob projection is window-only) |

## Handoffs intentionally left by this lane

This lane is forbidden from touching `libredev-config/src/lib.rs` and
`boot.rs`; the workers consume plain durations so the settings/boot lanes
only add plumbing, never logic:

1. **Settings lane** (`crates/libredev-config/src/lib.rs`, `RetentionConfig`):
   add two independent durations following the existing
   `audit_logs`/`connection_logs` pattern exactly —
   - `notification_messages: Duration`, default `Duration::ZERO` (disabled;
     unlike `audit_logs`, this sweep deletes user-visible inbox-adjacent
     data so it stays opt-in),
   - `firewall_decisions: Duration`, default `Duration::ZERO`.
   Add the `apply_overrides` registry entries
   `"retention.notification_messages"` / `"retention.firewall_decisions"`
   beside the existing `set_duration_secs` lines, extend
   `RetentionConfig::enabled` or (better, to keep opt-ins independent) add
   per-sweep `*_enabled()` helpers, and extend
   `crates/libredev-config/src/tests.rs` (`retention_defaults_zero_and_custom_durations`
   already covers the pattern: TOML, flags, zero-disable).
2. **Boot/scheduler wiring** (`crates/libredev-server/src/boot.rs`, beside
   the `AuditPurger`/`ExpiredKeyPurger` blocks at `boot.rs:571-592`):
   - Firewall: `if cfg.retention.firewall_decisions_enabled() {
     sweeper_tasks.push(Arc::new(crate::firewall::retention::FirewallPurger::
     new(db.clone(), FirewallRetention { decisions: cfg.retention.
     firewall_decisions })).spawn_sweeper(FIREWALL_RETENTION_SWEEP_INTERVAL)); }`
     — a standalone sweeper is correct here (no dispatcher owns the trail).
   - Notifications, pick ONE (do both and each replica purges twice per
     interval — harmless under the election, wasteful):
     attach `.with_retention(Arc::new(NotificationPurger::new(notify_store,
     NotificationRetention { window: cfg.retention.notification_messages })))`
     to `notify_dispatcher` where it is built (`boot.rs:518`), or push its
     `spawn_sweeper(NOTIFICATION_RETENTION_SWEEP_INTERVAL)` into
     `sweeper_tasks`. Both keep the sweep a per-deployment singleton via
     the coord lock.
   - Interval constants follow `AUDIT_RETENTION_SWEEP_INTERVAL` (600 s)
     scale; `DEFAULT_PURGE_BATCH_LIMIT` is 1_000 per table per pass.
3. **Docs**: the new `LockSection` registry lines carry their owning module;
   spec 21's singleton-loop list should name
   `notification-retention`/`firewall-retention` when the docs lane next
   touches it.

## Validation status

All code and tests in this lane are **written but not executed**: this lane
operates write-only (no build, test, or format commands run). Before merge,
the owning coordinator must run at least:

- `cargo test -p libredev-notify --test retention_pg`
- `cargo test -p libredev-server --test firewall_retention_pg`
- `cargo test -p libredev-db coord` (pinned lock-key literals) and the
  existing `notify_pg`/`firewall_pg` suites for regressions,
- `cargo clippy`/`rustfmt` on the touched crates.

Static consistency WAS inspected in-lane: every schema column, CHECK value,
index, and FK assumption used by the purge SQL was verified against
migrations `0002`/`0004`/`0007`/`0032`; the coord API (`acquire`, `Guard`,
key pins), the test-crate imports (`libredev_db` root re-exports,
`start_or_skip`, `MigrateOutcome::applied`), and the store/dispatcher APIs
used by the tests (`Store: Clone`, `put_template`, `set_notifier_paused`,
`NotifyError: From<sqlx::Error>`) all match the test code as written.
