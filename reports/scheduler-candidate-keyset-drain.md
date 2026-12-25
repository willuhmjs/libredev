# Scheduler candidate keyset drain (gate 163)

Date: 2026-12-25

## Finding closed

The scheduler previously used one `ORDER BY w.id LIMIT $2` candidate query. A
full page of lower-UUID rows whose locked re-plan was a persistent no-op could
therefore hide every later due workspace indefinitely. This change drains all
keyset pages while preserving the existing per-workspace advisory lock, row
lock, locked snapshot, and `plan()` re-check.

## Exact sweep contract

- `sweep_once(now, batch)` retains minute-clock truncation. `batch.max(1)` is
  now the **candidate page size**, not a per-sweep candidate/action cap.
- The first page has a NULL cursor. Every page uses
  `($5::uuid IS NULL OR w.id > $5)`, `ORDER BY w.id`, and `LIMIT $2`.
- The cursor becomes the greatest ID **selected** in the page before any of
  that page's actions execute. It advances for `Acted`, `NoAction`,
  `Superseded`, `LockHeld`, and per-workspace error outcomes alike.
- Each nonempty page is executed with `buffer_unordered(DEFAULT_BATCH)`, where
  `DEFAULT_BATCH == 10`. This is strictly the execution-concurrency bound; it
  does not limit the number of pages or candidates. A caller-provided page size
  does not raise that bound. Pages and their outcome vectors bound candidate
  memory to one page.
- Draining stops only when a keyset query returns no rows, including after a
  short page. `SweepReport::considered` is the total number of selected rows
  across all pages. Telemetry still finishes once per successful sweep.
- An ID is selected at most once per sweep. Persistent no-op rows therefore
  cannot cause repeated selection or prevent higher IDs from being reached.
  Offset-style movement is not used, so updates/deletions before the cursor do
  not shift later rows out of the next page.
- Every selected row is still re-planned from its locked snapshot. A row that
  stops being eligible after selection resolves as a no-op rather than acting
  from stale candidate data.
- If a writer makes a row eligible at or below the current cursor after that
  row's page, consideration is deferred to the next sweep. A newly eligible row
  above the cursor can be selected by a later page in the same sweep. There is
  no high-water snapshot: continuing inserts above the cursor can extend a
  drain until an empty-page observation.
- Per-workspace failures remain isolated and counted. A candidate-query error
  on a later page is returned immediately; actions from earlier pages may
  already have committed independently.

Production wiring is unchanged: the default page size/concurrency reference is
10 and the tick remains 60 seconds. No boot or configuration file was edited.

## Candidate/rule alignment

The candidate SQL remains coarse where locked re-planning is intentional:

- Failure cleanup now requires `w.dormant_at IS NULL`, matching `plan()`.
- Dormancy excludes latest jobs in `pending`, `running`, or `canceling`, the
  same active states for which `plan()` returns no action.
- Autodelete excludes those active states and suppresses a latest failed
  `delete` during the 24-hour retry backoff. The SQL binds
  `auto_delete_retry_after().num_milliseconds()` from `rules.rs`, so the
  candidate and rule use one duration source. A NULL completion time is not in
  backoff, and exactly 24 hours is retry-eligible, matching `plan()`.
- No blanket `lock_autostart`/`lock_autostop` or owner-activity predicate was
  added. Locked rows can still be re-planned, suspended-owner immediate
  autostop remains available, and suspension remains a `lock_autostop`
  security override.
- Autostop/deadline/`max_deadline_at` predicates and gate-143 deadline rule
  semantics were not changed. Autostart cursor maintenance and action priority
  were not changed.

`rules.rs` itself needed no semantic edit; the runner imports its existing
`auto_delete_retry_after()` function.

## Files changed

- `crates/libredev-server/src/scheduler/runner.rs`
- `crates/libredev-server/tests/scheduler_pg.rs`
- `reports/scheduler-candidate-keyset-drain.md` (new)

No generated file, Cargo file, migration, boot/config file, workspace
deadline/scheduling module, build/project/realtime file, ledger, feature list,
or continuation file was edited.

## Real-PostgreSQL tests written (not run)

Six focused tests were added to `tests/scheduler_pg.rs`:

1. `keyset_drain_prevents_persistent_noops_from_starving_due_work`
   - Seeds 12 persistent lower-UUID locked-autostop no-op rows with page size
     10, plus later due autostop and autostart rows.
   - Requires both later actions in the first drain, then adds another due
     autostop/autostart pair and requires both in a subsequent sweep.
   - Also verifies ordinary `lock_autostop` rows remain unchanged.
2. `keyset_drain_preserves_locked_replanning_and_suspension_override`
   - Places a suspended owner's locked running workspace behind 12 active-owner
     locked no-op rows and requires the suspended workspace alone to stop.
3. `active_job_is_not_a_dormancy_candidate`
   - Requires an idle row with a pending latest job not to be selected or
     mutated, then terminalizes that job and requires dormancy to act.
4. `autodelete_candidate_honors_failed_delete_backoff`
   - Requires a 23-hour-old failed delete not to be selected, exact 24-hour
     eligibility to enqueue one retry, and the resulting active delete not to
     become a persistent no-op candidate.
5. `keyset_cursor_is_stable_when_a_later_page_updates_an_earlier_row`
   - Uses a transactional action hook to unlock an earlier row from a later
     page. Requires no duplicate selection in that sweep, deferral of the new
     eligibility behind the cursor, and action on the next sweep.
6. `keyset_drain_retains_ten_way_execution_concurrency_bound`
   - Drains 25 rows at page size 10 with a barrier/high-water action hook.
     Requires 25 considerations and calls, exactly ten overlapping executions,
     and no eleventh concurrent action.

The fixtures use ordered UUIDs with distinct first-eight-byte advisory-lock
prefixes, avoiding artificial lock contention between deterministic IDs.

## Validation handoff (required; not performed here)

This was a write-only change. No cargo/rustc/pnpm command, test, build,
compilation, generator, formatter, migration, network operation, live system,
commit, push, deploy, or OpenAPI-SDK generation was run. Review was limited to
manual inspection and `git diff --check`; the tests are not represented as
passing.

Run the focused checks with the repository's real PostgreSQL test harness
available (and confirm the tests did not skip for lack of Postgres):

```sh
cargo test -p libredev-server --lib scheduler::rules::tests
cargo test -p libredev-server --lib scheduler::runner::tests
cargo test -p libredev-server --test scheduler_pg
cargo check -p libredev-server --lib
cargo clippy -p libredev-server --lib --test scheduler_pg -- -D warnings
cargo fmt --all -- --check
```

In particular, validate the new multi-page report counts, the exact 24-hour
boundary, the mid-sweep update deferral, and the barrier-based concurrency test
against real PostgreSQL before merging.
