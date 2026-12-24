# Scheduler suspension autostop and autostart-aware TTL

Date: 2026-12-23

## Findings closed

### 1. Suspended owners' running workspaces

- `scheduler/rules.rs` now carries an explicit `owner_suspended` snapshot fact.
  At the existing autostop priority, a non-dormant workspace whose latest build
  is a succeeded `start` is enqueued with the existing `autostop` stop reason as
  soon as its owner is suspended; `deadline_at` is not required.
- `scheduler/runner.rs` adds the corresponding candidate-scan disjunct and
  selects `(u.status = 'suspended')` into the locked snapshot. The scan remains
  bounded and ordered exactly as before, and the existing advisory lock, row
  re-plan, active-build guard, RBAC, audit, and notification paths are unchanged.
- Failed jobs, active/in-flight jobs, succeeded stops, dormant workspaces, and
  prebuilds do not take the suspension autostop arm. Existing failed-job cleanup
  remains available after its own TTL.

**Policy decision for main review:** suspension is an explicit security override
of `lock_autostop`. Coder's suspended-owner rule is unconditional and the Coder
reference has no corresponding lock gate. Libredev's `lock_autostop` therefore
still suppresses ordinary deadline stops and reminders, but cannot keep compute
running for a suspended owner. This is an intentional difference from the
previous Libredev lock behavior and is pinned by unit and PostgreSQL tests.

### 2. Shared autostart-aware deadline targets

A new `workspaces/deadline.rs` module is the single Rust target calculation used
by both initial start enqueue and activity recording:

- Effective TTL is the workspace `auto_stop_ttl_ms` when
  `templates.allow_user_autostop` is true, falling back to
  `templates.default_ttl_ms` when the workspace value is absent. When user
  autostop is disallowed, the template default is always used. An explicit zero
  remains distinct from an absent override.
- The next allowed autostart uses the durable `next_start_at` cursor while it is
  future and allowed, with the existing zoned cron and template block-day policy
  used to repair missing, stale, or blocked cursors. Invalid legacy cron data
  disables only the refinement rather than failing the build/activity write.
- The ordinary target is `now + TTL` for an initial start and
  `now + activity_bump_ms` for activity. Only when that target strictly crosses
  a future allowed autostart does the target become `autostart + effective TTL`.
  A past stored cursor is recomputed; absent, boundary-equal, or unavailable
  future autostarts leave the ordinary target intact.
- Initial max-deadline capping is preserved. Activity retains the existing
  forward-only `target > locked deadline` predicate and re-clamps against the
  current locked `max_deadline_at` at write time, so concurrent bumps and manual
  extensions cannot move a deadline backwards or past its cap.
- Prebuild deadline targets remain disabled. Zero-TTL initial behavior and the
  existing no-deadline/no-activity-bump behavior are preserved.

The activity example is pinned explicitly: an eight-hour TTL, a one-hour activity
window, and an autostart 30 minutes away produce an 8-hour-30-minute target
(`autostart + 8h`), not a one-hour bump.

## Files changed

- `crates/libredev-server/src/scheduler/rules.rs`
- `crates/libredev-server/src/scheduler/runner.rs`
- `crates/libredev-server/src/builds/enqueue.rs`
- `crates/libredev-server/src/workspaces/usage.rs`
- `crates/libredev-server/src/workspaces/deadline.rs` (new shared module)
- `crates/libredev-server/src/workspaces/mod.rs` (module registration only)
- `crates/libredev-server/tests/scheduler_pg.rs`
- `crates/libredev-server/tests/workspace_usage_pg.rs`
- `reports/scheduler-suspension-autostart-ttl.md`

Focused tests added include suspended-owner candidate discovery and immediate
stop, succeeded-start versus failed/active/dormant/stopped eligibility, the
lock-autostop security override, initial crossing/past/absent/blocked-day cases,
workspace versus template TTL and `allow_user_autostop`, the 8h+30m activity
crossing, max caps, monotonicity, prebuild exclusion, and enqueue/activity
wrapper parity.

No public route, migration, generated file, OpenAPI surface, authorization core,
boot/configuration, agent credential, listener, mesh, provisioner-cancellation,
CLI, or Svelte file was changed. Coder was used only as a behavioral reference;
no enterprise-licensed implementation was copied.

## Validation still required (not run)

This was a write-only change under the subagent restriction. No build, test,
formatter, linter, database suite, commit, or deployment command was executed.
Run the focused Rust checks and the real-PostgreSQL suites before merging:

```sh
cargo test -p libredev-server --lib workspaces::deadline::tests
cargo test -p libredev-server --lib scheduler::rules::tests
cargo test -p libredev-server --test scheduler_pg
cargo test -p libredev-server --test workspace_usage_pg
cargo check -p libredev-server --lib
cargo clippy -p libredev-server --lib --tests -- -D warnings
cargo fmt --all -- --check
```

The PostgreSQL tests require the repository's real test-Postgres harness; they
must not be treated as validated by this report.
