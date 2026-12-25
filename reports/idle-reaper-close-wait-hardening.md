# Idle-reaper close-wait hardening (gate 122)

## Scope and pre-existing gate 109 baseline

This is a narrow WRITE ONLY follow-up to the gate 109 inspection. The following
were already present and are not redesigned here:

- `SqlxIdlePool::try_reap_one` in `crates/libredev-db/src/idle_reaper.rs` retains
  the inspected fair `try_acquire` → `detach` → `sqlx::Connection::close(conn)`
  sequence.
- `SqlxIdlePool::wait_closed` retains the real `sqlx::__rt::timeout` around
  `PgPool::close_event()`.
- The lazy-`PgPool` regression test and its 60-second reaper interval were
  pre-existing. Its single `tokio::task::yield_now()` before `pool.close()` did
  not establish that the reaper had entered `wait_closed`.
- The module documentation previously described a server shutdown pool-close as
  the reaper's stop signal even though that serving-path behavior was not
  established by the inspection.

## Gate 122 edits

### Deterministic close-wait handshake

Added `SignaledSqlxPool` only inside the existing `#[cfg(test)]` test module.
It delegates `num_idle`, `is_closed`, and `try_reap_one` to `SqlxIdlePool`; its
`wait_closed` implementation boxes and pins the actual future returned by
`SqlxIdlePool::wait_closed` and polls that future through `std::future::poll_fn`.
When the real SQLx wait returns `Poll::Pending`, the wrapper takes a one-shot
sender from a test-only `Mutex<Option<…>>` and notifies the test. `Poll::Ready`
is passed through unchanged, and taking the sender makes the notification
one-shot. No production type, function signature, or production execution path
was changed.

`pool_close_interrupts_sqlx_reaper_wait` now waits for that notification before
calling `pool.close().await`. Thus the real lazy pool's `close_event()` wait has
already been polled and is pending when close is requested. The test retains:

- `PgPool::connect_lazy("postgres://postgres@localhost/postgres")`, so no
  database connection or network access is needed;
- the real `SqlxIdlePool::wait_closed`/`close_event()` implementation;
- the 60-second reaper interval; and
- the one-second timeout around the reaper join, retaining the assertion that
  close interrupts the long wait rather than waiting for the interval.

The one-second timeout around the handshake is only a failure guard against a
task that never reaches the wait. Neither it nor any sleep or scheduler yield is
used as evidence that the wait was entered.

### Documentation

Narrowed the module comment to the proven explicit `Pool::close` behavior and
added an explicit statement that it does not establish that any particular
server shutdown path calls `Pool::close`. Server shutdown remains a separate
review; this change does not claim that shutdown integration is fixed.

## Why the old test was nondeterministic

`yield_now()` only yields the current task to the scheduler. It does not prove
that the newly spawned reaper was polled, completed its initial `is_closed`
check, or reached `wait_closed`. If `pool.close()` won that race, the reaper
could exit through the initial closed-pool check and the old join assertion
would still pass without interrupting an existing 60-second wait. The old test
was therefore a shutdown smoke test, not deterministic regression proof of
close-event interruption.

The new handshake removes that ambiguity: close is not called until the real
SQLx wait future has returned `Pending`. A passing join afterward demonstrates
that the already-pending close wait was interrupted.

## Tests written but not run

- `pool_close_interrupts_sqlx_reaper_wait` — rewritten with the pending-wait
  one-shot handshake described above; **written, not run**.
- No additional test functions were added. The following existing tests were
  preserved without logic changes and were also **not run** in this gate:
  - `trims_surplus_idle_down_to_the_bound`
  - `never_reaps_at_or_below_the_bound`
  - `yields_to_queued_acquirers_instead_of_stealing`
  - `exits_immediately_on_a_pool_that_is_already_closed`
  - `zero_bound_keeps_no_idle_connections`

No cargo, rustc, test, build, compilation, formatter, generator, migration,
network/live-system, commit, push, deploy, or OpenAPI/SDK regeneration command
was run.

## Validation status and remaining work

**Gate 109 remains validation-pending.** This gate did not execute or revalidate
the gate 109 production fix or its tests, and no passing result is claimed here.
The rewritten regression and the preserved idle-reaper tests still need to be
compiled and executed by a later validation lane, including the focused
`idle_reaper` test target and an appropriate `libredev-db` check. Server/CLI
shutdown integration also remains outside this gate and must not be inferred
from the explicit `Pool::close` test.

## Files changed

- `crates/libredev-db/src/idle_reaper.rs` — test-only synchronization, the
  focused regression-test update, and the narrowed module documentation.
- `reports/idle-reaper-close-wait-hardening.md` — this report.

No other source, test, generated, ledger, feature, continuation, pool, shutdown,
CLI, or server files were edited.
