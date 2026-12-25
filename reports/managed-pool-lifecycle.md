# Managed pool lifecycle (gate 144, with gate 122 follow-up)

## Status and scope

**Code and tests written; no compilation or execution performed.** This lane adds an additive managed DB lifecycle primitive in `libredev-db`; it does not integrate server or CLI shutdown and does not claim that application-wide graceful drainage is complete.

Only these files were edited in this lane:

- `crates/libredev-db/src/idle_reaper.rs`
- `crates/libredev-db/src/pool.rs`
- `reports/managed-pool-lifecycle.md` (new)

The pre-existing gate 122/123 worktree edits in the first two files were preserved. No `aws_iam.rs` change was necessary: AWS rotation is spawned in `pool.rs`. No crate-root re-export was added because `lib.rs` was outside this lane's ownership.

No server boot/lib/health/metrics/shutdown file, CLI file, Cargo/generated file, ledger, feature list, continuation file, or prior report was edited.

## Exact public API for gates 145/146

The new items are available through the already-public `libredev_db::pool` module (not yet through crate-root re-exports):

```rust
use libredev_db::pool::{
    ManagedPool, ManagedPoolShutdown, ManagedTaskShutdown, ManagedTaskStatus,
    PoolCloseStatus, connect_managed, connect_refreshing_managed,
};

pub async fn connect_managed(
    config: PoolConfig,
) -> Result<ManagedPool, PoolError>;

pub async fn connect_refreshing_managed(
    config: PoolConfig,
    connector: CredentialConnector,
) -> Result<ManagedPool, PoolError>;

impl ManagedPool {
    pub const fn pool(&self) -> &PgPool;

    pub async fn shutdown(
        self,
        remaining: Duration,
    ) -> ManagedPoolShutdown;
}

impl ManagedPoolShutdown {
    pub fn is_clean(&self) -> bool;
    pub fn forced_abort_requested(&self) -> bool;
    pub fn timed_out(&self) -> bool;
}
```

`ManagedPoolShutdown` has these public fields:

```rust
pub struct ManagedPoolShutdown {
    pub pool_close: PoolCloseStatus,
    pub idle_reaper: Option<ManagedTaskShutdown>,
    pub token_rotation: Option<ManagedTaskShutdown>,
    pub deadline_exceeded: bool,
}

pub struct ManagedTaskShutdown {
    pub status: ManagedTaskStatus,
    pub abort_requested: bool,
}
```

`PoolCloseStatus` is `Completed` or `TimedOut`. `ManagedTaskStatus` is `Joined`, `Panicked`, `Cancelled`, `JoinTimedOut`, or `UnsupportedRuntime`.

The existing unmanaged signatures remain exactly:

```rust
pub async fn connect(config: PoolConfig) -> Result<PgPool, PoolError>;

pub async fn connect_refreshing(
    config: PoolConfig,
    connector: CredentialConnector,
) -> Result<PgPool, PoolError>;
```

`bootstrap_pool` also remains unmanaged. There is intentionally no new `bootstrap_managed_pool` in this lane.

Within the crate, `idle_reaper::spawn` now returns `crate::pool::TaskHandle` (a crate-private alias for SQLx's runtime `JoinHandle<()>`) instead of discarding it. `spawn_token_rotation` likewise returns its handle. Managed constructors store both optional handles in `ManagedPool`.

## Ownership and unmanaged compatibility

- `ManagedPool` solely owns the pool handle and the optional idle-reaper/AWS-rotation join handles. It is not `Clone`. Both the owner and `ManagedPoolShutdown` are `#[must_use]` so discarding the owner or ignoring its evidence produces a diagnostic.
- Callers use `owner.pool().clone()` for application state while retaining the owner at the composition root. `shutdown(self, ...)` consumes the owner, preventing a second join attempt through the same value.
- There is no closing `Drop` implementation and no `AppState` integration. Dropping a managed owner is not represented as graceful shutdown.
- The unmanaged constructors use the same probe/retry/construction paths, then destructure the internal owner and drop its task handles. SQLx 0.9.1's Tokio handle drop detaches rather than aborts; neither conversion nor handle drop calls `Pool::close`. Thus existing unmanaged callers retain their source signature and detached-task behavior.
- The reaper and rotation futures still hold strong `PgPool` clones for their lifetimes. A normal managed join observes task termination and therefore releases those clones. External pool clones and independently spawned owners are not tracked by this primitive.

## Shutdown, timeout, panic, and error analysis

### Normal path

`shutdown` calls `Pool::close` before its first await. In SQLx 0.9.1 this synchronously marks the pool closed and notifies close-event listeners, refusing new acquisitions and waking waiters. The close future, reaper join, and rotation join are then polled **concurrently under one caller-supplied `remaining: Duration` budget**.

The normal reaper and rotation stop signal is `close_event`, not abort. Joining the reaper waits for any in-progress detached reap/connection close to finish before its strong pool clone is released. Joining rotation can wait for an in-progress signer/refresh operation; signer failures retain the existing log-and-retry behavior.

### Deadline and forced fallback

If the single budget expires:

1. Only owned tasks without an observed terminal result are aborted.
2. Close and both task joins receive one synchronous, non-blocking final poll with a no-op waker.
3. The function returns without another timed or unbounded await.

The report preserves partial results. `deadline_exceeded` records that the normal budget expired even if the final poll then observed a terminal result. `abort_requested` is per task. `JoinTimedOut` means no terminal join result was confirmed; it does not claim that abort completed. `PoolCloseStatus::TimedOut` means the pool is closed to new acquisitions but graceful close/drain did not complete within budget.

Abort is therefore a forced fallback, not the first-line stop. A forced/timeout report is not clean and must not be presented as graceful drainage.

### Panic and error paths

SQLx 0.9.1's generic runtime `JoinHandle` await maps Tokio join failure through `expect`, which can panic. The managed shutdown instead polls the inner Tokio join handle directly and classifies `JoinError` as `Cancelled` or `Panicked`; the shutdown caller does not re-panic on an owned task's panic. The task's panic hook may still run. A non-Tokio SQLx runtime handle is reported as `UnsupportedRuntime` rather than silently awaited through the panicking convenience implementation.

`Pool::close` itself has infallible `()` output; close completion versus timeout is represented by `PoolCloseStatus`. Existing connect/probe/URL/credential errors remain `PoolError` with unchanged retry classification. Existing reaper connection-close debugging and AWS rotation signer-warning behavior are unchanged; those operational errors are not reinterpreted as successful application-wide drainage.

## What is and is not drained

When `pool_close == Completed`, SQLx's close future finished its defined pool scope: idle pool connections were gracefully closed and checked-out **pool** connections were returned or closed. SQLx close waits for checked-out pool connections; it does not cancel arbitrary queries running on them.

When an owned task report is `Joined`, that specific reaper or rotation task returned and released its strong pool clone.

This primitive does **not**:

- cancel arbitrary queries or direct/non-pool connections;
- stop or drain LISTEN consumers/supervisors;
- stop probers, daemons, server background tasks, or CLI work;
- close other pools or independently owned pool constructors;
- prove that a server/CLI composition root called `shutdown`; or
- turn `is_clean()` into an application-wide `is_drained()` claim.

`is_clean()` means only that this pool close completed and every task spawned into this owner joined normally without deadline, abort, panic, cancellation, or unsupported-runtime outcome. Gate 145 must own the other server tasks; gate 146 must invoke this API at the CLI composition root.

## Gate 122 bounded-close follow-up

`pool_close_interrupts_sqlx_reaper_wait` retains the real lazy `PgPool`, the 60-second reaper interval, and the `SignaledSqlxPool` one-shot handshake triggered only when the actual SQLx close-event future returns `Poll::Pending`.

The previously unguarded `pool.close().await` now has its own one-second timeout. Close and join results are matched together, including the join's outer timeout and inner `JoinError`. If close times out, the test requests handle abort as test cleanup and still performs a bounded join before panicking. Thus a close-side failure cannot leave an unbounded close or join await. Abort in this failing-test cleanup is not the production shutdown strategy.

The deterministic pending-wait handshake is unchanged; no sleep or scheduler yield was substituted for it.

## Tests written but NOT run

New focused tests in `pool.rs`:

1. `unmanaged_connect_signatures_and_detached_conversion_remain_compatible` — compile-time argument/`PgPool` output checks for both unmanaged constructors and verification that unmanaged conversion does not close the pool.
2. `managed_owner_retains_reaper_and_explicit_close_joins_it` — retains the real spawned reaper handle, explicitly closes while another strong pool clone remains alive, joins without abort, and verifies prompt `PoolClosed` on a later acquisition.
3. `managed_shutdown_timeout_uses_forced_abort_and_reports_join_outcome` — uses a pending owned task to exercise deadline expiry, forced abort request, and confirmed-cancellation versus honest join-timeout reporting.
4. `managed_shutdown_reports_owned_task_panic_without_repanicking` — verifies panic classification and a non-clean report.
5. `managed_owner_retains_and_joins_aws_rotation_without_network` — uses the real rotation spawn with a far-from-expiry token and lazy pool; verifies close-event join and zero signer calls.
6. `managed_connect_rejects_invalid_idle_bound_before_any_io` — exercises the new stock managed constructor's pre-I/O validation.
7. `managed_connect_refreshing_rejects_invalid_bounds_before_signing_or_io` — exercises the new AWS managed constructor's pre-signing/pre-I/O validation.

Updated focused test in `idle_reaper.rs`:

8. `pool_close_interrupts_sqlx_reaper_wait` — retains the real `Pending` handshake and lazy no-network fixture, now with bounded close and bounded outer/inner join handling.

All eight are **written but not run**. No passing result is claimed. The new lifecycle tests use lazy pools and do not intentionally contact Postgres or AWS. Successful real-Postgres construction through both public managed constructors remains a separate integration-validation need; the unit fixtures assemble owners around the real spawn functions to avoid network access.

## Integration handoffs

### Gate 145 — server

- Retain `ManagedPool` at the server composition root and pass `owner.pool().clone()` into application state; do not hide the owner or close in `AppState::drop`.
- Add explicit ownership and bounded stop/join for LISTEN, prober, daemon, and other server background tasks. Their absence is unchanged by this lane.
- Invoke `shutdown(remaining)` with the actual remaining server deadline and inspect the full report. Do not claim full graceful drainage unless those separate owners are also stopped and the DB report is acceptably clean.
- No server file was edited here.

### Gate 146 — CLI

- At the composition root, select `connect_managed` / `connect_refreshing_managed`, retain the owner independently of short-lived pool clones, and run the same explicitly awaited bounded cleanup on success and every post-connect error path.
- Include OIDC migration and assembly/bind/serve error paths in that later review. Direct connections or other constructors not created by these two managed variants are outside this owner and need separate treatment.
- `bootstrap_pool` remains unmanaged; a caller using it must be migrated explicitly or given a separately authorized managed bootstrap wrapper.
- No CLI file was edited here.

## Validation handoff (not executed)

A later authorized validation lane should first compile and run the focused unit tests, then the complete DB suite and real-Postgres integration coverage:

```text
cargo test -p libredev-db --lib idle_reaper::tests::pool_close_interrupts_sqlx_reaper_wait
cargo test -p libredev-db --lib pool::tests::managed_
cargo test -p libredev-db --lib pool::tests::unmanaged_connect_signatures_and_detached_conversion_remain_compatible
cargo test -p libredev-db --lib idle_reaper::tests
cargo test -p libredev-db --lib pool::tests
cargo test -p libredev-db --test idle_reaper
cargo test -p libredev-db
cargo check -p libredev-db
cargo clippy -p libredev-db --all-targets
cargo fmt --all -- --check
```

In particular, validation must check the SQLx 0.9.1 inner-runtime-handle matching, successful managed construction/retention against real Postgres, checked-out-connection close timeout behavior, forced abort/join reporting, and unchanged unmanaged integration behavior. Server/CLI integration remains for gates 145/146 rather than being inferred from these DB tests.

No cargo, rustc, pnpm, test, build, compilation, generator, formatter, migration, network/live-system, commit, push, deploy, or OpenAPI/SDK generation command was run in this lane. `git diff --check` was used only as a read-only whitespace review and reported no errors.
