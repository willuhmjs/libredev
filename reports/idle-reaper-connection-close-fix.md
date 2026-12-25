# Idle-reaper connection-close fix

## Root cause and repair

The locally installed SQLx 0.9.1 source at
`/home/will/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/sqlx-core-0.9.1/src/connection.rs:37`
declares:

```rust
fn close(self) -> impl Future<Output = Result<(), Error>> + Send + 'static;
```

Thus `Connection::close` takes `self` by value, not `&mut self`. SQLx's
`PoolConnection::detach` returns the underlying `DB::Connection` (`PgConnection`
here), so the reaper must pass that owned value to `close`.

In `crates/libredev-db/src/idle_reaper.rs`, changed the reap operation from
`sqlx::Connection::close(&mut conn)` to `sqlx::Connection::close(conn)` and
removed the now-unneeded `mut`. The fair `try_acquire` → `detach` → graceful
`close` sequence, idle bound, and `close_event()`-raced wait are unchanged.

The existing test closures also used unnecessary `move`, which moved mock pool
handles before later assertions and caused seven `E0382` errors when the test
target was first compiled. Those closures now borrow the handles. Added
`pool_close_interrupts_sqlx_reaper_wait`, which uses a lazy `PgPool` (no database
connection or network access), a 60-second reaper interval, and a one-second
shutdown timeout to exercise the real `close_event()` path. Also handled the
inner join `Result` in existing timeout assertions to remove test warnings.

## Validation

- `cargo check --offline -p libredev-db --lib` — **PASS** (final run; no errors
  or warnings).
- `cargo test --offline -p libredev-db --lib idle_reaper` — **PASS**: 6 passed,
  0 failed, 37 filtered out; no warnings. This includes the new real-pool close
  event regression test.
- `cargo test --offline -p libredev-db --lib pool` — **FAIL**: 22 passed, 2
  failed, 19 filtered out. The failures are existing tests in the out-of-scope
  `crates/libredev-db/src/pool.rs`:
  - `aws_signer_failure_returns_immediately_without_retry_budget` at line 1493:
    expected credential error attempts `1`, observed `0`.
  - `factory_hands_each_attempt_its_own_options_without_touching_the_base` at
    line 1515: formatted factory/options strings did not match.
  These were not edited or repaired under this ownership.

The first `cargo test --offline -p libredev-db --lib idle_reaper` attempt after
the production fix failed to compile with the seven `E0382` test-handle moves
described above; after the test-only borrow corrections, the final run passed.

`git diff --check -- crates/libredev-db/src/idle_reaper.rs` — **PASS**.

## Files changed

- `crates/libredev-db/src/idle_reaper.rs` — trait-correct close ownership and
  focused test corrections/regression coverage.
- `reports/idle-reaper-connection-close-fix.md` — this report.

No changes were made to `pool.rs`, `aws_iam.rs`, configuration/boot files,
generated files, OpenAPI surface/inventory, migrations, CLI/client registration,
or other active-lane files. No commit, push, deploy, network access, or
OpenAPI/SDK regeneration was performed.
