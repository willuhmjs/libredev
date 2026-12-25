# Migration preflight operator workflow

Date: 2026-12-24

## Status and ownership

This lane implements the domain workflow only. It does **not** register a CLI
command, compile, build, run tests, run generators, or modify migration SQL,
generated files, OpenAPI surfaces, authorization code, boot code, configuration,
client code, or the other active workspace/group lanes.

Files changed:

- `crates/libredev-db/src/migrate.rs` — additive read-only preflight helpers.
- `crates/libredev-db/tests/migration_preflight.rs` — focused real-Postgres
  proofs for later execution.
- `crates/libredev-cli/src/migration_preflight.rs` — new, intentionally
  unregistered command implementation and fake-backend tests.
- `reports/migration-preflight-operator-workflow.md` — this handoff.

`crates/libredev-cli/src/lib.rs`, `crates/libredev-cli/src/cli.rs`, and
`crates/libredev-client/src/lib.rs` were not edited. Gate 75 retains ownership
of CLI registration.

## Operator behavior

The later command is a read-only upgrade preview. It:

1. Observes granted migration advisory-lock holders through `pg_locks`. It does
   not call `pg_advisory_lock`, `pg_try_advisory_lock`, or the migration runner,
   and therefore cannot leave a migration lock held by the check.
2. Reads `schema_migrations` and resolves the same checksum-pinned legacy aliases
   as the existing status/dry-run paths. Strict preflight refuses checksum or
   alias drift. Applied rows with no local file are also refused rather than
   being mistaken for a clean upgrade.
3. Runs in an explicit PostgreSQL read-only transaction with short lock and
   statement timeouts. It does not call `ensure_state_table`; on a fresh database
   it does not even create `schema_migrations`, and it never executes pending
   migration SQL.
4. Recognizes common table DDL/index references in pending SQL and reads
   `pg_total_relation_size` and `pg_class.reltuples` when available. Missing or
   unreadable statistics are shown as `-` with an explanatory note, never as a
   false zero. The conservative reader ignores comments and quoted strings and
   explicitly says when no table references were detected; it is not a generated
   migration-change inventory.
5. Reads distinct versions from live control-plane replica rows in `nodes`, using
   the same heartbeat/dead-after liveness rule as the membership read path.
   Comparison is against the running binary version. Any different connected
   version, or multiple distinct versions, is a typed nonzero refusal. An older
   schema without the replica registry columns renders version data as
   unavailable; no connected replicas renders an explicit empty result.
6. Renders pending versions, full local checksums, table impact, lock state, and
   connected versions. Success exits 0. Drift, dirty state, lock contention,
   connected-version mismatch, and unknown applied versions are typed refusals
   with exit 1. A mismatch retains the readable report; other early refusals do
   not pretend to have a successful report. Operational database/output errors
   remain errors rather than being disguised as successful output.

The current transactional runner does not create a `dirty` column. The read-only
helper recognizes an optional `schema_migrations.dirty` boolean column when an
older/external migration tool has added one, and refuses any true marker. The
read-only dry-run twin returns `MigrateError::Dirty`; the CLI maps either that
error or a dirty plan to its typed refusal. It does not add or migrate the column
itself.

The existing `migrate_status` and `migrate_dry_run` functions retain their
current behavior, including their historical state-table ensure step. The new
`migrate_status_read_only`, `migrate_dry_run_read_only`, and
`migrate_preflight_plan` helpers are the zero-write preflight path and share the
existing alias/checksum resolution logic.

## Exact later CLI registration handoff

### 1. `crates/libredev-cli/src/lib.rs`

Add the module declaration next to the existing `migrate` module (do not make
this edit in the current lane):

```rust
pub mod migration_preflight;
```

### 2. `crates/libredev-cli/src/cli.rs`

Add this visible operator verb to `ServerCommand` (the existing `MigrateDbArgs`
provides `--pg-connection-url` and the `LIBREDEV_PG_CONNECTION_URL` fallback):

```rust
/// Show pending database schema work without applying it
MigrationPreflightCheck(MigrateDbArgs),
```

No `MigrateCommand` variant is needed for this recommended
`libredev server migration-preflight-check` surface.

### 3. `crates/libredev-cli/src/lib.rs`

Add this arm to the `server` match, before the existing `ServerCommand::Migrate`
arm (which remains the immediate-apply packaging verb):

```rust
Some(ServerCommand::MigrationPreflightCheck(args)) => {
    let url = db_connection_url(args.pg_connection_url.as_deref(), env)?;
    let migrations = bundled_migrations().context("failed to load bundled migrations")?;
    return migration_preflight::run_url(
        &url,
        &migrations,
        env!("CARGO_PKG_VERSION"),
        out,
    )
    .await
    .map_err(anyhow::Error::new);
}
```

The command implementation returns `Ok(0)` only for a successful readable
preflight and `Ok(1)` for a rendered typed refusal. Database/connection/output
failures propagate through the existing top-level error handler.

### Boot wiring

No boot wiring is part of this handoff. The command must call `run_url` directly;
it must not call `server_start`, `boot::connect_pool`, `boot::assemble_with`, or
the startup migration path, because those paths can apply migrations. If a later
lane explicitly wants a startup safety gate, it must run this read-only check
before `assemble_with` and stop on a nonzero result, with a separate reviewed
boot change. Nothing in the current implementation changes boot behavior.

## Tests written (not executed)

Fake-backend CLI tests in `crates/libredev-cli/src/migration_preflight.rs` cover:

- pending-change rendering, checksums, table sizes, and row estimates;
- dirty-state typed nonzero refusal;
- advisory-lock contention typed refusal and early stop before plan reads;
- connected-replica version mismatch with retained readable output;
- checksum drift and unknown-applied-version typed nonzero outcomes;
- conservative SQL table extraction and connected-version comparison rules.

Real-Postgres tests in `crates/libredev-db/tests/migration_preflight.rs` cover:

- zero writes from plan/status/dry-run, including no state table and no pending
  schema creation;
- lock contention observation, release, and a separate `pg_try_advisory_lock`
  proof that the probe left no lock held;
- virtual legacy-alias preservation without persisting alias rewrites;
- checksum-drift refusal without rewriting the stored checksum;
- optional dirty-marker reading;
- live/distinct replica version reads and stale/non-replica exclusion;
- table total-size and row-estimate reads.

## Required later validation (not run here)

After the CLI registration handoff is applied, run focused DB and CLI tests,
then the normal checks:

```sh
cargo test -p libredev-db --test migration_preflight
cargo test -p libredev-cli --lib migration_preflight
cargo check -p libredev-db -p libredev-cli
cargo clippy -p libredev-db -p libredev-cli --all-targets
cargo fmt --all -- --check
```

The CLI unit tests are intentionally not compiled while the new module remains
unregistered. Compilation and tests remain required; no validation result is
claimed by this report.
