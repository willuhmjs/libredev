//! `libredev-db`: Postgres pool bootstrap, migration runner, and test harness.
//!
//! Migrations are read from the filesystem at runtime (the `migrations/`
//! directory shipped next to this crate), not embedded at compile time with
//! `sqlx::migrate!`. Rationale:
//!
//! - SQL files added after this crate is compiled are picked up from the
//!   directory source without rebuilding `libredev-db`.
//! - Integration tests can construct explicit inline fixture SQL for isolated
//!   runner behavior; required real-schema tests must load the bundled files.
//! - Operators can point `LIBREDEV_MIGRATIONS_DIR` at an external directory.
//!
//! Resolution order for the default directory:
//!
//! 1. `LIBREDEV_MIGRATIONS_DIR` environment variable.
//! 2. `$CARGO_MANIFEST_DIR/migrations` (this checkout).
//! 3. `./migrations` relative to the current working directory.
//!
//! The runner tracks state in a `schema_migrations` table (`version` text
//! primary key, `checksum` hex sha256 of the file, `applied_at`). At least one
//! nonempty migration is required; versions must be unique and strictly
//! increasing, with nonempty up SQL and explicit down SQL when present. The
//! bundled loader requires the complete `0001`, `0002`, and `0003` baseline
//! set; standalone fixture directories use `load_migrations_from_dir`.
//! Unapplied files are applied one per
//! transaction while a session-scoped advisory lock serializes the entire run
//! across concurrent replicas. A checksum-pinned legacy-stem alias table handles
//! the one-time migration renumbering: up/down alias changes are transactional,
//! while status and dry-run resolve them virtually. Only the exact known old and
//! new content is accepted for an alias; any other checksum mismatch remains a
//! hard drift error. Migration files must not contain transaction control
//! statements (`BEGIN`/`COMMIT`/`ROLLBACK`). Up migrations wrap each file in its
//! own transaction; down-to-zero uses explicit down SQL in one atomic transaction.
//!
//! The [`coord`] module carries the runtime coordination primitive on top of
//! the same Postgres: transaction-scoped advisory locks elected from a fixed
//! key registry, so background singleton jobs (rollup, membership reap, mesh
//! shard reconciliation) admit exactly one worker per interval with clean
//! skips for everyone else (spec 21 section 2.6).

// Error-returning and infallible-looking helpers are documented at the use
// site; these pedantic lints add noise without improving callers.
#![allow(clippy::missing_errors_doc, clippy::missing_panics_doc)]

pub mod aws_iam;
pub mod coord;
pub mod idle_reaper;
pub mod migrate;
pub mod pool;
pub mod testutil;

pub use aws_iam::{
    AuthModeParseError, ConnectionCredentials, CredentialConnector, CredentialError,
    PostgresAuthMode, RdsToken, RdsTokenError, RdsTokenGenerator, RdsTokenRequest, RdsTokenSigner,
    SignerTokenGenerator, SupportBundleMetadata, TokenFuture,
};
pub use coord::{Guard, LockSection, acquire as try_acquire_singleton, try_lock};
pub use migrate::{
    MigrateDirection, MigrateError, MigrateOutcome, Migration, MigrationState, MigrationStatus,
    bundled_migrations, default_migrations_dir, load_migrations_from_dir, migrate, migrate_dry_run,
    migrate_status,
};
pub use pool::{
    ConnectionFactory, ConnectorError, ConnectorFuture, DbHealth, PoolConfig, PoolError,
    PoolRetryConfig, RefreshingConnectionConnector, SqlxPgConnectionFactory, bootstrap_pool,
    connect, connect_refreshing, healthcheck, single_connection_pool,
};
pub use testutil::{FreshDb, RollbackTx, TestPg, TestPgError, TestPgSkipReason};
