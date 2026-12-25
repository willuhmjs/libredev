//! Custom migration runner over a `schema_migrations` table.
//!
//! See the crate-level docs for why migrations come from the filesystem
//! rather than `sqlx::migrate!`. Every mutation path ([`migrate`]) holds the
//! session-scoped advisory lock [`ADVISORY_LOCK_KEY`] on one connection for the
//! entire run, so multiple replicas racing on startup serialize instead of
//! double-applying, interleaving, or corrupting state.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};
use sqlx::postgres::{PgAdvisoryLock, PgAdvisoryLockKey};
use sqlx::{AssertSqlSafe, Connection, PgConnection, PgPool, Postgres, Row, Transaction, raw_sql};

/// Key for the session-scoped advisory lock guarding the migration runner.
/// Arbitrary but fixed; chosen to be unlikely to collide with application
/// advisory locks. The key derivation matches `sqlx::postgres::PgAdvisoryLock`.
pub const ADVISORY_LOCK_KEY: &str = "libredev-db-migrate";

const REQUIRED_BUNDLED_MIGRATIONS: &[&str] = &[
    "0001_baseline_core",
    "0002_baseline_domains",
    "0003_provisionerd",
];

/// A one-time file-stem rename and the exact content allowed on either side of
/// it. Both hashes are pinned: accepting a legacy row must not make an arbitrary
/// edit to the renamed file look like a successful upgrade.
#[derive(Debug, Clone, Copy)]
struct LegacyMigrationAlias {
    legacy: &'static str,
    current: &'static str,
    legacy_checksum: &'static str,
    current_checksum: &'static str,
}

const LEGACY_MIGRATION_ALIASES: &[LegacyMigrationAlias] = &[
    LegacyMigrationAlias {
        legacy: "0027_pat_resource_allowlist",
        current: "0028_pat_resource_allowlist",
        legacy_checksum: "d1454b9fef936c2da75366315572a4f1a273e7007b26590c3a9fd73214c7e9c1",
        current_checksum: "a89e2560e7da0eb769ef34bb5b4d76981bc4a608900cde33728b810f5b598060",
    },
    LegacyMigrationAlias {
        legacy: "0027_user_appearance",
        current: "0029_user_appearance",
        legacy_checksum: "72f2aee4736fb25663f5c0c95ffcf4f566c4badb9a19ab0982281bc232a95d36",
        current_checksum: "72f2aee4736fb25663f5c0c95ffcf4f566c4badb9a19ab0982281bc232a95d36",
    },
    LegacyMigrationAlias {
        legacy: "0028_custom_organization_roles",
        current: "0031_custom_organization_roles",
        legacy_checksum: "28733fe13963b476b5ee9335ecec77a51449b1cb2e6855e592789fec6e090e1a",
        current_checksum: "857135a3f7d7a97bcf5d4c2a1f2f95245a1a7bfe1fcef7ce589d8f2744ace26e",
    },
    LegacyMigrationAlias {
        legacy: "0029_agent_firewall_policy",
        current: "0032_agent_firewall_policy",
        legacy_checksum: "710208beac62df31b29ab07e2254236069a950f3b62f5b869101fb5bd27b2b77",
        current_checksum: "710208beac62df31b29ab07e2254236069a950f3b62f5b869101fb5bd27b2b77",
    },
    LegacyMigrationAlias {
        legacy: "0029_external_agents",
        current: "0033_external_agents",
        legacy_checksum: "dab4680a62db05a2220d20186d5839fc8e4a8ec25a229e899e153de245b4ba3e",
        current_checksum: "e1bbc41cd8c629598366fe1b02e67bf677ac04553dc62bd5c3c823746c384a74",
    },
    LegacyMigrationAlias {
        legacy: "0031_agent_instance_identity",
        current: "0034_agent_instance_identity",
        legacy_checksum: "b1dc7b24c2589de417a0a4e9e9fdf20213be08deeedb548fcb68b490319adf12",
        current_checksum: "b1dc7b24c2589de417a0a4e9e9fdf20213be08deeedb548fcb68b490319adf12",
    },
    LegacyMigrationAlias {
        legacy: "0099_notification_preferences_and_pause",
        current: "0035_notification_preferences_and_pause",
        legacy_checksum: "71a0d4a7cbbfa37af591d3c3d68133905a455f41c6299090c6cc84dfa2b9d544",
        current_checksum: "fd4be4123c2074af89813e597396b32733cc2a256647272d4c0468289fbf6734",
    },
    LegacyMigrationAlias {
        legacy: "0100_webpush",
        current: "0036_webpush",
        legacy_checksum: "0ffe108a98c7076d7c3da52ab891b60c1c0558af83cc9832590174c33b4d8dca",
        current_checksum: "bd09c6530881746cfc5733ef0e75e5f4fc1ecd35c798540585d3c524e6148743",
    },
    LegacyMigrationAlias {
        legacy: "0101_workspace_dormant_notification",
        current: "0037_workspace_dormant_notification",
        legacy_checksum: "a88fd05e69f9bf955bfed32edc8d7a6aae5a1ea7f03b9f93d1902b48594b778d",
        current_checksum: "a88fd05e69f9bf955bfed32edc8d7a6aae5a1ea7f03b9f93d1902b48594b778d",
    },
    LegacyMigrationAlias {
        legacy: "0102_build_timings",
        current: "0038_build_timings",
        legacy_checksum: "2c3ef849d7e31efde49c6e820298902e08f0891160de509befba4478bc25ec65",
        current_checksum: "b25a518fdf18e9db310ea06718f404815c492475c72134846cae80c528ee6a95",
    },
    LegacyMigrationAlias {
        legacy: "0039_scim_provisioning",
        current: "0045_scim_provisioning",
        legacy_checksum: "d4f613a6b2fc76dcb0afa5c568cd4c371d0b9b171d23613f8b2188d8a336efa1",
        current_checksum: "1afbaa36a0b614bd3cbd387cae45509ad7abbffdc3225a37271e1c8bed670628",
    },
    LegacyMigrationAlias {
        legacy: "0046_agent_log_source_attribution",
        current: "0047_agent_log_source_attribution",
        legacy_checksum: "5ce4143dde93f584b8e5f32979fe9bea5b44ba43bd91ab1034296c4d8724b284",
        current_checksum: "6bcd3b4567dce0ac4179408327e3b242bd215343bf417284532e4eb5f84595db",
    },
];

/// A single SQL migration file, either loaded from disk or built explicitly
/// inline, such as an isolated migration-runner fixture.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Migration {
    /// Unique identifier; the file stem for on-disk migrations (for
    /// example, `0001_baseline`). Primary key of `schema_migrations`.
    pub version: String,
    /// Raw SQL contents of the forward migration.
    pub sql: String,
    /// Optional explicit rollback SQL. Forward-only migrations leave this
    /// `None`; the runner never generates destructive rollback statements.
    pub down_sql: Option<String>,
    /// sha256 of the forward SQL bytes, used for drift detection.
    pub checksum: [u8; 32],
}

impl Migration {
    #[must_use]
    pub fn new(version: impl Into<String>, sql: impl Into<String>) -> Self {
        let sql = sql.into();
        Self {
            version: version.into(),
            checksum: checksum_of(sql.as_bytes()),
            sql,
            down_sql: None,
        }
    }

    /// Builds a reversible in-memory migration with explicit up and down SQL.
    #[must_use]
    pub fn reversible(
        version: impl Into<String>,
        sql: impl Into<String>,
        down_sql: impl Into<String>,
    ) -> Self {
        let mut migration = Self::new(version, sql);
        migration.down_sql = Some(down_sql.into());
        migration
    }

    #[must_use]
    pub fn checksum_hex(&self) -> String {
        hex::encode(self.checksum)
    }
}

#[must_use]
pub fn checksum_of(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

#[derive(Debug, thiserror::Error)]
pub enum MigrateError {
    #[error(transparent)]
    Sqlx(#[from] sqlx::Error),

    #[error("invalid migration file {path}: {reason}")]
    InvalidFile { path: PathBuf, reason: String },

    #[error("at least one migration is required")]
    EmptyMigrationList,

    #[error("no migration SQL files found in {0}")]
    NoMigrations(PathBuf),

    #[error("required bundled migration {0} is missing")]
    MissingRequiredMigration(String),

    #[error("invalid migration {version}: {reason}")]
    InvalidMigration {
        version: String,
        reason: &'static str,
    },

    #[error("duplicate migration version {0}")]
    DuplicateVersion(String),

    #[error("migration versions must be strictly increasing: {previous} is followed by {current}")]
    InvalidOrder { previous: String, current: String },

    #[error("failed to read migrations")]
    Io(#[from] std::io::Error),

    #[error(
        "migration {version} was already applied with checksum {stored}, \
         but the local file now hashes to {found}"
    )]
    Drift {
        version: String,
        stored: String,
        found: String,
    },

    #[error("database schema is dirty at migration(s): {versions:?}")]
    Dirty { versions: Vec<String> },

    #[error("failed to apply migration {version}")]
    Apply {
        version: String,
        #[source]
        source: sqlx::Error,
    },

    #[error("failed to revert migration {version}")]
    Revert {
        version: String,
        #[source]
        source: sqlx::Error,
    },

    #[error(
        "cannot migrate down to zero: migration {version} is forward-only and has no explicit down SQL"
    )]
    DownUnsupported { version: String },

    #[error("cannot migrate down to zero: applied migration {0} has no local migration file")]
    DownMissingLocal(String),
}

/// The requested schema target for [`migrate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MigrateDirection {
    /// Apply every pending migration in version order.
    Up,
    /// Revert every applied migration in reverse version order using explicit
    /// down SQL. Forward-only or missing local migrations are hard errors.
    DownToZero,
}

/// Result of [`migrate`].
#[derive(Debug, Clone, Default)]
pub struct MigrateOutcome {
    /// Versions applied by this call, in apply order. Empty when the
    /// database was already up to date.
    pub applied: Vec<String>,
    /// Versions reverted by this call, in reverse apply order.
    pub reverted: Vec<String>,
}

impl MigrateOutcome {
    #[must_use]
    pub fn is_noop(&self) -> bool {
        self.applied.is_empty() && self.reverted.is_empty()
    }
}

/// Per-version view returned by [`migrate_status`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigrationStatus {
    pub version: String,
    /// Checksum of the local file, if one exists with this version.
    pub local_checksum: Option<String>,
    pub state: MigrationState,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MigrationState {
    /// Present locally, not recorded in `schema_migrations`.
    Pending,
    /// Recorded in `schema_migrations`. `checksum_matches` is false when a
    /// local file with the same version hashes differently (drift).
    Applied {
        applied_at: chrono::DateTime<chrono::Utc>,
        checksum_matches: bool,
    },
    /// Recorded in `schema_migrations` but no local file exists (for
    /// example, after a rollback of the SQL directory).
    AppliedMissingLocal {
        applied_at: chrono::DateTime<chrono::Utc>,
    },
}

/// The granted holders of the migration advisory lock, observed without
/// requesting or releasing the lock.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigrationLockProbe {
    /// Postgres backend identifiers holding the migration lock.
    pub holders: Vec<i32>,
}

impl MigrationLockProbe {
    #[must_use]
    pub fn is_held(&self) -> bool {
        !self.holders.is_empty()
    }
}

/// A read-only view of the same logical state used by status and dry-run.
/// `pending` contains complete local migration values so callers can render
/// checksums and inspect SQL without loading the files a second time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigrationPreflightPlan {
    pub statuses: Vec<MigrationStatus>,
    pub pending: Vec<Migration>,
    /// Versions marked dirty by a `schema_migrations.dirty` boolean column,
    /// when that optional column is present. The current transactional runner
    /// does not create this column; older/external migration tooling may use
    /// it, and preflight must not ignore such a marker.
    pub dirty: Vec<String>,
}

/// Postgres' pre-upgrade size and row estimate for one relation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigrationTableStats {
    /// Total relation size, including indexes and TOAST, in bytes.
    pub total_bytes: i64,
    /// `pg_class.reltuples`, rounded to a bigint by Postgres.
    pub estimated_rows: i64,
}

/// Resolves the migrations directory (see crate docs for precedence).
#[must_use]
pub fn default_migrations_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("LIBREDEV_MIGRATIONS_DIR") {
        return PathBuf::from(dir);
    }
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR")).join("migrations");
    if manifest.is_dir() {
        return manifest;
    }
    PathBuf::from("migrations")
}

/// Loads the required migrations from the default directory. A missing or
/// unreadable directory, a directory without SQL files, and every absent
/// required bundled version are hard errors. Use [`load_migrations_from_dir`]
/// or explicit inline migrations for standalone fixture sets.
pub fn bundled_migrations() -> Result<Vec<Migration>, MigrateError> {
    let migrations = load_migrations_from_dir(&default_migrations_dir())?;
    for version in REQUIRED_BUNDLED_MIGRATIONS {
        if !migrations
            .iter()
            .any(|migration| migration.version.as_str() == *version)
        {
            return Err(MigrateError::MissingRequiredMigration(
                (*version).to_owned(),
            ));
        }
    }
    Ok(migrations)
}

/// Loads and validates all `*.sql` files in `dir`, sorted by version.
pub fn load_migrations_from_dir(dir: &Path) -> Result<Vec<Migration>, MigrateError> {
    let read_dir = std::fs::read_dir(dir).map_err(|err| MigrateError::InvalidFile {
        path: dir.to_path_buf(),
        reason: err.to_string(),
    })?;
    let mut entries = Vec::new();
    for entry in read_dir {
        entries.push(entry.map_err(|e| MigrateError::InvalidFile {
            path: dir.to_path_buf(),
            reason: e.to_string(),
        })?);
    }
    // Sort for deterministic error reporting on duplicates.
    entries.sort_by_key(std::fs::DirEntry::file_name);

    let mut migrations = BTreeMap::new();

    for entry in entries {
        let path = entry.path();
        let file_name = path.file_name().unwrap_or_default().to_string_lossy();
        if file_name.starts_with('.') || path.extension().is_none_or(|e| e != "sql") {
            continue;
        }
        let version = path.file_stem().ok_or_else(|| MigrateError::InvalidFile {
            path: path.clone(),
            reason: "missing file stem".to_owned(),
        })?;
        let version = version.to_str().ok_or_else(|| MigrateError::InvalidFile {
            path: path.clone(),
            reason: "file stem is not valid UTF-8".to_owned(),
        })?;
        let sql = std::fs::read_to_string(&path).map_err(|e| MigrateError::InvalidFile {
            path: path.clone(),
            reason: e.to_string(),
        })?;
        if sql.trim().is_empty() {
            return Err(MigrateError::InvalidFile {
                path,
                reason: "migration file is empty".to_owned(),
            });
        }
        if migrations
            .insert(version.to_owned(), Migration::new(version, sql))
            .is_some()
        {
            return Err(MigrateError::DuplicateVersion(version.to_owned()));
        }
    }
    let migrations: Vec<_> = migrations.into_values().collect();
    if migrations.is_empty() {
        return Err(MigrateError::NoMigrations(dir.to_path_buf()));
    }
    validate_migrations(&migrations)?;
    Ok(migrations)
}

/// Ensures the state table exists. Cheap and idempotent; called before every
/// read or write path.
async fn ensure_state_table(conn: &mut PgConnection) -> Result<(), sqlx::Error> {
    raw_sql(
        "CREATE TABLE IF NOT EXISTS schema_migrations (
             version    text PRIMARY KEY,
             checksum   text NOT NULL,
             applied_at timestamptz NOT NULL DEFAULT now()
         )",
    )
    .execute(&mut *conn)
    .await
    .map(drop)
}

async fn fetch_applied(
    conn: &mut PgConnection,
) -> Result<BTreeMap<String, (String, chrono::DateTime<chrono::Utc>)>, sqlx::Error> {
    let rows =
        sqlx::query("SELECT version, checksum, applied_at FROM schema_migrations ORDER BY version")
            .fetch_all(&mut *conn)
            .await?;
    Ok(rows
        .into_iter()
        .map(|row| {
            let version: String = row.get("version");
            (version, (row.get("checksum"), row.get("applied_at")))
        })
        .collect())
}

/// Rejects local files whose checksum differs from the applied row.
fn detect_drift(
    migrations: &[Migration],
    applied: &BTreeMap<String, (String, chrono::DateTime<chrono::Utc>)>,
) -> Result<(), MigrateError> {
    for m in migrations {
        if let Some((stored, _)) = applied.get(&m.version)
            && *stored != m.checksum_hex()
        {
            return Err(MigrateError::Drift {
                version: m.version.clone(),
                stored: stored.clone(),
                found: m.checksum_hex(),
            });
        }
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum LegacyAliasAction {
    Rename {
        legacy: &'static str,
        current: &'static str,
        checksum: String,
    },
    DropLegacy {
        legacy: &'static str,
    },
}

struct LegacyAliasResolution {
    applied: BTreeMap<String, (String, chrono::DateTime<chrono::Utc>)>,
    actions: Vec<LegacyAliasAction>,
    drift: BTreeSet<String>,
}

/// Resolves legacy stems without executing any migration SQL. Strict callers
/// use the returned actions to persist the aliases in a transaction; status
/// uses the lenient form to report the same view without writing to Postgres.
fn resolve_legacy_aliases(
    migrations: &[Migration],
    applied: &BTreeMap<String, (String, chrono::DateTime<chrono::Utc>)>,
    strict: bool,
) -> Result<LegacyAliasResolution, MigrateError> {
    let mut resolved = applied.clone();
    let mut actions = Vec::new();
    let mut drift = BTreeSet::new();

    for alias in LEGACY_MIGRATION_ALIASES {
        let Some(current) = migrations
            .iter()
            .find(|migration| migration.version == alias.current)
        else {
            continue;
        };
        let Some((legacy_stored, legacy_applied_at)) = applied.get(alias.legacy) else {
            continue;
        };
        let current_checksum = current.checksum_hex();
        // A previous partial upgrade may already have stored the new content
        // under the old stem. Both exact known states are safe; anything else
        // is drift, not something the alias mechanism should normalize away.
        let legacy_matches = legacy_stored.as_str() == alias.legacy_checksum
            || legacy_stored.as_str() == alias.current_checksum;
        let current_matches = current_checksum == alias.current_checksum;
        let current_row = applied.get(alias.current);
        let current_row_matches =
            current_row.is_none_or(|(stored, _)| stored.as_str() == current_checksum.as_str());

        if !legacy_matches || !current_matches || !current_row_matches {
            if strict {
                let stored = if !legacy_matches {
                    legacy_stored.clone()
                } else if !current_matches {
                    alias.current_checksum.to_owned()
                } else if let Some((stored, _)) = current_row {
                    stored.clone()
                } else {
                    legacy_stored.clone()
                };
                return Err(MigrateError::Drift {
                    version: alias.current.to_owned(),
                    stored,
                    found: current_checksum,
                });
            }
            drift.insert(alias.current.to_owned());
        }

        if current_row.is_some() {
            // Both stems are present (for example, after a manually repaired
            // database). Keep the valid current row and remove only the legacy
            // alias; never execute either migration's SQL here.
            actions.push(LegacyAliasAction::DropLegacy {
                legacy: alias.legacy,
            });
            resolved.remove(alias.legacy);
        } else {
            actions.push(LegacyAliasAction::Rename {
                legacy: alias.legacy,
                current: alias.current,
                checksum: current_checksum.clone(),
            });
            resolved.remove(alias.legacy);
            resolved.insert(
                alias.current.to_owned(),
                (current_checksum, *legacy_applied_at),
            );
        }
    }

    Ok(LegacyAliasResolution {
        applied: resolved,
        actions,
        drift,
    })
}

async fn apply_legacy_alias_actions(
    tx: &mut Transaction<'_, Postgres>,
    actions: &[LegacyAliasAction],
) -> Result<(), MigrateError> {
    for action in actions {
        match action {
            LegacyAliasAction::Rename {
                legacy,
                current,
                checksum,
            } => {
                sqlx::query(
                    "UPDATE schema_migrations
                     SET version = $1, checksum = $2
                     WHERE version = $3",
                )
                .bind(*current)
                .bind(checksum)
                .bind(*legacy)
                .execute(&mut **tx)
                .await
                .map_err(|source| MigrateError::Apply {
                    version: (*current).to_owned(),
                    source,
                })?;
            }
            LegacyAliasAction::DropLegacy { legacy } => {
                sqlx::query("DELETE FROM schema_migrations WHERE version = $1")
                    .bind(*legacy)
                    .execute(&mut **tx)
                    .await
                    .map_err(|source| MigrateError::Apply {
                        version: (*legacy).to_owned(),
                        source,
                    })?;
            }
        }
    }
    Ok(())
}

async fn alias_legacy_migrations_tx(
    tx: &mut Transaction<'_, Postgres>,
    migrations: &[Migration],
) -> Result<(), MigrateError> {
    ensure_state_table(tx).await?;
    let applied = fetch_applied(tx).await?;
    let resolution = resolve_legacy_aliases(migrations, &applied, true)?;
    apply_legacy_alias_actions(tx, &resolution.actions).await?;
    let applied = fetch_applied(tx).await?;
    detect_drift(migrations, &applied)
}

async fn alias_legacy_migrations(
    conn: &mut PgConnection,
    migrations: &[Migration],
) -> Result<(), MigrateError> {
    let mut tx = conn.begin().await?;
    if let Err(err) = alias_legacy_migrations_tx(&mut tx, migrations).await {
        let _ = tx.rollback().await;
        return Err(err);
    }
    tx.commit().await?;
    Ok(())
}

fn validate_migrations(migrations: &[Migration]) -> Result<(), MigrateError> {
    if migrations.is_empty() {
        return Err(MigrateError::EmptyMigrationList);
    }

    let mut versions = BTreeSet::new();
    for migration in migrations {
        if migration.version.trim().is_empty() {
            return Err(MigrateError::InvalidMigration {
                version: migration.version.clone(),
                reason: "version is empty",
            });
        }
        if migration.sql.trim().is_empty() {
            return Err(MigrateError::InvalidMigration {
                version: migration.version.clone(),
                reason: "up SQL is empty",
            });
        }
        if migration
            .down_sql
            .as_deref()
            .is_some_and(|sql| sql.trim().is_empty())
        {
            return Err(MigrateError::InvalidMigration {
                version: migration.version.clone(),
                reason: "down SQL is empty",
            });
        }
        if !versions.insert(&migration.version) {
            return Err(MigrateError::DuplicateVersion(migration.version.clone()));
        }
    }

    for pair in migrations.windows(2) {
        let previous = &pair[0].version;
        let current = &pair[1].version;
        if previous >= current {
            return Err(MigrateError::InvalidOrder {
                previous: previous.clone(),
                current: current.clone(),
            });
        }
    }
    Ok(())
}

/// Reports the state of every known version (local files union applied
/// rows) without taking the advisory lock. Read-only apart from ensuring
/// the state table exists.
pub async fn migrate_status(
    pool: &PgPool,
    migrations: &[Migration],
) -> Result<Vec<MigrationStatus>, MigrateError> {
    validate_migrations(migrations)?;
    let mut conn = pool.acquire().await?;
    ensure_state_table(&mut conn).await?;
    let applied = fetch_applied(&mut conn).await?;
    let LegacyAliasResolution { applied, drift, .. } =
        resolve_legacy_aliases(migrations, &applied, false)?;

    let mut statuses = Vec::new();
    let mut seen = Vec::with_capacity(migrations.len());
    for m in migrations {
        seen.push(m.version.clone());
        let state = match applied.get(&m.version) {
            Some((checksum, applied_at)) => MigrationState::Applied {
                applied_at: *applied_at,
                checksum_matches: !drift.contains(&m.version) && checksum == &m.checksum_hex(),
            },
            None => MigrationState::Pending,
        };
        statuses.push(MigrationStatus {
            version: m.version.clone(),
            local_checksum: Some(m.checksum_hex()),
            state,
        });
    }
    for (version, (_, applied_at)) in &applied {
        if !seen.contains(version) {
            statuses.push(MigrationStatus {
                version: version.clone(),
                local_checksum: None,
                state: MigrationState::AppliedMissingLocal {
                    applied_at: *applied_at,
                },
            });
        }
    }
    Ok(statuses)
}

/// Lists the versions that an up [`migrate`] would apply, oldest first,
/// without modifying anything. Also reports drift so a dry run surfaces it.
pub async fn migrate_dry_run(
    pool: &PgPool,
    migrations: &[Migration],
) -> Result<Vec<String>, MigrateError> {
    validate_migrations(migrations)?;
    let mut conn = pool.acquire().await?;
    ensure_state_table(&mut conn).await?;
    let applied = fetch_applied(&mut conn).await?;
    let resolution = resolve_legacy_aliases(migrations, &applied, true)?;
    detect_drift(migrations, &resolution.applied)?;
    Ok(migrations
        .iter()
        .filter(|m| !resolution.applied.contains_key(&m.version))
        .map(|m| m.version.clone())
        .collect())
}

/// Starts a transaction that can only read. In particular, preflight must not
/// call [`ensure_state_table`]: on a fresh database even that idempotent DDL is
/// a write and would violate the operator-facing zero-write contract.
async fn begin_read_only(
    conn: &mut PgConnection,
) -> Result<Transaction<'_, Postgres>, MigrateError> {
    let mut tx = conn.begin().await?;
    let result = raw_sql(
        "SET TRANSACTION READ ONLY;
         SET LOCAL lock_timeout = '1s';
         SET LOCAL statement_timeout = '5s';",
    )
    .execute(&mut *tx)
    .await;
    if let Err(source) = result {
        let _ = tx.rollback().await;
        return Err(MigrateError::Sqlx(source));
    }
    Ok(tx)
}

async fn fetch_applied_read_only(
    conn: &mut PgConnection,
) -> Result<BTreeMap<String, (String, chrono::DateTime<chrono::Utc>)>, MigrateError> {
    let state_table = sqlx::query_scalar::<_, Option<String>>(
        "SELECT to_regclass('schema_migrations')::text",
    )
    .fetch_one(&mut *conn)
    .await?;
    if state_table.is_none() {
        return Ok(BTreeMap::new());
    }
    Ok(fetch_applied(conn).await?)
}

/// Reads the optional dirty marker without adding it to the canonical state
/// table. A missing table or column means that this runner has no dirty marker.
async fn fetch_dirty_versions(conn: &mut PgConnection) -> Result<Vec<String>, MigrateError> {
    let state_table = sqlx::query_scalar::<_, Option<String>>(
        "SELECT to_regclass('schema_migrations')::text",
    )
    .fetch_one(&mut *conn)
    .await?;
    if state_table.is_none() {
        return Ok(Vec::new());
    }
    let has_dirty_column = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (
             SELECT 1 FROM pg_attribute
             WHERE attrelid = to_regclass('schema_migrations')
               AND attname = 'dirty' AND attnum > 0 AND NOT attisdropped
         )",
    )
    .fetch_one(&mut *conn)
    .await?;
    if !has_dirty_column {
        return Ok(Vec::new());
    }
    let rows = sqlx::query("SELECT version FROM schema_migrations WHERE dirty ORDER BY version")
        .fetch_all(&mut *conn)
        .await?;
    Ok(rows
        .into_iter()
        .map(|row| row.get::<String, _>("version"))
        .collect())
}

fn preflight_statuses(
    migrations: &[Migration],
    resolution: &LegacyAliasResolution,
) -> Vec<MigrationStatus> {
    let mut statuses = Vec::new();
    let mut seen = BTreeSet::new();
    for migration in migrations {
        seen.insert(migration.version.clone());
        let state = match resolution.applied.get(&migration.version) {
            Some((checksum, applied_at)) => MigrationState::Applied {
                applied_at: *applied_at,
                checksum_matches: !resolution.drift.contains(&migration.version)
                    && checksum == &migration.checksum_hex(),
            },
            None => MigrationState::Pending,
        };
        statuses.push(MigrationStatus {
            version: migration.version.clone(),
            local_checksum: Some(migration.checksum_hex()),
            state,
        });
    }
    for (version, (_, applied_at)) in &resolution.applied {
        if !seen.contains(version) {
            statuses.push(MigrationStatus {
                version: version.clone(),
                local_checksum: None,
                state: MigrationState::AppliedMissingLocal {
                    applied_at: *applied_at,
                },
            });
        }
    }
    statuses
}

async fn migration_preflight_plan_inner(
    pool: &PgPool,
    migrations: &[Migration],
    strict: bool,
) -> Result<MigrationPreflightPlan, MigrateError> {
    validate_migrations(migrations)?;
    let mut conn = pool.acquire().await?;
    let mut tx = begin_read_only(&mut conn).await?;
    let result: Result<MigrationPreflightPlan, MigrateError> = async {
        let applied = fetch_applied_read_only(&mut tx).await?;
        let dirty = fetch_dirty_versions(&mut tx).await?;
        let resolution = resolve_legacy_aliases(migrations, &applied, false)?;
        let statuses = preflight_statuses(migrations, &resolution);
        let pending = migrations
            .iter()
            .filter(|migration| !resolution.applied.contains_key(&migration.version))
            .cloned()
            .collect();

        // A dirty marker is itself a refusal condition. Build the readable
        // status view first, but do not let alias normalization hide it. The
        // CLI maps this plan to its typed dirty refusal before rendering a
        // successful preflight.
        if strict && dirty.is_empty() {
            let strict_resolution = resolve_legacy_aliases(migrations, &applied, true)?;
            detect_drift(migrations, &strict_resolution.applied)?;
        }
        Ok(MigrationPreflightPlan {
            statuses,
            pending,
            dirty,
        })
    }
    .await;
    match result {
        Ok(plan) => {
            tx.rollback().await?;
            Ok(plan)
        }
        Err(error) => {
            let _ = tx.rollback().await;
            Err(error)
        }
    }
}

/// Reads status and the exact up-plan in one explicit read-only transaction.
/// Unlike [`migrate_status`] and [`migrate_dry_run`], this does not ensure that
/// `schema_migrations` exists. Strict alias resolution and checksum checks are
/// identical to dry-run; dirty markers are returned for the CLI to refuse.
pub async fn migrate_preflight_plan(
    pool: &PgPool,
    migrations: &[Migration],
) -> Result<MigrationPreflightPlan, MigrateError> {
    migration_preflight_plan_inner(pool, migrations, true).await
}

/// Read-only status twin for callers that need the lenient status view. Drift
/// remains visible as `checksum_matches = false`, as in [`migrate_status`].
pub async fn migrate_status_read_only(
    pool: &PgPool,
    migrations: &[Migration],
) -> Result<Vec<MigrationStatus>, MigrateError> {
    Ok(migration_preflight_plan_inner(pool, migrations, false)
        .await?
        .statuses)
}

/// Read-only dry-run twin. It uses the same strict alias/checksum checks as
/// [`migrate_dry_run"], refuses an optional dirty marker with [`MigrateError::Dirty`],
/// and never creates the state table or applies SQL.
pub async fn migrate_dry_run_read_only(
    pool: &PgPool,
    migrations: &[Migration],
) -> Result<Vec<String>, MigrateError> {
    let plan = migration_preflight_plan_inner(pool, migrations, true).await?;
    if !plan.dirty.is_empty() {
        return Err(MigrateError::Dirty {
            versions: plan.dirty,
        });
    }
    Ok(plan
        .pending
        .into_iter()
        .map(|migration| migration.version)
        .collect())
}

/// Observes granted migration advisory-lock holders through `pg_locks`.
/// This deliberately uses no `pg_advisory_lock` or `pg_try_advisory_lock`
/// function, so a successful probe cannot leave a lock behind.
pub async fn probe_migration_lock(pool: &PgPool) -> Result<MigrationLockProbe, MigrateError> {
    let key = match PgAdvisoryLock::new(ADVISORY_LOCK_KEY).key() {
        PgAdvisoryLockKey::BigInt(key) => *key,
        _ => unreachable!("the string migration lock key is always a bigint"),
    };
    let mut conn = pool.acquire().await?;
    let mut tx = begin_read_only(&mut conn).await?;
    let result: Result<MigrationLockProbe, MigrateError> = async {
        let rows = sqlx::query(
            "SELECT l.pid
             FROM pg_locks AS l
             WHERE l.locktype = 'advisory' AND l.granted AND l.objsubid = 1
               AND l.database = (SELECT oid FROM pg_database WHERE datname = current_database())
               AND (((l.classid::bigint << 32) | l.objid::bigint) = $1)
             ORDER BY l.pid",
        )
        .bind(key)
        .fetch_all(&mut *tx)
        .await?;
        Ok(MigrationLockProbe {
            holders: rows
                .into_iter()
                .map(|row| row.get::<i32, _>("pid"))
                .collect(),
        })
    }
    .await;
    match result {
        Ok(probe) => {
            tx.rollback().await?;
            Ok(probe)
        }
        Err(error) => {
            let _ = tx.rollback().await;
            Err(error)
        }
    }
}

/// Looks up a relation by a bound regclass string. The CLI supplies a safely
/// quoted identifier; binding it also prevents SQL injection through names.
/// `Ok(None)` means the relation does not exist.
pub async fn migration_table_stats(
    pool: &PgPool,
    table: &str,
) -> Result<Option<MigrationTableStats>, MigrateError> {
    let mut conn = pool.acquire().await?;
    let mut tx = begin_read_only(&mut conn).await?;
    let result: Result<Option<MigrationTableStats>, MigrateError> = async {
        let row = sqlx::query(
            "SELECT pg_total_relation_size(c.oid) AS total_bytes,
                    c.reltuples::bigint AS estimated_rows
             FROM pg_class AS c
             WHERE c.oid = to_regclass($1)",
        )
        .bind(table)
        .fetch_optional(&mut *tx)
        .await?;
        Ok(row.map(|row| MigrationTableStats {
            total_bytes: row.get("total_bytes"),
            estimated_rows: row.get("estimated_rows"),
        }))
    }
    .await;
    match result {
        Ok(stats) => {
            tx.rollback().await?;
            Ok(stats)
        }
        Err(error) => {
            let _ = tx.rollback().await;
            Err(error)
        }
    }
}

fn undefined_schema_object(error: &sqlx::Error) -> bool {
    matches!(
        error,
        sqlx::Error::Database(database)
            if matches!(database.code().as_deref(), Some("42P01" | "42703"))
    )
}

/// Returns live control-plane replica versions, or `None` when an older schema
/// does not have the replica registry columns needed for this comparison.
/// Liveness uses the same heartbeat interval as the membership read path.
pub async fn connected_replica_versions(
    pool: &PgPool,
) -> Result<Option<Vec<String>>, MigrateError> {
    let mut conn = pool.acquire().await?;
    let mut tx = begin_read_only(&mut conn).await?;
    let result: Result<Option<Vec<String>>, MigrateError> = async {
        let rows = sqlx::query(
            "SELECT DISTINCT version
             FROM nodes
             WHERE is_replica AND deleted_at IS NULL AND stopped_at IS NULL
               AND heartbeat_at + heartbeat_interval >= now()
             ORDER BY version",
        )
        .fetch_all(&mut *tx)
        .await;
        match rows {
            Ok(rows) => {
                let versions = rows
                    .into_iter()
                    .map(|row| row.get::<String, _>("version"))
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect();
                Ok(Some(versions))
            }
            Err(error) if undefined_schema_object(&error) => Ok(None),
            Err(error) => Err(MigrateError::Sqlx(error)),
        }
    }
    .await;
    match result {
        Ok(versions) => {
            tx.rollback().await?;
            Ok(versions)
        }
        Err(error) => {
            let _ = tx.rollback().await;
            Err(error)
        }
    }
}

/// Migrates to the requested target. This is the single schema-change entry
/// point for startup and packaging commands; callers decide how to turn the
/// returned outcome or error into a process exit status.
///
/// A session advisory lock is held on one connection across the entire run.
/// Up migrations retain one transaction per file. Down-to-zero uses one
/// transaction so a missing down file or failed rollback cannot leave a
/// partially reverted schema. The lock is explicitly released on every return
/// path and is also released by Postgres if the connection is lost.
pub async fn migrate(
    pool: &PgPool,
    migrations: &[Migration],
    direction: MigrateDirection,
) -> Result<MigrateOutcome, MigrateError> {
    validate_migrations(migrations)?;
    let lock = PgAdvisoryLock::new(ADVISORY_LOCK_KEY);
    let mut guard = lock.acquire(pool.acquire().await?).await?;
    let result = match direction {
        MigrateDirection::Up => migrate_up_inner(guard.as_mut(), migrations).await,
        MigrateDirection::DownToZero => migrate_down_to_zero(guard.as_mut(), migrations).await,
    };
    let release = guard.release_now().await;
    match result {
        Ok(outcome) => {
            release?;
            Ok(outcome)
        }
        Err(err) => {
            if let Err(release_err) = release {
                tracing::warn!(%release_err, "failed to release migration advisory lock");
            }
            Err(err)
        }
    }
}

async fn migrate_up_inner(
    conn: &mut PgConnection,
    migrations: &[Migration],
) -> Result<MigrateOutcome, MigrateError> {
    // Alias every known legacy stem before considering any pending SQL. The
    // separate transaction makes the state rename atomic with drift checks;
    // a failure leaves both the old stems and schema untouched.
    alias_legacy_migrations(conn, migrations).await?;

    let mut outcome = MigrateOutcome::default();

    for migration in migrations {
        let mut tx = conn.begin().await.map_err(|source| MigrateError::Apply {
            version: migration.version.clone(),
            source,
        })?;
        let result = apply_locked(&mut tx, migrations, migration).await;
        match result {
            Ok(true) => {
                tx.commit().await.map_err(|source| MigrateError::Apply {
                    version: migration.version.clone(),
                    source,
                })?;
                tracing::info!(version = %migration.version, "applied migration");
                outcome.applied.push(migration.version.clone());
            }
            Ok(false) => {
                tx.commit().await?;
            }
            Err(err) => {
                let _ = tx.rollback().await;
                return Err(err);
            }
        }
    }
    Ok(outcome)
}

/// Returns `Ok(true)` when the migration was applied and `Ok(false)` when a
/// serialized runner had already applied it.
async fn apply_locked(
    tx: &mut Transaction<'_, Postgres>,
    migrations: &[Migration],
    migration: &Migration,
) -> Result<bool, MigrateError> {
    ensure_state_table(tx).await?;
    let applied = fetch_applied(tx).await?;
    detect_drift(migrations, &applied)?;
    if applied.contains_key(&migration.version) {
        return Ok(false);
    }

    // Migration files are trusted, operator-owned SQL applied verbatim.
    if let Err(source) = raw_sql(AssertSqlSafe(migration.sql.clone()))
        .execute(&mut **tx)
        .await
    {
        return Err(MigrateError::Apply {
            version: migration.version.clone(),
            source,
        });
    }
    sqlx::query("INSERT INTO schema_migrations (version, checksum) VALUES ($1, $2)")
        .bind(&migration.version)
        .bind(migration.checksum_hex())
        .execute(&mut **tx)
        .await
        .map_err(|source| MigrateError::Apply {
            version: migration.version.clone(),
            source,
        })?;
    Ok(true)
}

async fn migrate_down_to_zero(
    conn: &mut PgConnection,
    migrations: &[Migration],
) -> Result<MigrateOutcome, MigrateError> {
    let mut tx = conn.begin().await?;
    if let Err(err) = alias_legacy_migrations_tx(&mut tx, migrations).await {
        let _ = tx.rollback().await;
        return Err(err);
    }
    let result = revert_all_locked(&mut tx, migrations).await;
    match result {
        Ok(outcome) => {
            tx.commit().await?;
            for version in &outcome.reverted {
                tracing::info!(%version, "reverted migration");
            }
            Ok(outcome)
        }
        Err(err) => {
            let _ = tx.rollback().await;
            Err(err)
        }
    }
}

async fn revert_all_locked(
    tx: &mut Transaction<'_, Postgres>,
    migrations: &[Migration],
) -> Result<MigrateOutcome, MigrateError> {
    ensure_state_table(tx).await?;
    let applied = fetch_applied(tx).await?;
    detect_drift(migrations, &applied)?;

    for version in applied.keys() {
        let migration = migrations
            .iter()
            .find(|migration| &migration.version == version)
            .ok_or_else(|| MigrateError::DownMissingLocal(version.clone()))?;
        if migration.down_sql.is_none() {
            return Err(MigrateError::DownUnsupported {
                version: version.clone(),
            });
        }
    }

    let mut outcome = MigrateOutcome::default();
    for migration in migrations.iter().rev() {
        if !applied.contains_key(&migration.version) {
            continue;
        }
        let down_sql =
            migration
                .down_sql
                .as_deref()
                .ok_or_else(|| MigrateError::DownUnsupported {
                    version: migration.version.clone(),
                })?;
        if let Err(source) = raw_sql(AssertSqlSafe(down_sql.to_owned()))
            .execute(&mut **tx)
            .await
        {
            return Err(MigrateError::Revert {
                version: migration.version.clone(),
                source,
            });
        }
        sqlx::query("DELETE FROM schema_migrations WHERE version = $1")
            .bind(&migration.version)
            .execute(&mut **tx)
            .await
            .map_err(|source| MigrateError::Revert {
                version: migration.version.clone(),
                source,
            })?;
        outcome.reverted.push(migration.version.clone());
    }
    Ok(outcome)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checksum_is_sha256_hex_of_sql() {
        let m = Migration::new("0001_a", "SELECT 1;");
        // printf 'SELECT 1;' | sha256sum
        assert_eq!(
            m.checksum_hex(),
            "17db4fd369edb9244b9f91d9aeed145c3d04ad8ba6e95d06247f07a63527d11a"
        );
        assert_eq!(m.checksum, checksum_of(b"SELECT 1;"));
    }

    #[test]
    fn checksum_differs_on_modified_sql() {
        let a = Migration::new("0001_a", "SELECT 1;");
        let b = Migration::new("0001_a", "SELECT 2;");
        assert_ne!(a.checksum_hex(), b.checksum_hex());
    }

    #[test]
    fn load_orders_by_version_and_skips_non_sql() {
        let dir = std::env::temp_dir().join(format!(
            "libredev-db-test-{}-{}",
            std::process::id(),
            "ordered"
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("0002_beta.sql"), "SELECT 2;").unwrap();
        std::fs::write(dir.join("0001_alpha.sql"), "SELECT 1;").unwrap();
        std::fs::write(dir.join("notes.txt"), "ignore me").unwrap();
        std::fs::write(dir.join(".hidden.sql"), "SELECT 0;").unwrap();

        let migrations = load_migrations_from_dir(&dir).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();

        let versions: Vec<_> = migrations.iter().map(|m| m.version.as_str()).collect();
        assert_eq!(versions, ["0001_alpha", "0002_beta"]);
    }

    #[test]
    fn load_rejects_empty_migration_file() {
        let dir = std::env::temp_dir().join(format!(
            "libredev-db-test-{}-{}",
            std::process::id(),
            "empty"
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("0001_blank.sql"), "  \n").unwrap();

        let err = load_migrations_from_dir(&dir).unwrap_err();
        std::fs::remove_dir_all(&dir).unwrap();

        assert!(matches!(err, MigrateError::InvalidFile { .. }));
    }

    #[test]
    fn drift_detected_when_applied_checksum_differs() {
        let applied = BTreeMap::from([(
            "0001_a".to_owned(),
            (
                Migration::new("0001_a", "SELECT 1;").checksum_hex(),
                chrono::Utc::now(),
            ),
        )]);
        let modified = [Migration::new("0001_a", "SELECT 2;")];
        let err = detect_drift(&modified, &applied).unwrap_err();
        assert!(matches!(err, MigrateError::Drift { .. }));

        let same = [Migration::new("0001_a", "SELECT 1;")];
        assert!(detect_drift(&same, &applied).is_ok());

        let unknown = [Migration::new("0002_b", "SELECT 3;")];
        assert!(detect_drift(&unknown, &applied).is_ok());
    }
}
