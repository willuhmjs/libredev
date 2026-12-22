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
use sqlx::postgres::PgAdvisoryLock;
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

    let mut statuses = Vec::new();
    let mut seen = Vec::with_capacity(migrations.len());
    for m in migrations {
        seen.push(m.version.clone());
        let state = match applied.get(&m.version) {
            Some((checksum, applied_at)) => MigrationState::Applied {
                applied_at: *applied_at,
                checksum_matches: checksum == &m.checksum_hex(),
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
    detect_drift(migrations, &applied)?;
    Ok(migrations
        .iter()
        .filter(|m| !applied.contains_key(&m.version))
        .map(|m| m.version.clone())
        .collect())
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
