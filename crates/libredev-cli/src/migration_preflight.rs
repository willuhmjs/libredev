//! Read-only migration preflight for operators.
//!
//! This module is intentionally **not registered** in `cli.rs` or `lib.rs` yet.
//! The later CLI integration lane owns those two files. The production entry
//! point is [`run_url`]; tests use [`PreflightBackend`] to supply observations
//! without a database. No path in this module calls the migration runner.
//!
//! The SQL reader is deliberately conservative: it recognizes common table
//! DDL and index references, ignores comments and quoted strings, and reports
//! a migration with no detected references instead of inventing table impact.
//! Catalog statistics are best-effort; an unavailable statistic is rendered as
//! `-` with a note rather than being presented as zero.

use std::collections::BTreeMap;
use std::io::Write;

use async_trait::async_trait;
use libredev_db::migrate::{
    Migration, MigrationLockProbe, MigrationPreflightPlan, MigrationState, MigrationStatus,
    MigrationTableStats, MigrateError, connected_replica_versions, migrate_preflight_plan,
    migration_table_stats,
    probe_migration_lock,
};
use libredev_db::{PoolError, single_connection_pool};

pub const PREFLIGHT_EXIT_OK: i32 = 0;
pub const PREFLIGHT_EXIT_REFUSED: i32 = 1;

/// A schema-qualified relation name. Unquoted SQL identifiers are folded to
/// lowercase by the lexer; quoted identifiers retain their exact spelling.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct TableRef {
    pub schema: Option<String>,
    pub name: String,
}

impl TableRef {
    /// A safely quoted regclass lookup string for the DB helper.
    #[must_use]
    pub fn regclass(&self) -> String {
        match &self.schema {
            Some(schema) => {
                format!("{}.{}", quote_identifier(schema), quote_identifier(&self.name))
            }
            None => quote_identifier(&self.name),
        }
    }

    fn display(&self) -> String {
        match &self.schema {
            Some(schema) => format!("{schema}.{}", self.name),
            None => self.name.clone(),
        }
    }
}

fn quote_identifier(identifier: &str) -> String {
    format!("\"{}\"", identifier.replace('"', "\"\""))
}

/// One pending migration and the relations its SQL references.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingMigrationImpact {
    pub migration: Migration,
    pub tables: Vec<TableImpact>,
}

/// Best-effort pre-upgrade statistics for one table reference.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TableImpact {
    pub table: TableRef,
    pub stats: Option<MigrationTableStats>,
    /// `new relation`, `unavailable`, or another explicit explanation.
    pub note: Option<String>,
}

/// A successful, readable preflight report. A mismatch is represented by a
/// refusal containing this report as well, so operators still see the plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreflightReport {
    pub binary_version: String,
    pub from_version: Option<String>,
    pub schema_target: String,
    pub statuses: Vec<MigrationStatus>,
    pub pending: Vec<PendingMigrationImpact>,
    pub lock_holders: Vec<i32>,
    /// `None` means the replica registry is unavailable on an older schema;
    /// `Some([])` means no live replicas were found.
    pub connected_versions: Option<Vec<String>>,
}

/// Conditions that make a preflight a refusal rather than a successful check.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PreflightRefusal {
    #[error("migration checksum drift at {version}: stored {stored}, local file has {found}")]
    Drift {
        version: String,
        stored: String,
        found: String,
    },
    #[error("database schema is dirty at migration(s): {versions:?}")]
    Dirty { versions: Vec<String> },
    #[error("migration advisory lock is held by backend pid(s): {holders:?}")]
    LockContended { holders: Vec<i32> },
    #[error("connected replica version mismatch: binary {binary_version}, connected {connected_versions:?}")]
    ConnectedVersionMismatch {
        binary_version: String,
        connected_versions: Vec<String>,
    },
    #[error("database contains applied migration {version} with no local file")]
    UnknownAppliedMigration { version: String },
}

/// The command result. `Refused` always has a nonzero exit code; an optional
/// report lets a version-mismatch refusal retain readable pending output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PreflightOutcome {
    Success(PreflightReport),
    Refused {
        refusal: PreflightRefusal,
        report: Option<PreflightReport>,
    },
}

impl PreflightOutcome {
    #[must_use]
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::Success(_) => PREFLIGHT_EXIT_OK,
            Self::Refused { .. } => PREFLIGHT_EXIT_REFUSED,
        }
    }

    #[must_use]
    pub fn is_success(&self) -> bool {
        matches!(self, Self::Success(_))
    }
}

/// Operational failures are distinct from an operator refusal. The latter is
/// rendered and returned as exit code 1; these errors propagate to the CLI's
/// normal error handler.
#[derive(Debug, thiserror::Error)]
pub enum MigrationPreflightError {
    #[error(transparent)]
    Database(#[from] MigrateError),
    #[error(transparent)]
    Connection(#[from] PoolError),
    #[error("failed to write migration preflight output: {0}")]
    Output(#[from] std::io::Error),
}

/// Injectable database seam used by the command implementation and its fake
/// PostgreSQL tests. Each production method opens and closes a short-lived
/// pool; this keeps `sqlx` out of the CLI's public dependency surface while
/// preserving the read-only DB helpers as the single query implementation.
#[async_trait]
pub trait PreflightBackend {
    async fn lock(&self) -> Result<MigrationLockProbe, MigrationPreflightError>;
    async fn plan(
        &self,
        migrations: &[Migration],
    ) -> Result<MigrationPreflightPlan, MigrationPreflightError>;
    async fn table_stats(
        &self,
        table: &str,
    ) -> Result<Option<MigrationTableStats>, MigrationPreflightError>;
    async fn connected_versions(&self) -> Result<Option<Vec<String>>, MigrationPreflightError>;
}

struct PostgresBackend {
    url: String,
}

#[async_trait]
impl PreflightBackend for PostgresBackend {
    async fn lock(&self) -> Result<MigrationLockProbe, MigrationPreflightError> {
        let pool = single_connection_pool(&self.url)?;
        let result = probe_migration_lock(&pool)
            .await
            .map_err(MigrationPreflightError::Database);
        pool.close().await;
        result
    }

    async fn plan(
        &self,
        migrations: &[Migration],
    ) -> Result<MigrationPreflightPlan, MigrationPreflightError> {
        let pool = single_connection_pool(&self.url)?;
        let result = migrate_preflight_plan(&pool, migrations)
            .await
            .map_err(MigrationPreflightError::Database);
        pool.close().await;
        result
    }

    async fn table_stats(
        &self,
        table: &str,
    ) -> Result<Option<MigrationTableStats>, MigrationPreflightError> {
        let pool = single_connection_pool(&self.url)?;
        let result = migration_table_stats(&pool, table)
            .await
            .map_err(MigrationPreflightError::Database);
        pool.close().await;
        result
    }

    async fn connected_versions(&self) -> Result<Option<Vec<String>>, MigrationPreflightError> {
        let pool = single_connection_pool(&self.url)?;
        let result = connected_replica_versions(&pool)
            .await
            .map_err(MigrationPreflightError::Database);
        pool.close().await;
        result
    }
}

/// True when the connected set is not exactly the running binary version.
/// Multiple distinct versions mismatch even if one happens to equal the binary.
#[must_use]
pub fn connected_version_mismatch(binary_version: &str, versions: Option<&[String]>) -> bool {
    versions.is_some_and(|versions| {
        versions.len() > 1 || versions.iter().any(|version| version != binary_version)
    })
}

/// Collects a preflight outcome through the injectable seam.
pub async fn check_with_backend<B: PreflightBackend + Sync>(
    backend: &B,
    migrations: &[Migration],
    binary_version: &str,
) -> Result<PreflightOutcome, MigrationPreflightError> {
    let lock = backend.lock().await?;
    if lock.is_held() {
        return Ok(PreflightOutcome::Refused {
            refusal: PreflightRefusal::LockContended {
                holders: lock.holders,
            },
            report: None,
        });
    }

    let plan = match backend.plan(migrations).await {
        Ok(plan) => plan,
        Err(MigrationPreflightError::Database(MigrateError::Drift {
            version,
            stored,
            found,
        })) => {
            return Ok(PreflightOutcome::Refused {
                refusal: PreflightRefusal::Drift {
                    version,
                    stored,
                    found,
                },
                report: None,
            });
        }
        Err(MigrationPreflightError::Database(MigrateError::Dirty { versions })) => {
            return Ok(PreflightOutcome::Refused {
                refusal: PreflightRefusal::Dirty { versions },
                report: None,
            });
        }
        Err(error) => return Err(error),
    };

    if !plan.dirty.is_empty() {
        return Ok(PreflightOutcome::Refused {
            refusal: PreflightRefusal::Dirty {
                versions: plan.dirty.clone(),
            },
            report: None,
        });
    }
    if let Some(status) = plan
        .statuses
        .iter()
        .find(|status| matches!(&status.state, MigrationState::AppliedMissingLocal { .. }))
    {
        return Ok(PreflightOutcome::Refused {
            refusal: PreflightRefusal::UnknownAppliedMigration {
                version: status.version.clone(),
            },
            report: None,
        });
    }

    let MigrationPreflightPlan {
        statuses,
        pending: pending_migrations,
        ..
    } = plan;
    let from_version = statuses.iter().rev().find_map(|status| {
        matches!(&status.state, MigrationState::Applied { .. }).then(|| status.version.clone())
    });
    let schema_target = pending_migrations
        .last()
        .map(|migration| migration.version.clone())
        .or_else(|| from_version.clone())
        .unwrap_or_else(|| "none".to_owned());

    let mut stats_cache: BTreeMap<String, Option<MigrationTableStats>> = BTreeMap::new();
    let mut stat_warnings: BTreeMap<String, String> = BTreeMap::new();
    let mut pending = Vec::with_capacity(pending_migrations.len());
    for migration in pending_migrations {
        let tables = table_references(&migration.sql);
        let mut impacts = Vec::with_capacity(tables.len());
        for table in tables {
            let key = table.regclass();
            if !stats_cache.contains_key(&key) {
                match backend.table_stats(&key).await {
                    Ok(stats) => {
                        stats_cache.insert(key.clone(), stats);
                    }
                    Err(error) => {
                        stat_warnings.insert(key.clone(), error.to_string());
                        stats_cache.insert(key.clone(), None);
                    }
                }
            }
            let stats = stats_cache.get(&key).cloned().flatten();
            let note = if let Some(warning) = stat_warnings.get(&key) {
                Some(format!("statistics unavailable: {warning}"))
            } else if stats.is_none() {
                Some("relation not found or no row estimate available".to_owned())
            } else if stats
                .as_ref()
                .is_some_and(|stats| stats.estimated_rows < 0)
            {
                Some("row estimate unavailable".to_owned())
            } else {
                None
            };
            impacts.push(TableImpact {
                table,
                stats,
                note,
            });
        }
        pending.push(PendingMigrationImpact {
            migration,
            tables: impacts,
        });
    }

    let connected_versions = backend.connected_versions().await?;
    let mismatch = connected_version_mismatch(binary_version, connected_versions.as_deref());
    let report = PreflightReport {
        binary_version: binary_version.to_owned(),
        from_version,
        schema_target,
        statuses,
        pending,
        lock_holders: lock.holders,
        connected_versions: connected_versions.clone(),
    };
    if mismatch {
        return Ok(PreflightOutcome::Refused {
            refusal: PreflightRefusal::ConnectedVersionMismatch {
                binary_version: binary_version.to_owned(),
                connected_versions: connected_versions.unwrap_or_default(),
            },
            report: Some(report),
        });
    }
    Ok(PreflightOutcome::Success(report))
}

/// Runs and renders a preflight through a fake or production backend.
pub async fn run_with_backend<B: PreflightBackend + Sync>(
    backend: &B,
    migrations: &[Migration],
    binary_version: &str,
    out: &mut dyn Write,
) -> Result<i32, MigrationPreflightError> {
    let outcome = check_with_backend(backend, migrations, binary_version).await?;
    render_outcome(out, &outcome)?;
    Ok(outcome.exit_code())
}

/// Production entry point for the later CLI registration lane.
pub async fn run_url(
    url: &str,
    migrations: &[Migration],
    binary_version: &str,
    out: &mut dyn Write,
) -> Result<i32, MigrationPreflightError> {
    run_with_backend(
        &PostgresBackend {
            url: url.to_owned(),
        },
        migrations,
        binary_version,
        out,
    )
    .await
}

/// Renders either a successful report or an explicit refusal. Refusals never
/// get a success footer, and every path states that no migration was applied.
pub fn render_outcome(
    out: &mut dyn Write,
    outcome: &PreflightOutcome,
) -> Result<(), std::io::Error> {
    match outcome {
        PreflightOutcome::Success(report) => {
            render_report(out, report)?;
            writeln!(out, "Preflight: OK; no migrations were applied.")?;
        }
        PreflightOutcome::Refused { refusal, report } => {
            if let Some(report) = report {
                render_report(out, report)?;
            }
            writeln!(out, "Preflight refused: {refusal}")?;
            writeln!(out, "No migrations were applied.")?;
        }
    }
    Ok(())
}

fn render_report(out: &mut dyn Write, report: &PreflightReport) -> Result<(), std::io::Error> {
    writeln!(out, "Migration preflight (read-only; no migrations applied)")?;
    writeln!(out, "Binary version: {}", report.binary_version)?;
    if report.pending.is_empty() {
        writeln!(out, "No pending migrations.")?;
    } else {
        writeln!(
            out,
            "Schema: {} -> {}",
            report.from_version.as_deref().unwrap_or("none"),
            report.schema_target
        )?;
        writeln!(out, "Pending migrations: {}", report.pending.len())?;
        writeln!(
            out,
            "VERSION  CHECKSUM  TABLE  TABLE SIZE  TABLE ROWS  NOTE"
        )?;
        for pending in &report.pending {
            if pending.tables.is_empty() {
                writeln!(
                    out,
                    "{}  {}  -  -  -  no table references detected",
                    pending.migration.version,
                    pending.migration.checksum_hex()
                )?;
                continue;
            }
            for impact in &pending.tables {
                let size = impact
                    .stats
                    .as_ref()
                    .map(|stats| format_bytes(stats.total_bytes))
                    .unwrap_or_else(|| "-".to_owned());
                let rows = impact.stats.as_ref().map_or_else(
                    || "-".to_owned(),
                    |stats| format_rows(stats.estimated_rows),
                );
                writeln!(
                    out,
                    "{}  {}  {}  {}  {}  {}",
                    pending.migration.version,
                    pending.migration.checksum_hex(),
                    impact.table.display(),
                    size,
                    rows,
                    impact.note.as_deref().unwrap_or("-")
                )?;
            }
        }
    }
    if report.lock_holders.is_empty() {
        writeln!(out, "Migration lock: not held")?;
    } else {
        writeln!(out, "Migration lock: held by {:?}", report.lock_holders)?;
    }
    match &report.connected_versions {
        None => writeln!(
            out,
            "Connected replicas: version data unavailable (older schema)"
        )?,
        Some(versions) if versions.is_empty() => {
            writeln!(out, "Connected replicas: none found")?;
        }
        Some(versions) => {
            let comparison = if connected_version_mismatch(
                &report.binary_version,
                Some(versions.as_slice()),
            ) {
                "mismatch"
            } else {
                "matches binary"
            };
            writeln!(
                out,
                "Connected replicas: {} ({comparison})",
                versions.join(", ")
            )?;
        }
    }
    Ok(())
}

fn format_rows(rows: i64) -> String {
    match rows {
        0 => "0".to_owned(),
        rows if rows > 0 => format!("~{rows}"),
        _ => "-".to_owned(),
    }
}

#[allow(clippy::cast_precision_loss)]
fn format_bytes(bytes: i64) -> String {
    if bytes < 0 {
        return "-".to_owned();
    }
    const UNITS: &[&str] = &["B", "KiB", "MiB", "GiB", "TiB"];
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    format!("{value:.1} {}", UNITS[unit])
}

// ---------------------------------------------------------------------------
// Conservative SQL table-reference reader
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
enum SqlToken {
    Word(String),
    Quoted(String),
    Symbol(char),
}

impl SqlToken {
    fn word(&self, expected: &str) -> bool {
        matches!(self, Self::Word(word) if word.eq_ignore_ascii_case(expected))
    }
}

fn lex_sql(sql: &str) -> Vec<SqlToken> {
    let chars: Vec<char> = sql.chars().collect();
    let mut tokens = Vec::new();
    let mut index = 0;
    while index < chars.len() {
        let ch = chars[index];
        if ch.is_whitespace() {
            index += 1;
            continue;
        }
        if ch == '-' && chars.get(index + 1) == Some(&'-') {
            index += 2;
            while index < chars.len() && chars[index] != '\n' {
                index += 1;
            }
            continue;
        }
        if ch == '/' && chars.get(index + 1) == Some(&'*') {
            index += 2;
            let mut depth = 1;
            while index < chars.len() && depth > 0 {
                if chars[index] == '/' && chars.get(index + 1) == Some(&'*') {
                    depth += 1;
                    index += 2;
                } else if chars[index] == '*' && chars.get(index + 1) == Some(&'/') {
                    depth -= 1;
                    index += 2;
                } else {
                    index += 1;
                }
            }
            continue;
        }
        if ch == '\'' {
            index += 1;
            while index < chars.len() {
                if chars[index] == '\'' {
                    if chars.get(index + 1) == Some(&'\'') {
                        index += 2;
                    } else {
                        index += 1;
                        break;
                    }
                } else {
                    index += 1;
                }
            }
            continue;
        }
        if ch == '"' {
            index += 1;
            let mut identifier = String::new();
            while index < chars.len() {
                if chars[index] == '"' {
                    if chars.get(index + 1) == Some(&'"') {
                        identifier.push('"');
                        index += 2;
                    } else {
                        index += 1;
                        break;
                    }
                } else {
                    identifier.push(chars[index]);
                    index += 1;
                }
            }
            tokens.push(SqlToken::Quoted(identifier));
            continue;
        }
        if ch == '$' {
            if let Some(delimiter) = dollar_quote_delimiter(&chars, index) {
                index += delimiter.len();
                while index + delimiter.len() <= chars.len() {
                    if chars[index..].starts_with(&delimiter) {
                        index += delimiter.len();
                        break;
                    }
                    index += 1;
                }
                continue;
            }
        }
        if ch.is_alphanumeric() || ch == '_' || ch == '$' {
            let start = index;
            index += 1;
            while index < chars.len()
                && (chars[index].is_alphanumeric() || chars[index] == '_' || chars[index] == '$')
            {
                index += 1;
            }
            tokens.push(SqlToken::Word(chars[start..index].iter().collect()));
            continue;
        }
        tokens.push(SqlToken::Symbol(ch));
        index += 1;
    }
    tokens
}

fn dollar_quote_delimiter(chars: &[char], start: usize) -> Option<Vec<char>> {
    if chars.get(start) != Some(&'$') {
        return None;
    }
    let mut end = start + 1;
    while end < chars.len() && (chars[end].is_alphanumeric() || chars[end] == '_') {
        end += 1;
    }
    if chars.get(end) != Some(&'$') {
        return None;
    }
    Some(chars[start..=end].to_vec())
}

fn identifier(token: &SqlToken) -> Option<String> {
    match token {
        SqlToken::Word(word) => Some(word.to_lowercase()),
        SqlToken::Quoted(identifier) => Some(identifier.clone()),
        SqlToken::Symbol(_) => None,
    }
}

fn parse_table_name(tokens: &[SqlToken], mut index: usize) -> Option<(TableRef, usize)> {
    if tokens.get(index).is_some_and(|token| token.word("ONLY")) {
        index += 1;
    }
    let first = identifier(tokens.get(index)?)?;
    index += 1;
    if tokens.get(index) == Some(&SqlToken::Symbol('.')) {
        let name = identifier(tokens.get(index + 1)?)?;
        Some((
            TableRef {
                schema: Some(first),
                name,
            },
            index + 2,
        ))
    } else {
        Some((
            TableRef {
                schema: None,
                name: first,
            },
            index,
        ))
    }
}

fn skip_if_exists(tokens: &[SqlToken], mut index: usize) -> usize {
    if tokens.get(index).is_some_and(|token| token.word("IF")) {
        if tokens.get(index + 1).is_some_and(|token| token.word("EXISTS")) {
            index += 2;
        } else if tokens.get(index + 1).is_some_and(|token| token.word("NOT"))
            && tokens.get(index + 2).is_some_and(|token| token.word("EXISTS"))
        {
            index += 3;
        }
    }
    index
}

fn push_unique(references: &mut Vec<TableRef>, table: TableRef) {
    if !references.contains(&table) {
        references.push(table);
    }
}

fn parse_table_list(
    tokens: &[SqlToken],
    mut index: usize,
    references: &mut Vec<TableRef>,
) -> usize {
    index = skip_if_exists(tokens, index);
    while let Some((table, next)) = parse_table_name(tokens, index) {
        push_unique(references, table);
        index = next;
        if tokens.get(index) != Some(&SqlToken::Symbol(',')) {
            break;
        }
        index += 1;
    }
    index
}

/// Extracts common `CREATE/ALTER/DROP TABLE`, `TRUNCATE`, and `CREATE INDEX`
/// references. This is intentionally not a SQL parser: dynamic DDL is omitted
/// and the output says when no references were detected.
fn table_references(sql: &str) -> Vec<TableRef> {
    let tokens = lex_sql(sql);
    let mut references = Vec::new();
    let mut index = 0;
    while index < tokens.len() {
        if tokens[index].word("CREATE") {
            let mut cursor = index + 1;
            while tokens.get(cursor).is_some_and(|token| {
                token.word("UNLOGGED")
                    || token.word("TEMP")
                    || token.word("TEMPORARY")
                    || token.word("GLOBAL")
                    || token.word("LOCAL")
            }) {
                cursor += 1;
            }
            if tokens.get(cursor).is_some_and(|token| token.word("TABLE")) {
                cursor = skip_if_exists(&tokens, cursor + 1);
                if let Some((table, next)) = parse_table_name(&tokens, cursor) {
                    push_unique(&mut references, table);
                    index = next;
                    continue;
                }
            }
            // Index creation changes relation size even though it has no new
            // table name of its own. Find the first ON in this statement.
            let mut on = cursor;
            while on < tokens.len() && tokens.get(on) != Some(&SqlToken::Symbol(';')) {
                if tokens[on].word("ON") {
                    break;
                }
                on += 1;
            }
            if on < tokens.len() && tokens[on].word("ON") {
                let mut table_index = on + 1;
                if tokens.get(table_index).is_some_and(|token| token.word("ONLY")) {
                    table_index += 1;
                }
                if let Some((table, _)) = parse_table_name(&tokens, table_index) {
                    push_unique(&mut references, table);
                }
            }
        } else if tokens[index].word("ALTER")
            && tokens.get(index + 1).is_some_and(|token| token.word("TABLE"))
        {
            let cursor = skip_if_exists(&tokens, index + 2);
            if let Some((table, next)) = parse_table_name(&tokens, cursor) {
                push_unique(&mut references, table);
                index = next;
                continue;
            }
        } else if tokens[index].word("DROP")
            && tokens.get(index + 1).is_some_and(|token| token.word("TABLE"))
        {
            index = parse_table_list(&tokens, index + 2, &mut references);
            continue;
        } else if tokens[index].word("TRUNCATE") {
            let cursor = if tokens.get(index + 1).is_some_and(|token| token.word("TABLE")) {
                index + 2
            } else {
                index + 1
            };
            index = parse_table_list(&tokens, cursor, &mut references);
            continue;
        }
        index += 1;
    }
    references
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::sync::Mutex;

    use super::*;

    struct FakeBackend {
        lock_holders: Vec<i32>,
        plan: MigrationPreflightPlan,
        drift: Option<(String, String, String)>,
        stats: BTreeMap<String, Option<MigrationTableStats>>,
        versions: Option<Vec<String>>,
        plan_calls: Mutex<usize>,
        table_calls: Mutex<Vec<String>>,
    }

    impl FakeBackend {
        fn new(plan: MigrationPreflightPlan) -> Self {
            Self {
                lock_holders: Vec::new(),
                plan,
                drift: None,
                stats: BTreeMap::new(),
                versions: Some(vec!["0.1.0".to_owned()]),
                plan_calls: Mutex::new(0),
                table_calls: Mutex::new(Vec::new()),
            }
        }
    }

    #[async_trait]
    impl PreflightBackend for FakeBackend {
        async fn lock(&self) -> Result<MigrationLockProbe, MigrationPreflightError> {
            Ok(MigrationLockProbe {
                holders: self.lock_holders.clone(),
            })
        }

        async fn plan(
            &self,
            _migrations: &[Migration],
        ) -> Result<MigrationPreflightPlan, MigrationPreflightError> {
            *self.plan_calls.lock().expect("plan calls lock") += 1;
            if let Some((version, stored, found)) = &self.drift {
                return Err(MigrateError::Drift {
                    version: version.clone(),
                    stored: stored.clone(),
                    found: found.clone(),
                }
                .into());
            }
            Ok(self.plan.clone())
        }

        async fn table_stats(
            &self,
            table: &str,
        ) -> Result<Option<MigrationTableStats>, MigrationPreflightError> {
            self.table_calls
                .lock()
                .expect("table calls lock")
                .push(table.to_owned());
            Ok(self.stats.get(table).cloned().flatten())
        }

        async fn connected_versions(&self) -> Result<Option<Vec<String>>, MigrationPreflightError> {
            Ok(self.versions.clone())
        }
    }

    fn fixture_migrations() -> Vec<Migration> {
        vec![
            Migration::new("0001_base", "CREATE TABLE users (id integer);"),
            Migration::new(
                "0002_add_email",
                "ALTER TABLE users ADD COLUMN email text;",
            ),
            Migration::new("0003_audit", "CREATE TABLE audit_log (id integer);"),
        ]
    }

    fn plan_for(
        migrations: &[Migration],
        applied: &[&str],
        dirty: &[&str],
    ) -> MigrationPreflightPlan {
        let statuses = migrations
            .iter()
            .map(|migration| MigrationStatus {
                version: migration.version.clone(),
                local_checksum: Some(migration.checksum_hex()),
                state: if applied.contains(&migration.version.as_str()) {
                    MigrationState::Applied {
                        applied_at: chrono::Utc::now(),
                        checksum_matches: true,
                    }
                } else {
                    MigrationState::Pending
                },
            })
            .collect();
        let pending = migrations
            .iter()
            .filter(|migration| !applied.contains(&migration.version.as_str()))
            .cloned()
            .collect();
        MigrationPreflightPlan {
            statuses,
            pending,
            dirty: dirty.iter().map(|version| (*version).to_owned()).collect(),
        }
    }

    #[tokio::test]
    async fn pending_render_includes_checksums_table_sizes_and_row_estimates() {
        let migrations = fixture_migrations();
        let plan = plan_for(&migrations, &["0001_base"], &[]);
        let backend = FakeBackend {
            stats: BTreeMap::from([
                (
                    "\"users\"".to_owned(),
                    Some(MigrationTableStats {
                        total_bytes: 2048,
                        estimated_rows: 123,
                    }),
                ),
                ("\"audit_log\"".to_owned(), None),
            ]),
            ..FakeBackend::new(plan)
        };
        let outcome = check_with_backend(&backend, &migrations, "0.1.0")
            .await
            .expect("fake preflight");
        assert!(outcome.is_success());
        assert_eq!(outcome.exit_code(), PREFLIGHT_EXIT_OK);
        let mut output = Vec::new();
        render_outcome(&mut output, &outcome).expect("render");
        let output = String::from_utf8(output).expect("UTF-8 output");
        assert!(output.contains("0002_add_email"));
        assert!(output.contains("0003_audit"));
        assert!(output.contains(&migrations[1].checksum_hex()));
        assert!(output.contains("users  2.0 KiB  ~123"));
        assert!(output.contains("audit_log"));
        assert!(output.contains("relation not found or no row estimate available"));
        assert!(output.contains("Migration lock: not held"));
        assert!(output.contains("Connected replicas: 0.1.0 (matches binary)"));
        assert!(output.contains("Preflight: OK; no migrations were applied."));
        assert_eq!(backend.table_calls.lock().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn dirty_state_is_a_typed_nonzero_refusal_without_table_reads() {
        let migrations = fixture_migrations();
        let plan = plan_for(&migrations, &["0001_base"], &["0002_add_email"]);
        let backend = FakeBackend::new(plan);
        let outcome = check_with_backend(&backend, &migrations, "0.1.0")
            .await
            .expect("fake preflight");
        match &outcome {
            PreflightOutcome::Refused {
                refusal: PreflightRefusal::Dirty { versions },
                ..
            } => assert_eq!(versions, &vec!["0002_add_email".to_owned()]),
            other => panic!("expected dirty refusal, got {other:?}"),
        }
        assert_eq!(outcome.exit_code(), PREFLIGHT_EXIT_REFUSED);
        assert!(backend.table_calls.lock().unwrap().is_empty());
        let mut output = Vec::new();
        render_outcome(&mut output, &outcome).expect("render");
        let output = String::from_utf8(output).expect("UTF-8 output");
        assert!(output.contains("Preflight refused: database schema is dirty"));
        assert!(!output.contains("Preflight: OK"));
    }

    #[tokio::test]
    async fn lock_contention_stops_before_reading_the_plan() {
        let migrations = fixture_migrations();
        let backend = FakeBackend {
            lock_holders: vec![41, 42],
            ..FakeBackend::new(plan_for(&migrations, &[], &[]))
        };
        let outcome = check_with_backend(&backend, &migrations, "0.1.0")
            .await
            .expect("fake preflight");
        match &outcome {
            PreflightOutcome::Refused {
                refusal: PreflightRefusal::LockContended { holders },
                report: None,
            } => assert_eq!(holders, &vec![41, 42]),
            other => panic!("expected lock refusal, got {other:?}"),
        }
        assert_eq!(outcome.exit_code(), PREFLIGHT_EXIT_REFUSED);
        assert_eq!(*backend.plan_calls.lock().unwrap(), 0);
        let mut output = Vec::new();
        render_outcome(&mut output, &outcome).expect("render");
        let output = String::from_utf8(output).expect("UTF-8 output");
        assert!(output.contains("migration advisory lock is held"));
        assert!(!output.contains("Preflight: OK"));
    }

    #[tokio::test]
    async fn connected_replica_mismatch_refuses_but_retains_readable_report() {
        let migrations = fixture_migrations();
        let backend = FakeBackend {
            versions: Some(vec!["0.1.0".to_owned(), "0.2.0".to_owned()]),
            ..FakeBackend::new(plan_for(&migrations, &[], &[]))
        };
        let outcome = check_with_backend(&backend, &migrations, "0.1.0")
            .await
            .expect("fake preflight");
        assert!(matches!(
            &outcome,
            PreflightOutcome::Refused {
                refusal: PreflightRefusal::ConnectedVersionMismatch { .. },
                report: Some(_),
            }
        ));
        assert_eq!(outcome.exit_code(), PREFLIGHT_EXIT_REFUSED);
        let mut output = Vec::new();
        render_outcome(&mut output, &outcome).expect("render");
        let output = String::from_utf8(output).expect("UTF-8 output");
        assert!(output.contains("Pending migrations: 3"));
        assert!(output.contains("Connected replicas: 0.1.0, 0.2.0 (mismatch)"));
        assert!(output.contains("Preflight refused: connected replica version mismatch"));
        assert!(!output.contains("Preflight: OK"));
    }

    #[tokio::test]
    async fn checksum_drift_is_a_typed_nonzero_refusal() {
        let migrations = fixture_migrations();
        let backend = FakeBackend {
            drift: Some((
                "0001_base".to_owned(),
                "stored-checksum".to_owned(),
                "local-checksum".to_owned(),
            )),
            ..FakeBackend::new(plan_for(&migrations, &["0001_base"], &[]))
        };
        let outcome = check_with_backend(&backend, &migrations, "0.1.0")
            .await
            .expect("fake preflight");
        match &outcome {
            PreflightOutcome::Refused {
                refusal: PreflightRefusal::Drift { version, .. },
                report: None,
            } => assert_eq!(version.as_str(), "0001_base"),
            other => panic!("expected drift refusal, got {other:?}"),
        }
        assert_eq!(outcome.exit_code(), PREFLIGHT_EXIT_REFUSED);
        let mut output = Vec::new();
        render_outcome(&mut output, &outcome).expect("render");
        assert!(String::from_utf8(output)
            .expect("UTF-8 output")
            .contains("migration checksum drift"));
    }

    #[tokio::test]
    async fn unknown_applied_version_is_not_presented_as_a_clean_upgrade() {
        let migrations = fixture_migrations();
        let mut plan = plan_for(&migrations, &[], &[]);
        plan.statuses.push(MigrationStatus {
            version: "9999_from_newer_binary".to_owned(),
            local_checksum: None,
            state: MigrationState::AppliedMissingLocal {
                applied_at: chrono::Utc::now(),
            },
        });
        let outcome = check_with_backend(&FakeBackend::new(plan), &migrations, "0.1.0")
            .await
            .expect("fake preflight");
        match &outcome {
            PreflightOutcome::Refused {
                refusal: PreflightRefusal::UnknownAppliedMigration { version },
                ..
            } => assert_eq!(version.as_str(), "9999_from_newer_binary"),
            other => panic!("expected unknown-version refusal, got {other:?}"),
        }
        assert_eq!(outcome.exit_code(), PREFLIGHT_EXIT_REFUSED);
    }

    #[test]
    fn sql_reader_ignores_comments_and_literals_and_handles_quoted_names() {
        let references = table_references(
            r#"
            -- CREATE TABLE ignored_comment (id int);
            CREATE TABLE "Audit Log" (id integer);
            ALTER TABLE public.users ADD COLUMN note text DEFAULT 'DROP TABLE ignored_literal';
            CREATE INDEX users_note_idx ON users (lower(note));
            DROP TABLE IF EXISTS old_a, "Old B";
            TRUNCATE TABLE audit_log;
            /* DROP TABLE ignored_block_comment; */
            "#,
        );
        let names: BTreeSet<String> = references
            .iter()
            .map(|table| table.regclass())
            .collect();
        assert!(names.contains("\"Audit Log\""));
        assert!(names.contains("\"public\".\"users\""));
        assert!(names.contains("\"old_a\""));
        assert!(names.contains("\"Old B\""));
        assert!(names.contains("\"audit_log\""));
        assert!(!names.contains("\"ignored_comment\""));
        assert!(!names.contains("\"ignored_literal\""));
        assert!(!names.contains("\"ignored_block_comment\""));
    }

    #[test]
    fn connected_version_comparison_distinguishes_unavailable_empty_and_mismatch() {
        assert!(!connected_version_mismatch("0.1.0", None));
        assert!(!connected_version_mismatch("0.1.0", Some(&[])));
        assert!(!connected_version_mismatch(
            "0.1.0",
            Some(&["0.1.0".to_owned()])
        ));
        assert!(connected_version_mismatch(
            "0.1.0",
            Some(&["0.2.0".to_owned()])
        ));
        assert!(connected_version_mismatch(
            "0.1.0",
            Some(&["0.1.0".to_owned(), "0.1.0".to_owned()])
        ));
    }
}
