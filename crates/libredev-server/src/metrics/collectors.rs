//! Opt-in collectors for the three `libredev_config::MetricsConfig` switches
//! (`collect_db_queries`, `collect_agent_stats`, `collect_workspace_stats`)
//! plus the shared refresh-cadence surface (spec 17 section 2.3 collector
//! rows; `reports/metrics-collection-switches.md`).
//!
//! The config lane advertised these flags long before anything consumed
//! them; this module is their runtime consumer. One invariant shapes
//! everything below: **scrapes read only in-memory values**. Every family is
//! updated by a background refresher that ticks on `metrics.refresh_interval`
//! — the ops listener on :9121 keeps answering at scrape cadence no matter
//! how slow Postgres is, and a stalled refresher is visible as a frozen
//! freshness gauge instead of a dead listener.
//!
//! ## The three switches
//!
//! - [`COLLECTOR_DB_QUERIES`] (`collect_db_queries`) — per-query database
//!   collection. The supported source is a `pg_stat_statements` snapshot
//!   keyed by the server-side **query digest id**: labels carry the numeric
//!   `queryid` and nothing else. No SQL text, no parameter values, no
//!   statement shapes ever enter the label set, the Debug surface, or the
//!   exposition — the sample type ([`QueryStatSample`]) has no string field
//!   they could ride in on, and the source query
//!   ([`PG_STAT_STATEMENTS_SQL`]) never projects the `query` text column.
//!   Digest collection requires the extension; [`probe_db_queries_source`]
//!   lets serve refuse the switch explicitly when it is unavailable instead
//!   of exporting silence.
//! - [`COLLECTOR_AGENT_STATS`] (`collect_agent_stats`) — agent connection,
//!   latency, and app-session series. Read **exclusively through the
//!   existing deployment-statistics projections**
//!   ([`crate::backfill::insights::deployment`]): the same windowed
//!   connection-log, `agent_stats` latency, and latest-report app queries
//!   that back `GET /api/v1/deployment/stats`, on the same window constant.
//!   This collector issues no queries of its own and cannot drift from the
//!   API's numbers.
//! - [`COLLECTOR_WORKSPACE_STATS`] (`collect_workspace_stats`) — the
//!   high-cardinality switch: per-workspace daily usage series read from
//!   `usage_rollups`, the projection the [`crate::scheduler::rollup`]
//!   sweeper already maintains behind its durable watermark. The status
//!   rollup reuses the same deployment-projection workspace query. No
//!   second aggregation engine: this lane never folds pings, never touches
//!   `workspace_usage_pings`, and never re-implements a rollup.
//!
//! ## Explicit refusal, not silent acceptance
//!
//! [`CollectionMode`] names every source strategy the switches can be
//! pointed at, including the two that will never be implemented:
//! [`CollectionMode::StatementText`] (SQL text/parameters as labels — the
//! exact leakage this lane exists to prevent) and
//! [`CollectionMode::InlineAggregation`] (aggregating the hot tables in the
//! metrics path — the rollup scheduler owns that work). Installing with an
//! unsupported mode returns [`CollectorError::UnsupportedMode`] and
//! registers nothing, for enabled *and* disabled collectors alike: a mode
//! string is never quietly ignored. A `refresh_interval` below
//! [`MIN_REFRESH_INTERVAL`] refuses with [`CollectorError::InvalidCadence`]
//! (never clamped), and enabling a database-backed switch without an
//! attached pool (or injected source) refuses with
//! [`CollectorError::MissingDatabase`] rather than exporting zeros.
//!
//! ## Bounds and cadence
//!
//! Every label vector is replace-all per refresh (the prebuild collector's
//! idiom): the exported series set always equals the last observation, never
//! a union of history. Distinct label counts are hard-capped
//! ([`MAX_QUERY_LABEL_SETS`], [`MAX_APP_LABELS`], [`MAX_CONNECTION_METHODS`],
//! [`MAX_WORKSPACE_USAGE_LABELS`]); entries past each cap fold onto a single
//! `overflow` series so per-snapshot totals stay exact while cardinality
//! stays bounded. The shared heartbeat families
//! ([`COLLECTOR_LAST_REFRESH_SECONDS`], [`COLLECTOR_REFRESH_INTERVAL_SECONDS`],
//! [`COLLECTOR_REFRESH_FAILURES_TOTAL`]) carry exactly one series per
//! enabled collector id, so cadence, staleness (`time() - last_refresh`),
//! and refresh failure counts are all first-class series.
//!
//! ## Attachment
//!
//! This module registers into the *existing* shared [`prometheus::Registry`]
//! that [`crate::middleware::Metrics`] owns, and the ops metrics listener
//! already renders exactly what that registry holds. The production
//! [`serve`](crate::serve) path probes the real pool for
//! `collect_db_queries`, calls [`MetricsCollectors::install`] and
//! [`MetricsCollectors::spawn_refreshers`] before spawning
//! `serve_ops_listeners`, and owns the resulting tasks in a
//! [`MetricsCollectorAttachment`]. `serve` stops the shared [`OpsStop`] and
//! joins that attachment during drain, so no refresher is left detached.
//! With all three switches at their shipped defaults (off), attachment
//! registers nothing, starts no tasks, and leaves the exposition byte-for-byte
//! what it was before.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use prometheus::{GaugeVec, IntCounterVec, Opts, Registry};
use sqlx::{PgPool, Row as _};

use libredev_config::MetricsConfig;

use crate::backfill::insights::deployment;
use crate::middleware::MetricsHandle;

use super::OpsStop;

/// Collector id for the per-query database switch (`collect_db_queries`).
pub const COLLECTOR_DB_QUERIES: &str = "db_queries";
/// Collector id for the agent-stat switch (`collect_agent_stats`).
pub const COLLECTOR_AGENT_STATS: &str = "agent_stats";
/// Collector id for the workspace-stat switch (`collect_workspace_stats`).
pub const COLLECTOR_WORKSPACE_STATS: &str = "workspace_stats";

/// Cumulative `pg_stat_statements` calls per query digest (absolute value,
/// exporter-style gauge; use `deriv()`/`rate()` over it for throughput).
pub const DB_QUERY_EXECUTIONS: &str = "libredev_db_query_executions";
/// Mean execution seconds per query digest over the last refresh window
/// (0 means no executions inside the window, not sub-nanosecond queries).
pub const DB_QUERY_DURATION_SECONDS: &str = "libredev_db_query_duration_seconds";
/// Connection-log events in the projection window by transport method
/// (the bounded `connection_logs.method` CHECK vocabulary).
pub const AGENT_CONNECTION_COUNT: &str = "libredev_agent_connection_count";
/// Percentiles of positive agent-reported median latency samples in the
/// projection window; a quantile with no sample exports no series (zero is
/// never invented), matching the deployment-stats projection.
pub const AGENT_CONNECTION_LATENCY_MS: &str = "libredev_agent_connection_latency_ms";
/// Live app-session gauges from the latest recent report per agent,
/// labeled by the projection's validated `host:port` label.
pub const AGENT_APP_SESSION_COUNT: &str = "libredev_agent_app_session_count";
/// Workspace count by derived lifecycle status — the fixed wire vocabulary
/// of the deployment projection, always exported in full (zeroes included).
pub const WORKSPACE_COUNT: &str = "libredev_workspace_count";
/// Active uptime milliseconds rolled up today per workspace (top-N +
/// overflow fold). Source: `usage_rollups`, owned by the rollup sweeper.
pub const WORKSPACE_USAGE_ACTIVE_MS: &str = "libredev_workspace_usage_active_ms";
/// Usage pings rolled up today per workspace (top-N + overflow fold).
pub const WORKSPACE_USAGE_PINGS: &str = "libredev_workspace_usage_pings";
/// Unix seconds of each collector's last successful refresh; staleness is
/// `time() - this`. A failed refresh keeps the previous values and does NOT
/// move this gauge.
pub const COLLECTOR_LAST_REFRESH_SECONDS: &str =
    "libredev_metrics_collector_last_refresh_timestamp_seconds";
/// Configured refresh cadence per enabled collector (`refresh_interval`,
/// seconds). Constant per install; the definition of the series' cadence.
pub const COLLECTOR_REFRESH_INTERVAL_SECONDS: &str =
    "libredev_metrics_collector_refresh_interval_seconds";
/// Count of failed refreshes per collector (source errors, not scrape
/// errors). Freshness stalls together with this counter moving.
pub const COLLECTOR_REFRESH_FAILURES_TOTAL: &str =
    "libredev_metrics_collector_refresh_failures_total";

/// Fold target for entries past a cardinality cap. Not a UUID and not a
/// numeric digest, so an overflow fold can never collide with a real
/// entity's series.
pub const OVERFLOW_LABEL: &str = "overflow";

/// Upper bound on distinct `queryid` label sets exported per snapshot.
pub const MAX_QUERY_LABEL_SETS: usize = 128;
/// Upper bound on distinct app `host:port` label sets exported per
/// snapshot (labels are the projection's validated set; the cap bounds the
/// metrics path independent of how many apps agents declare).
pub const MAX_APP_LABELS: usize = 128;
/// Defensive cap on exported connection `method` label sets. The DDL CHECK
/// keeps the real vocabulary to five values; the cap plus overflow fold
/// guarantees the bound even against a schema drift.
pub const MAX_CONNECTION_METHODS: usize = 16;
/// Upper bound on per-workspace usage series exported per snapshot; this is
/// the high-cardinality series the `collect_workspace_stats` switch gates.
/// The SQL-side fold keeps the exported set at this plus one overflow row.
pub const MAX_WORKSPACE_USAGE_LABELS: usize = 256;
/// Smallest accepted `metrics.refresh_interval`. One second is already far
/// below any meaningful database-refresh cadence (each refresh issues a
/// handful of aggregate queries); anything smaller is a config mistake and
/// is refused, never clamped.
pub const MIN_REFRESH_INTERVAL: Duration = Duration::from_secs(1);

/// How many digests the `pg_stat_statements` snapshot fetches per refresh.
/// The window-mean ranking can reorder rows against the cumulative-calls
/// ranking, so the fetch is a small multiple of the export cap; digests
/// outside the fetch window are by definition not in the busy set, and the
/// fetch itself bounds the collector's memory and per-tick work.
const DB_SOURCE_FETCH_LIMIT: usize = MAX_QUERY_LABEL_SETS * 4;

/// Registration/plan failures for the opt-in collectors. Every variant is
/// an explicit refusal, and every refusal below fires before any family is
/// registered (a double install likewise adds nothing to a registry that
/// already holds this lane's families).
#[derive(Debug, thiserror::Error)]
pub enum CollectorError {
    /// The requested [`CollectionMode`] is not a supported source for that
    /// collector — including the two modes that are unsupported *at all*
    /// ([`CollectionMode::StatementText`],
    /// [`CollectionMode::InlineAggregation`]). Never silently accepted.
    #[error("collection mode `{mode}` is not supported for the {collector} collector: {hint}")]
    UnsupportedMode {
        /// Which collector refused (`db_queries`, `agent_stats`, `workspace_stats`).
        collector: &'static str,
        /// The refused mode.
        mode: CollectionMode,
        /// Why the mode is refused (stable operator-facing text).
        hint: &'static str,
    },
    /// The configured refresh cadence is below [`MIN_REFRESH_INTERVAL`].
    #[error(
        "metrics refresh_interval of {configured:?} is below the supported minimum of {minimum:?}"
    )]
    InvalidCadence {
        /// The refused value from `MetricsConfig::refresh_interval`.
        configured: Duration,
        /// The floor that was refused at.
        minimum: Duration,
    },
    /// A database-backed switch is enabled but no pool (or injected source)
    /// is attached — refusing rather than exporting a permanent zero.
    #[error("the {collector} collector needs the control-plane database, which is not attached")]
    MissingDatabase {
        /// The enabled collector that refused.
        collector: &'static str,
    },
    /// Per-query collection cannot run in this deployment (probed up front
    /// by [`probe_db_queries_source`]): the refusal is loud at serve startup
    /// instead of a silently empty family forever.
    #[error("per-query database collection is unavailable here: {0}")]
    DbSourceUnavailable(String),
    /// A collector name is already registered in this registry (a second
    /// install would split ownership of the series; exactly one install per
    /// process is the contract, same as the other lane collectors).
    #[error("metrics collectors already registered in this registry: {0}")]
    Registration(#[from] prometheus::Error),
}

/// Every source strategy the three switches can name. Two of these are the
/// refusal surface itself: they document *why* the forbidden strategies are
/// forbidden and make installing them a typed error instead of a behavior.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CollectionMode {
    /// Snapshot `pg_stat_statements` by server-side query digest id. The
    /// supported mode for the db-query collector (requires the extension;
    /// probe [`probe_db_queries_source`]).
    QueryDigest,
    /// Read the durable aggregates/projections other lanes already compute
    /// (deployment-statistics projections, `usage_rollups`). The supported
    /// mode for the agent-stat and workspace-stat collectors.
    Projection,
    /// Label series by captured SQL text or parameters. **Never supported**:
    /// per-query metrics must not leak statement text or values (spec 17
    /// section 2.3 label hygiene; the digest mode exists precisely to avoid
    /// this). Installing with it refuses [`CollectorError::UnsupportedMode`].
    StatementText,
    /// Aggregate the hot write-path tables (`workspace_usage_pings`, raw
    /// `agent_stats`) inline in the metrics path. **Never supported**: the
    /// rollup sweeper and the deployment projections own aggregation; a
    /// second engine here would drift and tax the hot path.
    InlineAggregation,
}

impl CollectionMode {
    /// Stable mode name for errors and logs.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::QueryDigest => "query-digest",
            Self::Projection => "projection",
            Self::StatementText => "statement-text",
            Self::InlineAggregation => "inline-aggregation",
        }
    }

    /// Refuse `self` unless it is a supported source for `collector`.
    ///
    /// # Errors
    ///
    /// [`CollectorError::UnsupportedMode`] when the pairing is not
    /// supported — always for the two never-supported modes, and for a
    /// supported mode pointed at the wrong collector.
    pub fn ensure_supported(self, collector: &'static str) -> Result<(), CollectorError> {
        let hint = match self {
            Self::QueryDigest if collector == COLLECTOR_DB_QUERIES => return Ok(()),
            Self::Projection
                if collector == COLLECTOR_AGENT_STATS || collector == COLLECTOR_WORKSPACE_STATS =>
            {
                return Ok(())
            }
            Self::QueryDigest => {
                "per-query collection is digest-based; the stat collectors read durable projections"
            }
            Self::Projection => {
                "this collector reads durable projections, not statement digests"
            }
            Self::StatementText => {
                "SQL text and parameters must never become metric labels; use query-digest collection"
            }
            Self::InlineAggregation => {
                "aggregation belongs to the rollup scheduler and the deployment projections, not the metrics path"
            }
        };
        Err(CollectorError::UnsupportedMode {
            collector,
            mode: self,
            hint,
        })
    }
}

impl std::fmt::Display for CollectionMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.label())
    }
}

/// Per-collector mode plan. Defaults to the supported mode for every
/// collector; [`Self::validate`] is the refusal gate, run before anything
/// registers (and before the disabled-install short circuit, so a forbidden
/// mode is refused even while its switch is off).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CollectorModes {
    /// Source mode for the db-query collector.
    pub db_queries: CollectionMode,
    /// Source mode for the agent-stat collector.
    pub agent_stats: CollectionMode,
    /// Source mode for the workspace-stat collector.
    pub workspace_stats: CollectionMode,
}

impl Default for CollectorModes {
    fn default() -> Self {
        Self {
            db_queries: CollectionMode::QueryDigest,
            agent_stats: CollectionMode::Projection,
            workspace_stats: CollectionMode::Projection,
        }
    }
}

impl CollectorModes {
    /// Refuse any unsupported collector/mode pairing, regardless of which
    /// switches are enabled (modes are never silently ignored).
    ///
    /// # Errors
    ///
    /// [`CollectorError::UnsupportedMode`] on the first refused pairing
    /// (checked in `db_queries`, `agent_stats`, `workspace_stats` order).
    pub fn validate(&self) -> Result<(), CollectorError> {
        self.db_queries.ensure_supported(COLLECTOR_DB_QUERIES)?;
        self.agent_stats.ensure_supported(COLLECTOR_AGENT_STATS)?;
        self.workspace_stats.ensure_supported(COLLECTOR_WORKSPACE_STATS)
    }
}

/// One `pg_stat_statements` digest observation. Deliberately text-free:
/// every field is numeric, so per-query series *cannot* carry SQL text or
/// parameter values, and the Debug surface shows only ids and counters.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct QueryStatSample {
    /// Server-side query digest id (`pg_stat_statements.queryid`), `None`
    /// when the server computed no digest (folded onto the overflow series).
    pub query_id: Option<i64>,
    /// Cumulative executions of the digest on the server.
    pub calls: u64,
    /// Cumulative execution time in microseconds (server-side
    /// `total_exec_time` is milliseconds; the source converts exactly).
    pub total_exec_micros: u64,
}

/// Pluggable digest source so tests drive the collector without
/// `pg_stat_statements` (and without any Postgres at all).
#[async_trait]
pub trait DbQueryStatsSource: Send + Sync {
    /// One snapshot of the busy digest set. Implementations must not carry
    /// statement text or parameters (the sample type cannot).
    ///
    /// # Errors
    ///
    /// A human-readable, secret-free description of the failure; the
    /// refresher logs it and counts it in
    /// [`COLLECTOR_REFRESH_FAILURES_TOTAL`].
    async fn sample(&self) -> Result<Vec<QueryStatSample>, String>;
}

/// The source query for [`PgStatStatementsSource`]. Pinned as a constant so
/// the no-text-projection guarantee is greppable and testable: it selects
/// `queryid`, `calls`, and `total_exec_time` and never the `query` text
/// column. `dbid` scoping keeps other databases' digests out of the label
/// set; `toplevel` (Postgres 15+ `pg_stat_statements`) counts one execution
/// per client-visible statement. The collector's own snapshot query appears
/// as its own digest — a bounded, text-free fact, not a leak.
pub const PG_STAT_STATEMENTS_SQL: &str = "
    SELECT s.queryid AS query_id,
           s.calls::bigint AS calls,
           ROUND(s.total_exec_time * 1000)::bigint AS total_exec_micros
      FROM pg_stat_statements AS s
     WHERE s.queryid IS NOT NULL
       AND s.toplevel
       AND s.dbid = (SELECT d.oid FROM pg_database AS d WHERE d.datname = current_database())
     ORDER BY s.calls DESC
     LIMIT $1";

/// The supported db-query source: a read-only `pg_stat_statements`
/// snapshot. Reading the view costs one bounded pass per refresh — on the
/// refresh cadence, never per scrape, never per query.
pub struct PgStatStatementsSource {
    pool: PgPool,
}

impl PgStatStatementsSource {
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Whether `pg_stat_statements` is *created* in this database (the
    /// extension also needs `shared_preload_libraries`; a created
    /// extension is the only state this lane can observe or refuse on).
    ///
    /// # Errors
    ///
    /// Storage failures map to [`CollectorError::DbSourceUnavailable`].
    pub async fn probe(pool: &PgPool) -> Result<(), CollectorError> {
        let created: Option<String> = sqlx::query_scalar::<_, String>(
            "SELECT extname FROM pg_extension WHERE extname = 'pg_stat_statements'",
        )
        .fetch_optional(pool)
        .await
        .map_err(|error| {
            CollectorError::DbSourceUnavailable(format!(
                "cannot check for pg_stat_statements: {error}"
            ))
        })?;
        if created.is_some() {
            return Ok(());
        }
        Err(CollectorError::DbSourceUnavailable(
            "the pg_stat_statements extension is not created in this database; \
             install it (shared_preload_libraries + CREATE EXTENSION) or leave \
             metrics.collect_db_queries off"
                .to_owned(),
        ))
    }
}

#[async_trait]
impl DbQueryStatsSource for PgStatStatementsSource {
    async fn sample(&self) -> Result<Vec<QueryStatSample>, String> {
        let rows = sqlx::query(PG_STAT_STATEMENTS_SQL)
            .bind(i64::try_from(DB_SOURCE_FETCH_LIMIT).unwrap_or(i64::MAX))
            .fetch_all(&self.pool)
            .await
            .map_err(|error| format!("pg_stat_statements snapshot failed: {error}"))?;
        rows.into_iter()
            .map(|row| {
                let query_id: Option<i64> =
                    row.try_get("query_id").map_err(|error| error.to_string())?;
                let calls: i64 = row.try_get("calls").map_err(|error| error.to_string())?;
                let micros: i64 = row
                    .try_get("total_exec_micros")
                    .map_err(|error| error.to_string())?;
                Ok(QueryStatSample {
                    query_id,
                    calls: u64::try_from(calls).unwrap_or_default(),
                    total_exec_micros: u64::try_from(micros).unwrap_or_default(),
                })
            })
            .collect()
    }
}

/// Serve-boundary convenience: refuse `collect_db_queries` up front when the
/// digest source cannot run here, instead of installing a collector that
/// refresh-fails forever. The collector install itself stays usable without
/// the probe (families exist, failures are counted and freshness stalls —
/// visible, not silent); the production serve boundary uses this as its loud
/// startup gate (`reports/metrics-collector-serve-attachment.md`).
///
/// # Errors
///
/// [`CollectorError::DbSourceUnavailable`] when the extension is absent or
/// the probe query itself fails.
pub async fn probe_db_queries_source(pool: &PgPool) -> Result<(), CollectorError> {
    PgStatStatementsSource::probe(pool).await
}

/// One agent-stat refresh, straight from the deployment projections. The
/// fields mirror the `GET /api/v1/deployment/stats` response the same
/// functions back (consistency by construction, not by convention).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct AgentProjection {
    /// Connection-log events in the window by method (projection vocabulary).
    pub connections: Vec<(String, i64)>,
    /// p50 of positive latency samples; `None` when no sample exists.
    pub latency_p50_ms: Option<f64>,
    /// p95 of positive latency samples; `None` when no sample exists.
    pub latency_p95_ms: Option<f64>,
    /// Latest-report app-session gauges, validated `host:port` labels.
    pub app_sessions: Vec<(String, i64)>,
    /// The projection saw malformed/unsafe app-session data this window
    /// (the projection's `APP_SESSION_DATA_INVALID` marker); the collector
    /// exports only the validated labels and logs the marker per refresh.
    pub app_data_invalid: bool,
}

/// One workspace-stat refresh: the projection's status rollup plus today's
/// rows of the durable usage rollup (top-N already folded by the query).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct WorkspaceProjection {
    /// Status counts over live non-prebuild workspaces — the full fixed
    /// status vocabulary, zeroes included, exactly as the deployment
    /// projection computes it.
    pub status_counts: Vec<(String, i64)>,
    /// Today's rolled-up usage per workspace (label = workspace id text or
    /// [`OVERFLOW_LABEL`]).
    pub usage_today: Vec<WorkspaceUsageRow>,
}

/// One row of the bounded per-workspace usage view of `usage_rollups`.
#[derive(Clone, Debug, PartialEq)]
pub struct WorkspaceUsageRow {
    /// Workspace id text, or [`OVERFLOW_LABEL`] for the folded tail.
    pub workspace: String,
    /// Rolled-up active milliseconds for the current UTC day.
    pub active_ms: i64,
    /// Rolled-up ping count for the current UTC day.
    pub pings: i64,
}

/// The durable data the stat collectors read. [`DbProjection`] is the
/// shipped implementation; tests inject the structs they want back. Keeping
/// this a trait is what makes the collectors testable *and* keeps them from
/// owning any aggregation: the implementations only read existing
/// projections.
#[async_trait]
pub trait ProjectionSource: Send + Sync {
    /// The deployment-statistics agent projection over its own fixed
    /// window ending at `to`.
    ///
    /// # Errors
    ///
    /// Secret-free failure description; counted like the digest source.
    async fn agent_projection(&self, to: DateTime<Utc>) -> Result<AgentProjection, String>;

    /// The status rollup plus today's `usage_rollups` top-N.
    ///
    /// # Errors
    ///
    /// Secret-free failure description; counted like the digest source.
    async fn workspace_projection(&self) -> Result<WorkspaceProjection, String>;
}

/// Bounded read of the rollup sweeper's durable output for the current UTC
/// day: one ranked CTE whose *output* is already capped at
/// [`MAX_WORKSPACE_USAGE_LABELS`] + 1 (the overflow fold runs in SQL, so no
/// unbounded row set ever leaves the database). Reads only `usage_rollups`
/// — the hot pings table stays untouched.
pub const WORKSPACE_USAGE_SQL: &str = "
    WITH ranked AS (
        SELECT workspace_id::text AS workspace_id,
               sum(active_ms)::bigint AS active_ms,
               sum(ping_count)::bigint AS pings,
               row_number() OVER (
                   ORDER BY sum(active_ms) DESC, workspace_id
               ) AS rn
        FROM usage_rollups
        WHERE day = CURRENT_DATE
        GROUP BY workspace_id
    )
    SELECT CASE WHEN rn <= $1 THEN workspace_id ELSE 'overflow' END AS label,
           sum(active_ms)::bigint AS active_ms,
           sum(pings)::bigint AS pings
    FROM ranked
    GROUP BY 1";

/// The shipped [`ProjectionSource`]: deployment-statistics projections for
/// the agent collector, the workspace projection plus the bounded
/// `usage_rollups` read for the workspace collector. Zero new aggregation.
pub struct DbProjection {
    pool: PgPool,
}

impl DbProjection {
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl ProjectionSource for DbProjection {
    async fn agent_projection(&self, to: DateTime<Utc>) -> Result<AgentProjection, String> {
        // Same window constant as `GET /api/v1/deployment/stats` — one
        // clock rule for gauge and API, so the two cannot drift.
        let from = to - deployment::TELEMETRY_WINDOW;
        let connections = deployment::connection_rows(&self.pool, from, to)
            .await
            .map_err(|error| error.error.to_string())?;
        let latency = deployment::latency_rows(&self.pool, from, to)
            .await
            .map_err(|error| error.error.to_string())?;
        let (apps, app_warning) = deployment::app_rows(&self.pool, from, to)
            .await
            .map_err(|error| error.error.to_string())?;
        Ok(AgentProjection {
            connections: connections.methods.into_iter().collect(),
            latency_p50_ms: latency.p50,
            latency_p95_ms: latency.p95,
            app_sessions: apps
                .into_iter()
                .map(|(label, app)| (label, app.count))
                .collect(),
            app_data_invalid: app_warning.is_some(),
        })
    }

    async fn workspace_projection(&self) -> Result<WorkspaceProjection, String> {
        let rows = deployment::workspace_rows(&self.pool)
            .await
            .map_err(|error| error.error.to_string())?;
        let status_counts = deployment::project_workspaces(rows).into_iter().collect();
        let usage_rows = sqlx::query(WORKSPACE_USAGE_SQL)
            .bind(i64::try_from(MAX_WORKSPACE_USAGE_LABELS).unwrap_or(i64::MAX))
            .fetch_all(&self.pool)
            .await
            .map_err(|error| error.to_string())?;
        let mut usage_today = Vec::with_capacity(usage_rows.len());
        for row in usage_rows {
            usage_today.push(WorkspaceUsageRow {
                workspace: row.try_get("label").map_err(|error| error.to_string())?,
                active_ms: row.try_get("active_ms").map_err(|error| error.to_string())?,
                pings: row.try_get("pings").map_err(|error| error.to_string())?,
            });
        }
        Ok(WorkspaceProjection {
            status_counts,
            usage_today,
        })
    }
}

/// Shared cadence/freshness/failure heartbeat: one series triple per
/// enabled collector, registered once per install. Fixed label vocabulary
/// (the three collector ids), so the heartbeat itself is bounded by three
/// label sets per family.
#[derive(Clone)]
struct RefreshHeartbeat {
    last_refresh: GaugeVec,
    interval_seconds: GaugeVec,
    failures: IntCounterVec,
}

impl RefreshHeartbeat {
    fn install(registry: &Registry) -> Result<Self, CollectorError> {
        let last_refresh = GaugeVec::new(
            Opts::new(
                COLLECTOR_LAST_REFRESH_SECONDS,
                "Unix seconds of the last successful refresh per metrics collector (staleness is time() minus this).",
            ),
            &["collector"],
        )?;
        let interval_seconds = GaugeVec::new(
            Opts::new(
                COLLECTOR_REFRESH_INTERVAL_SECONDS,
                "Configured refresh cadence in seconds per metrics collector.",
            ),
            &["collector"],
        )?;
        let failures = IntCounterVec::new(
            Opts::new(
                COLLECTOR_REFRESH_FAILURES_TOTAL,
                "Failed refresh attempts per metrics collector (source errors; gauges keep their last values).",
            ),
            &["collector"],
        )?;
        for collector in [
            Box::new(last_refresh.clone()) as Box<dyn prometheus::core::Collector>,
            Box::new(interval_seconds.clone()),
            Box::new(failures.clone()),
        ] {
            registry.register(collector)?;
        }
        Ok(Self {
            last_refresh,
            interval_seconds,
            failures,
        })
    }

    fn set_interval(&self, collector: &'static str, interval: Duration) {
        self.interval_seconds
            .with_label_values(&[collector])
            .set(interval.as_secs_f64());
    }

    fn beat(&self, collector: &'static str) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs_f64();
        self.last_refresh.with_label_values(&[collector]).set(now);
    }

    fn failure(&self, collector: &'static str) {
        self.failures.with_label_values(&[collector]).inc();
    }
}

/// One digest's exported absolute calls and last-window throughput.
struct DigestComputed {
    query_id: i64,
    calls: u64,
    window_calls: u64,
    window_micros: u64,
}

impl DigestComputed {
    #[allow(clippy::cast_precision_loss)]
    fn window_mean_seconds(&self) -> f64 {
        if self.window_calls > 0 {
            self.window_micros as f64 / self.window_calls as f64 / 1_000_000.0
        } else {
            0.0
        }
    }
}

/// The db-query collector: bounded digest series, window-mean durations,
/// replace-all per refresh. `collect_db_queries` gates its existence.
struct DbQueryCollector {
    source: Arc<dyn DbQueryStatsSource>,
    executions: GaugeVec,
    duration: GaugeVec,
    /// Last cumulative `(calls, micros)` per digest, for window means and
    /// server-side reset detection. Bounded by the fetched digest set.
    window: Mutex<HashMap<i64, (u64, u64)>>,
    heartbeat: RefreshHeartbeat,
}

impl DbQueryCollector {
    fn install(
        registry: &Registry,
        source: Arc<dyn DbQueryStatsSource>,
        heartbeat: &RefreshHeartbeat,
    ) -> Result<Self, CollectorError> {
        let executions = GaugeVec::new(
            Opts::new(
                DB_QUERY_EXECUTIONS,
                "pg_stat_statements cumulative calls per query digest (text-free; absolute exported value, tail folds onto queryid=overflow).",
            ),
            &["queryid"],
        )?;
        let duration = GaugeVec::new(
            Opts::new(
                DB_QUERY_DURATION_SECONDS,
                "Mean query execution seconds per digest over the last metrics refresh window (0 means no executions in the window).",
            ),
            &["queryid"],
        )?;
        registry.register(Box::new(executions.clone()))?;
        registry.register(Box::new(duration.clone()))?;
        Ok(Self {
            source,
            executions,
            duration,
            window: Mutex::new(HashMap::new()),
            heartbeat: heartbeat.clone(),
        })
    }

    async fn refresh(&self) {
        match self.source.sample().await {
            Ok(samples) => {
                self.apply(samples);
                self.heartbeat.beat(COLLECTOR_DB_QUERIES);
            }
            Err(error) => {
                self.heartbeat.failure(COLLECTOR_DB_QUERIES);
                tracing::warn!(%error, "db-query metrics collector refresh failed");
            }
        }
    }

    #[allow(clippy::cast_precision_loss)]
    fn apply(&self, samples: Vec<QueryStatSample>) {
        // Fold duplicate digests, and route digest-less rows straight to
        // the overflow fold: they carry no labelable identity.
        let mut totals: HashMap<i64, (u64, u64)> = HashMap::new();
        let mut digestless_calls = 0u64;
        for sample in samples {
            match sample.query_id {
                Some(id) => {
                    let entry = totals.entry(id).or_default();
                    entry.0 = entry.0.saturating_add(sample.calls);
                    entry.1 = entry.1.saturating_add(sample.total_exec_micros);
                }
                None => digestless_calls = digestless_calls.saturating_add(sample.calls),
            }
        }
        // Window deltas against the previous snapshot. A server-side stats
        // reset (cumulative went backwards) restarts the digest's window at
        // its current absolute values — the same reset a rate() consumer
        // would observe, applied to the window mean instead.
        let mut computed: Vec<DigestComputed> = Vec::with_capacity(totals.len());
        {
            let mut window = self
                .window
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            for (id, (calls, micros)) in &totals {
                let (prev_calls, prev_micros) =
                    window.insert(*id, (*calls, *micros)).unwrap_or((*calls, *micros));
                computed.push(DigestComputed {
                    query_id: *id,
                    calls: *calls,
                    window_calls: calls.saturating_sub(prev_calls),
                    window_micros: micros.saturating_sub(prev_micros),
                });
            }
            // Digests that stopped being observed (flushed server-side, or
            // evicted by the fetch cap) stop holding window state: their
            // next sighting baselines fresh instead of faking a giant
            // delta spanning the absence.
            window.retain(|id, _| totals.contains_key(id));
        }
        // Rank by absolute cumulative calls (stable across refreshes),
        // ties by digest id: deterministic exports, and the busy set stays
        // the busy set. The tail folds onto `overflow` so per-refresh
        // totals stay exact while label count stays capped.
        computed.sort_by(|a, b| b.calls.cmp(&a.calls).then(a.query_id.cmp(&b.query_id)));
        let keep = computed.len().min(MAX_QUERY_LABEL_SETS);
        let mut overflow_calls = digestless_calls;
        let mut overflow_window_calls = 0u64;
        let mut overflow_window_micros = 0u64;
        for folded in &computed[keep..] {
            overflow_calls = overflow_calls.saturating_add(folded.calls);
            overflow_window_calls = overflow_window_calls.saturating_add(folded.window_calls);
            overflow_window_micros = overflow_window_micros.saturating_add(folded.window_micros);
        }
        // Replace-all: a digest that left the snapshot (flush/reset) stops
        // rendering on this tick; the exported set equals this observation.
        self.executions.reset();
        self.duration.reset();
        for entry in &computed[..keep] {
            let label = entry.query_id.to_string();
            self.executions
                .with_label_values(&[label.as_str()])
                .set(entry.calls as f64);
            self.duration
                .with_label_values(&[label.as_str()])
                .set(entry.window_mean_seconds());
        }
        if keep < computed.len() || digestless_calls > 0 {
            self.executions
                .with_label_values(&[OVERFLOW_LABEL])
                .set(overflow_calls as f64);
            let mean = if overflow_window_calls > 0 {
                overflow_window_micros as f64 / overflow_window_calls as f64 / 1_000_000.0
            } else {
                0.0
            };
            self.duration
                .with_label_values(&[OVERFLOW_LABEL])
                .set(mean);
        }
    }
}

/// The agent-stat collector: deployment-projection gauges.
/// `collect_agent_stats` gates its existence.
struct AgentStatsCollector {
    source: Arc<dyn ProjectionSource>,
    connections: GaugeVec,
    latency: GaugeVec,
    apps: GaugeVec,
    heartbeat: RefreshHeartbeat,
}

impl AgentStatsCollector {
    fn install(
        registry: &Registry,
        source: Arc<dyn ProjectionSource>,
        heartbeat: &RefreshHeartbeat,
    ) -> Result<Self, CollectorError> {
        let connections = GaugeVec::new(
            Opts::new(
                AGENT_CONNECTION_COUNT,
                "Connection-log events in the deployment-statistics window by transport method (same query as GET /api/v1/deployment/stats).",
            ),
            &["method"],
        )?;
        let latency = GaugeVec::new(
            Opts::new(
                AGENT_CONNECTION_LATENCY_MS,
                "Percentiles of positive agent-reported median connection latency in the deployment-statistics window (quantile label; absent when no sample).",
            ),
            &["quantile"],
        )?;
        let apps = GaugeVec::new(
            Opts::new(
                AGENT_APP_SESSION_COUNT,
                "Live app-session gauges from the latest recent agent report per agent (validated host:port label; tail folds onto app=overflow).",
            ),
            &["app"],
        )?;
        for collector in [
            Box::new(connections.clone()) as Box<dyn prometheus::core::Collector>,
            Box::new(latency.clone()),
            Box::new(apps.clone()),
        ] {
            registry.register(collector)?;
        }
        Ok(Self {
            source,
            connections,
            latency,
            apps,
            heartbeat: heartbeat.clone(),
        })
    }

    async fn refresh(&self) {
        match self.source.agent_projection(Utc::now()).await {
            Ok(projection) => {
                if projection.app_data_invalid {
                    tracing::warn!(
                        "agent app-session projection data invalid; app gauges cover only validated labels"
                    );
                }
                self.apply(&projection);
                self.heartbeat.beat(COLLECTOR_AGENT_STATS);
            }
            Err(error) => {
                self.heartbeat.failure(COLLECTOR_AGENT_STATS);
                tracing::warn!(%error, "agent-stat metrics collector refresh failed");
            }
        }
    }

    #[allow(clippy::cast_precision_loss)]
    fn apply(&self, projection: &AgentProjection) {
        // Replace-all everywhere: the exported set equals this window's
        // projection, so a method or app that fell out of the window stops
        // rendering instead of pinning history.
        let (methods, methods_fold) = top_n_keep(&projection.connections, MAX_CONNECTION_METHODS);
        self.connections.reset();
        for (method, count) in &methods {
            self.connections
                .with_label_values(&[method.as_str()])
                .set(*count as f64);
        }
        if let Some(folded) = methods_fold {
            self.connections
                .with_label_values(&[OVERFLOW_LABEL])
                .set(folded as f64);
        }
        // A missing quantile exports no series (never a fabricated zero) —
        // exactly the projection's own omission rule.
        self.latency.reset();
        if let Some(p50) = projection.latency_p50_ms {
            self.latency.with_label_values(&["p50"]).set(p50);
        }
        if let Some(p95) = projection.latency_p95_ms {
            self.latency.with_label_values(&["p95"]).set(p95);
        }
        let (apps, apps_fold) = top_n_keep(&projection.app_sessions, MAX_APP_LABELS);
        self.apps.reset();
        for (app, count) in &apps {
            self.apps
                .with_label_values(&[app.as_str()])
                .set(*count as f64);
        }
        if let Some(folded) = apps_fold {
            self.apps
                .with_label_values(&[OVERFLOW_LABEL])
                .set(folded as f64);
        }
    }
}

/// The workspace-stat collector: status rollup + today's bounded
/// per-workspace usage from the durable rollup. `collect_workspace_stats`
/// gates its existence.
struct WorkspaceStatsCollector {
    source: Arc<dyn ProjectionSource>,
    status: GaugeVec,
    usage_active_ms: GaugeVec,
    usage_pings: GaugeVec,
    heartbeat: RefreshHeartbeat,
}

impl WorkspaceStatsCollector {
    fn install(
        registry: &Registry,
        source: Arc<dyn ProjectionSource>,
        heartbeat: &RefreshHeartbeat,
    ) -> Result<Self, CollectorError> {
        let status = GaugeVec::new(
            Opts::new(
                WORKSPACE_COUNT,
                "Live non-prebuild workspaces by derived lifecycle status (the deployment-projection vocabulary, exported in full including zeroes).",
            ),
            &["status"],
        )?;
        let usage_active_ms = GaugeVec::new(
            Opts::new(
                WORKSPACE_USAGE_ACTIVE_MS,
                "Active uptime milliseconds rolled up today per workspace from usage_rollups (top-N by active time; the tail folds onto workspace=overflow).",
            ),
            &["workspace"],
        )?;
        let usage_pings = GaugeVec::new(
            Opts::new(
                WORKSPACE_USAGE_PINGS,
                "Usage pings rolled up today per workspace from usage_rollups (same bounded row set as libredev_workspace_usage_active_ms).",
            ),
            &["workspace"],
        )?;
        for collector in [
            Box::new(status.clone()) as Box<dyn prometheus::core::Collector>,
            Box::new(usage_active_ms.clone()),
            Box::new(usage_pings.clone()),
        ] {
            registry.register(collector)?;
        }
        Ok(Self {
            source,
            status,
            usage_active_ms,
            usage_pings,
            heartbeat: heartbeat.clone(),
        })
    }

    async fn refresh(&self) {
        match self.source.workspace_projection().await {
            Ok(projection) => {
                self.apply(&projection);
                self.heartbeat.beat(COLLECTOR_WORKSPACE_STATS);
            }
            Err(error) => {
                self.heartbeat.failure(COLLECTOR_WORKSPACE_STATS);
                tracing::warn!(%error, "workspace-stat metrics collector refresh failed");
            }
        }
    }

    #[allow(clippy::cast_precision_loss)]
    fn apply(&self, projection: &WorkspaceProjection) {
        // The status vocabulary is the projection's, exported verbatim:
        // bounded by the fixed wire enum, zeros included, so dashboards
        // and the deployment-stats API count the same thing.
        self.status.reset();
        for (status, count) in &projection.status_counts {
            self.status
                .with_label_values(&[status.as_str()])
                .set(*count as f64);
        }
        // The SQL already capped and folded the row set; the defensive
        // slice guards a hand-injected oversized projection.
        self.usage_active_ms.reset();
        self.usage_pings.reset();
        if projection.usage_today.len() > MAX_WORKSPACE_USAGE_LABELS + 1 {
            tracing::warn!(
                rows = projection.usage_today.len(),
                cap = MAX_WORKSPACE_USAGE_LABELS + 1,
                "workspace usage snapshot truncated at the cardinality cap"
            );
        }
        for row in projection
            .usage_today
            .iter()
            .take(MAX_WORKSPACE_USAGE_LABELS + 1)
        {
            self.usage_active_ms
                .with_label_values(&[row.workspace.as_str()])
                .set(row.active_ms as f64);
            self.usage_pings
                .with_label_values(&[row.workspace.as_str()])
                .set(row.pings as f64);
        }
    }
}

/// Keep the `limit` highest counts (ties by name, ascending) and report the
/// tail's total, for folding onto a single overflow series. Exact totals,
/// bounded series.
fn top_n_keep(rows: &[(String, i64)], limit: usize) -> (Vec<(String, i64)>, Option<i64>) {
    let mut sorted = rows.to_vec();
    sorted.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    let keep = sorted.len().min(limit);
    let folded: i64 = sorted[keep..].iter().map(|(_, count)| count).sum();
    let overflow_present = keep < sorted.len();
    let kept: Vec<(String, i64)> = sorted.into_iter().take(keep).collect();
    (kept, overflow_present.then_some(folded))
}

/// Source injection for [`MetricsCollectors::install`]. The production serve
/// boundary passes only the pool; tests (and unusual integrations) inject
/// sources so the collectors, their bounds, and their cadence are exercised
/// without a database or the `pg_stat_statements` extension.
#[derive(Clone, Default)]
pub struct CollectorSources {
    /// The control-plane pool (`AppState::db`). Every enabled collector
    /// needs it unless its specific override below is set; an enabled
    /// collector with neither refuses [`CollectorError::MissingDatabase`].
    pub pool: Option<PgPool>,
    /// Override for the db-query digest source (tests).
    pub db_queries: Option<Arc<dyn DbQueryStatsSource>>,
    /// Override for the stat collectors' projection source (tests).
    pub projections: Option<Arc<dyn ProjectionSource>>,
}

impl CollectorSources {
    /// Production shape: the pool and nothing else.
    #[must_use]
    pub fn new(pool: Option<PgPool>) -> Self {
        Self {
            pool,
            db_queries: None,
            projections: None,
        }
    }

    /// Override the digest source (tests; leaves the pool for the stats
    /// collectors).
    #[must_use]
    pub fn with_db_source(mut self, source: Arc<dyn DbQueryStatsSource>) -> Self {
        self.db_queries = Some(source);
        self
    }

    /// Override the projection source (tests).
    #[must_use]
    pub fn with_projection_source(mut self, source: Arc<dyn ProjectionSource>) -> Self {
        self.projections = Some(source);
        self
    }
}

/// The installed collector set for one process. All three switches off (the
/// shipped default) installs nothing: `install` returns `Ok(None)` and the
/// registry keeps exactly the pre-existing HTTP/WS/process families.
pub struct MetricsCollectors {
    interval: Duration,
    db_queries: Option<Arc<DbQueryCollector>>,
    agent_stats: Option<Arc<AgentStatsCollector>>,
    workspace_stats: Option<Arc<WorkspaceStatsCollector>>,
}

/// Ownership of the collectors and refresher tasks attached to one `serve`
/// call. The attachment is deliberately separate from [`MetricsCollectors`]:
/// installing a registry family and owning its background tasks are different
/// lifecycle steps, and production must join the latter during shutdown.
///
/// Dropping an attachment aborts any tasks that were not joined. The normal
/// production path calls [`Self::join`] after [`OpsStop::stop`], which also
/// cancels an in-flight source refresh rather than waiting for a stalled
/// database query to finish.
pub struct MetricsCollectorAttachment {
    collectors: Arc<MetricsCollectors>,
    refreshers: Vec<tokio::task::JoinHandle<()>>,
}

impl MetricsCollectorAttachment {
    /// Assemble ownership after the serve boundary has installed and spawned
    /// the existing collectors. Kept crate-visible so the lifecycle orchestration
    /// remains in `lib.rs` rather than duplicating it in the collector module.
    pub(crate) fn new(
        collectors: Arc<MetricsCollectors>,
        refreshers: Vec<tokio::task::JoinHandle<()>>,
    ) -> Self {
        Self {
            collectors,
            refreshers,
        }
    }

    /// The collector ids installed by the config switches.
    #[must_use]
    pub fn enabled(&self) -> Vec<&'static str> {
        self.collectors.enabled()
    }

    /// The validated cadence shared by the attached refreshers.
    #[must_use]
    pub fn refresh_interval(&self) -> Duration {
        self.collectors.refresh_interval()
    }

    /// Number of owned refresher tasks (one per enabled collector).
    #[must_use]
    pub fn refresher_count(&self) -> usize {
        self.refreshers.len()
    }

    /// Join every refresher after the shared ops stop has fired.
    ///
    /// The handles are retained in `self` while awaiting so cancellation of
    /// this cleanup future still lets [`Drop`] abort every task, including the
    /// one currently being awaited. Join failures are logged and do not prevent
    /// the remaining tasks from being joined.
    pub async fn join(mut self) {
        for refresher in &mut self.refreshers {
            if let Err(error) = refresher.await {
                tracing::error!(%error, "metrics collector refresher failed during shutdown");
            }
        }
    }
}

impl Drop for MetricsCollectorAttachment {
    fn drop(&mut self) {
        // `serve` joins on every normal return. This is a final guard for
        // cancellation or an early caller return: dropping a JoinHandle alone
        // would detach the task and let it outlive the ops lifecycle.
        for refresher in &self.refreshers {
            refresher.abort();
        }
    }
}

impl std::fmt::Debug for MetricsCollectorAttachment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MetricsCollectorAttachment")
            .field("enabled", &self.enabled())
            .field("refresh_interval", &self.refresh_interval())
            .field("refresher_count", &self.refreshers.len())
            .finish()
    }
}

impl std::fmt::Debug for MetricsCollectors {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MetricsCollectors")
            .field("interval", &self.interval)
            .field("db_queries", &self.db_queries.as_ref().map(|_| ".."))
            .field("agent_stats", &self.agent_stats.as_ref().map(|_| ".."))
            .field(
                "workspace_stats",
                &self.workspace_stats.as_ref().map(|_| ".."),
            )
            .finish()
    }
}

impl MetricsCollectors {
    /// Install behind the config switches into the shared handle's
    /// registry — the ops listener renders the result with no listener
    /// change. `Ok(None)` when every switch is off.
    ///
    /// # Errors
    ///
    /// See [`CollectorError`]; every documented refusal (mode, cadence,
    /// missing source, double install) fires before this call touches the
    /// registry, so a refusal adds nothing to the exposition.
    pub fn install(
        handle: &MetricsHandle,
        config: &MetricsConfig,
        sources: CollectorSources,
    ) -> Result<Option<Arc<Self>>, CollectorError> {
        Self::install_with_modes(handle.registry(), config, CollectorModes::default(), sources)
    }

    /// [`Self::install`] against an explicit registry (tests scrape a
    /// private registry instead of the shared handle).
    ///
    /// # Errors
    ///
    /// See [`CollectorError`].
    pub fn install_into(
        registry: &Registry,
        config: &MetricsConfig,
        sources: CollectorSources,
    ) -> Result<Option<Arc<Self>>, CollectorError> {
        Self::install_with_modes(registry, config, CollectorModes::default(), sources)
    }

    /// [`Self::install`] with an explicit mode plan — the refusal surface.
    /// Modes are validated first, before the disabled short circuit and
    /// before any registration or source resolution, so an unsupported
    /// pairing never registers a family and never degrades into the
    /// supported mode.
    ///
    /// # Errors
    ///
    /// [`CollectorError::UnsupportedMode`] (any switch, even disabled
    /// ones), [`CollectorError::InvalidCadence`] (a switch is enabled with
    /// a sub-minimum cadence), [`CollectorError::MissingDatabase`] (a
    /// switch is enabled without pool or override),
    /// [`CollectorError::Registration`] (double install into one registry).
    pub fn install_with_modes(
        registry: &Registry,
        config: &MetricsConfig,
        modes: CollectorModes,
        sources: CollectorSources,
    ) -> Result<Option<Arc<Self>>, CollectorError> {
        modes.validate()?;
        if !config.collect_db_queries
            && !config.collect_agent_stats
            && !config.collect_workspace_stats
        {
            // All switches off (the shipped default): register nothing, so
            // the disabled exposition is byte-for-byte the pre-collector
            // one. Cadence is not validated here — it bounds refresh work
            // that will never run; the enabled path below is the gate.
            return Ok(None);
        }
        if config.refresh_interval < MIN_REFRESH_INTERVAL {
            return Err(CollectorError::InvalidCadence {
                configured: config.refresh_interval,
                minimum: MIN_REFRESH_INTERVAL,
            });
        }
        // Resolve every needed source BEFORE touching the registry, so any
        // refusal below leaves the registry exactly as found.
        let db_source = if config.collect_db_queries {
            match (sources.db_queries.clone(), sources.pool.clone()) {
                (Some(source), _) => Some(source),
                (None, Some(pool)) => Some(Arc::new(PgStatStatementsSource::new(pool))
                    as Arc<dyn DbQueryStatsSource>),
                (None, None) => {
                    return Err(CollectorError::MissingDatabase {
                        collector: COLLECTOR_DB_QUERIES,
                    });
                }
            }
        } else {
            None
        };
        let projection_source = if config.collect_agent_stats || config.collect_workspace_stats {
            match (sources.projections.clone(), sources.pool.clone()) {
                (Some(source), _) => Some(source),
                (None, Some(pool)) => Some(Arc::new(DbProjection::new(pool))
                    as Arc<dyn ProjectionSource>),
                (None, None) => {
                    let collector = if config.collect_agent_stats {
                        COLLECTOR_AGENT_STATS
                    } else {
                        COLLECTOR_WORKSPACE_STATS
                    };
                    return Err(CollectorError::MissingDatabase { collector });
                }
            }
        } else {
            None
        };
        let heartbeat = RefreshHeartbeat::install(registry)?;
        let mut installed = Self {
            interval: config.refresh_interval,
            db_queries: None,
            agent_stats: None,
            workspace_stats: None,
        };
        if let Some(source) = db_source {
            installed.db_queries = Some(Arc::new(DbQueryCollector::install(
                registry,
                source,
                &heartbeat,
            )?));
            heartbeat.set_interval(COLLECTOR_DB_QUERIES, config.refresh_interval);
        }
        if let Some(source) = projection_source {
            if config.collect_agent_stats {
                installed.agent_stats = Some(Arc::new(AgentStatsCollector::install(
                    registry,
                    Arc::clone(&source),
                    &heartbeat,
                )?));
                heartbeat.set_interval(COLLECTOR_AGENT_STATS, config.refresh_interval);
            }
            if config.collect_workspace_stats {
                installed.workspace_stats = Some(Arc::new(WorkspaceStatsCollector::install(
                    registry,
                    source,
                    &heartbeat,
                )?));
                heartbeat.set_interval(COLLECTOR_WORKSPACE_STATS, config.refresh_interval);
            }
        }
        Ok(Some(Arc::new(installed)))
    }

    /// The configured refresh cadence (validated `refresh_interval`).
    #[must_use]
    pub fn refresh_interval(&self) -> Duration {
        self.interval
    }

    /// Which collector ids are installed (their heartbeat label set, in
    /// install order).
    #[must_use]
    pub fn enabled(&self) -> Vec<&'static str> {
        let mut enabled = Vec::with_capacity(3);
        if self.db_queries.is_some() {
            enabled.push(COLLECTOR_DB_QUERIES);
        }
        if self.agent_stats.is_some() {
            enabled.push(COLLECTOR_AGENT_STATS);
        }
        if self.workspace_stats.is_some() {
            enabled.push(COLLECTOR_WORKSPACE_STATS);
        }
        enabled
    }

    /// One refresh of every installed collector, sequentially (errors are
    /// caught per collector, so one slow or failing source cannot starve
    /// the others' ticks). The refresher task and the tests share this
    /// exact body.
    pub async fn refresh_all(&self) {
        if let Some(collector) = &self.db_queries {
            collector.refresh().await;
        }
        if let Some(collector) = &self.agent_stats {
            collector.refresh().await;
        }
        if let Some(collector) = &self.workspace_stats {
            collector.refresh().await;
        }
    }

    /// Start one refresher task per installed collector: refresh on the
    /// cadence (first tick immediate — families are live at the first
    /// scrape), stop when `stop` fires (the shared ops-stop keeps the
    /// refreshers inside the serve drain order). The stop future is selected
    /// against both the source refresh and the between-tick sleep, so shutdown
    /// cancels an in-flight refresh instead of waiting indefinitely for a
    /// stalled database. Refresh errors never end a task: the failure counter
    /// and the frozen freshness gauge are the signal, and the next tick is
    /// always attempted. Sleeping after each completed refresh prevents catch-up
    /// bursts and keeps at most one refresh in flight per collector.
    #[must_use]
    pub fn spawn_refreshers(self: &Arc<Self>, stop: &OpsStop) -> Vec<tokio::task::JoinHandle<()>> {
        let mut handles = Vec::with_capacity(self.enabled().len());
        let interval = self.interval;
        if let Some(collector) = self.db_queries.clone() {
            let stop = stop.clone();
            handles.push(tokio::spawn(async move {
                let stopped = stop.subscribe();
                tokio::pin!(stopped);
                loop {
                    tokio::select! {
                        biased;
                        () = &mut stopped => return,
                        () = collector.refresh() => {}
                    }
                    tokio::select! {
                        biased;
                        () = &mut stopped => return,
                        () = tokio::time::sleep(interval) => {}
                    }
                }
            }));
        }
        if let Some(collector) = self.agent_stats.clone() {
            let stop = stop.clone();
            handles.push(tokio::spawn(async move {
                let stopped = stop.subscribe();
                tokio::pin!(stopped);
                loop {
                    tokio::select! {
                        biased;
                        () = &mut stopped => return,
                        () = collector.refresh() => {}
                    }
                    tokio::select! {
                        biased;
                        () = &mut stopped => return,
                        () = tokio::time::sleep(interval) => {}
                    }
                }
            }));
        }
        if let Some(collector) = self.workspace_stats.clone() {
            let stop = stop.clone();
            handles.push(tokio::spawn(async move {
                let stopped = stop.subscribe();
                tokio::pin!(stopped);
                loop {
                    tokio::select! {
                        biased;
                        () = &mut stopped => return,
                        () = collector.refresh() => {}
                    }
                    tokio::select! {
                        biased;
                        () = &mut stopped => return,
                        () = tokio::time::sleep(interval) => {}
                    }
                }
            }));
        }
        handles
    }
}

#[cfg(test)]
mod tests {
    use std::{
        collections::VecDeque,
        sync::atomic::{AtomicUsize, Ordering},
    };

    use tokio::sync::Notify;

    use super::*;

    fn family(registry: &Registry, name: &str) -> Vec<(Vec<(String, String)>, f64)> {
        use prometheus::proto::MetricType;
        registry
            .gather()
            .into_iter()
            .find(|family| family.name() == name)
            .map(|family| {
                let field_type = family.get_field_type();
                family
                    .get_metric()
                    .iter()
                    .map(|metric| {
                        let labels = metric
                            .get_label()
                            .iter()
                            .map(|pair| (pair.name().to_owned(), pair.value().to_owned()))
                            .collect();
                        let value = match field_type {
                            MetricType::COUNTER => metric.get_counter().get_value(),
                            MetricType::GAUGE => metric.get_gauge().get_value(),
                            _ => 0.0,
                        };
                        (labels, value)
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    fn value_with_label(registry: &Registry, name: &str, label: (&str, &str)) -> Option<f64> {
        family(registry, name)
            .into_iter()
            .find(|(labels, _)| {
                labels
                    .iter()
                    .any(|(key, val)| key == label.0 && val == label.1)
            })
            .map(|(_, value)| value)
    }

    fn db_config() -> MetricsConfig {
        MetricsConfig {
            collect_db_queries: true,
            refresh_interval: Duration::from_secs(90),
            ..MetricsConfig::default()
        }
    }

    fn agent_config() -> MetricsConfig {
        MetricsConfig {
            collect_agent_stats: true,
            refresh_interval: Duration::from_secs(90),
            ..MetricsConfig::default()
        }
    }

    fn workspace_config() -> MetricsConfig {
        MetricsConfig {
            collect_workspace_stats: true,
            refresh_interval: Duration::from_secs(90),
            ..MetricsConfig::default()
        }
    }

    /// Queue-driven digest source: each `sample()` pops one scripted
    /// result; an empty queue fails (the scripted failure case).
    struct FakeDbSource {
        queue: Mutex<VecDeque<Result<Vec<QueryStatSample>, String>>>,
    }

    impl FakeDbSource {
        fn new(snapshots: Vec<Result<Vec<QueryStatSample>, String>>) -> Arc<Self> {
            Arc::new(Self {
                queue: Mutex::new(snapshots.into()),
            })
        }
    }

    #[async_trait]
    impl DbQueryStatsSource for FakeDbSource {
        async fn sample(&self) -> Result<Vec<QueryStatSample>, String> {
            let mut queue = self.queue.lock().unwrap_or_else(|p| p.into_inner());
            queue
                .pop_front()
                .unwrap_or_else(|| Err("fake digest source queue empty".to_owned()))
        }
    }

    struct CountingDbSource {
        calls: AtomicUsize,
    }

    #[async_trait]
    impl DbQueryStatsSource for CountingDbSource {
        async fn sample(&self) -> Result<Vec<QueryStatSample>, String> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok((1..=200i64)
                .map(|id| QueryStatSample {
                    query_id: Some(id),
                    calls: 1,
                    total_exec_micros: 1_000,
                })
                .collect())
        }
    }

    struct BlockingDbSource {
        started: Arc<Notify>,
        calls: AtomicUsize,
    }

    #[async_trait]
    impl DbQueryStatsSource for BlockingDbSource {
        async fn sample(&self) -> Result<Vec<QueryStatSample>, String> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.started.notify_one();
            std::future::pending::<Result<Vec<QueryStatSample>, String>>().await
        }
    }

    fn digest(id: i64, calls: u64, micros: u64) -> QueryStatSample {
        QueryStatSample {
            query_id: Some(id),
            calls,
            total_exec_micros: micros,
        }
    }

    /// Queue-driven projection source for both stat collectors.
    struct FakeProjection {
        agent: Mutex<VecDeque<Result<AgentProjection, String>>>,
        workspace: Mutex<VecDeque<Result<WorkspaceProjection, String>>>,
    }

    impl FakeProjection {
        fn new(
            agent: Vec<Result<AgentProjection, String>>,
            workspace: Vec<Result<WorkspaceProjection, String>>,
        ) -> Arc<Self> {
            Arc::new(Self {
                agent: Mutex::new(agent.into()),
                workspace: Mutex::new(workspace.into()),
            })
        }
    }

    #[async_trait]
    impl ProjectionSource for FakeProjection {
        async fn agent_projection(&self, _to: DateTime<Utc>) -> Result<AgentProjection, String> {
            let mut queue = self.agent.lock().unwrap_or_else(|p| p.into_inner());
            queue
                .pop_front()
                .unwrap_or_else(|| Err("fake agent projection queue empty".to_owned()))
        }

        async fn workspace_projection(&self) -> Result<WorkspaceProjection, String> {
            let mut queue = self.workspace.lock().unwrap_or_else(|p| p.into_inner());
            queue
                .pop_front()
                .unwrap_or_else(|| Err("fake workspace projection queue empty".to_owned()))
        }
    }

    #[test]
    fn disabled_defaults_install_nothing_at_all() {
        // The shipped config (all three switches false) must leave the
        // registry and the exposition exactly as it found them.
        let registry = Registry::new();
        let config = MetricsConfig::default();
        assert!(!config.collect_db_queries);
        assert!(!config.collect_agent_stats);
        assert!(!config.collect_workspace_stats);
        let installed =
            MetricsCollectors::install_into(&registry, &config, CollectorSources::default())
                .expect("disabled install is never an error");
        assert!(installed.is_none(), "disabled switches install no collector");
        assert!(registry.gather().is_empty(), "registry gains no families");
    }

    #[tokio::test]
    async fn enabled_db_queries_export_query_and_duration_series_with_cadence() {
        let registry = Registry::new();
        let source = FakeDbSource::new(vec![
            Ok(vec![digest(101, 10, 5_000_000), digest(202, 4, 2_000_000)]),
            Ok(vec![digest(101, 15, 7_500_000), digest(202, 4, 2_000_000)]),
        ]);
        let collectors = MetricsCollectors::install_into(
            &registry,
            &db_config(),
            CollectorSources::default().with_db_source(source),
        )
        .expect("install")
        .expect("enabled");
        assert_eq!(collectors.enabled(), vec![COLLECTOR_DB_QUERIES]);

        collectors.refresh_all().await;
        // First tick baselines the window: absolute calls export, window
        // means are honestly zero.
        assert_eq!(
            value_with_label(&registry, DB_QUERY_EXECUTIONS, ("queryid", "101")),
            Some(10.0)
        );
        assert_eq!(
            value_with_label(&registry, DB_QUERY_DURATION_SECONDS, ("queryid", "101")),
            Some(0.0)
        );
        // Second tick: +5 calls burned +2.5 s → 0.5 s window mean; the idle
        // digest keeps its absolute value and a zero mean.
        collectors.refresh_all().await;
        assert_eq!(
            value_with_label(&registry, DB_QUERY_EXECUTIONS, ("queryid", "101")),
            Some(15.0)
        );
        assert_eq!(
            value_with_label(&registry, DB_QUERY_DURATION_SECONDS, ("queryid", "101")),
            Some(0.5)
        );
        assert_eq!(
            value_with_label(&registry, DB_QUERY_DURATION_SECONDS, ("queryid", "202")),
            Some(0.0)
        );
        // Defined cadence: the interval gauge carries the configured
        // refresh_interval, and last_refresh stamps a real unix time.
        assert_eq!(
            value_with_label(
                &registry,
                COLLECTOR_REFRESH_INTERVAL_SECONDS,
                ("collector", COLLECTOR_DB_QUERIES)
            ),
            Some(90.0)
        );
        let last = value_with_label(
            &registry,
            COLLECTOR_LAST_REFRESH_SECONDS,
            ("collector", COLLECTOR_DB_QUERIES),
        )
        .expect("last refresh after refresh");
        assert!(last > 1_700_000_000.0, "unix-stamp freshness: {last}");
        // Heartbeat labels only installed collectors.
        assert_eq!(
            family(&registry, COLLECTOR_LAST_REFRESH_SECONDS).len(),
            1,
            "one heartbeat series per enabled collector"
        );
    }

    #[tokio::test]
    #[allow(
        clippy::cast_precision_loss,
        clippy::cast_possible_wrap,
        clippy::cast_sign_loss
    )]
    async fn db_label_cardinality_is_capped_and_overflow_fold_keeps_totals_exact() {
        let registry = Registry::new();
        // 200 distinct digests with distinct cumulative calls (digest i
        // has i calls): the top 128 export, digests 1..=72 fold.
        let snapshot: Vec<QueryStatSample> = (1..=200i64)
            .map(|id| digest(id, id as u64, (id * 1_000) as u64))
            .collect();
        let expected_total: f64 = (1..=200i64).sum::<i64>() as f64;
        let expected_fold: f64 = (1..=72i64).sum::<i64>() as f64;
        let source = FakeDbSource::new(vec![Ok(snapshot)]);
        let collectors = MetricsCollectors::install_into(
            &registry,
            &db_config(),
            CollectorSources::default().with_db_source(source),
        )
        .expect("install")
        .expect("enabled");
        collectors.refresh_all().await;

        let exported = family(&registry, DB_QUERY_EXECUTIONS);
        assert_eq!(
            exported.len(),
            MAX_QUERY_LABEL_SETS + 1,
            "cap plus the single overflow series"
        );
        let rendered_total: f64 = exported.iter().map(|(_, value)| value).sum();
        assert_eq!(
            rendered_total, expected_total,
            "fold keeps totals exact"
        );
        assert_eq!(
            value_with_label(&registry, DB_QUERY_EXECUTIONS, ("queryid", OVERFLOW_LABEL)),
            Some(expected_fold)
        );
        assert_eq!(
            family(&registry, DB_QUERY_DURATION_SECONDS).len(),
            MAX_QUERY_LABEL_SETS + 1
        );
    }

    #[tokio::test]
    async fn db_exposition_carries_no_statement_text_or_parameters() {
        let registry = Registry::new();
        let source = FakeDbSource::new(vec![Ok(vec![
            digest(42, 7, 1_400_000),
            QueryStatSample {
                query_id: None,
                calls: 3,
                total_exec_micros: 900,
            },
        ])]);
        let collectors = MetricsCollectors::install_into(
            &registry,
            &db_config(),
            CollectorSources::default().with_db_source(source),
        )
        .expect("install")
        .expect("enabled");
        collectors.refresh_all().await;

        let mut buffer = Vec::new();
        prometheus::TextEncoder::new()
            .encode(&registry.gather(), &mut buffer)
            .expect("encode");
        let exposition = String::from_utf8(buffer).expect("utf8");
        for line in exposition.lines() {
            let Some(series) = line.strip_prefix("libredev_db_query") else {
                continue;
            };
            for token in ["SELECT", "select", "$1", "INSERT", "UPDATE"] {
                assert!(
                    !series.contains(token),
                    "statement-shaped text in a db-query series: {series}"
                );
            }
        }
        // Every exported label value is a numeric digest or the overflow
        // fold — the only two label identities the collector knows. (The
        // digestless row above must land on the overflow fold, and it does:
        // it is in the exported set by the series-count below.)
        let exported = family(&registry, DB_QUERY_EXECUTIONS);
        assert_eq!(exported.len(), 2, "digest 42 plus the overflow fold");
        for (labels, _) in &exported {
            let queryid = labels
                .iter()
                .find(|(key, _)| key == "queryid")
                .expect("queryid label present")
                .1
                .clone();
            assert!(
                queryid == OVERFLOW_LABEL || queryid.parse::<i64>().is_ok(),
                "non-digest label value leaked: {queryid}"
            );
        }
        // The sample type cannot even carry text: Debug shows numbers only.
        let shown = format!(
            "{:?}",
            QueryStatSample {
                query_id: Some(7),
                calls: 1,
                total_exec_micros: 2
            }
        );
        assert!(!shown.contains('\'') && !shown.contains('"'), "{shown}");
        // The shipped source statement projects `queryid`, never the `query`
        // text column: every "query" occurrence sits inside a digest name.
        let sql = PG_STAT_STATEMENTS_SQL.to_lowercase();
        let mut cursor = 0usize;
        while let Some(found) = sql[cursor..].find("query") {
            let at = cursor + found;
            let after = &sql[at + "query".len()..];
            assert!(
                after.starts_with("id") || after.starts_with("_id"),
                "PG_STAT_STATEMENTS_SQL projects a text-shaped query column: {PG_STAT_STATEMENTS_SQL}"
            );
            cursor = at + "query".len();
        }
    }

    #[test]
    fn unsupported_collection_modes_are_refused_not_silently_accepted() {
        // Enabled switch + forbidden mode: refused, nothing registered.
        let cases = [
            (
                db_config(),
                CollectorModes {
                    db_queries: CollectionMode::StatementText,
                    ..CollectorModes::default()
                },
                COLLECTOR_DB_QUERIES,
            ),
            (
                agent_config(),
                CollectorModes {
                    agent_stats: CollectionMode::InlineAggregation,
                    ..CollectorModes::default()
                },
                COLLECTOR_AGENT_STATS,
            ),
            (
                workspace_config(),
                CollectorModes {
                    workspace_stats: CollectionMode::StatementText,
                    ..CollectorModes::default()
                },
                COLLECTOR_WORKSPACE_STATS,
            ),
            // A supported mode pointed at the wrong collector is also an
            // unsupported pairing (digests are not a projection source).
            (
                db_config(),
                CollectorModes {
                    db_queries: CollectionMode::Projection,
                    ..CollectorModes::default()
                },
                COLLECTOR_DB_QUERIES,
            ),
            (
                agent_config(),
                CollectorModes {
                    agent_stats: CollectionMode::QueryDigest,
                    ..CollectorModes::default()
                },
                COLLECTOR_AGENT_STATS,
            ),
        ];
        for (config, modes, collector) in cases {
            let registry = Registry::new();
            let sources = CollectorSources::default()
                // Injected sources so acceptance could not fail for
                // "missing database" first — the mode must be the refusal.
                .with_projection_source(FakeProjection::new(Vec::new(), Vec::new()))
                .with_db_source(FakeDbSource::new(Vec::new()));
            let error = MetricsCollectors::install_with_modes(&registry, &config, modes, sources)
                .expect_err("forbidden mode must refuse");
            assert!(
                matches!(&error, CollectorError::UnsupportedMode { collector: refused, .. }
                    if *refused == collector),
                "expected UnsupportedMode for {collector}: {error}"
            );
            assert!(
                registry.gather().is_empty(),
                "a refused install registers nothing ({collector})"
            );
        }
        // Even with every switch off, a forbidden mode is refused rather
        // than quietly ignored.
        let registry = Registry::new();
        let error = MetricsCollectors::install_with_modes(
            &registry,
            &MetricsConfig::default(),
            CollectorModes {
                workspace_stats: CollectionMode::StatementText,
                ..CollectorModes::default()
            },
            CollectorSources::default(),
        )
        .expect_err("forbidden mode refuses while disabled");
        assert!(matches!(error, CollectorError::UnsupportedMode { .. }));
        assert!(registry.gather().is_empty());
    }

    #[test]
    fn sub_min_cadence_and_missing_database_refuse_explicitly() {
        // Zero and sub-second cadences are refused, never clamped.
        for interval in [Duration::ZERO, Duration::from_millis(500)] {
            let registry = Registry::new();
            let config = MetricsConfig {
                collect_agent_stats: true,
                refresh_interval: interval,
                ..MetricsConfig::default()
            };
            let sources =
                CollectorSources::default().with_projection_source(FakeProjection::new(vec![], vec![]));
            let error = MetricsCollectors::install_into(&registry, &config, sources)
                .expect_err("sub-minimum cadence refuses");
            assert!(
                matches!(error, CollectorError::InvalidCadence { configured, .. }
                    if configured == interval),
                "cadence {interval:?}: {error}"
            );
            assert!(registry.gather().is_empty());
        }
        // Enabled database-backed switch, no pool, no override: refusal,
        // not a permanent silent zero.
        let registry = Registry::new();
        let error = MetricsCollectors::install_into(
            &registry,
            &workspace_config(),
            CollectorSources::default(),
        )
        .expect_err("workspace stats without a pool refuses");
        assert!(matches!(
            error,
            CollectorError::MissingDatabase {
                collector: COLLECTOR_WORKSPACE_STATS
            }
        ));
        let registry = Registry::new();
        let error =
            MetricsCollectors::install_into(&registry, &db_config(), CollectorSources::default())
                .expect_err("db queries without a pool refuses");
        assert!(matches!(
            error,
            CollectorError::MissingDatabase {
                collector: COLLECTOR_DB_QUERIES
            }
        ));
        assert!(registry.gather().is_empty(), "refusals register nothing");
    }

    #[test]
    fn double_install_into_one_registry_is_refused() {
        let registry = Registry::new();
        let sources = || CollectorSources::default().with_db_source(FakeDbSource::new(Vec::new()));
        assert!(
            MetricsCollectors::install_into(&registry, &db_config(), sources())
                .expect("first install")
                .is_some()
        );
        let error = MetricsCollectors::install_into(&registry, &db_config(), sources())
            .expect_err("second install must not split series ownership");
        assert!(matches!(error, CollectorError::Registration(_)));
    }

    #[tokio::test]
    #[allow(clippy::cast_precision_loss)]
    async fn agent_collector_renders_the_projection_exactly_and_bounds_apps() {
        let registry = Registry::new();
        // 138 app labels against the 128 cap: the 10 smallest fold.
        let kept: Vec<(String, i64)> = (1..=128)
            .map(|index| (format!("app{index}:8080"), 1_000 + index))
            .collect();
        let folded: Vec<(String, i64)> = (129..=138)
            .map(|index| (format!("app{index}:8080"), i64::from(index)))
            .collect();
        let folded_total: f64 = folded.iter().map(|(_, count)| *count).sum::<i64>() as f64;
        let mut apps = kept.clone();
        apps.extend(folded.clone());
        let first = AgentProjection {
            connections: vec![
                ("ssh".to_owned(), 3),
                ("workspace_app".to_owned(), 1),
                ("tunnel".to_owned(), 0),
            ],
            latency_p50_ms: Some(20.0),
            latency_p95_ms: Some(29.0),
            app_sessions: apps,
            app_data_invalid: false,
        };
        // Second window: only ssh survives, and no latency sample exists.
        let second = AgentProjection {
            connections: vec![("ssh".to_owned(), 2)],
            latency_p50_ms: None,
            latency_p95_ms: None,
            app_sessions: vec![("app1:8080".to_owned(), 1_001)],
            app_data_invalid: false,
        };
        let projection = FakeProjection::new(vec![Ok(first.clone()), Ok(second)], Vec::new());
        let collectors = MetricsCollectors::install_into(
            &registry,
            &agent_config(),
            CollectorSources::default().with_projection_source(projection),
        )
        .expect("install")
        .expect("enabled");

        collectors.refresh_all().await;
        // Projection consistency: every exported pair equals the projection
        // input, and nothing else is exported.
        let connections = family(&registry, AGENT_CONNECTION_COUNT);
        assert_eq!(connections.len(), first.connections.len());
        for (method, count) in &first.connections {
            assert_eq!(
                value_with_label(&registry, AGENT_CONNECTION_COUNT, ("method", method.as_str())),
                Some(*count as f64),
                "method {method}"
            );
        }
        assert_eq!(
            family(&registry, AGENT_CONNECTION_LATENCY_MS).len(),
            2,
            "p50 and p95 only"
        );
        assert_eq!(
            value_with_label(&registry, AGENT_CONNECTION_LATENCY_MS, ("quantile", "p50")),
            Some(20.0)
        );
        assert_eq!(
            value_with_label(&registry, AGENT_CONNECTION_LATENCY_MS, ("quantile", "p95")),
            Some(29.0)
        );
        let exported_apps = family(&registry, AGENT_APP_SESSION_COUNT);
        assert_eq!(
            exported_apps.len(),
            MAX_APP_LABELS + 1,
            "cap plus the overflow fold"
        );
        for (label, count) in &kept {
            assert_eq!(
                value_with_label(&registry, AGENT_APP_SESSION_COUNT, ("app", label.as_str())),
                Some(*count as f64),
                "kept app {label}"
            );
        }
        assert_eq!(
            value_with_label(&registry, AGENT_APP_SESSION_COUNT, ("app", OVERFLOW_LABEL)),
            Some(folded_total),
            "overflow fold sums exactly the tail {folded:?}"
        );
        assert_eq!(
            value_with_label(
                &registry,
                COLLECTOR_REFRESH_INTERVAL_SECONDS,
                ("collector", COLLECTOR_AGENT_STATS)
            ),
            Some(90.0)
        );

        collectors.refresh_all().await;
        // Replace-all: labels absent from the new projection stop
        // rendering; a missing latency quantile exports no series instead
        // of fabricating a zero (the projection's own omission rule).
        assert_eq!(family(&registry, AGENT_CONNECTION_COUNT).len(), 1);
        assert_eq!(
            value_with_label(&registry, AGENT_CONNECTION_COUNT, ("method", "ssh")),
            Some(2.0)
        );
        assert!(
            family(&registry, AGENT_CONNECTION_LATENCY_MS).is_empty(),
            "no sample, no series"
        );
        assert_eq!(family(&registry, AGENT_APP_SESSION_COUNT).len(), 1);
    }

    #[tokio::test]
    #[allow(clippy::cast_precision_loss)]
    async fn workspace_collector_renders_the_projection_vocabulary_and_usage_rows() {
        let registry = Registry::new();
        let projection_data = WorkspaceProjection {
            status_counts: vec![
                ("pending".to_owned(), 1),
                ("running".to_owned(), 2),
                ("stopped".to_owned(), 0),
            ],
            usage_today: vec![
                WorkspaceUsageRow {
                    workspace: "11111111-1111-7111-8111-111111111111".to_owned(),
                    active_ms: 2_000,
                    pings: 9,
                },
                WorkspaceUsageRow {
                    workspace: "overflow".to_owned(),
                    active_ms: 700,
                    pings: 3,
                },
            ],
        };
        let projection = FakeProjection::new(Vec::new(), vec![Ok(projection_data.clone())]);
        let collectors = MetricsCollectors::install_into(
            &registry,
            &workspace_config(),
            CollectorSources::default().with_projection_source(projection),
        )
        .expect("install")
        .expect("enabled");
        collectors.refresh_all().await;

        // Status series equal the projection's vocabulary exactly — same
        // fixed label set, same zeroes (consistency, not a re-derivation).
        let statuses = family(&registry, WORKSPACE_COUNT);
        assert_eq!(statuses.len(), projection_data.status_counts.len());
        for (status, count) in &projection_data.status_counts {
            assert_eq!(
                value_with_label(&registry, WORKSPACE_COUNT, ("status", status.as_str())),
                Some(*count as f64),
                "status {status}"
            );
        }
        for row in &projection_data.usage_today {
            assert_eq!(
                value_with_label(
                    &registry,
                    WORKSPACE_USAGE_ACTIVE_MS,
                    ("workspace", row.workspace.as_str())
                ),
                Some(row.active_ms as f64),
                "active_ms {}",
                row.workspace
            );
            assert_eq!(
                value_with_label(
                    &registry,
                    WORKSPACE_USAGE_PINGS,
                    ("workspace", row.workspace.as_str())
                ),
                Some(row.pings as f64),
                "pings {}",
                row.workspace
            );
        }
        assert_eq!(
            family(&registry, COLLECTOR_LAST_REFRESH_SECONDS).len(),
            1,
            "only the enabled collector heartbeats"
        );
    }

    #[tokio::test]
    async fn refresh_failure_keeps_the_last_snapshot_and_counts_it() {
        let registry = Registry::new();
        let source = FakeDbSource::new(vec![
            Ok(vec![digest(9, 4, 400_000)]),
            Err("database went away".to_owned()),
        ]);
        let collectors = MetricsCollectors::install_into(
            &registry,
            &db_config(),
            CollectorSources::default().with_db_source(source),
        )
        .expect("install")
        .expect("enabled");
        collectors.refresh_all().await;
        let fresh = value_with_label(
            &registry,
            COLLECTOR_LAST_REFRESH_SECONDS,
            ("collector", COLLECTOR_DB_QUERIES),
        )
        .expect("first refresh stamped");

        collectors.refresh_all().await;
        // Failed tick: values kept (an unobserved interval must not erase
        // the last observation), freshness frozen, failure counted.
        assert_eq!(
            value_with_label(&registry, DB_QUERY_EXECUTIONS, ("queryid", "9")),
            Some(4.0)
        );
        assert_eq!(
            value_with_label(
                &registry,
                COLLECTOR_LAST_REFRESH_SECONDS,
                ("collector", COLLECTOR_DB_QUERIES)
            ),
            Some(fresh)
        );
        assert_eq!(
            value_with_label(
                &registry,
                COLLECTOR_REFRESH_FAILURES_TOTAL,
                ("collector", COLLECTOR_DB_QUERIES)
            ),
            Some(1.0)
        );
    }

    #[tokio::test]
    async fn registry_rendering_carries_collectors_next_to_the_existing_families() {
        // The shared-handle path the ops listener renders: the collector
        // families append to the HTTP/WS facade's own exposition.
        let handle = crate::middleware::Metrics::default().into_handle();
        let projection = FakeProjection::new(
            vec![Ok(AgentProjection {
                connections: vec![("ssh".to_owned(), 2)],
                latency_p50_ms: None,
                latency_p95_ms: None,
                app_sessions: Vec::new(),
                app_data_invalid: false,
            })],
            vec![Ok(WorkspaceProjection {
                status_counts: vec![("running".to_owned(), 1)],
                usage_today: Vec::new(),
            })],
        );
        let config = MetricsConfig {
            collect_agent_stats: true,
            collect_workspace_stats: true,
            refresh_interval: Duration::from_secs(60),
            ..MetricsConfig::default()
        };
        let collectors = MetricsCollectors::install(
            &handle,
            &config,
            CollectorSources::default().with_projection_source(projection),
        )
        .expect("install")
        .expect("enabled");
        collectors.refresh_all().await;

        let exposition = handle.render();
        assert!(
            exposition.contains("libredev_ws_connections"),
            "existing facade family still renders: {exposition}"
        );
        assert!(exposition.contains("libredev_agent_connection_count{method=\"ssh\"} 2"));
        assert!(exposition.contains("libredev_workspace_count{status=\"running\"} 1"));
        assert!(
            exposition.contains("libredev_metrics_collector_refresh_interval_seconds{collector=\"agent_stats\"} 60"),
            "cadence series present: {exposition}"
        );
        assert!(
            !exposition.contains("libredev_db_query"),
            "the disabled db switch exports nothing"
        );
    }

    #[test]
    fn modes_default_to_the_supported_pairings() {
        // Default plan passes (this pins the supported matrix itself).
        CollectorModes::default().validate().expect("defaults supported");
        assert_eq!(CollectionMode::QueryDigest.label(), "query-digest");
        assert_eq!(CollectionMode::Projection.label(), "projection");
        assert_eq!(CollectionMode::StatementText.label(), "statement-text");
        assert_eq!(CollectionMode::InlineAggregation.label(), "inline-aggregation");
        assert_eq!(MIN_REFRESH_INTERVAL, Duration::from_secs(1));
        // The shipped config default is the all-off, 60 s posture, and the
        // shipped cadence clears the refusal floor.
        assert_eq!(MetricsConfig::default().refresh_interval, Duration::from_secs(60));
        assert!(MetricsConfig::default().refresh_interval >= MIN_REFRESH_INTERVAL);
    }

    #[tokio::test(start_paused = true)]
    async fn refresher_honors_the_configured_cadence_without_catch_up_bursts() {
        let registry = Registry::new();
        let source = Arc::new(CountingDbSource {
            calls: AtomicUsize::new(0),
        });
        let collectors = MetricsCollectors::install_into(
            &registry,
            &db_config(),
            CollectorSources::default().with_db_source(source.clone()),
        )
        .expect("install")
        .expect("db collector enabled");
        let stop = OpsStop::new();
        let handles = collectors.spawn_refreshers(&stop);
        assert_eq!(handles.len(), 1);

        // First tick is immediate; the next one is one full configured
        // interval later, not a tight loop or a catch-up burst.
        tokio::task::yield_now().await;
        assert_eq!(source.calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            family(&registry, DB_QUERY_EXECUTIONS).len(),
            MAX_QUERY_LABEL_SETS + 1,
            "the production refresher preserves the digest cap plus overflow"
        );
        tokio::time::advance(Duration::from_secs(89)).await;
        tokio::task::yield_now().await;
        assert_eq!(source.calls.load(Ordering::SeqCst), 1);
        tokio::time::advance(Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        assert_eq!(source.calls.load(Ordering::SeqCst), 2);

        stop.stop();
        for handle in handles {
            handle.await.expect("refresher joins on OpsStop");
        }
    }

    #[tokio::test]
    async fn stop_before_refresher_subscription_is_latched() {
        let registry = Registry::new();
        let source = Arc::new(CountingDbSource {
            calls: AtomicUsize::new(0),
        });
        let collectors = MetricsCollectors::install_into(
            &registry,
            &db_config(),
            CollectorSources::default().with_db_source(source.clone()),
        )
        .expect("install")
        .expect("db collector enabled");
        let stop = OpsStop::new();
        stop.stop();
        let handles = collectors.spawn_refreshers(&stop);
        for handle in handles {
            tokio::time::timeout(Duration::from_secs(1), handle)
                .await
                .expect("latched stop reaches a later subscriber")
                .expect("refresher exits");
        }
        assert_eq!(source.calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn stop_cancels_an_in_flight_refresh_and_attachment_join_leaves_no_task() {
        let handle = crate::middleware::Metrics::default().into_handle();
        let source = Arc::new(BlockingDbSource {
            started: Arc::new(Notify::new()),
            calls: AtomicUsize::new(0),
        });
        let stop = OpsStop::new();
        let collectors = MetricsCollectors::install(
            &handle,
            &db_config(),
            CollectorSources::default().with_db_source(source.clone()),
        )
        .expect("injected source installs")
        .expect("db collector enabled");
        let refreshers = collectors.spawn_refreshers(&stop);
        let attachment = MetricsCollectorAttachment::new(collectors, refreshers);
        assert_eq!(attachment.refresher_count(), 1);

        tokio::time::timeout(Duration::from_secs(1), source.started.notified())
            .await
            .expect("refresh started");
        stop.stop();
        // The source never resolves. Join can finish only because OpsStop is
        // selected against the refresh itself; awaiting the attachment also
        // proves the task was joined rather than detached.
        tokio::time::timeout(Duration::from_secs(1), attachment.join())
            .await
            .expect("stop cancels the blocked refresh and join completes");
        assert_eq!(source.calls.load(Ordering::SeqCst), 1);
    }
}
