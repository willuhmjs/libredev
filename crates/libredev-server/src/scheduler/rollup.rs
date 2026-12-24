//! Usage-rollup singleton sweep (spec 21 sections 1.9/2.6, the Coder
//! `dbrollup` analog; `usage_rollups`' own DDL comment names this file's
//! table as "rolled up from `workspace_usage_pings` by the usage sweeper").
//!
//! Every replica ticks on [`DEFAULT_TICK`]; `libredev_db::coord` elects
//! exactly one winner per interval behind
//! [`LockSection::Rollup`](libredev_db::coord::LockSection::Rollup), and
//! losers no-op (spec 21 section 2.6: "every replica ticks; a
//! transaction-scoped `pg_try_advisory_xact_lock` elects exactly one worker
//! per interval"). The winner rolls the pings that landed since the durable
//! watermark into per-workspace-per-day `usage_rollups` rows.
//!
//! Exactly-once accounting rests on three facts, all inside one
//! transaction:
//!
//! 1. the election lock serializes concurrent winners for the interval;
//! 2. the watermark (`settings` row `usage_rollup_watermark_at`) is
//!    advanced in the same commit as the aggregates, so a window is
//!    counted once and a crash reprocesses nothing twice;
//! 3. aggregates only *add* into the `usage_rollups` primary key
//!    (`ON CONFLICT DO UPDATE`), so re-running a window after a rollback
//!    is exactly the no-op the rollback implies.
//!
//! `active_ms` is uptime evidence, not wall clock: each ping vouches for at
//! most [`PING_INTERVAL_CAP_MS`] (the 60 s pong cadence plus slack),
//! attributed from the workspace's previous ping. Windows are truncated to
//! the minute so replicas' notion of "the interval" is the same window
//! boundary regardless of tick phase.
//!
//! Row deletion lives beside this module in [`super::usage_retention`]: an
//! opt-in, HA-coordinated purge that only ever removes pings durably covered
//! by the watermark this file stamps, preserving one predecessor ping per
//! workspace at the deletion boundary so aggregation stays exact.

use std::sync::Arc;
use std::time::Duration as StdDuration;

use chrono::{DateTime, TimeDelta, Utc};
use sqlx::PgPool;

use libredev_db::coord::{self, LockSection};

use super::coordination::{CoordinationTelemetry, NoopCoordinationTelemetry, SingletonOutcome};

/// Rollup cadence (spec 21 section 1.9: Coder `dbrollup` `DefaultInterval`).
pub const DEFAULT_TICK: StdDuration = StdDuration::from_secs(300);

/// `settings` key carrying the durable watermark (RFC 3339).
pub const WATERMARK_SETTING_KEY: &str = "usage_rollup_watermark_at";

/// A ping vouches for at most this much uptime (60 s pong cadence + 30 s
/// of lateness slack, milliseconds).
pub const PING_INTERVAL_CAP_MS: i64 = 90_000;

/// Window used on the very first run (no watermark row yet). Bounded, so
/// it folds whole in one tick; later catch-up is paced by
/// [`MAX_CATCH_UP_WINDOW`].
pub const FIRST_WINDOW: StdDuration = StdDuration::from_hours(24);

/// Longest window one tick folds, bounding the sweep's work on a long
/// outage; later ticks catch up.
pub const MAX_CATCH_UP_WINDOW: StdDuration = StdDuration::from_secs(3_600);

/// Outcome of one rollup tick.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RollupOutcome {
    /// A peer replica won the interval; nothing happened here.
    Skipped,
    /// This replica rolled the window ending at `watermark` and stamped
    /// that watermark; `rows` is the number of (workspace, day) aggregate
    /// rows touched.
    Ran { watermark: DateTime<Utc>, rows: u64 },
}

/// The singleton rollup sweep. Cheap to clone through [`Arc`];
/// [`Rollup::spawn_sweeper`] mirrors the other sweepers.
pub struct Rollup {
    pool: PgPool,
    telemetry: Arc<dyn CoordinationTelemetry>,
}

/// Maps storage failures into the crate error with a context string.
fn db_err(context: &'static str, error: sqlx::Error) -> libredev_common::Error {
    libredev_common::Error::from_source(context, Box::new(error))
}

impl Rollup {
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self {
            pool,
            telemetry: Arc::new(NoopCoordinationTelemetry),
        }
    }

    #[must_use]
    pub fn with_telemetry(mut self, telemetry: Arc<dyn CoordinationTelemetry>) -> Self {
        self.telemetry = telemetry;
        self
    }

    /// Periodic rollup: the returned handle runs until aborted.
    #[must_use]
    pub fn spawn_sweeper(self: Arc<Self>, interval: StdDuration) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            loop {
                match self.rollup_once().await {
                    Ok(RollupOutcome::Ran { watermark, rows }) if rows > 0 => {
                        tracing::debug!(%watermark, rows, "usage rollup swept");
                    }
                    Err(error) => {
                        tracing::warn!(%error, "usage rollup sweep failed");
                    }
                    _ => {}
                }
                tokio::time::sleep(interval).await;
            }
        })
    }

    /// One interval: win the election, fold the window since the watermark,
    /// stamp the new watermark, commit. `Ok(RollupOutcome::Skipped)` is the
    /// clean loss.
    ///
    /// # Errors
    ///
    /// Propagates storage failures; the transaction then rolls back, which
    /// leaves the watermark (and hence the next tick's window) untouched.
    pub async fn rollup_once(&self) -> Result<RollupOutcome, libredev_common::Error> {
        let section = LockSection::Rollup;
        let section_name = section.name();
        let Some(guard) = coord::acquire(&self.pool, section)
            .await
            .map_err(|error| db_err("begin usage rollup", error))?
        else {
            self.telemetry
                .record_singleton(&section_name, SingletonOutcome::Skipped);
            return Ok(RollupOutcome::Skipped);
        };

        match self.rollup_guarded(guard).await {
            Ok(outcome) => {
                self.telemetry
                    .record_singleton(&section_name, SingletonOutcome::Ran);
                Ok(outcome)
            }
            Err(error) => {
                self.telemetry
                    .record_singleton(&section_name, SingletonOutcome::Error);
                Err(error)
            }
        }
    }

    /// The guarded body: everything here commits or rolls back as one unit
    /// with the election lock.
    async fn rollup_guarded(
        &self,
        mut guard: coord::Guard<'_>,
    ) -> Result<RollupOutcome, libredev_common::Error> {
        let window_end: DateTime<Utc> =
            sqlx::query_scalar("SELECT date_trunc('minute', now())::timestamptz")
                .fetch_one(&mut **guard.tx())
                .await
                .map_err(|error| db_err("rollup window end", error))?;
        let watermark = read_watermark(guard.tx()).await?;
        // A first-ever window is bounded and rare, so it folds whole; the
        // catch-up clamp only paces catch-up after an outage (watermark set).
        let (start, fold_whole) = match watermark {
            Some(at) => (at, false),
            None => (
                window_end
                    - TimeDelta::seconds(i64::try_from(FIRST_WINDOW.as_secs()).unwrap_or(i64::MAX)),
                true,
            ),
        };
        if start >= window_end {
            // Clock moved backwards or a peer just committed this window;
            // nothing durable to do. Commit so the election ends cleanly.
            guard
                .commit()
                .await
                .map_err(|error| db_err("commit idle rollup", error))?;
            return Ok(RollupOutcome::Ran {
                watermark: start,
                rows: 0,
            });
        }
        let new_watermark = if fold_whole {
            window_end
        } else {
            let window = TimeDelta::seconds(
                (window_end - start)
                    .num_seconds()
                    .min(i64::try_from(MAX_CATCH_UP_WINDOW.as_secs()).unwrap_or(i64::MAX)),
            );
            start + window
        };

        let rows = sqlx::query(AGGREGATE_SQL)
            .bind(start)
            .bind(new_watermark)
            .bind(PING_INTERVAL_CAP_MS)
            .execute(&mut **guard.tx())
            .await
            .map_err(|error| db_err("roll usage pings", error))?
            .rows_affected();
        stamp_watermark(guard.tx(), new_watermark).await?;
        guard
            .commit()
            .await
            .map_err(|error| db_err("commit usage rollup", error))?;
        Ok(RollupOutcome::Ran {
            watermark: new_watermark,
            rows,
        })
    }
}

/// Folds `(start, end]` pings into per-(workspace, day) rows. Each folded
/// row's interval is attributed from its predecessor — the row with the
/// greatest `(pinged_at, id)` strictly below it, the same row `lag()` over
/// the full history ordered by `(pinged_at, id)` names — but the lookup is a
/// bounded top-1 index probe per folded row instead of a window pass over
/// every ping at or before `end`. That keeps the aggregate exact after the
/// companion purge (`super::usage_retention`) has deleted old history: the
/// purger preserves one predecessor ping per workspace at its deletion
/// boundary, so the predecessor of any row that can still enter a window is
/// either never-deleted or exactly the preserved row (see that module's
/// docs). The cap bounds each ping's vouched uptime.
const AGGREGATE_SQL: &str = "
    WITH windowed AS (
        SELECT p.workspace_id, p.pinged_at, p.id
        FROM workspace_usage_pings p
        WHERE p.pinged_at > $1 AND p.pinged_at <= $2
    ),
    paired AS (
        SELECT w.workspace_id,
               w.pinged_at,
               (SELECT q.pinged_at
                  FROM workspace_usage_pings q
                 WHERE q.workspace_id = w.workspace_id
                   AND (q.pinged_at, q.id) < (w.pinged_at, w.id)
                 ORDER BY q.pinged_at DESC, q.id DESC
                 LIMIT 1) AS prev
        FROM windowed w
    ),
    daily AS (
        SELECT o.workspace_id,
               date_trunc('day', o.pinged_at)::date AS day,
               count(*) AS ping_count,
               COALESCE(sum(
                   LEAST(
                       GREATEST(
                           (EXTRACT(EPOCH FROM (o.pinged_at - o.prev)) * 1000)::bigint,
                           0
                       ),
                       $3::bigint
                   )
               ) FILTER (WHERE o.prev IS NOT NULL), 0) AS active_ms
        FROM paired o
        GROUP BY 1, 2
    )
    INSERT INTO usage_rollups (workspace_id, organization_id, day, active_ms, ping_count, updated_at)
    SELECT d.workspace_id, w.organization_id, d.day, d.active_ms, d.ping_count, now()
    FROM daily d
    JOIN workspaces w ON w.id = d.workspace_id
    ON CONFLICT (workspace_id, day) DO UPDATE
       SET active_ms = usage_rollups.active_ms + EXCLUDED.active_ms,
           ping_count = usage_rollups.ping_count + EXCLUDED.ping_count,
           updated_at = now()";

/// Reads the durable watermark; an unparseable value reads as missing (the
/// first-window rule re-establishes a sane boundary). `pub(crate)` so the
/// companion purge (`super::usage_retention`) resolves its deletion bound
/// through the same durable material.
pub(crate) async fn read_watermark(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
) -> Result<Option<DateTime<Utc>>, libredev_common::Error> {
    let raw: Option<String> = sqlx::query_scalar("SELECT value FROM settings WHERE key = $1")
        .bind(WATERMARK_SETTING_KEY)
        .fetch_optional(&mut **tx)
        .await
        .map_err(|error| db_err("read rollup watermark", error))?;
    Ok(raw.and_then(|value| match DateTime::parse_from_rfc3339(&value) {
        Ok(stamped) => Some(stamped.with_timezone(&Utc)),
        Err(error) => {
            tracing::warn!(%error, "usage rollup watermark is not RFC 3339; restarting the window");
            None
        }
    }))
}

/// Stamps the durable watermark inside the guarded transaction.
async fn stamp_watermark(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    watermark: DateTime<Utc>,
) -> Result<(), libredev_common::Error> {
    sqlx::query(
        "INSERT INTO settings (key, value, updated_at) VALUES ($1, $2, now())
         ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()",
    )
    .bind(WATERMARK_SETTING_KEY)
    .bind(watermark.to_rfc3339())
    .execute(&mut **tx)
    .await
    .map_err(|error| db_err("stamp rollup watermark", error))?;
    Ok(())
}
