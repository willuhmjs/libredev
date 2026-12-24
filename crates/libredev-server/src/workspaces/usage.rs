//! Workspace usage and activity accounting.
//!
//! The lifecycle sweep stops a running workspace when its latest start
//! build's `deadline_at` passes and dormants a workspace whose
//! `workspaces.last_used_at` ages past the template's `dormant_after_ms`
//! ([`crate::scheduler::rules`]). Those columns only move when someone
//! records usage, so every authorized connection path must feed them or
//! actively-worked-on workspaces die as "idle". This module is that single
//! feed, the libredev shape of the Coder `coderd/workspacestats` pair
//! (stats reporter + activity bump, `coderd/database/queries/activitybump.sql`).
//!
//! Two honest primitives, plus a best-effort wrapper for connection
//! handlers:
//!
//! * [`record_activity`] — one transaction: (1) append an evidence row to
//!   `workspace_usage_pings` (decision F5's hot write path; the
//!   [`crate::scheduler::rollup`] sweeper folds these into
//!   `usage_rollups` for insights and quota consumption), (2) move
//!   `last_used_at` forward (dormancy protection), and (3) slide the
//!   current start build's autostop deadline forward (autostop
//!   protection). Every move is monotonic — see the concurrency notes
//!   below — so concurrent bumps can never regress a deadline.
//! * [`record_uptime_ping`] — the ping row alone, for reports that carry
//!   no live sessions (an agent reporting stats proves the workspace is
//!   up, not that it is used; mirroring the Coder reporter's "no sessions,
//!   no bump" gate).
//!
//! Deadline bump semantics (Coder parity, with recorded deviations):
//!
//! - The ordinary target is `now + templates.activity_bump_ms` (the template's
//!   activity-bump window, DDL default 1 h). If that target crosses the next
//!   allowed autostart, the shared deadline calculation uses
//!   `autostart + effective TTL` instead, then clamps to `max_deadline_at`.
//! - The deadline never moves backwards and is never *created*: a build
//!   with `deadline_at IS NULL` means manual shutdown (TTL disabled) and
//!   an activity bump honestly does nothing to it — the same guard
//!   Coder spells `deadline != '0001-01-01'`.
//! - Only the *latest* build counts, only when it is a `start` whose job
//!   succeeded (the exact `is_started` predicate the scheduler stops
//!   on), and only while the workspace is live, not dormant, and not a
//!   prebuild pool member (Coder excludes prebuilds the same way).
//! - A bump writes only when the target actually exceeds the locked row's
//!   deadline; `deadline_reason` becomes `'activity'` with no
//!   `deadline_changed_by` (a system-caused move, not a user edit).
//! - The autostart refinement is shared with initial start-build enqueue via
//!   [`crate::workspaces::deadline`]. Autostart itself still requires a
//!   succeeded stop, so this stretches the first morning bump and later bumps
//!   whose ordinary window crosses a future start. Coder's 5% write
//!   amortization is also skipped: the forward-only predicate already makes
//!   each bump a single indexed row update, and the throttle would starve small
//!   `activity_bump_ms` values (a window shorter than the 5% lead could never
//!   bump).
//!
//! Concurrency: every statement is a single-row conditional update, so
//! Postgres row locks serialize concurrent bumps and each one re-checks
//! its predicate against the locked row under READ COMMITTED. The
//! `last_used_at < $now` and `target > deadline_at` guards make the whole
//! operation a monotone join: the result is independent of interleaving
//! and never decreases. Running the `workspaces` update *first* also
//! orders the transaction against the scheduler sweep's `FOR UPDATE OF w`
//! claim ([`crate::scheduler::runner`]): a bump that wins the lock extends
//! the deadline before the sweep's re-plan sees the row (so the tick
//! plans no stop); a sweep that wins first turns the bump's
//! start-succeeded predicate false and it no-ops honestly.
//!
//! No HTTP usage-ping route is mounted on purpose (the client lane pins
//! `POST /workspaces/{id}/usage` as unsupported,
//! `libredev-client/tests/route_contracts.rs`, and the route-inventory
//! gate classifies `/usage-ping` as a dormant surface): usage is derived
//! from *authorized* facts — terminal/SSH WebSocket opens and the agent's
//! own epoch-scoped `/stats` and `/connections` reports — never from a
//! self-declared client ping. The instrumentation points are
//! [`crate::terminal`], [`crate::ssh`], and [`crate::agents::reports`];
//! the workspace id always comes from the authorized grant or the agent's
//! token context, so a caller can never point a bump at another user's or
//! organization's workspace.

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde_json::json;
use sqlx::PgPool;
use uuid::Uuid;

use crate::realtime::wake;

use super::deadline;
use super::store::db_err;

/// Where one usage record came from. Recorded in the ping `meta` so the
/// rollup trail and operators can attribute activity; never trusted for
/// authorization (the caller's grant/token context is the only identity).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ActivitySource {
    /// Authorized terminal WebSocket attached (or container attach).
    Terminal,
    /// Authorized workspace SSH WebSocket tunnel opened.
    Ssh,
    /// Authorized port-forward listener opened.
    PortForward,
    /// Authorized workspace-app session (recorded by the app-session lane).
    AppSession,
    /// Epoch-scoped agent `/stats` report carrying live sessions.
    AgentStats,
    /// Agent-reported `/connections` connect event (first insert only).
    AgentConnection,
}

impl ActivitySource {
    /// Stable label for the ping `meta` payload.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Terminal => "terminal",
            Self::Ssh => "ssh",
            Self::PortForward => "port_forwarding",
            Self::AppSession => "workspace_app",
            Self::AgentStats => "agent_stats",
            Self::AgentConnection => "agent_connection",
        }
    }
}

/// What one usage record is about. Ids come from the authorized context of
/// the calling path: a terminal/SSH grant, or the agent's token-scoped
/// context. `workspace_id` is the only field that steers the bump.
#[derive(Clone, Copy, Debug)]
pub struct ActivityFacts {
    /// Workspace the activity belongs to (from the grant or agent context).
    pub workspace_id: Uuid,
    /// Agent the session dialed, when the path knows it.
    pub agent_id: Option<Uuid>,
    /// End user behind the activity, when the path knows it (the agent
    /// reports attribute to the workspace owner — the wire DTO carries no
    /// end-user identity, see `agents::reports`).
    pub user_id: Option<Uuid>,
}

/// What one [`record_activity`] call durably moved.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ActivityOutcome {
    /// `workspaces.last_used_at` moved forward.
    pub last_used_bumped: bool,
    /// The current start build's `deadline_at` slid forward.
    pub deadline_bumped: bool,
    /// The new live deadline when this call moved it (`None` otherwise: no
    /// move, or manual shutdown where no deadline exists and none is
    /// created).
    pub deadline_at: Option<DateTime<Utc>>,
}

/// Appends one uptime-evidence ping row (decision F5: the hot write path
/// behind activity accounting, rolled up into `usage_rollups` by
/// [`crate::scheduler::rollup`]). Deliberately keyless of joins: the ids
/// survive hard deletes, so this never checks that the workspace still
/// resolves — evidence is recorded as reported by the authorized caller.
///
/// # Errors
///
/// Propagates storage failures.
pub async fn record_uptime_ping(
    pool: &PgPool,
    now: DateTime<Utc>,
    facts: &ActivityFacts,
    source: ActivitySource,
) -> Result<(), libredev_common::Error> {
    sqlx::query(
        "INSERT INTO workspace_usage_pings (workspace_id, agent_id, user_id, pinged_at, meta)
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(facts.workspace_id)
    .bind(facts.agent_id)
    .bind(facts.user_id)
    .bind(now)
    .bind(json!({ "source": source.label() }))
    .execute(pool)
    .await
    .map_err(|error| db_err("record workspace usage ping", error))?;
    Ok(())
}

/// Records one session-bearing activity event and extends the dormancy and
/// autostop protection with it (module docs carry the full contract).
///
/// # Errors
///
/// Propagates storage failures. A bump that legitimately no-ops (dormant,
/// prebuild, soft-deleted, no current deadline, target not ahead) is an
/// `Ok` outcome with the bumped flags false — never an error.
pub async fn record_activity(
    pool: &PgPool,
    now: DateTime<Utc>,
    facts: &ActivityFacts,
    source: ActivitySource,
) -> Result<ActivityOutcome, libredev_common::Error> {
    let mut tx = pool
        .begin()
        .await
        .map_err(|e| db_err("begin usage bump", e))?;

    sqlx::query(
        "INSERT INTO workspace_usage_pings (workspace_id, agent_id, user_id, pinged_at, meta)
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(facts.workspace_id)
    .bind(facts.agent_id)
    .bind(facts.user_id)
    .bind(now)
    .bind(json!({ "source": source.label() }))
    .execute(&mut *tx)
    .await
    .map_err(|error| db_err("record workspace usage ping", error))?;

    // Dormancy protection first: locking the workspace row here also
    // serializes this transaction against the scheduler sweep's claim, so
    // the deadline update below plans against the winner's committed state.
    let owner_from_usage: Option<Uuid> = sqlx::query_scalar(
        "UPDATE workspaces
         SET last_used_at = $2, updated_at = now()
         WHERE id = $1 AND deleted_at IS NULL AND dormant_at IS NULL AND is_prebuild = false
           AND last_used_at < $2
         RETURNING owner_id",
    )
    .bind(facts.workspace_id)
    .bind(now)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|error| db_err("bump workspace last used", error))?;

    // Autostop protection uses the same target calculation as initial start
    // enqueue. The ordinary activity window crosses a future autostart only
    // when the shared policy says so; the update below then re-clamps to the
    // build's current max deadline while holding its row lock.
    let deadline_policy = deadline::load_policy_tx(&mut tx, facts.workspace_id)
        .await
        .map_err(|error| db_err("load activity deadline policy", error))?;
    let deadline_target = deadline_policy
        .as_ref()
        .and_then(|policy| deadline::activity_deadline_target(now, policy));

    // The predicates read the *locked* build row (`b.deadline_at`,
    // `b.max_deadline_at`), never a stale snapshot, so racing bumps and a
    // user's manual extend all merge monotonically. A NULL target is a no-op;
    // an existing deadline is never created or moved backwards.
    let new_deadline: Option<DateTime<Utc>> = sqlx::query_scalar(
        "WITH latest AS (
             SELECT b.id AS build_id, t.activity_bump_ms,
                    b.transition::text AS transition, j.status::text AS job_status
             FROM workspace_builds b
             JOIN provisioner_jobs j ON j.id = b.job_id
             JOIN workspaces w ON w.id = b.workspace_id
             JOIN templates t ON t.id = w.template_id
             WHERE b.workspace_id = $1
               AND w.deleted_at IS NULL AND w.dormant_at IS NULL AND w.is_prebuild = false
             ORDER BY b.build_number DESC
             LIMIT 1
         )
         UPDATE workspace_builds b
         SET deadline_at = LEAST(
                 $2::timestamptz,
                 COALESCE(b.max_deadline_at, $2::timestamptz)
             ),
             deadline_reason = 'activity',
             deadline_changed_at = now(),
             updated_at = now()
         FROM latest l
         WHERE b.id = l.build_id
           AND $2::timestamptz IS NOT NULL
           AND l.transition = 'start'
           AND l.job_status = 'succeeded'
           AND l.activity_bump_ms > 0
           AND b.deadline_at IS NOT NULL
           AND LEAST(
                 $2::timestamptz,
                 COALESCE(b.max_deadline_at, $2::timestamptz)
               ) > b.deadline_at
         RETURNING b.deadline_at",
    )
    .bind(facts.workspace_id)
    .bind(deadline_target)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|error| db_err("bump workspace deadline", error))?;

    let outcome = ActivityOutcome {
        last_used_bumped: owner_from_usage.is_some(),
        deadline_bumped: new_deadline.is_some(),
        deadline_at: new_deadline,
    };
    // The UI shows the live deadline and the dormancy countdown off the
    // workspace view; wake the owner whenever either moved. The workspace
    // row was only locked when the usage update hit, so a deadline-only
    // bump resolves the owner with a plain read.
    let mut wake_owner = owner_from_usage;
    if outcome.last_used_bumped || outcome.deadline_bumped {
        let owner_id = if let Some(owner_id) = wake_owner {
            owner_id
        } else {
            let Some(owner_id) =
                sqlx::query_scalar("SELECT owner_id FROM workspaces WHERE id = $1")
                    .bind(facts.workspace_id)
                    .fetch_optional(&mut *tx)
                    .await
                    .map_err(|error| db_err("load usage bump owner", error))?
            else {
                // Workspace vanished mid-transaction; nothing to wake.
                tx.commit()
                    .await
                    .map_err(|e| db_err("commit usage bump", e))?;
                return Ok(outcome);
            };
            wake_owner = Some(owner_id);
            owner_id
        };
        wake::workspace_in_tx(
            &mut tx,
            owner_id,
            &wake::workspace_status(facts.workspace_id),
        )
        .await?;
    }
    tx.commit()
        .await
        .map_err(|e| db_err("commit usage bump", e))?;
    if let Some(owner_id) = wake_owner {
        wake::workspace_local(owner_id, &wake::workspace_status(facts.workspace_id)).await;
    }
    Ok(outcome)
}

/// Records activity for connection handlers: failures are logged, never
/// surfaced, so a degraded usage path cannot fail an already-authorized
/// session (the same contract as the terminal connection log). Without a
/// database attached (unwired deployments) this is a no-op, matching the
/// honest 503 shape of the storage-backed surfaces.
pub async fn bump_best_effort(db: Option<&PgPool>, facts: ActivityFacts, source: ActivitySource) {
    let Some(pool) = db else {
        return;
    };
    if let Err(error) = record_activity(pool, Utc::now(), &facts, source).await {
        tracing::warn!(
            %error,
            workspace_id = %facts.workspace_id,
            source = source.label(),
            "workspace activity bump failed"
        );
    }
}

/// True when an agent stats report carries live sessions: terminal/SSH
/// session count, a per-app live-session gauge, or an active connection on
/// any protocol. Mirrors the Coder reporter's `HasSessionCounts` gate plus
/// its legacy "no active connections, no bump" rule
/// (`coderd/workspacestats/sessioncounts.go`).
#[must_use]
pub fn stats_have_sessions(
    session_count: u64,
    apps_session_count: &BTreeMap<String, u64>,
    connections_by_protocol: &BTreeMap<String, u64>,
) -> bool {
    session_count > 0
        || apps_session_count.values().any(|&count| count > 0)
        || connections_by_protocol.values().any(|&count| count > 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn source_labels_are_stable() {
        // Labels are persisted into `workspace_usage_pings.meta`; renaming
        // one silently splits every aggregate. Pin the vocabulary.
        assert_eq!(ActivitySource::Terminal.label(), "terminal");
        assert_eq!(ActivitySource::Ssh.label(), "ssh");
        assert_eq!(ActivitySource::PortForward.label(), "port_forwarding");
        assert_eq!(ActivitySource::AppSession.label(), "workspace_app");
        assert_eq!(ActivitySource::AgentStats.label(), "agent_stats");
        assert_eq!(ActivitySource::AgentConnection.label(), "agent_connection");
    }

    #[test]
    fn stats_gate_requires_a_live_session_or_connection() {
        use std::collections::BTreeMap;
        let empty: BTreeMap<String, u64> = BTreeMap::new();
        assert!(!stats_have_sessions(0, &empty, &empty));
        assert!(stats_have_sessions(1, &empty, &empty));
        let apps = BTreeMap::from([("vscode:1".to_owned(), 2u64)]);
        assert!(stats_have_sessions(0, &apps, &empty));
        let protocols = BTreeMap::from([("tailscale".to_owned(), 1u64)]);
        assert!(stats_have_sessions(0, &empty, &protocols));
        // Zero-valued gauges are not sessions.
        let zeros = BTreeMap::from([("vscode:1".to_owned(), 0u64), ("direct".to_owned(), 0u64)]);
        assert!(!stats_have_sessions(0, &zeros, &zeros));
    }

    #[test]
    fn outcome_defaults_to_a_clean_noop() {
        assert_eq!(
            ActivityOutcome::default(),
            ActivityOutcome {
                last_used_bumped: false,
                deadline_bumped: false,
                deadline_at: None,
            }
        );
    }
}
