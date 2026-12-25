//! Durable prebuild-claim reinit intents (migration `0052`).
//!
//! One row per claim, inserted by [`insert_reinit_intent_tx`] inside the
//! claim transaction itself (see [`super::claim::claim_one_pool`]): the row
//! commits or rolls back with the ownership rewrite, the consumed member,
//! and the claim build, so a rolled-back claim can never leave a phantom
//! intent and a committed claim always has its durable reinit record. The
//! projector helpers below stamp `emitted_at` on claim-build success (or
//! `terminal_status = 'failed'` on fail/cancel) and issue the transactional
//! wake in that same terminal transaction. The agent-facing stream slice reads
//! through [`load_reinit_record`] later; wake payloads never replace that read.
//!
//! `superseded` is never stored: a row is superseded exactly when the
//! workspace has a build with a higher `build_number`, which readers derive
//! from the build ledger (`workspace_builds`) that is the single authority.

use chrono::{DateTime, Utc};
use sqlx::postgres::PgPool;
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use super::store::db_err;

/// The only `reason` value today: a claim transferred a warm member to a new
/// owner and the agent must re-fetch its manifest. Stored, not assembled
/// from convention, so the durable row is self-describing.
pub const REASON_PREBUILD_CLAIMED: &str = "prebuild_claimed";

/// One durable reinit intent row (`prebuild_claim_reinits`).
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct ReinitRecord {
    pub workspace_id: Uuid,
    /// The claim's start build (member build #1 keeps its prebuilds-system
    /// attribution); the agent-facing slice uses this id as the marker key.
    pub build_id: Uuid,
    /// A higher build number on the same workspace derives supersede.
    pub build_number: i32,
    /// The NEW owner, read from the claim transaction's rewrite target.
    pub owner_id: Uuid,
    pub reason: String,
    pub claimed_at: DateTime<Utc>,
    /// Set by the projector when the claim build's job succeeds.
    pub emitted_at: Option<DateTime<Utc>>,
    /// `'failed'` once the projector fail/cancel-terminalizes the claim
    /// build; NULL while pending (or after success).
    pub terminal_status: Option<String>,
}

/// Insert the claim's reinit intent on the claim transaction, immediately
/// after the claim build was enqueued: the row must carry exactly the build
/// the transaction just created and the owner it just rewrote onto. The
/// primary key on `workspace_id` is the one-row-per-claim guarantee (a
/// workspace is claimable once — its member row is terminal), so a second
/// insert for the same workspace is a bug and surfaces as a database error,
/// never as a silent duplicate.
pub(crate) async fn insert_reinit_intent_tx(
    tx: &mut Transaction<'_, Postgres>,
    workspace_id: Uuid,
    build_id: Uuid,
    build_number: i32,
    owner_id: Uuid,
) -> Result<(), libredev_common::Error> {
    // `reason` and `claimed_at` stay on their schema defaults: the column
    // defaults are the single source for the constant [`REASON_PREBUILD_CLAIMED`]
    // mirrors on the read side, and `now()` is the claim transaction's clock.
    sqlx::query(
        "INSERT INTO prebuild_claim_reinits
             (workspace_id, build_id, build_number, owner_id)
         VALUES ($1, $2, $3, $4)",
    )
    .bind(workspace_id)
    .bind(build_id)
    .bind(build_number)
    .bind(owner_id)
    .execute(&mut **tx)
    .await
    .map(|_| ())
    .map_err(|error| db_err("insert prebuild claim reinit intent", error))
}

/// The claim build terminal outcomes that can advance its durable reinit row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProjectionOutcome {
    Succeeded,
    Failed,
}

/// Mark a successful claim build emitted and publish its identity wake on the
/// projector's transaction. Returns `true` only when this call advanced a
/// pending, exactly matching intent; the caller must then run
/// [`publish_reinit_local`] after commit for authoritative in-process delivery.
///
/// A no-match is an ordinary build, a different build for the workspace, or an
/// already-terminal intent. In particular, replay cannot stamp a second
/// emission or publish a second transactional NOTIFY. A publish error returns
/// through the projector and rolls back both this UPDATE and the projection.
pub(crate) async fn emit_reinit_tx(
    tx: &mut Transaction<'_, Postgres>,
    workspace_id: Uuid,
    build_id: Uuid,
    build_number: i32,
) -> Result<bool, libredev_common::Error> {
    complete_reinit_tx(
        tx,
        workspace_id,
        build_id,
        build_number,
        ProjectionOutcome::Succeeded,
    )
    .await
}

/// Mark a failed/canceled claim build terminal and publish the same identity
/// wake on the projector's transaction. Consumers re-read the row to derive
/// `claim_build_failed`; the payload deliberately carries no status or error.
/// Returns the same post-commit local-wake signal as [`emit_reinit_tx`].
pub(crate) async fn fail_reinit_tx(
    tx: &mut Transaction<'_, Postgres>,
    workspace_id: Uuid,
    build_id: Uuid,
    build_number: i32,
) -> Result<bool, libredev_common::Error> {
    complete_reinit_tx(
        tx,
        workspace_id,
        build_id,
        build_number,
        ProjectionOutcome::Failed,
    )
    .await
}

/// Advance at most one pending intent and ride its NOTIFY on the caller's
/// transaction. The build id and number predicates prevent a later build from
/// emitting the claim's event; the NULL predicates make success/failure
/// mutually exclusive even if a projector is explicitly replayed.
async fn complete_reinit_tx(
    tx: &mut Transaction<'_, Postgres>,
    workspace_id: Uuid,
    build_id: Uuid,
    build_number: i32,
    outcome: ProjectionOutcome,
) -> Result<bool, libredev_common::Error> {
    let (update, context) = match outcome {
        ProjectionOutcome::Succeeded => (
            "UPDATE prebuild_claim_reinits
             SET emitted_at = now()
             WHERE workspace_id = $1
               AND build_id = $2
               AND build_number = $3
               AND emitted_at IS NULL
               AND terminal_status IS NULL
             RETURNING workspace_id",
            "emit prebuild claim reinit",
        ),
        ProjectionOutcome::Failed => (
            "UPDATE prebuild_claim_reinits
             SET terminal_status = 'failed'
             WHERE workspace_id = $1
               AND build_id = $2
               AND build_number = $3
               AND emitted_at IS NULL
               AND terminal_status IS NULL
             RETURNING workspace_id",
            "fail prebuild claim reinit",
        ),
    };
    let transitioned = sqlx::query_scalar::<_, Uuid>(update)
        .bind(workspace_id)
        .bind(build_id)
        .bind(build_number)
        .fetch_optional(&mut **tx)
        .await
        .map_err(|error| db_err(context, error))?
        .is_some();
    if !transitioned {
        return Ok(false);
    }

    let topic = crate::realtime::Topic::prebuild_reinit(workspace_id);
    let payload = crate::realtime::wake::prebuild_reinit(workspace_id, build_id);
    crate::realtime::wake::publish_in_tx(tx, &topic, &payload).await?;
    Ok(true)
}

/// Authoritative process-local re-wake after the projector commits. The
/// in-transaction helper has already issued `pg_notify`; this separate call is
/// required for memory transports and closes their pre-commit read race.
pub(crate) async fn publish_reinit_local(workspace_id: Uuid, build_id: Uuid) {
    let topic = crate::realtime::Topic::prebuild_reinit(workspace_id);
    let payload = crate::realtime::wake::prebuild_reinit(workspace_id, build_id);
    crate::realtime::wake::publish_local(&topic, &payload).await;
}

/// The single authoritative read of a workspace's reinit intent: `None` for
/// workspaces that were never claimed through a 0052-era claim (ordinary
/// workspaces, and `is_prebuild_claim` rows that predate this table — the
/// agent-facing slice derives `already_handled` for those from the flags and
/// the build ledger, never from a backfill).
pub async fn load_reinit_record(
    pool: &PgPool,
    workspace_id: Uuid,
) -> Result<Option<ReinitRecord>, libredev_common::Error> {
    sqlx::query_as::<_, ReinitRecord>(
        "SELECT workspace_id, build_id, build_number, owner_id, reason,
                claimed_at, emitted_at, terminal_status
         FROM prebuild_claim_reinits
         WHERE workspace_id = $1",
    )
    .bind(workspace_id)
    .fetch_optional(pool)
    .await
    .map_err(|error| db_err("load prebuild claim reinit intent", error))
}
