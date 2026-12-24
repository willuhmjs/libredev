//! Durable prebuild-claim reinit intents (migration `0052`).
//!
//! One row per claim, inserted by [`insert_reinit_intent_tx`] inside the
//! claim transaction itself (see [`super::claim::claim_one_pool`]): the row
//! commits or rolls back with the ownership rewrite, the consumed member,
//! and the claim build, so a rolled-back claim can never leave a phantom
//! intent and a committed claim always has its durable reinit record. This
//! module is the substrate only — stamping `emitted_at` on claim-build
//! success and waking waiters belong to the projector slice, and the
//! agent-facing stream slice reads through [`load_reinit_record`] later.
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
    /// Set by the projector slice when the claim build's job succeeds.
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
