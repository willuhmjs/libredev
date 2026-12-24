//! Prebuild pools: warm workspace members kept ready ahead of a claim.
//!
//! This module owns three cooperating pieces:
//!
//! - [`reconciler`]: a per-tick loop (one transaction and one deployment-wide
//!   advisory lock per tick) that converges each pool's member set toward its
//!   desired count. Members are created through the same
//!   [`crate::builds::enqueue`] start-build path a user walk uses and removed
//!   through the delete-build path, so the provisioner queue, guards, and
//!   attribution behave identically for pool traffic.
//! - [`claim`]: the atomic claim. One transaction selects one eligible ready
//!   member (`FOR NO KEY UPDATE SKIP LOCKED`, oldest-first, locking the
//!   member and its workspace row together), rewrites ownership onto the
//!   claiming user, re-attributes quota so the pool member's zero current
//!   contribution becomes the claimer's reservation, and enqueues the claim build with
//!   the claimer as initiator.
//! - [`handlers`]: the admin pool surface under
//!   `/templates/{template_id}/prebuild-pools` and the user
//!   `POST /workspaces/claim-prebuild` endpoint; [`crate::workspaces`]'
//!   create path additionally runs the claim attempt inline when a create
//!   names a preset.
//!
//! Quota interlock (the load-bearing invariant): the credit exemption
//! predicate is `workspaces.is_prebuild`, read while the workspace row is
//! locked (see [`crate::quotas::enforce`]). The claim transaction flips
//! `is_prebuild` to false *before* calling
//! [`crate::quotas::enforce::enforce_start_tx`], so the very same call that
//! exempted the member instead charges the claiming user, inside the one
//! transaction that also inserts the claim build. Pool creations insert
//! `is_prebuild = true` owned by the prebuilds system user, where
//! `enforce_start_tx` returns no forecast and contributes zero credits.
//!
//! Version binding: a pool is keyed by `(template_id, preset_id)` and a
//! preset belongs to a template *version*, so a pool implicitly pins a
//! version. The reconciler follows the template's active version: when the
//! active version gains a same-named preset, the pool re-points at it and
//! its stale members are deleted (the pool then refills against the new
//! version); when it does not, the pool is `validation_failed` until an
//! admin re-points it. Members are never served across a version boundary:
//! the claim re-checks the member's build against `templates.active_version_id`.

pub mod claim;
// Shared five-field UTC cron parsing with workspace autostart scheduling.
pub(crate) mod cron;
pub mod handlers;
pub mod metrics;
pub mod reconciler;
pub mod reinit;
pub(crate) mod store;

use std::time::Duration;

/// Fixed advisory-lock key for the per-tick singleton sweep (the lane brief
/// calls for deployment-wide reconciliation serialization). Constant, not
/// derived from any row: changing it requires a coordinated redeploy or two
/// deployments could sweep concurrently. The scheduler keys its per-workspace
/// locks from workspace UUID bytes, so this distinct literal never shares a
/// value with one.
pub(crate) const SWEEP_ADVISORY_KEY: i64 = 77_000_001;

/// Savepoint name wrapping one pool member create inside the sweep
/// transaction; a failed create rolls back here, never the whole sweep.
pub(crate) const SAVEPOINT_MEMBER_CREATE: &str = "prebuild_member_create";

/// Backoff failures after which a pool is `hard_limited` and creates nothing
/// until the next admin pool write. A fixed application constant so every
/// replica computes the same cutoff; the pool row stores only the
/// observation (counts and timestamps), never the limit.
pub const HARD_FAILURE_LIMIT: i32 = 10;

/// The linear backoff unit: a backed-off pool retries at
/// `last_failure_at + failure_count * backoff_tick`, mirroring the reference
/// linear-backoff shape (`last_failed_build_at + num_failed * interval`).
pub const DEFAULT_BACKOFF_TICK: Duration = Duration::from_secs(60);

/// How often the reconciler sweeps; same cadence as the scheduler sweeper.
pub const DEFAULT_SWEEP_INTERVAL: Duration = Duration::from_secs(60);

/// Username of the seeded prebuilds system actor (migration 0012). Pool
/// first-builds carry this user as `initiator_id` exactly like the reference
/// attribution model, so "was this workspace prebuilt" is answerable from
/// build #1 forever, even after a claim.
pub(crate) const PREBUILDS_SYSTEM_USERNAME: &str = "prebuilds";

/// Id of the seeded prebuilds system actor. Fixed constant matching
/// migration 0012's seed row (`a1f3c9d2-6b4e-7a05-9c8d-2e7f1b6a4e53`);
/// both sides are commented as a pair.
pub(crate) const PREBUILDS_SYSTEM_USER_ID: uuid::Uuid =
    uuid::Uuid::from_u128(0xa1f3_c9d2_6b4e_7a05_9c8d_2e7f_1b6a_4e53);

/// Health values of `prebuild_pools.status` (TEXT with a CHECK; kept as
/// constants rather than an enum so the store decodes plain text).
pub(crate) mod pool_status {
    /// Creating proceeds normally.
    /// Backed off after counted build failures; retries at
    /// `last_failure_at + failure_count * backoff_tick`.
    pub const BACKOFF: &str = "backoff";
    /// Backoff failures reached [`super::HARD_FAILURE_LIMIT`]. The pool
    /// makes no new members until an admin writes the pool again.
    pub const HARD_LIMITED: &str = "hard_limited";
    /// No buildable active template version for this pool's preset. Same
    /// freeze as [`HARD_LIMITED`]; clears when the pool re-points (by
    /// following a renamed preset automatically or by an admin write),
    /// because every tick re-observes.
    pub const VALIDATION_FAILED: &str = "validation_failed";
}

/// Member lifecycle values of `prebuild_instances.state` (a PG enum; the
/// store casts to text).
pub(crate) mod member_state {
    pub const BUILDING: &str = "building";
    pub const READY: &str = "ready";
    pub const CLAIMED: &str = "claimed";
    pub const DISCARDED: &str = "discarded";
}
