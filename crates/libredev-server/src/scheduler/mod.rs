//! Workspace schedule engine (spec 05: autostop deadlines, autostart,
//! dormancy with a warning window, and auto-delete).
//!
//! Split in the reference shape:
//!
//! - [`rules`]: pure decisions over a durable snapshot. No sqlx, no clock
//!   of its own; the whole lifecycle matrix is table-testable.
//! - [`runner`]: the durable sweep. Candidate scan, per-workspace
//!   `pg_try_advisory_xact_lock` + row-lock re-plan (multi-replica safe),
//!   and action execution through [`runner::WorkspaceActions`]
//!   (production impl over the shared pool, enqueue on the S2
//!   `builds::enqueue` path), all under the marked system actor
//!   `as_system_restricted("schedules")`.
//! - [`rollup`]: the usage-rollup singleton (spec 21 section 2.6 / Coder
//!   `dbrollup`): every replica ticks, `libredev_db::coord` elects one
//!   winner per interval, and the winner rolls `workspace_usage_pings`
//!   into `usage_rollups` behind a durable watermark.
//! - [`usage_retention`]: the opt-in, bounded usage-ping purge beside the
//!   rollup: the same election pattern, deleting only pings durably covered
//!   by the watermark and preserving one `lag()` predecessor per workspace.
//! - [`membership`]: Postgres-backed node membership (spec 21 section 2.6):
//!   boot registration and 5 s heartbeats in `nodes`, 15 s stale-after
//!   detection, replica reap, ghost-agent disconnect, and the deterministic
//!   shard rehome placement.
//! - [`replicas`]: the `GET /replicas` admin view over the membership
//!   registry (spec 21 section 2.6 "Replica liveness for UI").
//! - [`coordination`]: the operational counters (wins/skips/stale/rehomes)
//!   installed into the shared metrics registry.
//! - [`dormancy`]: the inactive-account dormancy singleton (identity
//!   lifecycle): every replica ticks, `libredev_db::coord` elects one
//!   winner per interval, and the winner marks human accounts whose
//!   `users.last_seen_at` activity predates the configured threshold
//!   `dormant`, with trail and audit rows in the same transaction.
//!
//! Mount is a wiring handoff (`pub mod scheduler;` in `lib.rs`, the
//! constructor knobs, and the boot line calling
//! [`runner::Scheduler::spawn_sweeper`]); see this lane's `HANDOFFS.md`.

pub mod coordination;
pub mod dormancy;
pub mod membership;
pub mod replicas;
pub mod rollup;
pub mod rules;
pub mod runner;
pub mod usage_retention;

pub use coordination::{
    CoordinationMetrics, CoordinationTelemetry, NoopCoordinationTelemetry,
    OptionalCoordinationTelemetry, SingletonOutcome,
};
pub use dormancy::{DormancyOutcome, DormancyReport, DormancySweeper};
pub use membership::{
    DEFAULT_DEAD_AFTER, DEFAULT_DISCONNECT_GRACE, DEFAULT_HEARTBEAT, NodeMembership, ReapReport,
};
pub use rollup::{Rollup, RollupOutcome};
pub use rules::{
    LatestBuild, ScheduledAction, StopReason, TemplateSchedule, WorkspaceScheduleRow, plan,
};
pub use runner::{
    DEFAULT_BATCH, DEFAULT_TICK, DbWorkspaceActions, NoopTelemetry, SUBSYSTEM, Scheduler,
    SchedulerTelemetry, SweepOutcome, SweepReport, WorkspaceActions, missing_system_grants,
    system_actor,
};
pub use usage_retention::{
    UsagePingPurger, UsagePurgeOutcome, UsagePurgeReport, UsageRetentionMetrics,
};
