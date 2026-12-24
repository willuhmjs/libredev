//! Template cancel-policy enforcement for workspace-build cancellation.
//!
//! This module is the only consumer of `templates.allow_user_cancel_jobs`
//! (baseline column, default `true`): a template-authoring prohibition, not
//! an RBAC resource — it never grants anything and is never consulted by the
//! authorization engine. Two user-facing cancel surfaces share this module's
//! single truth table, and both call into it strictly before the one
//! provisioner mutation ([`super::cancel_provisioner_job`]) so a denial
//! performs no side effect whatsoever (no `canceled_at` stamp, no daemon
//! notification):
//!
//! * `POST/PATCH /builds/{buildId}/cancel` ([`super::BuildService::cancel_build`],
//!   spec 05 build state machine) layers the policy on top of its ceiling:
//!   1. the `workspace:update` credential scope (PAT scope / `libredev:all`);
//!   2. workspace visibility plus the RBAC `workspace` `Action::Update` grant
//!      (roles ∩ PAT resource scope, the workspace-owner floor, org membership,
//!      the deployment-owner site grant) — with the unchanged 404/403
//!      existence-hiding split;
//!   3. the terminal-job 409 guard and the `expect_status` conflict check.
//! * `POST|PATCH /provisioner-jobs/{job}/cancel`
//!   (`provisioners::jobs::cancel`) layers the same policy on top of a
//!   compound ceiling, all of which must pass before this module is
//!   consulted: (a) `provisioner_job` `Action::Read`/`Action::Update` RBAC
//!   inside the job's organization (the same 404-hides / 403-refuses split),
//!   with the credential's PAT scope and `resource:` allow-list already
//!   intersected by the `Authorizer`; (b) the terminal-job 409 guard; and
//!   (c) for `workspace_build` jobs only, the authoritative **parent
//!   workspace update ceiling** — the `workspace:update` credential literal
//!   (or `libredev:all`) plus the RBAC `workspace` `Action::Update` decision
//!   through the shared workspace funnel (roles ∩ credential scope ∩
//!   `resource:` allow-list ∩ owner floor), evaluated against the parent row
//!   resolved from the path-pinned job id and refused with the route's
//!   canonical generic `403` (Coder parity: its dbauthz `CancelProvisionerJob`
//!   likewise requires `update workspace` on the build's parent inside the
//!   same call). The flag is consulted there only for `workspace_build`
//!   jobs: `template_version_import` and `template_version_dry_run` — on
//!   this generic surface and on their dedicated `templates/control.rs`
//!   cancel routes — are a different policy family with no flag involved,
//!   and the generic route skips both the workspace ceiling and the policy
//!   read entirely for those kinds.
//!
//! # Truth table (step 4 / generic pre-mutation gate)
//!
//! Every row presupposes the surface's own ceiling already passed; the flag
//! can only ever deny further, never widen what the ceiling allowed.
//!
//! | job status     | `allow_user_cancel_jobs` | actor                            | verdict |
//! |----------------|--------------------------|----------------------------------|---------|
//! | pending        | not consulted (policy read skipped) | ceiling holder         | allow   |
//! | running        | `true`                   | ceiling holder                   | allow   |
//! | running        | `false`                  | owner-role user (`users` role `owner`)  | allow (override) |
//! | running        | `false`                  | workspace owner without the owner role  | 403 (Coder parity) |
//! | running        | `false`                  | everybody else (e.g. an org role holding `workspace` update, or a `provisioner_job` update grantee on the generic surface) | 403 |
//! | any reachable  | template row missing     | anyone                           | 503 — never defaulted |
//! | any reachable  | generic surface: `workspace_build` job with no resolvable build/workspace row | anyone | 503 — never defaulted |
//! | any reachable  | storage failure          | anyone                           | propagates as a storage error |
//!
//! Design notes (behaviorally referenced from Coder's
//! `verifyUserCanCancelWorkspaceBuilds` / dbauthz `CancelProvisionerJob`
//! (`UpdateProvisionerJobWithCancelByID`), independently written):
//!
//! * **Pending exception is deliberate, not incidental.** A pending job has
//!   no worker, no started provisioner step, and has touched no provider
//!   resources, so canceling it is non-destructive and the prohibition —
//!   which exists to stop users from aborting in-flight infrastructure
//!   changes — does not apply. The exception is checked first and skips the
//!   template row read entirely; it never applies to `running` (or any
//!   non-pending) status, which always goes through the flag. On the generic
//!   surface it short-circuits only the *flag* read, never a ceiling: both
//!   the `provisioner_job` ceiling and the parent `workspace` update ceiling
//!   must already have passed for a pending `workspace_build` job too. It
//!   applies on both surfaces so one policy core answers one way (recorded
//!   deviation from Coder, whose generic cancel path does not branch on
//!   pending — see `reports/workspace-cancel-policy-store-enforcement.md`
//!   and `reports/workspace-cancel-generic-ceiling.md`).
//! * **Override semantics (strict Coder parity).** Only deployment
//!   owner-role actors may override a `false` flag on a running job. Coder's
//!   API path and dbauthz layer both refuse the workspace's own owner without
//!   the owner role; an earlier revision of this lane widened the override to
//!   workspace ownership, and the joint review reverted that — `may_override`
//!   is exactly the owner-role predicate now. `is_workspace_owner` is kept
//!   solely as an honest log fact derived from authoritative rows.
//! * **Identity comes from rows, never callers.** On the generic surface the
//!   workspace, its owner, and the governing template resolve from
//!   `workspace_builds JOIN workspaces` keyed by the job id the path already
//!   pinned; the owner-role bit comes from the authenticated credential. The
//!   same resolved row also drives the parent `workspace` update ceiling
//!   (id, owner, organization, ACL columns), so neither the authorization
//!   target nor the policy verdict can be steered from the request.
//! * **Soft-deleted templates still govern.** The flag read deliberately
//!   omits the `deleted_at IS NULL` filter: a soft-deleted template's
//!   prohibition keeps protecting workspaces still running its builds,
//!   instead of silently reverting to the default-`true` behavior the audit
//!   flagged as masking.
//! * **Fail-closed honesty.** A missing template row (FK-impossible for a
//!   live workspace, but honest if data ever breaks) — or, on the generic
//!   surface, a `workspace_build` job whose build/workspace row cannot be
//!   resolved — is a `503 UNAVAILABLE` with nothing canceled, never a silent
//!   default to `true`.
//! * **Trusted internal paths stay untouched by construction.** System
//!   cancellation never routes through these two user-facing gates: the
//!   prebuilds pool-retirement path stamps `canceled_at` directly inside its
//!   own transaction (`prebuilds::store::delete_member_workspace_tx`), and
//!   the daemon plane's cooperative completion/reaping lives in
//!   `libredev-provisionerd`'s store behind daemon-key auth. The policy is a
//!   request-path gate on the two HTTP surfaces that can reach a
//!   workspace-build cancel, not a store trigger — so internal reaper/system
//!   behavior is preserved without a user-reachable bypass.

use sqlx::{PgPool, Row as _};
use uuid::Uuid;

use libredev_types::jobs::JobStatus;

use crate::authn::AuthContext;
use crate::authn::store::Role;
use crate::workspaces::store as ws_store;

/// The only `provisioner_job_type` label governed by the flag (and by the
/// generic surface's parent-workspace update ceiling). Anything else on the
/// generic cancel surface (import/dry-run queue kinds) belongs to a different
/// policy family and returns before any policy read.
pub(crate) const WORKSPACE_BUILD_JOB_TYPE: &str = "workspace_build";

/// Identity facts relevant to the cancel policy. Both facts come from
/// authoritative request state (the authenticated user record and the
/// workspace row resolved from build/workspace rows), never from the flag,
/// the request body, or any caller-supplied identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CancelActorFacts {
    /// The caller is the workspace's owner (`workspaces.owner_id`). Kept for
    /// honest logging only: workspace ownership is **not** an override
    /// (strict Coder parity — only the owner role may override a `false`).
    pub is_workspace_owner: bool,
    /// The caller holds the deployment owner role. This is the one override.
    pub has_owner_role: bool,
}

impl CancelActorFacts {
    /// Derives the facts from the request identity and the authoritative
    /// workspace row (the build surface's reloaded row, or the row the
    /// generic surface resolves from the job id).
    #[must_use]
    pub(crate) fn from_identity(
        user_id: Uuid,
        has_owner_role: bool,
        workspace_owner_id: Uuid,
    ) -> Self {
        Self {
            is_workspace_owner: user_id == workspace_owner_id,
            has_owner_role,
        }
    }

    fn may_override(self) -> bool {
        // Strict Coder parity: only owner-role actors override a `false`
        // flag; the workspace's own owner without the owner role is refused
        // on a running job (do not widen this without an approved deviation).
        self.has_owner_role
    }
}

/// Why a running-job cancellation passed the template-policy decision.
/// Carried for honest logging; a denial never produces a verdict, it is the
/// error branch of [`decide_running_job`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Decision {
    /// `templates.allow_user_cancel_jobs` is true: every caller who passed
    /// the ceiling may cancel.
    TemplateAllows,
    /// The flag is false but the caller holds the deployment owner role —
    /// the one override (workspace ownership alone does not qualify).
    OwnerOverride,
}

/// Pure policy core over the loaded flag. `None` means the template row
/// could not be read at all: fail closed as `UNAVAILABLE`, never treat a
/// missing row as the column default.
///
/// # Errors
///
/// `FORBIDDEN` when the flag is false and the actor holds no owner-role
/// override; `UNAVAILABLE` when the flag value is unknown (missing template
/// row).
pub(crate) fn decide_running_job(
    allow_user_cancel_jobs: Option<bool>,
    actor: CancelActorFacts,
) -> Result<Decision, libredev_common::Error> {
    match allow_user_cancel_jobs {
        Some(true) => Ok(Decision::TemplateAllows),
        Some(false) if actor.may_override() => Ok(Decision::OwnerOverride),
        Some(false) => Err(libredev_common::Error::forbidden(
            "The workspace template does not allow users to cancel running builds; \
             only an owner-role administrator may cancel it.",
        )),
        None => Err(libredev_common::Error::unavailable(
            "The workspace template could not be loaded, so its cancel policy is unknown; \
             the cancellation was not applied.",
        )),
    }
}

/// The focused flag read owned by the build lane: exactly the stored column,
/// keyed by the workspace's template id. Intentionally not filtered on
/// `deleted_at` (see the module docs) and intentionally separate from
/// `workspaces::store::fetch_template`, which carries the display/authz
/// projection rather than the cancellation policy.
///
/// # Errors
///
/// Propagates storage failures; `Ok(None)` only for a genuinely missing row.
async fn fetch_allow_user_cancel_jobs(
    pool: &PgPool,
    template_id: Uuid,
) -> Result<Option<bool>, libredev_common::Error> {
    let flag = sqlx::query_scalar("SELECT allow_user_cancel_jobs FROM templates WHERE id = $1")
        .bind(template_id)
        .fetch_optional(pool)
        .await
        .map_err(|error| {
            libredev_common::Error::from_source("load template cancel policy", Box::new(error))
        })?;
    Ok(flag)
}

/// Authoritative facts of the workspace behind a generic-surface
/// `workspace_build` job. `id`, `owner_id`, `organization_id`, and the ACL
/// columns drive the parent `workspace` update ceiling in
/// `provisioners::jobs::cancel` (the same resource shape the workspace
/// funnels build); `template_id` and `owner_id` drive the template policy.
#[derive(Debug, Clone)]
pub(crate) struct BuildWorkspaceFacts {
    pub(crate) id: Uuid,
    pub(crate) owner_id: Uuid,
    pub(crate) template_id: Uuid,
    pub(crate) organization_id: Uuid,
    pub(crate) user_acl: serde_json::Value,
    pub(crate) group_acl: serde_json::Value,
}

/// The generic surface's authoritative parent resolution: the workspace
/// (identity, owner, governing template, organization, ACL columns) whose
/// build the given provisioner job drives, keyed through
/// `workspace_builds.job_id`. `job_id` is the path-pinned id the
/// `provisioner_job` ceiling already authorized, so no caller-supplied
/// identity steers the lookup; in practice the enqueue lane writes exactly
/// one build row per job. Soft-deletion is deliberately not filtered: a
/// workspace mid-teardown still owns the row, its ceiling, and its policy.
///
/// An unresolvable row is a fail-closed `UNAVAILABLE`, canceling nothing:
/// the generic surface refuses to cancel a workspace build whose parent —
/// the row its update ceiling and governing policy both key on — is
/// unknown. It is never defaulted.
///
/// # Errors
///
/// Propagates storage failures; `UNAVAILABLE` when no build/workspace row
/// references the job.
pub(crate) async fn resolve_build_workspace(
    pool: &PgPool,
    job_id: Uuid,
) -> Result<BuildWorkspaceFacts, libredev_common::Error> {
    let row = sqlx::query(
        "SELECT w.id, w.owner_id, w.template_id, w.organization_id, \
                w.user_acl, w.group_acl \
         FROM workspace_builds b \
         JOIN workspaces w ON w.id = b.workspace_id \
         WHERE b.job_id = $1",
    )
    .bind(job_id)
    .fetch_optional(pool)
    .await
    .map_err(|error| {
        libredev_common::Error::from_source("load build job workspace", Box::new(error))
    })?
    .ok_or_else(|| {
        libredev_common::Error::unavailable(
            "The workspace build behind this job could not be loaded, so its cancel policy \
             is unknown; the cancellation was not applied.",
        )
    })?;
    Ok(BuildWorkspaceFacts {
        id: row.get("id"),
        owner_id: row.get("owner_id"),
        template_id: row.get("template_id"),
        organization_id: row.get("organization_id"),
        user_acl: row.get("user_acl"),
        group_acl: row.get("group_acl"),
    })
}

/// Enforce the template cancel policy for one already-authorized
/// cancellation request. Must run strictly before
/// [`super::cancel_provisioner_job`]: this function performs no mutation, so
/// a denial leaves the provisioner job completely untouched.
///
/// The `job_status` is the status the ceiling and the 409 guard just
/// validated as cancellable; anything other than `pending` (defensively
/// including future statuses) goes through the flag rather than slipping
/// through a `pending`-shaped hole.
///
/// # Errors
///
/// Propagates the flag-read failure, [`decide_running_job`]'s `FORBIDDEN` /
/// `UNAVAILABLE` outcomes, and storage failures.
pub(crate) async fn enforce_cancel_policy(
    pool: &PgPool,
    job_status: JobStatus,
    workspace: &ws_store::WorkspaceRow,
    auth: &AuthContext,
) -> Result<(), libredev_common::Error> {
    if job_status == JobStatus::Pending {
        // Explicit pending exception (module docs): no provider resources
        // have been touched, so the template prohibition does not apply and
        // the flag is not even read.
        return Ok(());
    }
    let actor = CancelActorFacts::from_identity(
        auth.user.id,
        auth.user.role == Role::Owner,
        workspace.owner_id,
    );
    let flag = fetch_allow_user_cancel_jobs(pool, workspace.template_id).await?;
    let decision = decide_running_job(flag, actor)?;
    tracing::debug!(
        workspace_id = %workspace.id,
        template_id = %workspace.template_id,
        actor = %auth.user.id,
        workspace_owner = actor.is_workspace_owner,
        ?decision,
        "workspace build cancel template-policy decision"
    );
    Ok(())
}

/// The generic `POST|PATCH /provisioner-jobs/{job}/cancel` template-policy
/// step: the same truth table as [`enforce_cancel_policy`], keyed by the
/// queue row instead of a build row. Must run after the surface's **whole**
/// ceiling — the `provisioner_job` read/update RBAC and terminal 409 guard,
/// the authoritative parent resolution ([`resolve_build_workspace`]), and
/// the parent `workspace` update ceiling (`provisioners::jobs::cancel`) —
/// and strictly before `cancel_provisioner_job`, so it can only further
/// restrict what the ceilings allowed and a denial performs zero provisioner
/// side effects.
///
/// The caller gates the call on the `workspace_build` kind (other queue
/// kinds are a different policy family and never reach this function,
/// unchanged behavior) and passes the `workspace` it resolved from the
/// path-pinned job id. The explicit pending exception fires only once both
/// ceilings passed — it exempts the *flag* read, never an authorization
/// ceiling.
///
/// # Errors
///
/// Propagates the flag read and [`decide_running_job`]'s `FORBIDDEN` /
/// `UNAVAILABLE` outcomes.
pub(crate) async fn enforce_provisioner_job_cancel_policy(
    pool: &PgPool,
    job_id: Uuid,
    job_status: JobStatus,
    workspace: &BuildWorkspaceFacts,
    caller_id: Uuid,
    has_owner_role: bool,
) -> Result<(), libredev_common::Error> {
    if job_status == JobStatus::Pending {
        // Same explicit pending exception as the build surface, reached only
        // after both generic ceilings passed.
        return Ok(());
    }
    let actor = CancelActorFacts::from_identity(caller_id, has_owner_role, workspace.owner_id);
    let flag = fetch_allow_user_cancel_jobs(pool, workspace.template_id).await?;
    let decision = decide_running_job(flag, actor)?;
    tracing::debug!(
        job_id = %job_id,
        workspace_id = %workspace.id,
        template_id = %workspace.template_id,
        actor = %caller_id,
        workspace_owner = actor.is_workspace_owner,
        ?decision,
        "provisioner job cancel template-policy decision"
    );
    Ok(())
}

#[cfg(test)]
mod cancel_policy_tests {
    use super::*;

    const OWNER: Uuid = Uuid::from_u128(1);
    const OTHER: Uuid = Uuid::from_u128(2);

    fn facts(user: Uuid, owner_role: bool) -> CancelActorFacts {
        CancelActorFacts::from_identity(user, owner_role, OWNER)
    }

    #[test]
    fn flag_true_allows_any_ceiling_holder() {
        // The flag only lifts the prohibition for callers the ceiling
        // already passed; the decision never depends on identity here.
        for actor in [facts(OWNER, false), facts(OTHER, false), facts(OTHER, true)] {
            assert_eq!(
                decide_running_job(Some(true), actor).expect("flag true allows"),
                Decision::TemplateAllows
            );
        }
    }

    #[test]
    fn flag_false_denies_non_owner_without_override_as_forbidden() {
        let error = decide_running_job(Some(false), facts(OTHER, false))
            .expect_err("an org member holding workspace update is still a user");
        assert!(
            matches!(error, libredev_common::Error::Forbidden { .. }),
            "expected a 403, got {error:?}"
        );
    }

    #[test]
    fn flag_false_denies_the_workspace_owner_without_the_owner_role() {
        // Coder parity (joint-review decision): the prohibition protects the
        // running build from every user, including the person whose workspace
        // is building; only the owner role overrides.
        let error = decide_running_job(Some(false), facts(OWNER, false))
            .expect_err("workspace ownership alone is not an override");
        assert!(
            matches!(error, libredev_common::Error::Forbidden { .. }),
            "expected a 403, got {error:?}"
        );
    }

    #[test]
    fn flag_false_allows_an_owner_role_user_who_is_not_the_workspace_owner() {
        assert_eq!(
            decide_running_job(Some(false), facts(OTHER, true)).expect("owner-role override"),
            Decision::OwnerOverride
        );
    }

    #[test]
    fn flag_false_allows_an_owner_role_user_who_is_also_the_workspace_owner() {
        // The override is the role, not ownership: the owner-role workspace
        // owner passes on the role alone.
        assert_eq!(
            decide_running_job(Some(false), facts(OWNER, true)).expect("owner-role override"),
            Decision::OwnerOverride
        );
    }

    #[test]
    fn missing_template_row_fails_closed_rather_than_defaulting_true() {
        // Honesty: an unreadable policy is never silently treated as the
        // column default, not even for the owner-role admin.
        for actor in [facts(OWNER, false), facts(OTHER, true)] {
            let error = decide_running_job(None, actor)
                .expect_err("an unknown policy must not cancel anything");
            assert!(
                matches!(error, libredev_common::Error::Unavailable { .. }),
                "expected a 503, got {error:?}"
            );
        }
    }

    #[test]
    fn override_fact_is_the_owner_role_alone() {
        // The predicate is exactly `has_owner_role`: neither workspace
        // ownership alone nor any other identity fact flips it, and the
        // role flips it regardless of ownership.
        assert!(!CancelActorFacts::from_identity(OWNER, false, OWNER).may_override());
        assert!(CancelActorFacts::from_identity(OTHER, true, OWNER).may_override());
        assert!(CancelActorFacts::from_identity(OWNER, true, OWNER).may_override());
        assert!(!CancelActorFacts::from_identity(OTHER, false, OWNER).may_override());
    }

    #[test]
    fn workspace_owner_fact_is_derived_not_asserted() {
        // The logged ownership fact derives from the authoritative owner id
        // and the authenticated user, mirroring how the generic surface
        // resolves it from `workspaces.owner_id`.
        assert!(CancelActorFacts::from_identity(OWNER, false, OWNER).is_workspace_owner);
        assert!(!CancelActorFacts::from_identity(OTHER, true, OWNER).is_workspace_owner);
    }
}
