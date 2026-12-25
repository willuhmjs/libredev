//! Workspace control-plane API (spec 02 route catalog, spec 05 lifecycle).
//!
//! Routes: create (`POST /workspaces`, which atomically enqueues the
//! `build_number=1` start build), delegated create
//! (`POST /users/{user}/workspaces`, same flow with the path user as owner
//! and the caller as initiator; see [`create_workspace_for_user`]), owner
//! discovery (`GET /templates/{template}/available-owners`, organization
//! scoped via the optional `organization` query parameter), list
//! (`GET /workspaces`, a spec-16 cursor `Page` envelope with
//! `limit`/`after`/`owner`/`name` filters) and get with
//! the latest build joined, and delete (which enqueues a stop-then-delete
//! flow: a delete build, or an immediate orphan delete). Starting/stopping
//! builds is mounted by [`crate::builds`].
//!
//! Services are plain structs built from the request state; with no database
//! attached they answer the crate's honest 503 shape. Handlers authenticate
//! through [`AuthContext`] (mounted as a request extension by the API router)
//! and authorize with token scopes plus action-specific RBAC. Workspace owner,
//! organization, role grants, and user/group ACL facts determine visibility;
//! organization membership alone grants no access to another user's workspace.

pub mod autostart_preflight;
pub mod dormant;
pub(crate) mod deadline;
pub mod external_agent;
pub mod schedule_policy;
pub mod scheduling;
pub mod sharing;
pub mod store;
pub mod usage;

use std::collections::HashMap;
use std::sync::Arc;

use axum::Json;
use axum::Router;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::routing::{get, post, put};
use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::json;
use sqlx::PgPool;
use uuid::Uuid;

use libredev_crypto::envelope::Keyring;
use libredev_types::Page;
use libredev_types::builds::{Transition, WorkspaceStatus};
use libredev_types::common::UserRef;
use libredev_types::jobs::JobStatus;
use libredev_types::templates::BuildParameter;
use libredev_types::workspaces::{
    AutomaticUpdates, AvailableWorkspaceOwners, CreateWorkspaceRequest, SharedActorType,
    SharedWorkspaceActor, WorkspaceHealth,
};

use crate::authn::AuthContext;
use crate::authn::store::Role;
use crate::authorization::{
    Acl, Action, Authz, Grant, Level, ResolvedActor, Resource, evaluate, resources,
};
use crate::builds::BuildView;
use crate::builds::store as build_store;
use crate::{ApiError, AppState};

use store::{VersionRow, WorkspaceRow};

/// Pure status derivation over the spec 05 transition/job-status table. The
/// workspace status is never stored.
#[must_use]
pub fn convert_workspace_status(status: JobStatus, transition: Transition) -> WorkspaceStatus {
    match status {
        JobStatus::Pending => WorkspaceStatus::Pending,
        JobStatus::Running => match transition {
            Transition::Start => WorkspaceStatus::Starting,
            Transition::Stop => WorkspaceStatus::Stopping,
            Transition::Delete => WorkspaceStatus::Deleting,
            Transition::Unknown => WorkspaceStatus::Failed,
        },
        JobStatus::Succeeded => match transition {
            Transition::Start => WorkspaceStatus::Running,
            Transition::Stop => WorkspaceStatus::Stopped,
            Transition::Delete => WorkspaceStatus::Deleted,
            Transition::Unknown => WorkspaceStatus::Failed,
        },
        JobStatus::Failed | JobStatus::Unknown => WorkspaceStatus::Failed,
        JobStatus::Canceling => WorkspaceStatus::Canceling,
        JobStatus::Canceled => WorkspaceStatus::Canceled,
    }
}

/// Wire view of a workspace with its latest build and derived status (subset
/// of spec 16 `Workspace`: health and shared-with remain deferred; outdated,
/// automatic-updates, favorite, and the schedule fields are served here).
#[derive(Debug, Clone, Serialize)]
pub struct WorkspaceView {
    pub id: Uuid,
    pub name: String,
    pub organization_id: Uuid,
    pub owner: UserRef,
    pub template_id: Uuid,
    pub template_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub autostart_schedule: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ttl_ms: Option<i64>,
    pub last_used_at: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_start_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dormant_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deleting_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    /// True while this is an unclaimed prebuild pool member.
    pub is_prebuild: bool,
    /// Favorite flag visible only to the workspace owner. The stored flag is
    /// workspace-global, so other viewers must never receive its value.
    pub favorite: bool,
    /// The workspace's automatic-updates policy as the spec-16 wire enum.
    pub automatic_updates: AutomaticUpdates,
    /// True when updates (manual pins or automatic upgrades) are locked.
    pub lock_updates: bool,
    /// Caller-specific Update grant, included on authorized read projections.
    /// Internal mutation responses leave it absent rather than guessing.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub can_update: Option<bool>,
    /// True when the latest build ran on a version other than the template's
    /// current active version. Honest: a template without an active version
    /// can never be behind, so this stays `false` rather than guessing.
    pub outdated: bool,
    /// The template's current active version, the target an authorized Update
    /// start rides. Absent when the template has no active version.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub template_active_version_id: Option<Uuid>,
    pub status: WorkspaceStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latest_build: Option<BuildView>,
    /// Rollup of the latest build's top-level agents (Coder
    /// `WorkspaceHealth`): computed from the same resources fan-out that
    /// rides the view, so reads cost no extra queries.
    pub health: WorkspaceHealth,
    /// User/group ACL principals this workspace is shared with, resolved
    /// from the row's `user_acl`/`group_acl` documents. The owner is never
    /// listed (ownership is implicit). Canonical reads populate this;
    /// mutation replies embed the empty list when the row carried no grants.
    pub shared_with: Vec<SharedWorkspaceActor>,
}

/// Coder-parity health rollup (`coderd.convertWorkspace`): only top-level
/// agents in `ready`/`starting` lifecycle can fail the workspace — stopped
/// or created agents are simply not up yet, and sub-agents (devcontainer
/// children) report through their parent.
#[must_use]
pub fn workspace_health(latest: Option<&BuildView>) -> WorkspaceHealth {
    use libredev_types::agents::AgentLifecycle;
    let failing_agents = latest.map_or_else(Vec::new, |build| {
        build
            .resources
            .iter()
            .flat_map(|resource| resource.agents.iter())
            .filter(|agent| {
                agent.parent_id.is_none()
                    && matches!(
                        agent.lifecycle_state,
                        AgentLifecycle::Ready | AgentLifecycle::Starting
                    )
                    && !agent.health.healthy
            })
            .map(|agent| agent.id)
            .collect()
    });
    WorkspaceHealth {
        healthy: failing_agents.is_empty(),
        failing_agents,
    }
}

/// Resolves every row's `user_acl`/`group_acl` entries into shared actors
/// with one `acl::principal_names` round-trip, so list reads stay O(1)
/// queries. Entries naming the workspace owner are dropped: the sharing
/// surface never lists the owner. Unknown (deleted) principals keep the
/// same `deleted-<id-prefix>` placeholder `render_grants` uses.
async fn shared_with_map(
    pool: &PgPool,
    rows: &[WorkspaceRow],
) -> Result<HashMap<Uuid, Vec<SharedWorkspaceActor>>, libredev_common::Error> {
    let grants: Vec<(Uuid, crate::acl::PrincipalKind, Uuid, Vec<String>)> = rows
        .iter()
        .flat_map(|row| {
            crate::acl::grants_from_columns(&row.user_acl, &row.group_acl)
                .into_iter()
                .filter(move |(_, principal, _)| *principal != row.owner_id)
                .map(move |(kind, principal, actions)| (row.id, kind, principal, actions))
        })
        .collect();
    if grants.is_empty() {
        return Ok(HashMap::new());
    }
    let users: Vec<Uuid> = unique_ids(&grants, crate::acl::PrincipalKind::User);
    let groups: Vec<Uuid> = unique_ids(&grants, crate::acl::PrincipalKind::Group);
    let names = crate::acl::principal_names(pool, &users, &groups)
        .await
        .map_err(|error| error.error)?;
    let mut by_workspace: HashMap<Uuid, Vec<SharedWorkspaceActor>> = HashMap::new();
    for (workspace_id, kind, principal, actions) in grants {
        let name = names
            .get(&principal)
            .map(|(name, _)| name.clone())
            .unwrap_or_else(|| format!("deleted-{}", &principal.to_string()[..8]));
        by_workspace
            .entry(workspace_id)
            .or_default()
            .push(SharedWorkspaceActor {
                id: principal,
                actor_type: match kind {
                    crate::acl::PrincipalKind::User => SharedActorType::User,
                    crate::acl::PrincipalKind::Group => SharedActorType::Group,
                },
                name,
                roles: actions,
            });
    }
    Ok(by_workspace)
}

fn unique_ids(
    grants: &[(Uuid, crate::acl::PrincipalKind, Uuid, Vec<String>)],
    kind: crate::acl::PrincipalKind,
) -> Vec<Uuid> {
    let mut ids: Vec<Uuid> = grants
        .iter()
        .filter(|(_, grant_kind, ..)| *grant_kind == kind)
        .map(|(_, _, principal, _)| *principal)
        .collect();
    ids.sort_unstable();
    ids.dedup();
    ids
}

/// Maps the stored `workspace_update_policy` value onto the spec-16 wire
/// enum (`automatic` reads `always`, anything else `never`).
#[must_use]
pub fn automatic_updates_for_policy(policy: &str) -> AutomaticUpdates {
    if policy == "automatic" {
        AutomaticUpdates::Always
    } else {
        AutomaticUpdates::Never
    }
}

fn workspace_view(
    row: WorkspaceRow,
    latest: Option<BuildView>,
    requester_id: Uuid,
) -> WorkspaceView {
    let status = latest.as_ref().map_or(WorkspaceStatus::Pending, |build| {
        convert_workspace_status(build.job.status, build.transition)
    });
    let outdated = match (row.template_active_version_id, latest.as_ref()) {
        (Some(active), Some(build)) => build.template_version_id != active,
        _ => false,
    };
    WorkspaceView {
        id: row.id,
        name: row.name,
        organization_id: row.organization_id,
        owner: UserRef {
            id: row.owner_id,
            username: row.owner_username,
            name: row.owner_name,
            avatar_url: row.owner_avatar_url,
        },
        template_id: row.template_id,
        template_name: row.template_name,
        autostart_schedule: row.autostart_cron,
        ttl_ms: row.auto_stop_ttl_ms,
        last_used_at: row.last_used_at,
        next_start_at: row.next_start_at,
        dormant_at: row.dormant_at,
        deleting_at: row.deleting_at,
        created_at: row.created_at,
        updated_at: row.updated_at,
        is_prebuild: row.is_prebuild,
        favorite: row.owner_id == requester_id && row.favorite,
        automatic_updates: automatic_updates_for_policy(&row.update_policy),
        lock_updates: row.lock_updates,
        can_update: None,
        outdated,
        template_active_version_id: row.template_active_version_id,
        status,
        shared_with: Vec::new(),
        health: workspace_health(latest.as_ref()),
        latest_build: latest,
    }
}

/// Validates the workspace name against `^[a-z][a-z0-9-]{0,63}$`, the shape
/// the `(owner_id, lower(name))` unique index assumes.
pub(crate) fn validate_workspace_name(name: &str) -> Result<(), libredev_common::Error> {
    let valid = !name.is_empty()
        && name.len() <= 64
        && name.starts_with(|c: char| c.is_ascii_lowercase())
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
    if valid {
        Ok(())
    } else {
        Err(libredev_common::Error::validation(
            "Workspace name must start with a lowercase letter and contain only \
             lowercase letters, digits, and dashes (max 64 characters).",
        )
        .with_validation("name", "invalid workspace name"))
    }
}

fn create_ttl_validation(detail: &'static str) -> libredev_common::Error {
    libredev_common::Error::validation("Invalid workspace scheduling document.")
        .with_validation("ttl_ms", detail)
}

/// Validate and normalize an explicit create TTL exactly like a scheduling
/// update. Create's `Option<i64>` deliberately has different merge semantics:
/// both an absent and a null TTL return `None` so the owner's defaults (and
/// then the template default) remain inheritable rather than becoming zero.
fn validate_create_ttl(
    ttl_ms: Option<i64>,
) -> Result<Option<i64>, libredev_common::Error> {
    let Some(ttl) = ttl_ms else {
        return Ok(None);
    };
    if ttl < 0 {
        return Err(create_ttl_validation("must not be negative"));
    }
    if ttl == 0 {
        return Ok(Some(0));
    }
    let truncated = ttl / scheduling::MIN_TTL_MS * scheduling::MIN_TTL_MS;
    if truncated < scheduling::MIN_TTL_MS {
        return Err(create_ttl_validation("must be at least one minute"));
    }
    if truncated > scheduling::MAX_TTL_MS {
        return Err(create_ttl_validation("must not exceed 30 days"));
    }
    Ok(Some(truncated))
}

fn validate_create_request_inner(
    request: &CreateWorkspaceRequest,
) -> Result<Option<i64>, libredev_common::Error> {
    validate_workspace_name(&request.name)?;
    validate_create_ttl(request.ttl_ms)
}

/// Validates the create-request shape (name pattern, TTL bounds) before any
/// storage access, so callers get deterministic 400s even on an unwired
/// server. Presets are accepted (R4.1): a create naming a preset first
/// attempts a prebuild claim and cold-builds the preset's defaults
/// otherwise.
///
/// # Errors
///
/// Returns a validation error describing the first offending field.
pub fn validate_create_request(
    request: &CreateWorkspaceRequest,
) -> Result<(), libredev_common::Error> {
    validate_create_request_inner(request).map(|_| ())
}

/// The workspace control surface. Cheap to clone; handlers construct it from
/// [`AppState`] per request.
#[derive(Clone)]
pub struct WorkspaceService {
    pool: PgPool,
    access_url: Arc<str>,
    parameter_keyring: Option<Arc<Keyring>>,
    audit: Option<Arc<crate::audit::AuditRecorder>>,
    /// `agent.disconnect_grace`: the silent-loss window the embedded
    /// latest-build resources fan-out applies (`builds::store`).
    disconnect_grace: std::time::Duration,
}

impl WorkspaceService {
    #[must_use]
    pub fn new(pool: PgPool, access_url: impl Into<String>) -> Self {
        Self {
            pool,
            access_url: Arc::from(access_url.into()),
            parameter_keyring: None,
            audit: None,
            disconnect_grace: libredev_config::AgentConfig::default().disconnect_grace,
        }
    }

    /// Override the connection grace used by the agent status projection
    /// of embedded build resources.
    #[must_use]
    pub fn with_disconnect_grace(mut self, disconnect_grace: std::time::Duration) -> Self {
        self.disconnect_grace = disconnect_grace;
        self
    }

    /// Supply the deployment envelope keyring for sensitive build inputs.
    #[must_use]
    pub fn with_parameter_keyring(mut self, keyring: Arc<Keyring>) -> Self {
        self.parameter_keyring = Some(keyring);
        self
    }

    /// Supply the audit recorder so create/delete mutations record their
    /// audit row (and queued export) inside the mutation transaction.
    #[must_use]
    pub fn with_audit(mut self, audit: Arc<crate::audit::AuditRecorder>) -> Self {
        self.audit = Some(audit);
        self
    }

    /// Builds the service from the shared state; answers 503 when the server
    /// is running without a database.
    ///
    /// # Errors
    ///
    /// Returns `UNAVAILABLE` when no pool is attached.
    pub fn from_state(state: &AppState) -> Result<Self, ApiError> {
        let Some(pool) = state.db.clone() else {
            return Err(ApiError::from(libredev_common::Error::unavailable(
                "The workspace API requires a database connection.",
            )));
        };
        let access_url = state
            .config
            .access_url
            .as_ref()
            .map_or_else(String::new, std::string::ToString::to_string);
        let service = Self::new(pool, access_url)
            .with_disconnect_grace(state.config.agent.disconnect_grace);
        let service = match state.secrets.as_ref() {
            Some(secrets) => service.with_parameter_keyring(secrets.keyring()),
            None => service,
        };
        Ok(service.with_audit(Arc::clone(&state.audit)))
    }

    /// `POST /workspaces`: validates, inserts the workspace, and enqueues the
    /// first start build in the same transaction (spec 05 create path). The
    /// caller is both initiator and owner.
    ///
    /// # Errors
    ///
    /// Propagates validation (400), not-found (404), forbidden (403),
    /// conflict (409), and storage (500) failures.
    pub async fn create(
        &self,
        auth: &AuthContext,
        request: CreateWorkspaceRequest,
    ) -> Result<WorkspaceView, libredev_common::Error> {
        self.create_inner(auth, None, request).await
    }

    /// `POST /users/{user}/workspaces`: the delegated create path. The row,
    /// quota, membership facts, and notifications key off `owner_id` (the
    /// target user); the initiator columns, audit actor, and build trigger
    /// stay with the authenticated caller. Unlike [`Self::create`], a
    /// delegated create requires an explicit RBAC grant: `create` on
    /// `workspace` in the template's organization pinned to the target
    /// owner, so only site owners, org-role/delegated holders, and PATs
    /// whose ceilings cover both the organization and the workspace answer
    /// yes.
    ///
    /// # Errors
    ///
    /// Same envelope as [`Self::create`], plus 403 when the caller lacks
    /// the delegated-create grant.
    pub(crate) async fn create_as(
        &self,
        auth: &AuthContext,
        authz: &crate::authorization::Authorizer,
        request: CreateWorkspaceRequest,
        owner_id: Uuid,
    ) -> Result<WorkspaceView, libredev_common::Error> {
        self.create_inner(auth, Some((owner_id, authz)), request)
            .await
    }

    async fn create_inner(
        &self,
        auth: &AuthContext,
        delegated: Option<(Uuid, &crate::authorization::Authorizer)>,
        request: CreateWorkspaceRequest,
    ) -> Result<WorkspaceView, libredev_common::Error> {
        let requested_ttl_ms = validate_create_request_inner(&request)?;
        auth.require_scope("workspace:create")
            .map_err(|error| error.error)?;
        // `owner_id` is who the workspace belongs to from the first
        // statement on; `auth.user.id` is who is creating it. For
        // self-service creates they are the same user and every gate below
        // behaves exactly as it did before delegation existed.
        let owner_id = delegated.map_or(auth.user.id, |(owner, _)| owner);

        let template = store::fetch_template(&self.pool, request.template_id)
            .await?
            .ok_or_else(libredev_common::Error::not_found)?;
        if auth.user.role != Role::Owner
            && !store::is_org_member(&self.pool, auth.user.id, template.organization_id).await?
        {
            // Do not disclose templates outside the caller's organization.
            return Err(libredev_common::Error::not_found());
        }
        if let Some((owner_id, authz)) = delegated {
            // The target must be able to host the workspace: an active
            // member of the template's organization (activation was checked
            // by the route; membership is decisive here). A target outside
            // the organization answers the same 404 as a foreign template,
            // so the endpoint discloses no memberships.
            if !store::is_org_member(&self.pool, owner_id, template.organization_id).await? {
                return Err(libredev_common::Error::not_found());
            }
            // Delegation is the one create shape the engine must vouch for:
            // `create` on `workspace` in the target organization pinned to
            // the target owner. No row id exists yet, so a PAT's resource
            // ceiling answers against the organization; the member-level
            // ACL cannot fire because the workspace will not belong to the
            // initiator, which is exactly the point.
            authz
                .require(
                    crate::authorization::Action::Create,
                    &crate::authorization::Resource::new(
                        crate::authorization::resources::WORKSPACE,
                    )
                    .with_owner(owner_id)
                    .in_org(template.organization_id),
                )
                .map_err(|error| error.error)?;
        }

        // Deprecated templates refuse NEW workspaces. This gate fronts every
        // create entry path — direct `POST /workspaces`, the inline preset
        // claim below (it runs after this point), and the dedicated
        // `POST /workspaces/claim-prebuild` endpoint (warm claim or cold
        // fallback alike). Existing workspaces built from the template stay
        // fully operational: start/stop/update paths never consult it.
        check_template_not_deprecated(&template)?;

        authorize_template_version_pin(&self.pool, auth, &template, request.template_version_id)
            .await?;
        let version = self
            .resolve_version(request.template_version_id, &template)
            .await?;
        let (_, tags) = self.import_gate(&version).await?;

        if store::workspace_name_taken(&self.pool, owner_id, &request.name).await? {
            return Err(libredev_common::Error::conflict(
                "A workspace with this name already exists.",
            )
            .with_validation("name", "already taken"));
        }

        // Decision F4: a named preset must belong to the version being built,
        // or the workspace row would persist a dangling `preset_id` and the
        // cold build below would silently drop the user's selection. The pins
        // are the preset's declared parameter defaults for the cold path.
        let preset_parameters: Vec<(String, String)> = match request.preset_id {
            Some(preset_id) => {
                let owner_version: Option<Uuid> = sqlx::query_scalar(
                    "SELECT template_version_id FROM template_presets WHERE id = $1",
                )
                .bind(preset_id)
                .fetch_optional(&self.pool)
                .await
                .map_err(|error| {
                    libredev_common::Error::from_source("load preset version", Box::new(error))
                })?;
                if owner_version != Some(version.id) {
                    return Err(libredev_common::Error::validation(
                        "preset_id does not name a preset of the built template version.",
                    )
                    .with_validation("preset_id", "unknown preset"));
                }
                crate::prebuilds::store::preset_parameters(&self.pool, preset_id).await?
            }
            None => Vec::new(),
        };

        // R4.1 prebuild claim insertion point: a create naming a preset
        // first looks for a matching warm member. A successful claim
        // rewrote an existing member into the OWNER's workspace (one
        // transaction: ownership, quota, claim build), so return that
        // workspace instead of creating one. Every mismatch or miss answers
        // `Ok(None)` and falls through to the cold create below. A
        // delegated claim rewrites onto the target owner while the claim
        // build and audit keep the initiating caller.
        if let Some(preset_id) = request.preset_id {
            let claim_request = crate::prebuilds::claim::ClaimRequest {
                template_id: template.id,
                preset_id: Some(preset_id),
                name: request.name.clone(),
                parameters: &request.parameters,
                variable_values: request.variable_values.as_ref(),
                secrets: &request.secrets,
            };
            let claimed = crate::prebuilds::claim::try_claim(
                &self.pool,
                &self.access_url,
                owner_id,
                auth.user.id,
                &auth.user.username,
                auth.user.role == Role::Owner,
                &claim_request,
                self.parameter_keyring.clone(),
                self.audit.clone(),
            )
            .await?;
            if let crate::prebuilds::claim::Claimed::Yes(outcome) = claimed {
                tracing::info!(
                    workspace_id = %outcome.workspace_id,
                    owner_id = %owner_id,
                    initiator_id = %auth.user.id,
                    "workspace create claimed a prebuild member"
                );
                crate::notify::record(
                    &self.pool,
                    crate::notify::NotifyEvent::WorkspaceCreated {
                        user_id: owner_id,
                        workspace_id: outcome.workspace_id,
                        workspace_name: &outcome.workspace_name,
                        template_name: &template.name,
                    },
                )
                .await;
                return self.view(outcome.workspace_id, auth.user.id).await;
            }
        }

        let workspace_id = Uuid::now_v7();
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|error| libredev_common::Error::from_source("begin", Box::new(error)))?;
        // Apply the owner's saved defaults only when the create request did not
        // specify a value. Explicit empty autostart and zero TTL remain
        // meaningful overrides; template policy flags are respected for both
        // explicit values and inherited defaults. On a delegated create the
        // OWNER's defaults apply, not the initiating caller's: the schedule
        // governs the owner's workspace.
        let defaults = schedule_policy::get_user_default_schedule_tx(&mut tx, owner_id).await?;
        let template_schedule = schedule_policy::template_policy_tx(&mut tx, template.id).await?;
        let requested_autostart = request.autostart_schedule.as_deref();
        if requested_autostart.is_some_and(|raw| !raw.trim().is_empty())
            && !template.allow_user_autostart
        {
            return Err(libredev_common::Error::validation(
                "autostart is not allowed for workspaces using this template",
            )
            .with_validation(
                "autostart_schedule",
                "autostart is not allowed for workspaces using this template",
            ));
        }
        let autostart = match requested_autostart {
            Some(raw) if raw.trim().is_empty() => None,
            Some(raw) => Some(schedule_policy::normalize_autostart_cron(raw)?),
            None if template.allow_user_autostart && !defaults.autostart_schedule.is_empty() => {
                Some(schedule_policy::normalize_autostart_cron(
                    &defaults.autostart_schedule,
                )?)
            }
            None => None,
        };
        if requested_ttl_ms.is_some() && !template.allow_user_autostop {
            return Err(libredev_common::Error::validation(
                "custom autostop is not allowed for workspaces using this template",
            )
            .with_validation(
                "ttl_ms",
                "custom autostop is not allowed for workspaces using this template",
            ));
        }
        let ttl_ms = match requested_ttl_ms {
            Some(value) => Some(value),
            None if template.allow_user_autostop => defaults.ttl_ms,
            None => None,
        };
        let next_start_at = match autostart.as_deref() {
            Some(cron) => schedule_policy::next_start_after(
                cron,
                Utc::now(),
                template_schedule.autostart_block_days,
            )
            .ok(),
            None => None,
        };
        store::insert_workspace_tx(
            &mut tx,
            workspace_id,
            template.organization_id,
            owner_id,
            template.id,
            &request.name,
            autostart.as_deref(),
            next_start_at,
            ttl_ms,
            request.preset_id,
        )
        .await?;
        // The create path's first start build is credit-quota-governed like
        // any other start. The workspace row this transaction just inserted
        // is its first lock, so the workspace-then-quota order holds. The
        // subject derives from that row, so a delegated create charges the
        // TARGET owner's quota, never the initiator's.
        let quota_reservation =
            crate::quotas::enforce::enforce_start_tx(&mut tx, workspace_id, &request.name).await?;
        // Cold-build overlay (decision F4): the preset's declared defaults
        // fill in every parameter the request left unspecified; explicit
        // request values always win.
        let mut effective_parameters = request.parameters.clone();
        for (name, value) in &preset_parameters {
            if !effective_parameters.iter().any(|p| &p.name == name) {
                effective_parameters.push(BuildParameter {
                    name: name.clone(),
                    value: value.clone(),
                });
            }
        }
        let enqueued = crate::builds::enqueue::enqueue_build_tx_with_options(
            &mut tx,
            &crate::builds::enqueue::NewBuild {
                workspace_id,
                workspace_name: &request.name,
                organization_id: template.organization_id,
                // The build's initiator is always the authenticated caller,
                // including on a delegated create: the owner did not press
                // the button, and build attribution follows the button.
                initiator_id: auth.user.id,
                initiator_name: &auth.user.username,
                build_number: 1,
                transition: Transition::Start,
                reason: libredev_types::builds::BuildReason::Initiator,
                template_id: template.id,
                template_name: &template.name,
                template_version_id: version.id,
                provisioner: &template.provisioner,
                tags,
                prior_state: Vec::new(),
                parameters: &effective_parameters,
                access_url: &self.access_url,
                complete_now: false,
                // First build: the request's secrets are the build's full
                // secret set; there is nothing to carry forward.
                secrets: &request.secrets,
                carry_secrets: false,
            },
            self.parameter_keyring.clone(),
            request.variable_values.as_ref(),
        )
        .await?;
        // The create path's first build is a start. None preserves an unknown
        // cost as NULL; Some(0) is a known zero-cost reservation.
        crate::quotas::enforce::stamp_reservation_tx(&mut tx, enqueued.build_id, quota_reservation)
            .await?;
        // The workspace creation trail commits with the workspace and its
        // first build: no crash window between the rows and the record that
        // created them (and, with an export outbox, the export queues too).
        if let Some(recorder) = &self.audit {
            // The actor column carries the initiator (who pressed the
            // button); a delegated create additionally names the owner in
            // the payload so the trail answers "who got it" as well.
            let mut additional = json!({ "build_id": enqueued.build_id });
            if delegated.is_some() {
                additional["owner_id"] = json!(owner_id);
            }
            let event = crate::audit::AuditEvent::background(
                crate::audit::AuditAction::Create,
                crate::audit::AuditResource::new(
                    crate::audit::AuditResourceType::Workspace,
                    workspace_id.to_string(),
                )
                .with_target(request.name.clone()),
            )
            .with_organization(template.organization_id)
            .with_actor_id(auth.user.id)
            .with_optional_diff(
                None,
                Some(&json!({
                    "name": request.name,
                    "template_id": template.id,
                    "template_name": template.name,
                })),
            )
            .with_additional(additional);
            recorder
                .record_tx_or_record(&mut tx, &event)
                .await
                .map_err(|error| {
                    libredev_common::Error::from_source("workspace create audit", Box::new(error))
                })?;
        }
        tx.commit()
            .await
            .map_err(|error| libredev_common::Error::from_source("commit", Box::new(error)))?;
        tracing::info!(
            workspace_id = %workspace_id,
            build_id = %enqueued.build_id,
            job_id = %enqueued.job_id,
            owner_id = %owner_id,
            initiator_id = %auth.user.id,
            "workspace created with first start build"
        );
        // The notification goes to the OWNER of the workspace: on a
        // delegated create that is the target user, not the caller who
        // triggered the create.
        crate::notify::record(
            &self.pool,
            crate::notify::NotifyEvent::WorkspaceCreated {
                user_id: owner_id,
                workspace_id,
                workspace_name: &request.name,
                template_name: &template.name,
            },
        )
        .await;
        self.view(workspace_id, auth.user.id).await
    }

    /// Resolves the version to build from: the explicit request version (must
    /// belong to the template), else the template's active version.
    async fn resolve_version(
        &self,
        requested: Option<Uuid>,
        template: &store::TemplateRow,
    ) -> Result<VersionRow, libredev_common::Error> {
        if let Some(version_id) = requested {
            let version = store::fetch_version(&self.pool, version_id)
                .await?
                .filter(|version| version.template_id == Some(template.id))
                .ok_or_else(|| {
                    libredev_common::Error::validation("Template version not found.")
                        .with_validation("template_version_id", "not found for this template")
                })?;
            Ok(version)
        } else {
            let active = template.active_version_id.ok_or_else(|| {
                libredev_common::Error::validation(
                    "Template has no active version; pass template_version_id.",
                )
                .with_validation("template_version_id", "template has no active version")
            })?;
            store::fetch_version(&self.pool, active)
                .await?
                .ok_or_else(libredev_common::Error::not_found)
        }
    }

    /// Spec 05 create preflight: the version's import job must already have
    /// succeeded. Also returns the tagset to copy onto the build job.
    async fn import_gate(
        &self,
        version: &VersionRow,
    ) -> Result<(String, serde_json::Value), libredev_common::Error> {
        let (status, tags) = store::import_job_state(&self.pool, version.import_job_id)
            .await?
            .unwrap_or_else(|| ("unknown".to_owned(), json!({})));
        if status != "succeeded" {
            return Err(libredev_common::Error::conflict(format!(
                "Template version {} is not ready (import job status: {status}).",
                version.name
            ))
            .with_validation("template_version_id", "import job is not finished"));
        }
        let tags = match tags {
            serde_json::Value::Object(_) => tags,
            _ => json!({}),
        };
        Ok((status, tags))
    }

    /// Assembles the wire view: workspace row plus latest build. The
    /// requester ID is used for caller-specific fields such as `favorite`.
    ///
    /// # Errors
    ///
    /// Propagates storage failures; 404 for a missing workspace is the
    /// caller's mapping (this returns the not-found error).
    pub async fn view(
        &self,
        workspace_id: Uuid,
        requester_id: Uuid,
    ) -> Result<WorkspaceView, libredev_common::Error> {
        let row = store::fetch_workspace(&self.pool, workspace_id)
            .await?
            .ok_or_else(libredev_common::Error::not_found)?;
        let latest = build_store::latest_build_for_workspace(&self.pool, workspace_id)
            .await?
            .map(|build| build.to_view());
        let latest = match latest {
            Some(mut build) => {
                // The terminal page (and Coder-parity v3 contract) reads
                // agents off `latest_build.resources`; the fan-out rides
                // every workspace view.
                build.resources = build_store::fetch_build_resources(
                    &self.pool,
                    build.job.id,
                    workspace_id,
                    build.id,
                    self.disconnect_grace,
                )
                .await?;
                Some(build)
            }
            None => None,
        };
        let shared_with = shared_with_map(&self.pool, std::slice::from_ref(&row))
            .await?
            .remove(&row.id)
            .unwrap_or_default();
        let mut view = workspace_view(row, latest, requester_id);
        view.shared_with = shared_with;
        Ok(view)
    }

    /// `GET /workspaces`: cursor page of live workspaces the caller may read,
    /// with latest builds (spec 16 section 2.1 `Page` envelope). Ownership,
    /// explicit user/group ACLs, and role grants are evaluated per row;
    /// organization membership alone never makes another user's workspace visible.
    ///
    /// # Errors
    ///
    /// Propagates storage and authorization failures.
    pub(crate) async fn list(
        &self,
        auth: &AuthContext,
        filters: WorkspaceListFilters,
    ) -> Result<Page<WorkspaceView>, libredev_common::Error> {
        auth.require_scope("read").map_err(|error| error.error)?;
        let resolved = resolve_workspace_actor(&self.pool, auth).await?;
        let limit = usize::try_from(filters.limit).unwrap_or(usize::MAX);
        let mut workspaces = Vec::with_capacity(limit.min(DEFAULT_LIST_LIMIT as usize));
        let mut next_cursor = None;
        let mut after = filters.after;

        // Filter before paginating so denied rows neither appear nor consume
        // page slots. Scan in bounded keyset batches until one extra readable
        // row proves that another page exists.
        'scan: loop {
            let rows = store::list_workspaces_batch(
                &self.pool,
                auth.user.id,
                filters.owner.as_deref(),
                filters.name.as_deref(),
                filters.favorites,
                filters.has_external_agent,
                after.clone(),
                WORKSPACE_LIST_BATCH_LIMIT,
            )
            .await?;
            let Some(last) = rows.last() else {
                break;
            };
            let scanned = store::WorkspaceCursor {
                name_key: last.name.to_lowercase(),
                id: last.id,
            };
            let batch_len = rows.len();
            for row in rows {
                let decision = evaluate(
                    &resolved.actor,
                    &resolved.grants,
                    Action::Read,
                    &workspace_resource(&row),
                );
                if decision.is_deny() {
                    continue;
                }
                if workspaces.len() == limit {
                    next_cursor =
                        workspaces
                            .last()
                            .map(|row: &WorkspaceRow| store::WorkspaceCursor {
                                name_key: row.name.to_lowercase(),
                                id: row.id,
                            });
                    break 'scan;
                }
                workspaces.push(row);
            }
            if i64::try_from(batch_len).unwrap_or(i64::MAX) < WORKSPACE_LIST_BATCH_LIMIT {
                break;
            }
            after = Some(scanned);
        }

        let ids: Vec<Uuid> = workspaces.iter().map(|row| row.id).collect();
        let mut builds: Vec<BuildView> =
            build_store::latest_builds_for_workspaces(&self.pool, &ids)
                .await?
                .iter()
                .map(build_store::BuildRow::to_view)
                .collect();
        for build in &mut builds {
            // Same resources fan-out as `view`: list consumers resolve
            // agents without a per-build follow-up (by-name lookups are
            // exactly one list call).
            build.resources = build_store::fetch_build_resources(
                &self.pool,
                build.job.id,
                build.workspace_id,
                build.id,
                self.disconnect_grace,
            )
            .await?;
        }
        let shared = shared_with_map(&self.pool, &workspaces).await?;
        let items = workspaces
            .into_iter()
            .map(|row| {
                let can_update = workspace_update_allowed(auth, &resolved, &row);
                let latest = builds
                    .iter()
                    .find(|build| build.workspace_id == row.id)
                    .cloned();
                let mut view = workspace_view(row.clone(), latest, auth.user.id);
                view.can_update = Some(can_update);
                view.shared_with = shared.get(&row.id).cloned().unwrap_or_default();
                view
            })
            .collect();
        Ok(Page {
            items,
            next_cursor: next_cursor.map(|cursor| cursor.encode()),
        })
    }

    /// `GET /workspaces/{id}` with read-access enforcement.
    ///
    /// # Errors
    ///
    /// 404 when missing, soft-deleted, or not readable by the caller;
    /// propagates storage failures.
    pub async fn get(
        &self,
        auth: &AuthContext,
        workspace_id: Uuid,
    ) -> Result<WorkspaceView, libredev_common::Error> {
        auth.require_scope("read").map_err(|error| error.error)?;
        let row = self.require_access(auth, workspace_id).await?;
        let resolved = resolve_workspace_actor(&self.pool, auth).await?;
        let mut view = self.view(workspace_id, auth.user.id).await?;
        view.can_update = Some(workspace_update_allowed(auth, &resolved, &row));
        Ok(view)
    }

    /// Loads a live workspace and enforces read access.
    pub(crate) async fn require_access(
        &self,
        auth: &AuthContext,
        workspace_id: Uuid,
    ) -> Result<WorkspaceRow, libredev_common::Error> {
        let row = store::fetch_workspace(&self.pool, workspace_id)
            .await?
            .ok_or_else(libredev_common::Error::not_found)?;
        self.require_access_for(auth, &row).await?;
        Ok(row)
    }

    /// Read precheck retained for existing scheduling callers.
    /// Mutations must call [`require_workspace_action`] with their own action.
    pub(crate) async fn require_access_for(
        &self,
        auth: &AuthContext,
        row: &WorkspaceRow,
    ) -> Result<(), libredev_common::Error> {
        require_workspace_access(&self.pool, auth, row).await
    }

    /// Authorize one action against the workspace's current owner, organization,
    /// and ACL facts.
    pub(crate) async fn require_access_for_action(
        &self,
        auth: &AuthContext,
        row: &WorkspaceRow,
        action: Action,
    ) -> Result<(), libredev_common::Error> {
        require_workspace_action(&self.pool, auth, row, action).await
    }

    /// `DELETE /workspaces/{id}`: enqueues a delete build, or for `orphan`
    /// completes one immediately and soft-deletes without touching cloud
    /// resources.
    ///
    /// # Errors
    ///
    /// 409 while a build is active or deletion is already running; 404 for
    /// missing/unreadable workspaces; 403 when read access does not include
    /// delete; propagates storage failures.
    pub async fn delete(
        &self,
        auth: &AuthContext,
        workspace_id: Uuid,
        orphan: bool,
    ) -> Result<(), libredev_common::Error> {
        auth.require_scope("workspace:stop")
            .map_err(|error| error.error)?;
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|error| libredev_common::Error::from_source("begin", Box::new(error)))?;
        let workspace = store::lock_workspace_for_update(&mut tx, workspace_id)
            .await?
            .ok_or_else(libredev_common::Error::not_found)?;
        self.require_access_for_action(auth, &workspace, Action::Delete)
            .await?;
        if workspace.deleting_at.is_some() {
            return Err(libredev_common::Error::conflict(
                "Workspace deletion is already in progress.",
            ));
        }
        let build_number = build_store::next_build_number(&mut tx, workspace_id).await?;
        let (version_id, prior_state) =
            if let Some(pin) = store::latest_build_pin(&mut tx, workspace_id).await? {
                pin
            } else {
                let template = store::fetch_template(&self.pool, workspace.template_id)
                    .await?
                    .ok_or_else(libredev_common::Error::not_found)?;
                let active = template.active_version_id.ok_or_else(|| {
                    libredev_common::Error::conflict(
                        "Workspace has no builds and its template has no active version.",
                    )
                })?;
                (active, Vec::new())
            };
        let template = store::fetch_template(&self.pool, workspace.template_id)
            .await?
            .ok_or_else(libredev_common::Error::not_found)?;
        let version = store::fetch_version(&self.pool, version_id)
            .await?
            .ok_or_else(libredev_common::Error::not_found)?;
        let (_, tags) = self.import_gate(&version).await?;
        store::mark_workspace_deleting_tx(&mut tx, workspace_id).await?;
        // A delete releases the workspace's current credit contribution; it
        // is never rejected for budget reasons.
        crate::quotas::enforce::settle_stop_tx(&mut tx, workspace_id, &workspace.name).await?;
        crate::builds::enqueue::enqueue_build_tx_with_options(
            &mut tx,
            &crate::builds::enqueue::NewBuild {
                workspace_id,
                workspace_name: &workspace.name,
                organization_id: workspace.organization_id,
                initiator_id: auth.user.id,
                initiator_name: &auth.user.username,
                build_number,
                transition: Transition::Delete,
                reason: libredev_types::builds::BuildReason::Initiator,
                template_id: template.id,
                template_name: &template.name,
                template_version_id: version.id,
                provisioner: &template.provisioner,
                tags,
                prior_state,
                parameters: &[],
                access_url: &self.access_url,
                complete_now: orphan,
                // A delete build carries no secret set: its values clear
                // with the workspace, and carrying would only extend rows
                // that are already doomed.
                secrets: &[],
                carry_secrets: false,
            },
            self.parameter_keyring.clone(),
            None,
        )
        .await?;
        if orphan {
            store::soft_delete_workspace_tx(&mut tx, workspace_id).await?;
        }
        // The deletion trail commits with the delete-build enqueue (and the
        // orphan soft-delete) on this transaction.
        if let Some(recorder) = &self.audit {
            let mut event = crate::audit::AuditEvent::background(
                crate::audit::AuditAction::Delete,
                crate::audit::AuditResource::new(
                    crate::audit::AuditResourceType::Workspace,
                    workspace_id.to_string(),
                )
                .with_target(workspace.name.clone())
                .with_deleted(true),
            )
            .with_organization(workspace.organization_id)
            .with_actor_id(auth.user.id)
            .with_optional_diff(
                Some(&json!({
                    "name": workspace.name,
                    "template_id": workspace.template_id,
                })),
                None,
            );
            if orphan {
                event = event.with_additional(json!({ "orphan": true }));
            }
            recorder
                .record_tx_or_record(&mut tx, &event)
                .await
                .map_err(|error| {
                    libredev_common::Error::from_source("workspace delete audit", Box::new(error))
                })?;
        }
        tx.commit()
            .await
            .map_err(|error| libredev_common::Error::from_source("commit", Box::new(error)))?;
        Ok(())
    }

    /// `PUT`/`DELETE /workspaces/{id}/favorite`: record or clear the
    /// workspace's favorite flag. Only the workspace owner may mutate it;
    /// Update grants, organization administrators, and site owners do not
    /// confer that privilege. The existing Update authorization check remains
    /// in place, including its 404 behavior for invisible workspaces.
    ///
    /// # Errors
    ///
    /// 404 for missing/unreachable workspaces, 403 when Update is denied on a
    /// readable workspace or the caller does not own it; propagates storage
    /// and transactional audit failures.
    pub async fn set_favorite(
        &self,
        auth: &AuthContext,
        workspace_id: Uuid,
        favorite: bool,
    ) -> Result<(), libredev_common::Error> {
        auth.require_scope("workspace:update")
            .map_err(|error| error.error)?;
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|error| libredev_common::Error::from_source("begin", Box::new(error)))?;
        let workspace = store::lock_workspace_for_update(&mut tx, workspace_id)
            .await?
            .ok_or_else(libredev_common::Error::not_found)?;
        self.require_access_for_action(auth, &workspace, Action::Update)
            .await?;
        if auth.user.id != workspace.owner_id {
            return Err(libredev_common::Error::forbidden(if favorite {
                "You can only favorite workspaces that you own."
            } else {
                "You can only un-favorite workspaces that you own."
            }));
        }
        store::set_favorite_tx(&mut tx, workspace_id, favorite).await?;

        // Match the workspace write-audit shape used by the other workspace
        // mutations, while recording the favorite transition explicitly. The
        // audit row and its export outbox entry share this transaction with
        // the workspace update.
        let event = crate::audit::AuditEvent::background(
            crate::audit::AuditAction::Write,
            crate::audit::AuditResource::new(
                crate::audit::AuditResourceType::Workspace,
                workspace_id.to_string(),
            )
            .with_target(workspace.name.clone()),
        )
        .with_organization(workspace.organization_id)
        .with_actor_id(auth.user.id)
        .with_diff_map(std::collections::BTreeMap::from([(
            "favorite".to_owned(),
            crate::audit::AuditDiffField {
                old: Some(json!(workspace.favorite)),
                new: Some(json!(favorite)),
                secret: false,
            },
        )]));
        let mut transactional_audit = true;
        if let Some(recorder) = &self.audit {
            transactional_audit = recorder
                .record_tx_or_record(&mut tx, &event)
                .await
                .map_err(|error| {
                    libredev_common::Error::from_source("workspace favorite audit", Box::new(error))
                })?;
        }
        tx.commit()
            .await
            .map_err(|error| libredev_common::Error::from_source("commit", Box::new(error)))?;
        if transactional_audit && let Some(recorder) = &self.audit {
            recorder.export_after_commit(&event).await;
        }
        Ok(())
    }
}

/// Refuse new workspaces from a deprecated template (create/claim paths
/// only). 409 keeps the refusal distinct from RBAC's 403 and the
/// existence-hiding 404; the CONFLICT code plus message prose carry the
/// reason for clients. Existing workspaces of the template are unaffected:
/// they never pass through a create gate.
fn check_template_not_deprecated(
    template: &store::TemplateRow,
) -> Result<(), libredev_common::Error> {
    if template.deprecated_reason.is_empty() {
        return Ok(());
    }
    Err(libredev_common::Error::conflict(format!(
        "Template {} is deprecated and does not accept new workspaces: {}.",
        template.name, template.deprecated_reason
    )))
}

/// Authorize an explicit template-version pin on workspace/create build paths.
/// Members may name the active version (or omit the pin); selecting any other
/// version is a template-management operation and uses the same RBAC facts as
/// the authorization-check endpoint.
pub(crate) async fn authorize_template_version_pin(
    pool: &PgPool,
    auth: &AuthContext,
    template: &store::TemplateRow,
    requested: Option<Uuid>,
) -> Result<(), libredev_common::Error> {
    let Some(version_id) = requested else {
        return Ok(());
    };
    if template.active_version_id == Some(version_id) {
        return Ok(());
    }

    auth.require_scope("template:manage")
        .map_err(|error| error.error)?;
    let resource = Resource::new(resources::TEMPLATE)
        .with_id(template.id)
        .with_owner(template.created_by)
        .in_org(template.organization_id)
        .with_acl(Acl::from_columns(&template.user_acl, &template.group_acl));
    let resolved = resolve_workspace_actor(pool, auth).await?;
    let decision = evaluate(&resolved.actor, &resolved.grants, Action::Update, &resource);
    if decision.is_allow() {
        return Ok(());
    }
    Err(libredev_common::Error::forbidden(
        "Selecting a non-active template version requires template update permission.",
    ))
}

/// Build the RBAC resource from the authoritative workspace row. Build rows
/// deliberately do not substitute their denormalized owner/org display facts:
/// sharing and ownership always follow the parent workspace.
fn workspace_resource(row: &WorkspaceRow) -> Resource {
    Resource::new(resources::WORKSPACE)
        .with_id(row.id)
        .with_owner(row.owner_id)
        .in_org(row.organization_id)
        .with_acl(Acl::from_columns(&row.user_acl, &row.group_acl))
}

/// Resolve the caller once for one request or list scan. In addition to their
/// database roles, ordinary users receive the built-in workspace-owner floor:
/// a User-level workspace wildcard that the engine fires only when
/// `resource.owner == actor.id`. This mirrors Coder's workspace-access role
/// without turning organization membership into a grant on other users' rows.
/// Explicit denies at Org/OrgMember/User level still take precedence according
/// to the engine's normal rules, and deployment owners retain their site grant.
pub(crate) async fn resolve_workspace_actor(
    pool: &PgPool,
    auth: &AuthContext,
) -> Result<ResolvedActor, libredev_common::Error> {
    let mut resolved = Authz::new(pool.clone())
        .resolve_user(auth.user.id, auth.user.role == Role::Owner)
        .await
        .map_err(|error| error.into_api_error().error)?;
    // Roles and the credential's resource allow-list are independent
    // constraints. Attach the request scope to every resolved actor so all
    // subsequent evaluations (including each list row) use roles ∩ scope.
    resolved.actor.scope = auth.authorization_scope();
    resolved
        .grants
        .push(Grant::allow(Level::User, resources::WORKSPACE, "*", None));
    Ok(resolved)
}

/// Evaluate the caller-specific Update permission without turning a denial
/// into a resource-existence response. The token scope and RBAC decision are
/// both required; callers use this for UI/read projections, while mutations
/// still call [`require_workspace_action`] to preserve 403/404 semantics.
fn workspace_update_allowed(
    auth: &AuthContext,
    resolved: &ResolvedActor,
    row: &WorkspaceRow,
) -> bool {
    let scope_allowed = auth
        .token
        .scopes
        .iter()
        .any(|scope| scope == "libredev:all" || scope == "workspace:update");
    scope_allowed
        && evaluate(
            &resolved.actor,
            &resolved.grants,
            Action::Update,
            &workspace_resource(row),
        )
        .is_allow()
}

/// Authorize a specific workspace action. As in Coder's `wsbuilder`, a caller
/// who can read the row receives 403 for a denied mutation; everybody else gets
/// 404 so the workspace's existence is not disclosed.
pub(crate) async fn require_workspace_action(
    pool: &PgPool,
    auth: &AuthContext,
    row: &WorkspaceRow,
    action: Action,
) -> Result<(), libredev_common::Error> {
    let resolved = resolve_workspace_actor(pool, auth).await?;
    let resource = workspace_resource(row);
    if evaluate(&resolved.actor, &resolved.grants, action, &resource).is_allow() {
        return Ok(());
    }
    if action != Action::Read
        && evaluate(&resolved.actor, &resolved.grants, Action::Read, &resource).is_allow()
    {
        return Err(libredev_common::Error::forbidden(format!(
            "You do not have permission to {} this workspace.",
            action.as_str()
        )));
    }
    Err(libredev_common::Error::not_found())
}

/// Read access for workspace GET/event routes. Mutation callers must use
/// [`require_workspace_action`] rather than this compatibility wrapper.
pub(crate) async fn require_workspace_access(
    pool: &PgPool,
    auth: &AuthContext,
    row: &WorkspaceRow,
) -> Result<(), libredev_common::Error> {
    require_workspace_action(pool, auth, row, Action::Read).await
}

/// Build reads always reload and authorize the parent workspace so ownership,
/// organization, soft-deletion, and ACL changes apply immediately.
pub(crate) async fn require_build_access(
    pool: &PgPool,
    auth: &AuthContext,
    workspace_id: Uuid,
) -> Result<(), libredev_common::Error> {
    let workspace = store::fetch_workspace(pool, workspace_id)
        .await?
        .ok_or_else(libredev_common::Error::not_found)?;
    require_workspace_action(pool, auth, &workspace, Action::Read).await
}

#[derive(Debug, serde::Deserialize)]
pub struct DeleteQuery {
    #[serde(default)]
    pub orphan: Option<bool>,
}

/// Default page size for `GET /workspaces` (spec 16 section 2.1).
const DEFAULT_LIST_LIMIT: i64 = 50;
/// Maximum page size for `GET /workspaces` (spec 16 section 2.1).
const MAX_LIST_LIMIT: i64 = 255;
/// Maximum number of candidate rows scanned per authorization batch.
const WORKSPACE_LIST_BATCH_LIMIT: i64 = 256;

/// Query parameters for `GET /workspaces`. Fields stay raw strings so every
/// rejection is a spec-17 validation envelope naming the offending field
/// (the backfilled users list uses the same idiom).
#[derive(Debug, serde::Deserialize)]
pub struct ListWorkspacesQuery {
    /// Page size, `1..=255`; default 50.
    pub limit: Option<String>,
    /// Opaque keyset cursor from a previous `next_cursor`.
    pub after: Option<String>,
    /// Exact owner username; `me` selects the caller.
    pub owner: Option<String>,
    /// Exact workspace name, scoped to the owner when both are given.
    pub name: Option<String>,
    /// `true` keeps only favorited workspaces (the favorites view).
    pub favorites: Option<String>,
    /// Filter on the latest build's projected external-agent flag. Unlike
    /// `favorites`, both `true` and `false` narrow the candidate set; omission
    /// preserves the unfiltered workspace list.
    pub has_external_agent: Option<String>,
}

/// Validated `GET /workspaces` filters (spec 02 route map).
pub(crate) struct WorkspaceListFilters {
    pub(crate) limit: i64,
    pub(crate) after: Option<store::WorkspaceCursor>,
    /// Exact-match owner username with `me` already resolved to the caller.
    pub(crate) owner: Option<String>,
    pub(crate) name: Option<String>,
    /// `favorites=true` keeps only favorited workspaces in the page.
    pub(crate) favorites: bool,
    /// Optional latest-build external-agent predicate; `None` does not narrow
    /// the existing workspace listing.
    pub(crate) has_external_agent: Option<bool>,
}

/// Validation failure naming the offending query field (spec 17 section 2.1).
fn query_validation(field: &str, detail: impl Into<String>) -> libredev_common::Error {
    libredev_common::Error::validation("Invalid workspace list query parameters.")
        .with_validation(field, detail)
}

impl ListWorkspacesQuery {
    /// Parses and validates the raw query parameters. The owner filter only
    /// narrows the caller's authorized visibility scope; it never widens it.
    ///
    /// # Errors
    ///
    /// Returns `VALIDATION_FAILED` naming the first offending field.
    pub(crate) fn parse(
        self,
        caller_username: &str,
    ) -> Result<WorkspaceListFilters, libredev_common::Error> {
        let limit = match self
            .limit
            .as_deref()
            .map(str::trim)
            .filter(|raw| !raw.is_empty())
        {
            Some(raw) => {
                let parsed = raw
                    .parse::<i64>()
                    .map_err(|_| query_validation("limit", "expected an integer"))?;
                if !(1..=MAX_LIST_LIMIT).contains(&parsed) {
                    return Err(query_validation(
                        "limit",
                        format!("must be between 1 and {MAX_LIST_LIMIT}"),
                    ));
                }
                parsed
            }
            None => DEFAULT_LIST_LIMIT,
        };
        let after = match self
            .after
            .as_deref()
            .map(str::trim)
            .filter(|raw| !raw.is_empty())
        {
            Some(raw) => Some(
                store::WorkspaceCursor::decode(raw)
                    .ok_or_else(|| query_validation("after", "expected a cursor token"))?,
            ),
            None => None,
        };
        let owner = self
            .owner
            .as_deref()
            .map(str::trim)
            .filter(|raw| !raw.is_empty())
            .map(|raw| {
                if raw == "me" {
                    caller_username.to_owned()
                } else {
                    raw.to_owned()
                }
            });
        let name = self
            .name
            .as_deref()
            .map(str::trim)
            .filter(|raw| !raw.is_empty())
            .map(str::to_owned);
        let favorites = match self
            .favorites
            .as_deref()
            .map(str::trim)
            .filter(|raw| !raw.is_empty())
        {
            Some(raw) => match raw.to_ascii_lowercase().as_str() {
                "true" | "1" => true,
                "false" | "0" => false,
                _ => {
                    return Err(query_validation(
                        "favorites",
                        "expected a boolean (true or false)",
                    ));
                }
            },
            None => false,
        };
        let has_external_agent = match self
            .has_external_agent
            .as_deref()
            .map(str::trim)
            .filter(|raw| !raw.is_empty())
        {
            Some(raw) => match raw.to_ascii_lowercase().as_str() {
                "true" | "1" => Some(true),
                "false" | "0" => Some(false),
                _ => {
                    return Err(query_validation(
                        "has_external_agent",
                        "expected a boolean (true or false)",
                    ));
                }
            },
            None => None,
        };
        Ok(WorkspaceListFilters {
            limit,
            after,
            owner,
            name,
            favorites,
            has_external_agent,
        })
    }
}

async fn create_workspace(
    State(state): State<AppState>,
    auth: AuthContext,
    body: Result<Json<CreateWorkspaceRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<WorkspaceView>), ApiError> {
    let Json(request) = body.map_err(|error| {
        ApiError::from(
            libredev_common::Error::validation(
                "Request body must be a valid workspace creation document.",
            )
            .with_detail(error.body_text()),
        )
    })?;
    // Scope denial outranks service availability: an under-scoped token
    // gets the honest 403 whether or not a database is attached.
    auth.require_scope("workspace:create")
        .map_err(|error| error.error)?;
    validate_create_request(&request)?;
    let service = WorkspaceService::from_state(&state)?;
    let view = service.create(&auth, request).await?;
    Ok((StatusCode::CREATED, Json(view)))
}

/// `POST /users/{user}/workspaces`: the delegated creation entry point.
/// The body is the ordinary [`CreateWorkspaceRequest`] — the owner is the
/// path parameter, never a body field, so there is no unchecked `owner_id`
/// anywhere on this surface. Authorization layers (each fails closed):
///
/// 1. the `workspace:create` token scope (same credential gate as
///    self-service create);
/// 2. `read` on the target `user` (the same funnel user administration
///    uses), so a caller who cannot see the target cannot hand them a
///    workspace either — and usernames stay unenumerable for anyone who
///    fails here;
/// 3. an active target account (dormant/suspended users cannot host new
///    workspaces);
/// 4. inside the service: target membership in the template's
///    organization, the template disclosure gate, and an explicit
///    `create workspace` grant in the target organization pinned to the
///    target owner (site wildcard, org roles, custom delegated roles, and
///    PAT resource ceilings all intersect there).
async fn create_workspace_for_user(
    State(state): State<AppState>,
    authz: crate::authorization::Authorizer,
    auth: AuthContext,
    Path(raw): Path<String>,
    body: Result<Json<CreateWorkspaceRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<WorkspaceView>), ApiError> {
    let Json(request) = body.map_err(|error| {
        ApiError::from(
            libredev_common::Error::validation(
                "Request body must be a valid workspace creation document.",
            )
            .with_detail(error.body_text()),
        )
    })?;
    auth.require_scope("workspace:create")
        .map_err(|error| error.error)?;
    validate_create_request(&request)?;
    let db = state.db.as_ref().ok_or_else(|| {
        ApiError::from(libredev_common::Error::unavailable(
            "The workspace API requires a database connection.",
        ))
    })?;
    let target = crate::users::store::resolve_user_id(db, &raw).await?;
    crate::users::require_principal_action(&state, &authz, target, resources::USER, Action::Read)
        .await?;
    let target_row = crate::users::store::fetch_user_row(db, target).await?;
    if target_row.status != "active" {
        return Err(ApiError::from(
            libredev_common::Error::validation(
                "The target user account cannot own a new workspace.",
            )
            .with_validation("user", "account is not active"),
        ));
    }
    let service = WorkspaceService::from_state(&state)?;
    let view = service.create_as(&auth, &authz, request, target).await?;
    Ok((StatusCode::CREATED, Json(view)))
}

/// Upper bound for the available-owners listing: generous for pickers,
/// bounded so the discovery route cannot dump the user table.
const AVAILABLE_OWNERS_LIMIT: i64 = 256;

/// Query parameters for `GET /templates/{template}/available-owners`.
/// `organization` is an organization id or exact name (the same `{organization}`
/// resolution the organizations tree applies, and the same `?organization=`
/// query key already mounted on the user-secret and template-list surfaces).
/// When present, a name-based `{template}` resolves only inside that
/// organization; when absent, an unscoped name resolves only if exactly one
/// same-named template is visible to the caller (compatibility path). Unknown
/// query keys stay ignored, so pre-existing callers are unaffected.
#[derive(Debug, Default, serde::Deserialize)]
pub struct AvailableOwnersQuery {
    organization: Option<String>,
}

/// `GET /templates/{template}/available-owners`: the users the caller may
/// hand a new workspace of this template to. Gated so the route is a
/// narrower question than the user list it feeds: the caller must see the
/// template (identical disclosure gate to create) and hold `read` on
/// `user` inside the template's organization (the same check the
/// organization member list uses). A site owner gets the deployment-wide
/// active list; everyone else gets active members of that organization.
///
/// Template resolution is organization-safe: a uuid is fetched directly (the
/// unchanged fast path), a name with `?organization=` resolves on
/// `(organization_id, lower(name))` and never falls back to a same-named row
/// elsewhere, and a bare name resolves only when exactly one same-named
/// template passes the caller's disclosure gate — a genuinely ambiguous
/// unscoped name is refused with a validation error naming `organization`
/// instead of guessing (see `reports/available-owners-organization-resolution.md`).
async fn available_owners(
    State(state): State<AppState>,
    authz: crate::authorization::Authorizer,
    auth: AuthContext,
    Path(raw): Path<String>,
    Query(query): Query<AvailableOwnersQuery>,
) -> Result<Json<AvailableWorkspaceOwners>, ApiError> {
    auth.require_scope("read")?;
    let db = state.db.as_ref().ok_or_else(|| {
        ApiError::from(libredev_common::Error::unavailable(
            "The workspace API requires a database connection.",
        ))
    })?;
    let is_site_owner = auth.user.role == Role::Owner;
    let organization = match query
        .organization
        .as_deref()
        .map(str::trim)
        .filter(|raw| !raw.is_empty())
    {
        Some(raw_organization) => {
            let organization =
                crate::users::store::resolve_organization(db, raw_organization).await?;
            // Membership is authorized before any template fact: a caller of
            // neither the site nor the named organization answers the same
            // 404 as an unknown organization or an unknown template, so the
            // qualified path discloses neither existence nor owner lists.
            if !is_site_owner && !store::is_org_member(db, auth.user.id, organization.id).await? {
                return Err(ApiError::from(libredev_common::Error::not_found()));
            }
            Some(organization.id)
        }
        None => None,
    };
    let template = match raw.parse::<Uuid>() {
        Ok(template_id) => {
            // UUID fast path, unchanged: ids are globally unique, so a named
            // organization only has to match the resolved row. A mismatch is
            // answered exactly like a missing template — never a fallback to
            // the foreign row's organization.
            let template = store::fetch_template(db, template_id)
                .await?
                .ok_or_else(libredev_common::Error::not_found)?;
            if organization.is_some_and(|id| template.organization_id != id) {
                return Err(ApiError::from(libredev_common::Error::not_found()));
            }
            template
        }
        Err(_) => {
            if let Some(organization_id) = organization {
                store::fetch_template_by_org_and_name(db, organization_id, &raw)
                    .await?
                    .ok_or_else(libredev_common::Error::not_found)?
            } else {
                // Unscoped compatibility: candidates are pre-filtered to the
                // caller's disclosure visibility, at most two are read, and a
                // second visible candidate is refused honestly. A name living
                // only in foreign organizations yields no candidates and
                // keeps answering the plain 404.
                let candidates =
                    store::fetch_visible_templates_by_name(db, &raw, auth.user.id, is_site_owner)
                        .await?;
                match candidates.as_slice() {
                    [] => return Err(ApiError::from(libredev_common::Error::not_found())),
                    [template] => template.clone(),
                    _ => {
                        return Err(ApiError::from(
                            libredev_common::Error::validation(
                                "The template name is ambiguous across organizations.",
                            )
                            .with_validation(
                                "organization",
                                "pass the organization query parameter (id or name) to select one template",
                            ),
                        ));
                    }
                }
            }
        }
    };
    if !is_site_owner && !store::is_org_member(db, auth.user.id, template.organization_id).await? {
        // Mirror the create path: templates outside the caller's
        // organization are not disclosed, and neither are their owners.
        // For organization-qualified and visible-candidate rows this re-check
        // the gate just applied; the uuid fast path relies on it alone.
        return Err(ApiError::from(libredev_common::Error::not_found()));
    }
    authz.require(
        Action::Read,
        &Resource::new(resources::USER).in_org(template.organization_id),
    )?;
    let organization = (!is_site_owner).then_some(template.organization_id);
    let rows = store::available_owner_rows(db, organization, AVAILABLE_OWNERS_LIMIT).await?;
    Ok(Json(AvailableWorkspaceOwners {
        owners: rows
            .into_iter()
            .map(|row| UserRef {
                id: row.id,
                username: row.username,
                name: row.name,
                avatar_url: row.avatar_url,
            })
            .collect(),
    }))
}

async fn list_workspaces(
    State(state): State<AppState>,
    auth: AuthContext,
    Query(query): Query<ListWorkspacesQuery>,
) -> Result<Json<Page<WorkspaceView>>, ApiError> {
    // Malformed query parameters answer 400 whether or not a database is
    // attached; the scope check still rides the service like before.
    let filters = query.parse(&auth.user.username)?;
    let service = WorkspaceService::from_state(&state)?;
    Ok(Json(service.list(&auth, filters).await?))
}

async fn get_workspace(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(workspace_id): Path<Uuid>,
) -> Result<Json<WorkspaceView>, ApiError> {
    let service = WorkspaceService::from_state(&state)?;
    Ok(Json(service.get(&auth, workspace_id).await?))
}

async fn delete_workspace(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(workspace_id): Path<Uuid>,
    Query(query): Query<DeleteQuery>,
) -> Result<StatusCode, ApiError> {
    let service = WorkspaceService::from_state(&state)?;
    service
        .delete(&auth, workspace_id, query.orphan.unwrap_or(false))
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn put_favorite(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(workspace_id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    // Reject an under-scoped credential before requiring a database, just as
    // the other workspace mutation handlers do.
    auth.require_scope("workspace:update")?;
    let service = WorkspaceService::from_state(&state)?;
    service.set_favorite(&auth, workspace_id, true).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn delete_favorite(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(workspace_id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    auth.require_scope("workspace:update")?;
    let service = WorkspaceService::from_state(&state)?;
    service.set_favorite(&auth, workspace_id, false).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// The workspace routes (paths relative to `/api/v1`), ready to merge into
/// the API router at the router.rs `workspaces_routes` mount point.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/workspaces", post(create_workspace).get(list_workspaces))
        // Delegated creation entry point: the owner is a path parameter so
        // the create body never carries an owner field.
        .route("/users/{user}/workspaces", post(create_workspace_for_user))
        // Owner discovery for the delegated flow, scoped to a template so
        // the listing never answers cross-organization questions.
        .route(
            "/templates/{template_id}/available-owners",
            get(available_owners),
        )
        .route(
            "/workspaces/{workspaceId}",
            get(get_workspace).delete(delete_workspace),
        )
        .route(
            "/workspaces/{workspaceId}/favorite",
            put(put_favorite).delete(delete_favorite),
        )
        // Autostart parameter-mismatch preflight (LibreDev-owned read; the
        // snapshot/surface-table handoff for this route belongs to the
        // surface owner, see reports/autostart-parameter-preflight.md).
        .route(
            "/workspaces/{workspaceId}/autostart-preflight",
            get(autostart_preflight::get_autostart_preflight),
        )
        .merge(dormant::routes())
        .merge(scheduling::routes())
        .merge(sharing::routes())
        .merge(external_agent::routes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::builds::store::JobView;
    use chrono::{TimeZone, Utc};
    use libredev_types::builds::{BuildReason, Transition};
    use libredev_types::jobs::JobStatus;
    use libredev_types::resources::{BuildResource, ResourceMetadata};
    use serde_json::json;

    fn ts() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap()
    }

    fn agent(
        id: Uuid,
        parent_id: Option<Uuid>,
        lifecycle: &str,
        healthy: bool,
    ) -> libredev_types::agents::Agent {
        serde_json::from_value(json!({
            "id": id, "parent_id": parent_id, "name": "agent", "resource_id": Uuid::now_v7(),
            "instance_id": "", "architecture": "amd64", "operating_system": "linux",
            "directory": "/home/dev", "expanded_directory": "/home/dev",
            "version": "v0.1.0", "connection_timeout_seconds": 120,
            "first_connected_at": null, "last_connected_at": null, "disconnected_at": null,
            "started_at": null, "ready_at": null,
            "status": if healthy { "connected" } else { "disconnected" },
            "lifecycle_state": lifecycle,
            "health": {"healthy": healthy, "reason": ""},
            "environment_variables": {}, "apps": [], "log_sources": [], "scripts": [],
            "metadata": [], "subsystems": [], "display_apps": [],
            "troubleshooting_url": "", "logs_length": 0, "logs_overflowed": false,
            "created_at": ts(), "updated_at": ts()
        }))
        .expect("agent payload")
    }

    fn build_with(agents: Vec<libredev_types::agents::Agent>) -> BuildView {
        BuildView {
            id: Uuid::now_v7(),
            workspace_id: Uuid::now_v7(),
            workspace_name: "dev".into(),
            template_version_id: Uuid::now_v7(),
            template_version_name: "v1".into(),
            build_number: 1,
            transition: Transition::Start,
            reason: BuildReason::Initiator,
            initiator_id: Uuid::now_v7(),
            job: JobView {
                id: Uuid::now_v7(),
                status: JobStatus::Succeeded,
                error: None,
                error_code: None,
                created_at: ts(),
                started_at: Some(ts()),
                completed_at: Some(ts()),
                canceled_at: None,
            },
            status: WorkspaceStatus::Running,
            daily_cost_credits: None,
            daily_cost_ms: None,
            deadline: None,
            max_deadline: None,
            created_at: ts(),
            updated_at: ts(),
            resources: vec![BuildResource {
                id: Uuid::now_v7(),
                workspace_id: Uuid::now_v7(),
                workspace_build_id: Uuid::now_v7(),
                job_id: Uuid::now_v7(),
                transition: Transition::Start,
                kind: "docker_container".into(),
                name: "dev".into(),
                hidden: false,
                icon: String::new(),
                agents,
                metadata: Vec::<ResourceMetadata>::new(),
                daily_cost_credits: None,
                daily_cost_ms: None,
                created_at: ts(),
            }],
            has_external_agent: false,
        }
    }

    #[test]
    fn missing_latest_build_is_healthy_with_no_failing_agents() {
        let health = workspace_health(None);
        assert!(health.healthy);
        assert!(health.failing_agents.is_empty());
    }

    #[test]
    fn ready_but_disconnected_parent_agent_fails_the_workspace() {
        let parent = Uuid::now_v7();
        let child = Uuid::now_v7();
        let build = build_with(vec![
            agent(parent, None, "ready", false),
            // A sub-agent's unhealthy state rides its parent and must never
            // fail the workspace on its own (Coder parity).
            agent(child, Some(parent), "ready", false),
        ]);
        let health = workspace_health(Some(&build));
        assert!(!health.healthy);
        assert_eq!(health.failing_agents, vec![parent]);
    }

    #[test]
    fn connected_ready_agents_and_stopped_agents_keep_the_workspace_healthy() {
        let build = build_with(vec![
            agent(Uuid::now_v7(), None, "ready", true),
            // Stopped workspaces carry created/off agents; they are simply
            // not up, not failing.
            agent(Uuid::now_v7(), None, "off", false),
        ]);
        let health = workspace_health(Some(&build));
        assert!(health.healthy);
        assert!(health.failing_agents.is_empty());
    }

    #[test]
    fn starting_agent_that_never_became_healthy_fails_the_workspace() {
        // Coder parity: a starting agent already reports unhealthy (it has
        // not connected), so a hung start surfaces as a health failure.
        let agent_id = Uuid::now_v7();
        let build = build_with(vec![agent(agent_id, None, "starting", false)]);
        let health = workspace_health(Some(&build));
        assert!(!health.healthy);
        assert_eq!(health.failing_agents, vec![agent_id]);
    }

    fn create_request(ttl_ms: Option<serde_json::Value>) -> CreateWorkspaceRequest {
        let mut body = json!({ "name": "dev", "template_id": Uuid::nil() });
        if let Some(ttl_ms) = ttl_ms {
            body["ttl_ms"] = ttl_ms;
        }
        serde_json::from_value(body).expect("valid create request shape")
    }

    #[test]
    fn create_ttl_validation_matches_scheduling_update_boundaries() {
        for (ttl, expected) in [
            (0, Some(0)),
            (scheduling::MIN_TTL_MS, Some(scheduling::MIN_TTL_MS)),
            (90_000, Some(scheduling::MIN_TTL_MS)),
            (scheduling::MAX_TTL_MS, Some(scheduling::MAX_TTL_MS)),
        ] {
            let request = create_request(Some(json!(ttl)));
            assert_eq!(
                validate_create_request_inner(&request).expect("valid create TTL"),
                expected,
                "TTL: {ttl}"
            );
        }

        for (ttl, detail) in [
            (-1, "must not be negative"),
            (59_999, "must be at least one minute"),
            (
                scheduling::MAX_TTL_MS + scheduling::MIN_TTL_MS,
                "must not exceed 30 days",
            ),
            (i64::MAX, "must not exceed 30 days"),
        ] {
            let request = create_request(Some(json!(ttl)));
            let error = validate_create_request(&request).expect_err("invalid create TTL");
            assert_eq!(error.message(), "Invalid workspace scheduling document.");
            assert_eq!(error.validations().len(), 1, "TTL: {ttl}");
            assert_eq!(error.validations()[0].field, "ttl_ms");
            assert_eq!(error.validations()[0].detail, detail, "TTL: {ttl}");
        }
    }

    #[test]
    fn create_absent_and_null_ttl_remain_inheritance() {
        for ttl in [None, Some(serde_json::Value::Null)] {
            let request = create_request(ttl);
            assert_eq!(
                validate_create_request_inner(&request).expect("inheritable create TTL"),
                None
            );
        }
    }

    fn list_query(has_external_agent: Option<&str>) -> ListWorkspacesQuery {
        ListWorkspacesQuery {
            limit: None,
            after: None,
            owner: None,
            name: None,
            favorites: None,
            has_external_agent: has_external_agent.map(str::to_owned),
        }
    }

    #[test]
    fn workspace_list_external_agent_filter_preserves_the_tri_state() {
        for (raw, expected) in [
            (Some("true"), Some(true)),
            (Some(" FALSE "), Some(false)),
            (Some("1"), Some(true)),
            (Some("0"), Some(false)),
            (None, None),
            (Some(""), None),
        ] {
            let filters = list_query(raw).parse("ada").expect("valid list query");
            assert_eq!(filters.has_external_agent, expected, "raw value: {raw:?}");
        }
    }

    #[test]
    fn workspace_list_external_agent_filter_composes_and_names_validation_errors() {
        let mut query = list_query(Some("true"));
        query.owner = Some("me".to_owned());
        query.name = Some("metal".to_owned());
        query.favorites = Some("true".to_owned());
        let filters = query.parse("ada").expect("combined filters");
        assert_eq!(filters.owner.as_deref(), Some("ada"));
        assert_eq!(filters.name.as_deref(), Some("metal"));
        assert!(filters.favorites);
        assert_eq!(filters.has_external_agent, Some(true));

        let error = list_query(Some("maybe"))
            .parse("ada")
            .expect_err("a non-boolean filter is rejected");
        assert_eq!(error.validations().len(), 1);
        assert_eq!(error.validations()[0].field, "has_external_agent");
    }
}
