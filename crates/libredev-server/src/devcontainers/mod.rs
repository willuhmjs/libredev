//! Devcontainer control-plane API (spec 38 sections 13, 14, 18).
//!
//! Routes (relative to `/api/v1`, owned by this module and mounted in
//! `router.rs`):
//!
//! - `GET /agents/{agent_id}/devcontainers`: children of a parent agent,
//!   container view (`{devcontainers: [...]}`).
//! - `GET /agents/{agent_id}/devcontainers/watch`: SSE watch, events
//!   `devcontainer` carrying the full row (spec 38 replaces a WS watch).
//! - `POST /agents/{agent_id}/devcontainers/{devcontainer_id}/recreate`:
//!   in-place rebuild (spec 38 section 8), response `Devcontainer` with
//!   status `starting`.
//! - `DELETE /agents/{agent_id}/devcontainers/{devcontainer_id}`: delete
//!   child container and rows, `204`.
//!
//! RBAC (spec 38 section 13, org-scoped per the repo guardrail): every
//! handler resolves the parent agent's workspace facts first, then runs the
//! [`Authorizer`] funnel on the `workspace` resource: `read` for list/watch
//! ("read on the parent agent"; libredev carries no `agent` resource type in
//! the role-grant catalog, so the agent's workspace coordinates stand in,
//! the same convention the apps lane records), `update` for recreate/delete.
//! Unknown or foreign parents, and child ids not owned by the addressed
//! parent, are indistinguishable `404`s (existence hiding, spec 38
//! section 14).
//!
//! Docker work runs behind the [`DevcontainerExecutor`] seam: this module
//! owns routes, DTOs, the row state machine, RBAC, and audit; the
//! controller lane (DC-BOOT) installs the executor that talks to the
//! Docker socket over the DECISION-B UDS client. With no executor wired,
//! daemon-dependent verbs fail closed `503` `LDC01` (spec 38 section 16);
//! `DELETE` still succeeds DB-side because spec 38 names the row delete the
//! manual escape hatch that must keep working while the daemon is down (the
//! reconcile sweep reaps the container later).
//!
//! Not mounted here (reported for their lanes): the child-token
//! bootstrap-upgrade hook on `POST /api/v1/agent/hello` (the store seam is
//! [`store::consume_bootstrap_for_agent`]), the reserved-log-source
//! rejection (`LDC05`) on `POST /api/v1/agent/log-sources` (the reserved id
//! derives through [`store::reserved_log_source_id`]), the terminal
//! `container`/`container_user` resolution on the spec 09 route
//! ([`store::get_child`] plus [`store::list_by_parent`] are the resolution
//! queries), and the build/stop-apply hooks ([`store::insert_child_tx`],
//! [`store::insert_reserved_log_source_tx`], [`store::mint_bootstrap`],
//! [`store::mark_missing_containers_stopped`]).

pub mod config;
pub mod docker;
pub mod executor;
pub mod labels;
pub mod mux;
pub mod store;

use std::collections::{HashMap, VecDeque};
use std::io::Error as IoError;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use async_trait::async_trait;
use axum::extract::Path;
use axum::extract::State;
use axum::http::StatusCode;
use axum::http::request::Parts;
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Extension, Json, Router};
use serde_json::json;
use sqlx::PgPool;
use tower_http::add_extension::AddExtensionLayer;
use uuid::Uuid;

use libredev_types::{Devcontainer, DevcontainerList, DevcontainerStatus};

use crate::ApiError;
use crate::AppState;
use crate::audit::{AuditAction, AuditEvent, AuditResource, AuditResourceType};
use crate::authn::{AuthContext, AuthService};
use crate::authn::store::{AuthMethod, AuthStore as _, TokenKind, UserStatus};
use crate::authorization::{Action, Authorizer, Resource, resources};
use crate::realtime::sse;

use store::{AgentFacts, DevcontainerRow};

/// The audit resource name for the new `workspace_devcontainers` type
/// (spec 38 section 13). The closed [`AuditResourceType`] catalog absorbs
/// it as an `Other` extension value until the registry gains a variant.
pub const AUDIT_RESOURCE: &str = "devcontainer";

/// The Docker-facing half of the devcontainer controller (spec 38 section
/// 1's "devcontainer controller"), implemented by the DC-BOOT lane over the
/// hand-rolled UDS client and installed once at boot. Implementations must
/// refuse containers whose `io.libredev.*` label set disagrees with the row
/// (spec 38 section 14).
#[async_trait]
pub trait DevcontainerExecutor: Send + Sync + 'static {
    /// Drain, stop, remove, re-read the config, and run the full create
    /// sequence for this row (spec 38 section 8, in-place rebuild). The row
    /// identity, name, and log sources survive; the implementation updates
    /// status and container id through the [`store`] helpers.
    ///
    /// # Errors
    ///
    /// Propagates daemon and policy failures (LDC01/LDC02/LDC03/LDC06/LDC07
    /// class); the caller records the row `error`.
    async fn recreate(&self, row: &DevcontainerRow) -> Result<(), ApiError>;

    /// Control-plane-first drain plus `docker stop` (spec 38 section 12).
    ///
    /// # Errors
    ///
    /// Propagates daemon failures (LDC01/LDC02 class).
    async fn stop(&self, row: &DevcontainerRow) -> Result<(), ApiError>;

    /// Drain, stop, and remove the container with its anonymous volumes
    /// (spec 38 section 3, delete ordering).
    ///
    /// # Errors
    ///
    /// Propagates daemon failures; a failed removal never blocks the row
    /// delete (the reconcile sweep reaps later, spec 38 section 16).
    async fn remove(&self, row: &DevcontainerRow) -> Result<(), ApiError>;

    /// A parent agent just reported `ready` for the first time: start any of
    /// its children that are still placeholders (spec 38 section 3
    /// start-on-ready ordering; the reconcile sweep remains the safety net).
    /// Fire-and-forget: failures land on the child row status, not the
    /// lifecycle ack. Default no-op for executors without a start lane.
    async fn on_parent_ready(&self, _parent_agent_id: uuid::Uuid) {}
}

/// Process-lifetime executor slot (first use installs, mirroring how the
/// apps lane holds its token signer): the controller is exactly one
/// per replica, and single-replica v1 (spec 08) keeps this trivial.
/// [`AppState`] snapshots it at construction; tests that need to drive
/// the verbs override the snapshot per state.
static EXECUTOR: OnceLock<Arc<dyn DevcontainerExecutor>> = OnceLock::new();

/// Install the devcontainer controller executor at boot. Returns `false`
/// when one is already installed (the first installation wins; boot runs
/// once per process).
#[must_use]
pub fn install_executor(executor: Arc<dyn DevcontainerExecutor>) -> bool {
    EXECUTOR.set(executor).is_ok()
}

fn installed_executor() -> Option<Arc<dyn DevcontainerExecutor>> {
    EXECUTOR.get().cloned()
}

/// Route a parent agent's first `ready` report to the installed controller so
/// its placeholder children start now instead of waiting for the 10-minute
/// sweep (spec 38 section 3 start-on-ready ordering). Spawns so the lifecycle
/// ack never waits on the Docker daemon; a no-op when no controller is
/// installed (the lane is off).
pub(crate) fn notify_parent_ready(parent_agent_id: uuid::Uuid) {
    if let Some(executor) = installed_executor() {
        tokio::spawn(async move { executor.on_parent_ready(parent_agent_id).await });
    }
}

/// The fail-closed management answer while no controller is wired: the
/// `503`-class `LDC01` shape of spec 38 section 12, actionable about what
/// to mount or configure.
fn controller_unavailable() -> ApiError {
    ApiError::from(libredev_common::Error::unavailable(
        "Devcontainer management is unavailable (LDC01): the devcontainer controller is not \
         running. Enable the devcontainers deployment flag and mount the Docker socket, or \
         set devcontainers_docker_host.",
    ))
}

/// The workspace resource authorized through a parent agent's current
/// lineage. Keeping this constructor in one place prevents the initial gate
/// and the pump from accidentally authorizing different coordinates.
fn workspace_resource(facts: &AgentFacts) -> Resource {
    Resource::new(resources::WORKSPACE)
        .with_id(facts.workspace_id)
        .with_owner(facts.owner_id)
        .in_org(facts.organization_id)
}

/// Cheap-clone control surface assembled from [`AppState`] per request,
/// like the workspace and build services.
#[derive(Clone)]
pub struct DevcontainerService {
    pool: PgPool,
    audit: Arc<crate::audit::AuditRecorder>,
    executor: Option<Arc<dyn DevcontainerExecutor>>,
}

impl DevcontainerService {
    /// Construct the service over the process-wide installed executor (or
    /// none, which keeps the management verbs fail-closed).
    #[must_use]
    pub fn new(pool: PgPool, audit: Arc<crate::audit::AuditRecorder>) -> Self {
        Self {
            pool,
            audit,
            executor: installed_executor(),
        }
    }

    /// Test/beta seam: use a specific controller instead of the
    /// process-wide installation (the per-state override, spec 38).
    #[must_use]
    pub fn with_executor(
        pool: PgPool,
        audit: Arc<crate::audit::AuditRecorder>,
        executor: Option<Arc<dyn DevcontainerExecutor>>,
    ) -> Self {
        Self {
            pool,
            audit,
            executor,
        }
    }

    /// # Errors
    ///
    /// Returns `UNAVAILABLE` when the server has no database attached.
    pub fn from_state(state: &AppState) -> Result<Self, ApiError> {
        let Some(pool) = state.db.clone() else {
            return Err(ApiError::from(libredev_common::Error::unavailable(
                "The devcontainer API requires a database connection.",
            )));
        };
        Ok(if state.devcontainer_executor.is_some() {
            Self::with_executor(
                pool,
                state.audit.clone(),
                state.devcontainer_executor.clone(),
            )
        } else {
            Self::new(pool, state.audit.clone())
        })
    }

    /// Resolve the parent agent's workspace facts and run the shared
    /// token-scope plus RBAC gate for one verb (spec 38 section 13).
    async fn authorize_agent(
        &self,
        authz: &Authorizer,
        auth: &AuthContext,
        scope: &str,
        action: Action,
        agent_id: Uuid,
    ) -> Result<AgentFacts, ApiError> {
        auth.require_scope(scope)?;
        let facts = store::agent_facts(&self.pool, agent_id)
            .await
            .map_err(ApiError::from)?
            .ok_or_else(|| ApiError::from(libredev_common::Error::not_found()))?;
        authz.require(action, &workspace_resource(&facts))?;
        Ok(facts)
    }

    /// `GET /agents/{agent_id}/devcontainers`: the parent's children inside
    /// the parent's organization, ordered by name.
    ///
    /// # Errors
    ///
    /// 404 for an unknown parent; 403 on RBAC deny; propagates storage
    /// failures.
    pub async fn list(
        &self,
        authz: &Authorizer,
        auth: &AuthContext,
        agent_id: Uuid,
    ) -> Result<DevcontainerList, ApiError> {
        let facts = self
            .authorize_agent(authz, auth, "read", Action::Read, agent_id)
            .await?;
        let rows = store::list_by_parent_in_workspace(
            &self.pool,
            agent_id,
            facts.organization_id,
            facts.workspace_id,
        )
        .await
        .map_err(ApiError::from)?;
        Ok(DevcontainerList {
            devcontainers: rows.iter().map(DevcontainerRow::to_dto).collect(),
        })
    }

    /// Authorization half of the SSE watch: same gate as list; the stream
    /// itself re-queries the rows it authorized (spec 38 section 18
    /// "replaces a WS watch": events carry the full row).
    ///
    /// # Errors
    ///
    /// 404 for an unknown parent; 403 on RBAC deny; propagates storage
    /// failures.
    pub async fn watch_target(
        &self,
        authz: &Authorizer,
        auth: &AuthContext,
        agent_id: Uuid,
    ) -> Result<AgentFacts, ApiError> {
        self.authorize_agent(authz, auth, "read", Action::Read, agent_id)
            .await
    }

    /// The SSE stream half of the watch, opened only after
    /// [`Self::watch_target`]. The request authorizer, credential, and the
    /// originally authorized workspace resource travel with the pump: a
    /// stream is not a permanent grant.
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn watch_stream(
        &self,
        state: &AppState,
        auth_service: AuthService,
        parent_agent_id: Uuid,
        authz: Authorizer,
        auth: AuthContext,
        resource: Resource,
        poll: Duration,
    ) -> Response {
        watch_response(
            state.clone(),
            auth_service,
            self.pool.clone(),
            parent_agent_id,
            authz,
            auth,
            resource,
            poll,
        )
    }

    /// `POST .../recreate`: the server-side in-place rebuild (spec 38
    /// section 8). The row flips `starting` and clears its error before the
    /// executor runs, so a concurrent reader sees the transition even if
    /// the daemon dies mid-flight; an executor failure parks the row
    /// `error` with the daemon message tail (LDC02 class).
    ///
    /// # Errors
    ///
    /// 404 for a child not owned by the parent (existence hiding); 403 on
    /// RBAC deny; `503` `LDC01` when no controller is wired or the daemon
    /// refuses; propagates storage failures.
    pub async fn recreate(
        &self,
        parts: &Parts,
        authz: &Authorizer,
        auth: &AuthContext,
        agent_id: Uuid,
        id: Uuid,
    ) -> Result<Devcontainer, ApiError> {
        let facts = self
            .authorize_agent(authz, auth, "update", Action::Update, agent_id)
            .await?;
        let row = store::get_child(&self.pool, id, agent_id, facts.organization_id)
            .await
            .map_err(ApiError::from)?
            .ok_or_else(|| ApiError::from(libredev_common::Error::not_found()))?;
        let executor = self.executor.clone().ok_or_else(controller_unavailable)?;
        let before = row.to_dto();
        let _starting = store::set_status(&self.pool, row.id, DevcontainerStatus::Starting, "")
            .await
            .map_err(ApiError::from)?
            .ok_or_else(|| ApiError::from(libredev_common::Error::not_found()))?;
        if let Err(error) = executor.recreate(&row).await {
            tracing::warn!(
                devcontainer_id = %row.id,
                "devcontainer recreate failed; row parked error"
            );
            let message = error_detail(&error);
            if let Err(status_error) =
                store::set_status(&self.pool, row.id, DevcontainerStatus::Error, &message).await
            {
                tracing::warn!(%status_error, "devcontainer error status write failed");
            }
            return Err(error);
        }
        // The executor advances the row through its own store writes; the
        // response reflects the current state, which spec 18 pins at
        // `starting` while the create sequence is still streaming.
        let updated = store::get_child(&self.pool, id, agent_id, facts.organization_id)
            .await
            .map_err(ApiError::from)?
            .unwrap_or(row);
        let dto = updated.to_dto();
        let event = AuditEvent::from_auth(
            parts,
            auth,
            AuditAction::Write,
            audit_resource(&updated).with_target(dto.name.clone()),
        )
        .with_additional(json!({
            "kind": "devcontainer_recreate",
            "workspace_id": updated.workspace_id.to_string(),
            "parent_agent_id": updated.parent_agent_id.to_string(),
            "agent_id": updated.agent_id.to_string(),
            "image": dto.image,
            "image_digest": dto.image_digest,
            "container_id": dto.container_id,
            "status_from": before.status,
            "status_to": dto.status,
        }));
        self.audit.record(&event).await.map_err(audit_failure)?;
        Ok(dto)
    }

    /// `DELETE .../{devcontainer_id}`: explicit child delete (spec 38
    /// section 3). Container removal is attempted first (drain plus
    /// stop plus remove) but never blocks: with the daemon down the row
    /// delete still succeeds and the reconcile sweep reaps the container
    /// (spec 38 section 16's escape hatch).
    ///
    /// # Errors
    ///
    /// 404 for a child not owned by the parent; 403 on RBAC deny;
    /// propagates storage failures.
    pub async fn delete(
        &self,
        parts: &Parts,
        authz: &Authorizer,
        auth: &AuthContext,
        agent_id: Uuid,
        id: Uuid,
    ) -> Result<(), ApiError> {
        let facts = self
            .authorize_agent(authz, auth, "update", Action::Update, agent_id)
            .await?;
        let row = store::get_child(&self.pool, id, agent_id, facts.organization_id)
            .await
            .map_err(ApiError::from)?
            .ok_or_else(|| ApiError::from(libredev_common::Error::not_found()))?;
        if let Some(executor) = self.executor.clone()
            && let Err(error) = executor.remove(&row).await
        {
            tracing::warn!(
                devcontainer_id = %row.id,
                ?error,
                "devcontainer removal failed; row deleted, the reconcile sweep reaps the container"
            );
        }
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|error| libredev_common::Error::from_source("begin", Box::new(error)))?;
        let deleted = store::delete_child_tx(&mut tx, id, agent_id, facts.organization_id)
            .await?
            .ok_or_else(libredev_common::Error::not_found)?;
        tx.commit()
            .await
            .map_err(|error| libredev_common::Error::from_source("commit", Box::new(error)))?;
        let dto = deleted.to_dto();
        let event = AuditEvent::from_auth(
            parts,
            auth,
            AuditAction::Delete,
            audit_resource(&deleted).with_target(dto.name.clone()),
        )
        .with_deleted(true)
        .with_additional(json!({
            "kind": "devcontainer_deleted",
            "workspace_id": deleted.workspace_id.to_string(),
            "parent_agent_id": deleted.parent_agent_id.to_string(),
            "agent_id": deleted.agent_id.to_string(),
            "image": dto.image,
            "image_digest": dto.image_digest,
            "container_id": dto.container_id,
            "status": dto.status,
        }));
        self.audit.record(&event).await.map_err(audit_failure)?;
        Ok(())
    }

    /// Explicit child stop (spec 38 section 13 audits it). No spec-18 route
    /// mounts this verb: the dashboard Stop button and the stop-build
    /// ordering reach it through the DC-BOOT lane; the service half lives
    /// here so the row state machine and audit stay in one module.
    ///
    /// # Errors
    ///
    /// 404 for a child not owned by the parent; 403 on RBAC deny; `503`
    /// `LDC01` when no controller is wired; propagates storage failures.
    pub async fn stop(
        &self,
        parts: &Parts,
        authz: &Authorizer,
        auth: &AuthContext,
        agent_id: Uuid,
        id: Uuid,
    ) -> Result<Devcontainer, ApiError> {
        let facts = self
            .authorize_agent(authz, auth, "update", Action::Update, agent_id)
            .await?;
        let row = store::get_child(&self.pool, id, agent_id, facts.organization_id)
            .await
            .map_err(ApiError::from)?
            .ok_or_else(|| ApiError::from(libredev_common::Error::not_found()))?;
        let executor = self.executor.clone().ok_or_else(controller_unavailable)?;
        let stopping = store::set_status(&self.pool, row.id, DevcontainerStatus::Stopping, "")
            .await
            .map_err(ApiError::from)?
            .ok_or_else(|| ApiError::from(libredev_common::Error::not_found()))?;
        if let Err(error) = executor.stop(&row).await {
            tracing::warn!(devcontainer_id = %row.id, "devcontainer stop failed");
            let message = error_detail(&error);
            if let Err(status_error) =
                store::set_status(&self.pool, row.id, DevcontainerStatus::Error, &message).await
            {
                tracing::warn!(%status_error, "devcontainer error status write failed");
            }
            return Err(error);
        }
        let stopped =
            store::set_container(&self.pool, row.id, None, DevcontainerStatus::Stopped, "")
                .await
                .map_err(ApiError::from)?
                .unwrap_or(stopping);
        let dto = stopped.to_dto();
        let event = AuditEvent::from_auth(
            parts,
            auth,
            AuditAction::Stop,
            audit_resource(&stopped).with_target(dto.name.clone()),
        )
        .with_additional(json!({
            "kind": "devcontainer_stopped",
            "workspace_id": stopped.workspace_id.to_string(),
            "parent_agent_id": stopped.parent_agent_id.to_string(),
            "agent_id": stopped.agent_id.to_string(),
            "container_id": dto.container_id,
        }));
        self.audit.record(&event).await.map_err(audit_failure)?;
        Ok(dto)
    }
}

/// The wire message tail of an [`ApiError`] for the row `error` column
/// (the detail keeps the LDC-code class visible to watchers).
fn error_detail(error: &ApiError) -> String {
    let detail = error
        .error
        .detail()
        .unwrap_or_else(|| error.error.message().to_owned());
    if detail.is_empty() {
        error.error.message().to_owned()
    } else {
        detail
    }
}

/// Durable audit failures are 500s with the store detail (mirrors the
/// users-lane recorder helper).
fn audit_failure(error: crate::audit::AuditError) -> ApiError {
    ApiError::from(libredev_common::Error::internal("Audit recording failed.").with_detail(error))
}

/// The shared audit-resource builder: resource `devcontainer`, org from the
/// row, ids and the name only (spec 38 section 13: diffs carry ids, image,
/// digest, container id, and status transitions, never tokens).
fn audit_resource(row: &DevcontainerRow) -> AuditResource {
    AuditResource::new(AuditResourceType::from(AUDIT_RESOURCE), row.id.to_string())
        .in_organization(row.organization_id)
}

/// Default SSE poll cadence for the watch (same shape as the build-log
/// pump: one long-lived response, query-then-check inside).
pub const DEFAULT_WATCH_POLL: Duration = Duration::from_millis(1_000);

/// Poll budget per HTTP response: the stream ends after this many timed
/// polling rounds and the client reconnects (bounded responses keep the single-process
/// v1 server honest about long-lived connections; mirrors the capped
/// build-log pump). This is a response bound, never a revocation grace
/// period: every pass, including a queued DTO emission, re-authorizes.
const WATCH_POLLS_PER_REQUEST: u32 = 300;

/// Bound on serialized DTO bytes queued for one HTTP response. The bound
/// also bounds the pending queue; exceeding it is a terminal resync rather
/// than an unbounded buffer or a silently truncated DTO stream.
const WATCH_MAX_BYTES_PER_REQUEST: usize = 1024 * 1024;
const DEVCONTAINER_FRAME_OVERHEAD: usize = "event: devcontainer\ndata: \n\n".len();

fn watch_poll_exhausted(polls: u32) -> bool {
    polls >= WATCH_POLLS_PER_REQUEST
}

/// Test seam: watch cadence rides as a request extension so tests shorten
/// it (mirrors the builds lane's log-poll extension).
#[derive(Debug, Clone, Copy)]
pub struct WatchPollInterval(pub Duration);

#[derive(Debug)]
enum WatchAuthFailure {
    /// The credential, workspace, or RBAC decision no longer permits the
    /// stream. This is a normal terminal resync, not a backend outage.
    Denied,
    /// A credential/facts/grant lookup failed and continuity cannot be
    /// established.
    Backend(String),
}

impl WatchAuthFailure {
    fn resync_reason(&self) -> &'static str {
        match self {
            Self::Denied => sse::resync_reason::WORKSPACE_CHANGED,
            Self::Backend(_) => sse::resync_reason::BACKEND,
        }
    }
}

#[derive(Debug)]
enum WatchFrameError {
    Overflow,
    Serialization(IoError),
}

/// Refresh the credential projection without retaining the raw bearer
/// secret in the pump. The request already verified the secret; each pass
/// re-reads the same token id and user so revocation, expiry, scope and
/// resource-allow-list changes take effect without another password or
/// token verification round trip.
async fn refresh_watch_auth(
    auth_service: &AuthService,
    auth: &AuthContext,
) -> Result<AuthContext, WatchAuthFailure> {
    let store = auth_service.store();
    let token = store
        .find_token_by_id(&auth.token.id)
        .await
        .map_err(|error| WatchAuthFailure::Backend(error.to_string()))?
        .ok_or(WatchAuthFailure::Denied)?;
    let now = chrono::Utc::now();
    if token.user_id != auth.user.id
        || token.kind != auth.token.kind
        || token.revoked_at.is_some()
        || token.pending_mfa
        || token.expires_at <= now
        || token.absolute_expires_at.is_some_and(|expiry| expiry <= now)
    {
        return Err(WatchAuthFailure::Denied);
    }
    let user = store
        .find_user_by_id(auth.user.id)
        .await
        .map_err(|error| WatchAuthFailure::Backend(error.to_string()))?
        .ok_or(WatchAuthFailure::Denied)?;
    if user.id != auth.user.id
        || user.status == UserStatus::Suspended
        || (user.login_type == AuthMethod::None && token.kind != TokenKind::Pat)
    {
        return Err(WatchAuthFailure::Denied);
    }
    Ok(AuthContext {
        user,
        token,
        transport: auth.transport,
    })
}

/// Re-resolve the parent lineage and authorize the upcoming read. The
/// previous authorizer is a continuity check only; the fresh authorizer is
/// authoritative, so a cached grant can never authorize a new poll.
#[allow(clippy::too_many_arguments)]
async fn authorize_watch_pass(
    state: &AppState,
    auth_service: &AuthService,
    pool: &PgPool,
    auth: &AuthContext,
    previous_authz: &Authorizer,
    resource: &Resource,
    parent_agent_id: Uuid,
) -> Result<(AuthContext, Authorizer, AgentFacts), WatchAuthFailure> {
    let fresh_auth = refresh_watch_auth(auth_service, auth).await?;
    let facts = store::agent_facts(pool, parent_agent_id)
        .await
        .map_err(|error| WatchAuthFailure::Backend(error.to_string()))?
        .ok_or(WatchAuthFailure::Denied)?;
    let current = workspace_resource(&facts);
    if current.id != resource.id
        || current.owner != resource.owner
        || current.organization != resource.organization
    {
        return Err(WatchAuthFailure::Denied);
    }
    fresh_auth
        .require_scope("read")
        .map_err(|_| WatchAuthFailure::Denied)?;
    previous_authz
        .require(Action::Read, resource)
        .map_err(|_| WatchAuthFailure::Denied)?;
    let fresh_authz = Authorizer::from_context(state, &fresh_auth)
        .await
        .map_err(|error| {
            WatchAuthFailure::Backend(error.error.message().to_owned())
        })?;
    fresh_authz
        .require(Action::Read, &current)
        .map_err(|_| WatchAuthFailure::Denied)?;
    Ok((fresh_auth, fresh_authz, facts))
}

struct WatchState {
    app: AppState,
    auth_service: AuthService,
    pool: PgPool,
    parent_agent_id: Uuid,
    auth: AuthContext,
    authz: Authorizer,
    resource: Resource,
    interval: Duration,
    seen: HashMap<Uuid, chrono::DateTime<chrono::Utc>>,
    pending: VecDeque<Event>,
    polls: u32,
    bytes: usize,
}

/// Serialize one DTO and account for its complete SSE frame. Keeping the
/// limit as an argument makes the bound directly unit-testable without
/// changing production configuration or the route surface.
fn devcontainer_event(
    row: &DevcontainerRow,
    used_bytes: usize,
    byte_limit: usize,
) -> Result<(Event, usize), WatchFrameError> {
    let payload = serde_json::to_string(&row.to_dto())
        .map_err(|error| WatchFrameError::Serialization(IoError::other(error)))?;
    let frame_bytes = payload
        .len()
        .saturating_add(DEVCONTAINER_FRAME_OVERHEAD);
    if used_bytes.saturating_add(frame_bytes) > byte_limit {
        return Err(WatchFrameError::Overflow);
    }
    Ok((
        Event::default().event("devcontainer").data(payload),
        frame_bytes,
    ))
}

/// Build the watch SSE response. Every unfold pass refreshes the credential,
/// parent facts, workspace identity, scope and RBAC decision before either a
/// database read or a queued DTO emission. Pending DTOs therefore cannot
/// bypass a revocation that happened between frames. Backend and authorization
/// failures use the shared terminal `resync` vocabulary; clients must re-list
/// and open a freshly authorized connection.
#[allow(clippy::too_many_arguments)]
fn watch_response(
    app: AppState,
    auth_service: AuthService,
    pool: PgPool,
    parent_agent_id: Uuid,
    authz: Authorizer,
    auth: AuthContext,
    resource: Resource,
    interval: Duration,
) -> Response {
    let initial = WatchState {
        app,
        auth_service,
        pool,
        parent_agent_id,
        auth,
        authz,
        resource,
        interval,
        seen: HashMap::new(),
        pending: VecDeque::new(),
        polls: 0,
        bytes: 0,
    };
    let stream = futures_util::stream::unfold(initial, |mut state| async move {
        if watch_poll_exhausted(state.polls) {
            return None;
        }
        let (fresh_auth, fresh_authz, facts) =
            match authorize_watch_pass(
                &state.app,
                &state.auth_service,
                &state.pool,
                &state.auth,
                &state.authz,
                &state.resource,
                state.parent_agent_id,
            )
            .await
            {
                Ok(authorized) => authorized,
                Err(error) => {
                    if let WatchAuthFailure::Backend(message) = &error {
                        tracing::warn!(%message, "devcontainer watch authorization failed");
                    }
                    state.pending.clear();
                    state.polls = WATCH_POLLS_PER_REQUEST;
                    return Some((Ok(sse::resync_frame(error.resync_reason())), state));
                }
            };
        state.auth = fresh_auth;
        state.authz = fresh_authz;

        // A queued frame is still an emission: it has just passed the same
        // fresh gate, and no list query is needed for this pass.
        if let Some(event) = state.pending.pop_front() {
            return Some((Ok(event), state));
        }

        let rows = match store::list_by_parent_in_workspace(
            &state.pool,
            state.parent_agent_id,
            facts.organization_id,
            facts.workspace_id,
        )
        .await
        {
            Ok(rows) => rows,
            Err(error) => {
                tracing::warn!(%error, "devcontainer watch row read failed");
                state.pending.clear();
                state.polls = WATCH_POLLS_PER_REQUEST;
                return Some((
                    Ok(sse::resync_frame(sse::resync_reason::BACKEND)),
                    state,
                ));
            }
        };

        let has_changes = rows.iter().any(|row| {
            state
                .seen
                .get(&row.id)
                .is_none_or(|seen_at| *seen_at < row.updated_at)
        });
        if has_changes {
            // The row read and the authorization are separate database
            // operations. Re-check after the read as well, so a revocation
            // landing during that read cannot turn its rows into DTOs.
            let (fresh_auth, fresh_authz, _) = match authorize_watch_pass(
                &state.app,
                &state.auth_service,
                &state.pool,
                &state.auth,
                &state.authz,
                &state.resource,
                state.parent_agent_id,
            )
            .await
            {
                Ok(authorized) => authorized,
                Err(error) => {
                    if let WatchAuthFailure::Backend(message) = &error {
                        tracing::warn!(%message, "devcontainer watch post-read authorization failed");
                    }
                    state.pending.clear();
                    state.polls = WATCH_POLLS_PER_REQUEST;
                    return Some((Ok(sse::resync_frame(error.resync_reason())), state));
                }
            };
            state.auth = fresh_auth;
            state.authz = fresh_authz;
        }

        for row in rows {
            let changed = state
                .seen
                .get(&row.id)
                .is_none_or(|seen_at| *seen_at < row.updated_at);
            if !changed {
                continue;
            }
            let (event, frame_bytes) = match devcontainer_event(
                &row,
                state.bytes,
                WATCH_MAX_BYTES_PER_REQUEST,
            ) {
                Ok(frame) => frame,
                Err(WatchFrameError::Overflow) => {
                    state.pending.clear();
                    state.polls = WATCH_POLLS_PER_REQUEST;
                    return Some((
                        Ok(sse::resync_frame(sse::resync_reason::OVERFLOW)),
                        state,
                    ));
                }
                Err(WatchFrameError::Serialization(error)) => {
                    tracing::warn!(%error, "devcontainer watch DTO did not serialize");
                    state.pending.clear();
                    state.polls = WATCH_POLLS_PER_REQUEST;
                    return Some((Err(error), state));
                }
            };
            state.bytes = state.bytes.saturating_add(frame_bytes);
            state.seen.insert(row.id, row.updated_at);
            state.pending.push_back(event);
        }
        if let Some(event) = state.pending.pop_front() {
            return Some((Ok(event), state));
        }

        let next_polls = state.polls.saturating_add(1);
        if watch_poll_exhausted(next_polls) {
            return None;
        }
        tokio::time::sleep(state.interval).await;
        state.polls = next_polls;
        Some((Ok(Event::default().comment("tick")), state))
    });
    Sse::new(stream)
        .keep_alive(KeepAlive::new().interval(interval).text("ping"))
        .into_response()
}

async fn list_handler(
    State(state): State<AppState>,
    authz: Authorizer,
    auth: AuthContext,
    Path(agent_id): Path<Uuid>,
) -> Result<Json<DevcontainerList>, ApiError> {
    let service = DevcontainerService::from_state(&state)?;
    Ok(Json(service.list(&authz, &auth, agent_id).await?))
}

async fn watch_handler(
    State(state): State<AppState>,
    Extension(poll): Extension<WatchPollInterval>,
    authz: Authorizer,
    auth: AuthContext,
    auth_service: AuthService,
    Path(agent_id): Path<Uuid>,
) -> Result<Response, ApiError> {
    let service = DevcontainerService::from_state(&state)?;
    let facts = service.watch_target(&authz, &auth, agent_id).await?;
    let resource = workspace_resource(&facts);
    Ok(service.watch_stream(
        &state,
        auth_service,
        agent_id,
        authz,
        auth,
        resource,
        poll.0,
    ))
}

async fn recreate_handler(
    State(state): State<AppState>,
    authz: Authorizer,
    auth: AuthContext,
    parts: Parts,
    Path((agent_id, devcontainer_id)): Path<(Uuid, Uuid)>,
) -> Result<Json<Devcontainer>, ApiError> {
    let service = DevcontainerService::from_state(&state)?;
    Ok(Json(
        service
            .recreate(&parts, &authz, &auth, agent_id, devcontainer_id)
            .await?,
    ))
}

async fn delete_handler(
    State(state): State<AppState>,
    authz: Authorizer,
    auth: AuthContext,
    parts: Parts,
    Path((agent_id, devcontainer_id)): Path<(Uuid, Uuid)>,
) -> Result<StatusCode, ApiError> {
    let service = DevcontainerService::from_state(&state)?;
    service
        .delete(&parts, &authz, &auth, agent_id, devcontainer_id)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// The devcontainer routes (paths relative to `/api/v1`).
pub fn routes() -> Router<AppState> {
    routes_with_watch_poll(DEFAULT_WATCH_POLL)
}

/// Variant with a custom SSE cadence; tests pass a short interval.
pub fn routes_with_watch_poll(interval: Duration) -> Router<AppState> {
    Router::new()
        .route("/agents/{agent_id}/devcontainers", get(list_handler))
        .route("/agents/{agent_id}/devcontainers/watch", get(watch_handler))
        .route(
            "/agents/{agent_id}/devcontainers/{devcontainer_id}/recreate",
            post(recreate_handler),
        )
        .route(
            "/agents/{agent_id}/devcontainers/{devcontainer_id}",
            delete(delete_handler),
        )
        .layer(AddExtensionLayer::new(WatchPollInterval(interval)))
}

/// Test-only executor recorder: unit tests install a recorder on a
/// service (or the process slot through [`install_executor`]) and assert
/// the call sequence. A pass-through recorder returns `Ok` without
/// touching the row; a failing recorder answers the LDC01 class.
#[cfg(test)]
mod test_support {
    use std::sync::Mutex;

    use super::*;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Call {
        Recreate,
        Stop,
        Remove,
    }

    pub struct RecordingExecutor {
        fail: bool,
        calls: Mutex<Vec<Call>>,
    }

    impl RecordingExecutor {
        #[must_use]
        pub fn new(fail: bool) -> Arc<Self> {
            Arc::new(Self {
                fail,
                calls: Mutex::new(Vec::new()),
            })
        }

        #[must_use]
        pub fn calls(&self) -> Vec<Call> {
            self.calls.lock().expect("calls lock").clone()
        }

        fn refuse(&self) -> Result<(), ApiError> {
            if self.fail {
                return Err(ApiError::from(libredev_common::Error::unavailable(
                    "LDC01: recording executor refuses",
                )));
            }
            Ok(())
        }
    }

    #[async_trait]
    impl DevcontainerExecutor for RecordingExecutor {
        async fn recreate(&self, _row: &DevcontainerRow) -> Result<(), ApiError> {
            self.calls.lock().expect("calls lock").push(Call::Recreate);
            self.refuse()
        }

        async fn stop(&self, _row: &DevcontainerRow) -> Result<(), ApiError> {
            self.calls.lock().expect("calls lock").push(Call::Stop);
            self.refuse()
        }

        async fn remove(&self, _row: &DevcontainerRow) -> Result<(), ApiError> {
            self.calls.lock().expect("calls lock").push(Call::Remove);
            self.refuse()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::{Call, RecordingExecutor};
    use super::*;

    fn sample_row() -> DevcontainerRow {
        DevcontainerRow {
            id: Uuid::now_v7(),
            organization_id: Uuid::now_v7(),
            workspace_id: Uuid::now_v7(),
            parent_agent_id: Uuid::now_v7(),
            agent_id: Uuid::now_v7(),
            name: "ide".into(),
            workspace_folder: "/work/ide".into(),
            config_path: "/work/ide/.devcontainer/devcontainer.json".into(),
            image: "mcr.microsoft.com/devcontainers/base:debian".into(),
            image_digest: None,
            config_hash: "sha256:test".into(),
            container_id: None,
            status: "running".into(),
            error: String::new(),
            dirty: false,
            cpu_limit_milli: None,
            memory_limit_mb: None,
            forward_ports: Vec::new(),
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
        }
    }

    #[test]
    fn audit_resource_uses_extension_value() {
        let row = sample_row();
        let resource = audit_resource(&row);
        assert_eq!(
            resource.resource_type,
            AuditResourceType::Other("devcontainer".into())
        );
        assert_eq!(resource.resource_id, row.id.to_string());
        assert_eq!(resource.organization_id, Some(row.organization_id));
    }

    #[test]
    fn watch_poll_bound_has_an_exact_terminal_boundary() {
        assert!(!watch_poll_exhausted(WATCH_POLLS_PER_REQUEST - 1));
        assert!(watch_poll_exhausted(WATCH_POLLS_PER_REQUEST));
        assert!(watch_poll_exhausted(WATCH_POLLS_PER_REQUEST + 1));
    }

    #[test]
    fn watch_byte_bound_rejects_the_frame_that_would_cross_it() {
        let row = sample_row();
        let (_, frame_bytes) = devcontainer_event(&row, 0, usize::MAX)
            .expect("a normal DTO fits an effectively unlimited budget");
        assert!(frame_bytes > DEVCONTAINER_FRAME_OVERHEAD);
        assert!(
            devcontainer_event(&row, 0, frame_bytes).is_ok(),
            "the exact boundary remains emittable"
        );
        assert!(
            matches!(
                devcontainer_event(&row, 1, frame_bytes),
                Err(WatchFrameError::Overflow)
            ),
            "one additional byte must not create an unbounded queue"
        );

        let mut oversized = sample_row();
        oversized.error = "x".repeat(WATCH_MAX_BYTES_PER_REQUEST);
        assert!(
            matches!(
                devcontainer_event(&oversized, 0, WATCH_MAX_BYTES_PER_REQUEST),
                Err(WatchFrameError::Overflow)
            ),
            "the production byte ceiling rejects an oversized DTO"
        );
    }

    #[test]
    fn dto_status_wire_matches_0016_vocabulary() {
        for raw in [
            "starting", "running", "stopping", "stopped", "deleting", "error",
        ] {
            let status = store::status_from_str(raw);
            assert_eq!(store::status_to_str(status), raw);
        }
        // Unrecognized stored values surface as Unknown, never a panic.
        assert_eq!(store::status_from_str("weird"), DevcontainerStatus::Unknown);
    }

    #[tokio::test]
    async fn executor_trait_is_object_safe_and_records() {
        let recorder = RecordingExecutor::new(false);
        let executor: Arc<dyn DevcontainerExecutor> =
            Arc::clone(&recorder) as Arc<dyn DevcontainerExecutor>;
        let row = sample_row();
        executor.recreate(&row).await.expect("pass-through");
        executor.stop(&row).await.expect("pass-through");
        executor.remove(&row).await.expect("pass-through");
        assert_eq!(
            recorder.calls(),
            vec![Call::Recreate, Call::Stop, Call::Remove]
        );
    }

    #[tokio::test]
    async fn failing_executor_surfaces_the_ldc01_class() {
        let recorder = RecordingExecutor::new(true);
        let executor: Arc<dyn DevcontainerExecutor> =
            Arc::clone(&recorder) as Arc<dyn DevcontainerExecutor>;
        let error = executor
            .recreate(&sample_row())
            .await
            .expect_err("refusing executor");
        assert_eq!(error.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(
            error.error.message().contains("LDC01"),
            "message keeps the LDC code: {}",
            error.error.message()
        );
        assert_eq!(recorder.calls(), vec![Call::Recreate]);
    }
}
