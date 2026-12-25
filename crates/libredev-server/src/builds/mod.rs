//! Workspace build API (spec 02 route catalog, spec 05 build state machine).
//!
//! Routes: `POST/GET /workspaces/{id}/builds` (start/stop/delete enqueue with
//! template-version pinning and the active-build guard), `GET /builds/{id}`
//! (with the provisioned-resources fan-out embedded),
//! `GET /builds/{id}/resources` (the same fan-out as a bare array),
//! `GET /builds/{id}/secrets` as value-free workspace-secret metadata,
//! `GET /builds/{id}/logs` as poll-based SSE, timing reads for an exact build
//! or the latest workspace build, and the provisioner-state
//! surface `GET/PUT /builds/{id}/state`: the raw Terraform state debug read
//! and the guarded corrupted-state escape hatch. The state blob embeds
//! provider credentials and minted agent tokens, so it is gated on the
//! dedicated `workspace_build_state` permission (no built-in role holds it;
//! only the deployment owner or an explicitly granted role does) rather than
//! on workspace read, and both directions answer `Cache-Control: no-store`.
//! Replacement additionally requires the workspace-name confirmation echo,
//! a non-empty audit reason, a syntactically valid Terraform v4 document,
//! and a terminal latest build, and it records an audit event whose diff
//! carries only non-secret fingerprints — never state bytes.
//!
//! The completion projection lives in [`project`]: nothing in the current
//! provisionerd store terminalizes into workspace tables, so the projector is
//! exposed as a standalone seam (called from the daemon-transport lane after
//! `complete_job`/`fail_job`, or run as a sweeper).

pub(crate) mod cancel_policy;
pub mod enqueue;
pub(crate) mod parameters;
pub mod project;
pub(crate) mod store;
pub mod timings;

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io::Error as IoError;
use std::sync::Arc;
use std::time::Duration;

use axum::Json;
use axum::Router;
use axum::extract::{Extension, Path, Query, State};
use axum::http::HeaderMap;
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use base64::Engine as _;
use futures_util::stream;
use libredev_crypto::envelope::Keyring;
use serde_json::{Value, json};
use sqlx::PgPool;
use tower_http::add_extension::AddExtensionLayer;
use uuid::Uuid;

use libredev_provisionerd::store::{DbStore as _, PgStore, StoreError};
use libredev_types::builds::{
    BuildReason, CreateBuildRequest, Transition, WorkspaceBuildSecretView,
};
use libredev_types::jobs::{JobLog, JobStatus};
use libredev_types::resources::BuildResource;

use crate::ApiError;
use crate::AppState;
use crate::audit::{AuditAction, AuditDiffField, AuditEvent, AuditResource, AuditResourceType};
use crate::authn::AuthContext;
use crate::authorization::{Action, Resource, resources};
use crate::workspaces::{self, store as ws_store};

use store::BuildRow;

pub use project::{AgentTokenHasher, BuildProjector, PepperedAgentTokenHasher};
pub use store::{AGENT_LIVE_SQL, AGENT_STATUS_SQL, BuildView, JobView};

/// Default SSE log poll interval; the query-then-check loop is the documented
/// transport (spec 02 lists build logs as a stream; polling inside one
/// long-lived SSE response avoids a LISTEN/NOTIFY pool per viewer).
pub const DEFAULT_LOG_POLL: Duration = Duration::from_millis(500);

/// Test seam: SSE cadence rides as a request extension so tests shorten it.
#[derive(Debug, Clone, Copy)]
pub struct LogPollInterval(pub Duration);

/// The canonical empty Terraform JSON state document (state format v4) that
/// a state *reset* writes. Mirrors the escape-hatch precedent of a minimal
/// valid document: the next build plans from zero resources without tofu
/// rejecting the file shape, and `updated_at` stamping keeps the projection
/// replay guard from resurrecting the previous state.
pub const EMPTY_TERRAFORM_STATE: &[u8] = br#"{"version":4,"terraform_version":"1.0.0","lineage":"libredev-build-state-reset","resources":[]}"#;

/// Upper bound for a replacement state document (8 MiB). Terraform states of
/// healthy workspaces stay orders of magnitude below this; the cap keeps the
/// escape hatch from storing an oversized blob that every later build copies
/// forward.
pub const MAX_BUILD_STATE_BYTES: usize = 8 * 1024 * 1024;

/// Upper bound for the audit reason accompanying a state replacement.
pub const MAX_BUILD_STATE_REASON_CHARS: usize = 512;

/// `GET /builds/{id}/state` / `PUT /builds/{id}/state` response envelope.
/// Raw state bytes ride base64 so corrupted (non-UTF-8) payloads survive the
/// round trip; `state` carries the parsed document only when it is valid
/// JSON, and `corrupted`/`parse_error` name the defect honestly instead of
/// pretending an unreadable state is empty.
#[derive(Debug, serde::Serialize)]
pub struct BuildStateView {
    pub build_id: Uuid,
    pub workspace_id: Uuid,
    pub build_number: i32,
    /// Stored provisioner-job status vocabulary (pending/running/...).
    pub job_status: String,
    /// Where the returned bytes came from: `projected`, `terminal_payload`,
    /// `empty`, or `replaced` (the escape-hatch response).
    pub source: String,
    pub size_bytes: usize,
    /// SHA-256 of the state bytes, hex. The fingerprint the audit trail and
    /// operators compare; the bytes themselves are never logged.
    pub sha256: String,
    /// True when non-empty bytes are not a Terraform v4 JSON document.
    pub corrupted: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parse_error: Option<String>,
    /// Parsed state document; absent when the bytes are not valid JSON.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state: Option<Value>,
    /// Standard-base64 of the raw state bytes (possibly empty).
    pub state_base64: String,
    /// Only on `PUT`: fingerprint of the state the replacement overwrote.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previous_sha256: Option<String>,
}

/// `PUT /builds/{id}/state` request. The escape hatch is never a bare write:
/// `confirm` must echo the workspace name, `reason` is required and audited,
/// and `state` (standard base64) replaces the pin — omitted or empty means
/// reset to the canonical empty document, never "store empty bytes".
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplaceBuildStateRequest {
    pub confirm: String,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
}

impl std::fmt::Debug for ReplaceBuildStateRequest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ReplaceBuildStateRequest")
            .field("confirm", &self.confirm)
            .field("reason", &self.reason)
            .field("state", &self.state.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

/// Non-secret facts the audit event records about one replacement. The
/// state bytes and their base64 form never enter this type.
pub(crate) struct StateReplacementAudit {
    pub organization_id: Uuid,
    pub workspace_name: String,
    pub previous_sha256: String,
    pub previous_size_bytes: usize,
    pub new_sha256: String,
    pub new_size_bytes: usize,
    pub reason: String,
}

fn sha256_hex(bytes: &[u8]) -> String {
    ring::digest::digest(&ring::digest::SHA256, bytes)
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Classify stored state bytes for the read envelope. Empty bytes are an
/// honest empty (not corruption); any non-empty payload that is not a JSON
/// object with `version: 4` is reported corrupted with a parse note, while
/// the raw base64 always round-trips for repair.
fn classify_state(bytes: &[u8]) -> (bool, Option<String>, Option<Value>) {
    if bytes.is_empty() {
        return (false, None, None);
    }
    let value: Value = match serde_json::from_slice(bytes) {
        Ok(value) => value,
        Err(error) => {
            return (
                true,
                Some(format!("state is not valid JSON: {error}")),
                None,
            );
        }
    };
    if !value.is_object() {
        return (
            true,
            Some("state JSON must be an object".to_owned()),
            Some(value),
        );
    }
    let version = value.get("version").and_then(Value::as_i64);
    if version != Some(4) {
        return (
            true,
            Some(format!(
                "state must use Terraform JSON state format v4 (found {})",
                match version {
                    Some(found) => found.to_string(),
                    None => "no version field".to_owned(),
                }
            )),
            Some(value),
        );
    }
    if let Some(state_resources) = value.get("resources")
        && !state_resources.is_array()
    {
        return (
            true,
            Some("state resources must be an array".to_owned()),
            Some(value),
        );
    }
    (false, None, Some(value))
}

/// Validate and canonicalize a replacement payload. `None` (or blank) is the
/// documented reset spelling and becomes [`EMPTY_TERRAFORM_STATE`]; anything
/// else must base64-decode to a Terraform v4 JSON document within
/// [`MAX_BUILD_STATE_BYTES`]. Returns the exact bytes to store.
fn validate_replacement_state(encoded: Option<&str>) -> Result<Vec<u8>, libredev_common::Error> {
    let Some(encoded) = encoded else {
        return Ok(EMPTY_TERRAFORM_STATE.to_vec());
    };
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .map_err(|error| {
            libredev_common::Error::validation("state must be standard base64.")
                .with_validation("state", format!("invalid base64: {error}"))
        })?;
    if bytes.len() > MAX_BUILD_STATE_BYTES {
        return Err(libredev_common::Error::validation(format!(
            "replacement state exceeds the {} byte limit.",
            MAX_BUILD_STATE_BYTES
        ))
        .with_validation("state", "document too large"));
    }
    if bytes.iter().all(u8::is_ascii_whitespace) {
        return Ok(EMPTY_TERRAFORM_STATE.to_vec());
    }
    let (corrupted, parse_error, _) = classify_state(&bytes);
    if corrupted {
        return Err(libredev_common::Error::validation(format!(
            "replacement state must be a valid Terraform v4 JSON state document: {}",
            parse_error.unwrap_or_default()
        ))
        .with_validation("state", "expected a Terraform v4 JSON state document"));
    }
    Ok(bytes)
}

/// Validate the audit reason: required, non-blank, length-capped so the
/// escape hatch cannot smuggle a state document into the audit description.
fn validate_replacement_reason(reason: &str) -> Result<String, libredev_common::Error> {
    let trimmed = reason.trim();
    if trimmed.is_empty() {
        return Err(libredev_common::Error::validation(
            "A reason is required and recorded in the audit log.",
        )
        .with_validation("reason", "non-empty audit reason required"));
    }
    if trimmed.chars().count() > MAX_BUILD_STATE_REASON_CHARS {
        return Err(libredev_common::Error::validation(format!(
            "reason exceeds {MAX_BUILD_STATE_REASON_CHARS} characters."
        ))
        .with_validation("reason", "too long"));
    }
    Ok(trimmed.to_owned())
}

/// Audit diff for one replacement: the change fact (secret-marked, so the
/// engine never stores old/new values) plus non-secret fingerprints.
fn state_replacement_diff(audit: &StateReplacementAudit) -> BTreeMap<String, AuditDiffField> {
    let mut diff = BTreeMap::new();
    diff.insert(
        "provisioner_state".to_owned(),
        AuditDiffField {
            old: None,
            new: None,
            secret: true,
        },
    );
    diff.insert(
        "provisioner_state_sha256".to_owned(),
        AuditDiffField {
            old: Some(json!(audit.previous_sha256)),
            new: Some(json!(audit.new_sha256)),
            secret: false,
        },
    );
    diff.insert(
        "provisioner_state_bytes".to_owned(),
        AuditDiffField {
            old: Some(json!(audit.previous_size_bytes)),
            new: Some(json!(audit.new_size_bytes)),
            secret: false,
        },
    );
    diff
}

/// Cheap-clone build control surface assembled from [`AppState`] per request.
#[derive(Clone)]
pub struct BuildService {
    pool: PgPool,
    access_url: String,
    parameter_keyring: Option<Arc<Keyring>>,
    /// Value-free metadata reads use the booted secrets service only after
    /// the existing build/workspace read authorization has succeeded.
    secrets: Option<Arc<crate::secrets::SecretsService>>,
    /// `agent.disconnect_grace`: the silent-loss window the status
    /// projection applies (see `store::AGENT_STATUS_SQL`).
    disconnect_grace: std::time::Duration,
}

impl BuildService {
    #[must_use]
    pub fn new(pool: PgPool, access_url: impl Into<String>) -> Self {
        Self {
            pool,
            access_url: access_url.into(),
            parameter_keyring: None,
            secrets: None,
            disconnect_grace: libredev_config::AgentConfig::default().disconnect_grace,
        }
    }

    /// Override the connection grace used by the agent status projection.
    #[must_use]
    pub fn with_disconnect_grace(mut self, disconnect_grace: std::time::Duration) -> Self {
        self.disconnect_grace = disconnect_grace;
        self
    }

    /// Supply the deployment envelope keyring for sensitive build inputs.
    /// `from_state` installs the booted secrets service keyring automatically.
    #[must_use]
    pub fn with_parameter_keyring(mut self, keyring: Arc<Keyring>) -> Self {
        self.parameter_keyring = Some(keyring);
        self
    }

    fn with_secrets_service(mut self, secrets: Arc<crate::secrets::SecretsService>) -> Self {
        self.secrets = Some(secrets);
        self
    }

    /// # Errors
    ///
    /// Returns `UNAVAILABLE` when the server has no database attached.
    pub fn from_state(state: &AppState) -> Result<Self, ApiError> {
        let Some(pool) = state.db.clone() else {
            return Err(ApiError::from(libredev_common::Error::unavailable(
                "The build API requires a database connection.",
            )));
        };
        let access_url = state
            .config
            .access_url
            .as_ref()
            .map_or_else(String::new, std::string::ToString::to_string);
        let service = Self::new(pool, access_url)
            .with_disconnect_grace(state.config.agent.disconnect_grace);
        Ok(match state.secrets.as_ref() {
            Some(secrets) => service
                .with_parameter_keyring(secrets.keyring())
                .with_secrets_service(Arc::clone(secrets)),
            None => service,
        })
    }

    /// `POST /workspaces/{id}/builds` (spec 05 `wsbuilder` subset): the API
    /// enforces the active-build guard only; semantic gating (start-when-
    /// started) stays with clients and the scheduler.
    ///
    /// # Errors
    ///
    /// 400 for unsupported shapes, 404 for invisible workspaces/builds, 403
    /// when a readable workspace lacks the transition grant, and 409 while a
    /// build is active; propagates storage failures.
    pub async fn create_build(
        &self,
        auth: &AuthContext,
        workspace_id: Uuid,
        request: &CreateBuildRequest,
    ) -> Result<BuildView, libredev_common::Error> {
        let action = match request.transition {
            Transition::Start => {
                auth.require_scope("workspace:start")
                    .map_err(|error| error.error)?;
                Action::Start
            }
            Transition::Stop => {
                auth.require_scope("workspace:stop")
                    .map_err(|error| error.error)?;
                Action::Stop
            }
            Transition::Delete => {
                auth.require_scope("workspace:stop")
                    .map_err(|error| error.error)?;
                Action::Delete
            }
            Transition::Unknown => {
                return Err(libredev_common::Error::validation("Unknown transition.")
                    .with_validation("transition", "start, stop, or delete required"));
            }
        };
        if request.dry_run {
            return Err(libredev_common::Error::validation(
                "Dry runs use the template dry-run API, not workspace builds.",
            )
            .with_validation("dry_run", "unsupported here"));
        }
        if request.orphan && request.transition != Transition::Delete {
            return Err(
                libredev_common::Error::validation("orphan requires transition delete.")
                    .with_validation("orphan", "only valid with delete"),
            );
        }
        let custom_state = match request.state.as_deref() {
            Some(encoded) => base64::engine::general_purpose::STANDARD
                .decode(encoded)
                .map_err(|_| {
                    libredev_common::Error::validation("state must be standard base64.")
                        .with_validation("state", "invalid base64")
                })
                .map(Some)?,
            None => None,
        };

        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|error| libredev_common::Error::from_source("begin", Box::new(error)))?;
        let workspace = ws_store::lock_workspace_for_update(&mut tx, workspace_id)
            .await?
            .ok_or_else(libredev_common::Error::not_found)?;
        workspaces::require_workspace_action(&self.pool, auth, &workspace, action).await?;
        let build_number = store::next_build_number(&mut tx, workspace_id).await?;

        let pin = ws_store::latest_build_pin(&mut tx, workspace_id).await?;
        let template = ws_store::fetch_template(&self.pool, workspace.template_id)
            .await?
            .ok_or_else(libredev_common::Error::not_found)?;
        // Re-pinning the version already used by the latest build is a no-op,
        // not a template-version selection. In particular, an old version may
        // no longer be active after a template publish; locked workspaces must
        // still be able to replay their existing pin without a template-admin
        // grant. Actual version changes continue through the pin authorizer.
        let noop_pin = request
            .template_version_id
            .is_some_and(|requested| pin.as_ref().is_some_and(|(pinned, _)| *pinned == requested));
        if !noop_pin {
            workspaces::authorize_template_version_pin(
                &self.pool,
                auth,
                &template,
                request.template_version_id,
            )
            .await?;
        }
        // Moving an already-built workspace to a different template version is
        // an update, and update-locked workspaces stay on their pinned version
        // until the lock is cleared (the create path has no pin to move).
        if workspace.lock_updates
            && let Some(requested) = request.template_version_id
            && pin.as_ref().is_some_and(|(pinned, _)| *pinned != requested)
        {
            return Err(libredev_common::Error::conflict(
                "Workspace updates are locked; unlock updates before moving it \
                 to another template version.",
            ));
        }
        // `automatic_updates=always` (Coder Core semantics): a start rides the
        // template's active version when that version's import job finished.
        // A not-yet-ready active version honestly defers: the start stays on
        // the pinned version rather than failing on an unimported template.
        let automatic_ready = if request.transition == Transition::Start
            && request.template_version_id.is_none()
            && workspace.update_policy == "automatic"
            && !workspace.lock_updates
        {
            ready_upgrade_target(&self.pool, template.id, template.active_version_id).await?
        } else {
            None
        };
        let (source, version_id) = choose_version_source(
            request.transition,
            request.template_version_id,
            pin.as_ref().map(|(version_id, _)| *version_id),
            automatic_ready,
            template.active_version_id,
            &workspace.update_policy,
            workspace.lock_updates,
        )?;
        // Moving an existing workspace to another version is an Update, not
        // merely a Start/Stop/Delete. Keep the ordinary lifecycle grants
        // action-specific: a token/RBAC grant for start alone cannot be used
        // to bypass the update grant by pinning the active version or by
        // relying on `automatic_updates=always`. A no-op pin stays a normal
        // lifecycle operation and therefore does not need this extra grant.
        if pin
            .as_ref()
            .is_some_and(|(pinned, _)| *pinned != version_id)
        {
            auth.require_scope("workspace:update")
                .map_err(|error| error.error)?;
            workspaces::require_workspace_action(&self.pool, auth, &workspace, Action::Update)
                .await?;
        }
        let version = ws_store::fetch_version(&self.pool, version_id)
            .await?
            .filter(|version| version.template_id == Some(template.id))
            .ok_or_else(|| match source {
                VersionSource::Requested => {
                    libredev_common::Error::validation("Template version not found.")
                        .with_validation("template_version_id", "not found for this template")
                }
                _ => libredev_common::Error::not_found(),
            })?;
        if source == VersionSource::AutomaticUpgrade {
            tracing::info!(
                workspace_id = %workspace_id,
                template_version_id = %version_id,
                "automatic-updates policy moved this start to the template active version"
            );
        }
        let prior_state = match custom_state {
            Some(state) => state,
            None => pin.map_or_default(|(_, state)| state),
        };
        // Copy the daemon tagset forward from the version's import job so
        // tagged daemons keep claiming this workspace's builds.
        let tags = ws_store::import_job_state(&self.pool, version.import_job_id)
            .await?
            .map_or_else(
                || json!({}),
                |(_, tags)| match tags {
                    serde_json::Value::Object(_) => tags,
                    _ => json!({}),
                },
            );

        if request.transition == Transition::Start {
            // Spec 05: starting a dormant workspace clears `dormant_at` in
            // the same transaction as the build insert.
            ws_store::mark_workspace_started_tx(&mut tx, workspace_id).await?;
        }
        if request.orphan {
            ws_store::mark_workspace_deleting_tx(&mut tx, workspace_id).await?;
        }
        // Credit-quota enforcement, same transaction as the build insert:
        // starts reserve credits (QUOTA_EXCEEDED rolls the whole enqueue
        // back), stops and deletes release the current contribution and are
        // never rejected. The workspace row lock taken above is the first
        // lock in the fixed workspace-then-quota order.
        let quota_reservation = match request.transition {
            Transition::Start => {
                crate::quotas::enforce::enforce_start_tx(&mut tx, workspace_id, &workspace.name)
                    .await?
            }
            Transition::Stop | Transition::Delete => {
                crate::quotas::enforce::settle_stop_tx(&mut tx, workspace_id, &workspace.name)
                    .await?;
                None
            }
            Transition::Unknown => None, // validated away above
        };
        let enqueued = enqueue::enqueue_build_tx_with_options(
            &mut tx,
            &enqueue::NewBuild {
                workspace_id,
                workspace_name: &workspace.name,
                organization_id: workspace.organization_id,
                initiator_id: auth.user.id,
                initiator_name: &auth.user.username,
                build_number,
                transition: request.transition,
                reason: BuildReason::Initiator,
                template_id: template.id,
                template_name: &template.name,
                template_version_id: version.id,
                provisioner: &template.provisioner,
                tags,
                prior_state,
                parameters: &request.rich_parameter_values,
                access_url: &self.access_url,
                complete_now: request.orphan,
                // Request secrets apply inside the enqueue transaction; the
                // previous build's live rows carry forward on every
                // transition (a stop that carries lets the next start see
                // them; a delete's rows clear with the workspace).
                secrets: &request.secrets,
                carry_secrets: true,
            },
            self.parameter_keyring.clone(),
            request.variable_values.as_ref(),
        )
        .await?;
        if request.transition == Transition::Start {
            crate::quotas::enforce::stamp_reservation_tx(
                &mut tx,
                enqueued.build_id,
                quota_reservation,
            )
            .await?;
        }
        if request.orphan {
            ws_store::soft_delete_workspace_tx(&mut tx, workspace_id).await?;
        }
        tx.commit()
            .await
            .map_err(|error| libredev_common::Error::from_source("commit", Box::new(error)))?;
        let row = store::fetch_build(&self.pool, enqueued.build_id)
            .await?
            .ok_or_else(libredev_common::Error::not_found)?;
        Ok(row.to_view())
    }

    /// Loads a build and enforces read access through its workspace.
    ///
    /// # Errors
    ///
    /// 404 when missing or invisible; propagates storage failures.
    pub(crate) async fn authorized_build(
        &self,
        auth: &AuthContext,
        build_id: Uuid,
    ) -> Result<BuildRow, libredev_common::Error> {
        auth.require_scope("read").map_err(|error| error.error)?;
        let row = store::fetch_build(&self.pool, build_id)
            .await?
            .ok_or_else(libredev_common::Error::not_found)?;
        workspaces::require_build_access(&self.pool, auth, row.workspace_id).await?;
        Ok(row)
    }

    /// `GET /builds/{id}`, with the provisioned-resources fan-out attached
    /// (absent from the wire until the completion projector has written the
    /// build's resource rows).
    ///
    /// # Errors
    ///
    /// 404 when missing or invisible; propagates storage failures.
    pub async fn get_build(
        &self,
        auth: &AuthContext,
        build_id: Uuid,
    ) -> Result<BuildView, libredev_common::Error> {
        let row = self.authorized_build(auth, build_id).await?;
        let mut view = row.to_view();
        view.resources = store::fetch_build_resources(
            &self.pool,
            row.job_id,
            row.workspace_id,
            row.id,
            self.disconnect_grace,
        )
        .await?;
        Ok(view)
    }

    /// `GET /builds/{id}/resources`: bare array of the same resource objects
    /// the build view embeds (empty before projection). Same authz as
    /// `GET /builds/{id}`.
    ///
    /// # Errors
    ///
    /// 404 when missing or invisible; propagates storage failures.
    pub async fn get_build_resources(
        &self,
        auth: &AuthContext,
        build_id: Uuid,
    ) -> Result<Vec<BuildResource>, libredev_common::Error> {
        let row = self.authorized_build(auth, build_id).await?;
        store::fetch_build_resources(
            &self.pool,
            row.job_id,
            row.workspace_id,
            row.id,
            self.disconnect_grace,
        )
        .await
    }

    /// `GET /builds/{id}/secrets`: value-free metadata for one exact build.
    ///
    /// The existing build read scope and parent-workspace read RBAC run before
    /// the secrets service is called. The authoritative workspace organization
    /// then scopes the org-joined metadata query, and every returned row must
    /// still match both the requested build and its parent workspace. Unknown,
    /// cross-organization, and invisible builds therefore keep the existing
    /// existence-hiding 404 behavior; a valid build with no rows answers `[]`.
    /// No value-bearing secrets query or decryption path is reachable here.
    pub async fn get_build_secrets(
        &self,
        auth: &AuthContext,
        build_id: Uuid,
    ) -> Result<Vec<WorkspaceBuildSecretView>, libredev_common::Error> {
        let build = self.authorized_build(auth, build_id).await?;
        let workspace = ws_store::fetch_workspace(&self.pool, build.workspace_id)
            .await?
            .ok_or_else(libredev_common::Error::not_found)?;
        if build.id != build_id
            || build.workspace_id != workspace.id
            || build.organization_id != workspace.organization_id
        {
            return Err(libredev_common::Error::not_found());
        }
        // Recheck the authoritative parent row used for the organization
        // scope, so an ACL/ownership change between the two loads cannot turn
        // this metadata read into a broader grant than the build detail read.
        workspaces::require_workspace_action(&self.pool, auth, &workspace, Action::Read).await?;

        let secrets = self.secrets.as_ref().ok_or_else(|| {
            libredev_common::Error::unavailable("The secrets service is not configured.")
        })?;
        let access = crate::secrets::SecretAccess::for_organizations(
            auth.user.id,
            BTreeSet::from([workspace.organization_id]),
        );
        let rows = secrets
            .list_workspace_secrets(&access, build.id)
            .await
            .map_err(|error| error.to_api())?;
        if rows.iter().any(|secret| {
            secret.workspace_build_id != build.id || secret.workspace_id != workspace.id
        }) {
            return Err(libredev_common::Error::not_found());
        }
        Ok(rows
            .into_iter()
            .map(crate::secrets::build::workspace_build_secret_view)
            .collect())
    }

    /// `GET /builds/{id}/timings`: provisioner, script, and connection
    /// intervals for this exact build. Authorization is inherited from the
    /// parent workspace, including ACL and soft-deletion changes.
    pub async fn get_build_timings(
        &self,
        auth: &AuthContext,
        build_id: Uuid,
    ) -> Result<timings::BuildTimings, libredev_common::Error> {
        let row = self.authorized_build(auth, build_id).await?;
        timings::fetch_build_timings(&self.pool, &row).await
    }

    /// `GET /workspaces/{id}/timings`: the same aggregate for the workspace's
    /// latest build. A workspace without a build is not found rather than
    /// returning a fabricated empty timeline.
    pub async fn get_workspace_timings(
        &self,
        auth: &AuthContext,
        workspace_id: Uuid,
    ) -> Result<timings::BuildTimings, libredev_common::Error> {
        auth.require_scope("read").map_err(|error| error.error)?;
        let workspace = ws_store::fetch_workspace(&self.pool, workspace_id)
            .await?
            .ok_or_else(libredev_common::Error::not_found)?;
        workspaces::require_workspace_action(&self.pool, auth, &workspace, Action::Read).await?;
        let build = store::latest_build_for_workspace(&self.pool, workspace_id)
            .await?
            .ok_or_else(libredev_common::Error::not_found)?;
        timings::fetch_build_timings(&self.pool, &build).await
    }

    /// `GET /workspaces/{id}/builds`: newest first.
    ///
    /// # Errors
    ///
    /// 404 for invisible workspaces; propagates storage failures.
    pub async fn list_builds(
        &self,
        auth: &AuthContext,
        workspace_id: Uuid,
    ) -> Result<Vec<BuildView>, libredev_common::Error> {
        auth.require_scope("read").map_err(|error| error.error)?;
        let workspace = ws_store::fetch_workspace(&self.pool, workspace_id)
            .await?
            .ok_or_else(libredev_common::Error::not_found)?;
        workspaces::require_workspace_action(&self.pool, auth, &workspace, Action::Read).await?;
        Ok(store::fetch_builds_for_workspace(&self.pool, workspace_id)
            .await?
            .iter()
            .map(BuildRow::to_view)
            .collect())
    }

    /// Log page after `after`, for the SSE pump or a non-following CLI poll.
    ///
    /// # Errors
    ///
    /// Propagates storage failures.
    pub async fn logs(
        &self,
        job_id: Uuid,
        after: i64,
    ) -> Result<Vec<JobLog>, libredev_common::Error> {
        store::fetch_logs(&self.pool, job_id, after).await
    }

    /// Mark a build's job canceled through provisionerd's cooperative
    /// cancellation primitive. Updating the parent workspace is required;
    /// organization membership alone is never sufficient. On top of that
    /// ceiling sits the template cancel policy
    /// ([`cancel_policy::enforce_cancel_policy`], truth table in the module
    /// docs): pending jobs stay cancelable (the non-destructive exception),
    /// while a running job honors `templates.allow_user_cancel_jobs` —
    /// `false` denies everybody except owner-role users with `403` (the
    /// workspace's own owner without the owner role is refused, Coder
    /// parity), and the policy is evaluated strictly before the cancellation
    /// primitive so a denial leaves the job untouched. The same policy core
    /// also gates the generic `POST|PATCH /provisioner-jobs/{id}/cancel`
    /// surface for `workspace_build` jobs (`provisioners::jobs::cancel`).
    pub async fn cancel_build(
        &self,
        auth: &AuthContext,
        build_id: Uuid,
        expect_status: Option<JobStatus>,
    ) -> Result<BuildView, libredev_common::Error> {
        auth.require_scope("workspace:update")
            .map_err(|error| error.error)?;
        if expect_status
            .is_some_and(|status| !matches!(status, JobStatus::Pending | JobStatus::Running))
        {
            return Err(libredev_common::Error::validation(
                "Invalid expect_status; only pending or running are allowed.",
            )
            .with_validation("expect_status", "expected pending or running"));
        }
        let build = store::fetch_build(&self.pool, build_id)
            .await?
            .ok_or_else(libredev_common::Error::not_found)?;
        let workspace = ws_store::fetch_workspace(&self.pool, build.workspace_id)
            .await?
            .ok_or_else(libredev_common::Error::not_found)?;
        workspaces::require_workspace_action(&self.pool, auth, &workspace, Action::Update).await?;
        cancel_job_guard(
            &build.job_status,
            build.job_completed_at,
            build.job_canceled_at,
        )?;
        if let Some(expected) = expect_status
            && build.job_status() != expected
        {
            return Err(
                libredev_common::Error::conflict("Job is not in the expected state.")
                    .with_detail(format!("expected {}, got {}", expected, build.job_status)),
            );
        }

        // Template cancel policy: the last gate before the only mutation.
        // It can only further restrict what the scope/visibility/RBAC ceiling
        // above already allowed, so existence hiding (404/403) and the 409
        // state-machine order are unchanged, and a denied caller never
        // reaches `cancel_provisioner_job`.
        cancel_policy::enforce_cancel_policy(&self.pool, build.job_status(), &workspace, auth)
            .await?;
        cancel_provisioner_job(&self.pool, build.job_id).await?;
        let updated = store::fetch_build(&self.pool, build_id)
            .await?
            .ok_or_else(libredev_common::Error::not_found)?;
        Ok(updated.to_view())
    }

    /// The dedicated `workspace_build_state` permission gate. Workspace read
    /// deliberately does NOT imply it: state embeds credentials and minted
    /// agent tokens, and no built-in role holds this grant, so evaluation is
    /// fail-closed to the deployment owner (site wildcard) plus any role an
    /// operator grants explicitly. Org-bound grants fire only inside the
    /// workspace's own organization (engine membership rule).
    async fn require_build_state_grant(
        &self,
        auth: &AuthContext,
        action: Action,
        organization_id: Uuid,
        build_id: Uuid,
    ) -> Result<(), libredev_common::Error> {
        let resolved = workspaces::resolve_workspace_actor(&self.pool, auth).await?;
        let decision = crate::authorization::evaluate(
            &resolved.actor,
            &resolved.grants,
            action,
            &Resource::new(resources::WORKSPACE_BUILD_STATE)
                .with_id(build_id)
                .in_org(organization_id),
        );
        if decision.is_allow() {
            return Ok(());
        }
        Err(match action {
            Action::Update => libredev_common::Error::forbidden(
                "You do not have permission to replace provisioner state; this is a \
                 deployment-level escape hatch.",
            ),
            _ => libredev_common::Error::forbidden(
                "You do not have permission to read raw provisioner state; Terraform \
                 state embeds credentials that workspace read alone must not expose.",
            ),
        })
    }

    /// `GET /builds/{id}/state`: the build's committed provisioner state.
    /// Callers must first read the parent workspace (invisible builds answer
    /// 404 like every other build surface) and additionally hold the
    /// `workspace_build_state` read grant (403 without it). Corrupted bytes
    /// are reported honestly with their base64 round-trip, never hidden.
    ///
    /// # Errors
    ///
    /// 404 when missing or invisible, 403 when the debug grant is denied;
    /// propagates storage failures.
    pub async fn get_build_state(
        &self,
        auth: &AuthContext,
        build_id: Uuid,
    ) -> Result<BuildStateView, libredev_common::Error> {
        let row = self.authorized_build(auth, build_id).await?;
        self.require_build_state_grant(auth, Action::Read, row.organization_id, build_id)
            .await?;
        let state = store::fetch_build_state(&self.pool, build_id)
            .await?
            .ok_or_else(libredev_common::Error::not_found)?;
        Ok(build_state_view(
            &row,
            &state.state,
            state.source.as_str(),
            None,
        ))
    }

    /// `PUT /builds/{id}/state`: the corrupted-state escape hatch. Replaces
    /// (or resets) the state the workspace's next build copies forward by
    /// rewriting the latest build's committed `provisioner_state` under the
    /// workspace row lock, so it serializes with enqueue and the completion
    /// projector. Guarded by: the `workspace_update` token scope, workspace
    /// visibility, the `workspace_build_state` update grant, an exact
    /// workspace-name confirmation echo, a required audited reason, Terraform
    /// v4 document validation, terminal-only latest builds, and an audit
    /// event (recorded by the handler) whose diff carries fingerprints only.
    ///
    /// # Errors
    ///
    /// 404 when missing or invisible, 403 when the grant is denied, 400 for
    /// failed confirmation/validation, 409 when the build is not the latest
    /// or a job is still settling; propagates storage failures.
    pub async fn replace_build_state(
        &self,
        auth: &AuthContext,
        build_id: Uuid,
        request: &ReplaceBuildStateRequest,
    ) -> Result<(BuildStateView, StateReplacementAudit), libredev_common::Error> {
        auth.require_scope("workspace:update")
            .map_err(|error| error.error)?;
        // Pure validation first: malformed payloads never take locks.
        let reason = validate_replacement_reason(&request.reason)?;
        let replacement = validate_replacement_state(request.state.as_deref())?;

        let build = store::fetch_build(&self.pool, build_id)
            .await?
            .ok_or_else(libredev_common::Error::not_found)?;
        let workspace = ws_store::fetch_workspace(&self.pool, build.workspace_id)
            .await?
            .ok_or_else(libredev_common::Error::not_found)?;
        // Visibility first (invisible callers learn nothing, 404), then the
        // deployment-level grant (visible callers without it get 403,
        // matching the wsbuilder convention for denied mutations).
        workspaces::require_workspace_action(&self.pool, auth, &workspace, Action::Read).await?;
        self.require_build_state_grant(auth, Action::Update, workspace.organization_id, build_id)
            .await?;

        let previous = store::fetch_build_state(&self.pool, build_id)
            .await?
            .ok_or_else(libredev_common::Error::not_found)?;

        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|error| libredev_common::Error::from_source("begin", Box::new(error)))?;
        // Same workspace-then-quota order enqueue uses; here the lock also
        // serializes the replacement with the completion projector, which
        // takes the identical workspace lock before writing state.
        let locked = ws_store::lock_workspace_for_update(&mut tx, build.workspace_id)
            .await?
            .ok_or_else(libredev_common::Error::not_found)?;
        if locked.name != request.confirm {
            return Err(libredev_common::Error::validation(
                "Confirmation does not match the workspace name; nothing was replaced.",
            )
            .with_validation("confirm", format!("expected {:?}", locked.name)));
        }
        let (active, latest) = store::build_guard_state(&mut tx, build.workspace_id).await?;
        if active {
            return Err(libredev_common::Error::conflict(
                "A provisioner job is still settling for this workspace; state may only \
                 be replaced while no build is active.",
            ));
        }
        if latest != build.build_number {
            return Err(libredev_common::Error::conflict(format!(
                "State replacement targets the latest build; build #{latest} is that \
                 workspace's latest, not build #{}.",
                build.build_number
            )));
        }
        store::replace_build_state_tx(&mut tx, build_id, &replacement).await?;
        tx.commit()
            .await
            .map_err(|error| libredev_common::Error::from_source("commit", Box::new(error)))?;

        let previous_sha256 = sha256_hex(&previous.state);
        let new_sha256 = sha256_hex(&replacement);
        let audit = StateReplacementAudit {
            organization_id: workspace.organization_id,
            workspace_name: locked.name.clone(),
            previous_sha256: previous_sha256.clone(),
            previous_size_bytes: previous.state.len(),
            new_sha256: new_sha256.clone(),
            new_size_bytes: replacement.len(),
            reason,
        };
        let view = build_state_view(
            &build,
            &replacement,
            "replaced",
            Some(previous_sha256.clone()),
        );
        tracing::info!(
            %build_id,
            workspace_id = %build.workspace_id,
            actor = %auth.user.id,
            previous_sha256 = %previous_sha256,
            new_sha256 = %new_sha256,
            "workspace build provisioner state replaced"
        );
        Ok((view, audit))
    }
}

/// Assemble the read/replace envelope from state bytes.
fn build_state_view(
    row: &BuildRow,
    bytes: &[u8],
    source: &str,
    previous_sha256: Option<String>,
) -> BuildStateView {
    let (corrupted, parse_error, state) = classify_state(bytes);
    BuildStateView {
        build_id: row.id,
        workspace_id: row.workspace_id,
        build_number: row.build_number,
        job_status: row.job_status.clone(),
        source: source.to_owned(),
        size_bytes: bytes.len(),
        sha256: sha256_hex(bytes),
        corrupted,
        parse_error,
        state,
        state_base64: base64::engine::general_purpose::STANDARD.encode(bytes),
        previous_sha256,
    }
}

/// Which template version a newly enqueued build rides.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum VersionSource {
    /// Explicit request pin (already authorized for scope/active status, and
    /// past the lock-updates check).
    Requested,
    /// `automatic_updates=always` moved a start to the template active
    /// version, whose import job succeeded.
    AutomaticUpgrade,
    /// Follow-up build stays on the workspace's pinned version.
    Pinned,
    /// No build history: fall back to the template's active version.
    TemplateActive,
}

/// Pure update-policy decision for the build enqueue path. An explicit pin
/// always wins; otherwise a start on an already-built workspace under
/// `automatic` policy (updates unlocked, active version import succeeded, and
/// it differs from the pin) upgrades to the active version. Everything else
/// keeps the pinned version. A workspace with no history falls back to the
/// template's active version, except that automatic policy refuses an active
/// version whose import has not finished when no pinned fallback exists.
pub(crate) fn choose_version_source(
    transition: Transition,
    requested: Option<Uuid>,
    pinned: Option<Uuid>,
    automatic_ready: Option<Uuid>,
    active_any: Option<Uuid>,
    update_policy: &str,
    lock_updates: bool,
) -> Result<(VersionSource, Uuid), libredev_common::Error> {
    if let Some(version_id) = requested {
        return Ok((VersionSource::Requested, version_id));
    }
    if transition == Transition::Start
        && !lock_updates
        && update_policy == "automatic"
        && pinned.is_some()
    {
        if let Some(active) = automatic_ready.filter(|active| Some(*active) != pinned) {
            return Ok((VersionSource::AutomaticUpgrade, active));
        }
    }
    // With no prior pin there is no safe pinned fallback. Do not silently
    // build an active version whose import has not finished merely because
    // the workspace has no history yet.
    if transition == Transition::Start
        && !lock_updates
        && update_policy == "automatic"
        && pinned.is_none()
        && active_any.is_some()
        && automatic_ready.is_none()
    {
        return Err(libredev_common::Error::conflict(
            "The template's active version is not ready; automatic updates cannot start it yet.",
        ));
    }
    if let Some(version_id) = pinned {
        return Ok((VersionSource::Pinned, version_id));
    }
    if let Some(version_id) = active_any {
        return Ok((VersionSource::TemplateActive, version_id));
    }
    Err(libredev_common::Error::validation(
        "Workspace has no pinned version and its template has no active version.",
    )
    .with_validation("template_version_id", "required"))
}

/// The template's active version id when its import job has succeeded (the
/// only version an automatic upgrade may legally build); `None` otherwise.
pub(crate) async fn ready_upgrade_target(
    pool: &PgPool,
    template_id: Uuid,
    active_version_id: Option<Uuid>,
) -> Result<Option<Uuid>, libredev_common::Error> {
    let Some(active) = active_version_id else {
        return Ok(None);
    };
    let Some(version) = ws_store::fetch_version(pool, active)
        .await?
        .filter(|version| version.template_id == Some(template_id))
    else {
        return Ok(None);
    };
    let ready = ws_store::import_job_state(pool, version.import_job_id)
        .await?
        .is_some_and(|(status, _)| status == "succeeded");
    if ready {
        Ok(Some(active))
    } else {
        tracing::warn!(
            template_id = %template_id,
            template_version_id = %active,
            "automatic update deferred: the active version's import job is not finished"
        );
        Ok(None)
    }
}

pub(crate) fn cancel_job_guard(
    status: &str,
    completed_at: Option<chrono::DateTime<chrono::Utc>>,
    canceled_at: Option<chrono::DateTime<chrono::Utc>>,
) -> Result<(), libredev_common::Error> {
    if completed_at.is_some() {
        return Err(libredev_common::Error::conflict(
            "Job has already completed.",
        ));
    }
    if canceled_at.is_some() || status == "canceling" || status == "canceled" {
        return Err(libredev_common::Error::conflict(
            "Job has already been marked as canceled.",
        ));
    }
    Ok(())
}

pub(crate) async fn cancel_provisioner_job(
    pool: &PgPool,
    job_id: Uuid,
) -> Result<(), libredev_common::Error> {
    // PgStore publishes the same cancellation notification watched by every
    // daemon. Constructing it per mutation avoids a second long-lived store in
    // AppState; the existing daemon plane remains the cooperative receiver.
    let store = PgStore::new(pool.clone()).await.map_err(|error| {
        libredev_common::Error::from_source("connect provisioner job store", Box::new(error))
    })?;
    store
        .cancel_job(&job_id.to_string())
        .await
        .map_err(|error| match error {
            StoreError::NotFound(_) => libredev_common::Error::not_found(),
            StoreError::AlreadyCompleted => {
                libredev_common::Error::conflict("Job has already completed.")
            }
            other => libredev_common::Error::from_source("cancel provisioner job", Box::new(other)),
        })
}

async fn create_build_handler(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(workspace_id): Path<Uuid>,
    Json(request): Json<CreateBuildRequest>,
) -> Result<(axum::http::StatusCode, Json<BuildView>), ApiError> {
    let service = BuildService::from_state(&state)?;
    let view = service.create_build(&auth, workspace_id, &request).await?;
    Ok((axum::http::StatusCode::CREATED, Json(view)))
}

async fn list_builds_handler(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(workspace_id): Path<Uuid>,
) -> Result<Json<Vec<BuildView>>, ApiError> {
    let service = BuildService::from_state(&state)?;
    Ok(Json(service.list_builds(&auth, workspace_id).await?))
}

async fn get_build_handler(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(build_id): Path<Uuid>,
) -> Result<Json<BuildView>, ApiError> {
    let service = BuildService::from_state(&state)?;
    Ok(Json(service.get_build(&auth, build_id).await?))
}

async fn get_build_resources_handler(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(build_id): Path<Uuid>,
) -> Result<Json<Vec<BuildResource>>, ApiError> {
    let service = BuildService::from_state(&state)?;
    Ok(Json(service.get_build_resources(&auth, build_id).await?))
}

/// `GET /builds/{buildId}/secrets`: metadata only, never secret values or
/// ciphertext. As with the parameter read, responses are cache-forbidden.
async fn get_build_secrets_handler(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(build_id): Path<Uuid>,
) -> Result<Response, ApiError> {
    let service = BuildService::from_state(&state)?;
    let view = service.get_build_secrets(&auth, build_id).await?;
    Ok((
        [(axum::http::header::CACHE_CONTROL, "no-store")],
        Json(view),
    )
        .into_response())
}

async fn get_build_timings_handler(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(build_id): Path<Uuid>,
) -> Result<Json<timings::BuildTimings>, ApiError> {
    let service = BuildService::from_state(&state)?;
    Ok(Json(service.get_build_timings(&auth, build_id).await?))
}

async fn get_workspace_timings_handler(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(workspace_id): Path<Uuid>,
) -> Result<Json<timings::BuildTimings>, ApiError> {
    let service = BuildService::from_state(&state)?;
    Ok(Json(
        service.get_workspace_timings(&auth, workspace_id).await?,
    ))
}

#[derive(Debug, serde::Deserialize)]
pub(crate) struct CancelJobQuery {
    expect_status: Option<JobStatus>,
}

async fn cancel_build_handler(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(build_id): Path<Uuid>,
    Query(query): Query<CancelJobQuery>,
) -> Result<Json<BuildView>, ApiError> {
    let service = BuildService::from_state(&state)?;
    Ok(Json(
        service
            .cancel_build(&auth, build_id, query.expect_status)
            .await?,
    ))
}

/// `GET /builds/{id}/state`: raw provisioner state debug read. The response
/// embeds credential-bearing bytes, so it is explicitly cache-forbidden.
async fn get_build_state_handler(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(build_id): Path<Uuid>,
) -> Result<Response, ApiError> {
    let service = BuildService::from_state(&state)?;
    let view = service.get_build_state(&auth, build_id).await?;
    Ok((
        [(axum::http::header::CACHE_CONTROL, "no-store")],
        Json(view),
    )
        .into_response())
}

/// `PUT /builds/{id}/state`: guarded provisioner-state escape hatch. The
/// audit row records only fingerprints and the reason, never state bytes,
/// and follows the users/keyring lane pattern of durable audit writes after
/// the domain mutation commits.
async fn replace_build_state_handler(
    State(state): State<AppState>,
    auth: AuthContext,
    parts: axum::http::request::Parts,
    Path(build_id): Path<Uuid>,
    Json(request): Json<ReplaceBuildStateRequest>,
) -> Result<Response, ApiError> {
    let service = BuildService::from_state(&state)?;
    let (view, audit) = service
        .replace_build_state(&auth, build_id, &request)
        .await?;
    let event = AuditEvent::from_auth(
        &parts,
        &auth,
        AuditAction::Write,
        AuditResource::new(AuditResourceType::WorkspaceBuild, build_id.to_string())
            .with_target(format!(
                "{} #{} provisioner state",
                audit.workspace_name, view.build_number
            ))
            .in_organization(audit.organization_id),
    )
    .with_diff_map(state_replacement_diff(&audit))
    .with_additional(json!({ "replacement_reason": audit.reason }));
    crate::users::record_audit(&state.audit, &event).await?;
    Ok((
        [(axum::http::header::CACHE_CONTROL, "no-store")],
        Json(view),
    )
        .into_response())
}

#[derive(Debug, Default, serde::Deserialize)]
pub(crate) struct LogQuery {
    after: Option<i64>,
    follow: Option<bool>,
}

impl LogQuery {
    pub(crate) fn cursor(&self, headers: &HeaderMap) -> Result<i64, libredev_common::Error> {
        let raw = match self.after {
            Some(after) => Some(after),
            None => match headers.get("last-event-id") {
                Some(value) => Some(
                    value
                        .to_str()
                        .ok()
                        .and_then(|value| value.parse::<i64>().ok())
                        .ok_or_else(|| {
                            libredev_common::Error::validation("Invalid log cursor.")
                                .with_validation("Last-Event-ID", "expected a non-negative integer")
                        })?,
                ),
                None => None,
            },
        };
        let after = raw.unwrap_or(0);
        if after < 0 {
            return Err(libredev_common::Error::validation("Invalid log cursor.")
                .with_validation("after", "expected a non-negative integer"));
        }
        Ok(after)
    }

    pub(crate) fn follows(&self) -> bool {
        // The original LibreDev route was SSE-only. Keep that default for
        // existing browsers while allowing CLI clients to opt into JSON polls.
        self.follow.unwrap_or(true)
    }
}

/// `GET /builds/{id}/logs`: by default, an SSE pump over
/// `provisioner_job_logs`. Each line is one `data:` event carrying a `JobLog`
/// JSON object and its id as the SSE resume cursor. `after` (or
/// `Last-Event-ID`) resumes without duplicates; `follow=false` returns one
/// JSON page for polling clients. A drained terminal job ends SSE with one
/// final `event: terminal` status frame.
async fn build_logs_handler(
    State(state): State<AppState>,
    Extension(poll): Extension<LogPollInterval>,
    auth: AuthContext,
    Path(build_id): Path<Uuid>,
    Query(query): Query<LogQuery>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let service = BuildService::from_state(&state)?;
    let build = service.authorized_build(&auth, build_id).await?;
    let after = query.cursor(&headers)?;
    if query.follows() {
        Ok(logs_response_after(
            service.pool.clone(),
            build.job_id,
            poll.0,
            after,
        ))
    } else {
        Ok(Json(service.logs(build.job_id, after).await?).into_response())
    }
}

fn io_error(error: impl std::fmt::Display) -> IoError {
    IoError::other(error.to_string())
}

/// Builds the SSE response from the beginning; factored out so handlers and
/// tests share it.
#[must_use]
pub fn logs_response(pool: PgPool, job_id: Uuid, interval: Duration) -> Response {
    logs_response_after(pool, job_id, interval, 0)
}

/// Builds an SSE response that resumes strictly after `after`.
#[must_use]
pub fn logs_response_after(pool: PgPool, job_id: Uuid, interval: Duration, after: i64) -> Response {
    let state = (
        pool,
        job_id,
        interval,
        after,
        VecDeque::<JobLog>::new(),
        false,
    );
    let stream = stream::unfold(
        state,
        |(pool, job_id, interval, mut after, mut pending, finished)| async move {
            if finished {
                return None;
            }
            loop {
                if let Some(log) = pending.pop_front() {
                    let event = Event::default()
                        .id(log.id.to_string())
                        .json_data(log)
                        .map_err(io_error);
                    return Some((event, (pool, job_id, interval, after, pending, false)));
                }
                match store::fetch_logs(&pool, job_id, after).await {
                    Ok(rows) => {
                        if let Some(last) = rows.last() {
                            after = last.id;
                        }
                        pending = VecDeque::from(rows);
                        if !pending.is_empty() {
                            continue;
                        }
                    }
                    Err(error) => {
                        return Some((
                            Err(io_error(error.message())),
                            (pool, job_id, interval, after, pending, true),
                        ));
                    }
                }
                match store::job_is_terminal(&pool, job_id).await {
                    Ok(Some(status)) => {
                        let event = Event::default()
                            .event("terminal")
                            .json_data(json!({ "status": status.to_string() }))
                            .map_err(io_error);
                        return Some((event, (pool, job_id, interval, after, pending, true)));
                    }
                    Ok(None) => {}
                    Err(error) => {
                        return Some((
                            Err(io_error(error.message())),
                            (pool, job_id, interval, after, pending, true),
                        ));
                    }
                }
                tokio::time::sleep(interval).await;
            }
        },
    );
    Sse::new(stream)
        .keep_alive(KeepAlive::new().interval(interval).text("ping"))
        .into_response()
}

/// The build routes (paths relative to `/api/v1`).
pub fn routes() -> Router<AppState> {
    routes_with_log_poll(DEFAULT_LOG_POLL)
}

/// Variant with a custom SSE cadence; tests pass a short interval so streams
/// terminate promptly.
pub fn routes_with_log_poll(interval: Duration) -> Router<AppState> {
    Router::new()
        .route(
            "/workspaces/{workspaceId}/builds",
            post(create_build_handler).get(list_builds_handler),
        )
        .route("/builds/{buildId}", get(get_build_handler))
        .route(
            "/builds/{buildId}/parameters",
            get(parameters::get_build_parameters_handler),
        )
        .route("/builds/{buildId}/secrets", get(get_build_secrets_handler))
        .route(
            "/builds/{buildId}/cancel",
            post(cancel_build_handler).patch(cancel_build_handler),
        )
        .route(
            "/builds/{buildId}/resources",
            get(get_build_resources_handler),
        )
        .route(
            "/builds/{buildId}/state",
            get(get_build_state_handler).put(replace_build_state_handler),
        )
        .route("/builds/{buildId}/logs", get(build_logs_handler))
        .merge(timings::routes())
        .layer(AddExtensionLayer::new(LogPollInterval(interval)))
}

#[cfg(test)]
mod version_policy_tests {
    use super::VersionSource;
    use super::VersionSource::*;
    use super::{Transition, choose_version_source};
    use uuid::Uuid;

    const fn id(seed: u128) -> Uuid {
        Uuid::from_u128(seed)
    }

    const REQUESTED: Uuid = id(1);
    const PINNED: Uuid = id(2);
    const ACTIVE: Uuid = id(3);

    fn choose(
        transition: Transition,
        requested: Option<Uuid>,
        pinned: Option<Uuid>,
        automatic_ready: Option<Uuid>,
        active_any: Option<Uuid>,
        policy: &str,
        lock_updates: bool,
    ) -> (VersionSource, Uuid) {
        choose_version_source(
            transition,
            requested,
            pinned,
            automatic_ready,
            active_any,
            policy,
            lock_updates,
        )
        .expect("a version source resolves in these fixtures")
    }

    #[test]
    fn explicit_pin_always_wins_over_policy_and_pin() {
        for policy in ["automatic", "manual"] {
            for transition in [Transition::Start, Transition::Stop] {
                assert_eq!(
                    choose(
                        transition,
                        Some(REQUESTED),
                        Some(PINNED),
                        Some(ACTIVE),
                        Some(ACTIVE),
                        policy,
                        false,
                    ),
                    (Requested, REQUESTED)
                );
            }
        }
    }

    #[test]
    fn automatic_policy_upgrades_a_start_to_the_ready_active_version() {
        assert_eq!(
            choose(
                Transition::Start,
                None,
                Some(PINNED),
                Some(ACTIVE),
                Some(ACTIVE),
                "automatic",
                false,
            ),
            (AutomaticUpgrade, ACTIVE)
        );
    }

    #[test]
    fn manual_policy_keeps_the_pinned_version() {
        assert_eq!(
            choose(
                Transition::Start,
                None,
                Some(PINNED),
                Some(ACTIVE),
                Some(ACTIVE),
                "manual",
                false,
            ),
            (Pinned, PINNED)
        );
    }

    #[test]
    fn automatic_policy_does_not_move_stops_or_deletes() {
        for transition in [Transition::Stop, Transition::Delete] {
            assert_eq!(
                choose(
                    transition,
                    None,
                    Some(PINNED),
                    Some(ACTIVE),
                    Some(ACTIVE),
                    "automatic",
                    false,
                ),
                (Pinned, PINNED)
            );
        }
    }

    #[test]
    fn locked_or_unready_automatic_starts_stay_pinned() {
        // Updates locked: even a ready active version must not move the build.
        assert_eq!(
            choose(
                Transition::Start,
                None,
                Some(PINNED),
                Some(ACTIVE),
                Some(ACTIVE),
                "automatic",
                true,
            ),
            (Pinned, PINNED)
        );
        // Active version's import job not finished: defer honestly.
        assert_eq!(
            choose(
                Transition::Start,
                None,
                Some(PINNED),
                None,
                Some(ACTIVE),
                "automatic",
                false,
            ),
            (Pinned, PINNED)
        );
    }

    #[test]
    fn already_current_active_version_is_a_no_op_pinned_choice() {
        assert_eq!(
            choose(
                Transition::Start,
                None,
                Some(ACTIVE),
                Some(ACTIVE),
                Some(ACTIVE),
                "automatic",
                false,
            ),
            (Pinned, ACTIVE)
        );
    }

    #[test]
    fn no_history_falls_back_to_the_template_active_version() {
        assert_eq!(
            choose(
                Transition::Start,
                None,
                None,
                None,
                Some(ACTIVE),
                "manual",
                false,
            ),
            (TemplateActive, ACTIVE)
        );
    }

    #[test]
    fn automatic_no_history_uses_ready_active_but_not_an_unready_one() {
        assert_eq!(
            choose(
                Transition::Start,
                None,
                None,
                Some(ACTIVE),
                Some(ACTIVE),
                "automatic",
                false,
            ),
            (TemplateActive, ACTIVE)
        );
        let error = choose_version_source(
            Transition::Start,
            None,
            None,
            None,
            Some(ACTIVE),
            "automatic",
            false,
        )
        .expect_err("an unready active version must not be built without a pin fallback");
        assert!(matches!(error, libredev_common::Error::Conflict { .. }));
    }

    #[test]
    fn no_pin_and_no_active_version_is_a_named_validation_error() {
        let error =
            choose_version_source(Transition::Start, None, None, None, None, "manual", false)
                .expect_err("nothing to build from");
        assert!(
            matches!(error, libredev_common::Error::Validation { .. }),
            "expected a validation error, got {error:?}"
        );
        assert!(
            error
                .validations()
                .iter()
                .any(|issue| issue.field == "template_version_id"),
            "named the offending field: {error:?}"
        );
    }
}

#[cfg(test)]
mod build_state_tests {
    use super::*;

    fn state_doc(version: i64) -> Vec<u8> {
        format!(r#"{{"version":{version},"resources":[]}}"#).into_bytes()
    }

    #[test]
    fn empty_state_is_an_honest_empty_not_corruption() {
        let (corrupted, parse_error, state) = classify_state(b"");
        assert!(!corrupted);
        assert!(parse_error.is_none());
        assert!(state.is_none());
    }

    #[test]
    fn valid_v4_documents_classify_clean() {
        let (corrupted, parse_error, state) = classify_state(&state_doc(4));
        assert!(!corrupted, "{parse_error:?}");
        assert!(state.expect("parsed document").is_object());
    }

    #[test]
    fn malformed_undersized_and_misshaped_states_are_reported_corrupted() {
        // Truncated JSON (the classic half-written state file).
        let (corrupted, note, _) = classify_state(b"{\"version\": 4, \"resour");
        assert!(corrupted);
        assert!(expect(&note).contains("not valid JSON"));
        // Legacy state format.
        let (corrupted, note, _) = classify_state(&state_doc(3));
        assert!(corrupted);
        assert!(expect(&note).contains("v4"));
        // Valid JSON, wrong shape.
        let (corrupted, note, _) = classify_state(br#"{"version":4,"resources":{"not":"array"}}"#);
        assert!(corrupted);
        assert!(expect(&note).contains("array"));
        let (corrupted, note, _) = classify_state(b"[1,2,3]");
        assert!(corrupted);
        assert!(expect(&note).contains("object"));
    }

    fn expect(note: &Option<String>) -> &str {
        note.as_deref().expect("a parse note")
    }

    #[test]
    fn reset_spellings_canonicalize_to_the_empty_document() {
        for encoded in [None, Some(""), Some("IA==")] {
            // "IA==" decodes to a single space: blank state means reset too.
            let bytes = validate_replacement_state(encoded).expect("reset accepted");
            assert_eq!(bytes, EMPTY_TERRAFORM_STATE);
        }
        assert!(
            serde_json::from_slice::<Value>(EMPTY_TERRAFORM_STATE)
                .expect("the reset document parses")
                .get("resources")
                .expect("resources present")
                .as_array()
                .expect("resources is an array")
                .is_empty(),
            "the reset document must carry zero resources"
        );
    }

    #[test]
    fn replacement_validation_names_the_offending_field() {
        // Invalid base64.
        let error = validate_replacement_state(Some("!!!not base64!!!"))
            .expect_err("garbage base64 rejected");
        assert!(matches!(error, libredev_common::Error::Validation { .. }));
        // Wrong state version is rejected before anything is stored.
        let encoded = base64::engine::general_purpose::STANDARD.encode(state_doc(3));
        let error = validate_replacement_state(Some(&encoded)).expect_err("v3 document rejected");
        assert!(
            error
                .validations()
                .iter()
                .any(|issue| issue.field == "state"),
            "named the field: {error:?}"
        );
        // A valid document round-trips byte for byte.
        let original = state_doc(4);
        let encoded = base64::engine::general_purpose::STANDARD.encode(&original);
        assert_eq!(
            validate_replacement_state(Some(&encoded)).expect("valid replacement"),
            original
        );
    }

    #[test]
    fn oversized_replacements_are_rejected() {
        let oversized = vec![b' '; MAX_BUILD_STATE_BYTES + 1];
        let encoded = base64::engine::general_purpose::STANDARD.encode(&oversized);
        let error =
            validate_replacement_state(Some(&encoded)).expect_err("oversized document rejected");
        assert!(matches!(error, libredev_common::Error::Validation { .. }));
    }

    #[test]
    fn reason_is_required_trimmed_and_capped() {
        assert!(validate_replacement_reason("").is_err());
        assert!(validate_replacement_reason("   ").is_err());
        assert_eq!(
            validate_replacement_reason("  cleared corrupted tofu state  ").expect("kept"),
            "cleared corrupted tofu state"
        );
        let long = "x".repeat(MAX_BUILD_STATE_REASON_CHARS + 1);
        assert!(validate_replacement_reason(&long).is_err());
    }

    #[test]
    fn request_debug_redacts_state() {
        let request = ReplaceBuildStateRequest {
            confirm: "dev".to_owned(),
            reason: "recover".to_owned(),
            state: Some("bGR2X2FnX3N1cGVyc2VjcmV0".to_owned()),
        };
        let rendered = format!("{request:?}");
        assert!(rendered.contains("<redacted>"), "{rendered}");
        assert!(
            !rendered.contains("bGR2X2FnX3N1cGVyc2VjcmV0")
                && !rendered.contains("ldv_ag_supersecret"),
            "state material leaked into Debug: {rendered}"
        );
    }

    #[test]
    fn audit_diff_keeps_fingerprints_but_never_state() {
        let audit = StateReplacementAudit {
            organization_id: Uuid::new_v4(),
            workspace_name: "dev".to_owned(),
            previous_sha256: "aa".to_owned(),
            previous_size_bytes: 10,
            new_sha256: "bb".to_owned(),
            new_size_bytes: 20,
            reason: "recover".to_owned(),
        };
        let diff = state_replacement_diff(&audit);
        let state_field = &diff["provisioner_state"];
        assert!(state_field.secret);
        assert!(state_field.old.is_none() && state_field.new.is_none());
        let hashes = &diff["provisioner_state_sha256"];
        assert_eq!(hashes.old.as_ref().and_then(Value::as_str), Some("aa"));
        assert_eq!(hashes.new.as_ref().and_then(Value::as_str), Some("bb"));
    }
}
