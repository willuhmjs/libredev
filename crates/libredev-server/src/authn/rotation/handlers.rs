//! Admin HTTP surface for the token-hash keyring (spec 35 section 6 step P5).
//!
//! Three endpoints over the durable `encryption_keys` rows:
//!
//! - `POST /auth/tokens/keys/rotate` mints the next signing sequence and
//!   schedules the previous one's retirement.
//! - `POST /auth/tokens/keys/retire` forces a non-signing sequence out once
//!   no token carries it.
//! - `GET  /auth/tokens/keys` reports lifecycle, per-sequence token counts,
//!   and the re-hash counters. No response carries key material.
//!
//! Authorization rides the shared [`Authorizer`] funnel on the site-scoped
//! `"deployment"` resource type: the keyring is deployment infrastructure,
//! not an org-owned row, and deployment owners pass through the site-wide
//! wildcard grant (spec 03 resolve rules) while everyone else is refused
//! with the canonical 403. Audit rows are written through the committed
//! recorder right after the rotation transaction commits: the rotate/retire
//! transaction is the service's, and fusing them would mean passing
//! connections through the service, so the recorder's own transaction
//! follows (a crash between commit and audit insert loses the audit row but
//! never the key change; this gap is called out in HANDOFFS.md).

use std::{sync::Arc, time::Duration};

use axum::{
    Json, Router,
    extract::State,
    http::request::Parts,
    routing::{get, post},
};
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::{
    DEFAULT_KEEP_OLD_SECS, RotationError, RotationService,
    metrics::RotationMetrics,
    service::{RetireOutcome, RotateOutcome},
};
use crate::{
    ApiError, AppState,
    audit::{AuditAction, AuditDiffField, AuditEvent, AuditResource, AuditResourceType},
    authn::middleware::AuthContext,
    authorization::{
        guard::Authorizer,
        model::{Action, Resource},
    },
};

/// Resource type the rotation endpoints authorize against. Deliberately a
/// module constant, not a [`crate::authorization::model::resources`] entry:
/// the keyring is not an org-owned row, and no other subsystem should
/// accidentally start sharing this permission name.
pub const DEPLOYMENT_RESOURCE: &str = "deployment";

/// Audit resource type for keyring events (extension value outside the
/// built-in catalog; `audit_logs.resource_type` accepts any string).
const ENCRYPTION_KEY_RESOURCE: &str = "encryption_key";

/// Build the rotation routes. Merge with [`super::mount`] so the caller
/// keeps one entry point.
pub fn router() -> Router<AppState> {
    Router::new()
        .route("/auth/tokens/keys", get(read_state))
        .route("/auth/tokens/keys/rotate", post(rotate))
        .route("/auth/tokens/keys/retire", post(retire))
}

/// Rotate request body.
#[derive(Debug, Deserialize)]
pub struct RotateRequest {
    /// Seconds the superseded sequence keeps verifying after the rotation.
    /// Defaults to [`DEFAULT_KEEP_OLD_SECS`].
    #[serde(default = "default_keep_old_seconds")]
    pub keep_old_seconds: u64,
}

fn default_keep_old_seconds() -> u64 {
    DEFAULT_KEEP_OLD_SECS
}

/// Rotate response: what moved, and when the old key dies. No secrets.
#[derive(Debug, Serialize)]
pub struct RotateResponse {
    /// The new signing sequence.
    pub signing_sequence: u32,
    /// The sequence that stopped signing, when the ring was not empty.
    pub superseded: Option<u32>,
    /// RFC 3339 instant the superseded sequence stops verifying.
    pub superseded_deletes_at: Option<String>,
    /// Sequences still verifying after the rotation, ascending.
    pub verifying: Vec<u32>,
    /// Sequences already unreadable (rows carrying them must be re-hashed
    /// or they will fail verification).
    pub unreadable: Vec<u32>,
}

impl From<RotateOutcome> for RotateResponse {
    fn from(outcome: RotateOutcome) -> Self {
        Self {
            signing_sequence: outcome.signing_sequence,
            superseded: outcome.superseded,
            superseded_deletes_at: outcome
                .superseded_deletes_at
                .map(super::store::from_system_time)
                .map(|at| at.to_rfc3339()),
            verifying: outcome.verifying,
            unreadable: outcome.unreadable,
        }
    }
}

/// Retire request body.
#[derive(Debug, Deserialize)]
pub struct RetireRequest {
    /// Sequence to force out of the verifying set.
    pub sequence: u32,
}

/// Retire response.
#[derive(Debug, Serialize)]
pub struct RetireResponse {
    /// The retired sequence.
    pub sequence: u32,
    /// Effective `deletes_at` (this call's `now`, or an already-earlier
    /// schedule the call confirmed).
    pub deletes_at: String,
}

impl From<RetireOutcome> for RetireResponse {
    fn from(outcome: RetireOutcome) -> Self {
        Self {
            sequence: outcome.sequence,
            deletes_at: outcome.deletes_at.to_rfc3339(),
        }
    }
}

/// Admin state response.
#[derive(Debug, Serialize)]
pub struct RingStateResponse {
    /// The sequence signing new hashes, if the ring has a live one.
    pub signing: Option<u32>,
    /// Lifecycle per sequence, ascending.
    pub sequences: Vec<SequenceView>,
    /// Sequences whose rows no longer verify.
    pub unreadable: Vec<u32>,
    /// Token rows per stored-hash sequence.
    pub tokens_by_sequence: Vec<TokenCountView>,
    /// Live re-hash counters, absent when metrics are not installed.
    pub rehash: Option<RehashView>,
}

/// One sequence's admin view.
#[derive(Debug, Serialize)]
pub struct SequenceView {
    /// Sequence number.
    pub sequence: u32,
    /// Lifecycle name: `active`, `retiring`, `pending`, or `expired`.
    pub state: &'static str,
    /// RFC 3339 `starts_at`, when bounded.
    pub starts_at: Option<String>,
    /// RFC 3339 scheduled retirement, when announced.
    pub deletes_at: Option<String>,
}

/// Token rows carrying one sequence.
#[derive(Debug, Serialize)]
pub struct TokenCountView {
    /// Sequence stored in the row's hash prefix.
    pub sequence: u32,
    /// Rows carrying it.
    pub tokens: u64,
}

/// The two re-hash counters.
#[derive(Debug, Serialize)]
pub struct RehashView {
    /// Successful re-hash writes since boot.
    pub rehashed_total: u64,
    /// Failed re-hash writes since boot.
    pub rehash_failed_total: u64,
}

async fn rotate(
    State(state): State<AppState>,
    auth: AuthContext,
    authorizer: Authorizer,
    parts: Parts,
    Json(request): Json<RotateRequest>,
) -> Result<Json<RotateResponse>, ApiError> {
    gate(&authorizer, Action::Update)?;
    let service = service_for(&state, &parts)?;
    let outcome = service
        .rotate(Duration::from_secs(request.keep_old_seconds))
        .await?;
    let response = RotateResponse::from(outcome);
    let event = keyring_event(
        &parts,
        &auth,
        AuditAction::Create,
        &format!("token_hash/{}", response.signing_sequence),
        "rotation",
        &json!({
            "signing_sequence": response.signing_sequence,
            "superseded": response.superseded,
            "superseded_deletes_at": response.superseded_deletes_at,
            "keep_old_seconds": request.keep_old_seconds,
        }),
    );
    record(&state, &event).await?;
    Ok(Json(response))
}

async fn retire(
    State(state): State<AppState>,
    auth: AuthContext,
    authorizer: Authorizer,
    parts: Parts,
    Json(request): Json<RetireRequest>,
) -> Result<Json<RetireResponse>, ApiError> {
    gate(&authorizer, Action::Update)?;
    let service = service_for(&state, &parts)?;
    let outcome = service.retire(request.sequence).await?;
    let response = RetireResponse::from(outcome);
    let event = keyring_event(
        &parts,
        &auth,
        AuditAction::Delete,
        &format!("token_hash/{}", response.sequence),
        "retirement",
        &json!({
            "sequence": response.sequence,
            "deletes_at": response.deletes_at,
        }),
    );
    record(&state, &event).await?;
    Ok(Json(response))
}

async fn read_state(
    State(state): State<AppState>,
    authorizer: Authorizer,
    parts: Parts,
) -> Result<Json<RingStateResponse>, ApiError> {
    gate(&authorizer, Action::Read)?;
    let service = service_for(&state, &parts)?;
    let ring = service.state().await?;
    Ok(Json(RingStateResponse {
        signing: ring.signing,
        sequences: ring
            .sequences
            .into_iter()
            .map(|status| SequenceView {
                sequence: status.sequence,
                state: state_name(status.state),
                starts_at: status
                    .starts_at
                    .map(super::store::from_system_time)
                    .map(|at| at.to_rfc3339()),
                deletes_at: status
                    .deletes_at
                    .map(super::store::from_system_time)
                    .map(|at| at.to_rfc3339()),
            })
            .collect(),
        unreadable: ring.unreadable,
        tokens_by_sequence: ring
            .tokens_by_sequence
            .into_iter()
            .map(|(sequence, tokens)| TokenCountView { sequence, tokens })
            .collect(),
        rehash: ring.rehash.map(|snapshot| RehashView {
            rehashed_total: snapshot.rehashed_total,
            rehash_failed_total: snapshot.rehash_failed_total,
        }),
    }))
}

fn state_name(state: libredev_crypto::ring::SequenceState) -> &'static str {
    use libredev_crypto::ring::SequenceState;
    match state {
        SequenceState::Active => "active",
        SequenceState::Retiring => "retiring",
        SequenceState::Pending => "pending",
        SequenceState::Expired => "expired",
    }
}

fn gate(authorizer: &Authorizer, action: Action) -> Result<(), ApiError> {
    authorizer.require(action, &Resource::new(DEPLOYMENT_RESOURCE))
}

/// Build the rotation service for this request: the durable pool plus the
/// installed re-hash counters, discovered through the request extensions
/// (the boot wiring layer inserts [`axum::Extension<Arc<RotationMetrics>>>`;
/// see HANDOFFS.md). Without that layer the state view simply omits the
/// live counters.
fn service_for(state: &AppState, parts: &Parts) -> Result<RotationService, ApiError> {
    let pool = state
        .db
        .clone()
        .ok_or(ApiError::from(RotationError::NoDurableAuth))?;
    let metrics = parts.extensions.get::<Arc<RotationMetrics>>().cloned();
    Ok(RotationService::new(pool, metrics))
}

fn keyring_event(
    parts: &Parts,
    auth: &AuthContext,
    action: AuditAction,
    resource_id: &str,
    changed_field: &str,
    after: &serde_json::Value,
) -> AuditEvent {
    let mut diff = std::collections::BTreeMap::new();
    diff.insert(
        changed_field.to_owned(),
        AuditDiffField {
            old: None,
            new: Some(after.clone()),
            secret: false,
        },
    );
    AuditEvent::from_auth(
        parts,
        auth,
        action,
        AuditResource::new(
            AuditResourceType::from(ENCRYPTION_KEY_RESOURCE),
            resource_id.to_owned(),
        )
        .with_target(resource_id.to_owned()),
    )
    .with_diff_map(diff)
}

async fn record(state: &AppState, event: &AuditEvent) -> Result<(), ApiError> {
    state.audit.record(event).await.map_err(|error| {
        ApiError::from(libredev_common::Error::internal_detail(
            "Token keyring audit write failed.",
            error,
        ))
    })
}

impl From<RotationError> for ApiError {
    fn from(error: RotationError) -> Self {
        match error {
            RotationError::NoDurableAuth => Self::from(libredev_common::Error::unavailable(
                "Durable token-hash keyring is not configured; \
                 rotation requires LIBREDEV_DATABASE_URL.",
            )),
            RotationError::UnknownSequence(sequence) => Self::from(
                libredev_common::Error::not_found()
                    .with_detail(format!("keyring sequence {sequence} does not exist")),
            ),
            RotationError::RefusesSigning(sequence) => {
                Self::from(libredev_common::Error::conflict(format!(
                    "keyring sequence {sequence} is the signing key; rotate first"
                )))
            }
            RotationError::TokensExist { sequence, count } => {
                Self::from(libredev_common::Error::conflict(format!(
                    "keyring sequence {sequence} is still carried by {count} token(s)"
                )))
            }
            RotationError::Validation(error) => Self::from(error),
            RotationError::Store(error) => Self::from(error),
        }
    }
}
