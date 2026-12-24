//! The proxy plane: `POST /workspaceproxies/me/{register,heartbeat,
//! deregister}` and the [`AuthenticatedProxy`] extractor.
//!
//! These routes authenticate with the proxy's own `ldv_px_<id12>_<secret43>`
//! credential — the same canonical layout as scoped provisioner keys.
//! Authentication is all-or-nothing and uniform on failure: a wrong
//! secret, an unknown id, a revoked row, and a session token presented
//! here are the same indistinguishable 401, so the plane never confirms
//! which token ids exist.
//!
//! Scoping is structural, not a permission grant. The credential resolves
//! to exactly one row and grants verbs on exactly that row's registration
//! state: a proxy cannot read, re-register, or deregister another proxy
//! (its id is never an input), it cannot raise its own TTL or move to
//! another region (region and TTL come from the row), and the token type
//! `px` has no [`crate::authn`] record kind, so the same credential is a
//! 401 at every user-facing route. This is application-access scope, not
//! user API access.
//!
//! Lifecycle: registration binds the relay facts and revives a gracefully
//! deregistered proxy (same credential, same region); the heartbeat keeps
//! the row inside its TTL and truthfully reports `deregistered` so the
//! daemon stops instead of holding a withheld region up; deregistration is
//! idempotent and survives until the next registration.

use axum::Json;
use axum::Router;
use axum::extract::{FromRequestParts, State};
use axum::http::{HeaderMap, header};
use axum::routing::post;
use libredev_types::workspace_proxies::{
    DeregisterWorkspaceProxyResponse, RegisterWorkspaceProxyRequest,
    RegisterWorkspaceProxyResponse, WorkspaceProxyHeartbeatResponse,
};
use uuid::Uuid;

use super::{store, valid_hostname};
use crate::audit::{AuditAction, AuditEvent, AuditResource, AuditResourceType};
use crate::{ApiError, ApiResult, AppState};

/// The credential prefix for proxies (`ldv_px_`); mirrors the agent-token
/// plane's prefix pre-filter so foreign credentials fail before any store
/// access.
pub const PROXY_TOKEN_PREFIX: &str = "ldv_px_";

/// The proxy-plane routes (paths relative to `/api/v1`). Mounted by
/// [`super::routes`] under the same `/workspaceproxies` tree.
#[must_use]
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/workspaceproxies/me/register", post(register))
        .route("/workspaceproxies/me/heartbeat", post(heartbeat))
        .route("/workspaceproxies/me/deregister", post(deregister))
}

/// One authenticated proxy row, resolved from its credential. Handlers act
/// only on this row — the credential is the identity.
pub struct AuthenticatedProxy {
    pub id: Uuid,
    pub name: String,
    pub region_id: i32,
    pub heartbeat_ttl_seconds: i32,
    pub registered_at: Option<chrono::DateTime<chrono::Utc>>,
    pub deregistered: bool,
}

impl std::fmt::Debug for AuthenticatedProxy {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AuthenticatedProxy")
            .field("id", &self.id)
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

/// Uniform 401 for every credential failure, so wrong, unknown, revoked,
/// and foreign credentials are indistinguishable (the agent API's posture).
fn unauthorized() -> ApiError {
    ApiError::from(libredev_common::Error::unauthorized(
        "Invalid workspace proxy token.",
    ))
}

/// The bearer's raw credential (`Authorization: Bearer ldv_px_...`) —
/// query transport is deliberately not accepted on this plane: it is a
/// long-lived credential and URLs end up in logs.
fn bearer<'a>(headers: &'a HeaderMap, prefix: &str) -> Option<&'a str> {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .map(str::trim)
        .filter(|token| token.starts_with(prefix))
}

impl AuthenticatedProxy {
    /// Resolve the row behind the bearer token in `parts`.
    ///
    /// # Errors
    ///
    /// Uniform 401 for a missing/foreign/malformed credential, an unknown
    /// id, or a secret that does not verify; 503 without a database; 500 on
    /// storage failure (never a leak of which lookup step failed).
    pub(crate) async fn authenticate(
        state: &AppState,
        headers: &HeaderMap,
    ) -> Result<Self, ApiError> {
        let db = store::pool(state)?;
        let Some(raw) = bearer(headers, PROXY_TOKEN_PREFIX) else {
            return Err(unauthorized());
        };
        let parsed = crate::authn::tokens::parse(raw)
            .ok()
            .filter(|parts| parts.kind == store::PROXY_TOKEN_KIND)
            .ok_or_else(unauthorized)?;
        let row = store::fetch_credential(db, parsed.id)
            .await
            .map_err(|error| store::internal("resolve proxy credential", &error))?
            .ok_or_else(unauthorized)?;
        if !state
            .auth
            .inner
            .tokens
            .verify_bytes(parsed.secret, &row.hashed_secret)
        {
            return Err(unauthorized());
        }
        Ok(Self {
            id: row.id,
            name: row.name,
            region_id: row.region_id,
            heartbeat_ttl_seconds: row.heartbeat_ttl_seconds,
            registered_at: row.registered_at,
            deregistered: row.deregistered_at.is_some(),
        })
    }
}

impl FromRequestParts<AppState> for AuthenticatedProxy {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        Self::authenticate(state, &parts.headers).await
    }
}

/// `POST /workspaceproxies/me/register` — bind the relay facts and take the
/// region live.
///
/// The body may assert the proxy's `name`/`region_id` (wiring guard: a
/// token pointed at the wrong control plane or the wrong row is rejected
/// rather than silently re-labelling another proxy), never change them.
/// `endpoint_host` is required and bare; `wss_path` must be absolute.
/// Registration is also the revival path after a graceful deregistration,
/// and re-registration is the daemon's cheap state resync: it commits only
/// the fields the daemon owns and audits one state change per transition.
async fn register(
    State(state): State<AppState>,
    proxy: AuthenticatedProxy,
    body: Result<Json<RegisterWorkspaceProxyRequest>, axum::extract::rejection::JsonRejection>,
) -> ApiResult<Json<RegisterWorkspaceProxyResponse>> {
    let db = store::pool(&state)?;
    let Json(request) = body.map_err(|_| {
        ApiError::from(libredev_common::Error::validation(
            "Invalid workspace proxy registration.",
        ))
    })?;
    if let Some(name) = request
        .name
        .as_deref()
        .filter(|name| !name.trim().is_empty())
        && name.trim() != proxy.name
    {
        return Err(store::validation(
            "name",
            "the declared name does not belong to this proxy credential",
        ));
    }
    if request
        .region_id
        .is_some_and(|region| region != proxy.region_id)
    {
        return Err(store::validation(
            "region_id",
            "the declared region does not belong to this proxy credential",
        ));
    }
    let endpoint_host = valid_hostname(request.endpoint_host.trim(), false)
        .map_err(|_| registration_invalid("endpoint_host"))?;
    let wss_path = match request.wss_path.as_deref().map(str::trim) {
        None | Some("") => store::DEFAULT_WSS_PATH.to_owned(),
        Some(path) if path.starts_with('/') && path.len() <= 128 => path.to_owned(),
        Some(_) => {
            return Err(store::validation(
                "wss_path",
                "wss_path must be an absolute path",
            ));
        }
    };
    let wildcard_hostname = request
        .wildcard_hostname
        .as_deref()
        .map(str::trim)
        .filter(|host| !host.is_empty())
        .map(|host| {
            valid_hostname(host, true).map_err(|_| registration_invalid("wildcard_hostname"))
        })
        .transpose()?
        .unwrap_or_default();
    let display_name = bounded_optional(request.display_name.as_deref(), 128, "display_name")?;
    let icon = bounded_optional(request.icon.as_deref(), 128, "icon")?;
    let version = bounded_optional(request.version.as_deref(), 64, "version")?;
    let stun_port = i32::from(request.stun_port.unwrap_or(0));

    // The transition is only auditable when it is one: capture whether the
    // row was previously registered so the first registration records a
    // state change and a plain resync does not spam the trail. The UPDATE
    // and any state-change audit share one transaction (keys.rs posture).
    let was_registered = proxy.registered_at.is_some();
    let was_deregistered = proxy.deregistered;
    let mut tx = db
        .begin()
        .await
        .map_err(|error| store::internal("begin proxy registration", &error))?;
    let stored_wildcard = sqlx::query_scalar::<_, String>(
        "UPDATE workspace_proxies SET \
           endpoint_host = $2, wss_path = $3, stun_port = $4, \
           wildcard_hostname = COALESCE(NULLIF($5, ''), wildcard_hostname), \
           display_name = COALESCE($6, display_name), icon = COALESCE($7, icon), \
           version = COALESCE($8, version), \
           registered_at = COALESCE(registered_at, now()), \
           last_heartbeat_at = now(), deregistered_at = NULL, updated_at = now() \
         WHERE id = $1 \
         RETURNING wildcard_hostname",
    )
    .bind(proxy.id)
    .bind(&endpoint_host)
    .bind(&wss_path)
    .bind(stun_port)
    .bind(&wildcard_hostname)
    .bind(&display_name)
    .bind(&icon)
    .bind(&version)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|error| store::internal("register workspace proxy", &error))?
    .ok_or_else(|| {
        ApiError::from(libredev_common::Error::unavailable(
            "Workspace proxy registration failed.",
        ))
    })?;

    if !was_registered || was_deregistered {
        let mut event = AuditEvent::background(
            AuditAction::Register,
            AuditResource::new(AuditResourceType::WorkspaceProxy, proxy.id.to_string())
                .with_target(proxy.name.clone()),
        )
        .with_optional_diff(
            Some(&serde_json::json!({ "registered": was_registered })),
            Some(&serde_json::json!({
                "registered": true,
                "region_id": proxy.region_id,
                "endpoint_host": endpoint_host,
                "wss_path": wss_path,
                "wildcard_hostname": stored_wildcard,
            })),
        );
        event.recompute_description();
        state
            .audit
            .record_tx_or_record(&mut *tx, &event)
            .await
            .map_err(|error| {
                ApiError::from(
                    libredev_common::Error::internal("The request could not be completed.")
                        .with_detail(format!("record proxy registration audit: {error}")),
                )
            })?;
    }
    tx.commit()
        .await
        .map_err(|error| store::internal("commit proxy registration", &error))?;

    super::refresh_regions(&state).await;
    tracing::info!(proxy_id = %proxy.id, region_id = proxy.region_id, %endpoint_host, "workspace proxy registered");
    Ok(Json(RegisterWorkspaceProxyResponse {
        heartbeat_ttl_seconds: proxy.heartbeat_ttl_seconds,
    }))
}

/// `POST /workspaceproxies/me/heartbeat` — keep the region inside its TTL.
///
/// A heartbeat on an unregistered proxy is a usage error (registration is
/// the state-introducing verb). A deregistered proxy still gets an honest
/// answer — `{deregistered: true}` — and the row's freshness is not
/// extended, because the region is withheld until the next registration.
async fn heartbeat(
    State(state): State<AppState>,
    proxy: AuthenticatedProxy,
) -> ApiResult<Json<WorkspaceProxyHeartbeatResponse>> {
    let db = store::pool(&state)?;
    if proxy.registered_at.is_none() {
        return Err(ApiError::from(libredev_common::Error::validation(
            "Register the workspace proxy before heartbeating.",
        )));
    }
    if !proxy.deregistered {
        let updated = sqlx::query(
            "UPDATE workspace_proxies SET last_heartbeat_at = now() \
             WHERE id = $1 AND deregistered_at IS NULL",
        )
        .bind(proxy.id)
        .execute(db)
        .await
        .map_err(|error| store::internal("workspace proxy heartbeat", &error))?;
        if updated.rows_affected() == 0 {
            // Deregistered between authentication and the update: report
            // the current truth instead of claiming freshness.
            return Ok(Json(WorkspaceProxyHeartbeatResponse {
                heartbeat_ttl_seconds: proxy.heartbeat_ttl_seconds,
                deregistered: true,
            }));
        }
    }
    Ok(Json(WorkspaceProxyHeartbeatResponse {
        heartbeat_ttl_seconds: proxy.heartbeat_ttl_seconds,
        deregistered: proxy.deregistered,
    }))
}

/// `POST /workspaceproxies/me/deregister` — take the region out of
/// rotation, keeping the row and credential alive for the next start.
/// Idempotent: the second call reports the same truth without re-auditing.
async fn deregister(
    State(state): State<AppState>,
    proxy: AuthenticatedProxy,
) -> ApiResult<Json<DeregisterWorkspaceProxyResponse>> {
    let db = store::pool(&state)?;
    let mut tx = db
        .begin()
        .await
        .map_err(|error| store::internal("begin proxy deregistration", &error))?;
    let row = sqlx::query(
        "UPDATE workspace_proxies SET deregistered_at = now(), updated_at = now() \
         WHERE id = $1 AND deregistered_at IS NULL \
         RETURNING deregistered_at",
    )
    .bind(proxy.id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|error| store::internal("deregister workspace proxy", &error))?;

    if row.is_some() {
        let mut event = AuditEvent::background(
            AuditAction::Write,
            AuditResource::new(AuditResourceType::WorkspaceProxy, proxy.id.to_string())
                .with_target(proxy.name.clone()),
        )
        .with_optional_diff(
            Some(&serde_json::json!({ "deregistered": false })),
            Some(&serde_json::json!({
                "deregistered": true,
                "region_id": proxy.region_id,
            })),
        );
        event.recompute_description();
        state
            .audit
            .record_tx_or_record(&mut *tx, &event)
            .await
            .map_err(|error| {
                ApiError::from(
                    libredev_common::Error::internal("The request could not be completed.")
                        .with_detail(format!("record proxy deregistration audit: {error}")),
                )
            })?;
    }
    tx.commit()
        .await
        .map_err(|error| store::internal("commit proxy deregistration", &error))?;

    super::refresh_regions(&state).await;
    tracing::info!(proxy_id = %proxy.id, "workspace proxy deregistered");
    Ok(Json(DeregisterWorkspaceProxyResponse {
        deregistered: true,
    }))
}

/// A present optional bounded to printable bytes; absent fields are `None`
/// so the UPDATE keeps the stored value.
fn bounded_optional(
    raw: Option<&str>,
    max: usize,
    field: &'static str,
) -> Result<Option<String>, ApiError> {
    match raw.map(str::trim).filter(|value| !value.is_empty()) {
        None => Ok(None),
        Some(value)
            if value.len() <= max
                && value
                    .bytes()
                    .all(|byte| byte.is_ascii_graphic() || byte == b' ') =>
        {
            Ok(Some(value.to_owned()))
        }
        Some(_) => Err(store::validation(
            field,
            format!("{field} must be at most {max} printable characters"),
        )),
    }
}

/// Validation errors from the shared hostname check name the generic
/// `hostname` field; on this plane each input has its own field name, so
/// the check failure is rebuilt against the field the daemon actually sent.
fn registration_invalid(field: &'static str) -> ApiError {
    ApiError::from(
        libredev_common::Error::validation("Invalid workspace proxy registration.")
            .with_validation(field, "must be a bare hostname")
            .with_detail(format!("invalid {field}")),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers_with(value: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(header::AUTHORIZATION, value.parse().expect("header value"));
        headers
    }

    #[test]
    fn bearer_prefilter_requires_the_proxy_prefix() {
        assert_eq!(
            bearer(&headers_with("Bearer ldv_px_aaaaaaaaaaaa_x"), "ldv_px_"),
            Some("ldv_px_aaaaaaaaaaaa_x")
        );
        assert_eq!(
            bearer(&headers_with("Bearer ldv_pat_aaaaaaaaaaaa_x"), "ldv_px_"),
            None
        );
        assert_eq!(
            bearer(&headers_with("Token ldv_px_aaaaaaaaaaaa_x"), "ldv_px_"),
            None
        );
        assert_eq!(bearer(&HeaderMap::new(), "ldv_px_"), None);
        // Trim tolerance matches the rest of the bearer surfaces.
        assert_eq!(
            bearer(&headers_with("Bearer  ldv_px_a_b "), "ldv_px_"),
            Some("ldv_px_a_b")
        );
    }

    #[test]
    fn bounded_optional_keeps_absent_fields_absent() {
        assert_eq!(bounded_optional(None, 8, "version").expect("none"), None);
        assert_eq!(
            bounded_optional(Some("  "), 8, "version").expect("blank"),
            None
        );
        assert_eq!(
            bounded_optional(Some(" v1.0 "), 8, "version")
                .expect("value")
                .as_deref(),
            Some("v1.0")
        );
        assert!(bounded_optional(Some(&"x".repeat(9)), 8, "version").is_err());
        assert!(bounded_optional(Some("bad\nbyte"), 8, "version").is_err());
    }
}
