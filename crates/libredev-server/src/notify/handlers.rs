//! Authenticated inbox, preference, template, and deployment notification
//! settings handlers.

use std::collections::BTreeMap;

use axum::{
    Json,
    body::to_bytes,
    extract::{Path, Request, State},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use libredev_notify::{Method, NotificationPreference, NotificationTemplate, NotifyError};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::{PgPool, Row as _};
use uuid::Uuid;

use crate::{
    ApiError, ApiResult, AppState,
    audit::{AuditAction, AuditDiffField, AuditEvent, AuditResource, AuditResourceType},
    authn::AuthContext,
    authorization::{Action, Authorizer, Resource},
    backfill,
};

/// `GET /notifications/unread` response: the caller's unread inbox count,
/// mirroring the list semantics (archived and soft-deleted rows excluded).
/// The frontend bell can cheaply badge this instead of paging the list.
#[derive(Debug, Serialize)]
pub struct UnreadCount {
    /// Unread `inbox_notifications` rows owned by the caller.
    pub count: i64,
}

/// Deployment-wide notification settings. Any authenticated user may read
/// this; only a caller with deployment-config update permission may change it.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct NotificationsSettings {
    /// Pause all notification delivery without discarding queued messages.
    #[serde(default)]
    pub notifier_paused: bool,
}

/// Both the Coder `template_disabled_map` spelling and libredev's existing
/// `disabled` map are accepted. The Coder map wins if a client sends both.
#[derive(Debug, Default, Deserialize)]
pub struct PreferencesUpdate {
    #[serde(default)]
    template_disabled_map: BTreeMap<String, bool>,
    #[serde(default)]
    disabled: BTreeMap<String, bool>,
}

impl PreferencesUpdate {
    fn merged(self) -> BTreeMap<String, bool> {
        let mut merged = self.disabled;
        merged.extend(self.template_disabled_map);
        merged
    }
}

/// Optional method selector for `POST /notifications/test`.
#[derive(Debug, Default, Deserialize)]
pub struct TestNotificationRequest {
    method: Option<String>,
}

/// Request body for the deployment-level event routing control.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateNotificationTemplateMethodRequest {
    method: String,
}

/// Self-addressed custom notification request.
#[derive(Debug, Deserialize)]
pub struct CustomNotificationRequest {
    content: CustomNotificationContent,
}

#[derive(Debug, Deserialize)]
pub struct CustomNotificationContent {
    title: String,
    message: String,
}

/// Available external transports and the deployment default. Inbox is implicit.
#[derive(Debug, Serialize)]
pub struct DispatchMethodsResponse {
    pub available: Vec<String>,
    pub default: String,
}

/// `GET /notifications/unread`: unread count for the authenticated user.
/// Owner-scoped like the inbox list (spec 02): the query filters on
/// `auth.user.id`, so cross-organization reads are impossible. The
/// credential scope gate matches the inbox reads: full sessions and
/// `read_personal` credentials pass; empty-scope and generic-scope
/// credentials fail closed.
pub async fn unread_count(
    State(state): State<AppState>,
    auth: AuthContext,
) -> ApiResult<Json<UnreadCount>> {
    auth.require_scope("read_personal")?;
    let pool = backfill::pool(&state)?;
    let count = super::store::count_unread(pool, auth.user.id).await?;
    Ok(Json(UnreadCount { count }))
}

/// `GET /notifications/settings`: deployment pause state for any signed-in
/// user. The value is persisted in the database, not process memory.
pub async fn notifications_settings(
    State(state): State<AppState>,
    _auth: AuthContext,
) -> ApiResult<Json<NotificationsSettings>> {
    let pool = backfill::pool(&state)?;
    let notifier_paused = super::store::notify_store(pool)
        .notifier_paused()
        .await
        .map_err(notify_api_error)?;
    Ok(Json(NotificationsSettings { notifier_paused }))
}

/// `PUT /notifications/settings`: update deployment pause state. Coarse
/// deployment-administration gate for every caller — the narrow
/// `deployment:update` credential scope, fail-closed rejection of
/// resource-allow-listed credentials on the ID-less site pseudo-resource,
/// and the site-scoped `deployment` update RBAC decision. A read-only or
/// empty-scope owner PAT can no longer toggle the pause.
pub async fn put_notifications_settings(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(settings): Json<NotificationsSettings>,
) -> ApiResult<Json<NotificationsSettings>> {
    require_deployment_notifications_update(&state, &auth).await?;
    let pool = backfill::pool(&state)?;
    super::store::notify_store(pool)
        .set_notifier_paused(settings.notifier_paused)
        .await
        .map_err(notify_api_error)?;
    Ok(Json(settings))
}

/// Shared coarse gate for the deployment notification administration
/// surfaces (pause toggle, template-method routing, test delivery),
/// mirroring the scheduling lane's deployment quiet-hours contract:
///
/// 1. the narrow `deployment:update` credential scope is required, so
///    read-only and empty-scope PATs — including an owner's — are refused
///    before any state is touched;
/// 2. deployment settings have no concrete resource id, so a PAT with a
///    resource allow-list cannot prove the global pseudo-resource is
///    included and fails closed;
/// 3. the authorization engine then decides `Update` on the site-scoped
///    `deployment` pseudo-resource (deployment owners pass through the
///    mirrored site wildcard grant; operators can be delegated explicitly).
///
/// Returns the resolved [`Authorizer`] for callers that reuse it as the
/// actor identity.
async fn require_deployment_notifications_update(
    state: &AppState,
    auth: &AuthContext,
) -> ApiResult<Authorizer> {
    auth.require_scope("deployment:update")?;
    if auth
        .authorization_scope()
        .is_some_and(|scope| !scope.any_resource)
    {
        return Err(ApiError::from(libredev_common::Error::forbidden(
            "You do not have permission to perform this action.",
        )));
    }
    let authz = Authorizer::from_context(state, auth).await?;
    authz.require(Action::Update, &Resource::new("deployment"))?;
    Ok(authz)
}

/// `GET /notifications/templates`: live template metadata used to render
/// preference controls. No template content or recipient data is exposed.
pub async fn templates(
    State(state): State<AppState>,
    _auth: AuthContext,
) -> ApiResult<Json<Vec<NotificationTemplate>>> {
    let pool = backfill::pool(&state)?;
    let templates = super::store::notify_store(pool)
        .templates()
        .await
        .map_err(notify_api_error)?;
    Ok(Json(templates))
}

/// `GET /notifications/templates/system`: lifecycle templates in the
/// Workspace Events group. Custom test templates remain available through the
/// general metadata route.
pub async fn system_templates(
    State(state): State<AppState>,
    _auth: AuthContext,
) -> ApiResult<Json<Vec<NotificationTemplate>>> {
    let pool = backfill::pool(&state)?;
    let mut templates = super::store::notify_store(pool)
        .templates()
        .await
        .map_err(notify_api_error)?;
    templates.retain(|template| template.group_name == "Workspace Events");
    Ok(Json(templates))
}

/// `PUT /notifications/templates/{notification_template}/method`: choose the
/// delivery route for one event template. Only the implemented inbox, SMTP,
/// and webhook methods are accepted; a canonical but unimplemented method is
/// rejected rather than creating a permanently undeliverable route.
///
/// Deployment-administration gate: the shared narrow-scope/deployment-RBAC
/// funnel, so read-only and empty-scope owner PATs are refused.
///
/// The template update and its audit event share one database transaction.
/// Repeating the already-selected singleton method returns `304 Not Modified`
/// without writing a row or an audit event.
pub async fn put_notification_template_method(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(template_id): Path<Uuid>,
    request: Request,
) -> ApiResult<Response> {
    require_deployment_notifications_update(&state, &auth).await?;

    let (parts, body) = request.into_parts();
    let bytes = to_bytes(body, 4096).await.map_err(|error| {
        ApiError::from(
            libredev_common::Error::validation("Invalid notification template method request.")
                .with_detail(error.to_string()),
        )
    })?;
    let request_update: UpdateNotificationTemplateMethodRequest = serde_json::from_slice(&bytes)
        .map_err(|error| {
            ApiError::from(
                libredev_common::Error::validation("Invalid notification template method request.")
                    .with_detail(error.to_string()),
            )
        })?;
    let method = parse_template_method(&request_update.method)?;
    let pool = backfill::pool(&state)?;
    let mut tx = pool
        .begin()
        .await
        .map_err(|error| backfill::internal("begin notification template method update", &error))?;
    let method_update = super::store::notify_store(pool)
        .update_template_method_tx(&mut tx, template_id, method)
        .await
        .map_err(notify_api_error)?;

    if !method_update.changed {
        tx.commit().await.map_err(|error| {
            backfill::internal("commit unchanged notification template method", &error)
        })?;
        return Ok(StatusCode::NOT_MODIFIED.into_response());
    }

    let previous_method = method_update
        .before
        .methods
        .first()
        .map_or("", |method| method.as_str())
        .to_owned();
    let before_methods: Vec<&str> = method_update
        .before
        .methods
        .iter()
        .map(|method| method.as_str())
        .collect();
    let after_methods: Vec<&str> = method_update
        .after
        .methods
        .iter()
        .map(|method| method.as_str())
        .collect();
    let mut diff = BTreeMap::new();
    diff.insert(
        "methods".to_owned(),
        AuditDiffField {
            old: Some(json!(before_methods)),
            new: Some(json!(after_methods)),
            secret: false,
        },
    );
    let event = AuditEvent::from_auth(
        &parts,
        &auth,
        AuditAction::Write,
        AuditResource::new(
            AuditResourceType::Other("notification_template".to_owned()),
            template_id.to_string(),
        )
        .with_target(method_update.before.name.clone()),
    )
    .with_diff_map(diff)
    .with_additional(json!({
        "kind": "notification_template_method_updated",
        "method": method.as_str(),
        "previous_method": previous_method,
    }));
    crate::users::record_audit_tx(&state.audit, &mut tx, &event).await?;
    tx.commit().await.map_err(|error| {
        backfill::internal("commit notification template method update", &error)
    })?;

    Ok((
        StatusCode::OK,
        Json(NotificationTemplate::from_template(&method_update.after)),
    )
        .into_response())
}

fn parse_template_method(raw: &str) -> ApiResult<Method> {
    match Method::parse(raw) {
        Some(method @ (Method::Inbox | Method::Smtp | Method::Webhook)) => Ok(method),
        _ => Err(ApiError::from(
            libredev_common::Error::validation("Invalid notification template method.")
                .with_validation(
                    "method",
                    format!("{raw:?} is not a valid method; inbox, smtp, or webhook are the available options"),
                ),
        )),
    }
}

/// `GET /notifications/dispatch-methods`: configured external transports and
/// the default used by test/custom enqueueing.
pub async fn dispatch_methods(
    State(state): State<AppState>,
    _auth: AuthContext,
) -> ApiResult<Json<DispatchMethodsResponse>> {
    Ok(Json(DispatchMethodsResponse {
        available: super::service::available_methods(&state.config)
            .into_iter()
            .map(|method| method.as_str().to_owned())
            .collect(),
        default: super::service::default_method(&state.config)
            .as_str()
            .to_owned(),
    }))
}

/// `POST /notifications/test`: deployment-administrator-only durable test
/// enqueue. An empty body selects the deployment default; `{ "method": ... }`
/// selects one configured transport explicitly. The shared deployment gate
/// refuses read-only and empty-scope owner PATs.
pub async fn post_test_notification(
    State(state): State<AppState>,
    auth: AuthContext,
    request: Request,
) -> ApiResult<StatusCode> {
    let authz = require_deployment_notifications_update(&state, &auth).await?;
    let bytes = to_bytes(request.into_body(), 4096).await.map_err(|error| {
        ApiError::from(
            libredev_common::Error::validation("Invalid notification request.")
                .with_detail(error.to_string()),
        )
    })?;
    let request: TestNotificationRequest = if bytes.is_empty() {
        TestNotificationRequest::default()
    } else {
        serde_json::from_slice(&bytes).map_err(|error| {
            ApiError::from(
                libredev_common::Error::validation("Invalid notification request.")
                    .with_detail(error.to_string()),
            )
        })?
    };
    let method = request
        .method
        .as_deref()
        .map(|raw| {
            Method::parse(raw).ok_or_else(|| {
                ApiError::from(
                    libredev_common::Error::validation("Invalid notification method.")
                        .with_validation("method", "expected inbox, smtp, or webhook"),
                )
            })
        })
        .transpose()?;
    let pool = backfill::pool(&state)?;
    super::service::enqueue_test(pool, &state.config, authz.actor_id(), method).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /notifications/custom`: enqueue a self-addressed custom
/// notification. Personal-write surface: the `update_personal` credential
/// gate keeps empty, generic, and read-only credentials out (full sessions
/// pass); the enqueue is owner-scoped by construction.
pub async fn post_custom_notification(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(request): Json<CustomNotificationRequest>,
) -> ApiResult<StatusCode> {
    auth.require_scope("update_personal")?;
    let pool = backfill::pool(&state)?;
    super::service::enqueue_custom(
        pool,
        &state.config,
        auth.user.id,
        &request.content.title,
        &request.content.message,
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Coder-style `GET /users/{user}/notifications/preferences`.
pub async fn user_preferences(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(user): Path<String>,
) -> ApiResult<Json<Vec<NotificationPreference>>> {
    get_preferences(state, auth, &user).await
}

/// libredev's original self-service preference path.
pub async fn me_preferences(
    State(state): State<AppState>,
    auth: AuthContext,
) -> ApiResult<Json<Vec<NotificationPreference>>> {
    get_preferences(state, auth, "me").await
}

/// Coder-style `PUT /users/{user}/notifications/preferences`.
pub async fn put_user_preferences(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(user): Path<String>,
    Json(update): Json<PreferencesUpdate>,
) -> ApiResult<Json<Vec<NotificationPreference>>> {
    put_preferences(state, auth, &user, update).await
}

/// libredev's original self-service preference update path.
pub async fn put_me_preferences(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(update): Json<PreferencesUpdate>,
) -> ApiResult<Json<Vec<NotificationPreference>>> {
    put_preferences(state, auth, "me", update).await
}

async fn get_preferences(
    state: AppState,
    auth: AuthContext,
    raw_user: &str,
) -> ApiResult<Json<Vec<NotificationPreference>>> {
    // Self-addressed preference reads gate on the narrow personal literal
    // and evaluate `Action::ReadPersonal` through the engine (the
    // resolve-layer self-service floor carries ordinary members); foreign
    // targets keep the generic `read` gate plus ordinary-verb RBAC.
    // Empty-scope credentials fail closed on both paths.
    let pool = backfill::pool(&state)?;
    let target = resolve_target(pool, &auth, raw_user).await?;
    if target == auth.user.id {
        auth.require_scope("read_personal")?;
    } else {
        auth.require_scope("read")?;
    }
    authorize_preference(&state, &auth, target, Action::ReadPersonal, Action::Read).await?;
    let preferences = super::store::notify_store(pool)
        .preferences(target)
        .await
        .map_err(notify_api_error)?;
    Ok(Json(preferences))
}

async fn put_preferences(
    state: AppState,
    auth: AuthContext,
    raw_user: &str,
    update: PreferencesUpdate,
) -> ApiResult<Json<Vec<NotificationPreference>>> {
    // Self-addressed preference writes gate on `update_personal` and
    // evaluate `Action::UpdatePersonal` through the engine; foreign writes
    // keep the generic `update` gate plus ordinary-verb RBAC. Empty and
    // read-only credentials — including an owner's generic or read-only PAT
    // — fail closed.
    let pool = backfill::pool(&state)?;
    let target = resolve_target(pool, &auth, raw_user).await?;
    if target == auth.user.id {
        auth.require_scope("update_personal")?;
    } else {
        auth.require_scope("update")?;
    }
    authorize_preference(
        &state,
        &auth,
        target,
        Action::UpdatePersonal,
        Action::Update,
    )
    .await?;
    let updates = super::store::parse_preference_updates(&update.merged())?;
    let preferences = super::store::notify_store(pool)
        .update_preferences(target, &updates)
        .await
        .map_err(notify_api_error)?;
    Ok(Json(preferences))
}

async fn resolve_target(pool: &PgPool, auth: &AuthContext, raw: &str) -> ApiResult<Uuid> {
    if raw == "me" {
        return Ok(auth.user.id);
    }
    if let Ok(id) = Uuid::parse_str(raw) {
        let row = sqlx::query("SELECT id FROM users WHERE id = $1 AND deleted_at IS NULL")
            .bind(id)
            .fetch_optional(pool)
            .await
            .map_err(|error| backfill::internal("resolve notification preference user", &error))?;
        return row
            .map(|row| row.get("id"))
            .ok_or_else(|| ApiError::from(libredev_common::Error::not_found()));
    }
    let row = sqlx::query(
        "SELECT id FROM users WHERE lower(username) = lower($1) AND deleted_at IS NULL",
    )
    .bind(raw)
    .fetch_optional(pool)
    .await
    .map_err(|error| backfill::internal("resolve notification preference username", &error))?;
    row.map(|row| row.get("id"))
        .ok_or_else(|| ApiError::from(libredev_common::Error::not_found()))
}

/// RBAC for the preference surface. Self-addressed requests evaluate the
/// personal verb against the owner-scoped `notification_preference`
/// resource — the resolve-layer self-service floor carries ordinary
/// members and the engine still intersects with the credential's token
/// scope (a resource-allow-listed PAT cannot address this ID-less
/// collection, so it fails closed by design). Foreign targets keep the
/// ordinary-verb RBAC unchanged. The credential-scope gate is applied by
/// `get_preferences`/`put_preferences` before this runs.
async fn authorize_preference(
    state: &AppState,
    auth: &AuthContext,
    target: Uuid,
    self_action: Action,
    foreign_action: Action,
) -> ApiResult<()> {
    let authz = Authorizer::from_context(state, auth).await?;
    let resource = Resource::new("notification_preference").with_owner(target);
    if target == auth.user.id {
        return authz.require(self_action, &resource);
    }
    authz.require(foreign_action, &resource)
}

fn notify_api_error(error: NotifyError) -> ApiError {
    match error {
        NotifyError::NotFound { .. } => ApiError::from(libredev_common::Error::not_found()),
        other => ApiError::from(super::store::common_error(
            "notification preference or settings operation failed",
            other,
        )),
    }
}
