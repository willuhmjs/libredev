//! Self-hosted workspace proxies: inventory, scoped credentials, and the
//! proxy registration plane.
//!
//! A workspace proxy is a relay/coordinate edge an operator deploys inside
//! their own network region. The control plane owns the inventory and the
//! routing facts; the proxy owns the data-plane listener. Dashboard and API
//! traffic never moves: the proxy only carries mesh relay traffic (workspace
//! SSH, app streams, and TCP port-forwards ride mesh tunnels that the relay
//! data plane forwards between node sessions).
//!
//! Surfaces (paths relative to `/api/v1`):
//!
//! - `GET /workspaceproxies` — the deployment inventory, gated on
//!   `read workspace_proxy`; each row carries a derived status.
//! - `POST /workspaceproxies` — mint a proxy and its one-time `ldv_px_`
//!   registration credential. The plaintext token appears in exactly this
//!   one response; the row keeps the public id12 segment and the canonical
//!   peppered HMAC, never the secret (the provisioner-key model, spec 22
//!   section 3.8, decision F2).
//! - `GET /workspaceproxies/{id|name}` — one row addressed by UUID or by
//!   case-insensitive name.
//! - `PATCH /workspaceproxies/{id|name}` — reviewed metadata update
//!   (`display_name`, `icon`, `wildcard_hostname`, `heartbeat_ttl_seconds`,
//!   `region_id`) and explicit credential rotation (`rotate_token`). Only
//!   actual changes are audited; rotation revokes the old credential in the
//!   same transaction that commits the new one and returns the fresh
//!   `ldv_px_` token exactly once (in no other response shape).
//! - `DELETE /workspaceproxies/{id|name}` — revoke: the row goes, so
//!   registration, heartbeats, and any relay admission behind the
//!   credential fail closed on the next request.
//! - `POST /workspaceproxies/me/register`, `…/me/heartbeat`,
//!   `…/me/deregister` — the proxy plane ([`plane`]). These authenticate
//!   with the `ldv_px_` credential itself, never with a user session, and
//!   the credential authenticates nowhere else: `px` is a registered token
//!   type with no [`crate::authn`] record kind, so a proxy token is a
//!   uniform 401 against every session route, and a session token is a
//!   uniform 401 against this plane. The credential is scoped to the
//!   proxy's own registration state rather than user API access by
//!   construction.
//!
//! Routing. Registration records the region facts (endpoint host, wss path,
//! STUN port, wildcard hostname) and the heartbeat keeps them fresh.
//! [`store::RegionSnapshot`] holds the live set (registered, not
//! deregistered, heartbeating inside the TTL) and
//! [`store::compose_relay_map`] merges it under the embedded region so
//! agents and dialers select proxy regions from the same `/mesh/relaymap`
//! and `/regions` reads as the embedded one. Region failover is read-time:
//! a proxy that stops heartbeating drops out when its TTL lapses, no write
//! involved.
//!
//! Authorization. The management surface is a site-scoped resource
//! (`workspace_proxy`): the deployment-owner wildcard satisfies it, as do
//! explicit site-level role grants; organization-level grants deliberately
//! never fire (the resource carries no organization), so a proxy — a
//! deployment-routing object — cannot be claimed by an organization admin.
//! The create/update/delete mutations audit transactionally with their
//! rows: a failed write (conflict, vanished row, audit failure) leaves
//! neither a changed row nor a trail entry behind.

pub mod plane;
pub mod store;

use axum::Json;
use axum::Router;
use axum::extract::{Path, State};
use axum::routing::get;
use libredev_types::workspace_proxies::{
    CreateWorkspaceProxy, CreatedWorkspaceProxy, UpdateWorkspaceProxy, UpdatedWorkspaceProxy,
    WorkspaceProxiesResponse, WorkspaceProxy,
};
use uuid::Uuid;

use crate::audit::{AuditAction, AuditEvent, AuditResource, AuditResourceType};
use crate::authn::tokens::mint;
use crate::authorization::{Action, Authorizer, Resource, resources};
use crate::{ApiError, ApiResult, AppState};

/// Inclusive proxy-name length bound; the shape rule lives in [`valid_name`].
const NAME_MAX: usize = 64;
const DISPLAY_NAME_MAX: usize = 128;
const ICON_MAX: usize = 128;
const HOSTNAME_MAX: usize = 253;
/// Shared TTL budget bounds (mirrored by the 0044 table CHECK).
const TTL_MIN: i32 = 10;
const TTL_MAX: i32 = 3600;

/// The workspace-proxy routes (management CRUD plus the `me` plane; paths
/// relative to `/api/v1`). Merged by `router.rs::api_router_with_auth`.
#[must_use]
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/workspaceproxies", get(list).post(create))
        .route(
            "/workspaceproxies/{proxy}",
            get(detail).patch(update).delete(remove),
        )
        .merge(plane::routes())
}

/// `GET /workspaceproxies` — the full inventory. The proxy table is
/// deployment-scoped and small (an operator runs a handful), so the surface
/// is a plain list; no paging budget is spent on a bounded set.
async fn list(
    State(state): State<AppState>,
    authz: Authorizer,
) -> ApiResult<Json<WorkspaceProxiesResponse>> {
    let db = store::pool(&state)?;
    require(&authz, Action::Read, None)?;
    let proxies = store::fetch_all(db).await?;
    Ok(Json(WorkspaceProxiesResponse { proxies }))
}

/// `GET /workspaceproxies/{id|name}` — one row. An unknown or invisible
/// proxy is 404 (existence is not disclosed outside the grant).
async fn detail(
    State(state): State<AppState>,
    authz: Authorizer,
    Path(selector): Path<String>,
) -> ApiResult<Json<WorkspaceProxy>> {
    let db = store::pool(&state)?;
    let proxy = store::fetch_by_selector(db, &selector).await?;
    require(&authz, Action::Read, Some(proxy.id))?;
    Ok(Json(proxy))
}

/// A freshly minted proxy credential and its hashed secret. Only this
/// function mints proxy tokens: create births the first one, rotation
/// replaces it, and in both cases only the canonical HMAC is ever handed to
/// the store — the plaintext lives in exactly one response.
fn mint_credential(state: &AppState) -> Result<MintedCredential, ApiError> {
    let (token_id, secret, token) = mint(store::PROXY_TOKEN_KIND).map_err(|error| {
        tracing::warn!(%error, "workspace proxy token mint failed");
        ApiError::from(libredev_common::Error::internal(
            "The request could not be completed.",
        ))
    })?;
    let hashed_secret = state
        .auth
        .inner
        .tokens
        .hash_secret_bytes(&secret)
        .map_err(|error| {
            tracing::warn!(%error, "workspace proxy token hashing failed");
            ApiError::from(libredev_common::Error::internal(
                "The request could not be completed.",
            ))
        })?;
    Ok(MintedCredential {
        token_id,
        hashed_secret,
        token,
    })
}

/// Minted three-part credential: the public id12 segment (selects the row),
/// the peppered HMAC (the only stored form), and the one-time plaintext.
struct MintedCredential {
    token_id: String,
    hashed_secret: Vec<u8>,
    token: String,
}

/// `POST /workspaceproxies` — mint a proxy and its one-time credential.
///
/// Region ids are auto-assigned from 2 upward (0 is "no relay" in the mesh
/// wire vocabulary, 1 is the embedded region) unless the request pins one.
/// The insert and its audit event share one transaction, so a duplicate
/// name or region 409 leaves neither behind.
async fn create(
    State(state): State<AppState>,
    authz: Authorizer,
    Json(request): Json<CreateWorkspaceProxy>,
) -> ApiResult<Json<CreatedWorkspaceProxy>> {
    let db = store::pool(&state)?;
    require(&authz, Action::Create, None)?;
    let name = valid_name(&request.name)?;
    let display_name = valid_display_name(&request.display_name)?;
    let icon = valid_icon(&request.icon)?;
    let wildcard_hostname = valid_hostname(&request.wildcard_hostname, true).or_else(|error| {
        if request.wildcard_hostname.trim().is_empty() {
            Ok(String::new())
        } else {
            Err(error)
        }
    })?;
    if request.region_id.is_some_and(|region_id| region_id < 2) {
        return Err(store::validation(
            "region_id",
            "region_id must be at least 2 (0 is no-relay, 1 is the embedded region)",
        ));
    }
    let heartbeat_ttl_seconds = request
        .heartbeat_ttl_seconds
        .unwrap_or(store::DEFAULT_TTL_SECONDS);
    if !(TTL_MIN..=TTL_MAX).contains(&heartbeat_ttl_seconds) {
        return Err(store::validation(
            "heartbeat_ttl_seconds",
            format!("heartbeat_ttl_seconds must be between {TTL_MIN} and {TTL_MAX}"),
        ));
    }

    let credential = mint_credential(&state)?;

    let mut tx = db
        .begin()
        .await
        .map_err(|error| store::internal("begin proxy create", &error))?;
    let proxy = store::insert_proxy(
        &mut tx,
        store::NewProxy {
            name: &name,
            display_name: &display_name,
            icon: &icon,
            wildcard_hostname: &wildcard_hostname,
            region_id: request.region_id,
            heartbeat_ttl_seconds,
            token_id: &credential.token_id,
            hashed_secret: &credential.hashed_secret,
        },
    )
    .await
    .map_err(|error| match &error {
        sqlx::Error::Database(database) if database.constraint() == Some(store::NAME_INDEX) => {
            ApiError::from(libredev_common::Error::conflict(
                "A workspace proxy with this name already exists.",
            ))
        }
        sqlx::Error::Database(database) if database.constraint() == Some(store::REGION_INDEX) => {
            ApiError::from(libredev_common::Error::conflict(
                "That relay region id is already assigned to a workspace proxy.",
            ))
        }
        other => store::internal("create workspace proxy", other),
    })?;

    let mut event = AuditEvent::background(
        AuditAction::Create,
        AuditResource::new(AuditResourceType::WorkspaceProxy, proxy.id.to_string())
            .with_target(proxy.name.clone()),
    )
    .with_actor_id(authz.actor_id())
    .with_optional_diff(
        None,
        Some(&serde_json::json!({
            "name": proxy.name,
            "display_name": proxy.display_name,
            "icon": proxy.icon,
            "region_id": proxy.region_id,
            "wildcard_hostname": proxy.wildcard_hostname,
            // The public id12 segment of the minted token: selecting the
            // row proves nothing (provisioner-key precedent), and
            // revocation forensics ask which token id was born/died. The
            // secret itself only ever exists as the `hashed_secret` HMAC,
            // tracked as a Hashed field (presence recorded, bytes never).
            "public_id": credential.token_id,
            "hashed_secret": true,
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
                    .with_detail(format!("record workspace proxy create audit: {error}")),
            )
        })?;
    tx.commit()
        .await
        .map_err(|error| store::internal("commit proxy create", &error))?;

    refresh_regions(&state).await;
    Ok(Json(CreatedWorkspaceProxy {
        proxy,
        token: credential.token,
    }))
}

/// The metadata fields a PATCH may change, validated against the same rules
/// as create before the database is touched. An empty change-set without
/// rotation is refused: a PATCH must assert something or it would write a
/// row no audit row could describe.
#[derive(Debug)]
struct UpdateFields {
    display_name: Option<String>,
    icon: Option<String>,
    wildcard_hostname: Option<String>,
    heartbeat_ttl_seconds: Option<i32>,
    region_id: Option<i32>,
}

fn parse_update(request: &UpdateWorkspaceProxy) -> Result<UpdateFields, ApiError> {
    if request.display_name.is_none()
        && request.icon.is_none()
        && request.wildcard_hostname.is_none()
        && request.heartbeat_ttl_seconds.is_none()
        && request.region_id.is_none()
        && !request.rotate_token
    {
        return Err(store::validation(
            "body",
            "at least one metadata field or rotate_token must be present",
        ));
    }
    if request
        .heartbeat_ttl_seconds
        .is_some_and(|ttl| !(TTL_MIN..=TTL_MAX).contains(&ttl))
    {
        return Err(store::validation(
            "heartbeat_ttl_seconds",
            format!("heartbeat_ttl_seconds must be between {TTL_MIN} and {TTL_MAX}"),
        ));
    }
    if request.region_id.is_some_and(|region_id| region_id < 2) {
        return Err(store::validation(
            "region_id",
            "region_id must be at least 2 (0 is no-relay, 1 is the embedded region)",
        ));
    }
    let wildcard_hostname = request
        .wildcard_hostname
        .as_deref()
        .map(|host| {
            if host.trim().is_empty() {
                Ok(String::new()) // an explicit clear, the same empty create accepts
            } else {
                valid_hostname(host, true)
            }
        })
        .transpose()?;
    Ok(UpdateFields {
        display_name: request
            .display_name
            .as_deref()
            .map(valid_display_name)
            .transpose()?,
        icon: request.icon.as_deref().map(valid_icon).transpose()?,
        wildcard_hostname,
        heartbeat_ttl_seconds: request.heartbeat_ttl_seconds,
        region_id: request.region_id,
    })
}

/// Add one field to the audit snapshots iff it actually changed — the trail
/// records facts, not touches.
fn track_change(
    before: &mut serde_json::Map<String, serde_json::Value>,
    after: &mut serde_json::Map<String, serde_json::Value>,
    field: &'static str,
    old: serde_json::Value,
    new: serde_json::Value,
) {
    if old != new {
        before.insert(field.to_owned(), old);
        after.insert(field.to_owned(), new);
    }
}

/// `PATCH /workspaceproxies/{id|name}` — metadata update, credential
/// rotation, or both in one transaction.
///
/// Reviewed semantics: absent fields keep their stored values, an empty
/// body (no field, no rotation) is a 400 rather than a no-op write, and the
/// audit row records only fields that actually changed. Rotation is the
/// explicit verb: the mint happens before the transaction opens, the row
/// lock serializes concurrent rotations, and one UPDATE swaps `token_id`
/// and `hashed_secret` together with the metadata — so a commit kills the
/// old credential, and any rollback (region conflict, vanished row, failed
/// audit write) leaves it the only live one. The new plaintext token rides
/// the response exactly when rotation was requested; no response ever
/// carries a hash or the previous credential's bytes.
async fn update(
    State(state): State<AppState>,
    authz: Authorizer,
    Path(selector): Path<String>,
    Json(request): Json<UpdateWorkspaceProxy>,
) -> ApiResult<Json<UpdatedWorkspaceProxy>> {
    let db = store::pool(&state)?;
    let changes = parse_update(&request)?;
    let previous = store::fetch_by_selector(db, &selector).await?;
    require(&authz, Action::Update, Some(previous.id))?;
    let rotation = request
        .rotate_token
        .then(|| mint_credential(&state))
        .transpose()?;

    let mut tx = db
        .begin()
        .await
        .map_err(|error| store::internal("begin proxy update", &error))?;
    let old_token_id = store::fetch_token_id_for_update(&mut tx, previous.id)
        .await
        .map_err(|error| store::internal("lock workspace proxy", &error))?
        .ok_or_else(store::not_found)?;
    let proxy = store::update_proxy(
        &mut tx,
        previous.id,
        store::ProxyUpdate {
            display_name: changes.display_name.as_deref(),
            icon: changes.icon.as_deref(),
            wildcard_hostname: changes.wildcard_hostname.as_deref(),
            heartbeat_ttl_seconds: changes.heartbeat_ttl_seconds,
            region_id: changes.region_id,
            token_id: rotation
                .as_ref()
                .map(|credential| credential.token_id.as_str()),
            hashed_secret: rotation
                .as_ref()
                .map(|credential| credential.hashed_secret.as_slice()),
        },
    )
    .await
    .map_err(|error| match &error {
        sqlx::Error::Database(database) if database.constraint() == Some(store::REGION_INDEX) => {
            ApiError::from(libredev_common::Error::conflict(
                "That relay region id is already assigned to a workspace proxy.",
            ))
        }
        sqlx::Error::Database(database) if database.constraint() == Some(store::TOKEN_INDEX) => {
            // A base62 id12 mint collision is not the operator's input, so
            // it never surfaces as a 409; the transaction dies with the old
            // credential untouched.
            tracing::error!("workspace proxy token id collision at rotation");
            store::internal("rotate workspace proxy credential", &error)
        }
        other => store::internal("update workspace proxy", other),
    })?
    .ok_or_else(store::not_found)?;

    let mut before = serde_json::Map::new();
    let mut after = serde_json::Map::new();
    track_change(
        &mut before,
        &mut after,
        "display_name",
        serde_json::json!(previous.display_name),
        serde_json::json!(proxy.display_name),
    );
    track_change(
        &mut before,
        &mut after,
        "icon",
        serde_json::json!(previous.icon),
        serde_json::json!(proxy.icon),
    );
    track_change(
        &mut before,
        &mut after,
        "wildcard_hostname",
        serde_json::json!(previous.wildcard_hostname),
        serde_json::json!(proxy.wildcard_hostname),
    );
    track_change(
        &mut before,
        &mut after,
        "heartbeat_ttl_seconds",
        serde_json::json!(previous.heartbeat_ttl_seconds),
        serde_json::json!(proxy.heartbeat_ttl_seconds),
    );
    track_change(
        &mut before,
        &mut after,
        "region_id",
        serde_json::json!(previous.region_id),
        serde_json::json!(proxy.region_id),
    );
    if let Some(credential) = &rotation {
        // Rotation always describes a change: `public_id` names the dead and
        // the born id segments (forensics, tracked, not a secret), and the
        // Hashed rule's presence marker fires because the sentinel values
        // differ — the rule discards both, so bytes never enter the trail.
        before.insert("public_id".to_owned(), serde_json::json!(old_token_id));
        after.insert(
            "public_id".to_owned(),
            serde_json::json!(credential.token_id),
        );
        before.insert("hashed_secret".to_owned(), serde_json::json!("replaced"));
        after.insert("hashed_secret".to_owned(), serde_json::json!("replaces"));
    }

    // An all-equal PATCH still moves `updated_at` but must not audit: like
    // the plane's idempotent verbs, only transitions leave a trail row.
    if !before.is_empty() {
        let mut event = AuditEvent::background(
            AuditAction::Write,
            AuditResource::new(AuditResourceType::WorkspaceProxy, proxy.id.to_string())
                .with_target(proxy.name.clone()),
        )
        .with_actor_id(authz.actor_id())
        .with_optional_diff(
            Some(&serde_json::Value::Object(before)),
            Some(&serde_json::Value::Object(after)),
        );
        event.recompute_description();
        state
            .audit
            .record_tx_or_record(&mut *tx, &event)
            .await
            .map_err(|error| {
                ApiError::from(
                    libredev_common::Error::internal("The request could not be completed.")
                        .with_detail(format!("record workspace proxy update audit: {error}")),
                )
            })?;
    }
    tx.commit()
        .await
        .map_err(|error| store::internal("commit proxy update", &error))?;

    // Metadata feeds the published region facts (label, icon, wildcard,
    // TTL, region id): refresh so the relay map and `/regions` converge
    // immediately, exactly as the registration plane does after a write.
    refresh_regions(&state).await;
    tracing::info!(proxy_id = %proxy.id, region_id = proxy.region_id, rotated = rotation.is_some(), "workspace proxy updated");
    Ok(Json(UpdatedWorkspaceProxy {
        proxy,
        token: rotation.map(|credential| credential.token),
    }))
}

/// `DELETE /workspaceproxies/{id|name}` — revoke a proxy.
///
/// Deleting the row is the revocation: the plane resolves credentials by
/// row, so registration and heartbeats fail closed immediately, and the
/// region leaves the live snapshot here. The delete (whose `RETURNING`
/// carries the dead credential's public id) and its audit event share one
/// transaction.
async fn remove(
    State(state): State<AppState>,
    authz: Authorizer,
    Path(selector): Path<String>,
) -> ApiResult<Json<WorkspaceProxy>> {
    let db = store::pool(&state)?;
    let proxy = store::fetch_by_selector(db, &selector).await?;
    require(&authz, Action::Delete, Some(proxy.id))?;

    let mut tx = db
        .begin()
        .await
        .map_err(|error| store::internal("begin proxy revoke", &error))?;
    let token_id: Option<String> =
        sqlx::query_scalar("DELETE FROM workspace_proxies WHERE id = $1 RETURNING token_id")
            .bind(proxy.id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|error| store::internal("delete workspace proxy", &error))?;

    let mut event = AuditEvent::background(
        AuditAction::Delete,
        AuditResource::new(AuditResourceType::WorkspaceProxy, proxy.id.to_string())
            .with_target(proxy.name.clone())
            .with_deleted(true),
    )
    .with_actor_id(authz.actor_id())
    .with_optional_diff(
        Some(&serde_json::json!({
            "name": proxy.name,
            "display_name": proxy.display_name,
            "icon": proxy.icon,
            "region_id": proxy.region_id,
            "wildcard_hostname": proxy.wildcard_hostname,
            "endpoint_host": proxy.endpoint_host,
            "public_id": token_id,
            "hashed_secret": true,
        })),
        None,
    );
    event.recompute_description();
    state
        .audit
        .record_tx_or_record(&mut *tx, &event)
        .await
        .map_err(|error| {
            ApiError::from(
                libredev_common::Error::internal("The request could not be completed.")
                    .with_detail(format!("record workspace proxy delete audit: {error}")),
            )
        })?;
    tx.commit()
        .await
        .map_err(|error| store::internal("commit proxy revoke", &error))?;

    refresh_regions(&state).await;
    Ok(Json(proxy))
}

/// The site-scoped RBAC funnel, mirroring the provisioner-key posture:
/// row-addressed denies are 404 (existence stays hidden), a denied
/// mutation on a readable resource is the generic 403, and a denied
/// collection read is 403 (the path itself is public knowledge; there is
/// no row existence to leak).
fn require(authz: &Authorizer, action: Action, id: Option<Uuid>) -> Result<(), ApiError> {
    let mut resource = Resource::new(resources::WORKSPACE_PROXY);
    if let Some(id) = id {
        resource = resource.with_id(id);
    }
    if authz.decision(action, &resource).is_allow() {
        return Ok(());
    }
    if action == Action::Read && id.is_none() {
        return Err(ApiError::from(libredev_common::Error::forbidden(
            "You do not have permission to perform this action.",
        )));
    }
    let visible = id.is_some_and(|_| authz.decision(Action::Read, &resource).is_allow());
    Err(if visible || id.is_none() {
        ApiError::from(libredev_common::Error::forbidden(
            "You do not have permission to perform this action.",
        ))
    } else {
        store::not_found()
    })
}

/// Recompute the live-region snapshot from the database (best-effort: a
/// failed refresh keeps the previous snapshot and logs honestly).
pub async fn refresh_regions(state: &AppState) {
    if let Some(db) = &state.db {
        store::refresh_snapshot(db, state.workspace_proxies.as_ref()).await;
    }
}

/// Name shape (provisioner-key precedent): `[A-Za-z0-9]` edges with
/// `._-` between them, bounded.
fn valid_name(raw: &str) -> Result<String, ApiError> {
    let name = raw.trim();
    if name.is_empty() || name.len() > NAME_MAX {
        return Err(store::validation(
            "name",
            format!("name must be 1-{NAME_MAX} characters"),
        ));
    }
    let symbol_ok = |index: usize| matches!(name.as_bytes()[index], b'-' | b'_' | b'.');
    let shape_ok = name.bytes().enumerate().all(|(index, byte)| {
        byte.is_ascii_alphanumeric() || (symbol_ok(index) && index > 0 && index + 1 < name.len())
    }) && name
        .bytes()
        .next()
        .is_some_and(|byte| byte.is_ascii_alphanumeric());
    if !shape_ok {
        return Err(store::validation(
            "name",
            "name may contain letters, digits, '-', '_', and '.' between alphanumeric edges",
        ));
    }
    Ok(name.to_owned())
}

fn valid_display_name(raw: &str) -> Result<String, ApiError> {
    let display = raw.trim();
    let printable = display.len() <= DISPLAY_NAME_MAX
        && display
            .bytes()
            .all(|byte| byte.is_ascii_graphic() || byte == b' ');
    if printable {
        Ok(display.to_owned())
    } else {
        Err(store::validation(
            "display_name",
            format!("display_name must be at most {DISPLAY_NAME_MAX} printable characters"),
        ))
    }
}

fn valid_icon(raw: &str) -> Result<String, ApiError> {
    let icon = raw.trim();
    let shape_ok = icon.len() <= ICON_MAX
        && (icon.is_empty()
            || icon.starts_with('/')
            || icon.starts_with("http://")
            || icon.starts_with("https://"));
    if shape_ok {
        Ok(icon.to_owned())
    } else {
        Err(store::validation(
            "icon",
            "icon must be an absolute path or http(s) URL",
        ))
    }
}

/// Bare hostname, optionally wildcard-prefixed (`*.apps.example`):
/// dot-separated labels of `[A-Za-z0-9-]` with alphanumeric edges and at
/// least one dot. Shared with the plane (`endpoint_host`).
pub(crate) fn valid_hostname(raw: &str, allow_wildcard: bool) -> Result<String, ApiError> {
    let candidate = raw.trim();
    let invalid = |detail: &'static str| store::validation("hostname", detail);
    if candidate.is_empty() || candidate.len() > HOSTNAME_MAX {
        return Err(invalid("a bare hostname is required"));
    }
    if candidate.contains("://")
        || candidate.contains('/')
        || candidate.contains(':')
        || candidate.starts_with('.')
        || candidate.ends_with('.')
    {
        return Err(invalid("hostname must be bare: no scheme, port, or path"));
    }
    let (labels_src, wildcard) = match candidate.strip_prefix("*.") {
        Some(rest) => (rest, true),
        None => (candidate, false),
    };
    if wildcard && !allow_wildcard {
        return Err(invalid(
            "this field takes a bare hostname without a wildcard prefix",
        ));
    }
    let label_ok = |label: &str| {
        !label.is_empty()
            && label.len() <= 63
            && label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            && label
                .bytes()
                .next()
                .is_some_and(|byte| byte.is_ascii_alphanumeric())
            && label
                .bytes()
                .last()
                .is_some_and(|byte| byte.is_ascii_alphanumeric())
    };
    let mut labels = labels_src.split('.').peekable();
    let shaped = labels.peek().is_some() && labels.all(label_ok);
    if shaped && labels_src.contains('.') {
        Ok(candidate.to_owned())
    } else {
        Err(invalid(
            "hostname must be dot-separated labels of letters, digits, and '-' with at least one dot",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_follow_the_provisioner_key_shape() {
        assert_eq!(valid_name("eu-west").expect("name"), "eu-west");
        assert_eq!(valid_name("  a.b_c-d9  ").expect("name"), "a.b_c-d9");
        for bad in [
            "",
            "  ",
            "-lead",
            "trail-",
            ".dot",
            &"x".repeat(65),
            "eu west",
        ] {
            assert!(valid_name(bad).is_err(), "name {bad:?} must fail");
        }
    }

    #[test]
    fn hostnames_are_bare_with_optional_wildcard() {
        assert_eq!(
            valid_hostname("relay.example.com", false).expect("host"),
            "relay.example.com"
        );
        assert_eq!(
            valid_hostname("*.apps.example", true).expect("wildcard"),
            "*.apps.example"
        );
        assert!(valid_hostname("*.apps.example", false).is_err());
        for bad in [
            "",
            "https://relay.example",
            "relay.example:443",
            "relay.example/path",
            "relay",
            "-bad.example",
            "bad-.example",
            ".leading.example",
        ] {
            assert!(valid_hostname(bad, true).is_err(), "host {bad:?} must fail");
        }
    }

    #[test]
    fn icons_and_display_names_are_bounded() {
        assert_eq!(valid_icon("/icon.png").expect("icon"), "/icon.png");
        assert!(valid_icon("icon.png").is_err());
        assert!(valid_icon(&"x".repeat(129)).is_err());
        assert_eq!(
            valid_display_name("EU (west)").expect("display"),
            "EU (west)"
        );
        assert!(valid_display_name(&"x".repeat(129)).is_err());
    }

    #[test]
    fn empty_update_bodies_are_refused_rotation_is_never_implicit() {
        let empty = serde_json::from_str::<UpdateWorkspaceProxy>("{}").expect("empty body");
        let error = parse_update(&empty).expect_err("empty PATCH must 400");
        let validations = error.error.validations();
        assert_eq!(validations.len(), 1, "one field error: {validations:?}");
        assert_eq!(validations[0].field, "body");
        assert!(validations[0].detail.contains("rotate_token"));
        let rotate_only = serde_json::from_str::<UpdateWorkspaceProxy>(r#"{"rotate_token": true}"#)
            .expect("json");
        let fields = parse_update(&rotate_only).expect("rotation asserts something");
        assert!(fields.display_name.is_none());
        assert!(fields.region_id.is_none());
    }

    #[test]
    fn update_fields_share_the_create_bounds() {
        let body = serde_json::from_str::<UpdateWorkspaceProxy>(
            r#"{"display_name": "  Frankfurt  ", "icon": " /i.png ", "heartbeat_ttl_seconds": 60}"#,
        )
        .expect("json");
        let fields = parse_update(&body).expect("valid");
        assert_eq!(fields.display_name.as_deref(), Some("Frankfurt"));
        assert_eq!(fields.icon.as_deref(), Some("/i.png"));
        assert_eq!(fields.heartbeat_ttl_seconds, Some(60));
        let long_name = format!(r#"{{"display_name": "{}"}}"#, "x".repeat(129));
        for bad in [
            r#"{"heartbeat_ttl_seconds": 9}"#,
            r#"{"heartbeat_ttl_seconds": 3601}"#,
            r#"{"region_id": 1}"#,
            r#"{"region_id": 0}"#,
            r#"{"wildcard_hostname": "https://apps.example"}"#,
            r#"{"icon": "icon.png"}"#,
            long_name.as_str(),
        ] {
            let body = serde_json::from_str::<UpdateWorkspaceProxy>(bad).expect("json");
            assert!(parse_update(&body).is_err(), "body {bad} must fail");
        }
        let ttl_edge =
            serde_json::from_str::<UpdateWorkspaceProxy>(r#"{"heartbeat_ttl_seconds": 3600}"#)
                .expect("json");
        assert!(parse_update(&ttl_edge).is_ok());
    }

    #[test]
    fn wildcard_hostname_clears_only_with_an_explicit_empty_string() {
        let clear = serde_json::from_str::<UpdateWorkspaceProxy>(r#"{"wildcard_hostname": ""}"#)
            .expect("json");
        let fields = parse_update(&clear).expect("clear");
        assert_eq!(fields.wildcard_hostname.as_deref(), Some(""));
        let set =
            serde_json::from_str::<UpdateWorkspaceProxy>(r#"{"wildcard_hostname": "*.apps.eu"}"#)
                .expect("json");
        let fields = parse_update(&set).expect("set");
        assert_eq!(fields.wildcard_hostname.as_deref(), Some("*.apps.eu"));
    }
}
