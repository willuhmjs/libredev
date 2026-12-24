//! Scoped provisioner key administration: `GET|POST /provisioners/keys`,
//! `GET|DELETE /provisioners/keys/{key}`.
//!
//! A provisioner key is an organization-scoped daemon credential: the mint
//! produces a canonical `ldv_pr_<id12>_<secret43>` token (spec 22 section
//! 3.8, decision F2), only its id12 part and an HMAC of the secret are
//! stored (`provisioner_keys.token_id` / `hashed_secret`), and the plaintext
//! is returned exactly once in the create response. Deletion is revocation:
//! the daemon plane fails closed on the missing row per RPC, and the store
//! re-checks it at claim time, so a revoked key cannot mint new handshakes
//! or claims within the heartbeat budget.
//!
//! The key's `tags` are fixed restrictions (the Coder-style scoped key
//! model): a daemon may only register under the key when its declared tags
//! contain them. Reserved `scope`/`owner` tags are enforced by the handshake
//! from the token flavor alone, so the create surface rejects them outright
//! rather than letting an operator write a restriction the daemon plane
//! silently rewrites.
//!
//! Authorization mirrors the job surface:
//! - list: rows gated per row on `read provisioner_key` in the owning
//!   organization; an explicit unreadable `organization_id` is an explicit
//!   403;
//! - detail of an invisible key: 404 (existence is not disclosed);
//! - create: `create provisioner_key` in the target organization;
//! - delete: visible-but-undeletable is 403, invisible is 404.
//!
//! Every operation also requires the credential's action scope (`read` for
//! reads, `libredev:all` for mint/revoke) and, when migration 0028 carries a
//! resource allow-list, an allow-listed target organization for collection
//! checks or concrete key for row checks. Deployment-owner RBAC never
//! bypasses those credential checks.

use axum::Json;
use axum::extract::{Path, Query, State};
use libredev_types::provisioners::{CreateProvisionerKey, CreatedProvisionerKey, ProvisionerKey};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::{PgPool, Row as _, postgres::PgRow};
use uuid::Uuid;

use crate::audit::{AuditAction, AuditEvent, AuditResource, AuditResourceType};
use crate::authn::middleware::AuthContext;
use crate::authn::tokens::mint;
use crate::authorization::{Action, Authorizer, Resource, resources};
use crate::backfill::Page;
use crate::{ApiError, AppState};

use super::{internal, not_found, pool, validation};

/// Largest accepted `limit` per page.
const MAX_LIMIT: i64 = 100;
const DEFAULT_LIMIT: i64 = 25;

/// Inclusive key-name length bound; the shape rules live in [`valid_name`].
const NAME_MAX: usize = 64;

/// Names that must never be a user-chosen key name. The daemon registry
/// namespaces unscoped identities as `psk:<id>` and `session:<user>` in
/// `provisioners.key_id`; a key literally named after a namespace makes
/// registry and audit output ambiguous about which identity acted.
const RESERVED_NAMES: [&str; 2] = ["psk", "session"];

/// Unique-index name whose violation maps to a 409 (Coder semantics: key
/// names are unique per organization, case-insensitively).
const ORG_NAME_INDEX: &str = "provisioner_keys_org_name_lower";

#[derive(Debug, Deserialize)]
pub struct ListQuery {
    /// Restrict to one organization (id).
    #[serde(default)]
    pub organization_id: Option<Uuid>,
    #[serde(default)]
    pub limit: Option<String>,
    /// Opaque keyset cursor from a previous `next_cursor` (rows arrive
    /// oldest-first by keyset position over the time-ordered uuidv7 id).
    #[serde(default)]
    pub after: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct CreateQuery {
    /// The organization the key is minted into. Required: the key row has
    /// no other org source, and guessing one from the caller's membership
    /// would silently place a credential.
    #[serde(default)]
    pub organization_id: Option<Uuid>,
}

/// `GET /provisioners/keys` — page over the caller's visible keys, oldest
/// first (uuidv7 ids are time-ordered, so the id keyset is creation order).
///
/// # Errors
///
/// 400 invalid cursor/limit, 401 unauthenticated, 403 organization filter
/// the caller cannot address, 503 database disconnected, 500 storage
/// failure.
pub async fn list(
    State(state): State<AppState>,
    auth: AuthContext,
    authz: Authorizer,
    query: Query<ListQuery>,
) -> Result<Json<Page<ProvisionerKey>>, ApiError> {
    require_key_scope(&auth, Action::Read)?;
    let db = pool(&state)?;
    let limit = parse_limit(query.limit.as_deref())?;
    let after = match query.after.as_deref().filter(|raw| !raw.is_empty()) {
        None => None,
        Some(raw) => Some(
            raw.parse::<Uuid>()
                .map_err(|_| validation("after", "expected a key cursor"))?,
        ),
    };
    if let Some(organization_id) = query.organization_id {
        require_key_org(&auth, &authz, Action::Read, organization_id)?;
    }

    let rows = sqlx::query(
        "SELECT id, organization_id, name, tags, created_at FROM provisioner_keys \
         WHERE organization_id = COALESCE($1, organization_id) \
           AND ($2::uuid IS NULL OR id > $2) \
         ORDER BY id \
         LIMIT $3",
    )
    .bind(query.organization_id)
    .bind(after)
    .bind(limit + 1)
    .fetch_all(db)
    .await
    .map_err(|error| internal("list provisioner keys", &error))?;

    let has_more = i64::try_from(rows.len()).unwrap_or(i64::MAX) > limit;
    let cap = usize::try_from(limit).unwrap_or(usize::MAX);
    let mut items: Vec<ProvisionerKey> = Vec::new();
    // Hidden rows still consume their keyset slot (see the same fix in
    // jobs.rs): the cursor is the last row examined, not the last visible.
    let mut last_scanned: Option<&PgRow> = None;
    for row in &rows {
        if items.len() >= cap {
            break;
        }
        last_scanned = Some(row);
        if !authz_can_read_key(&auth, &authz, row) {
            continue;
        }
        items.push(key_from_row(row));
    }
    let next_cursor = has_more
        .then(|| last_scanned.map(|row| row.get::<Uuid, _>("id").to_string()))
        .flatten();
    Ok(Json(Page { items, next_cursor }))
}

/// `GET /provisioners/keys/{key}` — one key row. Never carries the secret:
/// the plaintext exists only in the create response, and the stored HMAC is
/// never read by this surface.
///
/// # Errors
///
/// 401 unauthenticated, 404 unknown or invisible key, 503 disconnected,
/// 500 storage failure.
pub async fn detail(
    State(state): State<AppState>,
    auth: AuthContext,
    authz: Authorizer,
    Path(key_id): Path<Uuid>,
) -> Result<Json<ProvisionerKey>, ApiError> {
    let db = pool(&state)?;
    let row = fetch_key(db, key_id).await?;
    require_key_scope(&auth, Action::Read)?;
    if !authz_can_read_key(&auth, &authz, &row) {
        return Err(not_found());
    }
    Ok(Json(key_from_row(&row)))
}

/// `POST /provisioners/keys?organization_id=…` — mint a scoped key.
///
/// The response carries the complete `ldv_pr_` token exactly once; the row
/// keeps only `token_id` and the HMAC, so no later request can recover the
/// secret and re-minting means delete + create. The row insert and its
/// audit event share one transaction: a duplicate-name 409 leaves neither
/// a key nor an audit row behind, and a committed key always has its trail.
///
/// # Errors
///
/// 400 missing organization or invalid name/tags, 401 unauthenticated,
/// 403 missing `create provisioner_key` in the organization, 409 name taken
/// in the organization, 503 disconnected, 500 storage or RNG failure.
pub async fn create(
    State(state): State<AppState>,
    auth: AuthContext,
    authz: Authorizer,
    Query(params): Query<CreateQuery>,
    Json(request): Json<CreateProvisionerKey>,
) -> Result<Json<CreatedProvisionerKey>, ApiError> {
    let db = pool(&state)?;
    let organization_id = params
        .organization_id
        .ok_or_else(|| validation("organization_id", "a target organization is required"))?;
    require_key_org(&auth, &authz, Action::Create, organization_id)?;
    let name = validate_name(&request.name)?;
    let tags = validate_tags(&request.tags)?;

    let (token_id, secret, token) = mint("pr").map_err(|error| {
        tracing::warn!(%error, "provisioner key mint failed");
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
            tracing::warn!(%error, "provisioner key hashing failed");
            ApiError::from(libredev_common::Error::internal(
                "The request could not be completed.",
            ))
        })?;
    let tags_document = json!(&tags);

    let mut tx = db
        .begin()
        .await
        .map_err(|error| internal("begin key mint", &error))?;
    let row = sqlx::query(
        "INSERT INTO provisioner_keys (organization_id, name, hashed_secret, tags, token_id) \
         VALUES ($1, $2, $3, $4::jsonb, $5) \
         RETURNING id, organization_id, name, tags, created_at",
    )
    .bind(organization_id)
    .bind(&name)
    .bind(&hashed_secret)
    .bind(tags_document.to_string())
    .bind(&token_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(|error| match &error {
        sqlx::Error::Database(database) if database.constraint() == Some(ORG_NAME_INDEX) => {
            ApiError::from(libredev_common::Error::conflict(
                "A provisioner key with this name already exists in the organization.",
            ))
        }
        _ => internal("create provisioner key", &error),
    })?;
    let key = key_from_row(&row);

    let mut event = AuditEvent::background(
        AuditAction::Create,
        AuditResource::new(AuditResourceType::ProvisionerKey, key.id.to_string())
            .with_target(key.name.clone()),
    )
    .with_organization(organization_id)
    .with_actor_id(authz.actor_id())
    .with_optional_diff(
        None,
        Some(&json!({
            "name": key.name,
            "organization_id": organization_id.to_string(),
            "tags": key.tags,
            // The public id12 segment of the minted token: selecting the
            // row proves nothing, and revocation forensics ask "which
            // token id was born/died". The secret itself only ever exists
            // as the `hashed_secret` HMAC, tracked below as a Hashed field
            // (presence recorded, bytes never).
            "public_id": token_id,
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
                    .with_detail(format!("record provisioner key create audit: {error}")),
            )
        })?;
    tx.commit()
        .await
        .map_err(|error| internal("commit key mint", &error))?;

    Ok(Json(CreatedProvisionerKey { key, token }))
}

/// `DELETE /provisioners/keys/{key}` — revoke a key.
///
/// Deleting the row is the revocation: daemon handshakes re-resolve per RPC
/// and claims re-check the row (`FOR KEY SHARE`), so running daemons drop
/// out of service without any further bookkeeping. The delete and its audit
/// event share one transaction.
///
/// # Errors
///
/// 401 unauthenticated, 403 visible key the caller may not delete,
/// 404 unknown or invisible key, 503 disconnected, 500 storage failure.
pub async fn remove(
    State(state): State<AppState>,
    auth: AuthContext,
    authz: Authorizer,
    Path(key_id): Path<Uuid>,
) -> Result<Json<ProvisionerKey>, ApiError> {
    let db = pool(&state)?;
    let row = fetch_key(db, key_id).await?;
    require_key_scope(&auth, Action::Read)?;
    let organization_id: Uuid = row.get("organization_id");
    let visible = key_decision(&auth, &authz, Action::Read, key_id, organization_id);
    let deletable = key_decision(&auth, &authz, Action::Delete, key_id, organization_id);
    if !deletable {
        return Err(if visible {
            ApiError::from(libredev_common::Error::forbidden(
                "You do not have permission to perform this action.",
            ))
        } else {
            not_found()
        });
    }
    let key = key_from_row(&row);

    let mut tx = db
        .begin()
        .await
        .map_err(|error| internal("begin key revoke", &error))?;
    sqlx::query("DELETE FROM provisioner_keys WHERE id = $1")
        .bind(key_id)
        .execute(&mut *tx)
        .await
        .map_err(|error| internal("delete provisioner key", &error))?;

    let mut event = AuditEvent::background(
        AuditAction::Delete,
        AuditResource::new(AuditResourceType::ProvisionerKey, key.id.to_string())
            .with_target(key.name.clone())
            .with_deleted(true),
    )
    .with_organization(organization_id)
    .with_actor_id(authz.actor_id())
    .with_optional_diff(
        Some(&json!({
            "name": key.name,
            "organization_id": organization_id.to_string(),
            "tags": key.tags,
            "public_id": row.get::<Option<String>, _>("token_id"),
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
                    .with_detail(format!("record provisioner key delete audit: {error}")),
            )
        })?;
    tx.commit()
        .await
        .map_err(|error| internal("commit key revoke", &error))?;

    Ok(Json(key))
}

/// Wire shape: the stored tag document decoded, never the hash or token.
fn key_from_row(row: &PgRow) -> ProvisionerKey {
    let tags: Value = row.get("tags");
    ProvisionerKey {
        id: row.get("id"),
        organization_id: row.get("organization_id"),
        name: row.get("name"),
        tags: tags
            .as_object()
            .map(|map| {
                map.iter()
                    .map(|(key, value)| {
                        (key.clone(), value.as_str().unwrap_or_default().to_owned())
                    })
                    .collect()
            })
            .unwrap_or_default(),
        created_at: row.get("created_at"),
    }
}

async fn fetch_key(db: &PgPool, key_id: Uuid) -> Result<PgRow, ApiError> {
    sqlx::query(
        "SELECT id, organization_id, name, tags, created_at, token_id \
         FROM provisioner_keys WHERE id = $1",
    )
    .bind(key_id)
    .fetch_optional(db)
    .await
    .map_err(|error| internal("read provisioner key", &error))?
    .ok_or_else(not_found)
}

/// The token action gate is deliberately explicit at this sensitive surface.
/// The request guard also intersects the credential's derived scope, but this
/// handler requires the catalog action directly so deployment-owner RBAC can
/// never substitute for it. There is no narrower provisioner-key write scope
/// in the token catalog, so minting/revoking daemon credentials requires the
/// full scope. Reads use the ordinary `read` scope. Interactive sessions carry
/// `libredev:all` and keep their existing break-glass behavior.
fn require_key_scope(auth: &AuthContext, action: Action) -> Result<(), ApiError> {
    let scope = match action {
        Action::Read => "read",
        Action::Create | Action::Delete => "libredev:all",
        _ => action.as_str(),
    };
    auth.require_scope(scope)
}

/// Empty resource allow-lists are unrestricted (migration 0028). Collection
/// and create checks use the target organization id; row detail/list/delete
/// checks use the concrete key id, matching `Resource::scope_address()`.
fn resource_allowed(auth: &AuthContext, candidates: &[Uuid]) -> bool {
    let allowed = auth.token.allowed_resources();
    allowed.is_empty() || candidates.iter().any(|id| allowed.contains(id))
}

fn key_org_resource(organization_id: Uuid) -> Resource {
    Resource::new(resources::PROVISIONER_KEY).in_org(organization_id)
}

fn key_row_resource(key_id: Uuid, organization_id: Uuid) -> Resource {
    key_org_resource(organization_id).with_id(key_id)
}

fn key_decision(
    auth: &AuthContext,
    authz: &Authorizer,
    action: Action,
    key_id: Uuid,
    organization_id: Uuid,
) -> bool {
    require_key_scope(auth, action).is_ok()
        && resource_allowed(auth, &[key_id])
        // Detail, list-row, and delete checks address a concrete key. The
        // row id is therefore part of the RBAC resource and determines the
        // engine's strict scope_address; collection/create checks continue
        // to use key_org_resource and its organization address.
        && authz
            .decision(action, &key_row_resource(key_id, organization_id))
            .is_allow()
}

fn authz_can_read_key(auth: &AuthContext, authz: &Authorizer, row: &PgRow) -> bool {
    let id: Uuid = row.get("id");
    let organization_id: Uuid = row.get("organization_id");
    key_decision(auth, authz, Action::Read, id, organization_id)
}

/// Collection-level pre-check without a row id (explicit org filter on
/// list; target org on create), matching the job surface's funnel. Deployment
/// owners still pass through RBAC and both credential gates; the coarse owner
/// bit is not an authorization bypass.
fn require_key_org(
    auth: &AuthContext,
    authz: &Authorizer,
    action: Action,
    organization_id: Uuid,
) -> Result<(), ApiError> {
    require_key_scope(auth, action)?;
    if !resource_allowed(auth, &[organization_id]) {
        return Err(ApiError::from(libredev_common::Error::forbidden(
            "You do not have permission to perform this action.",
        )));
    }
    authz.require(action, &key_org_resource(organization_id))
}

fn parse_limit(raw: Option<&str>) -> Result<i64, ApiError> {
    match raw.filter(|value| !value.is_empty()) {
        None => Ok(DEFAULT_LIMIT),
        Some(raw) => {
            let limit: i64 = raw
                .parse()
                .map_err(|_| validation("limit", "expected a positive integer"))?;
            if limit < 1 || limit > MAX_LIMIT {
                return Err(validation("limit", "limit must be between 1 and 100"));
            }
            Ok(limit)
        }
    }
}

/// Trimmed, printable, `[a-zA-Z0-9._-]` with an alphanumeric edge, bounded,
/// and never a reserved namespace name (case-insensitively). The shape is
/// strict enough to keep names safe for audit targets and CLI selectors
/// without ruling out ordinary naming.
fn validate_name(raw: &str) -> Result<String, ApiError> {
    let name = raw.trim();
    if name.is_empty() || name.len() > NAME_MAX {
        return Err(validation(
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
        return Err(validation(
            "name",
            "name may contain letters, digits, '-', '_', and '.' between alphanumeric edges",
        ));
    }
    if RESERVED_NAMES.contains(&name.to_ascii_lowercase().as_str()) {
        return Err(validation(
            "name",
            "this name is reserved for the built-in daemon identity namespaces",
        ));
    }
    Ok(name.to_owned())
}

/// Fixed tag restrictions. Reserved `scope`/`owner` keys are rejected: the
/// handshake derives them from the token flavor alone, so accepting them
/// here would write a restriction the daemon plane rewrites into something
/// else. Keys/values must survive the daemon metadata wire format
/// (`k=v,k=v`), hence no `=`, `,`, or whitespace.
fn validate_tags(
    tags: &std::collections::BTreeMap<String, String>,
) -> Result<serde_json::Map<String, Value>, ApiError> {
    const TAGS_MAX: usize = 16;
    if tags.len() > TAGS_MAX {
        return Err(validation("tags", "at most 16 tag restrictions"));
    }
    let mut document = serde_json::Map::new();
    for (key, value) in tags {
        if key == "scope" || key == "owner" {
            return Err(validation(
                "tags",
                "scope and owner are reserved tags enforced from the credential type",
            ));
        }
        let key_ok = !key.is_empty()
            && key.len() <= 64
            && key
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'));
        let value_ok = !value.is_empty()
            && value.len() <= 256
            && !value.contains(',')
            && value.bytes().all(|byte| byte.is_ascii_graphic());
        if !key_ok || !value_ok {
            return Err(validation(
                "tags",
                "tag keys are [A-Za-z0-9._-] and values are printable without ','",
            ));
        }
        document.insert(key.clone(), Value::String(value.clone()));
    }
    Ok(document)
}
