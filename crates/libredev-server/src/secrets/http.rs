//! Authenticated self-service user-secret REST API.
//!
//! Values are write-only. Every response is built from the value-free
//! [`VaultSecret`] metadata projection; decryption remains exclusive to the
//! build/agent delivery paths in [`SecretsService`]. The `{user}` segment may
//! be `me`, the caller's id, or the caller's username. Any other user is
//! forbidden before organization or secret lookups, so one member cannot
//! manage another member's vault merely by sharing an organization.

use std::collections::BTreeSet;

use axum::{
    Json, Router,
    extract::{Path, Query, State, rejection::JsonRejection},
    http::StatusCode,
    routing::get,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use libredev_types::vault::{
    CreateVaultSecretRequest, UpdateVaultSecretRequest, VaultSecret as WireVaultSecret,
};

use crate::{
    ApiError, ApiResult, AppState,
    authn::AuthContext,
    secrets::{
        CreateVaultSecret, SecretAccess, SecretText, SecretsError, SecretsService,
        UpdateVaultSecret, VaultScope, VaultSecret,
    },
};

/// Mount the user-secret lifecycle and safe delivery-capability routes.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/users/{user}/secrets", get(list).post(create))
        .route(
            "/users/{user}/secrets/{name}",
            get(get_one).patch(update).delete(delete),
        )
        .route("/deployment/user-secrets/capabilities", get(capabilities))
        .merge(crate::secrets::batch::routes())
}

#[derive(Debug, Default, Deserialize)]
pub(crate) struct SecretQuery {
    /// Organization id or exact name. Required when the caller belongs to
    /// more than one organization; a single membership is inferred.
    organization: Option<String>,
}

#[derive(Debug, Serialize)]
struct Capabilities {
    file_path_delivery_enabled: bool,
}

pub(crate) fn service(state: &AppState) -> ApiResult<&SecretsService> {
    state.secrets.as_deref().ok_or_else(|| {
        ApiError::from(libredev_common::Error::unavailable(
            "The secrets service is not configured.",
        ))
    })
}

fn map_error(error: SecretsError) -> ApiError {
    ApiError::from(error.to_api())
}

pub(crate) fn wire(secret: VaultSecret) -> WireVaultSecret {
    WireVaultSecret {
        id: secret.id,
        name: secret.name,
        description: secret.description,
        env_name: secret.env_name,
        file_path: secret.file_path,
        enabled: secret.enabled,
        created_at: secret.created_at,
        updated_at: secret.updated_at,
    }
}

pub(crate) fn authorize_user(auth: &AuthContext, user: &str) -> ApiResult<()> {
    if user == "me" || user == auth.user.username || user == auth.user.id.to_string() {
        Ok(())
    } else {
        Err(ApiError::from(libredev_common::Error::forbidden(
            "You can manage only your own secrets.",
        )))
    }
}

fn invalid_json() -> ApiError {
    ApiError::from(
        libredev_common::Error::validation("Invalid secret payload.").with_validation(
            "body",
            "expected a JSON object containing only supported secret fields",
        ),
    )
}

/// Resolve the organization and construct an owner-only access context. The
/// membership predicate is evaluated in SQL for both explicit and inferred
/// organizations; passing an arbitrary organization id never grants access.
pub(crate) async fn owner_access(
    state: &AppState,
    auth: &AuthContext,
    query: &SecretQuery,
) -> ApiResult<(SecretAccess, Uuid)> {
    let pool = state.db.as_ref().ok_or_else(|| {
        ApiError::from(libredev_common::Error::unavailable(
            "The database is not connected.",
        ))
    })?;
    let organization_id = if let Some(raw) = query.organization.as_deref() {
        let by_id = raw.parse::<Uuid>().ok();
        let row = sqlx::query(
            "SELECT o.id FROM organizations o \
                 JOIN organization_members om ON om.organization_id = o.id \
                 WHERE om.user_id = $1 AND o.deleted_at IS NULL \
                   AND (($2::uuid IS NOT NULL AND o.id = $2) \
                        OR ($2::uuid IS NULL AND o.name = $3))",
        )
        .bind(auth.user.id)
        .bind(by_id)
        .bind(raw)
        .fetch_optional(pool)
        .await
        .map_err(|error| {
            tracing::warn!(%error, "user-secret organization lookup failed");
            ApiError::from(libredev_common::Error::internal(
                "The request could not be completed.",
            ))
        })?
        .ok_or_else(|| ApiError::from(libredev_common::Error::not_found()))?;
        sqlx::Row::try_get(&row, "id").map_err(|error| {
            ApiError::from(
                libredev_common::Error::internal("Invalid organization row")
                    .with_detail(error.to_string()),
            )
        })?
    } else {
        let rows = sqlx::query(
            "SELECT o.id FROM organizations o \
                 JOIN organization_members om ON om.organization_id = o.id \
                 WHERE om.user_id = $1 AND o.deleted_at IS NULL \
                 ORDER BY o.created_at, o.name",
        )
        .bind(auth.user.id)
        .fetch_all(pool)
        .await
        .map_err(|error| {
            tracing::warn!(%error, "user-secret membership lookup failed");
            ApiError::from(libredev_common::Error::internal(
                "The request could not be completed.",
            ))
        })?;
        if rows.len() != 1 {
            return Err(ApiError::from(
                libredev_common::Error::validation(
                    "Choose an organization for this secret operation.",
                )
                .with_validation(
                    "organization",
                    if rows.is_empty() {
                        "you do not belong to an active organization"
                    } else {
                        "organization is required when you belong to multiple organizations"
                    },
                ),
            ));
        }
        sqlx::Row::try_get(&rows[0], "id").map_err(|error| {
            ApiError::from(
                libredev_common::Error::internal("Invalid organization row")
                    .with_detail(error.to_string()),
            )
        })?
    };
    let organizations = BTreeSet::from([organization_id]);
    Ok((
        SecretAccess::for_owner(auth.user.id, organizations),
        organization_id,
    ))
}

async fn list(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(user): Path<String>,
    Query(query): Query<SecretQuery>,
) -> ApiResult<Json<Vec<WireVaultSecret>>> {
    authorize_user(&auth, &user)?;
    let (access, organization_id) = owner_access(&state, &auth, &query).await?;
    let secrets = service(&state)?
        .list_vault_secrets(&access, organization_id)
        .await
        .map_err(map_error)?;
    Ok(Json(secrets.into_iter().map(wire).collect()))
}

async fn get_one(
    State(state): State<AppState>,
    auth: AuthContext,
    Path((user, name)): Path<(String, String)>,
    Query(query): Query<SecretQuery>,
) -> ApiResult<Json<WireVaultSecret>> {
    authorize_user(&auth, &user)?;
    let (access, organization_id) = owner_access(&state, &auth, &query).await?;
    let secret = service(&state)?
        .vault_secret(&access, organization_id, &name)
        .await
        .map_err(map_error)?;
    Ok(Json(wire(secret)))
}

async fn create(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(user): Path<String>,
    Query(query): Query<SecretQuery>,
    body: Result<Json<CreateVaultSecretRequest>, JsonRejection>,
) -> ApiResult<(StatusCode, Json<WireVaultSecret>)> {
    authorize_user(&auth, &user)?;
    let Json(request) = body.map_err(|_| invalid_json())?;
    let (access, organization_id) = owner_access(&state, &auth, &query).await?;
    let secret = service(&state)?
        .create_vault_secret(
            &access,
            CreateVaultSecret {
                organization_id,
                name: request.name,
                description: request.description,
                scope: VaultScope::Owner,
                owner_id: Some(auth.user.id),
                workspace_id: None,
                env_name: request.env_name,
                file_path: request.file_path,
                enabled: request.enabled,
                value: SecretText::new(request.value),
                expires_at: None,
            },
        )
        .await
        .map_err(map_error)?;
    Ok((StatusCode::CREATED, Json(wire(secret))))
}

async fn update(
    State(state): State<AppState>,
    auth: AuthContext,
    Path((user, name)): Path<(String, String)>,
    Query(query): Query<SecretQuery>,
    body: Result<Json<UpdateVaultSecretRequest>, JsonRejection>,
) -> ApiResult<Json<WireVaultSecret>> {
    authorize_user(&auth, &user)?;
    let Json(request) = body.map_err(|_| invalid_json())?;
    if request.value.is_none()
        && request.description.is_none()
        && request.env_name.is_none()
        && request.file_path.is_none()
        && request.enabled.is_none()
    {
        return Err(ApiError::from(
            libredev_common::Error::validation("At least one field must be provided.")
                .with_validation("body", "provide a field to update"),
        ));
    }
    let (access, organization_id) = owner_access(&state, &auth, &query).await?;
    let secret = service(&state)?
        .update_vault_secret(
            &access,
            organization_id,
            &name,
            UpdateVaultSecret {
                value: request.value.map(SecretText::new),
                description: request.description,
                env_name: request.env_name,
                file_path: request.file_path,
                enabled: request.enabled,
                ..Default::default()
            },
        )
        .await
        .map_err(map_error)?;
    Ok(Json(wire(secret)))
}

async fn delete(
    State(state): State<AppState>,
    auth: AuthContext,
    Path((user, name)): Path<(String, String)>,
    Query(query): Query<SecretQuery>,
) -> ApiResult<StatusCode> {
    authorize_user(&auth, &user)?;
    let (access, organization_id) = owner_access(&state, &auth, &query).await?;
    service(&state)?
        .delete_vault_secret(&access, organization_id, &name)
        .await
        .map_err(map_error)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn capabilities(
    State(state): State<AppState>,
    _auth: AuthContext,
) -> ApiResult<Json<Capabilities>> {
    let policy = service(&state)?.policy();
    Ok(Json(Capabilities {
        file_path_delivery_enabled: policy.file_path == crate::secrets::FilePathPolicy::Allowed,
    }))
}
