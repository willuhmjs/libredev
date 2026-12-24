//! Workspace-build requirement gates and claim-time token resolution.

use std::sync::Arc;

use chrono::Utc;
use libredev_crypto::envelope::Keyring;
use libredev_proto::provisioner::v1 as pb;
use libredev_types::ExternalAuthRequirement;
use prost::Message as _;
use sqlx::{PgConnection, Row as _};
use uuid::Uuid;

use super::{
    ExternalAuthService,
    store::{ACCESS_CONTEXT, Ciphertext, open_text},
};

pub type ProviderRequirements = Vec<pb::ExternalAuthProviderResource>;

/// Validate required links and return only provider IDs for the stored job
/// payload. Plaintext is decrypted solely to prove the ciphertext is usable,
/// then discarded; claim-time resolution fetches a fresh token later.
pub(crate) async fn requirements_for_build(
    conn: &mut PgConnection,
    keyring: Option<&Keyring>,
    workspace_id: Uuid,
    version_id: Uuid,
) -> Result<ProviderRequirements, libredev_common::Error> {
    let owner_id: Uuid =
        sqlx::query_scalar("SELECT owner_id FROM workspaces WHERE id = $1 AND deleted_at IS NULL")
            .bind(workspace_id)
            .fetch_optional(&mut *conn)
            .await
            .map_err(|_| internal())?
            .ok_or_else(libredev_common::Error::not_found)?;
    let raw: Option<serde_json::Value> =
        sqlx::query_scalar("SELECT external_auth_providers FROM template_versions WHERE id = $1")
            .bind(version_id)
            .fetch_optional(&mut *conn)
            .await
            .map_err(|_| internal())?;
    let raw = raw.ok_or_else(libredev_common::Error::not_found)?;
    let requirements: Vec<ExternalAuthRequirement> =
        serde_json::from_value(raw).map_err(|_| internal())?;
    if requirements.is_empty() {
        return Ok(Vec::new());
    }
    // Warm prebuild machines belong to the seeded `prebuilds` system user:
    // no human exists yet, so required providers have nobody to authenticate
    // as, and any token the system user might happen to hold must never be
    // baked into a machine that a different user claims later. Fail closed
    // for required providers; otherwise warm machines carry no providers at
    // all, and the claim build re-runs this gate for the real owner.
    if owner_id == crate::prebuilds::PREBUILDS_SYSTEM_USER_ID {
        let required: Vec<&str> = requirements
            .iter()
            .filter(|requirement| !requirement.optional)
            .map(|requirement| requirement.id.as_str())
            .collect();
        if required.is_empty() {
            return Ok(Vec::new());
        }
        return Err(libredev_common::Error::conflict(format!(
            "Prebuild pools cannot build this template version: it requires Git provider \
             connection(s) ({}). Warm machines are built before any user exists, so there is \
             no owner to authenticate as. Remove the required providers from the version or \
             keep prebuilds off for this template.",
            required.join(", ")
        )));
    }
    let keyring = keyring.ok_or_else(|| {
        libredev_common::Error::conflict(
            "External Git authentication requires the deployment encryption keyring.",
        )
    })?;

    let mut providers = Vec::new();
    let mut missing = Vec::new();
    for requirement in requirements {
        let row = sqlx::query(
            "SELECT id, oauth_access_token, access_key_version, expires_at
             FROM external_auth_links WHERE user_id = $1 AND provider_id = $2",
        )
        .bind(owner_id)
        .bind(&requirement.id)
        .fetch_optional(&mut *conn)
        .await
        .map_err(|_| internal())?;
        let valid = match row {
            Some(row) => {
                let expires_at: Option<chrono::DateTime<Utc>> =
                    row.try_get("expires_at").map_err(|_| internal())?;
                if expires_at.is_some_and(|expiry| expiry <= Utc::now()) {
                    false
                } else {
                    let cipher = Ciphertext {
                        key_version: row.try_get("access_key_version").map_err(|_| internal())?,
                        bytes: row.try_get("oauth_access_token").map_err(|_| internal())?,
                    };
                    let row_id: Uuid = row.try_get("id").map_err(|_| internal())?;
                    open_text(keyring, ACCESS_CONTEXT, row_id, &cipher).is_ok()
                }
            }
            None => false,
        };
        if valid {
            providers.push(pb::ExternalAuthProviderResource {
                id: requirement.id,
                optional: requirement.optional,
            });
        } else if !requirement.optional {
            missing.push(requirement.id);
        }
    }
    if missing.is_empty() {
        Ok(providers)
    } else {
        Err(libredev_common::Error::conflict(format!(
            "Connect the required Git provider{} {} before continuing, then retry.",
            if missing.len() == 1 { "" } else { "s" },
            missing.join(", ")
        )))
    }
}

/// Non-optional provider IDs declared by a template version. Prebuild pool
/// writes consult this before the reconciler can spend warm resources: a
/// version with required providers is never pre-buildable, regardless of who
/// is or is not linked, because warm machines have no authenticating owner.
pub(crate) async fn required_provider_ids(
    conn: &mut PgConnection,
    version_id: Uuid,
) -> Result<Vec<String>, libredev_common::Error> {
    let raw: Option<serde_json::Value> =
        sqlx::query_scalar("SELECT external_auth_providers FROM template_versions WHERE id = $1")
            .bind(version_id)
            .fetch_optional(&mut *conn)
            .await
            .map_err(|_| internal())?;
    let raw = raw.ok_or_else(libredev_common::Error::not_found)?;
    let requirements: Vec<ExternalAuthRequirement> =
        serde_json::from_value(raw).map_err(|_| internal())?;
    Ok(requirements
        .into_iter()
        .filter(|requirement| !requirement.optional)
        .map(|requirement| requirement.id)
        .collect())
}

/// Provisionerd hook implemented by the control plane, which owns provider
/// configuration and the encryption keyring.
pub(crate) struct ProvisionerExternalAuth {
    service: Arc<ExternalAuthService>,
    pool: sqlx::PgPool,
}

impl ProvisionerExternalAuth {
    pub(crate) fn new(service: Arc<ExternalAuthService>, pool: sqlx::PgPool) -> Self {
        Self { service, pool }
    }
}

#[async_trait::async_trait]
impl libredev_provisionerd::ExternalAuthResolver for ProvisionerExternalAuth {
    async fn resolve(
        &self,
        job_id: &str,
        payload: &[u8],
    ) -> Result<Vec<pb::ExternalAuthProvider>, libredev_provisionerd::store::StoreError> {
        let build = pb::WorkspaceBuildJob::decode(payload)
            .map_err(|_| StoreError::Other("invalid workspace build payload".to_owned()))?;
        if build.external_auth_providers.is_empty() {
            return Ok(Vec::new());
        }
        let build_id = Uuid::parse_str(&build.workspace_build_id)
            .map_err(|_| StoreError::Other("invalid workspace build id".to_owned()))?;
        let job_uuid = Uuid::parse_str(job_id)
            .map_err(|_| StoreError::Other("invalid provisioner job id".to_owned()))?;
        let owner_id: Uuid = sqlx::query_scalar(
            "SELECT w.owner_id FROM workspace_builds b
             JOIN workspaces w ON w.id = b.workspace_id AND w.deleted_at IS NULL
             WHERE b.id = $1 AND b.job_id = $2",
        )
        .bind(build_id)
        .bind(job_uuid)
        .fetch_optional(&self.pool)
        .await
        .map_err(|_| StoreError::Other("external auth owner lookup failed".to_owned()))?
        .ok_or_else(|| StoreError::Other("workspace build not found".to_owned()))?;
        let requirements: Vec<ExternalAuthRequirement> = build
            .external_auth_providers
            .iter()
            .map(|provider| ExternalAuthRequirement {
                id: provider.id.clone(),
                optional: provider.optional,
            })
            .collect();
        self.service
            .tokens_for_requirements(owner_id, &requirements)
            .await
            .map_err(|error| StoreError::Other(error.to_string()))
    }
}

use libredev_provisionerd::store::StoreError;

fn internal() -> libredev_common::Error {
    libredev_common::Error::internal("External authentication storage failed.")
}
