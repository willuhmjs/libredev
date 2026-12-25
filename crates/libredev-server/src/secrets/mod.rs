//! Workspace and user (vault) secrets: CRUD, envelope encryption at rest,
//! read-path separation, delivery resolution, budgets, and redaction.
//!
//! Contracts implemented here (spec 18 section 1.6, section 4, item 12):
//!
//! - **Encryption at rest.** Every stored value is sealed with the
//!   `libredev-crypto` envelope (AES-256-GCM, per-purpose HKDF subkeys, AAD
//!   binding table + row UUID + purpose + key version) under an injectable
//!   in-memory [`Keyring`] supplied through [`SecretsService::new`]. Envelope
//!   rows are useless without the root key. The key version rides both
//!   inside the stored blob and in the `key_version` mirror columns of the
//!   0013 DDL delta; the write path fills the two together and the read path
//!   refuses rows where they disagree (see [`atrest::check_key_version`]).
//! - **Read-path split.** Metadata queries project an explicit value-free
//!   column list ([`store::VAULT_METADATA_PROJECTION`],
//!   [`store::WORKSPACE_METADATA_PROJECTION`]). Value reads exist only for
//!   the two sanctioned consumers: build-time injection (provisioner) and the
//!   agent manifest, per the reference query split in
//!   `queries/user_secrets.sql`.
//! - **One policy function.** [`policy::resolve_delivery`] is the single
//!   place that decides what a workspace receives: build secrets win over
//!   user secrets on shared targets, disabled secrets are never delivered,
//!   and the deployment file-path kill switch ([`FilePathPolicy::Blocked`])
//!   drops every file target. The build API and the agent manifest both go
//!   through it, so they cannot disagree.
//! - **Manifest contract.** [`SecretsService::manifest_specs_for_agent`]
//!   emits `libredev_agent_api::SecretSpec` entries exactly as the agent
//!   consumes them: env entries carry the env var name with an empty
//!   `file_path`; file entries carry `file_path` and are written to disk by
//!   the agent before start scripts run.
//! - **Redaction.** [`SecretText`] never prints; metadata structs carry no
//!   value fields; the agent-api `SecretSpec` redacts in `Debug`.

pub mod atrest;
pub mod batch;
pub(crate) mod build;
pub mod error;
pub mod http;
pub mod keyring;
pub mod model;
pub mod policy;
pub mod rewrap;
pub mod store;

use std::sync::Arc;

use sqlx::PgPool;
use uuid::Uuid;

use libredev_agent_api::SecretSpec;
use libredev_crypto::envelope::{Error as EnvelopeError, Keyring};

pub use atrest::{VAULT_TABLE, WORKSPACE_TABLE};
pub use error::{BudgetKind, SecretsError};
pub use keyring::{EnvelopeKeyringError, deployment_envelope_keyring};
pub use model::{
    CandidateOrigin, CreateVaultSecret, DeliveredSecret, DeliveryCandidate, DeliveryPolicy,
    FilePathPolicy, PutWorkspaceSecret, SecretAccess, SecretText, SecretsBudgets,
    UpdateVaultSecret, VaultScope, VaultSecret, VaultSecretValue, WorkspaceSecret,
    WorkspaceSecretSource, WorkspaceSecretValue,
};
pub use policy::{clean_file_path, manifest_specs, resolve_delivery};
pub use rewrap::{
    BATCH_PAUSE, DEFAULT_BATCH_ROWS, DEFAULT_MAX_BATCHES, DEFAULT_TICK, RewrapLimits,
    RewrapOutcome, RewrapReport, SecretRewrapper,
};
pub use store::{VAULT_METADATA_PROJECTION, WORKSPACE_METADATA_PROJECTION};

/// Control-plane secrets service. Cheap to clone; share one instance.
///
/// Key rotation is performed by rebuilding the service with an extended
/// [`Keyring`] (old versions retained for decrypt, new active version for
/// writes); background re-encryption of old rows is the [`rewrap`] sweep
/// (`SecretRewrapper::spawn_sweeper`).
#[derive(Clone)]
pub struct SecretsService {
    pool: PgPool,
    keyring: Arc<Keyring>,
    budgets: SecretsBudgets,
    policy: DeliveryPolicy,
}

impl std::fmt::Debug for SecretsService {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SecretsService")
            .field("keyring", &self.keyring)
            .field("budgets", &self.budgets)
            .field("policy", &self.policy)
            .finish_non_exhaustive()
    }
}

impl SecretsService {
    /// Construct with an injectable in-memory keyring (test seam and the
    /// production composition root both pass the keyring here), byte
    /// budgets, and the deployment delivery policy including the file-path
    /// kill switch.
    #[must_use]
    pub fn new(
        pool: PgPool,
        keyring: Keyring,
        budgets: SecretsBudgets,
        policy: DeliveryPolicy,
    ) -> Self {
        Self::new_shared(pool, Arc::new(keyring), budgets, policy)
    }

    /// Construct with an already shared deployment keyring. Boot uses this to
    /// give the service, OIDC store, and rewrap worker the exact same `Arc`, so
    /// retained versions and the active write version cannot diverge.
    #[must_use]
    pub fn new_shared(
        pool: PgPool,
        keyring: Arc<Keyring>,
        budgets: SecretsBudgets,
        policy: DeliveryPolicy,
    ) -> Self {
        Self {
            pool,
            keyring,
            budgets,
            policy,
        }
    }

    /// The active delivery policy (exposes the file-path kill switch state).
    #[must_use]
    pub const fn policy(&self) -> DeliveryPolicy {
        self.policy
    }

    /// Share the deployment envelope keyring with other server-side secret
    /// consumers, such as durable workspace build inputs.  The keyring's Debug
    /// implementation never reveals root key material.
    #[must_use]
    pub(crate) fn keyring(&self) -> Arc<Keyring> {
        Arc::clone(&self.keyring)
    }

    // ----------------------------------------------------------------------
    // Vault (user) secrets: CRUD with org-scoped RBAC
    // ----------------------------------------------------------------------

    /// Create a vault secret. The value is envelope-encrypted under purpose
    /// `vault_secret` bound to the new row UUID before it reaches SQL.
    ///
    /// # Errors
    ///
    /// [`SecretsError::Invalid`] for bad names/targets/values,
    /// [`SecretsError::Budget`] on budget overflow,
    /// [`SecretsError::Conflict`] on a taken name, plus store/crypto faults.
    pub async fn create_vault_secret(
        &self,
        access: &SecretAccess,
        input: CreateVaultSecret,
    ) -> Result<VaultSecret, SecretsError> {
        validate_secret_name(&input.name)?;
        validate_description(&input.description)?;
        validate_env_name(&input.env_name)?;
        validate_file_path(&input.file_path)?;
        self.validate_value(&input.value)?;
        if input.value.is_empty() {
            return Err(SecretsError::invalid("value", "secret value is required"));
        }
        Self::validate_vault_target(input.enabled, &input.env_name, &input.file_path)?;
        if self.policy.file_path == FilePathPolicy::Blocked && !input.file_path.is_empty() {
            return Err(SecretsError::invalid(
                "file_path",
                "file path delivery for user secrets is disabled by the deployment administrator",
            ));
        }
        if access.owner_only() && input.scope != VaultScope::Owner {
            return Err(SecretsError::Forbidden(
                "the self-service API creates personal owner-scope secrets only".to_owned(),
            ));
        }
        let owner_id = match input.scope {
            VaultScope::Owner => {
                if input.owner_id != Some(access.actor_id) {
                    return Err(SecretsError::invalid(
                        "owner_id",
                        "owner-scope secrets must be owned by the acting user",
                    ));
                }
                Some(access.actor_id)
            }
            VaultScope::Workspace => {
                if input.workspace_id.is_none() {
                    return Err(SecretsError::invalid(
                        "workspace_id",
                        "workspace-scope secrets must name a workspace",
                    ));
                }
                // Attribution: the creating member's bucket carries the cost.
                Some(access.actor_id)
            }
            VaultScope::Organization => {
                if input.workspace_id.is_some() {
                    return Err(SecretsError::invalid(
                        "workspace_id",
                        "organization-scope secrets must not name a workspace",
                    ));
                }
                Some(access.actor_id)
            }
        };
        if !access.allows_organization(input.organization_id) {
            return Err(SecretsError::NotFound);
        }
        let input = CreateVaultSecret { owner_id, ..input };

        let id = Uuid::now_v7();
        let (key_version, blob) = self.seal_vault(id, input.value.expose().as_bytes())?;

        let mut conn = self.acquire().await?;
        let budget = store::vault_budget(&mut conn, input.organization_id, owner_id, None).await?;
        if budget.secret_count + 1 > self.budgets.vault_per_owner {
            return Err(SecretsError::Budget {
                kind: BudgetKind::VaultCount,
                limit: self.budgets.vault_per_owner,
            });
        }
        let stored = i64::try_from(blob.len()).unwrap_or(i64::MAX);
        if budget.stored_bytes + stored > self.budgets.vault_total_stored_bytes {
            return Err(SecretsError::Budget {
                kind: BudgetKind::VaultTotalBytes,
                limit: self.budgets.vault_total_stored_bytes,
            });
        }
        let created_at = store::insert_vault(&mut conn, id, &input, key_version, &blob).await?;
        Ok(VaultSecret {
            id,
            organization_id: input.organization_id,
            owner_id,
            workspace_id: input.workspace_id,
            name: input.name,
            description: input.description,
            scope: input.scope,
            env_name: input.env_name,
            file_path: input.file_path,
            enabled: input.enabled,
            expires_at: input.expires_at,
            created_at,
            updated_at: created_at,
        })
    }

    /// Metadata for one visible vault secret. Cross-organization and
    /// non-owner private rows both read as [`SecretsError::NotFound`].
    pub async fn vault_secret(
        &self,
        access: &SecretAccess,
        organization_id: Uuid,
        name: &str,
    ) -> Result<VaultSecret, SecretsError> {
        let mut conn = self.acquire().await?;
        store::select_vault_metadata(&mut conn, access, organization_id, name).await
    }

    /// Visible vault metadata within one organization (value-free projection).
    pub async fn list_vault_secrets(
        &self,
        access: &SecretAccess,
        organization_id: Uuid,
    ) -> Result<Vec<VaultSecret>, SecretsError> {
        let mut conn = self.acquire().await?;
        store::list_vault_metadata(&mut conn, access, organization_id).await
    }

    /// Update value and/or expiry. A new value is re-sealed under the same
    /// row UUID (AAD stays bound) with the current active key version.
    pub async fn update_vault_secret(
        &self,
        access: &SecretAccess,
        organization_id: Uuid,
        name: &str,
        patch: UpdateVaultSecret,
    ) -> Result<VaultSecret, SecretsError> {
        let mut conn = self.acquire().await?;
        let existing =
            store::select_vault_with_blob(&mut conn, access, organization_id, name).await?;
        if access.owner_only() && (patch.owner_id.is_some() || patch.workspace_id.is_some()) {
            return Err(SecretsError::Forbidden(
                "user-secret ownership cannot be changed through the self-service API".to_owned(),
            ));
        }
        let post_description = patch
            .description
            .as_deref()
            .unwrap_or(&existing.metadata.description);
        let post_env_name = patch
            .env_name
            .as_deref()
            .unwrap_or(&existing.metadata.env_name);
        let post_file_path = patch
            .file_path
            .as_deref()
            .unwrap_or(&existing.metadata.file_path);
        let post_enabled = patch.enabled.unwrap_or(existing.metadata.enabled);
        validate_description(post_description)?;
        validate_env_name(post_env_name)?;
        validate_file_path(post_file_path)?;
        Self::validate_vault_target(post_enabled, post_env_name, post_file_path)?;
        if self.policy.file_path == FilePathPolicy::Blocked {
            if patch
                .file_path
                .as_deref()
                .is_some_and(|path| !path.is_empty() && path != existing.metadata.file_path)
            {
                return Err(SecretsError::invalid(
                    "file_path",
                    "file path delivery for user secrets is disabled by the deployment administrator",
                ));
            }
            let predates_policy =
                existing.metadata.enabled && existing.metadata.env_name.is_empty();
            if post_enabled
                && post_env_name.is_empty()
                && (!predates_policy || patch.file_path.as_deref() == Some(""))
            {
                return Err(SecretsError::invalid(
                    "env_name",
                    "an enabled secret needs env_name while file path delivery is disabled",
                ));
            }
        }
        let new_blob = match patch.value.as_ref() {
            Some(value) => {
                self.validate_value(value)?;
                if value.is_empty() {
                    return Err(SecretsError::invalid("value", "secret value is required"));
                }
                let (key_version, blob) =
                    self.seal_vault(existing.metadata.id, value.expose().as_bytes())?;
                let budget = store::vault_budget(
                    &mut conn,
                    organization_id,
                    existing.metadata.owner_id,
                    Some(existing.metadata.id),
                )
                .await?;
                let stored = i64::try_from(blob.len()).unwrap_or(i64::MAX);
                if budget.stored_bytes + stored > self.budgets.vault_total_stored_bytes {
                    return Err(SecretsError::Budget {
                        kind: BudgetKind::VaultTotalBytes,
                        limit: self.budgets.vault_total_stored_bytes,
                    });
                }
                Some((key_version, blob))
            }
            None => None,
        };
        let clear_expiry = patch.expires_at.is_some_and(|expiry| expiry.is_none());
        let expires_at = patch.expires_at.flatten();
        store::update_vault(
            &mut conn,
            access,
            organization_id,
            name,
            new_blob.as_ref().map(|(_, blob)| blob.as_slice()),
            new_blob.as_ref().map(|(key_version, _)| *key_version),
            clear_expiry,
            expires_at,
            patch.owner_id,
            patch.workspace_id,
            patch.description.as_deref(),
            patch.env_name.as_deref(),
            patch.file_path.as_deref(),
            patch.enabled,
        )
        .await?;
        store::select_vault_metadata(&mut conn, access, organization_id, name).await
    }

    /// Soft-delete a vault secret. Live agent delivery stops immediately and
    /// never falls back to a carried copy. Per-build rows can be cleared
    /// independently via [`SecretsService::clear_workspace_secrets`].
    pub async fn delete_vault_secret(
        &self,
        access: &SecretAccess,
        organization_id: Uuid,
        name: &str,
    ) -> Result<(), SecretsError> {
        let mut conn = self.acquire().await?;
        store::delete_vault(&mut conn, access, organization_id, name).await
    }

    /// Decrypt one vault value. Reserved for the build-time injection path;
    /// REST handlers must use [`SecretsService::vault_secret`] metadata.
    pub async fn vault_secret_value(
        &self,
        access: &SecretAccess,
        organization_id: Uuid,
        name: &str,
    ) -> Result<VaultSecretValue, SecretsError> {
        let mut conn = self.acquire().await?;
        self.vault_value_locked(&mut conn, access, organization_id, name)
            .await
    }

    /// Live, unexpired vault values that would ride into `workspace_id`'s
    /// next build. This is the provisioner's build-time injection view;
    /// values leave this function only into an in-flight build or manifest.
    pub async fn vault_secret_values_for_build(
        &self,
        access: &SecretAccess,
        organization_id: Uuid,
        workspace_id: Uuid,
    ) -> Result<Vec<VaultSecretValue>, SecretsError> {
        let mut conn = self.acquire().await?;
        let (workspace_organization_id, owner_id) =
            store::workspace_organization(&mut conn, access, workspace_id).await?;
        if workspace_organization_id != organization_id {
            return Err(SecretsError::NotFound);
        }
        let rows =
            store::select_vault_carry_forward(&mut conn, organization_id, owner_id, workspace_id)
                .await?;
        rows.iter()
            .map(|row| {
                let value = self.open_vault_text(row.metadata.id, row.key_version, &row.blob)?;
                Ok(VaultSecretValue {
                    metadata: row.metadata.clone(),
                    value,
                })
            })
            .collect()
    }

    // ----------------------------------------------------------------------
    // Workspace build secrets
    // ----------------------------------------------------------------------

    /// Create or replace one workspace build secret row. `organization_id`
    /// access is verified through the owning workspace row.
    pub async fn put_workspace_secret(
        &self,
        access: &SecretAccess,
        workspace_id: Uuid,
        workspace_build_id: Uuid,
        input: PutWorkspaceSecret,
    ) -> Result<WorkspaceSecret, SecretsError> {
        let mut conn = self.acquire().await?;
        let (_organization_id, _owner_id) = store::workspace_build_organization(
            &mut conn,
            access,
            workspace_id,
            workspace_build_id,
        )
        .await?;
        validate_secret_name(&input.name)?;
        validate_env_name(&input.env_name)?;
        validate_file_path(&input.file_path)?;
        if input.env_name.is_empty() && input.file_path.is_empty() {
            return Err(SecretsError::invalid(
                "env_name",
                "a secret must set env_name and/or file_path",
            ));
        }
        self.validate_value(&input.value)?;

        let existing_id = store::find_workspace_secret_id(
            &mut conn,
            workspace_id,
            workspace_build_id,
            &input.name,
        )
        .await?;
        let row_id = existing_id.unwrap_or_else(Uuid::now_v7);
        let (key_version, ciphertext) = atrest::seal(
            &self.keyring,
            WORKSPACE_TABLE,
            row_id,
            store::WORKSPACE_PURPOSE,
            input.value.expose().as_bytes(),
        )?;
        let stored_text = atrest::encode_workspace_text(key_version, &ciphertext);
        let stored = i64::try_from(stored_text.len()).unwrap_or(i64::MAX);
        let budget = store::build_budget(&mut conn, workspace_build_id, existing_id).await?;
        if budget.total_bytes + stored > self.budgets.build_total_stored_bytes {
            return Err(SecretsError::Budget {
                kind: BudgetKind::BuildTotalBytes,
                limit: self.budgets.build_total_stored_bytes,
            });
        }
        if !input.env_name.is_empty()
            && budget.env_bytes + stored > self.budgets.build_env_stored_bytes
        {
            return Err(SecretsError::Budget {
                kind: BudgetKind::BuildEnvBytes,
                limit: self.budgets.build_env_stored_bytes,
            });
        }
        let key_version = atrest::version_column(key_version)?;
        match existing_id {
            None => {
                store::insert_workspace_secret(
                    &mut conn,
                    row_id,
                    workspace_id,
                    workspace_build_id,
                    &input.name,
                    &stored_text,
                    &input.env_name,
                    &input.file_path,
                    input.ephemeral,
                    input.source,
                    key_version,
                )
                .await
            }
            Some(id) => {
                store::update_workspace_secret_value(
                    &mut conn,
                    id,
                    &stored_text,
                    key_version,
                    &input.env_name,
                    &input.file_path,
                    input.ephemeral,
                    input.source,
                )
                .await
            }
        }?;
        drop(conn);
        self.workspace_secret(access, workspace_build_id, &input.name)
            .await
    }

    /// Metadata rows for one build (value-free projection, org-joined).
    pub async fn list_workspace_secrets(
        &self,
        access: &SecretAccess,
        workspace_build_id: Uuid,
    ) -> Result<Vec<WorkspaceSecret>, SecretsError> {
        let mut conn = self.acquire().await?;
        store::list_workspace_metadata(&mut conn, access, workspace_build_id).await
    }

    /// Metadata for one build row, found through the value-free list query.
    pub async fn workspace_secret(
        &self,
        access: &SecretAccess,
        workspace_build_id: Uuid,
        name: &str,
    ) -> Result<WorkspaceSecret, SecretsError> {
        self.list_workspace_secrets(access, workspace_build_id)
            .await?
            .into_iter()
            .find(|secret| secret.name == name)
            .ok_or(SecretsError::NotFound)
    }

    /// Decrypted values for one build. This is the ONLY read path that
    /// returns workspace values, reserved for build-time injection and the
    /// agent manifest (spec 18 section 1.6). Cleared rows are absent.
    pub async fn workspace_secret_values(
        &self,
        access: &SecretAccess,
        workspace_build_id: Uuid,
    ) -> Result<Vec<WorkspaceSecretValue>, SecretsError> {
        let mut conn = self.acquire().await?;
        let rows = store::select_workspace_values(&mut conn, access, workspace_build_id).await?;
        rows.iter().map(|row| self.open_workspace(row)).collect()
    }

    /// Request-origin values for live agent delivery. Carry-forward rows are
    /// excluded before decryption; their live vault rows are authoritative.
    async fn workspace_request_secret_values(
        &self,
        access: &SecretAccess,
        workspace_build_id: Uuid,
    ) -> Result<Vec<WorkspaceSecretValue>, SecretsError> {
        let mut conn = self.acquire().await?;
        let rows =
            store::select_workspace_request_values(&mut conn, access, workspace_build_id).await?;
        rows.iter().map(|row| self.open_workspace(row)).collect()
    }

    /// Clear every live value of a finished build: `value` becomes NULL and
    /// `cleared_at` is stamped. Metadata rows stay visible.
    pub async fn clear_workspace_secrets(
        &self,
        access: &SecretAccess,
        workspace_build_id: Uuid,
    ) -> Result<u64, SecretsError> {
        let mut conn = self.acquire().await?;
        store::clear_workspace_secrets(&mut conn, access, workspace_build_id).await
    }

    /// Copy eligible vault secrets into `workspace_build_id` as
    /// `carry_forward` rows (build-injection materialization). Vault rows
    /// that are soft-deleted, disabled, or expired are skipped; names
    /// already present on the build (request secrets) are skipped, which is
    /// the mechanical half of "build secrets win". Returns the number of
    /// rows inserted. The vault row's env/file targets are copied onto the
    /// build row so carry-forward and manifest delivery use the same policy
    /// inputs as the user-secret lifecycle API.
    pub async fn carry_forward_vault_secrets(
        &self,
        access: &SecretAccess,
        workspace_id: Uuid,
        workspace_build_id: Uuid,
    ) -> Result<usize, SecretsError> {
        let mut conn = self.acquire().await?;
        let (organization_id, owner_id) = store::workspace_build_organization(
            &mut conn,
            access,
            workspace_id,
            workspace_build_id,
        )
        .await?;
        let rows =
            store::select_vault_carry_forward(&mut conn, organization_id, owner_id, workspace_id)
                .await?;
        let mut inserted = 0;
        for row in &rows {
            let plaintext = self.open_vault_bytes(row.metadata.id, row.key_version, &row.blob)?;
            let new_id = Uuid::now_v7();
            let (key_version, ciphertext) = atrest::seal(
                &self.keyring,
                WORKSPACE_TABLE,
                new_id,
                store::WORKSPACE_PURPOSE,
                &plaintext,
            )?;
            let stored_text = atrest::encode_workspace_text(key_version, &ciphertext);
            let key_version = atrest::version_column(key_version)?;
            let stored = i64::try_from(stored_text.len()).unwrap_or(i64::MAX);
            let budget = store::build_budget(&mut conn, workspace_build_id, None).await?;
            if budget.total_bytes + stored > self.budgets.build_total_stored_bytes {
                return Err(SecretsError::Budget {
                    kind: BudgetKind::BuildTotalBytes,
                    limit: self.budgets.build_total_stored_bytes,
                });
            }
            if !row.metadata.env_name.is_empty()
                && budget.env_bytes + stored > self.budgets.build_env_stored_bytes
            {
                return Err(SecretsError::Budget {
                    kind: BudgetKind::BuildEnvBytes,
                    limit: self.budgets.build_env_stored_bytes,
                });
            }
            if store::insert_carry_forward_if_absent(
                &mut conn,
                new_id,
                workspace_id,
                workspace_build_id,
                &row.metadata.name,
                &stored_text,
                key_version,
                &row.metadata.env_name,
                &row.metadata.file_path,
            )
            .await?
            {
                inserted += 1;
            }
        }
        Ok(inserted)
    }

    // ----------------------------------------------------------------------
    // Delivery resolution (single policy, both consumers)
    // ----------------------------------------------------------------------

    /// Resolve what `workspace_build_id` delivers right now. Build-origin
    /// (`request`) rows claim targets before user-origin (`carry_forward`)
    /// rows; the deployment file-path kill switch applies here. Build API
    /// consumers use this projection; the authenticated agent path combines
    /// live vault rows with request rows and calls the same `resolve_delivery`
    /// policy directly.
    pub async fn resolve_build_delivery(
        &self,
        access: &SecretAccess,
        workspace_build_id: Uuid,
    ) -> Result<Vec<DeliveredSecret>, SecretsError> {
        let values = self
            .workspace_secret_values(access, workspace_build_id)
            .await?;
        let candidates: Vec<DeliveryCandidate> = values
            .into_iter()
            .map(|value| DeliveryCandidate {
                id: value.metadata.id,
                origin: if value.metadata.source == WorkspaceSecretSource::Request {
                    CandidateOrigin::Build
                } else {
                    CandidateOrigin::User
                },
                name: value.metadata.name,
                env_name: value.metadata.env_name,
                file_path: value.metadata.file_path,
                enabled: true,
                value: Some(value.value),
            })
            .collect();
        Ok(resolve_delivery(&candidates, &self.policy))
    }

    /// Build-scoped manifest projection used by provisioning tests and other
    /// trusted build consumers. HTTP agent handlers must call
    /// [`SecretsService::manifest_specs_for_agent`], which also verifies the
    /// authenticated agent belongs to this exact build.
    pub async fn manifest_specs_for_build(
        &self,
        access: &SecretAccess,
        workspace_build_id: Uuid,
    ) -> Result<Vec<SecretSpec>, SecretsError> {
        let resolved = self
            .resolve_build_delivery(access, workspace_build_id)
            .await?;
        Ok(manifest_specs(&resolved))
    }

    /// Decrypt and project secrets for one authenticated workspace agent.
    /// The agent/build/owner/org tuple is verified in SQL before any value is
    /// read. A token for an agent on another build, or an owner/org mismatch,
    /// fails closed as not-found; ciphertext is never returned as a fallback.
    ///
    /// Live eligible vault rows are resolved together with build-request
    /// rows, matching the reference agent manifest. This makes create,
    /// disable, expiry, and delete effective without requiring a rebuild.
    /// Carried copies are deliberately not duplicated: their live vault row
    /// is authoritative, so a disabled/deleted vault secret cannot linger in
    /// an agent manifest. Build-request rows still win shared targets through
    /// [`resolve_delivery`], and the deployment file-path policy applies to
    /// both origins.
    pub async fn manifest_specs_for_agent(
        &self,
        access: &SecretAccess,
        agent_id: Uuid,
        workspace_build_id: Uuid,
    ) -> Result<Vec<SecretSpec>, SecretsError> {
        let mut conn = self.acquire().await?;
        let (workspace_id, organization_id) =
            store::verify_agent_build(&mut conn, access, agent_id, workspace_build_id).await?;
        drop(conn);

        let build_values = self
            .workspace_request_secret_values(access, workspace_build_id)
            .await?;
        let user_values = self
            .vault_secret_values_for_build(access, organization_id, workspace_id)
            .await?;
        let mut candidates = Vec::with_capacity(build_values.len() + user_values.len());
        candidates.extend(build_values.into_iter().map(|value| DeliveryCandidate {
            id: value.metadata.id,
            origin: CandidateOrigin::Build,
            name: value.metadata.name,
            env_name: value.metadata.env_name,
            file_path: value.metadata.file_path,
            enabled: true,
            value: Some(value.value),
        }));
        candidates.extend(user_values.into_iter().map(|value| DeliveryCandidate {
            id: value.metadata.id,
            origin: CandidateOrigin::User,
            name: value.metadata.name,
            env_name: value.metadata.env_name,
            file_path: value.metadata.file_path,
            enabled: true,
            value: Some(value.value),
        }));
        Ok(manifest_specs(&resolve_delivery(&candidates, &self.policy)))
    }

    // ----------------------------------------------------------------------
    // Internals
    // ----------------------------------------------------------------------

    async fn acquire(&self) -> Result<sqlx::pool::PoolConnection<sqlx::Postgres>, SecretsError> {
        self.pool
            .acquire()
            .await
            .map_err(|error| SecretsError::Database(error.to_string()))
    }

    /// Seal for `vault_secrets`, returning the 0013 mirror column value and
    /// the self-describing blob; both are written, and opening demands they
    /// agree (spec 18 item 12).
    fn seal_vault(&self, row_id: Uuid, plaintext: &[u8]) -> Result<(i32, Vec<u8>), SecretsError> {
        let (key_version, ciphertext) = atrest::seal(
            &self.keyring,
            VAULT_TABLE,
            row_id,
            store::VAULT_PURPOSE,
            plaintext,
        )?;
        Ok((
            atrest::version_column(key_version)?,
            atrest::encode_vault_blob(key_version, &ciphertext),
        ))
    }

    fn open_vault_bytes(
        &self,
        row_id: Uuid,
        key_version_column: i32,
        blob: &[u8],
    ) -> Result<Vec<u8>, SecretsError> {
        let (key_version, ciphertext) = atrest::decode_vault_blob(blob)?;
        atrest::check_key_version(key_version_column, key_version)?;
        atrest::open(
            &self.keyring,
            VAULT_TABLE,
            row_id,
            store::VAULT_PURPOSE,
            key_version,
            &ciphertext,
        )
    }

    fn open_vault_text(
        &self,
        row_id: Uuid,
        key_version_column: i32,
        blob: &[u8],
    ) -> Result<SecretText, SecretsError> {
        let plaintext = self.open_vault_bytes(row_id, key_version_column, blob)?;
        String::from_utf8(plaintext)
            .map(SecretText::new)
            .map_err(|_| SecretsError::Crypto("stored secret value is not valid UTF-8".to_owned()))
    }

    async fn vault_value_locked(
        &self,
        conn: &mut sqlx::PgConnection,
        access: &SecretAccess,
        organization_id: Uuid,
        name: &str,
    ) -> Result<VaultSecretValue, SecretsError> {
        let row = store::select_vault_with_blob(conn, access, organization_id, name).await?;
        let value = self.open_vault_text(row.metadata.id, row.key_version, &row.blob)?;
        Ok(VaultSecretValue {
            metadata: row.metadata,
            value,
        })
    }

    fn open_workspace(
        &self,
        row: &store::WorkspaceCipherRow,
    ) -> Result<WorkspaceSecretValue, SecretsError> {
        let (key_version, ciphertext) = atrest::decode_workspace_text(&row.stored)?;
        atrest::check_key_version(row.key_version, key_version)?;
        let plaintext = atrest::open(
            &self.keyring,
            WORKSPACE_TABLE,
            row.metadata.id,
            store::WORKSPACE_PURPOSE,
            key_version,
            &ciphertext,
        )?;
        let value = String::from_utf8(plaintext)
            .map(SecretText::new)
            .map_err(|_| {
                SecretsError::Crypto("stored secret value is not valid UTF-8".to_owned())
            })?;
        Ok(WorkspaceSecretValue {
            metadata: row.metadata.clone(),
            value,
        })
    }

    fn validate_vault_target(
        enabled: bool,
        env_name: &str,
        file_path: &str,
    ) -> Result<(), SecretsError> {
        if enabled && env_name.is_empty() && file_path.is_empty() {
            return Err(SecretsError::invalid(
                "env_name",
                "an enabled secret must set env_name and/or file_path; disable it to store a targetless secret",
            ));
        }
        Ok(())
    }

    fn validate_value(&self, value: &SecretText) -> Result<(), SecretsError> {
        if value.expose().contains('\0') {
            return Err(SecretsError::invalid(
                "value",
                "secret values must not contain NUL",
            ));
        }
        let len = i64::try_from(value.len()).unwrap_or(i64::MAX);
        if len > self.budgets.secret_value_bytes {
            return Err(SecretsError::Budget {
                kind: BudgetKind::SingleValue,
                limit: self.budgets.secret_value_bytes,
            });
        }
        Ok(())
    }
}

/// Envelope errors never carry material; centralize the conversion.
impl From<EnvelopeError> for SecretsError {
    fn from(error: EnvelopeError) -> Self {
        Self::Crypto(error.to_string())
    }
}

/// Descriptions are metadata, bounded to keep list responses predictable.
fn validate_description(description: &str) -> Result<(), SecretsError> {
    if description.len() <= 1024 && !description.contains('\0') {
        Ok(())
    } else {
        Err(SecretsError::invalid(
            "description",
            "description must be at most 1024 bytes and contain no NUL",
        ))
    }
}

/// Secret names: 1-64 bytes, alphanumeric first, then `[A-Za-z0-9._-]`.
pub(crate) fn validate_secret_name(name: &str) -> Result<(), SecretsError> {
    let ok = !name.is_empty()
        && name.len() <= 64
        && name.starts_with(|c: char| c.is_ascii_alphanumeric())
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'));
    if ok {
        Ok(())
    } else {
        Err(SecretsError::invalid(
            "name",
            "secret names must be 1-64 bytes of letters, digits, '_', '.', or '-', starting \
             with a letter or digit",
        ))
    }
}

/// Environment variable names: empty (unset) or `[A-Za-z_][A-Za-z0-9_]*`.
pub(crate) fn validate_env_name(env_name: &str) -> Result<(), SecretsError> {
    let ok = env_name.is_empty()
        || (env_name.len() <= 128
            && env_name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
            && env_name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_'));
    if ok {
        Ok(())
    } else {
        Err(SecretsError::invalid(
            "env_name",
            "env_name must be empty or match [A-Za-z_][A-Za-z0-9_]*",
        ))
    }
}

/// File paths: empty (unset) or absolute / `~`-rooted, NUL-free, bounded.
pub(crate) fn validate_file_path(file_path: &str) -> Result<(), SecretsError> {
    let ok = file_path.is_empty()
        || (file_path.len() <= 512
            && !file_path.contains('\0')
            && (file_path.starts_with('/') || file_path.starts_with("~/") || file_path == "~"));
    if ok {
        Ok(())
    } else {
        Err(SecretsError::invalid(
            "file_path",
            "file_path must be empty, absolute, or home-relative (~/...)",
        ))
    }
}
