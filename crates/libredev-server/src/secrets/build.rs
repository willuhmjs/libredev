//! Build-time workspace-secret integration: validated request inputs, the
//! transactional set/remove/carry-forward application that rides the build
//! enqueue, the superseded-value clear on build completion, and the
//! value-free metadata view served by `GET /builds/{id}/secrets`.
//!
//! Contracts (Coder `wsbuilder.persistSecrets` + spec 18 section 1.6):
//!
//! - **One transaction.** Secrets are applied inside the caller's build
//!   transaction by [`apply_build_secrets_tx`], so a build row never commits
//!   without its requested secrets and a rejected input rolls the whole
//!   enqueue back. Values are sealed with the deployment envelope keyring
//!   before they reach SQL; plaintext never leaves this module.
//! - **Carry-forward.** A new build copies the immediately previous build's
//!   live request rows unless they were `ephemeral`, a listed input reuses
//!   their name, or a listed input claims one of their delivery targets (a
//!   secret applies as a whole). Copies stay `request`-origin rows so they
//!   deliver through the agent manifest with build precedence, exactly like
//!   the originals. Vault-materialized `carry_forward` rows are deliberately
//!   NOT copied build-to-build: their live vault row is authoritative (see
//!   [`SecretsService::manifest_specs_for_agent`]).
//! - **Removal.** A null value removes the secret by simply not carrying it
//!   forward onto the new build; per-build rows on older builds clear their
//!   values when a later build completes.
//! - **Ephemeral.** Ephemeral inputs deliver to that build only; the carry
//!   step drops them and completion clearing nulls their values.
//! - **Metadata only reads.** [`WorkspaceBuildSecretView`] is built from the
//!   value-free metadata projection; there is no field a value could live in.

use std::collections::HashSet;

use sqlx::{Postgres, Row, Transaction};
use uuid::Uuid;

use libredev_crypto::envelope::Keyring;
use libredev_types::builds::WorkspaceSecretInput;

use super::{
    FilePathPolicy, SecretsBudgets, atrest, store, validate_env_name, validate_file_path,
    validate_secret_name,
};
use crate::secrets::{WorkspaceSecret, WorkspaceSecretSource};

/// Shared server/client metadata DTO for `GET /builds/{buildId}/secrets`.
/// The projection is deliberately value-free; see [`WorkspaceBuildSecretView`].
pub use libredev_types::builds::WorkspaceBuildSecretView;

/// Project domain metadata into the public build-secret read DTO. The input
/// must come from [`super::store::WORKSPACE_METADATA_PROJECTION`], which never
/// selects the value ciphertext or key-version mirror.
pub(crate) fn workspace_build_secret_view(secret: WorkspaceSecret) -> WorkspaceBuildSecretView {
    WorkspaceBuildSecretView {
        id: secret.id,
        workspace_id: secret.workspace_id,
        workspace_build_id: secret.workspace_build_id,
        name: secret.name,
        env_name: secret.env_name,
        file_path: secret.file_path,
        ephemeral: secret.ephemeral,
        source: secret.source.as_str().to_owned(),
        cleared: secret.cleared,
        created_at: secret.created_at,
        cleared_at: secret.cleared_at,
    }
}

/// Validate the secret inputs of one create/build request. Applies the same
/// per-field rules as the secrets service plus the deployment file-path
/// kill switch, and rejects entries in one request that share a name,
/// `env_name`, or `file_path` — those would fail on the build's unique
/// state inside the build transaction. Validation failures never echo the
/// values.
///
/// # Errors
///
/// A single validation error whose `validations` list names every offending
/// `secrets[i].<field>`.
pub(crate) fn validate_secret_inputs(
    inputs: &[WorkspaceSecretInput],
    file_paths_allowed: bool,
) -> Result<(), libredev_common::Error> {
    if inputs.is_empty() {
        return Ok(());
    }
    let mut validations = Vec::new();
    let mut names: HashSet<&str> = HashSet::new();
    let mut env_names: HashSet<&str> = HashSet::new();
    let mut file_paths: HashSet<String> = HashSet::new();
    for (index, input) in inputs.iter().enumerate() {
        let prefix = format!("secrets[{index}]");
        if let Err(error) = validate_secret_name(&input.name) {
            validations.push(field_validation(
                &format!("{prefix}.name"),
                error_message(&error),
            ));
        }
        if !names.insert(input.name.as_str()) {
            validations.push(field_validation(
                &format!("{prefix}.name"),
                format!("secret {:?} is listed more than once", input.name),
            ));
        }
        if input.is_removal() {
            // An omitted value also decodes as null, so reject removals
            // that look like a set request with a missing value.
            if !input.env_name.is_empty() || !input.file_path.is_empty() || input.ephemeral {
                validations.push(field_validation(
                    &format!("{prefix}.value"),
                    "a null value removes the secret, so env_name, file_path, and \
                     ephemeral must not be set; set value to set the secret",
                ));
            }
            continue;
        }
        let value = input.value.as_deref().unwrap_or_default();
        if let Err(error) = validate_env_name(&input.env_name) {
            validations.push(field_validation(
                &format!("{prefix}.env_name"),
                error_message(&error),
            ));
        }
        if let Err(error) = validate_file_path(&input.file_path) {
            validations.push(field_validation(
                &format!("{prefix}.file_path"),
                error_message(&error),
            ));
        }
        if value.contains('\0') {
            validations.push(field_validation(
                &format!("{prefix}.value"),
                "secret values must not contain NUL",
            ));
        }
        if input.env_name.is_empty() && input.file_path.is_empty() {
            validations.push(field_validation(
                &format!("{prefix}.env_name"),
                "a workspace secret must have at least one of env_name or file_path set",
            ));
        }
        if !file_paths_allowed && !input.file_path.is_empty() {
            validations.push(field_validation(
                &format!("{prefix}.file_path"),
                "file path delivery for secrets is disabled by the deployment administrator",
            ));
        }
        if !input.env_name.is_empty() && !env_names.insert(input.env_name.as_str()) {
            validations.push(field_validation(
                &format!("{prefix}.env_name"),
                format!(
                    "env_name {:?} is used by more than one secret in this request",
                    input.env_name
                ),
            ));
        }
        let key = super::policy::clean_file_path(&input.file_path);
        if !key.is_empty() && !file_paths.insert(key) {
            validations.push(field_validation(
                &format!("{prefix}.file_path"),
                format!(
                    "file_path {:?} is used by more than one secret in this request",
                    input.file_path
                ),
            ));
        }
    }
    if validations.is_empty() {
        Ok(())
    } else {
        let mut error = libredev_common::Error::validation("Invalid workspace secrets.")
            .with_detail(format!(
                "{} secret input(s) in this request failed validation (values are never echoed)",
                inputs.len()
            ));
        for (field, detail) in validations {
            error = error.with_validation(field, detail);
        }
        Err(error)
    }
}

fn field_validation(field: &str, detail: impl Into<String>) -> (String, String) {
    (field.to_owned(), detail.into())
}

fn error_message(error: &super::SecretsError) -> String {
    match error {
        super::SecretsError::Invalid { message, .. } => message.clone(),
        other => other.to_string(),
    }
}

/// Apply the secret inputs of one build request and, when `carry_from` names
/// a build number, copy the immediately previous build's live request rows,
/// all inside the caller's build transaction.
///
/// `workspace_build_id` must be the freshly inserted build row of this
/// transaction (build_number `carry_from`, when present). Rows inserted here
/// commit or roll back with the build row itself.
///
/// # Errors
///
/// Validation errors for malformed inputs (the enqueue rolls back), a
/// budget overflow as validation (per-build stored-byte limits), and an
/// availability error when inputs are present but no keyring is wired.
#[allow(
    clippy::too_many_arguments,
    reason = "one positional apply mirrors the build transaction inputs"
)]
pub(crate) async fn apply_build_secrets_tx(
    tx: &mut Transaction<'_, Postgres>,
    keyring: Option<&Keyring>,
    budgets: &SecretsBudgets,
    file_paths_allowed: bool,
    workspace_id: Uuid,
    workspace_build_id: Uuid,
    carry_from: Option<i32>,
    inputs: &[WorkspaceSecretInput],
) -> Result<(), libredev_common::Error> {
    if inputs.is_empty() && carry_from.is_none() {
        return Ok(());
    }
    validate_secret_inputs(inputs, file_paths_allowed)?;

    // Targets claimed by this request. A carried secret applies as a whole:
    // a requested secret that claims any of its targets supersedes it.
    let mut requested_names: HashSet<&str> = HashSet::new();
    let mut claimed_env: HashSet<&str> = HashSet::new();
    let mut claimed_files: HashSet<String> = HashSet::new();
    for input in inputs {
        requested_names.insert(input.name.as_str());
        if input.is_removal() {
            continue;
        }
        if !input.env_name.is_empty() {
            claimed_env.insert(input.env_name.as_str());
        }
        let key = super::policy::clean_file_path(&input.file_path);
        if !key.is_empty() {
            claimed_files.insert(key);
        }
    }

    if let Some(build_number) = carry_from {
        // The immediately previous build only, matching the reference: the
        // previous build's rows are the full live set (its own carry already
        // consolidated earlier builds), and clear-on-completion guarantees
        // older rows hold no values anyway.
        let prior = sqlx::query(
            "SELECT s.id, s.name, s.env_name, s.file_path, s.ephemeral, s.key_version, s.value \
             FROM workspace_secrets s \
             WHERE s.workspace_build_id = ( \
                 SELECT id FROM workspace_builds \
                 WHERE workspace_id = $1 AND build_number < $2 \
                 ORDER BY build_number DESC LIMIT 1) \
               AND s.value IS NOT NULL AND s.source = 'request'::workspace_secret_source \
             ORDER BY s.created_at, s.name",
        )
        .bind(workspace_id)
        .bind(build_number)
        .fetch_all(&mut **tx)
        .await
        .map_err(|error| {
            libredev_common::Error::from_source("load previous build secrets", Box::new(error))
        })?;
        if !prior.is_empty() {
            let Some(keyring) = keyring else {
                return Err(libredev_common::Error::unavailable(
                    "The secrets service is not configured; refusing to carry workspace \
                     secrets into a new build.",
                ));
            };
            for row in &prior {
                let name: String = row.try_get("name").map_err(db_err)?;
                let env_name: String = row.try_get("env_name").map_err(db_err)?;
                let file_path: String = row.try_get("file_path").map_err(db_err)?;
                let ephemeral: bool = row.try_get("ephemeral").map_err(db_err)?;
                if ephemeral || requested_names.contains(name.as_str()) {
                    continue;
                }
                if (!env_name.is_empty() && claimed_env.contains(env_name.as_str()))
                    || claimed_files.contains(&super::policy::clean_file_path(&file_path))
                {
                    continue;
                }
                let row_id: Uuid = row.try_get("id").map_err(db_err)?;
                let stored: String = row.try_get("value").map_err(db_err)?;
                let key_version_column: i32 = row.try_get("key_version").map_err(db_err)?;
                let plaintext = open_workspace_value(keyring, row_id, key_version_column, &stored)?;
                insert_sealed(
                    tx,
                    keyring,
                    budgets,
                    workspace_id,
                    workspace_build_id,
                    &name,
                    &plaintext,
                    &env_name,
                    &file_path,
                    false,
                    WorkspaceSecretSource::Request,
                )
                .await?;
            }
        }
    }

    // Removals intentionally have no write: the new build simply carries
    // nothing for the removed names, and the superseded rows' values clear
    // when this build completes.
    let Some(keyring) = keyring else {
        if inputs.iter().any(|input| !input.is_removal()) {
            return Err(libredev_common::Error::unavailable(
                "The secrets service is not configured; refusing to enqueue a build with secrets.",
            ));
        }
        return Ok(());
    };
    for input in inputs {
        if input.is_removal() {
            continue;
        }
        let value = input.value.as_deref().unwrap_or_default();
        let len = i64::try_from(value.len()).unwrap_or(i64::MAX);
        if len > budgets.secret_value_bytes {
            return Err(libredev_common::Error::validation(
                "Secret value too large. Each secret value must stay under the per-value byte \
                 limit.",
            )
            .with_validation(
                format!("secrets.{}", input.name),
                "value exceeds the byte limit",
            ));
        }
        insert_sealed(
            tx,
            keyring,
            budgets,
            workspace_id,
            workspace_build_id,
            &input.name,
            value,
            &input.env_name,
            &input.file_path,
            input.ephemeral,
            WorkspaceSecretSource::Request,
        )
        .await?;
    }
    Ok(())
}

/// Drop the values of every secret row belonging to builds of `workspace_id`
/// earlier than `build_number`, keeping the metadata rows so build history
/// stays inspectable. Called when a build completes successfully: the
/// superseded build's agent may run until this point, so its values stay
/// live until now. Rows of later builds are never touched, so an
/// out-of-order completion cannot wipe a newer build's secrets.
pub(crate) async fn clear_superseded_build_secrets_tx(
    tx: &mut Transaction<'_, Postgres>,
    workspace_id: Uuid,
    build_number: i32,
) -> Result<(), libredev_common::Error> {
    let result = sqlx::query(
        "UPDATE workspace_secrets SET value = NULL, cleared_at = now() \
         WHERE workspace_id = $1 AND value IS NOT NULL \
           AND workspace_build_id IN ( \
               SELECT id FROM workspace_builds \
               WHERE workspace_id = $1 AND build_number < $2)",
    )
    .bind(workspace_id)
    .bind(build_number)
    .execute(&mut **tx)
    .await
    .map_err(|error| {
        libredev_common::Error::from_source("clear superseded workspace secrets", Box::new(error))
    })?;
    if result.rows_affected() > 0 {
        tracing::debug!(
            %workspace_id,
            build_number,
            cleared = result.rows_affected(),
            "cleared superseded build secret values"
        );
    }
    Ok(())
}

fn db_err(error: sqlx::Error) -> libredev_common::Error {
    libredev_common::Error::from_source("decode workspace secret row", Box::new(error))
}

fn open_workspace_value(
    keyring: &Keyring,
    row_id: Uuid,
    key_version_column: i32,
    stored: &str,
) -> Result<String, libredev_common::Error> {
    let (key_version, ciphertext) =
        atrest::decode_workspace_text(stored).map_err(|error| error.to_api())?;
    atrest::check_key_version(key_version_column, key_version).map_err(|error| error.to_api())?;
    let plaintext = atrest::open(
        keyring,
        atrest::WORKSPACE_TABLE,
        row_id,
        store::WORKSPACE_PURPOSE,
        key_version,
        &ciphertext,
    )
    .map_err(|error| error.to_api())?;
    String::from_utf8(plaintext)
        .map_err(|_| libredev_common::Error::internal("stored secret value is not valid UTF-8"))
}

#[allow(
    clippy::too_many_arguments,
    reason = "one positional insert mirrors the previous apply path"
)]
async fn insert_sealed(
    tx: &mut Transaction<'_, Postgres>,
    keyring: &Keyring,
    budgets: &SecretsBudgets,
    workspace_id: Uuid,
    workspace_build_id: Uuid,
    name: &str,
    value: &str,
    env_name: &str,
    file_path: &str,
    ephemeral: bool,
    source: WorkspaceSecretSource,
) -> Result<(), libredev_common::Error> {
    let row_id = Uuid::now_v7();
    let (key_version, ciphertext) = atrest::seal(
        keyring,
        atrest::WORKSPACE_TABLE,
        row_id,
        store::WORKSPACE_PURPOSE,
        value.as_bytes(),
    )
    .map_err(|error| error.to_api())?;
    let stored_text = atrest::encode_workspace_text(key_version, &ciphertext);
    let stored = i64::try_from(stored_text.len()).unwrap_or(i64::MAX);
    let budget = store::build_budget(&mut **tx, workspace_build_id, None)
        .await
        .map_err(|error| error.to_api())?;
    if budget.total_bytes + stored > budgets.build_total_stored_bytes {
        return Err(libredev_common::Error::validation(
            "Build secrets bytes limit reached. Stored bytes of this build's secret values \
             exceed the per-build budget (counted after encryption).",
        )
        .with_validation(
            format!("secrets.{name}"),
            "build stored-bytes budget exceeded",
        ));
    }
    if !env_name.is_empty() && budget.env_bytes + stored > budgets.build_env_stored_bytes {
        return Err(libredev_common::Error::validation(
            "Environment-injected secrets bytes limit reached. Stored bytes of env-injected \
             secret values exceed the per-build budget (counted after encryption).",
        )
        .with_validation(format!("secrets.{name}"), "build env budget exceeded"));
    }
    let key_version = atrest::version_column(key_version).map_err(|error| error.to_api())?;
    store::insert_workspace_secret(
        &mut **tx,
        row_id,
        workspace_id,
        workspace_build_id,
        name,
        &stored_text,
        env_name,
        file_path,
        ephemeral,
        source,
        key_version,
    )
    .await
    .map_err(|error| map_insert_error(error, name))
}

fn map_insert_error(error: super::SecretsError, name: &str) -> libredev_common::Error {
    match error {
        super::SecretsError::Database(text)
            if text.contains("workspace_secrets_workspace_build_id_name_key")
                || text.contains("(workspace_build_id, name)") =>
        {
            libredev_common::Error::validation(format!(
                "workspace secret {name:?} conflicts with another secret on this build"
            ))
            .with_validation("name", "already set on this build")
        }
        other => other.to_api(),
    }
}

/// Whether file-path delivery is allowed under a [`DeliveryPolicy`](super::DeliveryPolicy).
#[must_use]
pub(crate) const fn file_paths_allowed(policy_file_path: FilePathPolicy) -> bool {
    matches!(policy_file_path, FilePathPolicy::Allowed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input(
        name: &str,
        value: Option<&str>,
        env: &str,
        file: &str,
        ephemeral: bool,
    ) -> WorkspaceSecretInput {
        WorkspaceSecretInput {
            name: name.to_owned(),
            value: value.map(str::to_owned),
            env_name: env.to_owned(),
            file_path: file.to_owned(),
            ephemeral,
        }
    }

    #[test]
    fn accepts_set_and_removal_shapes() {
        validate_secret_inputs(
            &[input("TOKEN", Some("hunter2"), "TOKEN_ENV", "", false)],
            true,
        )
        .expect("set with env target");
        validate_secret_inputs(&[input("TOKEN", None, "", "", false)], true).expect("bare removal");
        validate_secret_inputs(&[], true).expect("empty list");
        validate_secret_inputs(
            &[input("TOKEN", Some("v"), "", "/run/secrets/token", true)],
            true,
        )
        .expect("file target with ephemeral");
    }

    #[test]
    fn removal_with_set_fields_is_rejected() {
        let error = validate_secret_inputs(&[input("TOKEN", None, "TOKEN_ENV", "", false)], true)
            .expect_err("removal cannot carry env_name");
        let validations = error.validations();
        assert!(
            validations
                .iter()
                .any(|v| v.field == "secrets[0].value" && v.detail.contains("removes")),
            "unexpected validations: {validations:?}"
        );
    }

    #[test]
    fn set_without_target_bad_name_or_nul_is_rejected_without_echoing_values() {
        let marker = "top-secret-marker";
        let nul_value = format!("a\0{marker}");
        let error = validate_secret_inputs(
            &[
                input("NOCOLOR", Some(marker), "", "", false),
                input("_bad name", Some("x"), "OK", "", false),
                input("NUL", Some(&nul_value), "OK2", "", false),
            ],
            true,
        )
        .expect_err("three invalid inputs");
        let rendered = format!("{error:?}");
        assert!(
            !rendered.contains(marker),
            "validation output must never echo secret values"
        );
        let fields: Vec<String> = error
            .validations()
            .iter()
            .map(|v| v.field.clone())
            .collect();
        assert!(fields.contains(&"secrets[0].env_name".to_owned()));
        assert!(fields.contains(&"secrets[1].name".to_owned()));
        assert!(fields.contains(&"secrets[2].value".to_owned()));
    }

    #[test]
    fn duplicate_names_envs_and_paths_within_one_request_are_rejected() {
        let error = validate_secret_inputs(
            &[
                input("A", Some("1"), "SHARED_ENV", "/tmp/a", false),
                input("A", Some("2"), "SHARED_ENV", "/tmp/a", false),
            ],
            true,
        )
        .expect_err("duplicates");
        let fields: Vec<String> = error
            .validations()
            .iter()
            .map(|v| v.field.clone())
            .collect();
        assert!(fields.contains(&"secrets[1].name".to_owned()));
        assert!(fields.contains(&"secrets[1].env_name".to_owned()));
        assert!(fields.contains(&"secrets[1].file_path".to_owned()));
    }

    #[test]
    fn file_targets_rejected_when_deployment_blocks_them() {
        validate_secret_inputs(&[input("A", Some("1"), "", "/tmp/a", false)], false)
            .expect_err("blocked file path");
        validate_secret_inputs(&[input("A", Some("1"), "A_ENV", "", false)], false)
            .expect("env target still fine");
        validate_secret_inputs(&[input("A", None, "", "/tmp/a", false)], false)
            .expect_err("blocked removal with file_path also carries the set-field error");
    }

    #[test]
    fn request_debug_never_shows_values() {
        let inputs = vec![input("TOKEN", Some("plaintext-marker"), "T", "", false)];
        let rendered = format!("{inputs:?}");
        assert!(!rendered.contains("plaintext-marker"));
        assert!(rendered.contains("<redacted>"));
    }

    #[test]
    fn build_secret_view_roundtrips_only_the_approved_metadata_fields() {
        let now = chrono::Utc::now();
        let view = workspace_build_secret_view(WorkspaceSecret {
            id: Uuid::now_v7(),
            workspace_id: Uuid::now_v7(),
            workspace_build_id: Uuid::now_v7(),
            name: "API_TOKEN".to_owned(),
            env_name: "API_TOKEN_ENV".to_owned(),
            file_path: String::new(),
            ephemeral: false,
            source: WorkspaceSecretSource::Request,
            cleared: true,
            created_at: now,
            cleared_at: Some(now),
        });

        let wire = serde_json::to_value(&view).expect("serialize metadata view");
        let object = wire.as_object().expect("metadata row is an object");
        let mut keys = object.keys().map(String::as_str).collect::<Vec<_>>();
        keys.sort_unstable();
        assert_eq!(
            keys,
            [
                "cleared",
                "cleared_at",
                "created_at",
                "env_name",
                "ephemeral",
                "file_path",
                "id",
                "name",
                "source",
                "workspace_build_id",
                "workspace_id",
            ]
        );
        for forbidden in [
            "value",
            "plaintext",
            "ciphertext",
            "encrypted_value",
            "key_version",
            "stored",
            "stored_text",
        ] {
            assert!(!object.contains_key(forbidden), "leaked field {forbidden}");
        }
        assert_eq!(wire["source"], "request");
        assert_eq!(wire["cleared"], true);
        let decoded: WorkspaceBuildSecretView =
            serde_json::from_value(wire).expect("shared client DTO decodes server metadata");
        assert_eq!(decoded, view);
    }
}
