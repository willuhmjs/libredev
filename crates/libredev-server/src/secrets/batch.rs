//! Bounded, atomic import of user-owned vault secrets.
//!
//! The import endpoint accepts a small dotenv subset, or a flat JSON/YAML
//! mapping whose keys and values are strings. Parsing and validation happen
//! before any write. All inserts then share one PostgreSQL transaction; the
//! HTTP handler emits audit and export-outbox records only after that
//! transaction has committed.

use std::{collections::HashSet, fmt};

use axum::{
    Json, Router,
    body::Bytes,
    extract::{DefaultBodyLimit, Path, Query, State},
    http::{StatusCode, request::Parts},
    routing::post,
};
use serde::{Deserialize, Deserializer, de};
use uuid::Uuid;

use crate::{
    ApiError, ApiResult, AppState,
    audit::{AuditAction, AuditEvent, AuditResource, AuditResourceType},
    authn::AuthContext,
};

use super::{
    BudgetKind, CreateVaultSecret, FilePathPolicy, SecretAccess, SecretText, SecretsError,
    SecretsService, VaultScope, VaultSecret,
    http::{SecretQuery, authorize_user, owner_access, service as http_service, wire},
    store, validate_description, validate_env_name, validate_file_path, validate_secret_name,
};

/// Maximum number of entries in one import, and the default per-owner row cap.
pub const MAX_BATCH_SECRETS: usize = 50;
/// Maximum raw size of the env/JSON/YAML content, before parsing.
pub const MAX_SECRETS_FILE_BYTES: usize = 1 << 20;
/// Outer JSON can escape the content several times; bound it independently.
pub const MAX_IMPORT_BODY_BYTES: usize = 8 * MAX_SECRETS_FILE_BYTES;

/// One parsed import entry. Plaintext is held in [`SecretText`] so accidental
/// debug formatting cannot disclose it.
#[derive(Clone)]
pub struct SecretImportEntry {
    pub name: String,
    pub value: SecretText,
    pub env_name: String,
    pub enabled: bool,
}

impl SecretImportEntry {
    /// Build an entry using the import default: valid environment keys are
    /// injected under the same name; other keys are stored disabled.
    #[must_use]
    pub fn new(name: impl Into<String>, value: impl Into<String>) -> Self {
        let name = name.into();
        let injectable =
            !name.is_empty() && validate_env_name(&name).is_ok() && !reserved_env_name(&name);
        Self {
            env_name: if injectable {
                name.clone()
            } else {
                String::new()
            },
            name,
            value: SecretText::new(value),
            enabled: injectable,
        }
    }
}

impl fmt::Debug for SecretImportEntry {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SecretImportEntry")
            .field("name", &self.name)
            .field("value", &"[redacted]")
            .field("env_name", &self.env_name)
            .field("enabled", &self.enabled)
            .finish()
    }
}

/// A field-level error, prefixed with its zero-based import entry index.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BatchValidationError {
    pub field: String,
    pub detail: String,
}

/// Errors produced by parsing or importing a batch. No variant contains the
/// submitted content or a plaintext value.
#[derive(Debug, thiserror::Error)]
pub enum BatchImportError {
    #[error("failed to parse secrets file: {0}")]
    Parse(String),
    #[error("batch validation failed")]
    Validation(Vec<BatchValidationError>),
    #[error("secret conflict at entry {index}: {field}")]
    Conflict {
        index: usize,
        field: String,
        message: String,
    },
    #[error("secret budget exceeded at entry {index}: {kind:?}")]
    Budget {
        index: usize,
        kind: BudgetKind,
        limit: i64,
    },
    #[error(transparent)]
    Secrets(#[from] SecretsError),
}

impl From<sqlx::Error> for BatchImportError {
    fn from(error: sqlx::Error) -> Self {
        Self::Secrets(SecretsError::from(error))
    }
}

impl BatchImportError {
    /// Convert a batch failure to the server's stable API envelope. Conflicts
    /// retain HTTP 409; validation and limit failures retain HTTP 400.
    #[must_use]
    pub fn to_api(self) -> libredev_common::Error {
        match self {
            Self::Parse(detail) => {
                libredev_common::Error::validation("Failed to parse secrets file.")
                    .with_detail(detail)
            }
            Self::Validation(errors) => {
                let mut error = libredev_common::Error::validation("Validation failed.");
                for validation in errors {
                    error = error.with_validation(validation.field, validation.detail);
                }
                error
            }
            Self::Conflict {
                index,
                field,
                message,
            } => {
                let field = format!("secrets[{index}].{field}");
                libredev_common::Error::conflict(format!("Validation failed: {field}: {message}"))
                    .with_detail(format!("{field}: {message}"))
            }
            Self::Budget { index, kind, limit } => {
                let field = format!("secrets[{index}]");
                libredev_common::Error::validation(kind.message())
                    .with_detail(format!(
                        "Entry {field} exceeds the limit of {limit} (counted after encryption, if applicable)"
                    ))
                    .with_validation(field, kind.message())
            }
            Self::Secrets(error) => error.to_api(),
        }
    }
}

/// Parse an env, JSON, or YAML secrets file into bounded import entries.
///
/// JSON and YAML must be flat mappings of string keys to string values. Env
/// input supports `KEY=VALUE`, an optional `export` prefix, full-line comments,
/// and single/double quoted values. No variable expansion or inline-comment
/// stripping is performed.
///
/// # Errors
///
/// Returns a safe parse error for malformed input, duplicate keys, empty
/// files, files over 1 MiB, or files containing more than 50 entries.
pub fn parse_secrets_file(
    format: &str,
    content: &str,
) -> Result<Vec<SecretImportEntry>, BatchImportError> {
    if !matches!(format, "env" | "json" | "yaml") {
        return Err(BatchImportError::Parse(if format.is_empty() {
            "a secrets file format is required".to_owned()
        } else {
            format!("unknown secrets file format {format:?}")
        }));
    }
    if content.len() > MAX_SECRETS_FILE_BYTES {
        return Err(BatchImportError::Parse(format!(
            "secrets file exceeds the maximum allowed size of {MAX_SECRETS_FILE_BYTES} bytes"
        )));
    }
    if content.trim().is_empty() {
        return Err(BatchImportError::Parse(
            "no secrets found in file".to_owned(),
        ));
    }

    let entries = match format {
        "env" => parse_env(content)?,
        "json" => parse_json(content)?,
        "yaml" => parse_yaml(content)?,
        _ => unreachable!("format checked above"),
    };
    if entries.is_empty() {
        return Err(BatchImportError::Parse(
            "no secrets found in file".to_owned(),
        ));
    }
    if entries.len() > MAX_BATCH_SECRETS {
        return Err(BatchImportError::Parse(format!(
            "secrets file contains {} secrets, which exceeds the maximum of {MAX_BATCH_SECRETS} secrets per user",
            entries.len()
        )));
    }

    // JSON/YAML visitors already reject duplicates. Keep this check for env
    // source lines and as a defense for alternate deserializers.
    let mut seen = HashSet::with_capacity(entries.len());
    for entry in &entries {
        if !seen.insert(entry.name.clone()) {
            return Err(BatchImportError::Parse(match entry.line {
                Some(line) => format!("duplicate key {:?} on line {line}", entry.name),
                None => format!("duplicate key {:?}", entry.name),
            }));
        }
    }

    Ok(entries
        .into_iter()
        .map(|entry| SecretImportEntry::new(entry.name, entry.value))
        .collect())
}

struct RawEntry {
    name: String,
    value: String,
    line: Option<usize>,
}

fn parse_env(content: &str) -> Result<Vec<RawEntry>, BatchImportError> {
    let normalized = content.replace("\r\n", "\n");
    let normalized = normalized.strip_prefix('\u{feff}').unwrap_or(&normalized);
    let mut entries = Vec::new();
    for (index, raw) in normalized.split('\n').enumerate() {
        let line = index + 1;
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let work = strip_export_prefix(raw.trim_start_matches([' ', '\t']));
        let Some(eq) = work.find('=') else {
            return Err(BatchImportError::Parse(format!(
                "line {line}: expected KEY=VALUE but found no '='"
            )));
        };
        let name = work[..eq].trim();
        if name.is_empty() {
            return Err(BatchImportError::Parse(format!(
                "line {line}: missing key before '='"
            )));
        }
        if entries.len() >= MAX_BATCH_SECRETS {
            return Err(too_many_entries());
        }
        let value = parse_env_value(&work[eq + 1..], line)?;
        entries.push(RawEntry {
            name: name.to_owned(),
            value,
            line: Some(line),
        });
    }
    Ok(entries)
}

fn strip_export_prefix(value: &str) -> &str {
    let Some(rest) = value.strip_prefix("export") else {
        return value;
    };
    if rest.starts_with([' ', '\t']) {
        rest.trim_start_matches([' ', '\t'])
    } else {
        value
    }
}

fn parse_env_value(value: &str, line: usize) -> Result<String, BatchImportError> {
    let value = value.trim_start_matches([' ', '\t']);
    if value.is_empty() {
        return Ok(String::new());
    }
    match value.as_bytes()[0] {
        b'\'' => {
            let Some(relative_end) = value[1..].find('\'') else {
                return Err(BatchImportError::Parse(format!(
                    "line {line}: missing closing single quote"
                )));
            };
            let end = relative_end + 1;
            if !value[end + 1..].trim_matches([' ', '\t']).is_empty() {
                return Err(BatchImportError::Parse(format!(
                    "line {line}: unexpected data after closing single quote"
                )));
            }
            Ok(value[1..end].to_owned())
        }
        b'"' => {
            let bytes = value.as_bytes();
            let mut end = None;
            for index in 1..bytes.len() {
                if bytes[index] != b'"' {
                    continue;
                }
                let mut backslashes = 0;
                let mut cursor = index;
                while cursor > 0 && bytes[cursor - 1] == b'\\' {
                    backslashes += 1;
                    cursor -= 1;
                }
                if backslashes % 2 == 0 {
                    end = Some(index);
                    break;
                }
            }
            let Some(end) = end else {
                return Err(BatchImportError::Parse(format!(
                    "line {line}: missing closing double quote"
                )));
            };
            if !value[end + 1..].trim_matches([' ', '\t']).is_empty() {
                return Err(BatchImportError::Parse(format!(
                    "line {line}: unexpected data after closing double quote"
                )));
            }
            Ok(unescape_double_quoted(&value[1..end]))
        }
        _ => Ok(value.trim().to_owned()),
    }
}

fn unescape_double_quoted(value: &str) -> String {
    let mut output = String::with_capacity(value.len());
    let mut chars = value.chars();
    while let Some(character) = chars.next() {
        if character != '\\' {
            output.push(character);
            continue;
        }
        let Some(next) = chars.next() else {
            output.push('\\');
            break;
        };
        match next {
            'n' => output.push('\n'),
            't' => output.push('\t'),
            'r' => output.push('\r'),
            '\\' => output.push('\\'),
            '"' => output.push('"'),
            other => {
                output.push('\\');
                output.push(other);
            }
        }
    }
    output
}

fn parse_json(content: &str) -> Result<Vec<RawEntry>, BatchImportError> {
    serde_json::from_str::<FlatEntries>(content)
        .map(|entries| entries.0)
        .map_err(|error| safe_deserialize_error("JSON", error))
}

fn parse_yaml(content: &str) -> Result<Vec<RawEntry>, BatchImportError> {
    reject_yaml_aliases(content)?;
    let mut documents = serde_yaml::Deserializer::from_str(content);
    let Some(document) = documents.next() else {
        return Ok(Vec::new());
    };
    let entries = YamlFlatEntries::deserialize(document)
        .map(|entries| entries.0)
        .map_err(|error| safe_deserialize_error("YAML", error))?;
    if documents.next().is_some() {
        return Err(BatchImportError::Parse(
            "YAML content must be a single document mapping secret names to string values"
                .to_owned(),
        ));
    }
    Ok(entries)
}

/// `serde_yaml` resolves aliases while deserializing. Reject anchor/alias
/// scalar positions before parsing so aliases cannot expand into unbounded
/// values. Quoted strings and ordinary `*`/`&` characters inside values are
/// left alone.
fn reject_yaml_aliases(content: &str) -> Result<(), BatchImportError> {
    for raw in content.lines() {
        let trimmed = raw.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let (key, value) = trimmed
            .split_once(':')
            .map_or(("", ""), |(key, value)| (key, value));
        let key = key.trim_start();
        let value = value.trim_start();
        let sequence_value = trimmed
            .strip_prefix("- ")
            .or_else(|| trimmed.strip_prefix("? "))
            .map(str::trim_start);
        let alias_position = (!key.is_empty() && key.starts_with(['*', '&']))
            || value.starts_with(['*', '&'])
            || sequence_value.is_some_and(|value| value.starts_with(['*', '&']));
        if alias_position {
            return Err(BatchImportError::Parse(
                "YAML aliases and anchors are not supported".to_owned(),
            ));
        }
    }
    Ok(())
}

fn safe_deserialize_error(format: &str, error: impl fmt::Display) -> BatchImportError {
    let message = error.to_string();
    // These are the only deserializer messages we intentionally expose. They
    // contain names/structural guidance, never a submitted scalar value.
    let safe = message.starts_with("duplicate key ")
        || message.starts_with("value for key ")
        || message.starts_with("YAML keys must be strings")
        || message.starts_with("secrets file contains ");
    if safe {
        BatchImportError::Parse(message)
    } else {
        let detail = if format == "JSON" {
            "JSON content must be an object mapping secret names to string values"
        } else {
            "YAML content must be a mapping of secret names to string values"
        };
        BatchImportError::Parse(format!("invalid {format}: {detail}"))
    }
}

fn too_many_entries() -> BatchImportError {
    BatchImportError::Parse(format!(
        "secrets file contains more than the maximum of {MAX_BATCH_SECRETS} secrets per user"
    ))
}

/// Streaming JSON flat-map visitor. It preserves source order and, importantly,
/// does not let a duplicate key silently overwrite an earlier secret.
struct FlatEntries(Vec<RawEntry>);

impl<'de> Deserialize<'de> for FlatEntries {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_any(FlatEntriesVisitor)
    }
}

struct FlatEntriesVisitor;

impl<'de> de::Visitor<'de> for FlatEntriesVisitor {
    type Value = FlatEntries;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a mapping of secret names to string values")
    }

    fn visit_map<M>(self, mut map: M) -> Result<Self::Value, M::Error>
    where
        M: de::MapAccess<'de>,
    {
        let mut entries = Vec::new();
        let mut seen = HashSet::new();
        while let Some(name) = map.next_key::<String>()? {
            if !seen.insert(name.clone()) {
                return Err(de::Error::custom(format!("duplicate key {name:?}")));
            }
            if entries.len() >= MAX_BATCH_SECRETS {
                return Err(de::Error::custom(format!(
                    "secrets file contains more than the maximum of {MAX_BATCH_SECRETS} secrets per user"
                )));
            }
            let value = map.next_value::<String>().map_err(|_| {
                // Serde's type error can contain the offending scalar. Keep
                // only the key and the safe validation explanation.
                de::Error::custom(format!("value for key {name:?} must be a string"))
            })?;
            entries.push(RawEntry {
                name,
                value,
                line: None,
            });
        }
        Ok(FlatEntries(entries))
    }

    // Null documents become the common empty-file check's useful error.
    fn visit_unit<E>(self) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(FlatEntries(Vec::new()))
    }

    fn visit_none<E>(self) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(FlatEntries(Vec::new()))
    }
}

/// YAML has a separate visitor because its deserializer intentionally
/// coerces scalar values into `String`. Inspecting `Value` preserves the
/// flat-string contract instead of silently accepting numbers and booleans.
struct YamlFlatEntries(Vec<RawEntry>);

impl<'de> Deserialize<'de> for YamlFlatEntries {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_any(YamlFlatEntriesVisitor)
    }
}

struct YamlFlatEntriesVisitor;

impl<'de> de::Visitor<'de> for YamlFlatEntriesVisitor {
    type Value = YamlFlatEntries;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a YAML mapping of secret names to string values")
    }

    fn visit_map<M>(self, mut map: M) -> Result<Self::Value, M::Error>
    where
        M: de::MapAccess<'de>,
    {
        let mut entries = Vec::new();
        let mut seen = HashSet::new();
        while let Some(key) = map.next_key::<serde_yaml::Value>()? {
            let serde_yaml::Value::String(name) = key else {
                return Err(de::Error::custom("YAML keys must be strings"));
            };
            if !seen.insert(name.clone()) {
                return Err(de::Error::custom(format!("duplicate key {name:?}")));
            }
            if entries.len() >= MAX_BATCH_SECRETS {
                return Err(de::Error::custom(format!(
                    "secrets file contains more than the maximum of {MAX_BATCH_SECRETS} secrets per user"
                )));
            }
            let value = map.next_value::<serde_yaml::Value>()?;
            let value = match value {
                serde_yaml::Value::String(value) => value,
                serde_yaml::Value::Mapping(_) | serde_yaml::Value::Sequence(_) => {
                    return Err(de::Error::custom(format!(
                        "value for key {name:?} must be a string, not a nested mapping or sequence"
                    )));
                }
                _ => {
                    return Err(de::Error::custom(format!(
                        "value for key {name:?} must be a string (quote the value if it is numeric or boolean)"
                    )));
                }
            };
            entries.push(RawEntry {
                name,
                value,
                line: None,
            });
        }
        Ok(YamlFlatEntries(entries))
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(YamlFlatEntries(Vec::new()))
    }

    fn visit_none<E>(self) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(YamlFlatEntries(Vec::new()))
    }
}

fn reserved_env_name(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    if matches!(
        upper.as_str(),
        "PATH"
            | "HOME"
            | "SHELL"
            | "USER"
            | "LOGNAME"
            | "PWD"
            | "OLDPWD"
            | "LANG"
            | "TERM"
            | "IFS"
            | "CDPATH"
            | "ENV"
            | "BASH_ENV"
            | "TMPDIR"
            | "TMP"
            | "TEMP"
            | "HOSTNAME"
            | "SSH_AUTH_SOCK"
            | "SSH_CLIENT"
            | "SSH_CONNECTION"
            | "SSH_TTY"
            | "EDITOR"
            | "VISUAL"
            | "PAGER"
            | "VSCODE_PROXY_URI"
            | "CS_DISABLE_GETTING_STARTED_OVERRIDE"
            | "XDG_RUNTIME_DIR"
            | "XDG_CONFIG_HOME"
            | "XDG_DATA_HOME"
            | "XDG_CACHE_HOME"
            | "XDG_STATE_HOME"
            | "CODER"
    ) {
        return true;
    }
    ["CODER_", "LIBREDEV_", "GIT_", "LC_", "LD_", "DYLD_"]
        .iter()
        .any(|prefix| upper.starts_with(prefix))
}

impl SecretsService {
    /// Import owner-scope vault secrets in one transaction.
    ///
    /// Every entry is validated before encryption or SQL. The transaction
    /// serializes imports for the same organization/owner bucket, checks the
    /// existing and incoming count/byte budgets, and inserts through the same
    /// store and envelope format as single-secret creation. Any error drops
    /// the transaction and therefore leaves no partial batch.
    ///
    /// # Errors
    ///
    /// Returns aggregated field errors, an indexed conflict/budget error, a
    /// cross-organization not-found error, or a store/crypto failure.
    pub async fn import_vault_secrets(
        &self,
        access: &SecretAccess,
        organization_id: Uuid,
        entries: Vec<SecretImportEntry>,
    ) -> Result<Vec<VaultSecret>, BatchImportError> {
        if entries.len() > MAX_BATCH_SECRETS {
            return Err(too_many_entries());
        }
        if entries.is_empty() {
            return Err(BatchImportError::Parse(
                "no secrets found in file".to_owned(),
            ));
        }
        if !access.allows_organization(organization_id) {
            return Err(SecretsError::NotFound.into());
        }

        let mut inputs = Vec::with_capacity(entries.len());
        let mut validations = Vec::new();
        for (index, entry) in entries.into_iter().enumerate() {
            let input = CreateVaultSecret {
                organization_id,
                name: entry.name,
                description: String::new(),
                scope: VaultScope::Owner,
                owner_id: Some(access.actor_id),
                workspace_id: None,
                env_name: entry.env_name,
                file_path: String::new(),
                enabled: entry.enabled,
                value: entry.value,
                expires_at: None,
            };
            validations.extend(validate_batch_entry(self, &input, index));
            inputs.push(input);
        }
        if !validations.is_empty() {
            return Err(BatchImportError::Validation(validations));
        }

        let mut prepared = Vec::with_capacity(inputs.len());
        for input in inputs {
            let id = Uuid::now_v7();
            let (key_version, blob) = self.seal_vault(id, input.value.expose().as_bytes())?;
            prepared.push(PreparedVaultSecret {
                id,
                input,
                key_version,
                blob,
            });
        }

        let mut transaction = self.pool.begin().await?;
        // Batch imports for one owner serialize with each other. The database
        // unique index remains the final authority for single-create races.
        let lock_key = format!("vault-batch:{organization_id}:{}", access.actor_id);
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0::bigint))")
            .bind(lock_key)
            .execute(&mut *transaction)
            .await?;
        let budget = store::vault_budget(
            &mut transaction,
            organization_id,
            Some(access.actor_id),
            None,
        )
        .await?;

        let mut count = budget.secret_count;
        let mut stored_bytes = budget.stored_bytes;
        let mut env_bytes = budget.env_bytes;
        for (index, item) in prepared.iter().enumerate() {
            let stored = i64::try_from(item.blob.len()).unwrap_or(i64::MAX);
            count = count.saturating_add(1);
            if count > self.budgets.vault_per_owner {
                return Err(BatchImportError::Budget {
                    index,
                    kind: BudgetKind::VaultCount,
                    limit: self.budgets.vault_per_owner,
                });
            }
            stored_bytes = stored_bytes.saturating_add(stored);
            if stored_bytes > self.budgets.vault_total_stored_bytes {
                return Err(BatchImportError::Budget {
                    index,
                    kind: BudgetKind::VaultTotalBytes,
                    limit: self.budgets.vault_total_stored_bytes,
                });
            }
            if !item.input.env_name.is_empty() {
                env_bytes = env_bytes.saturating_add(stored);
                if env_bytes > self.budgets.vault_env_stored_bytes {
                    return Err(BatchImportError::Budget {
                        index,
                        kind: BudgetKind::VaultEnvBytes,
                        limit: self.budgets.vault_env_stored_bytes,
                    });
                }
            }
        }

        let mut created = Vec::with_capacity(prepared.len());
        for (index, item) in prepared.into_iter().enumerate() {
            if let Err(error) = store::insert_vault(
                &mut transaction,
                item.id,
                &item.input,
                item.key_version,
                &item.blob,
            )
            .await
            {
                return Err(map_insert_error(index, error));
            }
            // Read the value-free projection inside the same transaction so
            // timestamps and all metadata come from the actual inserted row.
            let metadata = store::select_vault_metadata(
                &mut transaction,
                access,
                organization_id,
                &item.input.name,
            )
            .await?;
            created.push(metadata);
        }
        transaction.commit().await?;
        Ok(created)
    }
}

struct PreparedVaultSecret {
    id: Uuid,
    input: CreateVaultSecret,
    key_version: i32,
    blob: Vec<u8>,
}

fn validate_batch_entry(
    service: &SecretsService,
    input: &CreateVaultSecret,
    index: usize,
) -> Vec<BatchValidationError> {
    let mut errors = Vec::new();
    push_batch_validation(
        &mut errors,
        index,
        "name",
        validate_secret_name(&input.name),
    );
    push_batch_validation(
        &mut errors,
        index,
        "description",
        validate_description(&input.description),
    );
    push_batch_validation(
        &mut errors,
        index,
        "env_name",
        validate_env_name(&input.env_name),
    );
    push_batch_validation(
        &mut errors,
        index,
        "file_path",
        validate_file_path(&input.file_path),
    );
    push_batch_validation(
        &mut errors,
        index,
        "value",
        service.validate_value(&input.value),
    );
    if input.value.is_empty() {
        errors.push(BatchValidationError {
            field: format!("secrets[{index}].value"),
            detail: "secret value is required".to_owned(),
        });
    }
    push_batch_validation(
        &mut errors,
        index,
        "env_name",
        SecretsService::validate_vault_target(input.enabled, &input.env_name, &input.file_path),
    );
    if service.policy.file_path == FilePathPolicy::Blocked && !input.file_path.is_empty() {
        errors.push(BatchValidationError {
            field: format!("secrets[{index}].file_path"),
            detail:
                "file path delivery for user secrets is disabled by the deployment administrator"
                    .to_owned(),
        });
    }
    errors
}

fn push_batch_validation(
    errors: &mut Vec<BatchValidationError>,
    index: usize,
    field: &str,
    result: Result<(), SecretsError>,
) {
    if let Err(error) = result {
        errors.push(batch_validation_error(index, field, error));
    }
}

fn batch_validation_error(index: usize, field: &str, error: SecretsError) -> BatchValidationError {
    let detail = match error {
        SecretsError::Invalid { message, .. } => message,
        SecretsError::Budget { kind, limit } => {
            format!("{} (limit is {limit})", kind.message())
        }
        _ => "invalid secret field".to_owned(),
    };
    BatchValidationError {
        field: format!("secrets[{index}].{field}"),
        detail,
    }
}

fn map_insert_error(index: usize, error: SecretsError) -> BatchImportError {
    match error {
        SecretsError::Conflict { .. } => BatchImportError::Conflict {
            index,
            field: "name".to_owned(),
            message: "name already in use".to_owned(),
        },
        SecretsError::Invalid { field, message } => {
            BatchImportError::Validation(vec![BatchValidationError {
                field: format!("secrets[{index}].{field}"),
                detail: message,
            }])
        }
        SecretsError::Budget { kind, limit } => BatchImportError::Budget { index, kind, limit },
        SecretsError::Database(text) if text.contains("vault_secrets_enabled_target") => {
            BatchImportError::Validation(vec![BatchValidationError {
                field: format!("secrets[{index}].env_name"),
                detail: "an enabled secret must set env_name and/or file_path".to_owned(),
            }])
        }
        other => other.into(),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ImportRequest {
    format: String,
    content: String,
}

impl fmt::Debug for ImportRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ImportRequest")
            .field("format", &self.format)
            .field("content", &"[redacted]")
            .finish()
    }
}

/// Routes relative to `/api/v1`.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/users/{user}/secrets/batch", post(import))
        .layer(DefaultBodyLimit::max(MAX_IMPORT_BODY_BYTES))
}

async fn import(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(user): Path<String>,
    Query(query): Query<SecretQuery>,
    parts: Parts,
    body: Bytes,
) -> ApiResult<(StatusCode, Json<Vec<libredev_types::vault::VaultSecret>>)> {
    authorize_user(&auth, &user)?;
    let (access, organization_id) = owner_access(&state, &auth, &query).await?;
    let request: ImportRequest = serde_json::from_slice(&body).map_err(|_| {
        ApiError::from(
            libredev_common::Error::validation("Invalid secret batch payload.")
                .with_validation("body", "expected format and content strings"),
        )
    })?;
    let entries = parse_secrets_file(&request.format, &request.content).map_err(map_batch_error)?;
    let created = http_service(&state)?
        .import_vault_secrets(&access, organization_id, entries)
        .await
        .map_err(map_batch_error)?;

    // The service has committed before this loop. With a durable recorder,
    // each call writes its audit row and outbox row in a fresh transaction;
    // without one, recording is followed by the normal exporter fan-out.
    for secret in &created {
        let resource = AuditResource::new(AuditResourceType::VaultSecret, secret.id.to_string())
            .with_target(secret.name.clone())
            .in_organization(organization_id);
        let event = AuditEvent::from_auth(&parts, &auth, AuditAction::Create, resource)
            .with_status_code(i32::from(StatusCode::CREATED.as_u16()));
        state.audit.record(&event).await.map_err(|error| {
            ApiError::from(
                libredev_common::Error::internal("Audit recording failed.").with_detail(error),
            )
        })?;
    }

    Ok((
        StatusCode::CREATED,
        Json(created.into_iter().map(wire).collect()),
    ))
}

fn map_batch_error(error: BatchImportError) -> ApiError {
    ApiError::from(error.to_api())
}
