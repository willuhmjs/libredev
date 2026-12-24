//! Vault (user secrets) payloads. Values are write-only: the row never
//! carries the secret back.

use crate::wire_enum;
use serde::{Deserialize, Serialize};
use std::fmt;

wire_enum! {
    /// Serialization format of a batch vault import document
    /// (`POST /users/{user}/secrets/batch`). The server accepts exactly
    /// these three spellings.
    VaultSecretsFileFormat { Env, Json, Yaml }
}

/// Bulk import document (`POST /users/{user}/secrets/batch`): a whole
/// env/JSON/YAML file submitted as one string; the server parses, validates
/// every entry, and creates them in one transaction. `content` carries
/// plaintext secret values in flight, so it never reaches `Debug` output.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct BatchImportVaultSecretsRequest {
    pub format: VaultSecretsFileFormat,
    pub content: String,
}

impl fmt::Debug for BatchImportVaultSecretsRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BatchImportVaultSecretsRequest")
            .field("format", &self.format)
            .field("content", &"[redacted]")
            .finish()
    }
}

/// Vault secret row (`vault_secrets`), value omitted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct VaultSecret {
    pub id: uuid::Uuid,
    pub name: String,
    pub description: String,
    pub env_name: String,
    pub file_path: String,
    pub enabled: bool,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub updated_at: chrono::DateTime<chrono::Utc>,
}

/// Create request; `value` is stored envelope-encrypted.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct CreateVaultSecretRequest {
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub value: String,
    #[serde(default)]
    pub env_name: String,
    #[serde(default)]
    pub file_path: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

fn default_true() -> bool {
    true
}

impl fmt::Debug for CreateVaultSecretRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CreateVaultSecretRequest")
            .field("name", &self.name)
            .field("description", &self.description)
            .field("value", &"[redacted]")
            .field("env_name", &self.env_name)
            .field("file_path", &self.file_path)
            .field("enabled", &self.enabled)
            .finish()
    }
}

/// `PATCH` merge document.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct UpdateVaultSecretRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
}

impl fmt::Debug for UpdateVaultSecretRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("UpdateVaultSecretRequest")
            .field("description", &self.description)
            .field("value", &self.value.as_ref().map(|_| "[redacted]"))
            .field("env_name", &self.env_name)
            .field("file_path", &self.file_path)
            .field("enabled", &self.enabled)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::{
        BatchImportVaultSecretsRequest, CreateVaultSecretRequest, UpdateVaultSecretRequest,
        VaultSecretsFileFormat,
    };

    #[test]
    fn batch_import_matches_the_server_body_and_redacts_content() {
        // The mounted handler parses `{format, content}` with
        // `deny_unknown_fields`; the wire spellings are exact.
        let request = BatchImportVaultSecretsRequest {
            format: VaultSecretsFileFormat::Env,
            content: "NPM_TOKEN=hunter2\n".to_owned(),
        };
        let encoded = serde_json::to_value(&request).expect("serialize");
        assert_eq!(
            encoded,
            serde_json::json!({"format": "env", "content": "NPM_TOKEN=hunter2\n"})
        );
        assert!(
            !format!("{request:?}").contains("hunter2"),
            "Debug redacts content"
        );
        let decoded: BatchImportVaultSecretsRequest =
            serde_json::from_value(encoded).expect("deserialize");
        assert_eq!(decoded, request);
        // A future format must decode without poisoning old SDK builds.
        let future: BatchImportVaultSecretsRequest =
            serde_json::from_value(serde_json::json!({"format": "toml", "content": "x"}))
                .expect("unknown formats decode");
        assert_eq!(future.format, VaultSecretsFileFormat::Unknown);
    }

    #[test]
    fn request_debug_redacts_plaintext_values() {
        let create = CreateVaultSecretRequest {
            name: "API_KEY".to_owned(),
            description: String::new(),
            value: "create-plaintext".to_owned(),
            env_name: "API_KEY".to_owned(),
            file_path: String::new(),
            enabled: true,
        };
        let update = UpdateVaultSecretRequest {
            value: Some("update-plaintext".to_owned()),
            ..Default::default()
        };
        assert!(!format!("{create:?}").contains("create-plaintext"));
        assert!(!format!("{update:?}").contains("update-plaintext"));
    }
}
