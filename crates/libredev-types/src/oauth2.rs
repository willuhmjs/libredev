//! OAuth2 provider administration payloads.
//!
//! These types mirror the mounted `/api/v1/oauth2` management routes. The
//! provider switches are deployment settings; client and grant operations are
//! organization- or subject-scoped as described by the server handlers.
//!
//! A plaintext OAuth client secret is returned only by the explicit create and
//! secret-rotation responses. [`OAuth2Client`] and the list/get/update response
//! shapes carry `has_secret`, never the secret itself. [`OAuth2ClientSecret`]
//! redacts both `Debug` and `Display`; callers must not log the value obtained
//! through [`OAuth2ClientSecret::as_str`].

use serde::{Deserialize, Serialize};
use std::fmt;

/// Deployment switches for the OAuth2 provider and dynamic registration.
///
/// `GET /oauth2/settings` is available to authenticated callers. Replacing
/// both switches with `PUT /oauth2/settings` requires the deployment-update
/// scope and RBAC permission.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct OAuth2ProviderSettings {
    /// Master switch for the provider's protocol, management, and discovery
    /// trees. The settings route itself remains mounted while this is false.
    #[serde(default)]
    pub enable: bool,
    /// Admission switch for dynamic client registration while the provider is
    /// enabled. Existing clients continue to use token exchange when false.
    #[serde(default)]
    pub allow_dynamic_registration: bool,
}

/// An OAuth2 client's public metadata.
///
/// This is the list/get/update representation. `has_secret` describes whether
/// a confidential client currently has a secret; it is not the secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct OAuth2Client {
    pub client_id: String,
    pub organization_id: uuid::Uuid,
    pub name: String,
    pub icon: String,
    /// `confidential` or `public` on the current server contract.
    pub client_type: String,
    pub redirect_uris: Vec<String>,
    pub grant_types: Vec<String>,
    pub scopes: Vec<String>,
    pub has_secret: bool,
    #[serde(default)]
    pub created_by: Option<uuid::Uuid>,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub updated_at: chrono::DateTime<chrono::Utc>,
}

/// `POST /oauth2/clients` body.
///
/// The server supplies grant types on creation. In particular, there is no
/// `grant_types` field in this request; editable grant types are accepted by
/// the update route.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct CreateOAuth2ClientRequest {
    pub name: String,
    #[serde(default)]
    pub icon: String,
    #[serde(default = "default_client_type")]
    pub client_type: String,
    pub redirect_uris: Vec<String>,
    #[serde(default)]
    pub scopes: Vec<String>,
}

fn default_client_type() -> String {
    "confidential".to_owned()
}

/// `PATCH /oauth2/clients/{client_id}` body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct UpdateOAuth2ClientRequest {
    pub name: String,
    #[serde(default)]
    pub icon: String,
    pub redirect_uris: Vec<String>,
    #[serde(default = "default_grant_types")]
    pub grant_types: Vec<String>,
    #[serde(default)]
    pub scopes: Vec<String>,
}

fn default_grant_types() -> Vec<String> {
    ["authorization_code", "refresh_token"]
        .into_iter()
        .map(str::to_owned)
        .collect()
}

/// A one-time plaintext OAuth2 client secret.
///
/// Serialization is intentionally wire-compatible with the create/rotate
/// responses, but formatting never reveals the value. The value must be kept
/// out of logs, command arguments, shell history, and other persistent or
/// observable output.
#[derive(Clone, PartialEq, Eq)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "utoipa", schema(value_type = String))]
pub struct OAuth2ClientSecret(String);

impl OAuth2ClientSecret {
    /// Wrap a secret received from an explicit create/rotate response.
    #[must_use]
    pub fn new(value: String) -> Self {
        Self(value)
    }

    /// Borrow the plaintext for the caller's immediate credential use.
    ///
    /// This value is sensitive: do not include it in logs, debug output, command
    /// arguments, shell history, or other persistent output.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Consume the wrapper and return the plaintext for immediate use.
    ///
    /// This value is sensitive: do not include it in logs, command arguments,
    /// shell history, or other persistent output.
    #[must_use]
    pub fn into_string(self) -> String {
        self.0
    }
}

impl From<String> for OAuth2ClientSecret {
    fn from(value: String) -> Self {
        Self::new(value)
    }
}

impl fmt::Debug for OAuth2ClientSecret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("OAuth2ClientSecret(<redacted>)")
    }
}

impl fmt::Display for OAuth2ClientSecret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("<redacted>")
    }
}

impl Serialize for OAuth2ClientSecret {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for OAuth2ClientSecret {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        String::deserialize(deserializer).map(Self::new)
    }
}

/// Successful confidential-client creation response.
///
/// The mounted handler returns client metadata plus `client_secret` only for a
/// confidential client. Public clients omit the secret. Unlike list/get/update
/// responses, this exact handler response does not include `has_secret`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct CreatedOAuth2Client {
    pub client_id: String,
    pub organization_id: uuid::Uuid,
    pub name: String,
    pub icon: String,
    pub client_type: String,
    pub redirect_uris: Vec<String>,
    pub grant_types: Vec<String>,
    pub scopes: Vec<String>,
    #[serde(default)]
    pub created_by: Option<uuid::Uuid>,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub updated_at: chrono::DateTime<chrono::Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_secret: Option<OAuth2ClientSecret>,
}

impl fmt::Display for CreatedOAuth2Client {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("CreatedOAuth2Client { client_secret: <redacted> }")
    }
}

/// Successful secret-rotation response (`POST .../secret`).
///
/// This is deliberately a separate, secret-only DTO. It cannot be confused with
/// the metadata returned by list/get/update.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct OAuth2ClientSecretRotation {
    pub client_secret: OAuth2ClientSecret,
}

impl fmt::Display for OAuth2ClientSecretRotation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("OAuth2ClientSecretRotation { client_secret: <redacted> }")
    }
}

/// One credential of a client's secret inventory (`GET .../secrets`).
///
/// Rotation is additive: minting a replacement secret does not retire the
/// existing ones, so a confidential client can hold several valid
/// credentials at once and each one is revoked independently. This row is
/// metadata only — it carries the masked display form (prefix, redaction,
/// last four characters), never a usable secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct OAuth2ClientSecretMetadata {
    /// Identifier to pass to the per-credential revocation route.
    pub id: uuid::Uuid,
    /// Masked display form (e.g. `lcs_****ab12`); never the usable secret.
    pub display_secret: String,
    /// When the credential was created.
    pub created_at: chrono::DateTime<chrono::Utc>,
    /// When the credential last authenticated a client, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_used_at: Option<chrono::DateTime<chrono::Utc>>,
    /// When the credential stops being accepted, when it expires at all.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<chrono::DateTime<chrono::Utc>>,
}

/// `{secrets: [...]}` response from `GET /oauth2/clients/{client_id}/secrets`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct OAuth2ClientSecretsResponse {
    /// Every live credential of the client, newest first.
    pub secrets: Vec<OAuth2ClientSecretMetadata>,
}

/// `{clients: [...]}` response from `GET /oauth2/clients`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct OAuth2ClientsResponse {
    pub clients: Vec<OAuth2Client>,
}

/// One application authorized by a subject.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct OAuth2Grant {
    pub client_id: String,
    pub organization_id: uuid::Uuid,
    pub name: String,
    pub icon: String,
    pub client_type: String,
    pub scopes: Vec<String>,
    pub granted_at: chrono::DateTime<chrono::Utc>,
    #[serde(default)]
    pub last_used_at: Option<chrono::DateTime<chrono::Utc>>,
    pub access_expires_at: chrono::DateTime<chrono::Utc>,
    #[serde(default)]
    pub refresh_expires_at: Option<chrono::DateTime<chrono::Utc>>,
    pub active_grants: i64,
    pub pending_codes: i64,
}

/// `{grants: [...]}` response from `GET /oauth2/grants`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct OAuth2GrantsResponse {
    pub grants: Vec<OAuth2Grant>,
}

/// Counts returned by per-application and all-application revocation.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct OAuth2RevocationSummary {
    pub revoked: u64,
    pub codes: u64,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const SECRET: &str = "lcs_one_time_test_marker";

    fn created(secret: Option<OAuth2ClientSecret>) -> CreatedOAuth2Client {
        CreatedOAuth2Client {
            client_id: "client_test".to_owned(),
            organization_id: uuid::Uuid::nil(),
            name: "test".to_owned(),
            icon: String::new(),
            client_type: if secret.is_some() {
                "confidential".to_owned()
            } else {
                "public".to_owned()
            },
            redirect_uris: vec!["https://example.com/callback".to_owned()],
            grant_types: default_grant_types(),
            scopes: vec![],
            created_by: Some(uuid::Uuid::nil()),
            created_at: chrono::DateTime::from_timestamp(1_768_000_000, 0).expect("timestamp"),
            updated_at: chrono::DateTime::from_timestamp(1_768_000_000, 0).expect("timestamp"),
            client_secret: secret,
        }
    }

    #[test]
    fn secret_formatting_is_redacted_but_wire_roundtrip_is_preserved() {
        let secret = OAuth2ClientSecret::new(SECRET.to_owned());
        assert!(!format!("{secret:?}").contains(SECRET));
        assert!(!secret.to_string().contains(SECRET));
        assert_eq!(secret.as_str(), SECRET);

        let wire = serde_json::to_string(&secret).expect("secret wire value");
        assert!(wire.contains(SECRET));
        let decoded: OAuth2ClientSecret =
            serde_json::from_str(&wire).expect("secret wire roundtrip");
        assert_eq!(decoded, secret);
    }

    #[test]
    fn create_and_rotate_dtos_redact_debug_and_display() {
        let created = created(Some(OAuth2ClientSecret::new(SECRET.to_owned())));
        assert!(!format!("{created:?}").contains(SECRET));
        assert!(!created.to_string().contains(SECRET));
        let wire = serde_json::to_value(&created).expect("create wire value");
        assert_eq!(wire["client_secret"], json!(SECRET));
        let decoded: CreatedOAuth2Client =
            serde_json::from_value(wire).expect("create wire roundtrip");
        assert_eq!(decoded, created);

        let rotated = OAuth2ClientSecretRotation {
            client_secret: OAuth2ClientSecret::new(SECRET.to_owned()),
        };
        assert!(!format!("{rotated:?}").contains(SECRET));
        assert!(!rotated.to_string().contains(SECRET));
        assert_eq!(
            serde_json::to_value(&rotated).expect("rotate wire value"),
            json!({"client_secret": SECRET})
        );
    }

    #[test]
    fn public_create_omits_secret_and_metadata_has_only_has_secret() {
        let public = created(None);
        let wire = serde_json::to_value(&public).expect("public create");
        assert!(wire.get("client_secret").is_none());
        assert!(wire.get("has_secret").is_none());

        let metadata = OAuth2Client {
            client_id: public.client_id,
            organization_id: public.organization_id,
            name: public.name,
            icon: public.icon,
            client_type: public.client_type,
            redirect_uris: public.redirect_uris,
            grant_types: public.grant_types,
            scopes: public.scopes,
            has_secret: false,
            created_by: public.created_by,
            created_at: public.created_at,
            updated_at: public.updated_at,
        };
        let metadata = serde_json::to_value(metadata).expect("metadata wire value");
        assert_eq!(metadata["has_secret"], json!(false));
        assert!(metadata.get("client_secret").is_none());
    }

    #[test]
    fn request_defaults_match_the_mounted_handlers() {
        let create: CreateOAuth2ClientRequest = serde_json::from_value(json!({
            "name": "test",
            "redirect_uris": ["https://example.com/callback"]
        }))
        .expect("create defaults");
        assert_eq!(create.client_type, "confidential");
        assert!(create.icon.is_empty());
        assert!(create.scopes.is_empty());
        assert!(
            serde_json::to_value(&create)
                .expect("create request")
                .get("grant_types")
                .is_none()
        );

        let update: UpdateOAuth2ClientRequest = serde_json::from_value(json!({
            "name": "test",
            "redirect_uris": ["https://example.com/callback"]
        }))
        .expect("update defaults");
        assert_eq!(update.grant_types, default_grant_types());
    }
}
