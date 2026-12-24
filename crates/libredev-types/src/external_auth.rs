//! External Git authentication wire types.
//!
//! Provider metadata and link status never contain OAuth credentials. The one
//! exception is [`AccessTokenResponse`], returned only by the explicitly
//! authorized access-token endpoint; its `Debug` implementation is redacted.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// A provider requirement declared by an immutable template version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct ExternalAuthRequirement {
    pub id: String,
    #[serde(default)]
    pub optional: bool,
}

/// Static configuration safe to show to every authenticated user.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct ExternalAuthProvider {
    pub id: String,
    #[serde(rename = "type")]
    pub provider_type: String,
    pub display_name: String,
    pub display_icon: String,
    pub allow_refresh: bool,
    pub allow_validate: bool,
    pub supports_revocation: bool,
    pub code_challenge_methods_supported: Vec<String>,
    /// Whether this provider type supports app-style installations whose
    /// reachability gates private-repository access (currently GitHub and
    /// GitHub Enterprise). Older servers omit the field; `false` is then
    /// the safe default.
    #[serde(default)]
    pub app_installable: bool,
    /// Sanitized installation landing page for app-style installs (empty
    /// when the provider is not app-installable or the operator disabled
    /// the link). Plain http(s) only — never a credential-bearing URL.
    #[serde(default)]
    pub app_install_url: String,
}

/// Public identity returned by the provider's validation endpoint.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct ExternalAuthUser {
    #[serde(default)]
    pub login: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub avatar_url: String,
    #[serde(default)]
    pub profile_url: String,
}

/// Metadata for one user's encrypted provider link. Ciphertext and tokens are
/// deliberately absent from this projection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct ExternalAuthLink {
    pub provider_id: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub has_refresh_token: bool,
    #[serde(default)]
    pub expires_at: Option<DateTime<Utc>>,
    pub authenticated: bool,
    #[serde(default)]
    pub validate_error: String,
    #[serde(default)]
    pub provider_username: String,
}

/// Configured providers plus all links owned by the caller, including links
/// whose provider was removed so the user can still unlink them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct ListExternalAuthResponse {
    pub providers: Vec<ExternalAuthProvider>,
    pub links: Vec<ExternalAuthLink>,
}

/// One app installation visible to a linked user token (GitHub Apps model:
/// an app installed onto a user or organization account). Ids are projected
/// to strings so provider numeric ids survive any wire representation.
/// Only non-secret account labels are exposed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct ExternalAuthAppInstallation {
    /// Provider installation id, stringified.
    pub id: String,
    /// Account login/slug the app is installed onto.
    pub slug: String,
    /// Human-readable account name; falls back to the slug when the
    /// provider does not supply one.
    pub display_name: String,
    /// Whether the app is fully configured on that account (a suspended or
    /// unconfigured installation cannot serve private repositories).
    pub configured: bool,
}

/// Detailed status for one provider, including the bounded app-installation
/// view for app-installable provider types.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct ExternalAuthStatus {
    pub authenticated: bool,
    pub display_name: String,
    #[serde(default)]
    pub user: Option<ExternalAuthUser>,
    #[serde(default)]
    pub expires_at: Option<DateTime<Utc>>,
    pub has_refresh_token: bool,
    #[serde(default)]
    pub validate_error: String,
    /// Whether this provider supports app-style installations.
    #[serde(default)]
    pub app_installable: bool,
    /// Sanitized installation landing page (empty when unavailable).
    #[serde(default)]
    pub app_install_url: String,
    /// Installations reachable with the caller's linked token, bounded by
    /// the server; empty when unauthenticated, unsupported, or unavailable.
    #[serde(default)]
    pub installations: Vec<ExternalAuthAppInstallation>,
    /// True when more installations exist than the bounded list carries.
    #[serde(default)]
    pub installations_truncated: bool,
    /// Static, credential-free reason when the installation lookup failed
    /// or was skipped; empty when the view is complete.
    #[serde(default)]
    pub installations_error: String,
}

/// Response from the explicitly authorized, host-checked token endpoint.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct AccessTokenResponse {
    pub access_token: String,
    #[serde(default)]
    pub expires_at: Option<DateTime<Utc>>,
}

impl std::fmt::Debug for AccessTokenResponse {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AccessTokenResponse")
            .field("access_token", &"<redacted>")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// Requirement status for one exact template version and one user.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct TemplateVersionExternalAuth {
    pub id: String,
    #[serde(rename = "type")]
    pub provider_type: String,
    pub display_name: String,
    pub display_icon: String,
    pub authenticate_url: String,
    pub authenticated: bool,
    pub optional: bool,
    pub configured: bool,
    #[serde(default)]
    pub expires_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub validate_error: String,
}

/// Local unlink result. Upstream revocation is best-effort and never returns
/// provider response bodies, which can reflect credentials.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct DeleteExternalAuthResponse {
    pub token_revoked: bool,
}

/// Device-authorization begin response (RFC 8628 section 3.2). Durations are
/// seconds, matching the RFC: `interval` is the minimum number of seconds
/// between provider polls and `expires_in` is the device-code lifetime. Both
/// codes are credentials: `device_code` is the polling secret and `user_code`
/// is what the person types at the provider, so `Debug` redacts them while
/// the plain `verification_uri` stays visible for logs about the URI itself.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct ExternalAuthDevice {
    pub device_code: String,
    pub user_code: String,
    pub verification_uri: String,
    pub verification_uri_complete: String,
    pub expires_in: i64,
    pub interval: i64,
}

/// Successful device exchange: the provider authorized the code and the link
/// was saved. `redirect` is the sanitized local return path carrying the
/// provider id and the linked outcome, shaped exactly like the
/// authorization-code callback's return location.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct ExternalAuthDeviceExchange {
    pub redirect: String,
}

impl std::fmt::Debug for ExternalAuthDevice {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ExternalAuthDevice")
            .field("device_code", &"<redacted>")
            .field("user_code", &"<redacted>")
            .field("verification_uri", &self.verification_uri)
            .field("verification_uri_complete", &"<redacted>")
            .field("expires_in", &self.expires_in)
            .field("interval", &self.interval)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn installation_wire_shape_carries_only_account_labels() {
        let installation = ExternalAuthAppInstallation {
            id: "42".to_owned(),
            slug: "acme-corp".to_owned(),
            display_name: "Acme Corp".to_owned(),
            configured: true,
        };
        let wire = serde_json::to_value(&installation).expect("json");
        assert_eq!(wire["id"], "42");
        assert_eq!(wire["slug"], "acme-corp");
        assert_eq!(wire["configured"], true);
        let round: ExternalAuthAppInstallation = serde_json::from_value(wire).expect("round trip");
        assert_eq!(round, installation);
    }

    #[test]
    fn provider_and_status_defaults_keep_older_payloads_parsable() {
        // A payload produced before the installation fields existed must
        // still decode, with the safe (not installable, empty view) defaults.
        let provider: ExternalAuthProvider = serde_json::from_value(serde_json::json!({
            "id": "github",
            "type": "github",
            "display_name": "GitHub",
            "display_icon": "",
            "allow_refresh": true,
            "allow_validate": true,
            "supports_revocation": true,
            "code_challenge_methods_supported": ["S256"],
        }))
        .expect("legacy provider payload");
        assert!(!provider.app_installable);
        assert!(provider.app_install_url.is_empty());

        let status: ExternalAuthStatus = serde_json::from_value(serde_json::json!({
            "authenticated": true,
            "display_name": "GitHub",
            "has_refresh_token": true,
        }))
        .expect("legacy status payload");
        assert!(!status.app_installable);
        assert!(status.app_install_url.is_empty());
        assert!(status.installations.is_empty());
        assert!(!status.installations_truncated);
        assert!(status.installations_error.is_empty());
    }

    #[test]
    fn access_token_debug_is_redacted() {
        let response = AccessTokenResponse {
            access_token: "secret-marker".to_owned(),
            expires_at: None,
        };
        let debug = format!("{response:?}");
        assert!(debug.contains("<redacted>"));
        assert!(!debug.contains("secret-marker"));
    }

    #[test]
    fn device_flow_debug_redacts_codes_but_keeps_the_plain_uri() {
        let device = ExternalAuthDevice {
            device_code: "device-code-marker".to_owned(),
            user_code: "WDJB-MJHT".to_owned(),
            verification_uri: "https://github.com/login/device".to_owned(),
            verification_uri_complete: "https://github.com/login/device?user_code=WDJB-MJHT"
                .to_owned(),
            expires_in: 900,
            interval: 5,
        };
        let debug = format!("{device:?}");
        assert!(debug.contains("<redacted>"));
        assert!(!debug.contains("device-code-marker"));
        assert!(!debug.contains("WDJB-MJHT"));
        assert!(debug.contains("https://github.com/login/device"));
        // The wire shape still carries both codes for the polling client.
        let wire = serde_json::to_value(&device).expect("json");
        assert_eq!(wire["device_code"], "device-code-marker");
        assert_eq!(wire["user_code"], "WDJB-MJHT");
        assert_eq!(wire["interval"], 5);
        assert_eq!(wire["expires_in"], 900);
    }
}
