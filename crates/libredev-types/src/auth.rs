//! Authn/authz payloads: login, tokens, MFA, passkeys, roles, RBAC.

use crate::wire_enum;
use serde::{Deserialize, Serialize};
use std::fmt;

wire_enum! {
    /// How a user authenticates. Spec 16: `password`, `oidc`, `token`,
    /// `oauth2_app`, and `none` for non-interactive machine principals;
    /// Coder's `""` is handled by the `unknown` fallback.
    LoginType { Password, Oidc, Token, Oauth2App, None }
}

wire_enum! {
    /// Kind of credential represented by an [`AuthToken`].
    TokenKind { Session, Pat, Provisioner, OauthApp }
}

wire_enum! {
    /// RBAC action set (spec 16 section 3.6 initial set).
    RbacAction {
        Create,
        Read,
        ReadPersonal,
        ReadSecret,
        Update,
        UpdatePersonal,
        Delete,
        Run,
        Ssh,
        Share,
        Assign,
        Unassign,
        Use,
        Start,
        Stop,
        ApplicationConnect,
        ViewInsights,
        CreateAgent,
        UpdateAgent,
        DeleteAgent,
    }
}

/// Well-known RBAC resource type strings; the wire value is an open string
/// generated from the server RBAC registry, plus the `*` wildcard.
pub struct RbacResource;

impl RbacResource {
    pub const WILDCARD: &str = "*";
    pub const USER: &str = "user";
    pub const ORGANIZATION: &str = "organization";
    pub const TEMPLATE: &str = "template";
    pub const WORKSPACE: &str = "workspace";
    pub const WORKSPACE_BUILD: &str = "workspace_build";
    pub const WORKSPACE_AGENT: &str = "workspace_agent";
    pub const PROVISIONER: &str = "provisioner";
    pub const PROVISIONER_KEY: &str = "provisioner_key";
    pub const AUDIT_LOG: &str = "audit_log";
    pub const GROUP: &str = "group";
    pub const API_KEY: &str = "api_key";
    pub const VAULT_SECRET: &str = "vault_secret";
}

/// Well-known token scopes; the wire value is an open string (`all`,
/// `application_connect`, and generated `resource:action` pairs).
pub struct ApiKeyScope;

impl ApiKeyScope {
    pub const ALL: &str = "all";
    pub const APPLICATION_CONNECT: &str = "application_connect";

    /// `resource:action` scope string.
    #[must_use]
    pub fn resource_action(resource: &str, action: &str) -> String {
        format!("{resource}:{action}")
    }
}

/// Permission rule inside a role: allow (`negate = false`) or deny.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct Permission {
    pub negate: bool,
    pub resource_type: String,
    pub action: RbacAction,
}

/// Role summary embedded in users/members.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct SlimRole {
    pub name: String,
    pub display_name: String,
    /// `None` = site-scoped role. The mounted response always emits this
    /// field, including `null`; `default` only keeps older SDK payloads
    /// decodable.
    #[serde(default)]
    #[cfg_attr(feature = "utoipa", schema(required))]
    pub organization_id: Option<uuid::Uuid>,
}

/// Role with expanded permissions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct Role {
    pub name: String,
    pub display_name: String,
    #[serde(default)]
    pub organization_id: Option<uuid::Uuid>,
    pub permissions: Vec<Permission>,
}

/// IP/instance allow-list entry for a token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct AllowTarget {
    #[serde(default)]
    pub cidr: Option<String>,
    #[serde(default)]
    pub instance_id: Option<String>,
}

/// User credential metadata. The secret is returned once by create; the object
/// itself never carries it. `id` is the 12-character base62 token routing id.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct AuthToken {
    pub id: String,
    pub user_id: uuid::Uuid,
    pub name: String,
    pub kind: TokenKind,
    pub scopes: Vec<String>,
    /// Concrete resource ids the token may reach; empty means unrestricted.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_resources: Vec<uuid::Uuid>,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub expires_at: chrono::DateTime<chrono::Utc>,
    #[serde(default)]
    pub last_used_at: Option<chrono::DateTime<chrono::Utc>>,
    #[serde(default)]
    pub revoked_at: Option<chrono::DateTime<chrono::Utc>>,
    /// Owner name, carried only by fleet (`include_all`) listings.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
}

/// Token create request. `name` and `lifetime_ms` use the server default when
/// omitted; `token_name` remains accepted as a compatibility alias on decode.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct CreateTokenRequest {
    #[serde(default, alias = "token_name", skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lifetime_ms: Option<i64>,
    #[serde(default)]
    pub scopes: Vec<String>,
    /// Concrete resource ids the token may reach. Omitted or empty inherits
    /// the caller credential's list; a non-empty list must be covered by the
    /// caller's list (inherit-and-intersect).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_resources: Vec<String>,
}

/// One-time token secret response.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct CreateTokenResponse {
    pub token: String,
}

/// Deployment token lifetime policy (`GET /tokens/config`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct TokenConfig {
    /// Lifetime assigned when a token create request omits `lifetime_ms`.
    pub default_token_lifetime_ms: i64,
    /// Maximum lifetime accepted for a newly minted token.
    pub max_token_lifetime_ms: i64,
}

/// One entry of the public mintable-scope catalog (`GET /auth/scopes`).
/// `name` is a canonical wire scope accepted verbatim by the token mints;
/// `description` states honestly what authority the name stands for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct ScopeCatalogEntry {
    pub name: String,
    pub description: String,
}

/// Public scope discovery response (`GET /auth/scopes`): exactly the
/// canonical mintable scope catalog, in catalog order. Mint-time aliases
/// and `resource:<uuid>` allow-list entries are never listed — only names
/// the token mints themselves accept in a `scopes` request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct ScopeCatalog {
    pub scopes: Vec<ScopeCatalogEntry>,
}

/// Session login request (`POST /auth/session`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct LoginRequest {
    pub email: String,
    pub password: String,
    /// TOTP or recovery code when MFA is enrolled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub otp: Option<String>,
}

/// Session login response; a completed token also arrives as the session
/// cookie. A pending-MFA response omits the token and sets `mfa_required`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct LoginResponse {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub session_token: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mfa_required: Option<bool>,
}

/// One-time deployment bootstrap (`POST /bootstrap`): create the initial
/// administrator.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct BootstrapRequest {
    pub email: String,
    pub username: String,
    pub password: String,
    /// Setup token required when the deployment has configured one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub setup_token: Option<String>,
}

/// Bootstrap response: the initial admin plus a usable session.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct BootstrapResponse {
    pub user: crate::users::UserView,
    pub session_token: String,
}

/// Public, non-secret state for the first-run account setup surface.
///
/// This is a read-side projection, not a second bootstrap authorization
/// decision. In particular, `setup_token_required` describes the active
/// first-run gate; `POST /bootstrap` remains the final authority for token
/// validation and atomic first-owner refusal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct SetupStatus {
    /// Whether a live, non-system user already exists.
    pub has_first_user: bool,
    /// Whether the deployment serves the first-account password form.
    pub password_enabled: bool,
    /// Whether the pending first-run bootstrap is gated on a setup token.
    pub setup_token_required: bool,
}

/// Enabled login methods (`GET /auth/methods`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct AuthMethods {
    pub password: bool,
    pub oidc: bool,
    /// GitHub relying-party sign-in (`/auth/github/*`). Servers predating
    /// the GitHub sign-in lane omit the field; `default` keeps them
    /// decodable and reads as false.
    #[serde(default)]
    pub github: bool,
    pub mfa: bool,
    pub device_flow: bool,
}

/// TOTP enrollment result. The secret is returned once at enrollment.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct MfaEnrollment {
    pub secret: String,
    pub otpauth_url: String,
    pub requires_verification: bool,
}

/// TOTP verify/enable/disable request body (`/auth/mfa/*`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct VerifyCode {
    pub code: String,
}

/// One-time recovery codes returned on enrollment/rotation.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct RecoveryCodes {
    pub recovery_codes: Vec<String>,
}

/// Registered WebAuthn passkey (`/auth/webauthn/passkeys`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct Passkey {
    pub id: String,
    pub name: String,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub last_used_at: Option<chrono::DateTime<chrono::Utc>>,
}

/// Device-flow login session (RFC 8628 style, durations in ms).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct DeviceFlow {
    pub device_code: String,
    pub user_code: String,
    pub verification_uri: String,
    pub verification_uri_complete: String,
    pub expires_in_ms: i64,
    pub interval_ms: i64,
}

fn redacted_option<T>(value: Option<&T>) -> Option<&'static str> {
    value.map(|_| "<redacted>")
}

fn redacted_slice<T>(value: &[T]) -> Vec<&'static str> {
    value.iter().map(|_| "<redacted>").collect()
}

impl fmt::Debug for CreateTokenResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreateTokenResponse")
            .field("token", &"<redacted>")
            .finish()
    }
}

impl fmt::Debug for LoginRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoginRequest")
            .field("email", &self.email)
            .field("password", &"<redacted>")
            .field("otp", &redacted_option(self.otp.as_ref()))
            .finish()
    }
}

impl fmt::Debug for LoginResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoginResponse")
            .field("session_token", &"<redacted>")
            .field("mfa_required", &self.mfa_required)
            .finish()
    }
}

impl fmt::Debug for BootstrapRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BootstrapRequest")
            .field("email", &self.email)
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .field("setup_token", &redacted_option(self.setup_token.as_ref()))
            .finish()
    }
}

impl fmt::Debug for BootstrapResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BootstrapResponse")
            .field("user", &self.user)
            .field("session_token", &"<redacted>")
            .finish()
    }
}

impl fmt::Debug for MfaEnrollment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MfaEnrollment")
            .field("secret", &"<redacted>")
            .field("otpauth_url", &"<redacted>")
            .field("requires_verification", &self.requires_verification)
            .finish()
    }
}

impl fmt::Debug for VerifyCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifyCode")
            .field("code", &"<redacted>")
            .finish()
    }
}

impl fmt::Debug for RecoveryCodes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecoveryCodes")
            .field("recovery_codes", &redacted_slice(&self.recovery_codes))
            .finish()
    }
}

impl fmt::Debug for DeviceFlow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceFlow")
            .field("device_code", &"<redacted>")
            .field("user_code", &"<redacted>")
            .field("verification_uri", &self.verification_uri)
            .field("verification_uri_complete", &"<redacted>")
            .field("expires_in_ms", &self.expires_in_ms)
            .field("interval_ms", &self.interval_ms)
            .finish()
    }
}
