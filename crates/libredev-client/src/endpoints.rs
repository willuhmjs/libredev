//! One method per spec 02 endpoint group, grouped by `impl Client` block.
//! Paths are relative to `/api/v1`; ids are `types::Id` (UUIDv7).

use crate::types;
use crate::{Client, Error, EventStream, Result};
use serde::Serialize;
use serde_json::json;
use std::collections::BTreeMap;
use types::{Build, BuildParameter, ClaimPrebuildRequest};

/// Cursor pagination sent as `limit`/`after` query parameters.
#[derive(Debug, Default, Clone, Serialize)]
pub struct Cursor {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub after: Option<String>,
}

/// List query: cursor plus the common `q` filter string.
#[derive(Debug, Default, Clone, Serialize)]
pub struct ListQuery {
    #[serde(flatten)]
    pub cursor: Cursor,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub q: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub organization_id: Option<types::Id>,
}

/// Bytes returned by a raw download such as [`Client::download_file`] or
/// [`Client::download_template_example`]: the response body plus the mimetype
/// replayed as `Content-Type` (falls back to `application/octet-stream` on an
/// absent header). The body is verbatim — never decoded as text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DownloadedFile {
    /// Response mimetype (for example `application/gzip` or `application/x-tar`).
    pub content_type: String,
    /// Exact response bytes.
    pub bytes: Vec<u8>,
}

/// Provisioner job queue filters (`GET /provisioner-jobs`). `kind`,
/// `status`, `ids`, and `tags` are multi-valued with any-of semantics:
/// exact `kind` labels (`template_version_import`, `workspace_build`,
/// `template_version_dry_run`), exact `status` labels (`pending`,
/// `running`, `succeeded`, `canceling`, `canceled`, `failed`), exact job
/// ids, and an exact tag-containment map (a job matches when its tags
/// contain every pair). `initiator` pins one initiator id,
/// `organization_id` scopes the page, and `limit`/`after` is the
/// queue-sequence keyset cursor. The server accepts repeated and
/// comma-separated values alike, so each filter travels as one
/// comma-separated query value — the identical parse. Tag names and values
/// must not themselves contain `,` or (for values) a second-delimiter
/// `=`; the server's wire grammar splits on `,` and the first `=`.
#[derive(Debug, Default, Clone, Serialize)]
pub struct ProvisionerJobsQuery {
    /// Exact kind labels; several are any-of.
    #[serde(skip_serializing_if = "Vec::is_empty", serialize_with = "join_comma")]
    pub kind: Vec<String>,
    /// Exact statuses; several are any-of.
    #[serde(skip_serializing_if = "Vec::is_empty", serialize_with = "join_comma")]
    pub status: Vec<String>,
    /// Exact job ids.
    #[serde(skip_serializing_if = "Vec::is_empty", serialize_with = "join_ids")]
    pub ids: Vec<types::Id>,
    /// Exact tag containment pairs, sent as `name=value` lists.
    #[serde(
        skip_serializing_if = "BTreeMap::is_empty",
        serialize_with = "join_tags"
    )]
    pub tags: BTreeMap<String, String>,
    /// Exact initiator id.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub initiator: Option<types::Id>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub organization_id: Option<types::Id>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<u16>,
    /// Opaque cursor from a previous `next_cursor`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub after: Option<String>,
}

/// One multi-value filter as the single comma-separated query value the
/// jobs list parses (mirrors the server's repeated-or-comma grammar).
fn join_comma<S: serde::Serializer>(
    values: &[String],
    serializer: S,
) -> std::result::Result<S::Ok, S::Error> {
    serializer.serialize_str(&values.join(","))
}

/// [`join_comma`] for UUID ids.
fn join_ids<S: serde::Serializer>(
    ids: &[types::Id],
    serializer: S,
) -> std::result::Result<S::Ok, S::Error> {
    let joined = ids
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",");
    serializer.serialize_str(&joined)
}

/// Tag map as comma-separated `name=value` pairs, in name order.
fn join_tags<S: serde::Serializer>(
    tags: &BTreeMap<String, String>,
    serializer: S,
) -> std::result::Result<S::Ok, S::Error> {
    let joined = tags
        .iter()
        .map(|(name, value)| format!("{name}={value}"))
        .collect::<Vec<_>>()
        .join(",");
    serializer.serialize_str(&joined)
}

/// `?organization=` selection accepted by every mounted user-secret route:
/// organization id or exact name. Optional only when the caller belongs to
/// exactly one active organization.
#[derive(Debug, Default, Clone, Serialize)]
pub struct VaultQuery<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub organization: Option<&'a str>,
}

/// `?organization=` selection for the available-owners discovery route:
/// organization id or exact name. When set, a name-based `{template}`
/// resolves only inside that organization. Omitted keeps the compatibility
/// behavior: an unscoped template name resolves only when exactly one
/// same-named template is visible to the caller, and an ambiguous unscoped
/// name is refused with a `400` validation naming `organization`.
#[derive(Debug, Default, Clone, Serialize)]
pub struct AvailableOwnersQuery<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub organization: Option<&'a str>,
}

/// `GET /templates` filter: the server's only query key, an organization
/// id or exact name (its `TemplateListQuery`). Unknown query keys are
/// ignored server-side, but the list is unpaginated — cursors would be
/// silently dropped, so none is offered.
#[derive(Debug, Default, Clone, Serialize)]
pub struct TemplateListQuery<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub organization: Option<&'a str>,
}

/// `GET /workspaces` filters: cursor plus exact-match `owner` username
/// (`me` selects the caller), workspace `name`, the `favorites` restriction
/// (the caller's starred workspaces only), and an optional latest-build
/// `has_external_agent` predicate. Omitting the latter preserves the
/// unfiltered list; both `Some(true)` and `Some(false)` are sent explicitly.
#[derive(Debug, Default, Clone, Serialize)]
pub struct ListWorkspacesQuery {
    #[serde(flatten)]
    pub cursor: Cursor,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub favorites: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub has_external_agent: Option<bool>,
}

/// Filters accepted by both `/users/me/tokens` and the fleet
/// `/users/{user}/tokens` listing routes. Every filter is opt-in narrowing:
/// `include_all` requires fleet read authority, `include_expired` and
/// `include_revoked` default to true when omitted, and `kind` accepts the
/// mounted `pat`, `session`, `provisioner`, or `oauth_app` wire values.
#[derive(Debug, Default, Clone, Serialize)]
pub struct FleetTokensQuery {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub include_all: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub include_expired: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub include_revoked: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
}

/// Body accepted by the user default-schedule PUT.
///
/// The sparse [`types::UpdateUserDefaultScheduleRequest`] is the preferred
/// request for merge semantics. [`types::UserDefaultSchedule`] remains
/// accepted so existing callers keep compiling; its historical serialization
/// still omits false/empty bulk fields, so callers intending to clear those
/// fields must use the sparse request instead.
pub trait DefaultSchedulePutRequest: Serialize {}
impl DefaultSchedulePutRequest for types::UserDefaultSchedule {}
impl DefaultSchedulePutRequest for types::UpdateUserDefaultScheduleRequest {}

impl Client {
    // ---- auth ----

    /// Enabled login methods (`GET /auth/methods`).
    pub async fn auth_methods(&self) -> Result<types::AuthMethods> {
        self.get("/auth/methods", None::<ListQuery>).await
    }

    /// Session login (`POST /auth/session`).
    pub async fn login(&self, request: &types::LoginRequest) -> Result<types::LoginResponse> {
        self.post("/auth/session", request).await
    }

    /// Session logout (`DELETE /auth/session`).
    pub async fn logout(&self) -> Result<()> {
        self.delete_unit("/auth/session").await
    }

    /// One-time initial-admin bootstrap (`POST /bootstrap`).
    pub async fn bootstrap(
        &self,
        request: &types::BootstrapRequest,
    ) -> Result<types::BootstrapResponse> {
        self.post("/bootstrap", request).await
    }

    /// TOTP enrollment (`POST /auth/mfa/enroll`).
    pub async fn mfa_enroll(&self) -> Result<types::MfaEnrollment> {
        self.post_empty("/auth/mfa/enroll").await
    }

    /// Verify a freshly enrolled TOTP secret (`POST /auth/mfa/verify`).
    pub async fn mfa_verify(&self, request: &types::VerifyCode) -> Result<types::RecoveryCodes> {
        self.post("/auth/mfa/verify", request).await
    }

    /// Disable MFA (`POST /auth/mfa/disable`).
    pub async fn mfa_disable(&self, request: &types::VerifyCode) -> Result<()> {
        self.post_unit("/auth/mfa/disable", request).await
    }

    /// Rotate recovery codes (`POST /auth/mfa/recovery-codes`).
    ///
    /// Unsupported: the server mints recovery codes exactly once, on
    /// `POST /auth/mfa/verify` (returned by [`Client::mfa_verify`]), and
    /// mounts no rotation route. Refused client-side; the network stays
    /// untouched.
    pub async fn mfa_rotate_recovery_codes(&self) -> Result<types::RecoveryCodes> {
        Err(Error::Unsupported {
            endpoint: "POST /auth/mfa/recovery-codes",
            reason: "recovery codes are minted once at POST /auth/mfa/verify; the server mounts no rotation route",
        })
    }

    /// List registered passkeys (`GET /auth/webauthn/passkeys`). The server's
    /// passkey view has no exact `libredev-types` DTO, so rows stay raw.
    ///
    /// Personal-read gate: the credential must carry the `read_personal`
    /// literal (or `libredev:all`); a `read`-only, `update_personal`-only,
    /// or empty PAT is refused with `403 FORBIDDEN` before any row is read.
    pub async fn list_passkeys(&self) -> Result<Vec<serde_json::Value>> {
        self.get("/auth/webauthn/passkeys", None::<ListQuery>).await
    }

    /// Begin a WebAuthn passkey **registration**
    /// (`POST /auth/webauthn/passkeys`); payload shapes stay opaque
    /// (protocol JSON). The reply is the ceremony challenge
    /// (`{"challenge": ..., "ceremony_id": ...}`); enrollment requires
    /// fresh step-up, which the server enforces with a 428 challenge
    /// envelope.
    ///
    /// The login ceremony lives at `POST /auth/passkey/{begin,finish}` and
    /// belongs to the pending-MFA login flow, not to enrollment.
    pub async fn passkey_begin(&self) -> Result<serde_json::Value> {
        self.post_empty("/auth/webauthn/passkeys").await
    }

    /// Finish a WebAuthn passkey registration
    /// (`POST /auth/webauthn/passkeys/finish`).
    ///
    /// Body: `{"ceremony_id", "credential", "nickname", "transports"}`
    /// (the nickname is required and validated server-side); the reply is
    /// the stored passkey.
    pub async fn passkey_finish(&self, finish: &serde_json::Value) -> Result<serde_json::Value> {
        self.post("/auth/webauthn/passkeys/finish", finish).await
    }

    /// Delete a passkey (`DELETE /auth/webauthn/passkeys/{id}`).
    ///
    /// Removal demands the same fresh primary proof as [`Client::mfa_enroll`]
    /// and [`Client::mfa_disable`] (the site applies the same step-up retry):
    /// a session older than the 10-minute window — and a bearer PAT, whose
    /// `amr` has no primary element — answers `428 Precondition Required`
    /// with a step-up challenge (see [`requires_step_up`]) and the row stays
    /// untouched, so wrap the call in [`with_step_up_retry`] and prove the
    /// first factor in the `prove` closure.
    ///
    /// Own key: the credential also needs the `update_personal` literal.
    /// Another account's key (recovery): the actor additionally needs the
    /// `user:manage` literal and `user`-row delete RBAC; without that
    /// authority the answer is the ordinary `NOT_FOUND`, indistinguishable
    /// from an unknown id.
    pub async fn delete_passkey(&self, id: &str) -> Result<()> {
        self.delete_unit(&format!("/auth/webauthn/passkeys/{id}"))
            .await
    }

    /// Owner recovery: clear a user's MFA factors
    /// (`DELETE /auth/mfa/factors/{user_id}`); step-up freshness is enforced
    /// server-side with a 428 challenge (see [`requires_step_up`] and
    /// [`with_step_up_retry`], the same contract as [`Client::delete_passkey`]).
    pub async fn admin_reset_mfa_factors(
        &self,
        user_id: &str,
        include_passkeys: bool,
    ) -> Result<serde_json::Value> {
        let path = format!("/auth/mfa/factors/{user_id}?include_passkeys={include_passkeys}");
        self.json(
            reqwest::Method::DELETE,
            path,
            None::<serde_json::Value>,
            None,
        )
        .await
    }
}

/// True when `error` is the server's `428 Precondition Required` step-up
/// challenge: the factor-lifecycle routes ([`Client::mfa_enroll`],
/// [`Client::mfa_disable`], [`Client::passkey_begin`],
/// [`Client::passkey_finish`], [`Client::delete_passkey`], and
/// [`Client::admin_reset_mfa_factors`]) answer it when the session
/// carries no primary proof (`pwd`, `otp`, `webauthn`, or an OIDC login)
/// younger than the 10-minute window. The envelope's `challenge` object
/// (`reason`, `methods`, `max_age_secs`) rides on the raw 428 body on the
/// wire; the typed [`crate::types::ApiError`] envelope keeps the message
/// and `PRECONDITION_REQUIRED` decodes to
/// [`crate::types::ErrorCode::Unknown`] until the shared taxonomy lands,
/// so the status is the stable detector.
#[must_use]
pub fn requires_step_up(error: &Error) -> bool {
    matches!(error, Error::Api { status: 428, .. })
}

/// Run `action`; when it answers the `428` step-up challenge, run
/// `prove` exactly once — anything that mints a session with a fresh
/// first factor (a re-`login`, a passkey assertion, a pending-MFA
/// completion) — then replay `action` once. This mirrors the site's
/// `withStepUpRetry`: passkey deletion steps up exactly like enrollment
/// and TOTP disable, and a refused proof always leaves the server
/// untouched (the gate runs before any store mutation), so the single
/// replay is safe. Any second failure, step-up or otherwise, is
/// returned to the caller; there is no looping.
///
/// ```no_run
/// # async fn demo(client: &libredev_client::Client, request: &libredev_client::types::LoginRequest) -> libredev_client::Result<()> {
/// use libredev_client::endpoints::with_step_up_retry;
/// with_step_up_retry(
///     || client.delete_passkey("018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a55"),
///     || async { client.login(request).await.map(|_| ()) },
/// )
/// .await
/// # }
/// ```
pub async fn with_step_up_retry<T, A, AF, P, PF>(action: A, prove: P) -> Result<T>
where
    A: Fn() -> AF,
    AF: std::future::Future<Output = Result<T>>,
    P: FnOnce() -> PF,
    PF: std::future::Future<Output = Result<()>>,
{
    match action().await {
        Err(error) if requires_step_up(&error) => {
            prove().await?;
            action().await
        }
        other => other,
    }
}

impl Client {
    // ---- tokens ----

    /// Tokens owned by the caller (`GET /users/me/tokens`). This compatibility
    /// method keeps the original unfiltered signature; use
    /// [`Client::list_tokens_with_query`] for the mounted filters.
    pub async fn list_tokens(&self) -> Result<Vec<types::AuthToken>> {
        self.get("/users/me/tokens", None::<ListQuery>).await
    }

    /// List the caller's tokens with the mounted fleet filters
    /// (`GET /users/me/tokens`). The server applies the same expiration,
    /// revocation, and kind rules as the user-addressed fleet route.
    pub async fn list_tokens_with_query(
        &self,
        query: &FleetTokensQuery,
    ) -> Result<Vec<types::AuthToken>> {
        self.get("/users/me/tokens", Some(query)).await
    }

    /// List one user's tokens (`GET /users/{user}/tokens`). `user` accepts
    /// `me`, a user id, or an exact username. Cross-user and `include_all`
    /// reads still require the server's fleet RBAC; omitted filters retain the
    /// server's default personal-credential listing.
    pub async fn list_user_tokens(
        &self,
        user: &str,
        query: &FleetTokensQuery,
    ) -> Result<Vec<types::AuthToken>> {
        self.get(&format!("/users/{user}/tokens"), Some(query))
            .await
    }

    /// Alias for [`Client::list_user_tokens`] using the fleet terminology.
    pub async fn fleet_tokens(
        &self,
        user: &str,
        query: &FleetTokensQuery,
    ) -> Result<Vec<types::AuthToken>> {
        self.list_user_tokens(user, query).await
    }

    /// Alias for [`Client::list_user_tokens`].
    pub async fn list_fleet_tokens(
        &self,
        user: &str,
        query: &FleetTokensQuery,
    ) -> Result<Vec<types::AuthToken>> {
        self.list_user_tokens(user, query).await
    }

    /// Create a token; the secret is returned once (`POST /users/me/tokens`).
    pub async fn create_token(
        &self,
        request: &types::CreateTokenRequest,
    ) -> Result<types::CreateTokenResponse> {
        self.post("/users/me/tokens", request).await
    }

    /// Create a PAT for one user (`POST /users/{user}/tokens`). The same
    /// `CreateTokenRequest` and PAT ceilings apply as for self-service: scopes
    /// and resource allow-lists are inherited/intersected with the calling
    /// credential, lifetime is bounded by both the deployment maximum and the
    /// parent credential, and fleet create RBAC is still required. The returned
    /// [`types::CreateTokenResponse`] is the one-time secret; its `Debug`
    /// implementation redacts the token and list/create responses never carry
    /// it.
    pub async fn create_fleet_token(
        &self,
        user: &str,
        request: &types::CreateTokenRequest,
    ) -> Result<types::CreateTokenResponse> {
        self.post(&format!("/users/{user}/tokens"), request)
            .await
    }

    /// Alias for [`Client::create_fleet_token`].
    pub async fn create_user_token(
        &self,
        user: &str,
        request: &types::CreateTokenRequest,
    ) -> Result<types::CreateTokenResponse> {
        self.create_fleet_token(user, request).await
    }

    /// Inspect one token (`GET /tokens/{id}`).
    pub async fn token(&self, id: &str) -> Result<types::AuthToken> {
        self.get(&format!("/tokens/{id}"), None::<ListQuery>).await
    }

    /// Revoke a token (`DELETE /tokens/{id}`).
    pub async fn delete_token(&self, id: &str) -> Result<()> {
        self.delete_unit(&format!("/tokens/{id}")).await
    }

    /// Revoke one of a user's tokens (`DELETE /users/{user}/tokens/{token}`).
    /// The token id is the server's base62 routing id, not a UUID. Fleet delete
    /// RBAC and the calling credential's scope/resource ceilings remain
    /// server-side checks; an already-revoked row is an idempotent 204.
    pub async fn delete_fleet_token(&self, user: &str, token: &str) -> Result<()> {
        self.delete_unit(format!("/users/{user}/tokens/{token}"))
            .await
    }

    /// Alias for [`Client::delete_fleet_token`].
    pub async fn delete_user_token(&self, user: &str, token: &str) -> Result<()> {
        self.delete_fleet_token(user, token).await
    }

    /// Revoke every active token for a user (`DELETE /users/{user}/tokens`).
    /// This is the audited offboarding sweep, distinct from deleting one row;
    /// it requires fleet delete authority and never returns token material.
    pub async fn delete_all_fleet_tokens(&self, user: &str) -> Result<()> {
        self.delete_unit(format!("/users/{user}/tokens")).await
    }

    /// Alias for [`Client::delete_all_fleet_tokens`].
    pub async fn delete_all_user_tokens(&self, user: &str) -> Result<()> {
        self.delete_all_fleet_tokens(user).await
    }

    /// Expire a token at end of current use (`POST /tokens/{id}/expire`).
    pub async fn expire_token(&self, id: &str) -> Result<()> {
        self.post_empty_unit(&format!("/tokens/{id}/expire")).await
    }

    /// Token lifetime policy (`GET /tokens/config`). The response contains
    /// both the default used by token creation and the maximum accepted by
    /// the deployment. The historical `/token-policy` path is not mounted.
    pub async fn token_config(&self) -> Result<types::TokenConfig> {
        self.get("/tokens/config", None::<ListQuery>).await
    }

    /// Backwards-compatible name for [`Client::token_config`].
    pub async fn token_policy(&self) -> Result<types::TokenConfig> {
        self.token_config().await
    }

    /// Mintable scope catalog (`GET /auth/scopes`). Public read-only
    /// discovery: the response lists exactly the canonical scope names the
    /// token mints accept, each with an honest description. Mint-time
    /// aliases and `resource:<uuid>` allow-list entries are excluded; the
    /// server's mint validation remains the authority on what is accepted.
    pub async fn scope_catalog(&self) -> Result<types::ScopeCatalog> {
        self.get("/auth/scopes", None::<ListQuery>).await
    }

    /// Update token lifetime policy (`PUT /tokens/config`).
    ///
    /// Unsupported: the server mounts only the read route. Token lifetimes
    /// come from deployment configuration at mint and validation time; no
    /// write route is part of the current contract.
    pub async fn set_token_policy(
        &self,
        _policy: &types::TokenConfig,
    ) -> Result<types::TokenConfig> {
        Err(Error::Unsupported {
            endpoint: "PUT /tokens/config",
            reason: "the server mounts only GET /tokens/config; token lifetimes come from deployment configuration",
        })
    }

    // ---- users ----

    /// List/search users (`GET /users`).
    pub async fn users(&self, query: &ListQuery) -> Result<types::Page<types::User>> {
        self.get("/users", Some(query)).await
    }

    /// Create a user (`POST /users`).
    pub async fn create_user(&self, request: &types::CreateUserRequest) -> Result<types::User> {
        self.post("/users", request).await
    }

    /// Fetch a user (`GET /users/{id}`).
    pub async fn user(&self, id: types::Id) -> Result<types::User> {
        self.get(&format!("/users/{id}"), None::<ListQuery>).await
    }

    /// Update a user (`PATCH /users/{id}`).
    pub async fn update_user(
        &self,
        id: types::Id,
        request: &types::UpdateUserRequest,
    ) -> Result<types::User> {
        self.patch(&format!("/users/{id}"), request).await
    }

    /// Delete a user (`DELETE /users/{id}`).
    pub async fn delete_user(&self, id: types::Id) -> Result<()> {
        self.delete_unit(&format!("/users/{id}")).await
    }

    /// Activate or suspend a user (`PUT /users/{id}/status/activate` /
    /// `PUT /users/{id}/status/suspend`).
    ///
    /// The server exposes the status transitions as dedicated verbs; a
    /// `POST /users/{id}/status` mutation does not exist.
    /// [`types::UserStatus::Dormant`] has no verb: dormancy is derived
    /// server-side from workspace activity, so requesting it fails with
    /// [`Error::Unsupported`] without a network call.
    pub async fn set_user_status(
        &self,
        id: types::Id,
        status: types::UserStatus,
    ) -> Result<types::User> {
        let verb = match status {
            types::UserStatus::Active => "activate",
            types::UserStatus::Suspended => "suspend",
            types::UserStatus::Dormant => {
                return Err(Error::Unsupported {
                    endpoint: "PUT /users/{id}/status/dormant",
                    reason: "dormancy is derived server-side; the contract only exposes the activate and suspend verbs",
                });
            }
            types::UserStatus::Unknown => {
                return Err(Error::Unsupported {
                    endpoint: "PUT /users/{id}/status/unknown",
                    reason: "unknown statuses have no server transition; the contract only exposes the activate and suspend verbs",
                });
            }
        };
        self.json(
            reqwest::Method::PUT,
            format!("/users/{id}/status/{verb}"),
            None::<serde_json::Value>,
            None,
        )
        .await
    }

    /// Caller's own record (`GET /users/me`).
    pub async fn me(&self) -> Result<types::User> {
        self.get("/users/me", None::<ListQuery>).await
    }

    // ---- organizations, members, groups, quotas ----

    /// Decode the list wire shapes this server actually mounts: a bare JSON
    /// array, or a `{key: [...]}` envelope.
    fn decode_list<T: serde::de::DeserializeOwned>(
        body: serde_json::Value,
        key: Option<&'static str>,
    ) -> Result<Vec<T>> {
        let value = match key {
            Some(key) => body.get(key).cloned().unwrap_or(serde_json::Value::Null),
            None => body,
        };
        serde_json::from_value(value).map_err(Error::Decode)
    }

    /// List organizations (`GET /organizations`). The server answers the
    /// `{organizations: [...]}` envelope, not a cursor page.
    pub async fn organizations(&self) -> Result<Vec<types::Organization>> {
        let body: serde_json::Value = self.get("/organizations", None::<ListQuery>).await?;
        Self::decode_list(body, Some("organizations"))
    }

    /// Create an organization (`POST /organizations`).
    pub async fn create_organization(
        &self,
        request: &types::CreateOrganizationRequest,
    ) -> Result<types::Organization> {
        self.post("/organizations", request).await
    }

    /// Fetch an organization (`GET /organizations/{id}`).
    pub async fn organization(&self, id: types::Id) -> Result<types::Organization> {
        self.get(&format!("/organizations/{id}"), None::<ListQuery>)
            .await
    }

    /// Update an organization (`PATCH /organizations/{id}`).
    pub async fn update_organization(
        &self,
        id: types::Id,
        request: &types::UpdateOrganizationRequest,
    ) -> Result<types::Organization> {
        self.patch(&format!("/organizations/{id}"), request).await
    }

    /// Replace the organization roles automatically assigned to new members
    /// (`PATCH /organizations/{id}` with only `default_member_roles`). Pass an
    /// empty slice to clear the set; unknown, duplicate, or non-organization
    /// role names are rejected by the server's organization/delegation gates.
    pub async fn update_organization_default_member_roles(
        &self,
        id: types::Id,
        roles: &[String],
    ) -> Result<types::Organization> {
        self.update_organization(
            id,
            &types::UpdateOrganizationRequest {
                default_member_roles: Some(roles.to_vec()),
                ..types::UpdateOrganizationRequest::default()
            },
        )
        .await
    }

    /// Delete an organization (`DELETE /organizations/{id}`).
    pub async fn delete_organization(&self, id: types::Id) -> Result<()> {
        self.delete_unit(&format!("/organizations/{id}")).await
    }

    /// Members of an organization (`GET /organizations/{id}/members`). The
    /// server answers the `{members: [...]}` envelope unpaginated; rows
    /// embed the full user payload.
    pub async fn organization_members(
        &self,
        id: types::Id,
    ) -> Result<Vec<types::OrganizationMember>> {
        let body: serde_json::Value = self
            .get(&format!("/organizations/{id}/members"), None::<ListQuery>)
            .await?;
        Self::decode_list(body, Some("members"))
    }

    /// Fetch one organization member (`GET
    /// /organizations/{organization}/members/{user}`). Both path segments
    /// accept ids or names; the server resolves them and returns the same
    /// typed joined-at, organization-role, and full-user projection as the
    /// collection while enforcing organization and concrete member reads.
    pub async fn organization_member(
        &self,
        organization: &str,
        user: &str,
    ) -> Result<types::OrganizationMember> {
        self.get(
            &format!("/organizations/{organization}/members/{user}"),
            None::<ListQuery>,
        )
        .await
    }

    /// Add a member (`POST /organizations/{id}/members`). The 201 body is
    /// `{user: ...}` with the member's full payload.
    pub async fn add_organization_member(
        &self,
        id: types::Id,
        request: &types::AddOrganizationMember,
    ) -> Result<types::User> {
        let body: serde_json::Value = self
            .post(&format!("/organizations/{id}/members"), request)
            .await?;
        serde_json::from_value(body.get("user").cloned().unwrap_or(serde_json::Value::Null))
            .map_err(Error::Decode)
    }

    /// Remove a member (`DELETE /organizations/{id}/members/{user_id}`).
    pub async fn remove_organization_member(
        &self,
        id: types::Id,
        user_id: types::Id,
    ) -> Result<()> {
        self.delete_unit(&format!("/organizations/{id}/members/{user_id}"))
            .await
    }

    /// Replace one member's complete organization-scoped role set
    /// (`PUT /organizations/{organization}/members/{user}/roles`). `organization`
    /// and `user` accept ids or exact names. Adding roles requires `assign`,
    /// removing them requires `unassign`, and newly added custom roles must be
    /// delegable by the caller; the server performs all of those checks and
    /// returns the typed replacement receipt.
    pub async fn replace_organization_member_roles(
        &self,
        organization: &str,
        user: &str,
        request: &types::UpdateMemberRolesRequest,
    ) -> Result<types::UpdateMemberRolesResponse> {
        self.put(
            &format!("/organizations/{organization}/members/{user}/roles"),
            request,
        )
        .await
    }

    /// Alias for [`Client::replace_organization_member_roles`].
    pub async fn update_organization_member_roles(
        &self,
        organization: &str,
        user: &str,
        request: &types::UpdateMemberRolesRequest,
    ) -> Result<types::UpdateMemberRolesResponse> {
        self.replace_organization_member_roles(organization, user, request)
            .await
    }

    /// List built-in and custom roles plus the organization permission
    /// vocabulary (`GET /organizations/{organization}/members/roles`).
    /// `organization` accepts an id or exact name.
    pub async fn organization_roles(
        &self,
        organization: &str,
    ) -> Result<types::OrganizationRoleCatalog> {
        self.get(
            &format!("/organizations/{organization}/members/roles"),
            None::<ListQuery>,
        )
        .await
    }

    /// Fetch one built-in or custom organization role
    /// (`GET /organizations/{organization}/members/roles/{role}`).
    pub async fn organization_role(
        &self,
        organization: &str,
        role: &str,
    ) -> Result<types::OrganizationRoleResponse> {
        self.get(
            &format!("/organizations/{organization}/members/roles/{role}"),
            None::<ListQuery>,
        )
        .await
    }

    /// Create a custom organization role. The server requires `user:manage`
    /// and verifies that the caller can delegate every requested grant.
    pub async fn create_organization_role(
        &self,
        organization: &str,
        request: &types::CreateOrganizationRoleRequest,
    ) -> Result<types::OrganizationRoleResponse> {
        self.post(
            &format!("/organizations/{organization}/members/roles"),
            request,
        )
        .await
    }

    /// Replace a custom role's display name and grants
    /// (`PUT /organizations/{organization}/members/roles`). `request.name`
    /// selects the row; renaming is deliberately not part of this operation.
    pub async fn update_organization_role(
        &self,
        organization: &str,
        request: &types::UpdateOrganizationRoleRequest,
    ) -> Result<types::OrganizationRoleResponse> {
        self.put(
            &format!("/organizations/{organization}/members/roles"),
            request,
        )
        .await
    }

    /// Delete a custom organization role (`DELETE
    /// /organizations/{organization}/members/roles/{role}`). Built-in roles
    /// are refused by the server.
    pub async fn delete_organization_role(&self, organization: &str, role: &str) -> Result<()> {
        self.delete_unit(&format!(
            "/organizations/{organization}/members/roles/{role}"
        ))
        .await
    }

    /// Groups in an organization (`GET /organizations/{id}/groups`). The
    /// server answers the `{groups: [...]}` envelope unpaginated.
    pub async fn groups(&self, organization_id: types::Id) -> Result<Vec<types::Group>> {
        let body: serde_json::Value = self
            .get(
                &format!("/organizations/{organization_id}/groups"),
                None::<ListQuery>,
            )
            .await?;
        Self::decode_list(body, Some("groups"))
    }

    /// Create a group (`POST /organizations/{id}/groups`).
    pub async fn create_group(
        &self,
        organization_id: types::Id,
        request: &types::CreateGroupRequest,
    ) -> Result<types::Group> {
        self.post(&format!("/organizations/{organization_id}/groups"), request)
            .await
    }

    /// Fetch a group (`GET /groups/{id}`).
    pub async fn group(&self, id: types::Id) -> Result<types::Group> {
        self.get(&format!("/groups/{id}"), None::<ListQuery>).await
    }

    /// Update a group (`PATCH /groups/{id}`).
    pub async fn update_group(
        &self,
        id: types::Id,
        request: &types::UpdateGroupRequest,
    ) -> Result<types::Group> {
        self.patch(&format!("/groups/{id}"), request).await
    }

    /// Delete a group (`DELETE /groups/{id}`).
    pub async fn delete_group(&self, id: types::Id) -> Result<()> {
        self.delete_unit(&format!("/groups/{id}")).await
    }

    /// Replace group membership (`PUT /groups/{id}/members`); the reply
    /// carries the resulting member set as `{users: [...]}`.
    pub async fn set_group_members(
        &self,
        id: types::Id,
        request: &types::GroupMembersRequest,
    ) -> Result<Vec<types::User>> {
        let body: serde_json::Value = self.put(&format!("/groups/{id}/members"), request).await?;
        Self::decode_list(body, Some("users"))
    }

    /// Members of one group (`GET /groups/{id}/members`), answered as the
    /// `{users: [...]}` envelope with full user payloads.
    pub async fn group_members(&self, id: types::Id) -> Result<Vec<types::User>> {
        let body: serde_json::Value = self
            .get(&format!("/groups/{id}/members"), None::<ListQuery>)
            .await?;
        Self::decode_list(body, Some("users"))
    }

    /// Quota policies for an organization (`GET /organizations/{id}/quotas`).
    /// Credit fields are generic credits/day; `*_ms` fields are deprecated.
    pub async fn quota_policies(
        &self,
        organization_id: types::Id,
    ) -> Result<Vec<types::QuotaPolicy>> {
        self.get(
            &format!("/organizations/{organization_id}/quotas"),
            None::<ListQuery>,
        )
        .await
    }

    /// Upsert one unit family's explicit per-user quota policy
    /// (`PUT /organizations/{id}/quotas`).
    pub async fn put_quota_policy(
        &self,
        organization_id: types::Id,
        request: &types::UpdateQuotaPolicy,
    ) -> Result<types::QuotaPolicy> {
        self.put(&format!("/organizations/{organization_id}/quotas"), request)
            .await
    }

    /// One user's effective generic-credit quota state in an organization
    /// (`GET /users/{user}/quota?organization_id=`).
    pub async fn user_quota(
        &self,
        user: types::Id,
        organization_id: types::Id,
    ) -> Result<types::QuotaPolicy> {
        let query = ListQuery {
            organization_id: Some(organization_id),
            ..ListQuery::default()
        };
        self.get(&format!("/users/{user}/quota"), Some(&query))
            .await
    }

    /// Latest-build per-workspace credit quota state for a user in an organization
    /// (`GET /users/{user}/workspace-quota?organization_id=`).
    pub async fn user_workspace_quota(
        &self,
        user: types::Id,
        organization_id: types::Id,
    ) -> Result<Vec<types::WorkspaceQuota>> {
        let query = ListQuery {
            organization_id: Some(organization_id),
            ..ListQuery::default()
        };
        self.get(&format!("/users/{user}/workspace-quota"), Some(&query))
            .await
    }

    // ---- templates ----

    /// List templates (`GET /templates`). The server answers the
    /// unpaginated `{items, total}` envelope (a `TemplateList`, never a
    /// cursor page or bare array) with every template the caller may read.
    /// `organization` accepts an organization id or exact name; omitting
    /// it lists across all of the caller's member organizations (all
    /// organizations for deployment admins).
    pub async fn templates(&self, organization: Option<&str>) -> Result<types::TemplateList> {
        let query = organization.map(|organization| TemplateListQuery {
            organization: Some(organization),
        });
        self.get("/templates", query).await
    }

    /// Create a template (`POST /templates`). The mounted handler parses a
    /// strict body keyed by `organization_name` (not id); `201` returns the
    /// created row with `active_version_id: null` until a version is
    /// promoted. `default_ttl_ms` reaches the wire only when set; the
    /// server lane adding optional TTL support accepts it, and deployments
    /// without it reject unknown keys, so leave it unset until that lands.
    pub async fn create_template(
        &self,
        request: &types::CreateTemplateRequest,
    ) -> Result<types::Template> {
        self.post("/templates", request).await
    }

    /// Fetch a template (`GET /templates/{id}`): the row, verbatim —
    /// `created_by` is a user UUID string and `deprecated_reason` is the
    /// deprecation fact (empty while current).
    pub async fn template(&self, id: types::Id) -> Result<types::Template> {
        self.get(&format!("/templates/{id}"), None::<ListQuery>)
            .await
    }

    /// Update a template (`PATCH /templates/{id}`). The mounted handler
    /// deserializes this very merge document and applies the supported
    /// subset; it answers the updated row. `default_ttl_ms` is applied
    /// (negative values answer a validation error naming the field) on
    /// current deployments and rejected as an unsupported field on
    /// deployments predating the TTL lane; `require_active_version` is
    /// still rejected when provided. Both keys serialize only when set.
    pub async fn update_template(
        &self,
        id: types::Id,
        request: &types::UpdateTemplateRequest,
    ) -> Result<types::Template> {
        self.patch(&format!("/templates/{id}"), request).await
    }

    /// Delete a template (`DELETE /templates/{id}`).
    pub async fn delete_template(&self, id: types::Id) -> Result<()> {
        self.delete_unit(&format!("/templates/{id}")).await
    }

    /// Delete a template, optionally forcing past the live-workspace guard
    /// (`DELETE /templates/{id}?force=true`). Without `force` the server
    /// answers 409 listing the consuming workspaces; workspaces themselves
    /// survive a forced delete.
    pub async fn delete_template_with_force(&self, id: types::Id, force: bool) -> Result<()> {
        let path = if force {
            format!("/templates/{id}?force=true")
        } else {
            format!("/templates/{id}")
        };
        self.delete_unit(path).await
    }

    /// Upload a template source archive (`POST /files`, multipart field
    /// `file`, 64 MiB body limit). The server stores bytes
    /// content-addressed: a first insert answers `201 Created` and an
    /// identical byte re-upload answers `200 OK` with the existing id/hash
    /// — both decode to the same [`types::TemplateFileUpload`] receipt,
    /// whose id feeds [`types::CreateTemplateVersionRequest::file_id`].
    /// `content_type` is the mimetype stored on the row (replayed by
    /// [`Client::download_file`]); CR and LF bytes are stripped from it
    /// rather than corrupting the form, and an empty type omits the part
    /// header so the server applies its `application/octet-stream` default.
    /// An empty upload answers a `file`-field validation error.
    pub async fn upload_template_file(
        &self,
        content_type: &str,
        data: impl Into<Vec<u8>>,
    ) -> Result<types::TemplateFileUpload> {
        let data = data.into();
        let mimetype: String = content_type
            .chars()
            .filter(|c| *c != '\r' && *c != '\n')
            .collect();
        let mut body = Vec::with_capacity(data.len() + 192);
        body.extend_from_slice(
            b"--libredev-file-upload\r\nContent-Disposition: form-data; \
              name=\"file\"; filename=\"template.tar\"\r\n",
        );
        if !mimetype.is_empty() {
            body.extend_from_slice(format!("Content-Type: {mimetype}\r\n").as_bytes());
        }
        body.extend_from_slice(b"\r\n");
        body.extend_from_slice(&data);
        body.extend_from_slice(b"\r\n--libredev-file-upload--\r\n");
        let response = self
            .post_raw(
                "/files",
                "multipart/form-data; boundary=libredev-file-upload",
                body,
            )
            .await?;
        Ok(response.json::<types::TemplateFileUpload>().await?)
    }

    /// Download the original uploaded bytes (`GET /files/{file_id}`).
    /// Authorization precedes any byte load: the token needs the `read`
    /// scope, and the caller must be the file's creator or hold update
    /// access to a live template using it — every other case, unknown id
    /// included, answers the same `404 NOT_FOUND`. The reply is the raw
    /// upload (never a JSON body): exact bytes plus the stored mimetype.
    /// `?format=` conversion is not implemented server-side (any non-empty
    /// value is a 400), so no format parameter is offered.
    pub async fn download_file(&self, id: types::Id) -> Result<DownloadedFile> {
        let (bytes, content_type) = self
            .get_bytes(&format!("/files/{id}"), None::<ListQuery>)
            .await?;
        Ok(DownloadedFile {
            content_type: content_type.unwrap_or_else(|| "application/octet-stream".to_owned()),
            bytes,
        })
    }

    /// Archive or unarchive one version
    /// (`PATCH /templates/{template_id}/versions/{version_id}`). The strict
    /// body mutates the archive flag alone; the reply is the updated
    /// version record. Archiving the active version answers 409.
    pub async fn set_template_version_archived(
        &self,
        template_id: types::Id,
        version_id: types::Id,
        archived: bool,
    ) -> Result<types::TemplateVersion> {
        self.patch(
            &format!("/templates/{template_id}/versions/{version_id}"),
            &serde_json::json!({ "archived": archived }),
        )
        .await
    }

    /// Versions of a template (`GET /templates/{template_id}/versions`).
    /// The server answers the unpaginated `{items, total}` envelope
    /// (a [`types::TemplateVersionList`], newest first); a template
    /// without versions is the empty envelope, and there is no cursor.
    pub async fn template_versions(
        &self,
        template_id: types::Id,
    ) -> Result<types::TemplateVersionList> {
        self.get(
            &format!("/templates/{template_id}/versions"),
            None::<ListQuery>,
        )
        .await
    }

    /// Create a version, starting its import job
    /// (`POST /templates/{template_id}/versions`). The strict body takes
    /// exactly one of `file_id` (an uploaded file row) or `example_id`
    /// (an embedded starter); `201` returns the new version record with
    /// `job_status` tracking the import (`pending` until it succeeds).
    pub async fn create_template_version(
        &self,
        template_id: types::Id,
        request: &types::CreateTemplateVersionRequest,
    ) -> Result<types::TemplateVersion> {
        self.post(&format!("/templates/{template_id}/versions"), request)
            .await
    }

    /// Fetch a version by id alone (`GET /versions/{id}`): the version
    /// record verbatim (`job_status`, `workspace_count`, nullable
    /// `source_file_id`).
    pub async fn template_version(&self, id: types::Id) -> Result<types::TemplateVersion> {
        self.get(&format!("/versions/{id}"), None::<ListQuery>)
            .await
    }

    /// Fetch a version through its owning template
    /// (`GET /templates/{template_id}/versions/{version_id}`). Same record
    /// as [`Client::template_version`], scoped through the template tree.
    pub async fn template_version_on_template(
        &self,
        template_id: types::Id,
        version_id: types::Id,
    ) -> Result<types::TemplateVersion> {
        self.get(
            &format!("/templates/{template_id}/versions/{version_id}"),
            None::<ListQuery>,
        )
        .await
    }

    /// Promote a version to active
    /// (`PUT /templates/{template_id}/versions/active`). The reply is the
    /// updated TEMPLATE record (the promotion's observable effect is its
    /// `active_version_id`); only a succeeded, unarchived version of this
    /// template activates — otherwise 409.
    pub async fn activate_template_version(
        &self,
        template_id: types::Id,
        version_id: types::Id,
    ) -> Result<types::Template> {
        self.json(
            reqwest::Method::PUT,
            format!("/templates/{template_id}/versions/active"),
            None::<serde_json::Value>,
            Some(json!({ "version_id": version_id.to_string() })),
        )
        .await
    }

    /// Patch a version (`PATCH /versions/{id}`).
    ///
    /// Unsupported: version writes are mounted on the owning template
    /// tree only, and the only mutable field there is the archive flag
    /// (the nested `PATCH` body rejects every other key). Use
    /// [`Client::set_template_version_archived`]; activation moves through
    /// the template's active-version promotion. The flat `PATCH` path
    /// never existed on the server, so this fails client-side without a
    /// network call.
    pub async fn update_template_version(
        &self,
        _id: types::Id,
        _patch: &serde_json::Value,
    ) -> Result<types::TemplateVersion> {
        Err(Error::Unsupported {
            endpoint: "PATCH /versions/{id}",
            reason: "version writes live only at PATCH /templates/{template_id}/versions/{version_id} and accept the archive flag alone; use set_template_version_archived",
        })
    }

    /// Rich parameter schema of a version
    /// (`GET /templates/{template_id}/versions/{version_id}/parameters`):
    /// each `libredev_parameter` declaration as `{name, schema}` (JSON
    /// Schema with `x-libredev` decorations, display order; `default`
    /// stripped from sensitive parameters). The flat
    /// `GET /versions/{id}/parameters` path is NOT mounted; parameters are
    /// only served through the owning template tree.
    pub async fn template_version_parameters(
        &self,
        template_id: types::Id,
        version_id: types::Id,
    ) -> Result<Vec<types::TemplateVersionParameter>> {
        self.get(
            &format!("/templates/{template_id}/versions/{version_id}/parameters"),
            None::<ListQuery>,
        )
        .await
    }

    /// Classic variables of a version
    /// (`GET /templates/{template_id}/versions/{version_id}/variables`):
    /// the management view over the rows exchanged with the import job, as
    /// [`types::TemplateVariable`] — sensitive rows arrive pre-redacted by
    /// the server (`*redacted*`), with `has_value` distinguishing a hidden
    /// value from an empty one. Management access is required, and a
    /// version whose import has not finished (not `succeeded`/`failed`/
    /// `canceled`) answers 409; there is no flat `/versions/{id}/variables`
    /// path.
    pub async fn template_version_variables(
        &self,
        template_id: types::Id,
        version_id: types::Id,
    ) -> Result<Vec<types::TemplateVariable>> {
        self.get(
            &format!("/templates/{template_id}/versions/{version_id}/variables"),
            None::<ListQuery>,
        )
        .await
    }

    /// Retained source files of a version
    /// (`GET /templates/{template_id}/versions/{version_id}/source`): the
    /// version's content-addressed archive replayed as `{version_id,
    /// source_file_id, files:[{path, content}]}` — every file UTF-8 text
    /// (non-text files, duplicate paths, or a corrupt archive answer 409
    /// rather than a binary payload). Management access is required and a
    /// legacy version row without a stored source answers 404. The flat
    /// `/versions/{id}/source` path is not mounted.
    pub async fn template_version_source(
        &self,
        template_id: types::Id,
        version_id: types::Id,
    ) -> Result<types::TemplateVersionSource> {
        self.get(
            &format!("/templates/{template_id}/versions/{version_id}/source"),
            None::<ListQuery>,
        )
        .await
    }

    /// Declared import resources of a version
    /// (`GET /versions/{version_id}/resources`): the resources the import
    /// declared — not a workspace's live build rows — with sensitive
    /// declarations masked by the server projection. Template `read`
    /// authorization plus the `read` token scope; a token-scope denial
    /// answers 403. An import that declared none is the empty list.
    pub async fn template_version_resources(
        &self,
        version_id: types::Id,
    ) -> Result<Vec<types::Resource>> {
        self.get(
            &format!("/versions/{version_id}/resources"),
            None::<ListQuery>,
        )
        .await
    }

    /// Nested form of [`Client::template_version_resources`]
    /// (`GET /templates/{template_id}/versions/{version_id}/resources`):
    /// identical rows, but the template id is checked against the version's
    /// owning template before any payload is read, so a mismatch (or a
    /// non-UUID path segment) answers 404.
    pub async fn template_version_resources_on_template(
        &self,
        template_id: types::Id,
        version_id: types::Id,
    ) -> Result<Vec<types::Resource>> {
        self.get(
            &format!("/templates/{template_id}/versions/{version_id}/resources"),
            None::<ListQuery>,
        )
        .await
    }

    /// Cancel an in-flight import (`POST /versions/{id}/cancel`).
    pub async fn cancel_template_version(&self, id: types::Id) -> Result<()> {
        self.post_empty_unit(&format!("/versions/{id}/cancel"))
            .await
    }

    /// One non-following template-import log page.
    pub async fn template_version_logs(
        &self,
        id: types::Id,
        after: i64,
    ) -> Result<Vec<types::JobLog>> {
        self.get(
            &format!("/versions/{id}/logs"),
            Some(json!({ "follow": false, "after": after })),
        )
        .await
    }

    /// Follow template-import logs with an optional numeric resume cursor.
    pub async fn watch_template_version_logs(
        &self,
        id: types::Id,
        after: Option<i64>,
    ) -> Result<EventStream> {
        let cursor = after.map(|value| value.to_string());
        self.sse(&format!("/versions/{id}/logs"), cursor.as_deref())
            .await
    }

    /// Start a plan/graph-only dry run (`POST /versions/{version_id}/dry-run`).
    /// The strict request accepts rich overrides and a map of classic variable
    /// values. The `201` reply is the mounted [`types::TemplateDryRunJob`]
    /// control projection, not Coder's full `ProvisionerJob`.
    pub async fn create_template_dry_run(
        &self,
        version_id: types::Id,
        request: &types::CreateTemplateVersionDryRunRequest,
    ) -> Result<types::TemplateDryRunJob> {
        self.post(&format!("/versions/{version_id}/dry-run"), request)
            .await
    }

    /// Fetch one dry-run job (`GET /versions/{version_id}/dry-run/{job_id}`).
    /// Only the flat route is mounted; there is no nested template form.
    pub async fn template_dry_run(
        &self,
        version_id: types::Id,
        job_id: types::Id,
    ) -> Result<types::TemplateDryRunJob> {
        self.get(
            &format!("/versions/{version_id}/dry-run/{job_id}"),
            None::<ListQuery>,
        )
        .await
    }

    /// One non-following dry-run log page
    /// (`GET /versions/{version_id}/dry-run/{job_id}/logs?follow=false&after=`).
    pub async fn template_dry_run_logs(
        &self,
        version_id: types::Id,
        job_id: types::Id,
        after: i64,
    ) -> Result<Vec<types::JobLog>> {
        self.get(
            &format!("/versions/{version_id}/dry-run/{job_id}/logs"),
            Some(json!({ "follow": false, "after": after })),
        )
        .await
    }

    /// Follow dry-run logs over SSE, resuming strictly after `after` through
    /// the existing `Last-Event-ID` transport. The server follows by default.
    /// Its final `event: terminal` frame carries a status object, not a
    /// [`types::JobLog`]; consumers must handle that event separately rather
    /// than expecting a synthetic log row.
    pub async fn watch_template_dry_run_logs(
        &self,
        version_id: types::Id,
        job_id: types::Id,
        after: Option<i64>,
    ) -> Result<EventStream> {
        let cursor = after.map(|value| value.to_string());
        self.sse(
            &format!("/versions/{version_id}/dry-run/{job_id}/logs"),
            cursor.as_deref(),
        )
        .await
    }

    /// Cancel a dry run with the mounted POST verb
    /// (`POST /versions/{version_id}/dry-run/{job_id}/cancel`). Unlike Coder's
    /// empty-body cancellation, LibreDev answers `200` with the updated
    /// [`types::TemplateDryRunJob`], which this method decodes.
    pub async fn cancel_template_dry_run(
        &self,
        version_id: types::Id,
        job_id: types::Id,
    ) -> Result<types::TemplateDryRunJob> {
        self.post_empty(&format!("/versions/{version_id}/dry-run/{job_id}/cancel"))
            .await
    }

    /// PATCH alias of [`Client::cancel_template_dry_run`]. Both verbs are
    /// mounted and return the same updated job envelope.
    pub async fn cancel_template_dry_run_with_patch(
        &self,
        version_id: types::Id,
        job_id: types::Id,
    ) -> Result<types::TemplateDryRunJob> {
        self.json(
            reqwest::Method::PATCH,
            format!("/versions/{version_id}/dry-run/{job_id}/cancel"),
            None::<ListQuery>,
            None,
        )
        .await
    }

    /// Resources declared by a finished dry run
    /// (`GET /versions/{version_id}/dry-run/{job_id}/resources`). Pending jobs
    /// answer a validation error; a terminal job with no declared resources
    /// answers `[]`. These are plan rows, not live workspace/build resources.
    pub async fn template_dry_run_resources(
        &self,
        version_id: types::Id,
        job_id: types::Id,
    ) -> Result<Vec<types::Resource>> {
        self.get(
            &format!("/versions/{version_id}/dry-run/{job_id}/resources"),
            None::<ListQuery>,
        )
        .await
    }

    /// Nested form of [`Client::template_dry_run_resources`]
    /// (`GET /templates/{template_id}/versions/{version_id}/dry-run/{job_id}/resources`).
    /// A template/version/job binding mismatch answers `404`.
    pub async fn template_dry_run_resources_on_template(
        &self,
        template_id: types::Id,
        version_id: types::Id,
        job_id: types::Id,
    ) -> Result<Vec<types::Resource>> {
        self.get(
            &format!("/templates/{template_id}/versions/{version_id}/dry-run/{job_id}/resources"),
            None::<ListQuery>,
        )
        .await
    }

    /// Aggregate provisioner matches for a dry run
    /// (`GET /versions/{version_id}/dry-run/{job_id}/matched-provisioners`).
    /// The response reuses [`types::MatchedProvisioners`]; this diagnostic does
    /// not require permission to read the daemon inventory.
    pub async fn template_dry_run_matched_provisioners(
        &self,
        version_id: types::Id,
        job_id: types::Id,
    ) -> Result<types::MatchedProvisioners> {
        self.get(
            &format!("/versions/{version_id}/dry-run/{job_id}/matched-provisioners"),
            None::<ListQuery>,
        )
        .await
    }

    /// Nested form of [`Client::template_dry_run_matched_provisioners`]
    /// (`GET /templates/{template_id}/versions/{version_id}/dry-run/{job_id}/matched-provisioners`).
    pub async fn template_dry_run_matched_provisioners_on_template(
        &self,
        template_id: types::Id,
        version_id: types::Id,
        job_id: types::Id,
    ) -> Result<types::MatchedProvisioners> {
        self.get(
            &format!(
                "/templates/{template_id}/versions/{version_id}/dry-run/{job_id}/matched-provisioners"
            ),
            None::<ListQuery>,
        )
        .await
    }

    /// Embedded starter inventory (`GET /templates/examples`). The mounted
    /// response is the `{examples, total}` [`types::TemplateExampleList`]
    /// envelope, not Coder SDK's bare array.
    pub async fn template_examples(&self) -> Result<types::TemplateExampleList> {
        self.get("/templates/examples", None::<ListQuery>).await
    }

    /// One embedded starter (`GET /templates/examples/{example_id}`), including
    /// LibreDev's repository `path` field.
    pub async fn template_example(&self, example_id: &str) -> Result<types::TemplateExample> {
        self.get(
            &format!("/templates/examples/{example_id}"),
            None::<ListQuery>,
        )
        .await
    }

    /// Download an embedded starter archive
    /// (`GET /templates/examples/{example_id}/archive`). The body is the raw
    /// deterministic tar archive (`application/x-tar`), preserved byte for
    /// byte; unknown ids answer the standard JSON `404` envelope.
    pub async fn download_template_example(&self, example_id: &str) -> Result<DownloadedFile> {
        let (bytes, content_type) = self
            .get_bytes(
                format!("/templates/examples/{example_id}/archive"),
                None::<ListQuery>,
            )
            .await?;
        Ok(DownloadedFile {
            content_type: content_type.unwrap_or_else(|| "application/octet-stream".to_owned()),
            bytes,
        })
    }

    // ---- template builder & dynamic parameters ----

    /// Builder base catalog (`GET /templates/builder/bases`). The mounted
    /// envelope includes `total`; Coder's `/templatebuilder/bases` response does
    /// not, and its base/module field names are not copied here.
    pub async fn template_builder_bases(&self) -> Result<types::TemplateBuilderBasesResponse> {
        self.get("/templates/builder/bases", None::<ListQuery>)
            .await
    }

    /// Builder module catalog (`GET /templates/builder/modules`), optionally
    /// filtered by `?base=<id>`. An empty catalog is `{modules: [], total: 0}`.
    pub async fn template_builder_modules(
        &self,
        base: Option<&str>,
    ) -> Result<types::TemplateBuilderModulesResponse> {
        let query = base.map(|base| json!({ "base": base }));
        self.get("/templates/builder/modules", query).await
    }

    /// Compose a builder selection (`POST /templates/builder/compose`). The
    /// mounted request uses `base_id` and JSON-valued `base_variables`; the
    /// response contains the file preview, base64 tar, sha256, and warnings,
    /// rather than Coder's raw tar response.
    pub async fn template_builder_compose(
        &self,
        request: &types::TemplateBuilderComposeRequest,
    ) -> Result<types::TemplateBuilderComposeResponse> {
        self.post("/templates/builder/compose", request).await
    }

    /// Evaluate dynamic parameters once
    /// (`POST /templates/{template_id}/versions/{version_id}/parameters/evaluate`).
    /// The body contains `parameters` and `previous` name/value arrays; the
    /// response contains evaluated schemas, effective values, and diagnostics.
    pub async fn evaluate_template_parameters(
        &self,
        template_id: types::Id,
        version_id: types::Id,
        request: &types::EvaluateParametersRequest,
    ) -> Result<types::EvaluateParametersResponse> {
        self.post(
            &format!("/templates/{template_id}/versions/{version_id}/parameters/evaluate"),
            request,
        )
        .await
    }

    /// Open the mounted dynamic-parameter evaluation WebSocket
    /// (`GET /templates/{template_id}/versions/{version_id}/parameters/evaluate-ws`).
    /// The socket has no initial frame. Send an [`types::EvaluateParametersWsRequest`]
    /// and correlate each response by its string `id`; structured evaluation
    /// failures and malformed-frame errors remain distinct DTO variants.
    pub async fn evaluate_template_parameters_ws(
        &self,
        template_id: types::Id,
        version_id: types::Id,
    ) -> Result<crate::ParameterEvaluationStream> {
        self.parameter_evaluation_ws(&format!(
            "/templates/{template_id}/versions/{version_id}/parameters/evaluate-ws"
        ))
        .await
    }

    // ---- template permissions & schedule ----

    /// Template ACL view (`GET /templates/{template_id}/permissions`). This is
    /// LibreDev's principal/action mutation model, not Coder's `/acl` role map.
    pub async fn template_permissions(
        &self,
        template_id: types::Id,
    ) -> Result<types::TemplatePermissionsView> {
        self.get(
            &format!("/templates/{template_id}/permissions"),
            None::<ListQuery>,
        )
        .await
    }

    /// Grant or replace one principal's template actions (`PUT
    /// /templates/{template_id}/permissions`). The response is the updated ACL
    /// view, including caller-specific `can_manage`.
    pub async fn put_template_permission(
        &self,
        template_id: types::Id,
        request: &types::TemplatePermissionMutation,
    ) -> Result<types::TemplatePermissionsView> {
        self.put(&format!("/templates/{template_id}/permissions"), request)
            .await
    }

    /// Revoke one principal's actions (`DELETE
    /// /templates/{template_id}/permissions`). Omitting `actions` revokes all
    /// grants for that principal; supplying a list revokes only those actions.
    pub async fn delete_template_permission(
        &self,
        template_id: types::Id,
        request: &types::TemplatePermissionMutation,
    ) -> Result<types::TemplatePermissionsView> {
        self.json(
            reqwest::Method::DELETE,
            format!("/templates/{template_id}/permissions"),
            None::<ListQuery>,
            Some(serde_json::to_value(request).expect("request bodies are serializable")),
        )
        .await
    }

    /// Template scheduling policy (`GET /templates/{template_id}/schedule`).
    /// Day fields are bitmaps and the response includes caller-specific
    /// `can_update`; Coder instead embeds weekday arrays in template metadata.
    pub async fn template_schedule(
        &self,
        template_id: types::Id,
    ) -> Result<types::TemplateScheduleView> {
        self.get(
            &format!("/templates/{template_id}/schedule"),
            None::<ListQuery>,
        )
        .await
    }

    /// Update template scheduling policy (`PUT /templates/{template_id}/schedule`).
    /// Omitted fields are unchanged; the response is the complete updated view.
    pub async fn put_template_schedule(
        &self,
        template_id: types::Id,
        request: &types::UpdateTemplateScheduleRequest,
    ) -> Result<types::TemplateScheduleView> {
        self.put(&format!("/templates/{template_id}/schedule"), request)
            .await
    }

    // ---- presets & prebuilds (decision F4) ----

    /// Parameter presets of a template's active version
    /// (`GET /templates/{id}/presets`).
    pub async fn template_presets(&self, id: types::Id) -> Result<Vec<types::TemplatePreset>> {
        self.get(&format!("/templates/{id}/presets"), None::<ListQuery>)
            .await
    }

    /// Prebuild pools of a template (`GET /templates/{id}/prebuild-pools`).
    pub async fn prebuild_pools(&self, id: types::Id) -> Result<Vec<types::PrebuildPool>> {
        self.get(
            &format!("/templates/{id}/prebuild-pools"),
            None::<ListQuery>,
        )
        .await
    }

    /// Upsert one pool (`PUT /templates/{id}/prebuild-pools`).
    pub async fn put_prebuild_pool(
        &self,
        id: types::Id,
        request: &types::UpsertPrebuildPool,
    ) -> Result<types::PrebuildPool> {
        self.put(&format!("/templates/{id}/prebuild-pools"), request)
            .await
    }

    /// Reconciler health of a template's pools
    /// (`GET /templates/{id}/prebuild-pools/status`).
    pub async fn prebuild_pool_status(
        &self,
        id: types::Id,
    ) -> Result<Vec<types::PrebuildPoolStatus>> {
        self.get(
            &format!("/templates/{id}/prebuild-pools/status"),
            None::<ListQuery>,
        )
        .await
    }

    /// Delete a pool and retire its live members
    /// (`DELETE /templates/{id}/prebuild-pools/{pool_id}`).
    pub async fn delete_prebuild_pool(&self, id: types::Id, pool_id: types::Id) -> Result<()> {
        self.delete_unit(&format!("/templates/{id}/prebuild-pools/{pool_id}"))
            .await
    }

    /// Current deployment-wide prebuild reconciliation state
    /// (`GET /prebuilds/reconciliation`).
    pub async fn prebuild_reconciliation(&self) -> Result<types::ReconciliationView> {
        self.get("/prebuilds/reconciliation", None::<ListQuery>)
            .await
    }

    /// Pause or resume prebuild reconciliation deployment-wide
    /// (`PUT /prebuilds/reconciliation`). The `paused` body field is required.
    pub async fn put_prebuild_reconciliation(
        &self,
        request: &types::ReconciliationRequest,
    ) -> Result<types::ReconciliationView> {
        self.put("/prebuilds/reconciliation", request).await
    }

    /// Stamp a template preset's invalidation instant
    /// (`POST /templates/{template_id}/presets/{preset_id}/invalidate`).
    pub async fn invalidate_prebuild_preset(
        &self,
        template_id: types::Id,
        preset_id: types::Id,
    ) -> Result<types::PresetInvalidationView> {
        self.post_empty(format!(
            "/templates/{template_id}/presets/{preset_id}/invalidate"
        ))
        .await
    }

    // `claim_prebuild` below keeps its existing wire shape. A deprecated
    // template answers `409 CONFLICT`; the message names the cause and the
    // envelope has no validation entries.

    // ---- workspaces & builds ----

    /// List workspaces (`GET /workspaces`): a cursor page of the caller's
    /// own workspaces; `owner` and `name` narrow the page, never visibility.
    pub async fn workspaces(
        &self,
        query: &ListWorkspacesQuery,
    ) -> Result<types::Page<types::Workspace>> {
        self.get("/workspaces", Some(query)).await
    }

    /// Create a workspace (`POST /workspaces`).
    pub async fn create_workspace(
        &self,
        request: &types::CreateWorkspaceRequest,
    ) -> Result<types::Workspace> {
        self.post("/workspaces", request).await
    }

    /// Create a workspace owned by another user
    /// (`POST /users/{user}/workspaces`). `user` is the target owner's
    /// username or id. The body is the identical create document and never
    /// carries owner information: the server takes the owner from the path
    /// and keeps the authenticated caller as the build initiator and audit
    /// actor.
    pub async fn create_workspace_for_user(
        &self,
        user: &str,
        request: &types::CreateWorkspaceRequest,
    ) -> Result<types::Workspace> {
        self.post(&format!("/users/{user}/workspaces"), request)
            .await
    }

    /// Active users a new workspace of this template may be assigned to,
    /// organization-qualified
    /// (`GET /templates/{template}/available-owners?organization=`).
    /// `template` accepts the template id or name; `organization` accepts
    /// the organization id or exact name. A name resolves on
    /// `(organization, lower(name))` only — a same-named template in another
    /// organization is never selected or disclosed, and a uuid whose
    /// organization contradicts the parameter answers `404`. Requires
    /// user-read inside the template's organization; members see active org
    /// members, deployment owners see every active user.
    pub async fn available_workspace_owners_in_organization(
        &self,
        template: &str,
        organization: &str,
    ) -> Result<types::AvailableWorkspaceOwners> {
        self.get(
            &format!("/templates/{template}/available-owners"),
            Some(AvailableOwnersQuery {
                organization: Some(organization),
            }),
        )
        .await
    }

    /// Active users a new workspace of this template may be assigned to
    /// (`GET /templates/{template}/available-owners`). Compatibility form:
    /// `template` accepts the template id or name, and an unscoped name is
    /// resolved only when exactly one same-named template lives in an
    /// organization the caller may see — a genuinely ambiguous unscoped name
    /// is refused with a `400` validation naming `organization` rather than
    /// guessed across organizations. Use
    /// [`Client::available_workspace_owners_in_organization`] to disambiguate.
    /// Requires user-read inside the template's organization; members see
    /// active org members, deployment owners see every active user.
    pub async fn available_workspace_owners(
        &self,
        template: &str,
    ) -> Result<types::AvailableWorkspaceOwners> {
        self.get(
            &format!("/templates/{template}/available-owners"),
            None::<ListQuery>,
        )
        .await
    }

    /// Fetch a workspace (`GET /workspaces/{id}`).
    pub async fn workspace(&self, id: types::Id) -> Result<types::Workspace> {
        self.get(&format!("/workspaces/{id}"), None::<ListQuery>)
            .await
    }

    /// Update a workspace (`PATCH /workspaces/{id}`).
    pub async fn update_workspace(
        &self,
        id: types::Id,
        request: &types::UpdateWorkspaceRequest,
    ) -> Result<types::Workspace> {
        self.patch(&format!("/workspaces/{id}"), request).await
    }

    /// Delete a workspace (`DELETE /workspaces/{id}`, sugar over a delete
    /// build). The server answers `204 No Content`; use
    /// [`Client::workspace_builds`] to observe the resulting build.
    pub async fn delete_workspace(&self, id: types::Id) -> Result<()> {
        self.delete_unit(format!("/workspaces/{id}")).await
    }

    /// Claim a ready prebuild (`POST /workspaces/claim-prebuild`).
    pub async fn claim_prebuild(&self, request: &ClaimPrebuildRequest) -> Result<types::Workspace> {
        self.post("/workspaces/claim-prebuild", request).await
    }

    /// Usage ping (`POST /workspaces/{id}/usage`, decision F5).
    ///
    /// Unsupported: the usage surface is server-derived. Workspace
    /// activity is recorded from the agent connection and app-health
    /// reports, aggregate reads answer
    /// `GET /insights/usage`, and no usage-ping route was ever mounted on
    /// `/workspaces/{id}`. Fails client-side without a network call.
    pub async fn workspace_usage(&self, _id: types::Id, _ping: &types::UsagePing) -> Result<()> {
        Err(Error::Unsupported {
            endpoint: "POST /workspaces/{id}/usage",
            reason: "workspace usage is derived server-side from agent connection reports; the aggregate read is GET /insights/usage",
        })
    }

    /// Scheduling policy (`GET /workspaces/{id}/scheduling`).
    pub async fn workspace_scheduling(&self, id: types::Id) -> Result<types::WorkspaceScheduling> {
        self.get(&format!("/workspaces/{id}/scheduling"), None::<ListQuery>)
            .await
    }

    /// Update scheduling policy (`PUT /workspaces/{id}/scheduling`).
    pub async fn put_workspace_scheduling(
        &self,
        id: types::Id,
        request: &types::UpdateSchedulingRequest,
    ) -> Result<types::WorkspaceScheduling> {
        self.put(&format!("/workspaces/{id}/scheduling"), request)
            .await
    }

    /// Read one user's resolved quiet-hours schedule
    /// (`GET /users/{user}/quiet-hours`). Self-service and deployment-owner
    /// reads require `read`; delegated reads require `user:manage` plus
    /// target-user read RBAC. The response preserves the
    /// normalized `CRON_TZ`, IANA timezone, and server-computed `next`
    /// occurrence, including DST gap/overlap results.
    pub async fn user_quiet_hours(&self, user: &str) -> Result<types::QuietHoursView> {
        self.get(&format!("/users/{user}/quiet-hours"), None::<ListQuery>)
            .await
    }

    /// Replace one user's quiet-hours schedule
    /// (`PUT /users/{user}/quiet-hours`). The schedule string is sent verbatim;
    /// the server normalizes it and enforces daily-cron syntax, IANA timezones,
    /// DST behavior, deployment `allow_custom`, and self/delegated scope and
    /// RBAC checks. Self-service writes require `workspace:update`; cross-user
    /// writes require `user:manage` plus target-user update RBAC. An empty
    /// string clears the custom schedule.
    pub async fn put_user_quiet_hours(
        &self,
        user: &str,
        request: &types::UpdateQuietHoursRequest,
    ) -> Result<types::QuietHoursView> {
        self.put(&format!("/users/{user}/quiet-hours"), request)
            .await
    }

    /// Read one user's default workspace schedule
    /// (`GET /users/{user}/workspace-schedule`).
    pub async fn user_default_schedule(
        &self,
        user: &str,
    ) -> Result<types::UserDefaultSchedule> {
        self.get(
            &format!("/users/{user}/workspace-schedule"),
            None::<ListQuery>,
        )
        .await
    }

    /// Update one user's default workspace schedule with one atomic PUT
    /// (`PUT /users/{user}/workspace-schedule`).
    ///
    /// Use [`types::UpdateUserDefaultScheduleRequest`] for sparse merge
    /// semantics: an absent field is omitted and preserved by the server;
    /// `Some(false)`, `Some(vec![])`, `Some("")`, and `Some(None)` for TTL send
    /// the explicit values that clear or replace it. The legacy
    /// [`types::UserDefaultSchedule`] body is also accepted for source
    /// compatibility, but its false/empty bulk values remain omitted and therefore
    /// cannot be used to request an explicit clear. There is no per-workspace
    /// fan-out: the server applies the default and every included workspace
    /// update in one transaction and rolls back all writes on any error. The
    /// mounted route permits only the authenticated user's own default write;
    /// deployment-owner read resolution does not delegate that write to another
    /// user.
    pub async fn put_user_default_schedule(
        &self,
        user: &str,
        request: &impl DefaultSchedulePutRequest,
    ) -> Result<types::UserDefaultSchedule> {
        self.put(&format!("/users/{user}/workspace-schedule"), request)
            .await
    }

    /// Alias for [`Client::user_default_schedule`] using the route's noun.
    pub async fn user_workspace_schedule(
        &self,
        user: &str,
    ) -> Result<types::UserDefaultSchedule> {
        self.user_default_schedule(user).await
    }

    /// Alias for [`Client::put_user_default_schedule`]. Accepts either the
    /// sparse update request or the legacy complete schedule document.
    pub async fn put_user_workspace_schedule(
        &self,
        user: &str,
        request: &impl DefaultSchedulePutRequest,
    ) -> Result<types::UserDefaultSchedule> {
        self.put_user_default_schedule(user, request).await
    }

    /// Read deployment-wide quiet hours and the custom-schedule allowance
    /// (`GET /deployment/quiet-hours`). Requires the general read scope and
    /// deployment read RBAC; resource-restricted credentials fail closed for
    /// this ID-less deployment resource.
    pub async fn deployment_quiet_hours(&self) -> Result<types::DeploymentQuietHoursView> {
        self.get("/deployment/quiet-hours", None::<ListQuery>)
            .await
    }

    /// Replace deployment quiet hours and `allow_custom`
    /// (`PUT /deployment/quiet-hours`). Requires `deployment:update` (or
    /// `libredev:all`) plus deployment update RBAC. The complete schedule and
    /// allowance are replaced in one server transaction; cron timezone and DST
    /// handling remain server-owned.
    pub async fn put_deployment_quiet_hours(
        &self,
        request: &types::UpdateDeploymentQuietHoursRequest,
    ) -> Result<types::DeploymentQuietHoursView> {
        self.put("/deployment/quiet-hours", request).await
    }

    /// Extend the deadline (`POST /workspaces/{id}/extend`).
    pub async fn extend_workspace(
        &self,
        id: types::Id,
        request: &types::ExtendWorkspaceRequest,
    ) -> Result<types::Workspace> {
        self.post(&format!("/workspaces/{id}/extend"), request)
            .await
    }

    /// Favorite a workspace (`PUT /workspaces/{id}/favorite`, 204).
    /// Idempotent; pair with [`Client::unfavorite_workspace`], and read
    /// the starred set back with
    /// `workspaces(&ListWorkspacesQuery { favorites: Some(true), .. })`.
    pub async fn favorite_workspace(&self, id: types::Id) -> Result<()> {
        self.put_empty_unit(&format!("/workspaces/{id}/favorite"))
            .await
    }

    /// Unfavorite a workspace (`DELETE /workspaces/{id}/favorite`, 204).
    /// Idempotent even when the workspace was never starred.
    pub async fn unfavorite_workspace(&self, id: types::Id) -> Result<()> {
        self.delete_unit(&format!("/workspaces/{id}/favorite"))
            .await
    }

    /// Builds of a workspace (`GET /workspaces/{id}/builds`). The server
    /// answers a bare array, newest first, unpaginated.
    pub async fn workspace_builds(&self, id: types::Id) -> Result<Vec<Build>> {
        self.get(&format!("/workspaces/{id}/builds"), None::<ListQuery>)
            .await
    }

    /// Initiate a build (`POST /workspaces/{id}/builds`).
    pub async fn create_build(
        &self,
        id: types::Id,
        request: &types::CreateBuildRequest,
    ) -> Result<Build> {
        self.post(&format!("/workspaces/{id}/builds"), request)
            .await
    }

    /// Fetch a build (`GET /builds/{id}`).
    pub async fn build(&self, id: types::Id) -> Result<Build> {
        self.get(&format!("/builds/{id}"), None::<ListQuery>).await
    }

    /// Cancel a build (`POST /builds/{id}/cancel`).
    pub async fn cancel_build(
        &self,
        id: types::Id,
        expect_status: Option<types::JobStatus>,
    ) -> Result<Build> {
        let query = expect_status.map(|status| json!({ "expect_status": status }));
        self.json(
            reqwest::Method::POST,
            format!("/builds/{id}/cancel"),
            query,
            None,
        )
        .await
    }

    /// One non-following build-log page (`GET /builds/{id}/logs?follow=false`).
    pub async fn build_logs(&self, id: types::Id, after: i64) -> Result<Vec<types::JobLog>> {
        self.get(
            &format!("/builds/{id}/logs"),
            Some(json!({ "follow": false, "after": after })),
        )
        .await
    }

    /// Follow build logs over SSE. Pass `EventStream::last_event_id()` back as
    /// `after` after a transport reconnect to resume without duplicates.
    pub async fn watch_build_logs(&self, id: types::Id, after: Option<i64>) -> Result<EventStream> {
        let cursor = after.map(|value| value.to_string());
        self.sse(&format!("/builds/{id}/logs"), cursor.as_deref())
            .await
    }

    /// Resources of a build (`GET /builds/{id}/resources`).
    pub async fn build_resources(&self, id: types::Id) -> Result<Vec<types::Resource>> {
        self.get(&format!("/builds/{id}/resources"), None::<ListQuery>)
            .await
    }

    /// Effective parameters of a build (`GET /builds/{id}/parameters`).
    ///
    /// Server status: the read is being implemented by the server's
    /// build-parameters lane and is not yet mounted on the core router, so
    /// against a server without that lane this answers `NOT_FOUND`. The
    /// path and reply shape here are the pinned contract that lane ships,
    /// so the call switches from 404 to decoding without a client change
    /// when it lands.
    pub async fn build_parameters(&self, id: types::Id) -> Result<Vec<BuildParameter>> {
        self.get(&format!("/builds/{id}/parameters"), None::<ListQuery>)
            .await
    }

    // ---- agents & apps ----

    /// Agent detail (`GET /agents/{id}`).
    ///
    /// Requires a workspace-read grant on the agent's workspace; unknown,
    /// deleted, or non-latest-build agents answer `NOT_FOUND`. The payload
    /// is the same agent projection embedded in
    /// [`Client::build_resources`].
    pub async fn agent(&self, id: types::Id) -> Result<types::Agent> {
        self.get(&format!("/agents/{id}"), None::<ListQuery>).await
    }

    /// Agent startup logs, oldest first (`GET /agents/{id}/startup-logs`).
    ///
    /// `AgentLog.source_id` is the row's own ingested log source (`nil`
    /// for rows that predate source attribution). Rows are durable:
    /// committed lines survive a server restart, so `after` cursors never
    /// skip delivered rows.
    pub async fn agent_startup_logs(&self, id: types::Id) -> Result<Vec<types::AgentLog>> {
        self.get(&format!("/agents/{id}/startup-logs"), None::<ListQuery>)
            .await
    }

    /// Agent startup logs strictly after a row-id cursor
    /// (`GET /agents/{id}/startup-logs?after=`).
    pub async fn agent_startup_logs_after(
        &self,
        id: types::Id,
        after: i64,
    ) -> Result<Vec<types::AgentLog>> {
        self.get(
            &format!("/agents/{id}/startup-logs"),
            Some(json!({ "after": after })),
        )
        .await
    }

    /// Follow agent startup logs over SSE
    /// (`GET /agents/{id}/startup-logs?follow=true`); each event is one
    /// `AgentLog` and its id is the row cursor. Pass
    /// `EventStream::last_event_id()` back as `after` on reconnect to
    /// resume exactly after the last delivered row.
    pub async fn follow_agent_startup_logs(
        &self,
        id: types::Id,
        after: Option<i64>,
    ) -> Result<EventStream> {
        let path = match after {
            Some(cursor) => format!("/agents/{id}/startup-logs?follow=true&after={cursor}"),
            None => format!("/agents/{id}/startup-logs?follow=true"),
        };
        self.sse(&path, None).await
    }

    /// Agent reported metadata, live
    /// (`GET /agents/{id}/metadata/watch`); each event carries the full
    /// current metadata set (sensitive values masked), not a delta.
    pub async fn watch_agent_metadata(&self, agent_id: types::Id) -> Result<EventStream> {
        self.sse(&format!("/agents/{agent_id}/metadata/watch"), None)
            .await
    }

    /// Signed host token for the app/terminal URL space
    /// (`POST /apps/host-token`).
    ///
    /// The body is exactly `{"host": host}` or
    /// `{"host": host, "signin_token": signin_token}`. The host must be
    /// supplied explicitly: workspace/agent/slug coordinates do not contain
    /// the region and target-type information needed to reconstruct it.
    pub async fn app_host_token(
        &self,
        host: &str,
        signin_token: Option<&str>,
    ) -> Result<types::AppHostToken> {
        let request = types::apps::AppHostTokenRequest {
            host: host.to_owned(),
            signin_token: signin_token.map(str::to_owned),
        };
        self.post("/apps/host-token", &request).await
    }

    /// Legacy workspace/agent/slug form of [`Client::app_host_token`].
    ///
    /// Unsupported: those coordinates cannot be converted to the mounted
    /// route's required `host` without region and target-type information.
    /// This wrapper refuses the call before any network I/O; use
    /// [`Client::app_host_token`] with the exact host instead.
    pub async fn app_host_token_legacy(
        &self,
        _workspace_id: types::Id,
        _agent_id: Option<types::Id>,
        _slug: Option<&str>,
    ) -> Result<types::AppHostToken> {
        Err(Error::Unsupported {
            endpoint: "POST /apps/host-token",
            reason: "legacy workspace/agent/slug coordinates cannot be converted to the required host without region and target-type information; use app_host_token(host, signin_token)",
        })
    }

    // ---- devcontainers (spec 38 section 18) ----

    /// Devcontainers reported by an agent's child containers
    /// (`GET /agents/{agent_id}/devcontainers`).
    pub async fn agent_devcontainers(
        &self,
        agent_id: types::Id,
    ) -> Result<Vec<types::Devcontainer>> {
        let page: types::DevcontainerList = self
            .get(
                &format!("/agents/{agent_id}/devcontainers"),
                None::<ListQuery>,
            )
            .await?;
        Ok(page.devcontainers)
    }

    /// Devcontainer state changes (`GET /agents/{agent_id}/devcontainers/watch`);
    /// each event carries the full devcontainer DTO.
    pub async fn watch_agent_devcontainers(&self, agent_id: types::Id) -> Result<EventStream> {
        self.sse(&format!("/agents/{agent_id}/devcontainers/watch"), None)
            .await
    }

    /// Requests recreation of one devcontainer
    /// (`POST /agents/{agent_id}/devcontainers/{devcontainer_id}/recreate`).
    pub async fn recreate_devcontainer(
        &self,
        agent_id: types::Id,
        devcontainer_id: types::Id,
    ) -> Result<types::Devcontainer> {
        self.post_empty(&format!(
            "/agents/{agent_id}/devcontainers/{devcontainer_id}/recreate"
        ))
        .await
    }

    /// Removes one devcontainer from the control-plane view
    /// (`DELETE /agents/{agent_id}/devcontainers/{devcontainer_id}`).
    pub async fn delete_devcontainer(
        &self,
        agent_id: types::Id,
        devcontainer_id: types::Id,
    ) -> Result<()> {
        self.delete_unit(&format!(
            "/agents/{agent_id}/devcontainers/{devcontainer_id}"
        ))
        .await
    }

    // ---- provisioners ----

    /// Daemon inventory (`GET /provisioners`, optional org filter).
    ///
    /// Live core surface: rows the daemon plane registered, gated per-row
    /// on organization read. The optional `ListQuery` `organization_id`, `q`,
    /// and `limit` fields ride the query string. The server has no cursor
    /// filter here, so callers should leave `cursor.after` unset.
    ///
    /// Row lifecycle worth pinning into callers: `last_seen_at` is null
    /// only for a row whose daemon has never connected (its age then reads
    /// from `created_at`), and the provisionerd retention pass reclaims a
    /// row that stayed offline past the retention window (seven days by
    /// default) while owning no incomplete job. An absent row therefore
    /// means "never registered or reclaimed", not "offline right now";
    /// queue history (`provisioner_jobs`) still references the reclaimed
    /// row's id, and a replacement daemon may re-register the same name —
    /// under a different key — as a fresh row.
    pub async fn provisioners(&self, query: &ListQuery) -> Result<Vec<types::Provisioner>> {
        self.get("/provisioners", Some(query)).await
    }

    /// Provisioner job queue (`GET /provisioner-jobs`), newest first.
    pub async fn provisioner_jobs(
        &self,
        query: &ProvisionerJobsQuery,
    ) -> Result<types::Page<types::Job>> {
        self.get("/provisioner-jobs", Some(query)).await
    }

    /// One provisioner job with live queue position
    /// (`GET /provisioner-jobs/{id}`).
    pub async fn provisioner_job(&self, id: types::Id) -> Result<types::Job> {
        self.get(&format!("/provisioner-jobs/{id}"), None::<ListQuery>)
            .await
    }

    /// Cooperatively cancel a job (`POST /provisioner-jobs/{id}/cancel`).
    /// A claimed job answers with status `canceling` until its daemon
    /// reports terminal completion.
    pub async fn cancel_provisioner_job(&self, id: types::Id) -> Result<types::Job> {
        self.post_empty(&format!("/provisioner-jobs/{id}/cancel"))
            .await
    }

    /// Provisioner keys (`GET /provisioners/keys`), oldest first.
    ///
    /// Live core surface: organization-scoped daemon credentials gated
    /// per-row on `read provisioner_key`. `Cursor` carries `limit` and the
    /// keyset `after` (a key id). The response never carries a secret —
    /// the plaintext exists only in the create response.
    pub async fn provisioner_keys(
        &self,
        cursor: &Cursor,
    ) -> Result<types::Page<types::ProvisionerKey>> {
        self.get("/provisioners/keys", Some(cursor)).await
    }

    /// Create a key (`POST /provisioners/keys?organization_id=…`).
    ///
    /// The returned [`types::CreatedProvisionerKey`] carries the complete
    /// `ldv_pr_` daemon token exactly once; the server keeps only the
    /// public id segment and an HMAC, so losing it means delete + create.
    pub async fn create_provisioner_key(
        &self,
        organization_id: types::Id,
        request: &types::CreateProvisionerKey,
    ) -> Result<types::CreatedProvisionerKey> {
        self.post(
            &format!("/provisioners/keys?organization_id={organization_id}"),
            request,
        )
        .await
    }

    /// Delete a key (`DELETE /provisioners/keys/{id}`), returning the
    /// removed row. Deletion is revocation: connected daemons drop out of
    /// service within the heartbeat budget.
    pub async fn delete_provisioner_key(&self, id: types::Id) -> Result<types::ProvisionerKey> {
        self.json(
            reqwest::Method::DELETE,
            format!("/provisioners/keys/{id}"),
            None::<serde_json::Value>,
            None,
        )
        .await
    }

    /// Exchange a key for a daemon token (`POST /provisioners/keys/{id}/token`).
    ///
    /// Deliberately unsupported on this deployment: the minted key *is* the
    /// daemon credential — daemons present it directly to the provisioner
    /// daemon plane (gRPC daemon authentication), so a REST exchange would
    /// only widen the secret's exposure. The route is unmounted and pinned
    /// absent by the server's route-contract tests.
    pub async fn provisioner_token(&self, _id: types::Id) -> Result<types::ProvisionerToken> {
        Err(Error::Unsupported {
            endpoint: "POST /provisioners/keys/{id}/token",
            reason: "the minted key is the daemon credential (presented directly to the daemon plane); no REST token exchange is mounted (pinned by the server's route-contract tests)",
        })
    }

    // ---- audit ----

    /// Audit log entries (`GET /audit/logs`).
    pub async fn audit_logs(&self, query: &ListQuery) -> Result<types::Page<types::AuditLog>> {
        self.get("/audit/logs", Some(query)).await
    }

    // ---- notifications ----

    /// Inbox (`GET /notifications/inbox`).
    pub async fn inbox(&self, cursor: &Cursor) -> Result<types::Page<types::InboxNotification>> {
        self.get("/notifications/inbox", Some(cursor)).await
    }

    /// Mark inbox rows read (`PUT /notifications/read`, body
    /// `{"ids": [...]}`).
    ///
    /// This batch transitions each owned, unread row to read. Use
    /// [`Client::set_inbox_read`] for per-row read/unread transitions and
    /// [`Client::mark_inbox_read_all`] for the whole inbox. The reply
    /// `{"updated": n}` is returned as the number of rows that actually
    /// transitioned.
    pub async fn mark_inbox_read(&self, ids: &[types::Id]) -> Result<u64> {
        let body = json!({ "ids": ids });
        let reply: types::MarkInboxReadResponse = self.put("/notifications/read", &body).await?;
        Ok(reply.updated)
    }

    /// Mark the whole inbox read (`PUT /notifications/inbox/read-all`).
    ///
    /// The operation covers every unread, non-archived, non-deleted row the
    /// caller owns, not just a loaded page. It is idempotent: a replay that
    /// finds no unread rows returns `0`.
    pub async fn mark_inbox_read_all(&self) -> Result<u64> {
        let reply: types::MarkInboxReadResponse = self
            .json(
                reqwest::Method::PUT,
                "/notifications/inbox/read-all".to_owned(),
                None::<serde_json::Value>,
                None,
            )
            .await?;
        Ok(reply.updated)
    }

    /// Set one inbox row's read state (`PUT /notifications/inbox/{id}/read`).
    ///
    /// Both `read: true` and `read: false` are supported. The typed reply
    /// echoes the requested state and reports whether the row transitioned;
    /// replaying the current state succeeds with `updated: 0`. Foreign,
    /// archived, deleted, and unknown ids answer `404`.
    pub async fn set_inbox_read(
        &self,
        id: types::Id,
        read: bool,
    ) -> Result<types::SetInboxReadResponse> {
        let body = types::MarkInboxRead { read };
        self.put(&format!("/notifications/inbox/{id}/read"), &body)
            .await
    }

    /// Notification preferences (`GET /users/me/notifications/preferences`).
    pub async fn notification_preferences(&self) -> Result<Vec<types::NotificationPreference>> {
        self.get("/users/me/notifications/preferences", None::<ListQuery>)
            .await
    }

    /// Update preferences (`PUT /users/me/notifications/preferences`).
    pub async fn put_notification_preferences(
        &self,
        update: &types::NotificationPreferencesUpdate,
    ) -> Result<Vec<types::NotificationPreference>> {
        self.put("/users/me/notifications/preferences", update)
            .await
    }

    // ---- vault (user secrets) ----
    //
    // Mounted under `/users/{user}/secrets` with self-service `"me"`; every
    // route takes `?organization=` (organization id or exact name). The
    // parameter may be omitted only when the caller belongs to exactly one
    // active organization — otherwise the server answers a 400 validation
    // naming `organization`.

    fn vault_query(organization: Option<&str>) -> Option<VaultQuery<'_>> {
        organization.map(|organization| VaultQuery {
            organization: Some(organization),
        })
    }

    /// List secrets (`GET /users/me/secrets`); values never come back. The
    /// server answers a bare array.
    pub async fn vault_secrets(
        &self,
        organization: Option<&str>,
    ) -> Result<Vec<types::VaultSecret>> {
        self.get("/users/me/secrets", Self::vault_query(organization))
            .await
    }

    /// Create a secret (`POST /users/me/secrets`).
    pub async fn create_vault_secret(
        &self,
        organization: Option<&str>,
        request: &types::CreateVaultSecretRequest,
    ) -> Result<types::VaultSecret> {
        self.json(
            reqwest::Method::POST,
            "/users/me/secrets".to_owned(),
            Self::vault_query(organization),
            Some(serde_json::to_value(request).expect("request bodies are serializable")),
        )
        .await
    }

    /// Fetch one secret row (`GET /users/me/secrets/{name}`).
    pub async fn vault_secret(
        &self,
        name: &str,
        organization: Option<&str>,
    ) -> Result<types::VaultSecret> {
        self.get(
            &format!("/users/me/secrets/{name}"),
            Self::vault_query(organization),
        )
        .await
    }

    /// Update a secret (`PATCH /users/me/secrets/{name}`).
    pub async fn update_vault_secret(
        &self,
        name: &str,
        organization: Option<&str>,
        request: &types::UpdateVaultSecretRequest,
    ) -> Result<types::VaultSecret> {
        self.json(
            reqwest::Method::PATCH,
            format!("/users/me/secrets/{name}"),
            Self::vault_query(organization),
            Some(serde_json::to_value(request).expect("request bodies are serializable")),
        )
        .await
    }

    /// Delete a secret (`DELETE /users/me/secrets/{name}`).
    pub async fn delete_vault_secret(&self, name: &str, organization: Option<&str>) -> Result<()> {
        self.unit(
            reqwest::Method::DELETE,
            format!("/users/me/secrets/{name}"),
            Self::vault_query(organization),
            None,
        )
        .await
    }

    /// Bulk-import secrets from one serialized env/JSON/YAML document
    /// (`POST /users/me/secrets/batch`). The server parses, validates every
    /// entry, and creates them in a single transaction (at most 50 entries,
    /// raw content bounded to 1 MiB). The 201 reply is the bare array of
    /// created rows, value-free like every other vault read.
    pub async fn batch_import_vault_secrets(
        &self,
        organization: Option<&str>,
        request: &types::BatchImportVaultSecretsRequest,
    ) -> Result<Vec<types::VaultSecret>> {
        self.json(
            reqwest::Method::POST,
            "/users/me/secrets/batch".to_owned(),
            Self::vault_query(organization),
            Some(serde_json::to_value(request).expect("request bodies are serializable")),
        )
        .await
    }

    /// Whether file-path secret delivery is enabled on this deployment
    /// (`GET /deployment/user-secrets/capabilities`).
    pub async fn vault_capabilities(&self) -> Result<bool> {
        #[derive(serde::Deserialize)]
        struct Capabilities {
            file_path_delivery_enabled: bool,
        }
        let body: Capabilities = self
            .get("/deployment/user-secrets/capabilities", None::<ListQuery>)
            .await?;
        Ok(body.file_path_delivery_enabled)
    }

    // ---- edges ----
    //
    // The server contract contains no `/edges` surface: the operation
    // inventory (`crates/xtask/src/surface.rs`) and the generated
    // `openapi.json` snapshot list no edge routes, and nothing in
    // `libredev-server` mounts them. Multi-region/relay topology is served
    // by the mesh routes (`/mesh/coordinate`, `/mesh/relaymap`,
    // `/mesh/relay-token`), which these methods do not call. They stay as
    // honest client-side refusals of their historical paths.

    /// Edge inventory (`GET /edges`).
    ///
    /// Unsupported: the server has no edges surface (see the section
    /// note). Fails client-side without a network call.
    pub async fn edges(&self) -> Result<Vec<types::Edge>> {
        Err(Error::Unsupported {
            endpoint: "GET /edges",
            reason: "the server mounts no /edges routes; mesh topology lives at /mesh/{coordinate,relaymap,relay-token}",
        })
    }

    /// Register an edge (`POST /edges`).
    ///
    /// Unsupported; see [`Client::edges`].
    pub async fn create_edge(&self, _request: &types::CreateEdgeRequest) -> Result<types::Edge> {
        Err(Error::Unsupported {
            endpoint: "POST /edges",
            reason: "the server mounts no /edges routes; mesh topology lives at /mesh/{coordinate,relaymap,relay-token}",
        })
    }

    /// Update an edge (`PATCH /edges/{id}`).
    ///
    /// Unsupported; see [`Client::edges`].
    pub async fn update_edge(
        &self,
        _id: types::Id,
        _request: &types::UpdateEdgeRequest,
    ) -> Result<types::Edge> {
        Err(Error::Unsupported {
            endpoint: "PATCH /edges/{id}",
            reason: "the server mounts no /edges routes; mesh topology lives at /mesh/{coordinate,relaymap,relay-token}",
        })
    }

    /// Deregister an edge (`DELETE /edges/{id}`).
    ///
    /// Unsupported; see [`Client::edges`].
    pub async fn delete_edge(&self, _id: types::Id) -> Result<()> {
        Err(Error::Unsupported {
            endpoint: "DELETE /edges/{id}",
            reason: "the server mounts no /edges routes; mesh topology lives at /mesh/{coordinate,relaymap,relay-token}",
        })
    }

    // ---- external auth ----

    /// Configured external-auth providers and link state
    /// (`GET /external-auth`).
    pub async fn external_auth(&self) -> Result<Vec<types::ExternalAuth>> {
        self.get("/external-auth", None::<ListQuery>).await
    }

    /// Unlink a provider (`DELETE /external-auth/{provider}`).
    pub async fn unlink_external_auth(&self, provider: &str) -> Result<()> {
        self.delete_unit(&format!("/external-auth/{provider}"))
            .await
    }

    /// External-auth requirements for one immutable template version
    /// (`GET /versions/{version_id}/external-auth`). The response reuses the
    /// existing `TemplateVersionExternalAuth` DTO, including `configured`,
    /// expiration, and validation-error state.
    pub async fn template_version_external_auth(
        &self,
        version_id: types::Id,
    ) -> Result<Vec<types::TemplateVersionExternalAuth>> {
        self.get(
            &format!("/versions/{version_id}/external-auth"),
            None::<ListQuery>,
        )
        .await
    }

    /// Coder-style alias of [`Client::template_version_external_auth`]
    /// (`GET /templateversions/{version_id}/external-auth`). Both aliases are
    /// mounted and return the same bare array.
    pub async fn template_version_external_auth_coder(
        &self,
        version_id: types::Id,
    ) -> Result<Vec<types::TemplateVersionExternalAuth>> {
        self.get(
            &format!("/templateversions/{version_id}/external-auth"),
            None::<ListQuery>,
        )
        .await
    }

    // ---- meta ----

    /// Operational metadata and health settings are never cached by this
    /// client. The request header also prevents an intermediary from storing
    /// these sensitive reads/writes; region and deployment-config responses
    /// additionally carry the server's `Cache-Control: no-store` header.
    async fn get_no_store<T: serde::de::DeserializeOwned>(&self, path: &str) -> Result<T> {
        let headers = [(
            reqwest::header::CACHE_CONTROL,
            reqwest::header::HeaderValue::from_static("no-store"),
        )];
        let response = self
            .send_with_headers(reqwest::Method::GET, path, None, None, &headers)
            .await?;
        Ok(response.json::<T>().await?)
    }

    async fn put_no_store<T: serde::de::DeserializeOwned>(
        &self,
        path: &str,
        body: &impl Serialize,
    ) -> Result<T> {
        let headers = [(
            reqwest::header::CACHE_CONTROL,
            reqwest::header::HeaderValue::from_static("no-store"),
        )];
        let body = serde_json::to_value(body).expect("request bodies are serializable");
        let response = self
            .send_with_headers(
                reqwest::Method::PUT,
                path,
                None,
                Some(body),
                &headers,
            )
            .await?;
        Ok(response.json::<T>().await?)
    }

    /// Browser-safe region inventory (`GET /regions`). The response is the
    /// server's explicit `{regions: [...]}` projection, not a relay map or a
    /// serialized deployment configuration. It carries only public app
    /// coordinates and stable health codes, and is requested with no-store.
    pub async fn regions(&self) -> Result<types::RegionsResponse> {
        self.get_no_store("/regions").await
    }

    /// Secret-safe deployment configuration view (`GET /deployment/config`).
    /// This decodes only the explicit option allow-list; it never serializes
    /// the server's full deployment configuration. Sensitive options have null
    /// values and `redacted: true`, and the request is made with no-store.
    pub async fn deployment_config(&self) -> Result<types::DeploymentConfig> {
        self.get_no_store("/deployment/config").await
    }

    /// Read deployment health mute settings (`GET /debug/health/settings`).
    /// The list is a complete replacement document; unknown sections and
    /// duplicates are rejected by the server's validation envelope.
    pub async fn health_settings(&self) -> Result<types::HealthSettings> {
        self.get_no_store("/debug/health/settings").await
    }

    /// Replace deployment health mute settings
    /// (`PUT /debug/health/settings`). Omitting a section unmutes it; unknown
    /// sections and duplicates are rejected before storage by the server. The
    /// request is made with no-store and the typed response is returned.
    pub async fn put_health_settings(
        &self,
        settings: &types::HealthSettings,
    ) -> Result<types::HealthSettings> {
        self.put_no_store("/debug/health/settings", settings)
            .await
    }

    /// Build info (`GET /buildinfo`), public, locally derived with zero
    /// outbound calls on the server (spec 17 section 2.8).
    pub async fn build_info(&self) -> Result<types::LocalBuildInfo> {
        self.get("/buildinfo", None::<ListQuery>).await
    }

    /// Authenticated sectioned health report (`GET /health`, spec 17
    /// section 2.2).
    pub async fn health_report(&self) -> Result<types::HealthReport> {
        self.get("/health", None::<ListQuery>).await
    }

    // ---- replicas ----

    /// Control-plane replica health (`GET /replicas`, spec 21 section 2.6;
    /// deployment-owner only, the canonical 403 otherwise).
    pub async fn replicas(&self) -> Result<types::ReplicasResponse> {
        self.get("/replicas", None::<ListQuery>).await
    }
}

// ---- realtime streams (spec 21 section 2.2) ----

/// One notification delivered on [`Client::watch_notifications`]: the
/// inbox row as the realtime stream sends it (server-side
/// `NotificationStreamEvent`).
#[derive(Debug, Clone, serde::Deserialize)]
pub struct NotificationEvent {
    /// Inbox row id; also the stream cursor this event carries.
    pub id: types::Id,
    /// Notification kind (the spec 14 filter identifier).
    pub template_name: String,
    pub title: String,
    pub content: String,
    #[serde(default)]
    pub read_at: Option<chrono::DateTime<chrono::Utc>>,
    #[serde(default)]
    pub archived_at: Option<chrono::DateTime<chrono::Utc>>,
    pub created_at: chrono::DateTime<chrono::Utc>,
}

impl Client {
    /// Workspace build/status events (`GET /workspaces/{id}/events`, spec
    /// 21 section 2.2). Each event carries the build id as its cursor; on
    /// reconnect pass the last cursor as `last_event_id` for exact resume
    /// (the cursor build re-emits with its current state). Handle
    /// [`crate::StreamItem::Resync`] by re-querying `workspace_builds` before
    /// reconnecting.
    pub async fn watch_workspace_events(
        &self,
        workspace_id: types::Id,
        last_event_id: Option<types::Id>,
    ) -> Result<EventStream> {
        let cursor = last_event_id.map(|id| id.to_string());
        self.sse(
            &format!("/workspaces/{workspace_id}/events"),
            cursor.as_deref(),
        )
        .await
    }

    /// Own inbox deliveries (`GET /notifications/stream`, spec 21 section
    /// 2.2). Without a cursor only deliveries newer than the call baseline
    /// stream; with `last_event_id` the gap resumes exactly.
    pub async fn watch_notifications(
        &self,
        last_event_id: Option<types::Id>,
    ) -> Result<EventStream> {
        let cursor = last_event_id.map(|id| id.to_string());
        self.sse("/notifications/stream", cursor.as_deref()).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ErrorCode;
    use wiremock::matchers::{header, method, path, query_param, query_param_is_missing};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    /// A live replica and a stale-but-not-yet-reaped replica, shaped like
    /// the server's `GET /replicas` answer (spec 21 section 2.6).
    const REPLICA_BODY: &str = r#"{
        "count": 2,
        "replicas": [
            {
                "id": "018f5d3a-6c9f-7a2e-8b1d-4c5e6f7a8b9c",
                "name": "018f5d3a-6c9f-7a2e-8b1d-4c5e6f7a8b9c",
                "hostname": "replica-a",
                "version": "v0.1.0",
                "status": "ready",
                "healthy": true,
                "is_primary": true,
                "relay_address": "http://relay-a:3340",
                "started_at": "2026-01-01T00:00:00Z",
                "stopped_at": null,
                "heartbeat_at": "2026-01-01T00:00:05Z",
                "dead_after_seconds": 15
            },
            {
                "id": "018f5d3a-6c9f-7a2e-8b1d-4c5e6f7a8b9d",
                "name": "018f5d3a-6c9f-7a2e-8b1d-4c5e6f7a8b9d",
                "hostname": "replica-b",
                "version": "v0.1.0",
                "status": "ready",
                "healthy": false,
                "is_primary": true,
                "relay_address": null,
                "started_at": "2026-01-01T00:00:00Z",
                "stopped_at": null,
                "heartbeat_at": "2026-01-01T00:00:05Z",
                "dead_after_seconds": 15
            }
        ]
    }"#;

    #[tokio::test]
    async fn workspace_list_external_agent_query_is_tri_state_on_the_wire() {
        let server = MockServer::start().await;
        for value in [true, false] {
            Mock::given(method("GET"))
                .and(path("/api/v1/workspaces"))
                .and(query_param("has_external_agent", value.to_string()))
                .respond_with(
                    ResponseTemplate::new(200)
                        .set_body_json(json!({"items": [], "next_cursor": null})),
                )
                .expect(1)
                .mount(&server)
                .await;
        }
        Mock::given(method("GET"))
            .and(path("/api/v1/workspaces"))
            .and(query_param_is_missing("has_external_agent"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({"items": [], "next_cursor": null})),
            )
            .expect(1)
            .mount(&server)
            .await;

        let client = Client::new(server.uri(), "t");
        for value in [true, false] {
            client
                .workspaces(&ListWorkspacesQuery {
                    has_external_agent: Some(value),
                    ..ListWorkspacesQuery::default()
                })
                .await
                .expect("explicit external-agent filter");
        }
        client
            .workspaces(&ListWorkspacesQuery::default())
            .await
            .expect("absent filter stays absent");
    }

    #[tokio::test]
    async fn replicas_hits_api_prefix_and_decodes_the_registry_view() {
        let server = MockServer::start().await;
        let body: serde_json::Value = serde_json::from_str(REPLICA_BODY).expect("fixture json");
        Mock::given(method("GET"))
            .and(path("/api/v1/replicas"))
            .and(header("authorization", "Bearer ldv_at_test"))
            .respond_with(ResponseTemplate::new(200).set_body_json(body))
            .expect(1)
            .mount(&server)
            .await;
        let client = Client::new(server.uri(), "ldv_at_test");

        let response = client.replicas().await.expect("replicas call");
        assert_eq!(response.count, 2);
        let live = &response.replicas[0];
        assert_eq!(live.id.to_string(), "018f5d3a-6c9f-7a2e-8b1d-4c5e6f7a8b9c");
        assert_eq!(live.status, types::ReplicaStatus::Ready);
        assert!(live.healthy);
        assert_eq!(live.relay_address.as_deref(), Some("http://relay-a:3340"));
        assert_eq!(live.dead_after_seconds, 15);
        let stale = &response.replicas[1];
        assert!(!stale.healthy, "stale-before-reap reads unhealthy");
        assert_eq!(
            stale.status,
            types::ReplicaStatus::Ready,
            "reap has not run"
        );
        assert!(stale.relay_address.is_none());
        assert!(stale.stopped_at.is_none());
    }

    /// One projected build resource with a ready, connected agent exposing a
    /// `code-server` app, shaped like the server's `GET /builds/{id}/resources`
    /// fan-out (extra `workspace_*` keys ride along and are ignored).
    const BUILD_RESOURCES_BODY: &str = r#"[
        {
            "id": "018f5d3a-6c9f-7a2e-8b1d-4c5e6f7a8b9c",
            "workspace_id": "018f5d3a-6c9f-7a2e-8b1d-4c5e6f7a8b90",
            "workspace_build_id": "018f5d3a-6c9f-7a2e-8b1d-4c5e6f7a8b91",
            "job_id": "018f5d3a-6c9f-7a2e-8b1d-4c5e6f7a8b92",
            "transition": "start",
            "kind": "docker_container",
            "name": "dev",
            "hidden": false,
            "icon": "",
            "agents": [
                {
                    "id": "018f5d3a-6c9f-7a2e-8b1d-4c5e6f7a8b93",
                    "parent_id": null,
                    "name": "agent-1",
                    "resource_id": "018f5d3a-6c9f-7a2e-8b1d-4c5e6f7a8b9c",
                    "instance_id": "",
                    "architecture": "amd64",
                    "operating_system": "linux",
                    "directory": "/home/dev",
                    "expanded_directory": "/home/dev",
                    "version": "0.1.0",
                    "connection_timeout_seconds": 120,
                    "first_connected_at": "2026-01-01T00:01:00Z",
                    "last_connected_at": "2026-01-01T00:02:00Z",
                    "disconnected_at": null,
                    "started_at": "2026-01-01T00:01:00Z",
                    "ready_at": "2026-01-01T00:01:05Z",
                    "status": "connected",
                    "lifecycle_state": "ready",
                    "health": {"healthy": true, "reason": ""},
                    "environment_variables": {},
                    "apps": [
                        {
                            "id": "018f5d3a-6c9f-7a2e-8b1d-4c5e6f7a8b94",
                            "slug": "code-server",
                            "url": null,
                            "external": false,
                            "display_name": "code-server",
                            "command": null,
                            "icon": "/icon/code.svg",
                            "subdomain": false,
                            "subdomain_name": null,
                            "sharing_level": "owner",
                            "healthcheck": null,
                            "health": "disabled",
                            "group": null,
                            "hidden": false,
                            "open_in": "slim_window",
                            "tooltip": "",
                            "statuses": []
                        }
                    ],
                    "log_sources": [],
                    "scripts": [],
                    "metadata": [],
                    "subsystems": [],
                    "display_apps": [],
                    "troubleshooting_url": "",
                    "logs_length": 0,
                    "logs_overflowed": false,
                    "created_at": "2026-01-01T00:00:00Z",
                    "updated_at": "2026-01-01T00:00:00Z"
                }
            ],
            "metadata": [],
            "daily_cost_credits": null,
            "daily_cost_ms": 0,
            "created_at": "2026-01-01T00:00:00Z"
        }
    ]"#;

    #[tokio::test]
    async fn build_resources_hits_the_subresource_and_decodes_the_fanout() {
        let server = MockServer::start().await;
        let build_id =
            types::Id::parse_str("018f5d3a-6c9f-7a2e-8b1d-4c5e6f7a8b91").expect("build id");
        Mock::given(method("GET"))
            .and(path(format!("/api/v1/builds/{build_id}/resources")))
            .and(header("authorization", "Bearer ldv_at_test"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(
                    serde_json::from_str::<serde_json::Value>(BUILD_RESOURCES_BODY)
                        .expect("fixture json"),
                ),
            )
            .expect(1)
            .mount(&server)
            .await;
        let client = Client::new(server.uri(), "ldv_at_test");

        let resources = client.build_resources(build_id).await.expect("resources");
        assert_eq!(resources.len(), 1);
        let resource = &resources[0];
        assert_eq!(resource.kind, "docker_container");
        assert_eq!(resource.name, "dev");
        assert_eq!(resource.transition, types::Transition::Start);
        assert_eq!(resource.daily_cost_credits, None);
        assert_eq!(resource.daily_cost_ms, Some(0));
        assert_eq!(resource.agents.len(), 1);
        let agent = &resource.agents[0];
        assert_eq!(agent.lifecycle_state, types::AgentLifecycle::Ready);
        assert_eq!(agent.status, types::AgentConnectionStatus::Connected);
        assert_eq!(agent.apps[0].slug, "code-server");
    }

    #[tokio::test]
    async fn build_resources_answer_an_empty_array_before_projection() {
        let server = MockServer::start().await;
        let build_id =
            types::Id::parse_str("018f5d3a-6c9f-7a2e-8b1d-4c5e6f7a8b91").expect("build id");
        Mock::given(method("GET"))
            .and(path(format!("/api/v1/builds/{build_id}/resources")))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([])))
            .expect(1)
            .mount(&server)
            .await;
        let client = Client::new(server.uri(), "ldv_at_test");
        assert!(
            client
                .build_resources(build_id)
                .await
                .expect("empty")
                .is_empty(),
            "unprojected builds answer []"
        );
    }

    #[tokio::test]
    async fn replicas_decodes_the_forbidden_envelope_for_non_owners() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/v1/replicas"))
            .respond_with(ResponseTemplate::new(403).set_body_json(serde_json::json!({
                "message": "You do not have permission to perform this action.",
                "detail": null,
                "validations": [],
                "code": "FORBIDDEN",
                "request_id": "018f5d3a-6c9f-7a2e-8b1d-000000000000",
            })))
            .mount(&server)
            .await;
        let client = Client::new(server.uri(), "ldv_at_test");

        let error = client.replicas().await.expect_err("403 for members");
        match error {
            crate::Error::Api { status, error } => {
                assert_eq!(status, 403);
                assert_eq!(error.code, ErrorCode::Forbidden);
            }
            other => panic!("expected a decoded api error, got {other:?}"),
        }
    }
}
