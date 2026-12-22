//! One method per spec 02 endpoint group, grouped by `impl Client` block.
//! Paths are relative to `/api/v1`; ids are `types::Id` (UUIDv7).

use crate::types;
use crate::{Client, EventStream, Result};
use serde::Serialize;
use serde_json::json;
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

/// `GET /workspaces` filters: cursor plus exact-match `owner` username
/// (`me` selects the caller) and workspace `name`.
#[derive(Debug, Default, Clone, Serialize)]
pub struct ListWorkspacesQuery {
    #[serde(flatten)]
    pub cursor: Cursor,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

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
    pub async fn mfa_rotate_recovery_codes(&self) -> Result<types::RecoveryCodes> {
        self.post_empty("/auth/mfa/recovery-codes").await
    }

    /// List registered passkeys (`GET /auth/webauthn/passkeys`).
    pub async fn list_passkeys(&self) -> Result<Vec<types::Passkey>> {
        self.get("/auth/webauthn/passkeys", None::<ListQuery>).await
    }

    /// Begin a WebAuthn registration (`POST /auth/passkey/begin`); payload
    /// shapes stay opaque (protocol JSON).
    pub async fn passkey_begin(&self, name: &str) -> Result<serde_json::Value> {
        self.post("/auth/passkey/begin", &json!({ "name": name }))
            .await
    }

    /// Finish a WebAuthn registration (`POST /auth/passkey/finish`).
    pub async fn passkey_finish(&self, assertion: &serde_json::Value) -> Result<types::Passkey> {
        self.post("/auth/passkey/finish", assertion).await
    }

    /// Delete a passkey (`DELETE /auth/webauthn/passkeys/{id}`).
    pub async fn delete_passkey(&self, id: &str) -> Result<()> {
        self.delete_unit(&format!("/auth/webauthn/passkeys/{id}"))
            .await
    }

    /// Owner recovery: clear a user's MFA factors
    /// (`DELETE /auth/mfa/factors/{user_id}`); step-up freshness is enforced
    /// server-side with a 428 challenge.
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

    // ---- tokens ----

    /// Tokens owned by the caller (`GET /users/me/tokens`).
    pub async fn list_tokens(&self) -> Result<Vec<types::AuthToken>> {
        self.get("/users/me/tokens", None::<ListQuery>).await
    }

    /// Create a token; the secret is returned once (`POST /users/me/tokens`).
    pub async fn create_token(
        &self,
        request: &types::CreateTokenRequest,
    ) -> Result<types::CreateTokenResponse> {
        self.post("/users/me/tokens", request).await
    }

    /// Inspect one token (`GET /tokens/{id}`).
    pub async fn token(&self, id: &str) -> Result<types::AuthToken> {
        self.get(&format!("/tokens/{id}"), None::<ListQuery>).await
    }

    /// Revoke a token (`DELETE /tokens/{id}`).
    pub async fn delete_token(&self, id: &str) -> Result<()> {
        self.delete_unit(&format!("/tokens/{id}")).await
    }

    /// Expire a token at end of current use (`POST /tokens/{id}/expire`).
    pub async fn expire_token(&self, id: &str) -> Result<()> {
        self.post_empty_unit(&format!("/tokens/{id}/expire")).await
    }

    /// Token lifetime policy (`GET /token-policy`).
    pub async fn token_policy(&self) -> Result<types::TokenConfig> {
        self.get("/token-policy", None::<ListQuery>).await
    }

    /// Update token lifetime policy (`PUT /token-policy`).
    pub async fn set_token_policy(
        &self,
        policy: &types::TokenConfig,
    ) -> Result<types::TokenConfig> {
        self.put("/token-policy", policy).await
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

    /// Activate or suspend a user (`POST /users/{id}/status`).
    pub async fn set_user_status(
        &self,
        id: types::Id,
        status: types::UserStatus,
    ) -> Result<types::User> {
        self.post(&format!("/users/{id}/status"), &json!({ "status": status }))
            .await
    }

    /// Caller's own record (`GET /users/me`).
    pub async fn me(&self) -> Result<types::User> {
        self.get("/users/me", None::<ListQuery>).await
    }

    // ---- organizations, members, groups, quotas ----

    /// List organizations (`GET /organizations`).
    pub async fn organizations(&self, cursor: &Cursor) -> Result<types::Page<types::Organization>> {
        self.get("/organizations", Some(cursor)).await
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

    /// Delete an organization (`DELETE /organizations/{id}`).
    pub async fn delete_organization(&self, id: types::Id) -> Result<()> {
        self.delete_unit(&format!("/organizations/{id}")).await
    }

    /// Members of an organization (`GET /organizations/{id}/members`).
    pub async fn organization_members(
        &self,
        id: types::Id,
        cursor: &Cursor,
    ) -> Result<types::Page<types::OrganizationMember>> {
        self.get(&format!("/organizations/{id}/members"), Some(cursor))
            .await
    }

    /// Add a member (`POST /organizations/{id}/members`).
    pub async fn add_organization_member(
        &self,
        id: types::Id,
        request: &types::AddOrganizationMember,
    ) -> Result<types::OrganizationMember> {
        self.post(&format!("/organizations/{id}/members"), request)
            .await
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

    /// Groups in an organization (`GET /organizations/{id}/groups`).
    pub async fn groups(
        &self,
        organization_id: types::Id,
        cursor: &Cursor,
    ) -> Result<types::Page<types::Group>> {
        self.get(
            &format!("/organizations/{organization_id}/groups"),
            Some(cursor),
        )
        .await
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

    /// Replace group membership (`PUT /groups/{id}/members`).
    pub async fn set_group_members(
        &self,
        id: types::Id,
        request: &types::GroupMembersRequest,
    ) -> Result<Vec<types::UserRef>> {
        self.put(&format!("/groups/{id}/members"), request).await
    }

    /// Quota policies for an organization (`GET /organizations/{id}/quotas`,
    /// decision F5).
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

    /// Upsert a quota policy (`PUT /organizations/{id}/quotas`).
    pub async fn put_quota_policy(
        &self,
        organization_id: types::Id,
        request: &types::UpdateQuotaPolicy,
    ) -> Result<types::QuotaPolicy> {
        self.put(&format!("/organizations/{organization_id}/quotas"), request)
            .await
    }

    /// One user's effective quota state in an organization
    /// (`GET /users/{user}/quota?organization_id=`, R3.2).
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

    /// Per-workspace quota state for a user in an organization
    /// (`GET /users/{user}/workspace-quota?organization_id=`, R3.2).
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

    /// List templates (`GET /templates`, optional org filter).
    pub async fn templates(&self, query: &ListQuery) -> Result<types::Page<types::Template>> {
        self.get("/templates", Some(query)).await
    }

    /// Create a template (`POST /templates`).
    pub async fn create_template(
        &self,
        request: &types::CreateTemplateRequest,
    ) -> Result<types::Template> {
        self.post("/templates", request).await
    }

    /// Fetch a template (`GET /templates/{id}`).
    pub async fn template(&self, id: types::Id) -> Result<types::Template> {
        self.get(&format!("/templates/{id}"), None::<ListQuery>)
            .await
    }

    /// Update a template (`PATCH /templates/{id}`).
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

    /// Versions of a template (`GET /templates/{id}/versions`).
    pub async fn template_versions(
        &self,
        id: types::Id,
        cursor: &Cursor,
    ) -> Result<types::Page<types::TemplateVersion>> {
        self.get(&format!("/templates/{id}/versions"), Some(cursor))
            .await
    }

    /// Create a version from an uploaded file (`POST /templates/{id}/versions`).
    pub async fn create_template_version(
        &self,
        id: types::Id,
        request: &types::CreateTemplateVersionRequest,
    ) -> Result<types::TemplateVersion> {
        self.post(&format!("/templates/{id}/versions"), request)
            .await
    }

    /// Fetch a version (`GET /versions/{id}`).
    pub async fn template_version(&self, id: types::Id) -> Result<types::TemplateVersion> {
        self.get(&format!("/versions/{id}"), None::<ListQuery>)
            .await
    }

    /// Patch a version (rename / archive) (`PATCH /versions/{id}`).
    pub async fn update_template_version(
        &self,
        id: types::Id,
        patch: &serde_json::Value,
    ) -> Result<types::TemplateVersion> {
        self.patch(&format!("/versions/{id}"), patch).await
    }

    /// Parameter schema document (`GET /versions/{id}/parameters`).
    pub async fn template_version_parameters(
        &self,
        id: types::Id,
    ) -> Result<Vec<types::TemplateVersionParameter>> {
        self.get(&format!("/versions/{id}/parameters"), None::<ListQuery>)
            .await
    }

    /// Cancel an in-flight import (`POST /versions/{id}/cancel`).
    pub async fn cancel_template_version(&self, id: types::Id) -> Result<()> {
        self.post_empty(&format!("/versions/{id}/cancel")).await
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
    /// build; returns the build).
    pub async fn delete_workspace(&self, id: types::Id) -> Result<Build> {
        let path = format!("/workspaces/{id}");
        self.json(
            reqwest::Method::DELETE,
            path,
            None::<serde_json::Value>,
            None,
        )
        .await
    }

    /// Claim a ready prebuild (`POST /workspaces/claim-prebuild`).
    pub async fn claim_prebuild(&self, request: &ClaimPrebuildRequest) -> Result<types::Workspace> {
        self.post("/workspaces/claim-prebuild", request).await
    }

    /// Usage ping (`POST /workspaces/{id}/usage`, decision F5).
    pub async fn workspace_usage(&self, id: types::Id, ping: &types::UsagePing) -> Result<()> {
        self.post_unit(&format!("/workspaces/{id}/usage"), ping)
            .await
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

    /// Extend the deadline (`POST /workspaces/{id}/extend`).
    pub async fn extend_workspace(
        &self,
        id: types::Id,
        request: &types::ExtendWorkspaceRequest,
    ) -> Result<types::Workspace> {
        self.post(&format!("/workspaces/{id}/extend"), request)
            .await
    }

    /// Favorite a workspace (`PUT /workspaces/{id}/favorite`).
    pub async fn favorite_workspace(&self, id: types::Id) -> Result<()> {
        self.put_empty_unit(&format!("/workspaces/{id}/favorite"))
            .await
    }

    /// Unfavorite a workspace (`DELETE /workspaces/{id}/favorite`).
    pub async fn unfavorite_workspace(&self, id: types::Id) -> Result<()> {
        self.delete_unit(&format!("/workspaces/{id}/favorite"))
            .await
    }

    /// Builds of a workspace (`GET /workspaces/{id}/builds`).
    pub async fn workspace_builds(
        &self,
        id: types::Id,
        cursor: &Cursor,
    ) -> Result<types::Page<Build>> {
        self.get(&format!("/workspaces/{id}/builds"), Some(cursor))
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

    /// Resources of a build (`GET /builds/{id}/resources`).
    pub async fn build_resources(&self, id: types::Id) -> Result<Vec<types::Resource>> {
        self.get(&format!("/builds/{id}/resources"), None::<ListQuery>)
            .await
    }

    /// Effective parameters of a build (`GET /builds/{id}/parameters`).
    pub async fn build_parameters(&self, id: types::Id) -> Result<Vec<BuildParameter>> {
        self.get(&format!("/builds/{id}/parameters"), None::<ListQuery>)
            .await
    }

    // ---- agents & apps ----

    /// Agent detail (`GET /agents/{id}`).
    pub async fn agent(&self, id: types::Id) -> Result<types::Agent> {
        self.get(&format!("/agents/{id}"), None::<ListQuery>).await
    }

    /// Agent startup logs (`GET /agents/{id}/startup-logs`).
    pub async fn agent_startup_logs(&self, id: types::Id) -> Result<Vec<types::AgentLog>> {
        self.get(&format!("/agents/{id}/startup-logs"), None::<ListQuery>)
            .await
    }

    /// Signed host token for the app/terminal URL space
    /// (`POST /apps/host-token`).
    pub async fn app_host_token(
        &self,
        workspace_id: types::Id,
        agent_id: Option<types::Id>,
        slug: Option<&str>,
    ) -> Result<types::AppHostToken> {
        self.post(
            "/apps/host-token",
            &json!({ "workspace_id": workspace_id, "agent_id": agent_id, "slug": slug }),
        )
        .await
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
    pub async fn provisioners(&self, query: &ListQuery) -> Result<Vec<types::Provisioner>> {
        self.get("/provisioners", Some(query)).await
    }

    /// Provisioner keys (`GET /provisioners/keys`).
    pub async fn provisioner_keys(
        &self,
        cursor: &Cursor,
    ) -> Result<types::Page<types::ProvisionerKey>> {
        self.get("/provisioners/keys", Some(cursor)).await
    }

    /// Create a key; the secret is returned once (`POST /provisioners/keys`).
    pub async fn create_provisioner_key(
        &self,
        request: &types::CreateProvisionerKey,
    ) -> Result<types::CreatedProvisionerKey> {
        self.post("/provisioners/keys", request).await
    }

    /// Delete a key (`DELETE /provisioners/keys/{id}`).
    pub async fn delete_provisioner_key(&self, id: types::Id) -> Result<()> {
        self.delete_unit(&format!("/provisioners/keys/{id}")).await
    }

    /// Exchange a key for a daemon token (`POST /provisioners/keys/{id}/token`).
    pub async fn provisioner_token(&self, id: types::Id) -> Result<types::ProvisionerToken> {
        self.post_empty(&format!("/provisioners/keys/{id}/token"))
            .await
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

    /// Mark one inbox row read or unread (`PUT /notifications/inbox/{id}/read`).
    pub async fn mark_inbox_read(&self, id: types::Id, read: bool) -> Result<()> {
        self.put_unit(
            &format!("/notifications/inbox/{id}/read"),
            &types::MarkInboxRead { read },
        )
        .await
    }

    /// Mark the whole inbox read (`PUT /notifications/inbox/read-all`).
    pub async fn mark_inbox_read_all(&self) -> Result<()> {
        self.put_empty_unit("/notifications/inbox/read-all").await
    }

    /// Notification preferences (`GET /users/me/notification-preferences`).
    pub async fn notification_preferences(&self) -> Result<Vec<types::NotificationPreference>> {
        self.get("/users/me/notification-preferences", None::<ListQuery>)
            .await
    }

    /// Update preferences (`PUT /users/me/notification-preferences`).
    pub async fn put_notification_preferences(
        &self,
        update: &types::NotificationPreferencesUpdate,
    ) -> Result<Vec<types::NotificationPreference>> {
        self.put("/users/me/notification-preferences", update).await
    }

    // ---- vault (user secrets) ----

    /// List secrets (`GET /users/me/secrets`); values never come back.
    pub async fn vault_secrets(&self, cursor: &Cursor) -> Result<types::Page<types::VaultSecret>> {
        self.get("/users/me/secrets", Some(cursor)).await
    }

    /// Create a secret (`POST /users/me/secrets`).
    pub async fn create_vault_secret(
        &self,
        request: &types::CreateVaultSecretRequest,
    ) -> Result<types::VaultSecret> {
        self.post("/users/me/secrets", request).await
    }

    /// Fetch one secret row (`GET /users/me/secrets/{name}`).
    pub async fn vault_secret(&self, name: &str) -> Result<types::VaultSecret> {
        self.get(&format!("/users/me/secrets/{name}"), None::<ListQuery>)
            .await
    }

    /// Update a secret (`PATCH /users/me/secrets/{name}`).
    pub async fn update_vault_secret(
        &self,
        name: &str,
        request: &types::UpdateVaultSecretRequest,
    ) -> Result<types::VaultSecret> {
        self.patch(&format!("/users/me/secrets/{name}"), request)
            .await
    }

    /// Delete a secret (`DELETE /users/me/secrets/{name}`).
    pub async fn delete_vault_secret(&self, name: &str) -> Result<()> {
        self.delete_unit(&format!("/users/me/secrets/{name}")).await
    }

    // ---- edges ----

    /// Edge inventory (`GET /edges`).
    pub async fn edges(&self) -> Result<Vec<types::Edge>> {
        self.get("/edges", None::<ListQuery>).await
    }

    /// Register an edge (`POST /edges`).
    pub async fn create_edge(&self, request: &types::CreateEdgeRequest) -> Result<types::Edge> {
        self.post("/edges", request).await
    }

    /// Update an edge (`PATCH /edges/{id}`).
    pub async fn update_edge(
        &self,
        id: types::Id,
        request: &types::UpdateEdgeRequest,
    ) -> Result<types::Edge> {
        self.patch(&format!("/edges/{id}"), request).await
    }

    /// Deregister an edge (`DELETE /edges/{id}`).
    pub async fn delete_edge(&self, id: types::Id) -> Result<()> {
        self.delete_unit(&format!("/edges/{id}")).await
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

    // ---- meta ----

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
    use wiremock::matchers::{header, method, path};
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
