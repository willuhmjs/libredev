//! Typed client for the mounted OAuth2 provider administration routes.
//!
//! The routes in this module are the `/api/v1/oauth2` management surface:
//! deployment settings, organization-scoped client CRUD with an additive
//! secret inventory (list metadata, mint replacements, retire one
//! credential at a time), and subject-scoped grant listing/revocation.
//! They are not the RFC provider data plane at root `/oauth2`.
//!
//! Client reads require the `oauth2_app:manage` scope and organization
//! access; mutations additionally require the organization `oauth2_app`
//! RBAC permission. Settings updates require `deployment:update` and
//! deployment RBAC. The shared client response handling preserves the
//! server's 400/403/404 API envelopes.
//!
//! Plaintext client secrets are returned only by
//! [`Client::create_oauth2_client`] and [`Client::rotate_oauth2_client_secret`].
//! Rotation is ADDITIVE: it mints a replacement while existing unexpired
//! credentials keep verifying; retire the predecessor with
//! [`Client::retire_oauth2_client_secret`] once integrations have moved.
//! Do not log the returned secret or place it in a command argument or
//! shell history.

use crate::types::oauth2::{
    CreateOAuth2ClientRequest, CreatedOAuth2Client, OAuth2Client, OAuth2ClientSecretMetadata,
    OAuth2ClientSecretRotation, OAuth2ClientSecretsResponse, OAuth2ClientsResponse, OAuth2Grant,
    OAuth2GrantsResponse, OAuth2ProviderSettings, OAuth2RevocationSummary,
    UpdateOAuth2ClientRequest,
};
use crate::{Client, Result, types};
use std::fmt::Write as _;

impl Client {
    /// Read the provider enablement and dynamic-registration switches
    /// (`GET /oauth2/settings`). This route remains mounted while the provider
    /// is disabled so an operator can enable it.
    pub async fn get_oauth2_provider_settings(&self) -> Result<OAuth2ProviderSettings> {
        self.get("/oauth2/settings", None::<serde_json::Value>)
            .await
    }

    /// Replace both provider switches (`PUT /oauth2/settings`).
    ///
    /// The server requires `deployment:update` and deployment-update RBAC.
    pub async fn update_oauth2_provider_settings(
        &self,
        settings: &OAuth2ProviderSettings,
    ) -> Result<OAuth2ProviderSettings> {
        self.put("/oauth2/settings", settings).await
    }

    /// List clients in an organization (`GET /oauth2/clients`).
    ///
    /// The organization id is sent as the required `organization_id` query
    /// parameter. The response contains metadata and `has_secret`, never a
    /// plaintext client secret.
    pub async fn list_oauth2_clients(
        &self,
        organization_id: types::Id,
    ) -> Result<Vec<OAuth2Client>> {
        let response: OAuth2ClientsResponse = self
            .get("/oauth2/clients", Some(organization_query(organization_id)))
            .await?;
        Ok(response.clients)
    }

    /// Create an organization client (`POST /oauth2/clients`).
    ///
    /// A confidential client's one-time secret is present in the returned
    /// [`CreatedOAuth2Client`]; a public client omits it. Keep the secret out of
    /// logs, command arguments, and shell history.
    pub async fn create_oauth2_client(
        &self,
        organization_id: types::Id,
        request: &CreateOAuth2ClientRequest,
    ) -> Result<CreatedOAuth2Client> {
        self.json(
            reqwest::Method::POST,
            "/oauth2/clients".to_owned(),
            Some(organization_query(organization_id)),
            Some(json_body(request)),
        )
        .await
    }

    /// Get one organization client (`GET /oauth2/clients/{client_id}`).
    pub async fn get_oauth2_client(
        &self,
        organization_id: types::Id,
        client_id: &str,
    ) -> Result<OAuth2Client> {
        self.get(
            client_path(client_id, ""),
            Some(organization_query(organization_id)),
        )
        .await
    }

    /// Replace the editable metadata of an organization client
    /// (`PATCH /oauth2/clients/{client_id}`).
    ///
    /// The response is metadata with `has_secret`; it does not return a new
    /// plaintext secret. Use [`Client::rotate_oauth2_client_secret`] explicitly
    /// for rotation.
    pub async fn update_oauth2_client(
        &self,
        organization_id: types::Id,
        client_id: &str,
        request: &UpdateOAuth2ClientRequest,
    ) -> Result<OAuth2Client> {
        self.json(
            reqwest::Method::PATCH,
            client_path(client_id, ""),
            Some(organization_query(organization_id)),
            Some(json_body(request)),
        )
        .await
    }

    /// Delete an organization client (`DELETE /oauth2/clients/{client_id}`).
    pub async fn delete_oauth2_client(
        &self,
        organization_id: types::Id,
        client_id: &str,
    ) -> Result<()> {
        self.unit(
            reqwest::Method::DELETE,
            client_path(client_id, ""),
            Some(organization_query(organization_id)),
            None,
        )
        .await
    }

    /// Rotate a confidential client's secret
    /// (`POST /oauth2/clients/{client_id}/secret`).
    ///
    /// Rotation is ADDITIVE: the call MINTS a replacement credential while
    /// every existing unexpired secret keeps authenticating, so integrators
    /// can move to the new secret before the old one is retired (grace
    /// window). Retire the predecessor through
    /// [`Client::retire_oauth2_client_secret`]. The returned DTO is the
    /// explicit one-time-secret response. Public clients are rejected by the
    /// server. Do not log the secret or put it in a command argument or
    /// shell history.
    pub async fn rotate_oauth2_client_secret(
        &self,
        organization_id: types::Id,
        client_id: &str,
    ) -> Result<OAuth2ClientSecretRotation> {
        self.json(
            reqwest::Method::POST,
            client_path(client_id, "/secret"),
            Some(organization_query(organization_id)),
            None,
        )
        .await
    }

    /// List a client's credential inventory
    /// (`GET /oauth2/clients/{client_id}/secrets`).
    ///
    /// Metadata only — each row carries the inventory id, the masked
    /// display form (never a usable secret), and the created/last-used
    /// timestamps, newest first. `last_used_at` advances whenever the
    /// credential authenticates a client, so it answers "is this secret
    /// still in use?" before retirement.
    pub async fn list_oauth2_client_secrets(
        &self,
        organization_id: types::Id,
        client_id: &str,
    ) -> Result<Vec<OAuth2ClientSecretMetadata>> {
        let response: OAuth2ClientSecretsResponse = self
            .get(
                client_path(client_id, "/secrets"),
                Some(organization_query(organization_id)),
            )
            .await?;
        Ok(response.secrets)
    }

    /// Retire ONE credential
    /// (`DELETE /oauth2/clients/{client_id}/secrets/{secret_id}`).
    ///
    /// Revokes exactly the live grants issued through that secret (their
    /// `app_secret_id` lineage, refresh successors included); tokens minted
    /// under the client's other credentials survive. Unknown ids answer 404
    /// without revealing whether the row exists under another client.
    pub async fn retire_oauth2_client_secret(
        &self,
        organization_id: types::Id,
        client_id: &str,
        secret_id: types::Id,
    ) -> Result<()> {
        self.unit(
            reqwest::Method::DELETE,
            client_path(client_id, &format!("/secrets/{secret_id}")),
            Some(organization_query(organization_id)),
            None,
        )
        .await
    }

    /// List applications authorized by a subject (`GET /oauth2/grants`).
    ///
    /// `None` and `Some("me")` select the authenticated caller. A user id or
    /// exact username selects another subject only for a site owner; the server
    /// returns 403 for other cross-subject reads and 404 for unknown subjects.
    /// Revocation methods below always act on the authenticated caller and do
    /// not accept a subject parameter.
    pub async fn list_oauth2_grants(&self, user_id: Option<&str>) -> Result<Vec<OAuth2Grant>> {
        let response: OAuth2GrantsResponse = self
            .get(
                "/oauth2/grants",
                Some(serde_json::json!({ "user_id": user_id })),
            )
            .await?;
        Ok(response.grants)
    }

    /// Revoke the authenticated caller's grants to one application
    /// (`DELETE /oauth2/grants/{client_id}`).
    ///
    /// This route has no `user_id` parameter: revocation is subject-scoped by
    /// construction and returns the number of grants and codes removed.
    pub async fn revoke_oauth2_grants(&self, client_id: &str) -> Result<OAuth2RevocationSummary> {
        self.json(
            reqwest::Method::DELETE,
            format!("/oauth2/grants/{}", encode_path_segment(client_id)),
            None::<serde_json::Value>,
            None,
        )
        .await
    }

    /// Revoke all applications for the authenticated caller
    /// (`DELETE /oauth2/grants`). This is an explicit all-apps purge, not a
    /// cross-subject operation.
    pub async fn revoke_all_oauth2_grants(&self) -> Result<OAuth2RevocationSummary> {
        self.json(
            reqwest::Method::DELETE,
            "/oauth2/grants".to_owned(),
            None::<serde_json::Value>,
            None,
        )
        .await
    }
}

fn organization_query(organization_id: types::Id) -> serde_json::Value {
    serde_json::json!({ "organization_id": organization_id })
}

fn json_body(body: &impl serde::Serialize) -> serde_json::Value {
    serde_json::to_value(body).expect("OAuth2 request bodies are serializable")
}

fn client_path(client_id: &str, suffix: &str) -> String {
    format!("/oauth2/clients/{}{suffix}", encode_path_segment(client_id))
}

/// Keep a caller-supplied client id inside one URL path segment.
fn encode_path_segment(value: &str) -> String {
    let mut encoded = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                encoded.push(char::from(byte));
            }
            other => {
                let _ = write!(encoded, "%{other:02X}");
            }
        }
    }
    encoded
}

#[cfg(test)]
mod tests {
    use super::encode_path_segment;

    #[test]
    fn client_ids_cannot_escape_their_path_segment() {
        assert_eq!(encode_path_segment("client/a?b#c"), "client%2Fa%3Fb%23c");
        assert_eq!(encode_path_segment("client-safe_1~"), "client-safe_1~");
    }
}
