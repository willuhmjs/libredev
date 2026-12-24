//! Production mesh dial for the agent-local API.
//!
//! The debug-log route has already completed its workspace-`read` gate. This
//! provider repeats that decision against the authoritative agent facts before
//! minting a short-lived grant, then presents the grant on the server's normal
//! authenticated mesh dial connection. It never uses the workspace-app dial or
//! an agent credential: the only credential on the wire is the scoped user
//! dial grant, and it is bound to this exact user/workspace/agent tuple.

use async_trait::async_trait;
use axum::http::StatusCode;
use libredev_mesh::dial::{
    AGENT_LOCAL_API_SERVICE, DialError, DialRejectCode, Dialer, MeshStream,
};
use libredev_mesh_proto::dial::DialScope;
use uuid::Uuid;

use crate::agents::debug_proxy::{AgentLocalApiDial, DuplexStream};
use crate::authn::store::{Role, UserRecord};
use crate::terminal_auth::DialAuthorizer;
use crate::terminal_mesh::DialMintError;

/// Mesh-backed production implementation of [`AgentLocalApiDial`].
///
/// The coordinator is the same leader-installed instance used by terminal and
/// app dials. A grant is session-bound to the agent's current coordination
/// nonce; with no live session the provider fails closed rather than signing
/// an unbound credential.
#[derive(Clone)]
pub struct MeshAgentLocalApiDial {
    dialer: Dialer,
    authorizer: DialAuthorizer,
    coordinator: libredev_mesh::Coordinator,
}

impl MeshAgentLocalApiDial {
    /// Compose the production provider from the existing mesh dial side,
    /// shared dial authorizer, and leader's coordinator.
    #[must_use]
    pub fn new(
        dialer: Dialer,
        authorizer: DialAuthorizer,
        coordinator: libredev_mesh::Coordinator,
    ) -> Self {
        Self {
            dialer,
            authorizer,
            coordinator,
        }
    }

    async fn dial(
        &self,
        user: &UserRecord,
        token_scope: Option<crate::authorization::model::Scope>,
        workspace_id: Uuid,
        agent_id: Uuid,
    ) -> Result<MeshStream, DialError> {
        let scope = DialScope::agent_local_api(agent_id, workspace_id);
        let nonce = self
            .coordinator
            .node_session_nonce(agent_id)
            .map(|nonce| libredev_mesh::ws::encode_session_nonce(&nonce))
            .ok_or_else(|| {
                DialError::unavailable(
                    "the agent has no live coordination session for its local API",
                )
            })?;
        let ticket = self
            .authorizer
            .authorize_and_mint_scoped_read(
                user.id,
                user.role == Role::Owner,
                scope,
                token_scope,
                nonce,
            )
            .await
            .map_err(mint_failure)?;
        self.dialer
            .dial_with_grant(
                agent_id,
                AGENT_LOCAL_API_SERVICE,
                user.id,
                ticket.jwt,
            )
            .await
    }
}

#[async_trait]
impl AgentLocalApiDial for MeshAgentLocalApiDial {
    async fn dial_local_api(
        &self,
        user: &UserRecord,
        token_scope: Option<crate::authorization::model::Scope>,
        workspace_id: Uuid,
        agent_id: Uuid,
    ) -> Result<Box<dyn DuplexStream>, DialError> {
        self.dial(user, token_scope, workspace_id, agent_id)
            .await
            .map(|stream| Box::new(stream) as Box<dyn DuplexStream>)
    }
}

/// Keep authorization and liveness distinctions without allowing a mint/store
/// error or a peer-controlled string to become a credential-bearing response.
fn mint_failure(error: DialMintError) -> DialError {
    match error.0 {
        StatusCode::FORBIDDEN => DialError::refused(
            DialRejectCode::NotPermitted,
            "workspace read authorization was denied",
        ),
        StatusCode::SERVICE_UNAVAILABLE => {
            DialError::unavailable("the agent is not connected")
        }
        _ => DialError::unavailable(
            "the agent local-API grant could not be authorized",
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mint_failures_do_not_reflect_credential_material() {
        let token = "ldv_ag_0123456789ab_superprivate";
        let error = mint_failure(DialMintError::internal(token));
        let rendered = error.to_string();
        assert!(!rendered.contains(token), "{rendered}");
        assert!(rendered.contains("could not be authorized"), "{rendered}");

        let denied = mint_failure(DialMintError::forbidden(token));
        assert!(!denied.to_string().contains(token));
        let gone = mint_failure(DialMintError::agent_gone());
        assert!(matches!(gone, DialError::Unavailable { .. }));
    }
}
