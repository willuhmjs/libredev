//! Typed client for value-free workspace build-secret metadata.
//!
//! Mirrors `GET /builds/{buildId}/secrets` mounted by the server's build
//! router. The call requires the same `read` scope and parent-workspace read
//! RBAC as the build detail route. Unknown, cross-organization, and invisible
//! builds answer `404`; a readable build with no secret rows answers `[]`.
//!
//! The shared DTO contains metadata only. There is intentionally no client
//! method for plaintext, ciphertext, stored envelopes, or key versions, and
//! the existing build-secret write/encryption path is unchanged.

use crate::types::Id;
use crate::{Client, Result};

pub use crate::types::builds::WorkspaceBuildSecretView;

impl Client {
    /// List metadata for one build (`GET /builds/{buildId}/secrets`).
    ///
    /// Returns only ids, build/workspace coordinates, names, delivery-target
    /// metadata, source/cleared state, and timestamps. Secret values and
    /// ciphertext are never part of the request or response DTO.
    pub async fn list_build_secrets(
        &self,
        build_id: Id,
    ) -> Result<Vec<WorkspaceBuildSecretView>> {
        self.get(
            format!("/builds/{build_id}/secrets"),
            None::<serde_json::Value>,
        )
        .await
    }
}
