//! Authentication credentials, browser sessions, and HTTP mounts.

pub mod cookies;
pub(crate) mod account_credentials;
mod handlers;
pub mod middleware;
pub mod passwords;
pub mod pg_store;
pub mod rotation;
#[cfg(test)]
mod scope_contract;
pub mod service;
pub mod store;
pub mod tokens;

pub use handlers::auth_router;
pub use middleware::{AuthContext, CredentialTransport, require_session};
pub use service::AuthService;
pub(crate) use store::MINTABLE_SCOPES;
pub use store::{AuthStore, InMemoryAuthStore, StoreHandle};

use async_trait::async_trait;

/// Second-factor verification backend slot. Routes remain mounted while a
/// deployment has no backend, and answer `UNAVAILABLE` rather than falling
/// back to a single-factor session.
#[async_trait]
pub trait MfaProvider: Send + Sync {
    /// # Errors
    ///
    /// Returns a store or provider failure without exposing whether a user exists.
    async fn verify(&self, user_id: uuid::Uuid, code: &str) -> Result<bool, store::StoreError>;
}

/// Discoverable credential backend slot for registration and assertion flows.
#[async_trait]
pub trait PasskeyProvider: Send + Sync {
    /// # Errors
    ///
    /// Returns a provider failure.
    async fn begin(&self) -> Result<serde_json::Value, store::StoreError>;

    /// # Errors
    ///
    /// Returns a provider failure or an invalid assertion.
    async fn finish(&self, response: serde_json::Value) -> Result<uuid::Uuid, store::StoreError>;
}
