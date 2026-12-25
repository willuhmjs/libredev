//! Durable coder-agents schema, store implementations, authorization
//! vocabulary, and independently mounted vertical route slices.

mod chat_routes;
pub mod crypto_broker;
mod memory;
mod postgres;
pub mod rbac;
pub mod routes;
mod security;
#[cfg(test)]
mod security_tests;
mod store;

pub use crypto_broker::{
    CredentialBroker, CredentialBrokerError, CredentialSource, PROVIDER_CREDENTIAL_TABLE,
    RuntimeCredential, USER_PROVIDER_CREDENTIAL_TABLE,
};
pub use chat_routes::{ChatRouteService, routes as chat_routes};
pub use memory::InMemoryCoderAgentStore;
pub use postgres::SqlCoderAgentStore;
pub use rbac::{
    CHAT_SHARE_ACTIONS, CODER_SKILL_SHARE_ACTIONS, CoderRowFacts, MCP_SERVER_SHARE_ACTIONS,
    PROVIDER_SHARE_ACTIONS, acl_columns, attachment_resource, authorize_create, grantable_actions,
    parse_acl_mutation, require_acl_mutation, resolve_coder_agents_actor,
};
pub use routes::{ProviderRouteService, routes as provider_routes};
pub use security::{
    CoderAgentSecurityBroker, McpCredentialInput, OAuthStateWriteResult, RuntimeOAuthTokens,
    SealedAttachment, SealedLease, SealedMcpCredential, SealedOAuthState, SealedOAuthToken,
    WriteOnlyBytes,
};
pub use store::{
    CoderAgentStore, ChatCursor, CredentialRecord, EncryptedCredential, McpServerWrite, NewAttachment,
    NewChatEvent, NewChatRun, NewOAuthState, NewOAuthToken, OAuthStateRecord, OAuthTokenRecord,
    OrganizationSkillWrite, ProviderCursor, ProviderWrite, SealedCredential, StoreError,
    UserSkillWrite,
};
