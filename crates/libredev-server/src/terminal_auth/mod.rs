//! Mint-side authorization for scoped mesh dial grants.
//!
//! Server-mints short-lived, single-use grants only after the requested
//! workspace action (`connect` for interactive dials, `read` for the
//! diagnostic local-API read), RBAC/ownership/admin, and agent-liveness
//! checks. Claims bind the authenticated subject, workspace/agent,
//! service/host, and loopback ports for terminal, agent-local, app, SSH, and
//! future CLI TCP forwarding. The ephemeral public
//! key is published at `/.well-known/libredev-dial-keys`; see [`authorizer`]
//! for the complete design and fail-closed behavior.

mod authorizer;

pub use authorizer::{
    AgentDialFacts, DIAL_TTL_MAX, DialAgentStore, DialAuthorizer, DialMinter, MeshDialGrants,
    MintRecorder, SqlAgentStore, dial_keys_routes,
};
