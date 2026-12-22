//! Mint-side authorization for mesh terminal dials (spec 37, Option A).
//!
//! Server-mints the short-lived, single-use dial grant (RBAC + liveness
//! before any signature), publishes the ephemeral public key at
//! `/.well-known/libredev-dial-keys`, and adapts both entry points onto the
//! [`terminal_mesh`](crate::terminal_mesh) dial seams. See
//! [`authorizer`] for the full design notes.

mod authorizer;

pub use authorizer::{
    AgentDialFacts, DialAgentStore, DialAuthorizer, DialMinter, MeshDialGrants, SqlAgentStore,
    dial_keys_routes,
};
