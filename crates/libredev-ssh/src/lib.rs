//! Shared constants for the workspace SSH transport.
//!
//! The workspace runs Coder's `agentssh` server on loopback. Its `NoClientAuth`
//! handshake is safe only because the control plane authorizes the dial before
//! bridging bytes to this listener.

/// Loopback-only SSH listener used by workspace images.
pub const SSH_PORT: u16 = 2222;
/// Mesh app-dial service that reaches the loopback SSH listener.
pub const SSH_DIAL_SERVICE: &str = "app.v1:localhost:2222";
/// Workspace login used by the SSH server and client configuration.
pub const SSH_USER: &str = "coder";
/// Default folder opened by VS Code Remote SSH.
pub const SSH_FOLDER: &str = "/home/coder/workspace";
