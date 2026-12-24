//! Typed self-service reader/writer for the dotfiles surface.
//!
//! Wraps the server's owner-scoped `GET`/`PUT /users/me/dotfiles`
//! (`crates/libredev-server/src/users/dotfiles.rs`): the caller's own
//! dotfiles repository configuration plus the latest projection of the CLI
//! lifecycle state (`.libredev-dotfiles.json` written inside a workspace
//! home). The route deliberately has no caller-supplied user id — every
//! call addresses `auth` — so these methods take no user argument either.
//!
//! [`Client::update_dotfiles`] persists configuration only. It never runs
//! an install script: recognized scripts execute only inside the workspace
//! through `libredev dotfiles`, after explicit confirmation, with Git
//! host-key verification untouched and destination conflicts preserved as
//! non-overwriting `.bak` files. Lifecycle fields on the returned
//! [`DotfilesSettings`] therefore describe the last actual CLI run.

use crate::types::dotfiles::{DotfilesSettings, UpdateDotfilesRequest};
use crate::{Client, Result};

pub use crate::types::dotfiles::{
    DOTFILES_MAX_BRANCH_LEN, DOTFILES_MAX_REPOSITORY_LEN, DotfilesConflict, DotfilesStatus,
};

impl Client {
    /// `GET /users/me/dotfiles`.
    ///
    /// Gated on the narrow `read_personal` token scope plus owner-attached
    /// `read_personal` authority on the caller's own user row (a PAT with
    /// an empty scope list, or one whose plain scopes exclude
    /// `read_personal`, is refused with `FORBIDDEN` before any read). An
    /// account that never saved anything answers the unconfigured
    /// projection: empty `repository`, `status: "never"`, empty history.
    pub async fn dotfiles(&self) -> Result<DotfilesSettings> {
        self.get("/users/me/dotfiles", None::<serde_json::Value>)
            .await
    }

    /// `PUT /users/me/dotfiles`.
    ///
    /// Gated on the narrow `update_personal` token scope plus
    /// owner-attached `update_personal` authority. The route validates the
    /// repository URL and branch as single argv-safe values (whitespace,
    /// control characters, and shell metacharacters are rejected with a
    /// field-level `VALIDATION` envelope; oversize values are rejected
    /// against [`DOTFILES_MAX_REPOSITORY_LEN`]/[`DOTFILES_MAX_BRANCH_LEN`])
    /// and persists configuration only — the stored lifecycle projection
    /// is returned unchanged. A `branch` of `None` clears back to the
    /// repository default.
    pub async fn update_dotfiles(
        &self,
        request: &UpdateDotfilesRequest,
    ) -> Result<DotfilesSettings> {
        self.put("/users/me/dotfiles", request).await
    }
}
