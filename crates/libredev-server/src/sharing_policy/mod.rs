//! Organization workspace-sharing policy (the `none` / `everyone` /
//! `service_accounts` mode persisted on the organization row).
//!
//! The behavioral reference is Coder Enterprise's organization
//! workspace-sharing settings (`enterprise/coderd/workspacesharing.go`),
//! implemented independently here: the mode lives on `organizations`
//! (migration 0046), the routes answer under plain organization RBAC, and a
//! mode change reconciles existing ACLs inside the same transaction.
//!
//! Surface:
//!
//! - `GET   /organizations/{organization}/settings/workspace-sharing` —
//!   the mode plus a derived `sharing_disabled` flag; requires `read` on
//!   the organization.
//! - `PATCH /organizations/{organization}/settings/workspace-sharing` —
//!   set the mode; requires `update` on the organization. Changing to a
//!   revoking mode (anything but `everyone`) transactionally strips the
//!   ACLs the new mode no longer permits — that IS the emergency
//!   revocation: one committed statement flips the policy and removes the
//!   now-invalid shares, so a shared principal loses access exactly when
//!   the policy becomes effective. The audit row and (with an export
//!   outbox attached) its queue entry commit on the same transaction; if
//!   any step fails the whole change rolls back and the previous mode and
//!   ACLs stay intact.
//! - [`store`] exposes the enforcement reads the workspace sharing lane
//!   uses to gate every grant mutation (and the race-safe write predicate
//!   it embeds in its UPDATE).
//!
//! Revocations are always allowed under every mode — a policy may only
//! ever shrink access. Template sharing is deliberately out of scope: this
//! policy is about workspace ACLs only.

mod handlers;
pub(crate) mod store;

use serde::{Deserialize, Serialize};

pub use handlers::routes;

/// Wire field name of the mode on both the settings view and the update
/// request; also the audit diff key and the validation field.
pub(crate) const SHAREABLE_OWNERS_FIELD: &str = "shareable_workspace_owners";

/// Persisted organization sharing mode. The spellings are the wire values
/// and the column's CHECK vocabulary — one string, three places.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShareableWorkspaceOwners {
    /// Workspace sharing is off; existing ACLs were stripped on entry.
    None,
    /// Every workspace owner may share their own workspace.
    Everyone,
    /// Only workspaces owned by machine principals may carry ACLs.
    ServiceAccounts,
}

impl ShareableWorkspaceOwners {
    /// Every mode, in the order the UI and errors list them.
    pub const ALL: [Self; 3] = [Self::None, Self::Everyone, Self::ServiceAccounts];

    /// Wire/column spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Everyone => "everyone",
            Self::ServiceAccounts => "service_accounts",
        }
    }

    /// Parses a wire spelling (trim-tolerant; unknown values are `None`).
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "none" => Some(Self::None),
            "everyone" => Some(Self::Everyone),
            "service_accounts" => Some(Self::ServiceAccounts),
            _ => None,
        }
    }

    /// `"none", "everyone", "service_accounts"` for error copy.
    #[must_use]
    pub fn all_names() -> Vec<&'static str> {
        Self::ALL.iter().copied().map(Self::as_str).collect()
    }

    /// The derived convenience flag: sharing is disabled exactly when no
    /// workspace may carry grants.
    #[must_use]
    pub const fn sharing_disabled(self) -> bool {
        matches!(self, Self::None)
    }

    /// Whether a *grant* mutation is blocked by this mode for a workspace
    /// whose owner has `owner_is_service_account`. Removals are never
    /// blocked — shrinking access is always legal.
    #[must_use]
    pub const fn blocks_grant(self, owner_is_service_account: bool) -> bool {
        match self {
            Self::None => true,
            Self::Everyone => false,
            Self::ServiceAccounts => !owner_is_service_account,
        }
    }

    /// The 403 a blocked grant mutation receives. Copy names the policy,
    /// not the RBAC layer, so the recipient knows to ask an organization
    /// admin rather than re-requesting a share grant.
    #[must_use]
    pub fn block_error(self) -> libredev_common::Error {
        match self {
            Self::None => libredev_common::Error::forbidden(
                "Workspace sharing is disabled for this organization.",
            ),
            Self::Everyone => libredev_common::Error::forbidden(
                "Workspace sharing is not permitted for this workspace.",
            ),
            Self::ServiceAccounts => libredev_common::Error::forbidden(
                "This organization only allows sharing workspaces owned by service accounts.",
            ),
        }
    }
}

/// `GET`/`PATCH .../settings/workspace-sharing` response body.
/// `sharing_disabled` is derived, never authoritative input.
#[derive(Debug, Clone, Serialize)]
pub struct WorkspaceSharingSettings {
    pub sharing_disabled: bool,
    pub shareable_workspace_owners: &'static str,
}

impl WorkspaceSharingSettings {
    #[must_use]
    pub fn new(mode: ShareableWorkspaceOwners) -> Self {
        Self {
            sharing_disabled: mode.sharing_disabled(),
            shareable_workspace_owners: mode.as_str(),
        }
    }
}

/// `PATCH` request body. `shareable_workspace_owners` is the mode; the
/// deprecated `sharing_disabled` boolean is still honored when the mode is
/// absent so older automation keeps working (mirrors the reference
/// behavior). Unknown fields are rejected to keep typos from silently
/// no-oping a revocation.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateWorkspaceSharingSettingsRequest {
    #[serde(default)]
    pub shareable_workspace_owners: Option<String>,
    #[serde(default)]
    pub sharing_disabled: Option<bool>,
}

impl UpdateWorkspaceSharingSettingsRequest {
    /// Resolves the effective mode: the explicit enum wins; otherwise the
    /// deprecated boolean maps `true`→`none` / `false`→`everyone`; neither
    /// field is a validation error. An unparseable mode names the field and
    /// the accepted spellings.
    ///
    /// # Errors
    ///
    /// Returns the spec-17 validation envelope for `shareable_workspace_owners`.
    pub fn resolve_mode(&self) -> Result<ShareableWorkspaceOwners, ApiFieldError> {
        match self.shareable_workspace_owners.as_deref() {
            Some(raw) => ShareableWorkspaceOwners::parse(raw).ok_or_else(|| ApiFieldError {
                detail: format!(
                    "invalid value \"{raw}\", must be one of [{}]",
                    ShareableWorkspaceOwners::all_names().join(", ")
                ),
            }),
            None => match self.sharing_disabled {
                Some(true) => Ok(ShareableWorkspaceOwners::None),
                Some(false) => Ok(ShareableWorkspaceOwners::Everyone),
                None => Err(ApiFieldError {
                    detail: format!(
                        "expected one of [{}]",
                        ShareableWorkspaceOwners::all_names().join(", ")
                    ),
                }),
            },
        }
    }
}

/// Field-scoped validation failure surfaced by [`Self::resolve_mode`].
#[derive(Debug, PartialEq)]
pub struct ApiFieldError {
    /// Detail text naming the offending value and accepted spellings.
    pub detail: String,
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn request(
        owners: Option<&str>,
        disabled: Option<bool>,
    ) -> UpdateWorkspaceSharingSettingsRequest {
        UpdateWorkspaceSharingSettingsRequest {
            shareable_workspace_owners: owners.map(str::to_owned),
            sharing_disabled: disabled,
        }
    }

    #[test]
    fn mode_spellings_round_trip_and_drive_the_block_matrix() {
        for mode in ShareableWorkspaceOwners::ALL {
            assert_eq!(ShareableWorkspaceOwners::parse(mode.as_str()), Some(mode));
            assert_eq!(
                serde_json::to_value(WorkspaceSharingSettings::new(mode)).expect("serialize"),
                json!({
                    "sharing_disabled": mode.sharing_disabled(),
                    "shareable_workspace_owners": mode.as_str(),
                })
            );
        }
        assert_eq!(
            ShareableWorkspaceOwners::parse("  everyone "),
            Some(ShareableWorkspaceOwners::Everyone)
        );
        assert_eq!(ShareableWorkspaceOwners::parse("EVERYONE"), None);
        assert_eq!(ShareableWorkspaceOwners::parse(""), None);
        // Human-owned workspaces: blocked by none and service_accounts.
        assert!(ShareableWorkspaceOwners::None.blocks_grant(false));
        assert!(!ShareableWorkspaceOwners::Everyone.blocks_grant(false));
        assert!(ShareableWorkspaceOwners::ServiceAccounts.blocks_grant(false));
        // Service-account-owned workspaces: only plain none blocks.
        assert!(ShareableWorkspaceOwners::None.blocks_grant(true));
        assert!(!ShareableWorkspaceOwners::Everyone.blocks_grant(true));
        assert!(!ShareableWorkspaceOwners::ServiceAccounts.blocks_grant(true));
        // Every blocked mode answers with a policy-specific 403.
        for mode in [
            ShareableWorkspaceOwners::None,
            ShareableWorkspaceOwners::ServiceAccounts,
        ] {
            let api: crate::ApiError = mode.block_error().into();
            assert_eq!(api.status().as_u16(), 403);
            assert!(!mode.block_error().to_string().is_empty());
        }
    }

    #[test]
    fn request_resolution_prefers_the_mode_then_the_deprecated_flag() {
        assert_eq!(
            request(Some("service_accounts"), Some(true)).resolve_mode(),
            Ok(ShareableWorkspaceOwners::ServiceAccounts)
        );
        assert_eq!(
            request(None, Some(true)).resolve_mode(),
            Ok(ShareableWorkspaceOwners::None)
        );
        assert_eq!(
            request(None, Some(false)).resolve_mode(),
            Ok(ShareableWorkspaceOwners::Everyone)
        );
        assert_eq!(
            request(Some("everyone"), None).resolve_mode(),
            Ok(ShareableWorkspaceOwners::Everyone)
        );
        // Unknown spellings and the empty request are field errors, and the
        // detail always names the accepted vocabulary.
        let bad = request(Some("anyone"), None)
            .resolve_mode()
            .expect_err("invalid");
        assert!(bad.detail.contains("anyone"));
        assert!(bad.detail.contains("service_accounts"));
        let empty = request(None, None).resolve_mode().expect_err("missing");
        assert!(empty.detail.contains("none"));
    }

    #[test]
    fn request_shape_is_strict_on_the_wire() {
        let value = json!({ "shareable_workspace_owners": "none" });
        let parsed: UpdateWorkspaceSharingSettingsRequest =
            serde_json::from_value(value).expect("valid body");
        assert_eq!(
            parsed.resolve_mode().expect("mode"),
            ShareableWorkspaceOwners::None
        );
        // Unknown fields (a typo like `sharing_diabled`) never silently pass.
        assert!(
            serde_json::from_value::<UpdateWorkspaceSharingSettingsRequest>(json!({
                "shareable_workspace_owners": "none",
                "sharing_diabled": true,
            }))
            .is_err()
        );
    }
}
