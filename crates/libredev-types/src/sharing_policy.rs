//! Organization workspace-sharing policy payloads.
//!
//! Pinned against `crates/libredev-server/src/sharing_policy/`: the mode
//! persisted on the organization row (`GET`/`PATCH
//! /organizations/{organization}/settings/workspace-sharing`). The PATCH
//! accepts the canonical `shareable_workspace_owners` mode and, for older
//! automation, the deprecated `sharing_disabled` boolean
//! (`true` → `none`, `false` → `everyone`); the mode wins when both are
//! sent and an all-omitted body is a validation error. Switching to a
//! revoking mode strips the ACLs the new mode no longer permits inside the
//! same server-side transaction, so a mode change doubles as the emergency
//! revocation.

use serde::{Deserialize, Serialize};

use crate::wire_enum;

wire_enum! {
    /// Persisted organization sharing mode. Wire values double as the
    /// column's CHECK vocabulary: `none`, `everyone`, `service_accounts`.
    ShareableWorkspaceOwners { None, Everyone, ServiceAccounts }
}

impl ShareableWorkspaceOwners {
    /// Wire/column spelling of this mode (`unknown` for a mode newer than
    /// this build).
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Everyone => "everyone",
            Self::ServiceAccounts => "service_accounts",
            Self::Unknown => "unknown",
        }
    }

    /// The derived convenience flag: sharing is disabled exactly when no
    /// workspace may carry grants. An unrecognized (newer) mode reports
    /// `false` — the server never emitted `sharing_disabled` for it, and
    /// the mode string remains authoritative.
    #[must_use]
    pub const fn sharing_disabled(self) -> bool {
        matches!(self, Self::None)
    }

    /// Whether a *grant* mutation is blocked by this mode for a workspace
    /// whose owner has `owner_is_service_account`. Removals are never
    /// blocked — shrinking access is always legal. Unknown modes fail
    /// closed.
    #[must_use]
    pub const fn blocks_grant(self, owner_is_service_account: bool) -> bool {
        match self {
            Self::None => true,
            Self::Everyone => false,
            Self::ServiceAccounts => !owner_is_service_account,
            Self::Unknown => true,
        }
    }
}

/// `GET`/`PATCH .../settings/workspace-sharing` response body.
/// `sharing_disabled` is derived from the mode, never authoritative input;
/// both fields always appear.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct WorkspaceSharingSettings {
    pub sharing_disabled: bool,
    pub shareable_workspace_owners: ShareableWorkspaceOwners,
}

impl WorkspaceSharingSettings {
    /// The view the server derives from one mode.
    #[must_use]
    pub fn from_mode(mode: ShareableWorkspaceOwners) -> Self {
        Self {
            sharing_disabled: mode.sharing_disabled(),
            shareable_workspace_owners: mode,
        }
    }
}

/// `PATCH .../settings/workspace-sharing` request body. The canonical
/// mode wins when both keys are present; the legacy boolean alone still
/// works for older automation (`true` → `none`, `false` → `everyone`);
/// neither key is a server-side validation error. Unknown fields are
/// rejected by the server so a typo cannot silently no-op a revocation —
/// which is also why this DTO never invents keys.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct UpdateWorkspaceSharingSettingsRequest {
    /// Canonical mode spelling (`none`, `everyone`, `service_accounts`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shareable_workspace_owners: Option<String>,
    /// Deprecated boolean spelling, honored only without the mode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sharing_disabled: Option<bool>,
}

impl UpdateWorkspaceSharingSettingsRequest {
    /// The canonical request: set exactly this mode.
    #[must_use]
    pub fn from_mode(mode: ShareableWorkspaceOwners) -> Self {
        Self {
            shareable_workspace_owners: Some(mode.as_str().to_owned()),
            sharing_disabled: None,
        }
    }

    /// The deprecated boolean-only request (older automation shape).
    #[must_use]
    pub fn from_legacy_disabled(disabled: bool) -> Self {
        Self {
            shareable_workspace_owners: None,
            sharing_disabled: Some(disabled),
        }
    }

    /// Resolves the effective mode with the server's precedence: the
    /// explicit mode wins; otherwise the legacy boolean maps
    /// `true` → `none`, `false` → `everyone`. Returns `None` when the
    /// request carries neither key (the server refuses that body).
    #[must_use]
    pub fn resolved_mode(&self) -> Option<ShareableWorkspaceOwners> {
        if let Some(raw) = self.shareable_workspace_owners.as_deref() {
            return match raw.trim() {
                "none" => Some(ShareableWorkspaceOwners::None),
                "everyone" => Some(ShareableWorkspaceOwners::Everyone),
                "service_accounts" => Some(ShareableWorkspaceOwners::ServiceAccounts),
                _ => None,
            };
        }
        self.sharing_disabled.map(|disabled| {
            if disabled {
                ShareableWorkspaceOwners::None
            } else {
                ShareableWorkspaceOwners::Everyone
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn mode_spellings_round_trip_and_drive_the_derived_view() {
        for mode in [
            ShareableWorkspaceOwners::None,
            ShareableWorkspaceOwners::Everyone,
            ShareableWorkspaceOwners::ServiceAccounts,
        ] {
            assert_eq!(
                serde_json::to_value(WorkspaceSharingSettings::from_mode(mode)).expect("serialize"),
                json!({
                    "sharing_disabled": mode.sharing_disabled(),
                    "shareable_workspace_owners": mode.as_str(),
                })
            );
        }
        assert!(WorkspaceSharingSettings::from_mode(ShareableWorkspaceOwners::None).sharing_disabled);
        assert!(!WorkspaceSharingSettings::from_mode(ShareableWorkspaceOwners::Everyone).sharing_disabled);
    }

    #[test]
    fn grant_block_matrix_matches_the_server_policy() {
        assert!(ShareableWorkspaceOwners::None.blocks_grant(true));
        assert!(!ShareableWorkspaceOwners::Everyone.blocks_grant(false));
        assert!(!ShareableWorkspaceOwners::ServiceAccounts.blocks_grant(true));
        assert!(ShareableWorkspaceOwners::ServiceAccounts.blocks_grant(false));
        // A mode string newer than this build decodes and fails closed.
        let parsed: ShareableWorkspaceOwners =
            serde_json::from_str(r#""org_trusted""#).expect("fallback");
        assert_eq!(parsed, ShareableWorkspaceOwners::Unknown);
        assert!(parsed.blocks_grant(true));
    }

    #[test]
    fn request_body_carries_exactly_the_spelling_the_caller_chose() {
        assert_eq!(
            serde_json::to_value(UpdateWorkspaceSharingSettingsRequest::from_mode(
                ShareableWorkspaceOwners::ServiceAccounts
            ))
            .expect("serialize"),
            json!({"shareable_workspace_owners": "service_accounts"})
        );
        assert_eq!(
            serde_json::to_value(
                UpdateWorkspaceSharingSettingsRequest::from_legacy_disabled(true)
            )
            .expect("serialize"),
            json!({"sharing_disabled": true})
        );
        // An explicit both-keys body keeps both (the mode wins server-side).
        let both = UpdateWorkspaceSharingSettingsRequest {
            shareable_workspace_owners: Some("none".to_owned()),
            sharing_disabled: Some(false),
        };
        assert_eq!(
            serde_json::to_value(&both).expect("serialize"),
            json!({"shareable_workspace_owners": "none", "sharing_disabled": false})
        );
        assert_eq!(both.resolved_mode(), Some(ShareableWorkspaceOwners::None));
    }

    #[test]
    fn legacy_boolean_precedence_mirror_the_resolution_rule() {
        assert_eq!(
            UpdateWorkspaceSharingSettingsRequest::from_legacy_disabled(true)
                .resolved_mode(),
            Some(ShareableWorkspaceOwners::None)
        );
        assert_eq!(
            UpdateWorkspaceSharingSettingsRequest::from_legacy_disabled(false)
                .resolved_mode(),
            Some(ShareableWorkspaceOwners::Everyone)
        );
        // Neither key: the server refuses; the resolver reports None so a
        // client cannot send the empty body by accident.
        assert_eq!(
            UpdateWorkspaceSharingSettingsRequest::default().resolved_mode(),
            None
        );
        // An unparseable mode resolves to None like the server's refusal.
        let bogus = UpdateWorkspaceSharingSettingsRequest {
            shareable_workspace_owners: Some("everybody".to_owned()),
            sharing_disabled: None,
        };
        assert_eq!(bogus.resolved_mode(), None);
    }
}
