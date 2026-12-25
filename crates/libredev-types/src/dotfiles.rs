//! Shared wire DTOs for the first-party dotfiles surface
//! (`GET`/`PUT /users/me/dotfiles`).
//!
//! Pinned against three completed consumers, in this order of authority:
//!
//! 1. the site client contract `site/src/lib/api/dotfiles.ts` (field names
//!    and nullability the settings page renders);
//! 2. the completed CLI lifecycle state file `DotfilesState`
//!    (`crates/libredev-cli/src/dotfiles.rs`) — [`DotfilesSettings`] carries
//!    the same snake_case fields so the server can project
//!    `.libredev-dotfiles.json` verbatim, and [`DotfilesSettings::unconfigured`]
//!    mirrors `DotfilesState::empty`;
//! 3. the server route `crates/libredev-server/src/users/dotfiles.rs`, the
//!    only writer of the persisted configuration columns.
//!
//! The lifecycle fields (`status`, `last_*`, `conflicts`, `install_script`,
//! `instructions`) are a read projection of the CLI run inside a workspace.
//! The site PUT sends only the configuration half, and it carries the
//! explicit-confirmation rule: saving here never runs an install script, and
//! [`UpdateDotfilesRequest`] refuses any field beyond `repository`/`branch`
//! (`deny_unknown_fields`), so lifecycle state cannot be smuggled through
//! the configuration write.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::wire_enum;

/// Largest accepted `repository` length (characters). The value is one
/// argv item for `git`, never shell syntax; the bound keeps oversized or
/// paste-dumped payloads out of the durable row.
pub const DOTFILES_MAX_REPOSITORY_LEN: usize = 2048;
/// Largest accepted `branch` length (characters), matching the practical
/// Git ref-name bound the route validator enforces.
pub const DOTFILES_MAX_BRANCH_LEN: usize = 255;

/// Recognized install-script entry points, in the CLI's precedence order
/// — the mirror of `RECOGNIZED_INSTALL_SCRIPTS` in
/// `crates/libredev-cli/src/dotfiles.rs`, where they are executed (only in
/// the workspace CLI, only after explicit confirmation). Lifecycle
/// ingestion projects `install_script` **only** from this allowlist: the
/// projected value is the allowlisted repository-relative name, never a
/// caller-supplied path, and anything outside the list is refused as
/// smuggled. The server itself never executes any of these.
pub const DOTFILES_RECOGNIZED_INSTALL_SCRIPTS: &[&str] = &[
    "install.sh",
    "install",
    "bootstrap.sh",
    "bootstrap",
    "setup.sh",
    "setup",
    "script/install.sh",
    "script/install",
    "script/bootstrap.sh",
    "script/bootstrap",
    "script/setup.sh",
    "script/setup",
];

wire_enum! {
    /// Lifecycle status of the last CLI dotfiles run, per spec 16 section
    /// 4.2 (unknown newer values deserialize to `Unknown` and the server
    /// never emits them). The site client renders `never`/`success`/
    /// `failure`; an unconfigured account reads `Never`.
    DotfilesStatus { Never, Success, Failure }
}

impl DotfilesStatus {
    /// Wire spelling of this status (`unknown` is never emitted).
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Never => "never",
            Self::Success => "success",
            Self::Failure => "failure",
            Self::Unknown => "unknown",
        }
    }
}

/// One symlink conflict from the last CLI run. The CLI preserves the
/// conflicting destination as a non-overwriting `.bak`/`.bak.N` file before
/// linking; `backup` names that preserved path so the user can review or
/// restore it. The server projects these rows and never deletes them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct DotfilesConflict {
    /// Repository file the symlink points at.
    pub source: String,
    /// Home destination the symlink replaced.
    pub destination: String,
    /// Preserved `.bak` path holding the previous file.
    pub backup: String,
}

/// Complete dotfiles configuration plus the latest CLI lifecycle
/// projection, answered by GET and PUT. Timestamps are RFC 3339 UTC;
/// `branch` is `null` for the repository default branch; empty collections
/// serialize as `[]` (spec 16 section 2.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct DotfilesSettings {
    /// Configured repository URL; empty until the user configures one.
    pub repository: String,
    /// Configured branch, or `null` for the repository default.
    pub branch: Option<String>,
    /// Status of the last CLI run; `Never` before the first one.
    pub status: DotfilesStatus,
    /// RFC 3339 time of the last success; `null` until one happens.
    pub last_success_at: Option<DateTime<Utc>>,
    /// RFC 3339 time of the last failure; `null` until one happens.
    /// History is never erased by a later success, mirroring the CLI
    /// state file.
    pub last_failure_at: Option<DateTime<Utc>>,
    /// Rendered error from the last failure; `null` on success/unset.
    pub last_error: Option<String>,
    /// Conflicts preserved by the last run (empty `[]` when none).
    pub conflicts: Vec<DotfilesConflict>,
    /// Recognized install script that ran after explicit confirmation;
    /// `null` when the last run auto-linked instead.
    pub install_script: Option<String>,
    /// Human-readable install/recovery instructions (empty `[]` never
    /// means a missing field).
    pub instructions: Vec<String>,
}

impl DotfilesSettings {
    /// The honest projection for an account with no stored row yet:
    /// unconfigured repository, `never` status, empty lifecycle history,
    /// and the same configuration instruction the CLI empty state writes
    /// (`DotfilesState::empty`).
    #[must_use]
    pub fn unconfigured() -> Self {
        Self {
            repository: String::new(),
            branch: None,
            status: DotfilesStatus::Never,
            last_success_at: None,
            last_failure_at: None,
            last_error: None,
            conflicts: Vec::new(),
            install_script: None,
            instructions: vec![
                "Configure a repository and run `libredev dotfiles <url>`.".to_owned(),
            ],
        }
    }
}

/// `PUT /users/me/dotfiles` body: the desired configuration, and nothing
/// else. Lifecycle fields are projections the site cannot write, and the
/// save path explicitly does not execute install scripts, so unknown
/// fields are a validation failure rather than a silent ignore.
///
/// `branch` is tri-state on the wire: omitted or explicit `null` clears it
/// back to the repository default (the site page sends `null` when its
/// branch input is empty); a string sets the branch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct UpdateDotfilesRequest {
    /// Repository URL as one argv-safe value; the route validator rejects
    /// whitespace, control characters, and shell metacharacters.
    pub repository: String,
    /// Branch to clone/fast-forward; `null`/omitted means the default.
    #[serde(default)]
    pub branch: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::{DotfilesConflict, DotfilesSettings, DotfilesStatus, UpdateDotfilesRequest};
    use serde_json::{Value, json};

    /// The exact key set the completed site client interface
    /// `site/src/lib/api/dotfiles.ts` `DotfilesSettings` declares.
    const SITE_SETTING_KEYS: &[&str] = &[
        "branch",
        "conflicts",
        "install_script",
        "instructions",
        "last_error",
        "last_failure_at",
        "last_success_at",
        "repository",
        "status",
    ];

    fn full_payload() -> Value {
        json!({
            "repository": "https://example.invalid/dotfiles.git",
            "branch": "main",
            "status": "success",
            "last_success_at": "2026-12-23T10:00:00Z",
            "last_failure_at": "2026-12-22T09:00:00Z",
            "last_error": null,
            "conflicts": [{
                "source": "/home/coder/.dotfiles/.vimrc",
                "destination": "/home/coder/.vimrc",
                "backup": "/home/coder/.vimrc.bak.1"
            }],
            "install_script": null,
            "instructions": ["Review the conflict at /home/coder/.vimrc."]
        })
    }

    #[test]
    fn settings_answer_the_exact_site_client_shape() {
        let parsed: DotfilesSettings =
            serde_json::from_value(full_payload()).expect("site-shaped payload");
        assert_eq!(parsed.status, DotfilesStatus::Success);
        assert!(parsed.last_success_at.is_some());
        // A later success keeps the earlier failure timestamp (history is
        // never erased, mirroring the CLI state file).
        assert!(parsed.last_failure_at.is_some());
        assert_eq!(parsed.conflicts[0].backup, "/home/coder/.vimrc.bak.1");

        let back = serde_json::to_value(&parsed).expect("serialize");
        let mut keys: Vec<&str> = back
            .as_object()
            .expect("object")
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        let mut expected = SITE_SETTING_KEYS.to_vec();
        expected.sort_unstable();
        assert_eq!(
            keys,
            expected,
            "the wire keys must match site/src/lib/api/dotfiles.ts exactly"
        );
    }

    #[test]
    fn status_vocabulary_is_the_site_rendered_three_plus_unknown() {
        for (wire, variant) in [
            ("never", DotfilesStatus::Never),
            ("success", DotfilesStatus::Success),
            ("failure", DotfilesStatus::Failure),
        ] {
            let parsed: DotfilesStatus = serde_json::from_value(json!(wire)).expect("wire value");
            assert_eq!(parsed.as_str(), wire);
            assert_eq!(serde_json::to_value(parsed).expect("serialize"), json!(wire));
            assert_eq!(variant, parsed);
        }
        // Future-proofing: a status newer than this build decodes to
        // Unknown instead of breaking the settings page.
        let newer: DotfilesStatus =
            serde_json::from_value(json!("reconciling")).expect("unknown fallback");
        assert_eq!(newer, DotfilesStatus::Unknown);
    }

    #[test]
    fn unconfigured_projection_mirrors_the_cli_empty_state() {
        let value = serde_json::to_value(DotfilesSettings::unconfigured()).expect("serialize");
        assert_eq!(value["status"], json!("never"));
        assert_eq!(value["repository"], json!(""));
        assert_eq!(value["branch"], Value::Null);
        assert_eq!(value["install_script"], Value::Null);
        assert_eq!(value["conflicts"], json!([]));
        assert_eq!(
            value["instructions"][0],
            json!("Configure a repository and run `libredev dotfiles <url>`.")
        );
    }

    #[test]
    fn update_request_pins_the_site_body_and_refuses_lifecycle_smuggling() {
        // The exact body the site page sends (`branch: null` when empty).
        let set: UpdateDotfilesRequest = serde_json::from_value(json!({
            "repository": "https://example.invalid/dotfiles.git",
            "branch": null
        }))
        .expect("site save body");
        assert_eq!(
            set.repository,
            "https://example.invalid/dotfiles.git"
        );
        assert_eq!(set.branch, None);

        let branch: UpdateDotfilesRequest = serde_json::from_value(json!({
            "repository": "git@example.invalid:dotfiles.git",
            "branch": "feature/workspace"
        }))
        .expect("branch set");
        assert_eq!(branch.branch.as_deref(), Some("feature/workspace"));

        // Lifecycle and confirmation fields are projections, never inputs.
        for smuggled in [
            json!({"repository": "https://example.invalid/d.git", "status": "success"}),
            json!({"repository": "https://example.invalid/d.git", "install_script": "install.sh"}),
            json!({"repository": "https://example.invalid/d.git", "confirm": true}),
            json!({"branch": "main"}),
        ] {
            assert!(
                serde_json::from_value::<UpdateDotfilesRequest>(smuggled.clone()).is_err(),
                "body {smuggled} must be a validation failure"
            );
        }
    }

    #[test]
    fn recognized_install_scripts_are_relative_inert_allowlist_names() {
        use super::DOTFILES_RECOGNIZED_INSTALL_SCRIPTS;
        // The projection allowlist: every entry is a repository-relative
        // regular path — no absolute path, traversal, backslash, whitespace,
        // or shell metacharacter can enter it, mirroring the CLI list.
        assert_eq!(DOTFILES_RECOGNIZED_INSTALL_SCRIPTS.len(), 12);
        for script in DOTFILES_RECOGNIZED_INSTALL_SCRIPTS {
            assert!(!script.is_empty());
            assert!(!script.starts_with('/'), "{script} must be repository-relative");
            assert!(!script.contains(".."), "{script} must not traverse");
            assert!(!script.contains('\\'), "{script} must be POSIX-relative");
            assert!(
                script.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '/')),
                "{script} must be inert text"
            );
        }
        // Precedence mirror of the CLI: root spellings precede `script/`.
        assert_eq!(DOTFILES_RECOGNIZED_INSTALL_SCRIPTS[0], "install.sh");
        assert_eq!(DOTFILES_RECOGNIZED_INSTALL_SCRIPTS[6], "script/install.sh");
    }

    #[test]
    fn conflict_rows_roundtrip_the_cli_shape() {
        let conflict: DotfilesConflict = serde_json::from_value(json!({
            "source": "/home/coder/.dotfiles/.gitconfig",
            "destination": "/home/coder/.gitconfig",
            "backup": "/home/coder/.gitconfig.bak"
        }))
        .expect("cli conflict row");
        assert_eq!(conflict.destination, "/home/coder/.gitconfig");
        assert_eq!(
            serde_json::to_value(&conflict).expect("serialize"),
            json!({
                "source": "/home/coder/.dotfiles/.gitconfig",
                "destination": "/home/coder/.gitconfig",
                "backup": "/home/coder/.gitconfig.bak"
            })
        );
    }
}
