//! Self-service dotfiles configuration and CLI lifecycle projection.
//!
//! The `/users/me/dotfiles` surface deliberately has no caller-supplied
//! user id. Every read and write is scoped to `auth.user.id`, so knowledge
//! of another user's id, username, or organization cannot be used to
//! address their dotfiles. The credential gate is the narrow personal
//! literals (`read_personal`/`update_personal`, enforced before any query,
//! so an empty-scope credential fails closed); the engine check is the
//! owner-attached `read_personal`/`update_personal` verb on the caller's
//! own user row, mirroring the Git SSH key lane, and the credential's
//! plain-scope/PAT resource ceiling rides the actor into every `require`
//! (spec 03: the decision is roles ∩ scope). Durable state lives in
//! `user_dotfiles` (migration 0058).
//!
//! The server never clones, symlinks, or executes anything. Lifecycle
//! columns are a projection of the CLI state file `.libredev-dotfiles.json`
//! written inside a workspace home (`crates/libredev-cli/src/dotfiles.rs`,
//! the local source of truth); `PUT` persists configuration only and
//! refuses any other field. Because the repository URL and branch persist
//! as data that a later CLI run feeds to `git` as one argv item, the
//! validators here reject everything the CLI would treat as shell syntax
//! or refspec injection — whitespace, control characters, shell
//! metacharacters, and Git's unsafe ref spellings — with the same
//! character sets as the CLI plus bounded lengths. Normal Git SSH
//! host-key verification is not referenced, disabled, or overridden
//! anywhere on this path: no `GIT_SSH_COMMAND`, `StrictHostKeyChecking`,
//! or shell string is ever stored, emitted, or interpolated. Conflict
//! rows carry the CLI's non-overwriting `.bak` backup paths verbatim so
//! the user can review or restore them; the server never deletes them.

use axum::{
    Json,
    extract::{State, rejection::JsonRejection},
};
use sqlx::{PgPool, Row as _, types::Json as SqlJson};

use libredev_types::dotfiles::{
    DOTFILES_MAX_BRANCH_LEN, DOTFILES_MAX_REPOSITORY_LEN, DotfilesConflict, DotfilesSettings,
    DotfilesStatus, UpdateDotfilesRequest,
};

use crate::{
    ApiError, ApiResult, AppState,
    authn::AuthContext,
    authorization::{Action, Authorizer, Resource, resources},
};

use super::{internal, pool, validation};

/// Columns persisted per owner; projection order for every read.
const SELECT_COLUMNS: &str = "repository, branch, status, last_success_at, last_failure_at, \
                              last_error, conflicts, install_script, instructions";

/// `GET /users/me/dotfiles`: return the authenticated owner's
/// configuration and the latest CLI lifecycle projection. An account with
/// no stored row reads the same unconfigured shape the CLI reports before
/// its first run.
pub async fn get(
    State(state): State<AppState>,
    authz: Authorizer,
    auth: AuthContext,
) -> ApiResult<Json<DotfilesSettings>> {
    require_read_personal_scope(&auth)?;
    authorize_self(&authz, &auth, Action::ReadPersonal)?;
    let db = pool(&state)?;
    let settings = load(db, auth.user.id)
        .await?
        .unwrap_or_else(DotfilesSettings::unconfigured);
    Ok(Json(settings))
}

/// `PUT /users/me/dotfiles`: validate and persist the caller's own
/// repository configuration. Lifecycle state is never written here — the
/// returned projection after the update is whatever the last real CLI run
/// produced (unconfigured until ingestion projects one) — and unknown body
/// fields are refused so no caller can assert success, plant an install
/// script, or smuggle a confirmation flag through the save path.
pub async fn update(
    State(state): State<AppState>,
    authz: Authorizer,
    auth: AuthContext,
    body: Result<Json<UpdateDotfilesRequest>, JsonRejection>,
) -> ApiResult<Json<DotfilesSettings>> {
    require_update_personal_scope(&auth)?;
    authorize_self(&authz, &auth, Action::UpdatePersonal)?;
    let Json(request) = body.map_err(|_| malformed_body())?;
    let repository = request.repository.trim();
    validate_repository("repository", repository)?;
    let branch = request
        .branch
        .as_deref()
        .map(str::trim)
        .filter(|branch| !branch.is_empty());
    if let Some(branch) = branch {
        validate_branch("branch", branch)?;
    }

    let db = pool(&state)?;
    let settings = upsert_configuration(db, auth.user.id, repository, branch).await?;
    Ok(Json(settings))
}

/// Credential gate: the narrow `read_personal` literal. Full sessions
/// carry `libredev:all` and pass; an empty-scope or generic-scope-only PAT
/// fails closed before any query (same rule as the Git SSH key and Web
/// Push personal surfaces).
fn require_read_personal_scope(auth: &AuthContext) -> ApiResult<()> {
    auth.require_scope("read_personal")
}

/// Credential gate for the configuration write: `update_personal`.
fn require_update_personal_scope(auth: &AuthContext) -> ApiResult<()> {
    auth.require_scope("update_personal")
}

/// Owner-attached RBAC: the personal verb on the caller's own user row
/// with the actor attached as owner, so the resolve-layer self-service
/// floor carries ordinary members and the engine still intersects the
/// verdict with the credential's scope and PAT resource ceiling.
fn authorize_self(authz: &Authorizer, auth: &AuthContext, action: Action) -> ApiResult<()> {
    let resource = Resource::new(resources::USER)
        .with_id(auth.user.id)
        .with_owner(auth.user.id)
        .in_any_org();
    authz.require(action, &resource)
}

fn malformed_body() -> ApiError {
    ApiError::from(
        libredev_common::Error::validation("Invalid dotfiles update payload.").with_validation(
            "body",
            "expected a JSON object with repository and an optional branch",
        ),
    )
}

/// Repository URL rule, consistent with the CLI
/// (`libredev_cli::dotfiles::validate_repository_url`): non-empty, bounded,
/// and free of whitespace, control characters, and shell metacharacters.
/// The stored value is data for one `git` argv item (after `--`), never
/// shell syntax, so rejecting this superset in the API is what keeps a
/// hostile paste from reaching any later clone. `pub(crate)` so the agent
/// lifecycle-ingestion lane (`crate::agents::dotfiles`) enforces the exact
/// same rule instead of forking a second validator.
pub(crate) fn validate_repository(field: &str, repository: &str) -> ApiResult<()> {
    if repository.is_empty() {
        return Err(validation(field, "must be a non-empty git repository URL"));
    }
    if repository.chars().count() > DOTFILES_MAX_REPOSITORY_LEN {
        return Err(validation(
            field,
            format!("must be at most {DOTFILES_MAX_REPOSITORY_LEN} characters"),
        ));
    }
    let unsafe_character = repository.chars().any(|character| {
        character.is_whitespace()
            || character.is_control()
            || matches!(
                character,
                ';' | '$' | '`' | '|' | '&' | '<' | '>' | '\'' | '"' | '\\'
            )
    });
    if unsafe_character {
        return Err(validation(
            field,
            "contains whitespace or shell metacharacters",
        ));
    }
    Ok(())
}

/// Branch rule, consistent with the CLI
/// (`libredev_cli::dotfiles::validate_branch`): a bounded Git ref name with
/// none of refspec/argument injection spellings (option-leading `-`,
/// `..`, `@{`, `~^:?*[\\`, whitespace, controls, or edge `/ .` characters).
/// `pub(crate)` for the same shared-validator reason as
/// [`validate_repository`].
pub(crate) fn validate_branch(field: &str, branch: &str) -> ApiResult<()> {
    let too_long = branch.chars().count() > DOTFILES_MAX_BRANCH_LEN;
    let unsafe_name = branch.is_empty()
        || branch.starts_with('-')
        || branch.starts_with('/')
        || branch.ends_with('/')
        || branch.ends_with('.')
        || branch.contains("..")
        || branch.contains("@{")
        || branch.chars().any(|character| {
            character.is_whitespace()
                || character.is_control()
                || matches!(character, '~' | '^' | ':' | '?' | '*' | '[' | '\\')
        });
    if too_long || unsafe_name {
        return Err(validation(field, "is not a safe git branch name"));
    }
    Ok(())
}

/// Durable status vocabulary → wire enum. The `user_dotfiles_status_check`
/// constraint makes the fall-through unreachable; an unrecognized stored
/// value is reported honestly instead of being coerced.
fn status_from_stored(stored: &str) -> ApiResult<DotfilesStatus> {
    match stored {
        "never" => Ok(DotfilesStatus::Never),
        "success" => Ok(DotfilesStatus::Success),
        "failure" => Ok(DotfilesStatus::Failure),
        other => {
            tracing::warn!(status = other, "unknown stored dotfiles status");
            Err(ApiError::from(libredev_common::Error::internal(
                "The dotfiles state could not be read.",
            )))
        }
    }
}

/// Map a `user_dotfiles` row onto the wire projection. `conflicts` and
/// `instructions` are the verbatim CLI arrays; `.bak` backup paths are
/// carried as text for the user to review.
fn settings_from_row(row: &sqlx::PgRow) -> ApiResult<DotfilesSettings> {
    Ok(DotfilesSettings {
        repository: row.get("repository"),
        branch: row.get("branch"),
        status: status_from_stored(&row.get::<String, _>("status"))?,
        last_success_at: row.get("last_success_at"),
        last_failure_at: row.get("last_failure_at"),
        last_error: row.get("last_error"),
        conflicts: row
            .try_get::<SqlJson<Vec<DotfilesConflict>>, _>("conflicts")
            .map(|SqlJson(conflicts)| conflicts.0)
            .unwrap_or_default(),
        install_script: row.get("install_script"),
        instructions: row
            .try_get::<SqlJson<Vec<String>>, _>("instructions")
            .map(|SqlJson(instructions)| instructions.0)
            .unwrap_or_default(),
    })
}

/// Load one owner's projection, if a row exists.
async fn load(db: &PgPool, user_id: uuid::Uuid) -> ApiResult<Option<DotfilesSettings>> {
    let row = sqlx::query(&format!(
        "SELECT {SELECT_COLUMNS} FROM user_dotfiles WHERE user_id = $1"
    ))
    .bind(user_id)
    .fetch_optional(db)
    .await
    .map_err(|error| internal("get dotfiles", &error))?;
    row.map(|row| settings_from_row(&row)).transpose()
}

/// Persist only `repository`/`branch`. Every lifecycle column stays
/// exactly as the last CLI projection wrote it (success never erases
/// failure history; conflicts and their `.bak` paths survive a
/// configuration edit for review), matching the CLI state-file semantics.
async fn upsert_configuration(
    db: &PgPool,
    user_id: uuid::Uuid,
    repository: &str,
    branch: Option<&str>,
) -> ApiResult<DotfilesSettings> {
    let row = sqlx::query(&format!(
        "INSERT INTO user_dotfiles (user_id, repository, branch, updated_at) \
         VALUES ($1, $2, $3, now()) \
         ON CONFLICT (user_id) DO UPDATE SET \
             repository = EXCLUDED.repository, \
             branch = EXCLUDED.branch, \
             updated_at = now() \
         RETURNING {SELECT_COLUMNS}"
    ))
    .bind(user_id)
    .bind(repository)
    .bind(branch)
    .fetch_optional(db)
    .await
    .map_err(|error| internal("update dotfiles", &error))?
    .ok_or_else(|| {
        ApiError::from(libredev_common::Error::not_found().with_detail(
            "The owning user row is no longer live.",
        ))
    })?;
    settings_from_row(&row)
}

#[cfg(test)]
mod tests {
    use super::{status_from_stored, validate_branch, validate_repository};
    use libredev_types::dotfiles::{DOTFILES_MAX_BRANCH_LEN, DOTFILES_MAX_REPOSITORY_LEN};

    #[test]
    fn repository_urls_are_accepted_as_plain_git_values() {
        for url in [
            "https://example.invalid/dotfiles.git",
            "http://git.example.internal/dotfiles",
            "git@example.invalid:dotfiles.git",
            "ssh://git@example.invalid:22/dotfiles.git",
            "file:///srv/dotfiles",
        ] {
            assert!(
                validate_repository("repository", url).is_ok(),
                "valid URL {url} must be accepted"
            );
        }
    }

    #[test]
    fn repository_urls_reject_shell_syntax_whitespace_and_oversize() {
        // Every rejected value would be shell syntax or argv ambiguity if
        // it ever reached a command line; the API refuses it as data.
        for url in [
            "",
            "   ",
            "https://example.invalid/r.git;touch x",
            "https://example.invalid/r.git$(id)",
            "https://example.invalid/r.git`id`",
            "https://example.invalid/r.git|sh",
            "https://example.invalid/r.git && evil",
            "https://example.invalid/r'git",
            "https://example.invalid/r\\git",
            "https://exam ple.invalid/r.git",
            "https://example.invalid/r.git\nGIT_SSH_COMMAND=evil",
            "https://example.invalid/r.git\x09StrictHostKeyChecking=no",
        ] {
            assert!(
                validate_repository("repository", url).is_err(),
                "unsafe value {url:?} must be rejected"
            );
        }
        let long = format!("https://example.invalid/{}.git", "a".repeat(DOTFILES_MAX_REPOSITORY_LEN));
        assert!(validate_repository("repository", &long).is_err());
        // The bound itself is inclusive.
        let exact = format!("h{}x", "a".repeat(DOTFILES_MAX_REPOSITORY_LEN - 2));
        assert!(validate_repository("repository", &exact).is_ok());
    }

    #[test]
    fn branch_names_reject_git_refspec_and_option_injection() {
        for branch in ["main", "feature/workspace", "v1.2.3", "bug-fix_2"] {
            assert!(
                validate_branch("branch", branch).is_ok(),
                "valid branch {branch} must be accepted"
            );
        }
        for branch in [
            "",
            "-upload-pack=bad",
            "--output=/tmp/x",
            "/leading",
            "trailing/",
            "trailing.",
            "a..b",
            "master@{0}",
            "head~1",
            "v2^{}",
            "feat:feature",
            "feat?*",
            "feat[0]",
            "feat branch",
            "feat\tbranch",
            "feat\\branch",
        ] {
            assert!(
                validate_branch("branch", branch).is_err(),
                "unsafe branch {branch:?} must be rejected"
            );
        }
        let long = "b".repeat(DOTFILES_MAX_BRANCH_LEN + 1);
        assert!(validate_branch("branch", &long).is_err());
        assert!(validate_branch("branch", &"b".repeat(DOTFILES_MAX_BRANCH_LEN)).is_ok());
    }

    #[test]
    fn stored_status_vocabulary_is_closed() {
        assert!(status_from_stored("never").is_ok());
        assert!(status_from_stored("success").is_ok());
        assert!(status_from_stored("failure").is_ok());
        // The CHECK constraint makes this unreachable in practice; the
        // route reports an unknown stored value as an internal error
        // rather than coercing it to a plausible status.
        assert!(status_from_stored("reconciling").is_err());
    }
}
