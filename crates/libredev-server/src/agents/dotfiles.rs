//! CLI dotfiles lifecycle ingestion: `POST /agent/dotfiles-state`.
//!
//! This is the projection lane that turns the CLI's local source of truth
//! (`.libredev-dotfiles.json`, `crates/libredev-cli/src/dotfiles.rs`) into
//! the lifecycle columns of the owner's `user_dotfiles` row
//! (migration 0058) that `GET /users/me/dotfiles` projects
//! (`crate::users::dotfiles`). Until a valid report lands here, that
//! projection honestly stays `never`; nothing here fabricates a run.
//!
//! Ownership binding (the core rule): the affected user id is
//! [`crate::agents::store::AgentContext::owner_id`] — the owner of the
//! workspace/build the authenticated agent token resolves to, joined once
//! per request by [`AuthenticatedAgent`]. The wire document carries no
//! user id (and `deny_unknown_fields` refuses any attempt to smuggle one),
//! so a workspace agent can project only into its own owner's row; the
//! existing agent authentication, token scoping, and owner isolation
//! funnels are used exactly as-is and stay untouched.
//!
//! Binding and ordering, mirroring the state-file semantics the site lane
//! pinned (`reports/dotfiles-server-route.md`):
//!
//! * repository/branch — every projection is bound to the repository and
//!   branch the state file names. The row's `repository`/`branch` columns
//!   are the user's configuration: a report whose (repository, branch)
//!   does not equal the stored configuration is refused
//!   (`config_mismatch`), so a stale state file for an old repository can
//!   never overwrite the projection after the user edits the
//!   configuration. With no stored row yet, the first valid report seeds
//!   the binding from the validated state file — that is how the
//!   projection binds to *its* repository before the user has opened the
//!   settings page.
//! * staleness — the newest of `last_success_at`/`last_failure_at` is the
//!   ordering key (the CLI stamps exactly one of them per run, so it is
//!   the run's completion time). A report strictly older than the stored
//!   newest timestamp is refused (`stale`); equal timestamps are the same
//!   run replayed, so replay is idempotent. The same guard rides into the
//!   `UPDATE ... WHERE` clause, so a delayed or replayed report can never
//!   move the projection backwards even under races; per-column
//!   `GREATEST` keeps success and failure history coexisting regardless of
//!   arrival order. All of it runs inside one transaction that locks the
//!   owner's row (`FOR UPDATE`), which also serializes against the
//!   configuration `PUT`.
//! * honesty of absence — an older agent that never reports, a missing
//!   state file, and a `never` state all produce no write at all; the
//!   `never`/empty projection `GET` already answers stays the truth. The
//!   wire vocabulary only accepts completed runs, so even a forged body
//!   cannot reset a real history to `never`.
//!
//! Validation of every field happens before any query: the shared
//! argv-safe repository/branch validators from the user lane, a closed
//! status/timestamp vocabulary with a bounded clock-skew window, the
//! recognized install-script allowlist from `libredev-types` (the
//! projected value is the allowlisted repository-relative name — never a
//! caller-supplied absolute path, and arbitrary script paths are
//! refused), bounded collections and lengths, and single-line sanitized,
//! credential-redacted error/instruction text. The server never clones,
//! symlinks, executes, or deletes anything this document mentions; `.bak`
//! conflict rows are projected verbatim for the owner to review.

use axum::Json;
use axum::extract::State;
use axum::extract::rejection::JsonRejection;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use libredev_agent_api::{
    DOTFILES_MAX_CONFLICTS, DOTFILES_MAX_CONFLICT_FIELD_CHARS, DOTFILES_MAX_ERROR_CHARS,
    DOTFILES_MAX_INSTRUCTION_CHARS, DOTFILES_MAX_INSTRUCTIONS, DotfilesConflictReport,
    DotfilesIngestReason, DotfilesLifecycleStatus, DotfilesStateRequest, DotfilesStateResponse,
};
use serde_json::{Value, json};
use sqlx::Row as _;

use libredev_types::dotfiles::DOTFILES_RECOGNIZED_INSTALL_SCRIPTS;

use crate::users::{validation, validate_branch, validate_repository};
use crate::{ApiResult, AppState};

use super::auth::AuthenticatedAgent;
use super::handlers::json_body;
use super::store::{internal, pool};

/// Agent clocks are only allowed a bounded lead over the server clock.
/// The metadata lane deliberately ignores agent clocks for the same
/// reason: a skewed (or forged) future timestamp would make every later
/// honest report look stale and freeze the projection.
const MAX_REPORT_CLOCK_SKEW: ChronoDuration = ChronoDuration::seconds(300);

/// `POST /agent/dotfiles-state`: project the reporting agent's workspace
/// CLI state file into the *authenticated owner's* lifecycle columns.
pub(super) async fn dotfiles_state(
    State(state): State<AppState>,
    agent: AuthenticatedAgent,
    body: Result<Json<DotfilesStateRequest>, JsonRejection>,
) -> ApiResult<Json<DotfilesStateResponse>> {
    let request = json_body(body)?;
    // Everything invalid is refused before any query touches the row.
    let projection = validate_state(&request, Utc::now())?;

    let db = pool(&state)?;
    // Owner derivation: the token-scoped workspace/build chain, never the
    // request body. Every statement below binds `user_id = owner_id`.
    let owner_id = agent.context.owner_id;
    let mut tx = db.begin().await.map_err(internal)?;

    // Lock the owner's row so this decision and the write below are one
    // serialization point shared with the configuration PUT.
    let stored = sqlx::query(
        "SELECT repository, branch, last_success_at, last_failure_at \
           FROM user_dotfiles WHERE user_id = $1 FOR UPDATE",
    )
    .bind(owner_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(internal)?
    .map(|row| StoredBinding {
        repository: row.get("repository"),
        branch: row.get("branch"),
        last_success_at: row.get("last_success_at"),
        last_failure_at: row.get("last_failure_at"),
    });

    let mut decision = decide(stored.as_ref(), &projection);
    if decision == Decision::Apply {
        let result = sqlx::query(
            "INSERT INTO user_dotfiles \
                    (user_id, repository, branch, status, last_success_at, last_failure_at, \
                     last_error, conflicts, install_script, instructions) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) \
             ON CONFLICT (user_id) DO UPDATE SET \
                 status = EXCLUDED.status, \
                 last_success_at = GREATEST(user_dotfiles.last_success_at, EXCLUDED.last_success_at), \
                 last_failure_at = GREATEST(user_dotfiles.last_failure_at, EXCLUDED.last_failure_at), \
                 last_error = EXCLUDED.last_error, \
                 conflicts = EXCLUDED.conflicts, \
                 install_script = EXCLUDED.install_script, \
                 instructions = EXCLUDED.instructions, \
                 updated_at = now() \
             WHERE user_dotfiles.repository = EXCLUDED.repository \
               AND user_dotfiles.branch IS NOT DISTINCT FROM EXCLUDED.branch \
               AND (GREATEST(user_dotfiles.last_success_at, user_dotfiles.last_failure_at) IS NULL \
                    OR GREATEST(user_dotfiles.last_success_at, user_dotfiles.last_failure_at) \
                       <= GREATEST(EXCLUDED.last_success_at, EXCLUDED.last_failure_at))",
        )
        .bind(owner_id)
        .bind(projection.repository.as_str())
        .bind(projection.branch.as_deref())
        .bind(projection.status)
        .bind(projection.last_success_at)
        .bind(projection.last_failure_at)
        .bind(projection.last_error.as_deref())
        .bind(conflicts_json(&projection.conflicts))
        .bind(projection.install_script)
        .bind(json!(&projection.instructions))
        .execute(&mut *tx)
        .await
        .map_err(internal)?;
        if result.rows_affected() == 0 {
            // The guards rode into the WHERE clause, so a concurrent
            // configuration edit that raced in between the locking read
            // and this statement still refused the write. Re-read and
            // classify honestly; an `Apply` verdict here would mean the
            // row moved to a state this projection can neither prove
            // bound nor fresh, which is reported as stale.
            let reread = sqlx::query(
                "SELECT repository, branch, last_success_at, last_failure_at \
                   FROM user_dotfiles WHERE user_id = $1",
            )
            .bind(owner_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(internal)?
            .map(|row| StoredBinding {
                repository: row.get("repository"),
                branch: row.get("branch"),
                last_success_at: row.get("last_success_at"),
                last_failure_at: row.get("last_failure_at"),
            });
            decision = match decide(reread.as_ref(), &projection) {
                Decision::Apply => Decision::Stale,
                refused => refused,
            };
        }
    }
    tx.commit().await.map_err(internal)?;

    Ok(Json(match decision {
        Decision::Apply => DotfilesStateResponse {
            applied: true,
            reason: None,
        },
        Decision::ConfigMismatch => {
            tracing::warn!(
                agent_id = %agent.agent_id(),
                workspace_id = %agent.context.workspace_id,
                "dotfiles state report ignored: it does not match the owner's stored dotfiles configuration"
            );
            DotfilesStateResponse {
                applied: false,
                reason: Some(DotfilesIngestReason::ConfigMismatch),
            }
        }
        Decision::Stale => {
            tracing::debug!(
                agent_id = %agent.agent_id(),
                "dotfiles state report ignored: a newer projection is already stored"
            );
            DotfilesStateResponse {
                applied: false,
                reason: Some(DotfilesIngestReason::Stale),
            }
        }
    }))
}

/// The validated, sanitized projection of one state report.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Projection {
    repository: String,
    branch: Option<String>,
    status: &'static str,
    last_success_at: Option<DateTime<Utc>>,
    last_failure_at: Option<DateTime<Utc>>,
    last_error: Option<String>,
    conflicts: Vec<DotfilesConflictReport>,
    install_script: Option<&'static str>,
    instructions: Vec<String>,
}

/// The persisted half of one owner's row this lane reads.
#[derive(Debug, Clone, PartialEq, Eq)]
struct StoredBinding {
    repository: String,
    branch: Option<String>,
    last_success_at: Option<DateTime<Utc>>,
    last_failure_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Decision {
    Apply,
    ConfigMismatch,
    Stale,
}

/// Newest run-completion timestamp of one history pair; the CLI stamps
/// exactly one of the two per run, so this is when the newest run ended.
fn newest(success: Option<DateTime<Utc>>, failure: Option<DateTime<Utc>>) -> Option<DateTime<Utc>> {
    success.into_iter().chain(failure).max()
}

/// Pure binding/ordering decision, shared by the locking pre-read and the
/// post-race classification. Exact repository/branch equality is the
/// binding rule: the configuration PUT is the only other writer of those
/// columns, so any edit makes reports for the old values refuse — until a
/// CLI run for the new configuration re-establishes the binding.
fn decide(stored: Option<&StoredBinding>, projection: &Projection) -> Decision {
    let Some(stored) = stored else {
        // No row yet: this projection seeds the configuration binding.
        return Decision::Apply;
    };
    if stored.repository != projection.repository || stored.branch != projection.branch {
        return Decision::ConfigMismatch;
    }
    if let (Some(stored_newest), Some(candidate_newest)) = (
        newest(stored.last_success_at, stored.last_failure_at),
        newest(projection.last_success_at, projection.last_failure_at),
    ) && stored_newest > candidate_newest
    {
        return Decision::Stale;
    }
    Decision::Apply
}

/// Validate one state report into a projection. Everything here is pure
/// and runs before any query.
fn validate_state(request: &DotfilesStateRequest, now: DateTime<Utc>) -> ApiResult<Projection> {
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

    // Closed status vocabulary with the CLI's history invariants: the
    // status must name the newest stamped run, so a success cannot hide a
    // newer forged failure (or vice versa), and the ordering key below is
    // exactly the timestamp of the run the status claims.
    let (success, failure) = (request.last_success_at, request.last_failure_at);
    match request.status {
        DotfilesLifecycleStatus::Success if success.is_none() => {
            return Err(validation(
                "last_success_at",
                "a success report must carry the completion time of the successful run",
            ));
        }
        DotfilesLifecycleStatus::Failure if failure.is_none() => {
            return Err(validation(
                "last_failure_at",
                "a failure report must carry the completion time of the failed run",
            ));
        }
        _ => {}
    }
    let status_newest = match request.status {
        DotfilesLifecycleStatus::Success => success,
        DotfilesLifecycleStatus::Failure => failure,
    };
    if newest(success, failure) != status_newest {
        return Err(validation(
            "status",
            "status must name the run that completed most recently",
        ));
    }
    // A success projection mirrors the CLI clearing `last_error`; planting
    // error text under a success status would falsify the run.
    if request.status == DotfilesLifecycleStatus::Success && request.last_error.is_some() {
        return Err(validation(
            "last_error",
            "only a failure report may carry last_error",
        ));
    }
    for (field, timestamp) in [
        ("last_success_at", success),
        ("last_failure_at", failure),
    ] {
        if let Some(timestamp) = timestamp
            && timestamp > now + MAX_REPORT_CLOCK_SKEW
        {
            return Err(validation(
                field,
                "is too far in the future for this agent clock to be trusted",
            ));
        }
    }

    let install_script = match request.install_script.as_deref() {
        None => None,
        Some(value) => Some(canonical_install_script(value).ok_or_else(|| {
            validation(
                "install_script",
                "must name one of the CLI-recognized install scripts; arbitrary script paths are refused",
            )
        })?),
    };

    if request.conflicts.len() > DOTFILES_MAX_CONFLICTS {
        return Err(validation(
            "conflicts",
            format!("must carry at most {DOTFILES_MAX_CONFLICTS} preserved conflict rows"),
        ));
    }
    let mut conflicts = Vec::with_capacity(request.conflicts.len());
    for conflict in &request.conflicts {
        let mut row = DotfilesConflictReport {
            source: String::new(),
            destination: String::new(),
            backup: String::new(),
        };
        for (field, value) in [
            ("source", &conflict.source),
            ("destination", &conflict.destination),
            ("backup", &conflict.backup),
        ] {
            let trimmed = value.trim();
            if trimmed.is_empty() {
                return Err(validation(field, "must be a non-empty path"));
            }
            if value.chars().any(char::is_control) {
                return Err(validation(field, "must not contain control characters"));
            }
            if trimmed.chars().count() > DOTFILES_MAX_CONFLICT_FIELD_CHARS {
                return Err(validation(
                    field,
                    format!(
                        "must be at most {DOTFILES_MAX_CONFLICT_FIELD_CHARS} characters; conflict paths are projected verbatim, never truncated"
                    ),
                ));
            }
            let value = match field {
                "source" => &mut row.source,
                "destination" => &mut row.destination,
                _ => &mut row.backup,
            };
            *value = redact_url_credentials(trimmed);
        }
        // The CLI only ever records a preserved `.bak`/`.bak.N` path here;
        // requiring the spelling is what keeps the projection honest about
        // what the local run preserved (and this lane never deletes).
        if !is_backup_path(&row.backup) {
            return Err(validation(
                "backup",
                "must name the preserved .bak path the CLI moved the conflicting file to",
            ));
        }
        conflicts.push(row);
    }

    let last_error = request
        .last_error
        .as_deref()
        .map(|error| sanitize_reported_text(error, DOTFILES_MAX_ERROR_CHARS))
        .filter(|error| !error.is_empty());

    if request.instructions.len() > DOTFILES_MAX_INSTRUCTIONS {
        return Err(validation(
            "instructions",
            format!("must carry at most {DOTFILES_MAX_INSTRUCTIONS} instructions"),
        ));
    }
    let instructions = request
        .instructions
        .iter()
        .map(|instruction| sanitize_reported_text(instruction, DOTFILES_MAX_INSTRUCTION_CHARS))
        .filter(|instruction| !instruction.is_empty())
        .collect();

    Ok(Projection {
        repository: repository.to_owned(),
        branch: branch.map(str::to_owned),
        status: request.status.as_str(),
        last_success_at: success,
        last_failure_at: failure,
        last_error,
        conflicts,
        install_script,
        instructions,
    })
}

/// Project a reported install-script path onto the shared allowlist: the
/// accepted value is either exactly a recognized entry (the
/// repository-relative spelling) or an absolute workspace path whose
/// trailing components are exactly one recognized entry at a `/` boundary.
/// The returned value is the allowlisted repository-relative name — the
/// only form this column ever holds — with the longest entry winning
/// (`script/install.sh` over `install.sh`). Anything else, including
/// arbitrary paths, traversal, whitespace, or control characters, is
/// refused. The server never executes the named script; this column is a
/// projection of what the CLI ran after explicit confirmation.
fn canonical_install_script(value: &str) -> Option<&'static str> {
    if value.is_empty()
        || value.chars().any(|c| c.is_control() || c.is_whitespace())
        || value.contains("..")
    {
        return None;
    }
    let absolute = value.starts_with('/');
    DOTFILES_RECOGNIZED_INSTALL_SCRIPTS
        .iter()
        .copied()
        .filter(|entry| {
            value == *entry
                || (absolute && value.strip_suffix(*entry).is_some_and(|rest| rest.ends_with('/')))
        })
        .max_by_key(|entry| entry.len())
}

/// Whether `path`'s file name is a CLI backup spelling (`.bak` suffix,
/// optionally `.bak.<index>` for repeated conflicts).
fn is_backup_path(path: &str) -> bool {
    let file = path.rsplit(['/', '\\']).next().unwrap_or(path);
    match file.strip_suffix(".bak") {
        Some(base) => !base.is_empty(),
        None => match file.split_once(".bak.") {
            Some((base, index)) => !base.is_empty() && !index.is_empty() && index.chars().all(|c| c.is_ascii_digit()),
            None => false,
        },
    }
}

/// Sanitize one piece of agent-controlled text for durable storage:
/// control characters collapse to spaces, whitespace runs collapse, URL
/// credentials are redacted, and an over-long line truncates to the bound
/// with a visible ellipsis (same posture as the metadata lane's
/// collector-error sanitizer).
fn sanitize_reported_text(text: &str, max_chars: usize) -> String {
    let flattened: String = text
        .chars()
        .map(|character| if character.is_control() { ' ' } else { character })
        .collect();
    let collapsed = flattened.split_whitespace().collect::<Vec<_>>().join(" ");
    let redacted = redact_url_credentials(&collapsed);
    if redacted.chars().count() <= max_chars {
        return redacted;
    }
    let truncated: String = redacted.chars().take(max_chars.saturating_sub(1)).collect();
    format!("{truncated}…")
}

/// Replace the `user:password@` (or token-only) userinfo of every
/// scheme-qualified URL with `***@`. Clone URLs carrying embedded
/// credentials appear in Git error output verbatim, and the CLI state
/// file preserves that output; the projection must show *that a
/// credentialed URL failed*, never the credential itself. Bare
/// `git@host:path` scp-style user names are not credentials and stay.
fn redact_url_credentials(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(scheme_at) = rest.find("://") {
        let scheme_end = scheme_at + 3;
        out.push_str(&rest[..scheme_end]);
        let authority_end = rest[scheme_end..]
            .find(|c: char| c == '/' || c == '\\' || c.is_whitespace())
            .map_or(rest.len(), |offset| scheme_end + offset);
        let authority = &rest[scheme_end..authority_end];
        match authority.rfind('@') {
            Some(at) if at > 0 => {
                out.push_str("***@");
                out.push_str(&authority[at + 1..]);
            }
            _ => out.push_str(authority),
        }
        rest = &rest[authority_end..];
    }
    out.push_str(rest);
    out
}

/// Conflict rows as the `conflicts` jsonb projection. Key names match the
/// wire DTO the site reads.
fn conflicts_json(conflicts: &[DotfilesConflictReport]) -> Value {
    Value::Array(
        conflicts
            .iter()
            .map(|conflict| {
                json!({
                    "source": conflict.source,
                    "destination": conflict.destination,
                    "backup": conflict.backup,
                })
            })
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{TimeZone, Utc};

    fn at(hour: u32, minute: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 12, 23, hour, minute, 0).unwrap()
    }

    fn success_at(success: DateTime<Utc>) -> DotfilesStateRequest {
        DotfilesStateRequest {
            repository: "https://example.invalid/dotfiles.git".to_owned(),
            branch: Some("main".to_owned()),
            status: DotfilesLifecycleStatus::Success,
            last_success_at: Some(success),
            last_failure_at: None,
            last_error: None,
            conflicts: Vec::new(),
            install_script: None,
            instructions: Vec::new(),
        }
    }

    fn projection(
        repository: &str,
        branch: Option<&str>,
        success: Option<DateTime<Utc>>,
        failure: Option<DateTime<Utc>>,
    ) -> Projection {
        Projection {
            repository: repository.to_owned(),
            branch: branch.map(str::to_owned),
            status: "success",
            last_success_at: success,
            last_failure_at: failure,
            last_error: None,
            conflicts: Vec::new(),
            install_script: None,
            instructions: Vec::new(),
        }
    }

    // -- recognized install scripts ------------------------------------

    #[test]
    fn install_script_projections_come_from_the_allowlist_only() {
        // The CLI records the absolute path inside the workspace repo.
        assert_eq!(
            canonical_install_script("/home/coder/.dotfiles/install.sh"),
            Some("install.sh")
        );
        // The most specific recognized entry wins over the short spelling.
        assert_eq!(
            canonical_install_script("/home/coder/.dotfiles/script/bootstrap.sh"),
            Some("script/bootstrap.sh")
        );
        assert_eq!(canonical_install_script("setup"), Some("setup"));
        assert_eq!(
            canonical_install_script("script/install"),
            Some("script/install")
        );
    }

    #[test]
    fn arbitrary_or_smuggled_install_script_paths_are_refused() {
        for smuggled in [
            "",
            "/tmp/evil.sh",
            "/home/coder/.dotfiles/notinstall.sh",
            // boundary: only a path separator may precede the name
            "/repo/myinstall.sh",
            "/repo/..",
            "/repo/../install.sh",
            "C:\\evil\\install.sh.exe",
            "install.sh;sh",
            "install.sh\nX-Trailed",
            "/repo/install.sh/../../evil",
            "~/install.sh",
        ] {
            assert!(
                canonical_install_script(smuggled).is_none(),
                "{smuggled:?} must be refused"
            );
        }
    }

    #[test]
    fn backup_paths_require_the_cli_preservation_spelling() {
        assert!(is_backup_path("/home/coder/.vimrc.bak"));
        assert!(is_backup_path("/home/coder/.gitconfig.bak.1"));
        assert!(is_backup_path("/home/coder/.gitconfig.bak.42"));
        for not_a_backup in [
            "/home/coder/.vimrc",
            "/home/coder/.vimrc.keep",
            "/home/coder/.vimrc.bak.x",
            "/home/coder/.vimrc.bak.",
            ".bak",
            "/repo/overwrite",
        ] {
            assert!(!is_backup_path(not_a_backup), "{not_a_backup}");
        }
    }

    // -- binding and ordering decisions ---------------------------------

    #[test]
    fn first_projection_seeds_the_repository_branch_binding() {
        assert_eq!(
            decide(
                None,
                &projection("https://a.test/r.git", Some("main"), Some(at(10)), None)
            ),
            Decision::Apply
        );
    }

    #[test]
    fn binding_is_exact_on_repository_and_branch() {
        let stored = StoredBinding {
            repository: "https://a.test/r.git".to_owned(),
            branch: Some("main".to_owned()),
            last_success_at: Some(at(10)),
            last_failure_at: None,
        };
        // Same repository and branch: eligible.
        assert_eq!(
            decide(
                Some(&stored),
                &projection("https://a.test/r.git", Some("main"), Some(at(11)), None)
            ),
            Decision::Apply
        );
        // A state file for another repository: refused (stale file from
        // before the user switched, or a forged report).
        assert_eq!(
            decide(
                Some(&stored),
                &projection("https://b.test/r.git", Some("main"), Some(at(11)), None)
            ),
            Decision::ConfigMismatch
        );
        // Branch edits bind too — including None vs Some in both
        // directions (repository default versus explicit branch).
        assert_eq!(
            decide(
                Some(&stored),
                &projection("https://a.test/r.git", None, Some(at(11)), None)
            ),
            Decision::ConfigMismatch
        );
        let stored_default = StoredBinding {
            branch: None,
            ..stored
        };
        assert_eq!(
            decide(
                Some(&stored_default),
                &projection("https://a.test/r.git", Some("dev"), Some(at(11)), None)
            ),
            Decision::ConfigMismatch
        );
        assert_eq!(
            decide(
                Some(&stored_default),
                &projection("https://a.test/r.git", None, Some(at(11)), None)
            ),
            Decision::Apply
        );
    }

    #[test]
    fn stale_and_replayed_reports_never_move_the_projection_backwards() {
        let stored = StoredBinding {
            repository: "https://a.test/r.git".to_owned(),
            branch: Some("main".to_owned()),
            last_success_at: Some(at(10)),
            last_failure_at: Some(at(9)),
        };
        // Older newest timestamp: refused (a delayed report from a
        // reconnecting agent cannot resurrect the failure it lost to).
        assert_eq!(
            decide(
                Some(&stored),
                &projection("https://a.test/r.git", Some("main"), Some(at(9)), Some(at(8)))
            ),
            Decision::Stale
        );
        // Equal newest timestamp: the same run replayed, so replaying it
        // is idempotent rather than refused.
        assert_eq!(
            decide(
                Some(&stored),
                &projection("https://a.test/r.git", Some("main"), Some(at(10)), Some(at(9)))
            ),
            Decision::Apply
        );
        // A genuinely newer run applies.
        assert_eq!(
            decide(
                Some(&stored),
                &projection("https://a.test/r.git", Some("main"), Some(at(12)), Some(at(9)))
            ),
            Decision::Apply
        );
        // History coexistence inputs: a stored success with no failure
        // yet still refuses an older failure-only replay.
        let success_only = StoredBinding {
            last_failure_at: None,
            ..stored.clone()
        };
        assert_eq!(
            decide(
                Some(&success_only),
                &projection("https://a.test/r.git", Some("main"), None, Some(at(8)))
            ),
            Decision::Stale
        );
        // A row configured but never run has no ordering key: the first
        // lifecycle report always applies.
        let never_run = StoredBinding {
            last_success_at: None,
            last_failure_at: None,
            ..stored
        };
        assert_eq!(
            decide(
                Some(&never_run),
                &projection("https://a.test/r.git", Some("main"), None, Some(at(1)))
            ),
            Decision::Apply
        );
    }

    // -- report validation ----------------------------------------------

    fn validate(request: &DotfilesStateRequest) -> ApiResult<Projection> {
        validate_state(request, at(12))
    }

    #[test]
    fn valid_reports_project_verbatim_after_normalization() {
        let mut request = success_at(at(10));
        request.last_failure_at = Some(at(9));
        request.conflicts = vec![DotfilesConflictReport {
            source: "/home/coder/.dotfiles/.vimrc".to_owned(),
            destination: "/home/coder/.vimrc".to_owned(),
            backup: "/home/coder/.vimrc.bak.1".to_owned(),
        }];
        request.install_script = Some("/home/coder/.dotfiles/install.sh".to_owned());
        request.instructions = vec!["Review the conflict at /home/coder/.vimrc.".to_owned()];
        let projection = validate(&request).expect("valid");
        assert_eq!(projection.status, "success");
        assert_eq!(projection.install_script, Some("install.sh"));
        assert_eq!(projection.conflicts.len(), 1);
        assert_eq!(projection.conflicts[0].backup, "/home/coder/.vimrc.bak.1");
        assert_eq!(projection.instructions[0], "Review the conflict at /home/coder/.vimrc.");
        assert!(projection.last_error.is_none());
    }

    #[test]
    fn status_vocabulary_and_history_are_enforced() {
        // `never` cannot even be deserialized (DTO test in
        // libredev-agent-api); here the completed-run invariants bind.
        let mut no_completion = success_at(at(10));
        no_completion.last_success_at = None;
        assert!(validate(&no_completion).is_err(), "success needs its completion time");

        let mut failure = success_at(at(10));
        failure.status = DotfilesLifecycleStatus::Failure;
        assert!(validate(&failure).is_err(), "failure needs its completion time");

        // A success cannot hide a *newer* failure timestamp (or vice versa).
        let mut inverted = success_at(at(10));
        inverted.last_failure_at = Some(at(11));
        assert!(validate(&inverted).is_err(), "status must name the newest run");

        // A success never carries an error text.
        let mut lying_success = success_at(at(10));
        lying_success.last_error = Some("everything is fine".to_owned());
        assert!(validate(&lying_success).is_err());

        // Future beyond the skew window is refused; inside it applies.
        let mut future = success_at(at(10) + ChronoDuration::hours(1));
        assert!(validate(&future).is_err());
        future = success_at(at(12) + ChronoDuration::minutes(1));
        assert!(validate(&future).is_ok());
    }

    #[test]
    fn repository_and_branch_use_the_shared_argv_safe_validators() {
        for unsafe_value in [
            "https://example.invalid/r.git;touch x",
            "https://example.invalid/r.git GIT_SSH_COMMAND=evil",
            "https://example.invalid/r.git\nGIT_SSH_COMMAND=evil",
            "",
        ] {
            let mut request = success_at(at(10));
            request.repository = unsafe_value.to_owned();
            assert!(validate(&request).is_err(), "{unsafe_value:?}");
        }
        for unsafe_branch in ["-upload-pack=bad", "a..b", "master@{0}", ""] {
            let mut request = success_at(at(10));
            request.branch = Some(unsafe_branch.to_owned());
            // `""` normalizes to None (repository default) and is fine;
            // the unsafe spellings must fail.
            if unsafe_branch.is_empty() {
                assert!(validate(&request).is_ok());
            } else {
                assert!(validate(&request).is_err(), "{unsafe_branch:?}");
            }
        }
    }

    #[test]
    fn smuggled_install_scripts_are_refused_and_nothing_persists() {
        let mut request = success_at(at(10));
        for smuggled in ["/tmp/evil.sh", "/repo/myinstall.sh", "rm -rf.sh"] {
            request.install_script = Some(smuggled.to_owned());
            assert!(validate(&request).is_err(), "{smuggled:?}");
        }
    }

    #[test]
    fn conflict_rows_are_bounded_and_must_name_preserved_backups() {
        let mut request = success_at(at(10));
        request.conflicts = (0..=DOTFILES_MAX_CONFLICTS)
            .map(|index| DotfilesConflictReport {
                source: format!("/home/coder/.dotfiles/.file{index}"),
                destination: format!("/home/coder/.file{index}"),
                backup: format!("/home/coder/.file{index}.bak"),
            })
            .collect();
        assert!(validate(&request).is_err(), "collection count is bounded");

        request.conflicts = vec![DotfilesConflictReport {
            source: "/home/coder/.dotfiles/.vimrc".to_owned(),
            destination: "/home/coder/.vimrc".to_owned(),
            backup: "/home/coder/.vimrc.original".to_owned(),
        }];
        assert!(validate(&request).is_err(), "only .bak preservation spells the truth");

        request.conflicts = vec![DotfilesConflictReport {
            source: String::new(),
            destination: "/home/coder/.vimrc".to_owned(),
            backup: "/home/coder/.vimrc.bak".to_owned(),
        }];
        assert!(validate(&request).is_err());

        request.conflicts = vec![DotfilesConflictReport {
            source: "/home/coder/.dotfiles/.vimrc".to_owned(),
            destination: format!("/home/coder/{}.vimrc", "d".repeat(DOTFILES_MAX_CONFLICT_FIELD_CHARS)),
            backup: "/home/coder/.vimrc.bak".to_owned(),
        }];
        assert!(validate(&request).is_err(), "paths are projected verbatim, so oversized is refused");
    }

    #[test]
    fn error_and_instruction_text_is_sanitized_redacted_and_bounded() {
        let mut failure = success_at(at(9));
        failure.status = DotfilesLifecycleStatus::Failure;
        failure.last_failure_at = Some(at(10));
        failure.last_error = Some(
            "clone https://user:ghp_supersecret@github.com/owner/dotfiles.git failed\n at line\t2"
                .to_owned(),
        );
        failure.instructions = vec![
            "push origin main with https://tok3n@example.invalid/r.git again".to_owned(),
            "   ".to_owned(),
        ];
        let projection = validate(&failure).expect("valid failure report");
        let error = projection.last_error.expect("error survives");
        assert!(!error.contains("ghp_supersecret"), "{error}");
        assert!(error.contains("https://***@github.com/owner/dotfiles.git"), "{error}");
        assert!(!error.contains('\n') && !error.contains('\t'), "{error}");
        assert_eq!(projection.instructions.len(), 1, "blank instructions are dropped");
        assert!(
            projection.instructions[0].contains("https://***@example.invalid/r.git"),
            "{}",
            projection.instructions[0]
        );

        let mut huge = success_at(at(10));
        huge.status = DotfilesLifecycleStatus::Failure;
        huge.last_failure_at = Some(at(10));
        huge.last_error = Some("x".repeat(DOTFILES_MAX_ERROR_CHARS * 3));
        let projection = validate(&huge).expect("valid");
        let error = projection.last_error.expect("bounded error");
        assert_eq!(error.chars().count(), DOTFILES_MAX_ERROR_CHARS);
        assert!(error.ends_with('…'));

        let mut too_many_instructions = success_at(at(10));
        too_many_instructions.instructions =
            (0..=DOTFILES_MAX_INSTRUCTIONS).map(|index| format!("step {index}")).collect();
        assert!(validate(&too_many_instructions).is_err());
    }

    #[test]
    fn credential_redaction_targets_scheme_urls_only() {
        assert_eq!(
            redact_url_credentials("https://u:p@host/x"),
            "https://***@host/x"
        );
        assert_eq!(
            redact_url_credentials("ssh://token@example.invalid:222/r.git"),
            "ssh://***@example.invalid:222/r.git"
        );
        // scp-style `git@` user names are not credentials.
        assert_eq!(
            redact_url_credentials("git@example.invalid:dotfiles.git"),
            "git@example.invalid:dotfiles.git"
        );
        assert_eq!(
            redact_url_credentials("no urls here at all"),
            "no urls here at all"
        );
        assert_eq!(
            redact_url_credentials("a https://a:b@one.test/x and https://c:d@two.test/y"),
            "a https://***@one.test/x and https://***@two.test/y"
        );
    }

    #[test]
    fn conflicts_json_keeps_the_wire_row_shape() {
        let value = conflicts_json(&[DotfilesConflictReport {
            source: "s".to_owned(),
            destination: "d".to_owned(),
            backup: "b".to_owned(),
        }]);
        assert_eq!(
            value,
            json!([{"source": "s", "destination": "d", "backup": "b"}])
        );
    }
}
