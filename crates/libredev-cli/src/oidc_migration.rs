//! Operator CLI for the OIDC issuer-migration workflow
//! ([`libredev_server::oidc::issuer_migration`]).
//!
//! NOT YET REGISTERED: this module is self-contained and compiles without
//! touching `cli.rs`/`lib.rs`. The integration lane wires it up with two
//! additive registrations (see `reports/oidc-issuer-migration-recovery.md`
//! for the exact handoff): a `pub mod oidc_migration;` line in
//! `libredev-cli/src/lib.rs` and a `ServerCommand::OidcMigration` variant
//! whose dispatch arm loads the deployment, connects the pool through
//! [`libredev_server::boot::connect_pool`], and calls [`execute`].
//!
//! Usage shape (mirrors the analysis-first, confirm-to-write posture of
//! the domain module):
//!
//! ```text
//! libredev server oidc-migration \
//!     --from https://old-idp.example.com/realms/main \
//!     --to   https://id.example.com/realms/main \
//!     --as   admin
//! # dry run; re-run with:
//!     --confirm-issuer https://id.example.com/realms/main
//! ```
//!
//! Safety posture (enforced by the domain module, surfaced here):
//! * default run is DRY-RUN — analysis plus a preview of what a confirmed
//!   run would do, with zero writes;
//! * writes require `--confirm-issuer` to name the target issuer exactly;
//! * the operator (`--as`) must be a live site owner, and the durable
//!   apply re-verifies that inside the transaction;
//! * automatic relink only ever moves same-subject links, and only with
//!   subject-continuity evidence from both discovery documents; everyone
//!   else is routed with guidance to the verified conversion flow.
//!
//! The runner core ([`run`]) is pure over injectable seams
//! ([`MigrationStore`], [`DiscoveryFetcher`]) so every guarantee is unit
//! tested without a database or network. [`execute`] is the thin database
//! binding used by the (future) dispatch arm.

use std::sync::Arc;

use libredev_server::{
    audit::{AuditRecorder, SqlAuditStore},
    oidc::issuer_migration::{
        DiscoveryFetcher, IssuerUrlPolicy, MigrationActor, MigrationError, MigrationStore,
        PgIssuerMigrationStore, PinnedDiscoveryFetcher, RecoveryRequest, analyze,
        assess_subject_continuity, discover_issuer, plan_recovery, render_analysis, render_outcome,
        render_plan,
    },
};
use sqlx::{PgPool, Row as _};

/// CLI-level failures: argument parsing plus everything the domain layer
/// can refuse with.
#[derive(Debug, thiserror::Error)]
pub enum CliError {
    #[error("usage: {0}")]
    Usage(String),
    #[error(transparent)]
    Migration(#[from] MigrationError),
}

/// One parsed `oidc-migration` invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invocation {
    pub source_issuer: String,
    pub target_issuer: String,
    pub operator_username: String,
    pub confirm_issuer: Option<String>,
    pub policy: IssuerUrlPolicy,
}

const USAGE: &str = "server oidc-migration --from <ISSUER> --to <ISSUER> --as <USERNAME> \
                     [--confirm-issuer <ISSUER>] [--allow-insecure-http]";

/// Parse the argument vector (everything after `oidc-migration`). Hand
/// rolled (not clap) so the future clap wiring in `cli.rs` stays a thin
/// pass-through and the parsing rules stay unit-testable.
///
/// # Errors
///
/// [`CliError::Usage`] with the usage line and the specific problem.
pub fn parse_invocation(args: &[String]) -> Result<Invocation, CliError> {
    let mut source = None;
    let mut target = None;
    let mut operator = None;
    let mut confirm = None;
    let mut allow_insecure_http = false;
    let mut index = 0;
    let take_value = |flag: &str,
                      slot: &Option<String>,
                      next: Option<String>|
     -> Result<String, CliError> {
        if slot.is_some() {
            return Err(CliError::Usage(format!("{flag} given more than once")));
        }
        next.filter(|value| !value.starts_with("--"))
            .ok_or_else(|| CliError::Usage(format!("{flag} requires a value")))
    };
    while index < args.len() {
        let flag = args[index].as_str();
        let next = args.get(index + 1).cloned();
        match flag {
            "--from" => source = Some(take_value("--from", &source, next)?),
            "--to" => target = Some(take_value("--to", &target, next)?),
            "--as" => operator = Some(take_value("--as", &operator, next)?),
            "--confirm-issuer" => {
                confirm = Some(take_value("--confirm-issuer", &confirm, next)?);
            }
            "--allow-insecure-http" => allow_insecure_http = true,
            "--help" | "-h" => return Err(CliError::Usage(USAGE.to_owned())),
            other => {
                return Err(CliError::Usage(format!(
                    "unknown argument {other:?}; expected: {USAGE}"
                )));
            }
        }
        if matches!(
            flag,
            "--from" | "--to" | "--as" | "--confirm-issuer"
        ) {
            index += 2;
        } else {
            index += 1;
        }
    }
    let missing = |name: &str| CliError::Usage(format!("{name} is required; expected: {USAGE}"));
    Ok(Invocation {
        source_issuer: source.ok_or_else(|| missing("--from"))?,
        target_issuer: target.ok_or_else(|| missing("--to"))?,
        operator_username: operator.ok_or_else(|| missing("--as"))?,
        confirm_issuer: confirm,
        policy: IssuerUrlPolicy {
            allow_insecure_http,
        },
    })
}

/// Everything [`run`] needs injected: the identity store, the discovery
/// transport, and the deployment's configured OIDC issuer (from
/// `oidc.issuer`; `None` when OIDC is not configured — then recovery
/// refuses rather than migrating onto an issuer nothing uses).
pub struct RunContext<'a> {
    pub store: &'a dyn MigrationStore,
    pub fetcher: &'a dyn DiscoveryFetcher,
    pub configured_issuer: Option<String>,
}

/// Run the workflow and render everything the operator should see.
///
/// `Ok(String)` is the complete report (dry-run or applied). Errs are
/// honest refusals; their messages name the follow-up path (verified
/// conversion) wherever one exists.
///
/// # Errors
///
/// Any [`MigrationError`] refusal: invalid issuers, discovery failures,
/// unverified continuity, missing/mismatched confirmation, or store
/// failures (which are full rollbacks).
pub async fn run(
    invocation: &Invocation,
    actor: MigrationActor,
    context: &RunContext<'_>,
) -> Result<String, CliError> {
    let previous =
        discover_issuer(&invocation.source_issuer, context.fetcher, &invocation.policy).await?;
    let next =
        discover_issuer(&invocation.target_issuer, context.fetcher, &invocation.policy).await?;
    let continuity = assess_subject_continuity(&previous, &next);
    let snapshot = context.store.list_identity_links().await?;
    let analysis = analyze(
        &snapshot,
        context.configured_issuer.as_deref(),
        chrono::Utc::now(),
    );
    let dry_run = invocation.confirm_issuer.is_none();
    let mut out = render_analysis(&analysis, dry_run);

    let build_request = |confirm: Option<String>| RecoveryRequest {
        actor: actor.clone(),
        previous_issuer: invocation.source_issuer.clone(),
        target_issuer: invocation.target_issuer.clone(),
        confirm_issuer: confirm,
        configured_issuer: context.configured_issuer.clone(),
        continuity: continuity.clone(),
        policy: invocation.policy,
    };
    if dry_run {
        // Preview the confirmed plan with a synthetic confirmation that
        // never reaches the apply path: the dry run shows exactly what a
        // confirmed run would write, and writes nothing.
        match plan_recovery(&snapshot, &build_request(Some(next.issuer.clone()))) {
            Ok(preview) => {
                out.push('\n');
                out.push_str(&render_plan(&preview));
                out.push_str(
                    "DRY RUN: nothing was written. Re-run with --confirm-issuer <target> to \
                     apply exactly the plan above.\n",
                );
            }
            Err(reason) => {
                // Even the preview refuses; surface that guidance now
                // (e.g. unverified continuity) instead of letting the
                // operator discover it only after adding a confirmation
                // flag.
                out.push('\n');
                out.push_str(&format!("A confirmed run would refuse: {reason}\n"));
            }
        }
    } else {
        let plan = plan_recovery(&snapshot, &build_request(invocation.confirm_issuer.clone()))?;
        out.push('\n');
        out.push_str(&render_plan(&plan));
        let outcome = context.store.apply_relink(&plan).await?;
        out.push('\n');
        out.push_str(&render_outcome(&plan, &outcome));
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Database binding (used by the future dispatch arm; needs a live pool)
// ---------------------------------------------------------------------------

/// Resolve the `--as` operator: must be a live user, and a site owner
/// (the durable apply re-verifies ownership inside the transaction; this
/// check just fails fast with a good message).
///
/// # Errors
///
/// [`MigrationError::OperatorNotFound`] or [`MigrationError::NotAuthorized`].
pub async fn resolve_operator(
    pool: &PgPool,
    username: &str,
) -> Result<MigrationActor, MigrationError> {
    let row = sqlx::query(
        "SELECT u.id, EXISTS (SELECT 1 FROM role_assignments ra \
           JOIN roles r ON r.id = ra.role_id \
          WHERE ra.user_id = u.id AND r.deleted_at IS NULL \
            AND r.organization_id IS NULL AND lower(r.name) = 'owner') AS owned \
         FROM users u WHERE lower(u.username) = lower($1) AND u.deleted_at IS NULL",
    )
    .bind(username)
    .fetch_optional(pool)
    .await
    .map_err(|error| MigrationError::Store(error.to_string()))?;
    let Some(row) = row else {
        return Err(MigrationError::OperatorNotFound(username.to_owned()));
    };
    let owned: bool = row
        .try_get("owned")
        .map_err(|error| MigrationError::Store(error.to_string()))?;
    if !owned {
        return Err(MigrationError::NotAuthorized);
    }
    Ok(MigrationActor {
        user_id: row
            .try_get("id")
            .map_err(|error| MigrationError::Store(error.to_string()))?,
        username: username.to_owned(),
    })
}

/// Full database-bound run: real store (with durable audit), real pinned
/// discovery, operator from the users table. The configured-issuer input
/// comes from `deployment.oidc.issuer` — the caller passes it so this
/// stays config-shape agnostic.
///
/// The recorder runs without export fan-out (the durable `audit_logs`
/// rows are the source of truth for the migration; deployment webhooks
/// are the server process's business, not the CLI's).
///
/// # Errors
///
/// Any refusal from [`run`] plus operator-resolution failures.
pub async fn execute(
    pool: &PgPool,
    invocation: &Invocation,
    configured_issuer: Option<String>,
) -> Result<String, CliError> {
    let actor = resolve_operator(pool, &invocation.operator_username).await?;
    let audit = Arc::new(
        AuditRecorder::new(Arc::new(SqlAuditStore::new(pool.clone()))).without_exporters(),
    );
    let store = PgIssuerMigrationStore::new(pool.clone(), audit);
    let fetcher = PinnedDiscoveryFetcher::default();
    let context = RunContext {
        store: &store,
        fetcher: &fetcher,
        configured_issuer,
    };
    run(invocation, actor, &context).await
}

// ---------------------------------------------------------------------------
// Tests (no database, no network: both seams are in-memory/scripted)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use libredev_server::{
        authn::store::UserStatus,
        oidc::issuer_migration::{InMemoryIssuerMigrationStore, SeededIdentity},
    };
    use serde_json::{Value, json};
    use std::sync::Mutex;

    fn args(pairs: &[&str]) -> Vec<String> {
        pairs.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn parse_requires_core_flags_and_rejects_strays() {
        let parsed = parse_invocation(&args(&[
            "--from",
            "https://old.example.com",
            "--to",
            "https://id.example.com",
            "--as",
            "admin",
        ]))
        .expect("valid");
        assert!(parsed.confirm_issuer.is_none());
        assert!(!parsed.policy.allow_insecure_http);
        assert!(matches!(
            parse_invocation(&args(&["--to", "https://id.example.com", "--as", "admin"])),
            Err(CliError::Usage(reason)) if reason.contains("--from")
        ));
        assert!(matches!(
            parse_invocation(&args(&[
                "--from", "https://old.example.com",
                "--to", "https://id.example.com",
                "--as", "admin",
                "--relink-everything",
            ])),
            Err(CliError::Usage(reason)) if reason.contains("unknown argument")
        ));
        assert!(matches!(
            parse_invocation(&args(&[
                "--from", "https://a.example.com",
                "--from", "https://b.example.com",
                "--to", "https://id.example.com",
                "--as", "admin",
            ])),
            Err(CliError::Usage(reason)) if reason.contains("more than once")
        ));
        assert!(matches!(
            parse_invocation(&args(&[
                "--from", "https://old.example.com",
                "--to", "https://id.example.com",
                "--as",
            ])),
            Err(CliError::Usage(reason)) if reason.contains("requires a value")
        ));
    }

    #[test]
    fn parse_accepts_confirmation_and_insecure_opt_in() {
        let parsed = parse_invocation(&args(&[
            "--from",
            "https://old.example.com",
            "--to",
            "http://internal.example.com",
            "--as",
            "admin",
            "--confirm-issuer",
            "http://internal.example.com",
            "--allow-insecure-http",
        ]))
        .expect("valid");
        assert!(parsed.policy.allow_insecure_http);
        assert_eq!(
            parsed.confirm_issuer.as_deref(),
            Some("http://internal.example.com")
        );
    }

    #[derive(Default)]
    struct Scripted {
        answers: Mutex<std::collections::VecDeque<Result<Value, String>>>,
    }

    #[async_trait::async_trait]
    impl DiscoveryFetcher for Scripted {
        async fn fetch_json(&self, _url: &url::Url) -> Result<Value, String> {
            self.answers
                .lock()
                .expect("script")
                .pop_front()
                .unwrap_or_else(|| Err("script exhausted".to_owned()))
        }
    }

    fn scripted(answers: Vec<Value>) -> Scripted {
        Scripted {
            answers: Mutex::new(answers.into_iter().map(Ok).collect()),
        }
    }

    /// Discovery document for `issuer` signing keys at `jwks` (the field
    /// this workflow reasons about).
    fn document(issuer: &str, jwks: &str) -> Value {
        json!({
            "issuer": issuer,
            "authorization_endpoint": format!("{issuer}/authorize"),
            "token_endpoint": format!("{issuer}/token"),
            "jwks_uri": jwks,
            "subject_types_supported": ["pairwise", "public"],
        })
    }

    fn actor() -> MigrationActor {
        MigrationActor {
            user_id: uuid::Uuid::now_v7(),
            username: "operator".to_owned(),
        }
    }

    fn seed(store: &InMemoryIssuerMigrationStore, user: (uuid::Uuid, &str), subject: &str) {
        store.seed(SeededIdentity {
            identity_id: uuid::Uuid::now_v7(),
            user_id: user.0,
            username: user.1.to_owned(),
            email: format!("{}@example.com", user.1),
            status: UserStatus::Active,
            can_verify_conversion: true,
            issuer: "https://old.example.com".to_owned(),
            external_id: subject.to_owned(),
            linked_at: chrono::Utc::now(),
            tokens_present: true,
        });
    }

    #[tokio::test]
    async fn dry_run_previews_plan_and_writes_nothing() {
        let store = InMemoryIssuerMigrationStore::new();
        seed(&store, (uuid::Uuid::now_v7(), "alice"), "sub-alice");
        let fetcher = scripted(vec![
            document("https://old.example.com", "https://keys.example.com/jwks"),
            document("https://id.example.com", "https://keys.example.com/jwks"),
        ]);
        let invocation = parse_invocation(&args(&[
            "--from",
            "https://old.example.com",
            "--to",
            "https://id.example.com",
            "--as",
            "admin",
        ]))
        .expect("valid");
        let context = RunContext {
            store: &store,
            fetcher: &fetcher,
            configured_issuer: Some("https://id.example.com".to_owned()),
        };
        let report = run(&invocation, actor(), &context)
            .await
            .expect("dry run succeeds");
        assert!(report.contains("DRY RUN"));
        assert!(report.contains("[STALE]"));
        assert!(report.contains("sub-alice"));
        assert!(report.contains("nothing was written"));
        assert_eq!(store.mutations(), 0);
    }

    #[tokio::test]
    async fn confirmed_run_applies_and_reports_sessions_untouched() {
        let store = InMemoryIssuerMigrationStore::new();
        seed(&store, (uuid::Uuid::now_v7(), "alice"), "sub-alice");
        let fetcher = scripted(vec![
            document("https://old.example.com", "https://keys.example.com/jwks"),
            document("https://id.example.com", "https://keys.example.com/jwks"),
        ]);
        let invocation = parse_invocation(&args(&[
            "--from",
            "https://old.example.com",
            "--to",
            "https://id.example.com",
            "--as",
            "admin",
            "--confirm-issuer",
            "https://id.example.com",
        ]))
        .expect("valid");
        let context = RunContext {
            store: &store,
            fetcher: &fetcher,
            configured_issuer: Some("https://id.example.com".to_owned()),
        };
        let report = run(&invocation, actor(), &context)
            .await
            .expect("confirmed run applies");
        assert!(report.contains("no sessions revoked"), "{report}");
        assert_eq!(store.mutations(), 1);
    }

    #[tokio::test]
    async fn unverified_continuity_is_refused_with_conversion_guidance() {
        let store = InMemoryIssuerMigrationStore::new();
        seed(&store, (uuid::Uuid::now_v7(), "alice"), "sub-alice");
        // Different jwks_uri and no sector anchor: two different providers.
        let fetcher = scripted(vec![
            document("https://old.example.com", "https://old.example.com/jwks"),
            document("https://id.example.com", "https://id.example.com/jwks"),
        ]);
        let invocation = parse_invocation(&args(&[
            "--from",
            "https://old.example.com",
            "--to",
            "https://id.example.com",
            "--as",
            "admin",
            "--confirm-issuer",
            "https://id.example.com",
        ]))
        .expect("valid");
        let context = RunContext {
            store: &store,
            fetcher: &fetcher,
            configured_issuer: Some("https://id.example.com".to_owned()),
        };
        let error = run(&invocation, actor(), &context)
            .await
            .expect_err("two distinct providers never auto-merge");
        let message = error.to_string();
        assert!(message.contains("oidc/convert"), "{message}");
        assert_eq!(store.mutations(), 0);
    }

    #[tokio::test]
    async fn confirmation_mismatch_and_wrong_target_refuse_without_writes() {
        let store = InMemoryIssuerMigrationStore::new();
        seed(&store, (uuid::Uuid::now_v7(), "alice"), "sub-alice");
        let mismatch = parse_invocation(&args(&[
            "--from",
            "https://old.example.com",
            "--to",
            "https://id.example.com",
            "--as",
            "admin",
            "--confirm-issuer",
            "https://evil.example.com",
        ]))
        .expect("valid");
        let fetcher = scripted(vec![
            document("https://old.example.com", "https://keys.example.com/jwks"),
            document("https://id.example.com", "https://keys.example.com/jwks"),
        ]);
        let context = RunContext {
            store: &store as &dyn MigrationStore,
            fetcher: &fetcher,
            configured_issuer: Some("https://id.example.com".to_owned()),
        };
        let error = run(&mismatch, actor(), &context)
            .await
            .expect_err("mismatched confirmation refuses");
        assert!(error.to_string().contains("expected exactly"), "{error}");

        // Target is not the configured issuer.
        let wrong = parse_invocation(&args(&[
            "--from",
            "https://old.example.com",
            "--to",
            "https://other.example.com",
            "--as",
            "admin",
            "--confirm-issuer",
            "https://other.example.com",
        ]))
        .expect("valid");
        let fetcher = scripted(vec![
            document("https://old.example.com", "https://keys.example.com/jwks"),
            document("https://other.example.com", "https://keys.example.com/jwks"),
        ]);
        let context = RunContext {
            store: &store as &dyn MigrationStore,
            fetcher: &fetcher,
            configured_issuer: Some("https://id.example.com".to_owned()),
        };
        let error = run(&wrong, actor(), &context)
            .await
            .expect_err("off-configuration target refuses");
        assert!(
            error.to_string().contains("configured OIDC issuer"),
            "{error}"
        );
        assert_eq!(store.mutations(), 0);
    }

    #[tokio::test]
    async fn dry_run_surfaces_preview_refusal_honestly() {
        let store = InMemoryIssuerMigrationStore::new();
        seed(&store, (uuid::Uuid::now_v7(), "alice"), "sub-alice");
        let fetcher = scripted(vec![
            document("https://old.example.com", "https://old.example.com/jwks"),
            document("https://id.example.com", "https://id.example.com/jwks"),
        ]);
        let invocation = parse_invocation(&args(&[
            "--from",
            "https://old.example.com",
            "--to",
            "https://id.example.com",
            "--as",
            "admin",
        ]))
        .expect("valid");
        let context = RunContext {
            store: &store,
            fetcher: &fetcher,
            configured_issuer: Some("https://id.example.com".to_owned()),
        };
        let report = run(&invocation, actor(), &context)
            .await
            .expect("dry run still reports, even when a confirmed run would refuse");
        assert!(report.contains("would refuse"), "{report}");
        assert!(report.contains("oidc/convert"), "{report}");
        assert_eq!(store.mutations(), 0);
    }
}
