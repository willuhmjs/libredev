//! Real-Postgres coverage for the prebuild-claim reinit substrate
//! (migration `0052` + `prebuilds::reinit` + the claim-transaction hook).
//!
//! The claim is driven through the same production entry point both claim
//! paths funnel into (`claim::try_claim` → `claim_one_pool`), with the pool
//! fleet grown by the real reconciler, so every assertion observes the rows
//! the claim transaction actually commits:
//!
//! * a committed claim leaves exactly one durable record, attributed to the
//!   NEW owner (not the initiator, not the prebuilds system user) and to the
//!   claim build's id and number, pending (`emitted_at`/`terminal_status`
//!   NULL until the claim build projects);
//! * a claim that rolls back after the intent insert (forced audit-outbox
//!   failure) leaves no phantom record, mirroring the audit-sink discipline
//!   `prebuilds_pg.rs` proves for the audit rows;
//! * supersede stays derived: a later build never rewrites the stored row.

use std::sync::Arc;
use std::time::Duration as StdDuration;

use libredev_common::code::Code;
use libredev_db::{MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_proto::provisioner::v1 as pb;
use libredev_server::audit::{AuditOutbox, AuditRecorder, AuditStore, SqlAuditStore};
use libredev_server::builds::{AgentTokenHasher, BuildProjector};
use libredev_server::prebuilds::claim::{ClaimRequest, Claimed, try_claim};
use libredev_server::prebuilds::reconciler::PrebuildReconciler;
use libredev_server::prebuilds::reinit::{REASON_PREBUILD_CLAIMED, load_reinit_record};
use prost::Message as _;
use sqlx::postgres::PgPoolOptions;
use sqlx::{PgPool, Row};
use uuid::Uuid;

const PREBUILDS_USERNAME: &str = "prebuilds";
const ACCESS_URL: &str = "http://prebuild.test/";

#[derive(Clone)]
struct TestHasher;

impl AgentTokenHasher for TestHasher {
    fn hash_token(&self, plaintext: &str) -> Result<Vec<u8>, libredev_common::Error> {
        Ok(plaintext.as_bytes().to_vec())
    }

    fn mint_hash(&self) -> Result<Vec<u8>, libredev_common::Error> {
        Ok(Uuid::now_v7().as_bytes().to_vec())
    }

    fn mint_pair(&self) -> Result<(String, Vec<u8>), libredev_common::Error> {
        let token = Uuid::now_v7().to_string();
        Ok((token.clone(), token.into_bytes()))
    }
}

struct Fix {
    pg: TestPg,
    fresh: libredev_db::FreshDb,
    pool: PgPool,
    organization_id: Uuid,
    /// Org member executing the claims (the initiator in every test).
    ada_id: Uuid,
    /// Org member the claimed workspaces become the property of (the NEW
    /// owner on the delegated-claim shape `try_claim` serves).
    mate_id: Uuid,
    template_id: Uuid,
    version_id: Uuid,
    audit: Arc<AuditRecorder>,
}

impl Fix {
    async fn start(tag: &str) -> Option<Self> {
        let Some(pg) = TestPg::start_or_skip()
            .await
            .expect("classify test Postgres availability")
        else {
            eprintln!("SKIP {tag}: Postgres is unavailable");
            return None;
        };
        let fresh = pg.fresh_db(tag).await.expect("fresh database");
        let pool = PgPoolOptions::new()
            .max_connections(12)
            .connect(&fresh.url)
            .await
            .expect("connect pool");
        let migrations = bundled_migrations().expect("load migrations");
        migrate(&pool, &migrations, MigrateDirection::Up)
            .await
            .expect("migrate");

        let organization_id = Uuid::now_v7();
        let (ada_id, mate_id) = (Uuid::now_v7(), Uuid::now_v7());
        sqlx::query("INSERT INTO organizations (id, name) VALUES ($1, $2)")
            .bind(organization_id)
            .bind(format!("reinit-{tag}"))
            .execute(&pool)
            .await
            .expect("seed organization");
        for (id, username) in [(ada_id, "ada"), (mate_id, "mate")] {
            sqlx::query(
                "INSERT INTO users (id, username, email, status) VALUES ($1, $2, $3, 'active')",
            )
            .bind(id)
            .bind(username)
            .bind(format!("{username}@example.com"))
            .execute(&pool)
            .await
            .expect("seed user");
            sqlx::query(
                "INSERT INTO organization_members (user_id, organization_id) VALUES ($1, $2)",
            )
            .bind(id)
            .bind(organization_id)
            .execute(&pool)
            .await
            .expect("seed membership");
        }
        let (template_id, version_id) = seed_template(&pool, organization_id, ada_id).await;

        // Durable audit recorder with the transactional outbox: the claim
        // path enqueues on the same transaction, giving the rollback test
        // its forced post-intent failure point.
        let audit_store: Arc<dyn AuditStore> = Arc::new(SqlAuditStore::new(pool.clone()));
        let audit = Arc::new(
            AuditRecorder::new(audit_store).with_outbox(Arc::new(AuditOutbox::new(pool.clone()))),
        );

        Some(Self {
            pg,
            fresh,
            pool,
            organization_id,
            ada_id,
            mate_id,
            template_id,
            version_id,
            audit,
        })
    }

    async fn finish(self) {
        let Self {
            pg: _pg,
            fresh,
            pool,
            ..
        } = self;
        pool.close().await;
        fresh.destroy().await.expect("drop test database");
    }

    /// Seed a parameterless preset and size a pool at `min_ready` members.
    /// Returns the pool id.
    async fn pool_sized(&self, min_ready: i32) -> Uuid {
        let preset_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO template_presets (id, template_version_id, name) VALUES ($1, $2, 'small')",
        )
        .bind(preset_id)
        .bind(self.version_id)
        .execute(&self.pool)
        .await
        .expect("seed preset");
        let pool_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO prebuild_pools
                 (id, organization_id, template_id, preset_id, min_ready,
                  max_ready, schedule_cron, schedule_timezone)
             VALUES ($1, $2, $3, $4, $5, $5, '', 'UTC')",
        )
        .bind(pool_id)
        .bind(self.organization_id)
        .bind(self.template_id)
        .bind(preset_id)
        .bind(min_ready)
        .execute(&self.pool)
        .await
        .expect("seed pool");
        pool_id
    }

    async fn sweep(&self) -> libredev_server::prebuilds::reconciler::SweepReport {
        PrebuildReconciler::new(self.pool.clone(), ACCESS_URL)
            .with_intervals(StdDuration::from_secs(1), StdDuration::from_secs(3600))
            .sweep_once()
            .await
            .expect("prebuild sweep")
    }

    async fn members(&self, pool_id: Uuid) -> Vec<(Uuid, Uuid, String)> {
        sqlx::query(
            "SELECT pi.id, pi.workspace_id, pi.state::text
             FROM prebuild_instances pi
             WHERE pi.pool_id = $1
             ORDER BY pi.created_at, pi.id",
        )
        .bind(pool_id)
        .fetch_all(&self.pool)
        .await
        .expect("list members")
        .iter()
        .map(|row| (row.get(0), row.get(1), row.get(2)))
        .collect()
    }

    /// Succeed member build #1 and seed the ready agent, then sweep again so
    /// the reconciler promotes the member (mirrors `prebuilds_pg.rs`).
    async fn grow_ready_members(&self, pool_id: Uuid, expected: usize) -> Vec<Uuid> {
        let report = self.sweep().await;
        assert_eq!(report.members_created, expected);
        let workspaces: Vec<Uuid> = self
            .members(pool_id)
            .await
            .into_iter()
            .map(|(_, workspace_id, state)| {
                assert_eq!(state, "building");
                workspace_id
            })
            .collect();
        for workspace_id in &workspaces {
            sqlx::query(
                "UPDATE provisioner_jobs j
                    SET started_at = COALESCE(j.started_at, NOW()),
                        completed_at = NOW()
                  FROM workspace_builds b
                 WHERE b.job_id = j.id AND b.workspace_id = $1 AND b.build_number = 1",
            )
            .bind(workspace_id)
            .execute(&self.pool)
            .await
            .expect("succeed member build");
            let job_id: Uuid = sqlx::query_scalar(
                "SELECT job_id FROM workspace_builds WHERE workspace_id = $1 AND build_number = 1",
            )
            .bind(workspace_id)
            .fetch_one(&self.pool)
            .await
            .expect("member job");
            let resource = Uuid::now_v7();
            sqlx::query(
                "INSERT INTO workspace_resources (id, job_id, transition, type, name)
                 VALUES ($1, $2, 'start', 'docker_container', 'dev')",
            )
            .bind(resource)
            .bind(job_id)
            .execute(&self.pool)
            .await
            .expect("seed member resource");
            sqlx::query(
                "INSERT INTO workspace_agents
                     (id, resource_id, name, auth_token_hash, architecture,
                      operating_system, lifecycle_state, ready_at)
                 VALUES ($1, $2, 'agent', $3, 'unknown', 'linux', 'ready', now())",
            )
            .bind(Uuid::now_v7())
            .bind(resource)
            .bind(Uuid::now_v7().as_bytes().to_vec())
            .execute(&self.pool)
            .await
            .expect("seed ready member agent");
            sqlx::query(
                "UPDATE workspace_builds
                    SET daily_cost_credits = 4, reserved_cost_credits = 4,
                        quota_consumed_credits = 0
                  WHERE workspace_id = $1",
            )
            .bind(workspace_id)
            .execute(&self.pool)
            .await
            .expect("stamp member cost");
        }
        let report = self.sweep().await;
        assert_eq!(report.members_ready, expected);
        workspaces
    }

    /// The claim build charges the NEW owner, so the owner carries the
    /// policy (zero-default refusal otherwise, like `prebuilds_pg.rs`).
    async fn seed_owner_policy(&self) {
        sqlx::query(
            "INSERT INTO quota_policies
                 (owner_id, organization_id, allowance_credits, consumed_ms, fence_version)
             VALUES ($1, $2, 3600, 0, 1)",
        )
        .bind(self.mate_id)
        .bind(self.organization_id)
        .execute(&self.pool)
        .await
        .expect("seed owner policy");
    }

    /// Run one delegated-shape claim: mate owns, ada executes.
    async fn claim(&self, name: &str) -> Result<Claimed, libredev_common::Error> {
        let request = ClaimRequest {
            template_id: self.template_id,
            preset_id: None,
            name: name.to_owned(),
            parameters: &[],
            variable_values: None,
            secrets: &[],
        };
        try_claim(
            &self.pool,
            ACCESS_URL,
            self.mate_id,
            self.ada_id,
            "ada",
            false,
            &request,
            None,
            Some(self.audit.clone()),
        )
        .await
    }

    async fn reinit_count(&self) -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM prebuild_claim_reinits")
            .fetch_one(&self.pool)
            .await
            .expect("count reinit rows")
    }
}

async fn seed_template(pool: &PgPool, organization_id: Uuid, creator_id: Uuid) -> (Uuid, Uuid) {
    let template_id = Uuid::now_v7();
    let version_id = Uuid::now_v7();
    let import_job_id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO provisioner_jobs
             (id, organization_id, initiator_id, job_type, provisioner, input,
              workspace_tags, completed_at)
         VALUES ($1, $2, $3, 'template_version_import', 'terraform', '{}'::jsonb,
                 '{\"scope\": \"organization\"}'::jsonb, now())",
    )
    .bind(import_job_id)
    .bind(organization_id)
    .bind(creator_id)
    .execute(pool)
    .await
    .expect("seed import job");
    let source_file_id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO files (id, hash, created_by, mimetype, data, kind) \
         VALUES ($1, $2, $3, 'application/x-tar', $4, 0)",
    )
    .bind(source_file_id)
    .bind(format!("seed-{version_id}"))
    .bind(creator_id)
    .bind(b"seed-source-archive".to_vec())
    .execute(pool)
    .await
    .expect("seed source file");
    sqlx::query(
        "INSERT INTO template_versions
             (id, template_id, organization_id, name, created_by, import_job_id,
              source_file_id)
         VALUES ($1, $2, $3, 'v1', $4, $5, $6)",
    )
    .bind(version_id)
    .bind(template_id)
    .bind(organization_id)
    .bind(creator_id)
    .bind(import_job_id)
    .bind(source_file_id)
    .execute(pool)
    .await
    .expect("seed version");
    sqlx::query(
        "INSERT INTO templates
             (id, organization_id, name, provisioner, active_version_id, created_by)
         VALUES ($1, $2, 'dev', 'terraform', $3, $4)",
    )
    .bind(template_id)
    .bind(organization_id)
    .bind(version_id)
    .bind(creator_id)
    .execute(pool)
    .await
    .expect("seed template");
    (template_id, version_id)
}

/// The committed claim transaction: exactly one durable record, attributed to
/// the new owner and the claim build, pending emission.
#[tokio::test]
async fn committed_claim_writes_exactly_one_reinit_record_for_the_new_owner() {
    let Some(fix) = Fix::start("reinit-commit").await else {
        return;
    };
    let pool_id = fix.pool_sized(1).await;
    let member_ws = fix.grow_ready_members(pool_id, 1).await.remove(0);
    fix.seed_owner_policy().await;

    let claimed = fix.claim("warmie").await.expect("claim commits");
    let Claimed::Yes(outcome) = claimed else {
        panic!("the ready member must be claimable");
    };
    assert_eq!(outcome.workspace_id, member_ws);

    assert_eq!(fix.reinit_count().await, 1, "exactly one durable record");
    let record = load_reinit_record(&fix.pool, outcome.workspace_id)
        .await
        .expect("read reinit record")
        .expect("committed claim has its record");
    assert_eq!(record.workspace_id, outcome.workspace_id);
    assert_eq!(
        record.build_id, outcome.build_id,
        "the record keys the claim build the same transaction enqueued"
    );
    assert_eq!(record.owner_id, fix.mate_id, "the NEW owner is recorded");
    assert_ne!(record.owner_id, fix.ada_id, "not the initiator");
    let system_id: Uuid = sqlx::query_scalar("SELECT id FROM users WHERE username = $1")
        .bind(PREBUILDS_USERNAME)
        .fetch_one(&fix.pool)
        .await
        .expect("prebuilds system user");
    assert_ne!(
        record.owner_id, system_id,
        "the pool owner identity never leaks into the reinit row"
    );
    assert_eq!(record.reason, REASON_PREBUILD_CLAIMED);
    assert_eq!(
        record.reason.as_str(),
        "prebuild_claimed",
        "the wire reason is the stored reason"
    );
    assert_eq!(record.emitted_at, None, "emission waits for projection");
    assert_eq!(record.terminal_status, None, "a fresh claim is pending");

    // Build attribution: the recorded number is the claim build's ledger
    // number (member build #1 stays the prebuilds system user's).
    let (number, initiator): (i32, Uuid) =
        sqlx::query_as("SELECT build_number, initiator_id FROM workspace_builds WHERE id = $1")
            .bind(record.build_id)
            .fetch_one(&fix.pool)
            .await
            .expect("claim build");
    assert_eq!(record.build_number, number);
    assert_eq!(number, 2, "the claim build follows member build #1");
    assert_eq!(initiator, fix.ada_id, "build attribution is untouched");

    fix.finish().await;
}

/// The real claim transaction supplies the intent; only projection of that
/// exact claim build can advance it to emitted. Job terminalization alone is
/// intentionally insufficient, and an ordinary projector replay is a no-op.
#[tokio::test]
async fn claim_intent_to_projector_emission_preserves_identity_and_idempotency() {
    let Some(fix) = Fix::start("reinit-projector-emission").await else {
        return;
    };
    let pool_id = fix.pool_sized(1).await;
    fix.grow_ready_members(pool_id, 1).await;
    fix.seed_owner_policy().await;
    let Claimed::Yes(outcome) = fix.claim("warmie").await.expect("claim commits") else {
        panic!("the ready member must be claimable");
    };
    let job_id: Uuid = sqlx::query_scalar("SELECT job_id FROM workspace_builds WHERE id = $1")
        .bind(outcome.build_id)
        .fetch_one(&fix.pool)
        .await
        .expect("claim job");
    let terminal = pb::CompletedJob {
        job_id: job_id.to_string(),
        r#type: Some(pb::completed_job::Type::WorkspaceBuild(
            pb::CompletedWorkspaceBuild::default(),
        )),
    }
    .encode_to_vec();
    sqlx::query(
        "UPDATE provisioner_jobs
         SET started_at = COALESCE(started_at, now()), completed_at = now(),
             error = '', terminal_payload = $2
         WHERE id = $1",
    )
    .bind(job_id)
    .bind(terminal)
    .execute(&fix.pool)
    .await
    .expect("terminalize claim build");
    assert_eq!(
        load_reinit_record(&fix.pool, outcome.workspace_id)
            .await
            .expect("read pending intent")
            .expect("claim intent")
            .emitted_at,
        None,
        "job completion without projection must not emit"
    );

    let projector = BuildProjector::new(fix.pool.clone(), Arc::new(TestHasher));
    assert!(projector.project_job(job_id).await.expect("project claim"));
    let emitted = load_reinit_record(&fix.pool, outcome.workspace_id)
        .await
        .expect("read emitted intent")
        .expect("claim intent");
    assert!(emitted.emitted_at.is_some());
    assert_eq!(emitted.terminal_status, None);
    assert_eq!(emitted.build_id, outcome.build_id);
    assert_eq!(emitted.owner_id, fix.mate_id);
    assert_eq!(emitted.reason, REASON_PREBUILD_CLAIMED);

    assert!(!projector.project_job(job_id).await.expect("replay"));
    assert_eq!(
        load_reinit_record(&fix.pool, outcome.workspace_id)
            .await
            .expect("read replayed intent")
            .expect("claim intent")
            .emitted_at,
        emitted.emitted_at,
        "replay cannot stamp a second emission"
    );

    fix.finish().await;
}

/// Two committed claims (same pool, sequential claimers of one owner): one
/// record per claim, each keyed to its own workspace and claim build.
#[tokio::test]
async fn one_record_per_claim_across_sequential_claims() {
    let Some(fix) = Fix::start("reinit-per-claim").await else {
        return;
    };
    let pool_id = fix.pool_sized(2).await;
    fix.grow_ready_members(pool_id, 2).await;
    fix.seed_owner_policy().await;

    let mut claimed = Vec::new();
    for name in ["first", "second"] {
        let Claimed::Yes(outcome) = fix.claim(name).await.expect("claim commits") else {
            panic!("each member must be claimable");
        };
        claimed.push((outcome.workspace_id, outcome.build_id));
    }
    assert_eq!(fix.reinit_count().await, 2, "one row per committed claim");
    for (workspace_id, build_id) in &claimed {
        let record = load_reinit_record(&fix.pool, *workspace_id)
            .await
            .expect("read record")
            .expect("each committed claim has its record");
        assert_eq!(&record.workspace_id, workspace_id);
        assert_eq!(&record.build_id, build_id);
        assert_eq!(record.owner_id, fix.mate_id);
        let rows: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM prebuild_claim_reinits WHERE workspace_id = $1",
        )
        .bind(workspace_id)
        .fetch_one(&fix.pool)
        .await
        .expect("per-workspace count");
        assert_eq!(rows, 1, "the primary key keeps one record per claim");
    }
    assert_ne!(claimed[0].0, claimed[1].0, "claims took different members");

    fix.finish().await;
}

/// A claim that fails *after* the intent insert (forced audit-outbox
/// failure) rolls back completely: no phantom reinit record, member still
/// ready, no claim build — the same all-or-nothing discipline the claim's
/// audit rows are held to.
#[tokio::test]
async fn rolled_back_claim_leaves_no_reinit_record() {
    let Some(fix) = Fix::start("reinit-rollback").await else {
        return;
    };
    let pool_id = fix.pool_sized(1).await;
    let member_ws = fix.grow_ready_members(pool_id, 1).await.remove(0);
    fix.seed_owner_policy().await;

    sqlx::query(
        "CREATE OR REPLACE FUNCTION fail_claim_audit() RETURNS trigger AS $$
         BEGIN RAISE EXCEPTION 'forced audit failure'; END;
         $$ LANGUAGE plpgsql",
    )
    .execute(&fix.pool)
    .await
    .expect("create failing audit function");
    sqlx::query(
        "CREATE TRIGGER fail_claim_audit BEFORE INSERT ON audit_export_outbox
         FOR EACH ROW EXECUTE FUNCTION fail_claim_audit()",
    )
    .execute(&fix.pool)
    .await
    .expect("create failing audit trigger");
    let error = fix
        .claim("rollback")
        .await
        .expect_err("the forced outbox failure aborts the claim transaction");
    sqlx::query("DROP TRIGGER fail_claim_audit ON audit_export_outbox")
        .execute(&fix.pool)
        .await
        .expect("drop failing audit trigger");
    sqlx::query("DROP FUNCTION fail_claim_audit()")
        .execute(&fix.pool)
        .await
        .expect("drop failing audit function");
    assert_eq!(error.code(), Code::Internal, "error: {error}");
    assert!(
        error
            .detail()
            .unwrap_or_default()
            .contains("forced audit failure"),
        "detail: {:?}",
        error.detail()
    );

    assert_eq!(
        fix.reinit_count().await,
        0,
        "a rolled-back claim leaves no phantom reinit record"
    );
    assert!(
        load_reinit_record(&fix.pool, member_ws)
            .await
            .expect("read")
            .is_none(),
        "the rolled-back workspace has no record"
    );
    let member_state: String =
        sqlx::query_scalar("SELECT state::text FROM prebuild_instances WHERE workspace_id = $1")
            .bind(member_ws)
            .fetch_one(&fix.pool)
            .await
            .expect("member state");
    assert_eq!(member_state, "ready", "the member survived the rollback");
    let claim_builds: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM workspace_builds WHERE workspace_id = $1 AND build_number = 2",
    )
    .bind(member_ws)
    .fetch_one(&fix.pool)
    .await
    .expect("claim builds");
    assert_eq!(claim_builds, 0, "the rollback revoked the claim build too");
    let is_prebuild: bool = sqlx::query_scalar("SELECT is_prebuild FROM workspaces WHERE id = $1")
        .bind(member_ws)
        .fetch_one(&fix.pool)
        .await
        .expect("workspace flags");
    assert!(is_prebuild, "the ownership rewrite rolled back");

    // And the same claim, retried after the outage, now commits its record.
    let Claimed::Yes(outcome) = fix.claim("retry").await.expect("retry commits") else {
        panic!("the member is claimable again");
    };
    assert_eq!(fix.reinit_count().await, 1);
    let record = load_reinit_record(&fix.pool, outcome.workspace_id)
        .await
        .expect("read")
        .expect("the committed retry has its record");
    assert_eq!(record.build_id, outcome.build_id);

    fix.finish().await;
}

/// Supersede is derived, not stored: enqueueing a later build (the ledger is
/// the authority) leaves the stored intent untouched — no write path
/// retro-edits the record.
#[tokio::test]
async fn later_build_never_rewrites_the_stored_intent() {
    let Some(fix) = Fix::start("reinit-supersede").await else {
        return;
    };
    let pool_id = fix.pool_sized(1).await;
    let member_ws = fix.grow_ready_members(pool_id, 1).await.remove(0);
    fix.seed_owner_policy().await;
    let Claimed::Yes(outcome) = fix.claim("warmie").await.expect("claim commits") else {
        panic!("the ready member must be claimable");
    };
    let before = load_reinit_record(&fix.pool, outcome.workspace_id)
        .await
        .expect("read")
        .expect("record");

    // Seed a later (build_number 3) start build directly on the ledger, the
    // way any subsequent owner action would grow it.
    let job_id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO provisioner_jobs
             (id, organization_id, initiator_id, job_type, provisioner, input,
              started_at, completed_at)
         VALUES ($1, $2, $3, 'workspace_build', 'terraform', '{}'::jsonb,
                 now() - interval '5 minutes', now() - interval '4 minutes')",
    )
    .bind(job_id)
    .bind(fix.organization_id)
    .bind(fix.mate_id)
    .execute(&fix.pool)
    .await
    .expect("seed later job");
    sqlx::query(
        "INSERT INTO workspace_builds
             (id, workspace_id, template_version_id, build_number, transition,
              initiator_id, reason, job_id)
         VALUES ($1, $2, $3, 3, 'start'::workspace_transition, $4, 'initiator', $5)",
    )
    .bind(Uuid::now_v7())
    .bind(member_ws)
    .bind(fix.version_id)
    .bind(fix.mate_id)
    .bind(job_id)
    .execute(&fix.pool)
    .await
    .expect("seed later build");

    let after = load_reinit_record(&fix.pool, outcome.workspace_id)
        .await
        .expect("read")
        .expect("record");
    assert_eq!(after.build_id, before.build_id);
    assert_eq!(after.build_number, before.build_number);
    assert_eq!(after.owner_id, before.owner_id);
    assert_eq!(after.emitted_at, before.emitted_at);
    assert_eq!(after.terminal_status, before.terminal_status);
    // The derivation the stream slice will apply sees the supersede purely
    // from the ledger: a later number exists while the row itself is inert.
    let superseded: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM workspace_builds b
                        WHERE b.workspace_id = $1 AND b.build_number > $2)",
    )
    .bind(outcome.workspace_id)
    .bind(after.build_number)
    .fetch_one(&fix.pool)
    .await
    .expect("derive supersede");
    assert!(superseded, "supersede derives from the build ledger");

    fix.finish().await;
}
