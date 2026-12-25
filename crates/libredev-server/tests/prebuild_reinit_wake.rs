//! Projector emission and realtime transport coverage for prebuild reinit.
//!
//! Written for gate 162 (P0-2); this slice deliberately mounts no agent SSE
//! route. Raw `PgListener`s model another replica without joining the
//! process-wide local-hub registry, so their events can only come from the
//! transactional `pg_notify`, not from `publish_local`.

use std::sync::Arc;
use std::time::Duration;

use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_proto::provisioner::v1 as pb;
use libredev_server::builds::{AgentTokenHasher, BuildProjector};
use libredev_server::prebuilds::reinit::{
    REASON_PREBUILD_CLAIMED, ReinitRecord, load_reinit_record,
};
use libredev_server::realtime::pubsub::{Event, Subscriber, handler};
use libredev_server::realtime::{RealtimeHub, RealtimeOptions, Topic};
use prost::Message as _;
use sqlx::postgres::{PgListener, PgPoolOptions};
use sqlx::PgPool;
use uuid::Uuid;

struct Fixture {
    pg: TestPg,
    fresh: FreshDb,
    pool: PgPool,
    organization_id: Uuid,
    owner_id: Uuid,
    template_id: Uuid,
    version_id: Uuid,
}

#[derive(Debug, Clone, Copy)]
struct BuildFixture {
    workspace_id: Uuid,
    build_id: Uuid,
    job_id: Uuid,
    build_number: i32,
}

impl Fixture {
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
        let owner_id = Uuid::now_v7();
        sqlx::query("INSERT INTO organizations (id, name) VALUES ($1, $2)")
            .bind(organization_id)
            .bind(format!("reinit-wake-{tag}"))
            .execute(&pool)
            .await
            .expect("seed organization");
        sqlx::query(
            "INSERT INTO users (id, username, email, status)
             VALUES ($1, 'ada', 'ada@example.com', 'active')",
        )
        .bind(owner_id)
        .execute(&pool)
        .await
        .expect("seed owner");
        sqlx::query(
            "INSERT INTO organization_members (user_id, organization_id) VALUES ($1, $2)",
        )
        .bind(owner_id)
        .bind(organization_id)
        .execute(&pool)
        .await
        .expect("seed membership");
        sqlx::query(
            "INSERT INTO quota_policies
                 (owner_id, organization_id, allowance_credits, consumed_ms, fence_version)
             VALUES ($1, $2, 1_000_000, 0, 1)",
        )
        .bind(owner_id)
        .bind(organization_id)
        .execute(&pool)
        .await
        .expect("seed quota policy");
        let (template_id, version_id) = seed_template(&pool, organization_id, owner_id).await;

        Some(Self {
            pg,
            fresh,
            pool,
            organization_id,
            owner_id,
            template_id,
            version_id,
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

    /// Seed one workspace/build and, when requested, its durable claim intent.
    /// The intent insert is intentionally not a projector call: every test
    /// asserts that this durable pending row alone emits nothing.
    async fn build(
        &self,
        name: &str,
        build_number: i32,
        transition: &str,
        with_intent: bool,
    ) -> BuildFixture {
        let workspace_id = Uuid::now_v7();
        let build_id = Uuid::now_v7();
        let job_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO workspaces
                 (id, organization_id, owner_id, template_id, name, is_prebuild_claim)
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(workspace_id)
        .bind(self.organization_id)
        .bind(self.owner_id)
        .bind(self.template_id)
        .bind(name)
        .bind(with_intent)
        .execute(&self.pool)
        .await
        .expect("seed workspace");
        sqlx::query(
            "INSERT INTO provisioner_jobs
                 (id, organization_id, initiator_id, job_type, provisioner, input)
             VALUES ($1, $2, $3, 'workspace_build', 'terraform', '{}'::jsonb)",
        )
        .bind(job_id)
        .bind(self.organization_id)
        .bind(self.owner_id)
        .execute(&self.pool)
        .await
        .expect("seed build job");
        sqlx::query(
            "INSERT INTO workspace_builds
                 (id, workspace_id, template_version_id, build_number, transition,
                  initiator_id, reason, job_id, daily_cost_credits,
                  reserved_cost_credits, quota_consumed_credits)
             VALUES ($1, $2, $3, $4, $5::workspace_transition, $6, 'initiator', $7, 0, 0, 0)",
        )
        .bind(build_id)
        .bind(workspace_id)
        .bind(self.version_id)
        .bind(build_number)
        .bind(transition)
        .bind(self.owner_id)
        .bind(job_id)
        .execute(&self.pool)
        .await
        .expect("seed build");
        if with_intent {
            sqlx::query(
                "INSERT INTO prebuild_claim_reinits
                     (workspace_id, build_id, build_number, owner_id)
                 VALUES ($1, $2, $3, $4)",
            )
            .bind(workspace_id)
            .bind(build_id)
            .bind(build_number)
            .bind(self.owner_id)
            .execute(&self.pool)
            .await
            .expect("seed reinit intent");
        }
        BuildFixture {
            workspace_id,
            build_id,
            job_id,
            build_number,
        }
    }

    async fn complete(&self, build: &BuildFixture) {
        let payload = pb::CompletedJob {
            job_id: build.job_id.to_string(),
            r#type: Some(pb::completed_job::Type::WorkspaceBuild(empty_build())),
        }
        .encode_to_vec();
        sqlx::query(
            "UPDATE provisioner_jobs
             SET started_at = COALESCE(started_at, now() - interval '1 minute'),
                 completed_at = now(), canceled_at = NULL, error = '', terminal_payload = $2
             WHERE id = $1",
        )
        .bind(build.job_id)
        .bind(payload)
        .execute(&self.pool)
        .await
        .expect("terminalize successful job");
    }

    async fn fail(&self, build: &BuildFixture) {
        let payload = pb::FailedJob {
            job_id: build.job_id.to_string(),
            error: "apply failed".to_owned(),
            error_code: String::new(),
            r#type: Some(pb::failed_job::Type::WorkspaceBuild(
                pb::FailedWorkspaceBuild::default(),
            )),
        }
        .encode_to_vec();
        sqlx::query(
            "UPDATE provisioner_jobs
             SET started_at = COALESCE(started_at, now() - interval '1 minute'),
                 completed_at = now(), canceled_at = NULL, error = 'apply failed',
                 terminal_payload = $2
             WHERE id = $1",
        )
        .bind(build.job_id)
        .bind(payload)
        .execute(&self.pool)
        .await
        .expect("terminalize failed job");
    }

    /// An unclaimed cancellation can have `completed_at` set while `error` is
    /// empty and the terminal payload is empty. It must still be terminal
    /// failure for reinit, never a successful empty projection.
    async fn cancel(&self, build: &BuildFixture) {
        sqlx::query(
            "UPDATE provisioner_jobs
             SET started_at = NULL, completed_at = now(), canceled_at = now(),
                 error = '', terminal_payload = ''
             WHERE id = $1",
        )
        .bind(build.job_id)
        .execute(&self.pool)
        .await
        .expect("terminalize canceled job");
    }

    fn projector(&self) -> BuildProjector {
        BuildProjector::new(self.pool.clone(), Arc::new(TestHasher))
    }

    async fn record(&self, workspace_id: Uuid) -> ReinitRecord {
        load_reinit_record(&self.pool, workspace_id)
            .await
            .expect("load reinit record")
            .expect("seeded reinit record")
    }

    /// Bypass the projector's ordinary `updated_at >= completed_at` replay
    /// guard to prove the reinit UPDATE itself is idempotent as well.
    async fn force_replay(&self, build: &BuildFixture) {
        sqlx::query(
            "UPDATE workspace_builds AS b
             SET updated_at = j.completed_at - interval '1 second'
             FROM provisioner_jobs AS j
             WHERE b.id = $1 AND j.id = $2",
        )
        .bind(build.build_id)
        .bind(build.job_id)
        .execute(&self.pool)
        .await
        .expect("make projection eligible for replay");
    }
}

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

fn empty_build() -> pb::CompletedWorkspaceBuild {
    pb::CompletedWorkspaceBuild {
        state: Vec::new(),
        resources: Vec::new(),
        timings: Vec::new(),
        modules: Vec::new(),
        resource_replacements: Vec::new(),
        daily_cost: 0.0,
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
        "INSERT INTO files (id, hash, created_by, mimetype, data, kind)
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

/// Connect a dedicated raw LISTEN consumer. Unlike `RealtimeHub::connect_pg`,
/// this does not register for process-local fanout, making it a faithful HA
/// recipient for commit-atomic NOTIFY assertions.
async fn listen(pool: &PgPool, topic: &Topic) -> PgListener {
    let mut listener = PgListener::connect_with(pool)
        .await
        .expect("connect raw replica listener");
    listener
        .listen(topic.as_str())
        .await
        .expect("LISTEN reinit topic");
    listener
}

async fn next_payload(listener: &mut PgListener, topic: &Topic) -> serde_json::Value {
    let notification = tokio::time::timeout(Duration::from_secs(5), listener.recv())
        .await
        .expect("transactional NOTIFY arrives")
        .expect("read NOTIFY");
    assert_eq!(notification.channel(), topic.as_str());
    serde_json::from_str(notification.payload()).expect("identity wake JSON")
}

async fn assert_no_notification(listener: &mut PgListener) {
    let result = tokio::time::timeout(Duration::from_millis(200), listener.recv()).await;
    assert!(
        result.is_err(),
        "unexpected pre-commit, duplicate, or wrong-build NOTIFY: {result:?}"
    );
}

fn assert_identity_payload(payload: &serde_json::Value, build: &BuildFixture) {
    let object = payload.as_object().expect("wake object");
    assert_eq!(object.len(), 3, "wake contains approved fields only");
    assert_eq!(payload["workspace_id"], build.workspace_id.to_string());
    assert_eq!(payload["build_id"], build.build_id.to_string());
    assert_eq!(payload["change"], "prebuild-reinit");
    for forbidden in ["owner_id", "reason", "status", "error", "token", "secret"] {
        assert!(payload.get(forbidden).is_none(), "leaked {forbidden}");
    }
}

#[tokio::test]
async fn pending_intent_emits_one_commit_visible_ha_wake_only_after_success() {
    let Some(fx) = Fixture::start("reinit-wake-success").await else {
        return;
    };
    let build = fx.build("claimed", 2, "start", true).await;
    let topic = Topic::prebuild_reinit(build.workspace_id);
    let mut replica = listen(&fx.pool, &topic).await;
    let hub = RealtimeHub::in_memory(RealtimeOptions::default());
    let (local_tx, mut local_rx) = tokio::sync::mpsc::unbounded_channel();
    let local_pool = fx.pool.clone();
    let local_workspace_id = build.workspace_id;
    let local_sub = hub
        .pubsub()
        .subscribe(
            &topic,
            handler(move |event: Event| {
                let tx = local_tx.clone();
                let pool = local_pool.clone();
                async move {
                    let emitted_visible = sqlx::query_scalar::<_, bool>(
                        "SELECT emitted_at IS NOT NULL
                         FROM prebuild_claim_reinits WHERE workspace_id = $1",
                    )
                    .bind(local_workspace_id)
                    .fetch_one(&pool)
                    .await
                    .expect("re-query durable intent on local wake");
                    tx.send((event, emitted_visible)).ok();
                }
            }),
        )
        .await
        .expect("subscribe local reinit wake");
    let pending = fx.record(build.workspace_id).await;
    assert_eq!(pending.emitted_at, None);
    assert_eq!(pending.terminal_status, None);

    fx.complete(&build).await;
    assert_eq!(
        fx.record(build.workspace_id).await.emitted_at,
        None,
        "terminalizing the job without projection is not emission"
    );
    assert_no_notification(&mut replica).await;
    assert!(
        local_rx.try_recv().is_err(),
        "intent/job terminalization alone has no local wake"
    );

    assert!(fx.projector().project_job(build.job_id).await.expect("project"));
    let payload = next_payload(&mut replica, &topic).await;
    assert_identity_payload(&payload, &build);
    let emitted = fx.record(build.workspace_id).await;
    assert!(emitted.emitted_at.is_some());
    assert_eq!(emitted.terminal_status, None);
    assert_eq!(emitted.owner_id, fx.owner_id);
    assert_eq!(emitted.reason, REASON_PREBUILD_CLAIMED);

    // `publish_in_tx` supplies the established immediate local hint and the
    // projector supplies its authoritative post-commit re-wake. Both are
    // idempotent hints, not two durable emissions; the second handler run must
    // be able to read the committed row.
    let mut visibility = Vec::new();
    for _ in 0..2 {
        let (event, emitted_visible) =
            tokio::time::timeout(Duration::from_secs(2), local_rx.recv())
                .await
                .expect("local reinit subscriber wakes")
                .expect("channel open");
        assert_eq!(event.topic(), &topic);
        let Event::Payload { payload, .. } = event else {
            panic!("local reinit wake must be a payload");
        };
        let local_payload: serde_json::Value =
            serde_json::from_slice(&payload).expect("local wake JSON");
        assert_identity_payload(&local_payload, &build);
        visibility.push(emitted_visible);
    }
    assert!(
        visibility[1],
        "the post-commit local re-wake re-queries the emitted row"
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(100), local_rx.recv())
            .await
            .is_err(),
        "the initial emission has only the expected two local hints"
    );

    assert!(
        !fx.projector()
            .project_job(build.job_id)
            .await
            .expect("ordinary replay"),
        "the build timestamp guard suppresses an ordinary replay"
    );
    assert_no_notification(&mut replica).await;
    assert!(
        tokio::time::timeout(Duration::from_millis(100), local_rx.recv())
            .await
            .is_err(),
        "ordinary replay adds no local reinit hint"
    );
    assert_eq!(fx.record(build.workspace_id).await.emitted_at, emitted.emitted_at);

    drop(local_sub);
    drop(hub);
    drop(replica);
    fx.finish().await;
}

#[tokio::test]
async fn commit_failure_rolls_back_row_and_notify_and_forced_replay_does_not_duplicate() {
    let Some(fx) = Fixture::start("reinit-wake-rollback").await else {
        return;
    };
    let build = fx.build("claimed", 2, "start", true).await;
    let topic = Topic::prebuild_reinit(build.workspace_id);
    let mut replica = listen(&fx.pool, &topic).await;
    fx.complete(&build).await;

    // Fire after the projector's build UPDATE and reinit UPDATE/NOTIFY, but at
    // COMMIT. This proves both durable emission and NOTIFY roll back together.
    sqlx::query(
        "CREATE FUNCTION fail_reinit_projection_commit() RETURNS trigger AS $$
         BEGIN RAISE EXCEPTION 'forced reinit projection commit failure'; END;
         $$ LANGUAGE plpgsql",
    )
    .execute(&fx.pool)
    .await
    .expect("create deferred failure function");
    sqlx::query(
        "CREATE CONSTRAINT TRIGGER fail_reinit_projection_commit
         AFTER UPDATE ON workspace_builds
         DEFERRABLE INITIALLY DEFERRED
         FOR EACH ROW EXECUTE FUNCTION fail_reinit_projection_commit()",
    )
    .execute(&fx.pool)
    .await
    .expect("create deferred failure trigger");

    let error = fx
        .projector()
        .project_job(build.job_id)
        .await
        .expect_err("deferred trigger aborts the projection commit");
    assert!(
        error
            .detail()
            .unwrap_or_default()
            .contains("forced reinit projection commit failure"),
        "unexpected commit error: {error:?} (detail: {:?})",
        error.detail()
    );
    assert_no_notification(&mut replica).await;
    let pending = fx.record(build.workspace_id).await;
    assert_eq!(pending.emitted_at, None);
    assert_eq!(pending.terminal_status, None);
    let unprojected: bool = sqlx::query_scalar(
        "SELECT b.updated_at < j.completed_at
         FROM workspace_builds b JOIN provisioner_jobs j ON j.id = b.job_id
         WHERE b.id = $1",
    )
    .bind(build.build_id)
    .fetch_one(&fx.pool)
    .await
    .expect("read build projection state");
    assert!(unprojected, "the whole projection rolled back");

    sqlx::query("DROP TRIGGER fail_reinit_projection_commit ON workspace_builds")
        .execute(&fx.pool)
        .await
        .expect("drop deferred failure trigger");
    sqlx::query("DROP FUNCTION fail_reinit_projection_commit()")
        .execute(&fx.pool)
        .await
        .expect("drop deferred failure function");

    assert!(fx.projector().project_job(build.job_id).await.expect("retry"));
    let payload = next_payload(&mut replica, &topic).await;
    assert_identity_payload(&payload, &build);
    let emitted = fx.record(build.workspace_id).await;
    assert!(emitted.emitted_at.is_some());

    fx.force_replay(&build).await;
    assert!(
        fx.projector()
            .project_job(build.job_id)
            .await
            .expect("forced re-projection"),
        "the build itself is eligible for replay"
    );
    assert_no_notification(&mut replica).await;
    assert_eq!(
        fx.record(build.workspace_id).await.emitted_at,
        emitted.emitted_at,
        "the conditional reinit UPDATE is independently idempotent"
    );

    drop(replica);
    fx.finish().await;
}

#[tokio::test]
async fn failed_and_canceled_claim_builds_wake_with_failure_only_in_the_durable_row() {
    let Some(fx) = Fixture::start("reinit-wake-failure").await else {
        return;
    };
    for canceled in [false, true] {
        let name = if canceled { "canceled" } else { "failed" };
        let build = fx.build(name, 2, "start", true).await;
        let topic = Topic::prebuild_reinit(build.workspace_id);
        let mut replica = listen(&fx.pool, &topic).await;
        if canceled {
            fx.cancel(&build).await;
        } else {
            fx.fail(&build).await;
        }

        assert!(fx.projector().project_job(build.job_id).await.expect("project"));
        let payload = next_payload(&mut replica, &topic).await;
        assert_identity_payload(&payload, &build);
        let terminal = fx.record(build.workspace_id).await;
        assert_eq!(terminal.emitted_at, None);
        assert_eq!(terminal.terminal_status.as_deref(), Some("failed"));
        assert_eq!(payload.get("terminal_status"), None);

        assert!(!fx.projector().project_job(build.job_id).await.expect("replay"));
        assert_no_notification(&mut replica).await;
    }
    fx.finish().await;
}

#[tokio::test]
async fn ordinary_success_keeps_owner_wake_and_never_emits_reinit() {
    let Some(fx) = Fixture::start("reinit-wake-ordinary").await else {
        return;
    };
    let build = fx.build("ordinary", 1, "start", false).await;
    let reinit_topic = Topic::prebuild_reinit(build.workspace_id);
    let owner_topic = Topic::workspace_owner(fx.owner_id);
    let mut replica = listen(&fx.pool, &reinit_topic).await;
    let hub = RealtimeHub::in_memory(RealtimeOptions::default());
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let owner_sub = hub
        .pubsub()
        .subscribe(
            &owner_topic,
            handler({
                let tx = tx.clone();
                move |event: Event| {
                    let tx = tx.clone();
                    async move {
                        tx.send(event).ok();
                    }
                }
            }),
        )
        .await
        .expect("subscribe ordinary owner");
    let reinit_sub = hub
        .pubsub()
        .subscribe(
            &reinit_topic,
            handler(move |event: Event| {
                let tx = tx.clone();
                async move {
                    tx.send(event).ok();
                }
            }),
        )
        .await
        .expect("subscribe reinit topic");

    fx.complete(&build).await;
    assert!(fx.projector().project_job(build.job_id).await.expect("project"));
    let event = tokio::time::timeout(Duration::from_secs(2), rx.recv())
        .await
        .expect("ordinary owner wake remains intact")
        .expect("channel open");
    assert_eq!(event.topic(), &owner_topic);
    let Event::Payload { payload, .. } = event else {
        panic!("ordinary wake must be a payload");
    };
    let ordinary: serde_json::Value = serde_json::from_slice(&payload).expect("ordinary JSON");
    assert_eq!(ordinary["workspace_id"], build.workspace_id.to_string());
    assert_eq!(ordinary["build_id"], build.build_id.to_string());
    assert_eq!(ordinary["build_number"], build.build_number);
    assert!(
        tokio::time::timeout(Duration::from_millis(100), rx.recv())
            .await
            .is_err(),
        "no local reinit wake exists for an ordinary build"
    );
    assert_no_notification(&mut replica).await;

    drop(replica);
    drop(reinit_sub);
    drop(owner_sub);
    drop(hub);
    fx.finish().await;
}
