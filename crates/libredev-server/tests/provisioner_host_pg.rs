//! Real-Postgres end-to-end for the server-hosted provisioner daemon plane:
//! a server-shaped job (the exact `provisioner_jobs` insert plus
//! transaction-local `pg_notify` that `builds::enqueue` performs, with the
//! `'{}'` tag set the server writes) is claimed through the `PgStore` wake
//! bridge and completed by a connected daemon, terminalizing with a
//! prost-encoded `terminal_payload` the build projector sweeper reads. The
//! spec-17 `provisioners` health section is exercised against the live
//! registry, and the `spawn_psk_plane` production constructor is smoke-tested
//! against a migrated database.
//!
//! Follows the `libredev-provisionerd` `tests/pg_e2e.rs` harness: a real
//! `TestPg` held for the whole test, bundled migrations, and a SKIP (not a
//! panic) when Postgres is unavailable. The `#[path]` shim and its notes are
//! in `provisioner_host.rs`.

use std::sync::Arc;
use std::time::Duration;

use chrono::TimeDelta;
use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_proto::provisioner::v1 as pb;
use libredev_proto::provisioner::v1::provisioner_daemon_client::ProvisionerDaemonClient;
use libredev_provisionerd::store::DbStore;
use libredev_provisionerd::{JobStatus, PgStore, ServiceConfig};
use prost::Message as _;
use serde_json::json;
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::Channel;
use uuid::Uuid;

// Shim for the `#[path]`-included module (see `provisioner_host.rs`): the
// module's `crate::health` and `crate::authn` paths resolve against this
// crate root.
#[allow(unused_imports)]
use libredev_server::authn;
#[allow(unused_imports)]
use libredev_server::health;

#[allow(dead_code)]
#[path = "../src/provisionerd_host/mod.rs"]
mod provisionerd_host;

use provisionerd_host::{
    CODE_PROVISIONERS_API_DEPRECATED, CODE_PROVISIONERS_UNREGISTERED, CODE_PROVISIONERS_VERSION,
    DaemonPlane, PskHostAuth, provisioners_section, spawn_daemon_plane, spawn_psk_plane,
};

/// The golden provisioner token (same constant as the provisionerd e2e suite).
const TOKEN: &str = "ldv_pr_0196e2c0abcd_q6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6s";
/// Bearer with the same id and a different secret; used for one deny probe
/// over the Postgres-backed store to pin that auth runs before any SQL.
const WRONG_SECRET: &str = "ldv_pr_0196e2c0abcd_zc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc0";
/// Value sent as `x-libredev-build-version` so the health section has a
/// known daemon version to compare.
const DAEMON_BUILD_VERSION: &str = "v0.0.0-test";

struct Ctx {
    pg: TestPg,
    fresh: FreshDb,
    pool: PgPool,
    store: Arc<PgStore>,
    plane: DaemonPlane,
    organization_id: Uuid,
}

fn service_config(organization_id: Uuid) -> ServiceConfig {
    ServiceConfig {
        heartbeat_interval: Duration::from_millis(50),
        stale_after: TimeDelta::seconds(30),
        backup_poll: Duration::from_millis(50),
        lease_ttl: TimeDelta::seconds(90),
        reaper_interval: Duration::from_millis(50),
        default_organization: Some(organization_id.to_string()),
    }
}

async fn start(tag: &str) -> Option<Ctx> {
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
    let outcome = migrate(&pool, &migrations, MigrateDirection::Up)
        .await
        .expect("migrate");
    assert_eq!(outcome.applied.len(), migrations.len());
    let organization_id = Uuid::now_v7();
    // The strict organization resolver refuses unknown ids; real
    // deployments get this row from initial setup.
    sqlx::query("INSERT INTO organizations (id, name, is_default) VALUES ($1, $2, true)")
        .bind(organization_id)
        .bind(format!("e2e-{tag}"))
        .execute(&pool)
        .await
        .expect("seed organization");
    // The store is constructed here (rather than inside `spawn_psk_plane`)
    // so the test can poll the job row through the same `DbStore` the host
    // serves; `spawn_psk_plane` itself is smoke-tested separately below.
    let store = Arc::new(PgStore::new(pool.clone()).await.expect("PgStore"));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ephemeral tonic port");
    let auth = Arc::new(PskHostAuth::new(TOKEN).expect("psk parses"));
    let plane = spawn_daemon_plane(
        listener,
        Arc::clone(&store),
        auth,
        service_config(organization_id),
    )
    .await
    .expect("spawn daemon plane");
    Some(Ctx {
        pg,
        fresh,
        pool,
        store,
        plane,
        organization_id,
    })
}

impl Ctx {
    async fn client(&self) -> ProvisionerDaemonClient<Channel> {
        ProvisionerDaemonClient::connect(format!("http://{}", self.plane.local_addr()))
            .await
            .expect("connect tonic client")
    }

    async fn finish(self) {
        let Self {
            pg: _pg,
            fresh,
            pool,
            store,
            plane,
            ..
        } = self;
        plane
            .shutdown(Duration::from_secs(5))
            .await
            .expect("clean drain once clients are gone");
        drop(store);
        pool.close().await;
        fresh.destroy().await.expect("drop test database");
    }
}

fn handshake<T>(message: T, token: &str) -> tonic::Request<T> {
    let mut request = tonic::Request::new(message);
    {
        let md = request.metadata_mut();
        md.insert(
            "authorization",
            format!("Bearer {token}").parse().expect("ascii"),
        );
        md.insert("x-libredev-daemon-name", "daemond".parse().expect("ascii"));
        md.insert("x-libredev-provisioners", "echo".parse().expect("ascii"));
        md.insert("x-libredev-proto-major", "1".parse().expect("ascii"));
        md.insert("x-libredev-proto-minor", "0".parse().expect("ascii"));
        md.insert(
            "x-libredev-build-version",
            DAEMON_BUILD_VERSION.parse().expect("ascii"),
        );
    }
    request
}

/// Mirrors the SQL of `builds::enqueue::enqueue_build_tx` for a
/// not-complete-now human workspace build with the server's `'{}'` tag set,
/// including the transaction-local `pg_notify` that wakes the host's store.
/// The build id is already embedded in the prost-encoded `payload`.
async fn enqueue_server_shaped_job(ctx: &Ctx, payload: &[u8]) -> Uuid {
    let job_id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO provisioner_jobs (
             id, organization_id, initiator_id, initiator_kind, initiator_name,
             job_type, provisioner, tags, input, template_source_archive, payload,
             completed_at, terminal_payload
         ) VALUES ($1, $2, $3, 'human', 'alice', 'workspace_build'::provisioner_job_type,
                   'echo'::provisioner_type, '{}'::jsonb, '{}'::jsonb, '', $4, NULL, '')",
    )
    .bind(job_id)
    .bind(ctx.organization_id)
    .bind(Uuid::now_v7())
    .bind(payload)
    .execute(&ctx.pool)
    .await
    .expect("insert server-shaped job");
    sqlx::query("SELECT pg_notify($1, $2)")
        .bind("provisioner_job_posted")
        .bind(
            json!({
                "job_id": job_id.to_string(),
                "organization_id": ctx.organization_id.to_string(),
                "provisioner": "echo",
                "tags": {},
            })
            .to_string(),
        )
        .execute(&ctx.pool)
        .await
        .expect("notify provisioner job");
    job_id
}

async fn wait_for_succeeded(store: &PgStore, job_id: &str) -> libredev_provisionerd::JobView {
    for _ in 0..250 {
        let job = store.job(job_id).await.expect("read job");
        if job.status == JobStatus::Succeeded {
            return job;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("job {job_id} never reached Succeeded");
}

#[tokio::test]
async fn pg_claim_round_trip_of_server_shaped_empty_tag_job() {
    let Some(ctx) = start("phostclaim").await else {
        return;
    };
    let mut client = ctx.client().await;
    let (control_tx, control_rx) = mpsc::channel::<pb::AcquireControl>(1);
    let mut jobs = client
        .acquire_jobs(handshake(ReceiverStream::new(control_rx), TOKEN))
        .await
        .expect("open acquire stream")
        .into_inner();

    let build_id = Uuid::now_v7();
    let payload = pb::WorkspaceBuildJob {
        workspace_build_id: build_id.to_string(),
        workspace_name: "dev".into(),
        ..Default::default()
    }
    .encode_to_vec();
    let job_id = enqueue_server_shaped_job(&ctx, &payload).await;

    let acquired = tokio::time::timeout(Duration::from_secs(10), jobs.message())
        .await
        .expect("claim delivered")
        .expect("stream alive")
        .expect("job delivered");
    assert_eq!(acquired.job_id, job_id.to_string());
    assert_eq!(acquired.user_name, "alice");
    match acquired.r#type.expect("job payload oneof") {
        pb::acquired_job::Type::WorkspaceBuild(build) => {
            assert_eq!(build.workspace_build_id, build_id.to_string());
            assert_eq!(build.workspace_name, "dev");
        }
        other => panic!("expected a workspace build job, got {other:?}"),
    }

    client
        .complete_job(handshake(
            pb::CompletedJob {
                job_id: job_id.to_string(),
                r#type: Some(pb::completed_job::Type::WorkspaceBuild(
                    pb::CompletedWorkspaceBuild::default(),
                )),
            },
            TOKEN,
        ))
        .await
        .expect("complete job");
    let job = wait_for_succeeded(&ctx.store, &job_id.to_string()).await;
    let terminal = pb::CompletedJob::decode(job.terminal_payload.as_slice())
        .expect("terminal payload is the CompletedJob");
    assert_eq!(terminal.job_id, job_id.to_string());
    assert!(matches!(
        terminal.r#type,
        Some(pb::completed_job::Type::WorkspaceBuild(_))
    ));

    // A wrong-secret bearer is denied identically over the Postgres-backed
    // store: auth precedes any SQL, so the registry state is irrelevant.
    let denied = client
        .acquire_jobs(handshake(
            ReceiverStream::new(mpsc::channel(1).1),
            WRONG_SECRET,
        ))
        .await
        .expect_err("wrong secret never resolves");
    assert_eq!(denied.code(), tonic::Code::PermissionDenied);

    drop(jobs);
    drop(control_tx);
    drop(client);
    ctx.finish().await;
}

#[tokio::test]
async fn pg_health_section_tracks_the_live_registry() {
    let Some(ctx) = start("phosthealth").await else {
        return;
    };
    let empty = provisioners_section(&ctx.pool, "v9.9.9").await;
    assert_eq!(empty.severity, health::Severity::Warning);
    assert_eq!(
        empty.warnings.iter().map(|w| w.code).collect::<Vec<_>>(),
        vec![CODE_PROVISIONERS_UNREGISTERED]
    );
    assert_eq!(empty.detail["registered"], serde_json::json!(0));

    let mut client = ctx.client().await;
    let (control_tx, control_rx) = mpsc::channel::<pb::AcquireControl>(1);
    let jobs = client
        .acquire_jobs(handshake(ReceiverStream::new(control_rx), TOKEN))
        .await
        .expect("open acquire stream")
        .into_inner();

    // Registration is a side effect of the first authorized RPC, so the
    // section sees exactly one idle daemon now.
    let mismatched = provisioners_section(&ctx.pool, "v9.9.9").await;
    assert_eq!(mismatched.severity, health::Severity::Warning);
    assert_eq!(
        mismatched
            .warnings
            .iter()
            .map(|w| w.code)
            .collect::<Vec<_>>(),
        vec![CODE_PROVISIONERS_VERSION]
    );
    assert!(
        !mismatched
            .warnings
            .iter()
            .any(|w| w.code == CODE_PROVISIONERS_API_DEPRECATED),
        "api 1.0 is current, not deprecated"
    );
    assert_eq!(mismatched.detail["registered"], serde_json::json!(1));
    assert_eq!(mismatched.detail["online"], serde_json::json!(1));

    let matched = provisioners_section(&ctx.pool, DAEMON_BUILD_VERSION).await;
    assert_eq!(matched.severity, health::Severity::Ok);
    assert!(matched.warnings.is_empty(), "{:?}", matched.warnings);

    drop(jobs);
    drop(control_tx);
    drop(client);
    ctx.finish().await;
}

#[tokio::test]
async fn pg_spawn_psk_plane_starts_and_drains_on_a_migrated_database() {
    let Some(ctx) = start("phostsmoke").await else {
        return;
    };
    // Production constructor over the same migrated database: `PgStore::new`
    // must establish its LISTEN subscription against the migration-installed
    // notify plumbing and drain cleanly.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ephemeral tonic port");
    let plane = spawn_psk_plane(
        listener,
        ctx.pool.clone(),
        TOKEN,
        service_config(ctx.organization_id),
        // Production requires the deployment token ring for scoped-key
        // verification; the smoke test only needs a live ring instance.
        Arc::new(libredev_server::authn::tokens::TokenHasher::test_default()),
    )
    .await
    .expect("spawn_psk_plane on migrated database");
    plane
        .shutdown(Duration::from_secs(2))
        .await
        .expect("idle production plane drains cleanly");
    ctx.finish().await;
}
