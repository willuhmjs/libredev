#![allow(dead_code)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use chrono::TimeDelta;
use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_proto::provisioner::v1 as pb;
use libredev_proto::provisioner::v1::provisioner_daemon_client::ProvisionerDaemonClient;
use libredev_proto::provisioner::v1::provisioner_daemon_server::ProvisionerDaemonServer;
use libredev_provisionerd::auth::{RawToken, StaticAuth, TokenFlavor};
use libredev_provisionerd::store::{
    Claim, DaemonRegistration, DbStore, Initiator, JobKind, NewJob, PgStore,
};
use libredev_provisionerd::tags::Tags;
use libredev_provisionerd::{DaemonService, ServiceConfig};
use prost::Message as _;
use sqlx::postgres::PgPoolOptions;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tonic::metadata::MetadataValue;
use tonic::transport::{Channel, Server};
use uuid::Uuid;

pub const TOKEN: &str = "ldv_pr_0196e2c0abcd_q6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6s";

pub struct PgContext {
    pub pg: TestPg,
    pub fresh: FreshDb,
    pub pool: sqlx::PgPool,
    pub store: Arc<PgStore>,
    pub organization_id: Uuid,
    pub initiator_id: Uuid,
}

impl PgContext {
    pub async fn start(tag: &str) -> Option<Self> {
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
        assert!(
            migrations
                .iter()
                .any(|migration| migration.version == "0003_provisionerd"),
            "the provisionerd migration must be present"
        );
        let outcome = migrate(&pool, &migrations, MigrateDirection::Up)
            .await
            .expect("migrate");
        assert_eq!(outcome.applied.len(), migrations.len());
        let version: String = sqlx::query_scalar("SHOW server_version")
            .fetch_one(&pool)
            .await
            .expect("server version");
        let store = Arc::new(PgStore::new(pool.clone()).await.expect("PgStore"));
        let organization_id = Uuid::now_v7();
        // The daemon plane resolves declared organizations strictly against
        // the table, so the harness row must exist (real deployments get it
        // from initial setup).
        sqlx::query("INSERT INTO organizations (id, name, is_default) VALUES ($1, $2, true)")
            .bind(organization_id)
            .bind(format!("e2e-{tag}"))
            .execute(&pool)
            .await
            .expect("seed organization");
        eprintln!(
            "REAL POSTGRES EXECUTING {tag}: version={version} database={} migrations={}",
            fresh.name,
            outcome.applied.len()
        );
        Some(Self {
            pg,
            fresh,
            pool,
            store,
            organization_id,
            initiator_id: Uuid::now_v7(),
        })
    }

    pub async fn finish(self) {
        let Self {
            pg: _pg,
            fresh,
            pool,
            store,
            ..
        } = self;
        drop(store);
        pool.close().await;
        fresh.destroy().await.expect("drop test database");
    }

    pub fn job(&self, initiator: Initiator, tags: Tags) -> NewJob {
        NewJob {
            organization_id: self.organization_id.to_string(),
            kind: JobKind::TemplateImport,
            initiator,
            initiator_id: self.initiator_id.to_string(),
            provisioner: "terraform".into(),
            tags,
            user_name: "alice".into(),
            template_source_archive: b"template".to_vec(),
            payload: pb::TemplateImportJob {
                metadata: Some(pb::Metadata {
                    template_id: "template".into(),
                    template_version_id: "version".into(),
                    ..Default::default()
                }),
                user_variable_values: Vec::new(),
            }
            .encode_to_vec(),
        }
    }

    pub fn claim(&self, daemon_id: &str, tags: Tags) -> Claim {
        Claim {
            organization_id: self.organization_id.to_string(),
            provisioners: vec!["terraform".into()],
            tags,
            daemon_id: daemon_id.to_string(),
            lease_ttl: TimeDelta::seconds(90),
        }
    }
}

pub struct PgServer {
    pub ctx: PgContext,
    pub addr: SocketAddr,
    shutdown: CancellationToken,
    server: JoinHandle<()>,
    background: Vec<JoinHandle<()>>,
}

impl PgServer {
    pub async fn start(ctx: PgContext, flavor: TokenFlavor, mut config: ServiceConfig) -> Self {
        config.default_organization = Some(ctx.organization_id.to_string());
        let auth = Arc::new(StaticAuth(vec![(
            RawToken::parse(TOKEN).expect("token"),
            flavor,
        )]));
        let service = DaemonService::new(Arc::clone(&ctx.store), auth, config);
        let background = service.start_background();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind ephemeral tonic port");
        let addr = listener.local_addr().expect("local address");
        let shutdown = CancellationToken::new();
        let server_shutdown = shutdown.clone();
        let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
        let server = tokio::spawn(async move {
            Server::builder()
                .add_service(ProvisionerDaemonServer::new(service))
                .serve_with_incoming_shutdown(incoming, async move {
                    server_shutdown.cancelled().await;
                })
                .await
                .expect("tonic server");
        });
        eprintln!("REAL TONIC EXECUTING on {addr}");
        Self {
            ctx,
            addr,
            shutdown,
            server,
            background,
        }
    }

    pub async fn client(&self) -> ProvisionerDaemonClient<Channel> {
        ProvisionerDaemonClient::connect(format!("http://{}", self.addr))
            .await
            .expect("connect tonic client")
    }

    pub fn request<T>(&self, message: T) -> tonic::Request<T> {
        attach(message, TOKEN, "daemon", self.ctx.organization_id)
    }

    pub async fn finish(self) {
        let Self {
            ctx,
            shutdown,
            mut server,
            background,
            ..
        } = self;
        shutdown.cancel();
        for handle in background {
            handle.abort();
            let _ = handle.await;
        }
        if tokio::time::timeout(Duration::from_secs(5), &mut server)
            .await
            .is_err()
        {
            server.abort();
            let _ = server.await;
        }
        ctx.finish().await;
    }
}

pub fn service_config(ctx: &PgContext) -> ServiceConfig {
    ServiceConfig {
        heartbeat_interval: Duration::from_millis(50),
        stale_after: TimeDelta::seconds(30),
        backup_poll: Duration::from_millis(50),
        lease_ttl: TimeDelta::seconds(90),
        reaper_interval: Duration::from_millis(50),
        default_organization: Some(ctx.organization_id.to_string()),
    }
}

pub async fn register(
    store: &Arc<PgStore>,
    organization_id: Uuid,
    name: &str,
    tags: Tags,
) -> String {
    store
        .register_daemon(&DaemonRegistration {
            organization_id: organization_id.to_string(),
            key_id: format!("psk:key-{name}"),
            name: name.into(),
            provisioners: vec!["terraform".into()],
            tags,
            api_version: "1.0".into(),
            build_version: "test".into(),
        })
        .await
        .expect("register daemon")
        .id
}

pub fn tags(pairs: &[(&str, &str)]) -> Tags {
    pairs
        .iter()
        .map(|(key, value)| (key.to_string(), value.to_string()))
        .collect()
}

pub fn attach<T>(
    message: T,
    token: &str,
    daemon_name: &str,
    organization_id: Uuid,
) -> tonic::Request<T> {
    let mut request = tonic::Request::new(message);
    for (key, value) in [
        ("authorization", format!("Bearer {token}")),
        ("x-libredev-daemon-name", daemon_name.to_string()),
        ("x-libredev-organization", organization_id.to_string()),
        ("x-libredev-provisioners", "terraform".into()),
        ("x-libredev-proto-major", "1".into()),
        ("x-libredev-proto-minor", "0".into()),
    ] {
        request.metadata_mut().insert(
            tonic::metadata::MetadataKey::from_bytes(key.as_bytes()).expect("metadata key"),
            MetadataValue::try_from(value).expect("metadata value"),
        );
    }
    request
}

pub async fn wait_for_status(
    store: &Arc<PgStore>,
    job_id: &str,
    expected: libredev_provisionerd::JobStatus,
) -> libredev_provisionerd::JobView {
    for _ in 0..250 {
        let job = store.job(job_id).await.expect("read job");
        if job.status == expected {
            return job;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!(
        "job {job_id} did not reach {expected:?}: {:?}",
        store.job(job_id).await.map(|job| job.status)
    );
}
