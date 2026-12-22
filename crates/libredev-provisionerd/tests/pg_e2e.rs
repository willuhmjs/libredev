#![allow(clippy::pedantic)]

mod pg_support;

use std::collections::HashMap;
use std::time::Duration;

use chrono::TimeDelta;
use libredev_proto::provisioner::v1 as pb;
use libredev_proto::provisioner::v1::provisioner_daemon_client::ProvisionerDaemonClient;
use libredev_provisionerd::Tags;
use libredev_provisionerd::auth::TokenFlavor;
use libredev_provisionerd::store::{
    DbStore, Initiator, JobStatus, LOG_CAP_BYTES, LOG_OVERFLOW_LINE, StoreError,
};
use pg_support::{PgContext, PgServer, service_config, wait_for_status};
use prost::Message as _;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::Channel;
use uuid::Uuid;

type Client = ProvisionerDaemonClient<Channel>;
type AcquireStream = tonic::codec::Streaming<pb::AcquiredJob>;
type UpdateStream = tonic::codec::Streaming<pb::JobSignal>;

async fn start(tag: &str) -> Option<PgServer> {
    let ctx = PgContext::start(tag).await?;
    let config = service_config(&ctx);
    Some(PgServer::start(ctx, TokenFlavor::PreShared, config).await)
}

async fn open_acquire(
    server: &PgServer,
    client: &mut Client,
) -> (mpsc::Sender<pb::AcquireControl>, AcquireStream) {
    let (control_tx, control_rx) = mpsc::channel(1);
    let request = server.request(ReceiverStream::new(control_rx));
    let jobs = client
        .acquire_jobs(request)
        .await
        .expect("open acquire stream")
        .into_inner();
    (control_tx, jobs)
}

async fn next_job(jobs: &mut AcquireStream) -> pb::AcquiredJob {
    tokio::time::timeout(Duration::from_secs(5), jobs.message())
        .await
        .expect("job delivery timeout")
        .expect("job stream status")
        .expect("job delivery")
}

async fn open_update(
    server: &PgServer,
    client: &mut Client,
    job_id: &str,
    mut first: pb::JobUpdate,
) -> (mpsc::Sender<pb::JobUpdate>, UpdateStream, pb::JobSignal) {
    let (update_tx, update_rx) = mpsc::channel(8);
    first.job_id = job_id.to_string();
    update_tx.send(first).await.expect("buffer first update");
    let request = server.request(ReceiverStream::new(update_rx));
    let mut signals = client
        .update_job(request)
        .await
        .expect("open update stream")
        .into_inner();
    let initial = next_signal(&mut signals).await;
    (update_tx, signals, initial)
}

async fn next_signal(signals: &mut UpdateStream) -> pb::JobSignal {
    tokio::time::timeout(Duration::from_secs(5), signals.message())
        .await
        .expect("signal timeout")
        .expect("signal stream status")
        .expect("signal delivery")
}

fn log(output: String) -> pb::Log {
    pb::Log {
        source: pb::LogSource::Provisioner as i32,
        level: pb::LogLevel::Info as i32,
        stage: "apply".into(),
        output,
        ..Default::default()
    }
}

#[tokio::test]
async fn postgres_tonic_golden_flow_caps_logs_and_completes() {
    let Some(server) = start("pgegolden").await else {
        return;
    };
    let mut client = server.client().await;
    let (control_tx, mut jobs) = open_acquire(&server, &mut client).await;
    let job_id = server
        .ctx
        .store
        .enqueue_job(server.ctx.job(Initiator::Human, Tags::new()))
        .await
        .expect("enqueue");
    let acquired = next_job(&mut jobs).await;
    assert_eq!(acquired.job_id, job_id);
    assert_eq!(acquired.template_source_archive, b"template");
    assert_eq!(acquired.user_name, "alice");
    assert!(matches!(
        acquired.r#type,
        Some(pb::acquired_job::Type::TemplateImport(_))
    ));

    server
        .ctx
        .store
        .set_resolved_values(
            &job_id,
            vec![
                pb::VariableValue {
                    name: "region".into(),
                    value: "eu".into(),
                    sensitive: false,
                },
                pb::VariableValue {
                    name: "token".into(),
                    value: "sekret".into(),
                    sensitive: true,
                },
            ],
        )
        .await
        .expect("resolved values");
    let first_log = log("inited".into());
    let (update_tx, mut signals, initial) = open_update(
        &server,
        &mut client,
        &job_id,
        pb::JobUpdate {
            logs: vec![first_log.clone()],
            template_variables: vec![
                pb::TemplateVariable {
                    name: "region".into(),
                    required: true,
                    ..Default::default()
                },
                pb::TemplateVariable {
                    name: "token".into(),
                    required: true,
                    sensitive: true,
                    ..Default::default()
                },
            ],
            readme: b"README".to_vec(),
            workspace_tags: HashMap::from([("scope".into(), "organization".into())]),
            ..Default::default()
        },
    )
    .await;
    assert!(!initial.canceled);
    assert_eq!(initial.variable_values[0].value, "eu");
    assert_eq!(initial.variable_values[1].value, "");

    let remaining = LOG_CAP_BYTES - first_log.output.len();
    update_tx
        .send(pb::JobUpdate {
            job_id: job_id.clone(),
            logs: vec![log("x".repeat(remaining)), log("y".into())],
            ..Default::default()
        })
        .await
        .expect("send cap boundary");
    assert!(!next_signal(&mut signals).await.canceled);
    update_tx
        .send(pb::JobUpdate {
            job_id: job_id.clone(),
            logs: vec![log("dropped".into())],
            ..Default::default()
        })
        .await
        .expect("send post-overflow log");
    assert!(!next_signal(&mut signals).await.canceled);

    let done = pb::CompletedJob {
        job_id: job_id.clone(),
        r#type: Some(pb::completed_job::Type::TemplateImport(
            pb::CompletedTemplateImport::default(),
        )),
    };
    client
        .complete_job(server.request(done))
        .await
        .expect("complete job");
    let job = wait_for_status(&server.ctx.store, &job_id, JobStatus::Succeeded).await;
    assert_eq!(job.log_bytes, LOG_CAP_BYTES);
    assert!(job.logs_overflowed);
    assert_eq!(job.logs.len(), 3);
    assert_eq!(job.logs[0].output, "inited");
    assert_eq!(job.logs[1].output.len(), remaining);
    let warnings: Vec<_> = job
        .logs
        .iter()
        .filter(|entry| entry.level == pb::LogLevel::Warn as i32)
        .collect();
    assert_eq!(warnings.len(), 1);
    assert_eq!(warnings[0].output, LOG_OVERFLOW_LINE);
    assert_eq!(job.readme, b"README");
    assert_eq!(job.template_variables.len(), 2);
    assert_eq!(
        job.workspace_tags.get("scope").map(String::as_str),
        Some("organization")
    );
    assert_eq!(job.resolved_values[1].value, "sekret");
    let terminal = pb::CompletedJob::decode(job.terminal_payload.as_slice()).expect("terminal");
    assert!(matches!(
        terminal.r#type,
        Some(pb::completed_job::Type::TemplateImport(_))
    ));

    drop(update_tx);
    drop(signals);
    drop(jobs);
    drop(control_tx);
    drop(client);
    server.finish().await;
}

#[tokio::test]
async fn postgres_tonic_cancel_reaches_update_stream_and_wins_terminal_status() {
    let Some(server) = start("pgecancel").await else {
        return;
    };
    let mut client = server.client().await;
    let (control_tx, mut jobs) = open_acquire(&server, &mut client).await;
    let job_id = server
        .ctx
        .store
        .enqueue_job(server.ctx.job(Initiator::Human, Tags::new()))
        .await
        .expect("enqueue");
    assert_eq!(next_job(&mut jobs).await.job_id, job_id);
    let (update_tx, mut signals, initial) =
        open_update(&server, &mut client, &job_id, pb::JobUpdate::default()).await;
    assert!(!initial.canceled);

    server.ctx.store.cancel_job(&job_id).await.expect("cancel");
    assert!(next_signal(&mut signals).await.canceled);
    client
        .complete_job(server.request(pb::CompletedJob {
            job_id: job_id.clone(),
            r#type: None,
        }))
        .await
        .expect("complete canceled job");
    let job = wait_for_status(&server.ctx.store, &job_id, JobStatus::Canceled).await;
    assert!(job.canceled_at.is_some());
    assert!(!job.terminal_payload.is_empty());

    drop(update_tx);
    drop(signals);
    drop(jobs);
    drop(control_tx);
    drop(client);
    server.finish().await;
}

#[tokio::test]
async fn postgres_tonic_double_completion_is_failed_precondition() {
    let Some(server) = start("pgedouble").await else {
        return;
    };
    let mut client = server.client().await;
    let (control_tx, mut jobs) = open_acquire(&server, &mut client).await;
    let job_id = server
        .ctx
        .store
        .enqueue_job(server.ctx.job(Initiator::Human, Tags::new()))
        .await
        .expect("enqueue");
    assert_eq!(next_job(&mut jobs).await.job_id, job_id);
    let (update_tx, signals, _) =
        open_update(&server, &mut client, &job_id, pb::JobUpdate::default()).await;
    let done = pb::CompletedJob {
        job_id: job_id.clone(),
        r#type: None,
    };
    client
        .complete_job(server.request(done.clone()))
        .await
        .expect("first completion");
    let error = client
        .complete_job(server.request(done))
        .await
        .expect_err("second completion must fail");
    assert_eq!(error.code(), tonic::Code::FailedPrecondition);
    assert!(error.message().contains("job already completed"));
    assert!(
        wait_for_status(&server.ctx.store, &job_id, JobStatus::Succeeded)
            .await
            .completed_at
            .is_some()
    );

    drop(update_tx);
    drop(signals);
    drop(jobs);
    drop(control_tx);
    drop(client);
    server.finish().await;
}

#[tokio::test]
async fn postgres_tonic_started_stream_loss_is_reaped_after_lease_expiry() {
    let Some(ctx) = PgContext::start("pgereaper").await else {
        return;
    };
    let mut config = service_config(&ctx);
    config.heartbeat_interval = Duration::from_millis(20);
    config.backup_poll = Duration::from_millis(20);
    config.reaper_interval = Duration::from_millis(20);
    config.lease_ttl = TimeDelta::milliseconds(150);
    config.stale_after = TimeDelta::milliseconds(150);
    let server = PgServer::start(ctx, TokenFlavor::PreShared, config).await;
    let mut client = server.client().await;
    let (control_tx, mut jobs) = open_acquire(&server, &mut client).await;
    let job_id = server
        .ctx
        .store
        .enqueue_job(server.ctx.job(Initiator::Human, Tags::new()))
        .await
        .expect("enqueue");
    assert_eq!(next_job(&mut jobs).await.job_id, job_id);
    let (update_tx, signals, _) =
        open_update(&server, &mut client, &job_id, pb::JobUpdate::default()).await;

    drop(update_tx);
    drop(signals);
    drop(jobs);
    drop(control_tx);
    drop(client);
    let job = wait_for_status(&server.ctx.store, &job_id, JobStatus::Failed).await;
    assert!(
        job.terminal_error
            .as_deref()
            .is_some_and(|error| error.contains("died while running this job")),
        "started work must be reaped, not failed as undelivered: {job:?}"
    );
    server.finish().await;
}

#[tokio::test]
async fn postgres_tonic_scoped_key_row_deletion_revokes_stream_and_claims() {
    let Some(ctx) = PgContext::start("pgescoped").await else {
        return;
    };
    let key_id = Uuid::now_v7();
    let organization_id = ctx.organization_id;
    sqlx::query(
        "INSERT INTO provisioner_keys (id, organization_id, name, hashed_secret, tags)
         VALUES ($1, $2, 'scoped', $3, '{}'::jsonb)",
    )
    .bind(key_id)
    .bind(ctx.organization_id)
    .bind(vec![7_u8; 32])
    .execute(&ctx.pool)
    .await
    .expect("insert scoped key");
    let config = service_config(&ctx);
    let server = PgServer::start(
        ctx,
        TokenFlavor::Scoped {
            organization_id: organization_id.to_string(),
            key_id: key_id.to_string(),
            name: Some("daemon".into()),
            fixed_tags: Tags::new(),
        },
        config,
    )
    .await;

    let mut client = server.client().await;
    let (control_tx, mut jobs) = open_acquire(&server, &mut client).await;
    let mut daemon = None;
    for _ in 0..250 {
        let row = sqlx::query_as::<_, (Uuid, serde_json::Value)>(
            "SELECT id, tags FROM provisioners WHERE organization_id = $1 AND name = 'daemon'",
        )
        .bind(server.ctx.organization_id)
        .fetch_optional(&server.ctx.pool)
        .await
        .expect("read daemon");
        if let Some(row) = row {
            daemon = Some(row);
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let (daemon_id, daemon_tags) = daemon.expect("daemon registration");
    let daemon_tags: Tags = serde_json::from_value(daemon_tags).expect("daemon tags");
    let daemon_id = daemon_id.to_string();
    assert!(
        server
            .ctx
            .store
            .claim_job(&server.ctx.claim(&daemon_id, daemon_tags.clone()))
            .await
            .expect("live key accepts the same claim domain")
            .is_none()
    );

    sqlx::query("DELETE FROM provisioner_keys WHERE id = $1")
        .bind(key_id)
        .execute(&server.ctx.pool)
        .await
        .expect("revoke scoped key");
    let end = tokio::time::timeout(Duration::from_secs(5), jobs.message())
        .await
        .expect("revoked stream timeout");
    assert!(
        !matches!(end, Ok(Some(_))),
        "deleting the key row must close the acquire stream"
    );

    let job_id = server
        .ctx
        .store
        .enqueue_job(server.ctx.job(Initiator::Human, Tags::new()))
        .await
        .expect("enqueue after revocation");
    assert!(matches!(
        server
            .ctx
            .store
            .claim_job(&server.ctx.claim(&daemon_id, daemon_tags))
            .await,
        Err(StoreError::PermissionDenied(message)) if message.contains("revoked")
    ));
    assert_eq!(
        server.ctx.store.job(&job_id).await.expect("job").status,
        JobStatus::Queued
    );

    drop(jobs);
    drop(control_tx);
    drop(client);
    server.finish().await;
}

/// Golden-path delivery must be push-driven: the server lane wakes idle
/// acquire streams with `pg_notify('provisioner_job_posted', ...)`. With the
/// backup poll parked far outside the test timeout, receiving the job at all
/// proves the LISTEN wake, not polling.
#[tokio::test]
async fn postgres_notify_wakes_idle_acquire_stream_without_polling() {
    let Some(ctx) = PgContext::start("pgwakeacquire").await else {
        return;
    };
    let mut config = service_config(&ctx);
    config.backup_poll = Duration::from_secs(3600);
    let server = PgServer::start(ctx, TokenFlavor::PreShared, config).await;
    let mut client = server.client().await;
    let (control_tx, mut jobs) = open_acquire(&server, &mut client).await;

    let job_id = server
        .ctx
        .store
        .enqueue_job(server.ctx.job(Initiator::Human, Tags::new()))
        .await
        .expect("enqueue");
    let acquired = next_job(&mut jobs).await;
    assert_eq!(acquired.job_id, job_id);

    drop(jobs);
    drop(control_tx);
    drop(client);
    server.finish().await;
}
