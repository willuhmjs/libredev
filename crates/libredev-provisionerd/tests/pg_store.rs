#![allow(clippy::pedantic)]

mod pg_support;

use std::time::Duration;

use chrono::{DateTime, TimeDelta, Utc};
use libredev_db::coord::{self, LockSection};
use libredev_proto::provisioner::v1 as pb;
use libredev_provisionerd::store::{
    DbStore, Initiator, JobKind, JobStatus, JobTimeouts, StoreError, TimeoutReason,
    daemonless_pending_error, error_codes,
};
use libredev_provisionerd::{DaemonStatus, Tags};
use pg_support::{PgContext, register, tags};
use prost::Message as _;
use serde_json::json;
use uuid::Uuid;

#[tokio::test]
async fn postgres_claim_is_ordered_filtered_and_atomic() {
    let Some(ctx) = PgContext::start("pgclaim").await else {
        return;
    };
    let daemon_tags = tags(&[("region", "eu"), ("extra", "1")]);
    let d1 = register(&ctx.store, ctx.organization_id, "d1", daemon_tags.clone()).await;
    let d2 = register(&ctx.store, ctx.organization_id, "d2", daemon_tags.clone()).await;
    let d3 = register(&ctx.store, ctx.organization_id, "d3", daemon_tags.clone()).await;

    let automation = ctx
        .store
        .enqueue_job(ctx.job(Initiator::Automation, tags(&[("region", "eu")])))
        .await
        .unwrap();
    let human1 = ctx
        .store
        .enqueue_job(ctx.job(Initiator::Human, tags(&[("region", "eu")])))
        .await
        .unwrap();
    let human2 = ctx
        .store
        .enqueue_job(ctx.job(Initiator::Human, tags(&[("region", "eu")])))
        .await
        .unwrap();
    let wrong_tags = ctx
        .store
        .enqueue_job(ctx.job(Initiator::Human, tags(&[("region", "us")])))
        .await
        .unwrap();
    let mut other_org = ctx.job(Initiator::Human, tags(&[("region", "eu")]));
    other_org.organization_id = Uuid::now_v7().to_string();
    let wrong_org = ctx.store.enqueue_job(other_org).await.unwrap();

    let first = ctx
        .store
        .claim_job(&ctx.claim(&d1, daemon_tags.clone()))
        .await
        .unwrap()
        .expect("human job claims first");
    assert_eq!(first.job_id, human1);
    let running = ctx.store.job(&human1).await.unwrap();
    assert_eq!(running.status, JobStatus::Running);
    assert_eq!(running.lease_owner.as_deref(), Some(d1.as_str()));
    assert!(running.lease_expires_at.is_some());

    let log = pb::Log {
        output: "hello".into(),
        ..Default::default()
    };
    assert!(matches!(
        ctx.store
            .append_logs(&human1, &d2, std::slice::from_ref(&log))
            .await,
        Err(StoreError::NotOwner)
    ));
    ctx.store.append_logs(&human1, &d1, &[log]).await.unwrap();
    let renewed = ctx.store.job(&human1).await.unwrap();
    assert!(renewed.lease_expires_at >= running.lease_expires_at);

    let done = pb::CompletedJob {
        job_id: human1.clone(),
        r#type: None,
    };
    ctx.store.complete_job(&done, &d1).await.unwrap();
    assert!(matches!(
        ctx.store.complete_job(&done, &d1).await,
        Err(StoreError::AlreadyCompleted)
    ));

    let second = ctx
        .store
        .claim_job(&ctx.claim(&d1, daemon_tags.clone()))
        .await
        .unwrap()
        .expect("second human job retains FIFO order");
    assert_eq!(second.job_id, human2);
    ctx.store
        .complete_job(
            &pb::CompletedJob {
                job_id: human2,
                r#type: None,
            },
            &d1,
        )
        .await
        .unwrap();

    let claim2 = ctx.claim(&d2, daemon_tags.clone());
    let claim3 = ctx.claim(&d3, daemon_tags.clone());
    let (claimed2, claimed3) =
        tokio::join!(ctx.store.claim_job(&claim2), ctx.store.claim_job(&claim3));
    let claimed2 = claimed2.unwrap();
    let claimed3 = claimed3.unwrap();
    assert_eq!(
        u8::from(claimed2.is_some()) + u8::from(claimed3.is_some()),
        1,
        "concurrent claims must not duplicate a job"
    );
    let claimed = claimed2.or(claimed3).expect("automation job claimed");
    assert_eq!(claimed.job_id, automation);
    assert!(matches!(
        ctx.store.append_logs(&automation, &d1, &[]).await,
        Err(StoreError::NotOwner)
    ));
    assert!(
        ctx.store
            .claim_job(&ctx.claim(&d1, daemon_tags.clone()))
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        ctx.store.job(&wrong_tags).await.unwrap().status,
        JobStatus::Queued
    );
    assert_eq!(
        ctx.store.job(&wrong_org).await.unwrap().status,
        JobStatus::Queued
    );

    let locked = ctx
        .store
        .enqueue_job(ctx.job(Initiator::Human, tags(&[("region", "eu")])))
        .await
        .unwrap();
    let unlocked = ctx
        .store
        .enqueue_job(ctx.job(Initiator::Human, tags(&[("region", "eu")])))
        .await
        .unwrap();
    let mut lock_tx = ctx.pool.begin().await.unwrap();
    sqlx::query("SELECT id FROM provisioner_jobs WHERE id = $1 FOR UPDATE")
        .bind(Uuid::parse_str(&locked).unwrap())
        .execute(&mut *lock_tx)
        .await
        .unwrap();
    let skipped = tokio::time::timeout(
        Duration::from_secs(2),
        ctx.store.claim_job(&ctx.claim(&d1, daemon_tags.clone())),
    )
    .await
    .expect("claim must not wait for a locked candidate")
    .unwrap()
    .expect("unlocked candidate remains claimable");
    assert_eq!(skipped.job_id, unlocked);
    lock_tx.rollback().await.unwrap();
    ctx.finish().await;
}

#[tokio::test]
async fn postgres_schema_values_validation_and_files_persist() {
    let Some(ctx) = PgContext::start("pgschema").await else {
        return;
    };
    let daemon = register(&ctx.store, ctx.organization_id, "schema", Tags::new()).await;
    let job_id = ctx
        .store
        .enqueue_job(ctx.job(Initiator::Human, Tags::new()))
        .await
        .unwrap();
    ctx.store
        .claim_job(&ctx.claim(&daemon, Tags::new()))
        .await
        .unwrap()
        .expect("claim");
    ctx.store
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
        .unwrap();
    let outcome = ctx
        .store
        .update_schema(
            &job_id,
            &daemon,
            &[pb::TemplateVariable {
                name: "region".into(),
                required: true,
                ..Default::default()
            }],
            b"readme",
            &tags(&[("scope", "organization")]),
        )
        .await
        .unwrap();
    assert_eq!(outcome.variable_values[0].value, "eu");
    assert_eq!(outcome.variable_values[1].value, "");
    let stored = ctx.store.job(&job_id).await.unwrap();
    assert_eq!(stored.readme, b"readme");
    assert_eq!(stored.template_variables.len(), 1);
    assert_eq!(
        stored.workspace_tags.get("scope").map(String::as_str),
        Some("organization")
    );
    assert_eq!(stored.resolved_values[1].value, "sekret");
    ctx.store
        .complete_job(
            &pb::CompletedJob {
                job_id: job_id.clone(),
                r#type: None,
            },
            &daemon,
        )
        .await
        .unwrap();

    let invalid = ctx
        .store
        .enqueue_job(ctx.job(Initiator::Human, Tags::new()))
        .await
        .unwrap();
    ctx.store
        .claim_job(&ctx.claim(&daemon, Tags::new()))
        .await
        .unwrap()
        .expect("claim invalid job");
    ctx.store
        .set_resolved_values(
            &invalid,
            vec![pb::VariableValue {
                name: "region".into(),
                value: "eu".into(),
                sensitive: false,
            }],
        )
        .await
        .unwrap();
    let error = ctx
        .store
        .update_schema(
            &invalid,
            &daemon,
            &[
                pb::TemplateVariable {
                    name: "region".into(),
                    required: true,
                    ..Default::default()
                },
                pb::TemplateVariable {
                    name: "zone".into(),
                    required: true,
                    ..Default::default()
                },
            ],
            &[],
            &Tags::new(),
        )
        .await
        .expect_err("missing required value fails the job");
    assert!(matches!(error, StoreError::RequiredVariables(message) if message == "zone"));
    let failed = ctx.store.job(&invalid).await.unwrap();
    assert_eq!(failed.status, JobStatus::Failed);
    assert_eq!(
        failed.terminal_error_code.as_deref(),
        Some(error_codes::REQUIRED_TEMPLATE_VARIABLES)
    );

    let empty = ctx
        .store
        .enqueue_job(ctx.job(Initiator::Human, Tags::new()))
        .await
        .unwrap();
    ctx.store
        .claim_job(&ctx.claim(&daemon, Tags::new()))
        .await
        .unwrap()
        .expect("claim explicit-empty job");
    let required = [pb::TemplateVariable {
        name: "region".into(),
        required: true,
        ..Default::default()
    }];
    ctx.store
        .update_schema(&empty, &daemon, &required, &[], &Tags::new())
        .await
        .expect("schema-first exchange without values");
    ctx.store
        .set_resolved_values(&empty, Vec::new())
        .await
        .unwrap();
    let error = ctx
        .store
        .update_schema(&empty, &daemon, &[], &[], &Tags::new())
        .await
        .expect_err("an explicit empty submission must validate stored required variables");
    assert!(matches!(error, StoreError::RequiredVariables(message) if message == "region"));

    let sha = vec![7; 32];
    ctx.store
        .put_file(1, &sha, b"archive".to_vec())
        .await
        .unwrap();
    assert_eq!(
        ctx.store.get_file(1, &sha).await.unwrap(),
        Some(b"archive".to_vec())
    );
    assert!(
        ctx.store
            .put_file(2, &sha, b"other".to_vec())
            .await
            .is_err()
    );
    ctx.finish().await;
}

#[tokio::test]
async fn postgres_cancel_notification_and_reaper_are_terminal() {
    let Some(ctx) = PgContext::start("pgreaper").await else {
        return;
    };
    let d1 = register(&ctx.store, ctx.organization_id, "reaper1", Tags::new()).await;
    let d2 = register(&ctx.store, ctx.organization_id, "reaper2", Tags::new()).await;
    let canceled = ctx
        .store
        .enqueue_job(ctx.job(Initiator::Human, Tags::new()))
        .await
        .unwrap();
    ctx.store
        .claim_job(&ctx.claim(&d1, Tags::new()))
        .await
        .unwrap()
        .expect("claim cancel job");
    let mut watch = ctx.store.watch_canceled(&canceled);
    ctx.store.cancel_job(&canceled).await.unwrap();
    tokio::time::timeout(Duration::from_secs(5), watch.changed())
        .await
        .expect("cancel NOTIFY")
        .unwrap();
    assert!(*watch.borrow_and_update());
    let mut late = ctx.store.watch_canceled(&canceled);
    tokio::time::timeout(Duration::from_secs(5), late.changed())
        .await
        .expect("late cancel reader")
        .unwrap();
    assert!(*late.borrow_and_update());
    ctx.store
        .complete_job(
            &pb::CompletedJob {
                job_id: canceled.clone(),
                r#type: None,
            },
            &d1,
        )
        .await
        .unwrap();
    assert_eq!(
        ctx.store.job(&canceled).await.unwrap().status,
        JobStatus::Canceled
    );

    let expired = ctx
        .store
        .enqueue_job(ctx.job(Initiator::Human, Tags::new()))
        .await
        .unwrap();
    let mut claim = ctx.claim(&d1, Tags::new());
    claim.lease_ttl = TimeDelta::milliseconds(5);
    ctx.store
        .claim_job(&claim)
        .await
        .unwrap()
        .expect("claim expiring job");
    ctx.store
        .set_daemon_status(&d1, DaemonStatus::Offline)
        .await
        .unwrap();
    let failed = ctx
        .store
        .reap_expired_leases(Utc::now() + TimeDelta::seconds(10))
        .await
        .unwrap();
    assert_eq!(failed, vec![expired.clone()]);
    let job = ctx.store.job(&expired).await.unwrap();
    assert_eq!(job.status, JobStatus::Failed);
    assert!(
        job.terminal_error
            .as_deref()
            .is_some_and(|error| error.contains("died"))
    );
    assert!(
        ctx.store
            .claim_job(&ctx.claim(&d2, Tags::new()))
            .await
            .unwrap()
            .is_none(),
        "the reaper never requeues expired work"
    );

    ctx.store
        .mark_stale_daemons_offline(Utc::now() + TimeDelta::seconds(120), TimeDelta::seconds(90))
        .await
        .unwrap();
    assert_eq!(
        ctx.store.daemon_status(&d2).await.unwrap(),
        DaemonStatus::Offline
    );
    ctx.finish().await;
}

#[tokio::test]
async fn postgres_cancel_watch_recognizes_cancel_after_idle_timeout() {
    let Some(ctx) = PgContext::start("pgcancelpoll").await else {
        return;
    };
    let daemon = register(&ctx.store, ctx.organization_id, "cancel-poll", Tags::new()).await;
    let job_id = ctx
        .store
        .enqueue_job(ctx.job(Initiator::Human, Tags::new()))
        .await
        .unwrap();
    ctx.store
        .claim_job(&ctx.claim(&daemon, Tags::new()))
        .await
        .unwrap()
        .expect("claim");
    let mut watch = ctx.store.watch_canceled(&job_id);

    // Let the initial database poll finish before virtual time expires the
    // notification wait, so cancellation cannot pass by winning that race.
    tokio::time::sleep(Duration::from_millis(100)).await;
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(31)).await;
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    tokio::time::resume();
    ctx.store.cancel_job(&job_id).await.unwrap();
    tokio::time::timeout(Duration::from_secs(5), watch.changed())
        .await
        .expect("cancel after idle poll timeout")
        .unwrap();
    assert!(*watch.borrow_and_update());
    ctx.finish().await;
}

/// Regression guard for the golden-path enqueue shapes written by
/// `libredev-server`: both the template-version import and workspace-build
/// lanes post jobs with an empty tag set (`'{}'::jsonb`). jsonb containment
/// makes such jobs claimable by every daemon in the organization, so the
/// server-shaped queue is drainable by a scope-tagged daemon.
#[tokio::test]
async fn postgres_server_shaped_empty_tag_jobs_are_claimable() {
    let Some(ctx) = PgContext::start("pgemptytags").await else {
        return;
    };

    // The claim predicate is `jobs.tags <@ daemon.tags`. Postgres containment
    // requires every left-side key/value pair to appear on the right, so the
    // empty object is contained by everything and nothing non-empty is
    // contained by the empty object.
    for (left, right, expected) in [
        (json!({}), json!({"scope": "organization"}), true),
        (json!({}), json!({}), true),
        (json!({"scope": "organization"}), json!({}), false),
        (
            json!({"region": "eu"}),
            json!({"scope": "organization"}),
            false,
        ),
    ] {
        let contained: bool = sqlx::query_scalar("SELECT $1::jsonb <@ $2::jsonb")
            .bind(&left)
            .bind(&right)
            .fetch_one(&ctx.pool)
            .await
            .unwrap();
        assert_eq!(contained, expected, "containment of `{left}` in `{right}`");
    }

    let org_daemon = register(
        &ctx.store,
        ctx.organization_id,
        "orgd",
        tags(&[("scope", "organization")]),
    )
    .await;
    let eu_daemon = register(
        &ctx.store,
        ctx.organization_id,
        "eud",
        tags(&[("region", "eu")]),
    )
    .await;

    // Mirrors the `libredev-server` templates import lane: the INSERT hardcodes
    // `'{}'::jsonb` tags and a prost `TemplateImportJob` payload.
    let import_id = Uuid::now_v7();
    let import_payload = pb::TemplateImportJob {
        metadata: Some(pb::Metadata {
            template_id: "tpl-1".into(),
            template_version_id: "tv-1".into(),
            ..Default::default()
        }),
        user_variable_values: vec![pb::VariableValue {
            name: "region".into(),
            value: "eu".into(),
            sensitive: false,
        }],
    }
    .encode_to_vec();
    sqlx::query(
        "INSERT INTO provisioner_jobs (
             id, organization_id, initiator_id, initiator_kind, initiator_name,
             job_type, provisioner, tags, input, template_source_archive, payload
         ) VALUES ($1, $2, $3, 'human', 'alice', 'template_version_import',
                   'terraform'::provisioner_type, '{}'::jsonb, '{}'::jsonb,
                   'template-tar', $4)",
    )
    .bind(import_id)
    .bind(ctx.organization_id)
    .bind(ctx.initiator_id)
    .bind(import_payload)
    .execute(&ctx.pool)
    .await
    .unwrap();

    // Mirrors the `libredev-server` builds lane: tags arrive as a bound jsonb
    // parameter (the server passes an empty object) with a prost
    // `WorkspaceBuildJob` payload.
    let build_id = Uuid::now_v7();
    let build_payload = pb::WorkspaceBuildJob {
        workspace_build_id: "build-1".into(),
        workspace_name: "dev".into(),
        transition: pb::WorkspaceTransition::Start as i32,
        metadata: Some(pb::Metadata::default()),
        ..Default::default()
    }
    .encode_to_vec();
    let unfiltered: serde_json::Value = json!({});
    sqlx::query(
        "INSERT INTO provisioner_jobs (
             id, organization_id, initiator_id, initiator_kind, initiator_name,
             job_type, provisioner, tags, input, template_source_archive, payload
         ) VALUES ($1, $2, $3, 'automation', 'automation',
                   'workspace_build'::provisioner_job_type,
                   'terraform'::provisioner_type, $4, '{}'::jsonb, '', $5)",
    )
    .bind(build_id)
    .bind(ctx.organization_id)
    .bind(ctx.initiator_id)
    .bind(&unfiltered)
    .bind(&build_payload)
    .execute(&ctx.pool)
    .await
    .unwrap();

    // Control: a tagged job the organization-scoped daemon must never see,
    // claimable only by the daemon that carries the same tag.
    let tagged_id = Uuid::now_v7();
    let tagged_tags = json!({"region": "eu"});
    sqlx::query(
        "INSERT INTO provisioner_jobs (
             id, organization_id, initiator_id, initiator_kind, initiator_name,
             job_type, provisioner, tags, input, template_source_archive, payload
         ) VALUES ($1, $2, $3, 'human', 'alice',
                   'workspace_build'::provisioner_job_type,
                   'terraform'::provisioner_type, $4, '{}'::jsonb, '', $5)",
    )
    .bind(tagged_id)
    .bind(ctx.organization_id)
    .bind(ctx.initiator_id)
    .bind(&tagged_tags)
    .bind(&build_payload)
    .execute(&ctx.pool)
    .await
    .unwrap();

    // A daemon whose handshake tags are exactly the organization scope
    // drains both empty-tag jobs, human work first.
    let org_claim = ctx.claim(&org_daemon, tags(&[("scope", "organization")]));
    let first = ctx
        .store
        .claim_job(&org_claim)
        .await
        .unwrap()
        .expect("empty-tag template import is claimable by a scope-tagged daemon");
    assert_eq!(first.job_id, import_id.to_string());
    assert_eq!(first.kind, JobKind::TemplateImport);
    assert_eq!(first.user_name, "alice");
    assert_eq!(first.template_source_archive, b"template-tar");
    let decoded = pb::TemplateImportJob::decode(first.payload.as_slice()).expect("import payload");
    assert_eq!(
        decoded.metadata.as_ref().expect("metadata").template_id,
        "tpl-1"
    );
    assert_eq!(decoded.user_variable_values[0].value, "eu");
    ctx.store
        .complete_job(
            &pb::CompletedJob {
                job_id: first.job_id.clone(),
                r#type: Some(pb::completed_job::Type::TemplateImport(
                    pb::CompletedTemplateImport {
                        plan: b"import-plan".to_vec(),
                        ..Default::default()
                    },
                )),
            },
            &org_daemon,
        )
        .await
        .unwrap();

    let second = ctx
        .store
        .claim_job(&org_claim)
        .await
        .unwrap()
        .expect("empty-tag workspace build is claimable by the same daemon");
    assert_eq!(second.job_id, build_id.to_string());
    assert_eq!(second.kind, JobKind::WorkspaceBuild);
    let decoded = pb::WorkspaceBuildJob::decode(second.payload.as_slice()).expect("build payload");
    assert_eq!(decoded.workspace_build_id, "build-1");
    assert_eq!(decoded.transition, pb::WorkspaceTransition::Start as i32);

    // A failed apply terminalizes with the partial state attached (spec 06
    // `FailedJob`), the exact payload the build projector consumes.
    ctx.store
        .fail_job(
            &pb::FailedJob {
                job_id: build_id.to_string(),
                error: "apply exploded".into(),
                error_code: String::new(),
                r#type: Some(pb::failed_job::Type::WorkspaceBuild(
                    pb::FailedWorkspaceBuild {
                        state: b"partial-tfstate".to_vec(),
                        timings: Vec::new(),
                    },
                )),
            },
            &org_daemon,
        )
        .await
        .unwrap();
    assert_eq!(
        ctx.store.job(&build_id.to_string()).await.unwrap().status,
        JobStatus::Failed
    );

    assert!(
        ctx.store.claim_job(&org_claim).await.unwrap().is_none(),
        "the tagged control job must stay invisible to the scope-only daemon"
    );
    let control = ctx
        .store
        .claim_job(&ctx.claim(&eu_daemon, tags(&[("region", "eu")])))
        .await
        .unwrap()
        .expect("matching daemon claims the tagged job");
    assert_eq!(control.job_id, tagged_id.to_string());

    ctx.finish().await;
}

/// The server enqueues outside this crate and wakes daemons with
/// `pg_notify('provisioner_job_posted', ...)`. A raw INSERT plus that NOTIFY
/// must wake the store's LISTEN subscription and let two concurrently
/// claiming daemons each take at most one job (`FOR UPDATE SKIP LOCKED`).
#[tokio::test]
async fn postgres_job_posted_notification_wakes_concurrent_claims() {
    let Some(ctx) = PgContext::start("pgwake").await else {
        return;
    };
    let daemon_tags = tags(&[("scope", "organization")]);
    let d1 = register(
        &ctx.store,
        ctx.organization_id,
        "wake1",
        daemon_tags.clone(),
    )
    .await;
    let d2 = register(
        &ctx.store,
        ctx.organization_id,
        "wake2",
        daemon_tags.clone(),
    )
    .await;
    let mut wake1 = ctx.store.subscribe_wake();
    let mut wake2 = ctx.store.subscribe_wake();

    let job_id = Uuid::now_v7();
    let payload = pb::WorkspaceBuildJob {
        workspace_build_id: "wake-build".into(),
        workspace_name: "dev".into(),
        transition: pb::WorkspaceTransition::Start as i32,
        metadata: Some(pb::Metadata::default()),
        ..Default::default()
    }
    .encode_to_vec();
    let job_tags = json!({});
    sqlx::query(
        "INSERT INTO provisioner_jobs (
             id, organization_id, initiator_id, initiator_kind, initiator_name,
             job_type, provisioner, tags, input, template_source_archive, payload
         ) VALUES ($1, $2, $3, 'automation', 'automation',
                   'workspace_build'::provisioner_job_type,
                   'terraform'::provisioner_type, $4, '{}'::jsonb, '', $5)",
    )
    .bind(job_id)
    .bind(ctx.organization_id)
    .bind(ctx.initiator_id)
    .bind(&job_tags)
    .bind(&payload)
    .execute(&ctx.pool)
    .await
    .unwrap();
    sqlx::query("SELECT pg_notify($1, $2)")
        .bind("provisioner_job_posted")
        .bind(
            json!({
                "job_id": job_id,
                "organization_id": ctx.organization_id,
                "provisioner": "terraform",
                "tags": {},
            })
            .to_string(),
        )
        .execute(&ctx.pool)
        .await
        .unwrap();

    // Both subscribers wake from the notification alone; no claim attempt
    // happens before this point.
    tokio::time::timeout(Duration::from_secs(5), wake1.recv())
        .await
        .expect("wake from pg_notify")
        .expect("wake channel open");
    tokio::time::timeout(Duration::from_secs(5), wake2.recv())
        .await
        .expect("broadcast fans out to every subscriber")
        .expect("wake channel open");

    let claim1 = ctx.claim(&d1, daemon_tags.clone());
    let claim2 = ctx.claim(&d2, daemon_tags.clone());
    let (result1, result2) =
        tokio::join!(ctx.store.claim_job(&claim1), ctx.store.claim_job(&claim2));
    let claimed1 = result1.unwrap();
    let claimed2 = result2.unwrap();
    assert_eq!(
        u8::from(claimed1.is_some()) + u8::from(claimed2.is_some()),
        1,
        "exactly one daemon wins the notified job"
    );
    let winner = claimed1.or(claimed2).expect("winner");
    assert_eq!(winner.job_id, job_id.to_string());
    assert_eq!(
        ctx.store
            .claim_job(&ctx.claim(&d1, daemon_tags))
            .await
            .unwrap()
            .map(|job| job.job_id),
        None,
        "the claimed job is active and never delivered twice"
    );

    ctx.finish().await;
}

/// The build projector in `libredev-server` consumes terminal state through
/// `SELECT job_type, completed_at, error, terminal_payload`. Whatever the
/// store writes must decode there, including partial apply state that
/// survives a failed workspace build.
#[tokio::test]
async fn postgres_terminal_payload_matches_the_projector_query() {
    let Some(ctx) = PgContext::start("pgterminal").await else {
        return;
    };
    let daemon = register(&ctx.store, ctx.organization_id, "term", Tags::new()).await;

    let mut enqueue = ctx.job(Initiator::Human, Tags::new());
    enqueue.kind = JobKind::WorkspaceBuild;
    enqueue.payload = pb::WorkspaceBuildJob {
        workspace_build_id: "b-1".into(),
        workspace_name: "dev".into(),
        transition: pb::WorkspaceTransition::Start as i32,
        metadata: Some(pb::Metadata::default()),
        ..Default::default()
    }
    .encode_to_vec();

    let succeeded = ctx.store.enqueue_job(enqueue.clone()).await.unwrap();
    ctx.store
        .claim_job(&ctx.claim(&daemon, Tags::new()))
        .await
        .unwrap()
        .expect("claim build");
    let completed = pb::CompletedJob {
        job_id: succeeded.clone(),
        r#type: Some(pb::completed_job::Type::WorkspaceBuild(
            pb::CompletedWorkspaceBuild {
                state: b"tfstate".to_vec(),
                resources: vec![pb::Resource {
                    id: "r-1".into(),
                    name: "libredev_workspace.dev".into(),
                    r#type: "libredev_workspace".into(),
                    ..Default::default()
                }],
                timings: vec![pb::Timing {
                    stage: "apply".into(),
                    duration_ms: 42,
                    ..Default::default()
                }],
                ..Default::default()
            },
        )),
    };
    ctx.store.complete_job(&completed, &daemon).await.unwrap();

    let read_terminal = |id: String| {
        let pool = ctx.pool.clone();
        async move {
            sqlx::query_as::<_, (String, Option<DateTime<Utc>>, String, Vec<u8>)>(
                "SELECT job_type::text AS job_type, completed_at, error, terminal_payload \
                 FROM provisioner_jobs WHERE id = $1",
            )
            .bind(Uuid::parse_str(&id).unwrap())
            .fetch_one(&pool)
            .await
            .unwrap()
        }
    };

    let (job_type, completed_at, error, terminal_payload) = read_terminal(succeeded.clone()).await;
    assert_eq!(job_type, "workspace_build");
    assert!(completed_at.is_some(), "success is terminal");
    assert_eq!(error, "");
    assert_eq!(
        pb::CompletedJob::decode(terminal_payload.as_slice()).expect("CompletedJob decodes"),
        completed
    );

    let failed = ctx.store.enqueue_job(enqueue).await.unwrap();
    ctx.store
        .claim_job(&ctx.claim(&daemon, Tags::new()))
        .await
        .unwrap()
        .expect("claim failing build");
    let failed_payload = pb::FailedJob {
        job_id: failed.clone(),
        error: "apply exploded".into(),
        error_code: String::new(),
        r#type: Some(pb::failed_job::Type::WorkspaceBuild(
            pb::FailedWorkspaceBuild {
                state: b"partial-tfstate".to_vec(),
                timings: Vec::new(),
            },
        )),
    };
    ctx.store.fail_job(&failed_payload, &daemon).await.unwrap();

    let (job_type, completed_at, error, terminal_payload) = read_terminal(failed.clone()).await;
    assert_eq!(job_type, "workspace_build");
    assert!(completed_at.is_some(), "failure is terminal");
    assert_eq!(error, "apply exploded");
    assert_eq!(
        pb::FailedJob::decode(terminal_payload.as_slice()).expect("FailedJob decodes"),
        failed_payload
    );
    let view = ctx.store.job(&failed).await.unwrap();
    match pb::FailedJob::decode(view.terminal_payload.as_slice())
        .expect("FailedJob decodes")
        .r#type
    {
        Some(pb::failed_job::Type::WorkspaceBuild(build)) => {
            assert_eq!(
                build.state, b"partial-tfstate",
                "partial state survives failure"
            );
        }
        other => panic!("expected workspace build failure payload, got {other:?}"),
    }

    ctx.finish().await;
}

/// The daemon's successful template import projects preset declarations into
/// `template_presets`/`template_preset_parameters`: single-default
/// enforcement (first in name order wins), expiration parsing, pool pinning,
/// stale-row replacement, sensitive parameter values, and cross-version
/// isolation.
#[tokio::test]
async fn postgres_template_import_projects_presets() {
    let Some(ctx) = PgContext::start("pgpresets").await else {
        return;
    };
    let daemon = register(
        &ctx.store,
        ctx.organization_id,
        "presetd",
        tags(&[("scope", "organization")]),
    )
    .await;

    let version_id = Uuid::now_v7();
    let other_version_id = Uuid::now_v7();
    let import_id = Uuid::now_v7();
    let import_payload = pb::TemplateImportJob {
        metadata: Some(pb::Metadata {
            template_id: "tpl-1".into(),
            template_version_id: version_id.to_string(),
            ..Default::default()
        }),
        ..Default::default()
    }
    .encode_to_vec();
    sqlx::query(
        "INSERT INTO provisioner_jobs (
             id, organization_id, initiator_id, initiator_kind, initiator_name,
             job_type, provisioner, tags, input, template_source_archive, payload
         ) VALUES ($1, $2, $3, 'human', 'alice', 'template_version_import',
                   'terraform'::provisioner_type, '{}'::jsonb, '{}'::jsonb,
                   'template-tar', $4)",
    )
    .bind(import_id)
    .bind(ctx.organization_id)
    .bind(ctx.initiator_id)
    .bind(import_payload)
    .execute(&ctx.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO template_versions
             (id, template_id, organization_id, name, created_by, import_job_id)
         VALUES ($1, $1, $2, 'v1', $3, $4)",
    )
    .bind(version_id)
    .bind(ctx.organization_id)
    .bind(ctx.initiator_id)
    .bind(import_id)
    .execute(&ctx.pool)
    .await
    .unwrap();
    // A sibling version with its own preset: the projection is keyed strictly
    // by this job's version and must not touch anyone else's rows.
    sqlx::query(
        "INSERT INTO template_versions
             (id, template_id, organization_id, name, created_by, import_job_id)
         VALUES ($1, $1, $2, 'other', $3, $1)",
    )
    .bind(other_version_id)
    .bind(ctx.organization_id)
    .bind(ctx.initiator_id)
    .execute(&ctx.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO template_presets (id, template_version_id, name) VALUES ($1, $2, 'untouched')",
    )
    .bind(Uuid::now_v7())
    .bind(other_version_id)
    .execute(&ctx.pool)
    .await
    .unwrap();
    // A stale row on the importing version: delete-then-insert must replace it.
    sqlx::query(
        "INSERT INTO template_presets (id, template_version_id, name) VALUES ($1, $2, 'stale')",
    )
    .bind(Uuid::now_v7())
    .bind(version_id)
    .execute(&ctx.pool)
    .await
    .unwrap();

    let claim = ctx.claim(&daemon, tags(&[("scope", "organization")]));
    let acquired = ctx
        .store
        .claim_job(&claim)
        .await
        .unwrap()
        .expect("the import job claims");
    ctx.store
        .complete_job(
            &pb::CompletedJob {
                job_id: acquired.job_id.clone(),
                r#type: Some(pb::completed_job::Type::TemplateImport(
                    pb::CompletedTemplateImport {
                        plan: b"import-plan".to_vec(),
                        presets: vec![
                            pb::Preset {
                                name: "dev".into(),
                                parameters: vec![pb::VariableValue {
                                    name: "image".into(),
                                    value: "ubuntu:24.04".into(),
                                    sensitive: false,
                                }],
                                description: "Two cores".into(),
                                icon: "/i/dev.svg".into(),
                                default: true,
                                desired_instances: 2,
                                prebuild_expiration_policy: "30m".into(),
                                prebuild_scheduling: "@daily".into(),
                            },
                            pb::Preset {
                                // Duplicate default; sorts after "dev", so the
                                // projection demotes it instead of failing.
                                name: "prod".into(),
                                parameters: vec![pb::VariableValue {
                                    name: "secret".into(),
                                    value: "hunter2".into(),
                                    sensitive: true,
                                }],
                                default: true,
                                prebuild_expiration_policy: "never".into(),
                                ..Default::default()
                            },
                        ],
                        ..Default::default()
                    },
                )),
            },
            &daemon,
        )
        .await
        .unwrap();

    let rows: Vec<(String, String, bool, Option<i32>, i64, String)> = sqlx::query_as(
        "SELECT name, description, is_default, desired_instances,
                invalidate_after_ms, schedule_cron
         FROM template_presets WHERE template_version_id = $1 ORDER BY name",
    )
    .bind(version_id)
    .fetch_all(&ctx.pool)
    .await
    .unwrap();
    assert_eq!(
        rows,
        vec![
            (
                "dev".to_owned(),
                "Two cores".to_owned(),
                true,
                Some(2),
                1_800_000,
                "@daily".to_owned()
            ),
            (
                "prod".to_owned(),
                String::new(),
                false,
                None,
                0,
                String::new()
            ),
        ],
        "presets project with metadata, demoted duplicate default, parsed expiry"
    );

    let params: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT p.name, pp.name, pp.value
         FROM template_presets p
         JOIN template_preset_parameters pp ON pp.preset_id = p.id
         WHERE p.template_version_id = $1 ORDER BY p.name, pp.name",
    )
    .bind(version_id)
    .fetch_all(&ctx.pool)
    .await
    .unwrap();
    assert_eq!(
        params,
        vec![
            (
                "dev".to_owned(),
                "image".to_owned(),
                "ubuntu:24.04".to_owned()
            ),
            ("prod".to_owned(), "secret".to_owned(), "hunter2".to_owned()),
        ],
        "parameter pins land beside their preset"
    );

    let stale: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM template_presets
         WHERE template_version_id = $1 AND name = 'stale'",
    )
    .bind(version_id)
    .fetch_one(&ctx.pool)
    .await
    .unwrap();
    assert_eq!(stale, 0, "the stale row must be replaced");
    let other: Vec<String> =
        sqlx::query_scalar("SELECT name FROM template_presets WHERE template_version_id = $1")
            .bind(other_version_id)
            .fetch_all(&ctx.pool)
            .await
            .unwrap();
    assert_eq!(other, vec!["untouched".to_owned()], "siblings stay intact");

    ctx.finish().await;
}

/// A terminal payload carrying an unparsable expiration policy fails the
/// projection inside the same transaction: nothing is projected and the job
/// stays claimable-running rather than being terminalized with bad metadata.
#[tokio::test]
async fn postgres_preset_projection_rejects_invalid_expiration_atomically() {
    let Some(ctx) = PgContext::start("pgpresetbad").await else {
        return;
    };
    let daemon = register(
        &ctx.store,
        ctx.organization_id,
        "badpresetd",
        tags(&[("scope", "organization")]),
    )
    .await;
    let version_id = Uuid::now_v7();
    let import_id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO provisioner_jobs (
             id, organization_id, initiator_id, initiator_kind, initiator_name,
             job_type, provisioner, tags, input, template_source_archive, payload
         ) VALUES ($1, $2, $3, 'human', 'alice', 'template_version_import',
                   'terraform'::provisioner_type, '{}'::jsonb, '{}'::jsonb,
                   'template-tar', $4)",
    )
    .bind(import_id)
    .bind(ctx.organization_id)
    .bind(ctx.initiator_id)
    .bind(pb::TemplateImportJob::default().encode_to_vec())
    .execute(&ctx.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO template_versions
             (id, template_id, organization_id, name, created_by, import_job_id)
         VALUES ($1, $1, $2, 'v1', $3, $4)",
    )
    .bind(version_id)
    .bind(ctx.organization_id)
    .bind(ctx.initiator_id)
    .bind(import_id)
    .execute(&ctx.pool)
    .await
    .unwrap();

    let claim = ctx.claim(&daemon, tags(&[("scope", "organization")]));
    let acquired = ctx.store.claim_job(&claim).await.unwrap().expect("claims");
    let error = ctx
        .store
        .complete_job(
            &pb::CompletedJob {
                job_id: acquired.job_id.clone(),
                r#type: Some(pb::completed_job::Type::TemplateImport(
                    pb::CompletedTemplateImport {
                        presets: vec![pb::Preset {
                            name: "bad".into(),
                            prebuild_expiration_policy: "1w".into(),
                            ..Default::default()
                        }],
                        ..Default::default()
                    },
                )),
            },
            &daemon,
        )
        .await
        .expect_err("an unparsable policy must reject the completion");
    assert!(
        error
            .to_string()
            .contains("invalid prebuild expiration policy"),
        "unexpected error: {error}"
    );
    let projected: i64 =
        sqlx::query_scalar("SELECT count(*) FROM template_presets WHERE template_version_id = $1")
            .bind(version_id)
            .fetch_one(&ctx.pool)
            .await
            .unwrap();
    assert_eq!(projected, 0, "the failed projection must roll back");
    assert_eq!(
        ctx.store.job(&acquired.job_id).await.unwrap().status,
        JobStatus::Running,
        "the job is not terminalized by a rejected projection"
    );
    ctx.finish().await;
}

fn timeouts(hung: i64, pending: i64, batch: i64) -> JobTimeouts {
    JobTimeouts {
        hung_after: TimeDelta::seconds(hung),
        pending_after: TimeDelta::seconds(pending),
        batch_limit: batch,
    }
}

/// Move a queued job's created/updated clocks into the past: the detector
/// takes `now` as a parameter, so tests age rows instead of sleeping.
async fn age_queued_job(ctx: &PgContext, job_id: &str, age: TimeDelta) {
    sqlx::query(
        "UPDATE provisioner_jobs
         SET created_at = now() - $2, updated_at = now() - $2
         WHERE id = $1",
    )
    .bind(Uuid::parse_str(job_id).expect("job id"))
    .bind(age)
    .execute(&ctx.pool)
    .await
    .expect("age job");
}

#[tokio::test]
async fn postgres_timeout_detector_fails_online_but_hung_worker() {
    let Some(ctx) = PgContext::start("pghung").await else {
        return;
    };
    let d1 = register(&ctx.store, ctx.organization_id, "d1", Tags::new()).await;
    let job_id = ctx
        .store
        .enqueue_job(ctx.job(Initiator::Human, Tags::new()))
        .await
        .unwrap();
    // 5s lease so the hung threshold passes while the daemon row is still
    // online: exactly the gap the crash reaper cannot see.
    let mut claim = ctx.claim(&d1, Tags::new());
    claim.lease_ttl = TimeDelta::seconds(5);
    ctx.store
        .claim_job(&claim)
        .await
        .unwrap()
        .expect("claims hung job");

    let t = Utc::now();
    // Well inside the hung window: the job keeps running.
    assert!(
        ctx.store
            .reap_timed_out_jobs(t + TimeDelta::seconds(20), &timeouts(30, 0, 64))
            .await
            .unwrap()
            .is_empty()
    );
    // Past the window with no renewal: failed online-stuck.
    let failures = ctx
        .store
        .reap_timed_out_jobs(t + TimeDelta::seconds(31), &timeouts(30, 0, 64))
        .await
        .unwrap();
    assert_eq!(failures.len(), 1);
    assert_eq!(failures[0].job_id, job_id);
    assert_eq!(failures[0].reason, TimeoutReason::HungWorker);
    assert_eq!(
        failures[0].error,
        "provisioner daemon d1 made no progress on this job for 30s; \
         failing on hung-job timeout"
    );
    let job = ctx.store.job(&job_id).await.unwrap();
    assert_eq!(job.status, JobStatus::Failed);
    assert_eq!(job.terminal_error.as_deref(), Some(failures[0].error.as_str()));
    // Terminal ERROR line in the job's log stream (projection source).
    let errors: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM provisioner_job_logs WHERE job_id = $1 AND level = 'error'",
    )
    .bind(Uuid::parse_str(&job_id).expect("job id"))
    .fetch_one(&ctx.pool)
    .await
    .unwrap();
    assert_eq!(errors, 1, "terminal ERROR line written");
    // FAIL, never requeue.
    let d2 = register(&ctx.store, ctx.organization_id, "d2", Tags::new()).await;
    assert!(
        ctx.store
            .claim_job(&ctx.claim(&d2, Tags::new()))
            .await
            .unwrap()
            .is_none()
    );
    ctx.finish().await;
}

#[tokio::test]
async fn postgres_timeout_detector_respects_live_leases() {
    let Some(ctx) = PgContext::start("pglive").await else {
        return;
    };
    let d1 = register(&ctx.store, ctx.organization_id, "d1", Tags::new()).await;
    let job_id = ctx
        .store
        .enqueue_job(ctx.job(Initiator::Human, Tags::new()))
        .await
        .unwrap();
    ctx.store
        .claim_job(&ctx.claim(&d1, Tags::new()))
        .await
        .unwrap()
        .expect("claims live job");
    // A lease renewal long in the future with an old progress stamp: the
    // renewal clock would pass the threshold, but a live lease is live
    // daemon progress and must never be terminalized.
    sqlx::query(
        "UPDATE provisioner_jobs
         SET lease_expires_at = now() + interval '60 seconds',
             lease_ttl_ms = 150000,
             updated_at = now() - interval '90 seconds'
         WHERE id = $1",
    )
    .bind(Uuid::parse_str(&job_id).expect("job id"))
    .execute(&ctx.pool)
    .await
    .expect("age lease clock");
    assert!(
        ctx.store
            .reap_timed_out_jobs(Utc::now(), &timeouts(30, 0, 64))
            .await
            .unwrap()
            .is_empty()
    );
    // Once that lease actually expires, the stale progress fires.
    sqlx::query("UPDATE provisioner_jobs SET lease_expires_at = now() - interval '5 seconds' WHERE id = $1")
        .bind(Uuid::parse_str(&job_id).expect("job id"))
        .execute(&ctx.pool)
        .await
        .expect("expire lease");
    let failures = ctx
        .store
        .reap_timed_out_jobs(Utc::now(), &timeouts(30, 0, 64))
        .await
        .unwrap();
    assert_eq!(failures.len(), 1);
    assert_eq!(failures[0].job_id, job_id);
    assert_eq!(failures[0].reason, TimeoutReason::HungWorker);
    ctx.finish().await;
}

#[tokio::test]
async fn postgres_timeout_detector_fails_daemonless_pending_and_never_requeues() {
    let Some(ctx) = PgContext::start("pgpending").await else {
        return;
    };
    let job_id = ctx
        .store
        .enqueue_job(ctx.job(Initiator::Human, Tags::new()))
        .await
        .unwrap();
    // Young: still waiting even with nobody around.
    assert!(
        ctx.store
            .reap_timed_out_jobs(Utc::now(), &timeouts(0, 60, 64))
            .await
            .unwrap()
            .is_empty()
    );
    age_queued_job(&ctx, &job_id, TimeDelta::seconds(61)).await;
    let failures = ctx
        .store
        .reap_timed_out_jobs(Utc::now(), &timeouts(0, 60, 64))
        .await
        .unwrap();
    assert_eq!(failures.len(), 1);
    assert_eq!(failures[0].reason, TimeoutReason::DaemonlessPending);
    let job = ctx.store.job(&job_id).await.unwrap();
    assert_eq!(job.status, JobStatus::Failed);
    assert_eq!(
        job.terminal_error.as_deref(),
        Some(daemonless_pending_error())
    );
    // A daemon arriving afterwards cannot resurrect or re-run it.
    let d1 = register(&ctx.store, ctx.organization_id, "d1", Tags::new()).await;
    assert!(
        ctx.store
            .claim_job(&ctx.claim(&d1, Tags::new()))
            .await
            .unwrap()
            .is_none()
    );
    ctx.finish().await;
}

#[tokio::test]
async fn postgres_timeout_detector_keeps_queued_jobs_for_eligible_fleets() {
    let Some(ctx) = PgContext::start("pgfleet").await else {
        return;
    };
    // A tag-mismatched online daemon cannot claim the eu job, so it
    // cannot rescue it either: the queue is daemonless.
    register(
        &ctx.store,
        ctx.organization_id,
        "wrong-tags",
        tags(&[("region", "us")]),
    )
    .await;
    let eu = tags(&[("region", "eu")]);
    let doomed = ctx
        .store
        .enqueue_job(ctx.job(Initiator::Human, eu.clone()))
        .await
        .unwrap();
    age_queued_job(&ctx, &doomed, TimeDelta::seconds(61)).await;
    let failures = ctx
        .store
        .reap_timed_out_jobs(Utc::now(), &timeouts(0, 60, 64))
        .await
        .unwrap();
    assert_eq!(failures.len(), 1);
    assert_eq!(failures[0].job_id, doomed);
    // A covering daemon (tagset containment, right org and provisioner,
    // seen inside the window): a busy fleet queues, it does not lose
    // work — the job waits.
    let worker = register(
        &ctx.store,
        ctx.organization_id,
        "worker",
        tags(&[("region", "eu"), ("arch", "arm")]),
    )
    .await;
    let queued = ctx
        .store
        .enqueue_job(ctx.job(Initiator::Human, eu))
        .await
        .unwrap();
    age_queued_job(&ctx, &queued, TimeDelta::seconds(61)).await;
    assert!(
        ctx.store
            .reap_timed_out_jobs(Utc::now(), &timeouts(0, 60, 64))
            .await
            .unwrap()
            .is_empty()
    );
    // Stale contact stops rescuing: the queue is daemonless again.
    sqlx::query("UPDATE provisioners SET last_seen_at = now() - interval '300 seconds' WHERE id = $1")
        .bind(Uuid::parse_str(&worker).expect("daemon id"))
        .execute(&ctx.pool)
        .await
        .expect("stale daemon");
    let failures = ctx
        .store
        .reap_timed_out_jobs(Utc::now(), &timeouts(0, 60, 64))
        .await
        .unwrap();
    assert_eq!(failures.len(), 1);
    assert_eq!(failures[0].job_id, queued);
    ctx.finish().await;
}

#[tokio::test]
async fn postgres_timeout_detector_batch_limit_bounds_each_pass() {
    let Some(ctx) = PgContext::start("pgbatch").await else {
        return;
    };
    let mut ids = Vec::new();
    for _ in 0..3 {
        let id = ctx
            .store
            .enqueue_job(ctx.job(Initiator::Human, Tags::new()))
            .await
            .unwrap();
        age_queued_job(&ctx, &id, TimeDelta::seconds(61)).await;
        ids.push(id);
    }
    let first = ctx
        .store
        .reap_timed_out_jobs(Utc::now(), &timeouts(0, 60, 2))
        .await
        .unwrap();
    assert_eq!(first.len(), 2, "bounded pass");
    let second = ctx
        .store
        .reap_timed_out_jobs(Utc::now(), &timeouts(0, 60, 2))
        .await
        .unwrap();
    assert_eq!(second.len(), 1);
    assert!(
        ctx.store
            .reap_timed_out_jobs(Utc::now(), &timeouts(0, 60, 2))
            .await
            .unwrap()
            .is_empty()
    );
    let failed: Vec<String> = {
        let mut all = ids.clone();
        let mut done: Vec<String> = first
            .iter()
            .chain(second.iter())
            .map(|f| f.job_id.clone())
            .collect();
        all.sort();
        done.sort();
        done.retain(|id| all.contains(id));
        done
    };
    assert_eq!(failed.len(), 3, "every queued job eventually reaped");
    ctx.finish().await;
}

#[tokio::test]
async fn postgres_timeout_detector_skips_when_a_replica_holds_election() {
    let Some(ctx) = PgContext::start("pgelect").await else {
        return;
    };
    let job_id = ctx
        .store
        .enqueue_job(ctx.job(Initiator::Human, Tags::new()))
        .await
        .unwrap();
    age_queued_job(&ctx, &job_id, TimeDelta::seconds(61)).await;
    // A peer replica's election transaction holds the detector's section:
    // this replica must clean-skip without touching the queue.
    let guard = coord::acquire(&ctx.pool, LockSection::Leader(JobTimeouts::ELECTION_JOB))
        .await
        .expect("election probe")
        .expect("section is free");
    assert!(
        ctx.store
            .reap_timed_out_jobs(Utc::now(), &timeouts(0, 60, 64))
            .await
            .unwrap()
            .is_empty(),
        "the losing replica no-ops"
    );
    assert_eq!(
        ctx.store.job(&job_id).await.unwrap().status,
        JobStatus::Queued,
        "the winning replica's queue is untouched"
    );
    drop(guard);
    // Lock released with the peer transaction: the next pass works.
    let failures = ctx
        .store
        .reap_timed_out_jobs(Utc::now(), &timeouts(0, 60, 64))
        .await
        .unwrap();
    assert_eq!(failures.len(), 1);
    assert_eq!(failures[0].job_id, job_id);
    ctx.finish().await;
}
