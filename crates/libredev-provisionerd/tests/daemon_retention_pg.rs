//! Offline daemon-row retention on real Postgres: the bounded, HA-elected
//! reclamation pass (`DbStore::prune_offline_daemons`), the liveness-clock
//! rules (`COALESCE(last_seen_at, created_at)`), and the guarantee that
//! queue history outlives the row. Skips cleanly when no test Postgres is
//! available (same harness as `pg_store.rs`).

#![allow(clippy::pedantic)]

mod pg_support;

use chrono::{DateTime, TimeDelta, Utc};
use libredev_db::coord::{self, LockSection};
use libredev_proto::provisioner::v1 as pb;
use libredev_provisionerd::store::{
    DaemonRegistration, DaemonRetention, DaemonRetentionReport, DbStore, Initiator, StoreError,
};
use libredev_provisionerd::{DaemonStatus, Tags};
use pg_support::{PgContext, register, tags};
use uuid::Uuid;

fn retention(window_days: i64, batch: i64) -> DaemonRetention {
    DaemonRetention {
        window: TimeDelta::days(window_days),
        batch_limit: batch,
    }
}

async fn age_offline(ctx: &PgContext, id: &str, age: TimeDelta) {
    sqlx::query(
        "UPDATE provisioners SET status = 'offline', last_seen_at = now() - $2 WHERE id = $1",
    )
    .bind(Uuid::parse_str(id).expect("daemon id"))
    .bind(age)
    .execute(&ctx.pool)
    .await
    .expect("age daemon row");
}

async fn daemon_status(ctx: &PgContext, id: &str) -> Option<String> {
    sqlx::query_scalar::<_, String>("SELECT status FROM provisioners WHERE id = $1")
        .bind(Uuid::parse_str(id).expect("daemon id"))
        .fetch_optional(&ctx.pool)
        .await
        .expect("read daemon status")
}

async fn daemon_names(ctx: &PgContext) -> Vec<String> {
    sqlx::query_scalar::<_, String>("SELECT name FROM provisioners ORDER BY name")
        .fetch_all(&ctx.pool)
        .await
        .expect("list daemon names")
}

async fn register_with_key(ctx: &PgContext, name: &str, key_id: &str) -> String {
    ctx.store
        .register_daemon(&DaemonRegistration {
            organization_id: ctx.organization_id.to_string(),
            key_id: key_id.into(),
            name: name.into(),
            provisioners: vec!["terraform".into()],
            tags: Tags::new(),
            api_version: "1.0".into(),
            build_version: "test".into(),
        })
        .await
        .expect("register daemon")
        .id
}

#[tokio::test]
async fn postgres_retention_reclaims_aged_offline_rows_and_spares_the_rest() {
    let Some(ctx) = PgContext::start("pgretain").await else {
        return;
    };
    let ancient = register(&ctx.store, ctx.organization_id, "ancient", tags(&[])).await;
    let recent = register(&ctx.store, ctx.organization_id, "recent", tags(&[])).await;
    let online = register(&ctx.store, ctx.organization_id, "online", tags(&[])).await;
    let busy = register(&ctx.store, ctx.organization_id, "busy", tags(&[])).await;
    age_offline(&ctx, &ancient, TimeDelta::days(30)).await;
    age_offline(&ctx, &recent, TimeDelta::days(1)).await;
    age_offline(&ctx, &busy, TimeDelta::days(30)).await;
    // The busy row owns an incomplete job even though it reads offline.
    let job_id = ctx
        .store
        .enqueue_job(ctx.job(Initiator::Human, tags(&[])))
        .await
        .unwrap();
    let claim = ctx
        .store
        .claim_job(&ctx.claim(&busy, tags(&[])))
        .await
        .unwrap()
        .expect("busy daemon claims");
    assert_eq!(claim.job_id, job_id);

    let report = ctx
        .store
        .prune_offline_daemons(Utc::now(), &retention(7, 16))
        .await
        .unwrap();
    assert_eq!(report.scanned, 1);
    assert_eq!(report.purged, 1);
    let names = daemon_names(&ctx).await;
    assert!(!names.contains(&"ancient".to_string()));
    for kept in ["busy", "online", "recent"] {
        assert!(names.contains(&kept.to_string()), "{kept} must survive");
    }
    assert_eq!(
        daemon_status(&ctx, &recent).await.as_deref(),
        Some("offline"),
        "the pass never mutates surviving rows"
    );

    // Terminalizing the job releases the row: the next pass reclaims it.
    ctx.store
        .fail_job(
            &pb::FailedJob {
                job_id: job_id.clone(),
                ..Default::default()
            },
            &busy,
        )
        .await
        .unwrap();
    let report = ctx
        .store
        .prune_offline_daemons(Utc::now(), &retention(7, 16))
        .await
        .unwrap();
    assert_eq!(report.purged, 1);
    assert_eq!(daemon_status(&ctx, &busy).await, None);
    ctx.finish().await;
}

#[tokio::test]
async fn postgres_retention_ages_null_clock_rows_on_created_at_and_reclaims_never_connected() {
    let Some(ctx) = PgContext::start("pgretainnull").await else {
        return;
    };
    // A legacy row that never connected: NULL last_seen_at, registration
    // time is the only clock. The staleness sweep must age it offline
    // (the pre-fix `last_seen_at <= $1` predicate never caught NULL) and
    // the retention pass must reclaim it on the created_at fallback.
    let never = register(&ctx.store, ctx.organization_id, "never", tags(&[])).await;
    sqlx::query(
        "UPDATE provisioners SET last_seen_at = NULL, created_at = now() - interval '30 days' WHERE id = $1",
    )
    .bind(Uuid::parse_str(&never).expect("daemon id"))
    .execute(&ctx.pool)
    .await
    .expect("age never-connected row");
    ctx.store
        .mark_stale_daemons_offline(Utc::now(), TimeDelta::hours(1))
        .await
        .unwrap();
    assert_eq!(
        daemon_status(&ctx, &never).await.as_deref(),
        Some("offline"),
        "a NULL-clock row ages on created_at"
    );

    // A fresh NULL-clock row is spared by both passes (fail closed).
    let fresh = register(&ctx.store, ctx.organization_id, "fresh-legacy", tags(&[])).await;
    sqlx::query("UPDATE provisioners SET last_seen_at = NULL WHERE id = $1")
        .bind(Uuid::parse_str(&fresh).expect("daemon id"))
        .execute(&ctx.pool)
        .await
        .expect("null the clock");

    let report = ctx
        .store
        .prune_offline_daemons(Utc::now(), &retention(7, 16))
        .await
        .unwrap();
    assert_eq!(report.purged, 1, "only the ancient NULL-clock row goes");
    let names = daemon_names(&ctx).await;
    assert!(!names.contains(&"never".to_string()));
    assert!(
        names.contains(&"fresh-legacy".to_string()),
        "a recent never-connected row keeps its row"
    );
    ctx.finish().await;
}

#[tokio::test]
async fn postgres_retention_skips_when_a_replica_holds_election() {
    let Some(ctx) = PgContext::start("pgretainselect").await else {
        return;
    };
    let ancient = register(&ctx.store, ctx.organization_id, "ancient", tags(&[])).await;
    age_offline(&ctx, &ancient, TimeDelta::days(30)).await;
    // A peer replica's election transaction holds the reclaimer's section:
    // this replica must clean-skip without touching the inventory.
    let guard = coord::acquire(
        &ctx.pool,
        LockSection::Leader(DaemonRetention::ELECTION_DAEMONS),
    )
    .await
    .expect("election probe")
    .expect("section is free");
    assert_eq!(
        ctx.store
            .prune_offline_daemons(Utc::now(), &retention(7, 64))
            .await
            .unwrap(),
        DaemonRetentionReport::default(),
        "the losing replica no-ops"
    );
    assert_eq!(
        daemon_status(&ctx, &ancient).await.as_deref(),
        Some("offline"),
        "the winning replica's rows are untouched"
    );
    drop(guard);
    // Lock released with the peer transaction: the next pass works.
    let report = ctx
        .store
        .prune_offline_daemons(Utc::now(), &retention(7, 64))
        .await
        .unwrap();
    assert_eq!(report.purged, 1);
    ctx.finish().await;
}

#[tokio::test]
async fn postgres_retention_frees_the_daemon_name_for_a_replacement_under_another_key() {
    let Some(ctx) = PgContext::start("pgretainname").await else {
        return;
    };
    let first = register_with_key(&ctx, "ci-box", "psk:key-a").await;
    age_offline(&ctx, &first, TimeDelta::days(30)).await;

    // While the row lives the (organization, name) pair is bound: another
    // key is refused with the registration conflict.
    let takeover = DaemonRegistration {
        organization_id: ctx.organization_id.to_string(),
        key_id: "psk:key-b".into(),
        name: "ci-box".into(),
        provisioners: vec!["terraform".into()],
        tags: Tags::new(),
        api_version: "1.0".into(),
        build_version: "test".into(),
    };
    assert!(matches!(
        ctx.store.register_daemon(&takeover).await,
        Err(StoreError::PermissionDenied(_))
    ));

    ctx.store
        .prune_offline_daemons(Utc::now(), &retention(7, 16))
        .await
        .unwrap();

    // Purging the row frees the name: the replacement binds it, even under
    // a different key, and registers as a fresh online row.
    let replacement = ctx.store.register_daemon(&takeover).await.expect("free name");
    assert_ne!(replacement.id, first);
    assert_eq!(replacement.status, DaemonStatus::Idle);
    ctx.finish().await;
}

#[tokio::test]
async fn postgres_retention_preserves_historical_job_rows() {
    let Some(ctx) = PgContext::start("pgretainhist").await else {
        return;
    };
    let worker = register(&ctx.store, ctx.organization_id, "worker", tags(&[])).await;
    let job_id = ctx
        .store
        .enqueue_job(ctx.job(Initiator::Human, tags(&[])))
        .await
        .unwrap();
    ctx.store
        .claim_job(&ctx.claim(&worker, tags(&[])))
        .await
        .unwrap()
        .expect("claim");
    ctx.store
        .complete_job(
            &pb::CompletedJob {
                job_id: job_id.clone(),
                r#type: None,
            },
            &worker,
        )
        .await
        .unwrap();
    age_offline(&ctx, &worker, TimeDelta::days(30)).await;

    let report = ctx
        .store
        .prune_offline_daemons(Utc::now(), &retention(7, 16))
        .await
        .unwrap();
    assert_eq!(report.purged, 1);
    // The queue and its history outlive the daemon row (no foreign key on
    // worker_id): the record survives and still attributes to the worker.
    let (worker_attr, completed): (Option<Uuid>, Option<DateTime<Utc>>) = sqlx::query_as(
        "SELECT worker_id, completed_at FROM provisioner_jobs WHERE id = $1",
    )
    .bind(Uuid::parse_str(&job_id).expect("job id"))
    .fetch_one(&ctx.pool)
    .await
    .expect("job history");
    assert_eq!(worker_attr, Some(Uuid::parse_str(&worker).expect("worker id")));
    assert!(completed.is_some(), "the terminal record is intact");
    ctx.finish().await;
}

#[tokio::test]
async fn postgres_retention_is_batch_bounded_and_converges_oldest_first() {
    let Some(ctx) = PgContext::start("pgretainbatch").await else {
        return;
    };
    let oldest = register(&ctx.store, ctx.organization_id, "oldest", tags(&[])).await;
    let middle = register(&ctx.store, ctx.organization_id, "middle", tags(&[])).await;
    let newest = register(&ctx.store, ctx.organization_id, "newest", tags(&[])).await;
    age_offline(&ctx, &oldest, TimeDelta::days(30)).await;
    age_offline(&ctx, &middle, TimeDelta::days(20)).await;
    age_offline(&ctx, &newest, TimeDelta::days(10)).await;

    let report = ctx
        .store
        .prune_offline_daemons(Utc::now(), &retention(7, 2))
        .await
        .unwrap();
    assert_eq!(report.scanned, 2, "one pass never claims more than the bound");
    assert_eq!(report.purged, 2);
    let names = daemon_names(&ctx).await;
    assert!(!names.contains(&"oldest".to_string()));
    assert!(!names.contains(&"middle".to_string()));
    assert!(
        names.contains(&"newest".to_string()),
        "the bound leaves the least ancient candidate for the next pass"
    );

    let report = ctx
        .store
        .prune_offline_daemons(Utc::now(), &retention(7, 2))
        .await
        .unwrap();
    assert_eq!((report.scanned, report.purged), (1, 1));
    assert!(daemon_names(&ctx).await.is_empty());
    ctx.finish().await;
}

#[tokio::test]
async fn postgres_retention_disabled_never_deletes_however_ancient() {
    let Some(ctx) = PgContext::start("pgretainoff").await else {
        return;
    };
    let ancient = register(&ctx.store, ctx.organization_id, "ancient", tags(&[])).await;
    age_offline(&ctx, &ancient, TimeDelta::days(365)).await;
    for disabled in [DaemonRetention::DISABLED, retention(0, 16), retention(30, 0)] {
        assert_eq!(
            ctx.store
                .prune_offline_daemons(Utc::now(), &disabled)
                .await
                .unwrap(),
            DaemonRetentionReport::default()
        );
        assert_eq!(
            daemon_status(&ctx, &ancient).await.as_deref(),
            Some("offline"),
            "a disabled pass never deletes"
        );
    }
    ctx.finish().await;
}
