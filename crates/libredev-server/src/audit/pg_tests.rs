//! Live-Postgres coverage for SQL persistence, joins, filtering, and keysets,
//! plus the durable export outbox: atomic enqueue, wire-payload redaction,
//! internal-field restoration, and cross-tenant separation.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, Mutex},
    time::Duration,
};

use async_trait::async_trait;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use sqlx::PgPool;
use uuid::Uuid;

use super::{
    AuditAction, AuditDiffField, AuditDispatcher, AuditEvent, AuditExportError, AuditFilters,
    AuditOutbox, AuditPurgeOutcome, AuditPurger, AuditRecorder, AuditResource, AuditResourceType,
    AuditRetentionConfig, AuditStore, Auditor, OutboxConfig, SqlAuditStore, event::REDACTED,
};
use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};

#[derive(Clone, Default)]
struct CollectingAuditor {
    events: Arc<Mutex<Vec<AuditEvent>>>,
}

impl CollectingAuditor {
    fn events(&self) -> Vec<AuditEvent> {
        self.events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

#[async_trait]
impl Auditor for CollectingAuditor {
    async fn export(&self, event: &AuditEvent) -> Result<(), AuditExportError> {
        self.events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(event.clone());
        Ok(())
    }
}

#[must_use]
fn test_outbox(pool: &PgPool) -> AuditOutbox {
    AuditOutbox::new(pool.clone()).with_config(OutboxConfig {
        batch_size: 50,
        max_attempts: 3,
        initial_backoff: Duration::ZERO,
        max_backoff: Duration::ZERO,
        claim_lease: Duration::ZERO,
    })
}

async fn row_count(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM audit_logs")
        .fetch_one(pool)
        .await
        .expect("count audit rows")
}

async fn migrated_db(pg: &TestPg, tag: &str) -> (FreshDb, PgPool) {
    let db = pg.fresh_db(tag).await.expect("create fresh database");
    let pool = db.single_pool().expect("create single-connection pool");
    let migrations = bundled_migrations().expect("load migrations");
    migrate(&pool, &migrations, MigrateDirection::Up)
        .await
        .expect("apply migrations");
    (db, pool)
}

async fn migrated_db_multi(pg: &TestPg, tag: &str) -> (FreshDb, PgPool) {
    let db = pg.fresh_db(tag).await.expect("create fresh database");
    // The purger holds an election transaction while the store uses another
    // connection, so these tests need a real pool rather than single_pool.
    let pool = db.pool().await.expect("create pooled connection");
    let migrations = bundled_migrations().expect("load migrations");
    migrate(&pool, &migrations, MigrateDirection::Up)
        .await
        .expect("apply migrations");
    (db, pool)
}

fn event(user: Uuid, organization: Uuid, day: i64) -> AuditEvent {
    AuditEvent::background(
        AuditAction::Write,
        AuditResource::new(AuditResourceType::User, user.to_string())
            .with_target("ada")
            .with_icon("user")
            .with_link("/users/ada")
            .in_organization(organization),
    )
    .with_time(DateTime::from_timestamp(1_700_000_000 + day * 86_400, 0).expect("time"))
    .with_actor_id(user)
    .with_ip("203.0.113.7")
    .with_user_agent("audit-test")
    .with_request_id(format!("request-{day}"))
    .with_status_code(400)
    .with_additional(serde_json::json!({
        "build_reason": "initiator",
        "nested": {"value": 7}
    }))
    .with_optional_diff(
        Some(&serde_json::json!({"email": "ada@old.example"})),
        Some(&serde_json::json!({"email": "ada@new.example"})),
    )
}

async fn seed_identities(pool: &PgPool, users: &[(Uuid, &str)], organizations: &[(Uuid, &str)]) {
    for (user, username) in users.iter().copied() {
        sqlx::query(
            "INSERT INTO users (id, username, email, name, status)
             VALUES ($1, $2, $3, $4, 'active')",
        )
        .bind(user)
        .bind(username)
        .bind(format!("{username}@example.com"))
        .bind(username)
        .execute(pool)
        .await
        .expect("insert user");
    }
    for (id, name) in organizations.iter().copied() {
        sqlx::query("INSERT INTO organizations (id, name, display_name) VALUES ($1, $2, $3)")
            .bind(id)
            .bind(name)
            .bind(name)
            .execute(pool)
            .await
            .expect("insert organization");
    }
}

async fn seed_connection_log(
    pool: &PgPool,
    id: Uuid,
    organization: Uuid,
    workspace: Uuid,
    user: Uuid,
    connect_time: DateTime<Utc>,
) {
    sqlx::query(
        "INSERT INTO connection_logs
             (id, organization_id, workspace_id, user_id, method, connect_time)
         VALUES ($1, $2, $3, $4, 'ssh', $5)",
    )
    .bind(id)
    .bind(organization)
    .bind(workspace)
    .bind(user)
    .bind(connect_time)
    .execute(pool)
    .await
    .expect("seed connection log");
}

#[tokio::test]
async fn sql_store_round_trips_filters_and_paginates() {
    let pg = TestPg::start()
        .await
        .expect("start a real PostgreSQL container for audit store test");
    let (db, pool) = migrated_db(&pg, "audit_sql_store").await;
    let alice = Uuid::new_v4();
    let bob = Uuid::new_v4();
    let organization = Uuid::new_v4();
    let other_organization = Uuid::new_v4();
    seed_identities(
        &pool,
        &[(alice, "ada"), (bob, "bob")],
        &[(organization, "engineering"), (other_organization, "other")],
    )
    .await;

    let store = SqlAuditStore::new(pool.clone());
    store
        .record(&event(alice, organization, 1))
        .await
        .expect("record first event");
    store
        .record(&event(bob, organization, 2))
        .await
        .expect("record second event");
    store
        .record(&event(alice, other_organization, 3))
        .await
        .expect("record third event");

    let page = store
        .search(&AuditFilters {
            organization_scope: Some(BTreeSet::from([organization])),
            build_reason: Some("initiator".to_owned()),
            ..AuditFilters::default()
        })
        .await
        .expect("search organization events");
    assert_eq!(page.total, 2);
    assert_eq!(page.audits.len(), 2);
    let newest = &page.audits[0];
    assert_eq!(newest.user_id, Some(bob));
    assert_eq!(newest.organization_id, Some(organization));
    assert_eq!(newest.user.as_ref().expect("joined user").username, "bob");
    assert_eq!(
        newest
            .organization
            .as_ref()
            .expect("joined organization")
            .name,
        "engineering"
    );
    assert_eq!(newest.ip, "203.0.113.7");
    assert_eq!(newest.user_agent, "audit-test");
    assert_eq!(newest.request_id, "request-2");
    assert_eq!(newest.resource_target, "ada");
    assert_eq!(newest.resource_icon, "user");
    assert_eq!(newest.status_code, 400);
    assert_eq!(newest.additional_fields["nested"]["value"], 7);
    assert_eq!(
        newest.diff["email"].old,
        Some(serde_json::json!("ada@old.example"))
    );
    assert_eq!(
        newest.diff["email"].new,
        Some(serde_json::json!("ada@new.example"))
    );
    assert!(newest.description.contains("unsuccessfully attempted"));

    let by_actor = store
        .search(&AuditFilters {
            actor: Some(alice),
            organization: Some("engineering".to_owned()),
            request_id: Some("request-1".to_owned()),
            ..AuditFilters::default()
        })
        .await
        .expect("search joined filters");
    assert_eq!(by_actor.total, 1);
    assert_eq!(by_actor.audits[0].user_id, Some(alice));

    let first = store
        .search(&AuditFilters {
            limit: 2,
            count_cap: 2,
            ..AuditFilters::default()
        })
        .await
        .expect("first page");
    assert_eq!(first.total, 2, "count is capped");
    assert_eq!(first.audits.len(), 2);
    let cursor = first.next_cursor.expect("second page cursor");
    let second = store
        .search(&AuditFilters {
            cursor: Some(cursor),
            limit: 2,
            ..AuditFilters::default()
        })
        .await
        .expect("second page");
    assert_eq!(second.audits.len(), 1);
    assert!(second.next_cursor.is_none());
    assert_ne!(second.audits[0].id, first.audits[0].id);

    pool.close().await;
    db.destroy().await.expect("destroy fresh database");
}

#[tokio::test]
async fn retention_purge_honors_cutoff_and_batch_limit() {
    let pg = TestPg::start()
        .await
        .expect("start a real PostgreSQL container for audit retention test");
    let (db, pool) = migrated_db_multi(&pg, "audit_retention_cutoff").await;
    let alice = Uuid::new_v4();
    let bob = Uuid::new_v4();
    let organization = Uuid::new_v4();
    let other_organization = Uuid::new_v4();
    seed_identities(
        &pool,
        &[(alice, "ada"), (bob, "bob")],
        &[(organization, "engineering"), (other_organization, "other")],
    )
    .await;
    let now = DateTime::parse_from_rfc3339("2026-01-15T00:00:00Z")
        .expect("retention test time")
        .with_timezone(&Utc);
    let store = SqlAuditStore::new(pool.clone());
    for (day, age) in [(1, 42), (2, 41), (3, 40)] {
        store
            .record(&event(alice, organization, day).with_time(now - ChronoDuration::days(age)))
            .await
            .expect("record old audit event");
    }
    let boundary = event(bob, organization, 4).with_time(now - ChronoDuration::days(30));
    let recent = event(bob, organization, 5).with_time(now - ChronoDuration::days(1));
    store.record(&boundary).await.expect("record boundary");
    store.record(&recent).await.expect("record recent");

    let retention = AuditRetentionConfig {
        audit_logs: Duration::from_secs(30 * 24 * 60 * 60),
        connection_logs: Duration::ZERO,
        expired_api_keys_grace: Duration::ZERO,
    };
    let first = store
        .purge_expired(now, retention, 2)
        .await
        .expect("first bounded purge");
    assert_eq!(first.audit_logs, 2);
    assert_eq!(first.connection_logs, 0);
    let old_remaining: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_logs WHERE created_at < $1")
            .bind(now - ChronoDuration::days(30))
            .fetch_one(&pool)
            .await
            .expect("count old rows");
    assert_eq!(old_remaining, 1, "one batch leaves the third old row");

    let second = store
        .purge_expired(now, retention, 2)
        .await
        .expect("second bounded purge");
    assert_eq!(second.audit_logs, 1);
    let old_remaining: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_logs WHERE created_at < $1")
            .bind(now - ChronoDuration::days(30))
            .fetch_one(&pool)
            .await
            .expect("count old rows");
    assert_eq!(old_remaining, 0);
    let remaining: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_logs")
        .fetch_one(&pool)
        .await
        .expect("count remaining rows");
    assert_eq!(remaining, 2, "cutoff row and recent row are retained");
    let boundary_kept: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM audit_logs WHERE id = $1)")
            .bind(boundary.id)
            .fetch_one(&pool)
            .await
            .expect("check boundary row");
    assert!(boundary_kept);
    let recent_kept: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM audit_logs WHERE id = $1)")
            .bind(recent.id)
            .fetch_one(&pool)
            .await
            .expect("check recent row");
    assert!(recent_kept);

    pool.close().await;
    db.destroy().await.expect("destroy fresh database");
}

#[tokio::test]
async fn zero_retention_keeps_audit_and_connection_logs() {
    let pg = TestPg::start()
        .await
        .expect("start a real PostgreSQL container for disabled retention test");
    let (db, pool) = migrated_db_multi(&pg, "audit_retention_disabled").await;
    let alice = Uuid::new_v4();
    let bob = Uuid::new_v4();
    let organization = Uuid::new_v4();
    let other_organization = Uuid::new_v4();
    seed_identities(
        &pool,
        &[(alice, "ada"), (bob, "bob")],
        &[(organization, "engineering"), (other_organization, "other")],
    )
    .await;
    let now = DateTime::parse_from_rfc3339("2026-01-15T00:00:00Z")
        .expect("retention test time")
        .with_timezone(&Utc);
    let store = SqlAuditStore::new(pool.clone());
    store
        .record(&event(alice, organization, 1).with_time(now - ChronoDuration::days(365)))
        .await
        .expect("record old audit event");
    seed_connection_log(
        &pool,
        Uuid::new_v4(),
        organization,
        Uuid::new_v4(),
        alice,
        now - ChronoDuration::days(365),
    )
    .await;

    let purger = AuditPurger::new(
        store,
        AuditRetentionConfig {
            audit_logs: Duration::ZERO,
            connection_logs: Duration::ZERO,
            expired_api_keys_grace: Duration::ZERO,
        },
    );
    let outcome = purger.purge_once_at(now).await.expect("disabled purge");
    assert_eq!(outcome, AuditPurgeOutcome::Disabled);
    let audits: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_logs")
        .fetch_one(&pool)
        .await
        .expect("count audit rows");
    let connections: i64 = sqlx::query_scalar("SELECT count(*) FROM connection_logs")
        .fetch_one(&pool)
        .await
        .expect("count connection rows");
    assert_eq!(audits, 1);
    assert_eq!(connections, 1);

    pool.close().await;
    db.destroy().await.expect("destroy fresh database");
}

#[tokio::test]
async fn connection_log_retention_is_independent_and_bounded() {
    let pg = TestPg::start()
        .await
        .expect("start a real PostgreSQL container for connection retention test");
    let (db, pool) = migrated_db_multi(&pg, "audit_retention_connections").await;
    let alice = Uuid::new_v4();
    let bob = Uuid::new_v4();
    let organization = Uuid::new_v4();
    let other_organization = Uuid::new_v4();
    seed_identities(
        &pool,
        &[(alice, "ada"), (bob, "bob")],
        &[(organization, "engineering"), (other_organization, "other")],
    )
    .await;
    let now = DateTime::parse_from_rfc3339("2026-01-15T00:00:00Z")
        .expect("retention test time")
        .with_timezone(&Utc);
    let store = SqlAuditStore::new(pool.clone());
    store
        .record(&event(alice, organization, 1).with_time(now - ChronoDuration::days(365)))
        .await
        .expect("record audit event");
    for age in [40, 41] {
        seed_connection_log(
            &pool,
            Uuid::new_v4(),
            organization,
            Uuid::new_v4(),
            alice,
            now - ChronoDuration::days(age),
        )
        .await;
    }
    seed_connection_log(
        &pool,
        Uuid::new_v4(),
        organization,
        Uuid::new_v4(),
        alice,
        now - ChronoDuration::days(1),
    )
    .await;

    let purger = AuditPurger::new(
        store,
        AuditRetentionConfig {
            audit_logs: Duration::ZERO,
            connection_logs: Duration::from_secs(30 * 24 * 60 * 60),
            expired_api_keys_grace: Duration::ZERO,
        },
    )
    .with_batch_limit(1);
    let first = purger
        .purge_once_at(now)
        .await
        .expect("first connection purge");
    let AuditPurgeOutcome::Ran(report) = first else {
        panic!("expected a completed retention pass: {first:?}");
    };
    assert_eq!(report.audit_logs, 0, "audit retention remains disabled");
    assert_eq!(report.connection_logs, 1);
    let old_connections: i64 =
        sqlx::query_scalar("SELECT count(*) FROM connection_logs WHERE connect_time < $1")
            .bind(now - ChronoDuration::days(30))
            .fetch_one(&pool)
            .await
            .expect("count old connection rows");
    assert_eq!(old_connections, 1);

    let second = purger
        .purge_once_at(now)
        .await
        .expect("second connection purge");
    let AuditPurgeOutcome::Ran(report) = second else {
        panic!("expected a completed retention pass: {second:?}");
    };
    assert_eq!(report.connection_logs, 1);
    let remaining: i64 = sqlx::query_scalar("SELECT count(*) FROM connection_logs")
        .fetch_one(&pool)
        .await
        .expect("count remaining connection rows");
    assert_eq!(remaining, 1, "only the recent connection row remains");
    let audits: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_logs")
        .fetch_one(&pool)
        .await
        .expect("count audit rows");
    assert_eq!(audits, 1, "connection retention never purges audit rows");

    pool.close().await;
    db.destroy().await.expect("destroy fresh database");
}

/// The recorder with an outbox attached commits audit row and queue row
/// atomically (rollback erases both), never exports inline, and the queue's
/// wire payload is the already-redacted form: no secret plaintext from the
/// diff or additional fields ever reaches the table or an exporter.
#[tokio::test]
async fn record_tx_queues_export_atomically_and_redacts_the_wire_payload() {
    let pg = TestPg::start()
        .await
        .expect("start a real PostgreSQL container for outbox redaction test");
    let (db, pool) = migrated_db(&pg, "audit_outbox_redaction").await;
    let alice = Uuid::new_v4();
    let organization = Uuid::new_v4();
    seed_identities(&pool, &[(alice, "ada")], &[(organization, "engineering")]).await;

    let exporter = CollectingAuditor::default();
    let outbox = Arc::new(test_outbox(&pool));
    let recorder = AuditRecorder::new(Arc::new(SqlAuditStore::new(pool.clone())))
        .without_exporters()
        .with_exporter(Arc::new(exporter.clone()))
        .with_outbox(Arc::clone(&outbox));

    let mut secret_diff: BTreeMap<String, AuditDiffField> = BTreeMap::new();
    secret_diff.insert(
        "token".to_owned(),
        AuditDiffField {
            old: None,
            new: None,
            secret: true,
        },
    );
    secret_diff.insert(
        "name".to_owned(),
        AuditDiffField {
            old: Some(serde_json::json!("old")),
            new: Some(serde_json::json!("new")),
            secret: false,
        },
    );
    let event = event(alice, organization, 1)
        .with_request_id("redaction-check")
        .with_diff_map(secret_diff)
        .with_additional(serde_json::json!({
            "api_key": "super-secret-api-key",
            "nested": { "password": "hunter2-probably" },
            "context": "kept",
        }))
        .with_is_agent(true);

    // Rollback erases queue rows exactly like audit rows.
    let mut tx = pool.begin().await.expect("begin");
    recorder
        .record_tx(&mut tx, &event)
        .await
        .expect("record tx");
    tx.rollback().await.expect("rollback");
    let queued: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_export_outbox")
        .fetch_one(&pool)
        .await
        .expect("count outbox");
    assert_eq!(queued, 0, "rollback removed the queue row");
    assert_eq!(row_count(&pool).await, 0);

    // Commit persists both rows; the dispatcher owns delivery.
    recorder.record(&event).await.expect("standalone record");
    assert_eq!(row_count(&pool).await, 1);
    assert!(
        exporter.events().is_empty(),
        "outbox assemblies must not export inline"
    );
    let stored: (Option<Uuid>, Option<Uuid>, bool, serde_json::Value) = sqlx::query_as(
        "SELECT user_id, organization_id, is_agent, payload FROM audit_export_outbox LIMIT 1",
    )
    .fetch_one(&pool)
    .await
    .expect("read queue row");
    assert_eq!(stored.0, Some(alice));
    assert_eq!(stored.1, Some(organization));
    assert!(stored.2, "agent flag rides the join column");
    let rendered_payload = stored.3.to_string();
    for secret in ["super-secret-api-key", "hunter2-probably"] {
        assert!(
            !rendered_payload.contains(secret),
            "queue payload leaked a secret value"
        );
    }
    assert!(
        rendered_payload.contains(REDACTED),
        "scrubbing marker persisted"
    );
    assert_eq!(
        stored.3["additional_fields"]["context"],
        serde_json::json!("kept")
    );
    assert_eq!(stored.3["diff"]["name"]["new"], serde_json::json!("new"));

    let dispatcher = AuditDispatcher::new(Arc::clone(&outbox), vec![Arc::new(exporter.clone())]);
    let report = dispatcher.dispatch_once().await.expect("dispatch");
    assert_eq!(report.published, 1);
    let delivered = exporter.events();
    assert_eq!(delivered.len(), 1);
    assert_eq!(delivered[0].id, event.id);
    assert_eq!(delivered[0].user_id, Some(alice));
    assert_eq!(delivered[0].organization_id, Some(organization));
    assert!(delivered[0].is_agent);
    assert_eq!(
        delivered[0].additional_fields["api_key"],
        serde_json::json!(REDACTED)
    );
    assert!(
        !serde_json::to_string(&delivered[0])
            .unwrap()
            .contains("super-secret-api-key")
    );

    pool.close().await;
    db.destroy().await.expect("destroy fresh database");
}

/// Two tenants' events share one queue but stay separated end to end: each
/// dispatched event carries its own actor and organization, and store search
/// scoped to one organization never surfaces the other tenant's rows.
#[tokio::test]
async fn outbox_preserves_cross_tenant_separation_end_to_end() {
    let pg = TestPg::start()
        .await
        .expect("start a real PostgreSQL container for outbox tenancy test");
    let (db, pool) = migrated_db(&pg, "audit_outbox_tenancy").await;
    let alice = Uuid::new_v4();
    let bob = Uuid::new_v4();
    let alpha = Uuid::new_v4();
    let beta = Uuid::new_v4();
    seed_identities(
        &pool,
        &[(alice, "ada"), (bob, "bob")],
        &[(alpha, "alpha-org"), (beta, "beta-org")],
    )
    .await;

    let exporter = CollectingAuditor::default();
    let outbox = Arc::new(test_outbox(&pool));
    let dispatcher = AuditDispatcher::new(Arc::clone(&outbox), vec![Arc::new(exporter.clone())]);

    let first = event(alice, alpha, 1).with_request_id("tenant-alpha");
    let second = event(bob, beta, 2).with_request_id("tenant-beta");
    outbox
        .record_and_enqueue(&first)
        .await
        .expect("enqueue alpha event");
    outbox
        .record_and_enqueue(&second)
        .await
        .expect("enqueue beta event");

    dispatcher.dispatch_once().await.expect("dispatch");
    let delivered = exporter.events();
    assert_eq!(delivered.len(), 2);
    let alpha_event = delivered
        .iter()
        .find(|event| event.request_id == "tenant-alpha")
        .expect("alpha event delivered");
    let beta_event = delivered
        .iter()
        .find(|event| event.request_id == "tenant-beta")
        .expect("beta event delivered");
    assert_eq!(alpha_event.user_id, Some(alice));
    assert_eq!(alpha_event.organization_id, Some(alpha));
    assert_eq!(beta_event.user_id, Some(bob));
    assert_eq!(beta_event.organization_id, Some(beta));

    let store = SqlAuditStore::new(pool.clone());
    let scoped = store
        .search(&AuditFilters {
            organization_scope: Some(BTreeSet::from([alpha])),
            ..AuditFilters::default()
        })
        .await
        .expect("scoped search");
    assert_eq!(scoped.total, 1, "one tenant's scope hides the other tenant");
    assert_eq!(scoped.audits[0].request_id, "tenant-alpha");
    let beta_scope = store
        .search(&AuditFilters {
            organization_scope: Some(BTreeSet::from([beta])),
            ..AuditFilters::default()
        })
        .await
        .expect("scoped search");
    assert_eq!(beta_scope.total, 1);
    assert_eq!(beta_scope.audits[0].request_id, "tenant-beta");

    pool.close().await;
    db.destroy().await.expect("destroy fresh database");
}
