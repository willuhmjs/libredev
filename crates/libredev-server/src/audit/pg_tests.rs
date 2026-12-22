//! Live-Postgres coverage for SQL persistence, joins, filtering, and keysets.

use std::collections::BTreeSet;

use chrono::DateTime;
use sqlx::PgPool;
use uuid::Uuid;

use super::{
    AuditAction, AuditEvent, AuditFilters, AuditResource, AuditResourceType, AuditStore,
    SqlAuditStore,
};
use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};

async fn migrated_db(pg: &TestPg, tag: &str) -> (FreshDb, PgPool) {
    let db = pg.fresh_db(tag).await.expect("create fresh database");
    let pool = db.single_pool().expect("create single-connection pool");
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

async fn seed_identities(
    pool: &PgPool,
    users: &[(Uuid, &str); 2],
    organizations: &[(Uuid, &str); 2],
) {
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
