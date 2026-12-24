//! Isolated validation for the organization workspace-sharing policy
//! migration (0046): the policy column lands with the `everyone` product
//! default on pre-existing rows, and the CHECK constraint pins the exact
//! wire vocabulary `none` / `everyone` / `service_accounts`.
//!
//! The chain applies only the core baseline (which creates `organizations`)
//! plus this migration, keeping the test independent of other concurrent
//! schema lanes.

use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};

#[tokio::test]
async fn sharing_policy_migration_defaults_and_constrains_the_mode() {
    let Some(pg) = TestPg::start_or_skip()
        .await
        .expect("classify test Postgres availability")
    else {
        eprintln!("SKIP: Postgres is unavailable");
        return;
    };
    let fresh: FreshDb = pg
        .fresh_db("org_sharing_policy_migration")
        .await
        .expect("fresh db");
    let pool = fresh.pool().await.expect("pool");
    let all = bundled_migrations().expect("bundled migrations");
    let baseline = all
        .iter()
        .find(|migration| migration.version == "0001_baseline_core")
        .expect("baseline is bundled")
        .clone();
    let policy = all
        .iter()
        .find(|migration| migration.version == "0046_organization_workspace_sharing_policy")
        .expect("sharing-policy migration is bundled")
        .clone();

    // A row that exists before the policy ships keeps working afterwards:
    // the default is the pre-policy behavior (`everyone`).
    migrate(&pool, std::slice::from_ref(&baseline), MigrateDirection::Up)
        .await
        .expect("baseline");
    sqlx::query("INSERT INTO organizations (name) VALUES ('early')")
        .execute(&pool)
        .await
        .expect("seed pre-policy organization");
    let outcome = migrate(&pool, std::slice::from_ref(&policy), MigrateDirection::Up)
        .await
        .expect("apply sharing-policy migration");
    assert_eq!(
        outcome.applied,
        vec!["0046_organization_workspace_sharing_policy"]
    );

    let mode: String = sqlx::query_scalar(
        "SELECT shareable_workspace_owners FROM organizations WHERE name = 'early'",
    )
    .fetch_one(&pool)
    .await
    .expect("backfilled mode");
    assert_eq!(mode, "everyone");

    // New organizations default the same way, all three modes persist, and
    // the CHECK rejects anything else.
    sqlx::query("INSERT INTO organizations (name) VALUES ('fresh')")
        .execute(&pool)
        .await
        .expect("insert defaults");
    let mode: String = sqlx::query_scalar(
        "SELECT shareable_workspace_owners FROM organizations WHERE name = 'fresh'",
    )
    .fetch_one(&pool)
    .await
    .expect("default mode");
    assert_eq!(mode, "everyone");
    for allowed in ["none", "everyone", "service_accounts"] {
        let result = sqlx::query(
            "UPDATE organizations SET shareable_workspace_owners = $1 WHERE name = 'fresh'",
        )
        .bind(allowed)
        .execute(&pool)
        .await;
        assert!(result.is_ok(), "{allowed} must be accepted");
    }
    for rejected in ["anyone", "", "EVERYONE"] {
        let result = sqlx::query(
            "UPDATE organizations SET shareable_workspace_owners = $1 WHERE name = 'fresh'",
        )
        .bind(rejected)
        .execute(&pool)
        .await;
        assert!(result.is_err(), "{rejected:?} must be rejected");
    }

    pool.close().await;
    fresh.destroy().await.expect("drop test database");
}
