//! Upgrade coverage for the one-time migration file-stem renumbering.
//!
//! The legacy fixture applies the actual pre-renumber SQL and stems to a fresh
//! database. The upgrade assertions then require a no-op against the current
//! chain: any renamed SQL that runs again will fail on its existing objects or
//! columns instead of being hidden by the test.

use libredev_db::testutil::TestPg;
use libredev_db::{
    FreshDb, MigrateDirection, MigrateError, Migration, MigrationState, bundled_migrations,
    migrate, migrate_dry_run, migrate_status,
};

/// Every file renamed by the sequence normalization, in legacy → current form.
const RENAMES: &[(&str, &str)] = &[
    ("0027_pat_resource_allowlist", "0028_pat_resource_allowlist"),
    ("0027_user_appearance", "0029_user_appearance"),
    (
        "0028_custom_organization_roles",
        "0031_custom_organization_roles",
    ),
    ("0029_agent_firewall_policy", "0032_agent_firewall_policy"),
    ("0029_external_agents", "0033_external_agents"),
    (
        "0031_agent_instance_identity",
        "0034_agent_instance_identity",
    ),
    (
        "0099_notification_preferences_and_pause",
        "0035_notification_preferences_and_pause",
    ),
    ("0100_webpush", "0036_webpush"),
    (
        "0101_workspace_dormant_notification",
        "0037_workspace_dormant_notification",
    ),
    ("0102_build_timings", "0038_build_timings"),
    ("0039_scim_provisioning", "0045_scim_provisioning"),
    (
        "0046_agent_log_source_attribution",
        "0047_agent_log_source_attribution",
    ),
];

fn current_migrations() -> Vec<Migration> {
    bundled_migrations().expect("load current migrations")
}

fn versions(migrations: &[Migration]) -> Vec<String> {
    migrations
        .iter()
        .map(|migration| migration.version.clone())
        .collect()
}

/// Reconstruct the exact SQL that was stored under each legacy stem before the
/// version comments were updated during renumbering. Sorting restores the old
/// runner order, which differs from the normalized order around reserved 0030.
fn legacy_migrations() -> Vec<Migration> {
    let mut migrations = current_migrations()
        .into_iter()
        .map(|migration| {
            let Some((legacy, _)) = RENAMES
                .iter()
                .find(|(_, current)| migration.version.as_str() == *current)
            else {
                return migration;
            };
            let legacy = *legacy;
            let sql = match legacy {
                "0027_pat_resource_allowlist" => migration.sql.replacen(
                    "-- 0028_pat_resource_allowlist.sql",
                    "-- 0027_pat_resource_allowlist.sql",
                    1,
                ),
                "0028_custom_organization_roles" => migration.sql.replacen(
                    "-- 0031_custom_organization_roles.sql",
                    "-- 0028_custom_organization_roles.sql",
                    1,
                ),
                "0029_external_agents" => migration
                    .sql
                    .replacen(
                        "-- 0033_external_agents.sql",
                        "-- 0029_external_agents.sql",
                        1,
                    )
                    .replacen("every pre-0033 agent", "every pre-0029 agent", 1),
                "0099_notification_preferences_and_pause" => {
                    migration.sql.replacen("-- 0035:", "-- 0099:", 1)
                }
                "0100_webpush" => migration.sql.replacen("-- 0036:", "-- 0100:", 1),
                "0102_build_timings" => migration.sql.replacen("-- 0038:", "-- 0102:", 1),
                "0039_scim_provisioning" => migration.sql.replacen("-- 0045:", "-- 0039:", 1),
                "0046_agent_log_source_attribution" => migration.sql.replacen(
                    "-- 0047_agent_log_source_attribution.sql",
                    "-- 0046_agent_log_source_attribution.sql",
                    1,
                ),
                _ => migration.sql,
            };
            Migration::new(legacy, sql)
        })
        .collect::<Vec<_>>();
    migrations.sort_by(|left, right| left.version.cmp(&right.version));
    migrations
}

async fn fixture(tag: &str) -> Option<(TestPg, FreshDb, sqlx::PgPool)> {
    let pg = match TestPg::start_or_skip().await {
        Ok(Some(pg)) => pg,
        Ok(None) => return None,
        Err(error) => panic!("postgres dependency failed: {error}"),
    };
    let fresh = pg.fresh_db(tag).await.expect("fresh database");
    let pool = fresh.pool().await.expect("connection pool");
    Some((pg, fresh, pool))
}

async fn recorded_versions(pool: &sqlx::PgPool) -> Vec<String> {
    sqlx::query_scalar("SELECT version FROM schema_migrations ORDER BY version")
        .fetch_all(pool)
        .await
        .expect("read schema_migrations")
}

fn tamper(migrations: &mut [Migration], version: &str) {
    let migration = migrations
        .iter_mut()
        .find(|migration| migration.version == version)
        .expect("renamed migration to tamper");
    let sql = format!(
        "{}\n-- intentional post-rename drift fixture\n",
        migration.sql
    );
    *migration = Migration::new(version, sql);
}

#[tokio::test]
async fn fresh_chain_records_only_current_stems() {
    let current = current_migrations();
    let Some((_pg, fresh, pool)) = fixture("fresh_current_stems").await else {
        return;
    };

    let outcome = migrate(&pool, &current, MigrateDirection::Up)
        .await
        .expect("apply fresh current chain");
    assert_eq!(outcome.applied, versions(&current));

    let recorded = recorded_versions(&pool).await;
    assert_eq!(recorded, versions(&current));
    assert!(
        recorded
            .iter()
            .all(|version| RENAMES.iter().all(|(legacy, _)| version != legacy)),
        "fresh installation must not create legacy stems: {recorded:?}"
    );

    fresh.destroy().await.expect("destroy database");
}

#[tokio::test]
async fn legacy_chain_upgrades_every_renamed_stem_without_reapplying_sql() {
    let current = current_migrations();
    let legacy = legacy_migrations();
    assert_eq!(legacy.len(), current.len());
    let Some((_pg, fresh, pool)) = fixture("legacy_stem_upgrade").await else {
        return;
    };

    let legacy_outcome = migrate(&pool, &legacy, MigrateDirection::Up)
        .await
        .expect("apply pre-renumber chain");
    assert_eq!(legacy_outcome.applied.len(), legacy.len());
    assert_eq!(recorded_versions(&pool).await.len(), legacy.len());

    // Read-only paths see the same logical applied set, but do not persist the
    // aliases before the real upgrade transaction.
    assert_eq!(
        migrate_dry_run(&pool, &current)
            .await
            .expect("dry run before upgrade"),
        Vec::<String>::new()
    );
    let statuses = migrate_status(&pool, &current)
        .await
        .expect("status before upgrade");
    assert!(statuses.iter().all(|status| matches!(
        status.state,
        MigrationState::Applied {
            checksum_matches: true,
            ..
        }
    )));
    assert!(
        recorded_versions(&pool)
            .await
            .contains(&"0027_pat_resource_allowlist".to_owned())
    );

    // All renamed SQL is already present under legacy stems. A successful
    // no-op proves the runner aliased state instead of rerunning duplicate DDL.
    let outcome = migrate(&pool, &current, MigrateDirection::Up)
        .await
        .expect("upgrade legacy stems without duplicate DDL");
    assert!(outcome.is_noop(), "unexpected reapplication: {outcome:?}");

    let recorded = recorded_versions(&pool).await;
    assert_eq!(recorded, versions(&current));
    assert!(
        recorded
            .iter()
            .all(|version| RENAMES.iter().all(|(legacy, _)| version != legacy)),
        "legacy stems remain after upgrade: {recorded:?}"
    );
    assert_eq!(
        migrate_dry_run(&pool, &current)
            .await
            .expect("dry run after upgrade"),
        Vec::<String>::new()
    );
    let statuses = migrate_status(&pool, &current)
        .await
        .expect("status after upgrade");
    assert!(statuses.iter().all(|status| matches!(
        status.state,
        MigrationState::Applied {
            checksum_matches: true,
            ..
        }
    )));

    fresh.destroy().await.expect("destroy database");
}

#[tokio::test]
async fn partial_legacy_upgrade_aliases_before_applying_pending_sql() {
    let current = current_migrations();
    let legacy = legacy_migrations();
    let prefix = legacy
        .iter()
        .take_while(|migration| migration.version.as_str() <= "0027_user_appearance")
        .cloned()
        .collect::<Vec<_>>();
    assert_eq!(prefix.len(), 29);
    let Some((_pg, fresh, pool)) = fixture("partial_legacy_upgrade").await else {
        return;
    };

    migrate(&pool, &prefix, MigrateDirection::Up)
        .await
        .expect("apply legacy prefix");
    let outcome = migrate(&pool, &current, MigrateDirection::Up)
        .await
        .expect("upgrade prefix and apply pending migrations");

    // The first 29 current migrations are logically present after aliasing.
    // Only the reserved 0030 and later migrations may execute now.
    assert_eq!(outcome.applied, versions(&current)[prefix.len()..]);
    assert!(
        !outcome
            .applied
            .contains(&"0028_pat_resource_allowlist".to_owned())
    );
    assert_eq!(recorded_versions(&pool).await, versions(&current));

    fresh.destroy().await.expect("destroy database");
}

#[tokio::test]
async fn renamed_content_drift_is_rejected_before_and_after_alias() {
    let current = current_migrations();
    let legacy = legacy_migrations();
    let Some((_pg, fresh, pool)) = fixture("legacy_stem_drift").await else {
        return;
    };
    migrate(&pool, &legacy, MigrateDirection::Up)
        .await
        .expect("apply pre-renumber chain");

    // Drift in an unrelated applied file is discovered after the alias actions
    // have been planned. The alias transaction must roll back every rename.
    let mut baseline_tampered = current.clone();
    tamper(&mut baseline_tampered, "0001_baseline_core");
    assert!(matches!(
        migrate(&pool, &baseline_tampered, MigrateDirection::Up).await,
        Err(MigrateError::Drift { .. })
    ));
    let recorded = recorded_versions(&pool).await;
    assert!(
        RENAMES
            .iter()
            .all(|(legacy, _)| recorded.contains(&(*legacy).to_owned())),
        "alias transaction did not roll back: {recorded:?}"
    );
    assert!(
        RENAMES
            .iter()
            .all(|(_, current)| recorded.iter().all(|version| version != current)),
        "alias transaction committed a partial rename: {recorded:?}"
    );

    // Changing the current renamed file must not be normalized into a new
    // checksum while the old stem is being aliased.
    let mut tampered = current.clone();
    tamper(&mut tampered, "0028_pat_resource_allowlist");
    assert!(matches!(
        migrate(&pool, &tampered, MigrateDirection::Up).await,
        Err(MigrateError::Drift { .. })
    ));
    assert!(matches!(
        migrate_dry_run(&pool, &tampered).await,
        Err(MigrateError::Drift { .. })
    ));
    let recorded = recorded_versions(&pool).await;
    assert!(recorded.contains(&"0027_pat_resource_allowlist".to_owned()));
    assert!(!recorded.contains(&"0028_pat_resource_allowlist".to_owned()));

    // The unchanged current chain upgrades successfully, after which ordinary
    // checksum drift detection must still reject a later genuine edit.
    migrate(&pool, &current, MigrateDirection::Up)
        .await
        .expect("upgrade unchanged current chain");
    let mut tampered = current;
    tamper(&mut tampered, "0028_pat_resource_allowlist");
    assert!(matches!(
        migrate(&pool, &tampered, MigrateDirection::Up).await,
        Err(MigrateError::Drift { .. })
    ));
    assert!(matches!(
        migrate_dry_run(&pool, &tampered).await,
        Err(MigrateError::Drift { .. })
    ));

    fresh.destroy().await.expect("destroy database");
}

#[tokio::test]
async fn agent_log_rename_drift_fails_closed_before_and_after_alias() {
    let current = current_migrations();
    let legacy = legacy_migrations();
    let Some((_pg, fresh, pool)) = fixture("agent_log_rename_drift").await else {
        return;
    };
    migrate(&pool, &legacy, MigrateDirection::Up)
        .await
        .expect("apply pre-renumber chain");

    let mut tampered = current.clone();
    tamper(&mut tampered, "0047_agent_log_source_attribution");
    assert!(matches!(
        migrate(&pool, &tampered, MigrateDirection::Up).await,
        Err(MigrateError::Drift { .. })
    ));
    assert!(matches!(
        migrate_dry_run(&pool, &tampered).await,
        Err(MigrateError::Drift { .. })
    ));
    let recorded = recorded_versions(&pool).await;
    assert!(recorded.contains(&"0046_agent_log_source_attribution".to_owned()));
    assert!(!recorded.contains(&"0047_agent_log_source_attribution".to_owned()));

    migrate(&pool, &current, MigrateDirection::Up)
        .await
        .expect("upgrade unchanged agent-log chain");
    let mut tampered = current;
    tamper(&mut tampered, "0047_agent_log_source_attribution");
    assert!(matches!(
        migrate(&pool, &tampered, MigrateDirection::Up).await,
        Err(MigrateError::Drift { .. })
    ));
    assert!(matches!(
        migrate_dry_run(&pool, &tampered).await,
        Err(MigrateError::Drift { .. })
    ));

    fresh.destroy().await.expect("destroy database");
}
