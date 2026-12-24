//! Real-Postgres checks for the per-user appearance migrations: the original
//! 0029 columns and the additive 0055 accessibility extension.

use libredev_db::{FreshDb, MigrateDirection, Migration, TestPg, bundled_migrations, migrate};

async fn fixture(tag: &str) -> Option<(TestPg, FreshDb, sqlx::PgPool)> {
    let pg = match TestPg::start_or_skip().await {
        Ok(Some(pg)) => pg,
        Ok(None) => return None,
        Err(error) => panic!("postgres dependency failed: {error}"),
    };
    let fresh = pg.fresh_db(tag).await.expect("fresh database");
    let pool = fresh.pool().await.expect("pool");
    Some((pg, fresh, pool))
}

#[tokio::test]
async fn appearance_defaults_and_constraints_survive_existing_users() {
    const VERSION: &str = "0029_user_appearance";
    let all = bundled_migrations().expect("load bundled migrations");
    let pre: Vec<Migration> = all
        .iter()
        .filter(|migration| migration.version != VERSION)
        .cloned()
        .collect();
    let Some((_pg, fresh, pool)) = fixture("appearance-migration").await else {
        return;
    };

    // Simulate an account created before the appearance columns existed.
    migrate(&pool, &pre, MigrateDirection::Up)
        .await
        .expect("pre-appearance migrations");
    let user_id: String = sqlx::query_scalar(
        "INSERT INTO users (id, username, email, status) \
         VALUES (uuidv7(), 'appearance-legacy', 'appearance@example.test', 'active') \
         RETURNING id::text",
    )
    .fetch_one(&pool)
    .await
    .expect("legacy user");

    let outcome = migrate(&pool, &all, MigrateDirection::Up)
        .await
        .expect("apply appearance migration");
    assert!(outcome.applied.contains(&VERSION.to_owned()));
    let defaults: (String, String) =
        sqlx::query_as("SELECT theme_option, terminal_font FROM users WHERE id = $1::uuid")
            .bind(&user_id)
            .fetch_one(&pool)
            .await
            .expect("default appearance");
    assert_eq!(defaults, ("system".to_owned(), "jetbrains-mono".to_owned()));

    let invalid_theme = sqlx::query("UPDATE users SET theme_option = $1 WHERE id = $2::uuid")
        .bind("blue")
        .bind(&user_id)
        .execute(&pool)
        .await;
    assert!(invalid_theme.is_err(), "database accepted invalid theme");
    let invalid_font = sqlx::query("UPDATE users SET terminal_font = $1 WHERE id = $2::uuid")
        .bind("not-a-font")
        .bind(&user_id)
        .execute(&pool)
        .await;
    assert!(invalid_font.is_err(), "database accepted invalid font");

    fresh.destroy().await.expect("destroy database");
}

/// Version of the additive accessibility migration under test; 0054 went to
/// the connection-audit lane (see `reports/appearance-accessibility-lane.md`),
/// so this is the next claimed prefix and the backfill cut point.
const ACCESSIBILITY_VERSION: &str = "0055_appearance_accessibility";

/// Pre-0055 rows must gain the pinned backfill: `system` becomes sync mode,
/// `light`/`dark` become single mode, and both slots get the defaults that
/// reproduce the exact rendered colors with the size left unset.
#[tokio::test]
async fn accessibility_backfill_maps_theme_option_to_modes_and_slots() {
    let all = bundled_migrations().expect("load bundled migrations");
    let pre: Vec<Migration> = all
        .iter()
        .filter(|migration| migration.version.as_str() < ACCESSIBILITY_VERSION)
        .cloned()
        .collect();
    assert!(
        pre.iter().any(|migration| migration.version == "0029_user_appearance"),
        "the appearance columns must exist before the backfill"
    );
    let Some((_pg, fresh, pool)) = fixture("appearance-backfill").await else {
        return;
    };

    migrate(&pool, &pre, MigrateDirection::Up)
        .await
        .expect("pre-accessibility migrations");
    for (username, theme_option) in [
        ("legacy-system", "system"),
        ("legacy-light", "light"),
        ("legacy-dark", "dark"),
    ] {
        sqlx::query(
            "INSERT INTO users (id, username, email, status, theme_option) \
             VALUES (uuidv7(), $1, $1 || '@example.test', 'active', $2)",
        )
        .bind(username)
        .bind(theme_option)
        .execute(&pool)
        .await
        .expect("legacy user");
    }

    let outcome = migrate(&pool, &all, MigrateDirection::Up)
        .await
        .expect("apply accessibility migration");
    assert!(outcome.applied.contains(&ACCESSIBILITY_VERSION.to_owned()));

    let rows: Vec<(String, String, String, String, Option<i16>)> = sqlx::query_as(
        "SELECT username, theme_mode, theme_light, theme_dark, terminal_font_size \
         FROM users ORDER BY username",
    )
    .fetch_all(&pool)
    .await
    .expect("backfilled accessibility state");
    assert_eq!(
        rows,
        vec![
            (
                "legacy-dark".to_owned(),
                "single".to_owned(),
                "light".to_owned(),
                "dark".to_owned(),
                None,
            ),
            (
                "legacy-light".to_owned(),
                "single".to_owned(),
                "light".to_owned(),
                "dark".to_owned(),
                None,
            ),
            (
                "legacy-system".to_owned(),
                "sync".to_owned(),
                "light".to_owned(),
                "dark".to_owned(),
                None,
            ),
        ]
    );

    // Rows created after the migration keep the shared-type default shape:
    // single mode with unset slots (the API coalesces them) and no size.
    sqlx::query(
        "INSERT INTO users (id, username, email, status) \
         VALUES (uuidv7(), 'post-migration', 'post@example.test', 'active')",
    )
    .execute(&pool)
    .await
    .expect("post-migration user");
    let fresh_row: (String, Option<String>, Option<String>, Option<i16>) = sqlx::query_as(
        "SELECT theme_mode, theme_light, theme_dark, terminal_font_size \
         FROM users WHERE username = 'post-migration'",
    )
    .fetch_one(&pool)
    .await
    .expect("post-migration defaults");
    assert_eq!(
        fresh_row,
        ("single".to_owned(), None, None, None),
        "new accounts default to single mode with unset slots and size"
    );

    fresh.destroy().await.expect("destroy database");
}

/// The migration's CHECK constraints are the storage-side twin of the API
/// vocabulary and bounds.
#[tokio::test]
async fn accessibility_columns_enforce_mode_palette_and_size_constraints() {
    let Some((_pg, fresh, pool)) = fixture("appearance-constraints").await else {
        return;
    };
    migrate(
        &pool,
        &bundled_migrations().expect("load bundled migrations"),
        MigrateDirection::Up,
    )
    .await
    .expect("migrate");
    let user_id: String = sqlx::query(
        "INSERT INTO users (id, username, email, status) \
         VALUES (uuidv7(), 'constrained', 'constrained@example.test', 'active') \
         RETURNING id::text",
    )
    .fetch_one(&pool)
    .await
    .expect("user");

    for invalid_mode in ["duo", "auto", ""] {
        let rejected = sqlx::query("UPDATE users SET theme_mode = $1 WHERE id = $2::uuid")
            .bind(invalid_mode)
            .bind(&user_id)
            .execute(&pool)
            .await;
        assert!(rejected.is_err(), "database accepted mode {invalid_mode}");
    }
    for invalid_palette in ["neon", "solarized-medium", "light-dark"] {
        let rejected = sqlx::query("UPDATE users SET theme_light = $1 WHERE id = $2::uuid")
            .bind(invalid_palette)
            .bind(&user_id)
            .execute(&pool)
            .await;
        assert!(
            rejected.is_err(),
            "database accepted light slot {invalid_palette}"
        );
        let rejected = sqlx::query("UPDATE users SET theme_dark = $1 WHERE id = $2::uuid")
            .bind(invalid_palette)
            .bind(&user_id)
            .execute(&pool)
            .await;
        assert!(
            rejected.is_err(),
            "database accepted dark slot {invalid_palette}"
        );
    }
    // Slots stay nullable so a single-mode account can keep "never chosen".
    sqlx::query("UPDATE users SET theme_light = 'high-contrast-light', theme_dark = NULL \
                 WHERE id = $1::uuid")
        .bind(&user_id)
        .execute(&pool)
        .await
        .expect("nullable slot");

    for rejected_size in [7i16, 33, 0, -1] {
        let rejected = sqlx::query("UPDATE users SET terminal_font_size = $1 WHERE id = $2::uuid")
            .bind(rejected_size)
            .bind(&user_id)
            .execute(&pool)
            .await;
        assert!(
            rejected.is_err(),
            "database accepted font size {rejected_size}"
        );
    }
    for accepted_size in [Some(8i16), Some(13), Some(32), None] {
        sqlx::query("UPDATE users SET terminal_font_size = $1 WHERE id = $2::uuid")
            .bind(accepted_size)
            .bind(&user_id)
            .execute(&pool)
            .await
            .unwrap_or_else(|error| {
                panic!("database rejected font size {accepted_size:?}: {error}")
            });
    }

    fresh.destroy().await.expect("destroy database");
}
