//! Focused Postgres contract for the closed fleet-notifications gate.

use std::sync::Arc;

use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_notify::{
    DeliveryState, Dispatcher, DispatcherConfig, EnqueueRequest, Method, NewTemplate, RecordingChannel,
    Store,
};
use uuid::Uuid;

struct Ctx {
    _pg: TestPg,
    fresh: FreshDb,
    pool: sqlx::PgPool,
}

impl Ctx {
    async fn start() -> Option<Self> {
        let Some(pg) = TestPg::start_or_skip()
            .await
            .expect("classify test Postgres availability")
        else {
            return None;
        };
        let fresh = pg.fresh_db("static_experiments").await.expect("fresh database");
        let pool = fresh.pool().await.expect("connect pool");
        let migrations = bundled_migrations().expect("load migrations");
        let outcome = migrate(&pool, &migrations, MigrateDirection::Up).await.expect("migrate");
        assert_eq!(outcome.applied.len(), migrations.len());
        Some(Self {
            _pg: pg,
            fresh,
            pool,
        })
    }

    async fn finish(self) {
        self.pool.close().await;
        self.fresh.destroy().await.expect("drop test database");
    }

    async fn user(&self) -> Uuid {
        sqlx::query_scalar::<_, Uuid>(
            "INSERT INTO users (username, name, email) VALUES ($1, $2, $3) RETURNING id",
        )
        .bind("static-experiments")
        .bind("Static Experiments")
        .bind("static-experiments@example.invalid")
        .fetch_one(&self.pool)
        .await
        .expect("insert user")
    }

    async fn template(&self, store: &Store) {
        store
            .put_template(&NewTemplate {
                name: "static-experiment-test",
                title_template: "Static test",
                body_template: "Static test body",
                group_name: "Workspace Events",
                methods: &[Method::Inbox],
                enabled_by_default: true,
            })
            .await
            .expect("put template");
    }
}

#[tokio::test]
async fn disabled_store_is_a_noop_and_enabled_store_preserves_delivery() {
    let Some(ctx) = Ctx::start().await else {
        return;
    };
    let user = ctx.user().await;
    let enabled = Store::new(ctx.pool.clone()).with_fleet_notifications_enabled(true);
    ctx.template(&enabled).await;
    let disabled = Store::new(ctx.pool.clone()).with_fleet_notifications_enabled(false);

    assert_eq!(
        disabled.delivery_state(user, "static-experiment-test").await.expect("gate"),
        DeliveryState::Paused
    );
    let no_rows = disabled
        .enqueue(&EnqueueRequest::new(user, "static-experiment-test"))
        .await
        .expect("disabled enqueue is a no-op");
    assert!(no_rows.is_empty());
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM notification_messages")
        .fetch_one(&ctx.pool)
        .await
        .expect("count messages");
    assert_eq!(count, 0);

    // Queue while enabled, then prove a disabled dispatcher neither leases nor
    // delivers it. An enabled dispatcher on the same database still delivers.
    let queued = enabled
        .enqueue(&EnqueueRequest::new(user, "static-experiment-test"))
        .await
        .expect("enabled enqueue");
    assert_eq!(queued.len(), 1);
    let recorder = RecordingChannel::new(Method::Inbox);
    let disabled_dispatcher = Dispatcher::new(disabled, DispatcherConfig::default())
        .with_channel(Arc::new(recorder.clone()));
    let report = disabled_dispatcher.tick().await.expect("disabled tick");
    assert_eq!(report, libredev_notify::TickReport::default());
    assert_eq!(recorder.count(), 0);
    let status: String = sqlx::query_scalar(
        "SELECT status FROM notification_messages WHERE id = $1",
    )
    .bind(queued[0])
    .fetch_one(&ctx.pool)
    .await
    .expect("pending row");
    assert_eq!(status, "pending");

    let enabled_dispatcher = Dispatcher::new(enabled, DispatcherConfig::default())
        .with_channel(Arc::new(recorder.clone()));
    let report = enabled_dispatcher.tick().await.expect("enabled tick");
    assert_eq!(report.delivered, 1);
    assert_eq!(recorder.count(), 1);
    ctx.finish().await;
}
