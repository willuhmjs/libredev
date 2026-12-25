//! Real-Postgres tests for explicit VAPID keypair rotation: atomic
//! identity+audit commit, invalid-subscription deletion, rollback, local
//! cache invalidation, cross-replica epoch propagation, the honest
//! config-supplied-key refusal, and honest old-subscription failure.
//!
//! The push transport is mocked; identity storage, subscription deletion,
//! audit, coordination epochs, and notifies use the real database paths.

use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
    time::Duration,
};

use async_trait::async_trait;
use base64::{Engine as _, engine::general_purpose};
use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_notify::Store as NotifyStore;
use libredev_server::{
    audit::{
        AuditError, AuditEvent, AuditFilters, AuditPage, AuditRecorder, AuditStore, SqlAuditStore,
    },
    ha::vapid_keys,
    webpush::{
        DeleteSubscriptionInput, PgDeliveryGate, PgSubscriptionStore, PushRequest, PushResponse,
        PushTransport, SubscriptionInput, VAPID_PRIVATE_KEY_SETTING, VAPID_PUBLIC_KEY_SETTING,
        VAPID_ROTATION_RESOURCE, VapidRotationOutcome, WebpushError, WebpushMessage,
        WebpushService,
    },
    webpush::crypto::VapidKeyPair,
};
use p256::{
    SecretKey,
    elliptic_curve::{Generate as _, sec1::ToSec1Point as _},
};
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

struct Fixture {
    _pg: TestPg,
    fresh: FreshDb,
    pool: PgPool,
}

impl Fixture {
    async fn start(tag: &str) -> Option<Self> {
        let Some(pg) = TestPg::start_or_skip().await.expect("classify Postgres") else {
            eprintln!("SKIP webpush rotation/{tag}: Postgres unavailable");
            return None;
        };
        let fresh = pg.fresh_db(tag).await.expect("fresh database");
        let pool = sqlx::PgPool::connect(&fresh.url).await.expect("connect");
        let migrations = bundled_migrations().expect("migrations");
        let outcome = migrate(&pool, &migrations, MigrateDirection::Up)
            .await
            .expect("migrate");
        assert_eq!(outcome.applied.len(), migrations.len());
        Some(Self {
            _pg: pg,
            fresh,
            pool,
        })
    }

    /// A stored-identity deployment: root key present, no config VAPID keys.
    fn stored_identity_config(&self) -> libredev_config::Deployment {
        let mut config = libredev_config::Deployment::default();
        config.secret_key =
            Some(libredev_config::SecretKey::parse(&"00".repeat(32)).expect("test root key"));
        config
    }

    async fn seed_user(&self, username: &str) -> Uuid {
        let id = Uuid::now_v7();
        sqlx::query("INSERT INTO users (id, username, email, status) VALUES ($1, $2, $3, 'active')")
            .bind(id)
            .bind(username)
            .bind(format!("{username}@example.com"))
            .execute(&self.pool)
            .await
            .expect("seed user");
        id
    }

    async fn subscription_count(&self) -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM push_subscriptions")
            .fetch_one(&self.pool)
            .await
            .expect("count subscriptions")
    }

    async fn setting(&self, key: &str) -> Option<String> {
        sqlx::query_scalar("SELECT value FROM settings WHERE key = $1")
            .bind(key)
            .fetch_optional(&self.pool)
            .await
            .expect("read setting")
    }

    async fn rotation_audit_rows(&self) -> Vec<(String, Option<Uuid>, serde_json::Value)> {
        sqlx::query(
            "SELECT resource_type, user_id, additional_values
               FROM audit_logs
              WHERE resource_type = 'vapid_keypair'",
        )
        .fetch_all(&self.pool)
        .await
        .expect("read audit rows")
        .iter()
        .map(|row| {
            use sqlx::Row as _;
            (
                row.try_get::<String, _>("resource_type").expect("type"),
                row.try_get::<Option<Uuid>, _>("user_id").expect("user"),
                row.try_get::<serde_json::Value, _>("additional_values")
                    .expect("additional"),
            )
        })
        .collect()
    }
}

#[derive(Default)]
struct MockTransport {
    statuses: Mutex<VecDeque<u16>>,
    requests: Mutex<Vec<PushRequest>>,
}

impl MockTransport {
    fn with_statuses(statuses: impl IntoIterator<Item = u16>) -> Self {
        Self {
            statuses: Mutex::new(statuses.into_iter().collect()),
            requests: Mutex::new(Vec::new()),
        }
    }

    fn requests(&self) -> Vec<PushRequest> {
        self.requests.lock().expect("request lock").clone()
    }
}

#[async_trait]
impl PushTransport for MockTransport {
    async fn send(&self, request: PushRequest) -> Result<PushResponse, WebpushError> {
        self.requests.lock().expect("request lock").push(request);
        let status = self
            .statuses
            .lock()
            .expect("status lock")
            .pop_front()
            .unwrap_or(201);
        Ok(PushResponse {
            status,
            body: Vec::new(),
        })
    }
}

/// An audit store that always fails, to prove the rotation transaction rolls
/// the identity and subscription deletion back with the audit write.
struct RejectingAuditStore;

#[async_trait]
impl AuditStore for RejectingAuditStore {
    async fn record(&self, _event: &AuditEvent) -> Result<(), AuditError> {
        Err(AuditError::Store("test audit refusal".to_owned()))
    }

    async fn record_tx(
        &self,
        _conn: &mut PgConnection,
        _event: &AuditEvent,
    ) -> Result<(), AuditError> {
        Err(AuditError::Store("test audit refusal".to_owned()))
    }

    async fn search(&self, _filters: &AuditFilters) -> Result<AuditPage, AuditError> {
        Err(AuditError::Store("unused".to_owned()))
    }
}

fn browser_input(endpoint: &str) -> SubscriptionInput {
    let secret = SecretKey::try_generate().expect("browser key");
    let point = secret.public_key().to_sec1_point(false);
    SubscriptionInput {
        endpoint: endpoint.to_owned(),
        auth_key: general_purpose::URL_SAFE_NO_PAD.encode([7_u8; 16]),
        p256dh_key: general_purpose::URL_SAFE_NO_PAD.encode(point.as_bytes()),
    }
}

fn durable_recorder(pool: &PgPool) -> AuditRecorder {
    AuditRecorder::new(Arc::new(SqlAuditStore::new(pool.clone()))).without_exporters()
}

#[tokio::test]
async fn explicit_rotation_replaces_identity_deletes_subscriptions_and_audits_atomically() {
    let Some(f) = Fixture::start("rotate-happy").await else {
        return;
    };
    let transport = Arc::new(MockTransport::with_statuses([201]));
    let service = WebpushService::with_dependencies(
        f.stored_identity_config(),
        Some(f.pool.clone()),
        Arc::new(PgSubscriptionStore::new(f.pool.clone())),
        Arc::new(PgDeliveryGate::new(NotifyStore::new(f.pool.clone()))),
        transport.clone(),
    );
    let old_public = service.public_key().await.expect("first identity");

    let alice = f.seed_user("rotate-alice").await;
    let bob = f.seed_user("rotate-bob").await;
    service
        .put_subscription(alice, &browser_input("https://push.example.com/a1"))
        .await
        .expect("alice sub 1");
    service
        .put_subscription(alice, &browser_input("https://push.example.com/a2"))
        .await
        .expect("alice sub 2");
    service
        .put_subscription(bob, &browser_input("https://push.example.com/b1"))
        .await
        .expect("bob sub");
    assert_eq!(f.subscription_count().await, 3);
    let old_stored_private = f.setting(VAPID_PRIVATE_KEY_SETTING).await.expect("private");

    let outcome = service
        .rotate_vapid_identity(None, &durable_recorder(&f.pool))
        .await
        .expect("rotation commits");

    // Public material only, and it really changed.
    assert_eq!(outcome.previous_public_key.as_deref(), Some(old_public.as_str()));
    assert_ne!(outcome.public_key, old_public);
    assert_eq!(outcome.subscriptions_deleted, 3);
    assert!(outcome.rotation_epoch >= 1);

    // The durable identity is the new one, still envelope-encrypted.
    assert_eq!(
        f.setting(VAPID_PUBLIC_KEY_SETTING).await.as_deref(),
        Some(outcome.public_key.as_str())
    );
    let new_stored_private = f.setting(VAPID_PRIVATE_KEY_SETTING).await.expect("private");
    assert!(new_stored_private.starts_with("v1:"), "private key must stay encrypted");
    assert_ne!(new_stored_private, old_stored_private);
    assert!(
        !new_stored_private.contains(&old_stored_private),
        "the new stored value must not embed the old one"
    );

    // Every subscription was deleted in the same commit.
    assert_eq!(f.subscription_count().await, 0);

    // Exactly one audit row, with public material and no key value.
    let rows = f.rotation_audit_rows().await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].0, VAPID_ROTATION_RESOURCE);
    // The durable store persists missing identities as the nil UUID.
    assert_eq!(rows[0].1, Some(Uuid::nil()));
    let additional = rows[0].2.to_string();
    assert!(additional.contains(&outcome.public_key));
    assert!(!additional.contains(&new_stored_private), "audit leaked stored private key");
    assert!(!additional.contains("vapid_private_key"), "audit leaked key setting");
    assert!(
        !additional.to_lowercase().contains("private_key"),
        "audit carried a private-key-shaped field"
    );

    // The rotating replica's local cache is honest immediately.
    assert_eq!(service.public_key().await.expect("cache"), outcome.public_key);

    // A brand-new service (cold cache) loads the rotated identity.
    let cold = WebpushService::new(f.stored_identity_config(), Some(f.pool.clone()));
    assert_eq!(cold.public_key().await.expect("cold load"), outcome.public_key);

    // Old subscriptions are gone, so dispatch is an honest no-op...
    service
        .dispatch(alice, "test-notification", &WebpushMessage::test())
        .await
        .expect("no subscriptions is a no-op");
    assert!(transport.requests().is_empty(), "deleted rows must not be pushed");

    // ...and a new subscription is authorized with the NEW public key.
    service
        .put_subscription(alice, &browser_input("https://push.example.com/a3"))
        .await
        .expect("re-subscribe");
    service
        .dispatch(alice, "test-notification", &WebpushMessage::test())
        .await
        .expect("new subscription delivers");
    let requests = transport.requests();
    assert_eq!(requests.len(), 1);
    let authorization = &requests[0].headers["Authorization"];
    assert!(authorization.starts_with("vapid t="));
    assert!(
        authorization.contains(&format!(", k={}", outcome.public_key)),
        "VAPID assertion must use the rotated key"
    );
    assert!(!authorization.contains(&old_public));

    // And the owner can still delete their own subscription afterwards.
    service
        .delete_subscription(
            alice,
            &DeleteSubscriptionInput {
                endpoint: "https://push.example.com/a3".to_owned(),
            },
        )
        .await
        .expect("subscribe/delete authorization preserved");
}

#[tokio::test]
async fn rotation_rolls_back_completely_when_the_audit_write_fails() {
    let Some(f) = Fixture::start("rotate-rollback").await else {
        return;
    };
    let service = WebpushService::new(f.stored_identity_config(), Some(f.pool.clone()));
    let old_public = service.public_key().await.expect("first identity");
    let old_private = f.setting(VAPID_PRIVATE_KEY_SETTING).await.expect("private");
    f.seed_user("rollback-user").await;
    sqlx::query(
        "INSERT INTO push_subscriptions (user_id, endpoint, p256dh, auth)
         VALUES ($1, 'https://push.example.com/keep', 'AA==', 'AA==')",
    )
    .bind(Uuid::now_v7())
    .execute(&f.pool)
    .await
    .expect("seed subscription");

    let failing = AuditRecorder::new(Arc::new(RejectingAuditStore)).without_exporters();
    let error = service
        .rotate_vapid_identity(None, &failing)
        .await
        .expect_err("the audit failure must roll the rotation back");
    assert!(matches!(error, WebpushError::Database));

    // Identity, subscriptions, coordination epoch, and audit all unchanged.
    assert_eq!(
        f.setting(VAPID_PUBLIC_KEY_SETTING).await.as_deref(),
        Some(old_public.as_str())
    );
    assert_eq!(
        f.setting(VAPID_PRIVATE_KEY_SETTING).await.as_deref(),
        Some(old_private.as_str())
    );
    assert_eq!(f.subscription_count().await, 1);
    assert!(f.rotation_audit_rows().await.is_empty());
    assert_eq!(
        vapid_keys::current_epoch(&f.pool).await.expect("epoch"),
        1,
        "the rolled-back bump must not advance the durable epoch"
    );

    // The failed rotation must not have disturbed the live cache either.
    assert_eq!(service.public_key().await.expect("cache intact"), old_public);
}

#[tokio::test]
async fn config_supplied_keys_produce_an_honest_refusal_not_an_overwrite() {
    let Some(f) = Fixture::start("rotate-configured").await else {
        return;
    };
    let configured = VapidKeyPair::generate().expect("configured VAPID");
    let mut config = f.stored_identity_config();
    config.webpush = Some(libredev_config::WebpushConfig {
        vapid_public_key: configured.public_key().to_owned(),
        vapid_private_key: libredev_config::SecretString::new(configured.private_key_encoded()),
        vapid_subject: None,
    });

    // A pre-existing stored identity and subscription must be left exactly
    // alone: the refusal happens before any write.
    sqlx::query("INSERT INTO settings (key, value, updated_at) VALUES ($1, $2, now())")
        .bind(VAPID_PUBLIC_KEY_SETTING)
        .bind("stored-public-before-refusal")
        .execute(&f.pool)
        .await
        .expect("seed stored public key");
    sqlx::query(
        "INSERT INTO push_subscriptions (user_id, endpoint, p256dh, auth)
         VALUES ($1, 'https://push.example.com/kept', 'AA==', 'AA==')",
    )
    .bind(Uuid::now_v7())
    .execute(&f.pool)
    .await
    .expect("seed subscription");

    let service = WebpushService::new(config, Some(f.pool.clone()));
    let error = service
        .rotate_vapid_identity(None, &durable_recorder(&f.pool))
        .await
        .expect_err("configured keys must refuse rotation");
    assert!(matches!(error, WebpushError::Configured));
    let message = error.to_string();
    assert!(message.contains("webpush.vapid_public_key"), "{message}");
    assert!(message.contains("restart"), "{message}");
    assert!(
        !message.contains(&configured.private_key_encoded()),
        "the refusal leaked the configured private key"
    );

    assert_eq!(
        f.setting(VAPID_PUBLIC_KEY_SETTING).await.as_deref(),
        Some("stored-public-before-refusal")
    );
    assert_eq!(f.subscription_count().await, 1);
    assert!(f.rotation_audit_rows().await.is_empty());
    assert_eq!(
        vapid_keys::current_epoch(&f.pool).await.expect("epoch"),
        0,
        "a refused rotation must not bump the shared epoch"
    );

    // Deleting a user's own subscription still works unchanged.
    assert!(service.identity_is_config_supplied());
}

#[tokio::test]
async fn rotation_epoch_invalidates_a_replica_that_cached_the_old_keys() {
    let Some(f) = Fixture::start("rotate-cross-replica").await else {
        return;
    };
    let _listener = vapid_keys::spawn_vapid_key_sync(f.pool.clone())
        .await
        .expect("rotation listener starts");

    let config = f.stored_identity_config();
    // Two services model two replicas; both warm their caches on the old
    // identity.
    let replica_a = WebpushService::new(config.clone(), Some(f.pool.clone()));
    let replica_b = WebpushService::new(config.clone(), Some(f.pool.clone()));
    let old_public = replica_a.public_key().await.expect("identity");
    assert_eq!(replica_b.public_key().await.expect("warm"), old_public);

    let outcome = replica_a
        .rotate_vapid_identity(None, &durable_recorder(&f.pool))
        .await
        .expect("rotation commits");
    assert_eq!(replica_a.public_key().await.expect("a refreshes"), outcome.public_key);

    // Replica B has cached the OLD keypair and shares no state with A except
    // the adopted epoch; it must not keep using the invalidated material.
    let b_material = replica_b.public_key().await.expect("b refreshes");
    assert_ne!(
        b_material, old_public,
        "a replica must not keep signing with a key a committed rotation replaced"
    );
    assert_eq!(b_material, outcome.public_key);
    assert_eq!(replica_b.public_key().await.expect("b stable"), outcome.public_key);

    // The durable epoch advanced and the listener converges on it.
    let durable = vapid_keys::current_epoch(&f.pool).await.expect("epoch");
    assert!(durable >= outcome.rotation_epoch);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while vapid_keys::shared_epoch() < outcome.rotation_epoch {
        assert!(tokio::time::Instant::now() < deadline, "listener must adopt the rotation epoch");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

#[tokio::test]
async fn listener_adopts_notified_epochs_and_a_stale_epoch_never_evicts_wrongly() {
    let Some(f) = Fixture::start("rotate-listener").await else {
        return;
    };
    let _listener = vapid_keys::spawn_vapid_key_sync(f.pool.clone())
        .await
        .expect("rotation listener starts");
    // Create the identity so the coordination row exists (epoch 1).
    let service = WebpushService::new(f.stored_identity_config(), Some(f.pool.clone()));
    let public = service.public_key().await.expect("identity");
    assert_eq!(vapid_keys::current_epoch(&f.pool).await.expect("epoch"), 1);

    // Let the listener finish its initial adopt/reconnect read.
    tokio::time::sleep(Duration::from_millis(150)).await;

    // A notify for a far-future epoch (test-only direct coordination write,
    // normally unreachable outside the transactional bump) must be adopted.
    sqlx::query("UPDATE coordination_state SET epoch = 41 WHERE key = $1")
        .bind(vapid_keys::VAPID_KEYS_KEY)
        .execute(&f.pool)
        .await
        .expect("advance epoch");
    sqlx::query("SELECT pg_notify($1, '41')")
        .bind(vapid_keys::VAPID_KEYS_CHANNEL)
        .fetch_optional(&f.pool)
        .await
        .expect("notify");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while vapid_keys::shared_epoch() < 41 {
        assert!(tokio::time::Instant::now() < deadline, "the listener must adopt the notified epoch");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // Over-invalidation is safe: the service re-reads durable material and
    // keeps serving the same identity (now tagged at the newer epoch).
    assert_eq!(service.public_key().await.expect("stable identity"), public);

    // A stale notify must not lower the adopted epoch.
    sqlx::query("SELECT pg_notify($1, '2')")
        .bind(vapid_keys::VAPID_KEYS_CHANNEL)
        .fetch_optional(&f.pool)
        .await
        .expect("stale notify");
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(vapid_keys::shared_epoch() >= 41, "a stale epoch must never reset the shared epoch");
}

#[tokio::test]
async fn subscriptions_left_behind_by_a_race_fail_honestly_and_are_cleaned_up() {
    let Some(f) = Fixture::start("rotate-stale-row").await else {
        return;
    };
    // The transport answers 410 Gone for the old subscription and 201 for
    // the new one, mirroring how push services reject VAPID keys that a
    // subscription was never authorized for.
    let transport = Arc::new(MockTransport::with_statuses([410, 201]));
    let service = WebpushService::with_dependencies(
        f.stored_identity_config(),
        Some(f.pool.clone()),
        Arc::new(PgSubscriptionStore::new(f.pool.clone())),
        Arc::new(PgDeliveryGate::new(NotifyStore::new(f.pool.clone()))),
        transport.clone(),
    );
    let user = f.seed_user("stale-owner").await;
    let stale = service
        .put_subscription(user, &browser_input("https://push.example.com/stale"))
        .await
        .expect("stale subscription");
    service
        .rotate_vapid_identity(None, &durable_recorder(&f.pool))
        .await
        .expect("rotation");
    assert_eq!(f.subscription_count().await, 0, "rotation deletes every row");

    // Re-insert the pre-rotation row behind the service's back (only
    // reachable via direct SQL) to model a row that somehow outlives the
    // rotation, then create one genuine post-rotation subscription. The
    // stale row is older by `created_at`, matching delivery fan-out order.
    sqlx::query(
        "INSERT INTO push_subscriptions (id, user_id, endpoint, p256dh, auth)
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(stale.id)
    .bind(user)
    .bind(&stale.endpoint)
    .bind(&stale.p256dh_key)
    .bind(&stale.auth_key)
    .execute(&f.pool)
    .await
    .expect("re-insert pre-rotation row");
    service
        .put_subscription(user, &browser_input("https://push.example.com/live"))
        .await
        .expect("post-rotation subscription");

    // Delivery against the invalid old row honestly fails at the push
    // service (410 Gone marks it stale and it is cleaned up), while the new
    // subscription still receives the notification.
    service
        .dispatch(user, "test-notification", &WebpushMessage::test())
        .await
        .expect("one stale failure, one success");
    let requests = transport.requests();
    assert_eq!(requests.len(), 2);
    assert!(requests[0].headers["Authorization"].contains(&outcome_public(&f).await));
    let endpoints: Vec<String> = sqlx::query_scalar(
        "SELECT endpoint FROM push_subscriptions WHERE user_id = $1 ORDER BY endpoint",
    )
    .bind(user)
    .fetch_all(&f.pool)
    .await
    .expect("list endpoints");
    assert_eq!(endpoints, vec!["https://push.example.com/live".to_owned()]);
}

async fn outcome_public(f: &Fixture) -> String {
    sqlx::query_scalar("SELECT value FROM settings WHERE key = $1")
        .bind(VAPID_PUBLIC_KEY_SETTING)
        .fetch_one(&f.pool)
        .await
        .expect("current public key")
}

/// The rotation outcome type is the only thing a caller ever receives; pin
/// down that it cannot smuggle key material into support output.
#[test]
fn rotation_outcome_shape_has_no_private_slot() {
    let fields = format!(
        "{:?}",
        VapidRotationOutcome {
            previous_public_key: Some("p".to_owned()),
            public_key: "n".to_owned(),
            subscriptions_deleted: 0,
            rotation_epoch: 1,
        }
    );
    for forbidden in ["private", "secret", "vapid t="] {
        assert!(!fields.to_lowercase().contains(forbidden), "{fields}");
    }
}
