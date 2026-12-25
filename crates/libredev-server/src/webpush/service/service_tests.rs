use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
};

use base64::engine::general_purpose;
use libredev_config::{Deployment, SecretString, WebpushConfig};
use libredev_notify::{Delivered, Method};
use p256::{
    SecretKey,
    elliptic_curve::{Generate as _, sec1::ToSec1Point as _},
};
use serde_json::json;
use uuid::Uuid;

use super::*;
use crate::audit::{AuditRecorder, InMemoryStore};

#[derive(Default)]
struct MemorySubscriptions {
    rows: Mutex<Vec<StoredSubscription>>,
}

#[async_trait]
impl SubscriptionStore for MemorySubscriptions {
    async fn list(&self, user_id: Uuid) -> Result<Vec<StoredSubscription>, WebpushError> {
        Ok(self
            .rows
            .lock()
            .expect("subscription lock")
            .iter()
            .filter(|row| row.user_id == user_id)
            .cloned()
            .collect())
    }

    async fn upsert(
        &self,
        subscription: &StoredSubscription,
    ) -> Result<StoredSubscription, WebpushError> {
        let mut rows = self.rows.lock().expect("subscription lock");
        if let Some(existing) = rows.iter_mut().find(|row| {
            row.user_id == subscription.user_id && row.endpoint == subscription.endpoint
        }) {
            *existing = StoredSubscription {
                id: existing.id,
                ..subscription.clone()
            };
            return Ok(existing.clone());
        }
        let stored = StoredSubscription {
            id: Uuid::now_v7(),
            ..subscription.clone()
        };
        rows.push(stored.clone());
        Ok(stored)
    }

    async fn delete(&self, user_id: Uuid, endpoint: &str) -> Result<bool, WebpushError> {
        let mut rows = self.rows.lock().expect("subscription lock");
        let before = rows.len();
        rows.retain(|row| !(row.user_id == user_id && row.endpoint == endpoint));
        Ok(rows.len() != before)
    }

    async fn delete_many(&self, user_id: Uuid, ids: &[Uuid]) -> Result<(), WebpushError> {
        self.rows
            .lock()
            .expect("subscription lock")
            .retain(|row| row.user_id != user_id || !ids.contains(&row.id));
        Ok(())
    }
}

struct MemoryGate {
    state: Mutex<DeliveryState>,
}

impl MemoryGate {
    fn new(state: DeliveryState) -> Self {
        Self {
            state: Mutex::new(state),
        }
    }

    fn set(&self, state: DeliveryState) {
        *self.state.lock().expect("gate lock") = state;
    }
}

#[async_trait]
impl DeliveryGate for MemoryGate {
    async fn state(
        &self,
        _user_id: Uuid,
        _template_name: &str,
    ) -> Result<DeliveryState, WebpushError> {
        Ok(*self.state.lock().expect("gate lock"))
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

fn browser_keys() -> (String, String) {
    let secret = SecretKey::try_generate().expect("browser key");
    let point = secret.public_key().to_sec1_point(false);
    (
        general_purpose::URL_SAFE_NO_PAD.encode([7_u8; 16]),
        general_purpose::URL_SAFE_NO_PAD.encode(point.as_bytes()),
    )
}

fn input(endpoint: &str) -> SubscriptionInput {
    let (auth_key, p256dh_key) = browser_keys();
    SubscriptionInput {
        endpoint: endpoint.to_owned(),
        auth_key,
        p256dh_key,
    }
}

fn make_service(
    statuses: impl IntoIterator<Item = u16>,
    gate_state: DeliveryState,
) -> (
    WebpushService,
    Arc<MemorySubscriptions>,
    Arc<MemoryGate>,
    Arc<MockTransport>,
) {
    let vapid = VapidKeyPair::generate().expect("VAPID key");
    let mut config = Deployment::default();
    config.webpush = Some(WebpushConfig {
        vapid_public_key: vapid.public_key().to_owned(),
        vapid_private_key: SecretString::new(vapid.private_key_encoded()),
        vapid_subject: Some("mailto:push@example.com".to_owned()),
    });
    let subscriptions = Arc::new(MemorySubscriptions::default());
    let gate = Arc::new(MemoryGate::new(gate_state));
    let transport = Arc::new(MockTransport::with_statuses(statuses));
    let service = WebpushService::with_dependencies(
        config,
        None,
        subscriptions.clone(),
        gate.clone(),
        transport.clone(),
    );
    (service, subscriptions, gate, transport)
}

async fn add_subscription(
    store: &MemorySubscriptions,
    user_id: Uuid,
    endpoint: &str,
) -> StoredSubscription {
    store
        .upsert(&StoredSubscription::from_input(user_id, &input(endpoint)))
        .await
        .expect("insert subscription")
}

#[tokio::test]
async fn dispatch_encrypts_payload_and_signs_vapid_request() {
    let (service, store, _gate, transport) = make_service([201], DeliveryState::Allowed);
    let user = Uuid::now_v7();
    add_subscription(&store, user, "https://push.example.com/one").await;
    service
        .dispatch(user, "test-notification", &WebpushMessage::test())
        .await
        .expect("dispatch");
    let requests = transport.requests();
    assert_eq!(requests.len(), 1);
    let request = &requests[0];
    assert_eq!(request.headers["Content-Encoding"], "aes128gcm");
    assert!(request.headers["Authorization"].starts_with("vapid t="));
    assert_eq!(request.body.len() > 86, true);
    assert_eq!(&request.body[16..20], &4096_u32.to_be_bytes());
    assert_eq!(request.body[20], 65);
    assert!(!String::from_utf8_lossy(&request.body).contains("It's working!"));
}

#[tokio::test]
async fn temporary_failures_retry_and_stale_rows_are_cleaned_up() {
    let (service, store, _gate, transport) = make_service([503, 201], DeliveryState::Allowed);
    let user = Uuid::now_v7();
    add_subscription(&store, user, "https://push.example.com/one").await;
    add_subscription(&store, user, "https://push.example.com/two").await;
    let error = service
        .dispatch(user, "test-notification", &WebpushMessage::test())
        .await
        .expect_err("one temporary failure must retry");
    assert!(matches!(error, WebpushError::Temporary(_)));
    assert_eq!(transport.requests().len(), 2);

    let (service, store, _gate, _transport) = make_service([410, 201], DeliveryState::Allowed);
    let stale = add_subscription(&store, user, "https://push.example.com/stale").await;
    add_subscription(&store, user, "https://push.example.com/live").await;
    service
        .dispatch(user, "test-notification", &WebpushMessage::test())
        .await
        .expect("one live subscription succeeds");
    assert!(
        store
            .list(user)
            .await
            .expect("list")
            .iter()
            .all(|row| row.id != stale.id),
        "410 subscription must be removed even when a sibling succeeds"
    );
}

#[tokio::test]
async fn pause_and_opt_out_stop_every_push_path() {
    let (service, store, gate, transport) = make_service([201], DeliveryState::Paused);
    let user = Uuid::now_v7();
    add_subscription(&store, user, "https://push.example.com/one").await;
    assert!(matches!(
        service
            .dispatch(user, "test-notification", &WebpushMessage::test())
            .await,
        Err(WebpushError::Paused)
    ));
    assert!(matches!(
        service
            .test_subscription(user, &input("https://push.example.com/one"))
            .await,
        Err(WebpushError::Paused)
    ));
    assert!(transport.requests().is_empty());

    gate.set(DeliveryState::Disabled);
    assert!(matches!(
        service
            .dispatch(user, "test-notification", &WebpushMessage::test())
            .await,
        Err(WebpushError::Disabled)
    ));
    assert!(transport.requests().is_empty());

    gate.set(DeliveryState::Allowed);
    let delivered = Delivered {
        id: Uuid::now_v7(),
        user_id: user,
        method: Method::Inbox,
        targets: vec![],
        payload: json!({
            "notification": { "name": "test-notification" },
            "title": "title",
            "body": "body",
            "data": { "url": "/notifications" }
        }),
    };
    gate.set(DeliveryState::Paused);
    assert!(matches!(
        service.deliver_message(&delivered).await,
        Err(libredev_notify::DeliverError::Deferred(_))
    ));
    gate.set(DeliveryState::Disabled);
    assert!(matches!(
        service.deliver_message(&delivered).await,
        Err(libredev_notify::DeliverError::Inhibited(_))
    ));
}

#[tokio::test]
async fn subscription_delete_cannot_cross_owner_boundary() {
    let (service, store, _gate, _transport) = make_service([201], DeliveryState::Allowed);
    let owner = Uuid::now_v7();
    let other = Uuid::now_v7();
    let endpoint = "https://push.example.com/shared";
    add_subscription(&store, other, endpoint).await;
    let error = service
        .delete_subscription(
            owner,
            &DeleteSubscriptionInput {
                endpoint: endpoint.to_owned(),
            },
        )
        .await
        .expect_err("foreign endpoint must not be deleted");
    assert!(matches!(error, WebpushError::NotFound));
    assert_eq!(store.list(other).await.expect("other rows").len(), 1);
}

#[test]
fn oversized_notification_payload_is_permanent() {
    let message = WebpushMessage {
        title: "title".to_owned(),
        body: "x".repeat(super::super::crypto::MAX_PLAINTEXT_LEN),
        icon: String::new(),
        tag: String::new(),
        data: json!({}),
    };
    assert!(matches!(message.to_vec(), Err(WebpushError::Permanent(_))));
}

/// Config-supplied VAPID keys take precedence over the stored identity, so
/// rotation must honestly refuse with a configuration/restart requirement
/// instead of silently doing nothing or overwriting a value that would then
/// be ignored.
#[tokio::test]
async fn rotation_refuses_a_config_supplied_identity() {
    let (service, _store, _gate, _transport) = make_service([201], DeliveryState::Allowed);
    assert!(service.identity_is_config_supplied());
    let recorder = AuditRecorder::new(Arc::new(InMemoryStore::new()));

    let error = service
        .rotate_vapid_identity(None, &recorder)
        .await
        .expect_err("configured keys must refuse rotation");
    assert!(matches!(error, WebpushError::Configured));

    // The refusal is the honest operator instruction: name the settings and
    // the restart, and never echo the configured key value.
    let message = error.to_string();
    assert!(message.contains("webpush.vapid_public_key"));
    assert!(message.contains("webpush.vapid_private_key"));
    assert!(message.contains("restart"));
    let configured_private = service
        .config
        .webpush
        .as_ref()
        .expect("webpush config")
        .vapid_private_key
        .reveal()
        .to_owned();
    assert!(!configured_private.is_empty());
    assert!(
        !message.contains(&configured_private),
        "the refusal leaked the configured private key"
    );

    // The refusal changed nothing: the configured identity keeps serving.
    assert_eq!(
        service.public_key().await.expect("public key"),
        service
            .config
            .webpush
            .as_ref()
            .expect("webpush config")
            .vapid_public_key
    );
}

#[tokio::test]
async fn rotation_reports_unavailable_without_a_database() {
    let mut config = Deployment::default();
    config.secret_key = Some(libredev_config::SecretKey::parse(&"00".repeat(32)).expect("root"));
    let service = WebpushService::with_dependencies(
        config,
        None,
        Arc::new(MemorySubscriptions::default()),
        Arc::new(MemoryGate::new(DeliveryState::Allowed)),
        Arc::new(MockTransport::default()),
    );
    let recorder = AuditRecorder::new(Arc::new(InMemoryStore::new()));
    let error = service
        .rotate_vapid_identity(None, &recorder)
        .await
        .expect_err("a stored identity needs the database to rotate");
    assert!(matches!(error, WebpushError::Unavailable(_)));
}

#[tokio::test]
async fn rotation_reports_unavailable_without_a_database_even_without_root_key() {
    // A deployment with no config identity, no pool, and no root key must
    // fail closed with an honest availability error whose text carries no
    // key material of any kind.
    let service = WebpushService::with_dependencies(
        Deployment::default(),
        None,
        Arc::new(MemorySubscriptions::default()),
        Arc::new(MemoryGate::new(DeliveryState::Allowed)),
        Arc::new(MockTransport::default()),
    );
    let recorder = AuditRecorder::new(Arc::new(InMemoryStore::new()));
    let error = service
        .rotate_vapid_identity(None, &recorder)
        .await
        .expect_err("no database, no rotation");
    let message = error.to_string();
    assert!(matches!(error, WebpushError::Unavailable(_)));
    assert!(!message.contains("private"), "error leaked key language: {message}");
}

#[test]
fn rotation_outcome_carries_public_material_only() {
    let outcome = VapidRotationOutcome {
        previous_public_key: Some("previous-public".to_owned()),
        public_key: "new-public".to_owned(),
        subscriptions_deleted: 7,
        rotation_epoch: 3,
    };
    let rendered = format!("{outcome:?}");
    assert!(rendered.contains("new-public"));
    // The struct has no field that could ever carry private key material.
    assert!(!rendered.to_lowercase().contains("private"));
}

#[test]
fn rotation_audit_event_records_public_material_and_actor() {
    let actor = Uuid::now_v7();
    let outcome = VapidRotationOutcome {
        previous_public_key: None,
        public_key: "new-public".to_owned(),
        subscriptions_deleted: 4,
        rotation_epoch: 1,
    };
    let event = rotation_audit_event(Some(actor), &outcome);
    assert_eq!(event.user_id, Some(actor));
    assert_eq!(event.resource_type.as_str(), VAPID_ROTATION_RESOURCE);
    assert_eq!(event.resource_id, "deployment");
    assert_eq!(event.description, "unknown wrote vapid keypair deployment");

    let wire = serde_json::to_value(&event).expect("audit wire");
    assert_eq!(wire["additional_fields"]["public_key"], json!("new-public"));
    assert_eq!(wire["additional_fields"]["previous_public_key"], json!(null));
    assert_eq!(wire["additional_fields"]["subscriptions_deleted"], json!(4));
    assert_eq!(wire["additional_fields"]["rotation_epoch"], json!(1));
    let serialized = wire.to_string();
    assert!(!serialized.contains("vapid_private_key"));
    assert!(!serialized.to_lowercase().contains("private"));
}

#[test]
fn cached_vapid_identity_follows_the_shared_rotation_epoch() {
    let keys = VapidKeyPair::generate().expect("VAPID identity");
    let entry = CachedVapidIdentity {
        keys: keys.clone(),
        generation: 4,
    };
    assert!(entry.is_current(3), "a newer cache beats an older epoch");
    assert!(entry.is_current(4), "a cache tagged at the epoch is current");
    assert!(
        !entry.is_current(5),
        "a committed rotation must invalidate older cached material"
    );

    // A config-supplied identity is only changed by removing the settings
    // and restarting, so rotation epochs never invalidate it.
    let configured = CachedVapidIdentity {
        keys,
        generation: CONFIGURED_VAPID_GENERATION,
    };
    assert!(configured.is_current(u64::MAX));
}

#[test]
fn stored_vapid_cache_survives_config_precedence_markers() {
    // The configured identity carries the sentinel generation by
    // construction; assert the constant is the top of the domain so no
    // coordination epoch (which starts at 1) can ever evict it.
    assert_eq!(CONFIGURED_VAPID_GENERATION, u64::MAX);
}
