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
