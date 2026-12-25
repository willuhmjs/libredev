//! Durable Web Push subscriptions, VAPID key storage, and push delivery.
//!
//! The HTTP routes and the notifier adapter share this service. Subscription
//! reads and deletes are always scoped by `user_id`; delivery checks the same
//! deployment pause and per-template preference gate as the other channels.
//!
//! The durable VAPID identity is created on first use, replaced only through
//! the explicit confirmed rotation flow
//! ([`WebpushService::rotate_vapid_identity`]), and invalidated across
//! replicas through the shared `vapid_keys` epoch in [`crate::ha::vapid_keys`].
//! Config-supplied keys take precedence over the stored identity and make
//! rotation an honest restart requirement rather than a silent overwrite.
//! Private key material has no path into errors, logs, audit events, or
//! [`Debug`](std::fmt::Debug) output.

use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv4Addr},
    sync::Arc,
    time::Duration,
};

use async_trait::async_trait;
use base64::{Engine as _, engine::general_purpose};
use libredev_config::Deployment;
use libredev_crypto::envelope::{Context, Envelope, Keyring, Purpose};
use libredev_notify::{Delivered, DeliveryState, Store as NotifyStore};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::PgPool;
use thiserror::Error;
use url::Url;
use uuid::Uuid;

use super::crypto::{CryptoError, VapidKeyPair, decode_subscription_keys, encrypt_payload};
use crate::audit::{AuditAction, AuditEvent, AuditRecorder, AuditResource, SqlAuditStore};
use crate::ha::vapid_keys;

pub const VAPID_PUBLIC_KEY_SETTING: &str = "webpush_vapid_public_key";
pub const VAPID_PRIVATE_KEY_SETTING: &str = "webpush_vapid_private_key";
/// `AuditResourceType` wire name for deployment VAPID identity changes. It is
/// an extension resource type (`AuditResourceType::Other`), so the audit trail
/// records rotations without touching the built-in resource catalog.
pub const VAPID_ROTATION_RESOURCE: &str = "vapid_keypair";
const MAX_ENDPOINT_LEN: usize = 4096;
const MAX_RESPONSE_BODY_BYTES: usize = 64 * 1024;
const PUSH_TIMEOUT: Duration = Duration::from_secs(30);
/// Transaction-scoped advisory lock guarding every durable VAPID identity
/// transition: first generation, explicit rotation, and the consistent
/// epoch+identity snapshot read.
const VAPID_ADVISORY_LOCK: i64 = 0x4c49_4245_5750_5001;
/// Generation tag for a config-supplied keypair. Configuration material
/// cannot change while the process runs — rotating away from it requires the
/// operator to remove the settings and restart (and rotation refuses while
/// configuration supplies keys) — so no shared rotation epoch may invalidate
/// it.
const CONFIGURED_VAPID_GENERATION: u64 = u64::MAX;

/// A Web Push failure safe to return through the API or notifier. Messages
/// intentionally omit endpoints, subscription keys, and response bodies.
#[derive(Debug, Error)]
pub enum WebpushError {
    #[error("invalid Web Push request: {0}")]
    Validation(String),
    #[error("Web Push subscription not found")]
    NotFound,
    #[error("Web Push is unavailable: {0}")]
    Unavailable(String),
    #[error("notification delivery is paused")]
    Paused,
    #[error("recipient disabled this notification template")]
    Disabled,
    #[error("temporary Web Push delivery failure: {0}")]
    Temporary(String),
    #[error("permanent Web Push delivery failure: {0}")]
    Permanent(String),
    #[error("Web Push cryptographic configuration failed: {0}")]
    Crypto(#[from] CryptoError),
    #[error(
        "the VAPID identity is supplied by deployment configuration, which takes precedence \
         over the stored identity; remove webpush.vapid_public_key and \
         webpush.vapid_private_key from the configuration and restart the server to manage \
         the VAPID identity as stored, rotatable key material"
    )]
    Configured,
    #[error("Web Push database operation failed")]
    Database,
}

/// Browser subscription JSON accepted by the subscription routes.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubscriptionInput {
    pub endpoint: String,
    #[serde(alias = "auth")]
    pub auth_key: String,
    #[serde(alias = "p256dh")]
    pub p256dh_key: String,
}

/// Delete subscription JSON. The endpoint is the idempotency/ownership key.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeleteSubscriptionInput {
    pub endpoint: String,
}

/// One durable subscription row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredSubscription {
    pub id: Uuid,
    pub user_id: Uuid,
    pub endpoint: String,
    pub auth_key: String,
    pub p256dh_key: String,
}

impl StoredSubscription {
    fn from_input(user_id: Uuid, input: &SubscriptionInput) -> Self {
        Self {
            id: Uuid::nil(),
            user_id,
            endpoint: input.endpoint.clone(),
            auth_key: input.auth_key.clone(),
            p256dh_key: input.p256dh_key.clone(),
        }
    }
}

/// Storage seam used by the service and its tests. Production uses Postgres;
/// all methods take the owner id explicitly to make cross-owner deletion
/// impossible at the query boundary.
#[async_trait]
pub trait SubscriptionStore: Send + Sync {
    async fn list(&self, user_id: Uuid) -> Result<Vec<StoredSubscription>, WebpushError>;
    async fn upsert(
        &self,
        subscription: &StoredSubscription,
    ) -> Result<StoredSubscription, WebpushError>;
    async fn delete(&self, user_id: Uuid, endpoint: &str) -> Result<bool, WebpushError>;
    async fn delete_many(&self, user_id: Uuid, ids: &[Uuid]) -> Result<(), WebpushError>;
}

/// Delivery-gate seam. The production implementation delegates to the shared
/// notifier store, so Web Push cannot drift from pause/preference behavior.
#[async_trait]
pub trait DeliveryGate: Send + Sync {
    async fn state(
        &self,
        user_id: Uuid,
        template_name: &str,
    ) -> Result<DeliveryState, WebpushError>;
}

/// One encrypted push request passed to a transport.
#[derive(Clone)]
pub struct PushRequest {
    pub endpoint: Url,
    pub body: Vec<u8>,
    pub headers: BTreeMap<String, String>,
}

impl std::fmt::Debug for PushRequest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PushRequest")
            .field("endpoint", &"<redacted>")
            .field("body_bytes", &self.body.len())
            .field("headers", &self.headers.keys().collect::<Vec<_>>())
            .finish()
    }
}

/// A bounded push-service response. Response bodies are never included in
/// delivery errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PushResponse {
    pub status: u16,
    pub body: Vec<u8>,
}

#[async_trait]
pub trait PushTransport: Send + Sync {
    async fn send(&self, request: PushRequest) -> Result<PushResponse, WebpushError>;
}

/// Production HTTPS transport. Endpoints are attacker-influenced (browser
/// subscriptions), so every delivery resolves through the shared address
/// policy [`crate::net::validated_dial`] (public addresses only — no private
/// escape hatch), pins the one-shot client to the full validated address set
/// (`resolve_to_addrs`) so screening and connect are one atomic decision and
/// the connect path never re-resolves the host (DNS-rebinding closed), and
/// disables redirects and proxies. Response reads are bounded.
#[derive(Debug, Default, Clone, Copy)]
pub struct ReqwestPushTransport;

#[async_trait]
impl PushTransport for ReqwestPushTransport {
    async fn send(&self, request: PushRequest) -> Result<PushResponse, WebpushError> {
        validate_endpoint(request.endpoint.as_str())?;
        let dial = crate::net::validated_dial(&request.endpoint, false)
            .await
            .map_err(|reason| {
                // Keep the existing error surface: resolver failures are
                // retryable, address-policy refusals are permanent.
                if reason.starts_with("DNS resolution failed") {
                    WebpushError::Temporary("could not resolve push endpoint".to_owned())
                } else {
                    WebpushError::Validation(
                        "push endpoint resolved only to a non-public address".to_owned(),
                    )
                }
            })?;
        let mut builder = reqwest::Client::builder()
            .timeout(PUSH_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .https_only(true)
            .no_proxy();
        if let Some(host) = dial.host() {
            builder = builder.resolve_to_addrs(host, dial.addresses());
        }
        let client = builder.build().map_err(|_| {
            WebpushError::Temporary("could not construct push HTTP client".to_owned())
        })?;
        let mut outgoing = client.post(request.endpoint.clone()).body(request.body);
        for (name, value) in request.headers {
            outgoing = outgoing.header(&name, &value);
        }
        let mut response = outgoing
            .send()
            .await
            .map_err(|_| WebpushError::Temporary("push service request failed".to_owned()))?;
        let status = response.status().as_u16();
        let mut body = Vec::new();
        loop {
            let chunk = response.chunk().await.map_err(|_| {
                WebpushError::Temporary("push service response read failed".to_owned())
            })?;
            let Some(chunk) = chunk else { break };
            if body.len().saturating_add(chunk.len()) > MAX_RESPONSE_BODY_BYTES {
                return Err(WebpushError::Temporary(
                    "push service response exceeded the safety limit".to_owned(),
                ));
            }
            body.extend_from_slice(&chunk);
        }
        Ok(PushResponse { status, body })
    }
}

/// Postgres-backed subscription repository using the pre-existing
/// `push_subscriptions` table from migration 0004.
#[derive(Clone)]
pub struct PgSubscriptionStore {
    pool: PgPool,
}

impl PgSubscriptionStore {
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl SubscriptionStore for PgSubscriptionStore {
    async fn list(&self, user_id: Uuid) -> Result<Vec<StoredSubscription>, WebpushError> {
        let rows = sqlx::query(
            "SELECT id, user_id, endpoint, auth, p256dh
               FROM push_subscriptions
              WHERE user_id = $1
              ORDER BY created_at, id",
        )
        .bind(user_id)
        .fetch_all(&self.pool)
        .await
        .map_err(db_error)?;
        rows.iter()
            .map(|row| {
                use sqlx::Row as _;
                Ok(StoredSubscription {
                    id: row.try_get("id").map_err(db_error)?,
                    user_id: row.try_get("user_id").map_err(db_error)?,
                    endpoint: row.try_get("endpoint").map_err(db_error)?,
                    auth_key: row.try_get("auth").map_err(db_error)?,
                    p256dh_key: row.try_get("p256dh").map_err(db_error)?,
                })
            })
            .collect()
    }

    async fn upsert(
        &self,
        subscription: &StoredSubscription,
    ) -> Result<StoredSubscription, WebpushError> {
        let row = sqlx::query(
            "INSERT INTO push_subscriptions (user_id, endpoint, p256dh, auth)
             VALUES ($1, $2, $3, $4)
             ON CONFLICT (user_id, endpoint) DO UPDATE
               SET p256dh = EXCLUDED.p256dh, auth = EXCLUDED.auth
             RETURNING id, user_id, endpoint, auth, p256dh",
        )
        .bind(subscription.user_id)
        .bind(&subscription.endpoint)
        .bind(&subscription.p256dh_key)
        .bind(&subscription.auth_key)
        .fetch_one(&self.pool)
        .await
        .map_err(db_error)?;
        use sqlx::Row as _;
        Ok(StoredSubscription {
            id: row.try_get("id").map_err(db_error)?,
            user_id: row.try_get("user_id").map_err(db_error)?,
            endpoint: row.try_get("endpoint").map_err(db_error)?,
            auth_key: row.try_get("auth").map_err(db_error)?,
            p256dh_key: row.try_get("p256dh").map_err(db_error)?,
        })
    }

    async fn delete(&self, user_id: Uuid, endpoint: &str) -> Result<bool, WebpushError> {
        let result =
            sqlx::query("DELETE FROM push_subscriptions WHERE user_id = $1 AND endpoint = $2")
                .bind(user_id)
                .bind(endpoint)
                .execute(&self.pool)
                .await
                .map_err(db_error)?;
        Ok(result.rows_affected() > 0)
    }

    async fn delete_many(&self, user_id: Uuid, ids: &[Uuid]) -> Result<(), WebpushError> {
        if ids.is_empty() {
            return Ok(());
        }
        sqlx::query("DELETE FROM push_subscriptions WHERE user_id = $1 AND id = ANY($2)")
            .bind(user_id)
            .bind(ids)
            .execute(&self.pool)
            .await
            .map_err(db_error)?;
        Ok(())
    }
}

/// Production delivery gate backed by the shared notifier store.
#[derive(Clone)]
pub struct PgDeliveryGate {
    store: NotifyStore,
}

impl PgDeliveryGate {
    #[must_use]
    pub fn new(store: NotifyStore) -> Self {
        Self { store }
    }
}

#[async_trait]
impl DeliveryGate for PgDeliveryGate {
    async fn state(
        &self,
        user_id: Uuid,
        template_name: &str,
    ) -> Result<DeliveryState, WebpushError> {
        self.store
            .delivery_state(user_id, template_name)
            .await
            .map_err(db_error)
    }
}

/// One locally cached VAPID identity plus the durable rotation epoch it was
/// loaded or installed at. The service treats its cache as current only while
/// `generation >= ` [`vapid_keys::shared_epoch`], so a committed rotation on
/// any replica (whose listener adopts the bumped epoch) invalidates cached
/// key material here on the next use instead of letting this replica keep
/// signing with a key the rotation deleted subscriptions for.
#[derive(Clone)]
struct CachedVapidIdentity {
    keys: VapidKeyPair,
    generation: u64,
}

impl CachedVapidIdentity {
    fn is_current(&self, shared_epoch: u64) -> bool {
        self.generation >= shared_epoch
    }
}

/// Outcome of an explicit, confirmed VAPID keypair rotation. This type is
/// built exclusively from public material and counters: it structurally
/// cannot carry a private key, so printing, logging, or auditing it is safe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VapidRotationOutcome {
    /// The public key the deployment used before the rotation, when a stored
    /// identity existed.
    pub previous_public_key: Option<String>,
    /// The freshly generated public key now used by the deployment.
    pub public_key: String,
    /// Browser subscriptions deleted by the rotation. They were encrypted
    /// and authorized against the previous identity and can never receive
    /// another push.
    pub subscriptions_deleted: u64,
    /// The new shared `coordination_state` epoch every replica adopts at
    /// this rotation's commit.
    pub rotation_epoch: u64,
}

/// Shared Web Push service used by HTTP handlers and the notifier adapter.
pub struct WebpushService {
    config: Arc<Deployment>,
    pool: Option<PgPool>,
    subscriptions: Option<Arc<dyn SubscriptionStore>>,
    gate: Option<Arc<dyn DeliveryGate>>,
    transport: Arc<dyn PushTransport>,
    keys: tokio::sync::RwLock<Option<CachedVapidIdentity>>,
    key_init: tokio::sync::Mutex<()>,
}

impl std::fmt::Debug for WebpushService {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("WebpushService")
            .field("configured", &self.config.webpush.is_some())
            .field("database", &self.pool.is_some())
            .finish_non_exhaustive()
    }
}

impl WebpushService {
    /// Construct the production service. Key loading is lazy so router
    /// assembly remains synchronous; the first use loads or creates the
    /// durable VAPID identity.
    #[must_use]
    pub fn new(config: Deployment, pool: Option<PgPool>) -> Self {
        let subscriptions = pool
            .clone()
            .map(|pool| Arc::new(PgSubscriptionStore::new(pool)) as Arc<dyn SubscriptionStore>);
        let gate = pool.clone().map(|pool| {
            Arc::new(PgDeliveryGate::new(NotifyStore::new(pool))) as Arc<dyn DeliveryGate>
        });
        Self {
            config: Arc::new(config),
            pool,
            subscriptions,
            gate,
            transport: Arc::new(ReqwestPushTransport),
            keys: tokio::sync::RwLock::new(None),
            key_init: tokio::sync::Mutex::new(()),
        }
    }

    /// Construct a service with explicit dependencies for focused tests or an
    /// alternate deployment assembly. The pool is only needed for durable
    /// VAPID key storage; explicit config keys work without one.
    #[must_use]
    pub fn with_dependencies(
        config: Deployment,
        pool: Option<PgPool>,
        subscriptions: Arc<dyn SubscriptionStore>,
        gate: Arc<dyn DeliveryGate>,
        transport: Arc<dyn PushTransport>,
    ) -> Self {
        Self {
            config: Arc::new(config),
            pool,
            subscriptions: Some(subscriptions),
            gate: Some(gate),
            transport,
            keys: tokio::sync::RwLock::new(None),
            key_init: tokio::sync::Mutex::new(()),
        }
    }

    /// Build from the shared server state without adding another state slot.
    #[must_use]
    pub fn from_state(state: &crate::AppState) -> Self {
        Self::new(state.config.as_ref().clone(), state.db.clone())
    }

    /// Validate endpoint and subscription key shapes without performing I/O.
    ///
    /// # Errors
    /// Returns a validation error for non-public/non-HTTPS endpoints or bad
    /// browser key material.
    pub fn validate_subscription(input: &SubscriptionInput) -> Result<(), WebpushError> {
        validate_endpoint(&input.endpoint)?;
        decode_subscription_keys(&input.auth_key, &input.p256dh_key)?;
        Ok(())
    }

    /// Validate an endpoint used by the delete route. No network request is
    /// made, and no subscription keys are required.
    pub fn validate_endpoint(raw: &str) -> Result<(), WebpushError> {
        validate_endpoint(raw).map(|_| ())
    }

    /// Store or replace the caller's own subscription. Re-subscribing the same
    /// endpoint rotates its browser keys in place.
    ///
    /// # Errors
    /// Returns validation, owner-scoped storage, or unavailable errors.
    pub async fn put_subscription(
        &self,
        user_id: Uuid,
        input: &SubscriptionInput,
    ) -> Result<StoredSubscription, WebpushError> {
        Self::validate_subscription(input)?;
        let store = self.subscriptions()?;
        store
            .upsert(&StoredSubscription::from_input(user_id, input))
            .await
    }

    /// Delete one endpoint only within `user_id`'s scope.
    ///
    /// # Errors
    /// Returns [`WebpushError::NotFound`] when no owned row matched.
    pub async fn delete_subscription(
        &self,
        user_id: Uuid,
        input: &DeleteSubscriptionInput,
    ) -> Result<(), WebpushError> {
        validate_endpoint(&input.endpoint)?;
        let deleted = self
            .subscriptions()?
            .delete(user_id, &input.endpoint)
            .await?;
        if deleted {
            Ok(())
        } else {
            Err(WebpushError::NotFound)
        }
    }

    /// The public VAPID key used by the settings UI to create a browser
    /// subscription. The private key is never returned.
    ///
    /// # Errors
    /// Returns an unavailable/crypto/database error when no usable identity
    /// can be loaded.
    pub async fn public_key(&self) -> Result<String, WebpushError> {
        Ok(self.keys().await?.public_key().to_owned())
    }

    /// Send a test message to one not-yet-stored subscription. This is the
    /// validation step used before a subscription is persisted.
    ///
    /// # Errors
    /// Returns pause/opt-out, validation, crypto, or delivery errors.
    pub async fn test_subscription(
        &self,
        user_id: Uuid,
        input: &SubscriptionInput,
    ) -> Result<(), WebpushError> {
        Self::validate_subscription(input)?;
        self.ensure_allowed(user_id, "test-notification").await?;
        let subscription = StoredSubscription::from_input(user_id, input);
        let payload = WebpushMessage::test().to_vec()?;
        self.send_one(&subscription, &payload)
            .await
            .map_err(failure_into_error)
    }

    /// Dispatch a message to all subscriptions owned by `user_id`.
    ///
    /// # Errors
    /// Returns temporary/permanent delivery classification after stale rows
    /// have been cleaned up. A user with no subscriptions is a successful
    /// no-op, matching the browser subscription lifecycle.
    pub async fn dispatch(
        &self,
        user_id: Uuid,
        template_name: &str,
        message: &WebpushMessage,
    ) -> Result<(), WebpushError> {
        self.ensure_allowed(user_id, template_name).await?;
        let subscriptions = self.subscriptions()?.list(user_id).await?;
        if subscriptions.is_empty() {
            return Ok(());
        }
        let payload = message.to_vec()?;
        let mut succeeded = false;
        let mut failures = Vec::new();
        let mut stale = Vec::new();
        for subscription in subscriptions {
            // Recheck immediately before each network write. A pause or
            // opt-out between fan-out iterations must stop subsequent pushes.
            self.ensure_allowed(user_id, template_name).await?;
            match self.send_one(&subscription, &payload).await {
                Ok(()) => succeeded = true,
                Err(failure) => {
                    if failure.stale {
                        stale.push(subscription.id);
                    }
                    failures.push(failure);
                }
            }
        }
        if !stale.is_empty() {
            // Cleanup is best-effort: a database failure must not hide the
            // actual push result or cause a second network delivery.
            if let Ok(store) = self.subscriptions()
                && let Err(error) = store.delete_many(user_id, &stale).await
            {
                tracing::warn!(%error, "failed to remove stale Web Push subscriptions");
            }
        }
        if failures.iter().any(|failure| failure.retryable) {
            // A successful sibling does not make the failed subscription
            // delivered. Retry the durable row; duplicate delivery to the
            // successful sibling is preferable to silently losing this one.
            return Err(WebpushError::Temporary(
                "one or more push services could not be reached".to_owned(),
            ));
        }
        if succeeded {
            return Ok(());
        }
        Err(WebpushError::Permanent(
            "push services rejected the notification".to_owned(),
        ))
    }

    /// Notifier-entry point. It preserves the durable pause and opt-out gates
    /// even when called directly instead of through `Dispatcher`.
    ///
    /// # Errors
    /// Returns [`libredev_notify::DeliverError`] with the same deferred,
    /// inhibited, temporary, and permanent classifications as other channels.
    pub async fn deliver_message(
        &self,
        message: &Delivered,
    ) -> Result<(), libredev_notify::DeliverError> {
        let push = WebpushMessage::from_delivered(message);
        self.dispatch(message.user_id, message.template_name(), &push)
            .await
            .map_err(|error| match error {
                WebpushError::Paused => libredev_notify::DeliverError::Deferred(
                    "deployment notifier is paused".to_owned(),
                ),
                WebpushError::Disabled => libredev_notify::DeliverError::Inhibited(
                    "recipient disabled this notification template".to_owned(),
                ),
                WebpushError::Temporary(reason) | WebpushError::Unavailable(reason) => {
                    libredev_notify::DeliverError::Temporary(reason)
                }
                WebpushError::Database => libredev_notify::DeliverError::Temporary(
                    "Web Push database operation failed".to_owned(),
                ),
                other => libredev_notify::DeliverError::Permanent(other.to_string()),
            })
    }

    async fn ensure_allowed(&self, user_id: Uuid, template_name: &str) -> Result<(), WebpushError> {
        let gate = self.gate()?;
        match gate.state(user_id, template_name).await? {
            DeliveryState::Allowed => Ok(()),
            DeliveryState::Paused => Err(WebpushError::Paused),
            DeliveryState::Disabled => Err(WebpushError::Disabled),
        }
    }

    async fn send_one(
        &self,
        subscription: &StoredSubscription,
        payload: &[u8],
    ) -> Result<(), SendFailure> {
        let endpoint = validate_endpoint(&subscription.endpoint)
            .map_err(|error| SendFailure::permanent(error.to_string(), false))?;
        let body = encrypt_payload(payload, &subscription.auth_key, &subscription.p256dh_key)
            .map_err(|error| SendFailure::permanent(error.to_string(), false))?;
        let keys = self
            .keys()
            .await
            .map_err(|error| SendFailure::temporary(error.to_string(), false))?;
        let authorization = keys
            .authorization(&endpoint, chrono::Utc::now(), self.subject().as_deref())
            .map_err(|error| SendFailure::permanent(error.to_string(), false))?;
        let mut headers = BTreeMap::new();
        headers.insert("Content-Encoding".to_owned(), "aes128gcm".to_owned());
        headers.insert(
            "Content-Type".to_owned(),
            "application/octet-stream".to_owned(),
        );
        headers.insert("Authorization".to_owned(), authorization);
        headers.insert("TTL".to_owned(), "600".to_owned());
        let response = self
            .transport
            .send(PushRequest {
                endpoint,
                body,
                headers,
            })
            .await
            .map_err(|error| match error {
                WebpushError::Temporary(reason) | WebpushError::Unavailable(reason) => {
                    SendFailure::temporary(reason, false)
                }
                WebpushError::Database => {
                    SendFailure::temporary("Web Push database operation failed".to_owned(), false)
                }
                other => SendFailure::permanent(other.to_string(), false),
            })?;
        classify_response(response.status)
    }

    fn subscriptions(&self) -> Result<Arc<dyn SubscriptionStore>, WebpushError> {
        self.subscriptions.clone().ok_or_else(|| {
            WebpushError::Unavailable("the notification database is not connected".to_owned())
        })
    }

    fn gate(&self) -> Result<Arc<dyn DeliveryGate>, WebpushError> {
        self.gate.clone().ok_or_else(|| {
            WebpushError::Unavailable("notification delivery gates are not connected".to_owned())
        })
    }

    fn subject(&self) -> Option<String> {
        if let Some(subject) = self
            .config
            .webpush
            .as_ref()
            .and_then(|config| config.vapid_subject.as_ref())
        {
            return Some(subject.clone());
        }
        self.config
            .access_url
            .as_ref()
            .and_then(|url| (url.scheme() == "https").then(|| url.as_str().to_owned()))
    }

    async fn keys(&self) -> Result<VapidKeyPair, WebpushError> {
        // A committed rotation on any replica advances the shared epoch; any
        // locally cached identity tagged at an older epoch is stale material
        // and must never sign another push. Config-supplied material carries
        // [`CONFIGURED_VAPID_GENERATION`] and therefore outlives every epoch.
        let shared = vapid_keys::shared_epoch();
        if let Some(entry) = self.keys.read().await.clone()
            && entry.is_current(shared)
        {
            return Ok(entry.keys);
        }
        let _guard = self.key_init.lock().await;
        let shared = vapid_keys::shared_epoch();
        if let Some(entry) = self.keys.read().await.clone()
            && entry.is_current(shared)
        {
            return Ok(entry.keys);
        }
        let entry = if let Some(config) = self.config.webpush.as_ref() {
            CachedVapidIdentity {
                keys: VapidKeyPair::from_encoded(
                    config.vapid_private_key.reveal(),
                    &config.vapid_public_key,
                )?,
                generation: CONFIGURED_VAPID_GENERATION,
            }
        } else {
            self.load_or_create_keys().await?
        };
        let keys = entry.keys.clone();
        *self.keys.write().await = Some(entry);
        Ok(keys)
    }

    /// Whether the deployment configuration supplies the VAPID identity.
    /// Configured keys take precedence over any stored identity and cannot
    /// be rotated at runtime: rotation refuses while this is true, and the
    /// operator must remove both settings and restart to switch back to
    /// stored, rotatable key material.
    #[must_use]
    pub fn identity_is_config_supplied(&self) -> bool {
        self.config.webpush.is_some()
    }

    /// Explicit, operator-confirmed VAPID keypair rotation.
    ///
    /// One transaction, under the durable VAPID advisory lock:
    /// 1. deletes every stored browser subscription (all of them were
    ///    authorized against the old identity and are invalid afterward),
    /// 2. stores the fresh keypair — the private key only in envelope-
    ///    encrypted form — in the settings table,
    /// 3. bumps the shared `vapid_keys` rotation epoch (the `pg_notify`
    ///    fires at this commit, so replicas never observe a bump for a
    ///    rotation that rolled back), and
    /// 4. writes the audit row through `recorder` on the same transaction.
    ///
    /// Any failure before the commit rolls all four steps back: the old
    /// identity, the old subscriptions, and the absence of an audit row stay
    /// exactly as they were. After the commit the epoch is adopted locally
    /// and the new identity is installed in this replica's cache; sibling
    /// replicas drop their cached material through
    /// [`vapid_keys::spawn_vapid_key_sync`] and the epoch check in
    /// [`Self::keys`].
    ///
    /// The outcome, the audit event, and every error string carry public
    /// material only.
    ///
    /// # Errors
    /// Returns [`WebpushError::Configured`] when configuration supplies the
    /// identity, [`WebpushError::Unavailable`] when no database or root key
    /// protects a stored identity, [`WebpushError::Crypto`] on generation
    /// failure, and [`WebpushError::Database`] if the transaction (including
    /// the audit insert) fails — in which case nothing changed.
    pub async fn rotate_vapid_identity(
        &self,
        actor: Option<Uuid>,
        recorder: &AuditRecorder,
    ) -> Result<VapidRotationOutcome, WebpushError> {
        if self.identity_is_config_supplied() {
            return Err(WebpushError::Configured);
        }
        let pool = self.pool.as_ref().ok_or_else(|| {
            WebpushError::Unavailable(
                "a database is required to rotate the stored VAPID identity".to_owned(),
            )
        })?;
        // Fail before opening any transaction if the root key cannot protect
        // the new private key.
        let _keyring = keyring(self)?;
        let keys = VapidKeyPair::generate()?;
        let encrypted = encrypt_private_key(self, &keys.private_key_encoded())?;
        let (previous_public_key, _) = read_stored_keys(pool).await?;

        let mut tx = pool.begin().await.map_err(db_error)?;
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(VAPID_ADVISORY_LOCK)
            .execute(&mut *tx)
            .await
            .map_err(db_error)?;
        // A keypair change invalidates every existing browser subscription:
        // each push service pinned the subscription to the old VAPID public
        // key, and sends authorized with the new key honestly fail there
        // (HTTP 401/410). Delete them in the same transaction as the new
        // identity so no replica can ever deliver against a half-rotated
        // state.
        let deleted = sqlx::query("DELETE FROM push_subscriptions")
            .execute(&mut *tx)
            .await
            .map_err(db_error)?;
        write_identity_tx(&mut tx, keys.public_key(), &encrypted).await?;
        let rotation_epoch = bump_rotation_epoch_tx(&mut tx).await?;
        let outcome = VapidRotationOutcome {
            previous_public_key,
            public_key: keys.public_key().to_owned(),
            subscriptions_deleted: deleted.rows_affected(),
            rotation_epoch,
        };
        let event = rotation_audit_event(actor, &outcome);
        recorder
            .record_tx(&mut *tx, &event)
            .await
            .map_err(db_error)?;
        tx.commit().await.map_err(db_error)?;

        // The notify fired at commit, so sibling replicas now drop cached
        // material at older epochs. Adopt locally as well and install the
        // new identity under its own epoch, keeping this replica's cache
        // honest without a redundant reload.
        vapid_keys::adopt_shared_epoch(rotation_epoch);
        *self.keys.write().await = Some(CachedVapidIdentity {
            keys,
            generation: rotation_epoch,
        });
        recorder.export_after_commit(&event).await;
        Ok(outcome)
    }

    /// [`Self::rotate_vapid_identity`] with the durable Postgres audit store
    /// attached (no exporters), for assemblies — such as the CLI verb — that
    /// hold only a pool and a root key.
    ///
    /// # Errors
    /// As [`Self::rotate_vapid_identity`].
    pub async fn rotate_vapid_identity_with_durable_audit(
        &self,
        actor: Option<Uuid>,
    ) -> Result<VapidRotationOutcome, WebpushError> {
        let pool = self.pool.clone().ok_or_else(|| {
            WebpushError::Unavailable(
                "a database is required to rotate the stored VAPID identity".to_owned(),
            )
        })?;
        let recorder =
            AuditRecorder::new(Arc::new(SqlAuditStore::new(pool))).without_exporters();
        self.rotate_vapid_identity(actor, &recorder).await
    }

    async fn load_or_create_keys(&self) -> Result<CachedVapidIdentity, WebpushError> {
        let pool = self.pool.as_ref().ok_or_else(|| {
            WebpushError::Unavailable(
                "a database is required to store the generated VAPID identity".to_owned(),
            )
        })?;
        // Identity and rotation epoch are always read as one snapshot under
        // the same advisory lock every durable transition commits with, so a
        // cache entry can never be tagged fresher than the material it holds
        // (a rotation committing mid-read blocks until this snapshot is
        // taken; the worst outcome is a conservative re-read, never stale
        // material trusted as current).
        let mut tx = pool.begin().await.map_err(db_error)?;
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(VAPID_ADVISORY_LOCK)
            .execute(&mut *tx)
            .await
            .map_err(db_error)?;
        let generation = read_rotation_epoch_tx(&mut tx).await?;
        let (public, private) = read_stored_keys_tx(&mut tx).await?;
        match (public, private) {
            (Some(public), Some(private)) => {
                let keys = decrypt_stored_keys(self, &public, &private).await?;
                tx.commit().await.map_err(db_error)?;
                return Ok(CachedVapidIdentity { keys, generation });
            }
            (None, None) => {}
            _ => {
                return Err(WebpushError::Unavailable(
                    "the stored VAPID keypair is incomplete".to_owned(),
                ));
            }
        }

        let keys = VapidKeyPair::generate()?;
        let encrypted = encrypt_private_key(self, &keys.private_key_encoded())?;
        // A keypair change invalidates existing browser subscriptions. Remove
        // them in the same transaction as the new identity.
        sqlx::query("DELETE FROM push_subscriptions")
            .execute(&mut *tx)
            .await
            .map_err(db_error)?;
        write_identity_tx(&mut tx, keys.public_key(), &encrypted).await?;
        // Seed/advance the shared epoch under the same commit so every
        // replica's cache tag has a durable counterpart to compare against.
        let generation = bump_rotation_epoch_tx(&mut tx).await?;
        tx.commit().await.map_err(db_error)?;
        vapid_keys::adopt_shared_epoch(generation);
        Ok(CachedVapidIdentity { keys, generation })
    }
}

/// JSON shape consumed by the service worker. `data.url` is deliberately a
/// navigation hint; the worker independently restricts it to same-origin URLs.
#[derive(Debug, Clone, Serialize)]
pub struct WebpushMessage {
    pub title: String,
    pub body: String,
    pub icon: String,
    pub tag: String,
    pub data: Value,
}

impl WebpushMessage {
    #[must_use]
    pub fn test() -> Self {
        Self {
            title: "It's working!".to_owned(),
            body: "You've subscribed to push notifications.".to_owned(),
            icon: "/favicon.ico".to_owned(),
            tag: "libredev-webpush-test".to_owned(),
            data: json!({ "url": "/notifications" }),
        }
    }

    #[must_use]
    pub fn from_delivered(message: &Delivered) -> Self {
        let mut data = message
            .payload
            .get("data")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        let url = data
            .get("url")
            .and_then(Value::as_str)
            .unwrap_or("/notifications")
            .to_owned();
        data.insert("url".to_owned(), json!(url));
        Self {
            title: message.title().to_owned(),
            body: message.body().to_owned(),
            icon: message
                .payload
                .get("icon")
                .and_then(Value::as_str)
                .unwrap_or("/favicon.ico")
                .to_owned(),
            tag: message.id.to_string(),
            data: Value::Object(data),
        }
    }

    /// # Errors
    /// Returns a permanent error if the JSON cannot be encoded within the
    /// single-record Web Push payload limit.
    pub fn to_vec(&self) -> Result<Vec<u8>, WebpushError> {
        let bytes = serde_json::to_vec(self)
            .map_err(|_| WebpushError::Permanent("could not encode push payload".to_owned()))?;
        if bytes.len() > super::crypto::MAX_PLAINTEXT_LEN {
            return Err(WebpushError::Permanent(
                "notification payload exceeds the Web Push size limit".to_owned(),
            ));
        }
        Ok(bytes)
    }
}

#[derive(Debug)]
struct SendFailure {
    reason: String,
    retryable: bool,
    stale: bool,
}

impl SendFailure {
    fn permanent(reason: String, stale: bool) -> Self {
        Self {
            reason,
            retryable: false,
            stale,
        }
    }

    fn temporary(reason: String, stale: bool) -> Self {
        Self {
            reason,
            retryable: true,
            stale,
        }
    }
}

fn failure_into_error(failure: SendFailure) -> WebpushError {
    if failure.retryable {
        WebpushError::Temporary(failure.reason)
    } else {
        WebpushError::Permanent(failure.reason)
    }
}

fn classify_response(status: u16) -> Result<(), SendFailure> {
    match status {
        200..=202 => Ok(()),
        400 | 403 | 404 | 410 => Err(SendFailure::permanent(
            format!("push service returned HTTP {status}"),
            true,
        )),
        429 | 500..=599 => Err(SendFailure::temporary(
            format!("push service returned retryable HTTP {status}"),
            false,
        )),
        400..=499 => Err(SendFailure::permanent(
            format!("push service returned HTTP {status}"),
            false,
        )),
        _ => Err(SendFailure::permanent(
            format!("push service returned unexpected HTTP {status}"),
            false,
        )),
    }
}

/// Validate the URL shape before any DNS or network operation.
///
/// # Errors
/// Returns a validation error for non-HTTPS, userinfo, localhost, fragments,
/// or non-public literal IP endpoints.
pub fn validate_endpoint(raw: &str) -> Result<Url, WebpushError> {
    if raw.is_empty() || raw.len() > MAX_ENDPOINT_LEN {
        return Err(WebpushError::Validation(
            "endpoint must be a non-empty URL of at most 4096 characters".to_owned(),
        ));
    }
    let endpoint = Url::parse(raw).map_err(|_| {
        WebpushError::Validation("endpoint must be a valid absolute URL".to_owned())
    })?;
    if endpoint.scheme() != "https" {
        return Err(WebpushError::Validation(
            "endpoint URL scheme must be https".to_owned(),
        ));
    }
    if endpoint.host_str().is_none() {
        return Err(WebpushError::Validation(
            "endpoint host is required".to_owned(),
        ));
    }
    if !endpoint.username().is_empty() || endpoint.password().is_some() {
        return Err(WebpushError::Validation(
            "endpoint URL must not include userinfo".to_owned(),
        ));
    }
    if endpoint.fragment().is_some() {
        return Err(WebpushError::Validation(
            "endpoint URL must not include a fragment".to_owned(),
        ));
    }
    let hostname = endpoint
        .host_str()
        .unwrap_or_default()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if hostname == "localhost" || hostname.ends_with(".localhost") {
        return Err(WebpushError::Validation(
            "endpoint hostname must not be localhost".to_owned(),
        ));
    }
    if let Some(ip) = parse_ip_host(&hostname) {
        if !is_public_ip(ip) {
            return Err(WebpushError::Validation(
                "endpoint IP must be a public unicast address".to_owned(),
            ));
        }
    }
    if endpoint.port() == Some(0) {
        return Err(WebpushError::Validation(
            "endpoint port must not be zero".to_owned(),
        ));
    }
    Ok(endpoint)
}

fn parse_ip_host(host: &str) -> Option<IpAddr> {
    let host = host
        .strip_prefix('[')
        .and_then(|value| value.strip_suffix(']'))
        .unwrap_or(host);
    host.parse().ok()
}

/// Whether an IP is safe for an outbound push connection. This intentionally
/// follows the same private/loopback/link-local/multicast/unspecified blocks
/// as the reference behavior, including IPv4-mapped IPv6 addresses.
#[must_use]
pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => is_public_ipv4(ip),
        IpAddr::V6(ip) => {
            if ip.is_loopback()
                || ip.is_unique_local()
                || ip.is_unicast_link_local()
                || ip.is_multicast()
                || ip.is_unspecified()
            {
                return false;
            }
            if let Some(mapped) = ip.to_ipv4_mapped().or_else(|| ip.to_ipv4()) {
                return is_public_ipv4(mapped);
            }
            true
        }
    }
}

fn is_public_ipv4(ip: Ipv4Addr) -> bool {
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_unspecified()
        || ip.is_broadcast())
}

fn db_error(error: impl std::fmt::Display) -> WebpushError {
    // Driver errors can contain SQL or bind context. Keep them in logs only.
    tracing::warn!(%error, "Web Push database operation failed");
    WebpushError::Database
}

async fn read_stored_keys(pool: &PgPool) -> Result<(Option<String>, Option<String>), WebpushError> {
    let public = sqlx::query_scalar("SELECT value FROM settings WHERE key = $1")
        .bind(VAPID_PUBLIC_KEY_SETTING)
        .fetch_optional(pool)
        .await
        .map_err(db_error)?;
    let private = sqlx::query_scalar("SELECT value FROM settings WHERE key = $1")
        .bind(VAPID_PRIVATE_KEY_SETTING)
        .fetch_optional(pool)
        .await
        .map_err(db_error)?;
    Ok((public, private))
}

async fn read_stored_keys_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
) -> Result<(Option<String>, Option<String>), WebpushError> {
    let public = sqlx::query_scalar("SELECT value FROM settings WHERE key = $1")
        .bind(VAPID_PUBLIC_KEY_SETTING)
        .fetch_optional(&mut **tx)
        .await
        .map_err(db_error)?;
    let private = sqlx::query_scalar("SELECT value FROM settings WHERE key = $1")
        .bind(VAPID_PRIVATE_KEY_SETTING)
        .fetch_optional(&mut **tx)
        .await
        .map_err(db_error)?;
    Ok((public, private))
}

async fn read_rotation_epoch_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
) -> Result<u64, WebpushError> {
    let epoch: Option<i64> = sqlx::query_scalar("SELECT epoch FROM coordination_state WHERE key = $1")
        .bind(vapid_keys::VAPID_KEYS_KEY)
        .fetch_optional(&mut **tx)
        .await
        .map_err(db_error)?;
    Ok(epoch.unwrap_or(0).try_into().unwrap_or(u64::MAX))
}

/// Advance the shared VAPID rotation epoch and schedule the transactional
/// `pg_notify` (delivered at this transaction's commit, suppressed on
/// rollback). Returns the new epoch.
async fn bump_rotation_epoch_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
) -> Result<u64, WebpushError> {
    let epoch: i64 = sqlx::query_scalar("SELECT bump_coordination_state($1, $2)")
        .bind(vapid_keys::VAPID_KEYS_KEY)
        .bind(vapid_keys::VAPID_KEYS_CHANNEL)
        .fetch_one(&mut **tx)
        .await
        .map_err(db_error)?;
    Ok(u64::try_from(epoch).unwrap_or(1).max(1))
}

/// Upsert both halves of a durable VAPID identity. `encrypted_private` must
/// already be in envelope format; plaintext private key material must never
/// be passed here.
async fn write_identity_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    public_key: &str,
    encrypted_private: &str,
) -> Result<(), WebpushError> {
    for (key, value) in [
        (VAPID_PUBLIC_KEY_SETTING, public_key.to_owned()),
        (VAPID_PRIVATE_KEY_SETTING, encrypted_private.to_owned()),
    ] {
        sqlx::query(
            "INSERT INTO settings (key, value, updated_at) VALUES ($1, $2, now())
             ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()",
        )
        .bind(key)
        .bind(value)
        .execute(&mut **tx)
        .await
        .map_err(db_error)?;
    }
    Ok(())
}

/// Build the audit row for one committed rotation. Only public material and
/// counters enter the event; the private key has no representation here, and
/// [`AuditEvent::with_additional`] additionally redacts any secret-shaped
/// key it could ever be given.
fn rotation_audit_event(actor: Option<Uuid>, outcome: &VapidRotationOutcome) -> AuditEvent {
    let mut event = AuditEvent::background(
        AuditAction::Write,
        AuditResource::new(VAPID_ROTATION_RESOURCE, "deployment").with_target("deployment"),
    )
    .with_additional(json!({
        "public_key": &outcome.public_key,
        "previous_public_key": &outcome.previous_public_key,
        "subscriptions_deleted": outcome.subscriptions_deleted,
        "rotation_epoch": outcome.rotation_epoch,
    }));
    if let Some(actor) = actor {
        event = event.with_actor_id(actor);
    }
    event
}

fn keyring(service: &WebpushService) -> Result<Keyring, WebpushError> {
    let root = service
        .config
        .secret_key
        .as_ref()
        .ok_or_else(|| {
            WebpushError::Unavailable(
                "a deployment root key is required to protect the VAPID private key".to_owned(),
            )
        })?
        .reveal();
    Ok(Keyring::new(1, *root))
}

fn encryption_context() -> Context<'static> {
    Context::new("settings", VAPID_PRIVATE_KEY_SETTING, Purpose::WebpushVapid)
}

fn encrypt_private_key(service: &WebpushService, private: &str) -> Result<String, WebpushError> {
    let envelope = keyring(service)?
        .encrypt(encryption_context(), private.as_bytes())
        .map_err(|_| WebpushError::Unavailable("could not encrypt VAPID private key".to_owned()))?;
    let (version, ciphertext) = envelope.into_parts();
    Ok(format!(
        "v1:{version}:{}",
        general_purpose::URL_SAFE_NO_PAD.encode(ciphertext)
    ))
}

async fn decrypt_stored_keys(
    service: &WebpushService,
    public: &str,
    stored_private: &str,
) -> Result<VapidKeyPair, WebpushError> {
    let mut parts = stored_private.splitn(3, ':');
    let version = parts.next();
    let key_version = parts.next();
    let ciphertext = parts.next();
    let (Some("v1"), Some(key_version), Some(ciphertext)) = (version, key_version, ciphertext)
    else {
        return Err(WebpushError::Unavailable(
            "stored VAPID private key has an unsupported format".to_owned(),
        ));
    };
    let key_version = key_version.parse::<u32>().map_err(|_| {
        WebpushError::Unavailable("stored VAPID private key has an invalid version".to_owned())
    })?;
    let ciphertext = general_purpose::URL_SAFE_NO_PAD
        .decode(ciphertext)
        .map_err(|_| {
            WebpushError::Unavailable("stored VAPID private key is malformed".to_owned())
        })?;
    let envelope = Envelope::from_parts(key_version, ciphertext).map_err(|_| {
        WebpushError::Unavailable("stored VAPID private key is malformed".to_owned())
    })?;
    let plaintext = keyring(service)?
        .decrypt(&envelope, encryption_context())
        .map_err(|_| WebpushError::Unavailable("could not decrypt VAPID private key".to_owned()))?;
    let private = String::from_utf8(plaintext).map_err(|_| {
        WebpushError::Unavailable("stored VAPID private key is malformed".to_owned())
    })?;
    VapidKeyPair::from_encoded(&private, public).map_err(WebpushError::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoint_validation_blocks_ssrf_and_userinfo() {
        for raw in [
            "http://push.example.com/subscription",
            "https://localhost/subscription",
            "https://foo.localhost/subscription",
            "https://127.0.0.1/subscription",
            "https://10.0.0.1/subscription",
            "https://[::1]/subscription",
            "https://[fc00::1]/subscription",
            "https://user:secret@push.example.com/subscription",
            "https://push.example.com/subscription#fragment",
        ] {
            assert!(validate_endpoint(raw).is_err(), "accepted {raw}");
        }
        assert!(validate_endpoint("https://push.example.com/subscription?token=abc").is_ok());
        assert!(is_public_ip("8.8.8.8".parse().expect("IP")));
        assert!(!is_public_ip("::ffff:127.0.0.1".parse().expect("IP")));
    }

    #[test]
    fn response_classification_distinguishes_retry_and_stale_rows() {
        assert!(classify_response(201).is_ok());
        assert!(classify_response(429).is_err_and(|error| error.retryable));
        assert!(classify_response(503).is_err_and(|error| error.retryable));
        for status in [400, 403, 404, 410] {
            assert!(classify_response(status).is_err_and(|error| error.stale));
        }
        assert!(classify_response(401).is_err_and(|error| !error.retryable && !error.stale));
    }

    #[test]
    fn push_request_debug_redacts_endpoint_and_body() {
        let request = PushRequest {
            endpoint: Url::parse("https://user:secret@push.example.com/private").expect("URL"),
            body: b"secret payload".to_vec(),
            headers: BTreeMap::from([("Authorization".to_owned(), "secret".to_owned())]),
        };
        let rendered = format!("{request:?}");
        assert!(!rendered.contains("secret"));
        assert!(!rendered.contains("private"));
    }
}

#[cfg(test)]
mod service_tests;
