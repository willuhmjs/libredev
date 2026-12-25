//! Web Push subscriptions, VAPID cryptography, delivery, and HTTP routes.
//!
//! The notifier adapter is intentionally small: it delegates each leased
//! `Delivered` row to [`WebpushService::deliver_message`]. The shared notifier
//! remains responsible for leasing, retry backoff, and queue state.

pub mod crypto;
pub mod routes;
pub mod service;

pub use routes::routes;
pub use service::{
    DeleteSubscriptionInput, DeliveryGate, PgDeliveryGate, PgSubscriptionStore, PushRequest,
    PushResponse, PushTransport, ReqwestPushTransport, StoredSubscription, SubscriptionInput,
    SubscriptionStore, VAPID_PRIVATE_KEY_SETTING, VAPID_PUBLIC_KEY_SETTING, VAPID_ROTATION_RESOURCE,
    VapidRotationOutcome, WebpushError, WebpushMessage, WebpushService, is_public_ip,
    validate_endpoint,
};
