//! Notification templates, delivery, and preferences.
//!
//! Durable outbox pipeline per spec 14: callers [`Store::enqueue`] one
//! `notification_messages` row per delivery method (title/body rendered at
//! enqueue time, spec 14 "rendered-at-enqueue context (v1)"), and a
//! [`Dispatcher`] leases due rows with `FOR UPDATE SKIP LOCKED`, delivers them
//! through [`Channel`] implementations, and records attempt outcomes with
//! bounded exponential backoff into `next_retry_at` (spec 14 "Bus + queue").
//!
//! Schema shape starts with migration
//! `crates/libredev-db/migrations/0007_notification_shape.sql` (spec 01
//! "Domain: notifications", inventory 36 D9). Delivery includes the durable
//! [`InboxChannel`], plain SMTP with optional AUTH PLAIN, and webhook channels;
//! [`RecordingChannel`] is the test double. Slack is not implemented.

pub mod channel;
pub mod dispatcher;
pub mod error;
pub mod mtls;
pub mod retention;
pub mod store;
pub mod transports;

pub use channel::{Channel, DeliverError, InboxChannel, RecordingChannel};
pub use dispatcher::{Dispatcher, DispatcherConfig, TickReport};
pub use error::NotifyError;
pub use mtls::{
    MtlsError, ParsedSmtpClientIdentity, SmtpClientCertificate, SmtpClientCertificatePair,
    SmtpClientPrivateKey, SmtpTlsConfig, SmtpTlsTransport, smtp_tls_config,
};
pub use retention::{
    DEFAULT_PURGE_BATCH_LIMIT, NotificationPurgeOutcome, NotificationPurgeReport,
    NotificationPurger, NotificationRetention,
};
pub use store::{
    AttemptOutcome, Delivered, DeliveryState, EnqueueRequest, InboxInsertOutcome,
    NOTIFICATIONS_SETTINGS_SETTING, NOTIFIER_PAUSED_SETTING, NewInboxNotification, NewTemplate,
    NotificationPreference, NotificationTemplate, Store, TERMINAL_STATUSES, Template,
    TemplateMethodUpdate,
};
pub use transports::{SmtpChannel, SmtpChannelConfig, WebhookChannel};

/// Canonical notification delivery method (spec 16 wire vocabulary; spec 01
/// `notification_method`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum Method {
    /// SMTP email through [`SmtpChannel`](crate::SmtpChannel).
    Smtp,
    /// Deployment webhook through [`WebhookChannel`](crate::WebhookChannel).
    Webhook,
    /// In-product inbox rows in `inbox_notifications`.
    Inbox,
    /// Per-user Slack subscriptions; transport lands in a later lane.
    Slack,
}

impl Method {
    /// The canonical wire spelling stored in `method` text columns.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Smtp => "smtp",
            Self::Webhook => "webhook",
            Self::Inbox => "inbox",
            Self::Slack => "slack",
        }
    }

    /// Parses a canonical method spelling; `None` for anything else.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "smtp" => Some(Self::Smtp),
            "webhook" => Some(Self::Webhook),
            "inbox" => Some(Self::Inbox),
            "slack" => Some(Self::Slack),
            _ => None,
        }
    }
}
