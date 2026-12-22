//! Delivery channels: the trait the dispatcher routes to, the database
//! inbox writer, and a test recording double. No vendor transports here
//! (smtp/webhook/slack land with their own lanes, spec 14 "Notifiers").

use std::sync::{Arc, Mutex};

use async_trait::async_trait;

use crate::Method;
use crate::store::{Delivered, NewInboxNotification, Store};

/// Channel classification of a failed delivery (spec 14 `DeliverError`:
/// permanent failures go straight to `permanent_failure`, temporary failures
/// consume the bounded retry schedule).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeliverError {
    /// Retrying cannot help (rejected content, unknown recipient).
    Permanent(String),
    /// Transient: retry per the spec 14 backoff schedule.
    Temporary(String),
}

/// A notification delivery channel. Implementations must be cheap to share
/// behind an [`Arc`]; the dispatcher routes each leased row to the channel
/// registered for its method.
#[async_trait]
pub trait Channel: Send + Sync {
    /// The method this channel serves.
    fn method(&self) -> Method;

    /// Delivers one leased row. The dispatcher awaits this before recording
    /// the attempt outcome.
    async fn deliver(&self, message: &Delivered) -> Result<(), DeliverError>;
}

/// Inbox delivery: inserts an `inbox_notifications` row from the
/// enqueue-rendered title/body (spec 14 `InboxNotifier`). Database errors
/// are classified temporary so the lease/retry machinery recovers.
#[derive(Debug, Clone)]
pub struct InboxChannel {
    store: Store,
}

impl InboxChannel {
    /// Shares the dispatcher's store.
    #[must_use]
    pub fn new(store: Store) -> Self {
        Self { store }
    }
}

#[async_trait]
impl Channel for InboxChannel {
    fn method(&self) -> Method {
        Method::Inbox
    }

    async fn deliver(&self, message: &Delivered) -> Result<(), DeliverError> {
        let actions = message
            .payload
            .get("actions")
            .cloned()
            .unwrap_or_else(|| serde_json::Value::Array(Vec::new()));
        self.store
            .insert_inbox(&NewInboxNotification {
                user_id: message.user_id,
                template_name: message.template_name(),
                title: message.title(),
                content: message.body(),
                icon: "",
                actions,
                targets: message.targets.clone(),
                message_id: Some(message.id),
            })
            .await
            .map_err(|err| DeliverError::Temporary(err.to_string()))?;
        Ok(())
    }
}

/// Test double: records every delivered row and always succeeds. Register
/// one per method to prove which channels a `methods` list drove.
#[derive(Debug, Clone)]
pub struct RecordingChannel {
    method: Method,
    deliveries: Arc<Mutex<Vec<Delivered>>>,
}

impl RecordingChannel {
    /// A recorder that claims to serve `method`.
    #[must_use]
    pub fn new(method: Method) -> Self {
        Self {
            method,
            deliveries: Arc::new(Mutex::new(Vec::new())),
        }
    }

    /// A snapshot of everything delivered through this channel.
    ///
    /// # Panics
    ///
    /// If a delivery panicked while holding the recorder lock.
    #[must_use]
    pub fn deliveries(&self) -> Vec<Delivered> {
        self.deliveries.lock().expect("recording lock").clone()
    }

    /// How many rows this channel has delivered.
    ///
    /// # Panics
    ///
    /// If a delivery panicked while holding the recorder lock.
    #[must_use]
    pub fn count(&self) -> usize {
        self.deliveries.lock().expect("recording lock").len()
    }
}

#[async_trait]
impl Channel for RecordingChannel {
    fn method(&self) -> Method {
        self.method
    }

    async fn deliver(&self, message: &Delivered) -> Result<(), DeliverError> {
        self.deliveries
            .lock()
            .expect("recording lock")
            .push(message.clone());
        Ok(())
    }
}
