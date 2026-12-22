//! Notification inbox and preference payloads (spec 14).

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Action button attached to an inbox notification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct NotificationAction {
    pub label: String,
    pub icon: String,
    pub url: String,
}

/// One inbox row (`inbox_notifications`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct InboxNotification {
    pub id: uuid::Uuid,
    pub template_name: String,
    pub title: String,
    pub content: String,
    pub icon: String,
    pub actions: Vec<NotificationAction>,
    pub targets: Vec<uuid::Uuid>,
    #[serde(default)]
    pub read_at: Option<chrono::DateTime<chrono::Utc>>,
    pub created_at: chrono::DateTime<chrono::Utc>,
}

/// Per-template opt-out row; an absent row means the template default.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct NotificationPreference {
    pub notification_template_id: uuid::Uuid,
    pub disabled: bool,
}

/// `PUT /users/me/notification-preferences`: sparse disabled map keyed by
/// template id (spec 14 `template_disabled_map`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct NotificationPreferencesUpdate {
    pub disabled: BTreeMap<String, bool>,
}

/// `PUT /notifications/inbox/{id}/read` body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct MarkInboxRead {
    pub read: bool,
}
