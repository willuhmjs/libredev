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

/// Response shared by `PUT /notifications/read` and
/// `PUT /notifications/inbox/read-all`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct MarkInboxReadResponse {
    /// Number of rows whose read state actually transitioned.
    pub updated: u64,
}

/// `PUT /notifications/inbox/{id}/read` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct SetInboxReadResponse {
    /// Number of rows whose read state actually transitioned (`0` or `1`).
    pub updated: u64,
    /// The requested read state, echoed after a successful transition.
    pub read: bool,
}

// ---- Notification administration (spec 02 notification-management rows) ----
//
// Pinned against the mounted handlers in
// `crates/libredev-server/src/notify/{mod.rs,handlers.rs}`: the unread
// badge, deployment settings (pause), template catalogs, dispatch methods,
// test/custom delivery, the two preference spellings, and the
// deployment-level template-method routing. The inbox reads/marks above
// stay the canonical (spec 14) shapes.

use crate::{Id, Timestamp};

/// `GET /notifications/unread` response: the caller's unread inbox count
/// (archived and soft-deleted rows excluded), owner-scoped like the list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct NotificationUnreadCount {
    pub count: i64,
}

/// `GET`/`PUT /notifications/settings`: deployment-wide notification
/// settings. Any signed-in user may read; only a caller with
/// deployment-update authority may change it. The response echoes exactly
/// the submitted state.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct NotificationSettings {
    /// Pause all notification delivery without discarding queued messages.
    #[serde(default)]
    pub notifier_paused: bool,
}

crate::wire_enum! {
    /// Notification delivery method. Wire values are `inbox`, `smtp`,
    /// `webhook`, `slack`; `slack` is canonical but its transport is not
    /// implemented, so the template-method and test-delivery routes accept
    /// only the first three (the server names them in the refusal).
    NotificationMethod { Inbox, Smtp, Webhook, Slack }
}

/// One row of `GET /notifications/templates` (and the
/// `/notifications/templates/system` lifecycle subset, which retains only
/// the `Workspace Events` group). The `group_name` and `methods`
/// projections are load-bearing for the preference controls and are kept
/// exactly as the server emits them; `method` is the first selected
/// delivery method (empty string when none).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct NotificationTemplateView {
    /// Template id used in preference maps and the method route.
    #[cfg_attr(feature = "utoipa", schema(value_type = Uuid))]
    pub id: Id,
    /// Stable public template name (`workspace-build-failed`, ...).
    pub name: String,
    /// Display group, e.g. `Workspace Events`.
    pub group_name: String,
    /// Default state when no explicit preference exists.
    pub enabled_by_default: bool,
    /// Delivery methods advertised by the template.
    pub methods: Vec<String>,
    /// The single currently-selected method ("" when none).
    pub method: String,
}

/// `PUT /notifications/templates/{notification_template}/method` body.
/// The server accepts only `inbox`, `smtp`, and `webhook`; the change is
/// a deployment-administration write whose no-op answers `304 Not
/// Modified` (handled by the client as a successful `None`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct NotificationTemplateMethodUpdate {
    pub method: NotificationMethod,
}

/// One full preference row as served by
/// `GET /users/me/notification-preferences` and
/// `GET /users/{user}/notifications/preferences`. Richer than the sparse
/// [`NotificationPreference`] (which stays the spec-14 inbox spelling):
/// the administration routes also carry the row id and last write time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct NotificationPreferenceRow {
    /// Preference row id.
    #[cfg_attr(feature = "utoipa", schema(value_type = Uuid))]
    pub id: Id,
    /// Template the row opts in or out of.
    #[cfg_attr(feature = "utoipa", schema(value_type = Uuid))]
    pub notification_template_id: Id,
    /// Whether this template is disabled for the recipient.
    pub disabled: bool,
    /// Last preference update.
    #[cfg_attr(feature = "utoipa", schema(value_type = DateTime<Utc>))]
    pub updated_at: Timestamp,
}

/// `PUT` preference body accepted by both preference paths. The server
/// honors the libredev `disabled` spelling and the Coder-style
/// `template_disabled_map` spelling; when both are sent the Coder map
/// wins. Each map is keyed by template id; this DTO never sends a key it
/// does not carry.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct NotificationPreferencesPatch {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disabled: Option<BTreeMap<String, bool>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub template_disabled_map: Option<BTreeMap<String, bool>>,
}

impl NotificationPreferencesPatch {
    /// The libredev spelling: sparse disabled map keyed by template id.
    #[must_use]
    pub fn disabled(entries: impl IntoIterator<Item = (String, bool)>) -> Self {
        Self {
            disabled: Some(entries.into_iter().collect()),
            template_disabled_map: None,
        }
    }

    /// The Coder-style spelling (takes server-side precedence when both
    /// maps are sent).
    #[must_use]
    pub fn template_disabled_map(entries: impl IntoIterator<Item = (String, bool)>) -> Self {
        Self {
            disabled: None,
            template_disabled_map: Some(entries.into_iter().collect()),
        }
    }
}

/// `POST /notifications/test` body. An all-omitted body (`{}`) selects
/// the deployment default method.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct TestNotificationRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
}

/// `POST /notifications/custom` content block (self-addressed).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct CustomNotificationContent {
    pub title: String,
    pub message: String,
}

/// `POST /notifications/custom` body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct CustomNotificationRequest {
    pub content: CustomNotificationContent,
}

/// `GET /notifications/dispatch-methods` response: configured external
/// transports and the default the test/custom enqueueing uses. Inbox is
/// implicit and only appears when configured. The `default` key is a
/// Rust keyword, so the field is named `default_method` locally.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct DispatchMethodsResponse {
    pub available: Vec<String>,
    #[serde(rename = "default")]
    pub default_method: String,
}

// ---- Weekly failed-build digest (reports/weekly-failed-build-digest.md) ---
//
// The digest is a periodic administrator report, not an immediate lifecycle
// event. The kind name doubles as `inbox_notifications.template_name` (the
// spec 01 filter identifier), and the DTOs below pin the bounded projection
// stored in the digest row's ledger `payload` — the single wire shape the
// server renders and the site detail view consumes. No route registers these
// schemas: they travel inside an existing inbox row, so the OpenAPI snapshot
// stays untouched (standing registration ruling).

/// Stable public kind of the weekly failed-workspace-build digest template
/// (seeded by migration 0057). Shared by the server digest worker, the Rust
/// client preference helpers, and the site digest view.
pub const WEEKLY_FAILED_BUILD_DIGEST_KIND: &str = "weekly-failed-build-digest";

/// Hard bound on the failures listed per template version inside one digest
/// (the bounded report projection; the version's `failed_builds` total and
/// `truncated` flag stay exact beyond the bound).
pub const WEEKLY_FAILED_BUILD_DIGEST_MAX_FAILURES_PER_VERSION: i64 = 10;

/// One failed build inside the digest projection. Mirrors the params the
/// immediate `workspace-build-failed` kind carries, plus the terminalization
/// time so a weekly reader can order the window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct DigestBuildFailure {
    /// Workspace display name at digest time.
    pub workspace_name: String,
    pub build_number: i32,
    /// `start` / `stop` / `delete` transition of the failed build.
    pub transition: String,
    /// Build reason (`initiator`, `autostart`, ...): the trigger, never a
    /// rendered error log.
    pub reason: String,
    /// When the driving provisioner job terminalized as failed.
    #[cfg_attr(feature = "utoipa", schema(value_type = DateTime<Utc>))]
    pub failed_at: Timestamp,
}

/// Per-template-version failure statistics inside a digest. `failed_builds`
/// is the exact window count; `failures` is the bounded recent tail.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct DigestVersionFailures {
    #[cfg_attr(feature = "utoipa", schema(value_type = Uuid))]
    pub version_id: Id,
    pub version_name: String,
    /// Exact count of failed builds for this version inside the window.
    pub failed_builds: i64,
    /// At most [`WEEKLY_FAILED_BUILD_DIGEST_MAX_FAILURES_PER_VERSION`] most
    /// recent failures, newest first.
    pub failures: Vec<DigestBuildFailure>,
    /// True when `failed_builds` exceeds the listed rows (the projection is
    /// truncated, never lossy about totals).
    pub truncated: bool,
}

/// The full bounded digest projection stored as the digest row's params:
/// one window of terminalized workspace-build failures for one template,
/// grouped per template version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct WeeklyFailedBuildDigest {
    #[cfg_attr(feature = "utoipa", schema(value_type = Uuid))]
    pub template_id: Id,
    pub template_name: String,
    /// The template's organization; recipients were resolved inside exactly
    /// this tenant through template `update` authorization.
    #[cfg_attr(feature = "utoipa", schema(value_type = Uuid))]
    pub organization_id: Id,
    /// Digest window bounds, exclusive start and inclusive end. The next
    /// window for this template starts at `window_end`.
    #[cfg_attr(feature = "utoipa", schema(value_type = DateTime<Utc>))]
    pub window_start: Timestamp,
    #[cfg_attr(feature = "utoipa", schema(value_type = DateTime<Utc>))]
    pub window_end: Timestamp,
    /// Exact failed-build total across every version in the window.
    pub failed_builds: i64,
    /// Distinct workspaces that produced at least one failed build.
    pub workspaces_affected: i64,
    /// Versions ordered by failure count (desc), name as tie-break; only
    /// versions with at least one failure in the window appear.
    pub versions: Vec<DigestVersionFailures>,
}

#[cfg(test)]
mod administration_tests {
    use super::*;

    const TEMPLATE: &str = "018f7d3e-6f1a-7b2c-9c3d-a1b2c3d4e5f6";

    #[test]
    fn unread_count_and_settings_envelopes() {
        let parsed: NotificationUnreadCount =
            serde_json::from_str(r#"{"count":3}"#).expect("parse");
        assert_eq!(parsed.count, 3);
        assert_eq!(
            serde_json::to_string(&parsed).expect("serialize"),
            r#"{"count":3}"#
        );
        // The settings PUT echoes the submitted state; a missing key
        // decodes as unpaused.
        assert!(
            !serde_json::from_str::<NotificationSettings>("{}")
                .expect("default")
                .notifier_paused
        );
        assert_eq!(
            serde_json::to_value(NotificationSettings {
                notifier_paused: true
            })
            .expect("serialize"),
            serde_json::json!({"notifier_paused": true})
        );
    }

    #[test]
    fn template_view_preserves_group_and_method_projections() {
        let body = format!(
            r#"{{"id":"{TEMPLATE}","name":"workspace-build-failed","group_name":"Workspace Events","enabled_by_default":true,"methods":["smtp"],"method":"smtp"}}"#
        );
        let parsed: NotificationTemplateView = serde_json::from_str(&body).expect("parse");
        assert_eq!(parsed.group_name, "Workspace Events");
        assert_eq!(parsed.methods, ["smtp"]);
        assert_eq!(parsed.method, "smtp");
        assert_eq!(serde_json::to_string(&parsed).expect("serialize"), body);
        // A template advertising no method decodes with the empty string.
        let none: NotificationTemplateView = serde_json::from_str(&format!(
            r#"{{"id":"{TEMPLATE}","name":"x","group_name":"G","enabled_by_default":false,"methods":[],"method":""}}"#
        ))
        .expect("parse");
        assert_eq!(none.method, "");
    }

    #[test]
    fn method_update_and_catalog_values() {
        assert_eq!(
            serde_json::to_value(NotificationTemplateMethodUpdate {
                method: NotificationMethod::Webhook
            })
            .expect("serialize"),
            serde_json::json!({"method": "webhook"})
        );
        assert_eq!(NotificationMethod::Inbox.to_string(), "inbox");
        let parsed: NotificationMethod =
            serde_json::from_str(r#""carrier_pigeon""#).expect("fallback");
        assert_eq!(parsed, NotificationMethod::Unknown);
    }

    #[test]
    fn preference_rows_and_both_patch_spellings() {
        let body = format!(
            r#"[{{"id":"{TEMPLATE}","notification_template_id":"{TEMPLATE}","disabled":true,"updated_at":"2026-01-01T00:00:00Z"}}]"#
        );
        let rows: Vec<NotificationPreferenceRow> = serde_json::from_str(&body).expect("parse");
        assert!(rows[0].disabled);
        assert_eq!(serde_json::to_string(&rows).expect("serialize"), body);

        let patch = NotificationPreferencesPatch::disabled([(TEMPLATE.to_owned(), true)]);
        assert_eq!(
            serde_json::to_value(&patch).expect("serialize"),
            serde_json::json!({"disabled": {TEMPLATE: true}})
        );
        let coder =
            NotificationPreferencesPatch::template_disabled_map([(TEMPLATE.to_owned(), false)]);
        assert_eq!(
            serde_json::to_value(&coder).expect("serialize"),
            serde_json::json!({"template_disabled_map": {TEMPLATE: false}})
        );
        // An empty patch sends no keys at all.
        assert_eq!(
            serde_json::to_value(NotificationPreferencesPatch::default()).expect("serialize"),
            serde_json::json!({})
        );
    }

    #[test]
    fn delivery_and_dispatch_bodies_match_the_handlers() {
        assert_eq!(
            serde_json::to_value(TestNotificationRequest::default()).expect("serialize"),
            serde_json::json!({})
        );
        assert_eq!(
            serde_json::to_value(TestNotificationRequest {
                method: Some("smtp".to_owned())
            })
            .expect("serialize"),
            serde_json::json!({"method": "smtp"})
        );
        assert_eq!(
            serde_json::to_value(CustomNotificationRequest {
                content: CustomNotificationContent {
                    title: "Deploy".to_owned(),
                    message: "shipped".to_owned(),
                },
            })
            .expect("serialize"),
            serde_json::json!({"content": {"title": "Deploy", "message": "shipped"}})
        );
        let parsed: DispatchMethodsResponse =
            serde_json::from_str(r#"{"available":["inbox","smtp"],"default":"smtp"}"#)
                .expect("parse");
        assert_eq!(parsed.default_method, "smtp");
        assert_eq!(parsed.available, ["inbox", "smtp"]);
    }

    #[test]
    fn weekly_digest_kind_is_the_stable_public_name() {
        // The kind is the inbox `template_name` filter and the preference
        // lookup key on every generic surface; the wire name is pinned
        // against the 0057 seed and the site digest view.
        assert_eq!(WEEKLY_FAILED_BUILD_DIGEST_KIND, "weekly-failed-build-digest");
        assert_eq!(WEEKLY_FAILED_BUILD_DIGEST_MAX_FAILURES_PER_VERSION, 10);
    }

    #[test]
    fn weekly_digest_projection_round_trips_the_bounded_payload() {
        let digest = WeeklyFailedBuildDigest {
            template_id: uuid::Uuid::nil(),
            template_name: "gpu".to_owned(),
            organization_id: uuid::Uuid::nil(),
            window_start: chrono::DateTime::parse_from_rfc3339("2026-01-01T00:00:00Z")
                .expect("start")
                .with_timezone(&chrono::Utc),
            window_end: chrono::DateTime::parse_from_rfc3339("2026-01-08T00:00:00Z")
                .expect("end")
                .with_timezone(&chrono::Utc),
            failed_builds: 12,
            workspaces_affected: 3,
            versions: vec![DigestVersionFailures {
                version_id: uuid::Uuid::nil(),
                version_name: "v3".to_owned(),
                failed_builds: 12,
                failures: vec![DigestBuildFailure {
                    workspace_name: "research".to_owned(),
                    build_number: 42,
                    transition: "start".to_owned(),
                    reason: "initiator".to_owned(),
                    failed_at: chrono::DateTime::parse_from_rfc3339("2026-01-07T10:00:00Z")
                        .expect("failed")
                        .with_timezone(&chrono::Utc),
                }],
                truncated: true,
            }],
        };
        let encoded = serde_json::to_value(&digest).expect("serialize");
        // Totals stay exact while the failure list stays bounded: the two
        // numbers disagree on purpose, and `truncated` says so.
        assert_eq!(encoded["failed_builds"], 12);
        assert_eq!(encoded["versions"][0]["failed_builds"], 12);
        assert_eq!(encoded["versions"][0]["failures"].as_array().expect("list").len(), 1);
        assert_eq!(encoded["versions"][0]["truncated"], true);
        let parsed: WeeklyFailedBuildDigest =
            serde_json::from_value(encoded).expect("parse back");
        assert_eq!(parsed, digest);
    }
}
