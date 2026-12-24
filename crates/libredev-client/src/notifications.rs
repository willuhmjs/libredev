//! Typed client for the notification administration surface.
//!
//! One lane-owned module so `endpoints.rs` stays untouched. The existing
//! inbox reads and the spec-14 preference helpers in `endpoints.rs` cover
//! the recipient side; this module adds the administration routes mounted
//! by `crates/libredev-server/src/notify/mod.rs`: the unread badge, the
//! deployment pause switch, template catalogs, dispatch-method discovery,
//! test/custom delivery, the Coder-style per-user preferences, and the
//! deployment-level template-method routing.
//!
//! `PUT /notifications/templates/{id}/method` answers `304 Not Modified`
//! when the singleton method is already selected — the server writes
//! neither a row nor an audit event then. `finalize` funnels every
//! non-2xx through the error path, so this client re-reads that status as
//! the successful no-op the contract says it is and returns `Ok(None)`;
//! an actual change returns the refreshed template view.
//!
//! The deployment administration writes (pause, method routing, test
//! delivery) sit behind the narrow `deployment:update` credential scope
//! plus deployment RBAC, so read-only and empty-scope PATs — including an
//! owner's — fail closed with the usual envelope.

use crate::types::notifications::{
    CustomNotificationRequest, DispatchMethodsResponse, NotificationMethod,
    NotificationPreferenceRow, NotificationPreferencesPatch, NotificationSettings,
    NotificationTemplateMethodUpdate, NotificationTemplateView, NotificationUnreadCount,
    TestNotificationRequest, WEEKLY_FAILED_BUILD_DIGEST_KIND,
};
use crate::types::Id;
use crate::{Client, Error, Result};

/// The server's "already in the requested state" answer on the
/// template-method route. `finalize` funnels every non-2xx through the
/// error path, so the client re-reads this status as the successful no-op
/// the contract says it is before any caller sees it.
const STATUS_NOT_MODIFIED: u16 = 304;

impl Client {
    /// The caller's unread inbox count (`GET /notifications/unread`);
    /// owner-scoped like the inbox list.
    pub async fn unread_notification_count(&self) -> Result<i64> {
        let reply: NotificationUnreadCount = self
            .get("/notifications/unread", None::<serde_json::Value>)
            .await?;
        Ok(reply.count)
    }

    /// Deployment-wide notification settings (`GET /notifications/settings`);
    /// any authenticated user may read.
    pub async fn notification_settings(&self) -> Result<NotificationSettings> {
        self.get("/notifications/settings", None::<serde_json::Value>)
            .await
    }

    /// Replace the deployment notification settings
    /// (`PUT /notifications/settings`): the pause switch stops delivery
    /// without discarding queued messages. Requires the narrow
    /// `deployment:update` credential scope plus deployment RBAC; the
    /// response echoes the submitted state.
    pub async fn update_notification_settings(
        &self,
        settings: &NotificationSettings,
    ) -> Result<NotificationSettings> {
        self.put("/notifications/settings", settings).await
    }

    /// Live template metadata for the preference controls
    /// (`GET /notifications/templates`). `group_name` and `methods` are
    /// preserved verbatim from the wire — the preference controls render
    /// from them; `method` is the selected singleton ("" when none).
    pub async fn notification_templates(&self) -> Result<Vec<NotificationTemplateView>> {
        self.get("/notifications/templates", None::<serde_json::Value>)
            .await
    }

    /// Lifecycle templates only (`GET /notifications/templates/system`):
    /// the general catalog retained to the `Workspace Events` group;
    /// custom test templates remain on [`Client::notification_templates`].
    pub async fn system_notification_templates(&self) -> Result<Vec<NotificationTemplateView>> {
        self.get(
            "/notifications/templates/system",
            None::<serde_json::Value>,
        )
        .await
    }

    /// Configured external transports and the deployment default used by
    /// test/custom enqueueing (`GET /notifications/dispatch-methods`).
    pub async fn notification_dispatch_methods(&self) -> Result<DispatchMethodsResponse> {
        self.get(
            "/notifications/dispatch-methods",
            None::<serde_json::Value>,
        )
        .await
    }

    /// Enqueue a test notification to the caller
    /// (`POST /notifications/test`). `method: None` selects the
    /// deployment default. Answers `204`; delivery failures are not
    /// reflected in the response. Requires the deployment administration
    /// gate.
    pub async fn send_test_notification(&self, method: Option<&str>) -> Result<()> {
        let request = TestNotificationRequest {
            method: method.map(str::to_owned),
        };
        self.post_unit("/notifications/test", &request).await
    }

    /// Enqueue a self-addressed custom notification
    /// (`POST /notifications/custom`). Answers `204` once the inbox row
    /// is queued; a paused notifier still answers `204`.
    pub async fn send_custom_notification(
        &self,
        request: &CustomNotificationRequest,
    ) -> Result<()> {
        self.post_unit("/notifications/custom", request).await
    }

    /// Full preference rows for one user
    /// (`GET /users/{user}/notifications/preferences`, id string or
    /// username; `"me"` addresses the caller). Richer than the spec-14
    /// helper in `endpoints.rs`: rows carry the row id and last write.
    pub async fn user_notification_preferences(
        &self,
        user: &str,
    ) -> Result<Vec<NotificationPreferenceRow>> {
        self.get(
            &format!("/users/{user}/notifications/preferences"),
            None::<serde_json::Value>,
        )
        .await
    }

    /// Merge-update one user's template preferences
    /// (`PUT /users/{user}/notifications/preferences`). Both server-
    /// accepted spellings travel through [`NotificationPreferencesPatch`];
    /// a template absent from every map keeps its current state, and the
    /// response is the full new row set.
    pub async fn update_user_notification_preferences(
        &self,
        user: &str,
        patch: &NotificationPreferencesPatch,
    ) -> Result<Vec<NotificationPreferenceRow>> {
        self.put(
            &format!("/users/{user}/notifications/preferences"),
            patch,
        )
        .await
    }

    /// Choose the delivery route for one event template
    /// (`PUT /notifications/templates/{id}/method`): a deployment-level
    /// write behind the `deployment:update` gate. Only the implemented
    /// methods are accepted — [`NotificationMethod::Slack`] is canonical
    /// but unimplemented, so the server refuses it with a validation
    /// envelope naming `method`. Repeating the already-selected method
    /// answers `304` (successful no-op, no row and no audit event) and
    /// decodes as `Ok(None)`; a real change returns the refreshed view.
    pub async fn update_notification_template_method(
        &self,
        notification_template: Id,
        method: NotificationMethod,
    ) -> Result<Option<NotificationTemplateView>> {
        let body = NotificationTemplateMethodUpdate { method };
        let result = self
            .send(
                reqwest::Method::PUT,
                &format!("/notifications/templates/{notification_template}/method"),
                None,
                Some(serde_json::to_value(&body).expect("method update serializes")),
            )
            .await;
        match result {
            Ok(response) => Ok(Some(response.json::<NotificationTemplateView>().await?)),
            Err(Error::Status {
                status: STATUS_NOT_MODIFIED,
                ..
            }) => Ok(None),
            Err(error) => Err(error),
        }
    }

    // ---- Weekly failed-build digest (reports/weekly-failed-build-digest.md) ----
    //
    // The digest kind rides the GENERIC catalog and preference routes above:
    // no new management endpoint exists or is needed. These helpers only
    // compose the existing reads/writes around the stable
    // `weekly-failed-build-digest` template name seeded by migration 0057.

    /// Locate the digest template row in the generic catalog
    /// (`GET /notifications/templates` filtered by the stable kind name).
    /// `None` means the deployment predates migration 0057 and has no
    /// digest to prefer.
    pub async fn weekly_failed_build_digest_template(
        &self,
    ) -> Result<Option<NotificationTemplateView>> {
        let templates = self.notification_templates().await?;
        Ok(templates
            .into_iter()
            .find(|template| template.name == WEEKLY_FAILED_BUILD_DIGEST_KIND))
    }

    /// The caller's effective digest state: `None` when the deployment has
    /// no digest template, otherwise explicit preference row wins and the
    /// template default (enabled) fills the gap.
    pub async fn weekly_failed_build_digest_enabled(&self) -> Result<Option<bool>> {
        let Some(template) = self.weekly_failed_build_digest_template().await? else {
            return Ok(None);
        };
        let rows = self.user_notification_preferences("me").await?;
        let explicit = rows
            .iter()
            .find(|row| row.notification_template_id == template.id)
            .map(|row| row.disabled);
        Ok(Some(!explicit.unwrap_or(!template.enabled_by_default)))
    }

    /// Opt the caller in or out of the weekly digest: a sparse preference
    /// write (`PUT /users/me/notifications/preferences`) keyed by the digest
    /// template id. The server owns the merge; a missing template is a
    /// local 404-shaped failure, never a silent no-op.
    pub async fn set_weekly_failed_build_digest_enabled(&self, enabled: bool) -> Result<()> {
        let template = self
            .weekly_failed_build_digest_template()
            .await?
            .ok_or_else(|| Error::Status {
                status: 404,
                body: format!(
                    "notification template {WEEKLY_FAILED_BUILD_DIGEST_KIND} is not registered"
                ),
            })?;
        self.update_user_notification_preferences(
            "me",
            &NotificationPreferencesPatch::disabled([(template.id.to_string(), !enabled)]),
        )
        .await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{body_json, method, path},
    };

    const TS: &str = "2026-01-01T00:00:00Z";
    const TEMPLATE: &str = "018f7d3e-6f1a-7b2c-9c3d-a1b2c3d4e5f6";
    const USER: &str = "018f7d3e-6f1a-7b2c-9c3d-a1b2c3d4e5f7";

    fn client(server: &MockServer) -> Client {
        Client::new(server.uri(), "test-token")
    }

    fn template_json(method: &str, methods: &[&str]) -> Value {
        json!({
            "id": TEMPLATE,
            "name": "workspace-build-failed",
            "group_name": "Workspace Events",
            "enabled_by_default": true,
            "methods": methods,
            "method": method,
        })
    }

    fn respond_with(reply: Value) -> ResponseTemplate {
        ResponseTemplate::new(200).set_body_json(reply)
    }

    #[tokio::test]
    async fn unread_badge_unwraps_the_count_envelope() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/v1/notifications/unread"))
            .respond_with(respond_with(json!({"count": 3})))
            .mount(&server)
            .await;
        assert_eq!(
            client(&server)
                .unread_notification_count()
                .await
                .expect("badge"),
            3
        );
    }

    #[tokio::test]
    async fn settings_pause_round_trips_the_deployed_state() {
        let server = MockServer::start().await;
        Mock::given(method("PUT"))
            .and(path("/api/v1/notifications/settings"))
            .and(body_json(json!({"notifier_paused": true})))
            .respond_with(respond_with(json!({"notifier_paused": true})))
            .mount(&server)
            .await;
        let updated = client(&server)
            .update_notification_settings(&NotificationSettings {
                notifier_paused: true,
            })
            .await
            .expect("pause applied");
        assert!(updated.notifier_paused);
    }

    #[tokio::test]
    async fn empty_scope_credential_is_refused_by_the_deployment_gate() {
        let server = MockServer::start().await;
        Mock::given(method("PUT"))
            .and(path("/api/v1/notifications/settings"))
            .respond_with(ResponseTemplate::new(403).set_body_json(json!({
                "message": "You do not have permission to perform this action.",
                "detail": "credential lacks the deployment:update scope",
                "code": "FORBIDDEN",
                "request_id": "req-1",
            })))
            .mount(&server)
            .await;
        let error = client(&server)
            .update_notification_settings(&NotificationSettings::default())
            .await
            .expect_err("empty-scope PAT fails closed");
        let crate::Error::Api { status, .. } = error else {
            panic!("expected the decoded api envelope, got {error:?}");
        };
        assert_eq!(status, 403);
    }

    #[tokio::test]
    async fn template_catalogs_preserve_group_and_method_projections() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/v1/notifications/templates"))
            .respond_with(respond_with(json!([
                template_json("smtp", &["smtp", "webhook"]),
                json!({
                    "id": USER,
                    "name": "custom-test",
                    "group_name": "Custom",
                    "enabled_by_default": false,
                    "methods": [],
                    "method": "",
                }),
            ])))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/v1/notifications/templates/system"))
            .respond_with(respond_with(json!([template_json("smtp", &["smtp"])])))
            .mount(&server)
            .await;
        let all = client(&server)
            .notification_templates()
            .await
            .expect("catalog");
        assert_eq!(all[0].group_name, "Workspace Events");
        assert_eq!(all[0].methods, ["smtp", "webhook"]);
        assert_eq!(all[0].method, "smtp");
        assert_eq!(all[1].group_name, "Custom");
        assert_eq!(all[1].method, "");
        let lifecycle = client(&server)
            .system_notification_templates()
            .await
            .expect("lifecycle subset");
        assert!(
            lifecycle
                .iter()
                .all(|template| template.group_name == "Workspace Events")
        );
    }

    #[tokio::test]
    async fn method_change_returns_the_view_but_a_no_op_returns_none() {
        let server = MockServer::start().await;
        // One route, two calls: change first (200 + refreshed view), then
        // repeat (304, no body, nothing written).
        Mock::given(method("PUT"))
            .and(path(format!(
                "/api/v1/notifications/templates/{TEMPLATE}/method"
            )))
            .and(body_json(json!({"method": "webhook"})))
            .respond_with(respond_with(template_json("webhook", &["webhook"])))
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path(format!(
                "/api/v1/notifications/templates/{TEMPLATE}/method"
            )))
            .and(body_json(json!({"method": "smtp"})))
            .respond_with(ResponseTemplate::new(304))
            .mount(&server)
            .await;
        let template_id = Id::parse_str(TEMPLATE).expect("template id");
        let changed = client(&server)
            .update_notification_template_method(template_id, NotificationMethod::Webhook)
            .await
            .expect("method change")
            .expect("refreshed view");
        assert_eq!(changed.method, "webhook");
        // The no-op keeps the group/method projections intact on the wire
        // while decoding as a successful absence of change.
        let no_op = client(&server)
            .update_notification_template_method(template_id, NotificationMethod::Smtp)
            .await
            .expect("304 is a successful no-op");
        assert!(no_op.is_none());
    }

    #[tokio::test]
    async fn unimplemented_method_is_refused_with_the_named_validation() {
        let server = MockServer::start().await;
        Mock::given(method("PUT"))
            .and(path(format!(
                "/api/v1/notifications/templates/{TEMPLATE}/method"
            )))
            .respond_with(ResponseTemplate::new(400).set_body_json(json!({
                "message": "Invalid request.",
                "code": "VALIDATION_FAILED",
                "request_id": "req-1",
                "validations": [{
                    "field": "method",
                    "detail": "\"slack\" is not a valid method; inbox, smtp, or webhook are the available options"
                }],
            })))
            .mount(&server)
            .await;
        let error = client(&server)
            .update_notification_template_method(
                Id::parse_str(TEMPLATE).expect("template id"),
                NotificationMethod::Slack,
            )
            .await
            .expect_err("canonical-but-unimplemented method is refused");
        let crate::Error::Api { status, error } = error else {
            panic!("expected the decoded api envelope, got {error:?}");
        };
        assert_eq!(status, 400);
        assert_eq!(error.validations[0].field, "method");
    }

    #[tokio::test]
    async fn dispatch_methods_renames_the_default_keyword_key() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/v1/notifications/dispatch-methods"))
            .respond_with(respond_with(
                json!({"available": ["inbox", "smtp"], "default": "smtp"}),
            ))
            .mount(&server)
            .await;
        let methods = client(&server)
            .notification_dispatch_methods()
            .await
            .expect("dispatch methods");
        assert_eq!(methods.available, ["inbox", "smtp"]);
        assert_eq!(methods.default_method, "smtp");
    }

    #[tokio::test]
    async fn test_delivery_sends_default_body_and_accepts_204() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/v1/notifications/test"))
            .and(body_json(json!({})))
            .respond_with(ResponseTemplate::new(204))
            .mount(&server)
            .await;
        client(&server)
            .send_test_notification(None)
            .await
            .expect("204 counts as queued");
    }

    #[tokio::test]
    async fn test_delivery_method_selection_travels_in_the_body() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/v1/notifications/test"))
            .and(body_json(json!({"method": "smtp"})))
            .respond_with(ResponseTemplate::new(204))
            .mount(&server)
            .await;
        client(&server)
            .send_test_notification(Some("smtp"))
            .await
            .expect("204 counts as queued");
    }

    #[tokio::test]
    async fn custom_notification_sends_the_content_block() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/v1/notifications/custom"))
            .and(body_json(json!({"content": {"title": "Deploy", "message": "shipped"}})))
            .respond_with(ResponseTemplate::new(204))
            .mount(&server)
            .await;
        client(&server)
            .send_custom_notification(&CustomNotificationRequest {
                content: crate::types::notifications::CustomNotificationContent {
                    title: "Deploy".to_owned(),
                    message: "shipped".to_owned(),
                },
            })
            .await
            .expect("204 counts as queued");
    }

    #[tokio::test]
    async fn coder_preferences_round_trip_full_rows_and_both_patch_spellings() {
        let server = MockServer::start().await;
        let rows = json!([{
            "id": USER,
            "notification_template_id": TEMPLATE,
            "disabled": true,
            "updated_at": TS,
        }]);
        Mock::given(method("GET"))
            .and(path(format!("/api/v1/users/{USER}/notifications/preferences")))
            .respond_with(respond_with(rows.clone()))
            .mount(&server)
            .await;
        // Both accepted spellings merge server-side; the Coder map wins
        // when a body carries both, so the wire may too.
        Mock::given(method("PUT"))
            .and(path(format!("/api/v1/users/{USER}/notifications/preferences")))
            .and(body_json(json!({"template_disabled_map": {TEMPLATE: false}})))
            .respond_with(respond_with(
                json!([{ "id": USER, "notification_template_id": TEMPLATE,
                         "disabled": false, "updated_at": TS }]),
            ))
            .mount(&server)
            .await;
        let target = Id::parse_str(USER).expect("user id");
        let rows = client(&server)
            .user_notification_preferences(&target.to_string())
            .await
            .expect("preference rows");
        assert!(rows[0].disabled);
        assert_eq!(rows[0].notification_template_id.to_string(), TEMPLATE);
        let updated = client(&server)
            .update_user_notification_preferences(
                &target.to_string(),
                &NotificationPreferencesPatch::template_disabled_map([(
                    TEMPLATE.to_owned(),
                    false,
                )]),
            )
            .await
            .expect("merge update");
        assert!(!updated[0].disabled);
    }

    const DIGEST: &str = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";

    fn digest_template_json() -> Value {
        json!({
            "id": DIGEST,
            "name": WEEKLY_FAILED_BUILD_DIGEST_KIND,
            "group_name": "Workspace Events",
            "enabled_by_default": true,
            "methods": ["inbox"],
            "method": "inbox",
        })
    }

    #[tokio::test]
    async fn digest_preference_defaults_to_enabled_without_an_explicit_row() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/v1/notifications/templates"))
            .respond_with(respond_with(json!([
                template_json("smtp", &["smtp"]),
                digest_template_json(),
            ])))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/v1/users/me/notifications/preferences"))
            .respond_with(respond_with(json!([])))
            .mount(&server)
            .await;
        let template = client(&server)
            .weekly_failed_build_digest_template()
            .await
            .expect("catalog")
            .expect("digest template registered");
        assert_eq!(template.name, WEEKLY_FAILED_BUILD_DIGEST_KIND);
        assert_eq!(
            client(&server)
                .weekly_failed_build_digest_enabled()
                .await
                .expect("preference read"),
            Some(true)
        );
    }

    #[tokio::test]
    async fn digest_preference_explicit_opt_out_beats_the_default() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/v1/notifications/templates"))
            .respond_with(respond_with(json!([digest_template_json()])))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/v1/users/me/notifications/preferences"))
            .respond_with(respond_with(json!([{
                "id": USER,
                "notification_template_id": DIGEST,
                "disabled": true,
                "updated_at": TS,
            }])))
            .mount(&server)
            .await;
        assert_eq!(
            client(&server)
                .weekly_failed_build_digest_enabled()
                .await
                .expect("preference read"),
            Some(false)
        );
    }

    #[tokio::test]
    async fn digest_opt_out_writes_the_sparse_disabled_map() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/v1/notifications/templates"))
            .respond_with(respond_with(json!([digest_template_json()])))
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path("/api/v1/users/me/notifications/preferences"))
            .and(body_json(json!({"disabled": {DIGEST: true}})))
            .respond_with(respond_with(json!([{
                "id": USER,
                "notification_template_id": DIGEST,
                "disabled": true,
                "updated_at": TS,
            }])))
            .mount(&server)
            .await;
        client(&server)
            .set_weekly_failed_build_digest_enabled(false)
            .await
            .expect("opt-out rides the generic preference route");
    }

    #[tokio::test]
    async fn digest_opt_in_clears_the_disabled_flag() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/v1/notifications/templates"))
            .respond_with(respond_with(json!([digest_template_json()])))
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path("/api/v1/users/me/notifications/preferences"))
            .and(body_json(json!({"disabled": {DIGEST: false}})))
            .respond_with(respond_with(json!([{
                "id": USER,
                "notification_template_id": DIGEST,
                "disabled": false,
                "updated_at": TS,
            }])))
            .mount(&server)
            .await;
        client(&server)
            .set_weekly_failed_build_digest_enabled(true)
            .await
            .expect("opt-in re-enables explicitly");
    }

    #[tokio::test]
    async fn digest_state_is_none_and_opt_in_fails_before_a_0057_deployment() {
        let server = MockServer::start().await;
        // Catalog without the digest row: reads answer "no digest here",
        // and the opt-in refuses locally instead of writing a stray
        // preference keyed by a guessed id.
        Mock::given(method("GET"))
            .and(path("/api/v1/notifications/templates"))
            .respond_with(respond_with(json!([template_json("smtp", &["smtp"])])))
            .mount(&server)
            .await;
        assert_eq!(
            client(&server)
                .weekly_failed_build_digest_enabled()
                .await
                .expect("catalog without the digest"),
            None
        );
        let error = client(&server)
            .set_weekly_failed_build_digest_enabled(false)
            .await
            .expect_err("no template, no write");
        let crate::Error::Status { status, .. } = error else {
            panic!("expected the local 404-shaped refusal, got {error:?}");
        };
        assert_eq!(status, 404);
    }
}
