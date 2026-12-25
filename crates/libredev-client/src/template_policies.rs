//! Typed client for the template lifecycle-policy management surface.
//!
//! Exposes the two audit findings' columns through the routes that already
//! exist — no new endpoints:
//!
//! * `GET   /templates/{id}` and `PATCH /templates/{id}`
//!   (`crates/libredev-server/src/templates/{handlers.rs,lifecycle.rs}`)
//! * `GET`/`PUT /templates/{id}/schedule`
//!   (`crates/libredev-server/src/workspaces/scheduling.rs`)
//!
//! The managed facts are the failed-build cleanup grace (`failure_ttl_ms`),
//! the dormancy inactivity window (`dormant_after_ms`), the dormant
//! auto-delete delay (`auto_delete_when_dormant_ms`), the activity-bump
//! window (`activity_bump_ms`), and the running-job cancellation flag
//! (`allow_user_cancel_jobs`). Wire semantics are uniform: a timing `0` is
//! the explicit DISABLED value (never "unset"), an absent or null key on a
//! write means "leave the stored value unchanged", and the server refuses
//! negative or over-100-year values with `400 VALIDATION_FAILED`. Both the
//! scheduler sweeps and the usage-ping bump read these columns live, so a write
//! here applies to EXISTING workspaces on the next evaluation — nothing is
//! copied onto workspace rows (dormancy itself is one-way: an already-dormant
//! workspace does not wake when the window is later widened or disabled).

use serde::{Deserialize, Serialize};

use crate::types::Id;
use crate::{Client, Result};

/// Merge document for the five lifecycle-policy keys. Serializes sparse:
/// absent (`None`) keys never appear, so a half-filled patch cannot clobber
/// values it never carried, and `Some(0)` rides explicitly as the disabled
/// value. An entirely empty patch is rejected server-side (`400`) by the
/// PATCH contract — send at least one key.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TemplatePolicyPatch {
    /// Failed-build cleanup grace in milliseconds (0 = never clean up).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_ttl_ms: Option<i64>,
    /// Inactivity window before dormancy in milliseconds (0 = never dormant).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dormant_after_ms: Option<i64>,
    /// Delay after dormancy before auto-deletion in milliseconds
    /// (0 = never auto-delete).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_delete_when_dormant_ms: Option<i64>,
    /// Activity-bump window in milliseconds (0 = pings never extend the
    /// autostop deadline; maximum 100 years). The ordinary `now + bump` target
    /// becomes `autostart + effective TTL` only on a strict crossing of a future
    /// allowed autostart; existing deadlines move forward only and stay capped.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub activity_bump_ms: Option<i64>,
    /// With `false`, ONLY the deployment owner role overrides the running-job
    /// restriction after the normal authorization ceiling; workspace ownership
    /// alone does NOT override it. Pending-job cancellation remains exempt.
    /// `true` restores ordinary cancellation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_user_cancel_jobs: Option<bool>,
}

impl TemplatePolicyPatch {
    /// True when no key would be serialized — such a PATCH is rejected by
    /// the server's merge-document contract.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.failure_ttl_ms.is_none()
            && self.dormant_after_ms.is_none()
            && self.auto_delete_when_dormant_ms.is_none()
            && self.activity_bump_ms.is_none()
            && self.allow_user_cancel_jobs.is_none()
    }
}

/// The lifecycle-policy slice of a template, decoded from either wire shape
/// (the `Template` row or the `TemplateScheduleView`). On a row from a
/// deployment predating the columns every field is `None` — that is unknown,
/// NOT disabled: absence never means `0` or "cancellation restricted".
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TemplatePolicies {
    pub failure_ttl_ms: Option<i64>,
    pub dormant_after_ms: Option<i64>,
    pub auto_delete_when_dormant_ms: Option<i64>,
    pub activity_bump_ms: Option<i64>,
    pub allow_user_cancel_jobs: Option<bool>,
}

/// Tolerant-rollout decode of one row: reads the five keys from a JSON
/// object, mapping absent or null to `None` and keeping an explicit `0` or
/// `false` as the real value it is.
fn policies_from_value(value: &serde_json::Value) -> TemplatePolicies {
    fn milliseconds(value: &serde_json::Value, key: &str) -> Option<i64> {
        value.get(key).and_then(serde_json::Value::as_i64)
    }
    TemplatePolicies {
        failure_ttl_ms: milliseconds(value, "failure_ttl_ms"),
        dormant_after_ms: milliseconds(value, "dormant_after_ms"),
        auto_delete_when_dormant_ms: milliseconds(value, "auto_delete_when_dormant_ms"),
        activity_bump_ms: milliseconds(value, "activity_bump_ms"),
        allow_user_cancel_jobs: value
            .get("allow_user_cancel_jobs")
            .and_then(serde_json::Value::as_bool),
    }
}

impl Client {
    /// Read the template's lifecycle policies (`GET /templates/{id}`).
    /// Unknown or soft-deleted templates answer `404`; a template the caller
    /// cannot read is also `404` (existence-hiding).
    ///
    /// # Errors
    ///
    /// Propagates transport failures and API errors unchanged, including
    /// `401` on a bad token and `404` on an unseen template.
    pub async fn template_lifecycle_policies(&self, template_id: Id) -> Result<TemplatePolicies> {
        let row: serde_json::Value = self
            .get(&format!("/templates/{template_id}"), None::<[(&str, &str); 0]>)
            .await?;
        Ok(policies_from_value(&row))
    }

    /// Sparse-update the lifecycle policies through the metadata PATCH
    /// (`PATCH /templates/{id}`). Only the keys set on the patch are sent;
    /// `Some(0)` (timing) and `Some(false)` (cancellation) are explicit
    /// writes, absent keys keep their stored values. Negative timings are
    /// refused by the server with `400 VALIDATION_FAILED`; an empty patch is
    /// refused too, so check [`TemplatePolicyPatch::is_empty`] first if the
    /// caller may have changed nothing.
    ///
    /// The reply is the complete updated row projected to the policy slice.
    ///
    /// # Errors
    ///
    /// Propagates transport failures and API errors unchanged, including
    /// `400` on a negative or empty patch, `401`/`403` on authn/authz, and
    /// `404` on an unseen template.
    pub async fn update_template_lifecycle_policies(
        &self,
        template_id: Id,
        patch: &TemplatePolicyPatch,
    ) -> Result<TemplatePolicies> {
        let row: serde_json::Value = self
            .patch(&format!("/templates/{template_id}"), patch)
            .await?;
        Ok(policies_from_value(&row))
    }

    /// Read the lifecycle policies through the schedule contract
    /// (`GET /templates/{id}/schedule`). That view always emits every key,
    /// so the fields come back non-null on any current deployment.
    ///
    /// # Errors
    ///
    /// Propagates transport failures and API errors unchanged, including
    /// `401` without read scope and `404` on an unseen template.
    pub async fn template_schedule_policies(&self, template_id: Id) -> Result<TemplatePolicies> {
        let view = self.template_schedule(template_id).await?;
        Ok(TemplatePolicies {
            failure_ttl_ms: Some(view.failure_ttl_ms),
            dormant_after_ms: Some(view.dormant_after_ms),
            auto_delete_when_dormant_ms: Some(view.auto_delete_when_dormant_ms),
            activity_bump_ms: Some(view.activity_bump_ms),
            allow_user_cancel_jobs: Some(view.allow_user_cancel_jobs),
        })
    }

    /// Sparse-update the lifecycle policies through the schedule contract
    /// (`PUT /templates/{id}/schedule`). The body carries ONLY the policy
    /// keys that are set — the autostart/autostop-requirement bitmap fields
    /// stay absent and therefore unchanged. Same zero-means-disabled and
    /// negative-refusal semantics as
    /// [`Client::update_template_lifecycle_policies`].
    ///
    /// # Errors
    ///
    /// Propagates transport failures and API errors unchanged, including
    /// `400` on a negative timing, `403` without the template update grant,
    /// and `404` on an unseen template.
    pub async fn update_template_schedule_policies(
        &self,
        template_id: Id,
        patch: &TemplatePolicyPatch,
    ) -> Result<TemplatePolicies> {
        let request = crate::types::UpdateTemplateScheduleRequest {
            failure_ttl_ms: patch.failure_ttl_ms,
            dormant_after_ms: patch.dormant_after_ms,
            auto_delete_when_dormant_ms: patch.auto_delete_when_dormant_ms,
            activity_bump_ms: patch.activity_bump_ms,
            allow_user_cancel_jobs: patch.allow_user_cancel_jobs,
            ..Default::default()
        };
        let view = self.put_template_schedule(template_id, &request).await?;
        Ok(TemplatePolicies {
            failure_ttl_ms: Some(view.failure_ttl_ms),
            dormant_after_ms: Some(view.dormant_after_ms),
            auto_delete_when_dormant_ms: Some(view.auto_delete_when_dormant_ms),
            activity_bump_ms: Some(view.activity_bump_ms),
            allow_user_cancel_jobs: Some(view.allow_user_cancel_jobs),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{method, path},
    };

    const TEMPLATE: &str = "018f7d3e-6f1a-7b2c-9c3d-a1b2c3d4e5f6";

    fn client(server: &MockServer) -> Client {
        Client::new(server.uri(), "test-token")
    }

    fn id() -> Id {
        Id::parse_str(TEMPLATE).expect("template id should parse")
    }

    #[test]
    fn patch_serializes_sparse_and_keeps_zero_apart_from_absent() {
        let empty = TemplatePolicyPatch::default();
        assert!(empty.is_empty());
        assert_eq!(serde_json::to_value(&empty).expect("serialize"), json!({}));

        let sparse = TemplatePolicyPatch {
            dormant_after_ms: Some(0),
            allow_user_cancel_jobs: Some(false),
            ..Default::default()
        };
        assert_eq!(
            serde_json::to_value(&sparse).expect("serialize"),
            json!({ "dormant_after_ms": 0, "allow_user_cancel_jobs": false })
        );

        let full = TemplatePolicyPatch {
            failure_ttl_ms: Some(1),
            dormant_after_ms: Some(2),
            auto_delete_when_dormant_ms: Some(3),
            activity_bump_ms: Some(0),
            allow_user_cancel_jobs: Some(true),
        };
        assert!(!full.is_empty());
        assert_eq!(
            serde_json::to_value(&full).expect("serialize"),
            json!({
                "failure_ttl_ms": 1,
                "dormant_after_ms": 2,
                "auto_delete_when_dormant_ms": 3,
                "activity_bump_ms": 0,
                "allow_user_cancel_jobs": true,
            })
        );
    }

    #[test]
    fn row_projection_keeps_absent_null_and_zero_apart() {
        // A pre-column row (or explicit nulls) reads as unknown, never 0.
        let old = policies_from_value(&json!({ "name": "docker" }));
        assert_eq!(old, TemplatePolicies::default());
        let nulled = policies_from_value(&json!({
            "failure_ttl_ms": null,
            "allow_user_cancel_jobs": null,
        }));
        assert_eq!(nulled, TemplatePolicies::default());

        // Zero and false are real facts and must survive.
        let current = policies_from_value(&json!({
            "failure_ttl_ms": 86_400_000i64,
            "dormant_after_ms": 0i64,
            "auto_delete_when_dormant_ms": 604_800_000i64,
            "activity_bump_ms": 0i64,
            "allow_user_cancel_jobs": false,
        }));
        assert_eq!(current.failure_ttl_ms, Some(86_400_000));
        assert_eq!(current.dormant_after_ms, Some(0));
        assert_eq!(current.auto_delete_when_dormant_ms, Some(604_800_000));
        assert_eq!(current.activity_bump_ms, Some(0));
        assert_eq!(current.allow_user_cancel_jobs, Some(false));
    }

    #[tokio::test]
    async fn read_projects_the_policy_slice_from_the_row() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!("/api/v1/templates/{TEMPLATE}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": TEMPLATE,
                "name": "docker",
                "failure_ttl_ms": 86_400_000i64,
                "dormant_after_ms": 3_600_000i64,
                "auto_delete_when_dormant_ms": 0i64,
                "activity_bump_ms": 3_600_000i64,
                "allow_user_cancel_jobs": true,
            })))
            .mount(&server)
            .await;

        let policies = client(&server)
            .template_lifecycle_policies(id())
            .await
            .expect("read policies");
        assert_eq!(policies.failure_ttl_ms, Some(86_400_000));
        assert_eq!(policies.dormant_after_ms, Some(3_600_000));
        assert_eq!(policies.auto_delete_when_dormant_ms, Some(0));
        assert_eq!(policies.activity_bump_ms, Some(3_600_000));
        assert_eq!(policies.allow_user_cancel_jobs, Some(true));
    }

    #[tokio::test]
    async fn patch_posts_only_the_changed_keys_and_decodes_the_reply() {
        let server = MockServer::start().await;
        Mock::given(method("PATCH"))
            .and(path(format!("/api/v1/templates/{TEMPLATE}")))
            .respond_with(move |request: &wiremock::Request| {
                let body: serde_json::Value =
                    serde_json::from_slice(&request.body).expect("json body");
                assert_eq!(
                    body,
                    json!({ "dormant_after_ms": 0, "allow_user_cancel_jobs": false })
                );
                ResponseTemplate::new(200).set_body_json(json!({
                    "id": TEMPLATE,
                    "failure_ttl_ms": 86_400_000i64,
                    "dormant_after_ms": 0i64,
                    "auto_delete_when_dormant_ms": 0i64,
                    "activity_bump_ms": 3_600_000i64,
                    "allow_user_cancel_jobs": false,
                }))
            })
            .mount(&server)
            .await;

        let policies = client(&server)
            .update_template_lifecycle_policies(
                id(),
                &TemplatePolicyPatch {
                    dormant_after_ms: Some(0),
                    allow_user_cancel_jobs: Some(false),
                    ..Default::default()
                },
            )
            .await
            .expect("sparse policy patch");
        assert_eq!(policies.dormant_after_ms, Some(0));
        assert_eq!(policies.allow_user_cancel_jobs, Some(false));
        assert_eq!(policies.failure_ttl_ms, Some(86_400_000));
    }

    #[tokio::test]
    async fn negative_timing_surfaces_the_server_validation_error() {
        let server = MockServer::start().await;
        Mock::given(method("PATCH"))
            .and(path(format!("/api/v1/templates/{TEMPLATE}")))
            .respond_with(ResponseTemplate::new(400).set_body_json(json!({
                "message": "validation failed",
                "code": "VALIDATION_FAILED",
                "validations": { "dormant_after_ms": "must not be negative" },
            })))
            .mount(&server)
            .await;

        let error = client(&server)
            .update_template_lifecycle_policies(
                id(),
                &TemplatePolicyPatch {
                    dormant_after_ms: Some(-1),
                    ..Default::default()
                },
            )
            .await
            .expect_err("negative window must fail");
        let crate::Error::Api { status, .. } = &error else {
            panic!("expected a decoded API error, got {error:?}");
        };
        assert_eq!(*status, 400);
    }

    #[tokio::test]
    async fn schedule_patch_carries_only_policy_keys() {
        let server = MockServer::start().await;
        Mock::given(method("PUT"))
            .and(path(format!("/api/v1/templates/{TEMPLATE}/schedule")))
            .respond_with(move |request: &wiremock::Request| {
                let body: serde_json::Value =
                    serde_json::from_slice(&request.body).expect("json body");
                // The bitmap/allow-flag fields must stay absent — a policy
                // write never touches the autostart/autostop requirements.
                assert_eq!(body, json!({ "activity_bump_ms": 0 }));
                ResponseTemplate::new(200).set_body_json(json!({
                    "autostop_requirement_days_of_week": 0,
                    "autostop_requirement_weeks": 0,
                    "autostart_block_days_of_week": 0,
                    "allow_user_autostart": true,
                    "allow_user_autostop": true,
                    "failure_ttl_ms": 0i64,
                    "dormant_after_ms": 0i64,
                    "auto_delete_when_dormant_ms": 0i64,
                    "activity_bump_ms": 0i64,
                    "allow_user_cancel_jobs": true,
                    "can_update": true,
                }))
            })
            .mount(&server)
            .await;

        let policies = client(&server)
            .update_template_schedule_policies(
                id(),
                &TemplatePolicyPatch {
                    activity_bump_ms: Some(0),
                    ..Default::default()
                },
            )
            .await
            .expect("schedule policy patch");
        assert_eq!(policies.activity_bump_ms, Some(0));
        assert_eq!(policies.allow_user_cancel_jobs, Some(true));
    }
}
