//! Insights report payloads (`/insights/*`, spec 02 insights rows).
//!
//! One shared wire definition for all six mounted report routes
//! (`GET /insights/usage`, `/insights/daus`, `/insights/user-activity`,
//! `/insights/user-latency`, `/insights/templates`,
//! `/insights/user-status-counts`, served by
//! `crates/libredev-server/src/backfill/insights{.rs,/reports.rs}`), pinned
//! against both the server serializers and the frontend vocabulary in
//! `site/src/lib/api/insights.ts`.
//!
//! The aggregates describe what the schema records, and the DTOs mirror
//! that stance: closed sessions contribute durations, agent stats contribute
//! latency samples, and absent sources answer with empty collections or the
//! documented sentinel (`-1` percentiles) — never synthetic values. The two
//! response shapes with conditionally present members match the server's
//! skip rules exactly:
//!
//! - `TemplateInsightsResponse.report` / `.interval_reports` are emitted
//!   only when the matching `sections` entry was requested, so both decode
//!   as optional.
//! - `TemplateAppUsage.seconds_is_upper_bound` is skipped when `false` and
//!   `TemplateParameterUsage.options` when empty (both optional in the
//!   frontend type).
//!
//! NULL end-user attribution (migration `0054_connection_audit_lifecycle`)
//! splits the per-user rows of `user-activity` and `user-latency`:
//! `user_id` is the *end user*, resolved only from a server-side attach
//! grant, so `null` means "unknown end user" — never the workspace owner.
//! `UserActivity`/`UserLatency` model that honestly (`Option`, and an
//! omitted key decodes as unknown too). Reports keep unknown rows as their
//! own bucket with the server's recorded totals; no decoder or display
//! path re-attributes them to any named identity, and the rows themselves
//! are auditor/site-scope-only at the read boundary.

use std::collections::BTreeMap;

use crate::{wire_enum, Id, Timestamp};
use serde::{Deserialize, Serialize};

/// `GET /insights/usage` response: the monitoring page summary. Every
/// number is a real aggregate over the baseline schema; `workspace_count`
/// is live state (current, not period-scoped) exactly as the server emits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct InsightsSummary {
    /// Period start.
    #[cfg_attr(feature = "utoipa", schema(value_type = DateTime<Utc>))]
    pub period_start: Timestamp,
    /// Period end (exclusive in every aggregate).
    #[cfg_attr(feature = "utoipa", schema(value_type = DateTime<Utc>))]
    pub period_end: Timestamp,
    /// Distinct users with workspace activity in the period.
    pub active_user_count: i64,
    /// Live non-prebuild workspaces.
    pub workspace_count: i64,
}

/// One daily-active-users bucket. `date` is the local calendar day
/// (`YYYY-MM-DD`) under the request's `tz_offset`, not a timestamp.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct DauEntry {
    pub date: String,
    pub amount: i64,
}

/// `GET /insights/daus` response. Entries cover every local day in the
/// window, zero included; `tz_hour_offset` echoes the request offset.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct DausResponse {
    pub entries: Vec<DauEntry>,
    pub tz_hour_offset: i32,
}

/// Per-user activity inside a user-activity report: summed closed
/// connection/app-session seconds (open sessions are excluded).
///
/// Attribution follows connection-audit semantics (0054): `user_id` is the
/// *end user* or `None` when no attach grant attributed the row — an unknown
/// end user whose seconds stay in their own bucket. There is no owner
/// fallback anywhere in this type.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct UserActivity {
    /// Templates this user's activity touched.
    #[cfg_attr(feature = "utoipa", schema(value_type = Vec<Uuid>))]
    pub template_ids: Vec<Id>,
    /// End-user attribution; `None` (wire `null`, or a missing key) is an
    /// unknown end user, never a stand-in for the workspace owner.
    #[serde(default)]
    #[cfg_attr(feature = "utoipa", schema(value_type = Option<Uuid>))]
    pub user_id: Option<Id>,
    /// Recorded username for [`Self::user_id`]; `None` only for unknown
    /// end users.
    #[serde(default)]
    pub username: Option<String>,
    /// Recorded avatar for [`Self::user_id`]; `None` only for unknown end
    /// users.
    #[serde(default)]
    pub avatar_url: Option<String>,
    pub seconds: i64,
}

impl UserActivity {
    /// `true` when the row carries no end-user attribution (unknown end
    /// user). Reports may show it as an explicit "Unknown user" bucket;
    /// nothing here substitutes an owner identity.
    #[must_use]
    pub fn is_unknown_user(&self) -> bool {
        self.user_id.is_none()
    }
}

/// The user-activity report window plus rows. `template_ids` echoes the
/// request filter when one was sent, otherwise the observed set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct UserActivityReport {
    #[cfg_attr(feature = "utoipa", schema(value_type = DateTime<Utc>))]
    pub start_time: Timestamp,
    #[cfg_attr(feature = "utoipa", schema(value_type = DateTime<Utc>))]
    pub end_time: Timestamp,
    #[cfg_attr(feature = "utoipa", schema(value_type = Vec<Uuid>))]
    pub template_ids: Vec<Id>,
    pub users: Vec<UserActivity>,
}

/// `GET /insights/user-activity` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct UserActivityResponse {
    pub report: UserActivityReport,
}

/// p50/p95 connection latency in milliseconds. `-1` is the server's
/// documented "no samples" sentinel, never a fabricated measurement.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct ConnectionLatency {
    pub p50: f64,
    pub p95: f64,
}

/// Per-user latency percentiles from agent connection samples.
///
/// Like [`UserActivity`], attribution is the end user or `None` for an
/// unknown end user (0054): the samples keep their own bucket and are never
/// re-attributed to the workspace owner.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct UserLatency {
    #[cfg_attr(feature = "utoipa", schema(value_type = Vec<Uuid>))]
    pub template_ids: Vec<Id>,
    /// End-user attribution; `None` (wire `null`, or a missing key) is an
    /// unknown end user, never a stand-in for the workspace owner.
    #[serde(default)]
    #[cfg_attr(feature = "utoipa", schema(value_type = Option<Uuid>))]
    pub user_id: Option<Id>,
    /// Recorded username for [`Self::user_id`]; `None` only for unknown
    /// end users.
    #[serde(default)]
    pub username: Option<String>,
    /// Recorded avatar for [`Self::user_id`]; `None` only for unknown end
    /// users.
    #[serde(default)]
    pub avatar_url: Option<String>,
    pub latency_ms: ConnectionLatency,
}

impl UserLatency {
    /// `true` when the row carries no end-user attribution (unknown end
    /// user). Nothing here substitutes an owner identity.
    #[must_use]
    pub fn is_unknown_user(&self) -> bool {
        self.user_id.is_none()
    }
}

/// The user-latency report window plus rows.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct UserLatencyReport {
    #[cfg_attr(feature = "utoipa", schema(value_type = DateTime<Utc>))]
    pub start_time: Timestamp,
    #[cfg_attr(feature = "utoipa", schema(value_type = DateTime<Utc>))]
    pub end_time: Timestamp,
    #[cfg_attr(feature = "utoipa", schema(value_type = Vec<Uuid>))]
    pub template_ids: Vec<Id>,
    pub users: Vec<UserLatency>,
}

/// `GET /insights/user-latency` response.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct UserLatencyResponse {
    pub report: UserLatencyReport,
}

/// One app/method usage bucket inside the template insights report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct TemplateAppUsage {
    #[cfg_attr(feature = "utoipa", schema(value_type = Vec<Uuid>))]
    pub template_ids: Vec<Id>,
    pub method: String,
    pub display_name: String,
    pub slug: String,
    pub icon: String,
    pub seconds: i64,
    pub times_used: i64,
    /// Skipped when `false` (the server only flags open-ended sessions).
    #[serde(default, skip_serializing_if = "is_false")]
    pub seconds_is_upper_bound: bool,
}

/// One observed value of a non-sensitive build parameter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct TemplateParameterValue {
    pub value: String,
    pub count: i64,
}

/// One parameter's usage histogram. Sensitive parameters never appear.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct TemplateParameterUsage {
    #[cfg_attr(feature = "utoipa", schema(value_type = Vec<Uuid>))]
    pub template_ids: Vec<Id>,
    pub display_name: String,
    pub name: String,
    /// Wire key `type` (the schema's declared parameter type).
    #[serde(rename = "type")]
    pub parameter_type: String,
    pub description: String,
    /// Enum options from the variable schema; skipped when empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub options: Vec<serde_json::Value>,
    pub values: Vec<TemplateParameterValue>,
}

/// The whole-window template insights section (`sections=report`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct TemplateInsightsReport {
    #[cfg_attr(feature = "utoipa", schema(value_type = DateTime<Utc>))]
    pub start_time: Timestamp,
    #[cfg_attr(feature = "utoipa", schema(value_type = DateTime<Utc>))]
    pub end_time: Timestamp,
    #[cfg_attr(feature = "utoipa", schema(value_type = Vec<Uuid>))]
    pub template_ids: Vec<Id>,
    pub active_users: i64,
    pub usage_total_seconds: i64,
    pub apps_usage: Vec<TemplateAppUsage>,
    pub parameters_usage: Vec<TemplateParameterUsage>,
}

/// One interval bucket (`sections=interval_reports`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct TemplateInsightsIntervalReport {
    #[cfg_attr(feature = "utoipa", schema(value_type = DateTime<Utc>))]
    pub start_time: Timestamp,
    #[cfg_attr(feature = "utoipa", schema(value_type = DateTime<Utc>))]
    pub end_time: Timestamp,
    #[cfg_attr(feature = "utoipa", schema(value_type = Vec<Uuid>))]
    pub template_ids: Vec<Id>,
    pub interval: InsightsInterval,
    pub active_users: i64,
}

/// `GET /insights/templates` response. Each section is present exactly
/// when it was requested, so decoding tolerates either, both, or neither.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct TemplateInsightsResponse {
    /// Present only when `sections` contained `report`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report: Option<TemplateInsightsReport>,
    /// Present only when `sections` contained `interval_reports`; the
    /// server skips the key entirely when the vec is empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub interval_reports: Vec<TemplateInsightsIntervalReport>,
}

/// One daily user-status change count for a single status series.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct UserStatusChangeCount {
    /// Local day start (the response day boundary under the request's
    /// `timezone`/`tz_offset`), serialized as an RFC 3339 timestamp.
    #[cfg_attr(feature = "utoipa", schema(value_type = DateTime<Utc>))]
    pub date: Timestamp,
    pub count: i64,
}

/// `GET /insights/user-status-counts` response: one series per status
/// (`active`, `dormant`, `suspended`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct UserStatusCountsResponse {
    pub status_counts: BTreeMap<String, Vec<UserStatusChangeCount>>,
}

wire_enum! {
    /// Bucket width for the template interval reports (wire values `day`
    /// and `week`).
    InsightsInterval { Day, Week }
}

wire_enum! {
    /// Which `GET /insights/templates` sections to compute. The server
    /// refuses any other spelling.
    ReportSection { Report, IntervalReports }
}

#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_false(value: &bool) -> bool {
    !*value
}

#[cfg(test)]
mod tests {
    use super::*;

    const START: &str = "2026-01-01T00:00:00Z";
    const END: &str = "2026-01-08T00:00:00Z";
    const TEMPLATE: &str = "018f7d3e-6f1a-7b2c-9c3d-a1b2c3d4e5f6";
    const USER: &str = "018f7d3e-6f1a-7b2c-9c3d-a1b2c3d4e5f7";

    #[test]
    fn usage_summary_roundtrips_the_server_shape() {
        let body = r#"{"period_start":"2026-01-01T00:00:00Z","period_end":"2026-02-01T00:00:00Z","active_user_count":7,"workspace_count":12}"#;
        let parsed: InsightsSummary = serde_json::from_str(body).expect("parse");
        assert_eq!(parsed.active_user_count, 7);
        assert_eq!(serde_json::to_string(&parsed).expect("serialize"), body);
    }

    #[test]
    fn daus_roundtrip_keeps_zero_days_and_the_offset() {
        let body = r#"{"entries":[{"date":"2026-01-01","amount":2},{"date":"2026-01-02","amount":0}],"tz_hour_offset":-5}"#;
        let parsed: DausResponse = serde_json::from_str(body).expect("parse");
        assert_eq!(parsed.entries[1].amount, 0);
        assert_eq!(parsed.tz_hour_offset, -5);
        assert_eq!(serde_json::to_string(&parsed).expect("serialize"), body);
    }

    #[test]
    fn user_activity_roundtrips_and_empty_reports_decode() {
        let body = format!(
            r#"{{"report":{{"start_time":"{START}","end_time":"{END}","template_ids":["{TEMPLATE}"],"users":[{{"template_ids":["{TEMPLATE}"],"user_id":"{USER}","username":"ada","avatar_url":"","seconds":90}}]}}}}"#
        );
        let parsed: UserActivityResponse = serde_json::from_str(&body).expect("parse");
        assert_eq!(parsed.report.users[0].seconds, 90);
        assert_eq!(parsed.report.users[0].template_ids[0].to_string(), TEMPLATE);
        assert_eq!(serde_json::to_string(&parsed).expect("serialize"), body);
        let empty: UserActivityResponse = serde_json::from_str(&format!(
            r#"{{"report":{{"start_time":"{START}","end_time":"{END}","template_ids":[],"users":[]}}}}"#
        ))
        .expect("empty report");
        assert!(empty.report.users.is_empty());
    }

    #[test]
    fn latency_keeps_the_no_sample_sentinel() {
        let body = format!(
            r#"{{"report":{{"start_time":"{START}","end_time":"{END}","template_ids":[],"users":[{{"template_ids":[],"user_id":"{USER}","username":"ada","avatar_url":"","latency_ms":{{"p50":-1.0,"p95":-1.0}}}}]}}}}"#
        );
        let parsed: UserLatencyResponse = serde_json::from_str(&body).expect("parse");
        assert_eq!(parsed.report.users[0].latency_ms.p50, -1.0);
    }

    #[test]
    fn user_activity_separates_unknown_end_users_without_owner_fallback() {
        // Named and unknown rows in one report: the NULL row keeps its own
        // seconds (the unknown bucket total is the server's) and decodes as
        // `None`, never as the nearby named/owner id (0054).
        let body = format!(
            r#"{{"report":{{"start_time":"{START}","end_time":"{END}","template_ids":[],"users":[{{"template_ids":["{TEMPLATE}"],"user_id":"{USER}","username":"ada","avatar_url":"","seconds":90}},{{"template_ids":["{TEMPLATE}"],"user_id":null,"username":null,"avatar_url":null,"seconds":4242}}]}}}}"#
        );
        let parsed: UserActivityResponse = serde_json::from_str(&body).expect("parse");
        let named = &parsed.report.users[0];
        assert!(!named.is_unknown_user());
        assert_eq!(named.user_id.expect("named user").to_string(), USER);
        assert_eq!(named.username.as_deref(), Some("ada"));
        assert_eq!(named.seconds, 90);
        let unknown = &parsed.report.users[1];
        assert!(unknown.is_unknown_user());
        assert_eq!(unknown.user_id, None);
        assert_eq!(unknown.username, None);
        assert_eq!(unknown.avatar_url, None);
        assert_eq!(unknown.seconds, 4242);
        assert_ne!(unknown.user_id, named.user_id);
        // Re-serializing keeps the explicit wire `null`s verbatim: the
        // unknown bucket stays unknown in both directions.
        assert_eq!(serde_json::to_string(&parsed).expect("serialize"), body);
    }

    #[test]
    fn user_activity_rows_without_attribution_keys_decode_as_unknown() {
        // A row that carries no attribution keys at all decodes as the same
        // honest unknown state instead of failing or inventing an identity.
        let parsed: UserActivityResponse = serde_json::from_str(&format!(
            r#"{{"report":{{"start_time":"{START}","end_time":"{END}","template_ids":[],"users":[{{"template_ids":[],"seconds":5}}]}}}}"#
        ))
        .expect("unattributed row");
        let row = &parsed.report.users[0];
        assert!(row.is_unknown_user());
        assert_eq!(row.user_id, None);
        assert_eq!(row.username, None);
        assert_eq!(row.avatar_url, None);
        assert_eq!(row.seconds, 5);
    }

    #[test]
    fn user_latency_separates_unknown_end_users() {
        let body = format!(
            r#"{{"report":{{"start_time":"{START}","end_time":"{END}","template_ids":[],"users":[{{"template_ids":[],"user_id":null,"username":null,"avatar_url":null,"latency_ms":{{"p50":12.5,"p95":-1.0}}}},{{"template_ids":[],"user_id":"{USER}","username":"ada","avatar_url":"","latency_ms":{{"p50":2.0,"p95":8.0}}}}]}}}}"#
        );
        let parsed: UserLatencyResponse = serde_json::from_str(&body).expect("parse");
        let unknown = &parsed.report.users[0];
        assert!(unknown.is_unknown_user());
        assert_eq!(unknown.user_id, None);
        assert_eq!(unknown.latency_ms.p50, 12.5);
        assert_eq!(unknown.latency_ms.p95, -1.0);
        assert!(!parsed.report.users[1].is_unknown_user());
        assert_eq!(serde_json::to_string(&parsed).expect("serialize"), body);
    }

    #[test]
    fn template_response_sections_are_optional_in_both_directions() {
        // Report only: the interval key is absent, not empty.
        let report_only: TemplateInsightsResponse = serde_json::from_str(&format!(
            r#"{{"report":{{"start_time":"{START}","end_time":"{END}","template_ids":["{TEMPLATE}"],"active_users":3,"usage_total_seconds":42,"apps_usage":[],"parameters_usage":[]}}}}"#
        ))
        .expect("report-only section");
        assert!(report_only.report.is_some());
        assert!(report_only.interval_reports.is_empty());
        assert_eq!(
            serde_json::to_value(&report_only).expect("serialize"),
            serde_json::json!({"report": {
                "start_time": START,
                "end_time": END,
                "template_ids": [TEMPLATE],
                "active_users": 3,
                "usage_total_seconds": 42,
                "apps_usage": [],
                "parameters_usage": [],
            }})
        );

        // Interval only, week buckets.
        let interval_only: TemplateInsightsResponse = serde_json::from_str(&format!(
            r#"{{"interval_reports":[{{"start_time":"{START}","end_time":"{END}","template_ids":[],"interval":"week","active_users":0}}]}}"#
        ))
        .expect("interval-only section");
        assert!(interval_only.report.is_none());
        assert_eq!(interval_only.interval_reports[0].interval, InsightsInterval::Week);

        // Neither section requested: an empty object still decodes.
        let bare: TemplateInsightsResponse =
            serde_json::from_str("{}").expect("no sections requested");
        assert_eq!(bare, TemplateInsightsResponse::default());
    }

    #[test]
    fn optional_member_skips_match_the_server_serializers() {
        // `seconds_is_upper_bound` false and empty `options` never reach
        // the wire; `type` carries the renamed schema key.
        let usage = TemplateAppUsage {
            template_ids: vec![],
            method: "workspace_app".to_owned(),
            display_name: "vscode".to_owned(),
            slug: "vscode".to_owned(),
            icon: String::new(),
            seconds: 10,
            times_used: 1,
            seconds_is_upper_bound: false,
        };
        let value = serde_json::to_value(&usage).expect("serialize");
        assert!(value.get("seconds_is_upper_bound").is_none());
        let flagged = TemplateAppUsage {
            seconds_is_upper_bound: true,
            ..usage
        };
        assert_eq!(
            serde_json::to_value(&flagged).expect("serialize")["seconds_is_upper_bound"],
            serde_json::json!(true)
        );

        let parameter = TemplateParameterUsage {
            template_ids: vec![],
            display_name: "Region".to_owned(),
            name: "region".to_owned(),
            parameter_type: "string".to_owned(),
            description: String::new(),
            options: vec![],
            values: vec![TemplateParameterValue {
                value: "eu".to_owned(),
                count: 2,
            }],
        };
        let value = serde_json::to_value(&parameter).expect("serialize");
        assert!(value.get("options").is_none());
        assert_eq!(value["type"], serde_json::json!("string"));
        assert!(value.get("parameter_type").is_none());
    }

    #[test]
    fn status_counts_map_roundtrips() {
        let body = r#"{"status_counts":{"active":[{"date":"2026-01-01T00:00:00Z","count":4}],"dormant":[]}}"#;
        let parsed: UserStatusCountsResponse = serde_json::from_str(body).expect("parse");
        assert_eq!(parsed.status_counts["active"][0].count, 4);
        assert!(parsed.status_counts["dormant"].is_empty());
        assert_eq!(serde_json::to_string(&parsed).expect("serialize"), body);
    }

    #[test]
    fn section_and_interval_wire_values() {
        assert_eq!(
            serde_json::to_value(ReportSection::IntervalReports).expect("v"),
            serde_json::json!("interval_reports")
        );
        assert_eq!(
            serde_json::to_value(InsightsInterval::Day).expect("v"),
            serde_json::json!("day")
        );
        assert_eq!(InsightsInterval::Day.to_string(), "day");
        // Vocabulary newer than this build decodes instead of failing.
        let parsed: InsightsInterval =
            serde_json::from_str(r#""fortnight""#).expect("fallback");
        assert_eq!(parsed, InsightsInterval::Unknown);
    }
}
