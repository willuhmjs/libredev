//! Typed client for the six `/insights/*` report routes.
//!
//! One lane-owned module for the deployment-insights surface so
//! `endpoints.rs` stays untouched. The response DTOs live in
//! `libredev-types` (single wire definition shared with the server and the
//! frontend); this module owns the query-parameter shapes, which mirror
//! `site/src/lib/api/insights.ts` exactly:
//!
//! - every window boundary is an RFC 3339 timestamp (`start_time` /
//!   `end_time`);
//! - `template_ids` travels as one comma-separated value in sorted-free
//!   call order (the server dedupes and sorts);
//! - `daus` and `user-status-counts` accept an open window (both bounds
//!   omitted ⇒ the server's 60-day default) but refuse exactly one bound;
//! - `templates` always sends `sections` — omitting it asks for *no*
//!   sections server-side, so an unspecified `sections` sends the frontend
//!   default `report,interval_reports` — and `interval` is omitted when
//!   unspecified (the server defaults to `day`).
//!
//! The server refuses windows over 365 days, inverted bounds, half-open
//! explicit windows, and `tz_offset` alongside `timezone`; every refusal
//! arrives as the spec-17 envelope naming the offending field.
//!
//! Attribution (migration 0054): `user-activity` and `user-latency` rows
//! carry the *end user*, and `user_id: null` means "unknown end user" — a
//! connection-audit row no attach grant claimed, visible to auditor/site
//! scopes only. The decoded DTOs model that as `Option` with no owner
//! fallback (`UserActivity::is_unknown_user`). Attribution is response-side
//! only: requests never gain a user/attribution parameter, so query shapes
//! stay exactly the window plus `template_ids`/`organization_id` filters.

use crate::types::insights::{
    DausResponse, InsightsInterval, InsightsSummary, ReportSection, TemplateInsightsResponse,
    UserActivityResponse, UserLatencyResponse, UserStatusCountsResponse,
};
use crate::types::{Id, Timestamp};
use crate::{Client, Error, Result};

pub use crate::types::insights::{
    ConnectionLatency, DauEntry, TemplateAppUsage, TemplateInsightsIntervalReport,
    TemplateInsightsReport, TemplateParameterValue, TemplateParameterUsage, UserActivity,
    UserActivityReport, UserLatency, UserLatencyReport, UserStatusChangeCount,
};

/// `GET /insights/usage` period selection. All fields optional: an
/// all-default query sends no parameters and the server reports the last
/// 30 days.
#[derive(Debug, Clone, Default, Serialize)]
pub struct UsageQuery {
    /// Period start, RFC 3339; the period is `[offset, offset + width)`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offset: Option<Timestamp>,
    /// Period length in days, `1..=365`; default 30.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub width_days: Option<i32>,
    /// Restrict every source to this organization.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub organization_id: Option<Id>,
}

/// Open report window (`GET /insights/daus`). Both bounds omitted selects
/// the server's 60-day default; sending exactly one is a validation error.
#[derive(Debug, Clone, Default, Serialize)]
pub struct DausQuery {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub start_time: Option<Timestamp>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end_time: Option<Timestamp>,
    /// Hours from UTC for the local-day bucketing, `-23..=23`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tz_offset: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub organization_id: Option<Id>,
}

/// Required report window for the filterable reports
/// (`user-activity`, `user-latency`, `templates`). The server requires
/// both bounds and caps the span at 365 days.
#[derive(Debug, Clone, Serialize)]
pub struct InsightsWindow {
    pub start_time: Timestamp,
    pub end_time: Timestamp,
    /// Template filter; several ids travel as one comma-separated value.
    #[serde(skip_serializing_if = "Vec::is_empty", serialize_with = "join_ids")]
    pub template_ids: Vec<Id>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub organization_id: Option<Id>,
}

impl InsightsWindow {
    /// The exact closed window every filterable report requires.
    #[must_use]
    pub fn new(start_time: Timestamp, end_time: Timestamp) -> Self {
        Self {
            start_time,
            end_time,
            template_ids: Vec::new(),
            organization_id: None,
        }
    }

    /// Restrict the report to these templates (deduped server-side).
    #[must_use]
    pub fn with_templates(mut self, template_ids: impl IntoIterator<Item = Id>) -> Self {
        self.template_ids = template_ids.into_iter().collect();
        self
    }

    /// Restrict the report to one organization.
    #[must_use]
    pub fn with_organization(mut self, organization_id: Id) -> Self {
        self.organization_id = Some(organization_id);
        self
    }
}

/// `GET /insights/templates` window plus section/interval selection.
#[derive(Debug, Clone, Serialize)]
pub struct TemplatesQuery {
    pub start_time: Timestamp,
    pub end_time: Timestamp,
    #[serde(skip_serializing_if = "Vec::is_empty", serialize_with = "join_ids")]
    pub template_ids: Vec<Id>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub organization_id: Option<Id>,
    /// Interval bucket width; omitted asks the server for `day`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interval: Option<InsightsInterval>,
    /// Sections to compute. Empty sends the frontend default
    /// `report,interval_reports` (see the module docs for why the
    /// parameter is never omitted).
    #[serde(serialize_with = "join_sections")]
    pub sections: Vec<ReportSection>,
}

impl TemplatesQuery {
    /// The exact window with default section selection (both sections).
    #[must_use]
    pub fn new(start_time: Timestamp, end_time: Timestamp) -> Self {
        Self {
            start_time,
            end_time,
            template_ids: Vec::new(),
            organization_id: None,
            interval: None,
            sections: Vec::new(),
        }
    }

    /// Compute only the whole-window report section.
    #[must_use]
    pub fn report_only(mut self) -> Self {
        self.sections = vec![ReportSection::Report];
        self
    }

    /// Compute only the interval bucket section.
    #[must_use]
    pub fn interval_only(mut self) -> Self {
        self.sections = vec![ReportSection::IntervalReports];
        self
    }

    /// Choose the interval bucket width (`day` is the server default).
    #[must_use]
    pub fn with_interval(mut self, interval: InsightsInterval) -> Self {
        self.interval = Some(interval);
        self
    }

    /// Template filter (deduped server-side).
    #[must_use]
    pub fn with_templates(mut self, template_ids: impl IntoIterator<Item = Id>) -> Self {
        self.template_ids = template_ids.into_iter().collect();
        self
    }

    /// Restrict the report to one organization.
    #[must_use]
    pub fn with_organization(mut self, organization_id: Id) -> Self {
        self.organization_id = Some(organization_id);
        self
    }
}

/// Open window for `GET /insights/user-status-counts`. The server refuses
/// `timezone` combined with a non-zero `tz_offset`.
#[derive(Debug, Clone, Default, Serialize)]
pub struct UserStatusQuery<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub start_time: Option<Timestamp>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end_time: Option<Timestamp>,
    /// IANA time zone (`Europe/Berlin`); validated server-side.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timezone: Option<&'a str>,
    /// Hours from UTC, `-23..=23`; only without `timezone`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tz_offset: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub organization_id: Option<Id>,
}

/// One multi-value filter as the single comma-separated query value the
/// report parsers accept.
fn join_ids<S: serde::Serializer>(
    ids: &[Id],
    serializer: S,
) -> std::result::Result<S::Ok, S::Error> {
    let joined = ids
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",");
    serializer.serialize_str(&joined)
}

/// Sections as the comma-separated value the server parses; an empty
/// selection falls back to the frontend default of both sections (the
/// server reads an omitted/empty parameter as "compute nothing").
fn join_sections<S: serde::Serializer>(
    sections: &[ReportSection],
    serializer: S,
) -> std::result::Result<S::Ok, S::Error> {
    let joined = if sections.is_empty() {
        "report,interval_reports".to_owned()
    } else {
        sections
            .iter()
            .map(|section| match section {
                ReportSection::Report => "report",
                ReportSection::IntervalReports => "interval_reports",
                ReportSection::Unknown => "unknown",
            })
            .collect::<Vec<_>>()
            .join(",")
    };
    serializer.serialize_str(&joined)
}

impl Client {
    /// Deployment-wide usage summary (`GET /insights/usage`). Requires
    /// deployment-config read authority; every number is a recorded
    /// aggregate. `&UsageQuery::default()` asks for the server's 30-day
    /// window with no organization filter.
    pub async fn insights_usage(&self, query: &UsageQuery) -> Result<InsightsSummary> {
        self.get("/insights/usage", Some(query)).await
    }

    /// Daily-active-users series (`GET /insights/daus`). Every local day
    /// in the window is a bucket, zero included; the response echoes the
    /// request's hour offset.
    pub async fn insights_daus(&self, query: &DausQuery) -> Result<DausResponse> {
        self.get("/insights/daus", Some(query)).await
    }

    /// Per-user activity seconds (`GET /insights/user-activity`) over the
    /// exact closed window in `window`. Empty reports decode as empty
    /// `users` with the window and filter ids preserved.
    pub async fn insights_user_activity(
        &self,
        window: &InsightsWindow,
    ) -> Result<UserActivityResponse> {
        self.get("/insights/user-activity", Some(window)).await
    }

    /// Per-user latency percentiles (`GET /insights/user-latency`).
    /// Users without latency samples carry the `-1` sentinel rather than
    /// fabricated measurements.
    pub async fn insights_user_latency(
        &self,
        window: &InsightsWindow,
    ) -> Result<UserLatencyResponse> {
        self.get("/insights/user-latency", Some(window)).await
    }

    /// Template insights (`GET /insights/templates`): whole-window
    /// summary, app usage, non-sensitive parameter usage, and/or interval
    /// buckets per the section selection. Each response section is
    /// present exactly when it was requested.
    pub async fn insights_templates(
        &self,
        query: &TemplatesQuery,
    ) -> Result<TemplateInsightsResponse> {
        self.get("/insights/templates", Some(query)).await
    }

    /// Daily user-status counts (`GET /insights/user-status-counts`): one
    /// series per status over the (optionally) open window.
    pub async fn insights_user_status_counts(
        &self,
        query: &UserStatusQuery<'_>,
    ) -> Result<UserStatusCountsResponse> {
        self.get("/insights/user-status-counts", Some(query)).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{DateTime, Utc};
    use serde_json::{Value, json};
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{method, path, query_param},
    };

    const START: &str = "2026-01-01T00:00:00Z";
    const END: &str = "2026-01-08T00:00:00Z";
    const TEMPLATE: &str = "018f7d3e-6f1a-7b2c-9c3d-a1b2c3d4e5f6";
    const ORGANIZATION: &str = "018f7d3e-6f1a-7b2c-9c3d-a1b2c3d4e5f7";
    const USER: &str = "018f7d3e-6f1a-7b2c-9c3d-a1b2c3d4e5f8";

    fn client(server: &MockServer) -> Client {
        Client::new(server.uri(), "test-token")
    }

    fn time(text: &str) -> Timestamp {
        DateTime::parse_from_rfc3339(text)
            .expect("test timestamp")
            .with_timezone(&Utc)
    }

    fn get_json(route: String, reply: Value) -> Mock {
        Mock::given(method("GET"))
            .and(path(route))
            .respond_with(ResponseTemplate::new(200).set_body_json(reply))
    }

    fn window() -> InsightsWindow {
        InsightsWindow::new(time(START), time(END))
    }

    #[tokio::test]
    async fn usage_window_offset_and_width_travel_as_query_parameters() {
        let server = MockServer::start().await;
        get_json(
            "/api/v1/insights/usage".to_owned(),
            json!({"period_start": START, "period_end": "2026-02-15T00:00:00Z",
                   "active_user_count": 7, "workspace_count": 12}),
        )
        .mount(&server)
        .await;
        let summary = client(&server)
            .insights_usage(&UsageQuery {
                offset: Some(time(START)),
                width_days: Some(45),
                organization_id: Some(Id::parse_str(ORGANIZATION).expect("org id")),
            })
            .await
            .expect("usage summary");
        assert_eq!(summary.active_user_count, 7);
        assert_eq!(summary.workspace_count, 12);
        let request = server.received_requests().await.expect("requests")[0].clone();
        let query = request.url.query_pairs().collect::<Vec<_>>();
        assert_eq!(
            query,
            vec![
                ("offset".to_owned(), START.to_owned()),
                ("width_days".to_owned(), "45".to_owned()),
                ("organization_id".to_owned(), ORGANIZATION.to_owned()),
            ]
        );
    }

    #[tokio::test]
    async fn usage_defaults_send_no_query_string_at_all() {
        let server = MockServer::start().await;
        get_json(
            "/api/v1/insights/usage".to_owned(),
            json!({"period_start": START, "period_end": END,
                   "active_user_count": 0, "workspace_count": 0}),
        )
        .mount(&server)
        .await;
        client(&server)
            .insights_usage(&UsageQuery::default())
            .await
            .expect("server-default 30-day window");
        let request = server.received_requests().await.expect("requests")[0].clone();
        assert!(request.url.query().is_none(), "{}", request.url);
    }

    #[tokio::test]
    async fn daus_window_offset_and_zero_days_survive_the_wire() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/v1/insights/daus"))
            .and(query_param("start_time", START))
            .and(query_param("end_time", END))
            .and(query_param("tz_offset", "-5"))
            .and(query_param("organization_id", ORGANIZATION))
            .respond_with(ResponseTemplate::new(200).set_body_json(
                json!({"entries": [{"date": "2026-01-01", "amount": 2},
                                   {"date": "2026-01-02", "amount": 0}],
                       "tz_hour_offset": -5}),
            ))
            .mount(&server)
            .await;
        let daus = client(&server)
            .insights_daus(&DausQuery {
                start_time: Some(time(START)),
                end_time: Some(time(END)),
                tz_offset: Some(-5),
                organization_id: Some(Id::parse_str(ORGANIZATION).expect("org id")),
            })
            .await
            .expect("daus page");
        assert_eq!(daus.entries[1].amount, 0);
        assert_eq!(daus.tz_hour_offset, -5);
    }

    #[tokio::test]
    async fn daus_open_window_omits_every_bound() {
        let server = MockServer::start().await;
        get_json(
            "/api/v1/insights/daus".to_owned(),
            json!({"entries": [], "tz_hour_offset": 0}),
        )
        .mount(&server)
        .await;
        client(&server)
            .insights_daus(&DausQuery::default())
            .await
            .expect("60-day default window");
        let request = server.received_requests().await.expect("requests")[0].clone();
        assert!(request.url.query().is_none(), "{}", request.url);
    }

    #[tokio::test]
    async fn user_activity_window_and_filters_use_the_frontend_spelling() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/v1/insights/user-activity"))
            .and(query_param("start_time", START))
            .and(query_param("end_time", END))
            .and(query_param("template_ids", format!("{TEMPLATE},{ORGANIZATION}")))
            .and(query_param("organization_id", ORGANIZATION))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "report": {
                    "start_time": START,
                    "end_time": END,
                    "template_ids": [TEMPLATE, ORGANIZATION],
                    "users": [{
                        "template_ids": [TEMPLATE],
                        "user_id": USER,
                        "username": "ada",
                        "avatar_url": "",
                        "seconds": 90,
                    }],
                }
            })))
            .mount(&server)
            .await;
        let report = client(&server)
            .insights_user_activity(
                &window()
                    .with_templates([
                        Id::parse_str(TEMPLATE).expect("template id"),
                        Id::parse_str(ORGANIZATION).expect("second id"),
                    ])
                    .with_organization(Id::parse_str(ORGANIZATION).expect("org id")),
            )
            .await
            .expect("user activity");
        assert_eq!(report.report.users[0].seconds, 90);
    }

    #[tokio::test]
    async fn empty_activity_report_keeps_window_and_filter_ids() {
        let server = MockServer::start().await;
        get_json(
            "/api/v1/insights/user-activity".to_owned(),
            json!({"report": {"start_time": START, "end_time": END,
                              "template_ids": [TEMPLATE], "users": []}}),
        )
        .mount(&server)
        .await;
        let report = client(&server)
            .insights_user_activity(
                &window().with_templates([Id::parse_str(TEMPLATE).expect("template id")]),
            )
            .await
            .expect("empty report");
        assert!(report.report.users.is_empty());
        assert_eq!(report.report.template_ids.len(), 1);
    }

    #[tokio::test]
    async fn activity_decodes_null_user_as_unknown_never_as_owner() {
        // Post-0054 wire shape: unknown end users arrive as null
        // user_id/username/avatar_url. The DTO decodes them honestly —
        // `is_unknown_user()` — and never substitutes a nearby id.
        let server = MockServer::start().await;
        get_json(
            "/api/v1/insights/user-activity".to_owned(),
            json!({"report": {"start_time": START, "end_time": END, "template_ids": [],
                "users": [
                    {"template_ids": [], "user_id": USER, "username": "ada",
                     "avatar_url": "", "seconds": 90},
                    {"template_ids": [], "user_id": null, "username": null,
                     "avatar_url": null, "seconds": 4242},
                ]}}),
        )
        .mount(&server)
        .await;
        let report = client(&server)
            .insights_user_activity(&window())
            .await
            .expect("mixed report");
        assert!(!report.report.users[0].is_unknown_user());
        assert_eq!(
            report.report.users[0].user_id,
            Some(Id::parse_str(USER).expect("user id"))
        );
        let unknown = &report.report.users[1];
        assert!(unknown.is_unknown_user());
        assert_eq!(unknown.user_id, None);
        assert_eq!(unknown.username, None);
        assert_eq!(unknown.avatar_url, None);
        // The unknown bucket keeps its own server-recorded seconds.
        assert_eq!(unknown.seconds, 4242);
        // Request shape is untouched by attribution: no user/unknown filter
        // parameter ever travels to the server.
        let request = server.received_requests().await.expect("requests")[0].clone();
        assert_eq!(
            request.url.query_pairs().collect::<Vec<_>>(),
            vec![
                ("start_time".to_owned(), START.to_owned()),
                ("end_time".to_owned(), END.to_owned()),
            ]
        );
    }

    #[tokio::test]
    async fn unattributed_rows_without_attribution_keys_decode_as_unknown() {
        // Tolerant decode: a row that omits the attribution keys entirely is
        // the same unknown-user bucket, not a parse failure.
        let server = MockServer::start().await;
        get_json(
            "/api/v1/insights/user-activity".to_owned(),
            json!({"report": {"start_time": START, "end_time": END, "template_ids": [],
                "users": [{"template_ids": [], "seconds": 5}]}}),
        )
        .mount(&server)
        .await;
        let report = client(&server)
            .insights_user_activity(&window())
            .await
            .expect("unattributed row");
        assert!(report.report.users[0].is_unknown_user());
        assert_eq!(report.report.users[0].seconds, 5);
    }

    #[tokio::test]
    async fn latency_report_decodes_null_user_as_unknown_bucket() {
        let server = MockServer::start().await;
        get_json(
            "/api/v1/insights/user-latency".to_owned(),
            json!({"report": {"start_time": START, "end_time": END, "template_ids": [],
                "users": [
                    {"template_ids": [], "user_id": null, "username": null,
                     "avatar_url": null, "latency_ms": {"p50": 12.5, "p95": 80.0}},
                    {"template_ids": [], "user_id": USER, "username": "ada",
                     "avatar_url": "", "latency_ms": {"p50": 2.0, "p95": 8.0}},
                ]}}),
        )
        .mount(&server)
        .await;
        let report = client(&server)
            .insights_user_latency(&window())
            .await
            .expect("mixed latency report");
        assert!(report.report.users[0].is_unknown_user());
        assert_eq!(report.report.users[0].latency_ms.p95, 80.0);
        assert!(!report.report.users[1].is_unknown_user());
    }

    #[tokio::test]
    async fn latency_report_decodes_percentiles_and_the_no_sample_sentinel() {
        let server = MockServer::start().await;
        get_json(
            "/api/v1/insights/user-latency".to_owned(),
            json!({"report": {"start_time": START, "end_time": END, "template_ids": [],
                "users": [
                    {"template_ids": [], "user_id": USER, "username": "ada",
                     "avatar_url": "", "latency_ms": {"p50": 12.5, "p95": 80.0}},
                    {"template_ids": [], "user_id": ORGANIZATION, "username": "bob",
                     "avatar_url": "", "latency_ms": {"p50": -1.0, "p95": -1.0}},
                ]}}),
        )
        .mount(&server)
        .await;
        let report = client(&server)
            .insights_user_latency(&window())
            .await
            .expect("latency report");
        assert_eq!(report.report.users[0].latency_ms.p95, 80.0);
        assert_eq!(report.report.users[1].latency_ms.p50, -1.0);
    }

    #[tokio::test]
    async fn templates_unspecified_sections_request_the_frontend_default() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/v1/insights/templates"))
            .and(query_param("sections", "report,interval_reports"))
            .and(query_param("start_time", START))
            .and(query_param("end_time", END))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "report": {"start_time": START, "end_time": END, "template_ids": [],
                           "active_users": 3, "usage_total_seconds": 42,
                           "apps_usage": [], "parameters_usage": []},
                "interval_reports": []
            })))
            .mount(&server)
            .await;
        let response = client(&server)
            .insights_templates(&TemplatesQuery::new(time(START), time(END)))
            .await
            .expect("default sections");
        assert!(response.report.is_some());
        assert!(response.interval_reports.is_empty());
        let request = server.received_requests().await.expect("requests")[0].clone();
        // `interval` is omitted, not defaulted on the wire (server picks day).
        assert!(!request.url.query_pairs().any(|(key, _)| key == "interval"));
    }

    #[tokio::test]
    async fn templates_report_only_week_interval_rounds_the_interval_only_response() {
        let server = MockServer::start().await;
        // One route, two calls: report-only, then interval-only.
        Mock::given(method("GET"))
            .and(path("/api/v1/insights/templates"))
            .and(query_param("sections", "report"))
            .and(query_param("interval", "week"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "report": {"start_time": START, "end_time": END, "template_ids": [TEMPLATE],
                           "active_users": 1, "usage_total_seconds": 60,
                           "apps_usage": [{
                               "template_ids": [TEMPLATE], "method": "workspace_app",
                               "display_name": "vscode", "slug": "vscode", "icon": "",
                               "seconds": 60, "times_used": 1
                           }],
                           "parameters_usage": [{
                               "template_ids": [TEMPLATE], "display_name": "Region",
                               "name": "region", "type": "string", "description": "",
                               "values": [{"value": "eu", "count": 2}]
                           }]},
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/v1/insights/templates"))
            .and(query_param("sections", "interval_reports"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "interval_reports": [{
                    "start_time": START, "end_time": END, "template_ids": [],
                    "interval": "day", "active_users": 0
                }]
            })))
            .mount(&server)
            .await;
        let only_report = client(&server)
            .insights_templates(
                &TemplatesQuery::new(time(START), time(END))
                    .report_only()
                    .with_interval(InsightsInterval::Week)
                    .with_templates([Id::parse_str(TEMPLATE).expect("template id")]),
            )
            .await
            .expect("report section only");
        let report = only_report.report.expect("requested report section");
        assert_eq!(report.apps_usage[0].display_name, "vscode");
        // `seconds_is_upper_bound` and `options` were absent on the wire.
        assert!(!report.apps_usage[0].seconds_is_upper_bound);
        assert!(report.parameters_usage[0].options.is_empty());
        assert!(only_report.interval_reports.is_empty());

        let only_intervals = client(&server)
            .insights_templates(&TemplatesQuery::new(time(START), time(END)).interval_only())
            .await
            .expect("interval section only");
        assert!(only_intervals.report.is_none());
        assert_eq!(only_intervals.interval_reports[0].active_users, 0);
    }

    #[tokio::test]
    async fn templates_empty_body_decodes_as_no_requested_sections() {
        let server = MockServer::start().await;
        get_json("/api/v1/insights/templates".to_owned(), json!({}))
            .mount(&server)
            .await;
        let response = client(&server)
            .insights_templates(&TemplatesQuery::new(time(START), time(END)))
            .await
            .expect("optional sections absent entirely");
        assert_eq!(response, TemplateInsightsResponse::default());
    }

    #[tokio::test]
    async fn status_counts_accepts_timezone_and_offset_as_separate_filters() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/v1/insights/user-status-counts"))
            .and(query_param("timezone", "Europe/Berlin"))
            .and(query_param("start_time", START))
            .and(query_param("end_time", END))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "status_counts": {
                    "active": [{"date": START, "count": 4}],
                    "dormant": [],
                    "suspended": [{"date": START, "count": 1}],
                }
            })))
            .mount(&server)
            .await;
        let counts = client(&server)
            .insights_user_status_counts(&UserStatusQuery {
                start_time: Some(time(START)),
                end_time: Some(time(END)),
                timezone: Some("Europe/Berlin"),
                ..UserStatusQuery::default()
            })
            .await
            .expect("status series");
        assert_eq!(counts.status_counts["active"][0].count, 4);
        assert!(counts.status_counts["dormant"].is_empty());
    }

    #[tokio::test]
    async fn inverted_window_surfaces_the_named_validation_envelope() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/v1/insights/user-activity"))
            .respond_with(ResponseTemplate::new(400).set_body_json(json!({
                "message": "Invalid request.",
                "code": "VALIDATION_FAILED",
                "request_id": "req-1",
                "validations": [{"field": "end_time", "detail": "must not be before start_time"}],
            })))
            .mount(&server)
            .await;
        let error = client(&server)
            .insights_user_activity(&InsightsWindow::new(time(END), time(START)))
            .await
            .expect_err("inverted window is refused");
        let Error::Api { status, error } = error else {
            panic!("expected the decoded api envelope, got {error:?}");
        };
        assert_eq!(status, 400);
        assert_eq!(error.validations[0].field, "end_time");
    }

    #[test]
    fn query_serialization_matches_the_frontend_parameter_grammar() {
        let query = TemplatesQuery::new(time(START), time(END))
            .interval_only()
            .with_interval(InsightsInterval::Week);
        let value = serde_json::to_value(&query).expect("serialize");
        assert_eq!(
            value,
            json!({
                "start_time": START,
                "end_time": END,
                "sections": "interval_reports",
                "interval": "week",
            })
        );
        // An unfiltered window carries exactly the two required bounds plus
        // the never-omitted sections parameter.
        let value = serde_json::to_value(TemplatesQuery::new(time(START), time(END))).expect("v");
        assert_eq!(value["sections"], json!("report,interval_reports"));
        assert!(value.get("template_ids").is_none());
        assert!(value.get("organization_id").is_none());
    }
}
