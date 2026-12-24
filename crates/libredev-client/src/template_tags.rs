//! Provisioner-tag workflows for template import and dry-run requests.
//!
//! Both job bodies carry an optional `provisioner_tags` map whose wire
//! presence is load-bearing, mirroring the mounted server intake
//! (`crates/libredev-server/src/templates/{handlers.rs,control.rs}` and the
//! shared `templates::job_tags` normalization):
//!
//! - **Omitted** means *inherit*: the dry run copies the target version's
//!   import-job tags; an import copies the template's active-version
//!   import-job tags, falling back to the organization default
//!   (`scope=organization`, `owner=""`) when there is no active version.
//! - An **explicit map** — including an empty one — always overrides
//!   inheritance, so an empty map is the wire spelling of "route this job to
//!   untagged organization daemons even though the inherited tags were
//!   richer".
//!
//! The server always re-pins the reserved `scope`/`owner` pair to the
//! authenticated submitter and answers a submitted foreign `owner` with a
//! `provisioner_tags.owner` validation error; this client never rewrites or
//! validates tag values locally, so what it posts is exactly what the server
//! adjudicates. This module exists so callers (including the pending
//! `libredev-cli --provisioner-tag` handoff) can express the omitted state
//! with the same fidelity as the DTO's `Option` field.

use std::collections::BTreeMap;

use crate::types;
use crate::{Client, Result};

/// The tag map the server DTOs carry: exactly `k=v` string pairs, sorted for
/// a deterministic body (matching `libredev_provisionerd::tags::Tags`).
pub type TagMap = BTreeMap<String, String>;

/// The two wire states of the optional `provisioner_tags` body field.
///
/// [`ProvisionerTags::Inherit`] keeps the field off the wire (the server
/// inherits); [`ProvisionerTags::Override`] always serializes the map, even
/// when empty.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum ProvisionerTags {
    /// Leave `provisioner_tags` unset so the server inherits job tags.
    #[default]
    Inherit,
    /// Send this exact map, overriding any inheritance.
    Override(TagMap),
}

impl ProvisionerTags {
    /// The inherit state: the request body carries no `provisioner_tags` key.
    #[must_use]
    pub fn inherit() -> Self {
        Self::Inherit
    }

    /// Override inheritance with these exact tags. An empty map is legal
    /// and pins the job to the organization default the server re-pins.
    #[must_use]
    pub fn override_tags(entries: impl IntoIterator<Item = (String, String)>) -> Self {
        Self::Override(entries.into_iter().collect())
    }

    /// The explicit organization-default request: serialize an empty map so
    /// richer inherited tags cannot leak into this job.
    #[must_use]
    pub fn organization_default() -> Self {
        Self::Override(TagMap::new())
    }

    /// Parse a `k1=v1,k2=v2` list (the CLI `--provisioner-tag` shape) into an
    /// override. Values may contain `=` (split on the first); entries without
    /// `=` or with an empty key are rejected. Reserved keys are *not*
    /// validated here: the server owns reserved-key adjudication and refuses
    /// spoofed owners with a field error.
    ///
    /// # Errors
    ///
    /// Returns a description of the first malformed entry.
    pub fn parse(raw: &str) -> std::result::Result<Self, String> {
        let mut tags = TagMap::new();
        for entry in raw
            .split(',')
            .map(str::trim)
            .filter(|entry| !entry.is_empty())
        {
            let (key, value) = entry
                .split_once('=')
                .ok_or_else(|| format!("tag {entry:?} is not k=v"))?;
            if key.trim().is_empty() {
                return Err(format!("tag {entry:?} has an empty key"));
            }
            tags.insert(key.trim().to_string(), value.trim().to_string());
        }
        Ok(Self::Override(tags))
    }

    /// Write this state onto an import request body.
    pub fn apply_import(&self, request: &mut types::CreateTemplateVersionRequest) {
        request.provisioner_tags = self.to_field();
    }

    /// Write this state onto a dry-run request body.
    pub fn apply_dry_run(&self, request: &mut types::CreateTemplateVersionDryRunRequest) {
        request.provisioner_tags = self.to_field();
    }

    /// The DTO field value: `None` omits the key, `Some(map)` — empty or
    /// not — always serializes it.
    #[must_use]
    pub fn to_field(&self) -> Option<TagMap> {
        match self {
            Self::Inherit => None,
            Self::Override(tags) => Some(tags.clone()),
        }
    }
}

impl Client {
    /// `POST /templates/{template_id}/versions` with explicit provisioner-tag
    /// control ([`Client::create_template_version`] plus
    /// [`ProvisionerTags::apply_import`]). `ProvisionerTags::inherit()` keeps
    /// today's omitted-field behavior byte-for-byte; any override wins over
    /// a `provisioner_tags` value already set on `request`.
    ///
    /// A submitted foreign reserved `owner` or malformed `scope` refuses
    /// with a 400 naming `provisioner_tags.owner`/`provisioner_tags.scope`
    /// before the version row exists; the server re-pins the reserved pair
    /// to the authenticated submitter on every accepted body.
    pub async fn create_template_version_tagged(
        &self,
        template_id: types::Id,
        request: &types::CreateTemplateVersionRequest,
        tags: &ProvisionerTags,
    ) -> Result<types::TemplateVersion> {
        let mut request = request.clone();
        tags.apply_import(&mut request);
        self.create_template_version(template_id, &request).await
    }

    /// `POST /versions/{version_id}/dry-run` with explicit provisioner-tag
    /// control ([`Client::create_template_dry_run`] plus
    /// [`ProvisionerTags::apply_dry_run`]). Omitted inherits the version's
    /// import-job tags; an explicit map (including empty) overrides them.
    /// The created job view echoes the server-pinned tags.
    pub async fn create_template_dry_run_tagged(
        &self,
        version_id: types::Id,
        request: &types::CreateTemplateVersionDryRunRequest,
        tags: &ProvisionerTags,
    ) -> Result<types::TemplateDryRunJob> {
        let mut request = request.clone();
        tags.apply_dry_run(&mut request);
        self.create_template_dry_run(version_id, &request).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{method, path},
    };

    const TEMPLATE: &str = "018f7d3e-6f1a-7b2c-9c3d-a1b2c3d4e5f6";
    const VERSION: &str = "018f7d3e-6f1a-7b2c-9c3d-a1b2c3d4e5f7";

    fn client(server: &MockServer) -> Client {
        Client::new(server.uri(), "test-token")
    }

    fn mount(route: String, expected_body: Value, reply: Value) -> Mock {
        Mock::given(method("POST")).and(path(route)).respond_with(
            move |request: &wiremock::Request| {
                let body: Value = serde_json::from_slice(&request.body).expect("json body");
                assert_eq!(body, expected_body);
                ResponseTemplate::new(201).set_body_json(reply.clone())
            },
        )
    }

    fn dry_run_reply(tags: Value) -> Value {
        json!({
            "id": VERSION,
            "template_version_id": VERSION,
            "initiator_id": TEMPLATE,
            "status": "pending",
            "tags": tags,
            "created_at": "2026-01-01T00:00:00Z",
            "started_at": null,
            "completed_at": null,
            "canceled_at": null,
        })
    }

    #[tokio::test]
    async fn inherited_import_body_carries_no_provisioner_tags_key() {
        let server = MockServer::start().await;
        mount(
            format!("/api/v1/templates/{TEMPLATE}/versions"),
            json!({ "example_id": "docker-local" }),
            json!({ "id": VERSION, "job_status": "pending" }),
        )
        .mount(&server)
        .await;
        let request = types::CreateTemplateVersionRequest {
            example_id: Some("docker-local".to_owned()),
            ..Default::default()
        };
        client(&server)
            .create_template_version_tagged(
                types::Id::parse_str(TEMPLATE).expect("template id"),
                &request,
                &ProvisionerTags::inherit(),
            )
            .await
            .expect("inherit posts the historical body verbatim");
    }

    #[tokio::test]
    async fn explicit_override_wins_over_the_request_field() {
        let server = MockServer::start().await;
        mount(
            format!("/api/v1/templates/{TEMPLATE}/versions"),
            json!({
                "file_id": VERSION,
                "provisioner_tags": {"region": "eu", "scope": "user"},
            }),
            json!({ "id": VERSION, "job_status": "pending" }),
        )
        .mount(&server)
        .await;
        // A stale field value on the base request is replaced, not merged:
        // the exact submitted map (reserved keys included) reaches the
        // server, which owns the reserved-key refusal.
        let request = types::CreateTemplateVersionRequest {
            file_id: Some(types::Id::parse_str(VERSION).expect("file id")),
            provisioner_tags: Some(TagMap::from([("stale".to_owned(), "yes".to_owned())])),
            ..Default::default()
        };
        client(&server)
            .create_template_version_tagged(
                types::Id::parse_str(TEMPLATE).expect("template id"),
                &request,
                &ProvisionerTags::parse("region=eu, scope=user").expect("parse"),
            )
            .await
            .expect("override posts the parsed map");
    }

    #[tokio::test]
    async fn organization_default_serializes_the_empty_map() {
        let server = MockServer::start().await;
        mount(
            format!("/api/v1/templates/{TEMPLATE}/versions"),
            json!({ "example_id": "docker-local", "provisioner_tags": {} }),
            json!({ "id": VERSION, "job_status": "pending" }),
        )
        .mount(&server)
        .await;
        let request = types::CreateTemplateVersionRequest {
            example_id: Some("docker-local".to_owned()),
            ..Default::default()
        };
        client(&server)
            .create_template_version_tagged(
                types::Id::parse_str(TEMPLATE).expect("template id"),
                &request,
                &ProvisionerTags::organization_default(),
            )
            .await
            .expect("empty map is an explicit organization override");
    }

    #[tokio::test]
    async fn tagged_dry_run_posts_the_exact_body_and_decodes_pinned_tags() {
        let server = MockServer::start().await;
        mount(
            format!("/api/v1/versions/{VERSION}/dry-run"),
            json!({
                "workspace_name": "preview",
                "provisioner_tags": {"tier": "gold"},
            }),
            dry_run_reply(json!({
                "scope": "organization",
                "owner": "",
                "tier": "gold",
            })),
        )
        .mount(&server)
        .await;
        let request = types::CreateTemplateVersionDryRunRequest {
            workspace_name: "preview".to_owned(),
            ..Default::default()
        };
        let job = client(&server)
            .create_template_dry_run_tagged(
                types::Id::parse_str(VERSION).expect("version id"),
                &request,
                &ProvisionerTags::override_tags([("tier".to_owned(), "gold".to_owned())]),
            )
            .await
            .expect("tagged dry run");
        assert_eq!(job.tags["tier"], "gold");
        assert_eq!(job.tags["scope"], "organization");
        assert_eq!(job.tags["owner"], "");
    }

    #[tokio::test]
    async fn inherited_dry_run_keeps_the_omitted_field_off_the_wire() {
        let server = MockServer::start().await;
        mount(
            format!("/api/v1/versions/{VERSION}/dry-run"),
            json!({ "workspace_name": "preview", "variable_values": {"image": "alpine"} }),
            dry_run_reply(json!({"scope": "organization", "owner": ""})),
        )
        .mount(&server)
        .await;
        let request = types::CreateTemplateVersionDryRunRequest {
            workspace_name: "preview".to_owned(),
            variable_values: [("image".to_owned(), "alpine".to_owned())].into(),
            ..Default::default()
        };
        client(&server)
            .create_template_dry_run_tagged(
                types::Id::parse_str(VERSION).expect("version id"),
                &request,
                &ProvisionerTags::inherit(),
            )
            .await
            .expect("omitted field inherits server-side");
    }

    #[test]
    fn parse_splits_on_the_first_equals_and_trims() {
        let ProvisionerTags::Override(tags) =
            ProvisionerTags::parse(" region = us-east=1 ,tier= gold,").expect("parse")
        else {
            panic!("parsed tags override");
        };
        assert_eq!(tags["region"], "us-east=1");
        assert_eq!(tags["tier"], "gold");
        assert_eq!(tags.len(), 2);
        assert!(ProvisionerTags::parse("novalue").is_err());
        assert!(ProvisionerTags::parse("=v").is_err());
        // An empty list is still an explicit override — the empty map.
        assert_eq!(
            ProvisionerTags::parse("").expect("empty parse"),
            ProvisionerTags::organization_default()
        );
    }
}
