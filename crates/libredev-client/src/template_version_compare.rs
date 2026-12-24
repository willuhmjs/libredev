//! Previous-version selection and retained-source comparison.
//!
//! The server's version list is ordered by `created_at, name` ascending. The
//! helpers here deliberately use that same order rather than relying on the
//! older "newest first" documentation. No new server route is required: both
//! sides of a comparison use the existing manage-only retained-source endpoint.

use std::fmt;

use crate::types::{Id, TemplateVersion, TemplateVersionSource};
use crate::{Client, Result};

/// Select the immediate predecessor of `current` from the same template.
///
/// Versions are ordered by `(created_at, name)` ascending, matching
/// `templates/store.rs::list_versions`. The sort is stable, so if a malformed
/// response contains identical ordering keys their delivered order is retained.
/// A first version, an unknown current version, or a current version whose id
/// is not present in its own template's list returns `None`.
#[must_use]
pub fn previous_template_version(
    current: &TemplateVersion,
    versions: &[TemplateVersion],
) -> Option<TemplateVersion> {
    let mut ordered: Vec<_> = versions
        .iter()
        .filter(|version| version.template_id == current.template_id)
        .collect();
    ordered.sort_by(|left, right| {
        left.created_at
            .cmp(&right.created_at)
            .then_with(|| left.name.cmp(&right.name))
    });
    let position = ordered
        .iter()
        .position(|version| version.id == current.id)?;
    (position > 0).then(|| (*ordered[position - 1]).clone())
}

/// Both retained-source replies needed for a previous/current comparison.
///
/// The contents are available to the caller for constructing a diff, but this
/// type's `Debug` output deliberately redacts them. Callers must still apply
/// the same manage permission as the source endpoint; this type is not an
/// authorization boundary or a server-side redaction mechanism.
#[derive(Clone, PartialEq, Eq)]
pub struct TemplateVersionSourceComparison {
    pub previous_source: TemplateVersionSource,
    pub current_source: TemplateVersionSource,
}

impl fmt::Debug for TemplateVersionSourceComparison {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TemplateVersionSourceComparison")
            .field("previous_version_id", &self.previous_source.version_id)
            .field("current_version_id", &self.current_source.version_id)
            .field("previous_file_count", &self.previous_source.files.len())
            .field("current_file_count", &self.current_source.files.len())
            .field("source_contents", &"<redacted>")
            .finish()
    }
}

impl Client {
    /// Find the immediate predecessor of a version through the existing list
    /// and nested version reads. `Ok(None)` means the first version; an
    /// unknown or cross-template current version is also reported as `None`.
    ///
    /// The source comparison itself does not need a `/previous` endpoint.
    pub async fn previous_template_version(
        &self,
        template_id: Id,
        version_id: Id,
    ) -> Result<Option<TemplateVersion>> {
        let current = self
            .template_version_on_template(template_id, version_id)
            .await?;
        let versions = self.template_versions(template_id).await?;
        Ok(previous_template_version(&current, &versions.items))
    }

    /// Read retained source for exactly `previous_version_id` and
    /// `current_version_id`, in that order, through the existing nested
    /// `/templates/{template_id}/versions/{version_id}/source` endpoint.
    ///
    /// Both reads retain the endpoint's manage-scope and RBAC checks. In
    /// particular, a reader who cannot manage the template receives the same
    /// permission error as either individual source read.
    pub async fn compare_template_version_sources(
        &self,
        template_id: Id,
        previous_version_id: Id,
        current_version_id: Id,
    ) -> Result<TemplateVersionSourceComparison> {
        let previous_source = self
            .template_version_source(template_id, previous_version_id)
            .await?;
        let current_source = self
            .template_version_source(template_id, current_version_id)
            .await?;
        Ok(TemplateVersionSourceComparison {
            previous_source,
            current_source,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{DateTime, Utc};
    use serde_json::json;
    use uuid::Uuid;
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{method, path},
    };

    fn version(id: &str, template_id: &str, name: &str, created_at: &str) -> TemplateVersion {
        TemplateVersion {
            id: Uuid::parse_str(id).expect("version id"),
            template_id: Uuid::parse_str(template_id).expect("template id"),
            organization_id: Uuid::nil(),
            name: name.to_owned(),
            message: String::new(),
            readme: String::new(),
            source_file_id: None,
            import_job_id: Uuid::nil(),
            archived: false,
            job_status: "succeeded".to_owned(),
            workspace_count: 0,
            created_at: DateTime::parse_from_rfc3339(created_at)
                .expect("timestamp")
                .with_timezone(&Utc),
            updated_at: DateTime::parse_from_rfc3339(created_at)
                .expect("timestamp")
                .with_timezone(&Utc),
        }
    }

    const TEMPLATE: &str = "018f7d3e-6f1a-7b2c-9c3d-a1b2c3d4e5f6";
    const OTHER_TEMPLATE: &str = "118f7d3e-6f1a-7b2c-9c3d-a1b2c3d4e5f6";
    const FIRST: &str = "218f7d3e-6f1a-7b2c-9c3d-a1b2c3d4e5f6";
    const SECOND: &str = "318f7d3e-6f1a-7b2c-9c3d-a1b2c3d4e5f6";
    const THIRD: &str = "418f7d3e-6f1a-7b2c-9c3d-a1b2c3d4e5f6";
    const FOREIGN: &str = "518f7d3e-6f1a-7b2c-9c3d-a1b2c3d4e5f6";

    #[test]
    fn first_version_has_no_predecessor() {
        let first = version(FIRST, TEMPLATE, "v1", "2026-01-01T00:00:00Z");
        assert!(previous_template_version(&first, &[first.clone()]).is_none());
    }

    #[test]
    fn created_at_ties_use_name_ascending() {
        let first = version(FIRST, TEMPLATE, "v1", "2026-01-01T00:00:00Z");
        let second = version(SECOND, TEMPLATE, "v2", "2026-01-01T00:00:00Z");
        let third = version(THIRD, TEMPLATE, "v3", "2026-01-01T00:00:00Z");
        // Deliberately deliver the rows out of order: selection must use the
        // actual SQL ordering, not list position or a newest-first assumption.
        let selected = previous_template_version(&second, &[third, second.clone(), first.clone()]);
        assert_eq!(selected.map(|item| item.id), Some(first.id));
    }

    #[test]
    fn foreign_template_rows_are_never_predecessors() {
        let first = version(FIRST, TEMPLATE, "v1", "2026-01-01T00:00:00Z");
        let current = version(SECOND, TEMPLATE, "v2", "2026-01-02T00:00:00Z");
        let foreign = version(FOREIGN, OTHER_TEMPLATE, "aaa", "2025-01-01T00:00:00Z");
        let selected = previous_template_version(&current, &[foreign.clone(), current.clone()]);
        assert!(selected.is_none());

        let selected =
            previous_template_version(&current, &[foreign, first.clone(), current.clone()]);
        assert_eq!(selected.map(|item| item.id), Some(first.id));
    }

    #[tokio::test]
    async fn comparison_reads_exact_previous_then_current_source_paths_and_redacts_debug() {
        let server = MockServer::start().await;
        let template = Id::parse_str(TEMPLATE).expect("template id");
        let previous = Id::parse_str(FIRST).expect("previous id");
        let current = Id::parse_str(SECOND).expect("current id");
        let previous_file = Id::now_v7();
        let current_file = Id::now_v7();

        Mock::given(method("GET"))
            .and(path(format!(
                "/api/v1/templates/{TEMPLATE}/versions/{FIRST}/source"
            )))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "version_id": FIRST,
                "source_file_id": previous_file,
                "files": [{"path": "main.tf", "content": "password = \"previous-secret\""}],
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!(
                "/api/v1/templates/{TEMPLATE}/versions/{SECOND}/source"
            )))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "version_id": SECOND,
                "source_file_id": current_file,
                "files": [{"path": "main.tf", "content": "password = \"current-secret\""}],
            })))
            .expect(1)
            .mount(&server)
            .await;

        let comparison = Client::new(server.uri(), "test-token")
            .compare_template_version_sources(template, previous, current)
            .await
            .expect("comparison should succeed");
        assert_eq!(comparison.previous_source.version_id, previous);
        assert_eq!(comparison.current_source.version_id, current);
        let debug = format!("{comparison:?}");
        assert!(!debug.contains("previous-secret"));
        assert!(!debug.contains("current-secret"));
        assert!(debug.contains("<redacted>"));
    }
}
