//! Honest failure surface for types that exist in the spec 20 rename table
//! (spec 20 section 5.10) but are not implemented in this build (spec 20
//! sections 5.5/5.10).
//!
//! The implemented surface is the `libredev_agent` managed resource, the
//! three offline attachment resources in [`crate::attachments`], the
//! devcontainer child link in [`crate::devcontainer`] (spec 38 section 2),
//! and the four env-driven data sources in [`crate::datasources`].
//! Everything else from the spec's provider schema stays declared here:
//!
//! - The three deferred *managed resources* ship designed schemas so their
//!   blocks parse, then every lifecycle call returns a single error
//!   diagnostic explaining what to do. Plans fail loudly; nothing crashes.
//! - The four deferred *data sources* likewise ship schemas so their blocks
//!   parse (and the `data` blocks the bridge's rich-parameter and tag
//!   extraction looks for are visible to `OpenTofu`), while
//!   `ValidateDataResourceConfig`/`ReadDataSource` return the honest error.
//!
//! `libredev_ai_task` and the deprecated `libredev_task` data source are
//! dropped for v1 (spec 20 section 5.5) and therefore not declared at all.

use crate::error_diagnostic;
use crate::proto as pb;
use crate::schemas;

/// Managed resources declared but unsupported in this build (spec 20
/// section 5.5, everything listed besides `libredev_agent`, the three
/// attachment resources in [`crate::attachments`], and the devcontainer
/// child link in [`crate::devcontainer`]).
pub const UNSUPPORTED_RESOURCES: &[&str] =
    &["libredev_script", "libredev_env", "libredev_external_agent"];

/// Data sources declared but unsupported in this build (spec 20 section 5.5,
/// everything listed besides the four reads in `crate::datasources`).
pub const UNSUPPORTED_DATA_SOURCES: &[&str] = &[
    "libredev_workspace_tags",
    "libredev_external_auth",
    "libredev_workspace_preset",
    "libredev_script_order",
];

/// The honest diagnostic for any lifecycle call on a deferred managed
/// resource.
#[must_use]
pub fn resource_diagnostic(type_name: &str) -> pb::Diagnostic {
    let implemented = std::iter::once(schemas::AGENT_TYPE)
        .chain(crate::attachments::TYPES.iter().copied())
        .chain(crate::devcontainer::TYPES.iter().copied())
        .collect::<Vec<_>>()
        .join(", ");
    error_diagnostic(
        format!("Unsupported resource type `{type_name}`"),
        format!(
            "`{type_name}` is planned in the libredev provider design (spec 20 section 5.5) but \
             is not implemented in this build; the implemented managed resources are {implemented}. \
             Remove the `{type_name}` block from the template or wait for its release."
        ),
    )
}

/// The honest diagnostic for a lifecycle call on a deferred data source.
#[must_use]
pub fn data_source_diagnostic(type_name: &str) -> pb::Diagnostic {
    error_diagnostic(
        format!("Unsupported data source type `{type_name}`"),
        format!(
            "`{type_name}` is planned in the libredev provider design (spec 20 section 5.5) but \
             is not implemented in this build; the implemented data sources are {}. Remove the \
             `{type_name}` block from the template or wait for its release.",
            crate::datasources::IMPLEMENTED_TYPES.join(", ")
        ),
    )
}

fn required_string(name: &str, description: &str) -> pb::schema::Attribute {
    schemas::attribute(name, "\"string\"", description, true, false, false, false)
}

fn optional_string(name: &str, description: &str) -> pb::schema::Attribute {
    schemas::attribute(name, "\"string\"", description, false, true, false, false)
}

fn optional_bool(name: &str, description: &str) -> pb::schema::Attribute {
    schemas::attribute(name, "\"bool\"", description, false, true, false, false)
}

fn optional_number(name: &str, description: &str) -> pb::schema::Attribute {
    schemas::attribute(name, "\"number\"", description, false, true, false, false)
}

fn computed_id(description: &str) -> pb::schema::Attribute {
    schemas::attribute("id", "\"string\"", description, false, false, true, false)
}

/// Designed schemas for the deferred managed resources (`resource_schemas`
/// entries; every lifecycle call on them is rejected with
/// [`resource_diagnostic`]). The attribute surfaces are the design shape of
/// spec 20 section 5.5, kept deliberately small: they exist so blocks parse
/// and fail with our diagnostic, not to be complete.
#[must_use]
#[allow(clippy::too_many_lines)] // static schema tables for three deferred resources
pub fn resource_schemas_by_type() -> Vec<(String, pb::Schema)> {
    [
        (
            "libredev_script",
            vec![
                required_string("agent", "Parent agent id."),
                required_string("name", "Script label."),
                required_string("script", "Shell command to run."),
                optional_bool("run_on_start", "Run when the workspace starts."),
                optional_bool("run_on_stop", "Run when the workspace stops."),
                optional_string("timeout", "Execution timeout (duration string)."),
                optional_bool("start_block", "Block readiness until the script exits."),
                optional_number("order", "Display order."),
                computed_id("Resource id."),
            ],
            Vec::new(),
            "Workspace lifecycle script (deferred in this build).",
        ),
        (
            "libredev_env",
            vec![
                required_string("agent", "Parent agent id."),
                required_string("name", "Environment variable name."),
                required_string("value", "Environment variable value."),
                computed_id("Resource id."),
            ],
            Vec::new(),
            "Single agent environment variable (deferred in this build).",
        ),
        (
            "libredev_external_agent",
            vec![
                required_string("external_agent_id", "Identifier of the external agent."),
                required_string("os", "Operating system of the external agent."),
                required_string("arch", "CPU architecture of the external agent."),
                optional_string("region", "Region the external agent runs in."),
                computed_id("Resource id."),
            ],
            Vec::new(),
            "Agent running outside the workspace resource (deferred in this build).",
        ),
    ]
    .into_iter()
    .map(|(type_name, attributes, block_types, description)| {
        (
            type_name.to_owned(),
            schemas::schema(attributes, block_types, description),
        )
    })
    .collect()
}

/// Designed schemas for the deferred data sources (`data_source_schemas`
/// entries; validation and reads reject with [`data_source_diagnostic`]).
#[must_use]
pub fn data_source_schemas_by_type() -> Vec<(String, pb::Schema)> {
    [
        (
            "libredev_workspace_tags",
            vec![
                required_string("agent", "Agent whose tags feed workspace filtering."),
                schemas::attribute(
                    "tags",
                    "[\"map\",\"string\"]",
                    "Resolved workspace tags (deferred in this build).",
                    false,
                    false,
                    true,
                    false,
                ),
            ],
            "Workspace tags for scheduling and prebuild matching (deferred in this build).",
        ),
        (
            "libredev_external_auth",
            vec![
                required_string(
                    "id",
                    "External auth provider id (for example github, gitlab).",
                ),
                schemas::attribute(
                    "access_token",
                    "\"string\"",
                    "Access token for the provider (deferred in this build).",
                    false,
                    false,
                    true,
                    true,
                ),
            ],
            "Per-user external authentication (deferred in this build).",
        ),
        (
            "libredev_workspace_preset",
            vec![
                required_string("name", "Preset name within the template."),
                schemas::attribute(
                    "last_run_at",
                    "[\"map\",\"string\"]",
                    "Times the preset last ran per instance (deferred in this build).",
                    false,
                    false,
                    true,
                    false,
                ),
            ],
            "Template preset runtime state (deferred in this build; spec 20 section 5.5).",
        ),
        (
            "libredev_script_order",
            vec![
                required_string("agent", "Agent the script belongs to."),
                required_string("script_name", "Script name to order."),
                schemas::attribute(
                    "order",
                    "\"number\"",
                    "Stable execution order for the script (deferred in this build).",
                    false,
                    false,
                    true,
                    false,
                ),
            ],
            "Deterministic `libredev_script` execution order (deferred in this build).",
        ),
    ]
    .into_iter()
    .map(|(type_name, attributes, description)| {
        (
            type_name.to_owned(),
            schemas::schema(attributes, Vec::new(), description),
        )
    })
    .collect()
}

#[cfg(test)]
mod tests {
    use super::{
        UNSUPPORTED_DATA_SOURCES, UNSUPPORTED_RESOURCES, data_source_diagnostic,
        data_source_schemas_by_type, resource_diagnostic, resource_schemas_by_type,
    };

    #[test]
    fn every_deferred_resource_has_a_schema_and_an_error_message() {
        let declared = resource_schemas_by_type();
        assert_eq!(declared.len(), UNSUPPORTED_RESOURCES.len());
        for (name, schema) in &declared {
            assert!(UNSUPPORTED_RESOURCES.contains(&name.as_str()));
            let block = schema.block.as_ref().expect("block");
            assert_ne!(block.attributes.len(), 0);
            assert!(
                block.attributes.iter().any(|a| a.name == "id"),
                "{name} must expose an id attribute"
            );
            let diagnostic = resource_diagnostic(name);
            assert!(diagnostic.summary.contains(name));
            assert!(diagnostic.detail.contains("not implemented"));
        }
    }

    #[test]
    fn every_deferred_data_source_has_a_schema_and_an_error_message() {
        let declared = data_source_schemas_by_type();
        assert_eq!(declared.len(), UNSUPPORTED_DATA_SOURCES.len());
        for (name, schema) in &declared {
            assert!(UNSUPPORTED_DATA_SOURCES.contains(&name.as_str()));
            let block = schema.block.as_ref().expect("block");
            assert_ne!(block.attributes.len(), 0);
            let diagnostic = data_source_diagnostic(name);
            assert!(diagnostic.summary.contains(name));
            assert!(diagnostic.detail.contains("not implemented"));
        }
    }

    #[test]
    fn implemented_types_leave_the_deferred_surface() {
        for name in crate::datasources::IMPLEMENTED_TYPES {
            assert!(!UNSUPPORTED_RESOURCES.contains(name));
            assert!(!UNSUPPORTED_DATA_SOURCES.contains(name));
        }
        assert!(!UNSUPPORTED_RESOURCES.contains(&crate::schemas::AGENT_TYPE));
        for name in crate::attachments::TYPES {
            assert!(!UNSUPPORTED_RESOURCES.contains(name));
            assert!(
                !resource_schemas_by_type()
                    .iter()
                    .any(|(declared, _)| declared == name)
            );
        }
    }
}
