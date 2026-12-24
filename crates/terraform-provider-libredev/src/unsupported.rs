//! Honest failure surface for provider constructs that remain deferred.
//!
//! Script and env declarations now have real offline lifecycles in
//! [`crate::lifecycle`]. Workspace tags and script-order rules have real reads
//! in [`crate::datasources`]. External authentication deliberately remains the
//! only deferred data source: importing it could disclose or bypass a user's
//! credentials, so every validation/read call fails closed.

use crate::error_diagnostic;
use crate::proto as pb;
use crate::schemas;

/// Managed resources declared but unsupported in this build. Script and env
/// graduated to [`crate::lifecycle`]; no deferred managed resources remain.
pub const UNSUPPORTED_RESOURCES: &[&str] = &[];

/// Data sources declared but unsupported in this build.
pub const UNSUPPORTED_DATA_SOURCES: &[&str] = &["libredev_external_auth"];

/// The honest diagnostic for any lifecycle call on a deferred managed
/// resource. Kept for unknown/deferred dispatch compatibility.
#[must_use]
pub fn resource_diagnostic(type_name: &str) -> pb::Diagnostic {
    let implemented = std::iter::once(schemas::AGENT_TYPE)
        .chain(crate::attachments::TYPES.iter().copied())
        .chain(crate::devcontainer::TYPES.iter().copied())
        .chain(std::iter::once(schemas::EXTERNAL_AGENT_TYPE))
        .chain(crate::lifecycle::TYPES.iter().copied())
        .collect::<Vec<_>>()
        .join(", ");
    error_diagnostic(
        format!("Unsupported resource type `{type_name}`"),
        format!(
            "`{type_name}` is not implemented in this build; the implemented managed resources are {implemented}. Remove the block or use a supported type."
        ),
    )
}

/// The honest diagnostic for a lifecycle call on a deferred data source.
#[must_use]
pub fn data_source_diagnostic(type_name: &str) -> pb::Diagnostic {
    error_diagnostic(
        format!("Unsupported data source type `{type_name}`"),
        format!(
            "`{type_name}` is not implemented in this build; the implemented data sources are {}. External authentication is never read or returned because it could disclose credentials. Remove the block or use a supported data source.",
            crate::datasources::IMPLEMENTED_TYPES.join(", ")
        ),
    )
}

fn required_string(name: &str, description: &str) -> pb::schema::Attribute {
    schemas::attribute(name, "\"string\"", description, true, false, false, false)
}

/// There are no deferred managed-resource schemas.
#[must_use]
pub fn resource_schemas_by_type() -> Vec<(String, pb::Schema)> {
    Vec::new()
}

/// Designed schema for the one deferred data source. Its read and validation
/// still fail closed; advertising the shape does not make external auth usable.
#[must_use]
pub fn data_source_schemas_by_type() -> Vec<(String, pb::Schema)> {
    vec![(
        "libredev_external_auth".to_owned(),
        schemas::schema(
            vec![
                required_string(
                    "id",
                    "External auth provider id (for example github, gitlab).",
                ),
                schemas::attribute(
                    "optional",
                    "\"bool\"",
                    "Whether users may skip this authentication requirement.",
                    false,
                    true,
                    false,
                    false,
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
            Vec::new(),
            "Per-user external authentication (deferred in this build).",
        ),
    )]
}

#[cfg(test)]
mod tests {
    use super::{
        UNSUPPORTED_DATA_SOURCES, UNSUPPORTED_RESOURCES, data_source_diagnostic,
        data_source_schemas_by_type, resource_schemas_by_type,
    };

    #[test]
    fn script_and_env_leave_the_deferred_resource_surface() {
        assert_eq!(UNSUPPORTED_RESOURCES.len(), 0);
        assert_eq!(resource_schemas_by_type().len(), 0);
        assert!(!UNSUPPORTED_RESOURCES.contains(&crate::schemas::SCRIPT_TYPE));
        assert!(!UNSUPPORTED_RESOURCES.contains(&crate::schemas::ENV_TYPE));
    }

    #[test]
    fn only_external_auth_remains_deferred_and_fails_closed() {
        let declared = data_source_schemas_by_type();
        assert_eq!(declared.len(), UNSUPPORTED_DATA_SOURCES.len());
        for (name, schema) in &declared {
            assert!(UNSUPPORTED_DATA_SOURCES.contains(&name.as_str()));
            let block = schema.block.as_ref().expect("block");
            let token = block
                .attributes
                .iter()
                .find(|attribute| attribute.name == "access_token")
                .expect("sensitive access token");
            assert!(token.sensitive && token.computed);
            assert!(
                block
                    .attributes
                    .iter()
                    .any(|attribute| attribute.name == "optional")
            );
            let diagnostic = data_source_diagnostic(name);
            assert!(diagnostic.summary.contains(name));
            assert!(diagnostic.detail.contains("never read or returned"));
        }
        for name in crate::datasources::IMPLEMENTED_TYPES {
            assert!(!UNSUPPORTED_DATA_SOURCES.contains(name));
        }
    }
}
