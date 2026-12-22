//! The `io.libredev.*` devcontainer label set, container naming, and the
//! reserved log source identity (spec 38 sections 3, 5, and 14).
//!
//! Ported unchanged from the agent-side mechanism module when the controller
//! moved to the server (spec 38 section 14). These constants are the
//! ownership anchor: the server reaps containers by the child-agent label,
//! refuses to operate on containers lacking the full label set even when a
//! database row claims them, and keys the reserved log source by the child
//! agent id. The agent crate keeps a copy because the compose fixtures label
//! containers through the same scheme; the two copies must stay in lock step.

use std::collections::BTreeMap;

use uuid::Uuid;

/// Marks a container as libredev-managed; the orphan reaper selects exactly
/// containers carrying `io.libredev.devcontainer=1`.
pub const LABEL_DEVCONTAINER: &str = "io.libredev.devcontainer";
/// Value of [`LABEL_DEVCONTAINER`] on every managed container.
pub const LABEL_DEVCONTAINER_VALUE: &str = "1";
/// Workspace owning the container.
pub const LABEL_WORKSPACE_ID: &str = "io.libredev.workspace-id";
/// Parent agent whose container hosts this child.
pub const LABEL_PARENT_AGENT: &str = "io.libredev.parent-agent";
/// Child agent UUID; the ownership anchor for reaping (spec 38 section 3).
pub const LABEL_CHILD_AGENT: &str = "io.libredev.child-agent";

/// Prefix of the child container name. The child is a sibling container on
/// the parent's network, named `libredev-dc-{child-agent-id}`.
pub const CONTAINER_NAME_PREFIX: &str = "libredev-dc-";

/// The label the workspace templates stamp on the parent container
/// (`libredev.workspace_id = <workspace uuid>`), used to find the parent
/// whose archive API carries the config source (spec 38 section 3 step 1).
pub const PARENT_LABEL_WORKSPACE_ID: &str = "libredev.workspace_id";

/// `display_name` of the server-owned reserved log source (spec 38 section 5
/// item 4). The agent API rejects agent attempts to create or write it with
/// `409` `LDC05`.
pub const RESERVED_DEVCONTAINER_LOG_SOURCE_NAME: &str = "devcontainer";

/// The fixed label set a managed child container carries (spec 38 section 3
/// step 3) alongside the parsed `containerEnv` and lifecycle configuration.
#[must_use]
pub fn devcontainer_labels(
    workspace_id: Uuid,
    parent_agent_id: Uuid,
    child_agent_id: Uuid,
) -> BTreeMap<String, String> {
    BTreeMap::from([
        (
            LABEL_DEVCONTAINER.to_owned(),
            LABEL_DEVCONTAINER_VALUE.to_owned(),
        ),
        (LABEL_WORKSPACE_ID.to_owned(), workspace_id.to_string()),
        (LABEL_PARENT_AGENT.to_owned(), parent_agent_id.to_string()),
        (LABEL_CHILD_AGENT.to_owned(), child_agent_id.to_string()),
    ])
}

/// Deterministic container name for one child agent (spec 38 section 3).
#[must_use]
pub fn child_container_name(child_agent_id: Uuid) -> String {
    format!("{CONTAINER_NAME_PREFIX}{child_agent_id}")
}

/// Whether `labels` is the complete libredev devcontainer label set with
/// parseable UUID values. Labels plus row must agree before the controller
/// operates on a container (spec 38 section 14).
#[must_use]
pub fn labels_are_ours(labels: &BTreeMap<String, String>) -> bool {
    labels.get(LABEL_DEVCONTAINER).map(String::as_str) == Some(LABEL_DEVCONTAINER_VALUE)
        && [LABEL_WORKSPACE_ID, LABEL_PARENT_AGENT, LABEL_CHILD_AGENT]
            .iter()
            .all(|key| {
                labels
                    .get(*key)
                    .is_some_and(|value| Uuid::parse_str(value).is_ok())
            })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn uuid(seed: u8) -> Uuid {
        Uuid::from_u128(u128::from(seed) * 0x0101_0101_0101_0101_0101_0101_0101_0101)
    }

    #[test]
    fn label_set_is_complete_and_stable() {
        let (workspace, parent, child) = (uuid(1), uuid(2), uuid(3));
        let labels = devcontainer_labels(workspace, parent, child);
        assert_eq!(
            labels.get(LABEL_DEVCONTAINER).map(String::as_str),
            Some("1")
        );
        assert_eq!(
            labels.get(LABEL_WORKSPACE_ID).map(String::as_str),
            Some(workspace.to_string().as_str())
        );
        assert_eq!(
            labels.get(LABEL_PARENT_AGENT).map(String::as_str),
            Some(parent.to_string().as_str())
        );
        assert_eq!(
            labels.get(LABEL_CHILD_AGENT).map(String::as_str),
            Some(child.to_string().as_str())
        );
        assert_eq!(labels.len(), 4);
    }

    #[test]
    fn container_name_uses_child_agent_id() {
        let child = uuid(9);
        assert_eq!(child_container_name(child), format!("libredev-dc-{child}"));
        assert!(child_container_name(child).starts_with(CONTAINER_NAME_PREFIX));
    }

    #[test]
    fn labels_are_ours_requires_the_full_set_and_uuid_values() {
        let good = devcontainer_labels(uuid(1), uuid(2), uuid(3));
        assert!(labels_are_ours(&good));

        let mut marker_missing = good.clone();
        assert!(marker_missing.remove(LABEL_DEVCONTAINER).is_some());
        assert!(!labels_are_ours(&marker_missing));

        let mut anchor_not_uuid = good.clone();
        anchor_not_uuid.insert(LABEL_CHILD_AGENT.to_owned(), "container-name".to_owned());
        assert!(!labels_are_ours(&anchor_not_uuid));

        assert!(!labels_are_ours(&BTreeMap::new()));
    }
}
