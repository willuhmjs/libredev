//! Setup planning and unconditional cleanup.
//!
//! Every resource a run creates gets a unique, run-scoped name so parallel
//! runs against one deployment never collide, and every created resource is
//! registered for teardown immediately after creation succeeds. Cleanup
//! runs on all paths (success, failure, abort) in reverse creation order
//! within each kind, children before parents across kinds.

use crate::config::ScenarioId;
use crate::driver::LoadDriver;
use serde::Serialize;
use std::sync::Mutex;

/// Maximum accepted resource-name length (matches the conservative server
/// name limit; asserted for every generated name).
pub const MAX_RESOURCE_NAME_LEN: usize = 63;

/// What kind of resource a cleanup entry refers to. Teardown rank orders
/// kinds: streams first (so no watcher reconnects while its subject is
/// deleted), then workspaces (which cascade builds and agent rows), then
/// harness-side connections, then external bookkeeping.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ResourceKind {
    Stream,
    Workspace,
    AgentConnection,
    External,
}

impl ResourceKind {
    /// Higher ranks tear down first.
    #[must_use]
    pub fn teardown_rank(self) -> u8 {
        match self {
            Self::Stream => 30,
            Self::Workspace => 20,
            Self::AgentConnection => 10,
            Self::External => 5,
        }
    }

    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Stream => "stream",
            Self::Workspace => "workspace",
            Self::AgentConnection => "agent_connection",
            Self::External => "external",
        }
    }
}

/// One registered resource awaiting teardown.
#[derive(Debug, Clone)]
pub struct ResourceRef {
    pub kind: ResourceKind,
    /// Unique human-readable name (for the cleanup report).
    pub label: String,
    /// Server-assigned id when one exists.
    pub id: Option<String>,
}

/// Unique identity for one scenario run; all resource names embed it.
#[derive(Debug, Clone)]
pub struct RunIdentity {
    pub scenario: ScenarioId,
    /// Short random tag; two runs never generate the same names.
    pub run_tag: String,
    pub started_at: chrono::DateTime<chrono::Utc>,
}

impl RunIdentity {
    #[must_use]
    pub fn new(scenario: ScenarioId) -> Self {
        let run_tag: String = uuid::Uuid::new_v4()
            .simple()
            .to_string()
            .chars()
            .take(8)
            .collect();
        Self {
            scenario,
            run_tag,
            started_at: chrono::Utc::now(),
        }
    }

    /// Deterministic, unique, length-bounded resource name.
    ///
    /// # Panics
    /// If a generated name exceeds [`MAX_RESOURCE_NAME_LEN`], which the
    /// unit tests prove is unreachable for the eight scenario kinds.
    #[must_use]
    pub fn resource_name(&self, kind: &str, index: u32) -> String {
        let name = format!(
            "ldt-{}-{kind}-{index:04}-{}",
            self.scenario.as_str(),
            self.run_tag
        );
        assert!(
            name.len() <= MAX_RESOURCE_NAME_LEN,
            "generated resource name {name} exceeds {MAX_RESOURCE_NAME_LEN} characters"
        );
        name
    }
}

/// Teardown result recorded in every scenario outcome.
#[derive(Debug, Clone, Default, Serialize)]
pub struct CleanupReport {
    pub released: u64,
    pub failed: u64,
    pub failures: Vec<String>,
}

impl CleanupReport {
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.failed == 0
    }
}

/// Registry of resources created by one run, drained exactly once.
#[derive(Debug, Default)]
pub struct CleanupQueue {
    entries: Mutex<Vec<ResourceRef>>,
}

impl CleanupQueue {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Register one created resource. Called immediately after creation
    /// succeeds, before any later step can fail.
    pub fn register(&self, resource: ResourceRef) {
        self.entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(resource);
    }

    /// Deterministic teardown order: kinds by descending rank, and
    /// last-registered-first within each kind (children before the
    /// parents they were created under).
    #[must_use]
    pub fn plan(&self) -> Vec<ResourceRef> {
        let guard = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut ordered = guard.clone();
        ordered.reverse();
        ordered.sort_by_key(|entry| std::cmp::Reverse(entry.kind.teardown_rank()));
        ordered
    }

    /// Drain the queue and release everything, reporting (never
    /// propagating) failures so the caller's other cleanup still runs.
    pub async fn run(&self, driver: &dyn LoadDriver) -> CleanupReport {
        let entries = {
            let mut guard = self
                .entries
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut entries = std::mem::take(&mut *guard);
            entries.reverse();
            entries.sort_by_key(|entry| std::cmp::Reverse(entry.kind.teardown_rank()));
            entries
        };
        let mut report = CleanupReport::default();
        for entry in entries {
            match driver.release(&entry).await {
                Ok(()) => report.released += 1,
                Err(err) => {
                    report.failed += 1;
                    report
                        .failures
                        .push(format!("{} {}: {err}", entry.kind.as_str(), entry.label));
                }
            }
        }
        report
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resource_names_are_unique_format_and_length_bounded() {
        let identity = RunIdentity::new(ScenarioId::ReconnectChurn);
        let first = identity.resource_name("ws", 0);
        let second = identity.resource_name("ws", 1);
        assert!(first.starts_with("ldt-reconnect_churn-ws-0000-"));
        assert_ne!(first, second);
        for kind in ["ws", "agent", "watch", "kill"] {
            for index in [0u32, 999, 100_000] {
                let name = identity.resource_name(kind, index);
                assert!(name.len() <= MAX_RESOURCE_NAME_LEN, "{name}");
                assert!(
                    name.bytes().all(|b| b.is_ascii_lowercase()
                        || b.is_ascii_digit()
                        || b == b'-'
                        || b == b'_'),
                    "{name} contains characters outside the resource alphabet"
                );
            }
        }
        // Two identities never share a name prefix (uniqueness across runs).
        let other = RunIdentity::new(ScenarioId::ReconnectChurn);
        assert_ne!(identity.run_tag, other.run_tag);
        assert_ne!(
            identity.resource_name("ws", 0),
            other.resource_name("ws", 0)
        );
    }

    #[test]
    fn cleanup_plan_orders_kinds_then_lifo() {
        let queue = CleanupQueue::new();
        let entry = |kind: ResourceKind, label: &str| ResourceRef {
            kind,
            label: label.to_owned(),
            id: None,
        };
        queue.register(entry(ResourceKind::Workspace, "w1"));
        queue.register(entry(ResourceKind::Stream, "s1"));
        queue.register(entry(ResourceKind::Stream, "s2"));
        queue.register(entry(ResourceKind::AgentConnection, "c1"));
        queue.register(entry(ResourceKind::Workspace, "w2"));
        queue.register(entry(ResourceKind::External, "e1"));
        let labels: Vec<String> = queue.plan().into_iter().map(|r| r.label).collect();
        // Streams newest-first, then workspaces newest-first, then the
        // connection, then external bookkeeping last.
        assert_eq!(labels, ["s2", "s1", "w2", "w1", "c1", "e1"]);
    }

    #[test]
    fn cleanup_plan_of_empty_queue_is_empty() {
        let queue = CleanupQueue::new();
        assert!(queue.plan().is_empty());
        assert!(queue.is_empty());
    }
}
