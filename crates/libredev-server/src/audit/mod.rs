//! Audit events, field diffs, durable storage, post-commit export, and search.
//!
//! Mutating handlers write through [`AuditRecorder::record_tx`] on their open
//! database transaction. They call [`AuditRecorder::export`] only after that
//! transaction commits. Export failures are logged and never undo durable
//! audit records.

pub mod api;
pub mod context;
pub mod diff;
pub mod event;
pub mod exporters;
pub mod store;

#[cfg(test)]
mod pg_tests;

use std::sync::Arc;

use axum::Router;
use sqlx::PgConnection;

pub use api::{AuditListResponse, AuditQueryParams, list, normalize};
pub use context::{AuditAccess, AuditOrganization};
pub use diff::{
    Audit, AuditDiffError, AuditDiffField, AuditFieldRule, TrackedField, diff, diff_optional,
    tracked_fields,
};
pub use event::{
    AuditAction, AuditEvent, AuditOrganizationRef, AuditResource, AuditResourceType, AuditStatus,
    AuditUser, BuildMetadata, UnknownWireName, WorkspaceSecretMetadata, is_secret_key,
    scrub_secret_values,
};
pub use exporters::{
    AuditExportError, AuditWebhookTransport, Auditor, FanoutAuditor, FanoutExporter,
    ReqwestTransport, StdoutAuditor, StdoutExporter, WebhookAuditor, WebhookConfig,
    WebhookExporter, WebhookRequest, resolve_webhook_target, sign_body,
};
pub use store::{
    AUDIT_COUNT_CAP, AuditCursor, AuditError, AuditFilters, AuditPage, AuditStore,
    DEFAULT_PAGE_SIZE, InMemoryStore, MAX_PAGE_SIZE, SqlAuditStore,
};

pub use crate::impl_audit;

use crate::AppState;

/// Default retention period for audit rows, in days.
pub const AUDIT_LOG_RETENTION_DAYS: u64 = 90;

/// Build the audit search routes relative to `/api/v1`.
pub fn audit_router() -> Router<AppState> {
    Router::new().route("/audit/logs", axum::routing::get(api::list_route))
}

/// Merge the audit search routes into an existing API router.
pub fn mount(router: Router<AppState>) -> Router<AppState> {
    router.merge(audit_router())
}

/// Durable audit recorder with post-commit exporter fan-out.
#[derive(Clone)]
pub struct AuditRecorder {
    store: Arc<dyn AuditStore>,
    exporters: Arc<Vec<Arc<dyn Auditor>>>,
}

impl AuditRecorder {
    /// Construct a recorder with the default JSON-lines stdout exporter.
    #[must_use]
    pub fn new(store: Arc<dyn AuditStore>) -> Self {
        Self {
            store,
            exporters: Arc::new(vec![Arc::new(StdoutAuditor::default())]),
        }
    }

    /// Construct a recorder without exporters.
    #[must_use]
    pub fn without_exporters(mut self) -> Self {
        self.exporters = Arc::new(Vec::new());
        self
    }

    /// Add an exporter. Fan-out preserves registration order and attempts every
    /// exporter even when an earlier one fails.
    #[must_use]
    pub fn with_exporter(mut self, exporter: Arc<dyn Auditor>) -> Self {
        Arc::make_mut(&mut self.exporters).push(exporter);
        self
    }

    /// Return the store used by the search endpoint.
    #[must_use]
    pub fn store(&self) -> &dyn AuditStore {
        self.store.as_ref()
    }

    /// Durable standalone write followed by best-effort export.
    ///
    /// # Errors
    ///
    /// Returns the durable store failure. Export failures are only logged.
    pub async fn record(&self, event: &AuditEvent) -> Result<(), AuditError> {
        self.store.record(event).await?;
        self.export(event).await;
        Ok(())
    }

    /// Write on the caller's open transaction without exporting.
    ///
    /// The audit row commits or rolls back with the domain mutation. Call
    /// [`Self::export`] after a successful commit.
    ///
    /// # Errors
    ///
    /// Returns [`AuditError::NotTransactional`] when the store cannot use the
    /// supplied connection, or the store's SQL failure.
    pub async fn record_tx(
        &self,
        conn: &mut PgConnection,
        event: &AuditEvent,
    ) -> Result<(), AuditError> {
        self.store.record_tx(conn, event).await
    }

    /// Best-effort export of one committed event.
    pub async fn export(&self, event: &AuditEvent) {
        self.export_batch(std::slice::from_ref(event)).await;
    }

    /// Best-effort export of committed events, preserving batch boundaries for
    /// exporters that support them.
    pub async fn export_batch(&self, events: &[AuditEvent]) {
        if events.is_empty() || self.exporters.is_empty() {
            return;
        }
        let fanout = FanoutAuditor::new(self.exporters.as_ref().clone());
        if let Err(error) = fanout.export_batch(events).await {
            tracing::warn!(%error, "audit export failed");
        }
    }
}
