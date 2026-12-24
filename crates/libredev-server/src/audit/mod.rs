//! Audit events, field diffs, durable storage, post-commit export, and search.
//!
//! Mutating handlers write through [`AuditRecorder::record_tx`] on their open
//! database transaction. When the recorder has an export outbox attached
//! ([`AuditRecorder::with_outbox`], automatic for durable assemblies), the
//! same call also queues the export on that transaction, so the mutation, the
//! audit row, and the export queue entry commit together; a background
//! [`outbox::AuditDispatcher`] delivers the queued rows with at-least-once,
//! in-order, retrying semantics. Without an outbox, handlers call
//! [`AuditRecorder::export`] after a successful commit and export failures are
//! logged; export failures never undo durable audit records.

pub mod api;
pub mod context;
pub mod diff;
pub mod event;
pub mod exporters;
pub mod outbox;
pub mod retention;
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
pub use libredev_config::RetentionConfig as AuditRetentionConfig;
pub use outbox::{
    AuditDispatcher, AuditOutbox, DEFAULT_CLAIM_LEASE, DEFAULT_DISPATCH_BATCH,
    DEFAULT_INITIAL_BACKOFF, DEFAULT_MAX_ATTEMPTS, DEFAULT_MAX_BACKOFF, DispatchReport,
    OutboxConfig, OutboxEntry,
};
pub use retention::{AuditPurgeOutcome, AuditPurger, DEFAULT_PURGE_BATCH_LIMIT};
pub use store::{
    AUDIT_COUNT_CAP, AuditCursor, AuditError, AuditFilters, AuditPage, AuditPurgeReport,
    AuditStore, DEFAULT_PAGE_SIZE, InMemoryStore, MAX_PAGE_SIZE, SqlAuditStore,
};

pub use crate::impl_audit;

use crate::AppState;

/// Default retention period for audit rows, in days.
pub const AUDIT_LOG_RETENTION_DAYS: u64 = libredev_config::DEFAULT_AUDIT_LOG_RETENTION_DAYS;

/// Build the audit search routes relative to `/api/v1`.
pub fn audit_router() -> Router<AppState> {
    Router::new().route("/audit/logs", axum::routing::get(api::list_route))
}

/// Merge the audit search routes into an existing API router.
pub fn mount(router: Router<AppState>) -> Router<AppState> {
    router.merge(audit_router())
}

/// Durable audit recorder with transactional export queue and post-commit
/// exporter fan-out.
#[derive(Clone)]
pub struct AuditRecorder {
    store: Arc<dyn AuditStore>,
    exporters: Arc<Vec<Arc<dyn Auditor>>>,
    outbox: Option<Arc<AuditOutbox>>,
}

impl AuditRecorder {
    /// Construct a recorder with the default JSON-lines stdout exporter.
    #[must_use]
    pub fn new(store: Arc<dyn AuditStore>) -> Self {
        Self {
            store,
            exporters: Arc::new(vec![Arc::new(StdoutAuditor::default())]),
            outbox: None,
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

    /// Attach the durable export outbox. Every subsequent transactional
    /// recording also queues its export on the same transaction, and the
    /// inline [`Self::export`] fast path defers to the dispatcher.
    #[must_use]
    pub fn with_outbox(mut self, outbox: Arc<AuditOutbox>) -> Self {
        self.outbox = Some(outbox);
        self
    }

    /// The attached export outbox, when any.
    #[must_use]
    pub fn outbox(&self) -> Option<&Arc<AuditOutbox>> {
        self.outbox.as_ref()
    }

    /// Snapshot of the registered exporters in registration order.
    #[must_use]
    pub fn exporters(&self) -> Vec<Arc<dyn Auditor>> {
        self.exporters.as_ref().clone()
    }

    /// Build the durable dispatcher for the attached outbox and exporters.
    /// Returns `None` without an outbox, so assemblies only spawn one
    /// dispatcher when durable export actually exists.
    #[must_use]
    pub fn dispatcher(&self) -> Option<AuditDispatcher> {
        self.outbox
            .as_ref()
            .map(|outbox| AuditDispatcher::new(Arc::clone(outbox), self.exporters()))
    }

    /// Return the store used by the search endpoint.
    #[must_use]
    pub fn store(&self) -> &dyn AuditStore {
        self.store.as_ref()
    }

    /// Durable standalone write.
    ///
    /// With an outbox, the audit row and its export queue entry commit on one
    /// transaction and the dispatcher delivers the export (crash-safe).
    /// Without an outbox, the write is followed by best-effort export.
    ///
    /// # Errors
    ///
    /// Returns the durable store failure. Export failures are only logged.
    pub async fn record(&self, event: &AuditEvent) -> Result<(), AuditError> {
        if let Some(outbox) = &self.outbox {
            return outbox.record_and_enqueue(event).await;
        }
        self.store.record(event).await?;
        self.export(event).await;
        Ok(())
    }

    /// Write on the caller's open transaction without exporting.
    ///
    /// The audit row commits or rolls back with the domain mutation. With an
    /// outbox attached the export is queued on the same connection, so a
    /// committed transaction guarantees eventual delivery and the caller has
    /// no post-commit export step; without one, call [`Self::export`] after a
    /// successful commit.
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
        self.store.record_tx(conn, event).await?;
        if self.outbox.is_some() {
            AuditOutbox::enqueue_tx(conn, event).await?;
        }
        Ok(())
    }

    /// Transaction-preferred recording with one bounded non-transactional
    /// fallback, returning whether the event joined the caller's transaction.
    ///
    /// Durable `SqlAuditStore` assemblies always take the atomic path: the
    /// audit row and (with an outbox) the export queue row commit or roll back
    /// with the caller's mutation. A store that genuinely cannot join a
    /// transaction and opts out of the fallback contract — anything using
    /// the trait's `NotTransactional` default — records standalone instead,
    /// so the configured audit trail still receives the event and a mutation
    /// never fails over recorder plumbing. Any other store error propagates
    /// unchanged. (`InMemoryStore` accepts `record_tx` directly and never
    /// takes this fallback path.)
    ///
    /// Callers that would run a post-commit [`Self::export_after_commit`]
    /// must skip it when this returns `Ok(false)`: the fallback path already
    /// delivered through [`Self::record`].
    ///
    /// # Errors
    ///
    /// Returns the store's SQL failure. `NotTransactional` never surfaces;
    /// it triggers the fallback instead.
    pub async fn record_tx_or_record(
        &self,
        conn: &mut PgConnection,
        event: &AuditEvent,
    ) -> Result<bool, AuditError> {
        match self.store.record_tx(conn, event).await {
            Ok(()) => {
                if self.outbox.is_some() {
                    AuditOutbox::enqueue_tx(conn, event).await?;
                }
                Ok(true)
            }
            Err(AuditError::NotTransactional) => {
                tracing::debug!(
                    "audit store cannot join the mutation transaction; recording standalone"
                );
                self.record(event).await?;
                Ok(false)
            }
            Err(error) => Err(error),
        }
    }

    /// Post-commit export that defers to the durable outbox when attached.
    ///
    /// Call sites in the transactional flow use this instead of
    /// [`Self::export`]: with an outbox the dispatcher already owns delivery
    /// (an inline export here would duplicate it), and without one this is
    /// the classic best-effort post-commit hook.
    pub async fn export_after_commit(&self, event: &AuditEvent) {
        if self.outbox.is_some() {
            return;
        }
        self.export(event).await;
    }

    /// Best-effort export of one committed event. With an outbox attached,
    /// prefer [`Self::export_after_commit`]; this direct path is for
    /// exporters-only flows and tests.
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
