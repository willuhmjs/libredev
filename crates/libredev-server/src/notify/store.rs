//! Postgres writes and counts for the R2 inbox (spec 14 inbox surface).
//!
//! [`insert_inbox_deduped`] is the single generation seam: one
//! transaction writes the ledger `notification_messages` row (carrying the
//! event params as `payload` and the once-per-UTC-day identity as
//! `dedupe_key`, which the migration-0004 `UNIQUE` index enforces across
//! concurrent replicas) and, only when that insert actually happened, the
//! delivered `inbox_notifications` row linked through `message_id`.

use std::collections::BTreeMap;

use libredev_notify::{DeliveryState, EnqueueRequest, Method, NotifyError, Store as NotifyStore};
use serde_json::{Value, json};
use sqlx::{PgPool, Row as _};
use uuid::Uuid;

/// Shared notification store used for preferences, settings, and the direct
/// lifecycle inbox path. Keeping one implementation prevents the two inbox
/// writers from drifting on opt-out or pause behavior.
#[must_use]
pub fn notify_store(pool: &PgPool) -> NotifyStore {
    NotifyStore::new(pool.clone())
}

/// Convert a notification store failure into the server's error envelope.
#[must_use]
pub fn common_error(context: &str, error: NotifyError) -> libredev_common::Error {
    libredev_common::Error::from_source(context, Box::new(error))
}

/// Check the same gates as the dispatcher before the direct lifecycle writer
/// creates its already-delivered ledger and inbox rows.
pub async fn direct_delivery_state(
    pool: &PgPool,
    user_id: Uuid,
    template_name: &str,
) -> Result<DeliveryState, libredev_common::Error> {
    notify_store(pool)
        .delivery_state(user_id, template_name)
        .await
        .map_err(|error| common_error("check notification delivery preferences", error))
}

/// Parse and validate a sparse preference update shared by both route forms.
pub fn parse_preference_updates(
    updates: &BTreeMap<String, bool>,
) -> Result<BTreeMap<Uuid, bool>, libredev_common::Error> {
    updates
        .iter()
        .map(|(raw, disabled)| {
            Uuid::parse_str(raw)
                .map(|id| (id, *disabled))
                .map_err(|error| {
                    libredev_common::Error::validation("Invalid notification preferences.")
                        .with_validation(raw, format!("must be a template UUID: {error}"))
                })
        })
        .collect()
}

/// The ledger row's synthetic template id: R2 kinds are rendered in Rust and
/// written already-`sent`, so no queue consumer joins the ledger to a template.
/// Preference checks use the public `kind` name before this ledger is written.
const SYNTHETIC_TEMPLATE_ID: Uuid = Uuid::nil();

/// Why the ledger row is `sent` on arrival: the inbox write happens in the
/// same transaction, so the message has already been delivered.
const LEDGER_STATUS_REASON: &str = "R2 direct inbox enqueue; written already delivered";

/// One deterministic inbox delivery awaiting deduped insertion.
#[derive(Debug, Clone)]
pub struct DedupedInbox<'a> {
    /// Recipient (`inbox_notifications.user_id`).
    pub user_id: Uuid,
    /// Notification kind; stored as `template_name`, the spec 01 filter
    /// identifier (spec 14 "Rendering").
    pub kind: &'a str,
    /// Plain rendered title.
    pub title: &'a str,
    /// Plain rendered content (spec 01 `content`).
    pub content: &'a str,
    /// Event params; stored as the ledger row's `payload` jsonb.
    pub params: Value,
    /// Target entity ids for inbox filtering (spec 14 `targets`).
    pub targets: Vec<Uuid>,
    /// Once-per-UTC-day dedupe identity; a collision is silently skipped
    /// (spec 14 dedupe semantics).
    pub dedupe_key: &'a str,
}

/// Route a lifecycle event through its template's configured methods.
/// Inbox-only templates retain the immediate, deduplicated inbox write. A
/// template with external routes is queued for the dispatcher; when a
/// multi-method template also contains inbox, the immediate inbox write is
/// preserved and only the external rows are queued. Pause and preference
/// gates are checked again by the dispatcher for every queued row.
///
/// Returns the `inbox_notifications` id when an immediate row was written,
/// `None` when delivery was queued or the day's duplicate was skipped.
///
/// # Errors
///
/// Returns an internal error when a template lookup, enqueue, or transaction
/// fails.
pub async fn insert_inbox_deduped(
    pool: &PgPool,
    row: &DedupedInbox<'_>,
) -> Result<Option<Uuid>, libredev_common::Error> {
    if !libredev_notify::store::fleet_notifications_enabled() {
        return Ok(None);
    }
    let delivery_state = direct_delivery_state(pool, row.user_id, row.kind).await?;
    let template = notify_store(pool)
        .template_by_name(row.kind)
        .await
        .map_err(|error| common_error("load lifecycle notification template", error))?;

    if let Some(template) = template
        && template.methods.as_slice() != [Method::Inbox]
    {
        let has_inbox = template.methods.contains(&Method::Inbox);
        if delivery_state != DeliveryState::Allowed || !has_inbox {
            return enqueue_with_methods(pool, row, &template.methods)
                .await
                .map(|_| None);
        }

        // Keep the existing immediate inbox behavior for multi-method
        // templates, then add only the external routes to the durable queue.
        let inbox_id = insert_inbox_direct(pool, row).await?;
        let external: Vec<Method> = template
            .methods
            .iter()
            .copied()
            .filter(|method| *method != Method::Inbox)
            .collect();
        if !external.is_empty() {
            enqueue_with_methods(pool, row, &external).await?;
        }
        return Ok(inbox_id);
    }

    if delivery_state != DeliveryState::Allowed {
        return enqueue_deferred(pool, row).await.map(|_| None);
    }
    insert_inbox_direct(pool, row).await
}

/// Write the immediate ledger + inbox pair after the caller has checked the
/// delivery gates. Returns `None` when the dedupe key already exists.
async fn insert_inbox_direct(
    pool: &PgPool,
    row: &DedupedInbox<'_>,
) -> Result<Option<Uuid>, libredev_common::Error> {
    let mut tx = pool.begin().await.map_err(|error| {
        libredev_common::Error::from_source("begin inbox enqueue", Box::new(error))
    })?;
    let wake = write_inbox_in_tx(&mut tx, row).await?;
    tx.commit().await.map_err(|error| {
        libredev_common::Error::from_source("commit inbox enqueue", Box::new(error))
    })?;
    if let Some(wake) = wake {
        // Post-commit local re-wake: memory transports have no LISTEN loop,
        // and pumps refetch after commit either way (see `realtime::wake`).
        crate::realtime::wake::publish_local(
            &crate::realtime::Topic::notification(row.user_id),
            &crate::realtime::wake::notification(&wake),
        )
        .await;
        return Ok(Some(wake.id));
    }
    Ok(None)
}

/// Same ledger + inbox pair inside the caller's transaction, for writers
/// that must stamp their own dedupe ledger atomically with the delivery (the
/// schedule engine's autostop-reminder ledger). The in-transaction NOTIFY
/// rides the caller's commit; the caller should `publish_local` with the
/// returned wake event after committing. Returns `None` when the dedupe key
/// already exists.
///
/// # Errors
///
/// Returns an internal error when either insert or the wake publish fails.
pub async fn insert_inbox_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    row: &DedupedInbox<'_>,
) -> Result<Option<crate::realtime::stream::NotificationStreamEvent>, libredev_common::Error> {
    write_inbox_in_tx(tx, row).await
}

/// Shared body of both direct-inbox writers: dedupe-keyed ledger row, linked
/// inbox row, and the in-transaction realtime wake.
async fn write_inbox_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    row: &DedupedInbox<'_>,
) -> Result<Option<crate::realtime::stream::NotificationStreamEvent>, libredev_common::Error> {
    if !libredev_notify::store::fleet_notifications_enabled() {
        return Ok(None);
    }
    // `Store::enqueue` appends `:inbox` to its dedupe base. Use the same
    // final key for the immediate path so a deferred event cannot be delivered
    // twice when a caller retries it after resume.
    let ledger_dedupe_key = format!("{}:inbox", row.dedupe_key);
    let message_id = sqlx::query(
        "INSERT INTO notification_messages
             (notification_template_id, user_id, method, status, status_reason,
              payload, targets, attempt_count, dedupe_key, created_at, updated_at)
         VALUES ($1, $2, 'inbox', 'sent', $3, $4, $5, 0, $6, now(), now())
         ON CONFLICT (dedupe_key) DO NOTHING
         RETURNING id",
    )
    .bind(SYNTHETIC_TEMPLATE_ID)
    .bind(row.user_id)
    .bind(LEDGER_STATUS_REASON)
    .bind(&row.params)
    .bind(&row.targets)
    .bind(&ledger_dedupe_key)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|error| {
        libredev_common::Error::from_source("enqueue notification message", Box::new(error))
    })?;
    let Some(message_id) = message_id else {
        return Ok(None);
    };
    let message_id: Uuid = message_id.get("id");
    let inbox_row = sqlx::query(
        "INSERT INTO inbox_notifications
             (user_id, template_name, title, content, icon, actions, targets, message_id)
         VALUES ($1, $2, $3, $4, '', $5, $6, $7)
         RETURNING id, created_at",
    )
    .bind(row.user_id)
    .bind(row.kind)
    .bind(row.title)
    .bind(row.content)
    .bind(json!([]))
    .bind(&row.targets)
    .bind(message_id)
    .fetch_one(&mut **tx)
    .await
    .map_err(|error| libredev_common::Error::from_source("write inbox row", Box::new(error)))?;
    let inbox_id: Uuid = inbox_row.get("id");
    // Wake the owner's stream inside the commit (spec 21 section 2.1
    // rule 3): the NOTIFY rides the row's commit and the process hubs get
    // the local fanout immediately.
    let wake_event = crate::realtime::stream::NotificationStreamEvent {
        id: inbox_id,
        template_name: row.kind.to_owned(),
        title: row.title.to_owned(),
        content: row.content.to_owned(),
        read_at: None,
        archived_at: None,
        created_at: inbox_row.get("created_at"),
    };
    crate::realtime::wake::publish_in_tx(
        tx,
        &crate::realtime::Topic::notification(row.user_id),
        &crate::realtime::wake::notification(&wake_event),
    )
    .await?;
    Ok(Some(wake_event))
}

/// Queue a lifecycle event when its immediate delivery gate is closed. The
/// dispatcher will recheck the gates at delivery time: paused rows remain
/// pending, while opted-out rows are inhibited without an inbox insert.
async fn enqueue_deferred(
    pool: &PgPool,
    row: &DedupedInbox<'_>,
) -> Result<Vec<Uuid>, libredev_common::Error> {
    enqueue_with_methods(pool, row, &[Method::Inbox]).await
}

/// Enqueue the rendered lifecycle payload for an explicit method set. The
/// dispatcher remains responsible for pause and per-user preference gates.
async fn enqueue_with_methods(
    pool: &PgPool,
    row: &DedupedInbox<'_>,
    methods: &[Method],
) -> Result<Vec<Uuid>, libredev_common::Error> {
    let mut labels = row.params.as_object().cloned().unwrap_or_default();
    labels.insert("title".to_owned(), Value::String(row.title.to_owned()));
    labels.insert("body".to_owned(), Value::String(row.content.to_owned()));
    NotifyStore::new(pool.clone())
        .enqueue(&EnqueueRequest {
            labels: Some(Value::Object(labels)),
            data: Some(row.params.clone()),
            targets: row.targets.clone(),
            methods: Some(methods),
            dedupe_key: Some(row.dedupe_key),
            ..EnqueueRequest::new(row.user_id, row.kind)
        })
        .await
        .map_err(|error| common_error("enqueue deferred notification", error))
}

/// Unread inbox rows for `user_id`, matching the list semantics in
/// [`crate::backfill::notifications::list_inbox`] (archived and soft-deleted
/// rows excluded). Backed by the partial unread index from migration 0002.
///
/// # Errors
///
/// Returns an internal error when the statement fails.
pub async fn count_unread(pool: &PgPool, user_id: Uuid) -> Result<i64, libredev_common::Error> {
    sqlx::query_scalar(
        "SELECT count(*) FROM inbox_notifications
          WHERE user_id = $1 AND read_at IS NULL
            AND deleted_at IS NULL AND archived_at IS NULL",
    )
    .bind(user_id)
    .fetch_one(pool)
    .await
    .map_err(|error| libredev_common::Error::from_source("count unread inbox", Box::new(error)))
}
