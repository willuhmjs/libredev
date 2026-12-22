//! Postgres writes and counts for the R2 inbox (spec 14 inbox surface).
//!
//! [`insert_inbox_deduped`] is the single generation seam: one
//! transaction writes the ledger `notification_messages` row (carrying the
//! event params as `payload` and the once-per-UTC-day identity as
//! `dedupe_key`, which the migration-0004 `UNIQUE` index enforces across
//! concurrent replicas) and, only when that insert actually happened, the
//! delivered `inbox_notifications` row linked through `message_id`.

use serde_json::{Value, json};
use sqlx::{PgPool, Row as _};
use uuid::Uuid;

/// The ledger row's synthetic template id: R2 kinds are rendered in Rust,
/// so no `notification_templates` row exists. The column has no foreign
/// key (baseline convention, inventory 36 D8), and the ledger row is
/// written already-`sent`, so no queue consumer ever joins it to a
/// template.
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

/// Insert the ledger + inbox rows unless `dedupe_key` already exists.
/// Returns the `inbox_notifications` id when a row was written, `None`
/// when the day's duplicate was skipped.
///
/// # Errors
///
/// Returns an internal error when the transaction fails.
pub async fn insert_inbox_deduped(
    pool: &PgPool,
    row: &DedupedInbox<'_>,
) -> Result<Option<Uuid>, libredev_common::Error> {
    let mut tx = pool.begin().await.map_err(|error| {
        libredev_common::Error::from_source("begin inbox enqueue", Box::new(error))
    })?;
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
    .bind(row.dedupe_key)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|error| {
        libredev_common::Error::from_source("enqueue notification message", Box::new(error))
    })?;
    let Some(message_id) = message_id else {
        tx.commit()
            .await
            .map_err(|error| libredev_common::Error::from_source("commit", Box::new(error)))?;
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
    .fetch_one(&mut *tx)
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
        &mut tx,
        &crate::realtime::Topic::notification(row.user_id),
        &crate::realtime::wake::notification(&wake_event),
    )
    .await?;
    tx.commit().await.map_err(|error| {
        libredev_common::Error::from_source("commit inbox enqueue", Box::new(error))
    })?;
    // Post-commit local re-wake: memory transports have no LISTEN loop,
    // and pumps refetch after commit either way (see `realtime::wake`).
    crate::realtime::wake::publish_local(
        &crate::realtime::Topic::notification(row.user_id),
        &crate::realtime::wake::notification(&wake_event),
    )
    .await;
    Ok(Some(inbox_id))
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
