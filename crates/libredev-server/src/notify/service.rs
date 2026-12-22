//! Deterministic lifecycle events to inbox rows (spec 14 pipeline, R2
//! direct-enqueue variant).
//!
//! Each [`NotifyEvent`] carries the event's params; [`record`] renders a
//! plain title/content pair (template-free for R2, deterministic from the
//! kind), resolves the recipient, and hands the row to
//! [`crate::notify::store::insert_inbox_deduped`]. Callers treat
//! notification as best-effort: `record` logs storage failures and never
//! fails the business path it hooks.

use chrono::Utc;
use serde_json::{Value, json};
use sqlx::PgPool;
use sqlx::Row as _;
use uuid::Uuid;

use crate::notify::store;

/// Workspace first created (spec 14 "Workspace Created").
pub const KIND_WORKSPACE_CREATED: &str = "workspace-created";
/// A terminal build failed (spec 14 "Workspace Autobuild/Manual Build
/// Failed"; R2 keeps one kind and carries the trigger in `reason`).
pub const KIND_WORKSPACE_BUILD_FAILED: &str = "workspace-build-failed";
/// The workspace was deleted (spec 14 "Workspace Deleted").
pub const KIND_WORKSPACE_DELETED: &str = "workspace-deleted";

/// A lifecycle event that earns the workspace owner an inbox row.
#[derive(Debug, Clone)]
pub enum NotifyEvent<'a> {
    /// `POST /workspaces` committed the workspace plus its first build.
    /// The creator is the recipient directly (the create path always
    /// owners the workspace to the caller).
    WorkspaceCreated {
        /// Creator and recipient.
        user_id: Uuid,
        /// Created workspace.
        workspace_id: Uuid,
        /// Name at creation time.
        workspace_name: &'a str,
        /// Template the workspace was created from.
        template_name: &'a str,
    },
    /// A terminalized build job projected with an error
    /// ([`crate::builds::project::BuildProjector::project_job`] failure
    /// branch). Recipient and detail fields are resolved from the durable
    /// rows, so the projector hook stays a one-liner.
    BuildFailed {
        /// Workspace the build belongs to.
        workspace_id: Uuid,
        /// The failed build.
        build_id: Uuid,
    },
    /// A successful `delete` build projected
    /// ([`crate::builds::project::BuildProjector::project_job`] delete
    /// transition), covering manual, orphan, dormancy, and autodelete
    /// deletions alike.
    WorkspaceDeleted {
        /// Deleted workspace.
        workspace_id: Uuid,
    },
}

/// Recipient and display name resolved from a live or soft-deleted
/// workspace row.
struct WorkspaceBrief {
    owner_id: Uuid,
    name: String,
}

/// Enqueue `event` into the recipient's inbox. Returns the new
/// `inbox_notifications` id, or `None` when the event deduped against the
/// recipient's same-day row or storage failed (logged, never propagated).
pub async fn record(pool: &PgPool, event: NotifyEvent<'_>) -> Option<Uuid> {
    match record_inner(pool, &event).await {
        Ok(id) => id,
        Err(error) => {
            tracing::warn!(%error, "notification enqueue failed");
            None
        }
    }
}

async fn record_inner(
    pool: &PgPool,
    event: &NotifyEvent<'_>,
) -> Result<Option<Uuid>, libredev_common::Error> {
    let (kind, user_id, title, content, params, targets): (
        &str,
        Uuid,
        String,
        String,
        Value,
        Vec<Uuid>,
    ) = match event {
        NotifyEvent::WorkspaceCreated {
            user_id,
            workspace_id,
            workspace_name,
            template_name,
        } => (
            KIND_WORKSPACE_CREATED,
            *user_id,
            format!("Workspace {workspace_name} created"),
            format!("Workspace {workspace_name} was created from template {template_name}."),
            json!({
                "workspace_name": *workspace_name,
                "template_name": *template_name,
            }),
            vec![*workspace_id],
        ),
        NotifyEvent::BuildFailed {
            workspace_id,
            build_id,
        } => {
            let workspace = workspace_brief(pool, *workspace_id)
                .await?
                .ok_or_else(libredev_common::Error::not_found)?;
            let build = sqlx::query(
                "SELECT build_number, transition::text AS transition,
                        reason::text AS reason
                   FROM workspace_builds WHERE id = $1",
            )
            .bind(build_id)
            .fetch_optional(pool)
            .await
            .map_err(|error| {
                libredev_common::Error::from_source("load failed build", Box::new(error))
            })?
            .ok_or_else(libredev_common::Error::not_found)?;
            let decode = |error: sqlx::Error| {
                libredev_common::Error::from_source("decode failed build", Box::new(error))
            };
            let build_number: i32 = build.try_get("build_number").map_err(decode)?;
            let transition: String = build.try_get("transition").map_err(decode)?;
            let reason: String = build.try_get("reason").map_err(decode)?;
            (
                KIND_WORKSPACE_BUILD_FAILED,
                workspace.owner_id,
                format!("Workspace {} build #{build_number} failed", workspace.name),
                format!(
                    "Build #{build_number} ({transition} transition, reason {reason}) for \
                     workspace {} failed.",
                    workspace.name
                ),
                json!({
                    "workspace_name": workspace.name,
                    "build_number": build_number,
                    "transition": transition,
                    "reason": reason,
                }),
                vec![*workspace_id, *build_id],
            )
        }
        NotifyEvent::WorkspaceDeleted { workspace_id } => {
            // Resolved after the delete projection committed, so the row
            // exists but is already soft-deleted: no deleted_at filter.
            let workspace = workspace_brief(pool, *workspace_id)
                .await?
                .ok_or_else(libredev_common::Error::not_found)?;
            (
                KIND_WORKSPACE_DELETED,
                workspace.owner_id,
                format!("Workspace {} deleted", workspace.name),
                format!("Workspace {} was deleted.", workspace.name),
                json!({ "workspace_name": workspace.name }),
                vec![*workspace_id],
            )
        }
    };
    let dedupe_key = dedupe_key(kind, user_id, &targets);
    store::insert_inbox_deduped(
        pool,
        &store::DedupedInbox {
            user_id,
            kind,
            title: &title,
            content: &content,
            params,
            targets,
            dedupe_key: &dedupe_key,
        },
    )
    .await
}

/// Recipient and display name for a workspace event. The delete projection
/// soft-deletes the workspace in the same transaction that triggers this
/// lookup's caller, so deleted rows are intentionally readable here.
async fn workspace_brief(
    pool: &PgPool,
    workspace_id: Uuid,
) -> Result<Option<WorkspaceBrief>, libredev_common::Error> {
    let decode = |error: sqlx::Error| {
        libredev_common::Error::from_source("decode workspace brief", Box::new(error))
    };
    let row = sqlx::query("SELECT owner_id, name FROM workspaces WHERE id = $1")
        .bind(workspace_id)
        .fetch_optional(pool)
        .await
        .map_err(|error| {
            libredev_common::Error::from_source("load workspace for notification", Box::new(error))
        })?;
    let Some(row) = row else { return Ok(None) };
    Ok(Some(WorkspaceBrief {
        owner_id: row.try_get("owner_id").map_err(decode)?,
        name: row.try_get("name").map_err(decode)?,
    }))
}

/// Once-per-UTC-day identity for one recipient and event, mirroring the
/// spec 14 dedupe-hash inputs (kind, user, normalized targets, method,
/// UTC date). The unique `notification_messages.dedupe_key` index makes
/// the check race-safe across replicas.
fn dedupe_key(kind: &str, user_id: Uuid, targets: &[Uuid]) -> String {
    let mut normalized: Vec<Uuid> = targets.to_vec();
    normalized.sort_unstable();
    normalized.dedup();
    let targets = normalized
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",");
    let day = Utc::now().format("%Y-%m-%d");
    format!("{kind}:{user_id}:{targets}:inbox:{day}")
}
