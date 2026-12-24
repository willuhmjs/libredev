//! Deterministic lifecycle events to inbox rows (spec 14 pipeline, R2
//! direct-enqueue variant).
//!
//! Each [`NotifyEvent`] carries the event's params; [`record`] renders a
//! deterministic title/content pair from the kind, resolves the recipient,
//! and hands the row to [`crate::notify::store::insert_inbox_deduped`], which
//! enforces preference and pause gates. Callers treat notification as
//! best-effort: `record` logs storage failures and never fails the business
//! path it hooks.

use chrono::Utc;
use libredev_notify::{EnqueueRequest, Method, Store as NotifyStore};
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
/// Another user explicitly marked the workspace dormant.
pub const KIND_WORKSPACE_DORMANT: &str = "workspace-dormant";
/// The schedule engine reminded the owner before an autostop deadline
/// (spec 05 `time_til_autostop_notify` / `templates.autostop_warn_ms`).
pub const KIND_AUTOSTOP_REMINDER: &str = "autostop-reminder";
/// A template gained a deprecation reason; live-workspace owners are told.
pub const KIND_TEMPLATE_DEPRECATED: &str = "template-deprecated";
/// The scheduler restarted the workspace on the template's newer active
/// version (automation actor: the schedule engine, never a person).
pub const KIND_WORKSPACE_AUTO_UPGRADED: &str = "workspace-auto-upgraded";
/// The dormancy sweeper retired the workspace after inactivity. Distinct
/// from [`KIND_WORKSPACE_DORMANT`] so the copy never implies a person acted.
pub const KIND_WORKSPACE_DORMANT_AUTOMATIC: &str = "workspace-dormant-automatic";

/// A lifecycle event that earns the workspace owner an inbox row.
#[derive(Debug, Clone)]
pub enum NotifyEvent<'a> {
    /// `POST /workspaces` (or `POST /users/{user}/workspaces`) committed the
    /// workspace plus its first build. The recipient is the workspace OWNER,
    /// which is the caller on self-service creates and the target user on
    /// delegated creates.
    WorkspaceCreated {
        /// Owner and recipient.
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
    /// Another user explicitly marked a workspace dormant. The owner is the
    /// recipient; self-marks and clearing dormancy never produce this event.
    WorkspaceDormant {
        /// Dormant workspace.
        workspace_id: Uuid,
        /// Display name of the user who requested the transition.
        initiator_username: &'a str,
        /// Recomputed dormancy auto-delete time, when configured.
        deleting_at: Option<chrono::DateTime<chrono::Utc>>,
    },
    /// The schedule engine restarted a workspace on the template's newer
    /// active version (automatic-upgrade mode, `schedule` trigger). The
    /// actor is the schedule engine itself, so the copy names no person.
    AutomaticUpgrade {
        /// Upgraded workspace.
        workspace_id: Uuid,
        /// Version the new build pins.
        template_version_id: Uuid,
    },
    /// The dormancy sweeper retired a long-idle workspace. Kept distinct
    /// from [`NotifyEvent::WorkspaceDormant`] so automation never renders a
    /// user as the actor.
    DormantAutomatic {
        /// Dormant workspace.
        workspace_id: Uuid,
        /// Recomputed dormancy auto-delete time, when configured.
        deleting_at: Option<chrono::DateTime<chrono::Utc>>,
    },
}

/// Recipient and display name resolved from a live or soft-deleted
/// workspace row.
struct WorkspaceBrief {
    owner_id: Uuid,
    name: String,
    template_id: Uuid,
    organization_id: Uuid,
}

/// Enqueue `event` into the recipient's inbox. Returns the new
/// `inbox_notifications` id, or `None` when the event deduped, was queued for
/// a later dispatcher pass, or storage failed (logged, never propagated).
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
        NotifyEvent::WorkspaceDormant {
            workspace_id,
            initiator_username,
            deleting_at,
        } => {
            let workspace = workspace_brief(pool, *workspace_id)
                .await?
                .ok_or_else(libredev_common::Error::not_found)?;
            let deleting_at = deleting_at.as_ref().map(|at| at.to_rfc3339());
            let deletion_note = deleting_at.as_ref().map_or_else(String::new, |at| {
                format!(" Automatic deletion is scheduled for {at}.")
            });
            (
                KIND_WORKSPACE_DORMANT,
                workspace.owner_id,
                format!("Workspace {} marked dormant", workspace.name),
                format!(
                    "Workspace {} was marked dormant by {}.{}",
                    workspace.name, initiator_username, deletion_note
                ),
                json!({
                    "workspace_name": workspace.name,
                    "initiator_username": initiator_username,
                    "deleting_at": deleting_at,
                }),
                vec![
                    *workspace_id,
                    workspace.owner_id,
                    workspace.template_id,
                    workspace.organization_id,
                ],
            )
        }
        NotifyEvent::AutomaticUpgrade {
            workspace_id,
            template_version_id,
        } => {
            let workspace = workspace_brief(pool, *workspace_id)
                .await?
                .ok_or_else(libredev_common::Error::not_found)?;
            let version_name: Option<String> =
                sqlx::query_scalar("SELECT name FROM template_versions WHERE id = $1")
                    .bind(template_version_id)
                    .fetch_optional(pool)
                    .await
                    .map_err(|error| {
                        libredev_common::Error::from_source("load upgrade version", Box::new(error))
                    })?;
            let version_name = version_name.unwrap_or_else(|| "a new".to_owned());
            (
                KIND_WORKSPACE_AUTO_UPGRADED,
                workspace.owner_id,
                format!("Workspace {} updated to {version_name}", workspace.name),
                format!(
                    "Workspace {} was restarted on template version {version_name} by the \
                     automatic update schedule.",
                    workspace.name
                ),
                json!({
                    "workspace_name": workspace.name,
                    "template_version_name": version_name,
                    "actor": "schedule",
                }),
                vec![*workspace_id, *template_version_id],
            )
        }
        NotifyEvent::DormantAutomatic {
            workspace_id,
            deleting_at,
        } => {
            let workspace = workspace_brief(pool, *workspace_id)
                .await?
                .ok_or_else(libredev_common::Error::not_found)?;
            let deleting_at = deleting_at.as_ref().map(|at| at.to_rfc3339());
            let deletion_note = deleting_at.as_ref().map_or_else(String::new, |at| {
                format!(" Automatic deletion is scheduled for {at}.")
            });
            (
                KIND_WORKSPACE_DORMANT_AUTOMATIC,
                workspace.owner_id,
                format!("Workspace {} marked dormant", workspace.name),
                format!(
                    "Workspace {} was automatically marked dormant by LibreDev after inactivity.{deletion_note}",
                    workspace.name
                ),
                json!({
                    "workspace_name": workspace.name,
                    "actor": "schedules",
                    "deleting_at": deleting_at,
                }),
                vec![
                    *workspace_id,
                    workspace.owner_id,
                    workspace.template_id,
                    workspace.organization_id,
                ],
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
    let row = sqlx::query(
        "SELECT owner_id, name, template_id, organization_id FROM workspaces WHERE id = $1",
    )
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
        template_id: row.try_get("template_id").map_err(decode)?,
        organization_id: row.try_get("organization_id").map_err(decode)?,
    }))
}

/// Send the owner an autostop reminder for `workspace_id`'s effective
/// `deadline`, stamping the build's `notified_autostop_deadline` ledger
/// (migration 0010, spec 05 `time_til_autostop_notify`) in the SAME
/// transaction that writes the inbox row. That stamp makes the delivery
/// at-most-once per deadline value even across racing replicas, and a
/// deadline bump re-arms the reminder naturally. Preference and pause gates
/// run up front: a time-bound reminder is skipped, never queued to stale,
/// when its gate is closed. Runs inside the caller's claim transaction (the
/// schedule sweep) — `Ok(false)` is the benign no-op (already reminded for
/// this exact deadline, or delivery gated). Gate and brief reads use `pool`,
/// which MVCC lets proceed while the claim transaction holds row locks.
///
/// # Errors
///
/// Returns a storage error without stamping or writing; the caller's
/// transaction rollback keeps the ledger clean.
#[allow(clippy::too_many_arguments)]
pub async fn record_autostop_reminder(
    pool: &PgPool,
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    workspace_id: Uuid,
    deadline: chrono::DateTime<chrono::Utc>,
) -> Result<bool, libredev_common::Error> {
    let workspace = workspace_brief(pool, workspace_id)
        .await?
        .ok_or_else(libredev_common::Error::not_found)?;
    if store::direct_delivery_state(pool, workspace.owner_id, KIND_AUTOSTOP_REMINDER).await?
        != libredev_notify::DeliveryState::Allowed
    {
        return Ok(false);
    }
    let decode = |error: sqlx::Error| {
        libredev_common::Error::from_source("decode autostop build", Box::new(error))
    };
    let build = sqlx::query(
        "SELECT id, notified_autostop_deadline FROM workspace_builds \
         WHERE workspace_id = $1 ORDER BY build_number DESC LIMIT 1 FOR UPDATE",
    )
    .bind(workspace_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|error| {
        libredev_common::Error::from_source("load autostop reminder build", Box::new(error))
    })?;
    let Some(build) = build else {
        return Ok(false);
    };
    let build_id: Uuid = build.try_get("id").map_err(decode)?;
    let notified: Option<chrono::DateTime<chrono::Utc>> = build
        .try_get("notified_autostop_deadline")
        .map_err(decode)?;
    if notified == Some(deadline) {
        return Ok(false);
    }
    // Race-safe at-most-once: only the sweep that wins the ledger stamp
    // delivers. A concurrent replica that already stamped this exact deadline
    // updates zero rows and skips the inbox write.
    let stamped: Option<Uuid> = sqlx::query_scalar(
        "UPDATE workspace_builds SET notified_autostop_deadline = $2 \
         WHERE id = $1 AND notified_autostop_deadline IS DISTINCT FROM $2 \
         RETURNING id",
    )
    .bind(build_id)
    .bind(deadline)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|error| {
        libredev_common::Error::from_source("stamp autostop reminder ledger", Box::new(error))
    })?;
    if stamped.is_none() {
        return Ok(false);
    }
    let deadline_text = deadline.to_rfc3339();
    // The ledger stamp re-arms on every deadline change, so the once-per-day
    // inbox dedupe folds the deadline in: a bump within the same UTC day is a
    // genuinely new reminder, an identical replay is not.
    let dedupe_key = format!(
        "{}/{deadline_text}",
        dedupe_key(
            KIND_AUTOSTOP_REMINDER,
            workspace.owner_id,
            &[workspace_id, build_id]
        )
    );
    // The stamp landed; even a dedupe-key collision here means this exact
    // deadline was already delivered, so consuming the stamp is correct.
    store::insert_inbox_in_tx(
        tx,
        &store::DedupedInbox {
            user_id: workspace.owner_id,
            kind: KIND_AUTOSTOP_REMINDER,
            title: &format!("Workspace {} is stopping soon", workspace.name),
            content: &format!(
                "Workspace {} will automatically stop at {deadline_text} unless it is used or \
                 its deadline is extended.",
                workspace.name
            ),
            params: json!({
                "workspace_name": workspace.name,
                "deadline_at": deadline_text,
                "actor": "schedules",
            }),
            targets: vec![workspace_id, build_id],
            dedupe_key: &dedupe_key,
        },
    )
    .await
    .map(|wake| wake.is_some())
}

/// Fan a template's new deprecation out to every distinct owner of a live
/// (non-prebuild) workspace on it. Call only after the PATCH that applied a
/// non-empty reason has committed: the transition check is the caller's
/// trigger, preference and pause gates run per owner inside
/// [`store::insert_inbox_deduped`], and the once-per-UTC-day ledger keeps a
/// retried PATCH idempotent. The administrator-authored reason is a
/// template-store field and is deliberately NOT rendered into any
/// notification string. Returns the number of owners notified; individual
/// storage failures are logged and skipped, never propagated.
pub async fn record_template_deprecated(
    pool: &PgPool,
    template_id: Uuid,
    template_name: &str,
) -> usize {
    let owners = match template_live_owners(pool, template_id).await {
        Ok(owners) => owners,
        Err(error) => {
            tracing::warn!(%error, "template deprecation fan-out failed");
            return 0;
        }
    };
    let mut delivered = 0usize;
    for owner in owners {
        let dedupe_key = dedupe_key(KIND_TEMPLATE_DEPRECATED, owner, &[template_id]);
        match store::insert_inbox_deduped(
            pool,
            &store::DedupedInbox {
                user_id: owner,
                kind: KIND_TEMPLATE_DEPRECATED,
                title: &format!("Template {template_name} deprecated"),
                content: &format!(
                    "Template {template_name} was deprecated. Existing workspaces keep their \
                     pinned versions; create new workspaces from a current template."
                ),
                params: json!({ "template_name": template_name }),
                targets: vec![template_id],
                dedupe_key: &dedupe_key,
            },
        )
        .await
        {
            Ok(Some(_)) => delivered += 1,
            Ok(None) => {}
            Err(error) => {
                tracing::warn!(%error, %owner, "template deprecation notification failed");
            }
        }
    }
    delivered
}

/// Distinct owners of live, non-prebuild workspaces consuming a template.
async fn template_live_owners(
    pool: &PgPool,
    template_id: Uuid,
) -> Result<Vec<Uuid>, libredev_common::Error> {
    sqlx::query_scalar(
        "SELECT DISTINCT owner_id FROM workspaces \
         WHERE template_id = $1 AND deleted_at IS NULL AND is_prebuild = FALSE \
         ORDER BY owner_id",
    )
    .bind(template_id)
    .fetch_all(pool)
    .await
    .map_err(|error| {
        libredev_common::Error::from_source("load template workspace owners", Box::new(error))
    })
}

/// External transports configured for this deployment. Inbox is implicit and
/// is not included in the dispatch-method list, matching the Coder API.
#[must_use]
pub fn available_methods(config: &libredev_config::Deployment) -> Vec<Method> {
    let mut methods = Vec::new();
    if config.smtp.is_some() {
        methods.push(Method::Smtp);
    }
    if config.webhook.is_some() {
        methods.push(Method::Webhook);
    }
    methods
}

/// Default delivery method: SMTP when configured, then webhook, then inbox.
#[must_use]
pub fn default_method(config: &libredev_config::Deployment) -> Method {
    if config.smtp.is_some() {
        Method::Smtp
    } else if config.webhook.is_some() {
        Method::Webhook
    } else {
        Method::Inbox
    }
}

/// Enqueue an administrator-requested test notification. The HTTP handler
/// authorizes this operation; this function only performs durable enqueueing.
pub async fn enqueue_test(
    pool: &PgPool,
    config: &libredev_config::Deployment,
    user_id: Uuid,
    method: Option<Method>,
) -> Result<Vec<Uuid>, libredev_common::Error> {
    let method = method.unwrap_or_else(|| default_method(config));
    if method != Method::Inbox && !available_methods(config).contains(&method) {
        return Err(libredev_common::Error::validation(
            "The requested notification method is not configured.",
        )
        .with_validation("method", "configure SMTP or webhook delivery first"));
    }
    let methods = [method];
    let dedupe = format!("test:{user_id}:{}", Utc::now().timestamp_micros());
    enqueue(
        pool,
        user_id,
        "test-notification",
        json!({}),
        &methods,
        &dedupe,
    )
    .await
}

/// Enqueue a self-addressed custom notification. System/service accounts are
/// refused just as they are in the Coder API.
pub async fn enqueue_custom(
    pool: &PgPool,
    config: &libredev_config::Deployment,
    user_id: Uuid,
    title: &str,
    message: &str,
) -> Result<Vec<Uuid>, libredev_common::Error> {
    let title = title.trim();
    let message = message.trim();
    if title.is_empty() || message.is_empty() {
        return Err(libredev_common::Error::validation(
            "Provide a non-empty content.title and content.message.",
        )
        .with_validation("content", "title and message are required"));
    }
    if title.chars().count() > 120 || message.chars().count() > 2000 {
        return Err(
            libredev_common::Error::validation("Custom notification content is too long.")
                .with_validation(
                    "content",
                    "title must be at most 120 characters and message at most 2000",
                ),
        );
    }
    let is_system: bool = sqlx::query_scalar("SELECT is_system FROM users WHERE id = $1")
        .bind(user_id)
        .fetch_optional(pool)
        .await
        .map_err(|error| {
            libredev_common::Error::from_source("load notification recipient", Box::new(error))
        })?
        .unwrap_or(false);
    if is_system {
        return Err(libredev_common::Error::forbidden(
            "System users cannot send custom notifications.",
        ));
    }
    let method = default_method(config);
    let methods = [method];
    let dedupe = format!("custom:{user_id}:{}", Utc::now().format("%Y-%m-%dT%H:%M"));
    enqueue(
        pool,
        user_id,
        "custom-notification",
        json!({ "custom_title": title, "custom_message": message }),
        &methods,
        &dedupe,
    )
    .await
}

async fn enqueue(
    pool: &PgPool,
    user_id: Uuid,
    template: &str,
    labels: Value,
    methods: &[Method],
    dedupe: &str,
) -> Result<Vec<Uuid>, libredev_common::Error> {
    NotifyStore::new(pool.clone())
        .enqueue(&EnqueueRequest {
            labels: Some(labels),
            data: Some(json!({})),
            targets: vec![user_id],
            methods: Some(methods),
            dedupe_key: Some(dedupe),
            ..EnqueueRequest::new(user_id, template)
        })
        .await
        .map_err(|error| {
            libredev_common::Error::from_source("enqueue notification", Box::new(error))
        })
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
