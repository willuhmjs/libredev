//! Postgres store for the notification outbox (spec 14 "Bus + queue").
//!
//! `notification_messages` is the durable queue: enqueue inserts one row per
//! method, the dispatcher leases due rows with `FOR UPDATE SKIP LOCKED`, and
//! attempt outcomes move rows through the canonical status vocabulary
//! (`pending`, `leased`, `sent`, `temporary_failure`, `permanent_failure`,
//! `inhibited`; spec 16). Column shape per spec 01 via migration 0007
//! (`notification_template_id`, `attempt_count`, `next_retry_at`).

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};

use chrono::{DateTime, TimeDelta, Utc};
use serde::{Serialize, Serializer, ser::SerializeStruct};
use serde_json::{Value, json};
use sqlx::{PgConnection, PgPool, Row};
use uuid::Uuid;

use crate::Method;
use crate::error::NotifyError;

/// Key used for the deployment's boolean notifier pause flag.
pub const NOTIFIER_PAUSED_SETTING: &str = "notifier_paused";
/// Coder-compatible JSON settings key. The store maintains this alongside the
/// boolean key so existing installations and API clients see the same state.
pub const NOTIFICATIONS_SETTINGS_SETTING: &str = "notifications_settings";

/// Process-local default for stores which have not been given an explicit
/// policy. Server boot adopts the resolved deployment config; tests and
/// embedders can instead use [`Store::with_fleet_notifications_enabled`].
static PROCESS_FLEET_NOTIFICATIONS_ENABLED: AtomicBool = AtomicBool::new(true);

/// Adopt the fleet-notifications experiment for subsequently used stores and
/// for the process default used by existing stores. This is process-local,
/// like the server configuration itself; each replica adopts its own config.
pub fn configure_fleet_notifications(enabled: bool) {
    PROCESS_FLEET_NOTIFICATIONS_ENABLED.store(enabled, Ordering::Relaxed);
}

/// Whether the process default currently permits fleet notifications.
#[must_use]
pub fn fleet_notifications_enabled() -> bool {
    PROCESS_FLEET_NOTIFICATIONS_ENABLED.load(Ordering::Relaxed)
}

/// One explicit per-user template preference. `id` is the template id, matching
/// the Coder wire shape; `notification_template_id` is retained for libredev's
/// existing DTO and makes the relationship explicit to Rust callers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NotificationPreference {
    /// Notification template id.
    pub id: Uuid,
    /// Notification template id (the libredev DTO spelling).
    pub notification_template_id: Uuid,
    /// Whether this template is disabled for the recipient.
    pub disabled: bool,
    /// Last preference update, or creation time for an older row.
    pub updated_at: DateTime<Utc>,
}

/// Template metadata needed by preference controls.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotificationTemplate {
    /// Template id used in preference maps.
    pub id: Uuid,
    /// Stable public template name.
    pub name: String,
    /// Display group.
    pub group_name: String,
    /// Default state when no explicit preference exists.
    pub enabled_by_default: bool,
    /// Delivery methods advertised by the template.
    pub methods: Vec<String>,
}

impl Serialize for NotificationTemplate {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut state = serializer.serialize_struct("NotificationTemplate", 6)?;
        state.serialize_field("id", &self.id)?;
        state.serialize_field("name", &self.name)?;
        state.serialize_field("group_name", &self.group_name)?;
        state.serialize_field("enabled_by_default", &self.enabled_by_default)?;
        state.serialize_field("methods", &self.methods)?;
        state.serialize_field("method", self.methods.first().map_or("", String::as_str))?;
        state.end()
    }
}

impl NotificationTemplate {
    /// Project the internal template row into its public metadata shape.
    #[must_use]
    pub fn from_template(template: &Template) -> Self {
        let methods: Vec<String> = template
            .methods
            .iter()
            .map(|method| method.as_str().to_owned())
            .collect();
        Self {
            id: template.id,
            name: template.name.clone(),
            group_name: template.group_name.clone(),
            enabled_by_default: template.enabled_by_default,
            methods,
        }
    }
}

/// The result of checking both global and per-user delivery gates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeliveryState {
    /// The inbox row may be inserted.
    Allowed,
    /// The deployment pause prevents insertion; queued work can remain pending.
    Paused,
    /// The recipient opted out of this template.
    Disabled,
}

/// Outcome of a checked direct inbox write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InboxInsertOutcome {
    /// An inbox row was inserted.
    Inserted(Uuid),
    /// The deployment pause prevented insertion.
    Paused,
    /// The recipient preference prevented insertion.
    Disabled,
}

/// Runtime table access for the notification pipeline. Cheap to clone.
#[derive(Debug, Clone)]
pub struct Store {
    pool: PgPool,
    /// `None` follows the process default so config adoption also reaches
    /// stores constructed before a reload. `Some` is an explicit test or
    /// embedding policy and is never changed by process configuration.
    fleet_notifications_enabled: Option<bool>,
}

impl Store {
    /// Wraps an already-migrated pool (migrations 0001..=0007 must be
    /// applied; see `libredev_db::migrate`).
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self {
            pool,
            fleet_notifications_enabled: None,
        }
    }

    /// Pin this store to an explicit fleet-notifications policy. This is
    /// useful for isolated consumers and tests; the default follows the
    /// process policy adopted from `ServerConfig`.
    #[must_use]
    pub fn with_fleet_notifications_enabled(mut self, enabled: bool) -> Self {
        self.fleet_notifications_enabled = Some(enabled);
        self
    }

    /// Effective notification policy for this store.
    #[must_use]
    pub fn fleet_notifications_enabled(&self) -> bool {
        self.fleet_notifications_enabled
            .unwrap_or_else(|| fleet_notifications_enabled())
    }

    /// The underlying pool.
    #[must_use]
    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    /// Read the deployment-wide pause flag. Missing settings mean resumed;
    /// malformed settings are an error rather than an accidental allow.
    ///
    /// # Errors
    ///
    /// Returns a store error when the settings rows cannot be read or decoded.
    pub async fn notifier_paused(&self) -> Result<bool, NotifyError> {
        read_notifier_paused(&self.pool).await
    }

    /// Persist the deployment-wide pause flag.
    ///
    /// # Errors
    ///
    /// Returns a store error when either settings representation cannot be
    /// written transactionally.
    pub async fn set_notifier_paused(&self, paused: bool) -> Result<(), NotifyError> {
        let mut tx = self.pool.begin().await?;
        let value = if paused { "true" } else { "false" };
        for key in [NOTIFIER_PAUSED_SETTING, NOTIFICATIONS_SETTINGS_SETTING] {
            let value = if key == NOTIFICATIONS_SETTINGS_SETTING {
                if paused {
                    r#"{"notifier_paused":true}"#
                } else {
                    r#"{"notifier_paused":false}"#
                }
            } else {
                value
            };
            sqlx::query(
                "INSERT INTO settings (key, value, updated_at) VALUES ($1, $2, now())
                 ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()",
            )
            .bind(key)
            .bind(value)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// Return only explicit preferences for `user_id`, ordered by template
    /// name. Templates with no row continue to use `enabled_by_default`.
    ///
    /// # Errors
    ///
    /// Returns a store error when the preference rows cannot be loaded.
    pub async fn preferences(
        &self,
        user_id: Uuid,
    ) -> Result<Vec<NotificationPreference>, NotifyError> {
        let rows = sqlx::query(
            "SELECT t.id, t.id AS notification_template_id, p.disabled,
                    COALESCE(p.updated_at, p.created_at) AS updated_at
               FROM notification_preferences p
               JOIN notification_templates t ON t.id = p.template_id
              WHERE p.user_id = $1 AND p.deleted_at IS NULL AND t.deleted_at IS NULL
              ORDER BY t.name, t.id",
        )
        .bind(user_id)
        .fetch_all(&self.pool)
        .await?;
        rows.iter()
            .map(|row| {
                let id: Uuid = row.get("id");
                Ok(NotificationPreference {
                    id,
                    notification_template_id: row.get("notification_template_id"),
                    disabled: row.get("disabled"),
                    updated_at: row.get("updated_at"),
                })
            })
            .collect()
    }

    /// Apply a sparse map of template ids to disabled states and return all
    /// explicit preferences after the transaction commits.
    ///
    /// # Errors
    ///
    /// Returns [`NotifyError::NotFound`] for an unknown template and a store
    /// error when validation or the upsert transaction fails.
    pub async fn update_preferences(
        &self,
        user_id: Uuid,
        updates: &BTreeMap<Uuid, bool>,
    ) -> Result<Vec<NotificationPreference>, NotifyError> {
        let mut tx = self.pool.begin().await?;
        if !updates.is_empty() {
            let ids: Vec<Uuid> = updates.keys().copied().collect();
            let found: Vec<Uuid> = sqlx::query_scalar(
                "SELECT id FROM notification_templates
                  WHERE deleted_at IS NULL AND id = ANY($1)",
            )
            .bind(&ids)
            .fetch_all(&mut *tx)
            .await?;
            if let Some(missing) = ids.iter().find(|id| !found.contains(id)) {
                return Err(NotifyError::not_found(
                    "notification template",
                    missing.to_string(),
                ));
            }
            for (template_id, disabled) in updates {
                sqlx::query(
                    "INSERT INTO notification_preferences
                         (user_id, template_id, method, level, disabled, created_at, updated_at, deleted_at)
                     VALUES ($1, $2, 'any', 'all', $3, now(), now(), NULL)
                     ON CONFLICT (user_id, template_id)
                        WHERE template_id IS NOT NULL AND deleted_at IS NULL
                     DO UPDATE SET disabled = EXCLUDED.disabled,
                                   method = 'any', level = 'all',
                                   updated_at = now(), deleted_at = NULL",
                )
                .bind(user_id)
                .bind(template_id)
                .bind(*disabled)
                .execute(&mut *tx)
                .await?;
            }
        }
        tx.commit().await?;
        self.preferences(user_id).await
    }

    /// List live notification templates for preference controls.
    ///
    /// # Errors
    ///
    /// Returns a store error when template rows or method names are invalid.
    pub async fn templates(&self) -> Result<Vec<NotificationTemplate>, NotifyError> {
        let rows = sqlx::query(
            "SELECT id, name, title_template, body_template, group_name, methods,
                    enabled_by_default
               FROM notification_templates
              WHERE deleted_at IS NULL
              ORDER BY group_name, name, id",
        )
        .fetch_all(&self.pool)
        .await?;
        rows.iter()
            .map(|row| {
                template_from_row(row)
                    .map(|template| NotificationTemplate::from_template(&template))
            })
            .collect()
    }

    /// Check the global pause and the recipient's effective template preference.
    /// Unknown template names retain the legacy allow behavior; known templates
    /// use an explicit row when present and their default otherwise.
    ///
    /// # Errors
    ///
    /// Returns a store error when either gate cannot be read safely.
    pub async fn delivery_state(
        &self,
        user_id: Uuid,
        template_name: &str,
    ) -> Result<DeliveryState, NotifyError> {
        if !self.fleet_notifications_enabled() {
            // The experiment gate is a deployment-wide no-op, distinct from
            // a recipient preference. Existing pause semantics remain intact.
            return Ok(DeliveryState::Paused);
        }
        if read_notifier_paused(&self.pool).await? {
            return Ok(DeliveryState::Paused);
        }
        let row = sqlx::query(
            "SELECT t.enabled_by_default, p.disabled
               FROM notification_templates t
               LEFT JOIN notification_preferences p
                 ON p.template_id = t.id AND p.user_id = $2 AND p.deleted_at IS NULL
              WHERE t.name = $1 AND t.deleted_at IS NULL",
        )
        .bind(template_name)
        .bind(user_id)
        .fetch_optional(&self.pool)
        .await?;
        let Some(row) = row else {
            return Ok(DeliveryState::Allowed);
        };
        let enabled_by_default: bool = row.get("enabled_by_default");
        let disabled: Option<bool> = row.get("disabled");
        if disabled.unwrap_or(!enabled_by_default) {
            Ok(DeliveryState::Disabled)
        } else {
            Ok(DeliveryState::Allowed)
        }
    }

    /// Inserts or replaces a `notification_templates` row keyed by its unique
    /// `name` (the public identifier for preferences and inbox filtering,
    /// spec 14 "Rendering").
    /// # Errors
    ///
    /// Returns [`NotifyError::Sqlx`] when the database rejects the statement.
    pub async fn put_template(&self, template: &NewTemplate<'_>) -> Result<Template, NotifyError> {
        let methods: Vec<String> = template
            .methods
            .iter()
            .map(|method| (*method).as_str().to_owned())
            .collect();
        let row = sqlx::query(
            "INSERT INTO notification_templates
                 (name, title_template, body_template, group_name, methods, enabled_by_default)
             VALUES ($1, $2, $3, $4, $5, $6)
             ON CONFLICT (name) WHERE deleted_at IS NULL DO UPDATE
               SET title_template = excluded.title_template,
                   body_template = excluded.body_template,
                   group_name = excluded.group_name,
                   methods = excluded.methods,
                   enabled_by_default = excluded.enabled_by_default
             RETURNING id, name, title_template, body_template, group_name, methods,
                       enabled_by_default",
        )
        .bind(template.name)
        .bind(template.title_template)
        .bind(template.body_template)
        .bind(template.group_name)
        .bind(&methods)
        .bind(template.enabled_by_default)
        .fetch_one(&self.pool)
        .await?;
        template_from_row(&row)
    }

    /// Replace a template's routing set with one method. The row is locked
    /// while it is read and changed, so concurrent administrators cannot
    /// overwrite one another's decision. A request for the already-selected
    /// singleton method is a no-change result and performs no write.
    ///
    /// Use [`Store::update_template_method_tx`] from an audited handler when
    /// the template mutation and its audit record must share a transaction.
    ///
    /// # Errors
    ///
    /// Returns [`NotifyError::NotFound`] for an unknown or deleted template,
    /// [`NotifyError::Invalid`] for malformed stored methods, or a store error.
    pub async fn update_template_method(
        &self,
        template_id: Uuid,
        method: Method,
    ) -> Result<TemplateMethodUpdate, NotifyError> {
        let mut tx = self.pool.begin().await?;
        let update = self
            .update_template_method_tx(&mut tx, template_id, method)
            .await?;
        tx.commit().await?;
        Ok(update)
    }

    /// Transactional form of [`Store::update_template_method`]. The caller
    /// owns the transaction and can record an audit event before committing.
    ///
    /// # Errors
    ///
    /// Returns [`NotifyError::NotFound`] for an unknown or deleted template,
    /// [`NotifyError::Invalid`] for malformed stored methods, or a store error.
    pub async fn update_template_method_tx(
        &self,
        conn: &mut PgConnection,
        template_id: Uuid,
        method: Method,
    ) -> Result<TemplateMethodUpdate, NotifyError> {
        let row = sqlx::query(
            "SELECT id, name, title_template, body_template, group_name, methods,
                    enabled_by_default
               FROM notification_templates
              WHERE id = $1 AND deleted_at IS NULL
              FOR UPDATE",
        )
        .bind(template_id)
        .fetch_optional(&mut *conn)
        .await?
        .ok_or_else(|| NotifyError::not_found("notification template", template_id.to_string()))?;
        let before = template_from_row(&row)?;
        if before.methods.as_slice() == [method] {
            return Ok(TemplateMethodUpdate {
                before: before.clone(),
                after: before,
                changed: false,
            });
        }

        let methods = vec![method.as_str().to_owned()];
        let row = sqlx::query(
            "UPDATE notification_templates
                SET methods = $2, updated_at = now()
              WHERE id = $1 AND deleted_at IS NULL
              RETURNING id, name, title_template, body_template, group_name, methods,
                        enabled_by_default",
        )
        .bind(template_id)
        .bind(&methods)
        .fetch_one(&mut *conn)
        .await?;
        let after = template_from_row(&row)?;
        Ok(TemplateMethodUpdate {
            before,
            after,
            changed: true,
        })
    }

    /// Loads a live template by name.
    /// # Errors
    ///
    /// Returns [`NotifyError::Sqlx`] when the lookup statement fails.
    pub async fn template_by_name(&self, name: &str) -> Result<Option<Template>, NotifyError> {
        let row = sqlx::query(
            "SELECT id, name, title_template, body_template, group_name, methods,
                    enabled_by_default
               FROM notification_templates
              WHERE name = $1 AND deleted_at IS NULL",
        )
        .bind(name)
        .fetch_optional(&self.pool)
        .await?;
        row.as_ref().map(template_from_row).transpose()
    }

    /// Turns an event into queued rows: renders `title_template` and
    /// `body_template` against the payload with minijinja at enqueue time
    /// (spec 14 "rendered-at-enqueue context (v1)") and inserts one
    /// `notification_messages` row per method (spec 14 pipeline step 4).
    ///
    /// The method set defaults to the template's `methods`; an explicit
    /// request must be a subset of it. `not_before` gates first delivery via
    /// `next_retry_at`. When `dedupe_key` is set it is suffixed with the
    /// method and a colliding insert is silently skipped (spec 14 dedupe
    /// semantics; callers fold the UTC date into the key per spec 01).
    ///
    /// Returns the inserted `notification_messages` ids in method order.
    /// # Errors
    ///
    /// Returns [`NotifyError::NotFound`] for a missing template or user,
    /// [`NotifyError::Invalid`] for a method outside the canonical set,
    /// [`NotifyError::Render`] when a template fails to render, and
    /// [`NotifyError::Sqlx`] when the transaction fails.
    pub async fn enqueue(&self, req: &EnqueueRequest<'_>) -> Result<Vec<Uuid>, NotifyError> {
        if !self.fleet_notifications_enabled() {
            // A disabled experiment is an honest no-op: do not render,
            // validate recipient state, or leave an undeliverable queue row.
            return Ok(Vec::new());
        }
        let mut tx = self.pool.begin().await?;
        let template_row = sqlx::query(
            "SELECT id, name, title_template, body_template, group_name, methods,
                    enabled_by_default
               FROM notification_templates
              WHERE name = $1 AND deleted_at IS NULL",
        )
        .bind(req.template_name)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| NotifyError::not_found("notification template", req.template_name))?;
        let template = template_from_row(&template_row)?;

        let methods = resolve_methods(&template.methods, req.methods)?;

        let user = sqlx::query(
            "SELECT username, email, name FROM users WHERE id = $1 AND deleted_at IS NULL",
        )
        .bind(req.user_id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| NotifyError::not_found("user", req.user_id.to_string()))?;

        let payload = json!({
            "notification": { "id": template.id.to_string(), "name": template.name },
            "user": {
                "username": user.try_get::<String, _>("username")?,
                "email": user.try_get::<String, _>("email")?,
                "name": user.try_get::<String, _>("name")?,
            },
            "labels": non_null(req.labels.clone().unwrap_or(Value::Null)),
            "data": non_null(req.data.clone().unwrap_or(Value::Null)),
            "actions": match &req.actions {
                Some(Value::Null) | None => Value::Array(Vec::new()),
                Some(actions) => actions.clone(),
            },
        });
        let title = render(&template.title_template, &payload)?;
        let body = render(&template.body_template, &payload)?;
        let mut payload = payload;
        payload["title"] = Value::String(title);
        payload["body"] = Value::String(body);

        let mut inserted = Vec::with_capacity(methods.len());
        for method in methods {
            let dedupe_key = req
                .dedupe_key
                .map(|key| format!("{key}:{}", method.as_str()));
            let ids = sqlx::query(
                "INSERT INTO notification_messages
                     (notification_template_id, user_id, method, status, payload, targets,
                      attempt_count, next_retry_at, dedupe_key, created_at, updated_at)
                 VALUES ($1, $2, $3, 'pending', $4, $5, 0, $6, $7, now(), now())
                 ON CONFLICT (dedupe_key) DO NOTHING
                 RETURNING id",
            )
            .bind(template.id)
            .bind(req.user_id)
            .bind(method.as_str())
            .bind(&payload)
            .bind(&req.targets)
            .bind(req.not_before)
            .bind(&dedupe_key)
            .fetch_all(&mut *tx)
            .await?;
            inserted.extend(ids.iter().map(|row| row.get::<Uuid, _>("id")));
        }
        tx.commit().await?;
        Ok(inserted)
    }

    /// Leases the next dispatchable rows (spec 14 queue query): pending or
    /// temporary-failed rows whose `next_retry_at` gate has elapsed, plus
    /// rows whose lease expired, capped at `max_attempts`, locked with
    /// `FOR UPDATE SKIP LOCKED` so concurrent dispatchers never collide.
    /// # Errors
    ///
    /// Returns [`NotifyError::Sqlx`] when the claim statement fails and
    /// [`NotifyError::Invalid`] for a stored method outside the canonical set.
    pub async fn claim_due(
        &self,
        lease: TimeDelta,
        max_attempts: i16,
        limit: i64,
    ) -> Result<Vec<Delivered>, NotifyError> {
        if !self.fleet_notifications_enabled() {
            return Ok(Vec::new());
        }
        let rows = sqlx::query(
            "UPDATE notification_messages m
                SET status = 'leased', leased_until = now() + $1, updated_at = now()
               FROM (
                     SELECT id
                       FROM notification_messages
                      WHERE attempt_count < $2
                        AND (   (status IN ('pending', 'temporary_failure')
                                 AND (next_retry_at IS NULL OR next_retry_at <= now()))
                             OR (status = 'leased' AND leased_until < now()))
                      ORDER BY created_at, id
                      LIMIT $3
                        FOR UPDATE SKIP LOCKED
                    ) due
              WHERE m.id = due.id
             RETURNING m.id, m.user_id, m.method, m.targets, m.payload",
        )
        .bind(lease)
        .bind(max_attempts)
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(delivered_from_row).collect()
    }

    /// Marks a leased row sent. Attempt bookkeeping is success-neutral:
    /// `attempt_count` is only ever incremented by [`Store::record_failure`]
    /// (spec 14 manager state sync).
    /// # Errors
    ///
    /// Returns [`NotifyError::NotFound`] when no row carries `id` and
    /// [`NotifyError::Sqlx`] when the statement fails.
    pub async fn mark_sent(&self, id: Uuid) -> Result<(), NotifyError> {
        let result = sqlx::query(
            "UPDATE notification_messages
                SET status = 'sent', status_reason = '', leased_until = NULL,
                    next_retry_at = NULL, updated_at = now()
              WHERE id = $1",
        )
        .bind(id)
        .execute(&self.pool)
        .await?;
        if result.rows_affected() == 0 {
            return Err(NotifyError::not_found(
                "notification message",
                id.to_string(),
            ));
        }
        Ok(())
    }

    /// Release a paused delivery without consuming an attempt. The row becomes
    /// claimable again when the deployment resumes.
    ///
    /// # Errors
    ///
    /// Returns a store error when the lease cannot be released.
    pub async fn release_deferred(&self, id: Uuid) -> Result<(), NotifyError> {
        sqlx::query(
            "UPDATE notification_messages
                SET status = 'pending', leased_until = NULL, updated_at = now()
              WHERE id = $1 AND status = 'leased'",
        )
        .bind(id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Mark a message inhibited because its recipient opted out after enqueue.
    ///
    /// # Errors
    ///
    /// Returns a store error when the status cannot be updated.
    pub async fn mark_inhibited(&self, id: Uuid, reason: &str) -> Result<(), NotifyError> {
        sqlx::query(
            "UPDATE notification_messages
                SET status = 'inhibited', status_reason = $2, leased_until = NULL,
                    next_retry_at = NULL, updated_at = now()
              WHERE id = $1",
        )
        .bind(id)
        .bind(reason)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Records one failed delivery attempt: increments `attempt_count`,
    /// stores `reason` in `status_reason`, and either reschedules with the
    /// spec 14 bounded backoff (`retry_interval * 2^min(attempt_count, 4)`
    /// into `next_retry_at`) or marks the row `permanent_failure` once the
    /// cap is reached or the failure is non-retryable.
    /// # Errors
    ///
    /// Returns [`NotifyError::NotFound`] when no row carries `id`,
    /// [`NotifyError::Invalid`] for an unexpected resulting status, and
    /// [`NotifyError::Sqlx`] when the statement fails.
    pub async fn record_failure(
        &self,
        id: Uuid,
        reason: &str,
        retryable: bool,
        max_attempts: i16,
        retry_interval: TimeDelta,
    ) -> Result<AttemptOutcome, NotifyError> {
        let row = sqlx::query(
            "UPDATE notification_messages
                SET attempt_count = attempt_count + 1,
                    status = CASE
                               WHEN $2 AND attempt_count + 1 < $3 THEN 'temporary_failure'
                               ELSE 'permanent_failure'
                             END,
                    status_reason = $4,
                    next_retry_at = CASE
                               WHEN $2 AND attempt_count + 1 < $3
                               THEN now() + $5 * power(2, LEAST(attempt_count, 4))::double precision
                               ELSE NULL
                             END,
                    leased_until = NULL,
                    updated_at = now()
              WHERE id = $1
             RETURNING status, attempt_count, next_retry_at",
        )
        .bind(id)
        .bind(retryable)
        .bind(max_attempts)
        .bind(reason)
        .bind(retry_interval)
        .fetch_optional(&self.pool)
        .await?
        .ok_or_else(|| NotifyError::not_found("notification message", id.to_string()))?;

        let attempt: i16 = row.get("attempt_count");
        let status: String = row.get("status");
        match status.as_str() {
            "temporary_failure" => Ok(AttemptOutcome::RetryScheduled {
                attempt,
                next_retry_at: row.get("next_retry_at"),
            }),
            "permanent_failure" => Ok(AttemptOutcome::Failed { attempt }),
            other => Err(NotifyError::Invalid(format!(
                "unexpected status `{other}` after a recorded failure"
            ))),
        }
    }

    /// Write an inbox row after checking both delivery gates. This is the
    /// checked form used by the dispatcher: paused work is deferred and an
    /// opted-out template is inhibited rather than inserted.
    ///
    /// # Errors
    ///
    /// Returns [`NotifyError::Sqlx`] when a gate or the insert fails.
    pub async fn insert_inbox_checked(
        &self,
        row: &NewInboxNotification<'_>,
    ) -> Result<InboxInsertOutcome, NotifyError> {
        match self.delivery_state(row.user_id, row.template_name).await? {
            DeliveryState::Paused => return Ok(InboxInsertOutcome::Paused),
            DeliveryState::Disabled => return Ok(InboxInsertOutcome::Disabled),
            DeliveryState::Allowed => {}
        }
        let id = sqlx::query_scalar::<_, Uuid>(
            "INSERT INTO inbox_notifications
                 (user_id, template_name, title, content, icon, actions, targets, message_id)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
             RETURNING id",
        )
        .bind(row.user_id)
        .bind(row.template_name)
        .bind(row.title)
        .bind(row.content)
        .bind(row.icon)
        .bind(&row.actions)
        .bind(&row.targets)
        .bind(row.message_id)
        .fetch_one(&self.pool)
        .await?;
        Ok(InboxInsertOutcome::Inserted(id))
    }

    /// Writes an `inbox_notifications` row (the inbox channel's delivery,
    /// spec 14 "`InboxNotifier`"). Direct callers receive [`NotifyError::Paused`]
    /// or [`NotifyError::Disabled`] when no row may be written; dispatchers use
    /// [`Store::insert_inbox_checked`] to distinguish those outcomes.
    ///
    /// # Errors
    ///
    /// Returns a gate error or [`NotifyError::Sqlx`] when the insert fails.
    pub async fn insert_inbox(&self, row: &NewInboxNotification<'_>) -> Result<Uuid, NotifyError> {
        match self.insert_inbox_checked(row).await? {
            InboxInsertOutcome::Inserted(id) => Ok(id),
            InboxInsertOutcome::Paused => Err(NotifyError::Paused),
            InboxInsertOutcome::Disabled => Err(NotifyError::Disabled),
        }
    }

    /// Deletes at most `batch_limit` terminal messages that have aged past
    /// their retention window (spec 14 retention lane). Eligibility rules, in
    /// one statement so a partial sweep can never split them:
    ///
    /// * only the terminal statuses [`TERMINAL_STATUSES`] are candidates;
    ///   `pending`, `leased`, and `temporary_failure` rows carry live queue
    ///   work (or a live lease) and are never removed, at any age;
    /// * age is the terminal-transition timestamp — `updated_at` (every status
    ///   writer refreshes it) falling back to `created_at` for rows predating
    ///   the column — and the cutoff is strict, so a row exactly at
    ///   `now - window` survives this pass;
    /// * rows carrying a `dedupe_key` are preserved: the row *is* the unique
    ///   dedupe constraint that enqueue-time `ON CONFLICT DO NOTHING` relies
    ///   on, and deleting it would silently re-arm duplicate delivery of the
    ///   same event;
    /// * rows still referenced by a live (not soft-deleted)
    ///   `inbox_notifications.message_id` are preserved so the inbox keeps
    ///   its deep-link to the originating message.
    ///
    /// Hard deletion is intentional: the audit-style sweep keeps no tombstone,
    /// and the two preservation predicates are what bound the loss. Run the
    /// sweep from the HA-coordinated [`crate::retention::NotificationPurger`]
    /// so replicas cannot race.
    ///
    /// # Errors
    ///
    /// Returns [`NotifyError::Invalid`] for a non-positive window or batch
    /// limit (a zero window would otherwise erase every terminal row), and
    /// [`NotifyError::Sqlx`] when the delete fails — in which case the
    /// caller's transaction carries the failure and nothing is removed.
    pub async fn purge_expired_terminal_tx(
        &self,
        conn: &mut PgConnection,
        now: DateTime<Utc>,
        window: TimeDelta,
        batch_limit: i64,
    ) -> Result<u64, NotifyError> {
        if batch_limit <= 0 {
            return Err(NotifyError::Invalid(
                "notification retention batch limit must be positive".to_owned(),
            ));
        }
        if window <= TimeDelta::zero() {
            return Err(NotifyError::Invalid(
                "notification retention window must be positive".to_owned(),
            ));
        }
        let cutoff = now.checked_sub_signed(window).ok_or_else(|| {
            NotifyError::Invalid("notification retention cutoff is out of range".to_owned())
        })?;
        let statuses: Vec<String> = TERMINAL_STATUSES
            .iter()
            .map(|status| (*status).to_owned())
            .collect();
        let deleted = sqlx::query(PURGE_EXPIRED_TERMINAL_SQL)
            .bind(cutoff)
            .bind(batch_limit)
            .bind(&statuses)
            .execute(&mut *conn)
            .await?
            .rows_affected();
        Ok(deleted)
    }
}

/// The canonical terminal statuses (spec 16 vocabulary) that the retention
/// sweep may remove. `pending`, `leased`, and `temporary_failure` are the
/// non-terminal half: queued, in flight, or awaiting retry.
pub const TERMINAL_STATUSES: [&str; 3] = ["sent", "permanent_failure", "inhibited"];

/// Bounded terminal-message delete: the candidate window selects at most
/// `LIMIT` ids (oldest terminal transition first), then the outer statement
/// removes exactly those ids. Same shape as the audit-log sweep — never a
/// `DELETE ... WHERE` without a bound, so a large backlog converges over
/// passes without stalling the database.
const PURGE_EXPIRED_TERMINAL_SQL: &str = "
    WITH old_terminal AS (
        SELECT m.id
        FROM notification_messages m
        WHERE m.status = ANY($3)
          AND COALESCE(m.updated_at, m.created_at) < $1
          AND m.dedupe_key IS NULL
          AND NOT EXISTS (
              SELECT 1 FROM inbox_notifications i
              WHERE i.message_id = m.id AND i.deleted_at IS NULL
          )
        ORDER BY COALESCE(m.updated_at, m.created_at) ASC, m.id ASC
        LIMIT $2
    )
    DELETE FROM notification_messages AS target
    USING old_terminal
    WHERE target.id = old_terminal.id";

/// Before/after snapshots from a template routing update.
#[derive(Debug, Clone)]
pub struct TemplateMethodUpdate {
    /// Routing and content before the update.
    pub before: Template,
    /// Routing and content after the update, identical to `before` for a
    /// no-change request.
    pub after: Template,
    /// Whether the database row was actually changed.
    pub changed: bool,
}

/// A template row as the dispatcher and enqueuer need it (spec 01 shape).
#[derive(Debug, Clone)]
pub struct Template {
    /// Surrogate key (`notification_templates.id`).
    pub id: Uuid,
    /// Public identifier, stable across versions (spec 14).
    pub name: String,
    /// Minijinja source for the delivered title.
    pub title_template: String,
    /// Minijinja source for the delivered body.
    pub body_template: String,
    /// Display category.
    pub group_name: String,
    /// Methods the template delivers over; enqueue inserts one row each.
    pub methods: Vec<Method>,
    /// Whether users receive it without an explicit preference row.
    pub enabled_by_default: bool,
}

/// Input for [`Store::put_template`].
#[derive(Debug, Clone)]
pub struct NewTemplate<'a> {
    /// Public identifier; upsert replaces the row with this name.
    pub name: &'a str,
    /// Minijinja title source.
    pub title_template: &'a str,
    /// Minijinja body source.
    pub body_template: &'a str,
    /// Display category; empty when uncategorized.
    pub group_name: &'a str,
    /// Delivery methods for this template (canonical vocabulary).
    pub methods: &'a [Method],
    /// Default opt-in state for users without a preference row.
    pub enabled_by_default: bool,
}

/// Input for [`Store::enqueue`].
#[derive(Debug, Clone)]
pub struct EnqueueRequest<'a> {
    /// Recipient user.
    pub user_id: Uuid,
    /// Template to render, by public name.
    pub template_name: &'a str,
    /// Template variables (`{{ labels.* }}`).
    pub labels: Option<Value>,
    /// Structured data (`{{ data.* }}`).
    pub data: Option<Value>,
    /// Action buttons (`{label, url}` objects); rendered into the payload.
    pub actions: Option<Value>,
    /// Target entity ids stored alongside the message.
    pub targets: Vec<Uuid>,
    /// Restrict delivery to a method subset of the template's `methods`.
    pub methods: Option<&'a [Method]>,
    /// Hold the row until this time (folds into `next_retry_at`).
    pub not_before: Option<DateTime<Utc>>,
    /// Base dedupe key; suffixed per method, collisions are skipped.
    pub dedupe_key: Option<&'a str>,
}

impl<'a> EnqueueRequest<'a> {
    /// A request with no labels, data, actions, targets, or dedupe.
    #[must_use]
    pub fn new(user_id: Uuid, template_name: &'a str) -> Self {
        Self {
            user_id,
            template_name,
            labels: None,
            data: None,
            actions: None,
            targets: Vec::new(),
            methods: None,
            not_before: None,
            dedupe_key: None,
        }
    }
}

/// A leased row handed to a [`Channel`](crate::Channel).
#[derive(Debug, Clone)]
pub struct Delivered {
    /// The `notification_messages.id` lease handle.
    pub id: Uuid,
    /// The owning user (`notification_messages.user_id`).
    pub user_id: Uuid,
    /// Which channel this row must travel.
    pub method: Method,
    /// Target entity ids (spec 01 `targets`; inbox filtering per spec 14).
    pub targets: Vec<Uuid>,
    /// The rendered-at-enqueue payload context (spec 14 payload shape).
    pub payload: Value,
}

impl Delivered {
    /// Rendered title captured at enqueue time; empty when absent.
    #[must_use]
    pub fn title(&self) -> &str {
        payload_str(&self.payload, "title")
    }

    /// Rendered body captured at enqueue time; empty when absent.
    #[must_use]
    pub fn body(&self) -> &str {
        payload_str(&self.payload, "body")
    }

    /// The template's public `name` from the payload's `notification` object.
    #[must_use]
    pub fn template_name(&self) -> &str {
        self.payload
            .get("notification")
            .and_then(|notification| notification.get("name"))
            .and_then(Value::as_str)
            .unwrap_or("")
    }
}

/// Outcome of [`Store::record_failure`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttemptOutcome {
    /// A retry is scheduled: the row is `temporary_failure` and gated until
    /// `next_retry_at`.
    RetryScheduled {
        /// Attempts recorded so far, including this failure.
        attempt: i16,
        /// When the row becomes dispatchable again.
        next_retry_at: Option<DateTime<Utc>>,
    },
    /// The row is `permanent_failure` and will not be dispatched again.
    Failed {
        /// Attempts recorded so far, including this failure.
        attempt: i16,
    },
}

/// Input for [`Store::insert_inbox`].
#[derive(Debug, Clone)]
pub struct NewInboxNotification<'a> {
    /// Recipient user.
    pub user_id: Uuid,
    /// Template public identifier (spec 01 `template_name`).
    pub template_name: &'a str,
    /// Rendered title.
    pub title: &'a str,
    /// Rendered content (spec 01 `content`).
    pub content: &'a str,
    /// Icon reference; empty when the template carries none.
    pub icon: &'a str,
    /// Action buttons json array.
    pub actions: Value,
    /// Target entity ids for inbox filtering.
    pub targets: Vec<Uuid>,
    /// The originating `notification_messages.id`.
    pub message_id: Option<Uuid>,
}

async fn read_notifier_paused(pool: &PgPool) -> Result<bool, NotifyError> {
    let raw: Option<String> = sqlx::query_scalar("SELECT value FROM settings WHERE key = $1")
        .bind(NOTIFIER_PAUSED_SETTING)
        .fetch_optional(pool)
        .await?;
    if let Some(raw) = raw {
        return parse_paused_value(&raw);
    }
    let json_raw: Option<String> = sqlx::query_scalar("SELECT value FROM settings WHERE key = $1")
        .bind(NOTIFICATIONS_SETTINGS_SETTING)
        .fetch_optional(pool)
        .await?;
    let Some(raw) = json_raw else {
        return Ok(false);
    };
    if raw.trim().is_empty() {
        return Ok(false);
    }
    let value: Value = serde_json::from_str(&raw).map_err(|error| {
        NotifyError::Invalid(format!("invalid notifications settings: {error}"))
    })?;
    match value.get("notifier_paused") {
        None => Ok(false),
        Some(Value::Bool(paused)) => Ok(*paused),
        Some(_) => Err(NotifyError::Invalid(
            "notifications settings notifier_paused must be a boolean".to_owned(),
        )),
    }
}

fn parse_paused_value(raw: &str) -> Result<bool, NotifyError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "" | "false" | "0" => Ok(false),
        "true" | "1" => Ok(true),
        _ => Err(NotifyError::Invalid(format!(
            "invalid notifier_paused setting `{raw}`"
        ))),
    }
}

fn resolve_methods(
    template_methods: &[Method],
    requested: Option<&[Method]>,
) -> Result<Vec<Method>, NotifyError> {
    let Some(requested) = requested else {
        return Ok(template_methods.to_vec());
    };
    let mut resolved: Vec<Method> = Vec::with_capacity(requested.len());
    for method in requested {
        if !template_methods.contains(method) {
            return Err(NotifyError::Invalid(format!(
                "method `{}` is not enabled for this template",
                method.as_str()
            )));
        }
        if !resolved.contains(method) {
            resolved.push(*method);
        }
    }
    Ok(resolved)
}

fn non_null(value: Value) -> Value {
    match value {
        Value::Null => json!({}),
        other => other,
    }
}

/// Bridges a json payload into a minijinja context. minijinja 3.x only
/// converts serde types through its `Serde` wrapper behind the `serde`
/// cargo feature, which the workspace does not enable, so map the json
/// structure directly instead.
fn to_minijinja(value: &Value) -> minijinja::value::Value {
    use minijinja::value::Value as Mj;
    match value {
        Value::Null => Mj::from(()),
        Value::Bool(flag) => Mj::from(*flag),
        Value::Number(number) => {
            if let Some(int) = number.as_i64() {
                Mj::from(int)
            } else if let Some(uint) = number.as_u64() {
                Mj::from(uint)
            } else {
                Mj::from(number.as_f64().unwrap_or_default())
            }
        }
        Value::String(string) => Mj::from(string.as_str()),
        Value::Array(items) => Mj::from(items.iter().map(to_minijinja).collect::<Vec<_>>()),
        Value::Object(entries) => Mj::from_pairs(
            entries
                .iter()
                .map(|(key, item)| (key.clone(), to_minijinja(item))),
        ),
    }
}

fn render(source: &str, payload: &Value) -> Result<String, NotifyError> {
    minijinja::Environment::new()
        .render_str(source, to_minijinja(payload))
        .map_err(|err| NotifyError::Render(err.to_string()))
}

fn template_from_row(row: &sqlx::postgres::PgRow) -> Result<Template, NotifyError> {
    let methods: Vec<String> = row.get("methods");
    let methods = methods
        .iter()
        .map(|raw| {
            Method::parse(raw).ok_or_else(|| {
                NotifyError::Invalid(format!("unknown notification method `{raw}` in template"))
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Template {
        id: row.get("id"),
        name: row.get("name"),
        title_template: row.get("title_template"),
        body_template: row.get("body_template"),
        group_name: row.get("group_name"),
        methods,
        enabled_by_default: row.get("enabled_by_default"),
    })
}

fn delivered_from_row(row: &sqlx::postgres::PgRow) -> Result<Delivered, NotifyError> {
    let method: String = row.get("method");
    let method = Method::parse(&method).ok_or_else(|| {
        NotifyError::Invalid(format!(
            "unknown notification method `{method}` on message row"
        ))
    })?;
    Ok(Delivered {
        id: row.get("id"),
        user_id: row.get("user_id"),
        method,
        targets: row.get("targets"),
        payload: row.get("payload"),
    })
}

fn payload_str<'a>(payload: &'a Value, key: &str) -> &'a str {
    payload.get(key).and_then(Value::as_str).unwrap_or("")
}
