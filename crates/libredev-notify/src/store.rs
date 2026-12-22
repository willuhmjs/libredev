//! Postgres store for the notification outbox (spec 14 "Bus + queue").
//!
//! `notification_messages` is the durable queue: enqueue inserts one row per
//! method, the dispatcher leases due rows with `FOR UPDATE SKIP LOCKED`, and
//! attempt outcomes move rows through the canonical status vocabulary
//! (`pending`, `leased`, `sent`, `temporary_failure`, `permanent_failure`,
//! `inhibited`; spec 16). Column shape per spec 01 via migration 0007
//! (`notification_template_id`, `attempt_count`, `next_retry_at`).

use chrono::{DateTime, TimeDelta, Utc};
use serde_json::{Value, json};
use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::Method;
use crate::error::NotifyError;

/// Runtime table access for the notification pipeline. Cheap to clone.
#[derive(Debug, Clone)]
pub struct Store {
    pool: PgPool,
}

impl Store {
    /// Wraps an already-migrated pool (migrations 0001..=0007 must be
    /// applied; see `libredev_db::migrate`).
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// The underlying pool.
    #[must_use]
    pub fn pool(&self) -> &PgPool {
        &self.pool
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

    /// Writes an `inbox_notifications` row (the inbox channel's delivery,
    /// spec 14 "`InboxNotifier`").
    ///
    /// # Errors
    ///
    /// Returns [`NotifyError::Sqlx`] when the insert fails.
    pub async fn insert_inbox(&self, row: &NewInboxNotification<'_>) -> Result<Uuid, NotifyError> {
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
        Ok(id)
    }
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
