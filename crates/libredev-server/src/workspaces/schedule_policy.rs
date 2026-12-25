//! Quiet-hours, template schedule, and per-user default-schedule policies.
//!
//! The policy model follows the scheduling model used by Coder: a daily quiet
//! hours cron marks the start of a four-hour maintenance window, while a
//! template's autostop requirement selects the weekdays on which that window
//! is used. Autostart has a separate template block-day bitmap. The
//! implementation is native Rust; the Coder tree is a behavioral reference,
//! not a source of copied code (Coder is AGPL-3.0, like this repository).

use std::str::FromStr;

use chrono::{DateTime, Datelike, Duration, NaiveDate, TimeZone, Utc};
use chrono_tz::Tz;
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Postgres, Row, Transaction};
use uuid::Uuid;

use crate::prebuilds::cron::CronSpec;

pub(crate) const QUIET_HOURS_WINDOW: Duration = Duration::hours(4);
pub(crate) const AUTOSTOP_REQUIREMENT_LEEWAY: Duration = Duration::hours(2);
pub(crate) const DEFAULT_USER_CONFIG_KEY: &str = "default_workspace_schedule";
pub(crate) const DEFAULT_QUIET_HOURS_KEY: &str = "default_quiet_hours_schedule";
pub(crate) const ALLOW_CUSTOM_QUIET_HOURS_KEY: &str = "allow_custom_quiet_hours";

fn is_false(value: &bool) -> bool {
    !*value
}

fn validation(field: &'static str, detail: impl Into<String>) -> libredev_common::Error {
    libredev_common::Error::validation("Invalid workspace scheduling policy.")
        .with_validation(field, detail)
}

fn db_err(context: &'static str, error: sqlx::Error) -> libredev_common::Error {
    libredev_common::Error::from_source(context, Box::new(error))
}

/// A parsed daily quiet-hours schedule. The cron's minute/hour fields are
/// single values and its date fields are all `*`; the timezone may be supplied
/// with a `CRON_TZ=` prefix and defaults to UTC.
#[derive(Debug, Clone)]
pub(crate) struct DailySchedule {
    pub raw: String,
    pub spec: CronSpec,
    pub timezone: Tz,
    pub minute: u32,
    pub hour: u32,
}

impl DailySchedule {
    pub fn parse(raw: &str) -> Result<Self, libredev_common::Error> {
        let raw = raw.trim();
        if raw.is_empty() {
            return Err(validation(
                "schedule",
                "quiet hours schedule must not be empty",
            ));
        }
        let mut parts: Vec<&str> = raw.split_whitespace().collect();
        let timezone = if let Some(first) = parts.first().copied() {
            if let Some(zone) = first.strip_prefix("CRON_TZ=") {
                parts.remove(0);
                zone
            } else {
                "UTC"
            }
        } else {
            "UTC"
        };
        if parts.len() != 5 || parts[2] != "*" || parts[3] != "*" || parts[4] != "*" {
            return Err(validation(
                "schedule",
                "quiet hours must be a daily cron with day-of-month, month, and day-of-week set to *",
            ));
        }
        let minute = parse_single(parts[0], 0, 59, "minute")?;
        let hour = parse_single(parts[1], 0, 23, "hour")?;
        let timezone =
            Tz::from_str(timezone).map_err(|_| validation("schedule", "invalid IANA timezone"))?;
        let cron = parts.join(" ");
        let spec = CronSpec::parse(&cron).map_err(|error| validation("schedule", error.0))?;
        let normalized = format!("CRON_TZ={timezone} {minute} {hour} * * *");
        Ok(Self {
            raw: normalized,
            spec,
            timezone,
            minute,
            hour,
        })
    }

    pub fn time(&self) -> String {
        format!("{:02}:{:02}", self.hour, self.minute)
    }

    pub fn timezone_name(&self) -> String {
        self.timezone.name().to_owned()
    }

    /// Next occurrence after `after`, evaluating the cron fields in the
    /// schedule's IANA timezone. Nonexistent local times (spring-forward DST)
    /// are skipped; ambiguous times use the first occurrence.
    pub fn next_after(&self, after: DateTime<Utc>) -> Option<DateTime<Utc>> {
        next_zoned_after(&self.spec, self.timezone, after)
    }

    fn first_on_date(&self, date: NaiveDate, not_before: DateTime<Utc>) -> Option<DateTime<Utc>> {
        let local_midnight = date.and_hms_opt(0, 0, 0)?;
        let pseudo_midnight = DateTime::from_naive_utc_and_offset(local_midnight, Utc);
        let candidate = self
            .spec
            .next_after(pseudo_midnight - Duration::minutes(1))?;
        if candidate.date_naive() != date {
            return None;
        }
        let candidate = local_to_utc(candidate.naive_utc(), self.timezone)?;
        (candidate >= not_before).then_some(candidate)
    }
}

fn parse_single(raw: &str, min: u32, max: u32, field: &str) -> Result<u32, libredev_common::Error> {
    let value = raw
        .parse::<u32>()
        .map_err(|_| validation("schedule", format!("invalid {field} {raw:?}")))?;
    if value > max || value < min {
        return Err(validation(
            "schedule",
            format!("{field} must be between {min} and {max}"),
        ));
    }
    Ok(value)
}

#[derive(Debug, Clone)]
struct ZonedCron {
    spec: CronSpec,
    timezone: Tz,
    normalized: String,
}

fn parse_zoned_cron(raw: &str) -> Result<ZonedCron, libredev_common::Error> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Err(validation("autostart_schedule", "cron must not be empty"));
    }
    let mut parts: Vec<&str> = raw.split_whitespace().collect();
    let timezone = if let Some(first) = parts.first().copied() {
        if let Some(zone) = first.strip_prefix("CRON_TZ=") {
            parts.remove(0);
            zone
        } else {
            "UTC"
        }
    } else {
        "UTC"
    };
    if parts.len() != 5 {
        return Err(validation(
            "autostart_schedule",
            "expected five cron fields with an optional CRON_TZ prefix",
        ));
    }
    let timezone = Tz::from_str(timezone)
        .map_err(|_| validation("autostart_schedule", "invalid IANA timezone"))?;
    let cron = parts.join(" ");
    let spec = CronSpec::parse(&cron).map_err(|error| validation("autostart_schedule", error.0))?;
    let normalized = if raw.starts_with("CRON_TZ=") {
        format!("CRON_TZ={timezone} {cron}")
    } else {
        cron
    };
    Ok(ZonedCron {
        spec,
        timezone,
        normalized,
    })
}

fn local_to_utc(local: chrono::NaiveDateTime, timezone: Tz) -> Option<DateTime<Utc>> {
    match timezone.from_local_datetime(&local) {
        chrono::LocalResult::Single(value) => Some(value.with_timezone(&Utc)),
        chrono::LocalResult::Ambiguous(first, _) => Some(first.with_timezone(&Utc)),
        chrono::LocalResult::None => None,
    }
}

fn next_zoned_after(spec: &CronSpec, timezone: Tz, after: DateTime<Utc>) -> Option<DateTime<Utc>> {
    let local_after = after.with_timezone(&timezone).naive_local();
    let pseudo_after = DateTime::from_naive_utc_and_offset(local_after, Utc);
    let mut candidate = spec.next_after(pseudo_after)?;
    loop {
        if let Some(value) = local_to_utc(candidate.naive_utc(), timezone) {
            return Some(value);
        }
        // A local time skipped by a DST transition does not exist. Ask cron
        // for the following matching minute rather than silently shifting the
        // schedule to a different local day.
        candidate = spec.next_after(candidate)?;
    }
}

pub(crate) fn normalize_autostart_cron(raw: &str) -> Result<String, libredev_common::Error> {
    Ok(parse_zoned_cron(raw)?.normalized)
}

pub(crate) fn next_start_after(
    raw: &str,
    after: DateTime<Utc>,
    block_days: u8,
) -> Result<DateTime<Utc>, libredev_common::Error> {
    let schedule = parse_zoned_cron(raw)?;
    let mut cursor = after;
    for _ in 0..8 {
        let next =
            next_zoned_after(&schedule.spec, schedule.timezone, cursor).ok_or_else(|| {
                validation(
                    "autostart_schedule",
                    "the cron expression has no matching date",
                )
            })?;
        if !autostart_blocked_at(next, schedule.timezone, block_days) {
            return Ok(next);
        }
        cursor = next;
    }
    Err(validation(
        "autostart_schedule",
        "no allowed autostart remains in the next seven days",
    ))
}

pub(crate) fn autostart_blocked_at(at: DateTime<Utc>, timezone: Tz, block_days: u8) -> bool {
    let day = at.with_timezone(&timezone).weekday().num_days_from_monday();
    block_days & (1 << day) != 0
}

pub(crate) fn autostart_blocked(
    raw: &str,
    at: DateTime<Utc>,
    block_days: u8,
) -> Result<bool, libredev_common::Error> {
    let schedule = parse_zoned_cron(raw)?;
    Ok(autostart_blocked_at(at, schedule.timezone, block_days))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TemplateSchedulePolicy {
    pub autostop_days: u8,
    pub autostop_weeks: i64,
    pub autostart_block_days: u8,
}

pub(crate) async fn template_policy_tx(
    tx: &mut Transaction<'_, Postgres>,
    template_id: Uuid,
) -> Result<TemplateSchedulePolicy, libredev_common::Error> {
    let row = sqlx::query(
        "SELECT autostop_requirement_days_of_week,
                autostop_requirement_weeks,
                autostart_block_days_of_week
         FROM templates WHERE id = $1 AND deleted_at IS NULL",
    )
    .bind(template_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|error| db_err("load template schedule policy", error))?
    .ok_or_else(libredev_common::Error::not_found)?;
    let days: i16 = row
        .try_get("autostop_requirement_days_of_week")
        .map_err(|error| db_err("decode autostop requirement", error))?;
    let weeks: i64 = row
        .try_get("autostop_requirement_weeks")
        .map_err(|error| db_err("decode autostop cadence", error))?;
    let block: i16 = row
        .try_get("autostart_block_days_of_week")
        .map_err(|error| db_err("decode autostart block days", error))?;
    if !(0..=127).contains(&days) || !(0..=127).contains(&block) || weeks < 0 || weeks > 16 {
        return Err(libredev_common::Error::internal(
            "The template contains an invalid scheduling policy.",
        ));
    }
    Ok(TemplateSchedulePolicy {
        autostop_days: days as u8,
        autostop_weeks: weeks,
        autostart_block_days: block as u8,
    })
}

#[derive(Debug, Clone)]
pub(crate) struct ResolvedQuietHours {
    pub schedule: Option<DailySchedule>,
    pub user_set: bool,
    pub user_can_set: bool,
}

async fn setting_tx(
    tx: &mut Transaction<'_, Postgres>,
    key: &str,
) -> Result<Option<String>, libredev_common::Error> {
    sqlx::query_scalar("SELECT value FROM settings WHERE key = $1")
        .bind(key)
        .fetch_optional(&mut **tx)
        .await
        .map_err(|error| db_err("load deployment scheduling setting", error))
}

pub(crate) async fn deployment_quiet_hours_tx(
    tx: &mut Transaction<'_, Postgres>,
) -> Result<(Option<DailySchedule>, bool), libredev_common::Error> {
    let allow_custom = setting_tx(tx, ALLOW_CUSTOM_QUIET_HOURS_KEY)
        .await?
        .map(|value| value != "false")
        .unwrap_or(true);
    let raw = setting_tx(tx, DEFAULT_QUIET_HOURS_KEY)
        .await?
        .unwrap_or_default();
    let schedule = if raw.trim().is_empty() {
        None
    } else {
        Some(DailySchedule::parse(&raw)?)
    };
    Ok((schedule, allow_custom))
}

pub(crate) async fn resolve_user_quiet_hours_tx(
    tx: &mut Transaction<'_, Postgres>,
    user_id: Uuid,
) -> Result<ResolvedQuietHours, libredev_common::Error> {
    let (default, allow_custom) = deployment_quiet_hours_tx(tx).await?;
    let row = sqlx::query(
        "SELECT quiet_hours_schedule, quiet_hours_cron
         FROM users WHERE id = $1 AND deleted_at IS NULL",
    )
    .bind(user_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|error| db_err("load user quiet hours", error))?
    .ok_or_else(libredev_common::Error::not_found)?;
    let custom: String = row
        .try_get("quiet_hours_schedule")
        .map_err(|error| db_err("decode user quiet hours schedule", error))?;
    let legacy: String = row
        .try_get("quiet_hours_cron")
        .map_err(|error| db_err("decode legacy quiet hours schedule", error))?;
    let custom = if custom.trim().is_empty() {
        legacy
    } else {
        custom
    };
    if allow_custom && !custom.trim().is_empty() {
        match DailySchedule::parse(&custom) {
            Ok(schedule) => {
                return Ok(ResolvedQuietHours {
                    schedule: Some(schedule),
                    user_set: true,
                    user_can_set: true,
                });
            }
            Err(error) => {
                tracing::warn!(%user_id, %error, "ignoring invalid custom quiet hours schedule");
            }
        }
    }
    Ok(ResolvedQuietHours {
        schedule: default,
        user_set: false,
        user_can_set: allow_custom,
    })
}

/// Find the first required quiet-hours start at or after `after`.
/// Requirement bits use Monday=0 through Sunday=6; cadence is anchored to the
/// first Monday of 2023, matching the deployment-wide schedule contract.
pub(crate) fn next_required_quiet_start(
    schedule: &DailySchedule,
    required_days: u8,
    required_weeks: i64,
    after: DateTime<Utc>,
) -> Option<DateTime<Utc>> {
    if required_days == 0 {
        return None;
    }
    let weeks = required_weeks.max(1) as i64;
    let not_before = after + AUTOSTOP_REQUIREMENT_LEEWAY;
    let local_not_before = not_before.with_timezone(&schedule.timezone).naive_local();
    let first_date = local_not_before.date() - Duration::days(1);
    let last_offset = 2 * 7 * weeks + 2;
    let epoch = NaiveDate::from_ymd_opt(2023, 1, 2)?;
    let mut best: Option<DateTime<Utc>> = None;
    for offset in -1..=last_offset {
        let Some(date) = first_date.checked_add_signed(Duration::days(offset)) else {
            continue;
        };
        let weekday = date.weekday().num_days_from_monday();
        if required_days & (1 << weekday) == 0 {
            continue;
        }
        let days_since_epoch = date.signed_duration_since(epoch).num_days();
        if days_since_epoch < 0 || (days_since_epoch / 7) % weeks != 0 {
            continue;
        }
        let Some(candidate) = schedule.first_on_date(date, not_before) else {
            continue;
        };
        if best.is_none_or(|current| candidate < current) {
            best = Some(candidate);
        }
    }
    best
}

pub(crate) async fn max_deadline_for_workspace_tx(
    tx: &mut Transaction<'_, Postgres>,
    workspace_id: Uuid,
    now: DateTime<Utc>,
) -> Result<Option<DateTime<Utc>>, libredev_common::Error> {
    let row = sqlx::query("SELECT owner_id, template_id FROM workspaces WHERE id = $1")
        .bind(workspace_id)
        .fetch_optional(&mut **tx)
        .await
        .map_err(|error| db_err("load workspace schedule policy", error))?
        .ok_or_else(libredev_common::Error::not_found)?;
    let owner_id: Uuid = row
        .try_get("owner_id")
        .map_err(|error| db_err("decode owner", error))?;
    let template_id: Uuid = row
        .try_get("template_id")
        .map_err(|error| db_err("decode template", error))?;
    let template = template_policy_tx(tx, template_id).await?;
    if template.autostop_days == 0 {
        return Ok(None);
    }
    let quiet = resolve_user_quiet_hours_tx(tx, owner_id).await?;
    let Some(schedule) = quiet.schedule else {
        return Ok(None);
    };
    Ok(next_required_quiet_start(
        &schedule,
        template.autostop_days,
        template.autostop_weeks,
        now,
    ))
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserDefaultSchedule {
    #[serde(default)]
    pub autostart_schedule: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub apply_to_existing_workspaces: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub excluded_workspace_ids: Vec<Uuid>,
}

/// `PUT /users/{user}/workspace-schedule` merge document. A field omitted on
/// the wire leaves the stored value unchanged; a present field replaces it —
/// including an explicit `false` bulk scope, an explicit empty exclusion
/// list, an explicit empty autostart string, and an explicit `null` TTL that
/// clears the autostop override back to template inheritance. Treating the
/// body as sparse means an older or narrower client can never silently erase
/// a saved bulk scope or exclusion list by omitting fields it does not model,
/// while the browser's schedule form sends the complete document and keeps
/// full replace semantics from the user's point of view. Explicit JSON
/// `null` on the string, boolean, and list fields is a malformed body, not a
/// clear; only `ttl_ms` has a meaningful null.
///
/// This mirrors the repository's established sparse-PUT pattern
/// (`UpdateSchedulingRequest`'s `deserialize_nullable`, the appearance
/// route's `present_*` helpers): field absence is `None` via
/// `#[serde(default)]`, and `deserialize_with` re-reads the raw value so a
/// present `null` stays distinct from absence.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[allow(clippy::option_option)] // Outer None = unchanged; inner None = explicit TTL clear.
pub struct UpdateUserDefaultScheduleRequest {
    /// Absent leaves the stored autostart unchanged; present replaces it
    /// (the empty string clears autostart).
    #[serde(default, deserialize_with = "present_string")]
    pub autostart_schedule: Option<String>,
    /// Absent leaves the stored TTL unchanged; `null` inherits the template
    /// TTL; an integer is the stored override (`0` disables autostop).
    #[serde(default, deserialize_with = "present_or_null_ttl")]
    pub ttl_ms: Option<Option<i64>>,
    /// Absent leaves the stored bulk scope unchanged; present replaces it,
    /// so `false` is the explicit opt-out.
    #[serde(default, deserialize_with = "present_bool")]
    pub apply_to_existing_workspaces: Option<bool>,
    /// Absent leaves the stored exclusion list unchanged; present replaces
    /// it, so `[]` is the explicit clear. IDs arrive as strings so a
    /// malformed UUID produces a field-level validation error from
    /// [`parse_excluded_workspace_ids`] instead of a generic body rejection.
    #[serde(default, deserialize_with = "present_workspace_ids")]
    pub excluded_workspace_ids: Option<Vec<String>>,
}

fn present_string<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    String::deserialize(deserializer).map(Some)
}

fn present_or_null_ttl<'de, D>(deserializer: D) -> Result<Option<Option<i64>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Option::<i64>::deserialize(deserializer).map(Some)
}

fn present_bool<'de, D>(deserializer: D) -> Result<Option<bool>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    bool::deserialize(deserializer).map(Some)
}

fn present_workspace_ids<'de, D>(deserializer: D) -> Result<Option<Vec<String>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Vec::<String>::deserialize(deserializer).map(Some)
}

/// Validate exclusion id syntax supplied by a PUT before any write. Every
/// malformed id is reported individually under `excluded_workspace_ids`
/// rather than dropped, so a typo can never silently discard the user's
/// exclusion intent. The returned list is deduplicated, first occurrence
/// wins, keeping the stored document canonical. `Ok(None)` means the field
/// was absent (preserve the stored list).
pub(crate) fn parse_excluded_workspace_ids(
    provided: &Option<Vec<String>>,
) -> Result<Option<Vec<Uuid>>, libredev_common::Error> {
    let Some(ids) = provided else {
        return Ok(None);
    };
    let mut parsed: Vec<Uuid> = Vec::with_capacity(ids.len());
    let mut malformed: Vec<&str> = Vec::new();
    for id in ids {
        match Uuid::parse_str(id) {
            Ok(id) => {
                if !parsed.contains(&id) {
                    parsed.push(id);
                }
            }
            Err(_) => malformed.push(id),
        }
    }
    let Some((first, rest)) = malformed.split_first() else {
        return Ok(Some(parsed));
    };
    let mut error = validation(
        "excluded_workspace_ids",
        format!("{first:?} is not a valid workspace id"),
    );
    for id in rest {
        error = error.with_validation(
            "excluded_workspace_ids",
            format!("{id:?} is not a valid workspace id"),
        );
    }
    Err(error)
}

/// Merge a sparse PUT document into the stored default. Omitted fields are
/// preserved verbatim; supplied fields replace, including the explicit
/// clears (`false`, the empty list, the empty cron, and the null TTL). The
/// caller must hand in the parsed `excluded_workspace_ids` from
/// [`parse_excluded_workspace_ids`]; `None` marks the field as absent.
pub(crate) fn merge_user_default_schedule(
    stored: &UserDefaultSchedule,
    request: &UpdateUserDefaultScheduleRequest,
    excluded_workspace_ids: Option<Vec<Uuid>>,
) -> UserDefaultSchedule {
    UserDefaultSchedule {
        autostart_schedule: request
            .autostart_schedule
            .clone()
            .unwrap_or_else(|| stored.autostart_schedule.clone()),
        ttl_ms: match request.ttl_ms {
            Some(ttl_ms) => ttl_ms,
            None => stored.ttl_ms,
        },
        apply_to_existing_workspaces: request
            .apply_to_existing_workspaces
            .unwrap_or(stored.apply_to_existing_workspaces),
        excluded_workspace_ids: excluded_workspace_ids
            .unwrap_or_else(|| stored.excluded_workspace_ids.clone()),
    }
}

/// Serialize one user's complete default-schedule read/merge/write protocol.
///
/// A `user_configs` row lock cannot protect the first write because the row may
/// not exist yet. This namespaced, deterministic advisory key covers both the
/// absent and existing document cases. The lock is transaction-scoped, so the
/// caller must acquire it before reading and commit or roll back to release it.
pub(crate) async fn lock_user_default_schedule_tx(
    tx: &mut Transaction<'_, Postgres>,
    user_id: Uuid,
) -> Result<(), libredev_common::Error> {
    let lock_key = format!("libredev-user-default-workspace-schedule:{user_id}");
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(lock_key)
        .execute(&mut **tx)
        .await
        .map_err(|error| db_err("lock user default workspace schedule", error))?;
    Ok(())
}

pub(crate) async fn get_user_default_schedule_tx(
    tx: &mut Transaction<'_, Postgres>,
    user_id: Uuid,
) -> Result<UserDefaultSchedule, libredev_common::Error> {
    let value: Option<String> =
        sqlx::query_scalar("SELECT value FROM user_configs WHERE user_id = $1 AND key = $2")
            .bind(user_id)
            .bind(DEFAULT_USER_CONFIG_KEY)
            .fetch_optional(&mut **tx)
            .await
            .map_err(|error| db_err("load user default workspace schedule", error))?;
    match value {
        Some(value) => serde_json::from_str(&value).map_err(|error| {
            libredev_common::Error::internal("The saved default workspace schedule is invalid.")
                .with_detail(error.to_string())
        }),
        None => Ok(UserDefaultSchedule::default()),
    }
}

pub(crate) async fn put_user_default_schedule_tx(
    tx: &mut Transaction<'_, Postgres>,
    user_id: Uuid,
    schedule: &UserDefaultSchedule,
) -> Result<(), libredev_common::Error> {
    let value = serde_json::to_string(schedule).map_err(|error| {
        libredev_common::Error::internal("Could not encode the default workspace schedule.")
            .with_detail(error.to_string())
    })?;
    sqlx::query(
        "INSERT INTO user_configs (user_id, key, value, updated_at)
         VALUES ($1, $2, $3, now())
         ON CONFLICT (user_id, key) DO UPDATE
         SET value = EXCLUDED.value, updated_at = now()",
    )
    .bind(user_id)
    .bind(DEFAULT_USER_CONFIG_KEY)
    .bind(value)
    .execute(&mut **tx)
    .await
    .map_err(|error| db_err("save user default workspace schedule", error))?;
    Ok(())
}

/// Pool-based variant used by non-transactional callers and tests.
pub(crate) async fn max_deadline_for_workspace(
    pool: &PgPool,
    workspace_id: Uuid,
    now: DateTime<Utc>,
) -> Result<Option<DateTime<Utc>>, libredev_common::Error> {
    let mut tx = pool
        .begin()
        .await
        .map_err(|error| db_err("begin schedule policy", error))?;
    let result = max_deadline_for_workspace_tx(&mut tx, workspace_id, now).await;
    tx.rollback()
        .await
        .map_err(|error| db_err("rollback schedule policy", error))?;
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn at(year: i32, month: u32, day: u32, hour: u32, minute: u32) -> DateTime<Utc> {
        match Utc
            .with_ymd_and_hms(year, month, day, hour, minute, 0)
            .single()
        {
            Some(timestamp) => timestamp,
            None => panic!("valid timestamp"),
        }
    }

    #[test]
    fn daily_schedule_validates_shape_and_timezone() {
        let schedule = DailySchedule::parse("CRON_TZ=Europe/Amsterdam 30 2 * * *")
            .expect("valid daily schedule");
        assert_eq!(schedule.time(), "02:30");
        assert_eq!(schedule.timezone_name(), "Europe/Amsterdam");
        for invalid in [
            "",
            "0 0 1 * *",
            "0 0 * * 1",
            "0-30 2 * * *",
            "0 2 * * * extra",
            "0 2 * * * CRON_TZ=UTC",
        ] {
            assert!(DailySchedule::parse(invalid).is_err(), "{invalid:?}");
        }
        assert!(DailySchedule::parse("0 2 * * *").is_ok());
    }

    #[test]
    fn next_required_start_honors_weekday_and_cadence() {
        let schedule = DailySchedule::parse("CRON_TZ=UTC 0 0 * * *").expect("schedule");
        // Monday 2026-01-05 is in the first cadence week after the epoch.
        let next = next_required_quiet_start(&schedule, 0b0000001, 1, at(2026, 1, 3, 0, 0))
            .expect("required Monday");
        assert_eq!(next, at(2026, 1, 5, 0, 0));
        // Tuesday is not required; the following Monday is selected.
        let next = next_required_quiet_start(&schedule, 0b0000001, 1, at(2026, 1, 5, 0, 1))
            .expect("next required Monday");
        assert_eq!(next, at(2026, 1, 12, 0, 0));
        assert!(next_required_quiet_start(&schedule, 0, 1, at(2026, 1, 3, 0, 0)).is_none());
    }

    #[test]
    fn dst_gap_and_overlap_have_deterministic_boundaries() {
        let schedule =
            DailySchedule::parse("CRON_TZ=Europe/Amsterdam 30 2 * * *").expect("schedule");
        // 2026-03-29 is the spring-forward date in Europe/Amsterdam. The
        // nonexistent 02:30 local time is skipped to the following day.
        let next = schedule.next_after(at(2026, 3, 28, 12, 0)).expect("next");
        assert_eq!(next, at(2026, 3, 30, 0, 30));
        // In the autumn overlap the first 02:30 occurrence is used.
        let next = schedule.next_after(at(2026, 10, 24, 12, 0)).expect("next");
        assert_eq!(next, at(2026, 10, 25, 0, 30));
    }

    #[test]
    fn required_start_skips_a_dst_gap_day() {
        let schedule =
            DailySchedule::parse("CRON_TZ=Europe/Amsterdam 30 2 * * *").expect("schedule");
        let next = next_required_quiet_start(&schedule, 0b1111111, 1, at(2026, 3, 28, 12, 0))
            .expect("next required start");
        assert_eq!(next, at(2026, 3, 30, 0, 30));
    }

    #[test]
    fn required_start_uses_the_first_dst_overlap_occurrence() {
        let schedule =
            DailySchedule::parse("CRON_TZ=Europe/Amsterdam 30 2 * * *").expect("schedule");
        let next = next_required_quiet_start(&schedule, 0b1111111, 1, at(2026, 10, 24, 12, 0))
            .expect("next required start");
        assert_eq!(next, at(2026, 10, 25, 0, 30));
    }

    #[test]
    fn autostart_block_days_use_schedule_local_weekday() {
        let monday = at(2026, 1, 5, 9, 0);
        assert!(autostart_blocked_at(monday, chrono_tz::UTC, 0b0000001));
        assert!(!autostart_blocked_at(monday, chrono_tz::UTC, 0b0000010));
        let next =
            next_start_after("0 9 * * 1", monday, 0b0000001).expect_err("all Mondays blocked");
        assert!(
            next.validations()
                .iter()
                .any(|validation| validation.field == "autostart_schedule")
        );
    }

    #[test]
    fn default_schedule_put_distinguishes_absent_from_explicit_clears() {
        let empty: UpdateUserDefaultScheduleRequest =
            serde_json::from_str("{}").expect("empty merge document");
        assert_eq!(empty, UpdateUserDefaultScheduleRequest::default());
        let cleared: UpdateUserDefaultScheduleRequest = serde_json::from_str(
            r#"{"autostart_schedule":"","ttl_ms":null,
                "apply_to_existing_workspaces":false,"excluded_workspace_ids":[]}"#,
        )
        .expect("explicit clearing document");
        assert_eq!(cleared.autostart_schedule.as_deref(), Some(""));
        assert_eq!(cleared.ttl_ms, Some(None));
        assert_eq!(cleared.apply_to_existing_workspaces, Some(false));
        assert_eq!(cleared.excluded_workspace_ids, Some(Vec::new()));
        // Explicit null on the string, boolean, and list fields is a
        // malformed body, never a silent clear; a wrong TTL type is refused.
        for invalid in [
            r#"{"autostart_schedule":null}"#,
            r#"{"apply_to_existing_workspaces":null}"#,
            r#"{"excluded_workspace_ids":null}"#,
            r#"{"ttl_ms":"1h"}"#,
        ] {
            assert!(
                serde_json::from_str::<UpdateUserDefaultScheduleRequest>(invalid).is_err(),
                "{invalid}"
            );
        }
    }

    #[test]
    fn merge_preserves_omitted_bulk_fields_and_applies_explicit_clears() {
        let excluded = Uuid::now_v7();
        let stored = UserDefaultSchedule {
            autostart_schedule: "CRON_TZ=UTC 30 9 * * 1-5".to_owned(),
            ttl_ms: Some(7_200_000),
            apply_to_existing_workspaces: true,
            excluded_workspace_ids: vec![excluded],
        };
        // The exact older-client body that used to erase the bulk scope:
        // absent fields must be preserved verbatim by the merge.
        let legacy: UpdateUserDefaultScheduleRequest = serde_json::from_str(
            r#"{"autostart_schedule":"0 10 * * *","ttl_ms":3600000}"#,
        )
        .expect("older-client document");
        let legacy_excluded =
            parse_excluded_workspace_ids(&legacy.excluded_workspace_ids).expect("absent list");
        let merged = merge_user_default_schedule(&stored, &legacy, legacy_excluded);
        assert_eq!(merged.autostart_schedule, "0 10 * * *");
        assert_eq!(merged.ttl_ms, Some(3_600_000));
        assert!(merged.apply_to_existing_workspaces, "bulk scope survives");
        assert_eq!(merged.excluded_workspace_ids, vec![excluded], "exclusions survive");
        // Explicit false/empty/null are honored when actually supplied.
        let clears: UpdateUserDefaultScheduleRequest = serde_json::from_str(
            r#"{"apply_to_existing_workspaces":false,"excluded_workspace_ids":[],"ttl_ms":null}"#,
        )
        .expect("explicit clear document");
        let cleared_ids =
            parse_excluded_workspace_ids(&clears.excluded_workspace_ids).expect("empty list");
        let merged = merge_user_default_schedule(&stored, &clears, cleared_ids);
        assert!(!merged.apply_to_existing_workspaces);
        assert!(merged.excluded_workspace_ids.is_empty());
        assert_eq!(merged.ttl_ms, None);
        assert_eq!(merged.autostart_schedule, stored.autostart_schedule);
    }

    #[test]
    fn malformed_excluded_ids_report_every_offender_and_dedupe_valid_ones() {
        let valid = Uuid::now_v7();
        let request: UpdateUserDefaultScheduleRequest = serde_json::from_str(&format!(
            r#"{{"excluded_workspace_ids":["not-a-uuid","{valid}","{valid}","also-bad"]}}"#
        ))
        .expect("document with malformed ids");
        let error =
            parse_excluded_workspace_ids(&request.excluded_workspace_ids).expect_err("malformed");
        let validations = error.validations();
        assert_eq!(validations.len(), 2, "one entry per malformed id");
        assert!(
            validations
                .iter()
                .all(|validation| validation.field == "excluded_workspace_ids")
        );
        let details: String = validations
            .iter()
            .map(|validation| validation.detail.as_str())
            .collect();
        assert!(details.contains("not-a-uuid") && details.contains("also-bad"));
        assert!(!details.contains(&valid.to_string()), "valid id is not an error");
        // Once every id parses, duplicates collapse in first-occurrence order.
        let request: UpdateUserDefaultScheduleRequest = serde_json::from_str(&format!(
            r#"{{"excluded_workspace_ids":["{valid}","{valid}"]}}"#
        ))
        .expect("duplicate ids");
        let parsed = parse_excluded_workspace_ids(&request.excluded_workspace_ids)
            .expect("valid")
            .expect("supplied");
        assert_eq!(parsed, vec![valid]);
    }
}
