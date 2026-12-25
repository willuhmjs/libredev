//! Shared autostop-deadline target calculation.
//!
//! Initial start builds and activity bumps use different ordinary windows,
//! but both must apply the same autostart refinement: when that ordinary
//! window crosses the next allowed autostart, use `autostart + effective TTL`
//! instead of the ordinary window. Keeping the calculation here prevents the
//! enqueue and usage paths from developing different boundary behavior.
//!
//! The durable `next_start_at` cursor is used when it is still in the future,
//! the template allows autostart, the workspace is not `lock_autostart`, the
//! owner is active, and the cursor is not on a template-blocked day. Missing,
//! stale, or blocked cursors are recomputed with the existing zoned cron and
//! block-day policy. Invalid legacy cron data disables only the refinement; it
//! does not make an otherwise valid build or activity write fail.
//!
//! Deadline-driving durations have a 100-year management ceiling. For
//! non-prebuild workspaces, the policy load applies the same ceiling to
//! legacy/out-of-band rows, so an arithmetic overflow is an explicit error rather
//! than a `None` that silently disables autostop. Prebuilds remain excluded and
//! zero remains the intentional disabled value.

use chrono::{DateTime, Duration, Utc};
use sqlx::{Postgres, Row, Transaction};
use uuid::Uuid;

use super::schedule_policy;

/// Maximum accepted template lifecycle duration: 100 365-day years. This is
/// deliberately far above ordinary TTL/activity windows while keeping every
/// management write and legacy policy load inside chrono's practical deadline
/// arithmetic range. Workspace scheduling updates retain their separate
/// 30-day cap.
pub(crate) const MAX_DEADLINE_DURATION_MS: i64 = 3_153_600_000_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DeadlineWindow {
    /// The ordinary window is the effective workspace/template TTL. A zero
    /// TTL retains the existing "max deadline, or no deadline" behavior.
    InitialTtl,
    /// The ordinary window is the template activity-bump duration.
    ActivityBump(i64),
}

/// Durable scheduling inputs needed by both deadline call sites.
#[derive(Clone, Debug)]
pub(crate) struct DeadlinePolicy {
    ttl_ms: i64,
    activity_bump_ms: i64,
    autostart_cron: Option<String>,
    next_start_at: Option<DateTime<Utc>>,
    autostart_block_days_of_week: u8,
    allow_user_autostart: bool,
    lock_autostart: bool,
    owner_active: bool,
    is_prebuild: bool,
}

fn validate_stored_duration(
    field: &'static str,
    milliseconds: i64,
) -> Result<(), libredev_common::Error> {
    if (0..=MAX_DEADLINE_DURATION_MS).contains(&milliseconds) {
        return Ok(());
    }
    Err(libredev_common::Error::internal(
        "The template contains an invalid deadline duration.",
    )
    .with_detail(format!(
        "{field} must be between 0 and {MAX_DEADLINE_DURATION_MS} ms; found {milliseconds}"
    )))
}

fn db_err(context: &'static str, error: sqlx::Error) -> libredev_common::Error {
    libredev_common::Error::from_source(context, Box::new(error))
}

/// Select the effective TTL without conflating an explicit zero (autostop
/// disabled) with an absent workspace override (inherit the template default).
fn effective_ttl_ms(
    workspace_ttl_ms: Option<i64>,
    template_default_ttl_ms: i64,
    allow_user_autostop: bool,
) -> i64 {
    if allow_user_autostop {
        workspace_ttl_ms.unwrap_or(template_default_ttl_ms)
    } else {
        template_default_ttl_ms
    }
}

/// Load the scheduling policy in the caller's transaction. `None` is used by
/// activity recording for unknown workspaces; enqueue turns it into its normal
/// not-found error.
pub(crate) async fn load_policy_tx(
    tx: &mut Transaction<'_, Postgres>,
    workspace_id: Uuid,
) -> Result<Option<DeadlinePolicy>, libredev_common::Error> {
    let row = sqlx::query(
        "SELECT w.auto_stop_ttl_ms, w.autostart_cron, w.next_start_at, w.is_prebuild,
                w.lock_autostart, t.default_ttl_ms, t.activity_bump_ms,
                t.allow_user_autostop, t.allow_user_autostart,
                t.autostart_block_days_of_week, (u.status = 'active') AS owner_active
         FROM workspaces w
         JOIN templates t ON t.id = w.template_id
         JOIN users u ON u.id = w.owner_id
         WHERE w.id = $1",
    )
    .bind(workspace_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|error| db_err("load workspace deadline policy", error))?;
    let Some(row) = row else {
        return Ok(None);
    };

    let workspace_ttl_ms = row
        .try_get("auto_stop_ttl_ms")
        .map_err(|error| db_err("decode workspace TTL", error))?;
    let template_default_ttl_ms = row
        .try_get("default_ttl_ms")
        .map_err(|error| db_err("decode template TTL", error))?;
    let allow_user_autostop = row
        .try_get("allow_user_autostop")
        .map_err(|error| db_err("decode autostop policy", error))?;
    let activity_bump_ms = row
        .try_get("activity_bump_ms")
        .map_err(|error| db_err("decode activity bump", error))?;
    let autostart_cron = row
        .try_get("autostart_cron")
        .map_err(|error| db_err("decode autostart cron", error))?;
    let next_start_at = row
        .try_get("next_start_at")
        .map_err(|error| db_err("decode next autostart", error))?;
    let allow_user_autostart = row
        .try_get("allow_user_autostart")
        .map_err(|error| db_err("decode autostart policy", error))?;
    let lock_autostart = row
        .try_get("lock_autostart")
        .map_err(|error| db_err("decode autostart lock", error))?;
    let owner_active = row
        .try_get("owner_active")
        .map_err(|error| db_err("decode owner eligibility", error))?;
    let is_prebuild = row
        .try_get("is_prebuild")
        .map_err(|error| db_err("decode prebuild flag", error))?;
    let block_days: i16 = row
        .try_get("autostart_block_days_of_week")
        .map_err(|error| db_err("decode autostart block days", error))?;
    if !(0..=127).contains(&block_days) {
        return Err(libredev_common::Error::internal(
            "The template contains an invalid scheduling policy.",
        ));
    }
    let autostart_block_days_of_week = u8::try_from(block_days).map_err(|_| {
        libredev_common::Error::internal("The template contains an invalid scheduling policy.")
    })?;

    let ttl_ms = effective_ttl_ms(
        workspace_ttl_ms,
        template_default_ttl_ms,
        allow_user_autostop,
    );
    if !is_prebuild {
        validate_stored_duration("effective_ttl_ms", ttl_ms)?;
        validate_stored_duration("activity_bump_ms", activity_bump_ms)?;
    }

    Ok(Some(DeadlinePolicy {
        ttl_ms,
        activity_bump_ms,
        autostart_cron,
        next_start_at,
        autostart_block_days_of_week,
        allow_user_autostart,
        lock_autostart,
        owner_active,
        is_prebuild,
    }))
}

/// Resolve the next allowed start from the durable cursor, falling back to the
/// existing timezone-aware cron/block-day search when the cursor cannot be
/// used. The stored cursor remains authoritative when it is valid; recomputation
/// is only a repair for stale or blocked legacy state.
fn next_allowed_autostart(
    policy: &DeadlinePolicy,
    now: DateTime<Utc>,
) -> Option<DateTime<Utc>> {
    // Mirror scheduler/rules.rs: a cursor is a refinement input only when the
    // live template, workspace lock, and owner all permit an automatic start.
    // lock_autostop is intentionally irrelevant here; suspended-owner immediate
    // autostop remains a separate security rule and is not weakened by this.
    if !policy.allow_user_autostart || policy.lock_autostart || !policy.owner_active {
        return None;
    }
    let cron = policy.autostart_cron.as_deref()?;
    if let Some(next) = policy.next_start_at
        && next > now
    {
        match schedule_policy::autostart_blocked(
            cron,
            next,
            policy.autostart_block_days_of_week,
        ) {
            Ok(false) => return Some(next),
            Ok(true) => {}
            Err(error) => {
                tracing::warn!(%error, "ignoring invalid workspace autostart cron");
                return None;
            }
        }
    }

    match schedule_policy::next_start_after(
        cron,
        now,
        policy.autostart_block_days_of_week,
    ) {
        Ok(next) => Some(next),
        Err(error) => {
            tracing::warn!(%error, "ignoring invalid or fully blocked autostart cron");
            None
        }
    }
}

fn add_milliseconds(at: DateTime<Utc>, milliseconds: i64) -> Option<DateTime<Utc>> {
    let duration = Duration::try_milliseconds(milliseconds.max(0)).ok()?;
    at.checked_add_signed(duration)
}

/// The single target calculation shared by initial enqueue and activity
/// recording. Crossing is strict (`ordinary > autostart`), and the autostart
/// must be in the future; this matches both Coder deadline paths and avoids
/// extending from a stale cursor.
fn calculate_deadline_target(
    now: DateTime<Utc>,
    ttl_ms: i64,
    window: DeadlineWindow,
    next_autostart: Option<DateTime<Utc>>,
    max_deadline_at: Option<DateTime<Utc>>,
) -> Option<DateTime<Utc>> {
    let ordinary = match window {
        DeadlineWindow::InitialTtl if ttl_ms <= 0 => return max_deadline_at,
        DeadlineWindow::InitialTtl => add_milliseconds(now, ttl_ms)?,
        DeadlineWindow::ActivityBump(activity_bump_ms) if activity_bump_ms <= 0 => return None,
        DeadlineWindow::ActivityBump(activity_bump_ms) => {
            add_milliseconds(now, activity_bump_ms)?
        }
    };

    let target = match next_autostart {
        Some(next) if next > now && ordinary > next => {
            add_milliseconds(next, ttl_ms.max(0))?
        }
        _ => ordinary,
    };
    Some(max_deadline_at.map_or(target, |maximum| target.min(maximum)))
}

/// Initial start-build deadline. Prebuilds remain owned by their reconciler.
pub(crate) fn initial_deadline_target(
    now: DateTime<Utc>,
    policy: &DeadlinePolicy,
    max_deadline_at: Option<DateTime<Utc>>,
) -> Option<DateTime<Utc>> {
    if policy.is_prebuild {
        return None;
    }
    calculate_deadline_target(
        now,
        policy.ttl_ms,
        DeadlineWindow::InitialTtl,
        next_allowed_autostart(policy, now),
        max_deadline_at,
    )
}

/// Activity deadline target. The SQL update remains the final monotonicity and
/// current-max-deadline guard because it locks the build row at write time.
pub(crate) fn activity_deadline_target(
    now: DateTime<Utc>,
    policy: &DeadlinePolicy,
) -> Option<DateTime<Utc>> {
    if policy.is_prebuild {
        return None;
    }
    calculate_deadline_target(
        now,
        policy.ttl_ms,
        DeadlineWindow::ActivityBump(policy.activity_bump_ms),
        next_allowed_autostart(policy, now),
        None,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn at(hour: u32, minute: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 1, 1, hour, minute, 0)
            .single()
            .expect("valid timestamp")
    }

    fn policy(
        ttl_ms: i64,
        activity_bump_ms: i64,
        autostart_cron: Option<&str>,
        next_start_at: Option<DateTime<Utc>>,
    ) -> DeadlinePolicy {
        DeadlinePolicy {
            ttl_ms,
            activity_bump_ms,
            autostart_cron: autostart_cron.map(str::to_owned),
            next_start_at,
            autostart_block_days_of_week: 0,
            allow_user_autostart: true,
            lock_autostart: false,
            owner_active: true,
            is_prebuild: false,
        }
    }

    #[test]
    fn initial_target_crosses_only_a_future_autostart() {
        let now = at(0, 0);
        let ttl_ms = Duration::hours(8).num_milliseconds();
        let next = now + Duration::minutes(30);
        assert_eq!(
            calculate_deadline_target(
                now,
                ttl_ms,
                DeadlineWindow::InitialTtl,
                Some(next),
                None,
            ),
            Some(now + Duration::hours(8) + Duration::minutes(30)),
            "a crossing target is next autostart plus the full TTL"
        );

        for next in [None, Some(now - Duration::minutes(1))] {
            assert_eq!(
                calculate_deadline_target(
                    now,
                    ttl_ms,
                    DeadlineWindow::InitialTtl,
                    next,
                    None,
                ),
                Some(now + Duration::hours(8)),
                "past or absent autostart leaves the ordinary target unchanged"
            );
        }
        assert_eq!(
            calculate_deadline_target(
                now,
                ttl_ms,
                DeadlineWindow::InitialTtl,
                Some(now + Duration::hours(8)),
                None,
            ),
            Some(now + Duration::hours(8)),
            "touching the boundary is not crossing it"
        );
        assert_eq!(
            calculate_deadline_target(
                now,
                ttl_ms,
                DeadlineWindow::InitialTtl,
                Some(now + Duration::hours(9)),
                None,
            ),
            Some(now + Duration::hours(8))
        );
    }

    #[test]
    fn activity_crossing_uses_full_ttl_and_eight_hour_example() {
        let now = at(0, 0);
        let next = now + Duration::minutes(30);
        assert_eq!(
            calculate_deadline_target(
                now,
                Duration::hours(8).num_milliseconds(),
                DeadlineWindow::ActivityBump(Duration::hours(1).num_milliseconds()),
                Some(next),
                None,
            ),
            Some(now + Duration::hours(8) + Duration::minutes(30)),
            "one-hour activity window plus a 30-minute crossing becomes an 8.5-hour bump"
        );
        assert_eq!(
            calculate_deadline_target(
                now,
                Duration::hours(8).num_milliseconds(),
                DeadlineWindow::ActivityBump(Duration::hours(1).num_milliseconds()),
                Some(now + Duration::hours(2)),
                None,
            ),
            Some(now + Duration::hours(1)),
            "a non-crossing activity bump stays at the ordinary window"
        );
        assert_eq!(
            calculate_deadline_target(
                now,
                Duration::hours(8).num_milliseconds(),
                DeadlineWindow::ActivityBump(Duration::hours(1).num_milliseconds()),
                Some(now - Duration::minutes(1)),
                None,
            ),
            Some(now + Duration::hours(1))
        );
    }

    #[test]
    fn stale_cursor_is_repaired_and_absent_cron_is_ignored() {
        let now = Utc
            .with_ymd_and_hms(2026, 1, 1, 8, 0, 0)
            .single()
            .expect("valid timestamp");
        let stale = policy(
            Duration::hours(2).num_milliseconds(),
            Duration::hours(1).num_milliseconds(),
            Some("0 9 * * *"),
            Some(now - Duration::hours(1)),
        );
        assert_eq!(
            initial_deadline_target(now, &stale, None),
            Some(
                Utc.with_ymd_and_hms(2026, 1, 1, 11, 0, 0)
                    .single()
                    .expect("valid timestamp")
            ),
            "the next 09:00 start is repaired before applying the crossing rule"
        );

        let no_cron = policy(
            Duration::hours(2).num_milliseconds(),
            Duration::hours(1).num_milliseconds(),
            None,
            Some(now + Duration::hours(1)),
        );
        assert_eq!(
            initial_deadline_target(now, &no_cron, None),
            Some(now + Duration::hours(2)),
            "a cursor without an autostart cron cannot trigger the refinement"
        );
    }

    #[test]
    fn blocked_day_and_timezone_are_recomputed() {
        // Monday 09:00 in Europe/Amsterdam is 08:00 UTC. Monday is blocked,
        // so the durable cursor is skipped in favor of Tuesday's allowed start.
        let now = Utc
            .with_ymd_and_hms(2026, 1, 5, 7, 0, 0)
            .single()
            .expect("valid timestamp");
        let monday = Utc
            .with_ymd_and_hms(2026, 1, 5, 8, 0, 0)
            .single()
            .expect("valid timestamp");
        let mut policy = policy(
            Duration::hours(2).num_milliseconds(),
            Duration::hours(1).num_milliseconds(),
            Some("CRON_TZ=Europe/Amsterdam 0 9 * * *"),
            Some(monday),
        );
        policy.autostart_block_days_of_week = 0b0000001;
        assert_eq!(
            initial_deadline_target(now, &policy, None),
            Some(
                Utc.with_ymd_and_hms(2026, 1, 6, 10, 0, 0)
                    .single()
                    .expect("valid timestamp")
            ),
            "Tuesday 09:00 local plus two hours"
        );
    }

    #[test]
    fn ttl_selection_distinguishes_inherited_and_disabled_values() {
        let workspace = Some(Duration::hours(2).num_milliseconds());
        let template = Duration::hours(1).num_milliseconds();
        assert_eq!(
            effective_ttl_ms(workspace, template, true),
            Duration::hours(2).num_milliseconds()
        );
        assert_eq!(effective_ttl_ms(None, template, true), template);
        assert_eq!(effective_ttl_ms(workspace, template, false), template);
        assert_eq!(effective_ttl_ms(Some(0), template, true), 0);
    }

    #[test]
    fn max_deadline_caps_and_zero_ttl_keep_existing_contract() {
        let now = at(0, 0);
        let maximum = now + Duration::hours(4);
        assert_eq!(
            calculate_deadline_target(
                now,
                Duration::hours(8).num_milliseconds(),
                DeadlineWindow::InitialTtl,
                Some(now + Duration::minutes(30)),
                Some(maximum),
            ),
            Some(maximum)
        );
        assert_eq!(
            calculate_deadline_target(now, 0, DeadlineWindow::InitialTtl, None, Some(maximum)),
            Some(maximum),
            "zero TTL with a quiet-hours cap still uses the cap"
        );
        assert_eq!(
            calculate_deadline_target(now, 0, DeadlineWindow::InitialTtl, None, None),
            None
        );
        assert_eq!(
            calculate_deadline_target(
                now,
                Duration::hours(8).num_milliseconds(),
                DeadlineWindow::ActivityBump(0),
                None,
                Some(maximum),
            ),
            None,
            "disabled activity bumps never create a deadline"
        );
    }

    #[test]
    fn enqueue_and_activity_wrappers_share_crossing_calculation() {
        let now = Utc
            .with_ymd_and_hms(2026, 1, 1, 8, 0, 0)
            .single()
            .expect("valid timestamp");
        let next = Utc
            .with_ymd_and_hms(2026, 1, 1, 9, 0, 0)
            .single()
            .expect("valid timestamp");
        let window = Duration::hours(2).num_milliseconds();
        let policy = policy(window, window, Some("0 9 * * *"), Some(next));
        assert_eq!(
            initial_deadline_target(now, &policy, None),
            activity_deadline_target(now, &policy),
            "both call sites use the same next-autostart + TTL target"
        );
        assert_eq!(
            activity_deadline_target(now, &policy),
            Some(next + Duration::hours(2))
        );
    }

    #[test]
    fn autostart_refinement_requires_live_scheduler_eligibility() {
        let now = at(0, 0);
        let next = now + Duration::minutes(30);
        let ttl_ms = Duration::hours(8).num_milliseconds();
        let activity_bump_ms = Duration::hours(1).num_milliseconds();
        let base = policy(
            ttl_ms,
            activity_bump_ms,
            Some("0 9 * * *"),
            Some(next),
        );
        assert_eq!(
            initial_deadline_target(now, &base, None),
            Some(next + Duration::hours(8))
        );

        let mutations: [(&str, fn(&mut DeadlinePolicy)); 3] = [
            ("template disallows autostart", |policy| {
                policy.allow_user_autostart = false;
            }),
            ("workspace autostart is locked", |policy| {
                policy.lock_autostart = true;
            }),
            ("owner is not active", |policy| {
                policy.owner_active = false;
            }),
        ];
        for (name, mutate) in mutations {
            let mut restricted = base.clone();
            mutate(&mut restricted);
            assert_eq!(next_allowed_autostart(&restricted, now), None, "{name}");
            assert_eq!(
                initial_deadline_target(now, &restricted, None),
                Some(now + Duration::hours(8)),
                "{name}: initial enqueue keeps the ordinary window"
            );
            assert_eq!(
                activity_deadline_target(now, &restricted),
                Some(now + Duration::hours(1)),
                "{name}: activity keeps the ordinary window"
            );
        }
    }

    #[test]
    fn stored_duration_overflow_is_an_error_not_a_disabled_deadline() {
        assert!(validate_stored_duration("default_ttl_ms", 0).is_ok());
        assert!(validate_stored_duration("default_ttl_ms", MAX_DEADLINE_DURATION_MS).is_ok());
        for value in [-1, MAX_DEADLINE_DURATION_MS + 1, i64::MAX] {
            assert!(
                validate_stored_duration("default_ttl_ms", value).is_err(),
                "{value} must not collapse into None"
            );
            assert!(
                validate_stored_duration("activity_bump_ms", value).is_err(),
                "{value} must not collapse into no activity target"
            );
        }
    }

    #[test]
    fn prebuilds_do_not_get_deadline_targets() {
        let now = at(0, 0);
        let mut policy = policy(
            Duration::hours(1).num_milliseconds(),
            Duration::hours(1).num_milliseconds(),
            None,
            None,
        );
        policy.is_prebuild = true;
        policy.ttl_ms = i64::MAX;
        policy.activity_bump_ms = i64::MAX;
        assert_eq!(initial_deadline_target(now, &policy, None), None);
        assert_eq!(activity_deadline_target(now, &policy), None);
    }
}
