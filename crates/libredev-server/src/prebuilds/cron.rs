//! Minimal five-field cron parser shared by prebuild pools and workspace
//! autostart scheduling.
//!
//! Deliberately small: the dependency tree carries no cron parser, and a pool
//! schedule only needs "is now inside the window". Supported syntax per field:
//! `*`, lists (`1,2,3`), ranges (`1-5`), and steps (`* /5`, `1-30/2`, `5/10`).
//! Day-of-week accepts 0-7 with 7 normalising to 0 (Sunday).
//!
//! `CronSpec::matches` evaluates UTC fields for the workspace policy's zoned
//! next-occurrence search. Prebuild pools use `matches_zoned`, which evaluates
//! the same fields after converting the instant to their configured IANA zone.
//! Nonexistent local times (DST gaps) never match; ambiguous local times use
//! their first occurrence, matching the workspace scheduling policy.

use std::collections::BTreeSet;
use std::str::FromStr;

use chrono::{
    DateTime, Datelike, Duration, DurationRound, NaiveDate, NaiveDateTime, TimeZone, Timelike, Utc,
};
use chrono_tz::Tz;

/// Error text for a schedule the parser rejects. Carried into API errors.
#[derive(Debug)]
pub(crate) struct CronParseError(pub String);

/// Error text for a timezone the `chrono-tz` database does not recognize.
#[derive(Debug)]
pub(crate) struct TimezoneParseError(pub String);

/// The result of evaluating a stored pool schedule. Invalid cron retains the
/// reconciler's historical open-window fallback; invalid timezones do not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ScheduleWindow {
    Open,
    Closed,
    InvalidCron,
    InvalidTimezone,
}

/// Resolve an IANA name through the same timezone database as workspace
/// scheduling. Empty stored values are a legacy UTC default; API writes
/// normalize their empty value to `UTC` before calling this helper.
pub(crate) fn parse_timezone(timezone: &str) -> Result<Tz, TimezoneParseError> {
    let name = if timezone.is_empty() { "UTC" } else { timezone };
    Tz::from_str(name)
        .map_err(|_| TimezoneParseError(format!("{name:?} is not a valid IANA timezone name")))
}

/// Evaluate a stored cron/timezone pair without ever falling back to UTC for
/// an invalid zone. An empty cron is always open, but its stored zone is still
/// validated so a corrupt row becomes visible rather than silently running.
pub(crate) fn schedule_window(cron: &str, timezone: &str, now: DateTime<Utc>) -> ScheduleWindow {
    let Ok(timezone) = parse_timezone(timezone) else {
        return ScheduleWindow::InvalidTimezone;
    };
    if cron.is_empty() {
        return ScheduleWindow::Open;
    }
    match CronSpec::parse(cron) {
        Ok(spec) if spec.matches_zoned(now, timezone) => ScheduleWindow::Open,
        Ok(_) => ScheduleWindow::Closed,
        Err(_) => ScheduleWindow::InvalidCron,
    }
}

/// One parsed cron field. `any` (a bare `*` with no step) matches every
/// value; the classic day-of-month/day-of-week union rule needs to tell a
/// restricted field from an unrestricted one, which a full value set cannot.
#[derive(Debug, Clone, PartialEq, Eq)]
struct FieldSet {
    any: bool,
    values: BTreeSet<u32>,
}

impl FieldSet {
    fn matches(&self, value: u32) -> bool {
        self.any || self.values.contains(&value)
    }
}

/// A parsed five-field schedule: minute, hour, day of month, month, day of
/// week, evaluated against UTC instants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CronSpec {
    minute: FieldSet,
    hour: FieldSet,
    day_of_month: FieldSet,
    month: FieldSet,
    day_of_week: FieldSet,
}

impl CronSpec {
    /// Parses a five-field schedule. The error message names the offending
    /// field so pool writes can surface it directly.
    pub(crate) fn parse(expression: &str) -> Result<Self, CronParseError> {
        let parts: Vec<&str> = expression.split_whitespace().collect();
        if parts.len() != 5 {
            return Err(CronParseError(format!(
                "schedule must have exactly 5 fields (minute hour day-of-month month day-of-week), found {}",
                parts.len()
            )));
        }
        // (name, min, max) per positional field.
        let bounds = [
            ("minute", 0u32, 59u32),
            ("hour", 0, 23),
            ("day of month", 1, 31),
            ("month", 1, 12),
            ("day of week", 0, 7),
        ];
        let mut fields = Vec::with_capacity(5);
        for (part, (name, min, max)) in parts.iter().zip(bounds) {
            fields.push(parse_field(part, name, min, max)?);
        }
        Ok(Self {
            minute: fields.remove(0),
            hour: fields.remove(0),
            day_of_month: fields.remove(0),
            month: fields.remove(0),
            day_of_week: normalize_dow(fields.remove(0)),
        })
    }

    /// True when `when` falls inside the schedule window. Minute resolution:
    /// schedules gate whole minutes, matching sweep-cadence usage.
    pub(crate) fn matches(&self, when: DateTime<Utc>) -> bool {
        self.matches_local(when.naive_utc())
    }

    /// True when `when` falls inside the window in `timezone`. Conversion is
    /// done from the instant to local fields, never by treating the zone name
    /// as UTC. For a repeated local time, only the first occurrence matches;
    /// this is the same deterministic overlap rule as `schedule_policy`.
    pub(crate) fn matches_zoned(&self, when: DateTime<Utc>, timezone: Tz) -> bool {
        let local = when.with_timezone(&timezone).naive_local();
        // `local` retains seconds and nanoseconds, so this compares the exact
        // instant while `matches_local` deliberately gates at minute resolution.
        // The first-occurrence rule still excludes the second overlap instant.
        self.matches_local(local)
            && local_to_utc(local, timezone).is_some_and(|candidate| candidate == when)
    }

    fn matches_local(&self, when: NaiveDateTime) -> bool {
        self.minute.matches(when.minute())
            && self.hour.matches(when.hour())
            && self.date_matches(when.date())
    }

    /// First matching minute strictly after `after`. Searching by date rather
    /// than by minute keeps sparse schedules inexpensive; the eight-year
    /// horizon includes the longest possible gap between leap days (including
    /// a non-leap century). `None` means the expression has no possible date
    /// in that horizon, such as February 31.
    pub(crate) fn next_after(&self, after: DateTime<Utc>) -> Option<DateTime<Utc>> {
        let start = after.duration_trunc(Duration::minutes(1)).ok()? + Duration::minutes(1);
        let mut date = start.date_naive();
        for _ in 0..(366 * 8 + 2) {
            if self.date_matches(date) {
                for hour in &self.hour.values {
                    for minute in &self.minute.values {
                        let Some(candidate) = date.and_hms_opt(*hour, *minute, 0) else {
                            continue;
                        };
                        let candidate = candidate.and_utc();
                        if candidate >= start {
                            return Some(candidate);
                        }
                    }
                }
            }
            date = date.succ_opt()?;
        }
        None
    }

    fn date_matches(&self, date: NaiveDate) -> bool {
        if !self.month.matches(date.month()) {
            return false;
        }
        let dom_hit = self.day_of_month.matches(date.day());
        let weekday_hit = self
            .day_of_week
            .matches(date.weekday().num_days_from_sunday());
        // Classic cron union rule: when both day fields are restricted, a
        // date matches if EITHER hits; otherwise both must (and an
        // unrestricted field always hits).
        if self.day_of_month.any && self.day_of_week.any {
            true
        } else if !self.day_of_month.any && !self.day_of_week.any {
            dom_hit || weekday_hit
        } else {
            dom_hit && weekday_hit
        }
    }
}

/// Resolve a local cron field set using the workspace policy's overlap rule:
/// the first occurrence wins and a DST gap has no representing instant.
fn local_to_utc(local: NaiveDateTime, timezone: Tz) -> Option<DateTime<Utc>> {
    match timezone.from_local_datetime(&local) {
        chrono::LocalResult::Single(value) => Some(value.with_timezone(&Utc)),
        chrono::LocalResult::Ambiguous(first, _) => Some(first.with_timezone(&Utc)),
        chrono::LocalResult::None => None,
    }
}

/// Day-of-week is the one field where two spellings of a value are legal
/// (0 and 7 both mean Sunday).
fn normalize_dow(mut field: FieldSet) -> FieldSet {
    if field.values.remove(&7) {
        field.values.insert(0);
    }
    field
}

fn parse_field(part: &str, name: &str, min: u32, max: u32) -> Result<FieldSet, CronParseError> {
    let mut out = BTreeSet::new();
    let mut any = false;
    for item in part.split(',') {
        if item.is_empty() {
            return Err(CronParseError(format!(
                "{name}: empty list element in {part:?}"
            )));
        }
        let (base, step) = match item.split_once('/') {
            Some((base, step)) => (base, Some(step)),
            None => (item, None),
        };
        let step = match step {
            Some(step) => {
                let step: u32 = step.parse().map_err(|_| {
                    CronParseError(format!("{name}: invalid step {step:?} in {part:?}"))
                })?;
                if step == 0 {
                    return Err(CronParseError(format!("{name}: step must be positive")));
                }
                step
            }
            None => 1,
        };
        // `*` spans the field range; `a` is the single value a; `a-b` is a
        // range; `a/n` runs from a to the field maximum stepping by n.
        let (start, end) = if base == "*" {
            if step == 1 {
                any = true;
            }
            (min, max)
        } else if let Some((start, end)) = base.split_once('-') {
            (
                parse_value(start, name, min, max, part)?,
                parse_value(end, name, min, max, part)?,
            )
        } else {
            let value = parse_value(base, name, min, max, part)?;
            if step == 1 {
                (value, value)
            } else {
                (value, max)
            }
        };
        if start > end {
            return Err(CronParseError(format!(
                "{name}: range start {start} is after end {end} in {part:?}"
            )));
        }
        out.extend((start..=end).step_by(step as usize));
    }
    if out.is_empty() {
        return Err(CronParseError(format!("{name}: matches no values")));
    }
    Ok(FieldSet {
        any: any && out.len() == (max - min + 1) as usize,
        values: out,
    })
}

fn parse_value(
    raw: &str,
    name: &str,
    min: u32,
    max: u32,
    part: &str,
) -> Result<u32, CronParseError> {
    let value: u32 = raw
        .parse()
        .map_err(|_| CronParseError(format!("{name}: invalid value {raw:?} in {part:?}")))?;
    if value < min || value > max {
        return Err(CronParseError(format!(
            "{name}: value {value} outside {min}..={max}"
        )));
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{Duration, TimeZone, Utc};

    fn at(y: i32, mo: u32, d: u32, h: u32, mi: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(y, mo, d, h, mi, 0).unwrap()
    }

    #[test]
    fn parses_and_matches_simple_expressions() {
        // Every day at 09:30.
        let spec = CronSpec::parse("30 9 * * *").expect("valid");
        assert!(spec.matches(at(2026, 12, 21, 9, 30)));
        assert!(!spec.matches(at(2026, 12, 21, 9, 31)));
        assert!(!spec.matches(at(2026, 12, 21, 10, 30)));

        // Step field: every 15 minutes during 8..18 on weekdays.
        let spec = CronSpec::parse("*/15 8-17 * * 1-5").expect("valid");
        let monday_9_45 = at(2026, 12, 21, 9, 45); // Monday
        assert!(spec.matches(monday_9_45));
        assert!(spec.matches(at(2026, 12, 21, 8, 0)));
        assert!(!spec.matches(at(2026, 12, 21, 18, 0)));
        let sunday = at(2026, 12, 20, 9, 45); // Sunday (dow 0)
        assert!(!spec.matches(sunday));
    }

    #[test]
    fn dow_seven_is_sunday_and_lists_and_steps_parse() {
        let seven = CronSpec::parse("0 0 * * 7").expect("valid");
        let zero = CronSpec::parse("0 0 * * 0").expect("valid");
        let sunday = at(2026, 12, 20, 0, 0);
        assert_eq!(seven.matches(sunday), zero.matches(sunday));
        assert!(zero.matches(sunday));

        assert!(CronSpec::parse("0,30 0 1,15 1 0").is_ok());
        assert!(CronSpec::parse("5/10 * * * *").is_ok());
    }

    #[test]
    fn rejects_malformed_expressions() {
        for bad in [
            "* * * *",      // too few fields
            "* * * * * *",  // too many
            "60 * * * *",   // minute out of range
            "* 24 * * *",   // hour out of range
            "*/0 * * * *",  // zero step
            "5-1 * * * *",  // inverted range
            "a * * * *",    // not a number
            "* * * * 8",    // dow out of range
            "1,,2 * * * *", // empty list element
        ] {
            assert!(CronSpec::parse(bad).is_err(), "{bad:?} must not parse");
        }
    }

    #[test]
    fn finds_the_next_minute_without_scanning_every_minute() {
        let spec = CronSpec::parse("30 9 * * 1-5").expect("valid");
        let friday = at(2026, 12, 18, 9, 30);
        assert_eq!(
            spec.next_after(friday),
            Some(at(2026, 12, 21, 9, 30)),
            "the next match is strictly after the current matching minute"
        );
        assert_eq!(spec.next_after(at(2026, 12, 18, 9, 29)), Some(friday));

        let leap = CronSpec::parse("0 0 29 2 *").expect("valid");
        assert_eq!(
            leap.next_after(at(2096, 3, 1, 0, 0)),
            Some(at(2104, 2, 29, 0, 0)),
            "the horizon crosses the non-leap year 2100"
        );
        assert_eq!(
            CronSpec::parse("0 0 31 2 *")
                .expect("valid")
                .next_after(at(2026, 1, 1, 0, 0)),
            None
        );
    }

    #[test]
    fn timezone_validation_uses_the_iana_database() {
        assert_eq!(parse_timezone("UTC").expect("UTC").name(), "UTC");
        assert_eq!(
            parse_timezone("Europe/Amsterdam")
                .expect("IANA zone")
                .name(),
            "Europe/Amsterdam"
        );
        assert_eq!(
            parse_timezone("Etc/GMT+2").expect("offset zone").name(),
            "Etc/GMT+2"
        );
        // Empty stored rows predate the explicit default and remain UTC.
        assert_eq!(parse_timezone("").expect("legacy default").name(), "UTC");
        for invalid in [
            "Europe Amsterdam",
            "Europe/Amsterdam/Nope",
            "12:00",
            "+02:00",
            "UTC+02:00",
            "Not/AZone",
        ] {
            assert!(
                parse_timezone(invalid).is_err(),
                "{invalid:?} must not parse"
            );
        }
    }

    #[test]
    fn zoned_matching_honors_iana_and_fixed_offset_zones() {
        let spec = CronSpec::parse("0 9 * * *").expect("valid");
        let amsterdam = parse_timezone("Europe/Amsterdam").expect("zone");
        // 09:00 in Amsterdam in December is 08:00 UTC, not 09:00 UTC.
        assert!(spec.matches_zoned(at(2026, 12, 21, 8, 0), amsterdam));
        assert!(spec.matches_zoned(at(2026, 12, 21, 8, 0) + Duration::seconds(30), amsterdam));
        assert!(!spec.matches_zoned(at(2026, 12, 21, 9, 0), amsterdam));

        // Etc/GMT+2 is UTC-02:00 (the sign is intentionally reversed).
        let offset = parse_timezone("Etc/GMT+2").expect("offset zone");
        assert!(spec.matches_zoned(at(2026, 12, 21, 11, 0), offset));
        assert!(!spec.matches_zoned(at(2026, 12, 21, 9, 0), offset));
    }

    #[test]
    fn dst_gap_is_skipped_without_shifting_to_another_local_time() {
        let spec = CronSpec::parse("30 2 * * *").expect("valid");
        let amsterdam = parse_timezone("Europe/Amsterdam").expect("zone");
        // On 2026-03-29 Amsterdam jumps from 02:00 to 03:00. There is no
        // instant whose local fields are 02:30, so the schedule is skipped.
        assert!(!spec.matches_zoned(at(2026, 3, 29, 0, 30), amsterdam)); // 01:30 CET
        assert!(!spec.matches_zoned(at(2026, 3, 29, 1, 30), amsterdam)); // 03:30 CEST
        assert!(spec.matches_zoned(at(2026, 3, 30, 0, 30), amsterdam));
    }

    #[test]
    fn dst_overlap_uses_only_the_first_occurrence() {
        let spec = CronSpec::parse("30 2 * * *").expect("valid");
        let amsterdam = parse_timezone("Europe/Amsterdam").expect("zone");
        // 2026-10-25 repeats 02:30: first at 00:30 UTC (CEST), then at
        // 01:30 UTC (CET). The workspace policy chooses the first only.
        assert!(spec.matches_zoned(at(2026, 10, 25, 0, 30), amsterdam));
        assert!(spec.matches_zoned(at(2026, 10, 25, 0, 30) + Duration::seconds(30), amsterdam));
        assert!(!spec.matches_zoned(at(2026, 10, 25, 1, 30), amsterdam));
        assert!(spec.matches_zoned(at(2026, 10, 26, 1, 30), amsterdam));
    }

    #[test]
    fn invalid_stored_zone_is_not_an_open_or_utc_window() {
        let now = at(2026, 12, 21, 9, 0);
        assert_eq!(
            schedule_window("0 9 * * *", "Not/AZone", now),
            ScheduleWindow::InvalidTimezone
        );
        assert_eq!(
            schedule_window("", "Not/AZone", now),
            ScheduleWindow::InvalidTimezone
        );
        assert_eq!(
            schedule_window("not a cron", "UTC", now),
            ScheduleWindow::InvalidCron
        );
    }
}
