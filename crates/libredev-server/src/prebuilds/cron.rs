//! Minimal five-field cron matcher for prebuild pool schedules.
//!
//! Deliberately small: the dependency tree carries no cron parser and no
//! timezone database, and a pool schedule only needs "is now inside the
//! window". Supported syntax per field: `*`, lists (`1,2,3`), ranges
//! (`1-5`), and steps (`* /5`, `1-30/2`, `5/10`). Day-of-week accepts 0-7
//! with 7 normalising to 0 (Sunday).
//!
//! Timezone scope: matching is UTC only. A pool row may store an IANA zone
//! (validated syntactically at the API boundary), but until a timezone
//! database joins the tree the reconciler evaluates non-UTC zones as UTC
//! and logs a warning. The field exists so rows do not need a migration
//! when resolution lands.

use std::collections::BTreeSet;

use chrono::{DateTime, Datelike, Timelike};

/// Error text for a schedule the parser rejects. Carried into API errors.
#[derive(Debug)]
pub(crate) struct CronParseError(pub String);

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
    pub(crate) fn matches(&self, when: DateTime<chrono::Utc>) -> bool {
        let dom_hit = self.day_of_month.matches(when.day());
        let weekday_hit = self
            .day_of_week
            .matches(when.weekday().num_days_from_sunday());
        // Classic cron union rule: when both day fields are restricted, a
        // date matches if EITHER hits; otherwise both must (and an
        // unrestricted field always hits).
        let day_ok = if self.day_of_month.any && self.day_of_week.any {
            true
        } else if !self.day_of_month.any && !self.day_of_week.any {
            dom_hit || weekday_hit
        } else {
            dom_hit && weekday_hit
        };
        self.minute.matches(when.minute())
            && self.hour.matches(when.hour())
            && self.month.matches(when.month())
            && day_ok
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

/// Validates the *shape* of an IANA timezone name at the API boundary.
/// Accepting the shape and resolving it as UTC (with a reconciler warning)
/// is preferable to rejecting the feature outright: rows written today
/// stay valid when a timezone database joins the tree.
pub(crate) fn timezone_shape_ok(timezone: &str) -> bool {
    if timezone.eq_ignore_ascii_case("UTC") || timezone.eq_ignore_ascii_case("GMT") {
        return true;
    }
    // IANA names are letters, digits, `_`, `+`, `-` and `/` separators,
    // starting with a letter (e.g. `Europe/Amsterdam`, `Etc/GMT+2`). The
    // `/` requirement also rejects bare abbreviations like `CET`, which
    // would otherwise silently resolve with the wrong offset semantics.
    timezone.contains('/')
        && timezone.len() <= 64
        && timezone.chars().all(|c| {
            c.is_ascii_alphabetic() || c.is_ascii_digit() || matches!(c, '_' | '+' | '-' | '/')
        })
        && timezone
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic())
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{TimeZone, Utc};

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
    fn timezone_shape_validation() {
        assert!(timezone_shape_ok("UTC"));
        assert!(timezone_shape_ok("Europe/Amsterdam"));
        assert!(timezone_shape_ok("Etc/GMT+2"));
        assert!(!timezone_shape_ok(""));
        assert!(!timezone_shape_ok("Europe Amsterdam"));
        assert!(!timezone_shape_ok("12:00"));
        // A single bare word without a separator is not accepted: too easy
        // to confuse with typos, and the resolvable zones all use `/`.
        assert!(!timezone_shape_ok("CET"));
    }
}
