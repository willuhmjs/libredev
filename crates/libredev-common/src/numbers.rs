//! Saturating float-to-integer conversions for wire and storage values.
//!
//! Bare `as` casts turn NaN into zero and out-of-range floats into
//! platform-defined garbage; these helpers clamp instead, so a corrupt or
//! hostile float can never smuggle a wrong count, cost, or interval into a
//! database row.

/// Round `value` and clamp it into the `i64` range; NaN maps to `0`.
#[must_use]
pub fn f64_to_i64_saturating(value: f64) -> i64 {
    if value.is_nan() {
        return 0;
    }
    #[allow(clippy::cast_possible_truncation, clippy::cast_precision_loss)]
    // rounded, and bounds are exact powers-of-two
    let clamped = value
        .round()
        .clamp(-9.223_372_036_854_776e18, 9.223_372_036_854_776e18) as i64;
    clamped
}

/// Round `value` and clamp it into the `i32` range; NaN maps to `0`.
#[must_use]
pub fn f64_to_i32_saturating(value: f64) -> i32 {
    if value.is_nan() {
        return 0;
    }
    #[allow(clippy::cast_possible_truncation)] // rounded and range-clamped above
    let clamped = value
        .round()
        .clamp(f64::from(i32::MIN), f64::from(i32::MAX)) as i32;
    clamped
}
