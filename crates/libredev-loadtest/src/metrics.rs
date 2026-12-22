//! Metric collection and percentile aggregation for scenario runs.
//!
//! Scenarios record latency samples in seconds and counter observations
//! under stable `snake_case` series names; the report embeds the summary
//! (`count/min/mean/p50/p99/max`) for each series so a result JSON is
//! self-describing raw evidence next to its threshold.

use serde::Serialize;
use std::collections::BTreeMap;

/// Aggregated view of one metric series (all values f64, seconds or counts
/// as documented per series).
#[derive(Debug, Clone, Serialize)]
pub struct MetricSummary {
    pub count: u64,
    pub min: f64,
    pub mean: f64,
    pub p50: f64,
    pub p99: f64,
    pub max: f64,
}

/// Nearest-rank percentile (`p` in 0..=100) over a sorted slice.
#[must_use]
pub fn percentile(sorted: &[f64], p: f64) -> Option<f64> {
    let n = sorted.len();
    if n == 0 {
        return None;
    }
    let rank = (p / 100.0 * n as f64).ceil().max(1.0) as usize;
    sorted.get(rank - 1).copied()
}

/// Summarize unsorted samples; sorts a local copy.
#[must_use]
pub fn summarize(values: &[f64]) -> Option<MetricSummary> {
    if values.is_empty() {
        return None;
    }
    let mut sorted = values.to_vec();
    sorted.sort_by(f64::total_cmp);
    let sum: f64 = sorted.iter().sum();
    Some(MetricSummary {
        count: sorted.len() as u64,
        min: sorted[0],
        mean: sum / sorted.len() as f64,
        p50: percentile(&sorted, 50.0)?,
        p99: percentile(&sorted, 99.0)?,
        max: sorted[sorted.len() - 1],
    })
}

/// p99 of unsorted samples, the single accessor scenarios need most for
/// threshold checks.
#[must_use]
pub fn p99(values: &[f64]) -> Option<f64> {
    let mut sorted = values.to_vec();
    sorted.sort_by(f64::total_cmp);
    percentile(&sorted, 99.0)
}

/// Named f64 series collected during one scenario.
#[derive(Debug, Default)]
pub struct MetricSet {
    series: BTreeMap<String, Vec<f64>>,
}

impl MetricSet {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record(&mut self, name: &str, value: f64) {
        self.series.entry(name.to_owned()).or_default().push(value);
    }

    pub fn record_all(&mut self, name: &str, values: &[f64]) {
        self.series
            .entry(name.to_owned())
            .or_default()
            .extend_from_slice(values);
    }

    /// Merge another set (used when a scenario embeds a sub-run).
    pub fn merge(&mut self, other: MetricSet) {
        for (name, values) in other.series {
            self.series.entry(name).or_default().extend(values);
        }
    }

    #[must_use]
    pub fn values(&self, name: &str) -> &[f64] {
        self.series.get(name).map_or(&[], Vec::as_slice)
    }

    #[must_use]
    pub fn summarize(&self) -> BTreeMap<String, MetricSummary> {
        self.series
            .iter()
            .filter_map(|(name, values)| summarize(values).map(|s| (name.clone(), s)))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nearest_rank_percentiles() {
        let values: Vec<f64> = (1..=100).map(f64::from).collect();
        assert_eq!(percentile(&values, 50.0), Some(50.0));
        assert_eq!(percentile(&values, 99.0), Some(99.0));
        assert_eq!(percentile(&values, 100.0), Some(100.0));
        assert_eq!(percentile(&[], 99.0), None);
        assert_eq!(percentile(&[7.0], 1.0), Some(7.0));
    }

    #[test]
    fn summary_reports_count_and_bounds() {
        let summary = summarize(&[3.0, 1.0, 2.0]).expect("non-empty");
        assert_eq!(summary.count, 3);
        assert!((summary.min - 1.0).abs() < f64::EPSILON);
        assert!((summary.max - 3.0).abs() < f64::EPSILON);
        assert!((summary.mean - 2.0).abs() < f64::EPSILON);
        assert!(summarize(&[]).is_none());
    }

    #[test]
    fn p99_sorts_unsorted_input() {
        // Nearest-rank: unsorted indexing would land on 99.5 here; the
        // maximum proves the sort was applied.
        assert_eq!(p99(&[100.0, 1.0, 99.5]), Some(100.0));
        assert_eq!(p99(&[]), None);
    }

    #[test]
    fn merge_combines_series() {
        let mut left = MetricSet::new();
        left.record("latency_s", 1.0);
        let mut right = MetricSet::new();
        right.record("latency_s", 2.0);
        right.record("count", 5.0);
        left.merge(right);
        assert_eq!(left.values("latency_s"), &[1.0, 2.0]);
        assert_eq!(left.summarize().len(), 2);
    }
}
