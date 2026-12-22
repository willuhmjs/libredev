//! Pure scenario planning helpers: workload sizing, victim selection,
//! stream assignment, byte-continuity math, and the per-scenario time
//! budget. Everything here is deterministic and network-free.

use crate::config::ScenarioParams;
use std::time::Duration;

/// Byte-continuity verdict over `(id, payload_len)` frames in receive
/// order. Ids are byte offsets for log streams; a frame starting past the
/// expected offset is a gap (lost bytes), before it an overlap (duplicate
/// delivery).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Continuity {
    pub gaps: u64,
    pub overlaps: u64,
    pub bytes: u64,
}

impl Continuity {
    /// Byte-exact continuity means nothing was lost and nothing was
    /// duplicated.
    #[must_use]
    pub fn is_exact(&self) -> bool {
        self.gaps == 0 && self.overlaps == 0
    }
}

#[must_use]
pub fn byte_continuity(frames: &[(u64, usize)]) -> Continuity {
    let mut out = Continuity::default();
    let mut expected: Option<u64> = None;
    for &(id, len) in frames {
        if let Some(offset) = expected {
            if id > offset {
                out.gaps += 1;
            } else if id < offset {
                out.overlaps += 1;
            }
        }
        out.bytes += len as u64;
        expected = Some(id.saturating_add(len as u64));
    }
    out
}

/// Deterministic victim set for one churn cycle: `percent` of `len`
/// agents (rounded up), spread evenly, rotating by `cycle` so no agent is
/// permanently spared.
#[must_use]
pub fn victim_selection(len: usize, percent: u32, cycle: u32) -> Vec<usize> {
    if len == 0 || percent == 0 {
        return Vec::new();
    }
    let count = (((len as u64 * u64::from(percent)).div_ceil(100)).min(len as u64)) as usize;
    (0..count)
        .map(|j| (j * len / count + cycle as usize) % len)
        .collect()
}

/// Round-robin watcher-to-workspace assignment so N watchers spread
/// evenly over the created workspaces (spec 21 s.3 #3: watchers across all
/// replicas via owner/topic distribution).
#[must_use]
pub fn watcher_assignment(watchers: usize, workspaces: usize) -> Vec<usize> {
    if workspaces == 0 {
        return Vec::new();
    }
    (0..watchers).map(|w| w % workspaces).collect()
}

/// Wall-clock guard for one scenario. Exceeding it aborts the run as
/// incomplete (Blocked), so a wedged deployment cannot hang the gate.
#[must_use]
pub fn time_budget(params: &ScenarioParams) -> Duration {
    let secs = |work: u64| Duration::from_secs(work + 180);
    match params {
        ScenarioParams::ConnectStorm(p) => {
            Duration::from_secs(p.hold_secs + p.connect_window_secs * 2 + 180)
        }
        ScenarioParams::ReconnectChurn(p) => secs(
            p.interval_secs * u64::from(p.cycles) + (p.detection_limit_secs * 2.0) as u64 + 120,
        ),
        ScenarioParams::StreamFanout(p) => secs(p.duration_secs),
        ScenarioParams::LogStream(p) => secs(p.duration_secs + 60),
        ScenarioParams::NotifyBurst(p) => secs(p.duration_secs),
        ScenarioParams::RollupUnderLoad(p) => {
            let window = if p.sample_window_secs == 0 {
                p.rollup_interval_secs * 2
            } else {
                p.sample_window_secs
            };
            secs(p.storm.hold_secs + p.storm.connect_window_secs * 2 + window)
        }
        ScenarioParams::ReplicaFailure(p) => {
            secs(p.kill_after_secs + (p.rehome_limit_secs * 2.0) as u64 + 60)
        }
        ScenarioParams::MetadataBatch(p) => secs(p.duration_secs + p.change_interval_secs * 2),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ScenarioId;

    #[test]
    fn continuity_detects_gaps_and_overlaps() {
        // Perfect byte-exact stream: ids advance by payload length.
        let exact = [(0u64, 8usize), (8, 8), (16, 8)];
        assert!(byte_continuity(&exact).is_exact());
        assert_eq!(byte_continuity(&exact).bytes, 24);

        // One missing chunk (byte loss) -> gap.
        let gap = [(0u64, 8), (32, 8)];
        let verdict = byte_continuity(&gap);
        assert_eq!((verdict.gaps, verdict.overlaps), (1, 0));
        assert!(!verdict.is_exact());

        // Duplicate delivery -> overlap.
        let overlap = [(0u64, 8), (8, 8), (8, 8)];
        let verdict = byte_continuity(&overlap);
        assert_eq!((verdict.gaps, verdict.overlaps), (0, 1));

        assert_eq!(byte_continuity(&[]), Continuity::default());
    }

    #[test]
    fn victim_selection_hits_the_percentage_exactly() {
        let victims = victim_selection(20, 20, 0);
        assert_eq!(victims.len(), 4); // 20% of 20, spec 21 s.3 #2
        let mut unique = victims.clone();
        unique.sort_unstable();
        unique.dedup();
        assert_eq!(unique.len(), victims.len(), "victims must be distinct");
        assert!(victims.iter().all(|&i| i < 20));

        // Rounding up on small populations.
        assert_eq!(victim_selection(3, 20, 0).len(), 1);
        // The cycle offset rotates the set so no agent is permanently spared.
        assert_ne!(victim_selection(20, 20, 0), victim_selection(20, 20, 1));
        // Degenerate inputs never panic.
        assert_eq!(victim_selection(0, 20, 0), [] as [usize; 0]);
        assert_eq!(victim_selection(10, 0, 0), [] as [usize; 0]);
    }

    #[test]
    fn watcher_assignment_spread_is_even() {
        let assigned = watcher_assignment(5, 2);
        assert_eq!(assigned, vec![0, 1, 0, 1, 0]);
        assert_eq!(watcher_assignment(10, 0), [] as [usize; 0]);
        let ga = watcher_assignment(5000, 500);
        assert_eq!(ga.len(), 5000);
        assert_eq!(ga.iter().filter(|&&w| w == 0).count(), 10);
    }

    #[test]
    fn time_budgets_have_slack_and_track_parameters() {
        let storm = ScenarioParams::default_for(ScenarioId::ConnectStorm);
        let budget = time_budget(&storm);
        assert!(budget > Duration::from_secs(180));
        let reduced = ScenarioParams::default_for(ScenarioId::LogStream);
        assert!(time_budget(&reduced) < time_budget(&storm));
    }
}
