//! Pure scenario planning helpers: workload sizing, victim selection,
//! stream assignment, log-row continuity math, and the per-scenario time
//! budget. Everything here is deterministic and network-free.
//!
//! Continuity is deliberately split in two, because the mounted log
//! routes (`/builds/{buildId}/logs`, `/agents/{agentId}/startup-logs`)
//! carry database row ids as SSE event ids:
//!
//! - **Cursor continuity** ([`cursor_continuity`], [`resume_is_clean`])
//!   checks what row-id cursors can prove: ids increase monotonically,
//!   resume opens strictly after the cursor, and no row is delivered
//!   twice. Id *steps* carry no information — other writers share the
//!   table sequence — so a gap in ids is never treated as data loss.
//! - **Payload continuity** ([`payload_continuity`]) checks what payloads
//!   can prove: a known fixture or an exposed per-source sequence
//!   (`seq`) covers every payload exactly once. It never consults row ids.
//!   Inferring byte loss from `next_id == previous_id + payload_len` is
//!   wrong and unsupported.

use crate::config::ScenarioParams;
use std::time::Duration;

/// One row delivered by a followed log stream. `row_id` is the SSE id
/// (a database row id — a resume cursor, not a byte offset), `seq` is the
/// per-source payload sequence when the stream exposes one, and
/// `payload_len` is kept as a traffic observation only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LogFrame {
    pub row_id: u64,
    pub seq: Option<u64>,
    pub payload_len: usize,
}

/// Row-id cursor verdict over frames in receive order.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CursorContinuity {
    pub rows: u64,
    /// Rows delivered with an id equal to one already seen.
    pub duplicates: u64,
    /// Rows delivered with an id below the highest id already seen.
    pub regressions: u64,
    /// Sum of payload lengths; an observation, never a continuity proof.
    pub bytes: u64,
}

impl CursorContinuity {
    /// Every delivered row advanced the cursor: nothing was replayed and
    /// nothing went backwards.
    #[must_use]
    pub fn is_monotonic(&self) -> bool {
        self.duplicates == 0 && self.regressions == 0
    }
}

#[must_use]
pub fn cursor_continuity(frames: &[LogFrame]) -> CursorContinuity {
    let mut out = CursorContinuity::default();
    let mut highest: Option<u64> = None;
    for frame in frames {
        out.rows += 1;
        out.bytes += frame.payload_len as u64;
        match highest {
            None => highest = Some(frame.row_id),
            Some(max) if frame.row_id > max => highest = Some(frame.row_id),
            Some(max) if frame.row_id == max => out.duplicates += 1,
            Some(_) => out.regressions += 1,
        }
    }
    out
}

/// A resume is only valid when the stream reopens strictly after the
/// cursor it sent: the mounted routes filter on `id > after`, so the row
/// AT the cursor must never ride again. A resume that saw no row yet is
/// vacuously clean.
#[must_use]
pub fn resume_is_clean(cursor: u64, first_row_id: Option<u64>) -> bool {
    first_row_id.is_none_or(|row_id| row_id > cursor)
}

/// Payload verdict over the per-source sequences observed on one stream.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PayloadContinuity {
    /// Distinct sequences observed.
    pub sequences: u64,
    /// Sequence numbers between the first and last that never arrived.
    pub gaps: u64,
    /// Sequences delivered more than once.
    pub duplicates: u64,
}

impl PayloadContinuity {
    /// Every payload between the first and last observed sequence arrived
    /// exactly once over this stream's window.
    #[must_use]
    pub fn is_complete(&self) -> bool {
        self.gaps == 0 && self.duplicates == 0
    }
}

/// Completeness of delivered payloads, judged only from their own exposed
/// per-source `seq` (the fake driver's stand-in for a fixture). Returns
/// `None` when no payload carries a sequence: row ids cannot substitute,
/// and the caller must report the payload check BLOCKED rather than
/// invent a verdict.
#[must_use]
pub fn payload_continuity(frames: &[LogFrame]) -> Option<PayloadContinuity> {
    let mut seqs: Vec<u64> = frames.iter().filter_map(|frame| frame.seq).collect();
    if seqs.is_empty() {
        return None;
    }
    let deliveries = seqs.len() as u64;
    seqs.sort_unstable();
    seqs.dedup();
    let distinct = seqs.len() as u64;
    let (Some(&first), Some(&last)) = (seqs.first(), seqs.last()) else {
        return None;
    };
    let span = last - first + 1;
    Some(PayloadContinuity {
        sequences: distinct,
        gaps: span - distinct,
        duplicates: deliveries - distinct,
    })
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

    fn frame(row_id: u64, seq: Option<u64>, payload_len: usize) -> LogFrame {
        LogFrame {
            row_id,
            seq,
            payload_len,
        }
    }

    #[test]
    fn cursor_continuity_treats_nonconsecutive_row_ids_as_normal() {
        // A shared-table sequence skips ids whenever any other writer
        // commits; steps unrelated to payload length are NOT byte loss.
        let frames = [
            frame(1_004, None, 120),
            frame(1_012, None, 96),
            frame(1_025, None, 240),
            frame(1_028, None, 110),
        ];
        let verdict = cursor_continuity(&frames);
        assert!(verdict.is_monotonic(), "{verdict:?}");
        assert_eq!(verdict.rows, 4);
        assert_eq!(verdict.bytes, 566);
    }

    #[test]
    fn cursor_continuity_flags_duplicates_and_regressions() {
        let duplicates = cursor_continuity(&[frame(1_004, None, 8), frame(1_004, None, 8)]);
        assert_eq!(duplicates.duplicates, 1);
        assert_eq!(duplicates.regressions, 0);
        assert!(!duplicates.is_monotonic());

        let regressed = cursor_continuity(&[frame(1_004, None, 8), frame(900, None, 8)]);
        assert_eq!(regressed.regressions, 1);
        assert_eq!(regressed.duplicates, 0);

        assert_eq!(cursor_continuity(&[]), CursorContinuity::default());
    }

    #[test]
    fn resume_must_open_strictly_after_the_cursor() {
        assert!(resume_is_clean(500, Some(501)));
        assert!(resume_is_clean(u64::MAX, None));
        // The row AT the cursor already rode before the drop; below it is
        // even worse. Neither is byte arithmetic — row ids are cursors.
        assert!(!resume_is_clean(500, Some(500)));
        assert!(!resume_is_clean(500, Some(499)));
    }

    #[test]
    fn payload_continuity_is_independent_of_row_ids() {
        // Wildly scattered row ids with an unbroken sequence: payloads are
        // complete even though the ids "look like" gaps under byte math.
        let complete = payload_continuity(&[
            frame(9_000, Some(1), 40),
            frame(9_311, Some(2), 60),
            frame(9_900, Some(3), 55),
        ])
        .expect("sequences present");
        assert!(complete.is_complete());
        assert_eq!(complete.sequences, 3);

        // One sequence never delivered -> gap, even though the cursor
        // stream stays perfectly monotonic.
        let gappy = payload_continuity(&[
            frame(1, Some(1), 40),
            frame(2, Some(2), 60),
            frame(3, Some(4), 55),
        ])
        .expect("sequences present");
        assert_eq!((gappy.gaps, gappy.duplicates), (1, 0));

        let doubled = payload_continuity(&[
            frame(1, Some(1), 40),
            frame(2, Some(2), 60),
            frame(2, Some(2), 60),
        ])
        .expect("sequences present");
        assert_eq!((doubled.gaps, doubled.duplicates), (0, 1));
        assert!(!doubled.is_complete());
    }

    #[test]
    fn payload_continuity_needs_evidence_row_ids_cannot_substitute() {
        // Row ids only, no per-source sequence: honest answer is "no
        // evidence", never a byte-gap inference.
        assert!(
            payload_continuity(&[frame(1_004, None, 8), frame(2_000, None, 8)]).is_none(),
            "row-id jumps must not be reported as payload loss"
        );
        assert!(payload_continuity(&[]).is_none());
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
