//! Fleet build-update stream consumer (the `admin/fleet-build-updates`
//! lane's loadtest side).
//!
//! The scenario engine keeps its eight spec-21 scenarios untouched; this
//! module supplies the consuming half of the fleet-lane contract so a run
//! (or a unit/dry-run double) can prove the exact contracts the route
//! promises, with no trust in wake payloads anywhere in the chain:
//!
//! - Subscription: [`consume`] opens `StreamKind::FleetBuildUpdates`
//!   through the driver, which only answers `Ok` after a validated
//!   `2xx text/event-stream` head. A deployment-read-less credential
//!   therefore fails here with the 403 (an honest refusal — a refusal is
//!   never counted as a follower), and an unmounted route fails the same
//!   way (spec 21 feature-detection shape).
//! - Frame validation: every data frame must carry the DB-refetched
//!   projection — parseable JSON, `id` a UUID (it doubles as the resume
//!   cursor), non-empty `workspace_name`, positive `build_number`, a
//!   known `transition`, and a known `job.status`. Frames that miss are
//!   recorded, never silently counted (spec 21: an unmeasurable check
//!   blocks; it cannot go green).
//! - Replace-by-build-id accounting: delivery is at-least-once, so the
//!   consumer keys its view by build id. A repeated *identical* fact set
//!   for a build counts as a duplicate replay (expected, counted); a
//!   changed fact set replaces the record (a transition/status move).
//! - Cursor: the last delivered frame id is retained for reconnect
//!   (`resume`); the server replays strictly after it, and any duplicate
//!   replay is caught by the replace-by-build-id accounting above.
//! - Terminal `resync`: the stream is over; the reason is recorded and
//!   [`consume`] returns. The caller refetches fleet state and re-opens —
//!   carrying the cursor is safe but not required for correctness.

use std::collections::HashMap;
use std::time::Duration;

use crate::driver::{DriverResult, LoadDriver, StreamEvent, StreamKind};

/// The wire vocabulary of the fleet lane's build projection: the frame's
/// transition and job status must be values the server's wire enums can
/// carry (anything else means the projection is not the DB's).
const KNOWN_TRANSITIONS: &[&str] = &["start", "stop", "delete"];
const KNOWN_JOB_STATUSES: &[&str] = &[
    "pending",
    "running",
    "succeeded",
    "canceling",
    "canceled",
    "failed",
];

/// The refetched facts a fleet frame asserts about one build. Equality
/// of this record is what makes a replay a replay (at-least-once
/// duplicate) instead of a transition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FleetBuildFact {
    pub build_id: String,
    pub workspace_name: String,
    pub build_number: i64,
    pub transition: String,
    pub job_status: String,
}

impl FleetBuildFact {
    /// Decode and validate one data-frame payload against the fleet
    /// frame contract. `Err` carries a short, human-readable defect
    /// description (kept verbatim in the consumption report).
    pub fn parse(payload: &[u8]) -> Result<Self, String> {
        let value: serde_json::Value =
            serde_json::from_slice(payload).map_err(|_| "payload is not JSON".to_owned())?;
        let build_id = value
            .get("id")
            .and_then(serde_json::Value::as_str)
            .filter(|id| uuid::Uuid::parse_str(id).is_ok())
            .ok_or_else(|| "`id` is not a build-id UUID".to_owned())?
            .to_owned();
        let workspace_name = value
            .get("workspace_name")
            .and_then(serde_json::Value::as_str)
            .filter(|name| !name.is_empty())
            .ok_or_else(|| "`workspace_name` missing or empty".to_owned())?
            .to_owned();
        let build_number = value
            .get("build_number")
            .and_then(serde_json::Value::as_i64)
            .filter(|number| *number > 0)
            .ok_or_else(|| "`build_number` missing or not positive".to_owned())?;
        let transition = value
            .get("transition")
            .and_then(serde_json::Value::as_str)
            .filter(|transition| KNOWN_TRANSITIONS.contains(transition))
            .ok_or_else(|| "`transition` is not a wire transition".to_owned())?
            .to_owned();
        let job_status = value
            .get("job")
            .and_then(|job| job.get("status"))
            .and_then(serde_json::Value::as_str)
            .filter(|status| KNOWN_JOB_STATUSES.contains(status))
            .ok_or_else(|| "`job.status` is not a wire job status".to_owned())?
            .to_owned();
        Ok(Self {
            build_id,
            workspace_name,
            build_number,
            transition,
            job_status,
        })
    }
}

/// One consumption's outcome. Every number here came from observed
/// frames; nothing is defaulted (an unreadable run reports zero frames
/// and an error, which is BLOCKED material, never green).
#[derive(Debug, Clone)]
pub struct FleetConsumption {
    /// Valid data frames ingested (duplicates included).
    pub frames: u64,
    /// Distinct builds the consumer holds a fact for.
    pub distinct_builds: usize,
    /// Frames whose facts exactly repeated an already-held fact
    /// (at-least-once replay; expected, must be explainable by a
    /// reconnect — see the module docs).
    pub duplicate_frames: u64,
    /// Frames that violated the frame contract, with the defect
    /// description. Any entry here blocks a green claim for the lane.
    pub invalid_frames: Vec<String>,
    /// Transport errors observed after at least one frame (server-side
    /// close included); recorded, never swallowed.
    pub transport_errors: Vec<String>,
    /// The terminal `resync` reason if the stream ended with one.
    pub resync: Option<String>,
    /// The last delivered frame cursor, ready to hand back as `resume`.
    pub last_cursor: Option<String>,
    /// The replace-by-build-id view at the end of the consumption.
    pub latest: HashMap<String, FleetBuildFact>,
}

/// Incremental fleet-frame consumer. Feed it every [`StreamEvent`] from
/// a `StreamKind::FleetBuildUpdates` handle in order; ask
/// [`Self::terminal`] after each ingest to notice the terminal resync.
#[derive(Debug, Default)]
pub struct FleetConsumer {
    frames: u64,
    duplicate_frames: u64,
    invalid_frames: Vec<String>,
    transport_errors: Vec<String>,
    resync: Option<String>,
    last_cursor: Option<String>,
    latest: HashMap<String, FleetBuildFact>,
}

impl FleetConsumer {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Ingest one delivered event. Returns the parsed fact for valid
    /// data frames (`None` for duplicates are still counted; invalid
    /// frames and the terminal resync are recorded).
    pub fn ingest(&mut self, event: &StreamEvent) -> Option<FleetBuildFact> {
        if let Some(cursor) = &event.id {
            self.last_cursor = Some(cursor.clone());
        }
        if event.event.as_deref() == Some("resync") {
            let reason = serde_json::from_slice::<serde_json::Value>(&event.payload)
                .ok()
                .and_then(|value| {
                    value
                        .get("reason")
                        .and_then(serde_json::Value::as_str)
                        .map(str::to_owned)
                })
                .unwrap_or_else(|| "resync".to_owned());
            self.resync = Some(reason);
            return None;
        }
        match FleetBuildFact::parse(&event.payload) {
            Err(defect) => {
                let cursor = event.id.as_deref().unwrap_or("<no-id>");
                self.invalid_frames.push(format!("{cursor}: {defect}"));
                None
            }
            Ok(fact) => {
                self.frames += 1;
                let replay = match self.latest.get(&fact.build_id) {
                    Some(previous) if *previous == fact => {
                        self.duplicate_frames += 1;
                        true
                    }
                    _ => false,
                };
                self.latest.insert(fact.build_id.clone(), fact.clone());
                // Duplicate replays still parsed cleanly: report the
                // fact either way so callers can log progress.
                Some(fact).filter(|_| !replay)
            }
        }
    }

    /// The terminal resync arrived: the stream is over; refetch and
    /// re-open (the module docs carry the reconnect contract).
    #[must_use]
    pub fn terminal(&self) -> bool {
        self.resync.is_some()
    }

    /// Record a transport-side failure (the driver's own error channel).
    pub fn note_transport_error(&mut self, error: &str) {
        self.transport_errors.push(error.to_owned());
    }

    #[must_use]
    pub fn consumption(self) -> FleetConsumption {
        FleetConsumption {
            frames: self.frames,
            distinct_builds: self.latest.len(),
            duplicate_frames: self.duplicate_frames,
            invalid_frames: self.invalid_frames,
            transport_errors: self.transport_errors,
            resync: self.resync,
            last_cursor: self.last_cursor,
            latest: self.latest,
        }
    }
}

/// Open the fleet lane through `driver`, consume for up to `budget` (or
/// until the terminal resync / stream end), and report. A subscription
/// refusal (403 without deployment read, unmounted route, 503 under
/// capacity pressure) fails here, before any frame could be counted.
/// Reconnects pass the previous [`FleetConsumption::last_cursor`] as
/// `resume` and dedup through the same consumer logic.
pub async fn consume(
    driver: &dyn LoadDriver,
    resume: Option<&str>,
    budget: Duration,
) -> DriverResult<FleetConsumption> {
    let mut handle = driver
        .open_stream(StreamKind::FleetBuildUpdates, "", resume)
        .await?;
    let mut consumer = FleetConsumer::new();
    let deadline = tokio::time::Instant::now() + budget;
    loop {
        if consumer.terminal() {
            break;
        }
        let next = tokio::select! {
            biased;
            event = handle.rx.recv() => event,
            () = tokio::time::sleep_until(deadline) => break,
        };
        match next {
            Some(Ok(event)) => {
                consumer.ingest(&event);
            }
            Some(Err(error)) => {
                // Post-frame closes are the drain/server-end shape; the
                // error is recorded, never swallowed, and pre-frame
                // failures leave the consumer at zero frames — blocked
                // material, never green.
                consumer.note_transport_error(&error.to_string());
                break;
            }
            None => break,
        }
    }
    Ok(consumer.consumption())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::driver::{FakeDriver, FakeOptions};

    fn frame(id: &str, build_number: i64, job_status: &str) -> StreamEvent {
        StreamEvent {
            id: Some(id.to_owned()),
            event: None,
            payload: serde_json::json!({
                "id": id,
                "workspace_id": "018f0000-0000-7000-8000-000000000001",
                "workspace_name": "gpu-lab",
                "build_number": build_number,
                "transition": "start",
                "job": {"id": "018f0000-0000-7000-8000-00000000000a",
                         "status": job_status,
                         "created_at": "2026-12-23T10:00:00Z"},
                "created_at": "2026-12-23T10:00:00Z",
                "updated_at": "2026-12-23T10:00:05Z",
            })
            .to_string()
            .into_bytes(),
            emitted_at: None,
            seq: None,
        }
    }

    fn resync_frame(reason: &str) -> StreamEvent {
        StreamEvent {
            id: None,
            event: Some("resync".to_owned()),
            payload: serde_json::json!({"reason": reason, "retry_after": "5"})
                .to_string()
                .into_bytes(),
            emitted_at: None,
            seq: None,
        }
    }

    #[test]
    fn subscription_path_is_the_mounted_admin_route() {
        // Pinned against `realtime::routes`: the fleet lane has no
        // resource segment and is not a Coder wire path.
        assert_eq!(
            StreamKind::FleetBuildUpdates.request_path("").as_deref(),
            Some("/admin/fleet-build-updates")
        );
    }

    #[test]
    fn frames_are_replaced_by_build_id_and_replays_counted() {
        let build = "018f0000-0000-7000-8000-000000000abc";
        let mut consumer = FleetConsumer::new();
        consumer.ingest(&frame(build, 1, "running"));
        // Identical refacts = at-least-once duplicate (expected, counted).
        consumer.ingest(&frame(build, 1, "running"));
        // A job-status move = a real transition (replaced, not a dup).
        consumer.ingest(&frame(build, 1, "succeeded"));
        let report = consumer.consumption();
        assert_eq!(report.frames, 3);
        assert_eq!(report.distinct_builds, 1);
        assert_eq!(report.duplicate_frames, 1);
        assert!(report.invalid_frames.is_empty());
        assert_eq!(report.last_cursor.as_deref(), Some(build));
        let latest = report.latest.get(build).expect("the held fact");
        assert_eq!(latest.job_status, "succeeded");
        assert_eq!(latest.workspace_name, "gpu-lab");
    }

    #[test]
    fn contract_violations_are_recorded_not_counted() {
        let mut consumer = FleetConsumer::new();
        // Not JSON at all.
        consumer.ingest(&StreamEvent {
            id: Some("1".to_owned()),
            event: None,
            payload: b"not json".to_vec(),
            emitted_at: None,
            seq: None,
        });
        // A wake body (no projection fields) must never count as a frame.
        consumer.ingest(&StreamEvent {
            id: Some("2".to_owned()),
            event: None,
            payload: br#"{"workspace_id":"018f0000-0000-7000-8000-000000000001","build_number":3}"#
                .to_vec(),
            emitted_at: None,
            seq: None,
        });
        // Unknown transition spelling (server emits only wire values).
        consumer.ingest(&StreamEvent {
            id: Some("3".to_owned()),
            event: None,
            payload: serde_json::json!({
                "id": "018f0000-0000-7000-8000-000000000abc",
                "workspace_name": "lab",
                "build_number": 1,
                "transition": "warp",
                "job": {"status": "running"},
            })
            .to_string()
            .into_bytes(),
            emitted_at: None,
            seq: None,
        });
        let report = consumer.consumption();
        assert_eq!(report.frames, 0);
        assert_eq!(report.invalid_frames.len(), 3);
        assert!(report.distinct_builds == 0);
    }

    #[test]
    fn terminal_resync_ends_the_contract_with_its_reason_and_cursor() {
        let build = "018f0000-0000-7000-8000-000000000abc";
        let mut consumer = FleetConsumer::new();
        consumer.ingest(&frame(build, 1, "running"));
        assert!(!consumer.terminal());
        consumer.ingest(&resync_frame("stream-overflow"));
        assert!(consumer.terminal(), "resync is terminal");
        let report = consumer.consumption();
        assert_eq!(report.resync.as_deref(), Some("stream-overflow"));
        // The cursor survives the resync: reconnecting with it is the
        // documented resume contract.
        assert_eq!(report.last_cursor.as_deref(), Some(build));
    }

    #[tokio::test]
    async fn fake_driver_streams_frames_the_consumer_validates_end_to_end() {
        let driver = FakeDriver::new(FakeOptions::default());
        let report = consume(&driver, None, Duration::from_millis(500))
            .await
            .expect("the fake fleet lane subscribes");
        assert!(report.frames > 0, "the fake source emits steadily");
        assert!(
            report.invalid_frames.is_empty(),
            "fake frames carry the real contract: {:?}",
            report.invalid_frames
        );
        assert!(report.last_cursor.is_some(), "every frame carries a cursor");
    }

    #[tokio::test]
    async fn resume_reopens_the_lane_carrying_the_cursor() {
        let driver = FakeDriver::new(FakeOptions::default());
        let first = consume(&driver, None, Duration::from_millis(400))
            .await
            .expect("first pass subscribes");
        let cursor = first.last_cursor.expect("frames carried cursors");
        // The reconnect contract: the cursor rides back through
        // `open_stream(resume)` and the reopened stream is a valid
        // follower. Replay duplicates are a consumer-logic concern and
        // are pinned by `frames_are_replaced_by_build_id_and_replays_counted`.
        let second = consume(&driver, Some(&cursor), Duration::from_millis(400))
            .await
            .expect("resume re-subscribes");
        assert!(second.frames > 0, "the reopened stream delivers");
        assert!(second.invalid_frames.is_empty());
    }

    #[tokio::test]
    async fn resync_from_the_server_terminates_the_consumption() {
        let driver = FakeDriver::new(FakeOptions {
            emit_resync: true,
            ..FakeOptions::default()
        });
        let report = consume(&driver, None, Duration::from_secs(5))
            .await
            .expect("the fake fleet lane subscribes");
        assert!(
            report.resync.is_some(),
            "the fake emits the terminal resync: {report:?}"
        );
    }

    #[tokio::test]
    async fn unmounted_or_refused_subscription_fails_before_any_frame() {
        let driver = FakeDriver::new(FakeOptions {
            stream_http_fail: true,
            ..FakeOptions::default()
        });
        let error = consume(&driver, None, Duration::from_millis(200))
            .await
            .expect_err("a refused route must fail the open, never fake a follower");
        // 403 (no deployment read) and 404 (unmounted) both answer before
        // a handle exists; the driver surfaces either as an API refusal.
        assert!(error.to_string().contains("fleet-build-updates"));
    }
}
