//! Token-key rotation admin payloads (spec 35 section 6 step P5).
//!
//! Wire definitions for the deployment-admin surface mounted by
//! `crates/libredev-server/src/authn/rotation/handlers.rs`:
//!
//! - `GET  /auth/tokens/keys` — ring lifecycle, per-sequence token counts,
//!   and the live re-hash counters.
//! - `POST /auth/tokens/keys/rotate` — mint the next signing sequence and
//!   schedule the previous one's retirement after `keep_old_seconds`.
//! - `POST /auth/tokens/keys/retire` — force a NON-signing sequence out of
//!   the verifying set once no token carries it.
//!
//! Invariants the DTOs encode:
//!
//! - **No key material, ever.** None of these types has a field that could
//!   carry a key or hash; responses are lifecycle bookkeeping only, and a
//!   rogue response body carrying key fields loses them at decode.
//! - **Deployment RBAC.** All three routes authorize on the site-scoped
//!   `deployment` resource (read for the state, update for the mutations);
//!   deployment owners pass through the site wildcard, everyone else
//!   receives the canonical 403 envelope.
//! - **Keep-old interval.** Omitting `keep_old_seconds` applies the
//!   server default of seven days; values above one year are refused with
//!   a validation envelope before anything is written.
//! - **Verifying vs unreadable.** `verifying` lists sequences that still
//!   authenticate existing hashes; `unreadable` lists sequences whose rows
//!   can no longer be verified and must be re-hashed — both are surfaced
//!   on every mutation so callers can act on stale credentials.
//! - **Audit/outbox atomicity.** Rotation and retire write their audit row
//!   (and export-outbox entry) INSIDE the key transaction: a committed key
//!   change always carries its audit row, and an audit failure rolls the
//!   key mutation back — the resulting `INTERNAL` envelope therefore means
//!   "keyring untouched, safe to retry".
//!
//! Mutation failure vocabulary: `NOT_FOUND` for an unknown sequence,
//! `CONFLICT` for retiring the signing key ("rotate first") or retiring a
//! sequence still carried by tokens (detail names the count).

use serde::{Deserialize, Serialize};

use crate::{Timestamp, wire_enum};

/// Server default keep-old window in seconds (seven days). Omitting
/// [`TokenKeyRotationRequest::keep_old_seconds`] applies it.
pub const DEFAULT_KEEP_OLD_SECS: u64 = 7 * 24 * 60 * 60;

/// Server ceiling for `keep_old_seconds` (one year). Larger values answer
/// a validation envelope naming `keep_old_seconds`.
pub const MAX_KEEP_OLD_SECS: u64 = 365 * 24 * 60 * 60;

wire_enum! {
    /// Lifecycle of one keyring sequence.
    TokenKeySequencePhase { Active, Retiring, Pending, Expired }
}

/// `POST /auth/tokens/keys/rotate` body. An all-default request
/// serializes to `{}` and the server's [`DEFAULT_KEEP_OLD_SECS`] applies.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct TokenKeyRotationRequest {
    /// Seconds the superseded sequence keeps verifying after the rotation.
    /// `None` omits the key entirely (server default).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keep_old_seconds: Option<u64>,
}

impl TokenKeyRotationRequest {
    /// Rotate with the server-default seven-day keep-old window.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Keep the superseded sequence verifying for `seconds` (<= one year).
    #[must_use]
    pub fn with_keep_old_seconds(mut self, seconds: u64) -> Self {
        self.keep_old_seconds = Some(seconds);
        self
    }
}

/// `POST /auth/tokens/keys/rotate` response: what moved and when the old
/// key dies. `superseded`/`superseded_deletes_at` are absent only when the
/// ring was empty (first rotation). `verifying` ascends; `unreadable`
/// lists sequences whose token rows no longer verify.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct TokenKeyRotationResult {
    pub signing_sequence: u32,
    #[serde(default)]
    pub superseded: Option<u32>,
    #[serde(default)]
    #[cfg_attr(feature = "utoipa", schema(value_type = Option<DateTime<Utc>>))]
    pub superseded_deletes_at: Option<Timestamp>,
    pub verifying: Vec<u32>,
    pub unreadable: Vec<u32>,
}

/// `POST /auth/tokens/keys/retire` body.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct TokenKeyRetirementRequest {
    pub sequence: u32,
}

impl TokenKeyRetirementRequest {
    #[must_use]
    pub const fn new(sequence: u32) -> Self {
        Self { sequence }
    }
}

/// `POST /auth/tokens/keys/retire` response. `deletes_at` is this call's
/// now, or an already-earlier schedule the call confirmed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct TokenKeyRetirementResult {
    pub sequence: u32,
    #[cfg_attr(feature = "utoipa", schema(value_type = DateTime<Utc>))]
    pub deletes_at: Timestamp,
}

/// `GET /auth/tokens/keys` response: the whole ring's admin view.
/// `rehash` is absent when the metrics are not installed on the server.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct TokenKeyRingState {
    /// The sequence signing new hashes, if the ring has a live one.
    #[serde(default)]
    pub signing: Option<u32>,
    /// Lifecycle per sequence, ascending.
    pub sequences: Vec<TokenKeySequence>,
    /// Sequences whose rows no longer verify (re-hash required).
    pub unreadable: Vec<u32>,
    /// Token rows per stored-hash sequence.
    pub tokens_by_sequence: Vec<TokenKeyCount>,
    /// Live re-hash counters, absent when metrics are not installed.
    #[serde(default)]
    pub rehash: Option<TokenKeyRehashCounters>,
}

/// One sequence's admin view. `starts_at`/`deletes_at` appear only when
/// the lifecycle bounds them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct TokenKeySequence {
    pub sequence: u32,
    pub state: TokenKeySequencePhase,
    #[serde(default)]
    #[cfg_attr(feature = "utoipa", schema(value_type = Option<DateTime<Utc>>))]
    pub starts_at: Option<Timestamp>,
    #[serde(default)]
    #[cfg_attr(feature = "utoipa", schema(value_type = Option<DateTime<Utc>>))]
    pub deletes_at: Option<Timestamp>,
}

/// Token rows carrying one stored-hash sequence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct TokenKeyCount {
    pub sequence: u32,
    pub tokens: u64,
}

/// The two live re-hash counters (since boot).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct TokenKeyRehashCounters {
    pub rehashed_total: u64,
    pub rehash_failed_total: u64,
}

#[cfg(test)]
mod wire_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn rotate_request_omission_applies_the_server_keep_old_default() {
        assert_eq!(
            serde_json::to_value(TokenKeyRotationRequest::new()).expect("default body"),
            json!({})
        );
        assert_eq!(
            serde_json::to_value(TokenKeyRotationRequest::new().with_keep_old_seconds(3600))
                .expect("explicit body"),
            json!({"keep_old_seconds": 3600})
        );
        // The mirrored server constants are the coordination anchor for
        // the interval contract (seven days default, one year ceiling).
        assert_eq!(DEFAULT_KEEP_OLD_SECS, 604_800);
        assert_eq!(MAX_KEEP_OLD_SECS, 31_536_000);
    }

    #[test]
    fn rotate_result_reports_supersession_and_sequence_health() {
        let result: TokenKeyRotationResult = serde_json::from_value(json!({
            "signing_sequence": 4,
            "superseded": 3,
            "superseded_deletes_at": "2026-01-09T12:00:00+00:00",
            "verifying": [2, 3, 4],
            "unreadable": [1],
        }))
        .expect("rotation outcome");
        assert_eq!(result.signing_sequence, 4);
        assert_eq!(result.superseded, Some(3));
        assert_eq!(
            result
                .superseded_deletes_at
                .expect("deletion schedule")
                .to_rfc3339(),
            "2026-01-09T12:00:00+00:00"
        );
        assert_eq!(result.verifying, [2, 3, 4]);
        assert_eq!(result.unreadable, [1], "unreadable rows must be re-hashed");
        // First rotation on an empty ring: supersession fields absent.
        let first: TokenKeyRotationResult = serde_json::from_value(json!({
            "signing_sequence": 1, "verifying": [1], "unreadable": [],
        }))
        .expect("first rotation");
        assert_eq!(first.superseded, None);
        assert_eq!(first.superseded_deletes_at, None);
    }

    #[test]
    fn retire_round_trips_the_sequence_and_effective_schedule() {
        assert_eq!(
            serde_json::to_value(TokenKeyRetirementRequest::new(3)).expect("body"),
            json!({"sequence": 3})
        );
        let outcome: TokenKeyRetirementResult = serde_json::from_value(json!({
            "sequence": 3,
            "deletes_at": "2026-01-02T00:00:00+00:00",
        }))
        .expect("retirement");
        assert_eq!(outcome.sequence, 3);
        assert_eq!(
            outcome.deletes_at.to_rfc3339(),
            "2026-01-02T00:00:00+00:00"
        );
    }

    #[test]
    fn ring_state_decodes_lifecycle_counts_and_absent_metrics() {
        let state: TokenKeyRingState = serde_json::from_value(json!({
            "signing": 4,
            "sequences": [
                {"sequence": 2, "state": "retiring", "starts_at": null,
                 "deletes_at": "2026-01-05T00:00:00+00:00"},
                {"sequence": 3, "state": "retiring",
                 "starts_at": "2026-01-01T00:00:00+00:00",
                 "deletes_at": "2026-01-08T00:00:00+00:00"},
                {"sequence": 4, "state": "active",
                 "starts_at": "2026-01-02T00:00:00+00:00", "deletes_at": null},
            ],
            "unreadable": [1],
            "tokens_by_sequence": [{"sequence": 2, "tokens": 7}, {"sequence": 4, "tokens": 3}],
            "rehash": {"rehashed_total": 11, "rehash_failed_total": 0},
        }))
        .expect("ring state");
        assert_eq!(state.signing, Some(4));
        assert_eq!(state.sequences[0].state, TokenKeySequencePhase::Retiring);
        assert_eq!(state.sequences[0].starts_at, None);
        assert_eq!(state.sequences[2].state, TokenKeySequencePhase::Active);
        assert_eq!(state.tokens_by_sequence[0].tokens, 7);
        assert_eq!(
            state.rehash.expect("metrics").rehashed_total,
            11,
            "re-hash counters are live totals"
        );
        // Metrics-less server build: the field is simply absent.
        let bare: TokenKeyRingState = serde_json::from_value(json!({
            "signing": null, "sequences": [], "unreadable": [], "tokens_by_sequence": [],
        }))
        .expect("no metrics");
        assert_eq!(bare.signing, None);
        assert_eq!(bare.rehash, None);
    }

    #[test]
    fn unknown_lifecycle_spelling_decodes_as_unknown() {
        let state: TokenKeyRingState = serde_json::from_value(json!({
            "signing": 9,
            "sequences": [{"sequence": 9, "state": "decommissioning",
                           "starts_at": null, "deletes_at": null}],
            "unreadable": [], "tokens_by_sequence": [],
        }))
        .expect("newer lifecycle");
        assert_eq!(state.sequences[0].state, TokenKeySequencePhase::Unknown);
    }

    #[test]
    fn no_response_shape_can_carry_key_material() {
        // Rogue bodies attempting to smuggle key material lose it at
        // decode; the decoded Debug and re-serialization stay clean.
        let result: TokenKeyRotationResult = serde_json::from_value(json!({
            "signing_sequence": 2,
            "verifying": [1, 2],
            "unreadable": [],
            "signing_key": "MUST-NEVER-BE-READ",
            "ring_secret": {"kms": "MUST-NEVER-BE-READ"},
        }))
        .expect("rogue rotation body");
        let rendered = format!("{result:?}");
        assert!(!rendered.contains("MUST-NEVER-BE-READ"), "{rendered}");
        assert!(!rendered.contains("kms"), "{rendered}");
        let state: TokenKeyRingState = serde_json::from_value(json!({
            "signing": 1, "sequences": [], "unreadable": [], "tokens_by_sequence": [],
            "key_material": "MUST-NEVER-BE-READ",
        }))
        .expect("rogue state body");
        assert!(!format!("{state:?}").contains("MUST-NEVER-BE-READ"));
    }
}
