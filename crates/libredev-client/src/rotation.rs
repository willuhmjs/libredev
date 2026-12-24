//! Typed client for the token-key rotation admin surface.
//!
//! One lane-owned module so `endpoints.rs` stays untouched. The wire DTOs
//! live in `libredev-types::rotation`; this module owns the route wiring:
//!
//! - `GET /auth/tokens/keys` reads the keyring lifecycle under
//!   deployment-resource Read RBAC; the response carries sequence states,
//!   per-sequence token counts, unreadable sequences, and live re-hash
//!   counters — never key material (the DTOs have no field for it).
//! - `POST /auth/tokens/keys/rotate` mints the next signing sequence
//!   under deployment Update RBAC. Omitting `keep_old_seconds` applies
//!   the server default (seven days); values above one year answer a
//!   validation envelope before anything is written.
//! - `POST /auth/tokens/keys/retire` forces a NON-signing sequence out
//!   of the verifying set: `404` for an unknown sequence, `409` for the
//!   signing key ("rotate first") and for a sequence still carried by
//!   tokens (detail names the count), `503 UNAVAILABLE` when the
//!   deployment has no durable database to persist the ring into.
//!
//! Rotation and retire write their audit row (and export-outbox entry)
//! INSIDE the key transaction — a committed key change always carries its
//! audit row, and an audit failure rolls the key mutation back, so an
//! `INTERNAL` envelope from either call means "keyring untouched, safe
//! to retry".

use crate::types::rotation::{
    TokenKeyRingState, TokenKeyRetirementRequest, TokenKeyRetirementResult,
    TokenKeyRotationRequest, TokenKeyRotationResult,
};
use crate::{Client, Result};

pub use crate::types::rotation::{
    DEFAULT_KEEP_OLD_SECS, MAX_KEEP_OLD_SECS, TokenKeySequencePhase,
};

impl Client {
    /// Full keyring admin view (`GET /auth/tokens/keys`).
    pub async fn token_key_state(&self) -> Result<TokenKeyRingState> {
        self.get("/auth/tokens/keys", None::<serde_json::Value>)
            .await
    }

    /// Mint the next signing sequence and schedule the previous one's
    /// retirement (`POST /auth/tokens/keys/rotate`). The result lists the
    /// `verifying` set (still authenticates existing hashes) and the
    /// `unreadable` sequences whose rows must be re-hashed.
    pub async fn rotate_token_keys(
        &self,
        request: &TokenKeyRotationRequest,
    ) -> Result<TokenKeyRotationResult> {
        self.post("/auth/tokens/keys/rotate", request).await
    }

    /// Rotate with the server-default keep-old window (seven days).
    pub async fn rotate_token_keys_default(&self) -> Result<TokenKeyRotationResult> {
        self.post("/auth/tokens/keys/rotate", &TokenKeyRotationRequest::new())
            .await
    }

    /// Retire one NON-signing sequence (`POST /auth/tokens/keys/retire`).
    /// The answer carries the effective `deletes_at` schedule — this
    /// call's now, or an already-earlier schedule it confirmed.
    pub async fn retire_token_key(
        &self,
        request: &TokenKeyRetirementRequest,
    ) -> Result<TokenKeyRetirementResult> {
        self.post("/auth/tokens/keys/retire", request).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{body_json, method, path},
    };

    fn client(server: &MockServer) -> Client {
        Client::new(server.uri(), "test-token")
    }

    #[tokio::test]
    async fn ring_state_decodes_lifecycle_counts_and_absent_metrics() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/v1/auth/tokens/keys"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "signing": 4,
                "sequences": [
                    {"sequence": 3, "state": "retiring",
                     "starts_at": "2026-01-01T00:00:00+00:00",
                     "deletes_at": "2026-01-08T00:00:00+00:00"},
                    {"sequence": 4, "state": "active",
                     "starts_at": "2026-01-02T00:00:00+00:00", "deletes_at": null},
                ],
                "unreadable": [1],
                "tokens_by_sequence": [{"sequence": 3, "tokens": 7}],
                "rehash": {"rehashed_total": 11, "rehash_failed_total": 0},
            })))
            .mount(&server)
            .await;
        let state = client(&server).token_key_state().await.expect("ring state");
        assert_eq!(state.signing, Some(4));
        assert_eq!(state.sequences[0].state, TokenKeySequencePhase::Retiring);
        assert_eq!(state.unreadable, [1], "unreadable rows must be re-hashed");
        assert_eq!(state.tokens_by_sequence[0].tokens, 7);
    }

    #[tokio::test]
    async fn rotate_default_body_omits_keep_old_and_decodes_the_outcome() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/v1/auth/tokens/keys/rotate"))
            .and(body_json(json!({})))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "signing_sequence": 4,
                "superseded": 3,
                "superseded_deletes_at": "2026-01-09T12:00:00+00:00",
                "verifying": [2, 3, 4],
                "unreadable": [1],
            })))
            .mount(&server)
            .await;
        let outcome = client(&server)
            .rotate_token_keys_default()
            .await
            .expect("rotation outcome");
        assert_eq!(outcome.signing_sequence, 4);
        assert_eq!(outcome.superseded, Some(3));
        assert_eq!(outcome.verifying, [2, 3, 4]);
    }

    #[tokio::test]
    async fn rotate_with_explicit_keep_old_sends_the_number() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/v1/auth/tokens/keys/rotate"))
            .and(body_json(json!({"keep_old_seconds": 3600})))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "signing_sequence": 2, "verifying": [1, 2], "unreadable": [],
            })))
            .mount(&server)
            .await;
        let outcome = client(&server)
            .rotate_token_keys(&TokenKeyRotationRequest::new().with_keep_old_seconds(3600))
            .await
            .expect("explicit keep-old rotation");
        assert_eq!(outcome.superseded, None, "supersession absent on an empty ring");
        assert!(outcome.unreadable.is_empty());
    }

    #[tokio::test]
    async fn oversized_keep_old_surfaces_the_named_validation() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/v1/auth/tokens/keys/rotate"))
            .respond_with(ResponseTemplate::new(400).set_body_json(json!({
                "message": "Invalid request.",
                "code": "VALIDATION_FAILED",
                "request_id": "req-1",
                "validations": [{"field": "keep_old_seconds", "detail": "keep_old_seconds must not exceed one year"}],
            })))
            .mount(&server)
            .await;
        let error = client(&server)
            .rotate_token_keys(&TokenKeyRotationRequest::new().with_keep_old_seconds(MAX_KEEP_OLD_SECS + 1))
            .await
            .expect_err("over-one-year is refused");
        let crate::Error::Api { status, error } = error else {
            panic!("expected the decoded api envelope, got {error:?}");
        };
        assert_eq!(status, 400);
        assert_eq!(error.validations[0].field, "keep_old_seconds");
    }

    #[tokio::test]
    async fn retire_round_trips_the_effective_deletion_schedule() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/v1/auth/tokens/keys/retire"))
            .and(body_json(json!({"sequence": 3})))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "sequence": 3,
                "deletes_at": "2026-01-02T00:00:00+00:00",
            })))
            .mount(&server)
            .await;
        let outcome = client(&server)
            .retire_token_key(&TokenKeyRetirementRequest::new(3))
            .await
            .expect("retirement");
        assert_eq!(outcome.sequence, 3);
    }

    #[tokio::test]
    async fn unknown_sequence_answers_not_found() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/v1/auth/tokens/keys/retire"))
            .respond_with(ResponseTemplate::new(404).set_body_json(json!({
                "message": "Not found.",
                "detail": "keyring sequence 9 does not exist",
                "code": "NOT_FOUND",
                "request_id": "req-2",
            })))
            .mount(&server)
            .await;
        let error = client(&server)
            .retire_token_key(&TokenKeyRetirementRequest::new(9))
            .await
            .expect_err("unknown sequence");
        let crate::Error::Api { status, error } = error else {
            panic!("expected the decoded api envelope, got {error:?}");
        };
        assert_eq!(status, 404);
        assert_eq!(error.code, crate::ErrorCode::NotFound);
    }

    #[tokio::test]
    async fn retiring_the_signing_key_conflicts_with_rotate_first() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/v1/auth/tokens/keys/retire"))
            .respond_with(ResponseTemplate::new(409).set_body_json(json!({
                "message": "Conflict.",
                "detail": "keyring sequence 4 is the signing key; rotate first",
                "code": "CONFLICT",
                "request_id": "req-3",
            })))
            .mount(&server)
            .await;
        let error = client(&server)
            .retire_token_key(&TokenKeyRetirementRequest::new(4))
            .await
            .expect_err("signing key refuses retirement");
        let crate::Error::Api { status, error } = error else {
            panic!("expected the decoded api envelope, got {error:?}");
        };
        assert_eq!(status, 409);
        assert_eq!(error.code, crate::ErrorCode::Conflict);
        assert!(error.detail.expect("rotate-first detail").contains("rotate first"));
    }

    #[tokio::test]
    async fn retiring_a_carried_sequence_names_the_token_count() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/v1/auth/tokens/keys/retire"))
            .respond_with(ResponseTemplate::new(409).set_body_json(json!({
                "message": "Conflict.",
                "detail": "keyring sequence 3 is still carried by 7 token(s)",
                "code": "CONFLICT",
                "request_id": "req-4",
            })))
            .mount(&server)
            .await;
        let error = client(&server)
            .retire_token_key(&TokenKeyRetirementRequest::new(3))
            .await
            .expect_err("carried sequence refuses retirement");
        let crate::Error::Api { error, .. } = error else {
            panic!("expected the decoded api envelope, got {error:?}");
        };
        assert!(
            error
                .detail
                .expect("count detail")
                .contains("still carried by 7 token(s)")
        );
    }

    #[tokio::test]
    async fn deployments_without_a_durable_database_answer_unavailable() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/v1/auth/tokens/keys/rotate"))
            .respond_with(ResponseTemplate::new(503).set_body_json(json!({
                "message": "Token key rotation requires a durable database.",
                "code": "UNAVAILABLE",
                "request_id": "req-5",
            })))
            .mount(&server)
            .await;
        let error = client(&server)
            .rotate_token_keys_default()
            .await
            .expect_err("no durable db");
        let crate::Error::Api { status, error } = error else {
            panic!("expected the decoded api envelope, got {error:?}");
        };
        assert_eq!(status, 503);
        assert_eq!(error.code, crate::ErrorCode::Unavailable);
    }

    #[tokio::test]
    async fn no_response_shape_can_carry_key_material() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/v1/auth/tokens/keys"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "signing": 1,
                "sequences": [],
                "unreadable": [],
                "tokens_by_sequence": [],
                "key_material": "MUST-NEVER-BE-READ",
            })))
            .mount(&server)
            .await;
        let state = client(&server)
            .token_key_state()
            .await
            .expect("smuggled keys drop at decode");
        let rendered = format!("{state:?}");
        assert!(!rendered.contains("MUST-NEVER-BE-READ"), "{rendered}");
    }
}
