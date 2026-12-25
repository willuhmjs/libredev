//! Shared wire types for the prebuild-claim agent reinit stream.
//!
//! The pubsub wake and the SSE event are deliberately different contracts.
//! `PrebuildReinitWake` is only an identity hint; consumers must re-read the
//! durable reinit row. `PrebuildReinitEvent` is the authorized SSE projection
//! of that row. Neither type carries credentials, secret material, provisioner
//! state, or a fabricated payload sequence.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// The only reinit reason currently written by the claim transaction.
pub const PREBUILD_REINIT_REASON: &str = "prebuild_claimed";
/// The fixed change marker in the identity-only pubsub wake.
pub const PREBUILD_REINIT_CHANGE: &str = "prebuild-reinit";
/// Fixed bound for an identity wake containing two canonical UUIDs and the
/// fixed change marker. The realtime publish cap remains a separate backstop.
pub const PREBUILD_REINIT_WAKE_MAX_BYTES: usize = 256;
/// Fixed bound for one SSE JSON body. The server also restricts `reason` to
/// the single stored value above before constructing this DTO.
pub const PREBUILD_REINIT_EVENT_MAX_BYTES: usize = 512;

/// Strict query for `GET /api/v1/agent/reinit`.
///
/// `wait` is required so older clients cannot accidentally obtain durable
/// replay. `wait=false` is the explicit listen-without-initial-seed shape.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema, utoipa::IntoParams))]
#[cfg_attr(feature = "utoipa", into_params(parameter_in = Query))]
pub struct PrebuildReinitQuery {
    pub wait: bool,
}

/// Identity-only transactional/local wake on `prebuild_reinit:<workspace_id>`.
///
/// Use [`PrebuildReinitWake::new`] rather than assembling arbitrary change
/// markers. This payload is never authoritative stream state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct PrebuildReinitWake {
    pub workspace_id: Uuid,
    pub build_id: Uuid,
    pub change: String,
}

impl PrebuildReinitWake {
    /// Construct the only valid wake shape.
    #[must_use]
    pub fn new(workspace_id: Uuid, build_id: Uuid) -> Self {
        Self {
            workspace_id,
            build_id,
            change: PREBUILD_REINIT_CHANGE.to_owned(),
        }
    }
}

/// Authorized SSE projection of one emitted durable reinit row.
///
/// The claim `build_id` is carried by the SSE `id:` field, not duplicated in
/// this body. `owner_id` is the NEW owner stored by the claim transaction;
/// it is never accepted from the request. Unknown fields are rejected by the
/// agent parser so a newer payload cannot silently smuggle credentials or
/// other data past an older client.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct PrebuildReinitEvent {
    pub workspace_id: Uuid,
    pub owner_id: Uuid,
    pub reason: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_is_strict_and_requires_one_boolean_wait() {
        let query: PrebuildReinitQuery =
            serde_json::from_str(r#"{"wait":true}"#).expect("valid query");
        assert!(query.wait);
        for raw in [
            r#"{}"#,
            r#"{"wait":"true"}"#,
            r#"{"wait":true,"workspace_id":"00000000-0000-0000-0000-000000000000"}"#,
            r#"{"wait":true,"wait":false}"#,
        ] {
            assert!(
                serde_json::from_str::<PrebuildReinitQuery>(raw).is_err(),
                "accepted invalid query {raw}"
            );
        }
    }

    #[test]
    fn wake_is_bounded_identity_only() {
        let workspace_id = Uuid::now_v7();
        let build_id = Uuid::now_v7();
        let wake = PrebuildReinitWake::new(workspace_id, build_id);
        let bytes = serde_json::to_vec(&wake).expect("serialize wake");
        assert!(bytes.len() <= PREBUILD_REINIT_WAKE_MAX_BYTES);
        let value: serde_json::Value = serde_json::from_slice(&bytes).expect("wake JSON");
        let object = value.as_object().expect("wake object");
        assert_eq!(object.len(), 3);
        assert_eq!(value["workspace_id"], workspace_id.to_string());
        assert_eq!(value["build_id"], build_id.to_string());
        assert_eq!(value["change"], PREBUILD_REINIT_CHANGE);
        for forbidden in [
            "owner_id",
            "reason",
            "seq",
            "token",
            "plaintext",
            "ciphertext",
            "secret",
        ] {
            assert!(value.get(forbidden).is_none(), "leaked {forbidden}");
        }
        assert!(
            serde_json::from_str::<PrebuildReinitWake>(
                &format!(
                    "{{\"workspace_id\":\"{workspace_id}\",\"build_id\":\"{build_id}\",\"change\":\"prebuild-reinit\",\"token\":\"x\"}}"
                )
            )
            .is_err(),
            "unknown wake fields must fail closed"
        );
    }

    #[test]
    fn event_has_exact_row_projection_and_rejects_unknown_fields() {
        let workspace_id = Uuid::now_v7();
        let owner_id = Uuid::now_v7();
        let event = PrebuildReinitEvent {
            workspace_id,
            owner_id,
            reason: PREBUILD_REINIT_REASON.to_owned(),
        };
        let bytes = serde_json::to_vec(&event).expect("serialize event");
        assert!(bytes.len() <= PREBUILD_REINIT_EVENT_MAX_BYTES);
        let value: serde_json::Value = serde_json::from_slice(&bytes).expect("event JSON");
        let object = value.as_object().expect("event object");
        assert_eq!(object.len(), 3);
        assert_eq!(value["workspace_id"], workspace_id.to_string());
        assert_eq!(value["owner_id"], owner_id.to_string());
        assert_eq!(value["reason"], PREBUILD_REINIT_REASON);
        for forbidden in [
            "build_id",
            "seq",
            "token",
            "plaintext",
            "ciphertext",
            "secret",
            "status",
            "error",
        ] {
            assert!(value.get(forbidden).is_none(), "leaked {forbidden}");
        }
        assert!(
            serde_json::from_str::<PrebuildReinitEvent>(&format!(
                "{{\"workspace_id\":\"{workspace_id}\",\"owner_id\":\"{owner_id}\",\"reason\":\"prebuild_claimed\",\"ciphertext\":\"x\"}}"
            ))
            .is_err(),
            "unknown event fields must fail closed"
        );
    }
}
