//! Authenticated health report (spec 17 section 2.2 via spec 16 catalog).

use crate::wire_enum;
use serde::{Deserialize, Serialize};

wire_enum! {
    /// Report/section severity.
    HealthSeverity { Ok, Warning, Error }
}

wire_enum! {
    /// Health sections; snake_case fix of Coder's PascalCase values.
    /// `realtime` is the spec-21 pubsub/stream section (append-only code
    /// table extension, spec 17 section 2.2).
    HealthSection { Database, Provisioners, Websocket, AccessUrl, Wireguard, Realtime }
}

/// Stable-coded warning/error message inside a section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct HealthMessage {
    pub code: String,
    pub message: String,
}

/// Per-section report; extra per-section detail stays a free object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct HealthSectionReport {
    pub section: HealthSection,
    pub severity: HealthSeverity,
    #[serde(default)]
    pub error: Option<String>,
    pub warnings: Vec<HealthMessage>,
    pub dismissed: bool,
    /// Section-specific fields serialized alongside the common fields.
    #[serde(flatten)]
    pub detail: serde_json::Value,
}

/// Deployment health settings (`GET`/`PUT /debug/health/settings`). The
/// sections listed in `dismissed_sections` are muted: every report marks
/// them `dismissed` at serve time while still computing and carrying their
/// checks, so unmuting restores the warnings with no rebuild semantics.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct HealthSettings {
    /// Sections an operator has muted. Writes reject `unknown` wire values
    /// and duplicates; reads always answer a valid list (empty when unset).
    #[serde(default)]
    pub dismissed_sections: Vec<HealthSection>,
}

/// Full authenticated health report. Coder's version field name carried the
/// brand; renamed to `server_version` per the naming contract (spec 22).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct HealthReport {
    pub time: chrono::DateTime<chrono::Utc>,
    pub severity: HealthSeverity,
    pub server_version: String,
    pub sections: Vec<HealthSectionReport>,
}

// ---------------------------------------------------------------------------
// Replica health (spec 21 section 2.6 "Replica liveness for UI"; path
// `GET /api/v1/replicas` per the M5 fork resolution in spec 26, backed by
// the `nodes` table per spec 01).
// ---------------------------------------------------------------------------

wire_enum! {
    /// Registry state of a replica row (the 0002 `nodes.status` CHECK).
    /// Replica rows carry `ready` while heartbeating and `unhealthy` once
    /// the membership reap closes them; the mesh-endpoint vocabulary is
    /// included because replica rows share `nodes` with those rows
    /// (inventory 36, D5).
    ReplicaStatus { Registered, Ready, Unhealthy, Draining, Drained }
}

/// One control-plane replica registry row. Fields exist only where the
/// membership layer records the fact; Coder's per-replica database and
/// replica sub-reports (`friendly`/`hint` messages) and build URLs are
/// omitted because nothing in the corpus-mandated data source computes
/// them (see the `scheduler::replicas` handler docs).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct ReplicaView {
    /// Replica id (`nodes.id`; also stamped on agent rows for
    /// observability, spec 21 section 2.6).
    pub id: uuid::Uuid,
    /// Registry name; today the replica id string, which is what the
    /// boot registration writes.
    pub name: String,
    /// Host the replica registered from (`nodes.hostname`).
    pub hostname: String,
    /// Build version stamped at the last register/heartbeat.
    pub version: String,
    /// Registry state. Distinct from [`Self::healthy`]: a heartbeat that
    /// aged out reads `healthy = false` immediately, while `status` keeps
    /// saying `ready` until the reap election closes the row.
    pub status: ReplicaStatus,
    /// Live per the membership staleness test: not stopped, and
    /// `heartbeat_at + dead_after_seconds` has not passed. The server
    /// computes it in SQL from the same columns the shard-placement
    /// membership view uses, so the two views never disagree.
    pub healthy: bool,
    /// `nodes.is_primary` as registered. Every boot registration stamps
    /// the primary bit today and no controller election writes this
    /// column, so it distinguishes rows only once a non-primary writer
    /// exists; it is surfaced honestly rather than invented as a role.
    pub is_primary: bool,
    /// Advertised relay endpoint (`nodes.relay_address`), null when the
    /// replica registered none. The only address the membership layer
    /// actually advertises; `nodes.network_endpoint` is registered empty
    /// for replica rows, so no external/native URL is surfaced.
    #[serde(default)]
    pub relay_address: Option<String>,
    /// When this replica first registered its row at boot.
    pub started_at: chrono::DateTime<chrono::Utc>,
    /// When the reap (or a clean shutdown) closed the row; null while the
    /// replica is live.
    #[serde(default)]
    pub stopped_at: Option<chrono::DateTime<chrono::Utc>>,
    /// Last heartbeat stamp (`nodes.heartbeat_at`, spec 21's 5 s cadence).
    pub heartbeat_at: chrono::DateTime<chrono::Utc>,
    /// Per-row dead-after threshold in seconds: the 0002
    /// `heartbeat_interval` column carries the staleness window (spec 21
    /// "stale > 15 s = dead"; the membership layer registers 15).
    pub dead_after_seconds: i64,
}

/// `GET /api/v1/replicas` response body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct ReplicasResponse {
    /// Number of rows in `replicas`; includes reaped (stopped) rows, the
    /// deployment-wide registry view.
    pub count: u32,
    /// Replica registry rows ordered by id (the membership sort order, so
    /// consumers and shard placement agree).
    pub replicas: Vec<ReplicaView>,
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn section_detail_is_flattened_and_roundtrips() {
        let report = HealthSectionReport {
            section: HealthSection::Database,
            severity: HealthSeverity::Warning,
            error: None,
            warnings: vec![HealthMessage {
                code: "LDB02".to_owned(),
                message: "latency above threshold".to_owned(),
            }],
            dismissed: false,
            detail: json!({
                "reachable": true,
                "latency_ms": 20,
                "samples": [4, 8, 20, 21, 22],
                "probe": { "query": "SELECT 1" },
            }),
        };

        let encoded = serde_json::to_value(&report).expect("serialize section");
        assert_eq!(
            encoded,
            json!({
                "section": "database",
                "severity": "warning",
                "error": null,
                "warnings": [{
                    "code": "LDB02",
                    "message": "latency above threshold",
                }],
                "dismissed": false,
                "reachable": true,
                "latency_ms": 20,
                "samples": [4, 8, 20, 21, 22],
                "probe": { "query": "SELECT 1" },
            })
        );
        let decoded: HealthSectionReport =
            serde_json::from_value(encoded).expect("deserialize section");
        assert_eq!(decoded, report);
    }

    fn fixed_time() -> chrono::DateTime<chrono::Utc> {
        chrono::DateTime::parse_from_rfc3339("2026-01-01T00:00:00Z")
            .expect("fixed instant")
            .with_timezone(&chrono::Utc)
    }

    #[test]
    fn health_settings_roundtrip_and_defaults() {
        let settings = HealthSettings {
            dismissed_sections: vec![HealthSection::Database, HealthSection::Realtime],
        };
        let encoded = serde_json::to_value(&settings).expect("serialize settings");
        assert_eq!(
            encoded,
            serde_json::json!({ "dismissed_sections": ["database", "realtime"] })
        );
        let decoded: HealthSettings =
            serde_json::from_value(encoded).expect("deserialize settings");
        assert_eq!(decoded, settings);

        // An absent list reads as "nothing muted", and an `unknown` wire
        // value decodes to the enum fallback for the handler to reject.
        let empty: HealthSettings =
            serde_json::from_value(serde_json::json!({})).expect("default settings");
        assert_eq!(empty, HealthSettings::default());
        assert!(empty.dismissed_sections.is_empty());
        let newer: HealthSettings = serde_json::from_value(serde_json::json!(
            { "dismissed_sections": ["somewhere_new"] }
        ))
        .expect("unknown wire values decode");
        assert_eq!(newer.dismissed_sections, vec![HealthSection::Unknown]);
    }

    #[test]
    fn replica_view_roundtrips_with_snake_case_status_and_nulls() {
        let replica = ReplicaView {
            id: uuid::Uuid::nil(),
            name: uuid::Uuid::nil().to_string(),
            hostname: "replica-0".to_owned(),
            version: "v0.1.0".to_owned(),
            status: ReplicaStatus::Ready,
            healthy: true,
            is_primary: true,
            relay_address: None,
            started_at: fixed_time(),
            stopped_at: None,
            heartbeat_at: fixed_time(),
            dead_after_seconds: 15,
        };
        let response = ReplicasResponse {
            count: 1,
            replicas: vec![replica.clone()],
        };

        let encoded = serde_json::to_value(&response).expect("serialize replicas");
        assert_eq!(encoded["count"], serde_json::json!(1));
        let row = &encoded["replicas"][0];
        assert_eq!(row["status"], serde_json::json!("ready"));
        // Absent values serialize as explicit nulls, not dropped keys.
        assert!(row.get("stopped_at").is_some() && row["stopped_at"].is_null());
        assert!(row.get("relay_address").is_some() && row["relay_address"].is_null());
        let decoded: ReplicasResponse =
            serde_json::from_value(encoded).expect("deserialize replicas");
        assert_eq!(decoded, response);
    }
}
