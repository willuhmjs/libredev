//! Self-hosted workspace proxy payloads.
//!
//! Wire shapes for the `/workspaceproxies` management surface (create,
//! list, detail, update, delete) and the `/workspaceproxies/me/*` proxy
//! plane (register, heartbeat, deregister). The created and rotated
//! responses are the only surfaces that ever carry the plaintext credential;
//! like [`crate::CreatedProvisionerKey`], their `Debug` redacts the token.

use crate::wire_enum;
use serde::{Deserialize, Serialize};
use std::fmt;

wire_enum! {
    /// Proxy availability, derived from registration and heartbeat state at
    /// read time: `offline` never registered; `connected` is heartbeating
    /// inside its TTL; `unhealthy` registered but the TTL lapsed (its
    /// region is withheld from the relay map — region failover);
    /// `deregistered` was gracefully taken out of service.
    WorkspaceProxyStatus { Offline, Connected, Unhealthy, Deregistered }
}

/// Workspace proxy row. Never carries the credential: neither the secret
/// nor the hash, and not even the public id segment (which is only ever
/// named in audit diffs, following the provisioner-key precedent).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct WorkspaceProxy {
    pub id: uuid::Uuid,
    pub name: String,
    pub display_name: String,
    pub icon: String,
    /// Mesh relay region id advertised for this proxy (`>= 2`; `1` is the
    /// embedded control-plane region).
    pub region_id: i32,
    /// Wildcard host serving this proxy's workspace apps, empty until the
    /// proxy registers one.
    pub wildcard_hostname: String,
    /// Bare relay hostname, empty until the proxy ever registers.
    pub endpoint_host: String,
    pub wss_path: String,
    pub stun_port: u16,
    pub heartbeat_ttl_seconds: i32,
    /// Proxy binary version reported at registration.
    pub version: String,
    pub status: WorkspaceProxyStatus,
    #[serde(default)]
    pub registered_at: Option<chrono::DateTime<chrono::Utc>>,
    #[serde(default)]
    pub last_heartbeat_at: Option<chrono::DateTime<chrono::Utc>>,
    #[serde(default)]
    pub deregistered_at: Option<chrono::DateTime<chrono::Utc>>,
    pub created_at: chrono::DateTime<chrono::Utc>,
}

/// `POST /workspaceproxies` body. `region_id` is auto-assigned when unset;
/// an explicit id must be `>= 2` and unused.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct CreateWorkspaceProxy {
    pub name: String,
    #[serde(default)]
    pub display_name: String,
    #[serde(default)]
    pub icon: String,
    #[serde(default)]
    pub wildcard_hostname: String,
    #[serde(default)]
    pub region_id: Option<i32>,
    /// Liveness budget in seconds (10..=3600); the default is 120.
    #[serde(default)]
    pub heartbeat_ttl_seconds: Option<i32>,
}

/// `PATCH /workspaceproxies/{id|name}` body — metadata update and explicit
/// credential rotation. Every field is optional; an absent field keeps its
/// stored value (only actual changes reach the audit diff), and a body with
/// no field and `rotate_token: false` is rejected (400) rather than writing
/// an empty write. `name` is immutable (it is the CLI selector and audit
/// target), and the registration facts (`endpoint_host`, `wss_path`,
/// `stun_port`, `version`) belong to the proxy's own plane — neither is
/// accepted here. `rotate_token` is the explicit rotation verb: the old
/// credential is revoked in the same transaction that commits the new one,
/// and only then does the response carry a one-time plaintext token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct UpdateWorkspaceProxy {
    /// Replacement label; empty string clears it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    /// Replacement icon; empty string clears it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon: Option<String>,
    /// Replacement wildcard host; empty string clears it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wildcard_hostname: Option<String>,
    /// New liveness budget (10..=3600); takes effect at the next read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub heartbeat_ttl_seconds: Option<i32>,
    /// Re-pin the advertised relay region; must be `>= 2` and unused.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region_id: Option<i32>,
    /// Rotate the `ldv_px_` credential: the old token dies at commit, the
    /// new one is returned exactly once.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub rotate_token: bool,
}

/// Proxy row plus the rotated one-time credential. `token` is present
/// exactly when the PATCH asked for rotation; any other response never
/// carries a token key at all.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct UpdatedWorkspaceProxy {
    pub proxy: WorkspaceProxy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
}

impl fmt::Debug for UpdatedWorkspaceProxy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UpdatedWorkspaceProxy")
            .field("proxy", &self.proxy)
            .field("token", &self.token.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

/// Proxy row plus the one-time credential returned on create — the only
/// response that ever carries it.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct CreatedWorkspaceProxy {
    pub proxy: WorkspaceProxy,
    pub token: String,
}

impl fmt::Debug for CreatedWorkspaceProxy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreatedWorkspaceProxy")
            .field("proxy", &self.proxy)
            .field("token", &"<redacted>")
            .finish()
    }
}

/// `GET /workspaceproxies` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct WorkspaceProxiesResponse {
    pub proxies: Vec<WorkspaceProxy>,
}

/// `POST /workspaceproxies/me/register` body. The proxy is identified by
/// its credential, never by a body id; a declared `name` or `region_id`
/// must agree with the row the credential resolved to (registration cannot
/// retarget another proxy's identity).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct RegisterWorkspaceProxyRequest {
    /// Optional identity assertion; must equal the row's name when present.
    #[serde(default)]
    pub name: Option<String>,
    /// Optional region assertion; must equal the row's region when present.
    #[serde(default)]
    pub region_id: Option<i32>,
    /// Bare hostname (no scheme, no port) the mesh dials for this proxy.
    pub endpoint_host: String,
    /// Relay WebSocket path; defaults to `/api/v1/relay/ws`.
    #[serde(default)]
    pub wss_path: Option<String>,
    /// STUN port advertised for netcheck, `0` when the proxy serves none.
    #[serde(default)]
    pub stun_port: Option<u16>,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub icon: Option<String>,
    #[serde(default)]
    pub wildcard_hostname: Option<String>,
    /// Proxy binary version, recorded for operators.
    #[serde(default)]
    pub version: Option<String>,
}

/// `POST /workspaceproxies/me/register` response: the heartbeat budget the
/// daemon must keep (re-register or heartbeat inside it).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct RegisterWorkspaceProxyResponse {
    pub heartbeat_ttl_seconds: i32,
}

/// `POST /workspaceproxies/me/heartbeat` response. `deregistered` tells the
/// daemon the control plane took it out of service: stop serving and exit
/// instead of holding a withheld region up.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct WorkspaceProxyHeartbeatResponse {
    pub heartbeat_ttl_seconds: i32,
    pub deregistered: bool,
}

/// `POST /workspaceproxies/me/deregister` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct DeregisterWorkspaceProxyResponse {
    pub deregistered: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn update_body_defaults_to_no_fields_and_no_rotation() {
        let update: UpdateWorkspaceProxy = serde_json::from_value(json!({})).expect("empty body");
        assert_eq!(update.display_name, None);
        assert_eq!(update.region_id, None);
        assert!(!update.rotate_token, "rotation is never implicit");
        let update: UpdateWorkspaceProxy =
            serde_json::from_value(json!({ "rotate_token": true })).expect("rotation body");
        assert!(update.rotate_token);
        // A PATCH serializes only what it asserts: absent fields are absent
        // keys (not nulls) and a false rotation flag is not sent at all.
        let body = serde_json::to_value(UpdateWorkspaceProxy {
            display_name: Some("Frankfurt".to_owned()),
            icon: None,
            wildcard_hostname: None,
            heartbeat_ttl_seconds: None,
            region_id: None,
            rotate_token: false,
        })
        .expect("serialize");
        assert_eq!(body, json!({ "display_name": "Frankfurt" }));
    }

    #[test]
    fn updated_response_omits_the_token_key_unless_rotated() {
        let row = WorkspaceProxy {
            id: uuid::Uuid::nil(),
            name: "eu-west".to_owned(),
            display_name: String::new(),
            icon: String::new(),
            region_id: 2,
            wildcard_hostname: String::new(),
            endpoint_host: String::new(),
            wss_path: "/api/v1/relay/ws".to_owned(),
            stun_port: 0,
            heartbeat_ttl_seconds: 120,
            version: String::new(),
            status: WorkspaceProxyStatus::Offline,
            registered_at: None,
            last_heartbeat_at: None,
            deregistered_at: None,
            created_at: chrono::Utc::now(),
        };
        let value = serde_json::to_value(UpdatedWorkspaceProxy {
            proxy: row.clone(),
            token: None,
        })
        .expect("serialize");
        assert!(
            value.get("token").is_none(),
            "no token key without rotation"
        );
        let value = serde_json::to_value(UpdatedWorkspaceProxy {
            proxy: row,
            token: Some("ldv_px_aaaaaaaaaaaa_bb".to_owned()),
        })
        .expect("serialize");
        assert_eq!(value["token"], json!("ldv_px_aaaaaaaaaaaa_bb"));
    }

    #[test]
    fn updated_response_debug_redacts_the_token() {
        let row = WorkspaceProxy {
            id: uuid::Uuid::nil(),
            name: "eu-west".to_owned(),
            display_name: String::new(),
            icon: String::new(),
            region_id: 2,
            wildcard_hostname: String::new(),
            endpoint_host: String::new(),
            wss_path: "/api/v1/relay/ws".to_owned(),
            stun_port: 0,
            heartbeat_ttl_seconds: 120,
            version: String::new(),
            status: WorkspaceProxyStatus::Offline,
            registered_at: None,
            last_heartbeat_at: None,
            deregistered_at: None,
            created_at: chrono::Utc::now(),
        };
        let debug = format!(
            "{:?}",
            UpdatedWorkspaceProxy {
                proxy: row,
                token: Some("ldv_px_aaaaaaaaaaaa_bb".to_owned()),
            }
        );
        assert!(!debug.contains("aaaaaaaaaaaa"), "Debug leaked: {debug}");
        assert!(debug.contains("<redacted>"));
    }
}
