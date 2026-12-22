//! Golden roundtrips: struct wire shape (`snake_case`, RFC 3339, `_ms`,
//! empty collections as `[]`).

use chrono::{TimeZone, Utc};
use libredev_types::auth::{
    AllowTarget, AuthToken, BootstrapResponse, CreateTokenRequest, TokenKind,
};
use libredev_types::builds::{Build, CreateBuildRequest, Transition};
use libredev_types::groups::{Group, GroupSource};
use libredev_types::jobs::JobInput;
use libredev_types::quotas::{QuotaPolicy, UpdateQuotaPolicy, WorkspaceQuota};
use libredev_types::resources::Resource;
use libredev_types::templates::{BuildParameter, TemplateVersionParameter};
use libredev_types::users::{UserRole, UserStatus};
use serde_json::{Value, json};

#[test]
fn quota_policy_roundtrips() {
    let json = r#"{"owner_id":"018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a55","organization_id":"018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a55","allowance_ms":7200000,"consumed_ms":3600000,"fence_version":3,"updated_at":"2026-12-18T09:30:00Z"}"#;
    let parsed: QuotaPolicy = serde_json::from_str(json).expect("parse");
    assert_eq!(
        parsed.updated_at,
        Utc.with_ymd_and_hms(2026, 12, 18, 9, 30, 0).unwrap()
    );
    assert_eq!(serde_json::to_string(&parsed).expect("serialize"), json);
}

#[test]
fn workspace_quota_roundtrips_in_milliseconds() {
    let json = r#"{"workspace_id":"018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a55","allowance_ms":7200000,"consumed_ms":3600000}"#;
    let parsed: WorkspaceQuota = serde_json::from_str(json).expect("parse");
    assert_eq!(parsed.allowance_ms, 7_200_000);
    assert_eq!(parsed.consumed_ms, 3_600_000);
    assert_eq!(serde_json::to_string(&parsed).expect("serialize"), json);
}

/// C04 sweep: every quota-bearing catalog shape serializes only `*_ms`
/// duration keys. No key may carry the retired credits flavor, and a
/// re-serialized payload decodes back to the same values (identity).
#[test]
fn quota_wire_fields_carry_only_ms_suffixes() {
    fn keys(value: &Value, out: &mut Vec<String>) {
        match value {
            Value::Object(entries) => {
                for (key, child) in entries {
                    out.push(key.clone());
                    keys(child, out);
                }
            }
            Value::Array(items) => {
                for child in items {
                    keys(child, out);
                }
            }
            _ => {}
        }
    }

    let owner: uuid::Uuid = ID.parse().expect("uuid");
    let payloads = vec![
        serde_json::to_value(WorkspaceQuota {
            workspace_id: owner,
            allowance_ms: 7_200_000,
            consumed_ms: 3_600_000,
        })
        .expect("workspace quota"),
        serde_json::to_value(UpdateQuotaPolicy {
            owner_id: owner,
            allowance_ms: 7_200_000,
        })
        .expect("update policy"),
        serde_json::to_value(Group {
            id: owner,
            organization_id: owner,
            name: "devs".into(),
            display_name: "Devs".into(),
            avatar_url: String::new(),
            source: GroupSource::User,
            members: vec![],
            total_member_count: 0,
            quota_allowance_ms: 86_400_000,
            created_at: Utc.with_ymd_and_hms(2026, 12, 18, 9, 30, 0).unwrap(),
            updated_at: Utc.with_ymd_and_hms(2026, 12, 18, 9, 30, 0).unwrap(),
        })
        .expect("group"),
        serde_json::to_value(Resource {
            id: owner,
            job_id: owner,
            transition: Transition::Start,
            kind: "docker_container".into(),
            name: "dev".into(),
            hidden: false,
            icon: String::new(),
            agents: vec![],
            metadata: vec![],
            daily_cost_ms: 86_400_000,
            created_at: Utc.with_ymd_and_hms(2026, 12, 18, 9, 30, 0).unwrap(),
        })
        .expect("resource"),
    ];
    for payload in &payloads {
        let mut names = Vec::new();
        keys(payload, &mut names);
        assert!(
            names.iter().all(|key| !key.contains("credit")),
            "retired credit-flavored key in payload: {names:?}"
        );
        assert!(
            names.iter().any(|key| key.ends_with("_ms")),
            "payload carries no ms duration key: {names:?}"
        );
    }
    // Identity: renaming the field names never moved a value.
    let quota: WorkspaceQuota =
        serde_json::from_value(payloads[0].clone()).expect("workspace quota roundtrip");
    assert_eq!(quota.allowance_ms, 7_200_000);
    assert_eq!(quota.consumed_ms, 3_600_000);
}

#[test]
fn parameter_schema_is_raw_json() {
    let json = r#"{"name":"region","schema":{"type":"string","x-libredev":{"form":"dropdown"}}}"#;
    let parsed: TemplateVersionParameter = serde_json::from_str(json).expect("parse");
    assert_eq!(parsed.schema["x-libredev"]["form"], "dropdown");
    assert_eq!(serde_json::to_string(&parsed).expect("serialize"), json);
}

const ID: &str = "018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a55";
const TIMESTAMP: &str = "2026-12-18T09:30:00Z";

#[test]
fn create_build_request_uses_rich_parameters_and_base64_state() {
    let request = CreateBuildRequest {
        transition: Transition::Start,
        template_version_id: Some(ID.parse().expect("uuid")),
        rich_parameter_values: vec![BuildParameter {
            name: "region".into(),
            value: "us-east".into(),
        }],
        preset_id: None,
        dry_run: true,
        state: Some("AAEC/w==".into()),
        orphan: true,
    };
    let expected = json!({
        "transition": "start",
        "template_version_id": ID,
        "rich_parameter_values": [{"name": "region", "value": "us-east"}],
        "dry_run": true,
        "state": "AAEC/w==",
        "orphan": true,
    });
    assert_eq!(serde_json::to_value(&request).expect("serialize"), expected);
    let decoded: CreateBuildRequest = serde_json::from_value(expected).expect("decode");
    assert_eq!(decoded, request);
    assert_eq!(decoded.state.as_deref(), Some("AAEC/w=="));
}

#[test]
fn create_build_request_omits_only_optional_none_fields() {
    let request = CreateBuildRequest {
        transition: Transition::Stop,
        template_version_id: None,
        rich_parameter_values: vec![],
        preset_id: None,
        dry_run: false,
        state: None,
        orphan: false,
    };
    assert_eq!(
        serde_json::to_value(request).expect("serialize"),
        json!({
            "transition": "stop",
            "rich_parameter_values": [],
            "dry_run": false,
            "orphan": false,
        })
    );
}

#[test]
fn create_build_request_rejects_legacy_parameters() {
    let error = serde_json::from_value::<CreateBuildRequest>(json!({
        "transition": "start",
        "parameters": [{"name": "region", "value": "us-east"}],
    }))
    .expect_err("legacy parameters must not be discarded");
    let message = error.to_string();
    assert!(
        message.contains("unknown field `parameters`"),
        "unexpected error: {message}"
    );
}

#[test]
fn response_nullable_fields_are_explicit_null() {
    let input = JobInput {
        template_version_id: None,
        workspace_build_id: None,
        error: None,
    };
    assert_eq!(
        serde_json::to_string(&input).expect("serialize"),
        r#"{"template_version_id":null,"workspace_build_id":null,"error":null}"#
    );
    let target = AllowTarget {
        cidr: None,
        instance_id: None,
    };
    assert_eq!(
        serde_json::to_string(&target).expect("serialize"),
        r#"{"cidr":null,"instance_id":null}"#
    );

    let build: Build = serde_json::from_value(build_json()).expect("build");
    let encoded = serde_json::to_value(build).expect("serialize build");
    assert_eq!(encoded.get("preset_id"), Some(&Value::Null));
    assert_eq!(encoded.get("deadline"), Some(&Value::Null));
    assert_eq!(encoded["job"]["input"].get("error"), Some(&Value::Null));
}

#[test]
fn token_dtos_match_the_server_shape() {
    let token_json = json!({
        "id": "a1B2c3D4e5F6",
        "user_id": ID,
        "name": "automation",
        "kind": "pat",
        "scopes": ["read", "token:manage"],
        "created_at": TIMESTAMP,
        "expires_at": "2026-12-25T09:30:00Z",
        "last_used_at": null,
        "revoked_at": null,
    });
    let token: AuthToken = serde_json::from_value(token_json.clone()).expect("token");
    assert_eq!(token.id, "a1B2c3D4e5F6");
    assert_eq!(token.id.len(), 12);
    assert_eq!(token.kind, TokenKind::Pat);
    assert_eq!(serde_json::to_value(token).expect("serialize"), token_json);

    let create = CreateTokenRequest {
        name: Some("automation".into()),
        lifetime_ms: Some(3_600_000),
        scopes: vec!["read".into()],
    };
    assert_eq!(
        serde_json::to_value(&create).expect("serialize create"),
        json!({"name": "automation", "lifetime_ms": 3_600_000, "scopes": ["read"]})
    );
    let aliased: CreateTokenRequest = serde_json::from_value(json!({
        "token_name": "legacy-name",
        "scopes": [],
    }))
    .expect("decode alias");
    assert_eq!(aliased.name.as_deref(), Some("legacy-name"));
    assert_eq!(aliased.lifetime_ms, None);
    assert_eq!(
        serde_json::to_value(CreateTokenRequest {
            name: None,
            lifetime_ms: None,
            scopes: vec![],
        })
        .expect("serialize defaults"),
        json!({"scopes": []})
    );
}

#[test]
fn create_token_request_rejects_unsupported_fields() {
    let cases = [
        (
            "allow_list",
            json!({
                "name": "automation",
                "lifetime_ms": 3_600_000,
                "scopes": ["read"],
                "allow_list": [{"cidr": "192.0.2.0/24", "instance_id": null}],
            }),
        ),
        (
            "future_field",
            json!({
                "name": "automation",
                "lifetime_ms": 3_600_000,
                "scopes": ["read"],
                "future_field": true,
            }),
        ),
    ];
    let mut accepted = Vec::new();
    for (field, payload) in cases {
        match serde_json::from_value::<CreateTokenRequest>(payload) {
            Ok(_) => accepted.push(field),
            Err(error) => {
                let message = error.to_string();
                assert!(
                    message.contains(&format!("unknown field `{field}`")),
                    "unexpected error for {field}: {message}"
                );
            }
        }
    }
    assert!(
        accepted.is_empty(),
        "decoded requests with unsupported fields: {accepted:?}"
    );
}

#[test]
fn bootstrap_uses_the_compact_user_view() {
    let body = json!({
        "user": {
            "id": ID,
            "email": "owner@example.com",
            "username": "owner",
            "role": "owner",
            "status": "active",
            "created_at": TIMESTAMP,
        },
        "session_token": "ldv_at_session",
    });
    let decoded: BootstrapResponse = serde_json::from_value(body.clone()).expect("bootstrap");
    assert_eq!(decoded.user.role, UserRole::Owner);
    assert_eq!(decoded.user.status, UserStatus::Active);
    assert_eq!(serde_json::to_value(decoded).expect("serialize"), body);
}

fn build_json() -> Value {
    let user = json!({
        "id": ID,
        "username": "dev",
        "name": "Dev",
        "avatar_url": "",
    });
    json!({
        "id": ID,
        "workspace_id": ID,
        "workspace_name": "dev",
        "workspace_owner": user,
        "template_version_id": ID,
        "template_version_name": "v1",
        "build_number": 1,
        "transition": "start",
        "initiator": user,
        "job": {
            "id": ID,
            "organization_id": ID,
            "initiator_id": ID,
            "kind": "workspace_build",
            "status": "pending",
            "error": null,
            "error_code": null,
            "created_at": TIMESTAMP,
            "started_at": null,
            "completed_at": null,
            "canceled_at": null,
            "file_id": ID,
            "tags": {},
            "queue_position": 0,
            "queue_size": 0,
            "input": {
                "template_version_id": null,
                "workspace_build_id": null,
                "error": null,
            },
            "available_worker_ids": [],
            "logs_overflowed": false,
        },
        "reason": "initiator",
        "resources": [],
        "deadline": null,
        "max_deadline": null,
        "status": "pending",
        "daily_cost_ms": 0,
        "matched_provisioners": null,
        "has_external_agent": false,
        "preset_id": null,
        "created_at": TIMESTAMP,
        "updated_at": TIMESTAMP,
    })
}
