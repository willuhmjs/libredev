//! Golden roundtrips: struct wire shape (`snake_case`, RFC 3339, versioned
//! credit/legacy fields, empty collections as `[]`).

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
use libredev_types::users::{User, UserRole, UserStatus};
use serde_json::{Value, json};

#[test]
fn quota_policy_roundtrips_without_converting_legacy_units() {
    let json = r#"{"owner_id":"018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a55","organization_id":"018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a55","allowance_credits":2,"consumed_credits":1,"allowance_ms":7200000,"consumed_ms":3600000,"fence_version":3,"updated_at":"2026-12-18T09:30:00Z"}"#;
    let parsed: QuotaPolicy = serde_json::from_str(json).expect("parse");
    assert_eq!(parsed.allowance_credits, 2);
    assert_eq!(parsed.consumed_credits, 1);
    assert_eq!(parsed.allowance_ms, 7_200_000);
    assert_eq!(parsed.consumed_ms, 3_600_000);
    assert_eq!(
        parsed.updated_at,
        Utc.with_ymd_and_hms(2026, 12, 18, 9, 30, 0).unwrap()
    );
    assert_eq!(serde_json::to_string(&parsed).expect("serialize"), json);
}

#[test]
fn workspace_quota_distinguishes_unknown_cost_from_zero() {
    let json = r#"{"workspace_id":"018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a55","allowance_credits":2,"consumed_credits":0,"cost_known":false,"allowance_ms":7200000,"consumed_ms":3600000}"#;
    let parsed: WorkspaceQuota = serde_json::from_str(json).expect("parse");
    assert_eq!(parsed.allowance_credits, 2);
    assert_eq!(parsed.consumed_credits, 0);
    assert!(!parsed.cost_known);
    assert_eq!(parsed.allowance_ms, 7_200_000);
    assert_eq!(parsed.consumed_ms, Some(3_600_000));
    assert_eq!(serde_json::to_string(&parsed).expect("serialize"), json);
}

/// Quota schema v2 carries generic credits alongside explicitly deprecated
/// millisecond fields. Similar numbers in the two families remain unrelated.
#[test]
fn quota_wire_fields_carry_versioned_credit_and_legacy_units() {
    let owner: uuid::Uuid = ID.parse().expect("uuid");
    let timestamp = Utc.with_ymd_and_hms(2026, 12, 18, 9, 30, 0).unwrap();
    let group = serde_json::to_value(Group {
        id: owner,
        organization_id: owner,
        name: "devs".into(),
        display_name: "Devs".into(),
        avatar_url: String::new(),
        source: GroupSource::User,
        members_count: 0,
        quota_allowance_credits: Some(3),
        quota_allowance_ms: 86_400_000,
        created_at: timestamp,
        updated_at: timestamp,
    })
    .expect("group");
    assert_eq!(group["quota_allowance_credits"], json!(3));
    assert_eq!(group["quota_allowance_ms"], json!(86_400_000));

    let mut legacy_group_json = group.clone();
    legacy_group_json
        .as_object_mut()
        .expect("group object")
        .remove("quota_allowance_credits");
    let legacy_group: Group =
        serde_json::from_value(legacy_group_json).expect("legacy group without credit field");
    assert_eq!(legacy_group.quota_allowance_credits, None);
    assert_eq!(legacy_group.quota_allowance_ms, 86_400_000);

    let resource = serde_json::to_value(Resource {
        id: owner,
        job_id: owner,
        transition: Transition::Start,
        kind: "docker_container".into(),
        name: "dev".into(),
        hidden: false,
        icon: String::new(),
        agents: vec![],
        metadata: vec![],
        daily_cost_credits: Some(2),
        daily_cost_ms: Some(86_400_000),
        created_at: timestamp,
    })
    .expect("resource");
    assert_eq!(resource["daily_cost_credits"], json!(2));
    assert_eq!(resource["daily_cost_ms"], json!(86_400_000));
    let decoded: Resource = serde_json::from_value(resource).expect("resource roundtrip");
    assert_eq!(decoded.daily_cost_ms, Some(86_400_000));

    let update = serde_json::to_value(UpdateQuotaPolicy {
        owner_id: owner,
        allowance_credits: Some(4),
        allowance_ms: None,
    })
    .expect("update policy");
    assert_eq!(update, json!({"owner_id": owner, "allowance_credits": 4}));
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
        variable_values: None,
        preset_id: None,
        dry_run: true,
        state: Some("AAEC/w==".into()),
        orphan: true,
        secrets: vec![],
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
        variable_values: None,
        preset_id: None,
        dry_run: false,
        state: None,
        orphan: false,
        secrets: vec![],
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
    assert_eq!(encoded["job"].get("error"), Some(&Value::Null));
    assert_eq!(encoded.get("matched_provisioners"), Some(&Value::Null));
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
        allowed_resources: vec![],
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
            allowed_resources: vec![],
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

/// Byte-pin the shared DTO against the mounted backfill projection. This
/// covers explicit nulls, the service-account/login-type coupling, and the
/// nested role's nullable organization id in the same field order as Serde's
/// server response.
#[test]
fn user_dto_matches_mounted_backfill_payload_byte_for_byte() {
    let payload = r#"{"id":"018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a55","username":"robot","name":"Robot","avatar_url":"","email":"","created_at":"2026-12-18T09:30:00Z","updated_at":"2026-12-18T09:30:00Z","last_seen_at":null,"status":"active","login_type":"none","is_service_account":true,"organization_ids":["018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a55"],"roles":[{"name":"member","display_name":"Member","organization_id":null}]}"#;
    let decoded: User = serde_json::from_str(payload).expect("mounted user payload");
    assert_eq!(decoded.status, UserStatus::Active);
    assert_eq!(decoded.login_type, libredev_types::LoginType::None);
    assert!(decoded.is_service_account);
    assert_eq!(decoded.last_seen_at, None);
    assert_eq!(decoded.roles[0].organization_id, None);
    assert_eq!(
        serde_json::to_string(&decoded).expect("serialize mounted user"),
        payload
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
    // The mounted server view (`builds::store::BuildView`): flat
    // `initiator_id`, the embedded `BuildJob` summary, and resources only
    // once projected.
    json!({
        "id": ID,
        "workspace_id": ID,
        "workspace_name": "dev",
        "template_version_id": ID,
        "template_version_name": "v1",
        "build_number": 1,
        "transition": "start",
        "reason": "initiator",
        "initiator_id": ID,
        "job": {
            "id": ID,
            "status": "pending",
            "created_at": TIMESTAMP,
            "started_at": null,
            "completed_at": null,
            "canceled_at": null,
        },
        "status": "pending",
        "daily_cost_credits": null,
        "daily_cost_ms": 0,
        "has_external_agent": false,
        "created_at": TIMESTAMP,
        "updated_at": TIMESTAMP,
    })
}
