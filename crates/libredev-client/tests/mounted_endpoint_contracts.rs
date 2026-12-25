//! Wire contracts for the mounted administration, scheduling, and operational
//! endpoint families. These tests are intentionally not run by the write-only
//! SDK lane; they pin the server's actual paths and payload shapes.

#![allow(clippy::too_many_lines)]

use libredev_client::endpoints::FleetTokensQuery;
use libredev_client::{Client, Error, types};
use serde_json::json;
use wiremock::matchers::{
    body_json, header, method, path, query_param, query_param_is_missing,
};
use wiremock::{Mock, MockServer, ResponseTemplate};

const TS: &str = "2026-01-01T00:00:00Z";
const ONE_TIME_SECRET: &str = "ldv_pat_one_time_secret_marker";

fn id() -> types::Id {
    types::Id::parse_str("018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a55").expect("id")
}

fn other_id() -> types::Id {
    types::Id::parse_str("018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a56").expect("other id")
}

fn token_row() -> serde_json::Value {
    json!({
        "id": "abcdef123456",
        "user_id": id(),
        "name": "ci",
        "kind": "pat",
        "scopes": ["read"],
        "allowed_resources": [id()],
        "created_at": TS,
        "expires_at": "2027-01-01T00:00:00Z",
        "last_used_at": null,
        "revoked_at": null,
        "username": "ada"
    })
}

fn error_envelope(code: &str, message: &str, field: &str, request_id: &str) -> serde_json::Value {
    json!({
        "message": message,
        "validations": [{"field": field, "detail": "server rejected this document"}],
        "code": code,
        "request_id": request_id
    })
}

fn expect_api_error(
    error: Error,
    expected_status: u16,
    expected_code: types::ErrorCode,
    expected_field: &str,
) {
    let Error::Api { status, error } = error else {
        panic!("expected an API error envelope");
    };
    assert_eq!(status, expected_status);
    assert_eq!(error.code, expected_code);
    assert_eq!(error.validations[0].field, expected_field);
}

#[tokio::test]
async fn organization_member_role_replacement_is_typed_and_delegation_is_preserved() {
    let server = MockServer::start().await;
    let route = "/api/v1/organizations/acme/members/ada/roles";
    Mock::given(method("PUT"))
        .and(path(route))
        .and(body_json(json!({"roles": ["member", "reader"]})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "user_id": id(),
            "organization_id": id(),
            "roles": ["member", "reader"]
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path(route))
        .and(body_json(json!({"roles": []})))
        .respond_with(ResponseTemplate::new(403).set_body_json(error_envelope(
            "FORBIDDEN",
            "You cannot delegate this role removal.",
            "assign_org_role",
            "01ROLE",
        )))
        .expect(1)
        .mount(&server)
        .await;

    let client = Client::new(server.uri(), "t");
    let updated = client
        .update_organization_member_roles(
            "acme",
            "ada",
            &types::UpdateMemberRolesRequest {
                roles: vec!["member".to_owned(), "reader".to_owned()],
            },
        )
        .await
        .expect("replacement receipt");
    assert_eq!(updated.user_id, id());
    assert_eq!(updated.organization_id, id());
    assert_eq!(
        updated.roles,
        vec!["member".to_owned(), "reader".to_owned()]
    );

    let error = client
        .replace_organization_member_roles(
            "acme",
            "ada",
            &types::UpdateMemberRolesRequest { roles: vec![] },
        )
        .await
        .expect_err("delegation must remain server-enforced");
    expect_api_error(error, 403, types::ErrorCode::Forbidden, "assign_org_role");
    server.verify().await;
}

#[tokio::test]
async fn fleet_token_filters_create_ceiling_secrets_and_delete_routes_match() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/users/ada/tokens"))
        .and(query_param("include_all", "true"))
        .and(query_param("include_expired", "false"))
        .and(query_param("include_revoked", "false"))
        .and(query_param("kind", "pat"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([token_row()])))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v1/users/me/tokens"))
        .and(query_param("include_expired", "false"))
        .and(query_param_is_missing("include_all"))
        .and(query_param_is_missing("include_revoked"))
        .and(query_param_is_missing("kind"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/v1/users/ada/tokens"))
        .and(body_json(json!({
            "name": "ci",
            "lifetime_ms": 3_600_000_i64,
            "scopes": ["read"],
            "allowed_resources": [id()]
        })))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "token": ONE_TIME_SECRET
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/v1/users/ada/tokens"))
        .and(body_json(json!({
            "name": "too-long",
            "lifetime_ms": 999_999_999_999_i64,
            "scopes": []
        })))
        .respond_with(ResponseTemplate::new(400).set_body_json(error_envelope(
            "VALIDATION_FAILED",
            "Token lifetime exceeds the configured maximum.",
            "lifetime_ms",
            "01PAT",
        )))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .and(path("/api/v1/users/ada/tokens/abcdef123456"))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .and(path("/api/v1/users/ada/tokens"))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&server)
        .await;

    let client = Client::new(server.uri(), "t");
    let rows = client
        .fleet_tokens(
            "ada",
            &FleetTokensQuery {
                include_all: Some(true),
                include_expired: Some(false),
                include_revoked: Some(false),
                kind: Some("pat".to_owned()),
            },
        )
        .await
        .expect("fleet rows");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].username.as_deref(), Some("ada"));
    assert_eq!(rows[0].kind, types::TokenKind::Pat);

    let own = client
        .list_tokens_with_query(&FleetTokensQuery {
            include_expired: Some(false),
            ..FleetTokensQuery::default()
        })
        .await
        .expect("filtered own rows");
    assert!(own.is_empty());

    let created = client
        .create_fleet_token(
            "ada",
            &types::CreateTokenRequest {
                name: Some("ci".to_owned()),
                lifetime_ms: Some(3_600_000),
                scopes: vec!["read".to_owned()],
                allowed_resources: vec![id().to_string()],
            },
        )
        .await
        .expect("one-time token");
    assert_eq!(created.token, ONE_TIME_SECRET);
    let debug = format!("{created:?}");
    assert!(debug.contains("<redacted>"));
    assert!(!debug.contains(ONE_TIME_SECRET));

    let error = client
        .create_user_token(
            "ada",
            &types::CreateTokenRequest {
                name: Some("too-long".to_owned()),
                lifetime_ms: Some(999_999_999_999),
                scopes: vec![],
                allowed_resources: vec![],
            },
        )
        .await
        .expect_err("deployment PAT ceiling");
    expect_api_error(
        error,
        400,
        types::ErrorCode::ValidationFailed,
        "lifetime_ms",
    );

    client
        .delete_fleet_token("ada", "abcdef123456")
        .await
        .expect("delete one");
    client
        .delete_all_fleet_tokens("ada")
        .await
        .expect("delete all");
    server.verify().await;
}

#[tokio::test]
async fn quiet_hours_and_default_schedules_preserve_timezone_dst_and_bulk_semantics() {
    let server = MockServer::start().await;
    let quiet_route = "/api/v1/users/ada/quiet-hours";
    let schedule = "CRON_TZ=Europe/Amsterdam 30 2 * * *";
    Mock::given(method("GET"))
        .and(path(quiet_route))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "raw_schedule": schedule,
            "user_set": true,
            "user_can_set": true,
            "time": "02:30",
            "timezone": "Europe/Amsterdam",
            "next": "2026-03-30T00:30:00Z"
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path(quiet_route))
        .and(body_json(json!({"schedule": schedule})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "raw_schedule": schedule,
            "user_set": true,
            "user_can_set": true,
            "time": "02:30",
            "timezone": "Europe/Amsterdam",
            "next": "2026-10-25T00:30:00Z"
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path(quiet_route))
        .and(body_json(json!({"schedule": ""})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "raw_schedule": "",
            "user_set": false,
            "user_can_set": true,
            "time": "",
            "timezone": "UTC",
            "next": null
        })))
        .expect(1)
        .mount(&server)
        .await;

    let default_route = "/api/v1/users/me/workspace-schedule";
    let default_body = json!({
        "autostart_schedule": "CRON_TZ=Europe/Amsterdam 30 9 * * 1-5",
        "ttl_ms": 7_200_000_i64,
        "apply_to_existing_workspaces": true,
        "excluded_workspace_ids": [other_id()]
    });
    Mock::given(method("GET"))
        .and(path(default_route))
        .respond_with(ResponseTemplate::new(200).set_body_json(default_body.clone()))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path(default_route))
        .and(body_json(default_body.clone()))
        .respond_with(ResponseTemplate::new(200).set_body_json(default_body))
        .expect(1)
        .mount(&server)
        .await;
    let failing_body = json!({
        "autostart_schedule": "0 10 * * *",
        "ttl_ms": 3_600_000_i64,
        "apply_to_existing_workspaces": true
    });
    Mock::given(method("PUT"))
        .and(path(default_route))
        .and(body_json(failing_body))
        .respond_with(ResponseTemplate::new(404).set_body_json(error_envelope(
            "NOT_FOUND",
            "Resource not found or you do not have access to this resource",
            "workspace_id",
            "01BULK",
        )))
        .expect(1)
        .mount(&server)
        .await;

    let client = Client::new(server.uri(), "t");
    let quiet = client.user_quiet_hours("ada").await.expect("quiet read");
    assert_eq!(quiet.raw_schedule, schedule);
    assert_eq!(quiet.timezone, "Europe/Amsterdam");
    assert_eq!(
        quiet
            .next
            .expect("spring DST next")
            .to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        "2026-03-30T00:30:00Z"
    );
    let quiet = client
        .put_user_quiet_hours(
            "ada",
            &types::UpdateQuietHoursRequest {
                schedule: schedule.to_owned(),
            },
        )
        .await
        .expect("quiet update");
    assert_eq!(
        quiet
            .next
            .expect("autumn DST next")
            .to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        "2026-10-25T00:30:00Z"
    );
    let cleared = client
        .put_user_quiet_hours(
            "ada",
            &types::UpdateQuietHoursRequest {
                schedule: String::new(),
            },
        )
        .await
        .expect("clear quiet hours");
    assert!(cleared.raw_schedule.is_empty());
    assert!(cleared.next.is_none());
    assert_eq!(cleared.timezone, "UTC");

    let default = client
        .user_default_schedule("me")
        .await
        .expect("default read");
    assert!(default.apply_to_existing_workspaces);
    assert_eq!(default.excluded_workspace_ids, vec![other_id()]);
    let default = client
        .put_user_workspace_schedule(
            "me",
            &types::UserDefaultSchedule {
                autostart_schedule: "CRON_TZ=Europe/Amsterdam 30 9 * * 1-5".to_owned(),
                ttl_ms: Some(7_200_000),
                apply_to_existing_workspaces: true,
                excluded_workspace_ids: vec![other_id()],
            },
        )
        .await
        .expect("bulk default update");
    assert_eq!(default.excluded_workspace_ids, vec![other_id()]);

    let before_failure = server.received_requests().await.expect("requests").len();
    let error = client
        .put_user_default_schedule(
            "me",
            &types::UserDefaultSchedule {
                autostart_schedule: "0 10 * * *".to_owned(),
                ttl_ms: Some(3_600_000),
                apply_to_existing_workspaces: true,
                excluded_workspace_ids: vec![],
            },
        )
        .await
        .expect_err("bulk denial rolls back the whole operation");
    expect_api_error(error, 404, types::ErrorCode::NotFound, "workspace_id");
    let after_failure = server.received_requests().await.expect("requests").len();
    assert_eq!(
        after_failure,
        before_failure + 1,
        "bulk update must be one request, never per-workspace fan-out"
    );
    server.verify().await;
}

#[tokio::test]
async fn deployment_quiet_hours_roundtrip_allow_custom_and_policy_errors() {
    let server = MockServer::start().await;
    let route = "/api/v1/deployment/quiet-hours";
    Mock::given(method("GET"))
        .and(path(route))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "raw_schedule": "CRON_TZ=UTC 0 2 * * *",
            "allow_custom": false
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path(route))
        .and(body_json(json!({
            "schedule": "CRON_TZ=UTC 0 2 * * *",
            "allow_custom": true
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "raw_schedule": "CRON_TZ=UTC 0 2 * * *",
            "allow_custom": true
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path(route))
        .and(body_json(json!({"schedule": "", "allow_custom": false})))
        .respond_with(ResponseTemplate::new(403).set_body_json(error_envelope(
            "FORBIDDEN",
            "You do not have permission to perform this action.",
            "deployment",
            "01DEPLOY",
        )))
        .expect(1)
        .mount(&server)
        .await;

    let client = Client::new(server.uri(), "t");
    let current = client.deployment_quiet_hours().await.expect("deployment read");
    assert!(!current.allow_custom);
    let updated = client
        .put_deployment_quiet_hours(&types::UpdateDeploymentQuietHoursRequest {
            schedule: "CRON_TZ=UTC 0 2 * * *".to_owned(),
            allow_custom: true,
        })
        .await
        .expect("deployment update");
    assert!(updated.allow_custom);
    let error = client
        .put_deployment_quiet_hours(&types::UpdateDeploymentQuietHoursRequest {
            schedule: String::new(),
            allow_custom: false,
        })
        .await
        .expect_err("deployment RBAC");
    expect_api_error(error, 403, types::ErrorCode::Forbidden, "deployment");
    server.verify().await;
}

#[tokio::test]
async fn regions_and_deployment_config_are_secret_safe_and_no_store() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/regions"))
        .and(header("cache-control", "no-store"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("cache-control", "no-store")
                .set_body_json(json!({"regions": [{
                    "id": "7",
                    "name": "primary",
                    "display_name": "lax",
                    "icon_url": "",
                    "healthy": false,
                    "path_app_url": "",
                    "wildcard_hostname": "*.apps.example",
                    "subdomain_app_url": null,
                    "token_handler_allowlist": ["vscode://example/open"],
                    "code": "lax",
                    "health": {
                        "status": "error",
                        "warnings": ["LMESH02"],
                        "connected_peers": 2,
                        "expected_peers": 3
                    },
                    "private_detail": "region-secret-marker"
                }]}))
        )
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v1/deployment/config"))
        .and(header("cache-control", "no-store"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("cache-control", "no-store")
                .set_body_json(json!({
                    "read_only": true,
                    "config": {
                        "mesh.enable": true,
                        "secret_key": null,
                        "postgres.url": null
                    },
                    "options": [
                        {
                            "name": "mesh.enable",
                            "type": "boolean",
                            "value": true,
                            "description": "Whether the mesh coordinator runs.",
                            "redacted": false
                        },
                        {
                            "name": "secret_key",
                            "type": "string",
                            "value": null,
                            "description": "Deployment root key; never returned.",
                            "redacted": true
                        },
                        {
                            "name": "postgres.url",
                            "type": "string",
                            "value": null,
                            "description": "PostgreSQL connection string; never returned.",
                            "redacted": true
                        }
                    ],
                    "full_config": {"secret_key": "config-secret-marker"}
                }))
        )
        .expect(1)
        .mount(&server)
        .await;

    let client = Client::new(server.uri(), "t");
    let regions = client.regions().await.expect("region inventory");
    assert_eq!(regions.regions.len(), 1);
    assert_eq!(
        regions.regions[0].health.status,
        types::deployment::RegionHealthStatus::Error
    );
    assert_eq!(regions.regions[0].health.connected_peers, Some(2));
    assert!(regions.regions[0].subdomain_app_url.is_none());
    let region_wire = serde_json::to_string(&regions).expect("region wire");
    assert!(!region_wire.contains("region-secret-marker"));
    assert!(!format!("{regions:?}").contains("region-secret-marker"));

    let config = client.deployment_config().await.expect("safe config");
    assert!(config.read_only);
    assert!(config.config["secret_key"].is_null());
    assert!(config.config["postgres.url"].is_null());
    assert!(config.options[1].redacted);
    let config_wire = serde_json::to_string(&config).expect("config wire");
    assert!(!config_wire.contains("config-secret-marker"));
    assert!(!format!("{config:?}").contains("config-secret-marker"));

    // Even a hand-built value must not become a logging side channel.
    let hand_built = types::DeploymentConfig {
        read_only: true,
        config: std::collections::BTreeMap::from([(
            "secret_key".to_owned(),
            json!("config-secret-marker"),
        )]),
        options: vec![types::DeploymentOption {
            name: "secret_key".to_owned(),
            value_type: "string".to_owned(),
            value: json!("config-secret-marker"),
            description: "never log this".to_owned(),
            redacted: true,
        }],
    };
    assert!(!format!("{hand_built:?}").contains("config-secret-marker"));
    server.verify().await;
}

#[tokio::test]
async fn deployment_config_connection_policy_options_decode_with_absence_as_false() {
    // The connection-policy lane projects exactly these two boolean option
    // names onto the safe config view; the SDK readers treat absence (an
    // older server) as false — every projected boolean here keeps
    // pre-option behavior when unset.
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/deployment/config"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({
                "read_only": false,
                "config": {
                    "browser_only": true,
                    "disable_owner_role_workspace_execution": true
                },
                "options": []
            })),
        )
        .expect(1)
        .mount(&server)
        .await;
    let client = Client::new(server.uri(), "t");
    let config = client.deployment_config().await.expect("policy config");
    assert!(config.browser_only());
    assert!(config.disable_owner_role_workspace_execution());

    Mock::given(method("GET"))
        .and(path("/api/v2/deployment/config"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "read_only": false,
            "config": {},
            "options": []
        })))
        .mount(&server)
        .await;
    let client = Client::new(format!("{}/api/v2", server.uri()), "t");
    let legacy = client.deployment_config().await.expect("legacy config");
    assert!(!legacy.browser_only(), "absence must read as false");
    assert!(
        !legacy.disable_owner_role_workspace_execution(),
        "absence must read as false"
    );
    server.verify().await;
}

#[tokio::test]
async fn health_settings_full_replace_unknown_sections_duplicates_and_no_store() {
    let server = MockServer::start().await;
    let route = "/api/v1/debug/health/settings";
    Mock::given(method("GET"))
        .and(path(route))
        .and(header("cache-control", "no-store"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "dismissed_sections": ["database", "realtime"]
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path(route))
        .and(header("cache-control", "no-store"))
        .and(body_json(json!({"dismissed_sections": ["wireguard"]})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "dismissed_sections": ["wireguard"]
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path(route))
        .and(header("cache-control", "no-store"))
        .and(body_json(json!({"dismissed_sections": ["unknown"]})))
        .respond_with(ResponseTemplate::new(400).set_body_json(error_envelope(
            "VALIDATION_FAILED",
            "dismissed_sections contains an unknown health section.",
            "dismissed_sections",
            "01HEALTH",
        )))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path(route))
        .and(header("cache-control", "no-store"))
        .and(body_json(json!({"dismissed_sections": ["database", "database"]})))
        .respond_with(ResponseTemplate::new(400).set_body_json(error_envelope(
            "VALIDATION_FAILED",
            "dismissed_sections contains duplicate sections.",
            "dismissed_sections",
            "01DUP",
        )))
        .expect(1)
        .mount(&server)
        .await;

    let client = Client::new(server.uri(), "t");
    let current = client.health_settings().await.expect("health settings");
    assert_eq!(
        current.dismissed_sections,
        vec![
            types::HealthSection::Database,
            types::HealthSection::Realtime,
        ]
    );
    let updated = client
        .put_health_settings(&types::HealthSettings {
            dismissed_sections: vec![types::HealthSection::Wireguard],
        })
        .await
        .expect("health replacement");
    assert_eq!(
        updated.dismissed_sections,
        vec![types::HealthSection::Wireguard]
    );

    let unknown = client
        .put_health_settings(&types::HealthSettings {
            dismissed_sections: vec![types::HealthSection::Unknown],
        })
        .await
        .expect_err("unknown health section");
    expect_api_error(
        unknown,
        400,
        types::ErrorCode::ValidationFailed,
        "dismissed_sections",
    );
    let duplicate = client
        .put_health_settings(&types::HealthSettings {
            dismissed_sections: vec![
                types::HealthSection::Database,
                types::HealthSection::Database,
            ],
        })
        .await
        .expect_err("duplicate health section");
    expect_api_error(
        duplicate,
        400,
        types::ErrorCode::ValidationFailed,
        "dismissed_sections",
    );
    server.verify().await;
}
