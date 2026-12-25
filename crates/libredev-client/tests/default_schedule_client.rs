//! Wire contracts for sparse user default-schedule updates.
//!
//! These tests are written under the gate-116 write-only restriction and have
//! not been compiled or executed. The server-side sparse merge itself is
//! covered by gate 111's `workspaces_pg` and `workspace_authz_pg` tests.

use libredev_client::{Client, types};
use serde_json::json;
use wiremock::matchers::{body_json, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn excluded_id() -> types::Id {
    types::Id::parse_str("018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a56").expect("workspace id")
}

#[tokio::test]
async fn sparse_default_schedule_puts_have_exact_bodies_and_no_fanout() {
    let server = MockServer::start().await;
    let route = "/api/v1/users/me/workspace-schedule";
    let excluded = excluded_id();
    let excluded_wire = excluded.to_string();
    let stored = json!({
        "autostart_schedule": "CRON_TZ=UTC 30 9 * * 1-5",
        "ttl_ms": 7_200_000,
        "apply_to_existing_workspaces": true,
        "excluded_workspace_ids": [excluded_wire.clone()]
    });
    let cleared = json!({
        "autostart_schedule": "",
        "ttl_ms": null,
        "apply_to_existing_workspaces": false,
        "excluded_workspace_ids": []
    });
    let updated = json!({
        "autostart_schedule": "0 11 * * *",
        "ttl_ms": 120_000,
        "apply_to_existing_workspaces": true,
        "excluded_workspace_ids": [excluded_wire]
    });

    // An empty sparse document omits every field.
    Mock::given(method("PUT"))
        .and(path(route))
        .and(body_json(json!({})))
        .respond_with(ResponseTemplate::new(200).set_body_json(stored.clone()))
        .expect(1)
        .mount(&server)
        .await;

    // The legacy two-field body leaves both bulk fields absent.
    Mock::given(method("PUT"))
        .and(path(route))
        .and(body_json(json!({
            "autostart_schedule": "0 10 * * *",
            "ttl_ms": 3_600_000
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(stored.clone()))
        .expect(1)
        .mount(&server)
        .await;

    // Every explicit clear survives serialization, including null TTL.
    Mock::given(method("PUT"))
        .and(path(route))
        .and(body_json(json!({
            "autostart_schedule": "",
            "ttl_ms": null,
            "apply_to_existing_workspaces": false,
            "excluded_workspace_ids": []
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(cleared))
        .expect(1)
        .mount(&server)
        .await;

    // True and non-empty values use the same exact wire names and are not
    // confused with absence.
    Mock::given(method("PUT"))
        .and(path(route))
        .and(body_json(json!({
            "autostart_schedule": "0 11 * * *",
            "ttl_ms": 120_000,
            "apply_to_existing_workspaces": true,
            "excluded_workspace_ids": [excluded.to_string()]
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(updated))
        .expect(1)
        .mount(&server)
        .await;

    let client = Client::new(server.uri(), "t");
    let preserved = client
        .put_user_default_schedule(
            "me",
            &types::UpdateUserDefaultScheduleRequest::default(),
        )
        .await
        .expect("empty sparse update");
    assert!(preserved.apply_to_existing_workspaces);
    assert_eq!(preserved.excluded_workspace_ids, vec![excluded]);

    let legacy = types::UpdateUserDefaultScheduleRequest {
        autostart_schedule: Some("0 10 * * *".to_owned()),
        ttl_ms: Some(Some(3_600_000)),
        ..types::UpdateUserDefaultScheduleRequest::default()
    };
    let preserved = client
        .put_user_workspace_schedule("me", &legacy)
        .await
        .expect("legacy two-field sparse update");
    assert!(preserved.apply_to_existing_workspaces);
    assert_eq!(preserved.excluded_workspace_ids, vec![excluded]);

    // This response is the post-merge document shape returned by gate 111's
    // server. The actual database merge is tested in its PostgreSQL suites;
    // this contract pins the exact request that drives that merge.
    let clear = types::UpdateUserDefaultScheduleRequest {
        autostart_schedule: Some(String::new()),
        ttl_ms: Some(None),
        apply_to_existing_workspaces: Some(false),
        excluded_workspace_ids: Some(Vec::new()),
    };
    let cleared = client
        .put_user_default_schedule("me", &clear)
        .await
        .expect("explicit clear");
    assert!(cleared.autostart_schedule.is_empty());
    assert_eq!(cleared.ttl_ms, None);
    assert!(!cleared.apply_to_existing_workspaces);
    assert!(cleared.excluded_workspace_ids.is_empty());

    let values = types::UpdateUserDefaultScheduleRequest {
        autostart_schedule: Some("0 11 * * *".to_owned()),
        ttl_ms: Some(Some(120_000)),
        apply_to_existing_workspaces: Some(true),
        excluded_workspace_ids: Some(vec![excluded]),
    };
    let updated = client
        .put_user_workspace_schedule("me", &values)
        .await
        .expect("non-empty update");
    assert!(updated.apply_to_existing_workspaces);
    assert_eq!(updated.excluded_workspace_ids, vec![excluded]);

    assert_eq!(
        server.received_requests().await.expect("requests").len(),
        4,
        "each default-schedule update is exactly one PUT, never a workspace fan-out"
    );
    server.verify().await;
}

#[tokio::test]
async fn legacy_complete_dto_remains_callable_without_serializing_empty_bulk_fields() {
    let server = MockServer::start().await;
    let route = "/api/v1/users/me/workspace-schedule";
    let excluded = excluded_id();
    Mock::given(method("PUT"))
        .and(path(route))
        .and(body_json(json!({
            "autostart_schedule": "0 10 * * *",
            "ttl_ms": 3_600_000
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "autostart_schedule": "0 10 * * *",
            "ttl_ms": 3_600_000,
            "apply_to_existing_workspaces": true,
            "excluded_workspace_ids": [excluded.to_string()]
        })))
        .expect(1)
        .mount(&server)
        .await;

    // Existing struct-literal callers still compile against this method. The
    // legacy DTO deliberately omits false/[]; intentional clearing requires
    // UpdateUserDefaultScheduleRequest with Some(false)/Some(vec![]).
    let legacy = types::UserDefaultSchedule {
        autostart_schedule: "0 10 * * *".to_owned(),
        ttl_ms: Some(3_600_000),
        apply_to_existing_workspaces: false,
        excluded_workspace_ids: Vec::new(),
    };
    let response = Client::new(server.uri(), "t")
        .put_user_default_schedule("me", &legacy)
        .await
        .expect("legacy complete DTO");
    assert!(response.apply_to_existing_workspaces);
    assert_eq!(response.excluded_workspace_ids, vec![excluded]);
    assert_eq!(
        server.received_requests().await.expect("requests").len(),
        1,
        "legacy update must also remain one atomic request"
    );
    server.verify().await;
}
