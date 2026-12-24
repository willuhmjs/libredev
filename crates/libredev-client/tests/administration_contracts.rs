//! Typed Rust-client contracts for organization administration routes.

use libredev_client::Client;
use libredev_client::types;
use serde_json::json;
use wiremock::matchers::{body_json, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const TS: &str = "2026-01-01T00:00:00Z";

fn id() -> types::Id {
    types::Id::parse_str("018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a55").expect("id")
}

fn role_json() -> serde_json::Value {
    json!({
        "id": id(),
        "name": "reader",
        "display_name": "Reader",
        "organization_id": id(),
        "is_system": false,
        "grants": [{
            "level": "org",
            "effect": "allow",
            "resource_type": "template",
            "action": "read"
        }],
        "assignable": true,
        "built_in": false
    })
}

fn group_json() -> serde_json::Value {
    json!({
        "id": id(),
        "name": "devs",
        "display_name": "Devs",
        "avatar_url": "",
        "organization_id": id(),
        "source": "user",
        "quota_allowance_credits": null,
        "quota_allowance_ms": 3_600_000,
        "members_count": 0,
        "created_at": TS,
        "updated_at": TS
    })
}

#[tokio::test]
async fn custom_role_methods_use_the_mounted_collection_and_row_routes() {
    let server = MockServer::start().await;
    let collection = "/api/v1/organizations/acme/members/roles";
    Mock::given(method("GET"))
        .and(path(collection))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "roles": [role_json()],
            "permission_catalog": [{"resource_type": "template", "actions": ["read"]}],
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("{collection}/reader")))
        .respond_with(ResponseTemplate::new(200).set_body_json(role_json()))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(collection))
        .and(body_json(json!({
            "name": "writer",
            "display_name": "Writer",
            "grants": [{"effect": "allow", "resource_type": "workspace", "action": "update"}],
        })))
        .respond_with(ResponseTemplate::new(201).set_body_json(role_json()))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path(collection))
        .and(body_json(json!({
            "name": "reader",
            "display_name": "Template reader",
            "grants": [],
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(role_json()))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .and(path(format!("{collection}/reader")))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&server)
        .await;

    let client = Client::new(server.uri(), "t");
    let catalog = client.organization_roles("acme").await.expect("catalog");
    assert_eq!(catalog.roles.len(), 1);
    assert_eq!(catalog.permission_catalog[0].actions, ["read"]);
    let role = client
        .organization_role("acme", "reader")
        .await
        .expect("role");
    assert_eq!(role.grants[0].level, "org");

    client
        .create_organization_role(
            "acme",
            &types::CreateOrganizationRoleRequest {
                name: "writer".into(),
                display_name: Some("Writer".into()),
                grants: vec![types::RoleGrantInput {
                    effect: "allow".into(),
                    resource_type: "workspace".into(),
                    action: "update".into(),
                }],
            },
        )
        .await
        .expect("create role");
    client
        .update_organization_role(
            "acme",
            &types::UpdateOrganizationRoleRequest {
                name: "reader".into(),
                display_name: Some("Template reader".into()),
                grants: vec![],
            },
        )
        .await
        .expect("update role");
    client
        .delete_organization_role("acme", "reader")
        .await
        .expect("delete role");
    server.verify().await;
}

#[tokio::test]
async fn default_member_roles_patch_only_the_role_set() {
    let organization = json!({
        "id": id(),
        "name": "acme",
        "display_name": "Acme",
        "description": "",
        "icon": "",
        "is_default": false,
        "default_member_roles": ["member", "reader"],
        "created_at": TS,
        "updated_at": TS
    });
    let server = MockServer::start().await;
    Mock::given(method("PATCH"))
        .and(path(format!("/api/v1/organizations/{}", id())))
        .and(body_json(
            json!({"default_member_roles": ["member", "reader"]}),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(organization))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("PATCH"))
        .and(path(format!("/api/v1/organizations/{}", id())))
        .and(body_json(json!({"default_member_roles": []})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": id(),
            "name": "acme",
            "display_name": "Acme",
            "description": "",
            "icon": "",
            "is_default": false,
            "default_member_roles": [],
            "created_at": TS,
            "updated_at": TS
        })))
        .expect(1)
        .mount(&server)
        .await;

    let updated = Client::new(server.uri(), "t")
        .update_organization_default_member_roles(id(), &["member".to_owned(), "reader".to_owned()])
        .await
        .expect("updated defaults");
    assert_eq!(updated.default_member_roles, ["member", "reader"]);
    let cleared_organization = Client::new(server.uri(), "t")
        .update_organization_default_member_roles(id(), &[])
        .await
        .expect("cleared defaults");
    assert!(cleared_organization.default_member_roles.is_empty());

    let omitted = types::UpdateOrganizationRequest::default();
    assert_eq!(
        serde_json::to_value(omitted).expect("omitted defaults"),
        json!({})
    );
    let cleared = types::UpdateOrganizationRequest {
        default_member_roles: Some(vec![]),
        ..Default::default()
    };
    assert_eq!(
        serde_json::to_value(cleared).expect("cleared defaults"),
        json!({"default_member_roles": []})
    );
    server.verify().await;
}

#[tokio::test]
async fn group_patch_distinguishes_an_omitted_allowance_from_null_and_zero() {
    let omitted = types::UpdateGroupRequest::default();
    assert_eq!(
        serde_json::to_value(&omitted).expect("omitted json"),
        json!({})
    );
    let cleared = types::UpdateGroupRequest {
        quota_allowance_credits: Some(None),
        ..Default::default()
    };
    assert_eq!(
        serde_json::to_value(&cleared).expect("cleared json"),
        json!({"quota_allowance_credits": null})
    );
    let decoded: types::UpdateGroupRequest = serde_json::from_value(json!({
        "quota_allowance_credits": 0
    }))
    .expect("zero");
    assert_eq!(decoded.quota_allowance_credits, Some(Some(0)));

    let server = MockServer::start().await;
    Mock::given(method("PATCH"))
        .and(path(format!("/api/v1/groups/{}", id())))
        .and(body_json(json!({"quota_allowance_credits": null})))
        .respond_with(ResponseTemplate::new(200).set_body_json(group_json()))
        .expect(1)
        .mount(&server)
        .await;
    let updated = Client::new(server.uri(), "t")
        .update_group(id(), &cleared)
        .await
        .expect("updated group");
    assert_eq!(updated.quota_allowance_credits, None);
    assert_eq!(updated.quota_allowance_ms, 3_600_000);
    server.verify().await;
}
