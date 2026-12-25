//! Read-only live mesh-coordinator inspection (`GET /debug/coordinator`).
//!
//! This is LibreDev's JSON debug surface for the Svelte Monitoring view; it
//! does not reproduce Coder's HTML debug page. Authentication and the existing
//! site-scoped deployment `Read` decision run before mesh availability is
//! inspected, so anonymous callers receive 401 and other principals receive
//! 403 without learning whether the coordinator is disabled or unwired.

use axum::{
    Json, Router,
    extract::{Request, State},
    http::{HeaderValue, header},
    middleware::{Next, from_fn},
    response::Response,
    routing::get,
};
use libredev_mesh::coordinator::{
    CoordinatorNodeStatus as MeshNodeStatus, CoordinatorSnapshot,
};
use libredev_types::deployment::{
    CoordinatorDebugNode, CoordinatorDebugSnapshot, CoordinatorDebugTunnel, CoordinatorNodeStatus,
};

use crate::{
    ApiError, AppState,
    authorization::{
        guard::Authorizer,
        model::{Action, Resource},
    },
};

/// The same site-scoped resource used by deployment health/profile reads and
/// administrator OIDC claim inspection. No new `debug_info` scope is invented;
/// [`Authorizer`] intersects this decision with the credential's scope.
const DEPLOYMENT_RESOURCE: &str = "deployment";

/// Mount the coordinator read under `/api/v1/debug/coordinator`.
#[must_use]
pub fn routes() -> Router<AppState> {
    Router::new().route(
        "/debug/coordinator",
        get(coordinator).layer(from_fn(no_store)),
    )
}

/// Return a consistent, sanitized snapshot of the currently wired coordinator.
/// Disabled and unwired meshes are honest 503 responses, never empty success.
async fn coordinator(
    State(state): State<AppState>,
    authorizer: Authorizer,
) -> Result<Json<CoordinatorDebugSnapshot>, ApiError> {
    authorizer.require(Action::Read, &Resource::new(DEPLOYMENT_RESOURCE))?;

    if !state.config.mesh.enable {
        return Err(unavailable("mesh coordination is disabled"));
    }
    let coordinator = state
        .mesh_service
        .coordinator()
        .ok_or_else(|| unavailable("the mesh coordinator is not connected"))?;
    Ok(Json(into_dto(coordinator.sanitized_snapshot())))
}

fn unavailable(detail: &'static str) -> ApiError {
    ApiError::from(
        libredev_common::Error::unavailable("Mesh coordinator is unavailable.").with_detail(detail),
    )
}

fn into_dto(snapshot: CoordinatorSnapshot) -> CoordinatorDebugSnapshot {
    CoordinatorDebugSnapshot {
        nodes: snapshot
            .nodes
            .into_iter()
            .map(|node| CoordinatorDebugNode {
                node_id: node.node_id,
                status: match node.status {
                    MeshNodeStatus::Live => CoordinatorNodeStatus::Live,
                    MeshNodeStatus::Lost => CoordinatorNodeStatus::Lost,
                },
                endpoints: node.endpoints,
            })
            .collect(),
        tunnels: snapshot
            .tunnels
            .into_iter()
            .map(|tunnel| CoordinatorDebugTunnel {
                source_node_id: tunnel.source_node_id,
                destination_node_id: tunnel.destination_node_id,
            })
            .collect(),
    }
}

/// Topology and endpoint data are operationally sensitive. Apply the header to
/// every result of this route, including authentication and availability errors.
async fn no_store(request: Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use axum::{
        Router,
        body::Body,
        http::{Method, Request as HttpRequest, StatusCode},
    };
    use libredev_mesh::Coordinator;
    use serde_json::Value;
    use tower::ServiceExt;

    use super::*;
    use crate::{
        authn::{
            AuthService, InMemoryAuthStore,
            store::{Amr, AuthMethod, AuthStore, Role},
        },
        mesh::{MeshService, UnconfiguredRelayTokenMinter},
    };

    const COORDINATOR_URI: &str = "/api/v1/debug/coordinator";

    struct Fixture {
        state: AppState,
        auth: AuthService,
        owner_token: String,
        member_token: String,
    }

    impl Fixture {
        async fn new(mesh_enabled: bool, wired: bool) -> Self {
            let mut config = libredev_config::Deployment::default();
            config.mesh.enable = mesh_enabled;
            let store = Arc::new(InMemoryAuthStore::new());
            let auth = AuthService::with_store(store.clone(), &config);
            let owner = store
                .create_user("owner@example.com", "owner", "hash", Role::Owner)
                .await
                .expect("create owner");
            let member = store
                .create_user("member@example.com", "member", "hash", Role::Member)
                .await
                .expect("create member");
            let owner_token = auth
                .issue_session(&owner, AuthMethod::Password, Amr::PWD, false)
                .await
                .expect("issue owner session")
                .token;
            let member_token = auth
                .issue_session(&member, AuthMethod::Password, Amr::PWD, false)
                .await
                .expect("issue member session")
                .token;
            let service = if wired {
                MeshService::wired(
                    Coordinator::default(),
                    Arc::new(UnconfiguredRelayTokenMinter),
                )
            } else {
                MeshService::unwired()
            };
            let state = AppState::new(config).with_mesh_service(Arc::new(service));
            Self {
                state,
                auth,
                owner_token,
                member_token,
            }
        }

        fn app(&self) -> Router {
            // Use the real debug-tree assembly so this also pins route mounting.
            Router::new()
                .nest(
                    "/api/v1",
                    crate::router::debug_routes()
                        .layer(axum::Extension(self.auth.clone())),
                )
                .with_state(self.state.clone())
        }

        async fn get(&self, token: Option<&str>) -> Response {
            let mut request = HttpRequest::builder()
                .method(Method::GET)
                .uri(COORDINATOR_URI);
            if let Some(token) = token {
                request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
            }
            self.app()
                .oneshot(request.body(Body::empty()).expect("request"))
                .await
                .expect("mounted response")
        }
    }

    async fn json_body(response: Response) -> Value {
        let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .expect("response body");
        serde_json::from_slice(&body).expect("JSON envelope")
    }

    fn assert_no_store(response: &Response) {
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    }

    #[tokio::test]
    async fn authentication_precedes_disabled_mesh_existence_checks() {
        let fixture = Fixture::new(false, false).await;

        let anonymous = fixture.get(None).await;
        assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED);
        assert_no_store(&anonymous);
        assert_eq!(json_body(anonymous).await["code"], "UNAUTHENTICATED");

        let member = fixture.get(Some(&fixture.member_token)).await;
        assert_eq!(member.status(), StatusCode::FORBIDDEN);
        assert_no_store(&member);
        assert_eq!(json_body(member).await["code"], "FORBIDDEN");

        let owner = fixture.get(Some(&fixture.owner_token)).await;
        assert_eq!(owner.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_no_store(&owner);
        let body = json_body(owner).await;
        assert_eq!(body["code"], "UNAVAILABLE");
        assert_eq!(body["message"], "Mesh coordinator is unavailable.");
        assert_eq!(body["detail"], "mesh coordination is disabled");
    }

    #[tokio::test]
    async fn enabled_but_unwired_mesh_is_unavailable_not_empty_success() {
        let fixture = Fixture::new(true, false).await;
        let response = fixture.get(Some(&fixture.owner_token)).await;
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_no_store(&response);
        let body = json_body(response).await;
        assert_eq!(body["code"], "UNAVAILABLE");
        assert_eq!(body["detail"], "the mesh coordinator is not connected");
        assert!(body.get("nodes").is_none());
        assert!(body.get("tunnels").is_none());
    }

    #[tokio::test]
    async fn deployment_owner_reads_an_available_empty_mesh() {
        let fixture = Fixture::new(true, true).await;
        let response = fixture.get(Some(&fixture.owner_token)).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_no_store(&response);
        assert_eq!(
            json_body(response).await,
            serde_json::json!({"nodes": [], "tunnels": []})
        );
    }

    #[test]
    fn dto_projection_preserves_live_lost_nodes_and_tunnel_pairs() {
        let live = uuid::Uuid::from_u128(1);
        let lost = uuid::Uuid::from_u128(2);
        let snapshot = CoordinatorSnapshot {
            nodes: vec![
                libredev_mesh::coordinator::CoordinatorNodeSnapshot {
                    node_id: live,
                    status: MeshNodeStatus::Live,
                    endpoints: vec!["127.0.0.1:51820".to_owned()],
                },
                libredev_mesh::coordinator::CoordinatorNodeSnapshot {
                    node_id: lost,
                    status: MeshNodeStatus::Lost,
                    endpoints: vec!["[redacted]".to_owned()],
                },
            ],
            tunnels: vec![libredev_mesh::coordinator::CoordinatorTunnelSnapshot {
                source_node_id: live,
                destination_node_id: lost,
            }],
        };

        assert_eq!(
            serde_json::to_value(into_dto(snapshot)).expect("coordinator DTO"),
            serde_json::json!({
                "nodes": [
                    {"node_id": live, "status": "live", "endpoints": ["127.0.0.1:51820"]},
                    {"node_id": lost, "status": "lost", "endpoints": ["[redacted]"]}
                ],
                "tunnels": [{"source_node_id": live, "destination_node_id": lost}]
            })
        );
    }
}
