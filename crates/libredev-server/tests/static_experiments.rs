//! Build-info effective-state projection across config snapshots and replicas.

use axum::{
    body::{Body, to_bytes},
    extract::Request,
    http::StatusCode,
};
use libredev_config::{Deployment, ExperimentsConfig, SecretString};
use libredev_server::{AppState, router};
use serde_json::Value;
use tower::ServiceExt;

async fn buildinfo(state: AppState) -> Value {
    let response = router::base_router(state)
        .oneshot(
            Request::get("http://localhost/api/v1/buildinfo")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("router serves");
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = to_bytes(response.into_body(), 1024 * 1024)
        .await
        .expect("body bytes");
    serde_json::from_slice(&bytes).expect("buildinfo JSON")
}

#[tokio::test]
async fn buildinfo_defaults_and_independent_flags_are_truthful() {
    let defaults = buildinfo(AppState::new(Deployment::default())).await;
    assert_eq!(defaults["experiments"]["fleet_build_updates"], true);
    assert_eq!(defaults["experiments"]["fleet_notifications"], true);

    let config = Deployment {
        experiments: ExperimentsConfig {
            fleet_build_updates: false,
            fleet_notifications: true,
        },
        ..Deployment::default()
    };
    let independent = buildinfo(AppState::new(config)).await;
    assert_eq!(independent["experiments"]["fleet_build_updates"], false);
    assert_eq!(independent["experiments"]["fleet_notifications"], true);
}

#[tokio::test]
async fn reload_restart_and_replica_projections_use_their_own_snapshot() {
    let first = Deployment {
        experiments: ExperimentsConfig {
            fleet_build_updates: false,
            fleet_notifications: false,
        },
        ..Deployment::default()
    };
    let replica = Deployment {
        experiments: ExperimentsConfig {
            fleet_build_updates: true,
            fleet_notifications: false,
        },
        ..Deployment::default()
    };
    let first_projection = buildinfo(AppState::new(first)).await;
    let replica_projection = buildinfo(AppState::new(replica)).await;
    assert_eq!(first_projection["experiments"]["fleet_build_updates"], false);
    assert_eq!(first_projection["experiments"]["fleet_notifications"], false);
    assert_eq!(replica_projection["experiments"]["fleet_build_updates"], true);
    assert_eq!(replica_projection["experiments"]["fleet_notifications"], false);

    // Rebuilding state is the restart/reload adoption boundary. The handler
    // reads the new config snapshot rather than a process-global cached answer.
    let reloaded = Deployment {
        experiments: ExperimentsConfig {
            fleet_build_updates: true,
            fleet_notifications: true,
        },
        ..Deployment::default()
    };
    let reloaded_projection = buildinfo(AppState::new(reloaded)).await;
    assert_eq!(reloaded_projection["experiments"]["fleet_build_updates"], true);
    assert_eq!(reloaded_projection["experiments"]["fleet_notifications"], true);
}

#[tokio::test]
async fn buildinfo_does_not_project_credentials() {
    let secret = "postgresql://user:do-not-project@example.invalid/libredev";
    let config = Deployment {
        postgres: libredev_config::PostgresConfig {
            url: Some(SecretString::new(secret)),
            ..libredev_config::PostgresConfig::default()
        },
        ..Deployment::default()
    };
    let projection = buildinfo(AppState::new(config)).await;
    assert!(!projection.to_string().contains("do-not-project"));
    assert_eq!(projection["experiments"]["fleet_build_updates"], true);
}
