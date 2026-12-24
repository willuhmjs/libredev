//! End-to-end boot assembly gate: a real Postgres, the real `boot::assemble`
//! pipeline, and the real router answering its own probes.
//!
//! The mesh and MFA lane blockers recorded when this gate was written have
//! landed; the boot wave re-verified it end to end.

use std::time::Duration;

use axum::{
    Router,
    body::Body,
    http::{Request, StatusCode},
};
use libredev_config::{Deployment, SecretKey, SecretString};
use libredev_db::{FreshDb, TestPg};
use tower::ServiceExt;

use libredev_server::{boot, router};

#[tokio::test]
async fn assemble_migrates_wires_services_and_serves_probes() {
    let pg = TestPg::start().await.expect("real Postgres");
    let (db, pool) = fresh_db(&pg, "bootassembly").await;

    let mut deployment = Deployment {
        secret_key: Some(SecretKey::parse(&"ab".repeat(32)).expect("root key")),
        ..Deployment::default()
    };
    deployment.mesh.enable = true;
    // `assemble` validates config (spec 19: a server boot needs its URL),
    // so the deployment carries the fresh database's URL.
    deployment.postgres.url = Some(SecretString::new(db.url.clone()));

    let mut assembly = boot::assemble(deployment.clone(), pool.clone())
        .await
        .expect("assemble boots a durable deployment");
    let state = assembly.state.clone();

    // Spec 19: startup migrations ran against the fresh database.
    let applied = assembly
        .migrations
        .as_ref()
        .expect("migrate-never unset means startup migrations run")
        .applied
        .clone();
    assert!(
        !applied.is_empty(),
        "a fresh database must gain schema at boot"
    );

    // The pool is attached, and the services boot composed are present.
    assert!(state.db.is_some(), "assembled state carries the pool");
    assert!(
        state.secrets.is_some(),
        "root key unlocks the secrets service"
    );
    assert!(state.mfa.is_some(), "the passkey/MFA surface is mounted");

    // Spec 08 gate honored: mesh enabled means a wired coordinator. Under
    // the HA boot shape the coordinator installs asynchronously when this
    // replica wins the mesh-coordinator election (boot::build_mesh starts
    // `MeshService::pending` and the leader task swaps it in), so wait for
    // the election instead of asserting synchronously.
    let mut wired = false;
    for _ in 0..300 {
        if state.mesh_service.is_wired() {
            wired = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        wired,
        "mesh.enable=true must connect the coordinator (via the mesh-coordinator election)"
    );

    // Spec 35 determinism: a second boot with the same root key verifies the
    // first boot's API token hashes (same first-boot `token_hash` ring).
    let (_id, secret, _full) = libredev_server::authn::tokens::mint(
        libredev_server::authn::store::TokenKind::Session.token_type(),
    )
    .expect("mint");
    let first = state.auth.tokens().hash_secret(&secret).expect("hash");
    let second = {
        let other = boot::assemble(deployment, pool)
            .await
            .expect("second assemble")
            .state;
        other.auth.tokens().verify(&secret, &first)
    };
    assert!(second, "the same root key must re-verify across boots");

    // The assembled router answers its own liveness probe.
    let app: Router = router::base_router(state.clone());
    let response = app
        .oneshot(
            Request::builder()
                .uri("/healthz")
                .body(Body::empty())
                .expect("healthz request"),
        )
        .await
        .expect("healthz served");
    assert_eq!(StatusCode::OK, response.status());

    // Decision C11: this boot had no configured setup token, so the empty
    // deployment only accepts the one-time token printed to stderr at boot.
    // A tokenless bootstrap is refused (the pre-C11 bare state-gated
    // posture would have answered 201 here).
    let app: Router = router::base_router(state.clone());
    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/bootstrap")
                .header("content-type", "application/json")
                .body(Body::from(
                    "{\"email\":\"nobody@example.com\",\"username\":\"nobody\",\
                     \"password\":\"CorrectHorseBatteryStaple!\"}",
                ))
                .expect("bootstrap request"),
        )
        .await
        .expect("bootstrap served");
    assert_eq!(
        StatusCode::FORBIDDEN,
        response.status(),
        "tokenless bootstrap against an assembled server must be refused (C11)"
    );

    assembly.abort_sweepers();
    drop(db);
}

#[tokio::test]
async fn audit_retention_registration_follows_configuration() {
    let pg = TestPg::start().await.expect("real Postgres");
    let (db, pool) = fresh_db(&pg, "bootassembly_retention").await;
    let mut enabled = Deployment {
        secret_key: Some(SecretKey::parse(&"ab".repeat(32)).expect("root key")),
        ..Deployment::default()
    };
    enabled.postgres.url = Some(SecretString::new(db.url.clone()));
    let mut disabled = enabled.clone();
    disabled.retention.audit_logs = Duration::ZERO;
    disabled.retention.connection_logs = Duration::ZERO;

    let mut enabled_assembly = boot::assemble(enabled, pool.clone())
        .await
        .expect("assemble with audit retention");
    let enabled_count = enabled_assembly.sweeper_count();
    enabled_assembly.abort_sweepers();

    let mut disabled_assembly = boot::assemble(disabled, pool.clone())
        .await
        .expect("assemble with retention disabled");
    let disabled_count = disabled_assembly.sweeper_count();
    disabled_assembly.abort_sweepers();

    assert_eq!(
        enabled_count,
        disabled_count + 1,
        "only the enabled retention configuration registers AuditPurger"
    );

    drop(db);
}

async fn fresh_db(pg: &TestPg, tag: &str) -> (FreshDb, sqlx::PgPool) {
    let db = pg.fresh_db(tag).await.expect("fresh database");
    // A booted assembly keeps its pg LISTEN connections (realtime hub,
    // role-cache epoch, shared peer store, dial-key rotation) for its whole
    // lifetime, and the mesh-coordinator election detaches one dedicated
    // lock backend. `FreshDb::pool`'s 5 connections cannot host even one
    // assembly, let alone the two a test may boot side by side, so the boot
    // gate builds its own generously sized pool.
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(24)
        .connect(&db.url)
        .await
        .expect("pool for fresh database");
    (db, pool)
}
