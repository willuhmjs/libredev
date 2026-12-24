//! Auth and drain tests for the server-hosted provisioner daemon plane over
//! an `InMemoryStore` (no Postgres): the PSK allow path, every deny path the
//! host exposes (wrong secret, foreign token prefix, unsupported protocol
//! major, missing handshake headers), and the drain contract that an open
//! acquire stream must not outlive `DaemonPlane::shutdown` once the grace
//! period expires.
//!
//! The crate's `lib.rs` does not declare `pub mod provisionerd_host;` yet
//! (module mount and Cargo deps are lane HANDOFFS), so the module is compiled
//! into this test binary through `#[path]`. The shim `use` below supplies the
//! one `crate::` name the module expects; when the mount lands this include
//! can stay as-is or switch to `libredev_server::provisionerd_host`.

use std::sync::Arc;
use std::time::Duration;

use chrono::TimeDelta;
use libredev_proto::provisioner::v1 as pb;
use libredev_proto::provisioner::v1::provisioner_daemon_client::ProvisionerDaemonClient;
use libredev_provisionerd::ServiceConfig;
use libredev_provisionerd::store::InMemoryStore;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tonic::Code;
use tonic::transport::Channel;
use uuid::Uuid;

// Shim for the `#[path]`-included module: its `use crate::health::...` and
// `use crate::authn::...` lines resolve against this crate root.
#[allow(unused_imports)]
use libredev_server::authn;
#[allow(unused_imports)]
use libredev_server::health;

#[allow(dead_code)]
#[path = "../src/provisionerd_host/mod.rs"]
mod provisionerd_host;

use provisionerd_host::{DaemonPlane, PskHostAuth, spawn_daemon_plane};

/// The golden provisioner token from the provisionerd auth tests.
const TOKEN: &str = "ldv_pr_0196e2c0abcd_q6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6s";
/// Same id, wrong secret: parses fine, but must never match the PSK.
const WRONG_SECRET: &str = "ldv_pr_0196e2c0abcd_zc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc0";
/// A session-token-prefixed credential: refused at parse time, before any
/// provider runs.
const FOREIGN_PREFIX: &str = "oat_0196e2c0abcd_q6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6s";

fn service_config(organization_id: Uuid) -> ServiceConfig {
    ServiceConfig {
        heartbeat_interval: Duration::from_millis(50),
        stale_after: TimeDelta::seconds(30),
        backup_poll: Duration::from_millis(50),
        lease_ttl: TimeDelta::seconds(90),
        reaper_interval: Duration::from_millis(50),
        default_organization: Some(organization_id.to_string()),
    }
}

async fn host() -> DaemonPlane {
    let store = Arc::new(InMemoryStore::new());
    let auth = Arc::new(PskHostAuth::new(TOKEN).expect("psk parses"));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ephemeral tonic port");
    spawn_daemon_plane(listener, store, auth, service_config(Uuid::now_v7()))
        .await
        .expect("spawn daemon plane")
}

async fn client(plane: &DaemonPlane) -> ProvisionerDaemonClient<Channel> {
    ProvisionerDaemonClient::connect(format!("http://{}", plane.local_addr()))
        .await
        .expect("connect tonic client")
}

/// Build a request carrying the full daemon handshake, with the knobs the
/// deny matrix needs: bearer token, protocol major, and whether the daemon
/// name header is present at all.
fn handshake<T>(
    message: T,
    token: &str,
    proto_major: &str,
    daemon_name: Option<&str>,
) -> tonic::Request<T> {
    let mut request = tonic::Request::new(message);
    {
        let md = request.metadata_mut();
        md.insert(
            "authorization",
            format!("Bearer {token}").parse().expect("ascii"),
        );
        if let Some(name) = daemon_name {
            md.insert("x-libredev-daemon-name", name.parse().expect("ascii"));
        }
        md.insert("x-libredev-provisioners", "echo".parse().expect("ascii"));
        md.insert(
            "x-libredev-proto-major",
            proto_major.parse().expect("ascii"),
        );
        md.insert("x-libredev-proto-minor", "0".parse().expect("ascii"));
        md.insert(
            "x-libredev-build-version",
            "v0.0.0-test".parse().expect("ascii"),
        );
    }
    request
}

#[tokio::test]
async fn host_accepts_the_deployment_psk() {
    let plane = host().await;
    let mut client = client(&plane).await;
    let (control_tx, control_rx) = mpsc::channel::<pb::AcquireControl>(1);
    let jobs = client
        .acquire_jobs(handshake(
            ReceiverStream::new(control_rx),
            TOKEN,
            "1",
            Some("daemond"),
        ))
        .await
        .expect("the matching PSK opens the acquire stream")
        .into_inner();
    drop(jobs);
    drop(control_tx);
    drop(client);
    plane
        .shutdown(Duration::from_secs(2))
        .await
        .expect("a plane with no open streams drains cleanly");
}

#[tokio::test]
async fn host_denies_the_wrong_secret_as_permission_denied() {
    let plane = host().await;
    let mut client = client(&plane).await;
    let error = client
        .acquire_jobs(handshake(
            ReceiverStream::new(mpsc::channel(1).1),
            WRONG_SECRET,
            "1",
            Some("daemond"),
        ))
        .await
        .expect_err("wrong secret must not resolve to an identity");
    assert_eq!(error.code(), Code::PermissionDenied);
    plane.shutdown(Duration::from_secs(2)).await.expect("drain");
}

#[tokio::test]
async fn host_denies_a_foreign_token_prefix_as_unauthenticated() {
    let plane = host().await;
    let mut client = client(&plane).await;
    let error = client
        .acquire_jobs(handshake(
            ReceiverStream::new(mpsc::channel(1).1),
            FOREIGN_PREFIX,
            "1",
            Some("daemond"),
        ))
        .await
        .expect_err("non-ldv_pr_ tokens are refused before the provider runs");
    assert_eq!(error.code(), Code::Unauthenticated);
    plane.shutdown(Duration::from_secs(2)).await.expect("drain");
}

#[tokio::test]
async fn host_rejects_an_unsupported_proto_major_after_auth() {
    let plane = host().await;
    let mut client = client(&plane).await;
    let error = client
        .acquire_jobs(handshake(
            ReceiverStream::new(mpsc::channel(1).1),
            TOKEN,
            "2",
            Some("daemond"),
        ))
        .await
        .expect_err("major 2 daemons must be refused");
    assert_eq!(error.code(), Code::FailedPrecondition);
    plane.shutdown(Duration::from_secs(2)).await.expect("drain");
}

#[tokio::test]
async fn host_requires_the_daemon_name_handshake_header() {
    let plane = host().await;
    let mut client = client(&plane).await;
    let error = client
        .acquire_jobs(handshake(
            ReceiverStream::new(mpsc::channel(1).1),
            TOKEN,
            "1",
            None,
        ))
        .await
        .expect_err("a handshake without x-libredev-daemon-name is incomplete");
    assert_eq!(error.code(), Code::InvalidArgument);
    plane.shutdown(Duration::from_secs(2)).await.expect("drain");
}

/// A plane whose store has an organization registry seeded, matching the
/// strict resolution of the Postgres-backed store.
async fn host_over_organizations(organizations: &[(&str, &str)]) -> (DaemonPlane, InMemoryStore) {
    let store = InMemoryStore::new();
    store.set_organizations(organizations);
    let auth = Arc::new(PskHostAuth::new(TOKEN).expect("psk parses"));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ephemeral tonic port");
    let config = ServiceConfig {
        default_organization: None,
        ..service_config(Uuid::now_v7())
    };
    let plane = spawn_daemon_plane(listener, Arc::new(store.clone()), auth, config)
        .await
        .expect("spawn daemon plane");
    (plane, store)
}

fn handshake_with_organization<T>(
    message: T,
    token: &str,
    organization: Option<&str>,
) -> tonic::Request<T> {
    let mut request = handshake(message, token, "1", Some("daemond"));
    if let Some(organization) = organization {
        request.metadata_mut().insert(
            "x-libredev-organization",
            organization.parse().expect("ascii"),
        );
    }
    request
}

#[tokio::test]
async fn host_rejects_a_psk_daemon_without_an_organization_as_fatal() {
    let organization_id = Uuid::now_v7().to_string();
    let (plane, _store) = host_over_organizations(&[("default", organization_id.as_str())]).await;
    let mut client = client(&plane).await;
    let error = client
        .acquire_jobs(handshake_with_organization(
            ReceiverStream::new(mpsc::channel(1).1),
            TOKEN,
            None,
        ))
        .await
        .expect_err("a PSK daemon must declare its organization");
    // FailedPrecondition is in the daemon client's fatal set (serve.rs
    // `is_fatal`), so the daemon exits with this reason instead of
    // retrying AcquireJobs forever as InvalidArgument used to.
    assert_eq!(error.code(), Code::FailedPrecondition);
    assert!(
        error.message().contains("x-libredev-organization"),
        "the refusal must name the missing header: {error}"
    );
    plane.shutdown(Duration::from_secs(2)).await.expect("drain");
}

#[tokio::test]
async fn host_rejects_a_psk_daemon_with_an_unknown_organization_as_fatal() {
    let organization_id = Uuid::now_v7().to_string();
    let (plane, store) = host_over_organizations(&[("default", organization_id.as_str())]).await;
    let mut client = client(&plane).await;
    let error = client
        .acquire_jobs(handshake_with_organization(
            ReceiverStream::new(mpsc::channel(1).1),
            TOKEN,
            Some("ghost"),
        ))
        .await
        .expect_err("an unknown organization declaration must not register a daemon");
    assert_eq!(error.code(), Code::FailedPrecondition);
    assert!(
        error.message().contains("ghost"),
        "the refusal must quote the declaration: {error}"
    );
    assert!(
        store.daemons().is_empty(),
        "a rejected handshake registers nothing"
    );
    plane.shutdown(Duration::from_secs(2)).await.expect("drain");
}

#[tokio::test]
async fn host_waits_loudly_when_the_deployment_has_no_organization_yet() {
    // Pre-initial-setup ordering is not a daemon configuration error: it
    // must stay retryable (Unavailable) so the compose daemon claims as
    // soon as the first account creates the organization.
    let (plane, _store) = host_over_organizations(&[]).await;
    let mut client = client(&plane).await;
    let error = client
        .acquire_jobs(handshake_with_organization(
            ReceiverStream::new(mpsc::channel(1).1),
            TOKEN,
            Some("default"),
        ))
        .await
        .expect_err("no organization exists to resolve against yet");
    assert_eq!(error.code(), Code::Unavailable);
    assert!(
        error.message().contains("organization"),
        "the wait must name its cause: {error}"
    );
    plane.shutdown(Duration::from_secs(2)).await.expect("drain");
}

#[tokio::test]
async fn host_records_a_named_organization_daemon_under_the_resolved_id() {
    let organization_id = Uuid::now_v7();
    let (plane, store) =
        host_over_organizations(&[("default", &organization_id.to_string())]).await;
    let mut client = client(&plane).await;
    let (control_tx, control_rx) = mpsc::channel::<pb::AcquireControl>(1);
    let jobs = client
        .acquire_jobs(handshake_with_organization(
            ReceiverStream::new(control_rx),
            TOKEN,
            Some("Default"),
        ))
        .await
        .expect("the organization name resolves to the seeded id")
        .into_inner();
    let daemons = store.daemons();
    assert_eq!(daemons.len(), 1, "the handshake registered one daemon");
    assert_eq!(daemons[0].name, "daemond");
    assert_eq!(
        daemons[0].organization_id,
        organization_id.to_string(),
        "daemon rows are keyed by the resolved organization id, not the declaration"
    );
    drop(jobs);
    drop(control_tx);
    drop(client);
    plane.shutdown(Duration::from_secs(2)).await.expect("drain");
}

#[tokio::test]
async fn host_drain_closes_an_open_acquire_stream_past_the_grace() {
    let plane = host().await;
    let mut client = client(&plane).await;
    let (control_tx, control_rx) = mpsc::channel::<pb::AcquireControl>(1);
    let mut jobs = client
        .acquire_jobs(handshake(
            ReceiverStream::new(control_rx),
            TOKEN,
            "1",
            Some("daemond"),
        ))
        .await
        .expect("open acquire stream")
        .into_inner();
    // The control sender stays alive, so only the plane itself can end this
    // stream: the 100ms grace must expire against the open RPC.
    let outcome = {
        let _control_tx = control_tx;
        plane
            .shutdown(Duration::from_millis(100))
            .await
            .expect("grace expiry aborts the serve task without erroring");
        tokio::time::timeout(Duration::from_secs(5), jobs.message())
            .await
            .expect("the open stream must react to the drain")
    };
    assert!(
        outcome.is_err(),
        "drain must terminate the open RPC with a status error, got {outcome:?}"
    );
}

/// Token-shape drift lock-in (`provisionerd_host` HANDOFFS item 2): the wire
/// parser and the server's token machinery accept the same canonical
/// `ldv_pr_<id12>_<secret43>` form, so a server-minted daemon credential
/// parses through `RawToken::parse` unchanged.
#[test]
fn server_minted_provisioner_tokens_pass_the_wire_parser() {
    for _ in 0..16 {
        let (id, secret, full) = libredev_server::authn::tokens::mint(
            libredev_server::authn::store::TokenKind::Provisioner.token_type(),
        )
        .expect("mint provisioner token");
        let raw = libredev_provisionerd::auth::RawToken::parse(&full)
            .unwrap_or_else(|error| panic!("wire parser rejected the minted token ({error})"));
        assert_eq!(raw.id, id, "id segments must agree");
        assert_eq!(raw.secret, secret, "secret segments must agree");
    }
}

/// A server-minted provisioner token seeds the deployment PSK directly:
/// the boot path passes `provisioner.psk` to `spawn_psk_plane`, which feeds
/// it to `PskHostAuth::new`.
#[test]
fn server_minted_token_seeds_psk_host_auth() {
    let (_id, _secret, full) =
        libredev_server::authn::tokens::mint("pr").expect("mint provisioner token");
    PskHostAuth::new(&full).expect("server-minted token is a valid PSK");
}
