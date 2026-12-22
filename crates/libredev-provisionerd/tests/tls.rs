use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use libredev_proto::provisioner::v1 as pb;
use libredev_proto::provisioner::v1::provisioner_daemon_client::ProvisionerDaemonClient;
use libredev_provisionerd::auth::{RawToken, StaticAuth, TokenFlavor};
use libredev_provisionerd::{
    DaemonConfig, DaemonError, DaemonTlsConfig, InMemoryStore, ServerTlsConfig, ServiceConfig,
    run_server,
};
use tokio::task::JoinHandle;
use tonic::metadata::{MetadataKey, MetadataValue};
use tonic::transport::Channel;
use tonic::{Code, Request};

const TOKEN: &str = "ldv_pr_0196e2c0abcd_q6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6s";
const CA: &[u8] = include_bytes!("fixtures/tls/ca.pem");
const OTHER_CA: &[u8] = include_bytes!("fixtures/tls/other-ca.pem");
const SERVER_CERT: &[u8] = include_bytes!("fixtures/tls/server.pem");
const SERVER_KEY: &[u8] = include_bytes!("fixtures/tls/server.key");
const CLIENT_CERT: &[u8] = include_bytes!("fixtures/tls/client.pem");
const CLIENT_KEY: &[u8] = include_bytes!("fixtures/tls/client.key");
const UNTRUSTED_CLIENT_CERT: &[u8] = include_bytes!("fixtures/tls/untrusted-client.pem");
const UNTRUSTED_CLIENT_KEY: &[u8] = include_bytes!("fixtures/tls/untrusted-client.key");

fn config(url: impl Into<String>, tls: Option<DaemonTlsConfig>) -> DaemonConfig {
    let mut config = DaemonConfig::new(url, TOKEN, "tls-test");
    config.organization = Some("org-1".to_string());
    config.tls = tls;
    config
}

fn trusted_client() -> DaemonTlsConfig {
    DaemonTlsConfig::new().with_ca_certificate(CA)
}

fn server_tls() -> ServerTlsConfig {
    ServerTlsConfig::new(SERVER_CERT, SERVER_KEY)
}

struct RunningServer {
    addr: SocketAddr,
    task: JoinHandle<Result<(), tonic::transport::Error>>,
}

impl RunningServer {
    async fn start(tls: ServerTlsConfig, client_tls: DaemonTlsConfig) -> (Self, Channel) {
        let reservation = std::net::TcpListener::bind("127.0.0.1:0").expect("reserve port");
        let addr = reservation.local_addr().expect("reserved address");
        drop(reservation);

        let store = Arc::new(InMemoryStore::new());
        let auth = Arc::new(StaticAuth(vec![(
            RawToken::parse(TOKEN).expect("valid token"),
            TokenFlavor::PreShared,
        )]));
        let task = tokio::spawn(run_server(addr, store, auth, ServiceConfig::default(), tls));
        let server = Self { addr, task };
        let client = config(format!("https://{addr}"), Some(client_tls));
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            match client.connect().await {
                Ok(channel) => return (server, channel),
                Err(error) => {
                    assert!(!server.task.is_finished(), "TLS server exited: {error}");
                    assert!(
                        Instant::now() < deadline,
                        "TLS server did not start: {error}"
                    );
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            }
        }
    }
}

impl Drop for RunningServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn file_request() -> Request<pb::FileRef> {
    let mut request = Request::new(pb::FileRef {
        sha256: vec![7; 32],
        kind: pb::FileKind::ModuleArchive as i32,
    });
    for (key, value) in [
        ("authorization", format!("Bearer {TOKEN}")),
        ("x-libredev-daemon-name", "tls-test".to_string()),
        ("x-libredev-organization", "org-1".to_string()),
        ("x-libredev-provisioners", "terraform".to_string()),
        ("x-libredev-proto-major", "1".to_string()),
        ("x-libredev-proto-minor", "0".to_string()),
    ] {
        request.metadata_mut().insert(
            MetadataKey::from_bytes(key.as_bytes()).expect("metadata key"),
            MetadataValue::try_from(value).expect("metadata value"),
        );
    }
    request
}

async fn assert_service_reached(channel: Channel) {
    let mut client = ProvisionerDaemonClient::new(channel);
    let error = tokio::time::timeout(Duration::from_secs(5), client.download_file(file_request()))
        .await
        .expect("RPC timeout")
        .expect_err("the test file does not exist");
    assert_eq!(error.code(), Code::NotFound);
}

async fn assert_transport_rejected(config: DaemonConfig) {
    let Ok(channel) = tokio::time::timeout(Duration::from_secs(5), config.connect())
        .await
        .expect("connection timeout")
    else {
        return;
    };
    let mut client = ProvisionerDaemonClient::new(channel);
    let error = tokio::time::timeout(Duration::from_secs(5), client.download_file(file_request()))
        .await
        .expect("RPC timeout")
        .expect_err("rejected transport reached the service");
    assert!(
        matches!(
            error.code(),
            Code::Cancelled
                | Code::Unknown
                | Code::Unavailable
                | Code::Internal
                | Code::DeadlineExceeded
        ),
        "expected a transport failure, got {error}"
    );
}

#[tokio::test]
async fn https_negotiates_tls_h2_and_validates_the_server_ca() {
    let (server, channel) = RunningServer::start(server_tls(), trusted_client()).await;
    assert_service_reached(channel).await;

    let url = format!("https://{}", server.addr);
    assert_transport_rejected(config(url.clone(), None)).await;
    assert_transport_rejected(config(
        url,
        Some(DaemonTlsConfig::new().with_ca_certificate(OTHER_CA)),
    ))
    .await;
}

#[tokio::test]
async fn plaintext_cannot_replace_required_tls() {
    let (server, channel) = RunningServer::start(server_tls(), trusted_client()).await;
    assert_service_reached(channel).await;

    assert_transport_rejected(config(format!("http://{}", server.addr), None)).await;

    let error = config("http://192.0.2.1:443", None)
        .connect()
        .await
        .expect_err("non-loopback plaintext must be rejected before dialing");
    assert!(matches!(
        error,
        DaemonError::Fatal(message) if message.contains("loopback")
    ));

    let error = config(format!("http://{}", server.addr), Some(trusted_client()))
        .connect()
        .await
        .expect_err("TLS configuration must not be ignored for an HTTP URL");
    assert!(matches!(
        error,
        DaemonError::Fatal(message) if message.contains("https://")
    ));
}

#[tokio::test]
async fn mtls_accepts_a_trusted_client_and_rejects_missing_or_untrusted_certificates() {
    let tls = server_tls().with_client_ca_root(CA);
    let client = trusted_client().with_client_identity(CLIENT_CERT, CLIENT_KEY);
    let (server, channel) = RunningServer::start(tls, client).await;
    assert_service_reached(channel).await;

    let url = format!("https://{}", server.addr);
    assert_transport_rejected(config(url.clone(), Some(trusted_client()))).await;
    assert_transport_rejected(config(
        url,
        Some(trusted_client().with_client_identity(UNTRUSTED_CLIENT_CERT, UNTRUSTED_CLIENT_KEY)),
    ))
    .await;
}

/// Decision C19 pins this hop's policy: both endpoints are libredev code, so
/// once a client CA is configured the handshake requires a client
/// certificate. Guards against anyone reintroducing an accept-any verifier or
/// an optional-client-auth variant here.
#[tokio::test]
async fn enforced_mtls_handshake_requires_a_client_certificate() {
    let tls = server_tls().with_client_ca_root(CA);
    let client = trusted_client().with_client_identity(CLIENT_CERT, CLIENT_KEY);
    let (server, channel) = RunningServer::start(tls, client).await;
    assert_service_reached(channel).await;

    // Same trust as the accepted client, minus the identity: the only
    // difference is the client certificate, and its absence must fail.
    let url = format!("https://{}", server.addr);
    assert_transport_rejected(config(url, Some(trusted_client()))).await;
}

fn assert_private_key_redacted(debug: &str, key: &[u8]) {
    let pem = std::str::from_utf8(key).expect("PEM key");
    let key_body = pem.lines().nth(1).expect("key body");
    let byte_debug = format!("{key:?}");
    assert!(!debug.contains("PRIVATE KEY"), "{debug}");
    assert!(!debug.contains(key_body), "{debug}");
    assert!(
        !debug.contains(&byte_debug),
        "private key bytes were exposed: {debug}"
    );
}

#[test]
fn tls_debug_redacts_private_key_material() {
    let client = trusted_client().with_client_identity(CLIENT_CERT, CLIENT_KEY);
    let daemon = config("https://localhost:443", Some(client.clone()));
    let server = server_tls().with_client_ca_root(CA);

    for debug in [
        format!("{client:?}"),
        format!("{daemon:?}"),
        format!("{server:?}"),
    ] {
        assert_private_key_redacted(&debug, CLIENT_KEY);
    }
    assert_private_key_redacted(&format!("{server:?}"), SERVER_KEY);
}
