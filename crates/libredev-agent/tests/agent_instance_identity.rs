//! Agent-level instance-identity bootstrap/refresh tests. Both sides are
//! scripted loopback HTTP servers; no cloud or live control plane is used.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::Utc;
use libredev_agent::AgentConfig;
use libredev_agent::identity::{IdentityConfig, InstanceIdentityProvider};
use libredev_agent_api::{HelloResponse, LogLimits, Manifest};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const TOKEN_ONE: &str = "ldv_ag_aaaaaaaaaaaa_q6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6s";
const TOKEN_TWO: &str = "ldv_ag_cccccccccccc_zc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc0";
const ROTATED: &str = "ldv_ag_eeeeeeeeeeee_7-_v7-_v7-_v7-_v7-_v7-_v7-_v7-_v7-_v7-_v7-8";

#[derive(Clone, Copy, Debug)]
enum MetadataFailure {
    Status,
    Redirect,
    Oversize,
    Timeout,
}

#[derive(Debug)]
struct RecordedRequest {
    method: String,
    path: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

struct Script {
    provider: InstanceIdentityProvider,
    exchange_calls: usize,
    metadata_calls: usize,
    hello_calls: usize,
    heartbeat_calls: usize,
    fail_exchange_at: Option<usize>,
    metadata_failure: Option<MetadataFailure>,
    metadata_delay: Duration,
    expire_first_hello: bool,
    reconnect_first_heartbeat: bool,
    rotate_on_second_hello: bool,
    authorization: Vec<String>,
    exchange_bodies: Vec<Value>,
    metadata_requests: Vec<RecordedRequest>,
}

impl Script {
    fn new(provider: InstanceIdentityProvider, fail_exchange_at: Option<usize>) -> Self {
        Self {
            provider,
            exchange_calls: 0,
            metadata_calls: 0,
            hello_calls: 0,
            heartbeat_calls: 0,
            fail_exchange_at,
            metadata_failure: None,
            metadata_delay: Duration::ZERO,
            expire_first_hello: true,
            reconnect_first_heartbeat: false,
            rotate_on_second_hello: true,
            authorization: Vec::new(),
            exchange_bodies: Vec::new(),
            metadata_requests: Vec::new(),
        }
    }
}

#[derive(Clone, Copy)]
enum ServerKind {
    Metadata,
    Control,
}

struct TestServer {
    base_url: String,
    task: tokio::task::JoinHandle<()>,
}

impl TestServer {
    async fn start(kind: ServerKind, script: Arc<Mutex<Script>>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind test server");
        let address = listener.local_addr().expect("test server address");
        let task_script = Arc::clone(&script);
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let script = Arc::clone(&task_script);
                tokio::spawn(async move {
                    let Ok(request) = read_request(&mut stream).await else {
                        return;
                    };
                    let delay = script.lock().expect("script lock").metadata_delay;
                    if !delay.is_zero() {
                        tokio::time::sleep(delay).await;
                    }
                    let response = handle_request(kind, &request, &script);
                    let _ = stream.write_all(&response).await;
                    let _ = stream.shutdown().await;
                });
            }
        });
        Self {
            base_url: format!("http://{address}"),
            task,
        }
    }

    fn stop(self) {
        self.task.abort();
    }
}

async fn read_request(stream: &mut TcpStream) -> std::io::Result<RecordedRequest> {
    let mut bytes = Vec::new();
    let header_end = loop {
        if let Some(index) = bytes.windows(4).position(|window| window == b"\r\n\r\n") {
            break index + 4;
        }
        let mut buffer = [0_u8; 4096];
        let count = stream.read(&mut buffer).await?;
        if count == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "incomplete request headers",
            ));
        }
        bytes.extend_from_slice(&buffer[..count]);
        if bytes.len() > 1024 * 1024 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "request headers too large",
            ));
        }
    };
    let head = String::from_utf8(bytes[..header_end].to_vec())
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))?;
    let mut lines = head.split("\r\n");
    let request_line = lines.next().unwrap_or_default();
    let mut request_parts = request_line.split_whitespace();
    let method = request_parts.next().unwrap_or_default().to_owned();
    let path = request_parts.next().unwrap_or_default().to_owned();
    let mut headers = HashMap::new();
    for line in lines.filter(|line| !line.is_empty()) {
        if let Some((name, value)) = line.split_once(':') {
            headers.insert(name.to_ascii_lowercase(), value.trim().to_owned());
        }
    }
    let content_length = headers
        .get("content-length")
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(0);
    while bytes.len() < header_end + content_length {
        let mut buffer = [0_u8; 4096];
        let count = stream.read(&mut buffer).await?;
        if count == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "incomplete request body",
            ));
        }
        bytes.extend_from_slice(&buffer[..count]);
    }
    Ok(RecordedRequest {
        method,
        path,
        headers,
        body: bytes[header_end..header_end + content_length].to_vec(),
    })
}

fn handle_request(
    kind: ServerKind,
    request: &RecordedRequest,
    script: &Arc<Mutex<Script>>,
) -> Vec<u8> {
    let mut script = script.lock().expect("script lock");
    match kind {
        ServerKind::Metadata => {
            script.metadata_calls += 1;
            script.metadata_requests.push(RecordedRequest {
                method: request.method.clone(),
                path: request.path.clone(),
                headers: request.headers.clone(),
                body: request.body.clone(),
            });
            if let Some(failure) = script.metadata_failure {
                return metadata_failure_response(failure);
            }
            metadata_response(script.provider, request)
        }
        ServerKind::Control => control_response(&mut script, request),
    }
}

fn metadata_failure_response(failure: MetadataFailure) -> Vec<u8> {
    match failure {
        MetadataFailure::Status => text_response(503, "scripted metadata failure"),
        MetadataFailure::Redirect => response(
            302,
            "text/plain",
            b"redirect",
            &[("Location", "http://127.0.0.1:1/should-not-be-followed")],
        ),
        MetadataFailure::Oversize => response(
            200,
            "application/octet-stream",
            &vec![b'x'; 2 * 1024 * 1024],
            &[],
        ),
        MetadataFailure::Timeout => unreachable!("timeout is implemented by the server delay"),
    }
}

fn metadata_response(provider: InstanceIdentityProvider, request: &RecordedRequest) -> Vec<u8> {
    match provider {
        InstanceIdentityProvider::Aws => match (request.method.as_str(), request.path.as_str()) {
            ("PUT", "/latest/api/token") => {
                assert_eq!(
                    request.headers.get("x-aws-ec2-metadata-token-ttl-seconds"),
                    Some(&"21600".to_owned())
                );
                text_response(200, "imds-token")
            }
            ("GET", "/latest/dynamic/instance-identity/signature") => {
                assert_eq!(
                    request.headers.get("x-aws-ec2-metadata-token"),
                    Some(&"imds-token".to_owned())
                );
                text_response(200, "aws-signature")
            }
            ("GET", "/latest/dynamic/instance-identity/document") => {
                assert_eq!(
                    request.headers.get("x-aws-ec2-metadata-token"),
                    Some(&"imds-token".to_owned())
                );
                text_response(
                    200,
                    r#"{"instanceId":"i-scripted","expiration":"2999-01-01T00:00:00Z"}"#,
                )
            }
            _ => text_response(404, "unexpected AWS metadata path"),
        },
        InstanceIdentityProvider::Azure => {
            assert_eq!(request.method, "GET");
            assert_eq!(
                request.path,
                "/metadata/attested/document?api-version=2020-09-01"
            );
            assert_eq!(request.headers.get("metadata"), Some(&"true".to_owned()));
            json_response(
                200,
                json!({"encoding":"pkcs7","signature":"azure-scripted-signature"}),
            )
        }
        InstanceIdentityProvider::Google => {
            assert_eq!(request.method, "GET");
            assert!(
                request
                    .path
                    .starts_with("/computeMetadata/v1/instance/service-accounts/default/identity?")
            );
            assert!(request.path.contains("audience=libredev"));
            assert!(request.path.contains("format=full"));
            assert_eq!(
                request.headers.get("metadata-flavor"),
                Some(&"Google".to_owned())
            );
            response(
                200,
                "text/plain",
                b"header.claims.sig",
                &[("Metadata-Flavor", "Google")],
            )
        }
    }
}

fn control_response(script: &mut Script, request: &RecordedRequest) -> Vec<u8> {
    let authorization = request
        .headers
        .get("authorization")
        .cloned()
        .unwrap_or_default();
    if request.path.contains("/exchange/") {
        assert!(authorization.is_empty(), "exchange must be anonymous");
        script.exchange_calls += 1;
        let body: Value = serde_json::from_slice(&request.body).expect("exchange JSON");
        script.exchange_bodies.push(body);
        if script.fail_exchange_at == Some(script.exchange_calls) {
            return json_response(503, json!({"message":"scripted exchange failure"}));
        }
        let token = if script.exchange_calls == 1 {
            TOKEN_ONE
        } else {
            TOKEN_TWO
        };
        return json_response(200, json!({"session_token":token}));
    }

    script.authorization.push(authorization.clone());
    match request.path.as_str() {
        "/api/v1/agent/hello" => {
            script.hello_calls += 1;
            if script.expire_first_hello && script.hello_calls == 1 {
                return json_response(401, json!({"message":"scripted expired credential"}));
            }
            let response = HelloResponse {
                epoch: script.hello_calls as u64,
                session_id: "scripted".to_owned(),
                server_time: Utc::now(),
                heartbeat_interval_ms: 1_000,
                stats_interval_ms: 60_000,
                log_limits: LogLimits::default(),
                features: Vec::new(),
                mesh: None,
                rotated_token: (script.rotate_on_second_hello && script.hello_calls == 2)
                    .then(|| ROTATED.to_owned()),
            };
            json_response(200, serde_json::to_value(response).expect("hello JSON"))
        }
        "/api/v1/agent/manifest" => {
            let manifest = Manifest {
                directory: std::env::temp_dir().display().to_string(),
                workspace_build_id: "scripted-build".to_owned(),
                ..Manifest::default()
            };
            json_response(200, serde_json::to_value(manifest).expect("manifest JSON"))
        }
        "/api/v1/agent/heartbeat" => {
            script.heartbeat_calls += 1;
            let control = if script.reconnect_first_heartbeat && script.heartbeat_calls == 1 {
                "reconnect"
            } else {
                "shutdown"
            };
            json_response(
                200,
                json!({"next_interval_ms":1000,"control":control,"control_payload":null}),
            )
        }
        "/api/v1/agent/log-sources" => json_response(200, json!({"sources":[]})),
        "/api/v1/agent/stats" => json_response(200, json!({"report_interval_ms":60000})),
        _ => json_response(200, json!({"ok":true})),
    }
}

fn text_response(status: u16, body: &str) -> Vec<u8> {
    response(status, "text/plain", body.as_bytes(), &[])
}

#[allow(clippy::needless_pass_by_value)]
fn json_response(status: u16, body: Value) -> Vec<u8> {
    response(
        status,
        "application/json",
        serde_json::to_string(&body)
            .expect("response JSON")
            .as_bytes(),
        &[],
    )
}

fn response(status: u16, content_type: &str, body: &[u8], extra: &[(&str, &str)]) -> Vec<u8> {
    let mut head = format!(
        "HTTP/1.1 {status} Scripted\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (name, value) in extra {
        let _ = write!(head, "{name}: {value}\r\n");
    }
    head.push_str("\r\n");
    let mut bytes = head.into_bytes();
    bytes.extend_from_slice(body);
    bytes
}

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let path =
            std::env::temp_dir().join(format!("libredev-agent-identity-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&path).expect("temp state dir");
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn agent_config(
    directory: &Path,
    control_url: &str,
    metadata_url: &str,
    provider: InstanceIdentityProvider,
) -> AgentConfig {
    AgentConfig {
        url: control_url.to_owned(),
        token: String::new(),
        identity: Some(IdentityConfig {
            provider,
            agent_name: Some("scripted-agent".to_owned()),
            google_service_account: "default".to_owned(),
            metadata_base_url: Some(metadata_url.to_owned()),
        }),
        state_dir: directory.to_path_buf(),
        log_dir: directory.join("logs"),
        spool_bytes: 1 << 20,
        allow_insecure: true,
        exit_on_start_error: false,
        mesh_enabled: false,
        mesh_key_file: None,
        mesh_listen: "0.0.0.0:443".to_owned(),
        mesh_endpoints: Vec::new(),
    }
}

async fn run_scenario(provider: InstanceIdentityProvider) {
    let script = Arc::new(Mutex::new(Script::new(provider, Some(2))));
    let metadata = TestServer::start(ServerKind::Metadata, Arc::clone(&script)).await;
    let control = TestServer::start(ServerKind::Control, Arc::clone(&script)).await;
    let directory = TempDir::new();
    let result = tokio::time::timeout(
        Duration::from_secs(30),
        libredev_agent::run(
            agent_config(
                directory.path(),
                &control.base_url,
                &metadata.base_url,
                provider,
            ),
            false,
        ),
    )
    .await
    .expect("agent scenario timed out");
    assert_eq!(
        result.expect("agent bootstrap/refresh"),
        libredev_agent::EXIT_CLEAN
    );

    let script = script.lock().expect("script lock");
    assert_eq!(script.exchange_calls, 3, "failed refresh must be retried");
    assert_eq!(script.hello_calls, 2, "expired hello must redial once");
    assert_eq!(script.heartbeat_calls, 1);
    assert_eq!(script.exchange_bodies.len(), 3);
    for body in &script.exchange_bodies {
        assert_eq!(body["agent_name"], "scripted-agent");
    }
    match provider {
        InstanceIdentityProvider::Aws => {
            assert_eq!(script.metadata_calls, 9, "three IMDS calls per attempt");
            assert_eq!(script.exchange_bodies[0]["signature"], "aws-signature");
            assert!(
                script.exchange_bodies[0]["document"]
                    .as_str()
                    .expect("document")
                    .contains("i-scripted")
            );
            assert!(script.exchange_bodies[0].get("encoding").is_none());
        }
        InstanceIdentityProvider::Azure => {
            assert_eq!(script.metadata_calls, 3);
            assert_eq!(
                script.exchange_bodies[0]["signature"],
                "azure-scripted-signature"
            );
            assert!(
                script.exchange_bodies[0].get("encoding").is_none(),
                "IMDS encoding is not part of this server's strict route"
            );
        }
        InstanceIdentityProvider::Google => {
            assert_eq!(script.metadata_calls, 3);
            assert_eq!(
                script.exchange_bodies[0]["json_web_token"],
                "header.claims.sig"
            );
        }
    }
    assert_eq!(script.authorization[0], format!("Bearer {TOKEN_ONE}"));
    assert_eq!(script.authorization[1], format!("Bearer {TOKEN_TWO}"));
    assert!(
        script
            .authorization
            .iter()
            .skip(2)
            .all(|value| value == &format!("Bearer {ROTATED}")),
        "hello rotation must be used by manifest and later requests: {:?}",
        script.authorization
    );
    drop(script);
    let persisted = std::fs::read_to_string(directory.path().join("token")).expect("token file");
    assert_eq!(persisted, format!("{ROTATED}\n"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(directory.path().join("token"))
                .expect("token metadata")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
    metadata.stop();
    control.stop();
}

async fn run_valid_reconnect_scenario() {
    let script = Arc::new(Mutex::new(Script::new(InstanceIdentityProvider::Aws, None)));
    {
        let mut script = script.lock().expect("script lock");
        script.expire_first_hello = false;
        script.reconnect_first_heartbeat = true;
        script.rotate_on_second_hello = false;
    }
    let metadata = TestServer::start(ServerKind::Metadata, Arc::clone(&script)).await;
    let control = TestServer::start(ServerKind::Control, Arc::clone(&script)).await;
    let directory = TempDir::new();
    let result = tokio::time::timeout(
        Duration::from_secs(30),
        libredev_agent::run(
            agent_config(
                directory.path(),
                &control.base_url,
                &metadata.base_url,
                InstanceIdentityProvider::Aws,
            ),
            false,
        ),
    )
    .await
    .expect("valid reconnect scenario timed out");
    assert_eq!(result.expect("valid reconnect"), libredev_agent::EXIT_CLEAN);
    let script = script.lock().expect("script lock");
    assert_eq!(script.exchange_calls, 1, "valid reconnect must not rotate");
    assert_eq!(script.hello_calls, 2);
    assert_eq!(script.heartbeat_calls, 2);
    assert!(
        script
            .authorization
            .iter()
            .all(|value| value == &format!("Bearer {TOKEN_ONE}"))
    );
    drop(script);
    assert_eq!(
        std::fs::read_to_string(directory.path().join("token")).expect("token file"),
        format!("{TOKEN_ONE}\n")
    );
    metadata.stop();
    control.stop();
}

async fn run_failure_scenario(provider: InstanceIdentityProvider) {
    let script = Arc::new(Mutex::new(Script::new(provider, Some(1))));
    let metadata = TestServer::start(ServerKind::Metadata, Arc::clone(&script)).await;
    let control = TestServer::start(ServerKind::Control, Arc::clone(&script)).await;
    let directory = TempDir::new();
    let error = tokio::time::timeout(
        Duration::from_secs(30),
        libredev_agent::run(
            agent_config(
                directory.path(),
                &control.base_url,
                &metadata.base_url,
                provider,
            ),
            false,
        ),
    )
    .await
    .expect("failure scenario timed out")
    .expect_err("scripted exchange failure must be returned");
    assert!(error.to_string().contains(provider.as_str()));
    assert!(error.to_string().contains("not configured or unavailable"));
    let script = script.lock().expect("script lock");
    assert_eq!(
        script.hello_calls, 0,
        "no authenticated API call before exchange"
    );
    assert_eq!(script.exchange_calls, 1);
    drop(script);
    assert!(!directory.path().join("token").exists());
    metadata.stop();
    control.stop();
}

async fn run_metadata_failure_scenario(
    provider: InstanceIdentityProvider,
    failure: MetadataFailure,
) {
    let script = Arc::new(Mutex::new(Script::new(provider, None)));
    {
        let mut script = script.lock().expect("script lock");
        script.metadata_failure = Some(failure);
        script.metadata_delay = if matches!(failure, MetadataFailure::Timeout) {
            Duration::from_secs(3)
        } else {
            Duration::ZERO
        };
    }
    let metadata = TestServer::start(ServerKind::Metadata, Arc::clone(&script)).await;
    let control = TestServer::start(ServerKind::Control, Arc::clone(&script)).await;
    let directory = TempDir::new();
    let error = tokio::time::timeout(
        Duration::from_secs(15),
        libredev_agent::run(
            agent_config(
                directory.path(),
                &control.base_url,
                &metadata.base_url,
                provider,
            ),
            false,
        ),
    )
    .await
    .expect("metadata failure scenario timed out")
    .expect_err("metadata failure must be returned");
    assert!(error.to_string().contains("metadata"), "{error}");
    let script = script.lock().expect("script lock");
    assert_eq!(script.exchange_calls, 0);
    assert_eq!(script.hello_calls, 0);
    drop(script);
    assert!(!directory.path().join("token").exists());
    metadata.stop();
    control.stop();
}

#[tokio::test]
async fn aws_valid_reconnect_reuses_credential() {
    run_valid_reconnect_scenario().await;
}

#[tokio::test]
async fn aws_bootstrap_refresh_rotation_and_failure() {
    run_scenario(InstanceIdentityProvider::Aws).await;
    run_failure_scenario(InstanceIdentityProvider::Aws).await;
    for failure in [
        MetadataFailure::Status,
        MetadataFailure::Redirect,
        MetadataFailure::Oversize,
        MetadataFailure::Timeout,
    ] {
        run_metadata_failure_scenario(InstanceIdentityProvider::Aws, failure).await;
    }
}

#[tokio::test]
async fn azure_bootstrap_refresh_rotation_and_failure() {
    run_scenario(InstanceIdentityProvider::Azure).await;
    run_failure_scenario(InstanceIdentityProvider::Azure).await;
    for failure in [
        MetadataFailure::Status,
        MetadataFailure::Redirect,
        MetadataFailure::Oversize,
        MetadataFailure::Timeout,
    ] {
        run_metadata_failure_scenario(InstanceIdentityProvider::Azure, failure).await;
    }
}

#[tokio::test]
async fn google_bootstrap_refresh_rotation_and_failure() {
    run_scenario(InstanceIdentityProvider::Google).await;
    run_failure_scenario(InstanceIdentityProvider::Google).await;
    for failure in [
        MetadataFailure::Status,
        MetadataFailure::Redirect,
        MetadataFailure::Oversize,
        MetadataFailure::Timeout,
    ] {
        run_metadata_failure_scenario(InstanceIdentityProvider::Google, failure).await;
    }
}
