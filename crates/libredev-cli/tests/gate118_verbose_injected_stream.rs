//! Gate 118: the combined CLI transport/diagnostics lane.
//!
//! Two contracts land together here because they share `cli/lib.rs`:
//!
//! 1. **Verbose injected-stream integration** (gate-112 handoff item 4):
//!    per-request `libredev: METHOD path` lines from `client::remote()`
//!    ride the caller's injected stderr stream (installed by
//!    `execute_with_input` through the `client::with_verbose_sink` seam),
//!    with the process stderr kept as the fallback when no stream was
//!    injected. The initial `debug:` block, `redact_secrets` vocabulary
//!    (bearer/authorization/secret query params/userinfo passwords),
//!    flag > env > legacy `CODER_*` precedence, exit codes, and the
//!    command tree all stay exactly as gate 112 shipped them.
//! 2. **Typed-client call-site rewiring** (gate-117 table): the six
//!    `libredev_client::Client::new` sites — five in `cli/lib.rs`
//!    (`publickey`, `users oidc-claims`, `prebuilds`, vault batch import,
//!    `profile_client`) and one in `external_workspaces.rs`
//!    (`TypedCredentials::new`) — now build through `client::typed_client`,
//!    so the ONE reviewed `--client-tls-ca-file` `Arc` from
//!    `Context::resolve` serves typed HTTPS (and the SDK's WSS dial) with
//!    replacement-not-merge semantics. Plain HTTP is unaffected; the
//!    gate-115 `version --install` surface is untouched and stays
//!    credential-free.
//!
//! Wire TLS servers mirror `libredev-client/tests/client_tls.rs` (rcgen CA
//! + CA-signed `localhost` leaf). The SDK-side seam tests stay there; this
//! suite proves the CLI-side rewiring and the diagnostics plumbing.

use std::io::Cursor;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use async_trait::async_trait;
use clap::Parser as _;
use futures_util::{SinkExt as _, StreamExt as _};
use libredev_cli::cli::Cli;
use libredev_cli::client::{self, ControlPlane};
use libredev_cli::{Context, Env};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use url::Url;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const TOKEN: &str = "ldv_at_gate118-never-surface";
const PUBLIC_KEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPublicOnlyMaterial libred***";

// ---------------------------------------------------------------------------
// Injected-run harness (same shape as the gate-112/gate-117 suites)
// ---------------------------------------------------------------------------

async fn run(argv: &[&str], env: &Env) -> (i32, String, String) {
    let mut full = vec!["libredev".to_string()];
    full.extend(argv.iter().map(|argument| (*argument).to_string()));
    let mut input = Cursor::new(String::new());
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = libredev_cli::execute_with_input(
        full,
        env,
        &mut input,
        false,
        &mut out,
        &mut err,
    )
    .await;
    (
        code,
        String::from_utf8(out).expect("stdout is UTF-8"),
        String::from_utf8(err).expect("stderr is UTF-8"),
    )
}

fn remote_env(server: &MockServer, config_dir: &Path) -> Env {
    Env::default()
        .with("LIBREDEV_URL", server.uri())
        .with("LIBREDEV_SESSION_TOKEN", TOKEN)
        .with("LIBREDEV_CONFIG_DIR", config_dir.to_str().unwrap())
}

async fn received(server: &MockServer) -> Vec<(String, String)> {
    server
        .received_requests()
        .await
        .expect("wiremock records requests")
        .iter()
        .map(|request| (request.method.to_string(), request.url.path().to_owned()))
        .collect()
}

fn count_lines(haystack: &str, needle: &str) -> usize {
    haystack.lines().filter(|line| line.contains(needle)).count()
}

// ---------------------------------------------------------------------------
// 1. Per-request verbose lines reach the injected stderr stream
// ---------------------------------------------------------------------------

async fn mount_logout(server: &MockServer) {
    Mock::given(method("DELETE"))
        .and(path("/api/v1/auth/session"))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(server)
        .await;
}

#[tokio::test]
async fn injected_stderr_captures_per_request_verbose_lines_without_duplicates() {
    let server = MockServer::start().await;
    mount_logout(&server).await;
    let dir = tempfile::tempdir().unwrap();
    let (code, out, err) = run(&["--verbose", "logout"], &remote_env(&server, dir.path())).await;
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("Logged out"), "{out}");
    // The gate-112 `debug:` block still opens the stream…
    assert!(err.contains("debug: deployment:"), "{err}");
    assert_eq!(count_lines(&err, "debug: libredev "), 1, "{err}");
    // …and the per-request line is now IN the injected buffer, exactly once.
    assert!(
        err.contains("libredev: DELETE /api/v1/auth/session"),
        "per-request verbose lines must reach the injected stream: {err}"
    );
    assert_eq!(
        count_lines(&err, "libredev: DELETE /api/v1/auth/session"),
        1,
        "no duplicated transport lines: {err}"
    );
    // One line per request — and one request total (no transport doubling).
    assert_eq!(received(&server).await.len(), 1);
    // The token value never enters the diagnostics stream.
    assert!(!err.contains(TOKEN) && !out.contains(TOKEN), "{err}");
}

#[tokio::test]
async fn quiet_runs_never_emit_request_lines() {
    let server = MockServer::start().await;
    mount_logout(&server).await;
    let dir = tempfile::tempdir().unwrap();
    let (code, _, err) = run(&["logout"], &remote_env(&server, dir.path())).await;
    assert_eq!(code, 0, "{err}");
    assert!(!err.contains("libredev:"), "{err}");
    assert!(!err.contains("debug:"), "{err}");
}

#[tokio::test]
async fn verbose_flag_beats_environment_and_the_legacy_alias_stays_honest() {
    // Flag > env for the verbosity layer itself.
    let server = MockServer::start().await;
    mount_logout(&server).await;
    let dir = tempfile::tempdir().unwrap();
    let env = remote_env(&server, dir.path()).with("LIBREDEV_VERBOSE", "1");
    let (code, _, err) = run(&["-vv", "logout"], &env).await;
    assert_eq!(code, 0, "{err}");
    assert!(err.contains("debug: verbosity: 2"), "{err}");

    // A legacy `CODER_SESSION_TOKEN` is honored through the same
    // precedence layer, reported as `environment`, and never silent.
    let server = MockServer::start().await;
    mount_logout(&server).await;
    let dir = tempfile::tempdir().unwrap();
    let env = Env::default()
        .with("LIBREDEV_URL", server.uri())
        .with("CODER_SESSION_TOKEN", TOKEN)
        .with("LIBREDEV_CONFIG_DIR", dir.path().to_str().unwrap());
    let (code, _, err) = run(&["--verbose", "logout"], &env).await;
    assert_eq!(code, 0, "{err}");
    assert!(
        err.contains("session token source: environment (value not shown)"),
        "{err}"
    );
    assert!(
        err.contains("CODER_SESSION_TOKEN is deprecated; set LIBREDEV_SESSION_TOKEN instead"),
        "{err}"
    );
    assert!(!err.contains(TOKEN), "{err}");
}

#[tokio::test]
async fn deployment_userinfo_password_is_redacted_in_the_injected_stream() {
    let server = MockServer::start().await;
    mount_logout(&server).await;
    let dir = tempfile::tempdir().unwrap();
    let uri = server.uri();
    let authority = uri.split_once("://").expect("http uri").1;
    let env =
        remote_env(&server, dir.path()).with("LIBREDEV_URL", format!("http://admin:hunter2@{authority}"));
    let (code, _, err) = run(&["--verbose", "logout"], &env).await;
    assert_eq!(code, 0, "{err}");
    assert!(
        err.contains("admin:[redacted]@127.0.0.1"),
        "userinfo passwords are `[redacted]` in the debug block: {err}"
    );
    assert!(!err.contains("hunter2"), "{err}");
}

// ---------------------------------------------------------------------------
// 2. Process-stderr fallback when no stream was injected
// ---------------------------------------------------------------------------

/// A transport-free control plane so the fallback child exercises the
/// diagnostics plumbing only.
struct SilentPlane;

#[async_trait]
impl ControlPlane for SilentPlane {
    async fn send(
        &self,
        _ctx: &Context,
        _method: &str,
        _path: &str,
        _body: Option<Value>,
    ) -> Result<Value, libredev_cli::client::ClientError> {
        Ok(Value::Null)
    }
}

fn fallback_child() -> ! {
    // Deliberately OUTSIDE any `with_verbose_sink` / `execute_with_input`
    // scope: `remote()` must fall back to the process stderr exactly like
    // gate 112 shipped.
    assert!(
        !libredev_cli::client::verbose_sink_installed(),
        "the fallback configuration is a run with no installed sink"
    );
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("fallback child runtime");
    let dir = std::env::temp_dir();
    let ctx = Context {
        url: Some(Url::parse("https://fallback.example").expect("url")),
        token: Some(TOKEN.to_owned()),
        token_from_store: false,
        stored_token_url: None,
        refused_stored_token: None,
        organization: None,
        headers: Vec::new(),
        proxy_headers: Vec::new(),
        header_command: None,
        global_config_dir: dir.clone(),
        store: libredev_cli::session::SessionStore::new(dir),
        verbose: 1,
        no_open: false,
        force_tty: false,
        client_tls: None,
    };
    runtime
        .block_on(libredev_cli::client::remote(
            &SilentPlane,
            &ctx,
            "GET",
            "/api/v1/ping?token=child-never-surface",
            None,
        ))
        .expect("verbose lines never change request outcomes");
    std::process::exit(0);
}

#[test]
fn process_stderr_fallback_when_no_stream_is_installed() {
    if std::env::var_os("GATE118_FALLBACK_CHILD").is_some() {
        fallback_child();
    }
    let output = std::process::Command::new(std::env::current_exe().expect("test binary"))
        .arg("--nocapture")
        .arg("--exact")
        .arg("process_stderr_fallback_when_no_stream_is_installed")
        .env("GATE118_FALLBACK_CHILD", "1")
        .output()
        .expect("the test binary re-executes as the fallback child");
    assert!(output.status.success(), "child failed: {output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("libredev: GET /api/v1/ping?token=[redacted]"),
        "without an injected stream the line still goes to the process stderr: {stderr}"
    );
    assert_eq!(
        count_lines(&stderr, "libredev: GET /api/v1/ping"),
        1,
        "fallback and sink are alternatives, never both: {stderr}"
    );
    assert!(
        !stderr.contains("child-never-surface") && !stderr.contains(TOKEN),
        "{stderr}"
    );
}

// ---------------------------------------------------------------------------
// 3. Every targeted call site builds through `client::typed_client`
// ---------------------------------------------------------------------------

#[test]
fn every_targeted_call_site_builds_through_the_seam() {
    // The gate-117 table, keyed on call shape and pinned against drift:
    // no `libredev_client::Client::new` may reappear in either file, and
    // the six construction points must route through the handoff.
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    let lib = std::fs::read_to_string(manifest.join("src/lib.rs")).expect("lib.rs");
    let external = std::fs::read_to_string(manifest.join("src/external_workspaces.rs"))
        .expect("external_workspaces.rs");
    assert!(
        !lib.contains("libredev_client::Client::new("),
        "a default-roots typed client construction reappeared in lib.rs"
    );
    assert!(
        !external.contains("libredev_client::Client::new("),
        "TypedCredentials regressed to the un-seamed constructor"
    );
    // lib.rs: publickey, users oidc-claims, prebuilds, vault batch import,
    // and the profile_client helper.
    assert_eq!(
        lib.matches("client::typed_client(").count(),
        5,
        "all five lib.rs sites must call the seam"
    );
    // external_workspaces.rs: TypedCredentials::new.
    assert_eq!(
        external.matches("crate::client::typed_client(ctx)").count(),
        1,
        "the external-workspace credentials seam must remain"
    );
}

// ---------------------------------------------------------------------------
// TLS fixtures: rcgen CA + CA-signed `localhost` leaf (client_tls.rs shape)
// ---------------------------------------------------------------------------

fn mint_ca(common_name: &str) -> (rcgen::CertificateParams, rcgen::Certificate, rcgen::KeyPair) {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).expect("P-384 key");
    let mut params =
        rcgen::CertificateParams::new(vec![common_name.to_owned()]).expect("CA params");
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, common_name);
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let certificate = params.self_signed(&key).expect("self-signed CA");
    (params, certificate, key)
}

fn mint_localhost_leaf(
    ca_params: &rcgen::CertificateParams,
    ca_key: &rcgen::KeyPair,
) -> (rcgen::Certificate, rcgen::KeyPair) {
    let issuer = rcgen::Issuer::from_params(ca_params, ca_key);
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).expect("leaf key");
    let mut params =
        rcgen::CertificateParams::new(vec!["localhost".to_owned()]).expect("leaf params");
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "localhost");
    params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    let certificate = params
        .signed_by(&key, &issuer)
        .expect("CA-signed localhost leaf");
    (certificate, key)
}

fn server_config(
    certificate: &rcgen::Certificate,
    key: &rcgen::KeyPair,
) -> rustls::ServerConfig {
    let certificates = vec![rustls::pki_types::CertificateDer::from(
        certificate.der().to_vec(),
    )];
    let private_key = rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into());
    rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certificates, private_key)
        .expect("server config")
}

/// What one accepted TLS connection should answer with.
#[derive(Clone, Copy)]
enum Mode {
    /// Route canned bodies so the REAL rewired commands can complete:
    /// `users oidc-claims` and `publickey` ride this one fixture.
    Http,
    /// WebSocket upgrade, then one echoed evaluation response.
    WebSocket,
}

struct TlsServer {
    port: u16,
    connections: Arc<AtomicUsize>,
    accept: tokio::task::JoinHandle<()>,
}

impl TlsServer {
    async fn start(config: rustls::ServerConfig, mode: Mode) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test listener binds");
        let port = listener.local_addr().expect("local addr").port();
        let acceptor = Arc::new(TlsAcceptor::from(Arc::new(config)));
        let connections = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&connections);
        let accept = tokio::spawn(async move {
            loop {
                let Ok((stream, _peer)) = listener.accept().await else {
                    return;
                };
                counted.fetch_add(1, Ordering::SeqCst);
                let acceptor = Arc::clone(&acceptor);
                tokio::spawn(async move {
                    // A rejected handshake (foreign or default roots) is
                    // the expected outcome of the negative tests; nothing
                    // to report per connection.
                    let Ok(tls) = acceptor.accept(stream).await else {
                        return;
                    };
                    match mode {
                        Mode::Http => serve_https(tls).await,
                        Mode::WebSocket => serve_wss(tls).await,
                    }
                });
            }
        });
        Self {
            port,
            connections,
            accept,
        }
    }

    /// `localhost` (not the literal IP) so the rcgen leaf's DNS SAN
    /// verifies like a real deployment hostname.
    fn url(&self) -> String {
        format!("https://localhost:{}", self.port)
    }
}

impl Drop for TlsServer {
    fn drop(&mut self) {
        self.accept.abort();
    }
}

async fn serve_https<S>(mut stream: S)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut head = Vec::new();
    let mut byte = [0_u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        match stream.read(&mut byte).await {
            Ok(0) | Err(_) => return,
            Ok(_) => head.push(byte[0]),
        }
        if head.len() > 64 * 1024 {
            return;
        }
    }
    let request_line = String::from_utf8_lossy(&head)
        .lines()
        .next()
        .unwrap_or_default()
        .to_owned();
    let target = request_line
        .split_whitespace()
        .nth(1)
        .unwrap_or("/")
        .to_owned();
    let (status, body) = match target.as_str() {
        "/api/v1/users/me/oidc-claims" => (
            "200 OK",
            json!({"sub": "alice", "email": "alice@example.com"}),
        ),
        "/api/v1/users/me/gitsshkey" => (
            "200 OK",
            json!({
                "user_id": "01890a5c-45d7-7e89-8f3a-bcf4c924f304",
                "public_key": PUBLIC_KEY,
                "created_at": "2026-01-01T00:00:00Z",
                "updated_at": "2026-01-02T00:00:00Z",
            }),
        ),
        _ => (
            "404 Not Found",
            json!({"message": "Resource not found", "detail": null, "validations": [], "code": "NOT_FOUND"}),
        ),
    };
    let body = body.to_string();
    let response = format!(
        "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(response.as_bytes()).await;
    let _ = stream.shutdown().await;
}

async fn serve_wss<S>(stream: S)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let Ok(mut socket) = tokio_tungstenite::accept_async(stream).await else {
        return;
    };
    if let Some(Ok(tokio_tungstenite::tungstenite::Message::Text(frame))) = socket.next().await {
        let id = serde_json::from_str::<Value>(frame.as_str())
            .ok()
            .and_then(|value| {
                value
                    .get("id")
                    .and_then(|id| id.as_str())
                    .map(str::to_owned)
            })
            .unwrap_or_else(|| "unknown".to_owned());
        let response = json!({"id": id, "ok": true, "parameters": [], "diagnostics": []});
        if let Ok(text) = serde_json::to_string(&response) {
            let _ = socket
                .send(tokio_tungstenite::tungstenite::Message::Text(text.into()))
                .await;
        }
    }
    let _ = socket.close(None).await;
}

struct PrivateCaDeployment {
    server: TlsServer,
    ca_pem: String,
}

impl PrivateCaDeployment {
    async fn start(mode: Mode, common_name: &str) -> Self {
        let (params, certificate, key) = mint_ca(common_name);
        let (leaf, leaf_key) = mint_localhost_leaf(&params, &key);
        Self {
            server: TlsServer::start(server_config(&leaf, &leaf_key), mode).await,
            ca_pem: certificate.pem(),
        }
    }

    fn connections(&self) -> usize {
        self.server.connections.load(Ordering::SeqCst)
    }
}

fn write_bundle(dir: &Path, name: &str, contents: &str) -> std::path::PathBuf {
    let file = dir.join(name);
    std::fs::write(&file, contents).unwrap();
    file
}

fn tls_env(url: &str, config_dir: &Path) -> Env {
    Env::default()
        .with("LIBREDEV_URL", url)
        .with("LIBREDEV_SESSION_TOKEN", TOKEN)
        .with("LIBREDEV_CONFIG_DIR", config_dir.to_str().unwrap())
}

// ---------------------------------------------------------------------------
// 4. Rewired commands trust a private CA over HTTPS / WSS (and only it)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn rewired_typed_commands_trust_a_private_ca_over_https() {
    let fixture = PrivateCaDeployment::start(Mode::Http, "gate118-test-ca").await;
    let dir = tempfile::tempdir().unwrap();
    let ca = write_bundle(dir.path(), "ca.pem", &fixture.ca_pem);
    let env = tls_env(&fixture.server.url(), dir.path());

    // `users oidc-claims`: the arm rewired from `Client::new` to
    // `client::typed_client` now completes the TLS handshake against
    // exactly the bundle.
    let (code, out, err) = run(
        &[
            "--client-tls-ca-file",
            ca.to_str().unwrap(),
            "users",
            "oidc-claims",
        ],
        &env,
    )
    .await;
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("alice"), "{out}");

    // `publickey`: the second rewired arm on the same one-CA deployment.
    let (code, out, err) = run(&["--client-tls-ca-file", ca.to_str().unwrap(), "publickey"], &env).await;
    assert_eq!(code, 0, "{err}");
    assert!(out.contains(PUBLIC_KEY), "{out}");

    assert!(fixture.connections() >= 2, "both dials completed the handshake");
    assert!(!err.contains(TOKEN) && !out.contains(TOKEN), "{err}");
}

#[tokio::test]
async fn default_roots_are_unchanged_when_no_bundle_is_configured() {
    let fixture = PrivateCaDeployment::start(Mode::Http, "gate118-default-ca").await;
    let dir = tempfile::tempdir().unwrap();
    let env = tls_env(&fixture.server.url(), dir.path());
    let (code, out, err) = run(&["users", "oidc-claims"], &env).await;
    assert_eq!(code, 1, "a private CA must not verify with default roots");
    assert!(!out.contains("alice"), "{out}");
    // The rewiring must not have quietly installed any trust: the dial
    // happened and the handshake failed.
    assert!(fixture.connections() >= 1);
    // …and the refusal is credential-safe.
    assert!(!err.contains(TOKEN), "{err}");
    assert!(!err.contains("PRIVATE KEY"), "{err}");
}

#[tokio::test]
async fn a_foreign_bundle_replaces_and_does_not_merge_the_default_roots() {
    // The server's issuing CA is NOT in the bundle: verification runs
    // against exactly the bundle (replacement semantics), so an unrelated
    // CA must fail the handshake — no silent default-root fallback.
    let fixture = PrivateCaDeployment::start(Mode::Http, "gate118-issuing-ca").await;
    let (_params, foreign_ca, _key) = mint_ca("gate118-foreign-ca");
    let dir = tempfile::tempdir().unwrap();
    let ca = write_bundle(dir.path(), "foreign.pem", &foreign_ca.pem());
    let env = tls_env(&fixture.server.url(), dir.path());
    let (code, out, err) = run(
        &["--client-tls-ca-file", ca.to_str().unwrap(), "users", "oidc-claims"],
        &env,
    )
    .await;
    assert_eq!(code, 1, "a foreign root must not verify the deployment");
    assert!(!out.contains("alice"), "{out}");
    assert!(fixture.connections() >= 1, "the dial happened and failed TLS");
    assert!(!err.contains(TOKEN), "{err}");
}

#[tokio::test]
async fn an_unusable_bundle_fails_locally_before_any_wire_traffic() {
    let fixture = PrivateCaDeployment::start(Mode::Http, "gate118-idle-ca").await;
    let dir = tempfile::tempdir().unwrap();
    // Not PEM at all — the "empty bundle trusts nothing" policy starts, at
    // the CLI layer, as "a bundle with no certificates never reaches the
    // network" (the SDK-side empty-store wire case is pinned in
    // `libredev-client/tests/client_tls.rs`).
    let garbage = write_bundle(dir.path(), "garbage.pem", "no certificates live here\n");
    // A missing path fails the same way, eagerly, for a typed command.
    for bundle in [
        garbage.to_str().unwrap(),
        dir.path().join("absent.pem").to_str().unwrap(),
    ] {
        let env = tls_env(&fixture.server.url(), dir.path());
        let (code, out, err) = run(
            &["--client-tls-ca-file", bundle, "users", "oidc-claims"],
            &env,
        )
        .await;
        assert_eq!(code, 1, "{bundle}: {err}");
        assert!(!out.contains("alice"), "{out}");
        assert!(!err.contains("no certificates live here"), "{err}");
        assert!(!err.contains(TOKEN), "{err}");
    }
    assert_eq!(
        fixture.connections(),
        0,
        "an eager local parse failure must never open a socket"
    );
}

#[tokio::test]
async fn typed_client_shares_the_single_resolved_policy_arc() {
    let (_params, certificate, _key) = mint_ca("gate118-identity-ca");
    let dir = tempfile::tempdir().unwrap();
    let ca = write_bundle(dir.path(), "ca.pem", &certificate.pem());
    let cli = Cli::try_parse_from([
        "libredev",
        "--client-tls-ca-file",
        ca.to_str().unwrap(),
        "--url",
        "https://deploy.example",
        "--token",
        TOKEN,
        "users",
        "oidc-claims",
    ])
    .expect("parses");
    let env = Env::default().with("LIBREDEV_CONFIG_DIR", dir.path().to_str().unwrap());
    let ctx = Context::resolve(&cli.global, &env).expect("resolves");
    let client = client::typed_client(&ctx).expect("typed client builds");
    let policy = client.tls_policy().expect("the flag installed a policy");
    assert!(
        Arc::ptr_eq(policy, ctx.client_tls.as_ref().expect("resolved policy")),
        "one reviewed Arc serves the SDK HTTP transport, the SDK WSS dial, \
         and both redirect probes"
    );
}

#[tokio::test]
async fn wss_round_trip_through_the_rewired_seam() {
    let fixture = PrivateCaDeployment::start(Mode::WebSocket, "gate118-wss-ca").await;
    let dir = tempfile::tempdir().unwrap();
    let ca = write_bundle(dir.path(), "ca.pem", &fixture.ca_pem);
    let cli = Cli::try_parse_from([
        "libredev",
        "--client-tls-ca-file",
        ca.to_str().unwrap(),
        "--url",
        &fixture.server.url(),
        "--token",
        TOKEN,
        "users",
        "oidc-claims",
    ])
    .expect("parses");
    let env = Env::default().with("LIBREDEV_CONFIG_DIR", dir.path().to_str().unwrap());
    let ctx = Context::resolve(&cli.global, &env).expect("resolves");
    let client = client::typed_client(&ctx).expect("typed client builds");
    // The SDK's own WebSocket dial must trust the same CA the CLI resolved
    // (this is the constructor every rewired command builds).
    let mut stream = client
        .evaluate_template_parameters_ws(
            libredev_client::types::Id::parse_str("018f6d7f-6a71-7e00-8a71-8f4d0e7b1a55")
                .expect("template id"),
            libredev_client::types::Id::parse_str("018f6d7f-6a72-7e00-8a71-8f4d0e7b1a56")
                .expect("version id"),
        )
        .await
        .expect("the WSS dial verifies against the resolved bundle");
    stream
        .send(&libredev_client::types::EvaluateParametersWsRequest {
            id: "gate118-corr".to_owned(),
            parameters: Vec::new(),
            previous: Vec::new(),
        })
        .await
        .expect("evaluation request accepted");
    let response = stream
        .next()
        .await
        .expect("one response frame")
        .expect("the frame decodes");
    assert_eq!(response.id.as_deref(), Some("gate118-corr"));
    assert_eq!(response.ok, Some(true));
    assert!(fixture.connections() >= 1);
}

#[tokio::test]
async fn plain_http_typed_traffic_is_unaffected_by_the_bundle() {
    // Replacement roots govern TLS verification only: plain-HTTP typed
    // commands keep working byte-identically while the flag is set.
    let (_params, certificate, _key) = mint_ca("gate118-http-ca");
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/users/me/oidc-claims"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"sub": "alice"})))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v1/users/me/gitsshkey"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "user_id": "01890a5c-45d7-7e89-8f3a-bcf4c924f304",
            "public_key": PUBLIC_KEY,
            "created_at": "2026-01-01T00:00:00Z",
            "updated_at": "2026-01-02T00:00:00Z",
        })))
        .mount(&server)
        .await;
    let dir = tempfile::tempdir().unwrap();
    let ca = write_bundle(dir.path(), "ca.pem", &certificate.pem());
    let env = remote_env(&server, dir.path());
    let (code, out, err) = run(
        &["--client-tls-ca-file", ca.to_str().unwrap(), "users", "oidc-claims"],
        &env,
    )
    .await;
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("alice"), "{out}");
    let (code, out, err) = run(
        &["--client-tls-ca-file", ca.to_str().unwrap(), "publickey"],
        &env,
    )
    .await;
    assert_eq!(code, 0, "{err}");
    assert!(out.contains(PUBLIC_KEY), "{out}");
    // The token value never leaks through either path.
    let all = format!("{out}{err}");
    assert!(!all.contains(TOKEN), "{all}");
}

// ---------------------------------------------------------------------------
// 5. Gate-115 stability: `version --install` stays credential-free
// ---------------------------------------------------------------------------

fn install_metadata(uri: &str) -> Value {
    json!({
        "origin": uri,
        "version": "2.27.1",
        "commit": "deadbeefcafe",
        "available": true,
        "artifacts": [{
            "platform": "linux-x86_64",
            "os": "linux",
            "arch": "amd64",
            "url": "/cli/2.27.1/deadbeefcafe/linux-x86_64/libredev",
            "sha256": "a".repeat(64),
        }],
    })
}

#[tokio::test]
async fn version_install_metadata_handling_survives_the_rewiring_credential_free() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/cli-install"))
        .respond_with(ResponseTemplate::new(200).set_body_json(install_metadata(&server.uri())))
        .expect(1)
        .mount(&server)
        .await;
    let dir = tempfile::tempdir().unwrap();
    // `--verbose` also proves the public metadata call participates in the
    // injected-stream capture (it rides `client::remote`).
    let (code, out, err) = run(
        &["--verbose", "version", "--install"],
        &remote_env(&server, dir.path()),
    )
    .await;
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("deployment-local CLI installation"), "{out}");
    assert!(
        err.contains("libredev: GET /api/v1/cli-install"),
        "the public metadata request is observable on the injected stream: {err}"
    );
    // The metadata route stays credential-free (gate 114/115 contract).
    let requests = server.received_requests().await.expect("recorded");
    assert_eq!(requests.len(), 1);
    assert!(
        requests
            .iter()
            .all(|request| request.headers.get("authorization").is_none()),
        "the public route must never receive the session token"
    );
    assert!(!out.contains(TOKEN) && !err.contains(TOKEN), "{err}");

    // Plain identity output is unchanged.
    let (code, out, _) = run(&["version"], &remote_env(&server, dir.path())).await;
    assert_eq!(code, 0);
    assert!(out.contains("libredev v"), "{out}");
}

#[tokio::test]
async fn unavailable_artifacts_still_refuse_without_exposing_urls() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/cli-install"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "origin": server.uri(),
            "version": "2.27.1",
            "commit": "deadbeefcafe",
            "available": false,
            "reason": "artifacts-unavailable",
            "artifacts": [],
        })))
        .mount(&server)
        .await;
    let dir = tempfile::tempdir().unwrap();
    let (code, out, err) = run(&["version", "--install"], &remote_env(&server, dir.path())).await;
    assert_eq!(code, 1, "{err}");
    assert!(err.contains("artifacts-unavailable"), "{err}");
    assert!(
        err.contains("no download URL or install command is shown"),
        "{err}"
    );
    assert!(out.is_empty(), "{out}");
}

#[tokio::test]
async fn installation_help_and_command_tree_are_stable() {
    let (code, out, _) = run(&["version", "--help"], &Env::default()).await;
    assert_eq!(code, 0);
    let flattened = out.split_whitespace().collect::<Vec<_>>().join(" ");
    for expected in ["--install", "/api/v1/cli-install", "SHA-256"] {
        assert!(flattened.contains(expected), "version help changed: {out}");
    }
    // Every rewired verb — visible or hidden — still parses through the
    // untouched command tree.
    for argv in [
        vec!["libredev", "publickey"],
        vec!["libredev", "users", "oidc-claims"],
        vec!["libredev", "prebuilds", "pause"],
        vec!["libredev", "external-workspaces", "agent-instructions", "ws"],
        vec!["libredev", "debug", "profile", "--list"],
        vec!["libredev", "ssh", "--stdio"],
    ] {
        Cli::try_parse_from(argv.clone()).unwrap_or_else(|error| {
            panic!("command tree entry {argv:?} regressed: {error}")
        });
    }
}
