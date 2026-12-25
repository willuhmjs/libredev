//! Gate 117: the typed client's custom-CA seam (`Client::with_tls`).
//!
//! These are wire tests against throwaway rustls servers (the rcgen shape
//! the notify/mesh/server TLS suites use), covering the contracts the
//! gate-112 handoff left open for typed-client commands:
//!
//! - a deployment served under a self-signed CA is trusted over HTTPS
//!   *and* over the parameter-evaluation WSS endpoint when the reviewed
//!   policy is installed, while the un-seamed constructors keep the
//!   compiled-in default roots and reject the same servers;
//! - an installed policy trusts *exactly* its own roots (nothing is
//!   silently added by the SDK, nothing is silently kept);
//! - one reviewed root policy serves both transports: WebSocket connectors
//!   share its `Arc` (proven with `Arc::ptr_eq`), while reqwest receives a
//!   cloned `ClientConfig` with the same reviewed contents;
//! - transport failures never echo credentials or key material.
//!
//! The PEM parse failures the CLI guards against are a caller-side
//! concern: this crate accepts only an already-parsed `ClientConfig`, so
//! a malformed bundle can never reach the network from here (the CLI's
//! `Context::resolve` parses eagerly and fails locally — covered by the
//! gate-112/gate-117 CLI suites).

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use futures_util::{SinkExt as _, StreamExt as _};
use libredev_client::types::{self, EvaluateParametersWsRequest, EvaluateParametersWsResponse};
use libredev_client::{CSRF_COOKIE_NAME, Client, Error, SESSION_COOKIE_NAME};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

/// Bearer token that must never surface in any error or debug rendering.
const BEARER: &str = "ldv_at_gate117-never-surface";

fn template_id() -> types::Id {
    types::Id::parse_str("018f6d7f-6a71-7e00-8a71-8f4d0e7b1a55").expect("template id")
}

fn version_id() -> types::Id {
    types::Id::parse_str("018f6d7f-6a72-7e00-8a71-8f4d0e7b1a56").expect("version id")
}

/// What one accepted TLS connection should answer with.
#[derive(Clone, Copy)]
enum Mode {
    /// Canned `404` spec 17 envelope: a decoded `Error::Api` proves the
    /// TLS handshake, request, and response path all completed.
    Http,
    /// WebSocket upgrade, then one echoed evaluation response.
    WebSocket,
}

struct TlsTestServer {
    port: u16,
    accept: tokio::task::JoinHandle<()>,
}

impl TlsTestServer {
    async fn start(config: rustls::ServerConfig, mode: Mode) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test listener binds");
        let port = listener.local_addr().expect("local addr").port();
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let accept = tokio::spawn(async move {
            loop {
                let Ok((stream, _peer)) = listener.accept().await else {
                    return;
                };
                let acceptor = Arc::clone(&acceptor);
                tokio::spawn(async move {
                    // A rejected handshake (default-roots clients) is the
                    // expected outcome of the negative tests; nothing to
                    // report per connection.
                    let Ok(tls) = acceptor.accept(stream).await else {
                        return;
                    };
                    match mode {
                        Mode::Http => serve_http(tls).await,
                        Mode::WebSocket => serve_websocket(tls).await,
                    }
                });
            }
        });
        Self { port, accept }
    }

    /// `localhost` (not the literal IP) so the rcgen leaf's DNS SAN
    /// verifies like a real deployment hostname.
    fn url(&self) -> String {
        format!("https://localhost:{}", self.port)
    }
}

impl Drop for TlsTestServer {
    fn drop(&mut self) {
        self.accept.abort();
    }
}

async fn serve_http<S>(mut stream: S)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    // Read the request head (a typed-client GET is one frame); respond
    // with the fixed 404 envelope and close.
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
    let body = r#"{"message":"Resource not found or you do not have access to this resource","detail":null,"validations":[],"code":"NOT_FOUND","request_id":"gate117"}"#;
    let response = format!(
        "HTTP/1.1 404 Not Found\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(response.as_bytes()).await;
    let _ = stream.shutdown().await;
}

async fn serve_websocket<S>(stream: S)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let Ok(mut socket) = tokio_tungstenite::accept_async(stream).await else {
        return;
    };
    if let Some(Ok(tokio_tungstenite::tungstenite::Message::Text(frame))) = socket.next().await {
        let id = serde_json::from_str::<serde_json::Value>(frame.as_str())
            .ok()
            .and_then(|value| {
                value
                    .get("id")
                    .and_then(|id| id.as_str())
                    .map(str::to_owned)
            })
            .unwrap_or_else(|| "unknown".to_owned());
        let response = EvaluateParametersWsResponse {
            id: Some(id),
            ok: Some(true),
            parameters: Vec::new(),
            diagnostics: Vec::new(),
            error: None,
        };
        if let Ok(text) = serde_json::to_string(&response) {
            let _ = socket
                .send(tokio_tungstenite::tungstenite::Message::Text(text.into()))
                .await;
        }
    }
    let _ = socket.close(None).await;
}

/// A throwaway self-signed CA in the rcgen shape the workspace TLS suites
/// use (mirrors the gate-112 CLI fixtures).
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
    let certificate_pem = certificate.pem();
    let certificates = rustls_pemfile::certs(&mut certificate_pem.as_bytes())
        .map(|certificate| certificate.expect("DER leaf"))
        .collect::<Vec<_>>();
    let key_pem = key.serialize_pem();
    let private_key = rustls_pemfile::private_key(&mut key_pem.as_bytes())
        .expect("key PEM parses")
        .expect("leaf key PEM carries a private key");
    rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certificates, private_key)
        .expect("server config")
}

/// The shape the CLI hands the SDK: a reviewed `ClientConfig` whose root
/// store holds exactly the given CA PEMs (replacement semantics — built
/// from an empty store, never from the defaults).
fn client_policy(ca_pems: &[String]) -> Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    for pem in ca_pems {
        for certificate in rustls_pemfile::certs(&mut pem.as_bytes()) {
            roots
                .add(certificate.expect("DER CA"))
                .expect("CA parses as a root");
        }
    }
    Arc::new(
        rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )
}

/// One self-signed-CA HTTPS server per fixture (fresh CA per test keeps
/// failures independent).
struct Fixture {
    server: TlsTestServer,
    ca_pem: String,
}

impl Fixture {
    async fn start(mode: Mode) -> Self {
        let (params, certificate, key) = mint_ca("gate117-test-ca");
        let (leaf, leaf_key) = mint_localhost_leaf(&params, &key);
        let server = TlsTestServer::start(server_config(&leaf, &leaf_key), mode).await;
        Self {
            server,
            ca_pem: certificate.pem(),
        }
    }

    async fn http() -> Self {
        Self::start(Mode::Http).await
    }

    async fn websocket() -> Self {
        Self::start(Mode::WebSocket).await
    }
}

#[test]
fn constructors_keep_their_pre_seam_source_compatibility() {
    // The seam is additive: every existing `Client::new`-style call site
    // in the CLI and tests keeps compiling unchanged, with default roots.
    let client = Client::new("https://deploy.example/", "ldv_at_token");
    assert_eq!(client.base_url(), "https://deploy.example");
    assert!(client.tls_policy().is_none());
    let _anonymous = Client::anonymous("https://deploy.example");
    let _jar = Client::cookie_jar("https://deploy.example");
    let _cookies = Client::with_cookies("https://deploy.example", "session", "csrf");
}

#[tokio::test]
async fn self_signed_ca_is_trusted_over_https_when_policy_is_installed() {
    let fixture = Fixture::http().await;
    let client = Client::with_tls(
        fixture.server.url(),
        BEARER,
        Some(client_policy(&[fixture.ca_pem.clone()])),
    );
    let error = client
        .build_info()
        .await
        .expect_err("the canned deployment answers 404");
    // Decoded API envelope proves the TLS handshake completed: the
    // private CA was verified against exactly the installed bundle.
    assert!(
        matches!(error, Error::Api { status: 404, .. }),
        "a trusted HTTPS dial must reach the API layer: {error}"
    );
}

#[tokio::test]
async fn default_roots_are_unchanged_when_no_custom_ca_is_configured() {
    let fixture = Fixture::http().await;
    let client = Client::new(fixture.server.url(), BEARER);
    assert!(
        client.tls_policy().is_none(),
        "the pre-seam constructor must not install a policy"
    );
    let error = client
        .build_info()
        .await
        .expect_err("compiled-in roots must not trust a private CA");
    assert!(
        matches!(error, Error::Transport(_)),
        "handshake rejection is a transport failure: {error}"
    );
}

#[tokio::test]
async fn custom_policy_trusts_exactly_the_provided_roots() {
    let fixture = Fixture::http().await;
    let (_params, foreign_ca, _key) = mint_ca("gate117-foreign-ca");

    // A bundle that does not contain the issuing CA is rejected: the SDK
    // adds no hidden roots to what the reviewed bundle carries.
    let unrelated = Client::with_tls(
        fixture.server.url(),
        BEARER,
        Some(client_policy(&[foreign_ca.pem()])),
    );
    let error = unrelated
        .build_info()
        .await
        .expect_err("an unrelated root must not verify the deployment");
    assert!(matches!(error, Error::Transport(_)), "{error}");

    // An empty bundle trusts nothing — proof the SDK never falls back to
    // the default store once a policy is installed (replacement, never
    // accidental additive semantics).
    let empty = Client::with_tls(
        fixture.server.url(),
        BEARER,
        Some(client_policy(&[])),
    );
    let error = empty
        .build_info()
        .await
        .expect_err("an empty bundle trusts nothing");
    assert!(matches!(error, Error::Transport(_)), "{error}");

    // The issuing CA among the bundle's roots verifies (multi-cert
    // bundles carry every private root the deployment needs, exactly as
    // the CLI's flag documents).
    let combined = Client::with_tls(
        fixture.server.url(),
        BEARER,
        Some(client_policy(&[foreign_ca.pem(), fixture.ca_pem.clone()])),
    );
    let error = combined
        .build_info()
        .await
        .expect_err("the canned deployment answers 404");
    assert!(
        matches!(error, Error::Api { status: 404, .. }),
        "the issuing CA inside the bundle must verify: {error}"
    );
}

#[tokio::test]
async fn self_signed_ca_is_trusted_over_wss_and_shares_the_http_policy() {
    let fixture = Fixture::websocket().await;
    let policy = client_policy(&[fixture.ca_pem.clone()]);
    let client = Client::with_tls(fixture.server.url(), BEARER, Some(Arc::clone(&policy)));
    // This proves retained-policy and WebSocket-connector identity only;
    // reqwest receives a cloned ClientConfig, not this Arc itself.
    assert!(
        Arc::ptr_eq(client.tls_policy().expect("policy installed"), &policy),
        "the client retains the exact reviewed policy Arc"
    );
    let mut stream = client
        .evaluate_template_parameters_ws(template_id(), version_id())
        .await
        .expect("the WSS dial verifies against the same custom CA bundle");
    stream
        .send(&EvaluateParametersWsRequest {
            id: "corr-1".to_owned(),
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
    assert_eq!(response.id.as_deref(), Some("corr-1"));
    assert_eq!(response.ok, Some(true));
    stream.close().await.expect("clean close");
}

#[tokio::test]
async fn default_and_foreign_policies_reject_the_private_ca_over_wss() {
    let fixture = Fixture::websocket().await;
    let plain = Client::new(fixture.server.url(), BEARER);
    let error = plain
        .evaluate_template_parameters_ws(template_id(), version_id())
        .await
        .expect_err("compiled-in roots must not trust the private CA over WSS");
    assert!(
        matches!(error, Error::WebSocket(_) | Error::Transport(_)),
        "a rejected TLS handshake is a transport-level failure: {error}"
    );

    let (_params, foreign_ca, _key) = mint_ca("gate117-foreign-wss-ca");
    let foreign = Client::with_tls(
        fixture.server.url(),
        BEARER,
        Some(client_policy(&[foreign_ca.pem()])),
    );
    let error = foreign
        .evaluate_template_parameters_ws(template_id(), version_id())
        .await
        .expect_err("an unrelated bundle root must not verify the WSS endpoint");
    assert!(
        matches!(error, Error::WebSocket(_) | Error::Transport(_)),
        "{error}"
    );
    // The rejection message names the handshake defect, never the
    // credential riding the upgrade.
    let text = format!("{error}");
    let debug = format!("{error:?}");
    assert!(!text.contains(BEARER) && !debug.contains(BEARER), "{text}");
}

#[tokio::test]
async fn one_reviewed_policy_serves_http_and_websocket_transports() {
    // Two servers under one CA, one reviewed policy: reqwest receives a
    // cloned ClientConfig with these roots and the WebSocket dial receives
    // an Arc clone. The ptr_eq assertion below compares retained policy
    // Arcs; it is not evidence of reqwest's internal allocation identity.
    let (params, certificate, key) = mint_ca("gate117-shared-ca");
    let (http_leaf, http_key) = mint_localhost_leaf(&params, &key);
    let (ws_leaf, ws_key) = mint_localhost_leaf(&params, &key);
    let http_server = TlsTestServer::start(server_config(&http_leaf, &http_key), Mode::Http).await;
    let ws_server = TlsTestServer::start(server_config(&ws_leaf, &ws_key), Mode::WebSocket).await;
    let policy = client_policy(&[certificate.pem()]);

    let http_client = Client::with_tls(http_server.url(), BEARER, Some(Arc::clone(&policy)));
    let error = http_client
        .build_info()
        .await
        .expect_err("the canned deployment answers 404");
    assert!(matches!(error, Error::Api { status: 404, .. }), "{error}");

    let ws_client = Client::with_tls(ws_server.url(), BEARER, Some(Arc::clone(&policy)));
    assert!(Arc::ptr_eq(
        http_client.tls_policy().expect("http policy"),
        ws_client.tls_policy().expect("websocket policy")
    ));
    let stream = ws_client
        .evaluate_template_parameters_ws(template_id(), version_id())
        .await
        .expect("WSS verifies with the shared policy");
    drop(stream);
}

#[tokio::test]
async fn transport_failures_never_echo_credentials_or_key_material() {
    let fixture = Fixture::http().await;
    let client = Client::new(fixture.server.url(), BEARER);
    let error = client
        .build_info()
        .await
        .expect_err("default roots reject the private CA");
    let display = error.to_string();
    let debug = format!("{error:?}");
    for text in [&display, &debug] {
        assert!(!text.contains(BEARER), "credential leaked: {text}");
        assert!(!text.contains("PRIVATE KEY"), "key material leaked: {text}");
    }
    let client_debug = format!("{client:?}");
    assert!(
        !client_debug.contains(BEARER),
        "Debug leaked the token: {client_debug}"
    );

    // A custom-policy client's Debug is credential-safe the same way.
    let seamed = Client::with_tls(
        fixture.server.url(),
        BEARER,
        Some(client_policy(&[fixture.ca_pem.clone()])),
    );
    let seamed_debug = format!("{seamed:?}");
    assert!(
        !seamed_debug.contains(BEARER),
        "Debug leaked the token: {seamed_debug}"
    );
}

// Gate 135: directed account-conversion redirect-probe coverage. The
// initiation POST and probe GET use separate reqwest clients and therefore
// separate TLS connections. Keeping those connections distinct lets the
// negative test fail the probe certificate after a trusted initiation,
// rather than merely failing the first request with a foreign root bundle.
const CONVERSION_PASSWORD: &str = "ldv_gate135_password_never_surface";
const CONVERSION_SESSION: &str = "ldv_gate135_session_never_surface";
const CONVERSION_CSRF: &str = "ldv_gate135_csrf_never_surface";
const CONVERSION_STATE: &str = "gate135-conversion-state";
const CONVERSION_USER: &str = "018f7d3e-6f1a-7b2c-9c3d-a1b2c3d4e5f7";

#[derive(Clone)]
struct RecordedRequest {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl RecordedRequest {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(candidate, _)| candidate.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

async fn read_http_request<S>(stream: &mut S) -> Option<RecordedRequest>
where
    S: tokio::io::AsyncRead + Unpin,
{
    let mut head = Vec::new();
    let mut byte = [0_u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        match stream.read(&mut byte).await {
            Ok(0) | Err(_) => return None,
            Ok(_) => head.push(byte[0]),
        }
        if head.len() > 64 * 1024 {
            return None;
        }
    }

    let head = std::str::from_utf8(&head).ok()?;
    let mut lines = head.split("\r\n");
    let mut request_line = lines.next()?.split_whitespace();
    let method = request_line.next()?.to_owned();
    let target = request_line.next()?.to_owned();
    let headers: Vec<(String, String)> = lines
        .filter_map(|line| line.split_once(':'))
        .map(|(name, value)| {
            (
                name.trim().to_ascii_lowercase(),
                value.trim().to_owned(),
            )
        })
        .collect();
    let content_length = headers
        .iter()
        .find(|(name, _)| name == "content-length")
        .and_then(|(_, value)| value.parse::<usize>().ok())
        .unwrap_or(0);
    if content_length > 64 * 1024 {
        return None;
    }
    let mut body = vec![0; content_length];
    let _ = stream.read_exact(&mut body).await.ok()?;
    Some(RecordedRequest {
        method,
        target,
        headers,
        body,
    })
}

async fn write_http_response<S>(stream: &mut S, response: &str)
where
    S: tokio::io::AsyncWrite + Unpin,
{
    let _ = stream.write_all(response.as_bytes()).await;
    let _ = stream.shutdown().await;
}

fn account_conversion_response(request: &RecordedRequest, redirect_url: &str) -> String {
    if request.method == "POST" && request.target == "/api/v1/users/me/github/convert" {
        let body = serde_json::json!({
            "state": CONVERSION_STATE,
            "expires_at": "2026-12-25T00:10:00Z",
            "login_url": format!("/api/v1/auth/github/login?convert={CONVERSION_STATE}"),
            "user_id": CONVERSION_USER,
            "admin_initiated": false,
        })
        .to_string();
        // cookie_jar_with_tls starts empty. Capturing these initiation
        // cookies makes the following probe a genuinely credentialed flow.
        let cookies = format!(
            "set-cookie: {SESSION_COOKIE_NAME}={CONVERSION_SESSION}; Path=/; Max-Age=600; Secure; HttpOnly; SameSite=Lax\r\n\
             set-cookie: {CSRF_COOKIE_NAME}={CONVERSION_CSRF}; Path=/; Max-Age=600; Secure; HttpOnly; SameSite=Lax\r\n"
        );
        format!(
            "HTTP/1.1 201 Created\r\ncontent-type: application/json\r\n{cookies}content-length: {}\r\nconnection: close\r\n\r\n{body}",
            body.len()
        )
    } else if request.method == "GET"
        && request
            .target
            .starts_with("/api/v1/auth/github/login?")
    {
        format!(
            "HTTP/1.1 302 Found\r\nlocation: {redirect_url}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
        )
    } else {
        "HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\nconnection: close\r\n\r\n".to_owned()
    }
}

/// A two-connection TLS fixture: connection one is the conversion
/// initiation, connection two is the redirect probe. Different server
/// configs can therefore be presented to those two dials.
struct AccountConversionServer {
    port: u16,
    accept: tokio::task::JoinHandle<()>,
    requests: Arc<Mutex<Vec<RecordedRequest>>>,
    connections: Arc<AtomicUsize>,
}

impl AccountConversionServer {
    async fn start(
        initiation_config: rustls::ServerConfig,
        probe_config: rustls::ServerConfig,
        redirect_url: String,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("account-conversion listener binds");
        let port = listener.local_addr().expect("local addr").port();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let connections = Arc::new(AtomicUsize::new(0));
        let task_requests = Arc::clone(&requests);
        let task_connections = Arc::clone(&connections);
        let accept = tokio::spawn(async move {
            let initiation_acceptor =
                Arc::new(TlsAcceptor::from(Arc::new(initiation_config)));
            let probe_acceptor = Arc::new(TlsAcceptor::from(Arc::new(probe_config)));
            let mut connection_index = 0_usize;
            loop {
                let Ok((stream, _peer)) = listener.accept().await else {
                    return;
                };
                task_connections.fetch_add(1, Ordering::SeqCst);
                let acceptor = if connection_index == 0 {
                    Arc::clone(&initiation_acceptor)
                } else {
                    Arc::clone(&probe_acceptor)
                };
                connection_index += 1;
                let requests = Arc::clone(&task_requests);
                let redirect_url = redirect_url.clone();
                tokio::spawn(async move {
                    // A foreign probe certificate is expected to fail here
                    // in the negative test, after the POST was recorded.
                    let Ok(mut tls) = acceptor.accept(stream).await else {
                        return;
                    };
                    let Some(request) = read_http_request(&mut tls).await else {
                        return;
                    };
                    let response = account_conversion_response(&request, &redirect_url);
                    requests
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .push(request);
                    write_http_response(&mut tls, &response).await;
                });
            }
        });
        Self {
            port,
            accept,
            requests,
            connections,
        }
    }

    fn url(&self) -> String {
        format!("https://localhost:{}", self.port)
    }

    fn requests(&self) -> Vec<RecordedRequest> {
        self.requests
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    fn connection_count(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }
}

impl Drop for AccountConversionServer {
    fn drop(&mut self) {
        self.accept.abort();
    }
}

/// Local-only redirect destination. Any accidentally followed redirect is
/// counted without making an external network request.
struct RedirectTarget {
    port: u16,
    accept: tokio::task::JoinHandle<()>,
    requests: Arc<AtomicUsize>,
}

impl RedirectTarget {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("redirect-target listener binds");
        let port = listener.local_addr().expect("local addr").port();
        let requests = Arc::new(AtomicUsize::new(0));
        let task_requests = Arc::clone(&requests);
        let accept = tokio::spawn(async move {
            loop {
                let Ok((stream, _peer)) = listener.accept().await else {
                    return;
                };
                let requests = Arc::clone(&task_requests);
                tokio::spawn(async move {
                    let mut stream = stream;
                    if read_http_request(&mut stream).await.is_none() {
                        return;
                    }
                    requests.fetch_add(1, Ordering::SeqCst);
                    let body = "redirect target reached";
                    let response = format!(
                        "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    write_http_response(&mut stream, &response).await;
                });
            }
        });
        Self {
            port,
            accept,
            requests,
        }
    }

    fn url(&self) -> String {
        format!(
            "http://127.0.0.1:{}/provider-authorization?state={CONVERSION_STATE}",
            self.port
        )
    }

    fn request_count(&self) -> usize {
        self.requests.load(Ordering::SeqCst)
    }
}

impl Drop for RedirectTarget {
    fn drop(&mut self) {
        self.accept.abort();
    }
}

fn assert_account_secrets_absent(text: &str) {
    for (label, secret) in [
        ("password", CONVERSION_PASSWORD),
        ("session cookie", CONVERSION_SESSION),
        ("CSRF cookie", CONVERSION_CSRF),
    ] {
        assert!(!text.contains(secret), "{label} leaked into diagnostics");
    }
    assert!(
        !text.contains("PRIVATE KEY"),
        "key material leaked into diagnostics"
    );
}

#[tokio::test]
async fn account_conversion_probe_honors_custom_roots_and_does_not_follow_redirects() {
    let (params, certificate, key) = mint_ca("gate135-account-ca");
    let (initiation_leaf, initiation_key) = mint_localhost_leaf(&params, &key);
    let (probe_leaf, probe_key) = mint_localhost_leaf(&params, &key);
    let redirect = RedirectTarget::start().await;
    let server = AccountConversionServer::start(
        server_config(&initiation_leaf, &initiation_key),
        server_config(&probe_leaf, &probe_key),
        redirect.url(),
    )
    .await;
    let client = Client::cookie_jar_with_tls(
        server.url(),
        Some(client_policy(&[certificate.pem()])),
    );

    let handoff = client
        .begin_github_conversion_for("me", Some(CONVERSION_PASSWORD), None)
        .await
        .expect("both initiation and redirect probe trust the private CA");
    assert_eq!(handoff.state, CONVERSION_STATE);
    assert_eq!(handoff.user_id, CONVERSION_USER);
    assert_eq!(handoff.authorization_url, redirect.url());

    // Two accepted connections and two recorded requests prove the probe was
    // a real second TLS dial, not a reused initiation response or a mock.
    assert_eq!(server.connection_count(), 2);
    let requests = server.requests();
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[0].method, "POST");
    assert_eq!(requests[0].target, "/api/v1/users/me/github/convert");
    assert!(
        String::from_utf8_lossy(&requests[0].body).contains(CONVERSION_PASSWORD),
        "the fixture must exercise the credentialed initiation"
    );
    assert_eq!(requests[1].method, "GET");
    assert!(
        requests[1]
            .target
            .starts_with("/api/v1/auth/github/login?")
    );
    let cookies = requests[1]
        .header("cookie")
        .expect("the probe carries the initiation session cookies");
    let session_cookie = format!("{SESSION_COOKIE_NAME}={CONVERSION_SESSION}");
    let csrf_cookie = format!("{CSRF_COOKIE_NAME}={CONVERSION_CSRF}");
    assert!(cookies.contains(session_cookie.as_str()));
    assert!(cookies.contains(csrf_cookie.as_str()));
    assert_eq!(requests[1].header("authorization"), None);

    // The returned Location is a handoff for the browser, not a reqwest
    // redirect. The local destination must remain untouched.
    assert_eq!(redirect.request_count(), 0);
    for text in [format!("{client:?}"), format!("{handoff:?}")] {
        assert_account_secrets_absent(&text);
    }
}

#[tokio::test]
async fn account_conversion_probe_rejects_a_foreign_ca_without_leaking_credentials() {
    let (params, certificate, key) = mint_ca("gate135-initiation-ca");
    let (initiation_leaf, initiation_key) = mint_localhost_leaf(&params, &key);
    let (foreign_params, _foreign_certificate, foreign_key) =
        mint_ca("gate135-foreign-probe-ca");
    let (foreign_probe_leaf, foreign_probe_key) =
        mint_localhost_leaf(&foreign_params, &foreign_key);
    let redirect = RedirectTarget::start().await;
    let server = AccountConversionServer::start(
        server_config(&initiation_leaf, &initiation_key),
        server_config(&foreign_probe_leaf, &foreign_probe_key),
        redirect.url(),
    )
    .await;
    // Only the initiation CA is installed. The second connection presents a
    // leaf from the foreign CA, so rejection is directed at the probe.
    let client = Client::cookie_jar_with_tls(
        server.url(),
        Some(client_policy(&[certificate.pem()])),
    );

    let error = client
        .begin_github_conversion_for("me", Some(CONVERSION_PASSWORD), None)
        .await
        .expect_err("the probe must reject a certificate outside its roots");
    assert!(
        matches!(&error, Error::Transport(_)),
        "the foreign probe certificate must fail at the TLS transport"
    );
    assert_eq!(
        server.connection_count(),
        2,
        "the trusted initiation and rejected probe must both be attempted"
    );
    let requests = server.requests();
    assert_eq!(
        requests.len(),
        1,
        "only initiation completes; the rejected probe sends no HTTP request"
    );
    assert_eq!(requests[0].method, "POST");
    assert_eq!(requests[0].target, "/api/v1/users/me/github/convert");
    assert_eq!(redirect.request_count(), 0);

    for text in [
        error.to_string(),
        format!("{error:?}"),
        format!("{client:?}"),
    ] {
        assert_account_secrets_absent(&text);
    }
}
