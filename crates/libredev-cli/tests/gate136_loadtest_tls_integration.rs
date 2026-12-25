//! Gate 136: loadtest custom-CA policy reaches typed and raw REST transports.
//!
//! WRITE ONLY: these tests were authored but not compiled or executed. They
//! use throwaway localhost rustls servers when a later lane authorizes test
//! execution; no test was run and no external/live system was contacted here.

use std::io::Cursor;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use libredev_cli::Env;
use libredev_client::Client;
use libredev_loadtest::config::{ChaosConfig, TargetConfig};
use libredev_loadtest::driver::{
    DriverError, LoadDriver as _, RestDriver, StreamKind,
};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

const TOKEN: &str = "gate136-loadtest-token-never-print";
const API_ERROR: &str = r#"{"message":"blocked by fixture","detail":null,"validations":[],"code":"NOT_FOUND","request_id":"gate136"}"#;

async fn run(argv: &[impl AsRef<str>], env: &Env) -> (i32, String, String) {
    let mut full = vec!["libredev".to_owned()];
    full.extend(argv.iter().map(|argument| argument.as_ref().to_owned()));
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

fn client_policy(ca_der: &[u8]) -> Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(rustls::pki_types::CertificateDer::from(ca_der.to_vec()))
        .expect("CA DER parses as a root");
    Arc::new(
        rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )
}

struct TlsFixture {
    url: String,
    ca_pem: String,
    ca_der: Vec<u8>,
    http_requests: Arc<AtomicUsize>,
    accept: tokio::task::JoinHandle<()>,
}

impl TlsFixture {
    async fn start() -> Self {
        let (ca_params, ca_certificate, ca_key) = mint_ca("gate136-test-ca");
        let (leaf, leaf_key) = mint_localhost_leaf(&ca_params, &ca_key);
        let config = server_config(&leaf, &leaf_key);
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test listener binds");
        let port = listener.local_addr().expect("local addr").port();
        let acceptor = Arc::new(TlsAcceptor::from(Arc::new(config)));
        let http_requests = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&http_requests);
        let accept = tokio::spawn(async move {
            let mut connections = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    accepted = listener.accept() => {
                        let Ok((stream, _peer)) = accepted else { break };
                        let acceptor = Arc::clone(&acceptor);
                        let counted = Arc::clone(&counted);
                        connections.spawn(async move {
                            // Foreign/default roots fail during this handshake;
                            // no HTTP request is counted on that path.
                            let Ok(mut tls) = acceptor.accept(stream).await else { return };
                            let mut head = Vec::new();
                            let mut byte = [0_u8; 1];
                            while !head.ends_with(b"\r\n\r\n") {
                                match tls.read(&mut byte).await {
                                    Ok(0) | Err(_) => return,
                                    Ok(_) => head.push(byte[0]),
                                }
                                if head.len() > 64 * 1024 {
                                    return;
                                }
                            }
                            counted.fetch_add(1, Ordering::SeqCst);
                            let request_line = String::from_utf8_lossy(&head);
                            let target = request_line
                                .lines()
                                .next()
                                .and_then(|line| line.split_whitespace().nth(1))
                                .unwrap_or("/");
                            let (status, content_type, body) = match target {
                                "/api/v1/health" => {
                                    ("503 Service Unavailable", "application/json", API_ERROR)
                                }
                                "/api/v1/builds/build/logs" => {
                                    ("503 Service Unavailable", "text/plain", "blocked")
                                }
                                _ => ("404 Not Found", "application/json", API_ERROR),
                            };
                            let response = format!(
                                "HTTP/1.1 {status}\r\ncontent-type: {content_type}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                                body.len()
                            );
                            let _ = tls.write_all(response.as_bytes()).await;
                            let _ = tls.shutdown().await;
                        });
                    }
                    joined = connections.join_next(), if !connections.is_empty() => {
                        let _ = joined;
                    }
                }
            }
            connections.abort_all();
        });
        Self {
            url: format!("https://localhost:{port}"),
            ca_pem: ca_certificate.pem(),
            ca_der: ca_certificate.der().to_vec(),
            http_requests,
            accept,
        }
    }

    fn requests(&self) -> usize {
        self.http_requests.load(Ordering::SeqCst)
    }
}

impl Drop for TlsFixture {
    fn drop(&mut self) {
        self.accept.abort();
    }
}

fn constructor_driver(fixture: &TlsFixture, policy: Arc<rustls::ClientConfig>) -> RestDriver {
    let client = Client::with_tls(fixture.url.as_str(), TOKEN, Some(Arc::clone(&policy)));
    assert!(
        Arc::ptr_eq(client.tls_policy().expect("retained policy"), &policy),
        "the typed client must retain the reviewed policy Arc"
    );
    RestDriver::with_client(
        client,
        Some(TOKEN),
        TargetConfig::default(),
        ChaosConfig::default(),
    )
}

fn cli_env(dir: &std::path::Path) -> Env {
    Env::default()
        .with(
            "LIBREDEV_CONFIG_DIR",
            dir.to_str().expect("UTF-8 config dir"),
        )
        .with("LIBREDEV_TOKEN", TOKEN)
}

#[tokio::test]
async fn custom_ca_is_accepted_by_loadtest_constructor_and_cli_for_typed_and_raw_http() {
    let fixture = TlsFixture::start().await;
    let driver = constructor_driver(&fixture, client_policy(&fixture.ca_der));

    // A decoded 503 proves the typed client's TLS handshake and HTTP exchange
    // completed; a transport error would mean the private CA was not honored.
    let typed = driver.ensure_target().await.expect_err("fixture answers 503");
    assert!(
        typed.to_string().contains("api error (503)"),
        "typed TLS did not reach the API layer: {typed}"
    );
    // The independent raw reqwest/SSE path must reach the same HTTP layer.
    let raw = driver
        .open_stream(StreamKind::BuildLogs, "build", None)
        .await
        .expect_err("fixture answers 503");
    assert!(
        matches!(&raw, DriverError::Api(reason) if reason.contains("HTTP 503")),
        "raw reqwest TLS did not reach the API layer: {raw}"
    );
    assert_eq!(fixture.requests(), 2, "typed health plus raw SSE head");

    // Exercise the actual global flag -> Context -> dispatch factory mapping,
    // not only the public constructor. The health refusal stops before any
    // workload resource can be created.
    fixture.http_requests.store(0, Ordering::SeqCst);
    let dir = tempfile::tempdir().expect("config dir");
    let ca_file = dir.path().join("custom-ca.pem");
    std::fs::write(&ca_file, &fixture.ca_pem).expect("CA bundle");
    let output = dir.path().join("custom-ca.json");
    let argv = vec![
        "--client-tls-ca-file".to_owned(),
        ca_file.to_str().expect("UTF-8 CA path").to_owned(),
        "loadtest".to_owned(),
        "stream_fanout".to_owned(),
        "--url".to_owned(),
        fixture.url.clone(),
        "--output".to_owned(),
        output.to_str().expect("UTF-8 output").to_owned(),
    ];
    let (code, out, err) = run(&argv, &cli_env(dir.path())).await;
    assert_eq!(code, 2, "stdout: {out}; stderr: {err}");
    assert!(out.contains("BLOCKED"), "stdout: {out}");
    assert_eq!(fixture.requests(), 1, "only the health request is allowed");
    let report: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(output).expect("result JSON"),
    )
    .expect("valid result JSON");
    assert_eq!(report["environment"]["base_url"], fixture.url);
    assert_eq!(report["aggregate"]["exit_code"], 2);
}

#[tokio::test]
async fn foreign_ca_is_refused_by_loadtest_constructor_and_cli_without_secret_leaks() {
    let fixture = TlsFixture::start().await;
    let (_foreign_params, foreign_certificate, _foreign_key) = mint_ca("gate136-foreign-ca");
    let foreign_der = foreign_certificate.der().to_vec();
    let foreign_policy = client_policy(&foreign_der);
    let driver = constructor_driver(&fixture, foreign_policy);

    let typed = driver.ensure_target().await.expect_err("foreign CA must fail");
    assert!(
        matches!(&typed, DriverError::Transport(reason) if reason.contains("transport error")),
        "foreign typed dial unexpectedly reached HTTP: {typed}"
    );
    let raw = driver
        .open_stream(StreamKind::BuildLogs, "build", None)
        .await
        .expect_err("foreign CA must fail");
    assert!(
        matches!(&raw, DriverError::Transport(_)),
        "foreign raw dial unexpectedly reached HTTP: {raw}"
    );
    assert_eq!(fixture.requests(), 0, "TLS refusal happens before HTTP");
    for error in [typed.to_string(), raw.to_string()] {
        assert!(!error.contains(TOKEN), "error leaked token: {error}");
        assert!(!error.contains("PRIVATE KEY"), "error leaked key material: {error}");
    }

    let dir = tempfile::tempdir().expect("config dir");
    let ca_file = dir.path().join("foreign-ca.pem");
    std::fs::write(&ca_file, foreign_certificate.pem()).expect("foreign CA bundle");
    let output = dir.path().join("foreign-ca.json");
    let argv = vec![
        "--client-tls-ca-file".to_owned(),
        ca_file.to_str().expect("UTF-8 CA path").to_owned(),
        "loadtest".to_owned(),
        "stream_fanout".to_owned(),
        "--url".to_owned(),
        fixture.url.clone(),
        "--output".to_owned(),
        output.to_str().expect("UTF-8 output").to_owned(),
    ];
    let (code, out, err) = run(&argv, &cli_env(dir.path())).await;
    assert_eq!(code, 2, "target refusal is a blocked report: {out}; {err}");
    assert_eq!(fixture.requests(), 0, "CLI TLS refusal happens before HTTP");
    let raw_report = std::fs::read_to_string(output).expect("result JSON");
    for secret in [TOKEN, "PRIVATE KEY"] {
        assert!(!out.contains(secret), "stdout leaked {secret}: {out}");
        assert!(!err.contains(secret), "stderr leaked {secret}: {err}");
        assert!(!raw_report.contains(secret), "JSON leaked {secret}: {raw_report}");
    }
    assert!(
        raw_report.contains("target unreachable"),
        "refusal must remain visible in the blocked report: {raw_report}"
    );
}
