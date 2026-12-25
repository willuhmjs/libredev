//! Gate 117: the typed-client custom-CA seam as a user-visible contract.
//!
//! Gate 112 resolved `--client-tls-ca-file` into `Context::client_tls` and
//! applied it to the raw `ControlPlane`/`HttpClient` transport and the
//! three WebSocket dial sites; typed-client commands still used default
//! roots. This suite pins the seam that closes that gap:
//!
//! - `libredev_cli::client::typed_client` installs the ONE resolved policy
//!   into `libredev_client::Client` by `Arc` identity (flag > env > legacy
//!   `CODER_*` alias resolution stays in `Context::resolve`, and unset
//!   means unchanged default roots);
//! - typed-client commands fail locally with credential-safe messages on
//!   unreadable or malformed bundles, with zero wire traffic;
//! - a valid bundle never breaks plain-HTTP typed traffic (replacement
//!   roots govern only TLS verification);
//! - precedence: flag > `LIBREDEV_CLIENT_TLS_CA_FILE` > deprecated
//!   `CODER_CLIENT_TLS_CA_FILE`, with the deprecation notice surfaced.
//!
//! Wire-level TLS behavior of the policy is covered by the `libredev-client`
//! gate-117 suite (`tests/client_tls.rs`, real rustls servers); wiremock
//! here is plain HTTP, so these tests prove policy plumbing and local
//! failure semantics, mirroring the gate-112 harness.

use std::io::Cursor;
use std::path::Path;
use std::sync::Arc;

use clap::Parser as _;
use libredev_cli::cli::Cli;
use libredev_cli::client::typed_client;
use libredev_cli::{Context, Env};
use serde_json::json;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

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
        .with("LIBREDEV_SESSION_TOKEN", "test-token")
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

/// A throwaway self-signed CA PEM (the rcgen shape the notify/mesh TLS
/// suites use) for `--client-tls-ca-file` fixtures.
fn test_ca_pem() -> String {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).expect("P-384 key");
    let mut params =
        rcgen::CertificateParams::new(vec!["gate117-test-ca".to_owned()]).expect("CA params");
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "gate117-test-ca");
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params
        .self_signed(&key)
        .expect("self-signed CA")
        .pem()
}

fn write_bundle(dir: &Path, name: &str, contents: &str) -> std::path::PathBuf {
    let file = dir.join(name);
    std::fs::write(&file, contents).unwrap();
    file
}

async fn mount_oidc_claims(server: &MockServer) {
    Mock::given(method("GET"))
        .and(path("/api/v1/users/me/oidc-claims"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"sub": "alice"})))
        .mount(server)
        .await;
}

#[test]
fn typed_client_threads_the_resolved_policy_by_identity() {
    let dir = tempfile::tempdir().unwrap();
    let ca = write_bundle(dir.path(), "ca.pem", &test_ca_pem());
    let cli = Cli::try_parse_from(["libredev", "users", "oidc-claims"]).expect("parses");
    let env = Env::default()
        .with("LIBREDEV_URL", "https://deploy.example")
        .with("LIBREDEV_SESSION_TOKEN", "test-token")
        .with("LIBREDEV_CONFIG_DIR", dir.path().to_str().unwrap());

    // Unset: the typed client keeps the compiled-in default roots —
    // exactly the gate-112 behavior this seam replaces when configured.
    let ctx = Context::resolve(&cli.global, &env).expect("resolves");
    let client = typed_client(&ctx).expect("typed client builds");
    assert!(
        client.tls_policy().is_none(),
        "no flag must mean unchanged public roots"
    );

    // Environment layer: the reviewed policy is installed by identity —
    // the very `Arc` `Context::resolve` parsed, never re-parsed.
    let env = env.with("LIBREDEV_CLIENT_TLS_CA_FILE", ca.to_str().unwrap());
    let ctx = Context::resolve(&cli.global, &env).expect("resolves");
    let client = typed_client(&ctx).expect("typed client builds");
    let policy = client.tls_policy().expect("custom policy installed");
    assert!(
        Arc::ptr_eq(policy, ctx.client_tls.as_ref().expect("resolved policy")),
        "typed client must share the one reviewed policy, not a second config"
    );

    // Flag layer resolves ahead of the environment and installs the same
    // way (the flag points at the same bundle; resolution order is
    // `Context::resolve`'s contract, identity is the seam's).
    let cli = Cli::try_parse_from(["libredev", "--client-tls-ca-file", ca.to_str().unwrap(), "users", "oidc-claims"])
        .expect("parses");
    let env = Env::default()
        .with("LIBREDEV_URL", "https://deploy.example")
        .with("LIBREDEV_SESSION_TOKEN", "test-token")
        .with("LIBREDEV_CONFIG_DIR", dir.path().to_str().unwrap());
    let ctx = Context::resolve(&cli.global, &env).expect("resolves");
    let client = typed_client(&ctx).expect("typed client builds");
    assert!(Arc::ptr_eq(
        client.tls_policy().expect("flag policy installed"),
        ctx.client_tls.as_ref().expect("resolved policy")
    ));
}

#[tokio::test]
async fn typed_client_commands_fail_locally_on_unusable_ca_bundles() {
    let server = MockServer::start().await;
    mount_oidc_claims(&server).await;
    let dir = tempfile::tempdir().unwrap();
    let broken = write_bundle(
        dir.path(),
        "broken.pem",
        "-----BEGIN CERTIFICATE-----\nnot-base64!!\n-----END CERTIFICATE-----\n",
    );
    let env = remote_env(&server, dir.path());

    // Unreadable path: credential-safe local failure, zero wire traffic.
    let missing = dir.path().join("nope.pem");
    let (code, out, err) = run(
        &["--client-tls-ca-file", missing.to_str().unwrap(), "users", "oidc-claims"],
        &env,
    )
    .await;
    assert_eq!(code, 1, "stdout: {out}");
    assert!(out.is_empty(), "stdout: {out}");
    assert!(err.contains("cannot read"), "{err}");

    // Malformed PEM bundle: rejected before dispatch, contents never echoed.
    let (code, _, err) = run(
        &["--client-tls-ca-file", broken.to_str().unwrap(), "users", "oidc-claims"],
        &env,
    )
    .await;
    assert_eq!(code, 1);
    assert!(err.contains("malformed PEM"), "{err}");
    assert!(!err.contains("not-base64"), "bundle contents leaked: {err}");
    assert!(
        received(&server).await.is_empty(),
        "an unparseable bundle must fail before any request leaves the process"
    );
}

#[tokio::test]
async fn valid_bundle_keeps_plain_http_typed_traffic_working() {
    // Replacement roots govern TLS verification only: with a valid custom
    // bundle installed, a plain-HTTP deployment keeps working exactly as
    // before (the policy is installed but never consulted on `http://`).
    let server = MockServer::start().await;
    mount_oidc_claims(&server).await;
    let dir = tempfile::tempdir().unwrap();
    let ca = write_bundle(dir.path(), "ca.pem", &test_ca_pem());
    let env = remote_env(&server, dir.path());
    let (code, out, err) = run(
        &["--client-tls-ca-file", ca.to_str().unwrap(), "users", "oidc-claims"],
        &env,
    )
    .await;
    assert_eq!(code, 0, "stderr: {err}");
    assert!(out.contains("sub"), "claims table missing: {out}");
    assert_eq!(received(&server).await.len(), 1);
}

#[tokio::test]
async fn flag_beats_environment_and_legacy_alias_for_the_ca_bundle() {
    let server = MockServer::start().await;
    mount_oidc_claims(&server).await;
    let dir = tempfile::tempdir().unwrap();
    let ca = write_bundle(dir.path(), "ca.pem", &test_ca_pem());
    let broken = write_bundle(
        dir.path(),
        "broken.pem",
        "-----BEGIN CERTIFICATE-----\nnot-base64!!\n-----END CERTIFICATE-----\n",
    );

    // Flag beats the environment layer: a garbage env bundle is overridden
    // by a valid flag.
    let env =
        remote_env(&server, dir.path()).with("LIBREDEV_CLIENT_TLS_CA_FILE", broken.to_str().unwrap());
    let (code, out, err) = run(
        &["--client-tls-ca-file", ca.to_str().unwrap(), "users", "oidc-claims"],
        &env,
    )
    .await;
    assert_eq!(code, 0, "stderr: {err}");
    assert!(out.contains("sub"), "stdout: {out}");

    // Canonical env beats the legacy alias: a valid `LIBREDEV_*` value
    // overrides a garbage `CODER_*` one, with no deprecation notice (the
    // alias is not what took effect).
    let env = remote_env(&server, dir.path())
        .with("LIBREDEV_CLIENT_TLS_CA_FILE", ca.to_str().unwrap())
        .with("CODER_CLIENT_TLS_CA_FILE", broken.to_str().unwrap());
    let (code, out, err) = run(["users", "oidc-claims"], &env).await;
    assert_eq!(code, 0, "stderr: {err}");
    assert!(out.contains("sub"), "stdout: {out}");
    assert!(
        !err.contains("CODER_CLIENT_TLS_CA_FILE is deprecated"),
        "an overridden alias must not announce itself: {err}"
    );

    // The legacy alias alone still resolves (and says so), while a garbage
    // alias bundle fails exactly like its canonical counterpart.
    let env = remote_env(&server, dir.path()).with("CODER_CLIENT_TLS_CA_FILE", ca.to_str().unwrap());
    let (code, out, err) = run(["users", "oidc-claims"], &env).await;
    assert_eq!(code, 0, "stderr: {err}");
    assert!(out.contains("sub"), "stdout: {out}");
    assert!(
        err.contains("CODER_CLIENT_TLS_CA_FILE is deprecated"),
        "the honored alias must announce its deprecation: {err}"
    );

    let before = received(&server).await.len();
    let env =
        remote_env(&server, dir.path()).with("CODER_CLIENT_TLS_CA_FILE", broken.to_str().unwrap());
    let (code, _, err) = run(["users", "oidc-claims"], &env).await;
    assert_eq!(code, 1);
    assert!(err.contains("malformed PEM"), "{err}");
    assert!(!err.contains("not-base64"), "bundle contents leaked: {err}");
    assert_eq!(
        received(&server).await.len(),
        before,
        "a failed alias resolution must not reach the deployment"
    );
}

#[tokio::test]
async fn failures_never_echo_credentials() {
    let server = MockServer::start().await;
    mount_oidc_claims(&server).await;
    let dir = tempfile::tempdir().unwrap();
    let broken = write_bundle(
        dir.path(),
        "broken.pem",
        "-----BEGIN CERTIFICATE-----\nnot-base64!!\n-----END CERTIFICATE-----\n",
    );
    // The stored/explicit token and any credential-bearing URL fragment
    // must stay out of the CA-failure rendering.
    let env = remote_env(&server, dir.path()).with("LIBREDEV_SESSION_TOKEN", "ldv_at_supersecret");
    let (code, out, err) = run(
        &["--client-tls-ca-file", broken.to_str().unwrap(), "users", "oidc-claims"],
        &env,
    )
    .await;
    assert_eq!(code, 1, "stdout: {out}");
    assert!(!out.contains("ldv_at_supersecret"), "stdout: {out}");
    assert!(!err.contains("ldv_at_supersecret"), "stderr leaked the token");
    assert!(!err.contains("not-base64"), "bundle contents leaked: {err}");
    assert_eq!(
        server
            .received_requests()
            .await
            .expect("request recording")
            .len(),
        0,
        "local CA failures must produce zero wire traffic"
    );
}
