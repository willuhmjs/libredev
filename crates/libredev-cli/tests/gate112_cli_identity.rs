//! Gate 112: CLI identity commands and the global flag surface.
//!
//! Covers the three findings as user-visible contracts:
//!
//! - `publickey` / `pubkey`: public-only output of the Git SSH key, and a
//!   `--reset` rotation gated on an exact confirmation phrase. Wrong
//!   phrase, prompt cancellation, and non-terminal-without-`--confirm` all
//!   produce zero `PUT` traffic; a hostile server body carrying a private
//!   half must never surface in output.
//! - `users oidc-claims`: the SELF-service read (`GET /users/me/
//!   oidc-claims`) with table and JSON rendering, verbatim server
//!   redaction, honest non-OIDC errors, and credential isolation for a
//!   stored token pointed at another URL.
//! - Global flags: `--force-tty` (input policy), `--verbose` (stderr
//!   diagnostics that name credential *sources*, never values), and
//!   `--client-tls-ca-file` (custom rustls trust bundle validated locally
//!   before any request), including flag > env precedence for their
//!   environment layers, while `--no-version-warning`,
//!   `--disable-direct-connections`, and `--use-keyring` stay loud
//!   refusals.
//!
//! TLS-handshake behavior of the custom bundle is covered by the unit
//! suites in `src/client.rs` (bundle parsing, HTTP/WS connector parity,
//! error shapes); wiremock here is plain HTTP, so the integration tests
//! prove policy plumbing (client construction succeeds, local failures
//! carry zero traffic).

use std::io::Cursor;
use std::path::Path;

use clap::Parser as _;
use libredev_cli::Env;
use libredev_cli::cli::{Cli, Command};
use serde_json::{Value, json};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const USER_ID: &str = "01890a5c-45d7-7e89-8f3a-bcf4c924f304";
const PUBLIC_KEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPublicOnlyMaterial libred***";
const NEW_PUBLIC_KEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINewlyRotatedKey libredev";
/// Marker a hostile/buggy server might smuggle into the response body.
/// Nothing on this command's surfaces may ever echo it.
const FORBIDDEN_MARKER: &str = "PRIVATE-NEVER-PRINT";

async fn run(argv: &[&str], env: &Env) -> (i32, String, String) {
    run_with_stdin(argv, env, "", false)
}

async fn run_with_stdin(
    argv: &[&str],
    env: &Env,
    stdin: &str,
    stdin_is_terminal: bool,
) -> (i32, String, String) {
    let mut full = vec!["libredev".to_string()];
    full.extend(argv.iter().map(|argument| (*argument).to_string()));
    let mut input = Cursor::new(stdin.as_bytes().to_vec());
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = libredev_cli::execute_with_input(
        full,
        env,
        &mut input,
        stdin_is_terminal,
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

/// A throwaway self-signed CA PEM (the rcgen shape the notify/mesh TLS
/// suites use) for `--client-tls-ca-file` fixtures.
fn test_ca_pem() -> String {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).expect("P-384 key");
    let mut params =
        rcgen::CertificateParams::new(vec!["gate112-test-ca".to_owned()]).expect("CA params");
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "gate112-test-ca");
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params
        .self_signed(&key)
        .expect("self-signed CA")
        .pem()
}

fn git_ssh_body(public_key: &str) -> Value {
    json!({
        "user_id": USER_ID,
        "public_key": public_key,
        "created_at": "2026-01-01T00:00:00Z",
        "updated_at": "2026-01-02T00:00:00Z",
    })
}

async fn mount_git_ssh_get(server: &MockServer, body: Value, times: usize) {
    Mock::given(method("GET"))
        .and(path("/api/v1/users/me/gitsshkey"))
        .respond_with(ResponseTemplate::new(200).set_body_json(body))
        .expect(times)
        .mount(server)
        .await;
}

async fn mount_git_ssh_put(server: &MockServer, body: Value) {
    Mock::given(method("PUT"))
        .and(path("/api/v1/users/me/gitsshkey"))
        .respond_with(ResponseTemplate::new(200).set_body_json(body))
        .expect(1)
        .mount(server)
        .await;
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

/// `(reset, confirm)` as parsed from one argv, asserting the command is
/// the publickey surface.
fn publickey_parts(argv: &[&str]) -> (bool, Option<String>) {
    let cli = Cli::try_parse_from(argv.iter().copied()).unwrap_or_else(|e| panic!("{argv:?}: {e}"));
    match cli.command {
        Command::Publickey { reset, confirm } => (reset, confirm),
        other => panic!("expected publickey, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// Finding A: `publickey` / `pubkey`
// ---------------------------------------------------------------------------

#[test]
fn publickey_registers_with_its_alias_and_confirmation_flag() {
    // The canonical name and the `pubkey` alias reach the same variant;
    // `--reset` and `--confirm <phrase>` ride through verbatim.
    assert_eq!(publickey_parts(&["libredev", "publickey"]), (false, None));
    assert_eq!(publickey_parts(&["libredev", "pubkey"]), (false, None));
    assert_eq!(
        publickey_parts(&["libredev", "publickey", "--reset"]),
        (true, None)
    );
    assert_eq!(
        publickey_parts(&["libredev", "pubkey", "--reset", "--confirm", "rotate"]),
        (true, Some("rotate".to_owned()))
    );
}

#[tokio::test]
async fn publickey_prints_only_the_public_half_under_both_names() {
    let server = MockServer::start().await;
    // A hostile/buggy server body smuggling a `private_key` member must not
    // change what the command can print.
    let mut hostile = git_ssh_body(PUBLIC_KEY);
    hostile["private_key"] = json!(FORBIDDEN_MARKER);
    mount_git_ssh_get(&server, hostile, 2).await;
    let dir = tempfile::tempdir().unwrap();
    let env = remote_env(&server, dir.path());
    for name in ["publickey", "pubkey"] {
        let (code, out, err) = run(&[name], &env).await;
        assert_eq!(code, 0, "{name}: stderr: {err}");
        assert!(out.contains(PUBLIC_KEY), "{name}: stdout: {out}");
        assert!(!out.contains(FORBIDDEN_MARKER), "{name} leaked: {out}");
        assert!(!err.contains(FORBIDDEN_MARKER), "{name} leaked: {err}");
    }
    // Exactly one GET per invocation and no PUT without `--reset`.
    let requests = received(&server).await;
    assert_eq!(
        requests,
        vec![
            ("GET".to_owned(), "/api/v1/users/me/gitsshkey".to_owned()),
            ("GET".to_owned(), "/api/v1/users/me/gitsshkey".to_owned()),
        ]
    );
}

#[tokio::test]
async fn reset_on_a_non_terminal_never_sends_a_put_even_with_a_piped_phrase() {
    let server = MockServer::start().await;
    let dir = tempfile::tempdir().unwrap();
    let env = remote_env(&server, dir.path());

    // Piping the correct phrase is not confirmation: a non-terminal must
    // not rotate, and piped bytes must not be mistaken for consent.
    let (code, out, err) = run_with_stdin(&["publickey", "--reset"], &env, "rotate\n", false).await;
    assert_eq!(code, 1, "stdout: {out}");
    assert!(out.is_empty(), "stdout: {out}");
    assert!(
        err.contains("--confirm rotate"),
        "stderr must name the non-interactive path: {err}"
    );
    assert!(
        received(&server).await.is_empty(),
        "a non-terminal refusal must not touch the wire"
    );
}

#[tokio::test]
async fn reset_at_a_terminal_requires_the_exact_phrase() {
    let dir = tempfile::tempdir().unwrap();

    // Wrong phrase: refused, nothing rotated.
    let server = MockServer::start().await;
    let env = remote_env(&server, dir.path());
    let (code, out, err) = run_with_stdin(&["publickey", "--reset"], &env, "yes\n", true).await;
    assert_eq!(code, 1, "stdout: {out}");
    assert!(out.is_empty(), "stdout: {out}");
    assert!(err.contains("was not rotated"), "{err}");
    assert!(
        received(&server).await.is_empty(),
        "a wrong phrase must not rotate"
    );

    // Explicit cancellation (an empty line): refused the same way.
    let server = MockServer::start().await;
    let env = remote_env(&server, dir.path());
    let (code, _, err) = run_with_stdin(&["publickey", "--reset"], &env, "\n", true).await;
    assert_eq!(code, 1);
    assert!(err.contains("was not rotated"), "{err}");
    assert!(received(&server).await.is_empty(), "cancellation must not rotate");
}

#[tokio::test]
async fn reset_with_the_typed_phrase_rotates_once_then_re_reads() {
    let server = MockServer::start().await;
    mount_git_ssh_put(&server, git_ssh_body(NEW_PUBLIC_KEY)).await;
    mount_git_ssh_get(&server, git_ssh_body(NEW_PUBLIC_KEY), 1).await;
    let dir = tempfile::tempdir().unwrap();
    let env = remote_env(&server, dir.path());

    let (code, out, err) = run_with_stdin(&["publickey", "--reset"], &env, "rotate\n", true).await;
    assert_eq!(code, 0, "stderr: {err}");
    assert!(out.contains(NEW_PUBLIC_KEY), "stdout: {out}");
    assert!(!out.contains(PUBLIC_KEY), "stale key printed: {out}");
    // Rotation happened exactly once, before the canonical re-read.
    assert_eq!(
        received(&server).await,
        vec![
            ("PUT".to_owned(), "/api/v1/users/me/gitsshkey".to_owned()),
            ("GET".to_owned(), "/api/v1/users/me/gitsshkey".to_owned()),
        ]
    );
}

#[tokio::test]
async fn reset_with_confirm_flag_rotates_non_interactively() {
    let server = MockServer::start().await;
    mount_git_ssh_put(&server, git_ssh_body(NEW_PUBLIC_KEY)).await;
    mount_git_ssh_get(&server, git_ssh_body(NEW_PUBLIC_KEY), 1).await;
    let dir = tempfile::tempdir().unwrap();
    let env = remote_env(&server, dir.path());

    let (code, out, err) = run(&["publickey", "--reset", "--confirm", "rotate"], &env).await;
    assert_eq!(code, 0, "stderr: {err}");
    assert!(out.contains(NEW_PUBLIC_KEY), "stdout: {out}");
    assert!(
        received(&server).await.iter().any(|(m, _)| m == "PUT"),
        "confirmed reset must rotate"
    );

    // A wrong `--confirm` phrase still refuses without extra wire traffic.
    let (code, _, err) = run(&["publickey", "--reset", "--confirm", "ROTAET"], &env).await;
    assert_eq!(code, 1);
    assert!(err.contains("was not rotated"), "{err}");

    // `--confirm` without `--reset` is a local shape error.
    let (code, _, err) = run(&["publickey", "--confirm", "rotate"], &env).await;
    assert_eq!(code, 1);
    assert!(err.contains("only valid with --reset"), "{err}");
}

#[tokio::test]
async fn force_tty_prompts_confirmations_from_a_pipe() {
    // `--force-tty` means "treat this session as a terminal": a piped
    // confirmation phrase is read from stdin exactly like typed input.
    let dir = tempfile::tempdir().unwrap();

    // Environment layer.
    let server = MockServer::start().await;
    mount_git_ssh_put(&server, git_ssh_body(NEW_PUBLIC_KEY)).await;
    mount_git_ssh_get(&server, git_ssh_body(NEW_PUBLIC_KEY), 1).await;
    let env = remote_env(&server, dir.path()).with("LIBREDEV_FORCE_TTY", "1");
    let (code, out, err) = run_with_stdin(&["publickey", "--reset"], &env, "rotate\n", false).await;
    assert_eq!(code, 0, "stderr: {err}");
    assert!(out.contains(NEW_PUBLIC_KEY), "stdout: {out}");

    // Flag layer: same behavior driven by `--force-tty` itself.
    let server = MockServer::start().await;
    mount_git_ssh_put(&server, git_ssh_body(NEW_PUBLIC_KEY)).await;
    mount_git_ssh_get(&server, git_ssh_body(NEW_PUBLIC_KEY), 1).await;
    let env = remote_env(&server, dir.path());
    let (code, out, err) = run_with_stdin(
        &["--force-tty", "publickey", "--reset"],
        &env,
        "rotate\n",
        false,
    )
    .await;
    assert_eq!(code, 0, "stderr: {err}");
    assert!(out.contains(NEW_PUBLIC_KEY), "stdout: {out}");
}

// ---------------------------------------------------------------------------
// Finding B: `users oidc-claims`
// ---------------------------------------------------------------------------

fn claims_wire() -> Value {
    json!({
        "sub": "subject-1",
        "email": "ada@example.com",
        "email_verified": true,
        "groups": ["engineering", "ops"],
        "profile": {"name": "Ada", "login_count": 3},
        "access_token": "[redacted]",
        "nested": {"refresh_token": "[redacted]", "hobby": "circuits"},
    })
}

async fn mount_claims(server: &MockServer, status: u16, body: Value, times: usize) {
    Mock::given(method("GET"))
        .and(path("/api/v1/users/me/oidc-claims"))
        .respond_with(ResponseTemplate::new(status).set_body_json(body))
        .expect(times)
        .mount(server)
        .await;
}

#[tokio::test]
async fn oidc_claims_table_is_sorted_and_preserves_server_redaction() {
    let server = MockServer::start().await;
    mount_claims(&server, 200, claims_wire(), 1).await;
    let dir = tempfile::tempdir().unwrap();
    let env = remote_env(&server, dir.path());
    let (code, out, err) = run(&["users", "oidc-claims"], &env).await;
    assert_eq!(code, 0, "stderr: {err}");
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines[0], "key             value");
    let keys: Vec<&str> = lines[1..]
        .iter()
        .map(|line| line.split("  ").next().unwrap_or_default().trim_end())
        .collect();
    assert_eq!(keys.len(), 7, "{out}");
    let mut sorted = keys.clone();
    sorted.sort();
    assert_eq!(keys, sorted, "table rows must be key-sorted: {out}");
    // The redaction the server applied stays exactly as sent.
    let access_row = lines
        .iter()
        .find(|line| line.starts_with("access_token"))
        .copied()
        .unwrap_or_default();
    assert!(access_row.contains("[redacted]"), "{access_row}");
    // Nested composites render compactly on one line.
    assert!(out.contains(r#"["engineering","ops"]"#), "{out}");
    assert!(!out.contains(FORBIDDEN_MARKER));
}

#[tokio::test]
async fn oidc_claims_json_is_the_verbatim_claims_object() {
    let server = MockServer::start().await;
    mount_claims(&server, 200, claims_wire(), 1).await;
    let dir = tempfile::tempdir().unwrap();
    let env = remote_env(&server, dir.path());
    let (code, out, err) = run(&["users", "oidc-claims", "-o", "json"], &env).await;
    assert_eq!(code, 0, "stderr: {err}");
    let parsed: Value = serde_json::from_str(&out).expect("stdout is one JSON document");
    // Flattened shape preserved: this is the claims object itself, no
    // `{"claims": ...}` envelope, redactions included.
    assert_eq!(parsed, claims_wire());
}

#[tokio::test]
async fn oidc_claims_empty_object_renders_honestly() {
    let server = MockServer::start().await;
    mount_claims(&server, 200, json!({}), 2).await;
    let dir = tempfile::tempdir().unwrap();
    let env = remote_env(&server, dir.path());
    let (code, out, err) = run(&["users", "oidc-claims"], &env).await;
    assert_eq!(code, 0, "stderr: {err}");
    assert_eq!(out, "key  value\n", "empty claims show the header only");
    let (code, out, err) = run(&["users", "oidc-claims", "-o", "json"], &env).await;
    assert_eq!(code, 0, "stderr: {err}");
    assert_eq!(out.trim(), "{}");
}

#[tokio::test]
async fn oidc_claims_non_oidc_error_is_surfaced_without_stdout() {
    let server = MockServer::start().await;
    mount_claims(
        &server,
        400,
        json!({
            "message": "this account does not have OIDC claims",
            "code": "VALIDATION_FAILED",
            "request_id": "req-1",
        }),
        1,
    )
    .await;
    let dir = tempfile::tempdir().unwrap();
    let env = remote_env(&server, dir.path());
    let (code, out, err) = run(&["users", "oidc-claims"], &env).await;
    assert_eq!(code, 1, "stdout: {out}");
    assert!(out.is_empty(), "stdout: {out}");
    assert!(
        err.contains("this account does not have OIDC claims"),
        "server explanation must surface verbatim: {err}"
    );
    // The session token never rides along into the failure message.
    assert!(!err.contains("test-token"), "{err}");
}

#[tokio::test]
async fn oidc_claims_never_follows_a_stored_token_to_another_url() {
    let home = MockServer::start().await;
    let other = MockServer::start().await;
    let dir = tempfile::tempdir().unwrap();
    // A session store whose token belongs to `home`, then an explicit URL
    // override pointing somewhere else.
    std::fs::write(dir.path().join("session"), "stored-token").unwrap();
    std::fs::write(dir.path().join("url"), home.uri()).unwrap();
    let env = Env::default().with("LIBREDEV_CONFIG_DIR", dir.path().to_str().unwrap());
    let (code, out, err) = run(&["users", "oidc-claims", "--url", &other.uri()], &env).await;
    assert_eq!(code, 1, "stdout: {out}");
    assert!(out.is_empty(), "stdout: {out}");
    assert!(err.contains("not sent"), "isolation must be explained: {err}");
    assert!(received(&home).await.is_empty(), "stored token leaked");
    assert!(
        received(&other).await.is_empty(),
        "the refusal must be local"
    );
}

// ---------------------------------------------------------------------------
// Finding C: global flag surface
// ---------------------------------------------------------------------------

async fn mount_whoami(server: &MockServer, times: usize) {
    Mock::given(method("GET"))
        .and(path("/api/v1/users/me"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"username": "alice"})))
        .expect(times)
        .mount(server)
        .await;
}

#[tokio::test]
async fn verbose_prints_diagnostics_without_leaking_the_token() {
    let server = MockServer::start().await;
    mount_whoami(&server, 4).await;
    let dir = tempfile::tempdir().unwrap();
    let env = remote_env(&server, dir.path());

    let (code, out, err) = run(&["--verbose", "whoami"], &env).await;
    assert_eq!(code, 0, "stderr: {err}");
    assert!(out.contains("alice"), "stdout: {out}");
    assert!(err.contains("debug: deployment:"), "{err}");
    assert!(
        err.contains("session token source: environment (value not shown)"),
        "{err}"
    );
    assert!(!err.contains("test-token"), "token value leaked: {err}");
    assert!(err.contains("verbosity: 1"), "{err}");

    // Repetition counts: `-vv` reports level two.
    let (code, _, err) = run(&["-vv", "whoami"], &env).await;
    assert_eq!(code, 0, "stderr: {err}");
    assert!(err.contains("verbosity: 2"), "{err}");

    // The environment layer reaches the same policy without any flag.
    let env = remote_env(&server, dir.path()).with("LIBREDEV_VERBOSE", "2");
    let (code, _, err) = run(&["whoami"], &env).await;
    assert_eq!(code, 0, "stderr: {err}");
    assert!(err.contains("verbosity: 2"), "{err}");

    // The deprecated CODER_VERBOSE alias still works, noisily.
    let env = Env::default()
        .with("LIBREDEV_URL", server.uri())
        .with("LIBREDEV_SESSION_TOKEN", "test-token")
        .with("LIBREDEV_CONFIG_DIR", dir.path().to_str().unwrap())
        .with("CODER_VERBOSE", "true");
    let (code, _, err) = run(&["whoami"], &env).await;
    assert_eq!(code, 0, "stderr: {err}");
    assert!(err.contains("CODER_VERBOSE is deprecated"), "{err}");
    assert!(err.contains("debug:"), "{err}");
}

#[tokio::test]
async fn unusable_global_env_values_fail_locally() {
    let server = MockServer::start().await;
    let dir = tempfile::tempdir().unwrap();
    let env = remote_env(&server, dir.path()).with("LIBREDEV_VERBOSE", "maybe");
    let (code, _, err) = run(&["whoami"], &env).await;
    assert_eq!(code, 1);
    assert!(err.contains("invalid LIBREDEV_VERBOSE"), "{err}");

    let env = remote_env(&server, dir.path()).with("LIBREDEV_FORCE_TTY", "perhaps");
    let (code, _, err) = run(&["whoami"], &env).await;
    assert_eq!(code, 1);
    assert!(err.contains("invalid LIBREDEV_FORCE_TTY"), "{err}");
    assert!(
        received(&server).await.is_empty(),
        "bad environment values must fail before traffic"
    );
}

#[tokio::test]
async fn client_tls_ca_file_applies_by_flag_or_env_and_fails_locally() {
    let server = MockServer::start().await;
    mount_whoami(&server, 3).await;
    let dir = tempfile::tempdir().unwrap();
    let ca = dir.path().join("ca.pem");
    std::fs::write(&ca, test_ca_pem()).unwrap();
    let broken = dir.path().join("broken.pem");
    std::fs::write(
        &broken,
        "-----BEGIN CERTIFICATE-----\nnot-base64!!\n-----END CERTIFICATE-----\n",
    )
    .unwrap();
    let env = remote_env(&server, dir.path());

    // Flag with a valid bundle: the transport is built with the custom
    // config and the command proceeds normally.
    let (code, out, err) = run(
        &["--client-tls-ca-file", ca.to_str().unwrap(), "whoami"],
        &env,
    )
    .await;
    assert_eq!(code, 0, "stderr: {err}");
    assert!(out.contains("alice"), "stdout: {out}");

    // Environment layer applies with no flag at all.
    let env =
        remote_env(&server, dir.path()).with("LIBREDEV_CLIENT_TLS_CA_FILE", ca.to_str().unwrap());
    let (code, out, err) = run(&["whoami"], &env).await;
    assert_eq!(code, 0, "stderr: {err}");
    assert!(out.contains("alice"), "stdout: {out}");

    // Unreadable path: credential-safe local failure, zero traffic.
    let missing = dir.path().join("nope.pem");
    let (code, out, err) = run(
        &["--client-tls-ca-file", missing.to_str().unwrap(), "whoami"],
        &env,
    )
    .await;
    assert_eq!(code, 1, "stdout: {out}");
    assert!(out.is_empty(), "stdout: {out}");
    assert!(err.contains("cannot read"), "{err}");

    // Malformed PEM bundle: rejected, contents never echoed.
    let (code, _, err) = run(
        &["--client-tls-ca-file", broken.to_str().unwrap(), "whoami"],
        &env,
    )
    .await;
    assert_eq!(code, 1);
    assert!(err.contains("malformed PEM"), "{err}");
    assert!(!err.contains("not-base64"), "bundle contents leaked: {err}");

    // A garbage environment bundle is overridden by a valid flag
    // (precedence: flag > env).
    let env =
        remote_env(&server, dir.path()).with("LIBREDEV_CLIENT_TLS_CA_FILE", broken.to_str().unwrap());
    let (code, out, err) = run(
        &["--client-tls-ca-file", ca.to_str().unwrap(), "whoami"],
        &env,
    )
    .await;
    assert_eq!(code, 0, "stderr: {err}");
    assert!(out.contains("alice"), "stdout: {out}");

    // And the garbage environment bundle alone fails before any request.
    let (code, _, err) = run(&["whoami"], &env).await;
    assert_eq!(code, 1);
    assert!(err.contains("malformed PEM"), "{err}");
    assert_eq!(
        received(&server)
            .await
            .iter()
            .filter(|(method, _)| method == "GET")
            .count(),
        3,
        "failed CA resolutions must not reach the deployment"
    );
}

#[tokio::test]
async fn intentional_unsupported_flags_still_refuse_loudly() {
    let server = MockServer::start().await;
    let dir = tempfile::tempdir().unwrap();
    let env = remote_env(&server, dir.path());
    for (argv, flag) in [
        (vec!["--no-version-warning", "whoami"], "--no-version-warning"),
        (
            vec!["--disable-direct-connections", "whoami"],
            "--disable-direct-connections",
        ),
        (vec!["--use-keyring", "whoami"], "--use-keyring"),
    ] {
        let (code, out, err) = run(&argv, &env).await;
        assert_eq!(code, 1, "argv {argv:?}: {err}");
        assert!(out.is_empty(), "argv {argv:?} wrote stdout: {out}");
        assert!(
            err.contains(flag) && err.contains("not implemented"),
            "argv {argv:?} must stay a loud refusal: {err}"
        );
    }
    assert!(
        received(&server).await.is_empty(),
        "refused flags must not touch the wire"
    );
}
