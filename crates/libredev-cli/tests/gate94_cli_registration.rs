//! Gate 94 CLI registration tests (reports/workspace-operator-cli-integration.md).
//!
//! Scope is strictly the registration glue for the two finalized domain
//! modules: the root `Command::Prebuilds` / `Command::ExternalWorkspaces`
//! clap variants, aliases, and help surface; the two dispatch arms as pure
//! delegation (URL/token missing errors ride the root handled-error path;
//! the external family receives both output streams); the exact wire bodies
//! the registered prebuilds arm sends through the existing typed client; and
//! the registration-level invariants (no duplicate module declarations, the
//! client crate stayed unregistered because gates 91/92 reuse only existing
//! client surfaces).
//!
//! Domain behaviors (pause/resume rendering internals, the external
//! resolver/credential/scan semantics) are owned and covered by each
//! module's inline suite (`src/prebuilds.rs`, `src/external_workspaces.rs`)
//! and their reports' contract tests. Nothing here re-implements a domain
//! fake: the request-sequence tests drive the *root* `execute` against
//! wiremock through the registered arms, which is exactly what only this
//! lane can exercise. PG-backed behavior stays in the domain suites.

use clap::Parser as _;
use libredev_cli::Env;
use libredev_cli::cli::{Cli, Command};
use libredev_cli::prebuilds::{PrebuildsArgs, PrebuildsCommand};
use serde_json::{Value, json};
use wiremock::matchers::{body_json, method, path, query_param, query_param_does_not_exist};
use wiremock::{Mock, MockServer, ResponseTemplate};

/// Drive `execute` with a synthetic binary name and the caller's (already
/// config-dir-isolated) environment.
async fn run(argv: &[&str], env: &Env) -> (i32, String, String) {
    let mut full = vec!["libredev".to_owned()];
    full.extend(argv.iter().map(|argument| (*argument).to_owned()));
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = libredev_cli::execute(full, env, &mut out, &mut err).await;
    (
        code,
        String::from_utf8(out).expect("stdout is UTF-8"),
        String::from_utf8(err).expect("stderr is UTF-8"),
    )
}

/// A local-only environment: isolated session/config dir, no URL, no token.
fn local_env() -> (tempfile::TempDir, Env) {
    let dir = tempfile::tempdir().expect("temp config dir");
    let env = Env::default().with(
        "LIBREDEV_CONFIG_DIR",
        dir.path().to_str().expect("utf8 path"),
    );
    (dir, env)
}

/// The mock deployment as the resolved URL/token pair over an isolated dir.
async fn remote_env(server: &MockServer) -> (tempfile::TempDir, Env) {
    let (dir, env) = local_env();
    let env = env
        .with("LIBREDEV_URL", server.uri())
        .with("LIBREDEV_SESSION_TOKEN", "ldv_pat_test");
    (dir, env)
}

fn parse(argv: &[&str]) -> Cli {
    Cli::try_parse_from(argv).unwrap_or_else(|error| panic!("{argv:?}: {error}"))
}

fn help_text(argv: &[&str]) -> String {
    let mut full = vec!["libredev"];
    full.extend_from_slice(argv);
    Cli::try_parse_from(full)
        .expect_err("--help renders through the error channel")
        .render()
        .to_string()
}

/// About prose can wrap at the terminal width, so phrase assertions run
/// through whitespace normalization instead of matching raw help bytes.
fn flattened(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Extract one top-level dispatch arm from `lib.rs` source between markers
/// (the same seam the gate-85 registration suite uses).
fn top_level_arm(start_marker: &str, end_marker: &str) -> String {
    let source = include_str!("../src/lib.rs");
    let start = source
        .find(start_marker)
        .unwrap_or_else(|| panic!("missing dispatch arm {start_marker:?}"));
    let rest = &source[start + start_marker.len()..];
    let end = rest
        .find(end_marker)
        .unwrap_or_else(|| panic!("missing arm terminator {end_marker:?}"));
    source[start..start + start_marker.len() + end].to_owned()
}

// ---------------------------------------------------------------------------
// clap variant / alias / help registration
// ---------------------------------------------------------------------------

#[test]
fn root_parser_tree_is_valid_after_registration() {
    // Catches duplicate subcommand/alias names and malformed wiring for the
    // whole registered tree, not just the new groups.
    Cli::command_tree().debug_assert();
}

#[test]
fn root_registers_prebuilds_with_alias_and_required_action() {
    let cases = [
        (
            vec!["libredev", "prebuilds", "pause"],
            PrebuildsCommand::Pause,
        ),
        (
            vec!["libredev", "prebuild", "pause"],
            PrebuildsCommand::Pause,
        ),
        (
            vec!["libredev", "prebuilds", "resume"],
            PrebuildsCommand::Resume,
        ),
        (
            vec!["libredev", "prebuild", "resume"],
            PrebuildsCommand::Resume,
        ),
    ];
    for (argv, expected) in cases {
        let cli = parse(&argv);
        let Command::Prebuilds(PrebuildsArgs { action }) = cli.command else {
            panic!("{argv:?} must reach the prebuilds group")
        };
        assert_eq!(action, expected, "{argv:?}");
    }

    let root = Cli::command_tree();
    let find = |name: &str| root.get_subcommands().find(|c| c.get_name() == name);
    let prebuilds = find("prebuilds").expect("prebuilds group is registered");
    assert!(!prebuilds.is_hide_set());
    assert!(
        prebuilds
            .get_visible_aliases()
            .any(|alias| alias == "prebuild"),
        "the variant attribute must carry the standalone alias into the root tree"
    );
    for sub in ["pause", "resume"] {
        assert!(
            prebuilds.get_subcommands().any(|c| c.get_name() == sub),
            "the prebuilds help tree must carry {sub}"
        );
    }
}

#[test]
fn root_registers_external_workspaces_with_verbs_and_aliases() {
    // The verb args types stay internal to the module (the group's own
    // naming), so registration is pinned through the clap surface and the
    // derived Debug, never by matching every domain variant from outside.
    for argv in [
        vec![
            "libredev",
            "external-workspaces",
            "create",
            "metal-1",
            "--template",
            "metal",
        ],
        vec![
            "libredev",
            "external-workspaces",
            "create",
            "metal-1",
            "--template",
            "metal",
            "--no-wait",
        ],
        vec![
            "libredev",
            "external-workspaces",
            "agent-instructions",
            "alice/dev.metal",
        ],
        vec!["libredev", "external-workspaces", "instructions", "dev"],
        vec!["libredev", "external-workspaces", "list"],
        vec![
            "libredev",
            "external-workspaces",
            "ls",
            "--owner",
            "alice",
        ],
        vec![
            "libredev",
            "external-workspaces",
            "list",
            "--after",
            "cursor-5",
            "-o",
            "json",
        ],
    ] {
        let cli = parse(&argv);
        assert!(
            matches!(cli.command, Command::ExternalWorkspaces(_)),
            "{argv:?} must reach the external-workspaces group"
        );
    }

    let debug = format!(
        "{:?}",
        parse(&[
            "libredev",
            "external-workspaces",
            "list",
            "--owner",
            "alice",
            "--after",
            "cursor-5",
        ])
        .command
    );
    assert!(debug.contains("List"), "{debug}");
    assert!(
        debug.contains("alice") && debug.contains("cursor-5"),
        "{debug}"
    );

    let root = Cli::command_tree();
    let group = root
        .get_subcommands()
        .find(|c| c.get_name() == "external-workspaces")
        .expect("external-workspaces group is registered");
    assert!(!group.is_hide_set());
    let verb = |name: &str| group.get_subcommands().find(|c| c.get_name() == name);
    assert!(verb("create").is_some_and(|c| !c.is_hide_set()));
    assert!(
        verb("agent-instructions").is_some_and(|c| c.get_visible_aliases().any(|a| a == "instructions")),
        "the module-owned `instructions` alias must survive registration"
    );
    assert!(
        verb("list").is_some_and(|c| c.get_visible_aliases().any(|a| a == "ls")),
        "the module-owned `ls` alias must survive registration"
    );
}

#[test]
fn help_documents_both_registered_groups() {
    let root_help = flattened(&help_text(&["--help"]));
    for expected in [
        "prebuilds",
        "Manage deployment-wide prebuild reconciliation",
        "external-workspaces",
        "Workspaces whose agents run on external machines",
    ] {
        assert!(
            root_help.contains(expected),
            "root help lacks {expected:?}:\n{root_help}"
        );
    }

    let prebuilds_help = flattened(&help_text(&["prebuilds", "--help"]));
    assert!(
        prebuilds_help.contains("pause") && prebuilds_help.contains("resume"),
        "{prebuilds_help}"
    );

    let external_help = flattened(&help_text(&["external-workspaces", "--help"]));
    for expected in ["create", "agent-instructions", "list"] {
        assert!(
            external_help.contains(expected),
            "group help lacks {expected:?}:\n{external_help}"
        );
    }
    let create_help = flattened(&help_text(&["external-workspaces", "create", "--help"]));
    for expected in ["--template", "--var", "--no-wait"] {
        assert!(
            create_help.contains(expected),
            "create help lacks {expected:?}:\n{create_help}"
        );
    }
    let list_help = flattened(&help_text(&["external-workspaces", "list", "--help"]));
    assert!(
        list_help.contains("--owner") && list_help.contains("--after"),
        "list help lacks the scan flags:\n{list_help}"
    );
}

#[tokio::test]
async fn missing_and_unknown_actions_are_usage_errors_never_defaults() {
    for argv in [
        vec!["prebuilds"],
        vec!["external-workspaces"],
        vec!["prebuilds", "restart"],
        vec!["external-workspaces", "destroy"],
    ] {
        let (_dir, env) = local_env();
        let (code, out, err) = run(&argv, &env).await;
        assert_eq!(code, 2, "{argv:?} must be a usage error: {err}");
        assert!(out.is_empty(), "a usage error prints no output");
        assert!(err.contains("subcommand"), "{argv:?}: {err}");
    }
}

// ---------------------------------------------------------------------------
// Dispatch arms: pure delegation, handled-error paths, both streams
// ---------------------------------------------------------------------------

#[test]
fn dispatch_arms_delegate_without_own_domain_logic() {
    let prebuilds_arm = top_level_arm("Command::Prebuilds(args) =>", "Command::Doctor(DoctorArgs");
    // Gate 118 rewired the arm to the gate-117 typed-client seam: URL,
    // token, and the resolved TLS policy all resolve inside
    // `client::typed_client`, so the arm no longer spells out
    // `libredev_client::Client::new(ctx.require_url()?, ctx.require_token()?)`
    // — the delegation contract (no domain logic in the arm) is unchanged.
    for expected in [
        "client::typed_client(&ctx)?",
        "prebuilds::execute(args, &client, out, err)",
    ] {
        assert!(
            prebuilds_arm.contains(expected),
            "arm must contain {expected:?}:\n{prebuilds_arm}"
        );
    }
    for forbidden in [
        "reconciliation_paused",
        "put_prebuild_reconciliation",
        "/api/v1/prebuilds",
    ] {
        assert!(
            !prebuilds_arm.contains(forbidden),
            "the arm must not re-implement domain request/rendering logic ({forbidden}):\n{prebuilds_arm}"
        );
    }

    let external_arm =
        top_level_arm("Command::ExternalWorkspaces(args) =>", "Command::Prebuilds(args)");
    assert!(
        external_arm.contains("external_workspaces::run(args.action, &cp, &ctx, out, err)"),
        "the arm must pass both streams because the family writes notes to err:\n{external_arm}"
    );
    for forbidden in ["/api/v1/workspaces", "TypedCredentials", "wait_for_build"] {
        assert!(
            !external_arm.contains(forbidden),
            "the arm must stay a pure delegation ({forbidden}):\n{external_arm}"
        );
    }

    // Both arms are top-level resource-group arms: they sit inside the main
    // `match cli.command` (after Experiments) and long before the `server`
    // subcommand function, so they are not inside any server subcommand match.
    let source = include_str!("../src/lib.rs");
    let experiments = source
        .find("Command::Experiments(args)")
        .expect("experiments arm");
    let external = source
        .find("Command::ExternalWorkspaces(args)")
        .expect("external-workspaces arm");
    let prebuilds = source.find("Command::Prebuilds(args)").expect("prebuilds arm");
    let doctor = source.find("Command::Doctor(DoctorArgs").expect("doctor arm");
    let server_fn = source.find("async fn server(").expect("server function");
    assert!(experiments < external && external < prebuilds && prebuilds < doctor);
    assert!(
        prebuilds < server_fn,
        "arms must precede the server subcommand match"
    );
}

#[tokio::test]
async fn prebuilds_missing_url_and_token_are_handled_errors_with_no_traffic() {
    // Missing URL: the root error path renders the requirement; the typed
    // client is never constructed and nothing is printed.
    let (_dir, env) = local_env();
    let (code, out, err) = run(&["prebuilds", "pause"], &env).await;
    assert_eq!(code, 1, "a missing URL is a handled error: {err}");
    assert!(out.is_empty());
    assert!(err.contains("no deployment URL"), "{err}");
    for channel in ["--url", "LIBREDEV_URL", "login"] {
        assert!(
            err.contains(channel),
            "the refusal must name {channel:?}: {err}"
        );
    }

    // URL present, token absent: same handled shape, zero requests.
    let server = MockServer::start().await;
    let (_dir, env) = {
        let (dir, env) = local_env();
        (dir, env.with("LIBREDEV_URL", server.uri()))
    };
    let (code, out, err) = run(&["prebuilds", "resume"], &env).await;
    assert_eq!(code, 1, "a missing token is a handled error: {err}");
    assert!(out.is_empty());
    assert!(err.contains("no session token"), "{err}");
    assert!(
        server.received_requests().await.expect("requests").is_empty(),
        "a refused invocation must not touch the wire"
    );
}

#[tokio::test]
async fn external_workspaces_missing_url_fails_before_resolution() {
    // The family builds its typed credentials seam first, so a missing URL
    // refuses before any resolver request.
    let (_dir, env) = local_env();
    let (code, out, err) = run(&["external-workspaces", "agent-instructions", "dev"], &env).await;
    assert_eq!(code, 1, "a missing URL is a handled error: {err}");
    assert!(out.is_empty());
    assert!(err.contains("no deployment URL"), "{err}");
}

// ---------------------------------------------------------------------------
// Prebuilds through the registered arm: exact wire bodies + returned state
// ---------------------------------------------------------------------------

async fn reconciliation_mock(request: Value, returned: Value) -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("PUT"))
        .and(path("/api/v1/prebuilds/reconciliation"))
        .and(body_json(request))
        .respond_with(ResponseTemplate::new(200).set_body_json(returned))
        .expect(1)
        .mount(&server)
        .await;
    server
}

#[tokio::test]
async fn registered_pause_resume_send_exact_bodies_and_render_returned_state() {
    for (verb, paused) in [("pause", true), ("resume", false)] {
        let server = reconciliation_mock(
            json!({ "paused": paused }),
            json!({ "reconciliation_paused": paused }),
        )
        .await;
        let (_dir, env) = remote_env(&server).await;
        let (code, out, err) = run(&["prebuilds", verb], &env).await;
        assert_eq!(code, 0, "`prebuilds {verb}` failed: {err}");
        assert_eq!(out, format!("reconciliation_paused: {paused}\n"));
        assert!(err.is_empty(), "{err}");
        server.verify().await;
    }
}

#[tokio::test]
async fn registered_prebuilds_renders_the_returned_view_not_the_requested_state() {
    // The deployment stays paused even though resume was requested. The CLI
    // must echo the returned ReconciliationView, never a locally assumed
    // success state.
    let server = reconciliation_mock(
        json!({ "paused": false }),
        json!({ "reconciliation_paused": true }),
    )
    .await;
    let (_dir, env) = remote_env(&server).await;
    let (code, out, err) = run(&["prebuilds", "resume"], &env).await;
    assert_eq!(code, 0, "a successful put is exit 0 regardless of state: {err}");
    assert_eq!(out, "reconciliation_paused: true\n");
    server.verify().await;
}

#[tokio::test]
async fn registered_prebuilds_forbidden_is_nonzero_with_no_success_output() {
    let server = MockServer::start().await;
    Mock::given(method("PUT"))
        .and(path("/api/v1/prebuilds/reconciliation"))
        .respond_with(ResponseTemplate::new(403).set_body_json(json!({
            "message": "deployment administrator required",
            "code": "FORBIDDEN",
            "request_id": "req-prebuild-forbidden",
        })))
        .expect(1)
        .mount(&server)
        .await;
    let (_dir, env) = remote_env(&server).await;
    let (code, out, err) = run(&["prebuilds", "pause"], &env).await;
    assert_eq!(code, 1, "RBAC refusals are nonzero: {err}");
    assert!(out.is_empty(), "a refused request must not render a state");
    for expected in ["403", "FORBIDDEN", "deployment administrator required"] {
        assert!(err.contains(expected), "{err}");
    }
    server.verify().await;
}

// ---------------------------------------------------------------------------
// External workspaces through the registered arm: request sequences
// ---------------------------------------------------------------------------

const WORKSPACE_ID: &str = "018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a55";
const BUILD_ID: &str = "018f6d7f-9b4d-7a10-9c25-3f6a1d0e2b77";
const USER_ID: &str = "018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a56";
const INSTALL_TOKEN: &str = "ldv_ag_install-token-marker";

fn external_row(id: &str, name: &str) -> Value {
    json!({
        "id": id,
        "name": name,
        "owner": {"id": USER_ID, "username": "alice"},
        "latest_build": {
            "id": BUILD_ID,
            "has_external_agent": true,
            "resources": [{
                "kind": "libredev_external_agent",
                "agents": [{ "name": "metal", "parent_id": null }],
            }],
        },
    })
}

fn ordinary_row(id: &str, name: &str) -> Value {
    json!({ "id": id, "name": name, "latest_build": { "id": BUILD_ID } })
}

fn workspace_view() -> Value {
    json!({
        "id": WORKSPACE_ID,
        "name": "metal-1",
        "owner": {"id": USER_ID, "username": "alice"},
        "latest_build": {
            "id": BUILD_ID,
            "has_external_agent": true,
            "resources": [{
                "kind": "libredev_external_agent",
                "agents": [{ "name": "metal", "parent_id": null }],
            }],
        },
    })
}

/// The three lookup requests `agent-instructions dev[.metal]` always makes
/// before any credentials call: the bounded resolver page, its single
/// current-user verification read, and the canonical workspace re-read.
async fn mount_agent_instructions_lookups(server: &MockServer, row: Value, view: Value) {
    Mock::given(method("GET"))
        .and(path("/api/v1/workspaces"))
        .and(query_param("owner", "me"))
        .and(query_param("name", "dev"))
        .and(query_param("limit", "2"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "items": [row] })))
        .expect(1)
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v1/users/me"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": USER_ID,
            "username": "alice",
        })))
        .expect(1)
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/workspaces/{WORKSPACE_ID}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(view))
        .expect(1)
        .mount(server)
        .await;
}

fn credentials_path() -> String {
    format!("/api/v1/workspaces/{WORKSPACE_ID}/external-agent/metal/credentials")
}

#[tokio::test]
async fn registered_agent_instructions_token_answer_carries_command_and_secret_note() {
    let server = MockServer::start().await;
    mount_agent_instructions_lookups(&server, external_row(WORKSPACE_ID, "dev"), workspace_view())
        .await;
    Mock::given(method("GET"))
        .and(path(credentials_path()))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "command": format!("curl -fsSL https://ctl.example/init | sh -s -- --token {INSTALL_TOKEN}"),
            "agent_token": INSTALL_TOKEN,
        })))
        .expect(1)
        .mount(&server)
        .await;

    let (_dir, env) = remote_env(&server).await;
    let (code, out, err) =
        run(&["external-workspaces", "agent-instructions", "dev.metal"], &env).await;
    assert_eq!(code, 0, "text instructions failed: {err}");
    assert!(out.contains(&format!("--token {INSTALL_TOKEN}")), "{out}");
    assert!(out.contains("To attach the external agent"), "{out}");
    assert!(
        err.contains("treat them like passwords"),
        "text token answers must carry the secret-bearing stderr note: {err}"
    );
    server.verify().await;
    let received = server.received_requests().await.expect("requests");
    let paths: Vec<String> = received
        .iter()
        .map(|request| request.url.path().to_owned())
        .collect();
    assert_eq!(
        paths,
        vec![
            "/api/v1/workspaces".to_owned(),
            "/api/v1/users/me".to_owned(),
            format!("/api/v1/workspaces/{WORKSPACE_ID}"),
            credentials_path(),
        ],
        "one bounded list, one consistent identity answer, one detail read, and one credential read"
    );
}

#[tokio::test]
async fn registered_agent_instructions_distinguishes_token_from_instance_identity() {
    // JSON mode keeps the server key discipline and no stderr note: the
    // token shape has no `identity_provider` key, the identity shape has no
    // `agent_token` key, and only the token shape earns the secret warning.
    let server = MockServer::start().await;
    mount_agent_instructions_lookups(&server, external_row(WORKSPACE_ID, "dev"), workspace_view())
        .await;
    Mock::given(method("GET"))
        .and(path(credentials_path()))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "command": "curl -fsSL https://ctl.example/init | sh -s -- --identity aws-instance-identity",
            "identity_provider": "aws-instance-identity",
        })))
        .expect(1)
        .mount(&server)
        .await;

    let (_dir, env) = remote_env(&server).await;
    let (code, out, err) = run(
        &["external-workspaces", "agent-instructions", "dev", "-o", "json"],
        &env,
    )
    .await;
    assert_eq!(code, 0, "identity JSON failed: {err}");
    let answer: Value = serde_json::from_str(&out).expect("one JSON document");
    assert_eq!(answer["auth_type"], json!("instance_identity"));
    assert_eq!(answer["identity_provider"], json!("aws-instance-identity"));
    assert_eq!(answer["workspace"], json!("dev"));
    assert_eq!(answer["agent"], json!("metal"));
    assert!(
        answer.get("agent_token").is_none(),
        "an identity answer must carry no token key: {answer}"
    );
    assert!(err.is_empty(), "identity answers get no secret-bearing note: {err}");
    server.verify().await;
}

#[tokio::test]
async fn registered_agent_instructions_refuses_children_and_collisions_without_a_credential_call() {
    // Child-only selector: the child is named `metal`, the root is `worker`.
    let child_view = json!({
        "id": WORKSPACE_ID,
        "name": "dev",
        "latest_build": {
            "id": BUILD_ID,
            "resources": [{
                "kind": "libredev_external_agent",
                "agents": [
                    { "name": "worker", "parent_id": null },
                    { "name": "metal", "parent_id": "worker" },
                ],
            }],
        },
    });
    let server = MockServer::start().await;
    mount_agent_instructions_lookups(&server, external_row(WORKSPACE_ID, "dev"), child_view).await;
    let (_dir, env) = remote_env(&server).await;
    let (code, out, err) =
        run(&["external-workspaces", "agent-instructions", "dev.metal"], &env).await;
    assert_eq!(code, 1, "child agents must refuse: {out}");
    assert!(out.is_empty());
    assert!(err.contains("child agent"), "{err}");
    server.verify().await;
    let received = server.received_requests().await.expect("requests");
    assert!(
        !received
            .iter()
            .any(|request| request.url.path().contains("/external-agent/")),
        "a refused selector must never spend a credential request"
    );

    // Root/child name collision: both rows are named `metal`.
    let collision_view = json!({
        "id": WORKSPACE_ID,
        "name": "dev",
        "latest_build": {
            "id": BUILD_ID,
            "resources": [{
                "kind": "libredev_external_agent",
                "agents": [
                    { "name": "metal", "parent_id": null },
                    { "name": "metal", "parent_id": "other" },
                ],
            }],
        },
    });
    let server = MockServer::start().await;
    mount_agent_instructions_lookups(&server, external_row(WORKSPACE_ID, "dev"), collision_view)
        .await;
    let (_dir, env) = remote_env(&server).await;
    let (code, out, err) =
        run(&["external-workspaces", "agent-instructions", "dev.metal"], &env).await;
    assert_eq!(
        code, 1,
        "root/child collisions are an ambiguity, never a guess: {out}"
    );
    assert!(out.is_empty());
    assert!(err.contains("ambiguous"), "{err}");
    server.verify().await;
    let received = server.received_requests().await.expect("requests");
    assert!(
        !received
            .iter()
            .any(|request| request.url.path().contains("/external-agent/")),
        "an ambiguity must never spend a credential request"
    );
}

#[tokio::test]
async fn registered_credentials_refusals_never_reflect_the_response_body() {
    for (status, expected) in [(403, "HTTP 403"), (404, "existence stays hidden")] {
        let server = MockServer::start().await;
        mount_agent_instructions_lookups(&server, external_row(WORKSPACE_ID, "dev"), workspace_view())
            .await;
        Mock::given(method("GET"))
            .and(path(credentials_path()))
            .respond_with(ResponseTemplate::new(status).set_body_json(json!({
                "message": "credential-body-marker",
                "code": "REFUSAL_BODY_MARKER",
                "detail": "detail-body-marker",
            })))
            .expect(1)
            .mount(&server)
            .await;
        let (_dir, env) = remote_env(&server).await;
        let (code, out, err) =
            run(&["external-workspaces", "agent-instructions", "dev.metal"], &env).await;
        assert_eq!(code, 1, "credential refusals are nonzero: {err}");
        assert!(out.is_empty(), "a refusal must print no instruction");
        assert!(err.contains(expected), "status {status}: {err}");
        // The refusal names only workspace, agent, and status/code.
        assert!(err.contains("dev") || err.contains("metal"), "{err}");
        for marker in [
            "credential-body-marker",
            "REFUSAL_BODY_MARKER",
            "detail-body-marker",
        ] {
            assert!(
                !err.contains(marker),
                "response body {marker:?} leaked into stderr: {err}"
            );
        }
        server.verify().await;
    }
}

#[tokio::test]
async fn registered_list_scans_five_pages_then_reports_truncation_and_cursor() {
    let server = MockServer::start().await;
    // Page 1 (no `after`), then four continuations. Every page pins the
    // fixed limit=200 page size through its matcher: a different page size
    // finds no mock and fails the run.
    let rows: Vec<Vec<Value>> = (1..=5)
        .map(|page| {
            vec![
                external_row(&format!("ext-{page}"), &format!("metal-{page}")),
                ordinary_row(&format!("std-{page}"), "ordinary"),
            ]
        })
        .collect();
    Mock::given(method("GET"))
        .and(path("/api/v1/workspaces"))
        .and(query_param("limit", "200"))
        .and(query_param_does_not_exist("after"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": rows[0], "next_cursor": "cursor-1",
        })))
        .expect(1)
        .mount(&server)
        .await;
    for page in 1..=4 {
        Mock::given(method("GET"))
            .and(path("/api/v1/workspaces"))
            .and(query_param("limit", "200"))
            .and(query_param("after", format!("cursor-{page}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "items": rows[page], "next_cursor": format!("cursor-{}", page + 1),
            })))
            .expect(1)
            .mount(&server)
            .await;
    }

    let (_dir, env) = remote_env(&server).await;
    let (code, out, err) = run(&["external-workspaces", "list", "-o", "json"], &env).await;
    assert_eq!(code, 0, "a truncated scan still succeeds honestly: {err}");
    let listing: Value = serde_json::from_str(&out).expect("one JSON document");
    assert_eq!(listing["truncated"], json!(true), "{listing}");
    assert_eq!(listing["next_cursor"], json!("cursor-5"), "{listing}");
    let items = listing["items"].as_array().expect("items array");
    assert_eq!(
        items.len(),
        5,
        "the client-side filter keeps external rows only: {listing}"
    );
    assert!(
        items
            .iter()
            .all(|row| row["id"].as_str().is_some_and(|id| id.starts_with("ext-"))),
        "{listing}"
    );
    assert!(
        err.contains("warning: stopped after 5 pages") && err.contains("--after cursor-5"),
        "the truncation warning must name the continuation cursor: {err}"
    );
    server.verify().await;
    let received = server.received_requests().await.expect("requests");
    assert_eq!(received.len(), 5, "the ceiling is five pages, never a sixth");
    assert!(
        !received.iter().any(|request| {
            request
                .url
                .path_and_query()
                .and_then(|path_and_query| path_and_query.query())
                .is_some_and(|query| query.contains("cursor-5"))
        }),
        "the reported cursor must not be followed in the same scan"
    );
}

#[tokio::test]
async fn registered_list_after_continues_from_the_reported_cursor() {
    let server = MockServer::start().await;
    // Only the continuation page exists: a scan that restarted from zero
    // would hit an unmatched request and fail.
    Mock::given(method("GET"))
        .and(path("/api/v1/workspaces"))
        .and(query_param("limit", "200"))
        .and(query_param("after", "cursor-5"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": [external_row("ext-6", "metal-6")],
        })))
        .expect(1)
        .mount(&server)
        .await;

    let (_dir, env) = remote_env(&server).await;
    let (code, out, err) = run(
        &["external-workspaces", "list", "--after", "cursor-5", "-o", "json"],
        &env,
    )
    .await;
    assert_eq!(code, 0, "continuation failed: {err}");
    let listing: Value = serde_json::from_str(&out).expect("one JSON document");
    assert_eq!(listing["truncated"], json!(false), "{listing}");
    assert_eq!(listing["next_cursor"], Value::Null, "{listing}");
    assert_eq!(listing["items"].as_array().expect("items").len(), 1);
    assert!(
        !err.contains("warning:"),
        "a completed scan must not warn: {err}"
    );
    server.verify().await;
    let received = server.received_requests().await.expect("requests");
    assert_eq!(
        received.len(),
        1,
        "the continuation starts exactly where the truncation stopped"
    );
}

/// Mount the shared resolution legs (`GET /organizations`,
/// `GET /templates?organization=org-1`) for create-flow tests.
async fn mount_create_resolution(server: &MockServer, template_name: &str) {
    Mock::given(method("GET"))
        .and(path("/api/v1/organizations"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!([{ "id": "org-1", "name": "default" }])),
        )
        .expect(1)
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v1/templates"))
        .and(query_param("organization", "org-1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": [{ "id": "tpl-1", "name": template_name, "organization_id": "org-1" }],
        })))
        .expect(1)
        .mount(server)
        .await;
}

async fn mount_succeeded_build(server: &MockServer, logs: Value) {
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/builds/{BUILD_ID}")))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({ "id": BUILD_ID, "job": { "status": "succeeded" } })),
        )
        .up_to_n_times(2)
        .expect(2)
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/builds/{BUILD_ID}/logs")))
        .and(query_param("follow", "false"))
        .and(query_param("after", "0"))
        .respond_with(ResponseTemplate::new(200).set_body_json(logs))
        .expect(1)
        .mount(server)
        .await;
}

#[tokio::test]
async fn registered_create_runs_the_full_sequence_and_prints_instructions() {
    let server = MockServer::start().await;
    mount_create_resolution(&server, "metal").await;
    Mock::given(method("POST"))
        .and(path("/api/v1/workspaces"))
        .and(body_json(json!({
            "name": "metal-1",
            "template_id": "tpl-1",
            "parameters": [],
        })))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "id": WORKSPACE_ID,
            "name": "metal-1",
            "latest_build": { "id": BUILD_ID },
        })))
        .expect(1)
        .mount(&server)
        .await;
    mount_succeeded_build(
        &server,
        json!([{ "id": 1, "output": "external agent prepared" }]),
    )
    .await;
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/workspaces/{WORKSPACE_ID}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(workspace_view()))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(credentials_path()))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "command": format!("curl -fsSL https://ctl.example/init | sh -s -- --token {INSTALL_TOKEN}"),
            "agent_token": INSTALL_TOKEN,
        })))
        .expect(1)
        .mount(&server)
        .await;

    let (_dir, env) = remote_env(&server).await;
    let (code, out, err) = run(
        &["external-workspaces", "create", "metal-1", "--template", "metal"],
        &env,
    )
    .await;
    assert_eq!(code, 0, "create failed: {err}");
    // Gate-75 template resolution -> ordinary POST /workspaces -> shared
    // build wait -> canonical re-read -> credentials, in that order.
    let received = server.received_requests().await.expect("requests");
    let paths: Vec<String> = received
        .iter()
        .map(|request| request.url.path().to_owned())
        .collect();
    assert_eq!(
        paths,
        vec![
            "/api/v1/organizations".to_owned(),
            "/api/v1/templates".to_owned(),
            "/api/v1/workspaces".to_owned(),
            format!("/api/v1/builds/{BUILD_ID}"),
            format!("/api/v1/builds/{BUILD_ID}/logs"),
            format!("/api/v1/builds/{BUILD_ID}"),
            format!("/api/v1/workspaces/{WORKSPACE_ID}"),
            credentials_path(),
        ],
        "the registered create must drive the exact shared sequence"
    );
    assert!(
        out.contains("external agent prepared"),
        "build logs must follow: {out}"
    );
    assert!(out.contains("To attach the external agent"), "{out}");
    assert!(out.contains(&format!("--token {INSTALL_TOKEN}")), "{out}");
    assert!(
        err.contains("treat them like passwords"),
        "create's token answer carries the secret-bearing stderr note: {err}"
    );
    server.verify().await;
}

#[tokio::test]
async fn registered_create_no_wait_prints_pointer_without_credential_calls() {
    let server = MockServer::start().await;
    mount_create_resolution(&server, "metal").await;
    Mock::given(method("POST"))
        .and(path("/api/v1/workspaces"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "id": WORKSPACE_ID,
            "name": "metal-1",
            "latest_build": { "id": BUILD_ID },
        })))
        .expect(1)
        .mount(&server)
        .await;

    let (_dir, env) = remote_env(&server).await;
    let (code, out, err) = run(
        &[
            "external-workspaces",
            "create",
            "metal-1",
            "--template",
            "metal",
            "--no-wait",
        ],
        &env,
    )
    .await;
    assert_eq!(code, 0, "--no-wait must succeed on the enqueue: {err}");
    assert!(out.contains("latest_build"), "the create echo prints: {out}");
    assert!(
        err.contains("agent-instructions metal-1"),
        "--no-wait must point at the follow-up: {err}"
    );
    let received = server.received_requests().await.expect("requests");
    let workspace_view_path = format!("/api/v1/workspaces/{WORKSPACE_ID}");
    assert!(
        !received.iter().any(|request| {
            let path = request.url.path();
            path.contains("/external-agent/")
                || path.contains("/builds/")
                || path == workspace_view_path.as_str()
        }),
        "--no-wait never waits, re-reads, or asks for credentials"
    );
}

#[tokio::test]
async fn registered_create_refuses_after_build_when_the_template_is_not_external() {
    // The create is honest after the fact: the build succeeded but carries
    // no external agent, so the refusal names the template problem and no
    // credential call happens.
    let server = MockServer::start().await;
    mount_create_resolution(&server, "plain").await;
    Mock::given(method("POST"))
        .and(path("/api/v1/workspaces"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "id": WORKSPACE_ID,
            "name": "plain-1",
            "latest_build": { "id": BUILD_ID },
        })))
        .expect(1)
        .mount(&server)
        .await;
    mount_succeeded_build(&server, json!([])).await;
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/workspaces/{WORKSPACE_ID}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": WORKSPACE_ID,
            "name": "plain-1",
            "latest_build": { "id": BUILD_ID, "resources": [] },
        })))
        .expect(1)
        .mount(&server)
        .await;

    let (_dir, env) = remote_env(&server).await;
    let (code, out, err) = run(
        &[
            "external-workspaces",
            "create",
            "plain-1",
            "--template",
            "plain",
        ],
        &env,
    )
    .await;
    assert_eq!(
        code, 1,
        "a non-external template must refuse honestly: {out}"
    );
    assert!(err.contains("no external agent"), "{err}");
    assert!(err.contains("libredev_external_agent"), "{err}");
    let received = server.received_requests().await.expect("requests");
    assert!(
        !received
            .iter()
            .any(|request| request.url.path().contains("/external-agent/")),
        "the refusal must not spend a credential request"
    );
}

// ---------------------------------------------------------------------------
// Module-declaration and client-registration invariants
// ---------------------------------------------------------------------------

#[test]
fn no_duplicate_module_declarations_in_cli_lib() {
    let source = include_str!("../src/lib.rs");
    for declaration in ["pub mod prebuilds;", "pub mod external_workspaces;"] {
        assert_eq!(
            source.matches(declaration).count(),
            1,
            "{declaration} must appear exactly once"
        );
    }
    // The handoff allows `mod` or `pub mod` for the module "matching the
    // surrounding style"; the CLI crate's style is uniformly `pub mod`, and
    // `pub mod` is required anyway because the public Command variant names
    // its pub args type. Pin the chosen spelling and the module's position.
    let experiments = source
        .find("pub mod experiments;")
        .expect("experiments module");
    let external = source
        .find("pub mod external_workspaces;")
        .expect("external-workspaces module");
    assert!(
        experiments < external,
        "the module list stays alphabetical"
    );
    // The binary's thin wrapper declares no modules at all.
    let main = include_str!("../src/main.rs");
    assert!(!main.contains("prebuilds"), "main.rs must stay a thin wrapper");
    assert!(
        !main.contains("external_workspaces"),
        "main.rs must stay a thin wrapper"
    );
}

#[test]
fn client_registration_is_unchanged_by_this_lane() {
    // Gates 91/92 ride the already-registered typed client surfaces
    // (`endpoints.rs` owns put_prebuild_reconciliation, `external_agent.rs`
    // owns the credentials route). This lane made no client crate edit; pin
    // that the CLI domain modules never leaked into the client crate.
    let source = include_str!("../../libredev-client/src/lib.rs");
    for declaration in ["pub mod endpoints;", "pub mod external_agent;"] {
        assert_eq!(
            source.matches(declaration).count(),
            1,
            "{declaration} must appear exactly once"
        );
    }
    for foreign in ["mod prebuilds;", "mod external_workspaces;"] {
        assert!(
            !source.contains(foreign),
            "{foreign} belongs to the CLI crate only"
        );
    }
}

#[test]
fn instruction_type_carries_no_debug_derive() {
    // The external-workspaces Instruction embeds install credentials and
    // must never leak them through a derived Debug (the client-side
    // ExternalAgentCredentials already redacts command and token).
    let module = include_str!("../src/external_workspaces.rs");
    let start = module
        .find("struct Instruction {")
        .expect("the instruction type exists");
    let preceding = &module[..start];
    let window = &preceding[preceding.len().saturating_sub(240)..];
    assert!(
        !window.contains("#[derive"),
        "Instruction must stay Debug-free so credentials cannot ride a formatted error: {window}"
    );
}
