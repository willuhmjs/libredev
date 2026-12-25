//! CLI integration tests: parse goldens, precedence, session store,
//! exit codes, `config-ssh` golden block, and login/whoami against a mock
//! control plane.

use std::path::Path;

use clap::Parser as _;
use libredev_cli::Env;
use libredev_cli::cli::{Cli, Command};
use serde_json::{Value, json};
use wiremock::matchers::{
    body_json, body_partial_json, header, method, path, query_param, query_param_is_missing,
};
use wiremock::{Mock, MockServer, ResponseTemplate};

const GOLDEN_BLOCK: &str = include_str!("golden/ssh_config_block.txt");
const ORG_ID: &str = "01890a5c-45d7-7e89-8f3a-bcf4c924f301";
const TEMPLATE_ID: &str = "01890a5c-45d7-7e89-8f3a-bcf4c924f302";
const WORKSPACE_ID: &str = "01890a5c-45d7-7e89-8f3a-bcf4c924f303";
const USER_ID: &str = "01890a5c-45d7-7e89-8f3a-bcf4c924f304";
const GROUP_ID: &str = "01890a5c-45d7-7e89-8f3a-bcf4c924f305";
const OTHER_USER_ID: &str = "01890a5c-45d7-7e89-8f3a-bcf4c924f306";
const NEW_USER_ID: &str = "01890a5c-45d7-7e89-8f3a-bcf4c924f307";
const BUILD_ID: &str = "01890a5c-45d7-7e89-8f3a-bcf4c924f310";
const STOP_BUILD_ID: &str = "01890a5c-45d7-7e89-8f3a-bcf4c924f311";
const START_BUILD_ID: &str = "01890a5c-45d7-7e89-8f3a-bcf4c924f314";
const ACTIVE_VERSION_ID: &str = "01890a5c-45d7-7e89-8f3a-bcf4c924f312";
const OLD_VERSION_ID: &str = "01890a5c-45d7-7e89-8f3a-bcf4c924f313";

/// Drive `execute` with a synthetic binary name so clap treats argv
/// correctly.
async fn run(argv: &[&str], env: &Env) -> (i32, String, String) {
    let mut full = vec!["libredev".to_string()];
    full.extend(argv.iter().map(|s| (*s).to_string()));
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = libredev_cli::execute(full, env, &mut out, &mut err).await;
    (
        code,
        String::from_utf8(out).expect("stdout is UTF-8"),
        String::from_utf8(err).expect("stderr is UTF-8"),
    )
}

async fn run_stringy(argv: &[String], env: &Env) -> (i32, String, String) {
    let mut full = vec!["libredev".to_owned()];
    full.extend_from_slice(argv);
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = libredev_cli::execute(full, env, &mut out, &mut err).await;
    (
        code,
        String::from_utf8(out).expect("stdout is UTF-8"),
        String::from_utf8(err).expect("stderr is UTF-8"),
    )
}

async fn run_with_stdin(argv: &[&str], env: &Env, stdin: &str) -> (i32, String, String) {
    let mut full = vec!["libredev".to_string()];
    full.extend(argv.iter().map(|argument| (*argument).to_string()));
    let mut input = std::io::Cursor::new(stdin.as_bytes().to_vec());
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code =
        libredev_cli::execute_with_input(full, env, &mut input, false, &mut out, &mut err).await;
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
        .with("LIBREDEV_ORGANIZATION", ORG_ID)
        .with("LIBREDEV_CONFIG_DIR", config_dir.to_str().unwrap())
}

async fn mount_current_user(
    server: &MockServer,
    id: &str,
    username: &str,
    expected: u64,
) {
    Mock::given(method("GET"))
        .and(path("/api/v1/users/me"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({
                "id": id,
                "username": username,
                "organization": ORG_ID,
            })),
        )
        .expect(expected)
        .mount(server)
        .await;
}

/// A throwaway self-signed CA PEM for `--client-tls-ca-file` fixtures (the
/// same rcgen shape the notify/mesh TLS suites use).
fn test_ca_pem() -> String {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).expect("P-384 key");
    let mut params = rcgen::CertificateParams::new(vec!["cli-test-ca".to_owned()]).expect("CA params");
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "cli-test-ca");
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params.self_signed(&key).expect("self-signed CA").pem()
}

fn parse(argv: &[&str]) -> Cli {
    Cli::try_parse_from(argv).unwrap_or_else(|e| panic!("failed to parse {argv:?}: {e}"))
}

/// Mount the two terminal status reads and the final log page used by the
/// lifecycle wait-and-drain path.
async fn mount_build_completion(
    server: &MockServer,
    build_id: &str,
    status: &str,
    error: Option<&str>,
    logs: Value,
) {
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/builds/{build_id}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": build_id,
            "job": { "status": status, "error": error }
        })))
        .expect(2)
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/builds/{build_id}/logs")))
        .and(query_param("follow", "false"))
        .and(query_param("after", "0"))
        .respond_with(ResponseTemplate::new(200).set_body_json(logs))
        .expect(1)
        .mount(server)
        .await;
}

#[test]
#[expect(clippy::too_many_lines, reason = "argv golden table")]
fn parse_goldens_cover_every_group() {
    let cases: Vec<Vec<&str>> = vec![
        vec!["login", "https://dev.example.com", "--token", "ldv_pat_x"],
        vec!["logout"],
        vec!["whoami"],
        vec!["ws", "ls"],
        vec!["workspace", "list", "--output", "json"],
        vec![
            "ws",
            "create",
            "dev",
            "--template",
            "base",
            "--var",
            "region=eu",
            "--no-wait",
        ],
        vec!["ws", "start", "alice/dev", "--no-wait"],
        vec!["ws", "stop", "alice/dev"],
        vec!["ws", "restart", "dev"],
        vec!["ws", "delete", "dev", "--yes"],
        vec!["ws", "rm", "dev", "--orphan"],
        vec!["ws", "update", "dev"],
        vec!["ws", "watch", "dev"],
        vec!["ws", "watch", "dev", "--interval", "5"],
        vec!["ws", "rename", "dev", "dev2"],
        vec!["ws", "autoupdate", "dev", "always"],
        vec!["ws", "autoupdate", "dev", "--always"],
        vec!["ws", "autoupdate", "dev", "--never"],
        vec!["ws", "open", "dev", "--editor", "vscode"],
        vec!["ws", "logs", "dev", "--follow"],
        vec!["ws", "show", "dev", "-o", "json"],
        vec!["ws", "state", "dev"],
        vec!["ws", "schedule", "dev", "--hours", "12"],
        vec!["ws", "schedule", "dev", "--extend", "90m"],
        vec!["ws", "favorite", "dev"],
        vec!["ws", "unfavorite", "dev"],
        vec!["ws", "ls", "--favorites"],
        vec!["ws", "ls", "--favorites", "-o", "json"],
        vec!["ws", "share", "dev", "--user", "bob"],
        vec!["templates", "init", "./tpl"],
        vec!["templates", "create", "base", "--directory", "./tpl"],
        vec!["templates", "push", "base", "--var", "k=v"],
        vec!["templates", "ls"],
        vec!["templates", "plan", "./tpl"],
        vec!["templates", "pull", "base", "./out"],
        vec!["templates", "delete", "base", "-y"],
        vec!["templates", "presets", "base"],
        vec!["templates", "presets", "base", "--template-version", "v2"],
        vec!["templates", "versions", "ls", "base"],
        vec!["templates", "versions", "promote", "base", "v3"],
        vec!["templates", "modify", "base", "--description", "d"],
        vec!["ports", "ls", "dev"],
        vec!["ports", "forward", "dev", "--tcp", "8080:8080"],
        vec![
            "port-forward",
            "dev",
            "--tcp",
            "8080:8080",
            "--tcp",
            "[::1]:5353:9999",
            "--agent",
            "main",
        ],
        vec!["pf", "dev", "--tcp", "1:2"],
        vec![
            "config-ssh",
            "--dry-run",
            "--ssh-host-prefix",
            "ld-",
            "--wait",
            "yes",
            "-o",
            "ForwardAgent=no",
        ],
        vec![
            "config-ssh",
            "--no-wildcard",
            "--include",
            "/tmp/ld_config",
            "--yes",
        ],
        vec![
            "ssh",
            "libredev-dev",
            "--stdio",
            "--ssh-host-prefix",
            "libredev-",
        ],
        vec!["ping", "dev"],
        vec!["speedtest", "dev"],
        vec!["netcheck"],
        vec!["tokens", "ls", "--all"],
        vec!["tokens", "ls", "--json", "--column", "name"],
        vec!["tokens", "scopes"],
        vec!["tokens", "scopes", "--json"],
        vec![
            "tokens",
            "create",
            "ci",
            "--lifetime",
            "720h",
            "--scope",
            "application",
        ],
        vec![
            "tokens",
            "ls",
            "--all",
            "--kind",
            "pat",
            "--hide-expired",
            "--hide-revoked",
        ],
        vec!["tokens", "view", "ci"],
        vec!["tokens", "revoke", "ci"],
        vec![
            "tokens",
            "create",
            "ci",
            "--allowed-resource",
            "22222222-2222-4222-8222-222222222222",
            "--allowed-resource",
            "33333333-3333-4333-8333-333333333333",
            "--user",
            "ada",
        ],
        vec!["tokens", "revoke", "ci", "--user", "ada"],
        vec!["tokens", "revoke", "--all", "--user", "ada"],
        vec!["users", "ls"],
        vec!["users", "ls", "--service-account"],
        vec!["users", "create", "bob", "--email", "b@e.dev"],
        vec!["users", "create", "ci", "--service-account"],
        vec!["users", "show", "bob"],
        vec!["users", "edit", "bob", "--role", "auditor"],
        vec!["users", "edit-roles", "bob", "--role", "member:acme"],
        vec!["users", "passwd", "bob"],
        vec!["users", "suspend", "bob"],
        vec!["groups", "ls"],
        vec!["groups", "create", "platform"],
        vec!["groups", "update", "platform", "--display-name", "Platform"],
        vec!["groups", "members", "add", "platform", "--user", "bob"],
        vec!["permissions", "check", "create", "workspace"],
        vec!["organizations", "list"],
        vec!["organizations", "members", "ls", "acme"],
        vec!["roles", "ls"],
        vec![
            "roles",
            "create",
            "reader",
            "--grant",
            "allow:template:read",
        ],
        vec![
            "roles",
            "update",
            "reader",
            "--display-name",
            "Reader",
            "--clear-grants",
        ],
        vec!["roles", "delete", "reader"],
        vec!["policies", "create", "p1", "--action", "readWorkspace"],
        vec!["secrets", "ls"],
        vec!["secrets", "create", "gh_token", "--value-stdin"],
        vec!["notifications", "pause"],
        vec!["notifications", "resume"],
        vec!["notifications", "test"],
        vec!["notifications", "custom", "hi", "there"],
        vec!["audit", "ls", "-o", "json"],
        vec!["insights", "ls"],
        vec!["edge", "run", "--listen-address", "0.0.0.0:4444"],
        vec![
            "workspace-proxies",
            "update",
            "eu-west",
            "--display-name",
            "West",
        ],
        vec!["workspace-proxies", "rotate-token", "eu-west"],
        vec!["provisioner", "run", "--key", "ldv_pr_x", "--name", "tf"],
        vec!["provisioner", "ls"],
        vec![
            "provisioner",
            "jobs",
            "--kind",
            "workspace_build",
            "--status",
            "pending",
            "-o",
            "json",
        ],
        vec![
            "provisioner",
            "cancel",
            "018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a55",
        ],
        vec![
            "provisioner",
            "daemon",
            "--server-url",
            "grpc://127.0.0.1:50051",
            "--token-stdin",
            "--name",
            "tf",
            "--provisioner",
            "terraform",
            "--organization",
            "default",
            "--tags",
            "region=eu",
        ],
        vec!["migrate", "from-coder", "--legacy-password-verifier"],
        vec!["migrate", "up"],
        vec!["migrate", "down", "--pg-connection-url", "postgresql://x"],
        vec!["update"],
        vec!["version", "-o", "json"],
        vec!["completion", "bash"],
        vec![
            "server",
            "--http-address",
            "0.0.0.0:3001",
            "--write-config",
            "-",
        ],
        vec!["server", "--debug-options"],
        vec![
            "server",
            "--config",
            "/etc/libredev.toml",
            "--postgres-url",
            "postgres://x",
            "--access-url",
            "https://a.dev",
        ],
        vec![
            "server",
            "create-admin-user",
            "--username",
            "admin",
            "--email",
            "a@b.c",
            "--password",
            "hunter2",
        ],
        vec!["server", "healthcheck"],
        vec!["server", "migrate"],
        vec![
            "--url",
            "https://x.dev",
            "--token",
            "ldv_at_z",
            "--global-config",
            "/tmp/ld",
            "--header",
            "a=b",
            "-vv",
            "whoami",
        ],
        // Global flags repeat after the subcommand (ProxyCommand contract).
        vec!["ws", "ls", "--url", "https://x.dev"],
    ];
    for argv in cases {
        let mut full = vec!["libredev"];
        full.extend(argv);
        let _ = parse(&full);
    }
}

#[test]
fn ws_alias_and_hidden_verbs() {
    assert!(matches!(
        parse(&["libredev", "ws", "ls"]).command,
        Command::Workspace(_)
    ));
    assert!(matches!(
        parse(&["libredev", "workspace", "ls"]).command,
        Command::Workspace(_)
    ));
    let root = Cli::command_tree();
    let find = |name: &str| root.get_subcommands().find(|c| c.get_name() == name);
    assert!(find("ssh").is_some_and(clap::Command::is_hide_set));
    assert!(find("migrate").is_some_and(clap::Command::is_hide_set));
    let workspace = find("workspace").expect("workspace group");
    assert!(!workspace.is_hide_set());
    assert!(workspace.get_visible_aliases().any(|a| a == "ws"));
    let server = find("server").expect("server group");
    let server_subs: Vec<&clap::Command> = server.get_subcommands().collect();
    assert!(
        server_subs
            .iter()
            .any(|c| c.get_name() == "healthcheck" && c.is_hide_set())
    );
    assert!(
        server_subs
            .iter()
            .any(|c| c.get_name() == "create-admin-user" && !c.is_hide_set())
    );
}

#[test]
fn no_license_command_ever() {
    fn walk(command: &mut clap::Command, path: &str) {
        for sub in command.get_subcommands_mut() {
            let name = sub.get_name().to_owned();
            let full = format!("{path} {name}");
            assert!(!name.contains("license"), "forbidden command {full} exists");
            let help = sub.render_long_help().to_string();
            assert!(
                !help.to_lowercase().contains("license"),
                "forbidden word 'license' in help for {full}"
            );
            walk(sub, &full);
        }
    }
    let mut root = Cli::command_tree();
    walk(&mut root, "libredev");
    assert!(
        !root
            .render_long_help()
            .to_string()
            .to_lowercase()
            .contains("license")
    );
}

#[test]
fn server_flags_mirror_config_engine_names() {
    for flag in libredev_config::flag_names() {
        parse(&["libredev", "server", &format!("--{flag}"), "value"]);
    }
    let mut root = Cli::command_tree();
    let help = root
        .find_subcommand_mut("server")
        .expect("server subcommand")
        .render_long_help()
        .to_string();
    for flag in libredev_config::flag_names() {
        assert!(
            help.contains(&format!("--{flag}")),
            "server help missing --{flag}"
        );
    }
    assert!(help.contains("--write-config"));
}

#[tokio::test]
async fn usage_errors_exit_two() {
    for argv in [
        vec!["definitely-not-a-command"],
        vec!["ws", "not-a-verb"],
        vec!["tokens", "create", "--lifetime"],
        vec!["tokens", "ls", "--kind", "bogus"],
        vec!["tokens", "revoke", "--all"],
        vec![],
    ] {
        let (code, out, err) = run(&argv, &Env::default()).await;
        assert_eq!(code, 2, "argv {argv:?} should be a usage error");
        assert!(out.is_empty(), "usage error wrote stdout: {out}");
        assert!(!err.is_empty(), "usage error did not write stderr");
    }
}

#[tokio::test]
async fn clap_help_and_version_use_stdout() {
    for argv in [vec!["--help"], vec!["--version"]] {
        let (code, out, err) = run(&argv, &Env::default()).await;
        assert_eq!(code, 0, "argv {argv:?}: {err}");
        assert!(!out.is_empty(), "argv {argv:?} did not write stdout");
        assert!(err.is_empty(), "argv {argv:?} wrote stderr: {err}");
    }
}

#[tokio::test]
async fn version_json_shape() {
    let build = libredev_common::buildinfo::BuildInfo::current();
    let (code, out, _) = run(&["version", "-o", "json"], &Env::default()).await;
    assert_eq!(code, 0);
    let value: serde_json::Value = serde_json::from_str(&out).expect("version json");
    assert_eq!(value["version"], json!(build.version));
    assert_eq!(value["commit"], json!(build.commit));
    assert_eq!(value["os"], json!(build.target_os));
    assert_eq!(value["arch"], json!(build.target_arch));
    let (code, out, _) = run(&["version"], &Env::default()).await;
    assert_eq!(code, 0);
    assert!(out.contains("libredev v"));
}

#[tokio::test]
async fn deferred_verbs_are_handled_errors() {
    let (code, _, err) = run(&["migrate", "from-coder"], &Env::default()).await;
    assert_eq!(code, 1);
    assert!(err.contains("migrate from-coder"), "stderr: {err}");
    let (code, _, err) = run(&["update"], &Env::default()).await;
    assert_eq!(code, 1);
    assert!(err.contains("update"), "stderr: {err}");

    // `server migrate` is wired to the real runner; without any database
    // URL it must fail naming the ways to provide one, never claim success.
    let dir = tempfile::tempdir().unwrap();
    let empty_config = dir.path().join("empty.toml");
    std::fs::write(&empty_config, "").unwrap();
    let (code, out, err) = run(
        &[
            "server",
            "--config",
            empty_config.to_str().unwrap(),
            "migrate",
        ],
        &Env::default(),
    )
    .await;
    assert_eq!(code, 1);
    assert!(out.is_empty(), "stdout: {out}");
    assert!(err.contains("LIBREDEV_PG_CONNECTION_URL"), "stderr: {err}");

    // Same honesty for the hidden direct verbs.
    let (code, out, err) = run(&["migrate", "up"], &Env::default()).await;
    assert_eq!(code, 1);
    assert!(out.is_empty(), "stdout: {out}");
    assert!(err.contains("--pg-connection-url"), "stderr: {err}");
    let (code, out, err) = run(
        &[
            "migrate",
            "down",
            "--pg-connection-url",
            "postgresql://u@127.0.0.1:1/nope",
        ],
        &Env::default(),
    )
    .await;
    assert_eq!(code, 1);
    assert!(out.is_empty(), "stdout: {out}");
    assert!(err.starts_with("error:"), "stderr: {err}");
}

#[tokio::test]
async fn server_write_config_respects_precedence() {
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("libredev.toml");
    std::fs::write(&config_path, "http_address = \"7.7.7.7:3999\"\n").unwrap();
    let env = Env::default().with("LIBREDEV_HTTP_ADDRESS", "5.5.5.5:3998");

    // flag beats file (and env).
    let (code, out, err) = run(
        &[
            "server",
            "--http-address",
            "9.9.9.9:3001",
            "--config",
            config_path.to_str().unwrap(),
            "--write-config",
            "-",
        ],
        &env,
    )
    .await;
    assert_eq!(code, 0, "stderr: {err}");
    assert!(
        out.contains("http_address = \"9.9.9.9:3001\""),
        "out: {out}"
    );

    // file beats default.
    let (code, out, _) = run(
        &[
            "server",
            "--config",
            config_path.to_str().unwrap(),
            "--write-config",
            "-",
        ],
        &Env::default(),
    )
    .await;
    assert_eq!(code, 0);
    assert!(out.contains("http_address = \"7.7.7.7:3999\""));

    // env beats file.
    let (code, out, _) = run(
        &[
            "server",
            "--config",
            config_path.to_str().unwrap(),
            "--write-config",
            "-",
        ],
        &env,
    )
    .await;
    assert_eq!(code, 0);
    assert!(out.contains("http_address = \"5.5.5.5:3998\""));

    // default lands on port 3001 (spec 31 F7).
    let (code, out, _) = run(&["server", "--write-config", "-"], &Env::default()).await;
    assert_eq!(code, 0);
    assert!(
        out.contains("3001"),
        "default port must be 3001; out: {out}"
    );

    // --write-config to a file works too.
    let out_path = dir.path().join("resolved.toml");
    let (code, out, _) = run(
        &["server", "--write-config", out_path.to_str().unwrap()],
        &Env::default(),
    )
    .await;
    assert_eq!(code, 0);
    assert!(out.contains("Wrote resolved config"));
    let written = std::fs::read_to_string(&out_path).unwrap();
    assert!(written.contains("3001"));

    // Client and pass-through variables reach the same loader without being
    // mistaken for server overrides, while misspellings remain visible to it.
    let pass_through = Env::default()
        .with("LIBREDEV_WORKSPACE_NAME", "dev")
        .with("LIBREDEV_INTERNAL_FUTURE", "value");
    let (code, _, err) = run(&["server", "--write-config", "-"], &pass_through).await;
    assert_eq!(code, 0, "stderr: {err}");

    let unknown = Env::default().with("LIBREDEV_HTTP_ADDRES", "127.0.0.1:3001");
    let (code, out, err) = run(&["server", "--write-config", "-"], &unknown).await;
    assert_eq!(code, 1);
    assert!(out.is_empty(), "stdout: {out}");
    assert!(
        err.contains("unknown environment variable LIBREDEV_HTTP_ADDRES"),
        "stderr: {err}"
    );
}

#[tokio::test]
async fn context_precedence_flag_env_file() {
    let dir = tempfile::tempdir().unwrap();
    let store = libredev_cli::session::SessionStore::new(dir.path());
    store
        .save_url(&"https://file.example.com".parse().unwrap())
        .unwrap();
    store.save_token("file-token").unwrap();

    let base_env = Env::default().with("LIBREDEV_CONFIG_DIR", dir.path().to_str().unwrap());

    // File layer alone.
    let cli = parse(&["libredev", "whoami"]);
    let ctx = libredev_cli::Context::resolve(&cli.global, &base_env).unwrap();
    assert_eq!(
        ctx.url.unwrap().as_str().trim_end_matches('/'),
        "https://file.example.com"
    );
    assert_eq!(ctx.token.as_deref(), Some("file-token"));

    // Env beats file.
    let env = base_env
        .clone()
        .with("LIBREDEV_URL", "https://env.example.com")
        .with("LIBREDEV_SESSION_TOKEN", "env-token");
    let ctx = libredev_cli::Context::resolve(&cli.global, &env).unwrap();
    assert_eq!(
        ctx.url.unwrap().as_str().trim_end_matches('/'),
        "https://env.example.com"
    );
    assert_eq!(ctx.token.as_deref(), Some("env-token"));

    // Flag beats env.
    let cli = parse(&[
        "libredev",
        "--url",
        "https://flag.example.com",
        "--token",
        "flag-token",
        "whoami",
    ]);
    let ctx = libredev_cli::Context::resolve(&cli.global, &env).unwrap();
    assert_eq!(
        ctx.url.unwrap().as_str().trim_end_matches('/'),
        "https://flag.example.com"
    );
    assert_eq!(ctx.token.as_deref(), Some("flag-token"));

    // --global-config flag beats LIBREDEV_CONFIG_DIR env.
    let other = tempfile::tempdir().unwrap();
    let cli = parse(&[
        "libredev",
        "--global-config",
        other.path().to_str().unwrap(),
        "whoami",
    ]);
    let ctx = libredev_cli::Context::resolve(&cli.global, &base_env).unwrap();
    assert_eq!(ctx.global_config_dir, other.path());

    let env = base_env
        .clone()
        .with("LIBREDEV_HEADER", "x-api-key=secret")
        .with("LIBREDEV_HEADER_COMMAND", "echo tok");
    let cli = parse(&["libredev", "whoami"]);
    let ctx = libredev_cli::Context::resolve(&cli.global, &env).unwrap();
    assert_eq!(
        ctx.headers,
        vec![("x-api-key".to_string(), "secret".to_string())]
    );
    assert_eq!(ctx.proxy_headers, vec!["x-api-key=secret"]);
    assert_eq!(ctx.header_command.as_deref(), Some("echo tok"));
}

#[test]
fn session_roundtrip_with_permissions() {
    let dir = tempfile::tempdir().unwrap();
    let store = libredev_cli::session::SessionStore::new(dir.path().join("ld"));
    store.save_token("ldv_at_secret").unwrap();
    store
        .save_url(&"http://127.0.0.1:3001".parse().unwrap())
        .unwrap();
    store.save_organization("acme").unwrap();

    let loaded = store.load().unwrap();
    assert_eq!(loaded.token.as_deref(), Some("ldv_at_secret"));
    assert_eq!(
        loaded.url.unwrap().as_str().trim_end_matches('/'),
        "http://127.0.0.1:3001"
    );
    assert_eq!(loaded.organization.as_deref(), Some("acme"));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        for name in ["session", "url", "organization"] {
            let mode = std::fs::metadata(store.path(name))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600, "{name} must be 0600");
        }
        let dir_mode = std::fs::metadata(store.dir()).unwrap().permissions().mode();
        assert_eq!(dir_mode & 0o777, 0o750, "store dir must be 0750");
    }

    // Logout drops the token but keeps url/organization.
    store.delete_token().unwrap();
    let loaded = store.load().unwrap();
    assert!(loaded.token.is_none());
    assert!(loaded.url.is_some());
}

#[tokio::test]
async fn config_ssh_dry_run_matches_spec_golden() {
    let (code, out, err) = run(
        &[
            "--global-config",
            "/Users/me/.libredev",
            "config-ssh",
            "--dry-run",
            "--libredev-binary-path",
            "/usr/local/bin/libredev",
        ],
        &Env::default(),
    )
    .await;
    assert_eq!(code, 0, "stderr: {err}");
    assert_eq!(out, GOLDEN_BLOCK);
}

#[tokio::test]
async fn config_ssh_writes_replaces_and_includes() {
    let dir = tempfile::tempdir().unwrap();
    let ssh_path = dir.path().join(".ssh").join("config");
    std::fs::create_dir_all(ssh_path.parent().unwrap()).unwrap();
    std::fs::write(&ssh_path, "Host personal\n  User me\n").unwrap();

    let base = vec![
        "--global-config".to_string(),
        "/Users/me/.libredev".to_string(),
        "config-ssh".to_string(),
        "--ssh-config-file".to_string(),
        ssh_path.to_str().unwrap().to_string(),
        "--libredev-binary-path".to_string(),
        "/usr/local/bin/libredev".to_string(),
    ];
    let (code, _, err) = run_stringy(&base, &Env::default()).await;
    assert_eq!(code, 0, "stderr: {err}");
    let text = std::fs::read_to_string(&ssh_path).unwrap();
    assert!(text.starts_with("Host personal\n  User me\n"));
    assert!(text.contains(GOLDEN_BLOCK.trim_end()));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&ssh_path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        let dir_mode = std::fs::metadata(ssh_path.parent().unwrap())
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(dir_mode & 0o777, 0o700);
    }

    // Second run replaces the block in place; exactly one block remains.
    let before = std::fs::read(&ssh_path).unwrap();
    let (code, _, err) = run_stringy(&base, &Env::default()).await;
    assert_eq!(code, 0, "stderr: {err}");
    let text = std::fs::read_to_string(&ssh_path).unwrap();
    assert_eq!(text.matches("START-LIBREDEV").count(), 1);
    assert_eq!(std::fs::read(&ssh_path).unwrap(), before);

    // Include mode: block lives in the managed file, Include line on top.
    let include_path = dir.path().join(".ssh").join("libredev_config");
    let ssh2 = dir.path().join(".ssh").join("config2");
    std::fs::write(&ssh2, "Host other\n  User you\n").unwrap();
    let mut with_include = base.clone();
    let ssh2_idx = with_include
        .iter()
        .position(|a| a == ssh_path.to_str().unwrap())
        .expect("ssh config path arg");
    with_include[ssh2_idx] = ssh2.to_str().unwrap().to_owned();
    with_include.extend([
        "--include".to_string(),
        include_path.to_str().unwrap().to_string(),
        "--ssh-host-prefix".to_string(),
        "ld-".to_string(),
    ]);
    let (code, _, err) = run_stringy(&with_include, &Env::default()).await;
    assert_eq!(code, 0, "stderr: {err}");
    let main = std::fs::read_to_string(&ssh2).unwrap();
    assert!(main.starts_with(&format!("Include {}\n\n", include_path.display())));
    assert!(!main.contains("Host ld-*"));
    let included = std::fs::read_to_string(&include_path).unwrap();
    assert!(included.contains("Host ld-*"));
    assert!(!included.contains("Host libredev-*"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&include_path)
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    let main_before = std::fs::read(&ssh2).unwrap();
    let include_before = std::fs::read(&include_path).unwrap();
    let prefix = with_include
        .iter()
        .position(|arg| arg == "--ssh-host-prefix")
        .unwrap();
    with_include.drain(prefix..prefix + 2);
    with_include.push("--use-previous-options".to_string());
    let (code, _, err) = run_stringy(&with_include, &Env::default()).await;
    assert_eq!(code, 0, "stderr: {err}");
    assert_eq!(std::fs::read(&ssh2).unwrap(), main_before);
    assert_eq!(std::fs::read(&include_path).unwrap(), include_before);
}

#[tokio::test]
async fn templates_plan_requires_template_dir() {
    let dir = tempfile::tempdir().unwrap();
    let dir_arg = dir.path().to_str().unwrap().to_string();
    let (code, _, err) = run(
        &[
            "--url",
            "http://127.0.0.1:1",
            "--token",
            "t",
            "templates",
            "plan",
            &dir_arg,
        ],
        &Env::default(),
    )
    .await;
    assert_eq!(code, 1);
    assert!(err.contains("no main.tf"), "stderr: {err}");

    std::fs::write(dir.path().join("main.tf"), "# x\n").unwrap();
    let (code, _, err) = run(
        &[
            "--url",
            "http://127.0.0.1:1",
            "--token",
            "t",
            "templates",
            "plan",
            &dir_arg,
        ],
        &Env::default(),
    )
    .await;
    assert_eq!(code, 1);
    assert!(err.contains("control plane unreachable"), "stderr: {err}");
}

#[tokio::test]
async fn remote_commands_report_control_plane_unreachable() {
    let (code, _, err) = run(
        &[
            "ws",
            "ls",
            "--url",
            "http://127.0.0.1:1",
            "--token",
            "ldv_at_x",
        ],
        &Env::default(),
    )
    .await;
    assert_eq!(code, 1);
    assert!(err.contains("control plane unreachable"), "stderr: {err}");

    // No session at all: friendly error naming the remedy.
    let (code, _, err) = run(
        &["ws", "ls", "--global-config", "/nonexistent-ld-dir"],
        &Env::default(),
    )
    .await;
    assert_eq!(code, 1);
    assert!(err.contains("login"), "stderr: {err}");
}

#[tokio::test]
async fn login_token_stores_session_and_whoami_reads_it() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/users/me"))
        .and(header("authorization", "Bearer ldv_pat_testtoken"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "username": "alice",
            "id": "u-1",
            "organization": "acme"
        })))
        .expect(2)
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .and(path("/api/v1/auth/session"))
        .and(header("authorization", "Bearer ldv_pat_testtoken"))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&server)
        .await;

    let dir = tempfile::tempdir().unwrap();
    let gc = dir.path().to_str().unwrap();
    let env = Env::default();

    let (code, out, err) = run(
        &[
            "--global-config",
            gc,
            "login",
            &server.uri(),
            "--token",
            "ldv_pat_testtoken",
        ],
        &env,
    )
    .await;
    assert_eq!(code, 0, "stderr: {err}");
    assert!(out.contains("Logged in as alice"), "stdout: {out}");

    let store = libredev_cli::session::SessionStore::new(dir.path());
    let session = store.load().unwrap();
    assert_eq!(session.token.as_deref(), Some("ldv_pat_testtoken"));
    assert_eq!(session.organization.as_deref(), Some("acme"));
    assert_eq!(
        session
            .url
            .as_ref()
            .map(|u| u.as_str().trim_end_matches('/')),
        Some(server.uri().trim_end_matches('/'))
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(store.path("session"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    let (code, out, err) = run(&["--global-config", gc, "whoami"], &env).await;
    assert_eq!(code, 0, "stderr: {err}");
    assert!(out.contains("username: alice"));
    assert!(out.contains("organization: acme"));

    // Logout deletes the token but keeps the url for the next login.
    let (code, _, _) = run(&["--global-config", gc, "logout"], &env).await;
    assert_eq!(code, 0);
    assert!(store.load().unwrap().token.is_none());
    server.verify().await;
}

#[tokio::test]
async fn login_no_open_prints_cli_auth_url_before_prompt() {
    // Do not let a developer's real CLI session turn this into a token login.
    let config = tempfile::tempdir().unwrap();
    let env = Env::default().with("LIBREDEV_CONFIG_DIR", config.path().to_str().unwrap());
    let (code, out, err) = run(&["--no-open", "login", "https://x.example.com"], &env).await;
    assert_eq!(code, 1, "a non-TTY prompt cannot complete: {err}");
    assert!(
        out.contains("https://x.example.com/cli-auth"),
        "stdout: {out}"
    );
    assert!(!err.contains("browser login is not implemented"), "{err}");
}

#[tokio::test]
async fn config_ssh_replay_preserves_custom_options_and_surrounding_bytes() {
    let dir = tempfile::tempdir().unwrap();
    let ssh_path = dir.path().join("config");
    let prefix = "Host before\r\n\tUser me\r\n";
    let suffix = "Host after\r\n\tUser you";
    let old_block = GOLDEN_BLOCK.replace('\n', "\r\n");
    std::fs::write(&ssh_path, format!("{prefix}{old_block}{suffix}")).unwrap();

    let base = vec![
        "--global-config".to_string(),
        "/Users/me/.libredev".to_string(),
        "config-ssh".to_string(),
        "--ssh-config-file".to_string(),
        ssh_path.to_str().unwrap().to_string(),
        "--libredev-binary-path".to_string(),
        "/usr/local/bin/libredev".to_string(),
    ];
    let mut customized = base.clone();
    customized.extend([
        "--ssh-host-prefix".to_string(),
        "ld-".to_string(),
        "--hostname-suffix".to_string(),
        "example.internal".to_string(),
        "--wait".to_string(),
        "yes".to_string(),
        "--disable-autostart".to_string(),
        "--ssh-option".to_string(),
        "forwardagent=yes".to_string(),
        "--header".to_string(),
        "x-api-key=a b".to_string(),
        "--header-command".to_string(),
        "echo tok".to_string(),
    ]);
    let (code, _, err) = run_stringy(&customized, &Env::default()).await;
    assert_eq!(code, 0, "stderr: {err}");

    let first = std::fs::read_to_string(&ssh_path).unwrap();
    assert!(first.starts_with(prefix), "prefix changed: {first:?}");
    assert!(first.ends_with(suffix), "suffix changed: {first:?}");
    assert!(first.contains("Host ld-*"));
    assert!(first.contains("--wait=yes --disable-autostart=true"));
    assert!(first.contains("--header \"x-api-key=a b\""));
    assert!(first.contains("--header-command \"echo tok\""));
    assert!(first.contains("\tforwardagent=yes\n"));

    let mut replay = base;
    replay.push("--use-previous-options".to_string());
    let (code, _, err) = run_stringy(&replay, &Env::default()).await;
    assert_eq!(code, 0, "stderr: {err}");
    assert_eq!(std::fs::read_to_string(&ssh_path).unwrap(), first);
}

#[tokio::test]
async fn config_ssh_rejects_duplicate_blocks_without_modifying_the_file() {
    let dir = tempfile::tempdir().unwrap();
    let ssh_path = dir.path().join("config");
    let original = format!("Host before\n{GOLDEN_BLOCK}Host middle\n{GOLDEN_BLOCK}Host after\n");
    std::fs::write(&ssh_path, &original).unwrap();

    let (code, out, err) = run(
        &[
            "config-ssh",
            "--ssh-config-file",
            ssh_path.to_str().unwrap(),
            "--libredev-binary-path",
            "/usr/local/bin/libredev",
        ],
        &Env::default(),
    )
    .await;
    assert_eq!(code, 1);
    assert!(out.is_empty(), "stdout: {out}");
    assert!(err.contains("duplicate"), "stderr: {err}");
    assert_eq!(std::fs::read_to_string(&ssh_path).unwrap(), original);
    let entries = std::fs::read_dir(dir.path())
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(entries.len(), 1, "temporary files were left behind");
}

#[tokio::test]
async fn workspace_create_resolves_its_template_inside_the_configured_organization() {
    let server = MockServer::start().await;
    // Name lookups carry the configured organization filter and can only
    // ever see that organization's rows (reports/cli-organization-safe-
    // resolution.md). The unscoped listing is mounted as a decoy that must
    // never be consulted.
    Mock::given(method("GET"))
        .and(path("/api/v1/templates"))
        .and(query_param("organization", ORG_ID))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": [{
                "id": TEMPLATE_ID,
                "name": "base",
                "organization_id": ORG_ID
            }],
            "total": 1
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v1/templates"))
        .and(query_param_is_missing("organization"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": [{ "id": "01890a5c-45d7-7e89-8f3a-bcf4c924f399", "name": "base" }],
            "total": 1
        })))
        .expect(0)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/v1/workspaces"))
        .and(body_json(json!({
            "name": "dev",
            "template_id": TEMPLATE_ID,
            "parameters": [{"name": "region", "value": "eu"}]
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"id": WORKSPACE_ID})))
        .expect(1)
        .mount(&server)
        .await;

    let dir = tempfile::tempdir().unwrap();
    let (code, out, err) = run(
        &[
            "ws",
            "create",
            "dev",
            "--template",
            "base",
            "--var",
            "region=eu",
            "--no-wait",
        ],
        &remote_env(&server, dir.path()),
    )
    .await;
    assert_eq!(code, 0, "stderr: {err}");
    assert_eq!(
        serde_json::from_str::<Value>(&out).unwrap()["id"],
        WORKSPACE_ID
    );
    server.verify().await;
}

#[tokio::test]
async fn template_name_resolution_never_follows_pagination_cursors() {
    let server = MockServer::start().await;
    // The scoped templates route is unpaginated; a page that advertises a
    // cursor anyway must still be answered in exactly one request.
    Mock::given(method("GET"))
        .and(path("/api/v1/templates"))
        .and(query_param("organization", ORG_ID))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": [{ "id": TEMPLATE_ID, "name": "base", "organization_id": ORG_ID }],
            "next_cursor": "never-followed"
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .and(path(format!("/api/v1/templates/{TEMPLATE_ID}")))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&server)
        .await;

    let dir = tempfile::tempdir().unwrap();
    let (code, _out, err) = run(
        &["templates", "delete", "base", "--yes"],
        &remote_env(&server, dir.path()),
    )
    .await;
    assert_eq!(code, 0, "stderr: {err}");
    assert_eq!(server.received_requests().await.unwrap().len(), 2);
    server.verify().await;
}

#[tokio::test]
async fn a_same_named_template_in_another_organization_is_never_targeted() {
    let server = MockServer::start().await;
    // The name exists only in another organization: the scoped lookup
    // answers empty and the command refuses — no unscoped fallback.
    Mock::given(method("GET"))
        .and(path("/api/v1/templates"))
        .and(query_param("organization", ORG_ID))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"items": [], "total": 0})))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v1/templates"))
        .and(query_param_is_missing("organization"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": [{ "id": TEMPLATE_ID, "name": "base" }],
            "total": 1
        })))
        .expect(0)
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .and(path(format!("/api/v1/templates/{TEMPLATE_ID}")))
        .respond_with(ResponseTemplate::new(204))
        .expect(0)
        .mount(&server)
        .await;

    let dir = tempfile::tempdir().unwrap();
    let (code, _out, err) = run(
        &["templates", "delete", "base", "--yes"],
        &remote_env(&server, dir.path()),
    )
    .await;
    assert_eq!(code, 1);
    assert!(err.contains("no template"), "stderr: {err}");
    assert!(
        err.contains(ORG_ID),
        "the error names the searched organization: {err}"
    );
    server.verify().await;
}

#[tokio::test]
async fn foreign_rows_in_a_scoped_listing_are_still_rejected() {
    let other_org = "01890a5c-45d7-7e89-8f3a-bcf4c924f309";
    let server = MockServer::start().await;
    // Defense in depth: even if the endpoint ignores its organization
    // filter, a foreign row is never accepted as the caller's template.
    Mock::given(method("GET"))
        .and(path("/api/v1/templates"))
        .and(query_param("organization", ORG_ID))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": [{
                "id": TEMPLATE_ID,
                "name": "base",
                "organization_id": other_org
            }],
            "total": 1
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .and(path(format!("/api/v1/templates/{TEMPLATE_ID}")))
        .respond_with(ResponseTemplate::new(204))
        .expect(0)
        .mount(&server)
        .await;

    let dir = tempfile::tempdir().unwrap();
    let (code, _out, err) = run(
        &["templates", "delete", "base", "--yes"],
        &remote_env(&server, dir.path()),
    )
    .await;
    assert_eq!(code, 1);
    assert!(err.contains("no template"), "stderr: {err}");
    server.verify().await;
}

#[tokio::test]
async fn workspace_start_resolves_owner_name_and_sends_build_transition() {
    let server = MockServer::start().await;
    // One bounded filtered query answers the whole lookup — no page scan.
    Mock::given(method("GET"))
        .and(path("/api/v1/workspaces"))
        .and(query_param("owner", "alice"))
        .and(query_param("name", "dev"))
        .and(query_param("limit", "2"))
        .and(query_param_is_missing("after"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": [{"id": WORKSPACE_ID, "name": "dev", "owner_name": "alice"}],
            "next_cursor": null
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!("/api/v1/workspaces/{WORKSPACE_ID}/builds")))
        .and(body_json(json!({
            "transition": "start",
            "dry_run": false,
            "orphan": false
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"id": "build-1"})))
        .expect(1)
        .mount(&server)
        .await;

    let dir = tempfile::tempdir().unwrap();
    let (code, _, err) = run(
        &["ws", "start", "alice/dev", "--no-wait"],
        &remote_env(&server, dir.path()),
    )
    .await;
    assert_eq!(code, 0, "stderr: {err}");
    assert_eq!(server.received_requests().await.unwrap().len(), 2);
    server.verify().await;
}

#[tokio::test]
async fn bare_workspace_names_default_to_the_caller_and_mismatched_rows_are_rejected() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/workspaces"))
        .and(query_param("owner", "me"))
        .and(query_param("name", "dev"))
        .and(query_param("limit", "2"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": [{
                "id": WORKSPACE_ID,
                "name": "DEV",
                "organization_id": ORG_ID,
                "owner": {"id": USER_ID, "username": "ALICE"}
            }],
            "next_cursor": null
        })))
        .expect(1)
        .mount(&server)
        .await;
    mount_current_user(&server, USER_ID, "alice", 1).await;
    Mock::given(method("POST"))
        .and(path(format!("/api/v1/workspaces/{WORKSPACE_ID}/builds")))
        .and(body_json(json!({
            "transition": "stop",
            "dry_run": false,
            "orphan": false
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"id": "build-1"})))
        .expect(1)
        .mount(&server)
        .await;

    let dir = tempfile::tempdir().unwrap();
    let (code, _, err) = run(
        &["ws", "stop", "dev", "--no-wait"],
        &remote_env(&server, dir.path()),
    )
    .await;
    assert_eq!(code, 0, "stderr: {err}");
    assert_eq!(server.received_requests().await.unwrap().len(), 3);
    server.verify().await;

    // An owner-qualified lookup verifies the row's identity: a server (or
    // proxy) answering with another owner's workspace is refused outright.
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/workspaces"))
        .and(query_param("owner", "alice"))
        .and(query_param("name", "dev"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": [{"id": WORKSPACE_ID, "name": "dev", "owner_name": "mallory"}],
            "next_cursor": null
        })))
        .expect(1)
        .mount(&server)
        .await;
    mount_current_user(&server, USER_ID, "alice", 0).await;
    Mock::given(method("POST"))
        .and(path(format!("/api/v1/workspaces/{WORKSPACE_ID}/builds")))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&server)
        .await;
    let (code, _out, err) = run(
        &["ws", "start", "alice/dev", "--no-wait"],
        &remote_env(&server, dir.path()),
    )
    .await;
    assert_eq!(code, 1);
    assert!(err.contains("no workspace"), "stderr: {err}");
    server.verify().await;
}

#[tokio::test]
async fn bare_workspace_names_reject_foreign_rows_in_the_configured_organization() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/workspaces"))
        .and(query_param("owner", "me"))
        .and(query_param("name", "dev"))
        .and(query_param("limit", "2"))
        .and(query_param_is_missing("after"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": [{
                "id": WORKSPACE_ID,
                "name": "dev",
                "organization_id": ORG_ID,
                "owner": {"id": OTHER_USER_ID, "username": "mallory"}
            }],
            "next_cursor": "never-followed"
        })))
        .expect(1)
        .mount(&server)
        .await;
    // Sharing the configured organization does not make mallory the caller.
    mount_current_user(&server, USER_ID, "alice", 1).await;
    Mock::given(method("POST"))
        .and(path(format!("/api/v1/workspaces/{WORKSPACE_ID}/builds")))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&server)
        .await;

    let dir = tempfile::tempdir().unwrap();
    let (code, _out, err) = run(
        &["ws", "start", "dev", "--no-wait"],
        &remote_env(&server, dir.path()),
    )
    .await;
    assert_eq!(code, 1);
    assert!(err.contains("no workspace"), "stderr: {err}");
    assert_eq!(server.received_requests().await.unwrap().len(), 2);
    server.verify().await;
}

#[tokio::test]
async fn uuid_shaped_workspace_names_fall_back_to_the_name_lookup_after_an_id_miss() {
    // `^[a-z][a-z0-9-]{0,63}$` admits dashed lowercase UUIDs as names, so a
    // 404 on the id read retries as a name exactly once.
    let name = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa";
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/workspaces/{name}")))
        .respond_with(ResponseTemplate::new(404).set_body_json(json!({
            "message": "workspace not found",
            "code": "NOT_FOUND",
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v1/workspaces"))
        .and(query_param("owner", "me"))
        .and(query_param("name", name))
        .and(query_param("limit", "2"))
        .and(query_param_is_missing("after"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": [{
                "id": WORKSPACE_ID,
                "name": name,
                "owner": {"id": USER_ID, "username": "alice"}
            }],
            "next_cursor": null
        })))
        .expect(1)
        .mount(&server)
        .await;
    mount_current_user(&server, USER_ID, "alice", 1).await;
    Mock::given(method("POST"))
        .and(path(format!("/api/v1/workspaces/{WORKSPACE_ID}/builds")))
        .and(body_json(json!({
            "transition": "start",
            "dry_run": false,
            "orphan": false
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"id": "build-1"})))
        .expect(1)
        .mount(&server)
        .await;

    let dir = tempfile::tempdir().unwrap();
    let (code, _, err) = run(
        &["ws", "start", name, "--no-wait"],
        &remote_env(&server, dir.path()),
    )
    .await;
    assert_eq!(code, 0, "stderr: {err}");
    assert_eq!(server.received_requests().await.unwrap().len(), 4);
    server.verify().await;
}

#[tokio::test]
async fn an_id_read_denial_is_reported_without_a_name_retry() {
    // Only a 404 may retry as a name; a denial surfaces verbatim and the
    // list route is never consulted (RBAC/authorization stay intact).
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/workspaces/{WORKSPACE_ID}")))
        .respond_with(ResponseTemplate::new(403).set_body_json(json!({
            "message": "workspace read is not authorized",
            "code": "FORBIDDEN",
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v1/workspaces"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"items": [], "next_cursor": null})))
        .expect(0)
        .mount(&server)
        .await;
    mount_current_user(&server, USER_ID, "alice", 0).await;

    let dir = tempfile::tempdir().unwrap();
    let (code, _out, err) = run(
        &["ws", "stop", WORKSPACE_ID, "--no-wait"],
        &remote_env(&server, dir.path()),
    )
    .await;
    assert_eq!(code, 1);
    assert!(err.contains("403"), "the denial surfaces verbatim: {err}");
    server.verify().await;
}

#[tokio::test]
async fn list_output_supports_table_json_columns_and_unknown_columns() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/users"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": [{
                "id": USER_ID,
                "username": "alice",
                "email": "a@example.com"
            }],
            "next_cursor": null
        })))
        .expect(3)
        .mount(&server)
        .await;
    let dir = tempfile::tempdir().unwrap();
    let env = remote_env(&server, dir.path());

    let (code, out, err) = run(
        &["users", "ls", "--column", "username", "--column", "email"],
        &env,
    )
    .await;
    assert_eq!(code, 0, "stderr: {err}");
    assert_eq!(out, "USERNAME  EMAIL\nalice     a@example.com\n");

    let (code, out, err) = run(&["users", "ls", "-o", "json"], &env).await;
    assert_eq!(code, 0, "stderr: {err}");
    let body = serde_json::from_str::<Value>(&out).unwrap();
    assert_eq!(body["items"][0]["username"], "alice");
    assert_eq!(body["items"][0]["email"], "a@example.com");

    let (code, out, err) = run(&["users", "ls", "--column", "missing"], &env).await;
    assert_eq!(code, 1);
    assert!(out.is_empty(), "stdout: {out}");
    assert!(err.contains("unknown output column"), "stderr: {err}");
    server.verify().await;
}

#[tokio::test]
async fn token_create_sends_lifetime_and_scopes() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/v1/users/me/tokens"))
        .and(body_json(json!({
            "name": "ci",
            "lifetime_ms": 2_592_000_000_i64,
            "scopes": ["application"]
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "token": "ldv_secret_once"
        })))
        .expect(1)
        .mount(&server)
        .await;
    let dir = tempfile::tempdir().unwrap();
    let (code, out, err) = run(
        &[
            "tokens",
            "create",
            "ci",
            "--lifetime",
            "720h",
            "--scope",
            "application",
        ],
        &remote_env(&server, dir.path()),
    )
    .await;
    assert_eq!(code, 0, "stderr: {err}");
    assert_eq!(
        serde_json::from_str::<Value>(&out).unwrap()["token"],
        "ldv_secret_once"
    );
    server.verify().await;
}

#[tokio::test]
async fn token_list_scrubs_ids_and_secrets_in_json_and_tables() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/users/me/tokens"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([{
            "id": "abcdef123456",
            "user_id": USER_ID,
            "name": "ci",
            "kind": "api_key",
            "scopes": ["application"],
            "created_at": "2026-01-01T00:00:00Z",
            "expires_at": "2027-01-01T00:00:00Z",
            "last_used_at": null,
            "revoked_at": null,
            "token": "ldv_must_not_leak",
            "secret": "must-not-leak"
        }])))
        .expect(3)
        .mount(&server)
        .await;
    let dir = tempfile::tempdir().unwrap();
    let env = remote_env(&server, dir.path());
    let expected = json!([{
        "id": "abcde",
        "name": "ci",
        "scopes": ["application"],
        "expires_at": "2027-01-01T00:00:00Z",
        "last_used_at": null
    }]);

    for args in [
        vec!["tokens", "ls", "--json"],
        vec!["tokens", "ls", "-o", "json"],
    ] {
        let (code, out, err) = run(&args, &env).await;
        assert_eq!(code, 0, "stderr: {err}");
        assert_eq!(serde_json::from_str::<Value>(&out).unwrap(), expected);
        assert!(!out.contains("must_not_leak"));
        assert!(!out.contains("must-not-leak"));
        assert!(!out.contains(USER_ID));
    }

    let (code, out, err) = run(
        &["tokens", "ls", "--column", "name", "--column", "id"],
        &env,
    )
    .await;
    assert_eq!(code, 0, "stderr: {err}");
    assert_eq!(out, "NAME  ID\nci    abcde\n");
    assert!(!out.contains("abcdef123456"));
    server.verify().await;
}

#[tokio::test]
async fn token_view_and_revoke_resolve_names_and_reject_values() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/users/me/tokens"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([{
            "id": "abcdef123456",
            "name": "ci",
            "scopes": ["application"],
            "expires_at": "2027-01-01T00:00:00Z",
            "last_used_at": null
        }])))
        .expect(2)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v1/tokens/abcdef123456"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "abcdef123456",
            "name": "ci"
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .and(path("/api/v1/tokens/abcdef123456"))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&server)
        .await;

    let dir = tempfile::tempdir().unwrap();
    let env = remote_env(&server, dir.path());
    let (code, _, err) = run(&["tokens", "view", "ci"], &env).await;
    assert_eq!(code, 0, "stderr: {err}");
    let (code, _, err) = run(&["tokens", "revoke", "ci"], &env).await;
    assert_eq!(code, 0, "stderr: {err}");

    let (code, out, err) = run(&["tokens", "revoke", "ldv_secret_value"], &env).await;
    assert_eq!(code, 1);
    assert!(out.is_empty(), "stdout: {out}");
    assert!(
        err.contains("token values are not accepted"),
        "stderr: {err}"
    );
    assert!(
        !err.contains("ldv_secret_value"),
        "stderr echoed a token value"
    );
    assert_eq!(server.received_requests().await.unwrap().len(), 4);
    server.verify().await;
}

#[tokio::test]
async fn user_mutations_send_typed_bodies() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/v1/users"))
        .and(body_json(json!({
            "username": "bob",
            "email": "bob@example.com",
            "password": "hunter2",
            "organization_id": ORG_ID
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"id": NEW_USER_ID})))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v1/users"))
        .and(query_param_is_missing("after"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": [{"id": USER_ID, "username": "bob"}],
            "next_cursor": null
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path(format!("/api/v1/users/{USER_ID}/roles")))
        .and(body_json(json!({"roles": ["auditor", "member:acme"]})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"id": USER_ID})))
        .expect(1)
        .mount(&server)
        .await;
    // The real status transitions are bodyless PUTs on the verb routes.
    Mock::given(method("PUT"))
        .and(path(format!("/api/v1/users/{USER_ID}/status/suspend")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"id": USER_ID})))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path(format!("/api/v1/users/{USER_ID}/status/activate")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"id": USER_ID})))
        .expect(1)
        .mount(&server)
        .await;

    let dir = tempfile::tempdir().unwrap();
    let env = remote_env(&server, dir.path());
    let (code, _, err) = run(
        &[
            "users",
            "create",
            "bob",
            "--email",
            "bob@example.com",
            "--password",
            "hunter2",
        ],
        &env,
    )
    .await;
    assert_eq!(code, 0, "stderr: {err}");

    let (code, _, err) = run(
        &[
            "users",
            "edit",
            "bob",
            "--role",
            "auditor",
            "--role",
            "member:acme",
        ],
        &env,
    )
    .await;
    assert_eq!(code, 0, "stderr: {err}");

    let (code, _, err) = run(&["users", "suspend", USER_ID], &env).await;
    assert_eq!(code, 0, "stderr: {err}");
    let (code, _, err) = run(&["users", "activate", USER_ID], &env).await;
    assert_eq!(code, 0, "stderr: {err}");
    server.verify().await;
}

#[tokio::test]
async fn service_account_create_and_list_are_explicit() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/v1/users"))
        .and(body_json(json!({
            "username": "ci",
            "organization_ids": [ORG_ID],
            "service_account": true,
            "login_type": "none",
            "status": "active"
        })))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "id": NEW_USER_ID,
            "username": "ci",
            "is_service_account": true,
            "login_type": "none"
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v1/users"))
        .and(query_param("service_account", "true"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": [{
                "id": NEW_USER_ID,
                "username": "ci",
                "is_service_account": true,
                "login_type": "none"
            }],
            "next_cursor": null
        })))
        .expect(1)
        .mount(&server)
        .await;

    let dir = tempfile::tempdir().unwrap();
    let env = remote_env(&server, dir.path());
    let (code, _, err) = run(&["users", "create", "ci", "--service-account"], &env).await;
    assert_eq!(code, 0, "stderr: {err}");
    let (code, out, err) = run(&["users", "ls", "--service-account"], &env).await;
    assert_eq!(code, 0, "stderr: {err}");
    assert!(out.contains("service account"), "stdout: {out}");
    server.verify().await;
}

#[tokio::test]
async fn group_create_and_membership_send_typed_bodies() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(format!("/api/v1/organizations/{ORG_ID}/groups")))
        .and(body_json(json!({
            "name": "platform",
            "display_name": "",
            "avatar_url": "",
            "quota_allowance_credits": 0
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"id": GROUP_ID})))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/organizations/{ORG_ID}/groups")))
        .and(query_param_is_missing("after"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": [{"id": GROUP_ID, "name": "platform"}],
            "next_cursor": null
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/groups/{GROUP_ID}/members")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "users": [{"id": OTHER_USER_ID, "username": "alice"}]
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v1/users"))
        .and(query_param_is_missing("after"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": [{"id": USER_ID, "username": "bob"}],
            "next_cursor": null
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path(format!("/api/v1/groups/{GROUP_ID}/members")))
        .and(body_json(json!({"users": [OTHER_USER_ID, USER_ID]})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"id": GROUP_ID})))
        .expect(1)
        .mount(&server)
        .await;

    let dir = tempfile::tempdir().unwrap();
    let env = remote_env(&server, dir.path());
    let (code, _, err) = run(&["groups", "create", "platform"], &env).await;
    assert_eq!(code, 0, "stderr: {err}");
    let (code, _, err) = run(
        &["groups", "members", "add", "platform", "--user", "bob"],
        &env,
    )
    .await;
    assert_eq!(code, 0, "stderr: {err}");
    server.verify().await;
}

#[tokio::test]
async fn unsupported_inputs_are_never_silently_ignored() {
    let server = MockServer::start().await;
    let dir = tempfile::tempdir().unwrap();
    let env = remote_env(&server, dir.path());
    let cases = [
        (
            vec!["--no-version-warning", "whoami"],
            "--no-version-warning",
        ),
        (
            vec!["--disable-direct-connections", "whoami"],
            "--disable-direct-connections",
        ),
        (vec!["--use-keyring", "whoami"], "--use-keyring"),
    ];

    for (argv, flag) in cases {
        let (code, out, err) = run(&argv, &env).await;
        assert_eq!(code, 1, "argv {argv:?}: {err}");
        assert!(out.is_empty(), "argv {argv:?} wrote stdout: {out}");
        assert!(
            err.contains(flag) && err.contains("not implemented"),
            "argv {argv:?} did not explain the unsupported input: {err}"
        );
    }

    // `--force-tty`, `--verbose`, and `--client-tls-ca-file` are the
    // implemented half of the global flag surface: they must reach real
    // behavior instead of the refusal path. Mount `whoami` and prove each
    // flag runs the command normally (the CA file is a real bundle minted
    // by the test helper).
    Mock::given(method("GET"))
        .and(path("/api/v1/users/me"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "username": "alice"
        })))
        .expect(3)
        .mount(&server)
        .await;
    let ca_path = dir.path().join("ca.pem");
    std::fs::write(&ca_path, test_ca_pem()).expect("write CA fixture");
    for argv in [
        vec!["--force-tty", "whoami"],
        vec!["--verbose", "whoami"],
        vec!["--client-tls-ca-file", ca_path.to_str().unwrap(), "whoami"],
    ] {
        let (code, out, err) = run(&argv, &env).await;
        assert_eq!(code, 0, "argv {argv:?}: {err}");
        assert!(out.contains("alice"), "argv {argv:?} stdout: {out}");
        assert!(
            !err.contains("not implemented"),
            "argv {argv:?} hit the refusal path: {err}"
        );
    }

    Mock::given(method("GET"))
        .and(path("/api/v1/users/me"))
        .and(header("x-dynamic", "from-command"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "username": "alice"
        })))
        .expect(1)
        .mount(&server)
        .await;
    let env = env.with(
        "LIBREDEV_HEADER_COMMAND",
        "printf 'x-dynamic: from-command\\n'",
    );
    let (code, out, err) = run(&["whoami"], &env).await;
    assert_eq!(code, 0, "stderr: {err}");
    assert!(out.contains("username: alice"), "stdout: {out}");
    server.verify().await;
}

#[tokio::test]
async fn local_errors_never_send_requests_or_print_success() {
    let server = MockServer::start().await;
    let dir = tempfile::tempdir().unwrap();
    let env = remote_env(&server, dir.path());
    let cases: Vec<Vec<&str>> = vec![
        vec!["templates", "create", "base", "--directory", "./tpl"],
        vec!["templates", "push", "base", "--var", "k=v"],
        vec!["ws", "share", "dev"],
        vec!["ws", "delete", "dev"],
        vec!["templates", "delete", "base"],
        vec!["users", "edit", "bob"],
        vec!["secrets", "create", "gh_token"],
    ];

    for argv in cases {
        let (code, out, err) = run(&argv, &env).await;
        assert_eq!(code, 1, "argv {argv:?}: {err}");
        assert!(out.is_empty(), "argv {argv:?} wrote stdout: {out}");
        assert!(err.starts_with("error:"), "argv {argv:?}: {err}");
        assert!(
            !err.contains("control plane returned HTTP"),
            "argv {argv:?} reached the server: {err}"
        );
    }
    assert!(server.received_requests().await.unwrap().is_empty());
}

fn canonical_health_report(
    severity: &str,
    database_severity: &str,
    reachable: bool,
    warnings: &Value,
) -> Value {
    json!({
        "time": "2026-12-19T00:00:00Z",
        "severity": severity,
        "server_version": "0.1.0",
        "sections": [{
            "section": "database",
            "severity": database_severity,
            "error": null,
            "warnings": warnings,
            "dismissed": false,
            "reachable": reachable,
            "latency_ms": if reachable { json!(1) } else { Value::Null },
            "threshold_ms": 15,
        }],
    })
}

async fn run_healthcheck_response(status: u16, body: Value) -> (i32, String, String) {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/health"))
        .and(header("authorization", "Bearer test-token"))
        .respond_with(ResponseTemplate::new(status).set_body_json(body))
        .expect(1)
        .mount(&server)
        .await;
    let dir = tempfile::tempdir().unwrap();
    let result = run(&["server", "healthcheck"], &remote_env(&server, dir.path())).await;
    server.verify().await;
    result
}

#[tokio::test]
async fn server_healthcheck_maps_severity_to_truthful_exit_and_output() {
    let cases = [
        (
            "ok",
            canonical_health_report("ok", "ok", true, &json!([])),
            0,
            "OK: server 0.1.0 is ready\n",
            None,
        ),
        (
            "warning",
            canonical_health_report(
                "warning",
                "warning",
                true,
                &json!([{"code": "LDB02", "message": "latency high"}]),
            ),
            0,
            "WARNING: server 0.1.0 is ready with warnings\n",
            Some("database LDB02: latency high"),
        ),
        (
            "error",
            canonical_health_report(
                "error",
                "error",
                false,
                &json!([{"code": "LDB01", "message": "ping failed"}]),
            ),
            1,
            "UNREADY: server 0.1.0 is not ready\n",
            Some("database LDB01: ping failed"),
        ),
    ];

    for (name, body, expected_code, heading, issue) in cases {
        let (code, out, err) = run_healthcheck_response(200, body).await;
        assert_eq!(
            code, expected_code,
            "{name}: stdout {out:?}, stderr {err:?}"
        );
        assert!(out.starts_with(heading), "{name}: stdout {out:?}");
        assert!(err.is_empty(), "{name}: stderr {err:?}");
        if name == "ok" {
            assert_eq!(out, heading);
        } else {
            assert!(!out.contains("OK:"), "{name}: stdout {out:?}");
        }
        if let Some(issue) = issue {
            assert!(out.contains(issue), "{name}: stdout {out:?}");
        }
    }
}

#[tokio::test]
async fn server_healthcheck_rejects_legacy_missing_and_unready_reports() {
    let cases = [
        (
            "legacy",
            json!({
                "time": "2026-12-19T00:00:00Z",
                "severity": "ok",
                "version": "0.1.0",
                "database": {},
                "mesh": {},
            }),
            "malformed /api/v1/health response",
        ),
        (
            "missing database",
            json!({
                "time": "2026-12-19T00:00:00Z",
                "severity": "ok",
                "server_version": "0.1.0",
                "sections": [],
            }),
            "missing database section",
        ),
        (
            "database without reachability evidence",
            json!({
                "time": "2026-12-19T00:00:00Z",
                "severity": "ok",
                "server_version": "0.1.0",
                "sections": [{
                    "section": "database",
                    "severity": "ok",
                    "error": null,
                    "warnings": [],
                    "dismissed": false,
                    "latency_ms": 1,
                    "threshold_ms": 15,
                }],
            }),
            "reachable must be boolean",
        ),
        (
            "severity mismatch",
            canonical_health_report(
                "ok",
                "error",
                false,
                &json!([{"code": "LDB01", "message": "ping failed"}]),
            ),
            "declared severity does not match",
        ),
        (
            "unreachable database",
            canonical_health_report("ok", "ok", false, &json!([])),
            "reachable is false",
        ),
        (
            "ok with warnings",
            canonical_health_report(
                "ok",
                "ok",
                true,
                &json!([{"code": "LDB02", "message": "latency high"}]),
            ),
            "ok but contains errors or warnings",
        ),
        (
            "unknown severity",
            canonical_health_report("future", "future", true, &json!([])),
            "severity unknown",
        ),
    ];

    for (name, body, expected) in cases {
        let (code, out, err) = run_healthcheck_response(200, body).await;
        assert_eq!(code, 1, "{name}: stdout {out:?}, stderr {err:?}");
        assert!(!out.contains("OK:"), "{name}: stdout {out:?}");
        assert!(!err.contains("OK:"), "{name}: stderr {err:?}");
        let rendered = format!("{out}{err}");
        assert!(rendered.contains(expected), "{name}: {rendered:?}");
    }
}

#[tokio::test]
async fn workspace_restart_stops_waits_then_starts() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/workspaces/{WORKSPACE_ID}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": WORKSPACE_ID,
            "name": "dev",
            "latest_build": { "id": BUILD_ID, "transition": "start" }
        })))
        .expect(2)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!("/api/v1/workspaces/{WORKSPACE_ID}/builds")))
        .and(body_json(json!({
            "transition": "stop",
            "dry_run": false,
            "orphan": false
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"id": STOP_BUILD_ID})))
        .expect(1)
        .mount(&server)
        .await;
    mount_build_completion(&server, STOP_BUILD_ID, "succeeded", None, json!([])).await;
    Mock::given(method("POST"))
        .and(path(format!("/api/v1/workspaces/{WORKSPACE_ID}/builds")))
        .and(body_json(json!({
            "transition": "start",
            "rich_parameter_values": [{"name": "region", "value": "override"}],
            "dry_run": false,
            "orphan": false
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"id": START_BUILD_ID})))
        .expect(1)
        .mount(&server)
        .await;
    mount_build_completion(&server, START_BUILD_ID, "succeeded", None, json!([])).await;

    let dir = tempfile::tempdir().unwrap();
    // The workspace id still costs one verification read (the shared
    // resolver checks existence), then pins the stop-wait-start order.
    let (code, out, err) = run(
        &["ws", "restart", WORKSPACE_ID, "--var", "region=override"],
        &remote_env(&server, dir.path()),
    )
    .await;
    assert_eq!(code, 0, "stderr: {err}");
    let stop = out.find("Stopping workspace dev").expect("stopping line");
    let stopped = out.find("Stopped workspace dev").expect("stopped line");
    let start = out.find("Starting workspace dev").expect("starting line");
    assert!(stop < stopped && stopped < start, "stdout: {out}");
    let requests = server.received_requests().await.unwrap();
    let lines: Vec<String> = requests
        .iter()
        .map(|r| format!("{} {}", r.method, r.url.path()))
        .collect();
    assert_eq!(
        lines,
        vec![
            format!("GET /api/v1/workspaces/{WORKSPACE_ID}"),
            format!("POST /api/v1/workspaces/{WORKSPACE_ID}/builds"),
            format!("GET /api/v1/builds/{STOP_BUILD_ID}"),
            format!("GET /api/v1/builds/{STOP_BUILD_ID}/logs"),
            format!("GET /api/v1/builds/{STOP_BUILD_ID}"),
            format!("POST /api/v1/workspaces/{WORKSPACE_ID}/builds"),
            format!("GET /api/v1/builds/{START_BUILD_ID}"),
            format!("GET /api/v1/builds/{START_BUILD_ID}/logs"),
            format!("GET /api/v1/builds/{START_BUILD_ID}"),
        ],
        "stop must complete and drain before the start build is submitted"
    );
    server.verify().await;
}

#[tokio::test]
async fn workspace_restart_from_stopped_only_starts() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/workspaces/{WORKSPACE_ID}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": WORKSPACE_ID,
            "name": "dev",
            "latest_build": { "id": BUILD_ID, "transition": "stop" }
        })))
        .expect(2)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!("/api/v1/workspaces/{WORKSPACE_ID}/builds")))
        .and(body_json(json!({
            "transition": "start",
            "dry_run": false,
            "orphan": false
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"id": START_BUILD_ID})))
        .expect(1)
        .mount(&server)
        .await;
    mount_build_completion(&server, START_BUILD_ID, "succeeded", None, json!([])).await;

    let dir = tempfile::tempdir().unwrap();
    let (code, out, err) = run(
        &["ws", "restart", WORKSPACE_ID],
        &remote_env(&server, dir.path()),
    )
    .await;
    assert_eq!(code, 0, "stderr: {err}");
    assert!(out.contains("Starting workspace dev"), "stdout: {out}");
    assert!(!out.contains("Stopping"), "stdout: {out}");
    server.verify().await;
}

#[tokio::test]
async fn workspace_restart_aborts_when_the_stop_build_fails() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/workspaces/{WORKSPACE_ID}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": WORKSPACE_ID,
            "name": "dev",
            "latest_build": { "id": BUILD_ID, "transition": "start" }
        })))
        .expect(2)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!("/api/v1/workspaces/{WORKSPACE_ID}/builds")))
        .and(body_partial_json(json!({ "transition": "stop" })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"id": STOP_BUILD_ID})))
        .expect(1)
        .mount(&server)
        .await;
    mount_build_completion(
        &server,
        STOP_BUILD_ID,
        "failed",
        Some("instance still draining"),
        json!([{"id": 1, "output": "stop failed"}]),
    )
    .await;

    let dir = tempfile::tempdir().unwrap();
    let (code, out, err) = run(
        &["ws", "restart", WORKSPACE_ID],
        &remote_env(&server, dir.path()),
    )
    .await;
    assert_eq!(code, 1);
    assert!(
        out.contains("Stopping workspace dev") && !out.contains("Stopped workspace"),
        "stdout: {out}"
    );
    assert!(
        !out.contains("Starting workspace"),
        "a failed stop must abort before any start is announced: {out}"
    );
    assert!(
        err.contains("stop build ended failed: instance still draining"),
        "stderr: {err}"
    );
    // Exactly one builds POST: the start must never be submitted.
    let posts = server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|r| r.method == "POST")
        .count();
    assert_eq!(posts, 1, "a start build was submitted after a failed stop");
}

#[tokio::test]
async fn workspace_update_pins_the_template_active_version() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/workspaces/{WORKSPACE_ID}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": WORKSPACE_ID,
            "name": "dev",
            "template_id": TEMPLATE_ID,
            "template_active_version_id": ACTIVE_VERSION_ID,
            "latest_build": {
                "id": BUILD_ID,
                "transition": "start",
                "template_version_id": OLD_VERSION_ID
            }
        })))
        .expect(2)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!("/api/v1/workspaces/{WORKSPACE_ID}/builds")))
        .and(body_partial_json(json!({ "transition": "stop" })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"id": STOP_BUILD_ID})))
        .expect(1)
        .mount(&server)
        .await;
    mount_build_completion(&server, STOP_BUILD_ID, "succeeded", None, json!([])).await;
    Mock::given(method("POST"))
        .and(path(format!("/api/v1/workspaces/{WORKSPACE_ID}/builds")))
        .and(body_json(json!({
            "transition": "start",
            "template_version_id": ACTIVE_VERSION_ID,
            "dry_run": false,
            "orphan": false
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"id": START_BUILD_ID})))
        .expect(1)
        .mount(&server)
        .await;
    mount_build_completion(&server, START_BUILD_ID, "succeeded", None, json!([])).await;

    let dir = tempfile::tempdir().unwrap();
    let (code, out, err) = run(
        &["ws", "update", WORKSPACE_ID],
        &remote_env(&server, dir.path()),
    )
    .await;
    assert_eq!(code, 0, "stderr: {err}");
    assert!(out.contains("Starting workspace dev"), "stdout: {out}");
    server.verify().await;
}

#[tokio::test]
async fn workspace_update_reports_an_already_current_workspace() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/workspaces/{WORKSPACE_ID}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": WORKSPACE_ID,
            "name": "dev",
            "template_id": TEMPLATE_ID,
            "template_active_version_id": ACTIVE_VERSION_ID,
            "latest_build": {
                "id": BUILD_ID,
                "transition": "start",
                "template_version_id": ACTIVE_VERSION_ID,
                "template_version_name": "v4"
            }
        })))
        .expect(2)
        .mount(&server)
        .await;

    let dir = tempfile::tempdir().unwrap();
    let (code, out, err) = run(
        &["ws", "update", WORKSPACE_ID],
        &remote_env(&server, dir.path()),
    )
    .await;
    assert_eq!(code, 0, "stderr: {err}");
    assert!(
        out.contains("Workspace is already using template version v4"),
        "stdout: {out}"
    );
    let posts = server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|r| r.method == "POST")
        .count();
    assert_eq!(posts, 0, "a current workspace must not be recreated");
}

#[tokio::test]
async fn workspace_watch_exits_by_job_status() {
    let server = MockServer::start().await;
    // The first run's id-verification read plus its first poll both see
    // build #7; the resolver then answers the second run directly with #8.
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/workspaces/{WORKSPACE_ID}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": WORKSPACE_ID,
            "name": "dev",
            "latest_build": {
                "id": BUILD_ID,
                "build_number": 7,
                "transition": "start",
                "job": { "status": "succeeded" }
            }
        })))
        .up_to_n_times(2)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/workspaces/{WORKSPACE_ID}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": WORKSPACE_ID,
            "name": "dev",
            "latest_build": {
                "id": BUILD_ID,
                "build_number": 8,
                "transition": "start",
                "job": { "status": "failed", "error": "provisioner crashed" }
            }
        })))
        .mount(&server)
        .await;

    let dir = tempfile::tempdir().unwrap();
    let env = remote_env(&server, dir.path());
    let (code, out, err) = run(&["ws", "watch", WORKSPACE_ID], &env).await;
    assert_eq!(code, 0, "stderr: {err}");
    assert!(out.contains("build #7 start: succeeded"), "stdout: {out}");

    let (code, out, _err) = run(&["ws", "watch", WORKSPACE_ID], &env).await;
    assert_eq!(code, 1, "a failed build must not exit 0: {out}");
    assert!(out.contains("build #8 start: failed"), "stdout: {out}");
    assert!(out.contains("- provisioner crashed"), "stdout: {out}");

    // A zero interval is rejected before any request is sent.
    let (code, out, err) = run(&["ws", "watch", WORKSPACE_ID, "--interval", "0"], &env).await;
    assert_eq!(code, 1);
    assert!(out.is_empty(), "stdout: {out}");
    assert!(err.contains("--interval"), "stderr: {err}");
    // Two watching runs: each is the resolver's verification read plus one
    // status poll; the rejected interval issues none.
    assert_eq!(server.received_requests().await.unwrap().len(), 4);
}

#[tokio::test]
async fn workspace_open_prints_console_terminal_and_app_urls() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/workspaces/{WORKSPACE_ID}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": WORKSPACE_ID,
            "name": "dev",
            "owner_name": "alice",
            "latest_build": { "id": BUILD_ID }
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/builds/{BUILD_ID}/resources")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([
            {
                "name": "dev",
                "agents": [{
                    "name": "main",
                    "apps": [
                        { "slug": "vscode", "external": false },
                        { "slug": "status", "external": true, "url": "https://status.example.com" }
                    ]
                }]
            }
        ])))
        .mount(&server)
        .await;

    let dir = tempfile::tempdir().unwrap();
    let env = remote_env(&server, dir.path());
    let base = server.uri();
    let cases = [
        (vec![WORKSPACE_ID], format!("{base}/@alice/dev")),
        (
            vec![WORKSPACE_ID, "--editor", "terminal"],
            format!("{base}/@alice/dev.main/terminal"),
        ),
        (
            vec![WORKSPACE_ID, "--editor", "vscode"],
            format!("{base}/@alice/dev.main/apps/vscode"),
        ),
        (
            vec![WORKSPACE_ID, "--editor", "status"],
            "https://status.example.com".to_owned(),
        ),
    ];
    for (extra, expected) in cases {
        let mut argv = vec!["ws", "open"];
        argv.extend(extra);
        let (code, out, err) = run(&argv, &env).await;
        assert_eq!(code, 0, "argv {argv:?} stderr: {err}");
        assert_eq!(out.trim(), expected, "argv {argv:?}");
    }

    let (code, out, err) = run(&["ws", "open", WORKSPACE_ID, "--editor", "figma"], &env).await;
    assert_eq!(code, 1);
    assert!(out.is_empty(), "stdout: {out}");
    assert!(
        err.contains("no app \"figma\"") && err.contains("vscode, status"),
        "stderr: {err}"
    );
}

#[tokio::test]
async fn workspace_open_prints_vscode_desktop_display_app_url() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/workspaces/{WORKSPACE_ID}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": WORKSPACE_ID,
            "name": "dev",
            "owner_name": "alice",
            "latest_build": { "id": BUILD_ID }
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/builds/{BUILD_ID}/resources")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([
            {
                "name": "dev",
                "agents": [{
                    "name": "main",
                    "parent_id": null,
                    "display_apps": ["vscode"],
                    "apps": []
                }]
            }
        ])))
        .mount(&server)
        .await;

    let dir = tempfile::tempdir().unwrap();
    let env = remote_env(&server, dir.path());
    let (code, out, err) = run(&["ws", "open", WORKSPACE_ID, "--editor", "vscode"], &env).await;
    assert_eq!(code, 0, "stderr: {err}");
    assert_eq!(
        out.trim(),
        "vscode-remote://ssh-remote+libredev-dev/home/coder/workspace"
    );
}

#[tokio::test]
async fn templates_delete_resolves_the_name_and_deletes() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/templates"))
        .and(query_param_is_missing("after"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": [{ "id": TEMPLATE_ID, "name": "base" }],
            "next_cursor": null
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .and(path(format!("/api/v1/templates/{TEMPLATE_ID}")))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&server)
        .await;

    let dir = tempfile::tempdir().unwrap();
    let (code, out, err) = run(
        &["templates", "delete", "base", "--yes"],
        &remote_env(&server, dir.path()),
    )
    .await;
    assert_eq!(code, 0, "stderr: {err}");
    assert!(
        out.contains(&format!("ok: DELETE /api/v1/templates/{TEMPLATE_ID}")),
        "stdout: {out}"
    );
    server.verify().await;
}

#[tokio::test]
async fn templates_delete_force_appends_the_force_query() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/templates"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": [{ "id": TEMPLATE_ID, "name": "base" }],
            "next_cursor": null
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .and(path(format!("/api/v1/templates/{TEMPLATE_ID}")))
        .and(query_param("force", "true"))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&server)
        .await;

    let dir = tempfile::tempdir().unwrap();
    let (code, out, err) = run(
        &["templates", "delete", "base", "--yes", "--force"],
        &remote_env(&server, dir.path()),
    )
    .await;
    assert_eq!(code, 0, "stderr: {err}");
    assert!(
        out.contains(&format!(
            "ok: DELETE /api/v1/templates/{TEMPLATE_ID}?force=true"
        )),
        "stdout: {out}"
    );
    server.verify().await;
}

#[tokio::test]
async fn templates_delete_surfaces_the_workspace_conflict() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/templates"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": [{ "id": TEMPLATE_ID, "name": "base" }],
            "next_cursor": null
        })))
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .and(path(format!("/api/v1/templates/{TEMPLATE_ID}")))
        .respond_with(ResponseTemplate::new(409).set_body_json(json!({
            "message": "template base has 2 active workspaces (alpha, beta); delete them first or repeat with force",
            "code": "CONFLICT"
        })))
        .expect(1)
        .mount(&server)
        .await;

    let dir = tempfile::tempdir().unwrap();
    let (code, _out, err) = run(
        &["templates", "delete", "base", "--yes"],
        &remote_env(&server, dir.path()),
    )
    .await;
    assert_ne!(code, 0);
    assert!(err.contains("2 active workspaces"), "stderr: {err}");
    assert!(err.contains("force"), "stderr: {err}");
    server.verify().await;
}

#[tokio::test]
async fn templates_delete_prompt_requires_the_exact_name() {
    let server = MockServer::start().await;
    let dir = tempfile::tempdir().unwrap();
    let env = remote_env(&server, dir.path());

    // A mismatched answer aborts before any request goes out.
    let mut out = Vec::new();
    let mut err = Vec::new();
    let mut input = std::io::Cursor::new(b"nope\n".to_vec());
    let code = libredev_cli::execute_with_input(
        ["libredev", "templates", "delete", "base"],
        &env,
        &mut input,
        true,
        &mut out,
        &mut err,
    )
    .await;
    assert_ne!(code, 0);
    let prompt = String::from_utf8(out).expect("stdout");
    assert!(
        prompt.contains("Type the template name to confirm"),
        "{prompt}"
    );
    assert!(
        server.received_requests().await.unwrap().is_empty(),
        "a mismatched confirmation must not hit the wire"
    );

    // The matching answer proceeds to the real delete.
    Mock::given(method("GET"))
        .and(path("/api/v1/templates"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": [{ "id": TEMPLATE_ID, "name": "base" }],
            "next_cursor": null
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .and(path(format!("/api/v1/templates/{TEMPLATE_ID}")))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&server)
        .await;
    let mut out = Vec::new();
    let mut err = Vec::new();
    let mut input = std::io::Cursor::new(b"base\n".to_vec());
    let code = libredev_cli::execute_with_input(
        ["libredev", "templates", "delete", "base"],
        &env,
        &mut input,
        true,
        &mut out,
        &mut err,
    )
    .await;
    assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
    let stdout = String::from_utf8(out).expect("stdout");
    assert!(
        stdout.contains(&format!("ok: DELETE /api/v1/templates/{TEMPLATE_ID}")),
        "stdout mismatch"
    );
    server.verify().await;
}

#[tokio::test]
async fn templates_modify_sends_the_requested_metadata_patch() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/templates"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": [{ "id": TEMPLATE_ID, "name": "base" }],
            "next_cursor": null
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("PATCH"))
        .and(path(format!("/api/v1/templates/{TEMPLATE_ID}")))
        .and(body_json(json!({
            "display_name": "Docker CE",
            "icon": "/icon/docker.svg",
            "deprecation_message": "use kubernetes instead"
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": TEMPLATE_ID,
            "name": "base",
            "display_name": "Docker CE",
            "icon": "/icon/docker.svg",
            "deprecated_reason": "use kubernetes instead"
        })))
        .expect(1)
        .mount(&server)
        .await;

    let dir = tempfile::tempdir().unwrap();
    let (code, out, err) = run(
        &[
            "templates",
            "modify",
            "base",
            "--display-name",
            "Docker CE",
            "--icon",
            "/icon/docker.svg",
            "--deprecate",
            "use kubernetes instead",
        ],
        &remote_env(&server, dir.path()),
    )
    .await;
    assert_eq!(code, 0, "stderr: {err}");
    assert!(out.contains("Docker CE"), "stdout: {out}");
    server.verify().await;
}

#[tokio::test]
async fn templates_modify_without_changes_refuses_locally() {
    let server = MockServer::start().await;
    let dir = tempfile::tempdir().unwrap();
    let (code, _out, err) = run(
        &["templates", "modify", "base"],
        &remote_env(&server, dir.path()),
    )
    .await;
    assert_ne!(code, 0);
    assert!(err.contains("no requested changes"), "stderr: {err}");
    assert!(server.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn templates_versions_promote_updates_the_active_version() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/templates"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": [{ "id": TEMPLATE_ID, "name": "base" }],
            "next_cursor": null
        })))
        .expect(2)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/templates/{TEMPLATE_ID}/versions")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": [version_record("succeeded")],
            "total": 1
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path(format!(
            "/api/v1/templates/{TEMPLATE_ID}/versions/active"
        )))
        .and(body_json(json!({ "version_id": VERSION_ID })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": TEMPLATE_ID,
            "name": "base",
            "active_version_id": VERSION_ID
        })))
        .expect(1)
        .mount(&server)
        .await;

    let dir = tempfile::tempdir().unwrap();
    let (code, out, err) = run(
        &["templates", "versions", "promote", "base", "auto-2"],
        &remote_env(&server, dir.path()),
    )
    .await;
    assert_eq!(code, 0, "stderr: {err}");
    assert!(out.contains(VERSION_ID), "stdout: {out}");
    server.verify().await;
}

#[tokio::test]
async fn templates_presets_lists_the_active_version_presets() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/templates"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": [{ "id": TEMPLATE_ID, "name": "base" }],
            "next_cursor": null
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/templates/{TEMPLATE_ID}/presets")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([
            {
                "id": VERSION_ID,
                "template_version_id": VERSION_ID,
                "name": "medium",
                "description": "balanced",
                "icon": "",
                "is_default": true,
                "default_values": [{ "name": "size", "value": "m" }],
                "created_at": "2026-01-01T00:00:00Z",
                "updated_at": "2026-01-01T00:00:00Z"
            }
        ])))
        .expect(1)
        .mount(&server)
        .await;

    let dir = tempfile::tempdir().unwrap();
    let (code, out, err) = run(
        &["templates", "presets", "base"],
        &remote_env(&server, dir.path()),
    )
    .await;
    assert_eq!(code, 0, "stderr: {err}");
    assert!(out.contains("medium"), "stdout: {out}");
    assert!(out.contains("balanced"), "stdout: {out}");
    server.verify().await;
}

/// `--template-version` resolves the version (by name) and enumerates the
/// version-scoped route; the active-version route must never be hit.
#[tokio::test]
async fn templates_presets_template_version_targets_the_version_route() {
    let server = MockServer::start().await;
    // `resolve_template_id` runs once for the template and once again inside
    // `resolve_version_id`.
    Mock::given(method("GET"))
        .and(path("/api/v1/templates"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": [{ "id": TEMPLATE_ID, "name": "base" }],
            "next_cursor": null
        })))
        .expect(2)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/templates/{TEMPLATE_ID}/versions")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": [
                { "id": "018f6d7f-0000-7000-8000-000000000001", "name": "v1" },
                { "id": VERSION_ID, "name": "v2" }
            ],
            "next_cursor": null
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!(
            "/api/v1/templates/{TEMPLATE_ID}/versions/{VERSION_ID}/presets"
        )))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([
            {
                "id": "018f6d7f-0000-7000-8000-000000000002",
                "template_version_id": VERSION_ID,
                "name": "v2-only",
                "description": "pinned",
                "icon": "",
                "is_default": false,
                "default_values": [{ "name": "region", "value": "eu" }],
                "created_at": "2026-01-01T00:00:00Z",
                "updated_at": "2026-01-01T00:00:00Z"
            }
        ])))
        .expect(1)
        .mount(&server)
        .await;

    let dir = tempfile::tempdir().unwrap();
    let (code, out, err) = run(
        &["templates", "presets", "base", "--template-version", "v2"],
        &remote_env(&server, dir.path()),
    )
    .await;
    assert_eq!(code, 0, "stderr: {err}");
    assert!(out.contains("v2-only"), "stdout: {out}");
    assert!(out.contains("pinned"), "stdout: {out}");
    server.verify().await;
}

#[tokio::test]
async fn templates_versions_archive_and_unarchive_patch_the_flag() {
    for (verb, archived) in [("archive", true), ("unarchive", false)] {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/v1/templates"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "items": [{ "id": TEMPLATE_ID, "name": "base" }],
                "next_cursor": null
            })))
            .expect(2)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/api/v1/templates/{TEMPLATE_ID}/versions")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "items": [version_record("succeeded")],
                "total": 1
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("PATCH"))
            .and(path(format!(
                "/api/v1/templates/{TEMPLATE_ID}/versions/{VERSION_ID}"
            )))
            .and(body_json(json!({ "archived": archived })))
            .respond_with(ResponseTemplate::new(200).set_body_json({
                let mut record = version_record("succeeded");
                record["archived"] = json!(archived);
                record
            }))
            .expect(1)
            .mount(&server)
            .await;

        let dir = tempfile::tempdir().unwrap();
        let (code, out, err) = run(
            &["templates", "versions", verb, "base", "auto-2"],
            &remote_env(&server, dir.path()),
        )
        .await;
        assert_eq!(code, 0, "{verb} stderr: {err}");
        assert!(
            out.contains(&format!("\"archived\": {archived}")),
            "{verb} stdout: {out}"
        );
        server.verify().await;
    }
}

#[tokio::test]
async fn templates_versions_archive_surfaces_the_active_version_conflict() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/templates"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": [{ "id": TEMPLATE_ID, "name": "base" }],
            "next_cursor": null
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/templates/{TEMPLATE_ID}/versions")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": [version_record("succeeded")],
            "total": 1
        })))
        .mount(&server)
        .await;
    Mock::given(method("PATCH"))
        .and(path(format!("/api/v1/templates/{TEMPLATE_ID}/versions/{VERSION_ID}")))
        .respond_with(ResponseTemplate::new(409).set_body_json(json!({
            "message": "version auto-2 is the active version of template base; promote another version before archiving it",
            "code": "CONFLICT"
        })))
        .expect(1)
        .mount(&server)
        .await;

    let dir = tempfile::tempdir().unwrap();
    let (code, _out, err) = run(
        &["templates", "versions", "archive", "base", "auto-2"],
        &remote_env(&server, dir.path()),
    )
    .await;
    assert_ne!(code, 0);
    assert!(err.contains("active version"), "stderr: {err}");
    assert!(err.contains("promote"), "stderr: {err}");
    server.verify().await;
}

// ---------------------------------------------------------------------------
// `templates push` and `provisioner daemon`
// ---------------------------------------------------------------------------

const FILE_ID: &str = "01890a5c-45d7-7e89-8f3a-bcf4c924f320";
const VERSION_ID: &str = "01890a5c-45d7-7e89-8f3a-bcf4c924f321";
const IMPORT_JOB_ID: &str = "01890a5c-45d7-7e89-8f3a-bcf4c924f322";

/// A version record shaped exactly like the control plane's `VersionRecord`.
fn version_record(job_status: &str) -> Value {
    json!({
        "id": VERSION_ID,
        "template_id": TEMPLATE_ID,
        "organization_id": ORG_ID,
        "name": "auto-2",
        "message": "",
        "readme": "",
        "source_file_id": FILE_ID,
        "import_job_id": IMPORT_JOB_ID,
        "archived": false,
        "job_status": job_status,
        "created_at": "2026-01-01T00:00:00Z",
        "updated_at": "2026-01-01T00:00:00Z",
    })
}

fn build_push_source(dir: &Path) {
    std::fs::create_dir_all(dir.join("modules/vpc")).unwrap();
    std::fs::create_dir_all(dir.join(".git")).unwrap();
    std::fs::write(dir.join("libredev.yaml"), "version: 1\n").unwrap();
    std::fs::write(
        dir.join("main.tf"),
        "resource \"libredev_agent\" \"this\" {}\n",
    )
    .unwrap();
    std::fs::write(dir.join("modules/vpc/main.tf"), "// nested module\n").unwrap();
    std::fs::write(dir.join(".git/config"), "secret = true\n").unwrap();
    std::fs::write(dir.join("terraform.tfstate"), "{}\n").unwrap();
}

async fn mount_push_api(server: &MockServer, version_status: &str) {
    Mock::given(method("GET"))
        .and(path("/api/v1/templates"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": [{"id": TEMPLATE_ID, "name": "base"}],
            "total": 1,
        })))
        .mount(server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/v1/files"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "id": FILE_ID,
            "hash": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
        })))
        .mount(server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!("/api/v1/templates/{TEMPLATE_ID}/versions")))
        .respond_with(ResponseTemplate::new(201).set_body_json(version_record(version_status)))
        .mount(server)
        .await;
    Mock::given(method("PUT"))
        .and(path(format!(
            "/api/v1/templates/{TEMPLATE_ID}/versions/active"
        )))
        .and(body_json(json!({ "version_id": VERSION_ID })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"items": [], "total": 0})))
        .mount(server)
        .await;
}

#[tokio::test]
async fn templates_push_uploads_a_deterministic_bundle_and_activates_the_version() {
    let server = MockServer::start().await;
    mount_push_api(&server, "succeeded").await;
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("tpl");
    build_push_source(&source);
    let env = remote_env(&server, dir.path());
    for run_number in 1..=2 {
        let (code, out, err) = run(
            &[
                "templates",
                "push",
                "base",
                source.to_str().unwrap(),
                "--var",
                "region=eu-west-2",
            ],
            &env,
        )
        .await;
        assert_eq!(code, 0, "run {run_number}: {err}");
        assert!(
            out.contains("version auto-2"),
            "run {run_number} stdout: {out}"
        );
    }
    let requests = server.received_requests().await.unwrap();
    let uploads: Vec<Vec<u8>> = requests
        .iter()
        .filter(|request| request.url.path() == "/api/v1/files")
        .map(|request| request.body.clone())
        .collect();
    assert_eq!(uploads.len(), 2);
    assert_eq!(
        uploads[0], uploads[1],
        "an unchanged source must upload byte-identical bundles"
    );
    let bundle = &uploads[0];
    let contains = |needle: &[u8]| bundle.windows(needle.len()).any(|window| window == needle);
    assert!(contains(b"name=\"file\""), "multipart field must be `file`");
    assert!(
        contains(b"filename=\"template.tar\""),
        "multipart filename must be template.tar"
    );
    assert!(contains(b"libredev.yaml"));
    assert!(contains(b"modules/vpc/main.tf"));
    assert!(
        !contains(b".git/config"),
        "ignored VCS metadata reached the bundle"
    );
    assert!(
        !contains(b"terraform.tfstate"),
        "terraform state reached the bundle"
    );
    let version_posts: Vec<&wiremock::Request> = requests
        .iter()
        .filter(|request| request.url.path() == format!("/api/v1/templates/{TEMPLATE_ID}/versions"))
        .collect();
    assert_eq!(version_posts.len(), 2);
    let version_body: Value = serde_json::from_slice(&version_posts[0].body).unwrap();
    assert_eq!(version_body["file_id"], FILE_ID);
    assert_eq!(version_body["parameter_values"]["region"], "eu-west-2");
    assert!(
        version_body.get("name").is_none(),
        "the CLI must let the server assign the version name"
    );
}

#[tokio::test]
async fn templates_push_surfaces_server_validation_details() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/templates"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"items": [], "total": 0})))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/v1/templates"))
        .respond_with(
            ResponseTemplate::new(201).set_body_json(json!({"id": TEMPLATE_ID, "name": "base"})),
        )
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/v1/files"))
        .respond_with(
            ResponseTemplate::new(201).set_body_json(json!({"id": FILE_ID, "hash": "sha256:0"})),
        )
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!("/api/v1/templates/{TEMPLATE_ID}/versions")))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({
            "message": "Invalid request.",
            "detail": "archive entry `evil.exe` is not allowlisted",
            "code": "VALIDATION_FAILED",
            "request_id": "req-7",
            "validations": [{
                "field": "archive",
                "detail": "archive entry `evil.exe` is not allowlisted",
            }],
        })))
        .expect(1)
        .mount(&server)
        .await;
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("tpl");
    std::fs::create_dir(&source).unwrap();
    std::fs::write(source.join("libredev.yaml"), "version: 1\n").unwrap();
    std::fs::write(source.join("main.tf"), "// x\n").unwrap();
    let (code, out, err) = run(
        &["templates", "push", "base", source.to_str().unwrap()],
        &remote_env(&server, dir.path()),
    )
    .await;
    assert_eq!(code, 1, "stderr: {err}");
    assert!(out.is_empty(), "stdout: {out}");
    assert!(err.contains("Invalid request."), "stderr: {err}");
    assert!(err.contains("VALIDATION_FAILED"), "stderr: {err}");
    assert!(
        err.contains("archive: archive entry `evil.exe` is not allowlisted"),
        "stderr: {err}"
    );
    let requests = server.received_requests().await.unwrap();
    assert!(
        requests.iter().all(|request| {
            request.url.path() != format!("/api/v1/templates/{TEMPLATE_ID}/versions/active")
        }),
        "a rejected version must not be activated"
    );
    server.verify().await;
}

#[tokio::test]
async fn templates_push_exits_nonzero_when_the_import_job_fails() {
    let server = MockServer::start().await;
    mount_push_api(&server, "running").await;
    Mock::given(method("GET"))
        .and(path(format!(
            "/api/v1/templates/{TEMPLATE_ID}/versions/{VERSION_ID}"
        )))
        .respond_with(ResponseTemplate::new(200).set_body_json(version_record("failed")))
        .mount(&server)
        .await;
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("tpl");
    build_push_source(&source);
    let (code, out, err) = run(
        &["templates", "push", "base", source.to_str().unwrap()],
        &remote_env(&server, dir.path()),
    )
    .await;
    assert_eq!(code, 1, "stderr: {err}");
    assert!(out.is_empty(), "stdout must not claim a push: {out}");
    assert!(err.contains("ended failed"), "stderr: {err}");
    assert!(err.contains("not activated"), "stderr: {err}");
    let requests = server.received_requests().await.unwrap();
    assert!(
        requests.iter().all(|request| {
            request.url.path() != format!("/api/v1/templates/{TEMPLATE_ID}/versions/active")
        }),
        "a failed version must not be activated"
    );
}

#[tokio::test]
async fn templates_push_without_a_manifest_warns_but_still_uploads() {
    let server = MockServer::start().await;
    mount_push_api(&server, "succeeded").await;
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("tpl");
    std::fs::create_dir(&source).unwrap();
    std::fs::write(source.join("main.tf"), "// x\n").unwrap();
    let (code, out, err) = run(
        &[
            "templates",
            "push",
            "base",
            "--directory",
            source.to_str().unwrap(),
        ],
        &remote_env(&server, dir.path()),
    )
    .await;
    assert_eq!(code, 0, "stderr: {err}");
    assert!(out.contains("warning"), "stdout: {out}");
    assert!(out.contains("libredev.yaml"), "stdout: {out}");
    assert!(out.contains("version auto-2"), "stdout: {out}");
}

#[cfg(unix)]
#[tokio::test]
async fn templates_push_refuses_symlinks_without_contacting_the_server() {
    let server = MockServer::start().await;
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("tpl");
    std::fs::create_dir(&source).unwrap();
    std::fs::write(source.join("libredev.yaml"), "version: 1\n").unwrap();
    std::fs::write(source.join("main.tf"), "// x\n").unwrap();
    std::os::unix::fs::symlink("main.tf", source.join("alias.tf")).unwrap();
    let (code, out, err) = run(
        &["templates", "push", "base", source.to_str().unwrap()],
        &remote_env(&server, dir.path()),
    )
    .await;
    assert_eq!(code, 1, "stderr: {err}");
    assert!(out.is_empty(), "stdout: {out}");
    assert!(err.contains("symlink"), "stderr: {err}");
    assert!(server.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn provisioner_jobs_sends_filters_and_prints_the_queue() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/provisioner-jobs"))
        .and(query_param("kind", "workspace_build"))
        .and(query_param("status", "pending"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": [{
                "id": "018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a55",
                "organization_id": "018f6d7f-0000-7f2e-8a71-8f4d0e7b1a00",
                "initiator_id": "018f6d7f-0000-7f2e-8a71-8f4d0e7b0000",
                "kind": "workspace_build",
                "status": "pending",
                "error": null,
                "error_code": null,
                "created_at": "2026-01-01T00:00:00Z",
                "started_at": null,
                "completed_at": null,
                "canceled_at": null,
                "file_id": "00000000-0000-0000-0000-000000000000",
                "tags": {},
                "queue_position": 1,
                "queue_size": 2,
                "input": {},
                "available_worker_ids": [],
                "logs_overflowed": false
            }],
            "next_cursor": null
        })))
        .expect(1)
        .mount(&server)
        .await;
    let dir = tempfile::tempdir().unwrap();
    let env = remote_env(&server, dir.path());

    let (code, out, err) = run(
        &[
            "provisioner",
            "jobs",
            "--kind",
            "workspace_build",
            "--status",
            "pending",
            "-o",
            "json",
        ],
        &env,
    )
    .await;
    assert_eq!(code, 0, "stderr: {err}");
    let body = serde_json::from_str::<Value>(&out).unwrap();
    assert_eq!(body["items"][0]["status"], "pending");
    assert_eq!(body["items"][0]["queue_position"], 1);
    server.verify().await;
}

#[tokio::test]
async fn provisioner_jobs_without_filters_fetches_the_plain_page() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/provisioner-jobs"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"items": [], "next_cursor": null})),
        )
        .expect(1)
        .mount(&server)
        .await;
    let dir = tempfile::tempdir().unwrap();
    let env = remote_env(&server, dir.path());

    let (code, out, err) = run(&["provisioner", "jobs", "-o", "json"], &env).await;
    assert_eq!(code, 0, "stderr: {err}");
    assert!(out.contains("\"items\""), "stdout: {out}");
    let requests = server.received_requests().await.unwrap();
    let query = requests[0].url.query().unwrap_or_default();
    assert!(
        !query.contains("kind"),
        "unset filters must not be sent: {query}"
    );
}

#[tokio::test]
async fn provisioner_cancel_posts_the_cancel_route_and_prints_the_job() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(
            "/api/v1/provisioner-jobs/018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a55/cancel",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a55",
            "status": "canceled"
        })))
        .expect(1)
        .mount(&server)
        .await;
    let dir = tempfile::tempdir().unwrap();
    let env = remote_env(&server, dir.path());

    let (code, out, err) = run(
        &[
            "provisioner",
            "cancel",
            "018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a55",
        ],
        &env,
    )
    .await;
    assert_eq!(code, 0, "stderr: {err}");
    assert!(out.contains("\"canceled\""), "stdout: {out}");
    server.verify().await;
}

#[tokio::test]
async fn provisioner_cancel_surfaces_a_terminal_conflict() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(
            "/api/v1/provisioner-jobs/018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a55/cancel",
        ))
        .respond_with(ResponseTemplate::new(409).set_body_json(json!({
            "message": "The job has already completed.",
            "code": "CONFLICT"
        })))
        .mount(&server)
        .await;
    let dir = tempfile::tempdir().unwrap();
    let env = remote_env(&server, dir.path());

    let (code, out, err) = run(
        &[
            "provisioner",
            "cancel",
            "018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a55",
        ],
        &env,
    )
    .await;
    assert_eq!(code, 1, "stdout: {out}");
    assert!(out.is_empty(), "stdout: {out}");
    assert!(err.contains("already completed"), "stderr: {err}");
}

#[tokio::test]
async fn provisioner_key_create_posts_to_the_org_scoped_route_and_prints_the_token() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/v1/provisioners/keys"))
        .and(query_param(
            "organization_id",
            "018f6d7f-0000-7f2e-8a71-8f4d0e7b1a00",
        ))
        .and(body_json(
            json!({"name": "tf-prod", "tags": {"env": "prod"}}),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "key": {
                "id": "018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a55",
                "organization_id": "018f6d7f-0000-7f2e-8a71-8f4d0e7b1a00",
                "name": "tf-prod",
                "tags": {"env": "prod"},
                "created_at": "2026-01-01T00:00:00Z"
            },
            "token": "ldv_pr_0196e2c0abcd_q6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6s"
        })))
        .expect(1)
        .mount(&server)
        .await;
    let dir = tempfile::tempdir().unwrap();
    let env = remote_env(&server, dir.path());

    let (code, out, err) = run(
        &[
            "provisioner",
            "key",
            "create",
            "--organization",
            "018f6d7f-0000-7f2e-8a71-8f4d0e7b1a00",
            "--name",
            "tf-prod",
            "--tags",
            "env=prod",
        ],
        &env,
    )
    .await;
    assert_eq!(code, 0, "stderr: {err}");
    assert!(
        out.contains("ldv_pr_0196e2c0abcd"),
        "the one-time token must be printed: {out}"
    );
    assert!(
        err.contains("shown once"),
        "stderr must warn about one-time display: {err}"
    );
    server.verify().await;
}

#[tokio::test]
async fn provisioner_key_create_without_an_organization_fails_before_any_request() {
    let server = MockServer::start().await;
    let dir = tempfile::tempdir().unwrap();
    // The guard fires only when neither --organization nor the ambient
    // context organization exists, so this probe needs a bare env: the
    // shared remote_env seeds LIBREDEV_ORGANIZATION, whose fallback is
    // itself correct behavior (pinned by the org-scoped route test).
    let env = Env::default()
        .with("LIBREDEV_URL", server.uri())
        .with("LIBREDEV_SESSION_TOKEN", "test-token")
        .with("LIBREDEV_CONFIG_DIR", dir.path().to_str().unwrap());

    let (code, out, err) = run(&["provisioner", "key", "create", "--name", "orphan"], &env).await;
    assert_eq!(code, 1, "stdout: {out}");
    assert!(out.is_empty(), "stdout: {out}");
    assert!(err.contains("organization is required"), "stderr: {err}");
    assert!(server.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn provisioner_key_list_and_delete_use_the_key_routes() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/provisioners/keys"))
        .and(query_param(
            "organization_id",
            "018f6d7f-0000-7f2e-8a71-8f4d0e7b1a00",
        ))
        .and(query_param("limit", "5"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": [{
                "id": "018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a55",
                "organization_id": "018f6d7f-0000-7f2e-8a71-8f4d0e7b1a00",
                "name": "tf",
                "tags": {},
                "created_at": "2026-01-01T00:00:00Z"
            }],
            "next_cursor": null
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .and(path(
            "/api/v1/provisioners/keys/018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a55",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a55",
            "organization_id": "018f6d7f-0000-7f2e-8a71-8f4d0e7b1a00",
            "name": "tf",
            "tags": {},
            "created_at": "2026-01-01T00:00:00Z"
        })))
        .expect(1)
        .mount(&server)
        .await;
    let dir = tempfile::tempdir().unwrap();
    let env = remote_env(&server, dir.path());

    let (code, out, err) = run(
        &[
            "provisioner",
            "key",
            "list",
            "--organization",
            "018f6d7f-0000-7f2e-8a71-8f4d0e7b1a00",
            "--limit",
            "5",
            "-o",
            "json",
        ],
        &env,
    )
    .await;
    assert_eq!(code, 0, "stderr: {err}");
    assert!(out.contains("\"tf\""), "stdout: {out}");

    let (code, out, err) = run(
        &[
            "provisioner",
            "key",
            "delete",
            "018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a55",
        ],
        &env,
    )
    .await;
    assert_eq!(code, 0, "stderr: {err}");
    assert!(out.contains("\"tf\""), "stdout: {out}");
    server.verify().await;
}

#[tokio::test]
async fn provisioner_daemon_requires_a_server_url_and_a_stdin_token() {
    let server = MockServer::start().await;
    let dir = tempfile::tempdir().unwrap();
    let env = remote_env(&server, dir.path());
    let (code, out, err) = run(&["provisioner", "daemon"], &env).await;
    assert_eq!(code, 1, "stderr: {err}");
    assert!(out.is_empty(), "stdout: {out}");
    assert!(err.contains("--server-url"), "stderr: {err}");
    let (code, out, err) = run(
        &[
            "provisioner",
            "daemon",
            "--server-url",
            "grpc://127.0.0.1:50051",
        ],
        &env,
    )
    .await;
    assert_eq!(code, 1, "stderr: {err}");
    assert!(out.is_empty(), "stdout: {out}");
    assert!(
        err.contains("--token-stdin") && err.contains("stdin"),
        "stderr: {err}"
    );
    assert!(server.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn provisioner_daemon_rejects_a_malformed_token_before_serving() {
    let server = MockServer::start().await;
    let dir = tempfile::tempdir().unwrap();
    let env = remote_env(&server, dir.path()).with("LIBREDEV_PROVISIONER_PSK", "hunter2");
    // `--server` is the alias the embedded spawner uses (embedded.rs argv).
    let (code, out, err) = run(
        &[
            "provisioner",
            "daemon",
            "--server",
            "grpc://127.0.0.1:50051",
        ],
        &env,
    )
    .await;
    assert_eq!(code, 1, "stderr: {err}");
    assert!(out.is_empty(), "stdout: {out}");
    assert!(
        err.contains("token") && err.contains("malformed"),
        "stderr: {err}"
    );
    assert!(server.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn provisioner_daemon_never_takes_a_token_flag() {
    let server = MockServer::start().await;
    let dir = tempfile::tempdir().unwrap();
    let env = remote_env(&server, dir.path());
    let canonical = "ldv_pr_abcdefghijkl_q6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6s";
    for argv in [
        vec![
            "provisioner",
            "daemon",
            "--server-url",
            "grpc://127.0.0.1:50051",
            "--token",
            canonical,
        ],
        // `--token-stdin` is the honored channel, but an argv `--token`
        // alongside it is still a usage error, never a silent drop.
        vec![
            "provisioner",
            "daemon",
            "--server-url",
            "grpc://127.0.0.1:50051",
            "--token-stdin",
            "--token",
            canonical,
        ],
    ] {
        let (code, out, err) = run(&argv, &env).await;
        assert_eq!(code, libredev_cli::EXIT_USAGE, "argv {argv:?}: {err}");
        assert!(out.is_empty(), "argv {argv:?} wrote stdout: {out}");
        assert!(
            err.contains("unexpected argument '--token'")
                && err.contains("--token-stdin")
                && err.contains("LIBREDEV_PROVISIONER_PSK"),
            "the refusal must name both honored channels: {err}"
        );
    }
    assert!(server.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn provisioner_daemon_rejects_a_short_secret_before_serving() {
    // The shape gate is canonical: `ldv_pr_<id12>_<secret43>`. A legacy
    // 32-char secret in the same envelope must refuse as malformed, naming
    // the expected shape, before any discovery, bind, or dial.
    let server = MockServer::start().await;
    let dir = tempfile::tempdir().unwrap();
    let env = remote_env(&server, dir.path()).with(
        "LIBREDEV_PROVISIONER_PSK",
        "ldv_pr_abcdefghijkl_abcdefghijklmnopqrstuvwxyz012345",
    );
    let (code, out, err) = run(
        &[
            "provisioner",
            "daemon",
            "--server-url",
            "grpc://127.0.0.1:50051",
        ],
        &env,
    )
    .await;
    assert_eq!(code, 1, "stderr: {err}");
    assert!(out.is_empty(), "stdout: {out}");
    assert!(err.contains("malformed"), "stderr: {err}");
    assert!(
        err.contains("ldv_pr_") && err.contains("secret43"),
        "the refusal must name the canonical token shape: {err}"
    );
    assert!(server.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn provisioner_daemon_rejects_a_blank_organization_before_serving() {
    // A blank `--organization` must refuse by naming both honored channels
    // instead of silently falling through to the environment or omitting
    // the declaration: a PSK daemon without an organization is rejected by
    // the control plane on every claim (spec 06 "Auth handshake"). The
    // refusal happens before discovery, bind, or dial.
    let server = MockServer::start().await;
    let dir = tempfile::tempdir().unwrap();
    let env = remote_env(&server, dir.path())
        .with(
            "LIBREDEV_PROVISIONER_PSK",
            "ldv_pr_abcdefghijkl_q6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6s",
        )
        .with("LIBREDEV_ORGANIZATION", "from-env");
    let (code, out, err) = run(
        &[
            "provisioner",
            "daemon",
            "--server-url",
            "grpc://127.0.0.1:50051",
            "--organization",
            " ",
        ],
        &env,
    )
    .await;
    assert_eq!(code, 1, "stderr: {err}");
    assert!(out.is_empty(), "stdout: {out}");
    assert!(
        err.contains("--organization") && err.contains("LIBREDEV_ORGANIZATION"),
        "the refusal must name both honored channels: {err}"
    );
    assert!(server.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn secrets_create_reads_stdin_and_never_prints_the_value() {
    let server = MockServer::start().await;
    let dir = tempfile::tempdir().unwrap();
    let env = remote_env(&server, dir.path());
    Mock::given(method("POST"))
        .and(path("/api/v1/users/me/secrets"))
        .and(query_param("organization", ORG_ID))
        .and(body_json(json!({
            "name": "API_KEY",
            "description": "from stdin",
            "value": "stdin-plaintext",
            "env_name": "API_KEY",
            "file_path": "",
            "enabled": true
        })))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "id": USER_ID,
            "name": "API_KEY",
            "description": "from stdin",
            "env_name": "API_KEY",
            "file_path": "",
            "enabled": true,
            "created_at": "2026-01-01T00:00:00Z",
            "updated_at": "2026-01-01T00:00:00Z"
        })))
        .expect(1)
        .mount(&server)
        .await;

    let (code, out, err) = run_with_stdin(
        &[
            "secrets",
            "create",
            "API_KEY",
            "--description",
            "from stdin",
            "--value-stdin",
        ],
        &env,
        "stdin-plaintext\r\n",
    )
    .await;
    assert_eq!(code, 0, "stderr: {err}");
    assert!(!out.contains("stdin-plaintext"), "stdout leaked: {out}");
    assert!(!err.contains("stdin-plaintext"), "stderr leaked: {err}");
}

#[tokio::test]
async fn secrets_update_supports_stdin_values_and_metadata_only_disable() {
    let server = MockServer::start().await;
    let dir = tempfile::tempdir().unwrap();
    let env = remote_env(&server, dir.path());
    Mock::given(method("PATCH"))
        .and(path(format!("/api/v1/users/me/secrets/{USER_ID}")))
        .and(query_param("organization", ORG_ID))
        .and(body_json(
            json!({"value": "replacement-plaintext", "enabled": true}),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": USER_ID,
            "name": "API_KEY",
            "enabled": true
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("PATCH"))
        .and(path(format!("/api/v1/users/me/secrets/{USER_ID}")))
        .and(query_param("organization", ORG_ID))
        .and(body_json(json!({"enabled": false})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": USER_ID,
            "name": "API_KEY",
            "enabled": false
        })))
        .expect(1)
        .mount(&server)
        .await;

    let (code, out, err) = run_with_stdin(
        &["secrets", "update", USER_ID, "--enable", "--value-stdin"],
        &env,
        "replacement-plaintext\n",
    )
    .await;
    assert_eq!(code, 0, "stderr: {err}");
    assert!(!out.contains("replacement-plaintext"));
    assert!(!err.contains("replacement-plaintext"));

    // No stdin is needed for a metadata-only transition.
    let (code, _, err) = run_with_stdin(
        &["secrets", "update", USER_ID, "--disable"],
        &env,
        "this-must-not-be-read",
    )
    .await;
    assert_eq!(code, 0, "stderr: {err}");
}

#[test]
fn secrets_reject_value_on_the_command_line() {
    let error = Cli::try_parse_from([
        "libredev",
        "secrets",
        "create",
        "API_KEY",
        "--value",
        "argv-plaintext",
    ])
    .expect_err("--value must not exist");
    let rendered = error.to_string();
    assert!(rendered.contains("--value"));
    assert!(!rendered.contains("argv-plaintext"));
}

#[tokio::test]
async fn secrets_create_rejects_empty_stdin_before_sending() {
    let server = MockServer::start().await;
    let dir = tempfile::tempdir().unwrap();
    let env = remote_env(&server, dir.path());
    let (code, out, err) = run_with_stdin(
        &["secrets", "create", "API_KEY", "--value-stdin"],
        &env,
        "\r\n",
    )
    .await;
    assert_eq!(code, 1);
    assert!(out.is_empty());
    assert!(err.contains("secret value is required"), "{err}");
    assert!(server.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn tokens_list_all_uses_the_fleet_route_and_shares_owner_column() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/users/me/tokens"))
        .and(query_param("include_all", "true"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([
            {
                "id": "abcdef123456",
                "user_id": USER_ID,
                "name": "ci",
                "kind": "pat",
                "scopes": ["read"],
                "allowed_resources": ["22222222-2222-4222-8222-222222222222"],
                "username": "ada",
                "created_at": "2026-01-01T00:00:00Z",
                "expires_at": "2027-01-01T00:00:00Z",
                "last_used_at": null,
                "revoked_at": null
            }
        ])))
        .expect(1)
        .mount(&server)
        .await;
    let dir = tempfile::tempdir().unwrap();
    let (code, out, err) = run(
        &["tokens", "ls", "--all", "--json"],
        &remote_env(&server, dir.path()),
    )
    .await;
    assert_eq!(code, 0, "stderr: {err}");
    let rows = serde_json::from_str::<Value>(&out).unwrap();
    assert_eq!(rows[0]["username"], "ada");
    assert_eq!(
        rows[0]["allowed_resources"],
        json!(["22222222-2222-4222-8222-222222222222"])
    );
    assert!(!out.contains(USER_ID));
    assert!(!out.contains("abcdef123456"));
    server.verify().await;
}

#[tokio::test]
async fn tokens_scopes_lists_the_public_catalog_with_stable_output() {
    let server = MockServer::start().await;
    let catalog = json!({
        "scopes": [
            {"name": "read", "description": "Read-side verb: passes every read gate."},
            {"name": "libredev:all", "description": "Everything scope."},
            {"name": "workspace:create", "description": "Create workspaces."}
        ]
    });
    Mock::given(method("GET"))
        .and(path("/api/v1/auth/scopes"))
        .respond_with(ResponseTemplate::new(200).set_body_json(catalog.clone()))
        .expect(2)
        .mount(&server)
        .await;
    let dir = tempfile::tempdir().unwrap();

    // Table output: stable NAME/DESCRIPTION columns in server catalog order.
    let (code, out, err) = run(&["tokens", "scopes"], &remote_env(&server, dir.path())).await;
    assert_eq!(code, 0, "stderr: {err}");
    assert!(out.starts_with("NAME"), "stdout: {out}");
    assert!(out.contains("DESCRIPTION"), "stdout: {out}");
    let positions = ["read", "libredev:all", "workspace:create"]
        .iter()
        .map(|name| {
            out.find(name)
                .unwrap_or_else(|| panic!("`{name}` missing: {out}"))
        })
        .collect::<Vec<_>>();
    assert!(
        positions.windows(2).all(|pair| pair[0] < pair[1]),
        "stdout: {out}"
    );
    assert!(out.contains("Read-side verb"), "stdout: {out}");
    assert!(out.contains("Create workspaces."), "stdout: {out}");

    // JSON output: the server projection, byte-for-byte.
    let (code, out, err) = run(
        &["tokens", "scopes", "--json"],
        &remote_env(&server, dir.path()),
    )
    .await;
    assert_eq!(code, 0, "stderr: {err}");
    assert_eq!(
        out.trim(),
        serde_json::to_string_pretty(&catalog).expect("pretty")
    );
    server.verify().await;

    // A deployment without the route fails loudly; it never prints a fake
    // empty catalog.
    let missing = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/auth/scopes"))
        .respond_with(ResponseTemplate::new(404).set_body_json(json!({"message": "not found"})))
        .expect(1)
        .mount(&missing)
        .await;
    let (code, out, err) = run(&["tokens", "scopes"], &remote_env(&missing, dir.path())).await;
    assert_eq!(code, 1);
    assert!(out.is_empty(), "stdout: {out}");
    assert!(err.contains("HTTP 404"), "stderr: {err}");
}

#[tokio::test]
async fn tokens_list_filters_encode_expiry_revocation_and_kind() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/users/me/tokens"))
        .and(query_param("kind", "pat"))
        .and(query_param("include_expired", "false"))
        .and(query_param("include_revoked", "false"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
        .expect(1)
        .mount(&server)
        .await;
    let dir = tempfile::tempdir().unwrap();
    let (code, _, err) = run(
        &[
            "tokens",
            "ls",
            "--kind",
            "pat",
            "--hide-expired",
            "--hide-revoked",
            "--json",
        ],
        &remote_env(&server, dir.path()),
    )
    .await;
    assert_eq!(code, 0, "stderr: {err}");
    server.verify().await;
}

#[tokio::test]
async fn token_create_for_another_user_sends_the_allow_list() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/v1/users/ada/tokens"))
        .and(body_json(json!({
            "name": "ops",
            "scopes": ["application"],
            "allowed_resources": [
                "22222222-2222-4222-8222-222222222222",
                "33333333-3333-4333-8333-333333333333"
            ]
        })))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({ "token": "ldv_pat_new" })))
        .expect(1)
        .mount(&server)
        .await;
    let dir = tempfile::tempdir().unwrap();
    let (code, out, err) = run(
        &[
            "tokens",
            "create",
            "ops",
            "--scope",
            "application",
            "--allowed-resource",
            "22222222-2222-4222-8222-222222222222",
            "--allowed-resource",
            "33333333-3333-4333-8333-333333333333",
            "--user",
            "ada",
        ],
        &remote_env(&server, dir.path()),
    )
    .await;
    assert_eq!(code, 0, "stderr: {err}");
    assert_eq!(
        serde_json::from_str::<Value>(&out).unwrap()["token"],
        "ldv_pat_new"
    );
    server.verify().await;
}

#[tokio::test]
async fn token_revoke_in_another_users_scope_resolves_names() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/users/ada/tokens"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([{
            "id": "abcdef123456",
            "name": "ci",
            "scopes": ["application"],
            "expires_at": "2027-01-01T00:00:00Z",
            "last_used_at": null
        }])))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .and(path("/api/v1/users/ada/tokens/abcdef123456"))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&server)
        .await;
    let dir = tempfile::tempdir().unwrap();
    let (code, _, err) = run(
        &["tokens", "revoke", "ci", "--user", "ada"],
        &remote_env(&server, dir.path()),
    )
    .await;
    assert_eq!(code, 0, "stderr: {err}");
    server.verify().await;
}

#[tokio::test]
async fn token_revoke_all_sweeps_the_target_user() {
    let server = MockServer::start().await;
    Mock::given(method("DELETE"))
        .and(path("/api/v1/users/ada/tokens"))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&server)
        .await;
    let dir = tempfile::tempdir().unwrap();
    let (code, _, err) = run(
        &["tokens", "revoke", "--all", "--user", "ada"],
        &remote_env(&server, dir.path()),
    )
    .await;
    assert_eq!(code, 0, "stderr: {err}");
    server.verify().await;
}

#[tokio::test]
async fn token_revoke_without_a_reference_is_a_local_error() {
    let server = MockServer::start().await;
    let dir = tempfile::tempdir().unwrap();
    let (code, out, err) = run(&["tokens", "revoke"], &remote_env(&server, dir.path())).await;
    assert_eq!(code, 1, "stderr: {err}");
    assert!(out.is_empty(), "stdout: {out}");
    assert!(err.contains("token name or ID"), "stderr: {err}");
    assert!(server.received_requests().await.unwrap().is_empty());
}
