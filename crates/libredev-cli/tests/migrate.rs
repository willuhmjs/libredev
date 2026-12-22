//! Integration coverage for the schema verbs against a real Postgres:
//! `server migrate` and the hidden `migrate up|down` drive libredev-db's
//! directional runner, and every outcome (applied, no-op, forward-only down)
//! is reported truthfully. Skips without Docker outside CI.
//!
//! The second half covers the spec 24 importer (`migrate from-coder`):
//! offline planning over the captured fixture bundles and application
//! against wiremock stubs of the target API. No test reaches a real
//! control plane.

use std::path::{Path, PathBuf};

use libredev_cli::Env;
use libredev_cli::cli::{PasswordPolicyChoice, TemplateVersionScope};
use libredev_cli::migrate::{self, Entities, OrgFilter, Selection};
use libredev_db::{TestPg, bundled_migrations};
use serde_json::{Value, json};
use wiremock::matchers::{body_partial_json, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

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

/// Fixture bundle path inside this crate.
fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/bundles")
        .join(name)
}

/// A plan-only selection rooted at `workdir`.
fn offline_selection(workdir: &Path) -> Selection {
    Selection {
        orgs: OrgFilter::All,
        entities: Entities::all(),
        versions: TemplateVersionScope::Active,
        password_policy: PasswordPolicyChoice::Reset,
        dry_run: true,
        continue_on_error: true,
        workdir: workdir.to_path_buf(),
        mapping: workdir.join("coder-to-libredev.json"),
    }
}

fn plan_basic() -> migrate::Plan {
    let bundle = migrate::load_bundle(&fixture("basic")).expect("basic bundle loads");
    let dir = tempfile::tempdir().unwrap();
    migrate::build_plan(&bundle, &offline_selection(dir.path())).expect("basic plan builds")
}

#[test]
fn importer_plan_covers_every_delivered_phase() {
    let plan = plan_basic();
    assert_eq!(plan.organizations, ["default", "dev"]);
    assert_eq!(plan.bundle.source_url, "https://coder.example.com");

    let by_kind = |kind: &str| -> Vec<String> {
        plan.actions
            .iter()
            .filter(|action| action.kind == kind)
            .map(|action| action.key.clone())
            .collect()
    };
    assert_eq!(by_kind("organization"), ["default", "dev"]);
    assert_eq!(by_kind("user"), ["alice", "bob", "carol"]);
    assert_eq!(by_kind("member"), ["dev:alice", "dev:bob", "dev:carol"]);
    assert_eq!(by_kind("group"), ["dev/platform", "dev/oidc-synced"]);
    assert_eq!(by_kind("template"), ["dev/base", "dev/acl-demo"]);

    // Active-only version scope: base imports v2 (active), not archived v1.
    let base = plan
        .actions
        .iter()
        .find(|action| action.key == "dev/base")
        .expect("base action");
    let versions = base.body["versions"].as_array().expect("versions");
    assert_eq!(versions.len(), 1);
    assert_eq!(versions[0]["coder_version"], "v2");
    assert_eq!(versions[0]["active"], true);
    assert!(
        base.notes
            .iter()
            .any(|note| note.contains("region") && note.contains("token (sensitive)")),
        "rich parameters must surface as review notes: {:?}",
        base.notes
    );
    let acl = plan
        .actions
        .iter()
        .find(|action| action.key == "dev/acl-demo")
        .expect("acl-demo action");
    assert!(
        acl.notes.iter().any(|note| note.contains("ACL")),
        "template ACL must surface as drift: {:?}",
        acl.notes
    );

    // Suspended source users arrive dormant with a semantic note.
    let carol = plan
        .actions
        .iter()
        .find(|action| action.key == "carol")
        .expect("carol action");
    assert_eq!(carol.body["status"], "dormant");
    assert_eq!(carol.body["suspended"], true);
    assert!(carol.notes.iter().any(|note| note.contains("dormant")));
    let alice = plan
        .actions
        .iter()
        .find(|action| action.key == "alice")
        .expect("alice action");
    assert!(
        alice
            .notes
            .iter()
            .any(|note| note.contains("quiet_hours_schedule")),
        "quiet hours must be reported as dropped"
    );

    // Quota durations convert to milliseconds.
    let platform = plan
        .actions
        .iter()
        .find(|action| action.key == "dev/platform")
        .expect("platform action");
    assert_eq!(platform.body["quota_allowance_ms"], 2_592_000_000i64);

    let refused: Vec<&str> = plan.refusals.iter().map(|r| r.phase.as_str()).collect();
    assert_eq!(
        refused,
        [
            "workspaces",
            "audit",
            "notification-preferences",
            "build-states"
        ]
    );
    let workspace = &plan.refusals[0];
    assert!(
        workspace.reason.contains("POST /api/v1/workspaces"),
        "{workspace:?}"
    );
    assert!(
        workspace.advice.contains("manual inventory"),
        "{workspace:?}"
    );
    assert!(
        plan.refusals[1]
            .reason
            .contains("ingestion design is a separate spec"),
        "audit refusal must quote spec 24: {:?}",
        plan.refusals[1]
    );

    let sections: Vec<&str> = plan.manual.iter().map(|row| row.section.as_str()).collect();
    assert_eq!(
        sections,
        [
            "workspaces",
            "workspace-secrets",
            "user-secrets",
            "api-keys",
            "provisioner-daemons",
            "oauth2-apps",
        ]
    );
    let recreate = &plan.manual[0];
    assert_eq!(recreate.detail["owner"], "alice");
    assert_eq!(recreate.detail["template"], "base");
    assert_eq!(recreate.detail["parameters"]["region"], "us-east-1");
    assert_eq!(
        recreate.detail["parameters"]["token"],
        "<sensitive: not captured>"
    );

    let rendered = serde_json::to_string(&plan).unwrap();
    assert!(
        !rendered.contains(env!("CARGO_MANIFEST_DIR")),
        "plan JSON must not embed absolute bundle paths"
    );
}

#[test]
fn importer_plan_honors_entity_selection() {
    let bundle = migrate::load_bundle(&fixture("basic")).expect("basic bundle loads");
    let dir = tempfile::tempdir().unwrap();
    let mut sel = offline_selection(dir.path());
    sel.entities = Entities {
        orgs: true,
        users: true,
        members: false,
        groups: false,
        templates: false,
    };
    let plan = migrate::build_plan(&bundle, &sel).expect("narrow plan builds");
    assert_eq!(plan.actions.len(), 5);
    assert!(
        plan.actions
            .iter()
            .all(|action| matches!(action.kind.as_str(), "organization" | "user")),
        "narrow plan leaked: {:?}",
        plan.actions.iter().map(|a| &a.kind).collect::<Vec<_>>()
    );
    // Captured-but-unmapped data still refuses loudly.
    assert_ne!(plan.refusals, [] as [libredev_cli::migrate::Refusal; 0]);
}

#[test]
fn importer_plan_names_every_gap_in_the_rejects_bundle() {
    let bundle = migrate::load_bundle(&fixture("rejects")).expect("rejects bundle loads");
    let dir = tempfile::tempdir().unwrap();
    let plan =
        migrate::build_plan(&bundle, &offline_selection(dir.path())).expect("rejects plan builds");
    assert_eq!(plan.actions.len(), 1);
    assert_eq!(plan.actions[0].kind, "organization");
    assert_eq!(plan.refusals.len(), 3);
    let rendered = serde_json::to_string(&plan.refusals).unwrap();
    assert!(rendered.contains("teleport"), "{rendered}");
    assert!(rendered.contains("spec 24 section 3"), "{rendered}");
    assert!(rendered.contains("evil.exe"), "{rendered}");
    assert!(
        rendered.contains("uncompressed tar"),
        "zip-shaped source must name the archive gap: {rendered}"
    );
}

#[test]
fn importer_plan_rejects_unknown_organizations() {
    let bundle = migrate::load_bundle(&fixture("basic")).expect("basic bundle loads");
    let dir = tempfile::tempdir().unwrap();
    let mut sel = offline_selection(dir.path());
    sel.orgs = OrgFilter::Names(["does-not-exist".to_owned()].into());
    let error = migrate::build_plan(&bundle, &sel).unwrap_err().to_string();
    assert!(error.contains("does-not-exist"), "{error}");
    assert!(error.contains("default"), "{error}");
}

#[tokio::test]
async fn migrate_commands_drive_the_real_runner() {
    let Ok(Some(pg)) = TestPg::start_or_skip().await else {
        eprintln!("skipping: no Docker Postgres available for migrate tests");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let config_dir = dir.path().to_str().unwrap().to_owned();

    // `server migrate` applies the bundled migrations from the config URL.
    let bundled = bundled_migrations().expect("bundled migrations load in-tree");
    let db = pg.fresh_db("cli_server_migrate").await.unwrap();
    let env = Env::default()
        .with("LIBREDEV_PG_CONNECTION_URL", db.url.clone())
        .with("LIBREDEV_CONFIG_DIR", config_dir.clone());
    let (code, out, err) = run(&["server", "migrate"], &env).await;
    assert_eq!(code, 0, "stderr: {err}");
    for migration in &bundled {
        assert!(
            out.contains(&format!("applied {}", migration.version)),
            "stdout: {out}"
        );
    }
    let pool = db.pool().await.unwrap();
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM schema_migrations")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(rows, i64::try_from(bundled.len()).unwrap());
    drop(pool);

    // Re-running reports the honest no-op instead of re-applying.
    let (code, out, err) = run(&["server", "migrate"], &env).await;
    assert_eq!(code, 0, "stderr: {err}");
    assert!(out.contains("already up to date"), "stdout: {out}");

    // `migrate down` on a migrated database cannot invent rollback SQL for
    // forward-only bundled migrations: it must fail, not pretend.
    let (code, out, err) = run(
        &["migrate", "down", "--pg-connection-url", &db.url],
        &Env::default().with("LIBREDEV_CONFIG_DIR", config_dir.clone()),
    )
    .await;
    assert_eq!(code, 1);
    assert!(out.is_empty(), "stdout: {out}");
    assert!(err.contains("forward-only"), "stderr: {err}");

    // `migrate down` on an empty schema is a successful no-op at zero.
    let empty = pg.fresh_db("cli_down_zero").await.unwrap();
    let (code, out, err) = run(
        &["migrate", "down", "--pg-connection-url", &empty.url],
        &Env::default().with("LIBREDEV_CONFIG_DIR", config_dir.clone()),
    )
    .await;
    assert_eq!(code, 0, "stderr: {err}");
    assert!(out.contains("already at zero"), "stdout: {out}");

    // `migrate up` honors the deprecated CODER_* alias, noisily.
    let legacy = pg.fresh_db("cli_up_alias").await.unwrap();
    let (code, out, err) = run(
        &["migrate", "up"],
        &Env::default()
            .with("CODER_PG_CONNECTION_URL", legacy.url.clone())
            .with("LIBREDEV_CONFIG_DIR", config_dir.clone()),
    )
    .await;
    assert_eq!(code, 0, "stderr: {err}");
    assert!(out.contains("applied 0001_baseline_core"), "stdout: {out}");
    assert_eq!(
        err.matches("CODER_PG_CONNECTION_URL is deprecated").count(),
        1,
        "stderr: {err}"
    );

    db.destroy().await.unwrap();
    empty.destroy().await.unwrap();
    legacy.destroy().await.unwrap();
}

// ---------------------------------------------------------------------------
// `migrate from-coder` against a stubbed target control plane.
// ---------------------------------------------------------------------------

const ORG_DEFAULT: &str = "01890a5c-45d7-7e89-8f3a-bcf4c924f401";
const ORG_DEV: &str = "01890a5c-45d7-7e89-8f3a-bcf4c924f402";
const USER_ALICE: &str = "01890a5c-45d7-7e89-8f3a-bcf4c924f403";
const USER_BOB: &str = "01890a5c-45d7-7e89-8f3a-bcf4c924f404";
const USER_CAROL: &str = "01890a5c-45d7-7e89-8f3a-bcf4c924f405";
const GROUP_PLATFORM: &str = "01890a5c-45d7-7e89-8f3a-bcf4c924f406";
const GROUP_OIDC: &str = "01890a5c-45d7-7e89-8f3a-bcf4c924f407";
const TEMPLATE_BASE: &str = "01890a5c-45d7-7e89-8f3a-bcf4c924f408";
const TEMPLATE_ACL: &str = "01890a5c-45d7-7e89-8f3a-bcf4c924f409";
const VERSION_BASE: &str = "01890a5c-45d7-7e89-8f3a-bcf4c924f40a";
const VERSION_ACL: &str = "01890a5c-45d7-7e89-8f3a-bcf4c924f40b";

fn target_env(server: &MockServer, config_dir: &Path) -> Env {
    Env::default()
        .with("LIBREDEV_URL", server.uri())
        .with("LIBREDEV_SESSION_TOKEN", "test-token")
        .with("LIBREDEV_CONFIG_DIR", config_dir.to_str().unwrap())
}

fn org_row(id: &str, name: &str, description: &str) -> Value {
    json!({
        "id": id,
        "name": name,
        "display_name": if name == "default" { "Default" } else { "Engineering" },
        "description": description,
        "icon": if name == "default" { "/icon/default.svg" } else { "/icon/dev.svg" },
    })
}

/// Mount the empty-target profile (everything absent) or the populated
/// profile (everything already matching the capture).
async fn mount_target(server: &MockServer, populated: bool) {
    let orgs = if populated {
        json!({"organizations": [org_row(ORG_DEFAULT, "default", "Default organization"), org_row(ORG_DEV, "dev", "Product engineering")]})
    } else {
        json!({"organizations": [org_row(ORG_DEFAULT, "default", "Default organization"), org_row(ORG_DEV, "dev", "stale description")]})
    };
    Mock::given(method("GET"))
        .and(path("/api/v1/organizations"))
        .respond_with(ResponseTemplate::new(200).set_body_json(orgs))
        .mount(server)
        .await;
    Mock::given(method("PATCH"))
        .and(path(format!("/api/v1/organizations/{ORG_DEV}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(org_row(
            ORG_DEV,
            "dev",
            "Product engineering",
        )))
        .mount(server)
        .await;

    let users = if populated {
        json!({"items": [
            {"id": USER_ALICE, "username": "alice", "name": "Alice Anderson",
             "email": "alice@example.com", "status": "active",
             "roles": [{"name": "owner", "organization_id": null}]},
            {"id": USER_BOB, "username": "bob", "name": "Bob Brown",
             "email": "bob@example.com", "status": "active",
             "roles": [{"name": "member", "organization_id": null}]},
            {"id": USER_CAROL, "username": "carol", "name": "Carol Clark",
             "email": "carol@example.com", "status": "dormant", "roles": []},
        ], "next_cursor": null})
    } else {
        json!({"items": [], "next_cursor": null})
    };
    Mock::given(method("GET"))
        .and(path("/api/v1/users"))
        .respond_with(ResponseTemplate::new(200).set_body_json(users))
        .mount(server)
        .await;
    for (username, id) in [
        ("alice", USER_ALICE),
        ("bob", USER_BOB),
        ("carol", USER_CAROL),
    ] {
        Mock::given(method("POST"))
            .and(path("/api/v1/users"))
            .and(body_partial_json(json!({"username": username})))
            .respond_with(
                ResponseTemplate::new(201).set_body_json(json!({"id": id, "username": username})),
            )
            .mount(server)
            .await;
    }

    let members = if populated {
        json!({"members": [
            {"user": {"id": USER_ALICE}, "roles": ["organization-admin"]},
            {"user": {"id": USER_BOB}, "roles": []},
            {"user": {"id": USER_CAROL}, "roles": []},
        ]})
    } else {
        json!({"members": []})
    };
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/organizations/{ORG_DEV}/members")))
        .respond_with(ResponseTemplate::new(200).set_body_json(members))
        .mount(server)
        .await;
    for id in [USER_ALICE, USER_BOB, USER_CAROL] {
        Mock::given(method("POST"))
            .and(path(format!("/api/v1/organizations/{ORG_DEV}/members")))
            .and(body_partial_json(json!({"user_id": id})))
            .respond_with(ResponseTemplate::new(201).set_body_json(json!({"user": {"id": id}})))
            .mount(server)
            .await;
    }

    let groups = if populated {
        json!({"groups": [
            {"id": GROUP_PLATFORM, "name": "platform", "display_name": "Platform team",
             "avatar_url": "/avatar/platform.png", "quota_allowance_ms": 2_592_000_000i64},
            {"id": GROUP_OIDC, "name": "oidc-synced", "display_name": "Synced from IdP",
             "avatar_url": "", "quota_allowance_ms": 0},
        ]})
    } else {
        json!({"groups": []})
    };
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/organizations/{ORG_DEV}/groups")))
        .respond_with(ResponseTemplate::new(200).set_body_json(groups))
        .mount(server)
        .await;
    for (name, id) in [("platform", GROUP_PLATFORM), ("oidc-synced", GROUP_OIDC)] {
        Mock::given(method("POST"))
            .and(path(format!("/api/v1/organizations/{ORG_DEV}/groups")))
            .and(body_partial_json(json!({"name": name})))
            .respond_with(ResponseTemplate::new(201).set_body_json(json!({"id": id, "name": name})))
            .mount(server)
            .await;
    }
    for group in [GROUP_PLATFORM, GROUP_OIDC] {
        let members_body = if populated && group == GROUP_PLATFORM {
            json!({"users": [{"id": USER_ALICE}, {"id": USER_BOB}]})
        } else {
            json!({"users": []})
        };
        Mock::given(method("GET"))
            .and(path(format!("/api/v1/groups/{group}/members")))
            .respond_with(ResponseTemplate::new(200).set_body_json(members_body))
            .mount(server)
            .await;
        Mock::given(method("PUT"))
            .and(path(format!("/api/v1/groups/{group}/members")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"users": []})))
            .mount(server)
            .await;
    }

    let templates = if populated {
        json!({"items": [
            {"id": TEMPLATE_BASE, "name": "base", "active_version_id": VERSION_BASE},
            {"id": TEMPLATE_ACL, "name": "acl-demo", "active_version_id": VERSION_ACL},
        ], "total": 2})
    } else {
        json!({"items": [], "total": 0})
    };
    Mock::given(method("GET"))
        .and(path("/api/v1/templates"))
        .respond_with(ResponseTemplate::new(200).set_body_json(templates))
        .mount(server)
        .await;
    for (name, id) in [("base", TEMPLATE_BASE), ("acl-demo", TEMPLATE_ACL)] {
        Mock::given(method("POST"))
            .and(path("/api/v1/templates"))
            .and(body_partial_json(json!({"name": name})))
            .respond_with(
                ResponseTemplate::new(201)
                    .set_body_json(json!({"id": id, "name": name, "active_version_id": null})),
            )
            .mount(server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/api/v1/templates/{id}/versions")))
            .respond_with(ResponseTemplate::new(200).set_body_json(if populated {
                let version = if id == TEMPLATE_BASE {
                    VERSION_BASE
                } else {
                    VERSION_ACL
                };
                json!({"items": [{"id": version, "name": "auto-1", "source_file_id": "file-1",
                                  "job_status": "succeeded"}], "total": 1})
            } else {
                json!({"items": [], "total": 0})
            }))
            .mount(server)
            .await;
        Mock::given(method("POST"))
            .and(path(format!("/api/v1/templates/{id}/versions")))
            .respond_with(ResponseTemplate::new(201).set_body_json(json!({
                "id": if id == TEMPLATE_BASE { VERSION_BASE } else { VERSION_ACL },
                "name": "auto-1",
                "job_status": "succeeded",
            })))
            .mount(server)
            .await;
        Mock::given(method("PUT"))
            .and(path(format!("/api/v1/templates/{id}/versions/active")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
            .mount(server)
            .await;
    }
    Mock::given(method("POST"))
        .and(path("/api/v1/files"))
        .respond_with(
            ResponseTemplate::new(201).set_body_json(json!({"id": "file-1", "hash": "h"})),
        )
        .mount(server)
        .await;
}

#[tokio::test]
async fn importer_dry_run_writes_plan_json_and_sends_nothing() {
    let server = MockServer::start().await;
    let dir = tempfile::tempdir().unwrap();
    let env = target_env(&server, dir.path());
    let (code, out, err) = run(
        &[
            "migrate",
            "from-coder",
            "--source",
            fixture("basic").to_str().unwrap(),
            "--dry-run",
            "--workdir",
            dir.path().to_str().unwrap(),
        ],
        &env,
    )
    .await;
    assert_eq!(code, 0, "stderr: {err}");
    assert!(out.contains("dry run: no requests sent"), "stdout: {out}");
    assert!(out.contains("refused [workspaces]"), "stdout: {out}");
    let plan: Value =
        serde_json::from_slice(&std::fs::read(dir.path().join("plan.json")).unwrap()).unwrap();
    assert_eq!(plan["actions"].as_array().unwrap().len(), 12);
    assert_eq!(plan["refusals"].as_array().unwrap().len(), 4);
    assert_eq!(plan["manual"].as_array().unwrap().len(), 6);
    assert!(server.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn importer_legacy_password_policy_refuses_with_evidence() {
    let server = MockServer::start().await;
    let dir = tempfile::tempdir().unwrap();
    let env = target_env(&server, dir.path());
    let source = fixture("basic");
    for flag in ["--password-policy", "--legacy-password-verifier"] {
        let argv: Vec<&str> = if flag == "--password-policy" {
            vec![
                "migrate",
                "from-coder",
                "--source",
                source.to_str().unwrap(),
                "--password-policy",
                "legacy-verify",
            ]
        } else {
            vec![
                "migrate",
                "from-coder",
                "--source",
                source.to_str().unwrap(),
                "--legacy-password-verifier",
            ]
        };
        let (code, out, err) = run(&argv, &env).await;
        assert_eq!(code, 1, "{flag} must refuse: {out}");
        assert!(out.is_empty(), "{flag} wrote stdout: {out}");
        assert!(err.contains("one-way"), "{flag}: {err}");
    }
    assert!(server.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn importer_rejects_foreign_bundle_format() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("api")).unwrap();
    std::fs::write(
        dir.path().join("manifest.json"),
        r#"{"format":"something/else","source_url":"https://x","coder_version":"0","captured_at":"now"}"#,
    )
    .unwrap();
    let env = Env::default();
    let (code, _out, err) = run(
        &[
            "migrate",
            "from-coder",
            "--source",
            dir.path().to_str().unwrap(),
            "--dry-run",
            "--workdir",
            dir.path().join("work").to_str().unwrap(),
        ],
        &env,
    )
    .await;
    assert_eq!(code, 1);
    assert!(
        err.contains("libredev-import/coder-bundle/1"),
        "must name the accepted format: {err}"
    );
}

#[tokio::test]
#[expect(clippy::too_many_lines, reason = "full-chain wiremock script")]
async fn importer_apply_creates_reconciles_and_records_everything() {
    let server = MockServer::start().await;
    mount_target(&server, false).await;
    let dir = tempfile::tempdir().unwrap();
    let env = target_env(&server, dir.path());
    let (code, out, err) = run(
        &[
            "migrate",
            "from-coder",
            "--source",
            fixture("basic").to_str().unwrap(),
            "--workdir",
            dir.path().to_str().unwrap(),
        ],
        &env,
    )
    .await;
    assert_eq!(code, 0, "stderr: {err}\nstdout: {out}");
    assert!(
        out.contains("skipped [organizations] organization default"),
        "{out}"
    );
    assert!(
        out.contains("updated [organizations] organization dev"),
        "{out}"
    );
    assert!(out.contains("created [users] user alice"), "{out}");
    assert!(
        out.contains("created [org-members] member dev:alice"),
        "{out}"
    );
    assert!(out.contains("created [groups] group dev/platform"), "{out}");
    assert!(
        out.contains("created [templates] template dev/base"),
        "{out}"
    );
    assert!(
        out.contains("10 created, 1 updated, 1 skipped, 4 refused, 6 manual, 0 failed"),
        "{out}"
    );

    let requests = server.received_requests().await.unwrap();
    let body_at = |method: &str, target: &str| -> Vec<Value> {
        requests
            .iter()
            .filter(|r| r.method.as_str() == method && r.url.path() == target)
            .map(|r| serde_json::from_slice(&r.body).unwrap_or(Value::Null))
            .collect()
    };
    let patches = body_at("PATCH", &format!("/api/v1/organizations/{ORG_DEV}"));
    assert_eq!(patches.len(), 1);
    assert_eq!(patches[0]["description"], "Product engineering");

    let alice_posts = requests
        .iter()
        .find(|r| {
            r.method.as_str() == "POST"
                && r.url.path() == "/api/v1/users"
                && String::from_utf8_lossy(&r.body).contains("alice")
        })
        .expect("alice create")
        .body
        .clone();
    let alice: Value = serde_json::from_slice(&alice_posts).unwrap();
    assert_eq!(alice["status"], "active");
    assert_eq!(alice["organization_ids"].as_array().unwrap().len(), 2);
    assert!(
        alice.get("password").is_none(),
        "must never send a password"
    );

    let member_posts = body_at("POST", &format!("/api/v1/organizations/{ORG_DEV}/members"));
    let alice_member = member_posts
        .iter()
        .find(|body| body["user_id"] == USER_ALICE)
        .expect("alice membership");
    assert_eq!(alice_member["roles"], json!(["organization-admin"]));

    let group_members = body_at("PUT", &format!("/api/v1/groups/{GROUP_PLATFORM}/members"));
    assert_eq!(group_members.len(), 1);
    assert_eq!(group_members[0]["users"], json!([USER_ALICE, USER_BOB]));

    let template_posts = body_at("POST", "/api/v1/templates");
    let base_post = template_posts
        .iter()
        .find(|body| body["name"] == "base")
        .expect("base create");
    assert_eq!(base_post["organization_name"], "dev");
    assert_eq!(base_post["provisioner"], "terraform");

    let version_posts = body_at(
        "POST",
        &format!("/api/v1/templates/{TEMPLATE_BASE}/versions"),
    );
    assert_eq!(version_posts.len(), 1);
    assert_eq!(version_posts[0]["file_id"], "file-1");
    assert_eq!(version_posts[0]["message"], "import from coder version v2");
    assert!(
        version_posts[0].get("name").is_none(),
        "server assigns names"
    );

    let activations = body_at(
        "PUT",
        &format!("/api/v1/templates/{TEMPLATE_BASE}/versions/active"),
    );
    assert_eq!(activations[0]["version_id"], VERSION_BASE);

    let mapping: Value =
        serde_json::from_slice(&std::fs::read(dir.path().join("coder-to-libredev.json")).unwrap())
            .unwrap();
    let rows = mapping["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 14, "one row per committed entity: {rows:?}");
    let row_for = |entity: &str, key: &str| -> Value {
        rows.iter()
            .find(|row| row["entity"] == entity && row["natural_key"] == key)
            .cloned()
            .unwrap_or(Value::Null)
    };
    assert_eq!(row_for("user", "alice")["libredev_id"], USER_ALICE);
    assert_eq!(row_for("organization", "dev")["status"], "updated");
    assert_eq!(row_for("organization", "default")["status"], "skipped");
    assert_eq!(
        row_for("template-version", "dev/base@v2")["libredev_id"],
        VERSION_BASE
    );

    let report: Value =
        serde_json::from_slice(&std::fs::read(dir.path().join("report.json")).unwrap()).unwrap();
    assert_eq!(report["planned"], 12);
    assert_eq!(report["failed"], 0);
    assert_eq!(report["refused"], 4);
}

#[tokio::test]
async fn importer_second_run_converges_to_all_skips() {
    let server = MockServer::start().await;
    mount_target(&server, true).await;
    let dir = tempfile::tempdir().unwrap();
    let env = target_env(&server, dir.path());
    let (code, out, err) = run(
        &[
            "migrate",
            "from-coder",
            "--source",
            fixture("basic").to_str().unwrap(),
            "--workdir",
            dir.path().to_str().unwrap(),
        ],
        &env,
    )
    .await;
    assert_eq!(code, 0, "stderr: {err}\nstdout: {out}");
    assert!(
        out.contains("0 created, 0 updated, 12 skipped, 4 refused, 6 manual, 0 failed"),
        "{out}"
    );
    let requests = server.received_requests().await.unwrap();
    let mutating = requests
        .iter()
        .filter(|r| {
            matches!(r.method.as_str(), "POST" | "PATCH" | "PUT" | "DELETE")
                && r.url.path() != "/api/v1/files"
        })
        .map(|r| format!("{} {}", r.method, r.url.path()))
        .collect::<Vec<_>>();
    assert!(
        mutating.is_empty(),
        "a reconciled target must receive no writes: {mutating:?}"
    );
}

#[tokio::test]
async fn importer_refuses_a_foreign_mapping_file_before_any_write() {
    // A wrong mapping file must fail loudly naming the accepted format,
    // before the importer sends a single request or creates anything.
    let server = MockServer::start().await;
    let dir = tempfile::tempdir().unwrap();
    let mapping_path = dir.path().join("coder-to-libredev.json");
    std::fs::write(&mapping_path, r#"{"format":"something/else","rows":[]}"#).unwrap();
    let (code, _out, err) = run(
        &[
            "migrate",
            "from-coder",
            "--source",
            fixture("basic").to_str().unwrap(),
            "--workdir",
            dir.path().to_str().unwrap(),
        ],
        &target_env(&server, dir.path()),
    )
    .await;
    assert_eq!(code, 1, "stderr: {err}");
    assert!(
        err.contains("libredev-import/mapping/1"),
        "stderr must name the accepted mapping format: {err}"
    );
    assert!(
        err.contains("coder-to-libredev.json"),
        "stderr must name the offending file: {err}"
    );
    assert!(server.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn importer_keeps_committed_mapping_rows_through_a_failed_action() {
    // The mapping file is rewritten (tmp+rename) after every committed
    // action: a mid-run API failure must leave it valid JSON holding the
    // rows committed before the failure, report the failures, exit 1, and
    // leave no temp files behind for a resume to trip over.
    let server = MockServer::start().await;
    mount_target(&server, false).await;
    Mock::given(method("POST"))
        .and(path("/api/v1/users"))
        .and(body_partial_json(json!({"username": "alice"})))
        .respond_with(
            ResponseTemplate::new(500).set_body_json(json!({"message": "storage unavailable"})),
        )
        .with_priority(1)
        .mount(&server)
        .await;
    let dir = tempfile::tempdir().unwrap();
    let env = target_env(&server, dir.path());
    let (code, out, err) = run(
        &[
            "migrate",
            "from-coder",
            "--source",
            fixture("basic").to_str().unwrap(),
            "--workdir",
            dir.path().to_str().unwrap(),
        ],
        &env,
    )
    .await;
    assert_eq!(code, 1, "a failed action must not exit 0: {out}");
    assert!(
        out.contains("failed [users] user alice") && out.contains("HTTP 500"),
        "stdout must report the failed action verbatim: {out}"
    );

    let mapping: Value =
        serde_json::from_slice(&std::fs::read(dir.path().join("coder-to-libredev.json")).unwrap())
            .unwrap();
    assert_eq!(mapping["format"], "libredev-import/mapping/1");
    let rows = mapping["rows"].as_array().unwrap();
    let bob = rows
        .iter()
        .find(|row| row["entity"] == "user" && row["natural_key"] == "bob")
        .expect("bob's committed row must survive the later failure");
    assert_eq!(bob["libredev_id"], USER_BOB);
    assert!(
        rows.iter().any(|row| row["entity"] == "organization"
            && row["natural_key"] == "dev"
            && row["status"] == "updated"),
        "the org phase committed before the failure: {rows:?}"
    );
    assert!(
        !rows
            .iter()
            .any(|row| row["entity"] == "user" && row["natural_key"] == "alice"),
        "a failed action must not have a mapping row: {rows:?}"
    );

    let report: Value =
        serde_json::from_slice(&std::fs::read(dir.path().join("report.json")).unwrap()).unwrap();
    assert!(report["failed"].as_u64().unwrap() >= 1, "{report}");

    let leftovers: Vec<String> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name.strip_suffix(".tmp").is_some())
        .collect();
    assert!(leftovers.is_empty(), "temp files remained: {leftovers:?}");
    assert!(!err.contains("error:"), "stderr: {err}");
}
