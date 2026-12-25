//! CLI transport tests for resumable job logs, cancellation, and dry runs.

use std::path::Path;

use libredev_cli::Env;
use serde_json::{Value, json};
use wiremock::matchers::{body_partial_json, method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

const ORG_ID: &str = "01890a5c-45d7-7e89-8f3a-bcf4c924f301";
const TEMPLATE_ID: &str = "01890a5c-45d7-7e89-8f3a-bcf4c924f302";
const WORKSPACE_ID: &str = "01890a5c-45d7-7e89-8f3a-bcf4c924f303";
const VERSION_ID: &str = "01890a5c-45d7-7e89-8f3a-bcf4c924f312";
const BUILD_ID: &str = "01890a5c-45d7-7e89-8f3a-bcf4c924f310";
const JOB_ID: &str = "01890a5c-45d7-7e89-8f3a-bcf4c924f311";
const FOLLOW_JOB_ID: &str = "01890a5c-45d7-7e89-8f3a-bcf4c924f315";

async fn run(argv: &[&str], env: &Env) -> (i32, String, String) {
    let mut full = vec!["libredev".to_owned()];
    full.extend(argv.iter().map(|value| (*value).to_owned()));
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = libredev_cli::execute(full, env, &mut out, &mut err).await;
    (
        code,
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap(),
    )
}

fn remote_env(server: &MockServer, config_dir: &Path) -> Env {
    Env::default()
        .with("LIBREDEV_URL", server.uri())
        .with("LIBREDEV_SESSION_TOKEN", "test-token")
        .with("LIBREDEV_ORGANIZATION", ORG_ID)
        .with("LIBREDEV_CONFIG_DIR", config_dir.to_str().unwrap())
}

fn log(id: i64, output: &str) -> Value {
    json!({
        "id": id,
        "created_at": "2026-01-01T00:00:00Z",
        "source": "provisioner",
        "level": "info",
        "stage": "plan",
        "output": output,
    })
}

#[tokio::test]
async fn workspace_logs_resume_and_cancel_use_authorized_routes() {
    let server = MockServer::start().await;
    let dir = tempfile::tempdir().unwrap();
    let env = remote_env(&server, dir.path());
    // Both runs verify the id reference with one bounded read first.
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/workspaces/{WORKSPACE_ID}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": WORKSPACE_ID,
            "name": "dev",
        })))
        .expect(2)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/workspaces/{WORKSPACE_ID}/builds")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([{
            "id": BUILD_ID,
            "build_number": 3,
            "job": { "status": "running" }
        }])))
        .expect(2)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/builds/{BUILD_ID}/logs")))
        .and(query_param("follow", "false"))
        .and(query_param("after", "41"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([log(42, "new line")])))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!("/api/v1/builds/{BUILD_ID}/cancel")))
        .and(query_param("expect_status", "running"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": BUILD_ID,
            "job": { "status": "canceling" }
        })))
        .expect(1)
        .mount(&server)
        .await;

    let (code, out, err) = run(&["ws", "logs", WORKSPACE_ID, "--after", "41"], &env).await;
    assert_eq!(code, 0, "{err}");
    assert_eq!(out, "new line\n");
    let (code, out, err) = run(
        &[
            "ws",
            "cancel",
            WORKSPACE_ID,
            "--build",
            "3",
            "--expect-status",
            "running",
        ],
        &env,
    )
    .await;
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("canceling"), "{out}");
}

#[tokio::test]
async fn template_version_logs_cancel_and_dry_run_are_live() {
    let server = MockServer::start().await;
    let dir = tempfile::tempdir().unwrap();
    let env = remote_env(&server, dir.path());
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/templates/{TEMPLATE_ID}/versions")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": [{ "id": VERSION_ID, "name": "v1", "job_status": "succeeded" }],
            "total": 1
        })))
        .expect(4)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/versions/{VERSION_ID}/logs")))
        .and(query_param("follow", "false"))
        .and(query_param("after", "7"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([log(8, "import line")])))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!("/api/v1/versions/{VERSION_ID}/cancel")))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!("/api/v1/versions/{VERSION_ID}/dry-run")))
        .and(body_partial_json(json!({
            "workspace_name": "plan-dev",
            "variable_values": { "image": "alpine" }
        })))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "id": JOB_ID,
            "template_version_id": VERSION_ID,
            "status": "pending",
            "tags": {"scope": "organization", "owner": ""}
        })))
        .expect(1)
        .mount(&server)
        .await;
    // Use independent jobs so the non-following and following status/log
    // sequences cannot consume one another's mocks.
    Mock::given(method("POST"))
        .and(path(format!("/api/v1/versions/{VERSION_ID}/dry-run")))
        .and(body_partial_json(
            json!({ "workspace_name": "plan-follow" }),
        ))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "id": FOLLOW_JOB_ID,
            "template_version_id": VERSION_ID,
            "status": "pending",
            "tags": {"scope": "organization", "owner": ""}
        })))
        .expect(1)
        .mount(&server)
        .await;
    // The import has no custom tags. The server normalizes it to organization
    // scope, and the initial matched snapshot intentionally has no registered
    // daemon yet. The status mock below simulates a daemon becoming available
    // later; it is not a fabricated positive matched-provisioner result.
    for job_id in [JOB_ID, FOLLOW_JOB_ID] {
        Mock::given(method("GET"))
            .and(path(format!(
                "/api/v1/versions/{VERSION_ID}/dry-run/{job_id}/matched-provisioners"
            )))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "count": 0,
                "available": 0,
                "most_recently_seen": null
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!(
                "/api/v1/versions/{VERSION_ID}/dry-run/{job_id}/resources"
            )))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!([{
                "name": "preview",
                "kind": "libredev_instance",
                "agents": [{"name": "main", "apps": [{"slug": "code"}]}]
            }])))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!(
                "/api/v1/versions/{VERSION_ID}/dry-run/{job_id}"
            )))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": job_id,
                "template_version_id": VERSION_ID,
                "status": "running",
                "created_at": "2026-01-01T00:00:00Z"
            })))
            .up_to_n_times(1)
            .with_priority(1)
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!(
                "/api/v1/versions/{VERSION_ID}/dry-run/{job_id}"
            )))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": job_id,
                "template_version_id": VERSION_ID,
                "status": "succeeded",
                "completed_at": "2026-01-01T00:00:05Z",
                "created_at": "2026-01-01T00:00:00Z"
            })))
            .expect(if job_id == JOB_ID { 1 } else { 2 })
            .mount(&server)
            .await;
    }
    Mock::given(method("GET"))
        .and(path(format!(
            "/api/v1/versions/{VERSION_ID}/dry-run/{FOLLOW_JOB_ID}/logs"
        )))
        .and(query_param("follow", "false"))
        .and(query_param("after", "0"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!([log(11, "plan: will add"), log(12, "plan: done")])),
        )
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!(
            "/api/v1/versions/{VERSION_ID}/dry-run/{FOLLOW_JOB_ID}/logs"
        )))
        .and(query_param("follow", "false"))
        .and(query_param("after", "12"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
        .expect(1)
        .mount(&server)
        .await;

    let (code, out, err) = run(
        &[
            "templates",
            "versions",
            "logs",
            TEMPLATE_ID,
            "v1",
            "--after",
            "7",
        ],
        &env,
    )
    .await;
    assert_eq!(code, 0, "{err}");
    assert_eq!(out, "import line\n");
    let (code, out, err) = run(
        &["templates", "versions", "cancel", TEMPLATE_ID, "v1"],
        &env,
    )
    .await;
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("ok: POST"), "{out}");
    let (code, out, err) = run(
        &[
            "templates",
            "versions",
            "dry-run",
            TEMPLATE_ID,
            "v1",
            "--workspace-name",
            "plan-dev",
            "--var",
            "image=alpine",
        ],
        &env,
    )
    .await;
    assert_eq!(code, 0, "{err}");
    assert!(out.contains(&format!("Dry-run job {JOB_ID}")), "{out}");
    assert!(out.contains("succeeded"), "{out}");
    assert!(out.contains("preview"), "{out}");
    assert!(out.contains("code"), "{out}");
    assert!(
        err.contains("no provisioners accept the dry-run tags"),
        "pending diagnostic was not rendered: {err}"
    );
    assert!(
        err.contains("organization"),
        "normalized tags missing: {err}"
    );
    assert!(!err.contains("tags {}"), "stale empty tag set: {err}");

    // Followed dry run: streams both pages of plan logs, survives one
    // non-terminal status poll, and stops once the job settles succeeded.
    let (code, out, err) = run(
        &[
            "templates",
            "versions",
            "dry-run",
            TEMPLATE_ID,
            "v1",
            "--workspace-name",
            "plan-follow",
            "--follow",
        ],
        &env,
    )
    .await;
    assert_eq!(code, 0, "{err}");
    assert!(
        out.contains(&format!("Dry-run job {FOLLOW_JOB_ID}")),
        "{out}"
    );
    assert_eq!(
        out.lines()
            .filter(|line| line.starts_with("plan: "))
            .count(),
        2,
        "{out}"
    );
    assert!(out.contains("plan: will add"), "{out}");
    assert!(out.contains("plan: done"), "{out}");
    assert!(out.contains("Workspace Preview:"), "{out}");
    assert!(out.contains("preview"), "{out}");
    server.verify().await;
}

#[tokio::test]
async fn cli_surfaces_cancellation_permission_denial() {
    let server = MockServer::start().await;
    let dir = tempfile::tempdir().unwrap();
    let env = remote_env(&server, dir.path());
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/workspaces/{WORKSPACE_ID}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": WORKSPACE_ID,
            "name": "dev",
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/workspaces/{WORKSPACE_ID}/builds")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([{
            "id": BUILD_ID,
            "build_number": 1
        }])))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!("/api/v1/builds/{BUILD_ID}/cancel")))
        .respond_with(ResponseTemplate::new(403).set_body_json(json!({
            "message": "You do not have permission to update this workspace.",
            "code": "FORBIDDEN"
        })))
        .expect(1)
        .mount(&server)
        .await;

    let (code, out, err) = run(&["ws", "cancel", WORKSPACE_ID], &env).await;
    assert_eq!(code, 1);
    assert!(out.is_empty(), "{out}");
    assert!(err.contains("403") && err.contains("permission"), "{err}");
}
