//! Template pull, safe extraction, and server-backed plan flow tests.

use std::path::Path;

use libredev_cli::Env;
use serde_json::{Value, json};
use wiremock::matchers::{body_partial_json, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const ORG_ID: &str = "01890a5c-45d7-7e89-8f3a-bcf4c924f301";
const TEMPLATE_ID: &str = "01890a5c-45d7-7e89-8f3a-bcf4c924f302";
const V1: &str = "01890a5c-45d7-7e89-8f3a-bcf4c924f312";
const V2: &str = "01890a5c-45d7-7e89-8f3a-bcf4c924f313";
const V3: &str = "01890a5c-45d7-7e89-8f3a-bcf4c924f314";
const FILE1: &str = "01890a5c-45d7-7e89-8f3a-bcf4c924f320";
const FILE2: &str = "01890a5c-45d7-7e89-8f3a-bcf4c924f321";
const JOB_ID: &str = "01890a5c-45d7-7e89-8f3a-bcf4c924f311";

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

fn tar(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut builder = tar::Builder::new(Vec::new());
    for (path, data) in entries {
        let mut header = tar::Header::new_ustar();
        header.set_entry_type(tar::EntryType::Regular);
        header.set_path(path).expect("path");
        header.set_size(data.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        builder.append(&header, *data).expect("append");
    }
    builder.into_inner().expect("finish tar")
}

fn raw_tar(path: &str, data: &[u8]) -> Vec<u8> {
    let name = path.as_bytes();
    assert!(name.len() < 100);
    let mut header = [b' '; 512];
    header[..name.len()].copy_from_slice(name);
    let mut field = |range: std::ops::Range<usize>, value: u64| {
        let width = range.end - range.start - 1;
        let text = format!("{value:0width$o}\0");
        header[range].copy_from_slice(text.as_bytes());
    };
    field(100..108, 0o644);
    field(108..116, 0);
    field(116..124, 0);
    field(124..136, data.len() as u64);
    field(136..148, 0);
    header[156] = b'0';
    header[257..263].copy_from_slice(b"ustar\0");
    header[263..265].copy_from_slice(b"00");
    let sum: u32 = header.iter().map(|byte| u32::from(*byte)).sum();
    header[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    let mut bytes = header.to_vec();
    bytes.extend_from_slice(data);
    bytes.extend(std::iter::repeat_n(0, (512 - data.len() % 512) % 512));
    bytes.extend_from_slice(&[0; 1024]);
    bytes
}

fn version(id: &str, name: &str, file: &str, created_at: &str, archived: bool) -> Value {
    json!({
        "id": id,
        "name": name,
        "source_file_id": file,
        "created_at": created_at,
        "archived": archived,
        "job_status": "succeeded"
    })
}

async fn mount_template_catalog(server: &MockServer) {
    Mock::given(method("GET"))
        .and(path("/api/v1/templates"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": [{
                "id": TEMPLATE_ID,
                "name": "base",
                "active_version_id": V1
            }],
            "total": 1
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/templates/{TEMPLATE_ID}/versions")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": [
                version(V1, "v1", FILE1, "2026-01-01T00:00:00Z", false),
                version(V2, "v2", FILE2, "2026-02-01T00:00:00Z", false),
                version(V3, "archived", FILE1, "2026-03-01T00:00:00Z", true)
            ],
            "total": 3
        })))
        .mount(&server)
        .await;
}

#[tokio::test]
async fn pull_selects_active_latest_and_specified_versions() {
    let server = MockServer::start().await;
    let dir = tempfile::tempdir().unwrap();
    let env = remote_env(&server, dir.path());
    mount_template_catalog(&server).await;
    let first = tar(&[("main.tf", b"active\n")]);
    let second = tar(&[("nested/main.tf", b"latest\n")]);
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/files/{FILE1}")))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(first.clone()))
        .expect(2)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/files/{FILE2}")))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(second))
        .expect(1)
        .mount(&server)
        .await;

    let active_dest = dir.path().join("active");
    let (code, _, err) = run(
        &["templates", "pull", "base", active_dest.to_str().unwrap()],
        &env,
    )
    .await;
    assert_eq!(code, 0, "{err}");
    assert_eq!(
        std::fs::read_to_string(active_dest.join("main.tf")).unwrap(),
        "active\n"
    );

    let latest_dest = dir.path().join("latest");
    let (code, _, err) = run(
        &[
            "templates",
            "pull",
            "base",
            latest_dest.to_str().unwrap(),
            "--version",
            "latest",
        ],
        &env,
    )
    .await;
    assert_eq!(code, 0, "{err}");
    assert_eq!(
        std::fs::read_to_string(latest_dest.join("nested/main.tf")).unwrap(),
        "latest\n"
    );

    let named_dest = dir.path().join("named");
    let (code, _, err) = run(
        &[
            "templates",
            "pull",
            "base",
            named_dest.to_str().unwrap(),
            "--version",
            "v1",
        ],
        &env,
    )
    .await;
    assert_eq!(code, 0, "{err}");
    assert_eq!(
        std::fs::read_to_string(named_dest.join("main.tf")).unwrap(),
        "active\n"
    );
    server.verify().await;
}

#[tokio::test]
async fn pull_tar_mode_preserves_the_original_archive_bytes() {
    let server = MockServer::start().await;
    let dir = tempfile::tempdir().unwrap();
    let env = remote_env(&server, dir.path());
    mount_template_catalog(&server).await;
    let archive = tar(&[("main.tf", b"raw\n"), ("README.md", b"# Raw\n")]);
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/files/{FILE1}")))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(archive.clone()))
        .expect(1)
        .mount(&server)
        .await;
    let argv = vec![
        "libredev".to_owned(),
        "templates".to_owned(),
        "pull".to_owned(),
        "base".to_owned(),
        "--tar".to_owned(),
    ];
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = libredev_cli::execute(argv, &env, &mut out, &mut err).await;
    assert_eq!(code, 0, "{}", String::from_utf8_lossy(&err));
    assert_eq!(out, archive);
    server.verify().await;
}

#[tokio::test]
async fn pull_rejects_archive_traversal_without_writing_outside() {
    let server = MockServer::start().await;
    let dir = tempfile::tempdir().unwrap();
    let env = remote_env(&server, dir.path());
    mount_template_catalog(&server).await;
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/files/{FILE1}")))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(raw_tar("../escape.tf", b"bad")))
        .mount(&server)
        .await;
    let destination = dir.path().join("pull");
    let (code, _, err) = run(
        &["templates", "pull", "base", destination.to_str().unwrap()],
        &env,
    )
    .await;
    assert_eq!(code, 1);
    assert!(err.contains("escapes"), "{err}");
    assert!(!dir.path().join("escape.tf").exists());
}

#[tokio::test]
async fn plan_publishes_a_version_and_renders_dry_run_diagnostics() {
    let server = MockServer::start().await;
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("base");
    std::fs::create_dir(&source).unwrap();
    std::fs::write(
        source.join("main.tf"),
        "resource \"libredev_agent\" \"a\" {}\n",
    )
    .unwrap();
    let env = remote_env(&server, dir.path());
    mount_template_catalog(&server).await;
    Mock::given(method("POST"))
        .and(path("/api/v1/files"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({"id": FILE1})))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!("/api/v1/templates/{TEMPLATE_ID}/versions")))
        .and(body_partial_json(json!({"file_id": FILE1})))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "id": V2,
            "name": "plan-version",
            "job_status": "succeeded"
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!("/api/v1/versions/{V2}/dry-run")))
        .and(body_partial_json(json!({
            "workspace_name": "plan",
            "variable_values": {"image": "alpine"}
        })))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "id": JOB_ID,
            "status": "pending",
            "tags": {"scope": "organization", "owner": ""}
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!(
            "/api/v1/versions/{V2}/dry-run/{JOB_ID}/matched-provisioners"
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
        .and(path(format!("/api/v1/versions/{V2}/dry-run/{JOB_ID}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": JOB_ID,
            "status": "succeeded"
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!(
            "/api/v1/versions/{V2}/dry-run/{JOB_ID}/resources"
        )))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([{
            "name": "planned",
            "kind": "libredev_instance",
            "agents": [{"name": "main", "apps": [{"slug": "code"}]}]
        }])))
        .expect(1)
        .mount(&server)
        .await;

    let (code, out, err) = run(
        &[
            "templates",
            "plan",
            source.to_str().unwrap(),
            "--var",
            "image=alpine",
        ],
        &env,
    )
    .await;
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("Workspace Preview:"), "{out}");
    assert!(out.contains("planned"), "{out}");
    assert!(out.contains("code"), "{out}");
    assert!(err.contains("no provisioners"), "{err}");
    let requests = server.received_requests().await.unwrap();
    assert!(
        requests
            .iter()
            .all(|request| !request.url.path().ends_with("/versions/active")),
        "planning must not activate the new version"
    );
    server.verify().await;
}
